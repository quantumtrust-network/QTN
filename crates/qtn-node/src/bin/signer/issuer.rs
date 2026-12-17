//! One issuer per driver. Only the public manifest, order evidence and
//! signed results leave the worker. The local issuer owns offline provisioning.
use super::*;
use qtn_core::{
    signing_batch::{ShareDefense, SignedHeader, SlotLeaf},
    threshold::{Manifest, SigningReceipt, Votes},
    threshold_history::{BroadcastFrame, FraudEvidence, HeaderClaim, HeaderEvidence, ShareCheck},
};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};
use worker_rpc::{DefenseContext, DeliveryInput, IssuerJob, SigningStep as Step};

#[derive(Default)]
pub(super) struct Scheduler {
    current: Option<(u64, u64)>,
    selected: Vec<u32>,
    excluded: BTreeMap<u32, Instant>,
    closing: bool,
    retry: Option<(PathBuf, Instant)>,
    first_batch: Option<FirstBatch>,
}

/// Volatile scheduling state, never secret material or authority to sign.
/// A replacement worker cannot inherit even a locally completed preparation.
struct FirstBatch {
    order: (u64, u64),
    authorization: Id,
    manifest: Manifest,
    holders: Vec<(u32, u32)>,
    ready: bool,
}

impl FirstBatch {
    fn same_workers(&self, workers: &Workers, ids: &[u32]) -> bool {
        self.holders.iter().map(|x| x.0).eq(ids.iter().copied())
            && self
                .holders
                .iter()
                .all(|&(id, pid)| workers.get(&id).is_some_and(|w| w.child.id() == pid))
    }

    fn matches(&self, workers: &Workers, order: (u64, u64), plan: &IssuerJob, ids: &[u32]) -> bool {
        self.order == order
            && self.authorization == plan.authorization_id
            && self.manifest == plan.manifest
            && self.same_workers(workers, ids)
    }
}

fn prepared_root(ids: &[u32], replies: Vec<(u32, Reply)>) -> Result<Id, String> {
    if !replies.iter().map(|r| r.0).eq(ids.iter().copied()) {
        return Err("missing preparation response".into());
    }
    let mut root = None;
    for (_, reply) in replies {
        let Reply::Prepared { digest } = reply else {
            return Err("preparation refused".into());
        };
        if *root.get_or_insert(digest) != digest {
            return Err("preparation mismatch".into());
        }
    }
    root.ok_or_else(|| "empty preparation".into())
}

fn digest(value: &Value) -> Result<Id, String> {
    let mut d = [0; 32];
    hex::decode_to_slice(value.as_str().ok_or("missing signing digest")?, &mut d)
        .map_err(|e| e.to_string())?;
    Ok(Id::new(d))
}

fn position(order: &Value) -> Option<(u64, u64)> {
    let next = order["next_attempt"].as_u64()?;
    let spent = u64::from(order["signing_batch"].is_object());
    Some((order["call_id"].as_u64()?, next.checked_sub(spent)?))
}

fn select_holders(
    holders: &[u32],
    threshold: usize,
    responsive: impl Iterator<Item = u32>,
    call_id: u64,
    attempt: u64,
) -> Result<Vec<u32>, String> {
    if !(2..=qtn_core::bitsliced_mpc::MAX_SIGNING_THRESHOLD).contains(&threshold)
        || holders.len() < threshold
        || holders.len() > qtn_core::committee::MAX_COMMITTEE_MEMBERS
        || holders.first() == Some(&0)
        || holders.windows(2).any(|x| x[0] >= x[1])
    {
        return Err("invalid issuer holder set".into());
    }
    // Rotate only the live holders. A different response order or a worker
    // outside this manifest must not change the starting point.
    let live: BTreeSet<_> = responsive
        .filter(|i| holders.binary_search(i).is_ok())
        .collect();
    if live.len() < threshold {
        return Err("not enough live issuer holders".into());
    }
    let mut live: Vec<_> = live.into_iter().collect();
    let n = live.len() as u64;
    live.rotate_left(((call_id % n + attempt % n) % n) as usize);
    live.truncate(threshold);
    live.sort_unstable();
    Ok(live)
}

pub(super) fn close_quorum(
    replies: Vec<(u32, Reply)>,
    threshold: usize,
    valid: impl Fn(u32, &Id, &[u8]) -> bool,
) -> Result<Votes, String> {
    let mut groups = BTreeMap::<Id, Votes>::new();
    for (id, reply) in replies {
        if let Reply::Vote {
            node,
            digest,
            signature,
        } = reply
        {
            if id == node && valid(id, &digest, &signature) {
                let votes = groups.entry(digest).or_default();
                votes.insert(id, signature);
                if votes.len() == threshold {
                    return Ok(std::mem::take(votes));
                }
            }
        }
    }
    Err("awaiting matching close quorum".into())
}

impl Scheduler {
    /// Overlap only the first mask generation with L1 finality. No nonce
    /// consumption, delivery, locking or opening is triggered by HTTP admission.
    pub(super) fn after_admission(&mut self, workers: &mut Workers) {
        let Some(first) = self.first_batch.as_mut() else {
            return;
        };
        if first.ready
            || self.closing
            || self.current != Some(first.order)
            || !first.same_workers(workers, &self.selected)
        {
            return;
        }
        let ids = &self.selected;
        let job = Job::Prepare {
            manifest: first.manifest.clone(),
            batch: 0,
            participants: ids.clone(),
        };
        let mut refused = BTreeSet::new();
        let result = exchange(workers, ids, &job).and_then(|replies| {
            record_refusals(ids, &job, &replies, &mut refused);
            prepared_root(ids, replies)
        });
        match result {
            Ok(_) => first.ready = true,
            Err(e) => {
                // Some peers may already have synced Prepare. Never repeat it.
                // Wait for finalized state before requesting a quorum close.
                eprintln!("[driver] first batch preparation stopped: {e}");
                for &id in ids {
                    if !workers.contains_key(&id) || refused.contains(&id) {
                        self.excluded
                            .insert(id, Instant::now() + Duration::from_secs(20));
                    }
                }
                self.first_batch = None;
                self.closing = true;
                let _ = exchange(workers, ids, &Job::Discard);
            }
        }
    }

    pub(super) fn poll(
        &mut self,
        workers: &mut Workers,
        orders: &[Value],
        slot: ThresholdKeySlot,
        height: u64,
        input: &Path,
        outbox: &Path,
    ) -> Result<Option<Vec<u8>>, String> {
        let mut eligible: Vec<_> = orders
            .iter()
            .filter(|o| {
                o["kind"] == "x509_sign"
                    && o["key_slot"] == slot.tag_byte()
                    && height < o["expires_at_height"].as_u64().unwrap_or(0)
            })
            .filter_map(|o| {
                let (id, attempt) = position(o)?;
                let path = input.join(format!("{id}-{attempt}.cbor"));
                path.is_file().then_some((o, (id, attempt), path))
            })
            .collect();
        // Complete a live inventory first. At every new allocation give CRLs
        // priority over leaf retries, including after all 16 slots reject.
        eligible.sort_by_key(|(o, key, _)| {
            (
                Some(*key) != self.current,
                o["signing_batch"].is_null(),
                o["signing_purpose"] != "crl",
            )
        });
        let chosen = eligible.first().map(|(_, key, _)| *key);
        if self.current.is_some() && self.current != chosen {
            let all: Vec<_> = workers.keys().copied().collect();
            let _ = exchange(workers, &all, &Job::Discard);
            self.selected.clear();
            self.first_batch = None;
            self.closing = false;
            self.current = None;
        }
        let Some((ord, (id, attempt), source)) = eligible.first() else {
            self.retire(None)?;
            return Ok(None);
        };
        let batch = &ord["signing_batch"];
        if batch.is_object() && height >= ord["attempt_deadline"].as_u64().unwrap_or(0) {
            return Ok(None);
        }
        let plan: IssuerJob = qtn_zk::threshold::decode(
            &std::fs::read(source).map_err(|e| e.to_string())?,
            worker_rpc::MAX_JOB,
        )?;
        let threshold = usize::try_from(
            ord["issuer_threshold"]
                .as_u64()
                .ok_or("missing issuer threshold")?,
        )
        .map_err(|_| "invalid issuer threshold")?;
        if !(2..=qtn_core::bitsliced_mpc::MAX_SIGNING_THRESHOLD).contains(&threshold) {
            return Err("invalid issuer threshold".into());
        }
        if batch.is_object() && batch["bundle_id"].as_u64() != Some(plan.manifest.bundle_id) {
            return Err("issuer bundle mismatch".into());
        }
        let stage = if batch.is_null() {
            plan.authorization_id
        } else if batch["lock_hex"].is_string() {
            digest(&batch["lock_hex"])?
        } else {
            digest(&batch["context_hex"])?
        };
        let path = outbox.join(format!(
            "issuer-{id}-{attempt}-{}.cbor",
            hex::encode(*stage)
        ));
        if self
            .retry
            .as_ref()
            .is_some_and(|(p, t)| *p == path && Instant::now() < *t)
        {
            return Ok(None);
        }
        self.retire(Some(&path))?;
        self.retry = Some((path.clone(), Instant::now() + Duration::from_secs(5)));
        if let Ok(bytes) = std::fs::read(&path) {
            let saved: ThresholdCommand = qtn_zk::threshold::decode(&bytes, 1024 * 1024)?;
            if saved.call_id != *id {
                return Err("wrong saved issuer order".into());
            }
            self.current = chosen;
            return Ok(Some(bytes));
        }
        if batch.is_null() {
            let now = Instant::now();
            self.excluded.retain(|_, until| *until > now);
            let (preferred, mut cooling): (Vec<_>, Vec<_>) = plan
                .manifest
                .holders
                .iter()
                .copied()
                .filter(|id| workers.contains_key(id))
                .partition(|id| !self.excluded.contains_key(id));
            cooling.sort_by_key(|id| self.excluded[id]);
            let probe = |workers: &mut Workers,
                         excluded: &mut BTreeMap<u32, Instant>,
                         ids: &[u32]|
             -> Result<Vec<u32>, String> {
                if ids.is_empty() {
                    return Ok(Vec::new());
                }
                let replies = exchange(workers, ids, &Job::Status)?;
                let responsive: Vec<_> = replies
                    .into_iter()
                    .filter_map(|(id, r)| {
                        matches!(r, Reply::Status { node, .. } if node == id).then_some(id)
                    })
                    .collect();
                for id in ids.iter().filter(|id| !responsive.contains(id)) {
                    excluded.insert(*id, Instant::now() + Duration::from_secs(20));
                }
                Ok(responsive)
            };
            let mut live = probe(workers, &mut self.excluded, &preferred)?;
            if live.len() < threshold && !cooling.is_empty() {
                let recovered = probe(workers, &mut self.excluded, &cooling)?;
                let need = threshold - live.len();
                live.extend(
                    cooling
                        .into_iter()
                        .filter(|id| recovered.contains(id))
                        .take(need),
                );
            }
            self.selected = select_holders(
                &plan.manifest.holders,
                threshold,
                live.into_iter(),
                *id,
                *attempt,
            )?;
            self.closing = false;
        }
        // Never change the MPC group of a live bundle, even after a driver restart.
        // A fresh attempt receives a fresh manifest from the offline scheduler.
        let mut refused = BTreeSet::new();
        let first = self.first_batch.take().filter(|p| p.ready);
        let action = if self.closing || self.selected.len() != threshold {
            Err("lost volatile issuer state".into())
        } else if first.as_ref().is_some_and(|p| {
            !p.matches(workers, (*id, *attempt), &plan, &self.selected)
                || batch["batch"].as_u64() != Some(0)
                || batch["lock_hex"].is_string()
        }) {
            Err("first batch or live worker set changed".into())
        } else {
            advance(
                workers,
                *id,
                slot,
                &plan,
                batch,
                stage,
                &self.selected,
                first.is_some(),
                &mut refused,
                outbox,
            )
        };
        let action = match action {
            Ok(action) => action,
            Err(e) => {
                eprintln!("[driver] issuer call={id} failed: {e}");
                for &i in &self.selected {
                    if !workers.contains_key(&i) || refused.contains(&i) {
                        self.excluded
                            .insert(i, Instant::now() + Duration::from_secs(20));
                    }
                }
                let all: Vec<_> = workers.keys().copied().collect();
                let _ = exchange(workers, &all, &Job::Discard);
                if batch.is_null() {
                    self.selected.clear();
                    return Ok(None);
                }
                self.current = chosen;
                self.closing = true;
                let replies = exchange(
                    workers,
                    &all,
                    &sign(*id, &plan, digest(&batch["context_hex"])?, Step::Close),
                )?;
                let votes = close_quorum(replies, threshold, |node, digest, sig| {
                    workers
                        .get(&node)
                        .and_then(|w| w.auth.as_ref())
                        .is_some_and(|key| {
                            qtn_core::p2p_node::verify_threshold_vote(
                                node,
                                "CloseThresholdAttempt",
                                digest,
                                sig,
                                key,
                            )
                            .is_ok()
                        })
                })?;
                Action::CloseThresholdAttempt { votes }
            }
        };
        if let Action::BeginSigningAttempt { manifest, votes } = &action {
            // Precompute only after every selected worker has independently
            // authorized this exact assignment. Unpinned fixtures stay cold.
            if votes.keys().eq(self.selected.iter())
                && votes.iter().all(|(&node, sig)| {
                    workers
                        .get(&node)
                        .and_then(|w| w.auth.as_ref())
                        .is_some_and(|pk| {
                            qtn_core::p2p_node::verify_threshold_vote(
                                node,
                                "BeginSigningAttempt",
                                &plan.authorization_id,
                                sig,
                                pk,
                            )
                            .is_ok()
                        })
                })
            {
                self.first_batch = Some(FirstBatch {
                    order: (*id, *attempt),
                    authorization: plan.authorization_id,
                    manifest: manifest.clone(),
                    holders: self
                        .selected
                        .iter()
                        .map(|&i| (i, workers[&i].child.id()))
                        .collect(),
                    ready: false,
                });
            }
        }
        self.current = chosen;
        let bytes = cbor2::to_canonical_vec(&ThresholdCommand {
            call_id: *id,
            action,
        })
        .map_err(|e| e.to_string())?;
        save_driver_command(&path, &bytes)?;
        Ok(Some(bytes))
    }

    fn retire(&mut self, next: Option<&PathBuf>) -> Result<(), String> {
        if let Some((old, _)) = self.retry.take() {
            if Some(&old) != next && old.exists() {
                std::fs::remove_file(old).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

fn sign(call_id: u64, plan: &IssuerJob, decision: Id, step: Step) -> Job {
    Job::Signing {
        call_id,
        decision,
        step,
        evidence: plan.evidence.clone(),
    }
}

fn collect_votes(replies: Vec<(u32, Reply)>) -> Result<Votes, String> {
    let mut agreed = None;
    replies
        .into_iter()
        .map(|(id, r)| match r {
            Reply::Vote {
                node,
                signature,
                digest,
            } if node == id && *agreed.get_or_insert(digest) == digest => Ok((node, signature)),
            Reply::Refused { reason } => Err(reason),
            _ => Err("issuer vote mismatch".into()),
        })
        .collect()
}

fn record_refusals(ids: &[u32], job: &Job, replies: &[(u32, Reply)], refused: &mut BTreeSet<u32>) {
    let mesh = matches!(
        job,
        Job::Prepare { .. }
            | Job::Signing {
                step: Step::Evaluate | Step::Release { .. },
                ..
            }
    );
    let mut reports = BTreeMap::<u32, BTreeSet<u32>>::new();
    for (node, reply) in replies {
        let reason = match reply {
            Reply::Refused { reason } => reason,
            Reply::MpcFault {
                peer_error: Some(reason),
                ..
            } => reason,
            _ => continue,
        };
        if !mesh || !reason.starts_with("mpc peer ") {
            refused.insert(*node);
            continue;
        }
        // Peer failures implicate neither the reporter nor an arbitrary
        // peer named by a single worker. Count each selected pipe once.
        let Some((peers, _)) = reason["mpc peer ".len()..].split_once(':') else {
            continue;
        };
        if !ids.contains(node) {
            continue;
        }
        let peers = peers
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(peers);
        for peer in peers
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
        {
            if peer != *node && ids.contains(&peer) {
                reports.entry(peer).or_default().insert(*node);
            }
        }
    }
    let f = ids.len().saturating_sub(1) / 2;
    refused.extend(
        reports
            .into_iter()
            .filter_map(|(peer, from)| (from.len() > f).then_some(peer)),
    );
}

/// A single pinned signature can establish a contradiction, but only
/// against the independently established public inputs for this batch.
struct DefenseReview<'a> {
    workers: &'a Workers,
    ids: &'a [u32],
    plan: &'a IssuerJob,
    slot: ThresholdKeySlot,
    call_id: u64,
    decision: Id,
    outbox: &'a Path,
}

impl DefenseReview<'_> {
    fn matches(&self, ctx: &DefenseContext, locked: bool) -> bool {
        let s = &ctx.signing;
        let a = &s.batch.attempt;
        if a.order.call_id != self.call_id
            || a.order.key_slot != self.slot
            || a.authorization_id != self.plan.authorization_id
            || s.manifest != self.plan.manifest
            || s.batch.bundle_id != s.manifest.bundle_id
            || ctx.shares.len() > qtn_core::committee::MAX_COMMITTEE_MEMBERS
            || !s
                .manifest
                .holders
                .iter()
                .all(|i| ctx.shares.contains_key(i))
        {
            return false;
        }
        let digest = match (&s.lock, locked) {
            (Some(lock), true)
                if lock.batch == s.batch
                    && lock.participants == self.ids
                    && lock.senders == self.ids
                    && s.participants == self.ids
                    && s.senders == self.ids =>
            {
                qtn_zk::threshold::hash("SigningDecision", lock)
            }
            (None, false) => qtn_zk::threshold::hash("BatchContext", &s.batch),
            _ => return false,
        };
        digest == Ok(*self.decision)
    }

    fn classify(
        &self,
        ctx: &DefenseContext,
        node: u32,
        expected: Id,
        signed: &SignedHeader,
        defense: &ShareDefense,
        leaves: &[SlotLeaf],
        paths: &[Vec<Id>],
    ) -> Result<bool, String> {
        if signed.sender != node || !self.ids.contains(&node) {
            return Err("wrong defense sender".into());
        }
        let pin = self
            .workers
            .get(&node)
            .and_then(|w| w.auth.as_ref())
            .ok_or("missing worker pin")?;
        let members = ctx.shares.keys().copied().collect::<Vec<_>>();
        ShareCheck {
            signing: &ctx.signing,
            mu: &ctx.mu,
            members: &members,
            threshold: self.ids.len(),
            commitment: ctx.shares.get(&node).ok_or("no signer commitment")?,
            auth_pk: pin,
        }
        .mismatch(signed, leaves, paths, Some(defense), Some(expected))
    }

    fn save_invalid(
        &self,
        anchor: Id,
        signed: &SignedHeader,
        defense: &ShareDefense,
        leaves: &[SlotLeaf],
        paths: &[Vec<Id>],
    ) -> Result<(), String> {
        let report = FraudEvidence::InvalidSigningDefense {
            anchor,
            signed: signed.clone(),
            defense: defense.clone(),
            leaves: leaves.to_vec(),
            paths: paths.to_vec(),
        };
        let bytes = cbor2::to_canonical_vec(&report).map_err(|e| e.to_string())?;
        if bytes.len() > qtn_core::threshold_history::MAX_FRAUD_EVIDENCE_BYTES {
            return Err("oversized defense evidence".into());
        }
        let path = self.outbox.join(format!(
            "defense-{}-{}.cbor",
            hex::encode(*anchor),
            signed.sender
        ));
        save_driver_command(&path, &bytes)
    }
}

/// Save public candidate evidence separately from retryable ledger commands.
/// Submission requires the reporter account's signature. Never infer guilt
/// from a missing response or from a carry alarm alone.
fn capture_faults(
    review: &DefenseReview<'_>,
    replies: &[(u32, Reply)],
    refused: &mut BTreeSet<u32>,
) -> Result<(), String> {
    let mut seen = BTreeMap::<(Id, u32, u64), &BroadcastFrame>::new();
    let mut contexts = Vec::<(Id, &DefenseContext, BTreeSet<u32>)>::new();
    for (node, reply) in replies {
        let Reply::MpcFault {
            anchor,
            frames,
            context,
            ..
        } = reply
        else {
            continue;
        };
        if review.ids.contains(node)
            && review.workers.get(node).is_some_and(|w| w.auth.is_some())
            && review.matches(context, true)
        {
            if let Some((_, _, supporters)) = contexts
                .iter_mut()
                .find(|(a, ctx, _)| a == anchor && *ctx == context.as_ref())
            {
                supporters.insert(*node);
            } else {
                contexts.push((*anchor, context, BTreeSet::from([*node])));
            }
        }
        for frame in frames {
            let Some(pin) = review
                .workers
                .get(&frame.sender)
                .and_then(|w| w.auth.as_ref())
            else {
                continue;
            };
            if frame.decision != review.decision || frame.verify(pin).is_err() {
                continue;
            }
            let key = (*anchor, frame.sender, frame.round);
            if let Some(first) = seen.insert(key, frame) {
                if first.payload_digest != frame.payload_digest {
                    let report = FraudEvidence::MpcEquivocation {
                        anchor: *anchor,
                        first_frame: first.clone(),
                        second_frame: frame.clone(),
                    };
                    let path = review.outbox.join(format!(
                        "equivocation-{}-{}-{}.cbor",
                        hex::encode(**anchor),
                        frame.sender,
                        frame.round
                    ));
                    save_driver_command(
                        &path,
                        &cbor2::to_canonical_vec(&report).map_err(|e| e.to_string())?,
                    )?;
                }
            }
        }
    }

    // f+1 distinct participants agree on the anchor, message, commitments
    // and locked decision. A lone response cannot choose its own statement.
    let f = review.ids.len().saturating_sub(1) / 2;
    let Some((anchor, ctx, _)) = contexts.into_iter().find(|(_, _, nodes)| nodes.len() > f) else {
        return Ok(());
    };
    let lock = ctx.signing.lock.as_ref().ok_or("missing locked decision")?;
    let slots = qtn_zk::threshold::batch_slots(
        review.slot.tag_byte(),
        review.plan.manifest.width,
        lock.batch.batch_idx,
    )?;
    let tree = SlotLeaf::tree(&review.plan.leaves)?;
    let leaves: Vec<_> = slots
        .iter()
        .map(|&i| review.plan.leaves[i as usize].clone())
        .collect();
    let paths = slots
        .iter()
        .map(|&i| tree.path(i as usize))
        .collect::<Result<Vec<_>, _>>()?;
    let mut exonerated = BTreeSet::new();
    for (node, reply) in replies {
        let Reply::MpcFault {
            response: Some((signed, defense)),
            ..
        } = reply
        else {
            continue;
        };
        let Some(&expected) = lock.headers.get(node) else {
            continue;
        };
        match review.classify(ctx, *node, expected, signed, defense, &leaves, &paths) {
            Ok(false) => {
                exonerated.insert(*node);
            }
            Ok(true) => {
                refused.insert(*node);
                review.save_invalid(anchor, signed, defense, &leaves, &paths)?;
            }
            Err(_) => {}
        }
    }
    // Only an actual valid proof establishes the carry-alarm path.
    // Missing responses are a local liveness signal and never fraud evidence.
    if !exonerated.is_empty() {
        refused.extend(
            review
                .ids
                .iter()
                .copied()
                .filter(|i| !exonerated.contains(i)),
        );
    }
    Ok(())
}

fn advance(
    workers: &mut Workers,
    call_id: u64,
    slot: ThresholdKeySlot,
    plan: &IssuerJob,
    batch: &Value,
    decision: Id,
    ids: &[u32],
    prepared: bool,
    refused: &mut BTreeSet<u32>,
    outbox: &Path,
) -> Result<Action, String> {
    let m = &plan.manifest;
    let mut exchange = |workers: &mut Workers, ids: &[u32], request: &Job| {
        let replies = super::exchange(workers, ids, request)?;
        record_refusals(ids, request, &replies, refused);
        Ok::<_, String>(replies)
    };
    let job = |step| sign(call_id, plan, decision, step);
    if batch["lock_hex"].is_string() {
        let mut agreed = None;
        let mut votes = Votes::new();
        let replies = exchange(workers, ids, &job(Step::Evaluate))?;
        if replies
            .iter()
            .any(|(_, r)| matches!(r, Reply::MpcFault { .. }))
        {
            let review = DefenseReview {
                workers,
                ids,
                plan,
                slot,
                call_id,
                decision,
                outbox,
            };
            capture_faults(&review, &replies, refused)?;
            return Err("MPC evaluation aborted".into());
        }
        if replies.len() != ids.len() {
            return Err("missing evaluation".into());
        }
        for (id, reply) in replies {
            let Reply::Evaluated {
                node,
                slot,
                checks_root,
                signature,
            } = reply
            else {
                return Err("evaluation refused".into());
            };
            if id != node || *agreed.get_or_insert((slot, checks_root)) != (slot, checks_root) {
                return Err("issuer evaluation mismatch".into());
            }
            votes.insert(id, signature);
        }
        let (winner, checks_root) = agreed.ok_or("empty evaluation")?;
        let Some(slot) = winner else {
            return Ok(Action::RecordBatchRejection { checks_root, votes });
        };
        let mut release_ack = Votes::new();
        let mut released = None;
        for (id, reply) in exchange(
            workers,
            ids,
            &job(Step::Release {
                votes: votes.clone(),
            }),
        )? {
            let Reply::Released {
                node,
                signature,
                ack,
            } = reply
            else {
                return Err("release refused".into());
            };
            if node != id || *released.get_or_insert_with(|| signature.clone()) != signature {
                return Err("release disagreement".into());
            }
            release_ack.insert(id, ack);
        }
        return Ok(Action::DeliverSigningReceipt {
            signing: SigningReceipt {
                slot,
                checks_root,
                open_winner: votes,
                signature: released.ok_or("no release")?,
                release_ack,
            },
        });
    }
    let tree = SlotLeaf::tree(&plan.leaves)?;
    if tree.root() != m.slots_root {
        return Err("wrong pre-signature leaves".into());
    }
    let index = u32::try_from(batch["batch"].as_u64().unwrap_or(0)).map_err(|e| e.to_string())?;
    let slots = qtn_zk::threshold::batch_slots(slot.tag_byte(), m.width, index)?;
    // Cold start and every continuation require finalized state. A confirmed
    // first batch can use exactly one matching live preparation.
    if !batch.is_null() && !prepared {
        let replies = exchange(
            workers,
            ids,
            &Job::Prepare {
                manifest: m.clone(),
                batch: index,
                participants: ids.to_vec(),
            },
        )?;
        prepared_root(ids, replies)?;
    }
    if batch.is_null() {
        let votes = collect_votes(exchange(
            workers,
            ids,
            &job(Step::Allocate {
                manifest: m.clone(),
            }),
        )?)?;
        return Ok(Action::BeginSigningAttempt {
            manifest: m.clone(),
            votes,
        });
    }
    let input = DeliveryInput {
        leaves: slots
            .iter()
            .map(|&i| plan.leaves[i as usize].clone())
            .collect(),
        paths: slots
            .iter()
            .map(|&i| tree.path(i as usize))
            .collect::<Result<_, _>>()?,
        revocations: plan.revocations.clone(),
    };
    let mut out = Vec::new();
    for (id, r) in exchange(
        workers,
        ids,
        &job(Step::Send {
            input: input.clone(),
        }),
    )? {
        let Reply::Outbox { header, deliveries } = r else {
            return Err("delivery refused".into());
        };
        if header.sender != id {
            return Err("wrong sender".into());
        }
        out.push((header, deliveries));
    }
    let mut receive_jobs = Vec::with_capacity(ids.len());
    for &id in ids {
        let messages = out
            .iter()
            .map(|(h, list)| {
                let d = list
                    .iter()
                    .find(|d| d.receiver == id)
                    .ok_or("missing directed delivery")?;
                Ok::<_, String>((h.clone(), d.clone()))
            })
            .collect::<Result<_, _>>()?;
        let step = Step::Receive {
            input: input.clone(),
            messages,
        };
        receive_jobs.push((id, job(step)));
    }
    let DirectedReplies {
        replies: receive_replies,
        failed,
    } = super::exchange_each(
        workers,
        &receive_jobs,
        Instant::now() + Duration::from_secs(35),
    )?;
    refused.extend(failed.iter().copied());
    if let Some((_, first_req)) = receive_jobs.first() {
        record_refusals(ids, first_req, &receive_replies, refused);
    }
    drop(receive_jobs);
    // Only the worker can answer an authenticated complaint. Keep these
    // potentially proving jobs serial and share one budget across all of them.
    let answer_deadline = Instant::now() + Duration::from_secs(35);
    let mut process = |id: u32, reply: Reply| -> Result<_, String> {
        let (node, row) = match reply {
            Reply::Ready { node, ready } => (node, ready),
            Reply::Complaint {
                anchor,
                sender,
                original,
                complaint,
                context,
            } => {
                let (h, list) = out
                    .iter()
                    .find(|(h, _)| h.sender == sender)
                    .ok_or("unknown complaint sender")?;
                let delivery = list
                    .iter()
                    .find(|d| d.receiver == id)
                    .ok_or("unknown complaint recipient")?
                    .clone();
                let request = sign(
                    call_id,
                    plan,
                    anchor,
                    Step::Answer {
                        header: original,
                        delivery,
                        complaint,
                    },
                );
                let requests = [(sender, request)];
                let answer = super::exchange_each(workers, &requests, answer_deadline)?;
                refused.extend(answer.failed);
                record_refusals(&[sender], &requests[0].1, &answer.replies, refused);
                if let Some((
                    _,
                    Reply::Answer {
                        replay,
                        defense,
                        historical_shares,
                    },
                )) = answer.replies.into_iter().next()
                {
                    let first = HeaderClaim {
                        commitments: h.commitments.clone(),
                        ciphertext_root: h.ciphertext_root,
                        proof_digest: Id::new(qtn_zk::threshold::hash("ShareProof", &h.proof)?),
                        signature: h.signature.clone(),
                    };
                    let report = FraudEvidence::Signing {
                        header: HeaderEvidence {
                            version: qtn_zk::threshold::VERSION,
                            batch_anchor: anchor,
                            sender,
                            first,
                            second: None,
                            replay: Some(replay),
                        },
                    };
                    let path = outbox.join(format!(
                        "complaint-{}-{sender}-{id}.cbor",
                        hex::encode(*anchor)
                    ));
                    save_driver_command(
                        &path,
                        &cbor2::to_canonical_vec(&report).map_err(|e| e.to_string())?,
                    )?;
                    if let Some(defense) = defense {
                        let review = DefenseReview {
                            workers,
                            ids,
                            plan,
                            slot,
                            call_id,
                            decision,
                            outbox,
                        };
                        // The recipient and the sender independently read the
                        // committee from the live and historical records.
                        if context.shares == historical_shares
                            && review.matches(&context, false)
                            && matches!(
                                review.classify(
                                    &context,
                                    sender,
                                    original,
                                    h,
                                    &defense,
                                    &input.leaves,
                                    &input.paths
                                ),
                                Ok(true)
                            )
                        {
                            refused.insert(sender);
                            review.save_invalid(
                                anchor,
                                h,
                                &defense,
                                &input.leaves,
                                &input.paths,
                            )?;
                        }
                    }
                }
                return Err("signed delivery complaint".into());
            }
            _ => return Err("receiver refused".into()),
        };
        if node != id {
            return Err("wrong receiver".into());
        }
        Ok(row)
    };
    // Inspect all completed responses, even after a refusal, a failed Answer,
    // or an outbox I/O error. Preserve the first error in recipient order.
    let mut ready = BTreeMap::new();
    let mut first_error = None;
    for (id, reply) in receive_replies {
        match process(id, reply) {
            Ok(row) => {
                ready.insert(id, row);
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    if let Some(e) = first_error {
        return Err(e);
    }
    if !failed.is_empty() || !ready.keys().copied().eq(ids.iter().copied()) {
        return Err("missing receiver response".into());
    }
    let headers = ready[&ids[0]].headers.clone();
    if ready.values().any(|r| r.headers != headers) {
        return Err("delivery coverage mismatch".into());
    }
    let lock_job = job(Step::ApproveLock {
        headers: headers.clone(),
        ready: ready.clone(),
    });
    let lock_replies = super::exchange(workers, ids, &lock_job)?;
    record_refusals(ids, &lock_job, &lock_replies, refused);
    let votes = collect_votes(lock_replies)?;
    Ok(Action::LockSigningBatch {
        headers,
        ready,
        votes,
    })
}

#[test]
fn issuer_attempt_and_vote_agreement() {
    assert_eq!(
        position(&json!({"call_id": 7, "next_attempt": 2})),
        Some((7, 2))
    );
    assert_eq!(
        position(&json!({"call_id": 7, "next_attempt": 3, "signing_batch": {"batch": 5}})),
        Some((7, 2))
    );
    let vote = |node, value| {
        (
            node,
            Reply::Vote {
                node,
                digest: Id::new([value; 32]),
                signature: vec![1].into(),
            },
        )
    };
    assert!(collect_votes(vec![vote(1, 1), vote(2, 2)]).is_err());
    assert_eq!(
        collect_votes(vec![vote(1, 2), vote(2, 2)]).unwrap().len(),
        2
    );
}

#[test]
fn disconnected_holders_do_not_block_close_or_replacement() {
    let holders = (1..=13).collect::<Vec<_>>();
    for lost in 1..=3 {
        let initial = select_holders(&holders, 9, holders.iter().copied(), 13, 0).unwrap();
        let live = (lost + 1..=13).rev();
        let replies = live
            .clone()
            .map(|node| {
                (
                    node,
                    Reply::Vote {
                        node,
                        signature: vec![node as u8].into(),
                        digest: Id::new([7; 32]),
                    },
                )
            })
            .collect();
        let votes =
            close_quorum(replies, 9, |node, _, sig| node != 13 && sig == [node as u8]).unwrap();
        assert_eq!(votes.len(), 9);
        let next = select_holders(&holders, 9, live, 13, 1).unwrap();
        assert_ne!(initial, next);
        assert!(next.iter().all(|id| *id > lost));
        assert!(next.windows(2).all(|w| w[0] < w[1]));
    }
    assert!(select_holders(&holders, 9, 6..=13, 13, 1).is_err());
}

#[cfg(all(test, unix))]
fn scripted_worker(node: u32, mut fault: Option<Reply>) -> DriverWorker {
    use qtn_core::p2p_node::sign_threshold_vote;
    use serde_bytes::{ByteArray, ByteBuf};
    let child = Command::new(std::env::current_exe().unwrap())
        .arg("--list")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
    let (tx, replies) = mpsc::sync_channel(1);
    let key = MlDsa65PrivateKey::from_seed_bytes([node as u8; 32]);
    let auth = Some(ByteArray::new(*key.raw_pk_bytes()));
    std::thread::spawn(move || {
        while let Ok(frame) = rx.recv() {
            let raw = worker_rpc::read_frame(&mut frame.as_slice())
                .unwrap()
                .unwrap();
            let job: Job = qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap();
            let reply = match job {
                Job::Discard => Reply::Discarded,
                Job::Prepare { .. } => fault.take().expect("missing prepare failure"),
                // Synthetic pipe fixtures. Send may run only after a single
                // Prepare. The scheduler tests never open or release a slot.
                Job::Signing {
                    step: Step::Send { .. },
                    ..
                } => {
                    assert!(fault.is_none());
                    Reply::Outbox {
                        header: SignedHeader {
                            sender: node,
                            commitments: vec![],
                            ciphertext_root: Id::new([node as u8; 32]),
                            proof: ByteBuf::new(),
                            signature: ByteBuf::new(),
                        },
                        deliveries: (1..=13)
                            .map(|receiver| qtn_core::signing_batch::DirectedCiphertext {
                                receiver,
                                ciphertext: ByteBuf::new(),
                                path: vec![],
                            })
                            .collect(),
                    }
                }
                Job::Signing {
                    step: Step::Receive { messages, .. },
                    ..
                } => {
                    assert_eq!(messages.len(), 9);
                    assert!(messages.iter().all(|(_, d)| d.receiver == node));
                    Reply::Ready {
                        node,
                        ready: qtn_core::threshold::DeliveryReady {
                            headers: messages
                                .iter()
                                .map(|(h, _)| (h.sender, h.ciphertext_root))
                                .collect(),
                            signature: ByteBuf::new(),
                        },
                    }
                }
                Job::Signing {
                    decision,
                    step: Step::ApproveLock { ready, .. },
                    ..
                } => {
                    assert_eq!(ready.len(), 9);
                    Reply::Vote {
                        node,
                        digest: decision,
                        signature: ByteBuf::from(vec![node as u8]),
                    }
                }
                Job::Signing {
                    step: Step::Evaluate,
                    ..
                } if fault.is_some() => fault.take().unwrap(),
                Job::Status => Reply::Status {
                    node,
                    height: 2,
                    consumed: 0,
                },
                Job::Signing {
                    decision,
                    step: Step::Allocate { .. },
                    ..
                } => Reply::Vote {
                    node,
                    digest: decision,
                    signature: sign_threshold_vote(
                        node,
                        "BeginSigningAttempt",
                        &decision,
                        key.raw_sk_bytes(),
                    )
                    .unwrap(),
                },
                Job::Signing {
                    step: Step::Close, ..
                } => {
                    let digest = Id::new([9; 32]);
                    Reply::Vote {
                        node,
                        digest,
                        signature: sign_threshold_vote(
                            node,
                            "CloseThresholdAttempt",
                            &digest,
                            key.raw_sk_bytes(),
                        )
                        .unwrap(),
                    }
                }
                Job::Signing {
                    step: Step::Evaluate,
                    ..
                } => Reply::Evaluated {
                    node,
                    slot: Some(0),
                    checks_root: Id::new([3; 32]),
                    signature: ByteBuf::from(vec![1]),
                },
                Job::Signing {
                    step: Step::Release { votes },
                    ..
                } => {
                    assert_eq!(votes.len(), 9);
                    Reply::Released {
                        node,
                        signature: ByteBuf::from(vec![5]),
                        ack: ByteBuf::from(vec![6]),
                    }
                }
                _ => panic!("unexpected worker job"),
            };
            if tx.send(Ok(reply)).is_err() {
                break;
            }
        }
    });

    DriverWorker {
        child,
        auth,
        requests,
        replies,
    }
}

#[cfg(unix)]
#[test]
fn admitted_inventory_is_one_shot_and_requires_the_same_workers_and_manifest() {
    let dir = std::env::temp_dir().join(format!(
        "qtn-warm-{}-{}",
        std::process::id(),
        qtn_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    for call in 1..=4 {
        let conflict = call == 2;
        let mut workers: Workers = (1..=13)
            .map(|id| {
                let digest = Id::new([if conflict && id == 4 { 6 } else { 5 }; 32]);
                (id, scripted_worker(id, Some(Reply::Prepared { digest })))
            })
            .collect();
        let mut scheduler = Scheduler::default();
        let mut plan = fault_plan(BTreeMap::new());
        let path = dir.join(format!("{call}-0.cbor"));
        std::fs::write(&path, cbor2::to_canonical_vec(&plan).unwrap()).unwrap();
        let mut order = json!({
            "kind":"x509_sign", "key_slot":2, "issuer_threshold":9, "call_id":call,
            "next_attempt":0, "expires_at_height":100, "attempt_deadline":50,
        });
        let poll = |s: &mut Scheduler, w: &mut Workers, o: &Value| {
            let bytes = s
                .poll(
                    w,
                    std::slice::from_ref(o),
                    ThresholdKeySlot::Ica,
                    3,
                    &dir,
                    &dir,
                )
                .unwrap()
                .unwrap();
            qtn_zk::threshold::decode::<ThresholdCommand>(&bytes, worker_rpc::MAX_JOB)
                .unwrap()
                .action
        };
        assert!(matches!(
            poll(&mut scheduler, &mut workers, &order),
            Action::BeginSigningAttempt { .. }
        ));
        assert!(!scheduler.first_batch.as_ref().unwrap().ready);
        if call != 4 {
            scheduler.after_admission(&mut workers);
            // A repeated 202 must never request a second Prepare from the pipe.
            scheduler.after_admission(&mut workers);
        }
        assert_eq!(scheduler.closing, conflict);
        if call == 1 {
            let first = scheduler.first_batch.as_ref().unwrap();
            assert!(first.ready);
            assert!(first.matches(&workers, (call, 0), &plan, &scheduler.selected));
            assert!(!first.matches(&workers, (call, 1), &plan, &scheduler.selected));
            plan.manifest.prep_id = Id::new([44; 32]);
            assert!(!first.matches(&workers, (call, 0), &plan, &scheduler.selected));
            std::fs::write(&path, cbor2::to_canonical_vec(&plan).unwrap()).unwrap();
            let lost = scheduler.selected[0];
            workers.remove(&lost);
            assert!(!first.same_workers(&workers, &scheduler.selected));
        }
        order["next_attempt"] = json!(1);
        order["signing_batch"] = json!({
            "bundle_id":plan.manifest.bundle_id, "batch":0, "context_hex":hex::encode([83;32])
        });
        let next = poll(&mut scheduler, &mut workers, &order);
        if call <= 2 {
            assert!(matches!(next, Action::CloseThresholdAttempt { .. }));
        } else {
            // Both an admitted assignment and the cold fallback reach lock.
            assert!(matches!(next, Action::LockSigningBatch { .. }));
        }
        assert!(scheduler.first_batch.is_none());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn parallel_receive_drains_completed_pipes_and_retires_timeouts() {
    let mut workers = Workers::new();
    workers.insert(1, scripted_worker(1, None));
    let mut silent = scripted_worker(2, None);
    let (send, requests) = mpsc::sync_channel(1);
    let (late, replies) = mpsc::sync_channel(1);
    silent.requests = send;
    silent.replies = replies;
    workers.insert(2, silent);
    let batch = [(1, Job::Status), (2, Job::Status), (3, Job::Status)];
    let result = super::exchange_each(
        &mut workers,
        &batch,
        Instant::now() + Duration::from_millis(200),
    )
    .unwrap();
    assert!(matches!(
        result.replies.as_slice(),
        [(1, Reply::Status { node: 1, .. })]
    ));
    assert_eq!(result.failed, BTreeSet::from([2, 3]));
    assert!(requests.try_recv().is_ok());
    assert!(late.try_send(Ok(Reply::Discarded)).is_err());
    assert_eq!(workers.keys().copied().collect::<Vec<_>>(), [1]);
    // A second request cannot consume an earlier response.
    let next = super::exchange(&mut workers, &[1], &Job::Discard).unwrap();
    assert!(matches!(next.as_slice(), [(1, Reply::Discarded)]));
}

#[cfg(unix)]
#[test]
fn parallel_receive_fans_out_concurrently_across_selected_workers() {
    exercise_parallel_receive(false, false);
}

#[cfg(unix)]
#[test]
fn parallel_receive_retains_complaints_when_another_pipe_exits() {
    exercise_parallel_receive(true, true);
}

#[cfg(unix)]
#[test]
fn parallel_receive_missing_reply_alone_prevents_lock() {
    exercise_parallel_receive(true, false);
}

#[cfg(all(test, unix))]
fn exercise_parallel_receive(disconnect: bool, complaints: bool) {
    use qtn_core::threshold::{AttemptContext, BatchContext, OrderContext, SigningAttempt};
    use qtn_core::threshold_history::Replay;
    use serde_bytes::{ByteArray, ByteBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = std::env::temp_dir().join(format!(
        "qtn-par-rx-{disconnect}-{complaints}-{}-{}",
        std::process::id(),
        qtn_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(9));
    let lock_requested = Arc::new(AtomicBool::new(false));
    let answers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut workers = Workers::new();
    for node in 1..=9u32 {
        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        let key = MlDsa65PrivateKey::from_seed_bytes([node as u8; 32]);
        let auth = Some(ByteArray::new(*key.raw_pk_bytes()));
        let b = Arc::clone(&barrier);
        let lock = Arc::clone(&lock_requested);
        let seen = Arc::clone(&answers);
        std::thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                let raw = worker_rpc::read_frame(&mut frame.as_slice())
                    .unwrap()
                    .unwrap();
                let job: Job = qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap();
                let reply = match job {
                    Job::Status => Reply::Status {
                        node,
                        height: 1,
                        consumed: 0,
                    },
                    Job::Discard => Reply::Discarded,
                    Job::Prepare { .. } => Reply::Prepared {
                        digest: Id::new([5; 32]),
                    },
                    Job::Signing {
                        decision,
                        step: Step::Allocate { .. },
                        ..
                    } => Reply::Vote {
                        node,
                        digest: decision,
                        signature: qtn_core::p2p_node::sign_threshold_vote(
                            node,
                            "BeginSigningAttempt",
                            &decision,
                            key.raw_sk_bytes(),
                        )
                        .unwrap(),
                    },
                    Job::Signing {
                        step: Step::Send { .. },
                        ..
                    } => Reply::Outbox {
                        header: SignedHeader {
                            sender: node,
                            commitments: vec![],
                            ciphertext_root: Id::new([node as u8; 32]),
                            proof: ByteBuf::new(),
                            signature: ByteBuf::new(),
                        },
                        deliveries: (1..=9)
                            .map(|receiver| qtn_core::signing_batch::DirectedCiphertext {
                                receiver,
                                ciphertext: ByteBuf::new(),
                                path: vec![],
                            })
                            .collect(),
                    },
                    Job::Signing {
                        step: Step::Receive { messages, .. },
                        ..
                    } => {
                        // A serial Receive loop would deadlock at this 9-way barrier.
                        b.wait();
                        assert_eq!(messages.len(), 9);
                        assert!(messages.iter().all(|(_, d)| d.receiver == node));
                        if disconnect && node == 9 {
                            break;
                        }
                        if complaints && node == 2 {
                            Reply::Refused {
                                reason: "receiver offline".into(),
                            }
                        } else if complaints && matches!(node, 1 | 5 | 6) {
                            // The middle Answer fails. Both other reports must
                            // still be persisted before Discard and quorum close.
                            let sender = if node == 5 { 3 } else { 4 };
                            let marker = Id::new([83; 32]);
                            let plan = fault_plan(BTreeMap::new());
                            let signing = SigningAttempt {
                                batch: BatchContext {
                                    attempt: AttemptContext {
                                        order: OrderContext {
                                            version: qtn_zk::threshold::VERSION,
                                            chain_id: "test".into(),
                                            key_slot: ThresholdKeySlot::Ica,
                                            key_id: marker,
                                            call_id: 1,
                                            enqueued_height: 1,
                                            expires_at_height: 100,
                                            request_digest: marker,
                                        },
                                        exec_epoch: 1,
                                        roster_root: marker,
                                        attempt: 0,
                                        authorization_id: plan.authorization_id,
                                        policy_version: qtn_zk::threshold::VERSION,
                                    },
                                    bundle_id: plan.manifest.bundle_id,
                                    manifest_root: plan.manifest.slots_root,
                                    batch_idx: 0,
                                    slot_indices: vec![0],
                                    mpc_material_root: plan.manifest.prep_id,
                                },
                                manifest: plan.manifest,
                                senders: (1..=9).collect(),
                                participants: (1..=9).collect(),
                                lock: None,
                            };
                            Reply::Complaint {
                                anchor: marker,
                                sender,
                                original: marker,
                                complaint: ByteBuf::from(vec![node as u8]),
                                context: Box::new(DefenseContext {
                                    signing,
                                    mu: ByteArray::new([0; 64]),
                                    shares: BTreeMap::new(),
                                }),
                            }
                        } else {
                            Reply::Ready {
                                node,
                                ready: qtn_core::threshold::DeliveryReady {
                                    headers: messages
                                        .iter()
                                        .map(|(h, _)| (h.sender, h.ciphertext_root))
                                        .collect(),
                                    signature: ByteBuf::new(),
                                },
                            }
                        }
                    }
                    Job::Signing {
                        step:
                            Step::Answer {
                                delivery,
                                complaint,
                                ..
                            },
                        ..
                    } => {
                        seen.lock().unwrap().push(delivery.receiver);
                        if node == 3 {
                            Reply::Refused {
                                reason: "no replay".into(),
                            }
                        } else {
                            Reply::Answer {
                                replay: Replay {
                                    delivery,
                                    complaint,
                                    seed: Id::new([0; 32]),
                                    response: ByteBuf::new(),
                                },
                                defense: None,
                                historical_shares: BTreeMap::new(),
                            }
                        }
                    }
                    Job::Signing {
                        step: Step::Close, ..
                    } => {
                        let digest = Id::new([9; 32]);
                        Reply::Vote {
                            node,
                            digest,
                            signature: qtn_core::p2p_node::sign_threshold_vote(
                                node,
                                "CloseThresholdAttempt",
                                &digest,
                                key.raw_sk_bytes(),
                            )
                            .unwrap(),
                        }
                    }
                    Job::Signing {
                        decision,
                        step: Step::ApproveLock { ready, .. },
                        ..
                    } => {
                        lock.store(true, Ordering::SeqCst);
                        assert_eq!(ready.len(), 9);
                        Reply::Vote {
                            node,
                            digest: decision,
                            signature: ByteBuf::from(vec![node as u8]),
                        }
                    }
                    _ => panic!("unexpected job"),
                };
                if tx.send(Ok(reply)).is_err() {
                    break;
                }
            }
        });
        workers.insert(
            node,
            DriverWorker {
                child,
                requests,
                replies,
                auth,
            },
        );
    }
    let mut scheduler = Scheduler::default();
    let plan = fault_plan(BTreeMap::new());
    std::fs::write(
        dir.join("1-0.cbor"),
        cbor2::to_canonical_vec(&plan).unwrap(),
    )
    .unwrap();
    let mut order = json!({
        "kind":"x509_sign", "key_slot":2, "issuer_threshold":9, "call_id":1,
        "next_attempt":0, "expires_at_height":100, "attempt_deadline":50,
    });
    let poll = |s: &mut Scheduler, w: &mut Workers, o: &Value| {
        let bytes = s
            .poll(
                w,
                std::slice::from_ref(o),
                ThresholdKeySlot::Ica,
                3,
                &dir,
                &dir,
            )
            .unwrap()
            .unwrap();
        qtn_zk::threshold::decode::<ThresholdCommand>(&bytes, worker_rpc::MAX_JOB)
            .unwrap()
            .action
    };
    assert!(matches!(
        poll(&mut scheduler, &mut workers, &order),
        Action::BeginSigningAttempt { .. }
    ));
    scheduler.after_admission(&mut workers);
    if disconnect {
        // A spare may vote to close but may not take over a live batch.
        workers.insert(10, scripted_worker(10, None));
    }
    order["next_attempt"] = json!(1);
    order["signing_batch"] = json!({
        "bundle_id": plan.manifest.bundle_id, "batch": 0, "context_hex": hex::encode([83; 32])
    });
    let next = poll(&mut scheduler, &mut workers, &order);
    assert_eq!(lock_requested.load(Ordering::SeqCst), !disconnect);
    if disconnect {
        assert!(matches!(next, Action::CloseThresholdAttempt { .. }));
        assert!(!workers.contains_key(&9));
        assert!(scheduler.excluded.contains_key(&9));
    } else {
        assert!(matches!(next, Action::LockSigningBatch { .. }));
    }
    if complaints {
        assert_eq!(*answers.lock().unwrap(), vec![1, 5, 6]);
        assert!(scheduler.excluded.contains_key(&2));
        assert!(scheduler.excluded.contains_key(&3));
        assert!(!scheduler.excluded.contains_key(&4));
        for recipient in [1, 6] {
            let bytes = std::fs::read(dir.join(format!(
                "complaint-{}-4-{recipient}.cbor",
                hex::encode([83; 32])
            )))
            .unwrap();
            let evidence: FraudEvidence =
                qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB).unwrap();
            let FraudEvidence::Signing { header } = evidence else {
                panic!("expected replay");
            };
            assert_eq!(header.replay.unwrap().delivery.receiver, recipient);
        }
        assert!(!dir
            .join(format!("complaint-{}-3-5.cbor", hex::encode([83; 32])))
            .exists());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn framed_issuer_recovers_after_one_to_three_selected_pipes_exit() {
    use qtn_core::threshold::Manifest;
    use serde_bytes::ByteArray;
    // Drive the real mailbox transport, scheduler, pinned close votes and
    // durable outbox. Simulate finality and the expensive MPC result only.
    let dir = std::env::temp_dir().join(format!(
        "qtn-issuer-{}-{}",
        std::process::id(),
        qtn_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut workers = Workers::new();
    let slot = ThresholdKeySlot::Ica;
    for lost in 1..=3 {
        for node in 1..=13 {
            if workers.contains_key(&node) {
                continue;
            }
            workers.insert(node, scripted_worker(node, None));
        }
        let call = 50 + lost as u64;
        let mut scheduler = Scheduler::default();
        let poll = |scheduler: &mut Scheduler,
                    workers: &mut Workers,
                    attempt: u64,
                    locked: bool| {
            let bundle = 2 * call + attempt;
            let context = Id::new([bundle as u8; 32]);
            let lock = Id::new([bundle as u8 + 1; 32]);
            let leaves: Vec<_> = (0..16)
                .map(|slot| SlotLeaf {
                    slot,
                    w1: ByteArray::new([0; qtn_core::ring::W1_BYTES]),
                    nonces: BTreeMap::new(),
                })
                .collect();
            let plan = IssuerJob {
                authorization_id: Id::new([12; 32]),
                manifest: Manifest {
                    bundle_id: bundle,
                    holders: (1..=13).collect(),
                    width: 4,
                    slots_root: SlotLeaf::tree(&leaves).unwrap().root(),
                    bind_transcript_root: context,
                    prep_id: lock,
                },
                leaves,
                evidence: vec![],
                revocations: vec![],
            };
            std::fs::write(
                dir.join(format!("{call}-{attempt}.cbor")),
                cbor2::to_canonical_vec(&plan).unwrap(),
            )
            .unwrap();
            let mut order = json!({"kind":"x509_sign", "key_slot":slot.tag_byte(), "issuer_threshold":9,
                "call_id":call, "next_attempt":attempt+u64::from(locked), "expires_at_height":100, "attempt_deadline":50});
            if locked {
                order["signing_batch"] = json!({"bundle_id":bundle,"batch":0,"context_hex":hex::encode(*context),"lock_hex":hex::encode(*lock)});
            }
            let bytes = scheduler
                .poll(workers, &[order], slot, 3, &dir, &dir)
                .unwrap()
                .unwrap();
            qtn_zk::threshold::decode::<ThresholdCommand>(&bytes, worker_rpc::MAX_JOB)
                .unwrap()
                .action
        };
        assert!(matches!(
            poll(&mut scheduler, &mut workers, 0, false),
            Action::BeginSigningAttempt { .. }
        ));
        let missing = scheduler.selected[..lost].to_vec();
        for i in &missing {
            workers.remove(i);
        }
        let Action::CloseThresholdAttempt { votes } = poll(&mut scheduler, &mut workers, 0, true)
        else {
            panic!("expected close");
        };
        assert_eq!(votes.len(), 9);
        assert!(missing
            .iter()
            .all(|i| !votes.contains_key(i) && scheduler.excluded.contains_key(i)));
        let Action::BeginSigningAttempt { manifest, votes } =
            poll(&mut scheduler, &mut workers, 1, false)
        else {
            panic!("expected reallocation");
        };
        assert_eq!(manifest.bundle_id, 2 * call + 1);
        assert_eq!(votes.len(), 9);
        assert!(missing.iter().all(|i| !votes.contains_key(i)));
        assert!(matches!(
            poll(&mut scheduler, &mut workers, 1, true),
            Action::DeliverSigningReceipt { .. }
        ));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotating_live_holders_and_peer_report_quorum() {
    let holders: Vec<_> = (1..=13).collect();
    let ids = select_holders(&holders, 9, (1..=13).rev(), 143, 0).unwrap();
    assert_eq!(ids, (1..=9).collect::<Vec<_>>());
    assert_eq!(
        select_holders(&holders, 9, 1..=13, 143, 1).unwrap(),
        (2..=10).collect::<Vec<_>>()
    );
    let job = |step| Job::Signing {
        step,
        call_id: 143,
        decision: Id::new([1; 32]),
        evidence: vec![],
    };
    let complaints: Vec<_> = (1..=5)
        .map(|node| {
            (
                node,
                Reply::Refused {
                    reason: "mpc peer [9, 9, 10]: inbound connection timeout".into(),
                },
            )
        })
        .collect();
    let mut blocked = BTreeSet::new();
    record_refusals(&ids, &job(Step::Evaluate), &complaints[..4], &mut blocked);
    assert!(blocked.is_empty());
    record_refusals(
        &ids,
        &job(Step::Release {
            votes: Votes::new(),
        }),
        &complaints,
        &mut blocked,
    );
    assert_eq!(blocked, BTreeSet::from([9]));
    blocked.clear();
    record_refusals(
        &ids,
        &job(Step::ApproveLock {
            headers: BTreeMap::new(),
            ready: BTreeMap::new(),
        }),
        &complaints[..1],
        &mut blocked,
    );
    assert_eq!(blocked, BTreeSet::from([1]));
}

// The driver gets real CBOR replies on private mailboxes. Only the L1
// finalization and the successful retry's MPC result are simulated.
#[cfg(all(test, unix))]
fn exercise_fault_retry(
    dir: &Path,
    plan: &IssuerJob,
    lock: Option<Id>,
    mut faults: BTreeMap<u32, Reply>,
    absent: u32,
) {
    let mut workers: Workers = (1..=13)
        .map(|i| (i, scripted_worker(i, faults.remove(&i))))
        .collect();
    let mut scheduler = Scheduler::default();
    let mut poll = |attempt: u64, phase: Option<Id>| {
        let mut current: IssuerJob =
            qtn_zk::threshold::decode(&cbor2::to_canonical_vec(plan).unwrap(), worker_rpc::MAX_JOB)
                .unwrap();
        current.manifest.bundle_id += attempt;
        let mut order = json!({"kind":"x509_sign", "key_slot":2,"issuer_threshold":9,"call_id":143,
            "next_attempt":attempt+u64::from(phase.is_some()),"expires_at_height":100,"attempt_deadline":50});
        if let Some(key) = phase {
            order["signing_batch"] = json!({"bundle_id":current.manifest.bundle_id, "batch":0, "context_hex":hex::encode([83;32])});
            if key != Id::new([0; 32]) {
                order["signing_batch"]["lock_hex"] = json!(hex::encode(*key));
            }
        }
        std::fs::write(
            dir.join(format!("143-{attempt}.cbor")),
            cbor2::to_canonical_vec(&current).unwrap(),
        )
        .unwrap();
        let bytes = scheduler
            .poll(&mut workers, &[order], ThresholdKeySlot::Ica, 3, dir, dir)
            .unwrap()
            .unwrap();
        let command: ThresholdCommand =
            qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB).unwrap();
        assert_eq!(workers.len(), 13);
        if phase.is_some() && attempt == 0 {
            assert_eq!(
                scheduler.excluded.keys().copied().collect::<Vec<_>>(),
                [absent]
            );
        }
        command.action
    };
    assert!(matches!(poll(0, None), Action::BeginSigningAttempt { .. }));
    assert!(matches!(
        poll(0, Some(lock.unwrap_or(Id::new([0; 32])))),
        Action::CloseThresholdAttempt { .. }
    ));
    let Action::BeginSigningAttempt { votes, manifest } = poll(1, None) else {
        panic!("no replacement")
    };
    assert_eq!(manifest.bundle_id, plan.manifest.bundle_id + 1);
    assert_eq!(votes.len(), 9);
    assert!(!votes.contains_key(&absent) && votes.contains_key(&10));
    assert!(matches!(
        poll(1, Some(Id::new([76; 32]))),
        Action::DeliverSigningReceipt { .. }
    ));
}

#[cfg(all(test, unix))]
fn fault_plan(nonces: qtn_core::threshold::Headers) -> IssuerJob {
    let id = Id::new([2; 32]);
    let leaves = (0..16)
        .map(|slot| SlotLeaf {
            slot,
            w1: serde_bytes::ByteArray::new([1; 768]),
            nonces: nonces.clone(),
        })
        .collect::<Vec<_>>();
    IssuerJob {
        authorization_id: id,
        manifest: qtn_core::threshold::Manifest {
            bundle_id: 11,
            holders: (1..=13).collect(),
            width: 1,
            slots_root: SlotLeaf::tree(&leaves).unwrap().root(),
            bind_transcript_root: id,
            prep_id: id,
        },
        leaves,
        evidence: vec![],
        revocations: vec![],
    }
}

#[cfg(unix)]
#[test]
fn issuer_falls_back_to_earliest_cooling_holder_when_spares_are_unavailable() {
    let dir = std::env::temp_dir().join(format!(
        "qtn-cooldown-fallback-{}-{}",
        std::process::id(),
        qtn_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let mut workers: Workers = (1..=9).map(|i| (i, scripted_worker(i, None))).collect();
    let mut plan = fault_plan(BTreeMap::new());
    plan.manifest.holders = (1..=9).collect();
    std::fs::write(
        dir.join("143-0.cbor"),
        cbor2::to_canonical_vec(&plan).unwrap(),
    )
    .unwrap();
    let order = json!({
        "kind": "x509_sign",
        "key_slot": 2,
        "issuer_threshold": 9,
        "call_id": 143,
        "next_attempt": 0,
        "expires_at_height": 100,
        "attempt_deadline": 50
    });
    let mut scheduler = Scheduler::default();
    scheduler
        .excluded
        .insert(5, Instant::now() + Duration::from_secs(20));
    let bytes = scheduler
        .poll(&mut workers, &[order], ThresholdKeySlot::Ica, 3, &dir, &dir)
        .unwrap()
        .unwrap();
    let cmd: ThresholdCommand = qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB).unwrap();
    assert!(matches!(cmd.action, Action::BeginSigningAttempt { votes, .. } if votes.len() == 9));
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn prepare_refusal_only_excludes_missing_listener() {
    let dir = std::env::temp_dir().join(format!(
        "qtn-missing-{}-{}",
        std::process::id(),
        qtn_core::clock::unix_now_ms()
    ));
    std::fs::create_dir(&dir).unwrap();
    let faults = (1..=9)
        .map(|node| {
            let reason = match node {
                5 => "missing local inventory",
                1..=4 => "mpc peer [5]: inbound connection timeout",
                _ => "mpc peer 5: connection timeout",
            };
            (
                node,
                Reply::Refused {
                    reason: reason.into(),
                },
            )
        })
        .collect();
    exercise_fault_retry(&dir, &fault_plan(BTreeMap::new()), None, faults, 5);
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn carry_alarm_exonerates_eight_and_only_reports_a_signed_contradiction() {
    use qtn_core::{
        account_id::AccountId,
        committee::{CommitteeEpochState, L2SignerRegistration},
        p2p_node::sign_threshold_vote,
        ring::{compute_mu, compute_tr},
        signing_batch::SigningBatch,
        threshold::{AttemptContext, BatchContext, OrderContext, SigningAttempt, SigningDecision},
        threshold_history::{EvidenceRecord, History, Record},
    };
    use qtn_zk::threshold::{hash, Block, Opening, Position, VERSION};
    use serde_bytes::{ByteArray, ByteBuf, Bytes};
    let slot = ThresholdKeySlot::Ica;
    let key = |i: u32| MlDsa65PrivateKey::from_seed_bytes([i as u8; 32]);
    let issuer = *key(40).raw_pk_bytes();
    let mut members = BTreeMap::new();
    let mut registrations = BTreeMap::new();
    let mut transport = BTreeMap::new();
    let mut shares = BTreeMap::new();
    let mut nonces = BTreeMap::new();
    let opening = |salt: u8| Opening {
        coeffs: vec![salt as u64; 1280],
        salt: [salt; 32],
    };
    for i in 1..=13 {
        let account = AccountId::from_bytes([i as u8; 16]);
        members.insert(i, account);
        let (ek, _) = qtn_zk::ml_kem_768_keygen_from_seed([i as u8; 32], [42; 32]);
        let kem_ek = ByteBuf::from(ek.to_vec());
        transport.insert(i, kem_ek.clone());
        registrations.insert(
            account,
            L2SignerRegistration {
                account,
                auth_pk: ByteArray::new(*key(i).raw_pk_bytes()),
                kem_ek,
                endpoint_hint: String::new(),
                registered_height: 1,
                active: true,
                key_lock_until_height: 0,
            },
        );
        let pos = Position {
            slot: slot.tag_byte(),
            epoch: 1,
            bundle: 11,
            sender: i,
        };
        shares.insert(
            i,
            Id::new(pos.commit(Block::Secret, &opening(i as u8)).unwrap()),
        );
        nonces.insert(
            i,
            Id::new(pos.commit(Block::Nonce(0), &opening(i as u8 + 13)).unwrap()),
        );
    }
    let plan = fault_plan(nonces);
    let state = CommitteeEpochState {
        key_slot: slot,
        epoch: 1,
        threshold: 9,
        public_key_bytes: issuer.to_vec().into(),
        members,
        share_commitments: shares.clone(),
        pending_reshare: None,
        pair_versions: BTreeMap::new(),
        pairwise_seed_commitments: BTreeMap::new(),
        transport_keys: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    };
    let committee = Record::committee(2, &state, &registrations).unwrap();
    let batch = BatchContext {
        attempt: AttemptContext {
            order: OrderContext {
                version: VERSION,
                chain_id: "test".into(),
                key_slot: slot,
                key_id: Id::new(hash("IssuerKey", &Bytes::new(&issuer)).unwrap()),
                call_id: 143,
                enqueued_height: 1,
                expires_at_height: 100,
                request_digest: plan.authorization_id,
            },
            exec_epoch: 1,
            roster_root: committee.id,
            attempt: 0,
            authorization_id: plan.authorization_id,
            policy_version: VERSION,
        },
        bundle_id: 11,
        manifest_root: plan.manifest.slots_root,
        batch_idx: 0,
        slot_indices: vec![0],
        mpc_material_root: plan.manifest.prep_id,
    };
    let paths = [SlotLeaf::tree(&plan.leaves).unwrap().path(0).unwrap()];
    let sender = SigningBatch {
        context: &batch,
        width: 1,
        threshold: 9,
        slots_root: plan.manifest.slots_root,
        leaves: &plan.leaves[..1],
        paths: &paths,
        issuer: &issuer,
        tbs: b"local dispute",
        ctx: b"",
        shares: &shares,
        transport: &transport,
    };
    let ids: Vec<_> = (1..=9).collect();
    let mut headers = BTreeMap::new();
    let mut responses = BTreeMap::new();
    // Only one one-slot prover runs at a time. No opening is written to disk.
    for &node in &ids {
        let sk = key(node);
        let (out, pending) = sender
            .send_deferred(
                node,
                opening(node as u8),
                vec![opening(node as u8 + 13)],
                sk.raw_sk_bytes(),
            )
            .unwrap();
        let original = sender.digest(&out.header).unwrap();
        headers.insert(node, original);
        let defense = if node == 9 {
            let mut bad = ShareDefense {
                proof: vec![1, 2, 3].into(),
                signature: ByteBuf::new(),
            };
            bad.signature = sign_threshold_vote(
                node,
                "SignAndShareDefense",
                &bad.digest(original).unwrap(),
                sk.raw_sk_bytes(),
            )
            .unwrap();
            bad
        } else {
            pending.prove(sk.raw_sk_bytes()).unwrap()
        };
        responses.insert(node, (out.header, defense));
    }
    let lock = SigningDecision {
        batch: batch.clone(),
        senders: ids.clone(),
        participants: ids.clone(),
        headers,
        ready_root: committee.id,
        previous_result_digest: committee.id,
    };
    let decision = Id::new(hash("SigningDecision", &lock).unwrap());
    let signing = SigningAttempt {
        batch,
        manifest: plan.manifest.clone(),
        senders: ids.clone(),
        participants: ids.clone(),
        lock: Some(lock),
    };
    let mu = ByteArray::new(compute_mu(&compute_tr(&issuer), b"local dispute", b""));
    let record = Record::new(
        3,
        EvidenceRecord::Batch {
            signing: signing.clone(),
            roster: committee.id,
            mu,
        },
    )
    .unwrap();
    let anchor = record.id;
    let encoded = cbor2::to_canonical_vec(&BTreeMap::from([
        (committee.id, committee),
        (anchor, record),
    ]))
    .unwrap();
    let history: History = qtn_zk::threshold::decode(&encoded, worker_rpc::MAX_JOB).unwrap();
    let ctx = DefenseContext {
        signing,
        mu,
        shares,
    };
    for variant in 0..3 {
        let dir = std::env::temp_dir().join(format!(
            "qtn-defenses-{}-{variant}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let faults = ids
            .iter()
            .map(|&node| {
                let mut response = Some(responses[&node].clone());
                let mut context = Box::new(ctx.clone());
                if node == 9 {
                    // The odd worker cannot overwrite the eight matching contexts.
                    context.mu = ByteArray::new([0; 64]);
                    match variant {
                        0 => response = None,
                        1 => response.as_mut().unwrap().1.signature[0] ^= 1,
                        _ => {}
                    }
                }
                // Missing proof and independently signed broadcast conflicts
                // may occur in the same round. Keep both observations.
                let mut frames = Vec::new();
                if variant == 0 && (node == 1 || node == 9) {
                    let mut frame = BroadcastFrame {
                        decision,
                        sender: 9,
                        round: 5,
                        payload_digest: Id::new([node as u8; 32]),
                        signature: ByteBuf::new(),
                    };
                    frame.signature = sign_threshold_vote(
                        9,
                        "SigningBroadcast",
                        &frame.digest().unwrap(),
                        key(9).raw_sk_bytes(),
                    )
                    .unwrap();
                    frames.push(frame);
                }
                let reply = Reply::MpcFault {
                    anchor,
                    frames,
                    response,
                    context,
                    peer_error: None,
                };
                let raw = cbor2::to_canonical_vec(&reply).unwrap();
                (
                    node,
                    qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap(),
                )
            })
            .collect();
        exercise_fault_retry(&dir, &plan, Some(decision), faults, 9);
        if variant == 0 {
            let path = dir.join(format!("equivocation-{}-9-5.cbor", hex::encode(*anchor)));
            let verdict =
                FraudEvidence::verify("test", 4, &history, &std::fs::read(path).unwrap()).unwrap();
            assert_eq!(verdict.culprit, state.members[&9]);
        }
        let reports: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("defense-"))
            .collect();
        assert_eq!(reports.len(), usize::from(variant == 2));
        if variant == 2 {
            let bytes = std::fs::read(reports[0].path()).unwrap();
            let verdict = FraudEvidence::verify("test", 4, &history, &bytes).unwrap();
            assert_eq!(verdict.culprit, state.members[&9]);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
