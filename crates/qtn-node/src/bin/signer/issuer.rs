//! One issuer per driver. Only the public manifest, order evidence and
//! signed results leave the worker. The local issuer owns offline provisioning.
use super::*;
use qtn_core::{
    signing_batch::SlotLeaf,
    threshold::{SigningReceipt, Votes},
    threshold_history::{BroadcastFrame, FraudEvidence, HeaderClaim, HeaderEvidence},
};
use serde_json::Value;
use std::path::Path;
use worker_rpc::{DeliveryInput, IssuerJob, SigningStep as Step};

#[derive(Default)]
pub(super) struct Scheduler {
    current: Option<(u64, u64)>,
    selected: Vec<u32>,
    excluded: BTreeMap<u32, Instant>,
    closing: bool,
    retry: Option<(PathBuf, Instant)>,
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
) -> Result<Vec<u32>, String> {
    if !(2..=qtn_core::bitsliced_mpc::MAX_SIGNING_THRESHOLD).contains(&threshold)
        || holders.len() < threshold
        || holders.len() > qtn_core::committee::MAX_COMMITTEE_MEMBERS
        || holders.first() == Some(&0)
        || holders.windows(2).any(|x| x[0] >= x[1])
    {
        return Err("invalid issuer holder set".into());
    }
    let mut selected = std::collections::BTreeSet::new();
    for id in responsive {
        if holders.binary_search(&id).is_ok() {
            selected.insert(id);
            if selected.len() == threshold {
                return Ok(selected.into_iter().collect());
            }
        }
    }
    Err("not enough live issuer holders".into())
}

fn close_quorum(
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
            self.excluded.retain(|_, until| *until > Instant::now());
            let candidates: Vec<_> = workers
                .keys()
                .filter(|i| !self.excluded.contains_key(i))
                .copied()
                .collect();
            let replies = exchange(workers, &candidates, &Job::Status)?;
            let live: Vec<_> = replies
                .into_iter()
                .filter_map(|(id, r)| {
                    matches!(r, Reply::Status { node, .. } if node == id).then_some(id)
                })
                .collect();
            for id in candidates.iter().filter(|id| !live.contains(id)) {
                self.excluded
                    .insert(*id, Instant::now() + Duration::from_secs(20));
            }
            self.selected = select_holders(&plan.manifest.holders, threshold, live.into_iter())?;
            self.closing = false;
        }
        // Never change the MPC group of a live bundle, even after a driver restart.
        // A fresh attempt receives a fresh manifest from the offline scheduler.
        let mut refused = Vec::new();
        let action = if self.closing || self.selected.len() != threshold {
            Err("lost volatile issuer state".into())
        } else {
            advance(
                workers,
                *id,
                slot,
                &plan,
                batch,
                stage,
                &self.selected,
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

/// Save public candidate evidence separately from retryable ledger commands.
/// Submission requires the reporter account's signature. Never infer guilt
/// from a missing response or from a carry alarm alone.
fn capture_faults(
    workers: &Workers,
    replies: &[(u32, Reply)],
    decision: Id,
    plan: &IssuerJob,
    slot: ThresholdKeySlot,
    batch: &Value,
    outbox: &Path,
) -> Result<(), String> {
    let mut seen = BTreeMap::<(Id, u32, u64), &BroadcastFrame>::new();
    for (node, reply) in replies {
        let Reply::MpcFault {
            anchor,
            frames,
            response,
        } = reply
        else {
            continue;
        };
        for frame in frames {
            let Some(pin) = workers.get(&frame.sender).and_then(|w| w.auth.as_ref()) else {
                continue;
            };
            if frame.decision != decision || frame.verify(pin).is_err() {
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
                    let path = outbox.join(format!(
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
        if let Some((signed, defense)) = response {
            if signed.sender != *node {
                continue;
            }
            let index = u32::try_from(batch["batch"].as_u64().ok_or("missing signing batch")?)
                .map_err(|_| "invalid signing batch")?;
            let slots =
                qtn_zk::threshold::batch_slots(slot.tag_byte(), plan.manifest.width, index)?;
            let tree = SlotLeaf::tree(&plan.leaves)?;
            let candidate = FraudEvidence::InvalidSigningDefense {
                anchor: *anchor,
                signed: signed.clone(),
                defense: defense.clone(),
                leaves: slots
                    .iter()
                    .map(|&i| plan.leaves[i as usize].clone())
                    .collect(),
                paths: slots
                    .iter()
                    .map(|&i| tree.path(i as usize))
                    .collect::<Result<_, _>>()?,
            };
            // A valid defense exonerates its signer and is rejected as fraud.
            let path = outbox.join(format!("defense-{}-{node}.cbor", hex::encode(**anchor)));
            save_driver_command(
                &path,
                &cbor2::to_canonical_vec(&candidate).map_err(|e| e.to_string())?,
            )?;
        }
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
    refused: &mut Vec<u32>,
    outbox: &Path,
) -> Result<Action, String> {
    let m = &plan.manifest;
    let mut exchange = |workers: &mut Workers, ids: &[u32], request: &Job| {
        let replies = super::exchange(workers, ids, request)?;
        for (id, reply) in &replies {
            if matches!(reply, Reply::Refused { .. }) {
                refused.push(*id);
            }
        }
        Ok::<_, String>(replies)
    };
    let job = |step| sign(call_id, plan, decision, step);
    if batch["lock_hex"].is_string() {
        let mut agreed = None;
        let mut votes = Votes::new();
        let replies = exchange(workers, ids, &job(Step::Evaluate))?;
        capture_faults(workers, &replies, decision, plan, slot, batch, outbox)?;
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
    // Prepare only once allocation is finalized. Failed preparation can then
    // be closed on chain without trying the same WAL position again.
    if !batch.is_null() {
        let mut root = None;
        for (_, r) in exchange(
            workers,
            ids,
            &Job::Prepare {
                manifest: m.clone(),
                batch: index,
                participants: ids.to_vec(),
            },
        )? {
            let Reply::Prepared { digest } = r else {
                return Err("preparation refused".into());
            };
            if *root.get_or_insert(digest) != digest {
                return Err("preparation mismatch".into());
            }
        }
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
    let mut ready = BTreeMap::new();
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
        let (node, row) = match exchange(workers, &[id], &job(step))?.pop() {
            Some((_, Reply::Ready { node, ready })) => (node, ready),
            Some((
                _,
                Reply::Complaint {
                    anchor,
                    sender,
                    original,
                    complaint,
                },
            )) => {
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
                if let Some((_, Reply::Answer { replay, defense })) =
                    exchange(workers, &[sender], &request)?.pop()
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
                        let response = FraudEvidence::InvalidSigningDefense {
                            anchor,
                            signed: h.clone(),
                            defense,
                            leaves: input.leaves,
                            paths: input.paths,
                        };
                        let path =
                            outbox.join(format!("defense-{}-{sender}.cbor", hex::encode(*anchor)));
                        save_driver_command(
                            &path,
                            &cbor2::to_canonical_vec(&response).map_err(|e| e.to_string())?,
                        )?;
                    }
                }
                return Err("signed delivery complaint".into());
            }
            _ => return Err("receiver refused".into()),
        };
        if node != id {
            return Err("wrong receiver".into());
        }
        ready.insert(id, row);
    }
    let headers = ready[&ids[0]].headers.clone();
    if ready.values().any(|r| r.headers != headers) {
        return Err("delivery coverage mismatch".into());
    }
    let votes = collect_votes(exchange(
        workers,
        ids,
        &job(Step::ApproveLock {
            headers: headers.clone(),
            ready: ready.clone(),
        }),
    )?)?;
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
        let initial = select_holders(&holders, 9, holders.iter().copied()).unwrap();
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
        let next = select_holders(&holders, 9, live).unwrap();
        assert_ne!(initial, next);
        assert!(next.iter().all(|id| *id > lost));
        assert!(next.windows(2).all(|w| w[0] < w[1]));
    }
    assert!(select_holders(&holders, 9, 6..=13).is_err());
}

#[cfg(unix)]
#[test]
fn framed_issuer_recovers_after_one_to_three_selected_pipes_exit() {
    use qtn_core::{p2p_node::sign_threshold_vote, threshold::Manifest};
    use serde_bytes::{ByteArray, ByteBuf};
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
            workers.insert(
                node,
                DriverWorker {
                    child,
                    auth,
                    requests,
                    replies,
                },
            );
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
