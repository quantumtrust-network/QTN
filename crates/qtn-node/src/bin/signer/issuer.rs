//! One issuer per driver. Only the public manifest, order evidence and
//! signed results leave the worker. The local issuer owns offline provisioning.
use super::*;
use qtn_core::{
    signing_batch::SlotLeaf,
    threshold::{SigningReceipt, Votes},
};
use serde_json::Value;
use std::path::Path;
use worker_rpc::{DeliveryInput, IssuerJob, SigningStep as Step};

#[derive(Default)]
pub(super) struct Scheduler {
    current: Option<(u64, u64)>,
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
            exchange(workers, &all, &Job::Discard)?;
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
        let ids = &plan.manifest.holders;
        if !(2..=qtn_core::bitsliced_mpc::MAX_SIGNING_THRESHOLD).contains(&ids.len())
            || ord["issuer_threshold"].as_u64() != Some(ids.len() as u64)
            || ids.windows(2).any(|w| w[0] >= w[1])
            || ids.iter().any(|i| !workers.contains_key(i))
        {
            return Err("issuer job needs the exact ordered signing quorum".into());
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
        let action = advance(workers, *id, slot, &plan, batch, stage);
        let action = match action {
            Ok(action) => action,
            Err(e) => {
                // Volatile inbox and masked values cannot be replayed after
                // a restart. Retire this attempt and wait for fresh material.
                eprintln!("[driver] issuer call={id} failed: {e}");
                exchange(workers, ids, &Job::Discard)?;
                self.current = None;
                if batch.is_null() {
                    return Ok(None);
                }
                let votes = collect_votes(exchange(
                    workers,
                    ids,
                    &sign(*id, &plan, digest(&batch["context_hex"])?, Step::Close),
                )?)?;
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

fn advance(
    workers: &mut Workers,
    call_id: u64,
    slot: ThresholdKeySlot,
    plan: &IssuerJob,
    batch: &Value,
    decision: Id,
) -> Result<Action, String> {
    let m = &plan.manifest;
    let ids = &m.holders;
    let job = |step| sign(call_id, plan, decision, step);
    if batch["lock_hex"].is_string() {
        let mut agreed = None;
        let mut votes = Votes::new();
        for (id, reply) in exchange(workers, ids, &job(Step::Evaluate))? {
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
    if batch.is_null() || index > 0 {
        let mut root = None;
        for (_, r) in exchange(
            workers,
            ids,
            &Job::Prepare {
                manifest: m.clone(),
                batch: index,
                participants: ids.clone(),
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
        let Some((_, Reply::Ready { node, ready: row })) =
            exchange(workers, &[id], &job(step))?.pop()
        else {
            return Err("receiver refused".into());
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
