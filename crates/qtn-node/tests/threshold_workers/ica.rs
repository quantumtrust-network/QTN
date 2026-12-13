//! Dedicated-host fixture only. The deliberately known nonces below reveal
//! information about this disposable key. Never import them into a real vault.
use super::*;
use qtn_core::{
    chain_kernel::QueuedThresholdSyscall as Call,
    committee::mldsa_share_to_u64,
    dkg::run_distributed_keygen,
    ring::{compute_mu, compute_tr, Q, W1_BYTES},
    signing_batch::SlotLeaf,
    threshold::{Manifest, Roster, SigningReceipt},
    threshold_history::{EvidenceRecord, Record},
};
use qtn_node::{
    ceremony_net::{Peer, StoredKey},
    worker_rpc::{DeliveryInput, SigningStep as Step},
};
use qtn_zk::threshold::{Block, Opening, Position};

pub(super) struct Fixture {
    pub(super) transcript: Id,
    manifest: Manifest,
    leaves: Vec<SlotLeaf>,
    state: CommitteeEpochState,
    regs: BTreeMap<AccountId, L2SignerRegistration>,
    complainant: Key,
}

// Match the encrypted committee-internal payload, without exporting any
// constructor for injecting a synthetic transcript into the production worker.
#[derive(cbor2::Cbor)]
struct LocalKey {
    #[cbor(key = 1)]
    chain: String,
    #[cbor(key = 2)]
    key_id: Id,
    #[cbor(key = 3)]
    transcript_root: Id,
    #[cbor(key = 4)]
    roster: BTreeMap<u32, Id>,
    #[cbor(key = 5)]
    rho: Id,
    #[cbor(key = 6)]
    full: Vec<u32>,
    #[cbor(key = 7)]
    output: Id,
}

impl Drop for LocalKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.full.zeroize();
    }
}

pub(super) fn install(
    dir: &Path,
    pass: &[String],
    chain: &mut QuantumTrustChain,
    keys: &mut BTreeMap<(Slot, u32), Key>,
) -> Fixture {
    let mut rng = os_seeded_rng();
    let (tr, replicas) = run_distributed_keygen("ica-fixture", 9, 13, &mut rng);
    let key_id = Id::new(hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes)).unwrap());
    let mut state = CommitteeEpochState {
        key_slot: Slot::Ica,
        epoch: 1,
        threshold: 9,
        public_key_bytes: tr.pk_bytes.to_vec().into(),
        members: BTreeMap::new(),
        share_commitments: BTreeMap::new(),
        pending_reshare: None,
        transport_keys: BTreeMap::new(),
        pair_versions: BTreeMap::new(),
        pairwise_seed_commitments: BTreeMap::new(),
        active_signing_disputes: BTreeMap::new(),
    };
    let sockets: Vec<_> = (0..13)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut peers = BTreeMap::new();
    let mut roster = BTreeMap::new();
    let mut vaults = Vec::new();
    let mut leaves: Vec<_> = (0..18u8)
        .map(|slot| SlotLeaf {
            slot,
            w1: ByteArray::new([0; W1_BYTES]),
            nonces: BTreeMap::new(),
        })
        .collect();
    for (i, socket) in (1..=13u32).zip(sockets.iter()) {
        let data = SignerVaultData::generate_fresh(
            i,
            Slot::Ica,
            1,
            mldsa_share_to_u64(&replicas[&i].s1_share),
            vec![],
            BTreeMap::new(),
        );
        let k = Key::from_seed_bytes(*data.auth_sk_seed);
        let a = account(chain, &k);
        chain.accounts.get_mut(&a).unwrap().is_l2_signer = true;
        let peer = Peer {
            auth: Pk::new(*k.raw_pk_bytes()),
            transport: data.kem_ek.clone(),
            addr: socket.local_addr().unwrap().to_string(),
        };
        chain.l2_signers.insert(
            a,
            L2SignerRegistration {
                account: a,
                auth_pk: peer.auth,
                kem_ek: peer.transport.clone(),
                endpoint_hint: format!("ica-{i}"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        state.members.insert(i, a);
        state.share_commitments.insert(
            i,
            Id::new(
                qtn_core::committee::compute_mldsa_share_commitment(
                    Slot::Ica,
                    1,
                    i,
                    &replicas[&i].s1_share,
                    &data.share_salt,
                )
                .unwrap(),
            ),
        );
        roster.insert(
            i,
            Id::new(hash("OfflinePeer", &(i, &peer.auth, &peer.transport)).unwrap()),
        );
        peers.insert(i, peer);
        keys.insert((Slot::Ica, i), k);
        if i <= 9 {
            let pos = Position {
                slot: 2,
                epoch: 1,
                bundle: 1,
                sender: i,
            };
            let mut openings = Vec::new();
            for leaf in &mut leaves {
                // A huge response at slot zero forces private rejection.
                // The next slot has the deterministic accepting test nonce.
                let mut o = Opening {
                    coeffs: vec![0; 1280],
                    salt: rng.random(),
                };
                if leaf.slot == 0 {
                    o.coeffs[0] = Q as u64 / 2;
                }
                leaf.nonces
                    .insert(i, Id::new(pos.commit(Block::Nonce(leaf.slot), &o).unwrap()));
                openings.push(o);
            }
            vaults.push((data, openings));
        }
    }
    let transcript = Id::new(rng.random());
    let manifest = Manifest {
        bundle_id: 1,
        holders: (1..=9).collect(),
        width: 1,
        slots_root: SlotLeaf::tree(&leaves).unwrap().root(),
        bind_transcript_root: transcript,
        prep_id: Id::new(rng.random()),
    };
    let local = LocalKey {
        chain: CHAIN.into(),
        key_id,
        transcript_root: transcript,
        roster,
        rho: Id::new(tr.rho),
        full: tr
            .t_full
            .iter()
            .flat_map(|p| p.0.map(|v| v as u32))
            .collect(),
        output: Id::new(
            hash(
                "CommitteeKeys",
                &(
                    &state.public_key_bytes,
                    &state.share_commitments,
                    &state.pairwise_seed_commitments,
                ),
            )
            .unwrap(),
        ),
    };
    let local = Zeroizing::new(bytes(&local));
    for (mut data, openings) in vaults {
        let i = data.node_id;
        data.offline = Some(decode::<StoredKey>(&local, 128 * 1024).unwrap());
        let password = Zeroizing::new(pass[i as usize - 1].as_bytes().to_vec());
        let cfg = cw::Config::default().with_storage_directory(dir.join(format!("s{i}")));
        let m = manifest.clone();
        let rows = leaves.clone();
        cw::Runner::new(cfg).start(|ctx| async move {
            let mut v =
                IsolatedSignerVault::create(ctx.child("vault"), "qtn-signer", data, &password)
                    .await
                    .unwrap();
            v.stage_nonce_bundle(*key_id, &m, &rows, openings)
                .await
                .unwrap();
        });
    }
    std::fs::write(dir.join("peers.cbor"), bytes(&peers)).unwrap();
    chain.ica_ski = qtn_core::x509::compute_ski_20(&tr.pk_bytes);
    chain.ica_transcript = tr;
    chain.bootstrap_committee_epoch(state.clone()).unwrap();
    Fixture {
        manifest,
        leaves,
        transcript,
        state,
        regs: chain.l2_signers.clone(),
        complainant: Key::from_seed_bytes(*keys[&(Slot::Ica, 2)].seed_bytes()),
    }
}

fn step(decision: Id, step: Step) -> Job {
    Job::Signing {
        call_id: 1,
        decision,
        evidence: vec![],
        step,
    }
}

fn pending(
    rpc: &[String],
    accept: impl Fn(&qtn_core::threshold::PendingSyscallEntry) -> bool,
) -> Call {
    wait(|| {
        let mut result = None;
        for addr in rpc {
            let DecodedStateEntry::PendingSyscall(call) = current(addr, 1)? else {
                panic!("unexpected terminal result")
            };
            if !accept(call.execution()?)
                || result
                    .as_ref()
                    .is_some_and(|prior| bytes(prior) != bytes(&call))
            {
                return None;
            }
            result = Some(call);
        }
        result
    })
}

fn successful(r: Reply) -> Reply {
    if let Reply::Refused { reason } = r {
        panic!("worker refused: {reason}");
    }
    r
}

pub(super) fn exercise(
    f: Fixture,
    workers: &mut [ChildProcess],
    rpc: &[String],
    mut grant: TestGrant,
) {
    let m = &f.manifest;
    for batch in 0..2 {
        let mut root = None;
        let job = Job::Prepare {
            manifest: m.clone(),
            batch,
            participants: m.holders.clone(),
        };
        for r in run(workers, &job) {
            let Reply::Prepared { digest } = successful(r) else {
                panic!("missing inventory")
            };
            assert_eq!(*root.get_or_insert(digest), digest);
        }
    }
    grant.votes = votes(
        workers,
        &Job::ApproveTest {
            grant: grant.clone(),
        },
    );
    submit(
        rpc,
        "/rpc/threshold",
        &Command {
            call_id: 0,
            action: Action::AuthorizeCommitteeSelfTest { grant },
        },
    );
    let advance = |action| submit(rpc, "/rpc/threshold", &Command { call_id: 1, action });
    let call = pending(rpc, |e| e.current().is_none());
    let roster = Roster {
        state: &f.state,
        registrations: &f.regs,
    };
    let a = call.execution().unwrap().authorization(&roster, m).unwrap();
    let permits = votes(
        workers,
        &step(
            a.authorization_id,
            Step::Allocate {
                manifest: m.clone(),
            },
        ),
    );
    advance(Action::BeginSigningAttempt {
        manifest: m.clone(),
        votes: permits,
    });
    let tree = SlotLeaf::tree(&f.leaves).unwrap();
    let mut complaint = None;
    for batch in 0..2 {
        let call = pending(rpc, |e| {
            e.signing
                .as_ref()
                .is_some_and(|s| s.batch.batch_idx == batch && s.lock.is_none())
        });
        let s = call.execution().unwrap().signing.as_ref().unwrap();
        let context = Id::new(hash("BatchContext", &s.batch).unwrap());
        let input = || DeliveryInput {
            leaves: vec![f.leaves[batch as usize].clone()],
            paths: vec![tree.path(batch as usize).unwrap()],
            revocations: vec![],
        };
        let out = run(workers, &step(context, Step::Send { input: input() }))
            .into_iter()
            .map(|r| {
                let Reply::Outbox { header, deliveries } = successful(r) else {
                    panic!("missing delivery")
                };
                (header, deliveries)
            })
            .collect::<Vec<_>>();
        let ready = thread::scope(|scope| {
            let out = &out;
            let jobs = workers
                .iter_mut()
                .enumerate()
                .map(|(i, w)| {
                    let input = input();
                    scope.spawn(move || {
                        let messages = out.iter().map(|(h, d)| (h.clone(), d[i].clone())).collect();
                        let job = step(context, Step::Receive { input, messages });
                        let Reply::Ready { node, ready } = successful(request(w, &job)) else {
                            panic!("missing readiness")
                        };
                        assert_eq!(node, i as u32 + 1);
                        (node, ready)
                    })
                })
                .collect::<Vec<_>>();
            jobs.into_iter()
                .map(|j| j.join().unwrap())
                .collect::<BTreeMap<_, _>>()
        });
        let headers = ready[&1].headers.clone();
        assert!(ready.values().all(|r| r.headers == headers));
        if batch == 0 {
            // Retain an authenticated complaint until after the second
            // batch and final receipt. The witness stays at its original batch anchor.
            let roster = Record::committee(1, &f.state, &f.regs).unwrap().id;
            let Call::ThresholdX509Sign { tbs_der, .. } = &call else {
                panic!("wrong call")
            };
            let pk = f.state.public_key_bytes.as_slice().try_into().unwrap();
            let mu = ByteArray::new(compute_mu(&compute_tr(pk), tbs_der, call.signing_context()));
            let anchor = Record::new(
                1,
                EvidenceRecord::Batch {
                    signing: s.clone(),
                    roster,
                    mu,
                },
            )
            .unwrap()
            .id;
            let header = headers[&1];
            let delivery = out[0].1[1].clone();
            let msg = hash(
                "CiphertextDoesNotOpen",
                &(header, 2u32, &delivery.ciphertext),
            )
            .unwrap();
            let sig = sign_threshold_vote(
                2,
                "CiphertextDoesNotOpen",
                &msg,
                f.complainant.raw_sk_bytes(),
            )
            .unwrap();
            complaint = Some(step(
                anchor,
                Step::Answer {
                    header,
                    delivery,
                    complaint: sig,
                },
            ));
        }
        let signatures = votes(
            workers,
            &step(
                context,
                Step::ApproveLock {
                    headers: headers.clone(),
                    ready: ready.clone(),
                },
            ),
        );
        advance(Action::LockSigningBatch {
            headers,
            ready,
            votes: signatures,
        });
        let locked = pending(rpc, |e| {
            e.signing
                .as_ref()
                .is_some_and(|s| s.batch.batch_idx == batch && s.lock.is_some())
        });
        let lock = locked
            .execution()
            .unwrap()
            .signing
            .as_ref()
            .unwrap()
            .lock
            .as_ref()
            .unwrap();
        let id = Id::new(hash("SigningDecision", lock).unwrap());
        let mut checks = None;
        let mut signatures = Votes::new();
        for reply in run(workers, &step(id, Step::Evaluate)) {
            let Reply::Evaluated {
                node,
                slot,
                checks_root,
                signature,
            } = successful(reply)
            else {
                panic!("missing check")
            };
            assert_eq!(slot, (batch == 1).then_some(1));
            assert_eq!(*checks.get_or_insert(checks_root), checks_root);
            assert!(signatures.insert(node, signature).is_none());
        }
        let checks_root = checks.unwrap();
        if batch == 0 {
            advance(Action::RecordBatchRejection {
                checks_root,
                votes: signatures,
            });
            continue;
        }
        // Invalid coordinator input must leave the checked winner available.
        assert!(matches!(
            request(
                &mut workers[0],
                &step(
                    id,
                    Step::Release {
                        votes: Votes::new()
                    }
                )
            ),
            Reply::Refused { .. }
        ));
        let mut release_ack = Votes::new();
        let mut result = None;
        for reply in run(
            workers,
            &step(
                id,
                Step::Release {
                    votes: signatures.clone(),
                },
            ),
        ) {
            let Reply::Released {
                node,
                signature,
                ack,
            } = successful(reply)
            else {
                panic!("missing released signature")
            };
            assert_eq!(result.get_or_insert_with(|| signature.clone()), &signature);
            assert!(release_ack.insert(node, ack).is_none());
        }
        advance(Action::DeliverSigningReceipt {
            signing: SigningReceipt {
                slot: 1,
                signature: result.unwrap(),
                checks_root,
                open_winner: signatures,
                release_ack,
            },
        });
    }
    wait(|| {
        rpc.iter()
            .all(|addr| {
                matches!(
                    current(addr, 1),
                    Some(DecodedStateEntry::CompletedReceipt(
                        Receipt::CommitteeTestPassed { .. }
                    ))
                )
            })
            .then_some(())
    });
    assert!(matches!(
        successful(request(&mut workers[0], &complaint.unwrap())),
        Reply::Answer { .. }
    ));
    assert!(matches!(
        successful(request(&mut workers[0], &Job::Sweep)),
        Reply::Status { .. }
    ));
}
