//! Single accepted candidate, in memory. The driver, approvals and ledger
//! are outside the meter. Count payload and broadcast signatures separately.

use super::*;
use qtn_core::{
    committee::ThresholdKeySlot,
    dkg::{run_distributed_keygen_for_ids, PqKeyTranscript},
    p2p_node::sign_threshold_vote,
    shamir::{lagrange_coefficients, share_poly_vec},
    signer::release_gate_accepts,
    threshold::{AttemptContext, BatchContext, Id, OrderContext, SigningDecision, Votes},
};
use qtn_mpc::active::signing::{check_batch, release_winner};
use qtn_zk::threshold::{hash, VERSION};
use std::sync::{Arc, Mutex};

const MESSAGE: &[u8] = b"public single-candidate traffic fixture";

#[derive(Clone, Copy, Default)]
struct Count {
    rounds: usize,
    payload: usize,
    signatures: usize,
}

struct Probe {
    link: Meter,
    count: Arc<Mutex<Count>>,
}

impl MpcTransport for Probe {
    fn exchange(&mut self, out: Vec<Packet>) -> Result<Vec<Packet>, String> {
        {
            let mut count = self.count.lock().unwrap();
            count.rounds += 1;
            for p in out.iter().filter(|p| p.sender != p.receiver) {
                count.payload += p.payload.len();
                count.signatures += p.signature.len();
            }
        }
        self.link.exchange(out)
    }
}

fn report(t: usize, phase: &str, counts: &[Arc<Mutex<Count>>]) {
    let rows: Vec<_> = counts
        .iter()
        .map(|c| std::mem::take(&mut *c.lock().unwrap()))
        .collect();
    let rounds = rows[0].rounds;
    assert!(rows.iter().all(|r| r.rounds == rounds));
    let payload: usize = rows.iter().map(|r| r.payload).sum();
    let signatures: usize = rows.iter().map(|r| r.signatures).sum();
    let max = rows.iter().map(|r| r.payload + r.signatures).max().unwrap();
    eprintln!("traffic parties={t} phase={phase} rounds={rounds} payload={payload} signatures={signatures} max_sender={max}");
}

// Public synthetic data only. Select a valid signature before measuring
// the successful path. Never feed these values into a real signer or vault.
fn fixture(
    t: usize,
    n: usize,
    slot: ThresholdKeySlot,
) -> (
    PqKeyTranscript,
    [u8; W1_BYTES],
    BTreeMap<u32, [Poly; L]>,
    [u8; SIG_BYTES],
) {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5443_0000 + t as u64);
    let (tr, replicas) = run_distributed_keygen_for_ids(
        "study",
        slot.tag_byte(),
        t,
        &(1..=n as u32).collect::<Vec<_>>(),
        &mut rng,
    )
    .unwrap();
    let ids: Vec<_> = (1..=t as u32).collect();
    let weights = lagrange_coefficients(&ids);
    for _ in 0..128 {
        let y = uniform::<L>(&mut rng, 1 - GAMMA1, GAMMA1);
        let w = Zeroizing::new(mat_vec_mul(&tr.a_hat, &y));
        let high = w1_encode(&high_bits_vec(&w));
        let digest = compute_c_tilde(&compute_mu(&tr.tr, MESSAGE, b""), &high);
        let c = sample_in_ball(&digest);
        let z = Zeroizing::new(from_fn(|j| {
            ids.iter().fold(y[j], |a, i| {
                a.add(&poly_mul(&c, &replicas[i].s1_share[j]).scale(weights[i]))
            })
        }));
        if vec_inf_norm(&z) >= GAMMA1 - BETA {
            continue;
        }
        let az = Zeroizing::new(mat_vec_mul(&tr.a_hat, &z));
        let r = Zeroizing::new(from_fn(|j| az[j].sub(&poly_mul(&c, &tr.t_full[j]))));
        let low = Zeroizing::new(low_bits_centered_vec(&r));
        if vec_inf_norm(&low) >= GAMMA2 - BETA {
            continue;
        }
        let ct0: [Poly; K] = from_fn(|j| poly_mul(&c, &tr.t0[j]));
        let v = Zeroizing::new(from_fn(|j| r[j].add(&ct0[j])));
        let (hint, weight) = make_hint_vec(&from_fn(|i| Poly::ZERO.sub(&ct0[i])), &v);
        if vec_inf_norm(&ct0) >= GAMMA2 || weight > OMEGA {
            continue;
        }
        let sig = sig_encode(&digest, &z, &hint);
        assert!(release_gate_accepts(&tr, MESSAGE, b"", &sig));
        return (
            tr,
            high,
            share_poly_vec(&z, t.div_ceil(2), t, &mut rng),
            sig,
        );
    }
    panic!("no accepting public test candidate");
}

#[test]
#[ignore = "paper: isolated single-slot communication measurement"]
fn accepted_slot_traffic() {
    measure_traffic();
}

#[test]
#[ignore = "paper: serial in-process timing samples"]
fn timing_samples() {
    for sample in 1..=5 {
        eprintln!("sample={sample}");
        measure_traffic();
        if sample <= 3 {
            for t in [9, 11] {
                prepare_inventory(t, 4);
            }
        }
    }
}

fn decision(
    tr: &PqKeyTranscript,
    slot: ThresholdKeySlot,
    ids: &[u32],
    material: [u8; 32],
    slots: usize,
) -> SigningDecision {
    let marker = Id::new([7; 32]);
    SigningDecision {
        batch: BatchContext {
            attempt: AttemptContext {
                order: OrderContext {
                    version: VERSION,
                    chain_id: "study".into(),
                    key_slot: slot,
                    key_id: Id::new(
                        hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes)).unwrap(),
                    ),
                    call_id: 1,
                    enqueued_height: 1,
                    expires_at_height: 151,
                    request_digest: marker,
                },
                exec_epoch: 1,
                roster_root: marker,
                attempt: 0,
                authorization_id: marker,
                policy_version: VERSION,
            },
            bundle_id: 1,
            manifest_root: marker,
            batch_idx: 0,
            slot_indices: (0..slots as u8).collect(),
            mpc_material_root: Id::new(material),
        },
        senders: ids.to_vec(),
        participants: ids.to_vec(),
        headers: BTreeMap::new(),
        ready_root: marker,
        previous_result_digest: marker,
    }
}

fn measure_traffic() {
    for (t, n, slot) in [
        (9, 13, ThresholdKeySlot::Ica),
        (11, 16, ThresholdKeySlot::Root),
    ] {
        let (tr, high, mut shares, reference) = fixture(t, n, slot);
        let ids: Vec<_> = (1..=t as u32).collect();
        let material = [t as u8; 32];
        let decision = decision(&tr, slot, &ids, material, 1);
        let session = hash("SigningDecision", &decision).unwrap();
        let mut keys = BTreeMap::new();
        let mut secrets = Vec::new();
        for &id in &ids {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
            keys.insert(id, pk.into_bytes());
            secrets.push(Zeroizing::new(sk.into_bytes()));
        }
        let counts: Vec<_> = (0..t)
            .map(|_| Arc::new(Mutex::new(Count::default())))
            .collect();
        let f = (t - 1) / 2;
        // Separate stages with joins so that no traffic is attributed to the next phase.
        std::thread::scope(|scope| {
            let start = Instant::now();
            let jobs: Vec<_> = local_meters(t)
                .into_iter()
                .zip(&secrets)
                .enumerate()
                .map(|(i, (io, sk))| {
                    let io = Probe {
                        link: io,
                        count: counts[i].clone(),
                    };
                    let p =
                        LocalMpcParticipant::new(ids[i], f, material, keys.clone(), sk.clone(), io)
                            .unwrap();
                    scope.spawn(move || Prepared::make_with_transport(p, 1).unwrap())
                })
                .collect();
            let preps: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            let prep_us = start.elapsed().as_micros();
            assert!(preps.windows(2).all(|p| p[0].0.root() == p[1].0.root()));
            report(t, "prepare", &counts);
            let online = Instant::now();
            let jobs: Vec<_> = preps
                .into_iter()
                .enumerate()
                .map(|(i, (prep, io))| {
                    let mut p = LocalMpcParticipant::new(
                        ids[i],
                        f,
                        session,
                        keys.clone(),
                        secrets[i].clone(),
                        io,
                    )
                    .unwrap();
                    let d = &decision;
                    scope.spawn(move || {
                        let _log = p.record_broadcasts();
                        let inv = prep.bind(&mut p, material, d).unwrap();
                        (p, inv)
                    })
                })
                .collect();
            let bound: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            report(t, "bind", &counts);
            let jobs: Vec<_> = bound
                .into_iter()
                .map(|(mut p, mut inv)| {
                    let local = Zeroizing::new(shares.remove(&p.node_id()).unwrap());
                    let input = Zeroizing::new(vec![local
                        .iter()
                        .flat_map(|x| x.0.map(|v| v as u64))
                        .collect()]);
                    let (d, key) = (&decision, &tr);
                    scope.spawn(move || {
                        let w = check_batch(&mut p, &mut inv, d, key, MESSAGE, b"", &[high], input)
                            .unwrap()
                            .unwrap();
                        (p, inv, w)
                    })
                })
                .collect();
            let checked: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            report(t, "check", &counts);
            let votes: Votes = checked
                .iter()
                .zip(&secrets)
                .map(|((p, _, w), sk)| {
                    let id = p.node_id();
                    (
                        id,
                        sign_threshold_vote(id, "OpenWinner", &w.digest().unwrap(), sk).unwrap(),
                    )
                })
                .collect();
            let jobs: Vec<_> = checked
                .into_iter()
                .map(|(mut p, inv, w)| {
                    let (key, permit) = (&tr, votes.clone());
                    scope.spawn(move || {
                        release_winner(&mut p, inv, w, &permit, key, MESSAGE, b"", |_| Ok(()))
                            .unwrap()
                            .signature
                    })
                })
                .collect();
            for job in jobs {
                assert!(job.join().unwrap() == reference);
            }
            let online_us = online.elapsed().as_micros();
            report(t, "release", &counts);
            eprintln!("timing parties={t} prep_us={prep_us} online_us={online_us}");
        });
    }
}

// Separate, bounded differential cases. No clocks or timing counters.
// Each slot has a different synthetic nonce. Select the public pass pattern
// before sharing, then allow only the circuit to pick the winner.
#[test]
#[ignore = "paper: serial three-party batch regression"]
fn first_winner_across_waves_and_all_rejected() {
    for (case, pattern) in ["0", "01", "0000", "0011", "00000101", "0011000000000001"]
        .into_iter()
        .enumerate()
    {
        let slot = ThresholdKeySlot::Ica;
        let ids = [1, 2, 3];
        let mut rng = ChaCha20Rng::seed_from_u64(0x6590 + case as u64);
        let (tr, replicas) =
            run_distributed_keygen_for_ids("study", slot.tag_byte(), 3, &[1, 2, 3, 4], &mut rng)
                .unwrap();
        let weights = lagrange_coefficients(&ids);
        let mut highs = Vec::new();
        let mut inputs: Vec<_> = (0..3)
            .map(|_| Zeroizing::new(Vec::<Vec<u64>>::new()))
            .collect();
        let mut first = None;
        for (index, pass) in pattern.bytes().enumerate() {
            for _ in 0..128 {
                let y = uniform::<L>(&mut rng, 1 - GAMMA1, GAMMA1);
                let w = Zeroizing::new(mat_vec_mul(&tr.a_hat, &y));
                let high = w1_encode(&high_bits_vec(&w));
                let digest = compute_c_tilde(&compute_mu(&tr.tr, MESSAGE, b""), &high);
                let c = sample_in_ball(&digest);
                let z = Zeroizing::new(from_fn(|j| {
                    ids.iter().fold(y[j], |a, i| {
                        a.add(&poly_mul(&c, &replicas[i].s1_share[j]).scale(weights[i]))
                    })
                }));
                let az = Zeroizing::new(mat_vec_mul(&tr.a_hat, &z));
                let r = Zeroizing::new(from_fn(|j| az[j].sub(&poly_mul(&c, &tr.t_full[j]))));
                let ct0: [Poly; K] = from_fn(|j| poly_mul(&c, &tr.t0[j]));
                let v = Zeroizing::new(from_fn(|j| r[j].add(&ct0[j])));
                let (hint, weight) = make_hint_vec(&from_fn(|i| Poly::ZERO.sub(&ct0[i])), &v);
                let low = Zeroizing::new(low_bits_centered_vec(&r));
                let ok = vec_inf_norm(&z) < GAMMA1 - BETA
                    && vec_inf_norm(&low) < GAMMA2 - BETA
                    && vec_inf_norm(&ct0) < GAMMA2
                    && weight <= OMEGA;
                if ok != (pass == b'1') {
                    continue;
                }
                if ok && first.is_none() {
                    let sig = sig_encode(&digest, &z, &hint);
                    assert!(release_gate_accepts(&tr, MESSAGE, b"", &sig));
                    first = Some((index, sig));
                }
                highs.push(high);
                for (id, share) in share_poly_vec(&z, 2, 3, &mut rng) {
                    let share = Zeroizing::new(share);
                    inputs[id as usize - 1]
                        .push(share.iter().flat_map(|x| x.0.map(|v| v as u64)).collect());
                }
                break;
            }
            assert_eq!(highs.len(), index + 1);
        }
        let material = rng.random();
        let d = decision(&tr, slot, &ids, material, pattern.len());
        let session = hash("SigningDecision", &d).unwrap();
        let mut keys = BTreeMap::new();
        let mut secrets = Vec::new();
        for id in ids {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
            keys.insert(id, pk.into_bytes());
            secrets.push(Zeroizing::new(sk.into_bytes()));
        }
        std::thread::scope(|s| {
            let jobs: Vec<_> = local_meters(3)
                .into_iter()
                .zip(inputs)
                .enumerate()
                .map(|(i, (io, input))| {
                    let (k, sk, key, order, high) = (&keys, &secrets, &tr, &d, &highs);
                    s.spawn(move || {
                        let actor = |session, io| {
                            LocalMpcParticipant::new(
                                ids[i],
                                1,
                                session,
                                k.clone(),
                                sk[i].clone(),
                                io,
                            )
                            .unwrap()
                        };
                        let (prep, io) =
                            Prepared::make_with_transport(actor(material, io), high.len()).unwrap();
                        let mut p = actor(session, io);
                        let _log = p.record_broadcasts();
                        let mut inv = prep.bind(&mut p, material, order).unwrap();
                        let actual =
                            check_batch(&mut p, &mut inv, order, key, MESSAGE, b"", high, input)
                                .unwrap();
                        let Some((index, signature)) = first else {
                            assert!(actual.is_none());
                            return;
                        };
                        let w = actual.unwrap();
                        assert_eq!(usize::from(w.slot), index);
                        let digest = w.digest().unwrap();
                        let permits = ids
                            .into_iter()
                            .zip(sk)
                            .map(|(id, secret)| {
                                (
                                    id,
                                    sign_threshold_vote(id, "OpenWinner", &digest, secret).unwrap(),
                                )
                            })
                            .collect();
                        let mut barrier = false;
                        let out =
                            release_winner(&mut p, inv, w, &permits, key, MESSAGE, b"", |bound| {
                                assert_eq!(bound, digest);
                                barrier = true;
                                Ok(())
                            })
                            .unwrap();
                        assert!(barrier);
                        assert_eq!(out.evaluated_slots, ((index / 4 + 1) * 4).min(high.len()));
                        assert!(out.signature == signature);
                    })
                })
                .collect();
            for job in jobs {
                job.join().unwrap();
            }
        });
        eprintln!(
            "differential width={} first={:?}",
            pattern.len(),
            pattern.find('1')
        );
    }
}
