//! Opt-in measurements for the threshold signing paper. Public, disposable
//! fixtures only. No network, vault, long-term keys, or production inputs.

use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes, Verifier},
};
use qtn_core::{
    bitsliced_mpc::{build_bucket_shifts_and_limits, build_envelope_shifts_and_limits},
    ring::*,
};
use qtn_mpc::active::{signing::Prepared, LocalMpcParticipant, MpcTransport, Packet};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::{
    array::from_fn,
    collections::BTreeMap,
    sync::mpsc::{channel, Receiver, Sender},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[path = "signing_study/traffic.rs"]
mod traffic;

#[path = "signing_study/residual.rs"]
mod residual;

// Check the public interval parameters against the scalar definition. This
// deliberately does not claim to execute the secret-shared Boolean gates.
#[test]
#[ignore = "paper: exhaustive scalar sweep"]
fn public_intervals() {
    let expected: [Poly; K] = from_fn(|_| Poly(from_fn(|j| (j % 16) as i32)));
    let (shift, len) = build_bucket_shifts_and_limits(&expected);
    let (env, width) = build_envelope_shifts_and_limits(&expected);
    for x in 0..Q {
        let (hi, lo) = decompose(x);
        let z_bound = GAMMA1 - BETA;
        assert_eq!(
            (x + z_bound - 1) % Q < 2 * z_bound - 1,
            x.min(Q - x) < z_bound
        );
        for i in 0..16 {
            let h = i as i32;
            let r_bound = GAMMA2 - BETA;
            assert_eq!((x + shift[i]) % Q < len[i] as i32, hi == h);
            assert_eq!(
                (x + env[i]) % Q < width[i] as i32,
                matches!((hi - h).rem_euclid(16), 0 | 1 | 15)
            );
            assert_eq!(
                (x - h * 2 * GAMMA2 + r_bound - 1).rem_euclid(Q) < 2 * r_bound - 1,
                hi == h && lo.abs() < r_bound
            );
        }
    }
    eprintln!("intervals residues={Q} bucket_pairs={}", 16 * Q);
}

fn uniform<const N: usize>(rng: &mut ChaCha20Rng, lo: i32, hi: i32) -> Zeroizing<[Poly; N]> {
    Zeroizing::new(from_fn(|_| {
        Poly(from_fn(|_| mod_q(i64::from(rng.random_range(lo..=hi)))))
    }))
}

// A clear arithmetic reference experiment. Every slot is evaluated, including
// the suffix after the first success. No signing service or MPC is invoked.
#[test]
#[ignore = "paper: fixed-seed scalar calibration"]
fn scalar_calibration() {
    const BUNDLES: u32 = 64;
    const SLOTS: usize = qtn_zk::threshold::SLOTS;
    for key in 0..16u64 {
        let mut rng = ChaCha20Rng::seed_from_u64(0x514e_6500 + key);
        let rho = rng.random();
        let a = expand_a(&rho);
        let s1 = uniform::<L>(&mut rng, -ETA, ETA);
        let s2 = uniform::<K>(&mut rng, -ETA, ETA);
        let product = Zeroizing::new(mat_vec_mul(&a, &s1));
        let t = from_fn(|i| product[i].add(&s2[i]));
        let (t1, t0) = power2round_vec(&t);
        let pk_bytes = pk_encode(&rho, &t1);
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).unwrap();
        let mut hits = 0;
        let mut first = [0u32; SLOTS + 1];
        for bundle in 0..BUNDLES {
            let msg = bundle.to_be_bytes();
            let mu = compute_mu(&compute_tr(&pk_bytes), &msg, b"");
            let mut winner = SLOTS;
            for slot in 0..SLOTS {
                let y = uniform::<L>(&mut rng, 1 - GAMMA1, GAMMA1);
                let w = Zeroizing::new(mat_vec_mul(&a, &y));
                let w1 = high_bits_vec(&w);
                let digest = compute_c_tilde(&mu, &w1_encode(&w1));
                let c = sample_in_ball(&digest);
                let z = Zeroizing::new(from_fn::<_, L, _>(|i| y[i].add(&poly_mul(&c, &s1[i]))));
                let r = Zeroizing::new(from_fn(|i| w[i].sub(&poly_mul(&c, &s2[i]))));
                let low = Zeroizing::new(low_bits_centered_vec(&r));
                if vec_inf_norm(&z) >= GAMMA1 - BETA || vec_inf_norm(&low) >= GAMMA2 - BETA {
                    continue;
                }
                assert_eq!(high_bits_vec(&r), w1);
                let ct0: [Poly; K] = from_fn(|i| poly_mul(&c, &t0[i]));
                let v = Zeroizing::new(from_fn(|i| r[i].add(&ct0[i])));
                let (hint, weight) = make_hint_vec(&from_fn(|i| Poly::ZERO.sub(&ct0[i])), &v);
                if vec_inf_norm(&ct0) >= GAMMA2 || weight > OMEGA {
                    continue;
                }
                let sig = Zeroizing::new(sig_encode(&digest, &z, &hint));
                assert!(pk.verify(&msg, &sig, b""));
                hits += 1;
                winner = winner.min(slot);
            }
            first[winner] += 1;
        }
        assert_eq!(first.iter().sum::<u32>(), BUNDLES);
        assert!(hits > 0 && hits < BUNDLES * SLOTS as u32);
        eprintln!("scalar key={key} accepted={hits} first_or_miss={first:?}");
    }
}

// One FIFO per ordered pair prevents overlap between adjacent rounds. Only
// count application payloads for other peers, as Mesh loops back self rows.
struct Meter {
    tx: Vec<Sender<Packet>>,
    rx: Vec<Receiver<Packet>>,
    rounds: usize,
    sent: usize,
}

impl MpcTransport for Meter {
    fn exchange(&mut self, out: Vec<Packet>) -> Result<Vec<Packet>, String> {
        self.rounds += 1;
        for p in out {
            if p.receiver != p.sender {
                self.sent += p.payload.len();
            }
            self.tx[p.receiver as usize - 1]
                .send(p)
                .map_err(|e| e.to_string())?;
        }
        self.rx
            .iter()
            .map(|r| {
                r.recv_timeout(Duration::from_secs(30))
                    .map_err(|e| e.to_string())
            })
            .collect()
    }
}

fn local_meters(n: usize) -> Vec<Meter> {
    let mut meters: Vec<_> = (0..n)
        .map(|_| Meter {
            tx: vec![],
            rx: vec![],
            rounds: 0,
            sent: 0,
        })
        .collect();
    for i in 0..n {
        for j in 0..n {
            let (tx, rx) = channel();
            meters[i].tx.push(tx);
            meters[j].rx.push(rx);
        }
    }
    meters
}

#[test]
#[ignore = "paper: bounded one-slot in-memory preparation"]
fn one_slot_preparation() {
    prepare_inventory(9, 1);
}

#[test]
#[ignore = "paper: one four-slot inventory, local channels only"]
fn default_batch_preparation() {
    for t in [9, 11] {
        prepare_inventory(t, 4);
    }
}

// Hold all cryptographic work fixed and emulate one default driver sleep.
// No HTTP, L1, worker IPC or finality event is involved. A slow Prepare
// consumes the full polling interval, as in run_autonomous_order_driver.
#[test]
#[ignore = "paper: paired controlled polling interval, four-slot local channels"]
fn controlled_poll_interval() {
    let poll = Duration::from_millis(1_000);
    for trial in 1..=3 {
        for t in [9, 11] {
            let first = trial % 2 == 0;
            for early in [first, !first] {
                let start = Instant::now();
                if !early {
                    std::thread::sleep(poll);
                }
                let preparing = Instant::now();
                prepare_inventory(t, 4);
                let prep = preparing.elapsed();
                if early {
                    std::thread::sleep(poll.saturating_sub(prep));
                }
                let elapsed = start.elapsed();
                assert!(elapsed >= poll && elapsed >= prep);
                eprintln!(
                    "poll trial={trial} parties={t} early={early} interval_ms=1000 prep_us={} elapsed_us={}",
                    prep.as_micros(), elapsed.as_micros()
                );
            }
        }
    }
}

fn prepare_inventory(t: usize, slots: usize) {
    let meters = local_meters(t);
    let mut keys = BTreeMap::new();
    let mut secrets = Vec::new();
    for i in 0..t {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8 + 1; 32]);
        keys.insert(i as u32 + 1, pk.into_bytes());
        secrets.push(Zeroizing::new(sk.into_bytes()));
    }
    let actors: Vec<_> = meters
        .into_iter()
        .zip(secrets)
        .enumerate()
        .map(|(i, (io, sk))| {
            LocalMpcParticipant::new(i as u32 + 1, (t - 1) / 2, [31; 32], keys.clone(), sk, io)
                .unwrap()
        })
        .collect();
    let start = Instant::now();
    let jobs: Vec<_> = actors
        .into_iter()
        .map(|actor| {
            std::thread::spawn(move || {
                let (prep, io) = Prepared::make_with_transport(actor, slots).unwrap();
                (prep.root(), io.rounds, io.sent)
            })
        })
        .collect();
    let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    let elapsed = start.elapsed();
    assert!(results.windows(2).all(|r| r[0].0 == r[1].0 && r[0].1 == r[1].1));
    let rounds = results[0].1;
    let bytes = results.iter().map(|r| r.2).max().unwrap();
    eprintln!(
        "prepare parties={t} slots={slots} rounds={rounds} bytes_per_party={bytes} elapsed_us={}",
        elapsed.as_micros()
    );
    // Keep the same meter usable across protocol revisions.
    use qtn_mpc::active::Scalar;
    let expected = match (qtn_zk::field_ext::Fq6::DOMAIN, qtn_zk::field_ext::Fq6::SIZE, t, slots) {
        (1, 48, 9, 1) => (82, 50_639_360),
        (1, 48, 9, 4) => (313, 202_540_032),
        (1, 48, 11, 4) => (330, 304_788_000),
        (4, 18, 9, 1) => (34, 18_990_048),
        (4, 18, 9, 4) => (110, 75_951_840),
        (4, 18, 11, 4) => (127, 114_295_860),
        (5, 18, 9, 1) => (7, 64_252),
        (5, 18, 9, 4) => (7, 251_560),
        (5, 18, 11, 4) => (7, 259_430),
        (6 | 7, 18, 9, 1) => (6, 64_252),
        (6 | 7, 18, 9, 4) => (6, 251_560),
        (6 | 7, 18, 11, 4) => (6, 259_430),
        _ => panic!("unmodelled preparation fixture"),
    };
    assert_eq!((rounds, bytes), expected);
}
