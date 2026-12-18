//! Paired, deterministic experiments for docs/research/pq-vetkd. Test data only.
//! Never expose seed decoding or experimental rounding through a production API.
use super::*;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::{hint::black_box, time::Instant};

fn fixture(seed: u64) -> (ValidatedVetKdMpk, VetKdDerivedIdentityKeyV3, ChaCha20Rng) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (mpk, replicas) =
        run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 1, &BTreeMap::new(), &mut rng).unwrap();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 1_893_456_000,
    }
    .canonical_scope_for_chain("measurement");
    let (shares, _) = derive_quorum_encrypted_vetkd_shares(
        &replicas,
        &[1, 3, 5],
        1,
        0,
        &scope,
        "public",
        None,
        &tpk,
        &mut rng,
    )
    .unwrap();
    let aggregate = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
    let sk =
        client_recover_and_verify_identity_key(&mpk, &tsk, &scope, "public", &aggregate).unwrap();
    (ValidatedVetKdMpk::try_new(mpk).unwrap(), sk, rng)
}

// Independent scalar reference. Round *coefficients*, never NTT evaluations.
// d=30 is an exact copy (also exercises both transforms). The reference stops
// BEFORE FO, so the result is not a trivial rejection of changed wire bytes.
fn seed_errors(kem: &[u8], sk: &[NttPolyMp12], seed: &[u8; 32], d: u32) -> u32 {
    let q = u64::from(Q_MP12);
    let scale = 1u64 << d;
    let mut acc = NttPolyMp12::ZERO;
    let mut polys = kem.chunks_exact(POLY_MP12_PACKED_BYTES);
    for (raw, secret) in polys.by_ref().zip(sk) {
        let mut c = NttPolyMp12(unpack_poly_mp12_30(raw).unwrap().0).inv_ntt();
        for x in &mut c.0 {
            let y = ((u64::from(*x) * scale + q / 2) / q) % scale;
            let rounded = ((y * q + scale / 2) / scale) as u32;
            if d == 30 {
                assert_eq!(*x, rounded);
            }
            *x = rounded;
        }
        acc.add_assign(&c.ntt().pointwise_mul(secret));
    }
    let inner = acc.inv_ntt();
    let cv = polys.remainder();
    assert_eq!(cv.len(), MP12_N);
    (0..MP12_N)
        .filter(|&j| {
            let v = sub_mp12_fast(decompress_8(cv[j]), inner.0[j]);
            let bit = (center_mp12(v).unsigned_abs() > Q_MP12 / 4) as u8;
            bit != (seed[j / 8] >> (j % 8)) & 1
        })
        .count() as u32
}

#[test]
#[ignore = "paired research sample, see docs/research/pq-vetkd"]
fn rounding_study() {
    const N: usize = 256;
    const WIDTHS: [u32; 6] = [30, 29, 28, 27, 26, 17];
    for rep in 0..4 {
        let (mpk, sk, mut rng) = fixture(0x514d_0000 + rep);
        let mut signed = sk.reconstruct_sk_signed();
        let norm: i64 = signed.iter().flatten().map(|&x| i64::from(x).pow(2)).sum();
        let mut ntts: Vec<_> = signed
            .iter()
            .map(|row| PolyMp12(row.map(|x| signed_to_mp12(i64::from(x)))).ntt())
            .collect();
        signed.iter_mut().for_each(Zeroize::zeroize);
        let mut counts = [(0, 0); WIDTHS.len()];
        for _ in 0..N {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let (mut coins, mut key, _) =
                derive_fo_g_coins(mpk.mpk_digest(), &sk.canister_scope, "public", &seed);
            let kem = pack_deterministic_kem_streaming(
                &mpk.cached,
                &sk.u_id_mont_centered,
                &seed,
                &coins,
            );
            for (&d, (failures, errors)) in WIDTHS.iter().zip(&mut counts) {
                let err = seed_errors(&kem, &ntts, &seed, d);
                *failures += u32::from(err != 0);
                *errors += err;
            }
            coins.zeroize();
            key.zeroize();
            seed.zeroize();
        }
        for row in &mut ntts {
            row.0.zeroize();
        }
        for (d, (failed, bits)) in WIDTHS.into_iter().zip(counts) {
            eprintln!("rounding,{rep},{norm},{d},{N},{failed},{bits}");
        }
        assert_eq!(counts[0], (0, 0));
        assert!(
            counts.last().unwrap().0 > 0,
            "re-evaluate the 17-bit exclusion if parameters change"
        );
    }
}

#[test]
#[ignore = "machine-dependent timing, no latency assertion"]
fn offline_timings() {
    let (mpk, sk, mut rng) = fixture(0x514d_0000);
    let scope = &sk.canister_scope;
    let ct = mpk.encrypt(scope, "public", &[1; 64], &mut rng).unwrap();
    assert_eq!(mpk.decrypt(&sk, &ct).unwrap(), [1; 64]);
    for trial in 0..=15 {
        let time = |label: &str, n, f: &mut dyn FnMut()| {
            let start = Instant::now();
            for _ in 0..n {
                f();
            }
            if trial != 0 {
                eprintln!("timing,{trial},{label},{n},{}", start.elapsed().as_nanos());
            }
        };
        time("raw_id", 32, &mut || {
            black_box(mpk.raw_mpk().master_key_id().unwrap());
        });
        time("clone", 1024, &mut || {
            black_box(mpk.clone());
        });
        time("raw_enc", 32, &mut || {
            black_box(
                try_vetkd_ibe_encrypt(mpk.raw_mpk(), scope, "public", &[1; 64], &mut rng).unwrap(),
            );
        });
        time("enc", 256, &mut || {
            black_box(mpk.encrypt(scope, "public", &[1; 64], &mut rng).unwrap());
        });
        time("dec", 256, &mut || {
            black_box(mpk.decrypt(&sk, &ct).unwrap());
        });
    }
}
