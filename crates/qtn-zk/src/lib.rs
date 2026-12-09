//! QuantumTrust Network (`qtn-zk`) — Plonky3 Goldilocks + Poseidon2 ZK-VSR &
//! FIPS 203 `ML-KEM-768` verifiable committee resharing crate (`RFC-001` M2).
//!
//! Provides:
//! - [`poseidon`]: Canonical Goldilocks width-8 Poseidon2 share/sub-share/nonce commitments
//!   (`C_i^(e)`, `D_{i,j}`, `Y_i^(b,s)`) and statement transcript digests.
//! - [`field_ext`]: `F_{q^6} = Z_q[u]/(u^6 - 7)` (`ML-DSA-65`, `> 130`-bit Schwartz-Zippel)
//!   and `Z_{Q_C}` (`PQ-vetKD`, `3` challenges, `> 131`-bit Schwartz-Zippel) algebra.
//! - [`kem_delivery`]: FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` encrypted
//!   sub-share delivery and deterministic on-chain dispute replay.
//! - [`mldsa_air`] & [`vetkd_air`]: Zero-knowledge Plonky3 STARK AIRs (`HidingFriPcs` +
//!   `MerkleTreeHidingMmcs`, `128`-bit conjectured FRI soundness).
//! - [`reshare`]: High-level provers & verifiers for `ReshareDealAir`, `ReshareAccAir`, and
//!   on-demand `SignDisputeAir`.

pub mod field_ext;
pub mod kem_delivery;
pub mod mldsa_air;
pub mod poseidon;
pub mod reshare;
pub mod stark_config;
pub mod vetkd_air;

pub use kem_delivery::{
    decrypt_and_verify_subshare, encrypt_subshare_deterministic, expected_ciphertext_len,
    ml_kem_768_keygen, ml_kem_768_keygen_from_seed, replay_subshare_complaint,
    validate_ml_kem_768_ek, ML_KEM_768_CT_BYTES, ML_KEM_768_DK_BYTES, ML_KEM_768_EK_BYTES,
};
pub use poseidon::{
    compute_nonce_commitment, compute_share_commitment, compute_subshare_commitment, ShareProfile,
    MLDSA_COEFFS, MLDSA_NUM_POLYS, Q_MLDSA, Q_VETKD, VETKD_COEFFS, VETKD_NUM_POLYS,
};
pub use reshare::{
    prove_reshare_accumulate, prove_reshare_deal, prove_sign_dispute, verify_reshare_accumulate,
    verify_reshare_deal, verify_sign_dispute, ReshareAccStatement, ReshareAccWitness,
    ReshareDealStatement, ReshareDealWitness, SignDisputeStatement, SignDisputeWitness,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_ext::{add_qc, lagrange_weights_at, mul_qc, FsChallengeStream};
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn sample_poly_deal(
        old_share: &[u64],
        target_threshold: usize,
        target_n: usize,
        modulus: u64,
        seed: [u8; 32],
    ) -> BTreeMap<u32, (Vec<u64>, [u8; 32])> {
        let mut fs = FsChallengeStream::from_seed(seed);
        let m = old_share.len();
        let mut higher: Vec<Vec<u64>> = Vec::with_capacity(target_threshold - 1);
        for _ in 1..target_threshold {
            higher.push((0..m).map(|_| fs.sample_mod(modulus)).collect());
        }
        let m128 = modulus as u128;
        let mut out = BTreeMap::new();
        for j in 1..=(target_n as u32) {
            let x = j as u128;
            let mut eval = Vec::with_capacity(m);
            for k in 0..m {
                let mut acc = 0u128;
                for deg in (1..target_threshold).rev() {
                    acc = (acc * x + higher[deg - 1][k] as u128) % m128;
                }
                acc = (acc * x + old_share[k] as u128) % m128;
                eval.push(acc as u64);
            }
            let salt = [((j as u8).wrapping_mul(17)) ^ seed[0]; 32];
            out.insert(j, (eval, salt));
        }
        out
    }

    #[test]
    fn reshare_deal_and_acc_end_to_end_mldsa_and_vetkd_with_adversarial_rejections() {
        for (slot, profile, modulus) in [
            (2u8, ShareProfile::MlDsa65, Q_MLDSA),
            (3u8, ShareProfile::VetKd, Q_VETKD),
        ] {
            let m = profile.num_coeffs();
            let mut fs = FsChallengeStream::from_seed([slot.wrapping_mul(37); 32]);
            // Old 2-of-3 committee shares of a secret s0 = (s_master) over Z_modulus.
            let secret: Vec<u64> = (0..m).map(|_| fs.sample_mod(modulus)).collect();
            let slope: Vec<u64> = (0..m).map(|_| fs.sample_mod(modulus)).collect();
            let old_shares: BTreeMap<u32, (Vec<u64>, [u8; 32])> = (1..=3u32)
                .map(|i| {
                    let sh: Vec<u64> = (0..m)
                        .map(|k| {
                            ((secret[k] as u128 + (i as u128) * (slope[k] as u128))
                                % (modulus as u128)) as u64
                        })
                        .collect();
                    (i, (sh, [0x10 + i as u8; 32]))
                })
                .collect();
            let old_comms: BTreeMap<u32, [u8; 32]> = old_shares
                .iter()
                .map(|(&i, (sh, salt))| {
                    (
                        i,
                        compute_share_commitment(slot, profile, 1, i, sh, salt).unwrap(),
                    )
                })
                .collect();

            // Qualified dealers {1, 3} deal into new 3-of-4 committee.
            let qualified = [1u32, 3u32];
            let mut all_subshares: BTreeMap<u32, BTreeMap<u32, (Vec<u64>, [u8; 32])>> =
                BTreeMap::new();
            let mut all_subcomms: BTreeMap<u32, BTreeMap<u32, [u8; 32]>> = BTreeMap::new();

            for &dealer_id in &qualified {
                let (old_sh, old_salt) = &old_shares[&dealer_id];
                let dealt = sample_poly_deal(old_sh, 3, 4, modulus, [dealer_id as u8; 32]);
                let sub_comms: BTreeMap<u32, [u8; 32]> = dealt
                    .iter()
                    .map(|(&j, (u, salt))| {
                        (
                            j,
                            compute_subshare_commitment(slot, profile, 2, dealer_id, j, u, salt)
                                .unwrap(),
                        )
                    })
                    .collect();

                let deal_stmt = ReshareDealStatement {
                    key_slot_tag: slot,
                    profile,
                    old_epoch: 1,
                    target_epoch: 2,
                    dealer_id,
                    target_threshold: 3,
                    old_commitment: &old_comms[&dealer_id],
                    subshare_commitments: &sub_comms,
                };
                let deal_wit = ReshareDealWitness {
                    old_share: old_sh,
                    old_salt,
                    subshares: &dealt,
                };

                let t0 = Instant::now();
                let proof = prove_reshare_deal(&deal_stmt, &deal_wit).unwrap();
                let prove_ms = t0.elapsed().as_millis();
                let t1 = Instant::now();
                verify_reshare_deal(&deal_stmt, &proof).unwrap();
                let verify_ms = t1.elapsed().as_millis();
                eprintln!(
                    "ReshareDealAir ({profile:?}, dealer={dealer_id}, 2-of-3->3-of-4): proof={} B, prove={} ms, verify={} ms",
                    proof.len(),
                    prove_ms,
                    verify_ms
                );

                // Attack 1: Wrong old commitment (forged g_i(0)) -> proof fails verify AND prover rejects.
                let mut wrong_old = old_comms[&dealer_id];
                wrong_old[0] ^= 1;
                let bad_deal_stmt = ReshareDealStatement {
                    old_commitment: &wrong_old,
                    ..deal_stmt.clone()
                };
                assert!(verify_reshare_deal(&bad_deal_stmt, &proof).is_err());

                // Attack 2: Dealer deals a forged constant term g_i(0) != s_{1,i} -> prover fails!
                let mut forged_old = old_sh.clone();
                forged_old[0] = (forged_old[0] + 1) % modulus;
                let forged_dealt = sample_poly_deal(&forged_old, 3, 4, modulus, [99u8; 32]);
                let forged_comms: BTreeMap<u32, [u8; 32]> = forged_dealt
                    .iter()
                    .map(|(&j, (u, s))| {
                        (
                            j,
                            compute_subshare_commitment(slot, profile, 2, dealer_id, j, u, s)
                                .unwrap(),
                        )
                    })
                    .collect();
                let forged_stmt = ReshareDealStatement {
                    subshare_commitments: &forged_comms,
                    ..deal_stmt.clone()
                };
                let forged_wit = ReshareDealWitness {
                    old_share: old_sh,
                    old_salt,
                    subshares: &forged_dealt,
                };
                assert!(prove_reshare_deal(&forged_stmt, &forged_wit).is_err());

                // Attack 3: Oversized polynomial degree (deg 3 > t'-1 = 2) -> prover fails!
                let deg3_dealt = sample_poly_deal(old_sh, 4, 4, modulus, [88u8; 32]);
                let deg3_comms: BTreeMap<u32, [u8; 32]> = deg3_dealt
                    .iter()
                    .map(|(&j, (u, s))| {
                        (
                            j,
                            compute_subshare_commitment(slot, profile, 2, dealer_id, j, u, s)
                                .unwrap(),
                        )
                    })
                    .collect();
                let deg3_stmt = ReshareDealStatement {
                    subshare_commitments: &deg3_comms,
                    ..deal_stmt
                };
                let deg3_wit = ReshareDealWitness {
                    old_share: old_sh,
                    old_salt,
                    subshares: &deg3_dealt,
                };
                assert!(prove_reshare_deal(&deg3_stmt, &deg3_wit).is_err());

                all_subshares.insert(dealer_id, dealt);
                all_subcomms.insert(dealer_id, sub_comms);
            }

            // Phase 3: New member j = 2 accumulates Lagrange sum of qualified dealers {1, 3}.
            let lambdas = lagrange_weights_at(&qualified, 0, modulus).unwrap();
            let recv_id = 2u32;
            let mut new_share = vec![0u64; m];
            for (idx, &d_id) in qualified.iter().enumerate() {
                let (u, _) = &all_subshares[&d_id][&recv_id];
                let lam = lambdas[idx];
                for k in 0..m {
                    new_share[k] = if profile == ShareProfile::VetKd {
                        add_qc(new_share[k], mul_qc(lam, u[k]))
                    } else {
                        ((new_share[k] as u128 + (lam as u128) * (u[k] as u128)) % (modulus as u128))
                            as u64
                    };
                }
            }
            let new_salt = [0xEEu8; 32];
            let new_comm =
                compute_share_commitment(slot, profile, 2, recv_id, &new_share, &new_salt).unwrap();
            let qual_d: BTreeMap<u32, [u8; 32]> = qualified
                .iter()
                .map(|&d| (d, all_subcomms[&d][&recv_id]))
                .collect();
            let qual_sub: BTreeMap<u32, (Vec<u64>, [u8; 32])> = qualified
                .iter()
                .map(|&d| (d, all_subshares[&d][&recv_id].clone()))
                .collect();

            let acc_stmt = ReshareAccStatement {
                key_slot_tag: slot,
                profile,
                target_epoch: 2,
                receiver_id: recv_id,
                qualified_subshare_commitments: &qual_d,
                new_share_commitment: &new_comm,
            };
            let acc_wit = ReshareAccWitness {
                qualified_subshares: &qual_sub,
                new_share: &new_share,
                new_salt: &new_salt,
            };
            let t0 = Instant::now();
            let acc_proof = prove_reshare_accumulate(&acc_stmt, &acc_wit).unwrap();
            let prove_ms = t0.elapsed().as_millis();
            let t1 = Instant::now();
            verify_reshare_accumulate(&acc_stmt, &acc_proof).unwrap();
            let verify_ms = t1.elapsed().as_millis();
            eprintln!(
                "ReshareAccAir  ({profile:?}, recv={recv_id}): proof={} B, prove={} ms, verify={} ms",
                acc_proof.len(),
                prove_ms,
                verify_ms
            );

            // Attack 4: Receiver commits forged C_j^(e+1) -> rejected!
            let mut forged_new = new_share.clone();
            forged_new[7] = (forged_new[7] + 1) % modulus;
            let forged_new_comm =
                compute_share_commitment(slot, profile, 2, recv_id, &forged_new, &new_salt).unwrap();
            let bad_acc_stmt = ReshareAccStatement {
                new_share_commitment: &forged_new_comm,
                ..acc_stmt.clone()
            };
            let bad_acc_wit = ReshareAccWitness {
                qualified_subshares: &qual_sub,
                new_share: &forged_new,
                new_salt: &new_salt,
            };
            assert!(prove_reshare_accumulate(&bad_acc_stmt, &bad_acc_wit).is_err());
            assert!(verify_reshare_accumulate(&bad_acc_stmt, &acc_proof).is_err());
        }
    }

    #[test]
    fn sign_dispute_air_proves_honest_share_and_rejects_compensated_tampering() {
        let mut fs = FsChallengeStream::from_seed([0x77u8; 32]);
        let share: Vec<u64> = (0..MLDSA_COEFFS).map(|_| fs.sample_mod(Q_MLDSA)).collect();
        let nonce: Vec<u64> = (0..MLDSA_COEFFS).map(|_| fs.sample_mod(Q_MLDSA)).collect();
        let c_prime: [u64; 256] = core::array::from_fn(|_| fs.sample_mod(Q_MLDSA));
        let share_salt = [0x11u8; 32];
        let nonce_salt = [0x22u8; 32];
        let quot_salt = [0x33u8; 32];

        // Compute honest v_pub = y + c_prime * s mod (X^256 + 1, q) across L = 5 polys.
        let mut v_pub = vec![0u64; MLDSA_COEFFS];
        for l in 0..MLDSA_NUM_POLYS {
            for i in 0..256 {
                for j in 0..256 {
                    let p = (c_prime[i] as u128 * share[l * 256 + j] as u128) % (Q_MLDSA as u128);
                    if i + j < 256 {
                        v_pub[l * 256 + i + j] = (v_pub[l * 256 + i + j] + p as u64) % Q_MLDSA;
                    } else {
                        v_pub[l * 256 + i + j - 256] =
                            (v_pub[l * 256 + i + j - 256] + Q_MLDSA - p as u64) % Q_MLDSA;
                    }
                }
            }
            for k in 0..256 {
                v_pub[l * 256 + k] = (v_pub[l * 256 + k] + nonce[l * 256 + k]) % Q_MLDSA;
            }
        }

        let share_com =
            compute_share_commitment(2, ShareProfile::MlDsa65, 1, 3, &share, &share_salt).unwrap();
        let nonce_com = compute_nonce_commitment(2, 42, 3, 0, &nonce, &nonce_salt).unwrap();

        let stmt = SignDisputeStatement {
            key_slot_tag: 2,
            epoch: 1,
            bundle_id: 42,
            node_id: 3,
            slot_idx: 0,
            c_prime: &c_prime,
            v_pub: &v_pub,
            share_commitment: &share_com,
            nonce_commitment: &nonce_com,
        };
        let wit = SignDisputeWitness {
            share_coeffs: &share,
            share_salt: &share_salt,
            nonce_coeffs: &nonce,
            nonce_salt: &nonce_salt,
            quot_salt: &quot_salt,
        };

        let t0 = Instant::now();
        let proof = prove_sign_dispute(&stmt, &wit).unwrap();
        let prove_ms = t0.elapsed().as_millis();
        let t1 = Instant::now();
        verify_sign_dispute(&stmt, &proof).unwrap();
        let verify_ms = t1.elapsed().as_millis();
        eprintln!(
            "SignDisputeAir (ML-DSA-65): proof={} B, prove={} ms, verify={} ms",
            proof.len(),
            prove_ms,
            verify_ms
        );

        // Single-coefficient compensated tamper on v_pub must fail BOTH prover and verifier!
        let mut tampered_v = v_pub.clone();
        tampered_v[0] = (tampered_v[0] + 1) % Q_MLDSA;
        let bad_stmt = SignDisputeStatement {
            v_pub: &tampered_v,
            ..stmt
        };
        assert!(prove_sign_dispute(&bad_stmt, &wit).is_err());
        assert!(verify_sign_dispute(&bad_stmt, &proof).is_err());
    }
}
