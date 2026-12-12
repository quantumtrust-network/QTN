//! QuantumTrust Network (`qtn-mpc`) — Pure-Rust `arXiv:2601.20917` Profile P2 Zero-Hardware-Trust
//! MPC (`RFC-001` Milestone 4).
//!
//! The Profile P2 simulator holds all parties in one address space. Protocol 21
//! isolates single-party computations in [`active`] and offline checks in [`binding`].
//! - [`dkg::run_profile_p2_dkg`]: Dealerless distributed DKG generating exact FIPS 204 `U[-4, 4]`
//!   secret shares via `f + 1` binary `mod 9` MPC, opening ONLY `t_full = A s_1 + s_2`, lifting
//!   `s_1` to degree `(t - 1)`, and committing each share via Goldilocks Poseidon2 `C_i^{(1)}`.
//! - [`offline::ProfileP2NoncePreprocessor`]: Implements [`qtn_core::stash::NoncePreprocessor`]
//!   with dealerless `f + 1` `mod 2*gamma1` sampling + oblivious `edaBit` `HighBits(A * y)`
//!   truncation (raw `w` and `y` never open) + binding Poseidon2 `Y_i^{(b,s)}` commitments.
//! - [`online::ProfileP2RejectionEvaluator`] & [`online::mpc_sign_bundle_private`]: Implements
//!   [`qtn_core::signer::RejectionEvaluator`] and zero-gateway lazy-slot signing where FIPS 204
//!   norm & hint checks execute privately inside MPC, opening ONLY a 1-bit `accept` gate per slot
//!   so **no rejected `z_sum` is ever opened in plaintext**.
//! - [`wire::MpcOfflineWireMessage`]: Postcard-framed messages for Commonware's `CH_MPC_OFFLINE`
//!   multiplexed P2P channel.

pub mod active;
pub mod binding;
pub mod dkg;
pub mod gf256;
pub mod offline;
pub mod online;
pub mod shamir_mpc;
pub mod wire;

pub use dkg::{run_profile_p2_dkg, ProfileP2DkgOutput};
pub use offline::{ProfileP2BundleOutput, ProfileP2NoncePreprocessor};
pub use online::{mpc_sign_bundle_private, MpcPrivateRejectionReport, ProfileP2RejectionEvaluator};
pub use shamir_mpc::MpcMetrics;
pub use wire::{MpcOfflineWireMessage, MAX_MPC_WIRE_FRAME_BYTES};

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    use qtn_core::ring::{
        center_mod, high_bits_vec, mat_vec_mul, mat_vec_mul_k, mod_q, w1_encode, ETA, GAMMA1, K, L,
        NttPoly, Poly,
    };
    use qtn_core::shamir::{inv_mod_q, lagrange_coefficients, NodeId};
    use qtn_core::signer::{
        replica_create_sig_share_bundle, RejectionEvaluator, SlotMaskOpening, ThresholdSignError,
    };
    use qtn_core::stash::{NoncePreprocessor, NonceSamplingMode};
    use qtn_zk::{compute_nonce_commitment, compute_share_commitment, ShareProfile};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::BTreeMap;
    use std::time::Instant;

    #[test]
    fn profile_p2_dealerless_dkg_offline_nonce_and_private_rejection_9_of_13() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9013_2601);
        let t0 = Instant::now();
        let dkg = run_profile_p2_dkg("p2-ica-9of13", 2, 9, 13, &mut rng).unwrap();
        let dkg_ms = t0.elapsed().as_millis();
        eprintln!(
            "Profile P2 DKG (9-of-13): {} ms, rounds={}, ands={}, wire={} B",
            dkg_ms,
            dkg.metrics.logical_rounds,
            dkg.metrics.gf256_and_gates,
            dkg.metrics.wire_bytes_exchanged
        );

        // 1. Verify DKG transcript is a valid FIPS 204 public key with exact U[-4, 4] secret
        //    distribution and threshold-(t-1) privacy (8 shares cannot reconstruct, any 9 match).
        assert_eq!((dkg.transcript.threshold, dkg.transcript.num_parties), (9, 13));
        let pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();
        let q1: [NodeId; 9] = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let q2: [NodeId; 9] = [13, 11, 10, 8, 7, 5, 4, 2, 1];
        let interp = |set: &[NodeId]| -> [Poly; L] {
            let lam = lagrange_coefficients(set);
            core::array::from_fn(|j| {
                set.iter().fold(Poly::ZERO, |acc, id| {
                    acc.add(&dkg.replicas[id].s1_share[j].scale(lam[id]))
                })
            })
        };
        let s1 = interp(&q1);
        assert_eq!(s1, interp(&q2));
        assert_ne!(interp(&q1[..8]), s1, "8 < 9 shares must NOT reconstruct s_1");
        assert!(s1.iter().all(|p| p.inf_norm() <= ETA));
        let as1 = mat_vec_mul(&dkg.transcript.a_hat, &s1);
        let s2: [Poly; K] = core::array::from_fn(|k| dkg.transcript.t_full[k].sub(&as1[k]));
        assert!(s2.iter().all(|p| p.inf_norm() <= ETA));

        // Verify Poseidon2 share commitments match every replica's actual share.
        for (&id, rep) in &dkg.replicas {
            let coeffs: Vec<u64> = rep
                .s1_share
                .iter()
                .flat_map(|p| p.0.iter().map(|&c| c as u64))
                .collect();
            let expected = compute_share_commitment(
                2,
                ShareProfile::MlDsa65,
                1,
                id,
                &coeffs,
                &dkg.share_salts[&id],
            )
            .unwrap();
            assert_eq!(dkg.share_commitments[&id], expected);
        }

        // 2. Dealerless Profile P2 Offline Nonce MPC (full width-18 bundle across 13 nodes!).
        let pre = ProfileP2NoncePreprocessor::new(2);
        let t1 = Instant::now();
        let bundle = pre
            .generate_bundle_with_commitments(
                101,
                &dkg.transcript,
                18,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
                &mut rng,
            )
            .unwrap();
        let off_ms = t1.elapsed().as_millis();
        eprintln!(
            "Profile P2 Offline Nonce MPC (9-of-13, width=18): {} ms, max_rounds={}, ands={}, edabits={}",
            off_ms,
            bundle.metrics.logical_rounds,
            bundle.metrics.gf256_and_gates,
            bundle.metrics.edabits_consumed
        );

        // Verify every slot's `y` is strictly inside FIPS 204 `[-(GAMMA1-1), GAMMA1]`, matches
        // published `w_1 = HighBits(A*y)` bit-for-bit, and matches Poseidon2 `Y_i^(b,s)`.
        let lam1 = lagrange_coefficients(&q1);
        let (mut lo, mut hi) = (i32::MAX, i32::MIN);
        for slot in 0..18 {
            let y: [Poly; L] = core::array::from_fn(|j| {
                q1.iter().fold(Poly::ZERO, |acc, id| {
                    acc.add(&bundle.replica_shares[id].y_shares[slot][j].scale(lam1[id]))
                })
            });
            for c in y.iter().flat_map(|p| p.0.iter()) {
                let cc = center_mod(*c);
                lo = lo.min(cc);
                hi = hi.max(cc);
            }
            let expected_w1 = high_bits_vec(&mat_vec_mul(&dkg.transcript.a_hat, &y));
            assert_eq!(bundle.public_bundle.slots_w1_polys[slot], expected_w1);
            assert_eq!(
                bundle.public_bundle.slots_w1_encoded[slot],
                w1_encode(&expected_w1)
            );
            let id_check = 7u32;
            let coeffs: Vec<u64> = bundle.replica_shares[&id_check].y_shares[slot]
                .iter()
                .flat_map(|p| p.0.iter().map(|&c| c as u64))
                .collect();
            let expected_y_com = compute_nonce_commitment(
                2,
                101,
                id_check,
                slot as u32,
                &coeffs,
                &bundle.nonce_salts[&id_check][slot],
            )
            .unwrap();
            assert_eq!(bundle.nonce_commitments[slot][&id_check], expected_y_com);
        }
        assert!(lo >= -(GAMMA1 - 1) && hi <= GAMMA1, "{lo}..={hi}");
        assert!(lo < -(GAMMA1 - 4096) && hi > GAMMA1 - 4096, "{lo}..={hi}");

        // 3. True zero-gateway Private MPC Rejection Evaluation on quorum `q2` (`9-of-13`)!
        let msg = b"TBSCertificate|qtn-profile-p2-9of13";
        let ctx = b"qtn-pki/x509-tbs-v3";
        let t2 = Instant::now();
        let (sig, report) = mpc_sign_bundle_private(
            &dkg.transcript,
            &dkg.replicas,
            &bundle.public_bundle,
            &bundle.replica_shares,
            &q2,
            msg,
            ctx,
            &mut rng,
        )
        .unwrap();
        let on_ms = t2.elapsed().as_millis();
        eprintln!(
            "Profile P2 Private Rejection Sign (9-of-13): {} ms, winning_slot={}, rejected_zeroized={}, opened_z={}",
            on_ms, sig.winning_slot, report.rejected_slots_zeroized, report.opened_z_slots
        );
        assert_eq!(report.opened_z_slots, 1, "ONLY the single winning slot may open z_sum");
        assert_eq!(report.rejected_slots_zeroized, sig.winning_slot);
        assert!(pk.verify(msg, &sig.signature, ctx));
        assert!(!pk.verify(b"forged", &sig.signature, ctx));
    }

    #[test]
    fn profile_p2_traits_and_byzantine_tamper_detection_3_of_5_and_2_of_3() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x3005_2601);
        let dkg = run_profile_p2_dkg("p2-ica-3of5", 2, 3, 5, &mut rng).unwrap();
        let pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();

        // Exercise the exact `NoncePreprocessor` and `RejectionEvaluator` traits from `qtn-core`!
        let pre = ProfileP2NoncePreprocessor::default();
        let eval = ProfileP2RejectionEvaluator;
        let (pub_b, nonces) = pre.generate_bundle(
            77,
            &dkg.transcript,
            18,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
            &mut rng,
        );
        let set = [1u32, 3, 5];
        let msg = b"TBSCertificate|trait-check";
        let shares: Vec<_> = set
            .iter()
            .map(|id| {
                replica_create_sig_share_bundle(
                    &dkg.transcript,
                    &dkg.replicas[id],
                    &pub_b,
                    &nonces[id],
                    &set,
                    msg,
                    b"",
                )
            })
            .collect();
        let sig = eval
            .evaluate_bundle(&dkg.transcript, &pub_b, &set, &shares, None, None, msg, b"")
            .unwrap();
        assert!(pk.verify(msg, &sig.signature, b""));

        // Attack 1: Uncompensated Byzantine share tampering -> detected inside MPC with culprit audit!
        let mut bad_shares = shares.clone();
        bad_shares[1].masked_z_shares[0][0].0[0] =
            mod_q(bad_shares[1].masked_z_shares[0][0].0[0] as i64 + 1337);
        let openings: BTreeMap<NodeId, SlotMaskOpening> = set
            .iter()
            .map(|&id| {
                let (mask_z, mask_b) = dkg.replicas[&id].open_disputed_slot_masks(&set, 77, 0);
                (
                    id,
                    SlotMaskOpening {
                        node_id: id,
                        bundle_id: 77,
                        slot_idx: 0,
                        mask_z,
                        mask_b,
                    },
                )
            })
            .collect();
        let err1 = eval
            .evaluate_bundle(
                &dkg.transcript,
                &pub_b,
                &set,
                &bad_shares,
                Some(&openings),
                None,
                msg,
                b"",
            )
            .unwrap_err();
        assert_eq!(
            err1,
            ThresholdSignError::MaliciousShareDetected {
                disputed_slot: 0,
                culprits: vec![3],
            }
        );

        // Attack 2: Pedersen-compensated `-B^{-1} A delta` tampering on Slot 0 -> passes Pedersen
        // check, caught privately INSIDE MPC as `CompensatedTamperingDetected` (0 z_sum opened)!
        let mut delta_z = [Poly::ZERO; L];
        delta_z[0].0[0] = 1;
        let a_delta = mat_vec_mul(&dkg.transcript.a_hat, &delta_z);
        // Invert `B` in NTT domain per slot to build exact compensating `-B^{-1} A delta`.
        let b_inv_hat = invert_k_ntt(&dkg.transcript.pedersen_b_hat);
        let neg_a_delta: [Poly; K] = core::array::from_fn(|k| Poly::ZERO.sub(&a_delta[k]));
        let delta_b = mat_vec_mul_k(&b_inv_hat, &neg_a_delta);

        let mut comp_shares = shares;
        for j in 0..L {
            comp_shares[2].masked_z_shares[0][j] =
                comp_shares[2].masked_z_shares[0][j].add(&delta_z[j]);
        }
        for k in 0..K {
            comp_shares[2].masked_blind_shares[0][k] =
                comp_shares[2].masked_blind_shares[0][k].add(&delta_b[k]);
        }
        let err2 = eval
            .evaluate_bundle(&dkg.transcript, &pub_b, &set, &comp_shares, None, None, msg, b"")
            .unwrap_err();
        assert!(
            matches!(
                err2,
                ThresholdSignError::CompensatedTamperingDetected {
                    disputed_slot: 0,
                    ..
                }
            ),
            "expected CompensatedTamperingDetected, got {err2:?}"
        );

        // Also verify 2-of-3 committee (exercises 2-party additive Beaver fallback during online signing!).
        let dkg23 = run_profile_p2_dkg("p2-2of3", 2, 2, 3, &mut rng).unwrap();
        let pk23 = ml_dsa_65::PublicKey::try_from_bytes(dkg23.transcript.pk_bytes).unwrap();
        let b23 = pre
            .generate_bundle_with_commitments(
                9,
                &dkg23.transcript,
                18,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
                &mut rng,
            )
            .unwrap();
        let (sig23, rep23) = mpc_sign_bundle_private(
            &dkg23.transcript,
            &dkg23.replicas,
            &b23.public_bundle,
            &b23.replica_shares,
            &[1, 3],
            b"2of3-msg",
            b"",
            &mut rng,
        )
        .unwrap();
        assert_eq!(rep23.opened_z_slots, 1);
        assert!(pk23.verify(b"2of3-msg", &sig23.signature, b""));
    }

    #[test]
    fn mpc_wire_messages_roundtrip_and_validate_lengths() {
        let msg = MpcOfflineWireMessage::NonceSlotFinalized {
            bundle_id: 42,
            slot_idx: 3,
            from_node: 5,
            w1_encoded: serde_bytes::ByteBuf::from(vec![0xABu8; qtn_core::ring::W1_BYTES]),
            nonce_poseidon_commitment: [0x11u8; 32],
        };
        let raw = msg.encode_wire().unwrap();
        assert_eq!(MpcOfflineWireMessage::decode_wire(&raw).unwrap(), msg);

        let bad = MpcOfflineWireMessage::NonceSlotFinalized {
            bundle_id: 42,
            slot_idx: 3,
            from_node: 5,
            w1_encoded: serde_bytes::ByteBuf::from(vec![0u8; 10]),
            nonce_poseidon_commitment: [0x11u8; 32],
        };
        let bad_raw = bad.encode_wire().unwrap();
        assert!(MpcOfflineWireMessage::decode_wire(&bad_raw).is_err());
    }

    /// Gauss-Jordan inversion of `K x K` matrix `B_hat` in NTT domain (test helper only).
    fn invert_k_ntt(b_hat: &[[NttPoly; K]; K]) -> [[NttPoly; K]; K] {
        let mut inv = [[NttPoly([0i32; 256]); K]; K];
        for slot in 0..256 {
            let mut aug = [[0i32; 2 * K]; K];
            for r in 0..K {
                for c in 0..K {
                    aug[r][c] = b_hat[r][c].0[slot];
                }
                aug[r][K + r] = 1;
            }
            for col in 0..K {
                let pivot = (col..K).find(|&r| aug[r][col] != 0).expect("invertible B");
                aug.swap(col, pivot);
                let inv_p = inv_mod_q(aug[col][col]) as i64;
                for c in 0..(2 * K) {
                    aug[col][c] = mod_q(aug[col][c] as i64 * inv_p);
                }
                for r in 0..K {
                    if r == col || aug[r][col] == 0 {
                        continue;
                    }
                    let f = aug[r][col] as i64;
                    for c in 0..(2 * K) {
                        aug[r][c] = mod_q(aug[r][c] as i64 - f * (aug[col][c] as i64));
                    }
                }
            }
            for r in 0..K {
                for c in 0..K {
                    inv[r][c].0[slot] = aug[r][K + c];
                }
            }
        }
        inv
    }
}
