//! QuantumTrust Network (`qtn-mpc`) — Hardware-Accelerated Accountable Active MPC & Single-Stack
//! Threshold `ML-DSA-65` (`QTN-REFACTOR-TSS-V3` & `arXiv:2601.20917`).
//!
//! - [`gf2_128_hw`]: Hardware `vmull_p64` (`aarch64`) / `_mm_clmulepi64_si128` (`x86_64`) carryless
//!   `GF(2^128)` SPDZ MAC arithmetic and 128-way bit-sliced 24-bit interval comparators.
//! - [`aead_channel`]: 1-RTT mutual `ML-KEM-768` + `ML-DSA-65` handshake establishing direction-isolated
//!   `ChaCha20-Poly1305` streams, incremental [`aead_channel::EchoTranscriptHasher`] permits before
//!   `OpenWinner`, and [`aead_channel::SignedDisputeBroadcastFrame`] equivocation attribution.
//! - [`dabit_esc`]: ESC / KOS19 batch Schwartz-Zippel + carry-mask `daBit` compiler (~`4.0` core `Fq6`
//!   triples per `daBit` at `f = 4`).
//! - [`dkg`]: Dealerless `mod 9` `U[-4, 4]` `ML-DSA-65` DKG (`run_profile_p2_dkg`,
//!   `run_profile_p2_dkg_for_ids` supporting dynamic `NodeId > 20`) + `Poseidon2KoalaBear` commitments.
//! - [`offline`]: 6-round AEAD 16-slot pre-signature pipeline (`run_aead_presig_bundle_ceremony` &
//!   `ProfileP2NoncePreprocessor`) with offline bad-boundary `w_0` pre-filtering (`> 55%` online
//!   single-slot hit rate) and canonical CBOR [`qtn_core::stash::PreSigBundleManifestV3`].
//! - [`online`]: Pre-Open `GF(2^128)` MAC Sacrifice + Echo-Transcript gated online signing
//!   (`run_aead_online_sign_attempt`, `run_aead_online_sign_with_fault_isolation`,
//!   `mpc_sign_bundle_private`, `ProfileP2RejectionEvaluator`) with **zero rejected-`z` leakage**,
//!   non-slashable `ExcludeSilent` liveness recovery, and deterministic `Equivocation` / `InvalidShare`
//!   dispute evidence.

pub mod active;
pub mod aead_channel;
pub mod binding;
pub mod dabit_esc;
pub mod dkg;
pub mod gf256;
pub mod gf2_128_hw;
pub mod offline;
pub mod online;
pub mod shamir_mpc;
pub mod vetkd_trapdoor_dkg;
pub mod wire;

pub use dkg::{run_profile_p2_dkg, run_profile_p2_dkg_for_ids, ProfileP2DkgOutput};
pub use vetkd_trapdoor_dkg::{
    run_distributed_mp12_trapdoor_dkg_aead, run_distributed_mp12_trapdoor_reshare_aead,
    run_participant_mp12_trapdoor_dkg, DistributedMp12EpochMemberOut,
    EncryptedTrapdoorReshareEnvelope, ScopedAeadChannelEndpoint, TrapdoorMpcChannel,
};
pub use offline::{
    compute_node_bundle_commit_root, presig_manifest_v3_signing_digest,
    run_aead_presig_bundle_ceremony, AeadParticipantBundleOut, ProfileP2BundleOutput,
    ProfileP2NoncePreprocessor,
};
pub use online::{
    mpc_sign_bundle_private, run_aead_online_sign_attempt,
    run_aead_online_sign_with_fault_isolation, MpcPrivateRejectionReport, OnlineFaultInjection,
    OnlineWalEvent, ProfileP2RejectionEvaluator, SignAttemptOutcome, ThresholdDisputeEvidence,
};
pub use shamir_mpc::MpcMetrics;
pub use wire::{MpcOfflineWireMessage, MAX_MPC_WIRE_FRAME_BYTES};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead_channel::{verify_broadcast_equivocation_evidence, MpcPeerPrivateIdentity};
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    use qtn_core::ring::{
        compute_c_tilde, compute_mu, decompose, mat_vec_mul, mod_q, poly_mul, sample_in_ball,
        vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2, K, L,
    };
    use qtn_core::shamir::{lagrange_coefficients, NodeId};
    use qtn_core::signer::{
        replica_create_single_slot_share, RejectionEvaluator, SlotMaskOpening, ThresholdSignError,
    };
    use qtn_core::stash::{NonceSamplingMode, PreSigBundleManifestV3, PRESIG_BUNDLE_SLOTS_V3};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{Duration, Instant};

    #[test]
    fn profile_p2_traits_hit_rate_and_byzantine_tamper_detection_3_of_5_and_2_of_3() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x3005_2603);
        let party_ids = [2u32, 7, 15, 24, 31]; // exercises dynamic NodeId > 20!
        let dkg = run_profile_p2_dkg_for_ids("v3-ica-3of5-dyn", 2, 3, &party_ids, &mut rng)
            .expect("dynamic NodeId > 20 DKG");
        let pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();

        let pre = ProfileP2NoncePreprocessor::new(2);
        let eval = ProfileP2RejectionEvaluator;
        let bundle_out = pre
            .generate_bundle_with_commitments(
                77,
                &dkg.transcript,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
                &mut rng,
            )
            .unwrap();

        // Deterministic CBOR roundtrip of PreSigBundleManifestV3 (zero _hex strings).
        let manifest_cbor = bundle_out.manifest_v3.to_canonical_cbor().unwrap();
        let decoded_manifest = PreSigBundleManifestV3::from_canonical_cbor(&manifest_cbor).unwrap();
        assert_eq!(decoded_manifest, bundle_out.manifest_v3);
        assert_eq!(decoded_manifest.slot_w1_packed.len(), PRESIG_BUNDLE_SLOTS_V3);

        // Verify offline bad-boundary `w_0` pre-filtering raises single-slot FIPS 204 acceptance
        // strictly above 55% across random messages!
        let set = [2u32, 15, 31];
        let lam = lagrange_coefficients(&set);
        let s1: [Poly; L] = core::array::from_fn(|j| {
            set.iter().fold(Poly::ZERO, |acc, id| {
                acc.add(&dkg.replicas[id].s1_share[j].scale(lam[id]))
            })
        });
        let as1 = mat_vec_mul(&dkg.transcript.a_hat, &s1);
        let s2: [Poly; K] = core::array::from_fn(|k| dkg.transcript.t_full[k].sub(&as1[k]));
        let mut accepted_trials = 0usize;
        let total_trials = 64usize;
        for t_idx in 0..total_trials {
            let slot = t_idx % PRESIG_BUNDLE_SLOTS_V3;
            let y: [Poly; L] = core::array::from_fn(|j| {
                set.iter().fold(Poly::ZERO, |acc, id| {
                    acc.add(&bundle_out.replica_shares[id].y_shares[slot][j].scale(lam[id]))
                })
            });
            let w = mat_vec_mul(&dkg.transcript.a_hat, &y);
            let m = format!("hit-rate-probe-{t_idx}");
            let mu = compute_mu(&dkg.transcript.tr, m.as_bytes(), b"");
            let c_tilde = compute_c_tilde(&mu, &bundle_out.public_bundle.slots_w1_encoded[slot]);
            let c = sample_in_ball(&c_tilde);
            let z: [Poly; L] = core::array::from_fn(|j| y[j].add(&poly_mul(&c, &s1[j])));
            let v: [Poly; K] = core::array::from_fn(|k| w[k].sub(&poly_mul(&c, &s2[k])));
            let mut r0_ok = true;
            for k in 0..K {
                for n in 0..256 {
                    let (r1, r0) = decompose(v[k].0[n]);
                    if r1 != bundle_out.public_bundle.slots_w1_polys[slot][k].0[n]
                        || r0.abs() >= GAMMA2 - BETA
                    {
                        r0_ok = false;
                        break;
                    }
                }
            }
            if vec_inf_norm(&z) < GAMMA1 - BETA && r0_ok {
                accepted_trials += 1;
            }
        }
        let hit_rate = (accepted_trials * 100) / total_trials;
        assert!(
            hit_rate >= 55,
            "offline bad-boundary w_0 pre-filtering must achieve >= 55% single-slot hit rate, got {hit_rate}%"
        );

        // Private MPC lazy-slot signing (`opened_z_slots == 1`).
        let msg = b"TBSCertificate|v3-trait-check";
        let (priv_sig, report) = mpc_sign_bundle_private(
            &dkg.transcript,
            &dkg.replicas,
            &bundle_out.public_bundle,
            &bundle_out.replica_shares,
            &set,
            msg,
            b"",
            &mut rng,
        )
        .unwrap();
        assert_eq!(report.opened_z_slots, 1);
        assert!(pk.verify(msg, &priv_sig.signature, b""));

        // Single-slot trait evaluation + Byzantine share tampering attribution on winning slot.
        let win_slot = priv_sig.winning_slot;
        let shares: Vec<_> = set
            .iter()
            .map(|id| {
                replica_create_single_slot_share(
                    &dkg.transcript,
                    &dkg.replicas[id],
                    &bundle_out.public_bundle,
                    &bundle_out.replica_shares[id],
                    &set,
                    win_slot,
                    msg,
                    b"",
                )
                .unwrap()
            })
            .collect();
        let eval_sig = eval
            .evaluate_single_slot(
                &dkg.transcript,
                &bundle_out.public_bundle,
                &set,
                win_slot,
                &shares,
                None,
                None,
                None,
                msg,
                b"",
            )
            .unwrap()
            .expect("winning slot must accept");
        assert!(pk.verify(msg, &eval_sig.signature, b""));

        // Corrupt party 15's single-slot share -> caught inside MPC without releasing any forged sig!
        let mut bad_shares = shares;
        bad_shares[1].masked_z[0].0[0] = mod_q(bad_shares[1].masked_z[0].0[0] as i64 + 100_000);
        let openings: BTreeMap<NodeId, SlotMaskOpening> = set
            .iter()
            .map(|&id| {
                let mask_z = dkg.replicas[&id].open_disputed_slot_mask(&set, 77, win_slot as u32);
                (
                    id,
                    SlotMaskOpening {
                        node_id: id,
                        bundle_id: 77,
                        slot_idx: win_slot,
                        mask_z,
                    },
                )
            })
            .collect();
        let err = eval
            .evaluate_single_slot(
                &dkg.transcript,
                &bundle_out.public_bundle,
                &set,
                win_slot,
                &bad_shares,
                Some(&openings),
                Some(&dkg.replicas),
                Some(&bundle_out.replica_shares),
                msg,
                b"",
            )
            .unwrap_err();
        assert_eq!(
            err,
            ThresholdSignError::MaliciousShareDetected {
                disputed_slot: win_slot,
                culprits: vec![15],
            }
        );

        // 2-of-3 committee sanity check (additive 2PC Beaver path).
        let dkg23 = run_profile_p2_dkg("v3-2of3", 2, 2, 3, &mut rng).unwrap();
        let pk23 = ml_dsa_65::PublicKey::try_from_bytes(dkg23.transcript.pk_bytes).unwrap();
        let b23 = pre
            .generate_bundle_with_commitments(
                9,
                &dkg23.transcript,
                PRESIG_BUNDLE_SLOTS_V3,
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
            b"2of3-v3-msg",
            b"",
            &mut rng,
        )
        .unwrap();
        assert_eq!(rep23.opened_z_slots, 1);
        assert!(pk23.verify(b"2of3-v3-msg", &sig23.signature, b""));
    }

    #[test]
    fn aead_9_node_offline_presig_and_online_sign_fault_isolation_gates() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x9013_AEAD);
        let dkg = run_profile_p2_dkg("v3-aead-9of13", 2, 9, 13, &mut rng).unwrap();
        let pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();
        let quorum_9: Vec<NodeId> = (1..=9).collect();

        // 1. 9-node 16-slot AEAD offline pre-signature ceremony: LAN <= 350 ms, 30ms WAN <= 1.2 s!
        let t_lan = Instant::now();
        let lan_outs = run_aead_presig_bundle_ceremony(
            "qtn-devnet-v3",
            1,
            501,
            &dkg.transcript,
            &quorum_9,
            Duration::ZERO,
        )
        .expect("9-node LAN AEAD offline presig");
        let lan_ms = t_lan.elapsed().as_millis();
        eprintln!("9-node 16-slot AEAD offline presig (LAN): {lan_ms} ms");
        assert!(
            lan_ms <= 350,
            "9-node 16-slot AEAD offline presig LAN budget <= 350 ms exceeded: {lan_ms} ms"
        );
        assert_eq!(lan_outs.len(), 9);
        assert_eq!(lan_outs[0].aead_rounds, 6);
        assert_eq!(
            lan_outs[0].manifest.slot_w1_packed.len(),
            PRESIG_BUNDLE_SLOTS_V3
        );
        for out in &lan_outs[1..] {
            assert_eq!(out.manifest, lan_outs[0].manifest);
        }

        let t_wan = Instant::now();
        let wan_outs = run_aead_presig_bundle_ceremony(
            "qtn-devnet-v3",
            1,
            502,
            &dkg.transcript,
            &quorum_9,
            Duration::from_millis(30),
        )
        .expect("9-node 30ms WAN AEAD offline presig");
        let wan_ms = t_wan.elapsed().as_millis();
        eprintln!("9-node 16-slot AEAD offline presig (30ms WAN): {wan_ms} ms");
        assert!(
            wan_ms <= 1_200,
            "9-node 16-slot AEAD offline presig 30ms WAN budget <= 1200 ms exceeded: {wan_ms} ms"
        );
        assert_eq!(wan_outs.len(), 9);

        // 2. 9-node AEAD online signing (LAN <= 25 ms, zero rejected-z leakage, WAL barriers):
        let pub_b1 = lan_outs[0].public_bundle.clone();
        let shares_b1: BTreeMap<NodeId, _> = lan_outs
            .into_iter()
            .map(|o| (o.node_id, o.local_share))
            .collect();
        let msg = b"TBSCertificate|qtn-v3-aead-online-9of13";
        let ctx = b"qtn-pki/x509-tbs-v3";

        let t_on = Instant::now();
        let (outcome_ok, wal_ok) = run_aead_online_sign_attempt(
            "qtn-devnet-v3",
            1,
            0,
            &dkg.transcript,
            &dkg.replicas,
            &pub_b1,
            &shares_b1,
            &quorum_9,
            msg,
            ctx,
            &OnlineFaultInjection::default(),
            Duration::from_millis(150),
            Duration::ZERO,
        )
        .expect("honest 9-node AEAD online sign");
        let on_ms = t_on.elapsed().as_millis();
        eprintln!("9-node AEAD online sign (LAN): {on_ms} ms");
        assert!(
            on_ms <= 25,
            "9-node AEAD online sign LAN budget <= 25 ms exceeded: {on_ms} ms"
        );
        match outcome_ok {
            SignAttemptOutcome::Signed(sig, rep) => {
                assert_eq!(rep.opened_z_slots, 1, "zero rejected-z leakage");
                assert!(pk.verify(msg, &sig.signature, ctx));
                let w1 = &wal_ok[&1];
                assert_eq!(w1[0], OnlineWalEvent::ReserveBundle { bundle_id: 501 });
                assert!(matches!(
                    w1.last().unwrap(),
                    OnlineWalEvent::OpenWinnerSlot { bundle_id: 501, .. }
                ));
            }
            other => panic!("expected Signed, got {other:?}"),
        }

        // 3. Fault isolation:
        //    (a) f = 4 silent nodes (6..=9) -> `ExcludeSilent` (0 slashing!) + automatic fallback to
        //        live 9-signer subset `[1,2,3,4,5,10,11,12,13]` on fresh bundle!
        let all_13: Vec<NodeId> = (1..=13).collect();
        let outs_try0 = run_aead_presig_bundle_ceremony(
            "qtn-devnet-v3",
            1,
            601,
            &dkg.transcript,
            &all_13,
            Duration::ZERO,
        )
        .unwrap();
        let b_try0 = (
            outs_try0[0].public_bundle.clone(),
            outs_try0
                .into_iter()
                .map(|o| (o.node_id, o.local_share))
                .collect::<BTreeMap<_, _>>(),
        );
        let outs_try1 = run_aead_presig_bundle_ceremony(
            "qtn-devnet-v3",
            1,
            602,
            &dkg.transcript,
            &all_13,
            Duration::ZERO,
        )
        .unwrap();
        let b_try1 = (
            outs_try1[0].public_bundle.clone(),
            outs_try1
                .into_iter()
                .map(|o| (o.node_id, o.local_share))
                .collect::<BTreeMap<_, _>>(),
        );
        let silent_faults = OnlineFaultInjection {
            silent_nodes: BTreeSet::from([6, 7, 8, 9]),
            ..Default::default()
        };
        let (iso_out, excluded) = run_aead_online_sign_with_fault_isolation(
            "qtn-devnet-v3",
            1,
            &dkg.transcript,
            &dkg.replicas,
            &[b_try0.clone(), b_try1.clone()],
            &all_13,
            msg,
            ctx,
            &silent_faults,
            Duration::from_millis(25),
            Duration::ZERO,
        )
        .expect("silent-node isolation and retry");
        assert_eq!(excluded, BTreeSet::from([6, 7, 8, 9]));
        match iso_out {
            SignAttemptOutcome::Signed(sig, rep) => {
                assert_eq!(rep.opened_z_slots, 1);
                assert!(pk.verify(msg, &sig.signature, ctx));
            }
            other => panic!("expected Signed after silent exclusion, got {other:?}"),
        }

        //    (b) Active broadcast equivocator (#4) -> caught by EchoTranscriptHasher permit check,
        //        0 z opened, slashable `ThresholdDisputeEvidence::Equivocation` verified!
        let eq_fault = OnlineFaultInjection {
            equivocating_nodes: BTreeSet::from([4]),
            ..Default::default()
        };
        let (eq_out, eq_wal) = run_aead_online_sign_attempt(
            "qtn-devnet-v3",
            1,
            0,
            &dkg.transcript,
            &dkg.replicas,
            &b_try0.0,
            &b_try0.1,
            &quorum_9,
            msg,
            ctx,
            &eq_fault,
            Duration::from_millis(100),
            Duration::ZERO,
        )
        .unwrap();
        for events in eq_wal.values() {
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, OnlineWalEvent::OpenWinnerSlot { .. })),
                "OpenWinnerSlot MUST NOT fire when EchoTranscriptHasher detects equivocation"
            );
        }
        match eq_out {
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                culprit,
                frame_a,
                frame_b,
            }) => {
                assert_eq!(culprit, 4);
                let mut dsa_seed4 = [0u8; 32];
                dsa_seed4[0..4].copy_from_slice(&4u32.to_le_bytes());
                dsa_seed4[4..12].copy_from_slice(&1u64.to_le_bytes());
                dsa_seed4[15] = 0x77;
                let ident4 = MpcPeerPrivateIdentity::from_seeds(4, &dsa_seed4, &[0u8; 64]);
                let verified_culprit = verify_broadcast_equivocation_evidence(
                    &frame_a,
                    &frame_b,
                    &BTreeMap::from([(4, ident4.auth_pk)]),
                )
                .expect("cryptographically verifiable dual-frame equivocation");
                assert_eq!(verified_culprit, 4);
            }
            other => panic!("expected Dispute(Equivocation), got {other:?}"),
        }

        //    (c) Active share poisoner (#7) -> caught BEFORE opening accept/z by Pre-Open GF(2^128)
        //        MAC sacrifice gate, 0 z opened, attributed via Poseidon2 commitment!
        let poison_fault = OnlineFaultInjection {
            share_poisoning_nodes: BTreeSet::from([7]),
            ..Default::default()
        };
        let (poison_out, poison_wal) = run_aead_online_sign_attempt(
            "qtn-devnet-v3",
            1,
            0,
            &dkg.transcript,
            &dkg.replicas,
            &b_try1.0,
            &b_try1.1,
            &quorum_9,
            msg,
            ctx,
            &poison_fault,
            Duration::from_millis(100),
            Duration::ZERO,
        )
        .unwrap();
        for events in poison_wal.values() {
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, OnlineWalEvent::OpenWinnerSlot { .. })),
                "OpenWinnerSlot MUST NOT fire when Pre-Open MAC detects poisoned share"
            );
        }
        match poison_out {
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::InvalidShare {
                culprit,
                expected_poseidon_commitment,
                ..
            }) => {
                assert_eq!(culprit, 7);
                assert_eq!(
                    expected_poseidon_commitment,
                    dkg.share_commitments[&7]
                );
            }
            other => panic!("expected Dispute(InvalidShare), got {other:?}"),
        }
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
}
