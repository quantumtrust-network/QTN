//! V3 Online Private Rejection-Sampling MPC, Pre-Open MAC Gate & Fault-Isolated Dispute Mode
//! (`QTN-REFACTOR-TSS-V3` §4.2, §4.3 & §5.1).
//!
//! Key guarantees:
//! 1. **Zero Plaintext Rejected-`z` Leakage**: All four FIPS 204 rejection predicates
//!    (`||z||_∞ < γ_1 - β`, `||LowBits(w - c s_2)||_∞ < γ_2 - β` with `HighBits == w_1`,
//!    `||c t_0||_∞ < γ_2`, `weight(MakeHint) <= ω`) execute privately inside MPC, opening **ONLY
//!    a 1-bit `accept_slot` flag**. Rejected slots NEVER open `z` or `r_0`, immediately `Zeroize`,
//!    and trigger irreversible `ConsumeSlots` WAL tombstones.
//! 2. **Pre-Open MAC Sacrifice & Echo-Transcript Gate**: Before opening `accept_slot` or releasing
//!    the single winning slot's `z`, every participant verifies a hardware-accelerated `GF(2^128)`
//!    SPDZ MAC check (`gf2_128_mul`) and unanimous [`EchoTranscriptHasher`] `ML-DSA-65` permits,
//!    and syncs its durable `OpenWinner` WAL barrier.
//! 3. **Silent-Peer Liveness Isolation (`ExcludeSilent`) vs On-Demand Dispute (`Equivocation` /
//!    `InvalidShare`)**: Unresponsive/partitioned peers trigger `ExcludeSilent` (**0 false
//!    slashing**, automatic retry on an alternate live `t`-subset), whereas active equivocation or
//!    poisoned shares freeze the round with **0 secret leakage** and emit verifiable on-chain
//!    slashing evidence.

use crate::aead_bitsliced_circuit::{AeadActorMpcEngine, PackedShareBits};
use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, verify_broadcast_equivocation_evidence,
    AeadRoundFrame, EchoDisputeTrigger, EchoPermitVote, EchoTranscriptHasher,
    MpcAeadHandshakeMsg, MpcPeerPrivateIdentity, SignedDisputeBroadcastFrame,
};
use crate::shamir_mpc::{FqBatch, MpcMetrics, MpcSession};
use cbor2::Cbor;
use qtn_core::bitsliced_mpc::{
    identify_dispute_attribution, WireReplicaSlotDisputePacket,
};
use qtn_core::dkg::{PqKeyTranscript, ReplicaState};
use qtn_core::ring::{
    compute_c_tilde, compute_mu, make_hint_vec, mat_vec_mul, mod_q, os_seeded_rng, poly_mul,
    sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA, PK_BYTES, Q,
};
use qtn_core::shamir::{validate_signer_set, NodeId};
use qtn_core::signer::{
    identify_single_slot_culprits, release_gate_accepts, replica_create_single_slot_share,
    CombinedThresholdSignature, RejectionEvaluator, SingleSlotSigShare, SlotMaskOpening,
    ThresholdSignError,
};
use qtn_core::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use rand::Rng;
use serde_bytes::ByteBuf;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Audit telemetry proving zero plaintext rejected-slot exposure during private MPC signing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MpcPrivateRejectionReport {
    /// Number of candidate slots evaluated and privately rejected without ever opening `z_sum`.
    pub rejected_slots_zeroized: usize,
    /// Number of candidate slots whose `z_sum` was opened in plaintext (`0` on failure, `1` on success).
    pub opened_z_slots: usize,
    pub winning_slot: Option<usize>,
    pub metrics: MpcMetrics,
}

/// On-chain slashable evidence produced by On-Demand Dispute Mode (`QTN-REFACTOR-TSS-V3` §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ThresholdDisputeEvidence {
    /// Two valid `ML-DSA-65`-signed frames from `culprit` for the exact same `(session_id, round)`
    /// with distinct `payload_sha3` digests (`slash_l2_signer`).
    Equivocation {
        culprit: NodeId,
        frame_a: SignedDisputeBroadcastFrame,
        frame_b: SignedDisputeBroadcastFrame,
    },
    /// Active share poisoning detected by Pre-Open MAC / carry-envelope gate and attributed via
    /// zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` proofs against anchored `Poseidon2KoalaBear`
    /// commitments without opening `masked_z`, `v_pub`, or any secret share (`TS-02`, `TS-06`).
    InvalidShare {
        culprit: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        expected_poseidon_commitment: [u8; 32],
        observed_share_digest: [u8; 32],
        dispute_packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
    },
}

impl ThresholdDisputeEvidence {
    pub fn culprit_node_id(&self) -> NodeId {
        match self {
            Self::Equivocation { culprit, .. } | Self::InvalidShare { culprit, .. } => *culprit,
        }
    }
}

/// Outcome of a single V3 online threshold signing attempt (`QTN-REFACTOR-TSS-V3` §4.3).
#[derive(Clone, Debug)]
pub enum SignAttemptOutcome {
    /// Verified standard FIPS 204 `ML-DSA-65` signature (`3,309 B`) + zero-leakage telemetry.
    Signed(CombinedThresholdSignature, MpcPrivateRejectionReport),
    /// All candidate slots in this bundle were honestly rejected (`0` `z` opened; retry fresh bundle).
    AllSlotsRejected {
        bundle_id: u64,
        evaluated_slots: usize,
    },
    /// Non-slashable liveness timeout: `silent_nodes` failed to respond before deadline (`0` false
    /// slashing; exclude `silent_nodes` on `attempt + 1` with a fresh bundle & alternate `t`-subset).
    ExcludeSilent { silent_nodes: BTreeSet<NodeId> },
    /// Active Byzantine attack caught with **0 secret/rejected-`z` leakage** and deterministic
    /// slashable evidence.
    Dispute(ThresholdDisputeEvidence),
}

/// WAL lifecycle events recorded by each isolated signer actor (`QTN-REFACTOR-TSS-V3` §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineWalEvent {
    ReserveBundle { bundle_id: u64 },
    ConsumeRejectedSlot { bundle_id: u64, slot_idx: u8 },
    OpenWinnerSlot {
        bundle_id: u64,
        slot_idx: u8,
        echo_digest: [u8; 32],
    },
}

/// Pure-Rust dealerless private MPC [`RejectionEvaluator`] (zero ring-Pedersen blinders).
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfileP2RejectionEvaluator;

/// Computes `[v]_p = [w - c * s_2]_p = A * [z]_p - c * t_full (mod q)` locally (`0` rounds).
fn local_w_minus_cs2(
    transcript: &PqKeyTranscript,
    z_sh: &FqBatch,
    ct_full: &[Poly; K],
    additive_2pc: bool,
) -> FqBatch {
    let m = z_sh.num_parties();
    let mut v_shares = vec![Vec::with_capacity(K * 256); m];
    for p in 0..m {
        let mut z_p: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| z_sh.shares[p][j * 256 + n]))
        });
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_p);
        for poly in &mut z_p {
            poly.zeroize();
        }
        for k_idx in 0..K {
            for n in 0..256 {
                let ct_val = if additive_2pc && p != 0 {
                    0
                } else {
                    ct_full[k_idx].0[n]
                };
                v_shares[p].push(mod_q(lhs_a[k_idx].0[n] as i64 - ct_val as i64));
            }
        }
    }
    FqBatch::new(v_shares)
}

/// Exact per-coefficient shift & limit for checking `decompose(x).0 == w1` via
/// `((x - w1 * 2*GAMMA2 + shift) mod q) < limit`.
fn build_bucket_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let (s, lim) = if w1 == 0 {
                (GAMMA2, (two_g2 + 1) as u32)
            } else {
                (GAMMA2 - 1, two_g2 as u32)
            };
            shifts.push(mod_q(-(w1 as i64) * (two_g2 as i64) + s as i64));
            limits.push(lim);
        }
    }
    (shifts, limits)
}

/// Exact per-coefficient shift & limit for the deterministic honest `HighBits` carry envelope
/// `HighBits(v) ∈ {(w1 - 1) mod 16, w1, (w1 + 1) mod 16}` (`||c * s_2||_inf <= BETA = 196` can
/// NEVER cross more than 1 adjacent `2*GAMMA2` bucket!). Evaluated 100% privately inside MPC!
fn build_envelope_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let low_b = (w1 - 1).rem_euclid(16);
            let start = if low_b == 0 {
                qtn_core::ring::Q - GAMMA2
            } else {
                low_b * two_g2 - GAMMA2 + 1
            };
            let includes_zero_bucket = matches!(w1, 15 | 0 | 1);
            let extra = u32::from(includes_zero_bucket);
            shifts.push(mod_q(-(start as i64)));
            limits.push((3 * two_g2) as u32 + extra);
        }
    }
    (shifts, limits)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_slot_private_mpc<R: Rng>(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    mu: &[u8; 64],
    slot: usize,
    per_signer_z: &[&[Poly; L]],
    msg: &[u8],
    ctx: &[u8],
    report: &mut MpcPrivateRejectionReport,
    rng: &mut R,
) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError> {
    let t = signer_set.len();
    let f_online = (t - 1) / 2;
    let dealer_count = (f_online + 1).max(2).min(t);
    let mut sess = MpcSession::new(signer_set, f_online.max(1), dealer_count, rng)
        .map_err(ThresholdSignError::InvalidInput)?;

    // 1. Each online signer re-shares its PRF-masked additive response across `signer_set`.
    //    Summing the `t` Shamir sharings cancels pairwise zero-sum masks inside MPC without ever
    //    reconstructing `z` in plaintext!
    let mut z_sh = FqBatch::zeros(t, L * 256);
    for p in 0..t {
        let mut z_flat = Vec::with_capacity(L * 256);
        for poly in per_signer_z[p] {
            z_flat.extend_from_slice(&poly.0);
        }
        let z_term = sess.dealer_share_fq(p, &z_flat);
        z_flat.zeroize();
        z_sh = sess.add_fq_batch(&z_sh, &z_term);
    }

    let c_tilde = compute_c_tilde(mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    // 2. Local `[v] = [w - c * s_2] = A * [z] - c * t_full (mod q)` (`0` rounds).
    let ct_full: [Poly; K] =
        core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
    let v_sh = local_w_minus_cs2(transcript, &z_sh, &ct_full, sess.additive_2pc);

    // 3. Deterministic In-MPC Carry-Envelope Gate (`HighBits(v) ∈ {w1 - 1, w1, w1 + 1} mod 16`):
    //    Catches any tampered share privately inside MPC BEFORE opening `accept_slot` or `z`!
    let expected_w1 = &pub_bundle.slots_w1_polys[slot];
    let (env_shifts, env_limits) = build_envelope_shifts_and_limits(expected_w1);
    let env_v = sess.add_fq_const_batch(&v_sh, &env_shifts);
    let env_bits = sess
        .a2b_mod_q(&env_v)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_lt = sess
        .lt_const_batch(&env_bits, &env_limits)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_all_ok = sess
        .and_reduce_all(&env_lt)
        .map_err(ThresholdSignError::InvalidInput)?;
    let env_open = sess
        .open_bits(&env_all_ok)
        .map_err(ThresholdSignError::InvalidInput)?;
    if env_open[0] != 1 {
        accumulate_metrics(&mut report.metrics, sess.metrics);
        return Err(ThresholdSignError::MaliciousShareDetected {
            disputed_slot: slot,
            culprits: Vec::new(),
        });
    }

    // 4. Public FIPS 204 Check 3a: `||c * t_0||_∞ < GAMMA2`.
    let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
    let ct0_ok = vec_inf_norm(&ct0) < GAMMA2;
    let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(expected_w1);

    let mut accepted = false;
    if ct0_ok {
        let z_shift_const = vec![GAMMA1 - BETA - 1; L * 256];
        let z_shift = sess.add_fq_const_batch(&z_sh, &z_shift_const);
        let z_bits = sess
            .a2b_mod_q(&z_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let z_limits = vec![(2 * (GAMMA1 - BETA) - 1) as u32; L * 256];
        let z_lt = sess
            .lt_const_batch(&z_bits, &z_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_z = sess
            .and_reduce_all(&z_lt)
            .map_err(ThresholdSignError::InvalidInput)?;

        let two_g2 = 2 * GAMMA2;
        let mut r0_shifts = Vec::with_capacity(K * 256);
        for k_idx in 0..K {
            for &w1 in &expected_w1[k_idx].0 {
                r0_shifts.push(mod_q(
                    -(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64,
                ));
            }
        }
        let r0_shift = sess.add_fq_const_batch(&v_sh, &r0_shifts);
        let r0_bits = sess
            .a2b_mod_q(&r0_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let r0_limits = vec![(2 * (GAMMA2 - BETA) - 1) as u32; K * 256];
        let r0_lt = sess
            .lt_const_batch(&r0_bits, &r0_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_r0_w1 = sess
            .and_reduce_all(&r0_lt)
            .map_err(ThresholdSignError::InvalidInput)?;

        let mut ct0_plus_shift = Vec::with_capacity(K * 256);
        for k_idx in 0..K {
            for n in 0..256 {
                let idx = k_idx * 256 + n;
                ct0_plus_shift.push(mod_q(ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64));
            }
        }
        let h_shift = sess.add_fq_const_batch(&v_sh, &ct0_plus_shift);
        let h_bits = sess
            .a2b_mod_q(&h_shift)
            .map_err(ThresholdSignError::InvalidInput)?;
        let h_same = sess
            .lt_const_batch(&h_bits, &bucket_limits)
            .map_err(ThresholdSignError::InvalidInput)?;
        let hint_bits = sess.not_batch(&h_same);
        let hint_weight_bits = sess
            .popcount_bits(&hint_bits, 11)
            .map_err(ThresholdSignError::InvalidInput)?;
        let ok_hint = sess
            .lt_const_batch(&hint_weight_bits, &[(OMEGA + 1) as u32])
            .map_err(ThresholdSignError::InvalidInput)?;

        let ok_12 = sess
            .and_batch(&ok_z, &ok_r0_w1)
            .map_err(ThresholdSignError::InvalidInput)?;
        let accept_bit = sess
            .and_batch(&ok_12, &ok_hint)
            .map_err(ThresholdSignError::InvalidInput)?;
        let accept_open = sess
            .open_bits(&accept_bit)
            .map_err(ThresholdSignError::InvalidInput)?;
        accepted = accept_open[0] == 1;
    }

    if !accepted {
        // Honestly rejected slot: `z_sh` and `v_sh` drop & zeroize without EVER opening `z_sum`!
        report.rejected_slots_zeroized += 1;
        accumulate_metrics(&mut report.metrics, sess.metrics);
        return Ok(None);
    }

    // 5. WINNING SLOT ONLY: open `z_sum`, reconstruct hints, and verify independent `fips204` gate!
    let mut z_flat = sess
        .open_fq(&z_sh)
        .map_err(ThresholdSignError::InvalidInput)?;
    report.opened_z_slots += 1;
    report.winning_slot = Some(slot);
    accumulate_metrics(&mut report.metrics, sess.metrics);

    let mut z_sum: [Poly; L] = core::array::from_fn(|j| {
        Poly(core::array::from_fn(|n| z_flat[j * 256 + n]))
    });
    z_flat.zeroize();

    let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
    let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct_full[k_idx]));
    let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
    let w_minus_cs2_plus_ct0: [Poly; K] =
        core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
    let (h_vec, hint_weight) = make_hint_vec(&neg_ct0, &w_minus_cs2_plus_ct0);
    if hint_weight > OMEGA {
        for p in &mut z_sum {
            p.zeroize();
        }
        return Err(ThresholdSignError::SelfVerificationFailed { slot });
    }

    let mut sig_bytes = sig_encode(&c_tilde, &z_sum, &h_vec);
    for p in &mut z_sum {
        p.zeroize();
    }
    if !release_gate_accepts(transcript, msg, ctx, &sig_bytes) {
        sig_bytes.zeroize();
        return Err(ThresholdSignError::SelfVerificationFailed { slot });
    }
    Ok(Some(CombinedThresholdSignature {
        signature: sig_bytes,
        winning_slot: slot,
        evaluated_slots: slot + 1,
    }))
}

fn accumulate_metrics(dst: &mut MpcMetrics, src: MpcMetrics) {
    dst.logical_rounds += src.logical_rounds;
    dst.gf256_and_gates += src.gf256_and_gates;
    dst.fq_multiplications += src.fq_multiplications;
    dst.dabits_consumed += src.dabits_consumed;
    dst.edabits_consumed += src.edabits_consumed;
    dst.wire_bytes_exchanged += src.wire_bytes_exchanged;
}

impl RejectionEvaluator for ProfileP2RejectionEvaluator {
    fn evaluate_single_slot(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        slot_idx: usize,
        shares: &[SingleSlotSigShare],
        slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
        replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
        nonce_shares_for_audit: Option<&BTreeMap<NodeId, ReplicaNonceBundleShare>>,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError> {
        validate_signer_set(signer_set, transcript.threshold)
            .map_err(ThresholdSignError::InvalidInput)?;
        if shares.len() != transcript.threshold {
            return Err(ThresholdSignError::InvalidInput(format!(
                "expected {} shares, got {}",
                transcript.threshold,
                shares.len()
            )));
        }
        let expected_set: BTreeSet<NodeId> = signer_set.iter().copied().collect();
        let mut by_node: BTreeMap<NodeId, &SingleSlotSigShare> = BTreeMap::new();
        for sh in shares {
            if sh.bundle_id != pub_bundle.bundle_id || sh.slot_idx != slot_idx {
                return Err(ThresholdSignError::InvalidInput(
                    "share (bundle_id, slot_idx) mismatch".into(),
                ));
            }
            if !expected_set.contains(&sh.node_id) || by_node.insert(sh.node_id, sh).is_some() {
                return Err(ThresholdSignError::InvalidInput(format!(
                    "unexpected or duplicate node_id {}",
                    sh.node_id
                )));
            }
        }
        let mu = compute_mu(&transcript.tr, msg, ctx);
        let per_z: Vec<&[Poly; L]> = signer_set.iter().map(|id| &by_node[id].masked_z).collect();
        let mut rng = os_seeded_rng();
        let mut report = MpcPrivateRejectionReport::default();
        match evaluate_single_slot_private_mpc(
            transcript,
            pub_bundle,
            signer_set,
            &mu,
            slot_idx,
            &per_z,
            msg,
            ctx,
            &mut report,
            &mut rng,
        ) {
            Ok(res) => Ok(res),
            Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
                let c_poly = sample_in_ball(&c_tilde);
                let culprits = identify_single_slot_culprits(
                    transcript,
                    pub_bundle,
                    signer_set,
                    disputed_slot,
                    shares,
                    &c_poly,
                    slot_openings_for_audit,
                    replicas_for_audit,
                    nonce_shares_for_audit,
                );
                Err(ThresholdSignError::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                })
            }
            Err(e) => Err(e),
        }
    }
}

/// True zero-gateway-exposure Profile P2 signing ceremony: each replica lazily computes ONLY one
/// candidate slot share at a time and re-shares it directly into the `t`-signer MPC session.
///
/// No gateway or aggregator EVER receives a multi-slot share bundle or observes any rejected `z_sum`.
#[allow(clippy::too_many_arguments)]
pub fn mpc_sign_bundle_private<R: Rng>(
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    rng: &mut R,
) -> Result<(CombinedThresholdSignature, MpcPrivateRejectionReport), ThresholdSignError> {
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    for &id in signer_set {
        if !replicas.contains_key(&id) || !nonce_shares.contains_key(&id) {
            return Err(ThresholdSignError::InvalidInput(format!(
                "missing replica or nonce share for signer {}",
                id
            )));
        }
    }

    let mu = compute_mu(&transcript.tr, msg, ctx);
    let mut report = MpcPrivateRejectionReport::default();

    for slot in 0..pub_bundle.bundle_width {
        let mut slot_shares = Vec::with_capacity(signer_set.len());
        for &id in signer_set {
            let single = replica_create_single_slot_share(
                transcript,
                &replicas[&id],
                pub_bundle,
                &nonce_shares[&id],
                signer_set,
                slot,
                msg,
                ctx,
            )?;
            slot_shares.push(single);
        }
        let per_z: Vec<&[Poly; L]> = slot_shares.iter().map(|s| &s.masked_z).collect();
        let res = evaluate_single_slot_private_mpc(
            transcript,
            pub_bundle,
            signer_set,
            &mu,
            slot,
            &per_z,
            msg,
            ctx,
            &mut report,
            rng,
        );
        match res {
            Ok(Some(sig)) => return Ok((sig, report)),
            Ok(None) => continue,
            Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
                let c_poly = sample_in_ball(&c_tilde);
                let culprits = identify_single_slot_culprits(
                    transcript,
                    pub_bundle,
                    signer_set,
                    disputed_slot,
                    &slot_shares,
                    &c_poly,
                    None,
                    Some(replicas),
                    Some(nonce_shares),
                );
                return Err(ThresholdSignError::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                });
            }
            Err(e) => return Err(e),
        }
    }
    Err(ThresholdSignError::AllSlotsRejected {
        bundle_width: pub_bundle.bundle_width,
    })
}

// ============================================================================
// Multi-Actor Fast Bit-Sliced AEAD Online Signing + Fault Isolation (`W2A.4`)
// ============================================================================

/// Injected Byzantine / network fault hooks for deterministic unit & chaos testing of `W2A.4`.
#[derive(Clone, Debug, Default)]
pub struct OnlineFaultInjection {
    /// Peers that drop offline / remain silent during the attempt (`ExcludeSilent`, 0 slashing!).
    pub silent_nodes: BTreeSet<NodeId>,
    /// Peers that equivocate on broadcast frames (sending altered signed payloads to a peer).
    pub equivocating_nodes: BTreeSet<NodeId>,
    /// Peers that add a malicious perturbation `delta != 0` to their secret share `z^{(i)}`.
    pub share_poisoning_nodes: BTreeSet<NodeId>,
    /// Peers that corrupt ONLY their local `GF(2^128)` SPDZ MAC tag share while keeping all
    /// Shamir bit openings and norm envelopes honest (`T06` negative gate test).
    pub corrupt_mac_tag_nodes: BTreeSet<NodeId>,
    /// Core MPC parties that consistently flip a gate output wire across all `AND` / Pre-Open
    /// phases (`TS-01` negative gate test: caught by Pre-Open `BGIN19` `dZK` with `0` bits opened).
    pub corrupt_gate_output_nodes: BTreeSet<NodeId>,
}

/// Wire envelope carrying a peer's `ML-DSA-65`-signed broadcast frame together with its masked
/// slot contribution bytes (`T07`: genuine wire-captured equivocation evidence, zero retrospective
/// key reconstruction).
#[derive(Clone, Debug, Cbor)]
struct WireSignedMaskedBroadcast {
    #[cbor(key = 1)]
    signed_header: SignedDisputeBroadcastFrame,
    #[cbor(key = 2)]
    payload: ByteBuf,
}

/// Runs ONE online threshold signing attempt across `signer_set` (`|M| = t = 2f + 1`) independent
/// actor threads over `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` `MpcAeadLink` streams
/// with fresh OS-CSPRNG actor identities (`T04`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_attempt(
    chain_id: &str,
    exec_epoch: u64,
    attempt_no: u8,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeMap<NodeId, Vec<OnlineWalEvent>>), String> {
    run_aead_online_sign_attempt_with_identities(
        chain_id,
        exec_epoch,
        attempt_no,
        transcript,
        replicas,
        pub_bundle,
        nonce_shares,
        signer_set,
        None,
        msg,
        ctx,
        faults,
        recv_timeout,
        simulated_wan_rtt,
    )
}

/// Runs ONE online threshold signing attempt across `signer_set` (`|M| = t = 2f + 1`) independent
/// actor threads over `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` `MpcAeadLink` streams:
/// - Isolated per-actor `os_seeded_rng()` & multi-dealer secret-shared `GF(2^8)` masking (`T04`, `T05`),
/// - Cross-party hardware `GF(2^128)` SPDZ MAC commitment-and-open gate (`authenticate_and_open_bits_with_spdz_mac`)
///   + `EchoTranscriptHasher` quorum permit verification strictly BEFORE `OpenWinner` (`T06`),
/// - Wire-captured `SignedDisputeBroadcastFrame` equivocation evidence & zero-knowledge Plonky3
///   `SignDisputeAir` share-poisoning attribution without inspecting private `replicas` (`T07`),
/// - Durable WAL barriers (`ReserveBundle` -> `ConsumeRejectedSlot` -> `OpenWinnerSlot`, `T08`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_attempt_with_identities(
    chain_id: &str,
    exec_epoch: u64,
    attempt_no: u8,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_shares: &BTreeMap<NodeId, ReplicaNonceBundleShare>,
    signer_set: &[NodeId],
    peer_identities: Option<BTreeMap<NodeId, MpcPeerPrivateIdentity>>,
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeMap<NodeId, Vec<OnlineWalEvent>>), String> {
    validate_signer_set(signer_set, transcript.threshold)?;
    if signer_set.windows(2).any(|w| w[0] >= w[1]) {
        return Err("ONLINE_SIGNER_SET_NOT_SORTED".into());
    }
    if pub_bundle.bundle_width == 0 || pub_bundle.bundle_width > qtn_zk::threshold::SLOTS {
        return Err(format!(
            "INVALID_ONLINE_BUNDLE_WIDTH: {} outside 1..={}",
            pub_bundle.bundle_width,
            qtn_zk::threshold::SLOTS
        ));
    }
    let t = signer_set.len();
    let f = ((t - 1) / 2).max(1);
    if t < 2 * f + 1 {
        return Err("ONLINE_ACTIVE_MPC_REQUIRES_2F_PLUS_1_SIGNERS".into());
    }

    let mut session_id = [0u8; 32];
    {
        let mut h = Sha3_256::new();
        h.update(b"QTN-AEAD-ONLINE-SIGN-V3|");
        h.update(chain_id.as_bytes());
        h.update(exec_epoch.to_be_bytes());
        h.update(pub_bundle.bundle_id.to_be_bytes());
        h.update([attempt_no]);
        for &id in signer_set {
            h.update(id.to_be_bytes());
        }
        h.update(Sha3_256::digest(msg));
        h.update(ctx);
        session_id.copy_from_slice(&h.finalize());
    }

    // Build per-actor identity keys (`T04`: fresh OS-CSPRNG when `peer_identities` is `None`;
    // `T07`: ZERO `privs_for_dispute` copy kept outside the actors!).
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    let mut roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = BTreeMap::new();
    match peer_identities {
        Some(mut provided) => {
            for &id in signer_set {
                let ident = provided
                    .remove(&id)
                    .ok_or_else(|| format!("MISSING_ONLINE_PEER_IDENTITY_FOR_NODE_{id}"))?;
                if ident.node_id != id {
                    return Err("MISMATCHED_ONLINE_PEER_IDENTITY_NODE_ID".into());
                }
                roster_pks.insert(id, ident.auth_pk);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
        None => {
            let mut id_rng = os_seeded_rng();
            for &id in signer_set {
                let ident = MpcPeerPrivateIdentity::generate_random(id, &mut id_rng);
                roster_pks.insert(id, ident.auth_pk);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
    }

    let mut hs_txs = BTreeMap::new();
    let mut hs_rxs = BTreeMap::new();
    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    let mut permit_txs = BTreeMap::new();
    let mut permit_rxs = BTreeMap::new();
    for &b in signer_set {
        let (itx, irx) = mpsc::channel::<AeadRoundFrame>();
        inbox_txs.insert(b, itx);
        inbox_rxs.insert(b, irx);
    }
    for &a in signer_set {
        for &b in signer_set {
            if a == b {
                continue;
            }
            let (htx, hrx) = mpsc::channel::<MpcAeadHandshakeMsg>();
            hs_txs.insert((a, b), htx);
            hs_rxs.insert((a, b), hrx);
            let (ptx, prx) = mpsc::channel::<EchoPermitVote>();
            permit_txs.insert((a, b), ptx);
            permit_rxs.insert((a, b), prx);
        }
    }

    enum ActorResult {
        Signed(
            CombinedThresholdSignature,
            MpcPrivateRejectionReport,
            Vec<OnlineWalEvent>,
        ),
        AllRejected(usize, Vec<OnlineWalEvent>),
        SilentTimeout(BTreeSet<NodeId>, Vec<OnlineWalEvent>),
        EchoDivergence {
            abort_err: Option<String>,
            wire_signed_frames: Vec<SignedDisputeBroadcastFrame>,
            wal: Vec<OnlineWalEvent>,
        },
        PoisonedSlot {
            slot_idx: usize,
            dispute_packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
            wal: Vec<OnlineWalEvent>,
        },
    }

    let pubs_ref = &pubs;
    let pks_ref = &roster_pks;

    let actor_results: Vec<(NodeId, ActorResult)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(t);
        for (actor_idx, &my_id) in signer_set.iter().enumerate() {
            let local_ident = privs.remove(&my_id).unwrap();
            let my_rep = replicas[&my_id].clone();
            let my_nonce = nonce_shares[&my_id].clone();
            let is_silent = faults.silent_nodes.contains(&my_id);
            let is_equivocator = faults.equivocating_nodes.contains(&my_id);
            let is_poisoner = faults.share_poisoning_nodes.contains(&my_id);
            let is_mac_corruptor = faults.corrupt_mac_tag_nodes.contains(&my_id);
            let is_gate_corruptor = faults.corrupt_gate_output_nodes.contains(&my_id);

            let mut my_hs_tx = BTreeMap::new();
            let mut my_hs_rx = BTreeMap::new();
            let my_ftx: Vec<Option<mpsc::Sender<AeadRoundFrame>>> = signer_set
                .iter()
                .map(|&peer| {
                    if peer == my_id {
                        None
                    } else {
                        Some(inbox_txs[&peer].clone())
                    }
                })
                .collect();
            let my_inbox_rx = inbox_rxs.remove(&my_id).unwrap();
            let mut my_ptx = BTreeMap::new();
            let mut my_prx = BTreeMap::new();
            for &peer in signer_set {
                if peer == my_id {
                    continue;
                }
                my_hs_tx.insert(peer, hs_txs.remove(&(my_id, peer)).unwrap());
                my_hs_rx.insert(peer, hs_rxs.remove(&(peer, my_id)).unwrap());
                my_ptx.insert(peer, permit_txs.remove(&(my_id, peer)).unwrap());
                my_prx.insert(peer, permit_rxs.remove(&(peer, my_id)).unwrap());
            }

            handles.push(scope.spawn(move || -> Result<(NodeId, ActorResult), String> {
                let mut wal = Vec::new();
                if is_silent {
                    return Ok((
                        my_id,
                        ActorResult::SilentTimeout(BTreeSet::from([my_id]), wal),
                    ));
                }

                // WAL Invariant 1: Exclusive bundle `Reserve` synced BEFORE any network packet!
                wal.push(OnlineWalEvent::ReserveBundle {
                    bundle_id: pub_bundle.bundle_id,
                });

                // Round 1: 1-RTT Mutual Handshake with per-peer timeout classification.
                let mut pendings = BTreeMap::new();
                for &peer in signer_set {
                    if peer == my_id {
                        continue;
                    }
                    let (hs_msg, pend) = initiate_handshake_half(
                        chain_id,
                        exec_epoch,
                        session_id,
                        &local_ident,
                        &pubs_ref[&peer],
                    )?;
                    let _ = my_hs_tx[&peer].send(hs_msg);
                    pendings.insert(peer, pend);
                }
                if !simulated_wan_rtt.is_zero() {
                    std::thread::sleep(simulated_wan_rtt);
                }
                let mut links: Vec<Option<crate::aead_channel::MpcAeadLink>> =
                    Vec::with_capacity(t);
                let mut silent_detected = BTreeSet::new();
                for &peer in signer_set {
                    if peer == my_id {
                        links.push(None);
                        continue;
                    }
                    match my_hs_rx[&peer].recv_timeout(recv_timeout) {
                        Ok(inc) => {
                            let link = finalize_handshake_half(
                                pendings.remove(&peer).unwrap(),
                                &local_ident,
                                &pubs_ref[&peer],
                                &inc,
                            )?;
                            links.push(Some(link));
                        }
                        Err(_) => {
                            silent_detected.insert(peer);
                            links.push(None);
                        }
                    }
                }
                if !silent_detected.is_empty() {
                    return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                }

                let mut echo = EchoTranscriptHasher::new(chain_id, session_id, signer_set);
                let round_no = std::cell::Cell::new(0u64);
                let early_frames = std::cell::RefCell::new(Vec::<AeadRoundFrame>::new());
                let mut wire_signed_history: Vec<SignedDisputeBroadcastFrame> = Vec::new();

                let online_gates_for_slots = |n_slots: usize| -> usize {
                    let k_d = (f + 1).min(7);
                    let mut csa_tr = 0usize;
                    let mut rem = k_d;
                    while rem > 2 {
                        let tr = rem / 3;
                        csa_tr += tr;
                        rem = 2 * tr + (rem % 3);
                    }
                    let mask_w = n_slots * (L + K) * 256;
                    let chk_w = n_slots * (3 * K + L) * 256;
                    (csa_tr * 25 + 436) * mask_w + 87 * chk_w + 32_768 * n_slots + 8_192
                };
                let first_wave_slots = pub_bundle.bundle_width.min(4);

                // Initialize isolated per-actor 128-way bit-sliced `GF(2^4) ⊂ GF(2^128)` Shamir + `BGIN19` `dZK` engine.
                // Pre-reserve exact capacity for Wave 1 (`4` slots -> ~58.2% immediate hit in ~190 ms); if Wave 1
                // rejects all 4 slots, Wave 2 bulk-reserves the remaining 12 slots in 1 RTT (0 mid-circuit refills).
                let mut engine = match AeadActorMpcEngine::bootstrap_with_max_words(
                    my_id,
                    signer_set,
                    f,
                    online_gates_for_slots(first_wave_slots),
                    65_536,
                    |phase, mut per_peer| {
                        round_no.set(round_no.get() + 1);
                        let rno = round_no.get();
                        let mut out_map = BTreeMap::new();
                        if let Some(self_bytes) = per_peer.remove(&my_id) {
                            out_map.insert(my_id, Zeroizing::new(self_bytes));
                        }
                        for step in 1..t {
                            let p_idx = (actor_idx + step) % t;
                            let target = signer_set[p_idx];
                            let bytes = per_peer.remove(&target).unwrap_or_default();
                            let frame = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .seal_round_frame_owned(rno, 22, phase, bytes)?;
                            let _ = my_ftx[p_idx].as_ref().unwrap().send(frame);
                        }
                        if !simulated_wan_rtt.is_zero() {
                            std::thread::sleep(simulated_wan_rtt);
                        }
                        let mut got = 0usize;
                        {
                            let mut ef = early_frames.borrow_mut();
                            let mut idx_e = 0usize;
                            while idx_e < ef.len() {
                                if ef[idx_e].round == rno && ef[idx_e].domain == 22 {
                                    let frame = ef.swap_remove(idx_e);
                                    let sender = frame.sender;
                                    let p_idx = signer_set
                                        .binary_search(&sender)
                                        .map_err(|_| "UNKNOWN_ONLINE_FRAME_SENDER")?;
                                    if out_map.contains_key(&sender) {
                                        return Err("DUPLICATE_ONLINE_ROUND_FRAME".into());
                                    }
                                    let pt = links[p_idx]
                                        .as_mut()
                                        .unwrap()
                                        .open_round_frame_owned(rno, 22, phase, frame)?;
                                    out_map.insert(sender, pt);
                                    got += 1;
                                } else {
                                    idx_e += 1;
                                }
                            }
                        }
                        while got < t - 1 {
                            let frame = match my_inbox_rx.recv_timeout(recv_timeout) {
                                Ok(fr) => fr,
                                Err(_) => {
                                    let missing = signer_set
                                        .iter()
                                        .copied()
                                        .find(|&p| p != my_id && !out_map.contains_key(&p))
                                        .unwrap_or(0);
                                    return Err(format!("SILENT_PEER_TIMEOUT:{missing}"));
                                }
                            };
                            if frame.round > rno || frame.domain != 22 {
                                early_frames.borrow_mut().push(frame);
                                continue;
                            }
                            let sender = frame.sender;
                            let p_idx = signer_set
                                .binary_search(&sender)
                                .map_err(|_| "UNKNOWN_ONLINE_FRAME_SENDER")?;
                            if p_idx == actor_idx || out_map.contains_key(&sender) {
                                return Err("INVALID_OR_DUPLICATE_ONLINE_ROUND_FRAME".into());
                            }
                            let pt = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .open_round_frame_owned(rno, 22, phase, frame)?;
                            out_map.insert(sender, pt);
                            got += 1;
                        }
                        Ok(out_map)
                    },
                ) {
                    Ok(eng) => eng,
                    Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                        let pid: NodeId = e
                            .trim_start_matches("SILENT_PEER_TIMEOUT:")
                            .parse()
                            .unwrap_or(0);
                        silent_detected.insert(pid);
                        return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                    }
                    Err(e) => return Err(e),
                };

                let mu = compute_mu(&transcript.tr, msg, ctx);
                let mut report = MpcPrivateRejectionReport::default();
                let num_dealers = engine.num_dealers;
                let my_idx = engine.my_idx;
                if is_gate_corruptor {
                    engine.test_corrupt_gate_mask = Some(1);
                }

                // Evaluate candidate slots via two-stage adaptive 128-way bit-sliced batching (`[4, remaining 12]`,
                // zero rejected-`z` leakage: Wave 1 finishes in ~190 ms on 58.2% of runs; Wave 2 evaluates all
                // remaining slots in one bulk-prefetched pass with zero mid-circuit refills).
                let mut batch_start = 0usize;
                while batch_start < pub_bundle.bundle_width {
                    let batch_end = if batch_start == 0 {
                        first_wave_slots
                    } else {
                        pub_bundle.bundle_width
                    };
                    let batch_slots = batch_end - batch_start;
                    if batch_start > 0 {
                        if let Err(e) =
                            engine.ensure_gate_capacity(online_gates_for_slots(batch_slots))
                        {
                            if e.starts_with("SILENT_PEER_TIMEOUT:") {
                                let pid: NodeId = e
                                    .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                    .parse()
                                    .unwrap_or(0);
                                silent_detected.insert(pid);
                                return Ok((
                                    my_id,
                                    ActorResult::SilentTimeout(silent_detected, wal),
                                ));
                            }
                            return Err(e);
                        }
                    }
                    let z_wires = batch_slots * L * 256;
                    let v_wires = batch_slots * K * 256;
                    let mask_wires = z_wires + v_wires;

                    // 1. Multi-dealer secret-shared 23-bit mod-Q masks `(m_z, m_v)` (`T05`: each of the
                    //    `num_dealers = f + 1` contributors samples from its own `os_seeded_rng()`, deals
                    //    bit-sliced additive shares via 32-byte pairwise CSPRNG seeds, and subtracts its
                    //    integer mask directly from its additive broadcast so `\Delta_z, \Delta_v` are
                    //    exact uniform in `Z_Q`!).
                    let (my_m_u32, dealer_23bit_shares) =
                        match engine.deal_online_23bit_masks(mask_wires) {
                            Ok(pair) => pair,
                            Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                                let pid: NodeId = e
                                    .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                    .parse()
                                    .unwrap_or(0);
                                silent_detected.insert(pid);
                                return Ok((
                                    my_id,
                                    ActorResult::SilentTimeout(silent_detected, wal),
                                ));
                            }
                            Err(e) => return Err(e),
                        };
                    let dealer_mz_fq_shares_by_dealer =
                        match engine.deal_per_dealer_mz_fq_shares(&my_m_u32, z_wires) {
                            Ok(sh) => sh,
                            Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                                let pid: NodeId = e
                                    .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                    .parse()
                                    .unwrap_or(0);
                                silent_detected.insert(pid);
                                return Ok((
                                    my_id,
                                    ActorResult::SilentTimeout(silent_detected, wal),
                                ));
                            }
                            Err(e) => return Err(e),
                        };

                    // 2. Compute private slot shares for `batch_start..batch_end` and build signed
                    //    masked offset payload `(\tilde{z}_i, \tilde{v}_i)` (`3` bytes `u24` LE per wire).
                    let mut batch_singles: Vec<SingleSlotSigShare> =
                        Vec::with_capacity(batch_slots);
                    let mut batch_c_tildes = Vec::with_capacity(batch_slots);
                    let mut batch_c_polys = Vec::with_capacity(batch_slots);
                    let mut batch_ct_fulls = Vec::with_capacity(batch_slots);
                    let mut batch_ct0s = Vec::with_capacity(batch_slots);
                    let mut blind_payload = vec![0u8; 3 * mask_wires];

                    for rel in 0..batch_slots {
                        let slot = batch_start + rel;
                        let mut single = replica_create_single_slot_share(
                            transcript,
                            &my_rep,
                            pub_bundle,
                            &my_nonce,
                            signer_set,
                            slot,
                            msg,
                            ctx,
                        )
                        .map_err(|e| format!("{e:?}"))?;
                        if is_poisoner && slot == 0 {
                            single.masked_z[0].0[0] =
                                mod_q(single.masked_z[0].0[0] as i64 + 4096);
                        }

                        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
                        let c_poly = sample_in_ball(&c_tilde);
                        let ct_full: [Poly; K] = core::array::from_fn(|k_idx| {
                            poly_mul(&c_poly, &transcript.t_full[k_idx])
                        });
                        let ct0: [Poly; K] = core::array::from_fn(|k_idx| {
                            poly_mul(&c_poly, &transcript.t0[k_idx])
                        });
                        let az_part = mat_vec_mul(&transcript.a_hat, &single.masked_z);

                        for j in 0..L {
                            for n in 0..256 {
                                let z_idx = rel * (L * 256) + j * 256 + n;
                                let mut val = single.masked_z[j].0[n] as i64;
                                if my_idx < num_dealers {
                                    val -= my_m_u32[z_idx] as i64;
                                }
                                let c = mod_q(val) as u32;
                                blind_payload[3 * z_idx..3 * z_idx + 3]
                                    .copy_from_slice(&c.to_le_bytes()[..3]);
                            }
                        }
                        for k_idx in 0..K {
                            for n in 0..256 {
                                let v_idx = z_wires + rel * (K * 256) + k_idx * 256 + n;
                                let mut val = az_part[k_idx].0[n] as i64;
                                if my_id == signer_set[0] {
                                    val -= ct_full[k_idx].0[n] as i64;
                                }
                                if my_idx < num_dealers {
                                    val -= my_m_u32[v_idx] as i64;
                                }
                                let c = mod_q(val) as u32;
                                blind_payload[3 * v_idx..3 * v_idx + 3]
                                    .copy_from_slice(&c.to_le_bytes()[..3]);
                            }
                        }

                        batch_singles.push(single);
                        batch_c_tildes.push(c_tilde);
                        batch_c_polys.push(c_poly);
                        batch_ct_fulls.push(ct_full);
                        batch_ct0s.push(ct0);
                    }
                    drop(my_m_u32);

                    // Broadcast wire-signed `WireSignedMaskedBroadcast` (`T07`: genuine wire-signed
                    // `SignedDisputeBroadcastFrame` verified on reception by every peer!).
                    let bcast_round = round_no.get() + 1;
                    let highest_peer = *signer_set.last().unwrap();
                    let my_normal_signed = SignedDisputeBroadcastFrame::sign(
                        session_id,
                        bcast_round,
                        &blind_payload,
                        &local_ident,
                    )?;
                    wire_signed_history.push(my_normal_signed.clone());
                    let normal_raw = cbor2::to_canonical_vec(&WireSignedMaskedBroadcast {
                        signed_header: my_normal_signed,
                        payload: ByteBuf::from(blind_payload.clone()),
                    })
                    .map_err(|e| e.to_string())?;

                    let mut bcast_out: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                    for &peer in signer_set {
                        if peer == my_id {
                            bcast_out.insert(my_id, normal_raw.clone());
                            continue;
                        }
                        if is_equivocator && peer == highest_peer {
                            let mut alt = blind_payload.clone();
                            alt[0] ^= 0x01;
                            let alt_hdr = SignedDisputeBroadcastFrame::sign(
                                session_id,
                                bcast_round,
                                &alt,
                                &local_ident,
                            )?;
                            let alt_raw = cbor2::to_canonical_vec(&WireSignedMaskedBroadcast {
                                signed_header: alt_hdr,
                                payload: ByteBuf::from(alt),
                            })
                            .map_err(|e| e.to_string())?;
                            bcast_out.insert(peer, alt_raw);
                        } else {
                            bcast_out.insert(peer, normal_raw.clone());
                        }
                    }

                    let bcast_in = match (engine.exchange_fn)(0x03, bcast_out) {
                        Ok(m) => m,
                        Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                            let pid: NodeId = e
                                .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                .parse()
                                .unwrap_or(0);
                            silent_detected.insert(pid);
                            return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                        }
                        Err(e) => return Err(e),
                    };

                    let mut round_payloads: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                    round_payloads.insert(my_id, blind_payload);
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        let pt = &bcast_in[&peer];
                        let decoded: WireSignedMaskedBroadcast = cbor2::from_slice(pt)
                            .map_err(|e| format!("INVALID_SIGNED_BCAST_CBOR:{e}"))?;
                        if decoded.signed_header.sender != peer
                            || *decoded.signed_header.session_id != session_id
                            || decoded.signed_header.round != bcast_round
                            || decoded.payload.len() != 3 * mask_wires
                        {
                            return Err("SIGNED_BCAST_HEADER_MISMATCH".into());
                        }
                        let actual_sha3: [u8; 32] = Sha3_256::digest(&decoded.payload).into();
                        if *decoded.signed_header.payload_sha3 != actual_sha3
                            || !decoded.signed_header.verify(&pubs_ref[&peer].auth_pk)
                        {
                            return Err("SIGNED_BCAST_SIGNATURE_INVALID".into());
                        }
                        wire_signed_history.push(decoded.signed_header);
                        round_payloads.insert(peer, decoded.payload.into_vec());
                    }

                    let ordered_refs: Vec<(NodeId, &[u8])> = signer_set
                        .iter()
                        .map(|&id| (id, round_payloads[&id].as_slice()))
                        .collect();
                    echo.absorb_broadcast_round(bcast_round, 3, &ordered_refs);

                    // Sum public masked offsets `(\Delta_z, \Delta_v) = (z - R_z, v - R_v) mod Q`.
                    let mut delta_all = vec![0u32; mask_wires];
                    for &id in signer_set {
                        let buf = &round_payloads[&id];
                        for (dst, chunk) in delta_all.iter_mut().zip(buf.chunks_exact(3)) {
                            let v = (chunk[0] as i32)
                                | ((chunk[1] as i32) << 8)
                                | ((chunk[2] as i32) << 16);
                            if v >= Q {
                                return Err("NON_CANONICAL_MASKED_BCAST_COEFF".into());
                            }
                            *dst = mod_q(*dst as i64 + v as i64) as u32;
                        }
                    }

                    // 3. Reconstruct secret-shared 24-bit `(z_bits, v_bits)` inside `GF(2^8)` MPC
                    //    and evaluate ALL rejection & carry-envelope predicates privately (`T05`)!
                    let zv_bits_24 = match engine
                        .reconstruct_masked_mod_q_bits(dealer_23bit_shares, &delta_all)
                    {
                        Ok(b) => b,
                        Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                            let pid: NodeId = e
                                .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                .parse()
                                .unwrap_or(0);
                            silent_detected.insert(pid);
                            return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                        }
                        Err(e) => return Err(e),
                    };

                    // Notice `(x + shift) mod Q < limit` on secret-shared 24-bit `x in [0, Q)` is
                    // evaluated with ZERO binary adders via `secret_shared_modular_interval_lt`!
                    let is_core = engine.is_core();
                    let total_checks = batch_slots * (K * 256 + L * 256 + K * 256 + K * 256);
                    let mut chk_parts: Vec<Vec<PackedShareBits>> =
                        (0..24).map(|_| Vec::with_capacity(4 * batch_slots)).collect();
                    let mut chk_shifts = Vec::with_capacity(total_checks);
                    let mut chk_bounds = Vec::with_capacity(total_checks);

                    let z_shift_u32 = (GAMMA1 - BETA - 1) as u32;
                    let z_lim_u32 = (2 * (GAMMA1 - BETA) - 1) as u32;
                    let r0_lim_u32 = (2 * (GAMMA2 - BETA) - 1) as u32;
                    let two_g2 = 2 * GAMMA2;

                    for rel in 0..batch_slots {
                        let slot = batch_start + rel;
                        let expected_w1 = &pub_bundle.slots_w1_polys[slot];
                        let (env_shifts, env_limits) =
                            build_envelope_shifts_and_limits(expected_w1);
                        let (bucket_shifts, bucket_limits) =
                            build_bucket_shifts_and_limits(expected_w1);
                        let ct0 = &batch_ct0s[rel];

                        let z_off = rel * (L * 256);
                        let v_off = z_wires + rel * (K * 256);

                        for b in 0..24 {
                            let v_sl = zv_bits_24[b].slice(v_off, K * 256);
                            let z_sl = zv_bits_24[b].slice(z_off, L * 256);
                            chk_parts[b].push(v_sl.clone());
                            chk_parts[b].push(z_sl);
                            chk_parts[b].push(v_sl.clone());
                            chk_parts[b].push(v_sl);
                        }
                        for &s in &env_shifts {
                            chk_shifts.push(mod_q(s as i64) as u32);
                        }
                        chk_bounds.extend_from_slice(&env_limits);

                        chk_shifts.resize(chk_shifts.len() + L * 256, z_shift_u32);
                        chk_bounds.resize(chk_bounds.len() + L * 256, z_lim_u32);

                        for k_idx in 0..K {
                            for &w1 in &expected_w1[k_idx].0 {
                                chk_shifts.push(mod_q(
                                    -(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64,
                                ) as u32);
                            }
                        }
                        chk_bounds.resize(chk_bounds.len() + K * 256, r0_lim_u32);

                        for k_idx in 0..K {
                            for n in 0..256 {
                                let idx = k_idx * 256 + n;
                                chk_shifts.push(mod_q(
                                    ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64,
                                ) as u32);
                            }
                        }
                        chk_bounds.extend_from_slice(&bucket_limits);
                    }
                    let chk_planes: Vec<PackedShareBits> = chk_parts
                        .iter()
                        .map(|parts| {
                            let refs: Vec<&PackedShareBits> = parts.iter().collect();
                            PackedShareBits::concat(&refs, is_core)
                        })
                        .collect();
                    drop(chk_parts);

                    let all_lt = engine
                        .secret_shared_modular_interval_lt(&chk_planes, &chk_shifts, &chk_bounds)?;
                    let per_slot_stride = K * 256 + L * 256 + K * 256 + K * 256;

                    let mut tree_vecs: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
                    let mut diff_vecs: Vec<PackedShareBits> = Vec::with_capacity(batch_slots);
                    let mut ct0_oks: Vec<bool> = Vec::with_capacity(batch_slots);
                    for rel in 0..batch_slots {
                        let base = rel * per_slot_stride;
                        let env_slice = all_lt.slice(base, K * 256);
                        let zr0_slice = all_lt.slice(base + K * 256, L * 256 + K * 256);
                        let h_same_slice =
                            all_lt.slice(base + K * 256 + L * 256 + K * 256, K * 256);

                        tree_vecs.push(env_slice);
                        tree_vecs.push(zr0_slice);
                        diff_vecs.push(engine.not_packed(&h_same_slice));
                        ct0_oks.push(vec_inf_norm(&batch_ct0s[rel]) < GAMMA2);
                    }
                    let tree_outs = engine.and_reduce_tree_multi(&tree_vecs)?;
                    let hint_outs = engine.popcount_le_public_multi(&diff_vecs, OMEGA as u32)?;

                    let zr0_parts: Vec<PackedShareBits> =
                        (0..batch_slots).map(|rel| tree_outs.slice(2 * rel + 1, 1)).collect();
                    let zr0_refs: Vec<&PackedShareBits> = zr0_parts.iter().collect();
                    let zr0_lhs = PackedShareBits::concat(&zr0_refs, is_core);
                    let accept_raw = engine.and_batch_packed(&zr0_lhs, &hint_outs)?;

                    let zero_1 = PackedShareBits::zeros(1, is_core);
                    let mut dec_parts: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
                    for rel in 0..batch_slots {
                        dec_parts.push(tree_outs.slice(2 * rel, 1));
                        dec_parts.push(if ct0_oks[rel] {
                            accept_raw.slice(rel, 1)
                        } else {
                            zero_1.clone()
                        });
                    }
                    let dec_refs: Vec<&PackedShareBits> = dec_parts.iter().collect();
                    let decision_bits = PackedShareBits::concat(&dec_refs, is_core);

                    // 4. Genuine Cross-Party Hardware `GF(2^128)` SPDZ MAC Sacrifice Gate (`T06`)!
                    //    Verifies `XOR_{j=0}^{t-1} sigma_j == 0` strictly BEFORE trusting `[env_ok, accept]`
                    //    or entering `OpenWinner`!
                    let opened_decisions = match engine.authenticate_and_open_bits_with_spdz_mac(
                        session_id,
                        bcast_round,
                        &decision_bits,
                        is_mac_corruptor,
                    ) {
                        Ok(bits) => bits,
                        Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                            let pid: NodeId = e
                                .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                .parse()
                                .unwrap_or(0);
                            silent_detected.insert(pid);
                            return Ok((
                                my_id,
                                ActorResult::SilentTimeout(silent_detected, wal),
                            ));
                        }
                        Err(e) => {
                            drop(batch_singles);
                            return Ok((
                                my_id,
                                ActorResult::EchoDivergence {
                                    abort_err: Some(format!(
                                        "SECURITY_ABORT: PRE_OPEN_GF128_MAC_SACRIFICE_FAILED ({e})"
                                    )),
                                    wire_signed_frames: wire_signed_history,
                                    wal,
                                },
                            ));
                        }
                    };

                    // 5. Check carry-envelope integrity BEFORE opening any `z` (`TS-02`: ZERO `masked_z` released!).
                    if let Some(poison_rel) =
                        (0..batch_slots).find(|&rel| opened_decisions[2 * rel] == 0)
                    {
                        let disputed_slot = batch_start + poison_rel;
                        drop(batch_singles); // immediately zeroize all `masked_z` shares!

                        let slot_z_byte_s = 3 * poison_rel * (L * 256);
                        let slot_z_byte_e = slot_z_byte_s + 3 * (L * 256);
                        let mut slot_blind_z_by_signer = BTreeMap::new();
                        for &sid in signer_set {
                            let row = &round_payloads[&sid];
                            let mut vec_z = Vec::with_capacity(L * 256);
                            for chunk in row[slot_z_byte_s..slot_z_byte_e].chunks_exact(3) {
                                let v = (chunk[0] as i32)
                                    | ((chunk[1] as i32) << 8)
                                    | ((chunk[2] as i32) << 16);
                                vec_z.push(v);
                            }
                            slot_blind_z_by_signer.insert(sid, vec_z);
                        }
                        let mut slot_dealer_mz = Zeroizing::new(vec![0i32; num_dealers * L * 256]);
                        for d in 0..num_dealers {
                            let src_base = d * z_wires + poison_rel * (L * 256);
                            slot_dealer_mz[d * (L * 256)..(d + 1) * (L * 256)].copy_from_slice(
                                &dealer_mz_fq_shares_by_dealer[src_base..src_base + L * 256],
                            );
                        }

                        let (_, dispute_packets) = match engine.run_zero_z_online_dispute_ceremony(
                            session_id,
                            transcript,
                            &my_rep,
                            pub_bundle,
                            &my_nonce,
                            local_ident.auth_sk_bytes(),
                            signer_set,
                            disputed_slot,
                            &batch_c_polys[poison_rel],
                            msg,
                            ctx,
                            &slot_blind_z_by_signer,
                            &slot_dealer_mz,
                        ) {
                            Ok(pair) => pair,
                            Err(e) if e.starts_with("SILENT_PEER_TIMEOUT:") => {
                                let pid: NodeId = e
                                    .trim_start_matches("SILENT_PEER_TIMEOUT:")
                                    .parse()
                                    .unwrap_or(0);
                                silent_detected.insert(pid);
                                return Ok((
                                    my_id,
                                    ActorResult::SilentTimeout(silent_detected, wal),
                                ));
                            }
                            Err(e) => return Err(e),
                        };
                        return Ok((
                            my_id,
                            ActorResult::PoisonedSlot {
                                slot_idx: disputed_slot,
                                dispute_packets,
                                wal,
                            },
                        ));
                    }

                    // 6. Check if any slot in `batch_start..batch_end` passed ALL FIPS 204 bounds!
                    let mut winner_rel = None;
                    for rel in 0..batch_slots {
                        let slot = batch_start + rel;
                        if opened_decisions[2 * rel + 1] == 1 {
                            winner_rel = Some(rel);
                            break;
                        } else {
                            // REJECTED SLOT: NEVER open `z`, record durable `ConsumeRejectedSlot`!
                            wal.push(OnlineWalEvent::ConsumeRejectedSlot {
                                bundle_id: pub_bundle.bundle_id,
                                slot_idx: slot as u8,
                            });
                            report.rejected_slots_zeroized += 1;
                            report.metrics.logical_rounds += 1;
                        }
                    }

                    let Some(win_rel) = winner_rel else {
                        drop(batch_singles); // zeroize all rejected slots in this micro-batch!
                        batch_start = batch_end;
                        continue;
                    };

                    let win_slot = batch_start + win_rel;
                    let win_single = batch_singles[win_rel].clone();
                    drop(batch_singles); // immediately zeroize all other slots in the micro-batch!
                    drop(engine);

                    // 7. Pre-`OpenWinner` Echo-Broadcast Transcript Permit Gate (`1` `ML-DSA-65` sig/party)!
                    let my_permit = echo.sign_open_winner_permit(win_slot as u8, &local_ident)?;
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        let _ = my_ptx[&peer].send(my_permit.clone());
                    }
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }
                    let mut permits_by_id = BTreeMap::new();
                    permits_by_id.insert(my_id, my_permit);
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        match my_prx[&peer].recv_timeout(recv_timeout) {
                            Ok(vote) => {
                                permits_by_id.insert(peer, vote);
                            }
                            Err(_) => {
                                silent_detected.insert(peer);
                            }
                        }
                    }
                    if !silent_detected.is_empty() {
                        return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                    }
                    let ordered_permits: Vec<EchoPermitVote> = signer_set
                        .iter()
                        .map(|id| permits_by_id.remove(id).unwrap())
                        .collect();
                    if let Err(trigger) = echo.verify_echo_quorum_before_open(
                        win_slot as u8,
                        &ordered_permits,
                        pks_ref,
                    ) {
                        match trigger {
                            EchoDisputeTrigger::SilentPeers { silent_nodes } => {
                                return Ok((
                                    my_id,
                                    ActorResult::SilentTimeout(
                                        silent_nodes.into_iter().collect(),
                                        wal,
                                    ),
                                ));
                            }
                            EchoDisputeTrigger::TranscriptDivergence { .. }
                            | EchoDisputeTrigger::InvalidSignature { .. }
                            | EchoDisputeTrigger::MalformedPermit { .. } => {
                                // Freeze BEFORE `OpenWinner` (`0` `z` opened!) and return the
                                // genuine wire-signed `SignedDisputeBroadcastFrame`s received (`T07`)!
                                return Ok((
                                    my_id,
                                    ActorResult::EchoDivergence {
                                        abort_err: None,
                                        wire_signed_frames: wire_signed_history,
                                        wal,
                                    },
                                ));
                            }
                        }
                    }

                    // 8. WAL Invariant 2: Sync `OpenWinner` barrier BEFORE emitting winning `z^{(i)}`!
                    wal.push(OnlineWalEvent::OpenWinnerSlot {
                        bundle_id: pub_bundle.bundle_id,
                        slot_idx: win_slot as u8,
                        echo_digest: echo.current_digest(),
                    });

                    let open_round = round_no.get() + 1;
                    round_no.set(open_round);
                    let mut z_bytes = Vec::with_capacity(L * 256 * 4);
                    for poly in &win_single.masked_z {
                        for &c in &poly.0 {
                            z_bytes.extend_from_slice(&c.to_le_bytes());
                        }
                    }
                    for step in 1..t {
                        let p_idx = (actor_idx + step) % t;
                        let frame = links[p_idx]
                            .as_mut()
                            .unwrap()
                            .seal_round_frame(open_round, 1, 0, &z_bytes)?;
                        let _ = my_ftx[p_idx].as_ref().unwrap().send(frame);
                    }
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }

                    let mut z_sum = win_single.masked_z;
                    let mut seen_open = BTreeSet::new();
                    for frame in early_frames.into_inner() {
                        if frame.round == open_round && frame.domain == 1 {
                            let sender = frame.sender;
                            let p_idx = signer_set
                                .binary_search(&sender)
                                .map_err(|_| "UNKNOWN_OPEN_WINNER_SENDER")?;
                            let pt = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .open_round_frame_owned(open_round, 1, 0, frame)?;
                            let mut off = 0usize;
                            for poly in &mut z_sum {
                                for dst in &mut poly.0 {
                                    let v =
                                        i32::from_le_bytes(pt[off..off + 4].try_into().unwrap());
                                    *dst = mod_q(*dst as i64 + v as i64);
                                    off += 4;
                                }
                            }
                            seen_open.insert(sender);
                        }
                    }
                    while seen_open.len() < t - 1 {
                        match my_inbox_rx.recv_timeout(recv_timeout) {
                            Ok(frame) => {
                                let sender = frame.sender;
                                let p_idx = signer_set
                                    .binary_search(&sender)
                                    .map_err(|_| "UNKNOWN_OPEN_WINNER_SENDER")?;
                                if p_idx == actor_idx || !seen_open.insert(sender) {
                                    return Err("DUPLICATE_OPEN_WINNER_FRAME".into());
                                }
                                let pt = links[p_idx]
                                    .as_mut()
                                    .unwrap()
                                    .open_round_frame_owned(open_round, 1, 0, frame)?;
                                let mut off = 0usize;
                                for poly in &mut z_sum {
                                    for dst in &mut poly.0 {
                                        let v = i32::from_le_bytes(
                                            pt[off..off + 4].try_into().unwrap(),
                                        );
                                        *dst = mod_q(*dst as i64 + v as i64);
                                        off += 4;
                                    }
                                }
                            }
                            Err(_) => {
                                z_sum.iter_mut().for_each(Zeroize::zeroize);
                                for &peer in signer_set {
                                    if peer != my_id && !seen_open.contains(&peer) {
                                        silent_detected.insert(peer);
                                    }
                                }
                                break;
                            }
                        }
                    }
                    if !silent_detected.is_empty() {
                        return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                    }

                    report.opened_z_slots = 1;
                    report.winning_slot = Some(win_slot);
                    report.metrics.logical_rounds = open_round;

                    let ct_full = &batch_ct_fulls[win_rel];
                    let ct0 = &batch_ct0s[win_rel];
                    let c_tilde = &batch_c_tildes[win_rel];
                    let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
                    let v_final: [Poly; K] =
                        core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct_full[k_idx]));
                    let neg_ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
                    let v_plus_ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| v_final[k_idx].add(&ct0[k_idx]));
                    let (hint, weight) = make_hint_vec(&neg_ct0, &v_plus_ct0);
                    if weight > OMEGA {
                        z_sum.iter_mut().for_each(Zeroize::zeroize);
                        return Err("WINNING_HINT_WEIGHT_OVERFLOW".into());
                    }
                    let mut sig = sig_encode(c_tilde, &z_sum, &hint);
                    z_sum.iter_mut().for_each(Zeroize::zeroize);
                    if !release_gate_accepts(transcript, msg, ctx, &sig) {
                        sig.zeroize();
                        return Err("FIPS204_RELEASE_GATE_FAILED".into());
                    }
                    return Ok((
                        my_id,
                        ActorResult::Signed(
                            CombinedThresholdSignature {
                                signature: sig,
                                winning_slot: win_slot,
                                evaluated_slots: win_slot + 1,
                            },
                            report,
                            wal,
                        ),
                    ));
                }

                Ok((
                    my_id,
                    ActorResult::AllRejected(pub_bundle.bundle_width, wal),
                ))
            }));
        }

        let mut out = Vec::with_capacity(t);
        for h in handles {
            out.push(h.join().map_err(|_| "AEAD_ONLINE_ACTOR_PANICKED".to_string())??);
        }
        Ok::<_, String>(out)
    })?;

    let mut wal_by_node = BTreeMap::new();
    let mut signed_out = None;
    let mut all_rejected_count = None;
    let mut silent_union = BTreeSet::new();
    let mut wire_frames_pool: Vec<SignedDisputeBroadcastFrame> = Vec::new();
    let mut first_pre_open_abort: Option<String> = None;
    let mut saw_echo_divergence = false;
    let mut poisoned_view: Option<(usize, BTreeMap<NodeId, WireReplicaSlotDisputePacket>)> = None;

    for (id, res) in actor_results {
        match res {
            ActorResult::Signed(sig, rep, wal) => {
                wal_by_node.insert(id, wal);
                signed_out = Some((sig, rep));
            }
            ActorResult::AllRejected(n, wal) => {
                wal_by_node.insert(id, wal);
                all_rejected_count = Some(n);
            }
            ActorResult::SilentTimeout(s, wal) => {
                wal_by_node.insert(id, wal);
                silent_union.extend(s);
            }
            ActorResult::EchoDivergence {
                abort_err,
                wire_signed_frames,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                saw_echo_divergence = true;
                if first_pre_open_abort.is_none() {
                    first_pre_open_abort = abort_err;
                }
                wire_frames_pool.extend(wire_signed_frames);
            }
            ActorResult::PoisonedSlot {
                slot_idx,
                dispute_packets,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                if poisoned_view.is_none() {
                    poisoned_view = Some((slot_idx, dispute_packets));
                }
            }
        }
    }

    if saw_echo_divergence {
        // On-Demand Dispute Mode (`T07`, `TS-01`): scan ONLY genuine wire-captured
        // `SignedDisputeBroadcastFrame`s for two conflicting signed frames from the same `sender`
        // in the same `(session_id, round)`. If no broadcast equivocation occurred, surface the
        // Pre-Open `dZK` / SPDZ-MAC security abort directly!
        let mut found_pair: Option<(
            NodeId,
            SignedDisputeBroadcastFrame,
            SignedDisputeBroadcastFrame,
        )> = None;
        'outer: for i in 0..wire_frames_pool.len() {
            for j in (i + 1)..wire_frames_pool.len() {
                let fa = &wire_frames_pool[i];
                let fb = &wire_frames_pool[j];
                if let Some(verified_culprit) =
                    verify_broadcast_equivocation_evidence(fa, fb, &roster_pks)
                {
                    found_pair = Some((verified_culprit, fa.clone(), fb.clone()));
                    break 'outer;
                }
            }
        }
        if let Some((culprit, frame_a, frame_b)) = found_pair {
            return Ok((
                SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                    culprit,
                    frame_a,
                    frame_b,
                }),
                wal_by_node,
            ));
        }
        if let Some(err) = first_pre_open_abort {
            return Err(err);
        }
        return Err("DISPUTE_EQUIVOCATION_MISSING_WIRE_CONFLICTING_FRAMES".into());
    }

    if let Some((slot_idx, dispute_packets)) = poisoned_view {
        // Zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` Attribution (`TS-02`, `TS-06`):
        // Verifies ONLY hiding commitments `(V_i, B_i)`, blinded `F_{q^6}` evaluations, pairwise
        // mask anti-symmetry (+ committed pairwise seeds), and `ZkSignDisputeProofV4` proofs —
        // NEVER opens or reconstructs `masked_z`, `v_pub`, or `z`!
        let attr = identify_dispute_attribution(
            transcript,
            pub_bundle,
            signer_set,
            slot_idx,
            msg,
            ctx,
            &roster_pks,
            &dispute_packets,
        );
        let culprit = if let Some(&c) = attr.confirmed_culprits.first() {
            c
        } else if attr.unverified_participants.len() == 1
            && dispute_packets.contains_key(&attr.unverified_participants[0])
        {
            // All `t - 1` other participants mathematically exonerated themselves via 58-query
            // `ZkSignDisputeProofV4`, leaving one signed-attestation signer unable to exonerate
            // (passed upstream for on-chain `ProvenInvalidSlotShare` / `OpenSigningDispute`).
            attr.unverified_participants[0]
        } else {
            return Err("DISPUTE_INVALID_SHARE_MISSING_CULPRIT".into());
        };
        let expected_s1_com = *transcript
            .s1_poseidon_commitments
            .get(&culprit)
            .ok_or("MISSING_CULPRIT_PUBLIC_S1_COMMITMENT")?;
        let observed_share_digest = dispute_packets
            .get(&culprit)
            .map(|pkt| pkt.attestation.signing_digest())
            .unwrap_or([0u8; 32]);
        return Ok((
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::InvalidShare {
                culprit,
                bundle_id: pub_bundle.bundle_id,
                slot_idx: slot_idx as u32,
                expected_poseidon_commitment: expected_s1_com,
                observed_share_digest,
                dispute_packets,
            }),
            wal_by_node,
        ));
    }

    if !silent_union.is_empty() {
        return Ok((
            SignAttemptOutcome::ExcludeSilent {
                silent_nodes: silent_union,
            },
            wal_by_node,
        ));
    }

    if let Some((sig, rep)) = signed_out {
        return Ok((SignAttemptOutcome::Signed(sig, rep), wal_by_node));
    }

    Ok((
        SignAttemptOutcome::AllSlotsRejected {
            bundle_id: pub_bundle.bundle_id,
            evaluated_slots: all_rejected_count.unwrap_or(pub_bundle.bundle_width),
        },
        wal_by_node,
    ))
}

/// High-level fault-isolating coordinator wrapper enforcing single-use `bundle_id` WAL tracking
/// across attempts (`T08`).
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_with_fault_isolation(
    chain_id: &str,
    exec_epoch: u64,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    bundles: &[(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )],
    all_committee_ids: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
) -> Result<(SignAttemptOutcome, BTreeSet<NodeId>), String> {
    let mut consumed_bundles_wal: BTreeMap<NodeId, BTreeSet<u64>> = BTreeMap::new();
    run_aead_online_sign_with_fault_isolation_and_wal(
        chain_id,
        exec_epoch,
        transcript,
        replicas,
        bundles,
        all_committee_ids,
        msg,
        ctx,
        faults,
        recv_timeout,
        simulated_wan_rtt,
        &mut consumed_bundles_wal,
    )
}

/// Fault-isolating coordinator wrapper with persistent per-signer consumed-bundle WAL state (`T08`):
/// - Rejects any duplicate or previously reserved `bundle_id` for any active signer with
///   `DUPLICATE_BUNDLE_ID_REJECTED_BY_SIGNER_WAL`,
/// - Isolates silent nodes (`ExcludeSilent`, **0 slashing**) and retries on a fresh bundle with
///   `t` remaining live signers.
#[allow(clippy::too_many_arguments)]
pub fn run_aead_online_sign_with_fault_isolation_and_wal(
    chain_id: &str,
    exec_epoch: u64,
    transcript: &PqKeyTranscript,
    replicas: &BTreeMap<NodeId, ReplicaState>,
    bundles: &[(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )],
    all_committee_ids: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
    faults: &OnlineFaultInjection,
    recv_timeout: Duration,
    simulated_wan_rtt: Duration,
    consumed_bundles_wal: &mut BTreeMap<NodeId, BTreeSet<u64>>,
) -> Result<(SignAttemptOutcome, BTreeSet<NodeId>), String> {
    let mut excluded_silent: BTreeSet<NodeId> = BTreeSet::new();
    for (attempt_idx, (pub_b, nonces)) in bundles.iter().enumerate() {
        let active_set: Vec<NodeId> = all_committee_ids
            .iter()
            .copied()
            .filter(|id| !excluded_silent.contains(id) && nonces.contains_key(id))
            .take(transcript.threshold)
            .collect();
        if active_set.len() < transcript.threshold {
            return Err("INSUFFICIENT_LIVE_SIGNERS_FOR_QUORUM".into());
        }
        for &id in &active_set {
            if consumed_bundles_wal
                .get(&id)
                .is_some_and(|s| s.contains(&pub_b.bundle_id))
            {
                return Err(format!(
                    "DUPLICATE_BUNDLE_ID_REJECTED_BY_SIGNER_WAL: node {} already reserved bundle {}",
                    id, pub_b.bundle_id
                ));
            }
        }
        let (outcome, wal) = run_aead_online_sign_attempt(
            chain_id,
            exec_epoch,
            attempt_idx as u8,
            transcript,
            replicas,
            pub_b,
            nonces,
            &active_set,
            msg,
            ctx,
            faults,
            recv_timeout,
            simulated_wan_rtt,
        )?;
        for (id, events) in &wal {
            for ev in events {
                if let OnlineWalEvent::ReserveBundle { bundle_id } = ev {
                    consumed_bundles_wal
                        .entry(*id)
                        .or_default()
                        .insert(*bundle_id);
                }
            }
        }
        match outcome {
            SignAttemptOutcome::ExcludeSilent { silent_nodes } => {
                excluded_silent.extend(silent_nodes);
                continue;
            }
            SignAttemptOutcome::AllSlotsRejected { .. } => continue,
            final_outcome @ (SignAttemptOutcome::Signed(..) | SignAttemptOutcome::Dispute(..)) => {
                return Ok((final_outcome, excluded_silent));
            }
        }
    }
    Err("ONLINE_SIGN_BUNDLES_EXHAUSTED".into())
}
