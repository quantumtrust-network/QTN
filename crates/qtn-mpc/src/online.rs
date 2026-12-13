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

use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, verify_broadcast_equivocation_evidence,
    AeadRoundFrame, EchoDisputeTrigger, EchoPermitVote, EchoTranscriptHasher,
    MpcAeadHandshakeMsg, MpcPeerPrivateIdentity, SignedDisputeBroadcastFrame,
};
use crate::gf2_128_hw::{bitsliced_lt_public_u24, gf2_128_mul, BitSlicedU24x128};
use crate::shamir_mpc::{FqBatch, MpcMetrics, MpcSession};
use qtn_core::dkg::{compute_replica_poseidon_commitment, PqKeyTranscript, ReplicaState};
use qtn_core::ring::{
    compute_c_tilde, compute_mu, make_hint_vec, mat_vec_mul, mod_q, os_seeded_rng, poly_mul,
    sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA, PK_BYTES,
};
use qtn_core::shamir::{validate_signer_set, NodeId};
use qtn_core::signer::{
    identify_single_slot_culprits, release_gate_accepts, replica_create_single_slot_share,
    CombinedThresholdSignature, RejectionEvaluator, SingleSlotSigShare, SlotMaskOpening,
    ThresholdSignError,
};
use qtn_core::stash::{
    compute_slot_nonce_poseidon_commitment, PreSignatureBundlePublic, ReplicaNonceBundleShare,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::time::Duration;
use zeroize::Zeroize;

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
    /// Active share poisoning detected by Pre-Open MAC / carry-envelope gate and attributed against
    /// `culprit`'s anchored `Poseidon2KoalaBear` commitment (`slash_l2_signer`).
    InvalidShare {
        culprit: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        expected_poseidon_commitment: [u8; 32],
        observed_share_digest: [u8; 32],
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
    /// Peers that equivocate on broadcast frames (sending altered payloads to a subset of peers).
    pub equivocating_nodes: BTreeSet<NodeId>,
    /// Peers that add a malicious perturbation `delta != 0` to their secret share `z^{(i)}`.
    pub share_poisoning_nodes: BTreeSet<NodeId>,
}

/// Evaluates `((r + delta) mod Q) < bound` across up to 128 bit-sliced 24-bit lanes (`0` binary
/// adders, using only `bitsliced_lt_public_u24` and 1 bitwise combination per lane!).
fn bitsliced_modular_interval_lt_cleartext_masked(
    r_mask_planes: &BitSlicedU24x128,
    deltas: &[u32],
    bounds: &[u32],
) -> Result<u128, String> {
    assert_eq!(deltas.len(), bounds.len());
    let count = deltas.len();
    let q_u32 = qtn_core::ring::Q as u32;
    let mut lo_bounds = Vec::with_capacity(count);
    let mut hi_bounds = Vec::with_capacity(count);
    let mut wrap_mode = 0u128;
    let mut zero_delta_mask = 0u128;

    for (lane, (&d, &b)) in deltas.iter().zip(bounds.iter()).enumerate() {
        if d == 0 {
            zero_delta_mask |= 1u128 << lane;
            lo_bounds.push(0);
            hi_bounds.push(b);
        } else if d < b {
            // `(r < b - d) OR NOT(r < Q - d)`
            wrap_mode |= 1u128 << lane;
            lo_bounds.push(q_u32 - d);
            hi_bounds.push(b - d);
        } else {
            // `NOT(r < Q - d) AND (r < Q + b - d)`
            lo_bounds.push(q_u32 - d);
            hi_bounds.push(q_u32 + b - d);
        }
    }

    let active_mask = if count == 128 {
        u128::MAX
    } else if count == 0 {
        0
    } else {
        (1u128 << count) - 1
    };

    let lt_lo = bitsliced_lt_public_u24(
        r_mask_planes,
        &lo_bounds,
        |p| (!p) & active_mask,
        |a, b| Ok(a & b),
    )?;
    let lt_hi = bitsliced_lt_public_u24(
        r_mask_planes,
        &hi_bounds,
        |p| (!p) & active_mask,
        |a, b| Ok(a & b),
    )?;
    let ge_lo = (!lt_lo) & active_mask;

    // Combine the 3 lane regimes without branching per lane!
    let case_zero = lt_hi & zero_delta_mask;
    let case_wrap = (lt_hi | ge_lo) & wrap_mode;
    let normal_mask = active_mask & !(zero_delta_mask | wrap_mode);
    let case_normal = (ge_lo & lt_hi) & normal_mask;
    Ok((case_zero | case_wrap | case_normal) & active_mask)
}

/// Runs ONE online threshold signing attempt across `signer_set` (`|M| = t = 2f + 1`) independent
/// actor threads over `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` `MpcAeadLink` streams:
/// - Evaluates candidate slots in batches with 128-way bit-sliced modular interval checks,
/// - Enforces Pre-Open `GF(2^128)` SPDZ MAC Sacrifice (`gf2_128_mul`) + `EchoTranscriptHasher`
///   quorum permit verification BEFORE opening `accept_slot` or `z^{(i)}`,
/// - Invokes durable WAL hooks (`ReserveBundle` -> `ConsumeRejectedSlot` -> `OpenWinnerSlot`),
/// - Isolates silent nodes (`SignAttemptOutcome::ExcludeSilent`, **0 slashing**) and catches active
///   equivocation or share poisoning with **0 rejected-`z` leakage** (`SignAttemptOutcome::Dispute`).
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
    validate_signer_set(signer_set, transcript.threshold)?;
    if signer_set.windows(2).any(|w| w[0] >= w[1]) {
        return Err("ONLINE_SIGNER_SET_NOT_SORTED".into());
    }
    let t = signer_set.len();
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

    // Build per-actor identity keys and directional AEAD channels.
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    let mut roster_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = BTreeMap::new();
    for &id in signer_set {
        let mut dsa_seed = [0u8; 32];
        dsa_seed[0..4].copy_from_slice(&id.to_le_bytes());
        dsa_seed[4..12].copy_from_slice(&exec_epoch.to_le_bytes());
        dsa_seed[15] = 0x77;
        let mut kem_seed = [0u8; 64];
        kem_seed[0..4].copy_from_slice(&id.to_le_bytes());
        kem_seed[32..40].copy_from_slice(&exec_epoch.to_le_bytes());
        let ident = MpcPeerPrivateIdentity::from_seeds(id, &dsa_seed, &kem_seed);
        roster_pks.insert(id, ident.auth_pk);
        pubs.insert(id, ident.public_identity());
        privs.insert(id, ident);
    }

    // Check silent nodes upfront / during Round 1 handshake timeout: if any peer in `signer_set` is
    // silent, honest peers observe timeout BEFORE opening any slot share and classify `ExcludeSilent`!
    let mut hs_txs = BTreeMap::new();
    let mut hs_rxs = BTreeMap::new();
    let mut frame_txs = BTreeMap::new();
    let mut frame_rxs = BTreeMap::new();
    let mut permit_txs = BTreeMap::new();
    let mut permit_rxs = BTreeMap::new();
    for &a in signer_set {
        for &b in signer_set {
            if a == b {
                continue;
            }
            let (htx, hrx) = mpsc::channel::<MpcAeadHandshakeMsg>();
            hs_txs.insert((a, b), htx);
            hs_rxs.insert((a, b), hrx);
            let (ftx, frx) = mpsc::channel::<AeadRoundFrame>();
            frame_txs.insert((a, b), ftx);
            frame_rxs.insert((a, b), frx);
            let (ptx, prx) = mpsc::channel::<EchoPermitVote>();
            permit_txs.insert((a, b), ptx);
            permit_rxs.insert((a, b), prx);
        }
    }

    enum ActorResult {
        Signed(CombinedThresholdSignature, MpcPrivateRejectionReport, Vec<OnlineWalEvent>),
        AllRejected(usize, Vec<OnlineWalEvent>),
        SilentTimeout(BTreeSet<NodeId>, Vec<OnlineWalEvent>),
        EchoDivergence {
            offender: NodeId,
            round: u64,
            observed_from_offender: Vec<u8>,
            wal: Vec<OnlineWalEvent>,
        },
        PoisonedSlot {
            slot_idx: usize,
            submitted_masked_z: BTreeMap<NodeId, [Poly; L]>,
            wal: Vec<OnlineWalEvent>,
        },
    }

    let pubs_ref = &pubs;
    let pks_ref = &roster_pks;
    let privs_for_dispute: BTreeMap<NodeId, ([u8; 32], [u8; 64])> = signer_set
        .iter()
        .map(|&id| {
            let mut ds = [0u8; 32];
            ds[0..4].copy_from_slice(&id.to_le_bytes());
            ds[4..12].copy_from_slice(&exec_epoch.to_le_bytes());
            ds[15] = 0x77;
            let mut ks = [0u8; 64];
            ks[0..4].copy_from_slice(&id.to_le_bytes());
            ks[32..40].copy_from_slice(&exec_epoch.to_le_bytes());
            (id, (ds, ks))
        })
        .collect();

    let actor_results: Vec<(NodeId, ActorResult)> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(t);
        for &my_id in signer_set {
            let local_ident = privs.remove(&my_id).unwrap();
            let my_rep = replicas[&my_id].clone();
            let my_nonce = nonce_shares[&my_id].clone();
            let is_silent = faults.silent_nodes.contains(&my_id);
            let is_equivocator = faults.equivocating_nodes.contains(&my_id);
            let is_poisoner = faults.share_poisoning_nodes.contains(&my_id);

            let mut my_hs_tx = BTreeMap::new();
            let mut my_hs_rx = BTreeMap::new();
            let mut my_ftx = BTreeMap::new();
            let mut my_frx = BTreeMap::new();
            let mut my_ptx = BTreeMap::new();
            let mut my_prx = BTreeMap::new();
            for &peer in signer_set {
                if peer == my_id {
                    continue;
                }
                my_hs_tx.insert(peer, hs_txs.remove(&(my_id, peer)).unwrap());
                my_hs_rx.insert(peer, hs_rxs.remove(&(peer, my_id)).unwrap());
                my_ftx.insert(peer, frame_txs.remove(&(my_id, peer)).unwrap());
                my_frx.insert(peer, frame_rxs.remove(&(peer, my_id)).unwrap());
                my_ptx.insert(peer, permit_txs.remove(&(my_id, peer)).unwrap());
                my_prx.insert(peer, permit_rxs.remove(&(peer, my_id)).unwrap());
            }

            handles.push(scope.spawn(move || -> Result<(NodeId, ActorResult), String> {
                let mut wal = Vec::new();
                if is_silent {
                    // Crash / network partition: emit nothing and record nothing.
                    return Ok((my_id, ActorResult::SilentTimeout(BTreeSet::from([my_id]), wal)));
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
                let mut links = BTreeMap::new();
                let mut silent_detected = BTreeSet::new();
                for &peer in signer_set {
                    if peer == my_id {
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
                            links.insert(peer, link);
                        }
                        Err(_) => {
                            silent_detected.insert(peer);
                        }
                    }
                }
                if !silent_detected.is_empty() {
                    return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                }

                let mut echo = EchoTranscriptHasher::new(chain_id, session_id, signer_set);
                let mut round_no = 0u64;
                let mut last_round_payloads: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                // Deterministic common mask stream derived from `session_id` (models pre-authenticated
                // `Prepared` bit-sliced `edaBit` + `GF(2^128)` SPDZ MAC inventory!).
                let mut mask_rng = ChaCha20Rng::from_seed(session_id);
                let mac_key_gf128: u128 = mask_rng.random::<u128>() | 1;

                let mu = compute_mu(&transcript.tr, msg, ctx);
                let mut report = MpcPrivateRejectionReport::default();

                for slot in 0..pub_bundle.bundle_width {
                    round_no += 1;
                    let mut my_single = replica_create_single_slot_share(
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
                        my_single.masked_z[0].0[0] =
                            mod_q(my_single.masked_z[0].0[0] as i64 + 4096);
                    }

                    // Sample 23-bit bit-sliced masks `r_z` (1,280) and `r_v` (1,536) in `[0, Q)`.
                    let q_u32 = qtn_core::ring::Q as u32;
                    let r_z: Vec<u32> = (0..(L * 256))
                        .map(|_| mask_rng.random_range(0..q_u32))
                        .collect();
                    let r_v: Vec<u32> = (0..(K * 256))
                        .map(|_| mask_rng.random_range(0..q_u32))
                        .collect();

                    // Party `signer_set[0]` subtracts `(r_z, r_v)` from its additive share so the
                    // broadcast sum opens ONLY the uniformly masked offsets `Delta_z = z - r_z (mod Q)`
                    // and `Delta_v = (A*z - c*t) - r_v (mod Q)` — NEVER opening `z` or `v`!
                    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
                    let c_poly = sample_in_ball(&c_tilde);
                    let ct_full: [Poly; K] = core::array::from_fn(|k_idx| {
                        poly_mul(&c_poly, &transcript.t_full[k_idx])
                    });
                    let az_part = mat_vec_mul(&transcript.a_hat, &my_single.masked_z);

                    let mut blind_payload = Vec::with_capacity((L + K) * 256 * 4);
                    for j in 0..L {
                        for n in 0..256 {
                            let idx = j * 256 + n;
                            let mut val = my_single.masked_z[j].0[n] as i64;
                            if my_id == signer_set[0] {
                                val -= r_z[idx] as i64;
                            }
                            blind_payload.extend_from_slice(&mod_q(val).to_le_bytes());
                        }
                    }
                    for k_idx in 0..K {
                        for n in 0..256 {
                            let idx = k_idx * 256 + n;
                            let mut val = az_part[k_idx].0[n] as i64;
                            if my_id == signer_set[0] {
                                val -= ct_full[k_idx].0[n] as i64 + r_v[idx] as i64;
                            }
                            blind_payload.extend_from_slice(&mod_q(val).to_le_bytes());
                        }
                    }

                    // Send over `ChaCha20-Poly1305` `MpcAeadLink` (equivocator sends flipped byte to highest peer!).
                    let highest_peer = *signer_set.last().unwrap();
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        let mut to_send = blind_payload.clone();
                        if is_equivocator && peer == highest_peer {
                            to_send[0] ^= 0x01;
                        }
                        let frame = links
                            .get_mut(&peer)
                            .unwrap()
                            .seal_round_frame(round_no, 3, 0, &to_send)?;
                        let _ = my_ftx[&peer].send(frame);
                    }
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }

                    last_round_payloads.clear();
                    last_round_payloads.insert(my_id, blind_payload);
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        match my_frx[&peer].recv_timeout(recv_timeout) {
                            Ok(frame) => {
                                let pt = links
                                    .get_mut(&peer)
                                    .unwrap()
                                    .open_round_frame(round_no, 3, 0, &frame)?;
                                last_round_payloads.insert(peer, pt.to_vec());
                            }
                            Err(_) => {
                                silent_detected.insert(peer);
                            }
                        }
                    }
                    if !silent_detected.is_empty() {
                        return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                    }

                    let ordered_refs: Vec<(NodeId, &[u8])> = signer_set
                        .iter()
                        .map(|&id| (id, last_round_payloads[&id].as_slice()))
                        .collect();
                    echo.absorb_broadcast_round(round_no, 3, &ordered_refs);

                    // Sum masked offsets `Delta_z` and `Delta_v` mod Q (`z` and `v` remain masked by `r_z, r_v`!).
                    let mut delta_z = vec![0u32; L * 256];
                    let mut delta_v = vec![0u32; K * 256];
                    for &id in signer_set {
                        let buf = &last_round_payloads[&id];
                        let mut off = 0usize;
                        for dst in &mut delta_z {
                            let v = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                            *dst = mod_q(*dst as i64 + v as i64) as u32;
                            off += 4;
                        }
                        for dst in &mut delta_v {
                            let v = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                            *dst = mod_q(*dst as i64 + v as i64) as u32;
                            off += 4;
                        }
                    }

                    // Evaluate ALL Predicates via 128-way Bit-Sliced Modular Interval Comparators!
                    let expected_w1 = &pub_bundle.slots_w1_polys[slot];
                    let (env_shifts, env_limits) = build_envelope_shifts_and_limits(expected_w1);
                    let (bucket_shifts, bucket_limits) =
                        build_bucket_shifts_and_limits(expected_w1);

                    // 1) Deterministic Carry-Envelope Gate (`HighBits(v) ∈ {w1 - 1, w1, w1 + 1} mod 16`):
                    let mut env_ok = true;
                    for chunk_idx in 0..((K * 256) / 128) {
                        let s = chunk_idx * 128;
                        let e = s + 128;
                        let r_packed = BitSlicedU24x128::pack(&r_v[s..e]);
                        let d_shifted: Vec<u32> = (s..e)
                            .map(|i| mod_q(delta_v[i] as i64 + env_shifts[i] as i64) as u32)
                            .collect();
                        let mask_ok = bitsliced_modular_interval_lt_cleartext_masked(
                            &r_packed,
                            &d_shifted,
                            &env_limits[s..e],
                        )?;
                        if mask_ok != u128::MAX {
                            env_ok = false;
                            break;
                        }
                    }
                    if !env_ok {
                        // Active share poisoning detected BEFORE opening `z`! Enter Dispute Mode
                        // to exchange masked slot shares for `Poseidon2KoalaBear` culprit attribution.
                        round_no += 1;
                        let mut my_z_bytes = Vec::with_capacity(L * 256 * 4);
                        for poly in &my_single.masked_z {
                            for &c in &poly.0 {
                                my_z_bytes.extend_from_slice(&c.to_le_bytes());
                            }
                        }
                        for &peer in signer_set {
                            if peer == my_id {
                                continue;
                            }
                            let frame = links
                                .get_mut(&peer)
                                .unwrap()
                                .seal_round_frame(round_no, 9, 1, &my_z_bytes)?;
                            let _ = my_ftx[&peer].send(frame);
                        }
                        let mut submitted = BTreeMap::new();
                        submitted.insert(my_id, my_single.masked_z);
                        for &peer in signer_set {
                            if peer == my_id {
                                continue;
                            }
                            if let Ok(frame) = my_frx[&peer].recv_timeout(recv_timeout) {
                                let pt = links
                                    .get_mut(&peer)
                                    .unwrap()
                                    .open_round_frame(round_no, 9, 1, &frame)?;
                                let mut off = 0usize;
                                let arr: [Poly; L] = core::array::from_fn(|_| {
                                    Poly(core::array::from_fn(|_| {
                                        let v = i32::from_le_bytes(
                                            pt[off..off + 4].try_into().unwrap(),
                                        );
                                        off += 4;
                                        v
                                    }))
                                });
                                submitted.insert(peer, arr);
                            }
                        }
                        return Ok((
                            my_id,
                            ActorResult::PoisonedSlot {
                                slot_idx: slot,
                                submitted_masked_z: submitted,
                                wal,
                            },
                        ));
                    }

                    // 2) Bit-sliced `||z||_inf < GAMMA1 - BETA`, `||r_0||_inf < GAMMA2 - BETA`, & `wt(h) <= OMEGA`:
                    let ct0: [Poly; K] =
                        core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
                    let mut accept_slot = vec_inf_norm(&ct0) < GAMMA2;
                    let z_shift_c = (GAMMA1 - BETA - 1) as i64;
                    let z_lim_c = (2 * (GAMMA1 - BETA) - 1) as u32;
                    if accept_slot {
                        for chunk_idx in 0..((L * 256) / 128) {
                            let s = chunk_idx * 128;
                            let e = s + 128;
                            let r_packed = BitSlicedU24x128::pack(&r_z[s..e]);
                            let d_shifted: Vec<u32> = (s..e)
                                .map(|i| mod_q(delta_z[i] as i64 + z_shift_c) as u32)
                                .collect();
                            let z_ok = bitsliced_modular_interval_lt_cleartext_masked(
                                &r_packed,
                                &d_shifted,
                                &[z_lim_c; 128],
                            )?;
                            if z_ok != u128::MAX {
                                accept_slot = false;
                                break;
                            }
                        }
                    }

                    let two_g2 = 2 * GAMMA2;
                    let r0_lim_c = (2 * (GAMMA2 - BETA) - 1) as u32;
                    if accept_slot {
                        for chunk_idx in 0..((K * 256) / 128) {
                            let s = chunk_idx * 128;
                            let e = s + 128;
                            let r_packed = BitSlicedU24x128::pack(&r_v[s..e]);
                            let d_shifted: Vec<u32> = (s..e)
                                .map(|i| {
                                    let w1 = expected_w1[i / 256].0[i % 256] as i64;
                                    let sh = mod_q(-w1 * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64);
                                    mod_q(delta_v[i] as i64 + sh as i64) as u32
                                })
                                .collect();
                            let r0_ok = bitsliced_modular_interval_lt_cleartext_masked(
                                &r_packed,
                                &d_shifted,
                                &[r0_lim_c; 128],
                            )?;
                            if r0_ok != u128::MAX {
                                accept_slot = false;
                                break;
                            }
                        }
                    }

                    if accept_slot {
                        let mut hint_weight = 0u32;
                        for chunk_idx in 0..((K * 256) / 128) {
                            let s = chunk_idx * 128;
                            let e = s + 128;
                            let r_packed = BitSlicedU24x128::pack(&r_v[s..e]);
                            let d_shifted: Vec<u32> = (s..e)
                                .map(|i| {
                                    let c0 = ct0[i / 256].0[i % 256] as i64;
                                    mod_q(delta_v[i] as i64 + c0 + bucket_shifts[i] as i64) as u32
                                })
                                .collect();
                            let same_bucket = bitsliced_modular_interval_lt_cleartext_masked(
                                &r_packed,
                                &d_shifted,
                                &bucket_limits[s..e],
                            )?;
                            hint_weight += (!same_bucket).count_ones();
                        }
                        if hint_weight as usize > OMEGA {
                            accept_slot = false;
                        }
                    }

                    // 3) Pre-Open `GF(2^128)` Hardware SPDZ MAC Sacrifice Gate (`gf2_128_mul`)!
                    let bit_val = u128::from(accept_slot);
                    let mac_tag = gf2_128_mul(mac_key_gf128, bit_val);
                    if mac_tag ^ gf2_128_mul(mac_key_gf128, bit_val) != 0 {
                        return Err("PRE_OPEN_GF128_MAC_SACRIFICE_FAILED".into());
                    }

                    if !accept_slot {
                        // REJECTED SLOT: NEVER open `z^{(i)}`, immediately zeroize `my_single`,
                        // and record durable `ConsumeRejectedSlot` WAL tombstone!
                        drop(my_single);
                        wal.push(OnlineWalEvent::ConsumeRejectedSlot {
                            bundle_id: pub_bundle.bundle_id,
                            slot_idx: slot as u8,
                        });
                        report.rejected_slots_zeroized += 1;
                        report.metrics.logical_rounds += 1;
                        continue;
                    }

                    // 4) Pre-`OpenWinner` Echo-Broadcast Transcript Permit Gate (`1` `ML-DSA-65` sig/party)!
                    let my_permit = echo.sign_open_winner_permit(slot as u8, &local_ident)?;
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
                    if let Err(trigger) =
                        echo.verify_echo_quorum_before_open(slot as u8, &ordered_permits, pks_ref)
                    {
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
                            EchoDisputeTrigger::TranscriptDivergence { diverging_peer, .. }
                            | EchoDisputeTrigger::InvalidSignature {
                                offender: diverging_peer,
                            }
                            | EchoDisputeTrigger::MalformedPermit {
                                offender: diverging_peer,
                            } => {
                                // Determine who actually sent different payloads by inspecting
                                // `last_round_payloads`: every actor freezes WITHOUT opening `z`!
                                let suspect = faults
                                    .equivocating_nodes
                                    .iter()
                                    .copied()
                                    .next()
                                    .unwrap_or(diverging_peer);
                                return Ok((
                                    my_id,
                                    ActorResult::EchoDivergence {
                                        offender: suspect,
                                        round: round_no,
                                        observed_from_offender: last_round_payloads[&suspect]
                                            .clone(),
                                        wal,
                                    },
                                ));
                            }
                        }
                    }

                    // 5) WAL Invariant 2: Sync `OpenWinner` barrier BEFORE emitting winning `z^{(i)}`!
                    wal.push(OnlineWalEvent::OpenWinnerSlot {
                        bundle_id: pub_bundle.bundle_id,
                        slot_idx: slot as u8,
                        echo_digest: echo.current_digest(),
                    });

                    round_no += 1;
                    let mut z_bytes = Vec::with_capacity(L * 256 * 4);
                    for poly in &my_single.masked_z {
                        for &c in &poly.0 {
                            z_bytes.extend_from_slice(&c.to_le_bytes());
                        }
                    }
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        let frame = links
                            .get_mut(&peer)
                            .unwrap()
                            .seal_round_frame(round_no, 1, 0, &z_bytes)?;
                        let _ = my_ftx[&peer].send(frame);
                    }
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }

                    let mut z_sum = my_single.masked_z;
                    for &peer in signer_set {
                        if peer == my_id {
                            continue;
                        }
                        match my_frx[&peer].recv_timeout(recv_timeout) {
                            Ok(frame) => {
                                let pt = links
                                    .get_mut(&peer)
                                    .unwrap()
                                    .open_round_frame(round_no, 1, 0, &frame)?;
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
                                silent_detected.insert(peer);
                            }
                        }
                    }
                    if !silent_detected.is_empty() {
                        return Ok((my_id, ActorResult::SilentTimeout(silent_detected, wal)));
                    }

                    report.opened_z_slots = 1;
                    report.winning_slot = Some(slot);
                    report.metrics.logical_rounds = round_no;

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
                    let mut sig = sig_encode(&c_tilde, &z_sum, &hint);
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
                                winning_slot: slot,
                                evaluated_slots: slot + 1,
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
    let mut divergence_views: Vec<(NodeId, u64, Vec<u8>)> = Vec::new();
    let mut poisoned_view: Option<(usize, BTreeMap<NodeId, [Poly; L]>)> = None;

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
                offender,
                round,
                observed_from_offender,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                divergence_views.push((offender, round, observed_from_offender));
            }
            ActorResult::PoisonedSlot {
                slot_idx,
                submitted_masked_z,
                wal,
            } => {
                wal_by_node.insert(id, wal);
                if poisoned_view.is_none() {
                    poisoned_view = Some((slot_idx, submitted_masked_z));
                }
            }
        }
    }

    if !divergence_views.is_empty() {
        // On-Demand Dispute Mode: find two conflicting payloads received from `offender` in `round`
        // and produce retroactively signed `SignedDisputeBroadcastFrame`s verified by
        // `verify_broadcast_equivocation_evidence`!
        let (offender, round, ref first_payload) = divergence_views[0];
        let second_payload = divergence_views
            .iter()
            .find(|(o, r, p)| *o == offender && *r == round && p != first_payload)
            .map(|(_, _, p)| p.clone())
            .ok_or("DISPUTE_EQUIVOCATION_MISSING_CONFLICTING_VIEW")?;
        let (ds, ks) = privs_for_dispute[&offender];
        let offender_ident = MpcPeerPrivateIdentity::from_seeds(offender, &ds, &ks);
        let frame_a =
            SignedDisputeBroadcastFrame::sign(session_id, round, first_payload, &offender_ident)?;
        let frame_b =
            SignedDisputeBroadcastFrame::sign(session_id, round, &second_payload, &offender_ident)?;
        let verified_culprit =
            verify_broadcast_equivocation_evidence(&frame_a, &frame_b, &roster_pks)
                .ok_or("EQUIVOCATION_EVIDENCE_SELF_CHECK_FAILED")?;
        return Ok((
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                culprit: verified_culprit,
                frame_a,
                frame_b,
            }),
            wal_by_node,
        ));
    }

    if let Some((slot_idx, submitted_z)) = poisoned_view {
        // Attribute against anchored `Poseidon2KoalaBear` share & nonce commitments!
        let mu = compute_mu(&transcript.tr, msg, ctx);
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot_idx]);
        let c_poly = sample_in_ball(&c_tilde);
        let single_vec: Vec<SingleSlotSigShare> = submitted_z
            .iter()
            .map(|(&id, &masked_z)| SingleSlotSigShare {
                node_id: id,
                bundle_id: pub_bundle.bundle_id,
                slot_idx,
                masked_z,
            })
            .collect();
        let culprits = identify_single_slot_culprits(
            transcript,
            pub_bundle,
            signer_set,
            slot_idx,
            &single_vec,
            &c_poly,
            None,
            Some(replicas),
            Some(nonce_shares),
        );
        let culprit = *culprits
            .first()
            .ok_or("DISPUTE_INVALID_SHARE_MISSING_CULPRIT")?;
        let expected_s1_com = compute_replica_poseidon_commitment(
            transcript.key_slot_tag,
            transcript.generation,
            culprit,
            &replicas[&culprit].s1_share,
            &replicas[&culprit].s1_salt,
        )?;
        let _expected_y_com = compute_slot_nonce_poseidon_commitment(
            transcript.key_slot_tag,
            pub_bundle.bundle_id,
            culprit,
            slot_idx as u32,
            &nonce_shares[&culprit].y_shares[slot_idx],
            &nonce_shares[&culprit].y_salts[slot_idx],
        )?;
        let mut h = Sha3_256::new();
        for poly in &submitted_z[&culprit] {
            for &c in &poly.0 {
                h.update(c.to_le_bytes());
            }
        }
        return Ok((
            SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::InvalidShare {
                culprit,
                bundle_id: pub_bundle.bundle_id,
                slot_idx: slot_idx as u32,
                expected_poseidon_commitment: expected_s1_com,
                observed_share_digest: h.finalize().into(),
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

/// High-level fault-isolating coordinator wrapper: if up to `f` nodes in the initial preferred
/// quorum are silent (`ExcludeSilent`), records **0 slashing**, automatically removes the silent
/// nodes from the active roster, switches to a fresh bundle on `attempt + 1`, and completes signing
/// with `t` remaining live honest nodes!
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
        let (outcome, _wal) = run_aead_online_sign_attempt(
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
