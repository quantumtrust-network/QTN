//! Private MPC Rejection-Sampling Evaluator (`arXiv:2601.20917` Profile P2, `crates/qtn-mpc`).
//!
//! Closes the rejected-slot privacy gap in [`qtn_core::signer::aggregate_bundle_and_finalize`]:
//! - Candidate slots are evaluated inside Shamir + `edaBit` binary MPC across the `t`-signer
//!   online quorum (`S`).
//! - All four FIPS 204 rejection predicates (`||z||_∞ < γ_1 - β`, `||LowBits(w - c s_2)||_∞ < γ_2 - β`
//!   with `HighBits(w - c s_2) == w_1`, `||c t_0||_∞ < γ_2`, and `weight(MakeHint) <= ω`) are
//!   evaluated privately inside MPC, opening **ONLY a single accept bit** per candidate slot!
//! - **No rejected `z_sum` is EVER reconstructed in plaintext** to any signer, aggregator, or
//!   gateway; rejected shares are immediately zeroized.
//! - On Slot 0, if Pedersen batch verification passes yet rejection fails, an in-MPC `HighBits`
//!   agreement check opens 1 bit (`matching_high_bits < HIGH_BITS_AGREEMENT_MIN_COEFFS`) to detect
//!   Pedersen-compensated tampering (`CompensatedTamperingDetected`) without exposing honest
//!   rejected `z_sum` candidates.
//! - Only the single winning slot's `z_sum` is opened and verified through the independent
//!   `fips204` release gate before being returned.

use crate::shamir_mpc::{FqBatch, MpcMetrics, MpcSession};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use qtn_core::dkg::{PqKeyTranscript, ReplicaState};
use qtn_core::ring::{
    compute_c_tilde, compute_mu, make_hint_vec, mat_vec_mul, mat_vec_mul_k, mod_q, os_seeded_rng,
    poly_mul, sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA,
    SIG_BYTES,
};
use qtn_core::shamir::{lagrange_coefficients, validate_signer_set, NodeId};
use qtn_core::signer::{
    identify_cheaters_with_ephemeral_masks, replica_create_single_slot_share,
    CombinedThresholdSignature, RejectionEvaluator, SlotMaskOpening, ThresholdSigShareBundle,
    ThresholdSignError, HIGH_BITS_AGREEMENT_MIN_COEFFS, HIGH_BITS_TOTAL_COEFFS,
};
use qtn_core::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use rand::Rng;
use std::collections::{BTreeMap, BTreeSet};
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

/// Pure-Rust `arXiv:2601.20917` Profile P2 private MPC [`RejectionEvaluator`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ProfileP2RejectionEvaluator;

fn release_gate_accepts(
    transcript: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; SIG_BYTES],
) -> bool {
    ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes)
        .is_ok_and(|pk| pk.verify(msg, sig, ctx))
}

/// Helper: computes `A * [z]_p + B * [blind]_p - rhs` locally on each party's shares (0 rounds).
fn local_pedersen_residual(
    transcript: &PqKeyTranscript,
    z_sh: &FqBatch,
    blind_sh: &FqBatch,
    rhs: &[Poly; K],
    additive_2pc: bool,
) -> FqBatch {
    let m = z_sh.num_parties();
    let mut err_shares = vec![Vec::with_capacity(K * 256); m];
    for p in 0..m {
        let mut z_p: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| z_sh.shares[p][j * 256 + n]))
        });
        let mut b_p: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| blind_sh.shares[p][k_idx * 256 + n]))
        });
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_p);
        let lhs_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &b_p);
        for poly in &mut z_p {
            poly.zeroize();
        }
        for poly in &mut b_p {
            poly.zeroize();
        }
        for k_idx in 0..K {
            for n in 0..256 {
                let sum = lhs_a[k_idx].0[n].add_mod_q(lhs_b[k_idx].0[n]);
                let sub_rhs = if additive_2pc && p != 0 {
                    0
                } else {
                    rhs[k_idx].0[n]
                };
                err_shares[p].push(mod_q(sum as i64 - sub_rhs as i64));
            }
        }
    }
    FqBatch::new(err_shares)
}

trait AddModQ {
    fn add_mod_q(self, other: i32) -> i32;
}
impl AddModQ for i32 {
    #[inline]
    fn add_mod_q(self, other: i32) -> i32 {
        mod_q(self as i64 + other as i64)
    }
}

/// Computes `[v]_p = [w - c * s_2]_p = A * [z]_p - c * t_full (mod q)` locally (0 rounds).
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

/// Computes the exact per-coefficient bucket shift & limit for checking `decompose(x).0 == w1`
/// via `((x - w1 * 2*GAMMA2 + shift) mod q) < limit` (exhaustively verified over all `Z_q`).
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

/// Evaluates ONE candidate slot privately inside MPC, returning:
/// - `Ok(Some(CombinedThresholdSignature))` if this slot passed ALL FIPS 204 checks & release gate,
/// - `Ok(None)` if this slot was honestly rejected (`z_sum` was NEVER opened and is zeroized),
/// - `Err(ThresholdSignError)` on Pedersen mismatch, compensated tampering, or release-gate fault.
#[allow(clippy::too_many_arguments)]
fn evaluate_single_slot_private_mpc<R: Rng>(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    lambdas: &BTreeMap<NodeId, i32>,
    mu: &[u8; 64],
    slot: usize,
    per_signer_z: &[&[Poly; L]],
    per_signer_blind: &[&[Poly; K]],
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

    // 1. Each online signer re-shares its masked additive share across the `t`-signer quorum `S`.
    //    Summing the `t` Shamir sharings cancels pairwise zero-sum masks inside MPC without ever
    //    reconstructing `z` or `blind` in plaintext!
    let mut z_sh = FqBatch::zeros(t, L * 256);
    let mut blind_sh = FqBatch::zeros(t, K * 256);
    for p in 0..t {
        let mut z_flat = Vec::with_capacity(L * 256);
        for poly in per_signer_z[p] {
            z_flat.extend_from_slice(&poly.0);
        }
        let mut b_flat = Vec::with_capacity(K * 256);
        for poly in per_signer_blind[p] {
            b_flat.extend_from_slice(&poly.0);
        }
        let z_term = sess.dealer_share_fq(p, &z_flat);
        let b_term = sess.dealer_share_fq(p, &b_flat);
        z_flat.zeroize();
        b_flat.zeroize();
        z_sh = sess.add_fq_batch(&z_sh, &z_term);
        blind_sh = sess.add_fq_batch(&blind_sh, &b_term);
    }

    let c_tilde = compute_c_tilde(mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    // 2. Pedersen batch integrity check INSIDE MPC:
    //    Open `A*[z] + B*[blind] - RHS` (identically 0 for honest shares => 0 leakage!).
    let mut rhs = [Poly::ZERO; K];
    for &id in signer_set {
        let lam = lambdas[&id];
        let cy_i = &pub_bundle.y_commitments[slot][&id];
        let cs_i = &transcript.s1_commitments[&id];
        for k_idx in 0..K {
            let c_times_cs = poly_mul(&c_poly, &cs_i[k_idx]);
            let term = cy_i[k_idx].add(&c_times_cs).scale(lam);
            rhs[k_idx] = rhs[k_idx].add(&term);
        }
    }
    let pedersen_res = local_pedersen_residual(transcript, &z_sh, &blind_sh, &rhs, sess.additive_2pc);
    drop(blind_sh);
    let err_open = sess
        .open_fq(&pedersen_res)
        .map_err(ThresholdSignError::InvalidInput)?;
    if err_open.iter().any(|&c| c != 0) {
        accumulate_metrics(&mut report.metrics, sess.metrics);
        return Err(ThresholdSignError::MaliciousShareDetected {
            disputed_slot: slot,
            culprits: Vec::new(),
        });
    }

    // 3. Local `[v] = [w - c * s_2] = A * [z] - c * t_full (mod q)` (0 rounds).
    let ct_full: [Poly; K] =
        core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
    let v_sh = local_w_minus_cs2(transcript, &z_sh, &ct_full, sess.additive_2pc);

    // Public FIPS 204 Check 3a: `||c * t_0||_∞ < GAMMA2` (0 rounds).
    let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
    let ct0_ok = vec_inf_norm(&ct0) < GAMMA2;

    let expected_w1 = &pub_bundle.slots_w1_polys[slot];
    let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(expected_w1);

    // 4. If `ct0_ok`, execute ALL private FIPS 204 norm & hint checks inside binary MPC and open
    //    ONLY the single `accept` bit!
    let mut accepted = false;
    if ct0_ok {
        // 4a. Check 1: `||z||_∞ < GAMMA1 - BETA` <=> `(z + (GAMMA1 - BETA - 1)) mod q < 2*(GAMMA1 - BETA) - 1`.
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

        // 4b. Check 2: `||LowBits(v)||_∞ < GAMMA2 - BETA` AND `HighBits(v) == w_1`
        //     <=> `(v - w_1 * 2*GAMMA2 + (GAMMA2 - BETA - 1)) mod q < 2*(GAMMA2 - BETA) - 1`.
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

        // 4c. Check 3b: `weight(MakeHint(-c*t_0, v + c*t_0)) <= OMEGA`.
        //     Since Check 2 ensures `HighBits(v) == w_1`, `hint == 1` iff `HighBits(v + c*t_0) != w_1`.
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

        // 4d. Combine all 3 checks into ONE single shared accept bit and open ONLY THAT 1 BIT!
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
        // On Slot 0 (only!), verify `HighBits(v) == w_1` agreement inside MPC to distinguish
        // honest FIPS 204 rejection (`> 99.9%` agreement) from Pedersen-compensated tampering
        // (`~6.25%` agreement) WITHOUT opening `z_sum`!
        if slot == 0 {
            let hb_shift = sess.add_fq_const_batch(&v_sh, &bucket_shifts);
            let hb_bits = sess
                .a2b_mod_q(&hb_shift)
                .map_err(ThresholdSignError::InvalidInput)?;
            let hb_match = sess
                .lt_const_batch(&hb_bits, &bucket_limits)
                .map_err(ThresholdSignError::InvalidInput)?;
            let hb_count_bits = sess
                .popcount_bits(&hb_match, 11)
                .map_err(ThresholdSignError::InvalidInput)?;
            let is_tampered_bit = sess
                .lt_const_batch(&hb_count_bits, &[HIGH_BITS_AGREEMENT_MIN_COEFFS as u32])
                .map_err(ThresholdSignError::InvalidInput)?;
            let tampered_open = sess
                .open_bits(&is_tampered_bit)
                .map_err(ThresholdSignError::InvalidInput)?;
            if tampered_open[0] == 1 {
                // Only open the integer match count AFTER tampering is confirmed!
                let mut matching_high_bits = 0usize;
                for b in 0..11 {
                    let bo = sess
                        .open_bits(&hb_count_bits[b])
                        .map_err(ThresholdSignError::InvalidInput)?;
                    matching_high_bits |= (bo[0] as usize) << b;
                }
                accumulate_metrics(&mut report.metrics, sess.metrics);
                return Err(ThresholdSignError::CompensatedTamperingDetected {
                    disputed_slot: 0,
                    matching_high_bits,
                    total_high_bits: HIGH_BITS_TOTAL_COEFFS,
                });
            }
        }
        // Honestly rejected slot: `z_sh` and `v_sh` drop & zeroize immediately without EVER opening!
        report.rejected_slots_zeroized += 1;
        accumulate_metrics(&mut report.metrics, sess.metrics);
        return Ok(None);
    }

    // 5. WINNING SLOT ONLY: open `z_sum` for this single slot, reconstruct hints & verify release gate!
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

impl ProfileP2RejectionEvaluator {
    /// Evaluates a bundle inside private MPC using an explicit RNG and returns both the winning
    /// FIPS 204 signature and the [`MpcPrivateRejectionReport`] proving `opened_z_slots <= 1`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_bundle_with_report<R: Rng>(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        shares: &[ThresholdSigShareBundle],
        slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
        replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<(CombinedThresholdSignature, MpcPrivateRejectionReport), ThresholdSignError> {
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
        let mut by_node: BTreeMap<NodeId, &ThresholdSigShareBundle> = BTreeMap::new();
        for sh in shares {
            if sh.bundle_id != pub_bundle.bundle_id {
                return Err(ThresholdSignError::InvalidInput(format!(
                    "share from node {} has wrong bundle_id {}",
                    sh.node_id, sh.bundle_id
                )));
            }
            if !expected_set.contains(&sh.node_id) || by_node.insert(sh.node_id, sh).is_some() {
                return Err(ThresholdSignError::InvalidInput(format!(
                    "unexpected or duplicate node_id {} in share set",
                    sh.node_id
                )));
            }
            if sh.masked_z_shares.len() != pub_bundle.bundle_width
                || sh.masked_blind_shares.len() != pub_bundle.bundle_width
            {
                return Err(ThresholdSignError::InvalidInput(format!(
                    "share from node {} has wrong slot width",
                    sh.node_id
                )));
            }
        }

        let mu = compute_mu(&transcript.tr, msg, ctx);
        let lambdas = lagrange_coefficients(signer_set);
        let mut report = MpcPrivateRejectionReport::default();

        for slot in 0..pub_bundle.bundle_width {
            let per_z: Vec<&[Poly; L]> = signer_set
                .iter()
                .map(|id| &by_node[id].masked_z_shares[slot])
                .collect();
            let per_b: Vec<&[Poly; K]> = signer_set
                .iter()
                .map(|id| &by_node[id].masked_blind_shares[slot])
                .collect();
            match evaluate_single_slot_private_mpc(
                transcript,
                pub_bundle,
                signer_set,
                &lambdas,
                &mu,
                slot,
                &per_z,
                &per_b,
                msg,
                ctx,
                &mut report,
                rng,
            ) {
                Ok(Some(sig)) => return Ok((sig, report)),
                Ok(None) => continue,
                Err(ThresholdSignError::MaliciousShareDetected { disputed_slot, .. }) => {
                    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
                    let c_poly = sample_in_ball(&c_tilde);
                    let culprits = identify_cheaters_with_ephemeral_masks(
                        transcript,
                        pub_bundle,
                        signer_set,
                        shares,
                        disputed_slot,
                        &c_poly,
                        slot_openings_for_audit,
                        replicas_for_audit,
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
}

impl RejectionEvaluator for ProfileP2RejectionEvaluator {
    fn evaluate_bundle(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        shares: &[ThresholdSigShareBundle],
        slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
        replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<CombinedThresholdSignature, ThresholdSignError> {
        let mut rng = os_seeded_rng();
        let (sig, _report) = self.evaluate_bundle_with_report(
            transcript,
            pub_bundle,
            signer_set,
            shares,
            slot_openings_for_audit,
            replicas_for_audit,
            msg,
            ctx,
            &mut rng,
        )?;
        Ok(sig)
    }
}

/// True zero-gateway-exposure Profile P2 signing ceremony: each replica lazily computes ONLY one
/// candidate slot share at a time and re-shares it directly into the `t`-signer MPC session.
///
/// No gateway or aggregator EVER receives a multi-slot `ThresholdSigShareBundle` or observes any
/// rejected `z_sum`. Only the single winning slot's verified FIPS 204 signature exits the protocol.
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
    let lambdas = lagrange_coefficients(signer_set);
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
        let per_b: Vec<&[Poly; K]> = slot_shares.iter().map(|s| &s.masked_blind).collect();
        let res = evaluate_single_slot_private_mpc(
            transcript,
            pub_bundle,
            signer_set,
            &lambdas,
            &mu,
            slot,
            &per_z,
            &per_b,
            msg,
            ctx,
            &mut report,
            rng,
        );
        // Zeroize ephemeral single-slot shares immediately after evaluating this slot.
        for s in &mut slot_shares {
            for p in &mut s.masked_z {
                p.zeroize();
            }
            for p in &mut s.masked_blind {
                p.zeroize();
            }
        }
        match res {
            Ok(Some(sig)) => return Ok((sig, report)),
            Ok(None) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(ThresholdSignError::AllSlotsRejected {
        bundle_width: pub_bundle.bundle_width,
    })
}
