//! Online Threshold `ML-DSA-65` Signing & Private Rejection-Gated Aggregation — v0.3.0 Hardened.
//!
//! Security upgrades over v0.2.1:
//! 1. **Full-rank `6 x 6` Pedersen blinding verification** (`K = 6` blind polynomials, zero left-kernel leak).
//! 2. **Ephemeral per-slot mask openings (`SlotMaskOpening`)** for best-effort culprit attribution
//!    — peers reveal ONLY the single disputed `(bundle_id, slot)` mask vectors, NEVER long-term
//!    pairwise PRF seeds (see the Attribution Notice below for what this can and cannot detect).
//! 3. **Input validation (no panics)** on duplicate `NodeId`s, mismatched bundle IDs, or short share vectors.
//! 4. **Zeroization of rejected `z_sum` candidates**: Every candidate slot failing FIPS 204 norm
//!    checks is immediately zeroized and NEVER returned or logged.
//!    > **MPC Boundary Notice**: In multi-host production, the FIPS 204 rejection predicates
//!    > (`||z||_inf < GAMMA1 - BETA`, `||LowBits(w - c*s_2)||_inf < GAMMA2 - BETA`) MUST execute
//!    > inside MPC or a confidential aggregator (TEE) so that **untrusted network observers NEVER
//!    > see `z_sum` for rejected slots**. For public broadcast without a TEE, run single-slot
//!    > evaluation inside MPC before opening the winning `z_sum`. Today
//!    > `replica_create_sig_share_bundle` answers ALL `B` slots at once, so whoever holds the
//!    > `T` response bundles (the gateway) can recompute every slot's `z_sum`, rejected ones included.
//! 5. **Release gate**: before a signature leaves [`aggregate_bundle_and_finalize`], the independent
//!    `fips204` implementation must accept it under the committee public key. Arithmetic, hint or
//!    encoding faults (and fault injection) therefore end in
//!    [`ThresholdSignError::SelfVerificationFailed`] instead of a published invalid signature.
//!
//! > **Attribution Notice**: given authentic shares and mask openings, culprit identification is
//! > sound — a replica is listed only if its own share contradicts its own commitment — but NOT
//! > complete. On TCP RPC (`p2p_node.rs`), `ThresholdSigShare` and `DisputedSlotMask` responses
//! > are `COSE_Sign1`-signed (`ML-DSA-65`) by each replica's identity key and verified by the
//! > cluster. However, the full-rank commitments are perfectly hiding over `R_q` with a publicly
//! > invertible `B`, and therefore NOT binding against a malicious dealer or replica; mask
//! > openings are also self-reported. A replica that compensates a tampered response via
//! > `-B^{-1} A delta` passes the Pedersen batch check, is immediately detected by the `HighBits`
//! > agreement check ([`ThresholdSignError::CompensatedTamperingDetected`], distinguishing it from
//! > normal rejection sampling with zero false positives), and is attributed by on-demand Plonky3
//! > `SignDisputeAir` proofs (`crates/qtn-zk`; online P2P/on-chain dispute wiring in M3). A replica
//! > that lies in its self-reported mask opening fails the batch check with an empty culprit list
//! > (pinned by `tests::compensated_tampering_detected_but_still_needs_zk_attribution`). Binding
//! > share commitments (Poseidon2 hash commitments + Plonky3 ZK proofs) and cross-checked openings
//! > are required before slashing on tampered shares.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    compute_c_tilde, compute_mu, high_bits_vec, low_bits_centered_vec, make_hint_vec, mat_vec_mul,
    mat_vec_mul_k, poly_mul, sample_in_ball, sig_encode, vec_inf_norm, Poly, BETA, GAMMA1, GAMMA2,
    K, L, OMEGA, SIG_BYTES,
};
use crate::shamir::{lagrange_coefficients, validate_signer_set, NodeId};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

/// Single-slot response share (used for minimal-exposure single-slot evaluation).
#[derive(Clone)]
pub struct SingleSlotSigShare {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub masked_z: [Poly; L],
    pub masked_blind: [Poly; K],
}

/// Single-round response bundle sent to the private MPC/TEE rejection-sampling aggregator.
#[derive(Clone)]
pub struct ThresholdSigShareBundle {
    pub node_id: NodeId,
    pub bundle_id: u64,
    /// PRF-masked response shares `z_i^{(b)} = lambda_i * (y_i^{(b)} + c^{(b)} * s_{1,i}) + m_{z, i}^{(b)}`.
    pub masked_z_shares: Vec<[Poly; L]>,
    /// Full-rank `K = 6` PRF-masked blind openings for commitment consistency verification.
    pub masked_blind_shares: Vec<[Poly; K]>,
}

impl ThresholdSigShareBundle {
    /// Compact packed wire byte size (`z` and `blind` mod `q` at 23 bits/coeff).
    pub fn wire_bytes(&self) -> usize {
        12 + self.masked_z_shares.len() * ((L + K) * 256 * 23 / 8)
    }
}

/// Ephemeral one-time mask opening for a SINGLE disputed `(bundle_id, slot_idx)`.
/// Revealing this does NOT expose any replica's permanent pairwise PRF seed!
#[derive(Clone)]
pub struct SlotMaskOpening {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub mask_z: [Poly; L],
    pub mask_b: [Poly; K],
}

#[derive(Debug, Clone)]
pub struct CombinedThresholdSignature {
    pub signature: [u8; SIG_BYTES],
    pub winning_slot: usize,
    pub evaluated_slots: usize,
}

/// Total number of `HighBits` coefficients across all `K = 6` polynomials in one `ML-DSA-65` slot.
pub const HIGH_BITS_TOTAL_COEFFS: usize = K * 256;

/// Minimum matching `HighBits` coefficients (`>= 90%` of [`HIGH_BITS_TOTAL_COEFFS`]) expected on
/// every honest slot — even slots that legitimately fail FIPS 204 norm rejection checks.
///
/// For any honest share, `A * z - c * t_full = w - c * s_2` with `||c * s_2||_inf <= BETA = 196`
/// against `2 * GAMMA2 = 523,776`, so `> 99.9%` of the 1,536 coefficients match `w_1`. Any
/// nonzero share perturbation `delta != 0` (even when compensated with `-B^{-1} A delta`) diffuses
/// through dense uniform `A`, dropping agreement to `~1/16 (~96 / 1536 = 6.25%)`.
pub const HIGH_BITS_AGREEMENT_MIN_COEFFS: usize = 1_382;

/// Counts how many of the [`HIGH_BITS_TOTAL_COEFFS`] coefficients of `r1 = HighBits(A*z - c*t)`
/// equal the published commitment `expected_w1`.
pub fn high_bits_agreement_count(r1: &[Poly; K], expected_w1: &[Poly; K]) -> usize {
    let mut matches = 0usize;
    for k_idx in 0..K {
        for n in 0..256 {
            if r1[k_idx].0[n] == expected_w1[k_idx].0[n] {
                matches += 1;
            }
        }
    }
    matches
}

/// Pluggable rejection-sampling aggregator decoupling threshold signing orchestration from how
/// FIPS 204 norm checks and release-gate verification execute.
///
/// - `v0.5.0` default: [`IdealFunctionalityRejectionEvaluator`] (in-process aggregator).
/// - M4 target: private MPC rejection evaluator (`crates/qtn-mpc`, Profile P2).
pub trait RejectionEvaluator {
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<CombinedThresholdSignature, ThresholdSignError>;
}

/// Single-process ideal-functionality [`RejectionEvaluator`] wrapping
/// [`aggregate_bundle_and_finalize`].
#[derive(Clone, Copy, Debug, Default)]
pub struct IdealFunctionalityRejectionEvaluator;

impl RejectionEvaluator for IdealFunctionalityRejectionEvaluator {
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
        aggregate_bundle_and_finalize(
            transcript,
            pub_bundle,
            signer_set,
            shares,
            slot_openings_for_audit,
            replicas_for_audit,
            msg,
            ctx,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdSignError {
    /// Invalid quorum, duplicate node IDs, or malformed share dimensions.
    InvalidInput(String),
    /// All `B` parallel nonce slots failed the FIPS 204 rejection checks (`~2%` at `B = 18`:
    /// `ML-DSA-65` needs `~5.1` attempts per signature); the rejected candidates were zeroized
    /// inside the aggregator.
    AllSlotsRejected { bundle_width: usize },
    /// The batch commitment check failed for `disputed_slot`. `culprits` lists every replica
    /// whose share, unmasked with its own opening, contradicts its own commitment; it is empty
    /// when no audit openings are available. Attribution is NOT complete: see the module-level
    /// Attribution Notice before using it for slashing.
    MaliciousShareDetected {
        disputed_slot: usize,
        culprits: Vec<NodeId>,
    },
    /// The Pedersen batch check passed, yet `HighBits(A * z - c * t_full)` disagreed with the
    /// published `w_1` far beyond the honest carry rate (`matching_high_bits < HIGH_BITS_AGREEMENT_MIN_COEFFS`),
    /// proving a nonzero response perturbation (e.g. a Pedersen-compensated `-B^{-1} A delta`
    /// attack) rather than legitimate FIPS 204 rejection sampling. The candidate `z_sum` was
    /// zeroized; escalate to on-demand Plonky3 `SignDisputeAir` proofs (`crates/qtn-zk`) for
    /// culprit attribution and slashing.
    CompensatedTamperingDetected {
        disputed_slot: usize,
        matching_high_bits: usize,
        total_high_bits: usize,
    },
    /// Release gate: the independent `fips204` implementation rejected the winning candidate of
    /// `slot` under the committee public key. Points to an arithmetic, hint or encoding fault (or
    /// fault injection); the candidate is zeroized and nothing is released.
    SelfVerificationFailed { slot: usize },
}

/// Release gate: `true` iff the independent `fips204` implementation accepts `sig` on `msg` with
/// context `ctx` under the committee public key.
fn release_gate_accepts(
    transcript: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; SIG_BYTES],
) -> bool {
    ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).is_ok_and(|pk| pk.verify(msg, sig, ctx))
}

/// Computes a single replica's masked response for one specific `slot` index.
pub fn replica_create_single_slot_share(
    transcript: &PqKeyTranscript,
    rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_share: &ReplicaNonceBundleShare,
    signer_set: &[NodeId],
    slot: usize,
    msg: &[u8],
    ctx: &[u8],
) -> Result<SingleSlotSigShare, ThresholdSignError> {
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    if !signer_set.contains(&rep.node_id) {
        return Err(ThresholdSignError::InvalidInput(format!(
            "replica {} is not a member of signer_set",
            rep.node_id
        )));
    }
    if slot >= pub_bundle.bundle_width
        || slot >= pub_bundle.slots_w1_encoded.len()
        || slot >= nonce_share.y_shares.len()
        || slot >= nonce_share.y_blinds.len()
    {
        return Err(ThresholdSignError::InvalidInput(format!(
            "slot {} out of bounds for bundle {}",
            slot, pub_bundle.bundle_id
        )));
    }
    if nonce_share.bundle_id != pub_bundle.bundle_id {
        return Err(ThresholdSignError::InvalidInput(
            "nonce_share bundle_id mismatch".into(),
        ));
    }

    let lambdas = lagrange_coefficients(signer_set);
    let lam = lambdas[&rep.node_id];
    let mu = compute_mu(&transcript.tr, msg, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    let mask_z = rep.prf_book.zero_sum_mask_vec::<L>(
        rep.node_id,
        signer_set,
        b"online-z-resp",
        pub_bundle.bundle_id,
        slot as u32,
    );
    let mask_b = rep.prf_book.zero_sum_mask_vec::<K>(
        rep.node_id,
        signer_set,
        b"online-b-open",
        pub_bundle.bundle_id,
        slot as u32,
    );

    let masked_z: [Poly; L] = core::array::from_fn(|j| {
        let cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
        nonce_share.y_shares[slot][j]
            .add(&cs1)
            .scale(lam)
            .add(&mask_z[j])
    });

    let masked_blind: [Poly; K] = core::array::from_fn(|k_idx| {
        let cb = poly_mul(&c_poly, &rep.s1_blind[k_idx]);
        nonce_share.y_blinds[slot][k_idx]
            .add(&cb)
            .scale(lam)
            .add(&mask_b[k_idx])
    });

    Ok(SingleSlotSigShare {
        node_id: rep.node_id,
        bundle_id: pub_bundle.bundle_id,
        slot_idx: slot,
        masked_z,
        masked_blind,
    })
}

/// Executed locally by replica `rep.node_id` in 1 round upon seeing a finalized signing request.
/// Must be transmitted over an encrypted, authenticated channel to the private rejection aggregator.
pub fn replica_create_sig_share_bundle(
    transcript: &PqKeyTranscript,
    rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    nonce_share: &ReplicaNonceBundleShare,
    signer_set: &[NodeId],
    msg: &[u8],
    ctx: &[u8],
) -> ThresholdSigShareBundle {
    let lambdas = lagrange_coefficients(signer_set);
    let lam = lambdas[&rep.node_id];
    let mu = compute_mu(&transcript.tr, msg, ctx);

    let b_width = pub_bundle.bundle_width;
    let mut masked_z_shares = Vec::with_capacity(b_width);
    let mut masked_blind_shares = Vec::with_capacity(b_width);

    for slot in 0..b_width {
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
        let c_poly = sample_in_ball(&c_tilde);

        let mask_z = rep.prf_book.zero_sum_mask_vec::<L>(
            rep.node_id,
            signer_set,
            b"online-z-resp",
            pub_bundle.bundle_id,
            slot as u32,
        );
        let mask_b = rep.prf_book.zero_sum_mask_vec::<K>(
            rep.node_id,
            signer_set,
            b"online-b-open",
            pub_bundle.bundle_id,
            slot as u32,
        );

        let z_slot: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
            nonce_share.y_shares[slot][j]
                .add(&cs1)
                .scale(lam)
                .add(&mask_z[j])
        });

        let blind_slot: [Poly; K] = core::array::from_fn(|k_idx| {
            let cb = poly_mul(&c_poly, &rep.s1_blind[k_idx]);
            nonce_share.y_blinds[slot][k_idx]
                .add(&cb)
                .scale(lam)
                .add(&mask_b[k_idx])
        });

        masked_z_shares.push(z_slot);
        masked_blind_shares.push(blind_slot);
    }

    ThresholdSigShareBundle {
        node_id: rep.node_id,
        bundle_id: pub_bundle.bundle_id,
        masked_z_shares,
        masked_blind_shares,
    }
}

/// Evaluates `T` shares against full-rank `6 x 6` Pedersen commitments and FIPS 204 rejection bounds.
/// Any slot that fails rejection sampling has its `z_sum` and `blind_sum` immediately **zeroized**,
/// so this function returns only the winning FIPS 204 signature, and only after the release gate:
/// the independent `fips204` implementation must accept it under the committee public key (else
/// [`ThresholdSignError::SelfVerificationFailed`]). The caller still holds the raw
/// share bundles, from which every slot's `z_sum` (rejected ones included) can be recomputed —
/// see the module-level MPC Boundary Notice.
#[allow(clippy::too_many_arguments)]
pub fn aggregate_bundle_and_finalize(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<CombinedThresholdSignature, ThresholdSignError> {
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
    let mut seen_nodes = BTreeSet::new();
    for sh in shares {
        if sh.bundle_id != pub_bundle.bundle_id {
            return Err(ThresholdSignError::InvalidInput(format!(
                "share from node {} has wrong bundle_id {}",
                sh.node_id, sh.bundle_id
            )));
        }
        if !expected_set.contains(&sh.node_id) || !seen_nodes.insert(sh.node_id) {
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

    for slot in 0..pub_bundle.bundle_width {
        let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
        let c_poly = sample_in_ball(&c_tilde);

        let mut z_sum = [Poly::ZERO; L];
        let mut blind_sum = [Poly::ZERO; K];
        for sh in shares {
            for j in 0..L {
                z_sum[j] = z_sum[j].add(&sh.masked_z_shares[slot][j]);
            }
            for k_idx in 0..K {
                blind_sum[k_idx] = blind_sum[k_idx].add(&sh.masked_blind_shares[slot][k_idx]);
            }
        }

        // Fast O(1) Homomorphic Batch Integrity Check against full-rank 6 x 6 commitments:
        // Verify `A * z_sum + B * blind_sum == sum_{i in S} lambda_i * (C_{y,i}^{(slot)} + c * C_{s1,i})`.
        let lhs_a = mat_vec_mul(&transcript.a_hat, &z_sum);
        let lhs_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &blind_sum);
        let lhs: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].add(&lhs_b[k_idx]));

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

        for p in &mut blind_sum {
            p.zeroize();
        }

        if lhs != rhs {
            for p in &mut z_sum {
                p.zeroize();
            }
            let culprits = identify_cheaters_with_ephemeral_masks(
                transcript,
                pub_bundle,
                signer_set,
                shares,
                slot,
                &c_poly,
                slot_openings_for_audit,
                replicas_for_audit,
            );
            return Err(ThresholdSignError::MaliciousShareDetected {
                disputed_slot: slot,
                culprits,
            });
        }

        // Algebraic `s_2` elimination reusing `lhs_a = A * z_sum` (already computed above):
        // `w - c * s_2 = A * z - c * t_full (mod q)`.
        // Even on honestly rejected slots, `HighBits(w - c * s_2)` agrees with `w_1` on `> 99.9%`
        // of coefficients, whereas any nonzero perturbation (including `-B^{-1} A delta`
        // Pedersen-compensated tampering) drops agreement to `~6.25%`.
        let ct: [Poly; K] =
            core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
        let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].sub(&ct[k_idx]));
        let r1 = high_bits_vec(&w_minus_cs2);
        let matching_high_bits = high_bits_agreement_count(&r1, &pub_bundle.slots_w1_polys[slot]);
        if matching_high_bits < HIGH_BITS_AGREEMENT_MIN_COEFFS {
            for p in &mut z_sum {
                p.zeroize();
            }
            return Err(ThresholdSignError::CompensatedTamperingDetected {
                disputed_slot: slot,
                matching_high_bits,
                total_high_bits: HIGH_BITS_TOTAL_COEFFS,
            });
        }

        // FIPS 204 Rejection Sampling Check 1: `||z||_inf < GAMMA1 - BETA`
        if vec_inf_norm(&z_sum) >= GAMMA1 - BETA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        // FIPS 204 Rejection Sampling Check 2: `||LowBits(w - c*s_2)||_inf < GAMMA2 - BETA`
        let r0 = low_bits_centered_vec(&w_minus_cs2);
        if vec_inf_norm(&r0) >= GAMMA2 - BETA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }
        if r1 != pub_bundle.slots_w1_polys[slot] {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        // FIPS 204 Rejection Sampling Checks 3 & 4: `||c * t_0||_inf < GAMMA2` and `weight(h) <= OMEGA`
        let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
        if vec_inf_norm(&ct0) >= GAMMA2 {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }
        let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
        let w_minus_cs2_plus_ct0: [Poly; K] =
            core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
        let (h_vec, hint_weight) = make_hint_vec(&neg_ct0, &w_minus_cs2_plus_ct0);
        if hint_weight > OMEGA {
            for p in &mut z_sum {
                p.zeroize();
            }
            continue;
        }

        let mut sig_bytes = sig_encode(&c_tilde, &z_sum, &h_vec);
        for p in &mut z_sum {
            p.zeroize();
        }
        if !release_gate_accepts(transcript, msg, ctx, &sig_bytes) {
            sig_bytes.zeroize();
            return Err(ThresholdSignError::SelfVerificationFailed { slot });
        }
        return Ok(CombinedThresholdSignature {
            signature: sig_bytes,
            winning_slot: slot,
            evaluated_slots: slot + 1,
        });
    }

    Err(ThresholdSignError::AllSlotsRejected {
        bundle_width: pub_bundle.bundle_width,
    })
}

/// Identifies cheating replicas using **single-use per-slot mask openings** (`SlotMaskOpening`),
/// ensuring permanent pairwise PRF seeds are NEVER disclosed during complaint resolution.
#[allow(clippy::too_many_arguments)]
pub fn identify_cheaters_with_ephemeral_masks(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    shares: &[ThresholdSigShareBundle],
    slot: usize,
    c_poly: &Poly,
    slot_openings: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
) -> Vec<NodeId> {
    let mut culprits = Vec::new();
    let lambdas = lagrange_coefficients(signer_set);

    for sh in shares {
        let id = sh.node_id;
        let lam = lambdas[&id];

        let masks_opt = if let Some(openings) = slot_openings {
            openings
                .get(&id)
                .filter(|o| o.bundle_id == pub_bundle.bundle_id && o.slot_idx == slot)
                .map(|o| (o.mask_z, o.mask_b))
        } else if let Some(replicas) = replicas_for_audit {
            replicas
                .get(&id)
                .map(|r| r.open_disputed_slot_masks(signer_set, pub_bundle.bundle_id, slot as u32))
        } else {
            None
        };

        let Some((mask_z, mask_b)) = masks_opt else {
            continue;
        };

        let mut unmasked_z: [Poly; L] =
            core::array::from_fn(|j| sh.masked_z_shares[slot][j].sub(&mask_z[j]));
        let mut unmasked_b: [Poly; K] =
            core::array::from_fn(|k_idx| sh.masked_blind_shares[slot][k_idx].sub(&mask_b[k_idx]));

        let lhs_a = mat_vec_mul(&transcript.a_hat, &unmasked_z);
        let lhs_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &unmasked_b);
        let lhs: [Poly; K] = core::array::from_fn(|k_idx| lhs_a[k_idx].add(&lhs_b[k_idx]));

        for p in &mut unmasked_z {
            p.zeroize();
        }
        for p in &mut unmasked_b {
            p.zeroize();
        }

        let cy_i = &pub_bundle.y_commitments[slot][&id];
        let cs_i = &transcript.s1_commitments[&id];
        let rhs: [Poly; K] = core::array::from_fn(|k_idx| {
            let c_times_cs = poly_mul(c_poly, &cs_i[k_idx]);
            cy_i[k_idx].add(&c_times_cs).scale(lam)
        });

        if lhs != rhs {
            culprits.push(id);
        }
    }
    culprits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use crate::ring::{mod_q, NttPoly, CTILDE_BYTES, Q};
    use crate::shamir::inv_mod_q;
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const MODE: NonceSamplingMode = NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 };

    type Bundle = (PreSignatureBundlePublic, BTreeMap<NodeId, ReplicaNonceBundleShare>);

    fn committee(t: usize, n: usize, seed: u64) -> (PqKeyTranscript, BTreeMap<NodeId, ReplicaState>, ChaCha20Rng) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (tr, reps) = run_distributed_keygen("unit-signer", t, n, &mut rng);
        (tr, reps, rng)
    }

    fn share_bundles(
        tr: &PqKeyTranscript,
        reps: &BTreeMap<NodeId, ReplicaState>,
        (pub_b, nonces): &Bundle,
        set: &[NodeId],
        msg: &[u8],
        ctx: &[u8],
    ) -> Vec<ThresholdSigShareBundle> {
        set.iter()
            .map(|id| replica_create_sig_share_bundle(tr, &reps[id], pub_b, &nonces[id], set, msg, ctx))
            .collect()
    }

    /// Draws width-18 bundles until FIPS 204 rejection sampling accepts a slot.
    fn sign(
        tr: &PqKeyTranscript,
        reps: &BTreeMap<NodeId, ReplicaState>,
        set: &[NodeId],
        msg: &[u8],
        ctx: &[u8],
        rng: &mut ChaCha20Rng,
    ) -> (Bundle, Vec<ThresholdSigShareBundle>, CombinedThresholdSignature) {
        for bundle_id in 1..=16 {
            let bundle = PqPreSignatureStash::generate_bundle_with_id(bundle_id, tr, 18, MODE, rng);
            let shares = share_bundles(tr, reps, &bundle, set, msg, ctx);
            match aggregate_bundle_and_finalize(tr, &bundle.0, set, &shares, None, None, msg, ctx) {
                Ok(sig) => return (bundle, shares, sig),
                Err(ThresholdSignError::AllSlotsRejected { bundle_width }) => assert_eq!(bundle_width, 18),
                Err(e) => panic!("unexpected signing error: {e:?}"),
            }
        }
        panic!("no FIPS 204 slot accepted in 16 bundles");
    }

    /// FIPS 204 sigDecode, `z` part only (5 x 640 bytes of 20-bit `GAMMA1 - z`).
    fn decode_sig_z(sig: &[u8; SIG_BYTES]) -> [Poly; L] {
        core::array::from_fn(|j| {
            let bytes = &sig[CTILDE_BYTES + j * 640..CTILDE_BYTES + (j + 1) * 640];
            let (mut acc, mut bits, mut idx) = (0u64, 0u32, 0usize);
            Poly(core::array::from_fn(|_| {
                while bits < 20 {
                    acc |= (bytes[idx] as u64) << bits;
                    idx += 1;
                    bits += 8;
                }
                let v = (acc & 0xF_FFFF) as i64;
                acc >>= 20;
                bits -= 20;
                mod_q(GAMMA1 as i64 - v)
            }))
        })
    }

    fn slot_openings(reps: &BTreeMap<NodeId, ReplicaState>, set: &[NodeId], bundle_id: u64, slot: usize) -> BTreeMap<NodeId, SlotMaskOpening> {
        set.iter()
            .map(|&id| {
                let (mask_z, mask_b) = reps[&id].open_disputed_slot_masks(set, bundle_id, slot as u32);
                (id, SlotMaskOpening { node_id: id, bundle_id, slot_idx: slot, mask_z, mask_b })
            })
            .collect()
    }

    fn challenge(tr: &PqKeyTranscript, pub_b: &PreSignatureBundlePublic, slot: usize, msg: &[u8], ctx: &[u8]) -> Poly {
        sample_in_ball(&compute_c_tilde(&compute_mu(&tr.tr, msg, ctx), &pub_b.slots_w1_encoded[slot]))
    }

    #[test]
    fn threshold_signatures_verify_under_fips204_for_every_quorum_shape() {
        let cases: [(usize, usize, [&[NodeId]; 2]); 3] = [
            (2, 3, [&[1, 3], &[3, 2]]),
            (3, 5, [&[2, 4, 5], &[1, 2, 3]]),
            (9, 13, [&[1, 2, 4, 5, 7, 8, 10, 11, 13], &[13, 12, 11, 10, 9, 8, 7, 6, 5]]),
        ];
        for (t, n, sets) in cases {
            let (tr, reps, mut rng) = committee(t, n, 2026 + t as u64);
            let pk = ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).unwrap();
            for (k, set) in sets.into_iter().enumerate() {
                let (msg, ctx): (&[u8], &[u8]) = if k == 0 {
                    (b"TBSCertificate|serial=1", b"")
                } else {
                    (b"TBSCertList|crl=7", b"qtn-pki/x509-tbs-v3")
                };
                let (_, _, res) = sign(&tr, &reps, set, msg, ctx, &mut rng);
                assert_eq!(res.evaluated_slots, res.winning_slot + 1);
                assert!(pk.verify(msg, &res.signature, ctx), "{t}-of-{n} quorum {set:?}");
                assert!(!pk.verify(b"forged message", &res.signature, ctx));
                assert!(!pk.verify(msg, &res.signature, b"wrong-ctx"));
                let mut flipped = res.signature;
                flipped[CTILDE_BYTES + 7] ^= 0x01;
                assert!(!pk.verify(msg, &flipped, ctx));
            }
        }
    }

    #[test]
    fn pairwise_masks_cancel_so_the_share_sum_is_the_published_response() {
        let (tr, reps, mut rng) = committee(3, 5, 11);
        let set = [1u32, 4, 5];
        let (_, shares, res) = sign(&tr, &reps, &set, b"m", b"", &mut rng);
        let slot = res.winning_slot;
        let z_sum: [Poly; L] = core::array::from_fn(|j| {
            shares.iter().fold(Poly::ZERO, |acc, s| acc.add(&s.masked_z_shares[slot][j]))
        });
        assert_eq!(z_sum, decode_sig_z(&res.signature));
        // Each individual response is one-time padded (looks uniform mod q, not short).
        assert!(shares.iter().all(|s| vec_inf_norm(&s.masked_z_shares[slot]) > GAMMA1));
    }

    #[test]
    fn single_slot_shares_match_bundle_shares_and_validate_inputs() {
        let (tr, reps, mut rng) = committee(3, 5, 7);
        let (pub_b, nonces) = PqPreSignatureStash::generate_bundle_with_id(9, &tr, 4, MODE, &mut rng);
        let set = [1u32, 2, 5];
        let msg: &[u8] = b"single-slot";
        let bundle = replica_create_sig_share_bundle(&tr, &reps[&2], &pub_b, &nonces[&2], &set, msg, b"ctx");
        assert_eq!((bundle.node_id, bundle.bundle_id), (2, 9));
        assert_eq!(bundle.wire_bytes(), 12 + 4 * ((L + K) * 256 * 23 / 8));
        for slot in 0..4 {
            let single = replica_create_single_slot_share(&tr, &reps[&2], &pub_b, &nonces[&2], &set, slot, msg, b"ctx").unwrap();
            assert_eq!((single.node_id, single.bundle_id, single.slot_idx), (2, 9, slot));
            assert_eq!(single.masked_z, bundle.masked_z_shares[slot]);
            assert_eq!(single.masked_blind, bundle.masked_blind_shares[slot]);
        }
        let invalid = |r: Result<SingleSlotSigShare, ThresholdSignError>| match r {
            Err(ThresholdSignError::InvalidInput(m)) => m,
            Err(e) => panic!("unexpected error {e:?}"),
            Ok(_) => panic!("invalid input was accepted"),
        };
        let one = |rep: NodeId, set: &[NodeId], slot: usize, nonce: &ReplicaNonceBundleShare| {
            replica_create_single_slot_share(&tr, &reps[&rep], &pub_b, nonce, set, slot, msg, b"")
        };
        assert!(invalid(one(2, &set, 4, &nonces[&2])).contains("out of bounds"));
        assert!(invalid(one(3, &set, 0, &nonces[&3])).contains("not a member"));
        assert!(invalid(one(2, &[1, 2], 0, &nonces[&2])).contains("length"));
        assert!(invalid(one(2, &[1, 2, 2], 0, &nonces[&2])).contains("duplicate"));
        let mut foreign = nonces[&2].clone();
        foreign.bundle_id = 10;
        assert!(invalid(one(2, &set, 0, &foreign)).contains("mismatch"));
    }

    #[test]
    fn aggregator_rejects_malformed_share_sets() {
        let (tr, reps, mut rng) = committee(3, 5, 8);
        let bundle = PqPreSignatureStash::generate_bundle_with_id(1, &tr, 3, MODE, &mut rng);
        let set = [1u32, 2, 3];
        let good = share_bundles(&tr, &reps, &bundle, &set, b"m", b"");
        let malformed = |shares: &[ThresholdSigShareBundle], set: &[NodeId]| {
            matches!(
                aggregate_bundle_and_finalize(&tr, &bundle.0, set, shares, None, None, b"m", b""),
                Err(ThresholdSignError::InvalidInput(_))
            )
        };
        assert!(!malformed(&good, &set));
        assert!(malformed(&good[..2], &set), "too few shares");
        assert!(malformed(&good, &[1, 2, 2]), "duplicate signer");
        assert!(malformed(&good, &[1, 2]), "signer set below threshold");
        let mut dup = good.clone();
        dup[2] = good[0].clone();
        assert!(malformed(&dup, &set), "duplicate share");
        let mut wrong_bundle = good.clone();
        wrong_bundle[1].bundle_id = 2;
        assert!(malformed(&wrong_bundle, &set), "share for another bundle");
        let mut short = good.clone();
        short[0].masked_z_shares.pop();
        assert!(malformed(&short, &set), "share with a missing slot");
        let mut outsider = good.clone();
        outsider[2].node_id = 4;
        assert!(malformed(&outsider, &set), "share from a non-signer");
    }

    #[test]
    fn naive_share_corruption_is_attributed_by_either_audit_source() {
        let (tr, reps, mut rng) = committee(3, 5, 9);
        let bundle = PqPreSignatureStash::generate_bundle_with_id(1, &tr, 4, MODE, &mut rng);
        let set = [1u32, 3, 5];
        let msg: &[u8] = b"byzantine";
        let mut shares = share_bundles(&tr, &reps, &bundle, &set, msg, b"");
        // #3 corrupts only its blinding opening, #5 only its response, both in slot 0.
        shares[1].masked_blind_shares[0][2].0[9] = (shares[1].masked_blind_shares[0][2].0[9] + 1) % Q;
        shares[2].masked_z_shares[0][4].0[255] = (shares[2].masked_z_shares[0][4].0[255] + 5) % Q;
        let expected = ThresholdSignError::MaliciousShareDetected { disputed_slot: 0, culprits: vec![3, 5] };
        let openings = slot_openings(&reps, &set, 1, 0);
        let run = |openings: Option<&BTreeMap<NodeId, SlotMaskOpening>>, replicas: Option<&BTreeMap<NodeId, ReplicaState>>| {
            aggregate_bundle_and_finalize(&tr, &bundle.0, &set, &shares, openings, replicas, msg, b"").unwrap_err()
        };
        assert_eq!(run(Some(&openings), None), expected);
        assert_eq!(run(None, Some(&reps)), expected);
        // Openings for another slot are ignored, so nobody can be blamed with them.
        let stale = slot_openings(&reps, &set, 1, 1);
        assert_eq!(run(Some(&stale), None), ThresholdSignError::MaliciousShareDetected { disputed_slot: 0, culprits: vec![] });
    }

    #[test]
    fn a_fully_rejected_bundle_reports_rejection_instead_of_a_signature() {
        let (tr, reps, mut rng) = committee(2, 3, 12);
        let set = [1u32, 2];
        let mut rejected = false;
        for bundle_id in 1..=64u64 {
            let bundle = PqPreSignatureStash::generate_bundle_with_id(bundle_id, &tr, 1, MODE, &mut rng);
            let shares = share_bundles(&tr, &reps, &bundle, &set, b"m", b"");
            match aggregate_bundle_and_finalize(&tr, &bundle.0, &set, &shares, None, None, b"m", b"") {
                Err(ThresholdSignError::AllSlotsRejected { bundle_width }) => {
                    assert_eq!(bundle_width, 1);
                    rejected = true;
                    break;
                }
                Ok(sig) => assert_eq!((sig.winning_slot, sig.evaluated_slots), (0, 1)),
                Err(e) => panic!("unexpected error {e:?}"),
            }
        }
        assert!(rejected, "~80% of single-slot bundles must be rejected by FIPS 204");
    }

    /// Inverts the `6 x 6` matrix of every NTT slot of `B` (test helper).
    fn invert_per_slot(b: &[[NttPoly; K]; K]) -> Vec<[[i64; K]; K]> {
        let q = Q as i64;
        (0..256)
            .map(|n| {
                let mut a: [[i64; K]; K] = core::array::from_fn(|r| core::array::from_fn(|c| b[r][c].0[n] as i64));
                let mut inv: [[i64; K]; K] = core::array::from_fn(|r| core::array::from_fn(|c| (r == c) as i64));
                for col in 0..K {
                    let piv = (col..K).find(|&r| a[r][col] != 0).expect("B is invertible");
                    a.swap(col, piv);
                    inv.swap(col, piv);
                    let ip = inv_mod_q(a[col][col] as i32) as i64;
                    for c in 0..K {
                        a[col][c] = a[col][c] * ip % q;
                        inv[col][c] = inv[col][c] * ip % q;
                    }
                    for r in (0..K).filter(|&r| r != col) {
                        let f = a[r][col];
                        for c in 0..K {
                            a[r][c] = (a[r][c] - f * a[col][c]).rem_euclid(q);
                            inv[r][c] = (inv[r][c] - f * inv[col][c]).rem_euclid(q);
                        }
                    }
                }
                inv
            })
            .collect()
    }

    /// Characterizes the module-level Attribution Notice (and the caveat in `dkg.rs`): the
    /// full-rank commitments are perfectly hiding and therefore NOT binding, and mask openings are
    /// self-reported. Replica #2 shifts its response by `delta` and:
    /// (1) compensates its blinding opening with `-B^{-1} A delta`: the Pedersen batch check
    ///     passes, yet the Slot-0 `HighBits` agreement check immediately distinguishes the attack
    ///     from honest rejection (`CompensatedTamperingDetected`, ~96/1536 matches vs >1500/1536
    ///     for honest slots); culprit attribution is closed by Plonky3 `SignDisputeAir`
    ///     (`crates/qtn-zk`, pinned in `test_vetkd_dual_modulus_plonky3_resharing_and_sign_dispute_air`); or
    /// (2) reports a matching mask opening: the batch check fails but nobody is blamed.
    #[test]
    fn compensated_tampering_detected_but_still_needs_zk_attribution() {
        let (tr, reps, mut rng) = committee(3, 5, 13);
        let set = [1u32, 2, 3];
        let msg: &[u8] = b"sabotage";
        let (bundle, honest, _) = sign(&tr, &reps, &set, msg, b"", &mut rng);
        let b_inv = invert_per_slot(&tr.pedersen_b_hat);
        let mut shares = honest.clone();
        for slot in 0..bundle.0.bundle_width {
            let mut delta = [Poly::ZERO; L];
            delta[0].0[17] = 1;
            let a_delta = mat_vec_mul(&tr.a_hat, &delta);
            let a_delta_hat: [NttPoly; K] = core::array::from_fn(|k| a_delta[k].ntt());
            let delta_b: [Poly; K] = core::array::from_fn(|r| {
                NttPoly(core::array::from_fn(|n| {
                    let acc = (0..K).fold(0i64, |acc, c| (acc + b_inv[n][r][c] * a_delta_hat[c].0[n] as i64) % Q as i64);
                    mod_q(-acc)
                }))
                .inv_ntt()
            });
            for j in 0..L {
                shares[1].masked_z_shares[slot][j] = shares[1].masked_z_shares[slot][j].add(&delta[j]);
            }
            for k in 0..K {
                shares[1].masked_blind_shares[slot][k] = shares[1].masked_blind_shares[slot][k].add(&delta_b[k]);
            }
        }
        let verdict = aggregate_bundle_and_finalize(&tr, &bundle.0, &set, &shares, None, Some(&reps), msg, b"");
        match verdict.unwrap_err() {
            ThresholdSignError::CompensatedTamperingDetected {
                disputed_slot,
                matching_high_bits,
                total_high_bits,
            } => {
                assert_eq!(disputed_slot, 0);
                assert_eq!(total_high_bits, HIGH_BITS_TOTAL_COEFFS);
                assert!(
                    matching_high_bits < 256,
                    "expected ~6.25% random matches (~96/1536), got {matching_high_bits}"
                );
            }
            other => panic!("expected CompensatedTamperingDetected, got {other:?}"),
        }
        let c0 = challenge(&tr, &bundle.0, 0, msg, b"");
        let culprits = identify_cheaters_with_ephemeral_masks(&tr, &bundle.0, &set, &shares, 0, &c0, Some(&slot_openings(&reps, &set, bundle.0.bundle_id, 0)), None);
        assert!(culprits.is_empty(), "Pedersen audit alone cannot attribute #2 without ZK");

        // Route (2): tamper with slot 0 and self-report a mask opening that absorbs `delta`.
        let mut lied = honest;
        lied[1].masked_z_shares[0][0].0[17] = (lied[1].masked_z_shares[0][0].0[17] + 1) % Q;
        let mut openings = slot_openings(&reps, &set, bundle.0.bundle_id, 0);
        let opening = openings.get_mut(&2).unwrap();
        opening.mask_z[0].0[17] = (opening.mask_z[0].0[17] + 1) % Q;
        let verdict = aggregate_bundle_and_finalize(&tr, &bundle.0, &set, &lied, Some(&openings), None, msg, b"");
        assert_eq!(
            verdict.unwrap_err(),
            ThresholdSignError::MaliciousShareDetected { disputed_slot: 0, culprits: vec![] }
        );
    }

    /// Honest rejected slots must NEVER trigger `CompensatedTamperingDetected`: every honest slot
    /// (even when rejected by FIPS 204 `||z||` or `||r_0||` bounds) achieves `> 99%` `HighBits`
    /// agreement with `w_1`.
    #[test]
    fn high_bits_agreement_has_zero_false_positives_on_honest_rejected_slots() {
        let (tr, reps, mut rng) = committee(3, 5, 0xA11B_1751);
        let set = [1u32, 3, 5];
        let evaluator = IdealFunctionalityRejectionEvaluator;
        let mut rejected_bundles = 0usize;
        for bundle_id in 1..=60u64 {
            let bundle = PqPreSignatureStash::generate_bundle_with_id(bundle_id, &tr, 1, MODE, &mut rng);
            let shares = share_bundles(&tr, &reps, &bundle, &set, b"honest-msg", b"");
            match evaluator.evaluate_bundle(&tr, &bundle.0, &set, &shares, None, None, b"honest-msg", b"") {
                Ok(_) => {}
                Err(ThresholdSignError::AllSlotsRejected { bundle_width: 1 }) => {
                    rejected_bundles += 1;
                }
                Err(other) => panic!("honest slot triggered unexpected error: {other:?}"),
            }
        }
        assert!(
            rejected_bundles >= 30,
            "expected ~80% honest single-slot rejections, saw only {rejected_bundles}"
        );
    }

    /// Characterizes the trust boundary of the ideal-functionality nonce dealer (`stash.rs`):
    /// whoever deals the nonce shares can interpolate `y` and, from ONE published signature,
    /// solve `z = y + c * s1` for the long-term secret `s1`. The dealer currently runs in the
    /// gateway (`QuantumTrustChain::ensure_presig_bundles`), which therefore has to be trusted.
    /// Replace this test once nonces are generated by an interactive MPC.
    #[test]
    fn ideal_functionality_nonce_dealer_must_be_trusted() {
        let (tr, reps, mut rng) = committee(3, 5, 14);
        let signers = [1u32, 2, 4];
        let ((_, dealt), _, res) = sign(&tr, &reps, &signers, b"TBSCertificate", b"", &mut rng);
        let slot = res.winning_slot;
        let any_quorum = [3u32, 4, 5];
        let lam = lagrange_coefficients(&any_quorum);
        let y: [Poly; L] = core::array::from_fn(|j| {
            any_quorum.iter().fold(Poly::ZERO, |acc, id| acc.add(&dealt[id].y_shares[slot][j].scale(lam[id])))
        });
        let c_tilde: [u8; CTILDE_BYTES] = res.signature[..CTILDE_BYTES].try_into().unwrap();
        let c_hat = sample_in_ball(&c_tilde).ntt();
        let z = decode_sig_z(&res.signature);
        let recovered: [Poly; L] = core::array::from_fn(|j| {
            let d = z[j].sub(&y[j]).ntt();
            NttPoly(core::array::from_fn(|n| mod_q(d.0[n] as i64 * inv_mod_q(c_hat.0[n]) as i64))).inv_ntt()
        });
        let lam_s = lagrange_coefficients(&signers);
        let s1: [Poly; L] = core::array::from_fn(|j| {
            signers.iter().fold(Poly::ZERO, |acc, id| acc.add(&reps[id].s1_share[j].scale(lam_s[id])))
        });
        assert_eq!(recovered, s1);
    }

    /// Release gate: an aggregator fault that slips past every internal check yields a candidate
    /// the independent `fips204` verifier rejects, so it is withheld. Zeroing `t_0` is such a
    /// fault: `t_0` only feeds rejection checks 3-4 (`||c * t_0|| = 0` passes, and every hint
    /// vanishes), yet the hint-less signature fails verification.
    #[test]
    fn release_gate_withholds_a_faulty_candidate() {
        let (tr, reps, mut rng) = committee(2, 3, 0x6A7E);
        let set = [1, 3];
        let msg = b"release gate";
        let pk = ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).unwrap();
        let (_, _, healthy) = sign(&tr, &reps, &set, msg, b"", &mut rng);
        assert!(pk.verify(msg, &healthy.signature, b""));

        let mut faulty = tr.clone();
        for p in &mut faulty.t0 {
            *p = Poly::ZERO;
        }
        for bundle_id in 100..116 {
            let bundle = PqPreSignatureStash::generate_bundle_with_id(bundle_id, &tr, 18, MODE, &mut rng);
            let shares = share_bundles(&tr, &reps, &bundle, &set, msg, b"");
            match aggregate_bundle_and_finalize(&faulty, &bundle.0, &set, &shares, None, None, msg, b"") {
                Err(ThresholdSignError::SelfVerificationFailed { slot }) => {
                    assert!(slot < 18);
                    return;
                }
                Err(ThresholdSignError::AllSlotsRejected { .. }) => continue,
                other => panic!("a faulty aggregation must never be released: {other:?}"),
            }
        }
        panic!("no candidate reached the release gate in 16 bundles");
    }
}
