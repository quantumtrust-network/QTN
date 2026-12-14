//! Single-Slot Threshold `ML-DSA-65` Response Shares & FIPS 204 Release Gate (`QTN-REFACTOR-TSS-V3`).
//!
//! In-process multi-slot plaintext aggregators, ring-Pedersen blinders, and heuristic `90%`
//! `HighBits` agreement thresholds have been physically removed.
//!
//! Security invariants:
//! 1. **Single-Slot Lazy Evaluation**: Replicas compute at most one candidate slot response at a
//!    time (`SingleSlotSigShare`) after recording an irreversible WAL slot tombstone.
//! 2. **Zero Rejected-`z` Exposure**: Multi-host committees execute norm & carry predicates inside
//!    active MPC (`qtn_mpc::online` / `qtn_mpc::active::signing`), opening ONLY 1 acceptance bit and
//!    zeroizing all rejected slots without ever reconstructing `z_sum`.
//! 3. **Deterministic Carry Envelope Check**: On every evaluated slot, any tampering outside the
//!    mathematically exact FIPS 204 `|HighBits(A*z - c*t) - w_1| <= 1 (mod 16)` carry envelope
//!    immediately triggers [`ThresholdSignError::MaliciousShareDetected`] and zeroizes the candidate.
//! 4. **Independent FIPS 204 Release Gate**: Every winning signature MUST pass independent
//!    `fips204::ml_dsa_65::PublicKey::verify` ([`release_gate_accepts`]) before release.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    compute_c_tilde, compute_mu, high_bits_vec, low_bits_centered_vec, make_hint_vec, mat_vec_mul,
    poly_mul, sample_in_ball, sig_encode, vec_inf_norm, w1_decode, Poly, BETA, GAMMA1, GAMMA2, K,
    L, OMEGA, SIG_BYTES,
};
use crate::shamir::{lagrange_coefficients, validate_signer_set, NodeId};
use crate::stash::{
    compute_slot_nonce_poseidon_commitment, PreSignatureBundlePublic, ReplicaNonceBundleShare,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

/// Single-slot PRF-masked response share (`Zeroize` on drop; zero Pedersen blinds).
#[derive(Clone)]
pub struct SingleSlotSigShare {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub masked_z: [Poly; L],
}

impl Drop for SingleSlotSigShare {
    fn drop(&mut self) {
        for p in &mut self.masked_z {
            p.zeroize();
        }
    }
}

/// Wire-level signed response carrier for on-chain `OpenSigningDispute` (`SignDisputeAir` input).
#[derive(Clone)]
pub struct ThresholdSigShareBundle {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub masked_z_shares: Vec<[Poly; L]>,
}

impl Drop for ThresholdSigShareBundle {
    fn drop(&mut self) {
        for slot in &mut self.masked_z_shares {
            for p in slot {
                p.zeroize();
            }
        }
    }
}

/// Ephemeral one-time pairwise zero-sum mask opening for a SINGLE disputed `(bundle_id, slot_idx)`.
#[derive(Clone)]
pub struct SlotMaskOpening {
    pub node_id: NodeId,
    pub bundle_id: u64,
    pub slot_idx: usize,
    pub mask_z: [Poly; L],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombinedThresholdSignature {
    pub signature: [u8; SIG_BYTES],
    pub winning_slot: usize,
    pub evaluated_slots: usize,
}

/// Pluggable private MPC rejection evaluator trait (implemented in `qtn-mpc`).
pub trait RejectionEvaluator {
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThresholdSignError {
    /// Invalid quorum, duplicate node IDs, or malformed share dimensions.
    InvalidInput(String),
    /// All candidate slots in the bundle failed FIPS 204 norm/hint rejection checks (all rejected
    /// candidates were zeroized without release).
    AllSlotsRejected { bundle_width: usize },
    /// Active share tampering detected on `disputed_slot` (deterministic carry-envelope violation
    /// or `Poseidon2KoalaBear` commitment mismatch).
    MaliciousShareDetected {
        disputed_slot: usize,
        culprits: Vec<NodeId>,
    },
    /// Independent `fips204` verification rejected the winning candidate under the committee public key.
    SelfVerificationFailed { slot: usize },
}

/// Release gate: `true` iff the independent `fips204` implementation accepts `sig` on `msg` with
/// context `ctx` under the committee public key.
pub fn release_gate_accepts(
    transcript: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; SIG_BYTES],
) -> bool {
    ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes)
        .is_ok_and(|pk| pk.verify(msg, sig, ctx))
}

/// Returns `true` iff every coefficient of `r1` lies within the deterministic `+-1 (mod 16)` honest
/// carry envelope of `expected_w1` (`||c * s_2||_inf <= BETA = 196 < 2*GAMMA2 = 523,776`, so an
/// honest `w - c * s_2` can NEVER cross more than 1 adjacent `HighBits` bucket!).
pub fn high_bits_within_deterministic_envelope(r1: &[Poly; K], expected_w1: &[Poly; K]) -> bool {
    for k_idx in 0..K {
        for n in 0..256 {
            let diff = (r1[k_idx].0[n] - expected_w1[k_idx].0[n]).rem_euclid(16);
            if diff > 1 && diff < 15 {
                return false;
            }
        }
    }
    true
}

/// Computes a single replica's PRF-masked response share for ONE specific `slot` index.
#[allow(clippy::too_many_arguments)]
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
    if ctx.len() > 255 {
        return Err(ThresholdSignError::InvalidInput(
            "FIPS 204 context exceeds 255 bytes".into(),
        ));
    }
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

    let mut mask_z = rep.prf_book.zero_sum_mask_vec::<L>(
        rep.node_id,
        signer_set,
        b"online-z-resp",
        pub_bundle.bundle_id,
        slot as u32,
    );

    let masked_z: [Poly; L] = core::array::from_fn(|j| {
        let mut cs1 = poly_mul(&c_poly, &rep.s1_share[j]);
        let out = nonce_share.y_shares[slot][j]
            .add(&cs1)
            .scale(lam)
            .add(&mask_z[j]);
        cs1.zeroize();
        out
    });
    for p in &mut mask_z {
        p.zeroize();
    }

    Ok(SingleSlotSigShare {
        node_id: rep.node_id,
        bundle_id: pub_bundle.bundle_id,
        slot_idx: slot,
        masked_z,
    })
}

/// Evaluates ONE candidate slot from `t` single-slot shares, enforcing the deterministic carry
/// envelope, FIPS 204 rejection bounds, immediate zeroization on rejection/fault, and the
/// independent `fips204` release gate.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_single_slot_shares(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    slot: usize,
    shares: &[SingleSlotSigShare],
    slot_openings_for_audit: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas_for_audit: Option<&BTreeMap<NodeId, ReplicaState>>,
    nonce_shares_for_audit: Option<&BTreeMap<NodeId, ReplicaNonceBundleShare>>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Option<CombinedThresholdSignature>, ThresholdSignError> {
    if ctx.len() > 255 {
        return Err(ThresholdSignError::InvalidInput(
            "FIPS 204 context exceeds 255 bytes".into(),
        ));
    }
    validate_signer_set(signer_set, transcript.threshold)
        .map_err(ThresholdSignError::InvalidInput)?;
    if shares.len() != transcript.threshold {
        return Err(ThresholdSignError::InvalidInput(format!(
            "expected {} shares, got {}",
            transcript.threshold,
            shares.len()
        )));
    }
    if slot >= pub_bundle.bundle_width || slot >= pub_bundle.slots_w1_encoded.len() {
        return Err(ThresholdSignError::InvalidInput(format!(
            "slot {} out of bounds for bundle {}",
            slot, pub_bundle.bundle_id
        )));
    }

    let expected_set: BTreeSet<NodeId> = signer_set.iter().copied().collect();
    let mut seen = BTreeSet::new();
    for sh in shares {
        if sh.bundle_id != pub_bundle.bundle_id || sh.slot_idx != slot {
            return Err(ThresholdSignError::InvalidInput(format!(
                "share from node {} has wrong (bundle_id, slot_idx) = ({}, {})",
                sh.node_id, sh.bundle_id, sh.slot_idx
            )));
        }
        if !expected_set.contains(&sh.node_id) || !seen.insert(sh.node_id) {
            return Err(ThresholdSignError::InvalidInput(format!(
                "unexpected or duplicate node_id {} in share set",
                sh.node_id
            )));
        }
    }

    let mu = compute_mu(&transcript.tr, msg, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
    let c_poly = sample_in_ball(&c_tilde);

    let mut z_sum = [Poly::ZERO; L];
    for sh in shares {
        for j in 0..L {
            z_sum[j] = z_sum[j].add(&sh.masked_z[j]);
        }
    }

    let az = mat_vec_mul(&transcript.a_hat, &z_sum);
    let w_minus_cs2: [Poly; K] = core::array::from_fn(|k_idx| {
        let ct = poly_mul(&c_poly, &transcript.t_full[k_idx]);
        az[k_idx].sub(&ct)
    });
    let r1 = high_bits_vec(&w_minus_cs2);
    let expected_w1 = if slot < pub_bundle.slots_w1_polys.len() {
        pub_bundle.slots_w1_polys[slot]
    } else {
        w1_decode(&pub_bundle.slots_w1_encoded[slot])
    };

    // Exact deterministic carry envelope: an honest `w - c * s_2` (`||c * s_2||_inf <= 196`) can
    // shift `HighBits` by at most `+-1 (mod 16)`. Any larger jump proves active share tampering!
    if !high_bits_within_deterministic_envelope(&r1, &expected_w1) {
        for p in &mut z_sum {
            p.zeroize();
        }
        let culprits = identify_single_slot_culprits(
            transcript,
            pub_bundle,
            signer_set,
            slot,
            shares,
            &c_poly,
            slot_openings_for_audit,
            replicas_for_audit,
            nonce_shares_for_audit,
        );
        return Err(ThresholdSignError::MaliciousShareDetected {
            disputed_slot: slot,
            culprits,
        });
    }

    // FIPS 204 private rejection predicates: wipe `z_sum` immediately on any norm/hint rejection!
    let r0 = low_bits_centered_vec(&w_minus_cs2);
    let ct0: [Poly; K] = core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
    if vec_inf_norm(&z_sum) >= GAMMA1 - BETA
        || vec_inf_norm(&r0) >= GAMMA2 - BETA
        || r1 != expected_w1
        || vec_inf_norm(&ct0) >= GAMMA2
    {
        for p in &mut z_sum {
            p.zeroize();
        }
        return Ok(None);
    }

    let neg_ct0: [Poly; K] = core::array::from_fn(|k_idx| Poly::ZERO.sub(&ct0[k_idx]));
    let v_plus_ct0: [Poly; K] = core::array::from_fn(|k_idx| w_minus_cs2[k_idx].add(&ct0[k_idx]));
    let (hint, weight) = make_hint_vec(&neg_ct0, &v_plus_ct0);
    if weight > OMEGA {
        for p in &mut z_sum {
            p.zeroize();
        }
        return Ok(None);
    }

    let mut sig_bytes = sig_encode(&c_tilde, &z_sum, &hint);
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

/// Attributes tampered single-slot shares when replica/nonce states and mask openings are provided
/// in audit/dispute verification (verifying both `Poseidon2KoalaBear` commitments and response).
#[allow(clippy::too_many_arguments)]
pub fn identify_single_slot_culprits(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    slot: usize,
    shares: &[SingleSlotSigShare],
    c_poly: &Poly,
    slot_openings: Option<&BTreeMap<NodeId, SlotMaskOpening>>,
    replicas: Option<&BTreeMap<NodeId, ReplicaState>>,
    nonce_shares: Option<&BTreeMap<NodeId, ReplicaNonceBundleShare>>,
) -> Vec<NodeId> {
    let (Some(reps), Some(nonces)) = (replicas, nonce_shares) else {
        return Vec::new();
    };
    let lambdas = lagrange_coefficients(signer_set);
    let mut culprits = Vec::new();
    for sh in shares {
        let id = sh.node_id;
        let (Some(rep), Some(nsh)) = (reps.get(&id), nonces.get(&id)) else {
            continue;
        };
        let mask_z = if let Some(openings) = slot_openings {
            let Some(op) = openings.get(&id) else {
                continue;
            };
            if op.node_id != id || op.bundle_id != pub_bundle.bundle_id || op.slot_idx != slot {
                continue;
            }
            op.mask_z
        } else {
            rep.open_disputed_slot_mask(signer_set, pub_bundle.bundle_id, slot as u32)
        };

        // Verify replica's stored `y_share` matches its anchored `Poseidon2KoalaBear` commitment if present.
        if let Some(comm_map) = pub_bundle.nonce_poseidon_commitments.get(slot) {
            if let Some(&expected_y_com) = comm_map.get(&id) {
                let ok_com = nsh
                    .y_salts
                    .get(slot)
                    .and_then(|salt| {
                        compute_slot_nonce_poseidon_commitment(
                            transcript.key_slot_tag,
                            pub_bundle.bundle_id,
                            id,
                            slot as u32,
                            &nsh.y_shares[slot],
                            salt,
                        )
                        .ok()
                    })
                    .is_some_and(|c| c == expected_y_com);
                if !ok_com {
                    culprits.push(id);
                    continue;
                }
            }
        }

        let lam = lambdas[&id];
        let expected_z: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(c_poly, &rep.s1_share[j]);
            nsh.y_shares[slot][j]
                .add(&cs1)
                .scale(lam)
                .add(&mask_z[j])
        });
        if sh.masked_z != expected_z {
            culprits.push(id);
        }
    }
    culprits.sort_unstable();
    culprits.dedup();
    culprits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use crate::ring::{mod_q, CTILDE_BYTES, Q};
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash, PRESIG_BUNDLE_SLOTS_V3};
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const MODE: NonceSamplingMode = NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 };

    #[test]
    fn single_slot_evaluation_achieves_high_hit_rate_and_detects_tampering() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let (tr, reps) = run_distributed_keygen("unit-signer-v3", 3, 5, &mut rng);
        let pk = ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).unwrap();
        let set = [1u32, 3, 5];

        // 1. Measure online single-slot & 16-slot bundle acceptance on unbiased 20-bit uniform
        //    FIPS 204 bundles (`T03`, `A04`: `~19.6%` single-slot, `~97%` 16-slot bundle!).
        let mut accepted_slots = 0usize;
        let mut accepted_bundles = 0usize;
        let num_bundles = 8usize;
        let total_trials = num_bundles * PRESIG_BUNDLE_SLOTS_V3;
        for b in 1..=(num_bundles as u64) {
            let (pub_b, nonces) = PqPreSignatureStash::generate_bundle_with_id(
                b,
                &tr,
                PRESIG_BUNDLE_SLOTS_V3,
                MODE,
                &mut rng,
            );
            let mut bundle_won = false;
            for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
                let msg = format!("msg-{b}-{slot}");
                let shares: Vec<_> = set
                    .iter()
                    .map(|id| {
                        replica_create_single_slot_share(
                            &tr,
                            &reps[id],
                            &pub_b,
                            &nonces[id],
                            &set,
                            slot,
                            msg.as_bytes(),
                            b"",
                        )
                        .unwrap()
                    })
                    .collect();
                if let Some(sig) = evaluate_single_slot_shares(
                    &tr,
                    &pub_b,
                    &set,
                    slot,
                    &shares,
                    None,
                    None,
                    None,
                    msg.as_bytes(),
                    b"",
                )
                .unwrap()
                {
                    assert!(pk.verify(msg.as_bytes(), &sig.signature, b""));
                    accepted_slots += 1;
                    bundle_won = true;
                }
            }
            if bundle_won {
                accepted_bundles += 1;
            }
        }
        assert!(
            accepted_slots * 100 >= total_trials * 10 && accepted_slots * 100 <= total_trials * 35,
            "unbiased FIPS 204 single-slot hit rate must be within 10%..=35% (~19.6%), got {accepted_slots}/{total_trials}"
        );
        assert!(
            accepted_bundles + 1 >= num_bundles,
            "expected >= 7/8 16-slot bundles to contain at least one accepting slot, got {accepted_bundles}/{num_bundles}"
        );

        // 2. Tampered share is caught by deterministic carry envelope and attributed via Poseidon2 audit.
        let (pub_b, nonces) =
            PqPreSignatureStash::generate_bundle_with_id(99, &tr, 2, MODE, &mut rng);
        let mut bad_shares: Vec<_> = set
            .iter()
            .map(|id| {
                replica_create_single_slot_share(
                    &tr,
                    &reps[id],
                    &pub_b,
                    &nonces[id],
                    &set,
                    0,
                    b"tamper-msg",
                    b"",
                )
                .unwrap()
            })
            .collect();
        bad_shares[1].masked_z[0].0[0] = mod_q(bad_shares[1].masked_z[0].0[0] as i64 + 7);
        let err = evaluate_single_slot_shares(
            &tr,
            &pub_b,
            &set,
            0,
            &bad_shares,
            None,
            Some(&reps),
            Some(&nonces),
            b"tamper-msg",
            b"",
        )
        .unwrap_err();
        assert_eq!(
            err,
            ThresholdSignError::MaliciousShareDetected {
                disputed_slot: 0,
                culprits: vec![3],
            }
        );

        // 3. Release gate withholds a faulty candidate (`t0 = 0`).
        let mut faulty = tr.clone();
        faulty.t0 = [Poly::ZERO; K];
        let mut hit_gate = false;
        for slot in 0..2 {
            let shares: Vec<_> = set
                .iter()
                .map(|id| {
                    replica_create_single_slot_share(
                        &tr,
                        &reps[id],
                        &pub_b,
                        &nonces[id],
                        &set,
                        slot,
                        b"gate-msg",
                        b"",
                    )
                    .unwrap()
                })
                .collect();
            if let Err(ThresholdSignError::SelfVerificationFailed { .. }) =
                evaluate_single_slot_shares(
                    &faulty,
                    &pub_b,
                    &set,
                    slot,
                    &shares,
                    None,
                    None,
                    None,
                    b"gate-msg",
                    b"",
                )
            {
                hit_gate = true;
                break;
            }
        }
        if !hit_gate {
            // Try one more 4-slot bundle to guarantee at least one slot reaches the release gate.
            let (pub2, non2) =
                PqPreSignatureStash::generate_bundle_with_id(100, &tr, 8, MODE, &mut rng);
            for slot in 0..8 {
                let shares: Vec<_> = set
                    .iter()
                    .map(|id| {
                        replica_create_single_slot_share(
                            &tr,
                            &reps[id],
                            &pub2,
                            &non2[id],
                            &set,
                            slot,
                            b"gate-msg",
                            b"",
                        )
                        .unwrap()
                    })
                    .collect();
                if let Err(ThresholdSignError::SelfVerificationFailed { .. }) =
                    evaluate_single_slot_shares(
                        &faulty,
                        &pub2,
                        &set,
                        slot,
                        &shares,
                        None,
                        None,
                        None,
                        b"gate-msg",
                        b"",
                    )
                {
                    hit_gate = true;
                    break;
                }
            }
        }
        assert!(hit_gate, "release gate must withhold faulty candidate");
        let _ = CTILDE_BYTES;
        let _ = Q;
    }
}
