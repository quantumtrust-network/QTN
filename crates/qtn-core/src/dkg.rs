//! Threshold `ML-DSA-65` Key Transcript & `Poseidon2KoalaBear` Share Commitments (`QTN-REFACTOR-TSS-V3`).
//!
//! Ring-Pedersen commitments have been replaced by 128-bit binding `Poseidon2KoalaBear` share
//! commitments (`s1_poseidon_commitments`) opened and verified inside `MlDsaKoalaAir` across
//! `ZkSignDisputeProofV4` / `SignDisputeAir`, `ReshareDealAir`, `ReshareAccAir`, and worker
//! ceremony bindings (`Bind` / `SignAndShare`).
//!
//! > **Security Boundary Notice**: `run_distributed_keygen` and `reshare_to_node_ids` in `qtn-core`
//! > are single-process fixture/genesis helpers (each component zeroized on drop). Multi-host
//! > deployments run dealerless active MPC (`qtn_mpc::active::ceremony::distributed_dkg` and
//! > `qtn_mpc::run_profile_p2_dkg`) across isolated `qtn-signer` vaults without any party ever
//! > holding plaintext `(s_1, s_2)`.

use crate::ring::{
    compute_tr, expand_a, mat_vec_mul, mod_q, pk_encode, power2round_vec, NttPoly, Poly, ETA, K, L,
    PK_BYTES, Q,
};
use crate::shamir::{
    compute_pairwise_seed_commitments_map, lagrange_coefficients,
    setup_pairwise_prf_network_for_ids, share_poly_vec_for_ids, validate_signer_set, NodeId,
    PairwisePrfBook,
};
use qtn_zk::{compute_share_commitment, ShareProfile};
use rand::{Rng, RngExt};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Per-replica minimal secret key share (`Zeroize` on drop).
#[derive(Clone)]
pub struct ReplicaKeyShare {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaKeyShare {
    fn drop(&mut self) {
        for p in &mut self.s1_share {
            p.zeroize();
        }
    }
}

/// Committee-wide `ML-DSA-65` key transcript anchored by binding 32-byte `Poseidon2KoalaBear`
/// share commitments (`s1_poseidon_commitments`).
///
/// Note: `t_full` and `t0` are committee-internal fields used strictly inside the private L2
/// signing boundary (`t0` is part of the secret key in NIST FIPS 204 and is NEVER exposed on public
/// validator or gateway endpoints).
#[derive(Clone)]
pub struct PqKeyTranscript {
    pub key_id: String,
    /// Domain-separation key slot tag (`1` = Track B Sovereign Root, `2` = Issuing CA).
    pub key_slot_tag: u8,
    pub threshold: usize,
    pub num_parties: usize,
    pub dealer_count: usize,
    pub generation: u64,
    pub rho: [u8; 32],
    pub a_hat: [[NttPoly; L]; K],
    /// Committee-internal full `t = A * s_1 + s_2 (mod q)` (kept private to signing quorum).
    pub t_full: [Poly; K],
    pub t1: [Poly; K],
    /// Committee-internal `t0` (per FIPS 204, NOT public key material).
    pub t0: [Poly; K],
    pub pk_bytes: [u8; PK_BYTES],
    pub tr: [u8; 64],
    /// Per-replica binding 32-byte `Poseidon2KoalaBear` commitments `C_i^{(e)}`.
    pub s1_poseidon_commitments: BTreeMap<NodeId, [u8; 32]>,
    /// Canonical SHA3-256 commitments to shared pairwise PRF seeds `(lo, hi) -> com_{lo,hi}` (`TS-06`).
    pub pairwise_seed_commitments: BTreeMap<(NodeId, NodeId), [u8; 32]>,
}

/// Replica share state held inside an L2 signer vault (`Zeroize` on drop; zero Pedersen blinds).
#[derive(Clone)]
pub struct ReplicaState {
    pub node_id: NodeId,
    pub s1_share: [Poly; L],
    pub s1_salt: [u8; 32],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaState {
    fn drop(&mut self) {
        for p in &mut self.s1_share {
            p.zeroize();
        }
        self.s1_salt.zeroize();
    }
}

impl ReplicaState {
    /// Opens ONLY the single-use zero-sum mask vector `mask_z` for one disputed
    /// `(bundle_id, slot_idx)` — NEVER reveals long-term pairwise PRF seeds.
    pub fn open_disputed_slot_mask(
        &self,
        signer_set: &[NodeId],
        bundle_id: u64,
        slot_idx: u32,
    ) -> [Poly; L] {
        self.prf_book.zero_sum_mask_vec::<L>(
            self.node_id,
            signer_set,
            b"online-z-resp",
            bundle_id,
            slot_idx,
        )
    }
}

/// Infers the default `ThresholdKeySlot` tag byte (`1` = Root, `2` = ICA) from `key_id`.
#[inline]
pub fn infer_key_slot_tag(key_id: &str) -> u8 {
    let lower = key_id.to_ascii_lowercase();
    if lower.starts_with("root") || lower.contains("-root") {
        1
    } else {
        2
    }
}

/// Computes the binding 32-byte `Poseidon2KoalaBear` commitment for `s1_share` under `(key_slot_tag,
/// generation, node_id, s1_salt)`.
pub fn compute_replica_poseidon_commitment(
    key_slot_tag: u8,
    generation: u64,
    node_id: NodeId,
    s1_share: &[Poly; L],
    s1_salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let mut coeffs = Vec::with_capacity(L * 256);
    for poly in s1_share {
        for &c in &poly.0 {
            coeffs.push(c as u64);
        }
    }
    let out = compute_share_commitment(
        key_slot_tag,
        ShareProfile::MlDsa65,
        generation,
        node_id,
        &coeffs,
        s1_salt,
    );
    coeffs.zeroize();
    out
}

/// Generates a threshold `ML-DSA-65` key transcript across contiguous node IDs `1..=num_parties`.
pub fn run_distributed_keygen<R: Rng>(
    key_id: &str,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> (PqKeyTranscript, BTreeMap<NodeId, ReplicaState>) {
    assert!(threshold >= 2 && threshold <= num_parties);
    let node_ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    run_distributed_keygen_for_ids(key_id, infer_key_slot_tag(key_id), threshold, &node_ids, rng)
        .expect("valid contiguous distributed keygen parameters")
}

/// Generates a threshold `ML-DSA-65` key transcript across arbitrary strictly increasing `node_ids`
/// (`NodeId > 0`, supporting dynamic `NodeId > 20`).
pub fn run_distributed_keygen_for_ids<R: Rng>(
    key_id: &str,
    key_slot_tag: u8,
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> Result<(PqKeyTranscript, BTreeMap<NodeId, ReplicaState>), String> {
    let num_parties = node_ids.len();
    if threshold < 2 || threshold > num_parties {
        return Err(format!(
            "invalid threshold {} / num_parties {}",
            threshold, num_parties
        ));
    }
    if threshold > crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD {
        return Err(format!(
            "INVALID_SIGNING_THRESHOLD: threshold {} exceeds GF(2^4) MPC core limit {}",
            threshold,
            crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD
        ));
    }
    if node_ids[0] == 0 || node_ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err("node_ids must be strictly increasing and > 0".into());
    }
    crate::shamir::validate_signer_set(node_ids, num_parties)?;

    let mut rho = [0u8; 32];
    rng.fill(&mut rho);
    let a_hat = expand_a(&rho);
    let mut prf_books = setup_pairwise_prf_network_for_ids(node_ids, rng);
    let pairwise_seed_commitments =
        compute_pairwise_seed_commitments_map(key_slot_tag, 1, &prf_books);

    let num_dealers = ((num_parties - threshold) + 1).max(2);
    // Exact FIPS 204 uniform `U[-ETA, ETA]` (`ETA = 4`, `Z_9` modular sum, `Var = 20/3`, `P(0) = 1/9`)
    // across `num_dealers` contributors (`TS-04`): each contributor independently samples uniform
    // residues in `Z_9` (`0..=8`), folds into `Z_9`, centers `[0, 8] -> [-4, 4]`, deals Shamir shares,
    // and zeroizes all temporary buffers on drop. As long as >= 1 contributor is uniform, the resulting
    // `(s_1, s_2)` coefficients are exact i.i.d. uniform `U[-4, 4]`.
    const MOD_ETA: u8 = (2 * ETA + 1) as u8; // 9
    let mut s1_z9 = [[0u8; 256]; L];
    let mut s2_z9 = [[0u8; 256]; K];
    for _ in 0..num_dealers {
        for poly in &mut s1_z9 {
            for c in poly.iter_mut() {
                let draw: u8 = rng.random_range(0..MOD_ETA);
                *c = (*c + draw) % MOD_ETA;
            }
        }
        for poly in &mut s2_z9 {
            for c in poly.iter_mut() {
                let draw: u8 = rng.random_range(0..MOD_ETA);
                *c = (*c + draw) % MOD_ETA;
            }
        }
    }

    let mut s1_exact: [Poly; L] = core::array::from_fn(|j| {
        Poly(core::array::from_fn(|n| {
            mod_q((s1_z9[j][n] as i64) - (ETA as i64))
        }))
    });
    let mut s2_exact: [Poly; K] = core::array::from_fn(|k_idx| {
        Poly(core::array::from_fn(|n| {
            mod_q((s2_z9[k_idx][n] as i64) - (ETA as i64))
        }))
    });
    s1_z9.iter_mut().for_each(|r| r.zeroize());
    s2_z9.iter_mut().for_each(|r| r.zeroize());

    let mut as1 = mat_vec_mul(&a_hat, &s1_exact);
    let t_full: [Poly; K] = core::array::from_fn(|i| {
        let out = as1[i].add(&s2_exact[i]);
        as1[i].zeroize();
        out
    });
    let mut accum_s1 = share_poly_vec_for_ids(&s1_exact, threshold, node_ids, rng);
    s1_exact.iter_mut().for_each(Zeroize::zeroize);
    s2_exact.iter_mut().for_each(Zeroize::zeroize);

    let (t1, t0) = power2round_vec(&t_full);
    let pk_bytes = pk_encode(&rho, &t1);
    let tr = compute_tr(&pk_bytes);

    let mut s1_poseidon_commitments = BTreeMap::new();
    let mut replicas = BTreeMap::new();
    for &id in node_ids {
        let s1_share = accum_s1.remove(&id).unwrap();
        let mut s1_salt = [0u8; 32];
        rng.fill(&mut s1_salt);
        let comm =
            compute_replica_poseidon_commitment(key_slot_tag, 1, id, &s1_share, &s1_salt)?;
        s1_poseidon_commitments.insert(id, comm);
        replicas.insert(
            id,
            ReplicaState {
                node_id: id,
                s1_share,
                s1_salt,
                prf_book: prf_books.remove(&id).unwrap(),
            },
        );
    }

    let transcript = PqKeyTranscript {
        key_id: key_id.to_string(),
        key_slot_tag,
        threshold,
        num_parties,
        dealer_count: num_dealers,
        generation: 1,
        rho,
        a_hat,
        t_full,
        t1,
        t0,
        pk_bytes,
        tr,
        s1_poseidon_commitments,
        pairwise_seed_commitments,
    };
    Ok((transcript, replicas))
}

/// Proactive Share Refresh: rotates every replica's secret share `s_{1,i}` and salt by adding
/// degree-`(T-1)` Shamir shares of the ZERO polynomial (`f(0)=0`), preserving `pk_bytes`
/// bit-for-bit while rotating `s1_poseidon_commitments` to `generation + 1`.
pub fn proactive_refresh_shares<R: Rng>(
    transcript: &mut PqKeyTranscript,
    replicas: &mut BTreeMap<NodeId, ReplicaState>,
    rng: &mut R,
) {
    let node_ids: Vec<NodeId> = replicas.keys().copied().collect();
    let zero_l = [Poly::ZERO; L];
    let delta_s1 = share_poly_vec_for_ids(&zero_l, transcript.threshold, &node_ids, rng);
    transcript.generation += 1;

    for id in node_ids {
        let rep = replicas.get_mut(&id).unwrap();
        for j in 0..L {
            rep.s1_share[j] = rep.s1_share[j].add(&delta_s1[&id][j]);
        }
        rng.fill(&mut rep.s1_salt);
        let comm = compute_replica_poseidon_commitment(
            transcript.key_slot_tag,
            transcript.generation,
            id,
            &rep.s1_share,
            &rep.s1_salt,
        )
        .expect("valid Poseidon2KoalaBear refresh commitment");
        transcript.s1_poseidon_commitments.insert(id, comm);
    }
    let books: BTreeMap<NodeId, PairwisePrfBook> = replicas
        .iter()
        .map(|(&id, rep)| (id, rep.prf_book.clone()))
        .collect();
    transcript.pairwise_seed_commitments = compute_pairwise_seed_commitments_map(
        transcript.key_slot_tag,
        transcript.generation,
        &books,
    );
}

/// Committee redistribution to `1..=new_num_parties` while preserving `pk_bytes` bit-for-bit.
pub fn reshare_to_new_committee<R: Rng>(
    transcript: &PqKeyTranscript,
    old_replicas: &BTreeMap<NodeId, ReplicaState>,
    old_authorized_set: &[NodeId],
    new_threshold: usize,
    new_num_parties: usize,
    rng: &mut R,
) -> Result<(PqKeyTranscript, BTreeMap<NodeId, ReplicaState>), String> {
    if new_threshold < 2 || new_threshold > new_num_parties || new_num_parties >= Q as usize {
        return Err(format!(
            "invalid new committee parameters: threshold {} / num_parties {}",
            new_threshold, new_num_parties
        ));
    }
    let new_ids: Vec<NodeId> = (1..=(new_num_parties as u32)).collect();
    reshare_to_node_ids(
        transcript,
        old_replicas,
        old_authorized_set,
        new_threshold,
        &new_ids,
        rng,
    )
}

/// Committee redistribution to arbitrary strictly increasing `new_node_ids` (`NodeId > 0`,
/// including dynamic `NodeId > 20`), verifying each old dealer against its binding
/// `Poseidon2KoalaBear` commitment in `transcript.s1_poseidon_commitments`.
pub fn reshare_to_node_ids<R: Rng>(
    transcript: &PqKeyTranscript,
    old_replicas: &BTreeMap<NodeId, ReplicaState>,
    old_authorized_set: &[NodeId],
    new_threshold: usize,
    new_node_ids: &[NodeId],
    rng: &mut R,
) -> Result<(PqKeyTranscript, BTreeMap<NodeId, ReplicaState>), String> {
    if transcript.threshold < 2 {
        return Err(format!(
            "invalid old committee threshold: {}",
            transcript.threshold
        ));
    }
    validate_signer_set(old_authorized_set, transcript.threshold)?;
    let new_num_parties = new_node_ids.len();
    if new_threshold < 2 || new_threshold > new_num_parties || new_num_parties >= Q as usize {
        return Err(format!(
            "invalid new committee parameters: threshold {} / num_parties {}",
            new_threshold, new_num_parties
        ));
    }
    if new_node_ids[0] == 0
        || new_node_ids.windows(2).any(|w| w[0] >= w[1])
        || new_node_ids.iter().any(|&id| id >= Q as u32)
    {
        return Err("new_node_ids must be strictly increasing in 1..Q".into());
    }
    let next_generation = transcript
        .generation
        .checked_add(1)
        .ok_or_else(|| "resharing generation overflow".to_string())?;

    for &id in old_authorized_set {
        let Some(dealer) = old_replicas.get(&id) else {
            return Err(format!(
                "resharing dealer {} is not a member of the old committee",
                id
            ));
        };
        if dealer.node_id != id {
            return Err(format!(
                "resharing dealer {} has mismatched replica node_id {}",
                id, dealer.node_id
            ));
        };
        let Some(expected_comm) = transcript.s1_poseidon_commitments.get(&id) else {
            return Err(format!(
                "resharing dealer {} is missing from transcript s1_poseidon_commitments",
                id
            ));
        };
        let actual_comm = compute_replica_poseidon_commitment(
            transcript.key_slot_tag,
            transcript.generation,
            id,
            &dealer.s1_share,
            &dealer.s1_salt,
        )?;
        if actual_comm != *expected_comm {
            return Err(format!(
                "resharing dealer {} share does not match transcript s1_poseidon_commitments",
                id
            ));
        }
    }

    let old_lambdas = lagrange_coefficients(old_authorized_set);
    let mut new_prf_books = setup_pairwise_prf_network_for_ids(new_node_ids, rng);
    let new_pairwise_seed_commitments = compute_pairwise_seed_commitments_map(
        transcript.key_slot_tag,
        next_generation,
        &new_prf_books,
    );
    let mut new_s1: BTreeMap<NodeId, [Poly; L]> = new_node_ids
        .iter()
        .map(|&id| (id, [Poly::ZERO; L]))
        .collect();

    for &dealer_id in old_authorized_set {
        let dealer = &old_replicas[&dealer_id];
        let lam = old_lambdas[&dealer_id];
        let mut dealt_s1 =
            share_poly_vec_for_ids(&dealer.s1_share, new_threshold, new_node_ids, rng);

        for &id in new_node_ids {
            let s1_acc = new_s1.get_mut(&id).unwrap();
            for (dst, src) in s1_acc.iter_mut().zip(dealt_s1[&id].iter()) {
                let mut term = src.scale(lam);
                *dst = dst.add(&term);
                term.zeroize();
            }
        }
        for arr in dealt_s1.values_mut() {
            for p in arr {
                p.zeroize();
            }
        }
    }

    let mut s1_poseidon_commitments = BTreeMap::new();
    let mut new_replicas = BTreeMap::new();
    for &id in new_node_ids {
        let s1_share = new_s1[&id];
        for p in new_s1.get_mut(&id).unwrap() {
            p.zeroize();
        }
        let mut s1_salt = [0u8; 32];
        rng.fill(&mut s1_salt);
        let comm = compute_replica_poseidon_commitment(
            transcript.key_slot_tag,
            next_generation,
            id,
            &s1_share,
            &s1_salt,
        )?;
        s1_poseidon_commitments.insert(id, comm);
        new_replicas.insert(
            id,
            ReplicaState {
                node_id: id,
                s1_share,
                s1_salt,
                prf_book: new_prf_books.remove(&id).unwrap(),
            },
        );
    }

    let mut new_transcript = transcript.clone();
    new_transcript.threshold = new_threshold;
    new_transcript.num_parties = new_num_parties;
    new_transcript.dealer_count = ((new_num_parties - new_threshold) + 1).max(2);
    new_transcript.generation = next_generation;
    new_transcript.s1_poseidon_commitments = s1_poseidon_commitments;
    new_transcript.pairwise_seed_commitments = new_pairwise_seed_commitments;

    Ok((new_transcript, new_replicas))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::center_mod;
    use fips204::ml_dsa_65;
    use fips204::traits::SerDes;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn interpolate_s1(reps: &BTreeMap<NodeId, ReplicaState>, subset: &[NodeId]) -> [Poly; L] {
        let lam = lagrange_coefficients(subset);
        core::array::from_fn(|j| {
            subset
                .iter()
                .fold(Poly::ZERO, |acc, id| acc.add(&reps[id].s1_share[j].scale(lam[id])))
        })
    }

    #[test]
    fn transcript_is_a_consistent_fips204_public_key_with_poseidon_commitments() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let (tr, reps) = run_distributed_keygen("unit-dkg", 3, 5, &mut rng);
        assert_eq!((tr.threshold, tr.num_parties, tr.generation), (3, 5, 1));
        assert_eq!(tr.dealer_count, 3);
        assert_eq!((reps.len(), tr.s1_poseidon_commitments.len()), (5, 5));
        assert_eq!(power2round_vec(&tr.t_full), (tr.t1, tr.t0));
        assert_eq!(tr.pk_bytes, pk_encode(&tr.rho, &tr.t1));
        assert_eq!(tr.tr, compute_tr(&tr.pk_bytes));
        assert_eq!(tr.a_hat, expand_a(&tr.rho));
        assert!(ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).is_ok());

        for (id, rep) in &reps {
            let expected = compute_replica_poseidon_commitment(
                tr.key_slot_tag,
                tr.generation,
                *id,
                &rep.s1_share,
                &rep.s1_salt,
            )
            .unwrap();
            assert_eq!(tr.s1_poseidon_commitments[id], expected);
        }
    }

    #[test]
    fn any_quorum_reconstructs_the_same_short_secret_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let (tr, reps) = run_distributed_keygen("unit-dkg-secret", 4, 7, &mut rng);
        let s1 = interpolate_s1(&reps, &[1, 2, 3, 4]);
        assert_eq!(s1, interpolate_s1(&reps, &[7, 5, 3, 2]));
        assert!(s1.iter().all(|p| p.inf_norm() <= ETA));
        let as1 = mat_vec_mul(&tr.a_hat, &s1);
        let s2: [Poly; K] = core::array::from_fn(|i| tr.t_full[i].sub(&as1[i]));
        assert!(s2.iter().all(|p| p.inf_norm() <= ETA));
        let mut hist = [0usize; 9];
        for p in s1.iter().chain(s2.iter()) {
            for &c in &p.0 {
                hist[(center_mod(c) + ETA) as usize] += 1;
            }
        }
        // Exact FIPS 204 uniform mod-9 (`U[-4, +4]`, `TS-04`): over `2,816` independent
        // coefficients, each bucket in `-4..=4` has expectation `2816 / 9 ≈ 312.9`,
        // `P(0) ≈ 1/9 ≈ 0.1111`, and `Var ≈ 20/3 ≈ 6.6667`.
        let total_coeffs = (L + K) * 256;
        assert_eq!(hist.iter().sum::<usize>(), total_coeffs);
        assert!(
            hist.iter().all(|&h| (220..=410).contains(&h)),
            "expected uniform U[-4, +4] buckets around ~313, got {hist:?}"
        );
        let p_zero = hist[ETA as usize] as f64 / (total_coeffs as f64);
        assert!(
            (p_zero - (1.0 / 9.0)).abs() < 0.03,
            "expected P(0) ≈ 1/9, got {p_zero:.4} ({hist:?})"
        );
        let mut second_moment = 0i64;
        for (idx, &count) in hist.iter().enumerate() {
            let v = (idx as i64) - (ETA as i64);
            second_moment += v * v * (count as i64);
        }
        let empirical_var = (second_moment as f64) / (total_coeffs as f64);
        assert!(
            (empirical_var - (20.0 / 3.0)).abs() < 0.6,
            "expected Var ≈ 20/3 = 6.6667, got {empirical_var:.4} ({hist:?})"
        );
        assert_ne!(interpolate_s1(&reps, &[1, 2, 3]), s1);
    }

    #[test]
    fn reshare_supports_dynamic_node_ids_above_20_and_rejects_tampered_shares() {
        let mut rng = ChaCha20Rng::seed_from_u64(6);
        let (tr1, reps1) = run_distributed_keygen("unit-reshare", 3, 5, &mut rng);
        let secret = interpolate_s1(&reps1, &[1, 3, 5]);

        let new_ids = [2u32, 7, 14, 23, 31];
        let (tr2, reps2) =
            reshare_to_node_ids(&tr1, &reps1, &[2, 4, 5], 3, &new_ids, &mut rng).unwrap();
        assert_eq!((tr2.threshold, tr2.num_parties, tr2.generation), (3, 5, 2));
        assert_eq!(tr2.pk_bytes, tr1.pk_bytes);
        assert_eq!(interpolate_s1(&reps2, &[2, 14, 31]), secret);
        assert_eq!(interpolate_s1(&reps2, &[7, 23, 31]), secret);
        assert_ne!(interpolate_s1(&reps2, &[7, 23]), secret);

        // Corrupted share is caught by binding Poseidon2KoalaBear commitment check!
        let mut corrupted = reps2.clone();
        corrupted.get_mut(&23).unwrap().s1_share[0].0[0] =
            (corrupted[&23].s1_share[0].0[0] + 1) % Q;
        let err = reshare_to_node_ids(&tr2, &corrupted, &[2, 23, 31], 2, &[1, 2, 3], &mut rng)
            .err()
            .unwrap();
        assert!(err.contains("s1_poseidon_commitments"));
    }
}
