//! Shamir Secret Sharing over `R_q = Z_q[X]/(X^256 + 1)` and Pairwise-Canceling
//! PRF Zero-Sum Masks (`arXiv:2601.20917` secondary technique) with domain-bound
//! signer-set hashing, branchless modular exponentiation, and `Zeroize` on drop.

use crate::ring::{mod_q, Poly, Q};
use rand::{Rng, RngExt};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub type NodeId = u32; // 1-indexed evaluation point x_i = i in Z_q^*

/// Branchless modular exponentiation `a^exp mod Q`.
pub fn pow_mod_q(mut base: i64, exp: u32) -> i32 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    for bit in 0..32 {
        let take = -(((exp >> bit) & 1) as i64); // -1 if bit == 1 else 0
        let prod = (acc * base) % (Q as i64);
        acc = (prod & take) | (acc & !take);
        base = (base * base) % (Q as i64);
    }
    acc as i32
}

#[inline]
pub fn inv_mod_q(a: i32) -> i32 {
    let r = mod_q(a as i64);
    assert!(r != 0, "cannot invert 0 in Z_q");
    pow_mod_q(r as i64, (Q - 2) as u32)
}

/// Validates that `signer_set` has no duplicates and all IDs are nonzero evaluation points `< Q`.
pub fn validate_signer_set(signer_set: &[NodeId], expected_len: usize) -> Result<(), String> {
    if signer_set.len() != expected_len {
        return Err(format!(
            "invalid signer_set length: expected {}, got {}",
            expected_len,
            signer_set.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for &id in signer_set {
        if id == 0 || (id as i64) >= (Q as i64) {
            return Err(format!("invalid NodeId evaluation point: {}", id));
        }
        if !seen.insert(id) {
            return Err(format!("duplicate NodeId in signer_set: {}", id));
        }
    }
    Ok(())
}

/// Computes Lagrange interpolation coefficients lambda_{i, S} at x = 0 for a T-subset S.
pub fn lagrange_coefficients(signer_set: &[NodeId]) -> BTreeMap<NodeId, i32> {
    let mut out = BTreeMap::new();
    for &i in signer_set {
        let xi = i as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for &j in signer_set {
            if i == j {
                continue;
            }
            let xj = j as i64;
            num = mod_q(num * (-xj)) as i64;
            den = mod_q(den * (xi - xj)) as i64;
        }
        let coeff = mod_q(num * inv_mod_q(den as i32) as i64);
        out.insert(i, coeff);
    }
    out
}

/// Fallible Shamir secret sharing over `Z_q` onto arbitrary distinct `node_ids` (`0 < id < Q`),
/// returning an explicit error instead of panicking on out-of-field or duplicate `NodeId`s (`T09`).
pub fn try_share_poly_for_ids<R: Rng>(
    secret: &Poly,
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> Result<BTreeMap<NodeId, Poly>, String> {
    if threshold < 1 || threshold > node_ids.len() {
        return Err(format!(
            "INVALID_SHAMIR_THRESHOLD: threshold={threshold}, parties={}",
            node_ids.len()
        ));
    }
    validate_signer_set(node_ids, node_ids.len())?;
    let mut coeffs: Vec<Poly> = Vec::with_capacity(threshold);
    coeffs.push(Poly(core::array::from_fn(|k| mod_q(secret.0[k] as i64))));
    for _ in 1..threshold {
        let rand_poly = Poly(core::array::from_fn(|_| rng.random_range(0..Q)));
        coeffs.push(rand_poly);
    }

    let mut shares = BTreeMap::new();
    for &party in node_ids {
        let x = party as i64;
        let mut eval = [0i32; 256];
        for k in 0..256 {
            let mut acc = 0i64;
            for deg in (0..threshold).rev() {
                acc = mod_q(acc * x + coeffs[deg].0[k] as i64) as i64;
            }
            eval[k] = acc as i32;
        }
        shares.insert(party, Poly(eval));
    }
    for c in &mut coeffs {
        c.zeroize();
    }
    Ok(shares)
}

/// Shares a secret polynomial `secret` onto arbitrary distinct `node_ids` (`0 < id < Q`) using
/// degree `threshold - 1` Shamir secret sharing over `Z_q`.
pub fn share_poly_for_ids<R: Rng>(
    secret: &Poly,
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, Poly> {
    try_share_poly_for_ids(secret, threshold, node_ids, rng)
        .expect("valid Shamir evaluation points in 1..Q")
}

/// Shares a secret polynomial `secret` into `1..=num_parties` shares using degree `threshold - 1`
/// Shamir secret sharing over `Z_q` independently on each of the 256 coefficients.
pub fn share_poly<R: Rng>(
    secret: &Poly,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, Poly> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    share_poly_for_ids(secret, threshold, &ids, rng)
}

pub fn try_share_poly_vec_for_ids<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> Result<BTreeMap<NodeId, [Poly; N]>, String> {
    let mut per_coord = Vec::with_capacity(N);
    for s in secret {
        per_coord.push(try_share_poly_for_ids(s, threshold, node_ids, rng)?);
    }
    let mut result = BTreeMap::new();
    for &party in node_ids {
        let arr: [Poly; N] = core::array::from_fn(|idx| per_coord[idx][&party]);
        result.insert(party, arr);
    }
    Ok(result)
}

pub fn share_poly_vec_for_ids<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly; N]> {
    try_share_poly_vec_for_ids(secret, threshold, node_ids, rng)
        .expect("valid Shamir evaluation points in 1..Q")
}

pub fn share_poly_vec<const N: usize, R: Rng>(
    secret: &[Poly; N],
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly; N]> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    share_poly_vec_for_ids(secret, threshold, &ids, rng)
}

/// Symmetric pairwise seed store established between every pair of committee replicas
/// (intended to be negotiated via ML-KEM-768 / Noise_PQ in multi-host production deployments).
/// Automatically zeroized on drop.
#[derive(Clone)]
pub struct PairwisePrfBook {
    /// For replica `self_id`, maps peer `peer_id != self_id` -> 32-byte shared secret.
    pub peer_seeds: BTreeMap<NodeId, [u8; 32]>,
}

impl Drop for PairwisePrfBook {
    fn drop(&mut self) {
        for seed in self.peer_seeds.values_mut() {
            seed.zeroize();
        }
    }
}

pub fn setup_pairwise_prf_network_for_ids<R: Rng>(
    node_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let mut raw = BTreeMap::new();
    for (idx_i, &i) in node_ids.iter().enumerate() {
        for &j in &node_ids[(idx_i + 1)..] {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let key = if i < j { (i, j) } else { (j, i) };
            raw.insert(key, seed);
        }
    }

    let mut books = BTreeMap::new();
    for &i in node_ids {
        let mut peer_seeds = BTreeMap::new();
        for &j in node_ids {
            if i == j {
                continue;
            }
            let key = if i < j { (i, j) } else { (j, i) };
            peer_seeds.insert(j, raw[&key]);
        }
        books.insert(i, PairwisePrfBook { peer_seeds });
    }
    for s in raw.values_mut() {
        s.zeroize();
    }
    books
}

pub fn setup_pairwise_prf_network<R: Rng>(
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    setup_pairwise_prf_network_for_ids(&ids, rng)
}

/// Canonical order-independent hash of `signer_set` so masks are domain-bound to the exact quorum.
pub fn signer_set_digest(signer_set: &[NodeId]) -> [u8; 32] {
    let mut sorted = signer_set.to_vec();
    sorted.sort_unstable();
    let mut h = Shake256::default();
    h.update(b"qtn-signer-set-v3/");
    h.update(&(sorted.len() as u32).to_le_bytes());
    for id in sorted {
        h.update(&id.to_le_bytes());
    }
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Derives a single-use pairwise mask polynomial for `(domain, signer_set, session_id, slot_idx, coord_idx)`.
/// During identifiable-abort disputes, peers reveal ONLY the derived slot polynomial(s) — NEVER `seed`!
fn prf_poly(
    seed: &[u8; 32],
    domain: &[u8],
    set_hash: &[u8; 32],
    session_id: u64,
    slot_idx: u32,
    coord_idx: u32,
) -> Poly {
    let mut h = Shake256::default();
    h.update(b"qtn-pairwise-mask-v3/");
    h.update(&(domain.len() as u32).to_le_bytes());
    h.update(domain);
    h.update(set_hash);
    h.update(seed);
    h.update(&session_id.to_le_bytes());
    h.update(&slot_idx.to_le_bytes());
    h.update(&coord_idx.to_le_bytes());
    let mut xof = h.finalize_xof();

    let mut coeffs = [0i32; 256];
    let mut idx = 0usize;
    while idx < 256 {
        let mut b = [0u8; 3];
        xof.read(&mut b);
        let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
        if z < Q {
            coeffs[idx] = z;
            idx += 1;
        }
    }
    Poly(coeffs)
}

impl PairwisePrfBook {
    /// Generates node `self_id`'s pairwise-canceling mask vector over `signer_set` such that
    /// summing over all `i in signer_set` yields identically `[Poly::ZERO; N] (mod q)`.
    pub fn zero_sum_mask_vec<const N: usize>(
        &self,
        self_id: NodeId,
        signer_set: &[NodeId],
        domain: &[u8],
        session_id: u64,
        slot_idx: u32,
    ) -> [Poly; N] {
        let set_hash = signer_set_digest(signer_set);
        let mut acc = [Poly::ZERO; N];
        for &peer_id in signer_set {
            if peer_id == self_id {
                continue;
            }
            let Some(seed) = self.peer_seeds.get(&peer_id) else {
                continue;
            };
            for coord in 0..N {
                let p = prf_poly(seed, domain, &set_hash, session_id, slot_idx, coord as u32);
                if self_id < peer_id {
                    acc[coord] = acc[coord].add(&p);
                } else {
                    acc[coord] = acc[coord].sub(&p);
                }
            }
        }
        acc
    }

    /// Derives ONLY the one-time pairwise term between `self_id` and `peer_id` for a single
    /// disputed `(session_id, slot_idx)` so complaint resolution NEVER reveals the long-term seed.
    pub fn derive_single_pair_slot_mask<const N: usize>(
        &self,
        self_id: NodeId,
        peer_id: NodeId,
        signer_set: &[NodeId],
        domain: &[u8],
        session_id: u64,
        slot_idx: u32,
    ) -> Option<[Poly; N]> {
        let seed = self.peer_seeds.get(&peer_id)?;
        Some(derive_pair_slot_mask_from_seed(
            seed, self_id, peer_id, signer_set, domain, session_id, slot_idx,
        ))
    }

    /// Returns the shared 32-byte pairwise PRF seed with `peer_id` (used only when filing an
    /// on-chain `PairwiseMaskForgery` fraud proof after a signed pairwise opening mismatch).
    pub fn peer_seed(&self, peer_id: NodeId) -> Option<&[u8; 32]> {
        self.peer_seeds.get(&peer_id)
    }
}

/// Deterministically derives `self_id`'s signed pairwise mask term with `peer_id` from their
/// shared 32-byte `seed` (used both locally and during on-chain `PairwiseMaskForgery` replay).
pub fn derive_pair_slot_mask_from_seed<const N: usize>(
    seed: &[u8; 32],
    self_id: NodeId,
    peer_id: NodeId,
    signer_set: &[NodeId],
    domain: &[u8],
    session_id: u64,
    slot_idx: u32,
) -> [Poly; N] {
    let set_hash = signer_set_digest(signer_set);
    core::array::from_fn(|coord| {
        let p = prf_poly(seed, domain, &set_hash, session_id, slot_idx, coord as u32);
        if self_id < peer_id {
            p
        } else {
            Poly::ZERO.sub(&p)
        }
    })
}

/// Canonical on-chain SHA3-256 commitment to the shared pairwise PRF seed between `node_a` and
/// `node_b` in `(key_slot_tag, epoch)` (`QTN-PAIRWISE-SEED-COM-V1|`), invariant to argument order.
pub fn compute_pairwise_seed_commitment(
    key_slot_tag: u8,
    epoch: u64,
    node_a: NodeId,
    node_b: NodeId,
    seed: &[u8; 32],
) -> [u8; 32] {
    let (lo, hi) = if node_a <= node_b {
        (node_a, node_b)
    } else {
        (node_b, node_a)
    };
    let mut h = <sha3::Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-PAIRWISE-SEED-COM-V1|");
    sha3::Digest::update(&mut h, [key_slot_tag]);
    sha3::Digest::update(&mut h, epoch.to_be_bytes());
    sha3::Digest::update(&mut h, lo.to_be_bytes());
    sha3::Digest::update(&mut h, hi.to_be_bytes());
    sha3::Digest::update(&mut h, seed);
    sha3::Digest::finalize(h).into()
}

/// Computes canonical `(lo, hi) -> commitment` entries across all ordered pairs in `prf_books` (`TS-06`).
pub fn compute_pairwise_seed_commitments_map(
    key_slot_tag: u8,
    epoch: u64,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
) -> BTreeMap<(NodeId, NodeId), [u8; 32]> {
    let mut out = BTreeMap::new();
    for (&a, book) in prf_books {
        for (&b, seed) in &book.peer_seeds {
            if a < b {
                out.insert(
                    (a, b),
                    compute_pairwise_seed_commitment(key_slot_tag, epoch, a, b, seed),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::seq::SliceRandom;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn random_poly(rng: &mut ChaCha20Rng) -> Poly {
        Poly(core::array::from_fn(|_| rng.random_range(0..Q)))
    }

    fn interpolate<const N: usize>(shares: &BTreeMap<NodeId, [Poly; N]>, subset: &[NodeId]) -> [Poly; N] {
        let lam = lagrange_coefficients(subset);
        core::array::from_fn(|j| {
            subset
                .iter()
                .fold(Poly::ZERO, |acc, id| acc.add(&shares[id][j].scale(lam[id])))
        })
    }

    #[test]
    fn any_threshold_subset_reconstructs_and_smaller_subsets_do_not() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let secret: [Poly; 3] = core::array::from_fn(|_| random_poly(&mut rng));
        for (t, n) in [(2usize, 3usize), (3, 5), (9, 13)] {
            let shares = share_poly_vec(&secret, t, n, &mut rng);
            assert_eq!(shares.len(), n);
            assert!(shares.keys().copied().eq(1..=n as u32));
            for trial in 0..4 {
                let mut ids: Vec<NodeId> = (1..=n as u32).collect();
                ids.shuffle(&mut rng);
                assert_eq!(interpolate(&shares, &ids[..t]), secret, "{t}-of-{n} trial {trial}");
                assert_ne!(interpolate(&shares, &ids[..t - 1]), secret, "{t}-of-{n} trial {trial}");
            }
        }
    }

    #[test]
    fn threshold_one_degenerates_to_replication() {
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let secret = Poly(core::array::from_fn(|i| mod_q(i as i64 - 128)));
        let shares = share_poly(&secret, 1, 4, &mut rng);
        assert!(shares.values().all(|s| *s == secret));
    }

    #[test]
    fn lagrange_coefficients_interpolate_constants_and_ignore_order() {
        let sets: [&[NodeId]; 4] = [&[1, 2], &[3, 7, 11], &[1, 2, 3, 4, 5, 6, 7, 8, 9], &[13, 1, 5, 9, 2, 8, 4, 12, 6]];
        for set in sets {
            let lam = lagrange_coefficients(set);
            assert_eq!(lam.len(), set.len());
            let sum = lam.values().fold(0i64, |acc, &l| mod_q(acc + l as i64) as i64);
            assert_eq!(sum, 1, "sum of lambda_i(0) must be 1 for {set:?}");
            let reversed: Vec<NodeId> = set.iter().rev().copied().collect();
            assert_eq!(lagrange_coefficients(&reversed), lam);
        }
    }

    #[test]
    fn modular_inverse_and_exponentiation() {
        for a in [1i32, 2, 3, 1753, 4_190_208, Q - 1] {
            assert_eq!(mod_q(a as i64 * inv_mod_q(a) as i64), 1, "a = {a}");
        }
        assert_eq!(inv_mod_q(-1), Q - 1);
        assert_eq!(pow_mod_q(5, 0), 1);
        // ZETA = 1753 is a primitive 512-th root of unity mod q (FIPS 204).
        assert_eq!(pow_mod_q(1753, 256), Q - 1);
        assert_eq!(pow_mod_q(1753, 512), 1);
    }

    #[test]
    #[should_panic(expected = "cannot invert 0")]
    fn inverting_zero_panics() {
        let _ = inv_mod_q(Q);
    }

    #[test]
    fn signer_set_validation_rejects_malformed_quorums() {
        assert!(validate_signer_set(&[1, 2, 3], 3).is_ok());
        assert!(validate_signer_set(&[1, 2], 3).unwrap_err().contains("length"));
        assert!(validate_signer_set(&[1, 2, 2], 3).unwrap_err().contains("duplicate"));
        assert!(validate_signer_set(&[0, 1, 2], 3).unwrap_err().contains("evaluation point"));
        assert!(validate_signer_set(&[1, 2, Q as u32], 3).unwrap_err().contains("evaluation point"));
    }

    #[test]
    fn signer_set_digest_is_order_independent_and_set_bound() {
        assert_eq!(signer_set_digest(&[3, 1, 2]), signer_set_digest(&[1, 2, 3]));
        assert_ne!(signer_set_digest(&[1, 2, 3]), signer_set_digest(&[1, 2, 4]));
        assert_ne!(signer_set_digest(&[1, 2]), signer_set_digest(&[1, 2, 3]));
    }

    #[test]
    fn pairwise_books_are_symmetric_and_zero_sum_masks_cancel() {
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let books = setup_pairwise_prf_network(7, &mut rng);
        for i in 1..=7u32 {
            assert_eq!(books[&i].peer_seeds.len(), 6);
            assert!(!books[&i].peer_seeds.contains_key(&i));
            for j in (1..=7u32).filter(|&j| j != i) {
                assert_eq!(books[&i].peer_seeds[&j], books[&j].peer_seeds[&i]);
            }
        }
        let set = [1u32, 3, 4, 6, 7];
        let sum = set.iter().fold([Poly::ZERO; 2], |acc, &id| {
            let m = books[&id].zero_sum_mask_vec::<2>(id, &set, b"dom", 9, 4);
            [acc[0].add(&m[0]), acc[1].add(&m[1])]
        });
        assert_eq!(sum, [Poly::ZERO; 2]);

        let base = books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 9, 4);
        assert_ne!(base[0], Poly::ZERO);
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"other", 9, 4));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 10, 4));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &set, b"dom", 9, 5));
        assert_ne!(base, books[&3].zero_sum_mask_vec::<1>(3, &[1, 3, 4, 6, 2], b"dom", 9, 4));
    }

    #[test]
    fn single_pair_openings_add_up_to_the_full_mask() {
        let mut rng = ChaCha20Rng::seed_from_u64(14);
        let books = setup_pairwise_prf_network(5, &mut rng);
        let set = [1u32, 2, 4, 5];
        for &me in &set {
            let full = books[&me].zero_sum_mask_vec::<2>(me, &set, b"online-z-resp", 3, 1);
            let summed = set.iter().filter(|&&p| p != me).fold([Poly::ZERO; 2], |acc, &peer| {
                let m = books[&me]
                    .derive_single_pair_slot_mask::<2>(me, peer, &set, b"online-z-resp", 3, 1)
                    .unwrap();
                [acc[0].add(&m[0]), acc[1].add(&m[1])]
            });
            assert_eq!(summed, full, "node {me}");
        }
        assert!(books[&1].derive_single_pair_slot_mask::<1>(1, 99, &set, b"d", 0, 0).is_none());
    }
}
