//! `PqPreSignatureStash` & Parallel Nonce Bundles (`PreSignatureBundle`) — v0.3.0 Hardened.
//!
//! Critical security fixes over v0.2.1:
//! 1. **Never reveal raw `w = A * y (mod q)`**: Exposing full `w` allows instant 1-signature master
//!    key recovery via `A * z - w = c * (A * s_1) (mod q)` and NTT Gaussian elimination on the
//!    injective `6 x 5` matrix `A`. Only `w_1 = HighBits(w)` exits the offline MPC truncation helper
//!    (`mpc_extract_w1_only`), and `w` is immediately zeroized inside the boundary.
//! 2. **Exact FIPS 204 uniform masking `y` (`MpcUniformDealerSum`)**: Replaces the insecure v0.2.1
//!    `BoundedDealerSum` (Irwin-Hall sum where `f` colluding dealers narrowed `y_honest` to `1/5` of
//!    `GAMMA1`, leaking linear inequalities even on accepted signatures). `f + 1` dealers contribute
//!    uniform elements summed modulo `2 * GAMMA1` and lifted to `[-(GAMMA1 - 1), GAMMA1]`.
//! 3. **Full-rank `K = 6` blinding shares (`y_blinds: Vec<[Poly; K]>`)**: Eliminates left-kernel
//!    leakage on `y_commitments`.
//! 4. **Zeroization on drop** for secret nonce shares.

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::ring::{
    high_bits_vec, mat_vec_mul, mat_vec_mul_k, mod_q, w1_encode, Poly, GAMMA1, K, L, Q, W1_BYTES,
};
use crate::shamir::{share_poly_vec, NodeId};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroize;

/// Selects how masking polynomials `y^{(b)}` are sampled inside the offline Nonce MPC ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceSamplingMode {
    /// `>= f + 1` independent dealers each contribute uniform values in `0..(2 * GAMMA1)`,
    /// summed modulo `2 * GAMMA1` inside offline MPC and centered to `[-(GAMMA1 - 1), GAMMA1]`.
    /// Yields the EXACT FIPS 204 uniform distribution as long as at least 1 dealer is honest.
    MpcUniformDealerSum { num_dealers: usize },
    /// Single-dealer ideal uniform baseline (for local unit-test benchmarking only).
    UniformFipsBaseline,
}

/// Public reference to a pre-computed bundle of `B` parallel lattice commitments.
/// Contains ONLY `w_1 = HighBits(A * y)` — raw `w = A * y` is strictly prohibited from exiting MPC!
#[derive(Clone)]
pub struct PreSignatureBundlePublic {
    pub bundle_id: u64,
    pub bundle_width: usize,
    pub slots_w1_encoded: Vec<[u8; W1_BYTES]>,
    pub slots_w1_polys: Vec<[Poly; K]>,
    /// Perfectly-hiding full-rank `6 x 6` commitments `C_{y, i}^{(b)} = A * y_i^{(b)} + B * y_blind_i^{(b)}`.
    pub y_commitments: Vec<BTreeMap<NodeId, [Poly; K]>>,
}

/// Secret nonce share held locally by replica `node_id` for one `PreSignatureBundle`.
#[derive(Clone)]
pub struct ReplicaNonceBundleShare {
    pub bundle_id: u64,
    pub y_shares: Vec<[Poly; L]>,
    pub y_blinds: Vec<[Poly; K]>,
}

impl Drop for ReplicaNonceBundleShare {
    fn drop(&mut self) {
        for slot in &mut self.y_shares {
            for p in slot {
                p.zeroize();
            }
        }
        for slot in &mut self.y_blinds {
            for p in slot {
                p.zeroize();
            }
        }
    }
}

/// Ideal-functionality MPC truncation boundary: computes `w_1 = HighBits(A * y)` and wipes raw `w`.
/// In a multi-host deployment, this MUST be executed via oblivious MPC rounding (e.g., garbled
/// circuits or replicated-secret-sharing bit-decomposition), NEVER by opening raw `w = A * y`!
fn mpc_extract_w1_only(
    transcript: &PqKeyTranscript,
    y_master: &[Poly; L],
) -> ([u8; W1_BYTES], [Poly; K]) {
    let mut w_secret = mat_vec_mul(&transcript.a_hat, y_master);
    let w1_polys = high_bits_vec(&w_secret);
    let w1_bytes = w1_encode(&w1_polys);
    for p in &mut w_secret {
        p.zeroize();
    }
    (w1_bytes, w1_polys)
}

/// Pluggable pre-signature nonce generator decoupling threshold signing orchestration from how
/// masking polynomials `y` and truncated public commitments `w_1 = HighBits(A * y)` are produced.
///
/// - `v0.5.0` default: [`IdealFunctionalityNoncePreprocessor`] (single-process trusted dealer).
/// - M4 target: zero-hardware-trust `arXiv:2601.20917` Profile P2 offline MPC (`crates/qtn-mpc`).
pub trait NoncePreprocessor {
    fn generate_bundle<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    );
}

/// Single-process ideal-functionality [`NoncePreprocessor`] wrapping
/// [`PqPreSignatureStash::generate_bundle_with_id`].
#[derive(Clone, Copy, Debug, Default)]
pub struct IdealFunctionalityNoncePreprocessor;

impl NoncePreprocessor for IdealFunctionalityNoncePreprocessor {
    fn generate_bundle<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        PqPreSignatureStash::generate_bundle_with_id(bundle_id, transcript, bundle_width, mode, rng)
    }
}

/// Replicated state stash of pre-signature nonce bundles.
pub struct PqPreSignatureStash {
    next_bundle_id: u64,
    pub available_public: VecDeque<PreSignatureBundlePublic>,
    pub replica_shares: BTreeMap<NodeId, VecDeque<ReplicaNonceBundleShare>>,
}

impl PqPreSignatureStash {
    pub fn new(num_parties: usize) -> Self {
        let replica_shares = (1..=num_parties as u32)
            .map(|id| (id, VecDeque::new()))
            .collect();
        Self {
            next_bundle_id: 1,
            available_public: VecDeque::new(),
            replica_shares,
        }
    }

    pub fn len(&self) -> usize {
        self.available_public.len()
    }

    pub fn is_empty(&self) -> bool {
        self.available_public.is_empty()
    }

    pub fn next_bundle_id(&self) -> u64 {
        self.next_bundle_id
    }

    pub fn set_next_bundle_id(&mut self, next_id: u64) {
        self.next_bundle_id = self.next_bundle_id.max(next_id);
    }

    /// Generates a single `(PreSignatureBundlePublic, per-node secret shares)` pair with an
    /// explicit monotonically increasing `bundle_id` (used for automatic pool replenishment).
    ///
    /// **Trust boundary (ideal functionality):** the caller samples every nonce `y` in the clear
    /// and receives ALL replicas' nonce shares before provisioning them. Long-term `s_1` shares
    /// never pass through it, but its view of `y` is as sensitive as the signing key: from one
    /// signature produced with this bundle it can solve `z = y + c * s_1` for `s_1` (pinned by
    /// `signer::tests::ideal_functionality_nonce_dealer_must_be_trusted`). The caller — today the
    /// gateway, via `QuantumTrustChain::ensure_presig_bundles` — must therefore be fully trusted
    /// until nonces are generated by an interactive MPC among the replicas.
    pub fn generate_bundle_with_id<R: Rng>(
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        let mut tmp = Self::new(transcript.num_parties);
        tmp.next_bundle_id = bundle_id;
        let empty = BTreeMap::new();
        tmp.replenish_bundle(transcript, &empty, bundle_width, mode, rng);
        tmp.consume_bundle().expect("freshly generated bundle")
    }

    /// Generates one `PreSignatureBundle` of width `bundle_width` in parallel across slots using `rayon`.
    /// Only `w_1^{(b)} = HighBits(A * y^{(b)})` leaves the offline MPC boundary; raw `y` and `w` are wiped.
    pub fn replenish_bundle<R: Rng>(
        &mut self,
        transcript: &PqKeyTranscript,
        _replicas: &BTreeMap<NodeId, ReplicaState>,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) {
        let bundle_id = self.next_bundle_id;
        self.next_bundle_id += 1;

        let min_dealers = (transcript.num_parties - transcript.threshold) + 1;
        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let slot_outputs: Vec<(
            [u8; W1_BYTES],
            [Poly; K],
            BTreeMap<NodeId, [Poly; L]>,
            BTreeMap<NodeId, [Poly; K]>,
            BTreeMap<NodeId, [Poly; K]>,
        )> = slot_seeds
            .into_par_iter()
            .map(|mut seed| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();

                let range_size = (2 * GAMMA1) as u32; // exact size of [-(GAMMA1 - 1), GAMMA1]
                let mut y_master = [Poly::ZERO; L];
                let mut b_master = [Poly::ZERO; K];

                match mode {
                    NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                        let kd = num_dealers.max(min_dealers).max(2);
                        let mut y_acc = [[0u32; 256]; L];
                        for _ in 0..kd {
                            for j in 0..L {
                                for c in &mut y_acc[j] {
                                    let contrib = slot_rng.random_range(0..range_size);
                                    *c = (*c + contrib) % range_size;
                                }
                            }
                            for k_idx in 0..K {
                                let b_d =
                                    Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)));
                                b_master[k_idx] = b_master[k_idx].add(&b_d);
                            }
                        }
                        for j in 0..L {
                            y_master[j] = Poly(core::array::from_fn(|n| {
                                let centered = (y_acc[j][n] as i64) - ((GAMMA1 - 1) as i64);
                                mod_q(centered)
                            }));
                            y_acc[j].zeroize();
                        }
                    }
                    NonceSamplingMode::UniformFipsBaseline => {
                        y_master = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| {
                                mod_q(slot_rng.random_range(-(GAMMA1 - 1)..=GAMMA1) as i64)
                            }))
                        });
                        b_master = core::array::from_fn(|_| {
                            Poly(core::array::from_fn(|_| slot_rng.random_range(0..Q)))
                        });
                    }
                }

                // Extract ONLY `w_1 = HighBits(A * y)` inside MPC; wipe raw `w` immediately.
                let (w1_bytes, w1_polys) = mpc_extract_w1_only(transcript, &y_master);

                let y_shares_map = share_poly_vec(
                    &y_master,
                    transcript.threshold,
                    transcript.num_parties,
                    &mut slot_rng,
                );
                let y_blinds_map = share_poly_vec(
                    &b_master,
                    transcript.threshold,
                    transcript.num_parties,
                    &mut slot_rng,
                );

                for p in &mut y_master {
                    p.zeroize();
                }
                for p in &mut b_master {
                    p.zeroize();
                }

                // Perfectly-hiding full-rank `6 x 6` commitments `C_{y, i}^{(b)} = A * y_i + B * b_i`.
                let mut y_comm_slot = BTreeMap::new();
                for id in 1..=(transcript.num_parties as u32) {
                    let c_a = mat_vec_mul(&transcript.a_hat, &y_shares_map[&id]);
                    let c_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &y_blinds_map[&id]);
                    let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
                    y_comm_slot.insert(id, comm);
                }

                (w1_bytes, w1_polys, y_shares_map, y_blinds_map, y_comm_slot)
            })
            .collect();

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut y_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = (1..=transcript.num_parties as u32)
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_b: BTreeMap<NodeId, Vec<[Poly; K]>> = (1..=transcript.num_parties as u32)
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();

        for (w1_b, w1_p, y_map, b_map, y_comm) in slot_outputs {
            slots_w1_encoded.push(w1_b);
            slots_w1_polys.push(w1_p);
            y_commitments.push(y_comm);
            for id in 1..=(transcript.num_parties as u32) {
                per_node_y.get_mut(&id).unwrap().push(y_map[&id]);
                per_node_b.get_mut(&id).unwrap().push(b_map[&id]);
            }
        }

        self.available_public.push_back(PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            y_commitments,
        });

        for id in 1..=(transcript.num_parties as u32) {
            self.replica_shares
                .get_mut(&id)
                .unwrap()
                .push_back(ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_blinds: per_node_b.remove(&id).unwrap(),
                });
        }
    }

    /// Pops one matched `PreSignatureBundle` for post-finality signing.
    pub fn consume_bundle(
        &mut self,
    ) -> Option<(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )> {
        let pub_bundle = self.available_public.pop_front()?;
        let mut node_shares = BTreeMap::new();
        for (&id, queue) in &mut self.replica_shares {
            let sh = queue.pop_front().expect("replica stash synchronized");
            assert_eq!(sh.bundle_id, pub_bundle.bundle_id);
            node_shares.insert(id, sh);
        }
        Some((pub_bundle, node_shares))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use crate::ring::center_mod;
    use crate::shamir::lagrange_coefficients;

    #[test]
    fn bundle_nonces_are_fips204_uniform_and_match_the_published_w1() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let (tr, _) = run_distributed_keygen("stash-unit", 3, 5, &mut rng);
        let subset = [1u32, 3, 5];
        let lam = lagrange_coefficients(&subset);
        for mode in [
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 1 },
            NonceSamplingMode::UniformFipsBaseline,
        ] {
            let (pub_b, shares) = PqPreSignatureStash::generate_bundle_with_id(42, &tr, 6, mode, &mut rng);
            assert_eq!((pub_b.bundle_id, pub_b.bundle_width), (42, 6));
            assert_eq!(pub_b.slots_w1_encoded.len(), 6);
            assert_eq!(pub_b.slots_w1_polys.len(), 6);
            assert_eq!(pub_b.y_commitments.len(), 6);
            assert_eq!(shares.len(), 5);
            let (mut lo, mut hi) = (i32::MAX, i32::MIN);
            for slot in 0..6 {
                let y: [Poly; L] = core::array::from_fn(|j| {
                    subset.iter().fold(Poly::ZERO, |acc, id| {
                        acc.add(&shares[id].y_shares[slot][j].scale(lam[id]))
                    })
                });
                for c in y.iter().flat_map(|p| p.0.iter()) {
                    lo = lo.min(center_mod(*c));
                    hi = hi.max(center_mod(*c));
                }
                let w1 = high_bits_vec(&mat_vec_mul(&tr.a_hat, &y));
                assert_eq!(w1, pub_b.slots_w1_polys[slot]);
                assert_eq!(w1_encode(&w1), pub_b.slots_w1_encoded[slot]);
                for (id, sh) in &shares {
                    assert_eq!(sh.bundle_id, 42);
                    let ca = mat_vec_mul(&tr.a_hat, &sh.y_shares[slot]);
                    let cb = mat_vec_mul_k(&tr.pedersen_b_hat, &sh.y_blinds[slot]);
                    let expected: [Poly; K] = core::array::from_fn(|k| ca[k].add(&cb[k]));
                    assert_eq!(pub_b.y_commitments[slot][id], expected);
                }
            }
            // FIPS 204 ExpandMask range [-(GAMMA1 - 1), GAMMA1], and the full range is used.
            assert!(lo >= -(GAMMA1 - 1) && hi <= GAMMA1, "{mode:?}: {lo}..={hi}");
            assert!(lo < -(GAMMA1 - 4096) && hi > GAMMA1 - 4096, "{mode:?}: {lo}..={hi}");
        }
    }

    #[test]
    fn stash_is_fifo_with_monotonic_bundle_ids() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let (tr, reps) = run_distributed_keygen("stash-fifo", 2, 3, &mut rng);
        let mut stash = PqPreSignatureStash::new(3);
        assert!(stash.is_empty() && stash.consume_bundle().is_none());
        assert_eq!(stash.next_bundle_id(), 1);
        for _ in 0..3 {
            stash.replenish_bundle(&tr, &reps, 2, NonceSamplingMode::UniformFipsBaseline, &mut rng);
        }
        assert_eq!((stash.len(), stash.next_bundle_id()), (3, 4));
        for expected in 1..=3u64 {
            let (pub_b, shares) = stash.consume_bundle().unwrap();
            assert_eq!(pub_b.bundle_id, expected);
            assert_eq!(shares.len(), 3);
            assert!(shares
                .values()
                .all(|s| s.bundle_id == expected && s.y_shares.len() == 2 && s.y_blinds.len() == 2));
        }
        assert!(stash.consume_bundle().is_none());
        stash.set_next_bundle_id(10);
        stash.set_next_bundle_id(5);
        assert_eq!(stash.next_bundle_id(), 10, "bundle ids never move backwards");
    }

    #[test]
    fn independent_bundles_never_share_nonces() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let (tr, _) = run_distributed_keygen("stash-fresh", 2, 3, &mut rng);
        let mode = NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 };
        let (a, sa) = PqPreSignatureStash::generate_bundle_with_id(7, &tr, 2, mode, &mut rng);
        let (b, sb) = PqPreSignatureStash::generate_bundle_with_id(7, &tr, 2, mode, &mut rng);
        assert_ne!(a.slots_w1_encoded, b.slots_w1_encoded);
        assert_ne!(sa[&1].y_shares, sb[&1].y_shares);
        assert_ne!(a.slots_w1_encoded[0], a.slots_w1_encoded[1]);
    }
}
