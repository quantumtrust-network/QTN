//! Dealerless Profile P2 Offline Nonce MPC Preprocessor (`arXiv:2601.20917`, `crates/qtn-mpc`).
//!
//! Eliminates the trusted nonce dealer in [`qtn_core::stash::PqPreSignatureStash`]:
//! - `D = f + 1` independent committee members each sample uniform 20-bit masking contributions
//!   `r^{(d)} ∈ [0, 2^{20} - 1]` (`2 * GAMMA1 = 2^{20}` is an exact power of two in FIPS 204
//!   `ML-DSA-65`).
//! - Inside binary MPC (`GF(2^8)`), the committee sums the `D` 20-bit contributions via a CSA +
//!   Kogge-Stone tree and subtracts the carry bits (`R_{20..22}`) via dealerless `daBit` B2A,
//!   producing degree-`d` Shamir shares `[y]^{(d)}` over `F_q` with the **100% exact FIPS 204
//!   uniform distribution `U[-γ_1 + 1, γ_1]`** — without any party ever observing `y`!
//! - Each party locally computes `[w]_i^{(d)} = A * [y]_i^{(d)} (mod q)` (0 rounds).
//! - The committee executes oblivious `edaBit` A2B + binary FIPS 204 `HighBits(w)` and opens
//!   **ONLY the 4-bit `w_1 = HighBits(A * y)`** (raw `w` and its 19 low bits never open and are
//!   immediately zeroized).
//! - `[y]^{(d)}` is lifted to full threshold degree `(t - 1)` via dealerless `f + 1` zero-sharings,
//!   dealerless Pedersen `y_blinds` & `C_{y,i}` commitments are produced, and every replica
//!   computes its binding 32-byte Poseidon2 nonce commitment `Y_i^{(b,s)}` for `SignDisputeAir`.

use crate::shamir_mpc::{BitBatch, FqBatch, MpcMetrics, MpcSession};
use qtn_core::dkg::PqKeyTranscript;
use qtn_core::ring::{mat_vec_mul, mat_vec_mul_k, mod_q, w1_encode, Poly, GAMMA1, K, L, Q, W1_BYTES};
use qtn_core::shamir::NodeId;
use qtn_core::stash::{
    NoncePreprocessor, NonceSamplingMode, PreSignatureBundlePublic, ReplicaNonceBundleShare,
};
use qtn_zk::compute_nonce_commitment;
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// Complete output of dealerless Profile P2 offline bundle preprocessing, including per-slot
/// Poseidon2 nonce commitments `Y_i^{(b,s)}` and per-replica salts for `SignDisputeAir`.
pub struct ProfileP2BundleOutput {
    pub public_bundle: PreSignatureBundlePublic,
    pub replica_shares: BTreeMap<NodeId, ReplicaNonceBundleShare>,
    /// `nonce_commitments[slot][node_id]` = 32-byte Goldilocks Poseidon2 commitment `Y_i^{(b,s)}`.
    pub nonce_commitments: Vec<BTreeMap<NodeId, [u8; 32]>>,
    /// `nonce_salts[node_id][slot]` = 32-byte blinding salt held privately by replica `node_id`
    /// (automatically zeroized on drop via [`Zeroizing`]).
    pub nonce_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>>,
    pub metrics: MpcMetrics,
}

/// Pure-Rust `arXiv:2601.20917` Profile P2 dealerless [`NoncePreprocessor`].
///
/// Plugs directly into [`qtn_core::chain_kernel::QuantumTrustChain::provision_one_presig_bundle_with`]
/// and multi-host `qtn-signer` offline preprocessing pools over `CH_MPC_OFFLINE`.
#[derive(Clone, Copy, Debug)]
pub struct ProfileP2NoncePreprocessor {
    /// Key slot tag for Poseidon2 `Y_i^{(b,s)}` domain separation (`1` = Root, `2` = ICA).
    pub key_slot_tag: u8,
}

impl Default for ProfileP2NoncePreprocessor {
    fn default() -> Self {
        Self { key_slot_tag: 2 }
    }
}

impl ProfileP2NoncePreprocessor {
    pub const fn new(key_slot_tag: u8) -> Self {
        Self { key_slot_tag }
    }

    /// Runs the full dealerless Profile P2 offline preprocessing ceremony across all `bundle_width`
    /// slots in parallel, returning the public bundle, per-replica secret shares, Poseidon2
    /// `Y_i^{(b,s)}` nonce commitments & salts, and cumulative MPC metrics.
    pub fn generate_bundle_with_commitments<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> Result<ProfileP2BundleOutput, String> {
        let num_parties = transcript.num_parties;
        let threshold = transcript.threshold;
        if threshold < 2 || threshold > num_parties || num_parties > 255 {
            return Err(format!(
                "INVALID_PROFILE_P2_OFFLINE_PARAMS: t={}, n={}",
                threshold, num_parties
            ));
        }
        let min_dealers = ((num_parties - threshold) + 1).max(2).min(num_parties);
        let dealer_count = match mode {
            NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                num_dealers.max(min_dealers).min(num_parties)
            }
            NonceSamplingMode::UniformFipsBaseline => min_dealers,
        };
        let key_slot_tag = self.key_slot_tag;

        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        // Execute all `bundle_width` slots independently in parallel via `rayon`.
        let slot_results: Result<Vec<SlotOutput>, String> = slot_seeds
            .into_par_iter()
            .enumerate()
            .map(|(slot_idx, mut seed)| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();
                run_single_slot_offline_mpc(
                    bundle_id,
                    slot_idx as u32,
                    key_slot_tag,
                    transcript,
                    dealer_count,
                    &mut slot_rng,
                )
            })
            .collect();
        let slot_results = slot_results?;

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut y_commitments = Vec::with_capacity(bundle_width);
        let mut nonce_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = (1..=(num_parties as u32))
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_b: BTreeMap<NodeId, Vec<[Poly; K]>> = (1..=(num_parties as u32))
            .map(|id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>> =
            (1..=(num_parties as u32))
                .map(|id| (id, Vec::with_capacity(bundle_width)))
                .collect();
        let mut total_metrics = MpcMetrics::default();

        for mut slot in slot_results {
            slots_w1_encoded.push(slot.w1_bytes);
            slots_w1_polys.push(slot.w1_polys);
            y_commitments.push(slot.y_comm_pedersen);
            nonce_commitments.push(slot.y_comm_poseidon);
            for id in 1..=(num_parties as u32) {
                per_node_y
                    .get_mut(&id)
                    .unwrap()
                    .push(slot.y_shares.remove(&id).unwrap());
                per_node_b
                    .get_mut(&id)
                    .unwrap()
                    .push(slot.y_blinds.remove(&id).unwrap());
                per_node_salts
                    .get_mut(&id)
                    .unwrap()
                    .push(Zeroizing::new(slot.y_salts.remove(&id).unwrap()));
            }
            total_metrics.logical_rounds = total_metrics.logical_rounds.max(slot.metrics.logical_rounds);
            total_metrics.gf256_and_gates += slot.metrics.gf256_and_gates;
            total_metrics.fq_multiplications += slot.metrics.fq_multiplications;
            total_metrics.dabits_consumed += slot.metrics.dabits_consumed;
            total_metrics.edabits_consumed += slot.metrics.edabits_consumed;
            total_metrics.wire_bytes_exchanged += slot.metrics.wire_bytes_exchanged;
        }

        let public_bundle = PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            y_commitments,
        };
        let mut replica_shares = BTreeMap::new();
        for id in 1..=(num_parties as u32) {
            replica_shares.insert(
                id,
                ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_blinds: per_node_b.remove(&id).unwrap(),
                },
            );
        }

        Ok(ProfileP2BundleOutput {
            public_bundle,
            replica_shares,
            nonce_commitments,
            nonce_salts: per_node_salts,
            metrics: total_metrics,
        })
    }
}

impl NoncePreprocessor for ProfileP2NoncePreprocessor {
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
        let out = self
            .generate_bundle_with_commitments(bundle_id, transcript, bundle_width, mode, rng)
            .expect("Profile P2 offline nonce MPC failed");
        (out.public_bundle, out.replica_shares)
    }
}

struct SlotOutput {
    w1_bytes: [u8; W1_BYTES],
    w1_polys: [Poly; K],
    y_shares: BTreeMap<NodeId, [Poly; L]>,
    y_blinds: BTreeMap<NodeId, [Poly; K]>,
    y_comm_pedersen: BTreeMap<NodeId, [Poly; K]>,
    y_comm_poseidon: BTreeMap<NodeId, [u8; 32]>,
    y_salts: BTreeMap<NodeId, [u8; 32]>,
    metrics: MpcMetrics,
}

fn run_single_slot_offline_mpc<R: Rng>(
    bundle_id: u64,
    slot_idx: u32,
    key_slot_tag: u8,
    transcript: &PqKeyTranscript,
    dealer_count: usize,
    rng: &mut R,
) -> Result<SlotOutput, String> {
    let num_parties = transcript.num_parties;
    let threshold = transcript.threshold;
    let party_ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    let f_faults = num_parties - threshold;
    let mut sess = MpcSession::new(&party_ids, f_faults.max(1), dealer_count, rng)?;

    let y_len = L * 256; // 1,280 coefficients
    let range_size = (2 * GAMMA1) as u32; // 2^20 = 1,048,576

    // 1. Dealerless `mod 2*GAMMA1` uniform sampling:
    //    `D = dealer_count` dealers sample uniform 20-bit integers in `[0, 2^20 - 1]`.
    let mut r_sum_fq = FqBatch::zeros(num_parties, y_len);
    let mut dealer_bins: Vec<Vec<BitBatch>> = Vec::with_capacity(dealer_count);
    for d in 0..dealer_count {
        let mut raw: Vec<u32> = (0..y_len)
            .map(|_| sess.party_rng(d).random_range(0..range_size))
            .collect();
        if dealer_count <= 7 {
            let mut raw_i32: Vec<i32> = raw.iter().map(|&v| v as i32).collect();
            let sh_fq = sess.dealer_share_fq(d, &raw_i32);
            r_sum_fq = sess.add_fq_batch(&r_sum_fq, &sh_fq);
            raw_i32.zeroize();
        }
        let mut bits = Vec::with_capacity(20);
        for b in 0..20 {
            let mut bslice: Vec<u8> = raw.iter().map(|&v| ((v >> b) & 1) as u8).collect();
            bits.push(sess.dealer_share_gf256(d, &bslice));
            bslice.zeroize();
        }
        raw.zeroize();
        dealer_bins.push(bits);
    }

    // Extract exact `y = ((sum r^{(d)}) mod 2^20) - (GAMMA1 - 1) (mod q)` without opening `y`!
    let y_deg_d = if dealer_count <= 7 {
        // `7 * 2^20 = 7,340,032 < Q = 8,380,417`: zero wrap mod q!
        // Only the top 3 carry bits `(R_20, R_21, R_22)` need B2A conversion!
        let sum_23 = sess.sum_many_binary(dealer_bins, 23)?;
        let mut carry_flat = vec![Vec::with_capacity(3 * y_len); num_parties];
        for b in 0..3 {
            for p in 0..num_parties {
                carry_flat[p].extend_from_slice(&sum_23[20 + b].shares[p]);
            }
        }
        let carry_fq = sess.b2a_batch(&BitBatch::new(carry_flat))?;
        let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
        let two20 = 1i64 << 20;
        let mut y_sh = vec![vec![0i32; y_len]; num_parties];
        for p in 0..num_parties {
            let c_off = if sess.additive_2pc && p != 0 {
                0
            } else {
                shift_neg
            };
            for i in 0..y_len {
                let c0 = carry_fq.shares[p][i] as i64;
                let c1 = carry_fq.shares[p][y_len + i] as i64;
                let c2 = carry_fq.shares[p][2 * y_len + i] as i64;
                let carry_val = c0 + 2 * c1 + 4 * c2;
                y_sh[p][i] = mod_q(r_sum_fq.shares[p][i] as i64 - two20 * carry_val + c_off as i64);
            }
        }
        FqBatch::new(y_sh)
    } else {
        // General path for `dealer_count >= 8`: compute low 20 bits directly and B2A all 20 bits.
        let sum_20 = sess.sum_many_binary(dealer_bins, 20)?;
        let mut flat = vec![Vec::with_capacity(20 * y_len); num_parties];
        for b in 0..20 {
            for p in 0..num_parties {
                flat[p].extend_from_slice(&sum_20[b].shares[p]);
            }
        }
        let bits_fq = sess.b2a_batch(&BitBatch::new(flat))?;
        let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
        let mut y_sh = vec![vec![0i32; y_len]; num_parties];
        for p in 0..num_parties {
            let c_off = if sess.additive_2pc && p != 0 {
                0
            } else {
                shift_neg
            };
            for i in 0..y_len {
                let mut acc = c_off as i64;
                for b in 0..20 {
                    acc += (bits_fq.shares[p][b * y_len + i] as i64) << b;
                }
                y_sh[p][i] = mod_q(acc);
            }
        }
        FqBatch::new(y_sh)
    };

    // 2. 0-round local linear matrix multiply: `[w]_p = A * [y]_p (mod q)` (`K * 256 = 1,536` coeffs).
    let w_len = K * 256;
    let mut w_shares_flat = vec![Vec::with_capacity(w_len); num_parties];
    for p in 0..num_parties {
        let mut y_p: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_d.shares[p][j * 256 + n]))
        });
        let mut w_p = mat_vec_mul(&transcript.a_hat, &y_p);
        for poly in &mut y_p {
            poly.zeroize();
        }
        for poly in &w_p {
            w_shares_flat[p].extend_from_slice(&poly.0);
        }
        for poly in &mut w_p {
            poly.zeroize();
        }
    }
    let w_deg_d = FqBatch::new(w_shares_flat);

    // 3. Oblivious `HighBits(w)`: A2B mod q -> binary `HighBits` -> open ONLY the 4-bit `w_1`!
    //    `w_deg_d` and `w_bits` are zeroized on drop and NEVER opened!
    let w_bits = sess.a2b_mod_q(&w_deg_d)?;
    drop(w_deg_d);
    let w1_bits = sess.high_bits_binary(&w_bits)?;
    drop(w_bits);

    let mut w1_flat = vec![0i32; w_len];
    for b in 0..4 {
        let opened = sess.open_bits(&w1_bits[b])?;
        for (i, &bit) in opened.iter().enumerate() {
            if bit > 1 {
                return Err(format!("MPC_OFFLINE_NON_BINARY_W1: wire {} val {}", i, bit));
            }
            w1_flat[i] |= (bit as i32) << b;
        }
    }
    let w1_polys: [Poly; K] = core::array::from_fn(|k_idx| {
        Poly(core::array::from_fn(|n| w1_flat[k_idx * 256 + n]))
    });
    let w1_bytes = w1_encode(&w1_polys);

    // 4. Lift `[y]` to degree `(threshold - 1)` via dealerless `f + 1` zero-sharings.
    let target_deg = threshold - 1;
    let y_final = if target_deg > sess.mpc_degree {
        let zero_lift = sess.sample_fq_zero_sharing(y_len, target_deg);
        sess.add_fq_batch(&y_deg_d, &zero_lift)
    } else {
        y_deg_d
    };

    // 5. Generate dealerless full-rank `K = 6` Pedersen blinding shares at degree `(threshold - 1)`.
    let mut blind_final = FqBatch::zeros(num_parties, w_len);
    for d in 0..dealer_count {
        let mut b_d: Vec<i32> = (0..w_len)
            .map(|_| sess.party_rng(d).random_range(0..Q))
            .collect();
        let sh = sess.dealer_share_fq_deg(d, &b_d, target_deg);
        b_d.zeroize();
        blind_final = sess.add_fq_batch(&blind_final, &sh);
    }

    // 6. Per-party Pedersen `C_{y,i}` and binding Poseidon2 `Y_i^{(b,s)}` nonce commitments.
    let mut y_shares = BTreeMap::new();
    let mut y_blinds = BTreeMap::new();
    let mut y_comm_pedersen = BTreeMap::new();
    let mut y_comm_poseidon = BTreeMap::new();
    let mut y_salts = BTreeMap::new();

    for (p, &id) in party_ids.iter().enumerate() {
        let y_p: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_final.shares[p][j * 256 + n]))
        });
        let b_p: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| blind_final.shares[p][k_idx * 256 + n]))
        });
        let c_a = mat_vec_mul(&transcript.a_hat, &y_p);
        let c_b = mat_vec_mul_k(&transcript.pedersen_b_hat, &b_p);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        y_comm_pedersen.insert(id, comm);

        let mut salt = [0u8; 32];
        sess.party_rng(p).fill(&mut salt);
        let coeffs_u64: Vec<u64> = y_p
            .iter()
            .flat_map(|poly| poly.0.iter().map(|&c| c as u64))
            .collect();
        let poseidon_y =
            compute_nonce_commitment(key_slot_tag, bundle_id, id, slot_idx, &coeffs_u64, &salt)?;
        y_comm_poseidon.insert(id, poseidon_y);
        y_salts.insert(id, salt);
        y_shares.insert(id, y_p);
        y_blinds.insert(id, b_p);
    }

    Ok(SlotOutput {
        w1_bytes,
        w1_polys,
        y_shares,
        y_blinds,
        y_comm_pedersen,
        y_comm_poseidon,
        y_salts,
        metrics: sess.metrics,
    })
}
