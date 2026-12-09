//! Dealerless Profile P2 Distributed Key Generation (`arXiv:2601.20917`, `crates/qtn-mpc`).
//!
//! Generates an exact NIST FIPS 204 `ML-DSA-65` threshold key (`s_1, s_2 ~ U[-4, 4]`,
//! `t = A s_1 + s_2 (mod q)`) across `n` parties with threshold `t` and **ZERO trusted dealer**:
//!
//! 1. `D = (n - t) + 1` (`f + 1`) independent parties each sample uniform `u^{(p)} ∈ {0..=8}`
//!    for every coefficient of `s_1` (`1,280`) and `s_2` (`1,536`) and share them in `GF(2^8)`.
//! 2. The committee sums the `D` 4-bit integers in binary MPC and executes exact `mod 9`
//!    reduction (`reduce_mod_9`) + dealerless `daBit` B2A conversion, yielding degree-`d` Shamir
//!    shares `[s_1]^{(d)}, [s_2]^{(d)}` over `F_q` with exact FIPS 204 `U[-4, 4]` distribution.
//! 3. Each party locally computes `[t_full]_i^{(d)} = A * [s_1]_i^{(d)} + [s_2]_i^{(d)} (mod q)`
//!    (0 rounds) and opens ONLY `t_full` with Reed-Solomon degree-`d` syndrome verification.
//!    `[s_2]^{(d)}` is immediately zeroized — **neither `s_1` nor `s_2` ever exists in plaintext**.
//! 4. `[s_1]^{(d)}` is lifted to degree `(t - 1)` by adding a dealerless `f + 1` zero-sharing,
//!    full-rank `K = 6` Pedersen blinding shares are generated dealerlessly, and each party
//!    locally computes its binding 32-byte Poseidon2 epoch-1 commitment `C_i^{(1)}`.

use crate::shamir_mpc::{BitBatch, FqBatch, MpcMetrics, MpcSession};
use qtn_core::dkg::{PqKeyTranscript, ReplicaState};
use qtn_core::ring::{
    compute_tr, expand_a, expand_invertible_k_ntt, mat_vec_mul, mat_vec_mul_k, mod_q, pk_encode,
    power2round_vec, Poly, ETA, K, L, Q,
};
use qtn_core::shamir::{setup_pairwise_prf_network, NodeId};
use qtn_zk::{compute_share_commitment, ShareProfile};
use rand::{Rng, RngExt};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Complete output of a dealerless Profile P2 `ML-DSA-65` DKG ceremony.
pub struct ProfileP2DkgOutput {
    pub transcript: PqKeyTranscript,
    pub replicas: BTreeMap<NodeId, ReplicaState>,
    /// Per-replica binding 32-byte Goldilocks Poseidon2 epoch-1 commitments `C_i^{(1)}`.
    pub share_commitments: BTreeMap<NodeId, [u8; 32]>,
    /// Per-replica 32-byte blinding salts opening `C_i^{(1)}` (held strictly inside each signer's vault).
    pub share_salts: BTreeMap<NodeId, [u8; 32]>,
    pub metrics: MpcMetrics,
}

impl Drop for ProfileP2DkgOutput {
    fn drop(&mut self) {
        for salt in self.share_salts.values_mut() {
            salt.zeroize();
        }
    }
}

/// Converts a flat `len = N * 256` `FqBatch` into per-party `[Poly; N]` arrays.
fn fq_batch_to_party_polys<const N: usize>(batch: &FqBatch, party_idx: usize) -> [Poly; N] {
    let sh = &batch.shares[party_idx];
    debug_assert_eq!(sh.len(), N * 256);
    core::array::from_fn(|p_idx| {
        Poly(core::array::from_fn(|k| sh[p_idx * 256 + k]))
    })
}

/// Converts per-party `[Poly; N]` arrays back into a flat `FqBatch`.
fn party_polys_to_fq_batch<const N: usize>(polys: &[[Poly; N]]) -> FqBatch {
    let mut shares = Vec::with_capacity(polys.len());
    for arr in polys {
        let mut flat = Vec::with_capacity(N * 256);
        for p in arr {
            flat.extend_from_slice(&p.0);
        }
        shares.push(flat);
    }
    FqBatch::new(shares)
}

/// Runs dealerless `arXiv:2601.20917` Profile P2 Distributed Key Generation for `ML-DSA-65`.
///
/// Requires `threshold >= 2`, `num_parties >= threshold`, and `num_parties <= 255`.
/// `key_slot_tag`: `1` = Root, `2` = ICA (used for Poseidon2 `C_i^{(1)}` domain separation).
pub fn run_profile_p2_dkg<R: Rng>(
    key_id: &str,
    key_slot_tag: u8,
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> Result<ProfileP2DkgOutput, String> {
    if threshold < 2 || threshold > num_parties || num_parties > 255 {
        return Err(format!(
            "INVALID_PROFILE_P2_DKG_PARAMS: threshold={}, num_parties={}",
            threshold, num_parties
        ));
    }
    let party_ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    let f_faults = num_parties - threshold;
    let dealer_count = (f_faults + 1).max(2).min(num_parties);

    let mut sess = MpcSession::new(&party_ids, f_faults.max(1), dealer_count, rng)?;

    // Joint coin-flip for public matrices `rho` and `rho_b` (XOR of `dealer_count` parties' seeds).
    let mut rho = [0u8; 32];
    let mut rho_b = [0u8; 32];
    for d in 0..dealer_count {
        let mut r_part = [0u8; 32];
        let mut b_part = [0u8; 32];
        sess.party_rng(d).fill(&mut r_part);
        sess.party_rng(d).fill(&mut b_part);
        for i in 0..32 {
            rho[i] ^= r_part[i];
            rho_b[i] ^= b_part[i];
        }
    }
    let a_hat = expand_a(&rho);
    let pedersen_b_hat = expand_invertible_k_ntt(&rho_b, b"QTN-PEDERSEN-B-6X6-V3/");

    // 1. Sample `(s_1, s_2)` jointly mod 9 inside binary MPC (`L*256 + K*256 = 2,816` coeffs).
    let total_coeffs = (L + K) * 256;
    let modulus_eta = (2 * ETA + 1) as u8; // 9
    let mut dealer_bins: Vec<Vec<BitBatch>> = Vec::with_capacity(dealer_count);
    for d in 0..dealer_count {
        let mut raw: Vec<u8> = (0..total_coeffs)
            .map(|_| sess.party_rng(d).random_range(0..modulus_eta))
            .collect();
        let mut bits = Vec::with_capacity(4);
        for b in 0..4 {
            let mut bslice: Vec<u8> = raw.iter().map(|&v| (v >> b) & 1).collect();
            bits.push(sess.dealer_share_gf256(d, &bslice));
            bslice.zeroize();
        }
        raw.zeroize();
        dealer_bins.push(bits);
    }

    // Sum `dealer_count` 4-bit integers (`<= 8 * dealer_count <= 71` for `dealer_count <= 8`).
    let sum_bits = if dealer_count <= 8 { 6 } else { 8 };
    let sum_bin = sess.sum_many_binary(dealer_bins, sum_bits)?;
    let mod9_bits = if sum_bits == 6 {
        sess.reduce_mod_9(&sum_bin)?
    } else {
        let mut cur = sum_bin;
        for c in [144u32, 72, 36, 18, 9] {
            cur = sess.conditional_sub_const(&cur, c)?;
        }
        cur.truncate(4);
        cur
    };

    // Convert 4 binary bits to `F_q` in 1 batched B2A call, then form `u - ETA (mod q)`.
    let mut flat_bits = vec![Vec::with_capacity(total_coeffs * 4); num_parties];
    for b in 0..4 {
        for p in 0..num_parties {
            flat_bits[p].extend_from_slice(&mod9_bits[b].shares[p]);
        }
    }
    let flat_fq = sess.b2a_batch(&BitBatch::new(flat_bits))?;

    let mut s1_deg_d_sh = vec![vec![0i32; L * 256]; num_parties];
    let mut s2_deg_d_sh = vec![vec![0i32; K * 256]; num_parties];
    let eta_offset = mod_q(-ETA as i64);
    for p in 0..num_parties {
        let sh = &flat_fq.shares[p];
        let c_off = if sess.additive_2pc && p != 0 {
            0
        } else {
            eta_offset
        };
        for i in 0..total_coeffs {
            let b0 = sh[i] as i64;
            let b1 = sh[total_coeffs + i] as i64;
            let b2 = sh[2 * total_coeffs + i] as i64;
            let b3 = sh[3 * total_coeffs + i] as i64;
            let val = mod_q(b0 + 2 * b1 + 4 * b2 + 8 * b3 + c_off as i64);
            if i < L * 256 {
                s1_deg_d_sh[p][i] = val;
            } else {
                s2_deg_d_sh[p][i - L * 256] = val;
            }
        }
    }
    let s1_deg_d = FqBatch::new(s1_deg_d_sh);
    let mut s2_deg_d = FqBatch::new(s2_deg_d_sh);

    // 2. Compute `[t_full]_p = A * [s_1]_p + [s_2]_p (mod q)` locally (0 rounds!) and open ONLY `t_full`.
    let mut t_shares_polys: Vec<[Poly; K]> = Vec::with_capacity(num_parties);
    for p in 0..num_parties {
        let mut s1_p = fq_batch_to_party_polys::<L>(&s1_deg_d, p);
        let mut s2_p = fq_batch_to_party_polys::<K>(&s2_deg_d, p);
        let as1_p = mat_vec_mul(&a_hat, &s1_p);
        let t_p: [Poly; K] = core::array::from_fn(|k_idx| as1_p[k_idx].add(&s2_p[k_idx]));
        for poly in &mut s1_p {
            poly.zeroize();
        }
        for poly in &mut s2_p {
            poly.zeroize();
        }
        t_shares_polys.push(t_p);
    }
    // Wipe `[s_2]` immediately — never needed again!
    for s in &mut s2_deg_d.shares {
        s.zeroize();
    }
    drop(s2_deg_d);

    let t_batch = party_polys_to_fq_batch(&t_shares_polys);
    let t_flat = sess.open_fq(&t_batch)?;
    let t_full: [Poly; K] = core::array::from_fn(|k_idx| {
        Poly(core::array::from_fn(|n| t_flat[k_idx * 256 + n]))
    });
    let (t1, t0) = power2round_vec(&t_full);
    let pk_bytes = pk_encode(&rho, &t1);
    let tr = compute_tr(&pk_bytes);

    // 3. Lift `[s_1]` from degree `mpc_degree` to full threshold degree `(threshold - 1)` via
    //    dealerless `f + 1` zero-sharings (`Z(0) = 0`), preserving `s_1` while enforcing `t`-of-`n` privacy!
    let target_deg = threshold - 1;
    let s1_final = if target_deg > sess.mpc_degree {
        let zero_lift = sess.sample_fq_zero_sharing(L * 256, target_deg);
        sess.add_fq_batch(&s1_deg_d, &zero_lift)
    } else {
        s1_deg_d.clone()
    };

    // 4. Generate dealerless full-rank `K = 6` Pedersen blinding shares at degree `(threshold - 1)`.
    let mut blind_final = FqBatch::zeros(num_parties, K * 256);
    for d in 0..dealer_count {
        let mut b_d: Vec<i32> = (0..(K * 256))
            .map(|_| sess.party_rng(d).random_range(0..Q))
            .collect();
        let sh = sess.dealer_share_fq_deg(d, &b_d, target_deg);
        b_d.zeroize();
        blind_final = sess.add_fq_batch(&blind_final, &sh);
    }

    // 5. Bilateral pairwise PRF seeds & per-party Pedersen + Poseidon2 share commitments.
    let prf_books = setup_pairwise_prf_network(num_parties, rng);
    let mut s1_commitments = BTreeMap::new();
    let mut share_commitments = BTreeMap::new();
    let mut share_salts = BTreeMap::new();
    let mut replicas = BTreeMap::new();

    for (p, &id) in party_ids.iter().enumerate() {
        let s1_share = fq_batch_to_party_polys::<L>(&s1_final, p);
        let s1_blind = fq_batch_to_party_polys::<K>(&blind_final, p);
        let c_a = mat_vec_mul(&a_hat, &s1_share);
        let c_b = mat_vec_mul_k(&pedersen_b_hat, &s1_blind);
        let comm: [Poly; K] = core::array::from_fn(|k_idx| c_a[k_idx].add(&c_b[k_idx]));
        s1_commitments.insert(id, comm);

        let mut salt = [0u8; 32];
        sess.party_rng(p).fill(&mut salt);
        let coeffs_u64: Vec<u64> = s1_share
            .iter()
            .flat_map(|poly| poly.0.iter().map(|&c| c as u64))
            .collect();
        let poseidon_com = compute_share_commitment(
            key_slot_tag,
            ShareProfile::MlDsa65,
            1,
            id,
            &coeffs_u64,
            &salt,
        )?;
        share_commitments.insert(id, poseidon_com);
        share_salts.insert(id, salt);

        replicas.insert(
            id,
            ReplicaState {
                node_id: id,
                s1_share,
                s1_blind,
                prf_book: prf_books[&id].clone(),
            },
        );
    }

    let transcript = PqKeyTranscript {
        key_id: key_id.to_string(),
        threshold,
        num_parties,
        dealer_count,
        generation: 1,
        rho,
        a_hat,
        t_full,
        t1,
        t0,
        pk_bytes,
        tr,
        pedersen_b_hat,
        s1_commitments,
    };

    Ok(ProfileP2DkgOutput {
        transcript,
        replicas,
        share_commitments,
        share_salts,
        metrics: sess.metrics,
    })
}
