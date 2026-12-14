//! Vectorized Shamir + `daBit` + `edaBit` Multi-Party Computation Engine (`crates/qtn-mpc`).
//!
//! Implements the core zero-hardware-trust arithmetic & binary MPC primitives for
//! `arXiv:2601.20917` Profile P2 over:
//! - Arithmetic field `F_q` (`q = 8,380,417`, NIST FIPS 204 `ML-DSA-65` modulus)
//! - Binary extension field `GF(2^8)` (with `GF(2)` bits `{0, 1} ⊂ GF(2^8)` for 0-round XOR/NOT)
//!
//! ## Dealerless Security Model
//! - Every correlated random primitive (Damgård-Nielsen double-sharings, `daBit`s, `edaBit`s, and
//!   degree-lifting zero-sharings) is generated as the sum of `dealer_count = (n - t) + 1` (`f + 1`)
//!   independent parties' local randomness — **no single party ever observes the combined mask,
//!   bit, nonce, or secret**.
//! - For `m >= 3` parties (`3-of-5`, `5-of-7`, `9-of-13`, `11-of-16`), multiplications use
//!   honest-majority Damgård-Nielsen (DN) degree reduction with degree `d` (`2d + 1 <= m`) and
//!   Reed-Solomon degree-`d` / degree-`2d` syndrome verification on every opening.
//! - For `m == 2` (`2-of-3` online signing quorum), multiplications fall back cleanly to 2-party
//!   additive Beaver triples so every valid threshold committee shape (`t >= 2, n >= 3`) works.
//! - All secret share batches (`BitBatch`, `FqBatch`) implement `Drop` with `Zeroize`.

use crate::gf256::{gf256_mul, gf256_mul_xor_slice, sample_gf256_bytes, Gf256ShamirContext};
use qtn_core::ring::{mod_q, Q};
use qtn_core::shamir::{inv_mod_q, NodeId};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use zeroize::Zeroize;

/// Cumulative communication & round telemetry recorded during an MPC session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MpcMetrics {
    pub logical_rounds: u64,
    pub gf256_and_gates: u64,
    pub fq_multiplications: u64,
    pub dabits_consumed: u64,
    pub edabits_consumed: u64,
    pub wire_bytes_exchanged: u64,
}

/// Precomputed Shamir / Reed-Solomon linear-algebra context over `F_q` (`q = 8,380,417`).
#[derive(Clone, Debug)]
pub struct FqShamirContext {
    pub party_ids: Vec<NodeId>,
    pub degree: usize,
    pub rec_d_weights: Vec<i32>,
    pub rec_2d_weights: Option<Vec<i32>>,
    pub check_d_rows: Vec<(usize, Vec<i32>)>,
    pub check_2d_rows: Vec<(usize, Vec<i32>)>,
}

/// Division-free Barrett reduction modulo `Q = 8,380,417` for any `0 <= x < 2^56`.
#[inline(always)]
pub const fn barrett_mod_q_u64(x: u64) -> i32 {
    const Q_U64: u64 = Q as u64;
    const M56: u128 = (1u128 << 56) / (Q_U64 as u128); // `8_598_330_387`
    let q_est = ((x as u128 * M56) >> 56) as u64;
    let r = x - q_est * Q_U64;
    if r >= Q_U64 {
        (r - Q_U64) as i32
    } else {
        r as i32
    }
}

/// Computes Lagrange weights `L_i(eval_x)` over `F_q` for distinct 1-based `NodeId`s.
pub fn fq_lagrange_weights_at(xs: &[NodeId], eval_x: u32) -> Result<Vec<i32>, String> {
    if xs.is_empty() {
        return Err("FQ_EMPTY_POINTS".into());
    }
    let ex = eval_x as i64;
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi_u32) in xs.iter().enumerate() {
        let xi = xi_u32 as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for (j, &xj_u32) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi_u32 == xj_u32 {
                return Err(format!("FQ_DUPLICATE_POINT: {}", xi_u32));
            }
            let xj = xj_u32 as i64;
            num = mod_q(num * mod_q(ex - xj) as i64) as i64;
            den = mod_q(den * mod_q(xi - xj) as i64) as i64;
        }
        out.push(mod_q(num * (inv_mod_q(den as i32) as i64)));
    }
    Ok(out)
}

impl FqShamirContext {
    pub fn new(party_ids: &[NodeId], degree: usize) -> Result<Self, String> {
        if party_ids.len() <= degree {
            return Err(format!(
                "FQ_SHAMIR_TOO_FEW_PARTIES: {} parties for degree {}",
                party_ids.len(),
                degree
            ));
        }
        let rec_d_weights = fq_lagrange_weights_at(&party_ids[..=degree], 0)?;
        let mut check_d_rows = Vec::new();
        for k in (degree + 1)..party_ids.len() {
            check_d_rows.push((k, fq_lagrange_weights_at(&party_ids[..=degree], party_ids[k])?));
        }
        let deg2_need = 2 * degree + 1;
        let (rec_2d_weights, check_2d_rows) = if party_ids.len() >= deg2_need {
            let w = fq_lagrange_weights_at(&party_ids[..deg2_need], 0)?;
            let mut rows = Vec::new();
            for k in deg2_need..party_ids.len() {
                rows.push((k, fq_lagrange_weights_at(&party_ids[..deg2_need], party_ids[k])?));
            }
            (Some(w), rows)
        } else {
            (None, Vec::new())
        };
        Ok(Self {
            party_ids: party_ids.to_vec(),
            degree,
            rec_d_weights,
            rec_2d_weights,
            check_d_rows,
            check_2d_rows,
        })
    }

    /// Evaluates random degree-`deg` Shamir polynomials with constant terms `secrets` at all parties.
    pub fn share_vec<R: Rng>(&self, secrets: &[i32], deg: usize, rng: &mut R) -> Vec<Vec<i32>> {
        let m = self.party_ids.len();
        let len = secrets.len();
        let mut out = vec![vec![0i32; len]; m];
        if deg == 0 {
            for p in 0..m {
                out[p].copy_from_slice(secrets);
            }
            return out;
        }
        let mut coeffs = vec![vec![0i32; len]; deg];
        for c in &mut coeffs {
            for v in c.iter_mut() {
                *v = rng.random_range(0..Q);
            }
        }
        for (p, &id) in self.party_ids.iter().enumerate() {
            let x = id as u64;
            let dst = &mut out[p];
            dst.copy_from_slice(&coeffs[deg - 1]);
            for k in (0..(deg - 1)).rev() {
                let ck = &coeffs[k];
                for i in 0..len {
                    dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (ck[i] as u64));
                }
            }
            for i in 0..len {
                dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (secrets[i] as u64));
            }
        }
        for c in &mut coeffs {
            c.zeroize();
        }
        out
    }

    /// Reconstructs degree-`degree` `F_q` shares at `x = 0` with Reed-Solomon syndrome verification.
    pub fn open_degree_d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let len = shares[0].len();
        let need = self.degree + 1;
        for (k, row) in &self.check_d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!(
                        "FQ_RS_DEGREE_D_FAULT: party idx {} wire {} inconsistent",
                        k, i
                    ));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (self.rec_d_weights[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }

    /// Reconstructs degree-`2 * degree` `F_q` shares at `x = 0` with RS syndrome verification.
    pub fn open_degree_2d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let Some(rec_w) = &self.rec_2d_weights else {
            return Err("FQ_DEGREE_2D_REQUIRES_HONEST_MAJORITY".into());
        };
        let len = shares[0].len();
        let need = 2 * self.degree + 1;
        for (k, row) in &self.check_2d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!(
                        "FQ_RS_DEGREE_2D_FAULT: party idx {} wire {} inconsistent",
                        k, i
                    ));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (rec_w[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }
}

/// Vectorized batch of `len` shared bits (`{0, 1} ⊂ GF(2^8)`) across `m` isolated parties.
/// Layout: `shares[party_idx][wire_idx]`. Zeroized on drop.
#[derive(Clone)]
pub struct BitBatch {
    pub shares: Vec<Vec<u8>>,
}

impl BitBatch {
    pub fn new(shares: Vec<Vec<u8>>) -> Self {
        Self { shares }
    }

    pub fn zeros(num_parties: usize, len: usize) -> Self {
        Self {
            shares: vec![vec![0u8; len]; num_parties],
        }
    }

    pub fn constant(num_parties: usize, is_additive: bool, bits: &[u8]) -> Self {
        let mut shares = vec![vec![0u8; bits.len()]; num_parties];
        if is_additive {
            // Additive sharing: only party 0 holds the public constant; others hold 0.
            shares[0].copy_from_slice(bits);
        } else {
            // Shamir sharing: constant polynomial `f(x) = c` evaluates to `c` at every party.
            for p in 0..num_parties {
                shares[p].copy_from_slice(bits);
            }
        }
        Self { shares }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.shares.first().map_or(0, Vec::len)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn num_parties(&self) -> usize {
        self.shares.len()
    }
}

impl Drop for BitBatch {
    fn drop(&mut self) {
        for s in &mut self.shares {
            s.zeroize();
        }
    }
}

/// Vectorized batch of `len` shared `F_q` elements across `m` isolated parties.
/// Layout: `shares[party_idx][wire_idx]`. Zeroized on drop.
#[derive(Clone)]
pub struct FqBatch {
    pub shares: Vec<Vec<i32>>,
}

impl FqBatch {
    pub fn new(shares: Vec<Vec<i32>>) -> Self {
        Self { shares }
    }

    pub fn zeros(num_parties: usize, len: usize) -> Self {
        Self {
            shares: vec![vec![0i32; len]; num_parties],
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.shares.first().map_or(0, Vec::len)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn num_parties(&self) -> usize {
        self.shares.len()
    }
}

impl Drop for FqBatch {
    fn drop(&mut self) {
        for s in &mut self.shares {
            s.zeroize();
        }
    }
}

/// Multi-party execution context holding each party's **independent** PRNG (`party_rngs[p]`),
/// Shamir/RS tables, and communication metrics.
///
/// Crucially, no party ever reads another party's PRNG or raw secret input: every correlated
/// primitive (`DN` double-sharing, `daBit`, `edaBit`, `zero-sharing`) is assembled strictly by
/// summing independent shares contributed by `dealer_count` parties.
pub struct MpcSession {
    pub party_ids: Vec<NodeId>,
    /// True only for `m == 2` (2-party additive fallback); false for `m >= 3` honest-majority Shamir.
    pub additive_2pc: bool,
    pub mpc_degree: usize,
    pub dealer_count: usize,
    pub gf256: Option<Gf256ShamirContext>,
    pub fq: Option<FqShamirContext>,
    party_rngs: Vec<ChaCha20Rng>,
    pub metrics: MpcMetrics,
}

impl MpcSession {
    /// Initializes an isolated `m`-party MPC session with per-party independent RNG streams.
    ///
    /// - When `m >= 3`: selects Shamir degree `d = desired_privacy_f.min((m - 1) / 2).max(1)` so
    ///   `2d + 1 <= m` always holds (e.g., `d = 4` for `9-of-13` full committee and `9`-signer
    ///   online quorum; `d = 5` for `11-of-16` and `11`-signer quorum; `d = 1` for `3`-party).
    /// - When `m == 2`: uses 2-party additive sharing with Beaver triples.
    pub fn new<R: Rng>(
        party_ids: &[NodeId],
        desired_privacy_f: usize,
        dealer_count: usize,
        rng: &mut R,
    ) -> Result<Self, String> {
        let m = party_ids.len();
        if m < 2 {
            return Err(format!("MPC_SESSION_REQUIRES_AT_LEAST_2_PARTIES: got {}", m));
        }
        let mut party_rngs = Vec::with_capacity(m);
        for _ in 0..m {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            party_rngs.push(ChaCha20Rng::from_seed(seed));
            seed.zeroize();
        }
        let dealers = dealer_count.max(2).min(m);
        if m == 2 {
            return Ok(Self {
                party_ids: party_ids.to_vec(),
                additive_2pc: true,
                mpc_degree: 1,
                dealer_count: 2,
                gf256: None,
                fq: None,
                party_rngs,
                metrics: MpcMetrics::default(),
            });
        }
        let max_d = (m - 1) / 2;
        let d = desired_privacy_f.max(1).min(max_d);
        let gf256 = Gf256ShamirContext::new(party_ids, d)?;
        let fq = FqShamirContext::new(party_ids, d)?;
        Ok(Self {
            party_ids: party_ids.to_vec(),
            additive_2pc: false,
            mpc_degree: d,
            dealer_count: dealers,
            gf256: Some(gf256),
            fq: Some(fq),
            party_rngs,
            metrics: MpcMetrics::default(),
        })
    }

    #[inline]
    pub fn num_parties(&self) -> usize {
        self.party_ids.len()
    }

    /// Accesses party `p`'s private RNG (never shared with any other party).
    #[inline]
    pub fn party_rng(&mut self, p: usize) -> &mut ChaCha20Rng {
        &mut self.party_rngs[p]
    }

    /// Party `dealer_idx` shares a private `GF(2^8)` vector across all `m` parties.
    pub fn dealer_share_gf256(&mut self, dealer_idx: usize, secrets: &[u8]) -> BitBatch {
        let m = self.num_parties();
        let len = secrets.len();
        self.metrics.wire_bytes_exchanged += ((m - 1) * len) as u64;
        if self.additive_2pc {
            let r = sample_gf256_bytes(len, &mut self.party_rngs[dealer_idx]);
            let s1: Vec<u8> = secrets.iter().zip(r.iter()).map(|(&a, &b)| a ^ b).collect();
            return BitBatch::new(vec![r, s1]);
        }
        let ctx = self.gf256.as_ref().unwrap();
        let sh = ctx.share_vec(secrets, self.mpc_degree, &mut self.party_rngs[dealer_idx]);
        BitBatch::new(sh)
    }

    /// Party `dealer_idx` shares a private `F_q` vector at degree `deg` across all `m` parties.
    pub fn dealer_share_fq_deg(
        &mut self,
        dealer_idx: usize,
        secrets: &[i32],
        deg: usize,
    ) -> FqBatch {
        let m = self.num_parties();
        let len = secrets.len();
        self.metrics.wire_bytes_exchanged += ((m - 1) * len * 3) as u64;
        if self.additive_2pc {
            let mut r = vec![0i32; len];
            for v in &mut r {
                *v = self.party_rngs[dealer_idx].random_range(0..Q);
            }
            let s1: Vec<i32> = secrets
                .iter()
                .zip(r.iter())
                .map(|(&a, &b)| mod_q(a as i64 - b as i64))
                .collect();
            return FqBatch::new(vec![r, s1]);
        }
        let ctx = self.fq.as_ref().unwrap();
        let sh = ctx.share_vec(secrets, deg, &mut self.party_rngs[dealer_idx]);
        FqBatch::new(sh)
    }

    /// Party `dealer_idx` shares a private `F_q` vector at the session's MPC degree `d`.
    pub fn dealer_share_fq(&mut self, dealer_idx: usize, secrets: &[i32]) -> FqBatch {
        let d = self.mpc_degree;
        self.dealer_share_fq_deg(dealer_idx, secrets, d)
    }

    /// Dealerless zero-sharing at degree `target_deg` (`Z(0) = 0`) summed across `dealer_count`
    /// independent parties so lifting degree-`d` shares to degree-`(t - 1)` reveals 0 bits.
    pub fn sample_fq_zero_sharing(&mut self, len: usize, target_deg: usize) -> FqBatch {
        let m = self.num_parties();
        let zeros = vec![0i32; len];
        let mut acc = FqBatch::zeros(m, len);
        for d_idx in 0..self.dealer_count {
            let term = self.dealer_share_fq_deg(d_idx, &zeros, target_deg);
            for p in 0..m {
                for i in 0..len {
                    acc.shares[p][i] = mod_q(acc.shares[p][i] as i64 + term.shares[p][i] as i64);
                }
            }
        }
        self.metrics.logical_rounds += 1;
        acc
    }

    /// Opens a `BitBatch` with Reed-Solomon degree-`d` consistency checking (for `m >= 3`).
    pub fn open_bits(&mut self, batch: &BitBatch) -> Result<Vec<u8>, String> {
        let m = self.num_parties();
        let len = batch.len();
        self.metrics.logical_rounds += 1;
        self.metrics.wire_bytes_exchanged += (m * len) as u64;
        if self.additive_2pc {
            return Ok((0..len)
                .map(|i| batch.shares[0][i] ^ batch.shares[1][i])
                .collect());
        }
        self.gf256.as_ref().unwrap().open_degree_d(&batch.shares)
    }

    /// Opens an `FqBatch` with Reed-Solomon degree-`d` consistency checking (for `m >= 3`).
    pub fn open_fq(&mut self, batch: &FqBatch) -> Result<Vec<i32>, String> {
        let m = self.num_parties();
        let len = batch.len();
        self.metrics.logical_rounds += 1;
        self.metrics.wire_bytes_exchanged += (m * len * 3) as u64;
        if self.additive_2pc {
            return Ok((0..len)
                .map(|i| mod_q(batch.shares[0][i] as i64 + batch.shares[1][i] as i64))
                .collect());
        }
        self.fq.as_ref().unwrap().open_degree_d(&batch.shares)
    }

    // ---- 0-round local operations ----

    pub fn xor_batch(&self, a: &BitBatch, b: &BitBatch) -> BitBatch {
        let m = self.num_parties();
        let len = a.len();
        debug_assert_eq!(len, b.len());
        let mut out = vec![vec![0u8; len]; m];
        for p in 0..m {
            let ap = &a.shares[p];
            let bp = &b.shares[p];
            let op = &mut out[p];
            for i in 0..len {
                op[i] = ap[i] ^ bp[i];
            }
        }
        BitBatch::new(out)
    }

    pub fn xor_const_batch(&self, a: &BitBatch, c: &[u8]) -> BitBatch {
        let mut out = a.clone();
        if self.additive_2pc {
            for i in 0..c.len() {
                out.shares[0][i] ^= c[i];
            }
        } else {
            for p in 0..self.num_parties() {
                for i in 0..c.len() {
                    out.shares[p][i] ^= c[i];
                }
            }
        }
        out
    }

    pub fn not_batch(&self, a: &BitBatch) -> BitBatch {
        let mut out = a.clone();
        if self.additive_2pc {
            for v in &mut out.shares[0] {
                *v ^= 1;
            }
        } else {
            for p in 0..self.num_parties() {
                for v in &mut out.shares[p] {
                    *v ^= 1;
                }
            }
        }
        out
    }

    pub fn and_const_batch(&self, a: &BitBatch, c: &[u8]) -> BitBatch {
        let m = self.num_parties();
        let len = a.len();
        let mut out = vec![vec![0u8; len]; m];
        for p in 0..m {
            let ap = &a.shares[p];
            let op = &mut out[p];
            for i in 0..len {
                // `c[i]` is a public bit 0 or 1.
                let mask = 0u8.wrapping_sub(c[i] & 1);
                op[i] = ap[i] & mask;
            }
        }
        BitBatch::new(out)
    }

    pub fn add_fq_batch(&self, a: &FqBatch, b: &FqBatch) -> FqBatch {
        let m = self.num_parties();
        let len = a.len();
        let mut out = vec![vec![0i32; len]; m];
        for p in 0..m {
            for i in 0..len {
                out[p][i] = mod_q(a.shares[p][i] as i64 + b.shares[p][i] as i64);
            }
        }
        FqBatch::new(out)
    }

    pub fn sub_fq_batch(&self, a: &FqBatch, b: &FqBatch) -> FqBatch {
        let m = self.num_parties();
        let len = a.len();
        let mut out = vec![vec![0i32; len]; m];
        for p in 0..m {
            for i in 0..len {
                out[p][i] = mod_q(a.shares[p][i] as i64 - b.shares[p][i] as i64);
            }
        }
        FqBatch::new(out)
    }

    pub fn add_fq_const_batch(&self, a: &FqBatch, c: &[i32]) -> FqBatch {
        let mut out = a.clone();
        if self.additive_2pc {
            for i in 0..c.len() {
                out.shares[0][i] = mod_q(out.shares[0][i] as i64 + c[i] as i64);
            }
        } else {
            for p in 0..self.num_parties() {
                for i in 0..c.len() {
                    out.shares[p][i] = mod_q(out.shares[p][i] as i64 + c[i] as i64);
                }
            }
        }
        out
    }

    pub fn scale_fq_const_batch(&self, a: &FqBatch, s: i32) -> FqBatch {
        let s64 = mod_q(s as i64) as i64;
        let m = self.num_parties();
        let len = a.len();
        let mut out = vec![vec![0i32; len]; m];
        for p in 0..m {
            for i in 0..len {
                out[p][i] = mod_q(a.shares[p][i] as i64 * s64);
            }
        }
        FqBatch::new(out)
    }

    // ---- 1-round interactive multiplications ----

    /// Dealerless Damgård-Nielsen double-sharing `([r]_d, [r]_{2d})` over `GF(2^8)` generated
    /// by summing `dealer_count` independent parties' shares (zero trusted dealer).
    fn sample_gf256_dn_pair(&mut self, len: usize) -> (BitBatch, BitBatch) {
        let m = self.num_parties();
        let ctx = self.gf256.as_ref().unwrap().clone();
        let d = self.mpc_degree;
        let mut r_d = vec![vec![0u8; len]; m];
        let mut r_2d = vec![vec![0u8; len]; m];
        for dealer in 0..self.dealer_count {
            let mut secret = sample_gf256_bytes(len, &mut self.party_rngs[dealer]);
            let sh_d = ctx.share_vec(&secret, d, &mut self.party_rngs[dealer]);
            let sh_2d = ctx.share_vec(&secret, 2 * d, &mut self.party_rngs[dealer]);
            secret.zeroize();
            for p in 0..m {
                for i in 0..len {
                    r_d[p][i] ^= sh_d[p][i];
                    r_2d[p][i] ^= sh_2d[p][i];
                }
            }
        }
        (BitBatch::new(r_d), BitBatch::new(r_2d))
    }

    /// Vectorized 1-round `GF(2^8)` multiplication (`a & b` for `{0, 1}` bit batches).
    /// Uses Damgård-Nielsen degree reduction with Reed-Solomon degree-`2d` verification (`m >= 3`),
    /// or 2-party Beaver triples (`m == 2`).
    pub fn and_batch(&mut self, a: &BitBatch, b: &BitBatch) -> Result<BitBatch, String> {
        let m = self.num_parties();
        let len = a.len();
        debug_assert_eq!(len, b.len());
        if len == 0 {
            return Ok(BitBatch::zeros(m, 0));
        }
        self.metrics.logical_rounds += 1;
        self.metrics.gf256_and_gates += len as u64;
        self.metrics.wire_bytes_exchanged += (m * len) as u64;

        if self.additive_2pc {
            // 2-party Beaver triple `(u, v, w = u * v)` over GF(2^8).
            let mut u = sample_gf256_bytes(len, &mut self.party_rngs[0]);
            let mut v = sample_gf256_bytes(len, &mut self.party_rngs[1]);
            let mut w: Vec<u8> = (0..len).map(|i| gf256_mul(u[i], v[i])).collect();
            let u0 = sample_gf256_bytes(len, &mut self.party_rngs[0]);
            let u1: Vec<u8> = (0..len).map(|i| u[i] ^ u0[i]).collect();
            let v0 = sample_gf256_bytes(len, &mut self.party_rngs[1]);
            let v1: Vec<u8> = (0..len).map(|i| v[i] ^ v0[i]).collect();
            let w0 = sample_gf256_bytes(len, &mut self.party_rngs[0]);
            let w1: Vec<u8> = (0..len).map(|i| w[i] ^ w0[i]).collect();
            u.zeroize();
            v.zeroize();
            w.zeroize();

            let d: Vec<u8> = (0..len)
                .map(|i| a.shares[0][i] ^ u0[i] ^ a.shares[1][i] ^ u1[i])
                .collect();
            let e: Vec<u8> = (0..len)
                .map(|i| b.shares[0][i] ^ v0[i] ^ b.shares[1][i] ^ v1[i])
                .collect();
            let z0: Vec<u8> = (0..len)
                .map(|i| w0[i] ^ gf256_mul(d[i], v0[i]) ^ gf256_mul(e[i], u0[i]) ^ gf256_mul(d[i], e[i]))
                .collect();
            let z1: Vec<u8> = (0..len)
                .map(|i| w1[i] ^ gf256_mul(d[i], v1[i]) ^ gf256_mul(e[i], u1[i]))
                .collect();
            return Ok(BitBatch::new(vec![z0, z1]));
        }

        let (r_d, r_2d) = self.sample_gf256_dn_pair(len);
        let mut masked_2d = vec![vec![0u8; len]; m];
        for p in 0..m {
            gf256_mul_xor_slice(&a.shares[p], &b.shares[p], &r_2d.shares[p], &mut masked_2d[p]);
        }
        let opened_v = self.gf256.as_ref().unwrap().open_degree_2d(&masked_2d)?;
        for s in &mut masked_2d {
            s.zeroize();
        }
        let mut out = vec![vec![0u8; len]; m];
        for p in 0..m {
            let rd = &r_d.shares[p];
            let dst = &mut out[p];
            for i in 0..len {
                dst[i] = opened_v[i] ^ rd[i];
            }
        }
        Ok(BitBatch::new(out))
    }

    /// Vectorized 1-round `mux(sel, if_one, if_zero) = if_zero ^ (sel & (if_one ^ if_zero))`.
    pub fn mux_batch(
        &mut self,
        sel: &BitBatch,
        if_one: &BitBatch,
        if_zero: &BitBatch,
    ) -> Result<BitBatch, String> {
        let diff = self.xor_batch(if_one, if_zero);
        let masked = self.and_batch(sel, &diff)?;
        Ok(self.xor_batch(if_zero, &masked))
    }

    /// Dealerless Damgård-Nielsen double-sharing `([r]_d, [r]_{2d})` over `F_q`.
    fn sample_fq_dn_pair(&mut self, len: usize) -> (FqBatch, FqBatch) {
        let m = self.num_parties();
        let ctx = self.fq.as_ref().unwrap().clone();
        let d = self.mpc_degree;
        let mut r_d = vec![vec![0i32; len]; m];
        let mut r_2d = vec![vec![0i32; len]; m];
        for dealer in 0..self.dealer_count {
            let mut secret: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[dealer].random_range(0..Q))
                .collect();
            let sh_d = ctx.share_vec(&secret, d, &mut self.party_rngs[dealer]);
            let sh_2d = ctx.share_vec(&secret, 2 * d, &mut self.party_rngs[dealer]);
            secret.zeroize();
            for p in 0..m {
                for i in 0..len {
                    r_d[p][i] = mod_q(r_d[p][i] as i64 + sh_d[p][i] as i64);
                    r_2d[p][i] = mod_q(r_2d[p][i] as i64 + sh_2d[p][i] as i64);
                }
            }
        }
        (FqBatch::new(r_d), FqBatch::new(r_2d))
    }

    /// Vectorized 1-round `F_q` multiplication (`a * b mod q`).
    pub fn mul_fq_batch(&mut self, a: &FqBatch, b: &FqBatch) -> Result<FqBatch, String> {
        let m = self.num_parties();
        let len = a.len();
        debug_assert_eq!(len, b.len());
        if len == 0 {
            return Ok(FqBatch::zeros(m, 0));
        }
        self.metrics.logical_rounds += 1;
        self.metrics.fq_multiplications += len as u64;
        self.metrics.wire_bytes_exchanged += (m * len * 3) as u64;

        if self.additive_2pc {
            let mut u: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[0].random_range(0..Q))
                .collect();
            let mut v: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[1].random_range(0..Q))
                .collect();
            let mut w: Vec<i32> = (0..len)
                .map(|i| mod_q(u[i] as i64 * v[i] as i64))
                .collect();
            let u0: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[0].random_range(0..Q))
                .collect();
            let u1: Vec<i32> = (0..len).map(|i| mod_q(u[i] as i64 - u0[i] as i64)).collect();
            let v0: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[1].random_range(0..Q))
                .collect();
            let v1: Vec<i32> = (0..len).map(|i| mod_q(v[i] as i64 - v0[i] as i64)).collect();
            let w0: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[0].random_range(0..Q))
                .collect();
            let w1: Vec<i32> = (0..len).map(|i| mod_q(w[i] as i64 - w0[i] as i64)).collect();
            u.zeroize();
            v.zeroize();
            w.zeroize();

            let d: Vec<i32> = (0..len)
                .map(|i| {
                    mod_q(
                        a.shares[0][i] as i64 + a.shares[1][i] as i64
                            - u0[i] as i64
                            - u1[i] as i64,
                    )
                })
                .collect();
            let e: Vec<i32> = (0..len)
                .map(|i| {
                    mod_q(
                        b.shares[0][i] as i64 + b.shares[1][i] as i64
                            - v0[i] as i64
                            - v1[i] as i64,
                    )
                })
                .collect();
            let z0: Vec<i32> = (0..len)
                .map(|i| {
                    mod_q(
                        w0[i] as i64
                            + (d[i] as i64) * (v0[i] as i64)
                            + (e[i] as i64) * (u0[i] as i64)
                            + (d[i] as i64) * (e[i] as i64),
                    )
                })
                .collect();
            let z1: Vec<i32> = (0..len)
                .map(|i| {
                    mod_q(
                        w1[i] as i64
                            + (d[i] as i64) * (v1[i] as i64)
                            + (e[i] as i64) * (u1[i] as i64),
                    )
                })
                .collect();
            return Ok(FqBatch::new(vec![z0, z1]));
        }

        let (r_d, r_2d) = self.sample_fq_dn_pair(len);
        let mut masked_2d = vec![vec![0i32; len]; m];
        for p in 0..m {
            for i in 0..len {
                masked_2d[p][i] =
                    mod_q(a.shares[p][i] as i64 * b.shares[p][i] as i64 + r_2d.shares[p][i] as i64);
            }
        }
        let opened_v = self.fq.as_ref().unwrap().open_degree_2d(&masked_2d)?;
        for s in &mut masked_2d {
            s.zeroize();
        }
        let mut out = vec![vec![0i32; len]; m];
        for p in 0..m {
            for i in 0..len {
                out[p][i] = mod_q(opened_v[i] as i64 - r_d.shares[p][i] as i64);
            }
        }
        Ok(FqBatch::new(out))
    }

    /// Active-security check verifying every element of `bits` satisfies `x * (x ^ 1) == 0` in
    /// `GF(2^8)` (i.e., `x ∈ {0, 1}`), rejecting malicious non-binary share injections.
    pub fn verify_bits_binary(&mut self, bits: &BitBatch) -> Result<(), String> {
        let flipped = self.not_batch(bits);
        let prod = self.and_batch(bits, &flipped)?;
        let opened = self.open_bits(&prod)?;
        if let Some((idx, &v)) = opened.iter().enumerate().find(|(_, &v)| v != 0) {
            return Err(format!(
                "MPC_NON_BINARY_SHARE_DETECTED: wire {} failed x*(x+1)==0 (got {:#04x})",
                idx, v
            ));
        }
        Ok(())
    }

    // ---- Dealerless daBits & B2A ----

    /// Generates `len` dealerless `daBit`s `([b]_{GF(2^8)}, [b]_{F_q})` by XORing `dealer_count`
    /// independent parties' random bits in both domains (zero trusted dealer).
    pub fn sample_dabits(&mut self, len: usize) -> Result<(BitBatch, FqBatch), String> {
        let mut b_gf_vec = Vec::with_capacity(self.dealer_count);
        let mut b_fq_vec = Vec::with_capacity(self.dealer_count);
        for d in 0..self.dealer_count {
            let mut raw_bits: Vec<u8> = (0..len)
                .map(|_| self.party_rngs[d].random_range(0..2u8))
                .collect();
            let mut raw_fq: Vec<i32> = raw_bits.iter().map(|&b| b as i32).collect();
            b_gf_vec.push(self.dealer_share_gf256(d, &raw_bits));
            b_fq_vec.push(self.dealer_share_fq(d, &raw_fq));
            raw_bits.zeroize();
            raw_fq.zeroize();
        }
        // XOR in GF(2^8) (0 rounds).
        let mut gf_acc = b_gf_vec.remove(0);
        for next in b_gf_vec {
            gf_acc = self.xor_batch(&gf_acc, &next);
        }
        // Pairwise tree XOR in F_q: `a ⊕ b = a + b - 2*a*b (mod q)` (`ceil(log2(D))` rounds).
        let mut layer = b_fq_vec;
        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity((layer.len() + 1) / 2);
            let mut idx = 0;
            while idx + 1 < layer.len() {
                let a = &layer[idx];
                let b = &layer[idx + 1];
                let prod = self.mul_fq_batch(a, b)?;
                let sum = self.add_fq_batch(a, b);
                let two_ab = self.scale_fq_const_batch(&prod, 2);
                next_layer.push(self.sub_fq_batch(&sum, &two_ab));
                idx += 2;
            }
            if idx < layer.len() {
                next_layer.push(layer.pop().unwrap());
            }
            layer = next_layer;
        }
        self.metrics.dabits_consumed += len as u64;
        Ok((gf_acc, layer.pop().unwrap()))
    }

    /// Converts `len` shared bits from `GF(2^8)` to `F_q` in 1 round via dealerless `daBit`s.
    pub fn b2a_batch(&mut self, x_bits: &BitBatch) -> Result<FqBatch, String> {
        let len = x_bits.len();
        let (r_gf, r_fq) = self.sample_dabits(len)?;
        let masked = self.xor_batch(x_bits, &r_gf);
        let m_open = self.open_bits(&masked)?;
        // `[x]_{F_q} = m + (1 - 2*m) * [r]_{F_q} (mod q)` (0 rounds!).
        let m_parties = self.num_parties();
        let mut out = vec![vec![0i32; len]; m_parties];
        for i in 0..len {
            let mi = (m_open[i] & 1) as i32;
            let coeff = if mi == 1 { Q - 1 } else { 1 }; // 1 - 2*mi mod q
            for p in 0..m_parties {
                let term = mod_q(coeff as i64 * r_fq.shares[p][i] as i64);
                let c_add = if self.additive_2pc && p != 0 { 0 } else { mi };
                out[p][i] = mod_q(c_add as i64 + term as i64);
            }
        }
        Ok(FqBatch::new(out))
    }

    // ---- Parallel Binary Circuits (Kogge-Stone / CSA) ----

    /// Parallel Kogge-Stone prefix addition of two `w`-bit unsigned integers (`out_bits` output
    /// bits, `ceil(log2(out_bits))` rounds). Each `a[b]` is a `BitBatch` of `len` wires.
    pub fn add_binary(
        &mut self,
        a: &[BitBatch],
        b: &[BitBatch],
        out_bits: usize,
    ) -> Result<Vec<BitBatch>, String> {
        let len = a[0].len();
        let m = self.num_parties();
        let zero = BitBatch::zeros(m, len);
        let get_a = |k: usize| if k < a.len() { &a[k] } else { &zero };
        let get_b = |k: usize| if k < b.len() { &b[k] } else { &zero };

        // Initial propagate `p0[k] = a[k] ^ b[k]` (0 rounds) and generate `g0[k] = a[k] & b[k]` (1 batched round).
        let p0: Vec<BitBatch> = (0..out_bits)
            .map(|k| self.xor_batch(get_a(k), get_b(k)))
            .collect();
        let g0 = self.batch_and_slices(
            &(0..out_bits).map(|k| get_a(k)).collect::<Vec<_>>(),
            &(0..out_bits).map(|k| get_b(k)).collect::<Vec<_>>(),
        )?;

        let mut p = p0.clone();
        let mut g = g0;
        let mut dist = 1usize;
        while dist < out_bits {
            // Compute `(p_hi & g_lo)` and `(p_hi & p_lo)` in ONE batched round across all `k >= dist`!
            let mut lhs_vec = Vec::with_capacity(2 * (out_bits - dist));
            let mut rhs_vec = Vec::with_capacity(2 * (out_bits - dist));
            for k in dist..out_bits {
                lhs_vec.push(&p[k]);
                rhs_vec.push(&g[k - dist]);
                lhs_vec.push(&p[k]);
                rhs_vec.push(&p[k - dist]);
            }
            let prods = self.batch_and_slices(&lhs_vec, &rhs_vec)?;
            let mut next_p = p.clone();
            let mut next_g = g.clone();
            for (idx, k) in (dist..out_bits).enumerate() {
                next_g[k] = self.xor_batch(&g[k], &prods[2 * idx]);
                next_p[k] = prods[2 * idx + 1].clone();
            }
            p = next_p;
            g = next_g;
            dist <<= 1;
        }

        let mut sum = Vec::with_capacity(out_bits);
        sum.push(p0[0].clone());
        for k in 1..out_bits {
            sum.push(self.xor_batch(&p0[k], &g[k - 1]));
        }
        Ok(sum)
    }

    /// Parallel Kogge-Stone addition `a + c + carry_in` where `c` is a per-wire public constant
    /// (zero initial AND round because `g0[k] = a[k] & c[k]` is local!).
    pub fn add_const_binary(
        &mut self,
        a: &[BitBatch],
        c_vals: &[u32],
        carry_in: bool,
        out_bits: usize,
    ) -> Result<Vec<BitBatch>, String> {
        let len = a[0].len();
        let m = self.num_parties();
        let zero = BitBatch::zeros(m, len);
        let get_a = |k: usize| if k < a.len() { &a[k] } else { &zero };

        let mut p0 = Vec::with_capacity(out_bits);
        let mut g = Vec::with_capacity(out_bits);
        for k in 0..out_bits {
            let ck: Vec<u8> = c_vals.iter().map(|&v| ((v >> k) & 1) as u8).collect();
            let ak = get_a(k);
            p0.push(self.xor_const_batch(ak, &ck));
            g.push(self.and_const_batch(ak, &ck));
        }

        let mut p = p0.clone();
        // If `carry_in`, inject initial carry into bit 0: `g'[0] = g[0] ^ p[0]`, `sum[0] = p0[0] ^ 1`.
        if carry_in {
            g[0] = self.xor_batch(&g[0], &p0[0]);
        }

        let mut dist = 1usize;
        while dist < out_bits {
            let mut lhs_vec = Vec::with_capacity(2 * (out_bits - dist));
            let mut rhs_vec = Vec::with_capacity(2 * (out_bits - dist));
            for k in dist..out_bits {
                lhs_vec.push(&p[k]);
                rhs_vec.push(&g[k - dist]);
                lhs_vec.push(&p[k]);
                rhs_vec.push(&p[k - dist]);
            }
            let prods = self.batch_and_slices(&lhs_vec, &rhs_vec)?;
            let mut next_p = p.clone();
            let mut next_g = g.clone();
            for (idx, k) in (dist..out_bits).enumerate() {
                next_g[k] = self.xor_batch(&g[k], &prods[2 * idx]);
                next_p[k] = prods[2 * idx + 1].clone();
            }
            p = next_p;
            g = next_g;
            dist <<= 1;
        }

        let mut sum = Vec::with_capacity(out_bits);
        if carry_in {
            sum.push(self.not_batch(&p0[0]));
        } else {
            sum.push(p0[0].clone());
        }
        for k in 1..out_bits {
            sum.push(self.xor_batch(&p0[k], &g[k - 1]));
        }
        Ok(sum)
    }

    /// 3-to-2 Carry-Save Adder (1 single round of batched ANDs across all bits!) mapping three
    /// `w`-bit numbers `(x, y, z)` to `(sum_w, carry_w_plus_1)` such that `sum + carry == x + y + z`.
    pub fn csa_3to2(
        &mut self,
        x: &[BitBatch],
        y: &[BitBatch],
        z: &[BitBatch],
        w: usize,
    ) -> Result<(Vec<BitBatch>, Vec<BitBatch>), String> {
        let len = x[0].len();
        let m = self.num_parties();
        let zero = BitBatch::zeros(m, len);
        let gx = |k: usize| if k < x.len() { &x[k] } else { &zero };
        let gy = |k: usize| if k < y.len() { &y[k] } else { &zero };
        let gz = |k: usize| if k < z.len() { &z[k] } else { &zero };

        let x_xor_y: Vec<BitBatch> = (0..w).map(|k| self.xor_batch(gx(k), gy(k))).collect();
        let sum: Vec<BitBatch> = (0..w).map(|k| self.xor_batch(&x_xor_y[k], gz(k))).collect();

        // `carry[k+1] = (x & y) ^ ((x ^ y) & z)` -> 2 batched ANDs per bit in ONE round!
        let mut lhs = Vec::with_capacity(2 * w);
        let mut rhs = Vec::with_capacity(2 * w);
        for k in 0..w {
            lhs.push(gx(k));
            rhs.push(gy(k));
            lhs.push(&x_xor_y[k]);
            rhs.push(gz(k));
        }
        let prods = self.batch_and_slices(&lhs, &rhs)?;
        let mut carry = Vec::with_capacity(w + 1);
        carry.push(BitBatch::zeros(m, len));
        for k in 0..w {
            carry.push(self.xor_batch(&prods[2 * k], &prods[2 * k + 1]));
        }
        Ok((sum, carry))
    }

    /// Sums `D >= 2` unsigned binary numbers (`in_bits` each) using a CSA tree + 1 final
    /// Kogge-Stone addition into `out_bits` bits.
    pub fn sum_many_binary(
        &mut self,
        mut nums: Vec<Vec<BitBatch>>,
        out_bits: usize,
    ) -> Result<Vec<BitBatch>, String> {
        debug_assert!(nums.len() >= 2);
        while nums.len() > 2 {
            let mut next = Vec::with_capacity((nums.len() * 2 + 2) / 3);
            let mut idx = 0;
            while idx + 2 < nums.len() {
                let w = nums[idx]
                    .len()
                    .max(nums[idx + 1].len())
                    .max(nums[idx + 2].len())
                    .min(out_bits);
                let (mut s, mut c) = self.csa_3to2(&nums[idx], &nums[idx + 1], &nums[idx + 2], w)?;
                s.truncate(out_bits);
                c.truncate(out_bits);
                next.push(s);
                next.push(c);
                idx += 3;
            }
            while idx < nums.len() {
                next.push(nums[idx].clone());
                idx += 1;
            }
            nums = next;
        }
        self.add_binary(&nums[0], &nums[1], out_bits)
    }

    /// Exact unsigned comparison `x < limits[i]` (`x` is `w`-bit shared, `limits[i]` is public),
    /// taking `ceil(log2(w))` rounds and zero initial ANDs.
    pub fn lt_const_batch(&mut self, x: &[BitBatch], limits: &[u32]) -> Result<BitBatch, String> {
        let w = x.len();
        let len = x[0].len();
        let m = self.num_parties();

        let mut lt = Vec::with_capacity(w);
        let mut eq = Vec::with_capacity(w);
        for k in 0..w {
            let lk: Vec<u8> = limits.iter().map(|&v| ((v >> k) & 1) as u8).collect();
            let not_lk: Vec<u8> = lk.iter().map(|&b| b ^ 1).collect();
            let not_xk = self.not_batch(&x[k]);
            // `eq[k] = x[k] ^ lk ^ 1` (0 rounds), `lt[k] = (~x[k]) & lk` (0 rounds!).
            eq.push(self.xor_const_batch(&x[k], &not_lk));
            lt.push(self.and_const_batch(&not_xk, &lk));
        }

        // Parallel binary tree combining `(hi, lo)` -> `lt = lt_hi ^ (eq_hi & lt_lo)`, `eq = eq_hi & eq_lo`.
        while lt.len() > 1 {
            let pairs = lt.len() / 2;
            let mut lhs = Vec::with_capacity(2 * pairs);
            let mut rhs = Vec::with_capacity(2 * pairs);
            for p in 0..pairs {
                let lo = 2 * p;
                let hi = 2 * p + 1;
                lhs.push(&eq[hi]);
                rhs.push(&lt[lo]);
                lhs.push(&eq[hi]);
                rhs.push(&eq[lo]);
            }
            let prods = self.batch_and_slices(&lhs, &rhs)?;
            let mut next_lt = Vec::with_capacity((lt.len() + 1) / 2);
            let mut next_eq = Vec::with_capacity((eq.len() + 1) / 2);
            for p in 0..pairs {
                let hi = 2 * p + 1;
                next_lt.push(self.xor_batch(&lt[hi], &prods[2 * p]));
                next_eq.push(prods[2 * p + 1].clone());
            }
            if lt.len() % 2 == 1 {
                next_lt.push(lt.pop().unwrap());
                next_eq.push(eq.pop().unwrap());
            }
            lt = next_lt;
            eq = next_eq;
        }
        Ok(lt.pop().unwrap_or_else(|| BitBatch::zeros(m, len)))
    }

    /// Conditional subtraction of public constant `sub_c` if `x >= sub_c` (`w` bits).
    pub fn conditional_sub_const(
        &mut self,
        x: &[BitBatch],
        sub_c: u32,
    ) -> Result<Vec<BitBatch>, String> {
        let w = x.len();
        let len = x[0].len();
        let limits = vec![sub_c; len];
        let is_lt = self.lt_const_batch(x, &limits)?;
        let ge = self.not_batch(&is_lt);
        // Compute `x - sub_c` using two's complement `x + (~sub_c) + 1` on `w` bits.
        let mask_w = if w >= 32 { u32::MAX } else { (1u32 << w) - 1 };
        let inv_c = vec![(!sub_c) & mask_w; len];
        let diff = self.add_const_binary(x, &inv_c, true, w)?;

        // Mux all `w` bits in ONE single batched AND round!
        let ge_refs: Vec<&BitBatch> = vec![&ge; w];
        let diffs: Vec<BitBatch> = (0..w).map(|k| self.xor_batch(&diff[k], &x[k])).collect();
        let diff_refs: Vec<&BitBatch> = diffs.iter().collect();
        let masked = self.batch_and_slices(&ge_refs, &diff_refs)?;
        Ok((0..w).map(|k| self.xor_batch(&x[k], &masked[k])).collect())
    }

    /// Exact reduction of a 6-bit integer `S ∈ [0, 71]` modulo `9` (for dealerless DKG `U[-4, 4]`),
    /// returning 4 binary bits representing `S mod 9 ∈ [0, 8]`.
    pub fn reduce_mod_9(&mut self, s: &[BitBatch]) -> Result<Vec<BitBatch>, String> {
        let mut cur = s.to_vec();
        for c in [36u32, 18u32, 9u32] {
            cur = self.conditional_sub_const(&cur, c)?;
        }
        cur.truncate(4);
        Ok(cur)
    }

    // ---- Dealerless edaBits mod q & A2B ----

    /// Generates `len` dealerless 23-bit `edaBit`s `([r]_{F_q}, [r_0..r_{22}]_{GF(2^8)})` where
    /// `r` is uniform in `[0, Q - 1]` (zero trusted dealer: sum of `dealer_count` uniform values
    /// reduced modulo `Q` in both `F_q` and binary `GF(2^8)`).
    pub fn sample_edabits_mod_q(&mut self, len: usize) -> Result<(FqBatch, Vec<BitBatch>), String> {
        let d_cnt = self.dealer_count;
        let m = self.num_parties();
        let mut r_fq = FqBatch::zeros(m, len);
        let mut dealer_bins: Vec<Vec<BitBatch>> = Vec::with_capacity(d_cnt);

        for dealer in 0..d_cnt {
            let mut vals: Vec<i32> = (0..len)
                .map(|_| self.party_rngs[dealer].random_range(0..Q))
                .collect();
            let sh_fq = self.dealer_share_fq(dealer, &vals);
            r_fq = self.add_fq_batch(&r_fq, &sh_fq);

            let mut bits = Vec::with_capacity(23);
            for b in 0..23 {
                let mut bit_slice: Vec<u8> = vals.iter().map(|&v| ((v >> b) & 1) as u8).collect();
                bits.push(self.dealer_share_gf256(dealer, &bit_slice));
                bit_slice.zeroize();
            }
            vals.zeroize();
            dealer_bins.push(bits);
        }

        // Integer sum of `d_cnt` 23-bit values fits in `23 + ceil(log2(d_cnt))` bits.
        let extra = (usize::BITS - (d_cnt.saturating_sub(1)).leading_zeros()) as usize;
        let sum_bits = 23 + extra.max(1);
        let mut acc = self.sum_many_binary(dealer_bins, sum_bits)?;

        // Reduce modulo `Q` via `extra` conditional subtractions `(1 << k) * Q`.
        for k in (0..extra.max(1)).rev() {
            let sub_c = (Q as u32) << k;
            acc = self.conditional_sub_const(&acc, sub_c)?;
        }
        acc.truncate(23);
        self.metrics.edabits_consumed += len as u64;
        Ok((r_fq, acc))
    }

    /// Exact A2B conversion modulo `Q`: converts `[x]_{F_q}` (`x ∈ [0, Q - 1]`) into 23-bit binary
    /// shares `[x_0..x_{22}]_{GF(2^8)}` without leaking any bit of `x`.
    pub fn a2b_mod_q(&mut self, x_fq: &FqBatch) -> Result<Vec<BitBatch>, String> {
        let len = x_fq.len();
        let (r_fq, r_bits) = self.sample_edabits_mod_q(len)?;
        let masked_fq = self.add_fq_batch(x_fq, &r_fq);
        let c_open = self.open_fq(&masked_fq)?;
        let c_u32: Vec<u32> = c_open.iter().map(|&v| v as u32).collect();

        // Compute `24`-bit `c + (~r_23) + 1`:
        // bit 23 = `cout = 1` iff `c >= r`, so `borrow = !cout`; low 23 bits = `(c - r) mod 2^23`.
        let mut not_r: Vec<BitBatch> = r_bits.iter().map(|b| self.not_batch(b)).collect();
        not_r.push(BitBatch::zeros(self.num_parties(), len)); // bit 23 = 0
        let diff24 = self.add_const_binary(&not_r, &c_u32, true, 24)?;
        let borrow = self.not_batch(&diff24[23]);

        // Add `borrow * Q` modulo `2^23` (1 batched `and_const_batch`? Actually `borrow` is secret,
        // `Q` is public constant `0x7FE001`, so `borrow * Q_bit` is 0 rounds!).
        let m = self.num_parties();
        let zero = BitBatch::zeros(m, len);
        let q_cond: Vec<BitBatch> = (0..23)
            .map(|b| {
                if ((Q as u32) >> b) & 1 == 1 {
                    borrow.clone()
                } else {
                    zero.clone()
                }
            })
            .collect();
        self.add_binary(&diff24[..23], &q_cond, 23)
    }

    /// Exact FIPS 204 Algorithm 36 `HighBits(w)` in binary MPC (`w` is 23-bit binary in `[0, Q-1]`):
    /// 1. `t = (w + 127) >> 7` (16 bits)
    /// 2. `u = (t << 10) + t + (1 << 21)` (26 bits)
    /// 3. Return `u[22..26]` (4-bit `w_1 ∈ 0..=15`) — NEVER opens low bits of `w`!
    pub fn high_bits_binary(&mut self, w_23: &[BitBatch]) -> Result<[BitBatch; 4], String> {
        let len = w_23[0].len();
        let m = self.num_parties();
        let c127 = vec![127u32; len];
        let w_plus_127 = self.add_const_binary(w_23, &c127, false, 23)?;
        let t16 = &w_plus_127[7..23]; // 16 bits

        // `(t << 10) + t` (26 bits)
        let mut t_shl10 = Vec::with_capacity(26);
        for _ in 0..10 {
            t_shl10.push(BitBatch::zeros(m, len));
        }
        t_shl10.extend_from_slice(t16);
        let t_times_1025 = self.add_binary(&t_shl10, t16, 26)?;

        let c_pow21 = vec![1u32 << 21; len];
        let u26 = self.add_const_binary(&t_times_1025, &c_pow21, false, 26)?;
        Ok([
            u26[22].clone(),
            u26[23].clone(),
            u26[24].clone(),
            u26[25].clone(),
        ])
    }

    /// Batched `AND` reduction of all `len` wires in a `BitBatch` into a single 1-wire `BitBatch`
    /// (`ceil(log2(len))` rounds).
    pub fn and_reduce_all(&mut self, bits: &BitBatch) -> Result<BitBatch, String> {
        let m = self.num_parties();
        let mut cur = bits.clone();
        while cur.len() > 1 {
            let half = cur.len() / 2;
            let odd = cur.len() % 2 == 1;
            let mut lhs = vec![vec![0u8; half]; m];
            let mut rhs = vec![vec![0u8; half]; m];
            for p in 0..m {
                for i in 0..half {
                    lhs[p][i] = cur.shares[p][2 * i];
                    rhs[p][i] = cur.shares[p][2 * i + 1];
                }
            }
            let mut next = self.and_batch(&BitBatch::new(lhs), &BitBatch::new(rhs))?;
            if odd {
                let last = cur.len() - 1;
                for p in 0..m {
                    next.shares[p].push(cur.shares[p][last]);
                }
            }
            cur = next;
        }
        Ok(cur)
    }

    /// Exact binary tree population count summing all `len` single-bit wires in `bits` into a
    /// 1-wire `out_bits`-bit binary integer (`11` bits suffices for up to `2,047` bits).
    pub fn popcount_bits(
        &mut self,
        bits: &BitBatch,
        out_bits: usize,
    ) -> Result<Vec<BitBatch>, String> {
        let m = self.num_parties();
        let len = bits.len();
        if len == 0 {
            return Ok(vec![BitBatch::zeros(m, 1); out_bits]);
        }
        // Start with `len` 1-bit integers packed as `cur_width` BitBatches of length `cur_count`.
        let mut cur: Vec<BitBatch> = vec![bits.clone()];
        while cur[0].len() > 1 {
            let count = cur[0].len();
            let half = count / 2;
            let odd = count % 2 == 1;
            let w = cur.len();
            let next_w = (w + 1).min(out_bits);

            let mut left = Vec::with_capacity(w);
            let mut right = Vec::with_capacity(w);
            for b in 0..w {
                let mut l_sh = vec![vec![0u8; half]; m];
                let mut r_sh = vec![vec![0u8; half]; m];
                for p in 0..m {
                    for i in 0..half {
                        l_sh[p][i] = cur[b].shares[p][2 * i];
                        r_sh[p][i] = cur[b].shares[p][2 * i + 1];
                    }
                }
                left.push(BitBatch::new(l_sh));
                right.push(BitBatch::new(r_sh));
            }
            let mut summed = self.add_binary(&left, &right, next_w)?;
            if odd {
                let last = count - 1;
                for b in 0..next_w {
                    for p in 0..m {
                        let v = if b < w { cur[b].shares[p][last] } else { 0 };
                        summed[b].shares[p].push(v);
                    }
                }
            }
            cur = summed;
        }
        while cur.len() < out_bits {
            cur.push(BitBatch::zeros(m, 1));
        }
        Ok(cur)
    }

    /// Packs a slice of independent `(lhs_k, rhs_k)` `BitBatch` pairs into ONE single flat
    /// `and_batch` call (1 logical MPC round instead of `k` sequential rounds!).
    pub fn batch_and_slices(
        &mut self,
        lhs: &[&BitBatch],
        rhs: &[&BitBatch],
    ) -> Result<Vec<BitBatch>, String> {
        debug_assert_eq!(lhs.len(), rhs.len());
        if lhs.is_empty() {
            return Ok(Vec::new());
        }
        let m = self.num_parties();
        let total: usize = lhs.iter().map(|b| b.len()).sum();
        let mut flat_l = vec![Vec::with_capacity(total); m];
        let mut flat_r = vec![Vec::with_capacity(total); m];
        for (a, b) in lhs.iter().zip(rhs.iter()) {
            for p in 0..m {
                flat_l[p].extend_from_slice(&a.shares[p]);
                flat_r[p].extend_from_slice(&b.shares[p]);
            }
        }
        let prod = self.and_batch(&BitBatch::new(flat_l), &BitBatch::new(flat_r))?;
        let mut out = Vec::with_capacity(lhs.len());
        let mut offset = 0usize;
        for a in lhs {
            let n = a.len();
            let mut piece = Vec::with_capacity(m);
            for p in 0..m {
                piece.push(prod.shares[p][offset..offset + n].to_vec());
            }
            out.push(BitBatch::new(piece));
            offset += n;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::ring::{decompose, GAMMA2};

    #[test]
    fn edabit_a2b_and_high_bits_match_fips204_decompose_exact() {
        let ids: Vec<u32> = (1..=13).collect();
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let mut sess = MpcSession::new(&ids, 4, 5, &mut rng).unwrap();

        // Test tricky boundary values across `[0, Q - 1]` including bucket edges around `GAMMA2` and `Q - 1`.
        let mut inputs = vec![
            0,
            1,
            127,
            128,
            GAMMA2 - 1,
            GAMMA2,
            GAMMA2 + 1,
            2 * GAMMA2 - 1,
            2 * GAMMA2,
            2 * GAMMA2 + 1,
            Q - GAMMA2 - 1,
            Q - GAMMA2,
            Q - GAMMA2 + 1,
            Q - 2,
            Q - 1,
        ];
        for _ in 0..64 {
            inputs.push(rng.random_range(0..Q));
        }

        let x_sh = sess.dealer_share_fq(0, &inputs);
        let x_bits = sess.a2b_mod_q(&x_sh).unwrap();
        let mut recon = vec![0i32; inputs.len()];
        for b in 0..23 {
            let bit_open = sess.open_bits(&x_bits[b]).unwrap();
            for (i, &bit) in bit_open.iter().enumerate() {
                assert!(bit <= 1);
                recon[i] |= (bit as i32) << b;
            }
        }
        assert_eq!(recon, inputs, "edaBit A2B must reconstruct every mod-q value exactly");

        let w1_bits = sess.high_bits_binary(&x_bits).unwrap();
        let mut w1_open = vec![0i32; inputs.len()];
        for b in 0..4 {
            let bit_open = sess.open_bits(&w1_bits[b]).unwrap();
            for (i, &bit) in bit_open.iter().enumerate() {
                assert!(bit <= 1);
                w1_open[i] |= (bit as i32) << b;
            }
        }
        for (i, &v) in inputs.iter().enumerate() {
            assert_eq!(w1_open[i], decompose(v).0, "HighBits mismatch at v = {}", v);
        }
    }

    #[test]
    fn exhaustive_bucket_shift_formula_matches_fips204_decompose_across_all_z_q() {
        // Exhaustively verify for ALL 8,380,417 elements of Z_q that our 1-comparison bucket check
        // equals `decompose(r).0 == w1` bit-for-bit across all 16 buckets!
        let two_g2 = 2 * GAMMA2;
        for r in 0..Q {
            let actual_w1 = decompose(r).0;
            for w1 in [actual_w1, (actual_w1 + 1) & 15, (actual_w1 + 15) & 15] {
                let (shift, limit) = if w1 == 0 {
                    (GAMMA2, two_g2 + 1)
                } else {
                    (GAMMA2 - 1, two_g2)
                };
                let shifted = mod_q(r as i64 - (w1 as i64) * (two_g2 as i64) + shift as i64);
                let pred = shifted < limit;
                assert_eq!(
                    pred,
                    w1 == actual_w1,
                    "bucket mismatch at r={}, w1={}, actual={}",
                    r,
                    w1,
                    actual_w1
                );
            }
        }
    }

    #[test]
    fn dabits_mod9_lt_and_popcount_work_for_both_shamir_and_2pc() {
        for (ids, f, dealers) in [
            (vec![1u32, 2], 1usize, 2usize),
            (vec![1, 2, 3, 4, 5], 2, 3),
            ((1..=9u32).collect::<Vec<_>>(), 4, 5),
        ] {
            let mut rng = ChaCha20Rng::seed_from_u64(77 + ids.len() as u64);
            let mut sess = MpcSession::new(&ids, f, dealers, &mut rng).unwrap();

            // 1. B2A via daBits
            let bits_in: Vec<u8> = (0..32).map(|i| (i & 1) as u8).collect();
            let b_sh = sess.dealer_share_gf256(0, &bits_in);
            let fq_sh = sess.b2a_batch(&b_sh).unwrap();
            let fq_open = sess.open_fq(&fq_sh).unwrap();
            assert_eq!(
                fq_open,
                bits_in.iter().map(|&b| b as i32).collect::<Vec<_>>()
            );

            // 2. mod 9 reduction across all sums 0..=45
            let sums: Vec<u32> = (0..=45).collect();
            let s_bits: Vec<BitBatch> = (0..6)
                .map(|b| {
                    let sl: Vec<u8> = sums.iter().map(|&v| ((v >> b) & 1) as u8).collect();
                    sess.dealer_share_gf256(0, &sl)
                })
                .collect();
            let r9 = sess.reduce_mod_9(&s_bits).unwrap();
            let mut r9_open = vec![0u32; sums.len()];
            for b in 0..4 {
                let bo = sess.open_bits(&r9[b]).unwrap();
                for (i, &bit) in bo.iter().enumerate() {
                    r9_open[i] |= (bit as u32) << b;
                }
            }
            for (i, &s) in sums.iter().enumerate() {
                assert_eq!(r9_open[i], s % 9);
            }

            // 3. popcount
            let flags: Vec<u8> = (0..73).map(|i| if i % 3 == 0 { 1 } else { 0 }).collect();
            let expected_cnt: u32 = flags.iter().map(|&b| b as u32).sum();
            let f_sh = sess.dealer_share_gf256(0, &flags);
            let cnt_bits = sess.popcount_bits(&f_sh, 8).unwrap();
            let mut cnt = 0u32;
            for b in 0..8 {
                let bo = sess.open_bits(&cnt_bits[b]).unwrap();
                cnt |= (bo[0] as u32) << b;
            }
            assert_eq!(cnt, expected_cnt);
        }
    }
}
