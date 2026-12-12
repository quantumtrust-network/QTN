//! Finite-field and polynomial-evaluation algebra for dual-modulus accountable resharing
//! and online signing dispute proofs:
//! - `Fq6 = Z_q[u] / (u^6 - 7)` for FIPS 204 `ML-DSA-65` (`q = 8,380,417`; `q^6 ≈ 2^138.0`,
//!   giving `> 130` bits of bivariate Schwartz-Zippel soundness in a single challenge).
//! - `ZqC` (`Q_C = 2^52 - 4,095`) with 3 independent challenges (`> 131` bits soundness) for
//!   `PQ-vetKD`.

use crate::poseidon::{MLDSA_NUM_POLYS, Q_MLDSA, Q_VETKD, VETKD_NUM_POLYS};
use p3_goldilocks::Goldilocks;
use sha3::{Digest, Sha3_256};

/// Sextic non-residue `w = 7` mod `q = 8,380,417` (`u^6 - 7` is irreducible over `F_q`).
pub const FQ6_NONRESIDUE: u64 = 7;

/// Number of independent scalar challenges over `Z_{Q_C}` for `PQ-vetKD` (`(274 / Q_C)^3 < 2^-131.7`).
pub const VETKD_NUM_CHALLENGES: usize = 3;

/// Base-26 split constant (`B = 2^26`) for 2-limb mod-`Q_C` arithmetic (`B^2 = 2^52 ≡ 4095 mod Q_C`).
pub const VETKD_LIMB_BITS: u32 = 26;
pub const VETKD_LIMB_BASE: u64 = 1u64 << VETKD_LIMB_BITS;
pub const VETKD_LIMB_MASK: u64 = VETKD_LIMB_BASE - 1;
pub const VETKD_MOD_OFFSET: u64 = 4_095;

/// Modular exponentiation `base^exp mod m` using pure `u128` integer arithmetic.
pub fn pow_mod(mut base: u64, mut exp: u64, m: u64) -> u64 {
    let mut acc = 1u128;
    let m128 = m as u128;
    base %= m;
    let mut b = base as u128;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * b) % m128;
        }
        b = (b * b) % m128;
        exp >>= 1;
    }
    acc as u64
}

/// Multiplicative inverse `a^{-1} mod m` for prime `m` (`a != 0 mod m`).
pub fn inv_mod_prime(a: u64, m: u64) -> Result<u64, String> {
    let a = a % m;
    if a == 0 {
        return Err("INVERSE_OF_ZERO_MOD_PRIME".into());
    }
    Ok(pow_mod(a, m - 2, m))
}

/// Computes Lagrange interpolation weights `L_{eval_x, r}` over prime field `Z_m` for distinct
/// evaluation points `xs = [x_0, ..., x_{k-1}]` evaluated at `eval_x`:
/// `sum_r L_{eval_x, r} * g(x_r) ≡ g(eval_x) (mod m)` for any polynomial `g` of degree `< k`.
pub fn lagrange_weights_at(xs: &[u32], eval_x: u32, m: u64) -> Result<Vec<u64>, String> {
    if xs.is_empty() {
        return Err("EMPTY_LAGRANGE_POINT_SET".into());
    }
    let m128 = m as u128;
    let ex = (eval_x as u64) % m;
    let mut weights = Vec::with_capacity(xs.len());
    for (i, &xi_u32) in xs.iter().enumerate() {
        let xi = (xi_u32 as u64) % m;
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &xj_u32) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            let xj = (xj_u32 as u64) % m;
            if xi == xj {
                return Err("DUPLICATE_LAGRANGE_POINT".into());
            }
            let n_term = (ex + m - xj) % m;
            let d_term = (xi + m - xj) % m;
            num = (num * n_term as u128) % m128;
            den = (den * d_term as u128) % m128;
        }
        let den_inv = inv_mod_prime(den as u64, m)? as u128;
        weights.push(((num * den_inv) % m128) as u64);
    }
    Ok(weights)
}

/// Element of `F_{q^6} = Z_q[u] / (u^6 - 7)` with canonical coefficients in `[0, Q_MLDSA)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Fq6(pub [u64; 6]);

impl zeroize::Zeroize for Fq6 {
    fn zeroize(&mut self) {
        self.0.zeroize()
    }
}

impl Fq6 {
    pub const ZERO: Self = Self([0; 6]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0, 0]);

    pub const fn from_base(v: u64) -> Self {
        Self([v % Q_MLDSA, 0, 0, 0, 0, 0])
    }

    pub fn to_goldilocks(self) -> [Goldilocks; 6] {
        core::array::from_fn(|i| Goldilocks::new(self.0[i]))
    }

    pub fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| (self.0[i] + rhs.0[i]) % Q_MLDSA))
    }

    pub fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| {
            (self.0[i] + Q_MLDSA - (rhs.0[i] % Q_MLDSA)) % Q_MLDSA
        }))
    }

    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    pub fn scale(self, s: u64) -> Self {
        let s = (s % Q_MLDSA) as u128;
        let q = Q_MLDSA as u128;
        Self(core::array::from_fn(|i| ((self.0[i] as u128 * s) % q) as u64))
    }

    pub fn mul(self, rhs: Self) -> Self {
        let mut acc = [0u128; 6];
        let q = Q_MLDSA as u128;
        let w = FQ6_NONRESIDUE as u128;
        for i in 0..6 {
            for j in 0..6 {
                let prod = self.0[i] as u128 * rhs.0[j] as u128;
                if i + j < 6 {
                    acc[i + j] += prod;
                } else {
                    acc[i + j - 6] += w * prod;
                }
            }
        }
        Self(core::array::from_fn(|k| (acc[k] % q) as u64))
    }

    pub fn pow(mut self, mut exp: u64) -> Self {
        let mut acc = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(self);
            }
            self = self.mul(self);
            exp >>= 1;
        }
        acc
    }

    /// Evaluates a single 256-coefficient polynomial over `Z_q` at `alpha` in Horner order:
    /// `sum_{k=0}^{255} coeffs[k] * alpha^{255 - k}`.
    pub fn eval_poly_256(coeffs: &[u64], alpha: Self) -> Self {
        debug_assert_eq!(coeffs.len(), 256);
        let mut acc = Self::ZERO;
        for &c in coeffs {
            acc = acc.mul(alpha).add(Self::from_base(c));
        }
        acc
    }

    /// Evaluates a 5-polynomial `ML-DSA-65` share (`1,280` coeffs) with bivariate folding
    /// `(alpha, gamma)` matching `MlDsaLinearAir` row-for-row:
    /// `sum_{l=0}^{4} gamma^{4 - l} * eval_poly_256(poly_l, alpha)`.
    pub fn eval_mldsa_share(coeffs: &[u64], alpha: Self, gamma: Self) -> Self {
        debug_assert_eq!(coeffs.len(), MLDSA_NUM_POLYS * 256);
        let mut block_acc = Self::ZERO;
        for poly in coeffs.chunks_exact(256) {
            let poly_eval = Self::eval_poly_256(poly, alpha);
            block_acc = block_acc.mul(gamma).add(poly_eval);
        }
        block_acc
    }

    /// Evaluates a single 256-coefficient polynomial in **ascending** power order
    /// `p(x) = sum_{k=0}^{255} coeffs[k] * x^k` (for negacyclic convolution check where
    /// `eval_poly_256(coeffs, alpha)` equals `alpha^255 * p(alpha^{-1})`, or equivalently
    /// reversing `c` matches Horner order!).
    ///
    /// Note: For polynomial multiplication `c(X) * s(X) = v(X) + (X^256 + 1) * q(X)`,
    /// reversing all coefficients gives `X^510 * (c(1/X) s(1/X) - ...)`:
    /// Specifically, let `rev_d(p)(X) = X^d p(1/X) = sum_{k=0}^d p[k] X^{d - k}`.
    /// Then `eval_poly_256(s, alpha) == rev_255(s)(alpha)`!
    /// And:
    /// `rev_255(c)(alpha) * rev_255(s)(alpha) + alpha^255 * rev_255(y - v)(alpha)`
    /// `== (1 + alpha^256) * rev_254_padded(q)(alpha)` (wait: check exact powers of `alpha`!).
    ///
    /// Let's verify exact identity for `c(X) * s(X) + y(X) - v(X) = (X^256 + 1) * q(X)` where
    /// `deg(c), deg(s), deg(y), deg(v), deg(q) <= 255`:
    /// Substitute `X = alpha^{-1}` and multiply both sides by `alpha^511`:
    /// - `alpha^511 * c(alpha^{-1}) * s(alpha^{-1}) = alpha * [alpha^255 c(alpha^{-1})] * [alpha^255 s(alpha^{-1})]`
    ///   `= alpha * eval_poly_256(c, alpha) * eval_poly_256(s, alpha)`
    /// - `alpha^511 * (y(alpha^{-1}) - v(alpha^{-1})) = alpha^256 * [eval_poly_256(y, alpha) - eval_poly_256(v, alpha)]`
    /// - `alpha^511 * (alpha^{-256} + 1) * q(alpha^{-1}) = (1 + alpha^256) * eval_poly_256(q, alpha)`!
    /// Therefore:
    /// `(alpha * eval_poly_256(c, alpha)) * eval_poly_256(s, alpha)`
    /// `+ alpha^256 * eval_poly_256(y, alpha)`
    /// `- (1 + alpha^256) * eval_poly_256(q, alpha)`
    /// `== alpha^256 * eval_poly_256(v, alpha)`!!
    ///
    /// Every single polynomial (`s`, `y`, `q`, `v`) uses the EXACT SAME `eval_poly_256(_, alpha)`
    /// Horner evaluation!
    pub fn eval_sign_dispute_weights(
        c_prime: &[u64; 256],
        alpha: Self,
    ) -> (Self, Self, Self) {
        let c_eval = Self::eval_poly_256(c_prime, alpha);
        let w_s = alpha.mul(c_eval);
        let alpha_256 = alpha.pow(256);
        let w_y = alpha_256;
        let w_q = Self::ONE.add(alpha_256).neg();
        (w_s, w_y, w_q)
    }
}

/// Computes the exact quotient polynomial `q_wrap(X)` of degree `<= 255` over `Z_q[X]` such that
/// `c_prime(X) * s(X) + y(X) - v_pub(X) == (X^256 + 1) * q_wrap(X)` in `Z_q[X]`.
/// Returns `Err` if `(c_prime * s + y) mod (X^256 + 1, q) != v_pub`.
pub fn compute_negacyclic_quotient(
    c_prime: &[u64; 256],
    s: &[u64; 256],
    y: &[u64; 256],
    v_pub: &[u64; 256],
) -> Result<[u64; 256], String> {
    let q = Q_MLDSA as u128;
    let mut prod = [0u128; 512];
    for i in 0..256 {
        let ci = (c_prime[i] % Q_MLDSA) as u128;
        for j in 0..256 {
            prod[i + j] += ci * ((s[j] % Q_MLDSA) as u128);
        }
    }
    let mut full = [0u64; 512];
    for k in 0..512 {
        let mut v = (prod[k] % q) as u64;
        if k < 256 {
            v = (v + (y[k] % Q_MLDSA) + Q_MLDSA - (v_pub[k] % Q_MLDSA)) % Q_MLDSA;
        }
        full[k] = v;
    }
    // Check divisibility by `X^256 + 1`: `full(X) = (X^256 + 1) * q_wrap(X)` iff
    // `q_wrap[k] == full[k + 256]` AND `full[k] == full[k + 256]` for every `k in 0..256`.
    let mut q_wrap = [0u64; 256];
    for k in 0..256 {
        if full[k] != full[k + 256] {
            return Err(format!(
                "SIGN_DISPUTE_RELATION_UNSATISFIED: negacyclic mismatch at coeff {}",
                k
            ));
        }
        q_wrap[k] = full[k + 256];
    }
    Ok(q_wrap)
}

/// Splits a canonical `[0, Q_C)` value into two 26-bit limbs `(lo, hi)`.
pub const fn split_qc_26(v: u64) -> (u64, u64) {
    (v & VETKD_LIMB_MASK, v >> VETKD_LIMB_BITS)
}

/// Recombines two 26-bit limbs `(lo, hi)` into a `u64`.
pub const fn combine_qc_26(lo: u64, hi: u64) -> u64 {
    lo | (hi << VETKD_LIMB_BITS)
}

/// Modular addition over `Z_{Q_C}`.
#[inline]
pub fn add_qc(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % (Q_VETKD as u128)) as u64
}

/// Modular subtraction over `Z_{Q_C}`.
#[inline]
pub fn sub_qc(a: u64, b: u64) -> u64 {
    ((a as u128 + Q_VETKD as u128 - (b as u128 % Q_VETKD as u128)) % (Q_VETKD as u128)) as u64
}

/// Modular multiplication over `Z_{Q_C}`.
#[inline]
pub fn mul_qc(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % (Q_VETKD as u128)) as u64
}

/// Evaluates a single 256-coeff `PQ-vetKD` polynomial at `alpha ∈ Z_{Q_C}` in Horner order.
pub fn eval_poly_256_qc(coeffs: &[u64], alpha: u64) -> u64 {
    debug_assert_eq!(coeffs.len(), 256);
    let mut acc = 0u64;
    for &c in coeffs {
        acc = add_qc(mul_qc(acc, alpha), c);
    }
    acc
}

/// Evaluates a 20-polynomial `PQ-vetKD` share (`5,120` coeffs) with bivariate folding
/// `(alpha, gamma)` matching `VetKdLinearAir` row-for-row.
pub fn eval_vetkd_share_qc(coeffs: &[u64], alpha: u64, gamma: u64) -> u64 {
    debug_assert_eq!(coeffs.len(), VETKD_NUM_POLYS * 256);
    let mut block_acc = 0u64;
    for poly in coeffs.chunks_exact(256) {
        let poly_eval = eval_poly_256_qc(poly, alpha);
        block_acc = add_qc(mul_qc(block_acc, gamma), poly_eval);
    }
    block_acc
}

/// Deterministic Fiat-Shamir XOF stream built on counter-mode `SHA3-256` for deriving
/// post-commitment Schwartz-Zippel challenges `(alpha, gamma, mu_x)`.
pub struct FsChallengeStream {
    seed: [u8; 32],
    counter: u64,
}

impl FsChallengeStream {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    fn next_block(&mut self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-ZK-FS-XOF-V1|");
        h.update(self.seed);
        h.update(self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        h.finalize().into()
    }

    /// Samples a uniform element in `[0, modulus)` via unbiased rejection sampling.
    pub fn sample_mod(&mut self, modulus: u64) -> u64 {
        let mask = modulus.next_power_of_two() - 1;
        loop {
            let blk = self.next_block();
            for chunk in blk.chunks_exact(8) {
                let v = u64::from_le_bytes(chunk.try_into().unwrap()) & mask;
                if v < modulus {
                    return v;
                }
            }
        }
    }

    /// Samples a uniform nonzero element of `F_{q^6}`.
    pub fn sample_fq6(&mut self) -> Fq6 {
        loop {
            let elem = Fq6(core::array::from_fn(|_| self.sample_mod(Q_MLDSA)));
            if elem != Fq6::ZERO {
                return elem;
            }
        }
    }

    /// Samples a uniform nonzero element of `Z_{Q_C}`.
    pub fn sample_qc_nonzero(&mut self) -> u64 {
        loop {
            let v = self.sample_mod(Q_VETKD);
            if v != 0 {
                return v;
            }
        }
    }
}

/// Builds the combined per-block Reed-Solomon parity-check weights `(W_0, W_1, ..., W_{n'})`
/// over `F_{q^6}` from public target member IDs `[1..=n']`, `target_threshold = t'`, and
/// random parity multipliers `mu_x` (for `x = 0` and `x in {t'+1 ..= n'}`).
///
/// The linear relation `sum_{j=0}^{n'} W_j * F_j == 0` holds for a uniform `mu` iff every
/// parity equation `F_x == sum_{r=1}^{t'} L_{x, r} * F_r` holds simultaneously.
pub fn build_deal_weights_fq6(
    target_threshold: usize,
    target_ids: &[u32],
    stream: &mut FsChallengeStream,
) -> Result<Vec<Fq6>, String> {
    if target_threshold < 2 || target_threshold > target_ids.len() {
        return Err("INVALID_DEAL_THRESHOLD".into());
    }
    let n_prime = target_ids.len();
    let basis = &target_ids[..target_threshold];
    let mut weights = vec![Fq6::ZERO; n_prime + 1];

    // Parity check for x = 0 (`s = g(0)` vs `g(x_1)..g(x_{t'})`):
    let mu_0 = stream.sample_fq6();
    weights[0] = mu_0;
    let l0 = lagrange_weights_at(basis, 0, Q_MLDSA)?;
    for r in 0..target_threshold {
        weights[1 + r] = weights[1 + r].sub(mu_0.scale(l0[r]));
    }

    // Parity checks for each redundant point `x = target_ids[idx]` (`idx >= target_threshold`):
    for idx in target_threshold..n_prime {
        let mu_x = stream.sample_fq6();
        weights[1 + idx] = mu_x;
        let lx = lagrange_weights_at(basis, target_ids[idx], Q_MLDSA)?;
        for r in 0..target_threshold {
            weights[1 + r] = weights[1 + r].sub(mu_x.scale(lx[r]));
        }
    }

    Ok(weights)
}

/// Builds the combined per-block Reed-Solomon parity-check weights for `PQ-vetKD` across
/// `VETKD_NUM_CHALLENGES = 3` independent scalar `Z_{Q_C}` challenge tuples.
pub fn build_deal_weights_qc(
    target_threshold: usize,
    target_ids: &[u32],
    stream: &mut FsChallengeStream,
) -> Result<Vec<[u64; VETKD_NUM_CHALLENGES]>, String> {
    if target_threshold < 2 || target_threshold > target_ids.len() {
        return Err("INVALID_DEAL_THRESHOLD".into());
    }
    let n_prime = target_ids.len();
    let basis = &target_ids[..target_threshold];
    let l0 = lagrange_weights_at(basis, 0, Q_VETKD)?;
    let mut l_extra = Vec::with_capacity(n_prime - target_threshold);
    for &id in &target_ids[target_threshold..] {
        l_extra.push(lagrange_weights_at(basis, id, Q_VETKD)?);
    }

    let mut weights = vec![[0u64; VETKD_NUM_CHALLENGES]; n_prime + 1];
    for ch in 0..VETKD_NUM_CHALLENGES {
        let mu_0 = stream.sample_qc_nonzero();
        weights[0][ch] = mu_0;
        for r in 0..target_threshold {
            let term = mul_qc(mu_0, l0[r]);
            weights[1 + r][ch] = sub_qc(weights[1 + r][ch], term);
        }
        for (e_idx, lx) in l_extra.iter().enumerate() {
            let idx = target_threshold + e_idx;
            let mu_x = stream.sample_qc_nonzero();
            weights[1 + idx][ch] = mu_x;
            for r in 0..target_threshold {
                let term = mul_qc(mu_x, lx[r]);
                weights[1 + r][ch] = sub_qc(weights[1 + r][ch], term);
            }
        }
    }

    Ok(weights)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fq6_nonresidue_is_irreducible_and_mul_associative() {
        assert_eq!(pow_mod(FQ6_NONRESIDUE, (Q_MLDSA - 1) / 2, Q_MLDSA), Q_MLDSA - 1);
        assert_ne!(pow_mod(FQ6_NONRESIDUE, (Q_MLDSA - 1) / 3, Q_MLDSA), 1);

        let mut s = FsChallengeStream::from_seed([0x11u8; 32]);
        let a = s.sample_fq6();
        let b = s.sample_fq6();
        let c = s.sample_fq6();
        assert_eq!(a.mul(b).mul(c), a.mul(b.mul(c)));
        assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
    }

    #[test]
    fn deal_parity_weights_vanish_on_valid_degree_and_fail_on_forged() {
        // Degree-2 polynomial (threshold 3) evaluated at 0, 1, 2, 3, 4, 5.
        let poly = |x: u64| (1234 + 5678 * x + 91011 * x * x) % Q_MLDSA;
        let evals: Vec<Fq6> = (0..=5u64).map(|x| Fq6::from_base(poly(x))).collect();
        let mut s = FsChallengeStream::from_seed([0x22u8; 32]);
        let w = build_deal_weights_fq6(3, &[1, 2, 3, 4, 5], &mut s).unwrap();
        let sum = evals
            .iter()
            .zip(w.iter())
            .fold(Fq6::ZERO, |acc, (&e, &wi)| acc.add(e.mul(wi)));
        assert_eq!(sum, Fq6::ZERO);

        // Corrupt evaluation at x = 0 (forged g(0)) -> non-zero!
        let mut bad = evals.clone();
        bad[0] = bad[0].add(Fq6::ONE);
        let bad_sum = bad
            .iter()
            .zip(w.iter())
            .fold(Fq6::ZERO, |acc, (&e, &wi)| acc.add(e.mul(wi)));
        assert_ne!(bad_sum, Fq6::ZERO);

        // Degree-3 polynomial (> threshold-1 = 2) -> non-zero!
        let deg3 = |x: u64| (1234 + 5678 * x + 91011 * x * x + 7 * x * x * x) % Q_MLDSA;
        let evals3: Vec<Fq6> = (0..=5u64).map(|x| Fq6::from_base(deg3(x))).collect();
        let bad_sum3 = evals3
            .iter()
            .zip(w.iter())
            .fold(Fq6::ZERO, |acc, (&e, &wi)| acc.add(e.mul(wi)));
        assert_ne!(bad_sum3, Fq6::ZERO);
    }

    #[test]
    fn negacyclic_quotient_matches_eval_identity() {
        let mut s_stream = FsChallengeStream::from_seed([0x33u8; 32]);
        let c_prime: [u64; 256] = core::array::from_fn(|_| s_stream.sample_mod(Q_MLDSA));
        let s: [u64; 256] = core::array::from_fn(|_| s_stream.sample_mod(Q_MLDSA));
        let y: [u64; 256] = core::array::from_fn(|_| s_stream.sample_mod(Q_MLDSA));

        // Compute honest v_pub = (c_prime * s + y) mod (X^256 + 1, q).
        let mut v_pub = [0u64; 256];
        for i in 0..256 {
            for j in 0..256 {
                let prod = (c_prime[i] as u128 * s[j] as u128) % (Q_MLDSA as u128);
                if i + j < 256 {
                    v_pub[i + j] = (v_pub[i + j] + prod as u64) % Q_MLDSA;
                } else {
                    v_pub[i + j - 256] =
                        (v_pub[i + j - 256] + Q_MLDSA - prod as u64) % Q_MLDSA;
                }
            }
        }
        for k in 0..256 {
            v_pub[k] = (v_pub[k] + y[k]) % Q_MLDSA;
        }

        let q_wrap = compute_negacyclic_quotient(&c_prime, &s, &y, &v_pub).unwrap();
        let alpha = s_stream.sample_fq6();
        let (w_s, w_y, w_q) = Fq6::eval_sign_dispute_weights(&c_prime, alpha);
        let lhs = w_s
            .mul(Fq6::eval_poly_256(&s, alpha))
            .add(w_y.mul(Fq6::eval_poly_256(&y, alpha)))
            .add(w_q.mul(Fq6::eval_poly_256(&q_wrap, alpha)));
        let rhs = w_y.mul(Fq6::eval_poly_256(&v_pub, alpha));
        assert_eq!(lhs, rhs);
    }
}
