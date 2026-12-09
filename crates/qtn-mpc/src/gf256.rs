//! Constant-time `GF(2^8)` (`F_2[x] / (x^8 + x^4 + x^3 + x + 1)`, AES irreducible `0x11B`)
//! arithmetic, Shamir secret sharing, Lagrange interpolation, and Reed-Solomon degree consistency
//! verification for `arXiv:2601.20917` Profile P2 binary MPC (`crates/qtn-mpc`).
//!
//! Embedding `GF(2)` bits `{0, 1} ⊂ GF(2^8)` enables `O(n)` Shamir sharing for up to `255`
//! parties with **0-round local XOR/NOT** (`a ^ b`, `a ^ 1`), constant-time branchless `AND`
//! (`gf256_mul`), and deterministic Reed-Solomon degree-`d` / degree-`2d` syndrome verification
//! detecting active share tampering whenever `n > deg + 1`.

use rand::{Rng, RngExt};

/// AES field reduction polynomial `x^8 + x^4 + x^3 + x + 1` (low 8 bits `0x1B`).
const AES_POLY: u8 = 0x1B;

/// Constant-time branchless `GF(2^8)` multiplication (zero secret-dependent table lookups).
#[inline(always)]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (AES_POLY & hi);
        b >>= 1;
        i += 1;
    }
    p
}

/// Constant-time 8-way SWAR `GF(2^8)` multiplication: multiplies 8 independent byte lanes in
/// parallel inside a single `u64` with zero table lookups and zero branches.
#[inline(always)]
pub const fn gf256_mul_u64(mut a: u64, mut b: u64) -> u64 {
    let mut p = 0u64;
    let mut i = 0;
    while i < 8 {
        let b0 = b & 0x0101_0101_0101_0101;
        p ^= a & b0.wrapping_mul(0xFF);
        let hi = (a >> 7) & 0x0101_0101_0101_0101;
        a = ((a << 1) & 0xFEFE_FEFE_FEFE_FEFE) ^ hi.wrapping_mul(AES_POLY as u64);
        b = (b >> 1) & 0x7F7F_7F7F_7F7F_7F7F;
        i += 1;
    }
    p
}

/// Constant-time SWAR slice multiply-accumulate: `dst[i] ^= gf256_mul(c, src[i])`.
#[inline]
pub fn gf256_mul_const_xor_slice(c: u8, src: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(src.len(), dst.len());
    if c == 0 {
        return;
    }
    if c == 1 {
        let chunks = src.len() / 8;
        for idx in 0..chunks {
            let off = idx * 8;
            let s = u64::from_ne_bytes(src[off..off + 8].try_into().unwrap());
            let d = u64::from_ne_bytes(dst[off..off + 8].try_into().unwrap());
            dst[off..off + 8].copy_from_slice(&(d ^ s).to_ne_bytes());
        }
        for i in (chunks * 8)..src.len() {
            dst[i] ^= src[i];
        }
        return;
    }
    let c8 = (c as u64).wrapping_mul(0x0101_0101_0101_0101);
    let chunks = src.len() / 8;
    for idx in 0..chunks {
        let off = idx * 8;
        let s = u64::from_ne_bytes(src[off..off + 8].try_into().unwrap());
        let d = u64::from_ne_bytes(dst[off..off + 8].try_into().unwrap());
        dst[off..off + 8].copy_from_slice(&(d ^ gf256_mul_u64(s, c8)).to_ne_bytes());
    }
    for i in (chunks * 8)..src.len() {
        dst[i] ^= gf256_mul(c, src[i]);
    }
}

/// Constant-time SWAR Horner step: `dst[i] = gf256_mul(dst[i], x) ^ add[i]`.
#[inline]
pub fn gf256_horner_step_slice(x: u8, add: &[u8], dst: &mut [u8]) {
    debug_assert_eq!(add.len(), dst.len());
    let x8 = (x as u64).wrapping_mul(0x0101_0101_0101_0101);
    let chunks = add.len() / 8;
    for idx in 0..chunks {
        let off = idx * 8;
        let d = u64::from_ne_bytes(dst[off..off + 8].try_into().unwrap());
        let a = u64::from_ne_bytes(add[off..off + 8].try_into().unwrap());
        dst[off..off + 8].copy_from_slice(&(gf256_mul_u64(d, x8) ^ a).to_ne_bytes());
    }
    for i in (chunks * 8)..add.len() {
        dst[i] = gf256_mul(dst[i], x) ^ add[i];
    }
}

/// Constant-time SWAR pointwise product + mask: `dst[i] = gf256_mul(a[i], b[i]) ^ mask[i]`.
#[inline]
pub fn gf256_mul_xor_slice(a: &[u8], b: &[u8], mask: &[u8], dst: &mut [u8]) {
    let len = a.len();
    debug_assert_eq!(len, b.len());
    debug_assert_eq!(len, mask.len());
    debug_assert_eq!(len, dst.len());
    let chunks = len / 8;
    for idx in 0..chunks {
        let off = idx * 8;
        let av = u64::from_ne_bytes(a[off..off + 8].try_into().unwrap());
        let bv = u64::from_ne_bytes(b[off..off + 8].try_into().unwrap());
        let mv = u64::from_ne_bytes(mask[off..off + 8].try_into().unwrap());
        dst[off..off + 8].copy_from_slice(&(gf256_mul_u64(av, bv) ^ mv).to_ne_bytes());
    }
    for i in (chunks * 8)..len {
        dst[i] = gf256_mul(a[i], b[i]) ^ mask[i];
    }
}

/// Constant-time `GF(2^8)` exponentiation `base^exp`.
#[inline]
pub const fn gf256_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut acc = 1u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(exp & 1);
        let prod = gf256_mul(acc, base);
        acc = (prod & mask) | (acc & !mask);
        base = gf256_mul(base, base);
        exp >>= 1;
        i += 1;
    }
    acc
}

/// Constant-time multiplicative inverse in `GF(2^8)` (`a^{254}` for `a != 0`).
#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "cannot invert 0 in GF(2^8)");
    gf256_pow(a, 254)
}

/// Maps a 1-based `NodeId` (`1..=255`) to its nonzero evaluation point in `GF(2^8)`.
#[inline]
pub fn node_id_to_gf256(node_id: u32) -> Result<u8, String> {
    if node_id == 0 || node_id > 255 {
        return Err(format!(
            "MPC_INVALID_NODE_ID: node_id {} outside GF(2^8)* range 1..=255",
            node_id
        ));
    }
    Ok(node_id as u8)
}

/// Computes Lagrange interpolation weights `L_i(eval_x)` over `GF(2^8)` for distinct evaluation
/// points `xs` (`1..=255`) evaluated at `eval_x` (use `eval_x = 0` to reconstruct `f(0)`).
pub fn gf256_lagrange_weights(xs: &[u8], eval_x: u8) -> Result<Vec<u8>, String> {
    if xs.is_empty() {
        return Err("GF256_EMPTY_POINTS".into());
    }
    let mut weights = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi == xj {
                return Err(format!("GF256_DUPLICATE_POINT: {}", xi));
            }
            num = gf256_mul(num, eval_x ^ xj);
            den = gf256_mul(den, xi ^ xj);
        }
        weights.push(gf256_mul(num, gf256_inv(den)));
    }
    Ok(weights)
}

/// Precomputed Shamir / Reed-Solomon linear-algebra tables over `GF(2^8)` for a fixed party list.
#[derive(Clone, Debug)]
pub struct Gf256ShamirContext {
    pub xs: Vec<u8>,
    pub degree: usize,
    /// Lagrange weights at `x = 0` for the first `degree + 1` parties.
    pub rec_d_weights: Vec<u8>,
    /// Lagrange weights at `x = 0` for the first `2 * degree + 1` parties (when `xs.len() >= 2*d+1`).
    pub rec_2d_weights: Option<Vec<u8>>,
    /// For each redundant party `k >= degree + 1`, Lagrange weights interpolating `f(xs[k])` from
    /// the first `degree + 1` shares (used to detect active degree-`d` share tampering).
    pub check_d_rows: Vec<(usize, Vec<u8>)>,
    /// For each redundant party `k >= 2 * degree + 1`, Lagrange weights interpolating `f(xs[k])`
    /// from the first `2 * degree + 1` shares (used to detect active degree-`2d` tampering).
    pub check_2d_rows: Vec<(usize, Vec<u8>)>,
}

impl Gf256ShamirContext {
    pub fn new(party_ids: &[u32], degree: usize) -> Result<Self, String> {
        let xs: Vec<u8> = party_ids
            .iter()
            .map(|&id| node_id_to_gf256(id))
            .collect::<Result<_, _>>()?;
        if xs.len() <= degree {
            return Err(format!(
                "GF256_SHAMIR_TOO_FEW_PARTIES: {} parties for degree {}",
                xs.len(),
                degree
            ));
        }
        let rec_d_weights = gf256_lagrange_weights(&xs[..=degree], 0)?;
        let mut check_d_rows = Vec::new();
        for k in (degree + 1)..xs.len() {
            let row = gf256_lagrange_weights(&xs[..=degree], xs[k])?;
            check_d_rows.push((k, row));
        }
        let deg2_need = 2 * degree + 1;
        let (rec_2d_weights, check_2d_rows) = if xs.len() >= deg2_need {
            let w = gf256_lagrange_weights(&xs[..deg2_need], 0)?;
            let mut rows = Vec::new();
            for k in deg2_need..xs.len() {
                let row = gf256_lagrange_weights(&xs[..deg2_need], xs[k])?;
                rows.push((k, row));
            }
            (Some(w), rows)
        } else {
            (None, Vec::new())
        };
        Ok(Self {
            xs,
            degree,
            rec_d_weights,
            rec_2d_weights,
            check_d_rows,
            check_2d_rows,
        })
    }

    #[inline]
    pub fn num_parties(&self) -> usize {
        self.xs.len()
    }

    /// Evaluates a random degree-`deg` polynomial with constant term `secret` at every party point.
    pub fn share_vec<R: Rng>(&self, secrets: &[u8], deg: usize, rng: &mut R) -> Vec<Vec<u8>> {
        let m = self.xs.len();
        let len = secrets.len();
        let mut out = vec![vec![0u8; len]; m];
        if deg == 0 {
            for p in 0..m {
                out[p].copy_from_slice(secrets);
            }
            return out;
        }
        // Sample `deg` random higher coefficients per wire and evaluate with Horner's rule.
        let mut coeffs = vec![vec![0u8; len]; deg];
        for c in &mut coeffs {
            rng.fill(c.as_mut_slice());
        }
        for (p, &x) in self.xs.iter().enumerate() {
            let dst = &mut out[p];
            dst.copy_from_slice(&coeffs[deg - 1]);
            for k in (0..(deg - 1)).rev() {
                gf256_horner_step_slice(x, &coeffs[k], dst);
            }
            gf256_horner_step_slice(x, secrets, dst);
        }
        out
    }

    /// Reconstructs a batch of degree-`degree` shared bytes at `x = 0` and verifies every
    /// redundant Reed-Solomon check point (`k > degree`) to detect active corruption.
    pub fn open_degree_d(&self, shares: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let len = shares[0].len();
        let need = self.degree + 1;
        // Verify all redundant parties match the unique degree-`d` polynomial.
        let mut expected = vec![0u8; len];
        for (k, row) in &self.check_d_rows {
            expected.fill(0);
            for p in 0..need {
                gf256_mul_const_xor_slice(row[p], &shares[p], &mut expected);
            }
            if expected != shares[*k] {
                return Err(format!(
                    "GF256_RS_DEGREE_D_FAULT: party idx {} inconsistent",
                    k
                ));
            }
        }
        let mut out = vec![0u8; len];
        for p in 0..need {
            gf256_mul_const_xor_slice(self.rec_d_weights[p], &shares[p], &mut out);
        }
        Ok(out)
    }

    /// Reconstructs a batch of degree-`2 * degree` shared bytes at `x = 0` and verifies every
    /// redundant Reed-Solomon check point (`k >= 2 * degree + 1`) to detect active corruption.
    pub fn open_degree_2d(&self, shares: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let Some(rec_w) = &self.rec_2d_weights else {
            return Err("GF256_DEGREE_2D_REQUIRES_HONEST_MAJORITY".into());
        };
        let len = shares[0].len();
        let need = 2 * self.degree + 1;
        let mut expected = vec![0u8; len];
        for (k, row) in &self.check_2d_rows {
            expected.fill(0);
            for p in 0..need {
                gf256_mul_const_xor_slice(row[p], &shares[p], &mut expected);
            }
            if expected != shares[*k] {
                return Err(format!(
                    "GF256_RS_DEGREE_2D_FAULT: party idx {} inconsistent",
                    k
                ));
            }
        }
        let mut out = vec![0u8; len];
        for p in 0..need {
            gf256_mul_const_xor_slice(rec_w[p], &shares[p], &mut out);
        }
        Ok(out)
    }
}

/// Checks if a single bit `b` is strictly `{0, 1}` in `GF(2^8)`.
#[inline]
pub fn is_gf2_bit(b: u8) -> bool {
    b <= 1
}

/// Convenience helper for testing/debugging: packs `len` single-bit values (`0` or `1`).
pub fn assert_all_bits(vals: &[u8]) -> Result<(), String> {
    if let Some((idx, &v)) = vals.iter().enumerate().find(|(_, &v)| v > 1) {
        return Err(format!("NON_BINARY_GF256_WIRE: idx {} value {:#04x}", idx, v));
    }
    Ok(())
}

/// Evaluates `f(x)` for a polynomial with coefficients `coeffs[0] + coeffs[1]*x + ...` in `GF(2^8)`.
#[allow(dead_code)]
pub fn gf256_eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf256_mul(acc, x) ^ c;
    }
    acc
}

/// Sample a random vector of `GF(2^8)` bytes.
pub fn sample_gf256_bytes<R: Rng>(len: usize, rng: &mut R) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rng.fill(buf.as_mut_slice());
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn gf256_field_axioms_and_rs_tamper_detection() {
        for a in 1..=255u8 {
            assert_eq!(gf256_mul(a, gf256_inv(a)), 1);
            assert_eq!(gf256_mul(a, 1), a);
            assert_eq!(gf256_mul(a, 0), 0);
        }
        // GF(2) subfield closure: {0, 1} under XOR and mul.
        for a in 0..=1u8 {
            for b in 0..=1u8 {
                assert_eq!(a ^ b, (a + b) & 1);
                assert_eq!(gf256_mul(a, b), a & b);
            }
        }

        // 9-of-13 committee: degree d = 4, 2d + 1 = 9 <= 13 (4 redundant check points!).
        let ids: Vec<u32> = (1..=13).collect();
        let ctx = Gf256ShamirContext::new(&ids, 4).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let a: Vec<u8> = (0..64).map(|i| (i & 1) as u8).collect();
        let b: Vec<u8> = (0..64).map(|i| ((i >> 1) & 1) as u8).collect();
        let sh_a = ctx.share_vec(&a, 4, &mut rng);
        let sh_b = ctx.share_vec(&b, 4, &mut rng);
        assert_eq!(ctx.open_degree_d(&sh_a).unwrap(), a);

        // Product of two degree-4 shares is degree-8 (verified by all 13 parties!).
        let prod_sh: Vec<Vec<u8>> = (0..13)
            .map(|p| {
                (0..64)
                    .map(|i| gf256_mul(sh_a[p][i], sh_b[p][i]))
                    .collect()
            })
            .collect();
        let expected: Vec<u8> = (0..64).map(|i| a[i] & b[i]).collect();
        assert_eq!(ctx.open_degree_2d(&prod_sh).unwrap(), expected);

        // Tampering a single byte of party 13's share triggers RS syndrome fault!
        let mut tampered_d = sh_a.clone();
        tampered_d[12][7] ^= 1;
        assert!(ctx.open_degree_d(&tampered_d).is_err());

        let mut tampered_2d = prod_sh;
        tampered_2d[11][3] ^= 1;
        assert!(ctx.open_degree_2d(&tampered_2d).is_err());
    }
}
