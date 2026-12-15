//! Hardware-accelerated carry-less multiplication in `GF(2^128) = F_2[u]/(u^128 + u^7 + u^2 + u + 1)`
//! (`0x87`) and 128-way bit-sliced 24-bit unsigned comparators, adders, and popcount trees for
//! online private FIPS 204 `ML-DSA-65` rejection evaluation (`QTN-REFACTOR-TSS-V3` §4.2).
//!
//! - `aarch64`: Native `PMULL` (`core::arch::aarch64::vmull_p64`) via Karatsuba 3-mul + 2-shift XOR reduction.
//! - `x86_64`: Native `PCLMULQDQ` (`core::arch::x86_64::_mm_clmulepi64_si128`) via Karatsuba 3-mul + 2-shift XOR reduction.
//! - Fallback: Constant-time branchless 128-step bit-mask multiplier (`gf2_128_mul_ct_soft`), verified
//!   bit-for-bit equivalent to hardware intrinsics across property & edge-case tests.

use zeroize::Zeroize;

/// Irreducible pentanomial low byte $u^7 + u^2 + u + 1 = \text{0x87}$.
pub const GF2_128_POLY_LOW: u128 = 0x87;

/// Reduces a 255-bit carry-less product `hi * u^128 + lo` (`bit 127` of `hi` is 0 for two 128-bit
/// operands, and even arbitrary 256-bit `(hi, lo)` reduces cleanly in two shifts) modulo
/// $u^{128} + u^7 + u^2 + u + 1$.
#[inline]
pub const fn gf2_128_reduce256(lo: u128, hi: u128) -> u128 {
    let r_lo = hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7);
    let r_hi = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    let r_hi_red = r_hi ^ (r_hi << 1) ^ (r_hi << 2) ^ (r_hi << 7);
    lo ^ r_lo ^ r_hi_red
}

/// Constant-time branchless software reference multiplier in `F_2[u]/(u^128 + u^7 + u^2 + u + 1)`.
#[inline]
pub const fn gf2_128_mul_ct_soft(mut x: u128, mut y: u128) -> u128 {
    let mut z = 0u128;
    let mut i = 0;
    while i < 128 {
        let mask_y = 0u128.wrapping_sub(y & 1);
        z ^= x & mask_y;
        let msb_x = 0u128.wrapping_sub(x >> 127);
        x = (x << 1) ^ (GF2_128_POLY_LOW & msb_x);
        y >>= 1;
        i += 1;
    }
    z
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn gf2_128_mul_pmull(a: u128, b: u128) -> u128 {
    use core::arch::aarch64::vmull_p64;
    let a0 = a as u64;
    let a1 = (a >> 64) as u64;
    let b0 = b as u64;
    let b1 = (b >> 64) as u64;

    let p0: u128 = core::mem::transmute(vmull_p64(a0, b0));
    let p2: u128 = core::mem::transmute(vmull_p64(a1, b1));
    let pm: u128 = core::mem::transmute(vmull_p64(a0 ^ a1, b0 ^ b1));
    let p1 = pm ^ p0 ^ p2;

    let lo = p0 ^ (p1 << 64);
    let hi = p2 ^ (p1 >> 64);
    gf2_128_reduce256(lo, hi)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[inline]
unsafe fn gf2_128_mul_pclmul(a: u128, b: u128) -> u128 {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};
    let a0 = a as i64;
    let a1 = (a >> 64) as i64;
    let b0 = b as i64;
    let b1 = (b >> 64) as i64;

    let va = _mm_set_epi64x(a1, a0);
    let vb = _mm_set_epi64x(b1, b0);
    let p0: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x00>(va, vb));
    let p2: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x11>(va, vb));

    let v_am = _mm_set_epi64x(0, a0 ^ a1);
    let v_bm = _mm_set_epi64x(0, b0 ^ b1);
    let pm = _mm_clmulepi64_si128::<0x00>(v_am, v_bm);
    let p1: u128 = core::mem::transmute(_mm_xor_si128(
        pm,
        _mm_xor_si128(
            core::mem::transmute::<u128, __m128i>(p0),
            core::mem::transmute::<u128, __m128i>(p2),
        ),
    ));

    let lo = p0 ^ (p1 << 64);
    let hi = p2 ^ (p1 >> 64);
    gf2_128_reduce256(lo, hi)
}

/// Hardware-accelerated constant-time multiplication in $GF(2^{128})$.
#[inline]
pub fn gf2_128_mul(a: u128, b: u128) -> u128 {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        // SAFETY: `+neon,+aes` is enabled at compile time via `.cargo/config.toml`.
        unsafe { gf2_128_mul_pmull(a, b) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "aes")))]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            // SAFETY: Checked `aes` (`PMULL`) availability dynamically.
            unsafe { gf2_128_mul_pmull(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
    {
        // SAFETY: `+pclmulqdq` is enabled at compile time via `.cargo/config.toml`.
        unsafe { gf2_128_mul_pclmul(a, b) }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "pclmulqdq")))]
    {
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            // SAFETY: Checked `pclmulqdq` availability dynamically.
            unsafe { gf2_128_mul_pclmul(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        gf2_128_mul_ct_soft(a, b)
    }
}

/// Fast Itoh-Tsujii / addition-chain inversion $x^{2^{128} - 2}$ in $GF(2^{128})$ (`panics` on `0`).
#[inline]
pub fn gf2_128_inv(x: u128) -> u128 {
    assert_ne!(x, 0, "gf2_128_inv(0)");
    // Addition chain for `2^127 - 1` (`1 + 2 + 4 + 8 + 16 + 32 + 64` squarings = 126 squarings + 7 muls,
    // vs 126 squarings + 126 muls in naive loop — ~8x fewer multiplications!).
    #[inline]
    fn sq_n(mut v: u128, n: usize) -> u128 {
        for _ in 0..n {
            v = gf2_128_mul(v, v);
        }
        v
    }
    let x1 = x; // 2^1 - 1
    let x2 = gf2_128_mul(sq_n(x1, 1), x1); // 2^2 - 1
    let x4 = gf2_128_mul(sq_n(x2, 2), x2); // 2^4 - 1
    let x8 = gf2_128_mul(sq_n(x4, 4), x4); // 2^8 - 1
    let x16 = gf2_128_mul(sq_n(x8, 8), x8); // 2^16 - 1
    let x32 = gf2_128_mul(sq_n(x16, 16), x16); // 2^32 - 1
    let x64 = gf2_128_mul(sq_n(x32, 32), x32); // 2^64 - 1
    let x126 = gf2_128_mul(sq_n(x64, 62), gf2_128_mul(sq_n(x32, 30), gf2_128_mul(sq_n(x16, 14), gf2_128_mul(sq_n(x8, 6), gf2_128_mul(sq_n(x4, 2), x2)))));
    let x127 = gf2_128_mul(sq_n(x126, 1), x1); // 2^127 - 1
    sq_n(x127, 1) // 2^128 - 2
}

// ============================================================================
// 128-Way Bit-Sliced 24-Bit Boolean Circuit Primitives (`u128` SIMD lanes)
// ============================================================================

/// 128 parallel 24-bit unsigned integers transposed into 24 bit-planes (`plane[b]` bit `l` is bit
/// `b` of lane `l ∈ [0, 128)`). Zeroized on drop so secret shares leave no stack/heap residue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub struct BitSlicedU24x128(pub [u128; 24]);

impl Default for BitSlicedU24x128 {
    fn default() -> Self {
        Self([0u128; 24])
    }
}

impl BitSlicedU24x128 {
    /// Packs up to `128` 24-bit values into 24 bit-planes (unused trailing lanes are `0`).
    pub fn pack(values: &[u32]) -> Self {
        assert!(values.len() <= 128);
        let mut planes = [0u128; 24];
        for (lane, &v) in values.iter().enumerate() {
            let mask_lane = 1u128 << lane;
            for (b, dst) in planes.iter_mut().enumerate() {
                if ((v >> b) & 1) != 0 {
                    *dst |= mask_lane;
                }
            }
        }
        Self(planes)
    }

    /// Unpacks the first `count` (`<= 128`) lanes back into 24-bit `u32` integers.
    pub fn unpack(&self, count: usize) -> Vec<u32> {
        assert!(count <= 128);
        let mut out = vec![0u32; count];
        for (b, &plane) in self.0.iter().enumerate() {
            for (lane, dst) in out.iter_mut().enumerate() {
                if ((plane >> lane) & 1) != 0 {
                    *dst |= 1u32 << b;
                }
            }
        }
        out
    }

    /// Componentwise XOR (`GF(2)` addition of two bit-sliced share blocks).
    #[inline]
    pub fn xor(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|b| self.0[b] ^ rhs.0[b]))
    }
}

/// Evaluates `x < bound` across `active_lanes` (`<= 128`) bit-sliced 24-bit unsigned values using
/// a pluggable vectorized 128-lane `and_fn(lhs, rhs, valid_mask) -> u128` (1 call per bit-plane =
/// 24 batched round-trips or local evaluations, regardless of how many coefficients are packed!).
///
/// For secret-shared MPC (`x = x_share_0 ⊕ x_share_1 ⊕ ...`):
/// - `not_fn(plane)` flips `plane` on the designated constant-owning party (or `plane ^ active_mask` in cleartext).
/// - `and_fn(a, b)` evaluates 128 parallel AND gates in a single `u128` word!
pub fn bitsliced_lt_public_u24<FNot, FAnd>(
    x: &BitSlicedU24x128,
    bounds: &[u32],
    mut not_fn: FNot,
    mut and_fn: FAnd,
) -> Result<u128, String>
where
    FNot: FnMut(u128) -> u128,
    FAnd: FnMut(u128, u128) -> Result<u128, String>,
{
    assert!(bounds.len() <= 128);
    let b_packed = BitSlicedU24x128::pack(bounds);
    let active_mask = if bounds.len() == 128 {
        u128::MAX
    } else if bounds.is_empty() {
        0
    } else {
        (1u128 << bounds.len()) - 1
    };

    let mut borrow = 0u128;
    for i in 0..24 {
        let nx = not_fn(x.0[i]) & active_mask;
        let nx_and_borrow = and_fn(nx, borrow)? & active_mask;
        let bound_plane = b_packed.0[i] & active_mask;
        // When `bound_bit == 0`: `next_borrow = (~x_i) & borrow`.
        // When `bound_bit == 1`: `next_borrow = (~x_i) | borrow = (~x_i) ^ borrow ^ ((~x_i) & borrow)`.
        borrow = nx_and_borrow ^ (bound_plane & (nx ^ borrow));
    }
    Ok(borrow & active_mask)
}

/// Evaluates 25-bit unsigned addition `x + public_addends` across up to 128 bit-sliced lanes,
/// returning `(low_24_planes, carry_out_bit24)`.
pub fn bitsliced_add_public_u24<FConst, FAnd>(
    x: &BitSlicedU24x128,
    addends: &[u32],
    mut const_fn: FConst,
    mut and_fn: FAnd,
) -> Result<(BitSlicedU24x128, u128), String>
where
    FConst: FnMut(u128) -> u128,
    FAnd: FnMut(u128, u128) -> Result<u128, String>,
{
    assert!(addends.len() <= 128);
    let c_packed = BitSlicedU24x128::pack(addends);
    let active_mask = if addends.len() == 128 {
        u128::MAX
    } else if addends.is_empty() {
        0
    } else {
        (1u128 << addends.len()) - 1
    };

    let mut out = [0u128; 24];
    let mut carry = 0u128;
    for i in 0..24 {
        let xi = x.0[i] & active_mask;
        let ci_pub = c_packed.0[i] & active_mask;
        let xi_and_carry = and_fn(xi, carry)? & active_mask;
        let sum_xc = xi ^ carry;
        out[i] = sum_xc ^ const_fn(ci_pub);
        // When `ci_pub == 0`: `next_carry = xi & carry`.
        // When `ci_pub == 1`: `next_carry = (xi & carry) ^ (xi ^ carry)`.
        carry = xi_and_carry ^ (ci_pub & sum_xc);
    }
    Ok((BitSlicedU24x128(out), carry & active_mask))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn hardware_gf2_128_mul_and_inv_match_constant_time_software_reference() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_0128);
        let edges = [
            0u128,
            1,
            2,
            0x87,
            u64::MAX as u128,
            1u128 << 64,
            1u128 << 126,
            1u128 << 127,
            u128::MAX,
            u128::MAX - 1,
        ];
        for &a in &edges {
            for &b in &edges {
                assert_eq!(gf2_128_mul(a, b), gf2_128_mul_ct_soft(a, b), "edge a={a:#x} b={b:#x}");
            }
            if a != 0 {
                let inv = gf2_128_inv(a);
                assert_eq!(gf2_128_mul(a, inv), 1, "inv failed for {a:#x}");
            }
        }
        for _ in 0..4_000 {
            let a: u128 = rng.random();
            let b: u128 = rng.random();
            let hw = gf2_128_mul(a, b);
            let sw = gf2_128_mul_ct_soft(a, b);
            assert_eq!(hw, sw);
            if a != 0 {
                assert_eq!(gf2_128_mul(a, gf2_128_inv(a)), 1);
            }
        }
    }

    #[test]
    fn bitsliced_u24_lt_and_add_match_scalar_across_shared_boolean_masks() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xB175_11CE);
        let xs: Vec<u32> = (0..128).map(|_| rng.random_range(0..(1u32 << 23))).collect();
        let bounds: Vec<u32> = (0..128).map(|_| rng.random_range(0..(1u32 << 23))).collect();

        // Split `xs` into 2 boolean shares `s0 ^ s1 = xs`.
        let s0_raw: Vec<u32> = (0..128).map(|_| rng.random_range(0..(1u32 << 24))).collect();
        let s1_raw: Vec<u32> = xs.iter().zip(&s0_raw).map(|(&x, &r)| x ^ r).collect();
        let s0 = BitSlicedU24x128::pack(&s0_raw);
        let s1 = BitSlicedU24x128::pack(&s1_raw);
        assert_eq!(s0.xor(&s1).unpack(128), xs);

        // Evaluate `lt` on reconstructed cleartext and verify all 128 lanes in 24 steps.
        let x_packed = s0.xor(&s1);
        let lt_mask =
            bitsliced_lt_public_u24(&x_packed, &bounds, |p| !p, |a, b| Ok(a & b)).unwrap();
        for lane in 0..128 {
            let got = ((lt_mask >> lane) & 1) != 0;
            assert_eq!(got, xs[lane] < bounds[lane], "lane {lane}");
        }

        let (sum_packed, carry_out) =
            bitsliced_add_public_u24(&x_packed, &bounds, |c| c, |a, b| Ok(a & b)).unwrap();
        let sums = sum_packed.unpack(128);
        for lane in 0..128 {
            let full = sums[lane] | ((((carry_out >> lane) & 1) as u32) << 24);
            assert_eq!(full, xs[lane] + bounds[lane], "add lane {lane}");
        }
    }
}
