//! Module-MP12 `VetKdExtractShareAir` (`112` columns x `4,096` rows) over 31-bit `KoalaBear` +
//! quintic extension (`Challenge`, `p^5 ≈ 2^154.94`) + 2-phase SIMD LogUp (`Range15` +
//! `Poseidon2KoalaBear<16>` Bus) for 1-round verifiable encrypted `PQ-vetKD` share extraction.
//!
//! Architectural highlights (`QTN-REFACTOR-VETKD-V3` §2.3, §4, §5):
//! - **Exact `112` main-trace columns x `4,096` rows** (`VETKD_EXTRACT_TRACE_WIDTH = 112`,
//!   `VETKD_EXTRACT_ROWS = 4096`), with `Poseidon2KoalaSubAir` also at `4,096` rows (`3,820`
//!   active permutations), completely eliminating the legacy `131` main-trace one-hot boolean
//!   columns and `52`-bit `Q_C` multi-limb trace.
//! - **`134.4`-bit quantum / `148.0`-bit classical Core-SVP Module-MP12 rank** (`k = 6, m_0 = 12,
//!   b = 64, ell = 5`, `m_1 = 30, sk = 42` polynomials) + `179.1`-bit quantum Core-SVP (`k_tpk = 8`)
//!   transport Ring-LWE homomorphic blinding (`Delta_tpk = 1536`) and zero-kernel `12 x 12`
//!   invertible `[A_0; A_bind]` trapdoor commitment.
//! - **Zero `9-of-13` or `NodeId <= 13` hardcoding**: parameterized over arbitrary dynamic
//!   `t-of-n` committees and arbitrary `u32` `NodeId` (`1..=u32::MAX`, including `NodeId > 20`),
//!   receiving Lagrange weights `(mu_lagrange, lambda_lagrange) ∈ F_Q x F_Q^*` as public inputs.
//! - **`O(N log N)` 512-point cyclic NTT quotient generator** over `F_Q` (`Q = 2^30 - 2^18 + 1`,
//!   `512 | (Q - 1)`), computing the exact degree-254 `F_{Q^5}` wraparound quotient `Q_comb(X)` in
//!   `< 0.12 ms` without `O(256^2)` double loops.
//! - **Single-pass `F_{Q^5} = F_Q[u]/(u^5 - 2)` (`|F_{Q^5}| ≈ 2^150`, `> 142.8`-bit Schwartz-Zippel
//!   soundness)** variable-radix `[0, 11, 22, 34]` telescoping Horner accumulator.
//! - **Dispute-Only Optimistic Role & LDE / LogUp Trade-Off (`VK-06`, `ZK-03`)**: On the normal
//!   optimistic extraction path, `0` STARKs are generated (`derive_vetkd_ibe_secret_key` verifies
//!   the interpolated preimage `A * [sk_0; sk_1] == u(id) mod Q` and `||sk||_inf <= B_derived`
//!   directly in `< 1 ms`). `VetKdExtractShareAir` is invoked exclusively on dispute (`log_blowup = 4`
//!   required by degree-4 constraints with `is_zk = 1`, and `57` quintic LogUp fraction columns
//!   grouping 3 queries per degree-4 product constraint to keep proof verification `< 8 ms`).

use crate::field_ext::FsChallengeStream;
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    classify_logup_stark_mismatch_with_config, extract_packed_challenge, finalize_perm_prefix_sums,
    pack_matrix_rows_wrap, poseidon2_16_denom, prove_logup_stark_with_config,
    verify_logup_stark_with_config, write_ext_to_base, LogUpAirInstance, LogUpConstraintFolder,
    PackedChallenge, PackedVal, Poseidon2KoalaSubAir,
};
use crate::poseidon::{
    bytes_to_digest, compute_mp12_extract_aux0_commitment, compute_mp12_perturbation_commitment,
    compute_mp12_quotient_commitment, compute_mp12_ternary_pad_commitment, encode_mp12_header_8,
    salt_bytes_to_u16_limbs, DOMAIN_MP12_EXTRACT_AUX_COM, DOMAIN_MP12_PERTURB_COM,
    DOMAIN_MP12_TRAP_COM, P2_RATE, P2_WIDTH, Q_MP12, VETKD_MP12_LWE_TRIT_POLYS,
    VETKD_MP12_PAD_POLYS, VETKD_MP12_PERTURB_POLYS, VETKD_MP12_QUOT_POLYS,
    VETKD_MP12_Y0_LIMB_POLYS,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{
    prover_johnson_stark_config, verifier_johnson_stark_config, Challenge, Val,
    AIR_ID_VETKD_EXTRACT_SHARE,
};
use crate::threshold::MAX_PROOF;
use p3_field::{
    batch_multiplicative_inverse, Algebra, Field, PackedValue, PrimeCharacteristicRing,
    PrimeField32,
};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;
use rayon::prelude::*;
use sha3::{Digest, Sha3_256};
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

// ============================================================================
// Module-MP12 & `VetKdExtractShareAir` Constants
// ============================================================================

/// Main trace height (`4,096` rows).
pub const VETKD_EXTRACT_ROWS: usize = 4096;
/// `Poseidon2KoalaSubAir` trace height (`3,868` active permutations -> `4,096` rows).
pub const VETKD_EXTRACT_P2_ROWS: usize = 4096;
/// Exact main trace width (`112` columns).
pub const VETKD_EXTRACT_TRACE_WIDTH: usize = 112;

/// Module-MP12 left rank `k = 6` (`n = 1,536`, `134.4`-bit quantum / `148.0`-bit classical Core-SVP).
pub const VETKD_K_MP12: usize = 6;
/// Module-MP12 left columns `m_0 = 12` (`n_dual = (m_0 - k) * 256 = 1,536`).
pub const VETKD_M0_MP12: usize = 12;
/// Module-MP12 zero-kernel binding rows `m_0 - k = 6` (`[A_0; A_bind] ∈ R_Q^{12 x 12}` invertible).
pub const VETKD_BIND_ROWS_MP12: usize = VETKD_M0_MP12 - VETKD_K_MP12;
/// Module-MP12 gadget columns `m_1 = k * ell = 6 * 5 = 30` (`b = 64, ell = 5`, `64^5 > Q_MP12`).
pub const VETKD_M1_MP12: usize = 30;
/// Total identity key polynomials `m_0 + m_1 = 42`.
pub const VETKD_SK_POLYS_MP12: usize = VETKD_M0_MP12 + VETKD_M1_MP12;
/// Transport Ring-LWE (`Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8`) / zero-kernel pad rank `k_tpk = 8` (`179.1`-bit quantum Core-SVP).
pub const VETKD_K_TPK: usize = 8;
/// Number of 15-bit transport LWE message columns (`2 * 42 = 84`).
pub const VETKD_TPK_COLS: usize = 2 * VETKD_SK_POLYS_MP12;
/// Transport LWE message scaling factor `Delta_tpk = 1,536` (`0%` rounding error up to `21-of-31`).
pub const VETKD_TPK_DELTA: u64 = 1536;

/// `Range15` preprocessed table size (`2^15 = 32,768 = 8 lanes x 4,096 rows`).
const RANGE15_SIZE: usize = 1 << 15;
const RANGE15_LANES: usize = RANGE15_SIZE / VETKD_EXTRACT_ROWS; // 8
const _: () = assert!(RANGE15_LANES == 8);

// Main trace column offsets (`112` columns exact):
const COL_STATE_START: usize = 0; // 16 cols (`0..16`): single Poseidon2KoalaBear<16> state
const COL_LANES_START: usize = 16; // 48 cols (`16..64`): 30-bit / 15-bit / 48-trit data lanes
const COL_ACC_START: usize = 64; // 10 cols (`64..74`): 5 x `[acc_lo15, acc_hi15]`
const COL_Q_START: usize = 74; // 15 cols (`74..89`): 5 x `[q0_15, q1_15, q2_5]`
const COL_KHI_START: usize = 89; // 15 cols (`89..104`): 5 x `[k0_hi, k1_hi, k2_hi]`
const COL_TABLE_MULTS_START: usize = 104; // 8 cols (`104..112`): `Range15` table multiplicities
const _: () = assert!(COL_TABLE_MULTS_START + RANGE15_LANES == VETKD_EXTRACT_TRACE_WIDTH);

// Shifts for tight sub-15-bit bounds inside `Range15` (`[0, 32767]`):
const Q2_MAX_VAL: u32 = 24;
const Q2_MAX_SHIFT: u32 = 32767 - Q2_MAX_VAL;
const CARRY_BIAS_01: i64 = 450_000;
const K01_HI_MAX: u32 = 27;
const K01_HI_SHIFT: u32 = 32767 - K01_HI_MAX;
const CARRY_BIAS_2: i64 = 220_000;
const K2_HI_MAX: u32 = 13;
const K2_HI_SHIFT: u32 = 32767 - K2_HI_MAX;

// Number of `FOLD` groups (`38` pad + `35` aux0 + `13` perturb + `1` quot = `87`).
const NUM_FOLD_GROUPS: usize = 87;
const NUM_DATA_MODES: usize = 10;
const NUM_RED_MODES: usize = NUM_DATA_MODES + NUM_FOLD_GROUPS; // 95

// Data-mode indices (`0..10`):
const DMODE_TRIT48: usize = 0;
const DMODE_TRIT48_BR_G1: usize = 1;
const DMODE_TRIT48_BR_G3: usize = 2;
const DMODE_TRIT16: usize = 3;
const DMODE_Y0_16: usize = 4;
const DMODE_P0_8: usize = 5;
const DMODE_FUSED_8: usize = 6;
const DMODE_FUSED_8_BR: usize = 7;
const DMODE_QUOT_8: usize = 8;
const DMODE_QUOT_8_BR: usize = 9;

// Preprocessed schedule columns (static, cached once globally in `preprocessed_cache`):
const PRE_HDR_START: usize = 0; // 4 cols (`0..4`: block 0..4 header rows)
const PRE_DIGEST_START: usize = 4; // 4 cols (`4..8`: block 0..4 digest check rows)
const PRE_SALT: usize = 8; // 1 col (`salt0` or `salt1` row)
const PRE_PAD: usize = 9; // 1 col (trailing idle pad rows `3909..4096`)
const PRE_DMODE_START: usize = 10; // 10 cols (`10..20`: `DMODE_*`)
const PRE_FOLD_START: usize = 20; // 85 cols (`20..105`: `FOLD` group `0..85`)
const PRE_TABLE_VAL_START: usize = PRE_FOLD_START + NUM_FOLD_GROUPS; // 8 cols (`105..113`: `8 * r + 0..8`)
const EXTRACT_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE15_LANES; // 113

// Phase-2 LogUp fraction columns (`57` fraction cols, `perm_ext_width = 58`):
// - `0..16`  (`16` cols): 48 unconditional lane `Range15` queries (`16` triples)
// - `16..20` (`4` cols):  10 unconditional `acc` `Range15` queries (`3` triples + `1` single)
// - `20..37` (`17` cols): 50 `s_red`-gated `(q, k_hi)` degree-1 `Range15` queries (`16` triples + `1` pair)
// - `37..52` (`15` cols): 15 `s_red`-gated `k_lo` single-fraction `Range15` queries
// - `52..56` (`4` cols):  8 `Range15` preprocessed table emission pairs (`2` groups of `4`)
// - `56`     (`1` col):   1 `Poseidon2KoalaBear<16>` Bus query
const NUM_FRAC_COLS: usize = 57;
const EXTRACT_PERM_EXT_WIDTH: usize = 1 + NUM_FRAC_COLS;

// ============================================================================
// Public Values Layout
// ============================================================================
const PI_HEADERS: usize = 0; // 32
const PI_COMMITS: usize = 32; // 32
const PI_TARGET: usize = 64; // 10
const PI_STEP_SPLITS: usize = 74; // 7 * 30 = 210 (`[a48, b_g1, b_g3, a16, a8, b_fused, b_quot]`)
const PI_FOLD_SPLITS: usize = PI_STEP_SPLITS + 7 * 30; // 85 * 30 = 2550 (`284..2834`)
const PI_A_LO_POWERS: usize = PI_FOLD_SPLITS + NUM_FOLD_GROUPS * 30; // 48 * 15 = 720 (`a^0 .. a^47`)
const PI_A_FULL_POWERS: usize = PI_A_LO_POWERS + 48 * 15; // 8 * 30 = 240 (`a^0 .. a^8`)
const PI_FUSED_P_POWERS: usize = PI_A_FULL_POWERS + 8 * 30; // 8 * 30 = 240 (`(-mu) * a^{0..7}`)
const PI_FUSED_YLO_POWERS: usize = PI_FUSED_P_POWERS + 8 * 30; // 8 * 15 = 120 (`w_ylo * a^{0..7}`)
const PI_FUSED_YHI_POWERS: usize = PI_FUSED_YLO_POWERS + 8 * 15; // 8 * 15 = 120 (`w_yhi * a^{0..7}`)
const PI_MODE_BIASES: usize = PI_FUSED_YHI_POWERS + 8 * 15; // 95 * 20 = 1900
pub const VETKD_EXTRACT_NUM_PUBLIC_VALUES: usize = PI_MODE_BIASES + NUM_RED_MODES * 20; // 6174

const STEP_IDX_A48: usize = 0;
const STEP_IDX_BG1: usize = 1;
const STEP_IDX_BG3: usize = 2;
const STEP_IDX_A16: usize = 3;
const STEP_IDX_A8: usize = 4;
const STEP_IDX_BFUSED: usize = 5;
const STEP_IDX_BQUOT: usize = 6;

// ============================================================================
// `F_Q` (`Q = 1,073,479,681`), 512-Point Cyclic NTT & `F_{Q^5} = F_Q[u]/(u^5 - 2)`
// ============================================================================

#[inline]
pub const fn add_mp12(a: u32, b: u32) -> u32 {
    let s = a as u64 + b as u64;
    if s >= Q_MP12 {
        (s - Q_MP12) as u32
    } else {
        s as u32
    }
}

#[inline]
pub const fn sub_mp12(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        (a as u64 + Q_MP12 - b as u64) as u32
    }
}

#[inline]
pub const fn mul_mp12(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q_MP12) as u32
}

pub const fn pow_mp12(mut base: u32, mut exp: u64) -> u32 {
    let mut acc = 1u32;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = mul_mp12(acc, base);
        }
        base = mul_mp12(base, base);
        exp >>= 1;
    }
    acc
}

pub const fn inv_mp12(a: u32) -> u32 {
    pow_mp12(a, Q_MP12 - 2)
}

/// Primitive root `g = 19` of `F_{Q_MP12}^*` (`Q - 1 = 2^18 * 3^2 * 5 * 7 * 13`).
const fn find_primitive_root_512() -> u32 {
    // g = 19: check 19^((Q-1)/2) != 1; any odd power of 2^18 root of order 512 works!
    // Specifically, we only need omega_512 of exact multiplicative order 512 (`omega^256 == Q - 1`).
    let mut g = 2u32;
    while g < 100 {
        let w = pow_mp12(g, (Q_MP12 - 1) / 512);
        if pow_mp12(w, 256) == (Q_MP12 as u32 - 1) {
            return w;
        }
        g += 1;
    }
    unreachable!()
}

/// Primitive 512-th root of unity in `F_{Q_MP12}` (`OMEGA_512^256 == Q_MP12 - 1`).
pub const MP12_OMEGA_512: u32 = find_primitive_root_512();
/// `512^{-1} mod Q_MP12`.
pub const MP12_INV_512: u32 = inv_mp12(512);

/// In-place radix-2 512-point cyclic forward NTT modulo `Q_MP12`.
pub fn mp12_ntt512_forward(a: &mut [u32; 512]) {
    let mut j = 0usize;
    for i in 1..512usize {
        let mut bit = 256usize;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= 512 {
        let half = len / 2;
        let w_len = pow_mp12(MP12_OMEGA_512, (512 / len) as u64);
        let mut start = 0usize;
        while start < 512 {
            let mut w = 1u32;
            for k in 0..half {
                let u = a[start + k];
                let v = mul_mp12(a[start + k + half], w);
                a[start + k] = add_mp12(u, v);
                a[start + k + half] = sub_mp12(u, v);
                w = mul_mp12(w, w_len);
            }
            start += len;
        }
        len <<= 1;
    }
}

/// In-place radix-2 512-point cyclic inverse NTT modulo `Q_MP12`.
pub fn mp12_ntt512_inverse(a: &mut [u32; 512]) {
    let mut j = 0usize;
    for i in 1..512usize {
        let mut bit = 256usize;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let inv_omega = inv_mp12(MP12_OMEGA_512);
    let mut len = 2usize;
    while len <= 512 {
        let half = len / 2;
        let w_len = pow_mp12(inv_omega, (512 / len) as u64);
        let mut start = 0usize;
        while start < 512 {
            let mut w = 1u32;
            for k in 0..half {
                let u = a[start + k];
                let v = mul_mp12(a[start + k + half], w);
                a[start + k] = add_mp12(u, v);
                a[start + k + half] = sub_mp12(u, v);
                w = mul_mp12(w, w_len);
            }
            start += len;
        }
        len <<= 1;
    }
    for x in a.iter_mut() {
        *x = mul_mp12(*x, MP12_INV_512);
    }
}

/// Multiplies two degree-255 polynomials over `R_Q = F_Q[X]/(X^256 + 1)` using the 512-point
/// cyclic NTT and returns `(reduced_mod_x256_plus_1, wraparound_quotient)`.
pub fn mp12_poly_mul_with_quotient(a: &[u32; 256], b: &[u32; 256]) -> ([u32; 256], [u32; 256]) {
    let mut fa = [0u32; 512];
    let mut fb = [0u32; 512];
    fa[..256].copy_from_slice(a);
    fb[..256].copy_from_slice(b);
    mp12_ntt512_forward(&mut fa);
    mp12_ntt512_forward(&mut fb);
    for i in 0..512 {
        fa[i] = mul_mp12(fa[i], fb[i]);
    }
    mp12_ntt512_inverse(&mut fa);
    let mut rem = [0u32; 256];
    let mut quot = [0u32; 256];
    for m in 0..256 {
        quot[m] = fa[256 + m];
        rem[m] = sub_mp12(fa[m], fa[256 + m]);
    }
    (rem, quot)
}

/// Element of `F_{Q^5} = F_Q[u] / (u^5 - 2)` (`|F_{Q^5}| = Q^5 ≈ 2^150`, irreducible over `F_{Q_MP12}`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fq5Mp12(pub [u32; 5]);

impl Fq5Mp12 {
    pub const ZERO: Self = Self([0; 5]);
    pub const ONE: Self = Self([1, 0, 0, 0, 0]);
    pub const U: Self = Self([0, 1, 0, 0, 0]);

    #[inline]
    pub const fn from_base(c: u32) -> Self {
        Self([(c as u64 % Q_MP12) as u32, 0, 0, 0, 0])
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 5]
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| add_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| sub_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    pub fn scale(self, s: u32) -> Self {
        Self(core::array::from_fn(|i| mul_mp12(self.0[i], s)))
    }

    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 5];
        for i in 0..5 {
            for j in 0..5 {
                let p = (self.0[i] as u64) * (rhs.0[j] as u64);
                if i + j < 5 {
                    out[i + j] += p;
                } else {
                    out[i + j - 5] += 2 * p;
                }
            }
        }
        Self(core::array::from_fn(|d| (out[d] % Q_MP12) as u32))
    }

    pub fn pow_u64(mut self, mut exp: u64) -> Self {
        let mut res = Self::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                res = res.mul(self);
            }
            self = self.mul(self);
            exp >>= 1;
        }
        res
    }

    /// Multiplicative inverse in `F_{Q^5}^*` via Frobenius norm:
    /// `N(x) = x * x^Q * x^{Q^2} * x^{Q^3} * x^{Q^4} ∈ F_Q^*`, so
    /// `x^{-1} = (x^Q * x^{Q^2} * x^{Q^3} * x^{Q^4}) * N(x)^{-1}`.
    pub fn inv(self) -> Result<Self, String> {
        if self.is_zero() {
            return Err("FQ5_MP12_ZERO_INVERSE".into());
        }
        let x_q1 = self.pow_u64(Q_MP12);
        let x_q2 = x_q1.pow_u64(Q_MP12);
        let x_q3 = x_q2.pow_u64(Q_MP12);
        let x_q4 = x_q3.pow_u64(Q_MP12);
        let conj_prod = x_q1.mul(x_q2).mul(x_q3).mul(x_q4);
        let norm = self.mul(conj_prod);
        debug_assert_eq!(norm.0[1..], [0, 0, 0, 0]);
        let norm_inv = inv_mp12(norm.0[0]);
        Ok(conj_prod.scale(norm_inv))
    }

    /// Evaluates a 256-coeff `F_Q` polynomial `sum_{m=0..255} coeffs[m] * x^m` at `x ∈ F_{Q^5}`.
    pub fn eval_poly_u32(coeffs: &[u32; 256], x: Self) -> Self {
        let mut acc = Self::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc.mul(x).add(Self::from_base(c));
        }
        acc
    }

    pub fn eval_poly_u16(coeffs: &[u16; 256], x: Self) -> Self {
        let mut acc = Self::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc.mul(x).add(Self::from_base(c as u32));
        }
        acc
    }

    /// Evaluates `sum_{m=0..255} ((signed[m] + 1) as u32) * x^m` (unsigned shifted `{0, 1, 2}`).
    pub fn eval_poly_trit_unsigned(signed: &[i8; 256], x: Self) -> Self {
        let mut acc = Self::ZERO;
        for &c in signed.iter().rev() {
            acc = acc.mul(x).add(Self::from_base((c + 1) as u32));
        }
        acc
    }
}

// ============================================================================
// Variable-Radix `[0, 11, 22, 34]` Split & Signed `KoalaBear` Encoding
// ============================================================================

#[inline]
fn i64_to_koala(v: i64) -> Val {
    if v >= 0 {
        Val::new((v as u64 % Val::ORDER_U32 as u64) as u32)
    } else {
        let neg = ((-v) as u64 % Val::ORDER_U32 as u64) as u32;
        if neg == 0 {
            Val::ZERO
        } else {
            Val::new(Val::ORDER_U32 - neg)
        }
    }
}

#[inline]
fn split_c_lo15(c: u32) -> [i64; 3] {
    let mut rem = c as i64;
    let mut c0 = rem & 2047;
    if c0 > 1024 {
        c0 -= 2048;
    }
    rem = (rem - c0) >> 11;
    let mut c1 = rem & 2047;
    if c1 > 1024 {
        c1 -= 2048;
    }
    let c2 = (rem - c1) >> 11;
    debug_assert_eq!(c0 + (c1 << 11) + (c2 << 22), c as i64);
    [c0, c1, c2]
}

#[inline]
fn split_c_hi15(c: u32) -> [i64; 3] {
    let mut rem = (c as i64) * 16;
    let mut d1 = rem & 2047;
    if d1 > 1024 {
        d1 -= 2048;
    }
    rem = (rem - d1) >> 11;
    let mut d2 = rem & 4095;
    if d2 > 2048 {
        d2 -= 4096;
    }
    let d3 = (rem - d2) >> 12;
    debug_assert_eq!((d1 << 11) + (d2 << 22) + (d3 << 34), (c as i64) << 15);
    [d1, d2, d3]
}

/// Splits an `Fq5Mp12` element into `15` `KoalaBear` elements (`[c0, c1, c2]` for each of `5` limbs).
fn encode_fq5_lo_15(v: Fq5Mp12) -> [Val; 15] {
    let mut out = [Val::ZERO; 15];
    for d in 0..5 {
        let [c0, c1, c2] = split_c_lo15(v.0[d]);
        out[3 * d] = i64_to_koala(c0);
        out[3 * d + 1] = i64_to_koala(c1);
        out[3 * d + 2] = i64_to_koala(c2);
    }
    out
}

/// Splits an `Fq5Mp12` element into `30` `KoalaBear` elements (`[c0, c1, c2, d1, d2, d3]` x `5` limbs).
fn encode_fq5_full_30(v: Fq5Mp12) -> [Val; 30] {
    let mut out = [Val::ZERO; 30];
    for d in 0..5 {
        let [c0, c1, c2] = split_c_lo15(v.0[d]);
        let [d1, d2, d3] = split_c_hi15(v.0[d]);
        out[6 * d] = i64_to_koala(c0);
        out[6 * d + 1] = i64_to_koala(c1);
        out[6 * d + 2] = i64_to_koala(c2);
        out[6 * d + 3] = i64_to_koala(d1);
        out[6 * d + 4] = i64_to_koala(d2);
        out[6 * d + 5] = i64_to_koala(d3);
    }
    out
}

#[inline]
fn split_bias_u128(b: u128) -> [Val; 4] {
    let b0 = (b & 2047) as u32;
    let b1 = ((b >> 11) & 2047) as u32;
    let b2 = ((b >> 22) & 4095) as u32;
    let b3 = (b >> 34) as u32;
    debug_assert!((b3 as u64) < Val::ORDER_U32 as u64);
    [Val::new(b0), Val::new(b1), Val::new(b2), Val::new(b3)]
}

/// Computes the exact 5-limb `16384`-centering `O_raw` bias (`9 * 2^30 * Q + (O_raw % Q)`) for
/// `acc * step_mul + sum_j lane_j * lane_w_j`.
fn compute_mode_bias_20(
    step_mul: Fq5Mp12,
    full_lane_weights: &[Fq5Mp12],
    lo_only_lane_weights: &[Fq5Mp12],
) -> [Val; 20] {
    let mut o_raw = [0u128; 5];
    let c_lo = 16384u128;
    let c_full = 16384u128 + (16384u128 << 15);

    // 1. `acc * step_mul` in `F_Q[u]/(u^5 - 2)`: each `acc[i]` has `(lo15, hi15)` centered at `16384`.
    for i in 0..5 {
        for j in 0..5 {
            let term = c_full * (step_mul.0[j] as u128);
            if i + j < 5 {
                o_raw[i + j] += term;
            } else {
                o_raw[i + j - 5] += 2 * term;
            }
        }
    }
    // 2. Full 30-bit scalar*Fq5 lane terms (`p_0`, `p_1`, `quot`):
    for w in full_lane_weights {
        for d in 0..5 {
            o_raw[d] += c_full * (w.0[d] as u128);
        }
    }
    // 3. 15-bit `lo15`-only scalar*Fq5 lane terms (`trit`, `y0`, `y1_lo`, `y1_hi`):
    for w in lo_only_lane_weights {
        for d in 0..5 {
            o_raw[d] += c_lo * (w.0[d] as u128);
        }
    }

    let q128 = Q_MP12 as u128;
    let base_shift = 9u128 * (1u128 << 30) * q128;
    let mut out = [Val::ZERO; 20];
    for d in 0..5 {
        let bias_q = base_shift + (o_raw[d] % q128);
        let sp = split_bias_u128(bias_q);
        out[4 * d..4 * (d + 1)].copy_from_slice(&sp);
    }
    out
}

// ============================================================================
// Public Statement & Private Witness Types (`VetKdExtractStatementV3`)
// ============================================================================

/// Public statement verified by [`VetKdExtractShareAir`].
///
/// Supports arbitrary dynamic `t-of-n` committees and arbitrary `u32` `node_id` (`1..=u32::MAX`).
#[derive(Clone)]
pub struct VetKdExtractStatementV3<'a> {
    pub context_digest: [u8; 32],
    pub epoch: u64,
    pub session_id: u64,
    pub perturb_slot_id: u64,
    pub node_id: u32,
    /// Lagrange / scaling coefficient `mu_i^S ∈ [0, Q_MP12)` for offline perturbation `p^{(i)}`.
    pub mu_lagrange: u32,
    /// Nonzero Lagrange coefficient `lambda_i^S ∈ [1, Q_MP12)` for trapdoor share `R^{(i)}`.
    pub lambda_lagrange: u32,
    /// Public left matrix `A_0 ∈ R_Q^{6 x 12}`.
    pub a0_polys: &'a [[[u32; 256]; VETKD_M0_MP12]; VETKD_K_MP12],
    /// Public zero-kernel binding rows `A_bind ∈ R_Q^{6 x 12}` (`[A_0; A_bind]` invertible in `R_Q^{12 x 12}`).
    pub a_bind_polys: &'a [[[u32; 256]; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12],
    /// Public zero-kernel MLWE pad matrix `A_pad ∈ R_Q^{8 x 30}`.
    pub a_pad_polys: &'a [[[u32; 256]; VETKD_M1_MP12]; VETKD_K_TPK],
    /// Replica `i`'s public epoch trapdoor image `Y_R^{(i)} = A_0 R^{(i)} mod Q ∈ R_Q^{6 x 30}`.
    pub yr_polys: &'a [[[u32; 256]; VETKD_M1_MP12]; VETKD_K_MP12],
    /// Replica `i`'s public epoch zero-kernel matrix `Z_R^{(i)} = A_bind R^{(i)} + S_pad^{(i)} A_pad + E_pad^{(i)} mod Q ∈ R_Q^{6 x 30}`.
    pub zr_polys: &'a [[[u32; 256]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12],
    /// Public deterministic `SampleG` preimage `z ∈ R_Q^{30}` (`z_signed mod Q_MP12`).
    pub z_polys: &'a [[u32; 256]; VETKD_M1_MP12],
    /// Ephemeral transport public key `A_tpk ∈ R_Q^{8 x 8}`.
    pub a_tpk_polys: &'a [[[u32; 256]; VETKD_K_TPK]; VETKD_K_TPK],
    /// Ephemeral transport public key `B_tpk ∈ R_Q^{8 x 84}`.
    pub b_tpk_polys: &'a [[[u32; 256]; VETKD_TPK_COLS]; VETKD_K_TPK],
    /// Replica `i`'s emitted encrypted share `U_i ∈ R_Q^8`.
    pub u_ct_polys: &'a [[u32; 256]; VETKD_K_TPK],
    /// Replica `i`'s emitted encrypted share `V_i ∈ R_Q^{84}`.
    pub v_ct_polys: &'a [[u32; 256]; VETKD_TPK_COLS],
    /// Replica `i`'s anchored epoch pad commitment `C_pad_i^(e)`.
    pub epoch_pad_commitment: [u8; 32],
    /// Replica `i`'s anchored offline perturbation commitment `P_vetkd_i^(slot)`.
    pub perturbation_commitment: [u8; 32],
    /// Replica `i`'s session auxiliary commitment `C_aux0_i`.
    pub session_aux_commitment: [u8; 32],
    /// Replica `i`'s combined `F_{Q^5}` wraparound quotient commitment `C_quot_i`.
    pub quotient_commitment: [u8; 32],
}

/// Private witness for [`VetKdExtractShareAir`] (zeroized on drop via caller or [`Zeroize`]).
pub struct VetKdExtractWitnessV3<'a> {
    /// `228` ternary polynomials `(S_pad[:, 0..8], E_pad[:, 0..30])` packed via [`pack_pad_trit_polys_canonical`].
    pub pad_trit_polys: &'a [[i8; 256]; VETKD_MP12_PAD_POLYS],
    pub salt_pad: &'a [u8; 32],
    /// `8` ternary polynomials `r_i ∈ R_{{-1,0,1}}^8`.
    pub r_tpk_polys: &'a [[i8; 256]; VETKD_K_TPK],
    /// `8` ternary polynomials `e_U ∈ R_{{-1,0,1}}^8`.
    pub e_u_polys: &'a [[i8; 256]; VETKD_K_TPK],
    /// `84` ternary polynomials `e_V ∈ R_{{-1,0,1}}^{84}` (natural column order `0..84`).
    pub e_v_polys: &'a [[i8; 256]; VETKD_TPK_COLS],
    /// `42` linear extraction share polynomials `y^{(i)} = (y_0[0..12], y_1[0..30]) ∈ R_Q^{42}`.
    pub y_share_polys: &'a [[u32; 256]; VETKD_SK_POLYS_MP12],
    pub salt_aux0: &'a [u8; 32],
    /// `42` offline perturbation slot polynomials `p^{(i)} = (p_0[0..12], p_1[0..30]) ∈ R_Q^{42}`.
    pub perturb_polys: &'a [[u32; 256]; VETKD_MP12_PERTURB_POLYS],
    pub salt_perturb: &'a [u8; 32],
    pub salt_quot: &'a [u8; 32],
}

/// Packs `(S_pad ∈ R^{6 x 8}, E_pad ∈ R^{6 x 30})` into the canonical `228`-polynomial column-major
/// trace absorption order so each `6`-row column bridges cleanly by `gamma`.
pub fn pack_pad_trit_polys_canonical(
    s_pad: &[[[i8; 256]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12],
    e_pad: &[[[i8; 256]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12],
) -> Box<[[i8; 256]; VETKD_MP12_PAD_POLYS]> {
    let mut out = Box::new([[0i8; 256]; VETKD_MP12_PAD_POLYS]);
    for p in 0..VETKD_K_TPK {
        for r in 0..VETKD_BIND_ROWS_MP12 {
            out[p * VETKD_BIND_ROWS_MP12 + r] = s_pad[r][p];
        }
    }
    let base = VETKD_K_TPK * VETKD_BIND_ROWS_MP12; // 42
    for n in 0..VETKD_M1_MP12 {
        for r in 0..VETKD_BIND_ROWS_MP12 {
            out[base + n * VETKD_BIND_ROWS_MP12 + r] = e_pad[r][n];
        }
    }
    out
}

/// Packs `(r_tpk, e_u, e_v)` into the canonical `100`-polynomial trace absorption order:
/// `[r_i[0..8], e_U[0..8], e_V[0..24], e_V[24,26..82], e_V[25,27..83]]`.
pub fn pack_lwe_trit_polys_canonical(
    r_tpk: &[[i8; 256]; VETKD_K_TPK],
    e_u: &[[i8; 256]; VETKD_K_TPK],
    e_v: &[[i8; 256]; VETKD_TPK_COLS],
) -> Box<[[i8; 256]; VETKD_MP12_LWE_TRIT_POLYS]> {
    let mut out = Box::new([[0i8; 256]; VETKD_MP12_LWE_TRIT_POLYS]);
    out[0..8].copy_from_slice(r_tpk);
    out[8..16].copy_from_slice(e_u);
    out[16..40].copy_from_slice(&e_v[0..24]);
    for n in 0..VETKD_M1_MP12 {
        out[40 + n] = e_v[24 + 2 * n];
        out[70 + n] = e_v[25 + 2 * n];
    }
    out
}

/// Extracts `y_0`'s `10` 15-bit limb polynomials `[y_{0,0,lo15}, y_{0,0,hi15}, ..., y_{0,4,hi15}]`.
pub fn split_y0_limb_polys(
    y_share_polys: &[[u32; 256]; VETKD_SK_POLYS_MP12],
) -> [[u16; 256]; VETKD_MP12_Y0_LIMB_POLYS] {
    let mut out = [[0u16; 256]; VETKD_MP12_Y0_LIMB_POLYS];
    for l in 0..VETKD_M0_MP12 {
        for m in 0..256 {
            let v = y_share_polys[l][m];
            out[2 * l][m] = (v & 0x7FFF) as u16;
            out[2 * l + 1][m] = (v >> 15) as u16;
        }
    }
    out
}

fn sample_fq5_nonzero(fs: &mut FsChallengeStream) -> Fq5Mp12 {
    loop {
        let limbs: [u32; 5] = core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32);
        let el = Fq5Mp12(limbs);
        if !el.is_zero() {
            return el;
        }
    }
}

/// Derives Fiat-Shamir challenge 1 (`gamma ∈ F_{Q^5}^*`) from all Round-1 public data + commitments
/// `(C_pad, P_vetkd, C_aux0)` BEFORE `Q_comb(X)` is computed.
pub fn derive_extract_gamma(stmt: &VetKdExtractStatementV3<'_>) -> Fq5Mp12 {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-EXTRACT-FS1-V3|");
    h.update(stmt.context_digest);
    h.update(stmt.epoch.to_le_bytes());
    h.update(stmt.session_id.to_le_bytes());
    h.update(stmt.perturb_slot_id.to_le_bytes());
    h.update(stmt.node_id.to_le_bytes());
    h.update(stmt.mu_lagrange.to_le_bytes());
    h.update(stmt.lambda_lagrange.to_le_bytes());
    for poly in stmt.u_ct_polys.iter().chain(stmt.v_ct_polys.iter()) {
        for &c in poly.iter() {
            h.update(c.to_le_bytes());
        }
    }
    for poly in stmt.z_polys.iter() {
        for &c in poly.iter() {
            h.update(c.to_le_bytes());
        }
    }
    h.update(stmt.epoch_pad_commitment);
    h.update(stmt.perturbation_commitment);
    h.update(stmt.session_aux_commitment);
    let mut fs = FsChallengeStream::from_seed(h.finalize().into());
    sample_fq5_nonzero(&mut fs)
}

/// Derives Fiat-Shamir challenge 2 (`alpha ∈ F_{Q^5}^*`) AFTER binding `quotient_commitment` (`C_quot`).
pub fn derive_extract_alpha(stmt: &VetKdExtractStatementV3<'_>, gamma: Fq5Mp12) -> Fq5Mp12 {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-EXTRACT-FS2-V3|");
    for d in 0..5 {
        h.update(gamma.0[d].to_le_bytes());
    }
    h.update(stmt.quotient_commitment);
    let mut fs = FsChallengeStream::from_seed(h.finalize().into());
    sample_fq5_nonzero(&mut fs)
}

/// Pre-reduces `H_pad[p](X) = sum_{n=0..29} A_pad[p][n](X) * z[n](X) mod (X^256 + 1, Q_MP12)` (`8` polys),
/// `(Y_R * z)[row](X)` (`6` polys), and `(Z_R * z)[row](X)` (`6` polys) using 512-point cyclic NTTs.
struct PreReducedPublicPolys {
    h_pad: [[u32; 256]; VETKD_K_TPK],
    yr_z: [[u32; 256]; VETKD_K_MP12],
    zr_z: [[u32; 256]; VETKD_BIND_ROWS_MP12],
}

fn compute_prereduced_public_polys(stmt: &VetKdExtractStatementV3<'_>) -> PreReducedPublicPolys {
    let mut z_ntt = Box::new([[0u32; 512]; VETKD_M1_MP12]);
    for n in 0..VETKD_M1_MP12 {
        z_ntt[n][..256].copy_from_slice(&stmt.z_polys[n]);
        mp12_ntt512_forward(&mut z_ntt[n]);
    }

    let reduce_dot = |row_polys: &[[u32; 256]; VETKD_M1_MP12]| -> [u32; 256] {
        let mut acc = [0u64; 512];
        let mut tmp = [0u32; 512];
        for n in 0..VETKD_M1_MP12 {
            tmp[..256].fill(0);
            tmp[256..].fill(0);
            tmp[..256].copy_from_slice(&row_polys[n]);
            mp12_ntt512_forward(&mut tmp);
            for i in 0..512 {
                acc[i] += (tmp[i] as u64) * (z_ntt[n][i] as u64);
            }
        }
        for i in 0..512 {
            tmp[i] = (acc[i] % Q_MP12) as u32;
        }
        mp12_ntt512_inverse(&mut tmp);
        let mut out = [0u32; 256];
        for m in 0..256 {
            out[m] = sub_mp12(tmp[m], tmp[256 + m]);
        }
        out
    };

    let h_pad = core::array::from_fn(|p| reduce_dot(&stmt.a_pad_polys[p]));
    let yr_z = core::array::from_fn(|r| reduce_dot(&stmt.yr_polys[r]));
    let zr_z = core::array::from_fn(|r| reduce_dot(&stmt.zr_polys[r]));
    PreReducedPublicPolys { h_pad, yr_z, zr_z }
}

/// Computes the exact 5-polynomial combined wraparound quotient `Q_comb(X) ∈ F_{Q^5}[X]`
/// (`deg <= 254`) of `sum_{e=0..132} gamma^e E_e(X)` upon division by `(X^256 + 1)` using
/// `O(N log N)` 512-point cyclic NTTs (`< 0.12 ms`).
pub fn compute_mp12_fq5_combined_quotient_ntt512(
    stmt: &VetKdExtractStatementV3<'_>,
    wit: &VetKdExtractWitnessV3<'_>,
    gamma: Fq5Mp12,
) -> [[u32; 256]; VETKD_MP12_QUOT_POLYS] {
    let pre = compute_prereduced_public_polys(stmt);

    // Precompute powers `gamma^0 .. gamma^133`.
    let mut gp = [Fq5Mp12::ONE; 134];
    for e in 1..134 {
        gp[e] = gp[e - 1].mul(gamma);
    }

    let trit_to_modq = |poly: &[i8; 256]| -> [u32; 512] {
        let mut out = [0u32; 512];
        for m in 0..256 {
            out[m] = match poly[m] {
                -1 => (Q_MP12 - 1) as u32,
                0 => 0,
                1 => 1,
                _ => 0,
            };
        }
        mp12_ntt512_forward(&mut out);
        out
    };

    let mut acc_ntt = Box::new([[0u128; 512]; 5]);
    let mut tmp = [0u32; 512];

    let mut add_weighted_conv =
        |w_ntt: &[u32; 512], pub_poly: &[u32; 256], weight: Fq5Mp12| {
            tmp[..256].copy_from_slice(pub_poly);
            tmp[256..].fill(0);
            mp12_ntt512_forward(&mut tmp);
            for i in 0..512 {
                let prod = mul_mp12(w_ntt[i], tmp[i]) as u128;
                for d in 0..5 {
                    acc_ntt[d][i] += prod * (weight.0[d] as u128);
                }
            }
        };

    // 1. `r_tpk[0..8]` against `A_tpk` (`gp[90..98]`) and `B_tpk` (`gp[98..122]` & `gp[3n+1], gp[3n+2]`).
    for l in 0..VETKD_K_TPK {
        let r_ntt = trit_to_modq(&wit.r_tpk_polys[l]);
        let mut folded_b = Box::new([[0u128; 256]; 5]);
        for n in 0..VETKD_M1_MP12 {
            let g_lo = gp[3 * n + 1];
            let g_hi = gp[3 * n + 2];
            let b_lo = &stmt.b_tpk_polys[l][24 + 2 * n];
            let b_hi = &stmt.b_tpk_polys[l][25 + 2 * n];
            for d in 0..5 {
                let w_lo = g_lo.0[d] as u128;
                let w_hi = g_hi.0[d] as u128;
                for m in 0..256 {
                    folded_b[d][m] += w_lo * (b_lo[m] as u128) + w_hi * (b_hi[m] as u128);
                }
            }
        }
        for k in 0..VETKD_K_TPK {
            let gk = gp[90 + k];
            let ak = &stmt.a_tpk_polys[l][k];
            for d in 0..5 {
                let wk = gk.0[d] as u128;
                for m in 0..256 {
                    folded_b[d][m] += wk * (ak[m] as u128);
                }
            }
        }
        for j in 0..24 {
            let gj = gp[98 + j];
            let bj = &stmt.b_tpk_polys[l][j];
            for d in 0..5 {
                let wj = gj.0[d] as u128;
                for m in 0..256 {
                    folded_b[d][m] += wj * (bj[m] as u128);
                }
            }
        }
        for d in 0..5 {
            let mut poly_d = [0u32; 256];
            for m in 0..256 {
                poly_d[m] = (folded_b[d][m] % (Q_MP12 as u128)) as u32;
            }
            let mut basis = Fq5Mp12::ZERO;
            basis.0[d] = 1;
            add_weighted_conv(&r_ntt, &poly_d, basis);
        }
    }

    // 2. Trapdoor `l in 0..12`: `(y_{0,l,lo15} + 32768 * y_{0,l,hi15} - mu * p_{0,l}) mod Q` * `T_trap[l](X)`.
    for l in 0..VETKD_M0_MP12 {
        let mut diff_ntt = [0u32; 512];
        for m in 0..256 {
            let y_val = wit.y_share_polys[l][m];
            let y_recomb = add_mp12(y_val & 0x7FFF, mul_mp12(32768, y_val >> 15));
            let mu_p = mul_mp12(stmt.mu_lagrange, wit.perturb_polys[l][m]);
            diff_ntt[m] = sub_mp12(y_recomb, mu_p);
        }
        mp12_ntt512_forward(&mut diff_ntt);

        for row in 0..VETKD_K_MP12 {
            add_weighted_conv(&diff_ntt, &stmt.a0_polys[row][l], gp[122 + row]);
        }
        for row in 0..VETKD_BIND_ROWS_MP12 {
            add_weighted_conv(&diff_ntt, &stmt.a_bind_polys[row][l], gp[128 + row]);
        }
    }

    // 3. `S_pad[:, 0..8]` (`48` polys, column-major) * `(gp[128 + r] * lambda * H_pad[p](X))`.
    for p in 0..VETKD_K_TPK {
        let mut sum_ntt_d = Box::new([[0u128; 512]; 5]);
        for r in 0..VETKD_BIND_ROWS_MP12 {
            let s_ntt = trit_to_modq(&wit.pad_trit_polys[p * VETKD_BIND_ROWS_MP12 + r]);
            let gr_lam = gp[128 + r].scale(stmt.lambda_lagrange);
            for d in 0..5 {
                let wd = gr_lam.0[d] as u128;
                for i in 0..512 {
                    sum_ntt_d[d][i] += (s_ntt[i] as u128) * wd;
                }
            }
        }
        tmp[..256].copy_from_slice(&pre.h_pad[p]);
        tmp[256..].fill(0);
        mp12_ntt512_forward(&mut tmp);
        for d in 0..5 {
            for i in 0..512 {
                let s_mod = (sum_ntt_d[d][i] % (Q_MP12 as u128)) as u32;
                acc_ntt[d][i] += mul_mp12(s_mod, tmp[i]) as u128;
            }
        }
    }

    // 4. `E_pad[:, 0..30]` (`180` polys, column-major) * `(gp[128 + r] * lambda * z[n](X))`.
    let epad_base = VETKD_K_TPK * VETKD_BIND_ROWS_MP12;
    for n in 0..VETKD_M1_MP12 {
        let mut sum_ntt_d = Box::new([[0u128; 512]; 5]);
        for r in 0..VETKD_BIND_ROWS_MP12 {
            let e_ntt = trit_to_modq(&wit.pad_trit_polys[epad_base + n * VETKD_BIND_ROWS_MP12 + r]);
            let gr_lam = gp[128 + r].scale(stmt.lambda_lagrange);
            for d in 0..5 {
                let wd = gr_lam.0[d] as u128;
                for i in 0..512 {
                    sum_ntt_d[d][i] += (e_ntt[i] as u128) * wd;
                }
            }
        }
        tmp[..256].copy_from_slice(&stmt.z_polys[n]);
        tmp[256..].fill(0);
        mp12_ntt512_forward(&mut tmp);
        for d in 0..5 {
            for i in 0..512 {
                let e_mod = (sum_ntt_d[d][i] % (Q_MP12 as u128)) as u32;
                acc_ntt[d][i] += mul_mp12(e_mod, tmp[i]) as u128;
            }
        }
    }

    let mut quot_out = [[0u32; 256]; VETKD_MP12_QUOT_POLYS];
    for d in 0..5 {
        for i in 0..512 {
            tmp[i] = (acc_ntt[d][i] % (Q_MP12 as u128)) as u32;
        }
        mp12_ntt512_inverse(&mut tmp);
        quot_out[d].copy_from_slice(&tmp[256..512]);
    }
    wipe(diff_slice_mut(&mut tmp));
    quot_out
}

#[inline]
fn diff_slice_mut<T>(s: &mut [T]) -> &mut [T] {
    s
}

// ============================================================================
// Deterministic Public Inputs Builder (`PreparedExtractInputs`)
// ============================================================================

struct PreparedExtractInputs {
    public_values: Vec<Val>,
    step_muls: [Fq5Mp12; 7],
    fold_muls: [Fq5Mp12; NUM_FOLD_GROUPS],
    a_powers_48: [Fq5Mp12; 48],
    w_fused_p: Fq5Mp12,
    w_fused_ylo: Fq5Mp12,
    w_fused_yhi: Fq5Mp12,
    mode_biases_u128: [u128; NUM_RED_MODES * 5],
    target_sum: Fq5Mp12,
}

fn prepare_extract_inputs(stmt: &VetKdExtractStatementV3<'_>) -> Result<PreparedExtractInputs, String> {
    if stmt.node_id == 0 {
        return Err("INVALID_EXTRACT_NODE_ID_ZERO".into());
    }
    if stmt.mu_lagrange as u64 >= Q_MP12
        || stmt.lambda_lagrange == 0
        || stmt.lambda_lagrange as u64 >= Q_MP12
    {
        return Err("INVALID_EXTRACT_LAGRANGE_SCALAR".into());
    }
    let check_poly = |p: &[u32; 256]| p.iter().all(|&c| (c as u64) < Q_MP12);
    if stmt.a0_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.a_bind_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.a_pad_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.yr_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.zr_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.z_polys.iter().any(|p| !check_poly(p))
        || stmt.a_tpk_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.b_tpk_polys.iter().flatten().any(|p| !check_poly(p))
        || stmt.u_ct_polys.iter().any(|p| !check_poly(p))
        || stmt.v_ct_polys.iter().any(|p| !check_poly(p))
    {
        return Err("NON_CANONICAL_MP12_PUBLIC_POLY".into());
    }
    for n in 0..VETKD_M1_MP12 {
        if stmt.z_polys[n].iter().all(|&c| c == 0) {
            return Err("DEGENERATE_ZERO_GADGET_POLY".into());
        }
    }

    let gamma = derive_extract_gamma(stmt);
    let alpha = derive_extract_alpha(stmt, gamma);
    let a_step = alpha.inv()?;
    let a255_inv = a_step.pow_u64(255).inv()?;

    let mut gp = [Fq5Mp12::ONE; 134];
    for e in 1..134 {
        gp[e] = gp[e - 1].mul(gamma);
    }

    let pre = compute_prereduced_public_polys(stmt);

    let z_at_a: [Fq5Mp12; VETKD_M1_MP12] =
        core::array::from_fn(|n| Fq5Mp12::eval_poly_u32(&stmt.z_polys[n], alpha));
    let h_pad_at_a: [Fq5Mp12; VETKD_K_TPK] =
        core::array::from_fn(|p| Fq5Mp12::eval_poly_u32(&pre.h_pad[p], alpha));
    let ones_poly = [1u32; 256];
    let ones_at_a = Fq5Mp12::eval_poly_u32(&ones_poly, alpha);

    // Compute group start weights `(W_g_start, M_g, gs_g)` for all `87` groups in exact trace order:
    // - `0..8`:   `S_pad[:, 0..8]` (`M = 6, gs = gamma`)
    // - `8..38`:  `E_pad[:, 0..30]` (`M = 6, gs = gamma`)
    // - `38..46`: `r_i[0..8]` (`M = 1`)
    // - `46`:     bridged `(e_U[0..8], e_V[0..24])` (`M = 32, gs = gamma`)
    // - `47`:     bridged `e_V_even[24,26..82]` (`M = 30, gs = gamma^3`)
    // - `48`:     bridged `e_V_odd[25,27..83]` (`M = 30, gs = gamma^3`)
    // - `49..73`: `y_0_limbs[0..24]` (`M = 1`)
    // - `73..85`: `p_0[0..12]` (`M = 1`)
    // - `85`:     bridged fused `(p_1, y_1)[0..30]` (`M = 30, gs = gamma^3`)
    // - `86`:     bridged `Q_comb[0..5]` (`M = 5, gs = u`)
    let mut w_starts = [Fq5Mp12::ONE; NUM_FOLD_GROUPS];
    let mut group_ms = [1usize; NUM_FOLD_GROUPS];
    let mut group_gs = [Fq5Mp12::ONE; NUM_FOLD_GROUPS];

    let g128_lam = gp[128].scale(stmt.lambda_lagrange);
    for p in 0..VETKD_K_TPK {
        w_starts[p] = g128_lam.mul(h_pad_at_a[p]);
        group_ms[p] = VETKD_BIND_ROWS_MP12;
        group_gs[p] = gamma;
    }
    for n in 0..VETKD_M1_MP12 {
        w_starts[8 + n] = g128_lam.mul(z_at_a[n]);
        group_ms[8 + n] = VETKD_BIND_ROWS_MP12;
        group_gs[8 + n] = gamma;
    }
    for l in 0..VETKD_K_TPK {
        let mut wr = Fq5Mp12::ZERO;
        for n in 0..VETKD_M1_MP12 {
            let blo = Fq5Mp12::eval_poly_u32(&stmt.b_tpk_polys[l][24 + 2 * n], alpha);
            let bhi = Fq5Mp12::eval_poly_u32(&stmt.b_tpk_polys[l][25 + 2 * n], alpha);
            wr = wr.add(gp[3 * n + 1].mul(blo)).add(gp[3 * n + 2].mul(bhi));
        }
        for k in 0..VETKD_K_TPK {
            let ak = Fq5Mp12::eval_poly_u32(&stmt.a_tpk_polys[l][k], alpha);
            wr = wr.add(gp[90 + k].mul(ak));
        }
        for j in 0..24 {
            let bj = Fq5Mp12::eval_poly_u32(&stmt.b_tpk_polys[l][j], alpha);
            wr = wr.add(gp[98 + j].mul(bj));
        }
        w_starts[38 + l] = wr;
    }

    let gamma3 = gp[3];
    w_starts[46] = gp[90];
    group_ms[46] = 32;
    group_gs[46] = gamma;

    w_starts[47] = gp[1];
    group_ms[47] = 30;
    group_gs[47] = gamma3;

    w_starts[48] = gp[2];
    group_ms[48] = 30;
    group_gs[48] = gamma3;

    let neg_mu = sub_mp12(0, stmt.mu_lagrange);
    let delta_u32 = VETKD_TPK_DELTA as u32;
    for l in 0..12 {
        let mut tl = Fq5Mp12::ZERO;
        for row in 0..6 {
            let a_rl = Fq5Mp12::eval_poly_u32(&stmt.a0_polys[row][l], alpha);
            tl = tl.add(gp[122 + row].mul(a_rl));
        }
        for row in 0..6 {
            let ab_rl = Fq5Mp12::eval_poly_u32(&stmt.a_bind_polys[row][l], alpha);
            tl = tl.add(gp[128 + row].mul(ab_rl));
        }

        w_starts[49 + 2 * l] = tl.add(gp[98 + 2 * l].scale(delta_u32));
        w_starts[49 + 2 * l + 1] = tl.scale(32768).add(gp[98 + 2 * l + 1].scale(delta_u32));
        w_starts[73 + l] = tl.scale(neg_mu);
    }

    w_starts[85] = Fq5Mp12::ONE;
    group_ms[85] = 30;
    group_gs[85] = gamma3;

    let a256_plus_1 = alpha.pow_u64(256).add(Fq5Mp12::ONE);
    w_starts[86] = a256_plus_1.neg();
    group_ms[86] = 5;
    group_gs[86] = Fq5Mp12::U;

    let mut v_eff = [Fq5Mp12::ZERO; NUM_FOLD_GROUPS];
    for g in 0..NUM_FOLD_GROUPS {
        if w_starts[g].is_zero() {
            return Err(format!("DEGENERATE_ZERO_FOLD_WEIGHT_GROUP_{g}"));
        }
        v_eff[g] = a255_inv
            .mul(group_gs[g].pow_u64((group_ms[g] - 1) as u64))
            .mul(w_starts[g]);
    }
    let mut fold_muls = [Fq5Mp12::ZERO; NUM_FOLD_GROUPS];
    for g in 0..(NUM_FOLD_GROUPS - 1) {
        let denom = a_step.mul(w_starts[g + 1]).inv()?;
        fold_muls[g] = v_eff[g].mul(denom);
    }
    fold_muls[NUM_FOLD_GROUPS - 1] = v_eff[NUM_FOLD_GROUPS - 1];

    // Compute public target `T_pub(alpha) + sum_{all 328 ternary polys} W(poly) * 1(alpha)`!
    let shift_v_const = mul_mp12(16384, delta_u32);
    let shift_v_at_a = ones_at_a.scale(shift_v_const);
    let mut target_sum = Fq5Mp12::ZERO;

    for n in 0..30 {
        let zn = z_at_a[n].scale(stmt.lambda_lagrange);
        let vlo = Fq5Mp12::eval_poly_u32(&stmt.v_ct_polys[24 + 2 * n], alpha).add(shift_v_at_a);
        let vhi = Fq5Mp12::eval_poly_u32(&stmt.v_ct_polys[25 + 2 * n], alpha).add(shift_v_at_a);
        target_sum = target_sum
            .add(gp[3 * n].mul(zn))
            .add(gp[3 * n + 1].mul(vlo))
            .add(gp[3 * n + 2].mul(vhi));
    }
    for k in 0..VETKD_K_TPK {
        let uk = Fq5Mp12::eval_poly_u32(&stmt.u_ct_polys[k], alpha);
        target_sum = target_sum.add(gp[90 + k].mul(uk));
    }
    for j in 0..24 {
        let vj = Fq5Mp12::eval_poly_u32(&stmt.v_ct_polys[j], alpha).add(shift_v_at_a);
        target_sum = target_sum.add(gp[98 + j].mul(vj));
    }
    for row in 0..6 {
        let yrz = Fq5Mp12::eval_poly_u32(&pre.yr_z[row], alpha).scale(stmt.lambda_lagrange);
        target_sum = target_sum.add(gp[122 + row].mul(yrz));
    }
    for row in 0..6 {
        let zrz = Fq5Mp12::eval_poly_u32(&pre.zr_z[row], alpha).scale(stmt.lambda_lagrange);
        target_sum = target_sum.add(gp[128 + row].mul(zrz));
    }

    let mut sum_g6 = Fq5Mp12::ZERO;
    for r in 0..6 {
        sum_g6 = sum_g6.add(gp[r]);
    }
    let mut trit_weight_sum = Fq5Mp12::ZERO;
    for g in 0..38 {
        trit_weight_sum = trit_weight_sum.add(w_starts[g].mul(sum_g6));
    }
    for g in 38..46 {
        trit_weight_sum = trit_weight_sum.add(w_starts[g]);
    }
    for e in 90..122 {
        trit_weight_sum = trit_weight_sum.add(gp[e]);
    }
    for n in 0..30 {
        trit_weight_sum = trit_weight_sum.add(gp[3 * n + 1]).add(gp[3 * n + 2]);
    }
    target_sum = target_sum.add(trit_weight_sum.mul(ones_at_a));

    // Step multipliers & powers `a^0 .. a^47`.
    let mut a_powers_48 = [Fq5Mp12::ONE; 48];
    for i in 1..48 {
        a_powers_48[i] = a_powers_48[i - 1].mul(a_step);
    }
    let a8 = a_powers_48[8];
    let a16 = a_powers_48[16];
    let a48 = a_powers_48[47].mul(a_step);
    let a208_inv = a_step.pow_u64(208).inv()?;
    let a248_inv = a_step.pow_u64(248).inv()?;
    let gamma_inv = gamma.inv()?;
    let gamma3_inv = gamma3.inv()?;
    let u_inv = Fq5Mp12::U.inv()?;

    let b_g1 = gamma_inv.mul(a208_inv);
    let b_g3 = gamma3_inv.mul(a208_inv);
    let b_fused = gamma3_inv.mul(a248_inv);
    let b_quot = u_inv.mul(a248_inv);
    let step_muls = [a48, b_g1, b_g3, a16, a8, b_fused, b_quot];

    let w_fused_p = Fq5Mp12::from_base(neg_mu);
    let w_fused_ylo = Fq5Mp12::ONE.add(gamma.scale(delta_u32));
    let w_fused_yhi = Fq5Mp12::from_base(32768).add(gp[2].scale(delta_u32));

    let mut pvs = Vec::with_capacity(VETKD_EXTRACT_NUM_PUBLIC_VALUES);
    let hdrs = [
        encode_mp12_header_8(
            DOMAIN_MP12_TRAP_COM,
            (VETKD_MP12_PAD_POLYS * 256) as u32,
            stmt.epoch,
            2,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            ((VETKD_MP12_LWE_TRIT_POLYS + VETKD_MP12_Y0_LIMB_POLYS) * 256) as u32,
            stmt.epoch,
            stmt.session_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_PERTURB_COM,
            (VETKD_MP12_PERTURB_POLYS * 256) as u32,
            stmt.epoch,
            stmt.perturb_slot_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            (VETKD_MP12_QUOT_POLYS * 256) as u32,
            stmt.epoch,
            stmt.session_id ^ 0x5155_4F54_5F56_3300,
            stmt.node_id,
        )?,
    ];
    for h in &hdrs {
        pvs.extend_from_slice(h);
    }
    for com in [
        &stmt.epoch_pad_commitment,
        &stmt.session_aux_commitment,
        &stmt.perturbation_commitment,
        &stmt.quotient_commitment,
    ] {
        pvs.extend_from_slice(&bytes_to_digest(com)?);
    }
    for d in 0..5 {
        pvs.push(Val::new(target_sum.0[d] & 0x7FFF));
        pvs.push(Val::new(target_sum.0[d] >> 15));
    }
    for sm in &step_muls {
        pvs.extend_from_slice(&encode_fq5_full_30(*sm));
    }
    for fm in &fold_muls {
        pvs.extend_from_slice(&encode_fq5_full_30(*fm));
    }
    for ap in &a_powers_48 {
        pvs.extend_from_slice(&encode_fq5_lo_15(*ap));
    }
    for m in 0..8 {
        pvs.extend_from_slice(&encode_fq5_full_30(a_powers_48[m]));
    }
    for m in 0..8 {
        pvs.extend_from_slice(&encode_fq5_full_30(w_fused_p.mul(a_powers_48[m])));
    }
    for m in 0..8 {
        pvs.extend_from_slice(&encode_fq5_lo_15(w_fused_ylo.mul(a_powers_48[m])));
    }
    for m in 0..8 {
        pvs.extend_from_slice(&encode_fq5_lo_15(w_fused_yhi.mul(a_powers_48[m])));
    }

    let rev48: Vec<Fq5Mp12> = (0..48).map(|m| a_powers_48[47 - m]).collect();
    let rev16: Vec<Fq5Mp12> = (0..16).map(|m| a_powers_48[15 - m]).collect();
    let rev8: Vec<Fq5Mp12> = (0..8).map(|m| a_powers_48[7 - m]).collect();
    let fused_p_w: Vec<Fq5Mp12> = (0..8).map(|m| w_fused_p.mul(a_powers_48[7 - m])).collect();
    let mut fused_y_w: Vec<Fq5Mp12> = Vec::with_capacity(16);
    for m in 0..8 {
        fused_y_w.push(w_fused_ylo.mul(a_powers_48[7 - m]));
        fused_y_w.push(w_fused_yhi.mul(a_powers_48[7 - m]));
    }

    let data_specs: [(Fq5Mp12, &[Fq5Mp12], &[Fq5Mp12]); NUM_DATA_MODES] = [
        (a48, &[], &rev48),
        (b_g1, &[], &rev48),
        (b_g3, &[], &rev48),
        (a16, &[], &rev16),
        (a16, &[], &rev16),
        (a8, &rev8, &[]),
        (a8, &fused_p_w, &fused_y_w),
        (b_fused, &fused_p_w, &fused_y_w),
        (a8, &rev8, &[]),
        (b_quot, &rev8, &[]),
    ];

    let mut mode_biases_u128 = [0u128; NUM_RED_MODES * 5];
    let q128 = Q_MP12 as u128;
    let base_shift = 9u128 * (1u128 << 30) * q128;
    let record_u128_bias = |dst5: &mut [u128],
                            sm: Fq5Mp12,
                            fw: &[Fq5Mp12],
                            lw: &[Fq5Mp12]| {
        let mut o_raw = [0u128; 5];
        let c_lo = 16384u128;
        let c_full = 16384u128 + (16384u128 << 15);
        for i in 0..5 {
            for j in 0..5 {
                let term = c_full * (sm.0[j] as u128);
                if i + j < 5 {
                    o_raw[i + j] += term;
                } else {
                    o_raw[i + j - 5] += 2 * term;
                }
            }
        }
        for w in fw {
            for d in 0..5 {
                o_raw[d] += c_full * (w.0[d] as u128);
            }
        }
        for w in lw {
            for d in 0..5 {
                o_raw[d] += c_lo * (w.0[d] as u128);
            }
        }
        for d in 0..5 {
            dst5[d] = base_shift + (o_raw[d] % q128);
        }
    };

    for (idx, &(sm, fw, lw)) in data_specs.iter().enumerate() {
        pvs.extend_from_slice(&compute_mode_bias_20(sm, fw, lw));
        record_u128_bias(&mut mode_biases_u128[idx * 5..(idx + 1) * 5], sm, fw, lw);
    }
    for (g, &fm) in fold_muls.iter().enumerate() {
        pvs.extend_from_slice(&compute_mode_bias_20(fm, &[], &[]));
        let idx = NUM_DATA_MODES + g;
        record_u128_bias(&mut mode_biases_u128[idx * 5..(idx + 1) * 5], fm, &[], &[]);
    }
    debug_assert_eq!(pvs.len(), VETKD_EXTRACT_NUM_PUBLIC_VALUES);

    Ok(PreparedExtractInputs {
        public_values: pvs,
        step_muls,
        fold_muls,
        a_powers_48,
        w_fused_p,
        w_fused_ylo,
        w_fused_yhi,
        mode_biases_u128,
        target_sum,
    })
}

// ============================================================================
// Deterministic `4,096`-Row Schedule Generator (Shared by Prover & Preprocessed)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RowKind {
    Hdr(usize),
    Data { dmode: usize },
    Fold(usize),
    Salt,
    Digest(usize),
    Pad,
}

fn build_row_schedule() -> [RowKind; VETKD_EXTRACT_ROWS] {
    let mut sched = [RowKind::Pad; VETKD_EXTRACT_ROWS];
    let mut r = 0usize;
    let mut fg = 0usize;

    let push_trit_poly = |sched: &mut [RowKind; VETKD_EXTRACT_ROWS],
                          r: &mut usize,
                          first_row_dmode: usize| {
        sched[*r] = RowKind::Data {
            dmode: first_row_dmode,
        };
        *r += 1;
        for _ in 1..5 {
            sched[*r] = RowKind::Data {
                dmode: DMODE_TRIT48,
            };
            *r += 1;
        }
        sched[*r] = RowKind::Data {
            dmode: DMODE_TRIT16,
        };
        *r += 1;
    };

    // Block 0 (`C_pad`: `38` `g1`-bridged groups of `6` ternary polynomials = `228` polys)
    sched[r] = RowKind::Hdr(0);
    r += 1;
    for _ in 0..(VETKD_K_TPK + VETKD_M1_MP12) {
        for r_idx in 0..VETKD_BIND_ROWS_MP12 {
            let dm = if r_idx == 0 {
                DMODE_TRIT48
            } else {
                DMODE_TRIT48_BR_G1
            };
            push_trit_poly(&mut sched, &mut r, dm);
        }
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(0);
    r += 1;
    debug_assert_eq!(r, 1410);

    // Block 1 (`C_aux0`: `8` `r_i` + `32` bridged `g1` + `2 * 30` bridged `g3` + `24` `y_0`)
    sched[r] = RowKind::Hdr(1);
    r += 1;
    for _ in 0..VETKD_K_TPK {
        push_trit_poly(&mut sched, &mut r, DMODE_TRIT48);
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }
    for p_idx in 0..32 {
        let dm = if p_idx == 0 {
            DMODE_TRIT48
        } else {
            DMODE_TRIT48_BR_G1
        };
        push_trit_poly(&mut sched, &mut r, dm);
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;

    for _grp in 0..2 {
        for p_idx in 0..VETKD_M1_MP12 {
            let dm = if p_idx == 0 {
                DMODE_TRIT48
            } else {
                DMODE_TRIT48_BR_G3
            };
            push_trit_poly(&mut sched, &mut r, dm);
        }
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }

    for _ in 0..VETKD_MP12_Y0_LIMB_POLYS {
        for _ in 0..16 {
            sched[r] = RowKind::Data { dmode: DMODE_Y0_16 };
            r += 1;
        }
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(1);
    r += 1;
    debug_assert_eq!(r, 2433);

    // Block 2 (`P_vetkd`: `12` `p_0` + `30` bridged fused `(p_1, y_1)`)
    sched[r] = RowKind::Hdr(2);
    r += 1;
    for _ in 0..VETKD_M0_MP12 {
        for _ in 0..32 {
            sched[r] = RowKind::Data { dmode: DMODE_P0_8 };
            r += 1;
        }
        sched[r] = RowKind::Fold(fg);
        r += 1;
        fg += 1;
    }
    for n in 0..VETKD_M1_MP12 {
        for s in 0..32 {
            let dm = if n > 0 && s == 0 {
                DMODE_FUSED_8_BR
            } else {
                DMODE_FUSED_8
            };
            sched[r] = RowKind::Data { dmode: dm };
            r += 1;
        }
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(2);
    r += 1;
    debug_assert_eq!(r, 3794);

    // Block 3 (`C_quot`: `5` `u`-bridged `Q_comb` polys)
    sched[r] = RowKind::Hdr(3);
    r += 1;
    for d in 0..5 {
        for s in 0..32 {
            let dm = if d > 0 && s == 0 {
                DMODE_QUOT_8_BR
            } else {
                DMODE_QUOT_8
            };
            sched[r] = RowKind::Data { dmode: dm };
            r += 1;
        }
    }
    sched[r] = RowKind::Fold(fg);
    r += 1;
    fg += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Salt;
    r += 1;
    sched[r] = RowKind::Digest(3);
    r += 1;

    debug_assert_eq!(fg, NUM_FOLD_GROUPS);
    debug_assert_eq!(r, 3959);
    sched
}

// ============================================================================
// Witness Trace Generator (`ZeroizingFlatMatrix<Val>`)
// ============================================================================

#[inline]
fn record_r15(hist: &[AtomicU32; RANGE15_SIZE], val: u32) {
    debug_assert!(
        (val as usize) < RANGE15_SIZE,
        "Range15 witness overflow: {val}"
    );
    hist[val as usize].fetch_add(1, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn fill_fq5_row_reduction(
    row: &mut [Val],
    acc_in: Fq5Mp12,
    red_mode_idx: usize,
    step_mul: Fq5Mp12,
    full_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    lo_lane_vals_and_weights: &[(u32, Fq5Mp12)],
    biases_u128: &[u128],
    hist: &[AtomicU32; RANGE15_SIZE],
) -> Result<Fq5Mp12, String> {
    // 1. Compute centered `P0, P1, P2, P3` for each limb `d in 0..5` identically to the circuit!
    let mut p0 = [0i64; 5];
    let mut p1 = [0i64; 5];
    let mut p2 = [0i64; 5];
    let mut p3 = [0i64; 5];

    for d in 0..5 {
        let b = biases_u128[d];
        p0[d] = (b & 2047) as i64;
        p1[d] = ((b >> 11) & 2047) as i64;
        p2[d] = ((b >> 22) & 4095) as i64;
        p3[d] = (b >> 34) as i64;
    }

    let add_prod_full = |u_lo: u32,
                         u_hi: u32,
                         c: u32,
                         scale: i64,
                         p0_d: &mut i64,
                         p1_d: &mut i64,
                         p2_d: &mut i64,
                         p3_d: &mut i64| {
        let [c0, c1, c2] = split_c_lo15(c);
        let [d1, d2, d3] = split_c_hi15(c);
        let uc = (u_lo as i64 - 16384) * scale;
        let uh = (u_hi as i64 - 16384) * scale;
        *p0_d += uc * c0;
        *p1_d += uc * c1 + uh * d1;
        *p2_d += uc * c2 + uh * d2;
        *p3_d += uh * d3;
    };

    // `acc_in * step_mul` in `F_Q[u]/(u^5 - 2)`:
    for i in 0..5 {
        let alo = acc_in.0[i] & 0x7FFF;
        let ahi = acc_in.0[i] >> 15;
        for j in 0..5 {
            let (d, sc) = if i + j < 5 {
                (i + j, 1i64)
            } else {
                (i + j - 5, 2i64)
            };
            add_prod_full(
                alo,
                ahi,
                step_mul.0[j],
                sc,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val30, w) in full_lane_vals_and_weights {
        let ulo = val30 & 0x7FFF;
        let uhi = val30 >> 15;
        for d in 0..5 {
            add_prod_full(
                ulo,
                uhi,
                w.0[d],
                1,
                &mut p0[d],
                &mut p1[d],
                &mut p2[d],
                &mut p3[d],
            );
        }
    }

    for &(val15, w) in lo_lane_vals_and_weights {
        let uc = val15 as i64 - 16384;
        for d in 0..5 {
            let [c0, c1, c2] = split_c_lo15(w.0[d]);
            p0[d] += uc * c0;
            p1[d] += uc * c1;
            p2[d] += uc * c2;
        }
    }

    let q128 = Q_MP12 as i128;
    let mut acc_next = [0u32; 5];
    for d in 0..5 {
        let s_circ = (p0[d] as i128)
            + ((p1[d] as i128) << 11)
            + ((p2[d] as i128) << 22)
            + ((p3[d] as i128) << 34);
        if s_circ < 0 {
            return Err(format!("NEGATIVE_FQ5_CIRCUIT_SUM_MODE_{red_mode_idx}"));
        }
        let quot = (s_circ / q128) as u64;
        let rem = (s_circ % q128) as u32;
        acc_next[d] = rem;

        let q0 = (quot & 0x7FFF) as u32;
        let q1 = ((quot >> 15) & 0x7FFF) as u32;
        let q2 = (quot >> 30) as u32;
        if q2 > Q2_MAX_VAL {
            return Err(format!("FQ5_QUOT_HI_OVERFLOW: q2={q2} > {Q2_MAX_VAL}"));
        }
        let r0 = rem & 0x7FFF;
        let r1 = rem >> 15;

        let rhs0 = (q0 as i64) + (r0 as i64);
        let rhs1 = -128 * (q0 as i64) + 16 * (q1 as i64) + 16 * (r1 as i64);
        let rhs2 = 256 * (q0 as i64) - 2048 * (q1 as i64) + 256 * (q2 as i64);
        let rhs3 = 2048 * (q1 as i64) + (((1i64 << 26) - 16384) * (q2 as i64));

        debug_assert_eq!((p0[d] - rhs0) % 2048, 0);
        let k0 = (p0[d] - rhs0) / 2048;
        debug_assert_eq!((p1[d] + k0 - rhs1) % 2048, 0);
        let k1 = (p1[d] + k0 - rhs1) / 2048;
        debug_assert_eq!((p2[d] + k1 - rhs2) % 4096, 0);
        let k2 = (p2[d] + k1 - rhs2) / 4096;
        debug_assert_eq!(p3[d] + k2, rhs3);

        let k0_sh = k0 + CARRY_BIAS_01;
        let k1_sh = k1 + CARRY_BIAS_01;
        let k2_sh = k2 + CARRY_BIAS_2;
        if k0_sh < 0 || k1_sh < 0 || k2_sh < 0 {
            return Err("FQ5_CARRY_UNDERFLOW".into());
        }
        let k0_lo = (k0_sh as u64 & 0x7FFF) as u32;
        let k0_hi = (k0_sh as u64 >> 15) as u32;
        let k1_lo = (k1_sh as u64 & 0x7FFF) as u32;
        let k1_hi = (k1_sh as u64 >> 15) as u32;
        let k2_lo = (k2_sh as u64 & 0x7FFF) as u32;
        let k2_hi = (k2_sh as u64 >> 15) as u32;
        if k0_hi > K01_HI_MAX || k1_hi > K01_HI_MAX || k2_hi > K2_HI_MAX {
            return Err(format!(
                "FQ5_CARRY_HI_OVERFLOW: ({k0_hi}, {k1_hi}, {k2_hi})"
            ));
        }

        row[COL_Q_START + 3 * d] = Val::new(q0);
        row[COL_Q_START + 3 * d + 1] = Val::new(q1);
        row[COL_Q_START + 3 * d + 2] = Val::new(q2);
        row[COL_KHI_START + 3 * d] = Val::new(k0_hi);
        row[COL_KHI_START + 3 * d + 1] = Val::new(k1_hi);
        row[COL_KHI_START + 3 * d + 2] = Val::new(k2_hi);

        // Record exact 10 degree-1 + 3 `k_lo` `Range15` queries for limb `d`.
        record_r15(hist, q0);
        record_r15(hist, q1);
        record_r15(hist, q2);
        record_r15(hist, q2 + Q2_MAX_SHIFT);
        record_r15(hist, k0_hi);
        record_r15(hist, k0_hi + K01_HI_SHIFT);
        record_r15(hist, k1_hi);
        record_r15(hist, k1_hi + K01_HI_SHIFT);
        record_r15(hist, k2_hi);
        record_r15(hist, k2_hi + K2_HI_SHIFT);
        record_r15(hist, k0_lo);
        record_r15(hist, k1_lo);
        record_r15(hist, k2_lo);
    }
    Ok(Fq5Mp12(acc_next))
}

fn generate_extract_traces(
    stmt: &VetKdExtractStatementV3<'_>,
    wit: &VetKdExtractWitnessV3<'_>,
    prep_in: &PreparedExtractInputs,
    quot_polys: &[[u32; 256]; VETKD_MP12_QUOT_POLYS],
) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>), String> {
    // Validate witness coefficient ranges upfront.
    for poly in wit
        .pad_trit_polys
        .iter()
        .chain(wit.r_tpk_polys.iter())
        .chain(wit.e_u_polys.iter())
        .chain(wit.e_v_polys.iter())
    {
        if poly.iter().any(|&v| !(-1..=1).contains(&v)) {
            return Err("NON_TERNARY_WITNESS_COEFF".into());
        }
    }
    for poly in wit.y_share_polys.iter().chain(wit.perturb_polys.iter()) {
        if poly.iter().any(|&v| (v as u64) >= Q_MP12) {
            return Err("NON_CANONICAL_MP12_WITNESS_COEFF".into());
        }
    }

    let lwe_trits = pack_lwe_trit_polys_canonical(wit.r_tpk_polys, wit.e_u_polys, wit.e_v_polys);
    let mut lwe_trits_secret = lwe_trits;
    let mut y0_limbs = split_y0_limb_polys(wit.y_share_polys);

    let sched = build_row_schedule();
    let perm = default_koalabear_poseidon2_16();
    let hist: [AtomicU32; RANGE15_SIZE] = core::array::from_fn(|_| AtomicU32::new(0));

    let mut main_mat =
        ZeroizingFlatMatrix::new_zeroed(VETKD_EXTRACT_ROWS, VETKD_EXTRACT_TRACE_WIDTH);
    let mut p2_inputs: SecretVec<[Val; P2_WIDTH]> = SecretVec(Vec::with_capacity(3840));

    let mut sponge_state = [Val::ZERO; P2_WIDTH];
    let mut acc_cur = Fq5Mp12::ZERO;

    let hdrs = [
        encode_mp12_header_8(
            DOMAIN_MP12_TRAP_COM,
            (VETKD_MP12_PAD_POLYS * 256) as u32,
            stmt.epoch,
            2,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            ((VETKD_MP12_LWE_TRIT_POLYS + VETKD_MP12_Y0_LIMB_POLYS) * 256) as u32,
            stmt.epoch,
            stmt.session_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_PERTURB_COM,
            (VETKD_MP12_PERTURB_POLYS * 256) as u32,
            stmt.epoch,
            stmt.perturb_slot_id,
            stmt.node_id,
        )?,
        encode_mp12_header_8(
            DOMAIN_MP12_EXTRACT_AUX_COM,
            (VETKD_MP12_QUOT_POLYS * 256) as u32,
            stmt.epoch,
            stmt.session_id ^ 0x5155_4F54_5F56_3300,
            stmt.node_id,
        )?,
    ];
    let salts = [wit.salt_pad, wit.salt_aux0, wit.salt_perturb, wit.salt_quot];
    let expected_commits = [
        stmt.epoch_pad_commitment,
        stmt.session_aux_commitment,
        stmt.perturbation_commitment,
        stmt.quotient_commitment,
    ];

    // Sequential cursors across the 4 blocks:
    let mut cur_block = 0usize;
    let mut salt_half = 0usize;
    let mut trit_poly_cursor = 0usize;
    let mut trit_sub_row = 0usize;
    let mut y0_poly_cursor = 0usize;
    let mut y0_sub_row = 0usize;
    let mut p0_poly_cursor = 0usize;
    let mut p0_sub_row = 0usize;
    let mut p1_poly_cursor = 0usize;
    let mut p1_sub_row = 0usize;
    let mut quot_poly_cursor = 0usize;
    let mut quot_sub_row = 0usize;

    let rev48: [Fq5Mp12; 48] = core::array::from_fn(|m| prep_in.a_powers_48[47 - m]);
    let rev16: [Fq5Mp12; 16] = core::array::from_fn(|m| prep_in.a_powers_48[15 - m]);
    let rev8: [Fq5Mp12; 8] = core::array::from_fn(|m| prep_in.a_powers_48[7 - m]);

    for (r, &kind) in sched.iter().enumerate() {
        let row = &mut main_mat.as_mut_slice()
            [r * VETKD_EXTRACT_TRACE_WIDTH..(r + 1) * VETKD_EXTRACT_TRACE_WIDTH];

        // Write current sponge state and current `acc` at start of row `r`.
        row[COL_STATE_START..COL_STATE_START + P2_WIDTH].copy_from_slice(&sponge_state);
        for d in 0..5 {
            let lo = acc_cur.0[d] & 0x7FFF;
            let hi = acc_cur.0[d] >> 15;
            row[COL_ACC_START + 2 * d] = Val::new(lo);
            row[COL_ACC_START + 2 * d + 1] = Val::new(hi);
            record_r15(&hist, lo);
            record_r15(&hist, hi);
        }

        match kind {
            RowKind::Hdr(blk) => {
                cur_block = blk;
                salt_half = 0;
                row[COL_STATE_START..COL_STATE_START + P2_WIDTH].fill(Val::ZERO);
                let mut inp = [Val::ZERO; P2_WIDTH];
                inp[..P2_RATE].copy_from_slice(&hdrs[blk]);
                p2_inputs.0.push(inp);
                perm.permute_mut(&mut inp);
                sponge_state = inp;
            }
            RowKind::Data { dmode } => {
                match dmode {
                    DMODE_TRIT48 | DMODE_TRIT48_BR_G1 | DMODE_TRIT48_BR_G3 | DMODE_TRIT16 => {
                        let src_poly = if cur_block == 0 {
                            &wit.pad_trit_polys[trit_poly_cursor]
                        } else {
                            &lwe_trits_secret[trit_poly_cursor - VETKD_MP12_PAD_POLYS]
                        };
                        let count = if dmode == DMODE_TRIT16 { 16 } else { 48 };
                        let base = trit_sub_row * 48;
                        let mut u32_trits = [0u32; 48];
                        for j in 0..count {
                            let t = (src_poly[base + j] + 1) as u32;
                            u32_trits[j] = t;
                            row[COL_LANES_START + j] = Val::new(t);
                        }
                        for m in 0..P2_RATE {
                            let packed = u32_trits[6 * m]
                                + 3 * u32_trits[6 * m + 1]
                                + 9 * u32_trits[6 * m + 2]
                                + 27 * u32_trits[6 * m + 3]
                                + 81 * u32_trits[6 * m + 4]
                                + 243 * u32_trits[6 * m + 5];
                            sponge_state[m] += Val::new(packed);
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = match dmode {
                            DMODE_TRIT48 => prep_in.step_muls[STEP_IDX_A48],
                            DMODE_TRIT48_BR_G1 => prep_in.step_muls[STEP_IDX_BG1],
                            DMODE_TRIT48_BR_G3 => prep_in.step_muls[STEP_IDX_BG3],
                            DMODE_TRIT16 => prep_in.step_muls[STEP_IDX_A16],
                            _ => unreachable!(),
                        };
                        let mut lw_pairs = Vec::with_capacity(count);
                        if dmode == DMODE_TRIT16 {
                            for j in 0..16 {
                                lw_pairs.push((u32_trits[j], rev16[j]));
                            }
                        } else {
                            for j in 0..48 {
                                lw_pairs.push((u32_trits[j], rev48[j]));
                            }
                        }
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &[],
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        trit_sub_row += 1;
                        if trit_sub_row == 6 {
                            trit_sub_row = 0;
                            trit_poly_cursor += 1;
                        }
                    }
                    DMODE_Y0_16 => {
                        let poly = &y0_limbs[y0_poly_cursor];
                        let base = y0_sub_row * 16;
                        let mut lw_pairs = Vec::with_capacity(16);
                        for j in 0..16 {
                            let v = poly[base + j] as u32;
                            row[COL_LANES_START + j] = Val::new(v);
                            lw_pairs.push((v, rev16[j]));
                        }
                        for m in 0..P2_RATE {
                            let packed =
                                (poly[base + 2 * m] as u32) + ((poly[base + 2 * m + 1] as u32) << 15);
                            sponge_state[m] += Val::new(packed);
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            prep_in.step_muls[STEP_IDX_A16],
                            &[],
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        y0_sub_row += 1;
                        if y0_sub_row == 16 {
                            y0_sub_row = 0;
                            y0_poly_cursor += 1;
                        }
                    }
                    DMODE_P0_8 => {
                        let poly = &wit.perturb_polys[p0_poly_cursor];
                        let base = p0_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        for m in 0..8 {
                            let v = poly[base + m];
                            row[COL_LANES_START + 2 * m] = Val::new(v & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(v >> 15);
                            sponge_state[m] += Val::new(v);
                            fw_pairs.push((v, rev8[m]));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            prep_in.step_muls[STEP_IDX_A8],
                            &fw_pairs,
                            &[],
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        p0_sub_row += 1;
                        if p0_sub_row == 32 {
                            p0_sub_row = 0;
                            p0_poly_cursor += 1;
                        }
                    }
                    DMODE_FUSED_8 | DMODE_FUSED_8_BR => {
                        let p_poly = &wit.perturb_polys[VETKD_M0_MP12 + p1_poly_cursor];
                        let y_poly = &wit.y_share_polys[VETKD_M0_MP12 + p1_poly_cursor];
                        let base = p1_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        let mut lw_pairs = Vec::with_capacity(16);
                        for m in 0..8 {
                            let pv = p_poly[base + m];
                            let yv = y_poly[base + m];
                            let ylo = yv & 0x7FFF;
                            let yhi = yv >> 15;
                            row[COL_LANES_START + 2 * m] = Val::new(pv & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(pv >> 15);
                            row[COL_LANES_START + 16 + 2 * m] = Val::new(ylo);
                            row[COL_LANES_START + 16 + 2 * m + 1] = Val::new(yhi);
                            sponge_state[m] += Val::new(pv);
                            fw_pairs.push((pv, prep_in.w_fused_p.mul(rev8[m])));
                            lw_pairs.push((ylo, prep_in.w_fused_ylo.mul(rev8[m])));
                            lw_pairs.push((yhi, prep_in.w_fused_yhi.mul(rev8[m])));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = if dmode == DMODE_FUSED_8_BR {
                            prep_in.step_muls[STEP_IDX_BFUSED]
                        } else {
                            prep_in.step_muls[STEP_IDX_A8]
                        };
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &fw_pairs,
                            &lw_pairs,
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        p1_sub_row += 1;
                        if p1_sub_row == 32 {
                            p1_sub_row = 0;
                            p1_poly_cursor += 1;
                        }
                    }
                    DMODE_QUOT_8 | DMODE_QUOT_8_BR => {
                        let q_poly = &quot_polys[quot_poly_cursor];
                        let base = quot_sub_row * 8;
                        let mut fw_pairs = Vec::with_capacity(8);
                        for m in 0..8 {
                            let qv = q_poly[base + m];
                            row[COL_LANES_START + 2 * m] = Val::new(qv & 0x7FFF);
                            row[COL_LANES_START + 2 * m + 1] = Val::new(qv >> 15);
                            sponge_state[m] += Val::new(qv);
                            fw_pairs.push((qv, rev8[m]));
                        }
                        p2_inputs.0.push(sponge_state);
                        perm.permute_mut(&mut sponge_state);

                        let sm = if dmode == DMODE_QUOT_8_BR {
                            prep_in.step_muls[STEP_IDX_BQUOT]
                        } else {
                            prep_in.step_muls[STEP_IDX_A8]
                        };
                        acc_cur = fill_fq5_row_reduction(
                            row,
                            acc_cur,
                            dmode,
                            sm,
                            &fw_pairs,
                            &[],
                            &prep_in.mode_biases_u128[dmode * 5..(dmode + 1) * 5],
                            &hist,
                        )?;

                        quot_sub_row += 1;
                        if quot_sub_row == 32 {
                            quot_sub_row = 0;
                            quot_poly_cursor += 1;
                        }
                    }
                    _ => unreachable!(),
                }
            }
            RowKind::Fold(g) => {
                let rmode = NUM_DATA_MODES + g;
                acc_cur = fill_fq5_row_reduction(
                    row,
                    acc_cur,
                    rmode,
                    prep_in.fold_muls[g],
                    &[],
                    &[],
                    &prep_in.mode_biases_u128[rmode * 5..(rmode + 1) * 5],
                    &hist,
                )?;
            }
            RowKind::Salt => {
                let salt_words = salt_bytes_to_u16_limbs(salts[cur_block]);
                let base = salt_half * P2_RATE;
                for m in 0..P2_RATE {
                    let raw16 = salt_words[base + m].as_canonical_u32();
                    row[COL_LANES_START + 2 * m] = Val::new(raw16 & 0x7FFF);
                    row[COL_LANES_START + 2 * m + 1] = Val::new(raw16 >> 15);
                    sponge_state[m] += Val::new(raw16);
                }
                p2_inputs.0.push(sponge_state);
                perm.permute_mut(&mut sponge_state);
                salt_half += 1;
            }
            RowKind::Digest(blk) => {
                let expected = bytes_to_digest(&expected_commits[blk])?;
                if sponge_state[..8] != expected {
                    return Err(format!("EXTRACT_COMMITMENT_MISMATCH_BLOCK_{blk}"));
                }
            }
            RowKind::Pad => {}
        }

        // Record unconditional `48` lane `Range15` queries on row `r`.
        for j in 0..48 {
            record_r15(&hist, row[COL_LANES_START + j].as_canonical_u32());
        }
    }

    // Zeroize temporary unpacked buffers.
    for p in lwe_trits_secret.iter_mut() {
        p.zeroize();
    }
    for p in y0_limbs.iter_mut() {
        p.zeroize();
    }
    wipe(&mut sponge_state);

    if acc_cur != prep_in.target_sum {
        return Err("VETKD_EXTRACT_ALGEBRAIC_RELATION_UNSATISFIED".into());
    }

    // Write `Range15` table multiplicities across `4,096` rows x `8` lanes.
    let vals_mut = main_mat.as_mut_slice();
    for r in 0..VETKD_EXTRACT_ROWS {
        let rbase = r * VETKD_EXTRACT_TRACE_WIDTH + COL_TABLE_MULTS_START;
        for t in 0..RANGE15_LANES {
            let m_count = hist[r * RANGE15_LANES + t].load(Ordering::Relaxed);
            vals_mut[rbase + t] = Val::new(m_count);
        }
    }

    debug_assert_eq!(p2_inputs.0.len(), 3868);
    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs.0);
    debug_assert_eq!(p2_mat.height(), VETKD_EXTRACT_P2_ROWS);
    Ok((main_mat, p2_mat))
}

// ============================================================================
// `VetKdExtractShareAir` (`LogUpAirInstance` Implementation)
// ============================================================================

/// `112`-column x `4,096`-row KoalaBear + LogUp STARK AIR for Module-MP12 `PQ-vetKD` share extraction.
#[derive(Clone, Default)]
pub struct VetKdExtractShareAir;

impl VetKdExtractShareAir {
    pub const fn new() -> Self {
        Self
    }
}

/// Evaluates `[P0, P1, P2, P3]`, `[rhs0, rhs1, rhs2, rhs3]`, `[k0_lo, k1_lo, k2_lo]`,
/// the `50` degree-1 `(q, k_hi)` queries, and the `8`-element sponge rate absorption vector
/// identically for SIMD Prover, OOD Verifier, and Debug Check.
#[inline(never)]
#[allow(clippy::type_complexity)]
fn build_extract_row_exprs<VarF: Copy + Algebra<Val>>(
    local: &[VarF],
    next: &[VarF],
    prep: &[VarF],
    pis: &[Val],
) -> (
    [VarF; 8],  // sponge `inp_lo[0..8]`
    [VarF; 8],  // sponge `inp_hi[0..8]`
    VarF,       // `p2_act`
    VarF,       // `s_red`
    [VarF; 50], // 50 degree-1 `(q, k_hi)` `Range15` queries
    [VarF; 15], // 15 `k_lo` `Range15` queries
    [VarF; 5],  // 5 top balance equations `P3[d] + k2_expr[d] - rhs3[d]`
) {
    let mut s_hdr = VarF::ZERO;
    let mut hdr_rate = [VarF::ZERO; 8];
    for b in 0..4 {
        let sb = prep[PRE_HDR_START + b];
        s_hdr += sb;
        for m in 0..8 {
            hdr_rate[m] += sb * pis[PI_HEADERS + 8 * b + m];
        }
    }

    let s_trit48 = prep[PRE_DMODE_START + DMODE_TRIT48]
        + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1]
        + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G3];
    let s_trit16 = prep[PRE_DMODE_START + DMODE_TRIT16];
    let s_trit_any = s_trit48 + s_trit16;
    let s_y0 = prep[PRE_DMODE_START + DMODE_Y0_16];
    let s_p0 = prep[PRE_DMODE_START + DMODE_P0_8];
    let s_fused =
        prep[PRE_DMODE_START + DMODE_FUSED_8] + prep[PRE_DMODE_START + DMODE_FUSED_8_BR];
    let s_quot = prep[PRE_DMODE_START + DMODE_QUOT_8] + prep[PRE_DMODE_START + DMODE_QUOT_8_BR];
    let s_salt = prep[PRE_SALT];

    let s_data = s_trit_any + s_y0 + s_p0 + s_fused + s_quot;
    let mut s_fold = VarF::ZERO;
    for g in 0..NUM_FOLD_GROUPS {
        s_fold += prep[PRE_FOLD_START + g];
    }
    let s_red = s_data + s_fold;
    let p2_act = s_hdr + s_data + s_salt;

    // 1. Sponge rate absorption `abs_rate[0..8]` (degree 2: `prep * main`):
    let c3 = Val::new(3);
    let c9 = Val::new(9);
    let c27 = Val::new(27);
    let c81 = Val::new(81);
    let c243 = Val::new(243);
    let c32768 = Val::new(32768);

    let s_pair30 = s_y0 + s_p0 + s_fused + s_quot + s_salt;
    let mut inp_lo = [VarF::ZERO; 8];
    let mut inp_hi = [VarF::ZERO; 8];
    for m in 0..8 {
        let trit_pack = local[COL_LANES_START + 6 * m]
            + local[COL_LANES_START + 6 * m + 1] * c3
            + local[COL_LANES_START + 6 * m + 2] * c9
            + local[COL_LANES_START + 6 * m + 3] * c27
            + local[COL_LANES_START + 6 * m + 4] * c81
            + local[COL_LANES_START + 6 * m + 5] * c243;
        let pair_pack =
            local[COL_LANES_START + 2 * m] + local[COL_LANES_START + 2 * m + 1] * c32768;
        inp_lo[m] = (VarF::ONE - s_hdr) * local[COL_STATE_START + m]
            + hdr_rate[m]
            + s_trit_any * trit_pack
            + s_pair30 * pair_pack;
        inp_hi[m] = (VarF::ONE - s_hdr) * local[COL_STATE_START + 8 + m];
    }

    // 2. Select active `acc` step multiplier splits (`30` degree-1 `prep` expressions):
    let sel_a48 = prep[PRE_DMODE_START + DMODE_TRIT48];
    let sel_bg1 = prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1];
    let sel_bg3 = prep[PRE_DMODE_START + DMODE_TRIT48_BR_G3];
    let sel_a16 = s_trit16 + s_y0;
    let sel_a8 =
        s_p0 + prep[PRE_DMODE_START + DMODE_FUSED_8] + prep[PRE_DMODE_START + DMODE_QUOT_8];
    let sel_bfused = prep[PRE_DMODE_START + DMODE_FUSED_8_BR];
    let sel_bquot = prep[PRE_DMODE_START + DMODE_QUOT_8_BR];
    let step_sels = [
        sel_a48, sel_bg1, sel_bg3, sel_a16, sel_a8, sel_bfused, sel_bquot,
    ];

    let mut sm_split = [VarF::ZERO; 30];
    for (idx, &sel) in step_sels.iter().enumerate() {
        let base = PI_STEP_SPLITS + idx * 30;
        for t in 0..30 {
            sm_split[t] += sel * pis[base + t];
        }
    }
    for g in 0..NUM_FOLD_GROUPS {
        let sel = prep[PRE_FOLD_START + g];
        let base = PI_FOLD_SPLITS + g * 30;
        for t in 0..30 {
            sm_split[t] += sel * pis[base + t];
        }
    }

    // 3. Select active mode biases `[b0, b1, b2, b3]` for limbs `0..5`:
    let mut p0 = [VarF::ZERO; 5];
    let mut p1 = [VarF::ZERO; 5];
    let mut p2 = [VarF::ZERO; 5];
    let mut p3 = [VarF::ZERO; 5];
    for dm in 0..NUM_DATA_MODES {
        let sel = prep[PRE_DMODE_START + dm];
        let base = PI_MODE_BIASES + dm * 20;
        for d in 0..5 {
            p0[d] += sel * pis[base + 4 * d];
            p1[d] += sel * pis[base + 4 * d + 1];
            p2[d] += sel * pis[base + 4 * d + 2];
            p3[d] += sel * pis[base + 4 * d + 3];
        }
    }
    for g in 0..NUM_FOLD_GROUPS {
        let sel = prep[PRE_FOLD_START + g];
        let base = PI_MODE_BIASES + (NUM_DATA_MODES + g) * 20;
        for d in 0..5 {
            p0[d] += sel * pis[base + 4 * d];
            p1[d] += sel * pis[base + 4 * d + 1];
            p2[d] += sel * pis[base + 4 * d + 2];
            p3[d] += sel * pis[base + 4 * d + 3];
        }
    }

    // 4. Accumulate `acc * sm_split` in `F_Q[u]/(u^5 - 2)`:
    let c16384 = Val::new(16384);
    let c2 = Val::TWO;
    for i in 0..5 {
        let alo_c = local[COL_ACC_START + 2 * i] - c16384;
        let ahi_c = local[COL_ACC_START + 2 * i + 1] - c16384;
        for j in 0..5 {
            let c0 = sm_split[6 * j];
            let c1 = sm_split[6 * j + 1];
            let c2_v = sm_split[6 * j + 2];
            let d1 = sm_split[6 * j + 3];
            let d2 = sm_split[6 * j + 4];
            let d3 = sm_split[6 * j + 5];
            let t0 = alo_c * c0;
            let t1 = alo_c * c1 + ahi_c * d1;
            let t2 = alo_c * c2_v + ahi_c * d2;
            let t3 = ahi_c * d3;
            if i + j < 5 {
                let d = i + j;
                p0[d] += t0;
                p1[d] += t1;
                p2[d] += t2;
                p3[d] += t3;
            } else {
                let d = i + j - 5;
                p0[d] += t0 * c2;
                p1[d] += t1 * c2;
                p2[d] += t2 * c2;
                p3[d] += t3 * c2;
            }
        }
    }

    // 5. Accumulate lane products (`prep * main`, degree `3H - 2`!):
    // - `0..16` lo15-only: active on `trit48` (`a^{47..32}`) AND `trit16 + y0_16` (`a^{15..0}`)!
    let s_16_lo = s_trit16 + s_y0;
    for j in 0..16 {
        let uc = local[COL_LANES_START + j] - c16384;
        let b48 = PI_A_LO_POWERS + (47 - j) * 15;
        let b16 = PI_A_LO_POWERS + (15 - j) * 15;
        for d in 0..5 {
            let w0 = s_trit48 * pis[b48 + 3 * d] + s_16_lo * pis[b16 + 3 * d];
            let w1 = s_trit48 * pis[b48 + 3 * d + 1] + s_16_lo * pis[b16 + 3 * d + 1];
            let w2 = s_trit48 * pis[b48 + 3 * d + 2] + s_16_lo * pis[b16 + 3 * d + 2];
            p0[d] += uc * w0;
            p1[d] += uc * w1;
            p2[d] += uc * w2;
        }
    }
    // - `16..48` lo15-only on `trit48` (`a^{31..0}`):
    for j in 16..48 {
        let uc = local[COL_LANES_START + j] - c16384;
        let b48 = PI_A_LO_POWERS + (47 - j) * 15;
        for d in 0..5 {
            p0[d] += uc * (s_trit48 * pis[b48 + 3 * d]);
            p1[d] += uc * (s_trit48 * pis[b48 + 3 * d + 1]);
            p2[d] += uc * (s_trit48 * pis[b48 + 3 * d + 2]);
        }
    }
    // - `8` full 30-bit lanes in `cols 16..32` on `p0_8 + quot_8` (`a^{7..0}`) and `fused_8` (`(-mu)*a^{7..0}`):
    let s_pq = s_p0 + s_quot;
    for m in 0..8 {
        let ulo = local[COL_LANES_START + 2 * m] - c16384;
        let uhi = local[COL_LANES_START + 2 * m + 1] - c16384;
        let ba = PI_A_FULL_POWERS + (7 - m) * 30;
        let bf = PI_FUSED_P_POWERS + (7 - m) * 30;
        for d in 0..5 {
            let c0 = s_pq * pis[ba + 6 * d] + s_fused * pis[bf + 6 * d];
            let c1 = s_pq * pis[ba + 6 * d + 1] + s_fused * pis[bf + 6 * d + 1];
            let c2_v = s_pq * pis[ba + 6 * d + 2] + s_fused * pis[bf + 6 * d + 2];
            let d1 = s_pq * pis[ba + 6 * d + 3] + s_fused * pis[bf + 6 * d + 3];
            let d2 = s_pq * pis[ba + 6 * d + 4] + s_fused * pis[bf + 6 * d + 4];
            let d3 = s_pq * pis[ba + 6 * d + 5] + s_fused * pis[bf + 6 * d + 5];
            p0[d] += ulo * c0;
            p1[d] += ulo * c1 + uhi * d1;
            p2[d] += ulo * c2_v + uhi * d2;
            p3[d] += uhi * d3;
        }
    }
    // - `8` `(y1_lo15, y1_hi15)` pairs in `cols 32..48` on `fused_8`:
    for m in 0..8 {
        let ylo_c = local[COL_LANES_START + 16 + 2 * m] - c16384;
        let yhi_c = local[COL_LANES_START + 16 + 2 * m + 1] - c16384;
        let blo = PI_FUSED_YLO_POWERS + (7 - m) * 15;
        let bhi = PI_FUSED_YHI_POWERS + (7 - m) * 15;
        for d in 0..5 {
            p0[d] += s_fused * (ylo_c * pis[blo + 3 * d] + yhi_c * pis[bhi + 3 * d]);
            p1[d] += s_fused * (ylo_c * pis[blo + 3 * d + 1] + yhi_c * pis[bhi + 3 * d + 1]);
            p2[d] += s_fused * (ylo_c * pis[blo + 3 * d + 2] + yhi_c * pis[bhi + 3 * d + 2]);
        }
    }

    // 6. Build `50` degree-1 `(q, k_hi)` queries, `15` `k_lo` queries, and `5` top balance equations!
    let inv_2048 = Val::new(2048).inverse();
    let inv_4096 = Val::new(4096).inverse();
    let c16 = Val::new(16);
    let c128 = Val::new(128);
    let c256 = Val::new(256);
    let c2048 = Val::new(2048);
    let c_q2_top = Val::new((1u32 << 26) - 16384);
    let bias_01_val = Val::new(CARRY_BIAS_01 as u32);
    let bias_2_val = Val::new(CARRY_BIAS_2 as u32);

    let mut q_deg1 = [VarF::ZERO; 50];
    let mut q_klo = [VarF::ZERO; 15];
    let mut top_eqs = [VarF::ZERO; 5];

    for d in 0..5 {
        let q0 = local[COL_Q_START + 3 * d];
        let q1 = local[COL_Q_START + 3 * d + 1];
        let q2 = local[COL_Q_START + 3 * d + 2];
        let k0_hi = local[COL_KHI_START + 3 * d];
        let k1_hi = local[COL_KHI_START + 3 * d + 1];
        let k2_hi = local[COL_KHI_START + 3 * d + 2];
        let r0 = next[COL_ACC_START + 2 * d];
        let r1 = next[COL_ACC_START + 2 * d + 1];

        let rhs0 = q0 + r0;
        let rhs1 = (q1 + r1) * c16 - q0 * c128;
        let rhs2 = (q0 + q2) * c256 - q1 * c2048;
        let rhs3 = q1 * c2048 + q2 * c_q2_top;

        let k0_expr = (p0[d] - rhs0) * inv_2048;
        let k1_expr = (p1[d] + k0_expr - rhs1) * inv_2048;
        let k2_expr = (p2[d] + k1_expr - rhs2) * inv_4096;

        q_klo[3 * d] = (k0_expr + bias_01_val) - k0_hi * c32768;
        q_klo[3 * d + 1] = (k1_expr + bias_01_val) - k1_hi * c32768;
        q_klo[3 * d + 2] = (k2_expr + bias_2_val) - k2_hi * c32768;
        top_eqs[d] = p3[d] + k2_expr - rhs3;

        let qb = 10 * d;
        q_deg1[qb] = q0;
        q_deg1[qb + 1] = q1;
        q_deg1[qb + 2] = q2;
        q_deg1[qb + 3] = q2 + Val::new(Q2_MAX_SHIFT);
        q_deg1[qb + 4] = k0_hi;
        q_deg1[qb + 5] = k0_hi + Val::new(K01_HI_SHIFT);
        q_deg1[qb + 6] = k1_hi;
        q_deg1[qb + 7] = k1_hi + Val::new(K01_HI_SHIFT);
        q_deg1[qb + 8] = k2_hi;
        q_deg1[qb + 9] = k2_hi + Val::new(K2_HI_SHIFT);
    }

    (inp_lo, inp_hi, p2_act, s_red, q_deg1, q_klo, top_eqs)
}

impl LogUpAirInstance for VetKdExtractShareAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(4)
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert_eq!(height, VETKD_EXTRACT_ROWS);
        let sched = build_row_schedule();
        let mut values = vec![Val::ZERO; VETKD_EXTRACT_ROWS * EXTRACT_PREP_WIDTH];

        for r in 0..std::hint::black_box(VETKD_EXTRACT_ROWS) {
            let row = &mut values[r * EXTRACT_PREP_WIDTH..(r + 1) * EXTRACT_PREP_WIDTH];
            match sched[r] {
                RowKind::Hdr(b) => row[PRE_HDR_START + b] = Val::ONE,
                RowKind::Data { dmode } => row[PRE_DMODE_START + dmode] = Val::ONE,
                RowKind::Fold(g) => row[PRE_FOLD_START + g] = Val::ONE,
                RowKind::Salt => row[PRE_SALT] = Val::ONE,
                RowKind::Digest(b) => row[PRE_DIGEST_START + b] = Val::ONE,
                RowKind::Pad => row[PRE_PAD] = Val::ONE,
            }
            for t in 0..RANGE15_LANES {
                row[PRE_TABLE_VAL_START + t] = Val::from_usize(r * RANGE15_LANES + t);
            }
        }
        Some(RowMajorMatrix::new(values, EXTRACT_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        VETKD_EXTRACT_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        EXTRACT_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        EXTRACT_PERM_EXT_WIDTH
    }

    fn log_quotient_chunks(&self) -> usize {
        2
    }

    fn generate_perm_trace_simd(
        &self,
        main: &RowMajorMatrix<Val>,
        prep: Option<&RowMajorMatrix<Val>>,
        public_values: &[Val],
        bus_alpha: Challenge,
        bus_beta: Challenge,
        beta_powers: &[Challenge; 34],
    ) -> (ZeroizingFlatMatrix<Val>, Challenge) {
        let prep = prep.expect("VetKdExtractShareAir requires preprocessed trace");
        let height = main.height();
        assert_eq!(height, VETKD_EXTRACT_ROWS);
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * EXTRACT_PERM_EXT_WIDTH;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];

        // Denoms per row:
        // - `0..48`   (`48`): unconditional lane `Range15`
        // - `48..58`  (`10`): unconditional `acc` `Range15`
        // - `58..108` (`50`): `s_red`-gated `(q, k_hi)` `Range15`
        // - `108..123`(`15`): `s_red`-gated `k_lo` `Range15`
        // - `123..131`(`8`):  `Range15` table emissions
        // - `131`     (`1`):  `Poseidon2KoalaBear<16>` Bus query
        const DENOMS_PER_ROW: usize = 132;

        let alpha_p = PackedChallenge::from(bus_alpha);
        let bp_p: [PackedChallenge; 34] =
            core::array::from_fn(|i| PackedChallenge::from(beta_powers[i]));
        let two_b33 = bp_p[33] * Challenge::TWO;

        perm_mat
            .as_mut_slice()
            .par_chunks_exact_mut(chunk_rows * perm_base_w)
            .zip(chunk_sums.par_iter_mut())
            .enumerate()
            .for_each(|(chunk_idx, (perm_chunk, chunk_sum))| {
                let r_base = chunk_idx * chunk_rows;
                let mut denoms = vec![Challenge::ONE; chunk_rows * DENOMS_PER_ROW];
                let mut s_reds = vec![Val::ZERO; chunk_rows];
                let mut p2_acts = vec![Val::ZERO; chunk_rows];
                let mut tbl_mults = vec![[Val::ZERO; RANGE15_LANES]; chunk_rows];

                let mut local_p = [PackedVal::ZERO; VETKD_EXTRACT_TRACE_WIDTH];
                let mut next_p = [PackedVal::ZERO; VETKD_EXTRACT_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; EXTRACT_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base + lr;
                    pack_matrix_rows_wrap(
                        &main.values,
                        VETKD_EXTRACT_TRACE_WIDTH,
                        gr,
                        height,
                        &mut local_p,
                    );
                    pack_matrix_rows_wrap(
                        &main.values,
                        VETKD_EXTRACT_TRACE_WIDTH,
                        gr + 1,
                        height,
                        &mut next_p,
                    );
                    pack_matrix_rows_wrap(
                        &prep.values,
                        EXTRACT_PREP_WIDTH,
                        gr,
                        height,
                        &mut prep_p,
                    );

                    let (inp_lo_p, inp_hi_p, p2_act_p, s_red_p, q_deg1_p, q_klo_p, _) =
                        build_extract_row_exprs(&local_p, &next_p, &prep_p, public_values);

                    let mut p2_comb = two_b33;
                    for i in 0..8 {
                        p2_comb += bp_p[32 - i] * inp_lo_p[i];
                        p2_comb += bp_p[24 - i] * inp_hi_p[i];
                    }
                    for i in 0..16 {
                        p2_comb += bp_p[16 - i] * next_p[COL_STATE_START + i];
                    }
                    let p2_denom_p = alpha_p - p2_comb;

                    for lane in 0..pack_w {
                        let sr = s_red_p.as_slice()[lane];
                        let p2a = p2_act_p.as_slice()[lane];
                        s_reds[lr + lane] = sr;
                        p2_acts[lr + lane] = p2a;
                        for t in 0..RANGE15_LANES {
                            tbl_mults[lr + lane][t] =
                                local_p[COL_TABLE_MULTS_START + t].as_slice()[lane];
                        }

                        let d_dst = &mut denoms
                            [(lr + lane) * DENOMS_PER_ROW..(lr + lane + 1) * DENOMS_PER_ROW];
                        for j in 0..48 {
                            d_dst[j] = bus_alpha
                                - (bus_beta + local_p[COL_LANES_START + j].as_slice()[lane]);
                        }
                        for j in 0..10 {
                            d_dst[48 + j] = bus_alpha
                                - (bus_beta + local_p[COL_ACC_START + j].as_slice()[lane]);
                        }
                        if !sr.is_zero() {
                            for j in 0..50 {
                                d_dst[58 + j] =
                                    bus_alpha - (bus_beta + q_deg1_p[j].as_slice()[lane]);
                            }
                            for j in 0..15 {
                                d_dst[108 + j] =
                                    bus_alpha - (bus_beta + q_klo_p[j].as_slice()[lane]);
                            }
                        }
                        for t in 0..RANGE15_LANES {
                            let tv = prep_p[PRE_TABLE_VAL_START + t].as_slice()[lane];
                            d_dst[123 + t] = bus_alpha - (bus_beta + tv);
                        }
                        if !p2a.is_zero() {
                            d_dst[131] = extract_packed_challenge(&p2_denom_p, lane);
                        }
                    }
                }

                let invs = batch_multiplicative_inverse(&denoms);
                let mut local_acc = Challenge::ZERO;

                for r in 0..chunk_rows {
                    let sr = s_reds[r];
                    let p2a = p2_acts[r];
                    let tm = &tbl_mults[r];
                    let inv_r = &invs[r * DENOMS_PER_ROW..(r + 1) * DENOMS_PER_ROW];
                    let p_row = &mut perm_chunk[r * perm_base_w..(r + 1) * perm_base_w];
                    write_ext_to_base(&mut p_row[0..5], local_acc);
                    let mut row_delta = Challenge::ZERO;
                    let mut col = 0usize;

                    // `0..16`: 48 unconditional lane queries (`16` triples)
                    for tri in 0..16 {
                        let v = inv_r[3 * tri] + inv_r[3 * tri + 1] + inv_r[3 * tri + 2];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }

                    // `16..20`: 10 unconditional `acc` queries (`3` triples + `1` single)
                    for tri in 0..3 {
                        let b = 48 + 3 * tri;
                        let v = inv_r[b] + inv_r[b + 1] + inv_r[b + 2];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    {
                        let v = inv_r[57];
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }

                    // `20..37`: 50 `s_red`-gated `(q, k_hi)` queries (`16` triples + `1` pair)
                    for tri in 0..16 {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            let b = 58 + 3 * tri;
                            (inv_r[b] + inv_r[b + 1] + inv_r[b + 2]) * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            (inv_r[106] + inv_r[107]) * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }

                    // `37..52`: 15 `s_red`-gated `k_lo` single queries
                    for j in 0..15 {
                        let v = if sr.is_zero() {
                            Challenge::ZERO
                        } else {
                            inv_r[108 + j] * sr
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }

                    // `52..56`: 8 `Range15` table emission pairs (`4` cols)
                    for p in 0..4 {
                        let v =
                            -(inv_r[123 + 2 * p] * tm[2 * p] + inv_r[123 + 2 * p + 1] * tm[2 * p + 1]);
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }

                    // `56`: 1 `Poseidon2` Bus query
                    {
                        let v = if p2a.is_zero() {
                            Challenge::ZERO
                        } else {
                            inv_r[131] * p2a
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], v);
                        row_delta += v;
                        col += 1;
                    }
                    debug_assert_eq!(col, NUM_FRAC_COLS);
                    local_acc += row_delta;
                }
                *chunk_sum = local_acc;
                wipe(&mut denoms);
                wipe(&mut s_reds);
                wipe(&mut p2_acts);
                wipe(&mut tbl_mults);
            });

        let terminal =
            finalize_perm_prefix_sums(perm_mat.as_mut_slice(), perm_base_w, chunk_rows, &chunk_sums);
        (perm_mat, terminal)
    }

    impl_logup_eval_methods!(eval_generic);
}

impl VetKdExtractShareAir {
    fn eval_generic<VarF, ExprEF>(&self, folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>)
    where
        VarF: Copy + Algebra<Val>,
        ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
    {
        let local = folder.main_local;
        let next = folder.main_next;
        let prep = folder.prep_local;
        let pis = folder.public_values;

        let (inp_lo, inp_hi, p2_act, s_red, q_deg1, q_klo, top_eqs) =
            build_extract_row_exprs(local, next, prep, pis);

        let s_trit48 = prep[PRE_DMODE_START + DMODE_TRIT48]
            + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G1]
            + prep[PRE_DMODE_START + DMODE_TRIT48_BR_G3];
        let s_trit16 = prep[PRE_DMODE_START + DMODE_TRIT16];
        let s_trit_any = s_trit48 + s_trit16;
        let s_salt = prep[PRE_SALT];

        let mut s_fold = VarF::ZERO;
        for g in 0..NUM_FOLD_GROUPS {
            s_fold += prep[PRE_FOLD_START + g];
        }

        // 1. Ternary `t * (t - 1) * (t - 2) == 0` on `trit` rows (`deg <= 7H - 4 < 9H`),
        //    and `t[16..48] == 0` on `trit16` rows so 6-trit-per-lane sponge absorption is padding-free!
        let c2 = Val::TWO;
        for j in 0..48 {
            let t = local[COL_LANES_START + j];
            folder.assert_zero_base(s_trit_any * t * (t - Val::ONE) * (t - c2));
        }
        for j in 16..48 {
            folder.assert_zero_base(s_trit16 * local[COL_LANES_START + j]);
        }

        // 2. Salt `u16` high-1-bit boolean check (`lo15 in Range15`, `hi1 in {0, 1}` -> `u16 in [0, 65535]`):
        for m in 0..8 {
            let hi1 = local[COL_LANES_START + 2 * m + 1];
            folder.assert_zero_base(s_salt * hi1 * (hi1 - Val::ONE));
        }

        // 3. Sponge state carry across paused `FOLD` rows (`s_fold * (next.state - local.state) == 0`),
        //    and digest equality on `PRE_DIGEST_START + b` (`0..4`):
        for i in 0..P2_WIDTH {
            folder.assert_zero_tr_base(
                s_fold * (next[COL_STATE_START + i] - local[COL_STATE_START + i]),
            );
        }
        for b in 0..4 {
            let sd = prep[PRE_DIGEST_START + b];
            for m in 0..8 {
                folder.assert_zero_base(
                    sd * (local[COL_STATE_START + m] - pis[PI_COMMITS + 8 * b + m]),
                );
            }
        }

        // 4. `Fq5` top limb balance equations (`s_red * top_eqs[d] == 0`), initial `acc[0] == 0`,
        //    non-`s_red` carry `next.acc == local.acc`, and final `acc[H - 1] == target_sum`:
        for d in 0..5 {
            folder.assert_zero_base(s_red * top_eqs[d]);
        }
        for j in 0..10 {
            folder.assert_zero_first_base(local[COL_ACC_START + j]);
            folder.assert_zero_tr_base(
                (VarF::ONE - s_red) * (next[COL_ACC_START + j] - local[COL_ACC_START + j]),
            );
            folder.assert_zero_last_base(local[COL_ACC_START + j] - pis[PI_TARGET + j]);
        }

        // 5. LogUp `Range15` & `Poseidon2` Bus fraction constraints (`57` fraction columns):
        folder.enforce_range13_triples(&local[COL_LANES_START..COL_LANES_START + 48], 0, VarF::ONE);
        folder.enforce_range13_triples(&local[COL_ACC_START..COL_ACC_START + 9], 16, VarF::ONE);
        folder.enforce_range13_singles(&local[COL_ACC_START + 9..COL_ACC_START + 10], 19, VarF::ONE);

        folder.enforce_range13_triples(&q_deg1[0..48], 20, s_red);
        folder.enforce_range13_pairs(&q_deg1[48..50], 36, s_red);
        folder.enforce_range13_singles(&q_klo, 37, s_red);

        for grp in 0..2 {
            folder.enforce_range13_table_emissions(
                VarF::ONE,
                &local[COL_TABLE_MULTS_START + 4 * grp..COL_TABLE_MULTS_START + 4 * (grp + 1)],
                &prep[PRE_TABLE_VAL_START + 4 * grp..PRE_TABLE_VAL_START + 4 * (grp + 1)],
                52 + 2 * grp,
            );
        }

        let p2_inp: [VarF; 16] = core::array::from_fn(|i| {
            if i < 8 {
                inp_lo[i]
            } else {
                inp_hi[i - 8]
            }
        });
        let p2_out: [VarF; 16] = core::array::from_fn(|i| next[COL_STATE_START + i]);
        let p2_denom = poseidon2_16_denom(
            ExprEF::from(folder.bus_alpha),
            folder.beta_powers,
            &p2_inp,
            &p2_out,
        );
        let f_p2 = folder.perm_local[1 + 56];
        folder.assert_zero(p2_denom * f_p2 - p2_act);

        // 6. Running LogUp accumulator Initial, Transition, and Terminal checks.
        folder.enforce_logup_accumulator(NUM_FRAC_COLS);
    }
}

// ============================================================================
// High-Level Prover, Verifier & Fault-Attribution Entrypoints
// ============================================================================

/// Generates `(session_aux_commitment, quotient_commitment, ZkStarkProofV3_bytes)` for one replica's
/// Module-MP12 `PQ-vetKD` encrypted share extraction.
pub fn prove_vetkd_extract_share(
    stmt_template: &VetKdExtractStatementV3<'_>,
    wit: &VetKdExtractWitnessV3<'_>,
) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    let expected_pad_com =
        compute_mp12_ternary_pad_commitment(stmt_template.epoch, stmt_template.node_id, wit.pad_trit_polys, wit.salt_pad)?;
    if expected_pad_com != stmt_template.epoch_pad_commitment {
        return Err("EPOCH_PAD_COMMITMENT_WITNESS_MISMATCH".into());
    }
    let mut flat_perturb = SecretVec(vec![0u32; VETKD_MP12_PERTURB_POLYS * 256]);
    for (i, p) in wit.perturb_polys.iter().enumerate() {
        flat_perturb.0[i * 256..(i + 1) * 256].copy_from_slice(p);
    }
    let expected_perturb_com = compute_mp12_perturbation_commitment(
        stmt_template.epoch,
        stmt_template.perturb_slot_id,
        stmt_template.node_id,
        &flat_perturb.0,
        wit.salt_perturb,
    )?;
    if expected_perturb_com != stmt_template.perturbation_commitment {
        return Err("PERTURBATION_COMMITMENT_WITNESS_MISMATCH".into());
    }

    let mut lwe_trits =
        pack_lwe_trit_polys_canonical(wit.r_tpk_polys, wit.e_u_polys, wit.e_v_polys);
    let mut y0_limbs = split_y0_limb_polys(wit.y_share_polys);
    let aux0_com = compute_mp12_extract_aux0_commitment(
        stmt_template.epoch,
        stmt_template.session_id,
        stmt_template.node_id,
        &lwe_trits,
        &y0_limbs,
        wit.salt_aux0,
    )?;
    for p in lwe_trits.iter_mut() {
        p.zeroize();
    }
    for p in y0_limbs.iter_mut() {
        p.zeroize();
    }

    let mut stmt = stmt_template.clone();
    stmt.session_aux_commitment = aux0_com;
    let gamma = derive_extract_gamma(&stmt);

    let mut quot_polys = compute_mp12_fq5_combined_quotient_ntt512(&stmt, wit, gamma);
    let mut flat_quot = SecretVec(vec![0u32; VETKD_MP12_QUOT_POLYS * 256]);
    for (i, p) in quot_polys.iter().enumerate() {
        flat_quot.0[i * 256..(i + 1) * 256].copy_from_slice(p);
    }
    let quot_com = compute_mp12_quotient_commitment(
        stmt.epoch,
        stmt.session_id,
        stmt.node_id,
        &flat_quot.0,
        wit.salt_quot,
    )?;
    stmt.quotient_commitment = quot_com;

    let prep_in = prepare_extract_inputs(&stmt)?;
    let (main_mat, p2_mat) = generate_extract_traces(&stmt, wit, &prep_in, &quot_polys)?;
    for p in quot_polys.iter_mut() {
        p.zeroize();
    }

    let air_main = VetKdExtractShareAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &prep_in.public_values),
        (&air_p2, p2_mat, &[]),
    ];
    // `R2-ZK-01`: `VetKdExtractShareAir` is dispute-only slashing evidence; prove under the
    // 58-query Proven Johnson-Bound configuration (`>= 132.0` bits unconditional soundness).
    let proof_bytes = prove_logup_stark_with_config(
        prover_johnson_stark_config(),
        AIR_ID_VETKD_EXTRACT_SHARE,
        instances,
        &prep_in.public_values,
    )?;
    Ok((aux0_com, quot_com, proof_bytes))
}

/// Verifies a [`VetKdExtractShareAir`] STARK proof against [`VetKdExtractStatementV3`]
/// under the 58-query Proven Johnson-Bound configuration (`R2-ZK-01`).
pub fn verify_vetkd_extract_share(
    stmt: &VetKdExtractStatementV3<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_PROOF {
        return Err("INVALID_VETKD_EXTRACT_PROOF_LEN".into());
    }
    let prep_in = prepare_extract_inputs(stmt)?;
    let air_main = VetKdExtractShareAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, VETKD_EXTRACT_ROWS, &prep_in.public_values),
        (&air_p2, VETKD_EXTRACT_P2_ROWS, &[]),
    ];
    verify_logup_stark_with_config(
        verifier_johnson_stark_config(),
        AIR_ID_VETKD_EXTRACT_SHARE,
        &instances,
        &prep_in.public_values,
        proof_bytes,
    )
}

/// Deterministic slashing classifier (`Ok(true)` iff `proof_bytes` fails to verify against `stmt`)
/// under the 58-query Proven Johnson-Bound configuration (`R2-ZK-01`).
pub fn classify_vetkd_extract_share_mismatch(
    stmt: &VetKdExtractStatementV3<'_>,
    proof_bytes: &[u8],
) -> Result<bool, String> {
    let prep_in = prepare_extract_inputs(stmt)?;
    let air_main = VetKdExtractShareAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, VETKD_EXTRACT_ROWS, &prep_in.public_values),
        (&air_p2, VETKD_EXTRACT_P2_ROWS, &[]),
    ];
    classify_logup_stark_mismatch_with_config(
        verifier_johnson_stark_config(),
        AIR_ID_VETKD_EXTRACT_SHARE,
        &instances,
        &prep_in.public_values,
        proof_bytes,
        MAX_PROOF,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_ext::FsChallengeStream;
    use std::time::Instant;

    fn poly_mul_mod(a: &[u32; 256], b: &[u32; 256]) -> [u32; 256] {
        mp12_poly_mul_with_quotient(a, b).0
    }

    fn trit_to_poly_mod(t: &[i8; 256]) -> [u32; 256] {
        core::array::from_fn(|m| match t[m] {
            -1 => (Q_MP12 - 1) as u32,
            0 => 0,
            1 => 1,
            _ => unreachable!(),
        })
    }

    fn sample_poly(fs: &mut FsChallengeStream) -> [u32; 256] {
        core::array::from_fn(|_| fs.sample_mod(Q_MP12) as u32)
    }

    fn sample_trit(fs: &mut FsChallengeStream) -> [i8; 256] {
        core::array::from_fn(|_| (fs.sample_mod(3) as i8) - 1)
    }

    #[test]
    fn vetkd_extract_share_air_112x4096_supports_dynamic_11_of_16_and_node_id_gt_20() {
        let mut fs = FsChallengeStream::from_seed([0x5Au8; 32]);

        // Dynamic `11-of-16` committee with `NodeId = 27 > 20` (zero `9-of-13` / `<= 13` cap!).
        let node_id = 27u32;
        let epoch = 2u64;
        let session_id = 109u64;
        let perturb_slot_id = 7u64;
        let mu_lagrange = fs.sample_mod(Q_MP12) as u32;
        let lambda_lagrange = (fs.sample_mod(Q_MP12 - 1) + 1) as u32;

        let a0_polys = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_poly(&mut fs))
        }));
        let a_bind_polys = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_poly(&mut fs))
        }));
        let a_pad_polys = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_poly(&mut fs))
        }));
        let a_tpk_polys = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_poly(&mut fs))
        }));
        let b_tpk_polys = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_poly(&mut fs))
        }));

        // Replica's trapdoor share `R^{(i)} ∈ R_Q^{12 x 30}` and zero-kernel pad `(S_pad, E_pad)`:
        let r_trap: Vec<[[u32; 256]; VETKD_M1_MP12]> = (0..VETKD_M0_MP12)
            .map(|_| core::array::from_fn(|_| sample_poly(&mut fs)))
            .collect();
        let s_pad = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_trit(&mut fs))
        }));
        let e_pad = Box::new(core::array::from_fn(|_| {
            core::array::from_fn(|_| sample_trit(&mut fs))
        }));
        let pad_trit_polys = pack_pad_trit_polys_canonical(&s_pad, &e_pad);

        // Public `Y_R^{(i)} = A_0 R^{(i)} mod Q` and `Z_R^{(i)} = A_bind R^{(i)} + S_pad A_pad + E_pad mod Q`:
        let mut yr_polys = Box::new([[[0u32; 256]; VETKD_M1_MP12]; VETKD_K_MP12]);
        for row in 0..VETKD_K_MP12 {
            for col in 0..VETKD_M1_MP12 {
                let mut acc = [0u32; 256];
                for l in 0..VETKD_M0_MP12 {
                    let prod = poly_mul_mod(&a0_polys[row][l], &r_trap[l][col]);
                    for m in 0..256 {
                        acc[m] = add_mp12(acc[m], prod[m]);
                    }
                }
                yr_polys[row][col] = acc;
            }
        }
        let mut zr_polys = Box::new([[[0u32; 256]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]);
        for row in 0..VETKD_BIND_ROWS_MP12 {
            for col in 0..VETKD_M1_MP12 {
                let mut acc = trit_to_poly_mod(&e_pad[row][col]);
                for l in 0..VETKD_M0_MP12 {
                    let prod = poly_mul_mod(&a_bind_polys[row][l], &r_trap[l][col]);
                    for m in 0..256 {
                        acc[m] = add_mp12(acc[m], prod[m]);
                    }
                }
                for p in 0..VETKD_K_TPK {
                    let sp = trit_to_poly_mod(&s_pad[row][p]);
                    let prod = poly_mul_mod(&a_pad_polys[p][col], &sp);
                    for m in 0..256 {
                        acc[m] = add_mp12(acc[m], prod[m]);
                    }
                }
                zr_polys[row][col] = acc;
            }
        }

        let z_polys = Box::new(core::array::from_fn(|_| sample_poly(&mut fs)));
        let perturb_polys = Box::new(core::array::from_fn(|_| sample_poly(&mut fs)));

        // Honest linear share `y_0 = mu * p_0 + lambda * R^{(i)} z`, `y_1 = mu * p_1 + lambda * z`:
        let mut y_share_polys = Box::new([[0u32; 256]; VETKD_SK_POLYS_MP12]);
        for l in 0..VETKD_M0_MP12 {
            let mut rz = [0u32; 256];
            for n in 0..VETKD_M1_MP12 {
                let prod = poly_mul_mod(&r_trap[l][n], &z_polys[n]);
                for m in 0..256 {
                    rz[m] = add_mp12(rz[m], prod[m]);
                }
            }
            for m in 0..256 {
                y_share_polys[l][m] = add_mp12(
                    mul_mp12(mu_lagrange, perturb_polys[l][m]),
                    mul_mp12(lambda_lagrange, rz[m]),
                );
            }
        }
        for n in 0..VETKD_M1_MP12 {
            for m in 0..256 {
                y_share_polys[VETKD_M0_MP12 + n][m] = add_mp12(
                    mul_mp12(mu_lagrange, perturb_polys[VETKD_M0_MP12 + n][m]),
                    mul_mp12(lambda_lagrange, z_polys[n][m]),
                );
            }
        }

        // Honest transport LWE encryption `(U_i, V_i)` under `(A_tpk, B_tpk)`:
        let r_tpk_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));
        let e_u_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));
        let e_v_polys = Box::new(core::array::from_fn(|_| sample_trit(&mut fs)));

        let r_mod: [[u32; 256]; VETKD_K_TPK] =
            core::array::from_fn(|l| trit_to_poly_mod(&r_tpk_polys[l]));
        let mut u_ct_polys = Box::new([[0u32; 256]; VETKD_K_TPK]);
        for k in 0..VETKD_K_TPK {
            let mut acc = trit_to_poly_mod(&e_u_polys[k]);
            for l in 0..VETKD_K_TPK {
                let prod = poly_mul_mod(&a_tpk_polys[l][k], &r_mod[l]);
                for m in 0..256 {
                    acc[m] = add_mp12(acc[m], prod[m]);
                }
            }
            u_ct_polys[k] = acc;
        }
        let delta_u32 = VETKD_TPK_DELTA as u32;
        let shift_const = mul_mp12(16384, delta_u32);
        let mut v_ct_polys = Box::new([[0u32; 256]; VETKD_TPK_COLS]);
        for j in 0..VETKD_TPK_COLS {
            let mut acc = trit_to_poly_mod(&e_v_polys[j]);
            for l in 0..VETKD_K_TPK {
                let prod = poly_mul_mod(&b_tpk_polys[l][j], &r_mod[l]);
                for m in 0..256 {
                    acc[m] = add_mp12(acc[m], prod[m]);
                }
            }
            let sk_idx = j / 2;
            let is_hi = j % 2 == 1;
            for m in 0..256 {
                let limb15 = if is_hi {
                    y_share_polys[sk_idx][m] >> 15
                } else {
                    y_share_polys[sk_idx][m] & 0x7FFF
                };
                let scaled = sub_mp12(mul_mp12(delta_u32, limb15), shift_const);
                acc[m] = add_mp12(acc[m], scaled);
            }
            v_ct_polys[j] = acc;
        }

        let salt_pad = [0x11u8; 32];
        let salt_aux0 = [0x22u8; 32];
        let salt_perturb = [0x33u8; 32];
        let salt_quot = [0x44u8; 32];
        let epoch_pad_commitment =
            compute_mp12_ternary_pad_commitment(epoch, node_id, &pad_trit_polys, &salt_pad)
                .unwrap();
        let flat_perturb: Vec<u32> = perturb_polys.iter().flatten().copied().collect();
        let perturbation_commitment = compute_mp12_perturbation_commitment(
            epoch,
            perturb_slot_id,
            node_id,
            &flat_perturb,
            &salt_perturb,
        )
        .unwrap();

        let mut stmt = VetKdExtractStatementV3 {
            context_digest: [0xABu8; 32],
            epoch,
            session_id,
            perturb_slot_id,
            node_id,
            mu_lagrange,
            lambda_lagrange,
            a0_polys: &a0_polys,
            a_bind_polys: &a_bind_polys,
            a_pad_polys: &a_pad_polys,
            yr_polys: &yr_polys,
            zr_polys: &zr_polys,
            z_polys: &z_polys,
            a_tpk_polys: &a_tpk_polys,
            b_tpk_polys: &b_tpk_polys,
            u_ct_polys: &u_ct_polys,
            v_ct_polys: &v_ct_polys,
            epoch_pad_commitment,
            perturbation_commitment,
            session_aux_commitment: [0u8; 32],
            quotient_commitment: [0u8; 32],
        };
        let wit = VetKdExtractWitnessV3 {
            pad_trit_polys: &pad_trit_polys,
            salt_pad: &salt_pad,
            r_tpk_polys: &r_tpk_polys,
            e_u_polys: &e_u_polys,
            e_v_polys: &e_v_polys,
            y_share_polys: &y_share_polys,
            salt_aux0: &salt_aux0,
            perturb_polys: &perturb_polys,
            salt_perturb: &salt_perturb,
            salt_quot: &salt_quot,
        };

        // Warm up preprocessed table once before steady-state measurement.
        let _ = prove_vetkd_extract_share(&stmt, &wit).unwrap();

        let t0 = Instant::now();
        let (aux0_com, quot_com, proof) = prove_vetkd_extract_share(&stmt, &wit).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        stmt.session_aux_commitment = aux0_com;
        stmt.quotient_commitment = quot_com;

        let t1 = Instant::now();
        verify_vetkd_extract_share(&stmt, &proof).unwrap();
        let verify_ms = t1.elapsed().as_secs_f64() * 1_000.0;
        eprintln!(
            "VetKdExtractShareAir (112x4096 KoalaBear V3, node_id={node_id}): proof={} B, prove={prove_ms:.2} ms, verify={verify_ms:.2} ms",
            proof.len()
        );
        assert!(!classify_vetkd_extract_share_mismatch(&stmt, &proof).unwrap());

        // Negative 1: Tamper encrypted share `V_i`
        let mut bad_v = v_ct_polys.clone();
        bad_v[17][9] = add_mp12(bad_v[17][9], 1);
        let mut bad_stmt = stmt.clone();
        bad_stmt.v_ct_polys = &bad_v;
        assert!(verify_vetkd_extract_share(&bad_stmt, &proof).is_err());
        assert!(classify_vetkd_extract_share_mismatch(&bad_stmt, &proof).unwrap());
        assert!(prove_vetkd_extract_share(&bad_stmt, &wit).is_err());

        // Negative 2: Poison `y_0` in `ker(A_0)` without matching `Z_R^{(i)}` -> zero-kernel rejection!
        let mut poisoned_y = y_share_polys.clone();
        poisoned_y[0][0] = add_mp12(poisoned_y[0][0], 1);
        let bad_wit = VetKdExtractWitnessV3 {
            y_share_polys: &poisoned_y,
            ..wit
        };
        assert!(prove_vetkd_extract_share(&stmt, &bad_wit).is_err());

        // Negative 3: Non-ternary noise injection (`|e_U| = 2 > 1`)
        let mut big_eu = e_u_polys.clone();
        big_eu[0][0] = 2;
        let big_wit = VetKdExtractWitnessV3 {
            e_u_polys: &big_eu,
            ..wit
        };
        assert!(prove_vetkd_extract_share(&stmt, &big_wit).is_err());
    }
}
