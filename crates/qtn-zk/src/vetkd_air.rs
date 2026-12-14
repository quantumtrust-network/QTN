//! Plonky3 Zero-Knowledge STARK AIR (`VetKdLinearAir`) for `PQ-vetKD` (`Q_C = 2^52 - 4,095`,
//! `2 * K_IBE = 20` polynomials = `5,120` coeffs/share) over 31-bit `KoalaBear` + quintic
//! extension (`p^5 ≈ 2^154.94`) + LogUp (`Range13` + `Poseidon2Perm16` Bus).
//!
//! Uses 4-limb radix-`8192` (`2^13`, `(2^13)^4 = 2^52 ≡ 4,095 mod Q_C`) exact integer modular
//! reduction over `KoalaBear` (max LHS `<= 1.64e9`, max adversarial RHS `<= 1.68e9 < p_KB = 2.13e9`,
//! zero wraparound) with `3` independent bivariate `(alpha, gamma)` challenges (`> 131.6`-bit
//! Schwartz-Zippel soundness).
//!
//! Also exposes shared radix-`8192` `Z_{Q_C}` witness/constraint building blocks for [`pair`], while
//! [`share`] implements the Wave 3A Module-MP12 `VetKdExtractShareAir` (`112 x 2,048` KoalaBear).

use crate::field_ext::{mul_qc, split_qc_26, VETKD_MOD_OFFSET, VETKD_NUM_CHALLENGES};
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    extract_packed_challenge, finalize_perm_prefix_sums, pack_matrix_rows_wrap, poseidon2_16_denom,
    prove_logup_stark, prove_logup_stark_with_config, verify_logup_stark,
    verify_logup_stark_with_config, write_ext_to_base, LogUpAirInstance, LogUpConstraintFolder,
    PackedChallenge, PackedVal, Poseidon2KoalaSubAir, RANGE_MASK, RANGE_TABLE_ACTIVE_ROWS,
    RANGE_TABLE_LANES, RANGE_TABLE_SIZE,
};
use crate::poseidon::{
    salt_bytes_to_u16_limbs, StatementBlockMeta, P2_WIDTH, Q_VETKD, VETKD_COEFFS, VETKD_NUM_POLYS,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{
    prover_johnson_stark_config, verifier_johnson_stark_config, Challenge, Val, AIR_ID_RESHARE_DEAL,
};
use p3_field::{
    batch_multiplicative_inverse, Algebra, Field, PackedValue, PrimeCharacteristicRing,
    PrimeField32,
};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;
use rayon::prelude::*;
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

#[path = "pair.rs"]
pub mod pair;
#[path = "vetkd_share.rs"]
pub mod share;

// ============================================================================
// Shared Radix-8192 (`2^13`) `Z_{Q_C}` Arithmetic & Range13 Building Blocks
// ============================================================================

/// Columns per 52-bit `Z_{Q_C}` / `u16`-pair lane: `[x0, x1, x2, x3, w_inv, b_max, cap_x0]`.
pub(crate) const QC_LANE_COLS: usize = 7;
/// Columns per `Z_{Q_C}` modular reduction channel:
/// `[z0..4 (4), z_w, z_b, z_cap0 (3), q0..5 (5), k_lo0..6 (6), k_hi0..6 (6)] = 24`.
pub(crate) const QC_CH_COLS: usize = 24;
/// `3 * 8191 = 24,573` (sum of top 3 radix-8192 limbs of `Q_VETKD - 1 = 4096 + 8191*(R + R^2 + R^3)`).
pub(crate) const QC_TOP3_MAX_SUM: u32 = 3 * 8191;
/// `8191 - 4096 = 4095` (`x0 <= 4096 <=> x0 + 4095 <= 8191`).
pub(crate) const QC_LO0_SHIFT: u32 = 4095;
/// `8191 - 7 = 8184` (`v <= 7 <=> v + 8184 <= 8191`, used for `u16` high 3 bits & `q4`).
pub(crate) const U3_MAX_SHIFT: u32 = 8191 - 7;
/// `8191 - 24 = 8167` (`k_hi <= 24 <=> k_hi + 8167 <= 8191`, keeping max RHS `1.68e9 < p_KB`).
pub(crate) const QC_K_HI_SHIFT: u32 = 8191 - 24;

#[inline]
pub(crate) fn record_r13(hist: &[AtomicU32; RANGE_TABLE_SIZE], val: u32) {
    debug_assert!(
        (val as usize) < RANGE_TABLE_SIZE,
        "Range13 witness overflow: {val}"
    );
    hist[val as usize].fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn split_qc_13(v: u64) -> [u32; 4] {
    [
        (v & RANGE_MASK) as u32,
        ((v >> 13) & RANGE_MASK) as u32,
        ((v >> 26) & RANGE_MASK) as u32,
        ((v >> 39) & RANGE_MASK) as u32,
    ]
}

#[inline]
pub fn qc_to_koala4(v: u64) -> [Val; 4] {
    split_qc_13(v % Q_VETKD).map(Val::new)
}

/// Encodes `[u64; 3]` as `6` 26-bit `KoalaBear` limbs (`< 2^26 < p_KB`) for [`StatementBlockMeta::weight`].
pub fn qc_triple_to_limbs(vals: [u64; VETKD_NUM_CHALLENGES]) -> [Val; 6] {
    let mut out = [Val::ZERO; 6];
    for ch in 0..VETKD_NUM_CHALLENGES {
        let (lo, hi) = split_qc_26(vals[ch] % Q_VETKD);
        out[2 * ch] = Val::new(lo as u32);
        out[2 * ch + 1] = Val::new(hi as u32);
    }
    out
}

/// Encodes `[u64; 3]` as `12` 13-bit `KoalaBear` limbs (`3 x 4`).
pub(crate) fn qc_triple_to_limbs13(vals: [u64; VETKD_NUM_CHALLENGES]) -> [Val; 12] {
    let mut out = [Val::ZERO; 12];
    for ch in 0..VETKD_NUM_CHALLENGES {
        let l = qc_to_koala4(vals[ch]);
        out[4 * ch..4 * (ch + 1)].copy_from_slice(&l);
    }
    out
}

/// Fills a 7-column canonical `< Q_VETKD` lane and records its 6 `Range13` queries.
#[inline]
pub(crate) fn fill_qc_lane_canonical(
    dst7: &mut [Val],
    val: u64,
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) -> Result<[u32; 4], String> {
    if val >= Q_VETKD {
        return Err(format!("NON_CANONICAL_QC_VALUE: {val} >= {Q_VETKD}"));
    }
    let l = split_qc_13(val);
    let top_sum = l[1] + l[2] + l[3];
    let (w_inv, b_max, cap_x0) = if top_sum == QC_TOP3_MAX_SUM {
        (Val::ZERO, Val::ONE, l[0])
    } else {
        (
            (Val::new(top_sum) - Val::new(QC_TOP3_MAX_SUM)).inverse(),
            Val::ZERO,
            0,
        )
    };
    dst7[0] = Val::new(l[0]);
    dst7[1] = Val::new(l[1]);
    dst7[2] = Val::new(l[2]);
    dst7[3] = Val::new(l[3]);
    dst7[4] = w_inv;
    dst7[5] = b_max;
    dst7[6] = Val::new(cap_x0);

    record_r13(hist, l[0]);
    record_r13(hist, l[1]);
    record_r13(hist, l[2]);
    record_r13(hist, l[3]);
    record_r13(hist, cap_x0 + QC_LO0_SHIFT);
    record_r13(hist, 0);
    Ok(l)
}

/// Fills a 7-column lane with two `u16` salt limbs `(w_a, w_b)` and records its 6 `Range13` queries.
#[inline]
pub(crate) fn fill_qc_lane_u16_pair(
    dst7: &mut [Val],
    w_a: u16,
    w_b: u16,
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) {
    let a0 = (w_a as u32) & 0x1FFF;
    let a1 = (w_a as u32) >> 13;
    let b0 = (w_b as u32) & 0x1FFF;
    let b1 = (w_b as u32) >> 13;
    dst7[0] = Val::new(a0);
    dst7[1] = Val::new(a1);
    dst7[2] = Val::new(b0);
    dst7[3] = Val::new(b1);
    dst7[4] = Val::ZERO;
    dst7[5] = Val::ZERO;
    dst7[6] = Val::ZERO;

    record_r13(hist, a0);
    record_r13(hist, a1);
    record_r13(hist, b0);
    record_r13(hist, b1);
    record_r13(hist, a1 + U3_MAX_SHIFT);
    record_r13(hist, b1 + U3_MAX_SHIFT);
}

/// Multiplies two 4-limb radix-8192 integers into `acc[0..7]`.
#[inline]
pub(crate) fn add_mul_limbs13_u64(acc: &mut [u64; 7], a: &[u32; 4], b: &[u32; 4]) {
    for i in 0..4 {
        for j in 0..4 {
            acc[i + j] += (a[i] as u64) * (b[j] as u64);
        }
    }
}

/// Multiplies two 4-limb symbolic expressions into `acc[0..7]`.
#[inline(never)]
pub(crate) fn add_mul_limbs13_expr<T: Copy + Algebra<Val>>(
    acc: &mut [T; 7],
    gate: T,
    a: &[T; 4],
    b: &[T; 4],
) {
    for i in 0..4 {
        let ga = gate * a[i];
        for j in 0..4 {
            acc[i + j] += ga * b[j];
        }
    }
}

/// Fills a 24-column `Z_{Q_C}` reduction channel from unreduced radix-8192 limb sums `p[0..7]`,
/// records all `29` `Range13` queries into `hist`, and returns the reduced canonical `z ∈ [0, Q_VETKD)`.
pub(crate) fn fill_qc_reduction_24(
    dst24: &mut [Val],
    p: &[u64; 7],
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) -> u64 {
    let mut total: u128 = 0;
    for d in (0..7).rev() {
        total = (total << 13) + (p[d] as u128);
    }
    let qc128 = Q_VETKD as u128;
    let quot = (total / qc128) as u64;
    let rem = (total % qc128) as u64;

    let z = split_qc_13(rem);
    let top_sum = z[1] + z[2] + z[3];
    let (z_w, z_b, z_cap0) = if top_sum == QC_TOP3_MAX_SUM {
        (Val::ZERO, Val::ONE, z[0])
    } else {
        (
            (Val::new(top_sum) - Val::new(QC_TOP3_MAX_SUM)).inverse(),
            Val::ZERO,
            0,
        )
    };
    dst24[0] = Val::new(z[0]);
    dst24[1] = Val::new(z[1]);
    dst24[2] = Val::new(z[2]);
    dst24[3] = Val::new(z[3]);
    dst24[4] = z_w;
    dst24[5] = z_b;
    dst24[6] = Val::new(z_cap0);

    let q_limbs: [u32; 5] = [
        (quot & RANGE_MASK) as u32,
        ((quot >> 13) & RANGE_MASK) as u32,
        ((quot >> 26) & RANGE_MASK) as u32,
        ((quot >> 39) & RANGE_MASK) as u32,
        (quot >> 52) as u32,
    ];
    debug_assert!(q_limbs[4] <= 7);
    for j in 0..5 {
        dst24[7 + j] = Val::new(q_limbs[j]);
    }

    let k0 = (p[0] + VETKD_MOD_OFFSET * (q_limbs[0] as u64) - (z[0] as u64)) >> 13;
    let k1 = (p[1] + VETKD_MOD_OFFSET * (q_limbs[1] as u64) + k0 - (z[1] as u64)) >> 13;
    let k2 = (p[2] + VETKD_MOD_OFFSET * (q_limbs[2] as u64) + k1 - (z[2] as u64)) >> 13;
    let k3 = (p[3] + VETKD_MOD_OFFSET * (q_limbs[3] as u64) + k2 - (z[3] as u64)) >> 13;
    let k4 = (p[4] + VETKD_MOD_OFFSET * (q_limbs[4] as u64) + k3 - (q_limbs[0] as u64)) >> 13;
    let k5 = (p[5] + k4 - (q_limbs[1] as u64)) >> 13;
    debug_assert_eq!(
        p[6] + k5,
        (q_limbs[2] as u64) + ((q_limbs[3] as u64) << 13) + ((q_limbs[4] as u64) << 26)
    );

    let ks = [k0, k1, k2, k3, k4, k5];
    for (d, &kd) in ks.iter().enumerate() {
        let klo = (kd & RANGE_MASK) as u32;
        let khi = (kd >> 13) as u32;
        debug_assert!(khi <= 24, "k_hi overflow: {khi}");
        dst24[12 + d] = Val::new(klo);
        dst24[18 + d] = Val::new(khi);
    }

    // Record exact 29 Range13 queries matching `extract_qc_channel_queries_29`.
    for i in 0..4 {
        record_r13(hist, z[i]);
    }
    record_r13(hist, z_cap0 + QC_LO0_SHIFT);
    for j in 0..5 {
        record_r13(hist, q_limbs[j]);
    }
    record_r13(hist, q_limbs[4] + U3_MAX_SHIFT);
    for d in 0..6 {
        let klo = (ks[d] & RANGE_MASK) as u32;
        let khi = (ks[d] >> 13) as u32;
        record_r13(hist, klo);
        record_r13(hist, khi);
        record_r13(hist, khi + QC_K_HI_SHIFT);
    }

    rem
}

/// Extracts the 29 degree-1 `Range13` queries from a 24-column `Z_{Q_C}` reduction channel.
#[inline(never)]
pub(crate) fn extract_qc_channel_queries_29<VarF: Copy + Algebra<Val>>(
    ch_slice: &[VarF],
) -> [VarF; 29] {
    let mut out = [VarF::ZERO; 29];
    out[0] = ch_slice[0];
    out[1] = ch_slice[1];
    out[2] = ch_slice[2];
    out[3] = ch_slice[3];
    out[4] = ch_slice[6] + Val::new(QC_LO0_SHIFT);
    for j in 0..5 {
        out[5 + j] = ch_slice[7 + j];
    }
    out[10] = ch_slice[11] + Val::new(U3_MAX_SHIFT);
    for d in 0..6 {
        let klo = ch_slice[12 + d];
        let khi = ch_slice[18 + d];
        out[11 + 3 * d] = klo;
        out[11 + 3 * d + 1] = khi;
        out[11 + 3 * d + 2] = khi + Val::new(QC_K_HI_SHIFT);
    }
    out
}

/// Enforces `< Q_VETKD` on `z` and the 7 radix-8192 `Z_{Q_C}` modular reduction equations on `ch_slice`,
/// keeping numerator degree `<= 8H - 4` (`<= 4` committed factors) under `HidingFriPcs`.
#[inline(never)]
pub(crate) fn enforce_qc_channel_constraints_split<VarF, ExprEF>(
    folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    gate_canon: VarF,
    outer_act: VarF,
    rhs_sel: VarF,
    ch_slice: &[VarF],
    p: &[VarF; 7],
) where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    let z0 = ch_slice[0];
    let z1 = ch_slice[1];
    let z2 = ch_slice[2];
    let z3 = ch_slice[3];
    let z_w = ch_slice[4];
    let z_b = ch_slice[5];
    let z_cap0 = ch_slice[6];

    // 1. Canonical `z < Q_VETKD` (`deg(gate_canon) <= 2`, `deg(inner) == 2` -> `<= 4` factors).
    folder.assert_zero_base(gate_canon * z_b * (z_b - Val::ONE));
    folder.assert_zero_base(
        gate_canon * ((z1 + z2 + z3 - Val::new(QC_TOP3_MAX_SUM)) * z_w + z_b - Val::ONE),
    );
    folder.assert_zero_base(gate_canon * (z_cap0 - z_b * z0));

    // 2. 7 exact radix-8192 integer equations (`p` is already gated by `rhs_sel`, so `outer_act * p`
    // has `<= 4` factors and `outer_act * rhs_sel * rhs` has `<= 3` factors).
    let c8192 = Val::new(8192);
    let c8192_sq = Val::new(8192 * 8192);
    let c4095 = Val::new(VETKD_MOD_OFFSET as u32);

    let q0 = ch_slice[7];
    let q1 = ch_slice[8];
    let q2 = ch_slice[9];
    let q3 = ch_slice[10];
    let q4 = ch_slice[11];
    let k = |d: usize| ch_slice[12 + d] + ch_slice[18 + d] * c8192;

    folder.assert_zero_base(outer_act * (p[0] + rhs_sel * (q0 * c4095 - z0 - k(0) * c8192)));
    folder.assert_zero_base(
        outer_act * (p[1] + rhs_sel * (q1 * c4095 + k(0) - z1 - k(1) * c8192)),
    );
    folder.assert_zero_base(
        outer_act * (p[2] + rhs_sel * (q2 * c4095 + k(1) - z2 - k(2) * c8192)),
    );
    folder.assert_zero_base(
        outer_act * (p[3] + rhs_sel * (q3 * c4095 + k(2) - z3 - k(3) * c8192)),
    );
    folder.assert_zero_base(
        outer_act * (p[4] + rhs_sel * (q4 * c4095 + k(3) - q0 - k(4) * c8192)),
    );
    folder.assert_zero_base(outer_act * (p[5] + rhs_sel * (k(4) - q1 - k(5) * c8192)));
    folder.assert_zero_base(
        outer_act * (p[6] + rhs_sel * (k(5) - (q2 + q3 * c8192 + q4 * c8192_sq))),
    );
}

/// Enforces canonical `< Q_VETKD` on a 7-column lane gated by `gate`.
#[inline(never)]
pub(crate) fn enforce_qc_lane_canonical<VarF, ExprEF>(
    folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    gate: VarF,
    lane7: &[VarF],
) where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    let x0 = lane7[0];
    let x1 = lane7[1];
    let x2 = lane7[2];
    let x3 = lane7[3];
    let w_inv = lane7[4];
    let b_max = lane7[5];
    let cap_x0 = lane7[6];
    folder.assert_zero_base(gate * b_max * (b_max - Val::ONE));
    folder.assert_zero_base(
        gate * ((x1 + x2 + x3 - Val::new(QC_TOP3_MAX_SUM)) * w_inv + b_max - Val::ONE),
    );
    folder.assert_zero_base(gate * (cap_x0 - b_max * x0));
}

// ============================================================================
// `VetKdLinearAir` (`182` columns x `1,307` rows/block, KoalaBear + LogUp)
// ============================================================================

const PRE_STMT_HDR: usize = 0; // step == 0
const PRE_SHARE_HDR: usize = 1; // step == 1
const PRE_COEFF: usize = 2; // 20 polys x 64 rows
const PRE_POLY_FOLD: usize = 3; // 20 polys x 1 fold row
const PRE_SALT0: usize = 4; // step == 1302
const PRE_SALT1: usize = 5; // step == 1303
const PRE_STMT_COM: usize = 6; // step == 1304
const PRE_STMT_W: usize = 7; // step == 1305 (single Rate-8 weight row!)
const PRE_BLK_END: usize = 8; // step == 1306 (block boundary)
const PRE_TAIL_PAD: usize = 9;
const PRE_TABLE_ACTIVE: usize = 10;
const PRE_TABLE_VAL_START: usize = 11; // 4 cols
const VETKD_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE_TABLE_LANES; // 15

const COL_P2_IN_START: usize = 0; // 16
const COL_P2_OUT_START: usize = 16; // 16
const COL_STMT_ACC_START: usize = 32; // 8
const COL_BLOCK_IDX: usize = 40; // 1
const COL_IS_ACTIVE: usize = 41; // 1
const COL_POLY_ACC_START: usize = 42; // 12 (`3 x 4` 13-bit limbs)
const COL_BLOCK_ACC_START: usize = 54; // 12 (`3 x 4` 13-bit limbs)
const COL_GRAND_SUM_START: usize = 66; // 12 (`3 x 4` 13-bit limbs)
const COL_LANES_START: usize = 78; // `4 * 7 = 28` cols (`78..106`)
const COL_CH_START: usize = 106; // `3 * 24 = 72` cols (`106..178`)
const COL_TABLE_MULTS_START: usize = 178; // 4 cols (`178..182`)

pub const VETKD_TRACE_WIDTH: usize = COL_TABLE_MULTS_START + RANGE_TABLE_LANES; // 182
const SUB_STEPS_PER_POLY: usize = 256 / 4; // 64
pub const VETKD_ROWS_PER_BLOCK: usize = 2 + VETKD_NUM_POLYS * (SUB_STEPS_PER_POLY + 1) + 5; // 1,307

// LogUp fraction cols:
// - `0..12` (`12` cols): 4 lanes x 3 pairs (`(x0, q4), (x1, q5), (x2, x3)`) = 24 lane queries
// - `12..41` (`29` cols): 87 degree-1 `Z_{Q_C}` channel queries (`29` triples)
// - `41..43` (`2` cols): 4 Range13 table emission pairs
// - `43` (`1` col): 1 Poseidon2-16 Bus query
const VETKD_NUM_FRAC_COLS: usize = 44;
const VETKD_PERM_EXT_WIDTH: usize = 1 + VETKD_NUM_FRAC_COLS;

// Public values (`81` `KoalaBear` elements):
// - `0`: `num_blocks` (`1`)
// - `1..9`: `stmt_digest[0..8]` (`8`)
// - `9..21`: `target_grand_sum` (`12` 13-bit limbs)
// - `21..33`: `alpha^1` (`12`)
// - `33..45`: `alpha^2` (`12`)
// - `45..57`: `alpha^3` (`12`)
// - `57..69`: `alpha^4` (`12`)
// - `69..81`: `gamma` (`12`)
const PI_NUM_BLOCKS: usize = 0;
const PI_STMT_DIGEST: usize = 1; // 8
const PI_TARGET_SUM: usize = 9; // 12
const PI_ALPHA1: usize = 21; // 12
const PI_ALPHA2: usize = 33; // 12
const PI_ALPHA3: usize = 45; // 12
const PI_ALPHA4: usize = 57; // 12
const PI_GAMMA: usize = 69; // 12
pub const VETKD_NUM_PUBLIC_VALUES: usize = 81;

/// Private witness data for one block inside [`VetKdLinearAir`].
pub struct VetKdBlockWitness {
    pub meta: StatementBlockMeta,
    pub coeffs: Vec<u64>,
    pub salt: [u8; 32],
}

impl Drop for VetKdBlockWitness {
    fn drop(&mut self) {
        self.coeffs.zeroize();
        self.salt.zeroize();
    }
}

/// Public statement inputs verified by [`VetKdLinearAir`].
#[derive(Clone, Debug)]
pub struct VetKdPublicStatement {
    pub num_blocks: usize,
    pub stmt_digest: [Val; 8],
    pub target_grand_sum: [u64; VETKD_NUM_CHALLENGES],
    pub alphas: [u64; VETKD_NUM_CHALLENGES],
    pub gammas: [u64; VETKD_NUM_CHALLENGES],
}

impl VetKdPublicStatement {
    pub fn to_public_values(&self) -> Vec<Val> {
        let a1 = self.alphas;
        let a2: [u64; 3] = core::array::from_fn(|i| mul_qc(a1[i], a1[i]));
        let a3: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a1[i]));
        let a4: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a2[i]));
        let mut pi = Vec::with_capacity(VETKD_NUM_PUBLIC_VALUES);
        pi.push(Val::from_usize(self.num_blocks));
        pi.extend_from_slice(&self.stmt_digest);
        pi.extend_from_slice(&qc_triple_to_limbs13(self.target_grand_sum));
        pi.extend_from_slice(&qc_triple_to_limbs13(a1));
        pi.extend_from_slice(&qc_triple_to_limbs13(a2));
        pi.extend_from_slice(&qc_triple_to_limbs13(a3));
        pi.extend_from_slice(&qc_triple_to_limbs13(a4));
        pi.extend_from_slice(&qc_triple_to_limbs13(self.gammas));
        debug_assert_eq!(pi.len(), VETKD_NUM_PUBLIC_VALUES);
        pi
    }
}

#[derive(Clone, Default)]
pub struct VetKdLinearAir;

impl VetKdLinearAir {
    pub const fn new() -> Self {
        Self
    }

    pub fn trace_height_for_blocks(num_blocks: usize) -> usize {
        (num_blocks * VETKD_ROWS_PER_BLOCK + 1)
            .next_power_of_two()
            .max(RANGE_TABLE_ACTIVE_ROWS)
    }

    pub fn p2_trace_height_for_blocks(num_blocks: usize) -> usize {
        // `1` stmt_hdr + `1` share_hdr + `1280` coeffs + `2` salts + `1` stmt_com + `1` stmt_w = `1286` perms/block.
        (num_blocks * 1286).next_power_of_two().max(256)
    }
}

#[inline(never)]
fn build_vetkd_lane_queries<VarF: Copy + Algebra<Val>>(
    local: &[VarF],
    prep: &[VarF],
) -> ([[VarF; 6]; 4], VarF, VarF) {
    let is_active = local[COL_IS_ACTIVE];
    let s_coeff = prep[PRE_COEFF];
    let s_poly_fold = prep[PRE_POLY_FOLD];
    let s_salt = prep[PRE_SALT0] + prep[PRE_SALT1];
    let s_stmt_w = prep[PRE_STMT_W];
    let s_qc_lane = s_coeff + s_stmt_w;

    let s_lane_act = is_active * (s_coeff + s_salt + s_stmt_w);
    let s_ch_act = is_active * (s_coeff + s_poly_fold + s_stmt_w);

    let mut lq = [[VarF::ZERO; 6]; 4];
    for m in 0..4 {
        let b = COL_LANES_START + m * QC_LANE_COLS;
        let x0 = local[b];
        let x1 = local[b + 1];
        let x2 = local[b + 2];
        let x3 = local[b + 3];
        let cap0 = local[b + 6];
        let q4 = s_qc_lane * (cap0 + Val::new(QC_LO0_SHIFT)) + s_salt * (x1 + Val::new(U3_MAX_SHIFT));
        let q5 = s_salt * (x3 + Val::new(U3_MAX_SHIFT));
        lq[m] = [x0, q4, x1, q5, x2, x3];
    }
    (lq, s_lane_act, s_ch_act)
}

impl LogUpAirInstance for VetKdLinearAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(2)
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert!(height >= RANGE_TABLE_ACTIVE_ROWS && height.is_power_of_two());
        let mut values = vec![Val::ZERO; height * VETKD_PREP_WIDTH];
        let grid_limit = (height / VETKD_ROWS_PER_BLOCK) * VETKD_ROWS_PER_BLOCK;

        for r in 0..std::hint::black_box(height) {
            let row = &mut values[r * VETKD_PREP_WIDTH..(r + 1) * VETKD_PREP_WIDTH];
            if r < grid_limit {
                let step = r % VETKD_ROWS_PER_BLOCK;
                match step {
                    0 => row[PRE_STMT_HDR] = Val::ONE,
                    1 => row[PRE_SHARE_HDR] = Val::ONE,
                    s if (2..1302).contains(&s) => {
                        if (s - 2) % (SUB_STEPS_PER_POLY + 1) == SUB_STEPS_PER_POLY {
                            row[PRE_POLY_FOLD] = Val::ONE;
                        } else {
                            row[PRE_COEFF] = Val::ONE;
                        }
                    }
                    1302 => row[PRE_SALT0] = Val::ONE,
                    1303 => row[PRE_SALT1] = Val::ONE,
                    1304 => row[PRE_STMT_COM] = Val::ONE,
                    1305 => row[PRE_STMT_W] = Val::ONE,
                    1306 => row[PRE_BLK_END] = Val::ONE,
                    _ => unreachable!(),
                }
            } else {
                row[PRE_TAIL_PAD] = Val::ONE;
            }

            if r < RANGE_TABLE_ACTIVE_ROWS {
                row[PRE_TABLE_ACTIVE] = Val::ONE;
                for t in 0..RANGE_TABLE_LANES {
                    row[PRE_TABLE_VAL_START + t] = Val::from_usize(r * RANGE_TABLE_LANES + t);
                }
            }
        }
        Some(RowMajorMatrix::new(values, VETKD_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        VETKD_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        VETKD_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        VETKD_PERM_EXT_WIDTH
    }

    fn log_quotient_chunks(&self) -> usize {
        2
    }

    fn generate_perm_trace_simd(
        &self,
        main: &RowMajorMatrix<Val>,
        prep: Option<&RowMajorMatrix<Val>>,
        _public_values: &[Val],
        bus_alpha: Challenge,
        bus_beta: Challenge,
        beta_powers: &[Challenge; 34],
    ) -> (ZeroizingFlatMatrix<Val>, Challenge) {
        let prep = prep.expect("VetKdLinearAir requires preprocessed trace");
        let height = main.height();
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * VETKD_PERM_EXT_WIDTH;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];

        // 24 lane denoms + 87 channel denoms + 4 table denoms + 1 p2 denom = 116 denoms/row.
        const DENOMS_PER_ROW: usize = 116;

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
                let mut flags_row = vec![[Val::ZERO; 7]; chunk_rows];
                // `[s_lane, s_ch, m0, m1, m2, m3, p2_act]`

                let mut local_p = [PackedVal::ZERO; VETKD_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; VETKD_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base + lr;
                    pack_matrix_rows_wrap(&main.values, VETKD_TRACE_WIDTH, gr, height, &mut local_p);
                    pack_matrix_rows_wrap(&prep.values, VETKD_PREP_WIDTH, gr, height, &mut prep_p);

                    let (lq_p, s_lane_p, s_ch_p) = build_vetkd_lane_queries(&local_p, &prep_p);
                    let ch0_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START..COL_CH_START + QC_CH_COLS],
                    );
                    let ch1_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + QC_CH_COLS..COL_CH_START + 2 * QC_CH_COLS],
                    );
                    let ch2_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + 2 * QC_CH_COLS..COL_CH_START + 3 * QC_CH_COLS],
                    );

                    let p2_sel_p = prep_p[PRE_STMT_HDR]
                        + prep_p[PRE_SHARE_HDR]
                        + prep_p[PRE_COEFF]
                        + prep_p[PRE_SALT0]
                        + prep_p[PRE_SALT1]
                        + prep_p[PRE_STMT_COM]
                        + prep_p[PRE_STMT_W];
                    let p2_act_p = local_p[COL_IS_ACTIVE] * p2_sel_p;
                    let tbl_act_p = prep_p[PRE_TABLE_ACTIVE];

                    let mut p2_comb = two_b33;
                    for i in 0..16 {
                        p2_comb += bp_p[32 - i] * local_p[COL_P2_IN_START + i];
                    }
                    for i in 0..16 {
                        p2_comb += bp_p[16 - i] * local_p[COL_P2_OUT_START + i];
                    }
                    let p2_denom_p = alpha_p - p2_comb;

                    for lane in 0..pack_w {
                        let sl = s_lane_p.as_slice()[lane];
                        let sc = s_ch_p.as_slice()[lane];
                        let tbl = tbl_act_p.as_slice()[lane];
                        let p2a = p2_act_p.as_slice()[lane];
                        flags_row[lr + lane] = [
                            sl,
                            sc,
                            tbl * local_p[COL_TABLE_MULTS_START].as_slice()[lane],
                            tbl * local_p[COL_TABLE_MULTS_START + 1].as_slice()[lane],
                            tbl * local_p[COL_TABLE_MULTS_START + 2].as_slice()[lane],
                            tbl * local_p[COL_TABLE_MULTS_START + 3].as_slice()[lane],
                            p2a,
                        ];

                        let d_dst = &mut denoms
                            [(lr + lane) * DENOMS_PER_ROW..(lr + lane + 1) * DENOMS_PER_ROW];
                        if !sl.is_zero() {
                            for m in 0..4 {
                                for q in 0..6 {
                                    d_dst[6 * m + q] =
                                        bus_alpha - (bus_beta + lq_p[m][q].as_slice()[lane]);
                                }
                            }
                        }
                        if !sc.is_zero() {
                            for (c_idx, ch_q) in [&ch0_q, &ch1_q, &ch2_q].iter().enumerate() {
                                for q in 0..29 {
                                    d_dst[24 + 29 * c_idx + q] =
                                        bus_alpha - (bus_beta + ch_q[q].as_slice()[lane]);
                                }
                            }
                        }
                        if !tbl.is_zero() {
                            for t in 0..4 {
                                let tv = prep_p[PRE_TABLE_VAL_START + t].as_slice()[lane];
                                d_dst[111 + t] = bus_alpha - (bus_beta + tv);
                            }
                        }
                        if !p2a.is_zero() {
                            d_dst[115] = extract_packed_challenge(&p2_denom_p, lane);
                        }
                    }
                }

                let invs = batch_multiplicative_inverse(&denoms);
                let mut local_acc = Challenge::ZERO;

                for r in 0..chunk_rows {
                    let fl = flags_row[r];
                    let inv_r = &invs[r * DENOMS_PER_ROW..(r + 1) * DENOMS_PER_ROW];
                    let p_row = &mut perm_chunk[r * perm_base_w..(r + 1) * perm_base_w];
                    write_ext_to_base(&mut p_row[0..5], local_acc);
                    let mut row_delta = Challenge::ZERO;

                    // `0..12`: 12 lane pairs (`24` denoms `0..24`).
                    for fc in 0..12 {
                        let val = if fl[0].is_zero() {
                            Challenge::ZERO
                        } else {
                            (inv_r[2 * fc] + inv_r[2 * fc + 1]) * fl[0]
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + fc)..5 * (2 + fc)], val);
                        row_delta += val;
                    }
                    // `12..41`: 29 channel triples (`87` denoms `24..111`).
                    for fc in 0..29 {
                        let val = if fl[1].is_zero() {
                            Challenge::ZERO
                        } else {
                            let b = 24 + 3 * fc;
                            (inv_r[b] + inv_r[b + 1] + inv_r[b + 2]) * fl[1]
                        };
                        let col = 12 + fc;
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], val);
                        row_delta += val;
                    }
                    // `41..43`: 2 table emission pairs (`denoms 111..115`).
                    for p in 0..2 {
                        let val = -(inv_r[111 + 2 * p] * fl[2 + 2 * p]
                            + inv_r[111 + 2 * p + 1] * fl[3 + 2 * p]);
                        let col = 41 + p;
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], val);
                        row_delta += val;
                    }
                    // `43`: Poseidon2-16 Bus (`denom 115`).
                    let p2_val = if fl[6].is_zero() {
                        Challenge::ZERO
                    } else {
                        inv_r[115] * fl[6]
                    };
                    write_ext_to_base(&mut p_row[5 * 44..5 * 45], p2_val);
                    row_delta += p2_val;

                    local_acc += row_delta;
                }
                *chunk_sum = local_acc;
                wipe(&mut denoms);
                wipe(&mut flags_row);
            });

        let terminal =
            finalize_perm_prefix_sums(perm_mat.as_mut_slice(), perm_base_w, chunk_rows, &chunk_sums);
        (perm_mat, terminal)
    }

    fn uses_next_prep(&self) -> bool {
        true
    }

    impl_logup_eval_methods!(eval_generic);
}

impl VetKdLinearAir {
    fn eval_generic<VarF, ExprEF>(
        &self,
        folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    ) where
        VarF: Copy + Algebra<Val>,
        ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
    {
        let local = folder.main_local;
        let next = folder.main_next;
        let prep = folder.prep_local;
        let pis = folder.public_values;

        let is_active = local[COL_IS_ACTIVE];
        folder.assert_bool_base(is_active);

        let s_stmt_hdr = prep[PRE_STMT_HDR];
        let s_share_hdr = prep[PRE_SHARE_HDR];
        let s_coeff = prep[PRE_COEFF];
        let s_poly_fold = prep[PRE_POLY_FOLD];
        let s_salt0 = prep[PRE_SALT0];
        let s_salt1 = prep[PRE_SALT1];
        let s_stmt_com = prep[PRE_STMT_COM];
        let s_stmt_w = prep[PRE_STMT_W];
        let s_blk_end = prep[PRE_BLK_END];
        let s_tail_pad = prep[PRE_TAIL_PAD];

        folder.assert_zero_base(s_tail_pad * is_active);

        let c8192 = Val::new(8192);
        let lane_26_pairs = |row: &[VarF]| -> [VarF; 8] {
            let mut out = [VarF::ZERO; 8];
            for m in 0..4 {
                let b = COL_LANES_START + m * QC_LANE_COLS;
                out[2 * m] = row[b] + row[b + 1] * c8192;
                out[2 * m + 1] = row[b + 2] + row[b + 3] * c8192;
            }
            out
        };
        let local_26 = lane_26_pairs(local);
        let next_26 = lane_26_pairs(next);

        // 1. Canonical `< Q_VETKD` lane checks on `(s_coeff + s_stmt_w)`, and zero lane 3 on `s_stmt_w`.
        let gate_qc_lane = is_active * (s_coeff + s_stmt_w);
        for m in 0..4 {
            let b = COL_LANES_START + m * QC_LANE_COLS;
            enforce_qc_lane_canonical(folder, gate_qc_lane, &local[b..b + QC_LANE_COLS]);
        }
        let gate_w = is_active * s_stmt_w;
        for j in 0..4 {
            folder.assert_zero_base(gate_w * local[COL_LANES_START + 3 * QC_LANE_COLS + j]);
        }

        // 2. Per-row Poseidon2 input structure invariants.
        for m in 0..8 {
            folder.assert_zero_base(
                is_active
                    * (s_stmt_hdr + s_stmt_com + s_stmt_w)
                    * (local[COL_P2_IN_START + m] - local[COL_STMT_ACC_START + m]),
            );
            folder.assert_zero_base(is_active * s_share_hdr * local[COL_P2_IN_START + 8 + m]);
            folder.assert_zero_base(gate_w * (local[COL_P2_IN_START + 8 + m] - local_26[m]));
        }

        // 3. 3-challenge radix-8192 `Z_{Q_C}` modular reduction equations.
        let s_ch_prep = s_coeff + s_poly_fold + s_stmt_w;
        let gate_ch = is_active * s_ch_prep;
        for ch in 0..VETKD_NUM_CHALLENGES {
            let p_acc: [VarF; 4] = core::array::from_fn(|i| local[COL_POLY_ACC_START + 4 * ch + i]);
            let b_acc: [VarF; 4] =
                core::array::from_fn(|i| local[COL_BLOCK_ACC_START + 4 * ch + i]);
            let g_acc: [VarF; 4] =
                core::array::from_fn(|i| local[COL_GRAND_SUM_START + 4 * ch + i]);

            let c_limbs: [[VarF; 4]; 4] = core::array::from_fn(|m| {
                let b = COL_LANES_START + m * QC_LANE_COLS;
                [local[b], local[b + 1], local[b + 2], local[b + 3]]
            });

            let a1: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_ALPHA1 + 4 * ch + i]));
            let a2: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_ALPHA2 + 4 * ch + i]));
            let a3: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_ALPHA3 + 4 * ch + i]));
            let a4: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_ALPHA4 + 4 * ch + i]));
            let gm: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_GAMMA + 4 * ch + i]));

            let mut p_sum = [VarF::ZERO; 7];
            // `S_COEFF`: `poly_acc * a^4 + c0 * a^3 + c1 * a^2 + c2 * a^1 + c3`
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &p_acc, &a4);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[0], &a3);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[1], &a2);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[2], &a1);
            for i in 0..4 {
                p_sum[i] += s_coeff * c_limbs[3][i];
            }
            // `S_POLY_FOLD`: `block_acc * gamma + poly_acc`
            add_mul_limbs13_expr(&mut p_sum, s_poly_fold, &b_acc, &gm);
            for i in 0..4 {
                p_sum[i] += s_poly_fold * p_acc[i];
            }
            // `S_STMT_W`: `grand_sum + weight[ch] * block_acc` (`weight[ch]` is in `c_limbs[ch]`)
            add_mul_limbs13_expr(&mut p_sum, s_stmt_w, &b_acc, &c_limbs[ch]);
            for i in 0..4 {
                p_sum[i] += s_stmt_w * g_acc[i];
            }

            let cbase = COL_CH_START + ch * QC_CH_COLS;
            enforce_qc_channel_constraints_split(
                folder,
                gate_ch,
                is_active,
                s_ch_prep,
                &local[cbase..cbase + QC_CH_COLS],
                &p_sum,
            );
        }

        // 4. First & last row boundaries.
        folder.assert_zero_first_base(local[COL_BLOCK_IDX]);
        for m in 0..8 {
            folder.assert_zero_first_base(local[COL_STMT_ACC_START + m]);
        }
        for k in 0..12 {
            folder.assert_zero_first_base(local[COL_GRAND_SUM_START + k]);
        }

        folder.assert_zero_last_base(is_active);
        folder.assert_zero_last_base(local[COL_BLOCK_IDX] - pis[PI_NUM_BLOCKS]);
        for m in 0..8 {
            folder.assert_zero_last_base(local[COL_STMT_ACC_START + m] - pis[PI_STMT_DIGEST + m]);
        }
        for k in 0..12 {
            folder.assert_zero_last_base(local[COL_GRAND_SUM_START + k] - pis[PI_TARGET_SUM + k]);
        }

        // 5. Transitions.
        let next_active = next[COL_IS_ACTIVE];
        let keep_active = VarF::ONE - s_blk_end - s_tail_pad;
        folder.assert_zero_tr_base(keep_active * (next_active - is_active));
        folder.assert_zero_tr_base(s_blk_end * next_active * (VarF::ONE - is_active));

        folder.assert_zero_tr_base(
            s_blk_end * (next[COL_BLOCK_IDX] - local[COL_BLOCK_IDX] - is_active),
        );
        folder.assert_zero_tr_base(
            (VarF::ONE - s_blk_end) * (next[COL_BLOCK_IDX] - local[COL_BLOCK_IDX]),
        );

        let update_stmt = is_active * (s_stmt_hdr + s_stmt_com + s_stmt_w);
        let keep_stmt = VarF::ONE - update_stmt;
        for m in 0..8 {
            folder.assert_zero_tr_base(
                update_stmt * (next[COL_STMT_ACC_START + m] - local[COL_P2_OUT_START + m]),
            );
            folder.assert_zero_tr_base(
                keep_stmt * (next[COL_STMT_ACC_START + m] - local[COL_STMT_ACC_START + m]),
            );
        }

        // Accumulator updates:
        for ch in 0..VETKD_NUM_CHALLENGES {
            let z_base = COL_CH_START + ch * QC_CH_COLS;
            for i in 0..4 {
                let z_i = local[z_base + i];
                let p_idx = COL_POLY_ACC_START + 4 * ch + i;
                let b_idx = COL_BLOCK_ACC_START + 4 * ch + i;
                let g_idx = COL_GRAND_SUM_START + 4 * ch + i;

                folder.assert_zero_tr_base(is_active * (s_share_hdr + s_poly_fold) * next[p_idx]);
                folder.assert_zero_tr_base(is_active * s_coeff * (next[p_idx] - z_i));

                folder.assert_zero_tr_base(is_active * s_share_hdr * next[b_idx]);
                folder.assert_zero_tr_base(is_active * s_poly_fold * (next[b_idx] - z_i));
                let hold_blk = is_active * (s_coeff + s_salt0 + s_salt1 + s_stmt_com);
                folder.assert_zero_tr_base(hold_blk * (next[b_idx] - local[b_idx]));

                folder.assert_zero_tr_base(gate_w * (next[g_idx] - z_i));
                folder.assert_zero_tr_base((VarF::ONE - gate_w) * (next[g_idx] - local[g_idx]));
            }
        }

        let next_prep = folder.prep_next;
        let next_is_coeff_or_salt =
            next_prep[PRE_COEFF] + next_prep[PRE_SALT0] + next_prep[PRE_SALT1];
        let next_is_fold = next_prep[PRE_POLY_FOLD];

        let emit_p2 = is_active * (s_share_hdr + s_coeff + s_salt0);
        let from_fold = is_active * s_poly_fold;
        for m in 0..8 {
            folder.assert_zero_tr_base(
                is_active * s_stmt_hdr * (next[COL_P2_IN_START + m] - local[COL_P2_IN_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                emit_p2
                    * next_is_coeff_or_salt
                    * (next[COL_P2_IN_START + m] - local[COL_P2_OUT_START + m] - next_26[m]),
            );
            folder.assert_zero_tr_base(
                emit_p2
                    * next_is_coeff_or_salt
                    * (next[COL_P2_IN_START + 8 + m] - local[COL_P2_OUT_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                is_active
                    * s_coeff
                    * next_is_fold
                    * (next[COL_P2_OUT_START + m] - local[COL_P2_OUT_START + m]),
            );
            folder.assert_zero_tr_base(
                is_active
                    * s_coeff
                    * next_is_fold
                    * (next[COL_P2_OUT_START + 8 + m] - local[COL_P2_OUT_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                from_fold
                    * next_is_coeff_or_salt
                    * (next[COL_P2_IN_START + m] - local[COL_P2_OUT_START + m] - next_26[m]),
            );
            folder.assert_zero_tr_base(
                from_fold
                    * next_is_coeff_or_salt
                    * (next[COL_P2_IN_START + 8 + m] - local[COL_P2_OUT_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                is_active * s_salt1 * (next[COL_P2_IN_START + 8 + m] - local[COL_P2_OUT_START + m]),
            );
        }

        // 6. LogUp fraction pin constraints (`44` fraction cols).
        let (lq, s_lane_act, s_ch_act) = build_vetkd_lane_queries(local, prep);
        let lq_flat: [VarF; 24] = core::array::from_fn(|idx| lq[idx / 6][idx % 6]);
        folder.enforce_range13_pairs(&lq_flat, 0, s_lane_act);

        let ch0_q = extract_qc_channel_queries_29(&local[COL_CH_START..COL_CH_START + QC_CH_COLS]);
        let ch1_q = extract_qc_channel_queries_29(
            &local[COL_CH_START + QC_CH_COLS..COL_CH_START + 2 * QC_CH_COLS],
        );
        let ch2_q = extract_qc_channel_queries_29(
            &local[COL_CH_START + 2 * QC_CH_COLS..COL_CH_START + 3 * QC_CH_COLS],
        );
        let all_ch: [VarF; 87] = core::array::from_fn(|idx| match idx / 29 {
            0 => ch0_q[idx],
            1 => ch1_q[idx - 29],
            _ => ch2_q[idx - 58],
        });
        folder.enforce_range13_triples(&all_ch, 12, s_ch_act);

        folder.enforce_range13_table_emissions(
            prep[PRE_TABLE_ACTIVE],
            &local[COL_TABLE_MULTS_START..COL_TABLE_MULTS_START + 4],
            &prep[PRE_TABLE_VAL_START..PRE_TABLE_VAL_START + 4],
            41,
        );

        let p2_sel = s_stmt_hdr
            + s_share_hdr
            + s_coeff
            + s_salt0
            + s_salt1
            + s_stmt_com
            + s_stmt_w;
        let p2_act = is_active * p2_sel;
        let p2_inp: [VarF; 16] = core::array::from_fn(|i| local[COL_P2_IN_START + i]);
        let p2_out: [VarF; 16] = core::array::from_fn(|i| local[COL_P2_OUT_START + i]);
        let alpha_ef = ExprEF::from(folder.bus_alpha);
        let d_p2 = poseidon2_16_denom(alpha_ef, folder.beta_powers, &p2_inp, &p2_out);
        folder.assert_zero(d_p2 * folder.perm_local[1 + 43] - p2_act);

        folder.enforce_logup_accumulator(VETKD_NUM_FRAC_COLS);
    }
}

fn generate_vetkd_koala_traces(
    witnesses: &[VetKdBlockWitness],
    alphas: [u64; VETKD_NUM_CHALLENGES],
    gammas: [u64; VETKD_NUM_CHALLENGES],
) -> Result<
    (
        ZeroizingFlatMatrix<Val>,
        ZeroizingFlatMatrix<Val>,
        [u64; VETKD_NUM_CHALLENGES],
        [Val; 8],
    ),
    String,
> {
    if witnesses.is_empty() {
        return Err("EMPTY_VETKD_WITNESS_BLOCKS".into());
    }
    for (idx, w) in witnesses.iter().enumerate() {
        if w.coeffs.len() != VETKD_COEFFS {
            return Err(format!("INVALID_VETKD_BLOCK_COEFF_LEN at {idx}"));
        }
        if w.coeffs.iter().any(|&c| c >= Q_VETKD) {
            return Err(format!("NON_CANONICAL_VETKD_BLOCK_COEFF at {idx}"));
        }
    }

    let num_blocks = witnesses.len();
    let total_rows = VetKdLinearAir::trace_height_for_blocks(num_blocks);
    let active_rows = num_blocks * VETKD_ROWS_PER_BLOCK;

    let a1_l: [[u32; 4]; 3] = core::array::from_fn(|i| split_qc_13(alphas[i]));
    let a2_l: [[u32; 4]; 3] = core::array::from_fn(|i| split_qc_13(mul_qc(alphas[i], alphas[i])));
    let a3_l: [[u32; 4]; 3] = core::array::from_fn(|i| {
        split_qc_13(mul_qc(mul_qc(alphas[i], alphas[i]), alphas[i]))
    });
    let a4_l: [[u32; 4]; 3] = core::array::from_fn(|i| {
        let a2 = mul_qc(alphas[i], alphas[i]);
        split_qc_13(mul_qc(a2, a2))
    });
    let gm_l: [[u32; 4]; 3] = core::array::from_fn(|i| split_qc_13(gammas[i]));

    let mut main_mat = ZeroizingFlatMatrix::<Val>::new_zeroed(total_rows, VETKD_TRACE_WIDTH);
    let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; num_blocks * 1286]);
    let hist: Vec<AtomicU32> = (0..RANGE_TABLE_SIZE).map(|_| AtomicU32::new(0)).collect();
    let hist_arr: &[AtomicU32; RANGE_TABLE_SIZE] = hist.as_slice().try_into().unwrap();

    let perm = default_koalabear_poseidon2_16();
    let mut stmt_cur = [Val::ZERO; 8];
    let mut grand_cur = [0u64; 3];

    for (b_idx, w) in witnesses.iter().enumerate() {
        let blk_slice = &mut main_mat.as_mut_slice()
            [b_idx * VETKD_ROWS_PER_BLOCK * VETKD_TRACE_WIDTH..(b_idx + 1) * VETKD_ROWS_PER_BLOCK * VETKD_TRACE_WIDTH];
        let p2_blk = &mut p2_inputs[b_idx * 1286..(b_idx + 1) * 1286];
        let mut p2_cursor = 0usize;
        let b_val = Val::from_usize(b_idx);
        let grand_limbs = qc_triple_to_limbs13(grand_cur);

        for r in 0..VETKD_ROWS_PER_BLOCK {
            let row = &mut blk_slice[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[COL_BLOCK_IDX] = b_val;
            row[COL_IS_ACTIVE] = Val::ONE;
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12].copy_from_slice(&grand_limbs);
        }

        // Step 0: `PRE_STMT_HDR`
        {
            let row = &mut blk_slice[0..VETKD_TRACE_WIDTH];
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
            let mut st = [Val::ZERO; 16];
            st[0..8].copy_from_slice(&stmt_cur);
            st[8..16].copy_from_slice(&w.meta.header);
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&st);
            p2_blk[p2_cursor] = st;
            p2_cursor += 1;
            perm.permute_mut(&mut st);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&st);
            stmt_cur.copy_from_slice(&st[0..8]);
        }
        for r in 1..=1304 {
            let row = &mut blk_slice[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
        }

        // Step 1: `PRE_SHARE_HDR`
        let mut share_sponge = [Val::ZERO; 16];
        share_sponge[0..8].copy_from_slice(&w.meta.header);
        {
            let row = &mut blk_slice[VETKD_TRACE_WIDTH..2 * VETKD_TRACE_WIDTH];
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
            p2_blk[p2_cursor] = share_sponge;
            p2_cursor += 1;
            perm.permute_mut(&mut share_sponge);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);
        }

        // Steps 2..1302: 20 polys x (64 `PRE_COEFF` + 1 `PRE_POLY_FOLD`).
        let mut block_acc = [0u64; 3];
        let mut row_cursor = 2usize;
        for poly_idx in 0..std::hint::black_box(VETKD_NUM_POLYS) {
            let mut poly_acc = [0u64; 3];
            for sub in 0..SUB_STEPS_PER_POLY {
                let row = &mut blk_slice
                    [row_cursor * VETKD_TRACE_WIDTH..(row_cursor + 1) * VETKD_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(poly_acc));
                row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(block_acc));

                let c_off = poly_idx * 256 + sub * 4;
                let mut c_l = [[0u32; 4]; 4];
                for m in 0..4 {
                    let cv = w.coeffs[c_off + m];
                    let b = COL_LANES_START + m * QC_LANE_COLS;
                    c_l[m] = fill_qc_lane_canonical(&mut row[b..b + QC_LANE_COLS], cv, hist_arr)?;
                    let (lo26, hi26) = split_qc_26(cv);
                    share_sponge[2 * m] += Val::new(lo26 as u32);
                    share_sponge[2 * m + 1] += Val::new(hi26 as u32);
                }
                row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
                p2_blk[p2_cursor] = share_sponge;
                p2_cursor += 1;
                perm.permute_mut(&mut share_sponge);
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);

                for ch in 0..3 {
                    let pa_l = split_qc_13(poly_acc[ch]);
                    let mut p_sum = [0u64; 7];
                    add_mul_limbs13_u64(&mut p_sum, &pa_l, &a4_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[0], &a3_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[1], &a2_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[2], &a1_l[ch]);
                    for i in 0..4 {
                        p_sum[i] += c_l[3][i] as u64;
                    }
                    let cbase = COL_CH_START + ch * QC_CH_COLS;
                    poly_acc[ch] = fill_qc_reduction_24(
                        &mut row[cbase..cbase + QC_CH_COLS],
                        &p_sum,
                        hist_arr,
                    );
                }
                row_cursor += 1;
            }

            // `PRE_POLY_FOLD`
            {
                let row = &mut blk_slice
                    [row_cursor * VETKD_TRACE_WIDTH..(row_cursor + 1) * VETKD_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(poly_acc));
                row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(block_acc));
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);

                for ch in 0..3 {
                    let ba_l = split_qc_13(block_acc[ch]);
                    let pa_l = split_qc_13(poly_acc[ch]);
                    let mut p_sum = [0u64; 7];
                    add_mul_limbs13_u64(&mut p_sum, &ba_l, &gm_l[ch]);
                    for i in 0..4 {
                        p_sum[i] += pa_l[i] as u64;
                    }
                    let cbase = COL_CH_START + ch * QC_CH_COLS;
                    block_acc[ch] = fill_qc_reduction_24(
                        &mut row[cbase..cbase + QC_CH_COLS],
                        &p_sum,
                        hist_arr,
                    );
                }
                row_cursor += 1;
            }
        }
        debug_assert_eq!(row_cursor, 1302);

        for r in 1302..=1305 {
            let row = &mut blk_slice[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(block_acc));
        }

        // Steps 1302 & 1303: `PRE_SALT0`, `PRE_SALT1`
        let salt_u16 = salt_bytes_to_u16_limbs(&w.salt);
        for s_half in 0..2 {
            let r = 1302 + s_half;
            let row = &mut blk_slice[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            for m in 0..4 {
                let wa = salt_u16[s_half * 8 + 2 * m].as_canonical_u32() as u16;
                let wb = salt_u16[s_half * 8 + 2 * m + 1].as_canonical_u32() as u16;
                let b = COL_LANES_START + m * QC_LANE_COLS;
                fill_qc_lane_u16_pair(&mut row[b..b + QC_LANE_COLS], wa, wb, hist_arr);
                share_sponge[2 * m] += salt_u16[s_half * 8 + 2 * m];
                share_sponge[2 * m + 1] += salt_u16[s_half * 8 + 2 * m + 1];
            }
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
            p2_blk[p2_cursor] = share_sponge;
            p2_cursor += 1;
            perm.permute_mut(&mut share_sponge);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);
        }

        let computed_com: [Val; 8] = share_sponge[0..8].try_into().unwrap();
        if computed_com != w.meta.commitment {
            return Err(format!("VETKD_SHARE_COMMITMENT_MISMATCH_AT_BLOCK_{b_idx}"));
        }

        // Step 1304: `PRE_STMT_COM`
        {
            let row = &mut blk_slice[1304 * VETKD_TRACE_WIDTH..1305 * VETKD_TRACE_WIDTH];
            let mut st = [Val::ZERO; 16];
            st[0..8].copy_from_slice(&stmt_cur);
            st[8..16].copy_from_slice(&computed_com);
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&st);
            p2_blk[p2_cursor] = st;
            p2_cursor += 1;
            perm.permute_mut(&mut st);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&st);
            stmt_cur.copy_from_slice(&st[0..8]);
        }

        // Step 1305: `PRE_STMT_W`
        {
            let row = &mut blk_slice[1305 * VETKD_TRACE_WIDTH..1306 * VETKD_TRACE_WIDTH];
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
            let mut w_vals = [0u64; 3];
            for ch in 0..3 {
                let lo = w.meta.weight[2 * ch].as_canonical_u32() as u64;
                let hi = w.meta.weight[2 * ch + 1].as_canonical_u32() as u64;
                w_vals[ch] = lo | (hi << 26);
                let b = COL_LANES_START + ch * QC_LANE_COLS;
                fill_qc_lane_canonical(&mut row[b..b + QC_LANE_COLS], w_vals[ch], hist_arr)?;
            }
            let b3 = COL_LANES_START + 3 * QC_LANE_COLS;
            fill_qc_lane_canonical(&mut row[b3..b3 + QC_LANE_COLS], 0, hist_arr)?;

            let mut st = [Val::ZERO; 16];
            st[0..8].copy_from_slice(&stmt_cur);
            st[8..14].copy_from_slice(&w.meta.weight);
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&st);
            p2_blk[p2_cursor] = st;
            p2_cursor += 1;
            perm.permute_mut(&mut st);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&st);
            stmt_cur.copy_from_slice(&st[0..8]);

            for ch in 0..3 {
                let ba_l = split_qc_13(block_acc[ch]);
                let wl = split_qc_13(w_vals[ch]);
                let ga_l = split_qc_13(grand_cur[ch]);
                let mut p_sum = [0u64; 7];
                add_mul_limbs13_u64(&mut p_sum, &ba_l, &wl);
                for i in 0..4 {
                    p_sum[i] += ga_l[i] as u64;
                }
                let cbase = COL_CH_START + ch * QC_CH_COLS;
                grand_cur[ch] = fill_qc_reduction_24(
                    &mut row[cbase..cbase + QC_CH_COLS],
                    &p_sum,
                    hist_arr,
                );
            }
        }
        debug_assert_eq!(p2_cursor, 1286);

        // Step 1306: `PRE_BLK_END`
        {
            let row = &mut blk_slice[1306 * VETKD_TRACE_WIDTH..1307 * VETKD_TRACE_WIDTH];
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(grand_cur));
        }
        wipe(&mut share_sponge);
    }

    let final_nb = Val::from_usize(num_blocks);
    let final_grand_l = qc_triple_to_limbs13(grand_cur);
    main_mat.as_mut_slice()[active_rows * VETKD_TRACE_WIDTH..]
        .par_chunks_exact_mut(VETKD_TRACE_WIDTH)
        .for_each(|row| {
            row[COL_BLOCK_IDX] = final_nb;
            row[COL_IS_ACTIVE] = Val::ZERO;
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12].copy_from_slice(&final_grand_l);
        });

    {
        let main_slice = main_mat.as_mut_slice();
        for r in 0..RANGE_TABLE_ACTIVE_ROWS {
            let row = &mut main_slice[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            for t in 0..RANGE_TABLE_LANES {
                let count = hist_arr[r * RANGE_TABLE_LANES + t].load(Ordering::Relaxed);
                row[COL_TABLE_MULTS_START + t] = Val::new(count);
            }
        }
    }

    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs);
    Ok((main_mat, p2_mat, grand_cur, stmt_cur))
}

pub fn prove_vetkd_linear_relation_with_id(
    air_id: u8,
    witnesses: &[VetKdBlockWitness],
    statement: &VetKdPublicStatement,
) -> Result<Vec<u8>, String> {
    if witnesses.len() != statement.num_blocks {
        return Err("VETKD_WITNESS_BLOCK_COUNT_MISMATCH".into());
    }
    let public_values = statement.to_public_values();
    let (main_mat, p2_mat, grand_sum, stmt_digest) =
        generate_vetkd_koala_traces(witnesses, statement.alphas, statement.gammas)?;
    if stmt_digest != statement.stmt_digest {
        return Err("VETKD_STMT_DIGEST_MISMATCH".into());
    }
    if grand_sum != statement.target_grand_sum {
        return Err("VETKD_LINEAR_RELATION_UNSATISFIED".into());
    }

    let air_main = VetKdLinearAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &public_values),
        (&air_p2, p2_mat, &[]),
    ];
    prove_logup_stark(air_id, instances, &public_values)
}

pub fn prove_vetkd_linear_relation_with_id_johnson(
    air_id: u8,
    witnesses: &[VetKdBlockWitness],
    statement: &VetKdPublicStatement,
) -> Result<Vec<u8>, String> {
    if witnesses.len() != statement.num_blocks {
        return Err("VETKD_WITNESS_BLOCK_COUNT_MISMATCH".into());
    }
    let public_values = statement.to_public_values();
    let (main_mat, p2_mat, grand_sum, stmt_digest) =
        generate_vetkd_koala_traces(witnesses, statement.alphas, statement.gammas)?;
    if stmt_digest != statement.stmt_digest {
        return Err("VETKD_STMT_DIGEST_MISMATCH".into());
    }
    if grand_sum != statement.target_grand_sum {
        return Err("VETKD_LINEAR_RELATION_UNSATISFIED".into());
    }

    let air_main = VetKdLinearAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &public_values),
        (&air_p2, p2_mat, &[]),
    ];
    prove_logup_stark_with_config(prover_johnson_stark_config(), air_id, instances, &public_values)
}

pub fn verify_vetkd_linear_relation_with_id(
    expected_air_id: u8,
    proof_bytes: &[u8],
    statement: &VetKdPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_VETKD_STATEMENT".into());
    }
    let public_values = statement.to_public_values();
    let h_main = VetKdLinearAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = VetKdLinearAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = VetKdLinearAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    verify_logup_stark(expected_air_id, &instances, &public_values, proof_bytes)
}

pub fn verify_vetkd_linear_relation_with_id_johnson(
    expected_air_id: u8,
    proof_bytes: &[u8],
    statement: &VetKdPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_VETKD_STATEMENT".into());
    }
    let public_values = statement.to_public_values();
    let h_main = VetKdLinearAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = VetKdLinearAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = VetKdLinearAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    verify_logup_stark_with_config(
        verifier_johnson_stark_config(),
        expected_air_id,
        &instances,
        &public_values,
        proof_bytes,
    )
}

pub fn prove_vetkd_linear_relation(
    witnesses: &[VetKdBlockWitness],
    statement: &VetKdPublicStatement,
) -> Result<Vec<u8>, String> {
    prove_vetkd_linear_relation_with_id(AIR_ID_RESHARE_DEAL, witnesses, statement)
}

pub fn verify_vetkd_linear_relation(
    proof_bytes: &[u8],
    statement: &VetKdPublicStatement,
) -> Result<(), String> {
    verify_vetkd_linear_relation_with_id(AIR_ID_RESHARE_DEAL, proof_bytes, statement)
}
