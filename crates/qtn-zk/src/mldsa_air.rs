//! Plonky3 Zero-Knowledge STARK AIR (`MlDsaKoalaAir`) for FIPS 204 `ML-DSA-65`
//! (`q = 8,380,417`, `L = 5` polynomials = `1,280` coeffs/share) over 31-bit `KoalaBear` +
//! quintic extension (`Challenge`, `p^5 ≈ 2^154.94`) + LogUp (`Range13` + `Poseidon2Perm16` Bus).
//!
//! Block & trace geometry (`QTN-REFACTOR-TSS-V3` §3.2):
//! - **Main trace width**: **`118` columns** (`MLDSA_TRACE_WIDTH = 118`).
//! - **Rows per block**: **`168` rows** (`MLDSA_ROWS_PER_BLOCK = 168`, Rate-8 absorption:
//!   `DkgBind` `7` blocks -> `2,048` rows; `NonceBind` `22..=24` blocks -> `4,096` rows;
//!   `SignAndShare (B=2)` `31..=37` blocks -> `8,192` rows).
//! - **Max constraint degree**: **`4`** (`log_quotient_chunks = 2` -> `8` ZK quotient chunks).

use crate::field_ext::{Fq6, FQ6_NONRESIDUE};
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    classify_logup_stark_mismatch_with_config, decompose_u26_bounded, extract_packed_challenge,
    finalize_perm_prefix_sums, pack_matrix_rows_wrap, poseidon2_16_denom, prove_logup_stark_v3,
    prove_logup_stark_v3_with_config, verify_logup_stark_v3,
    verify_logup_stark_v3_with_config, verify_logup_stark_with_config, write_ext_to_base,
    LogUpAirInstance, LogUpConstraintFolder, PackedChallenge, PackedVal, Poseidon2KoalaSubAir,
    RANGE_MASK, RANGE_TABLE_ACTIVE_ROWS, RANGE_TABLE_LANES, RANGE_TABLE_SIZE,
};
use crate::poseidon::{
    compress_koala16, salt_bytes_to_u16_limbs, StatementBlockMeta, MLDSA_COEFFS, MLDSA_NUM_POLYS,
    P2_RATE, P2_WIDTH, Q_MLDSA,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{
    prover_johnson_stark_config, verifier_johnson_stark_config, Challenge, QtnStarkConfig, Val,
    ZkStarkProofV3, AIR_ID_SIGN_AND_SHARE,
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

// ============================================================================
// Preprocessed Trace Layout (`17` static columns, cached once per `log_degree`)
// ============================================================================

const PRE_STMT_HDR: usize = 0; // step == 0
const PRE_SHARE_HDR: usize = 1; // step == 1
const PRE_COEFF_ZERO: usize = 2; // step == 2 (poly 0, sub 0 -> acc_in = 0)
const PRE_COEFF_BRIDGE: usize = 3; // step in {34, 66, 98, 130} (poly 1..4, sub 0 -> mul by gamma * a^-248)
const PRE_COEFF_CONT: usize = 4; // all other coeff steps in 2..=161 (sub 1..31 -> mul by a^8)
const PRE_SALT0: usize = 5; // step == 162
const PRE_SALT1: usize = 6; // step == 163
const PRE_STMT_COM: usize = 7; // step == 164
const PRE_STMT_W: usize = 8; // step == 165
const PRE_BLK_NOP: usize = 9; // step == 166 (canonical `< q` check on updated `grand_sum`)
const PRE_BLK_END: usize = 10; // step == 167 (block counter increment & monotone `is_active` boundary)
const PRE_TAIL_PAD: usize = 11; // rows >= (H / 168) * 168
const PRE_TABLE_ACTIVE: usize = 12; // 1 on rows 0..2048, 0 thereafter
const PRE_TABLE_VAL_START: usize = 13; // 4 columns: `4*r + 0..4` covering `0..8191`
pub const MLDSA_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE_TABLE_LANES; // 17

// ============================================================================
// Main Trace Layout (`118` columns exact, `168` rows per block)
// ============================================================================

const COL_P2_IN_START: usize = 0; // 16 cols (0..16)
const COL_P2_OUT_START: usize = 16; // 16 cols (16..32)
const COL_STMT_ACC_START: usize = 32; // 8 cols (32..40)
const COL_BLOCK_IDX: usize = 40; // 1 col
const COL_IS_ACTIVE: usize = 41; // 1 col
const COL_POLY_ACC_START: usize = 42; // 6 cols (42..48)
const COL_GRAND_SUM_START: usize = 48; // 6 cols (48..54)
const COL_MUL_HI_START: usize = 54; // 6 cols (54..60)

// 8 absorbed coefficient / salt / weight lanes x 3 cols (`u0, u1, d1`) = 24 cols (60..84).
const LANE_STRIDE: usize = 3;
const COL_LANES_START: usize = 60; // 24 cols (60..84)

// 6 F_{q^6} modular reduction lanes x 5 cols (`k0, k1, k2, c0_hi, c1_hi`) = 30 cols (84..114).
const FQ6_RED_STRIDE: usize = 5;
const COL_FQ6_RED_START: usize = 84; // 30 cols (84..114)

// 4 Range13 multiplicity columns (`m_table[0..4]`) = 4 cols (114..118).
const COL_TABLE_MULTS_START: usize = 114; // 4 cols (114..118)

/// Exact main-trace width of [`MlDsaKoalaAir`] (`118` columns).
pub const MLDSA_TRACE_WIDTH: usize = COL_TABLE_MULTS_START + RANGE_TABLE_LANES;
const _: () = assert!(MLDSA_TRACE_WIDTH == 118);

/// Rate-8 coefficient rows per 256-coeff polynomial (`256 / 8 = 32`).
const SUB_STEPS_PER_POLY: usize = 256 / P2_RATE;
/// Exact rows consumed by one block (`2 + 5 * 32 + 6 = 168`).
pub const MLDSA_ROWS_PER_BLOCK: usize = 2 + MLDSA_NUM_POLYS * SUB_STEPS_PER_POLY + 6;
const _: () = assert!(MLDSA_ROWS_PER_BLOCK == 168);

// Exact carry & quotient range shifts in radix `4096 = 2^12`.
const CARRY0_BIAS: i64 = 180_000;
const CARRY0_HI_SHIFT: u32 = 8191 - 45; // `c0_hi ∈ [0, 45]` -> `c0_hi + 8146 ∈ [0, 8191]`
const CARRY1_BIAS: i64 = 185_000;
const CARRY1_HI_SHIFT: u32 = 8191 - 46; // `c1_hi ∈ [0, 46]` -> `c1_hi + 8145 ∈ [0, 8191]`
const K2_HI_SHIFT: u32 = 8191 - 5; // `k2 ∈ [0, 5]` -> `k2 + 8186 ∈ [0, 8191]`
const U1_MOD_Q_SHIFT: u32 = 8191 - 1023; // `7168`: `u1 ∈ [0, 1023]` -> `u1 + 7168 ∈ [0, 8191]`

// LogUp permutation extension columns (`1` acc + `48` fraction cols = `49`).
// Breakdown of fraction cols (`1..=48`), strictly capping numerator degree at `<= 8H - 4 < 8H`:
// - `0..11`  (`11` cols): 32 degree-1 lane Range13 queries (`10` triples + `1` pair)
// - `11..17` (`6` cols):  18 degree-1 mul_operand Range13 queries (`6` triples: `mul_lo, mul_hi, mul_hi + 7168`)
// - `17..33` (`16` cols): 48 degree-1 F_{q^6} reduction limb Range13 queries (`16` triples)
// - `33..45` (`12` cols): 12 degree-2 F_{q^6} carry-lo Range13 queries (`12` singles: `c0_lo, c1_lo` x 6)
// - `45..47` (`2` cols):   4 Range13 table emission pairs (`2` pairs)
// - `47`     (`1` col):    1 Poseidon2-16 Bus query (`1` single)
const NUM_QUERY_FRAC_COLS: usize = 45;
const NUM_FRAC_COLS: usize = 48;
const MLDSA_PERM_EXT_WIDTH: usize = 1 + NUM_FRAC_COLS;

// Public value layout (`129` `KoalaBear` elements):
// - `0`: `num_blocks` (`1`)
// - `1..9`: `stmt_digest[0..8]` (`8`)
// - `9..15`: `target_grand_sum[0..6]` (`6`)
// - `15..123`: centered radix-4096 `(y_c, y_1)` pairs (`2 * 6 = 12` elems each) for:
//   `a^1, a^2, a^3, a^4, a^5, a^6, a^7, a^8, beta_bridge = gamma * a^-248` (`9 * 12 = 108` elems)
// - `123..129`: raw `gamma[0..6]` (`6` elems, bound into `public_values_digest`)
const PI_NUM_BLOCKS: usize = 0;
const PI_STMT_DIGEST: usize = 1; // 8
const PI_TARGET_SUM: usize = 9; // 6
const PI_POWERS_SPLIT: usize = 15; // 9 * 12 = 108 (indices 0..7 = a^1..a^8, index 8 = beta_bridge)
pub const MLDSA_NUM_PUBLIC_VALUES: usize = 129;

/// Splits a canonical `v ∈ [0, Q_MLDSA)` into radix-4096 `(y_c, y_1)` matching the in-circuit
/// `(u0 - 4096) + 4096 * (2 * u1 + 1)` representation.
#[inline]
fn split_fq_radix4096(v: u64) -> (i64, i64) {
    let u0 = (v & RANGE_MASK) as i64;
    let u1 = (v >> 13) as i64;
    (u0 - 4096, 2 * u1 + 1)
}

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

/// Private witness data for one block inside [`MlDsaKoalaAir`].
pub struct MlDsaBlockWitness {
    pub meta: StatementBlockMeta,
    pub coeffs: Vec<u64>,
    pub salt: [u8; 32],
}

impl Drop for MlDsaBlockWitness {
    fn drop(&mut self) {
        self.coeffs.zeroize();
        self.salt.zeroize();
    }
}

/// Public statement inputs verified by [`MlDsaKoalaAir`].
#[derive(Clone, Debug)]
pub struct MlDsaPublicStatement {
    pub num_blocks: usize,
    pub stmt_digest: [Val; 8],
    pub target_grand_sum: Fq6,
    pub alpha: Fq6,
    pub gamma: Fq6,
}

impl MlDsaPublicStatement {
    pub fn to_public_values(&self) -> Result<Vec<Val>, String> {
        let a_inv = self.alpha.inv()?;
        let a_inv_248 = a_inv.pow(248);
        let beta_bridge = self.gamma.mul(a_inv_248);

        let mut powers = [Fq6::ZERO; 9];
        let mut cur = self.alpha;
        for p in powers[..8].iter_mut() {
            *p = cur;
            cur = cur.mul(self.alpha);
        }
        powers[8] = beta_bridge;

        let mut pi = Vec::with_capacity(MLDSA_NUM_PUBLIC_VALUES);
        pi.push(Val::from_usize(self.num_blocks));
        pi.extend_from_slice(&self.stmt_digest);
        pi.extend_from_slice(&self.target_grand_sum.to_koalabear());
        for p in &powers {
            for k in 0..6 {
                let (yc, y1) = split_fq_radix4096(p.0[k]);
                pi.push(i64_to_koala(yc));
                pi.push(i64_to_koala(y1));
            }
        }
        pi.extend_from_slice(&self.gamma.to_koalabear());
        debug_assert_eq!(pi.len(), MLDSA_NUM_PUBLIC_VALUES);
        Ok(pi)
    }
}

/// `118`-column x `168`-row/block KoalaBear + LogUp STARK AIR for FIPS 204 `ML-DSA-65`.
#[derive(Clone, Default)]
pub struct MlDsaKoalaAir;

impl MlDsaKoalaAir {
    pub const fn new() -> Self {
        Self
    }

    /// Computes the padded power-of-two main-trace height (`>= 2,048` so the 4-lane $2^{13} = 8,192$
    /// preprocessed range table always fits in full).
    pub fn trace_height_for_blocks(num_blocks: usize) -> usize {
        (num_blocks * MLDSA_ROWS_PER_BLOCK + 1)
            .next_power_of_two()
            .max(RANGE_TABLE_ACTIVE_ROWS)
    }

    /// Computes the padded power-of-two height of [`Poseidon2KoalaSubAir`] for `num_blocks`
    /// (`165` Poseidon2-16 permutations per block: `1` stmt_hdr + `1` share_hdr + `160` coeffs +
    /// `2` salts + `1` stmt_com + `1` stmt_w = `166` permutations/block).
    pub fn p2_trace_height_for_blocks(num_blocks: usize) -> usize {
        (num_blocks * 166).next_power_of_two().max(256)
    }
}

#[inline(never)]
fn fq6_mul_ring<T: Copy + Algebra<Val>>(a: &[T; 6], b: &[T; 6]) -> [T; 6] {
    let w = Val::new(FQ6_NONRESIDUE as u32);
    core::array::from_fn(|k| {
        let mut acc = T::ZERO;
        for i in 0..6 {
            for j in 0..6 {
                if i + j == k {
                    acc += a[i] * b[j];
                } else if i + j == k + 6 {
                    acc += a[i] * b[j] * w;
                }
            }
        }
        acc
    })
}

#[inline]
fn fq6_mul_i64(a: &[i64; 6], b: &[i64; 6]) -> [i64; 6] {
    let w = FQ6_NONRESIDUE as i64;
    let mut out = [0i64; 6];
    for i in 0..6 {
        for j in 0..6 {
            let p = a[i] * b[j];
            if i + j < 6 {
                out[i + j] += p;
            } else {
                out[i + j - 6] += w * p;
            }
        }
    }
    out
}

/// Evaluates the 92 scalar `Range13` query values on one row in deterministic order:
/// - `0..32`: 8 lanes `(u0, u1, d0, d1)` (active under `s_lane`)
/// - `32..50`: 6 `mul` coords `(mul_lo, mul_hi, mul_hi + 7168)` (active under `s_mul_chk`)
/// - `50..110`: 6 `F_{q^6}` reduction lanes x 10 `(k0, k1, k2, k2+8186, c0_lo, c0_hi, c0_hi+8146, c1_lo, c1_hi, c1_hi+8145)` (active under `s_fq6`)
/// Plus returns the corresponding row activation flags `(s_lane, s_mul_chk, s_fq6)`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn build_row_range_queries<VarF>(
    local: &[VarF],
    next: &[VarF],
    prep: &[VarF],
    pis: &[Val],
) -> ([VarF; 110], VarF, VarF, VarF)
where
    VarF: Copy + Algebra<Val>,
{
    let is_active = local[COL_IS_ACTIVE];
    let s_coeff_zero = prep[PRE_COEFF_ZERO];
    let s_coeff_bridge = prep[PRE_COEFF_BRIDGE];
    let s_coeff_cont = prep[PRE_COEFF_CONT];
    let s_coeff = s_coeff_zero + s_coeff_bridge + s_coeff_cont;
    let s_salt0 = prep[PRE_SALT0];
    let s_salt = s_salt0 + prep[PRE_SALT1];
    let s_stmt_w = prep[PRE_STMT_W];
    let s_blk_nop = prep[PRE_BLK_NOP];

    let s_lane = is_active * (s_coeff + s_salt + s_stmt_w);
    let s_mul_chk = is_active * (s_coeff_bridge + s_coeff_cont + s_salt0 + s_stmt_w + s_blk_nop);
    let s_fq6 = is_active * (s_coeff + s_stmt_w);

    let c8192 = Val::new(8192);
    let c4096 = Val::new(4096);
    let inv_4096 = Val::new(4096).inverse();
    let q_minus_1 = Val::new((Q_MLDSA - 1) as u32);
    let u16_max = Val::new(65535);

    let mut queries = [VarF::ZERO; 110];

    // 1. 8 lanes (`0..32`).
    let mut lane_c = [VarF::ZERO; 8];
    let mut lane_tilde1 = [VarF::ZERO; 8];
    for m in 0..8 {
        let base = COL_LANES_START + m * LANE_STRIDE;
        let u0 = local[base];
        let u1 = local[base + 1];
        let d1 = local[base + 2];
        let full = u0 + u1 * c8192;
        let b_bound = if m < 6 {
            (s_coeff + s_stmt_w) * q_minus_1 + s_salt * u16_max
        } else {
            s_coeff * q_minus_1 + s_salt * u16_max
        };
        let d0 = (b_bound - full) - d1 * c8192;
        queries[4 * m] = u0;
        queries[4 * m + 1] = u1;
        queries[4 * m + 2] = d0;
        queries[4 * m + 3] = d1;

        lane_c[m] = u0 - c4096;
        lane_tilde1[m] = u1 + u1 + Val::ONE;
    }

    // 2. 6 `mul` operand coordinates (`32..50`), degree-1 in `main` (`poly_acc == grand_sum` is
    // constrained on `PRE_BLK_NOP`, and `y_c == y_1 == 0` on `PRE_COEFF_ZERO`).
    let mut x_c = [VarF::ZERO; 6];
    let mut x_tilde1 = [VarF::ZERO; 6];
    for k in 0..6 {
        let operand = local[COL_POLY_ACC_START + k];
        let m_hi = local[COL_MUL_HI_START + k];
        let m_lo = operand - m_hi * c8192;
        queries[32 + 3 * k] = m_lo;
        queries[32 + 3 * k + 1] = m_hi;
        queries[32 + 3 * k + 2] = m_hi + Val::new(U1_MOD_Q_SHIFT);

        x_c[k] = m_lo - c4096;
        x_tilde1[k] = m_hi + m_hi + Val::ONE;
    }

    // 3. 6 `F_{q^6}` exact radix-4096 modular reductions (`50..98` degree-1 limbs, `98..110` degree-2 carry_lo).
    // Select `Y` (`a^8` on `s_coeff_cont`, `beta_bridge` on `s_coeff_bridge`, `W` on `s_stmt_w`, `0` on `s_coeff_zero`).
    let mut y_c = [VarF::ZERO; 6];
    let mut y_1 = [VarF::ZERO; 6];
    for k in 0..6 {
        let a8_yc = pis[PI_POWERS_SPLIT + 7 * 12 + 2 * k];
        let a8_y1 = pis[PI_POWERS_SPLIT + 7 * 12 + 2 * k + 1];
        let br_yc = pis[PI_POWERS_SPLIT + 8 * 12 + 2 * k];
        let br_y1 = pis[PI_POWERS_SPLIT + 8 * 12 + 2 * k + 1];
        y_c[k] = s_coeff_cont * a8_yc + s_coeff_bridge * br_yc + s_stmt_w * lane_c[k];
        y_1[k] = s_coeff_cont * a8_y1 + s_coeff_bridge * br_y1 + s_stmt_w * lane_tilde1[k];
    }

    let p0 = fq6_mul_ring(&x_c, &y_c);
    let p1_a = fq6_mul_ring(&x_c, &y_1);
    let p1_b = fq6_mul_ring(&x_tilde1, &y_c);
    let p2 = fq6_mul_ring(&x_tilde1, &y_1);

    let c2046 = Val::new(2046);
    let bias0 = Val::new(CARRY0_BIAS as u32);
    let bias1 = Val::new(CARRY1_BIAS as u32);

    for k in 0..6 {
        let mut lin0 = p0[k];
        let mut lin1 = p1_a[k] + p1_b[k];
        let _ = p2[k];

        for m in 0..7 {
            let pow_idx = 6 - m;
            let ayc = pis[PI_POWERS_SPLIT + pow_idx * 12 + 2 * k];
            let ay1 = pis[PI_POWERS_SPLIT + pow_idx * 12 + 2 * k + 1];
            lin0 += s_coeff * lane_c[m] * ayc;
            lin1 += s_coeff * (lane_c[m] * ay1 + lane_tilde1[m] * ayc);
        }
        if k == 0 {
            lin0 += s_coeff * lane_c[7];
            lin1 += s_coeff * lane_tilde1[7];
        }
        lin0 += s_stmt_w * local[COL_GRAND_SUM_START + k];

        // Reduced output `out[k]` is `next.poly_acc[k]` on both `s_coeff` (`next = step 3..=162`)
        // and `s_stmt_w` (`next = step 166`, where `poly_acc == grand_sum` is pinned).
        let out_val = next[COL_POLY_ACC_START + k];
        let out_hi = next[COL_MUL_HI_START + k];
        let out_lo = out_val - out_hi * c8192;
        let out_c = out_lo - c4096;
        let out_tilde1 = out_hi + out_hi + Val::ONE;

        let rbase = COL_FQ6_RED_START + k * FQ6_RED_STRIDE;
        let k0 = local[rbase];
        let k1 = local[rbase + 1];
        let k2 = local[rbase + 2];
        let c0_hi = local[rbase + 3];
        let c1_hi = local[rbase + 4];

        let q_r0 = k0;
        let q_r1 = k1 + k1;

        let r0 = q_r0 + out_c;
        let r1 = q_r0 * c2046 + q_r1 + out_tilde1;

        let c0_expr = (lin0 - r0) * inv_4096;
        let c1_expr = (lin1 + c0_expr - r1) * inv_4096;

        let c0_lo = (c0_expr + bias0) - c0_hi * c8192;
        let c1_lo = (c1_expr + bias1) - c1_hi * c8192;

        // `50..98`: 48 degree-1 queries (`8` per coordinate `k`).
        let qbase = 50 + 8 * k;
        queries[qbase] = k0;
        queries[qbase + 1] = k1;
        queries[qbase + 2] = k2;
        queries[qbase + 3] = k2 + Val::new(K2_HI_SHIFT);
        queries[qbase + 4] = c0_hi;
        queries[qbase + 5] = c0_hi + Val::new(CARRY0_HI_SHIFT);
        queries[qbase + 6] = c1_hi;
        queries[qbase + 7] = c1_hi + Val::new(CARRY1_HI_SHIFT);

        // `98..110`: 12 degree-2 carry-low queries (`2` per coordinate `k`, each given its own
        // single-fraction column so `denom * f_col` has numerator degree `<= 7H - 4 < 8H`).
        queries[98 + 2 * k] = c0_lo;
        queries[98 + 2 * k + 1] = c1_lo;
    }

    (queries, s_lane, s_mul_chk, s_fq6)
}

/// Evaluates the 6 top radix-$4096^2$ exact balance equations `s_fq6 * (L_2 + C1_expr - R_2) == 0`.
#[inline(never)]
fn enforce_fq6_top_limb_balance<VarF, ExprEF>(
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
    let s_coeff_zero = prep[PRE_COEFF_ZERO];
    let s_coeff_bridge = prep[PRE_COEFF_BRIDGE];
    let s_coeff_cont = prep[PRE_COEFF_CONT];
    let s_coeff = s_coeff_zero + s_coeff_bridge + s_coeff_cont;
    let s_stmt_w = prep[PRE_STMT_W];
    let s_blk_nop = prep[PRE_BLK_NOP];
    let s_red_prep = s_coeff + s_stmt_w;

    let c8192 = Val::new(8192);
    let c4096 = Val::new(4096);
    let inv_4096 = Val::new(4096).inverse();
    let c2046 = Val::new(2046);

    let mut lane_c = [VarF::ZERO; 8];
    let mut lane_tilde1 = [VarF::ZERO; 8];
    for m in 0..8 {
        let base = COL_LANES_START + m * LANE_STRIDE;
        let u0 = local[base];
        let u1 = local[base + 1];
        lane_c[m] = u0 - c4096;
        lane_tilde1[m] = u1 + u1 + Val::ONE;
    }

    let mut x_c = [VarF::ZERO; 6];
    let mut x_tilde1 = [VarF::ZERO; 6];
    for k in 0..6 {
        let operand = local[COL_POLY_ACC_START + k];
        let m_hi = local[COL_MUL_HI_START + k];
        let m_lo = operand - m_hi * c8192;
        x_c[k] = m_lo - c4096;
        x_tilde1[k] = m_hi + m_hi + Val::ONE;
    }

    let mut y_c = [VarF::ZERO; 6];
    let mut y_1 = [VarF::ZERO; 6];
    for k in 0..6 {
        let a8_yc = pis[PI_POWERS_SPLIT + 7 * 12 + 2 * k];
        let a8_y1 = pis[PI_POWERS_SPLIT + 7 * 12 + 2 * k + 1];
        let br_yc = pis[PI_POWERS_SPLIT + 8 * 12 + 2 * k];
        let br_y1 = pis[PI_POWERS_SPLIT + 8 * 12 + 2 * k + 1];
        y_c[k] = s_coeff_cont * a8_yc + s_coeff_bridge * br_yc + s_stmt_w * lane_c[k];
        y_1[k] = s_coeff_cont * a8_y1 + s_coeff_bridge * br_y1 + s_stmt_w * lane_tilde1[k];
    }

    let p0 = fq6_mul_ring(&x_c, &y_c);
    let p1_a = fq6_mul_ring(&x_c, &y_1);
    let p1_b = fq6_mul_ring(&x_tilde1, &y_c);
    let p2 = fq6_mul_ring(&x_tilde1, &y_1);

    for k in 0..6 {
        let mut lin0 = p0[k];
        let mut lin1 = p1_a[k] + p1_b[k];
        let mut lin2 = p2[k];
        for m in 0..7 {
            let pow_idx = 6 - m;
            let ayc = pis[PI_POWERS_SPLIT + pow_idx * 12 + 2 * k];
            let ay1 = pis[PI_POWERS_SPLIT + pow_idx * 12 + 2 * k + 1];
            lin0 += s_coeff * lane_c[m] * ayc;
            lin1 += s_coeff * (lane_c[m] * ay1 + lane_tilde1[m] * ayc);
            lin2 += s_coeff * (lane_tilde1[m] * ay1);
        }
        if k == 0 {
            lin0 += s_coeff * lane_c[7];
            lin1 += s_coeff * lane_tilde1[7];
        }
        lin0 += s_stmt_w * local[COL_GRAND_SUM_START + k];

        let out_val = next[COL_POLY_ACC_START + k];
        let out_hi = next[COL_MUL_HI_START + k];
        let out_lo = out_val - out_hi * c8192;
        let out_c = out_lo - c4096;
        let out_tilde1 = out_hi + out_hi + Val::ONE;

        let rbase = COL_FQ6_RED_START + k * FQ6_RED_STRIDE;
        let k0 = local[rbase];
        let k1 = local[rbase + 1];
        let k2 = local[rbase + 2];

        let q_r0 = k0;
        let q_r1 = k1 + k1;
        let q_r2 = k2 * Val::new(4);

        let r0 = s_red_prep * (q_r0 + out_c);
        let r1 = s_red_prep * (q_r0 * c2046 + q_r1 + out_tilde1);
        let r2 = s_red_prep * (q_r1 * c2046 + q_r2 + q_r2 * Val::new(4096 * 2046));

        let c0_expr = (lin0 - r0) * inv_4096;
        let c1_expr = (lin1 + c0_expr - r1) * inv_4096;
        folder.assert_zero_base(is_active * (lin2 + c1_expr - r2));
    }

    // On `PRE_BLK_NOP` (`step 166`), tie `poly_acc == grand_sum` and enforce strict `< Q_MLDSA`
    // (`m_hi == 1023 => m_lo == 0`, so `grand_sum <= 1023 * 8192 = Q_MLDSA - 1`).
    let s_nop_act = is_active * s_blk_nop;
    for k in 0..6 {
        let p_val = local[COL_POLY_ACC_START + k];
        let g_val = local[COL_GRAND_SUM_START + k];
        folder.assert_zero_base(s_nop_act * (p_val - g_val));
        let m_hi = local[COL_MUL_HI_START + k];
        let m_lo = p_val - m_hi * c8192;
        let w_inv = local[COL_LANES_START + k * LANE_STRIDE];
        let b_max = local[COL_LANES_START + k * LANE_STRIDE + 1];
        folder.assert_zero_base(s_nop_act * b_max * (b_max - Val::ONE));
        folder.assert_zero_base(
            s_nop_act * ((m_hi - Val::new(1023)) * w_inv + b_max - Val::ONE),
        );
        folder.assert_zero_base(s_nop_act * b_max * m_lo);
    }
}

/// Group map of `(start_idx, len, flag_kind)` for the 45 query fraction columns `0..45`:
/// `flag_kind`: `0 = s_lane`, `1 = s_mul_chk`, `2 = s_fq6`.
const fn query_frac_groups() -> [(usize, usize, u8); NUM_QUERY_FRAC_COLS] {
    let mut out = [(0usize, 0usize, 0u8); NUM_QUERY_FRAC_COLS];
    // 0..10: 10 triples of `0..30` (`s_lane`), 10: 1 pair of `30..32` (`s_lane`)
    let mut c = 0;
    while c < 10 {
        out[c] = (3 * c, 3, 0);
        c += 1;
    }
    out[10] = (30, 2, 0);
    // 11..17: 6 triples of `32..50` (`s_mul_chk`)
    let mut k = 0;
    while k < 6 {
        out[11 + k] = (32 + 3 * k, 3, 1);
        k += 1;
    }
    // 17..33: 16 degree-1 triples of `50..98` (`s_fq6`)
    let mut j = 0;
    while j < 16 {
        out[17 + j] = (50 + 3 * j, 3, 2);
        j += 1;
    }
    // 33..45: 12 degree-2 singles of `98..110` (`s_fq6`)
    let mut s = 0;
    while s < 12 {
        out[33 + s] = (98 + s, 1, 2);
        s += 1;
    }
    out
}

const QUERY_FRAC_GROUPS: [(usize, usize, u8); NUM_QUERY_FRAC_COLS] = query_frac_groups();

impl LogUpAirInstance for MlDsaKoalaAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(1)
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert!(height >= RANGE_TABLE_ACTIVE_ROWS && height.is_power_of_two());
        let mut values = vec![Val::ZERO; height * MLDSA_PREP_WIDTH];
        let grid_limit = (height / MLDSA_ROWS_PER_BLOCK) * MLDSA_ROWS_PER_BLOCK;

        for r in 0..std::hint::black_box(height) {
            let row = &mut values[r * MLDSA_PREP_WIDTH..(r + 1) * MLDSA_PREP_WIDTH];
            if r < grid_limit {
                let step = r % MLDSA_ROWS_PER_BLOCK;
                match step {
                    0 => row[PRE_STMT_HDR] = Val::ONE,
                    1 => row[PRE_SHARE_HDR] = Val::ONE,
                    2 => row[PRE_COEFF_ZERO] = Val::ONE,
                    s if (3..=161).contains(&s) && (s - 2) % SUB_STEPS_PER_POLY == 0 => {
                        row[PRE_COEFF_BRIDGE] = Val::ONE
                    }
                    s if (3..=161).contains(&s) => row[PRE_COEFF_CONT] = Val::ONE,
                    162 => row[PRE_SALT0] = Val::ONE,
                    163 => row[PRE_SALT1] = Val::ONE,
                    164 => row[PRE_STMT_COM] = Val::ONE,
                    165 => row[PRE_STMT_W] = Val::ONE,
                    166 => row[PRE_BLK_NOP] = Val::ONE,
                    167 => row[PRE_BLK_END] = Val::ONE,
                    _ => unreachable!(),
                }
            } else {
                row[PRE_TAIL_PAD] = Val::ONE;
            }

            if r < RANGE_TABLE_ACTIVE_ROWS {
                row[PRE_TABLE_ACTIVE] = Val::ONE;
                for t in 0..RANGE_TABLE_LANES {
                    row[PRE_TABLE_VAL_START + t] =
                        Val::from_usize(r * RANGE_TABLE_LANES + t);
                }
            }
        }
        Some(RowMajorMatrix::new(values, MLDSA_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        MLDSA_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        MLDSA_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        MLDSA_PERM_EXT_WIDTH
    }

    fn uses_next_main(&self) -> bool {
        true
    }

    fn uses_next_prep(&self) -> bool {
        false
    }

    fn log_quotient_chunks(&self) -> usize {
        2 // max constraint degree = 4 (`(4 + 1) - 1 = 4` -> `log2_ceil(4) = 2` -> 8 ZK chunks)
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
        let prep = prep.expect("MlDsaKoalaAir requires preprocessed trace");
        let height = main.height();
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * MLDSA_PERM_EXT_WIDTH;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];

        // 110 range query denoms + 4 table emission denoms + 1 p2 denom = 115 denoms/row.
        const DENOMS_PER_ROW: usize = 115;

        let alpha_p = PackedChallenge::from(bus_alpha);
        let beta_p = PackedChallenge::from(bus_beta);
        let bp_p: [PackedChallenge; 34] =
            core::array::from_fn(|i| PackedChallenge::from(beta_powers[i]));
        let two_b33 = bp_p[33] * Challenge::TWO;

        perm_mat
            .as_mut_slice()
            .par_chunks_exact_mut(chunk_rows * perm_base_w)
            .zip(chunk_sums.par_iter_mut())
            .enumerate()
            .for_each(|(chunk_idx, (perm_chunk, chunk_sum))| {
                let r_base_chunk = chunk_idx * chunk_rows;
                let mut denoms = vec![Challenge::ONE; chunk_rows * DENOMS_PER_ROW];
                let mut flags_row = vec![[Val::ZERO; 8]; chunk_rows];
                // `flags_row[r]`: `[s_lane, s_mul_chk, s_fq6, m0, m1, m2, m3, p2_act]`

                let mut local_p = [PackedVal::ZERO; MLDSA_TRACE_WIDTH];
                let mut next_p = [PackedVal::ZERO; MLDSA_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; MLDSA_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base_chunk + lr;

                    pack_matrix_rows_wrap(&main.values, MLDSA_TRACE_WIDTH, gr, height, &mut local_p);
                    pack_matrix_rows_wrap(
                        &main.values,
                        MLDSA_TRACE_WIDTH,
                        gr + 1,
                        height,
                        &mut next_p,
                    );
                    pack_matrix_rows_wrap(&prep.values, MLDSA_PREP_WIDTH, gr, height, &mut prep_p);

                    let (queries_p, s_lane_p, s_mul_p, s_fq6_p) =
                        build_row_range_queries(&local_p, &next_p, &prep_p, public_values);

                    let p2_sel_p = prep_p[PRE_STMT_HDR]
                        + prep_p[PRE_SHARE_HDR]
                        + prep_p[PRE_COEFF_ZERO]
                        + prep_p[PRE_COEFF_BRIDGE]
                        + prep_p[PRE_COEFF_CONT]
                        + prep_p[PRE_SALT0]
                        + prep_p[PRE_SALT1]
                        + prep_p[PRE_STMT_COM]
                        + prep_p[PRE_STMT_W];
                    let p2_act_p = local_p[COL_IS_ACTIVE] * p2_sel_p;
                    let tbl_act_p = prep_p[PRE_TABLE_ACTIVE];

                    // SIMD Poseidon2 Bus denominator (`col 114`).
                    let mut p2_comb = two_b33;
                    for i in 0..16 {
                        p2_comb += bp_p[32 - i] * local_p[COL_P2_IN_START + i];
                    }
                    for i in 0..16 {
                        p2_comb += bp_p[16 - i] * local_p[COL_P2_OUT_START + i];
                    }
                    let p2_denom_p = alpha_p - p2_comb;

                    for lane in 0..pack_w {
                        let s_lane_s = s_lane_p.as_slice()[lane];
                        let s_mul_s = s_mul_p.as_slice()[lane];
                        let s_fq6_s = s_fq6_p.as_slice()[lane];
                        let tbl_s = tbl_act_p.as_slice()[lane];
                        let p2_s = p2_act_p.as_slice()[lane];

                        flags_row[lr + lane] = [
                            s_lane_s,
                            s_mul_s,
                            s_fq6_s,
                            tbl_s * local_p[COL_TABLE_MULTS_START].as_slice()[lane],
                            tbl_s * local_p[COL_TABLE_MULTS_START + 1].as_slice()[lane],
                            tbl_s * local_p[COL_TABLE_MULTS_START + 2].as_slice()[lane],
                            tbl_s * local_p[COL_TABLE_MULTS_START + 3].as_slice()[lane],
                            p2_s,
                        ];

                        let d_dst =
                            &mut denoms[(lr + lane) * DENOMS_PER_ROW..(lr + lane + 1) * DENOMS_PER_ROW];
                        if !s_lane_s.is_zero() {
                            for q in 0..32 {
                                d_dst[q] = bus_alpha - (bus_beta + queries_p[q].as_slice()[lane]);
                            }
                        }
                        if !s_mul_s.is_zero() {
                            for q in 32..50 {
                                d_dst[q] = bus_alpha - (bus_beta + queries_p[q].as_slice()[lane]);
                            }
                        }
                        if !s_fq6_s.is_zero() {
                            for q in 50..110 {
                                d_dst[q] = bus_alpha - (bus_beta + queries_p[q].as_slice()[lane]);
                            }
                        }
                        if !tbl_s.is_zero() {
                            for t in 0..4 {
                                let tv = prep_p[PRE_TABLE_VAL_START + t].as_slice()[lane];
                                d_dst[110 + t] = bus_alpha - (bus_beta + tv);
                            }
                        }
                        if !p2_s.is_zero() {
                            d_dst[114] = extract_packed_challenge(&p2_denom_p, lane);
                        }
                        let _ = beta_p;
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

                    // Fraction cols 0..37: query triples/pair (+flag * sum(1/D)).
                    for (fc, &(start, len, fk)) in QUERY_FRAC_GROUPS.iter().enumerate() {
                        let f_mult = fl[fk as usize];
                        let val = if f_mult.is_zero() {
                            Challenge::ZERO
                        } else {
                            let mut s = Challenge::ZERO;
                            for k in 0..len {
                                s += inv_r[start + k];
                            }
                            s * f_mult
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + fc)..5 * (2 + fc)], val);
                        row_delta += val;
                    }

                    // Fraction cols 45..47: 2 Range13 table emission pairs (`-m_{2p}/D_{2p} - m_{2p+1}/D_{2p+1}`).
                    for p in 0..2 {
                        let m0 = fl[3 + 2 * p];
                        let m1 = fl[3 + 2 * p + 1];
                        let val = -(inv_r[110 + 2 * p] * m0 + inv_r[110 + 2 * p + 1] * m1);
                        let fc = NUM_QUERY_FRAC_COLS + p;
                        write_ext_to_base(&mut p_row[5 * (1 + fc)..5 * (2 + fc)], val);
                        row_delta += val;
                    }

                    // Fraction col 47: Poseidon2-16 Bus `+p2_act / D_p2`.
                    let p2_val = if fl[7].is_zero() {
                        Challenge::ZERO
                    } else {
                        inv_r[114] * fl[7]
                    };
                    let fc_p2 = NUM_QUERY_FRAC_COLS + 2;
                    write_ext_to_base(&mut p_row[5 * (1 + fc_p2)..5 * (2 + fc_p2)], p2_val);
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

    impl_logup_eval_methods!(eval_generic);
}

impl MlDsaKoalaAir {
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
        let s_coeff_zero = prep[PRE_COEFF_ZERO];
        let s_coeff_bridge = prep[PRE_COEFF_BRIDGE];
        let s_coeff_cont = prep[PRE_COEFF_CONT];
        let s_coeff = s_coeff_zero + s_coeff_bridge + s_coeff_cont;
        let s_salt0 = prep[PRE_SALT0];
        let s_salt1 = prep[PRE_SALT1];
        let s_stmt_com = prep[PRE_STMT_COM];
        let s_stmt_w = prep[PRE_STMT_W];
        let s_blk_end = prep[PRE_BLK_END];
        let s_tail_pad = prep[PRE_TAIL_PAD];

        // Tail padding rows beyond `(H / 168) * 168` are strictly inactive.
        folder.assert_zero_base(s_tail_pad * is_active);

        let c8192 = Val::new(8192);
        let lane_full: [VarF; 8] = core::array::from_fn(|m| {
            let b = COL_LANES_START + m * LANE_STRIDE;
            local[b] + local[b + 1] * c8192
        });
        let next_lane_full: [VarF; 8] = core::array::from_fn(|m| {
            let b = COL_LANES_START + m * LANE_STRIDE;
            next[b] + next[b + 1] * c8192
        });

        // 1. Per-row Poseidon2 input structure invariants:
        // - `PRE_STMT_HDR` (`step 0`): `p2_in[0..8] == stmt_acc[0..8]`
        // - `PRE_SHARE_HDR` (`step 1`): `p2_in[8..16] == 0` (fresh Rate-8 sponge capacity)
        // - `PRE_STMT_COM` (`step 164`): `p2_in[0..8] == stmt_acc[0..8]`
        // - `PRE_STMT_W` (`step 165`): `p2_in[0..8] == stmt_acc[0..8]`, `p2_in[8..16] == lane_full[0..8]`
        //   (`lane_full[6..8]` are already range-checked to `<= 0` -> `== 0`!)
        for m in 0..8 {
            folder.assert_zero_base(
                is_active
                    * (s_stmt_hdr + s_stmt_com + s_stmt_w)
                    * (local[COL_P2_IN_START + m] - local[COL_STMT_ACC_START + m]),
            );
            folder.assert_zero_base(is_active * s_share_hdr * local[COL_P2_IN_START + 8 + m]);
            folder.assert_zero_base(
                is_active * s_stmt_w * (local[COL_P2_IN_START + 8 + m] - lane_full[m]),
            );
        }

        // 2. Exact top-limb `F_{q^6}` radix-4096 balance & `PRE_BLK_NOP` `< Q_MLDSA` gate.
        enforce_fq6_top_limb_balance(folder);

        // 3. First-row and Last-row boundary constraints.
        folder.assert_zero_first_base(local[COL_BLOCK_IDX]);
        for m in 0..8 {
            folder.assert_zero_first_base(local[COL_STMT_ACC_START + m]);
        }
        for k in 0..6 {
            folder.assert_zero_first_base(local[COL_GRAND_SUM_START + k]);
        }

        folder.assert_zero_last_base(is_active);
        folder.assert_zero_last_base(local[COL_BLOCK_IDX] - pis[PI_NUM_BLOCKS]);
        for m in 0..8 {
            folder.assert_zero_last_base(local[COL_STMT_ACC_START + m] - pis[PI_STMT_DIGEST + m]);
        }
        for k in 0..6 {
            folder.assert_zero_last_base(local[COL_GRAND_SUM_START + k] - pis[PI_TARGET_SUM + k]);
        }

        // 4. Row-to-row state transitions (`is_transition`).
        let next_active = next[COL_IS_ACTIVE];

        // 4a. `is_active` stays constant within a block (`1 - s_blk_end - s_tail_pad`) and can
        // only drop `1 -> 0` at `s_blk_end`.
        let keep_active = VarF::ONE - s_blk_end - s_tail_pad;
        folder.assert_zero_tr_base(keep_active * (next_active - is_active));
        folder.assert_zero_tr_base(s_blk_end * next_active * (VarF::ONE - is_active));

        // 4b. `block_idx` increments by `is_active` on `s_blk_end` and stays constant everywhere else.
        folder.assert_zero_tr_base(
            s_blk_end * (next[COL_BLOCK_IDX] - local[COL_BLOCK_IDX] - is_active),
        );
        folder.assert_zero_tr_base(
            (VarF::ONE - s_blk_end) * (next[COL_BLOCK_IDX] - local[COL_BLOCK_IDX]),
        );

        // 4c. `stmt_acc` updates on active `(s_stmt_hdr, s_stmt_com, s_stmt_w)` and stays constant otherwise.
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

        // 4d. `grand_sum` updates on active `s_stmt_w` and stays constant on all other rows.
        let keep_grand = VarF::ONE - is_active * s_stmt_w;
        for k in 0..6 {
            folder.assert_zero_tr_base(
                keep_grand * (next[COL_GRAND_SUM_START + k] - local[COL_GRAND_SUM_START + k]),
            );
        }

        // 4e. `poly_acc` stays constant across `s_salt0, s_salt1, s_stmt_com` (`step 162..=164`).
        let hold_poly = is_active * (s_salt0 + s_salt1 + s_stmt_com);
        for k in 0..6 {
            folder.assert_zero_tr_base(
                hold_poly * (next[COL_POLY_ACC_START + k] - local[COL_POLY_ACC_START + k]),
            );
        }

        // 4f. Share sponge chaining:
        let chain_share = is_active * (s_share_hdr + s_coeff + s_salt0);
        for m in 0..8 {
            folder.assert_zero_tr_base(
                is_active * s_stmt_hdr * (next[COL_P2_IN_START + m] - local[COL_P2_IN_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                chain_share
                    * (next[COL_P2_IN_START + m] - local[COL_P2_OUT_START + m] - next_lane_full[m]),
            );
            folder.assert_zero_tr_base(
                chain_share * (next[COL_P2_IN_START + 8 + m] - local[COL_P2_OUT_START + 8 + m]),
            );
            folder.assert_zero_tr_base(
                is_active * s_salt1 * (next[COL_P2_IN_START + 8 + m] - local[COL_P2_OUT_START + m]),
            );
        }

        // 5. LogUp fraction pin constraints (`cols 1..=48` of `perm_local`, max degree 4).
        let (queries, s_lane, s_mul_chk, s_fq6) = build_row_range_queries(local, next, prep, pis);
        // `0..10`: 10 triples (`0..30`), `10`: 1 pair (`30..32`) under `s_lane`
        folder.enforce_range13_triples(&queries[0..30], 0, s_lane);
        folder.enforce_range13_pairs(&queries[30..32], 10, s_lane);
        // `11..17`: 6 triples (`32..50`) under `s_mul_chk`
        folder.enforce_range13_triples(&queries[32..50], 11, s_mul_chk);
        // `17..33`: 16 degree-1 triples (`50..98`) under `s_fq6`
        folder.enforce_range13_triples(&queries[50..98], 17, s_fq6);
        // `33..45`: 12 degree-2 singles (`98..110`) under `s_fq6`
        folder.enforce_range13_singles(&queries[98..110], 33, s_fq6);

        // `45..47`: 2 Range13 table emission pairs.
        folder.enforce_range13_table_emissions(
            prep[PRE_TABLE_ACTIVE],
            &local[COL_TABLE_MULTS_START..COL_TABLE_MULTS_START + 4],
            &prep[PRE_TABLE_VAL_START..PRE_TABLE_VAL_START + 4],
            NUM_QUERY_FRAC_COLS,
        );

        // Poseidon2-16 Bus query (`fc = 47`): `denom * f_p2 - p2_act == 0`.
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
        folder.assert_zero(d_p2 * folder.perm_local[1 + NUM_QUERY_FRAC_COLS + 2] - p2_act);

        // 6. LogUp running accumulator Initial, Transition, and Terminal constraints.
        folder.enforce_logup_accumulator(NUM_FRAC_COLS);
    }
}

// ============================================================================
// Parallel Vectorized Witness & Trace Generation (`ZeroizingFlatMatrix`)
// ============================================================================

#[inline]
fn record_range13(hist: &[AtomicU32; RANGE_TABLE_SIZE], val: u32) {
    debug_assert!((val as usize) < RANGE_TABLE_SIZE, "range13 overflow: {val}");
    hist[val as usize].fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn fill_lane_bounded(
    row: &mut [Val],
    lane: usize,
    val: u64,
    upper_bound: u64,
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) -> Result<(i64, i64), String> {
    let (u0, u1, d0, d1) = decompose_u26_bounded(val, upper_bound)?;
    let base = COL_LANES_START + lane * LANE_STRIDE;
    row[base] = Val::new(u0);
    row[base + 1] = Val::new(u1);
    row[base + 2] = Val::new(d1);
    record_range13(hist, u0);
    record_range13(hist, u1);
    record_range13(hist, d0);
    record_range13(hist, d1);
    Ok((u0 as i64 - 4096, 2 * (u1 as i64) + 1))
}

#[inline]
fn fill_mul_operand_decomposition(
    row: &mut [Val],
    operand: Fq6,
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) {
    for k in 0..6 {
        let v = operand.0[k];
        let lo = (v & RANGE_MASK) as u32;
        let hi = (v >> 13) as u32;
        row[COL_MUL_HI_START + k] = Val::new(hi);
        record_range13(hist, lo);
        record_range13(hist, hi);
        record_range13(hist, hi + U1_MOD_Q_SHIFT);
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_fq6_reduction(
    row: &mut [Val],
    x_val: Fq6,
    x_active: bool,
    y_val: Fq6,
    coeff_lanes: Option<&[u64; 8]>,
    powers_a: &[Fq6; 7], // `[a^7, a^6, a^5, a^4, a^3, a^2, a^1]`
    addend: Fq6,
    addend_raw_in_l0: bool,
    hist: &[AtomicU32; RANGE_TABLE_SIZE],
) -> Fq6 {
    let mut xc = [0i64; 6];
    let mut x1 = [0i64; 6];
    if x_active {
        for k in 0..6 {
            let (c, t1) = split_fq_radix4096(x_val.0[k]);
            xc[k] = c;
            x1[k] = t1;
        }
    }
    let mut yc = [0i64; 6];
    let mut y1 = [0i64; 6];
    for k in 0..6 {
        let (c, t1) = split_fq_radix4096(y_val.0[k]);
        yc[k] = c;
        y1[k] = t1;
    }

    let p0 = fq6_mul_i64(&xc, &yc);
    let p1_a = fq6_mul_i64(&xc, &y1);
    let p1_b = fq6_mul_i64(&x1, &yc);
    let p2 = fq6_mul_i64(&x1, &y1);

    // Exact `u128` sum to obtain quotient `quot = sum / q` and remainder `out = sum % q`.
    let q128 = Q_MLDSA as u128;
    let mut sums128 = [0u128; 6];
    if x_active {
        for i in 0..6 {
            for j in 0..6 {
                let prod = x_val.0[i] as u128 * y_val.0[j] as u128;
                if i + j < 6 {
                    sums128[i + j] += prod;
                } else {
                    sums128[i + j - 6] += (FQ6_NONRESIDUE as u128) * prod;
                }
            }
        }
    }
    if let Some(cs) = coeff_lanes {
        for m in 0..7 {
            for k in 0..6 {
                sums128[k] += cs[m] as u128 * powers_a[m].0[k] as u128;
            }
        }
        sums128[0] += cs[7] as u128;
    }
    if addend_raw_in_l0 {
        for k in 0..6 {
            sums128[k] += addend.0[k] as u128;
        }
    }

    let mut out_fq = [0u64; 6];
    for k in 0..6 {
        let quot = (sums128[k] / q128) as u64;
        let rem = (sums128[k] % q128) as u64;
        out_fq[k] = rem;

        let mut lin0 = p0[k];
        let mut lin1 = p1_a[k] + p1_b[k];
        let mut lin2 = p2[k];
        if let Some(cs) = coeff_lanes {
            for m in 0..7 {
                let (lc, lt1) = split_fq_radix4096(cs[m]);
                let (ayc, ay1) = split_fq_radix4096(powers_a[m].0[k]);
                lin0 += lc * ayc;
                lin1 += lc * ay1 + lt1 * ayc;
                lin2 += lt1 * ay1;
            }
            if k == 0 {
                let (lc7, lt7) = split_fq_radix4096(cs[7]);
                lin0 += lc7;
                lin1 += lt7;
            }
        }
        if addend_raw_in_l0 {
            lin0 += addend.0[k] as i64;
        }

        let k0 = (quot & RANGE_MASK) as u32;
        let k1 = ((quot >> 13) & RANGE_MASK) as u32;
        let k2 = (quot >> 26) as u32;
        debug_assert!(k2 <= 5, "quotient top limb overflow: {k2}");

        let (out_c, out_tilde1) = split_fq_radix4096(rem);
        let q_r0 = k0 as i64;
        let q_r1 = 2 * (k1 as i64);
        let q_r2 = 4 * (k2 as i64);

        let r0 = q_r0 + out_c;
        let r1 = 2046 * q_r0 + q_r1 + out_tilde1;
        let r2 = 2046 * q_r1 + q_r2 + 4096 * 2046 * q_r2;

        debug_assert_eq!((lin0 - r0) % 4096, 0);
        let c0 = (lin0 - r0) / 4096;
        debug_assert_eq!((lin1 + c0 - r1) % 4096, 0);
        let c1 = (lin1 + c0 - r1) / 4096;
        debug_assert_eq!(lin2 + c1, r2);

        let c0_shifted = (c0 + CARRY0_BIAS) as u64;
        let c0_lo = (c0_shifted & RANGE_MASK) as u32;
        let c0_hi = (c0_shifted >> 13) as u32;
        debug_assert!(c0_hi <= 45, "c0_hi overflow: {c0_hi} (c0={c0})");

        let c1_shifted = (c1 + CARRY1_BIAS) as u64;
        let c1_lo = (c1_shifted & RANGE_MASK) as u32;
        let c1_hi = (c1_shifted >> 13) as u32;
        debug_assert!(c1_hi <= 46, "c1_hi overflow: {c1_hi} (c1={c1})");

        let rbase = COL_FQ6_RED_START + k * FQ6_RED_STRIDE;
        row[rbase] = Val::new(k0);
        row[rbase + 1] = Val::new(k1);
        row[rbase + 2] = Val::new(k2);
        row[rbase + 3] = Val::new(c0_hi);
        row[rbase + 4] = Val::new(c1_hi);

        record_range13(hist, k0);
        record_range13(hist, k1);
        record_range13(hist, k2);
        record_range13(hist, k2 + K2_HI_SHIFT);
        record_range13(hist, c0_lo);
        record_range13(hist, c0_hi);
        record_range13(hist, c0_hi + CARRY0_HI_SHIFT);
        record_range13(hist, c1_lo);
        record_range13(hist, c1_hi);
        record_range13(hist, c1_hi + CARRY1_HI_SHIFT);
    }

    Fq6(out_fq)
}

/// Generates the `118`-column main trace (`ZeroizingFlatMatrix<Val>`), the active `Poseidon2-16`
/// Bus inputs (`SecretVec<[Val; 16]>`), the final `grand_sum`, and `stmt_digest`.
pub fn generate_mldsa_koala_traces(
    witnesses: &[MlDsaBlockWitness],
    alpha: Fq6,
    gamma: Fq6,
) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>, Fq6, [Val; 8]), String> {
    if witnesses.is_empty() {
        return Err("EMPTY_WITNESS_BLOCK_LIST".into());
    }
    for (idx, w) in witnesses.iter().enumerate() {
        if w.coeffs.len() != MLDSA_COEFFS {
            return Err(format!(
                "INVALID_WITNESS_COEFF_LEN: block {} has {} != {}",
                idx,
                w.coeffs.len(),
                MLDSA_COEFFS
            ));
        }
        if let Some(&bad) = w.coeffs.iter().find(|&&c| c >= Q_MLDSA) {
            return Err(format!(
                "NON_CANONICAL_WITNESS_COEFF: block {} coeff {} >= {}",
                idx, bad, Q_MLDSA
            ));
        }
    }

    let num_blocks = witnesses.len();
    let total_rows = MlDsaKoalaAir::trace_height_for_blocks(num_blocks);
    let active_rows = num_blocks * MLDSA_ROWS_PER_BLOCK;

    let a_inv = alpha.inv()?;
    let beta_bridge = gamma.mul(a_inv.pow(248));
    let mut a_pows = [Fq6::ZERO; 8];
    let mut cur = alpha;
    for p in a_pows.iter_mut() {
        *p = cur;
        cur = cur.mul(alpha);
    }
    let a8 = a_pows[7];
    // `[a^7, a^6, a^5, a^4, a^3, a^2, a^1]`
    let powers_desc: [Fq6; 7] = core::array::from_fn(|m| a_pows[6 - m]);

    // Precompute sequential `(stmt_acc_at_start_of_block, grand_sum_at_start_of_block, block_eval)`
    // — wait: `block_eval` per block can be computed in parallel first!
    let block_evals: Vec<Fq6> = witnesses
        .par_iter()
        .map(|w| Fq6::eval_mldsa_share(&w.coeffs, alpha, gamma))
        .collect();

    let mut block_stmt_in = Vec::with_capacity(num_blocks);
    let mut block_grand_in = Vec::with_capacity(num_blocks);
    let mut running_stmt = [Val::ZERO; 8];
    let mut running_grand = Fq6::ZERO;
    for (b, w) in witnesses.iter().enumerate() {
        block_stmt_in.push(running_stmt);
        block_grand_in.push(running_grand);

        let s1 = compress_koala16(running_stmt, w.meta.header);
        let s2 = compress_koala16(s1, w.meta.commitment);
        let w_msg = [
            w.meta.weight[0],
            w.meta.weight[1],
            w.meta.weight[2],
            w.meta.weight[3],
            w.meta.weight[4],
            w.meta.weight[5],
            Val::ZERO,
            Val::ZERO,
        ];
        running_stmt = compress_koala16(s2, w_msg);

        let w_fq = Fq6(core::array::from_fn(|k| {
            use p3_field::PrimeField32;
            w.meta.weight[k].as_canonical_u32() as u64
        }));
        running_grand = running_grand.add(w_fq.mul(block_evals[b]));
    }

    let hist: Vec<AtomicU32> = (0..RANGE_TABLE_SIZE).map(|_| AtomicU32::new(0)).collect();
    let hist_arr: &[AtomicU32; RANGE_TABLE_SIZE] = hist.as_slice().try_into().unwrap();

    let mut main_mat = ZeroizingFlatMatrix::new_zeroed(total_rows, MLDSA_TRACE_WIDTH);
    let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; num_blocks * 166]);

    // Fill all `num_blocks` 168-row blocks in parallel via `par_chunks_exact_mut`!
    let block_results: Result<Vec<()>, String> = main_mat.as_mut_slice()
        [..active_rows * MLDSA_TRACE_WIDTH]
        .par_chunks_exact_mut(MLDSA_ROWS_PER_BLOCK * MLDSA_TRACE_WIDTH)
        .zip(p2_inputs.par_chunks_exact_mut(166))
        .enumerate()
        .map(|(b_idx, (blk_slice, p2_blk))| {
            let w = &witnesses[b_idx];
            let perm = default_koalabear_poseidon2_16();
            let mut stmt_cur = block_stmt_in[b_idx];
            let grand_cur = block_grand_in[b_idx];
            let b_idx_val = Val::from_usize(b_idx);
            let mut p2_cursor = 0usize;

            // Common block-wide columns.
            for r in 0..MLDSA_ROWS_PER_BLOCK {
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                row[COL_BLOCK_IDX] = b_idx_val;
                row[COL_IS_ACTIVE] = Val::ONE;
                row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 6]
                    .copy_from_slice(&grand_cur.to_koalabear());
            }

            // Step 0 (`PRE_STMT_HDR`): `[stmt_cur, header]`
            {
                let row = &mut blk_slice[0..MLDSA_TRACE_WIDTH];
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

            // Propagate `stmt_cur` across steps `1..=164`.
            for r in 1..=164 {
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
            }

            // Step 1 (`PRE_SHARE_HDR`): `[header, 0..0]`
            let mut share_sponge = [Val::ZERO; 16];
            share_sponge[0..8].copy_from_slice(&w.meta.header);
            {
                let row = &mut blk_slice[MLDSA_TRACE_WIDTH..2 * MLDSA_TRACE_WIDTH];
                row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
                p2_blk[p2_cursor] = share_sponge;
                p2_cursor += 1;
                perm.permute_mut(&mut share_sponge);
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);
            }

            // Steps 2..=161 (`160` Rate-8 `S_COEFF` rows).
            let mut poly_acc = Fq6::ZERO;
            for step_idx in 0..160 {
                let r = 2 + step_idx;
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 6]
                    .copy_from_slice(&poly_acc.to_koalabear());

                let is_zero_row = step_idx == 0;
                let is_bridge_row = !is_zero_row && (step_idx % SUB_STEPS_PER_POLY == 0);
                if !is_zero_row {
                    fill_mul_operand_decomposition(row, poly_acc, hist_arr);
                }

                let c_slice: [u64; 8] = w.coeffs[step_idx * 8..(step_idx + 1) * 8]
                    .try_into()
                    .unwrap();
                for m in 0..8 {
                    fill_lane_bounded(row, m, c_slice[m], Q_MLDSA - 1, hist_arr)?;
                    share_sponge[m] += Val::new(c_slice[m] as u32);
                }
                row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
                p2_blk[p2_cursor] = share_sponge;
                p2_cursor += 1;
                perm.permute_mut(&mut share_sponge);
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);

                let y_mult = if is_bridge_row { beta_bridge } else { a8 };
                poly_acc = fill_fq6_reduction(
                    row,
                    poly_acc,
                    !is_zero_row,
                    y_mult,
                    Some(&c_slice),
                    &powers_desc,
                    Fq6::ZERO,
                    false,
                    hist_arr,
                );
            }
            debug_assert_eq!(poly_acc, block_evals[b_idx]);

            // Hold finished `poly_acc` across steps `162..=165` (`SALT0`, `SALT1`, `STMT_COM`, `STMT_W`),
            // and populate `mul_hi` on step `162` (so step `161`'s `next.mul_hi` decomposes `poly_acc`)
            // and step `165` (`PRE_STMT_W`).
            for r in 162..=165 {
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 6]
                    .copy_from_slice(&poly_acc.to_koalabear());
            }
            {
                // Step 162's `(poly_acc, mul_hi)` is range-checked by `s_mul_chk` so step 161's
                // `next.(poly_acc, mul_hi)` output cannot wrap around `KoalaBear`.
                let row162 =
                    &mut blk_slice[162 * MLDSA_TRACE_WIDTH..163 * MLDSA_TRACE_WIDTH];
                fill_mul_operand_decomposition(row162, poly_acc, hist_arr);
            }

            // Steps 162 & 163 (`PRE_SALT0`, `PRE_SALT1`): `16 x u16` blinding salt.
            let salt_u16 = salt_bytes_to_u16_limbs(&w.salt);
            for s_half in 0..2 {
                let r = 162 + s_half;
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                for m in 0..8 {
                    use p3_field::PrimeField32;
                    let word = salt_u16[s_half * 8 + m].as_canonical_u32() as u64;
                    fill_lane_bounded(row, m, word, 65535, hist_arr)?;
                    share_sponge[m] += salt_u16[s_half * 8 + m];
                }
                row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&share_sponge);
                p2_blk[p2_cursor] = share_sponge;
                p2_cursor += 1;
                perm.permute_mut(&mut share_sponge);
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&share_sponge);
            }

            let computed_com: [Val; 8] = share_sponge[0..8].try_into().unwrap();
            if computed_com != w.meta.commitment {
                return Err(format!("SHARE_COMMITMENT_MISMATCH_AT_BLOCK_{b_idx}"));
            }

            // Step 164 (`PRE_STMT_COM`): `[stmt_cur, computed_com]`
            {
                let row = &mut blk_slice[164 * MLDSA_TRACE_WIDTH..165 * MLDSA_TRACE_WIDTH];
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

            // Step 165 (`PRE_STMT_W`): `[stmt_cur, [weight[0..6], 0, 0]]` + `grand_sum + W * poly_acc`.
            let w_fq = Fq6(core::array::from_fn(|k| {
                use p3_field::PrimeField32;
                w.meta.weight[k].as_canonical_u32() as u64
            }));
            let next_grand = {
                let row = &mut blk_slice[165 * MLDSA_TRACE_WIDTH..166 * MLDSA_TRACE_WIDTH];
                row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
                fill_mul_operand_decomposition(row, poly_acc, hist_arr);
                for m in 0..6 {
                    fill_lane_bounded(row, m, w_fq.0[m], Q_MLDSA - 1, hist_arr)?;
                }
                for m in 6..8 {
                    fill_lane_bounded(row, m, 0, 0, hist_arr)?;
                }

                let mut st = [Val::ZERO; 16];
                st[0..8].copy_from_slice(&stmt_cur);
                st[8..14].copy_from_slice(&w.meta.weight);
                row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&st);
                p2_blk[p2_cursor] = st;
                p2_cursor += 1;
                perm.permute_mut(&mut st);
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&st);
                stmt_cur.copy_from_slice(&st[0..8]);

                fill_fq6_reduction(
                    row,
                    poly_acc,
                    true,
                    w_fq,
                    None,
                    &powers_desc,
                    grand_cur,
                    true,
                    hist_arr,
                )
            };
            debug_assert_eq!(p2_cursor, 166);

            // Steps 166 (`PRE_BLK_NOP`) & 167 (`PRE_BLK_END`): carry updated `stmt_cur` and `next_grand`.
            for r in 166..=167 {
                let row = &mut blk_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&stmt_cur);
                row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 6]
                    .copy_from_slice(&next_grand.to_koalabear());
            }
            // Step 166 (`PRE_BLK_NOP`): `poly_acc = next_grand`, `mul_hi` + strict `< Q_MLDSA` witness `(w_inv, b_max)`.
            {
                let row166 = &mut blk_slice[166 * MLDSA_TRACE_WIDTH..167 * MLDSA_TRACE_WIDTH];
                row166[COL_POLY_ACC_START..COL_POLY_ACC_START + 6]
                    .copy_from_slice(&next_grand.to_koalabear());
                fill_mul_operand_decomposition(row166, next_grand, hist_arr);
                for k in 0..6 {
                    let hi = (next_grand.0[k] >> 13) as u32;
                    let base = COL_LANES_START + k * LANE_STRIDE;
                    if hi == 1023 {
                        row166[base] = Val::ZERO;
                        row166[base + 1] = Val::ONE;
                    } else {
                        row166[base] = (Val::new(hi) - Val::new(1023)).inverse();
                        row166[base + 1] = Val::ZERO;
                    }
                }
            }
            wipe(&mut share_sponge);
            Ok(())
        })
        .collect();
    block_results?;

    // Fill inactive trailing rows (`active_rows..total_rows`) with final `(num_blocks, running_stmt, running_grand)`.
    let final_nb = Val::from_usize(num_blocks);
    let final_grand_kb = running_grand.to_koalabear();
    main_mat.as_mut_slice()[active_rows * MLDSA_TRACE_WIDTH..]
        .par_chunks_exact_mut(MLDSA_TRACE_WIDTH)
        .for_each(|row| {
            row[COL_BLOCK_IDX] = final_nb;
            row[COL_IS_ACTIVE] = Val::ZERO;
            row[COL_STMT_ACC_START..COL_STMT_ACC_START + 8].copy_from_slice(&running_stmt);
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 6].copy_from_slice(&final_grand_kb);
        });

    // Write accumulated Range13 histogram into `m_table[0..4]` on rows `0..2,048`.
    {
        let main_slice = main_mat.as_mut_slice();
        for r in 0..RANGE_TABLE_ACTIVE_ROWS {
            let row = &mut main_slice[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
            for t in 0..RANGE_TABLE_LANES {
                let count = hist_arr[r * RANGE_TABLE_LANES + t].load(Ordering::Relaxed);
                row[COL_TABLE_MULTS_START + t] = Val::new(count);
            }
        }
    }

    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs);
    Ok((main_mat, p2_mat, running_grand, running_stmt))
}

/// Proves an `ML-DSA-65` linear commitment statement and returns the unserialized
/// [`ZkStarkProofV3`] struct under `air_id`.
pub fn prove_mldsa_linear_relation_v3(
    air_id: u8,
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<ZkStarkProofV3, String> {
    if witnesses.len() != statement.num_blocks {
        return Err("WITNESS_BLOCK_COUNT_MISMATCH".into());
    }
    let public_values = statement.to_public_values()?;
    let (main_mat, p2_mat, grand_sum, stmt_digest) =
        generate_mldsa_koala_traces(witnesses, statement.alpha, statement.gamma)?;
    if stmt_digest != statement.stmt_digest {
        return Err("MLDSA_STMT_DIGEST_MISMATCH".into());
    }
    if grand_sum != statement.target_grand_sum {
        return Err("MLDSA_LINEAR_RELATION_UNSATISFIED".into());
    }

    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &public_values),
        (&air_p2, p2_mat, &[]),
    ];
    prove_logup_stark_v3(air_id, instances, &public_values)
}

fn prove_mldsa_linear_relation_v3_with_config(
    config: QtnStarkConfig,
    air_id: u8,
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<ZkStarkProofV3, String> {
    if witnesses.len() != statement.num_blocks {
        return Err("WITNESS_BLOCK_COUNT_MISMATCH".into());
    }
    let public_values = statement.to_public_values()?;
    let (main_mat, p2_mat, grand_sum, stmt_digest) =
        generate_mldsa_koala_traces(witnesses, statement.alpha, statement.gamma)?;
    if stmt_digest != statement.stmt_digest {
        return Err("MLDSA_STMT_DIGEST_MISMATCH".into());
    }
    if grand_sum != statement.target_grand_sum {
        return Err("MLDSA_LINEAR_RELATION_UNSATISFIED".into());
    }

    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &public_values),
        (&air_p2, p2_mat, &[]),
    ];
    prove_logup_stark_v3_with_config(config, air_id, instances, &public_values)
}

/// Proves an `ML-DSA-65` linear commitment statement under the 128-bit **Proven Johnson-Bound**
/// STARK configuration (`ZK-01`) and returns an unserialized [`ZkStarkProofV3`] struct.
pub fn prove_mldsa_linear_relation_v3_johnson(
    air_id: u8,
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<ZkStarkProofV3, String> {
    prove_mldsa_linear_relation_v3_with_config(
        prover_johnson_stark_config(),
        air_id,
        witnesses,
        statement,
    )
}

/// Proves an `ML-DSA-65` linear commitment statement under the 128-bit **Proven Johnson-Bound**
/// STARK configuration (`ZK-01`) and encodes canonical RFC 8949 CBOR [`ZkStarkProofV3`] bytes.
pub fn prove_mldsa_linear_relation_with_id_johnson(
    air_id: u8,
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<Vec<u8>, String> {
    let env = prove_mldsa_linear_relation_v3_johnson(air_id, witnesses, statement)?;
    cbor2::to_canonical_vec(&env).map_err(|e| format!("ZK_PROOF_V3_CBOR_ENCODE: {e}"))
}

/// Proves an `ML-DSA-65` linear commitment statement and wraps it in canonical RFC 8949 CBOR
/// [`ZkStarkProofV3`] bytes under `air_id` (using the 58-query Proven Johnson-Bound config for
/// `AIR_ID_SIGN_AND_SHARE` / `AIR_ID_SIGN_DISPUTE` slashing paths, `R2-ZK-01`).
pub fn prove_mldsa_linear_relation_with_id(
    air_id: u8,
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<Vec<u8>, String> {
    let env = if air_id == AIR_ID_SIGN_AND_SHARE
        || air_id == crate::stark_config::AIR_ID_SIGN_DISPUTE
    {
        prove_mldsa_linear_relation_v3_johnson(air_id, witnesses, statement)?
    } else {
        prove_mldsa_linear_relation_v3(air_id, witnesses, statement)?
    };
    cbor2::to_canonical_vec(&env).map_err(|e| format!("ZK_PROOF_V3_CBOR_ENCODE: {e}"))
}

/// Verifies an already-decoded [`ZkStarkProofV3`] struct for [`MlDsaKoalaAir`].
pub fn verify_mldsa_linear_relation_v3(
    expected_air_id: u8,
    env: &ZkStarkProofV3,
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_MLDSA_STATEMENT".into());
    }
    let public_values = statement.to_public_values()?;
    let h_main = MlDsaKoalaAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = MlDsaKoalaAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    verify_logup_stark_v3(expected_air_id, &instances, &public_values, env)
}

/// Verifies an already-decoded [`ZkStarkProofV3`] struct under the 128-bit **Proven Johnson-Bound**
/// STARK configuration (`ZK-01`).
pub fn verify_mldsa_linear_relation_v3_johnson(
    expected_air_id: u8,
    env: &ZkStarkProofV3,
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_MLDSA_STATEMENT".into());
    }
    let public_values = statement.to_public_values()?;
    let h_main = MlDsaKoalaAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = MlDsaKoalaAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    verify_logup_stark_v3_with_config(
        verifier_johnson_stark_config(),
        expected_air_id,
        &instances,
        &public_values,
        env,
    )
}

/// Verifies a serialized [`ZkStarkProofV3`] proof under the 128-bit **Proven Johnson-Bound**
/// STARK configuration (`ZK-01`).
pub fn verify_mldsa_linear_relation_with_id_johnson(
    expected_air_id: u8,
    proof_bytes: &[u8],
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_MLDSA_STATEMENT".into());
    }
    let public_values = statement.to_public_values()?;
    let h_main = MlDsaKoalaAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = MlDsaKoalaAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = MlDsaKoalaAir::new();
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

/// Verifies a serialized [`ZkStarkProofV3`] proof for [`MlDsaKoalaAir`] (enforcing the 58-query
/// Proven Johnson-Bound config for `AIR_ID_SIGN_AND_SHARE` / `AIR_ID_SIGN_DISPUTE`, `R2-ZK-01`).
pub fn verify_mldsa_linear_relation_with_id(
    expected_air_id: u8,
    proof_bytes: &[u8],
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_MLDSA_STATEMENT".into());
    }
    let public_values = statement.to_public_values()?;
    let h_main = MlDsaKoalaAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = MlDsaKoalaAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    let cfg = if expected_air_id == AIR_ID_SIGN_AND_SHARE
        || expected_air_id == crate::stark_config::AIR_ID_SIGN_DISPUTE
    {
        verifier_johnson_stark_config()
    } else {
        crate::stark_config::verifier_stark_config()
    };
    verify_logup_stark_with_config(cfg, expected_air_id, &instances, &public_values, proof_bytes)
}

/// Classifies authenticated proof bytes for [`MlDsaKoalaAir`] slashing evidence without false-slashing
/// on verifier configuration faults (enforcing 58-query Proven Johnson Bound on slashing AIRs, `R2-ZK-01`).
pub(crate) fn classify_mldsa_linear_relation_mismatch(
    expected_air_id: u8,
    proof_bytes: &[u8],
    statement: &MlDsaPublicStatement,
    max_proof_bytes: usize,
) -> Result<bool, String> {
    if statement.num_blocks == 0 {
        return Err("EMPTY_MLDSA_STATEMENT".into());
    }
    let public_values = statement.to_public_values()?;
    let h_main = MlDsaKoalaAir::trace_height_for_blocks(statement.num_blocks);
    let h_p2 = MlDsaKoalaAir::p2_trace_height_for_blocks(statement.num_blocks);
    let air_main = MlDsaKoalaAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, h_main, &public_values),
        (&air_p2, h_p2, &[]),
    ];
    let cfg = if expected_air_id == AIR_ID_SIGN_AND_SHARE
        || expected_air_id == crate::stark_config::AIR_ID_SIGN_DISPUTE
    {
        verifier_johnson_stark_config()
    } else {
        crate::stark_config::verifier_stark_config()
    };
    classify_logup_stark_mismatch_with_config(
        cfg,
        expected_air_id,
        &instances,
        &public_values,
        proof_bytes,
        max_proof_bytes,
    )
}

/// Default `prove_mldsa_linear_relation` helper (uses [`AIR_ID_SIGN_AND_SHARE`]).
pub fn prove_mldsa_linear_relation(
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<Vec<u8>, String> {
    prove_mldsa_linear_relation_with_id(AIR_ID_SIGN_AND_SHARE, witnesses, statement)
}

/// Default `verify_mldsa_linear_relation` helper (uses [`AIR_ID_SIGN_AND_SHARE`]).
pub fn verify_mldsa_linear_relation(
    proof_bytes: &[u8],
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    verify_mldsa_linear_relation_with_id(AIR_ID_SIGN_AND_SHARE, proof_bytes, statement)
}
