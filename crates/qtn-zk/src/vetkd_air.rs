//! Plonky3 Zero-Knowledge STARK AIR (`VetKdLinearAir`) for `PQ-vetKD`
//! (`Q_C = 2^52 - 4,095`, `2 * K_IBE = 20` polynomials = `5,120` coeffs/share).
//!
//! Uses 2-limb base-`2^26` exact modular reduction (`2^52 ≡ 4,095 mod Q_C`) inside Goldilocks
//! (`p = 2^64 - 2^32 + 1`, zero overflow) with `3` independent bivariate `(alpha, gamma)`
//! challenges (`(275 / Q_C)^3 < 2^-131.6` Schwartz-Zippel soundness) with separately estimated FRI error
//! and full zero-knowledge hiding.
//!
//! Powers `ReshareDealAir` and `ReshareAccAir` for `ThresholdKeySlot::VetKd`.

use crate::field_ext::{
    add_qc, mul_qc, split_qc_26, VETKD_LIMB_BASE, VETKD_MOD_OFFSET, VETKD_NUM_CHALLENGES,
};
use crate::mldsa_air::{GoldilocksPoseidon2Air8, P2_NUM_COLS};
use crate::poseidon::{
    poseidon2_8_air_constants, salt_bytes_to_limbs, StatementBlockMeta, P2_RATE, P2_WIDTH, Q_VETKD,
    VETKD_COEFFS, VETKD_NUM_POLYS,
};
use crate::stark_config::{prover_stark_config, verifier_stark_config, QtnStarkProof};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::Goldilocks;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::Poseidon2Air;
use p3_uni_stark::{prove, verify, SubAirBuilder};
use zeroize::Zeroize;

#[path = "pair.rs"]
pub mod pair;
#[path = "vetkd_share.rs"]
pub mod share;
const P2_POST_OFFSET: usize = P2_NUM_COLS - P2_WIDTH;

// Phase selector offsets (10 one-hot booleans).
const SEL_START: usize = P2_NUM_COLS;
const S_STMT_HDR: usize = SEL_START;
const S_SHARE_HDR: usize = SEL_START + 1;
const S_COEFF: usize = SEL_START + 2;
const S_POLY_FOLD: usize = SEL_START + 3;
const S_SALT0: usize = SEL_START + 4;
const S_SALT1: usize = SEL_START + 5;
const S_STMT_COM: usize = SEL_START + 6;
const S_STMT_W0: usize = SEL_START + 7;
const S_STMT_W1: usize = SEL_START + 8;
const S_PAD: usize = SEL_START + 9;
const NUM_SELS: usize = 10;

// Control counters (3 cols).
const CTRL_START: usize = SEL_START + NUM_SELS;
const COL_BLOCK_IDX: usize = CTRL_START;
const COL_POLY_IDX: usize = CTRL_START + 1;
const COL_SUB_STEP: usize = CTRL_START + 2;

// Running state columns (30 cols: 3 challenges x 2 limbs = 6 elems per accumulator).
const STMT_STATE_START: usize = CTRL_START + 3; // 8 cols
const POLY_ACC_START: usize = STMT_STATE_START + P2_WIDTH; // 6 cols
const BLOCK_ACC_START: usize = POLY_ACC_START + 6; // 6 cols
const GRAND_SUM_START: usize = BLOCK_ACC_START + 6; // 6 cols
const W_BUF_START: usize = GRAND_SUM_START + 6; // 4 cols

// 4 coeff / salt lanes x 20 cols = 80 cols.
// Layout per lane:
// - d[0..4]:   4 base-8 limbs (12 bits = x_lo)
// - d[4..8]:   4 base-8 limbs (12 bits)
// - d[8]:      1 base-4 limb  (2 bits)  -> x_mid = 14 bits, x_0 = x_lo + 2^12*x_mid (26 bits)
// - d[9..17]:  8 base-8 limbs (24 bits)
// - d[17]:     1 base-4 limb  (2 bits)  -> x_1 = 26 bits, coeff = x_0 + 2^26*x_1 (52 bits)
// - w, b:      2 cols enforcing x_hi == 2^40 - 1 => x_lo == 0 (strict `< Q_C = 2^52 - 4095`)
// On S_SALT0/S_SALT1: `salt_u32 = x_0 + 2^26 * (d[9] + 8 * d[10])`, d[11..18] == 0 (32 bits exact).
const LANE_STRIDE: usize = 20;
const LANES_START: usize = W_BUF_START + 4;

// 3 independent Z_{Q_C} challenges x 57 cols = 171 cols:
// - z0: 9 cols (8 base-8 + 1 base-4 = 26 bits)
// - z1: 9 cols (8 base-8 + 1 base-4 = 26 bits)
// - q0: 9 cols (8 base-8 + 1 base-4 = 26 bits)
// - q1: 10 cols (10 base-8 = 30 bits)
// - k0: 10 cols (10 base-8 = 30 bits)
// - k1: 10 cols (10 base-8 = 30 bits)
const LIMB26_COLS: usize = 9;
const LIMB30_COLS: usize = 10;
const CH_STRIDE: usize = 3 * LIMB26_COLS + 3 * LIMB30_COLS; // 57 cols
const CH_START: usize = LANES_START + P2_RATE * LANE_STRIDE;

/// Total trace width of [`VetKdLinearAir`] (`388` columns).
pub const VETKD_TRACE_WIDTH: usize = CH_START + VETKD_NUM_CHALLENGES * CH_STRIDE;

const SUB_STEPS_PER_POLY: usize = 256 / P2_RATE; // 64
/// Exact rows consumed by one block (`1 + 1 + 20*(64 + 1) + 2 + 3 = 1,307`).
pub const VETKD_ROWS_PER_BLOCK: usize =
    1 + 1 + VETKD_NUM_POLYS * (SUB_STEPS_PER_POLY + 1) + 2 + 3;

const X_HI_MAX: u64 = (1u64 << 40) - 1;

// Public value layout (`41` Goldilocks elements).
const PI_NUM_BLOCKS: usize = 0;
const PI_STMT_DIGEST: usize = 1; // 4 elems
const PI_TARGET_SUM: usize = 5; // 6 elems (3 x (lo, hi))
const PI_ALPHA1: usize = 11; // 6 elems
const PI_ALPHA2: usize = 17; // 6 elems
const PI_ALPHA3: usize = 23; // 6 elems
const PI_ALPHA4: usize = 29; // 6 elems
const PI_GAMMA: usize = 35; // 6 elems
pub const VETKD_NUM_PUBLIC_VALUES: usize = 41;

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
    pub stmt_digest: [Goldilocks; 4],
    pub target_grand_sum: [u64; VETKD_NUM_CHALLENGES],
    pub alphas: [u64; VETKD_NUM_CHALLENGES],
    pub gammas: [u64; VETKD_NUM_CHALLENGES],
}

pub fn qc_triple_to_limbs(vals: [u64; VETKD_NUM_CHALLENGES]) -> [Goldilocks; 6] {
    let mut out = [Goldilocks::ZERO; 6];
    for ch in 0..VETKD_NUM_CHALLENGES {
        let (lo, hi) = split_qc_26(vals[ch] % Q_VETKD);
        out[2 * ch] = Goldilocks::new(lo);
        out[2 * ch + 1] = Goldilocks::new(hi);
    }
    out
}

impl VetKdPublicStatement {
    pub fn to_public_values(&self) -> Vec<Goldilocks> {
        let a1 = self.alphas;
        let a2: [u64; 3] = core::array::from_fn(|i| mul_qc(a1[i], a1[i]));
        let a3: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a1[i]));
        let a4: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a2[i]));
        let mut pi = Vec::with_capacity(VETKD_NUM_PUBLIC_VALUES);
        pi.push(Goldilocks::from_usize(self.num_blocks));
        pi.extend_from_slice(&self.stmt_digest);
        pi.extend_from_slice(&qc_triple_to_limbs(self.target_grand_sum));
        pi.extend_from_slice(&qc_triple_to_limbs(a1));
        pi.extend_from_slice(&qc_triple_to_limbs(a2));
        pi.extend_from_slice(&qc_triple_to_limbs(a3));
        pi.extend_from_slice(&qc_triple_to_limbs(a4));
        pi.extend_from_slice(&qc_triple_to_limbs(self.gammas));
        debug_assert_eq!(pi.len(), VETKD_NUM_PUBLIC_VALUES);
        pi
    }
}

/// Plonky3 AIR enforcing Poseidon2 openings, canonical `[0, Q_C)` coefficient bounds, and
/// private weighted `Z_{Q_C}` linear commitment relations for `PQ-vetKD`.
#[derive(Clone)]
pub struct VetKdLinearAir {
    p2_air: GoldilocksPoseidon2Air8,
}

impl Default for VetKdLinearAir {
    fn default() -> Self {
        Self::new()
    }
}

impl VetKdLinearAir {
    pub fn new() -> Self {
        Self {
            p2_air: Poseidon2Air::new(poseidon2_8_air_constants()),
        }
    }
}

impl BaseAir<Goldilocks> for VetKdLinearAir {
    fn width(&self) -> usize {
        VETKD_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        VETKD_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(8)
    }
}

#[inline]
fn assert_base8_digit<AB: AirBuilder>(builder: &mut AB, d: AB::Var) {
    let x: AB::Expr = d.into();
    let p0 = x.clone() * (x.clone() - AB::Expr::ONE);
    let p1 = (x.clone() - AB::Expr::TWO) * (x.clone() - AB::Expr::from_u32(3));
    let p2 = (x.clone() - AB::Expr::from_u32(4)) * (x.clone() - AB::Expr::from_u32(5));
    let p3 = (x.clone() - AB::Expr::from_u32(6)) * (x - AB::Expr::from_u32(7));
    builder.assert_zero((p0 * p1) * (p2 * p3));
}

#[inline]
fn assert_base4_digit<AB: AirBuilder>(builder: &mut AB, d: AB::Var) {
    let x: AB::Expr = d.into();
    let p0 = x.clone() * (x.clone() - AB::Expr::ONE);
    let p1 = (x.clone() - AB::Expr::TWO) * (x - AB::Expr::from_u32(3));
    builder.assert_zero(p0 * p1);
}

#[inline]
fn reconstruct_base8<AB: AirBuilder>(row: &[AB::Var], start: usize, len: usize) -> AB::Expr {
    let mut acc = AB::Expr::ZERO;
    let mut scale = 1u64;
    for k in 0..len {
        acc += AB::Expr::from_u64(scale) * row[start + k];
        scale <<= 3;
    }
    acc
}

/// Reconstructs `(x_lo_12, x_hi_40, x0_26, x1_26, full_52)` from a 20-column coeff lane.
#[inline]
fn lane_vetkd_exprs<AB: AirBuilder, const BASE: usize>(
    row: &[AB::Var],
    lane: usize,
) -> (AB::Expr, AB::Expr, AB::Expr, AB::Expr, AB::Expr) {
    let base = BASE + lane * LANE_STRIDE;
    let x_lo = reconstruct_base8::<AB>(row, base, 4); // 12 bits
    let x_mid = reconstruct_base8::<AB>(row, base + 4, 5); // 4*3 + 2 = 14 bits
    let x0 = x_lo.clone() + AB::Expr::from_u64(1 << 12) * x_mid.clone(); // 26 bits
    let x1 = reconstruct_base8::<AB>(row, base + 9, 9); // 8*3 + 2 = 26 bits
    let x_hi = x_mid + AB::Expr::from_u64(1 << 14) * x1.clone(); // 40 bits
    let full = x0.clone() + AB::Expr::from_u64(VETKD_LIMB_BASE) * x1.clone(); // 52 bits
    (x_lo, x_hi, x0, x1, full)
}

/// Reconstructs a 32-bit salt limb from the first 11 digits of a coeff/salt lane.
#[inline]
fn lane_salt_u32_expr<AB: AirBuilder, const BASE: usize>(row: &[AB::Var], lane: usize) -> AB::Expr {
    let base = BASE + lane * LANE_STRIDE;
    let low26 = reconstruct_base8::<AB>(row, base, 9); // 8*3 + 2 = 26 bits
    let hi6 = AB::Expr::from(row[base + 9]) + AB::Expr::from_u64(8) * row[base + 10];
    low26 + AB::Expr::from_u64(VETKD_LIMB_BASE) * hi6
}

/// Reconstructs a 26-bit value from `8` base-8 limbs + `1` base-4 limb (9 cols).
#[inline]
fn eval_limb26<AB: AirBuilder>(builder: &mut AB, row: &[AB::Var], start: usize) -> AB::Expr {
    for k in 0..8 {
        assert_base8_digit(builder, row[start + k]);
    }
    assert_base4_digit(builder, row[start + 8]);
    reconstruct_base8::<AB>(row, start, 9)
}

/// Reconstructs a 30-bit value from `10` base-8 limbs (10 cols).
#[inline]
fn eval_limb30<AB: AirBuilder>(builder: &mut AB, row: &[AB::Var], start: usize) -> AB::Expr {
    for k in 0..10 {
        assert_base8_digit(builder, row[start + k]);
    }
    reconstruct_base8::<AB>(row, start, 10)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn assert_qc_reduction<AB: AirBuilder>(
    builder: &mut AB,
    sel: AB::Expr,
    p0: AB::Expr,
    p1: AB::Expr,
    p2: AB::Expr,
    z0: &AB::Expr,
    z1: &AB::Expr,
    q0: &AB::Expr,
    q1: &AB::Expr,
    k0: &AB::Expr,
    k1: &AB::Expr,
) {
    let c4095 = AB::Expr::from_u64(VETKD_MOD_OFFSET);
    let b = AB::Expr::from_u64(VETKD_LIMB_BASE);
    builder.assert_zero(
        sel.clone() * (p0 + c4095.clone() * q0.clone() - z0.clone() - b.clone() * k0.clone()),
    );
    builder.assert_zero(
        sel.clone()
            * (p1 + c4095 * q1.clone() + k0.clone() - z1.clone() - b.clone() * k1.clone()),
    );
    builder.assert_zero(sel * (p2 + k1.clone() - q0.clone() - b * q1.clone()));
}

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for VetKdLinearAir {
    fn eval(&self, builder: &mut AB) {
        // 1. Embedded width-8 Poseidon2 permutation on columns 0..94.
        {
            let mut p2_builder =
                SubAirBuilder::<_, GoldilocksPoseidon2Air8, AB::Var>::new(builder, 0..P2_NUM_COLS);
            self.p2_air.eval(&mut p2_builder);
        }

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();

        let num_blocks_pi: AB::Expr = pis[PI_NUM_BLOCKS].into();
        let stmt_digest_pi: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_STMT_DIGEST + i].into());
        let target_sum_pi: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_TARGET_SUM + i].into());
        let a1: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA1 + i].into());
        let a2: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA2 + i].into());
        let a3: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA3 + i].into());
        let a4: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA4 + i].into());
        let gamma: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_GAMMA + i].into());

        // 2. Phase selectors are one-hot booleans.
        let mut sel_sum = AB::Expr::ZERO;
        for s_idx in SEL_START..(SEL_START + NUM_SELS) {
            let s: AB::Expr = local[s_idx].into();
            builder.assert_bool(s.clone());
            sel_sum += s;
        }
        builder.assert_eq(sel_sum, AB::Expr::ONE);

        let s_stmt_hdr: AB::Expr = local[S_STMT_HDR].into();
        let s_share_hdr: AB::Expr = local[S_SHARE_HDR].into();
        let s_coeff: AB::Expr = local[S_COEFF].into();
        let s_poly_fold: AB::Expr = local[S_POLY_FOLD].into();
        let s_salt0: AB::Expr = local[S_SALT0].into();
        let s_salt1: AB::Expr = local[S_SALT1].into();
        let s_stmt_com: AB::Expr = local[S_STMT_COM].into();
        let s_stmt_w0: AB::Expr = local[S_STMT_W0].into();
        let s_stmt_w1: AB::Expr = local[S_STMT_W1].into();
        let s_pad: AB::Expr = local[S_PAD].into();
        let s_salt_any = s_salt0.clone() + s_salt1.clone();

        // 3. Digit range checks on 4 coeff/salt lanes + canonical `< Q_C` & 32-bit salt checks.
        let mut local_c0: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut local_c1: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut next_coeffs: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut next_salts: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);

        for lane in 0..P2_RATE {
            let base = LANES_START + lane * LANE_STRIDE;
            for k in 0..8 {
                assert_base8_digit(builder, local[base + k]);
            }
            assert_base4_digit(builder, local[base + 8]);
            for k in 9..17 {
                assert_base8_digit(builder, local[base + k]);
            }
            assert_base4_digit(builder, local[base + 17]);

            let (x_lo, x_hi, x0, x1, _) = lane_vetkd_exprs::<AB, LANES_START>(local, lane);
            let (_, _, _, _, next_full) = lane_vetkd_exprs::<AB, LANES_START>(next, lane);
            local_c0[lane] = x0;
            local_c1[lane] = x1;
            next_coeffs[lane] = next_full;
            next_salts[lane] = lane_salt_u32_expr::<AB, LANES_START>(next, lane);

            // Strict `< Q_C = 2^52 - 4095` on S_COEFF rows.
            let w: AB::Expr = local[base + 18].into();
            let b: AB::Expr = local[base + 19].into();
            builder.assert_zero(
                s_coeff.clone()
                    * ((x_hi - AB::Expr::from_u64(X_HI_MAX)) * w + b.clone() - AB::Expr::ONE),
            );
            builder.assert_zero(s_coeff.clone() * b.clone() * (b.clone() - AB::Expr::ONE));
            builder.assert_zero(s_coeff.clone() * b * x_lo);

            // Zero upper limbs d[11..18] on salt rows so salt limbs are strictly `< 2^32`.
            for k in 11..18 {
                builder.assert_zero(s_salt_any.clone() * local[base + k].into());
            }
        }

        // 4. Per-challenge 2-limb reduction witnesses `(z0, z1, q0, q1, k0, k1)`.
        let mut z0_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut z1_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut q0_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut q1_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut k0_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut k1_ch: [AB::Expr; 3] = core::array::from_fn(|_| AB::Expr::ZERO);

        for ch in 0..VETKD_NUM_CHALLENGES {
            let base = CH_START + ch * CH_STRIDE;
            z0_ch[ch] = eval_limb26(builder, local, base);
            z1_ch[ch] = eval_limb26(builder, local, base + LIMB26_COLS);
            q0_ch[ch] = eval_limb26(builder, local, base + 2 * LIMB26_COLS);
            q1_ch[ch] = eval_limb30(builder, local, base + 3 * LIMB26_COLS);
            k0_ch[ch] = eval_limb30(builder, local, base + 3 * LIMB26_COLS + LIMB30_COLS);
            k1_ch[ch] = eval_limb30(builder, local, base + 3 * LIMB26_COLS + 2 * LIMB30_COLS);
        }

        // 5. Poseidon2 capacity & rate-zeroing invariants.
        let s_stmt_any =
            s_stmt_hdr.clone() + s_stmt_com.clone() + s_stmt_w0.clone() + s_stmt_w1.clone();
        for m in P2_RATE..P2_WIDTH {
            builder.assert_zero(
                s_stmt_any.clone() * (local[m].into() - local[STMT_STATE_START + m].into()),
            );
            builder.assert_zero(s_share_hdr.clone() * local[m].into());
        }
        builder.assert_zero(
            s_stmt_w1.clone() * (local[2].into() - local[STMT_STATE_START + 2].into()),
        );
        builder.assert_zero(
            s_stmt_w1.clone() * (local[3].into() - local[STMT_STATE_START + 3].into()),
        );

        // 6. Per-challenge mod-Q_C equations on `S_COEFF`, `S_POLY_FOLD`, and `S_STMT_W1`.
        let weight_cur: [AB::Expr; 6] = [
            local[W_BUF_START].into(),
            local[W_BUF_START + 1].into(),
            local[W_BUF_START + 2].into(),
            local[W_BUF_START + 3].into(),
            local[0].into() - local[STMT_STATE_START].into(),
            local[1].into() - local[STMT_STATE_START + 1].into(),
        ];

        for ch in 0..VETKD_NUM_CHALLENGES {
            let i0 = 2 * ch;
            let i1 = 2 * ch + 1;
            let p_lo: AB::Expr = local[POLY_ACC_START + i0].into();
            let p_hi: AB::Expr = local[POLY_ACC_START + i1].into();
            let b_lo: AB::Expr = local[BLOCK_ACC_START + i0].into();
            let b_hi: AB::Expr = local[BLOCK_ACC_START + i1].into();
            let g_lo: AB::Expr = local[GRAND_SUM_START + i0].into();
            let g_hi: AB::Expr = local[GRAND_SUM_START + i1].into();

            // 6a. S_COEFF: poly_acc * a4 + c0 * a3 + c1 * a2 + c2 * a1 + c3 (mod Q_C)
            let p0_c = p_lo.clone() * a4[i0].clone()
                + local_c0[0].clone() * a3[i0].clone()
                + local_c0[1].clone() * a2[i0].clone()
                + local_c0[2].clone() * a1[i0].clone()
                + local_c0[3].clone();
            let p1_c = (p_lo.clone() * a4[i1].clone() + p_hi.clone() * a4[i0].clone())
                + (local_c0[0].clone() * a3[i1].clone() + local_c1[0].clone() * a3[i0].clone())
                + (local_c0[1].clone() * a2[i1].clone() + local_c1[1].clone() * a2[i0].clone())
                + (local_c0[2].clone() * a1[i1].clone() + local_c1[2].clone() * a1[i0].clone())
                + local_c1[3].clone();
            let p2_c = p_hi.clone() * a4[i1].clone()
                + local_c1[0].clone() * a3[i1].clone()
                + local_c1[1].clone() * a2[i1].clone()
                + local_c1[2].clone() * a1[i1].clone();
            assert_qc_reduction(
                builder,
                s_coeff.clone(),
                p0_c,
                p1_c,
                p2_c,
                &z0_ch[ch],
                &z1_ch[ch],
                &q0_ch[ch],
                &q1_ch[ch],
                &k0_ch[ch],
                &k1_ch[ch],
            );

            // 6b. S_POLY_FOLD: block_acc * gamma + poly_acc (mod Q_C)
            let p0_f = b_lo.clone() * gamma[i0].clone() + p_lo;
            let p1_f = b_lo.clone() * gamma[i1].clone() + b_hi.clone() * gamma[i0].clone() + p_hi;
            let p2_f = b_hi.clone() * gamma[i1].clone();
            assert_qc_reduction(
                builder,
                s_poly_fold.clone(),
                p0_f,
                p1_f,
                p2_f,
                &z0_ch[ch],
                &z1_ch[ch],
                &q0_ch[ch],
                &q1_ch[ch],
                &k0_ch[ch],
                &k1_ch[ch],
            );

            // 6c. S_STMT_W1: grand_sum + W * block_acc (mod Q_C)
            let w_lo = weight_cur[i0].clone();
            let w_hi = weight_cur[i1].clone();
            let p0_g = g_lo + w_lo.clone() * b_lo.clone();
            let p1_g = g_hi + w_lo * b_hi.clone() + w_hi.clone() * b_lo;
            let p2_g = w_hi * b_hi;
            assert_qc_reduction(
                builder,
                s_stmt_w1.clone(),
                p0_g,
                p1_g,
                p2_g,
                &z0_ch[ch],
                &z1_ch[ch],
                &q0_ch[ch],
                &q1_ch[ch],
                &k0_ch[ch],
                &k1_ch[ch],
            );
        }

        // 7. Boundary constraints.
        {
            let mut first = builder.when_first_row();
            first.assert_eq(local[S_STMT_HDR], AB::Expr::ONE);
            first.assert_zero(local[COL_BLOCK_IDX]);
            for m in 0..P2_WIDTH {
                first.assert_zero(local[STMT_STATE_START + m]);
            }
            for k in 0..6 {
                first.assert_zero(local[GRAND_SUM_START + k]);
            }
        }
        {
            let mut last = builder.when_last_row();
            last.assert_eq(local[S_PAD], AB::Expr::ONE);
            last.assert_eq(local[COL_BLOCK_IDX], num_blocks_pi);
            for m in 0..4 {
                last.assert_eq(local[STMT_STATE_START + m], stmt_digest_pi[m].clone());
            }
            for k in 0..6 {
                last.assert_eq(local[GRAND_SUM_START + k], target_sum_pi[k].clone());
            }
        }

        // 8. Row-to-row state-machine transitions.
        let mut tr = builder.when_transition();

        let next_s_stmt_hdr: AB::Expr = next[S_STMT_HDR].into();
        let next_s_share_hdr: AB::Expr = next[S_SHARE_HDR].into();
        let next_s_coeff: AB::Expr = next[S_COEFF].into();
        let next_s_poly_fold: AB::Expr = next[S_POLY_FOLD].into();
        let next_s_salt0: AB::Expr = next[S_SALT0].into();
        let next_s_salt1: AB::Expr = next[S_SALT1].into();
        let next_s_stmt_com: AB::Expr = next[S_STMT_COM].into();
        let next_s_stmt_w0: AB::Expr = next[S_STMT_W0].into();
        let next_s_stmt_w1: AB::Expr = next[S_STMT_W1].into();
        let next_s_pad: AB::Expr = next[S_PAD].into();

        // 8a. S_STMT_HDR -> S_SHARE_HDR
        tr.assert_zero(s_stmt_hdr.clone() * (next_s_share_hdr - AB::Expr::ONE));
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_stmt_hdr.clone()
                    * (next[STMT_STATE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_stmt_hdr.clone()
                    * (next[m].into() - (local[m].into() - local[STMT_STATE_START + m].into())),
            );
        }

        // 8b. S_SHARE_HDR -> S_COEFF
        tr.assert_zero(s_share_hdr.clone() * (next_s_coeff.clone() - AB::Expr::ONE));
        tr.assert_zero(s_share_hdr.clone() * next[COL_POLY_IDX].into());
        tr.assert_zero(s_share_hdr.clone() * next[COL_SUB_STEP].into());
        for k in 0..6 {
            tr.assert_zero(s_share_hdr.clone() * next[POLY_ACC_START + k].into());
            tr.assert_zero(s_share_hdr.clone() * next[BLOCK_ACC_START + k].into());
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_share_hdr.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into() - next_coeffs[m].clone()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_share_hdr.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }

        // 8c. S_COEFF -> S_COEFF | S_POLY_FOLD
        tr.assert_zero(
            s_coeff.clone() * (next_s_coeff.clone() + next_s_poly_fold.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_coeff.clone()
                * next_s_poly_fold.clone()
                * (local[COL_SUB_STEP].into() - AB::Expr::from_usize(SUB_STEPS_PER_POLY - 1)),
        );
        tr.assert_zero(
            s_coeff.clone()
                * next_s_coeff.clone()
                * (next[COL_SUB_STEP].into() - local[COL_SUB_STEP].into() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_coeff.clone() * (next[COL_POLY_IDX].into() - local[COL_POLY_IDX].into()),
        );
        for ch in 0..VETKD_NUM_CHALLENGES {
            tr.assert_zero(
                s_coeff.clone() * (next[POLY_ACC_START + 2 * ch].into() - z0_ch[ch].clone()),
            );
            tr.assert_zero(
                s_coeff.clone() * (next[POLY_ACC_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
            );
        }
        for k in 0..6 {
            tr.assert_zero(
                s_coeff.clone()
                    * (next[BLOCK_ACC_START + k].into() - local[BLOCK_ACC_START + k].into()),
            );
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_coeff.clone()
                    * next_s_coeff.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into() - next_coeffs[m].clone()),
            );
            tr.assert_zero(
                s_coeff.clone()
                    * next_s_poly_fold.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_coeff.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }

        // 8d. S_POLY_FOLD -> S_COEFF | S_SALT0
        tr.assert_zero(
            s_poly_fold.clone() * (next_s_coeff.clone() + next_s_salt0.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_poly_fold.clone()
                * next_s_salt0.clone()
                * (local[COL_POLY_IDX].into() - AB::Expr::from_usize(VETKD_NUM_POLYS - 1)),
        );
        tr.assert_zero(
            s_poly_fold.clone()
                * next_s_coeff.clone()
                * (next[COL_POLY_IDX].into() - local[COL_POLY_IDX].into() - AB::Expr::ONE),
        );
        tr.assert_zero(s_poly_fold.clone() * next_s_coeff.clone() * next[COL_SUB_STEP].into());
        for k in 0..6 {
            tr.assert_zero(
                s_poly_fold.clone() * next_s_coeff.clone() * next[POLY_ACC_START + k].into(),
            );
        }
        for ch in 0..VETKD_NUM_CHALLENGES {
            tr.assert_zero(
                s_poly_fold.clone() * (next[BLOCK_ACC_START + 2 * ch].into() - z0_ch[ch].clone()),
            );
            tr.assert_zero(
                s_poly_fold.clone()
                    * (next[BLOCK_ACC_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
            );
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_poly_fold.clone()
                    * next_s_coeff.clone()
                    * (next[m].into() - local[m].into() - next_coeffs[m].clone()),
            );
            tr.assert_zero(
                s_poly_fold.clone()
                    * next_s_salt0.clone()
                    * (next[m].into() - local[m].into() - next_salts[m].clone()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(s_poly_fold.clone() * (next[m].into() - local[m].into()));
        }

        // 8e. S_SALT0 -> S_SALT1
        tr.assert_zero(s_salt0.clone() * (next_s_salt1.clone() - AB::Expr::ONE));
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_salt0.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into() - next_salts[m].clone()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(s_salt0.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()));
        }

        // 8f. S_SALT1 -> S_STMT_COM
        tr.assert_zero(s_salt1.clone() * (next_s_stmt_com.clone() - AB::Expr::ONE));
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_salt1.clone()
                    * (next[m].into()
                        - local[STMT_STATE_START + m].into()
                        - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_salt1.clone() * (next[m].into() - local[STMT_STATE_START + m].into()),
            );
        }

        // 8g. S_STMT_COM -> S_STMT_W0
        tr.assert_zero(s_stmt_com.clone() * (next_s_stmt_w0.clone() - AB::Expr::ONE));
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_stmt_com.clone()
                    * (next[STMT_STATE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }

        // 8h. S_STMT_W0 -> S_STMT_W1
        tr.assert_zero(s_stmt_w0.clone() * (next_s_stmt_w1.clone() - AB::Expr::ONE));
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_stmt_w0.clone()
                    * (next[STMT_STATE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_stmt_w0.clone()
                    * (next[W_BUF_START + m].into()
                        - (local[m].into() - local[STMT_STATE_START + m].into())),
            );
        }

        // 8i. S_STMT_W1 -> S_STMT_HDR | S_PAD
        tr.assert_zero(
            s_stmt_w1.clone() * (next_s_stmt_hdr + next_s_pad.clone() - AB::Expr::ONE),
        );
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_stmt_w1.clone()
                    * (next[STMT_STATE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for ch in 0..VETKD_NUM_CHALLENGES {
            tr.assert_zero(
                s_stmt_w1.clone() * (next[GRAND_SUM_START + 2 * ch].into() - z0_ch[ch].clone()),
            );
            tr.assert_zero(
                s_stmt_w1.clone()
                    * (next[GRAND_SUM_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
            );
        }
        tr.assert_zero(
            s_stmt_w1.clone()
                * (next[COL_BLOCK_IDX].into() - local[COL_BLOCK_IDX].into() - AB::Expr::ONE),
        );

        // 8j. S_PAD -> S_PAD
        tr.assert_zero(s_pad.clone() * (next_s_pad - AB::Expr::ONE));

        // 8k. Shared state preservation.
        let keep_stmt = s_share_hdr.clone()
            + s_coeff.clone()
            + s_poly_fold.clone()
            + s_salt0.clone()
            + s_salt1.clone()
            + s_pad.clone();
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                keep_stmt.clone()
                    * (next[STMT_STATE_START + m].into() - local[STMT_STATE_START + m].into()),
            );
        }
        let keep_block_acc =
            s_salt0.clone() + s_salt1.clone() + s_stmt_com.clone() + s_stmt_w0.clone();
        for k in 0..6 {
            tr.assert_zero(
                keep_block_acc.clone()
                    * (next[BLOCK_ACC_START + k].into() - local[BLOCK_ACC_START + k].into()),
            );
        }
        let keep_grand_and_block = AB::Expr::ONE - s_stmt_w1;
        tr.assert_zero(
            keep_grand_and_block.clone()
                * (next[COL_BLOCK_IDX].into() - local[COL_BLOCK_IDX].into()),
        );
        for k in 0..6 {
            tr.assert_zero(
                keep_grand_and_block.clone()
                    * (next[GRAND_SUM_START + k].into() - local[GRAND_SUM_START + k].into()),
            );
        }
    }
}

fn fill_limb26(row: &mut [Goldilocks], start: usize, mut val: u64) {
    debug_assert!(val < VETKD_LIMB_BASE);
    for k in 0..8 {
        row[start + k] = Goldilocks::new(val & 7);
        val >>= 3;
    }
    row[start + 8] = Goldilocks::new(val & 3);
    debug_assert_eq!(val >> 2, 0);
}

fn fill_limb30(row: &mut [Goldilocks], start: usize, mut val: u64) {
    debug_assert!(val < (1u64 << 30));
    for k in 0..10 {
        row[start + k] = Goldilocks::new(val & 7);
        val >>= 3;
    }
    debug_assert_eq!(val, 0);
}

fn fill_vetkd_coeff_lane<const BASE: usize>(row: &mut [Goldilocks], lane: usize, coeff: u64) {
    debug_assert!(coeff < Q_VETKD);
    let base = BASE + lane * LANE_STRIDE;
    let (x0, x1) = split_qc_26(coeff);
    fill_limb26(row, base, x0);
    fill_limb26(row, base + 9, x1);

    let x_hi = coeff >> 12;
    if x_hi == X_HI_MAX {
        row[base + 18] = Goldilocks::ZERO;
        row[base + 19] = Goldilocks::ONE;
    } else {
        let diff = Goldilocks::new(x_hi) - Goldilocks::new(X_HI_MAX);
        row[base + 18] = diff.inverse();
        row[base + 19] = Goldilocks::ZERO;
    }
}

fn fill_vetkd_salt_lane<const BASE: usize>(row: &mut [Goldilocks], lane: usize, word: u32) {
    let base = BASE + lane * LANE_STRIDE;
    let w = word as u64;
    let low26 = w & (VETKD_LIMB_BASE - 1);
    let hi6 = w >> 26;
    fill_limb26(row, base, low26);
    row[base + 9] = Goldilocks::new(hi6 & 7);
    row[base + 10] = Goldilocks::new((hi6 >> 3) & 7);
    for k in 11..20 {
        row[base + k] = Goldilocks::ZERO;
    }
}

/// Solves `(z0, z1, q0, q1, k0, k1)` for `P0 + B*P1 + B^2*P2 == (z0 + B*z1) + (q0 + B*q1)*Q_C`.
fn fill_qc_reduction_channel<const BASE: usize>(
    row: &mut [Goldilocks],
    ch: usize,
    p0: u128,
    p1: u128,
    p2: u128,
) -> u64 {
    let b = VETKD_LIMB_BASE as u128;
    let qc = Q_VETKD as u128;
    let total = p0 + b * p1 + b * b * p2;
    let quot = total / qc;
    let rem = (total % qc) as u64;
    let (z0, z1) = split_qc_26(rem);
    let q0 = (quot & (b - 1)) as u64;
    let q1 = (quot >> 26) as u64;

    let num0 = p0 + (VETKD_MOD_OFFSET as u128) * (q0 as u128) - (z0 as u128);
    debug_assert_eq!(num0 % b, 0);
    let k0 = (num0 / b) as u64;

    let num1 = p1 + (VETKD_MOD_OFFSET as u128) * (q1 as u128) + (k0 as u128) - (z1 as u128);
    debug_assert_eq!(num1 % b, 0);
    let k1 = (num1 / b) as u64;

    debug_assert_eq!(p2 + (k1 as u128) - (q0 as u128), b * (q1 as u128));

    let base = BASE + ch * CH_STRIDE;
    fill_limb26(row, base, z0);
    fill_limb26(row, base + LIMB26_COLS, z1);
    fill_limb26(row, base + 2 * LIMB26_COLS, q0);
    fill_limb30(row, base + 3 * LIMB26_COLS, q1);
    fill_limb30(row, base + 3 * LIMB26_COLS + LIMB30_COLS, k0);
    fill_limb30(row, base + 3 * LIMB26_COLS + 2 * LIMB30_COLS, k1);
    rem
}

/// Generates the full main trace matrix for [`VetKdLinearAir`].
pub fn generate_vetkd_trace(
    witnesses: &[VetKdBlockWitness],
    alphas: [u64; VETKD_NUM_CHALLENGES],
    gammas: [u64; VETKD_NUM_CHALLENGES],
) -> Result<(RowMajorMatrix<Goldilocks>, [u64; VETKD_NUM_CHALLENGES], [Goldilocks; 4]), String> {
    if witnesses.is_empty() {
        return Err("EMPTY_WITNESS_BLOCK_LIST".into());
    }
    for (idx, w) in witnesses.iter().enumerate() {
        if w.coeffs.len() != VETKD_COEFFS {
            return Err(format!(
                "INVALID_VETKD_WITNESS_LEN: block {} has {} != {}",
                idx,
                w.coeffs.len(),
                VETKD_COEFFS
            ));
        }
        if let Some(&bad) = w.coeffs.iter().find(|&&c| c >= Q_VETKD) {
            return Err(format!(
                "NON_CANONICAL_VETKD_COEFF: block {} coeff {} >= {}",
                idx, bad, Q_VETKD
            ));
        }
    }

    let active_rows = witnesses.len() * VETKD_ROWS_PER_BLOCK;
    let total_rows = (active_rows + 1).next_power_of_two().max(512);
    let mut values =
        crate::secret_trace::SecretVec(Goldilocks::zero_vec(total_rows * VETKD_TRACE_WIDTH));
    let mut p2_inputs =
        crate::secret_trace::SecretVec(vec![[Goldilocks::ZERO; P2_WIDTH]; total_rows]);

    let a1_l: [(u128, u128); 3] = core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(alphas[i]);
        (lo as u128, hi as u128)
    });
    let a2_v: [u64; 3] = core::array::from_fn(|i| mul_qc(alphas[i], alphas[i]));
    let a3_v: [u64; 3] = core::array::from_fn(|i| mul_qc(a2_v[i], alphas[i]));
    let a4_v: [u64; 3] = core::array::from_fn(|i| mul_qc(a2_v[i], a2_v[i]));
    let a2_l: [(u128, u128); 3] = core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(a2_v[i]);
        (lo as u128, hi as u128)
    });
    let a3_l: [(u128, u128); 3] = core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(a3_v[i]);
        (lo as u128, hi as u128)
    });
    let a4_l: [(u128, u128); 3] = core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(a4_v[i]);
        (lo as u128, hi as u128)
    });
    let g_l: [(u128, u128); 3] = core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(gammas[i]);
        (lo as u128, hi as u128)
    });

    let perm = p3_goldilocks::default_goldilocks_poseidon2_8();
    use p3_symmetric::Permutation;

    // Share sponges and polynomial reductions touch disjoint rows. Only the
    // statement sponge and the weighted sum need an ordered prefix pass.
    use rayon::prelude::*;
    let mut partials = zeroize::Zeroizing::new(vec![[0u64; VETKD_NUM_CHALLENGES]; witnesses.len()]);
    values[..active_rows * VETKD_TRACE_WIDTH]
        .par_chunks_exact_mut(VETKD_ROWS_PER_BLOCK * VETKD_TRACE_WIDTH)
        .zip(p2_inputs[..active_rows].par_chunks_exact_mut(VETKD_ROWS_PER_BLOCK))
        .zip(partials.par_iter_mut())
        .enumerate()
        .try_for_each(
            |(blk_idx, ((values, p2_inputs), partial))| -> Result<(), String> {
                let w = &witnesses[blk_idx];
                let mut r = 1;
                let mut salt_limbs = salt_bytes_to_limbs(&w.salt);
                // S_SHARE_HDR
                let mut share_state;
                {
                    let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
                    row[S_SHARE_HDR] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    let mut inp = [Goldilocks::ZERO; P2_WIDTH];
                    inp[..P2_RATE].copy_from_slice(&w.meta.header);
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                // 20 polynomials x (64 S_COEFF + 1 S_POLY_FOLD)
                let mut block_acc = [0u64; VETKD_NUM_CHALLENGES];
                for poly_idx in 0..VETKD_NUM_POLYS {
                    let mut poly_acc = [0u64; VETKD_NUM_CHALLENGES];
                    let poly_slice = &w.coeffs[poly_idx * 256..(poly_idx + 1) * 256];
                    for sub_step in 0..SUB_STEPS_PER_POLY {
                        let c = &poly_slice[sub_step * P2_RATE..(sub_step + 1) * P2_RATE];
                        let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
                        row[S_COEFF] = Goldilocks::ONE;
                        row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                        row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                        row[COL_SUB_STEP] = Goldilocks::from_usize(sub_step);
                        row[POLY_ACC_START..POLY_ACC_START + 6]
                            .copy_from_slice(&qc_triple_to_limbs(poly_acc));
                        row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                            .copy_from_slice(&qc_triple_to_limbs(block_acc));

                        let mut cl = [(0u128, 0u128); 4];
                        for m in 0..P2_RATE {
                            fill_vetkd_coeff_lane::<LANES_START>(row, m, c[m]);
                            let (lo, hi) = split_qc_26(c[m]);
                            cl[m] = (lo as u128, hi as u128);
                        }

                        for ch in 0..VETKD_NUM_CHALLENGES {
                            let (plo, phi) = split_qc_26(poly_acc[ch]);
                            let (plo, phi) = (plo as u128, phi as u128);
                            let p0 = plo * a4_l[ch].0
                                + cl[0].0 * a3_l[ch].0
                                + cl[1].0 * a2_l[ch].0
                                + cl[2].0 * a1_l[ch].0
                                + cl[3].0;
                            let p1 = (plo * a4_l[ch].1 + phi * a4_l[ch].0)
                                + (cl[0].0 * a3_l[ch].1 + cl[0].1 * a3_l[ch].0)
                                + (cl[1].0 * a2_l[ch].1 + cl[1].1 * a2_l[ch].0)
                                + (cl[2].0 * a1_l[ch].1 + cl[2].1 * a1_l[ch].0)
                                + cl[3].1;
                            let p2 = phi * a4_l[ch].1
                                + cl[0].1 * a3_l[ch].1
                                + cl[1].1 * a2_l[ch].1
                                + cl[2].1 * a1_l[ch].1;
                            poly_acc[ch] =
                                fill_qc_reduction_channel::<CH_START>(row, ch, p0, p1, p2);
                        }

                        let mut inp = share_state;
                        for m in 0..P2_RATE {
                            inp[m] += Goldilocks::new(c[m]);
                        }
                        p2_inputs[r] = inp;
                        share_state = perm.permute(inp);
                        crate::secret_trace::wipe(&mut inp);
                        r += 1;
                    }

                    // S_POLY_FOLD
                    {
                        let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
                        row[S_POLY_FOLD] = Goldilocks::ONE;
                        row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                        row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                        row[POLY_ACC_START..POLY_ACC_START + 6]
                            .copy_from_slice(&qc_triple_to_limbs(poly_acc));
                        row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                            .copy_from_slice(&qc_triple_to_limbs(block_acc));

                        for ch in 0..VETKD_NUM_CHALLENGES {
                            let (blo, bhi) = split_qc_26(block_acc[ch]);
                            let (plo, phi) = split_qc_26(poly_acc[ch]);
                            let (blo, bhi, plo, phi) =
                                (blo as u128, bhi as u128, plo as u128, phi as u128);
                            let p0 = blo * g_l[ch].0 + plo;
                            let p1 = blo * g_l[ch].1 + bhi * g_l[ch].0 + phi;
                            let p2 = bhi * g_l[ch].1;
                            block_acc[ch] =
                                fill_qc_reduction_channel::<CH_START>(row, ch, p0, p1, p2);
                        }
                        p2_inputs[r] = share_state;
                        r += 1;
                    }
                }

                // S_SALT0
                {
                    let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
                    row[S_SALT0] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                        .copy_from_slice(&qc_triple_to_limbs(block_acc));
                    let mut inp = share_state;
                    for m in 0..P2_RATE {
                        let word = salt_limbs[m].as_canonical_u64() as u32;
                        fill_vetkd_salt_lane::<LANES_START>(row, m, word);
                        inp[m] += salt_limbs[m];
                    }
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                // S_SALT1
                {
                    let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
                    row[S_SALT1] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                        .copy_from_slice(&qc_triple_to_limbs(block_acc));
                    let mut inp = share_state;
                    for m in 0..P2_RATE {
                        let word = salt_limbs[P2_RATE + m].as_canonical_u64() as u32;
                        fill_vetkd_salt_lane::<LANES_START>(row, m, word);
                        inp[m] += salt_limbs[P2_RATE + m];
                    }
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                let computed_com = [
                    share_state[0],
                    share_state[1],
                    share_state[2],
                    share_state[3],
                ];
                crate::secret_trace::wipe(&mut salt_limbs);
                crate::secret_trace::wipe(&mut share_state);
                if computed_com != w.meta.commitment {
                    return Err(format!(
                "VETKD_WITNESS_COMMITMENT_MISMATCH: block {} does not open public commitment",
                blk_idx
            ));
                }

                debug_assert_eq!(r, VETKD_ROWS_PER_BLOCK - 3);
                *partial = block_acc;
                Ok(())
            },
        )?;

    let mut stmt_state = [Goldilocks::ZERO; P2_WIDTH];
    let mut grand_sum = [0u64; VETKD_NUM_CHALLENGES];
    let mut r = 0usize;

    for (blk_idx, w) in witnesses.iter().enumerate() {
        let weight_l: [(u128, u128); 3] = core::array::from_fn(|ch| {
            (
                w.meta.weight[2 * ch].as_canonical_u64() as u128,
                w.meta.weight[2 * ch + 1].as_canonical_u64() as u128,
            )
        });

        // S_STMT_HDR
        {
            let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[S_STMT_HDR] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            let mut inp = stmt_state;
            for m in 0..P2_RATE {
                inp[m] += w.meta.header[m];
            }
            p2_inputs[r] = inp;
            stmt_state = perm.permute(inp);
            r += 1;
        }

        let block_acc = partials[blk_idx];
        let computed_com = w.meta.commitment;
        for row in values[r * VETKD_TRACE_WIDTH..(r + VETKD_ROWS_PER_BLOCK - 4) * VETKD_TRACE_WIDTH]
            .chunks_exact_mut(VETKD_TRACE_WIDTH)
        {
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
        }
        r += VETKD_ROWS_PER_BLOCK - 4;

        // S_STMT_COM
        {
            let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[S_STMT_COM] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            let mut inp = stmt_state;
            for m in 0..P2_RATE {
                inp[m] += computed_com[m];
            }
            p2_inputs[r] = inp;
            stmt_state = perm.permute(inp);
            r += 1;
        }

        // S_STMT_W0
        {
            let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[S_STMT_W0] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            let mut inp = stmt_state;
            for m in 0..P2_RATE {
                inp[m] += w.meta.weight[m];
            }
            p2_inputs[r] = inp;
            stmt_state = perm.permute(inp);
            r += 1;
        }

        // S_STMT_W1
        {
            let row = &mut values[r * VETKD_TRACE_WIDTH..(r + 1) * VETKD_TRACE_WIDTH];
            row[S_STMT_W1] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            row[W_BUF_START..W_BUF_START + 4].copy_from_slice(&w.meta.weight[0..4]);

            for ch in 0..VETKD_NUM_CHALLENGES {
                let (glo, ghi) = split_qc_26(grand_sum[ch]);
                let (blo, bhi) = split_qc_26(block_acc[ch]);
                let (glo, ghi, blo, bhi) = (glo as u128, ghi as u128, blo as u128, bhi as u128);
                let (wlo, whi) = weight_l[ch];
                let p0 = glo + wlo * blo;
                let p1 = ghi + wlo * bhi + whi * blo;
                let p2 = whi * bhi;
                let res = fill_qc_reduction_channel::<CH_START>(row, ch, p0, p1, p2);
                debug_assert_eq!(
                    res,
                    add_qc(
                        grand_sum[ch],
                        mul_qc(((whi << 26) | wlo) as u64, block_acc[ch])
                    )
                );
                grand_sum[ch] = res;
            }

            let mut inp = stmt_state;
            inp[0] += w.meta.weight[4];
            inp[1] += w.meta.weight[5];
            p2_inputs[r] = inp;
            stmt_state = perm.permute(inp);
            r += 1;
        }
    }

    debug_assert_eq!(r, active_rows);

    for pad_r in active_rows..total_rows {
        let row = &mut values[pad_r * VETKD_TRACE_WIDTH..(pad_r + 1) * VETKD_TRACE_WIDTH];
        row[S_PAD] = Goldilocks::ONE;
        row[COL_BLOCK_IDX] = Goldilocks::from_usize(witnesses.len());
        row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
        row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&qc_triple_to_limbs(grand_sum));
    }

    crate::secret_trace::permutation_rows(&mut values, VETKD_TRACE_WIDTH, &p2_inputs);
    let final_stmt_digest = [stmt_state[0], stmt_state[1], stmt_state[2], stmt_state[3]];
    Ok((
        RowMajorMatrix::new(values.take(), VETKD_TRACE_WIDTH),
        grand_sum,
        final_stmt_digest,
    ))
}

/// Generates a zero-knowledge Plonky3 STARK proof for [`VetKdLinearAir`].
pub fn prove_vetkd_linear_relation(
    witnesses: &[VetKdBlockWitness],
    statement: &VetKdPublicStatement,
) -> Result<Vec<u8>, String> {
    let (mut trace, grand_sum, stmt_digest) =
        generate_vetkd_trace(witnesses, statement.alphas, statement.gammas)?;
    if stmt_digest != statement.stmt_digest {
        crate::secret_trace::wipe(&mut trace.values);
        return Err("VETKD_STMT_DIGEST_MISMATCH_IN_PROVER".into());
    }
    if grand_sum != statement.target_grand_sum {
        crate::secret_trace::wipe(&mut trace.values);
        return Err("VETKD_LINEAR_RELATION_UNSATISFIED_IN_PROVER".into());
    }
    let config = prover_stark_config();
    let air = VetKdLinearAir::new();
    let pis = statement.to_public_values();
    let proof = prove(&config, &air, trace, &pis)
        .map_err(|e| format!("VETKD_STARK_PROVE_FAILED: {e:?}"))?;
    postcard::to_allocvec(&proof).map_err(|e| format!("VETKD_PROOF_SERIALIZE_FAILED: {e}"))
}

/// Verifies a serialized Plonky3 STARK proof against [`VetKdPublicStatement`].
pub fn verify_vetkd_linear_relation(
    proof_bytes: &[u8],
    statement: &VetKdPublicStatement,
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let proof: QtnStarkProof = crate::threshold::strict_postcard(proof_bytes)
        .map_err(|e| format!("VETKD_PROOF_DECODE_FAILED: {e}"))?;
    let rows = statement
        .num_blocks
        .checked_mul(VETKD_ROWS_PER_BLOCK)
        .and_then(|n| n.checked_add(1))
        .and_then(usize::checked_next_power_of_two)
        .ok_or("invalid proof size")?
        .max(512);
    if statement.num_blocks == 0 || proof.degree_bits != rows.ilog2() as usize + 1 {
        return Err("unexpected linear proof degree".into());
    }
    let config = verifier_stark_config();
    let air = VetKdLinearAir::new();
    let pis = statement.to_public_values();
    verify(&config, &air, &proof, &pis)
        .map_err(|e| format!("VETKD_STARK_VERIFY_FAILED: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field_ext::FsChallengeStream;
    use crate::poseidon::{
        bytes_to_digest, compute_share_commitment, compute_statement_digest,
        share_commitment_header, ShareProfile,
    };
    use std::time::Instant;

    #[test]
    fn vetkd_linear_air_proves_verifies_and_rejects_tampering() {
        let mut fs = FsChallengeStream::from_seed([0x99u8; 32]);
        let s0: Vec<u64> = (0..VETKD_COEFFS)
            .map(|i| ((i as u64).wrapping_mul(1_000_000_007).wrapping_add(13)) % Q_VETKD)
            .collect();
        let s1: Vec<u64> = (0..VETKD_COEFFS)
            .map(|i| ((i as u64).wrapping_mul(9_999_999_967).wrapping_add(41)) % Q_VETKD)
            .collect();
        // Also test boundary edge coefficient `Q_VETKD - 1`!
        let mut s0 = s0;
        s0[0] = Q_VETKD - 1;
        let s2: Vec<u64> = (0..VETKD_COEFFS)
            .map(|i| add_qc(mul_qc(5, s0[i]), mul_qc(7, s1[i])))
            .collect();

        let alphas = [
            fs.sample_qc_nonzero(),
            fs.sample_qc_nonzero(),
            fs.sample_qc_nonzero(),
        ];
        let gammas = [
            fs.sample_qc_nonzero(),
            fs.sample_qc_nonzero(),
            fs.sample_qc_nonzero(),
        ];
        let weights = [[5u64; 3], [7u64; 3], [Q_VETKD - 1; 3]];
        let salts = [[0xA1u8; 32], [0xB2u8; 32], [0xC3u8; 32]];
        let shares = [s0, s1, s2];

        let mut witnesses = Vec::new();
        let mut metas = Vec::new();
        for idx in 0..3 {
            let hdr = share_commitment_header(3, ShareProfile::VetKd, 1, (idx + 1) as u32).unwrap();
            let com_b = compute_share_commitment(
                3,
                ShareProfile::VetKd,
                1,
                (idx + 1) as u32,
                &shares[idx],
                &salts[idx],
            )
            .unwrap();
            let meta = StatementBlockMeta {
                header: hdr,
                commitment: bytes_to_digest(&com_b).unwrap(),
                weight: qc_triple_to_limbs(weights[idx]),
            };
            metas.push(meta);
            witnesses.push(VetKdBlockWitness {
                meta,
                coeffs: shares[idx].clone(),
                salt: salts[idx],
            });
        }

        // Compare every cell as well as the folded sum and statement digest.
        let generate = |threads| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap()
                .install(|| generate_vetkd_trace(&witnesses, alphas, gammas).unwrap())
        };
        let (one, s1, h1) = generate(1);
        let (many, s2, h2) = generate(3);
        assert!(one.values == many.values);
        assert_eq!((s1, h1), (s2, h2));
        drop((one, many));
        let stmt_digest = compute_statement_digest(&metas);
        let stmt = VetKdPublicStatement {
            num_blocks: 3,
            stmt_digest,
            target_grand_sum: [0; 3],
            alphas,
            gammas,
        };

        let t0 = Instant::now();
        let proof_bytes = prove_vetkd_linear_relation(&witnesses, &stmt).unwrap();
        let prove_ms = t0.elapsed().as_millis();

        let t1 = Instant::now();
        verify_vetkd_linear_relation(&proof_bytes, &stmt).unwrap();
        let verify_ms = t1.elapsed().as_millis();
        eprintln!(
            "VetKdLinearAir (3 blocks): proof={} B, prove={} ms, verify={} ms",
            proof_bytes.len(),
            prove_ms,
            verify_ms
        );

        let mut bad_stmt = stmt;
        bad_stmt.stmt_digest[0] += Goldilocks::ONE;
        assert!(verify_vetkd_linear_relation(&proof_bytes, &bad_stmt).is_err());
    }
}
