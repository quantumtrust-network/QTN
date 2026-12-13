//! Plonky3 Zero-Knowledge STARK AIR (`MlDsaLinearAir`) for FIPS 204 `ML-DSA-65`
//! (`q = 8,380,417`, `L = 5` polynomials = `1,280` coeffs/share).
//!
//! Proves in one zero-knowledge STARK that an ordered sequence of `B` blocks each:
//! 1. Opens its public width-8 Poseidon2 commitment `C_b` to `1,280` strictly canonical
//!    coefficients `c ∈ [0, q - 1]` and a canonical 32-byte (`8 x u32`) blinding salt `rho_b`,
//!    domain-separated by `header_b`.
//! 2. Evaluates each 256-coeff polynomial `p^{(l)}` at public `alpha ∈ F_{q^6}` and folds the
//!    5 polynomials with public `gamma ∈ F_{q^6}` into a private block fingerprint `F_b ∈ F_{q^6}`.
//! 3. Accumulates the private grand sum `G = sum_{b=0}^{B-1} W_b * F_b (mod q)` and asserts
//!    `G == target_grand_sum` without revealing any individual `F_b` (zero leakage).
//!
//! Powers `ReshareDealAir`, `ReshareAccAir`, and `SignDisputeAir` for `ML-DSA-65`.

use crate::field_ext::{Fq6, FQ6_NONRESIDUE};
use crate::poseidon::{
    poseidon2_8_air_constants, salt_bytes_to_limbs, StatementBlockMeta, MLDSA_COEFFS,
    MLDSA_NUM_POLYS, P2_HALF_FULL_ROUNDS, P2_PARTIAL_ROUNDS, P2_RATE, P2_SBOX_DEGREE,
    P2_SBOX_REGISTERS, P2_WIDTH, Q_MLDSA,
};
use crate::stark_config::{prover_stark_config, verifier_stark_config, QtnStarkProof};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{GenericPoseidon2LinearLayersGoldilocks, Goldilocks};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{num_cols, Poseidon2Air};
use p3_uni_stark::{prove, verify, SubAirBuilder};
use zeroize::Zeroize;

pub type GoldilocksPoseidon2Air8 = Poseidon2Air<
    Goldilocks,
    GenericPoseidon2LinearLayersGoldilocks,
    P2_WIDTH,
    P2_SBOX_DEGREE,
    P2_SBOX_REGISTERS,
    P2_HALF_FULL_ROUNDS,
    P2_PARTIAL_ROUNDS,
>;

/// Number of columns owned by the embedded width-8 Poseidon2 AIR (`94`).
pub const P2_NUM_COLS: usize = num_cols::<
    P2_WIDTH,
    P2_SBOX_DEGREE,
    P2_SBOX_REGISTERS,
    P2_HALF_FULL_ROUNDS,
    P2_PARTIAL_ROUNDS,
>();
/// Column offset of `Poseidon2Cols::ending_full_rounds[3].post[0..8]` (`86`).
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

// Running state columns (30 cols).
const STMT_STATE_START: usize = CTRL_START + 3; // 8 cols
const POLY_ACC_START: usize = STMT_STATE_START + P2_WIDTH; // 6 cols
const BLOCK_ACC_START: usize = POLY_ACC_START + 6; // 6 cols
const GRAND_SUM_START: usize = BLOCK_ACC_START + 6; // 6 cols
const W_BUF_START: usize = GRAND_SUM_START + 6; // 4 cols

// 4 coeff / salt lanes x 13 cols = 52 cols.
// Layout per lane: d[0..10] (base-8, 3-bit), d[10] (base-4, 2-bit), w, b.
// Since `Q_MLDSA = 2^23 - 2^13 + 1 = 1023 * 2^13 + 1`, any 23-bit `x = x_lo + 2^13 * x_hi`
// satisfies `x < Q_MLDSA` iff `(x_hi == 1023) => (x_lo == 0)`.
const LANE_STRIDE: usize = 13;
const LANES_START: usize = W_BUF_START + 4;

// 6 F_{q^6} modular reduction lanes x 18 cols = 108 cols.
// Layout per lane: out_d[0..8] (base-8 -> < 2^24), quot_d[0..10] (base-8 -> < 2^30).
const ACC_OUT_LIMBS: usize = 8;
const ACC_QUOT_LIMBS: usize = 10;
const ACC_LANE_STRIDE: usize = ACC_OUT_LIMBS + ACC_QUOT_LIMBS;
const ACC_LANES_START: usize = LANES_START + P2_RATE * LANE_STRIDE;

/// Total trace width of [`MlDsaLinearAir`] (`297` columns).
pub const MLDSA_TRACE_WIDTH: usize = ACC_LANES_START + 6 * ACC_LANE_STRIDE;

/// Coeff rows per 256-coefficient polynomial (`256 / 4 = 64`).
const SUB_STEPS_PER_POLY: usize = 256 / P2_RATE;
/// Exact rows consumed by one block (`1 + 1 + 5*(64 + 1) + 2 + 1 + 1 + 1 = 332`).
pub const MLDSA_ROWS_PER_BLOCK: usize =
    1 + 1 + MLDSA_NUM_POLYS * (SUB_STEPS_PER_POLY + 1) + 2 + 3;

// Public value layout (`41` Goldilocks elements).
const PI_NUM_BLOCKS: usize = 0;
const PI_STMT_DIGEST: usize = 1; // 4 elems
const PI_TARGET_SUM: usize = 5; // 6 elems
const PI_ALPHA1: usize = 11; // 6 elems
const PI_ALPHA2: usize = 17; // 6 elems
const PI_ALPHA3: usize = 23; // 6 elems
const PI_ALPHA4: usize = 29; // 6 elems
const PI_GAMMA: usize = 35; // 6 elems
pub const MLDSA_NUM_PUBLIC_VALUES: usize = 41;

/// Private witness data for one block inside [`MlDsaLinearAir`].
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

/// Public statement inputs verified by [`MlDsaLinearAir`].
#[derive(Clone, Debug)]
pub struct MlDsaPublicStatement {
    pub num_blocks: usize,
    pub stmt_digest: [Goldilocks; 4],
    pub target_grand_sum: Fq6,
    pub alpha: Fq6,
    pub gamma: Fq6,
}

impl MlDsaPublicStatement {
    pub fn to_public_values(&self) -> Vec<Goldilocks> {
        let a1 = self.alpha;
        let a2 = a1.mul(a1);
        let a3 = a2.mul(a1);
        let a4 = a2.mul(a2);
        let mut pi = Vec::with_capacity(MLDSA_NUM_PUBLIC_VALUES);
        pi.push(Goldilocks::from_usize(self.num_blocks));
        pi.extend_from_slice(&self.stmt_digest);
        pi.extend_from_slice(&self.target_grand_sum.to_goldilocks());
        pi.extend_from_slice(&a1.to_goldilocks());
        pi.extend_from_slice(&a2.to_goldilocks());
        pi.extend_from_slice(&a3.to_goldilocks());
        pi.extend_from_slice(&a4.to_goldilocks());
        pi.extend_from_slice(&self.gamma.to_goldilocks());
        debug_assert_eq!(pi.len(), MLDSA_NUM_PUBLIC_VALUES);
        pi
    }
}

/// Plonky3 AIR enforcing Poseidon2 openings, canonical `[0, q)` coefficient bounds, and
/// private weighted `F_{q^6}` linear commitment relations for `ML-DSA-65`.
#[derive(Clone)]
pub struct MlDsaLinearAir {
    p2_air: GoldilocksPoseidon2Air8,
}

impl Default for MlDsaLinearAir {
    fn default() -> Self {
        Self::new()
    }
}

impl MlDsaLinearAir {
    pub fn new() -> Self {
        Self {
            p2_air: Poseidon2Air::new(poseidon2_8_air_constants()),
        }
    }
}

impl BaseAir<Goldilocks> for MlDsaLinearAir {
    fn width(&self) -> usize {
        MLDSA_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        MLDSA_NUM_PUBLIC_VALUES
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

#[inline]
fn lane_coeff_expr<AB: AirBuilder>(row: &[AB::Var], lane: usize) -> (AB::Expr, AB::Expr, AB::Expr) {
    let base = LANES_START + lane * LANE_STRIDE;
    let x_lo = reconstruct_base8::<AB>(row, base, 5);
    let x_hi = reconstruct_base8::<AB>(row, base + 5, 4);
    let full = x_lo.clone() + AB::Expr::from_u64(1 << 13) * x_hi.clone();
    (x_lo, x_hi, full)
}

#[inline]
fn lane_salt_expr<AB: AirBuilder>(row: &[AB::Var], lane: usize) -> AB::Expr {
    let base = LANES_START + lane * LANE_STRIDE;
    reconstruct_base8::<AB>(row, base, 11)
}

#[inline]
fn fq6_mul_expr<AB: AirBuilder>(a: &[AB::Expr; 6], b: &[AB::Expr; 6]) -> [AB::Expr; 6] {
    let w = AB::Expr::from_u64(FQ6_NONRESIDUE);
    core::array::from_fn(|k| {
        let mut acc = AB::Expr::ZERO;
        for i in 0..6 {
            for j in 0..6 {
                if i + j == k {
                    acc += a[i].clone() * b[j].clone();
                } else if i + j == k + 6 {
                    acc += w.clone() * a[i].clone() * b[j].clone();
                }
            }
        }
        acc
    })
}

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for MlDsaLinearAir {
    fn eval(&self, builder: &mut AB) {
        // 1. Embedded width-8 Poseidon2 permutation constraints on columns 0..94.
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

        // 2. Phase selectors are one-hot booleans on every row.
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

        // 3. Unguarded digit range checks for all 4 coeff/salt lanes + canonical `< q` gate.
        let mut local_coeffs: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut next_coeffs: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut next_salts: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
        for lane in 0..P2_RATE {
            let base = LANES_START + lane * LANE_STRIDE;
            for k in 0..10 {
                assert_base8_digit(builder, local[base + k]);
            }
            assert_base4_digit(builder, local[base + 10]);

            let (x_lo, x_hi, full_coeff) = lane_coeff_expr::<AB>(local, lane);
            let (_, _, next_full_coeff) = lane_coeff_expr::<AB>(next, lane);
            local_coeffs[lane] = full_coeff;
            next_coeffs[lane] = next_full_coeff;
            next_salts[lane] = lane_salt_expr::<AB>(next, lane);

            // On S_COEFF rows, restrict d[4], d[8] to 1-bit, d[9..11] to 0, and enforce x < q
            // (`q - 1 = 1023 * 2^13`, so `x_hi == 1023 => x_lo == 0`).
            let d4: AB::Expr = local[base + 4].into();
            let d8: AB::Expr = local[base + 8].into();
            let d9: AB::Expr = local[base + 9].into();
            let d10: AB::Expr = local[base + 10].into();
            let w: AB::Expr = local[base + 11].into();
            let b: AB::Expr = local[base + 12].into();

            builder.assert_zero(s_coeff.clone() * d4.clone() * (d4 - AB::Expr::ONE));
            builder.assert_zero(s_coeff.clone() * d8.clone() * (d8 - AB::Expr::ONE));
            builder.assert_zero(s_coeff.clone() * d9);
            builder.assert_zero(s_coeff.clone() * d10);
            builder.assert_zero(
                s_coeff.clone()
                    * ((x_hi - AB::Expr::from_u32(1023)) * w + b.clone() - AB::Expr::ONE),
            );
            builder.assert_zero(s_coeff.clone() * b.clone() * (b.clone() - AB::Expr::ONE));
            builder.assert_zero(s_coeff.clone() * b * x_lo);
        }

        // 4. Unguarded digit range checks for `acc_out` (< 2^24) and `acc_quot` (< 2^30).
        let mut acc_out: [AB::Expr; 6] = core::array::from_fn(|_| AB::Expr::ZERO);
        let mut acc_quot: [AB::Expr; 6] = core::array::from_fn(|_| AB::Expr::ZERO);
        for k in 0..6 {
            let base = ACC_LANES_START + k * ACC_LANE_STRIDE;
            for r in 0..ACC_OUT_LIMBS {
                assert_base8_digit(builder, local[base + r]);
            }
            for r in 0..ACC_QUOT_LIMBS {
                assert_base8_digit(builder, local[base + ACC_OUT_LIMBS + r]);
            }
            acc_out[k] = reconstruct_base8::<AB>(local, base, ACC_OUT_LIMBS);
            acc_quot[k] = reconstruct_base8::<AB>(local, base + ACC_OUT_LIMBS, ACC_QUOT_LIMBS);
        }

        // 5. Per-row Poseidon2 capacity & rate-zeroing invariants.
        let s_stmt_any =
            s_stmt_hdr.clone() + s_stmt_com.clone() + s_stmt_w0.clone() + s_stmt_w1.clone();
        for m in P2_RATE..P2_WIDTH {
            builder.assert_zero(
                s_stmt_any.clone() * (local[m].into() - local[STMT_STATE_START + m].into()),
            );
            builder.assert_zero(s_share_hdr.clone() * local[m].into());
        }
        // S_STMT_W1 absorbs `[w4, w5, 0, 0]` so rate lanes 2 and 3 equal `stmt_state[2..4]`.
        builder.assert_zero(
            s_stmt_w1.clone() * (local[2].into() - local[STMT_STATE_START + 2].into()),
        );
        builder.assert_zero(
            s_stmt_w1.clone() * (local[3].into() - local[STMT_STATE_START + 3].into()),
        );

        // 6. Per-row modular reduction equations over F_{q^6} (`S_COEFF`, `S_POLY_FOLD`, `S_STMT_W1`).
        let poly_acc: [AB::Expr; 6] = core::array::from_fn(|i| local[POLY_ACC_START + i].into());
        let block_acc: [AB::Expr; 6] = core::array::from_fn(|i| local[BLOCK_ACC_START + i].into());
        let grand_sum: [AB::Expr; 6] = core::array::from_fn(|i| local[GRAND_SUM_START + i].into());
        let q_expr = AB::Expr::from_u64(Q_MLDSA);

        // 6a. S_COEFF: poly_acc * a4 + c0 * a3 + c1 * a2 + c2 * a1 + c3 * 1 == quot * q + out
        let pa4 = fq6_mul_expr::<AB>(&poly_acc, &a4);
        for k in 0..6 {
            let mut sum = pa4[k].clone()
                + local_coeffs[0].clone() * a3[k].clone()
                + local_coeffs[1].clone() * a2[k].clone()
                + local_coeffs[2].clone() * a1[k].clone();
            if k == 0 {
                sum += local_coeffs[3].clone();
            }
            builder.assert_zero(
                s_coeff.clone() * (sum - acc_quot[k].clone() * q_expr.clone() - acc_out[k].clone()),
            );
        }

        // 6b. S_POLY_FOLD: block_acc * gamma + poly_acc == quot * q + out
        let bg = fq6_mul_expr::<AB>(&block_acc, &gamma);
        for k in 0..6 {
            let sum = bg[k].clone() + poly_acc[k].clone();
            builder.assert_zero(
                s_poly_fold.clone()
                    * (sum - acc_quot[k].clone() * q_expr.clone() - acc_out[k].clone()),
            );
        }

        // 6c. S_STMT_W1: grand_sum + W * block_acc == quot * q + out
        let weight_cur: [AB::Expr; 6] = [
            local[W_BUF_START].into(),
            local[W_BUF_START + 1].into(),
            local[W_BUF_START + 2].into(),
            local[W_BUF_START + 3].into(),
            local[0].into() - local[STMT_STATE_START].into(),
            local[1].into() - local[STMT_STATE_START + 1].into(),
        ];
        let wb = fq6_mul_expr::<AB>(&weight_cur, &block_acc);
        for k in 0..6 {
            let sum = grand_sum[k].clone() + wb[k].clone();
            builder.assert_zero(
                s_stmt_w1.clone()
                    * (sum - acc_quot[k].clone() * q_expr.clone() - acc_out[k].clone()),
            );
        }

        // 7. Boundary constraints (first row and last row).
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

        // 8. Row-to-row state-machine transitions (`when_transition()`).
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
        tr.assert_zero(s_stmt_hdr.clone() * (next_s_share_hdr.clone() - AB::Expr::ONE));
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
        for k in 0..6 {
            tr.assert_zero(
                s_coeff.clone() * (next[POLY_ACC_START + k].into() - acc_out[k].clone()),
            );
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
                * (local[COL_POLY_IDX].into() - AB::Expr::from_usize(MLDSA_NUM_POLYS - 1)),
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
            tr.assert_zero(
                s_poly_fold.clone() * (next[BLOCK_ACC_START + k].into() - acc_out[k].clone()),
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

        // 8f. S_SALT1 -> S_STMT_COM (feeds share commitment `local.post[0..4]` into statement sponge)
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
        for k in 0..6 {
            tr.assert_zero(
                s_stmt_w1.clone() * (next[GRAND_SUM_START + k].into() - acc_out[k].clone()),
            );
        }
        tr.assert_zero(
            s_stmt_w1.clone()
                * (next[COL_BLOCK_IDX].into() - local[COL_BLOCK_IDX].into() - AB::Expr::ONE),
        );

        // 8j. S_PAD -> S_PAD
        tr.assert_zero(s_pad.clone() * (next_s_pad - AB::Expr::ONE));

        // 8k. Shared preservation of `stmt_state`, `block_acc`, `grand_sum`, `block_idx`.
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

fn fill_base8_limbs(row: &mut [Goldilocks], start: usize, len: usize, mut val: u64) {
    for k in 0..len {
        row[start + k] = Goldilocks::new(val & 7);
        val >>= 3;
    }
    debug_assert_eq!(val, 0, "base-8 limb overflow");
}

fn fill_mldsa_coeff_lane(row: &mut [Goldilocks], lane: usize, coeff: u64) {
    debug_assert!(coeff < Q_MLDSA);
    let base = LANES_START + lane * LANE_STRIDE;
    let x_lo = coeff & ((1 << 13) - 1);
    let x_hi = coeff >> 13;
    fill_base8_limbs(row, base, 5, x_lo);
    fill_base8_limbs(row, base + 5, 4, x_hi);
    row[base + 9] = Goldilocks::ZERO;
    row[base + 10] = Goldilocks::ZERO;

    if x_hi == 1023 {
        debug_assert_eq!(x_lo, 0);
        row[base + 11] = Goldilocks::ZERO;
        row[base + 12] = Goldilocks::ONE;
    } else {
        let diff_1023 = Goldilocks::new(x_hi) - Goldilocks::new(1023);
        row[base + 11] = diff_1023.inverse();
        row[base + 12] = Goldilocks::ZERO;
    }
}

fn fill_salt_lane(row: &mut [Goldilocks], lane: usize, word: u32) {
    let base = LANES_START + lane * LANE_STRIDE;
    let mut v = word as u64;
    for k in 0..10 {
        row[base + k] = Goldilocks::new(v & 7);
        v >>= 3;
    }
    row[base + 10] = Goldilocks::new(v & 3);
    debug_assert_eq!(v >> 2, 0);
}

fn fill_fq6_reduction(row: &mut [Goldilocks], sums: [u128; 6]) -> Fq6 {
    let q = Q_MLDSA as u128;
    let mut out = [0u64; 6];
    for k in 0..6 {
        let quot = (sums[k] / q) as u64;
        let rem = (sums[k] % q) as u64;
        out[k] = rem;
        let base = ACC_LANES_START + k * ACC_LANE_STRIDE;
        fill_base8_limbs(row, base, ACC_OUT_LIMBS, rem);
        fill_base8_limbs(row, base + ACC_OUT_LIMBS, ACC_QUOT_LIMBS, quot);
    }
    Fq6(out)
}

fn fq6_mul_unreduced(a: Fq6, b: Fq6) -> [u128; 6] {
    let mut acc = [0u128; 6];
    let w = FQ6_NONRESIDUE as u128;
    for i in 0..6 {
        for j in 0..6 {
            let p = a.0[i] as u128 * b.0[j] as u128;
            if i + j < 6 {
                acc[i + j] += p;
            } else {
                acc[i + j - 6] += w * p;
            }
        }
    }
    acc
}

/// Generates the full main trace matrix for [`MlDsaLinearAir`].
pub fn generate_mldsa_trace(
    witnesses: &[MlDsaBlockWitness],
    alpha: Fq6,
    gamma: Fq6,
) -> Result<(RowMajorMatrix<Goldilocks>, Fq6, [Goldilocks; 4]), String> {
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

    let active_rows = witnesses.len() * MLDSA_ROWS_PER_BLOCK;
    // Always include at least 1 trailing pad row so `when_last_row()` asserts `s_pad == 1`.
    let total_rows = (active_rows + 1).next_power_of_two().max(512);
    let mut values =
        crate::secret_trace::SecretVec(Goldilocks::zero_vec(total_rows * MLDSA_TRACE_WIDTH));
    let mut p2_inputs =
        crate::secret_trace::SecretVec(vec![[Goldilocks::ZERO; P2_WIDTH]; total_rows]);

    let a1 = alpha;
    let a2 = a1.mul(a1);
    let a3 = a2.mul(a1);
    let a4 = a2.mul(a2);

    let perm = p3_goldilocks::default_goldilocks_poseidon2_8();
    use p3_symmetric::Permutation;

    // Share sponges and polynomial reductions touch disjoint rows. Only the
    // statement sponge and the weighted sum need an ordered prefix pass.
    use rayon::prelude::*;
    let mut partials = zeroize::Zeroizing::new(vec![Fq6::ZERO; witnesses.len()]);
    values[..active_rows * MLDSA_TRACE_WIDTH]
        .par_chunks_exact_mut(MLDSA_ROWS_PER_BLOCK * MLDSA_TRACE_WIDTH)
        .zip(p2_inputs[..active_rows].par_chunks_exact_mut(MLDSA_ROWS_PER_BLOCK))
        .zip(partials.par_iter_mut())
        .enumerate()
        .try_for_each(
            |(blk_idx, ((values, p2_inputs), partial))| -> Result<(), String> {
                let w = &witnesses[blk_idx];
                let mut r = 1;
                let mut salt_limbs = salt_bytes_to_limbs(&w.salt);
                // Row 1: S_SHARE_HDR
                let mut share_state;
                {
                    let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                    row[S_SHARE_HDR] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    let mut inp = [Goldilocks::ZERO; P2_WIDTH];
                    inp[..P2_RATE].copy_from_slice(&w.meta.header);
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                // 5 polynomials x (64 S_COEFF + 1 S_POLY_FOLD)
                let mut block_acc = Fq6::ZERO;
                for poly_idx in 0..MLDSA_NUM_POLYS {
                    let mut poly_acc = Fq6::ZERO;
                    let poly_slice = &w.coeffs[poly_idx * 256..(poly_idx + 1) * 256];
                    for sub_step in 0..SUB_STEPS_PER_POLY {
                        let c = &poly_slice[sub_step * P2_RATE..(sub_step + 1) * P2_RATE];
                        let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                        row[S_COEFF] = Goldilocks::ONE;
                        row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                        row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                        row[COL_SUB_STEP] = Goldilocks::from_usize(sub_step);
                        row[POLY_ACC_START..POLY_ACC_START + 6]
                            .copy_from_slice(&poly_acc.to_goldilocks());
                        row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                            .copy_from_slice(&block_acc.to_goldilocks());
                        for m in 0..P2_RATE {
                            fill_mldsa_coeff_lane(row, m, c[m]);
                        }

                        let mut sums = fq6_mul_unreduced(poly_acc, a4);
                        for k in 0..6 {
                            sums[k] += (c[0] as u128) * (a3.0[k] as u128)
                                + (c[1] as u128) * (a2.0[k] as u128)
                                + (c[2] as u128) * (a1.0[k] as u128);
                        }
                        sums[0] += c[3] as u128;
                        poly_acc = fill_fq6_reduction(row, sums);

                        let mut inp = share_state;
                        for m in 0..P2_RATE {
                            inp[m] += Goldilocks::new(c[m]);
                        }
                        p2_inputs[r] = inp;
                        share_state = perm.permute(inp);
                        crate::secret_trace::wipe(&mut inp);
                        r += 1;
                    }

                    // S_POLY_FOLD (carries `share_state` unchanged in `p2_inputs[r]`)
                    {
                        let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                        row[S_POLY_FOLD] = Goldilocks::ONE;
                        row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                        row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                        row[POLY_ACC_START..POLY_ACC_START + 6]
                            .copy_from_slice(&poly_acc.to_goldilocks());
                        row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                            .copy_from_slice(&block_acc.to_goldilocks());

                        let mut sums = fq6_mul_unreduced(block_acc, gamma);
                        for k in 0..6 {
                            sums[k] += poly_acc.0[k] as u128;
                        }
                        block_acc = fill_fq6_reduction(row, sums);
                        p2_inputs[r] = share_state;
                        r += 1;
                    }
                }

                // S_SALT0
                {
                    let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                    row[S_SALT0] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                        .copy_from_slice(&block_acc.to_goldilocks());
                    let mut inp = share_state;
                    for m in 0..P2_RATE {
                        let word = salt_limbs[m].as_canonical_u64() as u32;
                        fill_salt_lane(row, m, word);
                        inp[m] += salt_limbs[m];
                    }
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                // S_SALT1
                {
                    let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
                    row[S_SALT1] = Goldilocks::ONE;
                    row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
                    row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                        .copy_from_slice(&block_acc.to_goldilocks());
                    let mut inp = share_state;
                    for m in 0..P2_RATE {
                        let word = salt_limbs[P2_RATE + m].as_canonical_u64() as u32;
                        fill_salt_lane(row, m, word);
                        inp[m] += salt_limbs[P2_RATE + m];
                    }
                    p2_inputs[r] = inp;
                    share_state = perm.permute(inp);
                    crate::secret_trace::wipe(&mut inp);
                    r += 1;
                }

                // Verify share commitment matches metadata before continuing.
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
                        "WITNESS_COMMITMENT_MISMATCH: block {} does not open its public commitment",
                        blk_idx
                    ));
                }

                debug_assert_eq!(r, MLDSA_ROWS_PER_BLOCK - 3);
                *partial = block_acc;
                Ok(())
            },
        )?;

    let mut stmt_state = [Goldilocks::ZERO; P2_WIDTH];
    let mut grand_sum = Fq6::ZERO;
    let mut r = 0usize;

    for (blk_idx, w) in witnesses.iter().enumerate() {
        let weight_fq6 = Fq6(core::array::from_fn(|i| {
            w.meta.weight[i].as_canonical_u64()
        }));

        // Row 0: S_STMT_HDR
        {
            let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
            row[S_STMT_HDR] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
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
        for row in values[r * MLDSA_TRACE_WIDTH..(r + MLDSA_ROWS_PER_BLOCK - 4) * MLDSA_TRACE_WIDTH]
            .chunks_exact_mut(MLDSA_TRACE_WIDTH)
        {
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
        }
        r += MLDSA_ROWS_PER_BLOCK - 4;

        // S_STMT_COM
        {
            let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
            row[S_STMT_COM] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6].copy_from_slice(&block_acc.to_goldilocks());
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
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
            let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
            row[S_STMT_W0] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6].copy_from_slice(&block_acc.to_goldilocks());
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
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
            let row = &mut values[r * MLDSA_TRACE_WIDTH..(r + 1) * MLDSA_TRACE_WIDTH];
            row[S_STMT_W1] = Goldilocks::ONE;
            row[COL_BLOCK_IDX] = Goldilocks::from_usize(blk_idx);
            row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6].copy_from_slice(&block_acc.to_goldilocks());
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
            row[W_BUF_START..W_BUF_START + 4].copy_from_slice(&w.meta.weight[0..4]);

            let mut sums = fq6_mul_unreduced(weight_fq6, block_acc);
            for k in 0..6 {
                sums[k] += grand_sum.0[k] as u128;
            }
            grand_sum = fill_fq6_reduction(row, sums);

            let mut inp = stmt_state;
            inp[0] += w.meta.weight[4];
            inp[1] += w.meta.weight[5];
            p2_inputs[r] = inp;
            stmt_state = perm.permute(inp);
            r += 1;
        }
    }

    debug_assert_eq!(r, active_rows);

    // Trailing S_PAD rows.
    for pad_r in active_rows..total_rows {
        let row = &mut values[pad_r * MLDSA_TRACE_WIDTH..(pad_r + 1) * MLDSA_TRACE_WIDTH];
        row[S_PAD] = Goldilocks::ONE;
        row[COL_BLOCK_IDX] = Goldilocks::from_usize(witnesses.len());
        row[STMT_STATE_START..STMT_STATE_START + P2_WIDTH].copy_from_slice(&stmt_state);
        row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&grand_sum.to_goldilocks());
    }

    // Batch-generate all Poseidon2 columns using Plonky3's packed parallel trace builder.
    crate::secret_trace::permutation_rows(&mut values, MLDSA_TRACE_WIDTH, &p2_inputs);
    let final_stmt_digest = [stmt_state[0], stmt_state[1], stmt_state[2], stmt_state[3]];
    Ok((
        RowMajorMatrix::new(values.take(), MLDSA_TRACE_WIDTH),
        grand_sum,
        final_stmt_digest,
    ))
}

/// Generates a zero-knowledge Plonky3 STARK proof for [`MlDsaLinearAir`].
pub fn prove_mldsa_linear_relation(
    witnesses: &[MlDsaBlockWitness],
    statement: &MlDsaPublicStatement,
) -> Result<Vec<u8>, String> {
    let (mut trace, grand_sum, stmt_digest) =
        generate_mldsa_trace(witnesses, statement.alpha, statement.gamma)?;
    if stmt_digest != statement.stmt_digest {
        crate::secret_trace::wipe(&mut trace.values);
        return Err("STMT_DIGEST_MISMATCH_IN_PROVER".into());
    }
    if grand_sum != statement.target_grand_sum {
        crate::secret_trace::wipe(&mut trace.values);
        return Err("LINEAR_RELATION_UNSATISFIED_IN_PROVER".into());
    }
    let config = prover_stark_config();
    let air = MlDsaLinearAir::new();
    let pis = statement.to_public_values();
    let proof = prove(&config, &air, trace, &pis)
        .map_err(|e| format!("MLDSA_STARK_PROVE_FAILED: {e:?}"))?;
    postcard::to_allocvec(&proof).map_err(|e| format!("MLDSA_PROOF_SERIALIZE_FAILED: {e}"))
}

/// Verifies a serialized Plonky3 STARK proof against [`MlDsaPublicStatement`].
pub fn verify_mldsa_linear_relation(
    proof_bytes: &[u8],
    statement: &MlDsaPublicStatement,
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let proof: QtnStarkProof = crate::threshold::strict_postcard(proof_bytes)
        .map_err(|e| format!("MLDSA_PROOF_DECODE_FAILED: {e}"))?;
    let rows = statement
        .num_blocks
        .checked_mul(MLDSA_ROWS_PER_BLOCK)
        .and_then(|n| n.checked_add(1))
        .and_then(usize::checked_next_power_of_two)
        .ok_or("invalid proof size")?
        .max(512);
    if statement.num_blocks == 0 || proof.degree_bits != rows.ilog2() as usize + 1 {
        return Err("unexpected linear proof degree".into());
    }
    let config = verifier_stark_config();
    let air = MlDsaLinearAir::new();
    let pis = statement.to_public_values();
    verify(&config, &air, &proof, &pis)
        .map_err(|e| format!("MLDSA_STARK_VERIFY_FAILED: {e:?}"))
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
    fn mldsa_linear_air_proves_verifies_and_rejects_tampered_statement() {
        let mut fs = FsChallengeStream::from_seed([0x44u8; 32]);
        let mut s0: Vec<u64> = (0..MLDSA_COEFFS)
            .map(|i| ((i as u64) * 31 + 7) % Q_MLDSA)
            .collect();
        // Pin exact Solinas prime boundary edge values (`q - 1`, `q - 2`, `1022*2^13 + 123`).
        s0[0] = Q_MLDSA - 1;
        s0[1] = Q_MLDSA - 2;
        s0[2] = 1022 * 8192 + 123;
        let s1: Vec<u64> = (0..MLDSA_COEFFS)
            .map(|i| ((i as u64) * 17 + 99) % Q_MLDSA)
            .collect();
        // s2 = 2 * s0 + 3 * s1 mod q (so 2*s0 + 3*s1 - s2 == 0).
        let s2: Vec<u64> = (0..MLDSA_COEFFS)
            .map(|i| (2 * s0[i] + 3 * s1[i]) % Q_MLDSA)
            .collect();

        let alpha = fs.sample_fq6();
        let gamma = fs.sample_fq6();
        let weights = [
            Fq6::from_base(2),
            Fq6::from_base(3),
            Fq6::from_base(Q_MLDSA - 1),
        ];
        let salts = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
        let shares = [s0, s1, s2];

        let mut witnesses = Vec::new();
        let mut metas = Vec::new();
        for idx in 0..3 {
            let hdr = share_commitment_header(2, ShareProfile::MlDsa65, 1, (idx + 1) as u32)
                .unwrap();
            let com_b = compute_share_commitment(
                2,
                ShareProfile::MlDsa65,
                1,
                (idx + 1) as u32,
                &shares[idx],
                &salts[idx],
            )
            .unwrap();
            let meta = StatementBlockMeta {
                header: hdr,
                commitment: bytes_to_digest(&com_b).unwrap(),
                weight: weights[idx].to_goldilocks(),
            };
            metas.push(meta);
            witnesses.push(MlDsaBlockWitness {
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
                .install(|| generate_mldsa_trace(&witnesses, alpha, gamma).unwrap())
        };
        let (one, s1, h1) = generate(1);
        let (many, s2, h2) = generate(3);
        assert!(one.values == many.values);
        assert_eq!((s1, h1), (s2, h2));
        drop((one, many));
        let stmt_digest = compute_statement_digest(&metas);
        let stmt = MlDsaPublicStatement {
            num_blocks: 3,
            stmt_digest,
            target_grand_sum: Fq6::ZERO,
            alpha,
            gamma,
        };

        let t0 = Instant::now();
        let proof_bytes = prove_mldsa_linear_relation(&witnesses, &stmt).unwrap();
        let prove_ms = t0.elapsed().as_millis();

        let t1 = Instant::now();
        verify_mldsa_linear_relation(&proof_bytes, &stmt).unwrap();
        let verify_ms = t1.elapsed().as_millis();
        eprintln!(
            "MlDsaLinearAir (3 blocks): proof={} B, prove={} ms, verify={} ms",
            proof_bytes.len(),
            prove_ms,
            verify_ms
        );

        assert!(
            proof_bytes.len() <= 256 * 1024,
            "proof too large: {} bytes (prove={}ms, verify={}ms)",
            proof_bytes.len(),
            prove_ms,
            verify_ms
        );

        // Tampered statement digest must fail verification.
        let mut bad_stmt = stmt.clone();
        bad_stmt.stmt_digest[0] += Goldilocks::ONE;
        assert!(verify_mldsa_linear_relation(&proof_bytes, &bad_stmt).is_err());

        // Tampered target sum must fail verification.
        let mut bad_target = stmt.clone();
        bad_target.target_grand_sum = Fq6::ONE;
        assert!(verify_mldsa_linear_relation(&proof_bytes, &bad_target).is_err());

        // Proving an unsatisfied relation fails immediately.
        witnesses[2].coeffs[0] = (witnesses[2].coeffs[0] + 1) % Q_MLDSA;
        let new_com = compute_share_commitment(
            2,
            ShareProfile::MlDsa65,
            1,
            3,
            &witnesses[2].coeffs,
            &salts[2],
        )
        .unwrap();
        witnesses[2].meta.commitment = bytes_to_digest(&new_com).unwrap();
        metas[2].commitment = witnesses[2].meta.commitment;
        let bad_rel_stmt = MlDsaPublicStatement {
            stmt_digest: compute_statement_digest(&metas),
            ..stmt
        };
        assert!(prove_mldsa_linear_relation(&witnesses, &bad_rel_stmt).is_err());
    }
}
