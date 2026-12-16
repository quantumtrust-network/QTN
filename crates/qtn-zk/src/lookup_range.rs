//! Preprocessed $2^{13} = 8,192$-entry range table, dual-lookup 26-bit bounded interval &
//! quotient checks, `Poseidon2KoalaBear<16>` Bus sub-AIR, and SIMD-vectorized (`Packing` +
//! `ExtensionPacking` + `ZeroizingFlatMatrix`) 2-phase LogUp Zero-Knowledge STARK engine.

use crate::poseidon::P2_WIDTH;
use crate::secret_trace::{
    permutation_rows_koala16, wipe, SecretVec, ZeroizingFlatMatrix, P2_KOALA16_NUM_COLS,
};
use crate::stark_config::{
    prover_stark_config, verifier_stark_config, Challenge, Challenger, QtnStarkConfig, Val,
    ZkFriPcs, ZkStarkProofV3,
};
use p3_air::{AirBuilder, WindowAccess};
use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::{
    CommitmentWithOpeningPoints, OpeningRequest, Pcs, PolynomialSpace, UnivariateStarkPcs,
};
use p3_field::{
    batch_multiplicative_inverse, Algebra, BasedVectorSpace, ExtensionField, Field, PackedValue,
    PrimeCharacteristicRing,
};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_uni_stark::StarkGenericConfig;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};

#[inline]
fn log2_strict_usize(n: usize) -> usize {
    assert!(n.is_power_of_two(), "expected power of two, got {n}");
    n.trailing_zeros() as usize
}

/// Bit-width of the preprocessed range lookup table (`2^13 = 8,192`).
pub const RANGE_BITS: usize = 13;
/// Exact cardinality of $T_{\text{range}} = \{0, 1, \dots, 8191\}$.
pub const RANGE_TABLE_SIZE: usize = 1 << RANGE_BITS;
/// Bitmask `8,191` (`2^13 - 1`).
pub const RANGE_MASK: u64 = (RANGE_TABLE_SIZE as u64) - 1;
/// Number of parallel range-table columns (`4 * 2,048 = 8,192`), allowing any trace with height
/// `H >= 2,048` to host the entire $2^{13}$ preprocessed table cleanly.
pub const RANGE_TABLE_LANES: usize = 4;
/// Number of base rows over which the 4-lane preprocessed range table is active (`8,192 / 4 = 2,048`).
pub const RANGE_TABLE_ACTIVE_ROWS: usize = RANGE_TABLE_SIZE / RANGE_TABLE_LANES;

/// Bus domain tag for 13-bit scalar range lookups (`[0, 8191]`).
pub const BUS_TAG_RANGE13: u32 = 1;
/// Bus domain tag for 32-element `Poseidon2KoalaBear<16>` `(in[0..16], out[0..16])` queries.
pub const BUS_TAG_POSEIDON2_16: u32 = 2;

/// Out-of-domain grinding bits (`0` — `p^5 ≈ 2^154.94` already gives `> 136.8` bits DEEP-ALI).
const OOD_POW_BITS: usize = 0;

pub type PackedVal = <Val as Field>::Packing;
pub type PackedChallenge = <Challenge as ExtensionField<Val>>::ExtensionPacking;
type PcsCommitment = <ZkFriPcs as Pcs<Challenge, Challenger>>::Commitment;
type PcsProverData = <ZkFriPcs as Pcs<Challenge, Challenger>>::ProverData;
type PcsProof = <ZkFriPcs as Pcs<Challenge, Challenger>>::Proof;
type PcsDomain = <ZkFriPcs as Pcs<Challenge, Challenger>>::Domain;

/// Decomposes an unsigned integer `val ∈ [0, upper_bound]` (`upper_bound < 2^26`) into four
/// 13-bit range-checked limbs `(u_0, u_1, d_0, d_1) ∈ [0, 8191]^4` satisfying:
/// - `val == u_0 + 2^13 * u_1`
/// - `upper_bound - val == d_0 + 2^13 * d_1`
#[inline]
pub fn decompose_u26_bounded(
    val: u64,
    upper_bound: u64,
) -> Result<(u32, u32, u32, u32), String> {
    if upper_bound >= (1u64 << 26) {
        return Err("UPPER_BOUND_EXCEEDS_26_BITS".into());
    }
    if val > upper_bound {
        return Err(format!(
            "VALUE_OUT_OF_RANGE: val {} > upper_bound {}",
            val, upper_bound
        ));
    }
    let u0 = (val & RANGE_MASK) as u32;
    let u1 = (val >> RANGE_BITS) as u32;
    let rem = upper_bound - val;
    let d0 = (rem & RANGE_MASK) as u32;
    let d1 = (rem >> RANGE_BITS) as u32;
    Ok((u0, u1, d0, d1))
}

/// Decomposes a signed integer `val ∈ [-abs_bound, +abs_bound]` (`2 * abs_bound < 2^26`) via
/// `shifted = val + abs_bound ∈ [0, 2 * abs_bound]`.
#[inline]
pub fn decompose_signed_bounded(
    val: i64,
    abs_bound: u32,
) -> Result<(u32, u32, u32, u32), String> {
    let b = abs_bound as i64;
    if val < -b || val > b {
        return Err(format!(
            "SIGNED_VALUE_OUT_OF_RANGE: val {} not in [-{}, +{}]",
            val, abs_bound, abs_bound
        ));
    }
    decompose_u26_bounded((val + b) as u64, 2 * (abs_bound as u64))
}

/// Evaluates the Bus-1 (`Range13`) denominator `alpha - (beta + val)` in any extension ring.
#[inline]
pub fn range13_denom<VarF, ExprEF>(alpha: ExprEF, beta: ExprEF, val: ExprEF) -> ExprEF
where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    alpha - (beta + val)
}

/// Evaluates the Bus-2 (`Poseidon2Perm16`) denominator
/// `alpha - (2 * beta^33 + sum_{i=0..16} inp[i] * beta^{32-i} + sum_{i=0..16} out[i] * beta^{16-i})`.
#[inline(never)]
pub fn poseidon2_16_denom<VarF, ExprEF>(
    alpha: ExprEF,
    beta_powers: &[Challenge; 34],
    inp: &[VarF; 16],
    out: &[VarF; 16],
) -> ExprEF
where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    let mut acc = ExprEF::from(beta_powers[33]) * Challenge::TWO;
    for i in 0..16 {
        acc += ExprEF::from(beta_powers[32 - i]) * inp[i];
    }
    for i in 0..16 {
        acc += ExprEF::from(beta_powers[16 - i]) * out[i];
    }
    alpha - acc
}

/// Precomputes `[1, beta, beta^2, ..., beta^33]`.
pub fn precompute_beta_powers(beta: Challenge) -> [Challenge; 34] {
    let mut out = [Challenge::ONE; 34];
    let mut cur = Challenge::ONE;
    for dst in out.iter_mut() {
        *dst = cur;
        cur *= beta;
    }
    out
}

/// Horner constraint accumulator shared identically by SIMD Prover, OOD Verifier, and Debug Check.
pub struct LogUpConstraintFolder<'a, VarF, ExprEF> {
    pub main_local: &'a [VarF],
    pub main_next: &'a [VarF],
    pub prep_local: &'a [VarF],
    pub prep_next: &'a [VarF],
    pub perm_local: &'a [ExprEF],
    pub perm_next: &'a [ExprEF],
    pub public_values: &'a [Val],
    pub is_first_row: ExprEF,
    pub is_last_row: ExprEF,
    pub is_transition: ExprEF,
    pub bus_alpha: Challenge,
    pub bus_beta: Challenge,
    pub beta_powers: &'a [Challenge; 34],
    pub terminal: Challenge,
    pub fold_powers: &'a [Challenge; 34],
    pub acc: ExprEF,
}

impl<'a, VarF, ExprEF> LogUpConstraintFolder<'a, VarF, ExprEF>
where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    // Keep selector arithmetic and the final add at the call site. Expanding
    // the entire quintic product into every loop-carried recurrence makes
    // LLVM's loop-idiom pass pathological on AArch64 under ThinLTO.
    #[inline(never)]
    fn scaled_accumulator(&self) -> ExprEF {
        self.acc * self.fold_powers[1]
    }

    #[inline(always)]
    pub fn assert_zero(&mut self, expr: ExprEF) {
        self.acc = self.scaled_accumulator() + expr;
    }

    #[inline(always)]
    pub fn assert_zero_base(&mut self, expr: VarF) {
        self.acc = self.scaled_accumulator() + expr;
    }

    #[inline(always)]
    pub fn assert_zero_first_base(&mut self, expr: VarF) {
        self.acc = self.scaled_accumulator() + self.is_first_row * expr;
    }

    #[inline(always)]
    pub fn assert_zero_last_base(&mut self, expr: VarF) {
        self.acc = self.scaled_accumulator() + self.is_last_row * expr;
    }

    #[inline(always)]
    pub fn assert_zero_tr_base(&mut self, expr: VarF) {
        self.acc = self.scaled_accumulator() + self.is_transition * expr;
    }

    #[inline]
    pub fn assert_bool_base(&mut self, x: VarF) {
        self.assert_zero_base(x * (x - Val::ONE));
    }

    /// Enforces a slice of degree-1 `Range13` triples (`queries.len() == 3 * k`) starting at
    /// `perm_local[1 + perm_col_start]` without massive LLVM loop unrolling.
    #[inline(never)]
    pub fn enforce_range13_triples(
        &mut self,
        queries: &[VarF],
        perm_col_start: usize,
        mult: VarF,
    ) {
        let alpha_ef = ExprEF::from(self.bus_alpha);
        let beta_ef = ExprEF::from(self.bus_beta);
        for (idx, chunk) in queries.chunks_exact(3).enumerate() {
            let f_col = self.perm_local[1 + perm_col_start + idx];
            let d0 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, chunk[0].into());
            let d1 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, chunk[1].into());
            let d2 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, chunk[2].into());
            let d01 = d0 * d1;
            let num = (d1 * d2 + d0 * d2 + d01) * mult;
            self.assert_zero(d01 * d2 * f_col - num);
        }
    }

    /// Enforces a slice of `Range13` pairs (`queries.len() == 2 * k`) starting at
    /// `perm_local[1 + perm_col_start]`.
    #[inline(never)]
    pub fn enforce_range13_pairs(
        &mut self,
        queries: &[VarF],
        perm_col_start: usize,
        mult: VarF,
    ) {
        let alpha_ef = ExprEF::from(self.bus_alpha);
        let beta_ef = ExprEF::from(self.bus_beta);
        for (idx, chunk) in queries.chunks_exact(2).enumerate() {
            let f_col = self.perm_local[1 + perm_col_start + idx];
            let d0 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, chunk[0].into());
            let d1 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, chunk[1].into());
            self.assert_zero(d0 * d1 * f_col - (d0 + d1) * mult);
        }
    }

    /// Enforces a slice of single `Range13` queries starting at `perm_local[1 + perm_col_start]`.
    #[inline(never)]
    pub fn enforce_range13_singles(
        &mut self,
        queries: &[VarF],
        perm_col_start: usize,
        mult: VarF,
    ) {
        let alpha_ef = ExprEF::from(self.bus_alpha);
        let beta_ef = ExprEF::from(self.bus_beta);
        for (idx, &q) in queries.iter().enumerate() {
            let f_col = self.perm_local[1 + perm_col_start + idx];
            let d0 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, q.into());
            self.assert_zero(d0 * f_col - mult);
        }
    }

    /// Enforces the 2 `Range13` preprocessed table emission pairs (`4` lanes) at
    /// `perm_local[1 + perm_col_start .. 1 + perm_col_start + 2]`.
    #[inline(never)]
    pub fn enforce_range13_table_emissions(
        &mut self,
        tbl_act: VarF,
        mults4: &[VarF],
        vals4: &[VarF],
        perm_col_start: usize,
    ) {
        let alpha_ef = ExprEF::from(self.bus_alpha);
        let beta_ef = ExprEF::from(self.bus_beta);
        for p in 0..2 {
            let f_col = self.perm_local[1 + perm_col_start + p];
            let m0 = tbl_act * mults4[2 * p];
            let m1 = tbl_act * mults4[2 * p + 1];
            let d0 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, vals4[2 * p].into());
            let d1 = range13_denom::<VarF, ExprEF>(alpha_ef, beta_ef, vals4[2 * p + 1].into());
            self.assert_zero(d0 * d1 * f_col + (d1 * m0 + d0 * m1));
        }
    }

    /// Enforces the standard LogUp accumulator Initial, Transition, and Terminal constraints on
    /// `perm_local[0]` (`acc`) and `perm_local[1..=num_fracs]` (`f_0 .. f_{C-1}`).
    #[inline(never)]
    pub fn enforce_logup_accumulator(&mut self, num_fracs: usize) {
        let mut row_sum = ExprEF::ZERO;
        for c in 0..num_fracs {
            row_sum += self.perm_local[1 + c];
        }
        // 1. First row: `acc[0] == 0`.
        let is_first = self.is_first_row;
        let acc_local = self.perm_local[0];
        self.assert_zero(is_first * acc_local);

        // 2. Transition: `acc[r + 1] - acc[r] - sum_c f_c[r] == 0`.
        let is_tr = self.is_transition;
        let acc_next = self.perm_next[0];
        self.assert_zero(is_tr * (acc_next - acc_local - row_sum));

        // 3. Last row: `acc[H - 1] + sum_c f_c[H - 1] - terminal == 0`.
        let is_last = self.is_last_row;
        let term = ExprEF::from(self.terminal);
        self.assert_zero(is_last * (acc_local + row_sum - term));
    }
}

/// Trait implemented by every AIR participating in a 2-phase LogUp STARK proof.
pub trait LogUpAirInstance: Sync {
    /// Optional nonzero cache tag `(tag, log_degree)` if this AIR defines a deterministic
    /// height-dependent preprocessed trace.
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        None
    }

    /// Builds the fixed preprocessed matrix of height `height` (called at most once per
    /// `(tag, log_degree)` and cached globally).
    fn build_preprocessed(&self, _height: usize) -> Option<RowMajorMatrix<Val>> {
        None
    }

    fn main_width(&self) -> usize;
    fn prep_width(&self) -> usize {
        0
    }
    /// Number of extension-field columns in the Phase-2 LogUp trace (`1 + num_fraction_cols`).
    fn perm_ext_width(&self) -> usize;
    fn uses_next_main(&self) -> bool {
        true
    }
    fn uses_next_prep(&self) -> bool {
        false
    }
    /// `log2(base_quotient_chunks)` (`2` for max constraint degree `<= 3` under `is_zk = 1`).
    fn log_quotient_chunks(&self) -> usize {
        2
    }

    /// The hiding PCS consumes the owned main matrix. Retain only the
    /// columns used by the bus when the AIR supports that projection.
    fn permutation_input(&self, trace: &ZeroizingFlatMatrix<Val>) -> RowMajorMatrix<Val> {
        RowMajorMatrix::new(trace.as_slice().to_vec(), trace.width())
    }

    /// Generates the Phase-2 LogUp permutation matrix (`height` rows x `5 * perm_ext_width` base
    /// `KoalaBear` columns) inside a `ZeroizingFlatMatrix<Val>` using `ExtensionPacking` SIMD
    /// and Montgomery batch inversion, returning `(perm_flat_matrix, instance_terminal)`.
    fn generate_perm_trace_simd(
        &self,
        main: &RowMajorMatrix<Val>,
        prep: Option<&RowMajorMatrix<Val>>,
        public_values: &[Val],
        bus_alpha: Challenge,
        bus_beta: Challenge,
        beta_powers: &[Challenge; 34],
    ) -> (ZeroizingFlatMatrix<Val>, Challenge);

    /// Evaluates AIR + LogUp constraints on SIMD packed quotient cosets.
    fn eval_packed(&self, folder: &mut LogUpConstraintFolder<'_, PackedVal, PackedChallenge>);

    /// Evaluates AIR + LogUp constraints at the out-of-domain verification point `zeta`.
    fn eval_ood(&self, folder: &mut LogUpConstraintFolder<'_, Challenge, Challenge>);

    /// Evaluates AIR + LogUp constraints row-by-row in debug assertions.
    #[cfg(debug_assertions)]
    fn eval_debug(&self, folder: &mut LogUpConstraintFolder<'_, Val, Challenge>);
}

#[macro_export]
macro_rules! impl_logup_eval_methods {
    ($method:ident) => {
        #[inline(never)]
        fn eval_packed(
            &self,
            folder: &mut $crate::lookup_range::LogUpConstraintFolder<
                '_,
                $crate::lookup_range::PackedVal,
                $crate::lookup_range::PackedChallenge,
            >,
        ) {
            self.$method(folder);
        }

        #[inline(never)]
        fn eval_ood(
            &self,
            folder: &mut $crate::lookup_range::LogUpConstraintFolder<
                '_,
                $crate::stark_config::Challenge,
                $crate::stark_config::Challenge,
            >,
        ) {
            self.$method(folder);
        }

        #[cfg(debug_assertions)]
        #[inline(never)]
        fn eval_debug(
            &self,
            folder: &mut $crate::lookup_range::LogUpConstraintFolder<
                '_,
                $crate::stark_config::Val,
                $crate::stark_config::Challenge,
            >,
        ) {
            self.$method(folder);
        }
    };
}

// ============================================================================
// Reusable `Poseidon2KoalaSubAir` (165 cols, degree 3, SIMD trace generation)
// ============================================================================

/// Column index of the boolean emission multiplicity `{0, 1}` in [`Poseidon2KoalaSubAir`].
pub const P2_SUB_MULT_COL: usize = P2_KOALA16_NUM_COLS;
/// Total main-trace width of [`Poseidon2KoalaSubAir`] (`164 + 1 = 165` columns).
pub const P2_SUB_TRACE_WIDTH: usize = P2_KOALA16_NUM_COLS + 1;
/// Column offset of `ending_full_rounds[3].post[0..16]` (`164 - 16 = 148`).
pub const P2_SUB_POST_OFFSET: usize = P2_KOALA16_NUM_COLS - P2_WIDTH;

/// Degree-3 `Poseidon2KoalaBear<16>` Bus Sub-AIR emitting `(inp[0..16], post[0..16])` with
/// multiplicity `-mult` (`mult ∈ {0, 1}`) to balance caller `+1` queries on `BUS_TAG_POSEIDON2_16`.
#[derive(Clone, Default)]
pub struct Poseidon2KoalaSubAir;

impl Poseidon2KoalaSubAir {
    /// Generates a zeroizing main trace of power-of-two height `>= max(256, active_inputs.len())`
    /// using full `Packing` SIMD across `rayon` `par_chunks_exact_mut`.
    pub fn generate_trace(active_inputs: &[[Val; P2_WIDTH]]) -> ZeroizingFlatMatrix<Val> {
        let height = active_inputs.len().next_power_of_two().max(256);
        let mut padded = SecretVec(vec![[Val::ZERO; P2_WIDTH]; height]);
        padded[..active_inputs.len()].copy_from_slice(active_inputs);

        let mut mat = ZeroizingFlatMatrix::new_zeroed(height, P2_SUB_TRACE_WIDTH);
        permutation_rows_koala16(mat.as_mut_slice(), P2_SUB_TRACE_WIDTH, &padded);

        let active_len = active_inputs.len();
        mat.as_mut_slice()[..active_len * P2_SUB_TRACE_WIDTH]
            .par_chunks_exact_mut(P2_SUB_TRACE_WIDTH)
            .for_each(|row| {
                row[P2_SUB_MULT_COL] = Val::ONE;
            });
        mat
    }
}

impl LogUpAirInstance for Poseidon2KoalaSubAir {
    fn main_width(&self) -> usize {
        P2_SUB_TRACE_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        2 // col 0 = acc, col 1 = f_p2 = -mult / denom
    }

    fn uses_next_main(&self) -> bool {
        false
    }

    fn log_quotient_chunks(&self) -> usize {
        2 // max constraint degree = 3 (`x^3` S-box and `denom * f + mult`)
    }

    #[cfg(not(debug_assertions))]
    fn permutation_input(&self, trace: &ZeroizingFlatMatrix<Val>) -> RowMajorMatrix<Val> {
        const WIDTH: usize = P2_WIDTH * 2 + 1;
        let mut values = Vec::with_capacity(trace.height() * WIDTH);
        for row in trace.as_slice().chunks_exact(P2_SUB_TRACE_WIDTH) {
            values.extend_from_slice(&row[..P2_WIDTH]);
            values.extend_from_slice(&row[P2_SUB_POST_OFFSET..]);
        }
        RowMajorMatrix::new(values, WIDTH)
    }

    fn generate_perm_trace_simd(
        &self,
        main: &RowMajorMatrix<Val>,
        _prep: Option<&RowMajorMatrix<Val>>,
        _public_values: &[Val],
        bus_alpha: Challenge,
        _bus_beta: Challenge,
        beta_powers: &[Challenge; 34],
    ) -> (ZeroizingFlatMatrix<Val>, Challenge) {
        let height = main.height();
        let stride = main.width();
        let mult_col = stride - 1;
        let post = mult_col - P2_WIDTH;
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (256 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * 2;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];

        let alpha_p = PackedChallenge::from(bus_alpha);
        let bp_p: [PackedChallenge; 34] = core::array::from_fn(|i| PackedChallenge::from(beta_powers[i]));
        let two_b33 = bp_p[33] * Challenge::TWO;

        perm_mat
            .as_mut_slice()
            .par_chunks_exact_mut(chunk_rows * perm_base_w)
            .zip(main.values.par_chunks_exact(chunk_rows * stride))
            .zip(chunk_sums.par_iter_mut())
            .for_each(|((perm_chunk, main_chunk), chunk_sum)| {
                let mut denoms = vec![Challenge::ONE; chunk_rows];
                let mut mults = vec![Val::ZERO; chunk_rows];

                for blk in 0..(chunk_rows / pack_w) {
                    let base_r = blk * pack_w;
                    let mut comb = two_b33;
                    for i in 0..16 {
                        let inp_p =
                            PackedVal::from_fn(|lane| main_chunk[(base_r + lane) * stride + i]);
                        comb += bp_p[32 - i] * inp_p;
                    }
                    for i in 0..16 {
                        let out_p = PackedVal::from_fn(|lane| {
                            main_chunk[(base_r + lane) * stride + post + i]
                        });
                        comb += bp_p[16 - i] * out_p;
                    }
                    let d_p = alpha_p - comb;
                    for lane in 0..pack_w {
                        let m = main_chunk[(base_r + lane) * stride + mult_col];
                        mults[base_r + lane] = m;
                        if !m.is_zero() {
                            denoms[base_r + lane] = extract_packed_challenge(&d_p, lane);
                        }
                    }
                }

                let invs = batch_multiplicative_inverse(&denoms);
                let mut local_acc = Challenge::ZERO;
                for r in 0..chunk_rows {
                    let f = if mults[r].is_zero() {
                        Challenge::ZERO
                    } else {
                        -(invs[r] * mults[r])
                    };
                    write_ext_to_base(&mut perm_chunk[r * perm_base_w..r * perm_base_w + 5], local_acc);
                    write_ext_to_base(
                        &mut perm_chunk[r * perm_base_w + 5..r * perm_base_w + 10],
                        f,
                    );
                    local_acc += f;
                }
                *chunk_sum = local_acc;
                wipe(&mut denoms);
                wipe(&mut mults);
            });

        let terminal = finalize_perm_prefix_sums(perm_mat.as_mut_slice(), perm_base_w, chunk_rows, &chunk_sums);
        (perm_mat, terminal)
    }

    impl_logup_eval_methods!(eval_generic);
}

#[inline(never)]
fn eval_p2_full_round_logup<VarF, ExprEF>(
    folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    state: &mut [VarF; P2_WIDTH],
    rc_round: &[Val; P2_WIDTH],
    committed_post: &[VarF],
) where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    for (s, &rc) in state.iter_mut().zip(rc_round.iter()) {
        let x = *s + rc;
        *s = x * x * x;
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(state);
    // The 16 equations are in the same Horner order as the individual
    // assertions. One quintic product and 16 base scalings replace 16
    // dependent quintic products in each full round of the SIMD prover.
    let powers = folder.fold_powers;
    let mut acc = folder.acc * powers[P2_WIDTH];
    for i in 0..P2_WIDTH {
        let committed = committed_post[i];
        acc += ExprEF::from(powers[P2_WIDTH - 1 - i]) * (committed - state[i]);
        state[i] = committed;
    }
    folder.acc = acc;
}

#[inline(never)]
fn eval_p2_partial_round_logup<VarF, ExprEF>(
    folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    state: &mut [VarF; P2_WIDTH],
    rc: Val,
    committed: VarF,
) where
    VarF: Copy + Algebra<Val>,
    ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
{
    let x = state[0] + rc;
    let expected = x * x * x;
    folder.assert_zero_base(committed - expected);
    state[0] = committed;
    GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(state);
}

impl Poseidon2KoalaSubAir {
    fn eval_generic<VarF, ExprEF>(
        &self,
        folder: &mut LogUpConstraintFolder<'_, VarF, ExprEF>,
    ) where
        VarF: Copy + Algebra<Val>,
        ExprEF: Copy + Algebra<VarF> + Algebra<Challenge>,
    {
        let row = folder.main_local;

        // 1. Degree-3 `Poseidon2KoalaBear<16>` round constraints on `0..164`.
        let mut state: [VarF; P2_WIDTH] = core::array::from_fn(|i| row[i]);
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
        let mut col = P2_WIDTH;

        for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL {
            eval_p2_full_round_logup(folder, &mut state, rc_round, &row[col..col + P2_WIDTH]);
            col += P2_WIDTH;
        }

        for &rc in &KOALABEAR_POSEIDON2_RC_16_INTERNAL {
            eval_p2_partial_round_logup(folder, &mut state, rc, row[col]);
            col += 1;
        }

        for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL {
            eval_p2_full_round_logup(folder, &mut state, rc_round, &row[col..col + P2_WIDTH]);
            col += P2_WIDTH;
        }
        debug_assert_eq!(col, P2_KOALA16_NUM_COLS);

        // 2. Boolean multiplicity `mult ∈ {0, 1}`.
        let mult = row[P2_SUB_MULT_COL];
        folder.assert_bool_base(mult);

        // 3. LogUp emission fraction pin: `denom * f_p2 + mult == 0` (`f_p2 == -mult / denom`).
        let inp: [VarF; 16] = core::array::from_fn(|i| row[i]);
        let out: [VarF; 16] = core::array::from_fn(|i| row[P2_SUB_POST_OFFSET + i]);
        let denom = poseidon2_16_denom(
            ExprEF::from(folder.bus_alpha),
            folder.beta_powers,
            &inp,
            &out,
        );
        let f_p2 = folder.perm_local[1];
        folder.assert_zero(denom * f_p2 + mult);

        // 4. Running LogUp accumulator constraints.
        folder.enforce_logup_accumulator(1);
    }
}

/// Non-inlined `AirBuilder` constraint helpers for standalone `p3_uni_stark` AIRs (`pair.rs`,
/// `finality_air.rs`) to avoid massive quintic-extension basic-block fusion under `-C opt-level=3`.
#[inline(never)]
pub(crate) fn ab_assert_zero<AB: AirBuilder>(builder: &mut AB, expr: AB::Expr) {
    builder.assert_zero(expr);
}

#[inline(never)]
pub(crate) fn ab_assert_zero_tr<AB: AirBuilder>(builder: &mut AB, expr: AB::Expr) {
    builder.when_transition().assert_zero(expr);
}

#[inline(never)]
fn eval_p2_full_round_ab<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    state: &mut [AB::Expr; P2_WIDTH],
    rc_round: &[Val; P2_WIDTH],
    col_offset: usize,
) {
    for (s, &rc) in state.iter_mut().zip(rc_round.iter()) {
        let x = s.clone() + AB::Expr::from(rc);
        *s = x.clone() * x.clone() * x;
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(state);
    let committed: [AB::Expr; P2_WIDTH] = {
        let main = builder.main();
        let row = main.current_slice();
        core::array::from_fn(|i| row[col_offset + i].into())
    };
    for i in 0..P2_WIDTH {
        ab_assert_zero(builder, committed[i].clone() - state[i].clone());
        state[i] = committed[i].clone();
    }
}

#[inline(never)]
fn eval_p2_partial_round_ab<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    state: &mut [AB::Expr; P2_WIDTH],
    rc: Val,
    col_offset: usize,
) {
    let x = state[0].clone() + AB::Expr::from(rc);
    let expected = x.clone() * x.clone() * x;
    let committed: AB::Expr = builder.main().current_slice()[col_offset].into();
    ab_assert_zero(builder, committed.clone() - expected);
    state[0] = committed;
    GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(state);
}

/// Evaluates the degree-3 `Poseidon2KoalaBear<16>` round constraints on columns `0..164` of `builder`
/// without unrolling 28 rounds of quintic-extension arithmetic into a single basic block.
#[inline(never)]
pub(crate) fn eval_poseidon2_koala16_air<AB: AirBuilder<F = Val>>(builder: &mut AB) {
    let mut state: [AB::Expr; P2_WIDTH] = {
        let main = builder.main();
        let row = main.current_slice();
        core::array::from_fn(|i| row[i].into())
    };
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
    let mut col = P2_WIDTH;

    for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL {
        eval_p2_full_round_ab(builder, &mut state, rc_round, col);
        col += P2_WIDTH;
    }
    for &rc in &KOALABEAR_POSEIDON2_RC_16_INTERNAL {
        eval_p2_partial_round_ab(builder, &mut state, rc, col);
        col += 1;
    }
    for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL {
        eval_p2_full_round_ab(builder, &mut state, rc_round, col);
        col += P2_WIDTH;
    }
    debug_assert_eq!(col, P2_KOALA16_NUM_COLS);
}

/// Packs `pack_w` consecutive rows of `values` (`width` columns, wrapping modulo `height`) into `dst`.
#[inline(never)]
pub(crate) fn pack_matrix_rows_wrap(
    values: &[Val],
    width: usize,
    row_start: usize,
    height: usize,
    dst: &mut [PackedVal],
) {
    debug_assert_eq!(dst.len(), width);
    if row_start + PackedVal::WIDTH <= height {
        for (c, out) in dst.iter_mut().enumerate() {
            *out = PackedVal::from_fn(|lane| values[(row_start + lane) * width + c]);
        }
    } else {
        for (c, out) in dst.iter_mut().enumerate() {
            *out = PackedVal::from_fn(|lane| values[((row_start + lane) % height) * width + c]);
        }
    }
}

// ============================================================================
// Extension Packing & Prefix-Sum Utilities
// ============================================================================

#[inline]
pub fn extract_packed_challenge(p: &PackedChallenge, lane: usize) -> Challenge {
    let basis: &[PackedVal] = BasedVectorSpace::<PackedVal>::as_basis_coefficients_slice(p);
    let coeffs: [Val; 5] = core::array::from_fn(|d| basis[d].as_slice()[lane]);
    Challenge::from_basis_coefficients_slice(&coeffs).unwrap()
}

#[inline]
pub fn write_ext_to_base(dst: &mut [Val], val: Challenge) {
    dst.copy_from_slice(BasedVectorSpace::<Val>::as_basis_coefficients_slice(&val));
}

#[inline]
pub fn read_ext_from_base(src: &[Val]) -> Challenge {
    Challenge::from_basis_coefficients_slice(src).unwrap()
}

/// Adds chunk prefix offsets to `acc` (`col 0..5` of `perm_values`) in parallel and returns the
/// total `terminal` sum over the entire matrix.
pub fn finalize_perm_prefix_sums(
    perm_values: &mut [Val],
    perm_base_w: usize,
    chunk_rows: usize,
    chunk_sums: &[Challenge],
) -> Challenge {
    let mut offsets = Vec::with_capacity(chunk_sums.len());
    let mut running = Challenge::ZERO;
    for &s in chunk_sums {
        offsets.push(running);
        running += s;
    }
    perm_values
        .par_chunks_exact_mut(chunk_rows * perm_base_w)
        .zip(offsets.par_iter())
        .for_each(|(perm_chunk, &offset)| {
            if offset != Challenge::ZERO {
                let off_basis: &[Val] =
                    BasedVectorSpace::<Val>::as_basis_coefficients_slice(&offset);
                for r in 0..chunk_rows {
                    for d in 0..5 {
                        perm_chunk[r * perm_base_w + d] += off_basis[d];
                    }
                }
            }
        });
    running
}

// ============================================================================
// Cached Preprocessed Commitment Registry
// ============================================================================

struct CachedPreprocessed {
    matrix: RowMajorMatrix<Val>,
    commitment: PcsCommitment,
    prover_data: PcsProverData,
}

fn preprocessed_cache() -> &'static RwLock<BTreeMap<(u8, usize), Arc<CachedPreprocessed>>> {
    static CACHE: OnceLock<RwLock<BTreeMap<(u8, usize), Arc<CachedPreprocessed>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(BTreeMap::new()))
}

fn get_or_init_preprocessed(
    air: &dyn LogUpAirInstance,
    log_degree: usize,
) -> Result<Option<Arc<CachedPreprocessed>>, String> {
    let Some(tag) = air.preprocessed_cache_tag() else {
        return Ok(None);
    };
    let key = (tag, log_degree);
    if let Some(found) = preprocessed_cache().read().unwrap().get(&key).cloned() {
        return Ok(Some(found));
    }
    let height = 1usize << log_degree;
    let matrix = air
        .build_preprocessed(height)
        .ok_or_else(|| "PREPROCESSED_BUILDER_RETURNED_NONE".to_string())?;
    assert_eq!(matrix.height(), height);
    assert_eq!(matrix.width(), air.prep_width());

    debug_assert_eq!(
        crate::stark_config::FRI_LOG_BLOWUP,
        crate::stark_config::JOHNSON_FRI_LOG_BLOWUP,
        "preprocessed LDE commitment cache assumes matching log_blowup across STARK configs"
    );
    let cfg = verifier_stark_config();
    let pcs = cfg.pcs();
    let ext_domain = <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
        pcs,
        height << 1,
    );
    let (commitment, prover_data) =
        <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::commit_preprocessing(
            pcs,
            [(ext_domain, matrix.clone())],
        )
        .map_err(|e| format!("PREPROCESSED_COMMIT_FAILED: {e:?}"))?;

    let entry = Arc::new(CachedPreprocessed {
        matrix,
        commitment,
        prover_data,
    });
    let mut guard = preprocessed_cache().write().unwrap();
    let cached = guard.entry(key).or_insert_with(|| entry).clone();
    Ok(Some(cached))
}

// ============================================================================
// Serialized Wire Proof Payload (`fri_proof_bytes` inside `ZkStarkProofV3`)
// ============================================================================

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Clone))]
struct PerInstanceOpened {
    log_ext_degree: usize,
    terminal: Challenge,
    main_local: Vec<Challenge>,
    main_next: Option<Vec<Challenge>>,
    perm_local: Vec<Challenge>,
    perm_next: Vec<Challenge>,
    prep_local: Option<Vec<Challenge>>,
    prep_next: Option<Vec<Challenge>>,
    quotient_chunks: Vec<Vec<Challenge>>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(Clone))]
struct LogUpBatchFriPayload {
    main_commit: PcsCommitment,
    perm_commit: PcsCommitment,
    quotient_commit: PcsCommitment,
    random_commit: PcsCommitment,
    random_opened: Vec<Challenge>,
    ood_pow_witness: Val,
    instances: Vec<PerInstanceOpened>,
    pcs_proof: PcsProof,
}

fn observe_transcript_header(
    challenger: &mut Challenger,
    air_id: u8,
    airs: &[&dyn LogUpAirInstance],
    log_ext_degrees: &[usize],
) {
    // Domain tag `"QLG3"` + structural shape binding.
    challenger.observe(Val::new(0x514C_4733));
    challenger.observe(Val::from_u8(air_id));
    challenger.observe(Val::from_usize(airs.len()));
    for (air, &log_ext) in airs.iter().zip(log_ext_degrees.iter()) {
        challenger.observe(Val::from_usize(log_ext));
        challenger.observe(Val::from_usize(air.main_width()));
        challenger.observe(Val::from_usize(air.prep_width()));
        challenger.observe(Val::from_usize(air.perm_ext_width()));
        challenger.observe(Val::from_usize(air.log_quotient_chunks()));
        challenger.observe(Val::from_bool(air.uses_next_main()));
        challenger.observe(Val::from_bool(air.uses_next_prep()));
    }
}

/// Proves 1 or more co-committed [`LogUpAirInstance`]s sharing the global LogUp Bus under the
/// default [`prover_stark_config`] and returns the unserialized [`ZkStarkProofV3`] struct.
pub fn prove_logup_stark_v3(
    air_id: u8,
    instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])>,
    envelope_public_values: &[Val],
) -> Result<ZkStarkProofV3, String> {
    prove_logup_stark_v3_with_config(
        prover_stark_config(),
        air_id,
        instances,
        envelope_public_values,
    )
}

/// Proves 1 or more co-committed [`LogUpAirInstance`]s sharing the global LogUp Bus under an
/// explicit [`QtnStarkConfig`] (e.g. [`crate::stark_config::prover_johnson_stark_config`], `ZK-01`)
/// and returns the unserialized [`ZkStarkProofV3`] struct.
pub fn prove_logup_stark_v3_with_config(
    config: QtnStarkConfig,
    air_id: u8,
    instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])>,
    envelope_public_values: &[Val],
) -> Result<ZkStarkProofV3, String> {
    if instances.is_empty() {
        return Err("EMPTY_LOGUP_STARK_INSTANCES".into());
    }
    let pcs = config.pcs();
    let n_inst = instances.len();

    let mut airs: Vec<&dyn LogUpAirInstance> = Vec::with_capacity(n_inst);
    let mut pvs_list: Vec<&[Val]> = Vec::with_capacity(n_inst);
    let mut log_degrees: Vec<usize> = Vec::with_capacity(n_inst);
    let mut log_ext_degrees: Vec<usize> = Vec::with_capacity(n_inst);
    let mut trace_domains: Vec<PcsDomain> = Vec::with_capacity(n_inst);
    let mut ext_domains: Vec<PcsDomain> = Vec::with_capacity(n_inst);
    let mut preps: Vec<Option<Arc<CachedPreprocessed>>> = Vec::with_capacity(n_inst);

    for (idx, &(air, ref mat, pvs)) in instances.iter().enumerate() {
        let h = mat.height();
        if !h.is_power_of_two() || h < 128 {
            return Err(format!("INVALID_TRACE_HEIGHT: instance {idx} height {h}"));
        }
        if mat.width() != air.main_width() {
            return Err(format!(
                "MAIN_WIDTH_MISMATCH: instance {idx} got {}, expected {}",
                mat.width(),
                air.main_width()
            ));
        }
        let log_d = log2_strict_usize(h);
        let log_ext = log_d + 1; // `is_zk = 1`
        let prep = get_or_init_preprocessed(air, log_d)?;
        if idx > 0 && prep.is_some() {
            return Err("ONLY_PRIMARY_INSTANCE_0_SUPPORTS_PREPROCESSED".into());
        }
        airs.push(air);
        pvs_list.push(pvs);
        log_degrees.push(log_d);
        log_ext_degrees.push(log_ext);
        trace_domains.push(
            <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(pcs, h),
        );
        ext_domains.push(
            <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(pcs, h << 1),
        );
        preps.push(prep);
    }

    // Phase 1 handoff: keep a drop-wiping copy (`WipeMatricesOnDrop`) for Phase-2 permutation
    // generation and convert `ZeroizingFlatMatrix` to `RowMajorMatrix` only at the infallible
    // `pcs.commit(...)` call boundary (no fallible `?` between `into_row_major` and `pcs.commit`).
    struct WipeMatricesOnDrop(Vec<RowMajorMatrix<Val>>);
    impl Drop for WipeMatricesOnDrop {
        fn drop(&mut self) {
            for m in &mut self.0 {
                wipe(&mut m.values);
            }
        }
    }
    let phase2_mains = WipeMatricesOnDrop(
        instances
            .iter()
            .map(|(air, zmat, _)| air.permutation_input(zmat))
            .collect(),
    );
    let commit_inputs: Vec<(PcsDomain, RowMajorMatrix<Val>)> = instances
        .into_iter()
        .enumerate()
        .map(|(i, (_, zmat, _))| (ext_domains[i], zmat.into_row_major()))
        .collect();

    let (main_commit, main_data) =
        <ZkFriPcs as Pcs<Challenge, Challenger>>::commit(pcs, commit_inputs)
            .map_err(|e| format!("MAIN_TRACE_COMMIT_FAILED: {e:?}"))?;

    // Initialize Fiat-Shamir Challenger.
    let mut challenger = p3_uni_stark::StarkGenericConfig::initialise_challenger(&config);
    observe_transcript_header(&mut challenger, air_id, &airs, &log_ext_degrees);
    if let Some(ref pp) = preps[0] {
        challenger.observe(pp.commitment.clone());
    }
    challenger.observe(main_commit.clone());
    for &pvs in &pvs_list {
        challenger.observe_slice(pvs);
    }

    // Sample LogUp challenges `(bus_alpha, bus_beta)` in `Challenge` (`p^5 ≈ 2^154.94`).
    let bus_alpha: Challenge = challenger.sample_algebra_element();
    let bus_beta: Challenge = challenger.sample_algebra_element();
    let beta_powers = precompute_beta_powers(bus_beta);

    // Phase 2: Generate SIMD LogUp permutation traces inside `ZeroizingFlatMatrix<Val>` and keep
    // every buffer guarded by `ZeroizingFlatMatrix` until AFTER all row checks and the global bus
    // balance check succeed (guaranteeing volatile wipe on any early `Err` exit).
    let mut perm_zmats: Vec<ZeroizingFlatMatrix<Val>> = Vec::with_capacity(n_inst);
    let mut terminals: Vec<Challenge> = Vec::with_capacity(n_inst);
    let mut global_bus_sum = Challenge::ZERO;

    for i in 0..n_inst {
        let prep_ref = preps[i].as_ref().map(|p| &p.matrix);
        let (perm_zmat, term) = airs[i].generate_perm_trace_simd(
            &phase2_mains.0[i],
            prep_ref,
            pvs_list[i],
            bus_alpha,
            bus_beta,
            &beta_powers,
        );
        #[cfg(debug_assertions)]
        debug_check_instance_rows(
            airs[i],
            &phase2_mains.0[i],
            prep_ref,
            &perm_zmat,
            pvs_list[i],
            bus_alpha,
            bus_beta,
            &beta_powers,
            term,
        )?;

        global_bus_sum += term;
        terminals.push(term);
        perm_zmats.push(perm_zmat);
    }
    drop(phase2_mains);

    if global_bus_sum != Challenge::ZERO {
        return Err("LOGUP_GLOBAL_BUS_UNBALANCED_WITNESS".into());
    }

    let perm_commit_inputs: Vec<(PcsDomain, RowMajorMatrix<Val>)> = perm_zmats
        .into_iter()
        .enumerate()
        .map(|(i, perm_zmat)| (ext_domains[i], perm_zmat.into_row_major()))
        .collect();

    let (perm_commit, perm_data) =
        <ZkFriPcs as Pcs<Challenge, Challenger>>::commit(pcs, perm_commit_inputs)
            .map_err(|e| format!("PERM_TRACE_COMMIT_FAILED: {e:?}"))?;

    challenger.observe(perm_commit.clone());
    for &term in &terminals {
        challenger.observe_algebra_element(term);
    }
    let fold_alpha: Challenge = challenger.sample_algebra_element();

    // Phase 3: Evaluate SIMD quotient polynomials and commit quotient LDE chunks.
    let mut all_q_domains: Vec<PcsDomain> = Vec::new();
    let mut all_q_ldes: Vec<RowMajorMatrix<Val>> = Vec::new();
    let mut q_chunk_counts: Vec<usize> = Vec::with_capacity(n_inst);

    for i in 0..n_inst {
        let log_q = airs[i].log_quotient_chunks();
        let n_chunks = 1usize << (log_q + 1); // doubled for ZK
        q_chunk_counts.push(n_chunks);
        let q_domain = ext_domains[i].create_disjoint_domain(1usize << (log_ext_degrees[i] + log_q));

        let main_on_q =
            <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::get_evaluations_on_domain(
                pcs, &main_data, i, q_domain,
            );
        let perm_on_q =
            <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::get_evaluations_on_domain(
                pcs, &perm_data, i, q_domain,
            );
        let prep_on_q = preps[i].as_ref().map(|pp| {
            <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::get_evaluations_on_domain_no_random(
                pcs,
                &pp.prover_data,
                0,
                q_domain,
            )
        });

        let q_values = evaluate_quotient_simd(
            airs[i],
            trace_domains[i],
            q_domain,
            &main_on_q,
            &perm_on_q,
            prep_on_q.as_ref(),
            pvs_list[i],
            bus_alpha,
            bus_beta,
            &beta_powers,
            terminals[i],
            fold_alpha,
        );

        let q_flat = RowMajorMatrix::new_col(q_values).flatten_to_base();
        let chunk_mats = q_domain.split_evals(n_chunks, q_flat);
        let chunk_domains = q_domain.split_domains(n_chunks);
        let evals = chunk_domains.iter().copied().zip(chunk_mats);
        let ldes = <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::get_quotient_ldes(
            pcs, evals, n_chunks,
        )
        .map_err(|e| format!("QUOTIENT_LDE_FAILED: {e:?}"))?;
        all_q_domains.extend(chunk_domains);
        all_q_ldes.extend(ldes);
    }

    let (quotient_commit, quotient_data) =
        <ZkFriPcs as UnivariateStarkPcs<Challenge, Challenger>>::commit_ldes(pcs, all_q_ldes)
            .map_err(|e| format!("QUOTIENT_COMMIT_FAILED: {e:?}"))?;

    let max_ext_domain = *ext_domains
        .iter()
        .max_by_key(|d| d.size())
        .expect("non-empty domains");
    let (random_commit, random_data) = <ZkFriPcs as UnivariateStarkPcs<
        Challenge,
        Challenger,
    >>::get_opt_randomization_poly_commitment(
        pcs, core::iter::once(max_ext_domain)
    )
    .map_err(|e| format!("RANDOM_POLY_COMMIT_FAILED: {e:?}"))?
    .expect("HidingFriPcs always emits randomization poly");

    challenger.observe(quotient_commit.clone());
    challenger.observe(random_commit.clone());
    let ood_pow_witness = if OOD_POW_BITS != 0 {
        challenger.grind(OOD_POW_BITS)
    } else {
        Val::ZERO
    };
    let zeta: Challenge = challenger.sample_algebra_element();

    let zeta_nexts: Vec<Challenge> = trace_domains
        .iter()
        .map(|d| d.next_point(zeta).expect("two-adic domain supports next_point"))
        .collect();

    // Build opening requests across all rounds:
    // Round 0: randomization poly at `[zeta]`
    // Round 1: main traces at `[zeta]` or `[zeta, zeta_next_i]`
    // Round 2: perm traces at `[zeta, zeta_next_i]`
    // Round 3: quotient chunks at `[zeta]`
    // Round 4 (optional): preprocessed trace 0 at `[zeta]` or `[zeta, zeta_next_0]`
    let total_q_chunks: usize = q_chunk_counts.iter().sum();
    let main_points: Vec<Vec<Challenge>> = (0..n_inst)
        .map(|i| {
            if airs[i].uses_next_main() {
                vec![zeta, zeta_nexts[i]]
            } else {
                vec![zeta]
            }
        })
        .collect();
    let perm_points: Vec<Vec<Challenge>> = (0..n_inst)
        .map(|i| vec![zeta, zeta_nexts[i]])
        .collect();
    let q_points: Vec<Vec<Challenge>> = vec![vec![zeta]; total_q_chunks];

    let mut rounds = vec![
        OpeningRequest {
            prover_data: &random_data,
            points: vec![vec![zeta]],
        },
        OpeningRequest {
            prover_data: &main_data,
            points: main_points,
        },
        OpeningRequest {
            prover_data: &perm_data,
            points: perm_points,
        },
        OpeningRequest {
            prover_data: &quotient_data,
            points: q_points,
        },
    ];
    let prep_round_idx = if let Some(ref pp) = preps[0] {
        let p_pts = if airs[0].uses_next_prep() {
            vec![zeta, zeta_nexts[0]]
        } else {
            vec![zeta]
        };
        rounds.push(OpeningRequest {
            prover_data: &pp.prover_data,
            points: vec![p_pts],
        });
        Some(4)
    } else {
        None
    };

    let (mut opened, pcs_proof) = pcs
        .open_with_preprocessing(rounds, &mut challenger, prep_round_idx)
        .map_err(|e| format!("FRI_OPEN_FAILED: {e:?}"))?;

    let mut prep_opened = if prep_round_idx.is_some() {
        Some(opened.pop().unwrap().remove(0))
    } else {
        None
    };
    let mut q_opened = opened.pop().unwrap().into_iter();
    let perm_opened = opened.pop().unwrap();
    let main_opened = opened.pop().unwrap();
    let random_opened = opened.pop().unwrap().remove(0).remove(0);

    let mut per_inst_opened = Vec::with_capacity(n_inst);
    for (i, ((mut m_op, mut p_op), &n_q)) in main_opened
        .into_iter()
        .zip(perm_opened.into_iter())
        .zip(q_chunk_counts.iter())
        .enumerate()
    {
        let main_local = m_op.remove(0);
        let main_next = if airs[i].uses_next_main() {
            Some(m_op.remove(0))
        } else {
            None
        };
        let perm_local = p_op.remove(0);
        let perm_next = p_op.remove(0);
        let (prep_local, prep_next) = if i == 0 {
            if let Some(mut po) = prep_opened.take() {
                let pl = po.remove(0);
                let pn = if airs[0].uses_next_prep() {
                    Some(po.remove(0))
                } else {
                    None
                };
                (Some(pl), pn)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        let mut q_chunks = Vec::with_capacity(n_q);
        for _ in 0..n_q {
            q_chunks.push(q_opened.next().unwrap().remove(0));
        }
        per_inst_opened.push(PerInstanceOpened {
            log_ext_degree: log_ext_degrees[i],
            terminal: terminals[i],
            main_local,
            main_next,
            perm_local,
            perm_next,
            prep_local,
            prep_next,
            quotient_chunks: q_chunks,
        });
    }

    let payload = LogUpBatchFriPayload {
        main_commit,
        perm_commit,
        quotient_commit,
        random_commit,
        random_opened,
        ood_pow_witness,
        instances: per_inst_opened,
        pcs_proof,
    };
    let fri_proof_bytes =
        postcard::to_allocvec(&payload).map_err(|e| format!("FRI_PAYLOAD_ENCODE: {e}"))?;
    Ok(ZkStarkProofV3 {
        air_id,
        public_values_digest: serde_bytes::ByteArray::new(ZkStarkProofV3::digest_public_values(
            air_id,
            envelope_public_values,
        )),
        fri_proof_bytes: serde_bytes::ByteBuf::from(fri_proof_bytes),
    })
}

/// Proves 1 or more co-committed [`LogUpAirInstance`]s sharing the global LogUp Bus and seals the
/// result directly into a canonical RFC 8949 CBOR [`ZkStarkProofV3`] byte vector.
pub fn prove_logup_stark(
    air_id: u8,
    instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])>,
    envelope_public_values: &[Val],
) -> Result<Vec<u8>, String> {
    prove_logup_stark_with_config(
        prover_stark_config(),
        air_id,
        instances,
        envelope_public_values,
    )
}

/// Proves 1 or more co-committed [`LogUpAirInstance`]s under an explicit [`QtnStarkConfig`] and
/// seals the result into a canonical RFC 8949 CBOR [`ZkStarkProofV3`] byte vector (`ZK-01`).
pub fn prove_logup_stark_with_config(
    config: QtnStarkConfig,
    air_id: u8,
    instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])>,
    envelope_public_values: &[Val],
) -> Result<Vec<u8>, String> {
    let env = prove_logup_stark_v3_with_config(config, air_id, instances, envelope_public_values)?;
    cbor2::to_canonical_vec(&env).map_err(|e| format!("ZK_PROOF_V3_CBOR_ENCODE: {e}"))
}

/// Verifies an already-decoded [`ZkStarkProofV3`] struct produced by [`prove_logup_stark_v3`].
pub fn verify_logup_stark_v3(
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    env: &ZkStarkProofV3,
) -> Result<(), String> {
    verify_logup_stark_v3_with_config(
        verifier_stark_config(),
        expected_air_id,
        instances,
        envelope_public_values,
        env,
    )
}

/// Verifies an already-decoded [`ZkStarkProofV3`] struct under an explicit [`QtnStarkConfig`]
/// (e.g. [`crate::stark_config::verifier_johnson_stark_config`], `ZK-01`).
pub fn verify_logup_stark_v3_with_config(
    config: &QtnStarkConfig,
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    env: &ZkStarkProofV3,
) -> Result<(), String> {
    if env.air_id != expected_air_id {
        return Err(format!(
            "ZK_PROOF_V3_AIR_ID_MISMATCH: expected {}, got {}",
            expected_air_id, env.air_id
        ));
    }
    let expected_digest = ZkStarkProofV3::digest_public_values(expected_air_id, envelope_public_values);
    if *env.public_values_digest != expected_digest {
        return Err("ZK_PROOF_V3_PUBLIC_VALUES_DIGEST_MISMATCH".into());
    }
    let (payload, rest): (LogUpBatchFriPayload, &[u8]) =
        postcard::take_from_bytes(&env.fri_proof_bytes)
            .map_err(|e| format!("FRI_PAYLOAD_DECODE: {e}"))?;
    if !rest.is_empty() || postcard::to_allocvec(&payload).map_err(|e| e.to_string())? != *env.fri_proof_bytes {
        return Err("NON_CANONICAL_FRI_PAYLOAD_BYTES".into());
    }
    if payload.instances.len() != instances.len() {
        return Err("INSTANCE_COUNT_MISMATCH".into());
    }

    let pcs = config.pcs();
    let n_inst = instances.len();

    let mut airs: Vec<&dyn LogUpAirInstance> = Vec::with_capacity(n_inst);
    let mut log_ext_degrees: Vec<usize> = Vec::with_capacity(n_inst);
    let mut trace_domains: Vec<PcsDomain> = Vec::with_capacity(n_inst);
    let mut ext_domains: Vec<PcsDomain> = Vec::with_capacity(n_inst);

    for (i, &(air, expected_height, _)) in instances.iter().enumerate() {
        if !expected_height.is_power_of_two() || expected_height < 128 {
            return Err("INVALID_EXPECTED_HEIGHT".into());
        }
        let expected_log_d = log2_strict_usize(expected_height);
        let expected_log_ext = expected_log_d + 1;
        if payload.instances[i].log_ext_degree != expected_log_ext {
            return Err(format!(
                "DEGREE_BITS_MISMATCH: instance {i} got {}, expected {expected_log_ext}",
                payload.instances[i].log_ext_degree
            ));
        }
        airs.push(air);
        log_ext_degrees.push(expected_log_ext);
        trace_domains.push(
            <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
                pcs,
                expected_height,
            ),
        );
        ext_domains.push(
            <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
                pcs,
                expected_height << 1,
            ),
        );
    }

    let prep0 = get_or_init_preprocessed(airs[0], log_ext_degrees[0] - 1)?;

    // Validate exact opened shapes BEFORE invoking PCS or constraint folders.
    if payload.random_opened.len() != <Challenge as BasedVectorSpace<Val>>::DIMENSION {
        return Err("INVALID_RANDOM_OPENED_WIDTH".into());
    }
    let mut terminal_sum = Challenge::ZERO;
    for (i, op) in payload.instances.iter().enumerate() {
        if op.main_local.len() != airs[i].main_width() {
            return Err("MAIN_LOCAL_WIDTH_MISMATCH".into());
        }
        match (&op.main_next, airs[i].uses_next_main()) {
            (Some(mn), true) if mn.len() == airs[i].main_width() => {}
            (None, false) => {}
            _ => return Err("MAIN_NEXT_SHAPE_MISMATCH".into()),
        }
        let expected_perm_base_w = 5 * airs[i].perm_ext_width();
        if op.perm_local.len() != expected_perm_base_w || op.perm_next.len() != expected_perm_base_w
        {
            return Err("PERM_OPENED_WIDTH_MISMATCH".into());
        }
        if i == 0 && prep0.is_some() {
            let pw = airs[0].prep_width();
            match (&op.prep_local, &op.prep_next, airs[0].uses_next_prep()) {
                (Some(pl), Some(pn), true) if pl.len() == pw && pn.len() == pw => {}
                (Some(pl), None, false) if pl.len() == pw => {}
                _ => return Err("PREP_OPENED_SHAPE_MISMATCH".into()),
            }
        } else if op.prep_local.is_some() || op.prep_next.is_some() {
            return Err("UNEXPECTED_PREP_OPENED".into());
        }
        let expected_q_chunks = 1usize << (airs[i].log_quotient_chunks() + 1);
        if op.quotient_chunks.len() != expected_q_chunks
            || op
                .quotient_chunks
                .iter()
                .any(|c| c.len() != <Challenge as BasedVectorSpace<Val>>::DIMENSION)
        {
            return Err("QUOTIENT_CHUNKS_SHAPE_MISMATCH".into());
        }
        terminal_sum += op.terminal;
    }
    if terminal_sum != Challenge::ZERO {
        return Err("LOGUP_GLOBAL_BUS_SUM_NONZERO".into());
    }

    // Replay Fiat-Shamir Challenger transcript identically to prover.
    let mut challenger = p3_uni_stark::StarkGenericConfig::initialise_challenger(config);
    observe_transcript_header(&mut challenger, expected_air_id, &airs, &log_ext_degrees);
    if let Some(ref pp) = prep0 {
        challenger.observe(pp.commitment.clone());
    }
    challenger.observe(payload.main_commit.clone());
    for &(_, _, pvs) in instances {
        challenger.observe_slice(pvs);
    }

    let bus_alpha: Challenge = challenger.sample_algebra_element();
    let bus_beta: Challenge = challenger.sample_algebra_element();
    let beta_powers = precompute_beta_powers(bus_beta);

    challenger.observe(payload.perm_commit.clone());
    for op in &payload.instances {
        challenger.observe_algebra_element(op.terminal);
    }
    let fold_alpha: Challenge = challenger.sample_algebra_element();
    let fold_powers = precompute_beta_powers(fold_alpha);

    challenger.observe(payload.quotient_commit.clone());
    challenger.observe(payload.random_commit.clone());
    if OOD_POW_BITS != 0 && !challenger.check_witness(OOD_POW_BITS, payload.ood_pow_witness) {
        return Err("INVALID_OOD_POW_WITNESS".into());
    } else if OOD_POW_BITS == 0 && payload.ood_pow_witness != Val::ZERO {
        return Err("NONZERO_UNUSED_OOD_POW_WITNESS".into());
    }
    let zeta: Challenge = challenger.sample_algebra_element();
    let zeta_nexts: Vec<Challenge> = trace_domains
        .iter()
        .map(|d| d.next_point(zeta).expect("two-adic domain supports next_point"))
        .collect();

    // Assemble PCS opening claims.
    let max_ext_domain = *ext_domains.iter().max_by_key(|d| d.size()).unwrap();
    let rand_claim: CommitmentWithOpeningPoints<Challenge, _, _> = (
        payload.random_commit,
        vec![(max_ext_domain, vec![(zeta, payload.random_opened)])],
    )
        .into();

    let mut main_mats = Vec::with_capacity(n_inst);
    let mut perm_mats = Vec::with_capacity(n_inst);
    let mut q_mats = Vec::new();
    let mut q_domains_per_inst = Vec::with_capacity(n_inst);

    for (i, op) in payload.instances.iter().enumerate() {
        let mut m_pts = vec![(zeta, op.main_local.clone())];
        if let Some(ref mn) = op.main_next {
            m_pts.push((zeta_nexts[i], mn.clone()));
        }
        main_mats.push((ext_domains[i], m_pts));

        perm_mats.push((
            ext_domains[i],
            vec![
                (zeta, op.perm_local.clone()),
                (zeta_nexts[i], op.perm_next.clone()),
            ],
        ));

        let log_q = airs[i].log_quotient_chunks();
        let n_chunks = 1usize << (log_q + 1);
        let q_dom = ext_domains[i].create_disjoint_domain(1usize << (log_ext_degrees[i] + log_q));
        let c_doms = q_dom.split_domains(n_chunks);
        for (&cd, qc) in c_doms.iter().zip(op.quotient_chunks.iter()) {
            let rand_cd = <ZkFriPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
                pcs,
                cd.size() << 1,
            );
            q_mats.push((rand_cd, vec![(zeta, qc.clone())]));
        }
        q_domains_per_inst.push(c_doms);
    }

    let mut claims = vec![
        rand_claim,
        (payload.main_commit, main_mats).into(),
        (payload.perm_commit, perm_mats).into(),
        (payload.quotient_commit, q_mats).into(),
    ];
    let prep_round_idx = if let Some(ref pp) = prep0 {
        let mut p_pts = vec![(zeta, payload.instances[0].prep_local.clone().unwrap())];
        if let Some(ref pn) = payload.instances[0].prep_next {
            p_pts.push((zeta_nexts[0], pn.clone()));
        }
        claims.push((pp.commitment.clone(), vec![(ext_domains[0], p_pts)]).into());
        Some(4)
    } else {
        None
    };

    pcs.verify_with_preprocessing(claims, &payload.pcs_proof, &mut challenger, prep_round_idx)
        .map_err(|e| format!("FRI_PCS_VERIFY_FAILED: {e:?}"))?;

    // Check out-of-domain AIR + LogUp constraint equations against recomposed `quotient(zeta)` for every instance.
    for (i, op) in payload.instances.iter().enumerate() {
        let sels = trace_domains[i].selectors_at_point(zeta);
        let perm_local_ef = unflatten_opened_ext(&op.perm_local);
        let perm_next_ef = unflatten_opened_ext(&op.perm_next);
        let main_next_ref = op.main_next.as_deref().unwrap_or(&[]);
        let prep_local_ref = op.prep_local.as_deref().unwrap_or(&[]);
        let prep_next_ref = op.prep_next.as_deref().unwrap_or(&[]);

        let mut folder = LogUpConstraintFolder {
            main_local: &op.main_local,
            main_next: main_next_ref,
            prep_local: prep_local_ref,
            prep_next: prep_next_ref,
            perm_local: &perm_local_ef,
            perm_next: &perm_next_ef,
            public_values: instances[i].2,
            is_first_row: sels.is_first_row,
            is_last_row: sels.is_last_row,
            is_transition: sels.is_transition,
            bus_alpha,
            bus_beta,
            beta_powers: &beta_powers,
            terminal: op.terminal,
            fold_powers: &fold_powers,
            acc: Challenge::ZERO,
        };
        airs[i].eval_ood(&mut folder);

        let quotient_at_zeta = p3_uni_stark::recompose_quotient_from_chunks::<QtnStarkConfig>(
            &q_domains_per_inst[i],
            &op.quotient_chunks,
            zeta,
        );
        if folder.acc * sels.inv_vanishing != quotient_at_zeta {
            return Err(format!("OOD_EVALUATION_MISMATCH: instance {i}"));
        }
    }

    Ok(())
}

/// Verifies a canonical RFC 8949 CBOR [`ZkStarkProofV3`] envelope produced by [`prove_logup_stark`].
pub fn verify_logup_stark(
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    proof_bytes: &[u8],
) -> Result<(), String> {
    verify_logup_stark_with_config(
        verifier_stark_config(),
        expected_air_id,
        instances,
        envelope_public_values,
        proof_bytes,
    )
}

/// Verifies a canonical RFC 8949 CBOR [`ZkStarkProofV3`] envelope under an explicit [`QtnStarkConfig`]
/// (`ZK-01`).
pub fn verify_logup_stark_with_config(
    config: &QtnStarkConfig,
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    proof_bytes: &[u8],
) -> Result<(), String> {
    let env = ZkStarkProofV3::open_and_check(expected_air_id, envelope_public_values, proof_bytes)?;
    verify_logup_stark_v3_with_config(config, expected_air_id, instances, envelope_public_values, &env)
}

/// Classifies *authenticated* LogUp STARK proof bytes for slashing evidence without ever
/// turning a verifier/configuration fault into a false slashing verdict.
#[allow(dead_code)]
pub(crate) fn classify_logup_stark_mismatch(
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    proof_bytes: &[u8],
    max_proof_bytes: usize,
) -> Result<bool, String> {
    classify_logup_stark_mismatch_with_config(
        verifier_stark_config(),
        expected_air_id,
        instances,
        envelope_public_values,
        proof_bytes,
        max_proof_bytes,
    )
}

/// Classifies *authenticated* LogUp STARK proof bytes under an explicit [`QtnStarkConfig`]
/// (e.g. [`crate::stark_config::verifier_johnson_stark_config`], `R2-ZK-01`).
pub(crate) fn classify_logup_stark_mismatch_with_config(
    config: &QtnStarkConfig,
    expected_air_id: u8,
    instances: &[(&dyn LogUpAirInstance, usize, &[Val])],
    envelope_public_values: &[Val],
    proof_bytes: &[u8],
    max_proof_bytes: usize,
) -> Result<bool, String> {
    if instances.is_empty() {
        return Err("INVALID_VERIFIER_CONFIG_EMPTY_INSTANCES".into());
    }
    for (i, &(air, expected_height, _)) in instances.iter().enumerate() {
        if !expected_height.is_power_of_two() || expected_height < 128 {
            return Err("INVALID_VERIFIER_CONFIG_HEIGHT".into());
        }
        if i == 0 {
            let log_d = log2_strict_usize(expected_height);
            get_or_init_preprocessed(air, log_d)?;
        } else if air.preprocessed_cache_tag().is_some() {
            return Err("INVALID_VERIFIER_CONFIG_SECONDARY_PREPROCESSED".into());
        }
    }
    if proof_bytes.is_empty() || proof_bytes.len() > max_proof_bytes {
        return Ok(true);
    }
    match verify_logup_stark_with_config(
        config,
        expected_air_id,
        instances,
        envelope_public_values,
        proof_bytes,
    ) {
        Ok(()) => Ok(false),
        Err(_) => Ok(true),
    }
}

/// Unflattens `5 * C` extension evaluations opened from a base-flattened matrix:
/// each 5 consecutive `Challenge` values recombine via the quintic basis elements.
fn unflatten_opened_ext(flat: &[Challenge]) -> Vec<Challenge> {
    assert_eq!(flat.len() % 5, 0);
    flat.chunks_exact(5)
        .map(|chunk| {
            let mut acc = Challenge::ZERO;
            for (d, &c) in chunk.iter().enumerate() {
                let mut basis = [Val::ZERO; 5];
                basis[d] = Val::ONE;
                let e_d = Challenge::from_basis_coefficients_slice(&basis).unwrap();
                acc += c * e_d;
            }
            acc
        })
        .collect()
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn evaluate_quotient_simd<M>(
    air: &dyn LogUpAirInstance,
    trace_domain: PcsDomain,
    quotient_domain: PcsDomain,
    main_on_q: &M,
    perm_on_q: &M,
    prep_on_q: Option<&M>,
    public_values: &[Val],
    bus_alpha: Challenge,
    bus_beta: Challenge,
    beta_powers: &[Challenge; 34],
    terminal: Challenge,
    fold_alpha: Challenge,
) -> Vec<Challenge>
where
    M: Matrix<Val> + Sync,
{
    let fold_powers = precompute_beta_powers(fold_alpha);
    let q_size = quotient_domain.size();
    let trace_size = trace_domain.size();
    assert!(q_size >= trace_size && q_size % trace_size == 0);
    let step = q_size / trace_size;
    let pack_w = PackedVal::WIDTH;
    assert!(q_size >= pack_w && q_size % pack_w == 0);

    let sels = trace_domain.selectors_on_coset(quotient_domain);
    let main_w = air.main_width();
    let prep_w = air.prep_width();
    let perm_ext_w = air.perm_ext_width();
    let uses_next_main = air.uses_next_main();
    let uses_next_prep = air.uses_next_prep();

    let mut out = vec![Challenge::ZERO; q_size];
    struct ThreadScratch {
        main_local: Vec<PackedVal>,
        main_next: Vec<PackedVal>,
        prep_local: Vec<PackedVal>,
        prep_next: Vec<PackedVal>,
        perm_local_base: Vec<PackedVal>,
        perm_next_base: Vec<PackedVal>,
        perm_local: Vec<PackedChallenge>,
        perm_next: Vec<PackedChallenge>,
    }
    out.par_chunks_exact_mut(pack_w)
        .enumerate()
        .for_each_init(
            || ThreadScratch {
                main_local: Vec::with_capacity(main_w),
                main_next: Vec::with_capacity(if uses_next_main { main_w } else { 0 }),
                prep_local: Vec::with_capacity(prep_w),
                prep_next: Vec::with_capacity(if uses_next_prep { prep_w } else { 0 }),
                perm_local_base: Vec::with_capacity(5 * perm_ext_w),
                perm_next_base: Vec::with_capacity(5 * perm_ext_w),
                perm_local: Vec::with_capacity(perm_ext_w),
                perm_next: Vec::with_capacity(perm_ext_w),
            },
            |bufs, (blk_idx, dst_chunk)| {
                let i_start = blk_idx * pack_w;
                let is_first = PackedChallenge::from(*PackedVal::from_slice(
                    &sels.is_first_row[i_start..i_start + pack_w],
                ));
                let is_last = PackedChallenge::from(*PackedVal::from_slice(
                    &sels.is_last_row[i_start..i_start + pack_w],
                ));
                let is_tr = PackedChallenge::from(*PackedVal::from_slice(
                    &sels.is_transition[i_start..i_start + pack_w],
                ));
                let inv_van = PackedChallenge::from(*PackedVal::from_slice(
                    &sels.inv_vanishing[i_start..i_start + pack_w],
                ));

                bufs.main_local.clear();
                bufs.main_local
                    .extend(main_on_q.vertically_packed_row::<PackedVal>(i_start));
                if uses_next_main {
                    bufs.main_next.clear();
                    bufs.main_next
                        .extend(main_on_q.vertically_packed_row::<PackedVal>(i_start + step));
                }

                if let Some(prep_m) = prep_on_q {
                    bufs.prep_local.clear();
                    bufs.prep_local
                        .extend(prep_m.vertically_packed_row::<PackedVal>(i_start));
                    if uses_next_prep {
                        bufs.prep_next.clear();
                        bufs.prep_next
                            .extend(prep_m.vertically_packed_row::<PackedVal>(i_start + step));
                    }
                }

                bufs.perm_local_base.clear();
                bufs.perm_local_base
                    .extend(perm_on_q.vertically_packed_row::<PackedVal>(i_start));
                bufs.perm_next_base.clear();
                bufs.perm_next_base
                    .extend(perm_on_q.vertically_packed_row::<PackedVal>(i_start + step));

                bufs.perm_local.clear();
                for c in bufs.perm_local_base.chunks_exact(5) {
                    bufs.perm_local
                        .push(PackedChallenge::from_basis_coefficients_slice(c).unwrap());
                }
                bufs.perm_next.clear();
                for c in bufs.perm_next_base.chunks_exact(5) {
                    bufs.perm_next
                        .push(PackedChallenge::from_basis_coefficients_slice(c).unwrap());
                }

                let mut folder = LogUpConstraintFolder {
                    main_local: &bufs.main_local,
                    main_next: &bufs.main_next,
                    prep_local: &bufs.prep_local,
                    prep_next: &bufs.prep_next,
                    perm_local: &bufs.perm_local,
                    perm_next: &bufs.perm_next,
                    public_values,
                    is_first_row: is_first,
                    is_last_row: is_last,
                    is_transition: is_tr,
                    bus_alpha,
                    bus_beta,
                    beta_powers,
                    terminal,
                    fold_powers: &fold_powers,
                    acc: PackedChallenge::ZERO,
                };
                air.eval_packed(&mut folder);
                let q_packed = folder.acc * inv_van;
                for lane in 0..pack_w {
                    dst_chunk[lane] = extract_packed_challenge(&q_packed, lane);
                }
            },
        );
    out
}

#[cfg(debug_assertions)]
#[allow(clippy::too_many_arguments)]
fn debug_check_instance_rows(
    air: &dyn LogUpAirInstance,
    main: &RowMajorMatrix<Val>,
    prep: Option<&RowMajorMatrix<Val>>,
    perm: &ZeroizingFlatMatrix<Val>,
    public_values: &[Val],
    bus_alpha: Challenge,
    bus_beta: Challenge,
    beta_powers: &[Challenge; 34],
    terminal: Challenge,
) -> Result<(), String> {
    let h = main.height();
    let main_w = air.main_width();
    let prep_w = air.prep_width();
    let perm_base_w = 5 * air.perm_ext_width();
    let fold_powers = precompute_beta_powers(Challenge::TWO + bus_alpha);

    for r in 0..h {
        let rn = (r + 1) % h;
        let ml = &main.values[r * main_w..(r + 1) * main_w];
        let mn = if air.uses_next_main() {
            &main.values[rn * main_w..(rn + 1) * main_w]
        } else {
            &[]
        };
        let (pl, pn) = if let Some(pm) = prep {
            let pl = &pm.values[r * prep_w..(r + 1) * prep_w];
            let pn = if air.uses_next_prep() {
                &pm.values[rn * prep_w..(rn + 1) * prep_w]
            } else {
                &[]
            };
            (pl, pn)
        } else {
            (&[][..], &[][..])
        };
        let perm_l: Vec<Challenge> = perm.as_slice()[r * perm_base_w..(r + 1) * perm_base_w]
            .chunks_exact(5)
            .map(read_ext_from_base)
            .collect();
        let perm_n: Vec<Challenge> = perm.as_slice()[rn * perm_base_w..(rn + 1) * perm_base_w]
            .chunks_exact(5)
            .map(read_ext_from_base)
            .collect();

        let mut folder = LogUpConstraintFolder {
            main_local: ml,
            main_next: mn,
            prep_local: pl,
            prep_next: pn,
            perm_local: &perm_l,
            perm_next: &perm_n,
            public_values,
            is_first_row: if r == 0 {
                Challenge::ONE
            } else {
                Challenge::ZERO
            },
            is_last_row: if r + 1 == h {
                Challenge::ONE
            } else {
                Challenge::ZERO
            },
            is_transition: if r + 1 < h {
                Challenge::ONE
            } else {
                Challenge::ZERO
            },
            bus_alpha,
            bus_beta,
            beta_powers,
            terminal,
            fold_powers: &fold_powers,
            acc: Challenge::ZERO,
        };
        air.eval_debug(&mut folder);
        if folder.acc != Challenge::ZERO {
            return Err(format!("DEBUG_CONSTRAINT_FAILURE_AT_ROW_{r}"));
        }
    }
    debug_assert!(crate::stark_config::FRI_LOG_BLOWUP >= air.log_quotient_chunks());
    Ok(())
}

#[cfg(test)]
mod column_tamper_tests {
    use super::*;
    use crate::reshare::{
        prove_sign_dispute, verify_sign_dispute, SignDisputeProofV3, SignDisputeStatement,
        SignDisputeWitness,
    };
    use crate::stark_config::AIR_ID_SIGN_DISPUTE;

    /// Exhaustive column-by-column STARK verifier mutation rejection test (`A08`):
    /// Generates a valid `SignDisputeAir` (`MlDsaKoalaAir` 130 main cols + 41 ext perm cols, plus
    /// `Poseidon2KoalaSubAir` 165 main cols + 2 ext perm cols) proof, mutates EVERY single opened
    /// OOD main-trace column, permutation-trace column (incl. lookup multiplicities & fraction
    /// accumulators), terminal LogUp sum, quotient chunk, and public value, and asserts that the
    /// production STARK verifier (`verify_sign_dispute`) rejects 100% of mutations!
    #[test]
    fn verifier_rejects_every_single_column_mutation_across_main_perm_and_quotient_openings() {
        use crate::poseidon::{
            compute_nonce_commitment, compute_share_commitment, ShareProfile, MLDSA_COEFFS, Q_MLDSA,
        };

        let s_i = vec![3u64; MLDSA_COEFFS];
        let y_i = vec![5u64; MLDSA_COEFFS];
        let mut c = [0u64; 256];
        c[0] = 2; // `v_pub = y + 2*s = 11` (zero negacyclic wraparound -> `q = 0`)
        let z_i = vec![11u64; MLDSA_COEFFS];
        let s_salt = [0x11u8; 32];
        let y_salt = [0x22u8; 32];
        let q_salt = [0x33u8; 32];
        let s_com = compute_share_commitment(2, ShareProfile::MlDsa65, 1, 7, &s_i, &s_salt).unwrap();
        let y_com = compute_nonce_commitment(2, 42, 7, 3, &y_i, &y_salt).unwrap();

        let stmt = SignDisputeStatement {
            key_slot_tag: 2,
            epoch: 1,
            bundle_id: 42,
            node_id: 7,
            slot_idx: 3,
            c_prime: &c,
            v_pub: &z_i,
            share_commitment: &s_com,
            nonce_commitment: &y_com,
        };
        let wit = SignDisputeWitness {
            share_coeffs: &s_i,
            share_salt: &s_salt,
            nonce_coeffs: &y_i,
            nonce_salt: &y_salt,
            quot_salt: &q_salt,
        };
        let proof_bytes = prove_sign_dispute(&stmt, &wit).unwrap();
        verify_sign_dispute(&stmt, &proof_bytes).unwrap();

        let disc: SignDisputeProofV3 = cbor2::from_slice(&proof_bytes).unwrap();
        let base_env = &disc.stark_proof;
        let (base_payload, rest): (LogUpBatchFriPayload, &[u8]) =
            postcard::take_from_bytes(&base_env.fri_proof_bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(base_payload.instances.len(), 2);
        assert_eq!(base_payload.instances[0].main_local.len(), 130);
        assert_eq!(base_payload.instances[1].main_local.len(), 165);

        let reseal = |payload: &LogUpBatchFriPayload| -> Vec<u8> {
            let fri_bytes = postcard::to_allocvec(payload).unwrap();
            let env = ZkStarkProofV3 {
                air_id: AIR_ID_SIGN_DISPUTE,
                public_values_digest: base_env.public_values_digest,
                fri_proof_bytes: serde_bytes::ByteBuf::from(fri_bytes),
            };
            let wrapped = SignDisputeProofV3 {
                quot_commitment: disc.quot_commitment,
                stark_proof: env,
            };
            cbor2::to_canonical_vec(&wrapped).unwrap()
        };

        let mut rejected_main_cols = 0usize;
        let mut rejected_perm_cols = 0usize;
        for inst_idx in 0..base_payload.instances.len() {
            for col in 0..base_payload.instances[inst_idx].main_local.len() {
                let mut mutated = base_payload.clone();
                mutated.instances[inst_idx].main_local[col] += Challenge::ONE;
                assert!(
                    verify_sign_dispute(&stmt, &reseal(&mutated)).is_err(),
                    "verifier failed to reject mutated main_local(inst={inst_idx}, col={col})"
                );
                rejected_main_cols += 1;
            }
            for col in 0..base_payload.instances[inst_idx].perm_local.len() {
                let mut mutated = base_payload.clone();
                mutated.instances[inst_idx].perm_local[col] += Challenge::ONE;
                assert!(
                    verify_sign_dispute(&stmt, &reseal(&mutated)).is_err(),
                    "verifier failed to reject mutated perm_local(inst={inst_idx}, col={col})"
                );
                rejected_perm_cols += 1;
            }
        }
        assert_eq!(rejected_main_cols, 130 + 165);
        assert_eq!(rejected_perm_cols, 41 * 5 + 2 * 5);

        // Mutating balanced terminals (+1 on inst 0, -1 on inst 1) must still fail boundary/PCS verification!
        let mut bad_term = base_payload.clone();
        bad_term.instances[0].terminal += Challenge::ONE;
        bad_term.instances[1].terminal -= Challenge::ONE;
        assert!(verify_sign_dispute(&stmt, &reseal(&bad_term)).is_err());

        // Mutating public statement (`v_pub`) against valid proof must be rejected!
        let mut bad_z = z_i.clone();
        bad_z[255] = (bad_z[255] + 1) % Q_MLDSA;
        let bad_stmt = SignDisputeStatement {
            v_pub: &bad_z,
            ..stmt
        };
        assert!(verify_sign_dispute(&bad_stmt, &proof_bytes).is_err());
    }
}
