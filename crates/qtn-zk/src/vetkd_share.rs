//! Server-side `KoalaBear` + LogUp Zero-Knowledge STARK proof (`VetKdShareAir`) of all 11
//! legacy `PQ-vetKD` extraction share equations (superseded by Module-MP12 `VetKdExtractShareAir`
//! in Wave 3A).

use super::pair::absorb;
use super::*;
use crate::field_ext::{
    add_qc, eval_poly_256_qc, lagrange_weights_at, mul_qc, pow_mod, split_qc_26, sub_qc,
    FsChallengeStream,
};
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    classify_logup_stark_mismatch, extract_packed_challenge, finalize_perm_prefix_sums,
    pack_matrix_rows_wrap, poseidon2_16_denom, prove_logup_stark, verify_logup_stark,
    write_ext_to_base, LogUpAirInstance, LogUpConstraintFolder, PackedChallenge, PackedVal,
    Poseidon2KoalaSubAir, RANGE_TABLE_ACTIVE_ROWS, RANGE_TABLE_LANES, RANGE_TABLE_SIZE,
};
use crate::poseidon::{
    ascii_tag4, bytes_to_digest, digest_to_bytes, encode_header_8, salt_bytes_to_u16_limbs,
    share_commitment_header, ShareProfile, P2_RATE, P2_WIDTH, Q_VETKD,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{Challenge, Val, AIR_ID_VETKD_EXTRACT_SHARE};
use crate::threshold::{hash, Hash, Opening, MAX_PROOF};
use p3_field::{
    batch_multiplicative_inverse, Algebra, Field, PackedValue, PrimeCharacteristicRing,
    PrimeField32,
};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;
use serde_bytes::{ByteArray, Bytes};
use std::sync::atomic::{AtomicU32, Ordering};

pub const ROWS: usize = 4096;
const ACTIVE_P2_PERMS: usize = 3948;
const P2_ROWS: usize = 4096;

const START: [usize; 12] = [0, 20, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50];
const END: [usize; 12] = [19, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 60];
const POLYS: usize = 61;

// Preprocessed schedule columns (`103` static cached columns):
const PRE_HDR0_START: usize = 0; // 12 cols (`i in 0..12`, `step == 0`)
const PRE_HDR1_START: usize = 12; // 8 cols (`i in 3..11`, `step == 1`)
const PRE_COEFF_QC: usize = 20; // `< Q_VETKD` coeff rows (`i in {0, 3..=11}`)
const PRE_COEFF_SMALL: usize = 21; // `0..=6` coeff rows (`i == 1`)
const PRE_COEFF_SMUDGE: usize = 22; // `< 2^46` coeff rows (`i == 2`)
const PRE_FOLD_K_START: usize = 23; // 61 cols (`k in 0..61`, `step == 66`)
const PRE_SALT0: usize = 84; // `step == 67`
const PRE_SALT1_START: usize = 85; // 12 cols (`i in 0..12`, `step == 68`)
const PRE_PAD: usize = 97; // rows `4009..4096`
const PRE_TABLE_ACTIVE: usize = 98; // rows `0..2048`
const PRE_TABLE_VAL_START: usize = 99; // 4 cols
const SHARE_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE_TABLE_LANES; // 103

// Main trace columns (`160` columns):
const COL_P2_IN_START: usize = 0; // 16
const COL_P2_OUT_START: usize = 16; // 16
const COL_POLY_ACC_START: usize = 32; // 12 (`3 x 4` 13-bit limbs)
const COL_GRAND_SUM_START: usize = 44; // 12 (`3 x 4` 13-bit limbs)
const COL_LANES_START: usize = 56; // 28 (`4 * 7`)
const COL_CH_START: usize = 84; // 72 (`3 * 24`)
const COL_TABLE_MULTS_START: usize = 156; // 4
const SHARE_TRACE_WIDTH: usize = COL_TABLE_MULTS_START + RANGE_TABLE_LANES; // 160

// LogUp fraction cols (`44` cols: 12 lane pairs + 29 channel triples + 2 table pairs + 1 p2 Bus):
const SHARE_NUM_FRAC_COLS: usize = 44;
const SHARE_PERM_EXT_WIDTH: usize = 1 + SHARE_NUM_FRAC_COLS;

// Public values (`1,052` `KoalaBear` elements):
// - `0..48`: `powers` (`4 * 12`)
// - `48..780`: `weights` (`61 * 12 = 732`)
// - `780..940`: `hdr` (`12` openings: `4` single-Rate8 `4*8=32` + `8` pair `8*16=128` -> `12 * 16 = 192` uniform!)
//   Let's store `12 * 16 = 192` (`780..972`): `hdr[i][0..8]` for step 0, `hdr[i][8..16]` for step 1!
// - `972..1068`: `commitments` (`12 * 8 = 96`)
// - `1068..1080`: `target` (`12`)
const PI_POWERS: usize = 0; // 48
const PI_WEIGHTS: usize = 48; // 732
const PI_HDR: usize = 780; // 192 (`12 * 16`)
const PI_COM: usize = 972; // 96 (`12 * 8`)
const PI_TARGET: usize = 1068; // 12
const SHARE_NUM_PUBLIC: usize = 1080;

/// Public polynomials in canonical coefficient order. The caller expands A, u and
/// h*u independently from the approved ciphertext and transport key.
pub struct VetKdShare<'a> {
    pub context: Hash,
    pub epoch: u64,
    pub sender: u32,
    pub signers: &'a [u32],
    pub pair_contexts: &'a [Hash],
    /// A in row-major order, b, (u, h*u), and (c1,c2).
    pub a: &'a [Vec<u64>],
    pub b: &'a [Vec<u64>],
    pub u: &'a [Vec<u64>],
    pub output: &'a [Vec<u64>],
}

struct Inputs {
    public: Vec<Val>,
    powers: [[u64; 3]; 4],
    weights: [[u64; 3]; POLYS],
}

fn valid_poly(p: &[u64]) -> bool {
    p.len() == 256 && p.iter().all(|&x| x < Q_VETKD)
}

impl VetKdShare<'_> {
    fn headers(&self) -> Result<[[Val; 16]; 12], String> {
        if self.signers.len() != 9
            || self.signers.windows(2).any(|w| w[0] >= w[1])
            || self.signers[0] == 0
            || self.signers[8] > 13
            || !self.signers.contains(&self.sender)
            || self.pair_contexts.len() != 8
        {
            return Err("invalid vetKD signers".into());
        }
        let mut hdr = [[Val::ZERO; 16]; 12];
        hdr[0][..8].copy_from_slice(&share_commitment_header(
            3,
            ShareProfile::VetKd,
            self.epoch,
            self.sender,
        )?);
        for (i, tag) in [(1, b"QVRE"), (2, b"QVSM"), (11, b"QVQU")] {
            hdr[i][..8].copy_from_slice(&encode_header_8(
                ascii_tag4(tag),
                3,
                21,
                self.epoch,
                0,
                self.sender,
                0,
            ));
        }
        for (h, c) in hdr[3..11].iter_mut().zip(self.pair_contexts) {
            *h = salt_bytes_to_u16_limbs(c);
        }
        Ok(hdr)
    }

    fn inputs(&self, commitments: &[Hash]) -> Result<Inputs, String> {
        let hdr = self.headers()?;
        if commitments.len() != 12
            || self.a.len() != 100
            || self.b.len() != 10
            || self.u.len() != 20
            || self.output.len() != 11
            || self
                .a
                .iter()
                .chain(self.b)
                .chain(self.u)
                .chain(self.output)
                .any(|p| !valid_poly(p))
        {
            return Err("invalid vetKD public data".into());
        }
        let index = self
            .signers
            .iter()
            .position(|&id| id == self.sender)
            .unwrap();
        let lambda = lagrange_weights_at(self.signers, 0, Q_VETKD)?[index];
        let as_bytes = |v: &[Hash]| v.iter().copied().map(ByteArray::new).collect::<Vec<_>>();
        let mut fs = FsChallengeStream::from_seed(hash(
            "VetKdShare",
            &(
                Bytes::new(&self.context),
                self.epoch,
                self.sender,
                self.signers,
                as_bytes(self.pair_contexts),
                self.a,
                self.b,
                self.u,
                self.output,
                as_bytes(commitments),
            ),
        )?);
        let mut powers = [[0; 3]; 4];
        let mut weights = [[0; 3]; POLYS];
        let mut target = [0; 3];
        for j in 0..3 {
            let alpha = fs.sample_qc_nonzero();
            let gamma = fs.sample_qc_nonzero();
            for (i, p) in powers.iter_mut().enumerate() {
                p[j] = pow_mod(alpha, (i + 1) as u64, Q_VETKD);
            }
            let a256 = pow_mod(alpha, 256, Q_VETKD);
            let g = |i: usize| pow_mod(gamma, i as u64, Q_VETKD);
            let product = |v: &[u64]| mul_qc(alpha, eval_poly_256_qc(v, alpha));
            let last = mul_qc(g(10), a256);
            for i in 0..20 {
                weights[i][j] = mul_qc(mul_qc(g(10), lambda), product(&self.u[i]));
            }
            for m in 0..10 {
                let mut w = mul_qc(g(10), product(&self.b[m]));
                for k in 0..10 {
                    w = add_qc(w, mul_qc(g(k), product(&self.a[10 * m + k])));
                }
                weights[20 + m][j] = w;
            }
            for k in 0..11 {
                let w = mul_qc(g(k), a256);
                weights[30 + k][j] = w;
                weights[50 + k][j] = sub_qc(0, mul_qc(g(k), add_qc(1, a256)));
                target[j] = add_qc(
                    target[j],
                    mul_qc(w, eval_poly_256_qc(&self.output[k], alpha)),
                );
            }
            weights[41][j] = last;
            for (i, &other) in self
                .signers
                .iter()
                .filter(|&&v| v != self.sender)
                .enumerate()
            {
                weights[42 + i][j] = if self.sender < other {
                    last
                } else {
                    sub_qc(0, last)
                };
            }
            let ones = eval_poly_256_qc(&[1; 256], alpha);
            for k in 20..=41 {
                let offset = if k == 41 { 1 << 45 } else { 3 };
                target[j] = add_qc(target[j], mul_qc(weights[k][j], mul_qc(offset, ones)));
            }
        }
        let mut public = Vec::with_capacity(SHARE_NUM_PUBLIC);
        for v in powers.iter().chain(weights.iter()) {
            public.extend_from_slice(&qc_triple_to_limbs13(*v));
        }
        public.extend(hdr.into_iter().flatten());
        for c in commitments {
            public.extend_from_slice(&bytes_to_digest(c)?);
        }
        public.extend_from_slice(&qc_triple_to_limbs13(target));
        debug_assert_eq!(public.len(), SHARE_NUM_PUBLIC);
        Ok(Inputs {
            public,
            powers,
            weights,
        })
    }

    /// Openings in order C, shifted r/e1/e2, shifted smudge, 8 unsigned pair masks, Q.
    pub fn commitments(&self, values: &[Opening]) -> Result<Vec<Hash>, String> {
        let hdr = self.headers()?;
        if values.len() != 12 {
            return Err("invalid witness count".into());
        }
        let mut out = Vec::with_capacity(12);
        for (i, o) in values.iter().enumerate() {
            let bound = match i {
                1 => 7,
                2 => 1 << 46,
                _ => Q_VETKD,
            };
            if o.coeffs.len() != 256 * (END[i] - START[i] + 1)
                || o.coeffs.iter().any(|&x| x >= bound)
            {
                return Err("invalid witness range or length".into());
            }
            let mut s = [Val::ZERO; P2_WIDTH];
            let mut c0 = absorb(&mut s, &hdr[i][..8]);
            wipe(&mut c0);
            if (3..11).contains(&i) {
                let mut c1 = absorb(&mut s, &hdr[i][8..16]);
                wipe(&mut c1);
            }
            for chunk in o.coeffs.chunks_exact(4) {
                let mut limbs = [Val::ZERO; 8];
                for m in 0..4 {
                    let (lo, hi) = split_qc_26(chunk[m]);
                    limbs[2 * m] = Val::new(lo as u32);
                    limbs[2 * m + 1] = Val::new(hi as u32);
                }
                let mut cm = absorb(&mut s, &limbs);
                wipe(&mut cm);
                wipe(&mut limbs);
            }
            let mut salt_words = salt_bytes_to_u16_limbs(&o.salt);
            for chunk in salt_words.chunks_exact(P2_RATE) {
                let mut cs = absorb(&mut s, chunk);
                wipe(&mut cs);
            }
            wipe(&mut salt_words);
            out.push(digest_to_bytes(s[..8].try_into().unwrap()));
            wipe(&mut s);
        }
        Ok(out)
    }

    pub fn prove(&self, values: &[Opening]) -> Result<(Vec<Hash>, Vec<u8>), String> {
        let commitments = self.commitments(values)?;
        let input = self.inputs(&commitments)?;
        let (main_mat, p2_mat) = input.trace(values)?;
        let air_main = VetKdShareAir;
        let air_p2 = Poseidon2KoalaSubAir;
        let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
            (&air_main, main_mat, &input.public),
            (&air_p2, p2_mat, &[]),
        ];
        let proof = prove_logup_stark(AIR_ID_VETKD_EXTRACT_SHARE, instances, &input.public)?;
        Ok((commitments, proof))
    }

    /// Public inputs and the signed proof digest must be authenticated first.
    pub fn proves_mismatch(&self, commitments: &[Hash], bytes: &[u8]) -> Result<bool, String> {
        let input = self.inputs(commitments)?;
        let air_main = VetKdShareAir;
        let air_p2 = Poseidon2KoalaSubAir;
        let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
            (&air_main, ROWS, &input.public),
            (&air_p2, P2_ROWS, &[]),
        ];
        classify_logup_stark_mismatch(
            AIR_ID_VETKD_EXTRACT_SHARE,
            &instances,
            &input.public,
            bytes,
            MAX_PROOF,
        )
    }

    pub fn verify(&self, commitments: &[Hash], bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() || bytes.len() > MAX_PROOF {
            return Err("oversize share proof".into());
        }
        let input = self.inputs(commitments)?;
        let air_main = VetKdShareAir;
        let air_p2 = Poseidon2KoalaSubAir;
        let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
            (&air_main, ROWS, &input.public),
            (&air_p2, P2_ROWS, &[]),
        ];
        verify_logup_stark(AIR_ID_VETKD_EXTRACT_SHARE, &instances, &input.public, bytes)
    }
}

#[derive(Clone, Default)]
pub struct VetKdShareAir;

#[inline(never)]
fn build_share_lane_queries<VarF: Copy + Algebra<Val>>(
    local: &[VarF],
    prep: &[VarF],
) -> ([[VarF; 6]; 4], VarF, VarF) {
    let s_qc = prep[PRE_COEFF_QC];
    let s_small = prep[PRE_COEFF_SMALL];
    let s_smudge = prep[PRE_COEFF_SMUDGE];
    let mut s_salt = prep[PRE_SALT0];
    for i in 0..12 {
        s_salt += prep[PRE_SALT1_START + i];
    }
    let mut s_fold = VarF::ZERO;
    for k in 0..POLYS {
        s_fold += prep[PRE_FOLD_K_START + k];
    }

    let s_lane_act = s_qc + s_small + s_smudge + s_salt;
    let s_ch_act = s_qc + s_small + s_smudge + s_fold;

    let mut lq = [[VarF::ZERO; 6]; 4];
    for m in 0..4 {
        let b = COL_LANES_START + m * QC_LANE_COLS;
        let x0 = local[b];
        let x1 = local[b + 1];
        let x2 = local[b + 2];
        let x3 = local[b + 3];
        let cap0 = local[b + 6];
        let q4 = s_qc * (cap0 + Val::new(QC_LO0_SHIFT))
            + s_small * (x0 + Val::new(ETA3_MAX_SHIFT))
            + s_smudge * (x3 + Val::new(SMUDGE46_HI_SHIFT))
            + s_salt * (x1 + Val::new(U3_MAX_SHIFT));
        let q5 = s_salt * (x3 + Val::new(U3_MAX_SHIFT));
        lq[m] = [x0, q4, x1, q5, x2, x3];
    }
    (lq, s_lane_act, s_ch_act)
}

impl LogUpAirInstance for VetKdShareAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(3)
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert_eq!(height, ROWS);
        let mut values = vec![Val::ZERO; ROWS * SHARE_PREP_WIDTH];
        let mut idx = 0usize;
        let n_openings = std::hint::black_box(12usize);
        let n_steps = std::hint::black_box(69usize);
        for i in 0..n_openings {
            let k_start = std::hint::black_box(START[i]);
            let k_end = std::hint::black_box(END[i]);
            for k in k_start..=k_end {
                for step in 0..n_steps {
                    if (step < 2 && k != k_start)
                        || (step == 1 && !(3..11).contains(&i))
                        || (step >= 67 && k != k_end)
                    {
                        continue;
                    }
                    let row = &mut values[idx * SHARE_PREP_WIDTH..(idx + 1) * SHARE_PREP_WIDTH];
                    match step {
                        0 => row[PRE_HDR0_START + i] = Val::ONE,
                        1 => row[PRE_HDR1_START + (i - 3)] = Val::ONE,
                        2..=65 => match i {
                            1 => row[PRE_COEFF_SMALL] = Val::ONE,
                            2 => row[PRE_COEFF_SMUDGE] = Val::ONE,
                            _ => row[PRE_COEFF_QC] = Val::ONE,
                        },
                        66 => row[PRE_FOLD_K_START + k] = Val::ONE,
                        67 => row[PRE_SALT0] = Val::ONE,
                        68 => row[PRE_SALT1_START + i] = Val::ONE,
                        _ => unreachable!(),
                    }
                    idx += 1;
                }
            }
        }
        debug_assert_eq!(idx, 4009);
        for r in idx..std::hint::black_box(ROWS) {
            values[r * SHARE_PREP_WIDTH + PRE_PAD] = Val::ONE;
        }
        for r in 0..std::hint::black_box(RANGE_TABLE_ACTIVE_ROWS) {
            let row = &mut values[r * SHARE_PREP_WIDTH..(r + 1) * SHARE_PREP_WIDTH];
            row[PRE_TABLE_ACTIVE] = Val::ONE;
            for t in 0..RANGE_TABLE_LANES {
                row[PRE_TABLE_VAL_START + t] = Val::from_usize(r * RANGE_TABLE_LANES + t);
            }
        }
        Some(RowMajorMatrix::new(values, SHARE_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        SHARE_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        SHARE_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        SHARE_PERM_EXT_WIDTH
    }

    fn uses_next_prep(&self) -> bool {
        true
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
        let prep = prep.expect("VetKdShareAir requires preprocessed trace");
        let height = main.height();
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * SHARE_PERM_EXT_WIDTH;
        let mut perm_mat = ZeroizingFlatMatrix::new_zeroed(height, perm_base_w);
        let mut chunk_sums = vec![Challenge::ZERO; height / chunk_rows];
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

                let mut local_p = [PackedVal::ZERO; SHARE_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; SHARE_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base + lr;
                    pack_matrix_rows_wrap(&main.values, SHARE_TRACE_WIDTH, gr, height, &mut local_p);
                    pack_matrix_rows_wrap(&prep.values, SHARE_PREP_WIDTH, gr, height, &mut prep_p);

                    let (lq_p, s_lane_p, s_ch_p) = build_share_lane_queries(&local_p, &prep_p);
                    let ch0_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START..COL_CH_START + QC_CH_COLS],
                    );
                    let ch1_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + QC_CH_COLS..COL_CH_START + 2 * QC_CH_COLS],
                    );
                    let ch2_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + 2 * QC_CH_COLS..COL_CH_START + 3 * QC_CH_COLS],
                    );

                    // `p2_act` is `1` on every row except `fold` and `pad`!
                    let mut s_fold_p = PackedVal::ZERO;
                    for k in 0..POLYS {
                        s_fold_p += prep_p[PRE_FOLD_K_START + k];
                    }
                    let p2_act_p = PackedVal::ONE - s_fold_p - prep_p[PRE_PAD];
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

                    for fc in 0..12 {
                        let val = if fl[0].is_zero() {
                            Challenge::ZERO
                        } else {
                            (inv_r[2 * fc] + inv_r[2 * fc + 1]) * fl[0]
                        };
                        write_ext_to_base(&mut p_row[5 * (1 + fc)..5 * (2 + fc)], val);
                        row_delta += val;
                    }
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
                    for p in 0..2 {
                        let val = -(inv_r[111 + 2 * p] * fl[2 + 2 * p]
                            + inv_r[111 + 2 * p + 1] * fl[3 + 2 * p]);
                        let col = 41 + p;
                        write_ext_to_base(&mut p_row[5 * (1 + col)..5 * (2 + col)], val);
                        row_delta += val;
                    }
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

    impl_logup_eval_methods!(eval_generic);
}

impl VetKdShareAir {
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
        let next_prep = folder.prep_next;
        let pis = folder.public_values;

        let s_qc = prep[PRE_COEFF_QC];
        let s_small = prep[PRE_COEFF_SMALL];
        let s_smudge = prep[PRE_COEFF_SMUDGE];
        let s_coeff = s_qc + s_small + s_smudge;
        let mut s_hdr0 = VarF::ZERO;
        let mut s_salt1 = VarF::ZERO;
        for i in 0..12 {
            s_hdr0 += prep[PRE_HDR0_START + i];
            s_salt1 += prep[PRE_SALT1_START + i];
        }
        let mut s_fold = VarF::ZERO;
        for k in 0..POLYS {
            s_fold += prep[PRE_FOLD_K_START + k];
        }
        let s_pad = prep[PRE_PAD];

        let c8192 = Val::new(8192);
        let next_26: [VarF; 8] = core::array::from_fn(|idx| {
            let m = idx / 2;
            let b = COL_LANES_START + m * QC_LANE_COLS;
            if idx % 2 == 0 {
                next[b] + next[b + 1] * c8192
            } else {
                next[b + 2] + next[b + 3] * c8192
            }
        });

        // 1. Lane range constraints (`< Q_C` on `s_qc`, upper limbs zero on `s_small`).
        for m in 0..4 {
            let b = COL_LANES_START + m * QC_LANE_COLS;
            enforce_qc_lane_canonical(folder, s_qc, &local[b..b + QC_LANE_COLS]);
            folder.assert_zero_base(s_small * local[b + 1]);
            folder.assert_zero_base(s_small * local[b + 2]);
            folder.assert_zero_base(s_small * local[b + 3]);
        }

        // 2. Opening header initialization & commitment finalization checks.
        for j in 0..8 {
            let mut init_hdr0 = VarF::ZERO;
            for i in 0..12 {
                init_hdr0 += prep[PRE_HDR0_START + i] * pis[PI_HDR + 16 * i + j];
                let com_ij = pis[PI_COM + 8 * i + j];
                folder.assert_zero_base(
                    prep[PRE_SALT1_START + i] * (local[COL_P2_OUT_START + j] - com_ij),
                );
            }
            folder.assert_zero_base(local[COL_P2_IN_START + j] * s_hdr0 - init_hdr0);
            folder.assert_zero_base(s_hdr0 * local[COL_P2_IN_START + 8 + j]);
        }

        // 3. Sponge transitions across rows (`step 0 -> 1 | coeff`, `coeff -> coeff | fold`, `fold -> coeff | salt0`, `salt0 -> salt1`).
        let mut next_hdr1_val = [VarF::ZERO; 8];
        let mut next_is_hdr1 = VarF::ZERO;
        for idx8 in 0..8 {
            let np = next_prep[PRE_HDR1_START + idx8];
            next_is_hdr1 += np;
            let i = 3 + idx8;
            for j in 0..8 {
                next_hdr1_val[j] += np * pis[PI_HDR + 16 * i + 8 + j];
            }
        }
        let mut next_is_salt1 = VarF::ZERO;
        for i in 0..12 {
            next_is_salt1 += next_prep[PRE_SALT1_START + i];
        }
        let next_is_lane_absorb = next_prep[PRE_COEFF_QC]
            + next_prep[PRE_COEFF_SMALL]
            + next_prep[PRE_COEFF_SMUDGE]
            + next_prep[PRE_SALT0]
            + next_is_salt1;
        let mut next_is_fold = VarF::ZERO;
        for k in 0..POLYS {
            next_is_fold += next_prep[PRE_FOLD_K_START + k];
        }

        let cont_sponge = VarF::ONE - s_salt1 - s_pad;
        for j in 0..8 {
            let carried_lo = local[COL_P2_OUT_START + j];
            let expected_lo = carried_lo + next_hdr1_val[j] + next_is_lane_absorb * next_26[j];
            folder.assert_zero_tr_base(
                cont_sponge * (VarF::ONE - next_is_fold) * (next[COL_P2_IN_START + j] - expected_lo),
            );
            folder.assert_zero_tr_base(
                cont_sponge
                    * (VarF::ONE - next_is_fold)
                    * (next[COL_P2_IN_START + 8 + j] - local[COL_P2_OUT_START + 8 + j]),
            );
            folder.assert_zero_tr_base(
                cont_sponge * next_is_fold * (next[COL_P2_OUT_START + j] - local[COL_P2_OUT_START + j]),
            );
            folder.assert_zero_tr_base(
                cont_sponge
                    * next_is_fold
                    * (next[COL_P2_OUT_START + 8 + j] - local[COL_P2_OUT_START + 8 + j]),
            );
        }
        let _ = next_is_hdr1;

        // 4. 3-challenge radix-8192 `Z_{Q_C}` modular reduction & accumulator transitions.
        let gate_ch = s_coeff + s_fold;

        for ch in 0..3 {
            let p_acc: [VarF; 4] = core::array::from_fn(|i| local[COL_POLY_ACC_START + 4 * ch + i]);
            let g_acc: [VarF; 4] =
                core::array::from_fn(|i| local[COL_GRAND_SUM_START + 4 * ch + i]);
            let c_limbs: [[VarF; 4]; 4] = core::array::from_fn(|m| {
                let b = COL_LANES_START + m * QC_LANE_COLS;
                [local[b], local[b + 1], local[b + 2], local[b + 3]]
            });

            let a1: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_POWERS + 4 * ch + i]));
            let a2: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_POWERS + 12 + 4 * ch + i]));
            let a3: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_POWERS + 24 + 4 * ch + i]));
            let a4: [VarF; 4] =
                core::array::from_fn(|i| VarF::from(pis[PI_POWERS + 36 + 4 * ch + i]));

            // Degree-1 `prep` weight selector on `fold` rows (`0` on all non-fold rows!):
            let mut w_fold = [VarF::ZERO; 4];
            for k in 0..POLYS {
                let pk = prep[PRE_FOLD_K_START + k];
                for i in 0..4 {
                    w_fold[i] += pk * pis[PI_WEIGHTS + 12 * k + 4 * ch + i];
                }
            }

            let mut p_sum = [VarF::ZERO; 7];
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &p_acc, &a4);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[0], &a3);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[1], &a2);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[2], &a1);
            for i in 0..4 {
                p_sum[i] += s_coeff * c_limbs[3][i];
            }
            // Note: `w_fold` is ALREADY multiplied by `prep[PRE_FOLD_K_START + k]` (`0` outside fold),
            // so pass `VarF::ONE` as gate to keep degree strictly `<= 3H`!
            add_mul_limbs13_expr(&mut p_sum, VarF::ONE, &p_acc, &w_fold);
            for i in 0..4 {
                p_sum[i] += s_fold * g_acc[i];
            }

            let cbase = COL_CH_START + ch * QC_CH_COLS;
            enforce_qc_channel_constraints(
                folder,
                gate_ch,
                &local[cbase..cbase + QC_CH_COLS],
                &p_sum,
            );

            for i in 0..4 {
                let p_idx = COL_POLY_ACC_START + 4 * ch + i;
                let g_idx = COL_GRAND_SUM_START + 4 * ch + i;
                let z_i = local[cbase + i];

                folder.assert_zero_first_base(local[p_idx]);
                folder.assert_zero_first_base(local[g_idx]);
                folder.assert_zero_last_base(local[g_idx] - pis[PI_TARGET + 4 * ch + i]);

                folder.assert_zero_tr_base(next[p_idx] - s_coeff * z_i);
                folder.assert_zero_tr_base(
                    next[g_idx] - (s_fold * z_i + (VarF::ONE - s_fold) * local[g_idx]),
                );
            }
        }

        // 5. LogUp fraction pins (`44` fraction cols).
        let (lq, s_lane_act, s_ch_act) = build_share_lane_queries(local, prep);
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

        let p2_act = VarF::ONE - s_fold - s_pad;
        let p2_inp: [VarF; 16] = core::array::from_fn(|i| local[COL_P2_IN_START + i]);
        let p2_out: [VarF; 16] = core::array::from_fn(|i| local[COL_P2_OUT_START + i]);
        let alpha_ef = ExprEF::from(folder.bus_alpha);
        let d_p2 = poseidon2_16_denom(alpha_ef, folder.beta_powers, &p2_inp, &p2_out);
        folder.assert_zero(d_p2 * folder.perm_local[1 + 43] - p2_act);

        folder.enforce_logup_accumulator(SHARE_NUM_FRAC_COLS);
    }
}

impl Inputs {
    fn trace(
        &self,
        openings: &[Opening],
    ) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>), String> {
        let mut main_mat = ZeroizingFlatMatrix::<Val>::new_zeroed(ROWS, SHARE_TRACE_WIDTH);
        let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; ACTIVE_P2_PERMS]);
        let hist: Vec<AtomicU32> = (0..RANGE_TABLE_SIZE).map(|_| AtomicU32::new(0)).collect();
        let hist_arr: &[AtomicU32; RANGE_TABLE_SIZE] = hist.as_slice().try_into().unwrap();
        let perm = default_koalabear_poseidon2_16();

        let p_l: [[[u32; 4]; 3]; 4] =
            core::array::from_fn(|p| core::array::from_fn(|ch| split_qc_13(self.powers[p][ch])));

        let mut grand = [0u64; 3];
        let mut poly = [0u64; 3];
        let mut idx = 0usize;
        let mut p2_idx = 0usize;

        for (i, o) in openings.iter().enumerate() {
            let mut state = [Val::ZERO; P2_WIDTH];
            let salt_u16 = salt_bytes_to_u16_limbs(&o.salt);
            let k_start = std::hint::black_box(START[i]);
            let k_end = std::hint::black_box(END[i]);
            for k in k_start..=k_end {
                for step in 0..std::hint::black_box(69usize) {
                    if (step < 2 && k != k_start)
                        || (step == 1 && !(3..11).contains(&i))
                        || (step >= 67 && k != k_end)
                    {
                        continue;
                    }
                    let row = &mut main_mat.as_mut_slice()
                        [idx * SHARE_TRACE_WIDTH..(idx + 1) * SHARE_TRACE_WIDTH];
                    row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                        .copy_from_slice(&qc_triple_to_limbs13(poly));
                    row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                        .copy_from_slice(&qc_triple_to_limbs13(grand));

                    match step {
                        0 | 1 => {
                            let h_off = PI_HDR + 16 * i + step * 8;
                            for j in 0..8 {
                                state[j] += self.public[h_off + j];
                            }
                            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&state);
                            p2_inputs[p2_idx] = state;
                            p2_idx += 1;
                            perm.permute_mut(&mut state);
                            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);
                        }
                        2..=65 => {
                            let start = (k - START[i]) * 256 + 4 * (step - 2);
                            let c = &o.coeffs[start..start + 4];
                            let mut c_l = [[0u32; 4]; 4];
                            for m in 0..4 {
                                let b = COL_LANES_START + m * QC_LANE_COLS;
                                c_l[m] = match i {
                                    1 => fill_qc_lane_small7(
                                        &mut row[b..b + QC_LANE_COLS],
                                        c[m],
                                        hist_arr,
                                    )?,
                                    2 => fill_qc_lane_smudge46(
                                        &mut row[b..b + QC_LANE_COLS],
                                        c[m],
                                        hist_arr,
                                    )?,
                                    _ => fill_qc_lane_canonical(
                                        &mut row[b..b + QC_LANE_COLS],
                                        c[m],
                                        hist_arr,
                                    )?,
                                };
                                let (lo26, hi26) = split_qc_26(c[m]);
                                state[2 * m] += Val::new(lo26 as u32);
                                state[2 * m + 1] += Val::new(hi26 as u32);
                            }
                            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&state);
                            p2_inputs[p2_idx] = state;
                            p2_idx += 1;
                            perm.permute_mut(&mut state);
                            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);

                            for ch in 0..3 {
                                let pa_l = split_qc_13(poly[ch]);
                                let mut p_sum = [0u64; 7];
                                add_mul_limbs13_u64(&mut p_sum, &pa_l, &p_l[3][ch]);
                                add_mul_limbs13_u64(&mut p_sum, &c_l[0], &p_l[2][ch]);
                                add_mul_limbs13_u64(&mut p_sum, &c_l[1], &p_l[1][ch]);
                                add_mul_limbs13_u64(&mut p_sum, &c_l[2], &p_l[0][ch]);
                                for d in 0..4 {
                                    p_sum[d] += c_l[3][d] as u64;
                                }
                                let cbase = COL_CH_START + ch * QC_CH_COLS;
                                poly[ch] = fill_qc_reduction_24(
                                    &mut row[cbase..cbase + QC_CH_COLS],
                                    &p_sum,
                                    hist_arr,
                                );
                            }
                        }
                        66 => {
                            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);
                            for ch in 0..3 {
                                let pa_l = split_qc_13(poly[ch]);
                                let wl = split_qc_13(self.weights[k][ch]);
                                let ga_l = split_qc_13(grand[ch]);
                                let mut p_sum = [0u64; 7];
                                add_mul_limbs13_u64(&mut p_sum, &pa_l, &wl);
                                for d in 0..4 {
                                    p_sum[d] += ga_l[d] as u64;
                                }
                                let cbase = COL_CH_START + ch * QC_CH_COLS;
                                grand[ch] = fill_qc_reduction_24(
                                    &mut row[cbase..cbase + QC_CH_COLS],
                                    &p_sum,
                                    hist_arr,
                                );
                            }
                            poly = [0; 3];
                        }
                        67 | 68 => {
                            let s_half = step - 67;
                            for m in 0..4 {
                                let wa = salt_u16[s_half * 8 + 2 * m].as_canonical_u32() as u16;
                                let wb =
                                    salt_u16[s_half * 8 + 2 * m + 1].as_canonical_u32() as u16;
                                let b = COL_LANES_START + m * QC_LANE_COLS;
                                fill_qc_lane_u16_pair(
                                    &mut row[b..b + QC_LANE_COLS],
                                    wa,
                                    wb,
                                    hist_arr,
                                );
                                state[2 * m] += salt_u16[s_half * 8 + 2 * m];
                                state[2 * m + 1] += salt_u16[s_half * 8 + 2 * m + 1];
                            }
                            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&state);
                            p2_inputs[p2_idx] = state;
                            p2_idx += 1;
                            perm.permute_mut(&mut state);
                            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);
                        }
                        _ => unreachable!(),
                    }
                    idx += 1;
                }
            }
            wipe(&mut state);
        }
        debug_assert_eq!(idx, 4009);
        debug_assert_eq!(p2_idx, ACTIVE_P2_PERMS);

        let result = qc_triple_to_limbs13(grand);
        if result != self.public[PI_TARGET..] {
            return Err("invalid share equation".into());
        }
        for row in main_mat.as_mut_slice()[idx * SHARE_TRACE_WIDTH..].chunks_exact_mut(SHARE_TRACE_WIDTH)
        {
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12].copy_from_slice(&result);
        }
        {
            let slice = main_mat.as_mut_slice();
            for r in 0..RANGE_TABLE_ACTIVE_ROWS {
                let row = &mut slice[r * SHARE_TRACE_WIDTH..(r + 1) * SHARE_TRACE_WIDTH];
                for t in 0..RANGE_TABLE_LANES {
                    let count = hist_arr[r * RANGE_TABLE_LANES + t].load(Ordering::Relaxed);
                    row[COL_TABLE_MULTS_START + t] = Val::new(count);
                }
            }
        }
        let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs);
        Ok((main_mat, p2_mat))
    }
}

#[test]
fn vetkd_share_in_circuit_offsets_and_pair_order() {
    let mut a = vec![vec![0; 256]; 100];
    let b = vec![vec![0; 256]; 10];
    let mut u = vec![vec![0; 256]; 20];
    let mut output = vec![vec![0; 256]; 11];
    a[0][0] = 3;
    u[0][0] = 1;
    let ids: Vec<_> = (1..=9).collect();
    let lambda = lagrange_weights_at(&ids, 0, Q_VETKD).unwrap()[0];
    let mut w: Vec<_> = (0..12)
        .map(|i| Opening {
            coeffs: vec![
                match i {
                    1 => 3,
                    2 => 1 << 45,
                    _ => 0,
                };
                256 * (END[i] - START[i] + 1)
            ],
            salt: [0xdd; 32],
        })
        .collect();
    w[0].coeffs[1] = 11;
    w[1].coeffs[0] = 6;
    w[1].coeffs[2560] = 0;
    w[1].coeffs[5120] = 1;
    w[2].coeffs[0] = 0;
    w[2].coeffs[1] = (1 << 46) - 1;
    w[3].coeffs[2] = 7;
    output[0][0] = 6;
    output[10][0] = Q_VETKD - (1 << 45) - 2;
    output[10][1] = add_qc((1 << 45) - 1, mul_qc(11, lambda));
    output[10][2] = 7;
    let contexts: Vec<_> = (1..=8).map(|x| [x; 32]).collect();
    let mut s = VetKdShare {
        context: [0x33; 32],
        epoch: 1,
        sender: 1,
        signers: &ids,
        pair_contexts: &contexts,
        a: &a,
        b: &b,
        u: &u,
        output: &output,
    };
    let now = std::time::Instant::now();
    let (com, proof) = s.prove(&w).unwrap();
    let elapsed = now.elapsed();
    let now = std::time::Instant::now();
    s.verify(&com, &proof).unwrap();
    eprintln!(
        "VetKdShareAir (KoalaBear V3) rows={ROWS} prove={elapsed:?} verify={:?} bytes={}",
        now.elapsed(),
        proof.len()
    );
    assert!(!s.proves_mismatch(&com, &proof).unwrap());
    s.context[0] ^= 1;
    assert!(s.verify(&com, &proof).is_err());
    assert!(s.proves_mismatch(&com, &proof).unwrap());
    s.context[0] ^= 1;
    w[2].coeffs[0] = 1 << 46;
    assert!(s.prove(&w).is_err());
    w[2].coeffs[0] = 0;
    w[3].coeffs[2] = 8;
    assert!(s.prove(&w).is_err());
}
