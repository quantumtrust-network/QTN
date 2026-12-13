//! Tight Plonky3 Zero-Knowledge STARK AIR (`VetKdCiphertextAir`) over `KoalaBear` + LogUp
//! for legacy `PQ-vetKD` ciphertext well-formedness (retained in Wave 1A so `qtn-core` compiles
//! cleanly; physically deleted in Wave 3A `W3A.1` when FO IND-CCA2 Module-MP12 offline IBE lands).

use crate::field_ext::{
    add_qc, eval_poly_256_qc, mul_qc, pow_mod, split_qc_26, sub_qc, FsChallengeStream,
    VETKD_NUM_CHALLENGES,
};
use crate::impl_logup_eval_methods;
use crate::lookup_range::{
    extract_packed_challenge, finalize_perm_prefix_sums, pack_matrix_rows_wrap, poseidon2_16_denom,
    prove_logup_stark_v3, verify_logup_stark_v3, write_ext_to_base, LogUpAirInstance,
    LogUpConstraintFolder, PackedChallenge, PackedVal, Poseidon2KoalaSubAir,
    RANGE_TABLE_ACTIVE_ROWS, RANGE_TABLE_LANES, RANGE_TABLE_SIZE,
};
use crate::poseidon::{
    bytes_to_digest, digest_to_bytes, salt_bytes_to_u16_limbs, P2_RATE, P2_WIDTH, Q_VETKD,
};
use crate::secret_trace::{wipe, SecretVec, ZeroizingFlatMatrix};
use crate::stark_config::{
    Challenge, Val, ZkStarkProofV3, AIR_ID_VETKD_CIPHERTEXT_LEGACY,
};
use crate::vetkd_air::{
    add_mul_limbs13_expr, add_mul_limbs13_u64, enforce_qc_channel_constraints,
    enforce_qc_lane_canonical, extract_qc_channel_queries_29, fill_qc_lane_canonical,
    fill_qc_lane_small7, fill_qc_lane_u16_pair, fill_qc_reduction_24, qc_triple_to_limbs13,
    split_qc_13, ETA3_MAX_SHIFT, QC_CH_COLS, QC_LANE_COLS, QC_LO0_SHIFT, U3_MAX_SHIFT,
};
use cbor2::Cbor;
use p3_field::{
    batch_multiplicative_inverse, Algebra, Field, PackedValue, PrimeCharacteristicRing,
    PrimeField32,
};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_symmetric::Permutation;
use rayon::prelude::*;
use serde_bytes::ByteArray;
use sha3::{Digest, Sha3_256};
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroize;

/// Module rank `K_IBE = 10` for legacy `PQ-vetKD` ciphertexts.
pub const VETKD_CT_K: usize = 10;
/// Polynomials per vector (`r`, `e_1`, or `Q`), total `2,560` coefficients each.
pub const VETKD_CT_COEFFS: usize = VETKD_CT_K * 256;
/// Exact `PQ-vetKD` ciphertext short-noise bound `ENC_ETA = 3` (`[-3, 3]`, shifted to `0..=6`).
pub const VETKD_CT_ENC_ETA: i64 = 3;

/// Poseidon2 commitment domain tags for `VetKdCiphertextAir` (`"QTN_VCR1"`, `"QTN_VCE1"`, `"QTN_VCQ1"`).
pub const DOMAIN_VETKD_CT_R: u64 = 0x5154_4E5F_5643_5231;
pub const DOMAIN_VETKD_CT_E: u64 = 0x5154_4E5F_5643_4531;
pub const DOMAIN_VETKD_CT_Q: u64 = 0x5154_4E5F_5643_5131;

const SUB_STEPS_PER_POLY: usize = 256 / 4; // 64
const ROWS_PER_PHASE: usize = 1 + VETKD_CT_K * (SUB_STEPS_PER_POLY + 1) + 2; // 653
const ACTIVE_ROWS: usize = 3 * ROWS_PER_PHASE; // 1,959
const TRACE_ROWS: usize = 2_048;
const ACTIVE_P2_PERMS: usize = 3 * (1 + VETKD_CT_K * SUB_STEPS_PER_POLY + 2); // 1,929
const P2_TRACE_ROWS: usize = 2_048;

// Preprocessed schedule columns (`26` static cached columns):
const PRE_HDR_PHASE_START: usize = 0; // 3 cols (`0 = r, 1 = e, 2 = q`)
const PRE_COEFF_SHORT: usize = 3; // `r, e` `0..=6` coeff rows
const PRE_COEFF_QC: usize = 4; // `q` `< Q_VETKD` coeff rows
const PRE_R_FOLD_J_START: usize = 5; // 10 cols (`j in 0..10`)
const PRE_EQ_FOLD: usize = 15; // `e, q` poly fold rows
const PRE_SALT0: usize = 16; // `salt0` rows
const PRE_SALT1_PHASE_START: usize = 17; // 3 cols (`0 = r, 1 = e, 2 = q`)
const PRE_PAD: usize = 20; // rows `1959..2048`
const PRE_TABLE_ACTIVE: usize = 21; // rows `0..2048`
const PRE_TABLE_VAL_START: usize = 22; // 4 cols
const CT_PREP_WIDTH: usize = PRE_TABLE_VAL_START + RANGE_TABLE_LANES; // 26

// Main trace columns (`172` columns):
const COL_P2_IN_START: usize = 0; // 16
const COL_P2_OUT_START: usize = 16; // 16
const COL_POLY_ACC_START: usize = 32; // 12 (`3 x 4`)
const COL_BLOCK_ACC_START: usize = 44; // 12 (`3 x 4`)
const COL_GRAND_SUM_START: usize = 56; // 12 (`3 x 4`)
const COL_LANES_START: usize = 68; // 28 (`4 * 7`)
const COL_CH_START: usize = 96; // 72 (`3 * 24`)
const COL_TABLE_MULTS_START: usize = 168; // 4
pub const VETKD_CT_TRACE_WIDTH: usize = COL_TABLE_MULTS_START + RANGE_TABLE_LANES; // 172

const CT_NUM_FRAC_COLS: usize = 44;
const CT_PERM_EXT_WIDTH: usize = 1 + CT_NUM_FRAC_COLS;

// Public values (`264` `KoalaBear` elements):
// - `0..24`: `hdr_r, hdr_e, hdr_q` (`3 * 8`)
// - `24..48`: `com_r, com_e, com_q` (`3 * 8`)
// - `48..60`: `target_sum` (`12`)
// - `60..108`: `a1, a2, a3, a4` (`4 * 12 = 48`)
// - `108..120`: `gamma` (`12`)
// - `120..132`: `w_e` (`12`)
// - `132..144`: `w_q` (`12`)
// - `144..264`: `h_r[0..10]` (`10 * 12 = 120`)
const PI_HDR: usize = 0; // 24 (`3 * 8`)
const PI_COM: usize = 24; // 24 (`3 * 8`)
const PI_TARGET: usize = 48; // 12
const PI_ALPHA1: usize = 60; // 12
const PI_ALPHA2: usize = 72; // 12
const PI_ALPHA3: usize = 84; // 12
const PI_ALPHA4: usize = 96; // 12
const PI_GAMMA: usize = 108; // 12
const PI_W_E: usize = 120; // 12
const PI_W_Q: usize = 132; // 12
const PI_H_R: usize = 144; // 120
pub const VETKD_CT_NUM_PUBLIC_VALUES: usize = 264;

/// Public statement inputs for [`prove_vetkd_ciphertext`] / [`verify_vetkd_ciphertext`].
pub struct VetKdCiphertextStatement<'a> {
    pub context_hash: &'a [u8; 32],
    pub a_polys: &'a [[[u64; 256]; VETKD_CT_K]; VETKD_CT_K],
    pub u_polys: &'a [[u64; 256]; VETKD_CT_K],
}

/// Private witness for [`prove_vetkd_ciphertext`].
pub struct VetKdCiphertextWitness<'a> {
    pub r_signed: &'a [[i64; 256]; VETKD_CT_K],
    pub e1_signed: &'a [[i64; 256]; VETKD_CT_K],
    pub salt_r: &'a [u8; 32],
    pub salt_e: &'a [u8; 32],
    pub salt_q: &'a [u8; 32],
}

/// Canonical V3 RFC 8949 CBOR proof envelope for [`VetKdCiphertextAir`] (zero double-`postcard`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdCiphertextProofV3 {
    #[cbor(key = 1)]
    pub com_r: ByteArray<32>,
    #[cbor(key = 2)]
    pub com_e: ByteArray<32>,
    #[cbor(key = 3)]
    pub com_q: ByteArray<32>,
    #[cbor(key = 4)]
    pub stark_proof: ZkStarkProofV3,
}

/// Absorbs the 64-bit domain tag and `16 x u16` context limbs into an 8-element `KoalaBear` header.
pub fn vetkd_ct_header(domain: u64, context_hash: &[u8; 32]) -> [Val; 8] {
    let mut state = [Val::ZERO; P2_WIDTH];
    state[8] = Val::new((domain & 0x3FFF_FFFF) as u32);
    state[9] = Val::new(((domain >> 30) & 0x3FFF_FFFF) as u32);
    state[10] = Val::new((domain >> 60) as u32);
    let perm = default_koalabear_poseidon2_16();
    for chunk in salt_bytes_to_u16_limbs(context_hash).chunks_exact(P2_RATE) {
        for i in 0..P2_RATE {
            state[i] += chunk[i];
        }
        perm.permute_mut(&mut state);
    }
    state[..8].try_into().unwrap()
}

#[test]
fn ciphertext_headers_bind_domains_and_all_context_bits() {
    let h = |d, c| vetkd_ct_header(d, &c);
    let r = h(DOMAIN_VETKD_CT_R, [0; 32]);
    let e = h(DOMAIN_VETKD_CT_E, [0; 32]);
    let q = h(DOMAIN_VETKD_CT_Q, [0; 32]);
    assert!(r != e && e != q && q != r);
    for bit in 0..256 {
        let mut c = [0; 32];
        c[bit / 8] = 1 << (bit % 8);
        assert_ne!(r, h(DOMAIN_VETKD_CT_R, c));
    }
}

fn compute_vetkd_ct_commitment(
    header: [Val; 8],
    coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if coeffs.len() != VETKD_CT_COEFFS {
        return Err(format!(
            "INVALID_VETKD_CT_COEFF_LEN: expected {}, got {}",
            VETKD_CT_COEFFS,
            coeffs.len()
        ));
    }
    let perm = default_koalabear_poseidon2_16();
    let mut state = [Val::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&header);
    perm.permute_mut(&mut state);
    for chunk in coeffs.chunks_exact(4) {
        for m in 0..4 {
            let (lo, hi) = split_qc_26(chunk[m]);
            state[2 * m] += Val::new(lo as u32);
            state[2 * m + 1] += Val::new(hi as u32);
        }
        perm.permute_mut(&mut state);
    }
    let mut salt_limbs = salt_bytes_to_u16_limbs(salt);
    for chunk in salt_limbs.chunks_exact(P2_RATE) {
        for m in 0..P2_RATE {
            state[m] += chunk[m];
        }
        perm.permute_mut(&mut state);
    }
    let digest = digest_to_bytes(state[..8].try_into().unwrap());
    wipe(&mut state);
    wipe(&mut salt_limbs);
    Ok(digest)
}

fn compute_vetkd_ct_quotients(
    a_polys: &[[[u64; 256]; VETKD_CT_K]; VETKD_CT_K],
    r_signed: &[[i64; 256]; VETKD_CT_K],
    e1_signed: &[[i64; 256]; VETKD_CT_K],
    u_polys: &[[u64; 256]; VETKD_CT_K],
) -> Result<Vec<u64>, String> {
    let qc = Q_VETKD as i128;
    let mut q_all = zeroize::Zeroizing::new(Vec::with_capacity(VETKD_CT_COEFFS));
    let mut conv = zeroize::Zeroizing::new([0i128; 512]);
    for j in 0..VETKD_CT_K {
        conv.fill(0);
        for i in 0..VETKD_CT_K {
            let a_ij = &a_polys[i][j];
            let r_i = &r_signed[i];
            for k in 0..256 {
                let rk = r_i[k];
                if rk == 0 {
                    continue;
                }
                let rk128 = rk as i128;
                for m in 0..256 {
                    conv[m + k] += (a_ij[m] as i128) * rk128;
                }
            }
        }
        for k in 0..256 {
            let low = ((conv[k] + (e1_signed[j][k] as i128) - (u_polys[j][k] as i128)) % qc + qc)
                % qc;
            let high = ((conv[k + 256] % qc) + qc) % qc;
            if low != high {
                return Err(format!(
                    "VETKD_CT_RELATION_UNSATISFIED: poly {} coeff {} mismatch",
                    j, k
                ));
            }
            q_all.push(high as u64);
        }
    }
    Ok(std::mem::take(&mut *q_all))
}

#[derive(Clone, Debug)]
struct PreparedVetKdCtParams {
    hdr_r: [Val; 8],
    hdr_e: [Val; 8],
    hdr_q: [Val; 8],
    com_r_limbs: [Val; 8],
    com_e_limbs: [Val; 8],
    com_q_limbs: [Val; 8],
    alphas: [u64; VETKD_NUM_CHALLENGES],
    gammas: [u64; VETKD_NUM_CHALLENGES],
    w_e: [u64; VETKD_NUM_CHALLENGES],
    w_q: [u64; VETKD_NUM_CHALLENGES],
    h_r: [[u64; VETKD_NUM_CHALLENGES]; VETKD_CT_K],
    target_sum: [u64; VETKD_NUM_CHALLENGES],
}

impl PreparedVetKdCtParams {
    fn to_public_values(&self) -> Vec<Val> {
        let a1 = self.alphas;
        let a2: [u64; 3] = core::array::from_fn(|i| mul_qc(a1[i], a1[i]));
        let a3: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a1[i]));
        let a4: [u64; 3] = core::array::from_fn(|i| mul_qc(a2[i], a2[i]));
        let mut pi = Vec::with_capacity(VETKD_CT_NUM_PUBLIC_VALUES);
        pi.extend_from_slice(&self.hdr_r);
        pi.extend_from_slice(&self.hdr_e);
        pi.extend_from_slice(&self.hdr_q);
        pi.extend_from_slice(&self.com_r_limbs);
        pi.extend_from_slice(&self.com_e_limbs);
        pi.extend_from_slice(&self.com_q_limbs);
        pi.extend_from_slice(&qc_triple_to_limbs13(self.target_sum));
        pi.extend_from_slice(&qc_triple_to_limbs13(a1));
        pi.extend_from_slice(&qc_triple_to_limbs13(a2));
        pi.extend_from_slice(&qc_triple_to_limbs13(a3));
        pi.extend_from_slice(&qc_triple_to_limbs13(a4));
        pi.extend_from_slice(&qc_triple_to_limbs13(self.gammas));
        pi.extend_from_slice(&qc_triple_to_limbs13(self.w_e));
        pi.extend_from_slice(&qc_triple_to_limbs13(self.w_q));
        for j in 0..VETKD_CT_K {
            pi.extend_from_slice(&qc_triple_to_limbs13(self.h_r[j]));
        }
        debug_assert_eq!(pi.len(), VETKD_CT_NUM_PUBLIC_VALUES);
        pi
    }
}

fn prepare_vetkd_ct_params(
    stmt: &VetKdCiphertextStatement<'_>,
    com_r: &[u8; 32],
    com_e: &[u8; 32],
    com_q: &[u8; 32],
) -> Result<PreparedVetKdCtParams, String> {
    for j in 0..VETKD_CT_K {
        if stmt.u_polys[j].iter().any(|&c| c >= Q_VETKD) {
            return Err("NON_CANONICAL_VETKD_CT_U_POLY".into());
        }
        for i in 0..VETKD_CT_K {
            if stmt.a_polys[i][j].iter().any(|&c| c >= Q_VETKD) {
                return Err("NON_CANONICAL_VETKD_CT_A_POLY".into());
            }
        }
    }
    let com_r_limbs = bytes_to_digest(com_r)?;
    let com_e_limbs = bytes_to_digest(com_e)?;
    let com_q_limbs = bytes_to_digest(com_q)?;
    let hdr_r = vetkd_ct_header(DOMAIN_VETKD_CT_R, stmt.context_hash);
    let hdr_e = vetkd_ct_header(DOMAIN_VETKD_CT_E, stmt.context_hash);
    let hdr_q = vetkd_ct_header(DOMAIN_VETKD_CT_Q, stmt.context_hash);

    let mut fs_h = Sha3_256::new();
    fs_h.update(b"QTN-VETKD-CT-AIR-FS-V3-KB|");
    fs_h.update(stmt.context_hash);
    fs_h.update(com_r);
    fs_h.update(com_e);
    fs_h.update(com_q);
    let seed: [u8; 32] = fs_h.finalize().into();
    let mut fs = FsChallengeStream::from_seed(seed);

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

    let mut w_e = [0u64; VETKD_NUM_CHALLENGES];
    let mut w_q = [0u64; VETKD_NUM_CHALLENGES];
    let mut h_r = [[0u64; VETKD_NUM_CHALLENGES]; VETKD_CT_K];
    let mut target_sum = [0u64; VETKD_NUM_CHALLENGES];

    for ch in 0..VETKD_NUM_CHALLENGES {
        let a = alphas[ch];
        let g = gammas[ch];
        let a256 = pow_mod(a, 256, Q_VETKD);
        w_e[ch] = a256;
        w_q[ch] = sub_qc(0, add_qc(1, a256));

        let mut s_256 = 0u64;
        for _ in 0..256 {
            s_256 = add_qc(mul_qc(s_256, a), 1);
        }
        let mut g_10 = 0u64;
        for _ in 0..VETKD_CT_K {
            g_10 = add_qc(mul_qc(g_10, g), 1);
        }

        let mut sum_h = 0u64;
        for i in 0..VETKD_CT_K {
            let mut acc = 0u64;
            for j in 0..VETKD_CT_K {
                let ev = eval_poly_256_qc(&stmt.a_polys[i][j], a);
                acc = add_qc(mul_qc(acc, g), ev);
            }
            let hi = mul_qc(a, acc);
            h_r[i][ch] = hi;
            sum_h = add_qc(sum_h, hi);
        }

        let mut u_acc = 0u64;
        for j in 0..VETKD_CT_K {
            let ev = eval_poly_256_qc(&stmt.u_polys[j], a);
            u_acc = add_qc(mul_qc(u_acc, g), ev);
        }
        let u_target = mul_qc(a256, u_acc);

        let shift_coeff = mul_qc(VETKD_CT_ENC_ETA as u64, s_256);
        let shift_weight = add_qc(sum_h, mul_qc(w_e[ch], g_10));
        target_sum[ch] = add_qc(u_target, mul_qc(shift_coeff, shift_weight));
    }

    Ok(PreparedVetKdCtParams {
        hdr_r,
        hdr_e,
        hdr_q,
        com_r_limbs,
        com_e_limbs,
        com_q_limbs,
        alphas,
        gammas,
        w_e,
        w_q,
        h_r,
        target_sum,
    })
}

#[derive(Clone, Default)]
pub struct VetKdCiphertextAir;

impl VetKdCiphertextAir {
    pub const fn new() -> Self {
        Self
    }
}

#[inline]
fn build_ct_lane_queries<VarF: Copy + Algebra<Val>>(
    local: &[VarF],
    prep: &[VarF],
) -> ([[VarF; 6]; 4], VarF, VarF) {
    let s_short = prep[PRE_COEFF_SHORT];
    let s_qc = prep[PRE_COEFF_QC];
    let mut s_salt = prep[PRE_SALT0];
    for ph in 0..3 {
        s_salt += prep[PRE_SALT1_PHASE_START + ph];
    }
    let mut s_r_fold = VarF::ZERO;
    for j in 0..VETKD_CT_K {
        s_r_fold += prep[PRE_R_FOLD_J_START + j];
    }
    let s_eq_fold = prep[PRE_EQ_FOLD];
    let s_eq_salt1 = prep[PRE_SALT1_PHASE_START + 1] + prep[PRE_SALT1_PHASE_START + 2];

    let s_lane_act = s_short + s_qc + s_salt;
    let s_ch_act = s_short + s_qc + s_r_fold + s_eq_fold + s_eq_salt1;

    let mut lq = [[VarF::ZERO; 6]; 4];
    for m in 0..4 {
        let b = COL_LANES_START + m * QC_LANE_COLS;
        let x0 = local[b];
        let x1 = local[b + 1];
        let x2 = local[b + 2];
        let x3 = local[b + 3];
        let cap0 = local[b + 6];
        let q4 = s_short * (x0 + Val::new(ETA3_MAX_SHIFT))
            + s_qc * (cap0 + Val::new(QC_LO0_SHIFT))
            + s_salt * (x1 + Val::new(U3_MAX_SHIFT));
        let q5 = s_salt * (x3 + Val::new(U3_MAX_SHIFT));
        lq[m] = [x0, q4, x1, q5, x2, x3];
    }
    (lq, s_lane_act, s_ch_act)
}

impl LogUpAirInstance for VetKdCiphertextAir {
    fn preprocessed_cache_tag(&self) -> Option<u8> {
        Some(4)
    }

    fn build_preprocessed(&self, height: usize) -> Option<RowMajorMatrix<Val>> {
        assert_eq!(height, TRACE_ROWS);
        let mut values = vec![Val::ZERO; TRACE_ROWS * CT_PREP_WIDTH];
        let mut idx = 0usize;
        let n_phases = std::hint::black_box(3usize);
        let k_polys = std::hint::black_box(VETKD_CT_K);
        let sub_steps = std::hint::black_box(SUB_STEPS_PER_POLY);
        for ph in 0..n_phases {
            values[idx * CT_PREP_WIDTH + PRE_HDR_PHASE_START + ph] = Val::ONE;
            idx += 1;
            for j in 0..k_polys {
                for _ in 0..sub_steps {
                    let col = if ph < 2 { PRE_COEFF_SHORT } else { PRE_COEFF_QC };
                    values[idx * CT_PREP_WIDTH + col] = Val::ONE;
                    idx += 1;
                }
                if ph == 0 {
                    values[idx * CT_PREP_WIDTH + PRE_R_FOLD_J_START + j] = Val::ONE;
                } else {
                    values[idx * CT_PREP_WIDTH + PRE_EQ_FOLD] = Val::ONE;
                }
                idx += 1;
            }
            values[idx * CT_PREP_WIDTH + PRE_SALT0] = Val::ONE;
            idx += 1;
            values[idx * CT_PREP_WIDTH + PRE_SALT1_PHASE_START + ph] = Val::ONE;
            idx += 1;
        }
        debug_assert_eq!(idx, ACTIVE_ROWS);
        for r in idx..std::hint::black_box(TRACE_ROWS) {
            values[r * CT_PREP_WIDTH + PRE_PAD] = Val::ONE;
        }
        for r in 0..std::hint::black_box(RANGE_TABLE_ACTIVE_ROWS) {
            let row = &mut values[r * CT_PREP_WIDTH..(r + 1) * CT_PREP_WIDTH];
            row[PRE_TABLE_ACTIVE] = Val::ONE;
            for t in 0..RANGE_TABLE_LANES {
                row[PRE_TABLE_VAL_START + t] = Val::from_usize(r * RANGE_TABLE_LANES + t);
            }
        }
        Some(RowMajorMatrix::new(values, CT_PREP_WIDTH))
    }

    fn main_width(&self) -> usize {
        VETKD_CT_TRACE_WIDTH
    }

    fn prep_width(&self) -> usize {
        CT_PREP_WIDTH
    }

    fn perm_ext_width(&self) -> usize {
        CT_PERM_EXT_WIDTH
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
        let prep = prep.expect("VetKdCiphertextAir requires preprocessed trace");
        let height = main.height();
        let pack_w = PackedVal::WIDTH;
        let chunk_rows = (128 * pack_w).min(height);
        assert_eq!(height % chunk_rows, 0);

        let perm_base_w = 5 * CT_PERM_EXT_WIDTH;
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

                let mut local_p = [PackedVal::ZERO; VETKD_CT_TRACE_WIDTH];
                let mut prep_p = [PackedVal::ZERO; CT_PREP_WIDTH];

                for blk in 0..(chunk_rows / pack_w) {
                    let lr = blk * pack_w;
                    let gr = r_base + lr;
                    pack_matrix_rows_wrap(
                        &main.values,
                        VETKD_CT_TRACE_WIDTH,
                        gr,
                        height,
                        &mut local_p,
                    );
                    pack_matrix_rows_wrap(&prep.values, CT_PREP_WIDTH, gr, height, &mut prep_p);

                    let (lq_p, s_lane_p, s_ch_p) = build_ct_lane_queries(&local_p, &prep_p);
                    let ch0_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START..COL_CH_START + QC_CH_COLS],
                    );
                    let ch1_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + QC_CH_COLS..COL_CH_START + 2 * QC_CH_COLS],
                    );
                    let ch2_q = extract_qc_channel_queries_29(
                        &local_p[COL_CH_START + 2 * QC_CH_COLS..COL_CH_START + 3 * QC_CH_COLS],
                    );

                    let mut s_fold_p = prep_p[PRE_EQ_FOLD];
                    for j in 0..VETKD_CT_K {
                        s_fold_p += prep_p[PRE_R_FOLD_J_START + j];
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

impl VetKdCiphertextAir {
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

        let s_short = prep[PRE_COEFF_SHORT];
        let s_qc = prep[PRE_COEFF_QC];
        let s_coeff = s_short + s_qc;
        let s_hdr_r = prep[PRE_HDR_PHASE_START];
        let s_hdr_e = prep[PRE_HDR_PHASE_START + 1];
        let s_hdr_q = prep[PRE_HDR_PHASE_START + 2];
        let s_hdr = s_hdr_r + s_hdr_e + s_hdr_q;

        let s_salt1_r = prep[PRE_SALT1_PHASE_START];
        let s_salt1_e = prep[PRE_SALT1_PHASE_START + 1];
        let s_salt1_q = prep[PRE_SALT1_PHASE_START + 2];
        let s_salt1 = s_salt1_r + s_salt1_e + s_salt1_q;

        let mut s_r_fold = VarF::ZERO;
        for j in 0..VETKD_CT_K {
            s_r_fold += prep[PRE_R_FOLD_J_START + j];
        }
        let s_eq_fold = prep[PRE_EQ_FOLD];
        let s_fold = s_r_fold + s_eq_fold;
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

        // 1. Lane range constraints (`< Q_VETKD` on `s_qc`, upper limbs zero on `s_short`).
        for m in 0..4 {
            let b = COL_LANES_START + m * QC_LANE_COLS;
            enforce_qc_lane_canonical(folder, s_qc, &local[b..b + QC_LANE_COLS]);
            folder.assert_zero_base(s_short * local[b + 1]);
            folder.assert_zero_base(s_short * local[b + 2]);
            folder.assert_zero_base(s_short * local[b + 3]);
        }

        // 2. Header inputs & commitment outputs for `(r, e, q)`.
        for j in 0..8 {
            let mut init_hdr = VarF::ZERO;
            for ph in 0..3 {
                init_hdr += prep[PRE_HDR_PHASE_START + ph] * pis[PI_HDR + 8 * ph + j];
                folder.assert_zero_base(
                    prep[PRE_SALT1_PHASE_START + ph]
                        * (local[COL_P2_OUT_START + j] - pis[PI_COM + 8 * ph + j]),
                );
            }
            folder.assert_zero_base(s_hdr * local[COL_P2_IN_START + j] - init_hdr);
            folder.assert_zero_base(s_hdr * local[COL_P2_IN_START + 8 + j]);
        }

        // 3. Sponge transitions across each phase.
        let next_is_salt1 = next_prep[PRE_SALT1_PHASE_START]
            + next_prep[PRE_SALT1_PHASE_START + 1]
            + next_prep[PRE_SALT1_PHASE_START + 2];
        let next_is_lane_absorb = next_prep[PRE_COEFF_SHORT]
            + next_prep[PRE_COEFF_QC]
            + next_prep[PRE_SALT0]
            + next_is_salt1;
        let mut next_is_fold = next_prep[PRE_EQ_FOLD];
        for j in 0..VETKD_CT_K {
            next_is_fold += next_prep[PRE_R_FOLD_J_START + j];
        }

        let cont_sponge = VarF::ONE - s_salt1 - s_pad;
        for j in 0..8 {
            let expected_lo = local[COL_P2_OUT_START + j] + next_is_lane_absorb * next_26[j];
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

        // 4. 3-challenge radix-8192 `Z_{Q_C}` modular reduction & accumulator transitions.
        let s_eq_salt1 = s_salt1_e + s_salt1_q;
        let gate_ch = s_coeff + s_fold + s_eq_salt1;

        for ch in 0..3 {
            let p_acc: [VarF; 4] = core::array::from_fn(|i| local[COL_POLY_ACC_START + 4 * ch + i]);
            let b_acc: [VarF; 4] =
                core::array::from_fn(|i| local[COL_BLOCK_ACC_START + 4 * ch + i]);
            let g_acc: [VarF; 4] =
                core::array::from_fn(|i| local[COL_GRAND_SUM_START + 4 * ch + i]);
            let c_limbs: [[VarF; 4]; 4] = core::array::from_fn(|m| {
                let b = COL_LANES_START + m * QC_LANE_COLS;
                [local[b], local[b + 1], local[b + 2], local[b + 3]]
            });

            let a1: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_ALPHA1 + 4 * ch + i]));
            let a2: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_ALPHA2 + 4 * ch + i]));
            let a3: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_ALPHA3 + 4 * ch + i]));
            let a4: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_ALPHA4 + 4 * ch + i]));
            let gm: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_GAMMA + 4 * ch + i]));
            let we: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_W_E + 4 * ch + i]));
            let wq: [VarF; 4] = core::array::from_fn(|i| VarF::from(pis[PI_W_Q + 4 * ch + i]));

            let mut hr_sel = [VarF::ZERO; 4];
            for j in 0..VETKD_CT_K {
                let pj = prep[PRE_R_FOLD_J_START + j];
                for i in 0..4 {
                    hr_sel[i] += pj * pis[PI_H_R + 12 * j + 4 * ch + i];
                }
            }

            let mut p_sum = [VarF::ZERO; 7];
            // `s_coeff`: `poly_acc * a^4 + c0*a^3 + c1*a^2 + c2*a^1 + c3`
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &p_acc, &a4);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[0], &a3);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[1], &a2);
            add_mul_limbs13_expr(&mut p_sum, s_coeff, &c_limbs[2], &a1);
            for i in 0..4 {
                p_sum[i] += s_coeff * c_limbs[3][i];
            }
            // `s_r_fold`: `grand_sum + H_r[j] * poly_acc` (`hr_sel` already gated by `PRE_R_FOLD_J`)
            add_mul_limbs13_expr(&mut p_sum, VarF::ONE, &p_acc, &hr_sel);
            for i in 0..4 {
                p_sum[i] += s_r_fold * g_acc[i];
            }
            // `s_eq_fold`: `block_acc * gamma + poly_acc`
            add_mul_limbs13_expr(&mut p_sum, s_eq_fold, &b_acc, &gm);
            for i in 0..4 {
                p_sum[i] += s_eq_fold * p_acc[i];
            }
            // `s_salt1_e`: `grand_sum + W_e * block_acc`
            add_mul_limbs13_expr(&mut p_sum, s_salt1_e, &b_acc, &we);
            // `s_salt1_q`: `grand_sum + W_q * block_acc`
            add_mul_limbs13_expr(&mut p_sum, s_salt1_q, &b_acc, &wq);
            for i in 0..4 {
                p_sum[i] += s_eq_salt1 * g_acc[i];
            }

            let cbase = COL_CH_START + ch * QC_CH_COLS;
            enforce_qc_channel_constraints(
                folder,
                gate_ch,
                &local[cbase..cbase + QC_CH_COLS],
                &p_sum,
            );

            let update_grand = s_r_fold + s_eq_salt1;
            let reset_blk = s_hdr_e + s_hdr_q;
            for i in 0..4 {
                let p_idx = COL_POLY_ACC_START + 4 * ch + i;
                let b_idx = COL_BLOCK_ACC_START + 4 * ch + i;
                let g_idx = COL_GRAND_SUM_START + 4 * ch + i;
                let z_i = local[cbase + i];

                folder.assert_zero_first_base(local[p_idx]);
                folder.assert_zero_first_base(local[b_idx]);
                folder.assert_zero_first_base(local[g_idx]);
                folder.assert_zero_last_base(local[g_idx] - pis[PI_TARGET + 4 * ch + i]);

                folder.assert_zero_tr_base(next[p_idx] - s_coeff * z_i);
                folder.assert_zero_tr_base(reset_blk * next[b_idx]);
                folder.assert_zero_tr_base(s_eq_fold * (next[b_idx] - z_i));
                let hold_blk = VarF::ONE - reset_blk - s_eq_fold;
                folder.assert_zero_tr_base(hold_blk * (next[b_idx] - local[b_idx]));

                folder.assert_zero_tr_base(
                    next[g_idx] - (update_grand * z_i + (VarF::ONE - update_grand) * local[g_idx]),
                );
            }
        }

        // 5. LogUp fraction pins (`44` fraction cols).
        let (lq, s_lane_act, s_ch_act) = build_ct_lane_queries(local, prep);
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

        folder.enforce_logup_accumulator(CT_NUM_FRAC_COLS);
    }
}

fn generate_vetkd_ct_traces(
    params: &PreparedVetKdCtParams,
    r_shifted: &[u64],
    e_shifted: &[u64],
    q_coeffs: &[u64],
    salt_r: &[u8; 32],
    salt_e: &[u8; 32],
    salt_q: &[u8; 32],
) -> Result<(ZeroizingFlatMatrix<Val>, ZeroizingFlatMatrix<Val>), String> {
    let mut main_mat = ZeroizingFlatMatrix::<Val>::new_zeroed(TRACE_ROWS, VETKD_CT_TRACE_WIDTH);
    let mut p2_inputs = SecretVec(vec![[Val::ZERO; P2_WIDTH]; ACTIVE_P2_PERMS]);
    let hist: Vec<AtomicU32> = (0..RANGE_TABLE_SIZE).map(|_| AtomicU32::new(0)).collect();
    let hist_arr: &[AtomicU32; RANGE_TABLE_SIZE] = hist.as_slice().try_into().unwrap();
    let perm = default_koalabear_poseidon2_16();

    let a1_l: [[u32; 4]; 3] = core::array::from_fn(|i| split_qc_13(params.alphas[i]));
    let a2_l: [[u32; 4]; 3] =
        core::array::from_fn(|i| split_qc_13(mul_qc(params.alphas[i], params.alphas[i])));
    let a3_l: [[u32; 4]; 3] = core::array::from_fn(|i| {
        split_qc_13(mul_qc(mul_qc(params.alphas[i], params.alphas[i]), params.alphas[i]))
    });
    let a4_l: [[u32; 4]; 3] = core::array::from_fn(|i| {
        let a2 = mul_qc(params.alphas[i], params.alphas[i]);
        split_qc_13(mul_qc(a2, a2))
    });
    let gm_l: [[u32; 4]; 3] = core::array::from_fn(|i| split_qc_13(params.gammas[i]));

    let phases = [
        (0usize, &params.hdr_r, r_shifted, salt_r),
        (1usize, &params.hdr_e, e_shifted, salt_e),
        (2usize, &params.hdr_q, q_coeffs, salt_q),
    ];

    let mut grand = [0u64; 3];
    let mut block_acc = [0u64; 3];
    let mut poly = [0u64; 3];
    let mut idx = 0usize;
    let mut p2_idx = 0usize;

    for (ph, hdr, coeffs, salt) in phases {
        let mut state = [Val::ZERO; P2_WIDTH];
        state[..8].copy_from_slice(hdr);
        {
            let row = &mut main_mat.as_mut_slice()
                [idx * VETKD_CT_TRACE_WIDTH..(idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(poly));
            row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(block_acc));
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(grand));
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&state);
            p2_inputs[p2_idx] = state;
            p2_idx += 1;
            perm.permute_mut(&mut state);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);
            if ph > 0 {
                block_acc = [0; 3];
            }
            poly = [0; 3];
            idx += 1;
        }

        for j in 0..std::hint::black_box(VETKD_CT_K) {
            for sub in 0..std::hint::black_box(SUB_STEPS_PER_POLY) {
                let row = &mut main_mat.as_mut_slice()
                    [idx * VETKD_CT_TRACE_WIDTH..(idx + 1) * VETKD_CT_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(poly));
                row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(block_acc));
                row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(grand));

                let c_off = j * 256 + sub * 4;
                let mut c_l = [[0u32; 4]; 4];
                for m in 0..4 {
                    let cv = coeffs[c_off + m];
                    let b = COL_LANES_START + m * QC_LANE_COLS;
                    c_l[m] = if ph < 2 {
                        fill_qc_lane_small7(&mut row[b..b + QC_LANE_COLS], cv, hist_arr)?
                    } else {
                        fill_qc_lane_canonical(&mut row[b..b + QC_LANE_COLS], cv, hist_arr)?
                    };
                    let (lo26, hi26) = split_qc_26(cv);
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
                    add_mul_limbs13_u64(&mut p_sum, &pa_l, &a4_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[0], &a3_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[1], &a2_l[ch]);
                    add_mul_limbs13_u64(&mut p_sum, &c_l[2], &a1_l[ch]);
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
                idx += 1;
            }

            // Fold row
            {
                let row = &mut main_mat.as_mut_slice()
                    [idx * VETKD_CT_TRACE_WIDTH..(idx + 1) * VETKD_CT_TRACE_WIDTH];
                row[COL_POLY_ACC_START..COL_POLY_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(poly));
                row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(block_acc));
                row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                    .copy_from_slice(&qc_triple_to_limbs13(grand));
                row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);

                for ch in 0..3 {
                    let pa_l = split_qc_13(poly[ch]);
                    let mut p_sum = [0u64; 7];
                    if ph == 0 {
                        let hl = split_qc_13(params.h_r[j][ch]);
                        let gl = split_qc_13(grand[ch]);
                        add_mul_limbs13_u64(&mut p_sum, &pa_l, &hl);
                        for d in 0..4 {
                            p_sum[d] += gl[d] as u64;
                        }
                        let cbase = COL_CH_START + ch * QC_CH_COLS;
                        grand[ch] = fill_qc_reduction_24(
                            &mut row[cbase..cbase + QC_CH_COLS],
                            &p_sum,
                            hist_arr,
                        );
                    } else {
                        let bl = split_qc_13(block_acc[ch]);
                        add_mul_limbs13_u64(&mut p_sum, &bl, &gm_l[ch]);
                        for d in 0..4 {
                            p_sum[d] += pa_l[d] as u64;
                        }
                        let cbase = COL_CH_START + ch * QC_CH_COLS;
                        block_acc[ch] = fill_qc_reduction_24(
                            &mut row[cbase..cbase + QC_CH_COLS],
                            &p_sum,
                            hist_arr,
                        );
                    }
                }
                poly = [0; 3];
                idx += 1;
            }
        }

        // Salt0 & Salt1
        let salt_u16 = salt_bytes_to_u16_limbs(salt);
        for s_half in 0..2 {
            let row = &mut main_mat.as_mut_slice()
                [idx * VETKD_CT_TRACE_WIDTH..(idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(block_acc));
            row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12]
                .copy_from_slice(&qc_triple_to_limbs13(grand));

            for m in 0..4 {
                let wa = salt_u16[s_half * 8 + 2 * m].as_canonical_u32() as u16;
                let wb = salt_u16[s_half * 8 + 2 * m + 1].as_canonical_u32() as u16;
                let b = COL_LANES_START + m * QC_LANE_COLS;
                fill_qc_lane_u16_pair(&mut row[b..b + QC_LANE_COLS], wa, wb, hist_arr);
                state[2 * m] += salt_u16[s_half * 8 + 2 * m];
                state[2 * m + 1] += salt_u16[s_half * 8 + 2 * m + 1];
            }
            row[COL_P2_IN_START..COL_P2_IN_START + 16].copy_from_slice(&state);
            p2_inputs[p2_idx] = state;
            p2_idx += 1;
            perm.permute_mut(&mut state);
            row[COL_P2_OUT_START..COL_P2_OUT_START + 16].copy_from_slice(&state);

            if s_half == 1 && ph > 0 {
                let w_vec = if ph == 1 { params.w_e } else { params.w_q };
                for ch in 0..3 {
                    let bl = split_qc_13(block_acc[ch]);
                    let wl = split_qc_13(w_vec[ch]);
                    let gl = split_qc_13(grand[ch]);
                    let mut p_sum = [0u64; 7];
                    add_mul_limbs13_u64(&mut p_sum, &bl, &wl);
                    for d in 0..4 {
                        p_sum[d] += gl[d] as u64;
                    }
                    let cbase = COL_CH_START + ch * QC_CH_COLS;
                    grand[ch] = fill_qc_reduction_24(
                        &mut row[cbase..cbase + QC_CH_COLS],
                        &p_sum,
                        hist_arr,
                    );
                }
            }
            idx += 1;
        }
        wipe(&mut state);
    }

    debug_assert_eq!(idx, ACTIVE_ROWS);
    debug_assert_eq!(p2_idx, ACTIVE_P2_PERMS);
    if grand != params.target_sum {
        return Err("VETKD_CT_TARGET_SUM_MISMATCH".into());
    }

    let final_b = qc_triple_to_limbs13(block_acc);
    let final_g = qc_triple_to_limbs13(grand);
    for row in main_mat.as_mut_slice()[idx * VETKD_CT_TRACE_WIDTH..]
        .chunks_exact_mut(VETKD_CT_TRACE_WIDTH)
    {
        row[COL_BLOCK_ACC_START..COL_BLOCK_ACC_START + 12].copy_from_slice(&final_b);
        row[COL_GRAND_SUM_START..COL_GRAND_SUM_START + 12].copy_from_slice(&final_g);
    }

    {
        let slice = main_mat.as_mut_slice();
        for r in 0..RANGE_TABLE_ACTIVE_ROWS {
            let row = &mut slice[r * VETKD_CT_TRACE_WIDTH..(r + 1) * VETKD_CT_TRACE_WIDTH];
            for t in 0..RANGE_TABLE_LANES {
                let count = hist_arr[r * RANGE_TABLE_LANES + t].load(Ordering::Relaxed);
                row[COL_TABLE_MULTS_START + t] = Val::new(count);
            }
        }
    }

    let p2_mat = Poseidon2KoalaSubAir::generate_trace(&p2_inputs);
    Ok((main_mat, p2_mat))
}

/// Proves a legacy `VetKdCiphertextAir` statement over `KoalaBear` + LogUp.
pub fn prove_vetkd_ciphertext(
    stmt: &VetKdCiphertextStatement<'_>,
    witness: &VetKdCiphertextWitness<'_>,
) -> Result<Vec<u8>, String> {
    let mut r_shifted = Vec::with_capacity(VETKD_CT_COEFFS);
    let mut e_shifted = Vec::with_capacity(VETKD_CT_COEFFS);
    for i in 0..VETKD_CT_K {
        for &v in &witness.r_signed[i] {
            if !(-VETKD_CT_ENC_ETA..=VETKD_CT_ENC_ETA).contains(&v) {
                r_shifted.zeroize();
                e_shifted.zeroize();
                return Err(format!("VETKD_CT_WITNESS_OUT_OF_RANGE: r coeff {v}"));
            }
            r_shifted.push((v + VETKD_CT_ENC_ETA) as u64);
        }
        for &v in &witness.e1_signed[i] {
            if !(-VETKD_CT_ENC_ETA..=VETKD_CT_ENC_ETA).contains(&v) {
                r_shifted.zeroize();
                e_shifted.zeroize();
                return Err(format!("VETKD_CT_WITNESS_OUT_OF_RANGE: e1 coeff {v}"));
            }
            e_shifted.push((v + VETKD_CT_ENC_ETA) as u64);
        }
    }

    let mut q_coeffs = zeroize::Zeroizing::new(
        compute_vetkd_ct_quotients(
            stmt.a_polys,
            witness.r_signed,
            witness.e1_signed,
            stmt.u_polys,
        )
        .map_err(|e| {
            r_shifted.zeroize();
            e_shifted.zeroize();
            e
        })?,
    );

    let hdr_r = vetkd_ct_header(DOMAIN_VETKD_CT_R, stmt.context_hash);
    let hdr_e = vetkd_ct_header(DOMAIN_VETKD_CT_E, stmt.context_hash);
    let hdr_q = vetkd_ct_header(DOMAIN_VETKD_CT_Q, stmt.context_hash);
    let com_r = compute_vetkd_ct_commitment(hdr_r, &r_shifted, witness.salt_r)?;
    let com_e = compute_vetkd_ct_commitment(hdr_e, &e_shifted, witness.salt_e)?;
    let com_q = compute_vetkd_ct_commitment(hdr_q, &q_coeffs, witness.salt_q)?;

    let params = prepare_vetkd_ct_params(stmt, &com_r, &com_e, &com_q)?;
    let traces = generate_vetkd_ct_traces(
        &params,
        &r_shifted,
        &e_shifted,
        &q_coeffs,
        witness.salt_r,
        witness.salt_e,
        witness.salt_q,
    );
    r_shifted.zeroize();
    e_shifted.zeroize();
    q_coeffs.zeroize();
    let (main_mat, p2_mat) = traces?;

    let pi = params.to_public_values();
    let air_main = VetKdCiphertextAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: Vec<(&dyn LogUpAirInstance, ZeroizingFlatMatrix<Val>, &[Val])> = vec![
        (&air_main, main_mat, &pi),
        (&air_p2, p2_mat, &[]),
    ];
    let stark_proof = prove_logup_stark_v3(AIR_ID_VETKD_CIPHERTEXT_LEGACY, instances, &pi)?;
    let env = VetKdCiphertextProofV3 {
        com_r: ByteArray::new(com_r),
        com_e: ByteArray::new(com_e),
        com_q: ByteArray::new(com_q),
        stark_proof,
    };
    cbor2::to_canonical_vec(&env).map_err(|e| format!("VETKD_CT_ENVELOPE_ENCODE_FAILED: {e}"))
}

/// Verifies a serialized `VetKdCiphertextAir` proof against `stmt`.
pub fn verify_vetkd_ciphertext(
    stmt: &VetKdCiphertextStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let env: VetKdCiphertextProofV3 = crate::threshold::decode(proof_bytes, crate::threshold::MAX_PROOF)
        .map_err(|e| format!("VETKD_CT_ENVELOPE_DECODE_FAILED: {e}"))?;
    let params = prepare_vetkd_ct_params(stmt, &env.com_r, &env.com_e, &env.com_q)?;
    let pi = params.to_public_values();
    let air_main = VetKdCiphertextAir::new();
    let air_p2 = Poseidon2KoalaSubAir;
    let instances: [(&dyn LogUpAirInstance, usize, &[Val]); 2] = [
        (&air_main, TRACE_ROWS, &pi),
        (&air_p2, P2_TRACE_ROWS, &[]),
    ];
    verify_logup_stark_v3(
        AIR_ID_VETKD_CIPHERTEXT_LEGACY,
        &instances,
        &pi,
        &env.stark_proof,
    )
}

#[cfg(test)]
pub(crate) fn check_inner_encoding(stmt: &VetKdCiphertextStatement<'_>, bytes: &[u8]) {
    let mut env: VetKdCiphertextProofV3 =
        crate::threshold::decode(bytes, crate::threshold::MAX_PROOF).unwrap();
    env.stark_proof.fri_proof_bytes.push(0);
    assert!(verify_vetkd_ciphertext(
        stmt,
        &cbor2::to_canonical_vec(&env).unwrap()
    )
    .is_err());

    let mut env2: VetKdCiphertextProofV3 =
        crate::threshold::decode(bytes, crate::threshold::MAX_PROOF).unwrap();
    env2.stark_proof.air_id ^= 1;
    assert!(verify_vetkd_ciphertext(
        stmt,
        &cbor2::to_canonical_vec(&env2).unwrap()
    )
    .is_err());
}
