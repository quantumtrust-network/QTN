//! Tight Plonky3 Zero-Knowledge STARK AIR (`VetKdCiphertextAir`) for `PQ-vetKD` ciphertext
//! well-formedness (`RFC-001` M4).
//!
//! Replaces the relaxed Fiat-Shamir `CiphertextZkProof` with an exact zero-knowledge range +
//! algebraic relation proof over `R_{Q_C} = Z_{Q_C}[X] / (X^{256} + 1)` (`Q_C = 2^{52} - 4,095`,
//! `K_IBE = 10`, `ENC_ETA = 3`):
//!
//! 1. **Exact tight infinity-norm bound (zero relaxation)**: Every coefficient of both secret
//!    vectors `r` and `e_1` (`2 * 10 * 256 = 5,120` coefficients) is strictly constrained in-circuit
//!    to `[-3, 3]` (stored shifted as `r', e'_1 ∈ {0, 1, 2, 3, 4, 5, 6}`). Both the zero-mask
//!    bypass (`|e_1| = 2^{20} - 181`) and offline negacyclic cosine-eigenvector challenge grinding
//!    (`|e_1|, |r| >> 2^{20}`) are completely impossible.
//! 2. **Exact negacyclic MLWE equation**: Proves `A^T r + e_1 - u = (X^{256} + 1) * Q` in
//!    `Z_{Q_C}[X]^{10}` using 3 post-commitment bivariate `(alpha, gamma)` Schwartz-Zippel
//!    challenges over `Z_{Q_C}` (`(520 / Q_C)^3 < 2^{-128.9}` algebraic error). The hiding PCS
//!    has additional error terms estimated in scripts/verify_lattice_security.py.
//! 3. **Full context binding**: Domain-binds `(rho_ibe, enforced_scope, enforced_identity, u_vec,
//!    v_poly, encrypted_payload)` inside both the Poseidon2 witness headers and the Fiat-Shamir
//!    challenge derivation.

use crate::field_ext::{
    add_qc, eval_poly_256_qc, mul_qc, pow_mod, split_qc_26, sub_qc, FsChallengeStream,
    VETKD_LIMB_BASE, VETKD_MOD_OFFSET, VETKD_NUM_CHALLENGES,
};
use crate::mldsa_air::{GoldilocksPoseidon2Air8, P2_NUM_COLS};
use crate::poseidon::{
    bytes_to_digest, digest_to_bytes, poseidon2_8_air_constants, salt_bytes_to_limbs, P2_RATE,
    P2_WIDTH, Q_VETKD,
};
use crate::stark_config::{prover_stark_config, verifier_stark_config, QtnStarkProof};
use crate::vetkd_air::qc_triple_to_limbs;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_goldilocks::{default_goldilocks_poseidon2_8, Goldilocks};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::Poseidon2Air;
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify, SubAirBuilder};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Module rank `K_IBE = 10` for `PQ-vetKD` ciphertexts.
pub const VETKD_CT_K: usize = 10;
/// Polynomials per vector (`r`, `e_1`, or `Q`), total `2,560` coefficients each.
pub const VETKD_CT_COEFFS: usize = VETKD_CT_K * 256;
/// Exact `PQ-vetKD` ciphertext short-noise bound `ENC_ETA = 3` (`[-3, 3]`, shifted to `0..=6`).
pub const VETKD_CT_ENC_ETA: i64 = 3;

/// Poseidon2 commitment domain tags for `VetKdCiphertextAir` (`"QTN_VCR1"`, `"QTN_VCE1"`, `"QTN_VCQ1"`).
pub const DOMAIN_VETKD_CT_R: u64 = 0x5154_4E5F_5643_5231;
pub const DOMAIN_VETKD_CT_E: u64 = 0x5154_4E5F_5643_4531;
pub const DOMAIN_VETKD_CT_Q: u64 = 0x5154_4E5F_5643_5131;

const P2_POST_OFFSET: usize = P2_NUM_COLS - P2_WIDTH;

// Phase selector offsets (16 one-hot booleans).
const SEL_START: usize = P2_NUM_COLS;
const S_R_HDR: usize = SEL_START;
const S_R_COEFF: usize = SEL_START + 1;
const S_R_FOLD: usize = SEL_START + 2;
const S_R_SALT0: usize = SEL_START + 3;
const S_R_SALT1: usize = SEL_START + 4;
const S_E_HDR: usize = SEL_START + 5;
const S_E_COEFF: usize = SEL_START + 6;
const S_E_FOLD: usize = SEL_START + 7;
const S_E_SALT0: usize = SEL_START + 8;
const S_E_SALT1: usize = SEL_START + 9;
const S_Q_HDR: usize = SEL_START + 10;
const S_Q_COEFF: usize = SEL_START + 11;
const S_Q_FOLD: usize = SEL_START + 12;
const S_Q_SALT0: usize = SEL_START + 13;
const S_Q_SALT1: usize = SEL_START + 14;
const S_PAD: usize = SEL_START + 15;
const NUM_SELS: usize = 16;

// Control counters (2 cols) + one-hot `r` polynomial selector (`VETKD_CT_K = 10` cols).
const CTRL_START: usize = SEL_START + NUM_SELS;
const COL_POLY_IDX: usize = CTRL_START;
const COL_SUB_STEP: usize = CTRL_START + 1;
const R_SEL_START: usize = CTRL_START + 2;

// Running accumulators (3 challenges x 2 limbs = 6 elems each, 18 cols total).
const POLY_ACC_START: usize = R_SEL_START + VETKD_CT_K;
const BLOCK_ACC_START: usize = POLY_ACC_START + 6;
const GRAND_SUM_START: usize = BLOCK_ACC_START + 6;

// 4 coeff/salt lanes x 20 cols = 80 cols (identical layout to `VetKdLinearAir`).
const LANE_STRIDE: usize = 20;
const LANES_START: usize = GRAND_SUM_START + 6;

// 3 independent Z_{Q_C} challenge reduction witnesses x 57 cols = 171 cols.
const LIMB26_COLS: usize = 9;
const LIMB30_COLS: usize = 10;
const CH_STRIDE: usize = 3 * LIMB26_COLS + 3 * LIMB30_COLS;
const CH_START: usize = LANES_START + P2_RATE * LANE_STRIDE;

/// Total trace width of [`VetKdCiphertextAir`] (`391` columns).
pub const VETKD_CT_TRACE_WIDTH: usize = CH_START + VETKD_NUM_CHALLENGES * CH_STRIDE;

const SUB_STEPS_PER_POLY: usize = 256 / P2_RATE; // 64
const ROWS_PER_PHASE: usize = 1 + VETKD_CT_K * (SUB_STEPS_PER_POLY + 1) + 2; // 653
const ACTIVE_ROWS: usize = 3 * ROWS_PER_PHASE; // 1,959 -> pads to 2,048 (2^11)
const TRACE_ROWS: usize = 2_048;

const X_HI_MAX: u64 = (1u64 << 40) - 1;

// Public value layout (`126` Goldilocks elements).
const PI_HDR_R: usize = 0; // 4
const PI_HDR_E: usize = 4; // 4
const PI_HDR_Q: usize = 8; // 4
const PI_COM_R: usize = 12; // 4
const PI_COM_E: usize = 16; // 4
const PI_COM_Q: usize = 20; // 4
const PI_TARGET_SUM: usize = 24; // 6
const PI_ALPHA1: usize = 30; // 6
const PI_ALPHA2: usize = 36; // 6
const PI_ALPHA3: usize = 42; // 6
const PI_ALPHA4: usize = 48; // 6
const PI_GAMMA: usize = 54; // 6
const PI_W_E: usize = 60; // 6
const PI_W_Q: usize = 66; // 6
const PI_H_R: usize = 72; // 10 * 6 = 60
pub const VETKD_CT_NUM_PUBLIC_VALUES: usize = PI_H_R + VETKD_CT_K * 6; // 132

/// Public statement inputs for [`prove_vetkd_ciphertext`] / [`verify_vetkd_ciphertext`].
///
/// `a_polys[i][j]` is the canonical coefficient representation (`[0, Q_C)`) of matrix entry
/// `A[i, j] ∈ R_{Q_C}` such that `(A^T r)_j = sum_{i=0}^{9} A[i, j] * r_i (mod X^256 + 1, Q_C)`.
pub struct VetKdCiphertextStatement<'a> {
    /// 32-byte domain-separated digest binding `(rho_ibe, enforced_scope, enforced_identity, u, v, payload)`.
    pub context_hash: &'a [u8; 32],
    /// `K_IBE x K_IBE` (`10 x 10`) matrix `A` in canonical coefficient form (`256` elems per poly).
    pub a_polys: &'a [[[u64; 256]; VETKD_CT_K]; VETKD_CT_K],
    /// Public ciphertext vector `u = A^T r + e_1 (mod X^256 + 1, Q_C)` (`10 x 256` canonical coeffs).
    pub u_polys: &'a [[u64; 256]; VETKD_CT_K],
}

/// Private witness for [`prove_vetkd_ciphertext`].
pub struct VetKdCiphertextWitness<'a> {
    /// Secret encryption randomness `r_i[k] ∈ [-3, 3]`.
    pub r_signed: &'a [[i64; 256]; VETKD_CT_K],
    /// Secret encryption error `e_{1,j}[k] ∈ [-3, 3]`.
    pub e1_signed: &'a [[i64; 256]; VETKD_CT_K],
    /// Fresh 256-bit blinding salts for Poseidon2 commitments `(C_r, C_e, C_q)`.
    pub salt_r: &'a [u8; 32],
    pub salt_e: &'a [u8; 32],
    pub salt_q: &'a [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VetKdCiphertextProofEnvelope {
    version: u8,
    com_r: [u8; 32],
    com_e: [u8; 32],
    com_q: [u8; 32],
    stark_proof: Vec<u8>,
}

/// Absorb the full domain and eight little-endian 32-bit context limbs.
pub fn vetkd_ct_header(domain: u64, context_hash: &[u8; 32]) -> [Goldilocks; 4] {
    let mut state = [Goldilocks::ZERO; 8];
    state[4] = Goldilocks::new(domain >> 32);
    state[5] = Goldilocks::new(domain & 0xffff_ffff);
    let perm = default_goldilocks_poseidon2_8();
    for row in salt_bytes_to_limbs(context_hash).chunks_exact(4) {
        for i in 0..4 {
            state[i] += row[i];
        }
        perm.permute_mut(&mut state);
    }
    state[..4].try_into().unwrap()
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
    header: [Goldilocks; 4],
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
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [Goldilocks::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&header);
    perm.permute_mut(&mut state);
    for chunk in coeffs.chunks_exact(P2_RATE) {
        for m in 0..P2_RATE {
            state[m] += Goldilocks::new(chunk[m]);
        }
        perm.permute_mut(&mut state);
    }
    let mut salt_limbs = salt_bytes_to_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);
    let digest = digest_to_bytes(&[state[0], state[1], state[2], state[3]]);
    crate::secret_trace::wipe(&mut state);
    crate::secret_trace::wipe(&mut salt_limbs);
    Ok(digest)
}

/// Computes the exact wraparound quotient polynomials `Q_0..Q_9 ∈ Z_{Q_C}[X]` (degree `<= 254`,
/// coeff 255 = 0) satisfying `sum_i A[i,j](X) * r_i(X) + e_{1,j}(X) - u_j(X) = (X^256 + 1) * Q_j(X)`.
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
    hdr_r: [Goldilocks; 4],
    hdr_e: [Goldilocks; 4],
    hdr_q: [Goldilocks; 4],
    com_r_limbs: [Goldilocks; 4],
    com_e_limbs: [Goldilocks; 4],
    com_q_limbs: [Goldilocks; 4],
    alphas: [u64; VETKD_NUM_CHALLENGES],
    gammas: [u64; VETKD_NUM_CHALLENGES],
    w_e: [u64; VETKD_NUM_CHALLENGES],
    w_q: [u64; VETKD_NUM_CHALLENGES],
    h_r: [[u64; VETKD_NUM_CHALLENGES]; VETKD_CT_K],
    target_sum: [u64; VETKD_NUM_CHALLENGES],
}

impl PreparedVetKdCtParams {
    fn to_public_values(&self) -> Vec<Goldilocks> {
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
        pi.extend_from_slice(&qc_triple_to_limbs(self.target_sum));
        pi.extend_from_slice(&qc_triple_to_limbs(a1));
        pi.extend_from_slice(&qc_triple_to_limbs(a2));
        pi.extend_from_slice(&qc_triple_to_limbs(a3));
        pi.extend_from_slice(&qc_triple_to_limbs(a4));
        pi.extend_from_slice(&qc_triple_to_limbs(self.gammas));
        pi.extend_from_slice(&qc_triple_to_limbs(self.w_e));
        pi.extend_from_slice(&qc_triple_to_limbs(self.w_q));
        for j in 0..VETKD_CT_K {
            pi.extend_from_slice(&qc_triple_to_limbs(self.h_r[j]));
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
    fs_h.update(b"QTN-VETKD-CT-AIR-FS-V1|");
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

        // Geometric sums `S_256(a) = sum_{k=0}^{255} a^k` and `G_10(g) = sum_{j=0}^{9} g^{9-j}`.
        let mut s_256 = 0u64;
        for _ in 0..256 {
            s_256 = add_qc(mul_qc(s_256, a), 1);
        }
        let mut g_10 = 0u64;
        for _ in 0..VETKD_CT_K {
            g_10 = add_qc(mul_qc(g_10, g), 1);
        }

        // Compute `H_i = a * sum_{j=0}^{9} g^{9-j} * eval_poly_256_qc(A[i][j], a)`.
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

        // Compute `U_target = a^256 * sum_{j=0}^{9} g^{9-j} * eval_poly_256_qc(u[j], a)`.
        let mut u_acc = 0u64;
        for j in 0..VETKD_CT_K {
            let ev = eval_poly_256_qc(&stmt.u_polys[j], a);
            u_acc = add_qc(mul_qc(u_acc, g), ev);
        }
        let u_target = mul_qc(a256, u_acc);

        // Shift compensation for `r' = r + 3`, `e' = e + 3`:
        // `+ 3 * S_256(a) * (sum_i H_i + W_e * G_10(g))`.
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

/// Plonky3 AIR proving tight `||(r, e_1)||_∞ <= 3` and `A^T r + e_1 ≡ u (mod X^256 + 1, Q_C)`.
#[derive(Clone)]
pub struct VetKdCiphertextAir {
    p2_air: GoldilocksPoseidon2Air8,
}

impl Default for VetKdCiphertextAir {
    fn default() -> Self {
        Self::new()
    }
}

impl VetKdCiphertextAir {
    pub fn new() -> Self {
        Self {
            p2_air: Poseidon2Air::new(poseidon2_8_air_constants()),
        }
    }
}

impl BaseAir<Goldilocks> for VetKdCiphertextAir {
    fn width(&self) -> usize {
        VETKD_CT_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        VETKD_CT_NUM_PUBLIC_VALUES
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
fn lane_vetkd_exprs<AB: AirBuilder>(
    row: &[AB::Var],
    lane: usize,
) -> (AB::Expr, AB::Expr, AB::Expr, AB::Expr, AB::Expr) {
    let base = LANES_START + lane * LANE_STRIDE;
    let x_lo = reconstruct_base8::<AB>(row, base, 4);
    let x_mid = reconstruct_base8::<AB>(row, base + 4, 5);
    let x0 = x_lo.clone() + AB::Expr::from_u64(1 << 12) * x_mid.clone();
    let x1 = reconstruct_base8::<AB>(row, base + 9, 9);
    let x_hi = x_mid + AB::Expr::from_u64(1 << 14) * x1.clone();
    let full = x0.clone() + AB::Expr::from_u64(VETKD_LIMB_BASE) * x1.clone();
    (x_lo, x_hi, x0, x1, full)
}

#[inline]
fn lane_salt_u32_expr<AB: AirBuilder>(row: &[AB::Var], lane: usize) -> AB::Expr {
    let base = LANES_START + lane * LANE_STRIDE;
    let low26 = reconstruct_base8::<AB>(row, base, 9);
    let hi6 = AB::Expr::from(row[base + 9]) + AB::Expr::from_u64(8) * row[base + 10];
    low26 + AB::Expr::from_u64(VETKD_LIMB_BASE) * hi6
}

#[inline]
fn eval_limb26<AB: AirBuilder>(builder: &mut AB, row: &[AB::Var], start: usize) -> AB::Expr {
    for k in 0..8 {
        assert_base8_digit(builder, row[start + k]);
    }
    assert_base4_digit(builder, row[start + 8]);
    reconstruct_base8::<AB>(row, start, 9)
}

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

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for VetKdCiphertextAir {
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

        let hdr_r: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_HDR_R + i].into());
        let hdr_e: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_HDR_E + i].into());
        let hdr_q: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_HDR_Q + i].into());
        let com_r: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_COM_R + i].into());
        let com_e: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_COM_E + i].into());
        let com_q: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_COM_Q + i].into());
        let target_sum_pi: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_TARGET_SUM + i].into());
        let a1: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA1 + i].into());
        let a2: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA2 + i].into());
        let a3: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA3 + i].into());
        let a4: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_ALPHA4 + i].into());
        let gamma: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_GAMMA + i].into());
        let w_e: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_W_E + i].into());
        let w_q: [AB::Expr; 6] = core::array::from_fn(|i| pis[PI_W_Q + i].into());
        let h_r_pi: [[AB::Expr; 6]; VETKD_CT_K] = core::array::from_fn(|j| {
            core::array::from_fn(|i| pis[PI_H_R + j * 6 + i].into())
        });

        // 2. Phase selectors are one-hot booleans.
        let mut sel_sum = AB::Expr::ZERO;
        for s_idx in SEL_START..(SEL_START + NUM_SELS) {
            let s: AB::Expr = local[s_idx].into();
            builder.assert_bool(s.clone());
            sel_sum += s;
        }
        builder.assert_eq(sel_sum, AB::Expr::ONE);

        let s_r_hdr: AB::Expr = local[S_R_HDR].into();
        let s_r_coeff: AB::Expr = local[S_R_COEFF].into();
        let s_r_fold: AB::Expr = local[S_R_FOLD].into();
        let s_r_salt0: AB::Expr = local[S_R_SALT0].into();
        let s_r_salt1: AB::Expr = local[S_R_SALT1].into();
        let s_e_hdr: AB::Expr = local[S_E_HDR].into();
        let s_e_coeff: AB::Expr = local[S_E_COEFF].into();
        let s_e_fold: AB::Expr = local[S_E_FOLD].into();
        let s_e_salt0: AB::Expr = local[S_E_SALT0].into();
        let s_e_salt1: AB::Expr = local[S_E_SALT1].into();
        let s_q_hdr: AB::Expr = local[S_Q_HDR].into();
        let s_q_coeff: AB::Expr = local[S_Q_COEFF].into();
        let s_q_fold: AB::Expr = local[S_Q_FOLD].into();
        let s_q_salt0: AB::Expr = local[S_Q_SALT0].into();
        let s_q_salt1: AB::Expr = local[S_Q_SALT1].into();
        let s_pad: AB::Expr = local[S_PAD].into();

        let s_short_coeff = s_r_coeff.clone() + s_e_coeff.clone();
        let s_coeff_any = s_short_coeff.clone() + s_q_coeff.clone();
        let s_eq_fold = s_e_fold.clone() + s_q_fold.clone();
        let s_salt_any = s_r_salt0.clone()
            + s_r_salt1.clone()
            + s_e_salt0.clone()
            + s_e_salt1.clone()
            + s_q_salt0.clone()
            + s_q_salt1.clone();
        let s_hdr_any = s_r_hdr.clone() + s_e_hdr.clone() + s_q_hdr.clone();

        // 3. Header input & commitment output checks.
        for m in 0..P2_RATE {
            builder.assert_zero(s_r_hdr.clone() * (local[m].into() - hdr_r[m].clone()));
            builder.assert_zero(s_e_hdr.clone() * (local[m].into() - hdr_e[m].clone()));
            builder.assert_zero(s_q_hdr.clone() * (local[m].into() - hdr_q[m].clone()));
            builder.assert_zero(
                s_r_salt1.clone() * (local[P2_POST_OFFSET + m].into() - com_r[m].clone()),
            );
            builder.assert_zero(
                s_e_salt1.clone() * (local[P2_POST_OFFSET + m].into() - com_e[m].clone()),
            );
            builder.assert_zero(
                s_q_salt1.clone() * (local[P2_POST_OFFSET + m].into() - com_q[m].clone()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            builder.assert_zero(s_hdr_any.clone() * local[m].into());
        }

        // 4. Digit range checks on 4 lanes + TIGHT `0..=6` on `(r, e_1)` + `< Q_C` on `Q` + `< 2^32` on salt.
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

            let (x_lo, x_hi, x0, x1, _) = lane_vetkd_exprs::<AB>(local, lane);
            let (_, _, _, _, next_full) = lane_vetkd_exprs::<AB>(next, lane);
            local_c0[lane] = x0;
            local_c1[lane] = x1;
            next_coeffs[lane] = next_full;
            next_salts[lane] = lane_salt_u32_expr::<AB>(next, lane);

            // TIGHT range check on `r'` and `e'`: `d[0] ∈ {0..=6}` (already `0..=7`, enforce `d[0] != 7`
            // via inverse witness `w` at `base + 18`) and `d[1..18] == 0`.
            let d0: AB::Expr = local[base].into();
            let w: AB::Expr = local[base + 18].into();
            let b: AB::Expr = local[base + 19].into();
            builder.assert_zero(
                s_short_coeff.clone() * ((d0 - AB::Expr::from_u32(7)) * w.clone() - AB::Expr::ONE),
            );
            for k in 1..18 {
                builder.assert_zero(s_short_coeff.clone() * local[base + k].into());
            }

            // Canonical `< Q_C = 2^52 - 4095` on `Q` coeff rows.
            builder.assert_zero(
                s_q_coeff.clone()
                    * ((x_hi - AB::Expr::from_u64(X_HI_MAX)) * w + b.clone() - AB::Expr::ONE),
            );
            builder.assert_zero(s_q_coeff.clone() * b.clone() * (b.clone() - AB::Expr::ONE));
            builder.assert_zero(s_q_coeff.clone() * b * x_lo);

            // Strict `< 2^32` on salt rows.
            for k in 11..18 {
                builder.assert_zero(s_salt_any.clone() * local[base + k].into());
            }
        }

        // 5. Per-challenge 2-limb reduction witnesses `(z0, z1, q0, q1, k0, k1)`.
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

        // 6. Mod-Q_C equations for `s_coeff_any`, `s_r_fold`, `s_eq_fold`, `s_e_salt1`, `s_q_salt1`.
        for ch in 0..VETKD_NUM_CHALLENGES {
            let i0 = 2 * ch;
            let i1 = 2 * ch + 1;
            let p_lo: AB::Expr = local[POLY_ACC_START + i0].into();
            let p_hi: AB::Expr = local[POLY_ACC_START + i1].into();
            let b_lo: AB::Expr = local[BLOCK_ACC_START + i0].into();
            let b_hi: AB::Expr = local[BLOCK_ACC_START + i1].into();
            let g_lo: AB::Expr = local[GRAND_SUM_START + i0].into();
            let g_hi: AB::Expr = local[GRAND_SUM_START + i1].into();

            // 6a. S_*_COEFF: poly_acc * a4 + c0*a3 + c1*a2 + c2*a1 + c3 (mod Q_C)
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
                s_coeff_any.clone(),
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

            // 6b. S_R_FOLD: grand_sum + H_{r_sel} * poly_acc (mod Q_C)
            let mut h_lo = AB::Expr::ZERO;
            let mut h_hi = AB::Expr::ZERO;
            for j in 0..VETKD_CT_K {
                let sel_j: AB::Expr = local[R_SEL_START + j].into();
                let pi_lo = h_r_pi[j][i0].clone();
                let pi_hi = h_r_pi[j][i1].clone();
                h_lo += sel_j.clone() * pi_lo;
                h_hi += sel_j * pi_hi;
            }
            let p0_r = g_lo.clone() + h_lo.clone() * p_lo.clone();
            let p1_r = g_hi.clone() + h_lo * p_hi.clone() + h_hi.clone() * p_lo.clone();
            let p2_r = h_hi * p_hi.clone();
            assert_qc_reduction(
                builder,
                s_r_fold.clone(),
                p0_r,
                p1_r,
                p2_r,
                &z0_ch[ch],
                &z1_ch[ch],
                &q0_ch[ch],
                &q1_ch[ch],
                &k0_ch[ch],
                &k1_ch[ch],
            );

            // 6c. S_E_FOLD / S_Q_FOLD: block_acc * gamma + poly_acc (mod Q_C)
            let p0_f = b_lo.clone() * gamma[i0].clone() + p_lo;
            let p1_f = b_lo.clone() * gamma[i1].clone() + b_hi.clone() * gamma[i0].clone() + p_hi;
            let p2_f = b_hi.clone() * gamma[i1].clone();
            assert_qc_reduction(
                builder,
                s_eq_fold.clone(),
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

            // 6d. S_E_SALT1: grand_sum + W_e * block_acc (mod Q_C)
            let p0_e = g_lo.clone() + w_e[i0].clone() * b_lo.clone();
            let p1_e = g_hi.clone()
                + w_e[i0].clone() * b_hi.clone()
                + w_e[i1].clone() * b_lo.clone();
            let p2_e = w_e[i1].clone() * b_hi.clone();
            assert_qc_reduction(
                builder,
                s_e_salt1.clone(),
                p0_e,
                p1_e,
                p2_e,
                &z0_ch[ch],
                &z1_ch[ch],
                &q0_ch[ch],
                &q1_ch[ch],
                &k0_ch[ch],
                &k1_ch[ch],
            );

            // 6e. S_Q_SALT1: grand_sum + W_q * block_acc (mod Q_C)
            let p0_q = g_lo + w_q[i0].clone() * b_lo.clone();
            let p1_q = g_hi + w_q[i0].clone() * b_hi.clone() + w_q[i1].clone() * b_lo;
            let p2_q = w_q[i1].clone() * b_hi;
            assert_qc_reduction(
                builder,
                s_q_salt1.clone(),
                p0_q,
                p1_q,
                p2_q,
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
            first.assert_eq(local[S_R_HDR], AB::Expr::ONE);
            for k in 0..6 {
                first.assert_zero(local[GRAND_SUM_START + k]);
            }
            first.assert_eq(local[R_SEL_START], AB::Expr::ONE);
            for j in 1..VETKD_CT_K {
                first.assert_zero(local[R_SEL_START + j]);
            }
        }
        {
            let mut last = builder.when_last_row();
            last.assert_eq(local[S_PAD], AB::Expr::ONE);
            for k in 0..6 {
                last.assert_eq(local[GRAND_SUM_START + k], target_sum_pi[k].clone());
            }
        }

        // 8. Row-to-row state-machine transitions.
        let mut tr = builder.when_transition();

        let next_s_r_coeff: AB::Expr = next[S_R_COEFF].into();
        let next_s_r_fold: AB::Expr = next[S_R_FOLD].into();
        let next_s_r_salt0: AB::Expr = next[S_R_SALT0].into();
        let next_s_r_salt1: AB::Expr = next[S_R_SALT1].into();
        let next_s_e_hdr: AB::Expr = next[S_E_HDR].into();
        let next_s_e_coeff: AB::Expr = next[S_E_COEFF].into();
        let next_s_e_fold: AB::Expr = next[S_E_FOLD].into();
        let next_s_e_salt0: AB::Expr = next[S_E_SALT0].into();
        let next_s_e_salt1: AB::Expr = next[S_E_SALT1].into();
        let next_s_q_hdr: AB::Expr = next[S_Q_HDR].into();
        let next_s_q_coeff: AB::Expr = next[S_Q_COEFF].into();
        let next_s_q_fold: AB::Expr = next[S_Q_FOLD].into();
        let next_s_q_salt0: AB::Expr = next[S_Q_SALT0].into();
        let next_s_q_salt1: AB::Expr = next[S_Q_SALT1].into();
        let next_s_pad: AB::Expr = next[S_PAD].into();

        // Helper macro-like closures aren't trivial with `tr`, so write clean phase transitions.
        // 8a. Phase headers -> first coeff row.
        for (s_hdr, next_s_coeff) in [
            (&s_r_hdr, &next_s_r_coeff),
            (&s_e_hdr, &next_s_e_coeff),
            (&s_q_hdr, &next_s_q_coeff),
        ] {
            tr.assert_zero(s_hdr.clone() * (next_s_coeff.clone() - AB::Expr::ONE));
            tr.assert_zero(s_hdr.clone() * next[COL_POLY_IDX].into());
            tr.assert_zero(s_hdr.clone() * next[COL_SUB_STEP].into());
            for k in 0..6 {
                tr.assert_zero(s_hdr.clone() * next[POLY_ACC_START + k].into());
                tr.assert_zero(s_hdr.clone() * next[BLOCK_ACC_START + k].into());
            }
            for m in 0..P2_RATE {
                tr.assert_zero(
                    s_hdr.clone()
                        * (next[m].into()
                            - local[P2_POST_OFFSET + m].into()
                            - next_coeffs[m].clone()),
                );
            }
            for m in P2_RATE..P2_WIDTH {
                tr.assert_zero(
                    s_hdr.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()),
                );
            }
        }
        // Preserve `r_sel` across `S_R_HDR` and `S_R_COEFF`.
        let keep_r_sel = s_r_hdr.clone() + s_r_coeff.clone();
        for j in 0..VETKD_CT_K {
            tr.assert_zero(
                keep_r_sel.clone()
                    * (next[R_SEL_START + j].into() - local[R_SEL_START + j].into()),
            );
        }

        // 8b. Coeff rows -> next coeff or fold row.
        for (s_c, next_c, next_f) in [
            (&s_r_coeff, &next_s_r_coeff, &next_s_r_fold),
            (&s_e_coeff, &next_s_e_coeff, &next_s_e_fold),
            (&s_q_coeff, &next_s_q_coeff, &next_s_q_fold),
        ] {
            tr.assert_zero(s_c.clone() * (next_c.clone() + next_f.clone() - AB::Expr::ONE));
            tr.assert_zero(
                s_c.clone()
                    * next_f.clone()
                    * (local[COL_SUB_STEP].into() - AB::Expr::from_usize(SUB_STEPS_PER_POLY - 1)),
            );
            tr.assert_zero(
                s_c.clone()
                    * next_c.clone()
                    * (next[COL_SUB_STEP].into() - local[COL_SUB_STEP].into() - AB::Expr::ONE),
            );
            tr.assert_zero(
                s_c.clone() * (next[COL_POLY_IDX].into() - local[COL_POLY_IDX].into()),
            );
            for ch in 0..VETKD_NUM_CHALLENGES {
                tr.assert_zero(
                    s_c.clone() * (next[POLY_ACC_START + 2 * ch].into() - z0_ch[ch].clone()),
                );
                tr.assert_zero(
                    s_c.clone() * (next[POLY_ACC_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
                );
            }
            for k in 0..6 {
                tr.assert_zero(
                    s_c.clone()
                        * (next[BLOCK_ACC_START + k].into() - local[BLOCK_ACC_START + k].into()),
                );
            }
            for m in 0..P2_RATE {
                tr.assert_zero(
                    s_c.clone()
                        * next_c.clone()
                        * (next[m].into()
                            - local[P2_POST_OFFSET + m].into()
                            - next_coeffs[m].clone()),
                );
                tr.assert_zero(
                    s_c.clone()
                        * next_f.clone()
                        * (next[m].into() - local[P2_POST_OFFSET + m].into()),
                );
            }
            for m in P2_RATE..P2_WIDTH {
                tr.assert_zero(s_c.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()));
            }
        }

        // 8c. Fold rows -> next poly coeff row or salt0 row.
        // R fold updates `grand_sum` and rotates `r_sel`.
        tr.assert_zero(
            s_r_fold.clone() * (next_s_r_coeff.clone() + next_s_r_salt0.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_r_fold.clone()
                * next_s_r_salt0.clone()
                * (local[R_SEL_START + VETKD_CT_K - 1].into() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_r_fold.clone() * next_s_r_coeff.clone() * next[R_SEL_START].into(),
        );
        for j in 0..(VETKD_CT_K - 1) {
            tr.assert_zero(
                s_r_fold.clone()
                    * next_s_r_coeff.clone()
                    * (next[R_SEL_START + j + 1].into() - local[R_SEL_START + j].into()),
            );
        }
        tr.assert_zero(s_r_fold.clone() * next_s_r_coeff.clone() * next[COL_SUB_STEP].into());
        for k in 0..6 {
            tr.assert_zero(
                s_r_fold.clone() * next_s_r_coeff.clone() * next[POLY_ACC_START + k].into(),
            );
        }
        for ch in 0..VETKD_NUM_CHALLENGES {
            tr.assert_zero(
                s_r_fold.clone() * (next[GRAND_SUM_START + 2 * ch].into() - z0_ch[ch].clone()),
            );
            tr.assert_zero(
                s_r_fold.clone()
                    * (next[GRAND_SUM_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
            );
        }
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_r_fold.clone()
                    * next_s_r_coeff.clone()
                    * (next[m].into() - local[m].into() - next_coeffs[m].clone()),
            );
            tr.assert_zero(
                s_r_fold.clone()
                    * next_s_r_salt0.clone()
                    * (next[m].into() - local[m].into() - next_salts[m].clone()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(s_r_fold.clone() * (next[m].into() - local[m].into()));
        }

        // E & Q fold update `block_acc`.
        for (s_f, next_c, next_salt0) in [
            (&s_e_fold, &next_s_e_coeff, &next_s_e_salt0),
            (&s_q_fold, &next_s_q_coeff, &next_s_q_salt0),
        ] {
            tr.assert_zero(s_f.clone() * (next_c.clone() + next_salt0.clone() - AB::Expr::ONE));
            tr.assert_zero(
                s_f.clone()
                    * next_salt0.clone()
                    * (local[COL_POLY_IDX].into() - AB::Expr::from_usize(VETKD_CT_K - 1)),
            );
            tr.assert_zero(
                s_f.clone()
                    * next_c.clone()
                    * (next[COL_POLY_IDX].into() - local[COL_POLY_IDX].into() - AB::Expr::ONE),
            );
            tr.assert_zero(s_f.clone() * next_c.clone() * next[COL_SUB_STEP].into());
            for k in 0..6 {
                tr.assert_zero(s_f.clone() * next_c.clone() * next[POLY_ACC_START + k].into());
            }
            for ch in 0..VETKD_NUM_CHALLENGES {
                tr.assert_zero(
                    s_f.clone() * (next[BLOCK_ACC_START + 2 * ch].into() - z0_ch[ch].clone()),
                );
                tr.assert_zero(
                    s_f.clone() * (next[BLOCK_ACC_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
                );
            }
            for m in 0..P2_RATE {
                tr.assert_zero(
                    s_f.clone()
                        * next_c.clone()
                        * (next[m].into() - local[m].into() - next_coeffs[m].clone()),
                );
                tr.assert_zero(
                    s_f.clone()
                        * next_salt0.clone()
                        * (next[m].into() - local[m].into() - next_salts[m].clone()),
                );
            }
            for m in P2_RATE..P2_WIDTH {
                tr.assert_zero(s_f.clone() * (next[m].into() - local[m].into()));
            }
        }

        // 8d. Salt0 -> Salt1.
        for (s_s0, next_s1) in [
            (&s_r_salt0, &next_s_r_salt1),
            (&s_e_salt0, &next_s_e_salt1),
            (&s_q_salt0, &next_s_q_salt1),
        ] {
            tr.assert_zero(s_s0.clone() * (next_s1.clone() - AB::Expr::ONE));
            for m in 0..P2_RATE {
                tr.assert_zero(
                    s_s0.clone()
                        * (next[m].into()
                            - local[P2_POST_OFFSET + m].into()
                            - next_salts[m].clone()),
                );
            }
            for m in P2_RATE..P2_WIDTH {
                tr.assert_zero(
                    s_s0.clone() * (next[m].into() - local[P2_POST_OFFSET + m].into()),
                );
            }
            for k in 0..6 {
                tr.assert_zero(
                    s_s0.clone()
                        * (next[BLOCK_ACC_START + k].into() - local[BLOCK_ACC_START + k].into()),
                );
            }
        }

        // 8e. Salt1 -> next phase header (or S_PAD); E_SALT1 & Q_SALT1 fold `block_acc` into `grand_sum`.
        tr.assert_zero(s_r_salt1.clone() * (next_s_e_hdr - AB::Expr::ONE));
        tr.assert_zero(s_e_salt1.clone() * (next_s_q_hdr - AB::Expr::ONE));
        tr.assert_zero(s_q_salt1.clone() * (next_s_pad.clone() - AB::Expr::ONE));
        let s_eq_salt1 = s_e_salt1.clone() + s_q_salt1.clone();
        for ch in 0..VETKD_NUM_CHALLENGES {
            tr.assert_zero(
                s_eq_salt1.clone() * (next[GRAND_SUM_START + 2 * ch].into() - z0_ch[ch].clone()),
            );
            tr.assert_zero(
                s_eq_salt1.clone()
                    * (next[GRAND_SUM_START + 2 * ch + 1].into() - z1_ch[ch].clone()),
            );
        }

        // 8f. S_PAD -> S_PAD.
        tr.assert_zero(s_pad.clone() * (next_s_pad - AB::Expr::ONE));

        // 8g. Preserve `grand_sum` on every row that does not update it.
        let keep_grand = AB::Expr::ONE - s_r_fold - s_e_salt1 - s_q_salt1;
        for k in 0..6 {
            tr.assert_zero(
                keep_grand.clone()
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

fn fill_short_lane(row: &mut [Goldilocks], lane: usize, shifted_val: u64) {
    debug_assert!(shifted_val <= 6);
    let base = LANES_START + lane * LANE_STRIDE;
    row[base] = Goldilocks::new(shifted_val);
    for k in 1..18 {
        row[base + k] = Goldilocks::ZERO;
    }
    let diff = Goldilocks::new(shifted_val) - Goldilocks::new(7);
    row[base + 18] = diff.inverse();
    row[base + 19] = Goldilocks::ZERO;
}

fn fill_qc_lane(row: &mut [Goldilocks], lane: usize, coeff: u64) {
    debug_assert!(coeff < Q_VETKD);
    let base = LANES_START + lane * LANE_STRIDE;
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

fn fill_salt_lane(row: &mut [Goldilocks], lane: usize, word: u32) {
    let base = LANES_START + lane * LANE_STRIDE;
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

fn fill_qc_reduction_channel(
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

    let base = CH_START + ch * CH_STRIDE;
    fill_limb26(row, base, z0);
    fill_limb26(row, base + LIMB26_COLS, z1);
    fill_limb26(row, base + 2 * LIMB26_COLS, q0);
    fill_limb30(row, base + 3 * LIMB26_COLS, q1);
    fill_limb30(row, base + 3 * LIMB26_COLS + LIMB30_COLS, k0);
    fill_limb30(row, base + 3 * LIMB26_COLS + 2 * LIMB30_COLS, k1);
    rem
}

fn split_triple_u128(vals: [u64; 3]) -> [(u128, u128); 3] {
    core::array::from_fn(|i| {
        let (lo, hi) = split_qc_26(vals[i]);
        (lo as u128, hi as u128)
    })
}

fn generate_vetkd_ct_trace(
    params: &PreparedVetKdCtParams,
    r_shifted: &[u64],
    e_shifted: &[u64],
    q_coeffs: &[u64],
    salt_r: &[u8; 32],
    salt_e: &[u8; 32],
    salt_q: &[u8; 32],
) -> Result<RowMajorMatrix<Goldilocks>, String> {
    let mut values =
        crate::secret_trace::SecretVec(Goldilocks::zero_vec(TRACE_ROWS * VETKD_CT_TRACE_WIDTH));
    let mut p2_inputs =
        crate::secret_trace::SecretVec(vec![[Goldilocks::ZERO; P2_WIDTH]; TRACE_ROWS]);
    let perm = default_goldilocks_poseidon2_8();

    let a1_v = params.alphas;
    let a2_v: [u64; 3] = core::array::from_fn(|i| mul_qc(a1_v[i], a1_v[i]));
    let a3_v: [u64; 3] = core::array::from_fn(|i| mul_qc(a2_v[i], a1_v[i]));
    let a4_v: [u64; 3] = core::array::from_fn(|i| mul_qc(a2_v[i], a2_v[i]));
    let a1_l = split_triple_u128(a1_v);
    let a2_l = split_triple_u128(a2_v);
    let a3_l = split_triple_u128(a3_v);
    let a4_l = split_triple_u128(a4_v);
    let g_l = split_triple_u128(params.gammas);
    let we_l = split_triple_u128(params.w_e);
    let wq_l = split_triple_u128(params.w_q);

    let mut grand_sum = [0u64; VETKD_NUM_CHALLENGES];
    let mut row_idx = 0usize;

    // --- Phase 0: `r'` (tight `0..=6`, folded with `H_j` directly into `grand_sum`) ---
    {
        let mut sponge = [Goldilocks::ZERO; P2_WIDTH];
        sponge[..P2_RATE].copy_from_slice(&params.hdr_r);
        {
            let row = &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[S_R_HDR] = Goldilocks::ONE;
            row[R_SEL_START] = Goldilocks::ONE;
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            p2_inputs[row_idx] = sponge;
            sponge = perm.permute(sponge);
            row_idx += 1;
        }
        for poly_idx in 0..VETKD_CT_K {
            let mut poly_acc = [0u64; VETKD_NUM_CHALLENGES];
            let poly_slice = &r_shifted[poly_idx * 256..(poly_idx + 1) * 256];
            for sub in 0..SUB_STEPS_PER_POLY {
                let c = &poly_slice[sub * P2_RATE..(sub + 1) * P2_RATE];
                let row =
                    &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
                row[S_R_COEFF] = Goldilocks::ONE;
                row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                row[COL_SUB_STEP] = Goldilocks::from_usize(sub);
                row[R_SEL_START + poly_idx] = Goldilocks::ONE;
                row[POLY_ACC_START..POLY_ACC_START + 6]
                    .copy_from_slice(&qc_triple_to_limbs(poly_acc));
                row[GRAND_SUM_START..GRAND_SUM_START + 6]
                    .copy_from_slice(&qc_triple_to_limbs(grand_sum));
                for lane in 0..P2_RATE {
                    fill_short_lane(row, lane, c[lane]);
                    sponge[lane] += Goldilocks::new(c[lane]);
                }
                p2_inputs[row_idx] = sponge;
                sponge = perm.permute(sponge);
                for ch in 0..VETKD_NUM_CHALLENGES {
                    let (p_lo, p_hi) = split_qc_26(poly_acc[ch]);
                    let p_lo = p_lo as u128;
                    let p_hi = p_hi as u128;
                    let c0 = c[0] as u128;
                    let c1 = c[1] as u128;
                    let c2 = c[2] as u128;
                    let c3 = c[3] as u128;
                    let p0 = p_lo * a4_l[ch].0
                        + c0 * a3_l[ch].0
                        + c1 * a2_l[ch].0
                        + c2 * a1_l[ch].0
                        + c3;
                    let p1 = (p_lo * a4_l[ch].1 + p_hi * a4_l[ch].0)
                        + c0 * a3_l[ch].1
                        + c1 * a2_l[ch].1
                        + c2 * a1_l[ch].1;
                    let p2 = p_hi * a4_l[ch].1;
                    poly_acc[ch] = fill_qc_reduction_channel(row, ch, p0, p1, p2);
                }
                row_idx += 1;
            }
            // S_R_FOLD
            let h_l = split_triple_u128(params.h_r[poly_idx]);
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[S_R_FOLD] = Goldilocks::ONE;
            row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
            row[R_SEL_START + poly_idx] = Goldilocks::ONE;
            row[POLY_ACC_START..POLY_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(poly_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            p2_inputs[row_idx] = sponge; // carried verbatim into `next`
            for ch in 0..VETKD_NUM_CHALLENGES {
                let (p_lo, p_hi) = split_qc_26(poly_acc[ch]);
                let (g_lo, g_hi) = split_qc_26(grand_sum[ch]);
                let p0 = g_lo as u128 + h_l[ch].0 * (p_lo as u128);
                let p1 = g_hi as u128
                    + h_l[ch].0 * (p_hi as u128)
                    + h_l[ch].1 * (p_lo as u128);
                let p2 = h_l[ch].1 * (p_hi as u128);
                grand_sum[ch] = fill_qc_reduction_channel(row, ch, p0, p1, p2);
            }
            row_idx += 1;
        }
        // S_R_SALT0, S_R_SALT1
        let mut salt_words: [u32; 8] = core::array::from_fn(|i| {
            u32::from_le_bytes(salt_r[i * 4..(i + 1) * 4].try_into().unwrap())
        });
        for (s_sel, chunk) in [(S_R_SALT0, &salt_words[0..4]), (S_R_SALT1, &salt_words[4..8])] {
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[s_sel] = Goldilocks::ONE;
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            for lane in 0..P2_RATE {
                fill_salt_lane(row, lane, chunk[lane]);
                sponge[lane] += Goldilocks::from_u32(chunk[lane]);
            }
            p2_inputs[row_idx] = sponge;
            sponge = perm.permute(sponge);
            row_idx += 1;
        }
        crate::secret_trace::wipe(&mut salt_words);
        let matches = sponge[..4] == params.com_r_limbs;
        crate::secret_trace::wipe(&mut sponge);
        debug_assert!(matches);
    }

    // --- Phase 1 (`e'`) and Phase 2 (`Q`) share the exact same block-fold + salt1-commit structure ---
    for (is_short, hdr, coeffs, salt, w_l, expected_com, sels) in [
        (
            true,
            params.hdr_e,
            e_shifted,
            salt_e,
            we_l,
            params.com_e_limbs,
            (S_E_HDR, S_E_COEFF, S_E_FOLD, S_E_SALT0, S_E_SALT1),
        ),
        (
            false,
            params.hdr_q,
            q_coeffs,
            salt_q,
            wq_l,
            params.com_q_limbs,
            (S_Q_HDR, S_Q_COEFF, S_Q_FOLD, S_Q_SALT0, S_Q_SALT1),
        ),
    ] {
        let (s_hdr, s_coeff, s_fold, s_salt0, s_salt1) = sels;
        let mut sponge = [Goldilocks::ZERO; P2_WIDTH];
        sponge[..P2_RATE].copy_from_slice(&hdr);
        let mut block_acc = [0u64; VETKD_NUM_CHALLENGES];
        {
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[s_hdr] = Goldilocks::ONE;
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            p2_inputs[row_idx] = sponge;
            sponge = perm.permute(sponge);
            row_idx += 1;
        }
        for poly_idx in 0..VETKD_CT_K {
            let mut poly_acc = [0u64; VETKD_NUM_CHALLENGES];
            let poly_slice = &coeffs[poly_idx * 256..(poly_idx + 1) * 256];
            for sub in 0..SUB_STEPS_PER_POLY {
                let c = &poly_slice[sub * P2_RATE..(sub + 1) * P2_RATE];
                let row =
                    &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
                row[s_coeff] = Goldilocks::ONE;
                row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
                row[COL_SUB_STEP] = Goldilocks::from_usize(sub);
                row[POLY_ACC_START..POLY_ACC_START + 6]
                    .copy_from_slice(&qc_triple_to_limbs(poly_acc));
                row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                    .copy_from_slice(&qc_triple_to_limbs(block_acc));
                row[GRAND_SUM_START..GRAND_SUM_START + 6]
                    .copy_from_slice(&qc_triple_to_limbs(grand_sum));
                let mut c_limbs = [(0u128, 0u128); 4];
                for lane in 0..P2_RATE {
                    if is_short {
                        fill_short_lane(row, lane, c[lane]);
                        c_limbs[lane] = (c[lane] as u128, 0);
                    } else {
                        fill_qc_lane(row, lane, c[lane]);
                        let (lo, hi) = split_qc_26(c[lane]);
                        c_limbs[lane] = (lo as u128, hi as u128);
                    }
                    sponge[lane] += Goldilocks::new(c[lane]);
                }
                p2_inputs[row_idx] = sponge;
                sponge = perm.permute(sponge);
                for ch in 0..VETKD_NUM_CHALLENGES {
                    let (p_lo, p_hi) = split_qc_26(poly_acc[ch]);
                    let p_lo = p_lo as u128;
                    let p_hi = p_hi as u128;
                    let p0 = p_lo * a4_l[ch].0
                        + c_limbs[0].0 * a3_l[ch].0
                        + c_limbs[1].0 * a2_l[ch].0
                        + c_limbs[2].0 * a1_l[ch].0
                        + c_limbs[3].0;
                    let p1 = (p_lo * a4_l[ch].1 + p_hi * a4_l[ch].0)
                        + (c_limbs[0].0 * a3_l[ch].1 + c_limbs[0].1 * a3_l[ch].0)
                        + (c_limbs[1].0 * a2_l[ch].1 + c_limbs[1].1 * a2_l[ch].0)
                        + (c_limbs[2].0 * a1_l[ch].1 + c_limbs[2].1 * a1_l[ch].0)
                        + c_limbs[3].1;
                    let p2 = p_hi * a4_l[ch].1
                        + c_limbs[0].1 * a3_l[ch].1
                        + c_limbs[1].1 * a2_l[ch].1
                        + c_limbs[2].1 * a1_l[ch].1;
                    poly_acc[ch] = fill_qc_reduction_channel(row, ch, p0, p1, p2);
                }
                row_idx += 1;
            }
            // Fold row: `block_acc = block_acc * gamma + poly_acc (mod Q_C)`
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[s_fold] = Goldilocks::ONE;
            row[COL_POLY_IDX] = Goldilocks::from_usize(poly_idx);
            row[POLY_ACC_START..POLY_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(poly_acc));
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            p2_inputs[row_idx] = sponge;
            for ch in 0..VETKD_NUM_CHALLENGES {
                let (b_lo, b_hi) = split_qc_26(block_acc[ch]);
                let (p_lo, p_hi) = split_qc_26(poly_acc[ch]);
                let p0 = (b_lo as u128) * g_l[ch].0 + (p_lo as u128);
                let p1 = (b_lo as u128) * g_l[ch].1 + (b_hi as u128) * g_l[ch].0 + (p_hi as u128);
                let p2 = (b_hi as u128) * g_l[ch].1;
                block_acc[ch] = fill_qc_reduction_channel(row, ch, p0, p1, p2);
            }
            row_idx += 1;
        }
        // Salt0
        let mut salt_words: [u32; 8] = core::array::from_fn(|i| {
            u32::from_le_bytes(salt[i * 4..(i + 1) * 4].try_into().unwrap())
        });
        {
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[s_salt0] = Goldilocks::ONE;
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            for lane in 0..P2_RATE {
                fill_salt_lane(row, lane, salt_words[lane]);
                sponge[lane] += Goldilocks::from_u32(salt_words[lane]);
            }
            p2_inputs[row_idx] = sponge;
            sponge = perm.permute(sponge);
            row_idx += 1;
        }
        // Salt1: verifies commitment AND updates `grand_sum += W * block_acc (mod Q_C)`
        {
            let row =
                &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
            row[s_salt1] = Goldilocks::ONE;
            row[BLOCK_ACC_START..BLOCK_ACC_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(block_acc));
            row[GRAND_SUM_START..GRAND_SUM_START + 6]
                .copy_from_slice(&qc_triple_to_limbs(grand_sum));
            for lane in 0..P2_RATE {
                fill_salt_lane(row, lane, salt_words[P2_RATE + lane]);
                sponge[lane] += Goldilocks::from_u32(salt_words[P2_RATE + lane]);
            }
            p2_inputs[row_idx] = sponge;
            sponge = perm.permute(sponge);
            for ch in 0..VETKD_NUM_CHALLENGES {
                let (b_lo, b_hi) = split_qc_26(block_acc[ch]);
                let (g_lo, g_hi) = split_qc_26(grand_sum[ch]);
                let p0 = (g_lo as u128) + w_l[ch].0 * (b_lo as u128);
                let p1 = (g_hi as u128) + w_l[ch].0 * (b_hi as u128) + w_l[ch].1 * (b_lo as u128);
                let p2 = w_l[ch].1 * (b_hi as u128);
                grand_sum[ch] = fill_qc_reduction_channel(row, ch, p0, p1, p2);
            }
            row_idx += 1;
        }
        crate::secret_trace::wipe(&mut salt_words);
        let matches = sponge[..4] == expected_com;
        crate::secret_trace::wipe(&mut sponge);
        debug_assert!(matches);
    }

    debug_assert_eq!(row_idx, ACTIVE_ROWS);
    if grand_sum != params.target_sum {
        return Err("VETKD_CT_AIR_TARGET_SUM_MISMATCH".into());
    }

    // Pad remaining rows to `TRACE_ROWS = 2,048`.
    while row_idx < TRACE_ROWS {
        let row = &mut values[row_idx * VETKD_CT_TRACE_WIDTH..(row_idx + 1) * VETKD_CT_TRACE_WIDTH];
        row[S_PAD] = Goldilocks::ONE;
        row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&qc_triple_to_limbs(grand_sum));
        row_idx += 1;
    }

    // Populate Poseidon2 permutation sub-trace (cols `0..P2_NUM_COLS`).
    crate::secret_trace::permutation_rows(&mut values, VETKD_CT_TRACE_WIDTH, &p2_inputs);
    Ok(RowMajorMatrix::new(values.take(), VETKD_CT_TRACE_WIDTH))
}

/// Generates a tight Plonky3 zero-knowledge `VetKdCiphertextAir` STARK proof proving
/// `||r||_∞ <= 3`, `||e_1||_∞ <= 3`, and `A^T r + e_1 ≡ u (mod X^256 + 1, Q_C)`.
pub fn prove_vetkd_ciphertext(
    stmt: &VetKdCiphertextStatement<'_>,
    witness: &VetKdCiphertextWitness<'_>,
) -> Result<Vec<u8>, String> {
    let mut r_shifted = zeroize::Zeroizing::new(Vec::with_capacity(VETKD_CT_COEFFS));
    let mut e_shifted = zeroize::Zeroizing::new(Vec::with_capacity(VETKD_CT_COEFFS));
    for i in 0..VETKD_CT_K {
        for &v in &witness.r_signed[i] {
            if !(-VETKD_CT_ENC_ETA..=VETKD_CT_ENC_ETA).contains(&v) {
                r_shifted.zeroize();
                e_shifted.zeroize();
                return Err(format!(
                    "VETKD_CT_WITNESS_OUT_OF_RANGE: r coeff {} outside [-{}, {}]",
                    v, VETKD_CT_ENC_ETA, VETKD_CT_ENC_ETA
                ));
            }
            r_shifted.push((v + VETKD_CT_ENC_ETA) as u64);
        }
        for &v in &witness.e1_signed[i] {
            if !(-VETKD_CT_ENC_ETA..=VETKD_CT_ENC_ETA).contains(&v) {
                r_shifted.zeroize();
                e_shifted.zeroize();
                return Err(format!(
                    "VETKD_CT_WITNESS_OUT_OF_RANGE: e1 coeff {} outside [-{}, {}]",
                    v, VETKD_CT_ENC_ETA, VETKD_CT_ENC_ETA
                ));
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
    let trace = generate_vetkd_ct_trace(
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
    let trace = trace?;

    let config = prover_stark_config();
    let air = VetKdCiphertextAir::new();
    let pi = params.to_public_values();
    let proof: QtnStarkProof = prove(&config, &air, trace, &pi)
        .map_err(|e| format!("VETKD_CT_STARK_PROVE_FAILED: {e:?}"))?;
    let stark_proof =
        postcard::to_allocvec(&proof).map_err(|e| format!("VETKD_CT_PROOF_ENCODE_FAILED: {e}"))?;
    let env = VetKdCiphertextProofEnvelope {
        version: 2,
        com_r,
        com_e,
        com_q,
        stark_proof,
    };
    postcard::to_allocvec(&env).map_err(|e| format!("VETKD_CT_ENVELOPE_ENCODE_FAILED: {e}"))
}

/// Verifies a serialized Plonky3 `VetKdCiphertextAir` proof against `stmt`.
pub fn verify_vetkd_ciphertext(
    stmt: &VetKdCiphertextStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let env: VetKdCiphertextProofEnvelope = crate::threshold::strict_postcard(proof_bytes)
        .map_err(|e| format!("VETKD_CT_ENVELOPE_DECODE_FAILED: {e}"))?;
    if env.version != 2 {
        return Err(format!(
            "UNSUPPORTED_VETKD_CT_PROOF_VERSION: {}",
            env.version
        ));
    }
    let proof: QtnStarkProof = crate::threshold::strict_postcard(&env.stark_proof)
        .map_err(|e| format!("VETKD_CT_PROOF_DECODE_FAILED: {e}"))?;
    if proof.degree_bits != TRACE_ROWS.ilog2() as usize + 1 {
        return Err("VETKD_CT_PROOF_DEGREE_MISMATCH".into());
    }
    let params = prepare_vetkd_ct_params(stmt, &env.com_r, &env.com_e, &env.com_q)?;
    let config = verifier_stark_config();
    let air = VetKdCiphertextAir::new();
    let pi = params.to_public_values();
    verify(&config, &air, &proof, &pi).map_err(|e| format!("VETKD_CT_STARK_VERIFY_FAILED: {e:?}"))
}

#[cfg(test)]
pub(crate) fn check_inner_encoding(stmt: &VetKdCiphertextStatement<'_>, bytes: &[u8]) {
    let mut env: VetKdCiphertextProofEnvelope = crate::threshold::strict_postcard(bytes).unwrap();
    let mut proof: QtnStarkProof = crate::threshold::strict_postcard(&env.stark_proof).unwrap();
    env.stark_proof.push(0);
    assert!(
        verify_vetkd_ciphertext(stmt, &postcard::to_allocvec(&env).unwrap())
            .unwrap_err()
            .contains("DECODE_FAILED")
    );
    proof.degree_bits += 1;
    env.stark_proof = postcard::to_allocvec(&proof).unwrap();
    assert!(
        verify_vetkd_ciphertext(stmt, &postcard::to_allocvec(&env).unwrap())
            .unwrap_err()
            .contains("DEGREE_MISMATCH")
    );
}
