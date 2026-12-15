//! Module-MP12 Lattice Trapdoor Offline Identity-Based Encryption & Verifiable Threshold Key
//! Extraction (`PQ-vetKD` V3 / `QTN-REFACTOR-VETKD-V3`).
//!
//! ## Cryptographic Architecture
//! 1. **True Offline Identity-Based Encryption (`vetkd_ibe_encrypt` / `vetkd_ibe_decrypt`)**:
//!    - **Sender (`<= 60 µs`, 0 STARK, 0 Gas, 0 RPC)**: Encrypts arbitrary payloads offline under
//!      `MPK = (rho_A, B = G - A_0 R mod Q)` and target `(scope, identity)` using Fujisaki-Okamoto
//!      (IND-CCA2) Module-LWE (`k = 6, m_0 = 12, b = 64, ell = 5`, `m_1 = 30, sk = 42` polynomials
//!      over `R_Q = Z_Q[X]/(X^256 + 1)`, `Q = 2^30 - 2^18 + 1 = 1,073,479,681`, `134.4`-bit quantum /
//!      `148.0`-bit classical Core-SVP) + exact 30-bit NTT `c` / 8-bit `c_v` + `ChaCha20-Poly1305`.
//!    - **Receiver (`<= 35 µs`, infinite offline reuse, 0 Gas, 0 RPC, 0 STARK)**: Extracts
//!      `sk_id ∈ R^{42}` **once** per identity lifetime, verifies `[A_0 | B] sk_id ≡ u_id (mod Q)`
//!      and `||sk_id||_∞ <= beta_sk` algebraically (`0` client STARK verification on happy path),
//!      caches `NTT(sk_id)`, and decrypts unlimited past/future ciphertexts locally offline.
//! 2. **Zero Statistical Trapdoor Leakage (Schur-Complement Perturbation + `MP12` `SampleG`)**:
//!    - Combines `MP12` §4.2 exact integer `SampleG` (`sigma_G = 150`) with a pre-factored `12 x 12`
//!      Schur-complement ring perturbation `(p_0, p_1)` (`M_R = sigma_pre^2 I_{12} - sigma_G^2 (1 + alpha) R R^*`,
//!      `sigma_pre = 150,000, beta_sk = 1,125,000`) so `Cov(sk_id) = sigma_pre^2 I_{42}` is spherical
//!      and statistically independent of `R`.
//! 3. **Dynamic `t-of-n` & Arbitrary `NodeId` (`1..=u32::MAX`, including `NodeId > 20`)**:
//!    - Zero `9-of-13` or `NodeId <= 13` caps; cross-epoch linear trapdoor resharing preserves
//!      `MPK = (rho_A, B)` bit-for-bit with zero norm growth.
//! 4. **Compact `960 B` 30-Bit Polynomial Wire Format & `112 x 4,096` `VetKdExtractShareAir`**:
//!    - Eliminates `WirePoly64` and `VetKdCiphertextAir`; transport public keys use compact
//!      `Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` Ring-LWE (`k_tpk = 8`, `179.1`-bit quantum Core-SVP, `82.5 KiB`).

use crate::account_id::AccountId;
use crate::ring::ct_eq_bytes;
use crate::shamir::{NodeId, PairwisePrfBook};
use cbor2::Cbor;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use qtn_zk::delivery::Tree;
use qtn_zk::vetkd_air::pair;
use qtn_zk::vetkd_air::share::MP12_OMEGA_512;
pub use qtn_zk::{
    add_mp12, VETKD_BIND_ROWS_MP12, VETKD_K_MP12, VETKD_K_TPK, VETKD_M0_MP12, VETKD_M1_MP12,
    VETKD_MP12_PERTURB_POLYS, VETKD_SK_POLYS_MP12, VETKD_TPK_COLS, VETKD_TPK_DELTA,
};
use qtn_zk::{
    compute_mp12_perturbation_commitment, compute_mp12_ternary_pad_commitment, inv_mp12,
    pack_pad_trit_polys_canonical, pow_mp12, prove_vetkd_extract_share, sub_mp12,
    VetKdExtractStatementV3, VetKdExtractWitnessV3, Q_MP12 as Q_MP12_U64,
};
use rand::{Rng, RngExt};
use serde_bytes::{ByteArray, ByteBuf};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

struct Sha3Hasher(sha3::Sha3_256);

impl Sha3Hasher {
    #[inline]
    fn new() -> Self {
        use sha3::Digest;
        Self(sha3::Sha3_256::new())
    }

    #[inline]
    fn update(&mut self, data: impl AsRef<[u8]>) {
        sha3::Digest::update(&mut self.0, data);
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        use sha3::Digest;
        self.0.finalize().into()
    }
}

type Sha3_256 = Sha3Hasher;

#[inline]
fn is_empty_bytebuf(b: &ByteBuf) -> bool {
    b.is_empty()
}

/// Allocates a boxed fixed-size array `[T; N]` directly on the heap via `Vec`, avoiding
/// large temporary stack allocations on 2 MiB threads.
#[inline]
pub(crate) fn box_array<T: Clone, const N: usize>(val: T) -> Box<[T; N]> {
    vec![val; N]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

/// Allocates a boxed fixed-size array `[T; N]` on the heap by evaluating `f(idx)` element-wise.
#[inline]
pub(crate) fn box_array_from_fn<T, const N: usize>(mut f: impl FnMut(usize) -> T) -> Box<[T; N]> {
    let mut v = Vec::with_capacity(N);
    for i in 0..N {
        v.push(f(i));
    }
    v.into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

#[path = "vetkd_protocol.rs"]
pub mod protocol;

/// 30-bit NTT-friendly prime modulus `Q = 2^30 - 2^18 + 1 = 1,073,479,681`.
pub const Q_MP12: u32 = Q_MP12_U64 as u32;
/// Cyclotomic ring degree `N = 256` (`R_Q = Z_Q[X]/(X^256 + 1)`).
pub const MP12_N: usize = 256;
/// Exact bit-packed byte length of one canonical `R_Q` polynomial (`256 * 30 / 8 = 960 B`).
pub const POLY_MP12_PACKED_BYTES: usize = (MP12_N * 30) / 8;
/// Gadget base `b = 64 = 2^6`.
pub const VETKD_GADGET_BASE: u32 = 64;
/// Gadget digit count `ell = 5` (`64^5 = 2^30 > Q_MP12`).
pub const VETKD_GADGET_DIGITS: usize = 5;
/// Short trapdoor / encryption uniform bound `U[-2, 2]` (`mod 5`, `sigma = sqrt(2)`).
pub const VETKD_SHORT_ETA: i32 = 2;
/// `MP12` `SampleG` Gaussian width `sigma_G = 150`.
pub const VETKD_SIGMA_G: i64 = 150;
/// Spherical preimage Gaussian width `sigma_pre = 150,000` (calibrated so `9-of-13` / `11-of-16`
/// distributed secret `SampleG` has `||E||_2 <= 0.45 < 0.50` and `> 12.1 sigma` offline FO-IBE margin; `VK-01`, `VK-09`).
pub const VETKD_SIGMA_PRE: i64 = 150_000;
/// Deterministic infinity-norm self-verification bound `beta_sk = 7.5 * sigma_pre = 1,125,000`
/// (`VK-09`: per-coeff tail `6.38e-14`, union bound across `10,752` coeffs `< 2^{-30}`).
pub const VETKD_BETA_SK: i32 = 1_125_000;
/// Deterministic Euclidean `\ell_2^2` self-verification bound `(10,752 + 8 * sqrt(21,504)) * sigma_pre^2`
/// (`VK-09`: guarantees `> 11.5 sigma` / `< 2^{-93}` DFR offline FO-IBE decryption margin).
pub const VETKD_MAX_SK_L2_SQ: u128 = 268_335_000_000_000;
/// Clean-slate FO-IBE ciphertext wire version (`SHAKE256` constant-time `CBD_4` PRG; `VK-04`).
pub const VETKD_IBE_CT_VERSION: u8 = 4;
/// Number of `Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` blocks in `PqTransportPublicKey` (`11 * 8 = 88 >= 84`).
pub const VETKD_TPK_BLOCKS: usize = 11;
/// Exact packed byte length of `VetKdIbeMasterPublicKeyV3::b_packed` (`6 * 30 * 960 = 172,800 B`).
pub const VETKD_MPK_B_PACKED_BYTES: usize = VETKD_K_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
/// Exact packed byte length of `PqTransportPublicKey::b_tpk_packed` (`11 * 8 * 960 = 84,480 B`).
pub const VETKD_TPK_B_PACKED_BYTES: usize = VETKD_TPK_BLOCKS * VETKD_K_TPK * POLY_MP12_PACKED_BYTES;
/// Exact packed byte length of `U_i` / `u_sum` (`8 * 960 = 7,680 B`).
pub const VETKD_SHARE_U_PACKED_BYTES: usize = VETKD_K_TPK * POLY_MP12_PACKED_BYTES;
/// Exact packed byte length of `V_i` / `v_sum` (`84 * 960 = 80,640 B`).
pub const VETKD_SHARE_V_PACKED_BYTES: usize = VETKD_TPK_COLS * POLY_MP12_PACKED_BYTES;
/// Exact packed byte length of `delta_z_packed` (`30 * 960 = 28,800 B`).
pub const VETKD_DELTA_Z_PACKED_BYTES: usize = VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
/// Exact byte length of one canonical 30-bit NTT `R_Q` ciphertext polynomial (`256 * 30 / 8 = 960 B`).
pub const VETKD_CT_C_POLY_BYTES: usize = POLY_MP12_PACKED_BYTES;
/// Exact byte length of one 8-bit compressed `R_Q` `c_v` polynomial (`256 * 8 / 8 = 256 B`).
pub const VETKD_CT_CV_POLY_BYTES: usize = MP12_N;
/// Exact byte length of `VetKdIbeCiphertextV3::kem_packed` (`42 * 960 + 256 = 40,576 B`, `> 34.7 sigma` margin).
pub const VETKD_CT_KEM_PACKED_BYTES: usize =
    VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES + VETKD_CT_CV_POLY_BYTES;
/// Numerator of i.i.d. dense ternary variance `Var(trit) = 7 / 32 = 0.21875` (`P(±1) = 7/64, P(0) = 50/64`,
/// expected Hamming weight `448 / 2,048` per polynomial = `896` nonzeros in `(s; e)`, `169.7`-bit quantum Core-SVP,
/// `> 2^{480}` quantum ISD, `18.28 sigma` margin at `t = 9` and `11.96 sigma` at `t = 21`; `VK-02`).
pub const VETKD_TPK_DENSE_TRIT_VAR_NUM: u32 = 7;
pub const VETKD_TPK_DENSE_TRIT_VAR_DEN: u32 = 32;
/// Default initial pre-staged offline perturbation slots per replica (`64` single-use slots,
/// replenishable online via quorum ceremony and spillable to disk; `R2-VK-03`).
pub const DEFAULT_PERTURBATION_POOL_SLOTS: usize = 64;
/// Maximum in-RAM perturbation slots retained when a disk spill directory is attached (`VK-03`).
pub const MAX_IN_RAM_PERTURB_SLOTS: usize = 16;
/// Maximum supported `PQ-vetKD` threshold `t` (`21 * 1536 * 16384 + 693 = 528,482,997 < Q_MP12 / 2 = 536,739,840`,
/// preventing centered 15-bit transport signal + noise modular wraparound; `V08`).
pub const MAX_VETKD_THRESHOLD: usize = 21;
/// Maximum serialized byte size of a Plonky3 `VetKdExtractShareAir` proof (`1 MiB` for 58-query Proven Johnson-Bound; `R2-ZK-01`).
pub const MAX_VETKD_STARK_PROOF_BYTES: usize = 1024 * 1024;

// ============================================================================
// 32-Bit Unsigned Montgomery & Solinas Arithmetic + 256-Point SIMD NTT (`Q = 2^30 - 2^18 + 1`)
// ============================================================================

/// `2 * Q_MP12 = 2,146,959,362` (`4 * Q_MP12 = 4,293,918,724 <= u32::MAX` for Harvey lazy NTT!).
const TWO_Q_MP12: u32 = 2 * Q_MP12;
const _: () = assert!((Q_MP12 as u64) * 4 <= u32::MAX as u64);
/// `-Q_MP12^{-1} mod 2^32 = Q_MP12 - 2` (`Q * (Q - 2) + 1 = (2^30 - 2^18)^2 ≡ 0 mod 2^32`).
const Q_NEG_INV_MP12: u32 = Q_MP12 - 2;
const _: () = assert!(Q_MP12.wrapping_mul(Q_NEG_INV_MP12) == u32::MAX);
/// `2^64 mod Q_MP12` for converting standard `[0, Q_MP12)` scalars into 32-bit Montgomery form.
const MONT_R2_MP12: u32 = ((1u128 << 64) % (Q_MP12 as u128)) as u32;
/// `round(2^40 / Q_MP12) = 1,024 < 2^11`, enabling 32x32->64 SIMD `compress_8`.
const RECIP_Q8_U32: u32 = (((1u64 << 40) + (Q_MP12 as u64 / 2)) / (Q_MP12 as u64)) as u32;

#[inline(always)]
const fn shrink_q(x: u32) -> u32 {
    let d = x.wrapping_sub(Q_MP12);
    if d < x { d } else { x }
}

/// Branchless reduction `[0, 4 * Q_MP12) -> [0, 2 * Q_MP12)` (`2^32 - 2Q > 2Q`, compiles to `umin`).
#[inline(always)]
const fn shrink_2q(x: u32) -> u32 {
    let d = x.wrapping_sub(TWO_Q_MP12);
    if d < x { d } else { x }
}

#[inline(always)]
const fn shoup_quot(w: u32) -> u32 {
    (((w as u64) << 32) / (Q_MP12 as u64)) as u32
}

/// Harvey-Shoup multiplication returning `v * w mod Q_MP12` in `[0, 2 * Q_MP12)` for any
/// `v < 4 * Q_MP12` and `w < Q_MP12` (2 SIMD instructions: `umull` + `mls`, zero branches!).
#[inline(always)]
const fn shoup_mul_2q(v: u32, w: u32, w_shoup: u32) -> u32 {
    let q = (((v as u64) * (w_shoup as u64)) >> 32) as u32;
    v.wrapping_mul(w).wrapping_sub(q.wrapping_mul(Q_MP12))
}

#[inline(always)]
pub const fn add_mp12_fast(a: u32, b: u32) -> u32 {
    let s = a + b;
    let d = s.wrapping_sub(Q_MP12);
    if d < s { d } else { s }
}

#[inline(always)]
pub const fn sub_mp12_fast(a: u32, b: u32) -> u32 {
    let d = a.wrapping_sub(b);
    let w = d.wrapping_add(Q_MP12);
    if w < d { w } else { d }
}

/// Branchless 32-bit unsigned Montgomery reduction `p * 2^{-32} mod Q_MP12` for `p < 2^32 * Q_MP12`.
#[inline(always)]
pub const fn mont_reduce_mp12(p: u64) -> u32 {
    let m = (p as u32).wrapping_mul(Q_NEG_INV_MP12);
    let t = ((p + (m as u64) * (Q_MP12 as u64)) >> 32) as u32;
    let d = t.wrapping_sub(Q_MP12);
    if d < t { d } else { t }
}

#[inline(always)]
pub const fn mont_mul_mp12(a: u32, b_mont: u32) -> u32 {
    mont_reduce_mp12((a as u64) * (b_mont as u64))
}

#[inline(always)]
pub const fn to_mont_mp12(a: u32) -> u32 {
    mont_mul_mp12(a, MONT_R2_MP12)
}

/// Exact branchless NEON/AVX2-vectorizable 64-bit Solinas reduction `sum mod Q_MP12` for any `sum <= u64::MAX`.
///
/// Uses only `u64` / `u32` shifts, masks, additions, subtractions, and branchless `shrink_q`
/// (zero `u128` multiplies), enabling full SIMD auto-vectorization on both `aarch64` NEON and `x86_64` AVX2.
#[inline(always)]
pub const fn reduce_mp12_u64(sum: u64) -> u32 {
    let hi1 = sum >> 30;
    let s1 = (sum & 0x3FFF_FFFF) + (hi1 << 18) - hi1;
    let hi2 = s1 >> 30;
    let s2 = (s1 & 0x3FFF_FFFF) + (hi2 << 18) - hi2;
    let hi3 = (s2 >> 30) as u32;
    let s3 = ((s2 as u32) & 0x3FFF_FFFF) + (hi3 << 18) - hi3;
    shrink_q(s3)
}

#[inline(always)]
pub const fn mul_fast_mp12(a: u32, b: u32) -> u32 {
    mont_mul_mp12(mont_mul_mp12(a, b), MONT_R2_MP12)
}

#[inline(always)]
pub const fn center_mp12(c: u32) -> i32 {
    if c > Q_MP12 / 2 {
        (c as i64 - Q_MP12 as i64) as i32
    } else {
        c as i32
    }
}

#[inline(always)]
pub const fn signed_to_mp12(v: i64) -> u32 {
    let m = v.rem_euclid(Q_MP12 as i64);
    m as u32
}

const Q_I32_MP12: i32 = Q_MP12 as i32;
/// `Q_MP12 * Q_INV_I32_MP12 ≡ +1 (mod 2^32)` for signed 32-bit Montgomery reduction.
const Q_INV_I32_MP12: i32 = 2i32.wrapping_sub(Q_I32_MP12);
const _: () = assert!(Q_I32_MP12.wrapping_mul(Q_INV_I32_MP12) == 1);

/// Signed 32-bit Montgomery reduction `p * 2^{-32} mod Q_MP12` in `(-Q_MP12, Q_MP12)`
/// for any `|p| < (Q_MP12 as i64) << 31` (covers up to 8 centered `[-Q/2, Q/2]^2` products!).
#[inline(always)]
const fn mont_reduce_signed_mp12(p: i64) -> i32 {
    let m = (p as i32).wrapping_mul(Q_INV_I32_MP12);
    ((p - (m as i64) * (Q_I32_MP12 as i64)) >> 32) as i32
}

#[inline(always)]
const fn canon_signed_2q_mp12(x: i32) -> u32 {
    let pos = (x + ((x >> 31) & Q_I32_MP12)) as u32;
    shrink_q(pos)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
const fn sqrdmulh_prime_mp12(w_centered: i32) -> i32 {
    let num = (w_centered as i64) << 31;
    let half = if num >= 0 {
        (Q_MP12 as i64) / 2
    } else {
        -((Q_MP12 as i64) / 2)
    };
    ((num + half) / (Q_MP12 as i64)) as i32
}

struct Ntt256Tables {
    zetas: [u32; 256],
    zetas_shoup: [u32; 256],
    inv_zetas: [u32; 256],
    inv_zetas_shoup: [u32; 256],
    inv_256: u32,
    inv_256_shoup: u32,
    #[cfg(target_arch = "aarch64")]
    w_signed: [i32; 256],
    #[cfg(target_arch = "aarch64")]
    wp_signed: [i32; 256],
}

#[inline]
const fn bitrev8(mut x: u8) -> u8 {
    x = ((x & 0xF0) >> 4) | ((x & 0x0F) << 4);
    x = ((x & 0xCC) >> 2) | ((x & 0x33) << 2);
    ((x & 0xAA) >> 1) | ((x & 0x55) << 1)
}

const fn build_ntt256_tables() -> Ntt256Tables {
    let mut zetas = [0u32; 256];
    let mut zetas_shoup = [0u32; 256];
    let mut inv_zetas = [0u32; 256];
    let mut inv_zetas_shoup = [0u32; 256];
    #[cfg(target_arch = "aarch64")]
    let mut w_signed = [0i32; 256];
    #[cfg(target_arch = "aarch64")]
    let mut wp_signed = [0i32; 256];
    let mut i = 0usize;
    while i < 256 {
        let br = bitrev8(i as u8) as u64;
        let z = pow_mp12(MP12_OMEGA_512, br);
        let iz = inv_mp12(z);
        zetas[i] = z;
        zetas_shoup[i] = shoup_quot(z);
        inv_zetas[i] = iz;
        inv_zetas_shoup[i] = shoup_quot(iz);
        #[cfg(target_arch = "aarch64")]
        {
            let zc = center_mp12(z);
            w_signed[i] = zc;
            wp_signed[i] = sqrdmulh_prime_mp12(zc);
        }
        i += 1;
    }
    let inv_256 = inv_mp12(256);
    Ntt256Tables {
        zetas,
        zetas_shoup,
        inv_zetas,
        inv_zetas_shoup,
        inv_256,
        inv_256_shoup: shoup_quot(inv_256),
        #[cfg(target_arch = "aarch64")]
        w_signed,
        #[cfg(target_arch = "aarch64")]
        wp_signed,
    }
}

const NTT256_TABLES: Ntt256Tables = build_ntt256_tables();

/// 2-pass register-fused NEON forward NTT specialized for small signed inputs (`|a[i]| <= Q/2`, e.g. `CBD_4`),
/// writing canonical `[0, Q_MP12)` outputs in place (`~215 ns` on Apple M1).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn ntt256_small_signed_to_canon(a: &mut [i32; MP12_N]) -> [u32; MP12_N] {
    unsafe {
        use core::arch::aarch64::*;
        #[inline(always)]
        unsafe fn fqmul_n(v: int32x4_t, w: i32, wp: i32, vq: int32x4_t) -> int32x4_t {
            let q = vqrdmulhq_n_s32(v, wp);
            let p = vmulq_n_s32(v, w);
            vmlsq_s32(p, q, vq)
        }
        #[inline(always)]
        unsafe fn fqmul_v(v: int32x4_t, w: int32x4_t, wp: int32x4_t, vq: int32x4_t) -> int32x4_t {
            let q = vqrdmulhq_s32(v, wp);
            let p = vmulq_s32(v, w);
            vmlsq_s32(p, q, vq)
        }
        #[inline(always)]
        unsafe fn red_half_q(x: int32x4_t, vq: int32x4_t) -> int32x4_t {
            let q = vrshrq_n_s32(x, 30);
            vmlsq_s32(x, q, vq)
        }
        #[inline(always)]
        unsafe fn canon_q(x: int32x4_t, vq: int32x4_t) -> uint32x4_t {
            let pos = vreinterpretq_u32_s32(vaddq_s32(x, vandq_s32(vshrq_n_s32(x, 31), vq)));
            let uq = vreinterpretq_u32_s32(vq);
            vminq_u32(pos, vsubq_u32(pos, uq))
        }

        let vq = vdupq_n_s32(Q_I32_MP12);
        let ptr = a.as_mut_ptr();
        let w = &NTT256_TABLES.w_signed;
        let wp = &NTT256_TABLES.wp_signed;

        // Pass 1: fused stages 128, 64, 32 (entry `|x| <= Q/2`, zero entry reduction!)
        for base in (0..32).step_by(4) {
            let mut x0 = vld1q_s32(ptr.add(base));
            let mut x1 = vld1q_s32(ptr.add(32 + base));
            let mut x2 = vld1q_s32(ptr.add(64 + base));
            let mut x3 = vld1q_s32(ptr.add(96 + base));
            let mut x4 = vld1q_s32(ptr.add(128 + base));
            let mut x5 = vld1q_s32(ptr.add(160 + base));
            let mut x6 = vld1q_s32(ptr.add(192 + base));
            let mut x7 = vld1q_s32(ptr.add(224 + base));

            let t0 = fqmul_n(x4, w[1], wp[1], vq);
            let t1 = fqmul_n(x5, w[1], wp[1], vq);
            let t2 = fqmul_n(x6, w[1], wp[1], vq);
            let t3 = fqmul_n(x7, w[1], wp[1], vq);
            x4 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x5 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x2, t2);
            x2 = vaddq_s32(x2, t2);
            x7 = vsubq_s32(x3, t3);
            x3 = vaddq_s32(x3, t3);

            let t0 = fqmul_n(x2, w[2], wp[2], vq);
            let t1 = fqmul_n(x3, w[2], wp[2], vq);
            let t2 = fqmul_n(x6, w[3], wp[3], vq);
            let t3 = fqmul_n(x7, w[3], wp[3], vq);
            x0 = red_half_q(x0, vq);
            x1 = red_half_q(x1, vq);
            x4 = red_half_q(x4, vq);
            x5 = red_half_q(x5, vq);
            x2 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x3 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x4, t2);
            x4 = vaddq_s32(x4, t2);
            x7 = vsubq_s32(x5, t3);
            x5 = vaddq_s32(x5, t3);

            let t0 = fqmul_n(x1, w[4], wp[4], vq);
            let t1 = fqmul_n(x3, w[5], wp[5], vq);
            let t2 = fqmul_n(x5, w[6], wp[6], vq);
            let t3 = fqmul_n(x7, w[7], wp[7], vq);
            x0 = red_half_q(x0, vq);
            x2 = red_half_q(x2, vq);
            x4 = red_half_q(x4, vq);
            x6 = red_half_q(x6, vq);
            vst1q_s32(ptr.add(base), vaddq_s32(x0, t0));
            vst1q_s32(ptr.add(32 + base), vsubq_s32(x0, t0));
            vst1q_s32(ptr.add(64 + base), vaddq_s32(x2, t1));
            vst1q_s32(ptr.add(96 + base), vsubq_s32(x2, t1));
            vst1q_s32(ptr.add(128 + base), vaddq_s32(x4, t2));
            vst1q_s32(ptr.add(160 + base), vsubq_s32(x4, t2));
            vst1q_s32(ptr.add(192 + base), vaddq_s32(x6, t3));
            vst1q_s32(ptr.add(224 + base), vsubq_s32(x6, t3));
        }

        // Pass 2: fused stages 16, 8, 4, 2, 1 per 32-element block:
        let mut out = [0u32; MP12_N];
        let out_ptr = out.as_mut_ptr();
        for blk in 0..8usize {
            let bp = ptr.add(32 * blk);
            let op = out_ptr.add(32 * blk);
            let mut x0 = red_half_q(vld1q_s32(bp), vq);
            let mut x1 = red_half_q(vld1q_s32(bp.add(4)), vq);
            let mut x2 = red_half_q(vld1q_s32(bp.add(8)), vq);
            let mut x3 = red_half_q(vld1q_s32(bp.add(12)), vq);
            let mut x4 = vld1q_s32(bp.add(16));
            let mut x5 = vld1q_s32(bp.add(20));
            let mut x6 = vld1q_s32(bp.add(24));
            let mut x7 = vld1q_s32(bp.add(28));

            let k16 = 8 + blk;
            let t0 = fqmul_n(x4, w[k16], wp[k16], vq);
            let t1 = fqmul_n(x5, w[k16], wp[k16], vq);
            let t2 = fqmul_n(x6, w[k16], wp[k16], vq);
            let t3 = fqmul_n(x7, w[k16], wp[k16], vq);
            x4 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x5 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x2, t2);
            x2 = vaddq_s32(x2, t2);
            x7 = vsubq_s32(x3, t3);
            x3 = vaddq_s32(x3, t3);

            let k8_0 = 16 + 2 * blk;
            let k8_1 = k8_0 + 1;
            let t0 = fqmul_n(x2, w[k8_0], wp[k8_0], vq);
            let t1 = fqmul_n(x3, w[k8_0], wp[k8_0], vq);
            let t2 = fqmul_n(x6, w[k8_1], wp[k8_1], vq);
            let t3 = fqmul_n(x7, w[k8_1], wp[k8_1], vq);
            x0 = red_half_q(x0, vq);
            x1 = red_half_q(x1, vq);
            x4 = red_half_q(x4, vq);
            x5 = red_half_q(x5, vq);
            x2 = vsubq_s32(x0, t0);
            x0 = vaddq_s32(x0, t0);
            x3 = vsubq_s32(x1, t1);
            x1 = vaddq_s32(x1, t1);
            x6 = vsubq_s32(x4, t2);
            x4 = vaddq_s32(x4, t2);
            x7 = vsubq_s32(x5, t3);
            x5 = vaddq_s32(x5, t3);

            let k4 = 32 + 4 * blk;
            let t0 = fqmul_n(x1, w[k4], wp[k4], vq);
            let t1 = fqmul_n(x3, w[k4 + 1], wp[k4 + 1], vq);
            let t2 = fqmul_n(x5, w[k4 + 2], wp[k4 + 2], vq);
            let t3 = fqmul_n(x7, w[k4 + 3], wp[k4 + 3], vq);
            x0 = red_half_q(x0, vq);
            x2 = red_half_q(x2, vq);
            x4 = red_half_q(x4, vq);
            x6 = red_half_q(x6, vq);

            let pairs = [
                (vaddq_s32(x0, t0), vsubq_s32(x0, t0), 0usize),
                (vaddq_s32(x2, t1), vsubq_s32(x2, t1), 1usize),
                (vaddq_s32(x4, t2), vsubq_s32(x4, t2), 2usize),
                (vaddq_s32(x6, t3), vsubq_s32(x6, t3), 3usize),
            ];
            for &(lo4, hi4, sub_b) in &pairs {
                let b = 4 * blk + sub_b;
                let u2 = red_half_q(
                    vreinterpretq_s32_s64(vuzp1q_s64(
                        vreinterpretq_s64_s32(lo4),
                        vreinterpretq_s64_s32(hi4),
                    )),
                    vq,
                );
                let v2 = vreinterpretq_s32_s64(vuzp2q_s64(
                    vreinterpretq_s64_s32(lo4),
                    vreinterpretq_s64_s32(hi4),
                ));
                let k2 = 64 + 2 * b;
                let w2 = vld1q_s32([w[k2], w[k2], w[k2 + 1], w[k2 + 1]].as_ptr());
                let wp2 = vld1q_s32([wp[k2], wp[k2], wp[k2 + 1], wp[k2 + 1]].as_ptr());
                let t2v = fqmul_v(v2, w2, wp2, vq);
                let s_lo = vaddq_s32(u2, t2v);
                let s_hi = vsubq_s32(u2, t2v);
                let g0 = vreinterpretq_s32_s64(vzip1q_s64(
                    vreinterpretq_s64_s32(s_lo),
                    vreinterpretq_s64_s32(s_hi),
                ));
                let g1 = vreinterpretq_s32_s64(vzip2q_s64(
                    vreinterpretq_s64_s32(s_lo),
                    vreinterpretq_s64_s32(s_hi),
                ));
                let u1 = red_half_q(vuzp1q_s32(g0, g1), vq);
                let v1 = vuzp2q_s32(g0, g1);
                let k1 = 128 + 4 * b;
                let w1v = vld1q_s32(w.as_ptr().add(k1));
                let wp1v = vld1q_s32(wp.as_ptr().add(k1));
                let t1v = fqmul_v(v1, w1v, wp1v, vq);
                let r_even = canon_q(red_half_q(vaddq_s32(u1, t1v), vq), vq);
                let r_odd = canon_q(red_half_q(vsubq_s32(u1, t1v), vq), vq);
                let out0 = vzip1q_u32(r_even, r_odd);
                let out1 = vzip2q_u32(r_even, r_odd);
                vst1q_u32(op.add(8 * sub_b), out0);
                vst1q_u32(op.add(8 * sub_b + 4), out1);
            }
        }
        out
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
fn ntt256_small_signed_to_canon(a: &mut [i32; MP12_N]) -> [u32; MP12_N] {
    let mut out: [u32; MP12_N] =
        core::array::from_fn(|i| (a[i] + ((a[i] >> 31) & Q_I32_MP12)) as u32);
    ntt256_in_place(&mut out);
    out
}

/// AVX2 8-wide Harvey + Shoup butterfly helper on `x86_64` (`VK-07`).
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_shoup_mul_2q_8(
    v: core::arch::x86_64::__m256i,
    w: core::arch::x86_64::__m256i,
    ws: core::arch::x86_64::__m256i,
    vq: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    let v_odd = _mm256_srli_epi64(v, 32);
    let ws_odd = _mm256_srli_epi64(ws, 32);
    let q_even = _mm256_srli_epi64(_mm256_mul_epu32(v, ws), 32);
    let q_odd = _mm256_and_si256(
        _mm256_mul_epu32(v_odd, ws_odd),
        _mm256_set1_epi64x(-0x1_0000_0000i64),
    );
    let q = _mm256_or_si256(q_even, q_odd);
    let vw = _mm256_mullo_epi32(v, w);
    let q_mul_q = _mm256_mullo_epi32(q, vq);
    _mm256_sub_epi32(vw, q_mul_q)
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
unsafe fn avx2_shrink_2q_8(
    x: core::arch::x86_64::__m256i,
    v2q: core::arch::x86_64::__m256i,
) -> core::arch::x86_64::__m256i {
    use core::arch::x86_64::*;
    _mm256_min_epu32(x, _mm256_sub_epi32(x, v2q))
}

/// Harvey + Shoup `[0, 4Q)` lazy 256-point forward NTT (AVX2 8-wide on `x86_64`, auto-vectorized 4-wide elsewhere; `VK-07`).
#[inline]
pub fn ntt256_in_place(a: &mut [u32; MP12_N]) {
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        let vq = _mm256_set1_epi32(Q_MP12 as i32);
        let v2q = _mm256_set1_epi32(TWO_Q_MP12 as i32);
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 8 {
            for block in a.chunks_exact_mut(2 * len) {
                let vw = _mm256_set1_epi32(NTT256_TABLES.zetas[k] as i32);
                let vws = _mm256_set1_epi32(NTT256_TABLES.zetas_shoup[k] as i32);
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for off in (0..len).step_by(8) {
                    let u = avx2_shrink_2q_8(_mm256_loadu_si256(lo.as_ptr().add(off) as *const __m256i), v2q);
                    let v = _mm256_loadu_si256(hi.as_ptr().add(off) as *const __m256i);
                    let t = avx2_shoup_mul_2q_8(v, vw, vws, vq);
                    _mm256_storeu_si256(lo.as_mut_ptr().add(off) as *mut __m256i, _mm256_add_epi32(u, t));
                    _mm256_storeu_si256(
                        hi.as_mut_ptr().add(off) as *mut __m256i,
                        _mm256_sub_epi32(_mm256_add_epi32(u, v2q), t),
                    );
                }
            }
            len >>= 1;
        }
        // Remaining short-stride stages `len = 4, 2, 1`:
        for block in a.chunks_exact_mut(8) {
            let w = NTT256_TABLES.zetas[k];
            let ws = NTT256_TABLES.zetas_shoup[k];
            k += 1;
            let (lo, hi) = block.split_at_mut(4);
            for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                let u = shrink_2q(*u_ref);
                let t = shoup_mul_2q(*v_ref, w, ws);
                *u_ref = u + t;
                *v_ref = u + TWO_Q_MP12 - t;
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let mut k = 1usize;
        let mut len = 128usize;
        while len >= 4 {
            for block in a.chunks_exact_mut(2 * len) {
                let w = NTT256_TABLES.zetas[k];
                let ws = NTT256_TABLES.zetas_shoup[k];
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = shrink_2q(*u_ref);
                    let t = shoup_mul_2q(*v_ref, w, ws);
                    *u_ref = u + t;
                    *v_ref = u + TWO_Q_MP12 - t;
                }
            }
            len >>= 1;
        }
    }
    // Stage `len = 2` (grouped 4 butterflies per 8 elements for 4-wide NEON/AVX2):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let w0 = NTT256_TABLES.zetas[64 + 2 * b];
        let ws0 = NTT256_TABLES.zetas_shoup[64 + 2 * b];
        let w1 = NTT256_TABLES.zetas[64 + 2 * b + 1];
        let ws1 = NTT256_TABLES.zetas_shoup[64 + 2 * b + 1];
        let u = [shrink_2q(c[0]), shrink_2q(c[1]), shrink_2q(c[4]), shrink_2q(c[5])];
        let v = [c[2], c[3], c[6], c[7]];
        let w = [w0, w0, w1, w1];
        let ws = [ws0, ws0, ws1, ws1];
        let t: [u32; 4] = core::array::from_fn(|l| shoup_mul_2q(v[l], w[l], ws[l]));
        c[0] = u[0] + t[0];
        c[1] = u[1] + t[1];
        c[2] = u[0] + TWO_Q_MP12 - t[0];
        c[3] = u[1] + TWO_Q_MP12 - t[1];
        c[4] = u[2] + t[2];
        c[5] = u[3] + t[3];
        c[6] = u[2] + TWO_Q_MP12 - t[2];
        c[7] = u[3] + TWO_Q_MP12 - t[3];
    }
    // Stage `len = 1` (grouped 4 butterflies per 8 elements + canonical `[0, Q)` shrink):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let kb = 128 + 4 * b;
        let u: [u32; 4] = core::array::from_fn(|l| shrink_2q(c[2 * l]));
        let v: [u32; 4] = core::array::from_fn(|l| c[2 * l + 1]);
        let t: [u32; 4] = core::array::from_fn(|l| {
            shoup_mul_2q(v[l], NTT256_TABLES.zetas[kb + l], NTT256_TABLES.zetas_shoup[kb + l])
        });
        for l in 0..4 {
            c[2 * l] = shrink_q(shrink_2q(u[l] + t[l]));
            c[2 * l + 1] = shrink_q(shrink_2q(u[l] + TWO_Q_MP12 - t[l]));
        }
    }
}

/// Harvey + Shoup `[0, 2Q)` lazy 256-point inverse NTT (all 8 stages 4-wide SIMD vectorized).
#[inline]
pub fn inv_ntt256_in_place(a: &mut [u32; MP12_N]) {
    // Stage `len = 1` (inputs in `[0, Q)` -> outputs in `[0, 2Q)`):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let kb = 128 + 4 * b;
        let u: [u32; 4] = core::array::from_fn(|l| c[2 * l]);
        let v: [u32; 4] = core::array::from_fn(|l| c[2 * l + 1]);
        for l in 0..4 {
            c[2 * l] = u[l] + v[l];
            let diff = u[l] + Q_MP12 - v[l];
            c[2 * l + 1] = shoup_mul_2q(
                diff,
                NTT256_TABLES.inv_zetas[kb + l],
                NTT256_TABLES.inv_zetas_shoup[kb + l],
            );
        }
    }
    // Stage `len = 2` (inputs in `[0, 2Q)` -> outputs in `[0, 2Q)`):
    for (b, c) in a.chunks_exact_mut(8).enumerate() {
        let iw0 = NTT256_TABLES.inv_zetas[64 + 2 * b];
        let iws0 = NTT256_TABLES.inv_zetas_shoup[64 + 2 * b];
        let iw1 = NTT256_TABLES.inv_zetas[64 + 2 * b + 1];
        let iws1 = NTT256_TABLES.inv_zetas_shoup[64 + 2 * b + 1];
        let u = [c[0], c[1], c[4], c[5]];
        let v = [c[2], c[3], c[6], c[7]];
        let iw = [iw0, iw0, iw1, iw1];
        let iws = [iws0, iws0, iws1, iws1];
        let s: [u32; 4] = core::array::from_fn(|l| shrink_2q(u[l] + v[l]));
        let d: [u32; 4] =
            core::array::from_fn(|l| shoup_mul_2q(u[l] + TWO_Q_MP12 - v[l], iw[l], iws[l]));
        c[0] = s[0];
        c[1] = s[1];
        c[2] = d[0];
        c[3] = d[1];
        c[4] = s[2];
        c[5] = s[3];
        c[6] = d[2];
        c[7] = d[3];
    }
    // Stages `len = 4..=128` (AVX2 8-wide for `len >= 8` on `x86_64`, 4-wide elsewhere; `VK-07`):
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    unsafe {
        use core::arch::x86_64::*;
        // Stage `len = 4`:
        let mut k = 32usize;
        for block in a.chunks_exact_mut(8) {
            let iw = NTT256_TABLES.inv_zetas[k];
            let iws = NTT256_TABLES.inv_zetas_shoup[k];
            k += 1;
            let (lo, hi) = block.split_at_mut(4);
            for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                let u = *u_ref;
                let v = *v_ref;
                *u_ref = shrink_2q(u + v);
                *v_ref = shoup_mul_2q(u + TWO_Q_MP12 - v, iw, iws);
            }
        }
        let vq = _mm256_set1_epi32(Q_MP12 as i32);
        let v2q = _mm256_set1_epi32(TWO_Q_MP12 as i32);
        let mut len = 8usize;
        while len <= 128 {
            let mut k_stage = 128 / len;
            for block in a.chunks_exact_mut(2 * len) {
                let viw = _mm256_set1_epi32(NTT256_TABLES.inv_zetas[k_stage] as i32);
                let viws = _mm256_set1_epi32(NTT256_TABLES.inv_zetas_shoup[k_stage] as i32);
                k_stage += 1;
                let (lo, hi) = block.split_at_mut(len);
                for off in (0..len).step_by(8) {
                    let u = _mm256_loadu_si256(lo.as_ptr().add(off) as *const __m256i);
                    let v = _mm256_loadu_si256(hi.as_ptr().add(off) as *const __m256i);
                    let sum = avx2_shrink_2q_8(_mm256_add_epi32(u, v), v2q);
                    let diff = _mm256_sub_epi32(_mm256_add_epi32(u, v2q), v);
                    let prod = avx2_shoup_mul_2q_8(diff, viw, viws, vq);
                    _mm256_storeu_si256(lo.as_mut_ptr().add(off) as *mut __m256i, sum);
                    _mm256_storeu_si256(hi.as_mut_ptr().add(off) as *mut __m256i, prod);
                }
            }
            len <<= 1;
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    {
        let mut len = 4usize;
        while len <= 128 {
            let mut k = 128 / len;
            for block in a.chunks_exact_mut(2 * len) {
                let iw = NTT256_TABLES.inv_zetas[k];
                let iws = NTT256_TABLES.inv_zetas_shoup[k];
                k += 1;
                let (lo, hi) = block.split_at_mut(len);
                for (u_ref, v_ref) in lo.iter_mut().zip(hi.iter_mut()) {
                    let u = *u_ref;
                    let v = *v_ref;
                    *u_ref = shrink_2q(u + v);
                    *v_ref = shoup_mul_2q(u + TWO_Q_MP12 - v, iw, iws);
                }
            }
            len <<= 1;
        }
    }
    let f = NTT256_TABLES.inv_256;
    let fs = NTT256_TABLES.inv_256_shoup;
    for x in a.iter_mut() {
        *x = shrink_q(shoup_mul_2q(*x, f, fs));
    }
}

/// Polynomial in `R_Q = Z_Q[X]/(X^256 + 1)` with canonical coefficients in `[0, Q_MP12)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub struct PolyMp12(pub [u32; MP12_N]);

/// 256-point negacyclic NTT representation of a [`PolyMp12`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Zeroize)]
pub struct NttPolyMp12(pub [u32; MP12_N]);

impl Default for PolyMp12 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Default for NttPolyMp12 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl PolyMp12 {
    pub const ZERO: Self = Self([0u32; MP12_N]);

    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| add_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn sub(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| sub_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn scale(&self, scalar: u32) -> Self {
        Self(core::array::from_fn(|i| mul_fast_mp12(self.0[i], scalar)))
    }

    /// Multiply by `X mod (X^256 + 1)`: `[ -c[255], c[0], c[1], ..., c[254] ]`.
    #[inline]
    pub fn mul_by_x(&self) -> Self {
        let mut out = [0u32; MP12_N];
        out[0] = sub_mp12(0, self.0[MP12_N - 1]);
        out[1..MP12_N].copy_from_slice(&self.0[..MP12_N - 1]);
        Self(out)
    }

    /// Negacyclic ring conjugate `a^*(X) = a(X^{-1}) = a_0 - sum_{k=1..255} a_{256-k} X^k`.
    #[inline]
    pub fn conjugate(&self) -> Self {
        let mut out = [0u32; MP12_N];
        out[0] = self.0[0];
        for k in 1..MP12_N {
            out[k] = sub_mp12(0, self.0[MP12_N - k]);
        }
        Self(out)
    }

    /// Cooley-Tukey radix-2 256-point negacyclic forward NTT (branchless SIMD Montgomery butterflies).
    #[inline]
    pub fn ntt(&self) -> NttPolyMp12 {
        let mut a = self.0;
        ntt256_in_place(&mut a);
        NttPolyMp12(a)
    }

    #[inline]
    pub fn mul_negacyclic(&self, rhs: &Self) -> Self {
        self.ntt().pointwise_mul(&rhs.ntt()).inv_ntt()
    }

    pub fn inf_norm(&self) -> i32 {
        self.0
            .iter()
            .map(|&c| center_mp12(c).abs())
            .max()
            .unwrap_or(0)
    }
}

impl NttPolyMp12 {
    pub const ZERO: Self = Self([0u32; MP12_N]);

    #[inline]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        Self(core::array::from_fn(|i| mul_fast_mp12(self.0[i], rhs.0[i])))
    }

    #[inline]
    pub fn add_assign(&mut self, rhs: &Self) {
        for i in 0..MP12_N {
            self.0[i] = add_mp12_fast(self.0[i], rhs.0[i]);
        }
    }

    /// Gentleman-Sande radix-2 256-point negacyclic inverse NTT (branchless SIMD Montgomery butterflies).
    #[inline]
    pub fn inv_ntt(&self) -> PolyMp12 {
        let mut a = self.0;
        inv_ntt256_in_place(&mut a);
        PolyMp12(a)
    }
}

// ============================================================================
// `960 B` 30-Bit Polynomial Codec & `27`-Bit / `6`-Bit Ciphertext Compression
// ============================================================================

/// Packs one canonical `PolyMp12` (`256` 30-bit coefficients `< Q_MP12`) into `960` bytes (`4` coeffs -> `15` bytes).
pub fn pack_poly_mp12_30(poly: &PolyMp12, out: &mut Vec<u8>) {
    out.reserve(POLY_MP12_PACKED_BYTES);
    for chunk in poly.0.chunks_exact(4) {
        let w: u128 = (chunk[0] as u128)
            | ((chunk[1] as u128) << 30)
            | ((chunk[2] as u128) << 60)
            | ((chunk[3] as u128) << 90);
        let bytes = w.to_le_bytes();
        out.extend_from_slice(&bytes[..15]);
    }
}

/// Unpacks `960` bytes into a canonical `PolyMp12`, rejecting non-canonical coefficients `>= Q_MP12`.
pub fn unpack_poly_mp12_30(bytes: &[u8]) -> Result<PolyMp12, String> {
    if bytes.len() != POLY_MP12_PACKED_BYTES {
        return Err(format!(
            "INVALID_MP12_PACKED_POLY_LEN: expected {POLY_MP12_PACKED_BYTES}, got {}",
            bytes.len()
        ));
    }
    let mut coeffs = [0u32; MP12_N];
    for (blk, chunk) in bytes.chunks_exact(15).enumerate() {
        let mut buf = [0u8; 16];
        buf[..15].copy_from_slice(chunk);
        let w = u128::from_le_bytes(buf);
        for j in 0..4 {
            let c = ((w >> (30 * j)) & 0x3FFF_FFFF) as u32;
            if c >= Q_MP12 {
                return Err(format!("NON_CANONICAL_MP12_COEFF: {c} >= {Q_MP12}"));
            }
            coeffs[4 * blk + j] = c;
        }
    }
    Ok(PolyMp12(coeffs))
}

pub fn pack_poly_slice_mp12_30(polys: &[PolyMp12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(polys.len() * POLY_MP12_PACKED_BYTES);
    for p in polys {
        pack_poly_mp12_30(p, &mut out);
    }
    out
}

pub fn unpack_poly_vec_mp12_30(bytes: &[u8], expected_polys: usize) -> Result<Vec<PolyMp12>, String> {
    if bytes.len() != expected_polys * POLY_MP12_PACKED_BYTES {
        return Err(format!(
            "INVALID_MP12_PACKED_VEC_LEN: expected {} B ({} polys), got {} B",
            expected_polys * POLY_MP12_PACKED_BYTES,
            expected_polys,
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(expected_polys);
    for chunk in bytes.chunks_exact(POLY_MP12_PACKED_BYTES) {
        out.push(unpack_poly_mp12_30(chunk)?);
    }
    Ok(out)
}

#[inline(always)]
fn compress_8(x: u32) -> u8 {
    ((((x as u64) * (RECIP_Q8_U32 as u64) + (1u64 << 31)) >> 32) & 0xFF) as u8
}

#[inline(always)]
fn decompress_8(y: u8) -> u32 {
    let v = (((y as u64) * (Q_MP12 as u64) + 128) >> 8) as u32;
    let d = v.wrapping_sub(Q_MP12);
    if d < v { d } else { v }
}

/// Register-direct 15-byte (`4 x 30`-bit = `120`-bit) canonical polynomial packer (`2` `u64` stores!).
#[inline(always)]
fn pack_one_poly_30_fast(coeffs: &[u32; MP12_N], dst_960: &mut [u8]) {
    for (quad, dst15) in coeffs.chunks_exact(4).zip(dst_960.chunks_exact_mut(15)) {
        let c0 = quad[0] as u64;
        let c1 = quad[1] as u64;
        let c2 = quad[2] as u64;
        let c3 = quad[3] as u64;
        let w0 = c0 | (c1 << 30) | ((c2 & 0x0F) << 60);
        let w1 = (c1 >> 26) | (c2 << 4) | (c3 << 34);
        dst15[0..8].copy_from_slice(&w0.to_le_bytes());
        dst15[7..15].copy_from_slice(&w1.to_le_bytes());
    }
}

/// Register-direct 15-byte (`4 x 30`-bit = `120`-bit) polynomial unpacker (`2` unaligned `u64` loads!).
#[inline(always)]
fn unpack_one_poly_30_fast(src_960: &[u8], dst: &mut [u32; MP12_N]) {
    for (src15, quad) in src_960.chunks_exact(15).zip(dst.chunks_exact_mut(4)) {
        let lo = u64::from_le_bytes(src15[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(src15[7..15].try_into().unwrap());
        quad[0] = (lo & 0x3FFF_FFFF) as u32;
        quad[1] = ((lo >> 30) & 0x3FFF_FFFF) as u32;
        quad[2] = ((hi >> 4) & 0x3FFF_FFFF) as u32;
        quad[3] = (hi >> 34) as u32;
    }
}

/// Constant-time register-direct 15-byte comparison against `src_960` (checks every single bit of all 15 bytes!).
#[inline(always)]
fn diff_one_poly_30_against_packed(coeffs: &[u32; MP12_N], src_960: &[u8]) -> u64 {
    let mut diff = 0u64;
    for (quad, src15) in coeffs.chunks_exact(4).zip(src_960.chunks_exact(15)) {
        let raw_lo = u64::from_le_bytes(src15[0..8].try_into().unwrap());
        let raw_hi = u64::from_le_bytes(src15[7..15].try_into().unwrap());
        let c0 = quad[0] as u64;
        let c1 = quad[1] as u64;
        let c2 = quad[2] as u64;
        let c3 = quad[3] as u64;
        let exp_lo = c0 | (c1 << 30) | ((c2 & 0x0F) << 60);
        let exp_hi = (c1 >> 26) | (c2 << 4) | (c3 << 34);
        diff |= (raw_lo ^ exp_lo) | (raw_hi ^ exp_hi);
    }
    diff
}

// ============================================================================
// Thread-Safe Cached Public Matrix Expansion (`A_0`, `A_bind`, `A_pad`, `B_ntt`)
// ============================================================================

/// Expanded public matrices derived deterministically from `rho_a`, with `[A_0; A_bind]`
/// verified invertible in `R_Q^{12 x 12}` across all 256 NTT slots (zero kernel!).
pub struct Mp12PublicMatrices {
    pub a0: Box<[[[u32; 256]; VETKD_M0_MP12]; VETKD_K_MP12]>,
    pub a0_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12]>,
    pub a_bind: Box<[[[u32; 256]; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]>,
    pub a_pad: Box<[[[u32; 256]; VETKD_M1_MP12]; VETKD_K_TPK]>,
}

#[inline]
fn sample_uniform_scalar_xof(xof: &mut impl XofReader) -> u32 {
    let mut buf = [0u8; 4];
    loop {
        xof.read(&mut buf);
        let cand = u32::from_le_bytes(buf) & 0x3FFF_FFFF;
        if cand < Q_MP12 {
            return cand;
        }
    }
}

fn sample_uniform_poly_xof(xof: &mut impl XofReader) -> PolyMp12 {
    let mut coeffs = [0u32; MP12_N];
    let mut idx = 0usize;
    let mut buf = [0u8; 256];
    while idx < MP12_N {
        xof.read(&mut buf);
        for chunk in buf.chunks_exact(4) {
            if idx == MP12_N {
                break;
            }
            let cand = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) & 0x3FFF_FFFF;
            if cand < Q_MP12 {
                coeffs[idx] = cand;
                idx += 1;
            }
        }
    }
    PolyMp12(coeffs)
}

fn is_12x12_invertible_mod_mp12(mut m: [[u32; 12]; 12]) -> bool {
    for col in 0..12 {
        let Some(piv) = (col..12).find(|&r| m[r][col] != 0) else {
            return false;
        };
        if piv != col {
            m.swap(piv, col);
        }
        let inv_p = inv_mp12(m[col][col]);
        for c in col..12 {
            m[col][c] = mul_fast_mp12(m[col][c], inv_p);
        }
        for r in (col + 1)..12 {
            let factor = m[r][col];
            if factor != 0 {
                for c in col..12 {
                    let sub = mul_fast_mp12(factor, m[col][c]);
                    m[r][c] = sub_mp12(m[r][c], sub);
                }
            }
        }
    }
    true
}

static VETKD_LRU_CLOCK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

#[inline]
fn next_vetkd_lru_tick() -> u64 {
    VETKD_LRU_CLOCK.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub fn expand_mp12_public_matrices(rho_a: &[u8; 32]) -> Arc<Mp12PublicMatrices> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], (Arc<Mp12PublicMatrices>, AtomicU64)>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    if let Some((found, last_used)) = cache.read().unwrap().get(rho_a) {
        last_used.store(next_vetkd_lru_tick(), Ordering::Relaxed);
        return Arc::clone(found);
    }

    let mut h0 = Shake256::default();
    h0.update(b"QTN-VETKD-MP12-A0-V3|");
    h0.update(rho_a);
    let mut xof0 = h0.finalize_xof();

    let mut a0 = box_array([[0u32; 256]; VETKD_M0_MP12]);
    let mut a0_ntt = box_array([NttPolyMp12::ZERO; VETKD_M0_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M0_MP12 {
            let p = sample_uniform_poly_xof(&mut xof0);
            a0[r][c] = p.0;
            a0_ntt[r][c] = p.ntt();
        }
    }

    // Deterministically find the first `counter` where `[A_0; A_bind]` is invertible in all 256 NTT slots.
    let mut a_bind = box_array([[0u32; 256]; VETKD_M0_MP12]);
    let mut counter = 0u32;
    loop {
        let mut hb = Shake256::default();
        hb.update(b"QTN-VETKD-MP12-ABIND-V3|");
        hb.update(rho_a);
        hb.update(&counter.to_le_bytes());
        let mut xofb = hb.finalize_xof();
        let mut ab_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]> =
            box_array([NttPolyMp12::ZERO; VETKD_M0_MP12]);
        for r in 0..VETKD_BIND_ROWS_MP12 {
            for c in 0..VETKD_M0_MP12 {
                let p = sample_uniform_poly_xof(&mut xofb);
                a_bind[r][c] = p.0;
                ab_ntt[r][c] = p.ntt();
            }
        }
        let all_inv = (0..MP12_N).all(|slot| {
            let mut mat = [[0u32; 12]; 12];
            for r in 0..6 {
                for c in 0..12 {
                    mat[r][c] = a0_ntt[r][c].0[slot];
                    mat[6 + r][c] = ab_ntt[r][c].0[slot];
                }
            }
            is_12x12_invertible_mod_mp12(mat)
        });
        if all_inv {
            break;
        }
        counter = counter.wrapping_add(1);
    }

    let mut hp = Shake256::default();
    hp.update(b"QTN-VETKD-MP12-APAD-V3|");
    hp.update(rho_a);
    let mut xofp = hp.finalize_xof();
    let mut a_pad = box_array([[0u32; 256]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_TPK {
        for c in 0..VETKD_M1_MP12 {
            a_pad[r][c] = sample_uniform_poly_xof(&mut xofp).0;
        }
    }

    let built = Arc::new(Mp12PublicMatrices {
        a0,
        a0_ntt,
        a_bind,
        a_pad,
    });
    let mut w = cache.write().unwrap();
    if w.len() >= 32 && !w.contains_key(rho_a) {
        if let Some(evict_key) = w
            .iter()
            .min_by_key(|(_, (_, tick))| tick.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            w.remove(&evict_key);
        }
    }
    w.insert(*rho_a, (Arc::clone(&built), AtomicU64::new(next_vetkd_lru_tick())));
    built
}

pub(crate) struct CachedMpkNtt {
    rho_a: [u8; 32],
    pub_mats: Arc<Mp12PublicMatrices>,
    b_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12]>,
    /// Contiguous column-major `[A_0 | B]^T * 2^32 mod Q_MP12` centered in `[-Q/2, Q/2]` (`42 x 6`)
    /// for 1-pass signed Montgomery NEON/AVX2 FO-IBE KEM inner products.
    ab_t_mont_centered: Box<[[[i32; MP12_N]; VETKD_K_MP12]; VETKD_SK_POLYS_MP12]>,
}

/// Type-safe pre-validated & NTT-expanded Master Public Key (`VK-08`: validates `172,800 B`
/// `b_packed` digest once at construction, eliminating per-call `172.8 KB` SHA3 hashing on hot paths).
#[derive(Clone)]
pub struct ValidatedVetKdMpk {
    mpk: VetKdIbeMasterPublicKeyV3,
    pub(crate) cached: Arc<CachedMpkNtt>,
}

impl fmt::Debug for ValidatedVetKdMpk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedVetKdMpk")
            .field("mpk_digest", &hex::encode(&*self.mpk.mpk_digest))
            .field("threshold", &self.mpk.threshold)
            .field("num_parties", &self.mpk.num_parties)
            .finish()
    }
}

impl ValidatedVetKdMpk {
    pub fn try_new(mpk: VetKdIbeMasterPublicKeyV3) -> Result<Self, String> {
        let cached = build_or_lookup_verified_mpk_ntt(&mpk)?;
        Ok(Self { mpk, cached })
    }

    #[inline]
    pub fn raw_mpk(&self) -> &VetKdIbeMasterPublicKeyV3 {
        &self.mpk
    }

    #[inline]
    pub fn mpk_digest(&self) -> &[u8; 32] {
        &self.mpk.mpk_digest
    }
}

fn build_or_lookup_verified_mpk_ntt(
    mpk: &VetKdIbeMasterPublicKeyV3,
) -> Result<Arc<CachedMpkNtt>, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static MPK_CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], (Arc<CachedMpkNtt>, AtomicU64)>>> =
        OnceLock::new();
    let cache = MPK_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    if mpk.version != 3 {
        return Err(format!("UNSUPPORTED_VETKD_MPK_VERSION: {}", mpk.version));
    }
    if mpk.b_packed.len() != VETKD_MPK_B_PACKED_BYTES {
        return Err(format!(
            "INVALID_VETKD_MPK_B_LEN: expected {VETKD_MPK_B_PACKED_BYTES}, got {}",
            mpk.b_packed.len()
        ));
    }
    let expected_digest = compute_mpk_digest(&mpk.rho_a, &mpk.b_packed);
    if !ct_eq_bytes(&expected_digest, &*mpk.mpk_digest) {
        return Err("INVALID_VETKD_MPK_DIGEST".into());
    }
    if let Some((found, last_used)) = cache.read().unwrap().get(&*mpk.mpk_digest) {
        if ct_eq_bytes(mpk.rho_a.as_slice(), &found.rho_a) {
            last_used.store(next_vetkd_lru_tick(), Ordering::Relaxed);
            return Ok(Arc::clone(found));
        }
        return Err("INVALID_VETKD_MPK_DIGEST".into());
    }
    let b_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let mut b_ntt = box_array([NttPolyMp12::ZERO; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            b_ntt[r][c] = b_polys[r * VETKD_M1_MP12 + c].ntt();
        }
    }
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let mut ab_t_mont_centered = box_array([[0i32; MP12_N]; VETKD_K_MP12]);
    for col in 0..VETKD_M0_MP12 {
        for row in 0..VETKD_K_MP12 {
            ab_t_mont_centered[col][row] = core::array::from_fn(|s| {
                center_mp12(to_mont_mp12(pub_mats.a0_ntt[row][col].0[s]))
            });
        }
    }
    for col in 0..VETKD_M1_MP12 {
        for row in 0..VETKD_K_MP12 {
            ab_t_mont_centered[VETKD_M0_MP12 + col][row] =
                core::array::from_fn(|s| center_mp12(to_mont_mp12(b_ntt[row][col].0[s])));
        }
    }
    let built = Arc::new(CachedMpkNtt {
        rho_a: *mpk.rho_a,
        pub_mats,
        b_ntt,
        ab_t_mont_centered,
    });
    let mut w = cache.write().unwrap();
    if w.len() >= 32 && !w.contains_key(&*mpk.mpk_digest) {
        if let Some(evict_key) = w
            .iter()
            .min_by_key(|(_, (_, tick))| tick.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            w.remove(&evict_key);
        }
    }
    w.insert(
        *mpk.mpk_digest,
        (Arc::clone(&built), AtomicU64::new(next_vetkd_lru_tick())),
    );
    Ok(built)
}

#[inline]
fn get_cached_mpk_ntt(mpk: &VetKdIbeMasterPublicKeyV3) -> Result<Arc<CachedMpkNtt>, String> {
    build_or_lookup_verified_mpk_ntt(mpk)
}

// ============================================================================
// Exact Deterministic Integer `SampleG` (`MP12` §4.2, `b = 64, ell = 5`, ZERO `f64`)
// ============================================================================

/// Exact integer `Q_MP12 * B_q^{-1}` for the short sparse basis `B_q` of `\Lambda^\perp([1, 64, 64^2, 64^3, 64^4])`.
const BQ_MATRIX: [[i64; 5]; 5] = [
    [64, 0, 0, 0, 1],
    [-1, 64, 0, 0, 0],
    [0, -1, 64, 0, 0],
    [0, 0, -1, 64, -1],
    [0, 0, 0, -1, 64],
];

const Q_TIMES_BQ_INV: [[i64; 5]; 5] = [
    [16_773_120, -1, -64, -4_096, -262_144],
    [262_080, 16_773_120, -1, -64, -4_096],
    [4_095, 262_080, 16_773_120, -1, -64],
    [64, 4_096, 262_144, 16_777_216, 262_143],
    [1, 64, 4_096, 262_144, 16_777_216],
];

/// Q20 (`2^20 = 1,048,576`) fixed-point Cholesky factor `L_G` of `sigma_G^2 I_5 - sigma_0^2 B_q B_q^T`
/// (`sigma_G = 150, sigma_0 = 2.20`).
const LG_Q20: [[i64; 5]; 5] = [
    [54_187_342, 0, 0, 0, 0],
    [6_285_319, 53_821_583, 0, 0, 0],
    [0, 6_328_033, 53_816_578, 0, 0],
    [98_209, -11_469, 6_329_975, 53_766_794, 0],
    [-6_285_319, 734_003, -86_308, 12_690_759, 52_298_768],
];

/// Precomputed integer CDT table (`64` fractional bins x `37` offsets `-18..=18`, zero `f64`!)
/// for 1D discrete Gaussian `D_{Z, sigma_0 = 2.20, mu}`.
struct DGaussCdtTable {
    cdf: [[u64; 37]; 64],
}

fn dgauss_cdt_table() -> &'static DGaussCdtTable {
    static CDT: OnceLock<DGaussCdtTable> = OnceLock::new();
    CDT.get_or_init(|| {
        // Pure-integer Taylor series for `exp(-t)` on `t = (k - f)^2 / (2 * 2.2^2) = (64*k - bin)^2 / (2 * 64^2 * 4.84)`.
        // Exact integer denominator `D = 2 * 4096 * 484 = 3_964_928`, `num = (64*k - bin)^2 * 100`.
        let d_scaled: u128 = 3_964_928;
        let scale: u128 = 1u128 << 60;
        let exp_neg_rat = |num: u128| -> u64 {
            // Write `num / d_scaled = q + r / d_scaled` (`0 <= r < d_scaled`), compute `e^{-q} * e^{-r/d}`.
            // `e^{-1}` in Q60 exact integer: `424_129_010_520_973_421` (`0.36787944117144233 * 2^60`).
            let inv_e_q60: u128 = 424_129_010_520_973_421;
            let q = (num / d_scaled) as u32;
            if q >= 44 {
                return 0;
            }
            let r = num % d_scaled;
            // Alternating Taylor series `sum_{m=0..24} (-r/d)^m / m!` in Q60:
            let mut term = scale;
            let mut acc_pos = scale;
            let mut acc_neg = 0u128;
            for m in 1..=24u128 {
                term = (term * r) / (d_scaled * m);
                if m % 2 == 1 {
                    acc_neg += term;
                } else {
                    acc_pos += term;
                }
            }
            let mut val = acc_pos.saturating_sub(acc_neg);
            for _ in 0..q {
                val = (val * inv_e_q60) >> 60;
            }
            val as u64
        };

        let mut cdf = [[0u64; 37]; 64];
        for bin in 0..64usize {
            let mut weights = [0u128; 37];
            let mut total = 0u128;
            for (idx, k) in (-18..=18i64).enumerate() {
                let diff = (64 * k - bin as i64).unsigned_abs() as u128;
                let num = diff * diff * 100;
                let w = exp_neg_rat(num) as u128;
                weights[idx] = w;
                total += w;
            }
            let mut running = 0u128;
            for idx in 0..37 {
                running += weights[idx];
                cdf[bin][idx] = if idx == 36 {
                    u64::MAX
                } else {
                    (((running << 63) / total) << 1) as u64
                };
            }
        }
        DGaussCdtTable { cdf }
    })
}

/// Precomputed 512-interval (`h = 1/64` over `[0, 8.0]`, tail `< 6e-16`) pure-integer Q63 half-normal
/// CDF table (`VK-11`: replaces `Irwin-Hall-12` and eliminates its `-0.1` excess kurtosis, achieving
/// `< 1.2e-4` excess kurtosis with zero `f64`!).
struct UnitGaussCdtTable {
    half_cdf: [u64; 512],
}

fn unit_gauss_cdt_table() -> &'static UnitGaussCdtTable {
    static UNIT_CDT: OnceLock<UnitGaussCdtTable> = OnceLock::new();
    UNIT_CDT.get_or_init(|| {
        // Midpoint composite Simpson rule (`4` sub-steps per `1/64` bin => `dx = 1/256`) using pure-integer
        // Q52 Taylor series `exp(-x^2 / 2)` (`x = s / 256`, `x^2 / 2 = s^2 / 131_072`, `total_area < 2^62`
        // so `(running << 64) / total_area` fits in `u128` with 126-bit headroom and full 64-bit precision):
        let d_scaled: u128 = 131_072;
        let scale: u128 = 1u128 << 52;
        let inv_e_q52: u128 = 1_656_753_947_347_552;
        let exp_half_sq = |s: u128| -> u128 {
            let num = s * s;
            let q = (num / d_scaled) as u32;
            if q >= 44 {
                return 0;
            }
            let r = num % d_scaled;
            let mut term = scale;
            let mut pos = scale;
            let mut neg = 0u128;
            for m in 1..=26u128 {
                term = (term * r) / (d_scaled * m);
                if m % 2 == 1 {
                    neg += term;
                } else {
                    pos += term;
                }
            }
            let mut val = pos.saturating_sub(neg);
            for _ in 0..q {
                val = (val * inv_e_q52) >> 52;
            }
            val
        };

        let mut bin_area = [0u128; 512];
        let mut total_area = 0u128;
        for bin in 0..512usize {
            let s0 = (4 * bin) as u128;
            // Simpson's rule across 4 sub-intervals `[s0..s0+4]`:
            // `f(s0) + 4 f(s0+1) + 2 f(s0+2) + 4 f(s0+3) + f(s0+4)`
            let a = exp_half_sq(s0)
                + 4 * exp_half_sq(s0 + 1)
                + 2 * exp_half_sq(s0 + 2)
                + 4 * exp_half_sq(s0 + 3)
                + exp_half_sq(s0 + 4);
            bin_area[bin] = a;
            total_area += a;
        }
        assert!(total_area < (1u128 << 63));
        let mut half_cdf = [0u64; 512];
        let mut running = 0u128;
        for bin in 0..512usize {
            running += bin_area[bin];
            half_cdf[bin] = if bin == 511 {
                u64::MAX
            } else {
                ((running << 64) / total_area) as u64
            };
            if bin > 0 {
                assert!(half_cdf[bin] >= half_cdf[bin - 1]);
            }
        }
        UnitGaussCdtTable { half_cdf }
    })
}

/// Samples a Q20 fixed-point zero-mean unit-variance standard normal scalar (`N(0, 1)`, `0` `f64`!)
/// from 12 random bytes via 512-interval pure-integer CDT + sub-bin Q20 linear interpolation (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20_bytes(r_bytes: &[u8; 12]) -> i64 {
    let u = u64::from_le_bytes(r_bytes[0..8].try_into().unwrap());
    let aux = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap());
    let sign_neg = (aux & 1) != 0;
    let table = &unit_gauss_cdt_table().half_cdf;
    let bin = table.partition_point(|&c| c < u).min(511);
    let lo = if bin == 0 { 0u64 } else { table[bin - 1] };
    let hi = table[bin];
    let width = hi.saturating_sub(lo);
    // Each bin spans `1/64` in standard units = `2^{20} / 64 = 16,384` Q20 units:
    let frac_q14 = if width > 0 {
        (((u.saturating_sub(lo) as u128) * 16_384u128) / (width as u128)).min(16_383) as i64
    } else {
        ((aux >> 1) & 0x3FFF) as i64
    };
    let mag_q20 = (bin as i64) * 16_384 + frac_q14;
    if sign_neg {
        -mag_q20
    } else {
        mag_q20
    }
}

/// Samples a Q20 fixed-point standard normal scalar from an [`XofReader`] (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20(xof: &mut impl XofReader) -> i64 {
    let mut r_bytes = [0u8; 12];
    xof.read(&mut r_bytes);
    let out = sample_unit_gauss_cdt_q20_bytes(&r_bytes);
    r_bytes.zeroize();
    out
}

/// Samples a Q20 fixed-point standard normal scalar from a CSPRNG [`Rng`] (`VK-11`).
#[inline]
pub fn sample_unit_gauss_cdt_q20_rng<R: Rng>(rng: &mut R) -> i64 {
    let mut r_bytes = [0u8; 12];
    rng.fill(&mut r_bytes);
    let out = sample_unit_gauss_cdt_q20_bytes(&r_bytes);
    r_bytes.zeroize();
    out
}

#[inline]
fn sample_dgauss_1d_q20(mu_q20: i64, xof: &mut impl XofReader) -> i64 {
    let base_int = mu_q20.div_euclid(1 << 20);
    let frac_q20 = mu_q20.rem_euclid(1 << 20) as u64;
    let bin = ((frac_q20 * 64) >> 20) as usize;
    let mut r_bytes = [0u8; 8];
    xof.read(&mut r_bytes);
    let u = u64::from_le_bytes(r_bytes);
    let row = &dgauss_cdt_table().cdf[bin.min(63)];
    let idx = row.partition_point(|&c| c < u).min(36);
    base_int + (idx as i64 - 18)
}

/// Deterministic pure-integer `MP12` `SampleG` for a single scalar `u ∈ [0, Q_MP12)` (`g^T z ≡ u mod Q_MP12`).
#[inline]
pub fn sample_g_5_integer(u: u32, xof: &mut impl XofReader) -> [i32; VETKD_GADGET_DIGITS] {
    let v: [i64; 5] = core::array::from_fn(|i| ((u >> (6 * i)) & 63) as i64);
    let xi: [i64; 5] = core::array::from_fn(|_| sample_unit_gauss_cdt_q20(xof));

    // `p_q20[i] = sum_{k <= i} LG_Q20[i][k] * xi[k] >> 20`.
    let mut pmv_q20 = [0i64; 5];
    for i in 0..5 {
        let mut s: i128 = 0;
        for k in 0..=i {
            s += (LG_Q20[i][k] as i128) * (xi[k] as i128);
        }
        let p_q20 = (s >> 20) as i64;
        pmv_q20[i] = p_q20 - (v[i] << 20);
    }

    // `mu_q20[i] = sum_k Q_TIMES_BQ_INV[i][k] * pmv_q20[k] / Q_MP12`.
    let q128 = Q_MP12 as i128;
    let mut y = [0i64; 5];
    for i in 0..5 {
        let mut num: i128 = 0;
        for k in 0..5 {
            num += (Q_TIMES_BQ_INV[i][k] as i128) * (pmv_q20[k] as i128);
        }
        let mu_q20 = (num / q128) as i64;
        y[i] = sample_dgauss_1d_q20(mu_q20, xof);
    }

    // `z = v + B_q * y`, guaranteed `g^T z == g^T v + Q * y[4] ≡ u (mod Q_MP12)`!
    let mut z = [0i32; 5];
    for i in 0..5 {
        let mut acc = v[i];
        for k in 0..5 {
            acc += BQ_MATRIX[i][k] * y[k];
        }
        z[i] = acc as i32;
    }
    z
}

/// Deterministic pure-integer `SampleG` over `R_Q^6`: finds `z ∈ R^{30}` (`Cov(z) = sigma_G^2 I_{30}`)
/// satisfying `G z ≡ w_syndrome (mod Q_MP12)`.
pub fn sample_g_syndrome(
    w_syndrome: &[PolyMp12; VETKD_K_MP12],
    seed_g: &[u8; 32],
) -> (Box<[[i32; MP12_N]; VETKD_M1_MP12]>, Box<[[u32; MP12_N]; VETKD_M1_MP12]>) {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-MP12-SAMPLEG-V3|");
    h.update(seed_g);
    for p in w_syndrome {
        for &c in &p.0 {
            h.update(&c.to_le_bytes());
        }
    }
    let mut xof = h.finalize_xof();

    let mut z_signed = box_array([0i32; MP12_N]);
    let mut z_modq = box_array([0u32; MP12_N]);
    for row in 0..VETKD_K_MP12 {
        for coeff_idx in 0..MP12_N {
            let digits = sample_g_5_integer(w_syndrome[row].0[coeff_idx], &mut xof);
            for d in 0..VETKD_GADGET_DIGITS {
                let col = row * VETKD_GADGET_DIGITS + d;
                z_signed[col][coeff_idx] = digits[d];
                z_modq[col][coeff_idx] = signed_to_mp12(digits[d] as i64);
            }
        }
    }
    // Guard against the negligible (`< 2^{-2000}`) event of an identically zero polynomial for AIR sanity.
    for col in 0..VETKD_M1_MP12 {
        if z_modq[col].iter().all(|&c| c == 0) {
            z_signed[col][0] += 64;
            z_modq[col][0] = 64;
            if col + 1 < VETKD_M1_MP12 {
                z_signed[col + 1][0] -= 1;
                z_modq[col + 1][0] = Q_MP12 - 1;
            }
        }
    }
    (z_signed, z_modq)
}

// ============================================================================
// Deterministic Fixed-Point `12 x 12` Schur-Complement Factor `L_R` (ZERO `f64`)
// ============================================================================

/// Exact integer negacyclic polynomial product `a(X) * b(X) mod (X^256 + 1)` over `i128`, shifted right by `shift`.
pub fn ring_mul_fixed_shift(a: &[i64; MP12_N], b: &[i64; MP12_N], shift: u32) -> [i64; MP12_N] {
    let mut acc = [0i128; MP12_N];
    for i in 0..MP12_N {
        let ai = a[i] as i128;
        if ai == 0 {
            continue;
        }
        for j in 0..(MP12_N - i) {
            acc[i + j] += ai * (b[j] as i128);
        }
        for j in (MP12_N - i)..MP12_N {
            acc[i + j - MP12_N] -= ai * (b[j] as i128);
        }
    }
    let half = if shift > 0 { 1i128 << (shift - 1) } else { 0 };
    core::array::from_fn(|i| ((acc[i] + half) >> shift) as i64)
}

#[inline]
pub fn ring_conjugate_i64(a: &[i64; MP12_N]) -> [i64; MP12_N] {
    let mut out = [0i64; MP12_N];
    out[0] = a[0];
    for k in 1..MP12_N {
        out[k] = -a[MP12_N - k];
    }
    out
}

/// Integer square root `floor(sqrt(n))` (`0` `f64`!).
#[inline]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut x = 1u128 << ((128 - n.leading_zeros()).div_ceil(2));
    loop {
        let nx = (x + n / x) >> 1;
        if nx >= x {
            return x;
        }
        x = nx;
    }
}

/// Effective `SampleG` variance `sigma_{G,eff}^2 = sample_g_draws * sigma_G^2` (`1` draw for single-party
/// mathematical self-test, `2 * threshold` draws for `t`-party distributed secret `SampleG`; `VK-01`).
#[inline]
pub const fn effective_sample_g_var_for_draws(sample_g_draws: usize) -> u128 {
    let d = if sample_g_draws == 0 { 1 } else { sample_g_draws as u128 };
    d * (VETKD_SIGMA_G as u128) * (VETKD_SIGMA_G as u128)
}

/// Computes the `12 x 12` Q20 fixed-point Hermitian square-root factor `L_R` for `sample_g_draws`
/// independent `SampleG_{150}` draws (`1` for standalone, `2 * threshold` for `t`-party distributed `SampleG`)
/// via the 8-term power-of-2 binomial series for `(I - E)^{1/2}` (`VK-01`, `VK-11`).
pub fn compute_schur_factor_lr_q20_for_draws(
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    sample_g_draws: usize,
) -> Box<[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> {
    let sg_sq: u128 = effective_sample_g_var_for_draws(sample_g_draws);
    let spre_sq: u128 = (VETKD_SIGMA_PRE as u128) * (VETKD_SIGMA_PRE as u128);
    let num: u128 = sg_sq << 30;
    let den: u128 = spre_sq - sg_sq;
    let gamma_q30 = ((num + den / 2) / den) as i64;

    // 1. Compute `G_mat = R * R^* ∈ R^{12 x 12}` (exact small integers) and scale to `E_q24 = gamma * R R^*` in Q24!
    let mut r_i64: Box<[[[i64; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; VETKD_M1_MP12]);
    let mut r_conj: Box<[[[i64; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; VETKD_M1_MP12]);
    for i in 0..VETKD_M0_MP12 {
        for col in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                r_i64[i][col][m] = r_signed[i][col][m] as i64;
            }
            r_conj[i][col] = ring_conjugate_i64(&r_i64[i][col]);
        }
    }

    let mut e_q24: Box<[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; VETKD_M0_MP12]);
    for i in 0..VETKD_M0_MP12 {
        for j in 0..VETKD_M0_MP12 {
            let mut sum = [0i64; MP12_N];
            for col in 0..VETKD_M1_MP12 {
                let prod = ring_mul_fixed_shift(&r_i64[i][col], &r_conj[j][col], 0);
                for m in 0..MP12_N {
                    sum[m] += prod[m];
                }
            }
            for m in 0..MP12_N {
                e_q24[i][j][m] = ((sum[m] as i128 * gamma_q30 as i128 + 32) >> 6) as i64;
            }
        }
    }
    for row in r_i64.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    for row in r_conj.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }

    // Exact dyadic binomial coefficients `(num, shift)` for `sqrt(1 - E) = I - sum_{d=1..16} (num_d / 2^{shift_d}) E^d`:
    const BINOM_COEFFS: [(i64, u32); 16] = [
        (1, 1),
        (1, 3),
        (1, 4),
        (5, 7),
        (7, 8),
        (21, 10),
        (33, 11),
        (429, 15),
        (715, 16),
        (2431, 18),
        (4199, 19),
        (29393, 22),
        (52003, 23),
        (185725, 25),
        (334305, 26),
        (9694845, 31),
    ];

    // Accumulate `S_q24 = I - sum_{d=1..8} c_d E^d` in Q24:
    let mut s_q24: Box<[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> =
        box_array([[0i64; MP12_N]; VETKD_M0_MP12]);
    for i in 0..VETKD_M0_MP12 {
        s_q24[i][i][0] = 1i64 << 24;
    }

    let mut cur_pow = e_q24.clone();
    for (deg_idx, &(c_num, c_sh)) in BINOM_COEFFS.iter().enumerate() {
        let half = 1i128 << (c_sh - 1);
        for i in 0..VETKD_M0_MP12 {
            for j in 0..VETKD_M0_MP12 {
                for m in 0..MP12_N {
                    let term = ((cur_pow[i][j][m] as i128 * c_num as i128 + half) >> c_sh) as i64;
                    s_q24[i][j][m] -= term;
                }
            }
        }
        if deg_idx + 1 < BINOM_COEFFS.len() {
            let mut next_pow: Box<[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> =
                box_array([[0i64; MP12_N]; VETKD_M0_MP12]);
            for i in 0..VETKD_M0_MP12 {
                for j in 0..VETKD_M0_MP12 {
                    let mut sum = [0i64; MP12_N];
                    for k in 0..VETKD_M0_MP12 {
                        let p = ring_mul_fixed_shift(&cur_pow[i][k], &e_q24[k][j], 24);
                        for m in 0..MP12_N {
                            sum[m] += p[m];
                        }
                    }
                    next_pow[i][j] = sum;
                }
            }
            cur_pow = next_pow;
        }
    }

    // Scale by `sigma_pre` (`50,000`) and shift Q24 -> Q20 (`>> 4`):
    let mut lr_q20 = box_array([[0i64; MP12_N]; VETKD_M0_MP12]);
    for i in 0..VETKD_M0_MP12 {
        for j in 0..VETKD_M0_MP12 {
            for m in 0..MP12_N {
                lr_q20[i][j][m] =
                    ((s_q24[i][j][m] as i128 * VETKD_SIGMA_PRE as i128 + 8) >> 4) as i64;
            }
        }
    }
    lr_q20
}

#[inline]
pub fn compute_schur_factor_lr_q20(
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
) -> Box<[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> {
    compute_schur_factor_lr_q20_for_draws(r_signed, 1)
}

/// Samples a signed Q20 fixed-point CDT-Gaussian Schur perturbation `(p_0 ∈ R^{12}, p_1 ∈ R^{30})`
/// calibrated for `sample_g_draws` independent `SampleG_{150}` draws so `Cov(p + [R; I] z) = sigma_pre^2 I_{42}`
/// with zero `f64` and `< 1.2e-4` excess kurtosis (`VK-01`, `VK-11`).
pub fn sample_schur_perturbation_signed_for_draws(
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
    seed_p: &[u8; 32],
    sample_g_draws: usize,
) -> (
    Box<[[i32; MP12_N]; VETKD_M0_MP12]>,
    Box<[[i32; MP12_N]; VETKD_M1_MP12]>,
) {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-MP12-PERTURB-V4|");
    h.update(seed_p);
    h.update(&(sample_g_draws as u64).to_le_bytes());
    let mut xof = h.finalize_xof();

    let sg_sq: u128 = effective_sample_g_var_for_draws(sample_g_draws);
    let spre_sq: u128 = (VETKD_SIGMA_PRE as u128) * (VETKD_SIGMA_PRE as u128);
    let diff_sq: u128 = spre_sq - sg_sq;
    let sigma_p1_q20: i128 = isqrt_u128(diff_sq << 40) as i128;
    let alpha_q30: i128 = (((sg_sq << 30) + diff_sq / 2) / diff_sq) as i128;

    let mut p1_signed = box_array([0i32; MP12_N]);
    let mut p1_i64: Box<[[i64; MP12_N]; VETKD_M1_MP12]> = box_array([0i64; MP12_N]);
    for col in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            let xi_q20 = sample_unit_gauss_cdt_q20(&mut xof) as i128;
            let val = ((xi_q20 * sigma_p1_q20 + (1i128 << 39)) >> 40) as i32;
            p1_signed[col][m] = val;
            p1_i64[col][m] = val as i64;
        }
    }

    let mut xi0_q20: Box<[[i64; MP12_N]; VETKD_M0_MP12]> = box_array([0i64; MP12_N]);
    for row in 0..VETKD_M0_MP12 {
        for m in 0..MP12_N {
            xi0_q20[row][m] = sample_unit_gauss_cdt_q20(&mut xof);
        }
    }

    let mut p0_signed = box_array([0i32; MP12_N]);
    for row in 0..VETKD_M0_MP12 {
        let mut rp1 = [0i64; MP12_N];
        for col in 0..VETKD_M1_MP12 {
            let r_poly: [i64; MP12_N] = core::array::from_fn(|m| r_signed[row][col][m] as i64);
            let prod = ring_mul_fixed_shift(&r_poly, &p1_i64[col], 0);
            for m in 0..MP12_N {
                rp1[m] += prod[m];
            }
        }
        let mut lr_xi_q20 = [0i64; MP12_N];
        for k in 0..VETKD_M0_MP12 {
            let prod_q20 = ring_mul_fixed_shift(&lr_q20[row][k], &xi0_q20[k], 20);
            for m in 0..MP12_N {
                lr_xi_q20[m] += prod_q20[m];
            }
        }
        for m in 0..MP12_N {
            let neg_alpha_rp1_q20 = -((rp1[m] as i128 * alpha_q30) >> 10);
            let total_q20 = neg_alpha_rp1_q20 + (lr_xi_q20[m] as i128);
            p0_signed[row][m] = ((total_q20 + (1i128 << 19)) >> 20) as i32;
        }
    }

    for p in p1_i64.iter_mut() {
        p.zeroize();
    }
    for p in xi0_q20.iter_mut() {
        p.zeroize();
    }
    (p0_signed, p1_signed)
}

#[inline]
pub fn sample_schur_perturbation_signed(
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
    seed_p: &[u8; 32],
) -> (
    Box<[[i32; MP12_N]; VETKD_M0_MP12]>,
    Box<[[i32; MP12_N]; VETKD_M1_MP12]>,
) {
    sample_schur_perturbation_signed_for_draws(r_signed, lr_q20, seed_p, 1)
}

// ============================================================================
// Wire Data Structures (`VetKdIbeMasterPublicKeyV3`, `VetKdIdentityScope`, `VetKdIbeCiphertextV3`)
// ============================================================================

pub fn compute_mpk_digest(rho_a: &[u8; 32], b_packed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MPK-V3|");
    h.update(rho_a);
    h.update((b_packed.len() as u64).to_be_bytes());
    h.update(b_packed);
    h.finalize()
}

/// Global immutable Module-MP12 `PQ-vetKD` Master Public Key (`MPK = (rho_A, B)`),
/// preserved bit-for-bit across unlimited committee rotations (`QTN-REFACTOR-VETKD-V3` §6).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdIbeMasterPublicKeyV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 3)]
    pub b_packed: ByteBuf,
    #[cbor(key = 4)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub threshold: usize,
    #[cbor(key = 6)]
    pub num_parties: usize,
    #[cbor(key = 7)]
    pub dealer_count: usize,
}

pub type PqVetKdMasterPublicKey = VetKdIbeMasterPublicKeyV3;

impl VetKdIbeMasterPublicKeyV3 {
    /// Bind quorum metadata to a proven epoch without changing the identity of
    /// the public encryption key. Genesis parameters still describe old receipts.
    pub fn for_epoch(
        &self,
        state: &crate::committee::CommitteeEpochState,
    ) -> Result<std::borrow::Cow<'_, Self>, String> {
        let n = state.members.len();
        if state.key_slot != crate::committee::ThresholdKeySlot::VetKd
            || !(2..=n.min(MAX_VETKD_THRESHOLD)).contains(&state.threshold)
        {
            return Err("invalid vetKD committee".into());
        }
        if (self.threshold, self.num_parties) == (state.threshold, n) {
            return Ok(std::borrow::Cow::Borrowed(self));
        }
        let mut current = self.clone();
        current.threshold = state.threshold;
        current.num_parties = n;
        Ok(std::borrow::Cow::Owned(current))
    }

    /// Validates `version == 3`, `b_packed` length & canonical `Q_MP12` limbs, and `mpk_digest`
    /// identically on both cold and warm cache paths (`V11`).
    pub fn validate(&self) -> Result<(), String> {
        get_cached_mpk_ntt(self).map(|_| ())
    }
}

/// Default sub-identity for public `TimeLockUnixSec` UTC timelock pulses (`"public"`).
pub const DEFAULT_PUBLIC_TIMELOCK_IDENTITY: &str = "public";
/// Default sub-identity for periodic L1->L2 `StrongBeacon` rounds (`"seed"`).
pub const DEFAULT_STRONG_BEACON_IDENTITY: &str = "seed";

/// Canonicalizes `sub_identity` identically across HTTP and signed on-chain `DeriveVetKdIdentityKey`
/// paths (`V11`): empty `TimeLockUnixSec` sub-identities normalize to `"public"` BEFORE hashing/queuing.
pub fn normalize_vetkd_sub_identity<'a>(
    scope: &VetKdIdentityScope,
    sub_identity: &'a str,
) -> &'a str {
    if matches!(scope, VetKdIdentityScope::TimeLockUnixSec { .. }) && sub_identity.is_empty() {
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY
    } else {
        sub_identity
    }
}
/// Exact packed byte length of a 22-bit offset-binary signed `sk_id ∈ R^{42}` (`42 * 256 * 22 / 8 = 29,568 B`).
pub const VETKD_PACKED_SK_22BIT_BYTES: usize = (VETKD_SK_POLYS_MP12 * MP12_N * 22) / 8;

/// Hierarchical identity namespace enforced on-chain before key extraction (`QTN-REFACTOR-VETKD-V3` §6).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum VetKdIdentityScope {
    /// Account-private namespace: only `owner` may authorize extraction; anyone may encrypt offline.
    AccountPrivate {
        #[cbor(key = 1)]
        owner: AccountId,
    },
    /// Domain / application namespace: requires active dACME or on-chain `IdentityRegistry` control.
    VerifiedDomain {
        #[cbor(key = 2)]
        identity_uri: String,
    },
    /// Block-height time-lock namespace: permissionlessly extractable once `chain.height >= unlock_height`.
    TimeLock {
        #[cbor(key = 3)]
        unlock_height: u64,
    },
    /// Wall-clock UTC second time-lock namespace: permissionlessly extractable once finalized
    /// `block.timestamp_unix_ms >= unlock_unix_secs * 1000`.
    TimeLockUnixSec {
        #[cbor(key = 4)]
        unlock_unix_secs: u64,
    },
    /// Protocol-reserved periodic `StrongBeacon` round namespace (`BeaconRound { round }`).
    /// Never directly extractable by user `DeriveVetKdIdentityKey` / `/pki/vetkd/derive` requests;
    /// triggered exclusively by L1 consensus once `height >= round * beacon_window_blocks`.
    BeaconRound {
        #[cbor(key = 5)]
        round: u64,
    },
}

impl VetKdIdentityScope {
    fn unscoped_tag_string(&self) -> String {
        match self {
            Self::AccountPrivate { owner } => format!("self:{owner}"),
            Self::VerifiedDomain { identity_uri } => format!("dacme:{identity_uri}"),
            Self::TimeLock { unlock_height } => format!("timelock:{unlock_height}"),
            Self::TimeLockUnixSec { unlock_unix_secs } => {
                format!("timelock-utc:{unlock_unix_secs}")
            }
            Self::BeaconRound { round } => format!("beacon-round:{round}"),
        }
    }

    /// Returns the chain-bound canonical derivation scope string `"chain:<chain_id>|<scope>"`,
    /// guaranteeing cryptographic namespace isolation when two chains share an `MPK` (`V10`).
    pub fn canonical_scope_for_chain(&self, chain_id: &str) -> String {
        format!("chain:{chain_id}|{}", self.unscoped_tag_string())
    }

    /// Returns the canonical scope string bound to [`crate::chain_kernel::DEFAULT_CHAIN_ID`].
    pub fn canonical_scope_string(&self) -> String {
        self.canonical_scope_for_chain(crate::chain_kernel::DEFAULT_CHAIN_ID)
    }

    /// Canonical input for both offline encryption and on-chain extraction.
    pub fn extraction_input<'a>(
        &self,
        chain_id: &str,
        suffix: &'a str,
    ) -> Result<(String, &'a str), String> {
        let identity = normalize_vetkd_sub_identity(self, suffix);
        crate::chain_kernel::validate_vetkd_identity_suffix(identity)?;
        Ok((
            vetkd_bind_chain_scope(chain_id, &self.unscoped_tag_string())?,
            identity,
        ))
    }

    pub fn scope_digest_for_chain(&self, chain_id: &str) -> [u8; 32] {
        let s = self.canonical_scope_for_chain(chain_id);
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SCOPE-V3|");
        h.update((s.len() as u32).to_be_bytes());
        h.update(s.as_bytes());
        h.finalize()
    }

    pub fn scope_digest(&self) -> [u8; 32] {
        self.scope_digest_for_chain(crate::chain_kernel::DEFAULT_CHAIN_ID)
    }
}

/// Binds an arbitrary application scope string to `chain_id` (`"chain:<chain_id>|<scope>"`),
/// rejecting scopes already bound to a different `chain_id` (`V10`).
pub fn vetkd_bind_chain_scope(chain_id: &str, scope: &str) -> Result<String, String> {
    if chain_id.is_empty() || chain_id.contains('|') {
        return Err("INVALID_VETKD_CHAIN_ID".into());
    }
    if let Some(rest) = scope.strip_prefix("chain:") {
        let Some((embedded_chain, _)) = rest.split_once('|') else {
            return Err("MALFORMED_VETKD_CHAIN_SCOPE_PREFIX".into());
        };
        if embedded_chain != chain_id {
            return Err(format!(
                "VETKD_CHAIN_ID_MISMATCH: scope bound to '{embedded_chain}', active chain is '{chain_id}'"
            ));
        }
        Ok(scope.to_string())
    } else {
        Ok(format!("chain:{chain_id}|{scope}"))
    }
}

/// Verifies that `scope` (if explicitly prefixed with `"chain:<id>|"`) matches `expected_chain_id` (`V10`).
pub fn vetkd_verify_scope_chain(expected_chain_id: &str, scope: &str) -> Result<(), String> {
    if let Some(rest) = scope.strip_prefix("chain:") {
        let Some((embedded_chain, _)) = rest.split_once('|') else {
            return Err("MALFORMED_VETKD_CHAIN_SCOPE_PREFIX".into());
        };
        if embedded_chain != expected_chain_id {
            return Err(format!(
                "VETKD_CHAIN_ID_MISMATCH: scope bound to '{embedded_chain}', active chain is '{expected_chain_id}'"
            ));
        }
    }
    Ok(())
}

/// Client-side cached offline identity private key `sk_id ∈ R^{42}` (`ZeroizeOnDrop`),
/// pre-transformed into centered Montgomery 256-point NTT form (`~48 KiB`, `<= 35 µs` decrypt).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VetKdDerivedIdentityKeyV3 {
    pub mpk_digest: [u8; 32],
    pub scope_digest: [u8; 32],
    pub canister_scope: String,
    pub sub_identity: Vec<u8>,
    pub(crate) sk_ntt_mont_centered: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>,
    pub(crate) u_id_mont_centered: [[i32; MP12_N]; VETKD_K_MP12],
    pub fo_reject_seed: [u8; 32],
    #[zeroize(skip)]
    pub(crate) cached_mpk: Arc<CachedMpkNtt>,
}

/// Compact offline Fujisaki-Okamoto IND-CCA2 Module-LWE ciphertext (`0` STARK, `~37.9 KB`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdIbeCiphertextV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub canister_scope: String,
    #[cbor(key = 3)]
    pub identity: String,
    #[cbor(key = 4)]
    pub kem_packed: ByteBuf,
    #[cbor(key = 5)]
    pub encrypted_payload: ByteBuf,
    #[cbor(key = 6)]
    pub aead_tag: ByteArray<16>,
}

pub type PqVetKdCiphertext = VetKdIbeCiphertextV3;

impl VetKdIbeCiphertextV3 {
    pub fn compact_wire_bytes(&self) -> usize {
        self.kem_packed.len() + self.encrypted_payload.len() + 16
    }

    pub fn validate_structure(
        &self,
        enforced_scope: &str,
        enforced_identity: &str,
    ) -> Result<(), String> {
        if self.version != VETKD_IBE_CT_VERSION {
            return Err(format!("INVALID_VETKD_CT_VERSION: {}", self.version));
        }
        if self.canister_scope != enforced_scope || self.identity != enforced_identity {
            return Err(
                "VETKD_SCOPE_MISMATCH: ciphertext scope/identity does not match kernel mandate"
                    .into(),
            );
        }
        if self.kem_packed.len() != VETKD_CT_KEM_PACKED_BYTES {
            return Err(format!(
                "INVALID_VETKD_CT_KEM_LEN: expected {VETKD_CT_KEM_PACKED_BYTES}, got {}",
                self.kem_packed.len()
            ));
        }
        Ok(())
    }
}

/// Ephemeral Ring-LWE (`Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8`, `179.1`-bit quantum Core-SVP) transport public key.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqTransportPublicKey {
    #[cbor(key = 1)]
    pub rho_tpk: ByteArray<32>,
    #[cbor(key = 2)]
    pub b_tpk_packed: ByteBuf,
}

impl PqTransportPublicKey {
    pub fn validate(&self) -> Result<(), String> {
        unpack_poly_vec_mp12_30(&self.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK).map(|_| ())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqTransportSecretKey {
    pub s_blocks: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_TPK_BLOCKS]>,
}

impl PqTransportSecretKey {
    /// Serializes this transport secret key into canonical RFC 8949 CBOR (`0600` local CLI keyfile).
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        #[derive(Cbor)]
        struct TskWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            trits: ByteBuf,
        }
        impl Drop for TskWire {
            fn drop(&mut self) {
                self.trits.as_mut().zeroize();
            }
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(VETKD_TPK_BLOCKS * VETKD_K_TPK * MP12_N));
        for blk in 0..VETKD_TPK_BLOCKS {
            for k in 0..VETKD_K_TPK {
                for m in 0..MP12_N {
                    let t = self.s_blocks[blk][k][m];
                    if !(-1..=1).contains(&t) {
                        return Err("TSK_TRIT_OUT_OF_RANGE".into());
                    }
                    raw.push((t + 1) as u8);
                }
            }
        }
        let wire = TskWire {
            version: 3,
            trits: ByteBuf::from(core::mem::take(&mut *raw)),
        };
        cbor2::to_canonical_vec(&wire).map_err(|e| format!("ENCODE_TSK_CBOR_FAILED: {e}"))
    }

    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self, String> {
        #[derive(Cbor)]
        struct TskWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            trits: ByteBuf,
        }
        impl Drop for TskWire {
            fn drop(&mut self) {
                self.trits.as_mut().zeroize();
            }
        }
        let w: TskWire =
            cbor2::from_slice(bytes).map_err(|e| format!("DECODE_TSK_CBOR_FAILED: {e}"))?;
        if w.version != 3 || w.trits.len() != VETKD_TPK_BLOCKS * VETKD_K_TPK * MP12_N {
            return Err("INVALID_TSK_CBOR_ENVELOPE".into());
        }
        let mut s_blocks: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_TPK_BLOCKS]> =
            box_array([[0i8; MP12_N]; VETKD_K_TPK]);
        let mut idx = 0usize;
        for blk in 0..VETKD_TPK_BLOCKS {
            for k in 0..VETKD_K_TPK {
                for m in 0..MP12_N {
                    let u = w.trits[idx];
                    idx += 1;
                    if u > 2 {
                        s_blocks.zeroize();
                        return Err("INVALID_TSK_TRIT_VALUE".into());
                    }
                    s_blocks[blk][k][m] = (u as i8) - 1;
                }
            }
        }
        Ok(Self { s_blocks })
    }
}

/// One replica's encrypted linear key-extraction share `(U_i ∈ R_Q^8, V_i ∈ R_Q^{84})` (`960 B`/poly `ByteBuf`),
/// optionally carrying its pre-settlement Plonky3 `VetKdExtractShareAir` STARK proof & anchor slot opening (`V06`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReplicaEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub u_packed: ByteBuf,
    #[cbor(key = 4)]
    pub v_packed: ByteBuf,
    /// Raw `ML-DSA-65` signature bytes produced by the P2P replica daemon (zero hex inflation!).
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_empty_bytebuf")]
    pub replica_sig: ByteBuf,
    /// Physical one-time perturbation `slot_id` consumed for this share (`V01`).
    #[cbor(key = 6)]
    #[serde(default)]
    pub slot_id: u64,
    /// Optional authenticated anchor slot opening for pre-settlement STARK verification (`V06`).
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_opening: Option<VetKdAnchorSlotOpeningV3>,
    #[cbor(key = 8)]
    #[serde(default)]
    pub session_aux_commitment: ByteArray<32>,
    #[cbor(key = 9)]
    #[serde(default)]
    pub quotient_commitment: ByteArray<32>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_empty_bytebuf")]
    pub stark_proof: ByteBuf,
}

impl ReplicaEncryptedVetKdShare {
    pub fn validate_ciphertext(&self) -> Result<(), String> {
        unpack_poly_vec_mp12_30(&self.u_packed, VETKD_K_TPK)?;
        unpack_poly_vec_mp12_30(&self.v_packed, VETKD_TPK_COLS)?;
        Ok(())
    }

    pub fn signing_bytes(&self, enforced_scope: &str, enforced_identity: &str) -> Vec<u8> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SHARE-SIG-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.session_id.to_be_bytes());
        h.update(self.slot_id.to_be_bytes());
        h.update((enforced_scope.len() as u32).to_be_bytes());
        h.update(enforced_scope.as_bytes());
        h.update((enforced_identity.len() as u32).to_be_bytes());
        h.update(enforced_identity.as_bytes());
        h.update((self.u_packed.len() as u64).to_be_bytes());
        h.update(&self.u_packed);
        h.update((self.v_packed.len() as u64).to_be_bytes());
        h.update(&self.v_packed);
        if !self.stark_proof.is_empty() {
            h.update(&*self.session_aux_commitment);
            h.update(&*self.quotient_commitment);
            h.update((self.stark_proof.len() as u64).to_be_bytes());
            h.update(&self.stark_proof);
        }
        h.finalize().to_vec()
    }
}

/// Homomorphically summed encrypted identity key share `(U_sum ∈ R_Q^8, V_sum ∈ R_Q^{84})` (`88,320 B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AggregatedEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub u_sum_packed: ByteBuf,
    #[cbor(key = 2)]
    pub v_sum_packed: ByteBuf,
    /// Number of shares summed into `(u_sum_packed, v_sum_packed)` (`1` for a single contribution, `t` for an aggregate).
    #[cbor(key = 3)]
    pub share_count: u32,
}

impl AggregatedEncryptedVetKdShare {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=(MAX_VETKD_THRESHOLD as u32)).contains(&self.share_count) {
            return Err(format!(
                "INVALID_VETKD_SHARE_COUNT: {} outside 1..={MAX_VETKD_THRESHOLD}",
                self.share_count
            ));
        }
        unpack_poly_vec_mp12_30(&self.u_sum_packed, VETKD_K_TPK)?;
        unpack_poly_vec_mp12_30(&self.v_sum_packed, VETKD_TPK_COLS)?;
        Ok(())
    }

    pub fn validate_for_threshold(&self, expected_threshold: usize) -> Result<(), String> {
        self.validate()?;
        if !(2..=MAX_VETKD_THRESHOLD).contains(&expected_threshold)
            || self.share_count as usize != expected_threshold
        {
            return Err(format!(
                "VETKD_AGGREGATE_QUORUM_MISMATCH: share_count={} != expected_threshold={expected_threshold}",
                self.share_count
            ));
        }
        Ok(())
    }

    pub fn compact_wire_bytes(&self) -> usize {
        self.u_sum_packed.len() + self.v_sum_packed.len()
    }
}

/// Compact `O(log N_slots)` single-slot anchor opening bound to on-chain `share_commitments[&node_id]`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdAnchorSlotOpeningV3 {
    #[cbor(key = 1)]
    pub yr_packed: ByteBuf,
    #[cbor(key = 2)]
    pub zr_packed: ByteBuf,
    #[cbor(key = 3)]
    pub epoch_pad_commitment: ByteArray<32>,
    #[cbor(key = 4)]
    pub slot_id: u64,
    #[cbor(key = 5)]
    pub perturb_commitment: ByteArray<32>,
    #[cbor(key = 6)]
    pub v_off_packed: ByteBuf,
    #[cbor(key = 7)]
    pub slot_merkle_siblings: Vec<ByteArray<32>>,
    #[cbor(key = 8)]
    pub slot_index: u32,
    #[cbor(key = 9)]
    pub total_slots: u32,
    #[cbor(key = 10)]
    pub slots_root: ByteArray<32>,
}

fn encode_anchor_slot_leaf(slot_id: u64, perturb_com: &[u8; 32], v_off: &[u8]) -> Vec<u8> {
    let mut leaf = Vec::with_capacity(8 + 32 + 4 + v_off.len());
    leaf.extend_from_slice(&slot_id.to_be_bytes());
    leaf.extend_from_slice(perturb_com);
    leaf.extend_from_slice(&(v_off.len() as u32).to_be_bytes());
    leaf.extend_from_slice(v_off);
    leaf
}

fn finalize_anchor_commitment_from_slots_root(
    epoch: u64,
    node_id: NodeId,
    yr_packed: &[u8],
    zr_packed: &[u8],
    epoch_pad_commitment: &[u8; 32],
    slots_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-ANCHOR-V3|");
    h.update(epoch.to_be_bytes());
    h.update(node_id.to_be_bytes());
    h.update((yr_packed.len() as u64).to_be_bytes());
    h.update(yr_packed);
    h.update((zr_packed.len() as u64).to_be_bytes());
    h.update(zr_packed);
    h.update(epoch_pad_commitment);
    h.update(slots_root);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-ANCHOR-POSEIDON2-V3---", &raw)
}

impl VetKdAnchorSlotOpeningV3 {
    pub fn verify_against_commitment(
        &self,
        epoch: u64,
        node_id: NodeId,
        expected_commitment: &[u8; 32],
        expected_slot_id: u64,
    ) -> Result<(), String> {
        if self.slot_id != expected_slot_id {
            return Err("VETKD_ANCHOR_SLOT_ID_MISMATCH".into());
        }
        if self.yr_packed.len() != VETKD_MPK_B_PACKED_BYTES
            || self.zr_packed.len() != VETKD_MPK_B_PACKED_BYTES
            || self.v_off_packed.len() != VETKD_K_MP12 * POLY_MP12_PACKED_BYTES
            || self.total_slots == 0
            || self.slot_index >= self.total_slots
        {
            return Err("VETKD_ANCHOR_OPENING_DIM_INVALID".into());
        }
        let leaf = encode_anchor_slot_leaf(
            self.slot_id,
            &self.perturb_commitment,
            &self.v_off_packed,
        );
        Tree::verify(
            "VetKdAnchorSlots",
            self.slots_root,
            self.slot_index as usize,
            self.total_slots as usize,
            &leaf,
            &self.slot_merkle_siblings,
        )?;
        let actual = finalize_anchor_commitment_from_slots_root(
            epoch,
            node_id,
            &self.yr_packed,
            &self.zr_packed,
            &self.epoch_pad_commitment,
            &self.slots_root,
        );
        if !ct_eq_bytes(&actual, expected_commitment) {
            return Err("VETKD_ANCHOR_COMMITMENT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Public epoch anchor `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)}, P_vetkd_i^{(slot)}, v_off)` for one replica.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMemberPublicAnchorV3 {
    #[cbor(key = 1)]
    pub yr_packed: ByteBuf,
    #[cbor(key = 2)]
    pub zr_packed: ByteBuf,
    #[cbor(key = 3)]
    pub epoch_pad_commitment: ByteArray<32>,
    #[cbor(key = 4)]
    pub perturb_commitments: BTreeMap<u64, ByteArray<32>>,
    #[cbor(key = 5)]
    pub pool_v_off_packed: BTreeMap<u64, ByteBuf>,
}

impl VetKdMemberPublicAnchorV3 {
    fn build_slots_tree(&self) -> Result<(Vec<u64>, Tree), String> {
        if self.perturb_commitments.is_empty()
            || !self
                .perturb_commitments
                .keys()
                .eq(self.pool_v_off_packed.keys())
        {
            return Err("VETKD_ANCHOR_SLOTS_MISMATCH".into());
        }
        let mut ids = Vec::with_capacity(self.perturb_commitments.len());
        let mut leaves = Vec::with_capacity(self.perturb_commitments.len());
        for (&slot_id, com) in &self.perturb_commitments {
            let v_off = &self.pool_v_off_packed[&slot_id];
            ids.push(slot_id);
            leaves.push(encode_anchor_slot_leaf(slot_id, com, v_off));
        }
        let tree = Tree::new("VetKdAnchorSlots", &leaves)?;
        Ok((ids, tree))
    }

    pub fn anchor_commitment(&self, epoch: u64, node_id: NodeId) -> Result<[u8; 32], String> {
        let (_, tree) = self.build_slots_tree()?;
        Ok(finalize_anchor_commitment_from_slots_root(
            epoch,
            node_id,
            &self.yr_packed,
            &self.zr_packed,
            &self.epoch_pad_commitment,
            &tree.root(),
        ))
    }

    pub fn open_slot(&self, slot_id: u64) -> Result<VetKdAnchorSlotOpeningV3, String> {
        let (ids, tree) = self.build_slots_tree()?;
        let pos = ids
            .binary_search(&slot_id)
            .map_err(|_| format!("VETKD_UNKNOWN_PERTURB_SLOT: {slot_id}"))?;
        Ok(VetKdAnchorSlotOpeningV3 {
            yr_packed: self.yr_packed.clone(),
            zr_packed: self.zr_packed.clone(),
            epoch_pad_commitment: self.epoch_pad_commitment,
            slot_id,
            perturb_commitment: self.perturb_commitments[&slot_id],
            v_off_packed: self.pool_v_off_packed[&slot_id].clone(),
            slot_merkle_siblings: tree.path(pos)?,
            slot_index: pos as u32,
            total_slots: ids.len() as u32,
            slots_root: tree.root(),
        })
    }
}

/// One pre-staged offline perturbation slot held inside a replica's local vault (`ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Mp12ReplicaPerturbationSlot {
    pub slot_id: u64,
    pub perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]>,
    pub b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]>,
    pub v_off_share_packed: Vec<u8>,
    pub salt_perturb: [u8; 32],
    pub perturbation_commitment: [u8; 32],
    pub v_off_packed: Vec<u8>,
}

/// Runtime disk-spill & single-use slot-consumption state (`VK-01`, `VK-03`).
#[derive(Clone, Default)]
pub struct ReplicaSlotRuntime {
    pub spill_dir: Option<std::path::PathBuf>,
    pub spilled_slots: BTreeMap<u64, std::path::PathBuf>,
    pub loaded_spill_cache: BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
    pub consumed_slots: BTreeMap<u64, (u64, [u8; 32])>,
}

/// Secret trapdoor share, zero-kernel pad, and offline perturbation pool held inside each replica.
pub struct ReplicaVetKdShare {
    pub node_id: NodeId,
    pub epoch: u64,
    pub mpk: VetKdIbeMasterPublicKeyV3,
    pub r_trap_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
    pub s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]>,
    pub e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]>,
    pub salt_pad: [u8; 32],
    pub public_anchor: VetKdMemberPublicAnchorV3,
    pub perturbation_pool: BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
    pub prf_book: PairwisePrfBook,
    pub runtime_slots: std::sync::Mutex<ReplicaSlotRuntime>,
}

impl Clone for ReplicaVetKdShare {
    fn clone(&self) -> Self {
        let rt = self.runtime_slots.lock().unwrap().clone();
        Self {
            node_id: self.node_id,
            epoch: self.epoch,
            mpk: self.mpk.clone(),
            r_trap_share: self.r_trap_share.clone(),
            s_pad: self.s_pad.clone(),
            e_pad: self.e_pad.clone(),
            salt_pad: self.salt_pad,
            public_anchor: self.public_anchor.clone(),
            perturbation_pool: self.perturbation_pool.clone(),
            prf_book: self.prf_book.clone(),
            runtime_slots: std::sync::Mutex::new(rt),
        }
    }
}

impl Drop for ReplicaVetKdShare {
    fn drop(&mut self) {
        for r in self.r_trap_share.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        for r in self.s_pad.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        for r in self.e_pad.iter_mut() {
            for p in r.iter_mut() {
                p.zeroize();
            }
        }
        self.salt_pad.zeroize();
        self.perturbation_pool.clear();
        if let Ok(mut rt) = self.runtime_slots.lock() {
            rt.loaded_spill_cache.clear();
        }
    }
}

// ============================================================================
// Canonical Identity Syndrome `H_id` & `Z_Q[Y]/(Y^2048 + 1)` Transport Helpers
// ============================================================================

/// Maps `(mpk_digest, canister_scope, identity)` to `u_id ∈ R_Q^6` (`256 * 6 * 30 = 46,080` bits).
pub fn hash_identity_to_syndrome_mp12(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
) -> [PolyMp12; VETKD_K_MP12] {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-IBE-V3|");
    h.update(mpk_digest);
    h.update(&(canister_scope.len() as u32).to_be_bytes());
    h.update(canister_scope.as_bytes());
    h.update(&(identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    let mut xof = h.finalize_xof();
    core::array::from_fn(|_| sample_uniform_poly_xof(&mut xof))
}

/// Expands `a(Y) ∈ Z_Q[Y]/(Y^2048 + 1) ≅ R_Q^8` into its `8 x 8` `R_Q`-module multiplication matrix:
/// column `m` has `(l, m) = a_{m - l}(X)` for `l <= m` and `X * a_{8 + m - l}(X)` for `l > m`.
pub fn expand_rlwe2048_block_8x8(
    block: &[PolyMp12; VETKD_K_TPK],
) -> [[[u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK] {
    let shifted: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|u| block[u].mul_by_x());
    let mut mat = [[[0u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK];
    for l in 0..VETKD_K_TPK {
        for m in 0..VETKD_K_TPK {
            mat[l][m] = if l <= m {
                block[m - l].0
            } else {
                shifted[VETKD_K_TPK + m - l].0
            };
        }
    }
    mat
}

/// Expands `PqTransportPublicKey` into `(A_tpk ∈ R_Q^{8 x 8}, B_tpk ∈ R_Q^{8 x 84})` matching `VetKdExtractShareAir`.
pub fn expand_transport_public_key_matrices(
    tpk: &PqTransportPublicKey,
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_K_TPK]; VETKD_K_TPK]>,
        Box<[[[u32; MP12_N]; VETKD_TPK_COLS]; VETKD_K_TPK]>,
    ),
    String,
> {
    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));
    let a_raw = expand_rlwe2048_block_8x8(&a_base);
    let a_mat = box_array_from_fn(|l| a_raw[l]);

    let mut b_mat = box_array([[0u32; MP12_N]; VETKD_TPK_COLS]);
    for blk in 0..VETKD_TPK_BLOCKS {
        let slice8: [PolyMp12; VETKD_K_TPK] =
            core::array::from_fn(|u| b_polys[blk * VETKD_K_TPK + u]);
        let blk_mat = expand_rlwe2048_block_8x8(&slice8);
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for l in 0..VETKD_K_TPK {
            for m in 0..col_count {
                b_mat[l][col_start + m] = blk_mat[l][m];
            }
        }
    }
    Ok((a_mat, b_mat))
}

#[inline(always)]
fn byte_to_dense_trit_ct(byte: u8) -> i8 {
    let pos = (byte & 1) & ((byte >> 1) & 1) & ((byte >> 2) & 1);
    let neg = ((byte >> 3) & 1) & ((byte >> 4) & 1) & ((byte >> 5) & 1);
    (pos as i8) - (neg as i8)
}

/// Constant-time dense i.i.d. ternary sampler (`P(±1) = 7/64, P(0) = 50/64`, `Var = 7/32`) over `2,048` slots.
fn sample_dense_ternary_2048(seed: &[u8; 32], domain: &[u8], idx: u8) -> [[i8; MP12_N]; VETKD_K_TPK] {
    let mut h = Shake256::default();
    h.update(domain);
    h.update(seed);
    h.update(&[idx]);
    let mut xof = h.finalize_xof();

    let mut raw = [0u8; VETKD_K_TPK * MP12_N];
    xof.read(&mut raw);
    let out = core::array::from_fn(|u| {
        let mut p = [0i8; MP12_N];
        for m in 0..MP12_N {
            p[m] = byte_to_dense_trit_ct(raw[8 * m + u]);
        }
        p
    });
    raw.zeroize();
    out
}

pub fn sample_dense_ternary_poly_rng<R: Rng>(rng: &mut R) -> [i8; MP12_N] {
    let mut raw = [0u8; MP12_N];
    rng.fill(&mut raw);
    let out = core::array::from_fn(|m| byte_to_dense_trit_ct(raw[m]));
    raw.zeroize();
    out
}

/// Multiplies `a(Y) * s(Y) mod (Y^2048 + 1, Q_MP12)` via its `8 x 8` `R_Q` NTT representation.
fn rlwe2048_mul(
    a_block: &[PolyMp12; VETKD_K_TPK],
    s_trits: &[[i8; MP12_N]; VETKD_K_TPK],
) -> [PolyMp12; VETKD_K_TPK] {
    // Note: in `expand_rlwe2048_block_8x8(a_block)`, column `m` of `(a * s)` is `sum_l mat[l][m] * s[l]`.
    let mat = expand_rlwe2048_block_8x8(a_block);
    let s_ntt: [NttPolyMp12; VETKD_K_TPK] = core::array::from_fn(|l| {
        let p = PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_trits[l][m] as i64)));
        p.ntt()
    });
    core::array::from_fn(|m| {
        let mut acc = NttPolyMp12::ZERO;
        for l in 0..VETKD_K_TPK {
            let m_ntt = PolyMp12(mat[l][m]).ntt();
            acc.add_assign(&m_ntt.pointwise_mul(&s_ntt[l]));
        }
        acc.inv_ntt()
    })
}

/// Generates an ephemeral `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport keypair (`82.5 KiB` `tpk`).
pub fn generate_transport_keypair<R: Rng>(
    rng: &mut R,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    let mut rho_tpk = [0u8; 32];
    let mut secret_seed = [0u8; 32];
    rng.fill(&mut rho_tpk);
    rng.fill(&mut secret_seed);

    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    // Ring-LWE transport key layout over `\mathcal{R}_Q = Z_Q[Y]/(Y^2048 + 1)` (`VK-02`, `X-04`):
    // In `expand_rlwe2048_block_8x8(&p)`, `(mat(p)^T * r)[m] = (p(Y) * r(Y))_m`. By commutativity
    // and associativity in `\mathcal{R}_Q`, setting `U(Y) = a_base(Y) * r(Y) + e_U(Y)` and
    // `b_blk(Y) = a_base(Y) * s_blk(Y) + e_blk(Y)` for each block `blk in 0..VETKD_TPK_BLOCKS`
    // with independent dense ternary `(s_blk, e_blk)` yields 11 independent Ring-LWE instances
    // satisfying `V_blk(Y) - U(Y) * s_blk(Y) = Delta * y_blk(Y) + e_V(Y) + r(Y) * e_blk(Y) - e_U(Y) * s_blk(Y)`.
    let mut b_polys = Vec::with_capacity(VETKD_TPK_BLOCKS * VETKD_K_TPK);
    let s0 = sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-S-V4|", 0);
    for blk in 0..VETKD_TPK_BLOCKS {
        let mut s_blk = if blk == 0 {
            s0
        } else {
            sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-S-V4|", blk as u8)
        };
        let mut e_blk = sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-E-V4|", blk as u8);
        let mut prod = rlwe2048_mul(&a_base, &s_blk);
        for u in 0..VETKD_K_TPK {
            let e_poly = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_blk[u][m] as i64)));
            prod[u] = prod[u].add(&e_poly);
            b_polys.push(prod[u]);
        }
        s_blk.zeroize();
        e_blk.zeroize();
    }

    let s_blocks = box_array_from_fn(|blk| {
        if blk == 0 {
            s0
        } else {
            sample_dense_ternary_2048(&secret_seed, b"QTN-VETKD-TPK-S-V4|", blk as u8)
        }
    });
    secret_seed.zeroize();

    (
        PqTransportPublicKey {
            rho_tpk: ByteArray::new(rho_tpk),
            b_tpk_packed: ByteBuf::from(pack_poly_slice_mp12_30(&b_polys)),
        },
        PqTransportSecretKey { s_blocks },
    )
}

/// Verifies that `tsk` is the valid short ternary Ring-LWE secret opening (`s_blk, e_blk ∈ {-1, 0, 1}`)
/// of `tpk` (`b_blk(Y) == a_base(Y) * s_blk(Y) + e_blk(Y) mod (Y^2048 + 1, Q_MP12)`).
pub fn verify_transport_keypair(
    tpk: &PqTransportPublicKey,
    tsk: &PqTransportSecretKey,
) -> Result<(), String> {
    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] =
        core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    for blk in 0..VETKD_TPK_BLOCKS {
        for k in 0..VETKD_K_TPK {
            for m in 0..MP12_N {
                if !(-1..=1).contains(&tsk.s_blocks[blk][k][m]) {
                    return Err("TSK_TRIT_OUT_OF_RANGE".into());
                }
            }
        }
        let prod = rlwe2048_mul(&a_base, &tsk.s_blocks[blk]);
        for u in 0..VETKD_K_TPK {
            let diff = b_polys[blk * VETKD_K_TPK + u].sub(&prod[u]);
            for m in 0..MP12_N {
                let e = center_mp12(diff.0[m]);
                if !(-1..=1).contains(&e) {
                    return Err("TPK_TSK_RLWE_NOISE_BOUND_MISMATCH".into());
                }
            }
        }
    }
    Ok(())
}

/// Deterministically derives the 32-byte public transport seed for a public-opening `PQ-vetKD`
/// ceremony (`StrongBeacon` round or public `TimeLockUnixSec` pulse).
pub fn derive_public_transport_rho(
    chain_id: &str,
    enforced_scope: &str,
    identity: &str,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-PUBLIC-TPK-SEED-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update((enforced_scope.len() as u32).to_be_bytes());
    h.update(enforced_scope.as_bytes());
    h.update((identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    h.finalize()
}

/// Deterministically derives a public-opening Ring-LWE transport keypair `(tpk_pub, tsk_pub)`
/// for public `PQ-vetKD` ceremonies (`StrongBeacon` and `TimeLockUnixSec`).
///
/// Requires **zero** changes to L2 `qtn-signer` vaults, `VetKdSessionKey` WAL tombstones, or
/// Plonky3 `VetKdExtractShareAir` STARK circuits while enabling L1 consensus and offline light
/// clients to unblind and algebraically verify the extracted identity key `sk_id`.
pub fn derive_public_transport_keypair(
    chain_id: &str,
    enforced_scope: &str,
    identity: &str,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    use rand::SeedableRng;
    let seed = derive_public_transport_rho(chain_id, enforced_scope, identity);
    let mut det_rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    generate_transport_keypair(&mut det_rng)
}

// ============================================================================
// Fast Offline Fujisaki-Okamoto IND-CCA2 IBE (`vetkd_ibe_encrypt` / `decrypt`)
// ============================================================================

/// Constant-time SWAR `CBD_4` (`[-4, 4]`, `\sigma = \sqrt{2}`) sampler driven by `SHAKE256` (`VK-04`).
#[inline]
fn sample_cbd4_signed_shake256(xof: &mut impl XofReader, out: &mut [i32; MP12_N]) {
    let mut buf = [0u8; MP12_N];
    xof.read(&mut buf);
    for (dst, &b) in out.iter_mut().zip(buf.iter()) {
        let b2 = (b & 0x55) + ((b >> 1) & 0x55);
        let b4 = (b2 & 0x33) + ((b2 >> 2) & 0x33);
        *dst = ((b4 & 0x0F) as i32) - ((b4 >> 4) as i32);
    }
    buf.zeroize();
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; VETKD_K_MP12],
    s_centered: &[[i32; MP12_N]; VETKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::aarch64::*;
        let vq = vdupq_n_s32(Q_I32_MP12);
        let uq = vdupq_n_u32(Q_MP12);
        let vq_inv = vdupq_n_s32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(4) {
            let a0 = vld1q_s32(rows_mont[0].as_ptr().add(slot));
            let b0 = vld1q_s32(s_centered[0].as_ptr().add(slot));
            let mut lo = vmull_s32(vget_low_s32(a0), vget_low_s32(b0));
            let mut hi = vmull_high_s32(a0, b0);
            for r in 1..VETKD_K_MP12 {
                let ar = vld1q_s32(rows_mont[r].as_ptr().add(slot));
                let br = vld1q_s32(s_centered[r].as_ptr().add(slot));
                lo = vmlal_s32(lo, vget_low_s32(ar), vget_low_s32(br));
                hi = vmlal_high_s32(hi, ar, br);
            }
            let p_low32 = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let m = vmulq_s32(p_low32, vq_inv);
            lo = vmlsl_s32(lo, vget_low_s32(m), vget_low_s32(vq));
            hi = vmlsl_high_s32(hi, m, vq);
            let red = vuzp2q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let x = vreinterpretq_s32_u32(vld1q_u32(c_canon.as_ptr().add(slot)));
            let sum = vaddq_s32(x, red);
            let pos = vreinterpretq_u32_s32(vaddq_s32(sum, vandq_s32(vshrq_n_s32(sum, 31), vq)));
            let canon = vminq_u32(pos, vsubq_u32(pos, uq));
            vst1q_u32(c_canon.as_mut_ptr().add(slot), canon);
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[inline(always)]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; VETKD_K_MP12],
    s_centered: &[[i32; MP12_N]; VETKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    unsafe {
        use core::arch::x86_64::*;
        let vq = _mm256_set1_epi32(Q_I32_MP12);
        let vq_inv = _mm256_set1_epi32(Q_INV_I32_MP12);
        for slot in (0..MP12_N).step_by(8) {
            let a0 = _mm256_loadu_si256(rows_mont[0].as_ptr().add(slot) as *const __m256i);
            let b0 = _mm256_loadu_si256(s_centered[0].as_ptr().add(slot) as *const __m256i);
            let mut sum_ev = _mm256_mul_epi32(a0, b0);
            let mut sum_od = _mm256_mul_epi32(_mm256_srli_epi64::<32>(a0), _mm256_srli_epi64::<32>(b0));
            for r in 1..VETKD_K_MP12 {
                let ar = _mm256_loadu_si256(rows_mont[r].as_ptr().add(slot) as *const __m256i);
                let br = _mm256_loadu_si256(s_centered[r].as_ptr().add(slot) as *const __m256i);
                sum_ev = _mm256_add_epi64(sum_ev, _mm256_mul_epi32(ar, br));
                sum_od = _mm256_add_epi64(
                    sum_od,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(ar), _mm256_srli_epi64::<32>(br)),
                );
            }
            let m_ev = _mm256_mul_epi32(sum_ev, vq_inv);
            let diff_ev = _mm256_sub_epi64(sum_ev, _mm256_mul_epi32(m_ev, vq));
            let m_od = _mm256_mul_epi32(sum_od, vq_inv);
            let diff_od = _mm256_sub_epi64(sum_od, _mm256_mul_epi32(m_od, vq));
            let red = _mm256_blend_epi32::<0xAA>(_mm256_srli_epi64::<32>(diff_ev), diff_od);

            let x = _mm256_loadu_si256(c_canon.as_ptr().add(slot) as *const __m256i);
            let sum = _mm256_add_epi32(x, red);
            let pos = _mm256_add_epi32(sum, _mm256_and_si256(_mm256_srai_epi32::<31>(sum), vq));
            let canon = _mm256_min_epu32(pos, _mm256_sub_epi32(pos, vq));
            _mm256_storeu_si256(c_canon.as_mut_ptr().add(slot) as *mut __m256i, canon);
        }
    }
}

#[cfg(not(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "avx2")
)))]
#[inline]
fn dot6_mont_add_canon(
    rows_mont: &[[i32; MP12_N]; VETKD_K_MP12],
    s_centered: &[[i32; MP12_N]; VETKD_K_MP12],
    c_canon: &mut [u32; MP12_N],
) {
    for slot in 0..MP12_N {
        let sum = (rows_mont[0][slot] as i64) * (s_centered[0][slot] as i64)
            + (rows_mont[1][slot] as i64) * (s_centered[1][slot] as i64)
            + (rows_mont[2][slot] as i64) * (s_centered[2][slot] as i64)
            + (rows_mont[3][slot] as i64) * (s_centered[3][slot] as i64)
            + (rows_mont[4][slot] as i64) * (s_centered[4][slot] as i64)
            + (rows_mont[5][slot] as i64) * (s_centered[5][slot] as i64);
        let red = mont_reduce_signed_mp12(sum);
        c_canon[slot] = canon_signed_2q_mp12((c_canon[slot] as i32) + red);
    }
}

struct CachedIdentitySyndrome {
    u_mont_centered: [[i32; MP12_N]; VETKD_K_MP12],
}

fn get_cached_identity_syndrome_ntt(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
) -> Arc<CachedIdentitySyndrome> {
    use sha2::Digest;
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID_CACHE: OnceLock<RwLock<BTreeMap<[u8; 32], (Arc<CachedIdentitySyndrome>, AtomicU64)>>> =
        OnceLock::new();
    let mut h = sha2::Sha256::new();
    sha2::Digest::update(&mut h, b"QTN-VETKD-ID-CACHE-KEY-V3|");
    sha2::Digest::update(&mut h, mpk_digest);
    sha2::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h, canister_scope.as_bytes());
    sha2::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h, identity.as_bytes());
    let key: [u8; 32] = h.finalize().into();

    let cache = ID_CACHE.get_or_init(|| RwLock::new(BTreeMap::new()));
    if let Some((found, last_used)) = cache.read().unwrap().get(&key) {
        last_used.store(next_vetkd_lru_tick(), Ordering::Relaxed);
        return Arc::clone(found);
    }
    let u_id = hash_identity_to_syndrome_mp12(mpk_digest, canister_scope, identity);
    let u_mont_centered: [[i32; MP12_N]; VETKD_K_MP12] = core::array::from_fn(|r| {
        let u_ntt = u_id[r].ntt().0;
        core::array::from_fn(|s| center_mp12(to_mont_mp12(u_ntt[s])))
    });
    let built = Arc::new(CachedIdentitySyndrome { u_mont_centered });
    let mut w = cache.write().unwrap();
    if w.len() >= 64 && !w.contains_key(&key) {
        if let Some(evict) = w
            .iter()
            .min_by_key(|(_, (_, tick))| tick.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            w.remove(&evict);
        }
    }
    w.insert(key, (Arc::clone(&built), AtomicU64::new(next_vetkd_lru_tick())));
    built
}

#[inline]
fn derive_fo_g_coins(
    mpk_digest: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    seed_m: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 12]) {
    use sha2::Digest;
    let mut h0 = sha2::Sha512::new();
    sha2::Digest::update(&mut h0, b"QTN-VETKD-FO-G-RK-V3|");
    sha2::Digest::update(&mut h0, mpk_digest);
    sha2::Digest::update(&mut h0, (canister_scope.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, canister_scope.as_bytes());
    sha2::Digest::update(&mut h0, (identity.len() as u32).to_be_bytes());
    sha2::Digest::update(&mut h0, identity.as_bytes());
    sha2::Digest::update(&mut h0, seed_m);
    let mut rk_full: [u8; 64] = h0.finalize().into();

    let mut r_coins = [0u8; 32];
    let mut k_aead = [0u8; 32];
    r_coins.copy_from_slice(&rk_full[..32]);
    k_aead.copy_from_slice(&rk_full[32..64]);
    rk_full.zeroize();

    let mut h1 = sha2::Sha256::new();
    sha2::Digest::update(&mut h1, b"QTN-VETKD-FO-G-IV-V3|");
    sha2::Digest::update(&mut h1, r_coins);
    let mut iv_full: [u8; 32] = h1.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv_full[..12]);
    iv_full.zeroize();
    (r_coins, k_aead, nonce)
}

#[inline]
fn derive_fo_reject_key_nonce(fo_reject_seed: &[u8; 32], seed_m: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    use sha2::Digest;
    let mut h = sha2::Sha512::new();
    sha2::Digest::update(&mut h, b"QTN-VETKD-FO-REJ-KN-V3|");
    sha2::Digest::update(&mut h, fo_reject_seed);
    sha2::Digest::update(&mut h, seed_m);
    let mut out: [u8; 64] = h.finalize().into();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&out[..32]);
    nonce.copy_from_slice(&out[32..44]);
    out.zeroize();
    (key, nonce)
}

#[inline]
fn build_ibe_aad(mpk_digest: &[u8; 32], canister_scope: &str, identity: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(28 + 32 + canister_scope.len() + identity.len());
    aad.extend_from_slice(b"QTN-VETKD-IBE-AAD-V3|");
    aad.push(VETKD_IBE_CT_VERSION);
    aad.extend_from_slice(mpk_digest);
    aad.extend_from_slice(&(canister_scope.len() as u32).to_be_bytes());
    aad.extend_from_slice(canister_scope.as_bytes());
    aad.extend_from_slice(&(identity.len() as u32).to_be_bytes());
    aad.extend_from_slice(identity.as_bytes());
    aad
}

/// Streaming L1-hot KEM packer (`SHAKE256` constant-time `CBD_4` + 2-pass SIMD NTT + signed Mont6).
fn pack_deterministic_kem_streaming(
    cached: &CachedMpkNtt,
    u_mont_centered: &[[i32; MP12_N]; VETKD_K_MP12],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-FO-CBD4-V4|");
    h.update(r_coins);
    let mut xof = h.finalize_xof();
    let mut cbd_buf = [0i32; MP12_N];

    let mut s_centered = [[0i32; MP12_N]; VETKD_K_MP12];
    for s_row in s_centered.iter_mut() {
        sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
        let sp = ntt256_small_signed_to_canon(&mut cbd_buf);
        *s_row = core::array::from_fn(|i| center_mp12(sp[i]));
    }

    let mut kem_packed = vec![0u8; VETKD_CT_KEM_PACKED_BYTES];
    for col in 0..VETKD_SK_POLYS_MP12 {
        sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
        let mut c_ntt = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.ab_t_mont_centered[col], &s_centered, &mut c_ntt);
        let off = col * VETKD_CT_C_POLY_BYTES;
        pack_one_poly_30_fast(&c_ntt, &mut kem_packed[off..off + VETKD_CT_C_POLY_BYTES]);
    }

    let mut acc = [0u32; MP12_N];
    dot6_mont_add_canon(u_mont_centered, &s_centered, &mut acc);
    inv_ntt256_in_place(&mut acc);
    sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
    let half_q = (Q_MP12 + 1) / 2;
    let cv_off = VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES;
    for bit_idx in 0..MP12_N {
        let mut v = canon_signed_2q_mp12((acc[bit_idx] as i32) + cbd_buf[bit_idx]);
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u32;
        if bit == 1 {
            v = add_mp12_fast(v, half_q);
        }
        kem_packed[cv_off + bit_idx] = compress_8(v);
    }
    cbd_buf.zeroize();
    s_centered.zeroize();
    acc.zeroize();
    kem_packed
}

/// Streaming constant-time FO re-encryption verifier (`SHAKE256` `CBD_4` + 2-pass SIMD NTT + signed Mont6).
fn verify_deterministic_kem_streaming(
    cached: &CachedMpkNtt,
    u_mont_centered: &[[i32; MP12_N]; VETKD_K_MP12],
    seed_m: &[u8; 32],
    r_coins: &[u8; 32],
    kem_packed: &[u8],
) -> u64 {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-FO-CBD4-V4|");
    h.update(r_coins);
    let mut xof = h.finalize_xof();
    let mut cbd_buf = [0i32; MP12_N];

    let mut s_centered = [[0i32; MP12_N]; VETKD_K_MP12];
    for s_row in s_centered.iter_mut() {
        sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
        let sp = ntt256_small_signed_to_canon(&mut cbd_buf);
        *s_row = core::array::from_fn(|i| center_mp12(sp[i]));
    }

    let mut diff_acc = 0u64;
    for col in 0..VETKD_SK_POLYS_MP12 {
        sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
        let mut c_ntt = ntt256_small_signed_to_canon(&mut cbd_buf);
        dot6_mont_add_canon(&cached.ab_t_mont_centered[col], &s_centered, &mut c_ntt);
        let off = col * VETKD_CT_C_POLY_BYTES;
        diff_acc |= diff_one_poly_30_against_packed(
            &c_ntt,
            &kem_packed[off..off + VETKD_CT_C_POLY_BYTES],
        );
    }

    let mut acc = [0u32; MP12_N];
    dot6_mont_add_canon(u_mont_centered, &s_centered, &mut acc);
    inv_ntt256_in_place(&mut acc);
    sample_cbd4_signed_shake256(&mut xof, &mut cbd_buf);
    let half_q = (Q_MP12 + 1) / 2;
    let cv_raw = &kem_packed[VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES..];
    for bit_idx in 0..MP12_N {
        let mut v = canon_signed_2q_mp12((acc[bit_idx] as i32) + cbd_buf[bit_idx]);
        let bit = ((seed_m[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u32;
        if bit == 1 {
            v = add_mp12_fast(v, half_q);
        }
        diff_acc |= (compress_8(v) ^ cv_raw[bit_idx]) as u64;
    }
    cbd_buf.zeroize();
    s_centered.zeroize();
    acc.zeroize();
    diff_acc
}

/// Fallible pure offline Fujisaki-Okamoto IND-CCA2 identity-based encryption (`<= 60 µs`, 0 STARK, 0 Gas, 0 RPC).
///
/// Validates `mpk` integrity (both on cold and warm cache hits) and returns `Err` instead of
/// panicking on untrusted file/HTTP MPK inputs (`V11`).
pub fn try_vetkd_ibe_encrypt<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<VetKdIbeCiphertextV3, String> {
    let cached = get_cached_mpk_ntt(mpk)?;
    let u_cached = get_cached_identity_syndrome_ntt(&mpk.mpk_digest, canister_scope, identity);

    let mut seed_m = [0u8; 32];
    rng.fill(&mut seed_m);
    let (mut r_coins, mut k_aead, nonce_bytes) =
        derive_fo_g_coins(&mpk.mpk_digest, canister_scope, identity, &seed_m);
    let kem_packed =
        pack_deterministic_kem_streaming(&cached, &u_cached.u_mont_centered, &seed_m, &r_coins);
    let aad = build_ibe_aad(&mpk.mpk_digest, canister_scope, identity);

    let mut buf = plaintext.to_vec();
    let cipher = ChaCha20Poly1305::new((&k_aead).into());
    let tag = cipher
        .encrypt_inout_detached((&nonce_bytes).into(), &aad, buf.as_mut_slice().into())
        .map_err(|_| "VETKD_AEAD_ENCRYPT_FAILED".to_string());

    seed_m.zeroize();
    r_coins.zeroize();
    k_aead.zeroize();
    let tag = tag?;

    Ok(VetKdIbeCiphertextV3 {
        version: VETKD_IBE_CT_VERSION,
        canister_scope: canister_scope.to_string(),
        identity: identity.to_string(),
        kem_packed: ByteBuf::from(kem_packed),
        encrypted_payload: ByteBuf::from(buf),
        aead_tag: ByteArray::new(tag.into()),
    })
}

/// Pure offline Fujisaki-Okamoto IND-CCA2 identity-based encryption for pre-validated MPKs.
/// Prefer [`try_vetkd_ibe_encrypt`] whenever `mpk` originates from external files or network I/O.
pub fn vetkd_ibe_encrypt<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> VetKdIbeCiphertextV3 {
    try_vetkd_ibe_encrypt(mpk, canister_scope, identity, plaintext, rng)
        .expect("valid VetKdIbeMasterPublicKeyV3")
}

pub use try_vetkd_ibe_encrypt as try_pq_vetkd_encrypt;
pub use vetkd_ibe_encrypt as pq_vetkd_encrypt;

/// Deterministically verifies `[A_0 | B] * sk_signed ≡ H_id(MPK, scope, identity) (mod Q_MP12)`,
/// `||sk_signed||_∞ <= VETKD_BETA_SK`, and `||sk_signed||_2^2 <= VETKD_MAX_SK_L2_SQ` (`VK-09`).
pub fn verify_derived_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    sk_signed: &[[i32; MP12_N]; VETKD_SK_POLYS_MP12],
) -> Result<Box<[[u32; MP12_N]; VETKD_SK_POLYS_MP12]>, String> {
    let mut l2_sq_sum = 0u128;
    for poly in sk_signed.iter() {
        for &coeff in poly.iter() {
            let abs_c = coeff.unsigned_abs();
            if abs_c > VETKD_BETA_SK as u32 {
                return Err("VETKD_SK_NORM_EXCEEDED".into());
            }
            l2_sq_sum = l2_sq_sum.saturating_add((abs_c as u128) * (abs_c as u128));
        }
    }
    if l2_sq_sum > VETKD_MAX_SK_L2_SQ {
        return Err("VETKD_SK_L2_NORM_EXCEEDED".into());
    }
    let cached = get_cached_mpk_ntt(mpk)?;
    let mut sk_ntt = box_array([0u32; MP12_N]);
    for k in 0..VETKD_SK_POLYS_MP12 {
        let p = PolyMp12(core::array::from_fn(|m| signed_to_mp12(sk_signed[k][m] as i64)));
        sk_ntt[k] = p.ntt().0;
    }

    let u_expected = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, canister_scope, identity);
    for row in 0..VETKD_K_MP12 {
        let mut row_ntt = NttPolyMp12::ZERO;
        for slot in 0..MP12_N {
            let mut s0 = 0u64;
            for l in 0..VETKD_M0_MP12 {
                s0 += (cached.pub_mats.a0_ntt[row][l].0[slot] as u64) * (sk_ntt[l][slot] as u64);
            }
            let mut s1 = 0u64;
            for n in 0..15 {
                s1 += (cached.b_ntt[row][n].0[slot] as u64)
                    * (sk_ntt[VETKD_M0_MP12 + n][slot] as u64);
            }
            let mut s2 = 0u64;
            for n in 15..VETKD_M1_MP12 {
                s2 += (cached.b_ntt[row][n].0[slot] as u64)
                    * (sk_ntt[VETKD_M0_MP12 + n][slot] as u64);
            }
            let r01 = add_mp12(reduce_mp12_u64(s0), reduce_mp12_u64(s1));
            row_ntt.0[slot] = add_mp12(r01, reduce_mp12_u64(s2));
        }
        let lhs = row_ntt.inv_ntt();
        if lhs != u_expected[row] {
            return Err(format!(
                "VETKD_SK_SYNDROME_MISMATCH: [A_0 | B] * sk_id != H_id on row {row}"
            ));
        }
    }
    Ok(sk_ntt)
}

/// Constructs a verified, slim NTT-cached [`VetKdDerivedIdentityKeyV3`] (`ZeroizeOnDrop`, `VK-10`).
pub fn build_derived_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    canister_scope: &str,
    identity: &str,
    mut sk_signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    let cached_mpk = get_cached_mpk_ntt(mpk)?;
    let mut sk_polys_ntt = verify_derived_identity_key(mpk, canister_scope, identity, &sk_signed)?;
    let sk_ntt_mont_centered = box_array_from_fn(|k| {
        core::array::from_fn(|s| center_mp12(to_mont_mp12(sk_polys_ntt[k][s])))
    });
    for p in sk_polys_ntt.iter_mut() {
        p.zeroize();
    }
    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, canister_scope, identity);
    let mut u_id_ntt: [[u32; MP12_N]; VETKD_K_MP12] = core::array::from_fn(|r| u_id[r].ntt().0);
    let u_id_mont_centered: [[i32; MP12_N]; VETKD_K_MP12] = core::array::from_fn(|r| {
        core::array::from_fn(|s| center_mp12(to_mont_mp12(u_id_ntt[r][s])))
    });
    u_id_ntt.zeroize();

    let mut scope_h = Sha3_256::new();
    scope_h.update(b"QTN-VETKD-SCOPE-V3|");
    scope_h.update((canister_scope.len() as u32).to_be_bytes());
    scope_h.update(canister_scope.as_bytes());
    let scope_digest: [u8; 32] = scope_h.finalize();

    let mut rej_h = Sha3_256::new();
    rej_h.update(b"QTN-VETKD-FO-REJ-SEED-V3|");
    rej_h.update(&*mpk.mpk_digest);
    rej_h.update(&scope_digest);
    rej_h.update((identity.len() as u32).to_be_bytes());
    rej_h.update(identity.as_bytes());
    for p in sk_signed.iter_mut() {
        for c in p.iter() {
            rej_h.update(c.to_le_bytes());
        }
        p.zeroize();
    }
    let fo_reject_seed: [u8; 32] = rej_h.finalize();

    Ok(VetKdDerivedIdentityKeyV3 {
        mpk_digest: *mpk.mpk_digest,
        scope_digest,
        canister_scope: canister_scope.to_string(),
        sub_identity: identity.as_bytes().to_vec(),
        sk_ntt_mont_centered,
        u_id_mont_centered,
        fo_reject_seed,
        cached_mpk,
    })
}

/// Pure offline Fujisaki-Okamoto IND-CCA2 decryption using a cached [`VetKdDerivedIdentityKeyV3`]
/// (`<= 35 µs`, infinite offline reuse, constant-time FO re-encryption + implicit rejection).
pub fn vetkd_ibe_decrypt(
    mpk: &VetKdIbeMasterPublicKeyV3,
    sk_id: &VetKdDerivedIdentityKeyV3,
    ciphertext: &VetKdIbeCiphertextV3,
) -> Result<Vec<u8>, String> {
    if mpk.version != 3
        || mpk.b_packed.len() != VETKD_MPK_B_PACKED_BYTES
        || !ct_eq_bytes(&*mpk.mpk_digest, &sk_id.mpk_digest)
        || !ct_eq_bytes(&*mpk.rho_a, &sk_id.cached_mpk.rho_a)
    {
        return Err("VETKD_MPK_DIGEST_MISMATCH".into());
    }
    let id_str = core::str::from_utf8(&sk_id.sub_identity)
        .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())?;
    ciphertext.validate_structure(&sk_id.canister_scope, id_str)?;

    let cached = &sk_id.cached_mpk;

    // Zero-NTT inner product `<c_ntt, sk_ntt>` (`6` chunks of `7` signed Montgomery dot products!):
    let mut inner = [0u32; MP12_N];
    let mut c_ntt_buf = [0u32; MP12_N];
    let half_q_u32 = Q_MP12 / 2;
    for chunk in 0..6 {
        let mut sums = [0i64; MP12_N];
        for j in 0..7 {
            let k = chunk * 7 + j;
            let off = k * VETKD_CT_C_POLY_BYTES;
            unpack_one_poly_30_fast(
                &ciphertext.kem_packed[off..off + VETKD_CT_C_POLY_BYTES],
                &mut c_ntt_buf,
            );
            let sk_p = &sk_id.sk_ntt_mont_centered[k];
            for slot in 0..MP12_N {
                let raw = c_ntt_buf[slot];
                let c_centered = if raw > half_q_u32 {
                    (raw as i32) - Q_I32_MP12
                } else {
                    raw as i32
                };
                sums[slot] += (c_centered as i64) * (sk_p[slot] as i64);
            }
        }
        for slot in 0..MP12_N {
            let red = mont_reduce_signed_mp12(sums[slot]);
            inner[slot] = canon_signed_2q_mp12((inner[slot] as i32) + red);
        }
    }
    inv_ntt256_in_place(&mut inner);

    // Decode 256-bit `seed_m` from `cv - inner` around `0` vs `Q/2`:
    let cv_raw = &ciphertext.kem_packed[VETKD_SK_POLYS_MP12 * VETKD_CT_C_POLY_BYTES..];
    let mut seed_m = [0u8; 32];
    let q_quarter = (Q_MP12 / 4) as i32;
    for bit_idx in 0..MP12_N {
        let cv_c = decompress_8(cv_raw[bit_idx]);
        let diff = sub_mp12_fast(cv_c, inner[bit_idx]);
        let centered_abs = center_mp12(diff).abs();
        let bit = (centered_abs > q_quarter) as u8;
        seed_m[bit_idx >> 3] |= bit << (bit_idx & 7);
    }

    // Constant-time streaming FO re-encryption check (`2 KB` L1 working set!):
    let (mut r_coins, mut k_honest, n_honest) =
        derive_fo_g_coins(&mpk.mpk_digest, &sk_id.canister_scope, id_str, &seed_m);
    let diff_acc = verify_deterministic_kem_streaming(
        cached,
        &sk_id.u_id_mont_centered,
        &seed_m,
        &r_coins,
        &ciphertext.kem_packed,
    );
    let (mut k_rej, n_rej) = derive_fo_reject_key_nonce(&sk_id.fo_reject_seed, &seed_m);

    let ok_mask = 0u8.wrapping_sub((diff_acc == 0) as u8);
    let mut k_use = [0u8; 32];
    let mut n_use = [0u8; 12];
    for i in 0..32 {
        k_use[i] = (k_honest[i] & ok_mask) | (k_rej[i] & !ok_mask);
    }
    for i in 0..12 {
        n_use[i] = (n_honest[i] & ok_mask) | (n_rej[i] & !ok_mask);
    }

    let aad = build_ibe_aad(&mpk.mpk_digest, &ciphertext.canister_scope, &ciphertext.identity);
    let mut buf = ciphertext.encrypted_payload.to_vec();
    let cipher = ChaCha20Poly1305::new((&k_use).into());
    let res = cipher.decrypt_inout_detached(
        (&n_use).into(),
        &aad,
        buf.as_mut_slice().into(),
        (&*ciphertext.aead_tag).into(),
    );

    seed_m.zeroize();
    r_coins.zeroize();
    k_honest.zeroize();
    k_rej.zeroize();
    k_use.zeroize();
    n_use.zeroize();

    if res.is_err() || diff_acc != 0 {
        buf.zeroize();
        return Err("VETKD_IBE_DECRYPT_AUTH_FAILED".into());
    }
    Ok(buf)
}

impl ValidatedVetKdMpk {
    /// Zero-re-unpacking `O(1)` offline FO-IBE encryption using the pre-expanded `MPK` handle (`VK-08`).
    pub fn encrypt<R: Rng>(
        &self,
        canister_scope: &str,
        identity: &str,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<VetKdIbeCiphertextV3, String> {
        let u_cached =
            get_cached_identity_syndrome_ntt(&self.mpk.mpk_digest, canister_scope, identity);
        let mut seed_m = [0u8; 32];
        rng.fill(&mut seed_m);
        let (mut r_coins, mut k_aead, nonce_bytes) =
            derive_fo_g_coins(&self.mpk.mpk_digest, canister_scope, identity, &seed_m);
        let kem_packed = pack_deterministic_kem_streaming(
            &self.cached,
            &u_cached.u_mont_centered,
            &seed_m,
            &r_coins,
        );
        let aad = build_ibe_aad(&self.mpk.mpk_digest, canister_scope, identity);
        let mut buf = plaintext.to_vec();
        let cipher = ChaCha20Poly1305::new((&k_aead).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce_bytes).into(), &aad, buf.as_mut_slice().into())
            .map_err(|_| "VETKD_AEAD_ENCRYPT_FAILED".to_string());
        seed_m.zeroize();
        r_coins.zeroize();
        k_aead.zeroize();
        let tag = tag?;
        Ok(VetKdIbeCiphertextV3 {
            version: VETKD_IBE_CT_VERSION,
            canister_scope: canister_scope.to_string(),
            identity: identity.to_string(),
            kem_packed: ByteBuf::from(kem_packed),
            encrypted_payload: ByteBuf::from(buf),
            aead_tag: ByteArray::new(tag.into()),
        })
    }

    pub fn decrypt(
        &self,
        sk_id: &VetKdDerivedIdentityKeyV3,
        ciphertext: &VetKdIbeCiphertextV3,
    ) -> Result<Vec<u8>, String> {
        vetkd_ibe_decrypt(&self.mpk, sk_id, ciphertext)
    }
}

// ============================================================================
// Dynamic `t-of-n` Lagrange Weights (`NodeId` `1..=u32::MAX`), DKG & Resharing
// ============================================================================

/// Computes exact Lagrange interpolation weights `\lambda_i^S(0) \in F_{Q_MP12}^*` for ANY subset
/// of distinct positive `NodeId`s (`1..=u32::MAX`, including `NodeId > 20`).
pub fn lagrange_mp12_at_zero(signer_set: &[NodeId]) -> Result<BTreeMap<NodeId, u32>, String> {
    if signer_set.is_empty() || signer_set.len() > 31 {
        return Err(format!(
            "INVALID_VETKD_SIGNER_SET_LEN: {}",
            signer_set.len()
        ));
    }
    let mut xs = BTreeMap::new();
    let mut seen_x = BTreeSet::new();
    for &id in signer_set {
        if id == 0 {
            return Err("INVALID_VETKD_NODE_ID_ZERO".into());
        }
        let x = ((id as u64) % (Q_MP12 as u64)) as u32;
        if x == 0 || !seen_x.insert(x) {
            return Err(format!("COLLIDING_OR_ZERO_MP12_EVAL_POINT: node_id={id}"));
        }
        xs.insert(id, x);
    }

    let mut out = BTreeMap::new();
    for (&id_i, &x_i) in &xs {
        let mut num = 1u32;
        let mut den = 1u32;
        for (&id_j, &x_j) in &xs {
            if id_i == id_j {
                continue;
            }
            num = mul_fast_mp12(num, sub_mp12(0, x_j));
            den = mul_fast_mp12(den, sub_mp12(x_i, x_j));
        }
        let lam = mul_fast_mp12(num, inv_mp12(den));
        if lam == 0 {
            return Err("ZERO_LAGRANGE_WEIGHT".into());
        }
        out.insert(id_i, lam);
    }
    Ok(out)
}

fn eval_shamir_poly_mp12(secret: u32, higher: &[u32], x: u32) -> u32 {
    let mut acc = 0u32;
    for &c in higher.iter().rev() {
        acc = add_mp12(mul_fast_mp12(acc, x), c);
    }
    add_mp12(mul_fast_mp12(acc, x), secret)
}

fn share_poly_array_mp12<R: Rng, const K: usize>(
    secret_polys: &[[u32; MP12_N]; K],
    threshold: usize,
    member_ids: &[NodeId],
    rng: &mut R,
) -> BTreeMap<NodeId, Box<[[u32; MP12_N]; K]>> {
    let deg = threshold - 1;
    let mut shares: BTreeMap<NodeId, Box<[[u32; MP12_N]; K]>> = member_ids
        .iter()
        .map(|&id| (id, box_array([0u32; MP12_N])))
        .collect();
    let mut higher = vec![0u32; deg];
    for p_idx in 0..K {
        for m in 0..MP12_N {
            for c in higher.iter_mut() {
                *c = rng.random_range(0..Q_MP12);
            }
            let s0 = secret_polys[p_idx][m];
            for &id in member_ids {
                let x = ((id as u64) % (Q_MP12 as u64)) as u32;
                shares.get_mut(&id).unwrap()[p_idx][m] = eval_shamir_poly_mp12(s0, &higher, x);
            }
        }
    }
    higher.zeroize();
    shares
}

fn sample_ternary_poly_rng<R: Rng>(rng: &mut R) -> [i8; MP12_N] {
    core::array::from_fn(|_| (rng.random_range(0..3u8) as i8) - 1)
}

fn ensure_complete_prf_books<R: Rng>(
    member_ids: &[NodeId],
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> BTreeMap<NodeId, PairwisePrfBook> {
    let mut out: BTreeMap<NodeId, PairwisePrfBook> = member_ids
        .iter()
        .map(|&id| {
            (
                id,
                prf_books.get(&id).cloned().unwrap_or_else(|| PairwisePrfBook {
                    peer_seeds: BTreeMap::new(),
                }),
            )
        })
        .collect();
    for (idx, &a) in member_ids.iter().enumerate() {
        for &b in &member_ids[idx + 1..] {
            let existing = out
                .get(&a)
                .and_then(|bk| bk.peer_seeds.get(&b).copied())
                .or_else(|| out.get(&b).and_then(|bk| bk.peer_seeds.get(&a).copied()));
            let seed = existing.unwrap_or_else(|| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            });
            out.get_mut(&a).unwrap().peer_seeds.insert(b, seed);
            out.get_mut(&b).unwrap().peer_seeds.insert(a, seed);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn generate_masked_perturbation_slot_for_members<R: Rng>(
    epoch: u64,
    slot_id: u64,
    threshold: usize,
    member_ids: &[NodeId],
    cached: &CachedMpkNtt,
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    r_ntt: &[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q20: &[[[i64; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
    rng: &mut R,
) -> Result<(BTreeMap<NodeId, Mp12ReplicaPerturbationSlot>, Vec<u8>), String> {
    // `R2-VK-01`: Single oblivious `SampleG` draw (`sample_g_draws = 1`, `VETKD_SIGMA_G = 150`,
    // `> 148`-bit rounding smoothing via `BQ_MATRIX`), eliminating per-signer additive `z_j` leakage.
    let sample_g_draws = 1usize;
    let f_priv = threshold.saturating_sub(1) / 2;
    let mut seed_p = [0u8; 32];
    rng.fill(&mut seed_p);
    let (mut p0_s, mut p1_s) =
        sample_schur_perturbation_signed_for_draws(r_signed, lr_q20, &seed_p, sample_g_draws);
    seed_p.zeroize();

    let mut p_unmasked: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> = box_array([0u32; MP12_N]);
    for l in 0..VETKD_M0_MP12 {
        for m in 0..MP12_N {
            p_unmasked[l][m] = signed_to_mp12(p0_s[l][m] as i64);
        }
        p0_s[l].zeroize();
    }
    for n in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            p_unmasked[VETKD_M0_MP12 + n][m] = signed_to_mp12(p1_s[n][m] as i64);
        }
        p1_s[n].zeroize();
    }

    // Compute exact secret `v_off = [A_0 | B] * p_unmasked mod Q_MP12` to share at degree `f_priv`:
    let mut p_un_ntt: Box<[NttPolyMp12; VETKD_MP12_PERTURB_POLYS]> =
        box_array_from_fn(|idx| PolyMp12(p_unmasked[idx]).ntt());
    let mut v_off_true: Box<[[u32; MP12_N]; VETKD_K_MP12]> = box_array([0u32; MP12_N]);
    for row in 0..VETKD_K_MP12 {
        let mut acc = NttPolyMp12::ZERO;
        for l in 0..VETKD_M0_MP12 {
            acc.add_assign(&cached.pub_mats.a0_ntt[row][l].pointwise_mul(&p_un_ntt[l]));
        }
        for n in 0..VETKD_M1_MP12 {
            acc.add_assign(&cached.b_ntt[row][n].pointwise_mul(&p_un_ntt[VETKD_M0_MP12 + n]));
        }
        v_off_true[row] = acc.inv_ntt().0;
    }
    p_un_ntt.zeroize();

    // Sample uniform one-time mask `b_slot <- U(R_Q^{30})` and compute `\tilde{p} = (p_0 + R b_slot, p_1 + b_slot) mod Q`:
    let mut b_slot: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|_| core::array::from_fn(|_| rng.random_range(0..Q_MP12)));
    let mut b_ntt: Box<[NttPolyMp12; VETKD_M1_MP12]> =
        box_array_from_fn(|n| PolyMp12(b_slot[n]).ntt());
    let mut p_masked: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> = box_array([0u32; MP12_N]);
    let mut p_masked_ntt: Box<[NttPolyMp12; VETKD_MP12_PERTURB_POLYS]> =
        box_array(NttPolyMp12::ZERO);

    for l in 0..VETKD_M0_MP12 {
        let mut rb_ntt = NttPolyMp12::ZERO;
        for n in 0..VETKD_M1_MP12 {
            rb_ntt.add_assign(&r_ntt[l][n].pointwise_mul(&b_ntt[n]));
        }
        let rb = rb_ntt.inv_ntt();
        for m in 0..MP12_N {
            p_masked[l][m] = add_mp12(p_unmasked[l][m], rb.0[m]);
        }
        p_masked_ntt[l] = PolyMp12(p_masked[l]).ntt();
    }
    for n in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            p_masked[VETKD_M0_MP12 + n][m] = add_mp12(p_unmasked[VETKD_M0_MP12 + n][m], b_slot[n][m]);
        }
        p_masked_ntt[VETKD_M0_MP12 + n] = PolyMp12(p_masked[VETKD_M0_MP12 + n]).ntt();
    }
    b_ntt.zeroize();

    // Public `\tilde{v}_{off} = [A_0 | B] * \tilde{p} = v_off + G * b_slot mod Q` (uniform over `R_Q^6`!):
    let mut v_tilde_polys = [PolyMp12::ZERO; VETKD_K_MP12];
    for row in 0..VETKD_K_MP12 {
        let mut acc = NttPolyMp12::ZERO;
        for l in 0..VETKD_M0_MP12 {
            acc.add_assign(&cached.pub_mats.a0_ntt[row][l].pointwise_mul(&p_masked_ntt[l]));
        }
        for n in 0..VETKD_M1_MP12 {
            acc.add_assign(&cached.b_ntt[row][n].pointwise_mul(&p_masked_ntt[VETKD_M0_MP12 + n]));
        }
        v_tilde_polys[row] = acc.inv_ntt();
    }
    let v_tilde_packed = pack_poly_slice_mp12_30(&v_tilde_polys);
    p_masked_ntt.zeroize();

    // Share `\tilde{p}` at degree `threshold - 1` (full threshold secrecy for linear share derivation)
    // and `(v_off, b_slot)` at degree `f_priv = (threshold - 1) / 2` for oblivious active-secure `SampleG` (`R2-VK-01`):
    let mut p_tilde_shares =
        share_poly_array_mp12::<_, VETKD_MP12_PERTURB_POLYS>(&p_masked, threshold, member_ids, rng);
    let mut v_off_shares =
        share_poly_array_mp12::<_, VETKD_K_MP12>(&v_off_true, f_priv + 1, member_ids, rng);
    let mut b_shares =
        share_poly_array_mp12::<_, VETKD_M1_MP12>(&b_slot, f_priv + 1, member_ids, rng);

    p_unmasked.zeroize();
    v_off_true.zeroize();
    p_masked.zeroize();
    b_slot.zeroize();

    let mut per_member = BTreeMap::new();
    for &id in member_ids {
        let p_tilde_i = p_tilde_shares.remove(&id).unwrap();
        let mut v_off_i = v_off_shares.remove(&id).unwrap();
        let b_i = b_shares.remove(&id).unwrap();

        let v_off_i_polys: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| PolyMp12(v_off_i[r]));
        let v_off_share_packed = pack_poly_slice_mp12_30(&v_off_i_polys);
        v_off_i.zeroize();

        let mut salt_perturb = [0u8; 32];
        rng.fill(&mut salt_perturb);
        let mut flat = Vec::with_capacity(VETKD_MP12_PERTURB_POLYS * MP12_N);
        for poly in p_tilde_i.iter() {
            flat.extend_from_slice(poly);
        }
        let com = compute_mp12_perturbation_commitment(epoch, slot_id, id, &flat, &salt_perturb)?;
        flat.zeroize();
        per_member.insert(
            id,
            Mp12ReplicaPerturbationSlot {
                slot_id,
                perturb_polys: p_tilde_i,
                b_mask_polys: b_i,
                v_off_share_packed,
                salt_perturb,
                perturbation_commitment: com,
                v_off_packed: v_tilde_packed.clone(),
            },
        );
    }
    Ok((per_member, v_tilde_packed))
}

fn build_epoch_anchors_and_pool<R: Rng>(
    epoch: u64,
    threshold: usize,
    member_ids: &[NodeId],
    pool_slots: usize,
    mpk: &VetKdIbeMasterPublicKeyV3,
    r_signed: &[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>>,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, ReplicaVetKdShare>, String> {
    let cached = get_cached_mpk_ntt(mpk)?;
    let complete_prf = ensure_complete_prf_books(member_ids, prf_books, rng);
    let lr_q20 = compute_schur_factor_lr_q20_for_draws(r_signed, 1);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });

    // Pre-compute NTTs of `A_bind` and `A_pad` once for this epoch ceremony:
    let a_bind_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array_from_fn(|r| {
            core::array::from_fn(|c| PolyMp12(cached.pub_mats.a_bind[r][c]).ntt())
        });
    let a_pad_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_TPK]> = box_array_from_fn(|r| {
        core::array::from_fn(|c| PolyMp12(cached.pub_mats.a_pad[r][c]).ntt())
    });

    let num_slots = pool_slots.max(1);
    let mut per_member_pool: BTreeMap<NodeId, BTreeMap<u64, Mp12ReplicaPerturbationSlot>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    let mut shared_v_off_map: BTreeMap<u64, ByteBuf> = BTreeMap::new();

    for slot_idx in 0..num_slots {
        let slot_id = slot_idx as u64;
        let (mut slot_map, v_tilde_packed) = generate_masked_perturbation_slot_for_members(
            epoch,
            slot_id,
            threshold,
            member_ids,
            &cached,
            r_signed,
            &r_ntt,
            &lr_q20,
            rng,
        )?;
        shared_v_off_map.insert(slot_id, ByteBuf::from(v_tilde_packed));
        for &id in member_ids {
            per_member_pool
                .get_mut(&id)
                .unwrap()
                .insert(slot_id, slot_map.remove(&id).unwrap());
        }
    }
    r_ntt.zeroize();

    // Build per-member `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)})` and `ReplicaVetKdShare`:
    let mut out = BTreeMap::new();
    for (id, r_i) in r_shares {
        let r_i_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
            box_array_from_fn(|l| core::array::from_fn(|n| PolyMp12(r_i[l][n]).ntt()));

        let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
        for row in 0..VETKD_K_MP12 {
            for col in 0..VETKD_M1_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..VETKD_M0_MP12 {
                    acc.add_assign(&cached.pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
                }
                yr_vec.push(acc.inv_ntt());
            }
        }

        let s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]> =
            box_array_from_fn(|_| core::array::from_fn(|_| sample_ternary_poly_rng(rng)));
        let e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
            box_array_from_fn(|_| core::array::from_fn(|_| sample_ternary_poly_rng(rng)));
        let mut salt_pad = [0u8; 32];
        rng.fill(&mut salt_pad);

        let s_pad_ntt: [[NttPolyMp12; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12] =
            core::array::from_fn(|r| {
                core::array::from_fn(|p| {
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
                })
            });

        let mut zr_vec = Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12);
        for row in 0..VETKD_BIND_ROWS_MP12 {
            for col in 0..VETKD_M1_MP12 {
                let mut acc = NttPolyMp12::ZERO;
                for l in 0..VETKD_M0_MP12 {
                    acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
                }
                for p in 0..VETKD_K_TPK {
                    acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
                }
                let e_poly =
                    PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
                zr_vec.push(acc.inv_ntt().add(&e_poly));
            }
        }

        let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
        let epoch_pad_com =
            compute_mp12_ternary_pad_commitment(epoch, id, &pad_trits, &salt_pad)?;
        for p in pad_trits.iter_mut() {
            p.zeroize();
        }

        let pool = per_member_pool.remove(&id).unwrap();
        let perturb_commitments: BTreeMap<u64, ByteArray<32>> = pool
            .iter()
            .map(|(&sid, slot)| (sid, ByteArray::new(slot.perturbation_commitment)))
            .collect();

        let public_anchor = VetKdMemberPublicAnchorV3 {
            yr_packed: ByteBuf::from(pack_poly_slice_mp12_30(&yr_vec)),
            zr_packed: ByteBuf::from(pack_poly_slice_mp12_30(&zr_vec)),
            epoch_pad_commitment: ByteArray::new(epoch_pad_com),
            perturb_commitments,
            pool_v_off_packed: shared_v_off_map.clone(),
        };

        out.insert(
            id,
            ReplicaVetKdShare {
                node_id: id,
                epoch,
                mpk: mpk.clone(),
                r_trap_share: r_i,
                s_pad,
                e_pad,
                salt_pad,
                public_anchor,
                perturbation_pool: pool,
                prf_book: complete_prf.get(&id).cloned().unwrap(),
                runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
            },
        );
    }
    Ok(out)
}

/// Runs Module-MP12 `PQ-vetKD` DKG for arbitrary dynamic `t-of-n` committees and arbitrary
/// sorted `NodeId`s (`1..=u32::MAX`, including `NodeId > 20`).
pub fn run_pq_vetkd_dkg_with_ids<R: Rng>(
    epoch: u64,
    threshold: usize,
    member_ids: &[NodeId],
    pool_slots: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    if threshold < 2
        || threshold > MAX_VETKD_THRESHOLD
        || threshold > member_ids.len()
        || member_ids.len() > 31
    {
        return Err(format!(
            "INVALID_VETKD_DKG_PARAMS: threshold={threshold} (max {MAX_VETKD_THRESHOLD}), n={}",
            member_ids.len()
        ));
    }
    if member_ids.windows(2).any(|w| w[0] >= w[1]) || member_ids[0] == 0 {
        return Err("VETKD_MEMBER_IDS_MUST_BE_STRICTLY_SORTED_POSITIVE".into());
    }
    let _ = lagrange_mp12_at_zero(member_ids)?;

    let mut rho_a = [0u8; 32];
    rng.fill(&mut rho_a);
    let pub_mats = expand_mp12_public_matrices(&rho_a);

    // Mod-5 multi-dealer uniform `U[-2, 2]` trapdoor `R ∈ R^{12 x 30}` (`>= f + 1` independent dealers):
    let dealer_count = member_ids.len() - threshold + 1;
    let mut r_mod5: Box<[[[u8; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0u8; MP12_N]; VETKD_M1_MP12]);
    for _ in 0..dealer_count {
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    r_mod5[l][n][m] = (r_mod5[l][n][m] + rng.random_range(0..5u8)) % 5;
                }
            }
        }
    }
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    let mut r_flat: Box<[[u32; MP12_N]; VETKD_M0_MP12 * VETKD_M1_MP12]> =
        box_array([0u32; MP12_N]);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([NttPolyMp12::ZERO; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let s = (r_mod5[l][n][m] as i32) - 2;
                r_signed[l][n][m] = s;
                r_flat[l * VETKD_M1_MP12 + n][m] = signed_to_mp12(s as i64);
            }
            r_ntt[l][n] = PolyMp12(r_flat[l * VETKD_M1_MP12 + n]).ntt();
            r_mod5[l][n].zeroize();
        }
    }

    // Compute `B = G - A_0 * R mod Q_MP12`:
    let mut b_polys = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut ar_ntt = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                ar_ntt.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            let ar = ar_ntt.inv_ntt();
            let mut g_poly = PolyMp12::ZERO;
            if col / VETKD_GADGET_DIGITS == row {
                let d = col % VETKD_GADGET_DIGITS;
                g_poly.0[0] = 1u32 << (6 * d); // 64^d
            }
            b_polys.push(g_poly.sub(&ar));
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
    let mpk = VetKdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: ByteBuf::from(b_packed),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold,
        num_parties: member_ids.len(),
        dealer_count,
    };

    let mut flat_shares = share_poly_array_mp12::<_, { VETKD_M0_MP12 * VETKD_M1_MP12 }>(
        &r_flat,
        threshold,
        member_ids,
        rng,
    );
    for p in r_flat.iter_mut() {
        p.zeroize();
    }
    for row in r_ntt.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }

    let mut r_shares = BTreeMap::new();
    for &id in member_ids {
        let mut fl = flat_shares.remove(&id).unwrap();
        let mut mat: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
            box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                mat[l][n] = fl[l * VETKD_M1_MP12 + n];
                fl[l * VETKD_M1_MP12 + n].zeroize();
            }
        }
        r_shares.insert(id, mat);
    }

    let replicas = build_epoch_anchors_and_pool(
        epoch,
        threshold,
        member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        r_shares,
        prf_books,
        rng,
    )?;

    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    Ok((mpk, replicas))
}

/// Convenience genesis DKG wrapper over contiguous `NodeId` `1..=num_parties`.
pub fn run_pq_vetkd_dkg<R: Rng>(
    threshold: usize,
    num_parties: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> (VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>) {
    let ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
    run_pq_vetkd_dkg_with_ids(
        1,
        threshold,
        &ids,
        DEFAULT_PERTURBATION_POOL_SLOTS,
        prf_books,
        rng,
    )
    .expect("valid PQ-vetKD DKG parameters")
}

/// Single-host dev/test cross-epoch linear trapdoor resharing helper (`VK-05`: strictly gated behind
/// `#[cfg(any(test, feature = "dev-single-host"))]` so multi-host production binaries never compile
/// in-RAM trapdoor reconstruction!).
#[cfg(any(test, feature = "dev-single-host"))]
pub fn reshare_pq_vetkd_committee_with_ids<R: Rng>(
    old_quorum: &BTreeMap<NodeId, ReplicaVetKdShare>,
    target_epoch: u64,
    new_threshold: usize,
    new_member_ids: &[NodeId],
    pool_slots: usize,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    let Some((_, first_rep)) = old_quorum.iter().next() else {
        return Err("EMPTY_OLD_VETKD_QUORUM".into());
    };
    let mut mpk = first_rep.mpk.clone();
    if old_quorum.len() < mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_OLD_VETKD_QUORUM: got {}, need {}",
            old_quorum.len(),
            mpk.threshold
        ));
    }
    if new_threshold < 2
        || new_threshold > MAX_VETKD_THRESHOLD
        || new_threshold > new_member_ids.len()
        || new_member_ids.len() > 31
    {
        return Err("INVALID_TARGET_VETKD_COMMITTEE".into());
    }
    if new_member_ids.windows(2).any(|w| w[0] >= w[1]) || new_member_ids[0] == 0 {
        return Err("VETKD_TARGET_IDS_MUST_BE_STRICTLY_SORTED_POSITIVE".into());
    }
    let _ = lagrange_mp12_at_zero(new_member_ids)?;

    let old_ids: Vec<NodeId> = old_quorum.keys().copied().collect();
    let old_lams = lagrange_mp12_at_zero(&old_ids)?;

    // Each qualified old dealer deals a fresh degree-`(new_threshold - 1)` Shamir polynomial
    // over `F_{Q_MP12}` with constant term `\lambda_i^{old} * R^{(i)} mod Q_MP12`:
    let mut new_r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>> =
        new_member_ids
            .iter()
            .map(|&id| (id, box_array([[0u32; MP12_N]; VETKD_M1_MP12])))
            .collect();
    let mut higher = vec![0u32; new_threshold - 1];

    for (&old_id, old_rep) in old_quorum {
        if old_rep.mpk.mpk_digest != mpk.mpk_digest {
            return Err("OLD_QUORUM_MPK_MISMATCH".into());
        }
        let lam_old = old_lams[&old_id];
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    let weighted = mul_fast_mp12(lam_old, old_rep.r_trap_share[l][n][m]);
                    for c in higher.iter_mut() {
                        *c = rng.random_range(0..Q_MP12);
                    }
                    for &new_id in new_member_ids {
                        let x = ((new_id as u64) % (Q_MP12 as u64)) as u32;
                        let sub = eval_shamir_poly_mp12(weighted, &higher, x);
                        let dst = &mut new_r_shares.get_mut(&new_id).unwrap()[l][n][m];
                        *dst = add_mp12(*dst, sub);
                    }
                }
            }
        }
    }
    higher.zeroize();

    // Evaluate underlying short signed `R` (zero norm growth: still `||R||_∞ <= 2`!) for pool simulation:
    let check_ids = &new_member_ids[..new_threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], new_r_shares[&cid][l][n][m]),
                    );
                }
                let centered = center_mp12(sum);
                if centered.abs() > VETKD_SHORT_ETA {
                    return Err("RESHARE_TRAPDOOR_NORM_CORRUPTED".into());
                }
                r_signed[l][n][m] = centered;
            }
        }
    }

    mpk.threshold = new_threshold;
    mpk.num_parties = new_member_ids.len();
    mpk.dealer_count = old_quorum.len();

    let replicas = build_epoch_anchors_and_pool(
        target_epoch,
        new_threshold,
        new_member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        new_r_shares,
        new_prf_books,
        rng,
    )?;

    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    // Note: `mpk` (`rho_a, b_packed, mpk_digest`) is returned bit-for-bit untouched!
    Ok((mpk, replicas))
}

/// Convenience single-host dev/test resharing wrapper (`VK-05`).
#[cfg(any(test, feature = "dev-single-host"))]
pub fn reshare_pq_vetkd_committee<R: Rng>(
    old_mpk: &VetKdIbeMasterPublicKeyV3,
    old_holders: &BTreeMap<NodeId, ReplicaVetKdShare>,
    qualified_dealers: &[NodeId],
    new_threshold: usize,
    new_num_parties: usize,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    if qualified_dealers.len() < old_mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_QUALIFIED_DEALERS: got {}, need >= {}",
            qualified_dealers.len(),
            old_mpk.threshold
        ));
    }
    let mut old_quorum = BTreeMap::new();
    let mut max_old_epoch = 1u64;
    for &id in qualified_dealers {
        let rep = old_holders
            .get(&id)
            .ok_or_else(|| format!("UNKNOWN_QUALIFIED_DEALER: {id}"))?;
        if rep.mpk.mpk_digest != old_mpk.mpk_digest {
            return Err("DEALER_MPK_DIGEST_MISMATCH".into());
        }
        max_old_epoch = max_old_epoch.max(rep.epoch);
        if old_quorum.insert(id, rep.clone()).is_some() {
            return Err(format!("DUPLICATE_QUALIFIED_DEALER: {id}"));
        }
    }
    let new_ids: Vec<NodeId> = (1..=(new_num_parties as u32)).collect();
    let new_prf = crate::shamir::setup_pairwise_prf_network(new_num_parties, rng);
    reshare_pq_vetkd_committee_with_ids(
        &old_quorum,
        max_old_epoch + 1,
        new_threshold,
        &new_ids,
        DEFAULT_PERTURBATION_POOL_SLOTS,
        &new_prf,
        rng,
    )
}

// ============================================================================
// V3 Module-MP12 Verifiable On-Chain Resharing (`Plonky3ReshareProofVerifier`, `V04`)
// ============================================================================

/// Reserved internal perturbation `slot_id` (`2^62`) used exclusively for Phase 3
/// `VetKdExtractShareAir` short-pad & anchor-opening STARK verification during on-chain
/// resharing, leaving all sequential user extraction slots `0..pool_slots` untouched (`V01`/`V04`).
pub const VETKD_RESHARE_SELFTEST_SLOT_ID: u64 = 1u64 << 62;

/// Packed byte length of a V3 Module-MP12 trapdoor sub-share `F_i(x_j) ∈ R_Q^{12 x 30}`
/// (`360 * 960 = 345,600 B`) plus `rho_a (32 B)` and `salt (32 B)` = `345,664 B`.
pub const VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES: usize =
    VETKD_M0_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES + 64;

/// Maximum serialized byte length for a V3 Module-MP12 reshare deal/accumulate proof (`6 MiB`,
/// accommodating up to `MAX_VETKD_THRESHOLD = 21` `172.8 KB` `Y_{K,d}` basis matrices).
pub const MAX_VETKD_MP12_RESHARE_PROOF_BYTES: usize = 6 * 1024 * 1024;

/// Canonical KoalaBear Poseidon2 hiding commitment to a `360`-polynomial Module-MP12 trapdoor
/// sub-share `F_i(x_j)` + 32-byte `salt_{i,j}`.
pub fn compute_mp12_subshare_trapdoor_commitment(
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    packed_r_subshare: &[u8],
    salt: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MP12-SUBSHARE-TRAP-V3|");
    h.update(target_epoch.to_be_bytes());
    h.update(dealer_id.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    h.update((packed_r_subshare.len() as u64).to_be_bytes());
    h.update(packed_r_subshare);
    h.update(salt);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-MP12-SUBSHARE-TRAP-KB-", &raw)
}

/// Canonical KoalaBear Poseidon2 sub-share commitment `D_{i,j}` binding BOTH the algebraic
/// Module-SIS image `Y_{R, i, j} = A_0(rho_a) * F_i(x_j) mod Q_MP12` AND `trap_com_{i,j}`.
pub fn compute_mp12_subshare_binding_digest(
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    rho_a: &[u8; 32],
    yr_subshare_packed: &[u8],
    trap_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-MP12-SUBSHARE-BIND-V3|");
    h.update(target_epoch.to_be_bytes());
    h.update(dealer_id.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    h.update(rho_a);
    h.update((yr_subshare_packed.len() as u64).to_be_bytes());
    h.update(yr_subshare_packed);
    h.update(trap_commitment);
    let raw: [u8; 32] = h.finalize();
    pair::derive(b"QTN-VETKD-MP12-SUBSHARE-BIND-KB-", &raw)
}

/// V3 Module-MP12 Phase 1 dealing proof (`SubmitReshareDealing` for `ThresholdKeySlot::VetKd`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMp12ReshareDealProofV3 {
    #[cbor(key = 1)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 2)]
    pub old_public_anchor: VetKdMemberPublicAnchorV3,
    /// `target_threshold - 1` packed `6 x 30` matrices `Y_{K, d} = A_0(rho_a) * K_{i, d} mod Q_MP12`.
    #[cbor(key = 3)]
    pub higher_yr_packed: Vec<ByteBuf>,
    /// Per-receiver hiding commitments `trap_com_{i,j}` opening `D_{i,j}` together with `Y_{R,i}(x_j)`.
    #[cbor(key = 4)]
    pub subshare_trap_commitments: BTreeMap<NodeId, ByteArray<32>>,
}

/// V3 Module-MP12 Phase 3 accumulation proof (`SubmitReshareAccumulation` for `ThresholdKeySlot::VetKd`).
///
/// Proves:
/// 1. `new_public_anchor.anchor_commitment(target_epoch, receiver_id) == new_share_commitment`,
/// 2. `new_public_anchor.yr_packed == \sum_{i \in Q} \lambda_i^{(Q)} Y_{R, i, j} mod Q_MP12` where
///    every `(Y_{R, i, j}, trap_com_{i,j})` opens the on-chain qualified `D_{i,j}` commitment, AND
/// 3. `new_public_anchor`'s `epoch_pad_commitment`, `(Y_R^{(j)}, Z_R^{(j)})` ternary-padded short
///    binding, and self-test perturbation slot satisfy the `112 x 4,096` Plonky3 `VetKdExtractShareAir`
///    STARK relation!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdMp12ReshareAccProofV3 {
    #[cbor(key = 1)]
    pub rho_a: ByteArray<32>,
    #[cbor(key = 2)]
    pub new_public_anchor: VetKdMemberPublicAnchorV3,
    #[cbor(key = 3)]
    pub qualified_yr_packed: BTreeMap<NodeId, ByteBuf>,
    #[cbor(key = 4)]
    pub qualified_trap_commitments: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 5)]
    pub selftest_share: ReplicaEncryptedVetKdShare,
    #[cbor(key = 6)]
    pub mpk_digest: ByteArray<32>,
}

/// Output produced by an outgoing Module-MP12 dealer for Phase 1 `SubmitReshareDealing`.
pub struct Mp12DealerReshareOutput {
    pub subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
    pub ciphertexts: BTreeMap<NodeId, Vec<u8>>,
    pub ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
    pub kem_seeds: BTreeMap<NodeId, [u8; 32]>,
    pub deal_proof_bytes: Vec<u8>,
}

impl Drop for Mp12DealerReshareOutput {
    fn drop(&mut self) {
        for seed in self.kem_seeds.values_mut() {
            seed.zeroize();
        }
    }
}

fn compute_yr_from_r_polys(
    a0_ntt: &[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12],
    r_polys: &[PolyMp12],
) -> Vec<u8> {
    debug_assert_eq!(r_polys.len(), VETKD_M0_MP12 * VETKD_M1_MP12);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array_from_fn(|l| core::array::from_fn(|n| r_polys[l * VETKD_M1_MP12 + n].ntt()));
    let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }
    r_ntt.zeroize();
    pack_poly_slice_mp12_30(&yr_vec)
}

fn derive_reshare_selftest_tpk(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    receiver_id: NodeId,
) -> PqTransportPublicKey {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-RESHARE-SELFTEST-TPK-V3|");
    h.update(rotation_id);
    h.update(target_epoch.to_be_bytes());
    h.update(receiver_id.to_be_bytes());
    let seed: [u8; 32] = h.finalize();
    use rand::SeedableRng;
    let mut det_rng = rand_chacha::ChaCha20Rng::from_seed(seed);
    let (tpk, _tsk) = generate_transport_keypair(&mut det_rng);
    tpk
}

/// Single-process test helper finalizing reshared vaults from accumulated trapdoor shares (`VK-05`).
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub fn finalize_mp12_reshared_epoch_from_accumulated_trapdoors<R: Rng>(
    old_mpk: &VetKdIbeMasterPublicKeyV3,
    qualified_dealer_count: usize,
    target_epoch: u64,
    new_threshold: usize,
    new_r_shares: BTreeMap<NodeId, Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>>,
    pool_slots: usize,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    let new_member_ids: Vec<NodeId> = new_r_shares.keys().copied().collect();
    if new_threshold < 2
        || new_threshold > MAX_VETKD_THRESHOLD
        || new_threshold > new_member_ids.len()
        || new_member_ids.len() > 31
    {
        return Err("INVALID_TARGET_VETKD_COMMITTEE".into());
    }
    let check_ids = &new_member_ids[..new_threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], new_r_shares[&cid][l][n][m]),
                    );
                }
                let centered = center_mp12(sum);
                if centered.abs() > VETKD_SHORT_ETA {
                    return Err("RESHARE_TRAPDOOR_NORM_CORRUPTED".into());
                }
                r_signed[l][n][m] = centered;
            }
        }
    }
    let mut mpk = old_mpk.clone();
    mpk.threshold = new_threshold;
    mpk.num_parties = new_member_ids.len();
    mpk.dealer_count = qualified_dealer_count;

    let replicas = build_epoch_anchors_and_pool(
        target_epoch,
        new_threshold,
        &new_member_ids,
        pool_slots,
        &mpk,
        &r_signed,
        new_r_shares,
        new_prf_books,
        rng,
    )?;
    for row in r_signed.iter_mut() {
        for p in row.iter_mut() {
            p.zeroize();
        }
    }
    Ok((mpk, replicas))
}

/// Outgoing holder deals encrypted Module-MP12 trapdoor sub-shares `F_i(x_j)` (`F_i(0) = R^{(i)}`)
/// to all `target_kem_eks` using FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` (`V04`).
pub fn deal_mp12_reshare_subshares<R: Rng>(
    rotation_id: &[u8; 32],
    dealer_rep: &ReplicaVetKdShare,
    target_epoch: u64,
    target_threshold: usize,
    target_kem_eks: &BTreeMap<NodeId, Vec<u8>>,
    rng: &mut R,
) -> Result<Mp12DealerReshareOutput, String> {
    let target_ids: Vec<NodeId> = target_kem_eks.keys().copied().collect();
    if target_threshold < 2
        || target_threshold > MAX_VETKD_THRESHOLD
        || target_threshold > target_ids.len()
        || target_ids.len() > 31
    {
        return Err("INVALID_MP12_RESHARE_TARGET_THRESHOLD".into());
    }
    let _ = lagrange_mp12_at_zero(&target_ids)?;

    let pub_mats = expand_mp12_public_matrices(&dealer_rep.mpk.rho_a);
    let deg = target_threshold - 1;
    let total_r_polys = VETKD_M0_MP12 * VETKD_M1_MP12;

    // Sample `deg` random uniform mod-`Q_MP12` coefficient matrices `K_{i, 1..=deg}`:
    let mut higher_k: Vec<Vec<PolyMp12>> = (0..deg)
        .map(|_| {
            (0..total_r_polys)
                .map(|_| PolyMp12(core::array::from_fn(|_| rng.random_range(0..Q_MP12))))
                .collect()
        })
        .collect();

    let mut higher_yr_packed = Vec::with_capacity(deg);
    for k_mat in &higher_k {
        higher_yr_packed.push(ByteBuf::from(compute_yr_from_r_polys(
            &pub_mats.a0_ntt,
            k_mat,
        )));
    }

    let mut subshare_commitments = BTreeMap::new();
    let mut subshare_trap_commitments = BTreeMap::new();
    let mut ciphertexts = BTreeMap::new();
    let mut ciphertext_digests = BTreeMap::new();
    let mut kem_seeds = BTreeMap::new();

    for (&recv_id, recv_ek) in target_kem_eks {
        let x = ((recv_id as u64) % (Q_MP12 as u64)) as u32;
        let mut eval_polys = Vec::with_capacity(total_r_polys);
        let mut higher_scalars = vec![0u32; deg];
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                let idx = l * VETKD_M1_MP12 + n;
                let mut poly = [0u32; MP12_N];
                for m in 0..MP12_N {
                    for d in 0..deg {
                        higher_scalars[d] = higher_k[d][idx].0[m];
                    }
                    poly[m] =
                        eval_shamir_poly_mp12(dealer_rep.r_trap_share[l][n][m], &higher_scalars, x);
                }
                eval_polys.push(PolyMp12(poly));
            }
        }
        higher_scalars.zeroize();

        let yr_ij_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &eval_polys);
        let mut packed_r = Zeroizing::new(pack_poly_slice_mp12_30(&eval_polys));
        for p in &mut eval_polys {
            p.0.zeroize();
        }
        let mut salt = [0u8; 32];
        let mut kem_seed = [0u8; 32];
        rng.fill(&mut salt);
        rng.fill(&mut kem_seed);

        let trap_com = compute_mp12_subshare_trapdoor_commitment(
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &packed_r,
            &salt,
        );
        let d_ij = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &dealer_rep.mpk.rho_a,
            &yr_ij_packed,
            &trap_com,
        );

        let mut plaintext = Zeroizing::new(Vec::with_capacity(VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES));
        plaintext.extend_from_slice(&packed_r);
        plaintext.extend_from_slice(&*dealer_rep.mpk.rho_a);
        plaintext.extend_from_slice(&salt);
        packed_r.zeroize();
        salt.zeroize();

        let (ct_bytes, ct_digest) = qtn_zk::encrypt_arbitrary_payload_deterministic(
            rotation_id,
            3,
            target_epoch,
            dealer_rep.node_id,
            recv_id,
            &d_ij,
            recv_ek,
            &kem_seed,
            &plaintext,
        )?;

        subshare_trap_commitments.insert(recv_id, ByteArray::new(trap_com));
        subshare_commitments.insert(recv_id, ByteArray::new(d_ij));
        ciphertexts.insert(recv_id, ct_bytes);
        ciphertext_digests.insert(recv_id, ByteArray::new(ct_digest));
        kem_seeds.insert(recv_id, kem_seed);
    }

    for k_mat in &mut higher_k {
        for p in k_mat {
            p.0.zeroize();
        }
    }

    let proof = VetKdMp12ReshareDealProofV3 {
        rho_a: dealer_rep.mpk.rho_a,
        old_public_anchor: dealer_rep.public_anchor.clone(),
        higher_yr_packed,
        subshare_trap_commitments,
    };
    let deal_proof_bytes =
        cbor2::to_canonical_vec(&proof).map_err(|e| format!("MP12_DEAL_ENCODE_FAILED: {e}"))?;
    Ok(Mp12DealerReshareOutput {
        subshare_commitments,
        ciphertexts,
        ciphertext_digests,
        kem_seeds,
        deal_proof_bytes,
    })
}

/// On-chain Phase 1 verifier for Module-MP12 `ThresholdKeySlot::VetKd` dealings (`V04`).
#[allow(clippy::too_many_arguments)]
pub fn verify_mp12_reshare_deal(
    old_epoch: u64,
    target_epoch: u64,
    dealer_id: NodeId,
    old_commitment: &[u8; 32],
    target_threshold: usize,
    subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
    deal_proof_bytes: &[u8],
) -> Result<(), String> {
    if deal_proof_bytes.is_empty() || deal_proof_bytes.len() > MAX_VETKD_MP12_RESHARE_PROOF_BYTES {
        return Err("INVALID_MP12_DEAL_PROOF_LEN".into());
    }
    if target_threshold < 2
        || target_threshold > MAX_VETKD_THRESHOLD
        || target_threshold > subshare_commitments.len()
        || subshare_commitments.len() > 31
    {
        return Err("INVALID_MP12_DEAL_TARGET_PARAMS".into());
    }
    let target_ids: Vec<NodeId> = subshare_commitments.keys().copied().collect();
    let _ = lagrange_mp12_at_zero(&target_ids)?;

    let proof: VetKdMp12ReshareDealProofV3 = cbor2::from_slice(deal_proof_bytes)
        .map_err(|e| format!("MP12_DEAL_CBOR_DECODE_FAILED: {e}"))?;
    let actual_old_com = proof
        .old_public_anchor
        .anchor_commitment(old_epoch, dealer_id)?;
    if !ct_eq_bytes(&actual_old_com, old_commitment) {
        return Err("MP12_DEAL_OLD_ANCHOR_COMMITMENT_MISMATCH".into());
    }
    if proof.higher_yr_packed.len() != target_threshold - 1
        || proof.subshare_trap_commitments.len() != subshare_commitments.len()
    {
        return Err("MP12_DEAL_DEGREE_OR_MAP_MISMATCH".into());
    }

    let yr_polys_len = VETKD_K_MP12 * VETKD_M1_MP12;
    let yr0 = unpack_poly_vec_mp12_30(&proof.old_public_anchor.yr_packed, yr_polys_len)?;
    let mut higher_yr = Vec::with_capacity(proof.higher_yr_packed.len());
    for packed in &proof.higher_yr_packed {
        higher_yr.push(unpack_poly_vec_mp12_30(packed, yr_polys_len)?);
    }

    let deg = target_threshold - 1;
    let mut higher_scalars = vec![0u32; deg];
    for (&recv_id, expected_d) in subshare_commitments {
        let Some(trap_com) = proof.subshare_trap_commitments.get(&recv_id) else {
            return Err("MP12_DEAL_MISSING_TRAP_COMMITMENT".into());
        };
        let x = ((recv_id as u64) % (Q_MP12 as u64)) as u32;
        let mut eval_yr = Vec::with_capacity(yr_polys_len);
        for idx in 0..yr_polys_len {
            let mut poly = [0u32; MP12_N];
            for m in 0..MP12_N {
                for d in 0..deg {
                    higher_scalars[d] = higher_yr[d][idx].0[m];
                }
                poly[m] = eval_shamir_poly_mp12(yr0[idx].0[m], &higher_scalars, x);
            }
            eval_yr.push(PolyMp12(poly));
        }
        let eval_yr_packed = pack_poly_slice_mp12_30(&eval_yr);
        let actual_d = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_id,
            recv_id,
            &proof.rho_a,
            &eval_yr_packed,
            trap_com,
        );
        if !ct_eq_bytes(&actual_d, expected_d) {
            return Err(format!(
                "MP12_DEAL_SUBSHARE_BINDING_MISMATCH: dealer={dealer_id}, receiver={recv_id}"
            ));
        }
    }
    Ok(())
}

/// Receiver-side decryption and Module-SIS commitment verification of one dealer's Module-MP12
/// sub-share ciphertext (`V04`). Returns `(r_subshare_matrix, yr_subshare_packed, trap_commitment)`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_mp12_reshare_subshare(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    expected_rho_a: &[u8; 32],
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_dk: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
        Vec<u8>,
        [u8; 32],
    ),
    String,
> {
    let pt = qtn_zk::decrypt_arbitrary_payload(
        rotation_id,
        3,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
        committed_ciphertext_digest,
        VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES,
        receiver_kem_dk,
        ciphertext_bytes,
    )?;
    let r_packed_len = VETKD_M0_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
    let packed_r = &pt[..r_packed_len];
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pt[r_packed_len..r_packed_len + 32]);
    if !ct_eq_bytes(&rho_a, expected_rho_a) {
        return Err("MP12_SUBSHARE_RHO_A_MISMATCH".into());
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&pt[r_packed_len + 32..]);

    let mut r_vec = unpack_poly_vec_mp12_30(packed_r, VETKD_M0_MP12 * VETKD_M1_MP12)?;
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let yr_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &r_vec);
    let trap_com = compute_mp12_subshare_trapdoor_commitment(
        target_epoch,
        dealer_id,
        receiver_id,
        packed_r,
        &salt,
    );
    salt.zeroize();
    let actual_d = compute_mp12_subshare_binding_digest(
        target_epoch,
        dealer_id,
        receiver_id,
        &rho_a,
        &yr_packed,
        &trap_com,
    );
    if !ct_eq_bytes(&actual_d, committed_subshare_commitment) {
        for p in &mut r_vec {
            p.0.zeroize();
        }
        return Err("MP12_SUBSHARE_COMMITMENT_MISMATCH".into());
    }
    let mut r_mat: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_mat[l][n] = r_vec[l * VETKD_M1_MP12 + n].0;
            r_vec[l * VETKD_M1_MP12 + n].0.zeroize();
        }
    }
    Ok((r_mat, yr_packed, trap_com))
}

/// Deterministic on-chain complaint replay for Module-MP12 `RespondReshareComplaint` (`V04`).
#[allow(clippy::too_many_arguments)]
pub fn replay_mp12_subshare_complaint(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    ciphertext_bytes: &[u8],
) -> Result<bool, String> {
    let Some(pt) = qtn_zk::replay_arbitrary_payload_complaint(
        rotation_id,
        3,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
        committed_ciphertext_digest,
        VETKD_MP12_SUBSHARE_PLAINTEXT_BYTES,
        receiver_kem_ek,
        kem_seed_m,
        ciphertext_bytes,
    )?
    else {
        return Ok(false);
    };
    let r_packed_len = VETKD_M0_MP12 * VETKD_M1_MP12 * POLY_MP12_PACKED_BYTES;
    let packed_r = &pt[..r_packed_len];
    let mut rho_a = [0u8; 32];
    rho_a.copy_from_slice(&pt[r_packed_len..r_packed_len + 32]);
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&pt[r_packed_len + 32..]);

    let Ok(mut r_vec) = unpack_poly_vec_mp12_30(packed_r, VETKD_M0_MP12 * VETKD_M1_MP12) else {
        salt.zeroize();
        return Ok(false);
    };
    let pub_mats = expand_mp12_public_matrices(&rho_a);
    let yr_packed = compute_yr_from_r_polys(&pub_mats.a0_ntt, &r_vec);
    for p in &mut r_vec {
        p.0.zeroize();
    }
    let trap_com = compute_mp12_subshare_trapdoor_commitment(
        target_epoch,
        dealer_id,
        receiver_id,
        packed_r,
        &salt,
    );
    salt.zeroize();
    let actual_d = compute_mp12_subshare_binding_digest(
        target_epoch,
        dealer_id,
        receiver_id,
        &rho_a,
        &yr_packed,
        &trap_com,
    );
    Ok(ct_eq_bytes(&actual_d, committed_subshare_commitment))
}

fn derive_reshare_selftest_delta_z(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    receiver_id: NodeId,
) -> (Box<[[u32; MP12_N]; VETKD_M1_MP12]>, Vec<u8>) {
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-RESHARE-SELFTEST-DELTA-V4|");
    h.update(rotation_id);
    h.update(&target_epoch.to_be_bytes());
    h.update(&receiver_id.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut polys_vec = Vec::with_capacity(VETKD_M1_MP12);
    let mut arr: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
    for col in 0..VETKD_M1_MP12 {
        let mut p = sample_uniform_poly_xof(&mut xof);
        if p.0.iter().all(|&c| c == 0) {
            p.0[0] = 1;
        }
        arr[col] = p.0;
        polys_vec.push(p);
    }
    let packed = pack_poly_slice_mp12_30(&polys_vec);
    (arr, packed)
}

fn gadget_mul_modq(z_polys: &[[u32; MP12_N]; VETKD_M1_MP12]) -> [PolyMp12; VETKD_K_MP12] {
    core::array::from_fn(|row| {
        let mut out = [0u32; MP12_N];
        for m in 0..MP12_N {
            let mut s = 0u32;
            for d in 0..VETKD_GADGET_DIGITS {
                let term = mul_fast_mp12(1u32 << (6 * d), z_polys[row * VETKD_GADGET_DIGITS + d][m]);
                s = add_mp12(s, term);
            }
            out[m] = s;
        }
        PolyMp12(out)
    })
}

/// Generates a receiver's Phase 3 Module-MP12 accumulation proof (`SubmitReshareAccumulation`),
/// including a real `112 x 4,096` Plonky3 `VetKdExtractShareAir` STARK proof over its new vault
/// share (adding the reserved `VETKD_RESHARE_SELFTEST_SLOT_ID` slot if not already present so all
/// user slots `0..pool_slots` remain unconsumed!) (`V04`).
pub fn prove_mp12_reshare_accumulate<R: Rng>(
    rotation_id: &[u8; 32],
    new_rep: &mut ReplicaVetKdShare,
    qualified_yr_packed: BTreeMap<NodeId, Vec<u8>>,
    qualified_trap_commitments: BTreeMap<NodeId, [u8; 32]>,
    rng: &mut R,
) -> Result<([u8; 32], Vec<u8>), String> {
    if qualified_yr_packed.is_empty()
        || qualified_yr_packed.len() != qualified_trap_commitments.len()
    {
        return Err("INVALID_MP12_QUALIFIED_SUBSHARE_MAPS".into());
    }
    let selftest_scope = "qtn:vetkd:reshare-selftest:v3";
    let selftest_identity = format!("epoch:{}:node:{}", new_rep.epoch, new_rep.node_id);
    let (selftest_delta_arr, selftest_delta_packed) =
        derive_reshare_selftest_delta_z(rotation_id, new_rep.epoch, new_rep.node_id);

    if !new_rep
        .perturbation_pool
        .contains_key(&VETKD_RESHARE_SELFTEST_SLOT_ID)
    {
        let mut salt_perturb = [0u8; 32];
        rng.fill(&mut salt_perturb);
        let perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
            box_array([0u32; MP12_N]);
        let b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
        let flat = vec![0u32; VETKD_MP12_PERTURB_POLYS * MP12_N];
        let p_com = compute_mp12_perturbation_commitment(
            new_rep.epoch,
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            new_rep.node_id,
            &flat,
            &salt_perturb,
        )?;
        let u_id = hash_identity_to_syndrome_mp12(
            &new_rep.mpk.mpk_digest,
            selftest_scope,
            &selftest_identity,
        );
        let gz = gadget_mul_modq(&selftest_delta_arr);
        let v_tilde: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| u_id[r].sub(&gz[r]));
        let selftest_v_off = pack_poly_slice_mp12_30(&v_tilde);
        let zero_v_share = pack_poly_slice_mp12_30(&vec![PolyMp12::ZERO; VETKD_K_MP12]);
        new_rep
            .public_anchor
            .perturb_commitments
            .insert(VETKD_RESHARE_SELFTEST_SLOT_ID, ByteArray::new(p_com));
        new_rep.public_anchor.pool_v_off_packed.insert(
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            ByteBuf::from(selftest_v_off.clone()),
        );
        new_rep.perturbation_pool.insert(
            VETKD_RESHARE_SELFTEST_SLOT_ID,
            Mp12ReplicaPerturbationSlot {
                slot_id: VETKD_RESHARE_SELFTEST_SLOT_ID,
                perturb_polys,
                b_mask_polys,
                v_off_share_packed: zero_v_share,
                salt_perturb,
                perturbation_commitment: p_com,
                v_off_packed: selftest_v_off,
            },
        );
    }

    let new_share_commitment = new_rep
        .public_anchor
        .anchor_commitment(new_rep.epoch, new_rep.node_id)?;
    let selftest_tpk = derive_reshare_selftest_tpk(rotation_id, new_rep.epoch, new_rep.node_id);
    let selftest_signers = [new_rep.node_id];
    let selftest_share = replica_prove_standalone_vetkd_share_with_delta(
        new_rep,
        &selftest_signers,
        1,
        VETKD_RESHARE_SELFTEST_SLOT_ID,
        selftest_scope,
        &selftest_identity,
        None,
        &selftest_tpk,
        &selftest_delta_packed,
        rng,
    )?;

    let proof = VetKdMp12ReshareAccProofV3 {
        rho_a: new_rep.mpk.rho_a,
        new_public_anchor: new_rep.public_anchor.clone(),
        qualified_yr_packed: qualified_yr_packed
            .into_iter()
            .map(|(k, v)| (k, ByteBuf::from(v)))
            .collect(),
        qualified_trap_commitments: qualified_trap_commitments
            .into_iter()
            .map(|(k, v)| (k, ByteArray::new(v)))
            .collect(),
        selftest_share,
        mpk_digest: new_rep.mpk.mpk_digest,
    };
    let proof_bytes =
        cbor2::to_canonical_vec(&proof).map_err(|e| format!("MP12_ACC_ENCODE_FAILED: {e}"))?;
    Ok((new_share_commitment, proof_bytes))
}

/// On-chain Phase 3 verifier for Module-MP12 `ThresholdKeySlot::VetKd` accumulation (`V04`).
pub fn verify_mp12_reshare_accumulate(
    rotation_id: &[u8; 32],
    target_epoch: u64,
    receiver_id: NodeId,
    qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
    new_share_commitment: &[u8; 32],
    acc_proof_bytes: &[u8],
) -> Result<(), String> {
    if qualified_subshare_commitments.len() < 2
        || qualified_subshare_commitments.len() > 31
        || acc_proof_bytes.is_empty()
        || acc_proof_bytes.len() > MAX_VETKD_MP12_RESHARE_PROOF_BYTES
    {
        return Err("INVALID_MP12_ACC_PROOF_PARAMS".into());
    }
    let proof: VetKdMp12ReshareAccProofV3 = cbor2::from_slice(acc_proof_bytes)
        .map_err(|e| format!("MP12_ACC_CBOR_DECODE_FAILED: {e}"))?;

    let actual_new_com = proof
        .new_public_anchor
        .anchor_commitment(target_epoch, receiver_id)?;
    if !ct_eq_bytes(&actual_new_com, new_share_commitment) {
        return Err("MP12_ACC_NEW_ANCHOR_COMMITMENT_MISMATCH".into());
    }
    if proof.qualified_yr_packed.len() != qualified_subshare_commitments.len()
        || proof.qualified_trap_commitments.len() != qualified_subshare_commitments.len()
    {
        return Err("MP12_ACC_QUALIFIED_MAP_MISMATCH".into());
    }

    let dealer_ids: Vec<NodeId> = qualified_subshare_commitments.keys().copied().collect();
    let lams = lagrange_mp12_at_zero(&dealer_ids)?;
    let yr_polys_len = VETKD_K_MP12 * VETKD_M1_MP12;
    let mut sum_yr = vec![PolyMp12::ZERO; yr_polys_len];

    for (&dealer_id, expected_d) in qualified_subshare_commitments {
        let Some(yr_ij_bytes) = proof.qualified_yr_packed.get(&dealer_id) else {
            return Err("MP12_ACC_MISSING_QUALIFIED_YR".into());
        };
        let Some(trap_com) = proof.qualified_trap_commitments.get(&dealer_id) else {
            return Err("MP12_ACC_MISSING_QUALIFIED_TRAP_COM".into());
        };
        let actual_d = compute_mp12_subshare_binding_digest(
            target_epoch,
            dealer_id,
            receiver_id,
            &proof.rho_a,
            yr_ij_bytes,
            trap_com,
        );
        if !ct_eq_bytes(&actual_d, expected_d) {
            return Err(format!(
                "MP12_ACC_QUALIFIED_SUBSHARE_MISMATCH: dealer={dealer_id}, receiver={receiver_id}"
            ));
        }
        let yr_ij = unpack_poly_vec_mp12_30(yr_ij_bytes, yr_polys_len)?;
        let lam = lams[&dealer_id];
        for idx in 0..yr_polys_len {
            for m in 0..MP12_N {
                sum_yr[idx].0[m] =
                    add_mp12(sum_yr[idx].0[m], mul_fast_mp12(lam, yr_ij[idx].0[m]));
            }
        }
    }
    let expected_new_yr = pack_poly_slice_mp12_30(&sum_yr);
    if expected_new_yr.as_slice() != proof.new_public_anchor.yr_packed.as_slice() {
        return Err("MP12_ACC_LINEAR_YR_COMBINATION_MISMATCH".into());
    }

    let synth_mpk = VetKdIbeMasterPublicKeyV3 {
        version: 3,
        threshold: 2,
        num_parties: 2,
        dealer_count: dealer_ids.len(),
        rho_a: proof.rho_a,
        mpk_digest: proof.mpk_digest,
        b_packed: ByteBuf::new(),
    };
    let selftest_tpk = derive_reshare_selftest_tpk(rotation_id, target_epoch, receiver_id);
    let selftest_signers = [receiver_id];
    let selftest_scope = "qtn:vetkd:reshare-selftest:v3";
    let selftest_identity = format!("epoch:{target_epoch}:node:{receiver_id}");
    let (_, selftest_delta_packed) =
        derive_reshare_selftest_delta_z(rotation_id, target_epoch, receiver_id);
    verify_replica_vetkd_share_proof_with_delta(
        &synth_mpk,
        target_epoch,
        new_share_commitment,
        &selftest_signers,
        1,
        VETKD_RESHARE_SELFTEST_SLOT_ID,
        selftest_scope,
        &selftest_identity,
        &selftest_tpk,
        &selftest_delta_packed,
        &proof.selftest_share,
    )
}

// ============================================================================
// Vault Codec (`SignerVaultData::vetkd_mp12_payload` <-> `ReplicaVetKdShare`)
// ============================================================================

#[derive(Cbor)]
struct PersistedReplicaVetKdVaultV3 {
    #[cbor(key = 1)]
    r_trap_packed: ByteBuf,
    #[cbor(key = 2)]
    s_pad_bytes: ByteBuf,
    #[cbor(key = 3)]
    e_pad_bytes: ByteBuf,
    #[cbor(key = 4)]
    salt_pad: ByteArray<32>,
    #[cbor(key = 5)]
    public_anchor: VetKdMemberPublicAnchorV3,
    #[cbor(key = 6)]
    pool_slots: Vec<PersistedPerturbSlotV3>,
    #[cbor(key = 7)]
    rho_a: ByteArray<32>,
}

impl Drop for PersistedReplicaVetKdVaultV3 {
    fn drop(&mut self) {
        self.r_trap_packed.as_mut().zeroize();
        self.s_pad_bytes.as_mut().zeroize();
        self.e_pad_bytes.as_mut().zeroize();
        (*self.salt_pad).zeroize();
    }
}

pub const MAX_VETKD_VAULT_BYTES: usize = 32 * 1024 * 1024;

#[derive(Cbor)]
struct PersistedPerturbSlotV3 {
    #[cbor(key = 1)]
    slot_id: u64,
    #[cbor(key = 2)]
    perturb_packed: ByteBuf,
    #[cbor(key = 3)]
    salt_perturb: ByteArray<32>,
    #[cbor(key = 4)]
    perturbation_commitment: ByteArray<32>,
    #[cbor(key = 5)]
    v_off_packed: ByteBuf,
    #[cbor(key = 6)]
    b_mask_packed: ByteBuf,
    #[cbor(key = 7)]
    v_off_share_packed: ByteBuf,
}

impl Drop for PersistedPerturbSlotV3 {
    fn drop(&mut self) {
        self.perturb_packed.as_mut().zeroize();
        self.b_mask_packed.as_mut().zeroize();
        self.v_off_share_packed.as_mut().zeroize();
        (*self.salt_perturb).zeroize();
    }
}

fn encode_persisted_slot_v3(slot: &Mp12ReplicaPerturbationSlot) -> PersistedPerturbSlotV3 {
    let mut p_vec: Vec<PolyMp12> = slot.perturb_polys.iter().map(|&a| PolyMp12(a)).collect();
    let mut perturb_packed = Zeroizing::new(pack_poly_slice_mp12_30(&p_vec));
    for p in &mut p_vec {
        p.0.zeroize();
    }
    let mut b_vec: Vec<PolyMp12> = slot.b_mask_polys.iter().map(|&a| PolyMp12(a)).collect();
    let mut b_mask_packed = Zeroizing::new(pack_poly_slice_mp12_30(&b_vec));
    for p in &mut b_vec {
        p.0.zeroize();
    }
    PersistedPerturbSlotV3 {
        slot_id: slot.slot_id,
        perturb_packed: ByteBuf::from(core::mem::take(&mut *perturb_packed)),
        salt_perturb: ByteArray::new(slot.salt_perturb),
        perturbation_commitment: ByteArray::new(slot.perturbation_commitment),
        v_off_packed: ByteBuf::from(slot.v_off_packed.clone()),
        b_mask_packed: ByteBuf::from(core::mem::take(&mut *b_mask_packed)),
        v_off_share_packed: ByteBuf::from(slot.v_off_share_packed.clone()),
    }
}

fn decode_and_verify_persisted_slot_v3(
    epoch: u64,
    node_id: NodeId,
    anchor: &VetKdMemberPublicAnchorV3,
    sl: &PersistedPerturbSlotV3,
) -> Result<Mp12ReplicaPerturbationSlot, String> {
    let mut p_vec = unpack_poly_vec_mp12_30(&sl.perturb_packed, VETKD_MP12_PERTURB_POLYS)?;
    let mut b_vec = unpack_poly_vec_mp12_30(&sl.b_mask_packed, VETKD_M1_MP12)?;
    let _ = unpack_poly_vec_mp12_30(&sl.v_off_share_packed, VETKD_K_MP12)?;
    let mut perturb_polys: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
        box_array([0u32; MP12_N]);
    let mut b_mask_polys: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);
    let mut flat = Zeroizing::new(Vec::with_capacity(VETKD_MP12_PERTURB_POLYS * MP12_N));
    for (i, p) in p_vec.iter_mut().enumerate() {
        perturb_polys[i] = p.0;
        flat.extend_from_slice(&p.0);
        p.0.zeroize();
    }
    for (i, p) in b_vec.iter_mut().enumerate() {
        b_mask_polys[i] = p.0;
        p.0.zeroize();
    }
    let com = match compute_mp12_perturbation_commitment(
        epoch,
        sl.slot_id,
        node_id,
        &flat,
        &sl.salt_perturb,
    ) {
        Ok(c) => c,
        Err(e) => {
            perturb_polys.zeroize();
            b_mask_polys.zeroize();
            return Err(e);
        }
    };
    let Some(anchor_com) = anchor.perturb_commitments.get(&sl.slot_id) else {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_SLOT_MISSING_FROM_ANCHOR".into());
    };
    let Some(anchor_voff) = anchor.pool_v_off_packed.get(&sl.slot_id) else {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_VOFF_MISSING_FROM_ANCHOR".into());
    };
    if !ct_eq_bytes(&com, &*sl.perturbation_commitment)
        || !ct_eq_bytes(&com, &**anchor_com)
        || sl.v_off_packed.as_slice() != anchor_voff.as_slice()
    {
        perturb_polys.zeroize();
        b_mask_polys.zeroize();
        return Err("VETKD_VAULT_PERTURB_OPENING_MISMATCH".into());
    }
    Ok(Mp12ReplicaPerturbationSlot {
        slot_id: sl.slot_id,
        perturb_polys,
        b_mask_polys,
        v_off_share_packed: sl.v_off_share_packed.to_vec(),
        salt_perturb: *sl.salt_perturb,
        perturbation_commitment: *sl.perturbation_commitment,
        v_off_packed: sl.v_off_packed.to_vec(),
    })
}

impl ReplicaVetKdShare {
    /// Returns the number of unconsumed user perturbation slots remaining across RAM and disk spill (`VK-03`).
    pub fn available_perturbation_slots(&self) -> usize {
        let rt = self.runtime_slots.lock().unwrap();
        let mut ids: BTreeSet<u64> = self
            .perturbation_pool
            .keys()
            .copied()
            .chain(rt.spilled_slots.keys().copied())
            .filter(|&sid| sid != VETKD_RESHARE_SELFTEST_SLOT_ID && !rt.consumed_slots.contains_key(&sid))
            .collect();
        let count = ids.len();
        ids.clear();
        count
    }

    /// Attaches an encrypted/0600 local spill directory and evicts excess slots above `MAX_IN_RAM_PERTURB_SLOTS` (`VK-03`).
    pub fn attach_perturbation_spill_dir(
        &mut self,
        dir: impl Into<std::path::PathBuf>,
    ) -> Result<usize, String> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("CREATE_VETKD_SPILL_DIR_FAILED: {e}"))?;
        {
            let mut rt = self.runtime_slots.lock().unwrap();
            rt.spill_dir = Some(dir);
        }
        self.spill_excess_perturbation_slots()
    }

    pub fn spill_excess_perturbation_slots(&mut self) -> Result<usize, String> {
        let mut rt = self.runtime_slots.lock().unwrap();
        let Some(dir) = rt.spill_dir.clone() else {
            return Ok(0);
        };
        let mut user_sids: Vec<u64> = self
            .perturbation_pool
            .keys()
            .copied()
            .filter(|&sid| sid != VETKD_RESHARE_SELFTEST_SLOT_ID)
            .collect();
        if user_sids.len() <= MAX_IN_RAM_PERTURB_SLOTS {
            return Ok(0);
        }
        let to_spill: Vec<u64> = user_sids.drain(MAX_IN_RAM_PERTURB_SLOTS..).collect();
        let mut spilled_count = 0usize;
        for sid in to_spill {
            let Some(slot) = self.perturbation_pool.remove(&sid) else {
                continue;
            };
            let persisted = encode_persisted_slot_v3(&slot);
            let bytes = Zeroizing::new(
                cbor2::to_canonical_vec(&persisted)
                    .map_err(|e| format!("ENCODE_SPILL_SLOT_FAILED: {e}"))?,
            );
            let path = dir.join(format!(
                "vetkd-n{}-e{}-slot-{}.cbor",
                self.node_id, self.epoch, sid
            ));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|e| format!("WRITE_SPILL_SLOT_FAILED: {e}"))?;
                f.write_all(&bytes)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| format!("SYNC_SPILL_SLOT_FAILED: {e}"))?;
            }
            #[cfg(not(unix))]
            {
                std::fs::write(&path, &*bytes)
                    .map_err(|e| format!("WRITE_SPILL_SLOT_FAILED: {e}"))?;
            }
            rt.spilled_slots.insert(sid, path);
            spilled_count += 1;
        }
        Ok(spilled_count)
    }

    pub fn has_available_slot(&self, slot_id: u64) -> bool {
        if slot_id == VETKD_RESHARE_SELFTEST_SLOT_ID {
            return false;
        }
        let rt = self.runtime_slots.lock().unwrap();
        if rt.consumed_slots.contains_key(&slot_id) {
            return false;
        }
        self.perturbation_pool.contains_key(&slot_id) || rt.spilled_slots.contains_key(&slot_id)
    }

    pub(crate) fn load_slot_clone_pub(
        &self,
        slot_id: u64,
    ) -> Result<Mp12ReplicaPerturbationSlot, String> {
        self.load_slot_clone(slot_id)
    }

    /// Single-use slot discipline for oblivious `SampleG`: a perturbation slot already bound to a
    /// share for one session (`consumed_slots`) must never start `SampleG` for another session.
    /// Re-running the same session is harmless, because the share step binds the exact
    /// `delta_z` digest and rejects any different one.
    pub(crate) fn ensure_slot_unconsumed_for_session(
        &self,
        slot_id: u64,
        session_id: u64,
    ) -> Result<(), String> {
        let rt = self.runtime_slots.lock().unwrap();
        match rt.consumed_slots.get(&slot_id) {
            Some(&(bound_sid, _)) if bound_sid != session_id => Err(format!(
                "VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id={slot_id}"
            )),
            _ => Ok(()),
        }
    }

    /// Lightweight clone holding only `(node_id, epoch, mpk, prf_book)` for oblivious `SampleG`
    /// round encryption/decryption (zero cloning of trapdoor `R` or perturbation pool).
    pub(crate) fn clone_lightweight_for_sample_g(&self) -> Self {
        Self {
            node_id: self.node_id,
            epoch: self.epoch,
            mpk: self.mpk.clone(),
            r_trap_share: box_array([[0u32; MP12_N]; VETKD_M1_MP12]),
            s_pad: box_array([[0i8; MP12_N]; VETKD_K_TPK]),
            e_pad: box_array([[0i8; MP12_N]; VETKD_M1_MP12]),
            salt_pad: [0u8; 32],
            public_anchor: VetKdMemberPublicAnchorV3 {
                yr_packed: ByteBuf::new(),
                zr_packed: ByteBuf::new(),
                epoch_pad_commitment: ByteArray::new([0u8; 32]),
                perturb_commitments: BTreeMap::new(),
                pool_v_off_packed: BTreeMap::new(),
            },
            perturbation_pool: BTreeMap::new(),
            prf_book: self.prf_book.clone(),
            runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
        }
    }

    fn load_slot_clone(&self, slot_id: u64) -> Result<Mp12ReplicaPerturbationSlot, String> {
        if let Some(slot) = self.perturbation_pool.get(&slot_id) {
            return Ok(slot.clone());
        }
        let mut rt = self.runtime_slots.lock().unwrap();
        if let Some(slot) = rt.loaded_spill_cache.get(&slot_id) {
            return Ok(slot.clone());
        }
        let Some(path) = rt.spilled_slots.get(&slot_id).cloned() else {
            return Err(format!(
                "VETKD_PERTURBATION_POOL_EXHAUSTED: slot_id={slot_id} unavailable"
            ));
        };
        let raw = Zeroizing::new(
            std::fs::read(&path).map_err(|e| format!("READ_SPILL_SLOT_FAILED: {e}"))?,
        );
        let persisted: PersistedPerturbSlotV3 =
            cbor2::from_slice(&raw).map_err(|e| format!("DECODE_SPILL_SLOT_FAILED: {e}"))?;
        let slot = decode_and_verify_persisted_slot_v3(
            self.epoch,
            self.node_id,
            &self.public_anchor,
            &persisted,
        )?;
        if rt.loaded_spill_cache.len() >= MAX_IN_RAM_PERTURB_SLOTS {
            if let Some(evict) = rt.loaded_spill_cache.keys().next().copied() {
                rt.loaded_spill_cache.remove(&evict);
            }
        }
        rt.loaded_spill_cache.insert(slot_id, slot.clone());
        Ok(slot)
    }
}

/// Appends `add_slots` fresh masked perturbation slots to an existing committee's replicas (`VK-03`),
/// automatically spilling excess slots to disk if a spill directory is attached.
#[cfg(any(test, feature = "dev-single-host"))]
pub fn replenish_vetkd_perturbation_pool_dev<R: Rng>(
    reps: &mut BTreeMap<NodeId, ReplicaVetKdShare>,
    add_slots: usize,
    rng: &mut R,
) -> Result<Vec<u64>, String> {
    if add_slots == 0 {
        return Ok(Vec::new());
    }
    let Some((_, first)) = reps.iter().next() else {
        return Err("EMPTY_VETKD_REPLICA_MAP".into());
    };
    let mpk = first.mpk.clone();
    let epoch = first.epoch;
    let threshold = mpk.threshold;
    let member_ids: Vec<NodeId> = reps.keys().copied().collect();
    if member_ids.len() < threshold {
        return Err("INSUFFICIENT_REPLICAS_FOR_POOL_REPLENISH".into());
    }
    let next_slot_id = first
        .public_anchor
        .perturb_commitments
        .keys()
        .copied()
        .filter(|&sid| sid != VETKD_RESHARE_SELFTEST_SLOT_ID)
        .max()
        .map_or(0, |m| m + 1);

    // Reconstruct short signed `R` in single-host dev/test mode to calibrate Schur covariance:
    let check_ids = &member_ids[..threshold];
    let check_lams = lagrange_mp12_at_zero(check_ids)?;
    let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut sum = 0u32;
                for &cid in check_ids {
                    sum = add_mp12(
                        sum,
                        mul_fast_mp12(check_lams[&cid], reps[&cid].r_trap_share[l][n][m]),
                    );
                }
                r_signed[l][n][m] = center_mp12(sum);
            }
        }
    }
    let cached = get_cached_mpk_ntt(&mpk)?;
    let lr_q20 = compute_schur_factor_lr_q20_for_draws(&r_signed, 1);
    let mut r_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> = box_array_from_fn(|l| {
        core::array::from_fn(|n| {
            PolyMp12(core::array::from_fn(|m| signed_to_mp12(r_signed[l][n][m] as i64))).ntt()
        })
    });

    let mut added_ids = Vec::with_capacity(add_slots);
    for offset in 0..add_slots {
        let slot_id = next_slot_id + (offset as u64);
        let (mut slot_map, v_tilde_packed) = generate_masked_perturbation_slot_for_members(
            epoch,
            slot_id,
            threshold,
            &member_ids,
            &cached,
            &r_signed,
            &r_ntt,
            &lr_q20,
            rng,
        )?;
        for (&id, rep) in reps.iter_mut() {
            let sl = slot_map.remove(&id).unwrap();
            rep.public_anchor
                .perturb_commitments
                .insert(slot_id, ByteArray::new(sl.perturbation_commitment));
            rep.public_anchor
                .pool_v_off_packed
                .insert(slot_id, ByteBuf::from(v_tilde_packed.clone()));
            rep.perturbation_pool.insert(slot_id, sl);
        }
        added_ids.push(slot_id);
    }
    r_signed.zeroize();
    r_ntt.zeroize();
    for rep in reps.values_mut() {
        let _ = rep.spill_excess_perturbation_slots()?;
    }
    Ok(added_ids)
}

/// Serializes a Module-MP12 [`ReplicaVetKdShare`] directly into a zeroizing canonical RFC 8949
/// CBOR binary payload for `SignerVaultData::vetkd_mp12_payload` (vault format v23, `Z04`/`Z07`).
pub fn replica_vetkd_share_to_vault_bytes(rep: &ReplicaVetKdShare) -> Zeroizing<Vec<u8>> {
    try_replica_vetkd_share_to_vault_bytes(rep).expect("recoverable vetKD vault")
}

pub fn try_replica_vetkd_share_to_vault_bytes(
    rep: &ReplicaVetKdShare,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut r_polys = Vec::with_capacity(VETKD_M0_MP12 * VETKD_M1_MP12);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_polys.push(PolyMp12(rep.r_trap_share[l][n]));
        }
    }
    let mut r_trap_packed = Zeroizing::new(pack_poly_slice_mp12_30(&r_polys));
    for p in &mut r_polys {
        p.0.zeroize();
    }

    let mut s_pad_raw =
        Zeroizing::new(Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_K_TPK * MP12_N));
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for p in 0..VETKD_K_TPK {
            for &t in &rep.s_pad[r][p] {
                s_pad_raw.push((t + 1) as u8);
            }
        }
    }
    let mut e_pad_raw =
        Zeroizing::new(Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12 * MP12_N));
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for n in 0..VETKD_M1_MP12 {
            for &t in &rep.e_pad[r][n] {
                e_pad_raw.push((t + 1) as u8);
            }
        }
    }

    let mut all_sids: BTreeSet<u64> = rep.perturbation_pool.keys().copied().collect();
    {
        let rt = rep.runtime_slots.lock().unwrap();
        all_sids.extend(rt.spilled_slots.keys().copied());
    }
    let mut pool_slots = Vec::with_capacity(all_sids.len());
    for sid in all_sids {
        let slot = rep.load_slot_clone(sid)?;
        pool_slots.push(encode_persisted_slot_v3(&slot));
    }

    let persisted = PersistedReplicaVetKdVaultV3 {
        r_trap_packed: ByteBuf::from(core::mem::take(&mut *r_trap_packed)),
        s_pad_bytes: ByteBuf::from(core::mem::take(&mut *s_pad_raw)),
        e_pad_bytes: ByteBuf::from(core::mem::take(&mut *e_pad_raw)),
        salt_pad: ByteArray::new(rep.salt_pad),
        public_anchor: rep.public_anchor.clone(),
        pool_slots,
        rho_a: rep.mpk.rho_a,
    };
    let bytes = Zeroizing::new(cbor2::to_canonical_vec(&persisted).map_err(|e| e.to_string())?);
    if bytes.len() > MAX_VETKD_VAULT_BYTES {
        return Err("INVALID_VETKD_VAULT_BYTE_LEN".into());
    }
    Ok(bytes)
}

#[allow(clippy::type_complexity)]
fn decode_and_verify_vetkd_vault_openings(
    node_id: NodeId,
    epoch: u64,
    raw_cbor: &[u8],
    expected_mpk: Option<&VetKdIbeMasterPublicKeyV3>,
) -> Result<
    (
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
        Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]>,
        Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]>,
        [u8; 32],
        VetKdMemberPublicAnchorV3,
        BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
        [u8; 32],
    ),
    String,
> {
    if raw_cbor.is_empty() || raw_cbor.len() > MAX_VETKD_VAULT_BYTES {
        return Err("INVALID_VETKD_VAULT_BYTE_LEN".into());
    }
    let persisted: PersistedReplicaVetKdVaultV3 = cbor2::from_slice(raw_cbor)
        .map_err(|e| format!("VETKD_VAULT_CBOR_DECODE_FAILED: {e}"))?;
    if let Some(mpk) = expected_mpk {
        let _ = get_cached_mpk_ntt(mpk)?;
        if !ct_eq_bytes(&*persisted.rho_a, &*mpk.rho_a) {
            return Err("VETKD_VAULT_RHO_A_MISMATCH".into());
        }
    }

    let mut r_vec =
        unpack_poly_vec_mp12_30(&persisted.r_trap_packed, VETKD_M0_MP12 * VETKD_M1_MP12)?;
    let mut r_trap_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_trap_share[l][n] = r_vec[l * VETKD_M1_MP12 + n].0;
            r_vec[l * VETKD_M1_MP12 + n].0.zeroize();
        }
    }
    if persisted.s_pad_bytes.len() != VETKD_BIND_ROWS_MP12 * VETKD_K_TPK * MP12_N
        || persisted.e_pad_bytes.len() != VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12 * MP12_N
    {
        r_trap_share.zeroize();
        return Err("INVALID_VETKD_VAULT_PAD_LEN".into());
    }
    let mut s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0i8; MP12_N]; VETKD_K_TPK]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for p in 0..VETKD_K_TPK {
            let base = (r * VETKD_K_TPK + p) * MP12_N;
            for m in 0..MP12_N {
                let v = persisted.s_pad_bytes[base + m];
                if v > 2 {
                    r_trap_share.zeroize();
                    s_pad.zeroize();
                    return Err("NON_TERNARY_SPAD_IN_VAULT".into());
                }
                s_pad[r][p][m] = (v as i8) - 1;
            }
        }
    }
    let mut e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0i8; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for n in 0..VETKD_M1_MP12 {
            let base = (r * VETKD_M1_MP12 + n) * MP12_N;
            for m in 0..MP12_N {
                let v = persisted.e_pad_bytes[base + m];
                if v > 2 {
                    r_trap_share.zeroize();
                    s_pad.zeroize();
                    e_pad.zeroize();
                    return Err("NON_TERNARY_EPAD_IN_VAULT".into());
                }
                e_pad[r][n][m] = (v as i8) - 1;
            }
        }
    }

    // 1. Verify `epoch_pad_commitment` against `(s_pad, e_pad, salt_pad)` (`V14`).
    let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
    let pad_com_res =
        compute_mp12_ternary_pad_commitment(epoch, node_id, &pad_trits, &persisted.salt_pad);
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }
    let expected_pad_com = match pad_com_res {
        Ok(c) => c,
        Err(e) => {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err(e);
        }
    };
    if !ct_eq_bytes(&expected_pad_com, &*persisted.public_anchor.epoch_pad_commitment) {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_PAD_COMMITMENT_MISMATCH".into());
    }

    // 2. Verify `Y_R^{(i)} == A_0 * R^{(i)}` and `Z_R^{(i)} == A_bind * R^{(i)} + S_pad * A_pad + E_pad` (`V14`).
    let pub_mats = expand_mp12_public_matrices(&persisted.rho_a);
    let mut r_i_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        box_array_from_fn(|l| core::array::from_fn(|n| PolyMp12(r_trap_share[l][n]).ntt()));
    let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }
    let yr_recomputed = pack_poly_slice_mp12_30(&yr_vec);
    if yr_recomputed.as_slice() != persisted.public_anchor.yr_packed.as_slice() {
        r_i_ntt.zeroize();
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_YR_ANCHOR_MISMATCH".into());
    }

    let a_bind_ntt: Box<[[NttPolyMp12; VETKD_M0_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt()));
    let a_pad_ntt: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_TPK]> =
        box_array_from_fn(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt()));
    let mut s_pad_ntt: [[NttPolyMp12; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12] =
        core::array::from_fn(|r| {
            core::array::from_fn(|p| {
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
            })
        });
    let mut zr_vec = Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_BIND_ROWS_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            for p in 0..VETKD_K_TPK {
                acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
            }
            let e_poly =
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
            zr_vec.push(acc.inv_ntt().add(&e_poly));
        }
    }
    r_i_ntt.zeroize();
    s_pad_ntt.zeroize();
    let zr_recomputed = pack_poly_slice_mp12_30(&zr_vec);
    if zr_recomputed.as_slice() != persisted.public_anchor.zr_packed.as_slice() {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_ZR_ANCHOR_MISMATCH".into());
    }

    // 3. Verify every perturbation slot opening, rejecting duplicates or missing/extra anchor slots (`V14`).
    if persisted.pool_slots.is_empty()
        || persisted.pool_slots.len() != persisted.public_anchor.perturb_commitments.len()
        || persisted.pool_slots.len() != persisted.public_anchor.pool_v_off_packed.len()
    {
        r_trap_share.zeroize();
        s_pad.zeroize();
        e_pad.zeroize();
        return Err("VETKD_VAULT_POOL_SLOTS_COUNT_MISMATCH".into());
    }
    let mut perturbation_pool = BTreeMap::new();
    for sl in &persisted.pool_slots {
        if perturbation_pool.contains_key(&sl.slot_id) {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err("DUPLICATE_VETKD_PERTURB_SLOT_IN_VAULT".into());
        }
        let decoded_slot = match decode_and_verify_persisted_slot_v3(
            epoch,
            node_id,
            &persisted.public_anchor,
            sl,
        ) {
            Ok(s) => s,
            Err(e) => {
                r_trap_share.zeroize();
                s_pad.zeroize();
                e_pad.zeroize();
                return Err(e);
            }
        };
        perturbation_pool.insert(sl.slot_id, decoded_slot);
    }

    let anchor_com = match persisted.public_anchor.anchor_commitment(epoch, node_id) {
        Ok(c) => c,
        Err(e) => {
            r_trap_share.zeroize();
            s_pad.zeroize();
            e_pad.zeroize();
            return Err(e);
        }
    };
    Ok((
        r_trap_share,
        s_pad,
        e_pad,
        *persisted.salt_pad,
        persisted.public_anchor.clone(),
        perturbation_pool,
        anchor_com,
    ))
}

/// Verifies every private secret opening in `raw_cbor` against the embedded `public_anchor` (`V14`)
/// and returns the replica's canonical Poseidon2 active anchor commitment `C_i^(e)`.
pub fn verify_vetkd_vault_bytes_and_anchor_commitment(
    epoch: u64,
    node_id: NodeId,
    raw_cbor: &[u8],
) -> Result<[u8; 32], String> {
    let (mut r_trap, mut s_pad, mut e_pad, mut salt_pad, _, _pool, anchor_com) =
        decode_and_verify_vetkd_vault_openings(node_id, epoch, raw_cbor, None)?;
    r_trap.zeroize();
    s_pad.zeroize();
    e_pad.zeroize();
    salt_pad.zeroize();
    Ok(anchor_com)
}

/// Reconstructs and algebraically verifies a Module-MP12 [`ReplicaVetKdShare`] from compact vault
/// CBOR bytes (`SignerVaultData::vetkd_mp12_payload`, format v23).
pub fn replica_vetkd_share_from_vault_bytes(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    raw_cbor: &[u8],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    let (r_trap_share, s_pad, e_pad, salt_pad, public_anchor, perturbation_pool, _) =
        decode_and_verify_vetkd_vault_openings(node_id, epoch, raw_cbor, Some(mpk))?;
    Ok(ReplicaVetKdShare {
        node_id,
        epoch,
        mpk: mpk.clone(),
        r_trap_share,
        s_pad,
        e_pad,
        salt_pad,
        public_anchor,
        perturbation_pool,
        prf_book,
        runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
    })
}

pub fn replica_vetkd_share_to_vault_u64(rep: &ReplicaVetKdShare) -> Vec<u64> {
    let raw_cbor = replica_vetkd_share_to_vault_bytes(rep);
    let byte_len = raw_cbor.len() as u64;
    let mut words = Vec::with_capacity(1 + raw_cbor.len().div_ceil(8));
    words.push(byte_len);
    for chunk in raw_cbor.chunks(8) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        words.push(u64::from_le_bytes(b));
        b.zeroize();
    }
    words
}

fn unpack_vault_u64_to_zeroizing_bytes(words: &[u64]) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some(&byte_len_u64) = words.first() else {
        return Err("EMPTY_VETKD_VAULT_WORDS".into());
    };
    let byte_len = usize::try_from(byte_len_u64).map_err(|_| "INVALID_VETKD_VAULT_BYTE_LEN")?;
    if byte_len == 0
        || byte_len > MAX_VETKD_VAULT_BYTES
        || words.len() != 1 + byte_len.div_ceil(8)
    {
        return Err("INVALID_VETKD_VAULT_WORD_COUNT".into());
    }
    let mut raw_cbor = Zeroizing::new(Vec::with_capacity(words.len() * 8));
    for &w in &words[1..] {
        raw_cbor.extend_from_slice(&w.to_le_bytes());
    }
    raw_cbor.truncate(byte_len);
    Ok(raw_cbor)
}

pub fn vetkd_vault_u64_anchor_commitment(
    epoch: u64,
    node_id: NodeId,
    words: &[u64],
) -> Result<[u8; 32], String> {
    let raw_cbor = unpack_vault_u64_to_zeroizing_bytes(words)?;
    verify_vetkd_vault_bytes_and_anchor_commitment(epoch, node_id, &raw_cbor)
}

pub fn replica_vetkd_share_from_vault_u64(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    words: &[u64],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    let raw_cbor = unpack_vault_u64_to_zeroizing_bytes(words)?;
    replica_vetkd_share_from_vault_bytes(node_id, epoch, mpk, &raw_cbor, prf_book)
}

// ============================================================================
// Zero-Leakage Distributed Secret `SampleG` (`VK-01`) & Optimistic/Dispute Extraction (`VK-06`)
// ============================================================================

const SAMPLEG_CHECK_LANES: usize = 10;
const SAMPLEG_BITS_PER_COEFF: usize = 12;
const SAMPLEG_TOTAL_COEFFS: usize = VETKD_M1_MP12 * MP12_N;
const SAMPLEG_TOTAL_BITS: usize = SAMPLEG_TOTAL_COEFFS * SAMPLEG_BITS_PER_COEFF;
const SAMPLEG_DEAL_U32S: usize = SAMPLEG_TOTAL_BITS + 2 * SAMPLEG_CHECK_LANES;

/// Canonical SHA3-256 digest of a `28,800`-byte one-time-pad-masked `\Delta = z - b_{slot} mod Q_MP12` (`VK-01`).
pub fn compute_vetkd_delta_z_digest(delta_z_packed: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-DELTA-Z-V4|");
    h.update((delta_z_packed.len() as u64).to_be_bytes());
    h.update(delta_z_packed);
    h.finalize()
}

/// Pairwise ChaCha20-Poly1305 encrypted degree-`f` Shamir bit-deal packet for Step 1 of Distributed `SampleG`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdSampleGDealPacket {
    #[cbor(key = 1)]
    pub dealer_id: NodeId,
    #[cbor(key = 2)]
    pub receiver_id: NodeId,
    #[cbor(key = 3)]
    pub ciphertext: ByteBuf,
    #[cbor(key = 4)]
    pub aead_tag: ByteArray<16>,
}

/// Step-2 broadcast check evaluations `(D_i, V_i) \in F_{Q_{MP12}}^{10} x F_{Q_{MP12}}^{10}` (`80 B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdSampleGCheckEval {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub deg_evals: Vec<u32>,
    #[cbor(key = 3)]
    pub zero_evals: Vec<u32>,
}

/// Ephemeral in-RAM state held by a signer across the 3 micro-steps of Distributed Secret `SampleG`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ReplicaSampleGSessionState {
    node_id: NodeId,
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    #[zeroize(skip)]
    signer_set: Vec<NodeId>,
    enforced_scope: String,
    enforced_identity: String,
    self_aead_key: [u8; 32],
    z_eval_at_self: Box<[[u32; MP12_N]; VETKD_M1_MP12]>,
    check_completed: bool,
}

pub(crate) fn canonicalize_sample_g_signers(signer_set: &[NodeId]) -> Result<Vec<NodeId>, String> {
    if signer_set.len() < 2 || signer_set.len() > MAX_VETKD_THRESHOLD {
        return Err(format!(
            "INVALID_VETKD_SIGNER_SET_LEN: {}",
            signer_set.len()
        ));
    }
    let mut sorted = signer_set.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) || sorted[0] == 0 {
        return Err("DUPLICATE_OR_ZERO_VETKD_SIGNER_ID".into());
    }
    Ok(sorted)
}

fn derive_sample_g_pair_key_nonce(
    pair_seed: &[u8; 32],
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
) -> ([u8; 32], [u8; 12], Vec<u8>) {
    let lo = dealer_id.min(receiver_id);
    let hi = dealer_id.max(receiver_id);
    let mut h = Shake256::default();
    h.update(b"QTN-VETKD-SAMPLEG-AEAD-V4|");
    h.update(pair_seed);
    h.update(&epoch.to_be_bytes());
    h.update(&session_id.to_be_bytes());
    h.update(&slot_id.to_be_bytes());
    h.update(&lo.to_be_bytes());
    h.update(&hi.to_be_bytes());
    h.update(&dealer_id.to_be_bytes());
    h.update(&receiver_id.to_be_bytes());
    let mut xof = h.finalize_xof();
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    xof.read(&mut key);
    xof.read(&mut nonce);

    let mut aad = Vec::with_capacity(48);
    aad.extend_from_slice(b"QTN-SAMPLEG-AAD4");
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&session_id.to_be_bytes());
    aad.extend_from_slice(&slot_id.to_be_bytes());
    aad.extend_from_slice(&dealer_id.to_be_bytes());
    aad.extend_from_slice(&receiver_id.to_be_bytes());
    (key, nonce, aad)
}

/// Computes the deterministic Fiat-Shamir transcript digest over all `t x t` encrypted Step-1 deal packets.
pub fn compute_sample_g_transcript_digest(
    mpk_digest: &[u8; 32],
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    signer_set: &[NodeId],
    enforced_scope: &str,
    enforced_identity: &str,
    all_packets: &[VetKdSampleGDealPacket],
) -> Result<[u8; 32], String> {
    let sorted_s = canonicalize_sample_g_signers(signer_set)?;
    if all_packets.len() != sorted_s.len() * sorted_s.len() {
        return Err("SAMPLEG_DEAL_PACKET_COUNT_MISMATCH".into());
    }
    let mut ordered: Vec<&VetKdSampleGDealPacket> = all_packets.iter().collect();
    ordered.sort_by_key(|p| (p.dealer_id, p.receiver_id));
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-SAMPLEG-FS-V4|");
    h.update(mpk_digest);
    h.update(epoch.to_be_bytes());
    h.update(session_id.to_be_bytes());
    h.update(slot_id.to_be_bytes());
    h.update((sorted_s.len() as u32).to_be_bytes());
    for &id in &sorted_s {
        h.update(id.to_be_bytes());
    }
    h.update((enforced_scope.len() as u32).to_be_bytes());
    h.update(enforced_scope.as_bytes());
    h.update((enforced_identity.len() as u32).to_be_bytes());
    h.update(enforced_identity.as_bytes());
    for pkt in ordered {
        h.update(pkt.dealer_id.to_be_bytes());
        h.update(pkt.receiver_id.to_be_bytes());
        h.update(&*pkt.aead_tag);
        let mut ch = Sha3_256::new();
        ch.update(&pkt.ciphertext);
        h.update(&ch.finalize());
    }
    Ok(h.finalize())
}

/// Step 1 of Distributed Secret `SampleG` (`VK-01`): samples private 2-draw coset Gaussian `z^{(j)}`
/// and deals degree-`f` Shamir bit shares + blinding polynomials over pairwise AEAD channels.
pub fn replica_sample_g_begin<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    rng: &mut R,
) -> Result<(ReplicaSampleGSessionState, BTreeMap<NodeId, VetKdSampleGDealPacket>), String> {
    if enforced_scope.is_empty() || enforced_identity.is_empty() {
        return Err("EMPTY_VETKD_SCOPE_OR_IDENTITY".into());
    }
    if slot_id == VETKD_RESHARE_SELFTEST_SLOT_ID {
        return Err("VETKD_RESERVED_SELFTEST_SLOT_FORBIDDEN".into());
    }
    {
        let rt = rep.runtime_slots.lock().unwrap();
        if rt.consumed_slots.contains_key(&slot_id) {
            return Err(format!("VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id={slot_id}"));
        }
    }
    let sorted_s = canonicalize_sample_g_signers(signer_set)?;
    let lams = lagrange_mp12_at_zero(&sorted_s)?;
    let Some(&lam_self) = lams.get(&rep.node_id) else {
        return Err(format!("REPLICA_NOT_IN_SIGNER_SET: node_id={}", rep.node_id));
    };
    let slot = rep.load_slot_clone(slot_id)?;

    // Additive syndrome share `w_{id, j} = [j == S[0]] u_{id} - \lambda_j^S v_off^{(j)} mod Q`:
    let u_id =
        hash_identity_to_syndrome_mp12(&rep.mpk.mpk_digest, enforced_scope, enforced_identity);
    let v_off_share_vec = unpack_poly_vec_mp12_30(&slot.v_off_share_packed, VETKD_K_MP12)?;
    let is_lead = rep.node_id == sorted_s[0];
    let w_id_j: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| {
        let mut p = [0u32; MP12_N];
        for m in 0..MP12_N {
            let base = if is_lead { u_id[r].0[m] } else { 0 };
            let sub = mul_fast_mp12(lam_self, v_off_share_vec[r].0[m]);
            p[m] = sub_mp12(base, sub);
        }
        PolyMp12(p)
    });
    // 1 independent `SampleG_{150}` draw per signer (`150 > \eta_{2^{-48}}(\Lambda^\perp(G))`, `|z_j| <= 2,047`,
    // giving `t`-draw isotropic `Cov(z) = t * sigma_G^2 I_{30}` and `(t - 1)`-of-`t` dishonest-majority privacy; `VK-01`):
    let mut z_j_signed: Box<[[i32; MP12_N]; VETKD_M1_MP12]> = box_array([0i32; MP12_N]);
    loop {
        let mut s1 = [0u8; 32];
        rng.fill(&mut s1);
        let (mut z1, _) = sample_g_syndrome(&w_id_j, &s1);
        s1.zeroize();
        let mut in_bounds = true;
        for col in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let v = z1[col][m];
                if !(-2047..=2047).contains(&v) {
                    in_bounds = false;
                }
                z_j_signed[col][m] = v;
            }
            z1[col].zeroize();
        }
        if in_bounds {
            break;
        }
    }

    let t = sorted_s.len();
    let f = (t - 1) / 2;
    let xs: Vec<(NodeId, u32)> = sorted_s
        .iter()
        .map(|&id| (id, ((id as u64) % (Q_MP12 as u64)) as u32))
        .collect();

    let mut per_peer_bufs: BTreeMap<NodeId, Zeroizing<Vec<u8>>> = sorted_s
        .iter()
        .map(|&id| (id, Zeroizing::new(Vec::with_capacity(SAMPLEG_DEAL_U32S * 4))))
        .collect();
    let mut higher_f = vec![0u32; f];

    // Deal 92,160 degree-`f` bit shares:
    for col in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            let shifted = (z_j_signed[col][m] + 2048) as u32;
            for bit in 0..SAMPLEG_BITS_PER_COEFF {
                let b0 = (shifted >> bit) & 1;
                for c in higher_f.iter_mut() {
                    *c = rng.random_range(0..Q_MP12);
                }
                for &(pid, x) in &xs {
                    let val = eval_shamir_poly_mp12(b0, &higher_f, x);
                    per_peer_bufs
                        .get_mut(&pid)
                        .unwrap()
                        .extend_from_slice(&val.to_le_bytes());
                }
            }
        }
        z_j_signed[col].zeroize();
    }

    // Deal 10 degree-`f` random masks `M_{deg, j, c}(X)`:
    for _ in 0..SAMPLEG_CHECK_LANES {
        let m0 = rng.random_range(0..Q_MP12);
        for c in higher_f.iter_mut() {
            *c = rng.random_range(0..Q_MP12);
        }
        for &(pid, x) in &xs {
            let val = eval_shamir_poly_mp12(m0, &higher_f, x);
            per_peer_bufs
                .get_mut(&pid)
                .unwrap()
                .extend_from_slice(&val.to_le_bytes());
        }
    }
    higher_f.zeroize();

    // Deal 10 degree-`(t - 1)` zero-at-0 masks `M_{zero, j, c}(X)` (`M(0) == 0`):
    let mut higher_t = vec![0u32; t - 1];
    for _ in 0..SAMPLEG_CHECK_LANES {
        for c in higher_t.iter_mut() {
            *c = rng.random_range(0..Q_MP12);
        }
        for &(pid, x) in &xs {
            let val = eval_shamir_poly_mp12(0, &higher_t, x);
            per_peer_bufs
                .get_mut(&pid)
                .unwrap()
                .extend_from_slice(&val.to_le_bytes());
        }
    }
    higher_t.zeroize();

    let mut self_aead_key = [0u8; 32];
    rng.fill(&mut self_aead_key);

    let mut packets = BTreeMap::new();
    for &pid in &sorted_s {
        let mut pt = per_peer_bufs.remove(&pid).unwrap();
        let pair_seed = if pid == rep.node_id {
            self_aead_key
        } else {
            *rep.prf_book.peer_seeds.get(&pid).ok_or_else(|| {
                format!(
                    "MISSING_VETKD_SAMPLEG_PRF_SEED: self={}, peer={pid}",
                    rep.node_id
                )
            })?
        };
        let (mut key, nonce, aad) = derive_sample_g_pair_key_nonce(
            &pair_seed,
            rep.epoch,
            session_id,
            slot_id,
            rep.node_id,
            pid,
        );
        let cipher = ChaCha20Poly1305::new((&key).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce).into(), &aad, pt.as_mut_slice().into())
            .map_err(|_| "VETKD_SAMPLEG_AEAD_ENCRYPT_FAILED".to_string())?;
        key.zeroize();
        packets.insert(
            pid,
            VetKdSampleGDealPacket {
                dealer_id: rep.node_id,
                receiver_id: pid,
                ciphertext: ByteBuf::from(core::mem::take(&mut *pt)),
                aead_tag: ByteArray::new(tag.into()),
            },
        );
    }

    let state = ReplicaSampleGSessionState {
        node_id: rep.node_id,
        epoch: rep.epoch,
        session_id,
        slot_id,
        signer_set: sorted_s,
        enforced_scope: enforced_scope.to_string(),
        enforced_identity: enforced_identity.to_string(),
        self_aead_key,
        z_eval_at_self: box_array([0u32; MP12_N]),
        check_completed: false,
    };
    Ok((state, packets))
}

/// Step 2 of Distributed Secret `SampleG` (`VK-01`): decrypts all `t` incoming bit-deal packets,
/// accumulates `Z(x_i)`, and returns the `80`-byte masked `(D_i, V_i)` check vector (`0` bit leakage).
pub fn replica_sample_g_check(
    rep: &ReplicaVetKdShare,
    state: &mut ReplicaSampleGSessionState,
    transcript_digest: &[u8; 32],
    incoming_packets: &BTreeMap<NodeId, VetKdSampleGDealPacket>,
) -> Result<VetKdSampleGCheckEval, String> {
    if state.node_id != rep.node_id || state.epoch != rep.epoch {
        return Err("VETKD_SAMPLEG_SESSION_STATE_MISMATCH".into());
    }
    if incoming_packets.len() != state.signer_set.len() {
        return Err("VETKD_SAMPLEG_INCOMING_PACKET_COUNT_MISMATCH".into());
    }
    let slot = rep.load_slot_clone(state.slot_id)?;

    // Derive `10` 6-tuples of Fiat-Shamir challenge bases `(r_bit, r_party, s_bit, s_party, s_syn)` in `[1, Q_MP12)`:
    let mut h_chal = Shake256::default();
    h_chal.update(b"QTN-VETKD-SAMPLEG-CHAL-V4|");
    h_chal.update(transcript_digest);
    let mut xof = h_chal.finalize_xof();
    let mut draw_nz = || -> u32 {
        loop {
            let v = sample_uniform_scalar_xof(&mut xof);
            if v != 0 {
                return v;
            }
        }
    };
    let mut r_bit = [0u32; SAMPLEG_CHECK_LANES];
    let mut r_party = [0u32; SAMPLEG_CHECK_LANES];
    let mut s_bit = [0u32; SAMPLEG_CHECK_LANES];
    let mut s_party = [0u32; SAMPLEG_CHECK_LANES];
    let mut s_syn = [0u32; SAMPLEG_CHECK_LANES];
    for c in 0..SAMPLEG_CHECK_LANES {
        r_bit[c] = draw_nz();
        r_party[c] = draw_nz();
        s_bit[c] = draw_nz();
        s_party[c] = draw_nz();
        s_syn[c] = draw_nz();
    }

    let mut deg_evals = vec![0u32; SAMPLEG_CHECK_LANES];
    let mut zero_evals = vec![0u32; SAMPLEG_CHECK_LANES];
    let mut r_party_pow = [1u32; SAMPLEG_CHECK_LANES];
    let mut s_party_pow = [1u32; SAMPLEG_CHECK_LANES];
    let mut z_sum: Box<[[u32; MP12_N]; VETKD_M1_MP12]> = box_array([0u32; MP12_N]);

    for &dealer_id in &state.signer_set {
        let pkt = incoming_packets
            .get(&dealer_id)
            .ok_or_else(|| format!("MISSING_VETKD_SAMPLEG_PACKET_FROM: {dealer_id}"))?;
        if pkt.dealer_id != dealer_id
            || pkt.receiver_id != rep.node_id
            || pkt.ciphertext.len() != SAMPLEG_DEAL_U32S * 4
        {
            return Err("INVALID_VETKD_SAMPLEG_PACKET_ENVELOPE".into());
        }
        let pair_seed = if dealer_id == rep.node_id {
            state.self_aead_key
        } else {
            *rep.prf_book
                .peer_seeds
                .get(&dealer_id)
                .ok_or_else(|| format!("MISSING_VETKD_SAMPLEG_PRF_SEED: peer={dealer_id}"))?
        };
        let (mut key, nonce, aad) = derive_sample_g_pair_key_nonce(
            &pair_seed,
            state.epoch,
            state.session_id,
            state.slot_id,
            dealer_id,
            rep.node_id,
        );
        let mut pt = Zeroizing::new(pkt.ciphertext.to_vec());
        let cipher = ChaCha20Poly1305::new((&key).into());
        let dec_res = cipher.decrypt_inout_detached(
            (&nonce).into(),
            &aad,
            pt.as_mut_slice().into(),
            (&*pkt.aead_tag).into(),
        );
        key.zeroize();
        dec_res.map_err(|_| format!("VETKD_SAMPLEG_AEAD_AUTH_FAILED: dealer={dealer_id}"))?;

        let read_u32_canon = |idx: usize| -> Result<u32, String> {
            let off = idx * 4;
            let v = u32::from_le_bytes([pt[off], pt[off + 1], pt[off + 2], pt[off + 3]]);
            if v >= Q_MP12 {
                return Err("VETKD_SAMPLEG_NON_CANONICAL_SCALAR".into());
            }
            Ok(v)
        };

        let mut r_bit_pow = [1u32; SAMPLEG_CHECK_LANES];
        let mut s_bit_pow = [1u32; SAMPLEG_CHECK_LANES];
        let mut d_party = [0u32; SAMPLEG_CHECK_LANES];
        let mut b_party = [0u32; SAMPLEG_CHECK_LANES];

        let mut bit_cursor = 0usize;
        for col in 0..VETKD_M1_MP12 {
            for m in 0..MP12_N {
                let mut acc_z = 0u32;
                for bit in 0..SAMPLEG_BITS_PER_COEFF {
                    let p_val = read_u32_canon(bit_cursor)?;
                    bit_cursor += 1;
                    acc_z = add_mp12(acc_z, mul_fast_mp12(1u32 << bit, p_val));
                    let quad = mul_fast_mp12(p_val, sub_mp12(p_val, 1));
                    for c in 0..SAMPLEG_CHECK_LANES {
                        d_party[c] = add_mp12(d_party[c], mul_fast_mp12(r_bit_pow[c], p_val));
                        r_bit_pow[c] = mul_fast_mp12(r_bit_pow[c], r_bit[c]);
                        b_party[c] = add_mp12(b_party[c], mul_fast_mp12(s_bit_pow[c], quad));
                        s_bit_pow[c] = mul_fast_mp12(s_bit_pow[c], s_bit[c]);
                    }
                }
                let z_jm = sub_mp12(acc_z, 2048);
                z_sum[col][m] = add_mp12(z_sum[col][m], z_jm);
            }
        }

        for c in 0..SAMPLEG_CHECK_LANES {
            let m_deg_val = read_u32_canon(SAMPLEG_TOTAL_BITS + c)?;
            let m_zero_val = read_u32_canon(SAMPLEG_TOTAL_BITS + SAMPLEG_CHECK_LANES + c)?;
            let d_term = mul_fast_mp12(r_party_pow[c], d_party[c]);
            deg_evals[c] = add_mp12(deg_evals[c], add_mp12(m_deg_val, d_term));
            r_party_pow[c] = mul_fast_mp12(r_party_pow[c], r_party[c]);

            let b_term = mul_fast_mp12(s_party_pow[c], b_party[c]);
            zero_evals[c] = add_mp12(zero_evals[c], add_mp12(m_zero_val, b_term));
            s_party_pow[c] = mul_fast_mp12(s_party_pow[c], s_party[c]);
        }
    }

    // Fold syndrome residual `E_{syn}(x_i) = G * Z(x_i) + V_{off}(x_i) - u_{id} mod Q`:
    let gz_self = gadget_mul_modq(&z_sum);
    let v_off_share_vec = unpack_poly_vec_mp12_30(&slot.v_off_share_packed, VETKD_K_MP12)?;
    let u_id = hash_identity_to_syndrome_mp12(
        &rep.mpk.mpk_digest,
        &state.enforced_scope,
        &state.enforced_identity,
    );
    let mut s_syn_pow = [1u32; SAMPLEG_CHECK_LANES];
    for row in 0..VETKD_K_MP12 {
        for m in 0..MP12_N {
            let e_rm = sub_mp12(
                add_mp12(gz_self[row].0[m], v_off_share_vec[row].0[m]),
                u_id[row].0[m],
            );
            for c in 0..SAMPLEG_CHECK_LANES {
                zero_evals[c] = add_mp12(zero_evals[c], mul_fast_mp12(s_syn_pow[c], e_rm));
                s_syn_pow[c] = mul_fast_mp12(s_syn_pow[c], s_syn[c]);
            }
        }
    }

    state.z_eval_at_self = z_sum;
    state.check_completed = true;
    Ok(VetKdSampleGCheckEval {
        node_id: rep.node_id,
        deg_evals,
        zero_evals,
    })
}

pub(crate) fn verify_degree_at_most_f(xs: &[u32], ys: &[u32], f: usize) -> bool {
    let k = f + 1;
    if xs.len() != ys.len() || xs.len() <= k {
        return false;
    }
    for m in k..xs.len() {
        let xm = xs[m];
        let mut interp = 0u32;
        for u in 0..k {
            let mut num = 1u32;
            let mut den = 1u32;
            for v in 0..k {
                if u == v {
                    continue;
                }
                num = mul_fast_mp12(num, sub_mp12(xm, xs[v]));
                den = mul_fast_mp12(den, sub_mp12(xs[u], xs[v]));
            }
            let lu = mul_fast_mp12(num, inv_mp12(den));
            interp = add_mp12(interp, mul_fast_mp12(ys[u], lu));
        }
        if interp != ys[m] {
            return false;
        }
    }
    true
}

/// Step 3 of Distributed Secret `SampleG` (`VK-01`): verifies `\deg(D) <= f` and `\sum \lambda_u V_u == 0`
/// across all `t` signers BEFORE releasing one-time-pad-masked `\delta_i = \lambda_i^S (Z(x_i) - b_{slot}^{(i)}) mod Q`
/// (`28,800 B`, zero bits of `z` leaked!).
pub fn replica_sample_g_open_delta(
    rep: &ReplicaVetKdShare,
    mut state: ReplicaSampleGSessionState,
    all_checks: &[VetKdSampleGCheckEval],
) -> Result<Vec<u8>, String> {
    if !state.check_completed || state.node_id != rep.node_id || state.epoch != rep.epoch {
        return Err("VETKD_SAMPLEG_CHECK_NOT_COMPLETED".into());
    }
    let t = state.signer_set.len();
    if all_checks.len() != t {
        return Err("VETKD_SAMPLEG_CHECK_EVAL_COUNT_MISMATCH".into());
    }
    let check_map: BTreeMap<NodeId, &VetKdSampleGCheckEval> =
        all_checks.iter().map(|c| (c.node_id, c)).collect();
    if check_map.len() != t {
        return Err("DUPLICATE_VETKD_SAMPLEG_CHECK_NODE".into());
    }
    let lams = lagrange_mp12_at_zero(&state.signer_set)?;
    let xs: Vec<u32> = state
        .signer_set
        .iter()
        .map(|&id| ((id as u64) % (Q_MP12 as u64)) as u32)
        .collect();
    let f = (t - 1) / 2;

    for id in &state.signer_set {
        let Some(ev) = check_map.get(id) else {
            return Err("MISSING_VETKD_SAMPLEG_CHECK_NODE".into());
        };
        if ev.deg_evals.len() != SAMPLEG_CHECK_LANES
            || ev.zero_evals.len() != SAMPLEG_CHECK_LANES
            || ev.deg_evals.iter().any(|&v| v >= Q_MP12)
            || ev.zero_evals.iter().any(|&v| v >= Q_MP12)
        {
            return Err("MALFORMED_VETKD_SAMPLEG_CHECK_VECTOR".into());
        }
    }

    for c in 0..SAMPLEG_CHECK_LANES {
        let ys_deg: Vec<u32> = state
            .signer_set
            .iter()
            .map(|id| check_map[id].deg_evals[c])
            .collect();
        if !verify_degree_at_most_f(&xs, &ys_deg, f) {
            return Err("VETKD_SAMPLEG_DEGREE_CHECK_FAILED".into());
        }
        let mut zero_at_0 = 0u32;
        for &id in &state.signer_set {
            zero_at_0 = add_mp12(
                zero_at_0,
                mul_fast_mp12(lams[&id], check_map[&id].zero_evals[c]),
            );
        }
        if zero_at_0 != 0 {
            return Err("VETKD_SAMPLEG_NORM_OR_SYNDROME_CHECK_FAILED".into());
        }
    }

    let slot = rep.load_slot_clone(state.slot_id)?;
    let lam_self = lams[&rep.node_id];
    let mut delta_i_vec = Vec::with_capacity(VETKD_M1_MP12);
    for col in 0..VETKD_M1_MP12 {
        let mut p = [0u32; MP12_N];
        for m in 0..MP12_N {
            let diff = sub_mp12(state.z_eval_at_self[col][m], slot.b_mask_polys[col][m]);
            p[m] = mul_fast_mp12(lam_self, diff);
        }
        delta_i_vec.push(PolyMp12(p));
        state.z_eval_at_self[col].zeroize();
    }
    Ok(pack_poly_slice_mp12_30(&delta_i_vec))
}

/// Sums `t` signers' `28,800`-byte `\delta_i` shares into `\Delta = z - b_{slot} mod Q_MP12` (`VK-01`).
pub fn combine_vetkd_delta_z_shares(
    delta_shares: &BTreeMap<NodeId, Vec<u8>>,
    signer_set: &[NodeId],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let sorted_s = canonicalize_sample_g_signers(signer_set)?;
    if delta_shares.len() != sorted_s.len() {
        return Err("VETKD_DELTA_Z_SHARE_COUNT_MISMATCH".into());
    }
    let mut acc = vec![PolyMp12::ZERO; VETKD_M1_MP12];
    for &id in &sorted_s {
        let raw = delta_shares
            .get(&id)
            .ok_or_else(|| format!("MISSING_VETKD_DELTA_Z_SHARE: node={id}"))?;
        if raw.len() != VETKD_DELTA_Z_PACKED_BYTES {
            return Err("INVALID_VETKD_DELTA_Z_SHARE_LEN".into());
        }
        let vec_i = unpack_poly_vec_mp12_30(raw, VETKD_M1_MP12)?;
        for col in 0..VETKD_M1_MP12 {
            acc[col] = acc[col].add(&vec_i[col]);
        }
    }
    let packed = pack_poly_slice_mp12_30(&acc);
    let digest = compute_vetkd_delta_z_digest(&packed);
    Ok((packed, digest))
}

/// Executes the active-secure Oblivious `SampleG` MPC protocol across `signer_set` (`R2-VK-01`, `R2-VK-04`).
///
/// Guarantees honest-majority (`<= f = (t - 1) / 2` active malicious signers) privacy with
/// zero coalition knowledge of `z`, exact `|S| == mpk.threshold` enforcement, and 6-lane active
/// polynomial inner-product verification before opening `\Delta = (z - b_{slot}) mod Q_MP12`.
pub fn run_quorum_distributed_sample_g<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    rng: &mut R,
) -> Result<(Vec<u8>, [u8; 32]), String> {
    crate::mp12_mpc::run_quorum_oblivious_sample_g(
        reps,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        rng,
    )
}

struct ComputedShareWitness {
    slot_id: u64,
    lam: u32,
    delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]>,
    y_share_polys: Box<[[u32; MP12_N]; VETKD_SK_POLYS_MP12]>,
    r_tpk_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]>,
    e_u_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]>,
    e_v_polys: Box<[[i8; MP12_N]; VETKD_TPK_COLS]>,
    u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]>,
    v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]>,
    enc_share: ReplicaEncryptedVetKdShare,
}

impl Drop for ComputedShareWitness {
    fn drop(&mut self) {
        for p in self.y_share_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.r_tpk_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.e_u_polys.iter_mut() {
            p.zeroize();
        }
        for p in self.e_v_polys.iter_mut() {
            p.zeroize();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_replica_encrypted_share_with_delta(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    is_dispute_proof: bool,
) -> Result<ComputedShareWitness, String> {
    if enforced_scope.is_empty() || enforced_identity.is_empty() {
        return Err("EMPTY_VETKD_SCOPE_OR_IDENTITY".into());
    }
    if delta_z_packed.len() != VETKD_DELTA_Z_PACKED_BYTES {
        return Err("INVALID_VETKD_DELTA_Z_PACKED_LEN".into());
    }
    if let Some(ct) = ciphertext {
        ct.validate_structure(enforced_scope, enforced_identity)?;
    }
    // `R2-VK-04`: Enforce exact `|S| == mpk.threshold` on all live derivations (only the single-node
    // reshare self-test slot uses a 1-member signer set).
    if slot_id != VETKD_RESHARE_SELFTEST_SLOT_ID && signer_set.len() != rep.mpk.threshold {
        return Err(format!(
            "VETKD_SIGNER_SET_THRESHOLD_MISMATCH: got {}, expected threshold {}",
            signer_set.len(),
            rep.mpk.threshold
        ));
    }
    let lams = lagrange_mp12_at_zero(signer_set)?;
    let Some(&lam) = lams.get(&rep.node_id) else {
        return Err(format!("REPLICA_NOT_IN_SIGNER_SET: node_id={}", rep.node_id));
    };

    let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    if slot_id != VETKD_RESHARE_SELFTEST_SLOT_ID {
        let mut rt = rep.runtime_slots.lock().unwrap();
        if let Some(&(bound_sid, bound_digest)) = rt.consumed_slots.get(&slot_id) {
            if bound_sid != session_id || !ct_eq_bytes(&bound_digest, &delta_z_digest) {
                return Err(format!("VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id={slot_id}"));
            }
            if !is_dispute_proof {
                // Idempotent replay of the exact same `(session_id, delta_z_digest)` is permitted,
                // whereas any distinct session or delta_z was rejected above.
            }
        } else {
            rt.consumed_slots
                .insert(slot_id, (session_id, delta_z_digest));
        }
    }

    let slot = rep.load_slot_clone(slot_id)?;
    let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
    let mut delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|n| delta_vec[n].0);

    // Public algebraic syndrome consistency check: `G * \Delta + \tilde{v}_{off} == u_{id} mod Q_MP12`!
    let u_id =
        hash_identity_to_syndrome_mp12(&rep.mpk.mpk_digest, enforced_scope, enforced_identity);
    let v_tilde_vec = unpack_poly_vec_mp12_30(&slot.v_off_packed, VETKD_K_MP12)?;
    let g_delta = gadget_mul_modq(&delta_z_modq);
    for row in 0..VETKD_K_MP12 {
        if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
            delta_z_modq.zeroize();
            return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
        }
    }

    // Compute `y_0^{(i)} = lam * \tilde{p}_0^{(i)} + lam * (R^{(i)} * \Delta)` and
    // `y_1^{(i)} = lam * \tilde{p}_1^{(i)} + lam * \Delta`:
    let delta_ntt: [NttPolyMp12; VETKD_M1_MP12] =
        core::array::from_fn(|n| PolyMp12(delta_z_modq[n]).ntt());
    let mut y_share_polys: Box<[[u32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0u32; MP12_N]);
    for l in 0..VETKD_M0_MP12 {
        let mut rz_ntt = NttPolyMp12::ZERO;
        for n in 0..VETKD_M1_MP12 {
            let r_ntt = PolyMp12(rep.r_trap_share[l][n]).ntt();
            rz_ntt.add_assign(&r_ntt.pointwise_mul(&delta_ntt[n]));
        }
        let rz = rz_ntt.inv_ntt();
        for m in 0..MP12_N {
            y_share_polys[l][m] = add_mp12(
                mul_fast_mp12(lam, slot.perturb_polys[l][m]),
                mul_fast_mp12(lam, rz.0[m]),
            );
        }
    }
    for n in 0..VETKD_M1_MP12 {
        for m in 0..MP12_N {
            y_share_polys[VETKD_M0_MP12 + n][m] = add_mp12(
                mul_fast_mp12(lam, slot.perturb_polys[VETKD_M0_MP12 + n][m]),
                mul_fast_mp12(lam, delta_z_modq[n][m]),
            );
        }
    }

    // Derive deterministic secret-salted dense ternary transport coins (`VK-02`, `VK-06`) so dispute
    // proving reproduces the exact optimistic `(U_i, V_i)` ciphertext without storing extra RAM state:
    let mut h_coin = Sha3_256::new();
    h_coin.update(b"QTN-VETKD-TPK-COINS-V4|");
    h_coin.update(&slot.salt_perturb);
    h_coin.update(rep.node_id.to_be_bytes());
    h_coin.update(rep.epoch.to_be_bytes());
    h_coin.update(session_id.to_be_bytes());
    h_coin.update(slot_id.to_be_bytes());
    h_coin.update(&delta_z_digest);
    h_coin.update(&*tpk.rho_tpk);
    h_coin.update((tpk.b_tpk_packed.len() as u64).to_be_bytes());
    h_coin.update(&tpk.b_tpk_packed);
    let mut coin_seed: [u8; 32] = h_coin.finalize();
    use rand::SeedableRng;
    let mut coin_rng = rand_chacha::ChaCha20Rng::from_seed(coin_seed);
    coin_seed.zeroize();

    let r_tpk_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));
    let e_u_polys: Box<[[i8; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));
    let e_v_polys: Box<[[i8; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|_| sample_dense_ternary_poly_rng(&mut coin_rng));

    let b_polys = unpack_poly_vec_mp12_30(&tpk.b_tpk_packed, VETKD_TPK_BLOCKS * VETKD_K_TPK)?;
    let mut ha = Shake256::default();
    ha.update(b"QTN-VETKD-TPK-A-V3|");
    ha.update(&*tpk.rho_tpk);
    let mut xofa = ha.finalize_xof();
    let a_base: [PolyMp12; VETKD_K_TPK] =
        core::array::from_fn(|_| sample_uniform_poly_xof(&mut xofa));

    let ar = rlwe2048_mul(&a_base, &r_tpk_polys);
    let mut u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]> = box_array([0u32; MP12_N]);
    let mut u_vec = Vec::with_capacity(VETKD_K_TPK);
    for k in 0..VETKD_K_TPK {
        let eu = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_u_polys[k][m] as i64)));
        let uk = ar[k].add(&eu);
        u_ct_polys[k] = uk.0;
        u_vec.push(uk);
    }

    let delta_u32 = VETKD_TPK_DELTA as u32;
    let shift_const = mul_fast_mp12(16384, delta_u32);
    let mut v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> = box_array([0u32; MP12_N]);
    let mut v_vec = Vec::with_capacity(VETKD_TPK_COLS);
    for blk in 0..VETKD_TPK_BLOCKS {
        let b_blk: [PolyMp12; VETKD_K_TPK] =
            core::array::from_fn(|u| b_polys[blk * VETKD_K_TPK + u]);
        let br = rlwe2048_mul(&b_blk, &r_tpk_polys);
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for c in 0..col_count {
            let j = col_start + c;
            let ev = PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_v_polys[j][m] as i64)));
            let mut vj = br[c].add(&ev);
            let sk_idx = j / 2;
            let is_hi = j % 2 == 1;
            for m in 0..MP12_N {
                let limb15 = if is_hi {
                    y_share_polys[sk_idx][m] >> 15
                } else {
                    y_share_polys[sk_idx][m] & 0x7FFF
                };
                let scaled = sub_mp12(mul_fast_mp12(delta_u32, limb15), shift_const);
                vj.0[m] = add_mp12(vj.0[m], scaled);
            }
            v_ct_polys[j] = vj.0;
            v_vec.push(vj);
        }
    }

    let enc_share = ReplicaEncryptedVetKdShare {
        node_id: rep.node_id,
        session_id,
        u_packed: ByteBuf::from(pack_poly_slice_mp12_30(&u_vec)),
        v_packed: ByteBuf::from(pack_poly_slice_mp12_30(&v_vec)),
        replica_sig: ByteBuf::new(),
        slot_id,
        anchor_opening: None,
        session_aux_commitment: ByteArray::new([0u8; 32]),
        quotient_commitment: ByteArray::new([0u8; 32]),
        stark_proof: ByteBuf::new(),
    };
    Ok(ComputedShareWitness {
        slot_id,
        lam,
        delta_z_modq,
        y_share_polys,
        r_tpk_polys,
        e_u_polys,
        e_v_polys,
        u_ct_polys,
        v_ct_polys,
        enc_share,
    })
}

/// Fast optimistic (`0`-STARK, `< 1.5 ms`) encrypted share derivation given one-time-pad-masked `\Delta` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_derive_encrypted_vetkd_share_with_delta(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
) -> Result<ReplicaEncryptedVetKdShare, String> {
    let computed = compute_replica_encrypted_share_with_delta(
        rep,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        false,
    )?;
    Ok(computed.enc_share.clone())
}

/// Runs 3-step Distributed Secret `SampleG` + optimistic encrypted share derivation across `signer_set` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn derive_quorum_encrypted_vetkd_shares<R: Rng>(
    reps: &BTreeMap<NodeId, ReplicaVetKdShare>,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    rng: &mut R,
) -> Result<(Vec<ReplicaEncryptedVetKdShare>, Vec<u8>), String> {
    if let Some(ct) = ciphertext {
        ct.validate_structure(enforced_scope, enforced_identity)?;
    }
    let (delta_z_packed, _) = run_quorum_distributed_sample_g(
        reps,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        rng,
    )?;
    let mut shares = Vec::with_capacity(signer_set.len());
    for &id in signer_set {
        let rep = reps
            .get(&id)
            .ok_or_else(|| format!("UNKNOWN_VETKD_REPLICA: {id}"))?;
        shares.push(replica_derive_encrypted_vetkd_share_with_delta(
            rep,
            signer_set,
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            ciphertext,
            tpk,
            &delta_z_packed,
        )?);
    }
    Ok((shares, delta_z_packed))
}

/// Deterministic context digest binding standalone/gateway `ReplicaEncryptedVetKdShare` STARK dispute proofs (`VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn derive_standalone_vetkd_context_digest(
    mpk_digest: &[u8; 32],
    epoch: u64,
    session_id: u64,
    slot_id: u64,
    signer_set: &[NodeId],
    enforced_scope: &str,
    enforced_identity: &str,
    tpk: &PqTransportPublicKey,
    delta_z_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-VETKD-STANDALONE-SHARE-PROOF-V4|");
    h.update(mpk_digest);
    h.update(epoch.to_be_bytes());
    h.update(session_id.to_be_bytes());
    h.update(slot_id.to_be_bytes());
    h.update((signer_set.len() as u32).to_be_bytes());
    for &id in signer_set {
        h.update(id.to_be_bytes());
    }
    h.update((enforced_scope.len() as u32).to_be_bytes());
    h.update(enforced_scope.as_bytes());
    h.update((enforced_identity.len() as u32).to_be_bytes());
    h.update(enforced_identity.as_bytes());
    h.update(&*tpk.rho_tpk);
    h.update((tpk.b_tpk_packed.len() as u64).to_be_bytes());
    h.update(&tpk.b_tpk_packed);
    h.update(delta_z_digest);
    h.finalize()
}

/// Dispute-only standalone `112 x 4,096` Plonky3 `VetKdExtractShareAir` prover given `\Delta` (`VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_prove_standalone_vetkd_share_with_delta<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    rng: &mut R,
) -> Result<ReplicaEncryptedVetKdShare, String> {
    let delta_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let context_digest = derive_standalone_vetkd_context_digest(
        &rep.mpk.mpk_digest,
        rep.epoch,
        session_id,
        slot_id,
        signer_set,
        enforced_scope,
        enforced_identity,
        tpk,
        &delta_digest,
    );
    let (enc_share, _, _, _, _) = replica_prove_dispute_vetkd_share_with_delta(
        rep,
        context_digest,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        rng,
    )?;
    Ok(enc_share)
}

/// Verifies a replica's dispute `VetKdExtractShareAir` STARK proof, anchor slot opening, and
/// `G * \Delta + \tilde{v}_{off} == u_{id}` against `expected_anchor_commitment` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn verify_replica_vetkd_share_proof_with_delta(
    mpk: &VetKdIbeMasterPublicKeyV3,
    epoch: u64,
    expected_anchor_commitment: &[u8; 32],
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    share: &ReplicaEncryptedVetKdShare,
) -> Result<(), String> {
    if delta_z_packed.len() != VETKD_DELTA_Z_PACKED_BYTES {
        return Err("INVALID_VETKD_DELTA_Z_PACKED_LEN".into());
    }
    if share.slot_id != slot_id || share.stark_proof.is_empty() {
        return Err("MISSING_OR_MISMATCHED_VETKD_STARK_PROOF".into());
    }
    if share.stark_proof.len() > MAX_VETKD_STARK_PROOF_BYTES {
        return Err("OVERSIZED_VETKD_STARK_PROOF".into());
    }
    let Some(ref opening) = share.anchor_opening else {
        return Err("MISSING_VETKD_ANCHOR_SLOT_OPENING".into());
    };
    opening.verify_against_commitment(epoch, share.node_id, expected_anchor_commitment, slot_id)?;

    let lams = lagrange_mp12_at_zero(signer_set)?;
    let Some(&lam) = lams.get(&share.node_id) else {
        return Err("VETKD_CONTRIBUTOR_NOT_IN_SIGNER_SET".into());
    };
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let (a_tpk_polys, b_tpk_polys) = expand_transport_public_key_matrices(tpk)?;
    let yr_vec = unpack_poly_vec_mp12_30(&opening.yr_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let zr_vec =
        unpack_poly_vec_mp12_30(&opening.zr_packed, VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12)?;
    let v_tilde_vec = unpack_poly_vec_mp12_30(&opening.v_off_packed, VETKD_K_MP12)?;
    let u_ct_vec = unpack_poly_vec_mp12_30(&share.u_packed, VETKD_K_TPK)?;
    let v_ct_vec = unpack_poly_vec_mp12_30(&share.v_packed, VETKD_TPK_COLS)?;
    let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
    let delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|n| delta_vec[n].0);

    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, enforced_scope, enforced_identity);
    let g_delta = gadget_mul_modq(&delta_z_modq);
    for row in 0..VETKD_K_MP12 {
        if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
            return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
        }
    }

    let mut yr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            yr_polys[r][c] = yr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let mut zr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for c in 0..VETKD_M1_MP12 {
            zr_polys[r][c] = zr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let u_ct_polys: Box<[[u32; MP12_N]; VETKD_K_TPK]> =
        box_array_from_fn(|k| u_ct_vec[k].0);
    let v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|j| v_ct_vec[j].0);

    let delta_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let context_digest = derive_standalone_vetkd_context_digest(
        &mpk.mpk_digest,
        epoch,
        session_id,
        slot_id,
        signer_set,
        enforced_scope,
        enforced_identity,
        tpk,
        &delta_digest,
    );
    let stmt = VetKdExtractStatementV3 {
        context_digest,
        epoch,
        session_id,
        perturb_slot_id: slot_id,
        node_id: share.node_id,
        mu_lagrange: lam,
        lambda_lagrange: lam,
        a0_polys: &pub_mats.a0,
        a_bind_polys: &pub_mats.a_bind,
        a_pad_polys: &pub_mats.a_pad,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &delta_z_modq,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &u_ct_polys,
        v_ct_polys: &v_ct_polys,
        epoch_pad_commitment: *opening.epoch_pad_commitment,
        perturbation_commitment: *opening.perturb_commitment,
        session_aux_commitment: *share.session_aux_commitment,
        quotient_commitment: *share.quotient_commitment,
    };
    qtn_zk::verify_vetkd_extract_share(&stmt, &share.stark_proof)
}

/// Dispute-only Plonky3 `112 x 4,096` `VetKdExtractShareAir` prover given `\Delta = z - b_{slot} mod Q` (`VK-01`, `VK-06`).
#[allow(clippy::too_many_arguments)]
pub fn replica_prove_dispute_vetkd_share_with_delta<R: Rng>(
    rep: &ReplicaVetKdShare,
    context_digest: [u8; 32],
    signer_set: &[NodeId],
    session_id: u64,
    slot_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: Option<&VetKdIbeCiphertextV3>,
    tpk: &PqTransportPublicKey,
    delta_z_packed: &[u8],
    rng: &mut R,
) -> Result<
    (
        ReplicaEncryptedVetKdShare,
        VetKdAnchorSlotOpeningV3,
        [u8; 32],
        [u8; 32],
        Vec<u8>,
    ),
    String,
> {
    let computed = compute_replica_encrypted_share_with_delta(
        rep,
        signer_set,
        session_id,
        slot_id,
        enforced_scope,
        enforced_identity,
        ciphertext,
        tpk,
        delta_z_packed,
        true,
    )?;
    let pub_mats = expand_mp12_public_matrices(&rep.mpk.rho_a);
    let (a_tpk_polys, b_tpk_polys) = expand_transport_public_key_matrices(tpk)?;
    let yr_vec = unpack_poly_vec_mp12_30(&rep.public_anchor.yr_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let zr_vec =
        unpack_poly_vec_mp12_30(&rep.public_anchor.zr_packed, VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12)?;
    let mut yr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_K_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            yr_polys[r][c] = yr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }
    let mut zr_polys: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for c in 0..VETKD_M1_MP12 {
            zr_polys[r][c] = zr_vec[r * VETKD_M1_MP12 + c].0;
        }
    }

    let slot = rep.load_slot_clone(computed.slot_id)?;
    let mut pad_trits = pack_pad_trit_polys_canonical(&rep.s_pad, &rep.e_pad);
    // `V01`: Derive dispute commitment salts deterministically from the replica's secret slot salt
    // and exact canonical statement/output bytes so honest dispute retries are bit-for-bit identical
    // and can never trigger false equivocation slashing.
    let _ = rng;
    let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
    let mut salt_xof = Shake256::default();
    salt_xof.update(b"QTN-VETKD-DISPUTE-SALTS-V5|");
    salt_xof.update(&slot.salt_perturb);
    salt_xof.update(&rep.epoch.to_be_bytes());
    salt_xof.update(&session_id.to_be_bytes());
    salt_xof.update(&computed.slot_id.to_be_bytes());
    salt_xof.update(&rep.node_id.to_be_bytes());
    salt_xof.update(&context_digest);
    salt_xof.update(&delta_z_digest);
    salt_xof.update(&computed.enc_share.u_packed);
    salt_xof.update(&computed.enc_share.v_packed);
    let mut salt_reader = salt_xof.finalize_xof();
    let mut salt_aux0 = [0u8; 32];
    let mut salt_quot = [0u8; 32];
    salt_reader.read(&mut salt_aux0);
    salt_reader.read(&mut salt_quot);

    let stmt = VetKdExtractStatementV3 {
        context_digest,
        epoch: rep.epoch,
        session_id,
        perturb_slot_id: computed.slot_id,
        node_id: rep.node_id,
        mu_lagrange: computed.lam,
        lambda_lagrange: computed.lam,
        a0_polys: &pub_mats.a0,
        a_bind_polys: &pub_mats.a_bind,
        a_pad_polys: &pub_mats.a_pad,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &computed.delta_z_modq,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &computed.u_ct_polys,
        v_ct_polys: &computed.v_ct_polys,
        epoch_pad_commitment: *rep.public_anchor.epoch_pad_commitment,
        perturbation_commitment: slot.perturbation_commitment,
        session_aux_commitment: [0u8; 32],
        quotient_commitment: [0u8; 32],
    };
    let wit = VetKdExtractWitnessV3 {
        pad_trit_polys: &pad_trits,
        salt_pad: &rep.salt_pad,
        r_tpk_polys: &computed.r_tpk_polys,
        e_u_polys: &computed.e_u_polys,
        e_v_polys: &computed.e_v_polys,
        y_share_polys: &computed.y_share_polys,
        salt_aux0: &salt_aux0,
        perturb_polys: &slot.perturb_polys,
        salt_perturb: &slot.salt_perturb,
        salt_quot: &salt_quot,
    };
    let res = prove_vetkd_extract_share(&stmt, &wit);
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }
    salt_aux0.zeroize();
    salt_quot.zeroize();
    let (aux0_com, quot_com, proof) = res?;
    let opening = rep.public_anchor.open_slot(computed.slot_id)?;
    let mut enc = computed.enc_share.clone();
    enc.slot_id = computed.slot_id;
    enc.anchor_opening = Some(opening.clone());
    enc.session_aux_commitment = ByteArray::new(aux0_com);
    enc.quotient_commitment = ByteArray::new(quot_com);
    enc.stark_proof = ByteBuf::from(proof.clone());
    Ok((enc, opening, aux0_com, quot_com, proof))
}

/// Homomorphically sums `threshold` distinct replicas' encrypted key shares `(U_i, V_i)` mod `Q_MP12`.
pub fn aggregate_encrypted_vetkd_shares(
    shares: &[ReplicaEncryptedVetKdShare],
    threshold: usize,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    if shares.len() != threshold || !(2..=MAX_VETKD_THRESHOLD).contains(&threshold) {
        return Err(format!(
            "INVALID_VETKD_AGGREGATE_COUNT: got {}, expected threshold {threshold} (max {MAX_VETKD_THRESHOLD})",
            shares.len()
        ));
    }
    let mut seen_nodes = BTreeSet::new();
    let mut u_sum = vec![PolyMp12::ZERO; VETKD_K_TPK];
    let mut v_sum = vec![PolyMp12::ZERO; VETKD_TPK_COLS];
    for sh in shares {
        if !seen_nodes.insert(sh.node_id) {
            return Err(format!("DUPLICATE_VETKD_REPLICA_SHARE: {}", sh.node_id));
        }
        let u_i = unpack_poly_vec_mp12_30(&sh.u_packed, VETKD_K_TPK)?;
        let v_i = unpack_poly_vec_mp12_30(&sh.v_packed, VETKD_TPK_COLS)?;
        for k in 0..VETKD_K_TPK {
            u_sum[k] = u_sum[k].add(&u_i[k]);
        }
        for j in 0..VETKD_TPK_COLS {
            v_sum[j] = v_sum[j].add(&v_i[j]);
        }
    }
    Ok(AggregatedEncryptedVetKdShare {
        u_sum_packed: ByteBuf::from(pack_poly_slice_mp12_30(&u_sum)),
        v_sum_packed: ByteBuf::from(pack_poly_slice_mp12_30(&v_sum)),
        share_count: threshold as u32,
    })
}

/// Decrypts an [`AggregatedEncryptedVetKdShare`] using `tsk`, recovers `sk_id ∈ R^{42}`, and
/// executes the 0-STARK algebraic self-check `[A_0 | B] * sk_id ≡ H_id (mod Q_MP12)` +
/// `||sk_id||_∞ <= 1,125,000` before returning the reusable offline [`VetKdDerivedIdentityKeyV3`].
pub fn client_recover_and_verify_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    canister_scope: &str,
    identity: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    // `R2-VK-04`: Enforce exact `share_count == mpk.threshold` before transport uncentering!
    agg.validate_for_threshold(mpk.threshold)?;
    let u_vec = unpack_poly_vec_mp12_30(&agg.u_sum_packed, VETKD_K_TPK)?;
    let v_vec = unpack_poly_vec_mp12_30(&agg.v_sum_packed, VETKD_TPK_COLS)?;
    let u_arr: [PolyMp12; VETKD_K_TPK] = core::array::from_fn(|k| u_vec[k]);

    let mut limb15_sums: Box<[[i64; MP12_N]; VETKD_TPK_COLS]> = box_array([0i64; MP12_N]);
    let delta_i64 = VETKD_TPK_DELTA as i64;
    let uncenter_offset = (agg.share_count as i64) * 16384;

    for blk in 0..VETKD_TPK_BLOCKS {
        let us = rlwe2048_mul(&u_arr, &tsk.s_blocks[blk]);
        let col_start = blk * VETKD_K_TPK;
        let col_count = (VETKD_TPK_COLS - col_start).min(VETKD_K_TPK);
        for c in 0..col_count {
            let j = col_start + c;
            let diff = v_vec[j].sub(&us[c]);
            for m in 0..MP12_N {
                let centered = center_mp12(diff.0[m]) as i64;
                // Nearest integer division `round(centered / 1536)`:
                let rounded = if centered >= 0 {
                    (centered + delta_i64 / 2) / delta_i64
                } else {
                    (centered - delta_i64 / 2) / delta_i64
                };
                limb15_sums[j][m] = rounded + uncenter_offset;
            }
        }
    }

    let mut sk_signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
    for k in 0..VETKD_SK_POLYS_MP12 {
        for m in 0..MP12_N {
            let s_lo = limb15_sums[2 * k][m];
            let s_hi = limb15_sums[2 * k + 1][m];
            let combined_mod_q = signed_to_mp12(s_lo + (s_hi << 15));
            sk_signed[k][m] = center_mp12(combined_mod_q);
        }
    }
    for p in limb15_sums.iter_mut() {
        p.zeroize();
    }

    build_derived_identity_key(mpk, canister_scope, identity, sk_signed)
}

/// Packs `sk_signed ∈ R^{42}` (`|coeff| <= VETKD_BETA_SK = 1,125,000`) into exact 22-bit
/// offset-binary form (`u = (coeff + VETKD_BETA_SK) as u32 ∈ [0, 2,250,000] < 2^22`, `29,568 B`).
pub fn pack_sk_signed_22bit(
    sk_signed: &[[i32; MP12_N]; VETKD_SK_POLYS_MP12],
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(VETKD_PACKED_SK_22BIT_BYTES);
    let mut bit_buf = 0u64;
    let mut bit_len = 0u32;
    for poly in sk_signed.iter() {
        for &coeff in poly.iter() {
            if coeff < -VETKD_BETA_SK || coeff > VETKD_BETA_SK {
                return Err("VETKD_SK_NORM_EXCEEDED".into());
            }
            let u = (coeff + VETKD_BETA_SK) as u64;
            bit_buf |= (u & 0x3F_FFFF) << bit_len;
            bit_len += 22;
            while bit_len >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bit_len -= 8;
            }
        }
    }
    debug_assert_eq!(bit_len, 0);
    debug_assert_eq!(out.len(), VETKD_PACKED_SK_22BIT_BYTES);
    Ok(out)
}

/// Unpacks a `29,568`-byte 22-bit offset-binary buffer into `sk_signed ∈ R^{42}`, enforcing
/// `|coeff| <= VETKD_BETA_SK`.
pub fn unpack_sk_signed_22bit(
    packed: &[u8],
) -> Result<Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]>, String> {
    if packed.len() != VETKD_PACKED_SK_22BIT_BYTES {
        return Err(format!(
            "INVALID_PACKED_SK_22BIT_LEN: expected {VETKD_PACKED_SK_22BIT_BYTES}, got {}",
            packed.len()
        ));
    }
    let mut sk_signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
    let mut bit_buf = 0u64;
    let mut bit_len = 0u32;
    let mut byte_idx = 0usize;
    let max_u = (2 * VETKD_BETA_SK) as u32;
    for k in 0..VETKD_SK_POLYS_MP12 {
        for m in 0..MP12_N {
            while bit_len < 22 {
                bit_buf |= (packed[byte_idx] as u64) << bit_len;
                bit_len += 8;
                byte_idx += 1;
            }
            let u = (bit_buf & 0x3F_FFFF) as u32;
            bit_buf >>= 22;
            bit_len -= 22;
            if u > max_u {
                sk_signed.zeroize();
                return Err("VETKD_PACKED_SK_22BIT_COEFF_OUT_OF_RANGE".into());
            }
            sk_signed[k][m] = (u as i32) - VETKD_BETA_SK;
        }
    }
    Ok(sk_signed)
}

/// Compact 22-bit wire envelope (`~29.0 KiB`) for publicly archived identity private keys
/// (`PublicTimelockKeyRecord` in `NS_BEACON` and HTTP `GET /chain/timelock/utc/{secs}`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PackedVetKdIdentityKeyV3 {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub canister_scope: String,
    #[cbor(key = 4)]
    pub identity: String,
    #[cbor(key = 5)]
    pub sk_packed_22bit: ByteBuf,
}

impl PackedVetKdIdentityKeyV3 {
    pub fn from_derived_key(sk: &VetKdDerivedIdentityKeyV3) -> Result<Self, String> {
        let id_str = core::str::from_utf8(&sk.sub_identity)
            .map_err(|_| "VETKD_IDENTITY_NOT_UTF8".to_string())?;
        let mut sk_signed = sk.reconstruct_sk_signed();
        let packed_res = pack_sk_signed_22bit(&sk_signed);
        for p in sk_signed.iter_mut() {
            p.zeroize();
        }
        Ok(Self {
            version: 4,
            mpk_digest: ByteArray::new(sk.mpk_digest),
            canister_scope: sk.canister_scope.clone(),
            identity: id_str.to_string(),
            sk_packed_22bit: ByteBuf::from(packed_res?),
        })
    }

    pub fn into_verified_key(
        &self,
        mpk: &VetKdIbeMasterPublicKeyV3,
    ) -> Result<VetKdDerivedIdentityKeyV3, String> {
        if self.version != 4 || self.mpk_digest != mpk.mpk_digest {
            return Err("PACKED_SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into());
        }
        let sk_signed = unpack_sk_signed_22bit(&self.sk_packed_22bit)?;
        build_derived_identity_key(mpk, &self.canister_scope, &self.identity, sk_signed)
    }
}

impl VetKdDerivedIdentityKeyV3 {
    /// Reconstructs centered time-domain `sk_signed ∈ R^{42}` on demand from `sk_ntt_mont_centered` (`VK-10`).
    pub fn reconstruct_sk_signed(&self) -> Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> {
        let mut out: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> = box_array([0i32; MP12_N]);
        let mut ntt_buf = [0u32; MP12_N];
        for k in 0..VETKD_SK_POLYS_MP12 {
            for s in 0..MP12_N {
                ntt_buf[s] =
                    canon_signed_2q_mp12(mont_reduce_signed_mp12(self.sk_ntt_mont_centered[k][s] as i64));
            }
            inv_ntt256_in_place(&mut ntt_buf);
            for m in 0..MP12_N {
                out[k][m] = center_mp12(ntt_buf[m]);
            }
        }
        ntt_buf.zeroize();
        out
    }

    /// Canonical SHA3-256 digest of this verified identity private key (`sk_id ∈ R^{42}`).
    pub fn canonical_sk_digest(&self) -> Result<[u8; 32], String> {
        let mut sk_signed = self.reconstruct_sk_signed();
        let packed_res = pack_sk_signed_22bit(&sk_signed);
        for p in sk_signed.iter_mut() {
            p.zeroize();
        }
        let mut packed = Zeroizing::new(packed_res?);
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SK-DIGEST-V1|");
        h.update(&self.mpk_digest);
        h.update(&self.scope_digest);
        h.update((self.sub_identity.len() as u32).to_be_bytes());
        h.update(&self.sub_identity);
        h.update(&*packed);
        packed.zeroize();
        Ok(h.finalize())
    }

    /// Serializes this verified identity key into the compact 22-bit CBOR format (`version = 4`,
    /// `~29.0 KiB`), compatible with [`Self::from_cbor_bytes`].
    pub fn to_compact_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        let packed = PackedVetKdIdentityKeyV3::from_derived_key(self)?;
        cbor2::to_canonical_vec(&packed)
            .map_err(|e| format!("ENCODE_COMPACT_SK_ID_CBOR_FAILED: {e}"))
    }

    /// Serializes this verified offline identity key (`sk_id ∈ R^{42}`) to canonical RFC 8949 CBOR
    /// (`~40.4 KiB` bit-packed `960 B`/poly) for local `0600` persistence and infinite offline reuse.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>, String> {
        #[derive(Cbor)]
        struct SkIdWire<'a> {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            mpk_digest: ByteArray<32>,
            #[cbor(key = 3)]
            canister_scope: &'a str,
            #[cbor(key = 4)]
            identity: &'a str,
            #[cbor(key = 5)]
            sk_packed: ByteBuf,
        }
        impl Drop for SkIdWire<'_> {
            fn drop(&mut self) {
                self.sk_packed.as_mut().zeroize();
            }
        }
        let id_str = core::str::from_utf8(&self.sub_identity)
            .map_err(|_| "VETKD_IDENTITY_NOT_UTF8".to_string())?;
        let mut sk_signed = self.reconstruct_sk_signed();
        let mut polys = Vec::with_capacity(VETKD_SK_POLYS_MP12);
        for k in 0..VETKD_SK_POLYS_MP12 {
            let mut p = PolyMp12::ZERO;
            for m in 0..MP12_N {
                p.0[m] = signed_to_mp12(sk_signed[k][m] as i64);
            }
            sk_signed[k].zeroize();
            polys.push(p);
        }
        let mut packed = Zeroizing::new(pack_poly_slice_mp12_30(&polys));
        for p in &mut polys {
            p.0.zeroize();
        }
        let wire = SkIdWire {
            version: 3,
            mpk_digest: ByteArray::new(self.mpk_digest),
            canister_scope: &self.canister_scope,
            identity: id_str,
            sk_packed: ByteBuf::from(core::mem::take(&mut *packed)),
        };
        cbor2::to_canonical_vec(&wire).map_err(|e| format!("ENCODE_SK_ID_CBOR_FAILED: {e}"))
    }

    /// Loads and re-verifies `[A_0 | B] * sk_id ≡ H_id (mod Q_MP12)` + `||sk_id||_∞ <= VETKD_BETA_SK`
    /// + `||sk_id||_2^2 <= VETKD_MAX_SK_L2_SQ` from canonical RFC 8949 CBOR bytes (`version = 3`
    /// 30-bit or `version = 4` compact 22-bit [`PackedVetKdIdentityKeyV3`]).
    pub fn from_cbor_bytes(
        mpk: &VetKdIbeMasterPublicKeyV3,
        bytes: &[u8],
    ) -> Result<Self, String> {
        #[derive(Cbor)]
        struct SkIdWire {
            #[cbor(key = 1)]
            version: u8,
            #[cbor(key = 2)]
            mpk_digest: ByteArray<32>,
            #[cbor(key = 3)]
            canister_scope: String,
            #[cbor(key = 4)]
            identity: String,
            #[cbor(key = 5)]
            sk_packed: ByteBuf,
        }
        impl Drop for SkIdWire {
            fn drop(&mut self) {
                self.sk_packed.as_mut().zeroize();
            }
        }
        let w: SkIdWire =
            cbor2::from_slice(bytes).map_err(|e| format!("DECODE_SK_ID_CBOR_FAILED: {e}"))?;
        if w.mpk_digest != mpk.mpk_digest {
            return Err("SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into());
        }
        let sk_signed = match w.version {
            3 => {
                let mut polys = unpack_poly_vec_mp12_30(&w.sk_packed, VETKD_SK_POLYS_MP12)?;
                let mut signed: Box<[[i32; MP12_N]; VETKD_SK_POLYS_MP12]> =
                    box_array([0i32; MP12_N]);
                for k in 0..VETKD_SK_POLYS_MP12 {
                    for m in 0..MP12_N {
                        signed[k][m] = center_mp12(polys[k].0[m]);
                    }
                    polys[k].0.zeroize();
                }
                signed
            }
            4 => unpack_sk_signed_22bit(&w.sk_packed)?,
            _ => return Err("SK_ID_MPK_DIGEST_OR_VERSION_MISMATCH".into()),
        };
        build_derived_identity_key(mpk, &w.canister_scope, &w.identity, sk_signed)
    }
}

/// Offline sender helper scoped directly to a [`VetKdIdentityScope`] (`AccountPrivate`,
/// `VerifiedDomain`, or `TimeLock`) + `sub_identity` (`0` STARK, `0` Gas, `0` RPC).
pub fn vetkd_ibe_encrypt_scoped<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    scope: &VetKdIdentityScope,
    sub_identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> VetKdIbeCiphertextV3 {
    try_vetkd_ibe_encrypt_scoped(
        mpk,
        crate::chain_kernel::DEFAULT_CHAIN_ID,
        scope,
        sub_identity,
        plaintext,
        rng,
    )
    .expect("valid default-chain scoped vetKD encryption input")
}

pub fn try_vetkd_ibe_encrypt_scoped<R: Rng>(
    mpk: &VetKdIbeMasterPublicKeyV3,
    chain_id: &str,
    scope: &VetKdIdentityScope,
    suffix: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> Result<VetKdIbeCiphertextV3, String> {
    let (scope, identity) = scope.extraction_input(chain_id, suffix)?;
    try_vetkd_ibe_encrypt(mpk, &scope, identity, plaintext, rng)
}

/// Client-side key recovery helper scoped directly to a [`VetKdIdentityScope`] + `sub_identity`.
pub fn client_recover_scoped_identity_key(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    scope: &VetKdIdentityScope,
    sub_identity: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    client_recover_scoped_identity_key_for_chain(
        mpk,
        tsk,
        crate::chain_kernel::DEFAULT_CHAIN_ID,
        scope,
        sub_identity,
        agg,
    )
}

pub fn client_recover_scoped_identity_key_for_chain(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    chain_id: &str,
    scope: &VetKdIdentityScope,
    suffix: &str,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<VetKdDerivedIdentityKeyV3, String> {
    let (scope, identity) = scope.extraction_input(chain_id, suffix)?;
    client_recover_and_verify_identity_key(mpk, tsk, &scope, identity, agg)
}

#[test]
fn scoped_extraction_inputs_match_gateway() {
    let s = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 42,
    };
    assert_eq!(
        s.extraction_input("custom", "").unwrap(),
        ("chain:custom|timelock-utc:42".into(), "public")
    );
    assert!(s.extraction_input("custom", &"a".repeat(128)).is_ok());
    assert!(s.extraction_input("custom", &"a".repeat(129)).is_err());
    assert!(s.extraction_input("custom", "a b").is_err());
    assert!(s.extraction_input("a|b", "ok").is_err());
}

/// One-shot convenience helper: recovers and algebraically verifies `sk_id` from `agg`, then
/// decrypts `ciphertext` locally via [`vetkd_ibe_decrypt`].
pub fn client_decrypt_with_vetkd_share(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tsk: &PqTransportSecretKey,
    ciphertext: &VetKdIbeCiphertextV3,
    agg: &AggregatedEncryptedVetKdShare,
) -> Result<Vec<u8>, String> {
    let sk_id = client_recover_and_verify_identity_key(
        mpk,
        tsk,
        &ciphertext.canister_scope,
        &ciphertext.identity,
        agg,
    )?;
    vetkd_ibe_decrypt(mpk, &sk_id, ciphertext)
}

/// Forward-secret post-extraction symmetric key ratchet (`VK-12`, `ZeroizeOnDrop`).
///
/// Allows an application to derive a one-way symmetric session ratchet from [`VetKdDerivedIdentityKeyV3`]
/// (or an epoch-scoped identity such as `"inbox/2026-W50"`), immediately drop/zeroize the `48 KiB`
/// lattice key, and irreversibly erase each per-message key on advance so state compromise at step `k`
/// cannot recover keys or plaintexts from steps `< k`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct VetKdRatchetSession {
    chain_key: [u8; 32],
    step: u64,
}

impl VetKdRatchetSession {
    pub fn from_derived_identity_key(
        sk_id: &VetKdDerivedIdentityKeyV3,
        session_context: &[u8],
    ) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-RATCHET-INIT-V4|");
        h.update(&sk_id.mpk_digest);
        h.update(&sk_id.scope_digest);
        h.update(&sk_id.fo_reject_seed);
        h.update((session_context.len() as u64).to_be_bytes());
        h.update(session_context);
        Self {
            chain_key: h.finalize(),
            step: 0,
        }
    }

    pub fn current_step(&self) -> u64 {
        self.step
    }

    fn peek_next_key(&self) -> (u64, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let cur_step = self.step;
        let mut h = Shake256::default();
        h.update(b"QTN-VETKD-RATCHET-STEP-V4|");
        h.update(&self.chain_key);
        h.update(&cur_step.to_be_bytes());
        let mut xof = h.finalize_xof();
        let mut next_chain = Zeroizing::new([0u8; 32]);
        let mut msg_key = Zeroizing::new([0u8; 32]);
        xof.read(&mut *next_chain);
        xof.read(&mut *msg_key);
        (cur_step, next_chain, msg_key)
    }

    /// Advances the ratchet by one irreversible step, overwriting `chain_key` in place and returning
    /// `(step_index, zeroizing_message_key)`.
    pub fn advance_key(&mut self) -> (u64, Zeroizing<[u8; 32]>) {
        let (cur_step, next_chain, msg_key) = self.peek_next_key();
        self.chain_key.zeroize();
        self.chain_key = *next_chain;
        self.step = cur_step.saturating_add(1);
        (cur_step, msg_key)
    }

    pub fn seal_next(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), String> {
        let (step, msg_key) = self.advance_key();
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&step.to_le_bytes());
        let mut out = plaintext.to_vec();
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        let tag = cipher
            .encrypt_inout_detached((&nonce).into(), aad, out.as_mut_slice().into())
            .map_err(|_| "VETKD_RATCHET_ENCRYPT_FAILED".to_string())?;
        out.extend_from_slice(&tag);
        Ok((step, out))
    }

    /// Authenticates and decrypts the next ratchet frame atomically (`V12`): `chain_key` and `step`
    /// advance ONLY after AEAD authentication succeeds, preventing single-packet desync DoS.
    pub fn open_next(&mut self, expected_step: u64, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, String> {
        if expected_step != self.step || sealed.len() < 16 {
            return Err("VETKD_RATCHET_STEP_OR_LEN_MISMATCH".into());
        }
        let (step, next_chain, msg_key) = self.peek_next_key();
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&step.to_le_bytes());
        let ct_len = sealed.len() - 16;
        let mut buf = sealed[..ct_len].to_vec();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[ct_len..]);
        let cipher = ChaCha20Poly1305::new((&*msg_key).into());
        if cipher
            .decrypt_inout_detached((&nonce).into(), aad, buf.as_mut_slice().into(), (&tag).into())
            .is_err()
        {
            buf.zeroize();
            return Err("VETKD_RATCHET_AUTH_FAILED".into());
        }
        self.chain_key.zeroize();
        self.chain_key = *next_chain;
        self.step = step.saturating_add(1);
        Ok(buf)
    }
}

// ============================================================================
// Unit Tests (`W3A.1` + `W3A.3` Verification Gates)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::setup_pairwise_prf_network;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::time::Instant;

    #[test]
    fn offline_ibe_10k_reuse_latency_and_cca2_tamper_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A1);
        let prf = setup_pairwise_prf_network(5, &mut rng);
        let (mpk, reps) = run_pq_vetkd_dkg(3, 5, &prf, &mut rng);

        let scope = "self:alice_account";
        let identity = "inbox/2026";

        // 1. Sender encrypts BEFORE key extraction ever occurs (true offline IBE!).
        let pre_ct = vetkd_ibe_encrypt(&mpk, scope, identity, b"sent-before-extraction", &mut rng);
        assert_eq!(pre_ct.kem_packed.len(), VETKD_CT_KEM_PACKED_BYTES);
        assert_eq!(pre_ct.encrypted_payload.len(), b"sent-before-extraction".len());

        // 2. Receiver extracts `sk_id` ONCE from `{1, 3, 5}` via 3-step Distributed Secret `SampleG`:
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        assert_eq!(tpk.b_tpk_packed.len(), VETKD_TPK_B_PACKED_BYTES);
        let quorum = [1u32, 3, 5];
        let (shares, _delta_z) = derive_quorum_encrypted_vetkd_shares(
            &reps,
            &quorum,
            1,
            0,
            scope,
            identity,
            Some(&pre_ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        let sk_id =
            client_recover_and_verify_identity_key(&mpk, &tsk, scope, identity, &agg).unwrap();

        // Check slim `VetKdDerivedIdentityKeyV3` CBOR roundtrip (`VK-10`):
        let cbor_sk = sk_id.to_cbor_bytes().unwrap();
        let sk_id_reloaded = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &cbor_sk).unwrap();
        assert_eq!(
            vetkd_ibe_decrypt(&mpk, &sk_id_reloaded, &pre_ct).unwrap(),
            b"sent-before-extraction"
        );

        assert_eq!(
            vetkd_ibe_decrypt(&mpk, &sk_id, &pre_ct).unwrap(),
            b"sent-before-extraction"
        );

        // 3. Deterministic functional check across 10,000 DISTINCT offline FO-IBE ciphertexts (`A03`):
        //    Every ciphertext is freshly encrypted with independent randomness and unique payload,
        //    decrypted offline with ZERO committee RPCs, and immediately freed (keeping peak RAM < 10 MB
        //    without flaky concurrent-load wall-clock assertions inside the unit test suite).
        let t_enc_dec = Instant::now();
        let mut last_ct = None;
        for i in 0..10_000usize {
            let mut payload = [0x5Au8; 64];
            payload[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            let ct = vetkd_ibe_encrypt(&mpk, scope, identity, &payload, &mut rng);
            let pt = vetkd_ibe_decrypt(&mpk, &sk_id, &ct).unwrap();
            assert_eq!(pt.as_slice(), &payload);
            if i == 0 {
                last_ct = Some(ct);
            }
        }
        let sample_ct = last_ct.unwrap();
        let avg_pair_us = (t_enc_dec.elapsed().as_secs_f64() * 1e6) / 10_000.0;
        eprintln!(
            "Module-MP12 Offline IBE (10,000 distinct encrypt+decrypt pairs): avg_pair={avg_pair_us:.2} us, ct={} B",
            sample_ct.compact_wire_bytes()
        );

        // 4. IND-CCA2 FO tamper rejection on KEM header, AEAD payload, and cross-identity/cross-chain replay (`A03`, `V10`):
        let mut bad_kem = sample_ct.clone();
        bad_kem.kem_packed.as_mut()[17] ^= 0x04;
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &bad_kem).is_err());

        let mut bad_tag = sample_ct.clone();
        bad_tag.aead_tag[0] ^= 1;
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &bad_tag).is_err());

        let other_ct = vetkd_ibe_encrypt(&mpk, scope, "inbox/other", b"x", &mut rng);
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &other_ct).is_err());

        let scope_chain_a = vetkd_bind_chain_scope("qtn-mainnet-1", scope).unwrap();
        let scope_chain_b = vetkd_bind_chain_scope("qtn-testnet-1", scope).unwrap();
        assert_ne!(scope_chain_a, scope_chain_b);
        assert!(vetkd_verify_scope_chain("qtn-mainnet-1", &scope_chain_a).is_ok());
        assert!(vetkd_verify_scope_chain("qtn-testnet-1", &scope_chain_a).is_err());
        let cross_chain_ct = vetkd_ibe_encrypt(&mpk, &scope_chain_b, identity, b"x", &mut rng);
        assert!(vetkd_ibe_decrypt(&mpk, &sk_id, &cross_chain_ct).is_err());
    }

    #[test]
    fn schur_perturbation_plus_sample_g_produces_spherical_zero_trapdoor_leakage_distribution() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A2);
        // Sample short trapdoor `R ∈ U[-2, 2]^{12 x 30}` and compute Q20 `L_R`:
        let mut r_signed: Box<[[[i32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
            box_array([[0i32; MP12_N]; VETKD_M1_MP12]);
        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    r_signed[l][n][m] = rng.random_range(-2..=2);
                }
            }
        }
        let lr_q20 = compute_schur_factor_lr_q20(&r_signed);

        // Extract 2,000 independent identities with 2,000 strictly distinct fresh perturbation
        // seeds/slots (`V09` & `V01`) and verify empirical second-moment covariance `sigma_pre^2 = 2.5e9`
        // (up to order-12 Irwin-Hall & Q20 fixed-point precision) and near-zero `<sk_0, R sk_1>` correlation!
        // 2,000 keys already give >= 6.1M coefficient samples per moment (relative standard error
        // ~0.06% against the 3% / 0.02 gates); 10,000 keys exceeded nextest's 720 s cap on 2-vCPU CI.
        let trials = if cfg!(debug_assertions) { 512usize } else { 2_000usize };
        let mut var_sk0 = 0.0f64;
        let mut var_sk1 = 0.0f64;
        let mut cross_cov_rz = 0.0f64;
        let mut norm_rz = 0.0f64;

        for t in 0..trials {
            let mut seed_p = [0u8; 32];
            rng.fill(&mut seed_p);
            let (p0, p1) = sample_schur_perturbation_signed(&r_signed, &lr_q20, &seed_p);

            let w_syn: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|_| {
                PolyMp12(core::array::from_fn(|_| rng.random_range(0..Q_MP12)))
            });
            let mut seed_g = [0u8; 32];
            seed_g[..8].copy_from_slice(&(t as u64).to_le_bytes());
            let (z_s, _) = sample_g_syndrome(&w_syn, &seed_g);

            // Verify `G * z_s ≡ w_syn (mod Q_MP12)` exact!
            for row in 0..VETKD_K_MP12 {
                for m in 0..MP12_N {
                    let mut gz = 0i64;
                    for d in 0..VETKD_GADGET_DIGITS {
                        gz += (1i64 << (6 * d)) * (z_s[row * VETKD_GADGET_DIGITS + d][m] as i64);
                    }
                    assert_eq!(signed_to_mp12(gz), w_syn[row].0[m]);
                }
            }

            // Compute `sk_0 = p_0 + R z` and `sk_1 = p_1 + z`, plus `R * sk_1` to check `E[<sk_0, R sk_1>] == 0`!
            let mut sk1_i64: Box<[[i64; MP12_N]; VETKD_M1_MP12]> = box_array([0i64; MP12_N]);
            for n in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    let v = (p1[n][m] + z_s[n][m]) as i64;
                    sk1_i64[n][m] = v;
                    var_sk1 += (v as f64) * (v as f64);
                }
            }
            for l in 0..VETKD_M0_MP12 {
                let mut rz = [0i64; MP12_N];
                let mut r_sk1 = [0i64; MP12_N];
                for n in 0..VETKD_M1_MP12 {
                    let r_poly: [i64; MP12_N] =
                        core::array::from_fn(|m| r_signed[l][n][m] as i64);
                    let z_poly: [i64; MP12_N] = core::array::from_fn(|m| z_s[n][m] as i64);
                    let p_rz = ring_mul_fixed_shift(&r_poly, &z_poly, 0);
                    let p_rsk1 = ring_mul_fixed_shift(&r_poly, &sk1_i64[n], 0);
                    for m in 0..MP12_N {
                        rz[m] += p_rz[m];
                        r_sk1[m] += p_rsk1[m];
                    }
                }
                for m in 0..MP12_N {
                    let sk0 = (p0[l][m] as i64) + rz[m];
                    assert!(sk0.abs() <= VETKD_BETA_SK as i64);
                    var_sk0 += (sk0 as f64) * (sk0 as f64);
                    cross_cov_rz += (sk0 as f64) * (r_sk1[m] as f64);
                    norm_rz += (r_sk1[m] as f64) * (r_sk1[m] as f64);
                }
            }
        }

        let mean_var0 = var_sk0 / ((trials * VETKD_M0_MP12 * MP12_N) as f64);
        let mean_var1 = var_sk1 / ((trials * VETKD_M1_MP12 * MP12_N) as f64);
        let target_var = (VETKD_SIGMA_PRE as f64) * (VETKD_SIGMA_PRE as f64);
        let corr = cross_cov_rz / (var_sk0.sqrt() * norm_rz.sqrt());
        eprintln!(
            "Spherical sk_id audit ({trials} keys): std_sk0={:.1}, std_sk1={:.1} (target={VETKD_SIGMA_PRE}), corr(sk_0, R*sk_1)={corr:.5}",
            mean_var0.sqrt(),
            mean_var1.sqrt(),
        );
        assert!((mean_var0 / target_var - 1.0).abs() < 0.03);
        assert!((mean_var1 / target_var - 1.0).abs() < 0.03);
        assert!(
            corr.abs() < 0.02,
            "unexpected R-direction correlation {corr} in extracted sk_id"
        );
    }

    #[test]
    fn dynamic_9_of_13_to_11_of_16_with_node_id_gt_20_preserves_mpk_and_verifies_stark() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_03A3);
        let epoch1_ids: Vec<NodeId> = (1..=13).collect();
        let prf1 = BTreeMap::new();
        let (mpk1, reps1) =
            run_pq_vetkd_dkg_with_ids(1, 9, &epoch1_ids, 4, &prf1, &mut rng).unwrap();

        // Encrypt ciphertext in Epoch 1 BEFORE committee rotation!
        let scope = "dacme:https://vault.qtn.network";
        let identity = "epoch1-sealed-record";
        let ct_epoch1 =
            vetkd_ibe_encrypt(&mpk1, scope, identity, b"cross-epoch-mp12-secret", &mut rng);

        // Rotate `9-of-13` -> `11-of-16` with non-contiguous `NodeId > 20` (`21..=29`)!
        let old_quorum: BTreeMap<NodeId, ReplicaVetKdShare> = [1u32, 2, 4, 5, 7, 8, 10, 11, 13]
            .into_iter()
            .map(|id| (id, reps1[&id].clone()))
            .collect();
        let epoch2_ids: Vec<NodeId> = vec![
            2, 4, 7, 10, 13, 15, 18, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        ];
        assert_eq!(epoch2_ids.len(), 16);
        let (mpk2, reps2) = reshare_pq_vetkd_committee_with_ids(
            &old_quorum,
            2,
            11,
            &epoch2_ids,
            4,
            &BTreeMap::new(),
            &mut rng,
        )
        .unwrap();

        // Cryptographic `MPK` (`rho_a, b_packed, mpk_digest, master_key_id`) MUST remain 100% invariant,
        // while active committee metadata `(threshold, num_parties)` updates to `(11, 16)` (`V05`)!
        assert_eq!(mpk1.rho_a, mpk2.rho_a);
        assert_eq!(mpk1.b_packed, mpk2.b_packed);
        assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
        assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
        assert_eq!((mpk2.threshold, mpk2.num_parties, mpk2.dealer_count), (11, 16, 9));

        // Quorum of `11` Epoch-2 replicas (including `NodeId = 21..=29 > 20`!) extracts `sk_id`
        // via 3-step Distributed Secret `SampleG`, AND Replica `27 > 20` generates & verifies a
        // dispute-only `112 x 4,096` `VetKdExtractShareAir` STARK proof (`VK-01`, `VK-06`)!
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let quorum2: Vec<NodeId> = vec![2, 7, 13, 18, 21, 22, 24, 25, 27, 28, 29];
        assert_eq!(quorum2.len(), 11);

        let (enc_shares, delta_z_packed) = derive_quorum_encrypted_vetkd_shares(
            &reps2,
            &quorum2,
            202,
            1,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &mut rng,
        )
        .unwrap();

        // Verify single-use slot discipline: reusing `slot_id = 1` for a different session/identity MUST fail!
        assert!(
            run_quorum_distributed_sample_g(
                &reps2,
                &quorum2,
                203,
                1,
                scope,
                "different-identity",
                &mut rng,
            )
            .is_err(),
            "perturbation slot reuse across distinct sessions must be rejected"
        );

        // Verify Replica `27 > 20` dispute STARK reproduces the exact optimistic `(U_27, V_27)` and passes verification!
        let anchor_com27 = reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap();
        let dispute_share27 = replica_prove_standalone_vetkd_share_with_delta(
            &reps2[&27],
            &quorum2,
            202,
            1,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &delta_z_packed,
            &mut rng,
        )
        .unwrap();
        let opt_share27 = enc_shares.iter().find(|s| s.node_id == 27).unwrap();
        assert_eq!(dispute_share27.u_packed, opt_share27.u_packed);
        assert_eq!(dispute_share27.v_packed, opt_share27.v_packed);
        verify_replica_vetkd_share_proof_with_delta(
            &mpk2,
            2,
            &anchor_com27,
            &quorum2,
            202,
            1,
            scope,
            identity,
            &tpk,
            &delta_z_packed,
            &dispute_share27,
        )
        .unwrap();

        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 11).unwrap();
        let pt = client_decrypt_with_vetkd_share(&mpk2, &tsk, &ct_epoch1, &agg).unwrap();
        assert_eq!(pt, b"cross-epoch-mp12-secret");

        // Vault u64 roundtrip check:
        let vault_words = replica_vetkd_share_to_vault_u64(&reps2[&27]);
        let restored = replica_vetkd_share_from_vault_u64(
            27,
            2,
            &mpk2,
            &vault_words,
            PairwisePrfBook {
                peer_seeds: BTreeMap::new(),
            },
        )
        .unwrap();
        assert_eq!(
            restored.public_anchor.anchor_commitment(2, 27).unwrap(),
            reps2[&27].public_anchor.anchor_commitment(2, 27).unwrap()
        );

        // V14 + V11 negative checks: tampered vault secret opening & corrupted warm-cached MPK must fail!
        let mut tampered_rep = reps2[&27].clone();
        tampered_rep.r_trap_share[0][0][0] = (tampered_rep.r_trap_share[0][0][0] + 1) % Q_MP12;
        let tampered_bytes = replica_vetkd_share_to_vault_bytes(&tampered_rep);
        assert!(
            verify_vetkd_vault_bytes_and_anchor_commitment(2, 27, &tampered_bytes).is_err(),
            "vault loader must reject trapdoor share that contradicts embedded Y_R/Z_R anchor"
        );
        let mut bad_mpk = mpk2.clone();
        bad_mpk.b_packed.as_mut()[0] ^= 0x01; // corrupt B while keeping cached mpk_digest & rho_a!
        assert!(bad_mpk.validate().is_err());
        assert!(try_vetkd_ibe_encrypt(&bad_mpk, scope, identity, b"x", &mut rng).is_err());
    }

    #[test]
    fn vk01_distributed_sample_g_hides_z_and_rejects_malformed_shares() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_04B1);
        let prf = setup_pairwise_prf_network(5, &mut rng);
        let (mpk, reps) = run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4, 5], 4, &prf, &mut rng).unwrap();
        let quorum = [1u32, 3, 5];
        let scope = "self:vk01";
        let identity = "audit-record";

        // 1. Run Step 1 + Step 2 and verify tampering `deg_evals` or `zero_evals` aborts Step 3 BEFORE any `\delta_i` opens:
        let mut states = BTreeMap::new();
        let mut all_pkts = Vec::new();
        let mut inbox: BTreeMap<NodeId, BTreeMap<NodeId, VetKdSampleGDealPacket>> =
            quorum.iter().map(|&id| (id, BTreeMap::new())).collect();
        for &id in &quorum {
            let (st, pkts) =
                replica_sample_g_begin(&reps[&id], &quorum, 77, 0, scope, identity, &mut rng).unwrap();
            states.insert(id, st);
            for (rid, p) in pkts {
                all_pkts.push(p.clone());
                inbox.get_mut(&rid).unwrap().insert(id, p);
            }
        }
        let fs = compute_sample_g_transcript_digest(
            &mpk.mpk_digest,
            1,
            77,
            0,
            &quorum,
            scope,
            identity,
            &all_pkts,
        )
        .unwrap();
        let mut checks = Vec::new();
        for &id in &quorum {
            checks.push(
                replica_sample_g_check(&reps[&id], states.get_mut(&id).unwrap(), &fs, &inbox[&id])
                    .unwrap(),
            );
        }

        // Corrupt degree evaluation from party 5 -> honest party 1 MUST abort without releasing `\delta_1`:
        let mut bad_deg = checks.clone();
        bad_deg[2].deg_evals[0] = (bad_deg[2].deg_evals[0] + 1) % Q_MP12;
        let st1_for_deg = ReplicaSampleGSessionState {
            node_id: 1,
            epoch: 1,
            session_id: 77,
            slot_id: 0,
            signer_set: quorum.to_vec(),
            enforced_scope: scope.to_string(),
            enforced_identity: identity.to_string(),
            self_aead_key: states[&1].self_aead_key,
            z_eval_at_self: states[&1].z_eval_at_self.clone(),
            check_completed: true,
        };
        assert!(replica_sample_g_open_delta(&reps[&1], st1_for_deg, &bad_deg).is_err());

        // Corrupt binary/syndrome evaluation from party 5 -> honest party 1 MUST abort:
        let mut bad_zero = checks.clone();
        bad_zero[2].zero_evals[0] = (bad_zero[2].zero_evals[0] + 1) % Q_MP12;
        let st1_for_zero = ReplicaSampleGSessionState {
            node_id: 1,
            epoch: 1,
            session_id: 77,
            slot_id: 0,
            signer_set: quorum.to_vec(),
            enforced_scope: scope.to_string(),
            enforced_identity: identity.to_string(),
            self_aead_key: states[&1].self_aead_key,
            z_eval_at_self: states[&1].z_eval_at_self.clone(),
            check_completed: true,
        };
        assert!(replica_sample_g_open_delta(&reps[&1], st1_for_zero, &bad_zero).is_err());

        // Honest checks succeed and produce uniform one-time-pad-masked `\Delta = z - b_{slot}` (`||Delta||_∞ ~ Q/2 >> ||z||_∞`):
        let mut deltas = BTreeMap::new();
        for &id in &quorum {
            deltas.insert(
                id,
                replica_sample_g_open_delta(&reps[&id], states.remove(&id).unwrap(), &checks).unwrap(),
            );
        }
        let (delta_packed, _) = combine_vetkd_delta_z_shares(&deltas, &quorum).unwrap();
        let delta_polys = unpack_poly_vec_mp12_30(&delta_packed, VETKD_M1_MP12).unwrap();
        let max_centered = delta_polys
            .iter()
            .flat_map(|p| p.0.iter())
            .map(|&c| center_mp12(c).unsigned_abs())
            .max()
            .unwrap();
        assert!(
            max_centered > Q_MP12 / 3,
            "opened Delta must be masked across full Z_Q (got max_centered={max_centered}), never exposing short z"
        );
    }

    #[test]
    fn vk03_vk11_vk12_pool_replenish_spill_45_extractions_cdt_kurtosis_and_ratchet() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_04B2);

        // 1. `VK-11`: Verify 512-bin integer Q63 CDT Gaussian sampler has unit variance and near-zero excess kurtosis!
        let mut h = Shake256::default();
        h.update(b"cdt-kurtosis-audit");
        let mut xof = h.finalize_xof();
        let n_samples = 40_000usize;
        let mut m2 = 0.0f64;
        let mut m4 = 0.0f64;
        for _ in 0..n_samples {
            let x = (sample_unit_gauss_cdt_q20(&mut xof) as f64) / ((1u64 << 20) as f64);
            let x2 = x * x;
            m2 += x2;
            m4 += x2 * x2;
        }
        m2 /= n_samples as f64;
        m4 /= n_samples as f64;
        let excess_kurtosis = (m4 / (m2 * m2)) - 3.0;
        assert!((m2 - 1.0).abs() < 0.03, "CDT variance {m2} drifted from 1.0");
        assert!(
            excess_kurtosis.abs() < 0.08,
            "CDT excess kurtosis {excess_kurtosis} too large"
        );

        // 2. `VK-03`: Start with 8 slots, attach disk spill dir, replenish +40 slots (`48` total, `> 40`),
        //    and run 45 sequential threshold extractions while keeping in-RAM `perturbation_pool.len() <= 16`!
        let spill_root = std::env::temp_dir().join(format!(
            "qtn_vetkd_spill_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&spill_root);
        let prf = setup_pairwise_prf_network(4, &mut rng);
        let (mpk, mut reps) =
            run_pq_vetkd_dkg_with_ids(1, 3, &[1, 2, 3, 4], 8, &prf, &mut rng).unwrap();
        let v_mpk = ValidatedVetKdMpk::try_new(mpk.clone()).unwrap();
        for (&id, rep) in reps.iter_mut() {
            rep.attach_perturbation_spill_dir(spill_root.join(format!("node-{id}")))
                .unwrap();
        }
        let added = replenish_vetkd_perturbation_pool_dev(&mut reps, 40, &mut rng).unwrap();
        assert_eq!(added.len(), 40);
        for rep in reps.values() {
            assert!(rep.perturbation_pool.len() <= MAX_IN_RAM_PERTURB_SLOTS);
            assert_eq!(rep.available_perturbation_slots(), 48);
        }

        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let quorum = [1u32, 2, 4];
        let mut last_sk = None;
        for slot_id in 0..45u64 {
            let id_str = format!("msg/{slot_id}");
            let ct = v_mpk
                .encrypt("self:vk03", &id_str, b"spilled-slot-ok", &mut rng)
                .unwrap();
            let (shares, _) = derive_quorum_encrypted_vetkd_shares(
                &reps,
                &quorum,
                1000 + slot_id,
                slot_id,
                "self:vk03",
                &id_str,
                Some(&ct),
                &tpk,
                &mut rng,
            )
            .unwrap();
            let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
            let sk =
                client_recover_and_verify_identity_key(&mpk, &tsk, "self:vk03", &id_str, &agg)
                    .unwrap();
            assert_eq!(v_mpk.decrypt(&sk, &ct).unwrap(), b"spilled-slot-ok");
            if slot_id == 44 {
                last_sk = Some(sk);
            }
        }
        assert_eq!(reps[&1].available_perturbation_slots(), 3);
        let _ = std::fs::remove_dir_all(&spill_root);

        // 3. `VK-12`: Forward-secret symmetric key ratchet — past ciphertexts cannot be opened once advanced!
        let sk44 = last_sk.unwrap();
        let mut sender_ratchet = VetKdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
        let mut recv_ratchet = VetKdRatchetSession::from_derived_identity_key(&sk44, b"chat-v1");
        drop(sk44);

        let (s0, c0) = sender_ratchet.seal_next(b"hdr0", b"first-secret").unwrap();
        let (s1, c1) = sender_ratchet.seal_next(b"hdr1", b"second-secret").unwrap();
        assert_eq!(recv_ratchet.open_next(s0, b"hdr0", &c0).unwrap(), b"first-secret");
        // Once `recv_ratchet` has advanced past step 0, replaying `(s0, c0)` is rejected and step 0's key is gone:
        assert!(recv_ratchet.open_next(s0, b"hdr0", &c0).is_err());
        assert_eq!(recv_ratchet.open_next(s1, b"hdr1", &c1).unwrap(), b"second-secret");
    }
}
