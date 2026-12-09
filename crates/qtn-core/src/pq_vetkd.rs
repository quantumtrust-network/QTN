//! Replica-Verified ZK-Bound Post-Quantum Threshold MLWE-KEM (`PQ-vetKD` v0.3.0).
//!
//! ## Critical Security Fixes over v0.2.1
//! In v0.2.1, replicas evaluated `<S^(0) + h_id * S^(1), u> + smudge` on **unverified** client `u`
//! vectors, enabling:
//! - **2-query cross-contract decryption** (`u_1 = (h* - h_b)(h_a - h_b)^{-1} u*`, `u_2 = ...`),
//! - **15-query full master key extraction** (`u_1, u_2` scaled by `M = 1,000,000`), and
//! - **28.3-bit birthday collisions** (`ID_TAG_WEIGHT = 8`).
//!
//! v0.3.0 eliminates all three breaks via:
//! 1. **Mandatory Replica-Side Fiat-Shamir Short-MLWE Proof (`CiphertextZkProof`)**: Every ciphertext
//!    proves knowledge of a short `(r, e_1)` satisfying `A^T r + e_1 = u (mod Q_C)` with challenge
//!    `c` (`weight = 60`, `257-bit` entropy) strictly bound to `(rho_ibe, enforced_scope,
//!    enforced_identity, u_vec, v_poly, encrypted_payload, t_zk)`. Every replica rejects tampered
//!    payloads, cross-contract/cross-identity replays, transplanted proofs and grossly oversized
//!    responses **BEFORE** computing any partial decryption share. **Experimental caveat:** the
//!    proof is *relaxed* — it only bounds `||z_r||_∞, ||z_e||_∞ < ZK_VERIFY_BOUND` (`2^20 - 180`)
//!    for a single Fiat-Shamir challenge `c`, NOT `||(r, e_1)||_∞` directly:
//!    - With `t_zk = 0, z_r = 0, z_e = c * u` (or any tiny mask `y_e`), `u = (2^20 - 181) * X^0`
//!      verifies on the very first try (honest bound is `3`).
//!    - Worse, because negacyclic cosine eigenvectors `round(A * cos(pi*(2m+1)*j/256))` scale
//!      under multiplication by `|c(conj(zeta_m))|`, offline challenge grinding (varying `v_poly`
//!      or `encrypted_payload`) admits arbitrarily large `|e_1|` — or `|r|` with uniform-looking
//!      `u = A^T r` (e.g. `A ≈ 2^25.6` in `~1.5e5` hashes, `A = 2^36` in `~2^38` hashes/proof).
//!      Consequently, the `2^45` smudging and the per-replica `MAX_VETKD_DERIVATIONS_PER_KEY`
//!      (`2^20` per replica, up to `floor(13 * 2^20 / 9)` cluster-wide across rotating quorums)
//!      are operational hardening limits — they do **NOT** prove chosen-`u` master-key security.
//!      Pinned by `tests::relaxed_proof_admits_zero_mask_and_eigenvector_witnesses`.
//! 2. **52-bit NTT Ring `Q_C = 2^52 - 4095`, `K_IBE = 10` (`N = 2,560`)**:
//!    - Master secret `S^(0), S^(1), E^(0), E^(1) ~ U[-4, 4]` from `f + 1` dealers mod `9`
//!      (**~146.6-bit classical / ~133.0-bit quantum** MLWE).
//!    - Ephemeral `r, e_1, e_2 ~ U[-3, 3]` (**~144-bit classical / ~130-bit quantum** MLWE).
//!    - Large noise flooding **`SMUDGE_BOUND = 2^45`** (`> 2^24` worst-case / `> 2^30` typical ratio
//!      vs honest ciphertext error, still `3.55x` below `Q_C / 4` at `T = 9` → `0%` decryption failure).
//! 3. **257-bit Identity Tag Space (`ID_TAG_WEIGHT = 60`)**: `128.5-bit` birthday collision resistance.
//! 4. **Length-prefixed CCA tag & zero-panic wire deserialization** (`Result<..., String>`).
//!
//! > **Cryptographic Architecture Note**: This module implements a **ciphertext-specific
//! > ZK-bound threshold MLWE-KEM** (with transport-public-key blinding). Supporting reusable
//! > offline-extractable identity private keys without per-ciphertext derivation requires full
//! > distributed MP12 discrete-Gaussian trapdoor sampling (as in **Amber / BCHK+**, IACR ePrint
//! > 2026/021), which is tracked as a Phase-2 upgrade.

use crate::fast_plane::{
    center_qc, expand_matrix_ntt_qc, lagrange_qc, mat_transpose_vec_ntt_qc, mat_vec_ntt_qc,
    mod_qc, sample_sparse_poly_qc, NttPoly64, Poly64, Q_C,
};
use crate::ring::ct_eq_bytes;
use crate::shamir::{signer_set_digest, validate_signer_set, NodeId, PairwisePrfBook};
use cbor2::Cbor;
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::Sha3_256;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub const K_IBE: usize = 10;
pub const MASTER_ETA: i64 = 4;
pub const ENC_ETA: i64 = 3;
/// Sparse identity & ZK challenge weight (`log2(C(256, 60) * 2^60) ≈ 257.0` bits, 128.5-bit birthday).
pub const ID_TAG_WEIGHT: usize = 60;
/// Lyubashevsky rejection-sampling mask bound `B_ZK = 2^20` (avg ~2.4 retries per encrypt).
pub const ZK_MASK_BOUND: i64 = 1i64 << 20;
/// `BETA_ZK = ENC_ETA * ID_TAG_WEIGHT = 3 * 60 = 180`.
pub const ZK_BETA: i64 = ENC_ETA * (ID_TAG_WEIGHT as i64);
/// Maximum accepted infinity norm for ZK response vectors `z_r, z_e`.
pub const ZK_VERIFY_BOUND: i64 = ZK_MASK_BOUND - ZK_BETA;
/// Per-replica flooding noise bound `2^45` (`9 * 2^45 ≈ 3.17e14 << Q_C / 4 ≈ 1.13e15` -> 0% error).
pub const SMUDGE_BOUND: i64 = 1i64 << 45;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePoly64(pub Vec<i64>);

impl From<&Poly64> for WirePoly64 {
    fn from(p: &Poly64) -> Self {
        Self(p.0.clone())
    }
}

impl WirePoly64 {
    pub fn try_to_poly_canonical(&self) -> Result<Poly64, String> {
        if self.0.len() != 256 {
            return Err(format!(
                "invalid polynomial length: expected 256, got {}",
                self.0.len()
            ));
        }
        if !self.0.iter().all(|&c| (0..Q_C).contains(&c)) {
            return Err("non-canonical polynomial coefficient outside [0, Q_C)".into());
        }
        Ok(Poly64(self.0.clone()))
    }
}

fn wire_vec_to_array(v: &[WirePoly64], label: &str) -> Result<[Poly64; K_IBE], String> {
    if v.len() != K_IBE {
        return Err(format!(
            "invalid {} vector length: expected {}, got {}",
            label,
            K_IBE,
            v.len()
        ));
    }
    let mut parsed = Vec::with_capacity(K_IBE);
    for wp in v {
        parsed.push(wp.try_to_poly_canonical()?);
    }
    Ok(core::array::from_fn(|i| parsed[i].clone()))
}

/// Public Master Key of the `PQ-vetKD` System Primitive (`P^(0), P^(1)` over `R_{Q_C}^{10}`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqVetKdMasterPublicKey {
    #[cbor(key = 1)]
    pub rho_ibe: ByteArray<32>,
    #[cbor(key = 2)]
    pub p0_master: Vec<WirePoly64>,
    #[cbor(key = 3)]
    pub p1_master: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub threshold: usize,
    #[cbor(key = 5)]
    pub num_parties: usize,
    #[cbor(key = 6)]
    pub dealer_count: usize,
}

/// Secret share held inside each isolated P2P TCP Replica Daemon (Gateway holds ZERO shares!).
#[derive(Clone)]
pub struct ReplicaVetKdShare {
    pub node_id: NodeId,
    pub mpk: PqVetKdMasterPublicKey,
    pub s0_share: [Poly64; K_IBE],
    pub s1_share: [Poly64; K_IBE],
    pub prf_book: PairwisePrfBook,
}

impl Drop for ReplicaVetKdShare {
    fn drop(&mut self) {
        for p in &mut self.s0_share {
            p.zeroize();
        }
        for p in &mut self.s1_share {
            p.zeroize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqTransportPublicKey {
    #[cbor(key = 1)]
    pub rho_tpk: ByteArray<32>,
    #[cbor(key = 2)]
    pub b_tpk: Vec<WirePoly64>,
}

impl PqTransportPublicKey {
    /// Structural validation: exactly `K_IBE` polynomials of 256 canonical `[0, Q_C)` coefficients.
    /// Every replica runs the same parser before deriving, so the chain MUST reject anything this
    /// rejects before queueing a derivation (otherwise a malformed `tpk` fails post-finality).
    pub fn validate(&self) -> Result<(), String> {
        wire_vec_to_array(&self.b_tpk, "tpk.b_tpk").map(|_| ())
    }
}

pub struct PqTransportSecretKey {
    pub s_tpk: [Poly64; K_IBE],
}

impl Drop for PqTransportSecretKey {
    fn drop(&mut self) {
        for p in &mut self.s_tpk {
            p.zeroize();
        }
    }
}

/// Non-interactive Fiat-Shamir proof of knowledge of short `(r, e_1)` satisfying
/// `A^T r + e_1 = u (mod Q_C)`, domain-bound to `(scope, identity, u, v, encrypted_payload)`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CiphertextZkProof {
    #[cbor(key = 1)]
    pub c_hash: ByteArray<32>,
    #[cbor(key = 2)]
    pub t_zk: Vec<WirePoly64>,
    #[cbor(key = 3)]
    pub z_r: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub z_e: Vec<WirePoly64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PqVetKdCiphertext {
    #[cbor(key = 1)]
    pub canister_scope: String,
    #[cbor(key = 2)]
    pub identity: String,
    #[cbor(key = 3)]
    pub u_vec: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub v_poly: WirePoly64,
    #[cbor(key = 5)]
    pub encrypted_payload: ByteBuf,
    #[cbor(key = 6)]
    pub bchk_cca_tag: ByteArray<32>,
    #[cbor(key = 7)]
    pub zk_proof: CiphertextZkProof,
}

impl PqVetKdCiphertext {
    /// Honest tight bit-packed binary footprint (in bytes):
    /// `(K_IBE + 1)` 52-bit `(u, v)` + `K_IBE` 52-bit `t_zk` + `2 * K_IBE` 21-bit `(z_r, z_e)` + tags + payload.
    pub fn compact_wire_bytes(&self) -> usize {
        let uv_bytes = (K_IBE + 1) * (256 * 52 / 8);
        let t_zk_bytes = K_IBE * (256 * 52 / 8);
        let z_bytes = (2 * K_IBE) * (256 * 21 / 8);
        uv_bytes + t_zk_bytes + z_bytes + self.encrypted_payload.len() + 64
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReplicaEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub c1: Vec<WirePoly64>,
    #[cbor(key = 4)]
    pub c2: WirePoly64,
    /// Optional ML-DSA-65 authentication signature produced by the P2P replica daemon.
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub replica_sig_hex: String,
}

impl ReplicaEncryptedVetKdShare {
    /// Canonical transcript bytes authenticated by the replica's ML-DSA-65 identity key.
    pub fn signing_bytes(&self, enforced_scope: &str, enforced_identity: &str) -> Vec<u8> {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-VETKD-SHARE-SIG-V3|");
        sha3::Digest::update(&mut h, self.node_id.to_be_bytes());
        sha3::Digest::update(&mut h, self.session_id.to_be_bytes());
        sha3::Digest::update(&mut h, (enforced_scope.len() as u32).to_be_bytes());
        sha3::Digest::update(&mut h, enforced_scope.as_bytes());
        sha3::Digest::update(&mut h, (enforced_identity.len() as u32).to_be_bytes());
        sha3::Digest::update(&mut h, enforced_identity.as_bytes());
        sha3::Digest::update(&mut h, (self.c1.len() as u64).to_be_bytes());
        for p in &self.c1 {
            sha3::Digest::update(&mut h, (p.0.len() as u64).to_be_bytes());
            for &c in &p.0 {
                sha3::Digest::update(&mut h, c.to_le_bytes());
            }
        }
        sha3::Digest::update(&mut h, (self.c2.0.len() as u64).to_be_bytes());
        for &c in &self.c2.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
        sha3::Digest::finalize(h).to_vec()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AggregatedEncryptedVetKdShare {
    #[cbor(key = 1)]
    pub c1_sum: Vec<WirePoly64>,
    #[cbor(key = 2)]
    pub c2_sum: WirePoly64,
}

impl AggregatedEncryptedVetKdShare {
    /// Tight packed binary footprint: `(K_IBE + 1)` 52-bit polynomials (`18,304 B`).
    pub fn compact_wire_bytes(&self) -> usize {
        (K_IBE + 1) * (256 * 52 / 8)
    }
}

/// Maps `(canister_scope, identity)` to a sparse ternary element `h_id ∈ R_{Q_C}` with weight `60`
/// (`257.0-bit` keyspace → `128.5-bit` birthday collision resistance).
pub fn hash_identity_to_sparse_poly(canister_scope: &str, identity: &str) -> Poly64 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-IBE-IDENTITY-SEED-V3|");
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    let seed: [u8; 32] = sha3::Digest::finalize(h).into();
    sample_sparse_poly_qc(&seed, b"QTN-IBE-IDENTITY-POLY-V3/", ID_TAG_WEIGHT)
}

fn inner_prod_ntt(a: &[Poly64; K_IBE], b: &[Poly64; K_IBE]) -> Poly64 {
    let mut acc = NttPoly64::ZERO;
    for i in 0..K_IBE {
        let prod = a[i].ntt().pointwise_mul(&b[i].ntt());
        acc.add_assign_mod(&prod);
    }
    acc.inv_ntt()
}

fn derive_scoped_pk(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
) -> Result<[Poly64; K_IBE], String> {
    let p0 = wire_vec_to_array(&mpk.p0_master, "mpk.p0_master")?;
    let p1 = wire_vec_to_array(&mpk.p1_master, "mpk.p1_master")?;
    let h_hat = hash_identity_to_sparse_poly(canister_scope, identity).ntt();
    Ok(core::array::from_fn(|i| {
        let hp1 = h_hat.pointwise_mul(&p1[i].ntt()).inv_ntt();
        p0[i].add(&hp1)
    }))
}

/// Deterministic uniform sampler in `[-ENC_ETA, ENC_ETA]` (`[-3, 3]`) via rejection sampling.
fn sample_uniform_short_det(seed: &[u8; 32], tag: u8, idx: u8) -> Poly64 {
    let mut h = Shake256::default();
    h.update(b"QTN-PQVETKD-SHORT-V3/");
    h.update(seed);
    h.update(&[tag, idx]);
    let mut xof = h.finalize_xof();
    let span = (2 * ENC_ETA + 1) as u8; // 7
    let mut coeffs = Vec::with_capacity(256);
    while coeffs.len() < 256 {
        let mut b = [0u8; 1];
        xof.read(&mut b);
        let v = b[0] & 0x07;
        if v < span {
            coeffs.push(mod_qc((v as i64 - ENC_ETA) as i128));
        }
    }
    Poly64(coeffs)
}

fn encode_seed_poly(sigma: &[u8; 32]) -> Poly64 {
    let half_q = (Q_C + 1) / 2;
    let mut coeffs = vec![0i64; 256];
    for (i, dst) in coeffs.iter_mut().enumerate() {
        let bit = ((sigma[i / 8] >> (i & 7)) & 1) as i64;
        *dst = bit * half_q;
    }
    Poly64(coeffs)
}

fn decode_seed_poly(noisy: &Poly64) -> [u8; 32] {
    let quarter_q = Q_C / 4;
    let mut sigma = [0u8; 32];
    for i in 0..256 {
        let cc = center_qc(noisy.0[i]);
        let sign = cc >> 63;
        let abs_c = (cc ^ sign) - sign;
        if abs_c > quarter_q {
            sigma[i / 8] |= 1u8 << (i & 7);
        }
    }
    sigma
}

fn derive_fo_coins_and_key(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
    sigma: &[u8; 32],
    payload_len: usize,
) -> ([u8; 32], Vec<u8>) {
    let mut h = Shake256::default();
    h.update(b"QTN-PQVETKD-FO-V3|");
    h.update(&*mpk.rho_ibe);
    h.update(&(canister_scope.len() as u32).to_be_bytes());
    h.update(canister_scope.as_bytes());
    h.update(&(identity.len() as u32).to_be_bytes());
    h.update(identity.as_bytes());
    h.update(sigma);
    let mut xof = h.finalize_xof();
    let mut r_coin = [0u8; 32];
    xof.read(&mut r_coin);
    let mut k_stream = vec![0u8; payload_len.max(32)];
    xof.read(&mut k_stream);
    k_stream.truncate(payload_len);
    (r_coin, k_stream)
}

fn compute_zk_challenge_hash(
    rho_ibe: &[u8; 32],
    canister_scope: &str,
    identity: &str,
    u_vec: &[Poly64; K_IBE],
    v_poly: &Poly64,
    encrypted_payload: &[u8],
    t_zk: &[Poly64; K_IBE],
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-VETKD-ZK-CHALL-V3|");
    sha3::Digest::update(&mut h, rho_ibe);
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    for p in u_vec {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    for &c in &v_poly.0 {
        sha3::Digest::update(&mut h, c.to_le_bytes());
    }
    sha3::Digest::update(&mut h, (encrypted_payload.len() as u64).to_be_bytes());
    sha3::Digest::update(&mut h, encrypted_payload);
    for p in t_zk {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    sha3::Digest::finalize(h).into()
}

fn compute_bchk_cca_tag(
    canister_scope: &str,
    identity: &str,
    u_vec: &[Poly64; K_IBE],
    v_poly: &Poly64,
    encrypted_payload: &[u8],
    zk_c_hash: &[u8; 32],
    sigma: &[u8; 32],
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-BCHK-CCA-TAG-V3|");
    sha3::Digest::update(&mut h, (canister_scope.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, canister_scope.as_bytes());
    sha3::Digest::update(&mut h, (identity.len() as u32).to_be_bytes());
    sha3::Digest::update(&mut h, identity.as_bytes());
    for p in u_vec {
        for &c in &p.0 {
            sha3::Digest::update(&mut h, c.to_le_bytes());
        }
    }
    for &c in &v_poly.0 {
        sha3::Digest::update(&mut h, c.to_le_bytes());
    }
    sha3::Digest::update(&mut h, (encrypted_payload.len() as u64).to_be_bytes());
    sha3::Digest::update(&mut h, encrypted_payload);
    sha3::Digest::update(&mut h, zk_c_hash);
    sha3::Digest::update(&mut h, sigma);
    sha3::Digest::finalize(h).into()
}

/// Shamir-shares a vector of `Poly64` polynomials at degree `threshold - 1` over `Z_{Q_C}`.
fn share_poly64_vec<R: Rng>(
    secret: &[Poly64; K_IBE],
    threshold: usize,
    num_parties: usize,
    rng: &mut R,
) -> BTreeMap<NodeId, [Poly64; K_IBE]> {
    let mut out: BTreeMap<NodeId, [Poly64; K_IBE]> = (1..=num_parties as u32)
        .map(|id| (id, core::array::from_fn(|_| Poly64::zero())))
        .collect();
    for coord in 0..K_IBE {
        let mut coeffs = Vec::with_capacity(threshold);
        coeffs.push(secret[coord].clone());
        for _ in 1..threshold {
            coeffs.push(Poly64((0..256).map(|_| rng.random_range(0..Q_C)).collect()));
        }
        for id in 1..=(num_parties as u32) {
            let x = id as i128;
            let mut eval = vec![0i64; 256];
            for k in 0..256 {
                let mut acc = 0i128;
                for deg in (0..threshold).rev() {
                    acc = mod_qc(acc * x + coeffs[deg].0[k] as i128) as i128;
                }
                eval[k] = acc as i64;
            }
            out.get_mut(&id).unwrap()[coord] = Poly64(eval);
        }
        for c in &mut coeffs {
            c.zeroize();
        }
    }
    out
}

fn prf_vetkd_mask_qc(
    prf_book: &PairwisePrfBook,
    self_id: NodeId,
    signer_set: &[NodeId],
    session_id: u64,
) -> Poly64 {
    let set_hash = signer_set_digest(signer_set);
    let mut acc = Poly64::zero();
    for &peer_id in signer_set {
        if peer_id == self_id {
            continue;
        }
        let Some(seed) = prf_book.peer_seeds.get(&peer_id) else {
            continue;
        };
        let mut h = Shake256::default();
        h.update(b"QTN-VETKD-MASK-V3/");
        h.update(&set_hash);
        h.update(seed);
        h.update(&session_id.to_le_bytes());
        let mut xof = h.finalize_xof();
        let mut coeffs = Vec::with_capacity(256);
        while coeffs.len() < 256 {
            let mut b = [0u8; 7];
            xof.read(&mut b);
            let mut v = 0u64;
            for &byte in &b {
                v = (v << 8) | (byte as u64);
            }
            v &= (1u64 << 52) - 1;
            if (v as i64) < Q_C {
                coeffs.push(v as i64);
            }
        }
        let p = Poly64(coeffs);
        if self_id < peer_id {
            acc = acc.add(&p);
        } else {
            acc = acc.sub(&p);
        }
    }
    acc
}

/// Runs ideal-functionality `PQ-vetKD` DKG with `f + 1` independent dealers summing mod `9`.
pub fn run_pq_vetkd_dkg<R: Rng>(
    threshold: usize,
    num_parties: usize,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> (PqVetKdMasterPublicKey, BTreeMap<NodeId, ReplicaVetKdShare>) {
    assert!(threshold >= 2 && threshold <= num_parties);
    let mut rho_ibe = [0u8; 32];
    rng.fill(&mut rho_ibe);
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&rho_ibe, b"QTN-IBE-MASTER-A-V3/");

    let num_dealers = ((num_parties - threshold) + 1).max(2);
    let modulus = 2 * MASTER_ETA + 1;

    let sample_multi_dealer = |rng: &mut R| -> [Poly64; K_IBE] {
        let mut acc = [[0i64; 256]; K_IBE];
        for _ in 0..num_dealers {
            for row in &mut acc {
                for c in row.iter_mut() {
                    *c = (*c + rng.random_range(0..modulus)) % modulus;
                }
            }
        }
        let out: [Poly64; K_IBE] = core::array::from_fn(|i| {
            Poly64(
                acc[i]
                    .iter()
                    .map(|&v| mod_qc((v - MASTER_ETA) as i128))
                    .collect(),
            )
        });
        for row in &mut acc {
            row.zeroize();
        }
        out
    };

    let mut s0_master = sample_multi_dealer(rng);
    let mut e0_master = sample_multi_dealer(rng);
    let mut s1_master = sample_multi_dealer(rng);
    let mut e1_master = sample_multi_dealer(rng);

    let as0 = mat_vec_ntt_qc(&a_hat, &s0_master);
    let p0_master: [Poly64; K_IBE] = core::array::from_fn(|i| as0[i].add(&e0_master[i]));
    let as1 = mat_vec_ntt_qc(&a_hat, &s1_master);
    let p1_master: [Poly64; K_IBE] = core::array::from_fn(|i| as1[i].add(&e1_master[i]));

    let s0_shares = share_poly64_vec(&s0_master, threshold, num_parties, rng);
    let s1_shares = share_poly64_vec(&s1_master, threshold, num_parties, rng);

    for arr in [&mut s0_master, &mut e0_master, &mut s1_master, &mut e1_master] {
        for p in arr {
            p.zeroize();
        }
    }

    let mpk = PqVetKdMasterPublicKey {
        rho_ibe: ByteArray::new(rho_ibe),
        p0_master: p0_master.iter().map(WirePoly64::from).collect(),
        p1_master: p1_master.iter().map(WirePoly64::from).collect(),
        threshold,
        num_parties,
        dealer_count: num_dealers,
    };

    let mut rep_shares = BTreeMap::new();
    for id in 1..=(num_parties as u32) {
        rep_shares.insert(
            id,
            ReplicaVetKdShare {
                node_id: id,
                mpk: mpk.clone(),
                s0_share: s0_shares[&id].clone(),
                s1_share: s1_shares[&id].clone(),
                prf_book: prf_books[&id].clone(),
            },
        );
    }

    (mpk, rep_shares)
}

/// Redistributes an existing `t-of-n` `PQ-vetKD` committee (`s0_share`, `s1_share` over `R_{Q_C}^{10}`)
/// into a fresh `t'-of-n'` committee while preserving `rho_ibe`, `p0_master`, and `p1_master`
/// bit-for-bit and negotiating fresh pairwise PRF books.
///
/// Mirrors [`crate::dkg::reshare_to_new_committee`] for the 52-bit `Q_C` ring; production
/// multi-host resharing pairs the dealt sub-shares with Plonky3 `ReshareDealAir` / `ReshareAccAir`
/// proofs (`crates/qtn-zk`) and FIPS 203 `ML-KEM-768` encrypted delivery.
pub fn reshare_pq_vetkd_committee<R: Rng>(
    mpk: &PqVetKdMasterPublicKey,
    old_shares: &BTreeMap<NodeId, ReplicaVetKdShare>,
    old_authorized_set: &[NodeId],
    new_threshold: usize,
    new_num_parties: usize,
    rng: &mut R,
) -> Result<(PqVetKdMasterPublicKey, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    if mpk.threshold < 2 {
        return Err(format!("invalid old vetKD threshold: {}", mpk.threshold));
    }
    validate_signer_set(old_authorized_set, mpk.threshold)?;
    if new_threshold < 2 || new_threshold > new_num_parties {
        return Err(format!(
            "invalid new vetKD committee parameters: threshold {} / num_parties {}",
            new_threshold, new_num_parties
        ));
    }
    for &id in old_authorized_set {
        let Some(rep) = old_shares.get(&id) else {
            return Err(format!("vetKD resharing dealer {} not in old committee", id));
        };
        if rep.node_id != id {
            return Err(format!(
                "vetKD resharing dealer {} has mismatched node_id {}",
                id, rep.node_id
            ));
        }
    }

    let old_lambdas = lagrange_qc(old_authorized_set);
    let mut new_prf_books = crate::shamir::setup_pairwise_prf_network(new_num_parties, rng);

    let mut new_s0: BTreeMap<NodeId, [Poly64; K_IBE]> = (1..=new_num_parties as u32)
        .map(|id| (id, core::array::from_fn(|_| Poly64::zero())))
        .collect();
    let mut new_s1: BTreeMap<NodeId, [Poly64; K_IBE]> = (1..=new_num_parties as u32)
        .map(|id| (id, core::array::from_fn(|_| Poly64::zero())))
        .collect();

    for &dealer_id in old_authorized_set {
        let dealer = &old_shares[&dealer_id];
        let lam = old_lambdas[&dealer_id];
        let mut dealt_s0 = share_poly64_vec(&dealer.s0_share, new_threshold, new_num_parties, rng);
        let mut dealt_s1 = share_poly64_vec(&dealer.s1_share, new_threshold, new_num_parties, rng);
        for id in 1..=(new_num_parties as u32) {
            let acc0 = new_s0.get_mut(&id).unwrap();
            for (dst, src) in acc0.iter_mut().zip(dealt_s0[&id].iter()) {
                let mut term = src.scale(lam);
                *dst = dst.add(&term);
                term.zeroize();
            }
            let acc1 = new_s1.get_mut(&id).unwrap();
            for (dst, src) in acc1.iter_mut().zip(dealt_s1[&id].iter()) {
                let mut term = src.scale(lam);
                *dst = dst.add(&term);
                term.zeroize();
            }
        }
        for arr in dealt_s0.values_mut() {
            for p in arr {
                p.zeroize();
            }
        }
        for arr in dealt_s1.values_mut() {
            for p in arr {
                p.zeroize();
            }
        }
    }

    let mut new_mpk = mpk.clone();
    new_mpk.threshold = new_threshold;
    new_mpk.num_parties = new_num_parties;
    new_mpk.dealer_count = ((new_num_parties - new_threshold) + 1).max(2);

    let mut out_shares = BTreeMap::new();
    for id in 1..=(new_num_parties as u32) {
        let s0_share = new_s0.remove(&id).unwrap();
        let s1_share = new_s1.remove(&id).unwrap();
        out_shares.insert(
            id,
            ReplicaVetKdShare {
                node_id: id,
                mpk: new_mpk.clone(),
                s0_share,
                s1_share,
                prf_book: new_prf_books.remove(&id).unwrap(),
            },
        );
    }

    Ok((new_mpk, out_shares))
}

pub fn generate_transport_keypair<R: Rng>(
    rng: &mut R,
) -> (PqTransportPublicKey, PqTransportSecretKey) {
    let mut rho_tpk = [0u8; 32];
    let mut secret_seed = [0u8; 32];
    rng.fill(&mut rho_tpk);
    rng.fill(&mut secret_seed);

    let a_tpk = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&rho_tpk, b"QTN-TPK-A-V3/");
    let s_tpk: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&secret_seed, 10, i as u8));
    let mut e_tpk: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&secret_seed, 11, i as u8));
    secret_seed.zeroize();

    let as_tpk = mat_vec_ntt_qc(&a_tpk, &s_tpk);
    let b_tpk: [Poly64; K_IBE] = core::array::from_fn(|i| as_tpk[i].add(&e_tpk[i]));
    for p in &mut e_tpk {
        p.zeroize();
    }

    (
        PqTransportPublicKey {
            rho_tpk: ByteArray::new(rho_tpk),
            b_tpk: b_tpk.iter().map(WirePoly64::from).collect(),
        },
        PqTransportSecretKey { s_tpk },
    )
}

/// Encrypts `plaintext` offline to `(canister_scope, identity)` and attaches a zero-knowledge
/// Fiat-Shamir short-MLWE well-formedness proof checked by every replica before decryption.
pub fn pq_vetkd_encrypt<R: Rng>(
    mpk: &PqVetKdMasterPublicKey,
    canister_scope: &str,
    identity: &str,
    plaintext: &[u8],
    rng: &mut R,
) -> PqVetKdCiphertext {
    let mut sigma = [0u8; 32];
    rng.fill(&mut sigma);

    let (mut r_coin, mut k_stream) =
        derive_fo_coins_and_key(mpk, canister_scope, identity, &sigma, plaintext.len());
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let p_id = derive_scoped_pk(mpk, canister_scope, identity).expect("valid master public key");

    let mut r_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 20, i as u8));
    let mut e1_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 21, i as u8));
    let mut e2_poly = sample_uniform_short_det(&r_coin, 22, 0);
    r_coin.zeroize();

    let atr = mat_transpose_vec_ntt_qc(&a_hat, &r_vec);
    let u_vec: [Poly64; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let pr = inner_prod_ntt(&p_id, &r_vec);
    let v_poly = pr.add(&e2_poly).add(&encode_seed_poly(&sigma));

    let encrypted_payload: Vec<u8> = plaintext
        .iter()
        .zip(k_stream.iter())
        .map(|(&m, &k)| m ^ k)
        .collect();
    k_stream.zeroize();

    // Precompute NTTs of `r_vec` and `e1_vec` for rejection-sampled Lyubashevsky ZK proof.
    let r_hat: [NttPoly64; K_IBE] = core::array::from_fn(|i| r_vec[i].ntt());
    let e1_hat: [NttPoly64; K_IBE] = core::array::from_fn(|i| e1_vec[i].ntt());

    let zk_proof = loop {
        let mut y_r: [Poly64; K_IBE] = core::array::from_fn(|_| {
            Poly64(
                (0..256)
                    .map(|_| mod_qc(rng.random_range(-ZK_MASK_BOUND..=ZK_MASK_BOUND) as i128))
                    .collect(),
            )
        });
        let mut y_e: [Poly64; K_IBE] = core::array::from_fn(|_| {
            Poly64(
                (0..256)
                    .map(|_| mod_qc(rng.random_range(-ZK_MASK_BOUND..=ZK_MASK_BOUND) as i128))
                    .collect(),
            )
        });
        let atyr = mat_transpose_vec_ntt_qc(&a_hat, &y_r);
        let t_zk: [Poly64; K_IBE] = core::array::from_fn(|i| atyr[i].add(&y_e[i]));
        let c_hash = compute_zk_challenge_hash(
            &mpk.rho_ibe,
            canister_scope,
            identity,
            &u_vec,
            &v_poly,
            &encrypted_payload,
            &t_zk,
        );
        let c_hat = sample_sparse_poly_qc(&c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT).ntt();

        let z_r: [Poly64; K_IBE] = core::array::from_fn(|i| {
            let cr = c_hat.pointwise_mul(&r_hat[i]).inv_ntt();
            y_r[i].add(&cr)
        });
        let z_e: [Poly64; K_IBE] = core::array::from_fn(|i| {
            let ce = c_hat.pointwise_mul(&e1_hat[i]).inv_ntt();
            y_e[i].add(&ce)
        });

        for p in &mut y_r {
            p.zeroize();
        }
        for p in &mut y_e {
            p.zeroize();
        }

        if z_r.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
            || z_e.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
        {
            continue;
        }

        break CiphertextZkProof {
            c_hash: ByteArray::new(c_hash),
            t_zk: t_zk.iter().map(WirePoly64::from).collect(),
            z_r: z_r.iter().map(WirePoly64::from).collect(),
            z_e: z_e.iter().map(WirePoly64::from).collect(),
        };
    };

    let bchk_cca_tag = compute_bchk_cca_tag(
        canister_scope,
        identity,
        &u_vec,
        &v_poly,
        &encrypted_payload,
        &zk_proof.c_hash,
        &sigma,
    );

    sigma.zeroize();
    for p in &mut r_vec {
        p.zeroize();
    }
    for p in &mut e1_vec {
        p.zeroize();
    }
    e2_poly.zeroize();

    PqVetKdCiphertext {
        canister_scope: canister_scope.to_string(),
        identity: identity.to_string(),
        u_vec: u_vec.iter().map(WirePoly64::from).collect(),
        v_poly: WirePoly64::from(&v_poly),
        encrypted_payload: ByteBuf::from(encrypted_payload),
        bchk_cca_tag: ByteArray::new(bchk_cca_tag),
        zk_proof,
    }
}

/// Publicly verifies a ciphertext's Fiat-Shamir short-MLWE well-formedness proof against the
/// **kernel-enforced** `(enforced_scope, enforced_identity)` — rejecting linear combinations of
/// victim ciphertexts, tampered payloads, transplanted proofs and cross-contract replays.
/// **Experimental caveat:** this proof is *relaxed* (see module docs) and only bounds `||c*r||_∞`
/// and `||c*e_1||_∞` on one challenge, not `||(r, e_1)||_∞`; zero-mask proofs admit `|e_1| =
/// ZK_VERIFY_BOUND - 1` immediately, and offline challenge grinding on cosine eigenvectors admits
/// much larger witnesses, so `2^45` smudging + `2^20` per-replica cap is NOT a chosen-`u` security
/// proof.
pub fn verify_ciphertext_zk_proof(
    mpk: &PqVetKdMasterPublicKey,
    enforced_scope: &str,
    enforced_identity: &str,
    ct: &PqVetKdCiphertext,
) -> Result<[Poly64; K_IBE], String> {
    let u_vec = wire_vec_to_array(&ct.u_vec, "ct.u_vec")?;
    let v_poly = ct.v_poly.try_to_poly_canonical()?;
    let t_zk = wire_vec_to_array(&ct.zk_proof.t_zk, "zk_proof.t_zk")?;
    let z_r = wire_vec_to_array(&ct.zk_proof.z_r, "zk_proof.z_r")?;
    let z_e = wire_vec_to_array(&ct.zk_proof.z_e, "zk_proof.z_e")?;

    if z_r.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
        || z_e.iter().any(|p| p.inf_norm() >= ZK_VERIFY_BOUND)
    {
        return Err("VETKD_ZK_REJECTED: response vector exceeds short-MLWE norm bound".into());
    }

    let expected_c_hash = compute_zk_challenge_hash(
        &mpk.rho_ibe,
        enforced_scope,
        enforced_identity,
        &u_vec,
        &v_poly,
        &ct.encrypted_payload,
        &t_zk,
    );
    if !ct_eq_bytes(&expected_c_hash, &*ct.zk_proof.c_hash) {
        return Err(
            "VETKD_ZK_REJECTED: scope/identity/payload binding mismatch with Fiat-Shamir challenge"
                .into(),
        );
    }

    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let c_hat = sample_sparse_poly_qc(&expected_c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT)
        .ntt();
    let at_zr = mat_transpose_vec_ntt_qc(&a_hat, &z_r);

    for i in 0..K_IBE {
        let lhs = at_zr[i].add(&z_e[i]);
        let cu = c_hat.pointwise_mul(&u_vec[i].ntt()).inv_ntt();
        let rhs = t_zk[i].add(&cu);
        if lhs != rhs {
            return Err(
                "VETKD_ZK_REJECTED: algebraic proof A^T z_r + z_e == t_zk + c*u failed".into(),
            );
        }
    }

    Ok(u_vec)
}

/// Replica verifies `ct.zk_proof` against `(enforced_scope, enforced_identity)` **FIRST**,
/// and ONLY THEN evaluates its transport-encrypted partial decryption share with `2^45` flooding!
#[allow(clippy::too_many_arguments)]
pub fn replica_derive_encrypted_vetkd_share<R: Rng>(
    rep: &ReplicaVetKdShare,
    signer_set: &[NodeId],
    session_id: u64,
    enforced_scope: &str,
    enforced_identity: &str,
    ct: &PqVetKdCiphertext,
    tpk: &PqTransportPublicKey,
    rng: &mut R,
) -> Result<ReplicaEncryptedVetKdShare, String> {
    validate_signer_set(signer_set, rep.mpk.threshold)?;
    if !signer_set.contains(&rep.node_id) {
        return Err(format!("replica {} not in signer_set", rep.node_id));
    }

    // Mandatory pre-decryption ZK check: blocks cross-scope replay, tampering and linear combos of
    // victim ciphertexts. The proof is relaxed (does NOT tightly bound `||(r, e_1)||_∞` against
    // offline challenge grinding; see module docs). Treat this construction as experimental.
    let u_vec = verify_ciphertext_zk_proof(&rep.mpk, enforced_scope, enforced_identity, ct)?;
    let b_tpk = wire_vec_to_array(&tpk.b_tpk, "tpk.b_tpk")?;

    let lambdas = lagrange_qc(signer_set);
    let lam = lambdas[&rep.node_id];

    let h_hat = hash_identity_to_sparse_poly(enforced_scope, enforced_identity).ntt();
    let mut s_scoped_i: [Poly64; K_IBE] = core::array::from_fn(|i| {
        let hs1 = h_hat.pointwise_mul(&rep.s1_share[i].ntt()).inv_ntt();
        rep.s0_share[i].add(&hs1)
    });

    let su_i = inner_prod_ntt(&s_scoped_i, &u_vec).scale(lam);
    for p in &mut s_scoped_i {
        p.zeroize();
    }

    let mut smudge = Poly64(
        (0..256)
            .map(|_| mod_qc(rng.random_range(-SMUDGE_BOUND..=SMUDGE_BOUND) as i128))
            .collect(),
    );
    let mut mask_1 = prf_vetkd_mask_qc(&rep.prf_book, rep.node_id, signer_set, session_id);
    let mut d_i = su_i.add(&smudge).add(&mask_1);
    smudge.zeroize();
    mask_1.zeroize();

    let mut enc_seed = [0u8; 32];
    rng.fill(&mut enc_seed);
    let a_tpk = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&tpk.rho_tpk, b"QTN-TPK-A-V3/");

    let mut r_t: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&enc_seed, 30, i as u8));
    let mut e1_t: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&enc_seed, 31, i as u8));
    let mut e2_t = sample_uniform_short_det(&enc_seed, 32, 0);
    enc_seed.zeroize();

    let atr_t = mat_transpose_vec_ntt_qc(&a_tpk, &r_t);
    let c1: [Poly64; K_IBE] = core::array::from_fn(|i| atr_t[i].add(&e1_t[i]));
    let c2 = inner_prod_ntt(&b_tpk, &r_t).add(&e2_t).add(&d_i);

    d_i.zeroize();
    e2_t.zeroize();
    for p in &mut r_t {
        p.zeroize();
    }
    for p in &mut e1_t {
        p.zeroize();
    }

    Ok(ReplicaEncryptedVetKdShare {
        node_id: rep.node_id,
        session_id,
        c1: c1.iter().map(WirePoly64::from).collect(),
        c2: WirePoly64::from(&c2),
        replica_sig_hex: String::new(),
    })
}

/// Validates share dimensions, session IDs, and unique replica IDs before homomorphic aggregation.
pub fn aggregate_encrypted_vetkd_shares(
    shares: &[ReplicaEncryptedVetKdShare],
    expected_threshold: usize,
) -> Result<AggregatedEncryptedVetKdShare, String> {
    if shares.is_empty() {
        return Err("no vetKD shares to aggregate".into());
    }
    if shares.len() != expected_threshold {
        return Err(format!(
            "expected {} vetKD shares, got {}",
            expected_threshold,
            shares.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let expected_sid = shares[0].session_id;
    let mut c1_acc: [Poly64; K_IBE] = core::array::from_fn(|_| Poly64::zero());
    let mut c2_acc = Poly64::zero();

    for sh in shares {
        if sh.session_id != expected_sid {
            return Err("mismatched session_id across vetKD shares".into());
        }
        if !seen.insert(sh.node_id) {
            return Err(format!("duplicate node_id {} in vetKD shares", sh.node_id));
        }
        let c1 = wire_vec_to_array(&sh.c1, "share.c1")?;
        let c2 = sh.c2.try_to_poly_canonical()?;
        for i in 0..K_IBE {
            c1_acc[i] = c1_acc[i].add(&c1[i]);
        }
        c2_acc = c2_acc.add(&c2);
    }

    Ok(AggregatedEncryptedVetKdShare {
        c1_sum: c1_acc.iter().map(WirePoly64::from).collect(),
        c2_sum: WirePoly64::from(&c2_acc),
    })
}

pub fn client_decrypt_with_vetkd_share(
    mpk: &PqVetKdMasterPublicKey,
    tsk: &PqTransportSecretKey,
    ct: &PqVetKdCiphertext,
    agg_share: &AggregatedEncryptedVetKdShare,
) -> Result<Vec<u8>, String> {
    let actual_u = verify_ciphertext_zk_proof(mpk, &ct.canister_scope, &ct.identity, ct)?;
    let c1_sum = wire_vec_to_array(&agg_share.c1_sum, "agg.c1_sum")?;
    let c2_sum = agg_share.c2_sum.try_to_poly_canonical()?;
    let v_poly = ct.v_poly.try_to_poly_canonical()?;

    let tpk_inner = inner_prod_ntt(&tsk.s_tpk, &c1_sum);
    let d_sum = c2_sum.sub(&tpk_inner);
    let noisy_seed = v_poly.sub(&d_sum);
    let mut sigma = decode_seed_poly(&noisy_seed);

    let (mut r_coin, mut k_stream) = derive_fo_coins_and_key(
        mpk,
        &ct.canister_scope,
        &ct.identity,
        &sigma,
        ct.encrypted_payload.len(),
    );
    let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
    let p_id = derive_scoped_pk(mpk, &ct.canister_scope, &ct.identity)?;

    let mut r_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 20, i as u8));
    let mut e1_vec: [Poly64; K_IBE] =
        core::array::from_fn(|i| sample_uniform_short_det(&r_coin, 21, i as u8));
    let mut e2_poly = sample_uniform_short_det(&r_coin, 22, 0);
    r_coin.zeroize();

    let atr = mat_transpose_vec_ntt_qc(&a_hat, &r_vec);
    let expected_u: [Poly64; K_IBE] = core::array::from_fn(|i| atr[i].add(&e1_vec[i]));
    let expected_v = inner_prod_ntt(&p_id, &r_vec)
        .add(&e2_poly)
        .add(&encode_seed_poly(&sigma));

    for p in &mut r_vec {
        p.zeroize();
    }
    for p in &mut e1_vec {
        p.zeroize();
    }
    e2_poly.zeroize();

    if actual_u != expected_u || v_poly != expected_v {
        sigma.zeroize();
        k_stream.zeroize();
        return Err(
            "IND-CCA FO re-encryption check FAILED: tampered ciphertext or wrong module scope"
                .into(),
        );
    }

    let expected_tag = compute_bchk_cca_tag(
        &ct.canister_scope,
        &ct.identity,
        &actual_u,
        &v_poly,
        &ct.encrypted_payload,
        &ct.zk_proof.c_hash,
        &sigma,
    );
    sigma.zeroize();
    if !ct_eq_bytes(&expected_tag, &*ct.bchk_cca_tag) {
        k_stream.zeroize();
        return Err("IND-CCA BCHK tag check FAILED".into());
    }

    let plaintext: Vec<u8> = ct
        .encrypted_payload
        .iter()
        .zip(k_stream.iter())
        .map(|(&c, &k)| c ^ k)
        .collect();
    k_stream.zeroize();
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::setup_pairwise_prf_network;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const SCOPE: &str = "sys:vetkd::unit";
    const ID: &str = "acct:vault-1";

    type Shares = BTreeMap<NodeId, ReplicaVetKdShare>;

    /// `3-of-5` vetKD committee (production uses `9-of-13`; the algebra is identical).
    fn setup(seed: u64) -> (PqVetKdMasterPublicKey, Shares, ChaCha20Rng) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let prf = setup_pairwise_prf_network(5, &mut rng);
        let (mpk, reps) = run_pq_vetkd_dkg(3, 5, &prf, &mut rng);
        (mpk, reps, rng)
    }

    fn wire(polys: &[Poly64]) -> Vec<WirePoly64> {
        polys.iter().map(WirePoly64::from).collect()
    }

    /// Reconstructs `s0` (or `s1` when `second`) from a quorum of replica shares.
    fn reconstruct(reps: &Shares, set: &[NodeId], second: bool) -> [Poly64; K_IBE] {
        let lam = lagrange_qc(set);
        core::array::from_fn(|i| {
            set.iter().fold(Poly64::zero(), |acc, id| {
                let share = if second { &reps[id].s1_share[i] } else { &reps[id].s0_share[i] };
                acc.add(&share.scale(lam[id]))
            })
        })
    }

    fn derive_shares(
        reps: &Shares,
        set: &[NodeId],
        session: u64,
        ct: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
        rng: &mut ChaCha20Rng,
    ) -> Vec<ReplicaEncryptedVetKdShare> {
        set.iter()
            .map(|id| replica_derive_encrypted_vetkd_share(&reps[id], set, session, SCOPE, ID, ct, tpk, rng).unwrap())
            .collect()
    }

    fn threshold_decrypt(
        mpk: &PqVetKdMasterPublicKey,
        reps: &Shares,
        set: &[NodeId],
        session: u64,
        ct: &PqVetKdCiphertext,
        rng: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, String> {
        let (tpk, tsk) = generate_transport_keypair(rng);
        let agg = aggregate_encrypted_vetkd_shares(&derive_shares(reps, set, session, ct, &tpk, rng), set.len())?;
        client_decrypt_with_vetkd_share(mpk, &tsk, ct, &agg)
    }

    #[test]
    fn qc_ring_ntt_matches_schoolbook_product_and_transpose_identity() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let q = Q_C as i128;
        for _ in 0..2 {
            let a = Poly64((0..256).map(|_| rng.random_range(0..Q_C)).collect());
            let b = Poly64((0..256).map(|_| rng.random_range(0..Q_C)).collect());
            assert_eq!(a.ntt().inv_ntt(), a);
            let mut acc = vec![0i128; 256];
            for i in 0..256 {
                for j in 0..256 {
                    let prod = a.0[i] as i128 * b.0[j] as i128 % q;
                    if i + j < 256 {
                        acc[i + j] = (acc[i + j] + prod) % q;
                    } else {
                        acc[i + j - 256] = (acc[i + j - 256] - prod) % q;
                    }
                }
            }
            assert_eq!(a.mul_negacyclic(&b), Poly64(acc.into_iter().map(mod_qc).collect()));
        }
        // Decryption relies on <A s, r> = <s, A^T r>.
        let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&[9u8; 32], b"unit/");
        let s: [Poly64; K_IBE] = core::array::from_fn(|i| sample_uniform_short_det(&[1; 32], 1, i as u8));
        let r: [Poly64; K_IBE] = core::array::from_fn(|i| sample_uniform_short_det(&[2; 32], 2, i as u8));
        assert_eq!(
            inner_prod_ntt(&mat_vec_ntt_qc(&a_hat, &s), &r),
            inner_prod_ntt(&s, &mat_transpose_vec_ntt_qc(&a_hat, &r))
        );
    }

    #[test]
    fn seed_encoding_tolerates_any_noise_below_a_quarter_modulus() {
        let sigma: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xA5);
        let encoded = encode_seed_poly(&sigma);
        assert_eq!(decode_seed_poly(&encoded), sigma);
        let shifted = |noise: i64| encoded.add(&Poly64(vec![mod_qc(noise as i128); 256]));
        for noise in [1, -1, 1 << 48, -(1 << 48), Q_C / 4 - 1, -(Q_C / 4 - 1)] {
            assert_eq!(decode_seed_poly(&shifted(noise)), sigma, "noise {noise}");
        }
        assert_ne!(decode_seed_poly(&shifted(Q_C / 4 + 1)), sigma);
    }

    #[test]
    fn short_sampler_is_deterministic_bounded_and_uniform() {
        let p = sample_uniform_short_det(&[7; 32], 3, 1);
        assert_eq!(p, sample_uniform_short_det(&[7; 32], 3, 1));
        assert_ne!(p, sample_uniform_short_det(&[7; 32], 3, 2));
        assert_ne!(p, sample_uniform_short_det(&[7; 32], 4, 1));
        assert_ne!(p, sample_uniform_short_det(&[8; 32], 3, 1));
        let mut hist = [0usize; 7];
        for idx in 0..40u8 {
            for &c in &sample_uniform_short_det(&[7; 32], 9, idx).0 {
                let v = center_qc(c);
                assert!((-ENC_ETA..=ENC_ETA).contains(&v));
                hist[(v + ENC_ETA) as usize] += 1;
            }
        }
        assert!(hist.iter().all(|&h| h > 1200), "{hist:?}");
    }

    #[test]
    fn identity_tags_are_sparse_ternary_and_length_prefixed() {
        let h = hash_identity_to_sparse_poly("scope", "id");
        let nonzero: Vec<i64> = h.0.iter().copied().filter(|&c| c != 0).collect();
        assert_eq!(nonzero.len(), ID_TAG_WEIGHT);
        assert!(nonzero.iter().all(|&c| c == 1 || c == Q_C - 1));
        assert_eq!(h, hash_identity_to_sparse_poly("scope", "id"));
        assert_ne!(h, hash_identity_to_sparse_poly("scope", "id2"));
        assert_ne!(h, hash_identity_to_sparse_poly("scope2", "id"));
        assert_ne!(hash_identity_to_sparse_poly("ab", "c"), hash_identity_to_sparse_poly("a", "bc"));
    }

    #[test]
    fn shamir_shares_and_pairwise_masks_over_q_c() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let secret: [Poly64; K_IBE] = core::array::from_fn(|i| sample_uniform_short_det(&[3; 32], 0, i as u8));
        let shares = share_poly64_vec(&secret, 3, 5, &mut rng);
        for set in [[1u32, 2, 3], [5, 3, 1], [2, 4, 5]] {
            let lam = lagrange_qc(&set);
            assert_eq!(lam.values().fold(0i64, |acc, &l| mod_qc(acc as i128 + l as i128)), 1);
            let rec: [Poly64; K_IBE] = core::array::from_fn(|i| {
                set.iter().fold(Poly64::zero(), |acc, id| acc.add(&shares[id][i].scale(lam[id])))
            });
            assert_eq!(rec, secret, "quorum {set:?}");
        }
        let books = setup_pairwise_prf_network(5, &mut rng);
        let set = [2u32, 3, 5];
        let total = set.iter().fold(Poly64::zero(), |acc, &id| acc.add(&prf_vetkd_mask_qc(&books[&id], id, &set, 77)));
        assert_eq!(total, Poly64::zero());
        let mine = prf_vetkd_mask_qc(&books[&2], 2, &set, 77);
        assert!(mine.is_canonical() && mine != Poly64::zero());
        assert_ne!(mine, prf_vetkd_mask_qc(&books[&2], 2, &set, 78));
        assert_ne!(mine, prf_vetkd_mask_qc(&books[&2], 2, &[1, 2, 3], 77));
    }

    #[test]
    fn master_and_identity_keys_are_short_mlwe_instances() {
        let (mpk, reps, _) = setup(6);
        assert_eq!((mpk.threshold, mpk.num_parties, mpk.dealer_count), (3, 5, 3));
        let p0 = wire_vec_to_array(&mpk.p0_master, "p0").unwrap();
        let p1 = wire_vec_to_array(&mpk.p1_master, "p1").unwrap();
        let (s0, s1) = (reconstruct(&reps, &[1, 4, 5], false), reconstruct(&reps, &[1, 4, 5], true));
        assert_eq!(s0, reconstruct(&reps, &[2, 3, 5], false));
        assert_eq!(s1, reconstruct(&reps, &[3, 2, 1], true));
        assert!(s0.iter().chain(s1.iter()).all(|p| p.inf_norm() <= MASTER_ETA));
        let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
        let (as0, as1) = (mat_vec_ntt_qc(&a_hat, &s0), mat_vec_ntt_qc(&a_hat, &s1));
        assert!((0..K_IBE).all(|i| p0[i].sub(&as0[i]).inf_norm() <= MASTER_ETA));
        assert!((0..K_IBE).all(|i| p1[i].sub(&as1[i]).inf_norm() <= MASTER_ETA));
        // P_id = P0 + h_id * P1 = A * S_id + E_id with S_id, E_id bounded by ETA * (1 + weight).
        let h = hash_identity_to_sparse_poly(SCOPE, ID);
        let s_id: [Poly64; K_IBE] = core::array::from_fn(|i| s0[i].add(&h.mul_negacyclic(&s1[i])));
        let p_id = derive_scoped_pk(&mpk, SCOPE, ID).unwrap();
        let a_sid = mat_vec_ntt_qc(&a_hat, &s_id);
        let bound = MASTER_ETA * (1 + ID_TAG_WEIGHT as i64);
        assert!((0..K_IBE).all(|i| s_id[i].inf_norm() <= bound && p_id[i].sub(&a_sid[i]).inf_norm() <= bound));
    }

    #[test]
    fn transport_keys_are_well_formed_and_structurally_validated() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        assert!(tpk.validate().is_ok());
        assert!(tsk.s_tpk.iter().all(|p| p.inf_norm() <= ENC_ETA));
        let a = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&tpk.rho_tpk, b"QTN-TPK-A-V3/");
        let b = wire_vec_to_array(&tpk.b_tpk, "b").unwrap();
        let a_s = mat_vec_ntt_qc(&a, &tsk.s_tpk);
        assert!((0..K_IBE).all(|i| b[i].sub(&a_s[i]).inf_norm() <= ENC_ETA));
        let broken = |f: &dyn Fn(&mut PqTransportPublicKey)| {
            let mut t = tpk.clone();
            f(&mut t);
            t.validate().is_err()
        };
        assert!(broken(&|t: &mut PqTransportPublicKey| {
            t.b_tpk.pop();
        }));
        assert!(broken(&|t: &mut PqTransportPublicKey| t.b_tpk[3].0[7] = Q_C));
        assert!(broken(&|t: &mut PqTransportPublicKey| t.b_tpk[0].0[0] = -1));
        assert!(broken(&|t: &mut PqTransportPublicKey| t.b_tpk[0].0.push(0)));
    }

    #[test]
    fn threshold_decryption_roundtrips_for_any_quorum_and_payload_size() {
        let (mpk, reps, mut rng) = setup(8);
        let quorums: [&[NodeId]; 2] = [&[1, 2, 3], &[5, 2, 4]];
        for (i, len) in [0usize, 1, 32, 300].into_iter().enumerate() {
            let msg: Vec<u8> = (0..len).map(|k| (k * 7 + i) as u8).collect();
            let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, &msg, &mut rng);
            assert_eq!(ct.encrypted_payload.len(), len);
            let out = threshold_decrypt(&mpk, &reps, quorums[i % 2], 100 + i as u64, &ct, &mut rng);
            assert_eq!(out.unwrap(), msg, "payload length {len}");
        }
        let a = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"same", &mut rng);
        let b = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"same", &mut rng);
        assert_ne!(a.u_vec, b.u_vec, "encryption must be randomized");
        assert_ne!(a.encrypted_payload, b.encrypted_payload);
    }

    #[test]
    fn ciphertext_proof_binds_context_and_every_component() {
        let (mpk, _, mut rng) = setup(9);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"secret", &mut rng);
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &ct).is_ok());
        let err = |c: &PqVetKdCiphertext, scope: &str, id: &str| verify_ciphertext_zk_proof(&mpk, scope, id, c).unwrap_err();
        assert!(err(&ct, "sys:vetkd::other", ID).contains("binding mismatch"));
        assert!(err(&ct, SCOPE, "acct:vault-2").contains("binding mismatch"));
        let tampered = |f: &dyn Fn(&mut PqVetKdCiphertext)| {
            let mut c = ct.clone();
            f(&mut c);
            err(&c, SCOPE, ID)
        };
        let bump = |x: &mut i64| *x = (*x + 1) % Q_C;
        assert!(tampered(&|c: &mut PqVetKdCiphertext| c.encrypted_payload[0] ^= 1).contains("binding mismatch"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| bump(&mut c.v_poly.0[5])).contains("binding mismatch"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| bump(&mut c.u_vec[2].0[9])).contains("binding mismatch"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| bump(&mut c.zk_proof.t_zk[0].0[0])).contains("binding mismatch"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| c.zk_proof.c_hash = ByteArray::new([0; 32])).contains("binding mismatch"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| bump(&mut c.zk_proof.z_r[1].0[1])).contains("algebraic proof"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| c.zk_proof.z_e[0].0[0] = ZK_VERIFY_BOUND).contains("norm bound"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| {
            c.u_vec.pop();
        })
        .contains("vector length"));
        assert!(tampered(&|c: &mut PqVetKdCiphertext| c.v_poly.0[0] = Q_C).contains("non-canonical"));
        // The CCA tag is checked by the requester after decryption, not by the replica-side proof.
        let mut tag = ct.clone();
        tag.bchk_cca_tag = ByteArray::new([0; 32]);
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &tag).is_ok());
    }

    #[test]
    fn replicas_refuse_requests_outside_their_mandate() {
        let (mpk, reps, mut rng) = setup(10);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"x", &mut rng);
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let mut bad_tpk = tpk.clone();
        bad_tpk.b_tpk.truncate(3);
        let mut call = |set: &[NodeId], scope: &str, tpk: &PqTransportPublicKey| {
            replica_derive_encrypted_vetkd_share(&reps[&2], set, 1, scope, ID, &ct, tpk, &mut rng)
        };
        assert!(call(&[1, 2, 3], SCOPE, &tpk).is_ok());
        assert!(call(&[1, 3, 4], SCOPE, &tpk).unwrap_err().contains("not in signer_set"));
        assert!(call(&[1, 2], SCOPE, &tpk).unwrap_err().contains("length"));
        assert!(call(&[2, 2, 3], SCOPE, &tpk).unwrap_err().contains("duplicate"));
        assert!(call(&[1, 2, 3], "sys:vetkd::other", &tpk).unwrap_err().contains("VETKD_ZK_REJECTED"));
        assert!(call(&[1, 2, 3], SCOPE, &bad_tpk).unwrap_err().contains("tpk.b_tpk"));
    }

    #[test]
    fn aggregation_rejects_inconsistent_share_sets() {
        let (mpk, reps, mut rng) = setup(11);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"x", &mut rng);
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let shares = derive_shares(&reps, &[1, 2, 3], 7, &ct, &tpk, &mut rng);
        assert!(aggregate_encrypted_vetkd_shares(&shares, 3).is_ok());
        let err = |s: &[ReplicaEncryptedVetKdShare], t: usize| aggregate_encrypted_vetkd_shares(s, t).unwrap_err();
        assert!(err(&[], 0).contains("no vetKD shares"));
        assert!(err(&shares[..2], 3).contains("expected 3"));
        let mut dup = shares.clone();
        dup[2] = shares[0].clone();
        assert!(err(&dup, 3).contains("duplicate"));
        let mut session = shares.clone();
        session[1].session_id = 8;
        assert!(err(&session, 3).contains("session_id"));
        let mut noncanonical = shares.clone();
        noncanonical[0].c2.0[0] = Q_C;
        assert!(err(&noncanonical, 3).contains("non-canonical"));
        let mut short = shares.clone();
        short[0].c1.pop();
        assert!(err(&short, 3).contains("vector length"));
    }

    #[test]
    fn client_rejects_wrong_keys_tampered_tags_and_foreign_shares() {
        let (mpk, reps, mut rng) = setup(12);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"top secret", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let (_, other_tsk) = generate_transport_keypair(&mut rng);
        let agg = aggregate_encrypted_vetkd_shares(&derive_shares(&reps, &[1, 3, 5], 11, &ct, &tpk, &mut rng), 3).unwrap();
        assert_eq!(client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap(), b"top secret");
        assert!(client_decrypt_with_vetkd_share(&mpk, &other_tsk, &ct, &agg).unwrap_err().contains("FO re-encryption"));
        let mut tag = ct.clone();
        tag.bchk_cca_tag = ByteArray::new([0; 32]);
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &tag, &agg).unwrap_err().contains("BCHK"));
        let another = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"top secret", &mut rng);
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &another, &agg).unwrap_err().contains("FO re-encryption"));
        let mut relabelled = ct.clone();
        relabelled.identity = "acct:vault-2".into();
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &relabelled, &agg).unwrap_err().contains("VETKD_ZK_REJECTED"));
    }

    #[test]
    fn every_share_must_be_computed_for_the_same_quorum() {
        let (mpk, reps, mut rng) = setup(13);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"quorum", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let mut shares = derive_shares(&reps, &[1, 2, 3], 21, &ct, &tpk, &mut rng);
        // Replica #3 answers for another quorum: Lagrange weights and masks no longer cancel.
        shares[2] = replica_derive_encrypted_vetkd_share(&reps[&3], &[1, 3, 4], 21, SCOPE, ID, &ct, &tpk, &mut rng).unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).is_err());
    }

    #[test]
    fn share_authentication_bytes_cover_every_field_but_the_signature() {
        let base = ReplicaEncryptedVetKdShare {
            node_id: 1,
            session_id: 2,
            c1: vec![WirePoly64(vec![1; 256]); K_IBE],
            c2: WirePoly64(vec![2; 256]),
            replica_sig_hex: String::new(),
        };
        let digest = base.signing_bytes("s", "i");
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, base.signing_bytes("s2", "i"));
        assert_ne!(digest, base.signing_bytes("s", "i2"));
        assert_ne!(base.signing_bytes("ab", "c"), base.signing_bytes("a", "bc"));
        let changed = |f: &dyn Fn(&mut ReplicaEncryptedVetKdShare)| {
            let mut s = base.clone();
            f(&mut s);
            s.signing_bytes("s", "i")
        };
        assert_ne!(digest, changed(&|s: &mut ReplicaEncryptedVetKdShare| s.node_id = 9));
        assert_ne!(digest, changed(&|s: &mut ReplicaEncryptedVetKdShare| s.session_id = 9));
        assert_ne!(digest, changed(&|s: &mut ReplicaEncryptedVetKdShare| s.c2.0[0] = 3));
        assert_ne!(digest, changed(&|s: &mut ReplicaEncryptedVetKdShare| s.c1[4].0[100] = 7));
        assert_eq!(digest, changed(&|s: &mut ReplicaEncryptedVetKdShare| s.replica_sig_hex = "ab".into()));
    }

    #[test]
    fn wire_types_roundtrip_through_cbor() {
        let (mpk, _, mut rng) = setup(15);
        let ct = pq_vetkd_encrypt(&mpk, SCOPE, ID, b"cbor", &mut rng);
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let ct_back: PqVetKdCiphertext = cbor2::from_slice(&cbor2::to_vec(&ct).unwrap()).unwrap();
        let mpk_back: PqVetKdMasterPublicKey = cbor2::from_slice(&cbor2::to_vec(&mpk).unwrap()).unwrap();
        let tpk_back: PqTransportPublicKey = cbor2::from_slice(&cbor2::to_vec(&tpk).unwrap()).unwrap();
        assert_eq!((ct_back, mpk_back, tpk_back), (ct.clone(), mpk, tpk));
        assert_eq!(ct.compact_wire_bytes(), (2 * K_IBE + 1) * 1664 + 2 * K_IBE * 672 + 4 + 64);
    }

    #[test]
    fn noise_budget_keeps_threshold_decryption_deterministic() {
        // Worst case per coefficient for a quorum of `t` replicas:
        // t * (SMUDGE_BOUND + transport noise) + |<E_id, r> - <S_id, e1> + e2|.
        let n = (K_IBE * 256) as i128;
        let id_bound = (MASTER_ETA * (1 + ID_TAG_WEIGHT as i64)) as i128;
        let ibe = 2 * n * id_bound * ENC_ETA as i128 + ENC_ETA as i128;
        let transport = 2 * n * (ENC_ETA * ENC_ETA) as i128 + ENC_ETA as i128;
        let worst = |t: i128| t * (SMUDGE_BOUND as i128 + transport) + ibe;
        let quarter = (Q_C / 4) as i128;
        assert!(worst(9) < quarter, "deployed 9-of-13 quorum");
        assert!(worst(31) < quarter && worst(32) >= quarter, "smudging supports quorums up to 31");
    }

    /// Characterizes an un-ground oversized single-coordinate witness (`|e1| = 2^16` vs honest
    /// `<= 3`) sampled with honest-width masks (`ZK_MASK_BOUND`). For the stronger zero-mask
    /// (`2^20 - 181` in 1 try) and cosine-eigenvector grinding (`|e1|, |r| >> ZK_VERIFY_BOUND`)
    /// bypasses showing why `2^45` smudging + `2^20` cap is NOT a security proof, see
    /// [`relaxed_proof_admits_zero_mask_and_eigenvector_witnesses`].
    #[test]
    fn relaxed_proof_admits_oversized_witnesses_so_smudging_must_dominate() {
        let (mpk, reps, mut rng) = setup(17);
        let m: i64 = 1 << 16;
        let mut u: [Poly64; K_IBE] = core::array::from_fn(|_| Poly64::zero());
        u[0].0[0] = m;
        let (v, payload) = (Poly64::zero(), Vec::<u8>::new());
        let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");
        let u_hat: Vec<NttPoly64> = u.iter().map(Poly64::ntt).collect();
        let mask = |rng: &mut ChaCha20Rng| -> [Poly64; K_IBE] {
            core::array::from_fn(|_| {
                Poly64(
                    (0..256)
                        .map(|_| mod_qc(rng.random_range(-ZK_MASK_BOUND..=ZK_MASK_BOUND) as i128))
                        .collect(),
                )
            })
        };
        let proof = loop {
            let (y_r, y_e) = (mask(&mut rng), mask(&mut rng));
            let at_yr = mat_transpose_vec_ntt_qc(&a_hat, &y_r);
            let t_zk: [Poly64; K_IBE] = core::array::from_fn(|i| at_yr[i].add(&y_e[i]));
            let c_hash = compute_zk_challenge_hash(&mpk.rho_ibe, SCOPE, ID, &u, &v, &payload, &t_zk);
            let c_hat = sample_sparse_poly_qc(&c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT).ntt();
            let z_e: [Poly64; K_IBE] =
                core::array::from_fn(|i| y_e[i].add(&c_hat.pointwise_mul(&u_hat[i]).inv_ntt()));
            if y_r.iter().chain(z_e.iter()).all(|p| p.inf_norm() < ZK_VERIFY_BOUND) {
                break CiphertextZkProof {
                    c_hash: ByteArray::new(c_hash),
                    t_zk: wire(&t_zk),
                    z_r: wire(&y_r),
                    z_e: wire(&z_e),
                };
            }
        };
        let ct = PqVetKdCiphertext {
            canister_scope: SCOPE.into(),
            identity: ID.into(),
            u_vec: wire(&u),
            v_poly: WirePoly64::from(&v),
            encrypted_payload: ByteBuf::from(payload),
            bchk_cca_tag: ByteArray::new([0; 32]),
            zk_proof: proof,
        };
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &ct).is_ok(), "|e1| = 2^16 is accepted");

        let set = [1u32, 2, 3];
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let agg = aggregate_encrypted_vetkd_shares(&derive_shares(&reps, &set, 5, &ct, &tpk, &mut rng), 3).unwrap();
        let c1 = wire_vec_to_array(&agg.c1_sum, "c1").unwrap();
        let d = agg.c2_sum.try_to_poly_canonical().unwrap().sub(&inner_prod_ntt(&tsk.s_tpk, &c1));
        let (s0, s1) = (reconstruct(&reps, &set, false), reconstruct(&reps, &set, true));
        let signal = s0[0].add(&hash_identity_to_sparse_poly(SCOPE, ID).mul_negacyclic(&s1[0])).scale(m);
        let noise = d.sub(&signal);
        assert!(noise.inf_norm() <= 3 * SMUDGE_BOUND + (1 << 20));
        let peak_signal = signal.inf_norm() as u128;
        let noise_energy: u128 = noise.0.iter().map(|&c| (center_qc(c) as i128).pow(2) as u128).sum();
        // RMS(noise) > 2^18 * max|signal|  <=>  energy / 256 > (max|signal| << 18)^2
        assert!(noise_energy / 256 > (peak_signal << 18).pow(2), "energy {noise_energy}, peak {peak_signal}");
    }

    /// Characterizes why the current relaxed Fiat-Shamir proof plus `2^45` smudging and the `2^20`
    /// per-replica query cap is NOT a chosen-`u` security proof (experimental until replaced by an
    /// exact range proof or Phase-2 MP12 trapdoor sampling):
    /// 1. With `t_zk = 0, z_r = 0, z_e = c * u`, `|e_1| = ZK_VERIFY_BOUND - 1` (`2^20 - 181`)
    ///    verifies on the VERY FIRST try.
    /// 2. Grinding `v_poly` offline for a challenge with small evaluation at the negacyclic root
    ///    `zeta_0 = exp(i * pi / 256)` lets `e_1[j] = round(A * cos(pi * j / 256))` with `A = 2^22`
    ///    (4x larger than `ZK_VERIFY_BOUND`!) verify directly — and the same works on `r` (`u =
    ///    A^T r mod Q_C`, indistinguishable from uniform mod `Q_C`), leaking `-<E_id, r>`.
    #[test]
    fn relaxed_proof_admits_zero_mask_and_eigenvector_witnesses() {
        let (mpk, reps, mut rng) = setup(19);
        let zeros: [Poly64; K_IBE] = core::array::from_fn(|_| Poly64::zero());
        let a_hat = expand_matrix_ntt_qc::<K_IBE, K_IBE>(&mpk.rho_ibe, b"QTN-IBE-MASTER-A-V3/");

        // 1. Zero-mask proof accepts `|e_1| = ZK_VERIFY_BOUND - 1` on the first attempt.
        let m_max = ZK_VERIFY_BOUND - 1;
        let mut u_max = zeros.clone();
        u_max[0].0[0] = m_max;
        let c_hash = compute_zk_challenge_hash(&mpk.rho_ibe, SCOPE, ID, &u_max, &Poly64::zero(), &[], &zeros);
        let c = sample_sparse_poly_qc(&c_hash, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT);
        let mut z_e = zeros.clone();
        z_e[0] = c.scale(m_max);
        let ct_max = PqVetKdCiphertext {
            canister_scope: SCOPE.into(),
            identity: ID.into(),
            u_vec: wire(&u_max),
            v_poly: WirePoly64::from(&Poly64::zero()),
            encrypted_payload: ByteBuf::new(),
            bchk_cca_tag: ByteArray::new([0; 32]),
            zk_proof: CiphertextZkProof {
                c_hash: ByteArray::new(c_hash),
                t_zk: wire(&zeros),
                z_r: wire(&zeros),
                z_e: wire(&z_e),
            },
        };
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &ct_max).is_ok());

        // 2. Cosine-eigenvector witness with amplitude `A = 2^22 > 4 * ZK_VERIFY_BOUND`.
        let amp: f64 = (1i64 << 22) as f64;
        let eigen = Poly64(
            (0..256)
                .map(|j| {
                    let angle = core::f64::consts::PI * (j as f64) / 256.0;
                    mod_qc((amp * angle.cos()).round() as i128)
                })
                .collect(),
        );
        assert_eq!(eigen.inf_norm(), 1 << 22);
        let eigen_hat = eigen.ntt();
        let cos_tab: [f64; 256] =
            core::array::from_fn(|k| (core::f64::consts::PI * (k as f64) / 256.0).cos());
        let sin_tab: [f64; 256] =
            core::array::from_fn(|k| (core::f64::consts::PI * (k as f64) / 256.0).sin());
        let grind_for_u = |u: &[Poly64; K_IBE]| -> ([u8; 32], Poly64, Poly64) {
            let mut v = Poly64::zero();
            let threshold = ((ZK_VERIFY_BOUND - 40) as f64) / amp;
            let threshold_sq = threshold * threshold;
            for nonce in 0..200_000i64 {
                v.0[0] = nonce;
                let ch = compute_zk_challenge_hash(&mpk.rho_ibe, SCOPE, ID, u, &v, &[], &zeros);
                let cp = sample_sparse_poly_qc(&ch, b"QTN-VETKD-ZK-POLY-V3/", ID_TAG_WEIGHT);
                let (mut re, mut im) = (0.0f64, 0.0f64);
                for (k, &coeff) in cp.0.iter().enumerate() {
                    if coeff == 1 {
                        re += cos_tab[k];
                        im -= sin_tab[k];
                    } else if coeff == Q_C - 1 {
                        re -= cos_tab[k];
                        im += sin_tab[k];
                    }
                }
                if re * re + im * im < threshold_sq {
                    let prod = cp.ntt().pointwise_mul(&eigen_hat).inv_ntt();
                    if prod.inf_norm() < ZK_VERIFY_BOUND {
                        return (ch, v, prod);
                    }
                }
            }
            panic!("failed to grind small |c(conj(zeta_0))| within 200k attempts");
        };

        // (a) `e_1 = eigen`, `r = 0`:
        let mut u_e = zeros.clone();
        u_e[0] = eigen.clone();
        let (ch_e, v_e, prod_e) = grind_for_u(&u_e);
        let mut ze_eig = zeros.clone();
        ze_eig[0] = prod_e;
        let ct_e = PqVetKdCiphertext {
            canister_scope: SCOPE.into(),
            identity: ID.into(),
            u_vec: wire(&u_e),
            v_poly: WirePoly64::from(&v_e),
            encrypted_payload: ByteBuf::new(),
            bchk_cca_tag: ByteArray::new([0; 32]),
            zk_proof: CiphertextZkProof {
                c_hash: ByteArray::new(ch_e),
                t_zk: wire(&zeros),
                z_r: wire(&zeros),
                z_e: wire(&ze_eig),
            },
        };
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &ct_e).is_ok());

        // (b) `r = eigen`, `e_1 = 0` (`u = A^T r mod Q_C` looks uniform mod Q_C!):
        let mut r_eig = zeros.clone();
        r_eig[0] = eigen.clone();
        let u_r = mat_transpose_vec_ntt_qc(&a_hat, &r_eig);
        assert!(u_r[0].inf_norm() > Q_C / 8, "u = A^T r is wide mod Q_C");
        let (ch_r, v_r, prod_r) = grind_for_u(&u_r);
        let mut zr_eig = zeros.clone();
        zr_eig[0] = prod_r;
        let ct_r = PqVetKdCiphertext {
            canister_scope: SCOPE.into(),
            identity: ID.into(),
            u_vec: wire(&u_r),
            v_poly: WirePoly64::from(&v_r),
            encrypted_payload: ByteBuf::new(),
            bchk_cca_tag: ByteArray::new([0; 32]),
            zk_proof: CiphertextZkProof {
                c_hash: ByteArray::new(ch_r),
                t_zk: wire(&zeros),
                z_r: wire(&zr_eig),
                z_e: wire(&zeros),
            },
        };
        assert!(verify_ciphertext_zk_proof(&mpk, SCOPE, ID, &ct_r).is_ok());
        // Replicas emit `<S_id, A^T r> + smudge = <P_id, r> - <E_id, r> + smudge`.
        let set = [1u32, 2, 3];
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let agg = aggregate_encrypted_vetkd_shares(&derive_shares(&reps, &set, 9, &ct_r, &tpk, &mut rng), 3).unwrap();
        let c1 = wire_vec_to_array(&agg.c1_sum, "c1").unwrap();
        let d = agg.c2_sum.try_to_poly_canonical().unwrap().sub(&inner_prod_ntt(&tsk.s_tpk, &c1));
        let p_id = derive_scoped_pk(&mpk, SCOPE, ID).unwrap();
        let (s0, s1) = (reconstruct(&reps, &set, false), reconstruct(&reps, &set, true));
        let h_id = hash_identity_to_sparse_poly(SCOPE, ID);
        let s_id: [Poly64; K_IBE] = core::array::from_fn(|i| s0[i].add(&h_id.mul_negacyclic(&s1[i])));
        let a_sid = mat_vec_ntt_qc(&a_hat, &s_id);
        let e_id_0 = p_id[0].sub(&a_sid[0]);
        let leaked_signal = Poly64::zero().sub(&e_id_0.mul_negacyclic(&eigen));
        let residual = d.sub(&p_id[0].mul_negacyclic(&eigen)).sub(&leaked_signal);
        assert!(residual.inf_norm() <= 3 * SMUDGE_BOUND + (1 << 20));
    }

    #[test]
    fn reshare_pq_vetkd_committee_preserves_mpk_and_decrypts_prior_ciphertexts() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x7E7D_4E54);
        let prf1 = crate::shamir::setup_pairwise_prf_network(3, &mut rng);
        let (mpk1, reps1) = run_pq_vetkd_dkg(2, 3, &prf1, &mut rng);
        let ct = pq_vetkd_encrypt(&mpk1, SCOPE, ID, b"reshared-vetkd-secret", &mut rng);

        // Invalid parameters are rejected cleanly.
        assert!(reshare_pq_vetkd_committee(&mpk1, &reps1, &[1], 3, 4, &mut rng).is_err());
        assert!(reshare_pq_vetkd_committee(&mpk1, &reps1, &[1, 3], 1, 4, &mut rng).is_err());
        assert!(reshare_pq_vetkd_committee(&mpk1, &reps1, &[1, 3], 5, 4, &mut rng).is_err());

        // Reshare 2-of-3 -> 3-of-4 and chain 3-of-4 -> 3-of-5.
        let (mpk2, reps2) = reshare_pq_vetkd_committee(&mpk1, &reps1, &[1, 3], 3, 4, &mut rng)
            .expect("2-of-3 -> 3-of-4 vetKD reshare");
        assert_eq!(mpk2.rho_ibe, mpk1.rho_ibe);
        assert_eq!(mpk2.p0_master, mpk1.p0_master);
        assert_eq!(mpk2.p1_master, mpk1.p1_master);
        assert_eq!((mpk2.threshold, mpk2.num_parties), (3, 4));
        assert_eq!(
            reconstruct(&reps2, &[1, 2, 4], false),
            reconstruct(&reps1, &[1, 2], false)
        );
        assert_eq!(
            reconstruct(&reps2, &[2, 3, 4], true),
            reconstruct(&reps1, &[2, 3], true)
        );
        // Cross-epoch isolation: old epoch-1 share 1 + new epoch-2 shares 2,3 do NOT reconstruct S0.
        let mut mixed = BTreeMap::new();
        mixed.insert(1, reps1[&1].clone());
        mixed.insert(2, reps2[&2].clone());
        mixed.insert(3, reps2[&3].clone());
        assert_ne!(
            reconstruct(&mixed, &[1, 2, 3], false),
            reconstruct(&reps1, &[1, 2], false)
        );

        let (mpk3, reps3) = reshare_pq_vetkd_committee(&mpk2, &reps2, &[1, 2, 4], 3, 5, &mut rng)
            .expect("3-of-4 -> 3-of-5 chained vetKD reshare");
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let shares = derive_shares(&reps3, &[2, 3, 5], 42, &ct, &tpk, &mut rng);
        let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        let pt = client_decrypt_with_vetkd_share(&mpk3, &tsk, &ct, &agg).unwrap();
        assert_eq!(pt, b"reshared-vetkd-secret");
    }
}
