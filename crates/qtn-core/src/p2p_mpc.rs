//! Peer-to-Peer Encrypted Bit-Sliced MPC & Zero-Knowledge Dispute Attribution for `p2p_node`
//! (`QTN-REFACTOR-TSS-V3`, `T01`, `T02`, `T03`, `T04`, `T05`, `T06`, `T07`).
//!
//! Replaces coordinator-side nonce synthesis (`PqPreSignatureStash::generate_bundle_with_id`) and
//! coordinator-side pre-rejection `z_sum` reconstruction (`evaluate_single_slot_shares`) with
//! genuine peer-to-peer `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` encrypted ceremonies
//! executed directly between isolated replica TCP daemons:
//! 1. **Dealerless 16-Slot Pre-Signature Ceremony (`run_replica_peer_presig_ceremony`)**:
//!    - Exact 20-bit uniform FIPS 204 `ExpandMask` nonces $y \in [-(\Gamma_1 - 1), \Gamma_1]^L$
//!      with zero offline `w_0` pre-filtering (`T03`),
//!    - Per-replica isolated `os_seeded_rng()` (`T04`),
//!    - Multi-dealer mod-$Q$ masking + `8191 * H` Mersenne fold + Zero-Gate One-Hot `HighBits`
//!      so neither the coordinator nor any replica observes `y`, `w`, or `w_0` (`T01`, `T05`),
//!    - Cross-party hardware `GF(2^128)` SPDZ MAC commitment-and-open check (`T06`).
//! 2. **Zero-Rejected-`z` Online Signing Ceremony (`run_replica_peer_online_sign`)**:
//!    - Evaluates norm, `LowBits`, `HighBits`, carry-envelope, `ct0`, and `MakeHint` weight
//!      predicates privately inside 128-way bit-sliced MPC + `GF(2^128)` SPDZ MAC (`T02`, `T05`, `T06`),
//!    - Rejected slots sync irreversible `B:<bid>:S:<slot>:REJ` tombstones and zeroize `masked_z`
//!      locally — **0 `z` bytes** ever leave any replica on a rejected slot (`T02`),
//!    - Poisoned slots (`!env_ok`) abort before opening `accept` or `z`, producing `COSE_Sign1`
//!      shares + `COSE_Sign1` pairwise mask openings + Plonky3 `SignDisputeAir` ZK proofs for
//!      deterministic culprit attribution without reading private replica secrets (`T07`),
//!    - Winning slot verifies `t` `ML-DSA-65` `WireSlotAcceptPermit`s over the session transcript
//!      and syncs `W:<bid>:S:<slot>` before releasing ONLY the single accepted slot's share (`T02`).

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::p2p_node::{
    slot_nonce_manifest_digest, WirePairwiseMaskOpening, WireSigShareBundle,
};
use crate::ring::{
    compute_c_tilde, compute_mu, mat_vec_mul, mod_q, os_seeded_rng, poly_mul, sample_in_ball,
    vec_inf_norm, w1_decode, w1_encode, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA, PK_BYTES, Q,
    SIG_BYTES,
};
use crate::shamir::{inv_mod_q, lagrange_coefficients, NodeId};
use crate::signer::{replica_create_single_slot_share, SingleSlotSigShare, ThresholdSigShareBundle};
use crate::stash::{
    compute_slot_nonce_poseidon_commitment, PreSignatureBundlePublic, ReplicaNonceBundleShare,
    PRESIG_BUNDLE_SLOTS_V3,
};
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use qtn_zk::{
    decrypt_arbitrary_payload, encrypt_arbitrary_payload_deterministic, prove_sign_dispute,
    verify_sign_dispute, SignDisputeStatement, SignDisputeWitness, ML_KEM_768_CT_BYTES,
    ML_KEM_768_DK_BYTES, ML_KEM_768_EK_BYTES,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::{ChaCha12Rng, ChaCha20Rng};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const PEER_KEM_HANDSHAKE_SIG_CTX: &[u8] = b"qtn-p2p-peer-kem-hs-v3";
const PEER_SLOT_PERMIT_SIG_CTX: &[u8] = b"qtn-p2p-slot-permit-v3";
const MAX_PEER_FRAME_BYTES: usize = 16 * 1024 * 1024;
const BEAVER_REFILL_WORDS: usize = 32_768;
const PRSS_TILE_WORDS: usize = 64;

/// Mailbox routing inbound peer-to-peer ceremony TCP connections by `(session_id, sender_node_id)`.
pub type PeerStreamMailbox = Arc<(Mutex<BTreeMap<([u8; 32], NodeId), TcpStream>>, Condvar)>;

/// Public peer-to-peer MPC endpoint advertised by each isolated replica daemon.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PeerMpcEndpoint {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub peer_addr: String,
    #[cbor(key = 3)]
    pub auth_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 4)]
    pub kem_ek: ByteBuf,
}

/// Replica-signed `ML-DSA-65` quorum permit authorizing release of the winning slot's `masked_z`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSlotAcceptPermit {
    #[cbor(key = 1)]
    pub signer_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: u32,
    #[cbor(key = 4)]
    pub echo_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
}

impl WireSlotAcceptPermit {
    pub fn signing_bytes(
        session_id: &[u8; 32],
        signer_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        echo_digest: &[u8; 32],
    ) -> [u8; 84] {
        let mut buf = [0u8; 84];
        buf[..24].copy_from_slice(b"QTN-P2P-SLOT-PERMIT-V3||");
        buf[24..56].copy_from_slice(session_id);
        buf[56..60].copy_from_slice(&signer_id.to_be_bytes());
        buf[60..68].copy_from_slice(&bundle_id.to_be_bytes());
        buf[68..72].copy_from_slice(&slot_idx.to_be_bytes());
        buf[72..84].copy_from_slice(&echo_digest[..12]);
        buf
    }

    pub fn sign(
        session_id: &[u8; 32],
        signer_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        echo_digest: [u8; 32],
        sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_bytes)
            .map_err(|_| "INVALID_REPLICA_AUTH_SK".to_string())?;
        let msg = Self::signing_bytes(session_id, signer_id, bundle_id, slot_idx, &echo_digest);
        let sig = sk
            .try_sign(&msg, PEER_SLOT_PERMIT_SIG_CTX)
            .map_err(|_| "SIGN_SLOT_PERMIT_FAILED".to_string())?;
        Ok(Self {
            signer_id,
            bundle_id,
            slot_idx,
            echo_digest: ByteArray::new(echo_digest),
            signature: ByteBuf::from(sig.to_vec()),
        })
    }

    pub fn verify(&self, session_id: &[u8; 32], pk_bytes: &[u8; PK_BYTES]) -> bool {
        let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
            return false;
        };
        let msg = Self::signing_bytes(
            session_id,
            self.signer_id,
            self.bundle_id,
            self.slot_idx,
            &self.echo_digest,
        );
        pk.verify(&msg, &sig_arr, PEER_SLOT_PERMIT_SIG_CTX)
    }
}

/// Cryptographic dispute bundle emitted by an honest replica when `!env_ok` detects active share
/// tampering on `disputed_slot` (`T07`: zero access to private `ReplicaState` / `ReplicaNonceBundleShare`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireReplicaSlotDisputePacket {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub disputed_slot: u32,
    #[cbor(key = 4)]
    pub signed_bundle: WireSigShareBundle,
    #[cbor(key = 5)]
    pub pairwise_opening: WirePairwiseMaskOpening,
    #[cbor(key = 6)]
    pub sign_dispute_proof: ByteBuf,
}

/// Outcome returned by a replica after executing `run_replica_peer_online_sign`.
pub enum ReplicaOnlineSignOutcome {
    Winner {
        winning_slot: usize,
        rejected_slots_zeroized: usize,
        masked_z: [Poly; L],
        permits: Vec<WireSlotAcceptPermit>,
    },
    AllRejected {
        evaluated_slots: usize,
    },
    Dispute {
        disputed_slot: usize,
        packet: WireReplicaSlotDisputePacket,
    },
}

// ============================================================================
// Constant-Time Hardware `GF(2^128)` & Barrett `F_Q` Arithmetic
// ============================================================================

const GF2_128_POLY_LOW: u128 = 0x87;

#[inline]
const fn gf2_128_reduce256(lo: u128, hi: u128) -> u128 {
    let r_lo = hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7);
    let r_hi = (hi >> 127) ^ (hi >> 126) ^ (hi >> 121);
    let r_hi_red = r_hi ^ (r_hi << 1) ^ (r_hi << 2) ^ (r_hi << 7);
    lo ^ r_lo ^ r_hi_red
}

#[inline]
pub const fn gf2_128_mul_ct_soft(mut x: u128, mut y: u128) -> u128 {
    let mut z = 0u128;
    let mut i = 0;
    while i < 128 {
        let mask_y = 0u128.wrapping_sub(y & 1);
        z ^= x & mask_y;
        let msb_x = 0u128.wrapping_sub(x >> 127);
        x = (x << 1) ^ (GF2_128_POLY_LOW & msb_x);
        y >>= 1;
        i += 1;
    }
    z
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn gf2_128_mul_pmull(a: u128, b: u128) -> u128 {
    use core::arch::aarch64::vmull_p64;
    let a0 = a as u64;
    let a1 = (a >> 64) as u64;
    let b0 = b as u64;
    let b1 = (b >> 64) as u64;
    let p0: u128 = core::mem::transmute(vmull_p64(a0, b0));
    let p2: u128 = core::mem::transmute(vmull_p64(a1, b1));
    let pm: u128 = core::mem::transmute(vmull_p64(a0 ^ a1, b0 ^ b1));
    let p1 = pm ^ p0 ^ p2;
    gf2_128_reduce256(p0 ^ (p1 << 64), p2 ^ (p1 >> 64))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[inline]
unsafe fn gf2_128_mul_pclmul(a: u128, b: u128) -> u128 {
    use core::arch::x86_64::{_mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};
    let a0 = a as i64;
    let a1 = (a >> 64) as i64;
    let b0 = b as i64;
    let b1 = (b >> 64) as i64;
    let va = _mm_set_epi64x(a1, a0);
    let vb = _mm_set_epi64x(b1, b0);
    let p0: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x00>(va, vb));
    let p2: u128 = core::mem::transmute(_mm_clmulepi64_si128::<0x11>(va, vb));
    let pm = _mm_clmulepi64_si128::<0x00>(_mm_set_epi64x(0, a0 ^ a1), _mm_set_epi64x(0, b0 ^ b1));
    let p1: u128 = core::mem::transmute(_mm_xor_si128(
        pm,
        _mm_xor_si128(core::mem::transmute(p0), core::mem::transmute(p2)),
    ));
    gf2_128_reduce256(p0 ^ (p1 << 64), p2 ^ (p1 >> 64))
}

#[inline]
pub fn gf2_128_mul(a: u128, b: u128) -> u128 {
    #[cfg(all(target_arch = "aarch64", target_feature = "aes"))]
    {
        unsafe { gf2_128_mul_pmull(a, b) }
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "aes")))]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            unsafe { gf2_128_mul_pmull(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
    {
        unsafe { gf2_128_mul_pclmul(a, b) }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "pclmulqdq")))]
    {
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            unsafe { gf2_128_mul_pclmul(a, b) }
        } else {
            gf2_128_mul_ct_soft(a, b)
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        gf2_128_mul_ct_soft(a, b)
    }
}

#[inline]
pub fn gf2_128_inv(x: u128) -> u128 {
    assert_ne!(x, 0, "gf2_128_inv(0)");
    #[inline]
    fn sq_n(mut v: u128, n: usize) -> u128 {
        for _ in 0..n {
            v = gf2_128_mul(v, v);
        }
        v
    }
    let x1 = x;
    let x2 = gf2_128_mul(sq_n(x1, 1), x1);
    let x4 = gf2_128_mul(sq_n(x2, 2), x2);
    let x8 = gf2_128_mul(sq_n(x4, 4), x4);
    let x16 = gf2_128_mul(sq_n(x8, 8), x8);
    let x32 = gf2_128_mul(sq_n(x16, 16), x16);
    let x64 = gf2_128_mul(sq_n(x32, 32), x32);
    let x126 = gf2_128_mul(
        sq_n(x64, 62),
        gf2_128_mul(
            sq_n(x32, 30),
            gf2_128_mul(
                sq_n(x16, 14),
                gf2_128_mul(sq_n(x8, 6), gf2_128_mul(sq_n(x4, 2), x2)),
            ),
        ),
    );
    let x127 = gf2_128_mul(sq_n(x126, 1), x1);
    sq_n(x127, 1)
}

#[inline(always)]
const fn barrett_mod_q_u64(x: u64) -> i32 {
    const Q_U64: u64 = Q as u64;
    const M56: u128 = (1u128 << 56) / (Q_U64 as u128);
    let q_est = ((x as u128 * M56) >> 56) as u64;
    let r = x - q_est * Q_U64;
    if r >= Q_U64 {
        (r - Q_U64) as i32
    } else {
        r as i32
    }
}

#[inline]
fn pow_mod_q(mut base: u64, mut exp: usize) -> u64 {
    let mut acc = 1u64;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = barrett_mod_q_u64(acc * base) as u64;
        }
        base = barrett_mod_q_u64(base * base) as u64;
        exp >>= 1;
    }
    acc
}

fn fq_lagrange_weights_at(xs: &[NodeId], eval_x: u32) -> Result<Vec<i32>, String> {
    if xs.is_empty() {
        return Err("FQ_EMPTY_POINTS".into());
    }
    let ex = eval_x as i64;
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi_u32) in xs.iter().enumerate() {
        let xi = xi_u32 as i64;
        let mut num = 1i64;
        let mut den = 1i64;
        for (j, &xj_u32) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi_u32 == xj_u32 {
                return Err(format!("FQ_DUPLICATE_POINT: {xi_u32}"));
            }
            let xj = xj_u32 as i64;
            num = mod_q(num * mod_q(ex - xj) as i64) as i64;
            den = mod_q(den * mod_q(xi - xj) as i64) as i64;
        }
        out.push(mod_q(num * (inv_mod_q(den as i32) as i64)));
    }
    Ok(out)
}

#[derive(Clone, Debug)]
struct FqShamirContext {
    party_ids: Vec<NodeId>,
    degree: usize,
    rec_d_weights: Vec<i32>,
    rec_2d_weights: Option<Vec<i32>>,
    check_d_rows: Vec<(usize, Vec<i32>)>,
    check_2d_rows: Vec<(usize, Vec<i32>)>,
}

impl FqShamirContext {
    fn new(party_ids: &[NodeId], degree: usize) -> Result<Self, String> {
        if party_ids.len() <= degree {
            return Err("FQ_SHAMIR_TOO_FEW_PARTIES".into());
        }
        let rec_d_weights = fq_lagrange_weights_at(&party_ids[..=degree], 0)?;
        let mut check_d_rows = Vec::new();
        for k in (degree + 1)..party_ids.len() {
            check_d_rows.push((k, fq_lagrange_weights_at(&party_ids[..=degree], party_ids[k])?));
        }
        let deg2_need = 2 * degree + 1;
        let (rec_2d_weights, check_2d_rows) = if party_ids.len() >= deg2_need {
            let w = fq_lagrange_weights_at(&party_ids[..deg2_need], 0)?;
            let mut rows = Vec::new();
            for k in deg2_need..party_ids.len() {
                rows.push((k, fq_lagrange_weights_at(&party_ids[..deg2_need], party_ids[k])?));
            }
            (Some(w), rows)
        } else {
            (None, Vec::new())
        };
        Ok(Self {
            party_ids: party_ids.to_vec(),
            degree,
            rec_d_weights,
            rec_2d_weights,
            check_d_rows,
            check_2d_rows,
        })
    }

    fn share_vec<R: Rng>(&self, secrets: &[i32], deg: usize, rng: &mut R) -> Vec<Vec<i32>> {
        let m = self.party_ids.len();
        let len = secrets.len();
        let mut out = vec![vec![0i32; len]; m];
        if deg == 0 {
            for row in out.iter_mut() {
                row.copy_from_slice(secrets);
            }
            return out;
        }
        let mut coeffs = vec![vec![0i32; len]; deg];
        for c in &mut coeffs {
            for v in c.iter_mut() {
                *v = rng.random_range(0..Q);
            }
        }
        for (p, &id) in self.party_ids.iter().enumerate() {
            let x = id as u64;
            let dst = &mut out[p];
            dst.copy_from_slice(&coeffs[deg - 1]);
            for k in (0..(deg - 1)).rev() {
                let ck = &coeffs[k];
                for i in 0..len {
                    dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (ck[i] as u64));
                }
            }
            for i in 0..len {
                dst[i] = barrett_mod_q_u64((dst[i] as u64) * x + (secrets[i] as u64));
            }
        }
        for c in &mut coeffs {
            c.zeroize();
        }
        out
    }

    fn open_degree_d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let len = shares[0].len();
        let need = self.degree + 1;
        for (k, row) in &self.check_d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!("FQ_RS_DEGREE_D_FAULT: party idx {k} wire {i}"));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (self.rec_d_weights[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }

    fn open_degree_2d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
        let Some(rec_w) = &self.rec_2d_weights else {
            return Err("FQ_DEGREE_2D_REQUIRES_HONEST_MAJORITY".into());
        };
        let len = shares[0].len();
        let need = 2 * self.degree + 1;
        for (k, row) in &self.check_2d_rows {
            let actual = &shares[*k];
            for i in 0..len {
                let mut acc = 0u64;
                for p in 0..need {
                    acc += (row[p] as u64) * (shares[p][i] as u64);
                }
                if barrett_mod_q_u64(acc) != actual[i] {
                    return Err(format!("FQ_RS_DEGREE_2D_FAULT: party idx {k} wire {i}"));
                }
            }
        }
        let mut out = vec![0i32; len];
        for i in 0..len {
            let mut acc = 0u64;
            for p in 0..need {
                acc += (rec_w[p] as u64) * (shares[p][i] as u64);
            }
            out[i] = barrett_mod_q_u64(acc);
        }
        Ok(out)
    }
}

#[inline]
fn gf128_eval_poly(coeffs: &[u128], x: u128) -> u128 {
    let mut acc = 0u128;
    for &c in coeffs.iter().rev() {
        acc = gf2_128_mul(acc, x) ^ c;
    }
    acc
}

fn gf128_lagrange_weights_at_zero(xs: &[NodeId]) -> Result<Vec<u128>, String> {
    if xs.is_empty() {
        return Err("GF128_EMPTY_POINTS".into());
    }
    let pts: Vec<u128> = xs
        .iter()
        .map(|&id| {
            if id == 0 {
                Err("GF128_ZERO_NODE_ID".to_string())
            } else {
                Ok(id as u128)
            }
        })
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(pts.len());
    for (i, &xi) in pts.iter().enumerate() {
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &xj) in pts.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi == xj {
                return Err("GF128_DUPLICATE_POINT".into());
            }
            num = gf2_128_mul(num, xj);
            den = gf2_128_mul(den, xi ^ xj);
        }
        out.push(gf2_128_mul(num, gf2_128_inv(den)));
    }
    Ok(out)
}

// ============================================================================
// Mutually Authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` Peer Mesh
// ============================================================================

struct EncryptedPeerStream {
    peer_id: NodeId,
    tx_stream: TcpStream,
    rx_stream: TcpStream,
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    session_id: [u8; 32],
    my_id: NodeId,
}

impl EncryptedPeerStream {
    fn build_aad(
        session_id: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        round_no: u64,
        phase: u8,
    ) -> [u8; 69] {
        let mut aad = [0u8; 69];
        aad[..20].copy_from_slice(b"QTN-PEER-AEAD-FR-V3|");
        aad[20..52].copy_from_slice(session_id);
        aad[52..56].copy_from_slice(&sender.to_be_bytes());
        aad[56..60].copy_from_slice(&receiver.to_be_bytes());
        aad[60..68].copy_from_slice(&round_no.to_be_bytes());
        aad[68] = phase;
        aad
    }

    fn build_nonce(round_no: u64, phase: u8) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..8].copy_from_slice(&round_no.to_be_bytes());
        n[8] = phase;
        n
    }

    fn seal_frame(&self, round_no: u64, phase: u8, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*self.tx_key));
        let nonce = Nonce::from(Self::build_nonce(round_no, phase));
        let aad = Self::build_aad(&self.session_id, self.my_id, self.peer_id, round_no, phase);
        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "PEER_AEAD_SEAL_FAILED".to_string())
    }

    fn open_frame(
        &self,
        round_no: u64,
        phase: u8,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let cipher = ChaCha20Poly1305::new(&Key::from(*self.rx_key));
        let nonce = Nonce::from(Self::build_nonce(round_no, phase));
        let aad = Self::build_aad(&self.session_id, self.peer_id, self.my_id, round_no, phase);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| format!("PEER_AEAD_OPEN_FAILED_FROM_{}", self.peer_id))?;
        Ok(Zeroizing::new(pt))
    }
}

fn is_transient_enobufs(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        if err.raw_os_error() == Some(55) {
            return true;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if err.raw_os_error() == Some(105) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if err.raw_os_error() == Some(10055) {
            return true;
        }
    }
    let _ = err;
    false
}

fn write_all_chunked_retry(stream: &mut TcpStream, mut data: &[u8]) -> Result<(), String> {
    const CHUNK: usize = 32 * 1024;
    let deadline = Instant::now() + Duration::from_secs(30);
    while !data.is_empty() {
        let slice = &data[..data.len().min(CHUNK)];
        match stream.write(slice) {
            Ok(0) => return Err("peer TCP write returned EOF".into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_transient_enobufs(&e) => {
                if Instant::now() >= deadline {
                    return Err(e.to_string());
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn write_raw_len_frame(stream: &mut TcpStream, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_PEER_FRAME_BYTES {
        return Err("PEER_FRAME_EXCEEDS_16MIB_CAP".into());
    }
    let len = (bytes.len() as u32).to_be_bytes();
    write_all_chunked_retry(stream, &len)?;
    write_all_chunked_retry(stream, bytes)?;
    stream.flush().map_err(|e| e.to_string())
}

fn read_raw_len_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_PEER_FRAME_BYTES {
        return Err("PEER_INBOUND_FRAME_EXCEEDS_16MIB_CAP".into());
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
    }
    Ok(buf)
}

fn kem_handshake_signing_bytes(
    session_id: &[u8; 32],
    sender: NodeId,
    receiver: NodeId,
    ct_digest: &[u8; 32],
) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[..24].copy_from_slice(b"QTN-PEER-KEM-HS-SIG-V3||");
    out[24..56].copy_from_slice(session_id);
    out[56..60].copy_from_slice(&sender.to_be_bytes());
    out[60..64].copy_from_slice(&receiver.to_be_bytes());
    out[64..96].copy_from_slice(ct_digest);
    out
}

fn derive_directional_aead_key(
    session_id: &[u8; 32],
    sender: NodeId,
    receiver: NodeId,
    k_lo: &[u8; 32],
    k_hi: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-PEER-DIRECTIONAL-AEAD-V3|");
    h.update(session_id);
    h.update(sender.to_be_bytes());
    h.update(receiver.to_be_bytes());
    h.update(k_lo);
    h.update(k_hi);
    h.finalize().into()
}

/// Establishes mutually authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305`
/// `TCP_NODELAY` streams across `roster` without touching the coordinator.
#[allow(clippy::too_many_arguments)]
fn establish_replica_aead_mesh(
    session_id: [u8; 32],
    key_slot_tag: u8,
    bundle_id: u64,
    my_id: NodeId,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    roster: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    mailbox: &PeerStreamMailbox,
) -> Result<BTreeMap<NodeId, EncryptedPeerStream>, String> {
    let my_sk = ml_dsa_65::PrivateKey::try_from_bytes(*my_auth_sk_bytes)
        .map_err(|_| "INVALID_REPLICA_AUTH_SK".to_string())?;
    let mut rng = os_seeded_rng();
    let mut raw_streams: BTreeMap<NodeId, TcpStream> = BTreeMap::new();

    // 1. Deterministic `my_id < peer` TCP connect / `my_id > peer` mailbox accept (0 deadlock).
    for &peer in roster {
        if peer <= my_id {
            continue;
        }
        let ep = peer_endpoints
            .get(&peer)
            .ok_or_else(|| format!("MISSING_PEER_ENDPOINT_{peer}"))?;
        let sa: SocketAddr = ep
            .peer_addr
            .parse()
            .map_err(|e| format!("BAD_PEER_SOCKET_ADDR_{peer}: {e}"))?;
        let mut s = TcpStream::connect_timeout(&sa, Duration::from_secs(10))
            .map_err(|e| format!("PEER_TCP_CONNECT_FAILED_{peer}: {e}"))?;
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_secs(45)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(45)));
        let mut hdr = [0u8; 36];
        hdr[..32].copy_from_slice(&session_id);
        hdr[32..36].copy_from_slice(&my_id.to_be_bytes());
        write_all_chunked_retry(&mut s, &hdr)
            .and_then(|_| s.flush().map_err(|e| e.to_string()))
            .map_err(|e| format!("PEER_TCP_HDR_WRITE_FAILED_{peer}: {e}"))?;
        raw_streams.insert(peer, s);
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    for &peer in roster {
        if peer >= my_id {
            continue;
        }
        let (lock, cvar) = &**mailbox;
        let mut guard = lock.lock().unwrap();
        let stream = loop {
            if let Some(s) = guard.remove(&(session_id, peer)) {
                break s;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(format!("PEER_TCP_ACCEPT_TIMEOUT_WAITING_FOR_{peer}"));
            }
            let (g, _) = cvar.wait_timeout(guard, rem).unwrap();
            guard = g;
        };
        drop(guard);
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(45)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(45)));
        raw_streams.insert(peer, stream);
    }

    // 2. 1-RTT mutual FIPS 203 `ML-KEM-768` + FIPS 204 `ML-DSA-65` key exchange across all peers.
    let mut outbound_hs: BTreeMap<NodeId, (Zeroizing<[u8; 32]>, Vec<u8>)> = BTreeMap::new();
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let ep = peer_endpoints
            .get(&peer)
            .ok_or_else(|| format!("MISSING_PEER_ENDPOINT_{peer}"))?;
        if ep.kem_ek.len() != ML_KEM_768_EK_BYTES {
            return Err(format!("INVALID_PEER_KEM_EK_LEN_{peer}"));
        }
        let mut my_half_secret = Zeroizing::new([0u8; 32]);
        let mut kem_seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *my_half_secret);
        rng.fill(&mut *kem_seed);
        let (ct_bytes, ct_digest) = encrypt_arbitrary_payload_deterministic(
            &session_id,
            key_slot_tag,
            bundle_id,
            my_id,
            peer,
            &session_id,
            &ep.kem_ek,
            &kem_seed,
            &*my_half_secret,
        )?;
        let sig_msg = kem_handshake_signing_bytes(&session_id, my_id, peer, &ct_digest);
        let sig = my_sk
            .try_sign(&sig_msg, PEER_KEM_HANDSHAKE_SIG_CTX)
            .map_err(|_| "SIGN_PEER_KEM_HANDSHAKE_FAILED".to_string())?;
        let mut wire = Vec::with_capacity(ct_bytes.len() + SIG_BYTES);
        wire.extend_from_slice(&ct_bytes);
        wire.extend_from_slice(&sig);
        outbound_hs.insert(peer, (my_half_secret, wire));
    }

    let mut tx_streams: BTreeMap<NodeId, TcpStream> = BTreeMap::new();
    for (&peer, s) in &raw_streams {
        tx_streams.insert(
            peer,
            s.try_clone()
                .map_err(|e| format!("CLONE_PEER_TCP_STREAM_{peer}: {e}"))?,
        );
    }

    let inbound_hs: BTreeMap<NodeId, Vec<u8>> = std::thread::scope(|scope| {
        let writer = scope.spawn(|| -> Result<(), String> {
            for (&peer, (_, wire)) in &outbound_hs {
                write_raw_len_frame(tx_streams.get_mut(&peer).unwrap(), wire)?;
            }
            Ok(())
        });
        let mut recvd = BTreeMap::new();
        for (&peer, rx_s) in &mut raw_streams {
            recvd.insert(peer, read_raw_len_frame(rx_s)?);
        }
        writer
            .join()
            .map_err(|_| "PEER_HS_WRITER_PANICKED".to_string())??;
        Ok::<_, String>(recvd)
    })?;

    let expected_ct_len = ML_KEM_768_CT_BYTES + 32 + 16;
    let mut mesh = BTreeMap::new();
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let wire = &inbound_hs[&peer];
        if wire.len() != expected_ct_len + SIG_BYTES {
            return Err(format!("INVALID_PEER_KEM_HS_WIRE_LEN_FROM_{peer}"));
        }
        let ct_part = &wire[..expected_ct_len];
        let sig_arr: [u8; SIG_BYTES] = wire[expected_ct_len..].try_into().unwrap();
        let ct_digest: [u8; 32] = Sha3_256::digest(ct_part).into();
        let ep = &peer_endpoints[&peer];
        let peer_pk = ml_dsa_65::PublicKey::try_from_bytes(*ep.auth_pk)
            .map_err(|_| format!("INVALID_PEER_AUTH_PK_{peer}"))?;
        let sig_msg = kem_handshake_signing_bytes(&session_id, peer, my_id, &ct_digest);
        if !peer_pk.verify(&sig_msg, &sig_arr, PEER_KEM_HANDSHAKE_SIG_CTX) {
            return Err(format!("PEER_KEM_HS_SIGNATURE_REJECTED_FROM_{peer}"));
        }
        let peer_half_vec = decrypt_arbitrary_payload(
            &session_id,
            key_slot_tag,
            bundle_id,
            peer,
            my_id,
            &session_id,
            &ct_digest,
            32,
            my_kem_dk_bytes,
            ct_part,
        )?;
        let mut peer_half = Zeroizing::new([0u8; 32]);
        peer_half.copy_from_slice(&peer_half_vec);
        let (my_half, _) = outbound_hs.remove(&peer).unwrap();
        let (k_lo, k_hi) = if my_id < peer {
            (&*my_half, &*peer_half)
        } else {
            (&*peer_half, &*my_half)
        };
        let tx_key = Zeroizing::new(derive_directional_aead_key(
            &session_id,
            my_id,
            peer,
            k_lo,
            k_hi,
        ));
        let rx_key = Zeroizing::new(derive_directional_aead_key(
            &session_id,
            peer,
            my_id,
            k_lo,
            k_hi,
        ));
        mesh.insert(
            peer,
            EncryptedPeerStream {
                peer_id: peer,
                tx_stream: tx_streams.remove(&peer).unwrap(),
                rx_stream: raw_streams.remove(&peer).unwrap(),
                tx_key,
                rx_key,
                session_id,
                my_id,
            },
        );
    }
    Ok(mesh)
}

fn exchange_encrypted_mesh_round(
    my_id: NodeId,
    roster: &[NodeId],
    round_no: u64,
    phase: u8,
    mut per_peer: BTreeMap<NodeId, Vec<u8>>,
    mesh: &mut BTreeMap<NodeId, EncryptedPeerStream>,
) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> {
    let mut out_map = BTreeMap::new();
    if let Some(self_bytes) = per_peer.remove(&my_id) {
        out_map.insert(my_id, Zeroizing::new(self_bytes));
    }
    let mut sealed: Vec<(NodeId, Vec<u8>)> = Vec::with_capacity(per_peer.len());
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let mut pt = per_peer.remove(&peer).unwrap_or_default();
        let ct = mesh[&peer].seal_frame(round_no, phase, &pt)?;
        pt.zeroize();
        sealed.push((peer, ct));
    }

    // Full-duplex write + read so multi-hundred-KiB bit-sliced batches never stall OS TCP buffers.
    let mut tx_clones: Vec<(NodeId, TcpStream, Vec<u8>)> = Vec::with_capacity(sealed.len());
    for (peer, ct) in sealed {
        let s = mesh[&peer]
            .tx_stream
            .try_clone()
            .map_err(|e| format!("PEER_TX_CLONE_ERR: {e}"))?;
        tx_clones.push((peer, s, ct));
    }
    let raw_in: Vec<(NodeId, Vec<u8>)> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> Result<(), String> {
            for (_peer, mut s, ct) in tx_clones {
                write_raw_len_frame(&mut s, &ct)?;
            }
            Ok(())
        });
        let mut recvd = Vec::with_capacity(roster.len().saturating_sub(1));
        for &peer in roster {
            if peer == my_id {
                continue;
            }
            let ct = read_raw_len_frame(&mut mesh.get_mut(&peer).unwrap().rx_stream)?;
            recvd.push((peer, ct));
        }
        writer
            .join()
            .map_err(|_| "PEER_ROUND_WRITER_PANICKED".to_string())??;
        Ok::<_, String>(recvd)
    })?;

    for (peer, ct) in raw_in {
        let pt = mesh[&peer].open_frame(round_no, phase, &ct)?;
        out_map.insert(peer, pt);
    }
    Ok(out_map)
}

// ============================================================================
// 128-Way Bit-Sliced Replicated-PRSS Boolean & `GF(2^128)` SPDZ MAC Engine
// ============================================================================

#[inline(always)]
fn tail_mask(bit_len: usize) -> u128 {
    let rem = bit_len & 127;
    if rem == 0 {
        u128::MAX
    } else {
        (1u128 << rem) - 1
    }
}

#[derive(Clone, Debug, Default)]
struct PackedShareBits {
    words: Vec<u128>,
    bit_len: usize,
}

impl Drop for PackedShareBits {
    fn drop(&mut self) {
        self.words.zeroize();
    }
}

impl PackedShareBits {
    #[inline]
    fn zeros(bit_len: usize, is_core: bool) -> Self {
        let word_len = if is_core { bit_len.div_ceil(128) } else { 0 };
        Self {
            words: vec![0u128; word_len],
            bit_len,
        }
    }

    #[inline]
    fn mask_tail(&mut self) {
        if self.bit_len > 0 && !self.words.is_empty() {
            let m = tail_mask(self.bit_len);
            if let Some(last) = self.words.last_mut() {
                *last &= m;
            }
        }
    }

    #[inline]
    fn from_local_bits<F>(bit_len: usize, active: bool, mut getter: F) -> Self
    where
        F: FnMut(usize) -> bool,
    {
        if !active || bit_len == 0 {
            return Self {
                words: Vec::new(),
                bit_len,
            };
        }
        let wlen = bit_len.div_ceil(128);
        let mut words = vec![0u128; wlen];
        for i in 0..bit_len {
            if getter(i) {
                words[i >> 7] |= 1u128 << (i & 127);
            }
        }
        Self { words, bit_len }
    }

    fn slice(&self, start: usize, len: usize) -> Self {
        assert!(start + len <= self.bit_len);
        if len == 0 || self.words.is_empty() {
            return Self {
                words: Vec::new(),
                bit_len: len,
            };
        }
        let out_words = len.div_ceil(128);
        let word_off = start >> 7;
        let bit_off = start & 127;
        let mut words = Vec::with_capacity(out_words);
        if bit_off == 0 {
            words.extend_from_slice(&self.words[word_off..word_off + out_words]);
        } else {
            for w in 0..out_words {
                let lo = self.words[word_off + w] >> bit_off;
                let hi = if word_off + w + 1 < self.words.len() {
                    self.words[word_off + w + 1] << (128 - bit_off)
                } else {
                    0
                };
                words.push(lo | hi);
            }
        }
        let mut out = Self {
            words,
            bit_len: len,
        };
        out.mask_tail();
        out
    }

    fn concat(parts: &[&Self], is_core: bool) -> Self {
        let total_bits: usize = parts.iter().map(|p| p.bit_len).sum();
        if !is_core || total_bits == 0 {
            return Self {
                words: Vec::new(),
                bit_len: total_bits,
            };
        }
        let mut words = vec![0u128; total_bits.div_ceil(128)];
        let mut cursor = 0usize;
        for part in parts {
            if part.bit_len == 0 {
                continue;
            }
            let dst_word = cursor >> 7;
            let dst_shift = cursor & 127;
            let p_words = part.bit_len.div_ceil(128);
            if dst_shift == 0 {
                if words[dst_word] == 0 {
                    words[dst_word..dst_word + p_words].copy_from_slice(&part.words[..p_words]);
                } else {
                    for w in 0..p_words {
                        words[dst_word + w] |= part.words[w];
                    }
                }
            } else {
                for w in 0..p_words {
                    let v = part.words[w];
                    words[dst_word + w] |= v << dst_shift;
                    if dst_word + w + 1 < words.len() {
                        words[dst_word + w + 1] |= v >> (128 - dst_shift);
                    }
                }
            }
            cursor += part.bit_len;
        }
        let mut out = Self {
            words,
            bit_len: total_bits,
        };
        out.mask_tail();
        out
    }
}

fn enumerate_k_subsets(n: usize, k: usize) -> Vec<u16> {
    let mut out = Vec::new();
    for mask in 0u16..(1u16 << n) {
        if (mask.count_ones() as usize) == k {
            out.push(mask);
        }
    }
    out
}

struct FastPrssStreamRng {
    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    round_keys: [[u8; 16]; 11],
    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    counter: u128,
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
    chacha: ChaCha12Rng,
}

impl Drop for FastPrssStreamRng {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        {
            self.round_keys.zeroize();
            self.counter.zeroize();
        }
    }
}

impl FastPrssStreamRng {
    #[inline]
    fn from_seed(seed: [u8; 32]) -> Self {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        {
            let mut kdf = ChaCha12Rng::from_seed(seed);
            let mut round_keys = [[0u8; 16]; 11];
            for rk in &mut round_keys {
                kdf.fill_bytes(rk);
            }
            let mut ctr_bytes = [0u8; 16];
            kdf.fill_bytes(&mut ctr_bytes);
            Self {
                round_keys,
                counter: u128::from_le_bytes(ctr_bytes),
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
        {
            Self {
                chacha: ChaCha12Rng::from_seed(seed),
            }
        }
    }

    #[inline]
    fn fill_u128(&mut self, dst: &mut [u128]) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        unsafe {
            self.fill_u128_aes_neon(dst);
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
        {
            fill_u128_from_rng(&mut self.chacha, dst);
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn fill_u128_aes_neon(&mut self, dst: &mut [u128]) {
        use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let rk = [
            vld1q_u8(self.round_keys[0].as_ptr()),
            vld1q_u8(self.round_keys[1].as_ptr()),
            vld1q_u8(self.round_keys[2].as_ptr()),
            vld1q_u8(self.round_keys[3].as_ptr()),
            vld1q_u8(self.round_keys[4].as_ptr()),
            vld1q_u8(self.round_keys[5].as_ptr()),
            vld1q_u8(self.round_keys[6].as_ptr()),
            vld1q_u8(self.round_keys[7].as_ptr()),
            vld1q_u8(self.round_keys[8].as_ptr()),
            vld1q_u8(self.round_keys[9].as_ptr()),
            vld1q_u8(self.round_keys[10].as_ptr()),
        ];
        let mut ctr = self.counter;
        let chunks = dst.len() / 4;
        let ptr = dst.as_mut_ptr() as *mut u8;
        for idx in 0..chunks {
            let b0 = ctr.to_le_bytes();
            let b1 = ctr.wrapping_add(1).to_le_bytes();
            let b2 = ctr.wrapping_add(2).to_le_bytes();
            let b3 = ctr.wrapping_add(3).to_le_bytes();
            ctr = ctr.wrapping_add(4);
            let mut s0 = vld1q_u8(b0.as_ptr());
            let mut s1 = vld1q_u8(b1.as_ptr());
            let mut s2 = vld1q_u8(b2.as_ptr());
            let mut s3 = vld1q_u8(b3.as_ptr());
            for r in 0..9 {
                let k = rk[r];
                s0 = vaesmcq_u8(vaeseq_u8(s0, k));
                s1 = vaesmcq_u8(vaeseq_u8(s1, k));
                s2 = vaesmcq_u8(vaeseq_u8(s2, k));
                s3 = vaesmcq_u8(vaeseq_u8(s3, k));
            }
            s0 = veorq_u8(vaeseq_u8(s0, rk[9]), rk[10]);
            s1 = veorq_u8(vaeseq_u8(s1, rk[9]), rk[10]);
            s2 = veorq_u8(vaeseq_u8(s2, rk[9]), rk[10]);
            s3 = veorq_u8(vaeseq_u8(s3, rk[9]), rk[10]);
            let off = idx * 64;
            vst1q_u8(ptr.add(off), s0);
            vst1q_u8(ptr.add(off + 16), s1);
            vst1q_u8(ptr.add(off + 32), s2);
            vst1q_u8(ptr.add(off + 48), s3);
        }
        for rem_idx in (chunks * 4)..dst.len() {
            let b0 = ctr.to_le_bytes();
            ctr = ctr.wrapping_add(1);
            let mut s0 = vld1q_u8(b0.as_ptr());
            for r in 0..9 {
                s0 = vaesmcq_u8(vaeseq_u8(s0, rk[r]));
            }
            s0 = veorq_u8(vaeseq_u8(s0, rk[9]), rk[10]);
            vst1q_u8(ptr.add(rem_idx * 16), s0);
        }
        self.counter = ctr;
    }
}

#[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
#[inline]
fn fill_u128_from_rng<R: Rng>(rng: &mut R, dst: &mut [u128]) {
    let byte_slice =
        unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u8, dst.len() * 16) };
    rng.fill_bytes(byte_slice);
    #[cfg(target_endian = "big")]
    for v in dst.iter_mut() {
        *v = u128::from_le(*v);
    }
}

struct LocalPrssSubset {
    leader: usize,
    rng_a: FastPrssStreamRng,
    rng_b: FastPrssStreamRng,
}

struct ReplicaBitslicedEngine<'a, FExchange> {
    my_id: NodeId,
    my_idx: usize,
    roster: &'a [NodeId],
    f: usize,
    num_dealers: usize,
    fq_ctx: FqShamirContext,
    rng: ChaCha20Rng,
    alpha_f_share: Zeroizing<u128>,
    alpha_additive_share: Zeroizing<u128>,
    lambda_2f_zero_gf128: u128,
    prss_subsets: Vec<LocalPrssSubset>,
    prss_bilinear_groups: Vec<(Vec<usize>, Vec<usize>)>,
    c_fold_mask_rngs: Vec<FastPrssStreamRng>,
    beaver_a: Zeroizing<Vec<u128>>,
    beaver_b: Zeroizing<Vec<u128>>,
    beaver_c: Zeroizing<Vec<u128>>,
    beaver_cap_words: usize,
    beaver_cursor: usize,
    phase_seq: u8,
    exchange_fn: FExchange,
}

impl<'a, FExchange> ReplicaBitslicedEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    #[inline]
    fn is_core(&self) -> bool {
        self.my_idx <= self.f
    }

    fn bootstrap(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        let m = roster.len();
        let f = mpc_degree.max(1);
        if m < 2 * f + 1 {
            return Err("REPLICA_MPC_REQUIRES_HONEST_MAJORITY_2F_PLUS_1".into());
        }
        let my_idx = roster
            .binary_search(&my_id)
            .map_err(|_| "REPLICA_NOT_IN_MPC_ROSTER".to_string())?;
        let num_dealers = (f + 1).min(7);
        let fq_ctx = FqShamirContext::new(roster, f)?;
        let deg2_len = 2 * f + 1;
        let lam_2f_vec = gf128_lagrange_weights_at_zero(&roster[..deg2_len])?;
        let lambda_2f_zero_gf128 = if my_idx < deg2_len {
            lam_2f_vec[my_idx]
        } else {
            0u128
        };

        let mut engine = Self {
            my_id,
            my_idx,
            roster,
            f,
            num_dealers,
            fq_ctx,
            rng: os_seeded_rng(),
            alpha_f_share: Zeroizing::new(0),
            alpha_additive_share: Zeroizing::new(0),
            lambda_2f_zero_gf128,
            prss_subsets: Vec::new(),
            prss_bilinear_groups: Vec::new(),
            c_fold_mask_rngs: Vec::new(),
            beaver_a: Zeroizing::new(Vec::new()),
            beaver_b: Zeroizing::new(Vec::new()),
            beaver_c: Zeroizing::new(Vec::new()),
            beaver_cap_words: 0,
            beaver_cursor: 0,
            phase_seq: 0x30,
            exchange_fn,
        };
        engine.init_spdz_and_prss_seeds()?;
        let init_words = initial_gates.div_ceil(128).max(32);
        engine.expand_beaver_words(init_words)?;
        Ok(engine)
    }

    #[inline]
    fn next_phase(&mut self) -> u8 {
        let p = self.phase_seq;
        self.phase_seq = self.phase_seq.wrapping_add(1);
        p
    }

    fn init_spdz_and_prss_seeds(&mut self) -> Result<(), String> {
        let m = self.roster.len();
        let m_core = 2 * self.f + 1;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);
        let mut outbound: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();

        if self.my_idx <= self.f {
            let alpha_d: u128 = self.rng.random::<u128>() | 1;
            let mut poly_f = Zeroizing::new(vec![0u128; self.f + 1]);
            poly_f[0] = alpha_d;
            for c in poly_f.iter_mut().skip(1) {
                *c = self.rng.random::<u128>();
            }
            let mut z_add = Zeroizing::new(vec![0u128; m]);
            let mut z_xor = 0u128;
            for val in z_add.iter_mut().take(m - 1) {
                let r: u128 = self.rng.random();
                *val = r;
                z_xor ^= r;
            }
            z_add[m - 1] = z_xor;
            let lam_f_zero = gf128_lagrange_weights_at_zero(&self.roster[..=self.f])?;
            for (p_idx, &target_id) in self.roster.iter().enumerate() {
                let eval_f = gf128_eval_poly(&poly_f, target_id as u128);
                let base_add = if p_idx <= self.f {
                    gf2_128_mul(lam_f_zero[p_idx], eval_f)
                } else {
                    0u128
                };
                let add_share = base_add ^ z_add[p_idx];
                let buf = outbound.get_mut(&target_id).unwrap();
                buf.extend_from_slice(&eval_f.to_le_bytes());
                buf.extend_from_slice(&add_share.to_le_bytes());
            }

            for p_idx in (self.f + 1)..m_core {
                let fseed: [u8; 32] = self.rng.random();
                outbound
                    .get_mut(&self.roster[p_idx])
                    .unwrap()
                    .extend_from_slice(&fseed);
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(fseed));
            }
            if self.my_idx == 0 {
                let cseed: [u8; 32] = self.rng.random();
                outbound
                    .get_mut(&self.roster[1])
                    .unwrap()
                    .extend_from_slice(&cseed);
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(cseed));
            }

            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                let leader = mask.trailing_zeros() as usize;
                if leader != self.my_idx {
                    continue;
                }
                let seed_a: [u8; 32] = self.rng.random();
                let seed_b: [u8; 32] = self.rng.random();
                for p_idx in 0..m_core {
                    if (mask & (1u16 << p_idx)) != 0 {
                        let buf = outbound.get_mut(&self.roster[p_idx]).unwrap();
                        buf.extend_from_slice(&(s_idx as u16).to_le_bytes());
                        buf.extend_from_slice(&seed_a);
                        buf.extend_from_slice(&seed_b);
                    }
                }
            }
        }

        let phase = self.next_phase();
        let inbound = (self.exchange_fn)(phase, outbound)?;
        let mut alpha_f = 0u128;
        let mut alpha_add = 0u128;
        let mut seed_map: BTreeMap<usize, ([u8; 32], [u8; 32])> = BTreeMap::new();

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let pkt = &inbound[&peer_id];
            if p_idx > self.f {
                if !pkt.is_empty() {
                    return Err("UNEXPECTED_NON_CORE_PRSS_BOOTSTRAP_BYTES".into());
                }
                continue;
            }
            let extra_fseed = usize::from(self.my_idx > self.f && self.my_idx < m_core) * 32
                + usize::from(p_idx == 0 && self.my_idx == 1) * 32;
            let hdr_len = 32 + extra_fseed;
            if pkt.len() < hdr_len || (pkt.len() - hdr_len) % 66 != 0 {
                return Err("INVALID_PRSS_BOOTSTRAP_PACKET_LEN".into());
            }
            let ef = u128::from_le_bytes(pkt[0..16].try_into().unwrap());
            let ea = u128::from_le_bytes(pkt[16..32].try_into().unwrap());
            alpha_f ^= ef;
            alpha_add ^= ea;
            if extra_fseed == 32 {
                let fseed: [u8; 32] = pkt[32..64].try_into().unwrap();
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(fseed));
            }
            for rec in pkt[hdr_len..].chunks_exact(66) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len() {
                    return Err("PRSS_SUBSET_INDEX_OUT_OF_RANGE".into());
                }
                let mask = all_subsets[s_idx];
                if (mask.trailing_zeros() as usize) != p_idx
                    || self.my_idx >= m_core
                    || (mask & (1u16 << self.my_idx)) == 0
                {
                    return Err("PRSS_SUBSET_AUTHORITY_VIOLATION".into());
                }
                let sa: [u8; 32] = rec[2..34].try_into().unwrap();
                let sb: [u8; 32] = rec[34..66].try_into().unwrap();
                seed_map.insert(s_idx, (sa, sb));
            }
        }
        *self.alpha_f_share = alpha_f;
        *self.alpha_additive_share = alpha_add;

        if self.my_idx < m_core {
            let mut global_to_local = vec![usize::MAX; all_subsets.len()];
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                if (mask & (1u16 << self.my_idx)) != 0 {
                    let (sa, sb) = seed_map
                        .remove(&s_idx)
                        .ok_or("MISSING_EXPECTED_PRSS_SUBSET_SEED")?;
                    global_to_local[s_idx] = self.prss_subsets.len();
                    self.prss_subsets.push(LocalPrssSubset {
                        leader: mask.trailing_zeros() as usize,
                        rng_a: FastPrssStreamRng::from_seed(sa),
                        rng_b: FastPrssStreamRng::from_seed(sb),
                    });
                }
            }
            let mut b_to_as: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (s1, &m1) in all_subsets.iter().enumerate() {
                for (s2, &m2) in all_subsets.iter().enumerate() {
                    let inter = m1 & m2;
                    let mut owner = 0usize;
                    for off in 0..m_core {
                        let cand = (s2 + off) % m_core;
                        if (inter & (1u16 << cand)) != 0 {
                            owner = cand;
                            break;
                        }
                    }
                    if owner == self.my_idx {
                        b_to_as
                            .entry(global_to_local[s2])
                            .or_default()
                            .push(global_to_local[s1]);
                    }
                }
            }
            let mut grouped: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
            for (l2, mut a_list) in b_to_as {
                a_list.sort_unstable();
                grouped.entry(a_list).or_default().push(l2);
            }
            self.prss_bilinear_groups = grouped.into_iter().collect();
        }
        Ok(())
    }

    fn expand_beaver_words(&mut self, words: usize) -> Result<(), String> {
        let m_core = 2 * self.f + 1;
        let is_core = self.is_core();
        let in_prss = self.my_idx < m_core;

        let mut new_a = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut new_b = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut new_c = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut c_fold = Zeroizing::new(vec![0u128; if in_prss && !is_core { words } else { 0 }]);

        if in_prss {
            let local_cnt = self.prss_subsets.len();
            let mut tile_a = vec![[0u128; PRSS_TILE_WORDS]; local_cnt];
            let mut tile_b = vec![[0u128; PRSS_TILE_WORDS]; local_cnt];
            let mut z_tmp = Zeroizing::new(vec![0u128; words]);

            let dst_all = if is_core {
                &mut new_c[..]
            } else {
                &mut c_fold[..]
            };
            for zrng in &mut self.c_fold_mask_rngs {
                zrng.fill_u128(&mut z_tmp);
                for w in 0..words {
                    dst_all[w] ^= z_tmp[w];
                }
            }

            let mut sum_a = [0u128; PRSS_TILE_WORDS];
            let mut sum_b = [0u128; PRSS_TILE_WORDS];
            let mut base = 0usize;
            while base < words {
                let tlen = (words - base).min(PRSS_TILE_WORDS);
                for (loc, sub) in self.prss_subsets.iter_mut().enumerate() {
                    sub.rng_a.fill_u128(&mut tile_a[loc][..tlen]);
                    sub.rng_b.fill_u128(&mut tile_b[loc][..tlen]);
                    if is_core && sub.leader == self.my_idx {
                        for w in 0..tlen {
                            new_a[base + w] ^= tile_a[loc][w];
                            new_b[base + w] ^= tile_b[loc][w];
                        }
                    }
                }
                let dst_c = if is_core {
                    &mut new_c[base..base + tlen]
                } else {
                    &mut c_fold[base..base + tlen]
                };
                for (a_idxs, b_idxs) in &self.prss_bilinear_groups {
                    sum_a[..tlen].copy_from_slice(&tile_a[a_idxs[0]][..tlen]);
                    for &l1 in &a_idxs[1..] {
                        let s = &tile_a[l1][..tlen];
                        for w in 0..tlen {
                            sum_a[w] ^= s[w];
                        }
                    }
                    sum_b[..tlen].copy_from_slice(&tile_b[b_idxs[0]][..tlen]);
                    for &l2 in &b_idxs[1..] {
                        let s = &tile_b[l2][..tlen];
                        for w in 0..tlen {
                            sum_b[w] ^= s[w];
                        }
                    }
                    for w in 0..tlen {
                        dst_c[w] ^= sum_a[w] & sum_b[w];
                    }
                }
                base += tlen;
            }
            sum_a.zeroize();
            sum_b.zeroize();
            tile_a.iter_mut().for_each(|t| t.zeroize());
            tile_b.iter_mut().for_each(|t| t.zeroize());
        }

        let mut out_fold: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        if in_prss && !is_core {
            let dst = out_fold.get_mut(&self.roster[0]).unwrap();
            dst.reserve(words * 16);
            for &v in c_fold.iter() {
                dst.extend_from_slice(&v.to_le_bytes());
            }
        }
        let phase = self.next_phase();
        let in_fold = (self.exchange_fn)(phase, out_fold)?;
        if self.my_idx == 0 {
            for p in (self.f + 1)..m_core {
                let pkt = &in_fold[&self.roster[p]];
                if pkt.len() != words * 16 {
                    return Err("INVALID_PRSS_CFOLD_PACKET_LEN".into());
                }
                for (w, chunk) in pkt.chunks_exact(16).enumerate() {
                    new_c[w] ^= u128::from_le_bytes(chunk.try_into().unwrap());
                }
            }
        }

        let rem = self.beaver_cap_words.saturating_sub(self.beaver_cursor);
        if is_core {
            if rem == 0 {
                self.beaver_a = new_a;
                self.beaver_b = new_b;
                self.beaver_c = new_c;
            } else {
                let mut ca = Zeroizing::new(Vec::with_capacity(rem + words));
                let mut cb = Zeroizing::new(Vec::with_capacity(rem + words));
                let mut cc = Zeroizing::new(Vec::with_capacity(rem + words));
                ca.extend_from_slice(&self.beaver_a[self.beaver_cursor..]);
                cb.extend_from_slice(&self.beaver_b[self.beaver_cursor..]);
                cc.extend_from_slice(&self.beaver_c[self.beaver_cursor..]);
                ca.extend_from_slice(&new_a);
                cb.extend_from_slice(&new_b);
                cc.extend_from_slice(&new_c);
                self.beaver_a.zeroize();
                self.beaver_b.zeroize();
                self.beaver_c.zeroize();
                self.beaver_a = ca;
                self.beaver_b = cb;
                self.beaver_c = cc;
            }
        }
        self.beaver_cap_words = rem + words;
        self.beaver_cursor = 0;
        Ok(())
    }

    #[inline]
    fn ensure_beaver_words(&mut self, needed_words: usize) -> Result<(), String> {
        let avail = self.beaver_cap_words.saturating_sub(self.beaver_cursor);
        if avail >= needed_words {
            return Ok(());
        }
        let target = (needed_words - avail).max(BEAVER_REFILL_WORDS);
        self.expand_beaver_words(target)
    }

    fn broadcast_vec(&mut self, my_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let out: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_bytes.to_vec()))
            .collect();
        let phase = self.next_phase();
        let in_map = (self.exchange_fn)(phase, out)?;
        let mut ordered = Vec::with_capacity(self.roster.len());
        for &id in self.roster {
            let b = in_map.get(&id).ok_or("MISSING_PEER_BROADCAST")?;
            if b.len() != my_bytes.len() {
                return Err("MISMATCHED_BROADCAST_WIRE_LEN".into());
            }
            ordered.push(b.to_vec());
        }
        Ok(ordered)
    }

    fn and_batch_packed(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
    ) -> Result<PackedShareBits, String> {
        Ok(self.and_batch_packed_with_bcast(lhs, rhs, &[])?.0)
    }

    fn and_batch_packed_with_bcast(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let bit_len = lhs.bit_len;
        if bit_len == 0 {
            let b = if extra_bcast.is_empty() {
                Vec::new()
            } else {
                self.broadcast_vec(extra_bcast)?
            };
            return Ok((PackedShareBits::default(), b));
        }
        let words = bit_len.div_ceil(128);
        self.ensure_beaver_words(words)?;

        let is_core = self.is_core();
        let s = self.beaver_cursor;
        let e = s + words;
        let mut my_de = Vec::with_capacity(if is_core { 32 * words } else { 0 });
        if is_core {
            for w in 0..words {
                let d = lhs.words[w] ^ self.beaver_a[s + w];
                let ev = rhs.words[w] ^ self.beaver_b[s + w];
                my_de.extend_from_slice(&d.to_le_bytes());
                my_de.extend_from_slice(&ev.to_le_bytes());
            }
        }

        let mut out_map: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            if is_core && p_idx <= self.f {
                let mut pkt = Vec::with_capacity(my_de.len() + extra_bcast.len());
                pkt.extend_from_slice(&my_de);
                pkt.extend_from_slice(extra_bcast);
                out_map.insert(tid, pkt);
            } else {
                out_map.insert(tid, extra_bcast.to_vec());
            }
        }
        my_de.zeroize();

        let phase = self.next_phase();
        let in_map = (self.exchange_fn)(phase, out_map)?;
        self.beaver_cursor = e;

        let mut extra_rows = Vec::with_capacity(if extra_bcast.is_empty() {
            0
        } else {
            self.roster.len()
        });
        if !extra_bcast.is_empty() {
            for (p_idx, &pid) in self.roster.iter().enumerate() {
                let pkt = &in_map[&pid];
                let de_len = if is_core && p_idx <= self.f {
                    32 * words
                } else {
                    0
                };
                if pkt.len() != de_len + extra_bcast.len() {
                    return Err("INVALID_FUSED_BEAVER_BCAST_PACKET_LEN".into());
                }
                extra_rows.push(pkt[de_len..].to_vec());
            }
        }

        if !is_core {
            return Ok((
                PackedShareBits {
                    words: Vec::new(),
                    bit_len,
                },
                extra_rows,
            ));
        }

        let mut d_open = Zeroizing::new(vec![0u128; words]);
        let mut e_open = Zeroizing::new(vec![0u128; words]);
        for &cid in self.roster.iter().take(self.f + 1) {
            let pkt = &in_map[&cid];
            if pkt.len() != 32 * words + extra_bcast.len() {
                return Err("INVALID_BEAVER_OPEN_PACKET_LEN".into());
            }
            for (w, rec) in pkt[..32 * words].chunks_exact(32).enumerate() {
                d_open[w] ^= u128::from_le_bytes(rec[0..16].try_into().unwrap());
                e_open[w] ^= u128::from_le_bytes(rec[16..32].try_into().unwrap());
            }
        }

        let mut out_words = Vec::with_capacity(words);
        let is_zero = self.my_idx == 0;
        for w in 0..words {
            let mut z = self.beaver_c[s + w]
                ^ (d_open[w] & self.beaver_b[s + w])
                ^ (e_open[w] & self.beaver_a[s + w]);
            if is_zero {
                z ^= d_open[w] & e_open[w];
            }
            out_words.push(z);
        }
        self.beaver_a[s..e].zeroize();
        self.beaver_b[s..e].zeroize();
        self.beaver_c[s..e].zeroize();

        let mut res = PackedShareBits {
            words: out_words,
            bit_len,
        };
        res.mask_tail();
        Ok((res, extra_rows))
    }

    #[inline]
    fn xor_packed(lhs: &PackedShareBits, rhs: &PackedShareBits) -> PackedShareBits {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let words = lhs
            .words
            .iter()
            .zip(rhs.words.iter())
            .map(|(&a, &b)| a ^ b)
            .collect();
        PackedShareBits {
            words,
            bit_len: lhs.bit_len,
        }
    }

    #[inline]
    fn not_packed(&self, bits: &PackedShareBits) -> PackedShareBits {
        if self.my_idx != 0 || bits.words.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for w in &mut out.words {
            *w = !*w;
        }
        out.mask_tail();
        out
    }

    #[inline]
    fn xor_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if self.my_idx != 0 || bits.words.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for (d, &p) in out.words.iter_mut().zip(pub_words.iter()) {
            *d ^= p;
        }
        out.mask_tail();
        out
    }

    #[inline]
    fn and_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.words.is_empty() {
            return PackedShareBits::zeros(bits.bit_len, false);
        }
        let words = bits
            .words
            .iter()
            .zip(pub_words.iter())
            .map(|(&x, &p)| x & p)
            .collect();
        PackedShareBits {
            words,
            bit_len: bits.bit_len,
        }
    }

    fn deal_core_bit_planes(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        let k = self.num_dealers;
        let is_dealer = self.my_idx < k;
        let core_cnt = self.f + 1;
        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut sent_seeds: Vec<Zeroizing<[u8; 32]>> =
            Vec::with_capacity(if is_dealer { core_cnt } else { 0 });

        if is_dealer {
            for j in 0..core_cnt {
                if j == self.my_idx {
                    sent_seeds.push(Zeroizing::new([0u8; 32]));
                } else {
                    let s: [u8; 32] = self.rng.random();
                    out_seeds
                        .get_mut(&self.roster[j])
                        .unwrap()
                        .extend_from_slice(&s);
                    sent_seeds.push(Zeroizing::new(s));
                }
            }
        }
        let phase = self.next_phase();
        let in_seeds = (self.exchange_fn)(phase, out_seeds)?;
        self.expand_dealt_core_planes(my_planes, &sent_seeds, &in_seeds, num_planes, bit_len, 0)
    }

    fn expand_dealt_core_planes(
        &self,
        my_planes: Option<&[PackedShareBits]>,
        sent_seeds: &[Zeroizing<[u8; 32]>],
        in_seeds: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
        num_planes: usize,
        bit_len: usize,
        seed_offset_in_pkt: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        let k = self.num_dealers;
        let core_cnt = self.f + 1;
        let is_core = self.is_core();
        let words = bit_len.div_ceil(128);
        let mut out_dealers = Vec::with_capacity(k);

        for d in 0..k {
            if !is_core {
                out_dealers.push(
                    (0..num_planes)
                        .map(|_| PackedShareBits::zeros(bit_len, false))
                        .collect(),
                );
                continue;
            }
            if d == self.my_idx {
                let src = my_planes.ok_or("CORE_DEALER_MISSING_OWN_PLANES")?;
                assert_eq!(src.len(), num_planes);
                let mut planes: Vec<PackedShareBits> = src.to_vec();
                let mut mask_buf = Zeroizing::new(vec![0u128; words]);
                for j in 0..core_cnt {
                    if j == d {
                        continue;
                    }
                    let mut prng = FastPrssStreamRng::from_seed(*sent_seeds[j]);
                    for plane in &mut planes {
                        prng.fill_u128(&mut mask_buf);
                        for w in 0..words {
                            plane.words[w] ^= mask_buf[w];
                        }
                        plane.mask_tail();
                    }
                }
                out_dealers.push(planes);
            } else {
                let pkt = &in_seeds[&self.roster[d]];
                if pkt.len() < seed_offset_in_pkt + 32 {
                    return Err("TRUNCATED_CORE_BIT_DEAL_SEED".into());
                }
                let seed: [u8; 32] = pkt[seed_offset_in_pkt..seed_offset_in_pkt + 32]
                    .try_into()
                    .unwrap();
                let mut prng = FastPrssStreamRng::from_seed(seed);
                let mut planes = Vec::with_capacity(num_planes);
                for _ in 0..num_planes {
                    let mut wvec = vec![0u128; words];
                    prng.fill_u128(&mut wvec);
                    let mut pb = PackedShareBits {
                        words: wvec,
                        bit_len,
                    };
                    pb.mask_tail();
                    planes.push(pb);
                }
                out_dealers.push(planes);
            }
        }
        Ok(out_dealers)
    }

    fn deal_online_23bit_masks(
        &mut self,
        mask_wires: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Vec<Vec<PackedShareBits>>), String> {
        let is_dealer = self.my_idx < self.num_dealers;
        let mut my_m_u32 = Zeroizing::new(vec![0u32; mask_wires]);
        let my_planes = if is_dealer {
            for v in my_m_u32.iter_mut() {
                *v = self.rng.random_range(0..(Q as u32));
            }
            let planes: Vec<PackedShareBits> = (0..23)
                .map(|b| {
                    PackedShareBits::from_local_bits(mask_wires, true, |i| {
                        ((my_m_u32[i] >> b) & 1) != 0
                    })
                })
                .collect();
            Some(planes)
        } else {
            None
        };
        let dealt = self.deal_core_bit_planes(my_planes.as_deref(), 23, mask_wires)?;
        Ok((my_m_u32, dealt))
    }

    fn kogge_stone_add(
        &mut self,
        a_bits: &[PackedShareBits],
        b_bits: &[PackedShareBits],
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = a_bits.len();
        assert_eq!(w, b_bits.len());
        let n = a_bits[0].bit_len;
        let is_core = self.is_core();
        let mut p_init = Vec::with_capacity(w);
        let mut a_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        let mut b_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        for i in 0..w {
            p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
            a_refs.push(&a_bits[i]);
            b_refs.push(&b_bits[i]);
        }
        let flat_g = self.and_batch_packed(
            &PackedShareBits::concat(&a_refs, is_core),
            &PackedShareBits::concat(&b_refs, is_core),
        )?;
        let g: Vec<PackedShareBits> = (0..w).map(|i| flat_g.slice(i * n, n)).collect();
        self.sklansky_finish_prefix_sum(&p_init, g)
    }

    fn sklansky_finish_prefix_sum(
        &mut self,
        p_init: &[PackedShareBits],
        mut g: Vec<PackedShareBits>,
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = p_init.len();
        let n = p_init[0].bit_len;
        let is_core = self.is_core();
        let mut p = p_init.to_vec();
        let mut step = 1usize;
        while step < w {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..w {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let total_ops = g_ops.len() + p_ops.len();
            let mut lhs_refs = Vec::with_capacity(total_ops);
            let mut rhs_refs = Vec::with_capacity(total_ops);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
            }
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut off = 0usize;
            for &(i, _) in &g_ops {
                let pg = prod.slice(off, n);
                g[i] = Self::xor_packed(&g[i], &pg);
                off += n;
            }
            for &(i, _) in &p_ops {
                p[i] = prod.slice(off, n);
                off += n;
            }
            step <<= 1;
        }
        let mut sum = Vec::with_capacity(w + 1);
        sum.push(p_init[0].clone());
        for i in 1..w {
            sum.push(Self::xor_packed(&p_init[i], &g[i - 1]));
        }
        sum.push(g[w - 1].clone());
        Ok(sum)
    }

    fn kogge_stone_lt_public(
        &mut self,
        x_bits: &[PackedShareBits],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let w = x_bits.len();
        let n = x_bits[0].bit_len;
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let limit_2w = 1u64 << w;

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = Vec::with_capacity(w);
        for i in 0..w {
            let mut add_words = vec![0u128; wlen];
            for (j, &b) in bounds.iter().enumerate() {
                if b > 0 && (b as u64) < limit_2w {
                    let add = (limit_2w - (b as u64)) as u32;
                    if ((add >> i) & 1) != 0 {
                        add_words[j >> 7] |= 1u128 << (j & 127);
                    }
                }
            }
            let p_i = self.xor_public_packed(&x_bits[i], &add_words);
            let g_i = self.and_public_packed(&x_bits[i], &add_words);
            segs.push((g_i, p_i));
        }

        while segs.len() > 1 {
            let pairs = segs.len() / 2;
            let total_ops = pairs + pairs.saturating_sub(1);
            let mut lhs_refs = Vec::with_capacity(total_ops);
            let mut rhs_refs = Vec::with_capacity(total_ops);
            for k in 0..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].0);
            }
            for k in 1..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].1);
            }
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
            for k in 0..pairs {
                let pg = prod.slice(k * n, n);
                let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                let new_p = if k == 0 {
                    PackedShareBits::default()
                } else {
                    prod.slice((pairs + k - 1) * n, n)
                };
                next_segs.push((new_g, new_p));
            }
            if segs.len() % 2 == 1 {
                next_segs.push(segs.pop().unwrap());
            }
            segs = next_segs;
        }

        let carry = &segs[0].0;
        let mut keep_mask = vec![0u128; wlen];
        let mut flip_or_one_mask = vec![0u128; wlen];
        for (j, &b) in bounds.iter().enumerate() {
            let bit = 1u128 << (j & 127);
            if b == 0 {
                // `0`
            } else if (b as u64) >= limit_2w {
                flip_or_one_mask[j >> 7] |= bit;
            } else {
                keep_mask[j >> 7] |= bit;
                flip_or_one_mask[j >> 7] |= bit;
            }
        }
        let kept = self.and_public_packed(carry, &keep_mask);
        Ok(self.xor_public_packed(&kept, &flip_or_one_mask))
    }

    fn csa_sum_dealer_bits(
        &mut self,
        mut operands: Vec<Vec<PackedShareBits>>,
        out_width: usize,
    ) -> Result<Vec<PackedShareBits>, String> {
        let n = operands[0][0].bit_len;
        let is_core = self.is_core();
        for op in &mut operands {
            while op.len() < out_width {
                op.push(PackedShareBits::zeros(n, is_core));
            }
            op.truncate(out_width);
        }
        if operands.len() == 1 {
            return Ok(operands.pop().unwrap());
        }
        while operands.len() > 2 {
            let triples = operands.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * out_width);
            let mut bc_vec = Vec::with_capacity(triples * out_width);
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                for bit in 0..out_width {
                    ac_vec.push(Self::xor_packed(&a[bit], &c[bit]));
                    bc_vec.push(Self::xor_packed(&b[bit], &c[bit]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let flat_prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut next_ops = Vec::new();
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                let mut sum_vec = Vec::with_capacity(out_width);
                let mut carry_vec = vec![PackedShareBits::zeros(n, is_core); out_width];
                for bit in 0..out_width {
                    let ab = Self::xor_packed(&a[bit], &b[bit]);
                    sum_vec.push(Self::xor_packed(&ab, &c[bit]));
                    if bit + 1 < out_width {
                        let prod = flat_prod.slice((t * out_width + bit) * n, n);
                        carry_vec[bit + 1] = Self::xor_packed(&c[bit], &prod);
                    }
                }
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            for rem in (3 * triples)..operands.len() {
                next_ops.push(operands[rem].clone());
            }
            operands = next_ops;
        }
        let mut res = self.kogge_stone_add(&operands[0], &operands[1])?;
        res.truncate(out_width);
        Ok(res)
    }

    fn reconstruct_masked_mod_q_bits(
        &mut self,
        dealer_23bit_shares: Vec<Vec<PackedShareBits>>,
        delta_mod_q: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let k = dealer_23bit_shares.len();
        assert!((2..=7).contains(&k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);

        let mut s_26 = self.csa_sum_dealer_bits(dealer_23bit_shares, 26)?;
        s_26.truncate(26);

        let h0 = &s_26[23];
        let h1 = &s_26[24];
        let h2 = &s_26[25];
        let nh0 = self.not_packed(h0);
        let nh1 = self.not_packed(h1);
        let nh2 = self.not_packed(h2);

        let r1_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&nh1, &nh2], is_core),
            &PackedShareBits::concat(&[&nh0, &nh1], is_core),
        )?;
        let not_or10 = r1_prod.slice(0, n);
        let not_or21 = r1_prod.slice(n, n);
        let or10 = self.not_packed(&not_or10);
        let or21 = self.not_packed(&not_or21);
        let h1_x_nh0 = Self::xor_packed(h1, &nh0);

        let r2_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&not_or10, &nh0, &h1_x_nh0, h2], is_core),
            &PackedShareBits::concat(&[&nh2, &or21, &or21, &or10], is_core),
        )?;
        let nonzero = self.not_packed(&r2_prod.slice(0, n));
        let m13 = r2_prod.slice(n, n);
        let m14 = r2_prod.slice(2 * n, n);
        let m15 = r2_prod.slice(3 * n, n);

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            Self::xor_packed(h1, h0),
            Self::xor_packed(h2, &or10),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero,
            m13,
            m14,
            m15,
        ];

        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }
        let mut csa_ac = Vec::with_capacity(16);
        let mut csa_bc = Vec::with_capacity(16);
        for bit in 0..16 {
            csa_ac.push(self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]));
            csa_bc.push(self.xor_public_packed(&m_bits_16[bit], &pub_delta_planes[bit]));
        }
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_ac.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_bc.iter().collect();
        let csa_prod = self.and_batch_packed(
            &PackedShareBits::concat(&csa_lhs_refs, is_core),
            &PackedShareBits::concat(&csa_rhs_refs, is_core),
        )?;

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab = Self::xor_packed(&s_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab, &pub_delta_planes[bit]);
                let prod = csa_prod.slice(bit * n, n);
                carry_b[bit + 1] = self.xor_public_packed(&prod, &pub_delta_planes[bit]);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add(&sum_a, &carry_b)?;

        let par_z: Vec<PackedShareBits> = (0..25)
            .map(|b| PackedShareBits::concat(&[&z_25[b], &z_25[b]], is_core))
            .collect();
        let mut bounds_2q = Vec::with_capacity(2 * n);
        bounds_2q.resize(n, Q as u32);
        bounds_2q.resize(2 * n, 2 * (Q as u32));
        let lt_2q = self.kogge_stone_lt_public(&par_z, &bounds_2q)?;
        let ge_1 = self.not_packed(&lt_2q.slice(0, n));
        let ge_2 = self.not_packed(&lt_2q.slice(n, n));
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;
        let e1_x_e2 = Self::xor_packed(&e1, &e2);

        let mask_24 = (1u64 << 24) - 1;
        let c1_u32 = (((1u64 << 25) - (Q as u64)) & mask_24) as u32;
        let c2_u32 = (((1u64 << 25) - 2 * (Q as u64)) & mask_24) as u32;
        let zero_plane = PackedShareBits::zeros(n, is_core);
        let mut c_planes = Vec::with_capacity(24);
        for b in 0..24 {
            let b1 = ((c1_u32 >> b) & 1) != 0;
            let b2 = ((c2_u32 >> b) & 1) != 0;
            c_planes.push(match (b1, b2) {
                (false, false) => zero_plane.clone(),
                (true, false) => e1.clone(),
                (false, true) => e2.clone(),
                (true, true) => e1_x_e2.clone(),
            });
        }
        let mut out_24 = self.kogge_stone_add(&z_25[..24], &c_planes)?;
        out_24.truncate(24);
        Ok(out_24)
    }

    fn secret_shared_modular_interval_lt(
        &mut self,
        r_bits_24: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let n = deltas.len();
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u32 = Q as u32;

        let mut lo_bounds = Vec::with_capacity(n);
        let mut hi_bounds = Vec::with_capacity(n);
        let mut reg0_mask = vec![0u128; wlen];
        let mut reg1_mask = vec![0u128; wlen];
        let mut reg2_mask = vec![0u128; wlen];

        for (i, (&d, &b)) in deltas.iter().zip(bounds.iter()).enumerate() {
            let bit = 1u128 << (i & 127);
            if d == 0 {
                reg0_mask[i >> 7] |= bit;
                lo_bounds.push(0);
                hi_bounds.push(b);
            } else if d < b {
                reg1_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(b - d);
            } else {
                reg2_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(q_u32 + b - d);
            }
        }

        let par_r: Vec<PackedShareBits> = (0..24)
            .map(|b| PackedShareBits::concat(&[&r_bits_24[b], &r_bits_24[b]], is_core))
            .collect();
        let mut par_bounds = Vec::with_capacity(2 * n);
        par_bounds.extend_from_slice(&lo_bounds);
        par_bounds.extend_from_slice(&hi_bounds);
        let lt_both = self.kogge_stone_lt_public(&par_r, &par_bounds)?;
        let lt_lo = lt_both.slice(0, n);
        let lt_hi = lt_both.slice(n, n);

        let n_lt_hi = self.not_packed(&lt_hi);
        let n_lt_lo = self.not_packed(&lt_lo);
        let lhs = Self::xor_packed(
            &self.and_public_packed(&n_lt_hi, &reg1_mask),
            &self.and_public_packed(&n_lt_lo, &reg2_mask),
        );
        let rhs = Self::xor_packed(
            &self.and_public_packed(&lt_lo, &reg1_mask),
            &self.and_public_packed(&lt_hi, &reg2_mask),
        );
        let prod = self.and_batch_packed(&lhs, &rhs)?;
        let r12 = self.xor_public_packed(&prod, &reg1_mask);
        let r0 = self.and_public_packed(&lt_hi, &reg0_mask);
        Ok(Self::xor_packed(&r0, &r12))
    }

    fn and_reduce_tree_multi(
        &mut self,
        trees: &[PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        let is_core = self.is_core();
        let mut cur: Vec<PackedShareBits> = trees.to_vec();
        while cur.iter().any(|t| t.bit_len > 1) {
            let mut lhs_parts = Vec::new();
            let mut rhs_parts = Vec::new();
            for t in &cur {
                let half = t.bit_len / 2;
                if half > 0 {
                    lhs_parts.push(t.slice(0, half));
                    rhs_parts.push(t.slice(half, half));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = lhs_parts.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_parts.iter().collect();
            let prods = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut off = 0usize;
            for t in &mut cur {
                let half = t.bit_len / 2;
                if half == 0 {
                    continue;
                }
                let reduced = prods.slice(off, half);
                off += half;
                if t.bit_len % 2 == 1 {
                    let rem = t.slice(2 * half, 1);
                    *t = PackedShareBits::concat(&[&reduced, &rem], is_core);
                } else {
                    *t = reduced;
                }
            }
        }
        let refs: Vec<&PackedShareBits> = cur.iter().collect();
        Ok(PackedShareBits::concat(&refs, is_core))
    }

    fn popcount_le_public_multi(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<PackedShareBits, String> {
        let num_slots = slots.len();
        if num_slots == 0 {
            return Ok(PackedShareBits::default());
        }
        let m_bits = slots[0].bit_len;
        let is_core = self.is_core();
        const WIDTH: usize = 12;

        let mut cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
        for wire in 0..m_bits {
            let wire_parts: Vec<PackedShareBits> =
                slots.iter().map(|s| s.slice(wire, 1)).collect();
            let wire_refs: Vec<&PackedShareBits> = wire_parts.iter().collect();
            cols[0].push(PackedShareBits::concat(&wire_refs, is_core));
        }

        while cols.iter().any(|c| c.len() > 2) {
            let mut lhs_vec = Vec::new();
            let mut rhs_vec = Vec::new();
            for col in cols.iter().take(WIDTH - 1) {
                let triples = col.len() / 3;
                for t in 0..triples {
                    let a = &col[3 * t];
                    let b = &col[3 * t + 1];
                    let c = &col[3 * t + 2];
                    lhs_vec.push(Self::xor_packed(a, c));
                    rhs_vec.push(Self::xor_packed(b, c));
                }
                if col.len() % 3 == 2 {
                    lhs_vec.push(col[3 * triples].clone());
                    rhs_vec.push(col[3 * triples + 1].clone());
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = lhs_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_vec.iter().collect();
            let prods = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;

            let mut next_cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
            let mut off = 0usize;
            for (bit, col) in cols.iter().enumerate() {
                let triples = col.len() / 3;
                for t in 0..triples {
                    let a = &col[3 * t];
                    let b = &col[3 * t + 1];
                    let c = &col[3 * t + 2];
                    let ab = Self::xor_packed(a, b);
                    next_cols[bit].push(Self::xor_packed(&ab, c));
                    if bit + 1 < WIDTH {
                        let prod = prods.slice(off, num_slots);
                        off += num_slots;
                        next_cols[bit + 1].push(Self::xor_packed(c, &prod));
                    }
                }
                let rem = col.len() % 3;
                if rem == 2 {
                    let a = &col[3 * triples];
                    let b = &col[3 * triples + 1];
                    next_cols[bit].push(Self::xor_packed(a, b));
                    if bit + 1 < WIDTH {
                        next_cols[bit + 1].push(prods.slice(off, num_slots));
                        off += num_slots;
                    }
                } else if rem == 1 {
                    next_cols[bit].push(col[3 * triples].clone());
                }
            }
            cols = next_cols;
        }

        let zero_s = PackedShareBits::zeros(num_slots, is_core);
        let mut op_a = Vec::with_capacity(WIDTH);
        let mut op_b = Vec::with_capacity(WIDTH);
        for col in &cols {
            op_a.push(col.first().cloned().unwrap_or_else(|| zero_s.clone()));
            op_b.push(col.get(1).cloned().unwrap_or_else(|| zero_s.clone()));
        }
        let mut weight_bits = self.kogge_stone_add(&op_a, &op_b)?;
        weight_bits.truncate(WIDTH);
        self.kogge_stone_lt_public(&weight_bits, &vec![max_weight + 1; num_slots])
    }

    fn sample_offline_20bit_y_and_w_masks(
        &mut self,
        y_count: usize,
        w_count: usize,
        target_y_degree: usize,
    ) -> Result<
        (
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Vec<PackedShareBits>,
        ),
        String,
    > {
        let k = self.num_dealers;
        let core_cnt = self.f + 1;
        let is_dealer = self.my_idx < k;
        let is_core = self.is_core();
        let m = self.roster.len();
        let carry_bits = 3 * y_count;
        let fq_dn_triples = (k - 1) * carry_bits;
        let fq_batch_out = (m - self.f).max(1);
        let fq_deal_chunk = fq_dn_triples.div_ceil(fq_batch_out);
        let fq_produced = fq_deal_chunk * fq_batch_out;
        let need_lift = target_y_degree > self.f;
        let range_20 = (2 * GAMMA1) as u32;
        let total_wires = y_count + w_count;

        let push_u24_slice = |dst: &mut Vec<u8>, vals: &[i32]| {
            for &v in vals {
                let c = mod_q(v as i64) as u32;
                dst.extend_from_slice(&c.to_le_bytes()[..3]);
            }
        };

        let mut out_deal: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();

        let dn_raw: Zeroizing<Vec<i32>> =
            Zeroizing::new((0..fq_deal_chunk).map(|_| self.rng.random_range(0..Q)).collect());
        let dn_f_sh = self.fq_ctx.share_vec(&dn_raw, self.f, &mut self.rng);
        let dn_2f_sh = self.fq_ctx.share_vec(&dn_raw, 2 * self.f, &mut self.rng);
        drop(dn_raw);
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            let buf = out_deal.get_mut(&tid).unwrap();
            push_u24_slice(buf, &dn_f_sh[p_idx]);
            push_u24_slice(buf, &dn_2f_sh[p_idx]);
        }

        let mut sent_seeds: Vec<Zeroizing<[u8; 32]>> =
            Vec::with_capacity(if is_dealer { core_cnt } else { 0 });
        let mut my_joint_planes: Option<Vec<PackedShareBits>> = None;
        let mut my_uc_packed = PackedShareBits::zeros(carry_bits, is_core);

        if is_dealer {
            let mut ry_u32 = Zeroizing::new(Vec::with_capacity(y_count));
            let mut ry_i32 = Zeroizing::new(Vec::with_capacity(y_count));
            for _ in 0..y_count {
                let v = self.rng.random_range(0..range_20);
                ry_u32.push(v);
                ry_i32.push(v as i32);
            }
            let ry_fq_sh = self.fq_ctx.share_vec(&ry_i32, self.f, &mut self.rng);
            drop(ry_i32);

            let mut mw_u32 = Zeroizing::new(Vec::with_capacity(w_count));
            let mut mw_i32 = Zeroizing::new(Vec::with_capacity(w_count));
            for _ in 0..w_count {
                let v = self.rng.random_range(0..(Q as u32));
                mw_u32.push(v);
                mw_i32.push(v as i32);
            }
            let mw_fq_sh = self.fq_ctx.share_vec(&mw_i32, self.f, &mut self.rng);
            drop(mw_i32);

            let mut uc_i32 = Zeroizing::new(vec![0i32; carry_bits]);
            let uc_wlen = carry_bits.div_ceil(128);
            let mut uc_words = vec![0u128; uc_wlen];
            for i in 0..carry_bits {
                if self.rng.random::<bool>() {
                    uc_i32[i] = 1;
                    uc_words[i >> 7] |= 1u128 << (i & 127);
                }
            }
            my_uc_packed = PackedShareBits {
                words: uc_words,
                bit_len: carry_bits,
            };
            let uc_fq_sh = self.fq_ctx.share_vec(&uc_i32, self.f, &mut self.rng);
            drop(uc_i32);

            let lift_sh = if need_lift {
                let zeros = vec![0i32; y_count];
                Some(self.fq_ctx.share_vec(&zeros, target_y_degree, &mut self.rng))
            } else {
                None
            };

            let mut planes = Vec::with_capacity(26);
            for b in 0..26 {
                planes.push(PackedShareBits::from_local_bits(total_wires, true, |idx| {
                    if idx < y_count {
                        b < 20 && ((ry_u32[idx] >> b) & 1) != 0
                    } else {
                        b < 23 && ((mw_u32[idx - y_count] >> b) & 1) != 0
                    }
                }));
            }
            my_joint_planes = Some(planes);

            for (p_idx, &tid) in self.roster.iter().enumerate() {
                let buf = out_deal.get_mut(&tid).unwrap();
                push_u24_slice(buf, &ry_fq_sh[p_idx]);
                push_u24_slice(buf, &mw_fq_sh[p_idx]);
                push_u24_slice(buf, &uc_fq_sh[p_idx]);
                if let Some(ref ls) = lift_sh {
                    push_u24_slice(buf, &ls[p_idx]);
                }
                if p_idx < core_cnt {
                    if p_idx == self.my_idx {
                        sent_seeds.push(Zeroizing::new([0u8; 32]));
                    } else {
                        let s: [u8; 32] = self.rng.random();
                        buf.extend_from_slice(&s);
                        sent_seeds.push(Zeroizing::new(s));
                    }
                }
            }
        }

        let phase_d = self.next_phase();
        let in_deal = (self.exchange_fn)(phase_d, out_deal)?;

        let read_u24_vec = |src: &[u8], off: &mut usize, len: usize| -> Result<Vec<i32>, String> {
            let end = *off + 3 * len;
            if end > src.len() {
                return Err("TRUNCATED_U24_FQ_DEAL_SLICE".into());
            }
            let mut out = Vec::with_capacity(len);
            for chunk in src[*off..end].chunks_exact(3) {
                let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_U24_FQ_SHARE".into());
                }
                out.push(v);
            }
            *off = end;
            Ok(out)
        };

        let mut dn_fq_f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut dn_fq_2f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut ry_fq_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut rw_fq_sum = Zeroizing::new(vec![0i32; w_count]);
        let mut z_lift_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut uc_fq_streams: Vec<Zeroizing<Vec<i32>>> = Vec::with_capacity(k);

        let seed_offset = 6 * fq_deal_chunk
            + 3 * y_count
            + 3 * w_count
            + 3 * carry_bits
            + if need_lift { 3 * y_count } else { 0 };

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_deal[&pid];
            let mut off = 0usize;
            let df = read_u24_vec(pkt, &mut off, fq_deal_chunk)?;
            let d2f = read_u24_vec(pkt, &mut off, fq_deal_chunk)?;
            let x_pt = (p_idx + 1) as u64;
            for col in 0..fq_batch_out {
                let coeff = pow_mod_q(x_pt, col);
                let base = col * fq_deal_chunk;
                for i in 0..fq_deal_chunk {
                    dn_fq_f[base + i] =
                        barrett_mod_q_u64((dn_fq_f[base + i] as u64) + coeff * (df[i] as u64));
                    dn_fq_2f[base + i] =
                        barrett_mod_q_u64((dn_fq_2f[base + i] as u64) + coeff * (d2f[i] as u64));
                }
            }
            if p_idx < k {
                let ry_fq = read_u24_vec(pkt, &mut off, y_count)?;
                for (d, &s) in ry_fq_sum.iter_mut().zip(ry_fq.iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                let mw_fq = read_u24_vec(pkt, &mut off, w_count)?;
                for (d, &s) in rw_fq_sum.iter_mut().zip(mw_fq.iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                let uc_fq = Zeroizing::new(read_u24_vec(pkt, &mut off, carry_bits)?);
                uc_fq_streams.push(uc_fq);
                if need_lift {
                    let lf = read_u24_vec(pkt, &mut off, y_count)?;
                    for (d, &s) in z_lift_sum.iter_mut().zip(lf.iter()) {
                        *d = barrett_mod_q_u64(*d as u64 + s as u64);
                    }
                }
            }
        }
        let mut joint_ops = self.expand_dealt_core_planes(
            my_joint_planes.as_deref(),
            &sent_seeds,
            &in_deal,
            26,
            total_wires,
            seed_offset,
        )?;
        drop(in_deal);

        let mut dn_fq_cursor = 0usize;
        let prep_fq_bcast = |streams: &[Zeroizing<Vec<i32>>], cursor: usize| -> (usize, Vec<u8>) {
            if streams.len() <= 1 {
                return (0, Vec::new());
            }
            let fq_pairs = streams.len() / 2;
            let fq_muls = fq_pairs * carry_bits;
            let mut bcast = Vec::with_capacity(3 * fq_muls);
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let r2f = &dn_fq_2f[cursor + p * carry_bits..cursor + (p + 1) * carry_bits];
                for i in 0..carry_bits {
                    let prod =
                        barrett_mod_q_u64((a[i] as u64) * (b[i] as u64) + (r2f[i] as u64)) as u32;
                    bcast.extend_from_slice(&prod.to_le_bytes()[..3]);
                }
            }
            (fq_muls, bcast)
        };
        let finish_fq_bcast = |fq_ctx: &FqShamirContext,
                               streams: &mut Vec<Zeroizing<Vec<i32>>>,
                               cursor: &mut usize,
                               fq_muls: usize,
                               rows: &[Vec<u8>]|
         -> Result<(), String> {
            if fq_muls == 0 {
                return Ok(());
            }
            let fq_pairs = fq_muls / carry_bits;
            let fq_rows: Vec<Vec<i32>> = rows
                .iter()
                .map(|r| {
                    let mut off = 0usize;
                    read_u24_vec(r, &mut off, fq_muls)
                })
                .collect::<Result<_, _>>()?;
            let opened_fq = fq_ctx.open_degree_2d(&fq_rows)?;
            let mut next_streams = Vec::with_capacity(fq_pairs + (streams.len() % 2));
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let rf = &dn_fq_f[*cursor + p * carry_bits..*cursor + (p + 1) * carry_bits];
                let om = &opened_fq[p * carry_bits..(p + 1) * carry_bits];
                let mut folded = Zeroizing::new(Vec::with_capacity(carry_bits));
                for i in 0..carry_bits {
                    let ab = mod_q(om[i] as i64 - rf[i] as i64);
                    folded.push(mod_q((a[i] as i64) + (b[i] as i64) - 2 * (ab as i64)));
                }
                next_streams.push(folded);
            }
            if streams.len() % 2 == 1 {
                next_streams.push(streams.pop().unwrap());
            }
            *streams = next_streams;
            *cursor += fq_muls;
            Ok(())
        };

        while joint_ops.len() > 2 {
            let triples = joint_ops.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * 26);
            let mut bc_vec = Vec::with_capacity(triples * 26);
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                for bit in 0..26 {
                    ac_vec.push(Self::xor_packed(&a[bit], &c[bit]));
                    bc_vec.push(Self::xor_packed(&b[bit], &c[bit]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_prod, fq_rows_raw) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
                &fq_bcast,
            )?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;

            let mut next_ops = Vec::new();
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let mut sum_vec = Vec::with_capacity(26);
                let mut carry_vec = vec![PackedShareBits::zeros(total_wires, is_core); 26];
                for bit in 0..26 {
                    let ab = Self::xor_packed(&a[bit], &b[bit]);
                    sum_vec.push(Self::xor_packed(&ab, &c[bit]));
                    if bit + 1 < 26 {
                        let prod = flat_prod.slice((t * 26 + bit) * total_wires, total_wires);
                        carry_vec[bit + 1] = Self::xor_packed(&c[bit], &prod);
                    }
                }
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            for rem in (3 * triples)..joint_ops.len() {
                next_ops.push(joint_ops[rem].clone());
            }
            joint_ops = next_ops;
        }

        let joint_sum_26 = if joint_ops.len() == 2 {
            let a_bits = &joint_ops[0];
            let b_bits = &joint_ops[1];
            let mut p_init = Vec::with_capacity(26);
            let mut a_refs = Vec::with_capacity(26);
            let mut b_refs = Vec::with_capacity(26);
            for i in 0..26 {
                p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
                a_refs.push(&a_bits[i]);
                b_refs.push(&b_bits[i]);
            }
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_g, fq_rows_raw) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&a_refs, is_core),
                &PackedShareBits::concat(&b_refs, is_core),
                &fq_bcast,
            )?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;
            let g: Vec<PackedShareBits> = (0..26)
                .map(|i| flat_g.slice(i * total_wires, total_wires))
                .collect();
            self.sklansky_finish_prefix_sum(&p_init, g)?
        } else {
            joint_ops.pop().unwrap()
        };

        while uc_fq_streams.len() > 1 {
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let rows = self.broadcast_vec(&fq_bcast)?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &rows,
            )?;
        }
        let uc_fq_final = uc_fq_streams.pop().unwrap();

        let c0 = joint_sum_26[20].slice(0, y_count);
        let c1 = joint_sum_26[21].slice(0, y_count);
        let c2 = joint_sum_26[22].slice(0, y_count);
        let y_carry_packed = PackedShareBits::concat(&[&c0, &c1, &c2], is_core);
        let e_share_packed = Self::xor_packed(&y_carry_packed, &my_uc_packed);
        let e_words = carry_bits.div_ceil(128);
        let mut my_e_bytes = Vec::with_capacity(if is_core { 16 * e_words } else { 0 });
        if is_core {
            for &w in &e_share_packed.words {
                my_e_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_e: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_e_bytes.clone()))
            .collect();
        let phase_e = self.next_phase();
        let in_e = (self.exchange_fn)(phase_e, out_e)?;
        let mut e_open_words = vec![0u128; e_words];
        for &cid in self.roster.iter().take(core_cnt) {
            let pkt = &in_e[&cid];
            if pkt.len() != 16 * e_words {
                return Err("INVALID_PACKED_CARRY_B2A_OPEN_LEN".into());
            }
            for (w, chunk) in pkt.chunks_exact(16).enumerate() {
                e_open_words[w] ^= u128::from_le_bytes(chunk.try_into().unwrap());
            }
        }

        let shift_neg = mod_q(-(GAMMA1 - 1) as i64) as i64;
        let two20 = 1i64 << 20;
        let mut y_deg_f = Zeroizing::new(Vec::with_capacity(y_count));
        let mut y_deg_target = Zeroizing::new(Vec::with_capacity(y_count));
        for i in 0..y_count {
            let mut c_acc = 0i64;
            for b in 0..3 {
                let idx = b * y_count + i;
                let e = ((e_open_words[idx >> 7] >> (idx & 127)) & 1) as i64;
                let u = uc_fq_final[idx] as i64;
                let cb = mod_q(e + u - 2 * e * u) as i64;
                c_acc += cb << b;
            }
            let yf = mod_q((ry_fq_sum[i] as i64) - two20 * c_acc + shift_neg);
            let yt = if need_lift {
                mod_q(yf as i64 + z_lift_sum[i] as i64)
            } else {
                yf
            };
            y_deg_f.push(yf);
            y_deg_target.push(yt);
        }

        let s_w_bits_26: Vec<PackedShareBits> = (0..26)
            .map(|b| joint_sum_26[b].slice(y_count, w_count))
            .collect();
        Ok((y_deg_f, y_deg_target, rw_fq_sum, s_w_bits_26))
    }

    fn reconstruct_sum_high_bits_mod_q(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        delta_mod_q: &[u32],
    ) -> Result<[PackedShareBits; 4], String> {
        assert_eq!(s_w_bits_26.len(), 26);
        assert!((2..=7).contains(&max_wrap_k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u64 = Q as u64;
        let g2_m1 = (GAMMA2 - 1) as u64;

        let h0 = &s_w_bits_26[23];
        let h1 = &s_w_bits_26[24];
        let h2 = &s_w_bits_26[25];
        let nh0 = self.not_packed(h0);
        let nh1 = self.not_packed(h1);
        let nh2 = self.not_packed(h2);

        let r1_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&nh1, &nh2], is_core),
            &PackedShareBits::concat(&[&nh0, &nh1], is_core),
        )?;
        let not_or10 = r1_prod.slice(0, n);
        let not_or21 = r1_prod.slice(n, n);
        let or10 = self.not_packed(&not_or10);
        let or21 = self.not_packed(&not_or21);
        let h1_x_nh0 = Self::xor_packed(h1, &nh0);

        let r2_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&not_or10, &nh0, &h1_x_nh0, h2], is_core),
            &PackedShareBits::concat(&[&nh2, &or21, &or21, &or10], is_core),
        )?;
        let nonzero = self.not_packed(&r2_prod.slice(0, n));
        let m13 = r2_prod.slice(n, n);
        let m14 = r2_prod.slice(2 * n, n);
        let m15 = r2_prod.slice(3 * n, n);

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            Self::xor_packed(h1, h0),
            Self::xor_packed(h2, &or10),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero,
            m13,
            m14,
            m15,
        ];

        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }
        let mut csa_ac = Vec::with_capacity(16);
        let mut csa_bc = Vec::with_capacity(16);
        for bit in 0..16 {
            csa_ac.push(self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]));
            csa_bc.push(self.xor_public_packed(&m_bits_16[bit], &pub_delta_planes[bit]));
        }
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_ac.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_bc.iter().collect();
        let csa_prod = self.and_batch_packed(
            &PackedShareBits::concat(&csa_lhs_refs, is_core),
            &PackedShareBits::concat(&csa_rhs_refs, is_core),
        )?;

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab = Self::xor_packed(&s_w_bits_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab, &pub_delta_planes[bit]);
                let prod = csa_prod.slice(bit * n, n);
                carry_b[bit + 1] = self.xor_public_packed(&prod, &pub_delta_planes[bit]);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add(&sum_a, &carry_b)?;

        let par_z: Vec<PackedShareBits> = (0..25)
            .map(|b| PackedShareBits::concat(&[&z_25[b], &z_25[b]], is_core))
            .collect();
        let mut bounds_2q = Vec::with_capacity(2 * n);
        bounds_2q.resize(n, Q as u32);
        bounds_2q.resize(2 * n, 2 * (Q as u32));
        let lt_2q = self.kogge_stone_lt_public(&par_z, &bounds_2q)?;
        let ge_1 = self.not_packed(&lt_2q.slice(0, n));
        let ge_2 = self.not_packed(&lt_2q.slice(n, n));
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;
        let e1_x_e2 = Self::xor_packed(&e1, &e2);

        let mask_24 = (1u64 << 24) - 1;
        let k0_u32 = (g2_m1 & mask_24) as u32;
        let k1_u32 = (((1u64 << 25) + g2_m1 - q_u64) & mask_24) as u32;
        let k2_u32 = (((1u64 << 25) + g2_m1 - 2 * q_u64) & mask_24) as u32;
        let zero_plane = PackedShareBits::zeros(n, is_core);
        let mut km_planes = Vec::with_capacity(24);
        for b in 0..24 {
            let k0_b = ((k0_u32 >> b) & 1) != 0;
            let d1_b = (((k0_u32 ^ k1_u32) >> b) & 1) != 0;
            let d2_b = (((k0_u32 ^ k2_u32) >> b) & 1) != 0;
            let base = match (d1_b, d2_b) {
                (false, false) => zero_plane.clone(),
                (true, false) => e1.clone(),
                (false, true) => e2.clone(),
                (true, true) => e1_x_e2.clone(),
            };
            km_planes.push(if k0_b { self.not_packed(&base) } else { base });
        }
        let u_25 = self.kogge_stone_add(&z_25[..24], &km_planes)?;
        let u_hi = &u_25[9..24];

        let zero_p = PackedShareBits::zeros(n, is_core);
        let mut p_init = Vec::with_capacity(10);
        let mut a_parts = Vec::with_capacity(11);
        let mut b_parts = Vec::with_capacity(11);
        for bit in 0..10 {
            let hb = if bit < 5 { &u_hi[10 + bit] } else { &zero_p };
            if bit == 0 {
                let xh = Self::xor_packed(&u_hi[0], hb);
                p_init.push(self.not_packed(&xh));
                a_parts.push(self.not_packed(&u_hi[0]));
                b_parts.push(self.not_packed(hb));
            } else {
                p_init.push(Self::xor_packed(&u_hi[bit], hb));
                a_parts.push(u_hi[bit].clone());
                b_parts.push(hb.clone());
            }
        }
        a_parts.push(u_hi[10].clone());
        b_parts.push(u_hi[11].clone());
        let a_refs: Vec<&PackedShareBits> = a_parts.iter().collect();
        let b_refs: Vec<&PackedShareBits> = b_parts.iter().collect();
        let flat_g0 = self.and_batch_packed(
            &PackedShareBits::concat(&a_refs, is_core),
            &PackedShareBits::concat(&b_refs, is_core),
        )?;
        let mut g: Vec<PackedShareBits> = (0..10)
            .map(|bit| {
                let s = flat_g0.slice(bit * n, n);
                if bit == 0 {
                    self.not_packed(&s)
                } else {
                    s
                }
            })
            .collect();
        let h01 = flat_g0.slice(10 * n, n);
        let mut p = p_init;
        let mut h012 = PackedShareBits::zeros(n, is_core);

        let mut step = 1usize;
        while step < 10 {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..10 {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let extra = usize::from(step == 1);
            let mut lhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            let mut rhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
            }
            if step == 1 {
                lhs_refs.push(&h01);
                rhs_refs.push(&u_hi[12]);
            }
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut off = 0usize;
            for &(i, _) in &g_ops {
                let pg = prod.slice(off, n);
                g[i] = Self::xor_packed(&g[i], &pg);
                off += n;
            }
            for &(i, _) in &p_ops {
                p[i] = prod.slice(off, n);
                off += n;
            }
            if step == 1 {
                h012 = prod.slice(off, n);
            }
            step <<= 1;
        }
        let carry = &g[9];

        let c_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&u_hi[10], &h01, &h012], is_core),
            &PackedShareBits::concat(&[carry, carry, carry], is_core),
        )?;

        Ok([
            Self::xor_packed(&u_hi[10], carry),
            Self::xor_packed(&u_hi[11], &c_prod.slice(0, n)),
            Self::xor_packed(&u_hi[12], &c_prod.slice(n, n)),
            Self::xor_packed(&u_hi[13], &c_prod.slice(2 * n, n)),
        ])
    }

    fn authenticate_and_open_bits_with_spdz_mac(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
    ) -> Result<Vec<u8>, String> {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            return Ok(Vec::new());
        }
        let word_count = k_len.div_ceil(128);
        let m = self.roster.len();
        let is_core = self.is_core();
        let is_dealer = self.my_idx <= self.f;
        let poly_s_len = self.f + 1;
        let poly_z_len = 2 * self.f + 1;

        let mut my_coin = [0u8; 32];
        self.rng.fill(&mut my_coin);
        let my_coin_commit: [u8; 32] = {
            let mut h = Sha3_256::new();
            h.update(b"QTN-P2P-SPDZ-COIN-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.my_id.to_be_bytes());
            h.update(my_coin);
            h.finalize().into()
        };

        let mut flat_s_f = Zeroizing::new(Vec::new());
        if is_core {
            flat_s_f.resize(word_count * poly_s_len, 0u128);
            for w in 0..word_count {
                flat_s_f[w * poly_s_len] = packed_bits.words[w];
                for c in 1..poly_s_len {
                    flat_s_f[w * poly_s_len + c] = self.rng.random();
                }
            }
        }

        let mut flat_z_2f = Zeroizing::new(Vec::new());
        if is_dealer {
            flat_z_2f.resize(word_count * poly_z_len, 0u128);
            for w in 0..word_count {
                for c in 1..poly_z_len {
                    flat_z_2f[w * poly_z_len + c] = self.rng.random();
                }
            }
        }

        let per_peer_bytes = 32
            + (if is_core { 32 * word_count } else { 0 })
            + (if is_dealer { 16 * word_count } else { 0 });
        let mut outbound_auth: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, Vec::with_capacity(per_peer_bytes)))
            .collect();

        for &target_id in self.roster {
            let x = target_id as u128;
            let buf = outbound_auth.get_mut(&target_id).unwrap();
            buf.extend_from_slice(&my_coin_commit);
            if is_core {
                for &sw in &packed_bits.words {
                    buf.extend_from_slice(&sw.to_le_bytes());
                }
                for w in 0..word_count {
                    let pf = &flat_s_f[w * poly_s_len..(w + 1) * poly_s_len];
                    buf.extend_from_slice(&gf128_eval_poly(pf, x).to_le_bytes());
                }
            }
            if is_dealer {
                for w in 0..word_count {
                    let pz = &flat_z_2f[w * poly_z_len..(w + 1) * poly_z_len];
                    buf.extend_from_slice(&gf128_eval_poly(pz, x).to_le_bytes());
                }
            }
        }
        drop(flat_s_f);
        drop(flat_z_2f);

        let phase_a = self.next_phase();
        let inbound_a = (self.exchange_fn)(phase_a, outbound_auth)?;
        let mut peer_coin_commits = vec![[0u8; 32]; m];
        let mut opened_words = vec![0u128; word_count];
        let mut b_f_gf128 = Zeroizing::new(vec![0u128; word_count]);
        let mut z_2f_gf128 = Zeroizing::new(vec![0u128; word_count]);

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let pkt = &inbound_a[&peer_id];
            let p_core = p_idx <= self.f;
            let expected = 32
                + (if p_core { 48 * word_count } else { 0 });
            if pkt.len() != expected {
                return Err("INVALID_SPDZ_AUTH_PACKET_LEN".into());
            }
            peer_coin_commits[p_idx].copy_from_slice(&pkt[0..32]);
            let mut off = 32usize;
            if p_core {
                for dst in opened_words.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
                for dst in b_f_gf128.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
                for dst in z_2f_gf128.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
            }
        }
        if let Some(last) = opened_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("SPDZ_OPENED_NON_ZERO_TAIL_BITS".into());
            }
        }

        let mut gamma_i = Zeroizing::new(vec![0u128; word_count]);
        for w in 0..word_count {
            let prod_2f = gf2_128_mul(b_f_gf128[w], *self.alpha_f_share) ^ z_2f_gf128[w];
            gamma_i[w] = gf2_128_mul(self.lambda_2f_zero_gf128, prod_2f);
        }

        let coin_rows = self.broadcast_vec(&my_coin)?;
        let mut joint_seed_hasher = Sha3_256::new();
        joint_seed_hasher.update(b"QTN-P2P-SPDZ-CHAL-V3|");
        joint_seed_hasher.update(session_id);
        joint_seed_hasher.update(context_tag.to_be_bytes());
        for (p_idx, coin_p) in coin_rows.iter().enumerate() {
            let mut h = Sha3_256::new();
            h.update(b"QTN-P2P-SPDZ-COIN-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.roster[p_idx].to_be_bytes());
            h.update(coin_p);
            let actual_com: [u8; 32] = h.finalize().into();
            if actual_com != peer_coin_commits[p_idx] {
                return Err("SPDZ_COIN_COMMITMENT_MISMATCH".into());
            }
            joint_seed_hasher.update(coin_p);
        }

        let mut chi_rng = ChaCha20Rng::from_seed(joint_seed_hasher.finalize().into());
        let mut v_comb = 0u128;
        let mut gamma_comb = 0u128;
        for w in 0..word_count {
            let chi: u128 = chi_rng.random::<u128>() | 1;
            v_comb ^= gf2_128_mul(opened_words[w], chi);
            gamma_comb ^= gf2_128_mul(gamma_i[w], chi);
        }
        let sigma_i = gamma_comb ^ gf2_128_mul(*self.alpha_additive_share, v_comb);
        let sigma_commit_i: [u8; 32] = {
            let mut h = Sha3_256::new();
            h.update(b"QTN-P2P-SPDZ-SIGMA-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.my_id.to_be_bytes());
            h.update(sigma_i.to_le_bytes());
            h.finalize().into()
        };
        let peer_sigma_commits = self.broadcast_vec(&sigma_commit_i)?;
        let peer_sigmas = self.broadcast_vec(&sigma_i.to_le_bytes())?;

        let mut total_sigma = 0u128;
        for (p_idx, raw_pkt) in peer_sigmas.iter().enumerate() {
            let sj = u128::from_le_bytes(raw_pkt[0..16].try_into().unwrap());
            let mut h = Sha3_256::new();
            h.update(b"QTN-P2P-SPDZ-SIGMA-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.roster[p_idx].to_be_bytes());
            h.update(sj.to_le_bytes());
            let expected_com: [u8; 32] = h.finalize().into();
            if expected_com.as_slice() != peer_sigma_commits[p_idx].as_slice() {
                return Err("PRE_OPEN_GF128_MAC_COMMITMENT_MISMATCH".into());
            }
            total_sigma ^= sj;
        }
        if total_sigma != 0 {
            return Err("PRE_OPEN_GF128_MAC_SACRIFICE_FAILED".into());
        }

        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((opened_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }
}

// ============================================================================
// Public Entrypoints Executed Inside Each Isolated Replica Daemon
// ============================================================================

fn build_bucket_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let (s, lim) = if w1 == 0 {
                (GAMMA2, (two_g2 + 1) as u32)
            } else {
                (GAMMA2 - 1, two_g2 as u32)
            };
            shifts.push(mod_q(-(w1 as i64) * (two_g2 as i64) + s as i64));
            limits.push(lim);
        }
    }
    (shifts, limits)
}

fn build_envelope_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
    let two_g2 = 2 * GAMMA2;
    let mut shifts = Vec::with_capacity(K * 256);
    let mut limits = Vec::with_capacity(K * 256);
    for k_idx in 0..K {
        for &w1 in &expected_w1[k_idx].0 {
            let low_b = (w1 - 1).rem_euclid(16);
            let start = if low_b == 0 {
                Q - GAMMA2
            } else {
                low_b * two_g2 - GAMMA2 + 1
            };
            let extra = u32::from(matches!(w1, 15 | 0 | 1));
            shifts.push(mod_q(-(start as i64)));
            limits.push((3 * two_g2) as u32 + extra);
        }
    }
    (shifts, limits)
}

fn mldsa_share_to_u64(polys: &[Poly; L]) -> Vec<u64> {
    let mut out = Vec::with_capacity(L * 256);
    for p in polys {
        for &c in &p.0 {
            out.push(mod_q(c as i64) as u64);
        }
    }
    out
}

/// Runs a dealerless 16-slot peer-to-peer `ML-KEM-768` + `ChaCha20-Poly1305` pre-signature
/// ceremony directly across isolated replica TCP daemons (`T01`, `T03`, `T04`, `T05`, `T06`).
#[allow(clippy::too_many_arguments)]
pub fn run_replica_peer_presig_ceremony(
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    my_id: NodeId,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    participants: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    mailbox: &PeerStreamMailbox,
) -> Result<(PreSignatureBundlePublic, ReplicaNonceBundleShare), String> {
    let m = participants.len();
    let t = transcript.threshold;
    if t < 3 || m < t || participants[0] == 0 || participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_REPLICA_PEER_PRESIG_PARTICIPANTS".into());
    }
    let f = ((t - 1) / 2).max(1);
    if m < 2 * f + 1 {
        return Err("REPLICA_PEER_PRESIG_REQUIRES_2F_PLUS_1".into());
    }

    let mut session_id = [0u8; 32];
    {
        let mut h = Sha3_256::new();
        h.update(b"QTN-P2P-DEALERLESS-PRESIG-V3|");
        h.update(transcript.key_id.as_bytes());
        h.update([transcript.key_slot_tag]);
        h.update(transcript.generation.to_be_bytes());
        h.update(bundle_id.to_be_bytes());
        for &id in participants {
            h.update(id.to_be_bytes());
        }
        session_id.copy_from_slice(&h.finalize());
    }

    let mut mesh = establish_replica_aead_mesh(
        session_id,
        transcript.key_slot_tag,
        bundle_id,
        my_id,
        my_auth_sk_bytes,
        my_kem_dk_bytes,
        participants,
        peer_endpoints,
        mailbox,
    )?;

    let k_dealers = (f + 1).min(7);
    let est_gates = ((k_dealers.saturating_sub(2)) * 26 + 145)
        * (PRESIG_BUNDLE_SLOTS_V3 * (L + K) * 256)
        + 450 * (PRESIG_BUNDLE_SLOTS_V3 * K * 256);
    let mut seq_round_no = 0u64;
    let mut engine = ReplicaBitslicedEngine::bootstrap(
        my_id,
        participants,
        f,
        est_gates,
        |phase, per_peer| {
            seq_round_no += 1;
            exchange_encrypted_mesh_round(my_id, participants, seq_round_no, phase, per_peer, &mut mesh)
        },
    )?;

    let y_total = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
    let w_total = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
    let (y_deg_f, y_deg_target, rw_fq, s_w_bits_26) =
        engine.sample_offline_20bit_y_and_w_masks(y_total, w_total, t - 1)?;

    let mut y_shares = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut y_salts = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut my_slot_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut w_minus_rw_bytes = Vec::with_capacity(3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32);

    for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
        let y_base = slot * L * 256;
        let w_base = slot * K * 256;
        let mut yf_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_f[y_base + j * 256 + n]))
        });
        let mut wf_polys = mat_vec_mul(&transcript.a_hat, &yf_polys);
        yf_polys.iter_mut().for_each(Zeroize::zeroize);

        for k_idx in 0..K {
            for n in 0..256 {
                let idx = w_base + k_idx * 256 + n;
                let diff = mod_q(wf_polys[k_idx].0[n] as i64 - rw_fq[idx] as i64) as u32;
                w_minus_rw_bytes.extend_from_slice(&diff.to_le_bytes()[..3]);
            }
        }
        wf_polys.iter_mut().for_each(Zeroize::zeroize);

        let yt_polys: [Poly; L] = core::array::from_fn(|j| {
            Poly(core::array::from_fn(|n| y_deg_target[y_base + j * 256 + n]))
        });
        let mut salt = [0u8; 32];
        engine.rng.fill(&mut salt);
        let comm = compute_slot_nonce_poseidon_commitment(
            transcript.key_slot_tag,
            bundle_id,
            my_id,
            slot as u32,
            &yt_polys,
            &salt,
        )?;
        y_shares.push(yt_polys);
        y_salts.push(salt);
        my_slot_comms.push(comm);
    }
    for c in &my_slot_comms {
        w_minus_rw_bytes.extend_from_slice(c);
    }
    drop(y_deg_f);
    drop(y_deg_target);
    drop(rw_fq);

    let delta_and_comm_rows = engine.broadcast_vec(&w_minus_rw_bytes)?;
    w_minus_rw_bytes.zeroize();

    let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
    let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
        (0..PRESIG_BUNDLE_SLOTS_V3)
            .map(|_| BTreeMap::new())
            .collect();

    for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
        let peer = participants[p_idx];
        let mut d_vec = Vec::with_capacity(w_total);
        for chunk in row[..3 * w_total].chunks_exact(3) {
            let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
            if v >= Q {
                return Err("NON_CANONICAL_DELTA_W_SHARE".into());
            }
            d_vec.push(v);
        }
        delta_shares_d.push(d_vec);

        let comm_slice = &row[3 * w_total..];
        for s in 0..PRESIG_BUNDLE_SLOTS_V3 {
            let c: [u8; 32] = comm_slice[s * 32..(s + 1) * 32].try_into().unwrap();
            nonce_poseidon_commitments[s].insert(peer, c);
        }
    }
    let delta_w_i32 = engine.fq_ctx.open_degree_d(&delta_shares_d)?;
    let delta_w_u32: Vec<u32> = delta_w_i32
        .into_iter()
        .map(|v| mod_q(v as i64) as u32)
        .collect();

    let num_dealers = engine.num_dealers;
    let is_core = engine.is_core();
    let w1_bit_planes =
        engine.reconstruct_sum_high_bits_mod_q(&s_w_bits_26, num_dealers, &delta_w_u32)?;
    drop(s_w_bits_26);

    let w1_refs: [&PackedShareBits; 4] = [
        &w1_bit_planes[0],
        &w1_bit_planes[1],
        &w1_bit_planes[2],
        &w1_bit_planes[3],
    ];
    let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
    let opened_w1_bits =
        engine.authenticate_and_open_bits_with_spdz_mac(session_id, bundle_id, &w1_packed)?;

    let mut slots_w1_encoded = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    let mut slots_w1_polys = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
    for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
        let w_base = slot * K * 256;
        let w1_p: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| {
                let idx = w_base + k_idx * 256 + n;
                let mut val = 0i32;
                for b in 0..4 {
                    val |= (opened_w1_bits[b * w_total + idx] as i32) << b;
                }
                val
            }))
        });
        slots_w1_encoded.push(w1_encode(&w1_p));
        slots_w1_polys.push(w1_p);
    }

    Ok((
        PreSignatureBundlePublic {
            bundle_id,
            bundle_width: PRESIG_BUNDLE_SLOTS_V3,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        },
        ReplicaNonceBundleShare {
            bundle_id,
            y_shares,
            y_salts,
        },
    ))
}

/// Computes the deterministic online MPC session ID for `(transcript, pub_bundle, signer_set, tbs_der, ctx)`.
pub fn compute_peer_online_session_id(
    transcript: &PqKeyTranscript,
    bundle_id: u64,
    signer_set: &[NodeId],
    tbs_der: &[u8],
    ctx: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-P2P-PRIVATE-ONLINE-SIGN-V3|");
    h.update(transcript.key_id.as_bytes());
    h.update([transcript.key_slot_tag]);
    h.update(transcript.generation.to_be_bytes());
    h.update(bundle_id.to_be_bytes());
    for &id in signer_set {
        h.update(id.to_be_bytes());
    }
    h.update(Sha3_256::digest(tbs_der));
    h.update((ctx.len() as u32).to_be_bytes());
    h.update(ctx);
    h.finalize().into()
}

/// Runs a zero-rejected-`z`-leakage online signing ceremony directly across the `t` selected
/// replica TCP daemons (`T02`, `T05`, `T06`, `T07`).
#[allow(clippy::too_many_arguments)]
pub fn run_replica_peer_online_sign<FOnReject, FOnWinner>(
    transcript: &PqKeyTranscript,
    my_rep: &ReplicaState,
    pub_bundle: &PreSignatureBundlePublic,
    my_nonce: &ReplicaNonceBundleShare,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    signer_set: &[NodeId],
    tbs_der: &[u8],
    ctx: &[u8],
    poison_slot0_delta: Option<i32>,
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    mailbox: &PeerStreamMailbox,
    mut on_rejected_slot: FOnReject,
    mut on_winner_permitted: FOnWinner,
) -> Result<ReplicaOnlineSignOutcome, String>
where
    FOnReject: FnMut(usize) -> Result<(), String>,
    FOnWinner: FnMut(usize) -> Result<(), String>,
{
    if ctx.len() > 255 {
        return Err("FIPS 204 context exceeds 255 bytes".into());
    }
    let my_id = my_rep.node_id;
    let t = signer_set.len();
    if t != transcript.threshold || t < 3 || signer_set.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_REPLICA_ONLINE_SIGNER_SET".into());
    }
    let f = ((t - 1) / 2).max(1);
    if t < 2 * f + 1 {
        return Err("REPLICA_ONLINE_MPC_REQUIRES_2F_PLUS_1".into());
    }

    let session_id =
        compute_peer_online_session_id(transcript, pub_bundle.bundle_id, signer_set, tbs_der, ctx);
    let mut mesh = establish_replica_aead_mesh(
        session_id,
        transcript.key_slot_tag,
        pub_bundle.bundle_id,
        my_id,
        my_auth_sk_bytes,
        my_kem_dk_bytes,
        signer_set,
        peer_endpoints,
        mailbox,
    )?;

    let mut seq_round_no = 0u64;
    let mut engine = ReplicaBitslicedEngine::bootstrap(
        my_id,
        signer_set,
        f,
        3_250_000,
        |phase, per_peer| {
            seq_round_no += 1;
            exchange_encrypted_mesh_round(my_id, signer_set, seq_round_no, phase, per_peer, &mut mesh)
        },
    )?;

    let mu = compute_mu(&transcript.tr, tbs_der, ctx);
    let num_dealers = engine.num_dealers;
    let my_idx = engine.my_idx;
    let mut echo_hasher = Sha3_256::new();
    echo_hasher.update(b"QTN-P2P-ONLINE-ECHO-V3|");
    echo_hasher.update(session_id);

    let mut rejected_slots_zeroized = 0usize;
    const MICRO_BATCH: usize = 2;
    let mut batch_start = 0usize;

    while batch_start < pub_bundle.bundle_width {
        let batch_end = (batch_start + MICRO_BATCH).min(pub_bundle.bundle_width);
        let batch_slots = batch_end - batch_start;
        let z_wires = batch_slots * L * 256;
        let v_wires = batch_slots * K * 256;
        let mask_wires = z_wires + v_wires;

        let (my_m_u32, dealer_23bit_shares) = engine.deal_online_23bit_masks(mask_wires)?;

        let mut batch_singles: Vec<SingleSlotSigShare> = Vec::with_capacity(batch_slots);
        let mut batch_c_polys: Vec<Poly> = Vec::with_capacity(batch_slots);
        let mut batch_ct0s: Vec<[Poly; K]> = Vec::with_capacity(batch_slots);
        let mut blind_payload = vec![0u8; 3 * mask_wires];

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let mut single = replica_create_single_slot_share(
                transcript,
                my_rep,
                pub_bundle,
                my_nonce,
                signer_set,
                slot,
                tbs_der,
                ctx,
            )
            .map_err(|e| format!("{e:?}"))?;
            if let Some(delta) = poison_slot0_delta {
                if slot == 0 {
                    single.masked_z[0].0[0] = mod_q(single.masked_z[0].0[0] as i64 + delta as i64);
                }
            }

            let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[slot]);
            let c_poly = sample_in_ball(&c_tilde);
            let ct_full: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t_full[k_idx]));
            let ct0: [Poly; K] =
                core::array::from_fn(|k_idx| poly_mul(&c_poly, &transcript.t0[k_idx]));
            let az_part = mat_vec_mul(&transcript.a_hat, &single.masked_z);

            for j in 0..L {
                for n in 0..256 {
                    let z_idx = rel * (L * 256) + j * 256 + n;
                    let mut val = single.masked_z[j].0[n] as i64;
                    if my_idx < num_dealers {
                        val -= my_m_u32[z_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * z_idx..3 * z_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }
            for k_idx in 0..K {
                for n in 0..256 {
                    let v_idx = z_wires + rel * (K * 256) + k_idx * 256 + n;
                    let mut val = az_part[k_idx].0[n] as i64;
                    if my_id == signer_set[0] {
                        val -= ct_full[k_idx].0[n] as i64;
                    }
                    if my_idx < num_dealers {
                        val -= my_m_u32[v_idx] as i64;
                    }
                    let c = mod_q(val) as u32;
                    blind_payload[3 * v_idx..3 * v_idx + 3].copy_from_slice(&c.to_le_bytes()[..3]);
                }
            }

            batch_singles.push(single);
            batch_c_polys.push(c_poly);
            batch_ct0s.push(ct0);
        }
        drop(my_m_u32);

        let bcast_rows = engine.broadcast_vec(&blind_payload)?;
        blind_payload.zeroize();

        let mut delta_all = vec![0u32; mask_wires];
        for (p_idx, row) in bcast_rows.iter().enumerate() {
            echo_hasher.update(signer_set[p_idx].to_be_bytes());
            echo_hasher.update(Sha3_256::digest(row));
            for (dst, chunk) in delta_all.iter_mut().zip(row.chunks_exact(3)) {
                let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_ONLINE_BCAST_COEFF".into());
                }
                *dst = mod_q(*dst as i64 + v as i64) as u32;
            }
        }

        let zv_bits_24 = engine.reconstruct_masked_mod_q_bits(dealer_23bit_shares, &delta_all)?;

        let is_core = engine.is_core();
        let total_checks = batch_slots * (K * 256 + L * 256 + K * 256 + K * 256);
        let mut chk_parts: Vec<Vec<PackedShareBits>> =
            (0..24).map(|_| Vec::with_capacity(4 * batch_slots)).collect();
        let mut chk_shifts = Vec::with_capacity(total_checks);
        let mut chk_bounds = Vec::with_capacity(total_checks);

        let z_shift_u32 = (GAMMA1 - BETA - 1) as u32;
        let z_lim_u32 = (2 * (GAMMA1 - BETA) - 1) as u32;
        let r0_lim_u32 = (2 * (GAMMA2 - BETA) - 1) as u32;
        let two_g2 = 2 * GAMMA2;

        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            let expected_w1 = if slot < pub_bundle.slots_w1_polys.len() {
                pub_bundle.slots_w1_polys[slot]
            } else {
                w1_decode(&pub_bundle.slots_w1_encoded[slot])
            };
            let (env_shifts, env_limits) = build_envelope_shifts_and_limits(&expected_w1);
            let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(&expected_w1);
            let ct0 = &batch_ct0s[rel];

            let z_off = rel * (L * 256);
            let v_off = z_wires + rel * (K * 256);

            for b in 0..24 {
                let v_sl = zv_bits_24[b].slice(v_off, K * 256);
                let z_sl = zv_bits_24[b].slice(z_off, L * 256);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(z_sl);
                chk_parts[b].push(v_sl.clone());
                chk_parts[b].push(v_sl);
            }
            for &s in &env_shifts {
                chk_shifts.push(mod_q(s as i64) as u32);
            }
            chk_bounds.extend_from_slice(&env_limits);

            chk_shifts.resize(chk_shifts.len() + L * 256, z_shift_u32);
            chk_bounds.resize(chk_bounds.len() + L * 256, z_lim_u32);

            for k_idx in 0..K {
                for &w1 in &expected_w1[k_idx].0 {
                    chk_shifts.push(
                        mod_q(-(w1 as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64) as u32,
                    );
                }
            }
            chk_bounds.resize(chk_bounds.len() + K * 256, r0_lim_u32);

            for k_idx in 0..K {
                for n in 0..256 {
                    let idx = k_idx * 256 + n;
                    chk_shifts
                        .push(mod_q(ct0[k_idx].0[n] as i64 + bucket_shifts[idx] as i64) as u32);
                }
            }
            chk_bounds.extend_from_slice(&bucket_limits);
        }
        let chk_planes: Vec<PackedShareBits> = chk_parts
            .iter()
            .map(|parts| {
                let refs: Vec<&PackedShareBits> = parts.iter().collect();
                PackedShareBits::concat(&refs, is_core)
            })
            .collect();
        drop(chk_parts);

        let all_lt =
            engine.secret_shared_modular_interval_lt(&chk_planes, &chk_shifts, &chk_bounds)?;
        let per_slot_stride = K * 256 + L * 256 + K * 256 + K * 256;

        let mut tree_vecs: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        let mut diff_vecs: Vec<PackedShareBits> = Vec::with_capacity(batch_slots);
        let mut ct0_oks: Vec<bool> = Vec::with_capacity(batch_slots);
        for rel in 0..batch_slots {
            let base = rel * per_slot_stride;
            let env_slice = all_lt.slice(base, K * 256);
            let zr0_slice = all_lt.slice(base + K * 256, L * 256 + K * 256);
            let h_same_slice = all_lt.slice(base + K * 256 + L * 256 + K * 256, K * 256);

            tree_vecs.push(env_slice);
            tree_vecs.push(zr0_slice);
            diff_vecs.push(engine.not_packed(&h_same_slice));
            ct0_oks.push(vec_inf_norm(&batch_ct0s[rel]) < GAMMA2);
        }
        let tree_outs = engine.and_reduce_tree_multi(&tree_vecs)?;
        let hint_outs = engine.popcount_le_public_multi(&diff_vecs, OMEGA as u32)?;

        let zr0_parts: Vec<PackedShareBits> =
            (0..batch_slots).map(|rel| tree_outs.slice(2 * rel + 1, 1)).collect();
        let zr0_refs: Vec<&PackedShareBits> = zr0_parts.iter().collect();
        let zr0_lhs = PackedShareBits::concat(&zr0_refs, is_core);
        let accept_raw = engine.and_batch_packed(&zr0_lhs, &hint_outs)?;

        let zero_1 = PackedShareBits::zeros(1, is_core);
        let mut dec_parts: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
        for rel in 0..batch_slots {
            dec_parts.push(tree_outs.slice(2 * rel, 1));
            dec_parts.push(if ct0_oks[rel] {
                accept_raw.slice(rel, 1)
            } else {
                zero_1.clone()
            });
        }
        let dec_refs: Vec<&PackedShareBits> = dec_parts.iter().collect();
        let decision_bits = PackedShareBits::concat(&dec_refs, is_core);

        let opened_decisions = engine.authenticate_and_open_bits_with_spdz_mac(
            session_id,
            (batch_start as u64) + 1,
            &decision_bits,
        )?;

        // Check carry-envelope integrity strictly BEFORE opening any `z` (`T06`, `T07`)!
        if let Some(poison_rel) = (0..batch_slots).find(|&rel| opened_decisions[2 * rel] == 0) {
            let disputed_slot = batch_start + poison_rel;
            let my_disputed_single = batch_singles[poison_rel].clone();
            drop(batch_singles);

            let mut z_up_to = vec![[Poly::ZERO; L]; disputed_slot + 1];
            z_up_to[disputed_slot] = my_disputed_single.masked_z;
            let raw_bundle = ThresholdSigShareBundle {
                node_id: my_id,
                bundle_id: pub_bundle.bundle_id,
                masked_z_shares: z_up_to,
            };
            let w1_up_to = &pub_bundle.slots_w1_encoded[..=disputed_slot];
            let mut my_comms_up_to = Vec::with_capacity(disputed_slot + 1);
            let mut manifest_digests_up_to = Vec::with_capacity(disputed_slot + 1);
            if pub_bundle.nonce_poseidon_commitments.len() > disputed_slot {
                for s_idx in 0..=disputed_slot {
                    let cmap = &pub_bundle.nonce_poseidon_commitments[s_idx];
                    if let Some(&my_c) = cmap.get(&my_id) {
                        let bmap: BTreeMap<NodeId, ByteArray<32>> = signer_set
                            .iter()
                            .filter_map(|&id| cmap.get(&id).map(|&c| (id, ByteArray::new(c))))
                            .collect();
                        if bmap.len() == signer_set.len() {
                            my_comms_up_to.push(my_c);
                            manifest_digests_up_to.push(slot_nonce_manifest_digest(
                                pub_bundle.bundle_id,
                                s_idx as u32,
                                &pub_bundle.slots_w1_encoded[s_idx],
                                &bmap,
                            ));
                        }
                    }
                }
            }
            let signed_bundle = WireSigShareBundle::from_signed(
                &raw_bundle,
                signer_set,
                tbs_der,
                w1_up_to,
                &my_comms_up_to,
                &manifest_digests_up_to,
                my_auth_sk_bytes,
            )?;

            let mut pairwise_native = BTreeMap::new();
            for &peer in signer_set {
                if peer == my_id {
                    continue;
                }
                let term = my_rep
                    .prf_book
                    .derive_single_pair_slot_mask::<L>(
                        my_id,
                        peer,
                        signer_set,
                        b"online-z-resp",
                        pub_bundle.bundle_id,
                        disputed_slot as u32,
                    )
                    .unwrap_or([Poly::ZERO; L]);
                pairwise_native.insert(peer, term);
            }
            let pairwise_opening = WirePairwiseMaskOpening::from_signed(
                my_id,
                pub_bundle.bundle_id,
                disputed_slot as u32,
                signer_set,
                &pairwise_native,
                my_auth_sk_bytes,
            )?;

            let mask_z_sum = pairwise_opening.sum_mask_z()?;
            let lambdas = lagrange_coefficients(signer_set);
            let inv_lam = inv_mod_q(lambdas[&my_id]);
            let v_pub: [Poly; L] = core::array::from_fn(|j| {
                my_disputed_single.masked_z[j]
                    .sub(&mask_z_sum[j])
                    .scale(inv_lam)
            });
            let c_prime_u64: [u64; 256] =
                core::array::from_fn(|k| mod_q(batch_c_polys[poison_rel].0[k] as i64) as u64);
            let v_pub_u64 = mldsa_share_to_u64(&v_pub);
            let share_coeffs = Zeroizing::new(mldsa_share_to_u64(&my_rep.s1_share));
            let nonce_coeffs =
                Zeroizing::new(mldsa_share_to_u64(&my_nonce.y_shares[disputed_slot]));
            let mut quot_salt = Zeroizing::new([0u8; 32]);
            engine.rng.fill(&mut *quot_salt);
            drop(engine);

            let proof_bytes = if let (Some(&my_share_com), Some(&my_nonce_com)) = (
                transcript.s1_poseidon_commitments.get(&my_id),
                my_comms_up_to.get(disputed_slot),
            ) {
                let stmt = SignDisputeStatement {
                    key_slot_tag: transcript.key_slot_tag,
                    epoch: transcript.generation.max(1),
                    bundle_id: pub_bundle.bundle_id,
                    node_id: my_id,
                    slot_idx: disputed_slot as u32,
                    c_prime: &c_prime_u64,
                    v_pub: &v_pub_u64,
                    share_commitment: &my_share_com,
                    nonce_commitment: &my_nonce_com,
                };
                let wit = SignDisputeWitness {
                    share_coeffs: &share_coeffs,
                    share_salt: &my_rep.s1_salt,
                    nonce_coeffs: &nonce_coeffs,
                    nonce_salt: &my_nonce.y_salts[disputed_slot],
                    quot_salt: &quot_salt,
                };
                prove_sign_dispute(&stmt, &wit).unwrap_or_default()
            } else {
                Vec::new()
            };

            return Ok(ReplicaOnlineSignOutcome::Dispute {
                disputed_slot,
                packet: WireReplicaSlotDisputePacket {
                    node_id: my_id,
                    bundle_id: pub_bundle.bundle_id,
                    disputed_slot: disputed_slot as u32,
                    signed_bundle,
                    pairwise_opening,
                    sign_dispute_proof: ByteBuf::from(proof_bytes),
                },
            });
        }

        let mut winner_rel = None;
        for rel in 0..batch_slots {
            let slot = batch_start + rel;
            if opened_decisions[2 * rel + 1] == 1 {
                winner_rel = Some(rel);
                break;
            } else {
                on_rejected_slot(slot)?;
                rejected_slots_zeroized += 1;
            }
        }

        let Some(win_rel) = winner_rel else {
            drop(batch_singles);
            batch_start = batch_end;
            continue;
        };

        let win_slot = batch_start + win_rel;
        let win_single = batch_singles[win_rel].clone();
        drop(batch_singles);

        // Pre-release quorum `WireSlotAcceptPermit` gate: no replica releases `masked_z` until all
        // `t` replicas in `signer_set` sign `(session_id, bundle_id, win_slot, echo_digest)`!
        let echo_digest: [u8; 32] = echo_hasher.finalize().into();
        let my_permit = WireSlotAcceptPermit::sign(
            &session_id,
            my_id,
            pub_bundle.bundle_id,
            win_slot as u32,
            echo_digest,
            my_auth_sk_bytes,
        )?;
        let my_permit_cbor = cbor2::to_canonical_vec(&my_permit).map_err(|e| e.to_string())?;
        let permit_rows = engine.broadcast_vec(&my_permit_cbor)?;
        drop(engine);

        let mut verified_permits = Vec::with_capacity(t);
        for (p_idx, row) in permit_rows.iter().enumerate() {
            let expected_peer = signer_set[p_idx];
            let p: WireSlotAcceptPermit =
                cbor2::from_slice(row).map_err(|e| format!("BAD_PERMIT_CBOR_{expected_peer}: {e}"))?;
            if p.signer_id != expected_peer
                || p.bundle_id != pub_bundle.bundle_id
                || p.slot_idx != win_slot as u32
                || *p.echo_digest != echo_digest
                || !p.verify(&session_id, &peer_endpoints[&expected_peer].auth_pk)
            {
                return Err(format!("INVALID_SLOT_ACCEPT_PERMIT_FROM_{expected_peer}"));
            }
            verified_permits.push(p);
        }

        // Durable WAL `W:<bid>:S:<win_slot>` barrier BEFORE returning `win_single.masked_z`!
        on_winner_permitted(win_slot)?;

        return Ok(ReplicaOnlineSignOutcome::Winner {
            winning_slot: win_slot,
            rejected_slots_zeroized,
            masked_z: win_single.masked_z,
            permits: verified_permits,
        });
    }

    Ok(ReplicaOnlineSignOutcome::AllRejected {
        evaluated_slots: pub_bundle.bundle_width,
    })
}

/// Cryptographically identifies the culpable signer(s) on `disputed_slot` from replica-submitted
/// `WireReplicaSlotDisputePacket`s (`COSE_Sign1` shares + `COSE_Sign1` pairwise mask openings +
/// Plonky3 `SignDisputeAir` ZK STARK proofs) with **zero access to private replica or nonce
/// secrets** (`T07`).
#[allow(clippy::too_many_arguments)]
pub fn identify_culprits_from_dispute_packets(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> Vec<NodeId> {
    if disputed_slot >= pub_bundle.bundle_width
        || disputed_slot >= pub_bundle.slots_w1_encoded.len()
        || ctx.len() > 255
    {
        return Vec::new();
    }
    let mu = compute_mu(&transcript.tr, tbs_der, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_prime_u64: [u64; 256] =
        core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
    let lambdas = lagrange_coefficients(signer_set);

    let mut valid_openings: BTreeMap<NodeId, &WirePairwiseMaskOpening> = BTreeMap::new();
    let mut valid_shares: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
    let mut culprits = BTreeSet::new();

    for &id in signer_set {
        let (Some(pk_bytes), Some(pkt)) = (replica_pks.get(&id), packets.get(&id)) else {
            culprits.insert(id);
            continue;
        };
        if pkt.node_id != id
            || pkt.bundle_id != pub_bundle.bundle_id
            || pkt.disputed_slot != disputed_slot as u32
        {
            culprits.insert(id);
            continue;
        }
        let Ok(native_bundle) = pkt.signed_bundle.clone().verify_and_into_native(
            id,
            pub_bundle.bundle_id,
            signer_set,
            tbs_der,
            pk_bytes,
        ) else {
            culprits.insert(id);
            continue;
        };
        if native_bundle.masked_z_shares.len() <= disputed_slot {
            culprits.insert(id);
            continue;
        }
        if pkt
            .pairwise_opening
            .verify_signature(
                id,
                pub_bundle.bundle_id,
                disputed_slot as u32,
                signer_set,
                pk_bytes,
            )
            .is_err()
        {
            culprits.insert(id);
            continue;
        }
        valid_shares.insert(id, native_bundle.masked_z_shares[disputed_slot]);
        valid_openings.insert(id, &pkt.pairwise_opening);
    }

    // 1. Pairwise anti-symmetry check `m_{a,b} + m_{b,a} == 0 (mod Q)` across all valid openings:
    for (idx_a, &a) in signer_set.iter().enumerate() {
        for &b in &signer_set[idx_a + 1..] {
            if let (Some(oa), Some(ob)) = (valid_openings.get(&a), valid_openings.get(&b)) {
                if let (Ok(mab), Ok(mba)) = (oa.peer_mask_z(b), ob.peer_mask_z(a)) {
                    let cancels = (0..L).all(|j| mab[j].add(&mba[j]) == Poly::ZERO);
                    if !cancels {
                        culprits.insert(a);
                        culprits.insert(b);
                    }
                }
            }
        }
    }

    // 2. Plonky3 `SignDisputeAir` zero-knowledge STARK exoneration check for every signer:
    let slot_comms_opt = pub_bundle.nonce_poseidon_commitments.get(disputed_slot);
    for &id in signer_set {
        if culprits.contains(&id) {
            continue;
        }
        let pkt = &packets[&id];
        let (Some(&share_com), Some(nonce_com)) = (
            transcript.s1_poseidon_commitments.get(&id),
            slot_comms_opt.and_then(|m| m.get(&id)),
        ) else {
            culprits.insert(id);
            continue;
        };
        let Ok(mask_z_sum) = pkt.pairwise_opening.sum_mask_z() else {
            culprits.insert(id);
            continue;
        };
        let inv_lam = inv_mod_q(lambdas[&id]);
        let masked_z = &valid_shares[&id];
        let v_pub: [Poly; L] =
            core::array::from_fn(|j| masked_z[j].sub(&mask_z_sum[j]).scale(inv_lam));
        let v_pub_u64 = mldsa_share_to_u64(&v_pub);
        let stmt = SignDisputeStatement {
            key_slot_tag: transcript.key_slot_tag,
            epoch: transcript.generation.max(1),
            bundle_id: pub_bundle.bundle_id,
            node_id: id,
            slot_idx: disputed_slot as u32,
            c_prime: &c_prime_u64,
            v_pub: &v_pub_u64,
            share_commitment: &share_com,
            nonce_commitment: nonce_com,
        };
        if pkt.sign_dispute_proof.is_empty()
            || verify_sign_dispute(&stmt, &pkt.sign_dispute_proof).is_err()
        {
            culprits.insert(id);
        }
    }

    culprits.into_iter().collect()
}
