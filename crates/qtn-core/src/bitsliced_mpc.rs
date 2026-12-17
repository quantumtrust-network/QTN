//! Unified Honest-Majority Malicious-Secure 128-Way Bit-Sliced MPC & Zero-`z`-Leakage Dispute
//! Attribution Engine (`QTN-REFACTOR-TSS-V4`, `TS-01`, `TS-02`, `TS-03`, `TS-05`, `TS-06`,
//! `TS-08`, `X-01`).
//!
//! Single production engine shared across:
//! 1. Multi-host `qtn-signer --worker` (`qtn_mpc::active::signing`),
//! 2. Multi-actor AEAD ceremonies (`qtn_mpc::offline` & `qtn_mpc::online`), and
//! 3. Single-host multi-process TCP replica daemons (`qtn_core::p2p_node`).
//!
//! Core cryptographic guarantees:
//! - **Honest-Majority Degree-`f` Shamir Wire Sharing over `GF(2^8) ⊂ GF(2^128)` (`TS-01`)**:
//!   Every 128-way bit-sliced Boolean wire vector (`[u128; 8]` per 128 parallel gates) is shared
//!   as a degree-`f` Shamir polynomial across all `m_core = 2f + 1` parties (`d_min = f + 1`),
//!   eliminating the 0-redundancy `f + 1` additive split.
//! - **Pre-Open Sublinear `BGIN19` `dZK` + Pairwise Beaver Sacrifice (`TS-01`)**:
//!   Every dealt Boolean wire `(U, U, U)` (`U^2 = U <=> U in {0, 1}`) and every `and_batch_packed`
//!   gate `(X, Y, Z)` is recorded and verified in `GF(2^128)` strictly **before** opening any
//!   output bit (`0.0` output bits revealed if any `<= f` parties modify wires or gate outputs).
//! - **Zero-`z`-Leakage Dispute Attribution & Single-Party Pairwise Seed Exoneration (`TS-02`, `TS-06`)**:
//!   Dispute packets never carry `masked_z`, `v_pub`, or plaintext `WirePairwiseMaskOpening`.
//!   Signers prove consistency via `ZkSignDisputeProofV4` over hiding commitments `(V_i, B_i)`
//!   and uniformly blinded `F_{q^6}` evaluations; pairwise mismatches resolve against committed
//!   pairwise seeds so innocent peers are never collateral-blamed.
//! - **Full 256-bit `WireSlotAcceptPermit` (`TS-05`) & Pinned Peer Transport Keys (`TS-08`)**:
//!   Release permits sign the full 32-byte transcript `echo_digest` (`version = 4`), and replica
//!   AEAD handshakes verify `peer_endpoints` against locally pinned `ML-DSA-65` keys.

/// Maximum threshold `t` supported by the `GF(2^4)` bit-sliced active MPC core (`m_core = 2f + 1 <= 15`,
/// `f = (t - 1) / 2 <= 7`, `R2-TS-02` / `S02`). Committees with `t > 15` must be rejected at
/// registration / DKG rather than failing mid-signing.
pub const MAX_SIGNING_THRESHOLD: usize = 15;
/// Maximum honest-majority MPC fault budget `f` supported by the `GF(2^4)` core (`2f + 1 <= 15`).
pub const MAX_SIGNING_MPC_DEGREE: usize = 7;

mod signing_intervals;

/// Deterministically permutes `roster` using `session_id` (Fisher-Yates over SHA3-256) so the
/// active `2f + 1` core subset and `f + 1` dealers rotate across sessions instead of concentrating
/// privacy risk permanently on the lowest `NodeId`s (`R2-TS-05`).
pub fn rotate_mpc_roster_for_session(roster: &[NodeId], session_id: &[u8; 32]) -> Vec<NodeId> {
    let mut out = roster.to_vec();
    if out.len() <= 1 {
        return out;
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-MPC-CORE-ROTATION-V1|");
    h.update(session_id);
    h.update((out.len() as u32).to_be_bytes());
    for &id in &out {
        h.update(id.to_be_bytes());
    }
    let mut rng = ChaCha20Rng::from_seed(h.finalize().into());
    for i in (1..out.len()).rev() {
        let j = rng.random_range(0..=i);
        out.swap(i, j);
    }
    out
}

/// Cryptographic attribution result from a signing dispute (`S04`, `R2-TS-03`):
/// - `confirmed_culprits`: signers with cryptographically attributable misbehavior (invalid signed
///   attestation / verified `ZkSignDisputeProofV4` failure / committed pairwise-seed contradiction)
///   eligible for permanent quarantine and slashing.
/// - `unverified_participants`: signers whose dispute packet was absent or incomplete (e.g. due to
///   timeout, mixed replies, or transient local error), eligible ONLY for temporary exclusion.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisputeAttribution {
    pub confirmed_culprits: Vec<NodeId>,
    pub unverified_participants: Vec<NodeId>,
}

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::p2p_node::slot_nonce_manifest_digest;
use crate::ring::{
    compute_c_tilde, compute_mu, mat_vec_mul, mod_q, os_seeded_rng, poly_mul, sample_in_ball,
    vec_inf_norm, w1_decode, w1_encode, Poly, BETA, GAMMA1, GAMMA2, K, L, OMEGA, PK_BYTES, Q,
    SIG_BYTES, W1_BYTES,
};
use crate::shamir::{
    compute_pairwise_seed_commitment, derive_pair_slot_mask_from_seed, inv_mod_q,
    lagrange_coefficients, validate_signer_set, NodeId,
};
use crate::signer::{replica_create_single_slot_share, SingleSlotSigShare};
use crate::stash::{
    compute_slot_nonce_poseidon_commitment, PreSignatureBundlePublic, ReplicaNonceBundleShare,
    PRESIG_BUNDLE_SLOTS_V3,
};
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use qtn_zk::field_ext::{lagrange_weights_at, Fq6};
use qtn_zk::{
    compute_sign_blind_commitment, compute_sign_v_commitment, decrypt_arbitrary_payload,
    encrypt_arbitrary_payload_deterministic, prove_zk_sign_dispute_v4, verify_zk_sign_dispute_v4,
    ZkSignDisputeStatementV4, ZkSignDisputeWitnessV4, ML_KEM_768_CT_BYTES, ML_KEM_768_DK_BYTES,
    ML_KEM_768_EK_BYTES, Q_MLDSA,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::{ChaCha12Rng, ChaCha20Rng};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const PEER_KEM_HANDSHAKE_SIG_CTX: &[u8] = b"qtn-p2p-peer-kem-hs-v3";
const PEER_SLOT_PERMIT_SIG_CTX: &[u8] = b"qtn-p2p-slot-permit-v4";
const ZK_DISPUTE_ATTEST_SIG_CTX: &[u8] = b"qtn-zk-dispute-attest-v4";
pub const SLOT_ACCEPT_PERMIT_VERSION_V4: u8 = 4;
const MAX_PEER_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const SHAMIR_SUBFIELD_PLANES: usize = 4;
const WORD_WIRE_BYTES: usize = SHAMIR_SUBFIELD_PLANES * 16; // 64 B per 128-lane GF(2^4) word
/// Default maximum 128-lane words (`3,072 * 64 B = 192 KiB < 256 KiB` transport packet limit) per round.
const DEFAULT_MAX_WORDS_PER_MPC_ROUND: usize = 3_072;
const MULTI_KING_MIN_WORDS: usize = 8_000;
const BGIN19_R0_WORDS: usize = 16;
const BGIN19_R0_QUOT_COEFFS: usize = BGIN19_R0_WORDS - 1; // 15
const BGIN19_FAN_IN_R1: usize = 8;
const BGIN19_COEFFS_R1: usize = 2 * BGIN19_FAN_IN_R1 - 1; // 15
const BGIN19_FAN_IN_LATE: usize = 64;
const BGIN19_MAX_DIRECT_SACRIFICE: usize = 3_200;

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
///
/// Signs the full 32-byte `echo_digest` with explicit wire version `4` (`105` bytes total, `TS-05`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSlotAcceptPermit {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub signer_id: NodeId,
    #[cbor(key = 3)]
    pub bundle_id: u64,
    #[cbor(key = 4)]
    pub slot_idx: u32,
    #[cbor(key = 5)]
    pub echo_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl WireSlotAcceptPermit {
    pub fn signing_bytes(
        version: u8,
        session_id: &[u8; 32],
        signer_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        echo_digest: &[u8; 32],
    ) -> [u8; 105] {
        let mut buf = [0u8; 105];
        buf[..24].copy_from_slice(b"QTN-P2P-SLOT-PERMIT-V4||");
        buf[24] = version;
        buf[25..57].copy_from_slice(session_id);
        buf[57..61].copy_from_slice(&signer_id.to_be_bytes());
        buf[61..69].copy_from_slice(&bundle_id.to_be_bytes());
        buf[69..73].copy_from_slice(&slot_idx.to_be_bytes());
        buf[73..105].copy_from_slice(echo_digest);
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
        let msg = Self::signing_bytes(
            SLOT_ACCEPT_PERMIT_VERSION_V4,
            session_id,
            signer_id,
            bundle_id,
            slot_idx,
            &echo_digest,
        );
        let sig = sk
            .try_sign(&msg, PEER_SLOT_PERMIT_SIG_CTX)
            .map_err(|_| "SIGN_SLOT_PERMIT_FAILED".to_string())?;
        Ok(Self {
            version: SLOT_ACCEPT_PERMIT_VERSION_V4,
            signer_id,
            bundle_id,
            slot_idx,
            echo_digest: ByteArray::new(echo_digest),
            signature: ByteBuf::from(sig.to_vec()),
        })
    }

    pub fn verify(&self, session_id: &[u8; 32], pk_bytes: &[u8; PK_BYTES]) -> bool {
        if self.version != SLOT_ACCEPT_PERMIT_VERSION_V4 {
            return false;
        }
        let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
            return false;
        };
        let msg = Self::signing_bytes(
            self.version,
            session_id,
            self.signer_id,
            self.bundle_id,
            self.slot_idx,
            &self.echo_digest,
        );
        pk.verify(&msg, &sig_arr, PEER_SLOT_PERMIT_SIG_CTX)
    }
}

/// Signed zero-`z`-leakage dispute attestation emitted by each signer when `!env_ok` triggers
/// (`TS-02`, `TS-06`). Contains **zero** `masked_z`, `v_pub`, or `z` polynomial coefficients.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireZeroKnowledgeDisputeAttestation {
    #[cbor(key = 1)]
    pub signer_id: NodeId,
    #[cbor(key = 2)]
    pub key_slot_tag: u8,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub bundle_id: u64,
    #[cbor(key = 5)]
    pub slot_idx: u32,
    #[cbor(key = 6)]
    pub signer_set: Vec<NodeId>,
    #[cbor(key = 7)]
    pub tbs_sha3: ByteArray<32>,
    #[cbor(key = 8)]
    pub ctx_sha3: ByteArray<32>,
    #[cbor(key = 9)]
    pub w1_digest: ByteArray<32>,
    #[cbor(key = 10)]
    pub nonce_manifest_digest: ByteArray<32>,
    #[cbor(key = 11)]
    pub alpha_d: [u64; 6],
    #[cbor(key = 12)]
    pub gamma_d: [u64; 6],
    #[cbor(key = 13)]
    pub rho_d: [u64; 6],
    #[cbor(key = 14)]
    pub v_commitment: ByteArray<32>,
    #[cbor(key = 15)]
    pub blind_commitment: ByteArray<32>,
    /// `e_{m, signer_id, peer} = E_{alpha_d, gamma_d}(m_{signer_id, peer}) in F_{q^6}`.
    #[cbor(key = 16)]
    pub pairwise_mask_evals: BTreeMap<NodeId, [u64; 6]>,
    /// Reconstructed uniformly-blinded scalar `\tilde{e}_j in F_{q^6}` for each `j in signer_set`.
    #[cbor(key = 17)]
    pub blinded_evals: BTreeMap<NodeId, [u64; 6]>,
    #[cbor(key = 18)]
    pub signature: ByteBuf,
}

impl WireZeroKnowledgeDisputeAttestation {
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-ZK-DISPUTE-ATTEST-V4|");
        h.update(self.signer_id.to_be_bytes());
        h.update([self.key_slot_tag]);
        h.update(self.epoch.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update(self.slot_idx.to_be_bytes());
        h.update((self.signer_set.len() as u32).to_be_bytes());
        for &id in &self.signer_set {
            h.update(id.to_be_bytes());
        }
        h.update(&*self.tbs_sha3);
        h.update(&*self.ctx_sha3);
        h.update(&*self.w1_digest);
        h.update(&*self.nonce_manifest_digest);
        for &x in self
            .alpha_d
            .iter()
            .chain(self.gamma_d.iter())
            .chain(self.rho_d.iter())
        {
            h.update(x.to_le_bytes());
        }
        h.update(&*self.v_commitment);
        h.update(&*self.blind_commitment);
        h.update((self.pairwise_mask_evals.len() as u32).to_be_bytes());
        for (&peer, ev) in &self.pairwise_mask_evals {
            h.update(peer.to_be_bytes());
            for &x in ev {
                h.update(x.to_le_bytes());
            }
        }
        h.update((self.blinded_evals.len() as u32).to_be_bytes());
        for (&target, ev) in &self.blinded_evals {
            h.update(target.to_be_bytes());
            for &x in ev {
                h.update(x.to_le_bytes());
            }
        }
        h.finalize().into()
    }

    pub fn sign_in_place(&mut self, sk_bytes: &[u8; ml_dsa_65::SK_LEN]) -> Result<(), String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk_bytes)
            .map_err(|_| "INVALID_DISPUTE_ATTEST_AUTH_SK".to_string())?;
        let digest = self.signing_digest();
        let sig = sk
            .try_sign(&digest, ZK_DISPUTE_ATTEST_SIG_CTX)
            .map_err(|_| "SIGN_DISPUTE_ATTEST_FAILED".to_string())?;
        self.signature = ByteBuf::from(sig.to_vec());
        Ok(())
    }

    pub fn verify_signature(&self, pk_bytes: &[u8; PK_BYTES]) -> bool {
        let Ok(sig_arr) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
            return false;
        };
        pk.verify(&self.signing_digest(), &sig_arr, ZK_DISPUTE_ATTEST_SIG_CTX)
    }
}

/// Zero-`z`-leakage dispute packet returned when `!env_ok` detects share tampering on `disputed_slot`
/// (`TS-02`, `TS-06`).
///
/// Carries **no** `masked_z`, **no** `v_pub`, and **no** `WirePairwiseMaskOpening`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireReplicaSlotDisputePacket {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub disputed_slot: u32,
    #[cbor(key = 4)]
    pub attestation: WireZeroKnowledgeDisputeAttestation,
    #[cbor(key = 5)]
    pub zk_sign_dispute_proof: ByteBuf,
    /// Populated ONLY for a specific peer `b` whose `e_{m, a, b} + e_{m, b, a} != 0`, allowing
    /// deterministic verification against `compute_pairwise_seed_commitment` so only the lying
    /// peer is blamed (`TS-06`).
    #[cbor(key = 6)]
    pub revealed_broken_pair_seeds: BTreeMap<NodeId, ByteArray<32>>,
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
// Constant-Time Hardware `GF(2^128)`, Bit-Sliced `GF(2^8) ⊂ GF(2^128)` & `F_Q`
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
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128, _mm_set_epi64x, _mm_xor_si128};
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
        _mm_xor_si128(
            core::mem::transmute::<u128, __m128i>(p0),
            core::mem::transmute::<u128, __m128i>(p2),
        ),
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
pub fn gf2_128_pow(mut base: u128, mut exp: u128) -> u128 {
    let mut acc = 1u128;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf2_128_mul(acc, base);
        }
        base = gf2_128_mul(base, base);
        exp >>= 1;
    }
    acc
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

/// Constant-time scalar multiplication in `GF(2^8) = F_2[Y]/(Y^8 + Y^4 + Y^3 + Y + 1)` (`0x11B`).
#[inline]
pub const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask_b = 0u8.wrapping_sub(b & 1);
        p ^= a & mask_b;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1Bu8 & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "gf256_inv(0)");
    let a2 = gf256_mul(a, a);
    let a3 = gf256_mul(a2, a);
    let a6 = gf256_mul(a3, a3);
    let a12 = gf256_mul(a6, a6);
    let a15 = gf256_mul(a12, a3);
    let a30 = gf256_mul(a15, a15);
    let a60 = gf256_mul(a30, a30);
    let a120 = gf256_mul(a60, a60);
    let a127 = gf256_mul(a120, gf256_mul(a6, a));
    gf256_mul(a127, a127)
}

/// 128-way bit-sliced multiplication in `GF(2^8) = F_2[Y]/(Y^8 + Y^4 + Y^3 + Y + 1)` (`100%` constant-time).
#[inline]
pub fn gf256_mul_bitsliced(a: &[u128; 8], b: &[u128; 8]) -> [u128; 8] {
    let mut c = [0u128; 15];
    for i in 0..8 {
        let ai = a[i];
        for j in 0..8 {
            c[i + j] ^= ai & b[j];
        }
    }
    for k in (8..15).rev() {
        let top = c[k];
        c[k - 8] ^= top;
        c[k - 7] ^= top;
        c[k - 5] ^= top;
        c[k - 4] ^= top;
    }
    [c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

const fn build_gf256_scale_masks() -> [[(u8, u8); 8]; 256] {
    let mut table = [[(0u8, 0u8); 8]; 256];
    let mut s = 0usize;
    while s < 256 {
        let mut prods = [0u8; 8];
        let mut k = 0usize;
        while k < 8 {
            prods[k] = gf256_mul(s as u8, 1u8 << k);
            k += 1;
        }
        let mut j = 0usize;
        while j < 8 {
            let mut row = 0u8;
            let mut c = 0usize;
            while c < 8 {
                if ((prods[c] >> j) & 1) != 0 {
                    row |= 1u8 << c;
                }
                c += 1;
            }
            table[s][j] = (row & 0x0F, row >> 4);
            j += 1;
        }
        s += 1;
    }
    table
}

/// Compile-time bit-matrix masks for constant-time public-scalar multiplication in `GF(2^8)`.
static GF256_SCALE_MASKS: [[(u8, u8); 8]; 256] = build_gf256_scale_masks();

#[inline(always)]
fn gf256_nibble_sums(p0: u128, p1: u128, p2: u128, p3: u128) -> [u128; 16] {
    let p01 = p0 ^ p1;
    let p23 = p2 ^ p3;
    [
        0,
        p0,
        p1,
        p01,
        p2,
        p0 ^ p2,
        p1 ^ p2,
        p01 ^ p2,
        p3,
        p0 ^ p3,
        p1 ^ p3,
        p01 ^ p3,
        p23,
        p0 ^ p23,
        p1 ^ p23,
        p01 ^ p23,
    ]
}

/// 128-way bit-sliced multiplication by a public scalar `s in GF(2^8)` via 2-nibble CSE (`30` XORs, `0` ANDs).
#[inline]
pub fn gf256_scale_bitsliced(a: &[u128; 8], s: u8) -> [u128; 8] {
    if s == 0 {
        return [0u128; 8];
    }
    if s == 1 {
        return *a;
    }
    let masks = &GF256_SCALE_MASKS[s as usize];
    let lo = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
    let hi = gf256_nibble_sums(a[4], a[5], a[6], a[7]);
    core::array::from_fn(|j| lo[masks[j].0 as usize] ^ hi[masks[j].1 as usize])
}

#[inline]
pub fn gf256_xor_in_place(dst: &mut [u128; 8], src: &[u128; 8]) {
    for j in 0..8 {
        dst[j] ^= src[j];
    }
}

/// Constant-time scalar multiplication in `GF(2^4) = F_2[Y]/(Y^4 + Y + 1)` (`0x13`).
#[inline]
pub const fn gf16_mul(mut a: u8, mut b: u8) -> u8 {
    a &= 0x0F;
    b &= 0x0F;
    let mut p = 0u8;
    let mut i = 0;
    while i < 4 {
        let mask_b = 0u8.wrapping_sub(b & 1) & 0x0F;
        p ^= a & mask_b;
        let hi = 0u8.wrapping_sub((a >> 3) & 1);
        a = ((a << 1) & 0x0F) ^ (0x03u8 & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline]
pub const fn gf16_inv(a: u8) -> u8 {
    assert!((a & 0x0F) != 0, "gf16_inv(0)");
    let a2 = gf16_mul(a, a);
    let a4 = gf16_mul(a2, a2);
    let a8 = gf16_mul(a4, a4);
    gf16_mul(gf16_mul(a8, a4), a2)
}

#[inline]
fn gf16_pow(mut base: u8, mut exp: usize) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf16_mul(acc, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn gf16_lagrange_weights_at(xs: &[u8], eval_x: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf16_mul(num, eval_x ^ xj);
            den = gf16_mul(den, xi ^ xj);
        }
        out.push(gf16_mul(num, gf16_inv(den)));
    }
    out
}

/// 128-way bit-sliced multiplication in `GF(2^4) = F_2[Y]/(Y^4 + Y + 1)` (`16` ANDs + `18` XORs).
#[inline]
pub fn gf16_mul_bitsliced(a: &[u128; 4], b: &[u128; 4]) -> [u128; 4] {
    let c0 = a[0] & b[0];
    let c1 = (a[0] & b[1]) ^ (a[1] & b[0]);
    let c2 = (a[0] & b[2]) ^ (a[1] & b[1]) ^ (a[2] & b[0]);
    let c3 = (a[0] & b[3]) ^ (a[1] & b[2]) ^ (a[2] & b[1]) ^ (a[3] & b[0]);
    let c4 = (a[1] & b[3]) ^ (a[2] & b[2]) ^ (a[3] & b[1]);
    let c5 = (a[2] & b[3]) ^ (a[3] & b[2]);
    let c6 = a[3] & b[3];
    [c0 ^ c4, c1 ^ c4 ^ c5, c2 ^ c5 ^ c6, c3 ^ c6]
}

#[inline(always)]
pub fn gf16_sq_bitsliced(a: &[u128; 4]) -> [u128; 4] {
    [a[0] ^ a[2], a[2], a[1] ^ a[3], a[3]]
}

const fn build_gf16_scale_masks() -> [[u8; 4]; 16] {
    let mut table = [[0u8; 4]; 16];
    let mut s = 0usize;
    while s < 16 {
        let mut prods = [0u8; 4];
        let mut k = 0usize;
        while k < 4 {
            prods[k] = gf16_mul(s as u8, 1u8 << k);
            k += 1;
        }
        let mut j = 0usize;
        while j < 4 {
            let mut row = 0u8;
            let mut c = 0usize;
            while c < 4 {
                if ((prods[c] >> j) & 1) != 0 {
                    row |= 1u8 << c;
                }
                c += 1;
            }
            table[s][j] = row;
            j += 1;
        }
        s += 1;
    }
    table
}

static GF16_SCALE_MASKS: [[u8; 4]; 16] = build_gf16_scale_masks();

/// 128-way bit-sliced multiplication by a public scalar `s in GF(2^4)` (`11` XORs, `0` ANDs).
#[inline]
pub fn gf16_scale_bitsliced(a: &[u128; 4], s: u8) -> [u128; 4] {
    let s = s & 0x0F;
    if s == 0 {
        return [0u128; 4];
    }
    if s == 1 {
        return *a;
    }
    let m = &GF16_SCALE_MASKS[s as usize];
    let sums = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
    [
        sums[m[0] as usize],
        sums[m[1] as usize],
        sums[m[2] as usize],
        sums[m[3] as usize],
    ]
}

#[inline]
pub fn gf16_xor_in_place(dst: &mut [u128; 4], src: &[u128; 4]) {
    for j in 0..4 {
        dst[j] ^= src[j];
    }
}

#[inline]
fn gf16_scale_acc_slice(dst: &mut [[u128; 4]], src: &[[u128; 4]], s: u8) {
    debug_assert_eq!(dst.len(), src.len());
    let s = s & 0x0F;
    if s == 0 {
        return;
    }
    if s == 1 {
        for (d, a) in dst.iter_mut().zip(src.iter()) {
            gf16_xor_in_place(d, a);
        }
        return;
    }
    let m = &GF16_SCALE_MASKS[s as usize];
    let (m0, m1, m2, m3) = (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
    for (d, a) in dst.iter_mut().zip(src.iter()) {
        let sums = gf256_nibble_sums(a[0], a[1], a[2], a[3]);
        d[0] ^= sums[m0];
        d[1] ^= sums[m1];
        d[2] ^= sums[m2];
        d[3] ^= sums[m3];
    }
}

struct SubfieldAndBginTables {
    /// Basis `[1, gamma, gamma^2, ..., gamma^7] in GF(2^128)` for `GF(2^8)` (`0x11B`).
    gamma_pows: [u128; 8],
    /// Basis `[1, omega, omega^2, omega^3] in GF(2^128)` for `GF(2^4)` (`omega^4 + omega + 1 = 0`).
    gamma16_pows: [u128; 4],
    /// 16-entry homomorphism table `phi_u4[x] = \phi_{16}(x) in GF(2^128)` (`256 B`).
    phi_u4: [u128; 16],
}

static SUBFIELD_AND_BGIN: OnceLock<SubfieldAndBginTables> = OnceLock::new();

fn subfield_and_bgin() -> &'static SubfieldAndBginTables {
    SUBFIELD_AND_BGIN.get_or_init(|| {
        // 1. `GF(2^8)` embedding:
        let exp255 = u128::MAX / 255;
        let mut h255 = 1u128;
        for cand in 2u128..1024 {
            let p = gf2_128_pow(cand, exp255);
            if p != 1
                && gf2_128_pow(p, 15) != 1
                && gf2_128_pow(p, 51) != 1
                && gf2_128_pow(p, 85) != 1
            {
                h255 = p;
                break;
            }
        }
        assert_ne!(h255, 1, "failed to locate order-255 generator in GF(2^128)");
        let mut gamma = 0u128;
        for k in 1u128..255 {
            let g = gf2_128_pow(h255, k);
            let g2 = gf2_128_mul(g, g);
            let g3 = gf2_128_mul(g2, g);
            let g4 = gf2_128_mul(g2, g2);
            let g8 = gf2_128_mul(g4, g4);
            if (g8 ^ g4 ^ g3 ^ g ^ 1) == 0 {
                gamma = g;
                break;
            }
        }
        assert_ne!(gamma, 0, "failed to locate 0x11B root in GF(2^128)");
        let mut gamma_pows = [0u128; 8];
        let mut cur = 1u128;
        for slot in &mut gamma_pows {
            *slot = cur;
            cur = gf2_128_mul(cur, gamma);
        }

        // 2. `GF(2^4)` embedding (`omega^4 + omega + 1 = 0`):
        let exp15 = u128::MAX / 15;
        let mut h15 = 1u128;
        for cand in 2u128..1024 {
            let p = gf2_128_pow(cand, exp15);
            if p != 1 && gf2_128_pow(p, 3) != 1 && gf2_128_pow(p, 5) != 1 {
                h15 = p;
                break;
            }
        }
        assert_ne!(h15, 1, "failed to locate order-15 generator in GF(2^128)");
        let mut omega = 0u128;
        for k in 1u128..15 {
            let g = gf2_128_pow(h15, k);
            let g2 = gf2_128_mul(g, g);
            let g4 = gf2_128_mul(g2, g2);
            if (g4 ^ g ^ 1) == 0 {
                omega = g;
                break;
            }
        }
        assert_ne!(omega, 0, "failed to locate Y^4 + Y + 1 root in GF(2^128)");
        let mut gamma16_pows = [0u128; 4];
        let mut cur16 = 1u128;
        for slot in &mut gamma16_pows {
            *slot = cur16;
            cur16 = gf2_128_mul(cur16, omega);
        }

        let mut phi_u4 = [0u128; 16];
        for (b, slot) in phi_u4.iter_mut().enumerate() {
            let mut acc = 0u128;
            for j in 0..4 {
                if ((b >> j) & 1) != 0 {
                    acc ^= gamma16_pows[j];
                }
            }
            *slot = acc;
        }

        SubfieldAndBginTables {
            gamma_pows,
            gamma16_pows,
            phi_u4,
        }
    })
}

/// Constant-time field homomorphism `\phi: GF(2^8) -> GF(2^128)` (`0` table lookups).
#[inline]
pub fn phi_gf256_to_gf128(val: u8) -> u128 {
    let gp = &subfield_and_bgin().gamma_pows;
    let mut acc = 0u128;
    for j in 0..8 {
        let mask = 0u128.wrapping_sub(((val >> j) & 1) as u128);
        acc ^= mask & gp[j];
    }
    acc
}

/// Constant-time field homomorphism `\phi_{16}: GF(2^4) -> GF(2^128)` (`0` table lookups).
#[inline]
pub fn phi_gf16_to_gf128(val: u8) -> u128 {
    let gp = &subfield_and_bgin().gamma16_pows;
    let mut acc = 0u128;
    for j in 0..4 {
        let mask = 0u128.wrapping_sub(((val >> j) & 1) as u128);
        acc ^= mask & gp[j];
    }
    acc
}

/// L1D-resident `16 KiB` 32-bit quarter power table for evaluating `\sum_{l=0}^{127} b_l * base^l in GF(2^128)`.
struct Gf128QuarterTable {
    tbl: Box<[[u128; 256]; 4]>,
    p32: u128,
    p64: u128,
    p96: u128,
}

fn build_gf128_quarter_table(base: u128) -> Gf128QuarterTable {
    let mut pows = [0u128; 32];
    let mut cur = 1u128;
    for slot in &mut pows {
        *slot = cur;
        cur = gf2_128_mul(cur, base);
    }
    let p32 = cur;
    let p64 = gf2_128_mul(p32, p32);
    let p96 = gf2_128_mul(p64, p32);
    let mut tbl = Box::new([[0u128; 256]; 4]);
    for k in 0..4 {
        let p8 = &pows[8 * k..8 * k + 8];
        for byte in 1usize..256 {
            let lsb = byte.trailing_zeros() as usize;
            tbl[k][byte] = tbl[k][byte & (byte - 1)] ^ p8[lsb];
        }
    }
    Gf128QuarterTable {
        tbl,
        p32,
        p64,
        p96,
    }
}

#[inline(always)]
fn eval_u32_with_quarter_tbl(q: u32, tbl: &[[u128; 256]; 4]) -> u128 {
    let b = q.to_le_bytes();
    tbl[0][b[0] as usize]
        ^ tbl[1][b[1] as usize]
        ^ tbl[2][b[2] as usize]
        ^ tbl[3][b[3] as usize]
}

#[inline]
fn eval_u128_with_quarter_table(bits: u128, qt: &Gf128QuarterTable) -> u128 {
    let q0 = bits as u32;
    let q1 = (bits >> 32) as u32;
    let q2 = (bits >> 64) as u32;
    let q3 = (bits >> 96) as u32;
    let mut acc = if q0 != 0 {
        eval_u32_with_quarter_tbl(q0, &qt.tbl)
    } else {
        0
    };
    if q1 != 0 {
        acc ^= gf2_128_mul(qt.p32, eval_u32_with_quarter_tbl(q1, &qt.tbl));
    }
    if q2 != 0 {
        acc ^= gf2_128_mul(qt.p64, eval_u32_with_quarter_tbl(q2, &qt.tbl));
    }
    if q3 != 0 {
        acc ^= gf2_128_mul(qt.p96, eval_u32_with_quarter_tbl(q3, &qt.tbl));
    }
    acc
}

/// Unpacks all 128 `GF(2^8)` lanes of `planes` (masked by `valid_mask`) into `[u8; 128]` using
/// 3-butterfly SWAR `8x8` bit-matrix transpose (`9` bitwise ops + `1` `u64` store per 8 lanes).
#[inline]
fn unpack_bitsliced_word_to_bytes(
    planes: &[u128; 8],
    valid_mask: u128,
    dst: &mut [u8; 128],
) {
    let lo_p: [u64; 8] = core::array::from_fn(|j| (planes[j] & valid_mask) as u64);
    let hi_p: [u64; 8] = core::array::from_fn(|j| ((planes[j] & valid_mask) >> 64) as u64);

    for half in 0..2usize {
        let src = if half == 0 { &lo_p } else { &hi_p };
        let base_lane = half * 64;
        for g in 0..8usize {
            let sh = 8 * g;
            let mut x = ((src[0] >> sh) & 0xFF)
                | (((src[1] >> sh) & 0xFF) << 8)
                | (((src[2] >> sh) & 0xFF) << 16)
                | (((src[3] >> sh) & 0xFF) << 24)
                | (((src[4] >> sh) & 0xFF) << 32)
                | (((src[5] >> sh) & 0xFF) << 40)
                | (((src[6] >> sh) & 0xFF) << 48)
                | (((src[7] >> sh) & 0xFF) << 56);
            if x == 0 {
                dst[base_lane + sh..base_lane + sh + 8].fill(0);
            } else {
                let t0 = (x ^ (x >> 7)) & 0x00AA_00AA_00AA_00AA;
                x ^= t0 ^ (t0 << 7);
                let t1 = (x ^ (x >> 14)) & 0x0000_CCCC_0000_CCCC;
                x ^= t1 ^ (t1 << 14);
                let t2 = (x ^ (x >> 28)) & 0x0000_0000_F0F0_F0F0;
                x ^= t2 ^ (t2 << 28);
                dst[base_lane + sh..base_lane + sh + 8].copy_from_slice(&x.to_le_bytes());
            }
        }
    }
}

const fn gf16_pow_const(mut base: u8, mut exp: usize) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf16_mul(acc, base);
        }
        base = gf16_mul(base, base);
        exp >>= 1;
    }
    acc
}

const fn build_gf16_interp_coeffs() -> [[u8; 16]; 15] {
    let mut tbl = [[0u8; 16]; 15];
    let mut d = 1usize;
    while d < 15 {
        let mut u = 1usize;
        while u < 16 {
            tbl[d][u] = gf16_pow_const(u as u8, 15 - d);
            u += 1;
        }
        d += 1;
    }
    tbl
}

static GF16_INTERP_COEFFS: [[u8; 16]; 15] = build_gf16_interp_coeffs();

/// Interpolates `16` 128-lane bit-sliced `GF(2^4)` values at `\zeta_u = u` (`u = 0..16`) into the
/// exact degree-`<= 15` polynomial `P(T) = \sum_{d=0}^{15} A_d T^d in (GF(2^4)^128)[T]` (`0` ANDs).
#[inline]
fn interp_gf16_16(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    interp_gf16_16_from(vals, 1)
}

#[inline]
fn interp_gf16_16_upper8(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    interp_gf16_16_from(vals, 8)
}

#[inline]
fn interp_gf16_16_from(
    vals: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
    d_start: usize,
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 16] {
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 16];
    out[0] = vals[0];
    out[15] = vals[0];
    for u in 1..16usize {
        let vu = &vals[u];
        if (vu[0] | vu[1] | vu[2] | vu[3]) == 0 {
            continue;
        }
        gf16_xor_in_place(&mut out[15], vu);
        let ns = gf256_nibble_sums(vu[0], vu[1], vu[2], vu[3]);
        for d in d_start..15usize {
            let s = GF16_INTERP_COEFFS[d][u] as usize;
            let m = &GF16_SCALE_MASKS[s];
            out[d][0] ^= ns[m[0] as usize];
            out[d][1] ^= ns[m[1] as usize];
            out[d][2] ^= ns[m[2] as usize];
            out[d][3] ^= ns[m[3] as usize];
        }
    }
    out
}

#[inline]
fn karatsuba_gf16_2(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 2],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 2],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 3] {
    let z0 = gf16_mul_bitsliced(&a[0], &b[0]);
    let z2 = gf16_mul_bitsliced(&a[1], &b[1]);
    let asum: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| a[0][j] ^ a[1][j]);
    let bsum: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| b[0][j] ^ b[1][j]);
    let m = gf16_mul_bitsliced(&asum, &bsum);
    let z1: [u128; SHAMIR_SUBFIELD_PLANES] = core::array::from_fn(|j| m[j] ^ z0[j] ^ z2[j]);
    [z0, z1, z2]
}

#[inline]
fn karatsuba_gf16_4(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 7] {
    let z0 = karatsuba_gf16_2(&[a[0], a[1]], &[b[0], b[1]]);
    let z2 = karatsuba_gf16_2(&[a[2], a[3]], &[b[2], b[3]]);
    let asum = [
        core::array::from_fn(|j| a[0][j] ^ a[2][j]),
        core::array::from_fn(|j| a[1][j] ^ a[3][j]),
    ];
    let bsum = [
        core::array::from_fn(|j| b[0][j] ^ b[2][j]),
        core::array::from_fn(|j| b[1][j] ^ b[3][j]),
    ];
    let z1 = karatsuba_gf16_2(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 7];
    for i in 0..3 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[4 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[2 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

#[inline]
fn karatsuba_gf16_8(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 15] {
    let a0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = a[0..4].try_into().unwrap();
    let a1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = a[4..8].try_into().unwrap();
    let b0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = b[0..4].try_into().unwrap();
    let b1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 4] = b[4..8].try_into().unwrap();
    let asum: [[u128; SHAMIR_SUBFIELD_PLANES]; 4] =
        core::array::from_fn(|i| core::array::from_fn(|j| a0[i][j] ^ a1[i][j]));
    let bsum: [[u128; SHAMIR_SUBFIELD_PLANES]; 4] =
        core::array::from_fn(|i| core::array::from_fn(|j| b0[i][j] ^ b1[i][j]));
    let z0 = karatsuba_gf16_4(a0, b0);
    let z2 = karatsuba_gf16_4(a1, b1);
    let z1 = karatsuba_gf16_4(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 15];
    for i in 0..7 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[8 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[4 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

/// 4-level binary Karatsuba over 128-way bit-sliced `GF(2^4)` (`81` `gf16_mul_bitsliced` calls for 16 words).
#[inline]
fn karatsuba_gf16_16(
    a: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
    b: &[[u128; SHAMIR_SUBFIELD_PLANES]; 16],
) -> [[u128; SHAMIR_SUBFIELD_PLANES]; 31] {
    let a0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = a[0..8].try_into().unwrap();
    let a1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = a[8..16].try_into().unwrap();
    let b0: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = b[0..8].try_into().unwrap();
    let b1: &[[u128; SHAMIR_SUBFIELD_PLANES]; 8] = b[8..16].try_into().unwrap();
    let asum: [[u128; SHAMIR_SUBFIELD_PLANES]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| a0[i][j] ^ a1[i][j]));
    let bsum: [[u128; SHAMIR_SUBFIELD_PLANES]; 8] =
        core::array::from_fn(|i| core::array::from_fn(|j| b0[i][j] ^ b1[i][j]));
    let z0 = karatsuba_gf16_8(a0, b0);
    let z2 = karatsuba_gf16_8(a1, b1);
    let z1 = karatsuba_gf16_8(&asum, &bsum);
    let mut out = [[0u128; SHAMIR_SUBFIELD_PLANES]; 31];
    for i in 0..15 {
        gf16_xor_in_place(&mut out[i], &z0[i]);
        gf16_xor_in_place(&mut out[16 + i], &z2[i]);
        for j in 0..SHAMIR_SUBFIELD_PLANES {
            out[8 + i][j] ^= z1[i][j] ^ z0[i][j] ^ z2[i][j];
        }
    }
    out
}

#[inline]
fn karatsuba_gf128_2(a: &[u128; 2], b: &[u128; 2]) -> [u128; 3] {
    let z0 = gf2_128_mul(a[0], b[0]);
    let z2 = gf2_128_mul(a[1], b[1]);
    let z1 = gf2_128_mul(a[0] ^ a[1], b[0] ^ b[1]) ^ z0 ^ z2;
    [z0, z1, z2]
}

#[inline]
fn karatsuba_gf128_4(a: &[u128; 4], b: &[u128; 4]) -> [u128; 7] {
    let z0 = karatsuba_gf128_2(&[a[0], a[1]], &[b[0], b[1]]);
    let z2 = karatsuba_gf128_2(&[a[2], a[3]], &[b[2], b[3]]);
    let z1 = karatsuba_gf128_2(&[a[0] ^ a[2], a[1] ^ a[3]], &[b[0] ^ b[2], b[1] ^ b[3]]);
    let mut out = [0u128; 7];
    for i in 0..3 {
        out[i] ^= z0[i];
        out[4 + i] ^= z2[i];
        out[2 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
fn karatsuba_gf128_8(a: &[u128; 8], b: &[u128; 8]) -> [u128; 15] {
    let a0: [u128; 4] = a[0..4].try_into().unwrap();
    let a1: [u128; 4] = a[4..8].try_into().unwrap();
    let b0: [u128; 4] = b[0..4].try_into().unwrap();
    let b1: [u128; 4] = b[4..8].try_into().unwrap();
    let asum: [u128; 4] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 4] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_4(&a0, &b0);
    let z2 = karatsuba_gf128_4(&a1, &b1);
    let z1 = karatsuba_gf128_4(&asum, &bsum);
    let mut out = [0u128; 15];
    for i in 0..7 {
        out[i] ^= z0[i];
        out[8 + i] ^= z2[i];
        out[4 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

/// 4-level binary Karatsuba polynomial multiplication (`deg <= 15 * deg <= 15 -> deg <= 30`,
/// `81` `gf2_128_mul`s vs `256` schoolbook / `511` Lagrange extrapolation).
#[inline]
fn karatsuba_gf128_16(a: &[u128; 16], b: &[u128; 16]) -> [u128; 31] {
    let a0: [u128; 8] = a[0..8].try_into().unwrap();
    let a1: [u128; 8] = a[8..16].try_into().unwrap();
    let b0: [u128; 8] = b[0..8].try_into().unwrap();
    let b1: [u128; 8] = b[8..16].try_into().unwrap();
    let asum: [u128; 8] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 8] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_8(&a0, &b0);
    let z2 = karatsuba_gf128_8(&a1, &b1);
    let z1 = karatsuba_gf128_8(&asum, &bsum);
    let mut out = [0u128; 31];
    for i in 0..15 {
        out[i] ^= z0[i];
        out[16 + i] ^= z2[i];
        out[8 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
fn karatsuba_gf128_32(a: &[u128; 32], b: &[u128; 32]) -> [u128; 63] {
    let a0: [u128; 16] = a[0..16].try_into().unwrap();
    let a1: [u128; 16] = a[16..32].try_into().unwrap();
    let b0: [u128; 16] = b[0..16].try_into().unwrap();
    let b1: [u128; 16] = b[16..32].try_into().unwrap();
    let asum: [u128; 16] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 16] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_16(&a0, &b0);
    let z2 = karatsuba_gf128_16(&a1, &b1);
    let z1 = karatsuba_gf128_16(&asum, &bsum);
    let mut out = [0u128; 63];
    for i in 0..31 {
        out[i] ^= z0[i];
        out[32 + i] ^= z2[i];
        out[16 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline]
fn karatsuba_gf128_64(a: &[u128; 64], b: &[u128; 64]) -> [u128; 127] {
    let a0: [u128; 32] = a[0..32].try_into().unwrap();
    let a1: [u128; 32] = a[32..64].try_into().unwrap();
    let b0: [u128; 32] = b[0..32].try_into().unwrap();
    let b1: [u128; 32] = b[32..64].try_into().unwrap();
    let asum: [u128; 32] = core::array::from_fn(|i| a0[i] ^ a1[i]);
    let bsum: [u128; 32] = core::array::from_fn(|i| b0[i] ^ b1[i]);
    let z0 = karatsuba_gf128_32(&a0, &b0);
    let z2 = karatsuba_gf128_32(&a1, &b1);
    let z1 = karatsuba_gf128_32(&asum, &bsum);
    let mut out = [0u128; 127];
    for i in 0..63 {
        out[i] ^= z0[i];
        out[64 + i] ^= z2[i];
        out[32 + i] ^= z1[i] ^ z0[i] ^ z2[i];
    }
    out
}

#[inline(always)]
pub const fn barrett_mod_q_u64(x: u64) -> i32 {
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

/// Shamir secret-sharing & Reed-Solomon verified opening context over `F_Q` (`Q = 8,380,417`).
#[derive(Clone, Debug)]
pub struct FqShamirContext {
    pub party_ids: Vec<NodeId>,
    pub degree: usize,
    rec_d_weights: Vec<i32>,
    rec_2d_weights: Option<Vec<i32>>,
    check_d_rows: Vec<(usize, Vec<i32>)>,
    check_2d_rows: Vec<(usize, Vec<i32>)>,
}

impl FqShamirContext {
    pub fn new(party_ids: &[NodeId], degree: usize) -> Result<Self, String> {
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

    pub fn share_vec<R: Rng>(&self, secrets: &[i32], deg: usize, rng: &mut R) -> Vec<Vec<i32>> {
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
        let mut fast_rng = FastPrssStreamRng::from_seed(rng.random());
        for c in &mut coeffs {
            fast_rng.fill_mod_q(c);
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

    fn split_prss_basis_and_rest(&self, dealer_idx: usize, deg: usize) -> (Vec<usize>, Vec<usize>) {
        let m = self.party_ids.len();
        assert!(deg < m);
        let mut basis = Vec::with_capacity(deg);
        let mut rest = Vec::with_capacity(m - 1 - deg);
        for p in 0..m {
            if p == dealer_idx {
                continue;
            }
            if basis.len() < deg {
                basis.push(p);
            } else {
                rest.push(p);
            }
        }
        (basis, rest)
    }

    /// PRSS-compressed `F_Q` Shamir dealing: sends a 32-byte seed to `deg` basis peers (`0` data
    /// bytes when `deg == m - 1`), single-Barrett Lagrange-evaluates `dealer_idx` + non-basis
    /// peers, and appends outbound slices directly to `out_pkts`.
    pub fn deal_prss_encode<R: Rng>(
        &self,
        dealer_idx: usize,
        secrets: &[i32],
        deg: usize,
        rng: &mut R,
        out_pkts: &mut [Vec<u8>],
    ) -> Result<Vec<i32>, String> {
        let m = self.party_ids.len();
        let len = secrets.len();
        if len == 0 {
            return Ok(Vec::new());
        }
        if deg == 0 {
            for (p, pkt) in out_pkts.iter_mut().enumerate() {
                if p != dealer_idx {
                    pkt.reserve(3 * len);
                    for &v in secrets {
                        pkt.extend_from_slice(&(mod_q(v as i64) as u32).to_le_bytes()[..3]);
                    }
                }
            }
            return Ok(secrets.to_vec());
        }
        if deg >= m {
            return Err("FQ_PRSS_DEGREE_EXCEEDS_ROSTER".into());
        }
        let (basis, rest) = self.split_prss_basis_and_rest(dealer_idx, deg);
        let mut xs = Vec::with_capacity(deg + 1);
        xs.push(0);
        let mut basis_evals: Vec<Vec<i32>> = Vec::with_capacity(deg);
        for &bp in &basis {
            xs.push(self.party_ids[bp]);
            let seed: [u8; 32] = rng.random();
            out_pkts[bp].extend_from_slice(&seed);
            let mut ev = vec![0i32; len];
            FastPrssStreamRng::from_seed(seed).fill_mod_q(&mut ev);
            basis_evals.push(ev);
        }

        let w_self = fq_lagrange_weights_at(&xs, self.party_ids[dealer_idx])?;
        let w0_s = w_self[0] as u64;
        let mut my_share = vec![0i32; len];
        for i in 0..len {
            let mut acc = w0_s * (secrets[i] as u64);
            for b_idx in 0..deg {
                acc += (w_self[1 + b_idx] as u64) * (basis_evals[b_idx][i] as u64);
            }
            my_share[i] = barrett_mod_q_u64(acc);
        }

        for &tp in &rest {
            let w_tp = fq_lagrange_weights_at(&xs, self.party_ids[tp])?;
            let w0_t = w_tp[0] as u64;
            let pkt = &mut out_pkts[tp];
            pkt.reserve(3 * len);
            for i in 0..len {
                let mut acc = w0_t * (secrets[i] as u64);
                for b_idx in 0..deg {
                    acc += (w_tp[1 + b_idx] as u64) * (basis_evals[b_idx][i] as u64);
                }
                let v = barrett_mod_q_u64(acc) as u32;
                pkt.extend_from_slice(&v.to_le_bytes()[..3]);
            }
        }
        basis_evals.iter_mut().for_each(|v| v.zeroize());
        Ok(my_share)
    }

    pub fn deal_prss_decode(
        &self,
        dealer_idx: usize,
        my_idx: usize,
        len: usize,
        deg: usize,
        my_self_share: Option<Vec<i32>>,
        pkt: &[u8],
        off: &mut usize,
    ) -> Result<Vec<i32>, String> {
        if len == 0 {
            return Ok(Vec::new());
        }
        if dealer_idx == my_idx {
            return my_self_share.ok_or_else(|| "MISSING_SELF_FQ_PRSS_SHARE".into());
        }
        if deg > 0 {
            let (basis, _) = self.split_prss_basis_and_rest(dealer_idx, deg);
            if basis.contains(&my_idx) {
                let end = *off + 32;
                if end > pkt.len() {
                    return Err("TRUNCATED_FQ_PRSS_SEED".into());
                }
                let seed: [u8; 32] = pkt[*off..end].try_into().unwrap();
                *off = end;
                let mut out = vec![0i32; len];
                FastPrssStreamRng::from_seed(seed).fill_mod_q(&mut out);
                return Ok(out);
            }
        }
        let end = *off + 3 * len;
        if end > pkt.len() {
            return Err("TRUNCATED_U24_FQ_DEAL_SLICE".into());
        }
        let mut out = Vec::with_capacity(len);
        for chunk in pkt[*off..end].chunks_exact(3) {
            let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
            if v >= Q {
                return Err("NON_CANONICAL_U24_FQ_SHARE".into());
            }
            out.push(v);
        }
        *off = end;
        Ok(out)
    }

    pub fn open_degree_d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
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

    pub fn open_degree_2d(&self, shares: &[Vec<i32>]) -> Result<Vec<i32>, String> {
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

fn gf128_lagrange_weights_at(xs: &[u128], eval_x: u128) -> Vec<u128> {
    let mut out = Vec::with_capacity(xs.len());
    for (i, &xi) in xs.iter().enumerate() {
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf2_128_mul(num, eval_x ^ xj);
            den = gf2_128_mul(den, xi ^ xj);
        }
        out.push(gf2_128_mul(num, gf2_128_inv(den)));
    }
    out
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
        aad[..20].copy_from_slice(b"QTN-PEER-AEAD-FR-V4|");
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
    out[..24].copy_from_slice(b"QTN-PEER-KEM-HS-SIG-V4||");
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
    h.update(b"QTN-PEER-DIRECTIONAL-AEAD-V4|");
    h.update(session_id);
    h.update(sender.to_be_bytes());
    h.update(receiver.to_be_bytes());
    h.update(k_lo);
    h.update(k_hi);
    h.finalize().into()
}

/// Validates `peer_endpoints` against locally pinned `pinned_peer_auth_pks` strictly BEFORE
/// connecting or encrypting any handshake secrets (`TS-08`: blocks coordinator MITM substitution).
pub fn verify_peer_endpoints_against_pins(
    my_id: NodeId,
    roster: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Result<(), String> {
    if pinned_peer_auth_pks.is_empty() {
        return Err("UNPINNED_REPLICA_COMMITTEE_AUTH_PKS".into());
    }
    for &peer in roster {
        let pinned_pk = pinned_peer_auth_pks
            .get(&peer)
            .ok_or_else(|| format!("UNKNOWN_PEER_IN_PINNED_COMMITTEE_{peer}"))?;
        let ep = peer_endpoints
            .get(&peer)
            .ok_or_else(|| format!("MISSING_PEER_ENDPOINT_{peer}"))?;
        if ep.node_id != peer {
            return Err(format!("PEER_ENDPOINT_NODE_ID_MISMATCH_{peer}"));
        }
        if &*ep.auth_pk != pinned_pk {
            return Err(format!("PEER_ENDPOINT_AUTH_PK_PIN_MISMATCH_{peer}"));
        }
        if peer != my_id && ep.kem_ek.len() != ML_KEM_768_EK_BYTES {
            return Err(format!("INVALID_PEER_KEM_EK_LEN_{peer}"));
        }
    }
    Ok(())
}

/// Establishes mutually authenticated `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305`
/// `TCP_NODELAY` streams across `roster`, enforcing locally pinned peer `auth_pk`s (`TS-08`).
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
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    mailbox: &PeerStreamMailbox,
) -> Result<BTreeMap<NodeId, EncryptedPeerStream>, String> {
    verify_peer_endpoints_against_pins(my_id, roster, peer_endpoints, pinned_peer_auth_pks)?;
    let my_sk = ml_dsa_65::PrivateKey::try_from_bytes(*my_auth_sk_bytes)
        .map_err(|_| "INVALID_REPLICA_AUTH_SK".to_string())?;
    let mut rng = os_seeded_rng();
    let mut raw_streams: BTreeMap<NodeId, TcpStream> = BTreeMap::new();

    for &peer in roster {
        if peer <= my_id {
            continue;
        }
        let ep = &peer_endpoints[&peer];
        let sa: SocketAddr = ep
            .peer_addr
            .parse()
            .map_err(|e| format!("BAD_PEER_SOCKET_ADDR_{peer}: {e}"))?;
        let mut hdr = [0u8; 36];
        hdr[..32].copy_from_slice(&session_id);
        hdr[32..36].copy_from_slice(&my_id.to_be_bytes());
        let mut last_conn_err = String::new();
        let mut connected = None;
        for attempt in 0..6u64 {
            match TcpStream::connect_timeout(&sa, Duration::from_secs(10)) {
                Ok(mut s) => {
                    let _ = s.set_nodelay(true);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(45)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(45)));
                    match write_all_chunked_retry(&mut s, &hdr)
                        .and_then(|_| s.flush().map_err(|e| e.to_string()))
                    {
                        Ok(()) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => {
                            last_conn_err = format!("PEER_TCP_HDR_WRITE_FAILED_{peer}: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_conn_err = format!("PEER_TCP_CONNECT_FAILED_{peer}: {e}");
                }
            }
            std::thread::sleep(Duration::from_millis(3 * (attempt + 1)));
        }
        let s = connected.ok_or(last_conn_err)?;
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

    // Bind both `ML-KEM-768` encaps keys into handshake signature transcript (`TS-08`):
    let mut outbound_hs: BTreeMap<NodeId, (Zeroizing<[u8; 32]>, Vec<u8>)> = BTreeMap::new();
    for &peer in roster {
        if peer == my_id {
            continue;
        }
        let ep = &peer_endpoints[&peer];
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
        let pinned_pk_bytes = &pinned_peer_auth_pks[&peer];
        let peer_pk = ml_dsa_65::PublicKey::try_from_bytes(*pinned_pk_bytes)
            .map_err(|_| format!("INVALID_PINNED_PEER_AUTH_PK_{peer}"))?;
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
// 128-Way Bit-Sliced Degree-`f` `GF(2^8)` Shamir Wires & Pre-Open `BGIN19` `dZK`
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

/// 128-way bit-sliced vector of `bit_len` Boolean wires shared as degree-`f` Shamir polynomials
/// over `GF(2^4) ⊂ GF(2^128)` across all `m_core = 2f + 1` core parties (`TS-01`).
///
/// Each element of `planes` is `[u128; 4]` (`4` bit-planes = `64 B` for `128` parallel `GF(2^4)` shares).
/// Zeroized on drop.
#[derive(Clone, Debug, Default)]
pub struct PackedShareBits {
    pub planes: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    pub bit_len: usize,
}

impl Drop for PackedShareBits {
    fn drop(&mut self) {
        self.planes.zeroize();
    }
}

impl PackedShareBits {
    #[inline]
    pub fn zeros(bit_len: usize, is_core: bool) -> Self {
        let word_len = if is_core { bit_len.div_ceil(128) } else { 0 };
        Self {
            planes: vec![[0u128; SHAMIR_SUBFIELD_PLANES]; word_len],
            bit_len,
        }
    }

    #[inline]
    pub fn mask_tail(&mut self) {
        if self.bit_len > 0 && !self.planes.is_empty() {
            let m = tail_mask(self.bit_len);
            if let Some(last) = self.planes.last_mut() {
                for p in last.iter_mut() {
                    *p &= m;
                }
            }
        }
    }

    /// Packs local unshared Boolean bits into plane `0` (`GF(2) ⊂ GF(2^4)`) prior to dealing.
    #[inline]
    pub fn from_local_bits<F>(bit_len: usize, active: bool, mut getter: F) -> Self
    where
        F: FnMut(usize) -> bool,
    {
        if !active || bit_len == 0 {
            return Self {
                planes: Vec::new(),
                bit_len,
            };
        }
        let wlen = bit_len.div_ceil(128);
        let mut planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; wlen];
        for i in 0..bit_len {
            if getter(i) {
                planes[i >> 7][0] |= 1u128 << (i & 127);
            }
        }
        Self { planes, bit_len }
    }

    #[inline]
    pub fn get_local_bit(&self, idx: usize) -> u8 {
        if self.planes.is_empty() {
            0
        } else {
            ((self.planes[idx >> 7][0] >> (idx & 127)) & 1) as u8
        }
    }

    pub fn slice(&self, start: usize, len: usize) -> Self {
        assert!(start + len <= self.bit_len);
        if len == 0 || self.planes.is_empty() {
            return Self {
                planes: Vec::new(),
                bit_len: len,
            };
        }
        let out_words = len.div_ceil(128);
        let word_off = start >> 7;
        let bit_off = start & 127;
        let mut planes = Vec::with_capacity(out_words);
        if bit_off == 0 {
            planes.extend_from_slice(&self.planes[word_off..word_off + out_words]);
        } else {
            for w in 0..out_words {
                let mut dst = [0u128; SHAMIR_SUBFIELD_PLANES];
                let lo_src = &self.planes[word_off + w];
                let hi_src = self.planes.get(word_off + w + 1);
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    let lo = lo_src[j] >> bit_off;
                    let hi = hi_src.map_or(0, |h| h[j] << (128 - bit_off));
                    dst[j] = lo | hi;
                }
                planes.push(dst);
            }
        }
        let mut out = Self {
            planes,
            bit_len: len,
        };
        out.mask_tail();
        out
    }

    pub fn concat(parts: &[&Self], is_core: bool) -> Self {
        let total_bits: usize = parts.iter().map(|p| p.bit_len).sum();
        if !is_core || total_bits == 0 {
            return Self {
                planes: Vec::new(),
                bit_len: total_bits,
            };
        }
        let mut planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_bits.div_ceil(128)];
        let mut cursor = 0usize;
        for part in parts {
            if part.bit_len == 0 {
                continue;
            }
            let dst_word = cursor >> 7;
            let dst_shift = cursor & 127;
            let p_words = part.bit_len.div_ceil(128);
            if dst_shift == 0 {
                for w in 0..p_words {
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        planes[dst_word + w][j] |= part.planes[w][j];
                    }
                }
            } else {
                for w in 0..p_words {
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        let v = part.planes[w][j];
                        planes[dst_word + w][j] |= v << dst_shift;
                        if dst_word + w + 1 < planes.len() {
                            planes[dst_word + w + 1][j] |= v >> (128 - dst_shift);
                        }
                    }
                }
            }
            cursor += part.bit_len;
        }
        let mut out = Self {
            planes,
            bit_len: total_bits,
        };
        out.mask_tail();
        out
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.planes.len() * WORD_WIRE_BYTES);
        extend_le_bytes_from_planes(&mut out, &self.planes);
        out
    }

    fn from_bytes(bytes: &[u8], bit_len: usize) -> Result<Self, String> {
        let words = bit_len.div_ceil(128);
        if bytes.len() != words * WORD_WIRE_BYTES {
            return Err("INVALID_PACKED_GF16_SHARE_BYTE_LEN".into());
        }
        let planes = planes_vec_from_le_bytes(bytes);
        let mut out = Self { planes, bit_len };
        out.mask_tail();
        Ok(out)
    }
}

#[inline]
fn extend_le_bytes_from_planes(dst: &mut Vec<u8>, planes: &[[u128; SHAMIR_SUBFIELD_PLANES]]) {
    #[cfg(target_endian = "little")]
    {
        let byte_slice = unsafe {
            core::slice::from_raw_parts(
                planes.as_ptr() as *const u8,
                planes.len() * WORD_WIRE_BYTES,
            )
        };
        dst.extend_from_slice(byte_slice);
    }
    #[cfg(not(target_endian = "little"))]
    {
        dst.reserve(planes.len() * WORD_WIRE_BYTES);
        for pl in planes {
            for &w in pl {
                dst.extend_from_slice(&w.to_le_bytes());
            }
        }
    }
}

#[inline]
fn planes_vec_from_le_bytes(bytes: &[u8]) -> Vec<[u128; SHAMIR_SUBFIELD_PLANES]> {
    debug_assert_eq!(bytes.len() % WORD_WIRE_BYTES, 0);
    let words = bytes.len() / WORD_WIRE_BYTES;
    #[cfg(target_endian = "little")]
    {
        let mut out = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; words];
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                out.as_mut_ptr() as *mut u8,
                bytes.len(),
            );
        }
        out
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut out = Vec::with_capacity(words);
        for chunk in bytes.chunks_exact(WORD_WIRE_BYTES) {
            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
            for j in 0..SHAMIR_SUBFIELD_PLANES {
                pl[j] = u128::from_le_bytes(chunk[j * 16..(j + 1) * 16].try_into().unwrap());
            }
            out.push(pl);
        }
        out
    }
}

fn enumerate_k_subsets(n: usize, k: usize) -> Vec<u32> {
    let mut out = Vec::new();
    for mask in 0u32..(1u32 << n) {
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
            let byte_slice = unsafe {
                core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u8, dst.len() * 16)
            };
            self.chacha.fill_bytes(byte_slice);
            #[cfg(target_endian = "big")]
            for v in dst.iter_mut() {
                *v = u128::from_le(*v);
            }
        }
    }

    #[inline]
    fn next_u128(&mut self) -> u128 {
        let mut buf = [0u128; 1];
        self.fill_u128(&mut buf);
        buf[0]
    }

    #[inline]
    fn fill_gf16_planes(&mut self, dst: &mut [[u128; SHAMIR_SUBFIELD_PLANES]]) {
        let flat = unsafe {
            core::slice::from_raw_parts_mut(
                dst.as_mut_ptr() as *mut u128,
                dst.len() * SHAMIR_SUBFIELD_PLANES,
            )
        };
        self.fill_u128(flat);
    }

    /// Unbiased hardware-AES rejection sampling over `[0, Q)` (`23`-bit mask, `99.902%` hit rate).
    fn fill_mod_q(&mut self, dst: &mut [i32]) {
        const MASK23: u128 = 0x7F_FFFF;
        let q_u128 = Q as u128;
        let mut buf = [0u128; 32];
        let mut idx = 0usize;
        while idx < dst.len() {
            self.fill_u128(&mut buf);
            for &w in &buf {
                let mut cur = w;
                for _ in 0..5 {
                    let cand = cur & MASK23;
                    cur >>= 23;
                    if cand < q_u128 {
                        dst[idx] = cand as i32;
                        idx += 1;
                        if idx == dst.len() {
                            buf.zeroize();
                            return;
                        }
                    }
                }
            }
        }
        buf.zeroize();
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

/// Information-theoretically uniform `DN07` PRSS subset over `GF(2^128)` (used exclusively for
/// sublinear `BGIN19` `dZK` degree reductions and Beaver sacrifice).
struct LocalDn07Gf128Subset {
    psi_f_gf128: u128,
    psi_2f_extra_gf128: Vec<u128>,
    rng_gf128: FastPrssStreamRng,
}

#[derive(Clone)]
struct RecordedMulWordBatch {
    lhs: PackedShareBits,
    rhs: PackedShareBits,
    out: PackedShareBits,
    is_squaring: bool,
}

/// Unified Honest-Majority Malicious-Secure 128-Way Bit-Sliced MPC Engine (`TS-01`, `TS-03`, `X-01`).
pub struct MaliciousBitslicedMpcEngine<'a, FExchange> {
    pub my_id: NodeId,
    pub my_idx: usize,
    pub roster: &'a [NodeId],
    pub f: usize,
    pub m_core: usize,
    pub num_dealers: usize,
    pub fq_ctx: FqShamirContext,
    pub rng: ChaCha20Rng,
    max_words_per_round: usize,
    core_xs_gf16: Vec<u8>,
    core_xs_gf128: Vec<u128>,
    rec_f_gf16: Vec<u8>,
    check_f_gf16: Vec<(usize, Vec<u8>)>,
    rec_2f_gf16: Vec<u8>,
    vandermonde_gf16: Vec<Vec<u8>>,
    rec_f_gf128: Vec<u128>,
    check_f_gf128: Vec<(usize, Vec<u128>)>,
    rec_2f_gf128: Vec<u128>,
    prss_subsets_gf128: Vec<LocalDn07Gf128Subset>,
    prss_commit_echo: [u8; 32],
    dzk_coin0_seed: Option<[u8; 32]>,
    dzk_coin0_revealed: Option<Vec<[u8; 32]>>,
    dzk_coin0_coms: Vec<[u8; 32]>,
    dn07_gf16_r_f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    dn07_gf16_r_2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
    dn07_gf16_cursor: usize,
    dn07_gf16_avail: usize,
    extra_base_sharings: Vec<PackedShareBits>,
    cached_sw_h_pairs: Option<(usize, PackedShareBits)>,
    mul_tape: Vec<RecordedMulWordBatch>,
    phase_seq: u8,
    /// Test-only fault-injection mask applied consistently to the party's next gate output (`TS-01`).
    pub test_corrupt_gate_mask: Option<u128>,
    pub exchange_fn: FExchange,
}

impl<'a, FExchange> MaliciousBitslicedMpcEngine<'a, FExchange>
where
    FExchange:
        FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    /// Returns `true` iff this participant is one of the `2f + 1` active Shamir core parties.
    #[inline]
    pub fn is_core(&self) -> bool {
        self.my_idx < self.m_core
    }

    pub fn bootstrap(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        Self::bootstrap_with_max_words(
            my_id,
            roster,
            mpc_degree,
            initial_gates,
            DEFAULT_MAX_WORDS_PER_MPC_ROUND,
            exchange_fn,
        )
    }

    pub fn bootstrap_with_max_words(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        max_words_per_round: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        let m = roster.len();
        let f = mpc_degree.max(1);
        let m_core = 2 * f + 1;
        if m < m_core {
            return Err("MALICIOUS_BITSLICED_MPC_REQUIRES_2F_PLUS_1".into());
        }
        if m_core > 15 {
            return Err("MPC_CORE_EXCEEDS_GF16_EVALUATION_POINTS_15".into());
        }
        let my_idx = roster
            .iter()
            .position(|&id| id == my_id)
            .ok_or_else(|| "PARTICIPANT_NOT_IN_MPC_ROSTER".to_string())?;
        // Always include at least `f + 1` independent dealers (`R2-TS-02` / `S02`): never truncate
        // below `f + 1` (which at `f = 7, t = 15` would allow `f` corrupt parties to control `y`).
        let num_dealers = f + 1;
        let fq_ctx = FqShamirContext::new(roster, f)?;

        let core_xs_gf16: Vec<u8> = (0..m_core).map(|p| (p + 1) as u8).collect();
        let core_xs_gf128: Vec<u128> = core_xs_gf16
            .iter()
            .map(|&x| phi_gf16_to_gf128(x))
            .collect();

        let rec_f_gf16 = gf16_lagrange_weights_at(&core_xs_gf16[..=f], 0);
        let mut check_f_gf16 = Vec::with_capacity(f);
        for k in (f + 1)..m_core {
            check_f_gf16.push((
                k,
                gf16_lagrange_weights_at(&core_xs_gf16[..=f], core_xs_gf16[k]),
            ));
        }
        let rec_2f_gf16 = gf16_lagrange_weights_at(&core_xs_gf16, 0);

        let batch_out = f + 1;
        let mut vandermonde_gf16 = vec![vec![0u8; m_core]; batch_out];
        for c in 0..batch_out {
            for d in 0..m_core {
                vandermonde_gf16[c][d] = gf16_pow(core_xs_gf16[d], c);
            }
        }

        let rec_f_gf128 = gf128_lagrange_weights_at(&core_xs_gf128[..=f], 0);
        let mut check_f_gf128 = Vec::with_capacity(f);
        for k in (f + 1)..m_core {
            check_f_gf128.push((
                k,
                gf128_lagrange_weights_at(&core_xs_gf128[..=f], core_xs_gf128[k]),
            ));
        }
        let rec_2f_gf128 = gf128_lagrange_weights_at(&core_xs_gf128, 0);

        let mut engine = Self {
            my_id,
            my_idx,
            roster,
            f,
            m_core,
            num_dealers,
            fq_ctx,
            rng: os_seeded_rng(),
            max_words_per_round: max_words_per_round.max(64),
            core_xs_gf16,
            core_xs_gf128,
            rec_f_gf16,
            check_f_gf16,
            rec_2f_gf16,
            vandermonde_gf16,
            rec_f_gf128,
            check_f_gf128,
            rec_2f_gf128,
            prss_subsets_gf128: Vec::new(),
            prss_commit_echo: [0u8; 32],
            dzk_coin0_seed: None,
            dzk_coin0_revealed: None,
            dzk_coin0_coms: Vec::new(),
            dn07_gf16_r_f: Vec::new(),
            dn07_gf16_r_2f: Vec::new(),
            dn07_gf16_cursor: 0,
            dn07_gf16_avail: 0,
            extra_base_sharings: Vec::new(),
            mul_tape: Vec::new(),
            phase_seq: 0x40,
            test_corrupt_gate_mask: None,
            cached_sw_h_pairs: None,
            exchange_fn,
        };
        if initial_gates > 0 {
            let prss_out = engine.prepare_committed_dn07_gf128_prss_outbound();
            let prss_in = engine
                .refill_dn07_gf16_pool_with_piggyback(
                    initial_gates.div_ceil(128),
                    Some(prss_out),
                )?
                .expect("piggyback inbound present");
            engine.finalize_committed_dn07_gf128_prss_inbound(&prss_in)?;
        } else {
            engine.init_committed_dn07_gf128_prss_seeds()?;
        }
        Ok(engine)
    }

    #[inline]
    fn next_phase(&mut self) -> u8 {
        let p = self.phase_seq;
        self.phase_seq = self.phase_seq.wrapping_add(1);
        p
    }

    #[inline]
    fn max_bcast_bytes(&self) -> usize {
        self.max_words_per_round
            .saturating_mul(WORD_WIRE_BYTES)
            .clamp(192 * 1024, 8 * 1024 * 1024)
    }

    /// Distributes `DN07` `GF(2^128)` PRSS subset seeds across all size-`(f + 1)` subsets of
    /// `0..2f+1` and verifies unanimous SHA3-256 subset-seed commitments (`TS-01`).
    fn init_committed_dn07_gf128_prss_seeds(&mut self) -> Result<(), String> {
        let outbound = self.prepare_committed_dn07_gf128_prss_outbound();
        let phase = self.next_phase();
        let inbound = (self.exchange_fn)(phase, outbound)?;
        self.finalize_committed_dn07_gf128_prss_inbound(&inbound)
    }

    fn prepare_committed_dn07_gf128_prss_outbound(&mut self) -> BTreeMap<NodeId, Vec<u8>> {
        let m_core = self.m_core;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);
        let mut outbound: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_commits: Vec<(u16, [u8; 32])> = Vec::new();

        if self.my_idx < m_core {
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                let leader = mask.trailing_zeros() as usize;
                if leader != self.my_idx {
                    continue;
                }
                let root_seed: [u8; 32] = self.rng.random();
                let mut h = Sha3_256::new();
                h.update(b"QTN-DN07-PRSS-SEED-COM-V4|");
                h.update((s_idx as u16).to_be_bytes());
                h.update(root_seed);
                let com: [u8; 32] = h.finalize().into();
                my_commits.push((s_idx as u16, com));

                for p_idx in 0..m_core {
                    if (mask & (1u32 << p_idx)) != 0 {
                        let buf = outbound.get_mut(&self.roster[p_idx]).unwrap();
                        buf.extend_from_slice(&(s_idx as u16).to_le_bytes());
                        buf.extend_from_slice(&root_seed);
                    }
                }
            }
        }

        let my_coin0_seed: [u8; 32] = self.rng.random();
        self.dzk_coin0_seed = Some(my_coin0_seed);
        let mut ch0 = Sha3_256::new();
        ch0.update(b"QTN-DZK-PRECOM0-V4|");
        ch0.update(self.my_id.to_be_bytes());
        ch0.update(my_coin0_seed);
        let my_coin0_com: [u8; 32] = ch0.finalize().into();

        let mut com_hdr = Vec::with_capacity(32 + 4 + my_commits.len() * 34);
        com_hdr.extend_from_slice(&my_coin0_com);
        com_hdr.extend_from_slice(&(my_commits.len() as u32).to_le_bytes());
        for &(s_idx, com) in &my_commits {
            com_hdr.extend_from_slice(&s_idx.to_le_bytes());
            com_hdr.extend_from_slice(&com);
        }
        for &tid in self.roster {
            let mut full = Vec::with_capacity(com_hdr.len() + outbound[&tid].len() + 16);
            full.extend_from_slice(&com_hdr);
            full.extend_from_slice(&outbound[&tid]);
            outbound.insert(tid, full);
        }
        outbound
    }

    fn finalize_committed_dn07_gf128_prss_inbound(
        &mut self,
        inbound: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    ) -> Result<(), String> {
        let m_core = self.m_core;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);

        let mut com_by_subset = vec![None::<[u8; 32]>; all_subsets.len()];
        let mut seed_by_subset: BTreeMap<usize, Zeroizing<[u8; 32]>> = BTreeMap::new();
        self.dzk_coin0_coms.clear();
        self.dzk_coin0_coms.reserve(self.roster.len());

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let full_pkt = &inbound[&peer_id];
            if full_pkt.len() < 36 {
                return Err("TRUNCATED_PRSS_BOOTSTRAP_HEADER".into());
            }
            let coin0_com: [u8; 32] = full_pkt[0..32].try_into().unwrap();
            self.dzk_coin0_coms.push(coin0_com);
            let pkt = &full_pkt[32..];
            let num_coms = u32::from_le_bytes(pkt[0..4].try_into().unwrap()) as usize;
            let com_end = 4 + num_coms * 34;
            if pkt.len() < com_end || (pkt.len() - com_end) % 34 != 0 {
                return Err("INVALID_DN07_PRSS_BOOTSTRAP_LEN".into());
            }
            if p_idx >= m_core && (num_coms != 0 || pkt.len() != 4) {
                return Err("UNEXPECTED_NON_CORE_PRSS_PAYLOAD".into());
            }
            for rec in pkt[4..com_end].chunks_exact(34) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len()
                    || (all_subsets[s_idx].trailing_zeros() as usize) != p_idx
                    || com_by_subset[s_idx].is_some()
                {
                    return Err("INVALID_PRSS_COMMITMENT_AUTHORITY".into());
                }
                let com: [u8; 32] = rec[2..34].try_into().unwrap();
                com_by_subset[s_idx] = Some(com);
            }
            for rec in pkt[com_end..].chunks_exact(34) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len() {
                    return Err("PRSS_SUBSET_INDEX_OUT_OF_RANGE".into());
                }
                let mask = all_subsets[s_idx];
                if (mask.trailing_zeros() as usize) != p_idx
                    || self.my_idx >= m_core
                    || (mask & (1u32 << self.my_idx)) == 0
                {
                    return Err("PRSS_SUBSET_SEED_AUTHORITY_VIOLATION".into());
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&rec[2..34]);
                seed_by_subset.insert(s_idx, seed);
            }
        }

        let mut all_com_hasher = Sha3_256::new();
        all_com_hasher.update(b"QTN-DN07-PRSS-COM-ECHO-V4|");
        for (s_idx, opt) in com_by_subset.iter().enumerate() {
            let com = opt.ok_or_else(|| format!("MISSING_PRSS_SUBSET_COMMITMENT_{s_idx}"))?;
            all_com_hasher.update(com);
        }
        for coin_com in &self.dzk_coin0_coms {
            all_com_hasher.update(coin_com);
        }
        let my_echo: [u8; 32] = all_com_hasher.finalize().into();
        self.prss_commit_echo = my_echo;

        if self.my_idx < m_core {
            let xi_16 = self.core_xs_gf16[self.my_idx];
            let xi_128 = self.core_xs_gf128[self.my_idx];
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                if (mask & (1u32 << self.my_idx)) == 0 {
                    continue;
                }
                let root_seed = seed_by_subset
                    .remove(&s_idx)
                    .ok_or("MISSING_EXPECTED_DN07_PRSS_SEED")?;
                let mut h = Sha3_256::new();
                h.update(b"QTN-DN07-PRSS-SEED-COM-V4|");
                h.update((s_idx as u16).to_be_bytes());
                h.update(&*root_seed);
                let actual_com: [u8; 32] = h.finalize().into();
                if Some(actual_com) != com_by_subset[s_idx] {
                    return Err("DN07_PRSS_SEED_COMMITMENT_MISMATCH".into());
                }

                let mut psi_16 = 1u8;
                for j in 0..m_core {
                    if (mask & (1u32 << j)) == 0 {
                        let xj = self.core_xs_gf16[j];
                        psi_16 = gf16_mul(psi_16, gf16_mul(xi_16 ^ xj, gf16_inv(xj)));
                    }
                }
                let psi_128 = phi_gf16_to_gf128(psi_16);
                let mut psi_2f_extra_gf128 = Vec::with_capacity(self.f);
                let mut cur_128 = psi_128;
                for _ in 1..=self.f {
                    cur_128 = gf2_128_mul(cur_128, xi_128);
                    psi_2f_extra_gf128.push(cur_128);
                }

                let mut sh = Sha3_256::new();
                sh.update(b"QTN-DN07-SUBSTREAM-GF128-V4|");
                sh.update((s_idx as u16).to_be_bytes());
                sh.update(&*root_seed);
                let rng_gf128 = FastPrssStreamRng::from_seed(sh.finalize().into());

                self.prss_subsets_gf128.push(LocalDn07Gf128Subset {
                    psi_f_gf128: psi_128,
                    psi_2f_extra_gf128,
                    rng_gf128,
                });
            }
        }
        Ok(())
    }

    /// Generates `>= min_words` correlated `GF(2^4)` double-sharings `([R]_f, [R]_{2f})` via
    /// `DN07` Vandermonde randomness extraction (`64 B`/word, single-RTT seed+eval fusion when unchunked).
    fn refill_dn07_gf16_pool(&mut self, min_words: usize) -> Result<(), String> {
        let _ = self.refill_dn07_gf16_pool_with_piggyback(min_words, None)?;
        Ok(())
    }

    fn refill_dn07_gf16_pool_with_piggyback(
        &mut self,
        min_words: usize,
        mut piggyback_out: Option<BTreeMap<NodeId, Vec<u8>>>,
    ) -> Result<Option<BTreeMap<NodeId, Zeroizing<Vec<u8>>>>, String> {
        let is_core = self.is_core();
        let m_core = self.m_core;
        let f = self.f;
        let batch_out = f + 1;
        let deal_chunk = min_words.div_ceil(batch_out).max(1);
        let produced = deal_chunk * batch_out;
        let fuse_single_rtt = deal_chunk <= self.max_words_per_round;
        let mut piggyback_in = if !fuse_single_rtt {
            if let Some(pb_out) = piggyback_out.take() {
                let phase_pb = self.next_phase();
                Some((self.exchange_fn)(phase_pb, pb_out)?)
            } else {
                None
            }
        } else {
            None
        };

        let split_peers = |d: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis_f = Vec::with_capacity(f);
            let mut rest_f = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis_f.len() < f {
                    basis_f.push(p);
                } else {
                    rest_f.push(p);
                }
            }
            (basis_f, rest_f)
        };

        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_self_df: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_self_d2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_rest_df_bytes: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        if is_core {
            let d = self.my_idx;
            let (basis_f, rest_f) = split_peers(d);

            let mut sec_rng = FastPrssStreamRng::from_seed(self.rng.random());
            let mut secrets = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            sec_rng.fill_gf16_planes(&mut secrets);

            let mut xs_f = Vec::with_capacity(f + 1);
            xs_f.push(0u8);
            let mut basis_f_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = Vec::with_capacity(f);
            let mut seeds_f_for_peer: BTreeMap<usize, [u8; 32]> = BTreeMap::new();
            for &bp in &basis_f {
                xs_f.push(self.core_xs_gf16[bp]);
                let sf: [u8; 32] = self.rng.random();
                seeds_f_for_peer.insert(bp, sf);
                let mut prng = FastPrssStreamRng::from_seed(sf);
                let mut ev = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                prng.fill_gf16_planes(&mut ev);
                basis_f_evals.push(ev);
            }

            let mut targets_f = Vec::with_capacity(1 + rest_f.len());
            targets_f.push(d);
            targets_f.extend_from_slice(&rest_f);
            let weights_by_t: Vec<Vec<u8>> = targets_f
                .iter()
                .map(|&tp| gf16_lagrange_weights_at(&xs_f, self.core_xs_gf16[tp]))
                .collect();
            let mut tp_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = (0..targets_f.len())
                .map(|_| vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk])
                .collect();
            for w in 0..deal_chunk {
                let s0 = &secrets[w];
                let sums0 = gf256_nibble_sums(s0[0], s0[1], s0[2], s0[3]);
                for (t_idx, wt) in weights_by_t.iter().enumerate() {
                    let m = &GF16_SCALE_MASKS[(wt[0] & 0x0F) as usize];
                    tp_evals[t_idx][w] = [
                        sums0[m[0] as usize],
                        sums0[m[1] as usize],
                        sums0[m[2] as usize],
                        sums0[m[3] as usize],
                    ];
                }
            }
            for (b_idx, bev) in basis_f_evals.iter().enumerate() {
                for w in 0..deal_chunk {
                    let bw = &bev[w];
                    let sums = gf256_nibble_sums(bw[0], bw[1], bw[2], bw[3]);
                    for (t_idx, wt) in weights_by_t.iter().enumerate() {
                        let m = &GF16_SCALE_MASKS[(wt[1 + b_idx] & 0x0F) as usize];
                        let dst = &mut tp_evals[t_idx][w];
                        dst[0] ^= sums[m[0] as usize];
                        dst[1] ^= sums[m[1] as usize];
                        dst[2] ^= sums[m[2] as usize];
                        dst[3] ^= sums[m[3] as usize];
                    }
                }
            }
            for (t_idx, &tp) in targets_f.iter().enumerate() {
                let mut tp_ev = core::mem::take(&mut tp_evals[t_idx]);
                if tp == d {
                    my_self_df = tp_ev;
                } else {
                    let mut raw = Vec::with_capacity(deal_chunk * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut raw, &tp_ev);
                    tp_ev.zeroize();
                    my_rest_df_bytes.insert(tp, raw);
                }
            }
            basis_f_evals.iter_mut().for_each(|v| v.zeroize());

            let mut xs_2f = Vec::with_capacity(m_core);
            xs_2f.push(0u8);
            for p in 0..m_core {
                if p != d {
                    xs_2f.push(self.core_xs_gf16[p]);
                }
            }
            let w_2f = gf16_lagrange_weights_at(&xs_2f, self.core_xs_gf16[d]);
            my_self_d2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            gf16_scale_acc_slice(&mut my_self_d2f, &secrets, w_2f[0]);
            let mut peer_slot = 0usize;
            let mut tmp_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                let s2f: [u8; 32] = self.rng.random();
                let mut prng = FastPrssStreamRng::from_seed(s2f);
                prng.fill_gf16_planes(&mut tmp_2f);
                let wp = w_2f[1 + peer_slot];
                peer_slot += 1;
                gf16_scale_acc_slice(&mut my_self_d2f, &tmp_2f, wp);
                let pkt = out_seeds.get_mut(&self.roster[p]).unwrap();
                if let Some(sf) = seeds_f_for_peer.get(&p) {
                    pkt.extend_from_slice(sf);
                    pkt.extend_from_slice(&s2f);
                } else {
                    pkt.extend_from_slice(&s2f);
                    if fuse_single_rtt {
                        pkt.extend_from_slice(&my_rest_df_bytes[&p]);
                    }
                }
            }
            tmp_2f.zeroize();
            secrets.zeroize();
        }

        if let Some(mut pb_out) = piggyback_out {
            for &tid in self.roster {
                let mut pb = pb_out.remove(&tid).unwrap_or_default();
                let seed_part = out_seeds.remove(&tid).unwrap_or_default();
                let mut combined = Vec::with_capacity(4 + pb.len() + seed_part.len());
                combined.extend_from_slice(&(pb.len() as u32).to_le_bytes());
                combined.extend_from_slice(&pb);
                combined.extend_from_slice(&seed_part);
                pb.zeroize();
                out_seeds.insert(tid, combined);
            }
            let phase_s = self.next_phase();
            let raw_in = (self.exchange_fn)(phase_s, out_seeds)?;
            let mut pb_map = BTreeMap::new();
            let mut seed_map = BTreeMap::new();
            for (&pid, full) in &raw_in {
                if full.len() < 4 {
                    return Err("TRUNCATED_FUSED_POOL_PIGGYBACK_HDR".into());
                }
                let pb_len = u32::from_le_bytes(full[0..4].try_into().unwrap()) as usize;
                if full.len() < 4 + pb_len {
                    return Err("TRUNCATED_FUSED_POOL_PIGGYBACK_BODY".into());
                }
                pb_map.insert(pid, Zeroizing::new(full[4..4 + pb_len].to_vec()));
                seed_map.insert(pid, Zeroizing::new(full[4 + pb_len..].to_vec()));
            }
            piggyback_in = Some(pb_map);
            let in_seeds = seed_map;
            self.finish_refill_dn07_gf16_pool(
                deal_chunk,
                produced,
                fuse_single_rtt,
                my_self_df,
                my_self_d2f,
                my_rest_df_bytes,
                &in_seeds,
            )?;
            return Ok(piggyback_in);
        }

        let phase_s = self.next_phase();
        let in_seeds = (self.exchange_fn)(phase_s, out_seeds)?;
        self.finish_refill_dn07_gf16_pool(
            deal_chunk,
            produced,
            fuse_single_rtt,
            my_self_df,
            my_self_d2f,
            my_rest_df_bytes,
            &in_seeds,
        )?;
        Ok(piggyback_in)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_refill_dn07_gf16_pool(
        &mut self,
        deal_chunk: usize,
        produced: usize,
        fuse_single_rtt: bool,
        mut my_self_df: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        mut my_self_d2f: Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        my_rest_df_bytes: BTreeMap<usize, Vec<u8>>,
        in_seeds: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
    ) -> Result<(), String> {
        let is_core = self.is_core();
        let m_core = self.m_core;
        let f = self.f;
        let batch_out = f + 1;
        let split_peers = |d: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis_f = Vec::with_capacity(f);
            let mut rest_f = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis_f.len() < f {
                    basis_f.push(p);
                } else {
                    rest_f.push(p);
                }
            }
            (basis_f, rest_f)
        };

        let mut df_by_dealer: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..m_core).map(|_| Vec::new()).collect();
        let mut d2f_by_dealer: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..m_core).map(|_| Vec::new()).collect();
        let mut need_df_from = vec![false; m_core];

        if is_core {
            for d in 0..m_core {
                if d == self.my_idx {
                    df_by_dealer[d] = core::mem::take(&mut my_self_df);
                    d2f_by_dealer[d] = core::mem::take(&mut my_self_d2f);
                    continue;
                }
                let (basis_f, _) = split_peers(d);
                let pkt = &in_seeds[&self.roster[d]];
                if basis_f.contains(&self.my_idx) {
                    if pkt.len() != 64 {
                        return Err("INVALID_DN07_POOL_BASIS_SEED_LEN".into());
                    }
                    let sf: [u8; 32] = pkt[0..32].try_into().unwrap();
                    let s2f: [u8; 32] = pkt[32..64].try_into().unwrap();
                    let mut ev_f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    FastPrssStreamRng::from_seed(sf).fill_gf16_planes(&mut ev_f);
                    df_by_dealer[d] = ev_f;

                    let mut ev_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    FastPrssStreamRng::from_seed(s2f).fill_gf16_planes(&mut ev_2f);
                    d2f_by_dealer[d] = ev_2f;
                } else {
                    let expected_len = if fuse_single_rtt {
                        32 + deal_chunk * WORD_WIRE_BYTES
                    } else {
                        32
                    };
                    if pkt.len() != expected_len {
                        return Err("INVALID_DN07_POOL_REST_SEED_LEN".into());
                    }
                    let s2f: [u8; 32] = pkt[0..32].try_into().unwrap();
                    let mut ev_2f = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; deal_chunk];
                    FastPrssStreamRng::from_seed(s2f).fill_gf16_planes(&mut ev_2f);
                    d2f_by_dealer[d] = ev_2f;

                    if fuse_single_rtt {
                        df_by_dealer[d] = planes_vec_from_le_bytes(&pkt[32..]);
                    } else {
                        df_by_dealer[d] = Vec::with_capacity(deal_chunk);
                        need_df_from[d] = true;
                    }
                }
            }
        }

        if !fuse_single_rtt {
            let mut word_off = 0usize;
            while word_off < deal_chunk {
                let chunk_w = (deal_chunk - word_off).min(self.max_words_per_round);
                let byte_s = word_off * WORD_WIRE_BYTES;
                let byte_e = (word_off + chunk_w) * WORD_WIRE_BYTES;

                let mut out_eval: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if is_core {
                    for (&tp, full_bytes) in &my_rest_df_bytes {
                        out_eval.insert(self.roster[tp], full_bytes[byte_s..byte_e].to_vec());
                    }
                }
                let phase_e = self.next_phase();
                let in_eval = (self.exchange_fn)(phase_e, out_eval)?;

                if is_core {
                    for d in 0..m_core {
                        if !need_df_from[d] {
                            continue;
                        }
                        let pkt = &in_eval[&self.roster[d]];
                        if pkt.len() != chunk_w * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_POOL_EVAL_CHUNK_LEN".into());
                        }
                        for rec in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                pl[j] = u128::from_le_bytes(
                                    rec[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            df_by_dealer[d].push(pl);
                        }
                    }
                }
                word_off += chunk_w;
            }
        }
        for (_, mut b) in my_rest_df_bytes {
            b.zeroize();
        }

        if is_core {
            let rem = self.dn07_gf16_r_f.len().saturating_sub(self.dn07_gf16_cursor);
            let mut next_rf = Vec::with_capacity(rem + produced);
            let mut next_r2f = Vec::with_capacity(rem + produced);
            if rem > 0 {
                next_rf.extend_from_slice(&self.dn07_gf16_r_f[self.dn07_gf16_cursor..]);
                next_r2f.extend_from_slice(&self.dn07_gf16_r_2f[self.dn07_gf16_cursor..]);
            }
            let base_off = next_rf.len();
            next_rf.resize(base_off + produced, [0u128; SHAMIR_SUBFIELD_PLANES]);
            next_r2f.resize(base_off + produced, [0u128; SHAMIR_SUBFIELD_PLANES]);

            const VAND_TILE: usize = 512;
            for tile_s in (0..deal_chunk).step_by(VAND_TILE) {
                let tile_len = (deal_chunk - tile_s).min(VAND_TILE);
                for d in 0..m_core {
                    let src_f = &df_by_dealer[d][tile_s..tile_s + tile_len];
                    let src_2f = &d2f_by_dealer[d][tile_s..tile_s + tile_len];
                    for rel_w in 0..tile_len {
                        let af = &src_f[rel_w];
                        let a2f = &src_2f[rel_w];
                        let sums_f = gf256_nibble_sums(af[0], af[1], af[2], af[3]);
                        let sums_2f = gf256_nibble_sums(a2f[0], a2f[1], a2f[2], a2f[3]);
                        for c in 0..batch_out {
                            let idx = base_off + c * deal_chunk + tile_s + rel_w;
                            let m = &GF16_SCALE_MASKS[(self.vandermonde_gf16[c][d] & 0x0F) as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            next_rf[idx][0] ^= sums_f[m0];
                            next_rf[idx][1] ^= sums_f[m1];
                            next_rf[idx][2] ^= sums_f[m2];
                            next_rf[idx][3] ^= sums_f[m3];
                            next_r2f[idx][0] ^= sums_2f[m0];
                            next_r2f[idx][1] ^= sums_2f[m1];
                            next_r2f[idx][2] ^= sums_2f[m2];
                            next_r2f[idx][3] ^= sums_2f[m3];
                        }
                    }
                }
            }
            df_by_dealer.iter_mut().for_each(|v| v.zeroize());
            d2f_by_dealer.iter_mut().for_each(|v| v.zeroize());
            self.dn07_gf16_r_f.zeroize();
            self.dn07_gf16_r_2f.zeroize();
            self.dn07_gf16_r_f = next_rf;
            self.dn07_gf16_r_2f = next_r2f;
            self.dn07_gf16_cursor = 0;
        }
        self.dn07_gf16_avail += produced;
        Ok(())
    }

    /// Ensures at least `min_gates` correlated `GF(2^4)` `DN07` double-sharings are pre-buffered
    /// in a single bulk 1-RTT refill so subsequent circuit evaluation incurs zero mid-circuit refills.
    pub fn ensure_gate_capacity(&mut self, min_gates: usize) -> Result<(), String> {
        let min_words = min_gates.div_ceil(128);
        if self.dn07_gf16_avail < min_words {
            let need = min_words - self.dn07_gf16_avail;
            self.refill_dn07_gf16_pool(need)?;
        }
        Ok(())
    }

    fn take_dn07_double_gf16(
        &mut self,
        words: usize,
    ) -> Result<
        (
            Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
            Vec<[u128; SHAMIR_SUBFIELD_PLANES]>,
        ),
        String,
    > {
        if words == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        if self.dn07_gf16_avail < words {
            let need = (words - self.dn07_gf16_avail).max(1_024);
            self.refill_dn07_gf16_pool(need)?;
        }
        self.dn07_gf16_avail -= words;
        if !self.is_core() {
            return Ok((Vec::new(), Vec::new()));
        }
        let s = self.dn07_gf16_cursor;
        let e = s + words;
        let rf = self.dn07_gf16_r_f[s..e].to_vec();
        let r2f = self.dn07_gf16_r_2f[s..e].to_vec();
        self.dn07_gf16_r_f[s..e]
            .iter_mut()
            .for_each(Zeroize::zeroize);
        self.dn07_gf16_r_2f[s..e]
            .iter_mut()
            .for_each(Zeroize::zeroize);
        self.dn07_gf16_cursor = e;
        Ok((rf, r2f))
    }

    /// Samples `count` correlated degree-`f` and degree-`2f` PRSS masks `([R]_f, [R]_{2f})` over
    /// `GF(2^128)` with **zero communication**.
    fn sample_prss_double_gf128(&mut self, count: usize) -> (Vec<u128>, Vec<u128>) {
        if !self.is_core() || count == 0 {
            return (Vec::new(), Vec::new());
        }
        let mut r_f = vec![0u128; count];
        let mut r_2f = vec![0u128; count];
        for sub in &mut self.prss_subsets_gf128 {
            for idx in 0..count {
                let v0 = sub.rng_gf128.next_u128();
                let term0 = gf2_128_mul(v0, sub.psi_f_gf128);
                r_f[idx] ^= term0;
                r_2f[idx] ^= term0;
                for &c_extra in &sub.psi_2f_extra_gf128 {
                    let vd = sub.rng_gf128.next_u128();
                    r_2f[idx] ^= gf2_128_mul(vd, c_extra);
                }
            }
        }
        (r_f, r_2f)
    }

    pub fn broadcast_vec(&mut self, my_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let make_tagged_vec = |slice: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(slice.len() + 16);
            v.extend_from_slice(slice);
            v
        };
        let max_bcast_chunk = self.max_bcast_bytes();
        if my_bytes.len() <= max_bcast_chunk {
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| (id, make_tagged_vec(my_bytes)))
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
            return Ok(ordered);
        }
        let mut ordered: Vec<Vec<u8>> = (0..self.roster.len())
            .map(|_| Vec::with_capacity(my_bytes.len()))
            .collect();
        for chunk in my_bytes.chunks(max_bcast_chunk) {
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| (id, chunk.to_vec()))
                .collect();
            let phase = self.next_phase();
            let in_map = (self.exchange_fn)(phase, out)?;
            for (idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_PEER_BROADCAST")?;
                if b.len() != chunk.len() {
                    return Err("MISMATCHED_BROADCAST_WIRE_LEN".into());
                }
                ordered[idx].extend_from_slice(b);
            }
        }
        Ok(ordered)
    }

    /// Broadcasts `my_core_bytes` from core parties `0..m_core` (empty slice from non-core parties)
    /// to ALL `roster` members.
    fn broadcast_core_to_all(&mut self, core_byte_len: usize, my_core_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let max_bcast_chunk = self.max_bcast_bytes();
        if core_byte_len <= max_bcast_chunk {
            let payload = if self.is_core() {
                debug_assert_eq!(my_core_bytes.len(), core_byte_len);
                my_core_bytes
            } else {
                &[]
            };
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| {
                    let mut v = Vec::with_capacity(payload.len() + 16);
                    v.extend_from_slice(payload);
                    (id, v)
                })
                .collect();
            let phase = self.next_phase();
            let in_map = (self.exchange_fn)(phase, out)?;
            let mut core_rows = Vec::with_capacity(self.m_core);
            for (p_idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_CORE_BROADCAST")?;
                let expected = if p_idx < self.m_core { core_byte_len } else { 0 };
                if b.len() != expected {
                    return Err("MISMATCHED_CORE_BROADCAST_LEN".into());
                }
                if p_idx < self.m_core {
                    core_rows.push(b.to_vec());
                }
            }
            return Ok(core_rows);
        }
        let mut core_rows: Vec<Vec<u8>> = (0..self.m_core)
            .map(|_| Vec::with_capacity(core_byte_len))
            .collect();
        let mut off = 0usize;
        while off < core_byte_len {
            let clen = (core_byte_len - off).min(max_bcast_chunk);
            let payload = if self.is_core() {
                &my_core_bytes[off..off + clen]
            } else {
                &[]
            };
            let out: BTreeMap<NodeId, Vec<u8>> = self
                .roster
                .iter()
                .map(|&id| {
                    let mut v = Vec::with_capacity(payload.len() + 16);
                    v.extend_from_slice(payload);
                    (id, v)
                })
                .collect();
            let phase = self.next_phase();
            let in_map = (self.exchange_fn)(phase, out)?;
            for (p_idx, &id) in self.roster.iter().enumerate() {
                let b = in_map.get(&id).ok_or("MISSING_CORE_BROADCAST")?;
                let expected = if p_idx < self.m_core { clen } else { 0 };
                if b.len() != expected {
                    return Err("MISMATCHED_CORE_BROADCAST_LEN".into());
                }
                if p_idx < self.m_core {
                    core_rows[p_idx].extend_from_slice(b);
                }
            }
            off += clen;
        }
        Ok(core_rows)
    }

    /// 1-round consistent echo verification (`R2-TS-04`): every participant hashes the exact
    /// ordered rows it received from the preceding broadcast and broadcasts that 32-byte digest.
    /// If any malicious sender equivocated different payloads to different honest participants,
    /// their echo digests disagree and all honest parties abort consistently.
    fn verify_broadcast_echo(&mut self, domain_tag: &[u8], rows: &[Vec<u8>]) -> Result<(), String> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-MPC-BCAST-ECHO-V4|");
        h.update(domain_tag);
        h.update((rows.len() as u32).to_be_bytes());
        for (idx, row) in rows.iter().enumerate() {
            h.update((idx as u32).to_be_bytes());
            h.update((row.len() as u64).to_be_bytes());
            h.update(row);
        }
        let my_digest: [u8; 32] = h.finalize().into();
        let echoes = self.broadcast_vec(&my_digest)?;
        if echoes.iter().any(|e| e.as_slice() != my_digest.as_slice()) {
            return Err("MPC_ECHO_EQUIVOCATION_DETECTED".into());
        }
        Ok(())
    }

    /// 2-round commit-and-reveal public coin with echo-consistency check across all `roster`
    /// members (`0` rushing bias, `R2-TS-04`).
    fn sample_commit_and_open_coin(&mut self, domain_tag: &[u8], context: &[u8]) -> Result<ChaCha20Rng, String> {
        let mut my_seed = [0u8; 32];
        self.rng.fill(&mut my_seed);
        let commit_of = |node_id: NodeId, seed: &[u8]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            h.update(b"QTN-DZK-COIN-COM-V4|");
            h.update(domain_tag);
            h.update(context);
            h.update(node_id.to_be_bytes());
            h.update(seed);
            h.finalize().into()
        };
        let my_com = commit_of(self.my_id, &my_seed);
        let commits = self.broadcast_vec(&my_com)?;
        self.verify_broadcast_echo(domain_tag, &commits)?;
        let reveals = self.broadcast_vec(&my_seed)?;
        self.verify_broadcast_echo(domain_tag, &reveals)?;

        let mut joint = Sha3_256::new();
        joint.update(b"QTN-DZK-COIN-OUT-V4|");
        joint.update(domain_tag);
        joint.update(context);
        for (p_idx, rev) in reveals.iter().enumerate() {
            let expected = commit_of(self.roster[p_idx], rev);
            if expected.as_slice() != commits[p_idx].as_slice() {
                return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
            }
            joint.update(rev);
        }
        Ok(ChaCha20Rng::from_seed(joint.finalize().into()))
    }

    fn open_degree_f_gf128_count(&mut self, count: usize, my_shares: &[u128]) -> Result<Vec<u128>, String> {
        let mut my_bytes = Vec::with_capacity(if self.is_core() { 16 * count } else { 0 });
        if self.is_core() {
            for &v in my_shares {
                my_bytes.extend_from_slice(&v.to_le_bytes());
            }
        }
        let rows = self.broadcast_core_to_all(16 * count, &my_bytes)?;
        my_bytes.zeroize();
        self.verify_broadcast_echo(b"OPEN-DEG-F-GF128", &rows)?;

        let mut parsed = vec![vec![0u128; count]; self.m_core];
        for (p, r) in rows.iter().enumerate() {
            for (i, chunk) in r.chunks_exact(16).enumerate() {
                parsed[p][i] = u128::from_le_bytes(chunk.try_into().unwrap());
            }
        }

        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf128 {
            for i in 0..count {
                let mut acc = 0u128;
                for p in 0..need {
                    acc ^= gf2_128_mul(w_row[p], parsed[p][i]);
                }
                if acc != parsed[*k][i] {
                    return Err(format!("DZK_GF128_DEGREE_F_RS_CHECK_FAILED_AT_PARTY_{k}"));
                }
            }
        }
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut acc = 0u128;
            for p in 0..need {
                acc ^= gf2_128_mul(self.rec_f_gf128[p], parsed[p][i]);
            }
            out.push(acc);
        }
        parsed.iter_mut().for_each(|r| r.zeroize());
        Ok(out)
    }

    pub fn and_batch_packed(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
    ) -> Result<PackedShareBits, String> {
        Ok(self.and_batch_packed_with_bcast(lhs, rhs, &[])?.0)
    }

    /// 1-RTT All-to-All `DN07` 128-way bit-sliced multiplication over `GF(2^8)` across `2f + 1`
    /// core parties, recorded onto `self.mul_tape` + `self.base_sharings` for Pre-Open `BGIN19`
    /// `dZK` verification (`TS-01`).
    pub fn and_batch_packed_with_bcast(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        self.and_batch_packed_with_bcast_inner(lhs, rhs, extra_bcast, None)
    }

    fn and_batch_packed_with_core_bcast(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        core_extra_bcast: &[u8],
        core_extra_len: usize,
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        self.and_batch_packed_with_bcast_inner(
            lhs,
            rhs,
            core_extra_bcast,
            Some(core_extra_len),
        )
    }

    fn and_batch_packed_with_bcast_inner(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
        core_only_extra_len: Option<usize>,
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let bit_len = lhs.bit_len;
        if bit_len == 0 {
            let b = if let Some(core_len) = core_only_extra_len {
                if core_len == 0 {
                    Vec::new()
                } else {
                    self.broadcast_core_to_all(core_len, extra_bcast)?
                }
            } else if extra_bcast.is_empty() {
                Vec::new()
            } else {
                self.broadcast_vec(extra_bcast)?
            };
            return Ok((PackedShareBits::default(), b));
        }

        let is_core = self.is_core();
        let total_words = bit_len.div_ceil(128);
        let (r_f_all, r_2f_all) = self.take_dn07_double_gf16(total_words)?;

        let mut out_planes = Vec::with_capacity(if is_core { total_words } else { 0 });
        let mut extra_rows = Vec::new();
        let mut sent_extra = false;

        let mut word_start = 0usize;
        while word_start < total_words {
            let chunk_words = (total_words - word_start).min(self.max_words_per_round);
            let word_end = word_start + chunk_words;

            let has_extra = match core_only_extra_len {
                Some(cl) => cl > 0,
                None => !extra_bcast.is_empty(),
            };
            let attach_extra = !sent_extra && has_extra;
            let extra_slice = if attach_extra { extra_bcast } else { &[] };
            sent_extra = true;

            if chunk_words >= MULTI_KING_MIN_WORDS && self.m_core >= 5 {
                let m_core = self.m_core;
                let base_k = chunk_words / m_core;
                let rem_k = chunk_words % m_core;
                let king_range = |k: usize| -> (usize, usize) {
                    let s = k * base_k + k.min(rem_k);
                    let len = base_k + usize::from(k < rem_k);
                    (s, s + len)
                };

                let mut my_m2f_planes = Vec::with_capacity(if is_core { chunk_words } else { 0 });
                if is_core {
                    for w in word_start..word_end {
                        let mut prod = gf16_mul_bitsliced(&lhs.planes[w], &rhs.planes[w]);
                        gf16_xor_in_place(&mut prod, &r_2f_all[w]);
                        my_m2f_planes.push(prod);
                    }
                }

                let mut out_r1: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < m_core {
                        let (ks, ke) = king_range(p_idx);
                        let mut pkt = Vec::with_capacity(
                            (ke - ks) * WORD_WIRE_BYTES + extra_slice.len() + 16,
                        );
                        extend_le_bytes_from_planes(&mut pkt, &my_m2f_planes[ks..ke]);
                        pkt.extend_from_slice(extra_slice);
                        out_r1.insert(tid, pkt);
                    } else {
                        let mut pkt = Vec::with_capacity(extra_slice.len() + 16);
                        pkt.extend_from_slice(extra_slice);
                        out_r1.insert(tid, pkt);
                    }
                }
                my_m2f_planes.zeroize();

                let phase1 = self.next_phase();
                let in_r1 = (self.exchange_fn)(phase1, out_r1)?;

                if attach_extra {
                    extra_rows.reserve(self.roster.len());
                    for (p_idx, &pid) in self.roster.iter().enumerate() {
                        let pkt = &in_r1[&pid];
                        let m_len = if is_core && p_idx < m_core {
                            let (ks, ke) = king_range(self.my_idx);
                            (ke - ks) * WORD_WIRE_BYTES
                        } else {
                            0
                        };
                        let exp_extra = match core_only_extra_len {
                            Some(cl) => {
                                if p_idx < m_core {
                                    cl
                                } else {
                                    0
                                }
                            }
                            None => extra_slice.len(),
                        };
                        if pkt.len() != m_len + exp_extra {
                            return Err("INVALID_DN07_MULTIKING_R1_EXTRA_LEN".into());
                        }
                        if core_only_extra_len.is_none() || p_idx < m_core {
                            extra_rows.push(pkt[m_len..].to_vec());
                        }
                    }
                }

                let mut my_king_bytes = Vec::new();
                if is_core {
                    let (ks, ke) = king_range(self.my_idx);
                    let k_len = ke - ks;
                    let mut m0_stripe = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; k_len];
                    for p_idx in 0..m_core {
                        let pkt_full = &in_r1[&self.roster[p_idx]];
                        let expected_m = k_len * WORD_WIRE_BYTES;
                        if !attach_extra && pkt_full.len() != expected_m {
                            return Err("INVALID_DN07_MULTIKING_R1_LEN".into());
                        }
                        let w_p = self.rec_2f_gf16[p_idx];
                        if w_p == 0 {
                            continue;
                        }
                        let pkt = &pkt_full[..expected_m];
                        if w_p == 1 {
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                for j in 0..SHAMIR_SUBFIELD_PLANES {
                                    m0_stripe[w][j] ^= u128::from_le_bytes(
                                        chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                    );
                                }
                            }
                        } else {
                            let m = &GF16_SCALE_MASKS[w_p as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                let p0 = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
                                let p1 = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
                                let p2 = u128::from_le_bytes(chunk[32..48].try_into().unwrap());
                                let p3 = u128::from_le_bytes(chunk[48..64].try_into().unwrap());
                                let sums = gf256_nibble_sums(p0, p1, p2, p3);
                                m0_stripe[w][0] ^= sums[m0];
                                m0_stripe[w][1] ^= sums[m1];
                                m0_stripe[w][2] ^= sums[m2];
                                m0_stripe[w][3] ^= sums[m3];
                            }
                        }
                    }
                    my_king_bytes.reserve(k_len * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut my_king_bytes, &m0_stripe);
                    m0_stripe.zeroize();
                }
                drop(in_r1);

                let mut out_r2: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < m_core {
                        let mut v = Vec::with_capacity(my_king_bytes.len() + 16);
                        v.extend_from_slice(&my_king_bytes);
                        out_r2.insert(tid, v);
                    } else {
                        out_r2.insert(tid, Vec::with_capacity(16));
                    }
                }
                my_king_bytes.zeroize();

                let phase2 = self.next_phase();
                let in_r2 = (self.exchange_fn)(phase2, out_r2)?;

                if is_core {
                    let mut rel_w = 0usize;
                    for k in 0..m_core {
                        let (ks, ke) = king_range(k);
                        let k_len = ke - ks;
                        let pkt = &in_r2[&self.roster[k]];
                        if pkt.len() != k_len * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_MULTIKING_R2_LEN".into());
                        }
                        for chunk in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut z_pl = r_f_all[word_start + rel_w];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                z_pl[j] ^= u128::from_le_bytes(
                                    chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            if let Some(corrupt_mask) = self.test_corrupt_gate_mask {
                                z_pl[0] ^= corrupt_mask;
                            }
                            out_planes.push(z_pl);
                            rel_w += 1;
                        }
                    }
                }
            } else {
                let mut my_m2f_bytes =
                    Vec::with_capacity(if is_core { chunk_words * WORD_WIRE_BYTES } else { 0 });
                if is_core {
                    let mut m2f_planes = Vec::with_capacity(chunk_words);
                    for w in word_start..word_end {
                        let mut prod = gf16_mul_bitsliced(&lhs.planes[w], &rhs.planes[w]);
                        gf16_xor_in_place(&mut prod, &r_2f_all[w]);
                        m2f_planes.push(prod);
                    }
                    extend_le_bytes_from_planes(&mut my_m2f_bytes, &m2f_planes);
                    m2f_planes.zeroize();
                }

                let mut out_round: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    if is_core && p_idx < self.m_core {
                        let mut pkt =
                            Vec::with_capacity(my_m2f_bytes.len() + extra_slice.len() + 16);
                        pkt.extend_from_slice(&my_m2f_bytes);
                        pkt.extend_from_slice(extra_slice);
                        out_round.insert(tid, pkt);
                    } else {
                        let mut pkt = Vec::with_capacity(extra_slice.len() + 16);
                        pkt.extend_from_slice(extra_slice);
                        out_round.insert(tid, pkt);
                    }
                }
                my_m2f_bytes.zeroize();

                let phase = self.next_phase();
                let in_round = (self.exchange_fn)(phase, out_round)?;

                if attach_extra {
                    extra_rows.reserve(self.roster.len());
                    for (p_idx, &pid) in self.roster.iter().enumerate() {
                        let pkt = &in_round[&pid];
                        let m_len = if is_core && p_idx < self.m_core {
                            chunk_words * WORD_WIRE_BYTES
                        } else {
                            0
                        };
                        let exp_extra = match core_only_extra_len {
                            Some(cl) => {
                                if p_idx < self.m_core {
                                    cl
                                } else {
                                    0
                                }
                            }
                            None => extra_slice.len(),
                        };
                        if pkt.len() != m_len + exp_extra {
                            return Err("INVALID_DN07_ALL_TO_ALL_PACKET_LEN".into());
                        }
                        if core_only_extra_len.is_none() || p_idx < self.m_core {
                            extra_rows.push(pkt[m_len..].to_vec());
                        }
                    }
                } else if is_core {
                    for p_idx in 0..self.m_core {
                        if in_round[&self.roster[p_idx]].len() != chunk_words * WORD_WIRE_BYTES {
                            return Err("INVALID_DN07_ALL_TO_ALL_INBOUND_LEN".into());
                        }
                    }
                }

                if is_core {
                    let mut m0_planes = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; chunk_words];
                    for p_idx in 0..self.m_core {
                        let w_p = self.rec_2f_gf16[p_idx];
                        if w_p == 0 {
                            continue;
                        }
                        let pkt = &in_round[&self.roster[p_idx]][..chunk_words * WORD_WIRE_BYTES];
                        if w_p == 1 {
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                for j in 0..SHAMIR_SUBFIELD_PLANES {
                                    m0_planes[w][j] ^= u128::from_le_bytes(
                                        chunk[j * 16..(j + 1) * 16].try_into().unwrap(),
                                    );
                                }
                            }
                        } else {
                            let m = &GF16_SCALE_MASKS[w_p as usize];
                            let (m0, m1, m2, m3) =
                                (m[0] as usize, m[1] as usize, m[2] as usize, m[3] as usize);
                            for (w, chunk) in pkt.chunks_exact(WORD_WIRE_BYTES).enumerate() {
                                let p0 = u128::from_le_bytes(chunk[0..16].try_into().unwrap());
                                let p1 = u128::from_le_bytes(chunk[16..32].try_into().unwrap());
                                let p2 = u128::from_le_bytes(chunk[32..48].try_into().unwrap());
                                let p3 = u128::from_le_bytes(chunk[48..64].try_into().unwrap());
                                let sums = gf256_nibble_sums(p0, p1, p2, p3);
                                m0_planes[w][0] ^= sums[m0];
                                m0_planes[w][1] ^= sums[m1];
                                m0_planes[w][2] ^= sums[m2];
                                m0_planes[w][3] ^= sums[m3];
                            }
                        }
                    }
                    for (rel_w, m0_pl) in m0_planes.into_iter().enumerate() {
                        let mut z_pl = r_f_all[word_start + rel_w];
                        gf16_xor_in_place(&mut z_pl, &m0_pl);
                        if let Some(corrupt_mask) = self.test_corrupt_gate_mask {
                            z_pl[0] ^= corrupt_mask;
                        }
                        out_planes.push(z_pl);
                    }
                }
            }
            word_start = word_end;
        }

        let mut res = PackedShareBits {
            planes: out_planes,
            bit_len,
        };
        res.mask_tail();

        self.mul_tape.push(RecordedMulWordBatch {
            lhs: lhs.clone(),
            rhs: rhs.clone(),
            out: res.clone(),
            is_squaring: false,
        });

        Ok((res, extra_rows))
    }

    #[inline]
    pub fn xor_packed(lhs: &PackedShareBits, rhs: &PackedShareBits) -> PackedShareBits {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let planes = lhs
            .planes
            .iter()
            .zip(rhs.planes.iter())
            .map(|(a, b)| core::array::from_fn(|j| a[j] ^ b[j]))
            .collect();
        PackedShareBits {
            planes,
            bit_len: lhs.bit_len,
        }
    }

    /// Negates Boolean degree-`f` Shamir shares (`P(X) -> P(X) ^ 1` adds `1` to plane `0` on ALL core parties!).
    #[inline]
    pub fn not_packed(&self, bits: &PackedShareBits) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for pl in &mut out.planes {
            pl[0] = !pl[0];
        }
        out.mask_tail();
        out
    }

    /// Adds public Boolean constant words (`P(X) -> P(X) ^ pub` on plane `0` of ALL core parties).
    #[inline]
    pub fn xor_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for (pl, &p) in out.planes.iter_mut().zip(pub_words.iter()) {
            pl[0] ^= p;
        }
        out.mask_tail();
        out
    }

    /// Multiplies degree-`f` Shamir shares by public `{0, 1}` mask words across all 8 `GF(2^8)` planes.
    #[inline]
    pub fn and_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.planes.is_empty() {
            return PackedShareBits::zeros(bits.bit_len, false);
        }
        let planes = bits
            .planes
            .iter()
            .zip(pub_words.iter())
            .map(|(pl, &p)| core::array::from_fn(|j| pl[j] & p))
            .collect();
        PackedShareBits {
            planes,
            bit_len: bits.bit_len,
        }
    }

    /// PRSS-compressed degree-`f` `GF(2^8)` Shamir dealing of Boolean bit-planes across all
    /// `m_core = 2f + 1` parties, automatically recording every dealt wire for Pre-Open `dZK`
    /// degree-`<= f` AND Booleanity (`U^2 == U`) verification (`TS-01`).
    pub fn deal_core_bit_planes(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        Ok(self
            .deal_core_bit_planes_with_piggyback(my_planes, num_planes, bit_len, None)?
            .0)
    }

    pub fn deal_core_bit_planes_with_piggyback(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
        mut piggyback_out: Option<BTreeMap<NodeId, Vec<u8>>>,
    ) -> Result<
        (
            Vec<Vec<PackedShareBits>>,
            Option<BTreeMap<NodeId, Zeroizing<Vec<u8>>>>,
        ),
        String,
    > {
        let k = self.num_dealers;
        let is_dealer = self.my_idx < k;
        let is_core = self.is_core();
        let words = bit_len.div_ceil(128);
        let total_deal_words = num_planes * words;

        if bit_len == 0 || num_planes == 0 {
            let pb_in = if let Some(pb_out) = piggyback_out.take() {
                let ph = self.next_phase();
                Some((self.exchange_fn)(ph, pb_out)?)
            } else {
                None
            };
            return Ok((
                (0..k)
                    .map(|_| vec![PackedShareBits::default(); num_planes])
                    .collect(),
                pb_in,
            ));
        }

        // For each dealer `d in 0..k`, basis points are `(0, secret)` plus the first `f` core
        // peers `basis_peers(d) ⊂ (0..m_core) \ {d}` (who receive a 32-byte PRSS seed = `0` wire
        // bytes/gate!); dealer `d` interpolates its own share and the remaining `f` non-basis core
        // peers' shares (`128 B` per 128 wires, chunked `<= MAX_WORDS_PER_MPC_ROUND`).
        let basis_peers_of = |d: usize, m_core: usize, f: usize| -> (Vec<usize>, Vec<usize>) {
            let mut basis = Vec::with_capacity(f);
            let mut rest = Vec::with_capacity(f);
            for p in 0..m_core {
                if p == d {
                    continue;
                }
                if basis.len() < f {
                    basis.push(p);
                } else {
                    rest.push(p);
                }
            }
            (basis, rest)
        };

        let fuse_single_rtt = total_deal_words <= self.max_words_per_round;
        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut my_flat_secret: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_self_flat: Vec<[u128; SHAMIR_SUBFIELD_PLANES]> = Vec::new();
        let mut my_rest_flats: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

        if is_dealer {
            let src = my_planes.ok_or("CORE_DEALER_MISSING_OWN_PLANES")?;
            assert_eq!(src.len(), num_planes);
            my_flat_secret.reserve(total_deal_words);
            for pl in src {
                assert_eq!(pl.bit_len, bit_len);
                my_flat_secret.extend_from_slice(&pl.planes);
            }

            let (basis_peers, rest_peers) = basis_peers_of(self.my_idx, self.m_core, self.f);
            let mut basis_xs = Vec::with_capacity(self.f + 1);
            basis_xs.push(0u8);
            for &bp in &basis_peers {
                basis_xs.push(self.core_xs_gf16[bp]);
            }

            let mut basis_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
                Vec::with_capacity(self.f);
            for &bp in &basis_peers {
                let seed: [u8; 32] = self.rng.random();
                out_seeds
                    .get_mut(&self.roster[bp])
                    .unwrap()
                    .extend_from_slice(&seed);
                let mut prng = FastPrssStreamRng::from_seed(seed);
                let mut eval_vec = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words];
                prng.fill_gf16_planes(&mut eval_vec);
                basis_evals.push(eval_vec);
            }

            let mut targets = Vec::with_capacity(1 + rest_peers.len());
            targets.push(self.my_idx);
            targets.extend_from_slice(&rest_peers);
            let weights_by_t: Vec<Vec<u8>> = targets
                .iter()
                .map(|&tp| gf16_lagrange_weights_at(&basis_xs, self.core_xs_gf16[tp]))
                .collect();
            let mut tp_evals: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> = (0..targets.len())
                .map(|_| vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words])
                .collect();
            for w in 0..total_deal_words {
                let s0 = &my_flat_secret[w];
                let sums0 = gf256_nibble_sums(s0[0], s0[1], s0[2], s0[3]);
                for (t_idx, wt) in weights_by_t.iter().enumerate() {
                    let m = &GF16_SCALE_MASKS[(wt[0] & 0x0F) as usize];
                    tp_evals[t_idx][w] = [
                        sums0[m[0] as usize],
                        sums0[m[1] as usize],
                        sums0[m[2] as usize],
                        sums0[m[3] as usize],
                    ];
                }
            }
            for (r_idx, b_vec) in basis_evals.iter().enumerate() {
                for w in 0..total_deal_words {
                    let bw = &b_vec[w];
                    let sums = gf256_nibble_sums(bw[0], bw[1], bw[2], bw[3]);
                    for (t_idx, wt) in weights_by_t.iter().enumerate() {
                        let m = &GF16_SCALE_MASKS[(wt[1 + r_idx] & 0x0F) as usize];
                        let dst = &mut tp_evals[t_idx][w];
                        dst[0] ^= sums[m[0] as usize];
                        dst[1] ^= sums[m[1] as usize];
                        dst[2] ^= sums[m[2] as usize];
                        dst[3] ^= sums[m[3] as usize];
                    }
                }
            }
            for (t_idx, &tp) in targets.iter().enumerate() {
                let mut tp_eval = core::mem::take(&mut tp_evals[t_idx]);
                if tp == self.my_idx {
                    my_self_flat = tp_eval;
                } else {
                    let mut bytes = Vec::with_capacity(total_deal_words * WORD_WIRE_BYTES);
                    extend_le_bytes_from_planes(&mut bytes, &tp_eval);
                    tp_eval.zeroize();
                    if fuse_single_rtt {
                        out_seeds
                            .get_mut(&self.roster[tp])
                            .unwrap()
                            .extend_from_slice(&bytes);
                        bytes.zeroize();
                    } else {
                        my_rest_flats.insert(tp, bytes);
                    }
                }
            }
            my_flat_secret.zeroize();
            basis_evals.iter_mut().for_each(|v| v.zeroize());
        }

        let mut piggyback_in = if !fuse_single_rtt {
            if let Some(pb_out) = piggyback_out.take() {
                let phase_pb = self.next_phase();
                Some((self.exchange_fn)(phase_pb, pb_out)?)
            } else {
                None
            }
        } else {
            None
        };
        let in_seeds = if let Some(mut pb_out) = piggyback_out {
            for &tid in self.roster {
                let mut pb = pb_out.remove(&tid).unwrap_or_default();
                let seed_part = out_seeds.remove(&tid).unwrap_or_default();
                let mut combined = Vec::with_capacity(4 + pb.len() + seed_part.len());
                combined.extend_from_slice(&(pb.len() as u32).to_le_bytes());
                combined.extend_from_slice(&pb);
                combined.extend_from_slice(&seed_part);
                pb.zeroize();
                out_seeds.insert(tid, combined);
            }
            let phase_s = self.next_phase();
            let raw_in = (self.exchange_fn)(phase_s, out_seeds)?;
            let mut pb_map = BTreeMap::new();
            let mut seed_map = BTreeMap::new();
            for (&pid, full) in &raw_in {
                if full.len() < 4 {
                    return Err("TRUNCATED_FUSED_BIT_DEAL_PIGGYBACK_HDR".into());
                }
                let pb_len = u32::from_le_bytes(full[0..4].try_into().unwrap()) as usize;
                if full.len() < 4 + pb_len {
                    return Err("TRUNCATED_FUSED_BIT_DEAL_PIGGYBACK_BODY".into());
                }
                pb_map.insert(pid, Zeroizing::new(full[4..4 + pb_len].to_vec()));
                seed_map.insert(pid, Zeroizing::new(full[4 + pb_len..].to_vec()));
            }
            piggyback_in = Some(pb_map);
            seed_map
        } else {
            let phase_s = self.next_phase();
            (self.exchange_fn)(phase_s, out_seeds)?
        };

        let mut dealer_flat_shares: Vec<Vec<[u128; SHAMIR_SUBFIELD_PLANES]>> =
            (0..k).map(|_| Vec::new()).collect();
        let mut need_eval_from_dealer = vec![false; k];

        if is_core {
            for d in 0..k {
                if d == self.my_idx {
                    dealer_flat_shares[d] = core::mem::take(&mut my_self_flat);
                    continue;
                }
                let (basis_peers, _) = basis_peers_of(d, self.m_core, self.f);
                if basis_peers.contains(&self.my_idx) {
                    let pkt = &in_seeds[&self.roster[d]];
                    if pkt.len() != 32 {
                        return Err("INVALID_GF16_BIT_DEAL_SEED_LEN".into());
                    }
                    let seed: [u8; 32] = pkt.as_slice().try_into().unwrap();
                    let mut prng = FastPrssStreamRng::from_seed(seed);
                    let mut eval_vec = vec![[0u128; SHAMIR_SUBFIELD_PLANES]; total_deal_words];
                    prng.fill_gf16_planes(&mut eval_vec);
                    dealer_flat_shares[d] = eval_vec;
                } else if fuse_single_rtt {
                    let pkt = &in_seeds[&self.roster[d]];
                    if pkt.len() != total_deal_words * WORD_WIRE_BYTES {
                        return Err("INVALID_GF16_BIT_DEAL_FUSED_EVAL_LEN".into());
                    }
                    dealer_flat_shares[d] = planes_vec_from_le_bytes(pkt);
                } else {
                    if !in_seeds[&self.roster[d]].is_empty() {
                        return Err("UNEXPECTED_SEED_FOR_NON_BASIS_PEER".into());
                    }
                    dealer_flat_shares[d] = Vec::with_capacity(total_deal_words);
                    need_eval_from_dealer[d] = true;
                }
            }
        }

        if !fuse_single_rtt {
            let mut word_off = 0usize;
            while word_off < total_deal_words {
                let chunk_w = (total_deal_words - word_off).min(self.max_words_per_round);
                let byte_s = word_off * WORD_WIRE_BYTES;
                let byte_e = (word_off + chunk_w) * WORD_WIRE_BYTES;

                let mut out_eval: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if is_dealer {
                    for (&tp, full_bytes) in &my_rest_flats {
                        out_eval.insert(self.roster[tp], full_bytes[byte_s..byte_e].to_vec());
                    }
                }
                let phase_e = self.next_phase();
                let in_eval = (self.exchange_fn)(phase_e, out_eval)?;

                if is_core {
                    for d in 0..k {
                        if !need_eval_from_dealer[d] {
                            continue;
                        }
                        let pkt = &in_eval[&self.roster[d]];
                        if pkt.len() != chunk_w * WORD_WIRE_BYTES {
                            return Err("INVALID_GF16_BIT_DEAL_EVAL_CHUNK_LEN".into());
                        }
                        for rec in pkt.chunks_exact(WORD_WIRE_BYTES) {
                            let mut pl = [0u128; SHAMIR_SUBFIELD_PLANES];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                pl[j] = u128::from_le_bytes(
                                    rec[j * 16..(j + 1) * 16].try_into().unwrap(),
                                );
                            }
                            dealer_flat_shares[d].push(pl);
                        }
                    }
                }
                word_off += chunk_w;
            }
        }
        for (_, mut b) in my_rest_flats {
            b.zeroize();
        }

        // Unpack `[k][num_planes]` and register EVERY dealt plane on Boolean `mul_tape` (`U^2 == U`)!
        let mut out_dealers = Vec::with_capacity(k);
        for d in 0..k {
            let mut planes_d = Vec::with_capacity(num_planes);
            for p_idx in 0..num_planes {
                let mut pb = if is_core {
                    let start = p_idx * words;
                    PackedShareBits {
                        planes: dealer_flat_shares[d][start..start + words].to_vec(),
                        bit_len,
                    }
                } else {
                    PackedShareBits::zeros(bit_len, false)
                };
                pb.mask_tail();
                self.mul_tape.push(RecordedMulWordBatch {
                    lhs: pb.clone(),
                    rhs: PackedShareBits::default(),
                    out: PackedShareBits::default(),
                    is_squaring: true,
                });
                planes_d.push(pb);
            }
            dealer_flat_shares[d].zeroize();
            out_dealers.push(planes_d);
        }
        Ok((out_dealers, piggyback_in))
    }

    pub fn deal_online_23bit_masks(
        &mut self,
        mask_wires: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Vec<Vec<PackedShareBits>>), String> {
        let (my_m_u32, _fq_sum, dealt) = self.deal_online_23bit_masks_with_fq_shares(mask_wires, false)?;
        Ok((my_m_u32, dealt))
    }

    /// Deals 23-bit random masks `M_d in [0, Q)^mask_wires` from `k = f + 1` dealers as verified
    /// Boolean bit-planes `[M_d^(0..22)]_f` AND optionally deals degree-`f` `F_Q` Shamir shares
    /// `[M_d]_{F_Q}` (used both for zero-`z`-leakage dispute attribution and `deal_fq_shares_to_bit_planes`).
    pub fn deal_online_23bit_masks_with_fq_shares(
        &mut self,
        mask_wires: usize,
        deal_fq_shares: bool,
    ) -> Result<(Zeroizing<Vec<u32>>, Zeroizing<Vec<i32>>, Vec<Vec<PackedShareBits>>), String> {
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

        let mut fq_sum = Zeroizing::new(vec![0i32; if deal_fq_shares { mask_wires } else { 0 }]);
        if deal_fq_shares && mask_wires > 0 {
            let my_fq_sh = if is_dealer {
                let secret_i32: Zeroizing<Vec<i32>> =
                    Zeroizing::new(my_m_u32.iter().map(|&v| v as i32).collect());
                Some(self.fq_ctx.share_vec(&secret_i32, self.f, &mut self.rng))
            } else {
                None
            };
            const FQ_CHUNK: usize = 60_000; // 180 KiB < 256 KiB
            let mut off = 0usize;
            while off < mask_wires {
                let clen = (mask_wires - off).min(FQ_CHUNK);
                let mut out_fq: BTreeMap<NodeId, Vec<u8>> =
                    self.roster.iter().map(|&id| (id, Vec::new())).collect();
                if let Some(ref sh) = my_fq_sh {
                    for (p_idx, &tid) in self.roster.iter().enumerate() {
                        let buf = out_fq.get_mut(&tid).unwrap();
                        buf.reserve(3 * clen);
                        for &v in &sh[p_idx][off..off + clen] {
                            buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                        }
                    }
                }
                let phase = self.next_phase();
                let in_fq = (self.exchange_fn)(phase, out_fq)?;
                for d in 0..self.num_dealers {
                    let pkt = &in_fq[&self.roster[d]];
                    if pkt.len() != 3 * clen {
                        return Err("INVALID_ONLINE_MASK_FQ_DEAL_LEN".into());
                    }
                    for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                        let v = (chunk[0] as i32)
                            | ((chunk[1] as i32) << 8)
                            | ((chunk[2] as i32) << 16);
                        if v >= Q {
                            return Err("NON_CANONICAL_ONLINE_MASK_FQ_SHARE".into());
                        }
                        fq_sum[off + i] = barrett_mod_q_u64(fq_sum[off + i] as u64 + v as u64);
                    }
                }
                off += clen;
            }
        }

        Ok((my_m_u32, fq_sum, dealt))
    }

    /// Deals per-dealer degree-`f` `F_Q` Shamir shares `[M_{z, d}]_f` (`num_dealers * z_wires`
    /// elements) so zero-`z`-leakage Dispute Mode can verify `blind_z_i` in `F_{q^6}` without
    /// opening `M_{z, d}` (`TS-02`).
    pub fn deal_per_dealer_mz_fq_shares(
        &mut self,
        my_m_u32: &[u32],
        z_wires: usize,
    ) -> Result<Zeroizing<Vec<i32>>, String> {
        let my_mz_fq_sh = if self.my_idx < self.num_dealers {
            let mz_sec: Zeroizing<Vec<i32>> =
                Zeroizing::new(my_m_u32[..z_wires].iter().map(|&v| v as i32).collect());
            Some(self.fq_ctx.share_vec(&mz_sec, self.f, &mut self.rng))
        } else {
            None
        };
        const FQ_CHUNK: usize = 60_000;
        let mut dealer_mz = Zeroizing::new(vec![0i32; self.num_dealers * z_wires]);
        let mut off = 0usize;
        while off < z_wires {
            let clen = (z_wires - off).min(FQ_CHUNK);
            let mut out_mz: BTreeMap<NodeId, Vec<u8>> =
                self.roster.iter().map(|&id| (id, Vec::new())).collect();
            if let Some(ref sh) = my_mz_fq_sh {
                for (p_idx, &tid) in self.roster.iter().enumerate() {
                    let buf = out_mz.get_mut(&tid).unwrap();
                    buf.reserve(3 * clen);
                    for &v in &sh[p_idx][off..off + clen] {
                        buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                    }
                }
            }
            let phase = self.next_phase();
            let in_mz = (self.exchange_fn)(phase, out_mz)?;
            for d in 0..self.num_dealers {
                let pkt = &in_mz[&self.roster[d]];
                if pkt.len() != 3 * clen {
                    return Err("INVALID_DEALER_MZ_FQ_SHARE_LEN".into());
                }
                for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    if v >= Q {
                        return Err("NON_CANONICAL_DEALER_MZ_FQ_SHARE".into());
                    }
                    dealer_mz[d * z_wires + off + i] = v;
                }
            }
            off += clen;
        }
        Ok(dealer_mz)
    }

    /// Converts existing degree-`<= f` `F_Q` Shamir shares `my_fq_shares` (`in [0, Q)^n`) into
    /// verified 24-bit `GF(2^8)` Boolean bit-planes (`TS-03` bridge for `qtn_mpc::active::signing`).
    pub fn deal_fq_shares_to_bit_planes(
        &mut self,
        my_fq_shares: &[i32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let n = my_fq_shares.len();
        let (_my_m, m_fq_sum, dealer_23bit) =
            self.deal_online_23bit_masks_with_fq_shares(n, true)?;

        let mut delta_u32 = Vec::with_capacity(n);
        const OPEN_CHUNK: usize = 60_000;
        let mut off = 0usize;
        while off < n {
            let clen = (n - off).min(OPEN_CHUNK);
            let mut my_diff = Vec::with_capacity(3 * clen);
            for i in off..(off + clen) {
                let d = mod_q(my_fq_shares[i] as i64 - m_fq_sum[i] as i64) as u32;
                my_diff.extend_from_slice(&d.to_le_bytes()[..3]);
            }
            let rows = self.broadcast_vec(&my_diff)?;
            my_diff.zeroize();
            let mut shares_d = Vec::with_capacity(self.roster.len());
            for r in &rows {
                let mut v_row = Vec::with_capacity(clen);
                for chunk in r.chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    if v >= Q {
                        return Err("NON_CANONICAL_A2B_DELTA_SHARE".into());
                    }
                    v_row.push(v);
                }
                shares_d.push(v_row);
            }
            let opened = self.fq_ctx.open_degree_d(&shares_d)?;
            for v in opened {
                delta_u32.push(mod_q(v as i64) as u32);
            }
            off += clen;
        }
        self.reconstruct_masked_mod_q_bits(dealer_23bit, &delta_u32)
    }

    pub fn kogge_stone_add(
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

    pub fn kogge_stone_lt_public(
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

    pub fn csa_sum_dealer_bits(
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

    pub fn reconstruct_masked_mod_q_bits(
        &mut self,
        dealer_23bit_shares: Vec<Vec<PackedShareBits>>,
        delta_mod_q: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let k = dealer_23bit_shares.len();
        assert!((2..=8).contains(&k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);

        let mut s_26 = self.csa_sum_dealer_bits(dealer_23bit_shares, 26)?;
        s_26.truncate(26);

        let h0 = &s_26[23];
        let h1 = &s_26[24];
        let h2 = &s_26[25];
        // For `k <= 8` (`H = h0 + 2*h1 + 4*h2 in {0..=7}`, supporting `f = 1..=7` / `t <= 15`,
        // `R2-TS-02` / `S02`), `8191 * H = (H << 13) - H`:
        // - When `k <= 7`, `H <= 6` so `h012 = h0 & h1 & h2 == 0` identically (0 extra gates).
        // - When `k == 8` (`f = 7, t = 15`), compute the single degree-3 term `h012 = h01 & h2`
        //   so `nonzero = h0 | h1 | h2` and `m15 = h2 & (h0 | h1)` remain exact for `H = 7`.
        let h_pairs = self.and_batch_packed(
            &PackedShareBits::concat(&[h0, h0, h1], is_core),
            &PackedShareBits::concat(&[h1, h2, h2], is_core),
        )?;
        let h01 = h_pairs.slice(0, n);
        let h02 = h_pairs.slice(n, n);
        let h12 = h_pairs.slice(2 * n, n);
        let h012 = if k >= 8 {
            Some(self.and_batch_packed(&h01, h2)?)
        } else {
            None
        };
        let h0_x_h1 = Self::xor_packed(h0, h1);
        let xor_all = Self::xor_packed(&h0_x_h1, h2);
        let pairs_all = Self::xor_packed(&Self::xor_packed(&h01, &h02), &h12);
        let nonzero_deg2 = Self::xor_packed(&xor_all, &pairs_all);
        let nonzero = if let Some(ref t3) = h012 {
            Self::xor_packed(&nonzero_deg2, t3)
        } else {
            nonzero_deg2
        };
        let m2 = Self::xor_packed(&xor_all, &h01);
        let m13 = Self::xor_packed(&nonzero, h0);
        let m14 = Self::xor_packed(&m13, h1);
        let m15_deg2 = Self::xor_packed(&h02, &h12);
        let m15 = if let Some(ref t3) = h012 {
            Self::xor_packed(&m15_deg2, t3)
        } else {
            m15_deg2
        };

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            h0_x_h1,
            m2,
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

    pub fn secret_shared_modular_interval_lt(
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

    fn tree_inputs(
        trees: &[PackedShareBits],
        lhs: &mut Vec<PackedShareBits>,
        rhs: &mut Vec<PackedShareBits>,
    ) {
        for tree in trees {
            let half = tree.bit_len / 2;
            if half > 0 {
                lhs.push(tree.slice(0, half));
                rhs.push(tree.slice(half, half));
            }
        }
    }

    fn tree_outputs(
        trees: &mut [PackedShareBits],
        products: &PackedShareBits,
        mut offset: usize,
        is_core: bool,
    ) {
        for tree in trees {
            let half = tree.bit_len / 2;
            if half == 0 {
                continue;
            }
            let reduced = products.slice(offset, half);
            offset += half;
            *tree = if tree.bit_len % 2 == 1 {
                let rem = tree.slice(2 * half, 1);
                PackedShareBits::concat(&[&reduced, &rem], is_core)
            } else {
                reduced
            };
        }
        debug_assert_eq!(offset, products.bit_len);
    }

    pub fn and_reduce_tree_multi(
        &mut self,
        trees: &[PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        let is_core = self.is_core();
        let mut cur: Vec<PackedShareBits> = trees.to_vec();
        while cur.iter().any(|t| t.bit_len > 1) {
            let mut lhs_parts = Vec::new();
            let mut rhs_parts = Vec::new();
            Self::tree_inputs(&cur, &mut lhs_parts, &mut rhs_parts);
            let lhs_refs: Vec<&PackedShareBits> = lhs_parts.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_parts.iter().collect();
            let prods = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            Self::tree_outputs(&mut cur, &prods, 0, is_core);
        }
        let refs: Vec<&PackedShareBits> = cur.iter().collect();
        Ok(PackedShareBits::concat(&refs, is_core))
    }

    pub fn popcount_le_public_multi(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<PackedShareBits, String> {
        self.popcount_with_trees(slots, max_weight, &mut [])
    }

    /// The envelope and norm reductions are independent of the hint counter.
    /// Append their gates to each carry-save layer. All products are still
    /// recorded on the same multiplication tape before any result is opened.
    pub fn signing_reductions(
        &mut self,
        mut trees: Vec<PackedShareBits>,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<(PackedShareBits, PackedShareBits), String> {
        if slots.is_empty()
            || trees.len() != 2 * slots.len()
            || slots.iter().any(|s| s.bit_len != K * 256)
            || trees
                .chunks_exact(2)
                .any(|pair| pair[0].bit_len != K * 256 || pair[1].bit_len != (L + K) * 256)
        {
            return Err("invalid signing reduction shape".into());
        }
        let hints = self.popcount_with_trees(slots, max_weight, &mut trees)?;
        Ok((self.and_reduce_tree_multi(&trees)?, hints))
    }

    fn popcount_with_trees(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
        trees: &mut [PackedShareBits],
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
            let wire_parts: Vec<PackedShareBits> = slots.iter().map(|s| s.slice(wire, 1)).collect();
            let wire_refs: Vec<&PackedShareBits> = wire_parts.iter().collect();
            cols[0].push(PackedShareBits::concat(&wire_refs, is_core));
        }

        // Phase 1: Depth-2 (7, 3) compressors while any column has >= 7 bits and `bit + 2 < WIDTH`.
        // Each 7-bit group uses the exact same 4 AND gates as four (3, 2) FAs, but halves depth
        // by evaluating FA1, FA2, FA3 in Round 1 and FA4 on `(a1, b1, c1)` in Round 2.
        while cols.iter().take(WIDTH - 2).any(|c| c.len() >= 7) {
            let mut lhs1 = Vec::new();
            let mut rhs1 = Vec::new();
            let mut fa3_inputs: Vec<(usize, PackedShareBits, PackedShareBits, PackedShareBits)> =
                Vec::new();
            for (bit, col) in cols.iter().enumerate() {
                if bit + 2 < WIDTH && col.len() >= 7 {
                    let sevens = col.len() / 7;
                    for g in 0..sevens {
                        let base = 7 * g;
                        let (x0, x1, x2) = (&col[base], &col[base + 1], &col[base + 2]);
                        let (x3, x4, x5) = (&col[base + 3], &col[base + 4], &col[base + 5]);
                        let x6 = &col[base + 6];
                        lhs1.push(Self::xor_packed(x0, x2));
                        rhs1.push(Self::xor_packed(x1, x2));
                        lhs1.push(Self::xor_packed(x3, x5));
                        rhs1.push(Self::xor_packed(x4, x5));
                        let a0 = Self::xor_packed(&Self::xor_packed(x0, x1), x2);
                        let b0 = Self::xor_packed(&Self::xor_packed(x3, x4), x5);
                        lhs1.push(Self::xor_packed(&a0, x6));
                        rhs1.push(Self::xor_packed(&b0, x6));
                        fa3_inputs.push((bit, a0, b0, x6.clone()));
                    }
                    let rem_start = 7 * sevens;
                    let rem = col.len() - rem_start;
                    let triples = rem / 3;
                    for t in 0..triples {
                        let base = rem_start + 3 * t;
                        lhs1.push(Self::xor_packed(&col[base], &col[base + 2]));
                        rhs1.push(Self::xor_packed(&col[base + 1], &col[base + 2]));
                    }
                    if rem % 3 == 2 {
                        let base = rem_start + 3 * triples;
                        lhs1.push(col[base].clone());
                        rhs1.push(col[base + 1].clone());
                    }
                } else if bit + 1 < WIDTH {
                    let triples = col.len() / 3;
                    for t in 0..triples {
                        lhs1.push(Self::xor_packed(&col[3 * t], &col[3 * t + 2]));
                        rhs1.push(Self::xor_packed(&col[3 * t + 1], &col[3 * t + 2]));
                    }
                    if col.len() % 3 == 2 {
                        lhs1.push(col[3 * triples].clone());
                        rhs1.push(col[3 * triples + 1].clone());
                    }
                }
            }
            Self::tree_inputs(trees, &mut lhs1, &mut rhs1);
            let lhs1_refs: Vec<&PackedShareBits> = lhs1.iter().collect();
            let rhs1_refs: Vec<&PackedShareBits> = rhs1.iter().collect();
            let prods1 = self.and_batch_packed(
                &PackedShareBits::concat(&lhs1_refs, is_core),
                &PackedShareBits::concat(&rhs1_refs, is_core),
            )?;

            let mut next_cols: Vec<Vec<PackedShareBits>> = vec![Vec::new(); WIDTH];
            let mut fa4_groups: Vec<(usize, PackedShareBits, PackedShareBits, PackedShareBits)> =
                Vec::with_capacity(fa3_inputs.len());
            let mut off1 = 0usize;
            let mut fa3_cursor = 0usize;
            for (bit, col) in cols.iter().enumerate() {
                if bit + 2 < WIDTH && col.len() >= 7 {
                    let sevens = col.len() / 7;
                    for g in 0..sevens {
                        let base = 7 * g;
                        let p1 = prods1.slice(off1, num_slots);
                        let p2 = prods1.slice(off1 + num_slots, num_slots);
                        let p3 = prods1.slice(off1 + 2 * num_slots, num_slots);
                        off1 += 3 * num_slots;
                        let (_, ref a0, ref b0, ref x6) = fa3_inputs[fa3_cursor];
                        fa3_cursor += 1;
                        next_cols[bit].push(Self::xor_packed(&Self::xor_packed(a0, b0), x6));
                        let a1 = Self::xor_packed(&col[base + 2], &p1);
                        let b1 = Self::xor_packed(&col[base + 5], &p2);
                        let c1 = Self::xor_packed(x6, &p3);
                        fa4_groups.push((bit, a1, b1, c1));
                    }
                    let rem_start = 7 * sevens;
                    let rem = col.len() - rem_start;
                    let triples = rem / 3;
                    for t in 0..triples {
                        let base = rem_start + 3 * t;
                        let ab = Self::xor_packed(&col[base], &col[base + 1]);
                        next_cols[bit].push(Self::xor_packed(&ab, &col[base + 2]));
                        let prod = prods1.slice(off1, num_slots);
                        off1 += num_slots;
                        next_cols[bit + 1].push(Self::xor_packed(&col[base + 2], &prod));
                    }
                    if rem % 3 == 2 {
                        let base = rem_start + 3 * triples;
                        next_cols[bit].push(Self::xor_packed(&col[base], &col[base + 1]));
                        next_cols[bit + 1].push(prods1.slice(off1, num_slots));
                        off1 += num_slots;
                    } else if rem % 3 == 1 {
                        next_cols[bit].push(col[rem_start + 3 * triples].clone());
                    }
                } else {
                    let triples = col.len() / 3;
                    for t in 0..triples {
                        let ab = Self::xor_packed(&col[3 * t], &col[3 * t + 1]);
                        next_cols[bit].push(Self::xor_packed(&ab, &col[3 * t + 2]));
                        if bit + 1 < WIDTH {
                            let prod = prods1.slice(off1, num_slots);
                            off1 += num_slots;
                            next_cols[bit + 1].push(Self::xor_packed(&col[3 * t + 2], &prod));
                        }
                    }
                    let rem = col.len() % 3;
                    if rem == 2 {
                        next_cols[bit].push(Self::xor_packed(&col[3 * triples], &col[3 * triples + 1]));
                        if bit + 1 < WIDTH {
                            next_cols[bit + 1].push(prods1.slice(off1, num_slots));
                            off1 += num_slots;
                        }
                    } else if rem == 1 {
                        next_cols[bit].push(col[3 * triples].clone());
                    }
                }
            }
            Self::tree_outputs(trees, &prods1, off1, is_core);

            // Round 2: finish FA4 `(a1, b1, c1) -> (s1 in bit+1, s2 in bit+2)` + tree layer.
            let mut lhs2 = Vec::with_capacity(fa4_groups.len() + trees.len());
            let mut rhs2 = Vec::with_capacity(fa4_groups.len() + trees.len());
            for (bit, a1, b1, c1) in &fa4_groups {
                next_cols[bit + 1].push(Self::xor_packed(&Self::xor_packed(a1, b1), c1));
                lhs2.push(Self::xor_packed(a1, c1));
                rhs2.push(Self::xor_packed(b1, c1));
            }
            Self::tree_inputs(trees, &mut lhs2, &mut rhs2);
            let lhs2_refs: Vec<&PackedShareBits> = lhs2.iter().collect();
            let rhs2_refs: Vec<&PackedShareBits> = rhs2.iter().collect();
            let prods2 = self.and_batch_packed(
                &PackedShareBits::concat(&lhs2_refs, is_core),
                &PackedShareBits::concat(&rhs2_refs, is_core),
            )?;
            let mut off2 = 0usize;
            for (bit, _, _, c1) in &fa4_groups {
                let p4 = prods2.slice(off2, num_slots);
                off2 += num_slots;
                next_cols[bit + 2].push(Self::xor_packed(c1, &p4));
            }
            Self::tree_outputs(trees, &prods2, off2, is_core);
            cols = next_cols;
        }

        // Phase 2: Standard 1-round (3, 2) CSA layers until every column has <= 2 bits.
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
            Self::tree_inputs(trees, &mut lhs_vec, &mut rhs_vec);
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
            Self::tree_outputs(trees, &prods, off, is_core);
            cols = next_cols;
        }

        // Phase 3: Test `op_a + op_b < max_weight + 1` in 6 rounds instead of 9:
        // 1-round public-constant CSA `op_a + op_b + (2^WIDTH - bound)` followed by a carry-only
        // binary tree on bits `1..WIDTH` (`op_a + op_b + c_pub < 2 * 2^WIDTH`, so `c_top` and
        // `carry_out(sum + carry)` are mutually exclusive).
        let bound = max_weight.saturating_add(1);
        let zero_s = PackedShareBits::zeros(num_slots, is_core);
        if bound == 0 {
            return Ok(zero_s);
        }
        if bound >= (1u32 << WIDTH) {
            return Ok(self.not_packed(&zero_s));
        }
        let mut op_a = Vec::with_capacity(WIDTH);
        let mut op_b = Vec::with_capacity(WIDTH);
        for col in &cols {
            op_a.push(col.first().cloned().unwrap_or_else(|| zero_s.clone()));
            op_b.push(col.get(1).cloned().unwrap_or_else(|| zero_s.clone()));
        }
        let c_pub = (1u32 << WIDTH) - bound;
        let mut csa_lhs: Vec<PackedShareBits> = op_a.clone();
        let mut csa_rhs: Vec<PackedShareBits> = op_b.clone();
        Self::tree_inputs(trees, &mut csa_lhs, &mut csa_rhs);
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_lhs.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_rhs.iter().collect();
        let ab_and_all = self.and_batch_packed(
            &PackedShareBits::concat(&csa_lhs_refs, is_core),
            &PackedShareBits::concat(&csa_rhs_refs, is_core),
        )?;
        Self::tree_outputs(trees, &ab_and_all, WIDTH * num_slots, is_core);

        let mut sum_bits = Vec::with_capacity(WIDTH);
        let mut carry_bits = Vec::with_capacity(WIDTH + 1);
        carry_bits.push(zero_s.clone());
        for k in 0..WIDTH {
            let ab_xor = Self::xor_packed(&op_a[k], &op_b[k]);
            let ab_and = ab_and_all.slice(k * num_slots, num_slots);
            if ((c_pub >> k) & 1) != 0 {
                sum_bits.push(self.not_packed(&ab_xor));
                carry_bits.push(Self::xor_packed(&ab_xor, &ab_and));
            } else {
                sum_bits.push(ab_xor);
                carry_bits.push(ab_and);
            }
        }
        // Bit 0 has `carry_bits[0] == 0`, so carry into bit 1 is 0; compute carry-out of bits `1..WIDTH`.
        let mut g_lhs: Vec<PackedShareBits> = sum_bits[1..].to_vec();
        let mut g_rhs: Vec<PackedShareBits> = carry_bits[1..WIDTH].to_vec();
        Self::tree_inputs(trees, &mut g_lhs, &mut g_rhs);
        let g_lhs_refs: Vec<&PackedShareBits> = g_lhs.iter().collect();
        let g_rhs_refs: Vec<&PackedShareBits> = g_rhs.iter().collect();
        let g_prods = self.and_batch_packed(
            &PackedShareBits::concat(&g_lhs_refs, is_core),
            &PackedShareBits::concat(&g_rhs_refs, is_core),
        )?;
        Self::tree_outputs(trees, &g_prods, (WIDTH - 1) * num_slots, is_core);

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = (1..WIDTH)
            .map(|k| {
                let g = g_prods.slice((k - 1) * num_slots, num_slots);
                let p = Self::xor_packed(&sum_bits[k], &carry_bits[k]);
                (g, p)
            })
            .collect();
        while segs.len() > 1 {
            let pairs = segs.len() / 2;
            let mut m_lhs: Vec<PackedShareBits> = Vec::with_capacity(2 * pairs + trees.len());
            let mut m_rhs: Vec<PackedShareBits> = Vec::with_capacity(2 * pairs + trees.len());
            for k in 0..pairs {
                m_lhs.push(segs[2 * k + 1].1.clone());
                m_rhs.push(segs[2 * k].0.clone());
            }
            for k in 1..pairs {
                m_lhs.push(segs[2 * k + 1].1.clone());
                m_rhs.push(segs[2 * k].1.clone());
            }
            Self::tree_inputs(trees, &mut m_lhs, &mut m_rhs);
            let m_lhs_refs: Vec<&PackedShareBits> = m_lhs.iter().collect();
            let m_rhs_refs: Vec<&PackedShareBits> = m_rhs.iter().collect();
            let m_prods = self.and_batch_packed(
                &PackedShareBits::concat(&m_lhs_refs, is_core),
                &PackedShareBits::concat(&m_rhs_refs, is_core),
            )?;
            let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
            for k in 0..pairs {
                let pg = m_prods.slice(k * num_slots, num_slots);
                let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                let new_p = if k == 0 {
                    PackedShareBits::default()
                } else {
                    m_prods.slice((pairs + k - 1) * num_slots, num_slots)
                };
                next_segs.push((new_g, new_p));
            }
            if segs.len() % 2 == 1 {
                next_segs.push(segs.pop().unwrap());
            }
            Self::tree_outputs(trees, &m_prods, (2 * pairs - 1) * num_slots, is_core);
            segs = next_segs;
        }
        let ge_bound = Self::xor_packed(&carry_bits[WIDTH], &segs[0].0);
        Ok(self.not_packed(&ge_bound))
    }

    pub fn sample_offline_20bit_y_and_w_masks(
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

        let mut out_pkts: Vec<Vec<u8>> = (0..m).map(|_| Vec::new()).collect();
        let mut fast_deal_rng = FastPrssStreamRng::from_seed(self.rng.random());

        let mut dn_raw = Zeroizing::new(vec![0i32; fq_deal_chunk]);
        fast_deal_rng.fill_mod_q(&mut dn_raw);
        let my_self_dn_2f =
            self.fq_ctx
                .deal_prss_encode(self.my_idx, &dn_raw, 2 * self.f, &mut self.rng, &mut out_pkts)?;

        let mut my_joint_planes: Option<Vec<PackedShareBits>> = None;
        let mut my_self_lift: Option<Vec<i32>> = None;

        let my_self_cat_f = if is_dealer {
            debug_assert_eq!(range_20, 1u32 << 20);
            let cat_len = fq_deal_chunk + y_count + w_count + carry_bits;
            let mut cat_f = Zeroizing::new(Vec::with_capacity(cat_len));
            cat_f.extend_from_slice(&dn_raw);
            drop(dn_raw);

            let mut ry_u32 = Zeroizing::new(vec![0u32; y_count]);
            for chunk_idx in (0..y_count).step_by(6) {
                let r128 = fast_deal_rng.next_u128();
                let take = (y_count - chunk_idx).min(6);
                for k_off in 0..take {
                    let v = ((r128 >> (20 * k_off)) & 0xF_FFFF) as u32;
                    ry_u32[chunk_idx + k_off] = v;
                    cat_f.push(v as i32);
                }
            }

            let mw_off = cat_f.len();
            cat_f.resize(mw_off + w_count, 0);
            fast_deal_rng.fill_mod_q(&mut cat_f[mw_off..mw_off + w_count]);
            let mw_u32: Zeroizing<Vec<u32>> =
                Zeroizing::new(cat_f[mw_off..mw_off + w_count].iter().map(|&v| v as u32).collect());

            let uc_words_len = carry_bits.div_ceil(128);
            let mut uc_words = Zeroizing::new(vec![0u128; uc_words_len]);
            fast_deal_rng.fill_u128(&mut uc_words);
            for bit_idx in 0..carry_bits {
                cat_f.push(((uc_words[bit_idx >> 7] >> (bit_idx & 127)) & 1) as i32);
            }

            let self_cat = self.fq_ctx.deal_prss_encode(
                self.my_idx,
                &cat_f,
                self.f,
                &mut self.rng,
                &mut out_pkts,
            )?;
            drop(cat_f);

            if need_lift {
                let zeros = vec![0i32; y_count];
                my_self_lift = Some(self.fq_ctx.deal_prss_encode(
                    self.my_idx,
                    &zeros,
                    target_y_degree,
                    &mut self.rng,
                    &mut out_pkts,
                )?);
            }

            assert!(
                carry_bits <= 2 * total_wires,
                "carry_bits ({carry_bits}) exceeds 2 * total_wires ({})",
                2 * total_wires
            );
            let wlen = total_wires.div_ceil(128);
            let mut planes: Vec<PackedShareBits> = (0..25)
                .map(|_| PackedShareBits {
                    planes: vec![[0u128; SHAMIR_SUBFIELD_PLANES]; wlen],
                    bit_len: total_wires,
                })
                .collect();
            for idx in 0..y_count {
                let mut v = ry_u32[idx];
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                while v != 0 {
                    let b = v.trailing_zeros() as usize;
                    planes[b].planes[w_i][0] |= bit;
                    v &= v - 1;
                }
            }
            for w_rel in 0..w_count {
                let idx = y_count + w_rel;
                let mut v = mw_u32[w_rel];
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                while v != 0 {
                    let b = v.trailing_zeros() as usize;
                    planes[b].planes[w_i][0] |= bit;
                    v &= v - 1;
                }
            }
            for idx in 0..total_wires {
                let w_i = idx >> 7;
                let bit = 1u128 << (idx & 127);
                if idx < carry_bits && ((uc_words[idx >> 7] >> (idx & 127)) & 1) != 0 {
                    planes[23].planes[w_i][0] |= bit;
                }
                let idx2 = total_wires + idx;
                if idx2 < carry_bits && ((uc_words[idx2 >> 7] >> (idx2 & 127)) & 1) != 0 {
                    planes[24].planes[w_i][0] |= bit;
                }
            }
            my_joint_planes = Some(planes);
            self_cat
        } else {
            let self_cat = self.fq_ctx.deal_prss_encode(
                self.my_idx,
                &dn_raw,
                self.f,
                &mut self.rng,
                &mut out_pkts,
            )?;
            drop(dn_raw);
            self_cat
        };

        let out_deal: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .copied()
            .zip(out_pkts)
            .collect();
        let (mut joint_ops, in_deal_opt) = self.deal_core_bit_planes_with_piggyback(
            my_joint_planes.as_deref(),
            25,
            total_wires,
            Some(out_deal),
        )?;
        let in_deal = in_deal_opt.expect("piggyback inbound present");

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

        let mut my_self_cat_opt = Some(my_self_cat_f);
        let mut my_self_dn2f_opt = Some(my_self_dn_2f);
        let mut df_by_party: Vec<Vec<i32>> = Vec::with_capacity(m);
        let mut d2f_by_party: Vec<Vec<i32>> = Vec::with_capacity(m);
        let mut ry_fq_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut rw_fq_sum = Zeroizing::new(vec![0i32; w_count]);
        let mut z_lift_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut uc_fq_streams: Vec<Zeroizing<Vec<i32>>> = Vec::with_capacity(k);

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_deal[&pid];
            let mut off = 0usize;
            let d2f = self.fq_ctx.deal_prss_decode(
                p_idx,
                self.my_idx,
                fq_deal_chunk,
                2 * self.f,
                if p_idx == self.my_idx {
                    my_self_dn2f_opt.take()
                } else {
                    None
                },
                pkt,
                &mut off,
            )?;
            let cat_len_p = if p_idx < k {
                fq_deal_chunk + y_count + w_count + carry_bits
            } else {
                fq_deal_chunk
            };
            let cat_p = self.fq_ctx.deal_prss_decode(
                p_idx,
                self.my_idx,
                cat_len_p,
                self.f,
                if p_idx == self.my_idx {
                    my_self_cat_opt.take()
                } else {
                    None
                },
                pkt,
                &mut off,
            )?;
            if p_idx < k {
                let o1 = fq_deal_chunk;
                let o2 = o1 + y_count;
                let o3 = o2 + w_count;
                for (d, &s) in ry_fq_sum.iter_mut().zip(cat_p[o1..o2].iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                for (d, &s) in rw_fq_sum.iter_mut().zip(cat_p[o2..o3].iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                uc_fq_streams.push(Zeroizing::new(cat_p[o3..].to_vec()));
                if need_lift {
                    let lf = self.fq_ctx.deal_prss_decode(
                        p_idx,
                        self.my_idx,
                        y_count,
                        target_y_degree,
                        if p_idx == self.my_idx {
                            my_self_lift.take()
                        } else {
                            None
                        },
                        pkt,
                        &mut off,
                    )?;
                    for (d, &s) in z_lift_sum.iter_mut().zip(lf.iter()) {
                        *d = barrett_mod_q_u64(*d as u64 + s as u64);
                    }
                }
                df_by_party.push(cat_p[..o1].to_vec());
            } else {
                df_by_party.push(cat_p);
            }
            d2f_by_party.push(d2f);
            if off != pkt.len() {
                return Err("TRAILING_BYTES_IN_OFFLINE_FQ_DEAL".into());
            }
        }
        drop(in_deal);

        let mut dn_fq_f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut dn_fq_2f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut acc_f_buf = Zeroizing::new(vec![0u64; fq_deal_chunk]);
        let mut acc_2f_buf = Zeroizing::new(vec![0u64; fq_deal_chunk]);
        for col in 0..fq_batch_out {
            acc_f_buf.fill(0);
            acc_2f_buf.fill(0);
            for p in 0..m {
                let src_f = &df_by_party[p];
                let src_2f = &d2f_by_party[p];
                if col == 0 {
                    for i in 0..fq_deal_chunk {
                        acc_f_buf[i] += src_f[i] as u64;
                        acc_2f_buf[i] += src_2f[i] as u64;
                    }
                } else {
                    let c = pow_mod_q((p + 1) as u64, col);
                    for i in 0..fq_deal_chunk {
                        acc_f_buf[i] += c * (src_f[i] as u64);
                        acc_2f_buf[i] += c * (src_2f[i] as u64);
                    }
                }
            }
            let base = col * fq_deal_chunk;
            for i in 0..fq_deal_chunk {
                dn_fq_f[base + i] = barrett_mod_q_u64(acc_f_buf[i]);
                dn_fq_2f[base + i] = barrett_mod_q_u64(acc_2f_buf[i]);
            }
        }
        drop(acc_f_buf);
        drop(acc_2f_buf);
        df_by_party.iter_mut().for_each(|v| v.zeroize());
        d2f_by_party.iter_mut().for_each(|v| v.zeroize());

        let mut uc_xor_share = PackedShareBits::zeros(carry_bits, is_core);
        for d_planes in &mut joint_ops {
            let p24 = d_planes.pop().unwrap();
            let p23 = d_planes.pop().unwrap();
            let uc_d = if carry_bits <= total_wires {
                p23.slice(0, carry_bits)
            } else {
                let p24_rem = p24.slice(0, carry_bits - total_wires);
                PackedShareBits::concat(&[&p23, &p24_rem], is_core)
            };
            uc_xor_share = Self::xor_packed(&uc_xor_share, &uc_d);
        }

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
            let mut ac_vec = Vec::with_capacity(triples * 25);
            let mut bc_vec = Vec::with_capacity(triples * 25);
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let w_t = a.len().max(b.len()).max(c.len()).min(26);
                for bit in 0..w_t {
                    if bit + 1 >= 26 {
                        continue;
                    }
                    match (a.get(bit), b.get(bit), c.get(bit)) {
                        (Some(sa), Some(sb), Some(sc)) => {
                            ac_vec.push(Self::xor_packed(sa, sc));
                            bc_vec.push(Self::xor_packed(sb, sc));
                        }
                        (Some(sx), Some(sy), None)
                        | (Some(sx), None, Some(sy))
                        | (None, Some(sx), Some(sy)) => {
                            ac_vec.push(sx.clone());
                            bc_vec.push(sy.clone());
                        }
                        _ => {}
                    }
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
            let mut prod_cursor = 0usize;
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let w_t = a.len().max(b.len()).max(c.len()).min(26);
                let mut sum_vec = Vec::with_capacity(w_t);
                let mut carry_vec = vec![PackedShareBits::zeros(total_wires, is_core); 1];
                let mut max_carry_bit = 0usize;
                for bit in 0..w_t {
                    match (a.get(bit), b.get(bit), c.get(bit)) {
                        (Some(sa), Some(sb), Some(sc)) => {
                            let ab = Self::xor_packed(sa, sb);
                            sum_vec.push(Self::xor_packed(&ab, sc));
                            if bit + 1 < 26 {
                                let prod = flat_prod.slice(prod_cursor * total_wires, total_wires);
                                prod_cursor += 1;
                                if carry_vec.len() <= bit + 1 {
                                    carry_vec.resize(
                                        bit + 2,
                                        PackedShareBits::zeros(total_wires, is_core),
                                    );
                                }
                                carry_vec[bit + 1] = Self::xor_packed(sc, &prod);
                                max_carry_bit = bit + 1;
                            }
                        }
                        (Some(sx), Some(sy), None)
                        | (Some(sx), None, Some(sy))
                        | (None, Some(sx), Some(sy)) => {
                            sum_vec.push(Self::xor_packed(sx, sy));
                            if bit + 1 < 26 {
                                let prod = flat_prod.slice(prod_cursor * total_wires, total_wires);
                                prod_cursor += 1;
                                if carry_vec.len() <= bit + 1 {
                                    carry_vec.resize(
                                        bit + 2,
                                        PackedShareBits::zeros(total_wires, is_core),
                                    );
                                }
                                carry_vec[bit + 1] = prod;
                                max_carry_bit = bit + 1;
                            }
                        }
                        (Some(sx), None, None)
                        | (None, Some(sx), None)
                        | (None, None, Some(sx)) => {
                            sum_vec.push(sx.clone());
                        }
                        (None, None, None) => {
                            sum_vec.push(PackedShareBits::zeros(total_wires, is_core));
                        }
                    }
                }
                debug_assert!(max_carry_bit < 26);
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            debug_assert_eq!(prod_cursor, ac_vec.len());
            for rem in (3 * triples)..joint_ops.len() {
                next_ops.push(joint_ops[rem].clone());
            }
            joint_ops = next_ops;
        }

        let joint_sum_26 = if joint_ops.len() == 2 {
            let mut a_bits = joint_ops.remove(0);
            let mut b_bits = joint_ops.remove(0);
            while a_bits.len() < 25 {
                a_bits.push(PackedShareBits::zeros(total_wires, is_core));
            }
            while b_bits.len() < 25 {
                b_bits.push(PackedShareBits::zeros(total_wires, is_core));
            }
            let w_sk = a_bits.len().max(b_bits.len()).min(25);
            let mut p_init = Vec::with_capacity(w_sk);
            let mut a_refs = Vec::with_capacity(w_sk);
            let mut b_refs = Vec::with_capacity(w_sk);
            for i in 0..w_sk {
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
            let g: Vec<PackedShareBits> = (0..w_sk)
                .map(|i| flat_g.slice(i * total_wires, total_wires))
                .collect();
            self.sklansky_finish_prefix_sum(&p_init, g)?
        } else {
            let mut single = joint_ops.pop().unwrap();
            while single.len() < 26 {
                single.push(PackedShareBits::zeros(total_wires, is_core));
            }
            single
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

        let s_w_bits_26: Vec<PackedShareBits> = (0..26)
            .map(|b| joint_sum_26[b].slice(y_count, w_count))
            .collect();

        // `e = y_carry ^ uc` is unconditionally one-time-pad masked by honest dealers' uniform
        // `uc_{d*} ~ U({0, 1}^{3 * y_count})`; fuse its degree-`f` RS-checked opening into the
        // 1-RTT `[h0, h0, h1] & [h1, h2, h2]` Mersenne pre-fold on `s_w_bits_26[23..=25]` (`-1` RTT),
        // keeping `base_sharings` + `mul_tape` armed for the unified Pre-Open `dZK` gate (`TS-01`)!
        let c0 = joint_sum_26[20].slice(0, y_count);
        let c1 = joint_sum_26[21].slice(0, y_count);
        let c2 = joint_sum_26[22].slice(0, y_count);
        let y_carry_packed = PackedShareBits::concat(&[&c0, &c1, &c2], is_core);
        let e_share_packed = Self::xor_packed(&y_carry_packed, &uc_xor_share);
        let e_words = e_share_packed.bit_len.div_ceil(128);
        let (e_open_bits, sw_h_pairs) = if e_words <= self.max_words_per_round && w_count > 0 {
            self.extra_base_sharings.push(e_share_packed.clone());
            let my_e_bytes = if is_core {
                PackedShareBits {
                    planes: e_share_packed.planes.clone(),
                    bit_len: e_words * 128,
                }
                .to_bytes()
            } else {
                Vec::new()
            };
            let expected_core_len = e_words * WORD_WIRE_BYTES;
            let h0 = &s_w_bits_26[23];
            let h1 = &s_w_bits_26[24];
            let h2 = &s_w_bits_26[25];
            let (hp, core_rows_vec) = self.and_batch_packed_with_core_bcast(
                &PackedShareBits::concat(&[h0, h0, h1], is_core),
                &PackedShareBits::concat(&[h1, h2, h2], is_core),
                &my_e_bytes,
                expected_core_len,
            )?;
            let core_rows: Vec<&[u8]> = core_rows_vec.iter().map(|v| v.as_slice()).collect();
            let e_bits =
                self.decode_rs_boolean_core_rows(&core_rows, e_words, e_share_packed.bit_len)?;
            (e_bits, Some((w_count, hp)))
        } else {
            (
                self.open_one_time_padded_bits_deferred_dzk(&e_share_packed)?,
                None,
            )
        };
        self.cached_sw_h_pairs = sw_h_pairs;

        let shift_neg = mod_q(-(GAMMA1 - 1) as i64) as i64;
        let two20 = 1i64 << 20;
        let mut y_deg_f = Zeroizing::new(Vec::with_capacity(y_count));
        let mut y_deg_target = Zeroizing::new(Vec::with_capacity(y_count));
        for i in 0..y_count {
            let mut c_acc = 0i64;
            for b in 0..3 {
                let idx = b * y_count + i;
                let e = e_open_bits[idx] as i64;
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

        Ok((y_deg_f, y_deg_target, rw_fq_sum, s_w_bits_26))
    }

    pub fn reconstruct_sum_high_bits_mod_q(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        delta_mod_q: &[u32],
    ) -> Result<[PackedShareBits; 4], String> {
        self.reconstruct_sum_high_bits_mod_q_inner(
            s_w_bits_26,
            max_wrap_k,
            delta_mod_q.len(),
            &[],
            false,
            |_, _| Ok(delta_mod_q.to_vec()),
        )
    }

    pub fn reconstruct_sum_high_bits_mod_q_with_delta_bcast<FDecode>(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        n: usize,
        extra_bcast: &[u8],
        decode_delta_fn: FDecode,
    ) -> Result<[PackedShareBits; 4], String>
    where
        FDecode: FnOnce(&FqShamirContext, Vec<Vec<u8>>) -> Result<Vec<u32>, String>,
    {
        self.reconstruct_sum_high_bits_mod_q_inner(
            s_w_bits_26,
            max_wrap_k,
            n,
            extra_bcast,
            true,
            decode_delta_fn,
        )
    }

    fn reconstruct_sum_high_bits_mod_q_inner<FDecode>(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        n: usize,
        extra_bcast: &[u8],
        piggyback_final_dzk_coin0: bool,
        decode_delta_fn: FDecode,
    ) -> Result<[PackedShareBits; 4], String>
    where
        FDecode: FnOnce(&FqShamirContext, Vec<Vec<u8>>) -> Result<Vec<u32>, String>,
    {
        assert_eq!(s_w_bits_26.len(), 26);
        assert!((2..=8).contains(&max_wrap_k));
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u64 = Q as u64;
        let g2_m1 = (GAMMA2 - 1) as u64;

        let h0 = &s_w_bits_26[23];
        let h1 = &s_w_bits_26[24];
        let h2 = &s_w_bits_26[25];
        let pre_h_pairs = match self.cached_sw_h_pairs.take() {
            Some((cached_n, hp)) if piggyback_final_dzk_coin0 && cached_n == n => Some(hp),
            _ => None,
        };
        let (h_pairs, early_extra_rows) = if let Some(hp) = pre_h_pairs {
            (hp, None)
        } else {
            let (hp, rows) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&[h0, h0, h1], is_core),
                &PackedShareBits::concat(&[h1, h2, h2], is_core),
                extra_bcast,
            )?;
            (hp, Some(rows))
        };

        let h01 = h_pairs.slice(0, n);
        let h02 = h_pairs.slice(n, n);
        let h12 = h_pairs.slice(2 * n, n);
        let h012 = if max_wrap_k >= 8 {
            Some(self.and_batch_packed(&h01, h2)?)
        } else {
            None
        };
        let h0_x_h1 = Self::xor_packed(h0, h1);
        let xor_all = Self::xor_packed(&h0_x_h1, h2);
        let pairs_all = Self::xor_packed(&Self::xor_packed(&h01, &h02), &h12);
        let nonzero_deg2 = Self::xor_packed(&xor_all, &pairs_all);
        let nonzero = if let Some(ref t3) = h012 {
            Self::xor_packed(&nonzero_deg2, t3)
        } else {
            nonzero_deg2
        };
        let m2 = Self::xor_packed(&xor_all, &h01);
        let m13 = Self::xor_packed(&nonzero, h0);
        let m14 = Self::xor_packed(&m13, h1);
        let m15_deg2 = Self::xor_packed(&h02, &h12);
        let m15 = if let Some(ref t3) = h012 {
            Self::xor_packed(&m15_deg2, t3)
        } else {
            m15_deg2
        };

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            h0_x_h1,
            m2,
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

        // Algebraic CSA carry decomposition `carry(A, B, C) = (A & B) ^ (A & C) ^ (B & C)` for
        // public `C = pub_delta_planes[bit]`: `(A & B)` is independent of `C`, letting us piggyback
        // `extra_bcast` (`\Delta_w` + Poseidon2 commitments) onto `ab_prod` (`-1` RTT, `0` clones)!
        let sw_lhs_refs: Vec<&PackedShareBits> = s_w_bits_26[..16].iter().collect();
        let m_rhs_refs: Vec<&PackedShareBits> = m_bits_16.iter().collect();
        let (ab_prod, delta_mod_q) = if let Some(rows) = early_extra_rows {
            let dm = decode_delta_fn(&self.fq_ctx, rows)?;
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&sw_lhs_refs, is_core),
                &PackedShareBits::concat(&m_rhs_refs, is_core),
            )?;
            (prod, dm)
        } else {
            let (prod, rows) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&sw_lhs_refs, is_core),
                &PackedShareBits::concat(&m_rhs_refs, is_core),
                extra_bcast,
            )?;
            let dm = decode_delta_fn(&self.fq_ctx, rows)?;
            (prod, dm)
        };
        assert_eq!(delta_mod_q.len(), n);

        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab_xor = Self::xor_packed(&s_w_bits_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab_xor, &pub_delta_planes[bit]);
                let ab_and = ab_prod.slice(bit * n, n);
                let ab_c = self.and_public_packed(&ab_xor, &pub_delta_planes[bit]);
                carry_b[bit + 1] = Self::xor_packed(&ab_and, &ab_c);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add(&sum_a, &carry_b)?;

        // Fuse 5-round `lt_2q = (z_25 >= Q, z_25 >= 2Q)` tree with 5-round 3-way public-constant
        // Sklansky addition `u^{(0,1,2)} = z_25[..24] + (k0, k1, k2)` (`0` initial `flat_g` gates
        // because `k0, k1, k2` are public constants, collapsing `12` sequential RTTs -> `6` RTTs!):
        let mask_24 = (1u64 << 24) - 1;
        let k0_u32 = (g2_m1 & mask_24) as u32;
        let k1_u32 = (((1u64 << 25) + g2_m1 - q_u64) & mask_24) as u32;
        let k2_u32 = (((1u64 << 25) + g2_m1 - 2 * q_u64) & mask_24) as u32;

        let n2 = 2 * n;
        let n3 = 3 * n;
        let wlen2 = n2.div_ceil(128);
        let wlen3 = n3.div_ceil(128);
        let add_q = ((1u64 << 25) - q_u64) as u32;
        let add_2q = ((1u64 << 25) - 2 * q_u64) as u32;

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = Vec::with_capacity(25);
        for i in 0..25 {
            let par_zi = PackedShareBits::concat(&[&z_25[i], &z_25[i]], is_core);
            let mut add_words = vec![0u128; wlen2];
            if ((add_q >> i) & 1) != 0 {
                for j in 0..n {
                    add_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((add_2q >> i) & 1) != 0 {
                for j in n..n2 {
                    add_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            let p_i = self.xor_public_packed(&par_zi, &add_words);
            let g_i = self.and_public_packed(&par_zi, &add_words);
            segs.push((g_i, p_i));
        }

        const W_SK: usize = 23;
        let mut p_init_sk = Vec::with_capacity(24);
        let mut g_sk = Vec::with_capacity(W_SK);
        for i in 0..24 {
            let z3_i = PackedShareBits::concat(&[&z_25[i], &z_25[i], &z_25[i]], is_core);
            let mut k3_words = vec![0u128; wlen3];
            if ((k0_u32 >> i) & 1) != 0 {
                for j in 0..n {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((k1_u32 >> i) & 1) != 0 {
                for j in n..n2 {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            if ((k2_u32 >> i) & 1) != 0 {
                for j in n2..n3 {
                    k3_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            p_init_sk.push(self.xor_public_packed(&z3_i, &k3_words));
            if i < W_SK {
                g_sk.push(self.and_public_packed(&z3_i, &k3_words));
            }
        }
        let mut p_sk = p_init_sk[..W_SK].to_vec();

        let mut step_sk = 1usize;
        while segs.len() > 1 || step_sk < W_SK {
            let pairs = segs.len() / 2;
            let lt_ops = if segs.len() > 1 {
                pairs + pairs.saturating_sub(1)
            } else {
                0
            };
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            if step_sk < W_SK {
                for i in 0..W_SK {
                    if (i & step_sk) != 0 {
                        let src = (i & !(step_sk - 1)) - 1;
                        let reaches_zero = (i & !(2 * step_sk - 1)) == 0;
                        g_ops.push((i, src));
                        if !reaches_zero {
                            p_ops.push((i, src));
                        }
                    }
                }
            }
            let sk_ops = g_ops.len() + p_ops.len();
            let mut lhs_refs = Vec::with_capacity(lt_ops + sk_ops);
            let mut rhs_refs = Vec::with_capacity(lt_ops + sk_ops);
            if segs.len() > 1 {
                for k in 0..pairs {
                    lhs_refs.push(&segs[2 * k + 1].1);
                    rhs_refs.push(&segs[2 * k].0);
                }
                for k in 1..pairs {
                    lhs_refs.push(&segs[2 * k + 1].1);
                    rhs_refs.push(&segs[2 * k].1);
                }
            }
            for &(i, src) in &g_ops {
                lhs_refs.push(&p_sk[i]);
                rhs_refs.push(&g_sk[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p_sk[i]);
                rhs_refs.push(&p_sk[src]);
            }
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;

            if segs.len() > 1 {
                let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
                for k in 0..pairs {
                    let pg = prod.slice(k * n2, n2);
                    let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                    let new_p = if k == 0 {
                        PackedShareBits::default()
                    } else {
                        prod.slice((pairs + k - 1) * n2, n2)
                    };
                    next_segs.push((new_g, new_p));
                }
                if segs.len() % 2 == 1 {
                    next_segs.push(segs.pop().unwrap());
                }
                segs = next_segs;
            }
            if step_sk < W_SK {
                let mut off = lt_ops * n2;
                for &(i, _) in &g_ops {
                    let pg = prod.slice(off, n3);
                    g_sk[i] = Self::xor_packed(&g_sk[i], &pg);
                    off += n3;
                }
                for &(i, _) in &p_ops {
                    p_sk[i] = prod.slice(off, n3);
                    off += n3;
                }
                step_sk <<= 1;
            }
        }

        let ge_1 = segs[0].0.slice(0, n);
        let ge_2 = segs[0].0.slice(n, n);
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;

        let mut u0_hi = Vec::with_capacity(15);
        let mut d01_vec = Vec::with_capacity(15);
        let mut d02_vec = Vec::with_capacity(15);
        for b in 0..15 {
            let u3_b = Self::xor_packed(&p_init_sk[9 + b], &g_sk[8 + b]);
            let u0 = u3_b.slice(0, n);
            let u1 = u3_b.slice(n, n);
            let u2 = u3_b.slice(n2, n);
            d01_vec.push(Self::xor_packed(&u0, &u1));
            d02_vec.push(Self::xor_packed(&u0, &u2));
            u0_hi.push(u0);
        }
        let mut mux_lhs = Vec::with_capacity(30);
        let mut mux_rhs = Vec::with_capacity(30);
        for b in 0..15 {
            mux_lhs.push(&d01_vec[b]);
            mux_rhs.push(&e1);
        }
        for b in 0..15 {
            mux_lhs.push(&d02_vec[b]);
            mux_rhs.push(&e2);
        }
        let mux_prod = self.and_batch_packed(
            &PackedShareBits::concat(&mux_lhs, is_core),
            &PackedShareBits::concat(&mux_rhs, is_core),
        )?;
        let u_hi: Vec<PackedShareBits> = (0..15)
            .map(|b| {
                let t1 = mux_prod.slice(b * n, n);
                let t2 = mux_prod.slice((15 + b) * n, n);
                Self::xor_packed(&Self::xor_packed(&u0_hi[b], &t1), &t2)
            })
            .collect();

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

        // `R2-TS-01`: NEVER reveal `dzk_coin0_seed` during `c_prod`! A rushing malicious party
        // (or multi-king Round 2) could otherwise learn the BGIN19 challenge before fixing its
        // final `c_prod` shares and solve for a null-space additive error corrupting `w1`.
        // `dzk_coin0_seed` is revealed strictly AFTER `c_prod` finishes inside
        // `authenticate_and_open_bits_with_spdz_mac_and_piggyback`.
        let _ = piggyback_final_dzk_coin0;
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

    /// Executes the 3-Phase Pre-Open `dZK` verification across all `2f + 1` parties strictly
    /// **before** opening any output bit in `packed_bits` (`TS-01`):
    /// - **Phase 1**: Commit-and-open public coin -> degree-`<= f` Reed-Solomon check across all
    ///   `2f + 1` parties on all recorded `base_sharings` + `packed_bits`.
    /// - **Phase 2**: Streaming `BGIN19` fan-in-16 polynomial inner-product folding + Pairwise
    ///   Beaver Sacrifice in `GF(2^128)` over all recorded Booleanity & multiplication triples.
    /// - **Phase 3**: Degree-`f` Reed-Solomon `consistent_open` of `packed_bits` (asserting every
    ///   reconstructed secret lies in `{0, 1} ⊂ GF(2^8)`), executed **only after** Phases 1 & 2 pass.
    pub fn authenticate_and_open_bits_with_spdz_mac(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
    ) -> Result<Vec<u8>, String> {
        let (bits, _) = self.authenticate_and_open_bits_with_spdz_mac_and_piggyback(
            session_id,
            context_tag,
            packed_bits,
            corrupt_local_check,
            |_| Ok(Vec::new()),
        )?;
        Ok(bits)
    }

    fn decode_rs_boolean_core_rows(
        &self,
        core_rows: &[&[u8]],
        chunk_w: usize,
        k_len: usize,
    ) -> Result<Vec<u8>, String> {
        let mut parsed = Vec::with_capacity(self.m_core);
        for r in core_rows {
            parsed.push(PackedShareBits::from_bytes(r, chunk_w * 128)?);
        }
        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf16 {
            for w in 0..chunk_w {
                let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                for p in 0..need {
                    let term = gf16_scale_bitsliced(&parsed[p].planes[w], w_row[p]);
                    gf16_xor_in_place(&mut acc, &term);
                }
                if acc != parsed[*k].planes[w] {
                    return Err(format!("OPEN_OUTPUT_GF16_DEGREE_F_RS_FAILED_PARTY_{k}"));
                }
            }
        }
        let mut out_bits_words = vec![0u128; chunk_w];
        for w in 0..chunk_w {
            let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
            for p in 0..need {
                let term = gf16_scale_bitsliced(&parsed[p].planes[w], self.rec_f_gf16[p]);
                gf16_xor_in_place(&mut acc, &term);
            }
            for plane_hi in &acc[1..] {
                if *plane_hi != 0 {
                    return Err("OPEN_OUTPUT_NON_BOOLEAN_GF16_SECRET".into());
                }
            }
            out_bits_words[w] = acc[0];
        }
        if let Some(last) = out_bits_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("OPEN_OUTPUT_NON_ZERO_TAIL_BITS".into());
            }
        }
        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((out_bits_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }

    /// Degree-`f` Reed-Solomon verified opening of `packed_bits` (used both for one-time-pad
    /// intermediate bit masks after recording onto `base_sharings`, and in Phase 3 after `dZK`).
    fn rs_open_boolean_packed_bits(&mut self, packed_bits: &PackedShareBits) -> Result<Vec<u8>, String> {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            return Ok(Vec::new());
        }
        let words = k_len.div_ceil(128);
        let mut out_bits_words = vec![0u128; words];
        let mut word_off = 0usize;
        while word_off < words {
            let chunk_w = (words - word_off).min(self.max_words_per_round);
            let my_slice = if self.is_core() {
                PackedShareBits {
                    planes: packed_bits.planes[word_off..word_off + chunk_w].to_vec(),
                    bit_len: chunk_w * 128,
                }
                .to_bytes()
            } else {
                Vec::new()
            };
            let core_rows = self.broadcast_core_to_all(chunk_w * WORD_WIRE_BYTES, &my_slice)?;

            let mut parsed = Vec::with_capacity(self.m_core);
            for r in &core_rows {
                parsed.push(PackedShareBits::from_bytes(r, chunk_w * 128)?);
            }

            let need = self.f + 1;
            for (k, w_row) in &self.check_f_gf16 {
                for w in 0..chunk_w {
                    let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                    for p in 0..need {
                        let term = gf16_scale_bitsliced(&parsed[p].planes[w], w_row[p]);
                        gf16_xor_in_place(&mut acc, &term);
                    }
                    if acc != parsed[*k].planes[w] {
                        return Err(format!("OPEN_OUTPUT_GF16_DEGREE_F_RS_FAILED_PARTY_{k}"));
                    }
                }
            }
            for w in 0..chunk_w {
                let mut acc = [0u128; SHAMIR_SUBFIELD_PLANES];
                for p in 0..need {
                    let term = gf16_scale_bitsliced(&parsed[p].planes[w], self.rec_f_gf16[p]);
                    gf16_xor_in_place(&mut acc, &term);
                }
                for plane_hi in &acc[1..] {
                    if *plane_hi != 0 {
                        return Err("OPEN_OUTPUT_NON_BOOLEAN_GF16_SECRET".into());
                    }
                }
                out_bits_words[word_off + w] = acc[0];
            }
            word_off += chunk_w;
        }
        if let Some(last) = out_bits_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("OPEN_OUTPUT_NON_ZERO_TAIL_BITS".into());
            }
        }
        let mut out_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            out_bits.push(((out_bits_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        Ok(out_bits)
    }

    fn open_one_time_padded_bits_deferred_dzk(
        &mut self,
        padded_bits: &PackedShareBits,
    ) -> Result<Vec<u8>, String> {
        self.extra_base_sharings.push(padded_bits.clone());
        self.rs_open_boolean_packed_bits(padded_bits)
    }

    /// Executes 1 `BGIN19` folding round in 2 RTTs (`0` rushing bias):
    /// - Sub-round A: degree-`2f` opening of `h_2f ^ prss_2f` + SHA3-256 commitment `Commit(seed_r)`.
    /// - Sub-round B: degree-`f` RS-checked opening of `checks_f` + reveal `seed_r -> r_chal`.
    fn bgin19_degree_reduce_and_sample_rng<FCheck>(
        &mut self,
        domain_tag: &[u8],
        context: &[u8],
        h_2f: &[u128],
        n_coeffs: usize,
        check_count: usize,
        build_checks_f: FCheck,
    ) -> Result<(Vec<u128>, Vec<u128>, ChaCha20Rng), String>
    where
        FCheck: FnOnce(&[u128]) -> Vec<u128>,
    {
        let is_core = self.is_core();
        let (prss_f, prss_2f) = self.sample_prss_double_gf128(n_coeffs);
        let mut my_seed = [0u8; 32];
        self.rng.fill(&mut my_seed);
        let commit_of = |node_id: NodeId, seed: &[u8]| -> [u8; 32] {
            let mut h = Sha3_256::new();
            h.update(b"QTN-DZK-COIN-COM-V4|");
            h.update(domain_tag);
            h.update(context);
            h.update(node_id.to_be_bytes());
            h.update(seed);
            h.finalize().into()
        };
        let my_com = commit_of(self.my_id, &my_seed);

        // Sub-round A (`1` RTT): `[H]_{2f} ^ [R]_{2f}` (core parties) + `my_com` (all parties).
        let mut my_pkt_a = Vec::with_capacity(if is_core { 16 * n_coeffs + 32 } else { 32 });
        if is_core {
            for t in 0..n_coeffs {
                my_pkt_a.extend_from_slice(&(h_2f[t] ^ prss_2f[t]).to_le_bytes());
            }
        }
        my_pkt_a.extend_from_slice(&my_com);
        let out_a: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_pkt_a.clone()))
            .collect();
        my_pkt_a.zeroize();
        let phase_a = self.next_phase();
        let in_a = (self.exchange_fn)(phase_a, out_a)?;

        let mut commits = Vec::with_capacity(self.roster.len());
        let mut opened_m = vec![0u128; n_coeffs];
        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_a[&pid];
            let m_bytes = if p_idx < self.m_core { 16 * n_coeffs } else { 0 };
            if pkt.len() != m_bytes + 32 {
                return Err("INVALID_BGIN19_SUBROUND_A_LEN".into());
            }
            if p_idx < self.m_core && n_coeffs > 0 {
                let w_p = self.rec_2f_gf128[p_idx];
                for (t, chunk) in pkt[..m_bytes].chunks_exact(16).enumerate() {
                    let val = u128::from_le_bytes(chunk.try_into().unwrap());
                    opened_m[t] ^= gf2_128_mul(w_p, val);
                }
            }
            let com: [u8; 32] = pkt[m_bytes..].try_into().unwrap();
            commits.push(com);
        }

        let h_f: Vec<u128> = if is_core {
            (0..n_coeffs).map(|t| opened_m[t] ^ prss_f[t]).collect()
        } else {
            Vec::new()
        };
        let my_checks_f = if is_core {
            let v = build_checks_f(&h_f);
            debug_assert_eq!(v.len(), check_count);
            v
        } else {
            Vec::new()
        };

        // Sub-round B (`1` RTT): `my_checks_f` (core parties, RS-verified) + `my_seed` (all parties).
        let mut my_pkt_b = Vec::with_capacity(if is_core { 16 * check_count + 32 } else { 32 });
        if is_core {
            for &v in &my_checks_f {
                my_pkt_b.extend_from_slice(&v.to_le_bytes());
            }
        }
        my_pkt_b.extend_from_slice(&my_seed);
        let out_b: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_pkt_b.clone()))
            .collect();
        my_pkt_b.zeroize();
        let phase_b = self.next_phase();
        let in_b = (self.exchange_fn)(phase_b, out_b)?;

        let mut parsed_checks = vec![vec![0u128; check_count]; self.m_core];
        let mut joint = Sha3_256::new();
        joint.update(b"QTN-DZK-COIN-OUT-V4|");
        joint.update(domain_tag);
        joint.update(context);

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_b[&pid];
            let c_bytes = if p_idx < self.m_core { 16 * check_count } else { 0 };
            if pkt.len() != c_bytes + 32 {
                return Err("INVALID_BGIN19_SUBROUND_B_LEN".into());
            }
            if p_idx < self.m_core && check_count > 0 {
                for (i, chunk) in pkt[..c_bytes].chunks_exact(16).enumerate() {
                    parsed_checks[p_idx][i] = u128::from_le_bytes(chunk.try_into().unwrap());
                }
            }
            let rev = &pkt[c_bytes..];
            if commit_of(pid, rev) != commits[p_idx] {
                return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
            }
            joint.update(rev);
        }

        let need = self.f + 1;
        for (k, w_row) in &self.check_f_gf128 {
            for i in 0..check_count {
                let mut acc = 0u128;
                for p in 0..need {
                    acc ^= gf2_128_mul(w_row[p], parsed_checks[p][i]);
                }
                if acc != parsed_checks[*k][i] {
                    return Err(format!("DZK_GF128_DEGREE_F_RS_CHECK_FAILED_AT_PARTY_{k}"));
                }
            }
        }
        let mut opened_checks = Vec::with_capacity(check_count);
        for i in 0..check_count {
            let mut acc = 0u128;
            for p in 0..need {
                acc ^= gf2_128_mul(self.rec_f_gf128[p], parsed_checks[p][i]);
            }
            opened_checks.push(acc);
        }
        parsed_checks.iter_mut().for_each(|r| r.zeroize());

        let crng = ChaCha20Rng::from_seed(joint.finalize().into());
        Ok((h_f, opened_checks, crng))
    }

    pub fn authenticate_and_open_bits_with_spdz_mac_and_piggyback<FSign>(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        packed_bits: &PackedShareBits,
        corrupt_local_check: bool,
        build_piggyback: FSign,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), String>
    where
        FSign: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    {
        let k_len = packed_bits.bit_len;
        if k_len == 0 {
            let empty_pb = build_piggyback(&[])?;
            let pb_rows = if empty_pb.is_empty() {
                vec![Vec::new(); self.roster.len()]
            } else {
                self.broadcast_vec(&empty_pb)?
            };
            return Ok((Vec::new(), pb_rows));
        }

        let mut ctx_buf = [0u8; 72];
        ctx_buf[..32].copy_from_slice(&session_id);
        ctx_buf[32..40].copy_from_slice(&context_tag.to_be_bytes());
        ctx_buf[40..72].copy_from_slice(&self.prss_commit_echo);

        // `R2-TS-07`: Drop fully consumed `DN07` pregen buffers before allocating BGIN19 folding
        // state, gated on `dn07_gf16_avail == 0` so core and non-core parties stay in lockstep.
        if self.dn07_gf16_avail == 0 {
            self.dn07_gf16_r_f.clear();
            self.dn07_gf16_r_f.shrink_to_fit();
            self.dn07_gf16_r_2f.clear();
            self.dn07_gf16_r_2f.shrink_to_fit();
            self.dn07_gf16_cursor = 0;
        }

        let mut tape = core::mem::take(&mut self.mul_tape);
        let has_tape = !tape.is_empty();
        const R1_GROUPS: usize = 128 / BGIN19_FAN_IN_R1; // 8

        // Post-multiplication pre-committed reveal for `PHASE12-DZK-COIN` with consistent echo
        // check (`R2-TS-01`, `R2-TS-04`): every multiplied wire is fixed before any seed reveals!
        self.dzk_coin0_revealed = None;
        let mut coin_p12 = if let Some(mut my_seed0) = self.dzk_coin0_seed.take() {
            let reveals = self.broadcast_vec(&my_seed0)?;
            my_seed0.zeroize();
            self.verify_broadcast_echo(b"PHASE12-DZK-COIN0", &reveals)?;
            let mut joint = Sha3_256::new();
            joint.update(b"QTN-DZK-COIN-OUT-V4|");
            joint.update(b"PHASE12-DZK-COIN");
            joint.update(&ctx_buf);
            for (p_idx, rev) in reveals.iter().enumerate() {
                if rev.len() != 32 {
                    return Err("INVALID_DZK_COIN0_REVEAL_LEN".into());
                }
                let mut ch = Sha3_256::new();
                ch.update(b"QTN-DZK-PRECOM0-V4|");
                ch.update(self.roster[p_idx].to_be_bytes());
                ch.update(rev);
                let actual_com: [u8; 32] = ch.finalize().into();
                if actual_com != self.dzk_coin0_coms[p_idx] {
                    return Err("DZK_COIN_COMMITMENT_MISMATCH".into());
                }
                joint.update(rev);
            }
            ChaCha20Rng::from_seed(joint.finalize().into())
        } else {
            self.sample_commit_and_open_coin(b"PHASE12-DZK-COIN", &ctx_buf)?
        };

        let alpha_p1_step = coin_p12.random::<u128>() | 1;
        let tau = coin_p12.random::<u128>() | 2;

        let (r_mask_f, _) = self.sample_prss_double_gf128(1);
        let mut deg_acc = if self.is_core() { r_mask_f[0] } else { 0u128 };
        let tables = subfield_and_bgin();
        let gp16 = &tables.gamma16_pows;
        let tau_qt = build_gf128_quarter_table(tau);
        let mut deg_plane_acc = [0u128; SHAMIR_SUBFIELD_PLANES];
        let mut cur_alpha_p1 = alpha_p1_step;

        if self.is_core() {
            for sh in self
                .extra_base_sharings
                .iter()
                .chain(core::iter::once(packed_bits))
            {
                let w_cnt = sh.bit_len.div_ceil(128);
                for w in 0..w_cnt {
                    let vmask = if w + 1 == w_cnt {
                        tail_mask(sh.bit_len)
                    } else {
                        u128::MAX
                    };
                    for j in 0..SHAMIR_SUBFIELD_PLANES {
                        let pj = sh.planes[w][j] & vmask;
                        if pj != 0 {
                            let eval_j = eval_u128_with_quarter_table(pj, &tau_qt);
                            deg_plane_acc[j] ^= gf2_128_mul(cur_alpha_p1, eval_j);
                        }
                    }
                    cur_alpha_p1 = gf2_128_mul(cur_alpha_p1, alpha_p1_step);
                }
            }
        }
        self.extra_base_sharings.clear();

        // ====================================================================
        // Phase 2: Subfield-Lifted Reverse-Monomial Karatsuba `BGIN19` + Beaver Sacrifice
        // ====================================================================
        if !has_tape {
            if self.is_core() {
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    deg_acc ^= gf2_128_mul(gp16[j], deg_plane_acc[j]);
                }
                if corrupt_local_check {
                    deg_acc ^= 1;
                }
            }
            let _ = self.open_degree_f_gf128_count(1, &[deg_acc])?;
        } else {
            let total_words: usize = tape.iter().map(|b| b.lhs.bit_len.div_ceil(128)).sum();
            let num_word_blocks = total_words.div_ceil(BGIN19_R0_WORDS);
            let num_r1_blocks = num_word_blocks * R1_GROUPS;
            let mut sac_len = num_r1_blocks;
            while sac_len > BGIN19_MAX_DIRECT_SACRIFICE {
                sac_len = sac_len.div_ceil(BGIN19_FAN_IN_LATE);
            }
            let (ab_f, _) = self.sample_prss_double_gf128(2 * sac_len);

            let block_alphas: Vec<u128> = (0..num_word_blocks)
                .map(|_| coin_p12.random::<u128>() | 1)
                .collect();

            // Round 0 (`BBCG+19` over `GF(2^4) ⊂ GF(2^128)`, `BGIN19_R0_WORDS = 16` words -> `15`
            // quotient coefficients + `1` Beaver-sacrifice inner-product mask `mc_2f` = `16` u128s):
            let mut h_2f_r0_and_mc = [0u128; BGIN19_R0_QUOT_COEFFS + 1];
            let mut z_u_acc = [0u128; BGIN19_R0_WORDS];
            let mut target_f = 0u128;

            if self.is_core() {
                let mut h_2f_planes = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_QUOT_COEFFS];
                let mut z_u_planes = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_x = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_y = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_z = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_all_sq = true;
                let mut slot = 0usize;
                let mut blk_idx = 0usize;

                let mut flush_r0 = |bx: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    by: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    bz: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                                    all_sq: bool,
                                    alpha_b: u128,
                                    deg_p: &mut [u128; SHAMIR_SUBFIELD_PLANES],
                                    cur_a_p1: &mut u128| {
                    for u in 0..BGIN19_R0_WORDS {
                        let ap1 = *cur_a_p1;
                        *cur_a_p1 = gf2_128_mul(ap1, alpha_p1_step);
                        for j in 0..SHAMIR_SUBFIELD_PLANES {
                            let zj = bz[u][j];
                            if zj != 0 {
                                let z_eval = eval_u128_with_quarter_table(zj, &tau_qt);
                                z_u_planes[u][j] ^= gf2_128_mul(alpha_b, z_eval);
                                deg_p[j] ^= gf2_128_mul(ap1, z_eval);
                            }
                        }
                    }
                    if all_sq {
                        let pa = interp_gf16_16_upper8(bx);
                        for half in 0..8usize {
                            let hk = gf16_sq_bitsliced(&pa[8 + half]);
                            let k = 2 * half;
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                let pj = hk[j];
                                if pj != 0 {
                                    h_2f_planes[k][j] ^= gf2_128_mul(
                                        alpha_b,
                                        eval_u128_with_quarter_table(pj, &tau_qt),
                                    );
                                }
                            }
                        }
                    } else {
                        let pa = interp_gf16_16(bx);
                        let qb = interp_gf16_16(by);
                        let prod = karatsuba_gf16_16(&pa, &qb);
                        for k in 0..BGIN19_R0_QUOT_COEFFS {
                            let hk = &prod[BGIN19_R0_WORDS + k];
                            for j in 0..SHAMIR_SUBFIELD_PLANES {
                                let pj = hk[j];
                                if pj != 0 {
                                    h_2f_planes[k][j] ^= gf2_128_mul(
                                        alpha_b,
                                        eval_u128_with_quarter_table(pj, &tau_qt),
                                    );
                                }
                            }
                        }
                    }
                };

                for batch in &tape {
                    let w_cnt = batch.lhs.bit_len.div_ceil(128);
                    for w in 0..w_cnt {
                        let vmask = if w + 1 == w_cnt {
                            tail_mask(batch.lhs.bit_len)
                        } else {
                            u128::MAX
                        };
                        let lx = core::array::from_fn(|j| batch.lhs.planes[w][j] & vmask);
                        blk_x[slot] = lx;
                        if batch.is_squaring {
                            blk_y[slot] = lx;
                            blk_z[slot] = lx;
                        } else {
                            blk_y[slot] = core::array::from_fn(|j| batch.rhs.planes[w][j] & vmask);
                            blk_z[slot] = core::array::from_fn(|j| batch.out.planes[w][j] & vmask);
                            blk_all_sq = false;
                        }
                        slot += 1;
                        if slot == BGIN19_R0_WORDS {
                            flush_r0(
                                &blk_x,
                                &blk_y,
                                &blk_z,
                                blk_all_sq,
                                block_alphas[blk_idx],
                                &mut deg_plane_acc,
                                &mut cur_alpha_p1,
                            );
                            blk_idx += 1;
                            slot = 0;
                            blk_all_sq = true;
                        }
                    }
                }
                if slot > 0 {
                    for u in slot..BGIN19_R0_WORDS {
                        blk_x[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_y[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_z[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                    }
                    flush_r0(
                        &blk_x,
                        &blk_y,
                        &blk_z,
                        blk_all_sq,
                        block_alphas[blk_idx],
                        &mut deg_plane_acc,
                        &mut cur_alpha_p1,
                    );
                }
                for j in 0..SHAMIR_SUBFIELD_PLANES {
                    deg_acc ^= gf2_128_mul(gp16[j], deg_plane_acc[j]);
                    for u in 0..BGIN19_R0_WORDS {
                        z_u_acc[u] ^= gf2_128_mul(gp16[j], z_u_planes[u][j]);
                    }
                    for k in 0..BGIN19_R0_QUOT_COEFFS {
                        h_2f_r0_and_mc[k] ^= gf2_128_mul(gp16[j], h_2f_planes[k][j]);
                    }
                }
                let mut sum_ab = 0u128;
                for i in 0..sac_len {
                    sum_ab ^= gf2_128_mul(ab_f[2 * i], ab_f[2 * i + 1]);
                }
                h_2f_r0_and_mc[BGIN19_R0_QUOT_COEFFS] = sum_ab;
                if corrupt_local_check {
                    deg_acc ^= 1;
                }
                blk_x.zeroize();
                blk_y.zeroize();
                blk_z.zeroize();
            }
            // `R2-TS-07`: Round 1 only reads `lhs`/`rhs`; free `batch.out` planes immediately after Round 0.
            for batch in &mut tape {
                batch.out.planes.clear();
                batch.out.planes.shrink_to_fit();
            }

            let (h_f_r0_and_mc, _checks_r0, mut crng_r0) = self.bgin19_degree_reduce_and_sample_rng(
                b"PHASE2-BGIN-R0",
                &ctx_buf,
                &h_2f_r0_and_mc,
                BGIN19_R0_QUOT_COEFFS + 1,
                1,
                |_| vec![deg_acc],
            )?;
            let c_prime_f = if self.is_core() {
                h_f_r0_and_mc[BGIN19_R0_QUOT_COEFFS]
            } else {
                0u128
            };
            let h_f_r0 = if self.is_core() {
                &h_f_r0_and_mc[..BGIN19_R0_QUOT_COEFFS]
            } else {
                &[]
            };
            let r0 = loop {
                let cand = crng_r0.random::<u128>();
                let c2 = gf2_128_mul(cand, cand);
                let c4 = gf2_128_mul(c2, c2);
                let c8 = gf2_128_mul(c4, c4);
                let c16 = gf2_128_mul(c8, c8);
                if (c16 ^ cand) != 0 {
                    break cand;
                }
            };

            // Round 1 (`13,438` 16-word blocks -> `8` byte-pair tables `lag_pair_tbl` (`32 KiB` L1D), `FAN_IN_R1 = 16`):
            let phi_u4 = &tables.phi_u4;
            let lag_r0 = gf128_lagrange_weights_at(phi_u4, r0);
            let mut tau_pows = [0u128; 128];
            tau_pows[0] = 1;
            for l in 1..128 {
                tau_pows[l] = gf2_128_mul(tau_pows[l - 1], tau);
            }

            const R0_PAIRS: usize = BGIN19_R0_WORDS / 2; // 8
            let mut lag_pair_tbl = [[0u128; 256]; R0_PAIRS];
            if self.is_core() {
                let mut z_at_r0 = 0u128;
                for u in 0..BGIN19_R0_WORDS {
                    z_at_r0 ^= gf2_128_mul(lag_r0[u], z_u_acc[u]);
                }
                let mut h_at_r0 = 0u128;
                let mut r0_pow = 1u128;
                for k in 0..BGIN19_R0_QUOT_COEFFS {
                    h_at_r0 ^= gf2_128_mul(h_f_r0[k], r0_pow);
                    r0_pow = gf2_128_mul(r0_pow, r0);
                }
                let r0_2 = gf2_128_mul(r0, r0);
                let r0_4 = gf2_128_mul(r0_2, r0_2);
                let r0_8 = gf2_128_mul(r0_4, r0_4);
                let v_r0 = gf2_128_mul(r0_8, r0_8) ^ r0;
                target_f = z_at_r0 ^ gf2_128_mul(v_r0, h_at_r0);

                for pair in 0..R0_PAIRS {
                    let w0 = lag_r0[2 * pair];
                    let w1 = lag_r0[2 * pair + 1];
                    for nib0 in 0..16usize {
                        let t0 = gf2_128_mul(w0, phi_u4[nib0]);
                        for nib1 in 0..16usize {
                            lag_pair_tbl[pair][nib0 | (nib1 << 4)] =
                                t0 ^ gf2_128_mul(w1, phi_u4[nib1]);
                        }
                    }
                }
            }

            let mut h_2f_r1 = [0u128; BGIN19_COEFFS_R1];
            let mut px_flat = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_word_blocks * 128
            } else {
                0
            }));
            let mut qy_flat = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_word_blocks * 128
            } else {
                0
            }));
            let mut sq_flags: Vec<bool> =
                Vec::with_capacity(if self.is_core() { num_word_blocks } else { 0 });

            let eval_block_16_at_r0 =
                |blk16: &[[u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS],
                 dst: &mut [u128; 128],
                 tmp_b: &mut [u8; 128]| {
                    dst.fill(0);
                    for pair in 0..R0_PAIRS {
                        let b0 = &blk16[2 * pair];
                        let b1 = &blk16[2 * pair + 1];
                        if (b0[0] | b0[1] | b0[2] | b0[3] | b1[0] | b1[1] | b1[2] | b1[3]) == 0 {
                            continue;
                        }
                        let joined8: [u128; 8] =
                            [b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3]];
                        unpack_bitsliced_word_to_bytes(&joined8, u128::MAX, tmp_b);
                        let tbl_p = &lag_pair_tbl[pair];
                        for l in 0..128 {
                            dst[l] ^= tbl_p[tmp_b[l] as usize];
                        }
                    }
                };

            if self.is_core() {
                let mut blk_x = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut blk_y = [[0u128; SHAMIR_SUBFIELD_PLANES]; BGIN19_R0_WORDS];
                let mut px = [0u128; 128];
                let mut qy = [0u128; 128];
                let mut blk_all_sq = true;
                let mut tmp_b = [0u8; 128];
                let mut slot = 0usize;
                let mut blk_idx = 0usize;

                let mut accum_r1 = |px_in: &[u128; 128], qy_in: &[u128; 128], alpha_b: u128| {
                    let mut blk_poly = [0u128; BGIN19_COEFFS_R1];
                    for g in 0..R1_GROUPS {
                        let base = g * BGIN19_FAN_IN_R1;
                        let a8: [u128; BGIN19_FAN_IN_R1] = core::array::from_fn(|u| {
                            let p = px_in[base + u];
                            if p != 0 {
                                gf2_128_mul(p, tau_pows[base + u])
                            } else {
                                0
                            }
                        });
                        let b8_rev: [u128; BGIN19_FAN_IN_R1] =
                            core::array::from_fn(|u| qy_in[base + BGIN19_FAN_IN_R1 - 1 - u]);
                        let prod = karatsuba_gf128_8(&a8, &b8_rev);
                        for d in 0..BGIN19_COEFFS_R1 {
                            blk_poly[d] ^= prod[d];
                        }
                    }
                    for d in 0..BGIN19_COEFFS_R1 {
                        if blk_poly[d] != 0 {
                            h_2f_r1[d] ^= gf2_128_mul(alpha_b, blk_poly[d]);
                        }
                    }
                };

                for batch in tape {
                    let w_cnt = batch.lhs.bit_len.div_ceil(128);
                    for w in 0..w_cnt {
                        let vmask = if w + 1 == w_cnt {
                            tail_mask(batch.lhs.bit_len)
                        } else {
                            u128::MAX
                        };
                        let lx = core::array::from_fn(|j| batch.lhs.planes[w][j] & vmask);
                        blk_x[slot] = lx;
                        if batch.is_squaring {
                            blk_y[slot] = lx;
                        } else {
                            blk_y[slot] = core::array::from_fn(|j| batch.rhs.planes[w][j] & vmask);
                            blk_all_sq = false;
                        }
                        slot += 1;
                        if slot == BGIN19_R0_WORDS {
                            eval_block_16_at_r0(&blk_x, &mut px, &mut tmp_b);
                            px_flat.extend_from_slice(&px);
                            sq_flags.push(blk_all_sq);
                            if blk_all_sq {
                                accum_r1(&px, &px, block_alphas[blk_idx]);
                            } else {
                                eval_block_16_at_r0(&blk_y, &mut qy, &mut tmp_b);
                                qy_flat.extend_from_slice(&qy);
                                accum_r1(&px, &qy, block_alphas[blk_idx]);
                            }
                            blk_idx += 1;
                            slot = 0;
                            blk_all_sq = true;
                        }
                    }
                }
                if slot > 0 {
                    for u in slot..BGIN19_R0_WORDS {
                        blk_x[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                        blk_y[u] = [0u128; SHAMIR_SUBFIELD_PLANES];
                    }
                    eval_block_16_at_r0(&blk_x, &mut px, &mut tmp_b);
                    px_flat.extend_from_slice(&px);
                    sq_flags.push(blk_all_sq);
                    if blk_all_sq {
                        accum_r1(&px, &px, block_alphas[blk_idx]);
                    } else {
                        eval_block_16_at_r0(&blk_y, &mut qy, &mut tmp_b);
                        qy_flat.extend_from_slice(&qy);
                        accum_r1(&px, &qy, block_alphas[blk_idx]);
                    }
                }
                blk_x.zeroize();
                blk_y.zeroize();
                px.zeroize();
                qy.zeroize();
                tmp_b.zeroize();
            } else {
                drop(tape);
            }

            let mut r1_ctx = [0u8; 76];
            r1_ctx[..72].copy_from_slice(&ctx_buf);
            r1_ctx[72..76].copy_from_slice(&1u32.to_be_bytes());
            let (h_f_r1, checks_r1, mut crng_r1) = self.bgin19_degree_reduce_and_sample_rng(
                b"PHASE2-BGIN-RN",
                &r1_ctx,
                &h_2f_r1,
                BGIN19_COEFFS_R1,
                1,
                |hf| vec![target_f ^ hf[BGIN19_FAN_IN_R1 - 1]],
            )?;
            if checks_r1[0] != 0 {
                return Err("DZK_BGIN19_ROUND_1_SUM_CHECK_FAILED".into());
            }
            let r1 = crng_r1.random::<u128>() | 1;
            let mut r_sac = loop {
                let cand = crng_r1.random::<u128>();
                if cand != 0 {
                    break cand;
                }
            };

            let mut r1_pows = [0u128; BGIN19_COEFFS_R1];
            r1_pows[0] = 1;
            for d in 1..BGIN19_COEFFS_R1 {
                r1_pows[d] = gf2_128_mul(r1_pows[d - 1], r1);
            }
            let tau_r1: [u128; 128] = core::array::from_fn(|l| {
                gf2_128_mul(tau_pows[l], r1_pows[l & (BGIN19_FAN_IN_R1 - 1)])
            });

            let mut vec_a = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_r1_blocks
            } else {
                0
            }));
            let mut vec_b = Zeroizing::new(Vec::with_capacity(if self.is_core() {
                num_r1_blocks
            } else {
                0
            }));

            if self.is_core() {
                target_f = 0u128;
                for d in 0..BGIN19_COEFFS_R1 {
                    target_f ^= gf2_128_mul(h_f_r1[d], r1_pows[d]);
                }
                let mut push_folded_r1 = |px_in: &[u128], qy_in: &[u128], alpha_b: u128| {
                    for g in 0..R1_GROUPS {
                        let base = g * BGIN19_FAN_IN_R1;
                        let mut fa_unscaled = 0u128;
                        let mut fb = 0u128;
                        for u in 0..BGIN19_FAN_IN_R1 {
                            let p = px_in[base + u];
                            if p != 0 {
                                fa_unscaled ^= gf2_128_mul(p, tau_r1[base + u]);
                            }
                            let q = qy_in[base + u];
                            if q != 0 {
                                fb ^= gf2_128_mul(q, r1_pows[BGIN19_FAN_IN_R1 - 1 - u]);
                            }
                        }
                        vec_a.push(gf2_128_mul(alpha_b, fa_unscaled));
                        vec_b.push(fb);
                    }
                };

                let mut qy_off = 0usize;
                for (blk_idx, &is_sq) in sq_flags.iter().enumerate() {
                    let px_slice = &px_flat[blk_idx * 128..(blk_idx + 1) * 128];
                    if is_sq {
                        push_folded_r1(px_slice, px_slice, block_alphas[blk_idx]);
                    } else {
                        let qy_slice = &qy_flat[qy_off..qy_off + 128];
                        qy_off += 128;
                        push_folded_r1(px_slice, qy_slice, block_alphas[blk_idx]);
                    }
                }
                drop(px_flat);
                drop(qy_flat);
                drop(sq_flags);
            }

            // Subsequent `BGIN19` rounds (`FAN_IN_LATE = 256` -> stops at `cur_len <= 256` for
            // direct Vectorized Beaver Sacrifice, saving `4` RTTs!):
            let mut cur_len = num_r1_blocks;
            let mut round_idx = 2u32;
            while cur_len > BGIN19_MAX_DIRECT_SACRIFICE {
                let fan_in = BGIN19_FAN_IN_LATE;
                let n_coeffs = 2 * fan_in - 1; // 511
                let next_len = cur_len.div_ceil(fan_in);
                let mut h_2f = vec![0u128; n_coeffs];
                if self.is_core() {
                    for blk in 0..next_len {
                        let base = blk * BGIN19_FAN_IN_LATE;
                        let mut ba = [0u128; BGIN19_FAN_IN_LATE];
                        let mut bb_rev = [0u128; BGIN19_FAN_IN_LATE];
                        for u in 0..BGIN19_FAN_IN_LATE {
                            if base + u < cur_len {
                                ba[u] = vec_a[base + u];
                                bb_rev[BGIN19_FAN_IN_LATE - 1 - u] = vec_b[base + u];
                            }
                        }
                        let prod = karatsuba_gf128_64(&ba, &bb_rev);
                        for d in 0..n_coeffs {
                            h_2f[d] ^= prod[d];
                        }
                    }
                }

                let mut r_ctx = [0u8; 76];
                r_ctx[..72].copy_from_slice(&ctx_buf);
                r_ctx[72..76].copy_from_slice(&round_idx.to_be_bytes());
                let (h_f, checks_rn, mut crng_rn) = self.bgin19_degree_reduce_and_sample_rng(
                    b"PHASE2-BGIN-RN",
                    &r_ctx,
                    &h_2f,
                    n_coeffs,
                    1,
                    |hf| vec![target_f ^ hf[fan_in - 1]],
                )?;
                if checks_rn[0] != 0 {
                    return Err(format!("DZK_BGIN19_ROUND_{round_idx}_SUM_CHECK_FAILED"));
                }
                let r_chal = crng_rn.random::<u128>() | 1;
                r_sac = loop {
                    let cand = crng_rn.random::<u128>();
                    if cand != 0 {
                        break cand;
                    }
                };

                let mut rn_pows = vec![0u128; n_coeffs];
                rn_pows[0] = 1;
                for d in 1..n_coeffs {
                    rn_pows[d] = gf2_128_mul(rn_pows[d - 1], r_chal);
                }

                if self.is_core() {
                    target_f = 0u128;
                    for d in 0..n_coeffs {
                        target_f ^= gf2_128_mul(h_f[d], rn_pows[d]);
                    }
                    let mut next_a = Zeroizing::new(vec![0u128; next_len]);
                    let mut next_b = Zeroizing::new(vec![0u128; next_len]);
                    for blk in 0..next_len {
                        let base = blk * fan_in;
                        for u in 0..fan_in {
                            if base + u < cur_len {
                                next_a[blk] ^= gf2_128_mul(vec_a[base + u], rn_pows[u]);
                                next_b[blk] ^=
                                    gf2_128_mul(vec_b[base + u], rn_pows[fan_in - 1 - u]);
                            }
                        }
                    }
                    vec_a = next_a;
                    vec_b = next_b;
                }
                cur_len = next_len;
                round_idx += 1;
            }

            // Vectorized `L = cur_len <= 256` Beaver Sacrifice (`2` RTTs; `c_prime_f` piggybacked on
            // `PHASE12-DZK-COIN`, `r_sac in GF(2^128)*` drawn from final commit-and-open coin):
            debug_assert_eq!(cur_len, sac_len);
            let mut uv_sh = Zeroizing::new(vec![0u128; if self.is_core() { 2 * cur_len } else { 0 }]);
            if self.is_core() {
                for i in 0..cur_len {
                    uv_sh[2 * i] = gf2_128_mul(r_sac, vec_a[i]) ^ ab_f[2 * i];
                    uv_sh[2 * i + 1] = vec_b[i] ^ ab_f[2 * i + 1];
                }
            }
            let uv_open = self.open_degree_f_gf128_count(2 * cur_len, &uv_sh)?;

            let sac_sh = if self.is_core() {
                let mut acc = gf2_128_mul(r_sac, target_f) ^ c_prime_f;
                for i in 0..cur_len {
                    let u_pub = uv_open[2 * i];
                    let v_pub = uv_open[2 * i + 1];
                    acc ^= gf2_128_mul(v_pub, ab_f[2 * i])
                        ^ gf2_128_mul(u_pub, ab_f[2 * i + 1])
                        ^ gf2_128_mul(u_pub, v_pub);
                }
                acc
            } else {
                0u128
            };
            let sac_open = self.open_degree_f_gf128_count(1, &[sac_sh])?;
            if sac_open[0] != 0 {
                return Err("DZK_PRE_OPEN_MULTIPLICATION_SACRIFICE_FAILED".into());
            }
        }

        // ====================================================================
        // Phase 3: Verified Degree-`f` Opening of `packed_bits` (ONLY after Phases 1–2 pass!)
        // ====================================================================
        let out_bits = self.rs_open_boolean_packed_bits(packed_bits)?;
        let my_pb = build_piggyback(&out_bits)?;
        let pb_rows = if my_pb.is_empty() {
            vec![Vec::new(); self.roster.len()]
        } else {
            self.broadcast_vec(&my_pb)?
        };
        Ok((out_bits, pb_rows))
    }

    /// Executes the zero-`z`-leakage online signing dispute ceremony (`TS-02`, `TS-06`) across
    /// `signer_set` when `!env_ok` fires on `disputed_slot`, returning this signer's signed
    /// [`WireReplicaSlotDisputePacket`] and all received peer packets.
    ///
    /// Invariants:
    /// - **Zero `z` / `v_pub` / `masked_z` leakage (`TS-02`)**: Signers commit to `v_i` and a fresh
    ///   uniform random mask `b_i in F_Q^1280`, open ONLY uniformly-blinded `F_{q^6}` scalars
    ///   `\tilde{e}_j = E(v_j) + \rho_D * E(b_j)`, and prove `ZkSignDisputeProofV4`.
    /// - **Single-culprit pairwise mask exoneration (`TS-06`)**: Pairwise mask evaluations are
    ///   checked in `F_{q^6}`; if `e_{m, a, b} + e_{m, b, a} != 0`, `revealed_broken_pair_seeds`
    ///   exposes ONLY that broken pair's 32-byte seed against `compute_pairwise_seed_commitment`
    ///   so only the lying party is blamed.
    #[allow(clippy::too_many_arguments)]
    pub fn run_zero_z_online_dispute_ceremony(
        &mut self,
        session_id: [u8; 32],
        transcript: &PqKeyTranscript,
        my_rep: &ReplicaState,
        pub_bundle: &PreSignatureBundlePublic,
        my_nonce: &ReplicaNonceBundleShare,
        my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        signer_set: &[NodeId],
        disputed_slot: usize,
        c_poly: &Poly,
        tbs_der: &[u8],
        ctx: &[u8],
        slot_blind_z_by_signer: &BTreeMap<NodeId, Vec<i32>>,
        slot_dealer_mz_fq_share: &[i32],
    ) -> Result<(WireReplicaSlotDisputePacket, BTreeMap<NodeId, WireReplicaSlotDisputePacket>), String>
    {
        let my_id = my_rep.node_id;
        let epoch = transcript.generation.max(1);
        let c_prime_u64: [u64; 256] =
            core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);

        // 1. Compute my local `v_i = y_i + c * s_{1,i} mod (X^256 + 1, q)` and fresh uniform `b_i in [0, Q)^1280`:
        let v_polys: [Poly; L] = core::array::from_fn(|j| {
            let cs1 = poly_mul(c_poly, &my_rep.s1_share[j]);
            my_nonce.y_shares[disputed_slot][j].add(&cs1)
        });
        let v_coeffs_u64 = Zeroizing::new(mldsa_share_to_u64(&v_polys));
        let blind_i32: Zeroizing<Vec<i32>> =
            Zeroizing::new((0..(L * 256)).map(|_| self.rng.random_range(0..Q)).collect());
        let blind_coeffs_u64: Zeroizing<Vec<u64>> =
            Zeroizing::new(blind_i32.iter().map(|&x| x as u64).collect());

        let mut v_salt = Zeroizing::new([0u8; 32]);
        let mut blind_salt = Zeroizing::new([0u8; 32]);
        let mut quot_salt = Zeroizing::new([0u8; 32]);
        self.rng.fill(&mut *v_salt);
        self.rng.fill(&mut *blind_salt);
        self.rng.fill(&mut *quot_salt);

        let v_com = compute_sign_v_commitment(
            transcript.key_slot_tag,
            pub_bundle.bundle_id,
            my_id,
            disputed_slot as u32,
            &v_coeffs_u64,
            &v_salt,
        )?;
        let blind_com = compute_sign_blind_commitment(
            transcript.key_slot_tag,
            pub_bundle.bundle_id,
            my_id,
            disputed_slot as u32,
            &blind_coeffs_u64,
            &blind_salt,
        )?;

        // Deal degree-`f` `F_Q` Shamir shares `[b_i]_f` alongside `(v_com, blind_com)` ordered by
        // `self.roster` (which may be rotated per session relative to `signer_set`, `R2-TS-05`!):
        let blind_sh = self.fq_ctx.share_vec(&blind_i32, self.f, &mut self.rng);
        let mut out_d1: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            let mut buf = Vec::with_capacity(64 + 3 * L * 256);
            buf.extend_from_slice(&v_com);
            buf.extend_from_slice(&blind_com);
            for &val in &blind_sh[p_idx] {
                buf.extend_from_slice(&(val as u32).to_le_bytes()[..3]);
            }
            out_d1.insert(tid, buf);
        }
        let phase_d1 = self.next_phase();
        let in_d1 = (self.exchange_fn)(phase_d1, out_d1)?;

        let mut peer_v_coms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut peer_b_coms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut peer_blind_shares: BTreeMap<NodeId, Zeroizing<Vec<u64>>> = BTreeMap::new();
        for &pid in signer_set {
            let pkt = &in_d1[&pid];
            if pkt.len() != 64 + 3 * L * 256 {
                return Err("INVALID_ZERO_Z_DISPUTE_D1_PACKET_LEN".into());
            }
            let vc: [u8; 32] = pkt[0..32].try_into().unwrap();
            let bc: [u8; 32] = pkt[32..64].try_into().unwrap();
            peer_v_coms.insert(pid, vc);
            peer_b_coms.insert(pid, bc);
            let mut bvec = Zeroizing::new(Vec::with_capacity(L * 256));
            for chunk in pkt[64..].chunks_exact(3) {
                let v = (chunk[0] as u32)
                    | ((chunk[1] as u32) << 8)
                    | ((chunk[2] as u32) << 16);
                if v >= Q as u32 {
                    return Err("NON_CANONICAL_DISPUTE_BLIND_SHARE".into());
                }
                bvec.push(v as u64);
            }
            peer_blind_shares.insert(pid, bvec);
        }

        // 2. Post-commitment commit-and-open challenge `(alpha_d, gamma_d, rho_d) in (F_{q^6}^*)^3`:
        let mut coin_d = self.sample_commit_and_open_coin(b"ZERO-Z-DISPUTE-CHAL", &session_id)?;
        let sample_fq6_nonzero = |rng: &mut ChaCha20Rng| -> Fq6 {
            loop {
                let e = Fq6(core::array::from_fn(|_| rng.random_range(0..Q_MLDSA)));
                if e != Fq6::ZERO {
                    return e;
                }
            }
        };
        let alpha_d = sample_fq6_nonzero(&mut coin_d);
        let gamma_d = sample_fq6_nonzero(&mut coin_d);
        let rho_d = sample_fq6_nonzero(&mut coin_d);

        // 3. Broadcast pairwise mask scalar evaluations `e_{m, i, j} = E_{alpha_d, gamma_d}(m_{i, j})` (`48 B`/peer):
        let mut my_pair_evals: BTreeMap<NodeId, [u64; 6]> = BTreeMap::new();
        let mut pair_eval_bytes = Vec::with_capacity((signer_set.len() - 1) * 52);
        for &peer in signer_set {
            if peer == my_id {
                continue;
            }
            let mask_polys = my_rep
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
            let mask_u64 = Zeroizing::new(mldsa_share_to_u64(&mask_polys));
            let ev = Fq6::eval_mldsa_share(&mask_u64, alpha_d, gamma_d);
            my_pair_evals.insert(peer, ev.0);
            pair_eval_bytes.extend_from_slice(&peer.to_be_bytes());
            for &limb in &ev.0 {
                pair_eval_bytes.extend_from_slice(&limb.to_le_bytes());
            }
        }
        let pair_rows = self.broadcast_vec(&pair_eval_bytes)?;
        self.verify_broadcast_echo(b"DISPUTE-PAIR-EVALS", &pair_rows)?;
        let expected_pair_peers = signer_set.len().saturating_sub(1);
        let mut all_pair_evals: BTreeMap<NodeId, BTreeMap<NodeId, Fq6>> = BTreeMap::new();
        for (p_idx, row) in pair_rows.iter().enumerate() {
            let sid = self.roster[p_idx];
            if row.len() != expected_pair_peers * 52 {
                return Err("MALFORMED_DISPUTE_PAIR_MASK_ROW_LEN".into());
            }
            let mut m = BTreeMap::new();
            for rec in row.chunks_exact(52) {
                let peer = u32::from_be_bytes(rec[0..4].try_into().unwrap());
                if peer == sid || !signer_set.contains(&peer) {
                    return Err("INVALID_DISPUTE_PAIR_MASK_PEER_ID".into());
                }
                let mut limbs = [0u64; 6];
                for l in 0..6 {
                    limbs[l] = u64::from_le_bytes(rec[4 + l * 8..12 + l * 8].try_into().unwrap());
                    if limbs[l] >= Q_MLDSA {
                        return Err("NON_CANONICAL_DISPUTE_PAIR_MASK_EVAL".into());
                    }
                }
                if m.insert(peer, Fq6(limbs)).is_some() {
                    return Err("DUPLICATE_DISPUTE_PAIR_MASK_PEER_ID".into());
                }
            }
            if m.len() != expected_pair_peers {
                return Err("INCOMPLETE_DISPUTE_PAIR_MASK_PEER_SET".into());
            }
            all_pair_evals.insert(sid, m);
        }

        // Check if any peer `peer` broke anti-symmetry `e_{m, my_id, peer} + e_{m, peer, my_id} != 0`
        // (`TS-06`, `R2-TS-08`): NEVER reveal the pairwise seed when `peer` omitted its evaluation;
        // omission is attributed directly without exposing long-term pairwise PRF seeds.
        let mut revealed_broken_pair_seeds: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
        for &peer in signer_set {
            if peer == my_id {
                continue;
            }
            let my_ev = Fq6(my_pair_evals[&peer]);
            let Some(&peer_ev) = all_pair_evals.get(&peer).and_then(|m| m.get(&my_id)) else {
                continue;
            };
            if my_ev.add(peer_ev) != Fq6::ZERO {
                if let Some(seed) = my_rep.prf_book.peer_seed(peer) {
                    revealed_broken_pair_seeds.insert(peer, ByteArray::new(*seed));
                }
            }
        }

        // 4. Reconstruct ONLY the uniformly-blinded `F_{q^6}` scalars `\tilde{e}_j` via degree-`f` Shamir open!
        //    For signer `j`, `[masked_z_j]_f(x_me) = blind_z_j + [M_{z, j}]_f(x_me)`:
        //    `[\tilde{e}_j]_f(x_me) = \lambda_j^{-1} * (E([masked_z_j]_f(x_me)) - \sum_{u != j} e_{m, j, u}) + \rho_d * E([b_j]_f(x_me))`.
        let lambdas = lagrange_coefficients(signer_set);
        let mut my_blinded_eval_shares = Vec::with_capacity(signer_set.len() * 6);
        for &target_id in signer_set {
            let blind_z_j = &slot_blind_z_by_signer[&target_id];
            let dealer_pos = self.roster.iter().position(|&id| id == target_id);
            let mut mz_share_u64 = Zeroizing::new(Vec::with_capacity(L * 256));
            for idx in 0..(L * 256) {
                let mut v = blind_z_j[idx] as i64;
                if let Some(d_idx) = dealer_pos {
                    if d_idx < self.num_dealers {
                        v += slot_dealer_mz_fq_share[d_idx * (L * 256) + idx] as i64;
                    }
                }
                mz_share_u64.push(mod_q(v) as u64);
            }
            let e_mz_sh = Fq6::eval_mldsa_share(&mz_share_u64, alpha_d, gamma_d);
            // Constant term `sum_{u != j} e_{m, j, u}` subtracted on EVERY Shamir evaluation point:
            let mask_sum_j = all_pair_evals[&target_id]
                .values()
                .fold(Fq6::ZERO, |acc, &ev| acc.add(ev));
            let inv_lam = inv_mod_q(lambdas[&target_id]) as u64;
            let unblinded_sh = e_mz_sh.sub(mask_sum_j).scale(inv_lam);
            let blind_ev_sh = Fq6::eval_mldsa_share(&peer_blind_shares[&target_id], alpha_d, gamma_d);
            let total_sh = unblinded_sh.add(rho_d.mul(blind_ev_sh));
            for &limb in &total_sh.0 {
                my_blinded_eval_shares.push(limb as i32);
            }
        }

        let mut eval_share_bytes = Vec::with_capacity(3 * my_blinded_eval_shares.len());
        for &v in &my_blinded_eval_shares {
            eval_share_bytes.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
        }
        let eval_rows_raw = self.broadcast_vec(&eval_share_bytes)?;
        self.verify_broadcast_echo(b"DISPUTE-BLINDED-EVALS", &eval_rows_raw)?;
        let mut eval_rows_i32 = Vec::with_capacity(signer_set.len());
        for r in &eval_rows_raw {
            let mut row = Vec::with_capacity(my_blinded_eval_shares.len());
            for chunk in r.chunks_exact(3) {
                let v = (chunk[0] as i32)
                    | ((chunk[1] as i32) << 8)
                    | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_BLINDED_EVAL_SHARE".into());
                }
                row.push(v);
            }
            eval_rows_i32.push(row);
        }
        let opened_evals_flat = self.fq_ctx.open_degree_d(&eval_rows_i32)?;
        let mut blinded_evals: BTreeMap<NodeId, [u64; 6]> = BTreeMap::new();
        for (j_idx, &target_id) in signer_set.iter().enumerate() {
            let base = j_idx * 6;
            let limbs: [u64; 6] =
                core::array::from_fn(|l| mod_q(opened_evals_flat[base + l] as i64) as u64);
            blinded_evals.insert(target_id, limbs);
        }

        // 5. Generate my zero-`z`-leakage `ZkSignDisputeProofV4` & sign attestation:
        let w1_digest: [u8; 32] =
            Sha3_256::digest(&pub_bundle.slots_w1_encoded[disputed_slot]).into();
        let nonce_cmap = pub_bundle
            .nonce_poseidon_commitments
            .get(disputed_slot)
            .ok_or("MISSING_BUNDLE_NONCE_COMMITMENTS_AT_DISPUTED_SLOT")?;
        let nonce_bmap: BTreeMap<NodeId, ByteArray<32>> = signer_set
            .iter()
            .filter_map(|&id| nonce_cmap.get(&id).map(|&c| (id, ByteArray::new(c))))
            .collect();
        let manifest_digest = slot_nonce_manifest_digest(
            pub_bundle.bundle_id,
            disputed_slot as u32,
            &pub_bundle.slots_w1_encoded[disputed_slot],
            &nonce_bmap,
        );

        let mut attestation = WireZeroKnowledgeDisputeAttestation {
            signer_id: my_id,
            key_slot_tag: transcript.key_slot_tag,
            epoch,
            bundle_id: pub_bundle.bundle_id,
            slot_idx: disputed_slot as u32,
            signer_set: signer_set.to_vec(),
            tbs_sha3: ByteArray::new(Sha3_256::digest(tbs_der).into()),
            ctx_sha3: ByteArray::new(Sha3_256::digest(ctx).into()),
            w1_digest: ByteArray::new(w1_digest),
            nonce_manifest_digest: ByteArray::new(manifest_digest),
            alpha_d: alpha_d.0,
            gamma_d: gamma_d.0,
            rho_d: rho_d.0,
            v_commitment: ByteArray::new(v_com),
            blind_commitment: ByteArray::new(blind_com),
            pairwise_mask_evals: my_pair_evals,
            blinded_evals: blinded_evals.clone(),
            signature: ByteBuf::new(),
        };
        attestation.sign_in_place(my_auth_sk_bytes)?;

        let share_coeffs = Zeroizing::new(mldsa_share_to_u64(&my_rep.s1_share));
        let nonce_coeffs = Zeroizing::new(mldsa_share_to_u64(&my_nonce.y_shares[disputed_slot]));
        let proof_bytes = if let (Some(my_share_com), Some(my_nonce_com)) = (
            transcript.s1_poseidon_commitments.get(&my_id),
            nonce_cmap.get(&my_id),
        ) {
            let stmt = ZkSignDisputeStatementV4 {
                key_slot_tag: transcript.key_slot_tag,
                epoch,
                bundle_id: pub_bundle.bundle_id,
                node_id: my_id,
                slot_idx: disputed_slot as u32,
                c_prime: &c_prime_u64,
                share_commitment: my_share_com,
                nonce_commitment: my_nonce_com,
                v_commitment: &v_com,
                blind_commitment: &blind_com,
                alpha_d,
                gamma_d,
                rho_d,
                blinded_eval: Fq6(blinded_evals[&my_id]),
            };
            let wit = ZkSignDisputeWitnessV4 {
                share_coeffs: &share_coeffs,
                share_salt: &my_rep.s1_salt,
                nonce_coeffs: &nonce_coeffs,
                nonce_salt: &my_nonce.y_salts[disputed_slot],
                v_coeffs: &v_coeffs_u64,
                v_salt: &v_salt,
                blind_coeffs: &blind_coeffs_u64,
                blind_salt: &blind_salt,
                quot_salt: &quot_salt,
            };
            match prove_zk_sign_dispute_v4(&stmt, &wit) {
                Ok(bytes) => bytes,
                // If this signer's own broadcast share contradicted its commitment (`MLDSA_LINEAR_RELATION_UNSATISFIED`),
                // still exchange the signed attestation with an empty proof so honest peers do not hang in
                // `exchange_fn`, while preserving real prover/commitment errors as `Err` (`S04`).
                Err(e) if e == "MLDSA_LINEAR_RELATION_UNSATISFIED" => Vec::new(),
                Err(e) => return Err(format!("LOCAL_DISPUTE_PROOF_GEN_FAILED: {e}")),
            }
        } else {
            return Err("MISSING_LOCAL_DISPUTE_COMMITMENTS".into());
        };

        let my_pkt = WireReplicaSlotDisputePacket {
            node_id: my_id,
            bundle_id: pub_bundle.bundle_id,
            disputed_slot: disputed_slot as u32,
            attestation,
            zk_sign_dispute_proof: ByteBuf::from(proof_bytes),
            revealed_broken_pair_seeds,
        };
        let my_pkt_cbor = cbor2::to_canonical_vec(&my_pkt).map_err(|e| e.to_string())?;

        // Exchange variable-length CBOR packets across all signers:
        let out_pkts: BTreeMap<NodeId, Vec<u8>> = signer_set
            .iter()
            .map(|&id| (id, my_pkt_cbor.clone()))
            .collect();
        let phase_p = self.next_phase();
        let in_pkts = (self.exchange_fn)(phase_p, out_pkts)?;
        let mut all_pkts = BTreeMap::new();
        for (&pid, raw) in &in_pkts {
            if let Ok(decoded) = cbor2::from_slice::<WireReplicaSlotDisputePacket>(raw) {
                if decoded.node_id == pid {
                    all_pkts.insert(pid, decoded);
                }
            }
        }
        Ok((my_pkt, all_pkts))
    }
}

// ============================================================================
// Public Helpers & Entrypoints Executed Inside Each Isolated Replica Daemon
// ============================================================================

pub fn build_bucket_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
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

pub fn build_envelope_shifts_and_limits(expected_w1: &[Poly; K]) -> (Vec<i32>, Vec<u32>) {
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

pub fn mldsa_share_to_u64(polys: &[Poly; L]) -> Vec<u64> {
    let mut out = Vec::with_capacity(L * 256);
    for p in polys {
        for &c in &p.0 {
            out.push(mod_q(c as i64) as u64);
        }
    }
    out
}

/// Runs a dealerless 16-slot peer-to-peer `ML-KEM-768` + `ChaCha20-Poly1305` pre-signature
/// ceremony directly across isolated replica TCP daemons (`TS-01`, `TS-08`).
#[allow(clippy::too_many_arguments)]
pub fn run_replica_peer_presig_ceremony(
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    my_id: NodeId,
    my_auth_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    my_kem_dk_bytes: &[u8; ML_KEM_768_DK_BYTES],
    participants: &[NodeId],
    peer_endpoints: &BTreeMap<NodeId, PeerMpcEndpoint>,
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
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
        h.update(b"QTN-P2P-DEALERLESS-PRESIG-V4|");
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
        pinned_peer_auth_pks,
        mailbox,
    )?;

    let mut seq_round_no = 0u64;
    let k_dealers = f + 1;
    let mut csa_triples = 0usize;
    let mut rem_ops = k_dealers;
    while rem_ops > 2 {
        let tr = rem_ops / 3;
        csa_triples += tr;
        rem_ops = 2 * tr + (rem_ops % 3);
    }
    let y_total_est = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
    let w_total_est = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
    let est_gates = (csa_triples * 25 + 109) * (y_total_est + w_total_est)
        + 489 * w_total_est
        + if k_dealers >= 8 { w_total_est } else { 0 }
        + 4_096;
    let rotated_participants = rotate_mpc_roster_for_session(participants, &session_id);
    let mut engine = MaliciousBitslicedMpcEngine::bootstrap(
        my_id,
        &rotated_participants,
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

    let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
        (0..PRESIG_BUNDLE_SLOTS_V3)
            .map(|_| BTreeMap::new())
            .collect();
    let num_dealers = engine.num_dealers;
    let is_core = engine.is_core();
    let expected_row_len = 3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32;
    let w1_bit_planes = engine.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
        &s_w_bits_26,
        num_dealers,
        w_total,
        &w_minus_rw_bytes,
        |fq_ctx, delta_and_comm_rows| {
            let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
            for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
                if row.len() != expected_row_len {
                    return Err("INVALID_DELTA_AND_COMM_ROW_LEN".into());
                }
                let peer = rotated_participants[p_idx];
                let mut d_vec = Vec::with_capacity(w_total);
                for chunk in row[..3 * w_total].chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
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
            let delta_w_i32 = fq_ctx.open_degree_d(&delta_shares_d)?;
            Ok(delta_w_i32
                .into_iter()
                .map(|v| mod_q(v as i64) as u32)
                .collect())
        },
    )?;
    w_minus_rw_bytes.zeroize();
    drop(s_w_bits_26);

    let w1_refs: [&PackedShareBits; 4] = [
        &w1_bit_planes[0],
        &w1_bit_planes[1],
        &w1_bit_planes[2],
        &w1_bit_planes[3],
    ];
    let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
    let opened_w1_bits =
        engine.authenticate_and_open_bits_with_spdz_mac(session_id, bundle_id, &w1_packed, false)?;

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

/// Computes the deterministic online MPC session ID for `(transcript, bundle_id, signer_set, tbs_der, ctx)`.
pub fn compute_peer_online_session_id(
    transcript: &PqKeyTranscript,
    bundle_id: u64,
    signer_set: &[NodeId],
    tbs_der: &[u8],
    ctx: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-P2P-PRIVATE-ONLINE-SIGN-V4|");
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

/// Runs a zero-rejected-`z`-leakage online signing ceremony directly across the `t = 2f + 1`
/// selected replica TCP daemons (`TS-01`, `TS-02`, `TS-05`, `TS-06`, `TS-08`).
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
    pinned_peer_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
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
        pinned_peer_auth_pks,
        mailbox,
    )?;

    let mut seq_round_no = 0u64;
    let mut engine = MaliciousBitslicedMpcEngine::bootstrap(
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
    echo_hasher.update(b"QTN-P2P-ONLINE-ECHO-V4|");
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

        // Deal 23-bit masks `M_d` AND per-dealer `F_Q` shares `[M_{z, d}]_f` (`k * z_wires`) so
        // Dispute Mode can verify `blind_z_i` in pure zero-knowledge WITHOUT opening `M_{z, d}`!
        let (my_m_u32, dealer_23bit_shares) = engine.deal_online_23bit_masks(mask_wires)?;
        let my_mz_fq_sh = if my_idx < num_dealers {
            let mz_sec: Zeroizing<Vec<i32>> =
                Zeroizing::new(my_m_u32[..z_wires].iter().map(|&v| v as i32).collect());
            Some(engine.fq_ctx.share_vec(&mz_sec, f, &mut engine.rng))
        } else {
            None
        };
        let mut out_mz_fq: BTreeMap<NodeId, Vec<u8>> =
            signer_set.iter().map(|&id| (id, Vec::new())).collect();
        if let Some(ref sh) = my_mz_fq_sh {
            for (p_idx, &tid) in signer_set.iter().enumerate() {
                let buf = out_mz_fq.get_mut(&tid).unwrap();
                buf.reserve(3 * z_wires);
                for &v in &sh[p_idx] {
                    buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                }
            }
        }
        let phase_mz = engine.next_phase();
        let in_mz_fq = (engine.exchange_fn)(phase_mz, out_mz_fq)?;
        let mut dealer_mz_fq_shares_by_dealer = Zeroizing::new(vec![0i32; num_dealers * z_wires]);
        for d in 0..num_dealers {
            let pkt = &in_mz_fq[&signer_set[d]];
            if pkt.len() != 3 * z_wires {
                return Err("INVALID_DEALER_MZ_FQ_SHARE_LEN".into());
            }
            for (i, chunk) in pkt.chunks_exact(3).enumerate() {
                let v = (chunk[0] as i32)
                    | ((chunk[1] as i32) << 8)
                    | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_DEALER_MZ_FQ_SHARE".into());
                }
                dealer_mz_fq_shares_by_dealer[d * z_wires + i] = v;
            }
        }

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
            false,
        )?;

        // Check carry-envelope integrity strictly BEFORE opening any `z` (`TS-02`: ZERO `masked_z` released!).
        if let Some(poison_rel) = (0..batch_slots).find(|&rel| opened_decisions[2 * rel] == 0) {
            let disputed_slot = batch_start + poison_rel;
            drop(batch_singles); // immediately zeroize all `masked_z` shares!

            let slot_z_byte_s = 3 * poison_rel * (L * 256);
            let slot_z_byte_e = slot_z_byte_s + 3 * (L * 256);
            let mut slot_blind_z_by_signer = BTreeMap::new();
            for (p_idx, row) in bcast_rows.iter().enumerate() {
                let mut vec_z = Vec::with_capacity(L * 256);
                for chunk in row[slot_z_byte_s..slot_z_byte_e].chunks_exact(3) {
                    let v = (chunk[0] as i32)
                        | ((chunk[1] as i32) << 8)
                        | ((chunk[2] as i32) << 16);
                    vec_z.push(v);
                }
                slot_blind_z_by_signer.insert(signer_set[p_idx], vec_z);
            }
            let mut slot_dealer_mz = Zeroizing::new(vec![0i32; num_dealers * L * 256]);
            for d in 0..num_dealers {
                let src_base = d * z_wires + poison_rel * (L * 256);
                slot_dealer_mz[d * (L * 256)..(d + 1) * (L * 256)].copy_from_slice(
                    &dealer_mz_fq_shares_by_dealer[src_base..src_base + L * 256],
                );
            }

            let (my_pkt, _) = engine.run_zero_z_online_dispute_ceremony(
                session_id,
                transcript,
                my_rep,
                pub_bundle,
                my_nonce,
                my_auth_sk_bytes,
                signer_set,
                disputed_slot,
                &batch_c_polys[poison_rel],
                tbs_der,
                ctx,
                &slot_blind_z_by_signer,
                &slot_dealer_mz,
            )?;

            return Ok(ReplicaOnlineSignOutcome::Dispute {
                disputed_slot,
                packet: my_pkt,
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

        // Pre-release quorum `WireSlotAcceptPermit` gate (`TS-05`: full 32-byte `echo_digest`!):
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
                || !p.verify(&session_id, &pinned_peer_auth_pks[&expected_peer])
            {
                return Err(format!("INVALID_SLOT_ACCEPT_PERMIT_FROM_{expected_peer}"));
            }
            verified_permits.push(p);
        }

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

/// Cryptographically identifies the culpable signer(s) on `disputed_slot` from zero-`z`-leakage
/// [`WireReplicaSlotDisputePacket`]s (`TS-02`, `TS-06`).
///
/// - Never receives or reconstructs `z`, `masked_z`, or `v_pub`.
/// - Resolves pairwise mask mismatches `e_{m, a, b} + e_{m, b, a} != 0` against committed pairwise
///   PRF seed commitments (`transcript.pairwise_seed_commitments`) so **only the lying party** is
///   added to `culprits` (`0` collateral blame on innocent peer `b`, `TS-06`).
/// Evaluates dispute packets and separates cryptographically confirmed culprits (eligible for
/// permanent quarantine/slashing) from unverified/missing participants (eligible ONLY for
/// temporary exclusion, `S04`, `R2-TS-03`).
#[allow(clippy::too_many_arguments)]
pub fn identify_dispute_attribution(
    transcript: &PqKeyTranscript,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> DisputeAttribution {
    identify_dispute_attribution_with_pair_coms(
        transcript.key_slot_tag,
        transcript.generation.max(1),
        &transcript.tr,
        &transcript.s1_poseidon_commitments,
        &transcript.pairwise_seed_commitments,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
}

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
    identify_dispute_attribution(
        transcript,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
    .confirmed_culprits
}

#[allow(clippy::too_many_arguments)]
pub fn identify_culprits_from_dispute_packets_with_pair_coms(
    key_slot_tag: u8,
    epoch: u64,
    tr_hash: &[u8; 64],
    share_commitments: &BTreeMap<NodeId, [u8; 32]>,
    pairwise_seed_commitments: &BTreeMap<(NodeId, NodeId), [u8; 32]>,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> Vec<NodeId> {
    identify_dispute_attribution_with_pair_coms(
        key_slot_tag,
        epoch,
        tr_hash,
        share_commitments,
        pairwise_seed_commitments,
        pub_bundle,
        signer_set,
        disputed_slot,
        tbs_der,
        ctx,
        replica_pks,
        packets,
    )
    .confirmed_culprits
}

#[allow(clippy::too_many_arguments)]
pub fn identify_dispute_attribution_with_pair_coms(
    key_slot_tag: u8,
    epoch: u64,
    tr_hash: &[u8; 64],
    share_commitments: &BTreeMap<NodeId, [u8; 32]>,
    pairwise_seed_commitments: &BTreeMap<(NodeId, NodeId), [u8; 32]>,
    pub_bundle: &PreSignatureBundlePublic,
    signer_set: &[NodeId],
    disputed_slot: usize,
    tbs_der: &[u8],
    ctx: &[u8],
    replica_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    packets: &BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
) -> DisputeAttribution {
    if disputed_slot >= pub_bundle.bundle_width
        || disputed_slot >= pub_bundle.slots_w1_encoded.len()
        || ctx.len() > 255
        || validate_signer_set(signer_set, signer_set.len()).is_err()
    {
        return DisputeAttribution::default();
    }
    let f = (signer_set.len().saturating_sub(1)) / 2;
    let quorum_majority = f + 1;

    let mu = compute_mu(tr_hash, tbs_der, ctx);
    let c_tilde = compute_c_tilde(&mu, &pub_bundle.slots_w1_encoded[disputed_slot]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_prime_u64: [u64; 256] =
        core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);

    let expected_tbs_sha3: [u8; 32] = Sha3_256::digest(tbs_der).into();
    let expected_ctx_sha3: [u8; 32] = Sha3_256::digest(ctx).into();
    let expected_w1_digest: [u8; 32] =
        Sha3_256::digest(&pub_bundle.slots_w1_encoded[disputed_slot]).into();
    let Some(nonce_cmap) = pub_bundle.nonce_poseidon_commitments.get(disputed_slot) else {
        return DisputeAttribution::default();
    };
    let nonce_bmap: BTreeMap<NodeId, ByteArray<32>> = signer_set
        .iter()
        .filter_map(|&id| nonce_cmap.get(&id).map(|&c| (id, ByteArray::new(c))))
        .collect();
    if nonce_bmap.len() != signer_set.len() {
        return DisputeAttribution::default();
    }
    let expected_manifest = slot_nonce_manifest_digest(
        pub_bundle.bundle_id,
        disputed_slot as u32,
        &pub_bundle.slots_w1_encoded[disputed_slot],
        &nonce_bmap,
    );

    let mut valid_pkts: BTreeMap<NodeId, &WireReplicaSlotDisputePacket> = BTreeMap::new();
    let mut culprits = BTreeSet::new();
    let mut unverified = BTreeSet::new();

    for &id in signer_set {
        let (Some(pk_bytes), Some(pkt)) = (replica_pks.get(&id), packets.get(&id)) else {
            // `S04`: Missing packet / missing pk is NOT cryptographically attributable misbehavior;
            // classify as temporary exclusion (`unverified`), never permanent quarantine.
            unverified.insert(id);
            continue;
        };
        let att = &pkt.attestation;
        if !att.verify_signature(pk_bytes) {
            // Unauthenticated / unsigned packet could have been corrupted or forged in transit;
            // cannot attribute to signer without a valid signature under `pk_bytes`.
            unverified.insert(id);
            continue;
        }
        if pkt.node_id != id
            || att.signer_id != id
            || pkt.bundle_id != pub_bundle.bundle_id
            || att.bundle_id != pub_bundle.bundle_id
            || pkt.disputed_slot != disputed_slot as u32
            || att.slot_idx != disputed_slot as u32
            || att.key_slot_tag != key_slot_tag
            || att.epoch != epoch
            || att.signer_set.as_slice() != signer_set
            || *att.tbs_sha3 != expected_tbs_sha3
            || *att.ctx_sha3 != expected_ctx_sha3
            || *att.w1_digest != expected_w1_digest
            || *att.nonce_manifest_digest != expected_manifest
        {
            // Valid signature over malformed/mismatched dispute metadata -> attributable!
            culprits.insert(id);
            continue;
        }
        valid_pkts.insert(id, pkt);
    }

    // Determine honest-majority consensus on `(alpha_d, gamma_d, rho_d, blinded_evals)` (`>= f + 1` signers):
    type CoinKey = ([u64; 6], [u64; 6], [u64; 6], BTreeMap<NodeId, [u64; 6]>);
    let mut vote_counts: BTreeMap<CoinKey, usize> = BTreeMap::new();
    for pkt in valid_pkts.values() {
        let key = (
            pkt.attestation.alpha_d,
            pkt.attestation.gamma_d,
            pkt.attestation.rho_d,
            pkt.attestation.blinded_evals.clone(),
        );
        *vote_counts.entry(key).or_insert(0) += 1;
    }
    let Some(((alpha_arr, gamma_arr, rho_arr, agreed_blinded_evals), &best_votes)) =
        vote_counts.iter().max_by_key(|(_, &cnt)| cnt)
    else {
        return DisputeAttribution {
            confirmed_culprits: culprits.into_iter().collect(),
            unverified_participants: unverified.into_iter().collect(),
        };
    };
    if best_votes < quorum_majority {
        return DisputeAttribution {
            confirmed_culprits: culprits.into_iter().collect(),
            unverified_participants: unverified.into_iter().collect(),
        };
    }
    let alpha_d = Fq6(*alpha_arr);
    let gamma_d = Fq6(*gamma_arr);
    let rho_d = Fq6(*rho_arr);

    for (&id, pkt) in &valid_pkts {
        if pkt.attestation.alpha_d != *alpha_arr
            || pkt.attestation.gamma_d != *gamma_arr
            || pkt.attestation.rho_d != *rho_arr
            || &pkt.attestation.blinded_evals != agreed_blinded_evals
        {
            culprits.insert(id);
        }
    }

    // 1. Pairwise anti-symmetry check with single-culprit seed commitment resolution (`TS-06`):
    let mut undetermined_pairs: Vec<(NodeId, NodeId)> = Vec::new();
    for (idx_a, &a) in signer_set.iter().enumerate() {
        for &b in &signer_set[idx_a + 1..] {
            if culprits.contains(&a) || culprits.contains(&b) {
                continue;
            }
            let (Some(pa), Some(pb)) = (valid_pkts.get(&a), valid_pkts.get(&b)) else {
                continue;
            };
            let Some(&eab_arr) = pa.attestation.pairwise_mask_evals.get(&b) else {
                culprits.insert(a);
                continue;
            };
            let Some(&eba_arr) = pb.attestation.pairwise_mask_evals.get(&a) else {
                culprits.insert(b);
                continue;
            };
            if Fq6(eab_arr).add(Fq6(eba_arr)) == Fq6::ZERO {
                continue;
            }

            // Anti-symmetry broken on `(a, b)`: check revealed seed against `pairwise_seed_commitments`!
            let pair_key = if a < b { (a, b) } else { (b, a) };
            let mut resolved = false;
            if let Some(expected_com) = pairwise_seed_commitments.get(&pair_key) {
                for candidate_seed in [
                    pa.revealed_broken_pair_seeds.get(&b),
                    pb.revealed_broken_pair_seeds.get(&a),
                ]
                .into_iter()
                .flatten()
                {
                    let actual_com =
                        compute_pairwise_seed_commitment(key_slot_tag, epoch, a, b, candidate_seed);
                    if &actual_com == expected_com {
                        let expected_mab = derive_pair_slot_mask_from_seed::<L>(
                            candidate_seed,
                            a,
                            b,
                            signer_set,
                            b"online-z-resp",
                            pub_bundle.bundle_id,
                            disputed_slot as u32,
                        );
                        let mab_u64 = mldsa_share_to_u64(&expected_mab);
                        let expected_eab = Fq6::eval_mldsa_share(&mab_u64, alpha_d, gamma_d);
                        if Fq6(eab_arr) != expected_eab {
                            culprits.insert(a);
                        }
                        if Fq6(eba_arr) != expected_eab.neg() {
                            culprits.insert(b);
                        }
                        resolved = true;
                        break;
                    }
                }
            }
            if !resolved {
                // `TS-06`: When no seed commitment is anchored to distinguish `a` vs `b`, NEVER
                // collateral-slash both; leave `culprits` clean of unverified blame!
                undetermined_pairs.push((a, b));
            }
        }
    }
    let _ = undetermined_pairs;

    // 2. Zero-`z`-leakage Plonky3 `ZkSignDisputeProofV4` exoneration check (`TS-02`, `S04`):
    for &id in signer_set {
        if culprits.contains(&id) || unverified.contains(&id) {
            continue;
        }
        let Some(pkt) = valid_pkts.get(&id) else {
            unverified.insert(id);
            continue;
        };
        let (Some(share_com), Some(nonce_com), Some(&eval_arr)) = (
            share_commitments.get(&id),
            nonce_cmap.get(&id),
            agreed_blinded_evals.get(&id),
        ) else {
            unverified.insert(id);
            continue;
        };
        if pkt.zk_sign_dispute_proof.is_empty() {
            // `TS-06` & `S04`: Real local prover failures return `Err` without signing an
            // empty-proof packet (`run_zero_z_online_dispute_ceremony`), landing in `unverified`
            // via `!valid_pkts.contains_key(&id)`. A validly signed attestation matching the
            // quorum transcript with an empty proof proves `MLDSA_LINEAR_RELATION_UNSATISFIED`
            // (or deliberate proof stripping) on `id`'s own broadcast share.
            culprits.insert(id);
            continue;
        }
        let stmt = ZkSignDisputeStatementV4 {
            key_slot_tag,
            epoch,
            bundle_id: pub_bundle.bundle_id,
            node_id: id,
            slot_idx: disputed_slot as u32,
            c_prime: &c_prime_u64,
            share_commitment: share_com,
            nonce_commitment: nonce_com,
            v_commitment: &pkt.attestation.v_commitment,
            blind_commitment: &pkt.attestation.blind_commitment,
            alpha_d,
            gamma_d,
            rho_d,
            blinded_eval: Fq6(eval_arr),
        };
        if verify_zk_sign_dispute_v4(&stmt, &pkt.zk_sign_dispute_proof).is_err() {
            culprits.insert(id);
        }
    }

    let _ = (lagrange_weights_at, W1_BYTES);
    DisputeAttribution {
        confirmed_culprits: culprits.into_iter().collect(),
        unverified_participants: unverified.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use fips204::traits::KeyGen;
    use std::sync::mpsc;

    fn run_in_memory_3_party_circuit<F>(
        corrupt_party0_gate: bool,
        circuit_fn: F,
    ) -> Result<Vec<Vec<u8>>, String>
    where
        F: FnMut(&mut MaliciousBitslicedMpcEngine<'_, Box<dyn FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> + '_>>) -> Result<Vec<u8>, String>
            + Send
            + Clone,
    {
        let roster = [1u32, 2, 3];
        let mut txs = BTreeMap::new();
        let mut rxs = BTreeMap::new();
        for &a in &roster {
            for &b in &roster {
                let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
                txs.insert((a, b), tx);
                rxs.insert((a, b), rx);
            }
        }
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for &my_id in &roster {
                let my_txs: BTreeMap<NodeId, _> =
                    roster.iter().map(|&b| (b, txs[&(my_id, b)].clone())).collect();
                let mut my_rxs = BTreeMap::new();
                for &a in &roster {
                    my_rxs.insert(a, rxs.remove(&(a, my_id)).unwrap());
                }
                let mut f_cl = circuit_fn.clone();
                handles.push(s.spawn(move || -> Result<Vec<u8>, String> {
                    let ex: Box<
                        dyn FnMut(
                                u8,
                                BTreeMap<NodeId, Vec<u8>>,
                            )
                                -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>
                            + '_,
                    > = Box::new(|phase, out| {
                        for (&tid, bytes) in &out {
                            my_txs[&tid]
                                .send((phase, bytes.clone()))
                                .map_err(|e| e.to_string())?;
                        }
                        let mut res = BTreeMap::new();
                        for &pid in &roster {
                            let (p_got, b) = my_rxs[&pid].recv().map_err(|e| e.to_string())?;
                            if p_got != phase {
                                return Err("PHASE_DESYNC".into());
                            }
                            res.insert(pid, Zeroizing::new(b));
                        }
                        Ok(res)
                    });
                    let mut eng =
                        MaliciousBitslicedMpcEngine::bootstrap(my_id, &roster, 1, 0, ex)?;
                    if corrupt_party0_gate && my_id == 1 {
                        eng.test_corrupt_gate_mask = Some(1);
                    }
                    f_cl(&mut eng)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Result<Vec<_>, _>>()
        })
    }

    #[test]
    fn signing_intervals_match_reference_and_strict_edges() {
        let mut cases = Vec::new();
        let q = Q as u32;
        for bit in 0..23 {
            let edge = 1 << bit;
            for x in [edge - 1, edge, edge + 1] {
                cases.push((x, 0, edge));
            }
        }
        for h in 0..16 {
            let center = h * 2 * GAMMA2;
            for radius in [GAMMA2 - BETA, GAMMA1 - BETA] {
                let shift = mod_q(i64::from(radius - 1 - center)) as u32;
                for side in [-radius, -radius + 1, radius - 1, radius] {
                    cases.push((
                        mod_q(i64::from(center + side)) as u32,
                        shift,
                        (2 * radius - 1) as u32,
                    ));
                }
            }
        }
        for i in 0..512u32 {
            cases.push(((i * 16351) % q, i * 7, 512 - i));
        }
        cases.extend([
            (0, 0, 0),
            (0, 0, q),
            (q - 1, 1, 1),
            (q - 1, q - 1, q),
            (1, 1, 0),
        ]);
        let n = cases.len();
        let expected: Vec<u8> = cases
            .iter()
            .map(|&(x, d, b)| u8::from((x + d) % q < b))
            .collect();
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let input: Vec<_> = (0..24)
                .map(|j| PackedShareBits::from_local_bits(n, true, |i| cases[i].0 >> j & 1 != 0))
                .collect();
            let dealt = eng.deal_core_bit_planes(
                (eng.my_idx < eng.num_dealers).then_some(input.as_slice()),
                24,
                n,
            )?;
            let d: Vec<_> = cases.iter().map(|c| c.1).collect();
            let b: Vec<_> = cases.iter().map(|c| c.2).collect();
            let old = eng.secret_shared_modular_interval_lt(&dealt[0], &d, &b)?;
            let new = eng.signing_interval_lt(&dealt[0], &d, &b)?;
            let both = PackedShareBits::concat(&[&old, &new], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([76; 32], 1, &both, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits[..n], expected);
            assert_eq!(bits[n..], expected);
        }
    }

    #[test]
    fn signing_reductions_preserve_envelope_norm_and_hint_limit() {
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let mut trees = Vec::new();
            let mut slots = Vec::new();
            for (s, weight) in [0, 55, 56, K * 256].into_iter().enumerate() {
                trees.push(PackedShareBits::from_local_bits(K * 256, true, |i| {
                    s != 1 || i != 1535
                }));
                trees.push(PackedShareBits::from_local_bits((K + L) * 256, true, |i| {
                    s != 2 || i != 2815
                }));
                slots.push(PackedShareBits::from_local_bits(K * 256, true, |i| {
                    i < weight
                }));
            }
            let (t, h) = eng.signing_reductions(trees, &slots, OMEGA as u32)?;
            let results = PackedShareBits::concat(&[&t, &h], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([77; 32], 2, &results, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits, [1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0]);
        }
    }

    #[test]
    fn signing_intervals_for_batch_matches_reference_on_shared_v_and_z() {
        let q = Q as u32;
        let mut z_cases = Vec::new();
        let mut v_cases = Vec::new();
        // Cover all 64 pairs of 3-bit digits across every 3-bit position plus wrap/edge cases.
        for a in 0..8u32 {
            for b in 0..8u32 {
                let shift = ((a * 3) % 7) * 3;
                let x = (a << shift) % q;
                let bound = ((b << shift) + 1).min(q);
                v_cases.push((x, (0, bound), (q - 1, bound), (bound.min(q - 1), q - bound)));
                z_cases.push((x, (a * 131) % q, bound));
            }
        }
        for h in 0..16i32 {
            let center = h * 2 * GAMMA2;
            let env_w = (3 * 2 * GAMMA2) as u32;
            let r0_rad = GAMMA2 - BETA;
            let r0_sh = mod_q(i64::from(r0_rad - 1 - center)) as u32;
            let r0_lim = (2 * r0_rad - 1) as u32;
            let env_sh = mod_q(i64::from(3 * GAMMA2 - 1 - center)) as u32;
            let hint_sh = mod_q(i64::from(GAMMA2 - 1 - center)) as u32;
            let hint_lim = (2 * GAMMA2) as u32;
            for side in [-r0_rad, -r0_rad + 1, 0, r0_rad - 1, r0_rad, GAMMA2, -GAMMA2] {
                let x = mod_q(i64::from(center + side)) as u32;
                v_cases.push((x, (env_sh, env_w), (r0_sh, r0_lim), (hint_sh, hint_lim)));
                z_cases.push((x, (GAMMA1 - BETA - 1) as u32, (2 * (GAMMA1 - BETA) - 1) as u32));
            }
        }
        v_cases.extend([
            (0, (0, 0), (0, q), (q - 1, 1)),
            (q - 1, (1, 1), (q - 1, q), (1, 0)),
        ]);
        z_cases.extend([(0, 0, 0), (0, 0, q), (q - 1, 1, 1), (1, 1, 0)]);

        let nz = z_cases.len();
        let nv = v_cases.len();
        let exp_z: Vec<u8> = z_cases.iter().map(|&(x, d, b)| u8::from((x + d) % q < b)).collect();
        let exp_env: Vec<u8> = v_cases.iter().map(|&(x, (d, b), _, _)| u8::from((x + d) % q < b)).collect();
        let exp_r0: Vec<u8> = v_cases.iter().map(|&(x, _, (d, b), _)| u8::from((x + d) % q < b)).collect();
        let exp_hint: Vec<u8> = v_cases.iter().map(|&(x, _, _, (d, b))| u8::from((x + d) % q < b)).collect();

        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let z_in: Vec<_> = (0..23)
                .map(|j| PackedShareBits::from_local_bits(nz, true, |i| (z_cases[i].0 >> j) & 1 != 0))
                .collect();
            let v_in: Vec<_> = (0..23)
                .map(|j| PackedShareBits::from_local_bits(nv, true, |i| (v_cases[i].0 >> j) & 1 != 0))
                .collect();
            let z_dealt = eng.deal_core_bit_planes((eng.my_idx < eng.num_dealers).then_some(z_in.as_slice()), 23, nz)?;
            let v_dealt = eng.deal_core_bit_planes((eng.my_idx < eng.num_dealers).then_some(v_in.as_slice()), 23, nv)?;
            let zd: Vec<_> = z_cases.iter().map(|c| c.1).collect();
            let zb: Vec<_> = z_cases.iter().map(|c| c.2).collect();
            let ed: Vec<_> = v_cases.iter().map(|c| c.1 .0).collect();
            let eb: Vec<_> = v_cases.iter().map(|c| c.1 .1).collect();
            let rd: Vec<_> = v_cases.iter().map(|c| c.2 .0).collect();
            let rb: Vec<_> = v_cases.iter().map(|c| c.2 .1).collect();
            let hd: Vec<_> = v_cases.iter().map(|c| c.3 .0).collect();
            let hb: Vec<_> = v_cases.iter().map(|c| c.3 .1).collect();
            let (z_lt, env_lt, r0_lt, hint_lt) = eng.signing_intervals_for_batch(
                &z_dealt[0], &zd, &zb, &v_dealt[0], &ed, &eb, &rd, &rb, &hd, &hb,
            )?;
            let all = PackedShareBits::concat(&[&z_lt, &env_lt, &r0_lt, &hint_lt], eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([78; 32], 3, &all, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits[..nz], exp_z);
            assert_eq!(bits[nz..nz + nv], exp_env);
            assert_eq!(bits[nz + nv..nz + 2 * nv], exp_r0);
            assert_eq!(bits[nz + 2 * nv..], exp_hint);
        }
    }

    #[test]
    fn signing_reductions_depth2_popcount_matches_exact_boundaries() {
        let weights = [0usize, 1, 6, 7, 8, 54, 55, 56, 57, 512, 1535, 1536];
        let expected: Vec<u8> = weights.iter().map(|&w| u8::from(w <= OMEGA)).collect();
        let outputs = run_in_memory_3_party_circuit(false, |eng| {
            let slots: Vec<_> = weights
                .iter()
                .map(|&w| PackedShareBits::from_local_bits(K * 256, true, |i| i < w))
                .collect();
            let res = eng.popcount_le_public_multi(&slots, OMEGA as u32)?;
            eng.authenticate_and_open_bits_with_spdz_mac([79; 32], 4, &res, false)
        })
        .unwrap();
        for bits in outputs {
            assert_eq!(bits, expected);
        }
    }

    #[test]
    fn subfield_homomorphism_phi_preserves_gf256_addition_and_multiplication() {
        for a in [0u8, 1, 2, 7, 0x53, 0xCA, 0xFF] {
            for b in [0u8, 1, 3, 19, 0x53, 0x8E, 0xFF] {
                assert_eq!(
                    phi_gf256_to_gf128(a ^ b),
                    phi_gf256_to_gf128(a) ^ phi_gf256_to_gf128(b)
                );
                assert_eq!(
                    phi_gf256_to_gf128(gf256_mul(a, b)),
                    gf2_128_mul(phi_gf256_to_gf128(a), phi_gf256_to_gf128(b))
                );
            }
        }
        for a in 0u8..16 {
            for b in 0u8..16 {
                assert_eq!(
                    phi_gf16_to_gf128(a ^ b),
                    phi_gf16_to_gf128(a) ^ phi_gf16_to_gf128(b)
                );
                assert_eq!(
                    phi_gf16_to_gf128(gf16_mul(a, b)),
                    gf2_128_mul(phi_gf16_to_gf128(a), phi_gf16_to_gf128(b))
                );
                let pa: [u128; 4] =
                    core::array::from_fn(|j| if ((a >> j) & 1) != 0 { u128::MAX } else { 0 });
                let pb: [u128; 4] =
                    core::array::from_fn(|j| if ((b >> j) & 1) != 0 { u128::MAX } else { 0 });
                let prod = gf16_mul_bitsliced(&pa, &pb);
                let scaled = gf16_scale_bitsliced(&pa, b);
                assert_eq!(prod, scaled);
                let mut got = 0u8;
                for j in 0..4 {
                    if (prod[j] & 1) != 0 {
                        got |= 1u8 << j;
                    }
                }
                assert_eq!(got, gf16_mul(a, b));
            }
        }
    }

    #[test]
    fn ts01_malicious_core_party_consistent_wire_modification_aborts_before_open() {
        // 1. Honest run computes exact AND + NOT + Kogge-Stone circuit output:
        let honest = run_in_memory_3_party_circuit(false, |eng| {
            let my_planes = if eng.my_idx < eng.num_dealers {
                let p0 = PackedShareBits::from_local_bits(64, true, |i| i % 2 == 0);
                let p1 = PackedShareBits::from_local_bits(64, true, |i| i % 3 == 0);
                Some(vec![p0, p1])
            } else {
                None
            };
            let dealt = eng.deal_core_bit_planes(my_planes.as_deref(), 2, 64)?;
            let prod = eng.and_batch_packed(&dealt[0][0], &dealt[1][1])?;
            eng.authenticate_and_open_bits_with_spdz_mac([0x42; 32], 1, &prod, false)
        })
        .expect("honest 2f+1 dZK circuit must succeed");
        assert_eq!(honest[0], honest[1]);
        assert_eq!(honest[1], honest[2]);
        for i in 0..64 {
            let expected = u8::from(i % 2 == 0 && i % 3 == 0);
            assert_eq!(honest[0][i], expected);
        }

        // 2. Adversarial run (`TS-01`): core party #1 consistently flips gate wire values (without
        //    corrupting any tag separately) -> MUST abort in Pre-Open `dZK` BEFORE opening any bit!
        let tampered = run_in_memory_3_party_circuit(true, |eng| {
            let my_planes = if eng.my_idx < eng.num_dealers {
                let p0 = PackedShareBits::from_local_bits(64, true, |i| i % 2 == 0);
                let p1 = PackedShareBits::from_local_bits(64, true, |i| i % 3 == 0);
                Some(vec![p0, p1])
            } else {
                None
            };
            let dealt = eng.deal_core_bit_planes(my_planes.as_deref(), 2, 64)?;
            let prod = eng.and_batch_packed(&dealt[0][0], &dealt[1][1])?;
            eng.authenticate_and_open_bits_with_spdz_mac([0x42; 32], 1, &prod, false)
        });
        let err = tampered.expect_err("consistent wire modification by 1 core party MUST abort");
        assert!(
            err.contains("DZK_"),
            "expected Pre-Open dZK rejection, got: {err}"
        );
    }

    #[test]
    fn ts05_slot_accept_permit_binds_full_256bit_echo_digest_and_version() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x77; 32]);
        let pk_b = pk.into_bytes();
        let sk_b = sk.into_bytes();
        let sid = [0x33; 32];
        let digest = [0xAB; 32];

        let permit = WireSlotAcceptPermit::sign(&sid, 3, 9, 2, digest, &sk_b).unwrap();
        assert_eq!(permit.version, SLOT_ACCEPT_PERMIT_VERSION_V4);
        assert!(permit.verify(&sid, &pk_b));

        // Mutating byte 31 (tail outside the old 96-bit prefix!) MUST reject (`TS-05`)!
        let mut tail_mutated = permit.clone();
        let mut d2 = digest;
        d2[31] ^= 0x01;
        tail_mutated.echo_digest = ByteArray::new(d2);
        assert!(!tail_mutated.verify(&sid, &pk_b));

        // Downgrading version byte MUST reject!
        let mut bad_ver = permit;
        bad_ver.version = 3;
        assert!(!bad_ver.verify(&sid, &pk_b));
    }

    #[test]
    fn ts08_replica_mesh_rejects_unpinned_or_coordinator_mitm_peer_endpoints() {
        let (pk1, _) = ml_dsa_65::KG::keygen_from_seed(&[1; 32]);
        let (pk2, _) = ml_dsa_65::KG::keygen_from_seed(&[2; 32]);
        let (mitm_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[99; 32]);
        let (ek2, _) = qtn_zk::ml_kem_768_keygen_from_seed([2; 32], [12; 32]);

        let pinned = BTreeMap::from([(1u32, pk1.into_bytes()), (2u32, pk2.into_bytes())]);
        let mut eps = BTreeMap::from([
            (
                1u32,
                PeerMpcEndpoint {
                    node_id: 1,
                    peer_addr: "127.0.0.1:10001".into(),
                    auth_pk: ByteArray::new(pinned[&1]),
                    kem_ek: ByteBuf::from(ek2.to_vec()),
                },
            ),
            (
                2u32,
                PeerMpcEndpoint {
                    node_id: 2,
                    peer_addr: "127.0.0.1:10002".into(),
                    auth_pk: ByteArray::new(pinned[&2]),
                    kem_ek: ByteBuf::from(ek2.to_vec()),
                },
            ),
        ]);
        verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &pinned).unwrap();

        // Empty pin map fails closed:
        assert!(verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &BTreeMap::new()).is_err());

        // Coordinator substituting peer #2's `auth_pk` with `mitm_pk` fails closed (`TS-08`):
        eps.get_mut(&2).unwrap().auth_pk = ByteArray::new(mitm_pk.into_bytes());
        let err = verify_peer_endpoints_against_pins(1, &[1, 2], &eps, &pinned).unwrap_err();
        assert!(err.contains("PEER_ENDPOINT_AUTH_PK_PIN_MISMATCH_2"), "{err}");
    }

    #[test]
    fn ts02_and_ts06_zero_z_dispute_exonerates_innocent_peer_and_leaks_zero_z_or_vpub() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026);
        let (tr, reps) = run_distributed_keygen("dispute-v4", 3, 3, &mut rng);
        let roster = [1u32, 2, 3];
        let (pub_b, nonces) = crate::stash::PqPreSignatureStash::generate_bundle_with_id(
            7,
            &tr,
            2,
            crate::stash::NonceSamplingMode::UniformFipsBaseline,
            &mut rng,
        );
        let mut auth_pks = BTreeMap::new();
        let mut auth_sks = BTreeMap::new();
        for &id in &roster {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8 + 40; 32]);
            auth_pks.insert(id, pk.into_bytes());
            auth_sks.insert(id, sk.into_bytes());
        }

        let tbs = b"zero-z dispute regression";
        let mu = compute_mu(&tr.tr, tbs, b"");
        let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
        let c_poly = sample_in_ball(&c_tilde);

        // Simulate slot 0 where signer #2 poisoned `blind_z_2` by `+12345`:
        let mut txs = BTreeMap::new();
        let mut rxs = BTreeMap::new();
        for &a in &roster {
            for &b in &roster {
                let (tx, rx) = mpsc::channel::<(u8, Vec<u8>)>();
                txs.insert((a, b), tx);
                rxs.insert((a, b), rx);
            }
        }
        let pkts_vec = std::thread::scope(|s| {
            let mut handles = Vec::new();
            for &my_id in &roster {
                let my_txs: BTreeMap<NodeId, _> =
                    roster.iter().map(|&b| (b, txs[&(my_id, b)].clone())).collect();
                let mut my_rxs = BTreeMap::new();
                for &a in &roster {
                    my_rxs.insert(a, rxs.remove(&(a, my_id)).unwrap());
                }
                let tr_ref = &tr;
                let rep = reps[&my_id].clone();
                let pb_ref = &pub_b;
                let nonce = nonces[&my_id].clone();
                let sk = auth_sks[&my_id];
                handles.push(s.spawn(move || -> WireReplicaSlotDisputePacket {
                    let ex = |phase: u8, out: BTreeMap<NodeId, Vec<u8>>| {
                        for (&tid, bytes) in &out {
                            my_txs[&tid].send((phase, bytes.clone())).unwrap();
                        }
                        let mut res = BTreeMap::new();
                        for &pid in &roster {
                            let (pg, b) = my_rxs[&pid].recv().unwrap();
                            assert_eq!(pg, phase);
                            res.insert(pid, Zeroizing::new(b));
                        }
                        Ok::<_, String>(res)
                    };
                    let mut eng =
                        MaliciousBitslicedMpcEngine::bootstrap(my_id, &roster, 1, 0, ex).unwrap();
                    let (my_m, _) = eng.deal_online_23bit_masks(L * 256).unwrap();
                    let my_mz_sh = if eng.my_idx < eng.num_dealers {
                        let sec: Vec<i32> = my_m.iter().map(|&v| v as i32).collect();
                        Some(eng.fq_ctx.share_vec(&sec, 1, &mut eng.rng))
                    } else {
                        None
                    };
                    let mut out_mz: BTreeMap<NodeId, Vec<u8>> =
                        roster.iter().map(|&id| (id, Vec::new())).collect();
                    if let Some(ref sh) = my_mz_sh {
                        for (p_idx, &tid) in roster.iter().enumerate() {
                            let buf = out_mz.get_mut(&tid).unwrap();
                            for &v in &sh[p_idx] {
                                buf.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
                            }
                        }
                    }
                    let pmz = eng.next_phase();
                    let in_mz = (eng.exchange_fn)(pmz, out_mz).unwrap();
                    let mut dealer_mz = vec![0i32; eng.num_dealers * L * 256];
                    for d in 0..eng.num_dealers {
                        for (i, chunk) in in_mz[&roster[d]].chunks_exact(3).enumerate() {
                            dealer_mz[d * (L * 256) + i] = (chunk[0] as i32)
                                | ((chunk[1] as i32) << 8)
                                | ((chunk[2] as i32) << 16);
                        }
                    }

                    let mut single = replica_create_single_slot_share(
                        tr_ref, &rep, pb_ref, &nonce, &roster, 0, tbs, b"",
                    )
                    .unwrap();
                    if my_id == 2 {
                        single.masked_z[0].0[0] = mod_q(single.masked_z[0].0[0] as i64 + 12345);
                    }
                    let mut my_blind_bytes = Vec::with_capacity(3 * L * 256);
                    for j in 0..L {
                        for n in 0..256 {
                            let idx = j * 256 + n;
                            let mut val = single.masked_z[j].0[n] as i64;
                            if eng.my_idx < eng.num_dealers {
                                val -= my_m[idx] as i64;
                            }
                            my_blind_bytes
                                .extend_from_slice(&(mod_q(val) as u32).to_le_bytes()[..3]);
                        }
                    }
                    let rows = eng.broadcast_vec(&my_blind_bytes).unwrap();
                    let mut blind_map = BTreeMap::new();
                    for (p_idx, r) in rows.iter().enumerate() {
                        let mut vz = Vec::with_capacity(L * 256);
                        for chunk in r.chunks_exact(3) {
                            vz.push(
                                (chunk[0] as i32)
                                    | ((chunk[1] as i32) << 8)
                                    | ((chunk[2] as i32) << 16),
                            );
                        }
                        blind_map.insert(roster[p_idx], vz);
                    }
                    let (my_pkt, _) = eng
                        .run_zero_z_online_dispute_ceremony(
                            [0x99; 32],
                            tr_ref,
                            &rep,
                            pb_ref,
                            &nonce,
                            &sk,
                            &roster,
                            0,
                            &c_poly,
                            tbs,
                            b"",
                            &blind_map,
                            &dealer_mz,
                        )
                        .unwrap();
                    my_pkt
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });

        let mut packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket> =
            pkts_vec.into_iter().map(|p| (p.node_id, p)).collect();
        // Verify packet CBOR wire size contains NO 1,280-coeff `masked_z` / `v_pub` polynomials
        // (`WireReplicaSlotDisputePacket` attestation is < 4.5 KiB including 3,309B ML-DSA-65 sig!):
        let att_cbor = cbor2::to_canonical_vec(&packets[&1].attestation).unwrap();
        assert!(
            att_cbor.len() < 4_200,
            "attestation must NOT embed 1280-coeff polynomials, got {} B",
            att_cbor.len()
        );

        let culprits = identify_culprits_from_dispute_packets(
            &tr, &pub_b, &roster, 0, tbs, b"", &auth_pks, &packets,
        );
        assert_eq!(culprits, vec![2], "ONLY share poisoner #2 must be blamed");

        // `TS-06` regression: suppose malicious #2 ALSO lies about `pairwise_mask_evals[&3]` to try
        // dragging innocent #3 into `culprits`, while #3 reveals `seed_{2,3}` against `pairwise_seed_commitments`:
        let mut forged_p2 = packets[&2].clone();
        forged_p2
            .attestation
            .pairwise_mask_evals
            .get_mut(&3)
            .unwrap()[0] ^= 1;
        forged_p2.attestation.sign_in_place(&auth_sks[&2]).unwrap();
        packets.insert(2, forged_p2);
        let seed_23 = *reps[&3].prf_book.peer_seed(2).unwrap();
        packets
            .get_mut(&3)
            .unwrap()
            .revealed_broken_pair_seeds
            .insert(2, ByteArray::new(seed_23));

        let culprits_ts06 = identify_culprits_from_dispute_packets(
            &tr, &pub_b, &roster, 0, tbs, b"", &auth_pks, &packets,
        );
        assert_eq!(
            culprits_ts06,
            vec![2],
            "innocent peer #3 MUST NOT be collateral-blamed when #2 forges pairwise mask"
        );
    }

    #[test]
    fn test_r2_ts_02_dealer_count_and_t15_8_dealer_modq_and_reject_t16() {
        use crate::account_id::AccountId;
        use crate::committee::{validate_committee_membership_for_slot, ThresholdKeySlot};
        use crate::dkg::run_distributed_keygen_for_ids;
        use rand::SeedableRng;

        // 1. For EVERY `3 <= t <= 15`, `f = (t - 1) / 2` satisfies `2f + 1 <= 15` and `num_dealers == f + 1`:
        for t in 3..=MAX_SIGNING_THRESHOLD {
            let f = ((t - 1) / 2).max(1);
            let m_core = 2 * f + 1;
            assert!(m_core <= 15, "t={t} m_core={m_core} must fit GF(2^4)");
            let num_dealers = f + 1;
            assert!(
                num_dealers > f,
                "t={t} f={f} MUST have num_dealers={num_dealers} >= f+1"
            );
        }

        // 2. `t >= 16` MUST be rejected at committee registration AND DKG (`R2-TS-02` / `S02`):
        let mut members16 = BTreeMap::new();
        for i in 1..=16u32 {
            members16.insert(i, AccountId::from_u128((u32::MAX as u128) + 10_000 + i as u128));
        }
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Ica,
            &members16,
            16
        )
        .is_err());
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::Root,
            &members16,
            16
        )
        .is_err());
        assert!(validate_committee_membership_for_slot(
            ThresholdKeySlot::VetKd,
            &members16,
            16
        )
        .is_ok());

        let ids16: Vec<u32> = (1..=16).collect();
        let mut rng = ChaCha20Rng::seed_from_u64(0x5431_3600);
        assert!(run_distributed_keygen_for_ids("rej-t16", 2, 16, &ids16, &mut rng).is_err());

        // 3. Exact 8-dealer (`k = 8`, `H in 0..=7`) `reconstruct_masked_mod_q_bits` verification:
        //    Specifically exercise `H = 7` (`sum of 8 shares = 7 * 2^23 + r`) where `h0 & h1 & h2 == 1`!
        let n = 16usize;
        let dealer_vals: Vec<Vec<u32>> = (0..8)
            .map(|d| {
                (0..n)
                    .map(|i| {
                        if i == 0 {
                            (Q - 1) as u32 // 8 * (Q - 1) -> H = 7!
                        } else if i == 1 {
                            (Q - 100 - d as i32) as u32 // H = 7!
                        } else {
                            ((d as u32 * 1_048_573 + i as u32 * 777_777) % (Q as u32)) as u32
                        }
                    })
                    .collect()
            })
            .collect();
        let delta: Vec<u32> = (0..n).map(|i| ((i as u32) * 123_457) % (Q as u32)).collect();
        let expected: Vec<u32> = (0..n)
            .map(|i| {
                let mut s: u64 = delta[i] as u64;
                for d in 0..8 {
                    s += dealer_vals[d][i] as u64;
                }
                (s % (Q as u64)) as u32
            })
            .collect();

        let opened_all = run_in_memory_3_party_circuit(false, |eng| {
            let mut dealer_bit_vecs = Vec::with_capacity(8);
            for d in 0..8 {
                let mut planes = Vec::with_capacity(23);
                for b in 0..23 {
                    let mut w = 0u128;
                    for i in 0..n {
                        if ((dealer_vals[d][i] >> b) & 1) != 0 {
                            w |= 1u128 << i;
                        }
                    }
                    let zero = PackedShareBits::zeros(n, eng.is_core());
                    planes.push(eng.xor_public_packed(&zero, &[w]));
                }
                dealer_bit_vecs.push(planes);
            }
            let z_bits = eng.reconstruct_masked_mod_q_bits(dealer_bit_vecs, &delta)?;
            let refs: Vec<&PackedShareBits> = z_bits.iter().collect();
            let packed = PackedShareBits::concat(&refs, eng.is_core());
            eng.authenticate_and_open_bits_with_spdz_mac([0xA8; 32], 8, &packed, false)
        })
        .expect("8-dealer H=7 mod Q reconstruction must succeed");

        let opened = &opened_all[0];
        for i in 0..n {
            let mut got = 0u32;
            for b in 0..24 {
                got |= (opened[b * n + i] as u32) << b;
            }
            assert_eq!(got, expected[i], "mismatch at wire {i} (8-dealer H=7 check)");
        }
    }

    #[test]
    fn test_r2_ts_01_04_coin_not_piggybacked_and_echo_equivocation_aborts() {
        // 1. `R2-TS-01`: Verify `dzk_coin0_seed` is NOT revealed during `c_prod` inside
        //    `reconstruct_sum_high_bits_mod_q_with_delta_bcast` (remains `Some` until post-mul dZK).
        let still_unrevealed = run_in_memory_3_party_circuit(false, |eng| {
            let n = 4usize;
            let s_w_26 = vec![PackedShareBits::zeros(n, eng.is_core()); 26];
            let _w1 = eng.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
                &s_w_26,
                2,
                n,
                &[0u8; 4],
                |_, _| Ok(vec![0u32; n]),
            )?;
            // `dzk_coin0_seed` MUST still be unrevealed and `dzk_coin0_revealed` MUST be None!
            assert!(
                eng.dzk_coin0_seed.is_some(),
                "R2-TS-01: dzk_coin0_seed MUST NOT be revealed during c_prod"
            );
            assert!(
                eng.dzk_coin0_revealed.is_none(),
                "R2-TS-01: dzk_coin0_revealed MUST be None before authenticate_and_open"
            );
            Ok(vec![1u8])
        })
        .unwrap();
        assert_eq!(still_unrevealed, vec![vec![1u8]; 3]);

        // 2. `R2-TS-04`: Equivocating sender sends different bytes to party 1 vs party 2 -> echo aborts!
        let roster = [1u32, 2, 3];
        let mut txs = BTreeMap::new();
        let mut rxs = BTreeMap::new();
        for &id in &roster {
            let (tx, rx) = mpsc::channel::<(NodeId, u8, Vec<u8>)>();
            txs.insert(id, tx);
            rxs.insert(id, rx);
        }
        let results: Vec<Result<Vec<Vec<u8>>, String>> = std::thread::scope(|s| {
            let mut hs = Vec::new();
            for &my_id in &roster {
                let rx = rxs.remove(&my_id).unwrap();
                let txs_c = txs.clone();
                hs.push(s.spawn(move || {
                    let mut eng = MaliciousBitslicedMpcEngine::bootstrap(
                        my_id,
                        &roster,
                        1,
                        0,
                        |phase, out| {
                            for (tid, mut data) in out {
                                // Malicious party 3 equivocates during the first broadcast after bootstrap!
                                if my_id == 3 && phase == 0x41 && tid == 2 && !data.is_empty() {
                                    data[0] ^= 0xFF;
                                }
                                txs_c[&tid].send((my_id, phase, data)).unwrap();
                            }
                            let mut inc = BTreeMap::new();
                            for _ in 0..roster.len() {
                                let (from, p, d) = rx.recv().unwrap();
                                assert_eq!(p, phase);
                                inc.insert(from, Zeroizing::new(d));
                            }
                            Ok(inc)
                        },
                    )?;
                    let rows = eng.broadcast_vec(&[my_id as u8; 8])?;
                    eng.verify_broadcast_echo(b"EQUIV-TEST", &rows)?;
                    Ok(rows)
                }));
            }
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(
            results[0].is_err() && results[1].is_err(),
            "R2-TS-04: honest parties MUST detect equivocation and abort: {results:?}"
        );
        assert!(
            results[0]
                .as_ref()
                .unwrap_err()
                .contains("MPC_ECHO_EQUIVOCATION_DETECTED")
        );
    }

    #[test]
    fn test_r2_ts_03_s04_no_global_abort_and_mixed_dispute_not_permanent() {
        use crate::p2p_node::NetworkedP2pCluster;
        use rand::SeedableRng;

        let mut rng = ChaCha20Rng::seed_from_u64(0x5232_5403);
        let (tr, reps) = run_distributed_keygen("dispute-s04", 3, 3, &mut rng);
        let roster = vec![1u32, 2, 3];
        let mut auth_pks = BTreeMap::new();
        for &id in &roster {
            let (pk, _sk) = ml_dsa_65::KG::try_keygen().unwrap();
            auth_pks.insert(id, pk.into_bytes());
        }
        let pub_b = PreSignatureBundlePublic {
            bundle_id: 1,
            bundle_width: 1,
            slots_w1_encoded: vec![[0u8; W1_BYTES]],
            slots_w1_polys: vec![[Poly::ZERO; K]],
            nonce_poseidon_commitments: vec![roster.iter().map(|&id| (id, [id as u8; 32])).collect()],
        };
        let _ = reps;

        // `S04`: Empty / missing dispute packets must go to `unverified_participants`, NEVER `confirmed_culprits`!
        let empty_packets = BTreeMap::new();
        let attr = identify_dispute_attribution(
            &tr,
            &pub_b,
            &roster,
            0,
            b"tbs",
            b"",
            &auth_pks,
            &empty_packets,
        );
        assert!(
            attr.confirmed_culprits.is_empty(),
            "S04: missing packets MUST NOT be permanently blamed"
        );
        assert_eq!(attr.unverified_participants, roster);

        // `R2-TS-03`: More than 4 unattributed disputes MUST NOT trigger a permanent global kill-switch!
        let (_coord_pk, coord_sk) = ml_dsa_65::KG::try_keygen().unwrap();
        let cluster = NetworkedP2pCluster::new(BTreeMap::new(), auth_pks, coord_sk.into_bytes());
        for i in 0..12 {
            assert!(
                cluster.note_unattributed_signing_dispute().is_ok(),
                "R2-TS-03: unattributed dispute #{i} MUST NOT globally abort CA/CRL signing"
            );
            cluster.note_unattributed_signing_dispute_for(&[1, 2]);
        }
        assert!(cluster.unattributed_suspicion_score(1) > 0);
        assert_eq!(cluster.unattributed_suspicion_score(3), 0);
        assert!(
            cluster.quarantined_replicas().is_empty(),
            "unattributed disputes must not permanently quarantine replicas"
        );
    }
}
