//! Networked P2P / TCP Replica Nodes (`1..=13` Signer + `dACME` + `PQ-vetKD` Daemons) — v0.3.0.
//!
//! Security upgrades over v0.2.1:
//! 1. **Authenticated RPC Envelopes (`ML-DSA-65`)**: Every RPC request is wrapped in
//!    `AuthenticatedP2pRpcEnvelope` carrying a monotonic `rpc_nonce` (anti-replay) and an
//!    `ML-DSA-65` signature verified against the pinned `coordinator_pk_bytes`. Unauthenticated
//!    callers are rejected immediately.
//! 2. **Anti-Overwrite Nonce Provisioning**: `ProvisionNonceShare` rejects BOTH consumed IDs AND
//!    already-provisioned `bundle_id`s so an attacker cannot overwrite an honest nonce share.
//! 3. **Optional Persistent WAL Tombstones**: Supports append-only `fsync`ed disk tombstones
//!    (`tombstone_wal_path`) so consumed `bundle_id`s and `vetkd_session_id`s survive restarts.
//! 4. **Replica-Side `PQ-vetKD` ZK Verification + Signed Shares + Session Anti-Replay**:
//!    Replicas verify `ct.zk_proof` before decryption, reject duplicate `session_id`s, and sign
//!    every `ReplicaEncryptedVetKdShare` with their `ML-DSA-65` identity key.
//! 5. **Ephemeral Disputed-Slot Mask Opening (`OpenDisputedSlotMask`)**: Exposes ONLY the single
//!    disputed `(bundle_id, slot_idx)` zero-sum mask vectors — NEVER long-term pairwise PRF seeds.
//! 6. **Zero-panic wire deserialization**, OS CSPRNG (`os_seeded_rng()`), HTTP-01 CRLF/path
//!    injection defense, `8 KiB` response cap, socket timeouts, and concurrency cap.
//! 7. **Live quorum selection**: transport failures mark a replica suspected for
//!    [`REPLICA_SUSPECT_TTL`]; signers are picked among live holders ([`choose_live_signers`]),
//!    and a round that hits an unreachable replica is retried with a fresh pre-signature bundle
//!    or vetKD session id ([`VETKD_RETRY_SHIFT`]), never by re-sending a spent one elsewhere.
//! 8. **Non-Repudiable Replica Responses (`COSE_Sign1`, `ML-DSA-65`)**: Both
//!    [`WireSigShareBundle`] and [`WireSlotMaskOpening`] carry mandatory `COSE_Sign1` signatures
//!    from the replica's persistent identity key bound to `(node_id, bundle_id, signer_set, tbs)` /
//!    `slot_idx` and verified by [`NetworkedP2pCluster`].
//!
//! > **Single-Host Multi-Process Loopback Prototype Notice (`TS-12`)**: `qtn_core::p2p_node` is
//! > the single-host multi-process loopback (`127.0.0.1`) prototype cluster used by `qtn-core`.
//! > Inter-replica MPC traffic (`ParticipateDealerlessPresig`, `ParticipatePrivateOnlineSign`)
//! > runs over 1-RTT mutual FIPS 203 `ML-KEM-768` + FIPS 204 `ML-DSA-65` -> `ChaCha20-Poly1305`
//! > AEAD streams with locally pinned peer identity keys (`TS-08`), while coordinator-to-replica
//! > control RPCs bind to `127.0.0.1` authenticated by `AuthenticatedP2pRpcEnvelope`. Multi-host
//! > WAN deployments use the dedicated `qtn-node` binaries (`qtn-validator` + `qtn-signer`) over
//! > `pq_transport` (`X25519 + ML-KEM-768 + ML-DSA-65`).

use crate::dkg::{PqKeyTranscript, ReplicaState};
use crate::bitsliced_mpc::{
    compute_peer_online_session_id, run_replica_peer_online_sign, run_replica_peer_presig_ceremony,
    PeerMpcEndpoint, PeerStreamMailbox, ReplicaOnlineSignOutcome, WireReplicaSlotDisputePacket,
    WireSlotAcceptPermit,
};
use std::fs;
use std::path::Path;
use crate::mp12_mpc::{
    InteractiveObliviousSampleG, ObliviousSampleGStepOut, VetKdSampleGRoundMsg,
};
use crate::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    hash_identity_to_syndrome_mp12, replica_derive_encrypted_vetkd_share_with_delta,
    replica_prove_standalone_vetkd_share_with_delta, unpack_poly_vec_mp12_30,
    verify_replica_vetkd_share_proof_with_delta, AggregatedEncryptedVetKdShare,
    PqTransportPublicKey, PqTransportSecretKey, PqVetKdCiphertext, ReplicaEncryptedVetKdShare,
    ReplicaVetKdShare, VetKdIbeMasterPublicKeyV3, MP12_N, VETKD_DELTA_Z_PACKED_BYTES,
    VETKD_GADGET_DIGITS, VETKD_K_MP12, VETKD_M1_MP12,
};
use crate::ring::{os_seeded_rng, w1_decode, Poly, L, PK_BYTES, Q, SIG_BYTES, W1_BYTES};
use crate::shamir::{signer_set_digest, validate_signer_set, NodeId};
use crate::signer::{
    evaluate_single_slot_shares, replica_create_single_slot_share, SingleSlotSigShare,
    SlotMaskOpening, ThresholdSigShareBundle, ThresholdSignError,
};
use crate::stash::{PreSignatureBundlePublic, ReplicaNonceBundleShare};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use qtn_zk::{
    ml_kem_768_keygen, validate_ml_kem_768_ek, ML_KEM_768_DK_BYTES, ML_KEM_768_EK_BYTES,
};
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Gateway-originated `PQ-vetKD` session IDs live in the upper half of the `u64` space
/// (`GATEWAY_VETKD_SESSION_NAMESPACE | n`), on-chain syscall `call_id`s in the lower half, so the
/// replicas' shared session tombstone set can never see a cross-origin collision.
pub const GATEWAY_VETKD_SESSION_NAMESPACE: u64 = 1u64 << 63;

const RPC_AUTH_CTX: &[u8] = b"qtn-p2p-rpc-auth-v3";
const VETKD_SHARE_SIG_CTX: &[u8] = b"qtn-vetkd-share-auth-v3";
const THRESHOLD_SIG_SHARE_COSE_CTX: &[u8] = b"qtn-threshold-sig-share-v1";
const DISPUTED_SLOT_MASK_COSE_CTX: &[u8] = b"qtn-disputed-slot-mask-v1";
const PAIRWISE_SLOT_MASK_COSE_CTX: &[u8] = b"qtn-pairwise-slot-mask-v1";
const MAX_RPC_FRAME_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP01_RESPONSE_BYTES: u64 = 8 * 1024;
const MAX_REPLICA_CONNS: usize = 64;
/// Upper bound on unconsumed pre-signature bundles retained in each replica's in-memory
/// `nonce_vault` (~200 KiB per bundle). Replicas outside a round's `t`-subset never sign that
/// bundle; evicting the oldest ID prevents unbounded RAM growth.
pub const MAX_REPLICA_NONCE_VAULT: usize = 256;
const MISSING_BUNDLE_ERR_PREFIX: &str = "missing bundle_id ";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePoly(pub Vec<i32>);

impl From<&Poly> for WirePoly {
    fn from(p: &Poly) -> Self {
        Self(p.0.to_vec())
    }
}

impl WirePoly {
    pub fn try_to_poly(&self) -> Result<Poly, String> {
        if self.0.len() != 256 {
            return Err(format!(
                "invalid WirePoly length: expected 256, got {}",
                self.0.len()
            ));
        }
        if !self.0.iter().all(|&c| (0..Q).contains(&c)) {
            return Err("non-canonical WirePoly coeff outside [0, Q)".into());
        }
        let arr: [i32; 256] = self.0.as_slice().try_into().unwrap();
        Ok(Poly(arr))
    }
}

fn wire_arr_to_poly<const N: usize>(arr: &[WirePoly; N]) -> Result<[Poly; N], String> {
    let mut tmp = Vec::with_capacity(N);
    for wp in arr {
        tmp.push(wp.try_to_poly()?);
    }
    Ok(core::array::from_fn(|i| tmp[i]))
}

#[derive(Clone, Cbor)]
pub struct WireNonceShare {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub y_shares: Vec<[WirePoly; L]>,
    #[cbor(key = 3)]
    pub y_salts: Vec<ByteArray<32>>,
}

impl From<&ReplicaNonceBundleShare> for WireNonceShare {
    fn from(s: &ReplicaNonceBundleShare) -> Self {
        Self {
            bundle_id: s.bundle_id,
            y_shares: s
                .y_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            y_salts: s.y_salts.iter().copied().map(ByteArray::new).collect(),
        }
    }
}

impl WireNonceShare {
    pub fn try_into_native(self) -> Result<ReplicaNonceBundleShare, String> {
        if self.y_shares.is_empty() || self.y_shares.len() != self.y_salts.len() {
            return Err("mismatched or empty y_shares / y_salts length".into());
        }
        let mut y_shares = Vec::with_capacity(self.y_shares.len());
        for arr in &self.y_shares {
            y_shares.push(wire_arr_to_poly(arr)?);
        }
        let y_salts = self.y_salts.into_iter().map(ByteArray::into_array).collect();
        Ok(ReplicaNonceBundleShare {
            bundle_id: self.bundle_id,
            y_shares,
            y_salts,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WirePublicBundle {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub bundle_width: usize,
    #[cbor(key = 3)]
    pub slots_w1_encoded: Vec<ByteBuf>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonce_poseidon_commitments: Vec<BTreeMap<NodeId, ByteArray<32>>>,
}

impl From<&PreSignatureBundlePublic> for WirePublicBundle {
    fn from(b: &PreSignatureBundlePublic) -> Self {
        Self {
            bundle_id: b.bundle_id,
            bundle_width: b.bundle_width,
            slots_w1_encoded: b
                .slots_w1_encoded
                .iter()
                .map(|a| ByteBuf::from(a.to_vec()))
                .collect(),
            nonce_poseidon_commitments: b
                .nonce_poseidon_commitments
                .iter()
                .map(|m| m.iter().map(|(&id, &c)| (id, ByteArray::new(c))).collect())
                .collect(),
        }
    }
}

impl WirePublicBundle {
    pub fn try_into_native(self) -> Result<PreSignatureBundlePublic, String> {
        if self.bundle_width == 0 || self.slots_w1_encoded.len() != self.bundle_width {
            return Err("WirePublicBundle bundle_width mismatch".into());
        }
        let mut slots_w1_encoded = Vec::with_capacity(self.bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(self.bundle_width);
        for w in &self.slots_w1_encoded {
            let arr: [u8; W1_BYTES] = w
                .as_slice()
                .try_into()
                .map_err(|_| "invalid w1 slot length (expected 768 B)".to_string())?;
            slots_w1_polys.push(w1_decode(&arr));
            slots_w1_encoded.push(arr);
        }
        if !self.nonce_poseidon_commitments.is_empty()
            && self.nonce_poseidon_commitments.len() != self.bundle_width
        {
            return Err("WirePublicBundle nonce_poseidon_commitments length mismatch".into());
        }
        let nonce_poseidon_commitments = self
            .nonce_poseidon_commitments
            .into_iter()
            .map(|m| m.into_iter().map(|(id, c)| (id, c.into_array())).collect())
            .collect();
        Ok(PreSignatureBundlePublic {
            bundle_id: self.bundle_id,
            bundle_width: self.bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        })
    }
}

fn sig_share_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    signer_set: &[NodeId],
    tbs_der: &[u8],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let tbs_hash: [u8; 32] = Sha3_256::digest(tbs_der).into();
    let mut aad = Vec::with_capacity(17 + 4 + 8 + 32 + 32);
    aad.extend_from_slice(b"QTN-SIG-SHARE-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad.extend_from_slice(&tbs_hash);
    aad
}

fn slot_mask_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    slot_idx: usize,
    signer_set: &[NodeId],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let mut aad = Vec::with_capacity(17 + 4 + 8 + 8 + 32);
    aad.extend_from_slice(b"QTN-SLOT-MASK-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&(slot_idx as u64).to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad
}

/// Domain-separated SHA3-256 digest of one pre-signature slot's public `w1` encoding, as signed
/// into [`WireSigShareBundle::slots_w1_digest`] and checked by on-chain `OpenSigningDispute`.
pub fn slot_w1_digest(w1_encoded: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SLOT-W1-DIGEST-V1|");
    h.update(w1_encoded);
    h.finalize().into()
}

/// Domain-separated SHA3-256 digest of one pre-signature slot's **offline** nonce-commitment
/// manifest `(bundle_id, slot_idx, w1_digest, sorted (node_id -> Y_i^(b,s)))`.
///
/// Every replica in the signing quorum computes and signs this digest from the offline nonce
/// preprocessing transcript (before `tbs_der` / challenge `c` is known). Requiring all `t`
/// signers' `WireSigShareBundle`s in `OpenSigningDispute` to agree on this digest prevents both:
/// - framing an honest signer by swapping `w1` or `Y_i`, AND
/// - a malicious signer who performs Pedersen-compensated tampering (`z_i' = y_i + c' s_i + delta`)
///   from choosing a forged online commitment `Y_i* = Poseidon2(y_i + delta)` to self-exonerate.
pub fn slot_nonce_manifest_digest(
    bundle_id: u64,
    slot_idx: u32,
    w1_encoded: &[u8],
    nonce_commitments: &BTreeMap<NodeId, ByteArray<32>>,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SLOT-NONCE-MANIFEST-V1|");
    h.update(bundle_id.to_be_bytes());
    h.update(slot_idx.to_be_bytes());
    h.update(slot_w1_digest(w1_encoded));
    h.update((nonce_commitments.len() as u64).to_be_bytes());
    for (&node_id, comm) in nonce_commitments {
        h.update(node_id.to_be_bytes());
        h.update(**comm);
    }
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSigShareBundle {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub masked_z_shares: Vec<[WirePoly; L]>,
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature over
    /// [`Self::canonical_digest`] with external AAD binding `(node_id, bundle_id, signer_set, tbs)`.
    #[cbor(key = 5)]
    pub replica_cose_sign1: ByteBuf,
    /// [`slot_w1_digest`] of every slot's public `w1` this replica answered, so an on-chain
    /// `OpenSigningDispute` cannot substitute another challenge `c` for the signed shares.
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_w1_digest: Vec<ByteArray<32>>,
    /// This replica's own per-slot Poseidon2 nonce commitments `Y_i^(b,s)` (empty when the nonce
    /// preprocessor publishes none); `OpenSigningDispute` accepts only these commitments.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_nonce_commitment: Vec<ByteArray<32>>,
    /// Per-slot [`slot_nonce_manifest_digest`] binding the **entire quorum's** offline nonce
    /// commitment map `{node_id -> Y_i^(b,s)}` + `w1_digest` (empty when no offline Poseidon2
    /// commitments were published). Cross-signed by every honest signer in `signer_set`, blocking
    /// online `Y_i* = Poseidon2(y_i + delta)` self-exoneration by a malicious signer.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_nonce_manifest_digest: Vec<ByteArray<32>>,
}

impl WireSigShareBundle {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, masked_z_shares,
    /// slots_w1_digest, slots_nonce_commitment, slots_nonce_manifest_digest)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-SIG-SHARE-DIGEST-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update((self.masked_z_shares.len() as u64).to_be_bytes());
        for slot in &self.masked_z_shares {
            for poly in slot {
                h.update((poly.0.len() as u32).to_be_bytes());
                for &c in &poly.0 {
                    h.update(c.to_be_bytes());
                }
            }
        }
        h.update((self.slots_w1_digest.len() as u64).to_be_bytes());
        for d in &self.slots_w1_digest {
            h.update(**d);
        }
        h.update((self.slots_nonce_commitment.len() as u64).to_be_bytes());
        for c in &self.slots_nonce_commitment {
            h.update(**c);
        }
        h.update((self.slots_nonce_manifest_digest.len() as u64).to_be_bytes());
        for m in &self.slots_nonce_manifest_digest {
            h.update(**m);
        }
        h.finalize().into()
    }

    /// Encodes `b` and signs its canonical digest with the replica's `ML-DSA-65` identity key.
    pub fn from_signed(
        b: &ThresholdSigShareBundle,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        slots_w1_encoded: &[[u8; W1_BYTES]],
        slots_nonce_commitment: &[[u8; 32]],
        slots_nonce_manifest_digest: &[[u8; 32]],
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let mut wire = Self {
            node_id: b.node_id,
            bundle_id: b.bundle_id,
            masked_z_shares: b
                .masked_z_shares
                .iter()
                .map(|arr| core::array::from_fn(|i| WirePoly::from(&arr[i])))
                .collect(),
            replica_cose_sign1: ByteBuf::new(),
            slots_w1_digest: slots_w1_encoded
                .iter()
                .map(|w1| ByteArray::new(slot_w1_digest(w1)))
                .collect(),
            slots_nonce_commitment: slots_nonce_commitment
                .iter()
                .map(|c| ByteArray::new(*c))
                .collect(),
            slots_nonce_manifest_digest: slots_nonce_manifest_digest
                .iter()
                .map(|m| ByteArray::new(*m))
                .collect(),
        };
        let digest = wire.canonical_digest();
        let aad = sig_share_cose_aad(b.node_id, b.bundle_id, signer_set, tbs_der);
        let kid = format!("qtn-replica-{}", b.node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: THRESHOLD_SIG_SHARE_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica sig-share COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the replica's `COSE_Sign1` signature against `replica_pk_bytes` and context bindings.
    pub fn verify_signature(
        &self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        if self.node_id != expected_id {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: node_id {} != expected {}",
                self.node_id, expected_id
            ));
        }
        if self.bundle_id != expected_bundle_id {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: bundle_id {} != expected {}",
                self.bundle_id, expected_bundle_id
            ));
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let aad = sig_share_cose_aad(expected_id, expected_bundle_id, signer_set, tbs_der);
        let verifier = MlDsa65CoseVerifier {
            ctx: THRESHOLD_SIG_SHARE_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_SIG_SHARE_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} share digest mismatch",
                expected_id
            ));
        }
        Ok(())
    }

    /// Verifies the replica's `COSE_Sign1` signature and converts into a native [`ThresholdSigShareBundle`].
    pub fn verify_and_into_native(
        self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<ThresholdSigShareBundle, String> {
        self.verify_signature(
            expected_id,
            expected_bundle_id,
            signer_set,
            tbs_der,
            replica_pk_bytes,
        )?;
        self.try_into_native()
    }

    pub fn try_into_native(self) -> Result<ThresholdSigShareBundle, String> {
        let mut masked_z_shares = Vec::with_capacity(self.masked_z_shares.len());
        for arr in &self.masked_z_shares {
            masked_z_shares.push(wire_arr_to_poly(arr)?);
        }
        Ok(ThresholdSigShareBundle {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            masked_z_shares,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WireSlotMaskOpening {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: usize,
    #[cbor(key = 4)]
    pub mask_z: [WirePoly; L],
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature over
    /// [`Self::canonical_digest`] with external AAD binding `(node_id, bundle_id, slot_idx, signer_set)`.
    #[cbor(key = 6)]
    pub replica_cose_sign1: ByteBuf,
}

impl WireSlotMaskOpening {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, slot_idx, mask_z)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-SLOT-MASK-DIGEST-V3|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update((self.slot_idx as u64).to_be_bytes());
        for poly in &self.mask_z {
            h.update((poly.0.len() as u32).to_be_bytes());
            for &c in &poly.0 {
                h.update(c.to_be_bytes());
            }
        }
        h.finalize().into()
    }

    /// Encodes `opening` and signs its canonical digest with the replica's `ML-DSA-65` identity key.
    pub fn from_signed(
        opening: &SlotMaskOpening,
        signer_set: &[NodeId],
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let mut wire = Self {
            node_id: opening.node_id,
            bundle_id: opening.bundle_id,
            slot_idx: opening.slot_idx,
            mask_z: core::array::from_fn(|i| WirePoly::from(&opening.mask_z[i])),
            replica_cose_sign1: ByteBuf::new(),
        };
        let digest = wire.canonical_digest();
        let aad = slot_mask_cose_aad(
            opening.node_id,
            opening.bundle_id,
            opening.slot_idx,
            signer_set,
        );
        let kid = format!("qtn-replica-{}", opening.node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: DISPUTED_SLOT_MASK_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica slot-mask COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the replica's `COSE_Sign1` signature and converts into a native [`SlotMaskOpening`].
    pub fn verify_and_into_native(
        self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        expected_slot_idx: usize,
        signer_set: &[NodeId],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<SlotMaskOpening, String> {
        if self.node_id != expected_id
            || self.bundle_id != expected_bundle_id
            || self.slot_idx != expected_slot_idx
        {
            return Err("REPLICA_SLOT_MASK_AUTH_REJECTED: opening header mismatch".into());
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_SLOT_MASK_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let aad = slot_mask_cose_aad(expected_id, expected_bundle_id, expected_slot_idx, signer_set);
        let verifier = MlDsa65CoseVerifier {
            ctx: DISPUTED_SLOT_MASK_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_SLOT_MASK_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_SLOT_MASK_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_SLOT_MASK_AUTH_REJECTED: replica #{} mask digest mismatch",
                expected_id
            ));
        }
        self.try_into_native()
    }

    pub fn try_into_native(self) -> Result<SlotMaskOpening, String> {
        Ok(SlotMaskOpening {
            node_id: self.node_id,
            bundle_id: self.bundle_id,
            slot_idx: self.slot_idx,
            mask_z: wire_arr_to_poly(&self.mask_z)?,
        })
    }
}

fn pairwise_mask_cose_aad(
    node_id: NodeId,
    bundle_id: u64,
    slot_idx: u32,
    signer_set: &[NodeId],
) -> Vec<u8> {
    let set_hash = signer_set_digest(signer_set);
    let mut aad = Vec::with_capacity(21 + 4 + 8 + 4 + 32);
    aad.extend_from_slice(b"QTN-PAIRWISE-MASK-V1|");
    aad.extend_from_slice(&node_id.to_be_bytes());
    aad.extend_from_slice(&bundle_id.to_be_bytes());
    aad.extend_from_slice(&slot_idx.to_be_bytes());
    aad.extend_from_slice(&set_hash);
    aad
}

/// Non-repudiable `COSE_Sign1`-signed per-peer pairwise mask opening for a single disputed
/// `(bundle_id, slot_idx)`.
///
/// Reveals ONLY the single-slot pairwise terms `m_{i,j}^{(b,s)}` (`peer_id -> [Poly; L]`) —
/// NEVER long-term pairwise PRF seeds. Allows peers to cross-check `m_{i,j} + m_{j,i} == 0`
/// and escalate any discrepancy to an unambiguous on-chain `PairwiseMaskForgery` fraud proof.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct WirePairwiseMaskOpening {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub slot_idx: u32,
    /// Per-peer pairwise `z` mask terms (`peer_id -> [WirePoly; L]`, for every `peer != node_id`).
    #[cbor(key = 4)]
    pub pairwise_z: BTreeMap<NodeId, [WirePoly; L]>,
    /// Mandatory RFC 9052 / RFC 9964 `COSE_Sign1` (`ML-DSA-65`) replica signature.
    #[cbor(key = 5)]
    pub replica_cose_sign1: ByteBuf,
}

impl WirePairwiseMaskOpening {
    /// Deterministic SHA3-256 digest of `(node_id, bundle_id, slot_idx, pairwise_z)`.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WIRE-PAIRWISE-MASK-DIGEST-V1|");
        h.update(self.node_id.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update(self.slot_idx.to_be_bytes());
        h.update((self.pairwise_z.len() as u64).to_be_bytes());
        for (peer_id, vec) in &self.pairwise_z {
            h.update(peer_id.to_be_bytes());
            for poly in vec {
                h.update((poly.0.len() as u32).to_be_bytes());
                for &c in &poly.0 {
                    h.update(c.to_be_bytes());
                }
            }
        }
        h.finalize().into()
    }

    /// Builds and `COSE_Sign1`-signs `node_id`'s per-peer mask opening for `(bundle_id, slot_idx)`.
    pub fn from_signed(
        node_id: NodeId,
        bundle_id: u64,
        slot_idx: u32,
        signer_set: &[NodeId],
        pairwise_z_native: &BTreeMap<NodeId, [Poly; L]>,
        replica_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    ) -> Result<Self, String> {
        let pairwise_z = pairwise_z_native
            .iter()
            .map(|(&peer, arr)| (peer, core::array::from_fn(|i| WirePoly::from(&arr[i]))))
            .collect();
        let mut wire = Self {
            node_id,
            bundle_id,
            slot_idx,
            pairwise_z,
            replica_cose_sign1: ByteBuf::new(),
        };
        let digest = wire.canonical_digest();
        let aad = pairwise_mask_cose_aad(node_id, bundle_id, slot_idx, signer_set);
        let kid = format!("qtn-replica-{}", node_id);
        let signer = MlDsa65CoseSigner {
            kid: kid.as_bytes(),
            ctx: PAIRWISE_SLOT_MASK_COSE_CTX,
            sk_bytes: replica_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(digest.to_vec()));
        let sig_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("replica pairwise-mask COSE_Sign1 encode failed: {}", e))?;
        wire.replica_cose_sign1 = ByteBuf::from(sig_bytes);
        Ok(wire)
    }

    /// Verifies the `COSE_Sign1` signature and checks that `pairwise_z` contains canonical
    /// polynomials for every `peer != expected_id` in `signer_set`.
    pub fn verify_signature(
        &self,
        expected_id: NodeId,
        expected_bundle_id: u64,
        expected_slot_idx: u32,
        signer_set: &[NodeId],
        replica_pk_bytes: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        if self.node_id != expected_id
            || self.bundle_id != expected_bundle_id
            || self.slot_idx != expected_slot_idx
        {
            return Err("REPLICA_PAIRWISE_MASK_AUTH_REJECTED: header mismatch".into());
        }
        if self.replica_cose_sign1.is_empty() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing COSE_Sign1 signature from replica #{}",
                expected_id
            ));
        }
        let expected_peers: BTreeSet<NodeId> = signer_set
            .iter()
            .copied()
            .filter(|&id| id != expected_id)
            .collect();
        if self.pairwise_z.len() != expected_peers.len() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: expected {} peer masks, got {}",
                expected_peers.len(),
                self.pairwise_z.len()
            ));
        }
        for peer in &expected_peers {
            let Some(vec) = self.pairwise_z.get(peer) else {
                return Err(format!(
                    "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing peer #{} mask",
                    peer
                ));
            };
            let _ = wire_arr_to_poly(vec)?;
        }
        let aad =
            pairwise_mask_cose_aad(expected_id, expected_bundle_id, expected_slot_idx, signer_set);
        let verifier = MlDsa65CoseVerifier {
            ctx: PAIRWISE_SLOT_MASK_COSE_CTX,
            pk_bytes: replica_pk_bytes,
        };
        let verified =
            Sign1Message::verify_and_decode(&verifier, &self.replica_cose_sign1, Some(&aad))
                .map_err(|e| {
                    format!(
                        "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: replica #{} COSE_Sign1 invalid: {}",
                        expected_id, e
                    )
                })?;
        let payload = verified.payload.ok_or_else(|| {
            "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: missing COSE_Sign1 digest payload".to_string()
        })?;
        let expected_digest = self.canonical_digest();
        if payload.as_slice() != expected_digest.as_slice() {
            return Err(format!(
                "REPLICA_PAIRWISE_MASK_AUTH_REJECTED: replica #{} digest mismatch",
                expected_id
            ));
        }
        Ok(())
    }

    /// Sums all per-peer `pairwise_z` vectors mod `q` into `node_id`'s total slot mask `mask_z`.
    pub fn sum_mask_z(&self) -> Result<[Poly; L], String> {
        let mut acc = [Poly::ZERO; L];
        for vec in self.pairwise_z.values() {
            let native = wire_arr_to_poly(vec)?;
            for i in 0..L {
                acc[i] = acc[i].add(&native[i]);
            }
        }
        Ok(acc)
    }

    /// Extracts one peer's native pairwise `z` mask polynomial vector.
    pub fn peer_mask_z(&self, peer_id: NodeId) -> Result<[Poly; L], String> {
        let vec = self
            .pairwise_z
            .get(&peer_id)
            .ok_or_else(|| format!("missing pairwise mask for peer #{}", peer_id))?;
        wire_arr_to_poly(vec)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedNodeAcmeAttestation {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub domain: String,
    #[cbor(key = 4)]
    pub verified_key_auth: String,
    #[cbor(key = 5)]
    pub node_sig_hex: String,
}

#[derive(Clone, Debug, Cbor)]
pub struct NodeHealthInfo {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub listen_addr: String,
    #[cbor(key = 3)]
    pub generation: u64,
    #[cbor(key = 4)]
    pub available_bundles: usize,
    #[cbor(key = 5)]
    pub consumed_bundles: usize,
    #[cbor(key = 6)]
    pub persistent_tombstone_wal: bool,
    #[cbor(key = 7)]
    pub rpc_auth_enforced: bool,
    #[cbor(key = 8)]
    pub vetkd_enabled: bool,
    #[cbor(key = 9)]
    pub vetkd_derivations: u64,
    #[cbor(key = 10)]
    #[serde(default)]
    pub available_vetkd_slots: usize,
}

struct MlDsa65CoseSigner<'a> {
    kid: &'a [u8],
    ctx: &'a [u8],
    sk_bytes: &'a [u8; ml_dsa_65::SK_LEN],
}

impl cose2::Signer for MlDsa65CoseSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.sk_bytes)
            .map_err(|_| CoseError::custom("invalid coordinator ML-DSA-65 SK"))?;
        sk.try_sign(data, self.ctx)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("ML-DSA-65 COSE_Sign1 signing failed"))
    }
}

struct MlDsa65CoseVerifier<'a> {
    ctx: &'a [u8],
    pk_bytes: &'a [u8; PK_BYTES],
}

impl cose2::Verifier for MlDsa65CoseVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("invalid ML-DSA-65 COSE signature length"))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*self.pk_bytes)
            .map_err(|_| CoseError::custom("invalid pinned coordinator PK"))?;
        if pk.verify(data, &sig_arr, self.ctx) {
            Ok(())
        } else {
            Err(CoseError::verify("invalid ML-DSA-65 COSE_Sign1 signature"))
        }
    }
}

/// RFC 9052 / RFC 9964 `COSE_Sign1` (`alg = -49` `ML-DSA-65`) envelope authenticating every
/// binary CBOR P2P RPC request against the coordinator's pinned `ML-DSA-65` public key.
#[derive(Cbor)]
pub struct AuthenticatedP2pRpcEnvelope {
    #[cbor(key = 1)]
    pub rpc_nonce: u64,
    /// Tagged `COSE_Sign1` bytes wrapping the canonical CBOR-encoded `P2pRpcRequest`.
    #[cbor(key = 2)]
    pub cose_sign1_bytes: ByteBuf,
}

impl AuthenticatedP2pRpcEnvelope {
    fn external_aad(rpc_nonce: u64) -> [u8; 24] {
        let mut aad = [0u8; 24];
        aad[..16].copy_from_slice(b"QTN-P2P-COSE-V3|");
        aad[16..24].copy_from_slice(&rpc_nonce.to_be_bytes());
        aad
    }

    pub fn sign(
        coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
        rpc_nonce: u64,
        req: &P2pRpcRequest,
    ) -> Result<Self, String> {
        let payload_cbor = cbor2::to_canonical_vec(req).map_err(|e| e.to_string())?;
        let aad = Self::external_aad(rpc_nonce);
        let signer = MlDsa65CoseSigner {
            kid: b"qtn-coordinator-g1",
            ctx: RPC_AUTH_CTX,
            sk_bytes: coordinator_sk_bytes,
        };
        let mut msg = Sign1Message::new(Some(payload_cbor));
        let cose_sign1_bytes = msg
            .sign_and_encode(&signer, Some(&aad))
            .map_err(|e| format!("COSE_Sign1 encode failed: {}", e))?;
        Ok(Self {
            rpc_nonce,
            cose_sign1_bytes: ByteBuf::from(cose_sign1_bytes),
        })
    }

    pub fn verify(&self, coordinator_pk_bytes: &[u8; PK_BYTES]) -> Result<P2pRpcRequest, String> {
        let aad = Self::external_aad(self.rpc_nonce);
        let verifier = MlDsa65CoseVerifier {
            ctx: RPC_AUTH_CTX,
            pk_bytes: coordinator_pk_bytes,
        };
        let verified = Sign1Message::verify_and_decode(&verifier, &self.cose_sign1_bytes, Some(&aad))
            .map_err(|e| format!("RPC_AUTH_REJECTED: {}", e))?;
        let payload = verified
            .payload
            .ok_or_else(|| "RPC_AUTH_REJECTED: missing COSE_Sign1 payload".to_string())?;
        cbor2::from_slice(&payload).map_err(|e| e.to_string())
    }
}

fn default_allow_loopback() -> bool {
    true
}

#[derive(Cbor)]
pub enum P2pRpcRequest {
    ProvisionNonceShare(WireNonceShare),
    VerifyHttp01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        /// Explicit `"host:port"` socket address OR `"AUTO_DNS"` to resolve `(domain, 80)` via DNS.
        #[cbor(key = 3)]
        http_target_addr: String,
        #[cbor(key = 4)]
        token: String,
        #[cbor(key = 5)]
        expected_key_auth: String,
        #[cbor(key = 6)]
        #[serde(default = "default_allow_loopback")]
        allow_loopback: bool,
    },
    /// RFC 8555 §8.4 DNS-01 challenge (`_acme-challenge.<base_domain>` TXT == `b64url(SHA256(keyAuth))`).
    /// Supports wildcard identifiers (`*.example.com`).
    VerifyDns01 {
        #[cbor(key = 1)]
        order_id: String,
        #[cbor(key = 2)]
        domain: String,
        #[cbor(key = 7)]
        resolver_addr: String,
        #[cbor(key = 8)]
        expected_txt_digest: String,
    },
    SignThresholdTbs {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
    },
    SignThresholdSingleSlot {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
    },
    OpenDisputedSlotMask {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    OpenPairwiseSlotMasks {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 13)]
        slot_idx: usize,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    VetKdSampleGBegin {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 19)]
        slot_id: u64,
        #[cbor(key = 15)]
        enforced_scope: String,
        #[cbor(key = 16)]
        enforced_identity: String,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
    },
    /// Advances an active Oblivious Active-Secure `SampleG` session by one round (`R2-VK-01`, `V03`).
    VetKdSampleGStep {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 31)]
        incoming: Vec<VetKdSampleGRoundMsg>,
    },
    DeriveEncryptedVetKdShare {
        #[cbor(key = 14)]
        session_id: u64,
        #[cbor(key = 15)]
        enforced_scope: String,
        #[cbor(key = 16)]
        enforced_identity: String,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 17)]
        #[serde(default)]
        ciphertext: Option<PqVetKdCiphertext>,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 19)]
        #[serde(default)]
        slot_id: u64,
        #[cbor(key = 25)]
        #[serde(default)]
        delta_z_packed: ByteBuf,
        #[cbor(key = 26)]
        #[serde(default)]
        prove_dispute_stark: bool,
    },
    GetPeerMpcEndpoint,
    ParticipateDealerlessPresig {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 20)]
        participants: Vec<NodeId>,
        #[cbor(key = 21)]
        peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint>,
    },
    PrepareOnlineSignSession {
        #[cbor(key = 12)]
        bundle_id: u64,
        #[cbor(key = 22)]
        bundle_width: usize,
    },
    ParticipatePrivateOnlineSign {
        #[cbor(key = 9)]
        pub_bundle: WirePublicBundle,
        #[cbor(key = 10)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 11)]
        tbs_der: ByteBuf,
        #[cbor(key = 21)]
        peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint>,
        #[cbor(key = 24)]
        #[serde(default)]
        ctx: ByteBuf,
    },
    SetTestSharePoisonDelta {
        #[cbor(key = 23)]
        slot0_delta: Option<i32>,
    },
    /// Write-once pinning of peer `ML-DSA-65` transport authentication keys (`TS-08`).
    /// Any attempt to overwrite an already-pinned `NodeId` with a different key is rejected.
    PinPeerAuthPks {
        #[cbor(key = 30)]
        peer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>>,
    },
    GetHealth,
}

#[derive(Serialize, Deserialize)]
pub enum P2pRpcResponse {
    Ack,
    Http01Verified(SignedNodeAcmeAttestation),
    ThresholdSigShare(WireSigShareBundle),
    DisputedSlotMask(WireSlotMaskOpening),
    PairwiseSlotMasks(WirePairwiseMaskOpening),
    VetKdSampleGRound {
        mpk_digest: ByteArray<32>,
        epoch: u64,
        msg: VetKdSampleGRoundMsg,
    },
    VetKdSampleGDone {
        delta_z_packed: ByteBuf,
        delta_z_digest: ByteArray<32>,
        final_transcript_digest: ByteArray<32>,
    },
    VetKdEncryptedShare(ReplicaEncryptedVetKdShare),
    PeerMpcEndpointInfo(PeerMpcEndpoint),
    PresigBundlePublicReady(WirePublicBundle),
    OnlineSignPrepared(PeerMpcEndpoint),
    PrivateSignWinner {
        winning_slot: usize,
        rejected_slots_zeroized: usize,
        share: WireSigShareBundle,
        permits: Vec<WireSlotAcceptPermit>,
    },
    PrivateSignAllRejected {
        evaluated_slots: usize,
    },
    PrivateSignDispute {
        disputed_slot: usize,
        packet: WireReplicaSlotDisputePacket,
    },
    Health(NodeHealthInfo),
    Error(String),
}

enum RpcCallError {
    /// Local signing, serialization or outbound size failure (never touched the network).
    Local(String),
    /// Transport-level failure (connect, write/read I/O, timeout or premature EOF).
    Transport(String),
    /// Peer returned an out-of-bounds length prefix or invalid CBOR response frame.
    Protocol(String),
}

impl RpcCallError {
    fn into_string(self) -> String {
        match self {
            Self::Local(e) | Self::Transport(e) | Self::Protocol(e) => e,
        }
    }
}

fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let mut framed = vec![0u8; 4];
    cbor2::to_vec_into(msg, &mut framed).map_err(|e| e.to_string())?;
    let payload_len = framed.len() - 4;
    if payload_len > MAX_RPC_FRAME_BYTES {
        return Err("RPC outbound CBOR frame exceeds 32 MiB limit".into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    Ok(framed)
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
            Ok(0) => return Err("RPC TCP write returned EOF".into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if is_transient_enobufs(&e) => {
                if Instant::now() >= deadline {
                    return Err(e.to_string());
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

fn write_encoded_frame(stream: &mut TcpStream, framed: &[u8]) -> Result<(), String> {
    write_all_chunked_retry(stream, framed)?;
    stream.flush().map_err(|e| e.to_string())
}

fn send_frame<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let payload = encode_frame(msg)?;
    write_encoded_frame(stream, &payload)
}

fn recv_frame_classified<T: for<'de> Deserialize<'de>>(
    stream: &mut TcpStream,
) -> Result<T, RpcCallError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME_BYTES {
        return Err(RpcCallError::Protocol(
            "RPC CBOR frame size out of bounds (max 32 MiB)".into(),
        ));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    cbor2::from_slice(&buf).map_err(|e| RpcCallError::Protocol(e.to_string()))
}

fn recv_frame<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T, String> {
    recv_frame_classified(stream).map_err(RpcCallError::into_string)
}

/// Read timeout for a single coordinator -> replica RPC reply.
const P2P_RPC_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Read timeout for RPCs whose reply waits on a whole multi-round replica-to-replica MPC
/// ceremony (dealerless pre-signature dealing, private online signing incl. its dispute path).
/// Each peer link already fails a stalled peer after 45 s per message, so this only has to outlast
/// an honest but slow ceremony: with all 9 replicas of a single-host simulation sharing 2-3 vCPUs
/// the TS-07 dispute round exceeded 60 s, and every replica was then wrongly reported unreachable.
const P2P_CEREMONY_RPC_READ_TIMEOUT: Duration = Duration::from_secs(240);

fn rpc_read_timeout(req: &P2pRpcRequest) -> Duration {
    match req {
        P2pRpcRequest::ParticipateDealerlessPresig { .. }
        | P2pRpcRequest::ParticipatePrivateOnlineSign { .. } => P2P_CEREMONY_RPC_READ_TIMEOUT,
        _ => P2P_RPC_READ_TIMEOUT,
    }
}

fn call_p2p_rpc_raw_classified(
    addr: SocketAddr,
    env: &AuthenticatedP2pRpcEnvelope,
    read_timeout: Duration,
) -> Result<P2pRpcResponse, RpcCallError> {
    let payload = encode_frame(env).map_err(RpcCallError::Local)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| RpcCallError::Transport(e.to_string()))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    write_encoded_frame(&mut stream, &payload).map_err(RpcCallError::Transport)?;
    recv_frame_classified(&mut stream)
}

fn call_p2p_rpc_classified(
    addr: SocketAddr,
    coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    rpc_nonce: u64,
    req: &P2pRpcRequest,
) -> Result<P2pRpcResponse, RpcCallError> {
    let env = AuthenticatedP2pRpcEnvelope::sign(coordinator_sk_bytes, rpc_nonce, req)
        .map_err(RpcCallError::Local)?;
    call_p2p_rpc_raw_classified(addr, &env, rpc_read_timeout(req))
}

/// Sends a raw envelope over TCP (used internally and for negative unauthenticated tests).
pub fn call_p2p_rpc_raw(
    addr: SocketAddr,
    env: &AuthenticatedP2pRpcEnvelope,
) -> Result<P2pRpcResponse, String> {
    call_p2p_rpc_raw_classified(addr, env, P2P_RPC_READ_TIMEOUT).map_err(RpcCallError::into_string)
}

/// Sends an `ML-DSA-65` authenticated RPC request to a replica daemon.
pub fn call_p2p_rpc(
    addr: SocketAddr,
    coordinator_sk_bytes: &[u8; ml_dsa_65::SK_LEN],
    rpc_nonce: u64,
    req: &P2pRpcRequest,
) -> Result<P2pRpcResponse, String> {
    call_p2p_rpc_classified(addr, coordinator_sk_bytes, rpc_nonce, req)
        .map_err(RpcCallError::into_string)
}

/// Validates RFC 1035 DNS names (blocks CRLF injection, whitespace, and control chars).
pub fn is_safe_dns_name(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

/// Validates an ACME DNS identifier, optionally permitting a single leftmost wildcard (`*.example.com`)
/// per RFC 8555 §7.1.3 (wildcards are restricted to `dns-01` challenges).
pub fn is_safe_acme_dns_identifier(ident: &str) -> bool {
    if let Some(base) = ident.strip_prefix("*.") {
        base.contains('.') && is_safe_dns_name(base)
    } else {
        is_safe_dns_name(ident)
    }
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local, CGNAT, unspecified,
/// multicast, unique-local IPv6, or an IPv4-mapped form thereof (SSRF guard for public HTTP-01).
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_v4(v4);
            }
            is_non_public_v6(v6)
        }
    }
}

fn is_non_public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 240 // Reserved
}

fn is_non_public_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link Local
}

/// Validates RFC 8555 ACME challenge tokens (base64url charset only — blocks path traversal & CRLF).
fn is_safe_acme_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn fetch_http01_token(
    target_addr: &str,
    domain: &str,
    token: &str,
    allow_loopback: bool,
) -> Result<String, String> {
    if !is_safe_dns_name(domain) {
        return Err("HTTP-01 rejected: invalid domain characters (wildcards require dns-01)".into());
    }
    if !is_safe_acme_token(token) {
        return Err("HTTP-01 rejected: invalid ACME challenge token characters".into());
    }
    let sock_addr: SocketAddr = if target_addr == "AUTO_DNS" {
        let resolved: Vec<SocketAddr> = (domain, 80)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for '{}': {}", domain, e))?
            .collect();
        if resolved.is_empty() {
            return Err(format!("DNS returned no A/AAAA records for '{}'", domain));
        }
        let chosen = resolved
            .into_iter()
            .find(|sa| allow_loopback || !is_private_or_loopback_ip(sa.ip()))
            .ok_or_else(|| {
                format!(
                    "SSRF_BLOCKED: domain '{}' resolved exclusively to private/loopback IP",
                    domain
                )
            })?;
        chosen
    } else {
        let sa: SocketAddr = target_addr
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        if !allow_loopback && is_private_or_loopback_ip(sa.ip()) {
            return Err(format!(
                "SSRF_BLOCKED: HTTP-01 target {} is a private/loopback address",
                sa.ip()
            ));
        }
        sa
    };
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;

    let req = format!(
        "GET /.well-known/acme-challenge/{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: QuantumTrust-dACME-Validator/0.5.0\r\nConnection: close\r\n\r\n",
        token, domain
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream
        .take(MAX_HTTP01_RESPONSE_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let resp = String::from_utf8(raw).map_err(|_| "non-UTF-8 HTTP-01 response".to_string())?;
    let (headers, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP-01 response".to_string())?;
    if !headers.starts_with("HTTP/1.1 200") && !headers.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "HTTP-01 challenge non-200 status: {}",
            headers.lines().next().unwrap_or("")
        ));
    }
    Ok(body.trim().to_string())
}

// =============================================================================
// Zero-dependency RFC 1035 DNS client (TXT for dns-01, CAA for RFC 8659)
// =============================================================================

pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_CAA: u16 = 257;
/// Issuer domain this CA matches in CAA `issue` / `issuewild` properties (also advertised in
/// the ACME directory `meta.caaIdentities`).
pub const CAA_ISSUER_DOMAIN: &str = "quantumtrust.network";
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_MAX_CNAME_CHAIN: usize = 8;

/// One resource record from a DNS answer section (owner names lower-cased, no trailing dot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub owner: String,
    pub rtype: u16,
    pub rdata: Vec<u8>,
    /// Decompressed target for `CNAME` records.
    pub cname_target: Option<String>,
}

/// Parsed DNS response (`rcode` 0 = NOERROR, 3 = NXDOMAIN).
#[derive(Clone, Debug)]
pub struct DnsResponse {
    pub rcode: u8,
    pub answers: Vec<DnsRecord>,
}

/// Reads a (possibly compressed) domain name; returns it lower-cased without the trailing dot,
/// plus the position right after the name in the original byte stream.
fn read_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total = 0usize;
    loop {
        let len = *packet.get(pos).ok_or("unterminated DNS name")? as usize;
        if len == 0 {
            let after = end_pos.unwrap_or(pos + 1);
            return Ok((labels.join("."), after));
        }
        if len & 0xC0 == 0xC0 {
            let lo = *packet.get(pos + 1).ok_or("truncated DNS compression pointer")? as usize;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return Err("DNS compression pointer loop".into());
            }
            let target = ((len & 0x3F) << 8) | lo;
            if target >= pos {
                return Err("forward DNS compression pointer".into());
            }
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err("invalid DNS label header bits".into());
        }
        let label = packet
            .get(pos + 1..pos + 1 + len)
            .ok_or("truncated DNS label")?;
        total += len + 1;
        if total > 255 {
            return Err("DNS name too long".into());
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos += 1 + len;
    }
}

pub(crate) fn build_dns_query(txid: u16, qname: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let clean = qname.trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err("invalid DNS qname length".into());
    }
    let mut query = Vec::with_capacity(32 + clean.len());
    query.extend_from_slice(&txid.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    query.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label '{}'", label));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(query)
}

/// Parses a response and checks that it answers EXACTLY our question (`txid`, QR bit, opcode,
/// one echoed question with the same name/type/class). Returns `(truncated, response)`.
pub(crate) fn parse_dns_response(
    resp: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
) -> Result<(bool, DnsResponse), String> {
    if resp.len() < 12 {
        return Err("truncated DNS header".into());
    }
    if u16::from_be_bytes([resp[0], resp[1]]) != txid {
        return Err("DNS transaction ID mismatch".into());
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if flags & 0x8000 == 0 || (flags >> 11) & 0x0F != 0 {
        return Err("DNS packet is not a standard-query response".into());
    }
    let truncated = flags & 0x0200 != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if qdcount != 1 {
        return Err("DNS response must echo exactly one question".into());
    }
    let (echo_name, mut pos) = read_dns_name(resp, 12)?;
    let q = resp.get(pos..pos + 4).ok_or("truncated DNS question")?;
    if echo_name != qname.trim_end_matches('.').to_ascii_lowercase()
        || u16::from_be_bytes([q[0], q[1]]) != qtype
        || u16::from_be_bytes([q[2], q[3]]) != 1
    {
        return Err("DNS response question does not match the query".into());
    }
    pos += 4;
    let mut answers = Vec::new();
    if !truncated {
        for _ in 0..ancount {
            let (owner, p) = read_dns_name(resp, pos)?;
            let hdr = resp.get(p..p + 10).ok_or("truncated DNS answer header")?;
            let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
            let rclass = u16::from_be_bytes([hdr[2], hdr[3]]);
            let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
            let rstart = p + 10;
            let rdata = resp
                .get(rstart..rstart + rdlen)
                .ok_or("truncated DNS answer RDATA")?;
            if rclass == 1 {
                let cname_target = if rtype == DNS_TYPE_CNAME {
                    let (target, cend) = read_dns_name(resp, rstart)?;
                    if cend != rstart + rdlen {
                        return Err("malformed DNS CNAME RDATA length".into());
                    }
                    Some(target)
                } else {
                    None
                };
                answers.push(DnsRecord {
                    owner,
                    rtype,
                    rdata: rdata.to_vec(),
                    cname_target,
                });
            }
            pos = rstart + rdlen;
        }
    }
    Ok((truncated, DnsResponse { rcode, answers }))
}

fn dns_query_tcp(resolver: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = TcpStream::connect_timeout(&resolver, DNS_TIMEOUT)
        .map_err(|e| format!("DNS TCP connect failed: {}", e))?;
    stream.set_read_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).map_err(|e| format!("DNS TCP send failed: {}", e))?;
    let mut len_buf = [0u8; 2];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("DNS TCP recv failed: {}", e))?;
    let mut resp = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("DNS TCP recv failed: {}", e))?;
    Ok(resp)
}

/// Hardened RFC 1035 stub query: random txid + ephemeral port on a CONNECTED UDP socket (only the
/// resolver's address is accepted), echoed-question check, ignores forged/stray datagrams until
/// the deadline, and retries over TCP when the response is truncated (TC bit).
/// NXDOMAIN is returned as `rcode = 3` with no answers; other non-zero RCODEs are errors.
pub fn dns_query(resolver_addr: &str, qname: &str, qtype: u16) -> Result<DnsResponse, String> {
    let resolver: SocketAddr = resolver_addr
        .parse()
        .map_err(|e: std::net::AddrParseError| format!("bad DNS resolver address: {}", e))?;
    let txid: u16 = {
        let mut b = [0u8; 2];
        rand::RngExt::fill(&mut os_seeded_rng(), &mut b);
        u16::from_be_bytes(b)
    };
    let query = build_dns_query(txid, qname, qtype)?;
    let bind_local = if resolver.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_local).map_err(|e| format!("UDP bind failed: {}", e))?;
    sock.connect(resolver)
        .map_err(|e| format!("UDP connect failed: {}", e))?;
    sock.set_write_timeout(Some(DNS_TIMEOUT)).map_err(|e| e.to_string())?;
    sock.send(&query).map_err(|e| format!("DNS send failed: {}", e))?;
    let deadline = std::time::Instant::now() + DNS_TIMEOUT;
    let mut buf = [0u8; 4096];
    let (truncated, parsed) = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("DNS timeout querying {} type {}", qname, qtype));
        }
        sock.set_read_timeout(Some(remaining)).map_err(|e| e.to_string())?;
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => return Err(format!("DNS recv timeout/error: {}", e)),
        };
        if from != resolver {
            continue; // defense in depth (connected sockets already filter by peer)
        }
        match parse_dns_response(&buf[..n], txid, qname, qtype) {
            Ok(v) => break v,
            Err(_) => continue, // forged / stray datagram: keep waiting for the real answer
        }
    };
    let parsed = if truncated {
        let resp = dns_query_tcp(resolver, &query)?;
        let (tcp_truncated, full) = parse_dns_response(&resp, txid, qname, qtype)?;
        if tcp_truncated {
            return Err(format!(
                "DNS TCP response remained truncated (TC=1) for {} type {}",
                qname, qtype
            ));
        }
        full
    } else {
        parsed
    };
    match parsed.rcode {
        0 | 3 => Ok(DnsResponse {
            rcode: parsed.rcode,
            answers: if parsed.rcode == 3 { Vec::new() } else { parsed.answers },
        }),
        rc => Err(format!("DNS resolver returned RCODE {} for {}", rc, qname)),
    }
}

/// Owner names that answer for `qname`: `qname` plus its CNAME chain inside the response.
/// Fails closed on CNAME loops, conflicting CNAME targets for the same owner, or chains exceeding
/// [`DNS_MAX_CNAME_CHAIN`] hops so CAA lookups can never drop terminal records silently.
fn dns_answer_owners(qname: &str, answers: &[DnsRecord]) -> Result<Vec<String>, String> {
    let mut owners = vec![qname.trim_end_matches('.').to_ascii_lowercase()];
    for _ in 0..DNS_MAX_CNAME_CHAIN {
        let last = owners.last().cloned().unwrap_or_default();
        let mut cnames = answers
            .iter()
            .filter(|r| r.rtype == DNS_TYPE_CNAME && r.owner == last)
            .filter_map(|r| r.cname_target.as_ref());
        let Some(first) = cnames.next() else {
            return Ok(owners);
        };
        if cnames.any(|other| other != first) {
            return Err(format!("conflicting DNS CNAME records for '{}'", last));
        }
        if owners.contains(first) {
            return Err(format!("DNS CNAME loop detected at '{}'", first));
        }
        owners.push(first.clone());
    }
    let last = owners.last().cloned().unwrap_or_default();
    if answers
        .iter()
        .any(|r| r.rtype == DNS_TYPE_CNAME && r.owner == last)
    {
        return Err(format!(
            "DNS CNAME chain for '{}' exceeded {} hops",
            qname, DNS_MAX_CNAME_CHAIN
        ));
    }
    Ok(owners)
}

/// Records of `rtype` that answer `qname` (directly or via its CNAME chain).
fn relevant_records(qname: &str, rtype: u16, answers: &[DnsRecord]) -> Result<Vec<DnsRecord>, String> {
    let owners = dns_answer_owners(qname, answers)?;
    Ok(answers
        .iter()
        .filter(|r| r.rtype == rtype && owners.contains(&r.owner))
        .cloned()
        .collect())
}

/// RFC 1035 `TXT` lookup for `dns-01` (RFC 8555 §8.4): multi-chunk character-strings inside each
/// TXT RR are concatenated; only records owned by `qname` (or its CNAME chain) count.
pub fn query_dns_txt_records(resolver_addr: &str, qname: &str) -> Result<Vec<String>, String> {
    let resp = dns_query(resolver_addr, qname, DNS_TYPE_TXT)?;
    let mut out = Vec::new();
    for rec in relevant_records(qname, DNS_TYPE_TXT, &resp.answers)? {
        let rdata = &rec.rdata;
        let mut rpos = 0usize;
        let mut joined = Vec::new();
        while rpos < rdata.len() {
            let slen = rdata[rpos] as usize;
            rpos += 1;
            let chunk = rdata
                .get(rpos..rpos + slen)
                .ok_or("truncated DNS TXT character-string")?;
            joined.extend_from_slice(chunk);
            rpos += slen;
        }
        if let Ok(txt) = String::from_utf8(joined) {
            out.push(txt);
        }
    }
    Ok(out)
}

/// One parsed CAA property (RFC 8659 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaaProperty {
    pub critical: bool,
    pub tag: String,
    pub value: String,
}

pub(crate) fn parse_caa_rdata(rdata: &[u8]) -> Result<CaaProperty, String> {
    let flags = *rdata.first().ok_or("empty CAA RDATA")?;
    let tag_len = *rdata.get(1).ok_or("truncated CAA RDATA")? as usize;
    if tag_len == 0 || tag_len > 15 {
        return Err("invalid CAA tag length".into());
    }
    let tag = rdata.get(2..2 + tag_len).ok_or("truncated CAA tag")?;
    if !tag.iter().all(u8::is_ascii_alphanumeric) {
        return Err("invalid CAA tag".into());
    }
    Ok(CaaProperty {
        critical: flags & 0x80 != 0,
        tag: String::from_utf8_lossy(tag).to_ascii_lowercase(),
        value: String::from_utf8_lossy(&rdata[2 + tag_len..]).into_owned(),
    })
}

/// Applies RFC 8659 §4.2/§4.3 to the relevant CAA RRset of a domain.
pub fn evaluate_caa_rrset(
    props: &[CaaProperty],
    wildcard: bool,
    issuer_domain: &str,
) -> Result<(), String> {
    if let Some(p) = props
        .iter()
        .find(|p| p.critical && !matches!(p.tag.as_str(), "issue" | "issuewild" | "iodef"))
    {
        return Err(format!(
            "CAA_FORBIDDEN: unknown critical CAA property '{}'",
            p.tag
        ));
    }
    let issuewild: Vec<&CaaProperty> = props.iter().filter(|p| p.tag == "issuewild").collect();
    let issue: Vec<&CaaProperty> = props.iter().filter(|p| p.tag == "issue").collect();
    let relevant = if wildcard && !issuewild.is_empty() {
        issuewild
    } else {
        issue
    };
    if relevant.is_empty() {
        return Ok(()); // only iodef / unrecognized non-critical properties: unrestricted
    }
    // RFC 8659 §4.2 / RFC 8657: this verifier does not yet evaluate CAA parameters (such as
    // `accounturi=` or `validationmethods=`), so fail closed and treat any record carrying
    // non-empty parameters after `;` as non-authorizing rather than silently ignoring them.
    let permitted = relevant.iter().any(|p| {
        let mut parts = p.value.splitn(2, ';');
        let issuer = parts.next().unwrap_or_default().trim();
        let params = parts.next().unwrap_or_default().trim();
        issuer.eq_ignore_ascii_case(issuer_domain) && params.is_empty()
    });
    if permitted {
        Ok(())
    } else {
        Err(format!(
            "CAA_FORBIDDEN: CAA records do not authorize '{}' to issue{}",
            issuer_domain,
            if wildcard { " wildcard certificates" } else { "" }
        ))
    }
}

/// RFC 8659 CAA check for `domain` (`*.example.com` checks `issuewild` at `example.com`): climbs
/// from the name towards (but excluding) the root, evaluating the first non-empty CAA RRset.
/// Lookup failures (timeouts, SERVFAIL, malformed answers) DENY issuance (fail closed).
pub fn check_caa_issuance(
    resolver_addr: &str,
    domain: &str,
    issuer_domain: &str,
) -> Result<(), String> {
    let (base, wildcard) = match domain.strip_prefix("*.") {
        Some(b) => (b, true),
        None => (domain, false),
    };
    let base = base.trim_end_matches('.').to_ascii_lowercase();
    if !is_safe_dns_name(&base) {
        return Err(format!("CAA check rejected: invalid domain '{}'", domain));
    }
    let mut name = base.as_str();
    loop {
        let resp = dns_query(resolver_addr, name, DNS_TYPE_CAA)
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        let matched = relevant_records(name, DNS_TYPE_CAA, &resp.answers)
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        let props: Vec<CaaProperty> = matched
            .iter()
            .map(|r| parse_caa_rdata(&r.rdata))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("CAA_LOOKUP_FAILED for '{}': {}", name, e))?;
        if !props.is_empty() {
            return evaluate_caa_rrset(&props, wildcard, issuer_domain);
        }
        match name.split_once('.') {
            Some((_, parent)) if !parent.is_empty() => name = parent,
            _ => return Ok(()), // no CAA anywhere up the tree: issuance unrestricted
        }
    }
}

/// First `nameserver` from `/etc/resolv.conf` as `ip:53` (used for CAA when no `--dns-resolver`).
pub fn system_dns_resolver() -> Option<String> {
    let conf = std::fs::read_to_string("/etc/resolv.conf").ok()?;
    conf.lines().find_map(|line| {
        let mut it = line.split_whitespace();
        if it.next()? != "nameserver" {
            return None;
        }
        let ip: IpAddr = it.next()?.split('%').next()?.parse().ok()?;
        Some(SocketAddr::new(ip, 53).to_string())
    })
}

/// Compaction threshold (`TS-09`) for single-host replica WAL tombstone files.
const WAL_COMPACT_MIN_LINES: usize = 4_096;

fn compact_wal_tombstones_atomic(
    path: &PathBuf,
    bundles: &BTreeSet<u64>,
    vetkd_sessions: &BTreeSet<u64>,
    vetkd_slots: &BTreeSet<(u64, u64)>,
) -> Result<(), String> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".compact.tmp");
    let tmp_path = PathBuf::from(tmp);
    let mut buf = String::with_capacity(
        (bundles.len() + vetkd_sessions.len() + vetkd_slots.len()).saturating_mul(20),
    );
    for &bid in bundles {
        buf.push_str("B:");
        buf.push_str(&bid.to_string());
        buf.push('\n');
    }
    for &(ep, sl) in vetkd_slots {
        buf.push_str("VS:");
        buf.push_str(&ep.to_string());
        buf.push(':');
        buf.push_str(&sl.to_string());
        buf.push('\n');
    }
    for &sid in vetkd_sessions {
        buf.push_str("V:");
        buf.push_str(&sid.to_string());
        buf.push('\n');
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("WAL compaction open failed: {e}"))?;
        f.write_all(buf.as_bytes())
            .map_err(|e| format!("WAL compaction write failed: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("WAL compaction fsync failed: {e}"))?;
    }
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("WAL compaction atomic rename failed: {e}"))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let dir =
                File::open(parent).map_err(|e| format!("WAL parent dir open failed: {e}"))?;
            dir.sync_all()
                .map_err(|e| format!("WAL parent dir fsync failed: {e}"))?;
        }
    }
    Ok(())
}

/// Strictly loads and validates a replica's append-only WAL tombstones in $O(L)$ linear time,
/// compacting redundant per-slot lines atomically when line count exceeds `WAL_COMPACT_MIN_LINES` (4,096)
/// (`T10`, `V01`, `TS-09`).
///
/// Distinguishes first-boot missing files (`ErrorKind::NotFound` -> empty sets) from permission,
/// I/O, truncation (missing trailing `\n`), or record-syntax errors, which all fail closed with
/// `Err(...)` so a replica with an incomplete or corrupt tombstone table NEVER starts serving.
pub fn load_wal_tombstones(
    path: &PathBuf,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>, BTreeSet<(u64, u64)>), String> {
    let raw = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
        }
        Err(e) => {
            return Err(format!(
                "WAL_RECOVERY_FAILED: cannot read {}: {}",
                path.display(),
                e
            ));
        }
    };
    if raw.is_empty() {
        return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
    }
    if !raw.ends_with(b"\n") {
        return Err(format!(
            "WAL_TRUNCATED_RECORD: {} missing trailing newline",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|e| {
        format!(
            "WAL_CORRUPT_UTF8: {} contains invalid UTF-8: {}",
            path.display(),
            e
        )
    })?;

    let mut bundles = BTreeSet::new();
    let mut vetkd_sessions = BTreeSet::new();
    let mut vetkd_slots = BTreeSet::new();
    let trimmed_eof = text.strip_suffix('\n').unwrap_or(text);
    let mut raw_line_count = 0usize;
    for (idx, raw_line) in trimmed_eof.split('\n').enumerate() {
        raw_line_count += 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line_no = idx + 1;
        if let Some(rest) = line.strip_prefix("B:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let valid = match parts.as_slice() {
                [bid] => bid.parse::<u64>().ok(),
                [bid, "S", slot] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                [bid, "S", slot, "REJ"] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                _ => None,
            };
            let Some(id) = valid else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed bundle tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            bundles.insert(id);
        } else if let Some(rest) = line.strip_prefix("W:") {
            let parts: Vec<&str> = rest.split(':').collect();
            let valid = match parts.as_slice() {
                [bid, "S", slot] if slot.parse::<usize>().is_ok() => bid.parse::<u64>().ok(),
                _ => None,
            };
            let Some(id) = valid else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed winner-slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            bundles.insert(id);
        } else if let Some(rest) = line.strip_prefix("VS:") {
            let Some((ep_s, sl_s)) = rest.split_once(':') else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} malformed vetKD slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            let (Ok(ep), Ok(sl)) = (ep_s.parse::<u64>(), sl_s.parse::<u64>()) else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} non-integer vetKD slot tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            vetkd_slots.insert((ep, sl));
        } else if let Some(rest) = line.strip_prefix("V:") {
            let Ok(sid) = rest.parse::<u64>() else {
                return Err(format!(
                    "WAL_CORRUPT_RECORD: {}:{} non-integer vetKD session tombstone '{}'",
                    path.display(),
                    line_no,
                    line
                ));
            };
            vetkd_sessions.insert(sid);
        } else {
            return Err(format!(
                "WAL_CORRUPT_RECORD: {}:{} unrecognized record '{}'",
                path.display(),
                line_no,
                line
            ));
        }
    }
    let deduplicated_total = bundles.len() + vetkd_sessions.len() + vetkd_slots.len();
    if raw_line_count > WAL_COMPACT_MIN_LINES && raw_line_count > deduplicated_total + 512 {
        compact_wal_tombstones_atomic(path, &bundles, &vetkd_sessions, &vetkd_slots)?;
    }
    Ok((bundles, vetkd_sessions, vetkd_slots))
}

fn append_wal_tombstone(path: &PathBuf, entry: &str) -> Result<(), String> {
    if entry.is_empty() || entry.contains('\n') || entry.contains('\r') {
        return Err("WAL entry must be single-line non-empty ASCII".into());
    }
    #[cfg_attr(not(unix), allow(unused_variables))]
    let newly_created = match std::fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(format!("WAL path {} is not a regular file", path.display()));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(format!("WAL stat failed: {}", e)),
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("WAL open failed: {}", e))?;
    writeln!(file, "{}", entry).map_err(|e| format!("WAL write failed: {}", e))?;
    file.sync_all()
        .map_err(|e| format!("WAL fsync failed: {}", e))?;
    #[cfg(unix)]
    if newly_created {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let dir = File::open(parent)
                    .map_err(|e| format!("WAL parent dir open failed: {}", e))?;
                dir.sync_all()
                    .map_err(|e| format!("WAL parent dir fsync failed: {}", e))?;
            }
        }
    }
    Ok(())
}

/// Hard cap on vetKD derivations a replica serves under one key share (counted from the
/// fsynced WAL tombstones, so it survives restarts). This is an OPERATIONAL limit that forces key
/// rotation; it is NOT a security proof: the ciphertext ZK proof is relaxed (it only bounds the
/// encryption randomness far above honest values) and the smudging margin has not been formally
/// analysed, so treat vetKD as experimental.
pub const MAX_VETKD_DERIVATIONS_PER_KEY: usize = 1 << 20;

/// Coordinator RPC nonces more than this far below the highest accepted nonce are rejected as
/// stale, so each replica remembers a BOUNDED set of recent nonces (the coordinator allocates
/// them monotonically; parallel broadcasts may arrive slightly out of order).
pub const RPC_NONCE_REPLAY_WINDOW: u64 = 1 << 16;

/// Bounded anti-replay window for authenticated coordinator RPCs.
#[derive(Default)]
pub struct RpcNonceWindow {
    max_accepted: u64,
    recent: BTreeSet<u64>,
}

impl RpcNonceWindow {
    pub fn check(&self, nonce: u64) -> Result<(), &'static str> {
        if nonce.saturating_add(RPC_NONCE_REPLAY_WINDOW) <= self.max_accepted {
            return Err("RPC_AUTH_REJECTED: stale rpc_nonce outside the replay window");
        }
        if self.recent.contains(&nonce) {
            return Err("RPC_AUTH_REJECTED: replayed rpc_nonce");
        }
        Ok(())
    }

    /// Records an AUTHENTICATED nonce and forgets nonces that fell out of the window.
    pub fn record(&mut self, nonce: u64) {
        self.recent.insert(nonce);
        if nonce > self.max_accepted {
            self.max_accepted = nonce;
            let floor = nonce.saturating_sub(RPC_NONCE_REPLAY_WINDOW);
            while self.recent.first().is_some_and(|&n| n < floor) {
                self.recent.pop_first();
            }
        }
    }

    pub fn len(&self) -> usize {
        self.recent.len()
    }

    pub fn is_empty(&self) -> bool {
        self.recent.is_empty()
    }
}

struct ActiveSlotSession {
    bundle_id: u64,
    signer_set: Vec<NodeId>,
    tbs_sha3: [u8; 32],
    next_min_slot: usize,
    nonce_share: ReplicaNonceBundleShare,
}

/// Persistent `ML-DSA-65` + FIPS 203 `ML-KEM-768` transport identity held exclusively inside an
/// isolated replica vault (`Zeroize` on drop).
pub struct ReplicaTransportIdentity {
    pub auth_pk_bytes: [u8; PK_BYTES],
    pub auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    pub kem_ek_bytes: [u8; ML_KEM_768_EK_BYTES],
    pub kem_dk_bytes: [u8; ML_KEM_768_DK_BYTES],
}

impl Drop for ReplicaTransportIdentity {
    fn drop(&mut self) {
        self.auth_sk_bytes.zeroize();
        self.kem_dk_bytes.zeroize();
    }
}

impl ReplicaTransportIdentity {
    pub fn generate() -> Result<Self, String> {
        let (auth_pk, auth_sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| format!("generate replica ML-DSA-65 identity: {e}"))?;
        let (kem_ek_bytes, kem_dk_bytes) = ml_kem_768_keygen()?;
        Ok(Self {
            auth_pk_bytes: auth_pk.into_bytes(),
            auth_sk_bytes: auth_sk.into_bytes(),
            kem_ek_bytes,
            kem_dk_bytes,
        })
    }

    /// Loads or stably creates a `0o600` persisted [`ReplicaTransportIdentity`] adjacent to a
    /// replica's WAL path so restarting a replica preserves its transport keys (`R2-TS-06`).
    pub fn load_or_create_for_wal(wal_path: &Path) -> Result<Self, String> {
        let id_path = wal_path.with_extension("transport_id.cbor");
        if id_path.exists() {
            let raw = fs::read(&id_path)
                .map_err(|e| format!("read replica transport identity {}: {e}", id_path.display()))?;
            let repr: PersistedTransportIdentity = cbor2::from_slice(&raw)
                .map_err(|e| format!("decode replica transport identity {}: {e}", id_path.display()))?;
            return Ok(Self {
                auth_pk_bytes: repr.auth_pk.into_array(),
                auth_sk_bytes: repr.auth_sk.into_array(),
                kem_ek_bytes: repr.kem_ek.into_array(),
                kem_dk_bytes: repr.kem_dk.into_array(),
            });
        }
        let fresh = Self::generate()?;
        let repr = PersistedTransportIdentity {
            auth_pk: ByteArray::new(fresh.auth_pk_bytes),
            auth_sk: ByteArray::new(fresh.auth_sk_bytes),
            kem_ek: ByteArray::new(fresh.kem_ek_bytes),
            kem_dk: ByteArray::new(fresh.kem_dk_bytes),
        };
        let bytes = cbor2::to_canonical_vec(&repr).map_err(|e| e.to_string())?;
        if let Some(parent) = id_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create transport id dir: {e}"))?;
        }
        let tmp_path = id_path.with_extension("transport_id.cbor.tmp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("create tmp transport id {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write tmp transport id: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync tmp transport id: {e}"))?;
        }
        #[cfg(not(unix))]
        {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| format!("create tmp transport id {}: {e}", tmp_path.display()))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write tmp transport id: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync tmp transport id: {e}"))?;
        }
        fs::rename(&tmp_path, &id_path)
            .map_err(|e| format!("rename transport id {}: {e}", id_path.display()))?;
        Ok(fresh)
    }
}

#[derive(Cbor)]
struct PersistedTransportIdentity {
    #[cbor(key = 1)]
    auth_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 2)]
    auth_sk: ByteArray<{ ml_dsa_65::SK_LEN }>,
    #[cbor(key = 3)]
    kem_ek: ByteArray<ML_KEM_768_EK_BYTES>,
    #[cbor(key = 4)]
    kem_dk: ByteArray<ML_KEM_768_DK_BYTES>,
}

struct ReplicaVault {
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    vetkd_derivations: u64,
    coordinator_pk_bytes: [u8; PK_BYTES],
    node_auth_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    node_kem_dk_bytes: [u8; ML_KEM_768_DK_BYTES],
    my_peer_endpoint: PeerMpcEndpoint,
    peer_mailbox: PeerStreamMailbox,
    pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    allow_legacy_direct_share_rpc: bool,
    test_poison_slot0_delta: Option<i32>,
    nonce_vault: BTreeMap<u64, ReplicaNonceBundleShare>,
    active_slot_session: Option<ActiveSlotSession>,
    active_sample_g_sessions: BTreeMap<u64, (u64, InteractiveObliviousSampleG)>,
    completed_sample_g_sessions: BTreeMap<u64, (u64, [u8; 32])>,
    consumed_bundle_ids: BTreeSet<u64>,
    consumed_vetkd_sessions: BTreeSet<u64>,
    consumed_vetkd_slots: BTreeSet<(u64, u64)>,
    wal_appends_since_compact: usize,
    rpc_nonces: RpcNonceWindow,
    tombstone_wal_path: Option<PathBuf>,
    rng: ChaCha20Rng,
}

impl Drop for ReplicaVault {
    fn drop(&mut self) {
        self.node_auth_sk_bytes.zeroize();
        self.node_kem_dk_bytes.zeroize();
    }
}

pub fn dacme_statement_bytes(
    node_id: NodeId,
    order_id: &str,
    domain: &str,
    key_auth: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"QTN-DACME-ATTEST-V3|");
    out.extend_from_slice(&node_id.to_be_bytes());
    out.extend_from_slice(&(order_id.len() as u32).to_be_bytes());
    out.extend_from_slice(order_id.as_bytes());
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&(key_auth.len() as u32).to_be_bytes());
    out.extend_from_slice(key_auth.as_bytes());
    out
}

pub fn spawn_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    spawn_replica_tcp_daemon_on(
        "127.0.0.1:0",
        transcript,
        replica_state,
        vetkd_share,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
}

pub fn spawn_replica_tcp_daemon_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> (SocketAddr, [u8; PK_BYTES]) {
    try_spawn_replica_tcp_daemon_on(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
    .expect("spawn replica TCP daemon with intact WAL")
}

/// Fallible replica startup that refuses to serve if an existing WAL is unreadable, truncated,
/// or contains corrupt tombstone records (`T10`).
pub fn try_spawn_replica_tcp_daemon_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    // `R2-TS-06`: When backed by a WAL path, load or stably persist the replica's transport
    // identity (`0o600`) so restarts preserve its pinned transport key and cleanly rejoin.
    let identity = match tombstone_wal_path.as_deref() {
        Some(wal) => ReplicaTransportIdentity::load_or_create_for_wal(wal)?,
        None => ReplicaTransportIdentity::generate()?,
    };
    try_spawn_replica_tcp_daemon_with_identity_on(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        tombstone_wal_path,
    )
}

/// Spawns an isolated replica TCP daemon using a pre-loaded [`ReplicaTransportIdentity`] (reloaded
/// from that replica's own `0o600` vault file across cold restarts, `T01`).
pub fn try_spawn_replica_tcp_daemon_with_identity_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    try_spawn_replica_tcp_daemon_inner(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        BTreeMap::new(),
        tombstone_wal_path,
        false,
    )
}

/// Spawns an isolated replica TCP daemon with locally pre-pinned peer `ML-DSA-65` transport keys (`TS-08`).
#[allow(clippy::too_many_arguments)]
pub fn try_spawn_replica_tcp_daemon_with_pinned_peers_on(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    tombstone_wal_path: Option<PathBuf>,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    try_spawn_replica_tcp_daemon_inner(
        bind_addr,
        transcript,
        replica_state,
        vetkd_share,
        identity,
        coordinator_pk_bytes,
        pinned_peer_auth_pks,
        tombstone_wal_path,
        false,
    )
}

#[cfg(test)]
pub(crate) fn spawn_test_legacy_vault_replica_tcp_daemon(
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    coordinator_pk_bytes: [u8; PK_BYTES],
) -> (SocketAddr, [u8; PK_BYTES]) {
    let identity = ReplicaTransportIdentity::generate().expect("generate test replica identity");
    try_spawn_replica_tcp_daemon_inner(
        "127.0.0.1:0",
        transcript,
        replica_state,
        None,
        identity,
        coordinator_pk_bytes,
        BTreeMap::new(),
        None,
        true,
    )
    .expect("spawn test vault replica daemon")
}

fn poke_listener_addr(addr: SocketAddr) {
    let target = match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    };
    let _ = TcpStream::connect_timeout(&target, Duration::from_millis(50));
}

struct ReplicaDaemonHandle {
    stop_flag: Arc<AtomicBool>,
    rpc_addr: SocketAddr,
    peer_addr: SocketAddr,
    vault: Weak<Mutex<ReplicaVault>>,
}

impl ReplicaDaemonHandle {
    /// Write-once pinning of peer `ML-DSA-65` transport keys on a locally spawned daemon (`TS-08`).
    fn pin_peer_auth_pks_write_once(&self, peer_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>) {
        if let Some(vault_arc) = self.vault.upgrade() {
            if let Ok(mut v) = vault_arc.lock() {
                for (&id, &pk) in peer_pks {
                    v.pinned_peer_auth_pks.entry(id).or_insert(pk);
                }
            }
        }
    }
}

impl Drop for ReplicaDaemonHandle {
    fn drop(&mut self) {
        if !self.stop_flag.swap(true, Ordering::SeqCst) {
            poke_listener_addr(self.rpc_addr);
            poke_listener_addr(self.peer_addr);
        }
    }
}

#[derive(Default)]
struct LocalReplicaRegistry {
    pending: BTreeMap<SocketAddr, Arc<ReplicaDaemonHandle>>,
    active: BTreeMap<SocketAddr, Weak<ReplicaDaemonHandle>>,
}

static LOCAL_REPLICA_REGISTRY: OnceLock<Mutex<LocalReplicaRegistry>> = OnceLock::new();

fn local_replica_registry() -> &'static Mutex<LocalReplicaRegistry> {
    LOCAL_REPLICA_REGISTRY.get_or_init(|| Mutex::new(LocalReplicaRegistry::default()))
}

fn register_local_replica_daemon(rpc_addr: SocketAddr, handle: Arc<ReplicaDaemonHandle>) {
    let mut reg = local_replica_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    reg.active.retain(|_, w| w.strong_count() > 0);
    reg.active.insert(rpc_addr, Arc::downgrade(&handle));
    reg.pending.insert(rpc_addr, handle);
}

fn claim_local_replica_daemons(
    addrs: impl IntoIterator<Item = SocketAddr>,
) -> Vec<Arc<ReplicaDaemonHandle>> {
    let mut reg = local_replica_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut claimed = Vec::new();
    for addr in addrs {
        if let Some(h) = reg.pending.remove(&addr) {
            claimed.push(h);
        } else if let Some(h) = reg.active.get(&addr).and_then(Weak::upgrade) {
            claimed.push(h);
        }
    }
    reg.active.retain(|_, w| w.strong_count() > 0);
    claimed
}

#[allow(clippy::too_many_arguments)]
fn try_spawn_replica_tcp_daemon_inner(
    bind_addr: &str,
    transcript: PqKeyTranscript,
    replica_state: ReplicaState,
    vetkd_share: Option<ReplicaVetKdShare>,
    identity: ReplicaTransportIdentity,
    coordinator_pk_bytes: [u8; PK_BYTES],
    mut pinned_peer_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    tombstone_wal_path: Option<PathBuf>,
    allow_legacy_direct_share_rpc: bool,
) -> Result<(SocketAddr, [u8; PK_BYTES]), String> {
    let (consumed_bundle_ids, consumed_vetkd_sessions, consumed_vetkd_slots) =
        match tombstone_wal_path.as_ref() {
            Some(p) => load_wal_tombstones(p)?,
            None => (BTreeSet::new(), BTreeSet::new(), BTreeSet::new()),
        };

    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind replica TCP socket: {e}"))?;
    let listen_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind replica peer-MPC TCP socket: {e}"))?;
    let peer_listen_addr = peer_listener.local_addr().map_err(|e| e.to_string())?;
    let node_id = replica_state.node_id;
    let stop_flag = Arc::new(AtomicBool::new(false));

    let auth_pk_bytes = identity.auth_pk_bytes;
    let auth_sk_bytes = identity.auth_sk_bytes;
    let kem_ek_bytes = identity.kem_ek_bytes;
    let kem_dk_bytes = identity.kem_dk_bytes;
    pinned_peer_auth_pks.entry(node_id).or_insert(auth_pk_bytes);
    let my_peer_endpoint = PeerMpcEndpoint {
        node_id,
        peer_addr: peer_listen_addr.to_string(),
        auth_pk: ByteArray::new(auth_pk_bytes),
        kem_ek: ByteBuf::from(kem_ek_bytes.to_vec()),
    };
    let peer_mailbox: PeerStreamMailbox = Arc::new((Mutex::new(BTreeMap::new()), Condvar::new()));
    {
        let mb = Arc::clone(&peer_mailbox);
        let peer_stop = Arc::clone(&stop_flag);
        thread::spawn(move || {
            for mut peer_stream in peer_listener.incoming().flatten() {
                if peer_stop.load(Ordering::Acquire) {
                    break;
                }
                let _ = peer_stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut hdr = [0u8; 36];
                if peer_stream.read_exact(&mut hdr).is_ok() {
                    let mut sid = [0u8; 32];
                    sid.copy_from_slice(&hdr[..32]);
                    let from_id = u32::from_be_bytes(hdr[32..36].try_into().unwrap());
                    let (lock, cvar) = &*mb;
                    if let Ok(mut guard) = lock.lock() {
                        guard.insert((sid, from_id), peer_stream);
                        cvar.notify_all();
                    }
                }
            }
        });
    }

    let initial_derivations = consumed_vetkd_sessions.len().max(consumed_vetkd_slots.len()) as u64;
    let vault = Arc::new(Mutex::new(ReplicaVault {
        transcript,
        replica_state,
        vetkd_share,
        vetkd_derivations: initial_derivations,
        coordinator_pk_bytes,
        node_auth_sk_bytes: auth_sk_bytes,
        node_kem_dk_bytes: kem_dk_bytes,
        my_peer_endpoint,
        peer_mailbox,
        pinned_peer_auth_pks,
        allow_legacy_direct_share_rpc,
        test_poison_slot0_delta: None,
        nonce_vault: BTreeMap::new(),
        active_slot_session: None,
        active_sample_g_sessions: BTreeMap::new(),
        completed_sample_g_sessions: BTreeMap::new(),
        consumed_bundle_ids,
        consumed_vetkd_sessions,
        consumed_vetkd_slots,
        wal_appends_since_compact: 0,
        rpc_nonces: RpcNonceWindow::default(),
        tombstone_wal_path,
        rng: os_seeded_rng(),
    }));
    let daemon_handle = Arc::new(ReplicaDaemonHandle {
        stop_flag: Arc::clone(&stop_flag),
        rpc_addr: listen_addr,
        peer_addr: peer_listen_addr,
        vault: Arc::downgrade(&vault),
    });
    let active_conns = Arc::new(AtomicUsize::new(0));
    let rpc_stop = Arc::clone(&stop_flag);
    register_local_replica_daemon(listen_addr, daemon_handle);

    thread::spawn(move || {
        for incoming in listener.incoming().flatten() {
            if rpc_stop.load(Ordering::Acquire) {
                break;
            }
            if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_REPLICA_CONNS {
                active_conns.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let vault_ref = Arc::clone(&vault);
            let conns_ref = Arc::clone(&active_conns);
            let addr_str = listen_addr.to_string();
            thread::spawn(move || {
                let _guard = ConnGuard(conns_ref);
                let mut stream = incoming;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

                let Ok(env) = recv_frame::<AuthenticatedP2pRpcEnvelope>(&mut stream) else {
                    return;
                };

                // Enforce ML-DSA-65 coordinator authentication & anti-replay rpc_nonce
                let req = {
                    let mut v = match vault_ref.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    if let Err(e) = v.rpc_nonces.check(env.rpc_nonce) {
                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e.into()));
                        return;
                    }
                    match env.verify(&v.coordinator_pk_bytes) {
                        Ok(r) => {
                            v.rpc_nonces.record(env.rpc_nonce);
                            r
                        }
                        Err(e) => {
                            let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                            return;
                        }
                    }
                };

                let resp = match req {
                    P2pRpcRequest::ProvisionNonceShare(wire_sh) => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: coordinator-dealt ProvisionNonceShare disabled (T01); use dealerless ParticipateDealerlessPresig".into(),
                            )
                        } else {
                            let native = match wire_sh.try_into_native() {
                                Ok(n) => n,
                                Err(e) => {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            };
                            let mut v = vault_ref.lock().unwrap();
                            if v.consumed_bundle_ids.contains(&native.bundle_id) {
                                P2pRpcResponse::Error(
                                    "SECURITY_ABORT: cannot re-provision consumed bundle_id".into(),
                                )
                            } else if v.nonce_vault.contains_key(&native.bundle_id) {
                                P2pRpcResponse::Error(
                                    "SECURITY_ABORT: cannot overwrite existing provisioned bundle_id"
                                        .into(),
                                )
                            } else if v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT
                                && v.nonce_vault
                                    .first_key_value()
                                    .is_some_and(|(&oldest, _)| native.bundle_id <= oldest)
                            {
                                P2pRpcResponse::Error(
                                    "replica nonce_vault full; cannot insert older bundle_id".into(),
                                )
                            } else {
                                while v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT {
                                    if let Some((evicted_id, _)) = v.nonce_vault.pop_first() {
                                        v.consumed_bundle_ids.insert(evicted_id);
                                    }
                                }
                                v.nonce_vault.insert(native.bundle_id, native);
                                P2pRpcResponse::Ack
                            }
                        }
                    }
                    P2pRpcRequest::VerifyHttp01 {
                        order_id,
                        domain,
                        http_target_addr,
                        token,
                        expected_key_auth,
                        allow_loopback,
                    } => match fetch_http01_token(&http_target_addr, &domain, &token, allow_loopback) {
                        Ok(actual_body) if actual_body == expected_key_auth => {
                            let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                            let msg =
                                dacme_statement_bytes(node_id, &order_id, &domain, &actual_body);
                            let sig = sk
                                .try_sign(&msg, b"qtn-dacme-v3")
                                .expect("ML-DSA-65 node attestation sign");
                            P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                node_id,
                                order_id,
                                domain,
                                verified_key_auth: actual_body,
                                node_sig_hex: hex::encode(sig),
                            })
                        }
                        Ok(other) => P2pRpcResponse::Error(format!(
                            "HTTP-01 keyAuthorization mismatch: got '{}'",
                            other
                        )),
                        Err(e) => P2pRpcResponse::Error(e),
                    },
                    P2pRpcRequest::VerifyDns01 {
                        order_id,
                        domain,
                        resolver_addr,
                        expected_txt_digest,
                    } => {
                        if !is_safe_acme_dns_identifier(&domain) {
                            P2pRpcResponse::Error("DNS-01 rejected: invalid domain identifier".into())
                        } else {
                            let base_domain = domain.strip_prefix("*.").unwrap_or(&domain);
                            let qname = format!("_acme-challenge.{}", base_domain);
                            match query_dns_txt_records(&resolver_addr, &qname) {
                                Ok(records) if records.iter().any(|r| r.trim() == expected_txt_digest) => {
                                    let sk_bytes = vault_ref.lock().unwrap().node_auth_sk_bytes;
                                    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).unwrap();
                                    let msg = dacme_statement_bytes(
                                        node_id,
                                        &order_id,
                                        &domain,
                                        &expected_txt_digest,
                                    );
                                    let sig = sk
                                        .try_sign(&msg, b"qtn-dacme-v3")
                                        .expect("ML-DSA-65 node DNS-01 attestation sign");
                                    P2pRpcResponse::Http01Verified(SignedNodeAcmeAttestation {
                                        node_id,
                                        order_id,
                                        domain,
                                        verified_key_auth: expected_txt_digest,
                                        node_sig_hex: hex::encode(sig),
                                    })
                                }
                                Ok(records) => P2pRpcResponse::Error(format!(
                                    "DNS-01 TXT mismatch for {}: expected '{}', saw {:?}",
                                    qname, expected_txt_digest, records
                                )),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::SignThresholdTbs {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                    } => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "SECURITY_ABORT: pre-rejection z-share export disabled (T02); use peer-MPC ParticipatePrivateOnlineSign".into(),
                                ),
                            );
                            return;
                        }
                        let slots_w1: Result<Vec<[u8; W1_BYTES]>, String> = pub_bundle
                            .slots_w1_encoded
                            .iter()
                            .map(|w| {
                                w.as_ref()
                                    .try_into()
                                    .map_err(|_| "invalid w1 slot length (expected 768 B)".into())
                            })
                            .collect();
                        let slots_w1_encoded = match slots_w1 {
                            Ok(s) if s.len() == pub_bundle.bundle_width && !s.is_empty() => s,
                            Ok(_) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error("bundle_width mismatch".into()),
                                );
                                return;
                            }
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };

                        let (transcript_cl, rep_cl, nonce_sh, mut replica_sk_bytes) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{} not in signer_set",
                                        node_id
                                    )),
                                );
                                return;
                            }
                            if v.consumed_bundle_ids.contains(&pub_bundle.bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                        pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            }
                            let Some(peek) = v.nonce_vault.get(&pub_bundle.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "{}{} on replica #{}",
                                        MISSING_BUNDLE_ERR_PREFIX, pub_bundle.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            if peek.y_shares.len() != pub_bundle.bundle_width {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "bundle_width does not match provisioned nonce share".into(),
                                    ),
                                );
                                return;
                            }
                            if let Some(ref wal) = v.tombstone_wal_path {
                                if let Err(e) =
                                    append_wal_tombstone(wal, &format!("B:{}", pub_bundle.bundle_id))
                                {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            }
                            let sh = v.nonce_vault.remove(&pub_bundle.bundle_id).unwrap();
                            v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                            (
                                v.transcript.clone(),
                                v.replica_state.clone(),
                                sh,
                                v.node_auth_sk_bytes,
                            )
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded,
                            slots_w1_polys: Vec::new(),
                            nonce_poseidon_commitments: Vec::new(),
                        };

                        let mut masked_z_shares = Vec::with_capacity(reconstructed_pub.bundle_width);
                        let mut err_opt = None;
                        for s_idx in 0..reconstructed_pub.bundle_width {
                            match replica_create_single_slot_share(
                                &transcript_cl,
                                &rep_cl,
                                &reconstructed_pub,
                                &nonce_sh,
                                &signer_set,
                                s_idx,
                                &tbs_der,
                                b"",
                            ) {
                                Ok(s) => masked_z_shares.push(s.masked_z),
                                Err(e) => {
                                    err_opt = Some(format!("{:?}", e));
                                    break;
                                }
                            }
                        }
                        if let Some(e) = err_opt {
                            replica_sk_bytes.zeroize();
                            P2pRpcResponse::Error(e)
                        } else {
                            let share_bundle = ThresholdSigShareBundle {
                                node_id,
                                bundle_id: pub_bundle.bundle_id,
                                masked_z_shares,
                            };
                            let signed_res = WireSigShareBundle::from_signed(
                                &share_bundle,
                                &signer_set,
                                &tbs_der,
                                &reconstructed_pub.slots_w1_encoded,
                                &[],
                                &[],
                                &replica_sk_bytes,
                            );
                            replica_sk_bytes.zeroize();
                            match signed_res {
                                Ok(wire) => P2pRpcResponse::ThresholdSigShare(wire),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::SignThresholdSingleSlot {
                        pub_bundle,
                        slot_idx,
                        signer_set,
                        tbs_der,
                    } => {
                        if !vault_ref.lock().unwrap().allow_legacy_direct_share_rpc {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "SECURITY_ABORT: pre-rejection z-share export disabled (T02); use peer-MPC ParticipatePrivateOnlineSign".into(),
                                ),
                            );
                            return;
                        }
                        let slots_w1: Result<Vec<[u8; W1_BYTES]>, String> = pub_bundle
                            .slots_w1_encoded
                            .iter()
                            .map(|w| {
                                w.as_ref()
                                    .try_into()
                                    .map_err(|_| "invalid w1 slot length (expected 768 B)".into())
                            })
                            .collect();
                        let slots_w1_encoded = match slots_w1 {
                            Ok(s)
                                if s.len() == pub_bundle.bundle_width
                                    && slot_idx < s.len() =>
                            {
                                s
                            }
                            Ok(_) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error("slot_idx or bundle_width invalid".into()),
                                );
                                return;
                            }
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };
                        let tbs_sha3: [u8; 32] = Sha3_256::digest(&tbs_der).into();
                        let mut sorted_set = signer_set.clone();
                        sorted_set.sort_unstable();

                        let (transcript_cl, rep_cl, nonce_sh, mut replica_sk_bytes) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{} not in signer_set",
                                        node_id
                                    )),
                                );
                                return;
                            }
                            let reusing_locked = v
                                .active_slot_session
                                .as_ref()
                                .is_some_and(|s| s.bundle_id == pub_bundle.bundle_id);
                            if !reusing_locked {
                                if v.consumed_bundle_ids.contains(&pub_bundle.bundle_id) {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                            pub_bundle.bundle_id, node_id
                                        )),
                                    );
                                    return;
                                }
                                let Some(peek) = v.nonce_vault.get(&pub_bundle.bundle_id) else {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "{}{} on replica #{}",
                                            MISSING_BUNDLE_ERR_PREFIX, pub_bundle.bundle_id, node_id
                                        )),
                                    );
                                    return;
                                };
                                if peek.y_shares.len() != pub_bundle.bundle_width {
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(
                                            "bundle_width does not match provisioned nonce share".into(),
                                        ),
                                    );
                                    return;
                                }
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("B:{}:S:{}", pub_bundle.bundle_id, slot_idx),
                                    ) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                let sh = v.nonce_vault.remove(&pub_bundle.bundle_id).unwrap();
                                v.consumed_bundle_ids.insert(pub_bundle.bundle_id);
                                v.active_slot_session = Some(ActiveSlotSession {
                                    bundle_id: pub_bundle.bundle_id,
                                    signer_set: sorted_set,
                                    tbs_sha3,
                                    next_min_slot: slot_idx + 1,
                                    nonce_share: sh.clone(),
                                });
                                (
                                    v.transcript.clone(),
                                    v.replica_state.clone(),
                                    sh,
                                    v.node_auth_sk_bytes,
                                )
                            } else {
                                let sess_ok = {
                                    let sess = v.active_slot_session.as_ref().unwrap();
                                    sess.signer_set == sorted_set
                                        && sess.tbs_sha3 == tbs_sha3
                                        && slot_idx >= sess.next_min_slot
                                };
                                if !sess_ok {
                                    v.active_slot_session = None;
                                    let _ = send_frame(
                                        &mut stream,
                                        &P2pRpcResponse::Error(format!(
                                            "SECURITY_ABORT: slot replay or context mutation on bundle {}",
                                            pub_bundle.bundle_id
                                        )),
                                    );
                                    return;
                                }
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("B:{}:S:{}", pub_bundle.bundle_id, slot_idx),
                                    ) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                let sess = v.active_slot_session.as_mut().unwrap();
                                sess.next_min_slot = slot_idx + 1;
                                let sh = sess.nonce_share.clone();
                                if sess.next_min_slot >= pub_bundle.bundle_width {
                                    v.active_slot_session = None;
                                }
                                (
                                    v.transcript.clone(),
                                    v.replica_state.clone(),
                                    sh,
                                    v.node_auth_sk_bytes,
                                )
                            }
                        };

                        let reconstructed_pub = PreSignatureBundlePublic {
                            bundle_id: pub_bundle.bundle_id,
                            bundle_width: pub_bundle.bundle_width,
                            slots_w1_encoded,
                            slots_w1_polys: Vec::new(),
                            nonce_poseidon_commitments: Vec::new(),
                        };
                        match replica_create_single_slot_share(
                            &transcript_cl,
                            &rep_cl,
                            &reconstructed_pub,
                            &nonce_sh,
                            &signer_set,
                            slot_idx,
                            &tbs_der,
                            b"",
                        ) {
                            Ok(single) => {
                                let one_bundle = ThresholdSigShareBundle {
                                    node_id,
                                    bundle_id: pub_bundle.bundle_id,
                                    masked_z_shares: vec![single.masked_z],
                                };
                                let signed_res = WireSigShareBundle::from_signed(
                                    &one_bundle,
                                    &signer_set,
                                    &tbs_der,
                                    &[reconstructed_pub.slots_w1_encoded[slot_idx]],
                                    &[],
                                    &[],
                                    &replica_sk_bytes,
                                );
                                replica_sk_bytes.zeroize();
                                match signed_res {
                                    Ok(wire) => P2pRpcResponse::ThresholdSigShare(wire),
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                            Err(e) => {
                                replica_sk_bytes.zeroize();
                                P2pRpcResponse::Error(format!("{:?}", e))
                            }
                        }
                    }
                    P2pRpcRequest::OpenDisputedSlotMask {
                        bundle_id,
                        slot_idx,
                        signer_set,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if !v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(
                                "can only open ephemeral mask for an already-consumed bundle_id"
                                    .into(),
                            )
                        } else if let Err(e) =
                            validate_signer_set(&signer_set, v.transcript.threshold)
                        {
                            P2pRpcResponse::Error(e)
                        } else {
                            let mask_z = v.replica_state.open_disputed_slot_mask(
                                &signer_set,
                                bundle_id,
                                slot_idx as u32,
                            );
                            let opening = SlotMaskOpening {
                                node_id,
                                bundle_id,
                                slot_idx,
                                mask_z,
                            };
                            match WireSlotMaskOpening::from_signed(
                                &opening,
                                &signer_set,
                                &v.node_auth_sk_bytes,
                            ) {
                                Ok(wire) => P2pRpcResponse::DisputedSlotMask(wire),
                                Err(e) => P2pRpcResponse::Error(e),
                            }
                        }
                    }
                    P2pRpcRequest::OpenPairwiseSlotMasks {
                        bundle_id,
                        slot_idx,
                        signer_set,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if !v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(
                                "can only open pairwise masks for an already-consumed bundle_id"
                                    .into(),
                            )
                        } else if let Err(e) =
                            validate_signer_set(&signer_set, v.transcript.threshold)
                        {
                            P2pRpcResponse::Error(e)
                        } else {
                            let mut pairwise_z = BTreeMap::new();
                            let mut missing_peer = None;
                            for &peer_id in &signer_set {
                                if peer_id == node_id {
                                    continue;
                                }
                                if let Some(m) = v
                                    .replica_state
                                    .prf_book
                                    .derive_single_pair_slot_mask::<L>(
                                        node_id,
                                        peer_id,
                                        &signer_set,
                                        b"online-z-resp",
                                        bundle_id,
                                        slot_idx as u32,
                                    )
                                {
                                    pairwise_z.insert(peer_id, m);
                                } else {
                                    missing_peer = Some(peer_id);
                                    break;
                                }
                            }
                            if let Some(peer) = missing_peer {
                                P2pRpcResponse::Error(format!(
                                    "missing pairwise PRF seed for peer #{}",
                                    peer
                                ))
                            } else {
                                match WirePairwiseMaskOpening::from_signed(
                                    node_id,
                                    bundle_id,
                                    slot_idx as u32,
                                    &signer_set,
                                    &pairwise_z,
                                    &v.node_auth_sk_bytes,
                                ) {
                                    Ok(wire) => P2pRpcResponse::PairwiseSlotMasks(wire),
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        }
                    }
                    P2pRpcRequest::VetKdSampleGBegin {
                        session_id,
                        slot_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        if v.consumed_vetkd_sessions.contains(&session_id)
                            || v.active_sample_g_sessions.contains_key(&session_id)
                        {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: duplicate vetKD session_id {} rejected",
                                session_id
                            ))
                        } else if v.active_sample_g_sessions.len() >= 8 {
                            // `V10`: Reject busy BEFORE writing WAL tombstones or evicting live sessions!
                            P2pRpcResponse::Error("WORKER_VETKD_BUSY: active SampleG cap reached".into())
                        } else if v.consumed_vetkd_sessions.len() >= MAX_VETKD_DERIVATIONS_PER_KEY {
                            P2pRpcResponse::Error(format!(
                                "VETKD_QUERY_CAP_REACHED: {} derivations served under this vetKD key share; rotate the master key",
                                MAX_VETKD_DERIVATIONS_PER_KEY
                            ))
                        } else if let Some(vet_sh) = v.vetkd_share.clone() {
                            if v.consumed_vetkd_slots.contains(&(vet_sh.epoch, slot_id)) {
                                P2pRpcResponse::Error(format!(
                                    "SECURITY_ABORT: duplicate vetKD physical perturbation slot ({}, {}) rejected",
                                    vet_sh.epoch, slot_id
                                ))
                            } else if !vet_sh.has_available_slot(slot_id) {
                                P2pRpcResponse::Error(format!(
                                    "VETKD_PERTURBATION_POOL_EXHAUSTED: slot_id={} unavailable",
                                    slot_id
                                ))
                            } else {
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    if let Err(e) = append_wal_tombstone(
                                        wal,
                                        &format!("VS:{}:{}", vet_sh.epoch, slot_id),
                                    )
                                    .and_then(|_| {
                                        append_wal_tombstone(wal, &format!("V:{}", session_id))
                                    }) {
                                        let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                        return;
                                    }
                                }
                                v.consumed_vetkd_slots.insert((vet_sh.epoch, slot_id));
                                v.consumed_vetkd_sessions.insert(session_id);
                                let peer_pks = if signer_set
                                    .iter()
                                    .all(|id| v.pinned_peer_auth_pks.contains_key(id))
                                {
                                    Some(v.pinned_peer_auth_pks.clone())
                                } else {
                                    None
                                };
                                match InteractiveObliviousSampleG::start(
                                    &vet_sh,
                                    &signer_set,
                                    session_id,
                                    slot_id,
                                    &enforced_scope,
                                    &enforced_identity,
                                    Some(v.node_auth_sk_bytes),
                                    peer_pks,
                                ) {
                                    Ok((st, round0_msg)) => {
                                        v.active_sample_g_sessions.insert(session_id, (slot_id, st));
                                        P2pRpcResponse::VetKdSampleGRound {
                                            mpk_digest: vet_sh.mpk.mpk_digest,
                                            epoch: vet_sh.epoch,
                                            msg: round0_msg,
                                        }
                                    }
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        } else {
                            P2pRpcResponse::Error("PQ-vetKD share not provisioned on replica".into())
                        }
                    }
                    P2pRpcRequest::VetKdSampleGStep {
                        session_id,
                        incoming,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        let Some(vet_sh) = v.vetkd_share.clone() else {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error(
                                    "PQ-vetKD share not provisioned on replica".into(),
                                ),
                            );
                            return;
                        };
                        let Some((bound_slot_id, st)) =
                            v.active_sample_g_sessions.get_mut(&session_id)
                        else {
                            let _ = send_frame(
                                &mut stream,
                                &P2pRpcResponse::Error("UNKNOWN_SAMPLEG_SESSION".into()),
                            );
                            return;
                        };
                        let bound_slot_id = *bound_slot_id;
                        match st.step(incoming) {
                            Ok(ObliviousSampleGStepOut::NextRound(msg)) => {
                                P2pRpcResponse::VetKdSampleGRound {
                                    mpk_digest: vet_sh.mpk.mpk_digest,
                                    epoch: vet_sh.epoch,
                                    msg,
                                }
                            }
                            Ok(ObliviousSampleGStepOut::Done {
                                delta_z_packed,
                                delta_z_digest,
                                final_transcript_digest,
                            }) => {
                                v.active_sample_g_sessions.remove(&session_id);
                                if v.completed_sample_g_sessions.len() >= 64 {
                                    if let Some(&oldest) =
                                        v.completed_sample_g_sessions.keys().next()
                                    {
                                        v.completed_sample_g_sessions.remove(&oldest);
                                    }
                                }
                                v.completed_sample_g_sessions
                                    .insert(session_id, (bound_slot_id, delta_z_digest));
                                P2pRpcResponse::VetKdSampleGDone {
                                    delta_z_packed: ByteBuf::from(delta_z_packed),
                                    delta_z_digest: ByteArray::new(delta_z_digest),
                                    final_transcript_digest: ByteArray::new(final_transcript_digest),
                                }
                            }
                            Err(e) => {
                                v.active_sample_g_sessions.remove(&session_id);
                                P2pRpcResponse::Error(e)
                            }
                        }
                    }
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        ciphertext,
                        tpk,
                        slot_id,
                        delta_z_packed,
                        prove_dispute_stark,
                    } => {
                        let mut v = vault_ref.lock().unwrap();
                        let expected_delta_digest =
                            crate::pq_vetkd::compute_vetkd_delta_z_digest(&delta_z_packed);
                        if !v.consumed_vetkd_sessions.contains(&session_id)
                            || v.completed_sample_g_sessions.get(&session_id).copied()
                                != Some((slot_id, expected_delta_digest))
                        {
                            P2pRpcResponse::Error(
                                "VETKD_SAMPLEG_NOT_COMPLETED_FOR_SESSION".into(),
                            )
                        } else if let Some(vet_sh) = v.vetkd_share.clone() {
                            if !v.consumed_vetkd_slots.contains(&(vet_sh.epoch, slot_id)) {
                                P2pRpcResponse::Error(
                                    "VETKD_SAMPLEG_SLOT_MISMATCH_FOR_SESSION".into(),
                                )
                            } else {
                                if !prove_dispute_stark {
                                    v.vetkd_derivations += 1;
                                }
                                let derive_res = if prove_dispute_stark {
                                    replica_prove_standalone_vetkd_share_with_delta(
                                        &vet_sh,
                                        &signer_set,
                                        session_id,
                                        slot_id,
                                        &enforced_scope,
                                        &enforced_identity,
                                        ciphertext.as_ref(),
                                        &tpk,
                                        &delta_z_packed,
                                        &mut v.rng,
                                    )
                                } else {
                                    replica_derive_encrypted_vetkd_share_with_delta(
                                        &vet_sh,
                                        &signer_set,
                                        session_id,
                                        slot_id,
                                        &enforced_scope,
                                        &enforced_identity,
                                        ciphertext.as_ref(),
                                        &tpk,
                                        &delta_z_packed,
                                    )
                                    .and_then(|mut s| {
                                        s.anchor_opening =
                                            Some(vet_sh.public_anchor.open_slot(slot_id)?);
                                        Ok(s)
                                    })
                                };
                                match derive_res {
                                    Ok(mut enc_sh) => {
                                        let sk = ml_dsa_65::PrivateKey::try_from_bytes(
                                            v.node_auth_sk_bytes,
                                        )
                                        .unwrap();
                                        let s_bytes = enc_sh
                                            .signing_bytes(&enforced_scope, &enforced_identity);
                                        let sig = sk
                                            .try_sign(&s_bytes, VETKD_SHARE_SIG_CTX)
                                            .expect("sign vetKD share");
                                        enc_sh.replica_sig = ByteBuf::from(sig.to_vec());
                                        P2pRpcResponse::VetKdEncryptedShare(enc_sh)
                                    }
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                        } else {
                            P2pRpcResponse::Error("PQ-vetKD share not provisioned on replica".into())
                        }
                    }
                    P2pRpcRequest::GetPeerMpcEndpoint => {
                        let ep = vault_ref.lock().unwrap().my_peer_endpoint.clone();
                        P2pRpcResponse::PeerMpcEndpointInfo(ep)
                    }
                    P2pRpcRequest::SetTestSharePoisonDelta { slot0_delta } => {
                        #[cfg(test)]
                        {
                            vault_ref.lock().unwrap().test_poison_slot0_delta = slot0_delta;
                            P2pRpcResponse::Ack
                        }
                        #[cfg(not(test))]
                        {
                            let _ = slot0_delta;
                            P2pRpcResponse::Error(
                                "SECURITY_ABORT: test fault injection disabled in non-test builds"
                                    .into(),
                            )
                        }
                    }
                    P2pRpcRequest::PinPeerAuthPks { peer_auth_pks } => {
                        let mut v = vault_ref.lock().unwrap();
                        let mut conflict = None;
                        for (&pid, pk) in &peer_auth_pks {
                            if let Some(existing) = v.pinned_peer_auth_pks.get(&pid) {
                                if existing != &**pk {
                                    conflict = Some(pid);
                                    break;
                                }
                            }
                        }
                        if let Some(pid) = conflict {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: conflicting peer auth_pk pin override for replica #{pid}"
                            ))
                        } else {
                            for (pid, pk) in peer_auth_pks {
                                v.pinned_peer_auth_pks.insert(pid, pk.into_array());
                            }
                            P2pRpcResponse::Ack
                        }
                    }
                    P2pRpcRequest::ParticipateDealerlessPresig {
                        bundle_id,
                        participants,
                        peer_endpoints,
                    } => {
                        let (tr_cl, mut auth_sk_cl, mut kem_dk_cl, pinned_cl, mb_cl) = {
                            let v = vault_ref.lock().unwrap();
                            if v.consumed_bundle_ids.contains(&bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "SECURITY_ABORT: cannot re-provision consumed bundle_id"
                                            .into(),
                                    ),
                                );
                                return;
                            }
                            if v.nonce_vault.contains_key(&bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "SECURITY_ABORT: cannot overwrite existing provisioned bundle_id"
                                            .into(),
                                    ),
                                );
                                return;
                            }
                            if !participants.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{node_id} not in presig participants"
                                    )),
                                );
                                return;
                            }
                            (
                                v.transcript.clone(),
                                v.node_auth_sk_bytes,
                                v.node_kem_dk_bytes,
                                v.pinned_peer_auth_pks.clone(),
                                Arc::clone(&v.peer_mailbox),
                            )
                        };

                        let ceremony_res = run_replica_peer_presig_ceremony(
                            bundle_id,
                            &tr_cl,
                            node_id,
                            &auth_sk_cl,
                            &kem_dk_cl,
                            &participants,
                            &peer_endpoints,
                            &pinned_cl,
                            &mb_cl,
                        );
                        auth_sk_cl.zeroize();
                        kem_dk_cl.zeroize();

                        match ceremony_res {
                            Ok((pub_b, local_sh)) => {
                                let mut v = vault_ref.lock().unwrap();
                                if v.consumed_bundle_ids.contains(&bundle_id)
                                    || v.nonce_vault.contains_key(&bundle_id)
                                {
                                    P2pRpcResponse::Error(
                                        "SECURITY_ABORT: concurrent bundle_id collision".into(),
                                    )
                                } else {
                                    while v.nonce_vault.len() >= MAX_REPLICA_NONCE_VAULT {
                                        if let Some((evicted_id, _)) = v.nonce_vault.pop_first() {
                                            v.consumed_bundle_ids.insert(evicted_id);
                                        }
                                    }
                                    v.nonce_vault.insert(bundle_id, local_sh);
                                    P2pRpcResponse::PresigBundlePublicReady(WirePublicBundle::from(
                                        &pub_b,
                                    ))
                                }
                            }
                            Err(e) => P2pRpcResponse::Error(e),
                        }
                    }
                    P2pRpcRequest::PrepareOnlineSignSession {
                        bundle_id,
                        bundle_width,
                    } => {
                        let v = vault_ref.lock().unwrap();
                        if v.consumed_bundle_ids.contains(&bundle_id) {
                            P2pRpcResponse::Error(format!(
                                "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                bundle_id, node_id
                            ))
                        } else if let Some(sh) = v.nonce_vault.get(&bundle_id) {
                            if sh.y_shares.len() != bundle_width {
                                P2pRpcResponse::Error(
                                    "bundle_width does not match provisioned nonce share".into(),
                                )
                            } else {
                                P2pRpcResponse::OnlineSignPrepared(v.my_peer_endpoint.clone())
                            }
                        } else {
                            P2pRpcResponse::Error(format!(
                                "{}{} on replica #{}",
                                MISSING_BUNDLE_ERR_PREFIX, bundle_id, node_id
                            ))
                        }
                    }
                    P2pRpcRequest::ParticipatePrivateOnlineSign {
                        pub_bundle,
                        signer_set,
                        tbs_der,
                        peer_endpoints,
                        ctx,
                    } => {
                        let native_pub = match pub_bundle.try_into_native() {
                            Ok(p) => p,
                            Err(e) => {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                        };
                        let (
                            tr_cl,
                            rep_cl,
                            nonce_sh,
                            mut auth_sk_cl,
                            mut kem_dk_cl,
                            pinned_cl,
                            mb_cl,
                            wal_path_opt,
                            poison_delta,
                        ) = {
                            let mut v = vault_ref.lock().unwrap();
                            if let Err(e) = validate_signer_set(&signer_set, v.transcript.threshold)
                            {
                                let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                return;
                            }
                            if !signer_set.contains(&node_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "replica #{node_id} not in signer_set"
                                    )),
                                );
                                return;
                            }
                            if v.consumed_bundle_ids.contains(&native_pub.bundle_id) {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "SECURITY_ABORT: duplicate bundle_id {} rejected by replica #{}",
                                        native_pub.bundle_id, node_id
                                    )),
                                );
                                return;
                            }
                            let Some(peek) = v.nonce_vault.get(&native_pub.bundle_id) else {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(format!(
                                        "{}{} on replica #{}",
                                        MISSING_BUNDLE_ERR_PREFIX, native_pub.bundle_id, node_id
                                    )),
                                );
                                return;
                            };
                            if peek.y_shares.len() != native_pub.bundle_width {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::Error(
                                        "bundle_width does not match provisioned nonce share".into(),
                                    ),
                                );
                                return;
                            }
                            // Durable `fsync`ed WAL reservation BEFORE any network packet (`T08`, `T10`)!
                            if let Some(ref wal) = v.tombstone_wal_path {
                                if let Err(e) = append_wal_tombstone(
                                    wal,
                                    &format!("B:{}", native_pub.bundle_id),
                                ) {
                                    let _ = send_frame(&mut stream, &P2pRpcResponse::Error(e));
                                    return;
                                }
                            }
                            let sh = v.nonce_vault.remove(&native_pub.bundle_id).unwrap();
                            v.consumed_bundle_ids.insert(native_pub.bundle_id);
                            v.wal_appends_since_compact += 1;
                            if v.wal_appends_since_compact >= WAL_COMPACT_MIN_LINES {
                                if let Some(ref wal) = v.tombstone_wal_path {
                                    let _ = compact_wal_tombstones_atomic(
                                        wal,
                                        &v.consumed_bundle_ids,
                                        &v.consumed_vetkd_sessions,
                                        &v.consumed_vetkd_slots,
                                    );
                                }
                                v.wal_appends_since_compact = 0;
                            }
                            (
                                v.transcript.clone(),
                                v.replica_state.clone(),
                                sh,
                                v.node_auth_sk_bytes,
                                v.node_kem_dk_bytes,
                                v.pinned_peer_auth_pks.clone(),
                                Arc::clone(&v.peer_mailbox),
                                v.tombstone_wal_path.clone(),
                                v.test_poison_slot0_delta,
                            )
                        };

                        let bid = native_pub.bundle_id;
                        let sign_res = run_replica_peer_online_sign(
                            &tr_cl,
                            &rep_cl,
                            &native_pub,
                            &nonce_sh,
                            &auth_sk_cl,
                            &kem_dk_cl,
                            &signer_set,
                            &tbs_der,
                            &ctx,
                            poison_delta,
                            &peer_endpoints,
                            &pinned_cl,
                            &mb_cl,
                            |rej_slot| {
                                if let Some(ref wal) = wal_path_opt {
                                    append_wal_tombstone(
                                        wal,
                                        &format!("B:{bid}:S:{rej_slot}:REJ"),
                                    )?;
                                }
                                Ok(())
                            },
                            |win_slot| {
                                if let Some(ref wal) = wal_path_opt {
                                    append_wal_tombstone(wal, &format!("W:{bid}:S:{win_slot}"))?;
                                }
                                Ok(())
                            },
                        );
                        kem_dk_cl.zeroize();

                        match sign_res {
                            Ok(ReplicaOnlineSignOutcome::Winner {
                                winning_slot,
                                rejected_slots_zeroized,
                                masked_z,
                                permits,
                            }) => {
                                let one_bundle = ThresholdSigShareBundle {
                                    node_id,
                                    bundle_id: bid,
                                    masked_z_shares: vec![masked_z],
                                };
                                let signed_res = WireSigShareBundle::from_signed(
                                    &one_bundle,
                                    &signer_set,
                                    &tbs_der,
                                    &[native_pub.slots_w1_encoded[winning_slot]],
                                    &[],
                                    &[],
                                    &auth_sk_cl,
                                );
                                auth_sk_cl.zeroize();
                                match signed_res {
                                    Ok(share) => P2pRpcResponse::PrivateSignWinner {
                                        winning_slot,
                                        rejected_slots_zeroized,
                                        share,
                                        permits,
                                    },
                                    Err(e) => P2pRpcResponse::Error(e),
                                }
                            }
                            Ok(ReplicaOnlineSignOutcome::AllRejected { evaluated_slots }) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::PrivateSignAllRejected { evaluated_slots }
                            }
                            Ok(ReplicaOnlineSignOutcome::Dispute {
                                disputed_slot,
                                packet,
                            }) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::PrivateSignDispute {
                                    disputed_slot,
                                    packet,
                                }
                            }
                            Err(e) => {
                                auth_sk_cl.zeroize();
                                P2pRpcResponse::Error(e)
                            }
                        }
                    }
                    P2pRpcRequest::GetHealth => {
                        let v = vault_ref.lock().unwrap();
                        P2pRpcResponse::Health(NodeHealthInfo {
                            node_id,
                            listen_addr: addr_str,
                            generation: v.transcript.generation,
                            available_bundles: v.nonce_vault.len(),
                            consumed_bundles: v.consumed_bundle_ids.len(),
                            persistent_tombstone_wal: v.tombstone_wal_path.is_some(),
                            rpc_auth_enforced: true,
                            vetkd_enabled: v.vetkd_share.is_some(),
                            vetkd_derivations: v.vetkd_derivations,
                            available_vetkd_slots: v
                                .vetkd_share
                                .as_ref()
                                .map_or(0, |s| s.available_perturbation_slots()),
                        })
                    }
                };
                let _ = send_frame(&mut stream, &resp);
            });
        }
    });

    Ok((listen_addr, auth_pk_bytes))
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A replica whose last RPC failed at the transport level (connect, I/O or timeout) is skipped by
/// signer selection and pre-signature provisioning for this long, then tried again.
/// Sized to `2 ×` the 60 s plain-RPC read timeout (`P2P_RPC_READ_TIMEOUT`); MPC ceremony RPCs
/// may wait longer (`P2P_CEREMONY_RPC_READ_TIMEOUT`), so retry loops additionally keep a
/// per-call exclusion set and never re-pick a replica that already failed within the same call.
pub const REPLICA_SUSPECT_TTL: Duration = Duration::from_secs(120);

/// A retried `PQ-vetKD` derivation carries its attempt number in bits `56..=62` of the session id,
/// so it never reuses an id that answering replicas have already tombstoned. The origin bit `63`
/// ([`GATEWAY_VETKD_SESSION_NAMESPACE`]) and the low 56 bits of the original id are kept.
pub const VETKD_RETRY_SHIFT: u32 = 56;
/// Exclusive upper bound on un-namespaced base `PQ-vetKD` session IDs and on-chain syscall
/// `call_id`s so neither overlaps the retry bits (`56..=62`) nor the gateway namespace bit (`63`).
pub const VETKD_BASE_SESSION_LIMIT: u64 = 1u64 << VETKD_RETRY_SHIFT;
const VETKD_RETRY_MASK: u64 = 0x7f << VETKD_RETRY_SHIFT;
const _: () = assert!(VETKD_RETRY_MASK & GATEWAY_VETKD_SESSION_NAMESPACE == 0);
const _: () = assert!((VETKD_BASE_SESSION_LIMIT - 1) & (VETKD_RETRY_MASK | GATEWAY_VETKD_SESSION_NAMESPACE) == 0);

/// Endpoint symptoms are local scheduling hints. They never identify a slashable party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicaFailure {
    Unreachable,
    MissingBundle,
    Refused,
    InvalidResponse,
    BadAuthentication,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaRoundError {
    pub endpoints: BTreeMap<NodeId, ReplicaFailure>,
    pub local: Option<String>,
    pub detail: Option<String>,
}

impl ReplicaRoundError {
    fn fatal(message: String) -> Self {
        Self {
            endpoints: BTreeMap::new(),
            local: Some(message),
            detail: None,
        }
    }
}

impl std::fmt::Display for ReplicaRoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(e) = &self.local {
            return f.write_str(e);
        }
        if let Some(d) = &self.detail {
            return write!(f, "REPLICA_ROUND_FAILED: {:?} ({d})", self.endpoints);
        }
        write!(f, "REPLICA_ROUND_FAILED: {:?}", self.endpoints)
    }
}

/// Extracts the leading `UPPER_SNAKE_CASE` error code from an untrusted remote refusal message,
/// discarding any free-form text that follows (`None` when the message has no such code).
fn remote_error_code(msg: &str) -> Option<&str> {
    let end = msg
        .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        .unwrap_or(msg.len());
    let code = &msg[..end.min(96)];
    (code.len() >= 3 && code.contains('_') && code.starts_with(|c: char| c.is_ascii_uppercase()))
        .then_some(code)
}

/// One replica's answer within a round.
enum RpcOutcome<T> {
    Answered(T),
    /// Request failed locally before touching the network (do not alter replica reachability).
    LocalFailure(String),
    Unreachable,
    MissingBundle,
    Refused(String),
    InvalidResponse,
    BadAuthentication,
}

/// Picks `threshold` signers among `holders` (the replicas holding the bundle's nonce share or
/// the key share): members of `preferred` first, then the lowest other ids. Replicas in `suspects`
/// are used only when too few others remain. Returns the set in ascending order, or `None` when
/// fewer than `threshold` replicas hold the material.
///
/// Off-consensus: every `threshold`-subset of a bundle yields the same FIPS 204 signature (the
/// shares reconstruct the same `z = y + c * s_1`), so the choice only affects liveness.
pub fn choose_live_signers(
    preferred: &[NodeId],
    holders: &BTreeSet<NodeId>,
    suspects: &BTreeSet<NodeId>,
    threshold: usize,
) -> Option<Vec<NodeId>> {
    if threshold == 0 || holders.len() < threshold {
        return None;
    }
    let preferred: BTreeSet<NodeId> = preferred
        .iter()
        .copied()
        .filter(|id| holders.contains(id))
        .collect();
    let (preferred_live, preferred_suspect): (Vec<NodeId>, Vec<NodeId>) =
        preferred.iter().copied().partition(|id| !suspects.contains(id));
    let (others_live, others_suspect): (Vec<NodeId>, Vec<NodeId>) = holders
        .iter()
        .copied()
        .filter(|id| !preferred.contains(id))
        .partition(|id| !suspects.contains(id));
    let mut chosen: Vec<NodeId> = preferred_live
        .into_iter()
        .chain(others_live)
        .chain(preferred_suspect)
        .chain(others_suspect)
        .take(threshold)
        .collect();
    chosen.sort_unstable();
    Some(chosen)
}

/// Half-life for decaying per-signer unattributed dispute suspicion scores (`R2-TS-03`).
pub const UNATTRIBUTED_SUSPICION_HALF_LIFE: Duration = Duration::from_secs(60);
/// Legacy constant retained for API compatibility; unattributed disputes NEVER permanently brick
/// CA/CRL signing (`R2-TS-03`), instead feeding decaying per-signer suspicion + rotation.
pub const MAX_UNATTRIBUTED_SIGNING_DISPUTES: u64 = 4;

pub struct NetworkedP2pCluster {
    pub node_addrs: BTreeMap<NodeId, SocketAddr>,
    pub node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    pub coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    pub next_rpc_nonce: AtomicU64,
    /// Monotonically advancing physical one-time `PQ-vetKD` perturbation `slot_id` (`V01`),
    /// allocated fresh on EVERY attempt and retry so no two sessions or retries ever share a slot.
    pub next_vetkd_perturb_slot: AtomicU64,
    #[allow(clippy::type_complexity)]
    vetkd_verifier_anchor:
        Mutex<Option<(VetKdIbeMasterPublicKeyV3, u64, BTreeMap<NodeId, [u8; 32]>)>>,
    faulty_vetkd_shares: Mutex<Vec<(NodeId, String)>>,
    /// Permanently quarantined Byzantine threshold signers attributed by `ZkSignDisputeProofV4` (`TS-07`).
    quarantined_byzantine_replicas: Mutex<BTreeSet<NodeId>>,
    /// Recorded `(culprit_id, bundle_id, disputed_slot)` evidence tuples for slashing / audit (`TS-07`).
    faulty_signing_shares: Mutex<Vec<(NodeId, u64, u32)>>,
    unattributed_dispute_count: AtomicU64,
    /// Decaying per-signer suspicion scores from unattributed disputes (`R2-TS-03`, never globally aborts).
    unattributed_suspicion: Mutex<BTreeMap<NodeId, (u32, Instant)>>,
    /// Replicas whose last RPC failed at the transport level, with the time of that failure.
    /// Off-consensus liveness hints for signer selection and provisioning only.
    suspected_down: Mutex<BTreeMap<NodeId, Instant>>,
    /// How long a transport failure keeps a replica in `suspected_down`
    /// (default [`REPLICA_SUSPECT_TTL`]).
    suspect_ttl: Duration,
    /// Locally spawned in-process replica daemons owned by this cluster (shut down cleanly on drop).
    owned_local_daemons: Vec<Arc<ReplicaDaemonHandle>>,
}

impl Drop for NetworkedP2pCluster {
    fn drop(&mut self) {
        self.coordinator_sk_bytes.zeroize();
        self.owned_local_daemons.clear();
    }
}

impl NetworkedP2pCluster {
    pub fn new(
        node_addrs: BTreeMap<NodeId, SocketAddr>,
        node_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
        coordinator_sk_bytes: [u8; ml_dsa_65::SK_LEN],
    ) -> Self {
        let owned_local_daemons = claim_local_replica_daemons(node_addrs.values().copied());
        for h in &owned_local_daemons {
            h.pin_peer_auth_pks_write_once(&node_auth_pks);
        }
        Self {
            node_addrs,
            node_auth_pks,
            coordinator_sk_bytes,
            next_rpc_nonce: AtomicU64::new(1),
            next_vetkd_perturb_slot: AtomicU64::new(0),
            vetkd_verifier_anchor: Mutex::new(None),
            faulty_vetkd_shares: Mutex::new(Vec::new()),
            quarantined_byzantine_replicas: Mutex::new(BTreeSet::new()),
            faulty_signing_shares: Mutex::new(Vec::new()),
            unattributed_dispute_count: AtomicU64::new(0),
            unattributed_suspicion: Mutex::new(BTreeMap::new()),
            suspected_down: Mutex::new(BTreeMap::new()),
            suspect_ttl: REPLICA_SUSPECT_TTL,
            owned_local_daemons,
        }
    }

    /// Overrides [`REPLICA_SUSPECT_TTL`] for this coordinator view. Outage simulations use a long
    /// TTL so a single slow quorum round on a starved host (one vetKD retry took over two minutes
    /// on a 2-vCPU CI runner) cannot silently expire the suspicion they assert on.
    pub fn set_replica_suspect_ttl(&mut self, ttl: Duration) {
        self.suspect_ttl = ttl;
    }

    /// Retains shared ownership of any in-process replica daemons owned by `other` (used when a
    /// test temporarily replaces a cluster's addresses to simulate replica outages and recovery).
    pub fn retain_local_daemons_from(&mut self, other: &Self) {
        for h in &other.owned_local_daemons {
            if !self
                .owned_local_daemons
                .iter()
                .any(|existing| Arc::ptr_eq(existing, h))
            {
                self.owned_local_daemons.push(Arc::clone(h));
            }
        }
    }

    pub fn configure_vetkd_verifier(
        &self,
        mpk: VetKdIbeMasterPublicKeyV3,
        epoch: u64,
        anchor_commitments: BTreeMap<NodeId, [u8; 32]>,
        initial_next_slot: u64,
    ) {
        *self.vetkd_verifier_anchor.lock().unwrap() = Some((mpk, epoch, anchor_commitments));
        self.advance_min_vetkd_perturb_slot(initial_next_slot);
    }

    pub fn advance_min_vetkd_perturb_slot(&self, min_next_slot: u64) {
        let mut cur = self.next_vetkd_perturb_slot.load(Ordering::Acquire);
        while cur < min_next_slot {
            match self.next_vetkd_perturb_slot.compare_exchange_weak(
                cur,
                min_next_slot,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn clone_vetkd_verifier_from(&self, other: &Self) {
        let snap = other.vetkd_verifier_anchor.lock().unwrap().clone();
        *self.vetkd_verifier_anchor.lock().unwrap() = snap;
        self.advance_min_vetkd_perturb_slot(other.next_vetkd_perturb_slot.load(Ordering::Acquire));
        let q = other.quarantined_replicas();
        self.quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend(q);
    }

    pub fn take_faulty_vetkd_shares(&self) -> Vec<(NodeId, String)> {
        core::mem::take(&mut *self.faulty_vetkd_shares.lock().unwrap())
    }

    /// Permanently quarantined Byzantine threshold signers (`TS-07`).
    pub fn quarantined_replicas(&self) -> BTreeSet<NodeId> {
        self.quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Permanently quarantines attributed share-poisoning culprits and records slashable reports (`TS-07`).
    pub fn record_byzantine_signing_culprits(
        &self,
        bundle_id: u64,
        disputed_slot: usize,
        culprits: &[NodeId],
    ) {
        let mut q = self
            .quarantined_byzantine_replicas
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut reports = self
            .faulty_signing_shares
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &cid in culprits {
            q.insert(cid);
            reports.push((cid, bundle_id, disputed_slot as u32));
        }
    }

    /// Drains recorded `(culprit_id, bundle_id, disputed_slot)` Byzantine threshold share reports (`TS-07`).
    pub fn take_faulty_signing_shares(&self) -> Vec<(NodeId, u64, u32)> {
        core::mem::take(
            &mut *self
                .faulty_signing_shares
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Records an unattributed threshold signing dispute with decaying per-signer suspicion scores
    /// (`R2-TS-03`): NEVER triggers a permanent global `SECURITY_ABORT` kill-switch that could
    /// halt CA/CRL issuance; instead increments decaying suspicion for participants so future
    /// signer-set selection rotates away from suspect replicas.
    pub fn note_unattributed_signing_dispute(&self) -> Result<u64, String> {
        let count = self
            .unattributed_dispute_count
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        Ok(count)
    }

    /// Increments decaying suspicion scores for `participants` involved in an unattributed dispute
    /// or missing/incomplete evidence round (`R2-TS-03`, `S04`).
    pub fn note_unattributed_signing_dispute_for(&self, participants: &[NodeId]) -> u64 {
        let count = self
            .unattributed_dispute_count
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        let now = Instant::now();
        let mut scores = self
            .unattributed_suspicion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &id in participants {
            let entry = scores.entry(id).or_insert((0, now));
            let elapsed_halves =
                (now.duration_since(entry.1).as_secs() / UNATTRIBUTED_SUSPICION_HALF_LIFE.as_secs())
                    .min(31) as u32;
            let decayed = entry.0 >> elapsed_halves;
            *entry = (decayed.saturating_add(2), now);
        }
        count
    }

    /// Returns current decaying suspicion score for `node_id` (`R2-TS-03`).
    pub fn unattributed_suspicion_score(&self, node_id: NodeId) -> u32 {
        let now = Instant::now();
        let scores = self
            .unattributed_suspicion
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(&(score, since)) = scores.get(&node_id) else {
            return 0;
        };
        let elapsed_halves =
            (now.duration_since(since).as_secs() / UNATTRIBUTED_SUSPICION_HALF_LIFE.as_secs())
                .min(31) as u32;
        score >> elapsed_halves
    }

    /// Marks `node_ids` temporarily suspected (TTL-bounded, NOT permanently quarantined, `S04`).
    pub fn mark_temporarily_suspected(&self, node_ids: &[NodeId]) {
        let now = Instant::now();
        let mut down = self
            .suspected_down
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for &id in node_ids {
            down.insert(id, now);
        }
    }

    fn alloc_vetkd_perturb_slot(&self) -> u64 {
        self.next_vetkd_perturb_slot.fetch_add(1, Ordering::AcqRel)
    }

    fn alloc_nonce(&self) -> u64 {
        self.next_rpc_nonce.fetch_add(1, Ordering::AcqRel)
    }

    /// Replicas whose last RPC failed at the transport level less than [`REPLICA_SUSPECT_TTL`] ago,
    /// unioned with permanently quarantined Byzantine signers (`TS-07`).
    pub fn suspected_replicas(&self) -> BTreeSet<NodeId> {
        let now = Instant::now();
        let mut down = self.suspected_down.lock().unwrap_or_else(PoisonError::into_inner);
        let ttl = self.suspect_ttl;
        down.retain(|_, since| now.duration_since(*since) < ttl);
        let mut out: BTreeSet<NodeId> = down.keys().copied().collect();
        out.extend(self.quarantined_replicas());
        out
    }

    fn note_reachability(&self, node_id: NodeId, reachable: bool) {
        let mut down = self.suspected_down.lock().unwrap_or_else(PoisonError::into_inner);
        if reachable {
            down.remove(&node_id);
        } else {
            down.insert(node_id, Instant::now());
        }
    }

    fn round_targets(&self, signer_set: &[NodeId]) -> Result<Vec<(NodeId, SocketAddr)>, ReplicaRoundError> {
        if signer_set.is_empty() || signer_set.windows(2).any(|w| w[0] >= w[1]) {
            return Err(ReplicaRoundError::fatal("invalid signer set".into()));
        }
        signer_set
            .iter()
            .map(|&id| {
                if !self.node_auth_pks.contains_key(&id) {
                    return Err(ReplicaRoundError::fatal(format!(
                        "missing auth key for {id}"
                    )));
                }
                self.node_addrs.get(&id).map(|&a| (id, a)).ok_or_else(|| {
                    ReplicaRoundError::fatal(format!("missing node_id {} in cluster", id))
                })
            })
            .collect()
    }

    // Consume every outcome, even in the presence of a fatal local error. Never forward
    // attacker-controlled strings or private material to logs or consensus receipts.
    fn settle_round<T>(&self, outcomes: Vec<(NodeId, RpcOutcome<T>)>) -> Result<Vec<T>, ReplicaRoundError> {
        let mut answers = Vec::with_capacity(outcomes.len());
        let mut errors = ReplicaRoundError {
            endpoints: BTreeMap::new(),
            local: None,
            detail: None,
        };
        for (id, outcome) in outcomes {
            let fault = match outcome {
                RpcOutcome::LocalFailure(msg) => {
                    errors.local.get_or_insert(msg);
                    continue;
                }
                RpcOutcome::Answered(answer) => {
                    self.note_reachability(id, true);
                    answers.push(answer);
                    continue;
                }
                RpcOutcome::Unreachable => ReplicaFailure::Unreachable,
                RpcOutcome::MissingBundle => ReplicaFailure::MissingBundle,
                RpcOutcome::Refused(msg) => {
                    // Remote refusal text is untrusted and may echo request material: keep only
                    // its leading machine-readable error code (e.g. `VETKD_PERTURB_SLOT_ALREADY_CONSUMED`).
                    if let Some(code) = remote_error_code(&msg) {
                        errors.detail.get_or_insert_with(|| format!("replica #{id}: {code}"));
                    }
                    ReplicaFailure::Refused
                }
                RpcOutcome::InvalidResponse => ReplicaFailure::InvalidResponse,
                RpcOutcome::BadAuthentication => ReplicaFailure::BadAuthentication,
            };
            self.note_reachability(id, fault == ReplicaFailure::MissingBundle);
            errors.endpoints.insert(id, fault);
        }
        if errors.local.is_some() || !errors.endpoints.is_empty() {
            return Err(errors);
        }
        Ok(answers)
    }

    fn provision_nonce_share_outcome(
        &self,
        node_id: NodeId,
        share: &ReplicaNonceBundleShare,
    ) -> RpcOutcome<()> {
        let Some(&addr) = self.node_addrs.get(&node_id) else {
            return RpcOutcome::LocalFailure(format!("unknown node_id {}", node_id));
        };
        match call_p2p_rpc_classified(
            addr,
            &self.coordinator_sk_bytes,
            self.alloc_nonce(),
            &P2pRpcRequest::ProvisionNonceShare(WireNonceShare::from(share)),
        ) {
            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
            Err(RpcCallError::Transport(_)) => {
                self.note_reachability(node_id, false);
                RpcOutcome::Unreachable
            }
            Err(RpcCallError::Protocol(e)) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused(e)
            }
            Ok(P2pRpcResponse::Ack) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Answered(())
            }
            Ok(P2pRpcResponse::Error(e)) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused(e)
            }
            Ok(_) => {
                self.note_reachability(node_id, true);
                RpcOutcome::Refused("unexpected RPC response to ProvisionNonceShare".into())
            }
        }
    }

    pub fn provision_nonce_share(
        &self,
        node_id: NodeId,
        share: &ReplicaNonceBundleShare,
    ) -> Result<(), String> {
        match self.provision_nonce_share_outcome(node_id, share) {
            RpcOutcome::Answered(()) => Ok(()),
            RpcOutcome::Unreachable => Err(format!("replica #{} unreachable during ProvisionNonceShare", node_id)),
            RpcOutcome::LocalFailure(e) | RpcOutcome::Refused(e) => Err(e),
            RpcOutcome::MissingBundle
            | RpcOutcome::InvalidResponse
            | RpcOutcome::BadAuthentication => unreachable!(),
        }
    }

    pub fn broadcast_verify_http01(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_http01_mode(
            order_id,
            domain,
            http_target_addr,
            token,
            expected_key_auth,
            true,
        )
    }

    pub fn broadcast_verify_http01_mode(
        &self,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
        allow_loopback: bool,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_http01_for(
            &self.node_auth_pks,
            order_id,
            domain,
            http_target_addr,
            token,
            expected_key_auth,
            allow_loopback,
        )
    }

    /// Queries only the `dACME` attestors present in `allowed_attestors` (with matching socket
    /// addresses in `node_addrs`) and verifies each attestation against `allowed_attestors[&id]`.
    pub fn broadcast_verify_http01_for(
        &self,
        allowed_attestors: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        order_id: &str,
        domain: &str,
        http_target_addr: &str,
        token: &str,
        expected_key_auth: &str,
        allow_loopback: bool,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr, [u8; PK_BYTES])> = allowed_attestors
            .iter()
            .filter_map(|(&id, &pk)| self.node_addrs.get(&id).map(|&a| (id, a, pk)))
            .collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr, pk_bytes)| {
                let req = P2pRpcRequest::VerifyHttp01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    http_target_addr: http_target_addr.to_string(),
                    token: token.to_string(),
                    expected_key_auth: expected_key_auth.to_string(),
                    allow_loopback,
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_key_auth
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Broadcasts an RFC 8555 §8.4 `dns-01` TXT verification request (`_acme-challenge.<domain>`)
    /// across all P2P validator daemons and verifies their `ML-DSA-65` attestations.
    pub fn broadcast_verify_dns01(
        &self,
        order_id: &str,
        domain: &str,
        resolver_addr: &str,
        expected_txt_digest: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        self.broadcast_verify_dns01_for(
            &self.node_auth_pks,
            order_id,
            domain,
            resolver_addr,
            expected_txt_digest,
        )
    }

    /// Queries only the `dACME` attestors present in `allowed_attestors` for `dns-01` and verifies
    /// each attestation against `allowed_attestors[&id]`.
    pub fn broadcast_verify_dns01_for(
        &self,
        allowed_attestors: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        order_id: &str,
        domain: &str,
        resolver_addr: &str,
        expected_txt_digest: &str,
    ) -> Vec<SignedNodeAcmeAttestation> {
        let peers: Vec<(NodeId, SocketAddr, [u8; PK_BYTES])> = allowed_attestors
            .iter()
            .filter_map(|(&id, &pk)| self.node_addrs.get(&id).map(|&a| (id, a, pk)))
            .collect();

        peers
            .into_par_iter()
            .filter_map(|(id, addr, pk_bytes)| {
                let req = P2pRpcRequest::VerifyDns01 {
                    order_id: order_id.to_string(),
                    domain: domain.to_string(),
                    resolver_addr: resolver_addr.to_string(),
                    expected_txt_digest: expected_txt_digest.to_string(),
                };
                match call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req) {
                    Ok(P2pRpcResponse::Http01Verified(att)) if att.node_id == id => {
                        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).ok()?;
                        let sig_vec = hex::decode(&att.node_sig_hex).ok()?;
                        let sig_arr: [u8; SIG_BYTES] = sig_vec.as_slice().try_into().ok()?;
                        let msg =
                            dacme_statement_bytes(id, order_id, domain, &att.verified_key_auth);
                        if att.verified_key_auth == expected_txt_digest
                            && pk.verify(&msg, &sig_arr, b"qtn-dacme-v3")
                        {
                            Some(att)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Collects every signer's share bundle for `pub_bundle` in parallel. Replicas that cannot be
    /// reached come back as [`ReplicaFailure::Unreachable`]; the bundle is then spent at the
    /// replicas that answered, so callers retry with a fresh bundle and other signers.
    pub fn request_threshold_shares(
        &self,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<Vec<ThresholdSigShareBundle>, ReplicaRoundError> {
        let wire_pub = WirePublicBundle::from(pub_bundle);
        let targets = self.round_targets(signer_set)?;
        let outcomes = targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::SignThresholdTbs {
                    pub_bundle: wire_pub.clone(),
                    signer_set: signer_set.to_vec(),
                    tbs_der: ByteBuf::from(tbs_der.to_vec()),
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &req,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                    Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                    Ok(P2pRpcResponse::ThresholdSigShare(w))
                        if !w
                            .slots_w1_digest
                            .iter()
                            .map(|d| **d)
                            .eq(pub_bundle.slots_w1_encoded.iter().map(|w1| slot_w1_digest(w1)))
                            || (!w.slots_nonce_commitment.is_empty()
                                && w.slots_nonce_commitment.len()
                                    != w.slots_nonce_manifest_digest.len()) =>
                    {
                        RpcOutcome::Refused(format!(
                            "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} signed inconsistent w1 / offline nonce manifest commitments for bundle {}",
                            expected_id, pub_bundle.bundle_id
                        ))
                    }
                    Ok(P2pRpcResponse::ThresholdSigShare(w)) => {
                        match self.node_auth_pks.get(&expected_id) {
                            Some(pk_bytes) => match w.verify_and_into_native(
                                expected_id,
                                pub_bundle.bundle_id,
                                signer_set,
                                tbs_der,
                                pk_bytes,
                            ) {
                                Ok(native) => RpcOutcome::Answered(native),
                                Err(_) => RpcOutcome::BadAuthentication,
                            },
                            None => RpcOutcome::Refused(format!(
                                "no auth PK registered for replica #{}",
                                expected_id
                            )),
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        self.settle_round(outcomes)
    }

    /// Lazily requests ONLY `slot_idx` from `signer_set` in parallel (`1` slot per round;
    /// unreached slots are never transmitted, and each replica writes an irreversible WAL slot
    /// tombstone before answering).
    pub fn request_single_slot_shares(
        &self,
        pub_bundle: &PreSignatureBundlePublic,
        slot_idx: usize,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<Vec<SingleSlotSigShare>, ReplicaRoundError> {
        let wire_pub = WirePublicBundle::from(pub_bundle);
        let expected_w1_dig = slot_w1_digest(&pub_bundle.slots_w1_encoded[slot_idx]);
        let targets = self.round_targets(signer_set)?;
        let outcomes = targets
            .into_par_iter()
            .map(|(expected_id, addr)| {
                let req = P2pRpcRequest::SignThresholdSingleSlot {
                    pub_bundle: wire_pub.clone(),
                    slot_idx,
                    signer_set: signer_set.to_vec(),
                    tbs_der: ByteBuf::from(tbs_der.to_vec()),
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &req,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                    Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                    Ok(P2pRpcResponse::ThresholdSigShare(w))
                        if w.masked_z_shares.len() != 1
                            || w.slots_w1_digest.len() != 1
                            || *w.slots_w1_digest[0] != expected_w1_dig =>
                    {
                        RpcOutcome::Refused(format!(
                            "REPLICA_SIG_SHARE_AUTH_REJECTED: replica #{} single-slot w1 mismatch",
                            expected_id
                        ))
                    }
                    Ok(P2pRpcResponse::ThresholdSigShare(w)) => {
                        match self.node_auth_pks.get(&expected_id) {
                            Some(pk_bytes) => match w.verify_and_into_native(
                                expected_id,
                                pub_bundle.bundle_id,
                                signer_set,
                                tbs_der,
                                pk_bytes,
                            ) {
                                Ok(mut native) => RpcOutcome::Answered(SingleSlotSigShare {
                                    node_id: expected_id,
                                    bundle_id: pub_bundle.bundle_id,
                                    slot_idx,
                                    masked_z: native.masked_z_shares.pop().unwrap(),
                                }),
                                Err(_) => RpcOutcome::BadAuthentication,
                            },
                            None => RpcOutcome::Refused(format!(
                                "no auth PK registered for replica #{}",
                                expected_id
                            )),
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        self.settle_round(outcomes)
    }

    /// Collects and `COSE_Sign1`-verifies single-use ephemeral mask openings for a disputed
    /// `(bundle_id, slot_idx)`. Unsigned or forged openings are silently excluded.
    pub fn request_disputed_slot_masks(
        &self,
        bundle_id: u64,
        slot_idx: usize,
        signer_set: &[NodeId],
    ) -> BTreeMap<NodeId, SlotMaskOpening> {
        let mut out = BTreeMap::new();
        for &id in signer_set {
            let (Some(&addr), Some(pk_bytes)) =
                (self.node_addrs.get(&id), self.node_auth_pks.get(&id))
            else {
                continue;
            };
            let req = P2pRpcRequest::OpenDisputedSlotMask {
                bundle_id,
                slot_idx,
                signer_set: signer_set.to_vec(),
            };
            if let Ok(P2pRpcResponse::DisputedSlotMask(w)) =
                call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)
            {
                if let Ok(native) =
                    w.verify_and_into_native(id, bundle_id, slot_idx, signer_set, pk_bytes)
                {
                    out.insert(id, native);
                }
            }
        }
        out
    }

    /// Collects and `COSE_Sign1`-verifies single-use per-peer pairwise mask openings for a
    /// disputed `(bundle_id, slot_idx)`.
    pub fn request_pairwise_slot_masks(
        &self,
        bundle_id: u64,
        slot_idx: usize,
        signer_set: &[NodeId],
    ) -> BTreeMap<NodeId, WirePairwiseMaskOpening> {
        let mut out = BTreeMap::new();
        for &id in signer_set {
            let (Some(&addr), Some(pk_bytes)) =
                (self.node_addrs.get(&id), self.node_auth_pks.get(&id))
            else {
                continue;
            };
            let req = P2pRpcRequest::OpenPairwiseSlotMasks {
                bundle_id,
                slot_idx,
                signer_set: signer_set.to_vec(),
            };
            if let Ok(P2pRpcResponse::PairwiseSlotMasks(w)) =
                call_p2p_rpc(addr, &self.coordinator_sk_bytes, self.alloc_nonce(), &req)
            {
                if w.verify_signature(id, bundle_id, slot_idx as u32, signer_set, pk_bytes)
                    .is_ok()
                {
                    out.insert(id, w);
                }
            }
        }
        out
    }

    /// Dispatches `DeriveEncryptedVetKdShare` over TCP, verifies every replica's `ML-DSA-65`
    /// share authentication signature, and homomorphically aggregates the encrypted shares.
    /// Replicas that cannot be reached come back as [`ReplicaFailure::Unreachable`]; the
    /// session is then spent at the replicas that answered.
    pub fn request_vetkd_aggregated_share(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        self.request_vetkd_aggregated_share_optional_ct(
            session_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            Some(ciphertext),
            tpk,
        )
    }

    pub fn request_vetkd_aggregated_share_optional_ct(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        let slot_id = self.alloc_vetkd_perturb_slot();
        self.request_vetkd_aggregated_share_at_slot_optional_ct(
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            ciphertext,
            tpk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_vetkd_aggregated_share_at_slot_optional_ct(
        &self,
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        self.request_vetkd_aggregated_share_at_slot_optional_ct_verified(
            session_id,
            slot_id,
            enforced_scope,
            enforced_identity,
            signer_set,
            ciphertext,
            tpk,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_vetkd_aggregated_share_at_slot_optional_ct_verified(
        &self,
        session_id: u64,
        slot_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        signer_set: &[NodeId],
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
        verify_tsk: Option<&PqTransportSecretKey>,
    ) -> Result<AggregatedEncryptedVetKdShare, ReplicaRoundError> {
        let mut sorted_set = signer_set.to_vec();
        sorted_set.sort_unstable();
        let targets = self.round_targets(&sorted_set)?;
        let verifier_cfg = self.vetkd_verifier_anchor.lock().unwrap().clone();

        // 1. Run Oblivious Active-Secure `SampleG` across `targets` (`R2-VK-01`, `V03`):
        let mut sample_g_mpk_epoch: Option<([u8; 32], u64)> = None;
        let begin_outcomes: Vec<_> = targets
            .iter()
            .map(|&(expected_id, addr)| {
                let req = P2pRpcRequest::VetKdSampleGBegin {
                    session_id,
                    slot_id,
                    enforced_scope: enforced_scope.to_string(),
                    enforced_identity: enforced_identity.to_string(),
                    signer_set: sorted_set.clone(),
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &req,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                    Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                    Ok(P2pRpcResponse::VetKdSampleGRound {
                        mpk_digest,
                        epoch,
                        msg,
                    }) if msg.sender_id == expected_id => {
                        RpcOutcome::Answered((*mpk_digest, epoch, msg))
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        let begin_msgs = self.settle_round(begin_outcomes)?;
        let mut current_msgs: Vec<VetKdSampleGRoundMsg> = Vec::with_capacity(targets.len());
        for (mpk_d, ep, msg) in begin_msgs {
            if let Some((prev_d, prev_ep)) = sample_g_mpk_epoch {
                if prev_d != mpk_d || prev_ep != ep {
                    return Err(ReplicaRoundError::fatal(
                        "VETKD_SAMPLEG_EPOCH_OR_MPK_MISMATCH_ACROSS_QUORUM".into(),
                    ));
                }
            } else {
                sample_g_mpk_epoch = Some((mpk_d, ep));
            }
            current_msgs.push(msg);
        }

        let delta_z_packed = loop {
            enum StepReply {
                Next(VetKdSampleGRoundMsg),
                Done(Vec<u8>, [u8; 32]),
            }
            let step_outcomes: Vec<_> = targets
                .iter()
                .map(|&(expected_id, addr)| {
                    let req = P2pRpcRequest::VetKdSampleGStep {
                        session_id,
                        incoming: current_msgs.clone(),
                    };
                    let outcome = match call_p2p_rpc_classified(
                        addr,
                        &self.coordinator_sk_bytes,
                        self.alloc_nonce(),
                        &req,
                    ) {
                        Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                        Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                        Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                        Ok(P2pRpcResponse::VetKdSampleGRound { msg, .. })
                            if msg.sender_id == expected_id =>
                        {
                            RpcOutcome::Answered(StepReply::Next(msg))
                        }
                        Ok(P2pRpcResponse::VetKdSampleGDone {
                            delta_z_packed,
                            delta_z_digest,
                            ..
                        }) if delta_z_packed.len() == VETKD_DELTA_Z_PACKED_BYTES => {
                            RpcOutcome::Answered(StepReply::Done(
                                delta_z_packed.into_vec(),
                                *delta_z_digest,
                            ))
                        }
                        Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                        Ok(_) => RpcOutcome::InvalidResponse,
                    };
                    (expected_id, outcome)
                })
                .collect();
            let replies = self.settle_round(step_outcomes)?;
            let mut next_msgs = Vec::new();
            let mut agreed_done: Option<(Vec<u8>, [u8; 32])> = None;
            for rep in replies {
                match rep {
                    StepReply::Next(m) => next_msgs.push(m),
                    StepReply::Done(dz, dig) => {
                        if let Some((ref prev_dz, prev_dig)) = agreed_done {
                            if prev_dig != dig || prev_dz != &dz {
                                return Err(ReplicaRoundError::fatal(
                                    "VETKD_OBLIVIOUS_SAMPLEG_DELTA_DISAGREEMENT".into(),
                                ));
                            }
                        } else {
                            agreed_done = Some((dz, dig));
                        }
                    }
                }
            }
            if let Some((dz, _)) = agreed_done {
                if !next_msgs.is_empty() {
                    return Err(ReplicaRoundError::fatal(
                        "VETKD_OBLIVIOUS_SAMPLEG_ROUND_DESYNC".into(),
                    ));
                }
                break dz;
            }
            current_msgs = next_msgs;
        };

        // 2. Optimistic (`0`-STARK, `< 1.5 ms`/signer) encrypted share derivation (`VK-06`):
        let outcomes = targets
            .iter()
            .map(|&(expected_id, addr)| {
                let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                    session_id,
                    enforced_scope: enforced_scope.to_string(),
                    enforced_identity: enforced_identity.to_string(),
                    signer_set: sorted_set.clone(),
                    ciphertext: ciphertext.cloned(),
                    tpk: tpk.clone(),
                    slot_id,
                    delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
                    prove_dispute_stark: false,
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &req,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                    Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                    Ok(P2pRpcResponse::VetKdEncryptedShare(s)) => match self.check_vetkd_share(
                        &s,
                        expected_id,
                        session_id,
                        slot_id,
                        &sorted_set,
                        enforced_scope,
                        enforced_identity,
                        tpk,
                        &delta_z_packed,
                        false,
                        verifier_cfg.as_ref(),
                    ) {
                        Ok(()) => RpcOutcome::Answered(s),
                        Err(reason) => {
                            self.faulty_vetkd_shares
                                .lock()
                                .unwrap()
                                .push((expected_id, reason));
                            RpcOutcome::BadAuthentication
                        }
                    },
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        let shares = self.settle_round(outcomes)?;
        let agg = aggregate_encrypted_vetkd_shares(&shares, sorted_set.len())
            .map_err(ReplicaRoundError::fatal)?;

        // 3. `R2-VK-02`: Whenever caller supplies `verify_tsk` (including all public `tpk_pub`
        //    `StrongBeacon` and `TimeLockUnixSec` derivations), run the algebraic self-check
        //    `[A_0 | B] sk_id == H_id` immediately; on mismatch, fall back to dispute-only
        //    `VetKdExtractShareAir` STARK verification to pinpoint and permanently quarantine the
        //    poisoning replica(s), letting the caller retry cleanly on an honest quorum!
        if let (Some(tsk), Some((mpk, ..))) = (verify_tsk, verifier_cfg.as_ref()) {
            if client_recover_and_verify_identity_key(
                mpk,
                tsk,
                enforced_scope,
                enforced_identity,
                &agg,
            )
            .is_err()
            {
                let dispute_outcomes = targets
                    .iter()
                    .map(|&(expected_id, addr)| {
                        let req = P2pRpcRequest::DeriveEncryptedVetKdShare {
                            session_id,
                            enforced_scope: enforced_scope.to_string(),
                            enforced_identity: enforced_identity.to_string(),
                            signer_set: sorted_set.clone(),
                            ciphertext: ciphertext.cloned(),
                            tpk: tpk.clone(),
                            slot_id,
                            delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
                            prove_dispute_stark: true,
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                            Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                            Ok(P2pRpcResponse::VetKdEncryptedShare(s)) => match self
                                .check_vetkd_share(
                                    &s,
                                    expected_id,
                                    session_id,
                                    slot_id,
                                    &sorted_set,
                                    enforced_scope,
                                    enforced_identity,
                                    tpk,
                                    &delta_z_packed,
                                    true,
                                    verifier_cfg.as_ref(),
                                ) {
                                Ok(()) => RpcOutcome::Answered(s),
                                Err(reason) => {
                                    self.faulty_vetkd_shares
                                        .lock()
                                        .unwrap()
                                        .push((expected_id, reason));
                                    RpcOutcome::BadAuthentication
                                }
                            },
                            Ok(P2pRpcResponse::Error(e)) => {
                                self.faulty_vetkd_shares
                                    .lock()
                                    .unwrap()
                                    .push((expected_id, e.clone()));
                                RpcOutcome::BadAuthentication
                            }
                            Ok(_) => RpcOutcome::BadAuthentication,
                        };
                        (expected_id, outcome)
                    })
                    .collect();
                let _ = self.settle_round(dispute_outcomes)?;
                return Err(ReplicaRoundError::fatal(
                    "VETKD_OPTIMISTIC_RECOVERY_FAILED_AFTER_DISPUTE_CHECK".into(),
                ));
            }
        }
        Ok(agg)
    }

    /// Checks that a vetKD share answers `(session_id, slot_id)`, carries a valid `ML-DSA-65`
    /// signature + authenticated `anchor_opening` + `G * \Delta + \tilde{v}_{off} == u_{id}` (`0` STARKs
    /// on the optimistic critical path, and full `VetKdExtractShareAir` verification whenever a STARK
    /// proof is attached or `require_dispute_stark == true`; `VK-01`, `VK-06`).
    #[allow(clippy::too_many_arguments)]
    fn check_vetkd_share(
        &self,
        s: &ReplicaEncryptedVetKdShare,
        expected_id: NodeId,
        session_id: u64,
        slot_id: u64,
        sorted_signer_set: &[NodeId],
        enforced_scope: &str,
        enforced_identity: &str,
        tpk: &PqTransportPublicKey,
        delta_z_packed: &[u8],
        require_dispute_stark: bool,
        verifier_cfg: Option<&(VetKdIbeMasterPublicKeyV3, u64, BTreeMap<NodeId, [u8; 32]>)>,
    ) -> Result<(), String> {
        if s.node_id != expected_id || s.session_id != session_id || s.slot_id != slot_id {
            return Err("vetKD share node_id/session_id/slot_id mismatch".into());
        }
        let pk_bytes = self
            .node_auth_pks
            .get(&expected_id)
            .ok_or_else(|| format!("no auth PK for replica #{}", expected_id))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
            .map_err(|_| "invalid replica auth PK".to_string())?;
        let sig_arr: [u8; SIG_BYTES] = s
            .replica_sig
            .as_slice()
            .try_into()
            .map_err(|_| "invalid vetKD share ML-DSA-65 sig length".to_string())?;
        s.validate_ciphertext()?;
        let msg = s.signing_bytes(enforced_scope, enforced_identity);
        if !pk.verify(&msg, &sig_arr, VETKD_SHARE_SIG_CTX) {
            return Err(format!(
                "replica #{} vetKD share ML-DSA-65 signature invalid",
                expected_id
            ));
        }
        if let Some((mpk, epoch, anchor_comms)) = verifier_cfg {
            let expected_com = anchor_comms
                .get(&expected_id)
                .ok_or_else(|| format!("missing vetKD anchor commitment for replica #{expected_id}"))?;
            let Some(ref opening) = s.anchor_opening else {
                return Err(format!("replica #{expected_id} omitted anchor slot opening"));
            };
            opening
                .verify_against_commitment(*epoch, expected_id, expected_com, slot_id)
                .map_err(|e| format!("replica #{expected_id} failed anchor opening check: {e}"))?;

            // Public algebraic check `G * \Delta + \tilde{v}_{off} == u_{id} mod Q_MP12`:
            let delta_vec = unpack_poly_vec_mp12_30(delta_z_packed, VETKD_M1_MP12)?;
            let v_tilde_vec = unpack_poly_vec_mp12_30(&opening.v_off_packed, VETKD_K_MP12)?;
            let u_id =
                hash_identity_to_syndrome_mp12(&mpk.mpk_digest, enforced_scope, enforced_identity);
            for row in 0..VETKD_K_MP12 {
                for m in 0..MP12_N {
                    let mut acc = v_tilde_vec[row].0[m];
                    for d in 0..VETKD_GADGET_DIGITS {
                        acc = crate::pq_vetkd::add_mp12(
                            acc,
                            crate::pq_vetkd::mul_fast_mp12(
                                1u32 << (6 * d),
                                delta_vec[row * VETKD_GADGET_DIGITS + d].0[m],
                            ),
                        );
                    }
                    if acc != u_id[row].0[m] {
                        return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
                    }
                }
            }

            if require_dispute_stark || !s.stark_proof.is_empty() {
                verify_replica_vetkd_share_proof_with_delta(
                    mpk,
                    *epoch,
                    expected_com,
                    sorted_signer_set,
                    session_id,
                    slot_id,
                    enforced_scope,
                    enforced_identity,
                    tpk,
                    delta_z_packed,
                    s,
                )
                .map_err(|e| format!("replica #{expected_id} failed VetKdExtractShareAir proof: {e}"))?;
            }
        } else if s.anchor_opening.is_none()
            || (require_dispute_stark && s.stark_proof.is_empty())
        {
            return Err(format!(
                "replica #{expected_id} omitted mandatory vetKD anchor opening or dispute proof"
            ));
        }
        Ok(())
    }

    /// [`Self::request_vetkd_aggregated_share`] over a live quorum of `threshold` replicas:
    /// suspected replicas are skipped, and when a replica turns out to be unreachable the
    /// derivation is retried with other replicas under a fresh session id (see
    /// [`VETKD_RETRY_SHIFT`]). Every attempt that reaches a replica counts towards that replica's
    /// per-key derivation cap.
    pub fn derive_vetkd_with_live_quorum(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: &PqVetKdCiphertext,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        self.derive_vetkd_with_live_quorum_optional_ct(
            session_id,
            enforced_scope,
            enforced_identity,
            threshold,
            Some(ciphertext),
            tpk,
        )
    }

    pub fn derive_vetkd_with_live_quorum_optional_ct(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        self.derive_vetkd_with_live_quorum_optional_ct_verified(
            session_id,
            enforced_scope,
            enforced_identity,
            threshold,
            ciphertext,
            tpk,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn derive_vetkd_with_live_quorum_optional_ct_verified(
        &self,
        session_id: u64,
        enforced_scope: &str,
        enforced_identity: &str,
        threshold: usize,
        ciphertext: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
        verify_tsk: Option<&PqTransportSecretKey>,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        if session_id & VETKD_RETRY_MASK != 0 {
            return Err(format!("vetKD session id {:#x} overlaps the retry bits", session_id));
        }
        let members: BTreeSet<NodeId> = self.node_addrs.keys().copied().collect();
        if threshold == 0 || members.len() < threshold {
            return Err(format!(
                "vetKD needs {} replicas, the cluster has {}",
                threshold,
                members.len()
            ));
        }
        let attempts = (members.len().saturating_sub(threshold) + 1).min(5) as u64;
        // Per-call exclusion: never re-pick a replica already confirmed unreachable during this
        // call, even if `REPLICA_SUSPECT_TTL` ticks over between slow timeouts.
        let mut call_suspects: BTreeSet<NodeId> = BTreeSet::new();
        let mut last_unreachable = Vec::new();
        let mut tried = 0u64;
        for attempt in 0..attempts {
            let eligible: BTreeSet<NodeId> =
                members.difference(&call_suspects).copied().collect();
            let Some(signers) =
                choose_live_signers(&[], &eligible, &self.suspected_replicas(), threshold)
            else {
                break;
            };
            tried = attempt + 1;
            let slot_id = self.alloc_vetkd_perturb_slot();
            match self.request_vetkd_aggregated_share_at_slot_optional_ct_verified(
                session_id | (attempt << VETKD_RETRY_SHIFT),
                slot_id,
                enforced_scope,
                enforced_identity,
                &signers,
                ciphertext,
                tpk,
                verify_tsk,
            ) {
                Ok(agg) => return Ok(agg),
                Err(failure) => {
                    if let Some(msg) = failure.local {
                        return Err(msg);
                    }
                    last_unreachable = failure.endpoints.into_keys().collect();
                    call_suspects.extend(&last_unreachable);
                }
            }
        }
        Err(format!(
            "VETKD_QUORUM_UNREACHABLE: no live {}-replica quorum after {} attempts (last unreachable: {:?})",
            threshold, tried, last_unreachable
        ))
    }

    pub fn query_cluster_health(&self) -> Vec<NodeHealthInfo> {
        self.node_addrs
            .iter()
            .filter_map(|(_, &addr)| {
                match call_p2p_rpc(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &P2pRpcRequest::GetHealth,
                ) {
                    Ok(P2pRpcResponse::Health(h)) => Some(h),
                    _ => None,
                }
            })
            .collect()
    }

    #[cfg(test)]
    pub fn set_test_replica_share_poison(
        &self,
        node_id: NodeId,
        slot0_delta: Option<i32>,
    ) -> Result<(), String> {
        let addr = *self
            .node_addrs
            .get(&node_id)
            .ok_or_else(|| format!("unknown node_id {node_id}"))?;
        match call_p2p_rpc(
            addr,
            &self.coordinator_sk_bytes,
            self.alloc_nonce(),
            &P2pRpcRequest::SetTestSharePoisonDelta { slot0_delta },
        )? {
            P2pRpcResponse::Ack => Ok(()),
            P2pRpcResponse::Error(e) => Err(e),
            _ => Err("unexpected response to SetTestSharePoisonDelta".into()),
        }
    }

    /// Queries `GetPeerMpcEndpoint` across `candidate_ids` in parallel, authenticating every
    /// endpoint's `ML-DSA-65` key against `self.node_auth_pks` and validating its `ML-KEM-768`
    /// encapsulation key. Returns `(live_endpoints, unreachable_ids)`.
    pub fn discover_live_peer_mpc_endpoints(
        &self,
        candidate_ids: &[NodeId],
    ) -> Result<(BTreeMap<NodeId, PeerMpcEndpoint>, Vec<NodeId>), String> {
        let outcomes: Vec<(NodeId, RpcOutcome<PeerMpcEndpoint>)> = candidate_ids
            .par_iter()
            .map(|&id| {
                let Some(&addr) = self.node_addrs.get(&id) else {
                    return (id, RpcOutcome::LocalFailure(format!("unknown node_id {id}")));
                };
                let Some(&expected_pk) = self.node_auth_pks.get(&id) else {
                    return (
                        id,
                        RpcOutcome::LocalFailure(format!("missing auth key for {id}")),
                    );
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &P2pRpcRequest::GetPeerMpcEndpoint,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Unreachable
                    }
                    Err(RpcCallError::Protocol(e)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Refused(e)
                    }
                    Ok(P2pRpcResponse::PeerMpcEndpointInfo(ep)) => {
                        if ep.node_id != id
                            || *ep.auth_pk != expected_pk
                            || validate_ml_kem_768_ek(&ep.kem_ek).is_err()
                        {
                            self.note_reachability(id, false);
                            RpcOutcome::BadAuthentication
                        } else {
                            self.note_reachability(id, true);
                            RpcOutcome::Answered(ep)
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) => {
                        self.note_reachability(id, false);
                        RpcOutcome::Refused(e)
                    }
                    Ok(_) => {
                        self.note_reachability(id, false);
                        RpcOutcome::InvalidResponse
                    }
                };
                (id, outcome)
            })
            .collect();

        let mut live = BTreeMap::new();
        let mut unreachable = Vec::new();
        let mut local_err = None;
        for (id, out) in outcomes {
            match out {
                RpcOutcome::Answered(ep) => {
                    live.insert(id, ep);
                }
                RpcOutcome::LocalFailure(e) => {
                    if local_err.is_none() {
                        local_err = Some(e);
                    }
                }
                _ => unreachable.push(id),
            }
        }
        if let Some(e) = local_err {
            return Err(e);
        }
        Ok((live, unreachable))
    }

    /// Runs a dealerless 16-slot peer-to-peer pre-signature ceremony across reachable replicas in
    /// `primary_ids` (falling back to `deferred_ids` if `primary_ids` yields `< threshold` live
    /// replicas). The coordinator NEVER generates, holds, or observes `y`, `y_share`, or `w_0` (`T01`, `T05`).
    pub fn provision_dealerless_presig_bundle(
        &self,
        bundle_id: u64,
        primary_ids: &[NodeId],
        deferred_ids: &[NodeId],
        threshold: usize,
    ) -> Result<(PreSignatureBundlePublic, BTreeSet<NodeId>, Vec<NodeId>), String> {
        let (mut live_eps, mut unreachable) = self.discover_live_peer_mpc_endpoints(primary_ids)?;
        if live_eps.len() < threshold && !deferred_ids.is_empty() {
            let (extra_eps, unreach2) = self.discover_live_peer_mpc_endpoints(deferred_ids)?;
            live_eps.extend(extra_eps);
            unreachable.extend(unreach2);
        }
        if live_eps.len() < threshold {
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: bundle {} reached only {}/{} replicas (signing needs {})",
                bundle_id,
                live_eps.len(),
                self.node_addrs.len(),
                threshold
            ));
        }

        let participants: Vec<NodeId> = live_eps.keys().copied().collect();
        // IMPORTANT: Every participant in a synchronous peer-to-peer MPC ceremony MUST run on its
        // own dedicated OS thread (`std::thread::scope`), NEVER on Rayon's bounded CPU thread pool
        // (`par_iter` deadlocks whenever `participants.len() > rayon::current_num_threads()`, such
        // as 13-node ICA / 16-node Root CA on <=12-core hosts or under `RAYON_NUM_THREADS=1`).
        let outcomes: Vec<(NodeId, RpcOutcome<WirePublicBundle>)> = thread::scope(|s| {
            let handles: Vec<_> = participants
                .iter()
                .map(|&id| {
                    let addr = self.node_addrs[&id];
                    let parts = participants.clone();
                    let eps = live_eps.clone();
                    s.spawn(move || {
                        let req = P2pRpcRequest::ParticipateDealerlessPresig {
                            bundle_id,
                            participants: parts,
                            peer_endpoints: eps,
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => {
                                self.note_reachability(id, false);
                                RpcOutcome::Unreachable
                            }
                            Err(RpcCallError::Protocol(e)) => RpcOutcome::Refused(e),
                            Ok(P2pRpcResponse::PresigBundlePublicReady(w)) => {
                                self.note_reachability(id, true);
                                RpcOutcome::Answered(w)
                            }
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (id, outcome)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("dealerless presig RPC worker thread"))
                .collect()
        });

        let mut agreed_wire: Option<WirePublicBundle> = None;
        let mut holders = BTreeSet::new();
        let mut refused_errors: Vec<(NodeId, String)> = Vec::new();
        for (id, out) in outcomes {
            match out {
                RpcOutcome::Answered(w) => {
                    if let Some(ref first) = agreed_wire {
                        if first != &w {
                            return Err(format!(
                                "PRESIG_PROVISIONING_MISMATCH: replica #{id} reported divergent w1/commitments for bundle {bundle_id}"
                            ));
                        }
                    } else {
                        agreed_wire = Some(w);
                    }
                    holders.insert(id);
                }
                RpcOutcome::LocalFailure(e) => return Err(e),
                RpcOutcome::Unreachable => {
                    unreachable.push(id);
                }
                RpcOutcome::Refused(e) => {
                    refused_errors.push((id, e));
                }
                _ => {
                    unreachable.push(id);
                }
            }
        }
        if !refused_errors.is_empty() {
            let (id, e) = refused_errors
                .iter()
                .find(|(_, msg)| {
                    !msg.contains("Connection reset by peer")
                        && !msg.contains("Broken pipe")
                        && !msg.contains("unexpected end of file")
                })
                .unwrap_or(&refused_errors[0]);
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: replica #{id} refused bundle {bundle_id}: {e}"
            ));
        }
        if holders.len() < threshold {
            return Err(format!(
                "PRESIG_PROVISIONING_FAILED: bundle {} completed on only {}/{} replicas (signing needs {})",
                bundle_id,
                holders.len(),
                self.node_addrs.len(),
                threshold
            ));
        }
        let pub_bundle = agreed_wire
            .ok_or("PRESIG_PROVISIONING_FAILED: no public bundle returned")?
            .try_into_native()?;
        Ok((pub_bundle, holders, unreachable))
    }

    /// Executes a zero-rejected-`z`-leakage online signing round across `signer_set` (`T02`, `T07`):
    /// 1. Preflights `PrepareOnlineSignSession` across `signer_set` so unreachable or `MissingBundle`
    ///    replicas are classified in `< 1 ms` without hanging peer sockets or leaking shares.
    /// 2. Dispatches `ParticipatePrivateOnlineSign`: replicas evaluate all norm/hint/envelope
    ///    predicates peer-to-peer inside bit-sliced MPC + `GF(2^128)` SPDZ MAC.
    ///    - Rejected slots transmit **0 `z` bytes** to the coordinator.
    ///    - Poisoned slots (`!env_ok`) return `COSE_Sign1` shares + pairwise mask openings +
    ///      Plonky3 `SignDisputeAir` ZK proofs, deterministically attributing `culprits`.
    ///    - Winning slot returns ONLY the single permitted slot's `COSE_Sign1` `masked_z` share +
    ///      `threshold` `WireSlotAcceptPermit`s, verified here and gated by `release_gate_accepts`.
    pub fn sign_threshold_tbs_private_mpc(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<PrivateOnlineSignClusterOutcome, ReplicaRoundError> {
        self.sign_threshold_tbs_private_mpc_with_ctx(
            transcript,
            pub_bundle,
            signer_set,
            tbs_der,
            b"",
        )
    }

    pub fn sign_threshold_tbs_private_mpc_with_ctx(
        &self,
        transcript: &PqKeyTranscript,
        pub_bundle: &PreSignatureBundlePublic,
        signer_set: &[NodeId],
        tbs_der: &[u8],
        ctx: &[u8],
    ) -> Result<PrivateOnlineSignClusterOutcome, ReplicaRoundError> {
        if ctx.len() > 255 {
            return Err(ReplicaRoundError::fatal(
                "FIPS 204 context exceeds 255 bytes".into(),
            ));
        }
        let targets = self.round_targets(signer_set)?;
        let prep_outcomes: Vec<(NodeId, RpcOutcome<PeerMpcEndpoint>)> = targets
            .par_iter()
            .map(|&(expected_id, addr)| {
                let req = P2pRpcRequest::PrepareOnlineSignSession {
                    bundle_id: pub_bundle.bundle_id,
                    bundle_width: pub_bundle.bundle_width,
                };
                let outcome = match call_p2p_rpc_classified(
                    addr,
                    &self.coordinator_sk_bytes,
                    self.alloc_nonce(),
                    &req,
                ) {
                    Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                    Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                    Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                    Ok(P2pRpcResponse::OnlineSignPrepared(ep)) => {
                        let pk_ok = self
                            .node_auth_pks
                            .get(&expected_id)
                            .is_some_and(|pk| *ep.auth_pk == *pk);
                        if ep.node_id == expected_id
                            && pk_ok
                            && validate_ml_kem_768_ek(&ep.kem_ek).is_ok()
                        {
                            RpcOutcome::Answered(ep)
                        } else {
                            RpcOutcome::BadAuthentication
                        }
                    }
                    Ok(P2pRpcResponse::Error(e)) if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) => {
                        RpcOutcome::MissingBundle
                    }
                    Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                    Ok(_) => RpcOutcome::InvalidResponse,
                };
                (expected_id, outcome)
            })
            .collect();
        let prep_eps = self.settle_round(prep_outcomes)?;
        let peer_endpoints: BTreeMap<NodeId, PeerMpcEndpoint> =
            prep_eps.into_iter().map(|ep| (ep.node_id, ep)).collect();

        let wire_pub = WirePublicBundle::from(pub_bundle);
        enum RawNodeSignReply {
            Winner {
                winning_slot: usize,
                rejected_slots_zeroized: usize,
                share: WireSigShareBundle,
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

        let sign_outcomes: Vec<(NodeId, RpcOutcome<RawNodeSignReply>)> = thread::scope(|s| {
            let handles: Vec<_> = targets
                .into_iter()
                .map(|(expected_id, addr)| {
                    let wp = wire_pub.clone();
                    let sset = signer_set.to_vec();
                    let tbs_b = ByteBuf::from(tbs_der.to_vec());
                    let eps = peer_endpoints.clone();
                    let ctx_b = ByteBuf::from(ctx.to_vec());
                    s.spawn(move || {
                        let req = P2pRpcRequest::ParticipatePrivateOnlineSign {
                            pub_bundle: wp,
                            signer_set: sset,
                            tbs_der: tbs_b,
                            peer_endpoints: eps,
                            ctx: ctx_b,
                        };
                        let outcome = match call_p2p_rpc_classified(
                            addr,
                            &self.coordinator_sk_bytes,
                            self.alloc_nonce(),
                            &req,
                        ) {
                            Err(RpcCallError::Local(e)) => RpcOutcome::LocalFailure(e),
                            Err(RpcCallError::Transport(_)) => RpcOutcome::Unreachable,
                            Err(RpcCallError::Protocol(_)) => RpcOutcome::InvalidResponse,
                            Ok(P2pRpcResponse::PrivateSignWinner {
                                winning_slot,
                                rejected_slots_zeroized,
                                share,
                                permits,
                            }) => RpcOutcome::Answered(RawNodeSignReply::Winner {
                                winning_slot,
                                rejected_slots_zeroized,
                                share,
                                permits,
                            }),
                            Ok(P2pRpcResponse::PrivateSignAllRejected { evaluated_slots }) => {
                                RpcOutcome::Answered(RawNodeSignReply::AllRejected {
                                    evaluated_slots,
                                })
                            }
                            Ok(P2pRpcResponse::PrivateSignDispute {
                                disputed_slot,
                                packet,
                            }) => RpcOutcome::Answered(RawNodeSignReply::Dispute {
                                disputed_slot,
                                packet,
                            }),
                            Ok(P2pRpcResponse::Error(e))
                                if e.starts_with(MISSING_BUNDLE_ERR_PREFIX) =>
                            {
                                RpcOutcome::MissingBundle
                            }
                            Ok(P2pRpcResponse::Error(e)) => RpcOutcome::Refused(e),
                            Ok(_) => RpcOutcome::InvalidResponse,
                        };
                        (expected_id, outcome)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("private online sign RPC worker thread"))
                .collect()
        });

        let replies = self.settle_round(sign_outcomes)?;
        if replies
            .iter()
            .any(|r| matches!(r, RawNodeSignReply::Dispute { .. }))
        {
            let mut disputed_slot = 0usize;
            let mut packets = BTreeMap::new();
            let mut non_dispute_senders = Vec::new();
            for (&expected_id, r) in signer_set.iter().zip(replies.into_iter()) {
                if let RawNodeSignReply::Dispute {
                    disputed_slot: ds,
                    packet,
                } = r
                {
                    disputed_slot = ds;
                    packets.insert(packet.node_id, packet);
                } else {
                    non_dispute_senders.push(expected_id);
                }
            }
            let attribution = crate::bitsliced_mpc::identify_dispute_attribution(
                transcript,
                pub_bundle,
                signer_set,
                disputed_slot,
                tbs_der,
                ctx,
                &self.node_auth_pks,
                &packets,
            );
            let mut temporary_suspects = attribution.unverified_participants;
            for id in non_dispute_senders {
                if !temporary_suspects.contains(&id)
                    && !attribution.confirmed_culprits.contains(&id)
                {
                    temporary_suspects.push(id);
                }
            }
            if !temporary_suspects.is_empty() {
                self.mark_temporarily_suspected(&temporary_suspects);
            }
            return Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits: attribution.confirmed_culprits,
            });
        }

        if replies
            .iter()
            .all(|r| matches!(r, RawNodeSignReply::AllRejected { .. }))
        {
            let evaluated_slots = replies
                .iter()
                .find_map(|r| match r {
                    RawNodeSignReply::AllRejected { evaluated_slots } => Some(*evaluated_slots),
                    _ => None,
                })
                .unwrap_or(pub_bundle.bundle_width);
            return Ok(PrivateOnlineSignClusterOutcome::AllSlotsRejected { evaluated_slots });
        }

        let session_id = compute_peer_online_session_id(
            transcript,
            pub_bundle.bundle_id,
            signer_set,
            tbs_der,
            ctx,
        );
        let mut agreed_slot: Option<usize> = None;
        let mut rejected_zeroized = 0usize;
        let mut winner_shares = Vec::with_capacity(signer_set.len());

        for (&expected_id, reply) in signer_set.iter().zip(replies.into_iter()) {
            let RawNodeSignReply::Winner {
                winning_slot,
                rejected_slots_zeroized: rej_cnt,
                share,
                permits,
            } = reply
            else {
                return Err(ReplicaRoundError::fatal(
                    "inconsistent replica online sign outcomes across quorum".into(),
                ));
            };
            if let Some(s0) = agreed_slot {
                if s0 != winning_slot {
                    return Err(ReplicaRoundError::fatal(
                        "divergent winning_slot across online sign quorum".into(),
                    ));
                }
            } else {
                agreed_slot = Some(winning_slot);
                rejected_zeroized = rej_cnt;
            }
            if winning_slot >= pub_bundle.bundle_width || permits.len() != signer_set.len() {
                return Err(ReplicaRoundError::fatal(
                    "invalid winning_slot or quorum permit count".into(),
                ));
            }
            let expected_echo = permits[0].echo_digest;
            for (&pid, permit) in signer_set.iter().zip(permits.iter()) {
                let Some(pk_b) = self.node_auth_pks.get(&pid) else {
                    return Err(ReplicaRoundError::fatal(format!("missing PK for {pid}")));
                };
                if permit.signer_id != pid
                    || permit.bundle_id != pub_bundle.bundle_id
                    || permit.slot_idx != winning_slot as u32
                    || permit.echo_digest != expected_echo
                    || !permit.verify(&session_id, pk_b)
                {
                    return Err(ReplicaRoundError::fatal(format!(
                        "invalid WireSlotAcceptPermit from replica #{pid}"
                    )));
                }
            }
            let expected_w1_dig = slot_w1_digest(&pub_bundle.slots_w1_encoded[winning_slot]);
            if share.masked_z_shares.len() != 1
                || share.slots_w1_digest.len() != 1
                || *share.slots_w1_digest[0] != expected_w1_dig
            {
                return Err(ReplicaRoundError::fatal(format!(
                    "replica #{expected_id} winning share w1 digest mismatch"
                )));
            }
            let pk_bytes = &self.node_auth_pks[&expected_id];
            let mut native = share
                .verify_and_into_native(
                    expected_id,
                    pub_bundle.bundle_id,
                    signer_set,
                    tbs_der,
                    pk_bytes,
                )
                .map_err(ReplicaRoundError::fatal)?;
            winner_shares.push(SingleSlotSigShare {
                node_id: expected_id,
                bundle_id: pub_bundle.bundle_id,
                slot_idx: winning_slot,
                masked_z: native.masked_z_shares.pop().unwrap(),
            });
        }

        let win_slot = agreed_slot.unwrap();
        match evaluate_single_slot_shares(
            transcript,
            pub_bundle,
            signer_set,
            win_slot,
            &winner_shares,
            None,
            None,
            None,
            tbs_der,
            ctx,
        ) {
            Ok(Some(done)) => Ok(PrivateOnlineSignClusterOutcome::Signed {
                signature: done.signature,
                winning_slot: done.winning_slot,
                rejected_slots_zeroized: rejected_zeroized,
            }),
            Ok(None) => Err(ReplicaRoundError::fatal(
                "SECURITY_ABORT: quorum-permitted winning slot failed coordinator FIPS 204 check"
                    .into(),
            )),
            Err(ThresholdSignError::MaliciousShareDetected {
                disputed_slot,
                culprits,
            }) => Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits,
            }),
            Err(e) => Err(ReplicaRoundError::fatal(format!(
                "coordinator FIPS 204 release gate rejected winning slot: {e:?}"
            ))),
        }
    }
}

/// Outcome of one zero-rejected-`z` peer-MPC signing round over [`NetworkedP2pCluster`].
#[derive(Clone, Debug)]
pub enum PrivateOnlineSignClusterOutcome {
    Signed {
        signature: [u8; SIG_BYTES],
        winning_slot: usize,
        rejected_slots_zeroized: usize,
    },
    AllSlotsRejected {
        evaluated_slots: usize,
    },
    MaliciousShareDetected {
        disputed_slot: usize,
        culprits: Vec<NodeId>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_signer_selection_prefers_the_quorum_and_skips_suspects() {
        let all: BTreeSet<NodeId> = (1..=13).collect();
        let none = BTreeSet::new();
        let preferred: Vec<NodeId> = (1..=9).collect();
        // Everyone reachable: the preferred quorum is used as is.
        assert_eq!(choose_live_signers(&preferred, &all, &none, 9), Some(preferred.clone()));
        // A suspected member is replaced by the lowest reachable non-member.
        let s3: BTreeSet<NodeId> = [3].into();
        assert_eq!(
            choose_live_signers(&preferred, &all, &s3, 9),
            Some(vec![1, 2, 4, 5, 6, 7, 8, 9, 10])
        );
        // Only replicas holding the bundle are eligible.
        let holders: BTreeSet<NodeId> = all.iter().copied().filter(|&id| id != 2).collect();
        assert_eq!(
            choose_live_signers(&preferred, &holders, &s3, 9),
            Some(vec![1, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        // Suspects are used only when too few others remain.
        let s4: BTreeSet<NodeId> = [1, 2, 3, 4].into();
        assert_eq!(choose_live_signers(&preferred, &all, &s4, 9), Some((5..=13).collect()));
        let s5: BTreeSet<NodeId> = [1, 2, 3, 4, 5].into();
        assert_eq!(
            choose_live_signers(&preferred, &all, &s5, 9),
            Some(vec![1, 6, 7, 8, 9, 10, 11, 12, 13])
        );
        // Fewer holders than the threshold: no quorum.
        let few: BTreeSet<NodeId> = (1..=8).collect();
        assert_eq!(choose_live_signers(&preferred, &few, &none, 9), None);
        assert_eq!(choose_live_signers(&[], &all, &none, 0), None);
        // Unknown preferred ids never sneak in, and the result is sorted.
        assert_eq!(choose_live_signers(&[13, 999, 12], &all, &none, 3), Some(vec![1, 12, 13]));
    }

    #[test]
    fn mixed_round_retains_all_endpoint_faults_and_fails_closed_locally() {
        let c = NetworkedP2pCluster::new(BTreeMap::new(), BTreeMap::new(), [0; ml_dsa_65::SK_LEN]);
        let err = c
            .settle_round(vec![
                (4, RpcOutcome::Refused("secret remote data".into())),
                (5, RpcOutcome::BadAuthentication),
                (2, RpcOutcome::Unreachable),
                (3, RpcOutcome::MissingBundle),
                (1, RpcOutcome::LocalFailure("local".into())),
                (6, RpcOutcome::Answered(())),
            ])
            .unwrap_err();
        assert_eq!(err.local.as_deref(), Some("local"));
        assert_eq!(
            err.endpoints,
            [
                (2, ReplicaFailure::Unreachable),
                (3, ReplicaFailure::MissingBundle),
                (4, ReplicaFailure::Refused),
                (5, ReplicaFailure::BadAuthentication)
            ]
            .into()
        );
        assert_eq!(c.suspected_replicas(), [2, 4, 5].into());
        assert!(!format!("{err:?}").contains("secret"));
    }

    #[test]
    fn remote_refusal_detail_keeps_only_the_error_code() {
        assert_eq!(
            remote_error_code("VETKD_PERTURB_SLOT_ALREADY_CONSUMED: slot_id=7 secret"),
            Some("VETKD_PERTURB_SLOT_ALREADY_CONSUMED")
        );
        assert_eq!(remote_error_code("secret remote data"), None);
        assert_eq!(remote_error_code("OK"), None);
        assert_eq!(remote_error_code(""), None);
        let c = NetworkedP2pCluster::new(BTreeMap::new(), BTreeMap::new(), [0; ml_dsa_65::SK_LEN]);
        let err = c
            .settle_round::<()>(vec![(4, RpcOutcome::Refused("BUNDLE_SPENT: secret".into()))])
            .unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("replica #4: BUNDLE_SPENT"));
    }

    #[test]
    fn local_rpc_failure_is_rejected_without_suspecting_replicas() {
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        let dummy_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        addrs.insert(1, dummy_addr);
        pks.insert(1, [0u8; PK_BYTES]);
        // All-0xFF secret key bytes fail FIPS 204 `BitUnpack` locally before any socket is opened.
        let bad_sk = [0xffu8; ml_dsa_65::SK_LEN];
        let cluster = NetworkedP2pCluster::new(addrs, pks, bad_sk);
        let pub_b = PreSignatureBundlePublic {
            bundle_id: 1,
            bundle_width: 1,
            slots_w1_encoded: vec![[0u8; W1_BYTES]],
            slots_w1_polys: Vec::new(),
            nonce_poseidon_commitments: Vec::new(),
        };
        match cluster.request_threshold_shares(&pub_b, &[1], b"tbs") {
            Err(ReplicaRoundError {
                local: Some(msg), ..
            }) => {
                assert!(
                    msg.contains("COSE_Sign1") || msg.contains("coordinator"),
                    "{msg}"
                );
            }
            Err(other) => panic!("expected local failure to return Rejected, got {other:?}"),
            Ok(_) => panic!("expected local failure to return Rejected, got Ok"),
        }
        assert!(
            cluster.suspected_replicas().is_empty(),
            "local failures must not mark replicas suspected"
        );
        // Empty allowed_attestors map returns zero attestations without touching the network.
        let empty = BTreeMap::new();
        assert!(cluster
            .broadcast_verify_http01_for(&empty, "ord", "example.com", "127.0.0.1:9", "tok", "ka", true)
            .is_empty());
        assert!(cluster
            .broadcast_verify_dns01_for(&empty, "ord", "example.com", "127.0.0.1:9", "digest")
            .is_empty());
    }

    #[test]
    fn wire_sig_share_and_slot_mask_require_valid_replica_cose_sign1() {
        let (pk1, sk1) = ml_dsa_65::KG::keygen_from_seed(&[0x11u8; 32]);
        let (pk2, _sk2) = ml_dsa_65::KG::keygen_from_seed(&[0x22u8; 32]);
        let pk1_bytes = pk1.into_bytes();
        let sk1_bytes = sk1.into_bytes();
        let pk2_bytes = pk2.into_bytes();

        let set = [1u32, 2, 3];
        let tbs = b"TBSCertificate|cose-bound";
        let share = ThresholdSigShareBundle {
            node_id: 1,
            bundle_id: 42,
            masked_z_shares: vec![[Poly::ZERO; L]],
        };
        let mut nonce_map = BTreeMap::new();
        nonce_map.insert(1, ByteArray::new([0xC3u8; 32]));
        let manifest0 = slot_nonce_manifest_digest(42, 0, &[0x5Au8; W1_BYTES], &nonce_map);
        let signed = WireSigShareBundle::from_signed(
            &share,
            &set,
            tbs,
            &[[0x5Au8; W1_BYTES]],
            &[[0xC3u8; 32]],
            &[manifest0],
            &sk1_bytes,
        )
        .unwrap();
        assert_eq!(*signed.slots_w1_digest[0], slot_w1_digest(&[0x5Au8; W1_BYTES]));
        assert_eq!(*signed.slots_nonce_commitment[0], [0xC3u8; 32]);
        assert_eq!(*signed.slots_nonce_manifest_digest[0], manifest0);
        // Order-independent signer_set verifies cleanly.
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &[3, 1, 2], tbs, &pk1_bytes)
            .is_ok());
        // The signed w1 / nonce-commitment / manifest bindings cannot be swapped after signing.
        let mut rebound = signed.clone();
        rebound.slots_w1_digest[0] = ByteArray::new(slot_w1_digest(&[0x5Bu8; W1_BYTES]));
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut rebound = signed.clone();
        rebound.slots_nonce_commitment[0] = ByteArray::new([0xC4u8; 32]);
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut rebound = signed.clone();
        rebound.slots_nonce_manifest_digest[0] = ByteArray::new([0xEEu8; 32]);
        assert!(rebound
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        // Wrong key, wrong tbs, wrong signer_set, tampered coeff, or missing sig are rejected.
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &set, tbs, &pk2_bytes)
            .is_err());
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &set, b"other-tbs", &pk1_bytes)
            .is_err());
        assert!(signed
            .clone()
            .verify_and_into_native(1, 42, &[1, 2, 4], tbs, &pk1_bytes)
            .is_err());
        let mut tampered = signed.clone();
        tampered.masked_z_shares[0][0].0[5] = 7;
        assert!(tampered
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());
        let mut unsigned = signed;
        unsigned.replica_cose_sign1 = ByteBuf::new();
        assert!(unsigned
            .verify_and_into_native(1, 42, &set, tbs, &pk1_bytes)
            .is_err());

        // Same strict COSE_Sign1 verification on WireSlotMaskOpening.
        let opening = SlotMaskOpening {
            node_id: 1,
            bundle_id: 42,
            slot_idx: 3,
            mask_z: [Poly::ZERO; L],
        };
        let signed_mask = WireSlotMaskOpening::from_signed(&opening, &set, &sk1_bytes).unwrap();
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &[2, 3, 1], &pk1_bytes)
            .is_ok());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 4, &set, &pk1_bytes)
            .is_err());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &[1, 2, 5], &pk1_bytes)
            .is_err());
        assert!(signed_mask
            .clone()
            .verify_and_into_native(1, 42, 3, &set, &pk2_bytes)
            .is_err());
        let mut bad_mask = signed_mask;
        bad_mask.mask_z[0].0[0] = 1;
        assert!(bad_mask
            .verify_and_into_native(1, 42, 3, &set, &pk1_bytes)
            .is_err());
    }

    #[test]
    fn wal_recovery_fails_closed_on_truncation_corruption_and_permissions_and_enforces_single_use_slots() {
        use crate::dkg::run_distributed_keygen;
        use crate::pq_vetkd::{generate_transport_keypair, run_pq_vetkd_dkg_with_ids};
        use crate::shamir::setup_pairwise_prf_network_for_ids;
        use rand::SeedableRng;

        let dir = std::env::temp_dir().join(format!(
            "qtn-wal-t10-v01-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("replica-1.wal");

        // 1. Non-existent WAL -> clean first-boot initialization (`Ok(empty)`).
        let (b, vs, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert!(b.is_empty() && vs.is_empty() && slots.is_empty());

        // 2. Valid tombstones round-trip with parent-dir fsync on first creation (`T10`).
        append_wal_tombstone(&wal_path, "B:11:S:0").unwrap();
        append_wal_tombstone(&wal_path, "VS:1:0").unwrap();
        append_wal_tombstone(&wal_path, "V:99").unwrap();
        let (b, vs, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert!(b.contains(&11));
        assert!(vs.contains(&99));
        assert!(slots.contains(&(1, 0)));

        // 3. Truncated trailing record (no `\n`) MUST fail closed (`T10`).
        let bad_trunc = dir.join("trunc.wal");
        std::fs::write(&bad_trunc, b"B:1\nVS:1:2").unwrap();
        assert!(load_wal_tombstones(&bad_trunc)
            .unwrap_err()
            .contains("WAL_TRUNCATED_RECORD"));

        // 4. Malformed line MUST fail closed instead of being skipped (`T10`).
        let bad_line = dir.join("corrupt.wal");
        std::fs::write(&bad_line, b"B:1\nCORRUPT_GARBAGE\nV:2\n").unwrap();
        assert!(load_wal_tombstones(&bad_line)
            .unwrap_err()
            .contains("WAL_CORRUPT_RECORD"));

        let mut rng = ChaCha20Rng::seed_from_u64(0x710_0106);
        let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x33; 32]);
        let coord_pk_bytes = coord_pk.into_bytes();
        let coord_sk_bytes = coord_sk.into_bytes();
        let (tr, mut reps) = run_distributed_keygen("wal-t10", 2, 3, &mut rng);
        let rep1 = reps.remove(&1).unwrap();

        // Replica refuses to spawn when WAL is corrupt or unreadable (`T10`):
        assert!(try_spawn_replica_tcp_daemon_on(
            "127.0.0.1:0",
            tr.clone(),
            rep1.clone(),
            None,
            coord_pk_bytes,
            Some(bad_line.clone()),
        )
        .is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.join("no-perm.wal");
            std::fs::write(&unreadable, b"B:1\n").unwrap();
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Skip permission assertion only if running as root (uid 0 bypasses mode 0000).
            if std::fs::File::open(&unreadable).is_err() {
                assert!(load_wal_tombstones(&unreadable)
                    .unwrap_err()
                    .contains("WAL_RECOVERY_FAILED"));
            }
            let _ = std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600));
        }

        // 5. Physical perturbation slot single-use across retries & exhaustion (`V01` + `V06`):
        //    Pool has ONLY 2 slots (`0` and `1`). After 2 derivations, the 3rd MUST fail closed
        //    with `VETKD_PERTURBATION_POOL_EXHAUSTED` instead of wrapping modulo 2!
        let ids = [1u32, 2, 3];
        let prf = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
        let (mpk, mut vet_reps) = run_pq_vetkd_dkg_with_ids(1, 2, &ids, 2, &prf, &mut rng).unwrap();
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        let mut anchors = BTreeMap::new();
        let (tr2, mut dsa_reps) = run_distributed_keygen("wal-v01", 2, 3, &mut rng);
        for &id in &ids {
            let vs = vet_reps.remove(&id).unwrap();
            anchors.insert(id, vs.public_anchor.anchor_commitment(1, id).unwrap());
            let wp = dir.join(format!("vet-rep-{id}.wal"));
            let (sock, apk) = try_spawn_replica_tcp_daemon_on(
                "127.0.0.1:0",
                tr2.clone(),
                dsa_reps.remove(&id).unwrap(),
                Some(vs),
                coord_pk_bytes,
                Some(wp),
            )
            .unwrap();
            addrs.insert(id, sock);
            pks.insert(id, apk);
        }
        let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
        cluster.configure_vetkd_verifier(mpk.clone(), 1, anchors, 0);
        let (tpk, _tsk) = generate_transport_keypair(&mut rng);
        assert!(cluster
            .derive_vetkd_with_live_quorum_optional_ct(1, "chain:qtn|s", "id1", 2, None, &tpk)
            .is_ok());
        assert!(cluster
            .derive_vetkd_with_live_quorum_optional_ct(2, "chain:qtn|s", "id2", 2, None, &tpk)
            .is_ok());
        // 3rd call (slot_id = 2 >= pool_slots = 2) MUST fail closed with zero modulo wrap-around!
        let exhausted = cluster
            .derive_vetkd_with_live_quorum_optional_ct(3, "chain:qtn|s", "id3", 2, None, &tpk)
            .unwrap_err();
        assert!(
            exhausted.contains("VETKD_QUORUM_UNREACHABLE")
                || exhausted.contains("VETKD_PERTURBATION_POOL_EXHAUSTED"),
            "expected exhaustion refusal, got: {exhausted}"
        );
        // Verify WAL recorded distinct physical slots `VS:1:0` and `VS:1:1`:
        let (_, _, slots_rep1) = load_wal_tombstones(&dir.join("vet-rep-1.wal")).unwrap();
        assert_eq!(
            slots_rep1,
            BTreeSet::from([(1, 0), (1, 1)]),
            "each physical perturbation slot must be reserved and used at most once"
        );

        // 6. Pre-settlement STARK verification (`V06`): a Byzantine replica (#1) returning a
        //    VALIDLY `ML-DSA-65`-signed `ReplicaEncryptedVetKdShare` with an invalid share/proof
        //    is caught before aggregation, attributed in `take_faulty_vetkd_shares()`, excluded,
        //    and retried on a fresh physical `slot_id` across honest replicas `{2, 3}`!
        let (mpk_b, mut vet_reps_b) =
            run_pq_vetkd_dkg_with_ids(1, 2, &ids, 4, &prf, &mut rng).unwrap();
        let (tr_b, mut dsa_reps_b) = run_distributed_keygen("wal-v06", 2, 3, &mut rng);
        let mut addrs_b = BTreeMap::new();
        let mut pks_b = BTreeMap::new();
        let mut anchors_b = BTreeMap::new();
        for &id in &[2u32, 3u32] {
            let vs = vet_reps_b.remove(&id).unwrap();
            anchors_b.insert(id, vs.public_anchor.anchor_commitment(1, id).unwrap());
            let (sock, apk) = try_spawn_replica_tcp_daemon_on(
                "127.0.0.1:0",
                tr_b.clone(),
                dsa_reps_b.remove(&id).unwrap(),
                Some(vs),
                coord_pk_bytes,
                None,
            )
            .unwrap();
            addrs_b.insert(id, sock);
            pks_b.insert(id, apk);
        }
        // Spawn Byzantine replica #1 with a real ML-DSA-65 signature over garbage share bytes:
        let vs1 = vet_reps_b.remove(&1).unwrap();
        anchors_b.insert(1, vs1.public_anchor.anchor_commitment(1, 1).unwrap());
        let (byz_pk, byz_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x99; 32]);
        let byz_pk_bytes = byz_pk.into_bytes();
        let byz_sk_bytes = byz_sk.into_bytes();
        let byz_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let byz_addr = byz_listener.local_addr().unwrap();
        addrs_b.insert(1, byz_addr);
        pks_b.insert(1, byz_pk_bytes);
        // Authenticate SampleG with the same roster as the honest replicas. Only the
        // subsequent encrypted share's proof should fail verification.
        let peer_pks = pks_b.clone();
        thread::spawn(move || {
            let mut st_opt: Option<InteractiveObliviousSampleG> = None;
            loop {
                let Some(Ok(mut stream)) = byz_listener.incoming().next() else {
                    break;
                };
                let env: AuthenticatedP2pRpcEnvelope = recv_frame(&mut stream).unwrap();
                let req = env.verify(&coord_pk_bytes).unwrap();
                match req {
                    P2pRpcRequest::VetKdSampleGBegin {
                        session_id,
                        slot_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                    } => {
                        let (st, msg) = InteractiveObliviousSampleG::start(
                            &vs1,
                            &signer_set,
                            session_id,
                            slot_id,
                            &enforced_scope,
                            &enforced_identity,
                            Some(byz_sk_bytes),
                            Some(peer_pks.clone()),
                        )
                        .unwrap();
                        st_opt = Some(st);
                        let _ = send_frame(
                            &mut stream,
                            &P2pRpcResponse::VetKdSampleGRound {
                                mpk_digest: vs1.mpk.mpk_digest,
                                epoch: vs1.epoch,
                                msg,
                            },
                        );
                    }
                    P2pRpcRequest::VetKdSampleGStep { incoming, .. } => {
                        let out = st_opt.as_mut().unwrap().step(incoming).unwrap();
                        match out {
                            ObliviousSampleGStepOut::NextRound(msg) => {
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::VetKdSampleGRound {
                                        mpk_digest: vs1.mpk.mpk_digest,
                                        epoch: vs1.epoch,
                                        msg,
                                    },
                                );
                            }
                            ObliviousSampleGStepOut::Done {
                                delta_z_packed,
                                delta_z_digest,
                                final_transcript_digest,
                            } => {
                                st_opt = None;
                                let _ = send_frame(
                                    &mut stream,
                                    &P2pRpcResponse::VetKdSampleGDone {
                                        delta_z_packed: ByteBuf::from(delta_z_packed),
                                        delta_z_digest: ByteArray::new(delta_z_digest),
                                        final_transcript_digest: ByteArray::new(
                                            final_transcript_digest,
                                        ),
                                    },
                                );
                            }
                        }
                    }
                    P2pRpcRequest::DeriveEncryptedVetKdShare {
                        session_id,
                        enforced_scope,
                        enforced_identity,
                        signer_set,
                        tpk,
                        slot_id,
                        delta_z_packed,
                        ..
                    } => {
                        let mut forged = replica_derive_encrypted_vetkd_share_with_delta(
                            &vs1,
                            &signer_set,
                            session_id,
                            slot_id,
                            &enforced_scope,
                            &enforced_identity,
                            None,
                            &tpk,
                            &delta_z_packed,
                        )
                        .unwrap();
                        forged.anchor_opening = Some(vs1.public_anchor.open_slot(slot_id).unwrap());
                        forged.stark_proof = ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]);
                        let sk = ml_dsa_65::PrivateKey::try_from_bytes(byz_sk_bytes).unwrap();
                        let sig = sk
                            .try_sign(
                                &forged.signing_bytes(&enforced_scope, &enforced_identity),
                                VETKD_SHARE_SIG_CTX,
                            )
                            .unwrap();
                        forged.replica_sig = ByteBuf::from(sig.to_vec());
                        let _ =
                            send_frame(&mut stream, &P2pRpcResponse::VetKdEncryptedShare(forged));
                        break;
                    }
                    _ => {}
                }
            }
        });
        let cluster_b = NetworkedP2pCluster::new(addrs_b, pks_b, coord_sk_bytes);
        cluster_b.configure_vetkd_verifier(mpk_b.clone(), 1, anchors_b, 0);
        let (tpk_b, tsk_b) = generate_transport_keypair(&mut rng);
        let agg_b = cluster_b
            .derive_vetkd_with_live_quorum_optional_ct(
                10,
                "chain:qtn|v06",
                "alice",
                2,
                None,
                &tpk_b,
            )
            .expect("must reject validly-signed forged share from #1 and retry on fresh slot with {2, 3}");
        let faulty = cluster_b.take_faulty_vetkd_shares();
        assert_eq!(faulty.len(), 1);
        assert_eq!(faulty[0].0, 1, "attributable culprit must be replica #1");
        assert!(
            faulty[0].1.contains("failed VetKdExtractShareAir proof"),
            "{faulty:?}"
        );
        // Attempt 0 consumed slot 0 (aborted on #1), retry attempt 1 consumed fresh slot 1 (`next == 2`):
        assert_eq!(
            cluster_b.next_vetkd_perturb_slot.load(Ordering::Acquire),
            2,
            "retry after bad share must advance to a fresh physical perturbation slot"
        );
        let sk_recovered = crate::pq_vetkd::client_recover_and_verify_identity_key(
            &mpk_b,
            &tsk_b,
            "chain:qtn|v06",
            "alice",
            &agg_b,
        )
        .expect("retried honest quorum {2, 3} must produce a valid identity key");
        let ct_v06 =
            crate::pq_vetkd::vetkd_ibe_encrypt(&mpk_b, "chain:qtn|v06", "alice", b"v06-ok", &mut rng);
        assert_eq!(
            crate::pq_vetkd::vetkd_ibe_decrypt(&mpk_b, &sk_recovered, &ct_v06).unwrap(),
            b"v06-ok"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ts09_wal_recovery_linear_time_and_atomic_compaction() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-wal-ts09-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("replica-compact.wal");

        // Write 5,000 redundant per-slot lines across 300 bundles (> WAL_COMPACT_MIN_LINES = 4,096):
        let mut raw = String::with_capacity(90_000);
        for i in 0..5_000usize {
            let bid = (i % 300) as u64 + 1;
            let slot = i % 16;
            raw.push_str(&format!("B:{bid}:S:{slot}:REJ\n"));
        }
        raw.push_str("VS:2:7\nV:42\n");
        std::fs::write(&wal_path, raw.as_bytes()).unwrap();
        let before_bytes = std::fs::metadata(&wal_path).unwrap().len();

        let (bundles, sessions, slots) = load_wal_tombstones(&wal_path).unwrap();
        assert_eq!(bundles.len(), 300);
        assert!(sessions.contains(&42));
        assert!(slots.contains(&(2, 7)));

        let after_bytes = std::fs::metadata(&wal_path).unwrap().len();
        assert!(
            after_bytes < before_bytes / 4,
            "expected compacted WAL (< {} B), got {} B",
            before_bytes / 4,
            after_bytes
        );
        // Re-loading compacted WAL yields identical tombstone sets:
        let (b2, s2, sl2) = load_wal_tombstones(&wal_path).unwrap();
        assert_eq!((b2, s2, sl2), (bundles, sessions, slots));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Independent COSE domain for protocol-21 identity votes. The caller reconstructs
/// the expected digest and purpose from finalized state.
pub fn sign_threshold_vote(
    id: NodeId,
    purpose: &str,
    digest: &[u8; 32],
    sk: &[u8; ml_dsa_65::SK_LEN],
) -> Result<ByteBuf, String> {
    let aad = qtn_zk::threshold::hash("IdentityVote", &(21u8, id, purpose))?;
    let kid = format!("qtn-replica-{id}");
    let signer = MlDsa65CoseSigner {
        kid: kid.as_bytes(),
        ctx: b"qtn-threshold-21",
        sk_bytes: sk,
    };
    Sign1Message::new(Some(digest.to_vec()))
        .sign_and_encode(&signer, Some(&aad))
        .map(ByteBuf::from)
        .map_err(|e| e.to_string())
}

pub fn verify_threshold_vote(
    id: NodeId,
    purpose: &str,
    digest: &[u8; 32],
    signature: &[u8],
    pk: &[u8; PK_BYTES],
) -> Result<(), String> {
    if signature.len() > 4096 {
        return Err("oversize vote".into());
    }
    let aad = qtn_zk::threshold::hash("IdentityVote", &(21u8, id, purpose))?;
    let verifier = MlDsa65CoseVerifier {
        ctx: b"qtn-threshold-21",
        pk_bytes: pk,
    };
    let msg = Sign1Message::verify_and_decode(&verifier, signature, Some(&aad))
        .map_err(|_| "invalid identity vote")?;
    if msg.payload.as_deref() != Some(&digest[..]) {
        return Err("identity vote digest mismatch".into());
    }
    // COSE stores kid outside the signed header. Rebuild the exact wire
    // message for this voter to reject modified or additional metadata.
    let mut expected = Sign1Message::new(Some(digest.to_vec()));
    let kid = format!("qtn-replica-{id}");
    expected
        .prepare_signature(
            Some(cose_iana::AlgorithmML_DSA_65.into()),
            Some(kid.as_bytes()),
            Some(&aad),
        )
        .map_err(|e| e.to_string())?;
    expected
        .set_signature(msg.signature())
        .map_err(|e| e.to_string())?;
    if expected.to_vec().map_err(|e| e.to_string())? != signature {
        return Err("noncanonical identity vote".into());
    }
    Ok(())
}
