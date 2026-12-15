//! On-chain L2 signer registry, `CommitteeEpochState` resharing state machine, Plonky3 ZK-VSR
//! proof verification, FIPS 203 `ML-KEM-768` dispute replay, and non-repudiable signing
//! fraud-proof verification (`RFC-001` M1 + M2).
//!
//! This module defines the deterministic ledger types and cryptographic verifiers for:
//! - [`L2SignerRegistration`]: persistent `ML-DSA-65` identity key + FIPS 203 `ML-KEM-768`
//!   encapsulation key (`1,184 B`, canonical modulus-3329 checked via `fips203`) + 28-day bond gate.
//! - [`CommitteeEpochState`] & [`ReshareSession`]: explicit epoch lifecycle
//!   (`Active -> Dealing -> ComplaintWindow -> Accumulating -> SelfTest -> Active`) with
//!   deterministic block-height deadlines, timeout aborts, and real cryptographic activation gates.
//! - [`Plonky3ReshareProofVerifier`]: verifies real Plonky3 zero-knowledge STARK proofs
//!   (`ReshareDealAir`, `ReshareAccAir` over Goldilocks + Poseidon2 for BOTH `ML-DSA-65` mod `q`
//!   and `PQ-vetKD` mod `Q_C`), replays FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305`
//!   delivery complaints deterministically on-chain, verifies independent `fips204` `ML-DSA-65`
//!   self-test signatures for `Root`/`Ica`, and verifies threshold `ML-DSA-65` quorum self-test
//!   attestations ([`VetKdSelfTestAttestation`]) for `VetKd`.
//! - [`SigningFraudEvidence`] & [`verify_sign_dispute_proof`]: cryptographically verified on-chain
//!   `COSE_Sign1` bundle-equivocation proofs and Plonky3 `SignDisputeAir` share-consistency checks.

use crate::account_id::AccountId;
use crate::bitsliced_mpc::WireReplicaSlotDisputePacket;
use crate::p2p_node::{
    slot_nonce_manifest_digest, slot_w1_digest, WirePairwiseMaskOpening, WirePoly,
    WireSigShareBundle,
};
use crate::pq_vetkd::{
    replay_mp12_subshare_complaint, replica_vetkd_share_from_vault_bytes,
    replica_vetkd_share_from_vault_u64, replica_vetkd_share_to_vault_bytes,
    replica_vetkd_share_to_vault_u64, verify_mp12_reshare_accumulate, verify_mp12_reshare_deal,
    verify_vetkd_vault_bytes_and_anchor_commitment, vetkd_vault_u64_anchor_commitment,
    ReplicaVetKdShare, VetKdIbeMasterPublicKeyV3, MAX_VETKD_MP12_RESHARE_PROOF_BYTES,
    MAX_VETKD_THRESHOLD,
};
use crate::ring::{
    compute_c_tilde, compute_mu, compute_tr, expand_a, high_bits_adjacent_count, high_bits_vec,
    mat_vec_mul, mod_q, pk_decode, poly_mul, sample_in_ball, w1_decode, Poly, D as MLDSA_D, K, L,
    PK_BYTES, Q, SIG_BYTES, W1_BYTES,
};
use crate::shamir::{
    compute_pairwise_seed_commitment, derive_pair_slot_mask_from_seed, inv_mod_q,
    lagrange_coefficients, signer_set_digest, validate_signer_set, NodeId, PairwisePrfBook,
};
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use qtn_zk::field_ext::Fq6;
use qtn_zk::{
    compute_share_commitment, compute_subshare_commitment, replay_subshare_complaint,
    verify_reshare_accumulate, verify_reshare_deal, verify_sign_dispute,
    verify_zk_sign_dispute_v4, ReshareAccStatement, ReshareDealStatement, ShareProfile,
    SignDisputeStatement, ZkSignDisputeStatementV4, MLDSA_COEFFS,
};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

/// Exact byte length of a FIPS 203 `ML-KEM-768` encapsulation key (`384 * 3 + 32 = 1,184 B`).
pub const ML_KEM_768_EK_BYTES: usize = qtn_zk::ML_KEM_768_EK_BYTES;

/// FIPS 203 `ML-KEM` polynomial coefficient modulus (`q = 3329`).
pub const ML_KEM_MODULUS: u16 = 3_329;

/// Maximum UTF-8 byte length for an L2 signer's advertised endpoint hint.
pub const MAX_ENDPOINT_HINT_BYTES: usize = 256;

/// Hard upper bound on threshold committee membership size.
pub const MAX_COMMITTEE_MEMBERS: usize = 64;

/// Maximum serialized byte size accepted for single-party reshare ZK proofs or ciphertexts (`1 MiB`,
/// accommodating 58-query 128-bit Proven Johnson-Bound `ReshareDealAir` / `ReshareAccAir` proofs).
pub const MAX_RESHARE_PAYLOAD_BYTES: usize = 1024 * 1024;

/// Maximum serialized byte size accepted for a single `ZkSignDisputeProofV4` / `SignDisputeProofV3`
/// proof (`2 MiB`, accommodating co-committed dual 58-query Proven Johnson-Bound STARKs).
pub const MAX_SIGN_DISPUTE_PROOF_BYTES: usize = 2 * 1024 * 1024;

/// Maximum serialized byte size accepted for multi-party `SigningFraudEvidence` payloads
/// (`16 MiB`, accommodating `t - 1` dual-STARK `ZkSignDisputeProofV4` proofs up to 16+ members).
pub const MAX_SIGNING_FRAUD_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;

/// Default block-height window (`2 s/slot`) for Phase 1 reshare dealings (`1 hour`).
pub const RESHARE_DEALING_WINDOW_BLOCKS: u64 = 1_800;

/// Default block-height window for Phase 2 complaint filing (`30 min`).
pub const RESHARE_COMPLAINT_WINDOW_BLOCKS: u64 = 900;

/// Default block-height window for a dealer to answer a filed complaint (`15 min`).
pub const RESHARE_COMPLAINT_RESPONSE_BLOCKS: u64 = 450;

/// Default block-height window for Phase 3 new-epoch commitment accumulation (`30 min`).
pub const RESHARE_ACCUMULATE_WINDOW_BLOCKS: u64 = 900;

/// Default block-height window for Phase 4 threshold self-test activation (`30 min`).
pub const RESHARE_SELFTEST_WINDOW_BLOCKS: u64 = 900;

/// Default block-height window for signers to answer an on-chain `OpenSigningDispute` challenge
/// with a Plonky3 `SignDisputeAir` proof + signed pairwise mask opening (`15 min`).
pub const SIGNING_DISPUTE_WINDOW_BLOCKS: u64 = 450;

/// Minimum `±1 (mod 16)` adjacent `HighBits` matches required on an honest `ML-DSA-65` slot when
/// verified using ONLY the committee public key `pk_bytes = (rho, t1)` (honest slots always match
/// `1,536 / 1,536 = 100%`; tampered slots match `~288 / 1,536 = 18.75%`).
pub const HIGH_BITS_ADJACENT_MIN_COEFFS: usize = 1_024;

/// Domain-separated FIPS 204 `ML-DSA-65` context string shared between `qtn-core` equivocation
/// verification and `qtn-node`'s Commonware `Signer`/`Scheme` implementation.
pub const QTN_COMMONWARE_MLDSA65_CTX: &[u8] = b"qtn-commonware-mldsa65-v1";

/// Base Commonware Simplex namespace used by QTN L1 validators.
pub const QTN_SIMPLEX_BASE_NAMESPACE: &[u8] = b"QTN-SIMPLEX-V1";

/// Canonical injective payload encoding `(len(namespace) as u32 BE || namespace || msg)` used by
/// QTN's Commonware `ML-DSA-65` `Signer` and on-chain `L1ConsensusEquivocation` verification.
pub fn qtn_mldsa65_namespaced_payload(namespace: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + namespace.len() + msg.len());
    out.extend_from_slice(&(namespace.len() as u32).to_be_bytes());
    out.extend_from_slice(namespace);
    out.extend_from_slice(msg);
    out
}

/// Unsigned LEB128 varint encoding matching `commonware_codec::varint::UInt(u64)`.
pub fn encode_commonware_varint_u64(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Domain-separated `ML-DSA-65` context string for Phase 4 resharing self-test signatures.
pub const RESHARE_SELFTEST_SIG_CTX: &[u8] = b"qtn-reshare-selftest-v1";

/// Domain-separated `ML-DSA-65` context string for `PQ-vetKD` Phase 4 quorum self-test attestations.
pub const VETKD_SELFTEST_SIG_CTX: &[u8] = b"qtn-vetkd-selftest-v1";

/// Slash fraction (`25%`, basis points) for invalid ciphertext or proven false complaint.
pub const SLASH_BPS_COMPLAINT_FAULT: u64 = 2_500;

/// Slash fraction (`50%`, basis points) for cryptographically proven threshold signing equivocation.
pub const SLASH_BPS_SIGNING_FRAUD: u64 = 5_000;

/// Managed threshold key slot tracked on-chain by [`CommitteeEpochState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ThresholdKeySlot {
    /// `11-of-16` Sovereign / Track B Root CA `ML-DSA-65` key.
    Root = 1,
    /// `9-of-13` Issuing CA `ML-DSA-65` key.
    Ica = 2,
    /// `9-of-13` `PQ-vetKD` master key (`Q_C` ring).
    VetKd = 3,
}

impl ThresholdKeySlot {
    pub const fn tag_byte(self) -> u8 {
        match self {
            Self::Root => 1,
            Self::Ica => 2,
            Self::VetKd => 3,
        }
    }

    pub const fn share_profile(self) -> ShareProfile {
        match self {
            Self::Root | Self::Ica => ShareProfile::MlDsa65,
            Self::VetKd => ShareProfile::VetKd,
        }
    }
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// On-chain L2 threshold signer registration binding an account to its persistent `ML-DSA-65`
/// identity key and FIPS 203 `ML-KEM-768` encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L2SignerRegistration {
    #[cbor(key = 1)]
    pub account: AccountId,
    /// Persistent `ML-DSA-65` identity verifying key (signs `COSE_Sign1` P2P responses & evidence).
    #[cbor(key = 2)]
    pub auth_pk: ByteArray<PK_BYTES>,
    /// Canonical FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`, validated mod `3329`).
    #[cbor(key = 3)]
    pub kem_ek: ByteBuf,
    /// Advertised P2P socket/host hint (printable ASCII, `<= 256 B`).
    #[cbor(key = 4)]
    pub endpoint_hint: String,
    #[cbor(key = 5)]
    pub registered_height: u64,
    /// Set to `false` when the signer is slashed and ejected from committee eligibility.
    #[cbor(key = 6)]
    pub active: bool,
    /// Block height until which `auth_pk` / `kem_ek` remain locked after departing a committee
    /// (`exit_height + L2_SIGNER_UNBOND_COOLDOWN_BLOCKS`), preventing a rotated-out signer from
    /// swapping `auth_pk` to evade delayed `SubmitSigningFraudProof` verification.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub key_lock_until_height: u64,
}

/// Current lifecycle phase of a [`ReshareSession`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum CommitteeEpochPhase {
    /// Phase 1: collecting `t` valid old-dealer dealings until `deadline_height`.
    Dealing {
        #[cbor(key = 1)]
        deadline_height: u64,
    },
    /// Phase 2: new members verify decrypted sub-shares and may file complaints until `deadline_height`.
    ComplaintWindow {
        #[cbor(key = 1)]
        deadline_height: u64,
    },
    /// Phase 3: collecting `n'` valid new-epoch share commitments until `deadline_height`.
    Accumulating {
        #[cbor(key = 1)]
        deadline_height: u64,
    },
    /// Phase 4: waiting for the new committee's threshold self-test signature until `deadline_height`.
    SelfTest {
        #[cbor(key = 1)]
        deadline_height: u64,
    },
}

/// Recorded Phase 1 dealing submitted by one outgoing committee member.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReshareDealingRecord {
    #[cbor(key = 1)]
    pub dealer_id: NodeId,
    #[cbor(key = 2)]
    pub dealer_account: AccountId,
    /// Per-recipient sub-share commitments `D_{i,j} = Poseidon2(header || g_i(j) || rho_{i,j})`.
    #[cbor(key = 3)]
    pub subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Per-recipient encrypted sub-share digests `SHA3-256(ct_{i->j})`.
    #[cbor(key = 4)]
    pub ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
    /// `SHA3-256` digest of the verified Plonky3 `ReshareDealAir` STARK proof.
    #[cbor(key = 5)]
    pub deal_proof_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub submitted_height: u64,
}

/// Recorded Phase 2 complaint filed by a new committee member against a qualified old dealer.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReshareComplaintRecord {
    #[cbor(key = 1)]
    pub dealer_id: NodeId,
    #[cbor(key = 2)]
    pub receiver_id: NodeId,
    #[cbor(key = 3)]
    pub complainant_account: AccountId,
    #[cbor(key = 4)]
    pub filed_height: u64,
    #[cbor(key = 5)]
    pub response_deadline_height: u64,
    #[cbor(key = 6)]
    pub resolved: bool,
}

/// Active in-flight resharing session attached to a [`CommitteeEpochState`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ReshareSession {
    #[cbor(key = 11)]
    pub rotation_id: Option<ByteArray<32>>,
    #[cbor(key = 12)]
    pub transport_keys: BTreeMap<NodeId, ByteBuf>,
    #[cbor(key = 13)]
    pub target_pairs: BTreeMap<(NodeId, NodeId), ByteArray<32>>,
    #[cbor(key = 14)]
    pub target_pair_versions: BTreeMap<(NodeId, NodeId), u64>,
    #[cbor(key = 1)]
    pub target_epoch: u64,
    #[cbor(key = 2)]
    pub attempt: u32,
    #[cbor(key = 3)]
    pub target_threshold: usize,
    #[cbor(key = 4)]
    pub target_members: BTreeMap<NodeId, AccountId>,
    #[cbor(key = 5)]
    pub phase: CommitteeEpochPhase,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dealings: BTreeMap<NodeId, ReshareDealingRecord>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qualified_dealers: Vec<NodeId>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub complaints: Vec<ReshareComplaintRecord>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub new_share_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Deterministic challenge signed in Phase 4 (`SelfTest`) to prove the preserved key works.
    #[cbor(key = 10)]
    pub test_message_digest: ByteArray<32>,
}

/// Active in-flight online signing dispute session opened after deterministic on-chain detection
/// of threshold share tampering (`HighBits` failure) on `(bundle_id, slot_idx)`.
///
/// Every signer in `signer_set` MUST submit a valid `COSE_Sign1`-signed [`WirePairwiseMaskOpening`]
/// and Plonky3 `SignDisputeAir` STARK proof before `deadline_height` via `RespondSigningDispute`.
/// A timeout only closes this diagnostic session. A signer that falsifies a pairwise
/// mask opening to forge a passing `SignDisputeAir` proof is immediately slashed via
/// `SigningFraudEvidence::PairwiseMaskForgery`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningDisputeSession {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub slot_idx: u32,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub signer_set: Vec<NodeId>,
    #[cbor(key = 5)]
    pub opened_height: u64,
    #[cbor(key = 6)]
    pub deadline_height: u64,
    /// Deterministic `c_tilde` challenge (`48 B` for `ML-DSA-65`) recomputed on-chain from
    /// `(pk_bytes, tbs_der, w1_encoded)` so `c_poly = sample_in_ball(&c_tilde)` is consensus-pinned.
    #[cbor(key = 7)]
    pub challenge_c_tilde: ByteArray<48>,
    /// Snapshotted on-chain Poseidon2 share commitments `C_i^(e)` at dispute open.
    #[cbor(key = 8)]
    pub share_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Bundle slot nonce commitments `Y_i^(b,s)` for each `i in signer_set`.
    #[cbor(key = 9)]
    pub nonce_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Verified `masked_z_shares[slot_idx]` extracted from each signer's `COSE_Sign1` share bundle.
    #[cbor(key = 10)]
    pub submitted_masked_z: BTreeMap<NodeId, [WirePoly; L]>,
    /// Signers that produced a valid pairwise opening + Plonky3 `SignDisputeAir` proof.
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub exonerated: BTreeSet<NodeId>,
    /// Verified signed pairwise mask openings archived for `PairwiseMaskForgery` cross-auditing.
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub submitted_openings: BTreeMap<NodeId, WirePairwiseMaskOpening>,
    /// `NodeId -> AccountId` of `signer_set` snapshotted at dispute open, so responses and
    /// slashing stay with the accounts that signed even if the committee rotates meanwhile.
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signer_accounts: BTreeMap<NodeId, AccountId>,
    /// `NodeId -> ML-DSA-65 auth_pk` snapshotted at dispute open, so `RespondSigningDispute`
    /// always verifies against the signing key that produced the disputed shares.
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>>,
}

impl SigningDisputeSession {
    /// Account that held `node_id` when this dispute was opened (sessions persisted without the
    /// snapshot fall back to `current_members`).
    pub fn signer_account(
        &self,
        node_id: NodeId,
        current_members: &BTreeMap<NodeId, AccountId>,
    ) -> Option<AccountId> {
        self.signer_accounts
            .get(&node_id)
            .or_else(|| current_members.get(&node_id))
            .copied()
    }

    /// `ML-DSA-65` identity verifying key for `node_id` snapshotted at dispute open (sessions
    /// persisted without key 14 fall back to the signer's current `L2SignerRegistration`).
    pub fn signer_auth_pk(
        &self,
        node_id: NodeId,
        fallback_reg: Option<&L2SignerRegistration>,
    ) -> Option<[u8; PK_BYTES]> {
        self.signer_auth_pks
            .get(&node_id)
            .map(|pk| **pk)
            .or_else(|| fallback_reg.map(|reg| *reg.auth_pk))
    }
}

/// On-chain epoch state for one managed threshold key slot (`Root`, `Ica`, or `VetKd`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CommitteeEpochState {
    #[cbor(key = 10)]
    pub transport_keys: BTreeMap<NodeId, ByteBuf>,
    #[cbor(key = 1)]
    pub key_slot: ThresholdKeySlot,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub threshold: usize,
    /// Public key preserved across resharing (`1,952 B` `ML-DSA-65` PK for `Root`/`Ica`, or
    /// canonical `PqVetKdMasterPublicKey` CBOR/digest for `VetKd`).
    #[cbor(key = 4)]
    pub public_key_bytes: ByteBuf,
    /// Active evaluation-point assignment (`1..=n` -> registered L2 signer `AccountId`).
    #[cbor(key = 5)]
    pub members: BTreeMap<NodeId, AccountId>,
    /// Active per-member 32-byte binding Poseidon2 share commitments `C_i^(e)`.
    #[cbor(key = 6)]
    pub share_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Optional in-flight resharing session transitioning `epoch -> epoch + 1`.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reshare: Option<ReshareSession>,
    /// Per-pair SHA3-256 commitments `P_{a,b} = H(key_slot || epoch || min(a,b) || max(a,b) || seed)`
    /// enabling deterministic on-chain attribution of `PairwiseMaskForgery` fraud proofs.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pairwise_seed_commitments: BTreeMap<(NodeId, NodeId), ByteArray<32>>,
    /// Protocol 21 seed versions are independent of the epoch counter.
    #[cbor(key = 11)]
    pub pair_versions: BTreeMap<(NodeId, NodeId), u64>,
    /// In-flight online `SignDisputeAir` challenge sessions keyed by `(bundle_id, slot_idx)`.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active_signing_disputes: BTreeMap<(u64, u32), SigningDisputeSession>,
}

/// Phase 4 activation attestation for `ThresholdKeySlot::VetKd`: `>= target_threshold` distinct
/// incoming committee members sign the epoch activation digest using their registered persistent
/// `ML-DSA-65` `L2SignerRegistration::auth_pk` after verifying decryption against the preserved MPK.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdSelfTestAttestation {
    #[cbor(key = 1)]
    pub cosignatures: BTreeMap<NodeId, ByteArray<SIG_BYTES>>,
}

impl VetKdSelfTestAttestation {
    /// Canonical message signed by each new `PQ-vetKD` committee member for Phase 4 activation.
    pub fn signing_payload(
        target_epoch: u64,
        test_message_digest: &[u8; 32],
        public_key_bytes: &[u8],
    ) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-SELFTEST-ATTEST-V1|");
        h.update(target_epoch.to_be_bytes());
        h.update(test_message_digest);
        h.update((public_key_bytes.len() as u64).to_be_bytes());
        h.update(public_key_bytes);
        h.finalize().into()
    }

    /// Produces one member's `ML-DSA-65` cosignature over [`Self::signing_payload`].
    pub fn sign_member(
        target_epoch: u64,
        test_message_digest: &[u8; 32],
        public_key_bytes: &[u8],
        auth_sk_bytes: &[u8; 4032],
    ) -> Result<ByteArray<SIG_BYTES>, String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*auth_sk_bytes)
            .map_err(|_| "INVALID_AUTH_SK: malformed ML-DSA-65 private key")?;
        let payload = Self::signing_payload(target_epoch, test_message_digest, public_key_bytes);
        let sig = sk
            .try_sign(&payload, VETKD_SELFTEST_SIG_CTX)
            .map_err(|e| format!("VETKD_SELFTEST_SIGN_FAILED: {e}"))?;
        Ok(ByteArray::new(sig))
    }
}

/// Cryptographic fraud-proof evidence for `SystemPrimitivePayload::SubmitSigningFraudProof`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SigningFraudEvidence {
    /// Non-repudiable nonce-bundle equivocation: two valid `COSE_Sign1`-signed
    /// [`WireSigShareBundle`]s from the same replica `node_id` for the exact same `bundle_id`
    /// with conflicting `(signer_set, tbs)` or distinct share payloads.
    BundleEquivocation {
        #[cbor(key = 1)]
        node_id: NodeId,
        #[cbor(key = 2)]
        bundle_a: WireSigShareBundle,
        #[cbor(key = 3)]
        signer_set_a: Vec<NodeId>,
        #[cbor(key = 4)]
        tbs_a: ByteBuf,
        #[cbor(key = 5)]
        bundle_b: WireSigShareBundle,
        #[cbor(key = 6)]
        signer_set_b: Vec<NodeId>,
        #[cbor(key = 7)]
        tbs_b: ByteBuf,
    },
    /// Non-repudiable pairwise mask forgery: an honest peer `peer_id` opens the committed shared
    /// pairwise PRF seed `pair_seed` (matching `CommitteeEpochState::pairwise_seed_commitments`)
    /// proving that `culprit_opening` (signed by `culprit_id` via `COSE_Sign1`) reported a false
    /// pairwise `z` mask term for `(bundle_id, slot_idx)`.
    PairwiseMaskForgery {
        #[cbor(key = 8)]
        epoch: u64,
        #[cbor(key = 9)]
        culprit_id: NodeId,
        #[cbor(key = 10)]
        peer_id: NodeId,
        #[cbor(key = 11)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 12)]
        culprit_opening: WirePairwiseMaskOpening,
        #[cbor(key = 13)]
        pair_seed: ByteArray<32>,
    },
    /// Attributable Commonware `simplex` L1 BFT equivocation evidence (`ML-DSA-65`):
    /// - `kind = 1`: `ConflictingNotarize` (two distinct `Proposal`s in the same `(epoch, view)`)
    /// - `kind = 2`: `ConflictingFinalize` (two distinct `Proposal`s in the same `(epoch, view)`)
    /// - `kind = 3`: `NullifyFinalize` (both `Nullify(epoch, view)` and `Finalize(Proposal)` in the same `(epoch, view)`).
    L1ConsensusEquivocation {
        #[cbor(key = 8)]
        epoch: u64,
        #[cbor(key = 14)]
        view: u64,
        #[cbor(key = 15)]
        kind: u8,
        #[cbor(key = 16)]
        msg_a: ByteBuf,
        #[cbor(key = 17)]
        sig_a: ByteArray<SIG_BYTES>,
        #[cbor(key = 18)]
        msg_b: ByteBuf,
        #[cbor(key = 19)]
        sig_b: ByteArray<SIG_BYTES>,
    },
    /// Non-repudiable V3 active MPC broadcast equivocation (`SignedDisputeBroadcastFrame`, `T07`):
    /// two valid `ML-DSA-65` signatures (`ctx = "qtn-mpc-dispute-frame-v3"`) from `sender` for the
    /// exact same `(session_id, round)` committing to distinct `payload_sha3` digests.
    MpcBroadcastEquivocation {
        #[cbor(key = 20)]
        session_id: ByteArray<32>,
        #[cbor(key = 21)]
        round: u64,
        #[cbor(key = 22)]
        sender: NodeId,
        #[cbor(key = 23)]
        payload_sha3_a: ByteArray<32>,
        #[cbor(key = 17)]
        sig_a: ByteArray<SIG_BYTES>,
        #[cbor(key = 25)]
        payload_sha3_b: ByteArray<32>,
        #[cbor(key = 19)]
        sig_b: ByteArray<SIG_BYTES>,
    },
    /// Non-interactive zero-`z`-leakage share-poisoning fraud proof (`TS-02`, `TS-06`):
    /// 1) `>= t - 1` (`>= f + 1` honest) committee-signed [`WireReplicaSlotDisputePacket`]s
    ///    attesting that `!env_ok` fired on `(bundle_id, slot_idx, signer_set, tbs_der, w1_encoded)`
    ///    and agreeing on `(alpha_d, gamma_d, rho_d, blinded_evals)` (`0` `masked_z`, `0` `v_pub`,
    ///    `0` `z` coefficients on-chain!),
    /// 2) Valid `ZkSignDisputeProofV4` proofs + pairwise mask anti-symmetry + committed pairwise
    ///    seeds with `culprit_id` for ALL `t - 1` honest signers `j != culprit_id`, proving in
    ///    zero knowledge by elimination that `culprit_id` poisoned the slot even if `culprit_id`
    ///    goes silent afterward.
    ProvenInvalidSlotShare {
        #[cbor(key = 8)]
        epoch: u64,
        #[cbor(key = 9)]
        culprit_id: NodeId,
        #[cbor(key = 11)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 30)]
        tbs_der: ByteBuf,
        #[cbor(key = 31)]
        w1_encoded: ByteBuf,
        #[cbor(key = 32)]
        nonce_commitments: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 33)]
        dispute_packets: BTreeMap<NodeId, WireReplicaSlotDisputePacket>,
        #[cbor(key = 36)]
        pair_seeds_with_culprit: BTreeMap<NodeId, ByteArray<32>>,
    },
}

/// Converts a `[Poly; L]` `ML-DSA-65` secret/nonce share into `1,280` canonical `u64` coeffs `< q`.
pub fn mldsa_share_to_u64(share: &[Poly; L]) -> Vec<u64> {
    let mut out = Vec::with_capacity(MLDSA_COEFFS);
    for p in share {
        for &c in &p.0 {
            out.push(crate::ring::mod_q(c as i64) as u64);
        }
    }
    out
}

/// Converts `1,280` canonical `u64` coefficients `< q` back into `[Poly; L]`.
pub fn mldsa_share_from_u64(coeffs: &[u64]) -> Result<[Poly; L], String> {
    if coeffs.len() != MLDSA_COEFFS {
        return Err(format!(
            "INVALID_MLDSA_SHARE_LEN: expected {}, got {}",
            MLDSA_COEFFS,
            coeffs.len()
        ));
    }
    for &c in coeffs {
        if c >= Q as u64 {
            return Err(format!("NON_CANONICAL_MLDSA_COEFF: {c} >= {Q}"));
        }
    }
    Ok(core::array::from_fn(|l| {
        Poly(core::array::from_fn(|k| coeffs[l * 256 + k] as i32))
    }))
}

/// Serializes a Module-MP12 [`ReplicaVetKdShare`] into compact zeroizing CBOR bytes for
/// `SignerVaultData::vetkd_mp12_payload` (vault format v23, `Z07`).
pub fn vetkd_share_to_vault_bytes(rep: &ReplicaVetKdShare) -> zeroize::Zeroizing<Vec<u8>> {
    replica_vetkd_share_to_vault_bytes(rep)
}

/// Reconstructs and algebraically verifies a Module-MP12 [`ReplicaVetKdShare`] from compact
/// vault bytes (`SignerVaultData::vetkd_mp12_payload`, format v23).
pub fn vetkd_share_from_vault_bytes(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    raw_cbor: &[u8],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    replica_vetkd_share_from_vault_bytes(node_id, epoch, mpk, raw_cbor, prf_book)
}

/// Verifies every private secret opening in `raw_cbor` against the embedded `public_anchor` (`V14`)
/// and returns the canonical Poseidon2 active anchor commitment `C_i^(e)`.
pub fn compute_vetkd_vault_bytes_share_commitment(
    epoch: u64,
    node_id: NodeId,
    raw_cbor: &[u8],
) -> Result<[u8; 32], String> {
    verify_vetkd_vault_bytes_and_anchor_commitment(epoch, node_id, raw_cbor)
}

/// Serializes a Module-MP12 [`ReplicaVetKdShare`] into `u64` words (legacy test wrapper).
pub fn vetkd_share_to_u64(rep: &ReplicaVetKdShare) -> Vec<u64> {
    replica_vetkd_share_to_vault_u64(rep)
}

/// Reconstructs a Module-MP12 [`ReplicaVetKdShare`] from `SignerVaultData::share_coeffs`.
pub fn vetkd_share_from_u64(
    node_id: NodeId,
    epoch: u64,
    mpk: &VetKdIbeMasterPublicKeyV3,
    coeffs: &[u64],
    prf_book: PairwisePrfBook,
) -> Result<ReplicaVetKdShare, String> {
    replica_vetkd_share_from_vault_u64(node_id, epoch, mpk, coeffs, prf_book)
}

/// Computes the canonical Poseidon2 active share commitment `C_i^(e)` for an `ML-DSA-65` replica.
pub fn compute_mldsa_share_commitment(
    key_slot: ThresholdKeySlot,
    epoch: u64,
    node_id: NodeId,
    s1_share: &[Poly; L],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let coeffs = mldsa_share_to_u64(s1_share);
    compute_share_commitment(
        key_slot.tag_byte(),
        ShareProfile::MlDsa65,
        epoch,
        node_id,
        &coeffs,
        salt,
    )
}

/// Computes the canonical Poseidon2 active anchor commitment `C_i^(e)` for a Module-MP12 `PQ-vetKD` replica.
pub fn compute_vetkd_share_commitment(
    epoch: u64,
    node_id: NodeId,
    rep: &ReplicaVetKdShare,
) -> Result<[u8; 32], String> {
    rep.public_anchor.anchor_commitment(epoch, node_id)
}

/// Computes the canonical Poseidon2 active anchor commitment `C_i^(e)` directly from
/// `SignerVaultData::share_coeffs` (`u64` words) without requiring the external `MPK`.
pub fn compute_vetkd_vault_share_commitment(
    epoch: u64,
    node_id: NodeId,
    coeffs: &[u64],
) -> Result<[u8; 32], String> {
    vetkd_vault_u64_anchor_commitment(epoch, node_id, coeffs)
}

/// Computes the canonical Poseidon2 sub-share commitment `D_{i,j}` for an `ML-DSA-65` sub-share.
pub fn compute_mldsa_subshare_commitment(
    key_slot: ThresholdKeySlot,
    target_epoch: u64,
    dealer_id: NodeId,
    receiver_id: NodeId,
    subshare: &[Poly; L],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let coeffs = mldsa_share_to_u64(subshare);
    compute_subshare_commitment(
        key_slot.tag_byte(),
        ShareProfile::MlDsa65,
        target_epoch,
        dealer_id,
        receiver_id,
        &coeffs,
        salt,
    )
}

/// Verifies an on-demand Plonky3 `SignDisputeAir` proof for a disputed `ML-DSA-65` signing slot.
#[allow(clippy::too_many_arguments)]
pub fn verify_sign_dispute_proof(
    key_slot: ThresholdKeySlot,
    epoch: u64,
    bundle_id: u64,
    node_id: NodeId,
    slot_idx: u32,
    c_prime: &Poly,
    v_pub: &[Poly; L],
    share_commitment: &[u8; 32],
    nonce_commitment: &[u8; 32],
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_SIGN_DISPUTE_PROOF_BYTES {
        return Err("INVALID_SIGN_DISPUTE_PROOF: empty or oversized payload".into());
    }
    let c_prime_u64: [u64; 256] =
        core::array::from_fn(|k| crate::ring::mod_q(c_prime.0[k] as i64) as u64);
    let v_pub_u64 = mldsa_share_to_u64(v_pub);
    let stmt = SignDisputeStatement {
        key_slot_tag: key_slot.tag_byte(),
        epoch,
        bundle_id,
        node_id,
        slot_idx,
        c_prime: &c_prime_u64,
        v_pub: &v_pub_u64,
        share_commitment,
        nonce_commitment,
    };
    verify_sign_dispute(&stmt, proof_bytes)
}

/// Deterministic integer slash computation (`floor(slashable * bps / 10_000)`, minimum `1` when
/// `slashable > 0 && bps > 0`, never exceeding `slashable`).
pub fn compute_slash_amount_uqtn(slashable_uqtn: u64, bps: u64) -> u64 {
    if slashable_uqtn == 0 || bps == 0 {
        return 0;
    }
    let clamped_bps = bps.min(10_000);
    let raw = ((slashable_uqtn as u128 * clamped_bps as u128) / 10_000u128) as u64;
    raw.max(1).min(slashable_uqtn)
}

/// Validates a FIPS 203 §7.2 `ML-KEM-768` encapsulation key (`1,184` bytes: 768 packed 12-bit
/// coefficients strictly `< 3329`, followed by 32-byte matrix seed `rho`) using `fips203`.
pub fn validate_ml_kem_768_ek(ek: &[u8]) -> Result<(), String> {
    qtn_zk::validate_ml_kem_768_ek(ek)
}

/// Validates an L2 signer's advertised network endpoint hint (non-empty printable ASCII, `<= 256 B`).
pub fn validate_endpoint_hint(hint: &str) -> Result<(), String> {
    if hint.is_empty() || hint.len() > MAX_ENDPOINT_HINT_BYTES {
        return Err(format!(
            "INVALID_ENDPOINT_HINT: length {} outside 1..={}",
            hint.len(),
            MAX_ENDPOINT_HINT_BYTES
        ));
    }
    if !hint.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("INVALID_ENDPOINT_HINT: must contain printable ASCII without whitespace".into());
    }
    Ok(())
}

pub use crate::chain_kernel::bft_quorum;

/// Validates that `members` has strictly positive distinct `NodeId` Shamir evaluation points
/// (`1 <= id <= 65_535`, non-colliding mod `q` and mod `Q_MP12`), `2 <= threshold <= n`,
/// distinct non-reserved `AccountId`s, and `n <= MAX_COMMITTEE_MEMBERS` (`T09`, `V03`).
pub fn validate_committee_membership(
    members: &BTreeMap<NodeId, AccountId>,
    threshold: usize,
) -> Result<(), String> {
    let n = members.len();
    if threshold < 2 || threshold > n || n > MAX_COMMITTEE_MEMBERS {
        return Err(format!(
            "INVALID_COMMITTEE_PARAMS: threshold {} / members {} (max {})",
            threshold, n, MAX_COMMITTEE_MEMBERS
        ));
    }
    let mut seen_accounts = BTreeSet::new();
    let mut seen_mod_q = BTreeSet::new();
    for (&node_id, &acct) in members {
        if node_id == 0 || node_id > qtn_zk::poseidon::MAX_HEADER_NODE_ID {
            return Err(format!(
                "INVALID_COMMITTEE_MEMBERS: NodeId {} outside 1..={}",
                node_id,
                qtn_zk::poseidon::MAX_HEADER_NODE_ID
            ));
        }
        let x_q = (node_id as i64).rem_euclid(Q as i64);
        if x_q == 0 || !seen_mod_q.insert(x_q) {
            return Err(format!(
                "INVALID_COMMITTEE_MEMBERS: colliding or zero Shamir evaluation point for NodeId {}",
                node_id
            ));
        }
        if acct.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: committee member cannot be a system account".into(),
            );
        }
        if !seen_accounts.insert(acct) {
            return Err(format!(
                "INVALID_COMMITTEE_MEMBERS: duplicate account {} in committee",
                acct
            ));
        }
    }
    Ok(())
}

/// Slot-aware committee membership validation enforcing the active MPC engine's capability bounds
/// at registration/rotation time (`R2-TS-02` / `S02`):
/// - `Root` / `Ica` (`ML-DSA-65`): `threshold <= MAX_SIGNING_THRESHOLD (15)` (`2f + 1 <= 15` over `GF(2^4)`).
/// - `VetKd` (`Module-MP12`): `threshold <= MAX_VETKD_THRESHOLD (21)`.
pub fn validate_committee_membership_for_slot(
    key_slot: ThresholdKeySlot,
    members: &BTreeMap<NodeId, AccountId>,
    threshold: usize,
) -> Result<(), String> {
    validate_committee_membership(members, threshold)?;
    match key_slot {
        ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
            if threshold > crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD {
                return Err(format!(
                    "INVALID_COMMITTEE_PARAMS: signing slot {:?} threshold {} exceeds GF(2^4) MPC core limit {}",
                    key_slot,
                    threshold,
                    crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD
                ));
            }
        }
        ThresholdKeySlot::VetKd => {
            if threshold > crate::pq_vetkd::MAX_VETKD_THRESHOLD {
                return Err(format!(
                    "INVALID_COMMITTEE_PARAMS: vetKD threshold {} exceeds MAX_VETKD_THRESHOLD {}",
                    threshold,
                    crate::pq_vetkd::MAX_VETKD_THRESHOLD
                ));
            }
        }
    }
    Ok(())
}

/// Derives the deterministic Phase 4 self-test challenge signed by the new committee before
/// activating `target_epoch`, binding both per-block `fast_beacon` (`block_entropy`) and the
/// zero-bias threshold `latest_strong_beacon`.
pub fn compute_reshare_selftest_digest(
    chain_id: &str,
    key_slot: ThresholdKeySlot,
    target_epoch: u64,
    attempt: u32,
    block_entropy: &[u8; 32],
    latest_strong_beacon: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-RESHARE-SELFTEST-V2|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update([key_slot.tag_byte()]);
    h.update(target_epoch.to_be_bytes());
    h.update(attempt.to_be_bytes());
    h.update(block_entropy);
    h.update(latest_strong_beacon);
    h.finalize().into()
}

/// Pluggable cryptographic verification boundary for committee resharing proofs and complaints.
///
/// Production implementation: [`Plonky3ReshareProofVerifier`] (Plonky3 Goldilocks + Poseidon2
/// `ReshareDealAir` & `ReshareAccAir` STARKs + FIPS 203 `ML-KEM-768.Encaps_internal` +
/// `ChaCha20-Poly1305` complaint replay + `fips204` `ML-DSA-65` self-test verification).
pub trait ReshareProofVerifier {
    #[allow(clippy::too_many_arguments)]
    fn verify_deal_proof(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        old_epoch: u64,
        target_epoch: u64,
        dealer_id: NodeId,
        old_commitment: &[u8; 32],
        target_threshold: usize,
        target_members: &BTreeMap<NodeId, AccountId>,
        subshare_commitments: &BTreeMap<NodeId, ByteArray<32>>,
        ciphertext_digests: &BTreeMap<NodeId, ByteArray<32>>,
        deal_proof: &[u8],
    ) -> Result<[u8; 32], String>;

    #[allow(clippy::too_many_arguments)]
    fn verify_accumulate_proof(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        receiver_id: NodeId,
        qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
        new_share_commitment: &[u8; 32],
        acc_proof: &[u8],
    ) -> Result<(), String>;

    /// Replays an encrypted sub-share complaint on-chain via FIPS 203 `ML-KEM-768.Encaps_internal`.
    /// Returns `Ok(true)` if the dealer's ciphertext validly opens to `committed_subshare_commitment`
    /// (proving a false complaint -> slash receiver), or `Ok(false)` if the replay fails (proving
    /// dealer fraud -> slash dealer).
    #[allow(clippy::too_many_arguments)]
    fn replay_kem_complaint(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        dealer_id: NodeId,
        receiver_id: NodeId,
        committed_subshare_commitment: &[u8; 32],
        committed_ciphertext_digest: &[u8; 32],
        receiver_kem_ek: &[u8],
        kem_seed_m: &[u8; 32],
        ciphertext_bytes: &[u8],
    ) -> Result<bool, String>;

    /// Verifies the new committee's Phase 4 self-test signature / quorum attestation against the
    /// preserved public key.
    #[allow(clippy::too_many_arguments)]
    fn verify_selftest_signature(
        &self,
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        target_threshold: usize,
        target_members: &BTreeMap<NodeId, AccountId>,
        l2_signers: &BTreeMap<AccountId, L2SignerRegistration>,
        public_key_bytes: &[u8],
        test_message_digest: &[u8; 32],
        test_msg_sig: &[u8],
    ) -> Result<(), String>;
}

/// Production M2 verifier backed by `crates/qtn-zk` Plonky3 Goldilocks + Poseidon2 ZK-STARKs,
/// FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` deterministic dispute replay, and
/// independent `fips204` `ML-DSA-65` activation verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plonky3ReshareProofVerifier;

impl ReshareProofVerifier for Plonky3ReshareProofVerifier {
    fn verify_deal_proof(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        old_epoch: u64,
        target_epoch: u64,
        dealer_id: NodeId,
        old_commitment: &[u8; 32],
        target_threshold: usize,
        target_members: &BTreeMap<NodeId, AccountId>,
        subshare_commitments: &BTreeMap<NodeId, ByteArray<32>>,
        ciphertext_digests: &BTreeMap<NodeId, ByteArray<32>>,
        deal_proof: &[u8],
    ) -> Result<[u8; 32], String> {
        let max_deal_bytes = if key_slot == ThresholdKeySlot::VetKd {
            MAX_VETKD_MP12_RESHARE_PROOF_BYTES
        } else {
            MAX_RESHARE_PAYLOAD_BYTES
        };
        if deal_proof.is_empty() || deal_proof.len() > max_deal_bytes {
            return Err(format!(
                "INVALID_DEAL_PROOF: length {} outside 1..={}",
                deal_proof.len(),
                max_deal_bytes
            ));
        }
        if key_slot == ThresholdKeySlot::VetKd && target_threshold > MAX_VETKD_THRESHOLD {
            return Err(format!(
                "INVALID_DEAL_PROOF: VetKd threshold {} exceeds MAX_VETKD_THRESHOLD {}",
                target_threshold, MAX_VETKD_THRESHOLD
            ));
        }
        if subshare_commitments.len() != target_members.len()
            || ciphertext_digests.len() != target_members.len()
        {
            return Err("INVALID_DEALING: commitment/ciphertext map size mismatch".into());
        }
        let mut raw_sub_comms = BTreeMap::new();
        for id in target_members.keys() {
            let Some(comm) = subshare_commitments.get(id) else {
                return Err(format!(
                    "INVALID_DEALING: missing sub-share commitment for target NodeId {}",
                    id
                ));
            };
            if !ciphertext_digests.contains_key(id) {
                return Err(format!(
                    "INVALID_DEALING: missing ciphertext digest for target NodeId {}",
                    id
                ));
            }
            raw_sub_comms.insert(*id, **comm);
        }

        if key_slot == ThresholdKeySlot::VetKd {
            verify_mp12_reshare_deal(
                old_epoch,
                target_epoch,
                dealer_id,
                old_commitment,
                target_threshold,
                &raw_sub_comms,
                deal_proof,
            )
            .map_err(|e| format!("INVALID_DEAL_PROOF: Module-MP12 reshare deal rejected: {e}"))?;
            return Ok(Sha3_256::digest(deal_proof).into());
        }

        let stmt = ReshareDealStatement {
            rotation_id: *rotation_id,
            key_slot_tag: key_slot.tag_byte(),
            profile: key_slot.share_profile(),
            old_epoch,
            target_epoch,
            dealer_id,
            target_threshold,
            old_commitment,
            subshare_commitments: &raw_sub_comms,
        };
        verify_reshare_deal(&stmt, deal_proof)
            .map_err(|e| format!("INVALID_DEAL_PROOF: Plonky3 ReshareDealAir rejected: {e}"))?;

        Ok(Sha3_256::digest(deal_proof).into())
    }

    fn verify_accumulate_proof(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        receiver_id: NodeId,
        qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
        new_share_commitment: &[u8; 32],
        acc_proof: &[u8],
    ) -> Result<(), String> {
        if qualified_subshare_commitments.is_empty() {
            return Err("INVALID_ACC_PROOF: empty qualified dealer set".into());
        }
        let max_acc_bytes = if key_slot == ThresholdKeySlot::VetKd {
            MAX_VETKD_MP12_RESHARE_PROOF_BYTES
        } else {
            MAX_RESHARE_PAYLOAD_BYTES
        };
        if acc_proof.is_empty() || acc_proof.len() > max_acc_bytes {
            return Err(format!(
                "INVALID_ACC_PROOF: length {} outside 1..={}",
                acc_proof.len(),
                max_acc_bytes
            ));
        }
        if key_slot == ThresholdKeySlot::VetKd {
            return verify_mp12_reshare_accumulate(
                rotation_id,
                target_epoch,
                receiver_id,
                qualified_subshare_commitments,
                new_share_commitment,
                acc_proof,
            )
            .map_err(|e| format!("INVALID_ACC_PROOF: Module-MP12 reshare accumulate rejected: {e}"));
        }
        let stmt = ReshareAccStatement {
            rotation_id: *rotation_id,
            key_slot_tag: key_slot.tag_byte(),
            profile: key_slot.share_profile(),
            target_epoch,
            receiver_id,
            qualified_subshare_commitments,
            new_share_commitment,
        };
        verify_reshare_accumulate(&stmt, acc_proof)
            .map_err(|e| format!("INVALID_ACC_PROOF: Plonky3 ReshareAccAir rejected: {e}"))
    }

    fn replay_kem_complaint(
        &self,
        rotation_id: &[u8; 32],
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        dealer_id: NodeId,
        receiver_id: NodeId,
        committed_subshare_commitment: &[u8; 32],
        committed_ciphertext_digest: &[u8; 32],
        receiver_kem_ek: &[u8],
        kem_seed_m: &[u8; 32],
        ciphertext_bytes: &[u8],
    ) -> Result<bool, String> {
        let max_ct_bytes = if key_slot == ThresholdKeySlot::VetKd {
            MAX_VETKD_MP12_RESHARE_PROOF_BYTES
        } else {
            MAX_RESHARE_PAYLOAD_BYTES
        };
        if ciphertext_bytes.is_empty() || ciphertext_bytes.len() > max_ct_bytes {
            validate_ml_kem_768_ek(receiver_kem_ek)?;
            return Ok(false);
        }
        if key_slot == ThresholdKeySlot::VetKd {
            return replay_mp12_subshare_complaint(
                rotation_id,
                target_epoch,
                dealer_id,
                receiver_id,
                committed_subshare_commitment,
                committed_ciphertext_digest,
                receiver_kem_ek,
                kem_seed_m,
                ciphertext_bytes,
            );
        }
        replay_subshare_complaint(
            rotation_id,
            key_slot.tag_byte(),
            key_slot.share_profile(),
            target_epoch,
            dealer_id,
            receiver_id,
            committed_subshare_commitment,
            committed_ciphertext_digest,
            receiver_kem_ek,
            kem_seed_m,
            ciphertext_bytes,
        )
    }

    fn verify_selftest_signature(
        &self,
        key_slot: ThresholdKeySlot,
        target_epoch: u64,
        target_threshold: usize,
        target_members: &BTreeMap<NodeId, AccountId>,
        l2_signers: &BTreeMap<AccountId, L2SignerRegistration>,
        public_key_bytes: &[u8],
        test_message_digest: &[u8; 32],
        test_msg_sig: &[u8],
    ) -> Result<(), String> {
        match key_slot {
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                let pk_arr: [u8; PK_BYTES] = public_key_bytes
                    .try_into()
                    .map_err(|_| "INVALID_COMMITTEE_PK: expected 1,952 B ML-DSA-65 public key")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| "INVALID_COMMITTEE_PK: malformed ML-DSA-65 public key")?;
                let sig_arr: [u8; SIG_BYTES] = test_msg_sig
                    .try_into()
                    .map_err(|_| "INVALID_SELFTEST_SIG: expected 3,309 B ML-DSA-65 signature")?;
                if !pk.verify(test_message_digest, &sig_arr, RESHARE_SELFTEST_SIG_CTX) {
                    return Err(
                        "SELFTEST_SIG_REJECTED: new committee signature failed FIPS 204 verification"
                            .into(),
                    );
                }
                Ok(())
            }
            ThresholdKeySlot::VetKd => {
                if test_msg_sig.is_empty() || test_msg_sig.len() > MAX_RESHARE_PAYLOAD_BYTES {
                    return Err("INVALID_VETKD_SELFTEST_SIG: empty or oversized attestation".into());
                }
                let att: VetKdSelfTestAttestation = cbor2::from_slice(test_msg_sig).map_err(
                    |e| format!("INVALID_VETKD_SELFTEST_SIG: CBOR decode failed: {e}"),
                )?;
                if att.cosignatures.len() < target_threshold {
                    return Err(format!(
                        "SELFTEST_SIG_REJECTED: vetKD attestation has {} cosignatures, need >= {}",
                        att.cosignatures.len(),
                        target_threshold
                    ));
                }
                let payload = VetKdSelfTestAttestation::signing_payload(
                    target_epoch,
                    test_message_digest,
                    public_key_bytes,
                );
                let mut valid_count = 0usize;
                for (node_id, sig) in &att.cosignatures {
                    let acct = target_members.get(node_id).ok_or_else(|| {
                        format!(
                            "SELFTEST_SIG_REJECTED: cosigner NodeId {} not in target committee",
                            node_id
                        )
                    })?;
                    let reg = l2_signers.get(acct).ok_or_else(|| {
                        format!(
                            "SELFTEST_SIG_REJECTED: cosigner {} missing L2 registration",
                            acct
                        )
                    })?;
                    if !reg.active {
                        return Err(format!(
                            "SELFTEST_SIG_REJECTED: cosigner {} is inactive/jailed",
                            acct
                        ));
                    }
                    let pk = ml_dsa_65::PublicKey::try_from_bytes(*reg.auth_pk)
                        .map_err(|_| "INVALID_AUTH_PK: malformed cosigner ML-DSA-65 public key")?;
                    if !pk.verify(&payload, sig, VETKD_SELFTEST_SIG_CTX) {
                        return Err(format!(
                            "SELFTEST_SIG_REJECTED: vetKD cosignature from NodeId {} failed FIPS 204 check",
                            node_id
                        ));
                    }
                    valid_count += 1;
                }
                if valid_count < target_threshold {
                    return Err("SELFTEST_SIG_REJECTED: insufficient valid vetKD cosignatures".into());
                }
                Ok(())
            }
        }
    }
}

/// Canonical replay-protection key for a `SubmitSigningFraudProof`. Fields the evidence does not
/// bind are normalized, so one offense cannot be slashed again under another label:
/// `PairwiseMaskForgery` binds `(key_slot, bundle_id, slot_idx)`, share-bundle equivocation binds
/// only `bundle_id`, and a Simplex equivocation binds only its `(epoch, view)`.
pub fn fraud_proof_replay_key(
    key_slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    culprit: AccountId,
    evidence_bytes: &[u8],
) -> Result<(ThresholdKeySlot, u64, u32, AccountId), String> {
    let evidence: SigningFraudEvidence = cbor2::from_slice(evidence_bytes)
        .map_err(|e| format!("INVALID_FRAUD_EVIDENCE: CBOR decode failed: {}", e))?;
    Ok(match evidence {
        SigningFraudEvidence::PairwiseMaskForgery { .. }
        | SigningFraudEvidence::ProvenInvalidSlotShare { .. } => {
            (key_slot, bundle_id, slot_idx, culprit)
        }
        SigningFraudEvidence::BundleEquivocation { .. } => {
            (ThresholdKeySlot::Ica, bundle_id, u32::MAX, culprit)
        }
        SigningFraudEvidence::L1ConsensusEquivocation { epoch, view, .. } => {
            let mut h = Sha3_256::new();
            h.update(b"QTN-L1-EQUIVOCATION-KEY-V1|");
            h.update(epoch.to_be_bytes());
            h.update(view.to_be_bytes());
            let d: [u8; 32] = h.finalize().into();
            let mut round_id = [0u8; 8];
            round_id.copy_from_slice(&d[..8]);
            (ThresholdKeySlot::Root, u64::from_be_bytes(round_id), u32::MAX, culprit)
        }
        SigningFraudEvidence::MpcBroadcastEquivocation {
            session_id,
            round,
            sender,
            ..
        } => {
            let mut h = Sha3_256::new();
            h.update(b"QTN-MPC-BCAST-EQUIVOCATION-KEY-V3|");
            h.update(*session_id);
            h.update(round.to_be_bytes());
            h.update(sender.to_be_bytes());
            let d: [u8; 32] = h.finalize().into();
            let mut round_id = [0u8; 8];
            round_id.copy_from_slice(&d[..8]);
            (key_slot, u64::from_be_bytes(round_id), u32::MAX, culprit)
        }
    })
}

/// Cryptographically verifies `evidence` for `(bundle_id, culprit_auth_pk)` (stateless wrapper
/// supporting `BundleEquivocation` and `L1ConsensusEquivocation`).
pub fn verify_signing_fraud_evidence(
    bundle_id: u64,
    culprit_auth_pk: &[u8; PK_BYTES],
    evidence_bytes: &[u8],
) -> Result<(), String> {
    verify_signing_fraud_evidence_in_context(
        ThresholdKeySlot::Ica,
        bundle_id,
        0,
        culprit_auth_pk,
        None,
        evidence_bytes,
    )
}

/// Cryptographically verifies `evidence` for `(key_slot, bundle_id, slot_idx, culprit_auth_pk)`
/// with access to the on-chain [`CommitteeEpochState`] (required for `PairwiseMaskForgery`).
pub fn verify_signing_fraud_evidence_in_context(
    key_slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    culprit_auth_pk: &[u8; PK_BYTES],
    committee_state: Option<&CommitteeEpochState>,
    evidence_bytes: &[u8],
) -> Result<(), String> {
    verify_signing_fraud_evidence_full(
        key_slot,
        bundle_id,
        slot_idx,
        None,
        culprit_auth_pk,
        committee_state,
        None,
        evidence_bytes,
    )
}

/// Full on-chain fraud-evidence verifier with access to both [`CommitteeEpochState`] and
/// [`L2SignerRegistration`] lookup (enabling `ProvenInvalidSlotShare` zero-knowledge elimination).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn verify_signing_fraud_evidence_full<'a>(
    key_slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    culprit_account: Option<AccountId>,
    culprit_auth_pk: &[u8; PK_BYTES],
    committee_state: Option<&CommitteeEpochState>,
    l2_signer_lookup: Option<&'a dyn Fn(&AccountId) -> Option<&'a L2SignerRegistration>>,
    evidence_bytes: &[u8],
) -> Result<(), String> {
    if evidence_bytes.is_empty() || evidence_bytes.len() > MAX_SIGNING_FRAUD_EVIDENCE_BYTES {
        return Err("INVALID_FRAUD_EVIDENCE: empty or oversized payload".into());
    }
    let evidence: SigningFraudEvidence = cbor2::from_slice(evidence_bytes)
        .map_err(|e| format!("INVALID_FRAUD_EVIDENCE: CBOR decode failed: {}", e))?;
    match evidence {
        SigningFraudEvidence::BundleEquivocation {
            node_id,
            bundle_a,
            signer_set_a,
            tbs_a,
            bundle_b,
            signer_set_b,
            tbs_b,
        } => {
            bundle_a.verify_signature(node_id, bundle_id, &signer_set_a, &tbs_a, culprit_auth_pk)?;
            bundle_b.verify_signature(node_id, bundle_id, &signer_set_b, &tbs_b, culprit_auth_pk)?;
            let distinct_shares = bundle_a.canonical_digest() != bundle_b.canonical_digest();
            let distinct_set = signer_set_digest(&signer_set_a) != signer_set_digest(&signer_set_b);
            let distinct_tbs = tbs_a != tbs_b;
            if !distinct_shares && !distinct_set && !distinct_tbs {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: identical signed share bundles are not equivocation"
                        .into(),
                );
            }
            Ok(())
        }
        SigningFraudEvidence::PairwiseMaskForgery {
            epoch,
            culprit_id,
            peer_id,
            signer_set,
            culprit_opening,
            pair_seed,
        } => {
            if culprit_id == peer_id {
                return Err("FRAUD_EVIDENCE_REJECTED: culprit_id and peer_id must differ".into());
            }
            if !signer_set.contains(&culprit_id) || !signer_set.contains(&peer_id) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: culprit or peer missing from signer_set".into(),
                );
            }
            let state = committee_state
                .ok_or("FRAUD_EVIDENCE_REJECTED: missing CommitteeEpochState for key_slot")?;
            if state.epoch != epoch {
                return Err(format!(
                    "FRAUD_EVIDENCE_REJECTED: epoch {} != active committee epoch {}",
                    epoch, state.epoch
                ));
            }
            let pair_key = if culprit_id < peer_id {
                (culprit_id, peer_id)
            } else {
                (peer_id, culprit_id)
            };
            let committed = state.pairwise_seed_commitments.get(&pair_key).ok_or(
                "FRAUD_EVIDENCE_REJECTED: pair has no committed pairwise seed on-chain",
            )?;
            let actual_com = compute_pairwise_seed_commitment(
                key_slot.tag_byte(),
                epoch,
                culprit_id,
                peer_id,
                &pair_seed,
            );
            if actual_com != **committed {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: revealed pair_seed does not match on-chain commitment"
                        .into(),
                );
            }
            culprit_opening.verify_signature(
                culprit_id,
                bundle_id,
                slot_idx,
                &signer_set,
                culprit_auth_pk,
            )?;
            let reported = culprit_opening.peer_mask_z(peer_id)?;
            let expected = derive_pair_slot_mask_from_seed::<L>(
                &pair_seed,
                culprit_id,
                peer_id,
                &signer_set,
                b"online-z-resp",
                bundle_id,
                slot_idx,
            );
            if reported == expected {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: reported pairwise mask matches committed PRF seed"
                        .into(),
                );
            }
            Ok(())
        }
        SigningFraudEvidence::L1ConsensusEquivocation {
            epoch,
            view,
            kind,
            msg_a,
            sig_a,
            msg_b,
            sig_b,
        } => {
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*culprit_auth_pk)
                .map_err(|_| "INVALID_AUTH_PK: malformed ML-DSA-65 public key")?;
            let mut round_prefix = Vec::with_capacity(20);
            encode_commonware_varint_u64(epoch, &mut round_prefix);
            encode_commonware_varint_u64(view, &mut round_prefix);

            let (suffix_a, suffix_b, require_distinct): (&[u8], &[u8], bool) = match kind {
                1 => (b"_NOTARIZE", b"_NOTARIZE", true),
                2 => (b"_FINALIZE", b"_FINALIZE", true),
                3 => (b"_NULLIFY", b"_FINALIZE", false),
                _ => return Err("FRAUD_EVIDENCE_REJECTED: unknown L1 equivocation kind".into()),
            };
            if !msg_a.starts_with(&round_prefix) || !msg_b.starts_with(&round_prefix) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: equivocation messages do not bind to declared (epoch, view)"
                        .into(),
                );
            }
            if kind == 3 && msg_a.as_ref() != round_prefix.as_slice() {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: NullifyFinalize msg_a must be exact Round(epoch, view)"
                        .into(),
                );
            }
            if require_distinct && msg_a == msg_b {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: identical Simplex votes are not equivocation".into(),
                );
            }
            let mut ns_a = Vec::with_capacity(QTN_SIMPLEX_BASE_NAMESPACE.len() + suffix_a.len());
            ns_a.extend_from_slice(QTN_SIMPLEX_BASE_NAMESPACE);
            ns_a.extend_from_slice(suffix_a);
            let mut ns_b = Vec::with_capacity(QTN_SIMPLEX_BASE_NAMESPACE.len() + suffix_b.len());
            ns_b.extend_from_slice(QTN_SIMPLEX_BASE_NAMESPACE);
            ns_b.extend_from_slice(suffix_b);

            let payload_a = qtn_mldsa65_namespaced_payload(&ns_a, &msg_a);
            let payload_b = qtn_mldsa65_namespaced_payload(&ns_b, &msg_b);
            if !pk.verify(&payload_a, &sig_a, QTN_COMMONWARE_MLDSA65_CTX) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: L1 equivocation signature A failed ML-DSA-65 check"
                        .into(),
                );
            }
            if !pk.verify(&payload_b, &sig_b, QTN_COMMONWARE_MLDSA65_CTX) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: L1 equivocation signature B failed ML-DSA-65 check"
                        .into(),
                );
            }
            Ok(())
        }
        SigningFraudEvidence::MpcBroadcastEquivocation {
            session_id,
            round,
            sender,
            payload_sha3_a,
            sig_a,
            payload_sha3_b,
            sig_b,
        } => {
            if sender == 0 {
                return Err("FRAUD_EVIDENCE_REJECTED: invalid zero NodeId sender".into());
            }
            if payload_sha3_a == payload_sha3_b {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: identical MPC broadcast digests are not equivocation"
                        .into(),
                );
            }
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*culprit_auth_pk)
                .map_err(|_| "INVALID_AUTH_PK: malformed ML-DSA-65 public key")?;
            let build_msg = |digest: &[u8; 32]| -> [u8; 76] {
                let mut out = [0u8; 76];
                out[0..32].copy_from_slice(&*session_id);
                out[32..40].copy_from_slice(&round.to_be_bytes());
                out[40..44].copy_from_slice(&sender.to_be_bytes());
                out[44..76].copy_from_slice(digest);
                out
            };
            const MPC_DISPUTE_FRAME_CTX: &[u8] = b"qtn-mpc-dispute-frame-v3";
            if !pk.verify(&build_msg(&payload_sha3_a), &sig_a, MPC_DISPUTE_FRAME_CTX) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: MPC broadcast signature A failed ML-DSA-65 check"
                        .into(),
                );
            }
            if !pk.verify(&build_msg(&payload_sha3_b), &sig_b, MPC_DISPUTE_FRAME_CTX) {
                return Err(
                    "FRAUD_EVIDENCE_REJECTED: MPC broadcast signature B failed ML-DSA-65 check"
                        .into(),
                );
            }
            Ok(())
        }
        SigningFraudEvidence::ProvenInvalidSlotShare {
            epoch,
            culprit_id,
            signer_set,
            tbs_der,
            w1_encoded,
            nonce_commitments,
            dispute_packets,
            pair_seeds_with_culprit,
        } => {
            if matches!(key_slot, ThresholdKeySlot::VetKd) {
                return Err("FRAUD_EVIDENCE_REJECTED: ProvenInvalidSlotShare requires Root/Ica".into());
            }
            let state = committee_state
                .ok_or("FRAUD_EVIDENCE_REJECTED: missing CommitteeEpochState")?;
            let signers_reg = l2_signer_lookup
                .ok_or("FRAUD_EVIDENCE_REJECTED: missing L2SignerRegistration lookup")?;
            if state.epoch != epoch {
                return Err("FRAUD_EVIDENCE_REJECTED: committee epoch mismatch".into());
            }
            validate_signer_set(&signer_set, state.threshold)?;
            if signer_set.len() < 3 {
                return Err("FRAUD_EVIDENCE_REJECTED: ProvenInvalidSlotShare requires threshold >= 3".into());
            }
            if !signer_set.contains(&culprit_id) {
                return Err("FRAUD_EVIDENCE_REJECTED: culprit_id not in signer_set".into());
            }
            let expected_culprit_acct = state
                .members
                .get(&culprit_id)
                .copied()
                .ok_or("FRAUD_EVIDENCE_REJECTED: culprit_id not in active committee")?;
            if let Some(ca) = culprit_account {
                if ca != expected_culprit_acct {
                    return Err("FRAUD_EVIDENCE_REJECTED: culprit_account != committee member".into());
                }
            }
            let culprit_reg = signers_reg(&expected_culprit_acct)
                .ok_or("FRAUD_EVIDENCE_REJECTED: culprit missing L2 registration")?;
            if *culprit_reg.auth_pk != *culprit_auth_pk {
                return Err("FRAUD_EVIDENCE_REJECTED: culprit auth_pk mismatch".into());
            }
            if nonce_commitments.len() != signer_set.len()
                || dispute_packets.len() + 1 < signer_set.len()
            {
                return Err("FRAUD_EVIDENCE_REJECTED: invalid ProvenInvalidSlotShare map sizes".into());
            }
            let pk_arr: [u8; PK_BYTES] = state
                .public_key_bytes
                .as_ref()
                .try_into()
                .map_err(|_| "FRAUD_EVIDENCE_REJECTED: invalid committee PK")?;
            let w1_arr: [u8; W1_BYTES] = w1_encoded
                .as_ref()
                .try_into()
                .map_err(|_| "FRAUD_EVIDENCE_REJECTED: w1_encoded must be 768 bytes")?;
            let expected_tbs_sha3: [u8; 32] = Sha3_256::digest(&tbs_der).into();
            let expected_ctx_sha3: [u8; 32] = Sha3_256::digest(b"").into();
            let expected_w1_sha3: [u8; 32] = Sha3_256::digest(&w1_arr).into();
            let expected_manifest_digest =
                slot_nonce_manifest_digest(bundle_id, slot_idx, &w1_arr, &nonce_commitments);

            let tr = compute_tr(&pk_arr);
            let mu = compute_mu(&tr, &tbs_der, b"");
            let c_tilde = compute_c_tilde(&mu, &w1_arr);
            let c_poly = sample_in_ball(&c_tilde);
            let c_prime_u64: [u64; 256] =
                core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);

            // 1. Verify ALL `t - 1` exonerated signers `id != culprit_id` signed matching
            //    `WireZeroKnowledgeDisputeAttestation`s (`t - 1 >= f + 1`, so >= 1 honest committee
            //    member attests `!env_ok` fired and fixes `(alpha_d, gamma_d, rho_d, blinded_evals)`).
            let mut agreed_coin: Option<(
                [u64; 6],
                [u64; 6],
                [u64; 6],
                BTreeMap<NodeId, [u64; 6]>,
            )> = None;
            for &id in &signer_set {
                if id == culprit_id {
                    continue;
                }
                let acct = state
                    .members
                    .get(&id)
                    .ok_or("FRAUD_EVIDENCE_REJECTED: signer not in committee")?;
                let reg = signers_reg(acct)
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing honest signer L2 registration")?;
                let pkt = dispute_packets
                    .get(&id)
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing exonerated dispute packet")?;
                let att = &pkt.attestation;
                if pkt.node_id != id
                    || att.signer_id != id
                    || pkt.bundle_id != bundle_id
                    || att.bundle_id != bundle_id
                    || pkt.disputed_slot != slot_idx
                    || att.slot_idx != slot_idx
                    || att.key_slot_tag != key_slot.tag_byte()
                    || att.epoch != epoch
                    || att.signer_set != signer_set
                    || *att.tbs_sha3 != expected_tbs_sha3
                    || *att.ctx_sha3 != expected_ctx_sha3
                    || *att.w1_digest != expected_w1_sha3
                    || *att.nonce_manifest_digest != expected_manifest_digest
                    || !att.verify_signature(&reg.auth_pk)
                {
                    return Err(
                        "FRAUD_EVIDENCE_REJECTED: exonerated dispute attestation binding or signature invalid"
                            .into(),
                    );
                }
                if let Some((a0, g0, r0, ref ev0)) = agreed_coin {
                    if att.alpha_d != a0
                        || att.gamma_d != g0
                        || att.rho_d != r0
                        || &att.blinded_evals != ev0
                    {
                        return Err(
                            "FRAUD_EVIDENCE_REJECTED: exonerated signers disagree on dispute coin/evals"
                                .into(),
                        );
                    }
                } else {
                    agreed_coin = Some((
                        att.alpha_d,
                        att.gamma_d,
                        att.rho_d,
                        att.blinded_evals.clone(),
                    ));
                }
            }
            let (alpha_arr, gamma_arr, rho_arr, agreed_blinded_evals) =
                agreed_coin.ok_or("FRAUD_EVIDENCE_REJECTED: empty exonerated signer set")?;
            let alpha_d = Fq6(alpha_arr);
            let gamma_d = Fq6(gamma_arr);
            let rho_d = Fq6(rho_arr);

            // Optional culprit packet signature check if included:
            let verified_culprit_pkt = dispute_packets.get(&culprit_id).filter(|pkt| {
                let att = &pkt.attestation;
                pkt.node_id == culprit_id
                    && att.signer_id == culprit_id
                    && att.bundle_id == bundle_id
                    && att.slot_idx == slot_idx
                    && att.key_slot_tag == key_slot.tag_byte()
                    && att.epoch == epoch
                    && att.signer_set == signer_set
                    && att.alpha_d == alpha_arr
                    && att.gamma_d == gamma_arr
                    && att.verify_signature(&culprit_reg.auth_pk)
            });

            // 2. Verify ALL `t - 1` exonerated signers via `ZkSignDisputeProofV4` + pairwise
            //    anti-symmetry + committed pairwise seeds with `culprit_id` (`TS-02`, `TS-06`)!
            for &id in &signer_set {
                if id == culprit_id {
                    continue;
                }
                let pkt = &dispute_packets[&id];
                let my_culprit_eval = pkt
                    .attestation
                    .pairwise_mask_evals
                    .get(&culprit_id)
                    .copied()
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing pairwise_mask_eval with culprit")?;

                let pair_key = if id < culprit_id {
                    (id, culprit_id)
                } else {
                    (culprit_id, id)
                };
                if let Some(committed) = state.pairwise_seed_commitments.get(&pair_key) {
                    let seed = pair_seeds_with_culprit
                        .get(&id)
                        .or_else(|| pkt.revealed_broken_pair_seeds.get(&culprit_id))
                        .ok_or(
                            "FRAUD_EVIDENCE_REJECTED: missing pair_seed with culprit for committed pair",
                        )?;
                    let actual_com = compute_pairwise_seed_commitment(
                        key_slot.tag_byte(),
                        epoch,
                        id,
                        culprit_id,
                        seed,
                    );
                    if actual_com != **committed {
                        return Err("FRAUD_EVIDENCE_REJECTED: pair_seed commitment mismatch".into());
                    }
                    let expected_term = derive_pair_slot_mask_from_seed::<L>(
                        seed,
                        id,
                        culprit_id,
                        &signer_set,
                        b"online-z-resp",
                        bundle_id,
                        slot_idx,
                    );
                    let expected_u64 = mldsa_share_to_u64(&expected_term);
                    let expected_eval = Fq6::eval_mldsa_share(&expected_u64, alpha_d, gamma_d);
                    if Fq6(my_culprit_eval) != expected_eval {
                        return Err(
                            "FRAUD_EVIDENCE_REJECTED: honest peer mask eval with culprit mismatch"
                                .into(),
                        );
                    }
                } else if let Some(cpkt) = verified_culprit_pkt {
                    let c_eval = cpkt
                        .attestation
                        .pairwise_mask_evals
                        .get(&id)
                        .copied()
                        .ok_or("FRAUD_EVIDENCE_REJECTED: culprit packet missing peer eval")?;
                    if Fq6(my_culprit_eval).add(Fq6(c_eval)) != Fq6::ZERO {
                        return Err(
                            "FRAUD_EVIDENCE_REJECTED: uncommitted pair with culprit broke anti-symmetry"
                                .into(),
                        );
                    }
                } else {
                    return Err(
                        "FRAUD_EVIDENCE_REJECTED: missing pairwise_seed_commitments to resolve silent culprit"
                            .into(),
                    );
                }

                for &other in &signer_set {
                    if other == culprit_id || other <= id {
                        continue;
                    }
                    let other_pkt = &dispute_packets[&other];
                    let e_ab = pkt
                        .attestation
                        .pairwise_mask_evals
                        .get(&other)
                        .copied()
                        .ok_or("FRAUD_EVIDENCE_REJECTED: missing peer pairwise_mask_eval")?;
                    let e_ba = other_pkt
                        .attestation
                        .pairwise_mask_evals
                        .get(&id)
                        .copied()
                        .ok_or("FRAUD_EVIDENCE_REJECTED: missing reciprocal pairwise_mask_eval")?;
                    if Fq6(e_ab).add(Fq6(e_ba)) != Fq6::ZERO {
                        return Err(
                            "FRAUD_EVIDENCE_REJECTED: honest pair mask eval sum non-zero".into(),
                        );
                    }
                }

                let share_com = state
                    .share_commitments
                    .get(&id)
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing share commitment")?;
                let nonce_com = nonce_commitments
                    .get(&id)
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing nonce commitment")?;
                let eval_arr = agreed_blinded_evals
                    .get(&id)
                    .copied()
                    .ok_or("FRAUD_EVIDENCE_REJECTED: missing blinded_eval for honest signer")?;
                let stmt = ZkSignDisputeStatementV4 {
                    key_slot_tag: key_slot.tag_byte(),
                    epoch,
                    bundle_id,
                    node_id: id,
                    slot_idx,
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
                if pkt.zk_sign_dispute_proof.is_empty()
                    || pkt.zk_sign_dispute_proof.len() > MAX_SIGN_DISPUTE_PROOF_BYTES
                {
                    return Err(
                        "FRAUD_EVIDENCE_REJECTED: empty or oversized ZkSignDisputeProofV4".into(),
                    );
                }
                verify_zk_sign_dispute_v4(&stmt, &pkt.zk_sign_dispute_proof)?;
            }
            let _ = (
                slot_w1_digest,
                expand_a,
                high_bits_adjacent_count,
                high_bits_vec,
                mat_vec_mul,
                pk_decode,
                poly_mul,
                w1_decode,
                inv_mod_q,
                lagrange_coefficients,
                MLDSA_D,
                K,
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::{Poly, L};
    use crate::signer::ThresholdSigShareBundle;
    use fips204::traits::KeyGen;

    /// Generates a valid canonical FIPS 203 `ML-KEM-768` keypair `(ek, dk)` from a seed byte.
    pub(crate) fn test_ml_kem_768_keypair(seed: u8) -> (Vec<u8>, Vec<u8>) {
        let (ek, dk) =
            qtn_zk::ml_kem_768_keygen_from_seed([seed; 32], [seed.wrapping_add(0x5A); 32]);
        (ek.to_vec(), dk.to_vec())
    }

    #[test]
    fn ml_kem_768_ek_validation_checks_length_and_modulus_3329() {
        let (valid, _) = test_ml_kem_768_keypair(0x42);
        assert!(validate_ml_kem_768_ek(&valid).is_ok());

        // Short key rejected.
        assert!(validate_ml_kem_768_ek(&valid[..1_183]).is_err());

        // Coefficient == 3329 (0xD01) at c0 rejected.
        let mut bad_c0 = valid.clone();
        bad_c0[0] = (ML_KEM_MODULUS & 0xFF) as u8;
        bad_c0[1] = (bad_c0[1] & 0xF0) | ((ML_KEM_MODULUS >> 8) as u8);
        assert!(validate_ml_kem_768_ek(&bad_c0).is_err());

        // Coefficient == 4095 (0xFFF) at c1 rejected.
        let mut bad_c1 = valid;
        bad_c1[1] |= 0xF0;
        bad_c1[2] = 0xFF;
        assert!(validate_ml_kem_768_ek(&bad_c1).is_err());
    }

    #[test]
    fn signing_fraud_evidence_verifies_equivocation_and_rejects_duplicates_or_forgeries() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x55u8; 32]);
        let (other_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0x66u8; 32]);
        let pk_bytes = pk.into_bytes();
        let sk_bytes = sk.into_bytes();

        let sh = ThresholdSigShareBundle {
            node_id: 2,
            bundle_id: 77,
            masked_z_shares: vec![[Poly::ZERO; L]],
        };
        let b1 =
            WireSigShareBundle::from_signed(&sh, &[1, 2, 3], b"tbs-A", &[], &[], &[], &sk_bytes)
                .unwrap();
        let b2 =
            WireSigShareBundle::from_signed(&sh, &[1, 2, 3], b"tbs-B", &[], &[], &[], &sk_bytes)
                .unwrap();

        let valid_ev = SigningFraudEvidence::BundleEquivocation {
            node_id: 2,
            bundle_a: b1.clone(),
            signer_set_a: vec![1, 2, 3],
            tbs_a: ByteBuf::from(b"tbs-A".to_vec()),
            bundle_b: b2,
            signer_set_b: vec![1, 2, 3],
            tbs_b: ByteBuf::from(b"tbs-B".to_vec()),
        };
        let bytes = cbor2::to_canonical_vec(&valid_ev).unwrap();
        assert!(verify_signing_fraud_evidence(77, &pk_bytes, &bytes).is_ok());
        assert!(verify_signing_fraud_evidence(77, &other_pk.into_bytes(), &bytes).is_err());
        assert!(verify_signing_fraud_evidence(78, &pk_bytes, &bytes).is_err());

        let dup_ev = SigningFraudEvidence::BundleEquivocation {
            node_id: 2,
            bundle_a: b1.clone(),
            signer_set_a: vec![1, 2, 3],
            tbs_a: ByteBuf::from(b"tbs-A".to_vec()),
            bundle_b: b1,
            signer_set_b: vec![3, 2, 1],
            tbs_b: ByteBuf::from(b"tbs-A".to_vec()),
        };
        let dup_bytes = cbor2::to_canonical_vec(&dup_ev).unwrap();
        assert!(verify_signing_fraud_evidence(77, &pk_bytes, &dup_bytes)
            .unwrap_err()
            .contains("not equivocation"));
    }

    #[test]
    fn compute_slash_amount_is_pure_integer_and_bounded() {
        assert_eq!(compute_slash_amount_uqtn(0, 5_000), 0);
        assert_eq!(compute_slash_amount_uqtn(100, 0), 0);
        assert_eq!(compute_slash_amount_uqtn(1, 1_000), 1);
        assert_eq!(compute_slash_amount_uqtn(100_000_000, 2_500), 25_000_000);
        assert_eq!(compute_slash_amount_uqtn(100_000_000, 20_000), 100_000_000);
    }
}

impl CommitteeEpochState {
    /// Deterministic context for the isolated fixture without signed genesis.
    /// Real consent also authenticates prospective recipients and their keys.
    pub fn simulation_rotation_id(
        &self,
        chain: &str,
        seq: u64,
        members: &BTreeMap<NodeId, AccountId>,
        threshold: usize,
    ) -> Result<ByteArray<32>, String> {
        Ok(ByteArray::new(qtn_zk::threshold::hash(
            "SimulationRotation",
            &(
                chain,
                self.key_slot.tag_byte(),
                &self.public_key_bytes,
                self.epoch,
                seq,
                &self.members,
                members,
                threshold,
            ),
        )?))
    }
}
