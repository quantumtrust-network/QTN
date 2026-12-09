//! On-chain L2 signer registry, `CommitteeEpochState` resharing state machine, Plonky3 ZK-VSR
//! proof verification, FIPS 203 `ML-KEM-768` dispute replay, and non-repudiable signing
//! fraud-proof verification (`RFC-001` M1 + M2).
//!
//! This module defines the deterministic ledger types and cryptographic verifiers for:
//! - [`L2SignerRegistration`]: persistent `ML-DSA-65` identity key + FIPS 203 `ML-KEM-768`
//!   encapsulation key (`1,184 B`, canonical modulus-3329 checked via `fips203`) + 28-day bond gate.
//! - [`CommitteeEpochState`] & [`ReshareSession`]: explicit epoch lifecycle
//!   (`Active -> Dealing -> ComplaintWindow -> Accumulating -> SelfTest -> Active`) with
//!   deterministic block-height deadlines, timeout slashing, and real cryptographic activation gates.
//! - [`Plonky3ReshareProofVerifier`]: verifies real Plonky3 zero-knowledge STARK proofs
//!   (`ReshareDealAir`, `ReshareAccAir` over Goldilocks + Poseidon2 for BOTH `ML-DSA-65` mod `q`
//!   and `PQ-vetKD` mod `Q_C`), replays FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305`
//!   delivery complaints deterministically on-chain, verifies independent `fips204` `ML-DSA-65`
//!   self-test signatures for `Root`/`Ica`, and verifies threshold `ML-DSA-65` quorum self-test
//!   attestations ([`VetKdSelfTestAttestation`]) for `VetKd`.
//! - [`SigningFraudEvidence`] & [`verify_sign_dispute_proof`]: cryptographically verified on-chain
//!   `COSE_Sign1` bundle-equivocation proofs and Plonky3 `SignDisputeAir` share-consistency checks.

use crate::account_id::AccountId;
use crate::fast_plane::{Poly64, Q_C};
use crate::p2p_node::WireSigShareBundle;
use crate::pq_vetkd::K_IBE;
use crate::ring::{Poly, L, PK_BYTES, Q, SIG_BYTES};
use crate::shamir::{signer_set_digest, NodeId};
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use qtn_zk::{
    compute_share_commitment, compute_subshare_commitment, replay_subshare_complaint,
    verify_reshare_accumulate, verify_reshare_deal, verify_sign_dispute, ReshareAccStatement,
    ReshareDealStatement, ShareProfile, SignDisputeStatement, MLDSA_COEFFS, VETKD_COEFFS,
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

/// Maximum serialized byte size accepted for reshare ZK proofs, ciphertexts, or fraud evidence
/// (`512 KiB`, comfortably accommodating `128`-bit ZK-hiding Plonky3 STARK proofs for both
/// `ML-DSA-65` and `PQ-vetKD` committees up to 16+ members).
pub const MAX_RESHARE_PAYLOAD_BYTES: usize = 512 * 1024;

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

/// Domain-separated `ML-DSA-65` context string for Phase 4 resharing self-test signatures.
pub const RESHARE_SELFTEST_SIG_CTX: &[u8] = b"qtn-reshare-selftest-v1";

/// Domain-separated `ML-DSA-65` context string for `PQ-vetKD` Phase 4 quorum self-test attestations.
pub const VETKD_SELFTEST_SIG_CTX: &[u8] = b"qtn-vetkd-selftest-v1";

/// Slash fraction (`10%`, basis points) for reshare dealing or accumulation liveness timeouts.
pub const SLASH_BPS_RESHARE_TIMEOUT: u64 = 1_000;

/// Slash fraction (`25%`, basis points) for invalid ciphertext, complaint timeout, or false complaint.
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

/// On-chain epoch state for one managed threshold key slot (`Root`, `Ica`, or `VetKd`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CommitteeEpochState {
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

/// Converts a `PQ-vetKD` share pair `(s0_share, s1_share)` into `5,120` canonical `u64` coeffs `< Q_C`.
pub fn vetkd_share_to_u64(s0: &[Poly64; K_IBE], s1: &[Poly64; K_IBE]) -> Vec<u64> {
    let mut out = Vec::with_capacity(VETKD_COEFFS);
    for p in s0.iter().chain(s1.iter()) {
        for &c in &p.0 {
            out.push(crate::fast_plane::mod_qc(c as i128) as u64);
        }
    }
    out
}

/// Converts `5,120` canonical `u64` coefficients `< Q_C` back into `([Poly64; K_IBE], [Poly64; K_IBE])`.
pub fn vetkd_share_from_u64(
    coeffs: &[u64],
) -> Result<([Poly64; K_IBE], [Poly64; K_IBE]), String> {
    if coeffs.len() != VETKD_COEFFS {
        return Err(format!(
            "INVALID_VETKD_SHARE_LEN: expected {}, got {}",
            VETKD_COEFFS,
            coeffs.len()
        ));
    }
    for &c in coeffs {
        if c >= Q_C as u64 {
            return Err("NON_CANONICAL_VETKD_COEFF".into());
        }
    }
    let s0: [Poly64; K_IBE] = core::array::from_fn(|i| {
        Poly64(
            coeffs[i * 256..(i + 1) * 256]
                .iter()
                .map(|&v| v as i64)
                .collect(),
        )
    });
    let s1: [Poly64; K_IBE] = core::array::from_fn(|i| {
        let base = (K_IBE + i) * 256;
        Poly64(coeffs[base..base + 256].iter().map(|&v| v as i64).collect())
    });
    Ok((s0, s1))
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

/// Computes the canonical Poseidon2 active share commitment `C_i^(e)` for a `PQ-vetKD` replica.
pub fn compute_vetkd_share_commitment(
    epoch: u64,
    node_id: NodeId,
    s0_share: &[Poly64; K_IBE],
    s1_share: &[Poly64; K_IBE],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let coeffs = vetkd_share_to_u64(s0_share, s1_share);
    compute_share_commitment(
        ThresholdKeySlot::VetKd.tag_byte(),
        ShareProfile::VetKd,
        epoch,
        node_id,
        &coeffs,
        salt,
    )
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
    if proof_bytes.is_empty() || proof_bytes.len() > MAX_RESHARE_PAYLOAD_BYTES {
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

/// Validates that `members` has contiguous `1..=n` Shamir evaluation points (`2 <= threshold <= n`),
/// distinct non-reserved `AccountId`s, and `n <= MAX_COMMITTEE_MEMBERS`.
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
    for expected_id in 1..=(n as u32) {
        let Some(&acct) = members.get(&expected_id) else {
            return Err(format!(
                "INVALID_COMMITTEE_MEMBERS: expected contiguous NodeId 1..={}, missing {}",
                n, expected_id
            ));
        };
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

/// Derives the deterministic Phase 4 self-test challenge signed by the new committee before
/// activating `target_epoch`.
pub fn compute_reshare_selftest_digest(
    chain_id: &str,
    key_slot: ThresholdKeySlot,
    target_epoch: u64,
    attempt: u32,
    block_entropy: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-RESHARE-SELFTEST-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update([key_slot.tag_byte()]);
    h.update(target_epoch.to_be_bytes());
    h.update(attempt.to_be_bytes());
    h.update(block_entropy);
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
        if deal_proof.is_empty() || deal_proof.len() > MAX_RESHARE_PAYLOAD_BYTES {
            return Err(format!(
                "INVALID_DEAL_PROOF: length {} outside 1..={}",
                deal_proof.len(),
                MAX_RESHARE_PAYLOAD_BYTES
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

        let stmt = ReshareDealStatement {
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
        if acc_proof.is_empty() || acc_proof.len() > MAX_RESHARE_PAYLOAD_BYTES {
            return Err(format!(
                "INVALID_ACC_PROOF: length {} outside 1..={}",
                acc_proof.len(),
                MAX_RESHARE_PAYLOAD_BYTES
            ));
        }
        let stmt = ReshareAccStatement {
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
        if ciphertext_bytes.is_empty() || ciphertext_bytes.len() > MAX_RESHARE_PAYLOAD_BYTES {
            validate_ml_kem_768_ek(receiver_kem_ek)?;
            return Ok(false);
        }
        replay_subshare_complaint(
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

/// Cryptographically verifies `evidence` for `(bundle_id, culprit_auth_pk)`.
pub fn verify_signing_fraud_evidence(
    bundle_id: u64,
    culprit_auth_pk: &[u8; PK_BYTES],
    evidence_bytes: &[u8],
) -> Result<(), String> {
    if evidence_bytes.is_empty() || evidence_bytes.len() > MAX_RESHARE_PAYLOAD_BYTES {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring::{Poly, K, L};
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
            masked_blind_shares: vec![[Poly::ZERO; K]],
        };
        let b1 = WireSigShareBundle::from_signed(&sh, &[1, 2, 3], b"tbs-A", &sk_bytes).unwrap();
        let b2 = WireSigShareBundle::from_signed(&sh, &[1, 2, 3], b"tbs-B", &sk_bytes).unwrap();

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
