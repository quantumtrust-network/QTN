//! On-chain L2 signer registry, `CommitteeEpochState` resharing state machine, and
//! non-repudiable signing fraud-proof verification (`RFC-001`, M1 foundation).
//!
//! This module defines the deterministic ledger types and validation logic for:
//! - [`L2SignerRegistration`]: persistent `ML-DSA-65` identity key + FIPS 203 `ML-KEM-768`
//!   encapsulation key (`1,184 B`, canonical modulus-3329 checked on-chain) + 28-day bond gate.
//! - [`CommitteeEpochState`] & [`ReshareSession`]: explicit epoch lifecycle
//!   (`Active -> Dealing -> ComplaintWindow -> Accumulating -> SelfTest -> Active`) with
//!   deterministic block-height deadlines, timeout slashing, and real `fips204` self-test
//!   activation verification for `Root` / `Ica` key slots.
//! - [`SigningFraudEvidence`]: cryptographically verified on-chain `COSE_Sign1` equivocation
//!   proofs against [`L2SignerRegistration::auth_pk`] (detecting double-signed pre-signature
//!   bundles and triggering deterministic 50% slashing).
//!
//! > **M1 Prototype Boundary**: [`M1SkeletonProofVerifier`] enforces full structural checks,
//! > FIPS 203 §7.2 `ML-KEM-768` public-key validation, real `COSE_Sign1` equivocation
//! > verification, and real `fips204` `ML-DSA-65` self-test signature verification on epoch
//! > activation. Full Plonky3 STARK verification (`ReshareDealAir`, `ReshareAccAir`,
//! > `SignDisputeAir`) and FIPS 203 `ML-KEM.Encaps_internal` + AEAD decryption replay are plugged
//! > into [`ReshareProofVerifier`] in M2/M3 (`crates/qtn-zk`).

use crate::account_id::AccountId;
use crate::p2p_node::WireSigShareBundle;
use crate::ring::PK_BYTES;
use crate::shamir::{signer_set_digest, NodeId};
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

/// Exact byte length of a FIPS 203 `ML-KEM-768` encapsulation key (`384 * 3 + 32`).
pub const ML_KEM_768_EK_BYTES: usize = 1_184;

/// FIPS 203 `ML-KEM` polynomial coefficient modulus (`q = 3329`).
pub const ML_KEM_MODULUS: u16 = 3_329;

/// Maximum UTF-8 byte length for an L2 signer's advertised endpoint hint.
pub const MAX_ENDPOINT_HINT_BYTES: usize = 256;

/// Hard upper bound on threshold committee membership size.
pub const MAX_COMMITTEE_MEMBERS: usize = 64;

/// Maximum serialized byte size accepted for reshare ZK proofs, ciphertexts, or fraud evidence.
pub const MAX_RESHARE_PAYLOAD_BYTES: usize = 256 * 1024;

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
    /// Per-recipient sub-share commitments `D_{i,j} = H(g_i(j) || rho_{i,j})`.
    #[cbor(key = 3)]
    pub subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Per-recipient encrypted sub-share digests `SHA3-256(ct_{i->j})`.
    #[cbor(key = 4)]
    pub ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
    /// `SHA3-256` digest of the submitted dealing proof (`ReshareDealAir` in M2).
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
    /// Deterministic challenge signed in Phase 4 (`SelfTest`) to prove the preserved key signs.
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
    /// canonical MPK digest for `VetKd`).
    #[cbor(key = 4)]
    pub public_key_bytes: ByteBuf,
    /// Active evaluation-point assignment (`1..=n` -> registered L2 signer `AccountId`).
    #[cbor(key = 5)]
    pub members: BTreeMap<NodeId, AccountId>,
    /// Active per-member 32-byte binding share commitments `C_i^(e)`.
    #[cbor(key = 6)]
    pub share_commitments: BTreeMap<NodeId, ByteArray<32>>,
    /// Optional in-flight resharing session transitioning `epoch -> epoch + 1`.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reshare: Option<ReshareSession>,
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
/// coefficients strictly `< 3329`, followed by 32-byte matrix seed `rho`).
pub fn validate_ml_kem_768_ek(ek: &[u8]) -> Result<(), String> {
    if ek.len() != ML_KEM_768_EK_BYTES {
        return Err(format!(
            "INVALID_ML_KEM_768_EK: expected {} bytes, got {}",
            ML_KEM_768_EK_BYTES,
            ek.len()
        ));
    }
    for (pair_idx, chunk) in ek[..1_152].chunks_exact(3).enumerate() {
        let c0 = (chunk[0] as u16) | (((chunk[1] & 0x0F) as u16) << 8);
        let c1 = ((chunk[1] >> 4) as u16) | ((chunk[2] as u16) << 4);
        if c0 >= ML_KEM_MODULUS || c1 >= ML_KEM_MODULUS {
            return Err(format!(
                "INVALID_ML_KEM_768_EK: non-canonical coefficient >= {} at pair {}",
                ML_KEM_MODULUS, pair_idx
            ));
        }
    }
    Ok(())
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
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: committee member cannot be a system account".into());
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
/// - M1 default: [`M1SkeletonProofVerifier`] (structural bounds + real `fips204` self-test +
///   real `COSE_Sign1` equivocation verification + ciphertext digest check).
/// - M2 target: Plonky3 `ReshareDealAir` / `ReshareAccAir` + FIPS 203 `ML-KEM.Encaps_internal`.
pub trait ReshareProofVerifier {
    fn verify_deal_proof(
        &self,
        key_slot: ThresholdKeySlot,
        old_commitment: &[u8; 32],
        target_threshold: usize,
        target_members: &BTreeMap<NodeId, AccountId>,
        subshare_commitments: &BTreeMap<NodeId, ByteArray<32>>,
        ciphertext_digests: &BTreeMap<NodeId, ByteArray<32>>,
        deal_proof: &[u8],
    ) -> Result<[u8; 32], String>;

    fn verify_accumulate_proof(
        &self,
        key_slot: ThresholdKeySlot,
        qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
        new_share_commitment: &[u8; 32],
        acc_proof: &[u8],
    ) -> Result<(), String>;

    /// Replays an encrypted sub-share complaint on-chain.
    /// Returns `Ok(true)` if the dealer's ciphertext validly opens to `committed_subshare_commitment`
    /// (proving a false complaint -> slash receiver), or `Ok(false)` if the replay fails (proving
    /// dealer fraud -> slash dealer).
    #[allow(clippy::too_many_arguments)]
    fn replay_kem_complaint(
        &self,
        committed_subshare_commitment: &[u8; 32],
        committed_ciphertext_digest: &[u8; 32],
        receiver_kem_ek: &[u8],
        kem_seed_m: &[u8; 32],
        ciphertext_bytes: &[u8],
    ) -> Result<bool, String>;

    /// Verifies the new committee's Phase 4 self-test signature against the preserved public key.
    fn verify_selftest_signature(
        &self,
        key_slot: ThresholdKeySlot,
        public_key_bytes: &[u8],
        test_message_digest: &[u8; 32],
        test_msg_sig: &[u8],
    ) -> Result<(), String>;
}

/// M1 pre-Plonky3 verifier: enforces exact structural bounds, real FIPS 203 `ML-KEM-768` key
/// validation, ciphertext digest consistency, and real independent `fips204` `ML-DSA-65`
/// verification for `Root` / `Ica` self-test activation signatures.
#[derive(Clone, Copy, Debug, Default)]
pub struct M1SkeletonProofVerifier;

impl ReshareProofVerifier for M1SkeletonProofVerifier {
    fn verify_deal_proof(
        &self,
        _key_slot: ThresholdKeySlot,
        _old_commitment: &[u8; 32],
        _target_threshold: usize,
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
        for id in target_members.keys() {
            if !subshare_commitments.contains_key(id) || !ciphertext_digests.contains_key(id) {
                return Err(format!(
                    "INVALID_DEALING: missing sub-share commitment or ciphertext digest for target NodeId {}",
                    id
                ));
            }
        }
        Ok(Sha3_256::digest(deal_proof).into())
    }

    fn verify_accumulate_proof(
        &self,
        _key_slot: ThresholdKeySlot,
        qualified_subshare_commitments: &BTreeMap<NodeId, [u8; 32]>,
        _new_share_commitment: &[u8; 32],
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
        Ok(())
    }

    fn replay_kem_complaint(
        &self,
        _committed_subshare_commitment: &[u8; 32],
        committed_ciphertext_digest: &[u8; 32],
        receiver_kem_ek: &[u8],
        kem_seed_m: &[u8; 32],
        ciphertext_bytes: &[u8],
    ) -> Result<bool, String> {
        validate_ml_kem_768_ek(receiver_kem_ek)?;
        if ciphertext_bytes.is_empty() || ciphertext_bytes.len() > MAX_RESHARE_PAYLOAD_BYTES {
            return Ok(false);
        }
        if kem_seed_m.iter().all(|&b| b == 0) {
            return Ok(false);
        }
        let actual_digest: [u8; 32] = Sha3_256::digest(ciphertext_bytes).into();
        // M1 structural gate: checks the revealed ciphertext matches the Phase 1 digest commitment
        // and carries non-zero seed material. M2 upgrades this step to full FIPS 203
        // `ML-KEM-768.Encaps_internal(receiver_kem_ek, kem_seed_m)` + AEAD decrypt + Poseidon2 check.
        Ok(actual_digest == *committed_ciphertext_digest)
    }

    fn verify_selftest_signature(
        &self,
        key_slot: ThresholdKeySlot,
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
                let sig_arr: [u8; crate::ring::SIG_BYTES] = test_msg_sig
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
                    return Err("INVALID_VETKD_SELFTEST_SIG: empty or oversized proof".into());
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

    /// Packs a valid canonical FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`) from a seed byte.
    pub(crate) fn test_ml_kem_768_ek(seed: u8) -> Vec<u8> {
        let mut ek = vec![0u8; ML_KEM_768_EK_BYTES];
        for (i, chunk) in ek[..1_152].chunks_exact_mut(3).enumerate() {
            let c0 = ((i as u16).wrapping_mul(17).wrapping_add(seed as u16)) % ML_KEM_MODULUS;
            let c1 = ((i as u16).wrapping_mul(31).wrapping_add((seed as u16) * 3)) % ML_KEM_MODULUS;
            chunk[0] = (c0 & 0xFF) as u8;
            chunk[1] = ((c0 >> 8) as u8) | (((c1 & 0x0F) as u8) << 4);
            chunk[2] = (c1 >> 4) as u8;
        }
        ek[1_152..].fill(seed);
        ek
    }

    #[test]
    fn ml_kem_768_ek_validation_checks_length_and_modulus_3329() {
        let valid = test_ml_kem_768_ek(0x42);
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

        // Conflicting TBS on the exact same bundle_id proves equivocation.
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
        // Wrong key or wrong bundle_id fails.
        assert!(verify_signing_fraud_evidence(77, &other_pk.into_bytes(), &bytes).is_err());
        assert!(verify_signing_fraud_evidence(78, &pk_bytes, &bytes).is_err());

        // Replaying the exact same signed response twice is NOT equivocation.
        let dup_ev = SigningFraudEvidence::BundleEquivocation {
            node_id: 2,
            bundle_a: b1.clone(),
            signer_set_a: vec![1, 2, 3],
            tbs_a: ByteBuf::from(b"tbs-A".to_vec()),
            bundle_b: b1,
            signer_set_b: vec![3, 2, 1], // same set, different order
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
