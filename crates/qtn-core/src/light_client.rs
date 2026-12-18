//! Light-client verification of Clean-Slate `V8` unified state proofs (`RFC-002`) served by
//! `GET /chain/account/{id}/proof` and `GET /chain/state/proof`.
//!
//! A bundle is accepted only if all four links of the chain of custody hold:
//! 1. the state key derives deterministically via `Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`
//!    and (for inclusion proofs) the decoded record hashes/matches the committed `QtnStateDb` value,
//! 2. the `V8StateProof` (inclusion or adjacent-key exclusion) verifies against `stateRootHex`,
//! 3. the block header fields (`stateRootHex`, `blockMmbRootHex`, `ctMmbRootHex`, and accounting)
//!    recompute the `V8` `blockStateRootHex`, and
//! 4. the 43-of-64 fast-plane `BlockFinality` signature over `(height, block_state_root)` verifies
//!    under the consensus public key.

use crate::block::{
    verify_tx_inclusion_proof, CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload,
    L1LandmarkAuthProof, L1LandmarkRecord, SimplexAncestryProof, SimplexHeader,
    SIMPLEX_HEADER_VERSION,
};
use crate::chain_kernel::{
    bft_quorum, derive_onchain_randomness, derive_strong_beacon_round_randomness, AccountId,
    AccountState, FinalizedPublicBlock, SignedPasskeyTx, StateRootInputs, SystemPrimitivePayload,
};
use crate::committee::{
    qtn_mldsa65_namespaced_payload, QTN_COMMONWARE_MLDSA65_CTX, QTN_SIMPLEX_BASE_NAMESPACE,
};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::{evaluate_subtree_inclusion_proof, Hash256};
use crate::ring::{ct_eq_bytes, PK_BYTES, SIG_BYTES};
use crate::state_delta::{
    acct_state_key, beacon_round_state_key, decode_state_db_entry, encode_acct_value,
    global_state_key, tsa_digest_state_key, verify_standalone_v8_state_proof,
    BeaconNamespaceEntry, DecodedStateEntry, StrongBeaconRecord, V8StateProof,
};
use crate::system_ops::SystemOp;
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as FipsVerifier};
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeSet;

/// A successfully verified account proof.
#[derive(Clone, Debug)]
pub struct VerifiedAccountProof {
    pub account: AccountState,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    /// `false` = the consensus key was taken from the bundle itself (trust on first use).
    pub consensus_pk_pinned: bool,
}

/// A successfully verified unified `V8` state inclusion or exclusion proof.
#[derive(Clone, Debug)]
pub struct VerifiedV8StateProof {
    pub state_key: Hash256,
    pub entry: Option<DecodedStateEntry>,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, String> {
    v.get(name)
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: missing field '{}'", name))
}

fn str_field<'a>(v: &'a Value, name: &str) -> Result<&'a str, String> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be a string", name))
}

fn u64_field(v: &Value, name: &str) -> Result<u64, String> {
    field(v, name)?
        .as_u64()
        .ok_or_else(|| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be an unsigned integer", name))
}

fn hex_field(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    hex::decode(str_field(v, name)?)
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: '{}' is not hex: {}", name, e))
}

fn hash_field(v: &Value, name: &str) -> Result<Hash256, String> {
    hex_field(v, name)?
        .try_into()
        .map_err(|_| format!("ACCOUNT_PROOF_MALFORMED: '{}' must be 32 bytes", name))
}

fn cbor_field<T: serde::de::DeserializeOwned>(v: &Value, name: &str) -> Result<T, String> {
    cbor2::from_slice(&hex_field(v, name)?)
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: '{}' CBOR decode failed: {}", name, e))
}

fn verify_v8_block_and_finality(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<(String, u64, u64, Hash256, Hash256, Hash256, bool), String> {
    let blk = field(bundle, "block")?;
    let state_root = hash_field(blk, "stateRootHex")?;
    let block_mmb_root = hash_field(blk, "blockMmbRootHex")?;
    let ct_mmb_root = hash_field(blk, "ctMmbRootHex")?;
    let chain_id = str_field(blk, "chainId")?.to_string();
    let height = u64_field(blk, "height")?;
    let timestamp_unix_ms = u64_field(blk, "timestampUnixMs")?;
    let (prev, txs, pending, receipts) = (
        hash_field(blk, "prevBlockHashHex")?,
        hash_field(blk, "txMerkleRootHex")?,
        hash_field(blk, "pendingSyscallsRootHex")?,
        hash_field(blk, "receiptsRootHex")?,
    );
    let (system_ops_root, block_entropy, accounting_root) = (
        hash_field(blk, "systemOpsRootHex")?,
        hash_field(blk, "blockEntropyHex")?,
        hash_field(blk, "accountingRootHex")?,
    );
    let block_state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
        chain_id: &chain_id,
        height,
        timestamp_unix_ms,
        prev_block_hash: &prev,
        state_root: &state_root,
        block_mmb_root: &block_mmb_root,
        ct_mmb_root: &ct_mmb_root,
        tx_merkle_root: &txs,
        pending_syscalls_root: &pending,
        receipts_root: &receipts,
        total_supply_uqtn: u64_field(blk, "totalSupplyUqtn")?,
        cumulative_burned_uqtn: u64_field(blk, "cumulativeBurnedUqtn")?,
        total_gas_supply: u64_field(blk, "totalGasSupply")?,
        gas_mint_rate_uqtn: u64_field(blk, "gasMintRateUqtn")?,
        reserve_rate_uqtn: u64_field(blk, "reserveRateUqtn")?,
        gas_refunded: u64_field(blk, "gasRefunded")?,
        emission_slots: u64_field(blk, "emissionSlots")?,
        system_ops_root: &system_ops_root,
        block_entropy: &block_entropy,
        accounting_root: &accounting_root,
    });
    if !ct_eq_bytes(&block_state_root, &hash_field(blk, "blockStateRootHex")?) {
        return Err("ACCOUNT_PROOF_INVALID: block fields do not recompute blockStateRootHex".into());
    }

    let pk: ConsensusPublicKey = cbor_field(bundle, "consensusPublicKeyCborHex")?;
    let digest = pk.digest();
    if let Some(pin) = pinned_consensus_pk_digest {
        if !ct_eq_bytes(pin, &digest) {
            return Err(format!(
                "ACCOUNT_PROOF_UNTRUSTED_KEY: consensus key digest {} does not match the pinned {}",
                hex::encode(digest),
                hex::encode(pin)
            ));
        }
    }
    let sig: ConsensusBlockSignature = cbor_field(bundle, "finalitySignatureCborHex")?;
    if sig.block_height != height || !ct_eq_bytes(&*sig.state_root, &block_state_root) {
        return Err("ACCOUNT_PROOF_INVALID: finality signature covers a different block".into());
    }
    if !sig.verify_for(&pk, ConsensusPurpose::BlockFinality) {
        return Err("ACCOUNT_PROOF_INVALID: 43-of-64 BlockFinality signature does not verify".into());
    }
    Ok((
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        digest,
        pinned_consensus_pk_digest.is_some(),
    ))
}

/// Verifies an account-proof bundle (the JSON body of `GET /chain/account/{id}/proof`) against the
/// Clean-Slate `V8` unified `state_root` and `block_state_root`.
pub fn verify_account_proof_json(
    bundle: &Value,
    expected_account: Option<&AccountId>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedAccountProof, String> {
    let account: AccountState = cbor_field(bundle, "accountCborHex")?;
    let claimed: AccountId = str_field(bundle, "accountId")?
        .parse()
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: accountId: {}", e))?;
    if account.account_id != claimed {
        return Err("ACCOUNT_PROOF_INVALID: account CBOR belongs to a different AccountId".into());
    }
    if let Some(expected) = expected_account {
        if *expected != claimed {
            return Err(format!(
                "ACCOUNT_PROOF_INVALID: proof is for {}, expected {}",
                claimed, expected
            ));
        }
    }
    if account.credentials.iter().any(|(cid, cred)| cid != &cred.cred_id) {
        return Err("ACCOUNT_PROOF_INVALID: credential map key does not match cred_id".into());
    }
    let state_hash = account.canonical_hash();
    if !ct_eq_bytes(&state_hash, &hash_field(bundle, "accountStateHashHex")?) {
        return Err(
            "ACCOUNT_PROOF_INVALID: account CBOR does not hash to accountStateHashHex".into(),
        );
    }

    let (
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    ) = verify_v8_block_and_finality(bundle, pinned_consensus_pk_digest)?;

    let expected_key = acct_state_key(&claimed);
    if let Some(key_val) = bundle.get("stateKeyHex") {
        let reported_key: Hash256 = hex::decode(
            key_val
                .as_str()
                .ok_or("ACCOUNT_PROOF_MALFORMED: stateKeyHex must be a string")?,
        )
        .map_err(|e| format!("ACCOUNT_PROOF_MALFORMED: stateKeyHex: {e}"))?
        .try_into()
        .map_err(|_| "ACCOUNT_PROOF_MALFORMED: stateKeyHex must be 32 bytes".to_string())?;
        if !ct_eq_bytes(&reported_key, &expected_key) {
            return Err("ACCOUNT_PROOF_INVALID: stateKeyHex does not match ACCT V8 key".into());
        }
    }
    let expected_encoded = encode_acct_value(&account)?;
    let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
    let proven_bytes = verify_standalone_v8_state_proof(&proof, &expected_key, &state_root)?
        .ok_or("ACCOUNT_PROOF_INVALID: exclusion proof supplied for existing account")?;
    if !ct_eq_bytes(proven_bytes, &expected_encoded) {
        return Err("ACCOUNT_PROOF_INVALID: proven state value does not match account CBOR".into());
    }

    Ok(VerifiedAccountProof {
        account,
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

/// Verifies a unified `V8` state inclusion or exclusion proof bundle (`GET /chain/state/proof`).
pub fn verify_v8_state_proof_json(
    bundle: &Value,
    expected_state_key: Option<&Hash256>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedV8StateProof, String> {
    let state_key = hash_field(bundle, "stateKeyHex")?;
    if let Some(exp) = expected_state_key {
        if !ct_eq_bytes(exp, &state_key) {
            return Err("V8_STATE_PROOF_INVALID: stateKeyHex does not match expected key".into());
        }
    }
    let (
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    ) = verify_v8_block_and_finality(bundle, pinned_consensus_pk_digest)?;
    let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
    let entry = match verify_standalone_v8_state_proof(&proof, &state_key, &state_root)? {
        Some(raw) => Some(decode_state_db_entry(&state_key, raw)?),
        None => None,
    };
    Ok(VerifiedV8StateProof {
        state_key,
        entry,
        chain_id,
        height,
        timestamp_unix_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

/// Verify the standalone K0 directory against a pinned consensus key and a
/// caller-maintained minimum finalized height. Only the immutable encryption
/// parameters are certified by K. Never take a signer roster from this MPK.
pub fn verify_vetkd_legacy_key_json(
    bundle: &Value,
    chain: &str,
    minimum_height: u64,
    pinned_consensus_pk_digest: &Hash256,
    expected_key: &Hash256,
) -> Result<(u64, crate::pq_vetkd::ValidatedVetKdMpk), String> {
    let proof = verify_v8_state_proof_json(
        bundle,
        Some(&crate::state_delta::global_state_key()),
        Some(pinned_consensus_pk_digest),
    )?;
    let Some(DecodedStateEntry::Global(g)) = proof.entry else {
        return Err("MISSING_VETKD_DIRECTORY".into());
    };
    if proof.chain_id != chain
        || proof.height < minimum_height
        || proof.height != g.height
        || proof.timestamp_unix_ms != g.last_block_timestamp_ms
        || hash_field(bundle, "legacyMasterKeyId")? != *expected_key
        || *g.threshold_accounting.master.master_key_id != *expected_key
    {
        return Err("VETKD_DIRECTORY_MISMATCH".into());
    }
    let bytes = hex_field(bundle, "mpkCborHex")?;
    let raw = qtn_zk::threshold::decode(&bytes, crate::pq_vetkd::VETKD_MPK_B_PACKED_BYTES + 256)?;
    let mpk = crate::pq_vetkd::ValidatedVetKdMpk::try_new(raw)?;
    if mpk.master_key_id() != *expected_key {
        return Err("UNKNOWN_MASTER".into());
    }
    Ok((proof.height, mpk))
}

/// Wire-compatible pure-Rust mirror of `qtn_node::consensus_node::QtnSimplexBlock` allowing
/// offline verification of multi-host `simplex-mldsa65-v1` finality proofs in `qtn-core` and
/// `qtn-cli` with **zero** `commonware-*` dependencies (`R2-TB-04`, `B10`, `B11`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PortableSimplexBlock {
    #[cbor(key = 1)]
    pub epoch: u64,
    #[cbor(key = 2)]
    pub view: u64,
    #[cbor(key = 3)]
    pub parent_view: u64,
    #[cbor(key = 4)]
    pub parent_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub proposer_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 6)]
    pub proposer_account: AccountId,
    #[cbor(key = 7)]
    pub height: u64,
    #[cbor(key = 8)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 9)]
    pub block_entropy: ByteArray<32>,
    #[cbor(key = 10)]
    pub system_ops: Vec<SystemOp>,
    #[cbor(key = 11)]
    pub txs: Vec<SignedPasskeyTx>,
    #[cbor(key = 12)]
    pub expected_block_state_root: ByteArray<32>,
    #[cbor(key = 13)]
    pub expected_header_hash: ByteArray<32>,
    #[cbor(key = 14)]
    #[serde(default)]
    pub randao_reveal: ByteArray<32>,
    #[cbor(key = 15)]
    #[serde(default)]
    pub next_randao_commit: ByteArray<32>,
    #[cbor(key = 16)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 17)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_strong_beacon: Option<StrongBeaconRecord>,
    /// Authoritative `chain_id` committed inside the finalized Simplex block digest (`R2-TB-04`).
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_id: String,
}

impl PortableSimplexBlock {
    /// Exact SHA-256 commitment matching `QtnSimplexBlock::digest()` (`"QTN-SIMPLEX-BLOCK-V1|" || cbor`).
    pub fn digest_of_raw_cbor(raw_cbor: &[u8]) -> Hash256 {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(b"QTN-SIMPLEX-BLOCK-V1|");
        h.update(raw_cbor);
        h.finalize().into()
    }
}

/// Computes the canonical `SHA3-256` trust-pin digest over a sorted multi-host L1 Simplex
/// validator set (`"QTN-SIMPLEX-VALIDATOR-SET-V1|" || n_be32 || pk_0 || ... || pk_{n-1}`).
pub fn compute_simplex_validator_set_digest(sorted_pks: &[[u8; PK_BYTES]]) -> Hash256 {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"QTN-SIMPLEX-VALIDATOR-SET-V1|");
    h.update((sorted_pks.len() as u32).to_be_bytes());
    for pk in sorted_pks {
        h.update(pk);
    }
    h.finalize().into()
}

fn encode_commonware_varint_u64(mut val: u64, out: &mut Vec<u8>) {
    while val >= 0x80 {
        out.push(((val as u8) & 0x7F) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

enum VerifiedSimplexTarget {
    Header(SimplexHeader),
    LegacyBlock(PortableSimplexBlock),
}

impl VerifiedSimplexTarget {
    fn height(&self) -> u64 {
        match self {
            Self::Header(h) => h.height,
            Self::LegacyBlock(b) => b.height,
        }
    }
    fn timestamp_unix_ms(&self) -> u64 {
        match self {
            Self::Header(h) => h.timestamp_unix_ms,
            Self::LegacyBlock(b) => b.timestamp_unix_ms,
        }
    }
    fn block_entropy(&self) -> Hash256 {
        match self {
            Self::Header(h) => *h.block_entropy,
            Self::LegacyBlock(b) => *b.block_entropy,
        }
    }
    fn latest_strong_beacon(&self) -> Hash256 {
        match self {
            Self::Header(h) => *h.latest_strong_beacon,
            Self::LegacyBlock(b) => *b.latest_strong_beacon,
        }
    }
    fn latest_strong_beacon_round(&self) -> u64 {
        match self {
            Self::Header(h) => h.latest_strong_beacon_round,
            Self::LegacyBlock(b) => b.latest_strong_beacon_round,
        }
    }
    fn settled_strong_beacon(&self) -> Option<&StrongBeaconRecord> {
        match self {
            Self::Header(h) => h.settled_strong_beacon.as_ref(),
            Self::LegacyBlock(b) => b.settled_strong_beacon.as_ref(),
        }
    }
    fn block_state_root(&self) -> Hash256 {
        match self {
            Self::Header(h) => *h.block_state_root,
            Self::LegacyBlock(b) => *b.expected_block_state_root,
        }
    }
}

fn verify_simplex_mldsa65_finality(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<(String, VerifiedSimplexTarget, u64, Hash256, bool), String> {
    let chain_id = bundle
        .get("chainId")
        .or_else(|| bundle.get("chain_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("SIMPLEX_PROOF_MALFORMED: missing chainId")?
        .to_string();

    let pks_arr = bundle
        .get("validatorPublicKeysHex")
        .or_else(|| bundle.get("validator_public_keys_hex"))
        .and_then(Value::as_array)
        .ok_or("SIMPLEX_PROOF_MALFORMED: missing validatorPublicKeysHex")?;
    if pks_arr.is_empty() || pks_arr.len() > 1024 {
        return Err("SIMPLEX_PROOF_MALFORMED: invalid validatorPublicKeysHex length".into());
    }
    let mut raw_pks: Vec<[u8; PK_BYTES]> = Vec::with_capacity(pks_arr.len());
    let mut parsed_pks: Vec<ml_dsa_65::PublicKey> = Vec::with_capacity(pks_arr.len());
    for (idx, v) in pks_arr.iter().enumerate() {
        let s = v
            .as_str()
            .ok_or("SIMPLEX_PROOF_MALFORMED: validator public key must be hex string")?;
        let bytes = hex::decode(s)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: validator pk[{idx}] hex: {e}"))?;
        let arr: [u8; PK_BYTES] = bytes
            .try_into()
            .map_err(|_| format!("SIMPLEX_PROOF_MALFORMED: validator pk[{idx}] must be {PK_BYTES} B"))?;
        if idx > 0 && arr <= raw_pks[idx - 1] {
            return Err(
                "SIMPLEX_PROOF_MALFORMED: validatorPublicKeysHex must be strictly sorted and unique"
                    .into(),
            );
        }
        let pk = ml_dsa_65::PublicKey::try_from_bytes(arr)
            .map_err(|_| format!("SIMPLEX_PROOF_INVALID: malformed ML-DSA-65 validator pk[{idx}]"))?;
        raw_pks.push(arr);
        parsed_pks.push(pk);
    }
    let validator_set_digest = compute_simplex_validator_set_digest(&raw_pks);
    if let Some(pin) = pinned_consensus_pk_digest {
        if !ct_eq_bytes(pin, &validator_set_digest) {
            return Err(format!(
                "SIMPLEX_PROOF_UNTRUSTED_KEY: validator set digest {} does not match pinned {}",
                hex::encode(validator_set_digest),
                hex::encode(pin)
            ));
        }
    }

    let (
        target,
        certified_epoch,
        certified_view,
        certified_parent_view,
        certified_height,
        certified_digest,
    ) = if let Some(hdr_hex_str) = bundle
        .get("simplexHeaderCborHex")
        .or_else(|| bundle.get("simplex_header_cbor_hex"))
        .and_then(Value::as_str)
    {
        let raw_hdr = hex::decode(hdr_hex_str)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: simplexHeaderCborHex hex: {e}"))?;
        let target_hdr: SimplexHeader = cbor2::from_slice(&raw_hdr)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: simplexHeaderCborHex CBOR: {e}"))?;
        if target_hdr.version != SIMPLEX_HEADER_VERSION || target_hdr.chain_id != chain_id {
            return Err("SIMPLEX_PROOF_INVALID: SimplexHeader version or chain_id mismatch".into());
        }
        if target_hdr.view <= target_hdr.parent_view {
            return Err("SIMPLEX_PROOF_INVALID: target header view <= parent_view".into());
        }
        let target_digest = SimplexHeader::digest_of_raw_cbor(&raw_hdr);
        if let Some(anc_hex_str) = bundle
            .get("ancestryProofCborHex")
            .or_else(|| bundle.get("ancestry_proof_cbor_hex"))
            .and_then(Value::as_str)
        {
            let raw_anc = hex::decode(anc_hex_str)
                .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: ancestryProofCborHex hex: {e}"))?;
            let anc: SimplexAncestryProof = cbor2::from_slice(&raw_anc)
                .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: ancestryProofCborHex CBOR: {e}"))?;
            if (anc.certified_header.epoch == target_hdr.epoch
                && target_hdr.proposer_validator_idx as usize >= raw_pks.len())
                || (anc.certified_header.proposer_validator_idx as usize) >= raw_pks.len()
                || anc.certified_header.view <= anc.certified_header.parent_view
            {
                return Err("SIMPLEX_PROOF_INVALID: certified header proposer/view invalid".into());
            }
            anc.verify_target(&target_hdr)
                .map_err(|e| format!("SIMPLEX_PROOF_INVALID: {e}"))?;
            let cert_d = anc.certified_header.simplex_digest();
            let ch = &anc.certified_header;
            (
                VerifiedSimplexTarget::Header(target_hdr),
                ch.epoch,
                ch.view,
                ch.parent_view,
                ch.height,
                cert_d,
            )
        } else {
            if target_hdr.proposer_validator_idx as usize >= raw_pks.len() {
                return Err(
                    "SIMPLEX_PROOF_INVALID: target proposer_validator_idx out of bounds".into(),
                );
            }
            let (ep, vw, pvw, ht) = (
                target_hdr.epoch,
                target_hdr.view,
                target_hdr.parent_view,
                target_hdr.height,
            );
            (
                VerifiedSimplexTarget::Header(target_hdr),
                ep,
                vw,
                pvw,
                ht,
                target_digest,
            )
        }
    } else {
        let raw_target = hex::decode(
            bundle
                .get("simplexBlockCborHex")
                .or_else(|| bundle.get("simplex_block_cbor_hex"))
                .and_then(Value::as_str)
                .ok_or(
                    "SIMPLEX_PROOF_MALFORMED: missing simplexHeaderCborHex / simplexBlockCborHex",
                )?,
        )
        .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: simplexBlockCborHex hex: {e}"))?;
        let target_block: PortableSimplexBlock = cbor2::from_slice(&raw_target)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: simplexBlockCborHex CBOR: {e}"))?;
        if target_block.chain_id != chain_id {
            return Err(
                "SIMPLEX_PROOF_INVALID: target block committed chain_id mismatches bundle chainId"
                    .into(),
            );
        }
        let prev_digest = PortableSimplexBlock::digest_of_raw_cbor(&raw_target);
        if !raw_pks
            .iter()
            .any(|pk| ct_eq_bytes(pk, &*target_block.proposer_pk))
        {
            return Err(
                "SIMPLEX_PROOF_INVALID: target block proposer_pk not in validator set".into(),
            );
        }
        if target_block.view <= target_block.parent_view {
            return Err("SIMPLEX_PROOF_INVALID: target block view <= parent_view".into());
        }
        let (ep, vw, pvw, ht) = (
            target_block.epoch,
            target_block.view,
            target_block.parent_view,
            target_block.height,
        );
        (
            VerifiedSimplexTarget::LegacyBlock(target_block),
            ep,
            vw,
            pvw,
            ht,
            prev_digest,
        )
    };

    let base_ns = match bundle
        .get("simplexNamespaceHex")
        .or_else(|| bundle.get("simplex_namespace_hex"))
        .and_then(Value::as_str)
    {
        Some(h) => hex::decode(h)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: simplexNamespaceHex: {e}"))?,
        None => QTN_SIMPLEX_BASE_NAMESPACE.to_vec(),
    };
    let mut finalize_ns = base_ns;
    finalize_ns.extend_from_slice(b"_FINALIZE");
    let mut msg = Vec::with_capacity(64);
    encode_commonware_varint_u64(certified_epoch, &mut msg);
    encode_commonware_varint_u64(certified_view, &mut msg);
    encode_commonware_varint_u64(certified_parent_view, &mut msg);
    msg.extend_from_slice(&certified_digest);
    let payload = qtn_mldsa65_namespaced_payload(&finalize_ns, &msg);

    let sigs_arr = bundle
        .get("certificateSignatures")
        .or_else(|| bundle.get("certificate_signatures"))
        .and_then(Value::as_array)
        .ok_or("SIMPLEX_PROOF_MALFORMED: missing certificateSignatures")?;
    let required_quorum = bft_quorum(parsed_pks.len());
    let mut seen_signers = BTreeSet::new();
    for (i, entry) in sigs_arr.iter().enumerate() {
        let signer_idx = entry
            .get("signerIndex")
            .or_else(|| entry.get("signer_index"))
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("SIMPLEX_PROOF_MALFORMED: certificateSignatures[{i}].signerIndex"))?
            as usize;
        if signer_idx >= parsed_pks.len() {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: signerIndex {signer_idx} out of bounds"
            ));
        }
        if !seen_signers.insert(signer_idx) {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: duplicate signerIndex {signer_idx}"
            ));
        }
        let sig_hex = entry
            .get("signatureHex")
            .or_else(|| entry.get("signature_hex"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("SIMPLEX_PROOF_MALFORMED: certificateSignatures[{i}].signatureHex")
            })?;
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: signature[{i}] hex: {e}"))?;
        let sig_arr: [u8; SIG_BYTES] = sig_bytes
            .try_into()
            .map_err(|_| format!("SIMPLEX_PROOF_MALFORMED: signature[{i}] must be {SIG_BYTES} B"))?;
        if !parsed_pks[signer_idx].verify(&payload, &sig_arr, QTN_COMMONWARE_MLDSA65_CTX) {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: FIPS 204 ML-DSA-65 finality signature failed for validator {signer_idx}"
            ));
        }
    }
    if seen_signers.len() < required_quorum {
        return Err(format!(
            "SIMPLEX_PROOF_INVALID: insufficient Simplex finality signatures {}/{} (need >= 2f+1)",
            seen_signers.len(),
            required_quorum
        ));
    }

    Ok((
        chain_id,
        target,
        certified_height,
        validator_set_digest,
        pinned_consensus_pk_digest.is_some(),
    ))
}

/// Offline verification result for `GET /chain/randomness/{latest,{height},round/{round}}`
/// (supports both `"standalone-v8"` and multi-host `"simplex-mldsa65-v1"` proof formats).
#[derive(Clone, Debug)]
pub struct VerifiedRandomnessBeaconProof {
    pub kind: String,
    pub chain_id: String,
    pub height: u64,
    /// Height of the finalizing / proof-carrying block (may be `>= height` for `"round"` queries).
    pub proof_height: u64,
    pub timestamp_unix_ms: u64,
    pub fast_beacon: Hash256,
    pub latest_strong_beacon: Hash256,
    pub strong_beacon_round: u64,
    /// `true` when `latest_strong_beacon` & `strong_beacon_round` are cryptographically proven
    /// at `height` (always `true` for `"latest"` / `"round"` / `"simplex-mldsa65-v1"`; may be
    /// `false` for historical standalone `"height"` proofs without archived GLOBAL state proof).
    pub strong_beacon_verified: bool,
    /// `true` if a `"round"` record failed the `min_contributors` threshold (`R2-TB-03`).
    pub weak: bool,
    pub contributor_count: Option<u32>,
    pub min_contributors: Option<u32>,
    pub derived_randomness: Option<Hash256>,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Offline verification result for `POST /pki/tsa/timestamp` and `GET /pki/tsa/timestamp/{digest}` tokens.
#[derive(Clone, Debug)]
pub struct VerifiedTimestampToken {
    pub digest: Hash256,
    pub submitter: AccountId,
    pub anchored_height: u64,
    pub anchored_timestamp_unix_ms: u64,
    pub fast_beacon: Hash256,
    pub latest_strong_beacon: Hash256,
    pub chain_id: String,
    pub proven_at_height: u64,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Verifies a randomness beacon proof bundle (`GET /chain/randomness/{latest,{height},round/{round}}`
/// or multi-host `/rpc/randomness/*`) offline against either the `V8` standalone 43-of-64
/// `BlockFinality` signature or a multi-host `simplex-mldsa65-v1` quorum certificate (`B02`, `B03`,
/// `B10`, `R2-TB-03`, `R2-TB-04`).
pub fn verify_randomness_beacon_proof_json(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let beacon_kind = bundle
        .get("beaconKind")
        .or_else(|| bundle.get("beacon_kind"))
        .and_then(Value::as_str)
        .unwrap_or("latest")
        .to_string();
    let proof_format = bundle
        .get("proofFormat")
        .or_else(|| bundle.get("proof_format"))
        .and_then(Value::as_str)
        .unwrap_or("standalone-v8");

    if matches!(proof_format, "simplex-mldsa65" | "simplex-mldsa65-v1")
        || bundle.get("validatorPublicKeysHex").is_some()
        || bundle.get("validator_public_keys_hex").is_some()
    {
        let (chain_id, target, certified_height, consensus_pk_digest, consensus_pk_pinned) =
            verify_simplex_mldsa65_finality(bundle, pinned_consensus_pk_digest)?;
        let block_state_root = target.block_state_root();
        let state_root = match &target {
            VerifiedSimplexTarget::Header(h) => *h.state_root,
            VerifiedSimplexTarget::LegacyBlock(_) => bundle
                .get("state_root_hex")
                .or_else(|| bundle.get("stateRootHex"))
                .and_then(Value::as_str)
                .and_then(|s| hex::decode(s).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or([0u8; 32]),
        };
        let (
            target_height,
            target_ts_ms,
            fast_beacon,
            latest_strong_beacon,
            strong_beacon_round,
            weak,
            contributor_count,
            min_contributors,
        ) = match beacon_kind.as_str() {
            "latest" | "height" => {
                let fast = target.block_entropy();
                let strong = target.latest_strong_beacon();
                let round = target.latest_strong_beacon_round();
                if let Some(h) = bundle.get("height").and_then(Value::as_u64) {
                    if h != target.height() {
                        return Err(
                            "BEACON_PROOF_INVALID: height mismatches finalized Simplex block".into(),
                        );
                    }
                }
                if let Some(ts) = bundle
                    .get("timestampUnixMs")
                    .or_else(|| bundle.get("timestamp_unix_ms"))
                    .and_then(Value::as_u64)
                {
                    if ts != target.timestamp_unix_ms() {
                        return Err(
                            "BEACON_PROOF_INVALID: timestamp mismatches finalized Simplex block"
                                .into(),
                        );
                    }
                }
                if let Some(fh) = bundle
                    .get("fastBeaconHex")
                    .or_else(|| bundle.get("fast_beacon_hex"))
                    .and_then(Value::as_str)
                {
                    let parsed: Hash256 = hex::decode(fh)
                        .map_err(|_| "BEACON_PROOF_MALFORMED: fastBeaconHex")?
                        .try_into()
                        .map_err(|_| "BEACON_PROOF_MALFORMED: fastBeaconHex length")?;
                    if !ct_eq_bytes(&parsed, &fast) {
                        return Err(
                            "BEACON_PROOF_INVALID: fastBeaconHex mismatches Simplex block_entropy"
                                .into(),
                        );
                    }
                }
                if let Some(sh) = bundle
                    .get("latestStrongBeaconHex")
                    .or_else(|| bundle.get("latest_strong_beacon_hex"))
                    .and_then(Value::as_str)
                {
                    let parsed: Hash256 = hex::decode(sh)
                        .map_err(|_| "BEACON_PROOF_MALFORMED: latestStrongBeaconHex")?
                        .try_into()
                        .map_err(|_| "BEACON_PROOF_MALFORMED: latestStrongBeaconHex length")?;
                    if !ct_eq_bytes(&parsed, &strong) {
                        return Err(
                            "BEACON_PROOF_INVALID: latestStrongBeaconHex mismatches Simplex block"
                                .into(),
                        );
                    }
                }
                if let Some(r) = bundle
                    .get("strongBeaconRound")
                    .or_else(|| bundle.get("strong_beacon_round"))
                    .and_then(Value::as_u64)
                {
                    if r != round {
                        return Err(
                            "BEACON_PROOF_INVALID: strongBeaconRound mismatches Simplex block"
                                .into(),
                        );
                    }
                }
                (
                    target.height(),
                    target.timestamp_unix_ms(),
                    fast,
                    strong,
                    round,
                    false,
                    None,
                    None,
                )
            }
            "round" => {
                let sb = target.settled_strong_beacon().ok_or(
                    "BEACON_PROOF_INVALID: finalized Simplex block does not carry settled_strong_beacon",
                )?;
                let round = bundle
                    .get("strongBeaconRound")
                    .or_else(|| bundle.get("strong_beacon_round"))
                    .and_then(Value::as_u64)
                    .unwrap_or(sb.round);
                if sb.round != round
                    || sb.resolved_height != target.height()
                    || sb.resolved_timestamp_unix_ms != target.timestamp_unix_ms()
                {
                    return Err(
                        "BEACON_PROOF_INVALID: settled StrongBeaconRecord mismatches finalized Simplex block"
                            .into(),
                    );
                }
                if let Some(sh) = bundle
                    .get("strongBeaconHex")
                    .or_else(|| bundle.get("strong_beacon_hex"))
                    .and_then(Value::as_str)
                {
                    let parsed: Hash256 = hex::decode(sh)
                        .map_err(|_| "BEACON_PROOF_MALFORMED: strongBeaconHex")?
                        .try_into()
                        .map_err(|_| "BEACON_PROOF_MALFORMED: strongBeaconHex length")?;
                    if !ct_eq_bytes(&parsed, &*sb.beacon_output) {
                        return Err(
                            "BEACON_PROOF_INVALID: strongBeaconHex mismatches settled StrongBeaconRecord"
                                .into(),
                        );
                    }
                }
                (
                    sb.resolved_height,
                    sb.resolved_timestamp_unix_ms,
                    target.block_entropy(),
                    *sb.beacon_output,
                    sb.round,
                    sb.weak,
                    Some(sb.contributor_count),
                    Some(sb.min_contributors),
                )
            }
            other => {
                return Err(format!(
                    "BEACON_PROOF_MALFORMED: unknown beaconKind '{}'",
                    other
                ));
            }
        };

        let derived_randomness = match derive_domain_and_context {
            Some((domain, ctx)) => {
                if beacon_kind == "round" {
                    if weak {
                        return Err(
                            "BEACON_ROUND_WEAK: refusing application randomness derivation from under-threshold StrongBeacon round"
                                .into(),
                        );
                    }
                    Some(derive_strong_beacon_round_randomness(
                        &chain_id,
                        strong_beacon_round,
                        target_height,
                        &latest_strong_beacon,
                        domain,
                        ctx,
                    ))
                } else {
                    Some(derive_onchain_randomness(
                        &chain_id,
                        target_height,
                        &fast_beacon,
                        &latest_strong_beacon,
                        domain,
                        ctx,
                    ))
                }
            }
            None => None,
        };

        return Ok(VerifiedRandomnessBeaconProof {
            kind: beacon_kind,
            chain_id,
            height: target_height,
            proof_height: certified_height,
            timestamp_unix_ms: target_ts_ms,
            fast_beacon,
            latest_strong_beacon,
            strong_beacon_round,
            strong_beacon_verified: true,
            weak,
            contributor_count,
            min_contributors,
            derived_randomness,
            state_root,
            block_state_root,
            consensus_pk_digest,
            consensus_pk_pinned,
        });
    }

    let (
        chain_id,
        block_height,
        block_ts_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    ) = verify_v8_block_and_finality(bundle, pinned_consensus_pk_digest)?;

    let blk = field(bundle, "block")?;
    let block_entropy = hash_field(blk, "blockEntropyHex")?;

    let (
        target_height,
        target_ts_ms,
        fast_beacon,
        latest_strong_beacon,
        strong_beacon_round,
        strong_beacon_verified,
        weak,
        contributor_count,
        min_contributors,
    ) = match beacon_kind.as_str() {
        "latest" => {
            let fast = hash_field(bundle, "fastBeaconHex")?;
            let strong = hash_field(bundle, "latestStrongBeaconHex")?;
            let round = u64_field(bundle, "strongBeaconRound")?;
            let h = u64_field(bundle, "height")?;
            if h != block_height || !ct_eq_bytes(&fast, &block_entropy) {
                return Err(
                    "BEACON_PROOF_INVALID: fastBeaconHex or height mismatches finalized block header"
                        .into(),
                );
            }
            let expected_key = global_state_key();
            let key = hash_field(bundle, "stateKeyHex")?;
            if !ct_eq_bytes(&key, &expected_key) {
                return Err(
                    "BEACON_PROOF_INVALID: stateKeyHex does not match GLOBAL V8 key".into(),
                );
            }
            let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
            let raw = verify_standalone_v8_state_proof(&proof, &expected_key, &state_root)?
                .ok_or("BEACON_PROOF_INVALID: exclusion proof supplied for GLOBAL state")?;
            let DecodedStateEntry::Global(g) = decode_state_db_entry(&expected_key, raw)? else {
                return Err("BEACON_PROOF_INVALID: state entry is not Global".into());
            };
            if g.height != block_height
                || !ct_eq_bytes(&*g.fast_beacon, &fast)
                || !ct_eq_bytes(&*g.latest_strong_beacon, &strong)
                || g.latest_strong_beacon_round != round
            {
                return Err(
                    "BEACON_PROOF_INVALID: GlobalEconomicsState fields mismatch reported beacon"
                        .into(),
                );
            }
            (
                block_height,
                block_ts_ms,
                fast,
                strong,
                round,
                true,
                false,
                None,
                None,
            )
        }
        "height" => {
            let fast = hash_field(bundle, "fastBeaconHex")?;
            let h = u64_field(bundle, "height")?;
            let ts = u64_field(bundle, "timestampUnixMs")?;
            if h != block_height || ts != block_ts_ms || !ct_eq_bytes(&fast, &block_entropy) {
                return Err(
                    "BEACON_PROOF_INVALID: historical block header mismatches height/timestamp/fastBeaconHex"
                        .into(),
                );
            }
            // `B02` / `R2-TB-04`: NEVER accept unauthenticated `latestStrongBeaconHex` or default
            // to `[0; 32]` for derivation! Strong beacon fields on a historical height are ONLY
            // trusted when cryptographically proven by a `GLOBAL` `V8StateProof` at that exact `h`.
            if bundle.get("stateProofCborHex").is_some() {
                let strong = hash_field(bundle, "latestStrongBeaconHex")?;
                let round = u64_field(bundle, "strongBeaconRound")?;
                let expected_key = global_state_key();
                let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
                let raw = verify_standalone_v8_state_proof(&proof, &expected_key, &state_root)?
                    .ok_or("BEACON_PROOF_INVALID: exclusion proof supplied for GLOBAL state")?;
                let DecodedStateEntry::Global(g) = decode_state_db_entry(&expected_key, raw)?
                else {
                    return Err("BEACON_PROOF_INVALID: state entry is not Global".into());
                };
                if g.height != h
                    || !ct_eq_bytes(&*g.fast_beacon, &fast)
                    || !ct_eq_bytes(&*g.latest_strong_beacon, &strong)
                    || g.latest_strong_beacon_round != round
                {
                    return Err(
                        "BEACON_PROOF_INVALID: GlobalEconomicsState mismatches tip height proof"
                            .into(),
                    );
                }
                (h, ts, fast, strong, round, true, false, None, None)
            } else {
                if bundle.get("latestStrongBeaconHex").is_some() {
                    return Err(
                        "BEACON_PROOF_MISSING_STRONG_BEACON_PROOF: latestStrongBeaconHex supplied without GLOBAL stateProofCborHex"
                            .into(),
                    );
                }
                (h, ts, fast, [0u8; 32], 0, false, false, None, None)
            }
        }
        "round" => {
            let round = u64_field(bundle, "strongBeaconRound")?;
            let strong = hash_field(bundle, "strongBeaconHex")?;
            let resolved_h = u64_field(bundle, "resolvedHeight")?;
            let resolved_ts = u64_field(bundle, "resolvedTimestampUnixMs")?;
            let expected_key = beacon_round_state_key(round);
            let key = hash_field(bundle, "stateKeyHex")?;
            if !ct_eq_bytes(&key, &expected_key) {
                return Err(
                    "BEACON_PROOF_INVALID: stateKeyHex does not match BEACON round key".into(),
                );
            }
            let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
            let raw = verify_standalone_v8_state_proof(&proof, &expected_key, &state_root)?
                .ok_or("BEACON_PROOF_INVALID: exclusion proof supplied for StrongBeacon round")?;
            let DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::StrongBeacon {
                strong_beacon,
            }) = decode_state_db_entry(&expected_key, raw)?
            else {
                return Err("BEACON_PROOF_INVALID: state entry is not StrongBeacon".into());
            };
            if strong_beacon.round != round
                || strong_beacon.resolved_height != resolved_h
                || strong_beacon.resolved_timestamp_unix_ms != resolved_ts
                || !ct_eq_bytes(&*strong_beacon.beacon_output, &strong)
            {
                return Err(
                    "BEACON_PROOF_INVALID: proven StrongBeaconRecord mismatches bundle fields"
                        .into(),
                );
            }
            if resolved_h > block_height {
                return Err(
                    "BEACON_PROOF_INVALID: StrongBeacon resolvedHeight exceeds proving block height"
                        .into(),
                );
            }
            (
                resolved_h,
                resolved_ts,
                [0u8; 32],
                strong,
                round,
                true,
                strong_beacon.weak,
                Some(strong_beacon.contributor_count),
                Some(strong_beacon.min_contributors),
            )
        }
        other => {
            return Err(format!(
                "BEACON_PROOF_MALFORMED: unknown beaconKind '{}'",
                other
            ))
        }
    };

    // `B02`, `B03`, `R2-TB-03`, `R2-TB-04`: Derive application randomness STRICTLY from
    // immutable, authenticated inputs!
    let derived_randomness = match derive_domain_and_context {
        Some((domain, ctx)) => {
            if beacon_kind == "round" {
                if weak {
                    return Err(
                        "BEACON_ROUND_WEAK: refusing application randomness derivation from under-threshold StrongBeacon round"
                            .into(),
                    );
                }
                Some(derive_strong_beacon_round_randomness(
                    &chain_id,
                    strong_beacon_round,
                    target_height,
                    &latest_strong_beacon,
                    domain,
                    ctx,
                ))
            } else {
                if !strong_beacon_verified {
                    return Err(
                        "BEACON_PROOF_MISSING_STRONG_BEACON_PROOF: cannot derive combined randomness without an authenticated GLOBAL state proof at target height"
                            .into(),
                    );
                }
                Some(derive_onchain_randomness(
                    &chain_id,
                    target_height,
                    &fast_beacon,
                    &latest_strong_beacon,
                    domain,
                    ctx,
                ))
            }
        }
        None => None,
    };

    Ok(VerifiedRandomnessBeaconProof {
        kind: beacon_kind,
        chain_id,
        height: target_height,
        proof_height: block_height,
        timestamp_unix_ms: target_ts_ms,
        fast_beacon,
        latest_strong_beacon,
        strong_beacon_round,
        strong_beacon_verified,
        weak,
        contributor_count,
        min_contributors,
        derived_randomness,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

/// Computes `SHA3-256(data)` for offline CLI document hashing (`POST /pki/tsa/timestamp`).
pub fn sha3_256_digest(data: &[u8]) -> Hash256 {
    use sha3::{Digest, Sha3_256};
    Sha3_256::digest(data).into()
}

/// Verifies a PQ Timestamp Authority token (`POST /pki/tsa/timestamp`, `GET /pki/tsa/timestamp/{digest}`,
/// or multi-host `GET /rpc/tsa/{digest}`) offline against either the `V8` standalone `BlockFinality`
/// signature or a multi-host `simplex-mldsa65-v1` quorum certificate (`R2-TB-06`, `B09`, `B11`).
pub fn verify_timestamp_token_json(
    bundle: &Value,
    expected_digest: Option<&Hash256>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedTimestampToken, String> {
    let digest = hash_field(
        bundle,
        if bundle.get("digestHex").is_some() {
            "digestHex"
        } else {
            "digest_hex"
        },
    )?;
    if let Some(exp) = expected_digest {
        if !ct_eq_bytes(exp, &digest) {
            return Err(format!(
                "TSA_TOKEN_INVALID: token covers digest {}, expected {}",
                hex::encode(digest),
                hex::encode(exp)
            ));
        }
    }
    let submitter: AccountId = str_field(bundle, "submitter")?
        .parse()
        .map_err(|e| format!("TSA_TOKEN_MALFORMED: submitter: {e}"))?;
    let anchored_height = bundle
        .get("anchoredHeight")
        .or_else(|| bundle.get("anchored_height"))
        .and_then(Value::as_u64)
        .ok_or("TSA_TOKEN_MALFORMED: missing anchoredHeight")?;
    let anchored_timestamp_unix_ms = bundle
        .get("anchoredTimestampUnixMs")
        .or_else(|| bundle.get("anchored_timestamp_unix_ms"))
        .and_then(Value::as_u64)
        .ok_or("TSA_TOKEN_MALFORMED: missing anchoredTimestampUnixMs")?;
    let fast_beacon = hash_field(
        bundle,
        if bundle.get("fastBeaconHex").is_some() {
            "fastBeaconHex"
        } else {
            "fast_beacon_hex"
        },
    )?;
    let latest_strong_beacon = hash_field(
        bundle,
        if bundle.get("latestStrongBeaconHex").is_some() {
            "latestStrongBeaconHex"
        } else {
            "latest_strong_beacon_hex"
        },
    )?;

    let proof_format = bundle
        .get("proofFormat")
        .or_else(|| bundle.get("proof_format"))
        .and_then(Value::as_str)
        .unwrap_or("standalone-v8");

    if matches!(proof_format, "simplex-mldsa65" | "simplex-mldsa65-v1")
        || bundle.get("validatorPublicKeysHex").is_some()
        || bundle.get("validator_public_keys_hex").is_some()
    {
        let (chain_id, target, certified_height, consensus_pk_digest, consensus_pk_pinned) =
            verify_simplex_mldsa65_finality(bundle, pinned_consensus_pk_digest)?;
        if target.height() != anchored_height
            || target.timestamp_unix_ms() != anchored_timestamp_unix_ms
            || !ct_eq_bytes(&target.block_entropy(), &fast_beacon)
            || !ct_eq_bytes(&target.latest_strong_beacon(), &latest_strong_beacon)
        {
            return Err(
                "TSA_TOKEN_INVALID: token height/timestamp/beacons mismatch finalized Simplex anchoring block"
                    .into(),
            );
        }
        let state_root = match &target {
            VerifiedSimplexTarget::Header(hdr) => {
                let field =
                    |camel: &str, snake: &str| bundle.get(camel).or_else(|| bundle.get(snake));
                let tx_fields = [
                    field("tsaTxOrdinal", "tsa_tx_ordinal"),
                    field("tsaTxEntryCborHex", "tsa_tx_entry_cbor_hex"),
                    field("tsaTxInclusionProofHex", "tsa_tx_inclusion_proof_hex"),
                ];
                let op_fields = [
                    field("tsaSysOpOrdinal", "tsa_sysop_ordinal"),
                    field("tsaSysOpEntryCborHex", "tsa_sysop_entry_cbor_hex"),
                    field("tsaSysOpInclusionProofHex", "tsa_sysop_inclusion_proof_hex"),
                ];
                let is_op = op_fields.iter().any(Option::is_some);
                if is_op && tx_fields.iter().any(Option::is_some) {
                    return Err("TSA_TOKEN_MALFORMED: ambiguous subtree".into());
                }
                let [ord, entry, path] = if is_op { op_fields } else { tx_fields };
                let malformed = |e: &dyn std::fmt::Display| format!("TSA_TOKEN_MALFORMED: {e}");
                let ordinal = ord
                    .and_then(Value::as_u64)
                    .ok_or("TSA_TOKEN_MALFORMED: ordinal")?;
                let raw = hex::decode(
                    entry
                        .and_then(Value::as_str)
                        .ok_or("TSA_TOKEN_MALFORMED: entry")?,
                )
                .map_err(|e| malformed(&e))?;
                let proof = hex::decode(
                    path.and_then(Value::as_str)
                        .ok_or("TSA_TOKEN_MALFORMED: proof")?,
                )
                .map_err(|e| malformed(&e))?;
                let (tx, op) = if is_op {
                    (
                        None,
                        Some(cbor2::from_slice(&raw).map_err(|e| malformed(&e))?),
                    )
                } else {
                    (
                        Some(cbor2::from_slice(&raw).map_err(|e| malformed(&e))?),
                        None,
                    )
                };
                verify_tsa_leaf(
                    hdr,
                    &digest,
                    submitter,
                    ordinal,
                    tx.as_ref(),
                    op.as_ref(),
                    &proof,
                )?;
                *hdr.state_root
            }
            VerifiedSimplexTarget::LegacyBlock(target_block) => {
                let anchored_in_txs = target_block.txs.iter().any(|tx| {
                    tx.sender == submitter
                        && matches!(
                            &tx.payload,
                            SystemPrimitivePayload::AnchorTimestampDigest { digest: d }
                                if ct_eq_bytes(&**d, &digest)
                        )
                });
                let anchored_in_sysops = target_block.system_ops.iter().any(|op| {
                    matches!(
                        op,
                        SystemOp::AnchorTimestampDigest {
                            digest: d,
                            height,
                            timestamp_unix_ms,
                            owner,
                        } if ct_eq_bytes(&**d, &digest)
                            && *owner == submitter
                            && *height == target_block.height
                            && *timestamp_unix_ms == target_block.timestamp_unix_ms
                    )
                });
                if !anchored_in_txs && !anchored_in_sysops {
                    return Err(
                        "TSA_TOKEN_INVALID: finalized Simplex block does not contain matching AnchorTimestampDigest"
                            .into(),
                    );
                }
                bundle
                    .get("state_root_hex")
                    .or_else(|| bundle.get("stateRootHex"))
                    .and_then(Value::as_str)
                    .and_then(|s| hex::decode(s).ok())
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .unwrap_or([0u8; 32])
            }
        };
        return Ok(VerifiedTimestampToken {
            digest,
            submitter,
            anchored_height,
            anchored_timestamp_unix_ms,
            fast_beacon,
            latest_strong_beacon,
            chain_id,
            proven_at_height: certified_height,
            state_root,
            block_state_root: target.block_state_root(),
            consensus_pk_digest,
            consensus_pk_pinned,
        });
    }

    let (
        chain_id,
        proven_at_height,
        block_ts_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    ) = verify_v8_block_and_finality(bundle, pinned_consensus_pk_digest)?;

    // `R2-TB-06` & `B09`: Bind `anchored_height` and `anchored_timestamp_unix_ms` against the
    // authenticated finalized block header (`==` when proven at the anchoring block, strictly
    // `<=` / `<= block_ts_ms` when proven at a later finalized block!).
    if anchored_height > proven_at_height {
        return Err(format!(
            "TSA_TOKEN_INVALID: anchoredHeight {} exceeds proving block height {}",
            anchored_height, proven_at_height
        ));
    }
    if anchored_height == proven_at_height {
        if anchored_timestamp_unix_ms != block_ts_ms {
            return Err(format!(
                "TSA_TOKEN_INVALID: anchoredTimestampUnixMs {} != finalized anchoring block timestamp {}",
                anchored_timestamp_unix_ms, block_ts_ms
            ));
        }
    } else if anchored_timestamp_unix_ms > block_ts_ms {
        return Err(format!(
            "TSA_TOKEN_INVALID: anchoredTimestampUnixMs {} > later proving block timestamp {}",
            anchored_timestamp_unix_ms, block_ts_ms
        ));
    }

    let expected_key = tsa_digest_state_key(&digest);
    let key = hash_field(bundle, "stateKeyHex")?;
    if !ct_eq_bytes(&key, &expected_key) {
        return Err("TSA_TOKEN_INVALID: stateKeyHex does not match TSA V8 key".into());
    }
    let proof: V8StateProof = cbor_field(bundle, "stateProofCborHex")?;
    let raw = verify_standalone_v8_state_proof(&proof, &expected_key, &state_root)?
        .ok_or("TSA_TOKEN_INVALID: exclusion proof supplied for timestamp anchor")?;
    let DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::TimestampAnchor {
        timestamp_anchor,
    }) = decode_state_db_entry(&expected_key, raw)?
    else {
        return Err("TSA_TOKEN_INVALID: state entry is not TimestampAnchor".into());
    };
    if !ct_eq_bytes(&*timestamp_anchor.digest, &digest)
        || timestamp_anchor.submitter != submitter
        || timestamp_anchor.anchored_height != anchored_height
        || timestamp_anchor.timestamp_unix_ms != anchored_timestamp_unix_ms
        || !ct_eq_bytes(&*timestamp_anchor.fast_beacon, &fast_beacon)
        || !ct_eq_bytes(&*timestamp_anchor.latest_strong_beacon, &latest_strong_beacon)
    {
        return Err(
            "TSA_TOKEN_INVALID: proven TimestampAnchorRecord mismatches token metadata".into(),
        );
    }

    Ok(VerifiedTimestampToken {
        digest,
        submitter,
        anchored_height,
        anchored_timestamp_unix_ms,
        fast_beacon,
        latest_strong_beacon,
        chain_id,
        proven_at_height,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

// =========================================================================
// Wave L1-3 (`RFC-004` §4.2): Three-Tier Offline Proof Envelopes (`Accept: application/cbor`)
//   1. `"simplex-landmark"` — `0` signatures, `0` STARKs, `~1.0–1.3 KB` CBOR, `< 5 µs` verify!
//   2. `"simplex-stark"`    — `1` 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK (`< 8 ms`).
//   3. `"simplex-mldsa65"`  — `43` attributable `ML-DSA-65` sigs (supports pinned validator set, `0 B` PK list).
// =========================================================================

/// Client-cached `80 B` trusted L1 Landmark anchor (`GET /chain/tlog/landmarks`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TrustedLandmarkAnchor {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub landmark_id: u64,
    #[cbor(key = 3)]
    pub tree_size: u64,
    #[cbor(key = 4)]
    pub post_header_log_root: ByteArray<32>,
}

impl TrustedLandmarkAnchor {
    /// Verifies in `< 5 µs` (`0` signatures!) that `target_header` (`1 <= H <= tree_size`) is
    /// committed inside `self.post_header_log_root`.
    pub fn verify_target_header(
        &self,
        target_header: &SimplexHeader,
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        if target_header.version != SIMPLEX_HEADER_VERSION {
            return Err("SIMPLEX_LANDMARK_UNSUPPORTED_HEADER_VERSION".into());
        }
        if target_header.chain_id != self.chain_id {
            return Err("SIMPLEX_LANDMARK_CHAIN_ID_MISMATCH".into());
        }
        if target_header.height == 0 || target_header.height > self.tree_size {
            return Err("SIMPLEX_LANDMARK_TARGET_HEIGHT_OUT_OF_RANGE".into());
        }
        let root = evaluate_subtree_inclusion_proof(
            0,
            self.tree_size,
            target_header.height - 1,
            &target_header.header_leaf_hash(),
            inclusion_proof,
        )
        .map_err(|e| format!("SIMPLEX_LANDMARK_INCLUSION_INVALID: {e}"))?;
        if !ct_eq_bytes(&root, &*self.post_header_log_root) {
            return Err("SIMPLEX_LANDMARK_HEADER_LOG_ROOT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Cryptographically verifies a published [`L1LandmarkRecord`] against either a pinned
pub use qtn_zk::FinalityCheckpointStatement;

/// Computes the 32-byte light-client WOTS validator-set trust anchor binding both the raw
/// Poseidon2 `validator_merkle_root` and the exact active `validator_count` (`1..=256`).
pub fn compute_simplex_wots_anchor(
    validator_merkle_root: &Hash256,
    validator_count: u32,
) -> Hash256 {
    qtn_zk::compute_wots_validator_set_anchor(validator_merkle_root, validator_count)
}

/// Verifies a standalone [`L1LandmarkRecord`] offline against either a pinned 32-byte
/// `wots_validator_set_root` (`L1LandmarkAuthProof::Stark`) or a pinned sorted `validator_pks`
/// roster (`L1LandmarkAuthProof::QuorumCert`), returning a reusable [`TrustedLandmarkAnchor`].
pub fn verify_l1_landmark_record(
    record: &L1LandmarkRecord,
    validator_pks: Option<&[[u8; PK_BYTES]]>,
    pinned_wots_validator_root: Option<&Hash256>,
) -> Result<TrustedLandmarkAnchor, String> {
    record.verify_frontier_step()?;
    if let Some(pks) = validator_pks {
        if pks.is_empty() || pks.len() > 256 || pks.windows(2).any(|w| w[0] >= w[1]) {
            return Err("L1_LANDMARK_INVALID_VALIDATOR_SET".into());
        }
        if !matches!(&record.auth, L1LandmarkAuthProof::QuorumCert { certified_epoch, .. } if *certified_epoch != record.epoch)
            && record.header.proposer_validator_idx as usize >= pks.len()
        {
            return Err("L1_LANDMARK_PROPOSER_OUT_OF_RANGE".into());
        }
    }
    match &record.auth {
        L1LandmarkAuthProof::Stark {
            statement,
            stark_proof,
        } => {
            let pin =
                pinned_wots_validator_root.ok_or("L1_LANDMARK_MISSING_WOTS_VALIDATOR_SET_ROOT")?;
            if !(1..=8).contains(&statement.tree_depth) {
                return Err("L1_LANDMARK_INVALID_TREE_DEPTH".into());
            }
            let capacity = 1usize << statement.tree_depth;
            let stmt_count = statement.validator_count as usize;
            if stmt_count == 0 || stmt_count > 256 {
                return Err("L1_LANDMARK_INVALID_VALIDATOR_COUNT".into());
            }
            if let Some(pks) = validator_pks {
                if pks.len() != stmt_count {
                    return Err("L1_LANDMARK_VALIDATOR_COUNT_MISMATCH".into());
                }
            }
            let expected_anchor = qtn_zk::compute_wots_validator_set_anchor(
                &statement.validator_set_root,
                statement.validator_count,
            );
            if !ct_eq_bytes(pin, &expected_anchor) {
                return Err("L1_LANDMARK_UNTRUSTED_WOTS_VALIDATOR_SET_ROOT".into());
            }
            if (record.header.proposer_validator_idx as usize) >= stmt_count {
                return Err("L1_LANDMARK_PROPOSER_OUT_OF_RANGE".into());
            }
            if stmt_count.next_power_of_two().max(2) != capacity
                || (statement.quorum_threshold as usize) < bft_quorum(stmt_count)
                || (statement.quorum_threshold as usize) > stmt_count
            {
                return Err("L1_LANDMARK_INVALID_QUORUM".into());
            }
            let expected_slot =
                qtn_zk::landmark_checkpoint_slot(record.epoch, record.epoch_landmark_idx);
            if statement.checkpoint_slot != expected_slot
                || statement.epoch_landmark_idx != record.epoch_landmark_idx
                || statement.slot_tree_depth != qtn_zk::WOTS_SLOT_TREE_DEPTH
            {
                return Err("L1_LANDMARK_STARK_SLOT_BINDING_MISMATCH".into());
            }
            let expected_digest = qtn_zk::compute_landmark_checkpoint_digest(
                &record.header.chain_id,
                record.epoch,
                record.landmark_id,
                record.epoch_landmark_idx,
                record.tree_size,
                &record.header.simplex_digest(),
                &record.post_header_log_root,
                &record.header.state_root,
                &record.header.ct_mmb_root,
                &record.header.latest_strong_beacon,
                &statement.validator_set_root,
            );
            if !ct_eq_bytes(&expected_digest, &*statement.checkpoint_digest) {
                return Err("L1_LANDMARK_STARK_CHECKPOINT_DIGEST_MISMATCH".into());
            }
            qtn_zk::verify_finality_aggregate(statement, stark_proof)?;
        }
        L1LandmarkAuthProof::QuorumCert {
            certified_epoch,
            certified_view,
            certified_parent_view,
            certified_digest,
            ancestry_proof,
            signatures,
        } => {
            let pks = validator_pks
                .ok_or("L1_LANDMARK_MISSING_PINNED_VALIDATOR_PKS_FOR_QUORUM_CERT")?;
            if let Some(anc) = ancestry_proof {
                if (anc.certified_header.proposer_validator_idx as usize) >= pks.len()
                    || anc.certified_header.view <= anc.certified_header.parent_view
                {
                    return Err("L1_LANDMARK_CERTIFIED_HEADER_INVALID".into());
                }
                anc.verify_target(&record.header)?;
                if !ct_eq_bytes(&anc.certified_header.simplex_digest(), &**certified_digest)
                    || anc.certified_header.epoch != *certified_epoch
                    || anc.certified_header.view != *certified_view
                    || anc.certified_header.parent_view != *certified_parent_view
                {
                    return Err("L1_LANDMARK_CERTIFIED_SUBJECT_MISMATCH".into());
                }
            } else if !ct_eq_bytes(&record.header.simplex_digest(), &**certified_digest)
                || record.header.epoch != *certified_epoch
                || record.header.view != *certified_view
                || record.header.parent_view != *certified_parent_view
            {
                return Err("L1_LANDMARK_DIRECT_SUBJECT_MISMATCH".into());
            }
            verify_raw_simplex_quorum_signatures(
                pks,
                *certified_epoch,
                *certified_view,
                *certified_parent_view,
                certified_digest,
                signatures,
            )?;
        }
    }
    Ok(TrustedLandmarkAnchor {
        chain_id: record.header.chain_id.clone(),
        landmark_id: record.landmark_id,
        tree_size: record.tree_size,
        post_header_log_root: record.post_header_log_root,
    })
}

fn verify_raw_simplex_quorum_signatures(
    raw_pks: &[[u8; PK_BYTES]],
    epoch: u64,
    view: u64,
    parent_view: u64,
    certified_digest: &[u8; 32],
    signatures: &[(u16, ByteBuf)],
) -> Result<(), String> {
    let mut parsed_pks = Vec::with_capacity(raw_pks.len());
    for (i, raw) in raw_pks.iter().enumerate() {
        let pk = ml_dsa_65::PublicKey::try_from_bytes(*raw)
            .map_err(|_| format!("SIMPLEX_PROOF_MALFORMED: validator PK[{i}] invalid"))?;
        parsed_pks.push(pk);
    }
    let mut finalize_ns = QTN_SIMPLEX_BASE_NAMESPACE.to_vec();
    finalize_ns.extend_from_slice(b"_FINALIZE");
    let mut msg = Vec::with_capacity(64);
    encode_commonware_varint_u64(epoch, &mut msg);
    encode_commonware_varint_u64(view, &mut msg);
    encode_commonware_varint_u64(parent_view, &mut msg);
    msg.extend_from_slice(certified_digest);
    let payload = qtn_mldsa65_namespaced_payload(&finalize_ns, &msg);

    let required_quorum = bft_quorum(parsed_pks.len());
    let mut seen = BTreeSet::new();
    for (idx_u16, sig_buf) in signatures {
        let idx = *idx_u16 as usize;
        if idx >= parsed_pks.len() {
            return Err(format!("SIMPLEX_PROOF_INVALID: signerIndex {idx} out of bounds"));
        }
        if !seen.insert(idx) {
            return Err(format!("SIMPLEX_PROOF_INVALID: duplicate signerIndex {idx}"));
        }
        let sig_arr: [u8; SIG_BYTES] = sig_buf
            .as_slice()
            .try_into()
            .map_err(|_| "SIMPLEX_PROOF_MALFORMED: signature must be 3309 B".to_string())?;
        if !parsed_pks[idx].verify(&payload, &sig_arr, QTN_COMMONWARE_MLDSA65_CTX) {
            return Err(format!(
                "SIMPLEX_PROOF_INVALID: ML-DSA-65 finality signature failed for validator {idx}"
            ));
        }
    }
    if seen.len() < required_quorum {
        return Err(format!(
            "SIMPLEX_PROOF_INVALID: insufficient quorum {}/{}",
            seen.len(),
            required_quorum
        ));
    }
    Ok(())
}

/// Three-tier binary CBOR finality authentication envelope (`Accept: application/cbor`, `RFC-004` §4.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SimplexProofAuthCbor {
    /// Tier 1 (`"simplex-landmark"`): `0` signatures, `0` STARKs, `< 5 µs` verification!
    Landmark {
        #[cbor(key = 1)]
        landmark_id: u64,
        #[cbor(key = 2)]
        landmark_tree_size: u64,
        #[cbor(key = 3)]
        inclusion_proof: ByteBuf,
    },
    /// Tier 2 (`"simplex-stark"`): single 58-query Proven Johnson-Bound Landmark STARK + `< 640 B` path.
    Stark {
        #[cbor(key = 4)]
        landmark: Box<L1LandmarkRecord>,
        #[cbor(key = 3)]
        inclusion_proof: ByteBuf,
    },
    /// Tier 3 (`"simplex-mldsa65"`): real-time tip finality (`validator_pks` omitted when pinned!).
    Mldsa65 {
        #[cbor(key = 6)]
        validator_set_digest: ByteArray<32>,
        #[cbor(key = 7)]
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        validator_pks: Vec<ByteBuf>,
        #[cbor(key = 8)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ancestry_proof: Option<SimplexAncestryProof>,
        #[cbor(key = 9)]
        signatures: Vec<(u16, ByteBuf)>,
    },
}

/// Trust context supplied by an offline verifier (`qtn-cli` / light client) when checking binary CBOR proofs.
#[derive(Default)]
pub struct SimplexVerifierTrust<'a> {
    /// Explicit diagnostic opt-in. A mismatched pin is always rejected.
    pub allow_unpinned: bool,
    pub pinned_validator_set_digest: Option<&'a Hash256>,
    pub cached_validator_pks: Option<&'a [[u8; PK_BYTES]]>,
    pub pinned_wots_validator_root: Option<&'a Hash256>,
    pub trusted_landmarks: Option<&'a std::collections::BTreeMap<u64, TrustedLandmarkAnchor>>,
}

impl SimplexProofAuthCbor {
    /// Verifies `target_header` against `trust`, returning `(proof_height, trust_anchor_digest, is_pinned)`.
    pub fn verify_header(
        &self,
        target_header: &SimplexHeader,
        trust: &SimplexVerifierTrust<'_>,
    ) -> Result<(u64, Hash256, bool), String> {
        if target_header.version != SIMPLEX_HEADER_VERSION {
            return Err("SIMPLEX_CBOR_PROOF_UNSUPPORTED_HEADER_VERSION".into());
        }
        if target_header.view <= target_header.parent_view || target_header.height == 0 {
            return Err("SIMPLEX_CBOR_PROOF_INVALID_TARGET_HEADER_VIEW_OR_HEIGHT".into());
        }
        if !trust.allow_unpinned
            && match self {
                Self::Landmark { .. } => false,
                Self::Stark { .. } => trust.pinned_wots_validator_root.is_none(),
                Self::Mldsa65 { .. } => trust.pinned_validator_set_digest.is_none(),
            }
        {
            return Err("SIMPLEX_PROOF_UNPINNED".into());
        }
        match self {
            Self::Landmark {
                landmark_id,
                landmark_tree_size,
                inclusion_proof,
            } => {
                let anchor = trust
                    .trusted_landmarks
                    .and_then(|m| m.get(landmark_id))
                    .ok_or_else(|| {
                        format!("SIMPLEX_LANDMARK_UNKNOWN_ANCHOR: landmark #{landmark_id} not in trusted cache")
                    })?;
                if anchor.tree_size != *landmark_tree_size {
                    return Err("SIMPLEX_LANDMARK_TREE_SIZE_MISMATCH".into());
                }
                anchor.verify_target_header(target_header, inclusion_proof)?;
                Ok((anchor.tree_size, *anchor.post_header_log_root, true))
            }
            Self::Stark {
                landmark,
                inclusion_proof,
            } => {
                let L1LandmarkAuthProof::Stark { statement, .. } = &landmark.auth else {
                    return Err("SIMPLEX_STARK_PROOF_MISSING_STARK_AUTH".into());
                };
                // Inline proofs report whether the caller actually supplied a pin, while always
                // verifying the STARK proof and exact quorum bound cryptographically.
                let unpinned_anchor = qtn_zk::compute_wots_validator_set_anchor(
                    &statement.validator_set_root,
                    statement.validator_count,
                );
                let anchor = verify_l1_landmark_record(
                    landmark,
                    trust.cached_validator_pks,
                    Some(
                        trust
                            .pinned_wots_validator_root
                            .unwrap_or(&unpinned_anchor),
                    ),
                )?;
                landmark.verify_header_inclusion(target_header, inclusion_proof)?;
                Ok((
                    anchor.tree_size,
                    unpinned_anchor,
                    trust.pinned_wots_validator_root.is_some(),
                ))
            }
            Self::Mldsa65 {
                validator_set_digest,
                validator_pks,
                ancestry_proof,
                signatures,
            } => {
                let owned_pks: Vec<[u8; PK_BYTES]>;
                let pks_slice: &[[u8; PK_BYTES]] = if !validator_pks.is_empty() {
                    let mut v = Vec::with_capacity(validator_pks.len());
                    for b in validator_pks {
                        let arr: [u8; PK_BYTES] = b
                            .as_slice()
                            .try_into()
                            .map_err(|_| "SIMPLEX_CBOR_PROOF_BAD_PK_LEN".to_string())?;
                        v.push(arr);
                    }
                    owned_pks = v;
                    &owned_pks
                } else {
                    trust
                        .cached_validator_pks
                        .ok_or("SIMPLEX_CBOR_PROOF_MISSING_VALIDATOR_PKS")?
                };
                for w in pks_slice.windows(2) {
                    if w[0] >= w[1] {
                        return Err("SIMPLEX_CBOR_PROOF_UNSORTED_VALIDATOR_PKS".into());
                    }
                }
                let computed_digest = compute_simplex_validator_set_digest(pks_slice);
                if !ct_eq_bytes(&computed_digest, &**validator_set_digest) {
                    return Err("SIMPLEX_CBOR_PROOF_VALIDATOR_SET_DIGEST_MISMATCH".into());
                }
                if let Some(pin) = trust.pinned_validator_set_digest {
                    if !ct_eq_bytes(pin, &computed_digest) {
                        return Err("SIMPLEX_CBOR_PROOF_UNTRUSTED_VALIDATOR_SET".into());
                    }
                }
                if ancestry_proof
                    .as_ref()
                    .is_none_or(|anc| anc.certified_header.epoch == target_header.epoch)
                    && (target_header.proposer_validator_idx as usize) >= pks_slice.len()
                {
                    return Err("SIMPLEX_CBOR_PROOF_PROPOSER_IDX_OUT_OF_RANGE".into());
                }
                let (ep, vw, pvw, cert_h, cert_d) = if let Some(anc) = ancestry_proof {
                    if (anc.certified_header.proposer_validator_idx as usize) >= pks_slice.len()
                        || anc.certified_header.view <= anc.certified_header.parent_view
                    {
                        return Err("SIMPLEX_CBOR_PROOF_INVALID_CERTIFIED_HEADER".into());
                    }
                    anc.verify_target(target_header)?;
                    let ch = &anc.certified_header;
                    (
                        ch.epoch,
                        ch.view,
                        ch.parent_view,
                        ch.height,
                        ch.simplex_digest(),
                    )
                } else {
                    (
                        target_header.epoch,
                        target_header.view,
                        target_header.parent_view,
                        target_header.height,
                        target_header.simplex_digest(),
                    )
                };
                verify_raw_simplex_quorum_signatures(pks_slice, ep, vw, pvw, &cert_d, signatures)?;
                Ok((
                    cert_h,
                    computed_digest,
                    trust.pinned_validator_set_digest.is_some(),
                ))
            }
        }
    }
}

/// Single-validator simulation fixture shared by the RPC and offline CLI tests.
/// Signs the first header of a test chain with a deterministic test-only key.
#[cfg(feature = "dev-single-host")]
#[doc(hidden)]
pub fn test_stark_landmark(header: &SimplexHeader) -> (L1LandmarkRecord, Hash256) {
    use qtn_zk::{ValidatorWotsEpochTree, WOTS_SLOT_TREE_DEPTH};
    assert_eq!(header.height, 1);
    let epoch = header.epoch;
    let seed = [0x53; 32];
    let tree =
        ValidatorWotsEpochTree::build_from_seed(&seed, 0, epoch, WOTS_SLOT_TREE_DEPTH).unwrap();
    let roots = [tree.wots_epoch_root];
    let (root, depth, _) = qtn_zk::build_validator_merkle_tree(&roots).unwrap();
    let post_root = header.header_leaf_hash();
    let digest = qtn_zk::compute_landmark_checkpoint_digest(
        &header.chain_id,
        epoch,
        1,
        0,
        1,
        &header.simplex_digest(),
        &post_root,
        &header.state_root,
        &header.ct_mmb_root,
        &header.latest_strong_beacon,
        &root,
    );
    let (salt, _) = qtn_zk::find_target_sum_salt(&digest, &root);
    let share = tree
        .sign_landmark_share(&seed, 1, 0, 1, &digest, &root, salt)
        .unwrap();
    let statement = FinalityCheckpointStatement {
        checkpoint_slot: qtn_zk::landmark_checkpoint_slot(epoch, 0),
        quorum_threshold: 1,
        tree_depth: depth,
        checkpoint_digest: digest.into(),
        validator_set_root: root.into(),
        slot_tree_depth: WOTS_SLOT_TREE_DEPTH,
        epoch_landmark_idx: 0,
        validator_count: 1,
    };
    let proof =
        qtn_zk::prove_landmark_finality_aggregate(&statement, &roots, &[share], salt).unwrap();
    let landmark = L1LandmarkRecord {
        landmark_id: 1,
        epoch,
        epoch_landmark_idx: 0,
        tree_size: 1,
        post_header_log_root: post_root.into(),
        header: header.clone(),
        prev_frontier_peaks: vec![],
        auth: L1LandmarkAuthProof::Stark {
            statement,
            stark_proof: proof.into(),
        },
    };
    (
        landmark,
        qtn_zk::compute_wots_validator_set_anchor(&root, 1),
    )
}

mod qmdb;
pub use qmdb::verify_qmdb_verifiable_state_proof_cbor;

/// QMDB state inclusion/exclusion plus portable Simplex finality.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexStateProofCbor {
    #[cbor(key = 1)]
    pub state_key: ByteArray<32>,
    #[cbor(key = 2)]
    pub verifiable_proof_cbor: ByteBuf,
    #[cbor(key = 3)]
    pub target_header: SimplexHeader,
    #[cbor(key = 4)]
    pub auth: SimplexProofAuthCbor,
}

impl SimplexStateProofCbor {
    pub fn from_json(body: &Value) -> Result<Self, String> {
        let target_header: SimplexHeader =
            cbor2::from_slice(&hex_field(body, "simplexHeaderCborHex")?)
                .map_err(|e| e.to_string())?;
        if hex_field(body, "state_root_hex")? != *target_header.state_root
            || body["anchor_height"].as_u64() != Some(target_header.height)
        {
            return Err("SIMPLEX_STATE_ANCHOR_MISMATCH".into());
        }
        Ok(Self {
            state_key: ByteArray::new(
                hex_field(body, "state_key_hex")?
                    .try_into()
                    .map_err(|_| "INVALID_STATE_KEY")?,
            ),
            verifiable_proof_cbor: hex_field(body, "verifiable_proof_cbor_hex")?.into(),
            target_header,
            auth: cbor2::from_slice(&hex_field(body, "simplexAuthCborHex")?)
                .map_err(|e| e.to_string())?,
        })
    }

    /// Return the authenticated QMDB result, finality trust anchor digest and pin status.
    /// Display fields from the accompanying JSON are unauthenticated.
    pub fn verify<T>(
        &self,
        expected_key: &Hash256,
        trust: &SimplexVerifierTrust<'_>,
        verify_qmdb: impl FnOnce(&Hash256, &Hash256, &[u8]) -> Result<T, String>,
    ) -> Result<(T, Hash256, bool), String> {
        if *self.state_key != *expected_key {
            return Err("SIMPLEX_STATE_KEY_MISMATCH".into());
        }
        let (_, digest, pinned) = self.auth.verify_header(&self.target_header, trust)?;
        if !pinned && !trust.allow_unpinned {
            return Err("SIMPLEX_PROOF_UNPINNED".into());
        }
        let value = verify_qmdb(
            expected_key,
            &self.target_header.state_root,
            &self.verifiable_proof_cbor,
        )?;
        Ok((value, digest, pinned))
    }
}

/// Compact binary CBOR randomness beacon proof (`Accept: application/cbor`, `~680 B` under `"simplex-landmark"`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexBeaconProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub beacon_kind: String,
    #[cbor(key = 3)]
    pub target_header: SimplexHeader,
    #[cbor(key = 4)]
    pub auth: SimplexProofAuthCbor,
}

fn verify_tsa_leaf(
    hdr: &SimplexHeader,
    digest: &Hash256,
    submitter: AccountId,
    ordinal: u64,
    tx: Option<&CanonicalTxEntry>,
    op: Option<&CanonicalSysOpEntry>,
    proof: &[u8],
) -> Result<(), String> {
    let invalid = |e: String| format!("TSA_TOKEN_INVALID: {e}");
    match (tx, op) {
        (Some(entry), None) => {
            entry.payload.validate_canonical().map_err(invalid)?;
            if entry.sender != submitter
                || entry.chain_id != hdr.chain_id
                || !matches!(
                    &entry.payload,
                    CanonicalTxPayload::Standard {
                        payload: SystemPrimitivePayload::AnchorTimestampDigest { digest: d }
                    } if ct_eq_bytes(&**d, digest)
                )
            {
                return Err("TSA_TOKEN_INVALID: transaction mismatch".into());
            }
            verify_tx_inclusion_proof(
                &hdr.tx_subtree_root,
                hdr.tx_count as u64,
                ordinal,
                &entry.tx_id(),
                proof,
            )
        }
        (None, Some(entry)) => {
            entry.validate_canonical().map_err(invalid)?;
            if ordinal >= hdr.system_op_count as u64
                || !matches!(
                    entry,
                    CanonicalSysOpEntry::Standard {
                        op: SystemOp::AnchorTimestampDigest { digest: d, height, timestamp_unix_ms, owner }
                    } if ct_eq_bytes(&**d, digest) && *owner == submitter
                        && *height == hdr.height && *timestamp_unix_ms == hdr.timestamp_unix_ms
                )
            {
                return Err("TSA_TOKEN_INVALID: system operation mismatch".into());
            }
            let root = evaluate_subtree_inclusion_proof(
                0,
                hdr.system_op_count as u64,
                ordinal,
                &entry.leaf_hash(),
                proof,
            )
            .map_err(invalid)?;
            if root != *hdr.system_ops_subtree_root {
                return Err("TSA_TOKEN_INVALID: system operation root mismatch".into());
            }
            Ok(())
        }
        _ => Err("TSA_TOKEN_MALFORMED: exactly one anchoring entry required".into()),
    }
}

/// Compact binary CBOR PQ Timestamp Authority token (`Accept: application/cbor`, `~1.1 KB` under `"simplex-landmark"`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexTsaProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub submitter: AccountId,
    #[cbor(key = 4)]
    pub target_header: SimplexHeader,
    #[cbor(key = 5)]
    pub tx_ordinal: u32,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_entry: Option<CanonicalTxEntry>,
    #[cbor(key = 7)]
    pub tx_inclusion_proof: ByteBuf,
    #[cbor(key = 8)]
    pub auth: SimplexProofAuthCbor,
    /// Mutually exclusive with key 6. Keys 5 and 7 are relative to the selected subtree.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysop_entry: Option<CanonicalSysOpEntry>,
}

/// Compact binary CBOR transaction inclusion proof (`GET /rpc/tx/{height}/{ordinal}/proof`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexTxProofCbor {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub target_header: SimplexHeader,
    #[cbor(key = 3)]
    pub tx_ordinal: u32,
    #[cbor(key = 4)]
    pub tx_entry: CanonicalTxEntry,
    #[cbor(key = 5)]
    pub tx_inclusion_proof: ByteBuf,
    #[cbor(key = 6)]
    pub auth: SimplexProofAuthCbor,
}

/// Verifies a binary CBOR randomness beacon proof (`Accept: application/cbor`) offline (`< 5 µs` on Landmark).
pub fn verify_randomness_beacon_proof_cbor(
    raw_cbor: &[u8],
    trust: &SimplexVerifierTrust<'_>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let env: SimplexBeaconProofCbor =
        cbor2::from_slice(raw_cbor).map_err(|e| format!("BEACON_CBOR_DECODE_FAILED: {e}"))?;
    if env.version != 1 {
        return Err("BEACON_CBOR_UNSUPPORTED_VERSION".into());
    }
    let (proof_height, consensus_pk_digest, consensus_pk_pinned) =
        env.auth.verify_header(&env.target_header, trust)?;
    let hdr = &env.target_header;
    let (target_h, target_ts, fast, strong, round, weak, contrib, min_c) =
        match env.beacon_kind.as_str() {
            "latest" | "height" => (
                hdr.height,
                hdr.timestamp_unix_ms,
                *hdr.block_entropy,
                *hdr.latest_strong_beacon,
                hdr.latest_strong_beacon_round,
                false,
                None,
                None,
            ),
            "round" => {
                let sb = hdr
                    .settled_strong_beacon
                    .as_ref()
                    .ok_or("BEACON_CBOR_MISSING_SETTLED_STRONG_BEACON")?;
                if sb.resolved_height != hdr.height
                    || sb.resolved_timestamp_unix_ms != hdr.timestamp_unix_ms
                {
                    return Err("BEACON_CBOR_SETTLED_RECORD_MISMATCH".into());
                }
                (
                    sb.resolved_height,
                    sb.resolved_timestamp_unix_ms,
                    *hdr.block_entropy,
                    *sb.beacon_output,
                    sb.round,
                    sb.weak,
                    Some(sb.contributor_count),
                    Some(sb.min_contributors),
                )
            }
            other => return Err(format!("BEACON_CBOR_UNKNOWN_KIND: {other}")),
        };
    let derived_randomness = match derive_domain_and_context {
        Some((domain, ctx)) => {
            if env.beacon_kind == "round" {
                if weak {
                    return Err("BEACON_ROUND_WEAK".into());
                }
                Some(derive_strong_beacon_round_randomness(
                    &hdr.chain_id,
                    round,
                    target_h,
                    &strong,
                    domain,
                    ctx,
                ))
            } else {
                Some(derive_onchain_randomness(
                    &hdr.chain_id,
                    target_h,
                    &fast,
                    &strong,
                    domain,
                    ctx,
                ))
            }
        }
        None => None,
    };
    Ok(VerifiedRandomnessBeaconProof {
        kind: env.beacon_kind,
        chain_id: hdr.chain_id.clone(),
        height: target_h,
        proof_height,
        timestamp_unix_ms: target_ts,
        fast_beacon: fast,
        latest_strong_beacon: strong,
        strong_beacon_round: round,
        strong_beacon_verified: true,
        weak,
        contributor_count: contrib,
        min_contributors: min_c,
        derived_randomness,
        state_root: *hdr.state_root,
        block_state_root: *hdr.block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

/// Verifies a binary CBOR PQ Timestamp Authority token (`Accept: application/cbor`, `~1.1 KB`, `< 5 µs` on Landmark).
pub fn verify_timestamp_token_cbor(
    raw_cbor: &[u8],
    expected_digest: Option<&Hash256>,
    trust: &SimplexVerifierTrust<'_>,
) -> Result<VerifiedTimestampToken, String> {
    let env: SimplexTsaProofCbor =
        cbor2::from_slice(raw_cbor).map_err(|e| format!("TSA_CBOR_DECODE_FAILED: {e}"))?;
    if env.version != 1 {
        return Err("TSA_CBOR_UNSUPPORTED_VERSION".into());
    }
    if let Some(exp) = expected_digest {
        if !ct_eq_bytes(exp, &*env.digest) {
            return Err("TSA_CBOR_DIGEST_MISMATCH".into());
        }
    }
    let (proven_at_height, consensus_pk_digest, consensus_pk_pinned) =
        env.auth.verify_header(&env.target_header, trust)?;
    verify_tsa_leaf(
        &env.target_header,
        &env.digest,
        env.submitter,
        env.tx_ordinal as u64,
        env.tx_entry.as_ref(),
        env.sysop_entry.as_ref(),
        &env.tx_inclusion_proof,
    )?;
    Ok(VerifiedTimestampToken {
        digest: *env.digest,
        submitter: env.submitter,
        anchored_height: env.target_header.height,
        anchored_timestamp_unix_ms: env.target_header.timestamp_unix_ms,
        fast_beacon: *env.target_header.block_entropy,
        latest_strong_beacon: *env.target_header.latest_strong_beacon,
        chain_id: env.target_header.chain_id,
        proven_at_height,
        state_root: *env.target_header.state_root,
        block_state_root: *env.target_header.block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    })
}

/// Verifies a binary CBOR transaction inclusion proof (`GET /rpc/tx/{height}/{ordinal}/proof`) offline.
pub fn verify_tx_proof_cbor(
    raw_cbor: &[u8],
    trust: &SimplexVerifierTrust<'_>,
) -> Result<(SimplexHeader, u32, CanonicalTxEntry, u64), String> {
    let env: SimplexTxProofCbor =
        cbor2::from_slice(raw_cbor).map_err(|e| format!("TX_PROOF_CBOR_DECODE_FAILED: {e}"))?;
    if env.version != 1 {
        return Err("TX_PROOF_CBOR_UNSUPPORTED_VERSION".into());
    }
    let (proven_at_height, _, pinned) = env.auth.verify_header(&env.target_header, trust)?;
    if !pinned {
        return Err("TX_PROOF_UNPINNED".into());
    }
    env.tx_entry.payload.validate_canonical()?;
    if env.tx_entry.chain_id != env.target_header.chain_id {
        return Err("TX_PROOF_CBOR_CHAIN_ID_MISMATCH".into());
    }
    verify_tx_inclusion_proof(
        &*env.target_header.tx_subtree_root,
        env.target_header.tx_count as u64,
        env.tx_ordinal as u64,
        &env.tx_entry.tx_id(),
        &env.tx_inclusion_proof,
    )?;
    Ok((
        env.target_header,
        env.tx_ordinal,
        env.tx_entry,
        proven_at_height,
    ))
}

#[test]
fn light_client_unpinned_cbor_is_not_a_trust_anchor() {
    let header = crate::block::epoch_test_header();
    let auth = SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest: [0; 32].into(),
        validator_pks: vec![],
        signatures: vec![],
        ancestry_proof: None,
    };
    let mut trust = SimplexVerifierTrust::default();
    assert_eq!(
        auth.verify_header(&header, &trust).unwrap_err(),
        "SIMPLEX_PROOF_UNPINNED"
    );
    trust.allow_unpinned = true;
    assert_eq!(
        auth.verify_header(&header, &trust).unwrap_err(),
        "SIMPLEX_CBOR_PROOF_MISSING_VALIDATOR_PKS"
    );
}
