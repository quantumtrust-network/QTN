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

use crate::chain_kernel::{
    bft_quorum, derive_onchain_randomness, derive_strong_beacon_round_randomness, AccountId,
    AccountState, FinalizedPublicBlock, SignedPasskeyTx, StateRootInputs, SystemPrimitivePayload,
};
use crate::committee::{
    qtn_mldsa65_namespaced_payload, QTN_COMMONWARE_MLDSA65_CTX, QTN_SIMPLEX_BASE_NAMESPACE,
};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::Hash256;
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
use serde_bytes::ByteArray;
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

fn verify_simplex_mldsa65_finality(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<(String, PortableSimplexBlock, u64, Hash256, bool), String> {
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

    let raw_target = hex::decode(
        bundle
            .get("simplexBlockCborHex")
            .or_else(|| bundle.get("simplex_block_cbor_hex"))
            .and_then(Value::as_str)
            .ok_or("SIMPLEX_PROOF_MALFORMED: missing simplexBlockCborHex")?,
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
    let mut prev_digest = PortableSimplexBlock::digest_of_raw_cbor(&raw_target);
    if !raw_pks.iter().any(|pk| ct_eq_bytes(pk, &*target_block.proposer_pk)) {
        return Err("SIMPLEX_PROOF_INVALID: target block proposer_pk not in validator set".into());
    }
    if target_block.view <= target_block.parent_view {
        return Err("SIMPLEX_PROOF_INVALID: target block view <= parent_view".into());
    }

    let mut certified_block = target_block.clone();
    let mut certified_digest = prev_digest;
    if let Some(chain_arr) = bundle
        .get("ancestorChainCborHex")
        .or_else(|| bundle.get("ancestor_chain_cbor_hex"))
        .and_then(Value::as_array)
    {
        if chain_arr.len() > 64 {
            return Err("SIMPLEX_PROOF_MALFORMED: ancestorChainCborHex exceeds limit 64".into());
        }
        for (i, item) in chain_arr.iter().enumerate() {
            let raw_next = hex::decode(
                item.as_str()
                    .ok_or("SIMPLEX_PROOF_MALFORMED: ancestor block must be hex string")?,
            )
            .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: ancestor[{i}] hex: {e}"))?;
            let next: PortableSimplexBlock = cbor2::from_slice(&raw_next)
                .map_err(|e| format!("SIMPLEX_PROOF_MALFORMED: ancestor[{i}] CBOR: {e}"))?;
            if next.chain_id != chain_id
                || next.epoch != certified_block.epoch
                || next.view <= certified_block.view
                || next.parent_view != certified_block.view
                || certified_block.height.checked_add(1) != Some(next.height)
                || next.timestamp_unix_ms <= certified_block.timestamp_unix_ms
                || !ct_eq_bytes(&*next.parent_digest, &prev_digest)
                || !raw_pks.iter().any(|pk| ct_eq_bytes(pk, &*next.proposer_pk))
            {
                return Err(format!(
                    "SIMPLEX_PROOF_INVALID: broken ancestry link at suffix index {i}"
                ));
            }
            prev_digest = PortableSimplexBlock::digest_of_raw_cbor(&raw_next);
            certified_block = next;
            certified_digest = prev_digest;
        }
    }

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
    encode_commonware_varint_u64(certified_block.epoch, &mut msg);
    encode_commonware_varint_u64(certified_block.view, &mut msg);
    encode_commonware_varint_u64(certified_block.parent_view, &mut msg);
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
        target_block,
        certified_block.height,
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

    if proof_format == "simplex-mldsa65-v1"
        || bundle.get("validatorPublicKeysHex").is_some()
        || bundle.get("validator_public_keys_hex").is_some()
    {
        let (chain_id, target_block, certified_height, consensus_pk_digest, consensus_pk_pinned) =
            verify_simplex_mldsa65_finality(bundle, pinned_consensus_pk_digest)?;
        let block_state_root = *target_block.expected_block_state_root;
        let state_root = bundle
            .get("state_root_hex")
            .or_else(|| bundle.get("stateRootHex"))
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .unwrap_or([0u8; 32]);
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
                let fast = *target_block.block_entropy;
                let strong = *target_block.latest_strong_beacon;
                let round = target_block.latest_strong_beacon_round;
                if let Some(h) = bundle.get("height").and_then(Value::as_u64) {
                    if h != target_block.height {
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
                    if ts != target_block.timestamp_unix_ms {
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
                    target_block.height,
                    target_block.timestamp_unix_ms,
                    fast,
                    strong,
                    round,
                    false,
                    None,
                    None,
                )
            }
            "round" => {
                let sb = target_block.settled_strong_beacon.as_ref().ok_or(
                    "BEACON_PROOF_INVALID: finalized Simplex block does not carry settled_strong_beacon",
                )?;
                let round = bundle
                    .get("strongBeaconRound")
                    .or_else(|| bundle.get("strong_beacon_round"))
                    .and_then(Value::as_u64)
                    .unwrap_or(sb.round);
                if sb.round != round
                    || sb.resolved_height != target_block.height
                    || sb.resolved_timestamp_unix_ms != target_block.timestamp_unix_ms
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
                    *target_block.block_entropy,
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

    if proof_format == "simplex-mldsa65-v1"
        || bundle.get("validatorPublicKeysHex").is_some()
        || bundle.get("validator_public_keys_hex").is_some()
    {
        let (chain_id, target_block, certified_height, consensus_pk_digest, consensus_pk_pinned) =
            verify_simplex_mldsa65_finality(bundle, pinned_consensus_pk_digest)?;
        if target_block.height != anchored_height
            || target_block.timestamp_unix_ms != anchored_timestamp_unix_ms
            || !ct_eq_bytes(&*target_block.block_entropy, &fast_beacon)
            || !ct_eq_bytes(&*target_block.latest_strong_beacon, &latest_strong_beacon)
        {
            return Err(
                "TSA_TOKEN_INVALID: token height/timestamp/beacons mismatch finalized Simplex anchoring block"
                    .into(),
            );
        }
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
        let state_root = bundle
            .get("state_root_hex")
            .or_else(|| bundle.get("stateRootHex"))
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .unwrap_or([0u8; 32]);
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
            block_state_root: *target_block.expected_block_state_root,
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
