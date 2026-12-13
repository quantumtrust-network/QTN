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

use crate::chain_kernel::{AccountId, AccountState, FinalizedPublicBlock, StateRootInputs};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::ring::ct_eq_bytes;
use crate::mtc_plants::Hash256;
use crate::state_delta::{
    acct_state_key, decode_state_db_entry, encode_acct_value, verify_standalone_v8_state_proof,
    DecodedStateEntry, V8StateProof,
};
use serde_json::Value;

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
