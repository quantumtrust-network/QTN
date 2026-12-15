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
    derive_onchain_randomness, AccountId, AccountState, FinalizedPublicBlock, StateRootInputs,
};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::Hash256;
use crate::ring::ct_eq_bytes;
use crate::state_delta::{
    acct_state_key, beacon_round_state_key, decode_state_db_entry, encode_acct_value,
    global_state_key, tsa_digest_state_key, verify_standalone_v8_state_proof,
    BeaconNamespaceEntry, DecodedStateEntry, V8StateProof,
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

/// Offline verification result for `GET /chain/randomness/{latest,{height},round/{round}}`.
#[derive(Clone, Debug)]
pub struct VerifiedRandomnessBeaconProof {
    pub kind: String,
    pub chain_id: String,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub fast_beacon: Hash256,
    pub latest_strong_beacon: Hash256,
    pub strong_beacon_round: u64,
    pub derived_randomness: Option<Hash256>,
    pub state_root: Hash256,
    pub block_state_root: Hash256,
    pub consensus_pk_digest: Hash256,
    pub consensus_pk_pinned: bool,
}

/// Offline verification result for `POST /pki/tsa/timestamp` tokens.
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

/// Verifies a randomness beacon proof bundle (`GET /chain/randomness/{latest,{height},round/{round}}`)
/// offline against the `V8` unified `state_root`, `block_state_root`, and 43-of-64 `BlockFinality`
/// signature (`QTN-BFT-CLOCK-BEACON-V1` §4.1 & §4.4).
pub fn verify_randomness_beacon_proof_json(
    bundle: &Value,
    pinned_consensus_pk_digest: Option<&Hash256>,
    derive_domain_and_context: Option<(&str, &[u8])>,
) -> Result<VerifiedRandomnessBeaconProof, String> {
    let beacon_kind = bundle
        .get("beaconKind")
        .and_then(Value::as_str)
        .unwrap_or("latest")
        .to_string();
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

    let (target_height, target_ts_ms, fast_beacon, latest_strong_beacon, strong_beacon_round) =
        match beacon_kind.as_str() {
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
                (block_height, block_ts_ms, fast, strong, round)
            }
            "height" => {
                let fast = hash_field(bundle, "fastBeaconHex")?;
                let h = u64_field(bundle, "height")?;
                let ts = u64_field(bundle, "timestampUnixMs")?;
                if h != block_height
                    || ts != block_ts_ms
                    || !ct_eq_bytes(&fast, &block_entropy)
                {
                    return Err(
                        "BEACON_PROOF_INVALID: historical block header mismatches height/timestamp/fastBeaconHex"
                            .into(),
                    );
                }
                let strong = bundle
                    .get("latestStrongBeaconHex")
                    .and_then(Value::as_str)
                    .map(|_| hash_field(bundle, "latestStrongBeaconHex"))
                    .transpose()?
                    .unwrap_or([0u8; 32]);
                let round = bundle
                    .get("strongBeaconRound")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if bundle.get("stateProofCborHex").is_some() {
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
                }
                (h, ts, fast, strong, round)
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
                (resolved_h, resolved_ts, block_entropy, strong, round)
            }
            other => {
                return Err(format!(
                    "BEACON_PROOF_MALFORMED: unknown beaconKind '{}'",
                    other
                ))
            }
        };

    let derived_randomness = derive_domain_and_context.map(|(domain, ctx)| {
        derive_onchain_randomness(
            &chain_id,
            target_height,
            &fast_beacon,
            &latest_strong_beacon,
            domain,
            ctx,
        )
    });

    Ok(VerifiedRandomnessBeaconProof {
        kind: beacon_kind,
        chain_id,
        height: target_height,
        timestamp_unix_ms: target_ts_ms,
        fast_beacon,
        latest_strong_beacon,
        strong_beacon_round,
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

/// Verifies a PQ Timestamp Authority token (`POST /pki/tsa/timestamp`) offline against the `V8`
/// unified `state_root`, `block_state_root`, and 43-of-64 `BlockFinality` signature.
pub fn verify_timestamp_token_json(
    bundle: &Value,
    expected_digest: Option<&Hash256>,
    pinned_consensus_pk_digest: Option<&Hash256>,
) -> Result<VerifiedTimestampToken, String> {
    let digest = hash_field(bundle, "digestHex")?;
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
    let anchored_height = u64_field(bundle, "anchoredHeight")?;
    let anchored_timestamp_unix_ms = u64_field(bundle, "anchoredTimestampUnixMs")?;
    let fast_beacon = hash_field(bundle, "fastBeaconHex")?;
    let latest_strong_beacon = hash_field(bundle, "latestStrongBeaconHex")?;

    let (
        chain_id,
        proven_at_height,
        _block_ts_ms,
        state_root,
        block_state_root,
        consensus_pk_digest,
        consensus_pk_pinned,
    ) = verify_v8_block_and_finality(bundle, pinned_consensus_pk_digest)?;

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
