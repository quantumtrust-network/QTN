//! RFC-002 Clean-Slate `V8` Unified State Keyspace, `StateDelta` Contract, and Standalone Proofs.
//!
//! All active QuantumTrust Network ledger state converges into a single 32-byte hashed keyspace:
//! `key = Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`.
//!
//! In multi-host `qtn-node` deployments, `StateDelta::to_kv_writes()` feeds Commonware's grafted
//! `QtnStateDb` (`qmdb::current::ordered::variable::partitioned::p64k::Db<mmb::Family, ...>`) and
//! `StateDelta::appended_mtc_entries` feeds the dual-track `MtcTiledLogStore` (`ct_mmb_root`). In
//! single-host `qtn-core` mode, the identical `(Hash256, Vec<u8>)` active map powers deterministic
//! V8 state commitments and inclusion/exclusion proofs without pulling `commonware-*` into
//! `qtn-core` or `qtn-cli`.

use crate::account_id::AccountId;
use crate::chain_kernel::{
    EmissionEmaState, GasRateState, PasskeyAccountState, QueuedThresholdSyscall,
    ThresholdSyscallReceipt,
};
use crate::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use crate::identity::IdentityRegistration;
use crate::mtc_plants::{CtCertRecord, Hash256, MtcCaTrack, MtcLogEntry};
use crate::pq_vetkd::{PqVetKdCiphertext, PqVetKdMasterPublicKey};
use crate::rewards::StakingRewardBalance;
use crate::stable_codec::{
    from_compact_slice, to_canonical_compact_vec, to_canonical_compact_vec_into,
};
use crate::system_ops::SystemOp;
use crate::x509::DistinguishedName;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Domain prefix for all `QtnStateDb` V8 keys (`Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`).
pub const STATE_KEY_DOMAIN_PREFIX: &[u8] = b"QTN-STATE-V8|";

pub const NS_GLOBAL: &str = "GLOBAL";
pub const NS_ACCT: &str = "ACCT";
pub const NS_DELEG: &str = "DELEG";
pub const NS_RVOTE: &str = "RVOTE";
pub const NS_CERT: &str = "CERT";
pub const NS_IDENT: &str = "IDENT";
pub const NS_DACME: &str = "DACME";
pub const NS_SIGNER: &str = "SIGNER";
pub const NS_COMM: &str = "COMM";
pub const NS_SLASH: &str = "SLASH";
pub const NS_REWARD: &str = "REWARD";
pub const NS_SYSCALL: &str = "SYSCALL";
pub const NS_RECEIPT: &str = "RECEIPT";
pub const NS_THRESHOLD_HISTORY: &str = "THIST";
pub const NS_SYSOP: &str = "SYSOP";
pub const NS_BEACON_BUF: &str = "BBUF";
pub const NS_BEACON: &str = "BEACON";
pub const NS_VETKD_KEY: &str = "VK";

/// Budget projection, independent of static MPK material.
pub fn vetkd_budget_state_key(key_id: &Hash256) -> Hash256 {
    let mut id = [0; 33];
    id[0] = 1;
    id[1..].copy_from_slice(key_id);
    state_db_key(NS_VETKD_KEY, &id)
}

// Value-prefix discriminants so `QtnStateDb::stream_range(..)` can losslessly reconstruct
// preimage-keyed records from hashed 32-byte keys and verify key preimage integrity on cold boot.
const TAG_GLOBAL: u8 = 0x01;
const TAG_ACCT: u8 = 0x02;
const TAG_DELEG: u8 = 0x03;
const TAG_RVOTE: u8 = 0x04;
const TAG_CERT: u8 = 0x05;
const TAG_IDENT: u8 = 0x06;
const TAG_DACME: u8 = 0x07;
const TAG_SIGNER: u8 = 0x08;
const TAG_COMM: u8 = 0x09;
const TAG_SLASH: u8 = 0x0A;
const TAG_REWARD: u8 = 0x0B;
const TAG_SYSCALL: u8 = 0x0C;
const TAG_RECEIPT: u8 = 0x0D;
const TAG_THRESHOLD_HISTORY: u8 = 0x0F;
const TAG_SYSOP: u8 = 0x0E;
const TAG_BEACON_BUF: u8 = 0x10;
const TAG_BEACON: u8 = 0x11;
const TAG_VETKD_BUDGET: u8 = 0x12;

/// Computes the canonical 32-byte `QtnStateDb` key `Sha256("QTN-STATE-V8|<ns>|" || canonical_id)`.
pub fn state_db_key(ns: &str, canonical_id: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(STATE_KEY_DOMAIN_PREFIX);
    h.update(ns.as_bytes());
    h.update(b"|");
    h.update(canonical_id);
    h.finalize().into()
}

#[inline]
pub fn global_state_key() -> Hash256 {
    state_db_key(NS_GLOBAL, b"")
}

#[inline]
pub fn acct_state_key(id: &AccountId) -> Hash256 {
    state_db_key(NS_ACCT, id.as_bytes())
}

#[inline]
pub fn deleg_state_key(delegator: &AccountId, validator: &AccountId) -> Hash256 {
    let mut id = [0u8; 32];
    id[..16].copy_from_slice(delegator.as_bytes());
    id[16..].copy_from_slice(validator.as_bytes());
    state_db_key(NS_DELEG, &id)
}

#[inline]
pub fn rvote_state_key(validator: &AccountId) -> Hash256 {
    state_db_key(NS_RVOTE, validator.as_bytes())
}

#[inline]
pub fn cert_state_key(smt_key: &Hash256) -> Hash256 {
    state_db_key(NS_CERT, smt_key)
}

#[inline]
pub fn ident_state_key(uri: &str) -> Hash256 {
    state_db_key(NS_IDENT, uri.as_bytes())
}

#[inline]
pub fn dacme_state_key(attestation_digest: &Hash256) -> Hash256 {
    state_db_key(NS_DACME, attestation_digest)
}

#[inline]
pub fn signer_state_key(id: &AccountId) -> Hash256 {
    state_db_key(NS_SIGNER, id.as_bytes())
}

#[inline]
pub fn history_state_key(id: &Hash256) -> Hash256 {
    state_db_key(NS_THRESHOLD_HISTORY, id)
}

pub fn comm_state_key(slot: ThresholdKeySlot) -> Hash256 {
    state_db_key(NS_COMM, &[slot.tag_byte()])
}

#[inline]
pub fn slash_state_key(
    slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    culprit: &AccountId,
) -> Hash256 {
    let mut id = [0u8; 29];
    id[0] = slot.tag_byte();
    id[1..9].copy_from_slice(&bundle_id.to_be_bytes());
    id[9..13].copy_from_slice(&slot_idx.to_be_bytes());
    id[13..29].copy_from_slice(culprit.as_bytes());
    state_db_key(NS_SLASH, &id)
}

#[inline]
pub fn reward_state_key(account: &AccountId) -> Hash256 {
    state_db_key(NS_REWARD, account.as_bytes())
}

#[inline]
pub fn syscall_state_key(call_id: u64) -> Hash256 {
    state_db_key(NS_SYSCALL, &call_id.to_be_bytes())
}

#[inline]
pub fn receipt_state_key(call_id: u64) -> Hash256 {
    state_db_key(NS_RECEIPT, &call_id.to_be_bytes())
}

#[inline]
pub fn sysop_state_key(seq_idx: u64) -> Hash256 {
    state_db_key(NS_SYSOP, &seq_idx.to_be_bytes())
}

#[inline]
pub fn beacon_buf_state_key(round: u64, contributor: &AccountId) -> Hash256 {
    let mut id = [0u8; 24];
    id[..8].copy_from_slice(&round.to_be_bytes());
    id[8..].copy_from_slice(contributor.as_bytes());
    state_db_key(NS_BEACON_BUF, &id)
}

#[inline]
pub fn beacon_round_state_key(round: u64) -> Hash256 {
    state_db_key(NS_BEACON, &round.to_be_bytes())
}

#[inline]
pub fn timelock_utc_state_key(unlock_unix_secs: u64) -> Hash256 {
    let mut id = [0u8; 11];
    id[..3].copy_from_slice(b"TL|");
    id[3..].copy_from_slice(&unlock_unix_secs.to_be_bytes());
    state_db_key(NS_BEACON, &id)
}

#[inline]
pub fn tsa_digest_state_key(digest: &Hash256) -> Hash256 {
    let mut id = [0u8; 36];
    id[..4].copy_from_slice(b"TSA|");
    id[4..].copy_from_slice(digest);
    state_db_key(NS_BEACON, &id)
}

/// One sampling checkpoint per 32-height interval. A height gap uses
/// the first finalized block in the interval, never a wall-clock estimate.
pub const DACME_CHECKPOINT_BLOCKS: u64 = 32;

pub fn dacme_anchor_state_key(height: u64) -> Hash256 {
    let mut id = [0u8; 14];
    id[..6].copy_from_slice(b"DACME|");
    id[6..].copy_from_slice(&(height / DACME_CHECKPOINT_BLOCKS).to_be_bytes());
    state_db_key(NS_BEACON, &id)
}

fn slot_from_tag_byte(b: u8) -> Result<ThresholdKeySlot, String> {
    match b {
        1 => Ok(ThresholdKeySlot::Root),
        2 => Ok(ThresholdKeySlot::Ica),
        3 => Ok(ThresholdKeySlot::VetKd),
        other => Err(format!("invalid ThresholdKeySlot tag byte: {other}")),
    }
}

/// Immutable genesis anchor persisted once at height `0` in `HeadMeta` (`RFC-002 §3.1`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GenesisStaticAnchor {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub validator_pool_account: AccountId,
    #[cbor(key = 3)]
    pub signer_pool_account: AccountId,
    #[cbor(key = 4)]
    pub archive_pool_account: AccountId,
    #[cbor(key = 5)]
    pub treasury_pool_account: AccountId,
    #[cbor(key = 6)]
    pub insurance_pool_account: AccountId,
    #[cbor(key = 7)]
    pub ica_country: String,
    #[cbor(key = 8)]
    pub ica_organization: String,
    #[cbor(key = 9)]
    pub ica_common_name: String,
    #[cbor(key = 10)]
    pub ica_ski: ByteArray<20>,
    #[cbor(key = 11)]
    pub root_cert_der: ByteBuf,
    #[cbor(key = 12)]
    pub ica_cert_der: ByteBuf,
    #[cbor(key = 13)]
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    /// SHA-256 digest of `ica_transcript.pk_bytes` so cold-boot restore detects key mismatches.
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ica_transcript_pk_sha256: Option<ByteArray<32>>,
}

impl GenesisStaticAnchor {
    pub fn ica_dn(&self) -> DistinguishedName {
        DistinguishedName {
            country: self.ica_country.clone(),
            organization: self.ica_organization.clone(),
            common_name: self.ica_common_name.clone(),
        }
    }
}

/// Unified certificate lifecycle state stored under `CERT | cert_smt_key(issuer_ski, serial_be)`
/// (`RFC-002 §2.2 & §3.1`).
///
/// Consolidates `cert_owners`, `CtCertRecord`, and RFC 5280 `revocation_date` into one
/// authenticated `QtnStateDb` record so a single `KeyValueProof` proves `Active` / `Revoked`
/// status and an `ExclusionProof` proves the serial was never issued.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PersistedCertState {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<AccountId>,
    #[cbor(key = 2)]
    pub record: CtCertRecord,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_date: Option<String>,
}

/// Strictly constant-size (`~200 B`) global chain economics header stored at `GLOBAL | ""`.
///
/// All variable-cardinality tables (`staking_rewards.pending`, `pending_syscalls`,
/// `completed_receipts`, and `pending_system_ops`) live in dedicated per-item namespaces
/// (`REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`) so `GLOBAL` can never approach `QTN_STATE_MAX_VALUE_BYTES`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalEconomicsState {
    pub height: u64,
    pub last_block_timestamp_ms: u64,
    pub total_liquid_and_locked_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub cumulative_slashed_uqtn: u64,
    pub total_gas_supply: u64,
    pub cumulative_gas_minted: u64,
    pub cumulative_gas_consumed: u64,
    pub cumulative_gas_refunded: u64,
    pub gas_rate: GasRateState,
    pub emission_ema: EmissionEmaState,
    pub validator_reward_carry_uqtn: u64,
    pub signer_reward_carry_uqtn: u64,
    pub next_call_id: u64,
    pub threshold_accounting: crate::threshold::Accounting,
    pub next_bundle_id: u64,
    pub clock_genesis_unix_ms: u64,
    pub genesis_unix_ms: u64,
    pub fast_beacon: ByteArray<32>,
    pub latest_strong_beacon: ByteArray<32>,
    pub latest_strong_beacon_round: u64,
    pub beacon_window_blocks: u64,
    /// Certified active L1 consensus validator account roster for `O(1)` StrongBeacon eligibility
    /// & quorum capacity calculation (`R2-TB-02`, `B05`, `R2-TB-09`).
    pub beacon_l1_validators: Vec<AccountId>,
    /// Wall-slot cadence for StrongBeacon rounds when `genesis_unix_ms > 0` (`R2-TB-08`; default `30`
    /// 2-second slots = `60 s`, capping daily rounds regardless of burst block rate).
    pub beacon_window_slots: u64,
    /// Height and wall-slot anchor where the current active StrongBeacon round opened its fresh
    /// collection window (`R2-TB-03`, `B04` — prevents empty catch-up rounds after L2 downtime).
    pub active_beacon_round_start_height: u64,
    pub active_beacon_round_start_slot: u64,
}

/// Historical draw inputs. Only current keys may authenticate the sampled
/// IDs, and the current full roster continues to determine the quorum.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DacmeAnchor {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub fast_beacon: ByteArray<32>,
    #[cbor(key = 3)]
    pub strong_beacon: ByteArray<32>,
    #[cbor(key = 4)]
    pub attestors: Vec<crate::shamir::NodeId>,
}

/// Temporary encrypted seed pre-commitment stored in `NS_BEACON_BUF` during round `r` collection
/// and unconditionally deleted in the same `StateDelta` that resolves `StrongBeaconRecord(r)`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BeaconSeedCommitmentRecord {
    #[cbor(key = 1)]
    pub round: u64,
    #[cbor(key = 2)]
    pub contributor: AccountId,
    #[cbor(key = 3)]
    pub committed_height: u64,
    /// The live payload survives standalone snapshots. QMDB commits only its
    /// digest and recovers outstanding payloads from the hot witness archive.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<std::sync::Arc<PqVetKdCiphertext>>,
    #[cbor(key = 5)]
    pub ciphertext_digest: ByteArray<32>,
}

impl BeaconSeedCommitmentRecord {
    pub(crate) fn new(
        round: u64,
        contributor: AccountId,
        committed_height: u64,
        ct: PqVetKdCiphertext,
    ) -> Self {
        let ciphertext_digest = ct.beacon_digest();
        Self {
            round,
            contributor,
            committed_height,
            ciphertext_digest,
            ciphertext: (!ct.is_pruned_seed()).then(|| std::sync::Arc::new(ct)),
        }
    }

    pub fn restore_witness(&mut self, ct: &PqVetKdCiphertext) -> Result<(), String> {
        if ct.is_pruned_seed() || ct.beacon_digest() != self.ciphertext_digest {
            return Err("BEACON_SEED_WITNESS_MISMATCH".into());
        }
        self.ciphertext = Some(std::sync::Arc::new(ct.clone()));
        Ok(())
    }
}

/// Permanent verifiable summary of a resolved zero-bias `StrongBeacon` round (`~96 B` in `NS_BEACON`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StrongBeaconRecord {
    #[cbor(key = 1)]
    pub round: u64,
    #[cbor(key = 2)]
    pub target_height: u64,
    #[cbor(key = 3)]
    pub resolved_height: u64,
    #[cbor(key = 4)]
    pub resolved_timestamp_unix_ms: u64,
    #[cbor(key = 5)]
    pub contributor_count: u32,
    #[cbor(key = 6)]
    pub beacon_output: ByteArray<32>,
    #[cbor(key = 7)]
    pub sk_digest: ByteArray<32>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slashed_contributors: Vec<AccountId>,
    /// `true` when `contributor_count < min_contributors` (e.g. single-host 0-contributor mode or
    /// below `f_1 + 1` on multi-validator BFT): weak rounds are archived for auditability but MUST
    /// NOT advance `latest_strong_beacon` (`R2-TB-03`, `B04`).
    #[cbor(key = 9)]
    #[serde(default)]
    pub weak: bool,
    /// Minimum required distinct valid L1 contributors for this round (`f_1 + 1` on multi-validator BFT).
    #[cbor(key = 10)]
    #[serde(default)]
    pub min_contributors: u32,
    /// SHA3-256 commitment over the frozen `NS_BEACON_BUF` contributors & ciphertexts bound at
    /// derivation enqueue time (`R2-TB-01`, `V07`).
    #[cbor(key = 11)]
    #[serde(default)]
    pub seed_set_root: ByteArray<32>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_key_id: Option<ByteArray<32>>,
}

/// Publicly extracted `TimeLockUnixSec` identity private key archived in `NS_BEACON` (`"TL|" || secs_be64`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PublicTimelockKeyRecord {
    #[cbor(key = 1)]
    pub unlock_unix_secs: u64,
    #[cbor(key = 2)]
    pub resolved_height: u64,
    #[cbor(key = 3)]
    pub resolved_timestamp_unix_ms: u64,
    #[cbor(key = 4)]
    pub mpk_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub packed_sk_cbor: ByteBuf,
}

/// Position in the sealed block, after proposer filtering and reordering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum TimestampSource {
    Tx {
        #[cbor(key = 1)]
        ordinal: u32,
    },
    SysOp {
        #[cbor(key = 1)]
        ordinal: u32,
    },
}

/// Verifiable post-quantum timestamping anchor record stored in `NS_BEACON` (`"TSA|" || digest_32B`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TimestampAnchorRecord {
    #[cbor(key = 1)]
    pub digest: ByteArray<32>,
    #[cbor(key = 2)]
    pub anchored_height: u64,
    #[cbor(key = 3)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 4)]
    pub submitter: AccountId,
    #[cbor(key = 5)]
    pub fast_beacon: ByteArray<32>,
    #[cbor(key = 6)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<TimestampSource>,
}

/// Discriminated record stored under `NS_BEACON`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum BeaconNamespaceEntry {
    StrongBeacon {
        #[cbor(key = 1)]
        strong_beacon: StrongBeaconRecord,
    },
    PublicTimelockKey {
        #[cbor(key = 2)]
        timelock_key: PublicTimelockKeyRecord,
    },
    TimestampAnchor {
        #[cbor(key = 3)]
        timestamp_anchor: TimestampAnchorRecord,
    },
    DacmeCheckpoint {
        #[cbor(key = 4)]
        anchor: DacmeAnchor,
    },
}

impl BeaconNamespaceEntry {
    pub fn state_key(&self) -> Hash256 {
        match self {
            Self::DacmeCheckpoint { anchor } => dacme_anchor_state_key(anchor.height),
            Self::StrongBeacon { strong_beacon } => beacon_round_state_key(strong_beacon.round),
            Self::PublicTimelockKey { timelock_key } => {
                timelock_utc_state_key(timelock_key.unlock_unix_secs)
            }
            Self::TimestampAnchor { timestamp_anchor } => {
                tsa_digest_state_key(timestamp_anchor.digest.as_ref())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct GlobalEconomicsStateWire {
    #[cbor(key = 1)]
    height: u64,
    #[cbor(key = 2)]
    last_block_timestamp_ms: u64,
    #[cbor(key = 3)]
    total_liquid_and_locked_supply_uqtn: u64,
    #[cbor(key = 4)]
    cumulative_burned_uqtn: u64,
    #[cbor(key = 5)]
    cumulative_slashed_uqtn: u64,
    #[cbor(key = 6)]
    total_gas_supply: u64,
    #[cbor(key = 7)]
    cumulative_gas_minted: u64,
    #[cbor(key = 8)]
    cumulative_gas_consumed: u64,
    #[cbor(key = 9)]
    cumulative_gas_refunded: u64,
    #[cbor(key = 10)]
    gas_rate_cbor: ByteBuf,
    #[cbor(key = 11)]
    emission_ema_cbor: ByteBuf,
    #[cbor(key = 12)]
    validator_reward_carry_uqtn: u64,
    #[cbor(key = 13)]
    next_call_id: u64,
    #[cbor(key = 17)]
    threshold_accounting: crate::threshold::Accounting,
    #[cbor(key = 14)]
    next_bundle_id: u64,
    #[cbor(key = 15)]
    clock_genesis_unix_ms: u64,
    #[cbor(key = 16)]
    signer_reward_carry_uqtn: u64,
    #[cbor(key = 28)]
    #[serde(default)]
    genesis_unix_ms: u64,
    #[cbor(key = 29)]
    #[serde(default)]
    fast_beacon: ByteArray<32>,
    #[cbor(key = 30)]
    #[serde(default)]
    latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 31)]
    #[serde(default)]
    latest_strong_beacon_round: u64,
    #[cbor(key = 32)]
    #[serde(default)]
    beacon_window_blocks: u64,
    #[cbor(key = 33)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    beacon_l1_validators: Vec<AccountId>,
    #[cbor(key = 34)]
    #[serde(default)]
    beacon_window_slots: u64,
    #[cbor(key = 35)]
    #[serde(default)]
    active_beacon_round_start_height: u64,
    #[cbor(key = 36)]
    #[serde(default)]
    active_beacon_round_start_slot: u64,
}

impl GlobalEconomicsState {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        self.to_canonical_bytes_into(&mut out)?;
        Ok(out)
    }

    pub fn to_canonical_bytes_into(&self, out: &mut Vec<u8>) -> Result<(), String> {
        let wire = GlobalEconomicsStateWire {
            height: self.height,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            gas_rate_cbor: ByteBuf::from(to_canonical_compact_vec(&self.gas_rate)?),
            emission_ema_cbor: ByteBuf::from(to_canonical_compact_vec(&self.emission_ema)?),
            validator_reward_carry_uqtn: self.validator_reward_carry_uqtn,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            next_bundle_id: self.next_bundle_id,
            clock_genesis_unix_ms: self.clock_genesis_unix_ms,
            signer_reward_carry_uqtn: self.signer_reward_carry_uqtn,
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: self.fast_beacon,
            latest_strong_beacon: self.latest_strong_beacon,
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_l1_validators: self.beacon_l1_validators.clone(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
        };
        cbor2::to_canonical_vec_into(&wire, out)
            .map_err(|e| format!("encode GlobalEconomicsState: {e}"))
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, String> {
        let wire: GlobalEconomicsStateWire =
            cbor2::from_slice(bytes).map_err(|e| format!("decode GlobalEconomicsState: {e}"))?;
        Ok(Self {
            height: wire.height,
            last_block_timestamp_ms: wire.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: wire.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: wire.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: wire.cumulative_slashed_uqtn,
            total_gas_supply: wire.total_gas_supply,
            cumulative_gas_minted: wire.cumulative_gas_minted,
            cumulative_gas_consumed: wire.cumulative_gas_consumed,
            cumulative_gas_refunded: wire.cumulative_gas_refunded,
            gas_rate: from_compact_slice(&wire.gas_rate_cbor)?,
            emission_ema: from_compact_slice(&wire.emission_ema_cbor)?,
            validator_reward_carry_uqtn: wire.validator_reward_carry_uqtn,
            signer_reward_carry_uqtn: wire.signer_reward_carry_uqtn,
            next_call_id: wire.next_call_id,
            threshold_accounting: wire.threshold_accounting,
            next_bundle_id: wire.next_bundle_id,
            clock_genesis_unix_ms: wire.clock_genesis_unix_ms,
            genesis_unix_ms: wire.genesis_unix_ms,
            fast_beacon: wire.fast_beacon,
            latest_strong_beacon: wire.latest_strong_beacon,
            latest_strong_beacon_round: wire.latest_strong_beacon_round,
            beacon_window_blocks: wire.beacon_window_blocks,
            beacon_l1_validators: wire.beacon_l1_validators,
            beacon_window_slots: wire.beacon_window_slots,
            active_beacon_round_start_height: wire.active_beacon_round_start_height,
            active_beacon_round_start_slot: wire.active_beacon_round_start_slot,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct CertValueWire {
    #[cbor(key = 1)]
    smt_key: ByteArray<32>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<AccountId>,
    #[cbor(key = 3)]
    record_cbor: ByteBuf,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    revocation_date: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct IdentValueWire {
    #[cbor(key = 1)]
    uri: String,
    #[cbor(key = 2)]
    registration: IdentityRegistration,
}

// =============================================================================
// Tagged `QtnStateDb` Value Encoders & Lossless Preimage-Verifying Decoder
// =============================================================================

pub fn encode_global_value(g: &GlobalEconomicsState) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_GLOBAL];
    g.to_canonical_bytes_into(&mut out)?;
    Ok(out)
}

pub fn encode_acct_value(acct: &PasskeyAccountState) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_ACCT];
    to_canonical_compact_vec_into(acct, &mut out)?;
    Ok(out)
}

pub fn decode_acct_value(expected_id: &AccountId, raw: &[u8]) -> Result<PasskeyAccountState, String> {
    if raw.first().copied() != Some(TAG_ACCT) {
        return Err("invalid ACCT record tag".into());
    }
    let acct: PasskeyAccountState = from_compact_slice(&raw[1..])?;
    if &acct.account_id != expected_id {
        return Err("ACCT record account_id preimage mismatch".into());
    }
    Ok(acct)
}

pub fn encode_deleg_value(delegator: &AccountId, validator: &AccountId, uqtn: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(41);
    out.push(TAG_DELEG);
    out.extend_from_slice(delegator.as_bytes());
    out.extend_from_slice(validator.as_bytes());
    out.extend_from_slice(&uqtn.to_be_bytes());
    out
}

pub fn encode_rvote_value(validator: &AccountId, rate_uqtn: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(25);
    out.push(TAG_RVOTE);
    out.extend_from_slice(validator.as_bytes());
    out.extend_from_slice(&rate_uqtn.to_be_bytes());
    out
}

pub fn encode_cert_value(smt_key: &Hash256, state: &PersistedCertState) -> Result<Vec<u8>, String> {
    let wire = CertValueWire {
        smt_key: ByteArray::new(*smt_key),
        owner: state.owner,
        record_cbor: ByteBuf::from(to_canonical_compact_vec(&state.record)?),
        revocation_date: state.revocation_date.clone(),
    };
    let mut out = vec![TAG_CERT];
    cbor2::to_canonical_vec_into(&wire, &mut out).map_err(|e| format!("encode CERT record: {e}"))?;
    Ok(out)
}

pub fn decode_cert_value(expected_smt_key: &Hash256, raw: &[u8]) -> Result<PersistedCertState, String> {
    if raw.first().copied() != Some(TAG_CERT) {
        return Err("invalid CERT record tag".into());
    }
    let wire: CertValueWire =
        cbor2::from_slice(&raw[1..]).map_err(|e| format!("decode CERT record: {e}"))?;
    if wire.smt_key.as_slice() != expected_smt_key {
        return Err("CERT record smt_key preimage mismatch".into());
    }
    let record: CtCertRecord = from_compact_slice(&wire.record_cbor)?;
    Ok(PersistedCertState {
        owner: wire.owner,
        record,
        revocation_date: wire.revocation_date,
    })
}

pub fn encode_ident_value(uri: &str, reg: &IdentityRegistration) -> Result<Vec<u8>, String> {
    let wire = IdentValueWire {
        uri: uri.to_string(),
        registration: reg.clone(),
    };
    let mut out = vec![TAG_IDENT];
    cbor2::to_canonical_vec_into(&wire, &mut out)
        .map_err(|e| format!("encode IDENT record: {e}"))?;
    Ok(out)
}

pub fn encode_dacme_value(digest: &Hash256, expires_at_height: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(41);
    out.push(TAG_DACME);
    out.extend_from_slice(digest);
    out.extend_from_slice(&expires_at_height.to_be_bytes());
    out
}

pub fn encode_signer_value(reg: &L2SignerRegistration) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_SIGNER];
    cbor2::to_canonical_vec_into(reg, &mut out)
        .map_err(|e| format!("encode SIGNER record: {e}"))?;
    Ok(out)
}

pub fn encode_comm_value(state: &CommitteeEpochState) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_COMM];
    cbor2::to_canonical_vec_into(state, &mut out)
        .map_err(|e| format!("encode COMM record: {e}"))?;
    Ok(out)
}

pub fn encode_slash_value(
    slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    culprit: &AccountId,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(30);
    out.push(TAG_SLASH);
    out.push(slot.tag_byte());
    out.extend_from_slice(&bundle_id.to_be_bytes());
    out.extend_from_slice(&slot_idx.to_be_bytes());
    out.extend_from_slice(culprit.as_bytes());
    out
}

pub fn encode_reward_value(account: &AccountId, bal: StakingRewardBalance) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.push(TAG_REWARD);
    out.extend_from_slice(account.as_bytes());
    out.extend_from_slice(&bal.validator_uqtn.to_be_bytes());
    out.extend_from_slice(&bal.signer_uqtn.to_be_bytes());
    out
}

pub fn encode_syscall_value(call: &QueuedThresholdSyscall) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_SYSCALL];
    to_canonical_compact_vec_into(call, &mut out)?;
    Ok(out)
}

pub fn encode_receipt_value(receipt: &ThresholdSyscallReceipt) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_RECEIPT];
    to_canonical_compact_vec_into(receipt, &mut out)?;
    Ok(out)
}

pub fn encode_sysop_value(seq_idx: u64, op: &SystemOp) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(64);
    out.push(TAG_SYSOP);
    out.extend_from_slice(&seq_idx.to_be_bytes());
    cbor2::to_canonical_vec_into(op, &mut out).map_err(|e| format!("encode SYSOP record: {e}"))?;
    Ok(out)
}

pub fn encode_beacon_buf_value(rec: &BeaconSeedCommitmentRecord) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_BEACON_BUF];
    let commitment = BeaconSeedCommitmentRecord {
        ciphertext: None,
        ..rec.clone()
    };
    cbor2::to_canonical_vec_into(&commitment, &mut out)
        .map_err(|e| format!("encode BBUF record: {e}"))?;
    Ok(out)
}

pub fn encode_beacon_entry_value(entry: &BeaconNamespaceEntry) -> Result<Vec<u8>, String> {
    let mut out = vec![TAG_BEACON];
    cbor2::to_canonical_vec_into(entry, &mut out)
        .map_err(|e| format!("encode BEACON record: {e}"))?;
    Ok(out)
}

/// Decoded live entry from `QtnStateDb::stream_range(..)`.
#[derive(Clone, Debug)]
pub enum DecodedStateEntry {
    Global(GlobalEconomicsState),
    VetKdBudget(crate::pq_vetkd::lifecycle::MasterBudget),
    Account(PasskeyAccountState),
    Delegation {
        delegator: AccountId,
        validator: AccountId,
        amount_uqtn: u64,
    },
    ReserveVote {
        validator: AccountId,
        rate_uqtn: u64,
    },
    Certificate {
        smt_key: Hash256,
        state: PersistedCertState,
    },
    Identity {
        uri: String,
        registration: IdentityRegistration,
    },
    DacmeAttestation {
        digest: Hash256,
        expires_at_height: u64,
    },
    L2Signer(L2SignerRegistration),
    CommitteeEpoch(CommitteeEpochState),
    ThresholdHistory(crate::threshold_history::Record),
    FraudSlash {
        slot: ThresholdKeySlot,
        bundle_id: u64,
        slot_idx: u32,
        culprit: AccountId,
    },
    StakingReward {
        account: AccountId,
        balance: StakingRewardBalance,
    },
    PendingSyscall(QueuedThresholdSyscall),
    CompletedReceipt(ThresholdSyscallReceipt),
    PendingSystemOp {
        seq_idx: u64,
        op: SystemOp,
    },
    BeaconSeedCommitment(BeaconSeedCommitmentRecord),
    BeaconEntry(BeaconNamespaceEntry),
}

/// Decodes a `QtnStateDb` record and verifies that its embedded preimage hashes to `expected_key`.
pub fn decode_state_db_entry(
    expected_key: &Hash256,
    raw: &[u8],
) -> Result<DecodedStateEntry, String> {
    let Some((&tag, body)) = raw.split_first() else {
        return Err("corrupt QtnStateDb entry: empty value".into());
    };
    match tag {
        TAG_VETKD_BUDGET => {
            let b: crate::pq_vetkd::lifecycle::MasterBudget =
                cbor2::from_slice(body).map_err(|e| format!("decode VK budget: {e}"))?;
            b.free()?;
            if &vetkd_budget_state_key(&b.key_id) != expected_key
                || cbor2::to_canonical_vec(&b).map_err(|e| e.to_string())? != body
            {
                return Err("corrupt QtnStateDb VK budget".into());
            }
            Ok(DecodedStateEntry::VetKdBudget(b))
        }
        TAG_GLOBAL => {
            if &global_state_key() != expected_key {
                return Err("corrupt QtnStateDb GLOBAL key mismatch".into());
            }
            Ok(DecodedStateEntry::Global(
                GlobalEconomicsState::from_canonical_bytes(body)?,
            ))
        }
        TAG_ACCT => {
            let acct: PasskeyAccountState = from_compact_slice(body)?;
            if &acct_state_key(&acct.account_id) != expected_key {
                return Err("corrupt QtnStateDb ACCT key mismatch".into());
            }
            Ok(DecodedStateEntry::Account(acct))
        }
        TAG_DELEG => {
            if body.len() != 40 {
                return Err("corrupt QtnStateDb DELEG value length".into());
            }
            let delegator = AccountId::from_bytes(body[..16].try_into().unwrap());
            let validator = AccountId::from_bytes(body[16..32].try_into().unwrap());
            let amount_uqtn = u64::from_be_bytes(body[32..40].try_into().unwrap());
            if amount_uqtn == 0 {
                return Err("corrupt QtnStateDb DELEG zero balance should have been deleted".into());
            }
            if &deleg_state_key(&delegator, &validator) != expected_key {
                return Err("corrupt QtnStateDb DELEG key mismatch".into());
            }
            Ok(DecodedStateEntry::Delegation {
                delegator,
                validator,
                amount_uqtn,
            })
        }
        TAG_RVOTE => {
            if body.len() != 24 {
                return Err("corrupt QtnStateDb RVOTE value length".into());
            }
            let validator = AccountId::from_bytes(body[..16].try_into().unwrap());
            let rate_uqtn = u64::from_be_bytes(body[16..24].try_into().unwrap());
            if &rvote_state_key(&validator) != expected_key {
                return Err("corrupt QtnStateDb RVOTE key mismatch".into());
            }
            Ok(DecodedStateEntry::ReserveVote {
                validator,
                rate_uqtn,
            })
        }
        TAG_CERT => {
            let wire: CertValueWire =
                cbor2::from_slice(body).map_err(|e| format!("decode CERT record: {e}"))?;
            let smt_key = wire.smt_key.into_array();
            if &cert_state_key(&smt_key) != expected_key {
                return Err("corrupt QtnStateDb CERT key mismatch".into());
            }
            let record: CtCertRecord = from_compact_slice(&wire.record_cbor)?;
            Ok(DecodedStateEntry::Certificate {
                smt_key,
                state: PersistedCertState {
                    owner: wire.owner,
                    record,
                    revocation_date: wire.revocation_date,
                },
            })
        }
        TAG_IDENT => {
            let wire: IdentValueWire =
                cbor2::from_slice(body).map_err(|e| format!("decode IDENT record: {e}"))?;
            if &ident_state_key(&wire.uri) != expected_key {
                return Err("corrupt QtnStateDb IDENT key mismatch".into());
            }
            Ok(DecodedStateEntry::Identity {
                uri: wire.uri,
                registration: wire.registration,
            })
        }
        TAG_DACME => {
            if body.len() != 40 {
                return Err("corrupt QtnStateDb DACME value length".into());
            }
            let digest: Hash256 = body[..32].try_into().unwrap();
            let expires_at_height = u64::from_be_bytes(body[32..40].try_into().unwrap());
            if &dacme_state_key(&digest) != expected_key {
                return Err("corrupt QtnStateDb DACME key mismatch".into());
            }
            Ok(DecodedStateEntry::DacmeAttestation {
                digest,
                expires_at_height,
            })
        }
        TAG_SIGNER => {
            let reg: L2SignerRegistration =
                cbor2::from_slice(body).map_err(|e| format!("decode SIGNER record: {e}"))?;
            if &signer_state_key(&reg.account) != expected_key {
                return Err("corrupt QtnStateDb SIGNER key mismatch".into());
            }
            Ok(DecodedStateEntry::L2Signer(reg))
        }
        TAG_THRESHOLD_HISTORY => {
            let record: crate::threshold_history::Record =
                qtn_zk::threshold::decode(body, 1024 * 1024)?;
            if &history_state_key(&record.id) != expected_key {
                return Err("wrong threshold history key".into());
            }
            record.validate()?;
            Ok(DecodedStateEntry::ThresholdHistory(record))
        }
        TAG_COMM => {
            let state: CommitteeEpochState =
                cbor2::from_slice(body).map_err(|e| format!("decode COMM record: {e}"))?;
            if &comm_state_key(state.key_slot) != expected_key {
                return Err("corrupt QtnStateDb COMM key mismatch".into());
            }
            Ok(DecodedStateEntry::CommitteeEpoch(state))
        }
        TAG_SLASH => {
            if body.len() != 29 {
                return Err("corrupt QtnStateDb SLASH value length".into());
            }
            let slot = slot_from_tag_byte(body[0])?;
            let bundle_id = u64::from_be_bytes(body[1..9].try_into().unwrap());
            let slot_idx = u32::from_be_bytes(body[9..13].try_into().unwrap());
            let culprit = AccountId::from_bytes(body[13..29].try_into().unwrap());
            if &slash_state_key(slot, bundle_id, slot_idx, &culprit) != expected_key {
                return Err("corrupt QtnStateDb SLASH key mismatch".into());
            }
            Ok(DecodedStateEntry::FraudSlash {
                slot,
                bundle_id,
                slot_idx,
                culprit,
            })
        }
        TAG_REWARD => {
            if body.len() != 32 {
                return Err("corrupt QtnStateDb REWARD value length".into());
            }
            let account = AccountId::from_bytes(body[..16].try_into().unwrap());
            let validator_uqtn = u64::from_be_bytes(body[16..24].try_into().unwrap());
            let signer_uqtn = u64::from_be_bytes(body[24..32].try_into().unwrap());
            if validator_uqtn == 0 && signer_uqtn == 0 {
                return Err("corrupt QtnStateDb REWARD zero balance should have been deleted".into());
            }
            if &reward_state_key(&account) != expected_key {
                return Err("corrupt QtnStateDb REWARD key mismatch".into());
            }
            Ok(DecodedStateEntry::StakingReward {
                account,
                balance: StakingRewardBalance {
                    validator_uqtn,
                    signer_uqtn,
                },
            })
        }
        TAG_SYSCALL => {
            let call: QueuedThresholdSyscall = from_compact_slice(body)?;
            if &syscall_state_key(call.call_id()) != expected_key {
                return Err("corrupt QtnStateDb SYSCALL key mismatch".into());
            }
            Ok(DecodedStateEntry::PendingSyscall(call))
        }
        TAG_RECEIPT => {
            let receipt: ThresholdSyscallReceipt = from_compact_slice(body)?;
            if &receipt_state_key(receipt.call_id()) != expected_key {
                return Err("corrupt QtnStateDb RECEIPT key mismatch".into());
            }
            Ok(DecodedStateEntry::CompletedReceipt(receipt))
        }
        TAG_SYSOP => {
            if body.len() < 8 {
                return Err("corrupt QtnStateDb SYSOP value length".into());
            }
            let seq_idx = u64::from_be_bytes(body[..8].try_into().unwrap());
            if &sysop_state_key(seq_idx) != expected_key {
                return Err("corrupt QtnStateDb SYSOP key mismatch".into());
            }
            let op: SystemOp =
                cbor2::from_slice(&body[8..]).map_err(|e| format!("decode SYSOP record: {e}"))?;
            Ok(DecodedStateEntry::PendingSystemOp { seq_idx, op })
        }
        TAG_BEACON_BUF => {
            let rec: BeaconSeedCommitmentRecord =
                cbor2::from_slice(body).map_err(|e| format!("decode BBUF record: {e}"))?;
            if &beacon_buf_state_key(rec.round, &rec.contributor) != expected_key {
                return Err("corrupt QtnStateDb BBUF key mismatch".into());
            }
            Ok(DecodedStateEntry::BeaconSeedCommitment(rec))
        }
        TAG_BEACON => {
            let entry: BeaconNamespaceEntry =
                cbor2::from_slice(body).map_err(|e| format!("decode BEACON record: {e}"))?;
            if &entry.state_key() != expected_key {
                return Err("corrupt QtnStateDb BEACON key mismatch".into());
            }
            Ok(DecodedStateEntry::BeaconEntry(entry))
        }
        other => Err(format!("corrupt QtnStateDb entry: unknown tag 0x{other:02x}")),
    }
}

/// Authoritative Clean-Slate `V8` header roots computed by `QtnStorageEngine` (`RFC-002 §2.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalBlockCommitments {
    /// Authoritative `QtnStateDb::root()` committing all active chain state after this block.
    pub state_root: Hash256,
    /// `BlockMmb::root()` committing all finalized block headers `1..H` prior to sealing block `H`.
    pub block_mmb_root: Hash256,
    /// Dual-track `MtcTiledLogStore::ct_commitment_root()` committing Track A & Track B MTC logs
    /// (plus retained historical generations / retired serial ranges) through block `H`.
    pub ct_mmb_root: Hash256,
}

/// Exact incremental per-block mutation set produced by `QuantumTrustChain` (`RFC-002 §4.2`).
///
/// Replaces full-state `ChainLedgerSnapshot` cloning: `Some(v)` upserts a live record in
/// `QtnStateDb`, `None` deletes an expired or zero-balance record (`DELEG = 0`, expired `DACME`),
/// and `appended_mtc_entries` streams dual-track IETF PLANTS `MtcLogEntry` leaves to
/// `MtcTiledLogStore` in exact execution order (`appended_ct_records` retains per-block certificate
/// lifecycle transition events for explorer/audit consumers).
#[derive(Clone, Debug)]
pub struct StateDelta {
    pub global_economics: GlobalEconomicsState,
    pub accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    pub delegations: BTreeMap<(AccountId, AccountId), Option<u64>>,
    pub reserve_rate_votes: BTreeMap<AccountId, Option<u64>>,
    pub cert_states: BTreeMap<Hash256, PersistedCertState>,
    pub identities: BTreeMap<String, Option<IdentityRegistration>>,
    pub dacme_attestations: BTreeMap<Hash256, Option<u64>>,
    pub l2_signers: BTreeMap<AccountId, Option<L2SignerRegistration>>,
    pub committee_epochs: BTreeMap<ThresholdKeySlot, CommitteeEpochState>,
    pub threshold_history: BTreeMap<ByteArray<32>, Option<crate::threshold_history::Record>>,
    pub new_fraud_slashes: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub staking_rewards: BTreeMap<AccountId, Option<StakingRewardBalance>>,
    pub pending_syscalls: BTreeMap<u64, Option<QueuedThresholdSyscall>>,
    pub completed_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
    pub pending_system_ops: BTreeMap<u64, Option<SystemOp>>,
    /// Temporary `NS_BEACON_BUF` encrypted seed commitments (`None` = deleted upon round resolution).
    pub beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    /// Permanent beacon records and expiring dACME checkpoints keyed by `entry.state_key()`.
    pub beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    pub appended_ct_records: Vec<CtCertRecord>,
    /// Ordered dual-track IETF PLANTS `MtcLogEntry` leaves appended in this block (`W4.2`).
    pub appended_mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
}

impl StateDelta {
    /// Encodes all mutations in this delta into a deterministically key-sorted batch of
    /// `(QtnStateDb key, Option<encoded value>)` operations (`None` = delete).
    pub fn to_kv_writes(&self) -> Result<Vec<(Hash256, Option<Vec<u8>>)>, String> {
        let mut writes: BTreeMap<Hash256, Option<Vec<u8>>> = BTreeMap::new();
        writes.insert(
            global_state_key(),
            Some(encode_global_value(&self.global_economics)?),
        );
        if let Some(b) = self.global_economics.threshold_accounting.vetkd_budget()? {
            let mut value = vec![TAG_VETKD_BUDGET];
            cbor2::to_canonical_vec_into(&b, &mut value).map_err(|e| e.to_string())?;
            writes.insert(vetkd_budget_state_key(&b.key_id), Some(value));
        }
        for (id, opt) in &self.accounts {
            let val = match opt {
                Some(acct) => Some(encode_acct_value(acct)?),
                None => None,
            };
            writes.insert(acct_state_key(id), val);
        }
        for ((d, v), opt) in &self.delegations {
            let val = match opt {
                Some(amt) if *amt > 0 => Some(encode_deleg_value(d, v, *amt)),
                _ => None,
            };
            writes.insert(deleg_state_key(d, v), val);
        }
        for (v, opt) in &self.reserve_rate_votes {
            let val = opt.map(|rate| encode_rvote_value(v, rate));
            writes.insert(rvote_state_key(v), val);
        }
        for (smt_key, cert) in &self.cert_states {
            writes.insert(
                cert_state_key(smt_key),
                Some(encode_cert_value(smt_key, cert)?),
            );
        }
        for (uri, opt) in &self.identities {
            let val = match opt {
                Some(reg) => Some(encode_ident_value(uri, reg)?),
                None => None,
            };
            writes.insert(ident_state_key(uri), val);
        }
        for (digest, opt) in &self.dacme_attestations {
            let val = opt.map(|exp| encode_dacme_value(digest, exp));
            writes.insert(dacme_state_key(digest), val);
        }
        for (id, opt) in &self.l2_signers {
            let val = match opt {
                Some(reg) => Some(encode_signer_value(reg)?),
                None => None,
            };
            writes.insert(signer_state_key(id), val);
        }
        for (slot, state) in &self.committee_epochs {
            writes.insert(comm_state_key(*slot), Some(encode_comm_value(state)?));
        }
        for (id, record) in &self.threshold_history {
            let enc = if let Some(r) = record {
                let mut bytes = vec![TAG_THRESHOLD_HISTORY];
                cbor2::to_canonical_vec_into(r, &mut bytes).map_err(|e| e.to_string())?;
                Some(bytes)
            } else {
                None
            };
            writes.insert(history_state_key(id), enc);
        }
        for &(slot, bundle_id, slot_idx, culprit) in &self.new_fraud_slashes {
            writes.insert(
                slash_state_key(slot, bundle_id, slot_idx, &culprit),
                Some(encode_slash_value(slot, bundle_id, slot_idx, &culprit)),
            );
        }
        for (acct, opt) in &self.staking_rewards {
            let val = match opt {
                Some(bal) if bal.validator_uqtn > 0 || bal.signer_uqtn > 0 => {
                    Some(encode_reward_value(acct, *bal))
                }
                _ => None,
            };
            writes.insert(reward_state_key(acct), val);
        }
        for (&call_id, opt) in &self.pending_syscalls {
            let val = match opt {
                Some(call) => Some(encode_syscall_value(call)?),
                None => None,
            };
            writes.insert(syscall_state_key(call_id), val);
        }
        for (&call_id, opt) in &self.completed_receipts {
            let val = match opt {
                Some(rec) => Some(encode_receipt_value(rec)?),
                None => None,
            };
            writes.insert(receipt_state_key(call_id), val);
        }
        for (&seq_idx, opt) in &self.pending_system_ops {
            let val = match opt {
                Some(op) => Some(encode_sysop_value(seq_idx, op)?),
                None => None,
            };
            writes.insert(sysop_state_key(seq_idx), val);
        }
        for (&(round, contributor), opt) in &self.beacon_buffer {
            let val = match opt {
                Some(rec) => Some(encode_beacon_buf_value(rec)?),
                None => None,
            };
            writes.insert(beacon_buf_state_key(round, &contributor), val);
        }
        for (state_key, opt) in &self.beacon_entries {
            let val = match opt {
                Some(entry) => Some(encode_beacon_entry_value(entry)?),
                None => None,
            };
            writes.insert(*state_key, val);
        }
        Ok(writes.into_iter().collect())
    }
}

// =============================================================================
// Standalone Single-Host V8 State Commitment & Inclusion/Exclusion Proof
// =============================================================================

const STANDALONE_V8_EMPTY_ROOT_DOMAIN: &[u8] = b"QTN-STATE-ROOT-V8-EMPTY|";
const STANDALONE_V8_ROOT_DOMAIN: &[u8] = b"QTN-STATE-ROOT-V8|";
const STANDALONE_V8_LEAF_DOMAIN: &[u8] = b"QTN-STATE-LEAF-V8|";
const STANDALONE_V8_NODE_DOMAIN: &[u8] = b"QTN-STATE-NODE-V8|";

/// Binds `leaf_count` to the top Merkle root (`H("QTN-STATE-ROOT-V8|" || leaf_count || tree_root)`)
/// so `V8LeafMerklePath::leaf_count` and `leaf_index` are strictly non-malleable (mirroring
/// Commonware `bmt` root commitment).
fn v8_final_root(leaf_count: u64, tree_root: &Hash256) -> Hash256 {
    let mut h = Sha256::new();
    h.update(STANDALONE_V8_ROOT_DOMAIN);
    h.update(leaf_count.to_be_bytes());
    h.update(tree_root);
    h.finalize().into()
}

pub fn v8_kv_leaf_hash(key: &Hash256, value: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(STANDALONE_V8_LEAF_DOMAIN);
    h.update(key);
    h.update((value.len() as u64).to_be_bytes());
    h.update(value);
    h.finalize().into()
}

fn v8_node_hash(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(STANDALONE_V8_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Sibling step in a standalone V8 binary Merkle audit path.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct V8MerkleStep {
    #[cbor(key = 1)]
    pub sibling: ByteArray<32>,
    #[cbor(key = 2)]
    pub sibling_is_left: bool,
}

/// Standalone V8 Merkle path authenticating a single `(key, value)` leaf at `leaf_index` out of
/// `leaf_count` lexicographically sorted keys.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct V8LeafMerklePath {
    #[cbor(key = 1)]
    pub key: ByteArray<32>,
    #[cbor(key = 2)]
    pub value: ByteBuf,
    #[cbor(key = 3)]
    pub leaf_index: u64,
    #[cbor(key = 4)]
    pub leaf_count: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<V8MerkleStep>,
}

/// Verifiable V8 state proof over the unified `QTN-STATE-V8|<NS>|` keyspace (supports both
/// inclusion of an active key-value pair and adjacent-key non-existence / exclusion!).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum V8StateProof {
    Inclusion(V8LeafMerklePath),
    Exclusion {
        /// Greatest active key strictly less than `queried_key` (`None` if `queried_key` precedes all active keys).
        #[cbor(key = 1)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        left_neighbor: Option<V8LeafMerklePath>,
        /// Smallest active key strictly greater than `queried_key` (`None` if `queried_key` follows all active keys).
        #[cbor(key = 2)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        right_neighbor: Option<V8LeafMerklePath>,
    },
}

fn compute_levels(leaves: &[Hash256]) -> Vec<Vec<Hash256>> {
    if leaves.is_empty() {
        return Vec::new();
    }
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        for pair in cur.chunks(2) {
            if pair.len() == 2 {
                next.push(v8_node_hash(&pair[0], &pair[1]));
            } else {
                next.push(pair[0]);
            }
        }
        levels.push(next);
    }
    levels
}

pub fn compute_standalone_v8_state_root(kv_map: &BTreeMap<Hash256, Vec<u8>>) -> Hash256 {
    if kv_map.is_empty() {
        return Sha256::digest(STANDALONE_V8_EMPTY_ROOT_DOMAIN).into();
    }
    let leaves: Vec<Hash256> = kv_map
        .iter()
        .map(|(k, v)| v8_kv_leaf_hash(k, v))
        .collect();
    let tree_root = compute_levels(&leaves).pop().unwrap()[0];
    v8_final_root(kv_map.len() as u64, &tree_root)
}

fn build_leaf_path(
    entries: &[(&Hash256, &Vec<u8>)],
    levels: &[Vec<Hash256>],
    mut idx: usize,
) -> V8LeafMerklePath {
    let (k, v) = entries[idx];
    let leaf_index = idx as u64;
    let leaf_count = entries.len() as u64;
    let mut steps = Vec::with_capacity(levels.len().saturating_sub(1));
    for level in &levels[..levels.len().saturating_sub(1)] {
        let sib_idx = idx ^ 1;
        if sib_idx < level.len() {
            steps.push(V8MerkleStep {
                sibling: ByteArray::new(level[sib_idx]),
                sibling_is_left: sib_idx < idx,
            });
        }
        idx /= 2;
    }
    V8LeafMerklePath {
        key: ByteArray::new(*k),
        value: ByteBuf::from((*v).clone()),
        leaf_index,
        leaf_count,
        steps,
    }
}

pub fn verify_v8_leaf_path(path: &V8LeafMerklePath, expected_root: &Hash256) -> bool {
    if path.leaf_count == 0 || path.leaf_index >= path.leaf_count {
        return false;
    }
    let mut idx = path.leaf_index;
    let mut width = path.leaf_count;
    let mut cur = v8_kv_leaf_hash(path.key.as_ref(), &path.value);
    let mut steps = path.steps.iter();
    while width > 1 {
        let sib_idx = idx ^ 1;
        if sib_idx < width {
            let Some(step) = steps.next() else {
                return false;
            };
            if step.sibling_is_left != (sib_idx < idx) {
                return false;
            }
            cur = if step.sibling_is_left {
                v8_node_hash(step.sibling.as_ref(), &cur)
            } else {
                v8_node_hash(&cur, step.sibling.as_ref())
            };
        }
        idx /= 2;
        width = width.div_ceil(2);
    }
    steps.next().is_none() && &v8_final_root(path.leaf_count, &cur) == expected_root
}

/// Generates either an `Inclusion` or adjacent-key `Exclusion` proof for `queried_key` against `kv_map`.
pub fn prove_standalone_v8_state_key(
    kv_map: &BTreeMap<Hash256, Vec<u8>>,
    queried_key: &Hash256,
) -> V8StateProof {
    if kv_map.is_empty() {
        return V8StateProof::Exclusion {
            left_neighbor: None,
            right_neighbor: None,
        };
    }
    let entries: Vec<(&Hash256, &Vec<u8>)> = kv_map.iter().collect();
    let leaves: Vec<Hash256> = entries
        .iter()
        .map(|(k, v)| v8_kv_leaf_hash(k, v))
        .collect();
    let levels = compute_levels(&leaves);
    match entries.binary_search_by(|(k, _)| (*k).cmp(queried_key)) {
        Ok(idx) => V8StateProof::Inclusion(build_leaf_path(&entries, &levels, idx)),
        Err(ins_idx) => {
            let left_neighbor = ins_idx
                .checked_sub(1)
                .map(|li| build_leaf_path(&entries, &levels, li));
            let right_neighbor =
                (ins_idx < entries.len()).then(|| build_leaf_path(&entries, &levels, ins_idx));
            V8StateProof::Exclusion {
                left_neighbor,
                right_neighbor,
            }
        }
    }
}

/// Verifies a standalone `V8StateProof` against `expected_root` and returns `Some(&value)` for a
/// valid inclusion proof, `None` for a valid exclusion proof, or `Err` if forged/malformed.
pub fn verify_standalone_v8_state_proof<'a>(
    proof: &'a V8StateProof,
    queried_key: &Hash256,
    expected_root: &Hash256,
) -> Result<Option<&'a [u8]>, String> {
    match proof {
        V8StateProof::Inclusion(path) => {
            if path.key.as_ref() != queried_key {
                return Err("V8_STATE_PROOF_INVALID: inclusion key does not match queried key".into());
            }
            if !verify_v8_leaf_path(path, expected_root) {
                return Err("V8_STATE_PROOF_INVALID: Merkle path does not reach state_root".into());
            }
            Ok(Some(path.value.as_slice()))
        }
        V8StateProof::Exclusion {
            left_neighbor,
            right_neighbor,
        } => {
            match (left_neighbor, right_neighbor) {
                (None, None) => {
                    let empty_root: Hash256 = Sha256::digest(STANDALONE_V8_EMPTY_ROOT_DOMAIN).into();
                    if expected_root != &empty_root {
                        return Err("V8_STATE_PROOF_INVALID: empty exclusion proof against non-empty state_root".into());
                    }
                    Ok(None)
                }
                (Some(left), None) => {
                    if !verify_v8_leaf_path(left, expected_root) {
                        return Err("V8_STATE_PROOF_INVALID: left neighbor path invalid".into());
                    }
                    if left.leaf_index + 1 != left.leaf_count || left.key.as_ref() >= queried_key {
                        return Err("V8_STATE_PROOF_INVALID: left neighbor is not the final key < queried_key".into());
                    }
                    Ok(None)
                }
                (None, Some(right)) => {
                    if !verify_v8_leaf_path(right, expected_root) {
                        return Err("V8_STATE_PROOF_INVALID: right neighbor path invalid".into());
                    }
                    if right.leaf_index != 0 || right.key.as_ref() <= queried_key {
                        return Err("V8_STATE_PROOF_INVALID: right neighbor is not index-0 key > queried_key".into());
                    }
                    Ok(None)
                }
                (Some(left), Some(right)) => {
                    if !verify_v8_leaf_path(left, expected_root)
                        || !verify_v8_leaf_path(right, expected_root)
                    {
                        return Err("V8_STATE_PROOF_INVALID: neighbor Merkle path invalid".into());
                    }
                    if left.leaf_count != right.leaf_count
                        || left.leaf_index + 1 != right.leaf_index
                        || left.key.as_ref() >= queried_key
                        || right.key.as_ref() <= queried_key
                    {
                        return Err("V8_STATE_PROOF_INVALID: neighbors are not adjacent around queried_key".into());
                    }
                    Ok(None)
                }
            }
        }
    }
}

/// Rolling append-only accumulator used in standalone single-host `qtn-core` mode when Commonware
/// `BlockMmb` / `CtMmb` are not attached.
pub fn fold_standalone_append_root(domain: &[u8], prev_root: &Hash256, count: u64, payload: &[u8]) -> Hash256 {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(prev_root);
    h.update(count.to_be_bytes());
    h.update((payload.len() as u64).to_be_bytes());
    h.update(payload);
    h.finalize().into()
}
