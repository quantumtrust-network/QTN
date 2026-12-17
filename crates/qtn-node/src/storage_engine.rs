//! Clean-Slate Four-Pillar Storage Engine on Commonware `2026.11.0` (`RFC-002`).
//!
//! Generic over any Commonware storage runtime `E: commonware_storage::Context + Spawner + Supervisor`
//! and parallelization strategy `S: commonware_parallel::Strategy` (`commonware_parallel::Rayon`
//! in `qtn-validator`, `commonware_parallel::Sequential` in deterministic `chaos_sim` tests):
//!
//! 1. **Pillar 1 (`BlockMmb` & Dual-Track `MtcTiledLogStore`)**: `mmb::full::Mmb<E, Sha256Digest, S>`
//!    using `StandardHasher::<Sha256>::new(Bagging::BackwardFold)` for finalized block headers, plus
//!    dual-track `C2SP mtc-tlog` (`Track A <PEN>.1` + `Track B <PEN>.2`) height-8 tiled transparency
//!    log backed by a Commonware `journal::contiguous::variable::Journal<E, Vec<u8>>` (`W4.2`).
//! 2. **Pillar 2 (`BlockArchive`)**: `archive::prunable::Archive` (validator 28-day window) or
//!    `archive::immutable::Archive` (`--archive-mode` permanent history) with `zstd` level-3
//!    compression and single-hop dual indexing (`Identifier::Index(height)` &
//!    `Identifier::Key(&FixedBytes<32>(simplex_digest))`).
//! 3. **Pillar 3 (`QtnStateDb`)**: `qmdb::current::ordered::variable::partitioned::p64k::Db` over
//!    `mmb::Family` (`P = 2`, 65,536 partitions, inline up to ~33M keys; `GRAFT_CHUNK_BYTES = 32`,
//!    grafting height `h = 8`) providing the single authoritative `QtnStateDb::root()`
//!    (`state_root`) with both `KeyValueProof` and `ExclusionProof` support.
//! 4. **Pillar 4 (`HeadMeta`)**: `metadata::Metadata<E, U64, Vec<u8>>` dual-blob ping-pong + CRC32
//!    storing the one-time `GenesisStaticAnchor` and the `CommitAnchor` mirror. It is synced on
//!    every block, so the permanent `LandmarkAnchorStore` lives in its own append-only
//!    `journal::contiguous::variable::Journal<E, Vec<u8>>` and `HeadMeta` keeps only the
//!    `PrunableAuthArchive` pruning watermark (`RFC-004` §4.3).

use crate::mtc_tiled_store::{MtcPendingLogBatch, MtcTiledLogStore};
use bytes::{BufMut, Bytes};
use cbor2::Cbor;
use commonware_codec::{
    Buf, Decode, Encode, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write,
};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{buffer::paged::CacheRef, ReadOptions, Spawner, Supervisor};
use commonware_storage::{
    archive::{
        self, immutable::Archive as ImmutableArchive, immutable::Config as ImmutableArchiveConfig,
        prunable::Archive as PrunableArchive, prunable::Config as PrunableArchiveConfig,
        Archive as _, Identifier as ArchiveIdentifier,
    },
    journal::{
        authenticated::{Config as AuthenticatedJournalConfig, ResidentHeight},
        contiguous::{
            fixed::{Config as FixedJournalConfig, Journal as FixedJournal},
            variable::{Config as VariableJournalConfig, Journal as VariableJournal},
            Contiguous as _,
        },
    },
    metadata::{Config as MetadataConfig, Metadata},
    mmb,
    qmdb::{
        any::ordered::Update as OrderedUpdate,
        current::{
            batch::MerkleizedBatch as QmdbMerkleizedBatch,
            ordered::{
                proof::constant::{ExclusionProof, KeyValueProof},
                variable::partitioned::p64k::{Config as QtnStateDbConfig, Db as QtnPartitionedDb},
            },
        },
        value::VariableEncoding,
    },
    translator::EightCap,
    Context as StorageContext,
};
use commonware_utils::{
    sequence::{prefixed_u64::U64, FixedBytes},
    NZU16, NZU64, NZUsize,
};
use futures::{pin_mut, StreamExt};
use qtn_core::{
    account_id::AccountId,
    block::{
        DetachedWitnessBundle, FinalizedBlockSummary, FinalizedPublicBlock, L1LandmarkAuthProof,
        L1LandmarkRecord,
    },
    chain_kernel::{PasskeyAccountState, QuantumTrustChain},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    identity::IdentityRegistration,
    mtc_plants::{
        evaluate_subtree_inclusion_proof, l1_header_leaf_hash, mtc_leaf_hash,
        tiled_log::{L1HeaderTiledLog, MtcDualTrackFrontier, MtcSingleLogFrontier},
        MtcCaTrack, MtcLogEntry, QTN_DEFAULT_PEN,
    },
    state_delta::{
        acct_state_key, cert_state_key, comm_state_key, decode_acct_value, decode_cert_value,
        decode_state_db_entry, global_state_key, ident_state_key, signer_state_key,
        DecodedStateEntry, ExternalBlockCommitments, GenesisStaticAnchor, GlobalEconomicsState,
        PersistedCertState, StateDelta,
    },
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;
use std::num::{NonZeroU64, NonZeroUsize};
use std::sync::Arc;

/// Grafting bitmap chunk width (`32 B = 256 bits`, grafting height `h = 8`, `RFC-002 §2.1`).
pub const GRAFT_CHUNK_BYTES: usize = 32;

/// Maximum encoded size of a single state value inside `QtnStateDb` (`1 MiB`).
pub const QTN_STATE_MAX_VALUE_BYTES: usize = 1024 * 1024;

/// Maximum encoded CBOR size of a `StoredBlockRecord` in `BlockArchive` (`8 MiB`).
pub const MAX_STORED_BLOCK_RECORD_BYTES: usize = 8 * 1024 * 1024;

/// Maximum proof node count accepted when decoding untrusted `KeyValueProof` / `ExclusionProof` bytes.
pub const MAX_DECODED_PROOF_DIGESTS: usize = 4096;

/// Default periodic pruning cadence (`1,024` blocks, `RFC-002 §5.2`).
pub const DEFAULT_PRUNE_INTERVAL_BLOCKS: u64 = 1_024;

/// Default validator block archive retention window (`28 days` at `2.0 s` slots = `1,209,600` blocks).
pub const DEFAULT_VALIDATOR_RETENTION_BLOCKS: u64 = 1_209_600;

/// Hot retention window (`~24 hours` at `2.0 s` slots = `43,200` blocks) for per-block
/// `MlDsa65Certificate`s and `DetachedWitnessBundle`s inside `PrunableAuthArchive` (`RFC-004` §4.3).
/// Blocks below `H_tip - AUTH_HOT_RETENTION_BLOCKS` that are covered by a persisted L1 Landmark
/// have their transient certificates and witnesses physically pruned while `BlockArchive` retains
/// compact witness-free canonical blocks and `LandmarkAnchorStore` permanently retains all Landmarks.
pub const AUTH_HOT_RETENTION_BLOCKS: u64 = 43_200;

/// Default production page-cache budget (`256 MiB` = `16,384` × `16 KiB` pages, `RFC-002 §7.1`).
pub const DEFAULT_PRODUCTION_PAGE_CACHE_MB: usize = 256;

const META_PREFIX_GENESIS: u8 = 0;
const META_PREFIX_ANCHOR: u8 = 1;
const META_PREFIX_GENESIS_DIGEST: u8 = 2;
const META_PREFIX_MTC_AUX: u8 = 3;
const META_PREFIX_LANDMARK: u8 = 4;

fn meta_landmark_index_key() -> U64 {
    U64::new(META_PREFIX_LANDMARK, 0)
}

fn meta_landmark_record_key(landmark_id: u64) -> U64 {
    U64::new(META_PREFIX_LANDMARK, landmark_id)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
struct PersistedLandmarkStoreMeta {
    /// Highest record id still stored under `META_PREFIX_LANDMARK` by an earlier layout (`0`
    /// once those records have moved to the append-only landmark journal).
    #[cbor(key = 1)]
    latest_landmark_id: u64,
    #[cbor(key = 2)]
    #[serde(default)]
    hot_pruned_below_height: u64,
}

fn meta_genesis_key() -> U64 {
    U64::new(META_PREFIX_GENESIS, 0)
}

fn meta_commit_anchor_key() -> U64 {
    U64::new(META_PREFIX_ANCHOR, 0)
}

fn meta_genesis_digest_key() -> U64 {
    U64::new(META_PREFIX_GENESIS_DIGEST, 0)
}

// Legacy releases wrote a whole anchor to key 0. Keep reading those
// snapshots, but atomically publish new large anchors in bounded chunks.
const MAX_MTC_AUX_BYTES: usize = 64 * QTN_STATE_MAX_VALUE_BYTES;
fn mtc_aux_parts(raw: &[u8]) -> Result<usize, String> {
    if !raw.starts_with(b"MAUX") {
        return Ok(0);
    }
    if raw.len() != 8 {
        return Err("invalid MTC anchor index".into());
    }
    let len = u32::from_be_bytes(raw[4..].try_into().unwrap()) as usize;
    if !(QTN_STATE_MAX_VALUE_BYTES + 1..=MAX_MTC_AUX_BYTES).contains(&len) {
        return Err("invalid MTC anchor size".into());
    }
    Ok(len.div_ceil(QTN_STATE_MAX_VALUE_BYTES))
}

fn read_mtc_aux<E: commonware_storage::Context>(
    meta: &Metadata<E, U64, Vec<u8>>,
) -> Result<Option<PersistedEngineMtcAux>, String> {
    let Some(raw) = meta.get(&meta_mtc_aux_key()) else {
        return Ok(None);
    };
    let count = mtc_aux_parts(raw)?;
    let mut joined = Vec::new();
    let bytes = if count == 0 {
        raw
    } else {
        for i in 1..=count {
            let part = meta
                .get(&U64::new(META_PREFIX_MTC_AUX, i as u64))
                .ok_or("missing MTC anchor chunk")?;
            if part.len() > QTN_STATE_MAX_VALUE_BYTES {
                return Err("oversized MTC anchor chunk".into());
            }
            joined.extend_from_slice(part);
        }
        if joined.len() != u32::from_be_bytes(raw[4..].try_into().unwrap()) as usize {
            return Err("incomplete MTC anchor".into());
        }
        &joined
    };
    cbor2::from_slice(bytes)
        .map(Some)
        .map_err(|e| format!("decode MTC anchor: {e}"))
}

fn write_mtc_aux<E: commonware_storage::Context>(
    meta: &mut Metadata<E, U64, Vec<u8>>,
    bytes: Vec<u8>,
) -> Result<(), String> {
    if bytes.len() > MAX_MTC_AUX_BYTES {
        return Err("MTC anchor exceeds storage budget".into());
    }
    let old = meta
        .get(&meta_mtc_aux_key())
        .map_or(Ok(0), |v| mtc_aux_parts(v))?;
    let mut count = 0;
    if bytes.len() > QTN_STATE_MAX_VALUE_BYTES {
        for part in bytes.chunks(QTN_STATE_MAX_VALUE_BYTES) {
            count += 1;
            meta.put(U64::new(META_PREFIX_MTC_AUX, count as u64), part.to_vec());
        }
        let mut index = b"MAUX".to_vec();
        index.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        meta.put(meta_mtc_aux_key(), index);
    } else {
        meta.put(meta_mtc_aux_key(), bytes);
    }
    for i in count + 1..=old {
        meta.remove(&U64::new(META_PREFIX_MTC_AUX, i as u64));
    }
    Ok(())
}

fn meta_mtc_aux_key() -> U64 {
    U64::new(META_PREFIX_MTC_AUX, 0)
}

/// Authoritative active state database (`RFC-002 §2.1 Pillar 3`).
pub type QtnStateDb<E, S = Sequential> = QtnPartitionedDb<
    mmb::Family,
    E,
    FixedBytes<32>,
    Vec<u8>,
    Sha256,
    EightCap,
    GRAFT_CHUNK_BYTES,
    S,
>;

/// RFC 9162 inclusion proof over `L1HeaderTiledLog` (`RFC-004` §3.1, zero `commonware-*` proof deps).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L1HeaderInclusionProof {
    #[cbor(key = 1)]
    pub tree_size: u64,
    #[cbor(key = 2)]
    pub leaf_idx: u64,
    #[cbor(key = 3)]
    pub proof_bytes: ByteBuf,
}

/// Compatibility alias for RFC 9162 `L1HeaderTiledLog` inclusion proofs.
pub type QtnMmbProof = L1HeaderInclusionProof;

/// Grafted active key-value inclusion proof against `QtnStateDb::root()`.
pub type QtnKeyValueProof =
    KeyValueProof<mmb::Family, FixedBytes<32>, Sha256Digest, GRAFT_CHUNK_BYTES>;

/// Grafted ordered key non-existence proof against `QtnStateDb::root()`.
pub type QtnExclusionProof = ExclusionProof<
    mmb::Family,
    FixedBytes<32>,
    VariableEncoding<Vec<u8>>,
    Sha256Digest,
    GRAFT_CHUNK_BYTES,
>;

type QtnQmdbBatchArc<S> = Arc<
    QmdbMerkleizedBatch<
        mmb::Family,
        Sha256Digest,
        OrderedUpdate<FixedBytes<32>, VariableEncoding<Vec<u8>>>,
        GRAFT_CHUNK_BYTES,
        S,
    >,
>;

/// Block archive retention mode (`RFC-002 §2.1 Pillar 2 & §7.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveMode {
    /// Validator rolling window (`archive::prunable::Archive`).
    ValidatorPrunable { retention_blocks: u64 },
    /// Permanent full history (`archive::immutable::Archive`, `--archive-mode`).
    FullImmutable,
}

impl Default for ArchiveMode {
    fn default() -> Self {
        Self::ValidatorPrunable {
            retention_blocks: DEFAULT_VALIDATOR_RETENTION_BLOCKS,
        }
    }
}

/// Storage tuning profile (`RFC-002 §7.1–§7.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageProfile {
    /// Production NVMe tuning (`16 KiB` pages, `ResidentHeight = 3`, configurable `init_concurrency`
    /// linked to `--threads`, `65,536` / `16,384` section sizes, `1 MiB` buffers, `zstd(3)`).
    Production {
        page_cache_mb: usize,
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
        init_concurrency: usize,
    },
    /// Lightweight simulation & unit-test tuning (`4 KiB` pages, `ResidentHeight = 5`,
    /// small sections for fast multi-section pruning & `storage::faulty` torn-write tests).
    Simulation {
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
    },
}

impl StorageProfile {
    pub fn production(page_cache_mb: usize, archive_mode: bool, threads: usize) -> Self {
        Self::Production {
            page_cache_mb: page_cache_mb.max(16),
            archive_mode: if archive_mode {
                ArchiveMode::FullImmutable
            } else {
                ArchiveMode::default()
            },
            prune_interval_blocks: DEFAULT_PRUNE_INTERVAL_BLOCKS,
            init_concurrency: threads.clamp(1, 32),
        }
    }

    pub fn effective_page_cache_mb(&self) -> usize {
        match *self {
            Self::Production { page_cache_mb, .. } => page_cache_mb.max(16),
            Self::Simulation { .. } => 1,
        }
    }

    pub fn simulation_default() -> Self {
        Self::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: DEFAULT_VALIDATOR_RETENTION_BLOCKS,
            },
            prune_interval_blocks: 64,
        }
    }

    pub fn archive_mode(&self) -> ArchiveMode {
        match *self {
            Self::Production { archive_mode, .. } | Self::Simulation { archive_mode, .. } => {
                archive_mode
            }
        }
    }

    pub fn prune_interval_blocks(&self) -> u64 {
        match *self {
            Self::Production {
                prune_interval_blocks,
                ..
            }
            | Self::Simulation {
                prune_interval_blocks,
                ..
            } => prune_interval_blocks.max(1),
        }
    }
}

impl Default for StorageProfile {
    fn default() -> Self {
        Self::simulation_default()
    }
}

/// Deterministic WAL metadata committed atomically inside `QtnStateDb`'s `Operation::Commit`
/// (`RFC-002 §5.1–§5.2`).
///
/// Computed strictly prior to `header_hash` / `simplex_digest` so `Automaton::propose` and
/// `Automaton::verify` produce the exact `QtnStateDb::root()` (`state_root`) in a single pass
/// and `Reporter::report` commits the cached `MerkleizedBatch` with zero re-hashing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct WalCommitMeta {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub block_mmb_leaves: u64,
    #[cbor(key = 3)]
    pub ct_mmb_leaves: u64,
    #[cbor(key = 4)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 5)]
    #[serde(default)]
    pub ct_journal_ordinals: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedEngineMtcAux {
    #[cbor(key = 1)]
    committed_height: u64,
    #[cbor(key = 2)]
    journal_ordinals: u64,
    #[cbor(key = 3)]
    post_ct_mmb_leaves: u64,
    #[cbor(key = 4)]
    post_ct_mmb_root: ByteArray<32>,
    #[cbor(key = 5)]
    portable_store_bytes: ByteBuf,
}

/// Cross-pillar crash-recovery commit anchor mirrored in `HeadMeta` (`RFC-002 §5.1`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CommitAnchor {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 3)]
    pub simplex_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub state_root: ByteArray<32>,
    #[cbor(key = 5)]
    pub block_mmb_leaves: u64,
    #[cbor(key = 6)]
    pub block_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    pub ct_mmb_leaves: u64,
    #[cbor(key = 8)]
    pub ct_mmb_root: ByteArray<32>,
}

/// Durable finalized block record persisted in `BlockArchive` (`RFC-002 §2.1 Pillar 2`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredBlockRecord {
    #[cbor(key = 1)]
    pub summary: FinalizedBlockSummary,
    /// Encoded `MlDsa65Certificate` of the Simplex finalization that committed this block.
    #[cbor(key = 2)]
    pub simplex_finality_cert: ByteBuf,
    #[cbor(key = 3)]
    pub block_mmb_leaf_index: u64,
    #[cbor(key = 4)]
    pub simplex_digest: ByteArray<32>,
    /// Canonical CBOR of the full `QtnSimplexBlock` (served to lagging peers and RPC clients).
    #[cbor(key = 5)]
    pub simplex_block: ByteBuf,
    /// Simplex digest the certificate finalizes (this block, or a descendant committing it).
    #[cbor(key = 6)]
    pub certified_digest: ByteArray<32>,
}

const STORED_BLOCK_RECORD_CODEC_V2: u8 = 0x02;

impl StoredBlockRecord {
    fn encode_summary_cbor(&self) -> Vec<u8> {
        cbor2::to_canonical_vec(&self.summary).expect("FinalizedBlockSummary canonical CBOR")
    }

    /// Validates that the framed encoding fits within [`MAX_STORED_BLOCK_RECORD_BYTES`] before
    /// writing to `BlockArchive` so we never persist a record that cannot be decoded back.
    pub fn validate_encoded_size(&self) -> Result<usize, String> {
        let size = self.encode_size();
        if size > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(format!(
                "StoredBlockRecord encoded size {size} exceeds MAX_STORED_BLOCK_RECORD_BYTES ({MAX_STORED_BLOCK_RECORD_BYTES})"
            ));
        }
        Ok(size)
    }
}

impl Write for StoredBlockRecord {
    fn write(&self, buf: &mut impl BufMut) {
        let summary_cbor = self.encode_summary_cbor();
        let summary_len = u32::try_from(summary_cbor.len()).expect("summary fits u32");
        let cert_len = u32::try_from(self.simplex_finality_cert.len()).expect("cert fits u32");
        let block_len = u32::try_from(self.simplex_block.len()).expect("simplex_block fits u32");
        STORED_BLOCK_RECORD_CODEC_V2.write(buf);
        summary_len.write(buf);
        buf.put_slice(&summary_cbor);
        cert_len.write(buf);
        buf.put_slice(self.simplex_finality_cert.as_slice());
        self.block_mmb_leaf_index.write(buf);
        buf.put_slice(self.simplex_digest.as_slice());
        block_len.write(buf);
        buf.put_slice(self.simplex_block.as_slice());
        buf.put_slice(self.certified_digest.as_slice());
    }
}

impl EncodeSize for StoredBlockRecord {
    fn encode_size(&self) -> usize {
        let summary_len =
            cbor2::serialized_size(&self.summary).expect("FinalizedBlockSummary size") as usize;
        1 + 4
            + summary_len
            + 4
            + self.simplex_finality_cert.len()
            + 8
            + 32
            + 4
            + self.simplex_block.len()
            + 32
    }
}

impl Read for StoredBlockRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let ver = u8::read(buf)?;
        if ver != STORED_BLOCK_RECORD_CODEC_V2 {
            return Err(CodecError::Invalid(
                "StoredBlockRecord",
                "unsupported codec version",
            ));
        }
        fn read_bounded_bytes(
            buf: &mut impl Buf,
            budget: &mut usize,
        ) -> Result<Vec<u8>, CodecError> {
            let len = u32::read(buf)? as usize;
            if len > *budget {
                return Err(CodecError::InvalidLength(len));
            }
            if buf.remaining() < len {
                return Err(CodecError::EndOfBuffer);
            }
            *budget -= len;
            let mut out = vec![0u8; len];
            buf.copy_to_slice(&mut out);
            Ok(out)
        }
        let mut budget = MAX_STORED_BLOCK_RECORD_BYTES.saturating_sub(1 + 4 + 4 + 8 + 32 + 4 + 32);
        let summary_raw = read_bounded_bytes(buf, &mut budget)?;
        let summary: FinalizedBlockSummary = cbor2::from_slice(&summary_raw)
            .map_err(|_| CodecError::Invalid("StoredBlockRecord", "invalid summary CBOR"))?;
        let cert_raw = read_bounded_bytes(buf, &mut budget)?;
        let block_mmb_leaf_index = u64::read(buf)?;
        if buf.remaining() < 32 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut simplex_digest = [0u8; 32];
        buf.copy_to_slice(&mut simplex_digest);
        let simplex_block_raw = read_bounded_bytes(buf, &mut budget)?;
        if buf.remaining() < 32 {
            return Err(CodecError::EndOfBuffer);
        }
        let mut certified_digest = [0u8; 32];
        buf.copy_to_slice(&mut certified_digest);
        Ok(Self {
            summary,
            simplex_finality_cert: ByteBuf::from(cert_raw),
            block_mmb_leaf_index,
            simplex_digest: ByteArray::new(simplex_digest),
            simplex_block: ByteBuf::from(simplex_block_raw),
            certified_digest: ByteArray::new(certified_digest),
        })
    }
}

/// Hot-window authentication & detached PQ witness record persisted in `PrunableAuthArchive`
/// (`RFC-004` §4.3) and physically pruned once covered by a permanent `L1LandmarkRecord` and past
/// [`AUTH_HOT_RETENTION_BLOCKS`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredHotAuthRecord {
    #[cbor(key = 1)]
    pub simplex_finality_cert: ByteBuf,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_witnesses: Option<DetachedWitnessBundle>,
}

const STORED_HOT_AUTH_CODEC_V1: u8 = 0x01;

impl StoredHotAuthRecord {
    fn to_cbor(&self) -> Vec<u8> {
        cbor2::to_canonical_vec(self).expect("StoredHotAuthRecord canonical CBOR")
    }
}

impl Write for StoredHotAuthRecord {
    fn write(&self, buf: &mut impl BufMut) {
        let raw = self.to_cbor();
        let len = u32::try_from(raw.len()).expect("StoredHotAuthRecord fits u32");
        STORED_HOT_AUTH_CODEC_V1.write(buf);
        len.write(buf);
        buf.put_slice(&raw);
    }
}

impl EncodeSize for StoredHotAuthRecord {
    fn encode_size(&self) -> usize {
        1 + 4 + cbor2::serialized_size(self).expect("StoredHotAuthRecord size") as usize
    }
}

impl Read for StoredHotAuthRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let ver = u8::read(buf)?;
        if ver != STORED_HOT_AUTH_CODEC_V1 {
            return Err(CodecError::Invalid(
                "StoredHotAuthRecord",
                "unsupported codec version",
            ));
        }
        let len = u32::read(buf)? as usize;
        if len > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(CodecError::InvalidLength(len));
        }
        if buf.remaining() < len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = vec![0u8; len];
        buf.copy_to_slice(&mut raw);
        cbor2::from_slice(&raw)
            .map_err(|_| CodecError::Invalid("StoredHotAuthRecord", "invalid CBOR"))
    }
}

/// Atomically anchored `QtnStateDb` proof paired with the exact committed [`CommitAnchor`] and
/// finalized [`StoredBlockRecord`] (carrying the 43-of-64 `MlDsa65Certificate`) at that height.
#[derive(Clone, Debug)]
pub struct AnchoredStateProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub state_key: [u8; 32],
    pub proof: QtnVerifiableStateProof,
}

/// Atomically anchored `BlockMmb` inclusion proof paired with the committed
/// [`CommitAnchor`] and finalized [`StoredBlockRecord`] at that height.
#[derive(Clone, Debug)]
pub struct AnchoredMmbProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub leaf_idx: u64,
    pub inactive_peaks: usize,
    pub root: Sha256Digest,
    pub anchored_to_header_root: bool,
    pub proof_bytes: Vec<u8>,
}

/// Durable CBOR journal frame persisted in `mtc_tlog_journal` for dual-track [`MtcTiledLogStore`]
/// crash recovery (`W4.2`). Carries `leaf_ordinal` (`0..ct_mmb_leaves`) so uncommitted Window-A
/// frames (`leaf_ordinal >= target_ct_leaves`) are ignored on recovery and superseded cleanly if a
/// subsequent block commits at the same ordinal.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedMtcJournalRecord {
    #[cbor(key = 1)]
    track_tag: u8,
    #[cbor(key = 2)]
    entry_wire: ByteBuf,
    #[cbor(key = 3)]
    leaf_ordinal: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log_number: Option<u16>,
}

fn encode_mtc_journal_frame(
    leaf_ordinal: u64,
    track: MtcCaTrack,
    log_number: u16,
    entry: &MtcLogEntry,
) -> Result<Vec<u8>, String> {
    let track_tag = match track {
        MtcCaTrack::TrackAPublicWebPki => 1u8,
        MtcCaTrack::TrackBSovereignAgent => 2u8,
    };
    let wire = entry.encode()?;
    cbor2::to_canonical_vec(&PersistedMtcJournalRecord {
        track_tag,
        entry_wire: ByteBuf::from(wire),
        leaf_ordinal,
        log_number: Some(log_number),
    })
    .map_err(|e| format!("encode PersistedMtcJournalRecord: {e}"))
}

fn decode_mtc_journal_frame(raw: &[u8]) -> Result<(u64, MtcCaTrack, u16, MtcLogEntry), String> {
    let rec: PersistedMtcJournalRecord =
        cbor2::from_slice(raw).map_err(|e| format!("decode PersistedMtcJournalRecord: {e}"))?;
    let track = match rec.track_tag {
        1 => MtcCaTrack::TrackAPublicWebPki,
        2 => MtcCaTrack::TrackBSovereignAgent,
        other => return Err(format!("invalid PersistedMtcJournalRecord track_tag {other}")),
    };
    let log_no = rec.log_number.unwrap_or_else(|| track.initial_log_number());
    if !track.allows_log_number(log_no) {
        return Err(format!("invalid PersistedMtcJournalRecord log_number {log_no}"));
    }
    let entry = MtcLogEntry::decode(&rec.entry_wire)?;
    Ok((rec.leaf_ordinal, track, log_no, entry))
}

/// Atomically anchored IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09` §4.4 / RFC 9162)
/// subtree inclusion proof against the dual-track [`MtcTiledLogStore`] commitment `anchor.ct_mmb_root`.
#[derive(Clone, Debug)]
pub struct AnchoredMtcInclusionProof {
    pub anchor: CommitAnchor,
    pub block_record: Option<StoredBlockRecord>,
    pub pen: u64,
    pub track: MtcCaTrack,
    pub log_number: u16,
    pub leaf_idx: u64,
    pub tree_size: u64,
    pub track_root_hash: [u8; 32],
    pub sibling_track_log_number: u16,
    pub sibling_track_tree_size: u64,
    pub sibling_track_root_hash: [u8; 32],
    pub historical_generations_digest: [u8; 32],
    pub encoded_entry: Vec<u8>,
    /// Concatenated 32-byte RFC 9162 / PLANTS §4.4 sibling hashes (`inclusion_proof<0..2^16-1>`).
    pub inclusion_proof: Vec<u8>,
}

impl AnchoredMtcInclusionProof {
    /// Verifies this RFC 9162 / IETF PLANTS subtree inclusion proof and confirms that the
    /// dual-track `(Track A, Track B)` tree heads commit directly to `expected_ct_mmb_root`.
    pub fn verify_against_ct_root(&self, expected_ct_mmb_root: &[u8; 32]) -> Result<MtcLogEntry, String> {
        if self.tree_size == 0 || self.leaf_idx >= self.tree_size {
            return Err("MTC_PROOF_LEAF_OUT_OF_RANGE".into());
        }
        let entry = MtcLogEntry::decode(&self.encoded_entry)?;
        let leaf_hash = mtc_leaf_hash(&self.encoded_entry);
        let computed_mth = evaluate_subtree_inclusion_proof(
            0,
            self.tree_size,
            self.leaf_idx,
            &leaf_hash,
            &self.inclusion_proof,
        )?;
        if computed_mth != self.track_root_hash {
            return Err("MTC_INCLUSION_PROOF_MTH_MISMATCH".into());
        }
        let ((a_log, a_sz, a_root), (b_log, b_sz, b_root)) = match self.track {
            MtcCaTrack::TrackAPublicWebPki => (
                (self.log_number, self.tree_size, self.track_root_hash),
                (
                    self.sibling_track_log_number,
                    self.sibling_track_tree_size,
                    self.sibling_track_root_hash,
                ),
            ),
            MtcCaTrack::TrackBSovereignAgent => (
                (
                    self.sibling_track_log_number,
                    self.sibling_track_tree_size,
                    self.sibling_track_root_hash,
                ),
                (self.log_number, self.tree_size, self.track_root_hash),
            ),
        };
        let mut h = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut h, b"QTN-MTC-DUAL-TRACK-ROOT-V3|");
        sha2::Digest::update(&mut h, self.pen.to_be_bytes());
        sha2::Digest::update(&mut h, a_log.to_be_bytes());
        sha2::Digest::update(&mut h, a_sz.to_be_bytes());
        sha2::Digest::update(&mut h, a_root);
        sha2::Digest::update(&mut h, b_log.to_be_bytes());
        sha2::Digest::update(&mut h, b_sz.to_be_bytes());
        sha2::Digest::update(&mut h, b_root);
        if self.historical_generations_digest != [0u8; 32] {
            sha2::Digest::update(&mut h, self.historical_generations_digest);
        }
        let computed_ct_root: [u8; 32] = sha2::Digest::finalize(h).into();
        if &computed_ct_root != expected_ct_mmb_root {
            return Err("MTC_DUAL_TRACK_CT_ROOT_MISMATCH".into());
        }
        Ok(entry)
    }
}

/// Finalized Simplex block payload passed to [`QtnStorageEngine::commit_block`].
pub struct FinalizedBlockArchive<'a> {
    pub ledger_block: &'a FinalizedPublicBlock,
    pub simplex_digest: [u8; 32],
    pub simplex_block: &'a [u8],
    pub certificate: &'a [u8],
    pub certified_digest: [u8; 32],
}

/// Summary returned after committing a finalized block across all four storage pillars.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageCommitSummary {
    pub height: u64,
    pub state_root: Sha256Digest,
    pub block_mmb_root: Sha256Digest,
    pub block_mmb_leaves: u64,
    pub ct_mmb_root: Sha256Digest,
    pub ct_mmb_leaves: u64,
}

/// Wire-serializable verifiable `QtnStateDb` proof (`KeyValueProof` or `ExclusionProof`, `RFC-002 §8`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QtnVerifiableStateProof {
    Inclusion {
        #[cbor(key = 1)]
        encoded_value: ByteBuf,
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
    Exclusion {
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
}

impl QtnVerifiableStateProof {
    /// Verify a CBOR envelope or the equivalent JSON response decoded by
    /// SimplexStateProofCbor::from_json. Exclusion returns None.
    pub fn verify_portable(
        env: &qtn_core::light_client::SimplexStateProofCbor,
        expected_key: &[u8; 32],
        trust: &qtn_core::light_client::SimplexVerifierTrust<'_>,
    ) -> Result<Option<Vec<u8>>, String> {
        env.verify(expected_key, trust, |key, root, bytes| {
            let proof: Self = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
            Ok(proof
                .verify(key, &Sha256Digest::from(*root))?
                .map(<[u8]>::to_vec))
        })
        .map(|(value, _, _)| value)
    }

    /// Cryptographically verifies this proof against `state_root` for 32-byte hashed `state_key`.
    /// Returns `Ok(Some(encoded_value))` for valid inclusion, `Ok(None)` for valid exclusion, or `Err`.
    pub fn verify<'a>(
        &'a self,
        state_key: &[u8; 32],
        state_root: &Sha256Digest,
    ) -> Result<Option<&'a [u8]>, String> {
        let key_fb = FixedBytes::new(*state_key);
        let val_cfg: (RangeCfg<usize>, ()) = ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ());
        match self {
            Self::Inclusion {
                encoded_value,
                proof_bytes,
            } => {
                let kv_proof = QtnKeyValueProof::decode_cfg(
                    Bytes::copy_from_slice(proof_bytes.as_slice()),
                    &(MAX_DECODED_PROOF_DIGESTS, ()),
                )
                .map_err(|e| format!("decode KeyValueProof: {e}"))?;
                if !kv_proof.verify::<Sha256, VariableEncoding<Vec<u8>>>(
                    key_fb,
                    encoded_value.to_vec(),
                    state_root,
                ) {
                    return Err("KeyValueProof failed verification against QtnStateDb::root()".into());
                }
                Ok(Some(encoded_value.as_slice()))
            }
            Self::Exclusion { proof_bytes } => {
                let excl_proof = QtnExclusionProof::decode_cfg(
                    Bytes::copy_from_slice(proof_bytes.as_slice()),
                    &(MAX_DECODED_PROOF_DIGESTS, ((), val_cfg), val_cfg),
                )
                .map_err(|e| format!("decode ExclusionProof: {e}"))?;
                if !excl_proof.verify::<Sha256>(&key_fb, state_root) {
                    return Err(
                        "ExclusionProof failed verification against QtnStateDb::root()".into(),
                    );
                }
                Ok(None)
            }
        }
    }
}

enum BlockArchiveBackend<E: StorageContext> {
    Prunable(PrunableArchive<EightCap, E, FixedBytes<32>, StoredBlockRecord>),
    Immutable(ImmutableArchive<E, FixedBytes<32>, StoredBlockRecord>),
}

impl<E: StorageContext> BlockArchiveBackend<E> {
    async fn put(
        self,
        height: u64,
        key: FixedBytes<32>,
        rec: &StoredBlockRecord,
    ) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.put(height, key, rec).await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a.put(height, key, rec).await?)),
        }
    }

    async fn sync(self) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.sync().await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a.sync().await?)),
        }
    }

    async fn get_by_index(&self, height: u64) -> Result<Option<StoredBlockRecord>, archive::Error> {
        match self {
            Self::Prunable(a) => a.get(ArchiveIdentifier::Index(height)).await,
            Self::Immutable(a) => a.get(ArchiveIdentifier::Index(height)).await,
        }
    }

    async fn get_by_key(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<Option<StoredBlockRecord>, archive::Error> {
        match self {
            Self::Prunable(a) => a.get(ArchiveIdentifier::Key(key)).await,
            Self::Immutable(a) => a.get(ArchiveIdentifier::Key(key)).await,
        }
    }

    fn next_gap(&self, from_height: u64) -> (Option<u64>, Option<u64>) {
        match self {
            Self::Prunable(a) => a.next_gap(from_height),
            Self::Immutable(a) => a.next_gap(from_height),
        }
    }

    fn missing_items(&self, from_height: u64, max_items: usize) -> Vec<u64> {
        match self {
            Self::Prunable(a) => a.missing_items(from_height, max_items),
            Self::Immutable(a) => a.missing_items(from_height, max_items),
        }
    }

    async fn prune_if_supported(self, min_height: u64) -> Result<Self, archive::Error> {
        match self {
            Self::Prunable(a) => Ok(Self::Prunable(a.prune(min_height).await?)),
            Self::Immutable(a) => Ok(Self::Immutable(a)),
        }
    }
}

/// Unsealed speculative batch produced during `prepare_speculative_block`, before `simplex_digest`
/// and `header_hash` are sealed.
struct PreparedSpeculativeBatch<S: Strategy> {
    height: u64,
    parent_simplex_digest: [u8; 32],
    qmdb_batch: QtnQmdbBatchArc<S>,
    post_mtc_frontier: MtcDualTrackFrontier,
    post_ct_journal_ordinals: u64,
    parent_header_log_frontier: MtcSingleLogFrontier,
}

/// Registered speculative batch indexed by `simplex_digest`, enabling multi-view child chaining
/// (`parent_batch.new_batch()`) and zero-rehash atomic commits in `Reporter::report`.
struct RegisteredSpeculativeBatch<S: Strategy> {
    height: u64,
    header_hash: [u8; 32],
    qmdb_batch: QtnQmdbBatchArc<S>,
    post_mtc_frontier: MtcDualTrackFrontier,
    post_ct_journal_ordinals: u64,
    post_header_log_frontier: MtcSingleLogFrontier,
}

/// Clean-Slate Four-Pillar Storage Engine (`RFC-002` + `RFC-004` Unified `L1HeaderTiledLog`,
/// `PrunableAuthArchive`, permanent `LandmarkAnchorStore`, & Dual-Track `MtcTiledLogStore`).
pub struct QtnStorageEngine<E: StorageContext + Spawner + Supervisor, S: Strategy = Sequential> {
    db: Option<QtnStateDb<E, S>>,
    header_log: L1HeaderTiledLog,
    checkpoint_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    landmark_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    header_journal: Option<FixedJournal<E, FixedBytes<32>>>,
    mtc_store: MtcTiledLogStore,
    mtc_trust: BTreeMap<MtcCaTrack, qtn_core::mtc_plants::MtcVerifierContext>,
    mtc_journal: Option<VariableJournal<E, Vec<u8>>>,
    mtc_journal_ordinals: u64,
    archive: Option<BlockArchiveBackend<E>>,
    auth_archive: Option<PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>>,
    landmarks: BTreeMap<u64, L1LandmarkRecord>,
    landmark_journal: Option<VariableJournal<E, Vec<u8>>>,
    hot_pruned_below_height: u64,
    head_meta: Option<Metadata<E, U64, Vec<u8>>>,
    head_dirty: bool,
    profile: StorageProfile,
    commit_anchor: Option<CommitAnchor>,
    poisoned: bool,
    next_prep_token: u64,
    prepared_batches: BTreeMap<u64, PreparedSpeculativeBatch<S>>,
    speculative_batches: BTreeMap<[u8; 32], RegisteredSpeculativeBatch<S>>,
}

impl<E: StorageContext + Spawner + Supervisor> QtnStorageEngine<E, Sequential> {
    /// Convenience constructor using `Sequential` strategy and `StorageProfile::simulation_default()`.
    pub async fn open_simulation(context: E, partition_prefix: &str) -> Result<Self, String> {
        Self::open(
            context,
            partition_prefix,
            Sequential,
            StorageProfile::simulation_default(),
        )
        .await
    }
}

impl<E: StorageContext + Spawner + Supervisor, S: Strategy> QtnStorageEngine<E, S> {
    /// Opens all four storage pillars and executes `RFC-002 §5.2–§5.3` Window A / B / C crash
    /// alignment against `QtnStateDb`'s authoritative WAL commit metadata (in-memory MTC tiles).
    pub async fn open(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
    ) -> Result<Self, String> {
        Self::open_with_mtc_dir(context, partition_prefix, strategy, profile, None).await
    }

    /// Opens all four storage pillars with an optional filesystem directory for the disk-backed
    /// bounded-LRU height-8 `C2SP mtc-tlog` tile store (`R2-MT-02`, `M08`).
    pub async fn open_with_mtc_dir(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
        mtc_tile_dir: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let (
            page_cache,
            resident_height,
            qmdb_items_per_section,
            archive_items_per_section,
            mmb_items_per_blob,
            write_buf,
            replay_buf,
            init_buf,
            init_concurrency,
        ): (
            CacheRef,
            ResidentHeight,
            NonZeroU64,
            NonZeroU64,
            NonZeroU64,
            NonZeroUsize,
            NonZeroUsize,
            NonZeroUsize,
            NonZeroUsize,
        ) = match profile {
            StorageProfile::Production {
                page_cache_mb,
                init_concurrency,
                ..
            } => {
                // 16 KiB pages: 64 pages per MiB (256 MiB => 16,384 pages).
                let pages = NonZeroUsize::new((page_cache_mb.max(16)) * 64).unwrap();
                let init_conc = NonZeroUsize::new(init_concurrency.clamp(1, 32)).unwrap();
                (
                    CacheRef::new(NZU16!(16_384), pages),
                    ResidentHeight::new(3).expect("valid resident height 3"),
                    NZU64!(65_536),
                    NZU64!(16_384),
                    NZU64!(65_536),
                    NZUsize!(1024 * 1024),
                    NZUsize!(1024 * 1024),
                    NZUsize!(4 * 1024 * 1024),
                    init_conc,
                )
            }
            StorageProfile::Simulation { .. } => (
                CacheRef::new(NZU16!(4_096), NZUsize!(256)),
                ResidentHeight::new(5).expect("valid resident height 5"),
                NZU64!(256),
                NZU64!(128),
                NZU64!(256),
                NZUsize!(64 * 1024),
                NZUsize!(64 * 1024),
                NZUsize!(256 * 1024),
                NZUsize!(1),
            ),
        };

        // 1. Open Pillar 4 (`HeadMeta` ping-pong dual-blob + CRC32).
        let mut head_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("head_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-head-meta"),
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("HeadMeta init failed: {e}"))?;

        // 2. Open Pillar 3 (`QtnStateDb`: authoritative WAL Commit Point).
        let qmdb_cfg = QtnStateDbConfig {
            merkle: AuthenticatedJournalConfig {
                partition: format!("{partition_prefix}-state-merkle"),
                resident_height,
                replay_buffer: replay_buf,
                strategy: strategy.clone(),
            },
            log: VariableJournalConfig {
                partition: format!("{partition_prefix}-state-log"),
                items_per_section: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((), ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ())),
                page_cache: page_cache.clone(),
            },
            grafted_metadata_partition: format!("{partition_prefix}-state-grafted-meta"),
            translator: EightCap,
            init_cache: Some(NZUsize!(8_192)),
            init_buffer: init_buf,
            init_concurrency,
        };
        let db = QtnStateDb::<E, S>::init(context.child("state_db"), qmdb_cfg, None)
            .await
            .map_err(|e| format!("QtnStateDb init failed: {e}"))?;

        let wal_meta: Option<WalCommitMeta> = match db
            .get_metadata()
            .await
            .map_err(|e| format!("QtnStateDb get_metadata failed: {e}"))?
        {
            Some(bytes) => Some(
                cbor2::from_slice(&bytes)
                    .map_err(|e| format!("decode QtnStateDb WalCommitMeta failed: {e}"))?,
            ),
            None => None,
        };

        let target_block_leaves = wal_meta.as_ref().map_or(0, |m| m.block_mmb_leaves);
        let target_ct_leaves = wal_meta.as_ref().map_or(0, |m| m.ct_mmb_leaves);

        // 3. Open Pillar 1 (`L1HeaderTiledLog` & `CtMmb`) with Ahead truncation (`init_at_most`) to
        //    discard any uncommitted Window-A leaves beyond `WalCommitMeta` (`RFC-004` §3.1).
        let header_journal = FixedJournal::<E, FixedBytes<32>>::init_at_most(
            context.child("l1_hdr_tlog"),
            FixedJournalConfig {
                partition: format!("{partition_prefix}-l1-hdr-tlog"),
                items_per_blob: mmb_items_per_blob,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                page_cache: page_cache.clone(),
            },
            target_block_leaves,
        )
        .await
        .map_err(|e| format!("L1HeaderTiledLog journal init_at_most({target_block_leaves}) failed: {e}"))?;

        let hj_bounds = header_journal.bounds();
        if hj_bounds.start != 0 || header_journal.size() != target_block_leaves {
            return Err(format!(
                "4-pillar invariant violation: L1HeaderTiledLog journal size {} != WalCommitMeta {}",
                header_journal.size(),
                target_block_leaves
            ));
        }

        let header_tile_dir = mtc_tile_dir.as_ref().map(|d| d.join("l1_headers"));
        // WalCommitMeta carries the leaf count, not the post-header root
        // (the header itself commits QMDB). Authenticate the hint against
        // HeadMeta at its exact height, then replay any Window-B suffix.
        let anchor = head_meta
            .get(&meta_commit_anchor_key())
            .and_then(|raw| cbor2::from_slice::<CommitAnchor>(raw).ok())
            .filter(|a| a.height == a.block_mmb_leaves && a.height <= target_block_leaves);
        let mut use_hint = true;
        let header_log = 'restore: loop {
            let mut header_log = L1HeaderTiledLog::with_tile_dir(header_tile_dir.clone())?;
            let start = if use_hint {
                anchor
                    .as_ref()
                    .and_then(|a| header_log.load_sealed_frontier(a.height))
                    .unwrap_or(0)
            } else {
                0
            };
            if start != 0
                && anchor.as_ref().is_some_and(|a| {
                    a.height == start && *a.block_mmb_root != header_log.root_hash()
                })
            {
                use_hint = false;
                continue;
            }
            if start == target_block_leaves {
                break header_log;
            }
            let stream = header_journal
                .replay(
                    start..target_block_leaves,
                    NZUsize!(64 * 1024),
                    ReadOptions::default(),
                )
                .await
                .map_err(|e| format!("L1HeaderTiledLog journal replay failed: {e}"))?;
            pin_mut!(stream);
            let mut replayed = start;
            'hdr_replay: while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in L1HeaderTiledLog journal: {e}"))?;
                for fb in batch.items {
                    if replayed >= target_block_leaves {
                        break 'hdr_replay;
                    }
                    let d_arr: [u8; 32] = fb
                        .as_ref()
                        .try_into()
                        .map_err(|_| "L1HeaderTiledLog journal entry not 32B".to_string())?;
                    header_log.append_header_digest(&d_arr)?;
                    replayed += 1;
                    if let Some(a) = &anchor {
                        if replayed == a.height && header_log.root_hash() != *a.block_mmb_root {
                            if start != 0 {
                                use_hint = false;
                                continue 'restore;
                            }
                            return Err("L1_HEADER_JOURNAL_ANCHOR_MISMATCH".into());
                        }
                    }
                    if replayed.is_multiple_of(256) && target_block_leaves - replayed < 256 {
                        let _ = header_log.save_sealed_frontier();
                    }
                }
            }
            if replayed != target_block_leaves {
                return Err(format!(
                    "4-pillar invariant violation: L1HeaderTiledLog replayed {replayed} != {target_block_leaves}"
                ));
            }
            break header_log;
        };

        let target_journal_ordinals = wal_meta
            .as_ref()
            .map(|wm| {
                if wm.ct_journal_ordinals > 0 {
                    wm.ct_journal_ordinals
                } else {
                    wm.ct_mmb_leaves
                }
            })
            .unwrap_or(0);
        let mtc_journal = VariableJournal::<E, Vec<u8>>::init_at_most(
            context.child("mtc_tlog_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-mtc-tlog-journal"),
                items_per_section: qmdb_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ()),
                page_cache: page_cache.clone(),
            },
            target_journal_ordinals,
        )
        .await
        .map_err(|e| format!("MtcTiledLogStore journal init failed: {e}"))?;

        let j_bounds = mtc_journal.bounds();
        if j_bounds.start != 0 || mtc_journal.size() != target_journal_ordinals {
            return Err(format!(
                "4-pillar invariant violation: MtcTiledLogStore journal size {} != WalCommitMeta {}",
                mtc_journal.size(),
                target_journal_ordinals
            ));
        }

        let persisted_mtc_aux = read_mtc_aux(&head_meta)?.filter(|aux: &PersistedEngineMtcAux| {
            wal_meta.as_ref().is_some_and(|wm| {
                aux.committed_height <= wm.height && aux.journal_ordinals <= target_journal_ordinals
            })
        });

        let (
            mut mtc_store,
            replay_from_ord,
            expected_recovered_ct_leaves,
            expected_recovered_ct_root,
            deferred_inmem_anchor,
        ) = if let Some(ref tile_dir) = mtc_tile_dir {
            // Production disk-backed bounded-LRU height-8 tile store (`R2-MT-02`, `M08`):
            if let Some(ref aux) = persisted_mtc_aux {
                let inner = if let Some(disk_inner) =
                    qtn_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(
                        tile_dir.clone(),
                        &aux.portable_store_bytes,
                    )? {
                    disk_inner
                } else {
                    qtn_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::from_portable_snapshot_bytes(
                        &aux.portable_store_bytes,
                    )?
                };
                if inner.ct_commitment_root() != *aux.post_ct_mmb_root
                    || inner.total_active_entries() != aux.post_ct_mmb_leaves
                {
                    return Err(
                        "4-pillar invariant violation: PersistedEngineMtcAux snapshot root/leaves mismatch"
                            .into(),
                    );
                }
                let wm = wal_meta.as_ref().unwrap();
                let (exp_leaves, exp_root) = if aux.committed_height == wm.height
                    && aux.journal_ordinals == target_journal_ordinals
                {
                    (aux.post_ct_mmb_leaves, *aux.post_ct_mmb_root)
                } else {
                    (wm.ct_mmb_leaves, *wm.ct_mmb_root)
                };
                (
                    MtcTiledLogStore::from_inner(inner),
                    aux.journal_ordinals,
                    exp_leaves,
                    Some(exp_root),
                    None,
                )
            } else {
                let mut disk_store = MtcTiledLogStore::open_or_init(tile_dir, QTN_DEFAULT_PEN)?;
                let disk_entries = disk_store.inner().total_active_entries();
                let disk_root = disk_store.ct_mmb_root();
                let aligned_already = disk_entries == target_ct_leaves
                    && wal_meta
                        .as_ref()
                        .is_none_or(|wm| disk_root == *wm.ct_mmb_root);
                let start_ord = if aligned_already {
                    target_journal_ordinals
                } else if disk_entries <= target_ct_leaves
                    && disk_store.inner().track_a_retired_ranges.is_empty()
                    && disk_store.inner().track_b_retired_ranges.is_empty()
                {
                    disk_entries
                } else {
                    // Torn crash wrote MTC tiles ahead of QtnStateDb WAL: reset tile dir and
                    // stream-replay the exact committed prefix from `mtc_journal`.
                    let _ = std::fs::remove_dir_all(tile_dir);
                    disk_store = MtcTiledLogStore::open_or_init(tile_dir, QTN_DEFAULT_PEN)?;
                    0
                };
                (
                    disk_store,
                    start_ord,
                    target_ct_leaves,
                    wal_meta.as_ref().map(|wm| *wm.ct_mmb_root),
                    None,
                )
            }
        } else if let Some(ref aux) = persisted_mtc_aux {
            let wm = wal_meta.as_ref().unwrap();
            let (exp_leaves, exp_root) = if aux.committed_height == wm.height
                && aux.journal_ordinals == target_journal_ordinals
            {
                (aux.post_ct_mmb_leaves, *aux.post_ct_mmb_root)
            } else {
                (wm.ct_mmb_leaves, *wm.ct_mmb_root)
            };
            if aux.portable_store_bytes.starts_with(b"MTDA") {
                // Compact `b"MTDA"` anchor without tile dir (Simulation): stream `mtc_journal`
                // without buffering in RAM, skipping retired generations, and apply metadata at
                // `aux.journal_ordinals` (`M08`).
                (
                    MtcTiledLogStore::new_in_memory(QTN_DEFAULT_PEN),
                    0,
                    exp_leaves,
                    Some(exp_root),
                    Some((aux.journal_ordinals, aux.portable_store_bytes.to_vec())),
                )
            } else {
                let inner = qtn_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::from_portable_snapshot_bytes(
                    &aux.portable_store_bytes,
                )?;
                if inner.ct_commitment_root() != *aux.post_ct_mmb_root
                    || inner.total_active_entries() != aux.post_ct_mmb_leaves
                {
                    return Err(
                        "4-pillar invariant violation: PersistedEngineMtcAux snapshot root/leaves mismatch"
                            .into(),
                    );
                }
                (
                    MtcTiledLogStore::from_inner(inner),
                    aux.journal_ordinals,
                    exp_leaves,
                    Some(exp_root),
                    None,
                )
            }
        } else {
            (
                MtcTiledLogStore::new_in_memory(QTN_DEFAULT_PEN),
                0,
                target_ct_leaves,
                wal_meta.as_ref().map(|wm| *wm.ct_mmb_root),
                None,
            )
        };

        // Parse layout from `deferred_inmem_anchor` (if present) so streaming replay skips retired
        // generations and aligns rotations cleanly without O(N) buffering (`M08`).
        let inmem_anchor_layout = match deferred_inmem_anchor {
            Some((anchor_ord, ref anchor_bytes)) => {
                let layout = qtn_core::mtc_plants::tiled_log::MtcDualTrackTiledStore::inspect_disk_anchor_layout(
                    anchor_bytes,
                )?
                .ok_or("CORRUPT_MTDA_ANCHOR_LAYOUT")?;
                Some((anchor_ord, anchor_bytes.as_slice(), layout))
            }
            None => None,
        };
        let is_retired_log = |track: MtcCaTrack, log_no: u16| -> bool {
            let Some((_, _, (_, _, ref ret_a, ref ret_b))) = inmem_anchor_layout else {
                return false;
            };
            let ranges = match track {
                MtcCaTrack::TrackAPublicWebPki => ret_a,
                MtcCaTrack::TrackBSovereignAgent => ret_b,
            };
            let start_s = (log_no as u64) << 48;
            ranges
                .iter()
                .any(|r| start_s >= r.start_inclusive && start_s <= r.end_inclusive)
        };

        let apply_anchor_boundary = |store: &mut MtcTiledLogStore| -> Result<(), String> {
            let Some((_, anchor_bytes, (cur_a, cur_b, ref ret_a, ref ret_b))) = inmem_anchor_layout
            else {
                return Ok(());
            };
            while store.current_log_number(MtcCaTrack::TrackAPublicWebPki) < cur_a {
                store.rotate_to_next_log(MtcCaTrack::TrackAPublicWebPki)?;
            }
            while store.current_log_number(MtcCaTrack::TrackBSovereignAgent) < cur_b {
                store.rotate_to_next_log(MtcCaTrack::TrackBSovereignAgent)?;
            }
            for r in ret_a {
                let no = (r.start_inclusive >> 48) as u16;
                store
                    .inner_mut()
                    .drop_retired_generation_in_memory(MtcCaTrack::TrackAPublicWebPki, no, *r);
            }
            for r in ret_b {
                let no = (r.start_inclusive >> 48) as u16;
                store
                    .inner_mut()
                    .drop_retired_generation_in_memory(MtcCaTrack::TrackBSovereignAgent, no, *r);
            }
            store.inner_mut().apply_disk_anchor_meta(anchor_bytes)?;
            Ok(())
        };

        let mut anchor_applied = false;
        if let Some((0, _, _)) = inmem_anchor_layout {
            apply_anchor_boundary(&mut mtc_store)?;
            anchor_applied = true;
        }

        if replay_from_ord < target_journal_ordinals && j_bounds.start < j_bounds.end {
            // Stream sequentially in ascending ordinal order (`O(1)` memory, zero `by_ordinal`
            // full-log buffering; `M08`).
            let mut expected_ord = replay_from_ord;
            let mut batch_key: Option<(MtcCaTrack, u16)> = None;
            let mut batch_entries: Vec<MtcLogEntry> = Vec::with_capacity(256);
            let flush_batch = |store: &mut MtcTiledLogStore,
                               key_opt: &mut Option<(MtcCaTrack, u16)>,
                               entries: &mut Vec<MtcLogEntry>|
             -> Result<(), String> {
                if let Some((track, log_no)) = key_opt.take() {
                    if !entries.is_empty() {
                        while store.current_log_number(track) < log_no {
                            store.rotate_to_next_log(track)?;
                        }
                        if store.current_log_number(track) == log_no {
                            let (a, b): (&[MtcLogEntry], &[MtcLogEntry]) = match track {
                                MtcCaTrack::TrackAPublicWebPki => (entries, &[]),
                                MtcCaTrack::TrackBSovereignAgent => (&[], entries),
                            };
                            store.inner_mut().append_journaled(a, b)?;
                        } else {
                            store.log_mut(track, log_no).ok_or_else(|| {
                                format!("MtcTiledLogStore journal references missing generation {log_no}")
                            })?.append_entries(entries)?;
                        }
                        entries.clear();
                    }
                }
                Ok(())
            };

            let stream = mtc_journal
                .replay(
                    replay_from_ord..target_journal_ordinals,
                    NZUsize!(64 * 1024),
                    ReadOptions::default(),
                )
                .await
                .map_err(|e| format!("MtcTiledLogStore journal replay failed: {e}"))?;
            pin_mut!(stream);
            'replay_loop: while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in MtcTiledLogStore journal: {e}"))?;
                for raw in batch.items {
                    if expected_ord >= target_journal_ordinals {
                        break 'replay_loop;
                    }
                    let (ord, track, log_no, entry) = decode_mtc_journal_frame(&raw)?;
                    if ord != expected_ord {
                        return Err(format!(
                            "4-pillar invariant violation: MtcTiledLogStore journal expected ordinal {expected_ord}, got {ord}"
                        ));
                    }
                    if !is_retired_log(track, log_no) {
                        let key = (track, log_no);
                        if batch_key != Some(key) || batch_entries.len() >= 256 {
                            flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
                            batch_key = Some(key);
                        }
                        batch_entries.push(entry);
                    }
                    expected_ord += 1;
                    if !anchor_applied
                        && inmem_anchor_layout.as_ref().is_some_and(|(ao, _, _)| expected_ord == *ao)
                    {
                        flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
                        apply_anchor_boundary(&mut mtc_store)?;
                        anchor_applied = true;
                    }
                }
            }
            flush_batch(&mut mtc_store, &mut batch_key, &mut batch_entries)?;
            if expected_ord < target_journal_ordinals {
                return Err(format!(
                    "4-pillar invariant violation: MtcTiledLogStore journal missing committed leaf_ordinal {expected_ord}"
                ));
            }
        }
        if !anchor_applied && inmem_anchor_layout.is_some() {
            apply_anchor_boundary(&mut mtc_store)?;
        }

        if header_log.tree_size() != target_block_leaves {
            return Err(format!(
                "4-pillar invariant violation: L1HeaderTiledLog leaves {} != WalCommitMeta {}",
                header_log.tree_size(),
                target_block_leaves
            ));
        }
        if mtc_store.inner().total_active_entries() != expected_recovered_ct_leaves {
            return Err(format!(
                "4-pillar invariant violation: MtcTiledLogStore leaves {} != expected {}",
                mtc_store.inner().total_active_entries(),
                expected_recovered_ct_leaves
            ));
        }

        // 4. Open Pillar 2 (`BlockArchive`: `Prunable` or `Immutable` with zstd level-3).
        let archive = match profile.archive_mode() {
            ArchiveMode::ValidatorPrunable { .. } => {
                let arch = PrunableArchive::init(
                    context.child("block_archive"),
                    PrunableArchiveConfig {
                        translator: EightCap,
                        metadata_partition: format!("{partition_prefix}-archive-meta"),
                        key_partition: format!("{partition_prefix}-archive-key"),
                        key_page_cache: page_cache.clone(),
                        value_partition: format!("{partition_prefix}-archive-val"),
                        compression: Some(3),
                        codec_config: (),
                        items_per_section: archive_items_per_section,
                        key_write_buffer: write_buf,
                        value_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                    },
                )
                .await
                .map_err(|e| format!("Prunable BlockArchive init failed: {e}"))?;
                BlockArchiveBackend::Prunable(arch)
            }
            ArchiveMode::FullImmutable => {
                let (freezer_table_initial_size, freezer_table_resize_chunk_size, freezer_value_target_size) =
                    match profile {
                        StorageProfile::Production { .. } => (65_536, 8_192, 64 * 1024 * 1024),
                        StorageProfile::Simulation { .. } => (1_024, 256, 1024 * 1024),
                    };
                let arch = ImmutableArchive::init(
                    context.child("block_archive"),
                    ImmutableArchiveConfig {
                        metadata_partition: format!("{partition_prefix}-imm-archive-meta"),
                        freezer_table_partition: format!("{partition_prefix}-imm-freezer-table"),
                        freezer_table_initial_size,
                        freezer_table_resize_frequency: 4,
                        freezer_table_resize_chunk_size,
                        freezer_key_partition: format!("{partition_prefix}-imm-freezer-key"),
                        freezer_key_page_cache: page_cache.clone(),
                        freezer_value_partition: format!("{partition_prefix}-imm-freezer-val"),
                        freezer_value_target_size,
                        freezer_value_compression: Some(3),
                        ordinal_partition: format!("{partition_prefix}-imm-ordinal"),
                        items_per_section: archive_items_per_section,
                        freezer_key_write_buffer: write_buf,
                        freezer_value_write_buffer: write_buf,
                        ordinal_write_buffer: write_buf,
                        replay_buffer: replay_buf,
                        codec_config: (),
                    },
                )
                .await
                .map_err(|e| format!("Immutable BlockArchive init failed: {e}"))?;
                BlockArchiveBackend::Immutable(arch)
            }
        };

        // 4b. Open `PrunableAuthArchive` (`RFC-004` §4.3 hot 24h window for per-block
        //     `MlDsa65Certificate` & `DetachedWitnessBundle`, prunable even under `--archive-mode`).
        let auth_archive = PrunableArchive::init(
            context.child("hot_auth_archive"),
            PrunableArchiveConfig {
                translator: EightCap,
                metadata_partition: format!("{partition_prefix}-hot-auth-meta"),
                key_partition: format!("{partition_prefix}-hot-auth-key"),
                key_page_cache: page_cache.clone(),
                value_partition: format!("{partition_prefix}-hot-auth-val"),
                compression: Some(3),
                codec_config: (),
                items_per_section: archive_items_per_section,
                key_write_buffer: write_buf,
                value_write_buffer: write_buf,
                replay_buffer: replay_buf,
            },
        )
        .await
        .map_err(|e| format!("PrunableAuthArchive init failed: {e}"))?;

        let replayed_disk_tails =
            mtc_store.inner().is_disk_backed() && replay_from_ord < target_journal_ordinals;

        // 5. Reconcile `CommitAnchor` & roll `HeadMeta` forward if a Window-B crash interrupted
        //    execution between Step 4 (`QtnStateDb::commit`) and Step 5 (`HeadMeta::sync`).
        let commit_anchor = if let Some(wm) = wal_meta {
            let state_root_arr: [u8; 32] = db.root().into();
            let block_mmb_root_arr: [u8; 32] = header_log.root_hash();
            let ct_mmb_root_arr: [u8; 32] = mtc_store.ct_mmb_root();
            let expected_wm_ct_root = expected_recovered_ct_root.unwrap_or(*wm.ct_mmb_root);
            if ct_mmb_root_arr != expected_wm_ct_root {
                return Err(
                    "4-pillar invariant violation: MtcTiledLogStore root disagrees with WalCommitMeta / PersistedEngineMtcAux"
                        .into(),
                );
            }

            // For replayed tails the dual marker must follow the two generation
            // snapshots. Publish those together with the repaired ordinal below.
            if !replayed_disk_tails {
                mtc_store.inner().persist_dual_commit_marker()?;
            }
            let existing_head: Option<CommitAnchor> = head_meta
                .get(&meta_commit_anchor_key())
                .and_then(|raw| cbor2::from_slice(raw).ok());

            let aligned = match existing_head {
                Some(a)
                    if a.height == wm.height
                        && *a.state_root == state_root_arr
                        && a.block_mmb_leaves == wm.block_mmb_leaves
                        && *a.block_mmb_root == block_mmb_root_arr
                        && a.ct_mmb_leaves == expected_recovered_ct_leaves
                        && *a.ct_mmb_root == ct_mmb_root_arr =>
                {
                    a
                }
                maybe_prev => {
                    let (header_hash, simplex_digest) = if wm.height == 0 {
                        let sd = head_meta
                            .get(&meta_genesis_digest_key())
                            .and_then(|raw| <[u8; 32]>::try_from(raw.as_slice()).ok())
                            .or_else(|| {
                                maybe_prev
                                    .filter(|p| p.height == 0)
                                    .map(|p| *p.simplex_digest)
                            })
                            .unwrap_or([0u8; 32]);
                        ([0u8; 32], sd)
                    } else {
                        let rec = archive
                            .get_by_index(wm.height)
                            .await
                            .map_err(|e| format!("Window-B recovery archive read #{}: {e}", wm.height))?
                            .ok_or_else(|| {
                                format!(
                                    "Window-B recovery failed: missing BlockArchive record at committed height #{}",
                                    wm.height
                                )
                            })?;
                        let hdr: [u8; 32] = hex::decode(&rec.summary.header_hash_hex)
                            .map_err(|e| format!("decode archived header_hash_hex: {e}"))?
                            .try_into()
                            .map_err(|_| "archived header_hash_hex is not 32 bytes".to_string())?;
                        (hdr, *rec.simplex_digest)
                    };
                    let rebuilt = CommitAnchor {
                        height: wm.height,
                        header_hash: ByteArray::new(header_hash),
                        simplex_digest: ByteArray::new(simplex_digest),
                        state_root: ByteArray::new(state_root_arr),
                        block_mmb_leaves: wm.block_mmb_leaves,
                        block_mmb_root: ByteArray::new(block_mmb_root_arr),
                        ct_mmb_leaves: expected_recovered_ct_leaves,
                        ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
                    };
                    let encoded = cbor2::to_canonical_vec(&rebuilt)
                        .map_err(|e| format!("encode rebuilt CommitAnchor: {e}"))?;
                    head_meta.put(meta_commit_anchor_key(), encoded);
                    head_meta = head_meta
                        .sync()
                        .await
                        .map_err(|e| format!("HeadMeta Window-B roll-forward sync failed: {e}"))?;
                    rebuilt
                }
            };
            Some(aligned)
        } else {
            None
        };

        // Load the permanent `LandmarkAnchorStore` gated by `committed_height`. Records live in an
        // append-only journal (a later entry for the same `landmark_id`, e.g. a STARK upgrade,
        // supersedes earlier ones) so the periodic HeadMeta mirror stays small.
        let committed_h = commit_anchor.as_ref().map_or(0, |a| a.height);
        let mut lm_meta: PersistedLandmarkStoreMeta = head_meta
            .get(&meta_landmark_index_key())
            .and_then(|raw| cbor2::from_slice(raw).ok())
            .unwrap_or_default();
        let mut landmark_journal = VariableJournal::<E, Vec<u8>>::init(
            context.child("landmark_journal"),
            VariableJournalConfig {
                partition: format!("{partition_prefix}-landmark-journal"),
                items_per_section: archive_items_per_section,
                write_buffer: write_buf,
                replay_buffer: replay_buf,
                compression: None,
                codec_config: ((0..=MAX_MTC_AUX_BYTES).into(), ()),
                page_cache,
            },
        )
        .await
        .map_err(|e| format!("LandmarkAnchorStore journal init failed: {e}"))?;
        let mut journaled: BTreeMap<u64, L1LandmarkRecord> = BTreeMap::new();
        let lm_bounds = landmark_journal.bounds();
        if lm_bounds.start < lm_bounds.end {
            let stream = landmark_journal
                .replay(lm_bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
                .map_err(|e| format!("LandmarkAnchorStore journal replay failed: {e}"))?;
            pin_mut!(stream);
            while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in LandmarkAnchorStore journal: {e}"))?;
                for raw in batch.items {
                    let rec = cbor2::from_slice::<L1LandmarkRecord>(&raw)
                        .map_err(|e| format!("decode journaled L1LandmarkRecord: {e}"))?;
                    journaled.insert(rec.landmark_id, rec);
                }
            }
        }
        // Earlier layouts kept every record in `HeadMeta`: move them into the journal once.
        if lm_meta.latest_landmark_id > 0 {
            let legacy: Vec<(u64, Vec<u8>)> = (1..=lm_meta.latest_landmark_id)
                .filter_map(|id| Some((id, head_meta.get(&meta_landmark_record_key(id))?.clone())))
                .collect();
            for (lm_id, raw) in &legacy {
                let Some(rec) = cbor2::from_slice::<L1LandmarkRecord>(raw)
                    .ok()
                    .filter(|rec| rec.landmark_id == *lm_id)
                else {
                    continue;
                };
                if journaled.contains_key(lm_id) {
                    continue;
                }
                landmark_journal = landmark_journal
                    .append(raw)
                    .await
                    .map_err(|e| format!("LandmarkAnchorStore migration append failed: {e}"))?
                    .0;
                journaled.insert(*lm_id, rec);
            }
            landmark_journal = landmark_journal
                .sync()
                .await
                .map_err(|e| format!("LandmarkAnchorStore migration sync failed: {e}"))?;
            for (lm_id, _) in &legacy {
                head_meta.remove(&meta_landmark_record_key(*lm_id));
            }
            lm_meta.latest_landmark_id = 0;
            let encoded = cbor2::to_canonical_vec(&lm_meta)
                .map_err(|e| format!("encode PersistedLandmarkStoreMeta: {e}"))?;
            head_meta.put(meta_landmark_index_key(), encoded);
            head_meta = head_meta
                .sync()
                .await
                .map_err(|e| format!("HeadMeta landmark migration sync failed: {e}"))?;
        }
        let landmarks: BTreeMap<u64, L1LandmarkRecord> = journaled
            .into_iter()
            .filter(|(_, rec)| rec.tree_size <= committed_h)
            .collect();
        let max_covered = landmarks.values().map(|r| r.tree_size).max().unwrap_or(0);
        let hot_pruned_below_height = lm_meta.hot_pruned_below_height.min(max_covered + 1);

        let mut engine = Self {
            db: Some(db),
            header_log,
            checkpoint_bodies: Default::default(),
            landmark_bodies: Default::default(),
            header_journal: Some(header_journal),
            mtc_store,
            mtc_trust: BTreeMap::new(),
            mtc_journal: Some(mtc_journal),
            mtc_journal_ordinals: target_journal_ordinals,
            archive: Some(archive),
            auth_archive: Some(auth_archive),
            landmarks,
            landmark_journal: Some(landmark_journal),
            hot_pruned_below_height,
            head_meta: Some(head_meta),
            head_dirty: false,
            profile,
            commit_anchor,
            poisoned: false,
            next_prep_token: 1,
            prepared_batches: BTreeMap::new(),
            speculative_batches: BTreeMap::new(),
        };
        if replayed_disk_tails {
            engine.persist_mtc_aux_metadata().await?;
        }
        Ok(engine)
    }

    /// Returns `true` if a prior ownership-consuming storage I/O error left one or more pillar
    /// handles unavailable. Callers must close and re-open [`QtnStorageEngine`] to recover.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Authoritative committed block height (Window-A visibility wall for `BlockArchive` readers).
    pub fn committed_height(&self) -> u64 {
        self.commit_anchor.as_ref().map_or(0, |a| a.height)
    }

    fn check_not_poisoned(&self) -> Result<(), String> {
        if self.poisoned {
            Err("STORAGE_ENGINE_POISONED: reopen QtnStorageEngine to recover after I/O failure"
                .into())
        } else {
            Ok(())
        }
    }

    fn try_db_ref(&self) -> Result<&QtnStateDb<E, S>, String> {
        self.check_not_poisoned()?;
        self.db
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: QtnStateDb handle missing".into())
    }

    /// Flush the recoverable mirror when the queue drains or closes.
    pub async fn flush_head(&mut self) -> Result<(), String> {
        if self.head_dirty {
            let meta = self.take_head_meta()?;
            self.head_meta = Some(meta.sync().await.map_err(|e| {
                self.poisoned = true;
                format!("HeadMeta sync failed: {e}")
            })?);
            self.head_dirty = false;
        }
        Ok(())
    }

    fn take_header_journal(&mut self) -> Result<FixedJournal<E, FixedBytes<32>>, String> {
        self.check_not_poisoned()?;
        self.header_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: L1HeaderTiledLog journal handle missing".into())
    }

    async fn append_header_digest(
        &mut self,
        simplex_digest: &[u8; 32],
        sync: bool,
    ) -> Result<u64, String> {
        let expected_pos = self.header_log.tree_size();
        let journal = self.take_header_journal()?;
        let (journal, pos) = match journal.append(&FixedBytes::new(*simplex_digest)).await {
            Ok(res) => res,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("L1HeaderTiledLog journal append failed: {e}"));
            }
        };
        if pos != expected_pos {
            self.poisoned = true;
            return Err(format!(
                "L1HeaderTiledLog physical journal position {pos} != expected {expected_pos}"
            ));
        }
        let journal = if sync {
            match journal.sync().await {
                Ok(j) => j,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("L1HeaderTiledLog journal sync failed: {e}"));
                }
            }
        } else {
            journal
        };
        self.header_journal = Some(journal);
        if let Err(e) = self.header_log.append_header_digest(simplex_digest) {
            self.poisoned = true;
            return Err(e);
        }
        Ok(expected_pos)
    }

    fn take_mtc_journal(&mut self) -> Result<VariableJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.mtc_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: MtcTiledLogStore journal handle missing".into())
    }

    async fn append_mtc_entries_durable(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
    ) -> Result<(), String> {
        self.append_mtc_entries(entries, true).await
    }

    async fn append_mtc_entries(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
        sync: bool,
    ) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        let base_ord = self.mtc_journal_ordinals;
        let log_a_no = self.mtc_store.current_log_number(MtcCaTrack::TrackAPublicWebPki);
        let log_b_no = self.mtc_store.current_log_number(MtcCaTrack::TrackBSovereignAgent);
        let mut frames = Vec::with_capacity(entries.len());
        let mut batch = MtcPendingLogBatch::new();
        for (i, (track, entry)) in entries.iter().enumerate() {
            let log_no = match track {
                MtcCaTrack::TrackAPublicWebPki => log_a_no,
                MtcCaTrack::TrackBSovereignAgent => log_b_no,
            };
            frames.push(encode_mtc_journal_frame(
                base_ord + (i as u64),
                *track,
                log_no,
                entry,
            )?);
            batch.push(*track, entry.clone());
        }
        // Pre-validate the entire dual-track batch BEFORE writing or syncing `mtc_journal` (`S08`):
        self.mtc_store
            .inner()
            .current_log(MtcCaTrack::TrackAPublicWebPki)
            .validate_append_batch(&batch.track_a_entries)?;
        self.mtc_store
            .inner()
            .current_log(MtcCaTrack::TrackBSovereignAgent)
            .validate_append_batch(&batch.track_b_entries)?;

        let mut journal = self.take_mtc_journal()?;
        for (i, frame) in frames.iter().enumerate() {
            match journal.append(frame).await {
                Ok((j, pos)) if pos == base_ord + i as u64 => journal = j,
                Ok(_) => {
                    self.poisoned = true;
                    return Err("MTC physical journal position differs from ordinal".into());
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("MtcTiledLogStore journal append failed: {e}"));
                }
            }
        }
        let journal = if sync {
            match journal.sync().await {
                Ok(j) => j,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("MtcTiledLogStore journal sync failed: {e}"));
                }
            }
        } else {
            journal
        };
        self.mtc_journal = Some(journal);
        if let Err(e) = self
            .mtc_store
            .inner_mut()
            .append_journaled(&batch.track_a_entries, &batch.track_b_entries)
        {
            self.poisoned = true;
            return Err(e);
        }
        self.mtc_journal_ordinals = base_ord + (entries.len() as u64);
        Ok(())
    }

    /// Persist the frontiers and publication history in the same Metadata sync as the anchor.
    async fn persist_mtc_aux_metadata(&mut self) -> Result<(), String> {
        self.check_not_poisoned()?;
        self.mtc_store.inner().checkpoint_journaled_tails()?;
        let compact_anchor = self.mtc_store.inner().to_disk_anchor_bytes()?;
        let ct_root = self.mtc_store.ct_mmb_root();
        let ct_leaves = self.mtc_store.inner().total_active_entries();
        let cur_h = self.committed_height();
        let aux = PersistedEngineMtcAux {
            committed_height: cur_h,
            journal_ordinals: self.mtc_journal_ordinals,
            post_ct_mmb_leaves: ct_leaves,
            post_ct_mmb_root: ByteArray::new(ct_root),
            portable_store_bytes: ByteBuf::from(compact_anchor),
        };
        let aux_bytes = cbor2::to_canonical_vec(&aux)
            .map_err(|e| format!("encode PersistedEngineMtcAux: {e}"))?;
        write_mtc_aux(
            self.head_meta.as_mut().ok_or("missing HeadMeta")?,
            aux_bytes,
        )?;
        let mut meta = self.take_head_meta()?;
        if let Some(ref mut anchor) = self.commit_anchor {
            anchor.ct_mmb_leaves = ct_leaves;
            anchor.ct_mmb_root = ByteArray::new(ct_root);
            let anchor_bytes = cbor2::to_canonical_vec(anchor)
                .map_err(|e| format!("encode updated CommitAnchor: {e}"))?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
        }
        match meta.sync().await {
            Ok(m) => {
                self.head_meta = Some(m);
                self.head_dirty = false;
                Ok(())
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("HeadMeta sync for PersistedEngineMtcAux failed: {e}"))
            }
        }
    }

    /// Mints and durably persists a cosigned `MtcCheckpoint` on `track`'s current active generation (`M08`, `S05`).
    pub async fn mint_mtc_checkpoint_durable<F>(
        &mut self,
        track: MtcCaTrack,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<qtn_core::mtc_plants::tiled_log::MtcCheckpoint, String>
    where
        F: FnMut(
            &qtn_core::mtc_plants::CosignedSubtree,
        ) -> Result<Vec<qtn_core::mtc_plants::MtcCosignature>, String>,
    {
        self.check_not_poisoned()?;
        let cp = self
            .mtc_store
            .current_log_mut(track)
            .mint_checkpoint(timestamp_unix, sign_fn)?;
        self.persist_mtc_aux_metadata().await?;
        Ok(cp)
    }

    /// Local operator trust only. Never accept public keys from a checkpoint RPC.
    pub fn pin_mtc_cosigners(&mut self, ctx: qtn_core::mtc_plants::MtcVerifierContext) {
        self.mtc_trust.insert(ctx.track, ctx);
    }

    /// Installs an externally assembled & verified `MtcCheckpoint` on `(track, cp.log_number)` and
    /// durably persists it in `HeadMeta` (`M08`).
    pub async fn publish_mtc_checkpoint_durable(
        &mut self,
        track: MtcCaTrack,
        cp: qtn_core::mtc_plants::tiled_log::MtcCheckpoint,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let log = self
            .mtc_store
            .log_mut(track, cp.log_number)
            .ok_or_else(|| format!("UNKNOWN_MTC_LOG: {}/{}", track.slug(), cp.log_number))?;
        if cp.ca_id != log.ca_id || cp.tree_size > log.tree_size() {
            return Err("PUBLISHED_CHECKPOINT_EXCEEDS_LOG_TREE_SIZE".into());
        }
        let now = cp.timestamp_unix;
        let trust = self
            .mtc_trust
            .get(&track)
            .ok_or("MTC_COSIGNERS_NOT_PINNED")?;
        log.install_checkpoint(cp, now, trust)?;
        self.persist_mtc_aux_metadata().await
    }

    /// Allocates a new Landmark strictly up to `track`'s latest cosigned checkpoint and durably
    /// persists it (`M06`, `M08`, `S05`).
    pub async fn allocate_mtc_landmark_durable(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
    ) -> Result<Option<qtn_core::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        self.check_not_poisoned()?;
        let rec = self.mtc_store.current_log_mut(track).allocate_landmark(
            now_unix,
            max_cert_lifetime_secs,
            self.mtc_trust
                .get(&track)
                .ok_or("MTC_COSIGNERS_NOT_PINNED")?,
        )?;
        // An identical retry may be repairing an interrupted HeadMeta sync.
        self.persist_mtc_aux_metadata().await?;
        Ok(rec)
    }

    /// Rotates `track` to `current_log_number + 1` and durably persists the generation boundary (`S05`).
    pub async fn rotate_mtc_log_durable(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        self.check_not_poisoned()?;
        let next = self.mtc_store.rotate_to_next_log(track)?;
        self.persist_mtc_aux_metadata().await?;
        Ok(next)
    }

    /// Prunes expired non-current generations (`now_unix > max_not_after_unix`) and durably persists
    /// their retired serial ranges (`S05`, `S06`).
    pub async fn prune_expired_mtc_logs_durable(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        self.check_not_poisoned()?;
        let pruned = self.mtc_store.prune_expired_logs(track, now_unix)?;
        if !pruned.is_empty() {
            self.persist_mtc_aux_metadata().await?;
        }
        Ok(pruned)
    }

    fn try_archive_ref(&self) -> Result<&BlockArchiveBackend<E>, String> {
        self.check_not_poisoned()?;
        self.archive
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: BlockArchive handle missing".into())
    }

    fn try_head_meta_ref(&self) -> Result<&Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.head_meta
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: HeadMeta handle missing".into())
    }

    fn take_db(&mut self) -> Result<QtnStateDb<E, S>, String> {
        self.check_not_poisoned()?;
        self.db
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: QtnStateDb handle missing".into())
    }

    fn take_archive(&mut self) -> Result<BlockArchiveBackend<E>, String> {
        self.check_not_poisoned()?;
        self.archive
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: BlockArchive handle missing".into())
    }

    fn take_head_meta(&mut self) -> Result<Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.head_meta
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: HeadMeta handle missing".into())
    }

    /// Authoritative `QtnStateDb::root()` (`state_root`), returning `Err` if poisoned.
    pub fn try_state_root(&self) -> Result<Sha256Digest, String> {
        Ok(self.try_db_ref()?.root())
    }

    /// Authoritative `QtnStateDb::root()` (`state_root`).
    pub fn state_root(&self) -> Sha256Digest {
        self.try_state_root()
            .unwrap_or_else(|_| Sha256Digest::from([0u8; 32]))
    }

    /// Current unified RFC 9162 `L1HeaderTiledLog::root_hash()` (`MTH(D[0:committed_height])`).
    pub fn block_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        Ok(Sha256Digest::from(self.header_log.root_hash()))
    }

    pub fn try_block_mmb_leaves(&self) -> Result<u64, String> {
        self.check_not_poisoned()?;
        Ok(self.header_log.tree_size())
    }

    pub fn block_mmb_leaves(&self) -> u64 {
        self.try_block_mmb_leaves().unwrap_or(0)
    }

    #[inline]
    pub fn header_tiled_log(&self) -> &L1HeaderTiledLog {
        &self.header_log
    }

    /// Serves a static `C2SP tlog-tiles@v1.0.0` L1 header hash tile (`tile/<L>/...`).
    pub fn serve_l1_header_tile(&self, subpath: &str) -> Result<(bool, Arc<[u8]>), String> {
        self.check_not_poisoned()?;
        self.header_log.serve_c2sp_hash_tile_path(subpath)
    }

    /// Current unified dual-track `MtcTiledLogStore::ct_mmb_root()` (`W4.2`, bit-for-bit identical
    /// across standalone `QuantumTrustChain` and Simplex `QtnStorageEngine`).
    pub fn ct_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        Ok(Sha256Digest::from(self.mtc_store.ct_mmb_root()))
    }

    pub fn try_ct_mmb_leaves(&self) -> Result<u64, String> {
        self.check_not_poisoned()?;
        Ok(self.mtc_store.inner().total_active_entries())
    }

    pub fn ct_mmb_leaves(&self) -> u64 {
        self.try_ct_mmb_leaves().unwrap_or(0)
    }

    #[inline]
    pub fn mtc_tiled_store(&self) -> &MtcTiledLogStore {
        &self.mtc_store
    }

    /// Serves a static `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` resource (`checkpoint`,
    /// `landmarks`, `tile/<L>/...`, `tile/entries/...`).
    pub fn serve_mtc_http_resource(
        &self,
        track: MtcCaTrack,
        log_number: u16,
        subpath: &str,
        now_unix: u64,
    ) -> crate::mtc_tiled_store::TlogReply {
        self.check_not_poisoned()?;
        self.mtc_store
            .serve_http_resource(track, log_number, subpath, now_unix)
    }

    pub fn commit_anchor(&self) -> Option<&CommitAnchor> {
        self.commit_anchor.as_ref()
    }

    /// Check the local genesis before restoring any signing or accounting state.
    pub fn check_genesis(
        &self,
        digest: &[u8; 32],
        anchor: &GenesisStaticAnchor,
    ) -> Result<(), String> {
        let recorded = self.try_head_meta_ref()?.get(&meta_genesis_digest_key());
        match (recorded, self.genesis_static_anchor()?) {
            (None, None) if self.commit_anchor.is_none() => Ok(()),
            (Some(bytes), Some(a)) if bytes.as_slice() == digest && &a == anchor => Ok(()),
            _ => Err("foreign or incomplete validator genesis".into()),
        }
    }

    pub fn genesis_static_anchor(&self) -> Result<Option<GenesisStaticAnchor>, String> {
        match self.try_head_meta_ref()?.get(&meta_genesis_key()) {
            Some(bytes) => cbor2::from_slice(bytes)
                .map(Some)
                .map_err(|e| format!("decode GenesisStaticAnchor: {e}")),
            None => Ok(None),
        }
    }

    /// Flushes QMDB recovery metadata and the recoverable head mirror.
    pub async fn sync(&mut self) -> Result<(), String> {
        let db = self.take_db()?;
        match db.sync().await {
            Ok(db) => {
                self.db = Some(db);
                self.flush_head().await
            }
            Err(e) => {
                self.poisoned = true;
                Err(format!("QtnStateDb sync failed: {e}"))
            }
        }
    }

    /// Seeds height-0 genesis state into `HeadMeta` (`GenesisStaticAnchor` + genesis Simplex
    /// digest + height-0 `CommitAnchor`), `CtMmb` (if genesis carries pre-logged certificates),
    /// and `QtnStateDb` if the database has not yet committed any anchor. Idempotent on
    /// already-initialized stores.
    pub async fn seed_genesis_if_empty(
        &mut self,
        genesis_chain: &QuantumTrustChain,
        genesis_simplex_digest: [u8; 32],
    ) -> Result<CommitAnchor, String> {
        self.check_not_poisoned()?;
        if let Some(existing) = &self.commit_anchor {
            return Ok(existing.clone());
        }

        let static_anchor = genesis_chain.export_genesis_static_anchor();
        let static_bytes = cbor2::to_canonical_vec(&static_anchor)
            .map_err(|e| format!("encode GenesisStaticAnchor: {e}"))?;
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_genesis_key(), static_bytes);
            meta.put(meta_genesis_digest_key(), genesis_simplex_digest.to_vec());
            match meta.sync().await {
                Ok(meta) => self.head_meta = Some(meta),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta genesis sync failed: {e}"));
                }
            }
        }

        let full_delta = genesis_chain.export_full_state_delta();
        self.append_mtc_entries_durable(&full_delta.appended_mtc_entries)
            .await?;

        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();
        let wal_meta = WalCommitMeta {
            height: genesis_chain.height,
            block_mmb_leaves: 0,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: self.mtc_journal_ordinals,
        };
        let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
            .map_err(|e| format!("encode genesis WalCommitMeta: {e}"))?;
        let kv_writes = full_delta.to_kv_writes()?;

        let db = self.take_db()?;
        let mut batch = db.new_batch();
        for (k, opt_v) in kv_writes {
            batch = batch.write(FixedBytes::new(k), opt_v);
        }
        let merkleized = match batch.with_metadata(Some(wal_meta_bytes)).merkleize(&db).await {
            Ok(b) => b,
            Err(e) => {
                self.db = Some(db);
                return Err(format!("QtnStateDb genesis merkleize failed: {e}"));
            }
        };
        let db = match db.apply_batch(merkleized).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("QtnStateDb genesis apply_batch failed: {e}"));
            }
        };
        // Full `sync()` at genesis establishes both the recovery watermark and grafted metadata.
        let db = match db.sync().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("QtnStateDb genesis sync failed: {e}"));
            }
        };
        let state_root_arr: [u8; 32] = db.root().into();
        self.db = Some(db);

        let block_mmb_root_arr: [u8; 32] = self.block_mmb_root()?.into();
        let anchor = CommitAnchor {
            height: genesis_chain.height,
            header_hash: ByteArray::new(genesis_chain.last_block_header_hash),
            simplex_digest: ByteArray::new(genesis_simplex_digest),
            state_root: ByteArray::new(state_root_arr),
            block_mmb_leaves: 0,
            block_mmb_root: ByteArray::new(block_mmb_root_arr),
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let anchor_bytes =
            cbor2::to_canonical_vec(&anchor).map_err(|e| format!("encode CommitAnchor: {e}"))?;
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            match meta.sync().await {
                Ok(meta) => self.head_meta = Some(meta),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta anchor sync failed: {e}"));
                }
            }
        }
        self.commit_anchor = Some(anchor.clone());
        Ok(anchor)
    }

    /// Reconstructs full `QuantumTrustChain` ledger state on cold boot by streaming all active
    /// records from `QtnStateDb::stream_range(..)` + `GenesisStaticAnchor` (`RFC-002 §5.3`).
    pub async fn restore_chain_state(
        &self,
        chain: &mut QuantumTrustChain,
    ) -> Result<Option<CommitAnchor>, String> {
        let db = self.try_db_ref()?;
        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok(None);
        };
        if anchor.height == 0 && db.is_empty() {
            return Ok(None);
        }
        let static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;

        let mut entries: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        {
            let stream = db.stream_range(..);
            pin_mut!(stream);
            while let Some(item) = stream.next().await {
                let (k, v) = item.map_err(|e| format!("QtnStateDb stream_range failed: {e}"))?;
                let key_arr: [u8; 32] = k
                    .as_ref()
                    .try_into()
                    .map_err(|_| "QtnStateDb key is not 32 bytes".to_string())?;
                entries.push((key_arr, v));
            }
        }
        chain.restore_from_state_entries(&static_anchor, *anchor.header_hash, entries)?;
        // QMDB stores commitments. Restore only this round's outstanding ciphertexts
        // from hot auth, checking each against the committed digest before use.
        let heights: std::collections::BTreeSet<_> = chain
            .beacon_buffer
            .values()
            .map(|r| r.committed_height)
            .collect();
        for h in heights {
            let rec = self
                .get_block_record(h)
                .await?
                .ok_or("missing beacon commitment block")?;
            let block: crate::consensus_node::QtnSimplexBlock =
                cbor2::from_slice(&rec.simplex_block).map_err(|e| e.to_string())?;
            let Some(w) = &block.detached_witnesses else {
                // A restart in the middle of cold catch-up continues from the
                // authenticated settlement. Live settlement rejects a missing seed.
                continue;
            };
            for (op, witness) in block.canonical_sys_ops.iter().zip(&w.sysop_witnesses) {
                if let qtn_core::block::CanonicalSysOpEntry::SubmitBeaconSeed {
                    round,
                    account,
                    ..
                } = op
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(*round, *account)) {
                        let qtn_core::block::SysOpWitnessEntry::BeaconSeed { ciphertext } = witness
                        else {
                            return Err("missing system seed witness".into());
                        };
                        seed.restore_witness(ciphertext)?;
                    }
                }
            }
            for (tx, witness) in block.canonical_txs.iter().zip(&w.tx_witnesses) {
                if let qtn_core::block::CanonicalTxPayload::SubmitBeaconSeed {
                    beacon_round, ..
                } = tx.payload
                {
                    if let Some(seed) = chain.beacon_buffer.get_mut(&(beacon_round, tx.sender)) {
                        seed.restore_witness(
                            witness
                                .beacon_seed
                                .as_ref()
                                .ok_or("missing tx seed witness")?,
                        )?;
                    }
                }
            }
            if chain
                .beacon_buffer
                .values()
                .any(|r| r.committed_height == h && r.ciphertext.is_none())
            {
                return Err("incomplete hot beacon witness bundle".into());
            }
        }
        // Share ONLY the lightweight `O(1)` (`~4 KiB`) frontier-only view with `canonical_chain`
        // so `QtnStorageEngine` remains the single disk-backed tile owner (`R2-MT-02`, `RFC-004` §3.1).
        chain.cert_registry.mtc_logs = self.mtc_store.inner().to_frontier_only_clone();
        chain.header_log_frontier = self.header_log.frontier();
        Ok(Some(anchor))
    }

    /// Phase 1 of the speculative consensus pipeline (`RFC-002 §4.1`):
    /// builds a speculative `MerkleizedBatch` on top of either the committed `QtnStateDb` head or
    /// an uncommitted `parent_simplex_digest` fork batch, returning `(prep_token, ExternalBlockCommitments)`
    /// containing the exact `QtnStateDb::root()`, `BlockMmb::root()`, and `CtMmb::root()`.
    pub async fn prepare_speculative_block(
        &mut self,
        parent_simplex_digest: [u8; 32],
        height: u64,
        delta: &StateDelta,
    ) -> Result<(u64, ExternalBlockCommitments), String> {
        self.check_not_poisoned()?;
        let committed_height = self.committed_height();
        let committed_digest = self
            .commit_anchor
            .as_ref()
            .map_or([0u8; 32], |a| *a.simplex_digest);

        let (
            mut qmdb_unmerkleized,
            mut mtc_frontier,
            parent_ct_journal_ordinals,
            parent_header_log_frontier,
            parent_block_mmb_leaves,
            block_mmb_root_arr,
        ) = if height == committed_height + 1 && parent_simplex_digest == committed_digest {
            let f = self.header_log.frontier();
            (
                self.try_db_ref()?.new_batch(),
                self.mtc_store.inner().frontier(),
                self.mtc_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else if let Some(parent) = self.speculative_batches.get(&parent_simplex_digest) {
            if parent.height + 1 != height {
                return Err(format!(
                    "speculative parent height mismatch: parent {} vs child {}",
                    parent.height, height
                ));
            }
            let f = parent.post_header_log_frontier;
            (
                parent.qmdb_batch.new_batch::<Sha256>(),
                parent.post_mtc_frontier,
                parent.post_ct_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else if committed_height == 0 && height == 1 {
            // Genesis-only fallback when height == 1 on an unseeded or freshly opened store.
            let f = self.header_log.frontier();
            (
                self.try_db_ref()?.new_batch(),
                self.mtc_store.inner().frontier(),
                self.mtc_journal_ordinals,
                f,
                f.tree_size,
                f.root_hash(),
            )
        } else {
            return Err(format!(
                "missing speculative or committed parent {} for height #{} (committed #{})",
                hex::encode(parent_simplex_digest),
                height,
                committed_height
            ));
        };

        for (track, entry) in &delta.appended_mtc_entries {
            mtc_frontier.append_entry(*track, entry)?;
        }
        let ct_mmb_leaves = mtc_frontier.total_leaves();
        let ct_mmb_root_arr: [u8; 32] = mtc_frontier.ct_commitment_root();
        let post_ct_journal_ordinals = parent_ct_journal_ordinals
            .checked_add(delta.appended_mtc_entries.len() as u64)
            .ok_or_else(|| "MtcTiledLogStore journal ordinal overflow".to_string())?;

        let next_block_mmb_leaves = parent_block_mmb_leaves
            .checked_add(1)
            .ok_or_else(|| "BlockMmb leaf count overflow".to_string())?;
        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves: next_block_mmb_leaves,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: post_ct_journal_ordinals,
        };
        let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
            .map_err(|e| format!("encode speculative WalCommitMeta: {e}"))?;

        for (k, opt_v) in delta.to_kv_writes()? {
            qmdb_unmerkleized = qmdb_unmerkleized.write(FixedBytes::new(k), opt_v);
        }
        let qmdb_batch = qmdb_unmerkleized
            .with_metadata(Some(wal_meta_bytes))
            .merkleize(self.try_db_ref()?)
            .await
            .map_err(|e| format!("speculative QtnStateDb merkleize failed: {e}"))?;
        let state_root_arr: [u8; 32] = qmdb_batch.root().into();

        let token = self.next_prep_token;
        self.next_prep_token = self.next_prep_token.saturating_add(1);
        if self.prepared_batches.len() >= 128 {
            if let Some(&oldest) = self.prepared_batches.keys().next() {
                self.prepared_batches.remove(&oldest);
            }
        }
        self.prepared_batches.insert(
            token,
            PreparedSpeculativeBatch {
                height,
                parent_simplex_digest,
                qmdb_batch,
                post_mtc_frontier: mtc_frontier,
                post_ct_journal_ordinals,
                parent_header_log_frontier,
            },
        );

        Ok((
            token,
            ExternalBlockCommitments {
                state_root: state_root_arr,
                block_mmb_root: block_mmb_root_arr,
                ct_mmb_root: ct_mmb_root_arr,
            },
        ))
    }

    /// Discards an unsealed speculative batch created by [`Self::prepare_speculative_block`] when
    /// block verification or proposal sealing fails, avoiding bounded-cache churn.
    pub fn discard_prepared_batch(&mut self, prep_token: u64) -> bool {
        self.prepared_batches.remove(&prep_token).is_some()
    }

    /// Phase 2 of the speculative consensus pipeline (`RFC-002 §4.1`):
    /// binds the sealed `(simplex_digest, header_hash)` to `prep_token` so descendant proposals
    /// can chain onto it and `commit_block` can commit it directly without re-hashing.
    pub fn register_speculative_block(
        &mut self,
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let Some(prep) = self.prepared_batches.remove(&prep_token) else {
            return Err(format!("unknown speculative prep_token {prep_token}"));
        };
        let _ = prep.parent_simplex_digest;
        let mut post_header_log_frontier = prep.parent_header_log_frontier;
        post_header_log_frontier.append_leaf_hash(l1_header_leaf_hash(&simplex_digest))?;

        self.speculative_batches.insert(
            simplex_digest,
            RegisteredSpeculativeBatch {
                height: prep.height,
                header_hash,
                qmdb_batch: prep.qmdb_batch,
                post_mtc_frontier: prep.post_mtc_frontier,
                post_ct_journal_ordinals: prep.post_ct_journal_ordinals,
                post_header_log_frontier,
            },
        );
        Ok(())
    }

    /// Executes the 5-step atomic commit across `BlockMmb`, `CtMmb`, `BlockArchive`, `QtnStateDb`
    /// (the authoritative WAL Commit Point), and `HeadMeta`, plus periodic `sync_boundary` pruning
    /// and recovery-watermark `sync()` (`RFC-002 §5.2`).
    ///
    /// Reuses the cached speculative `MerkleizedBatch` when available (zero re-merkleization!).
    pub async fn commit_block(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<StorageCommitSummary, String> {
        // Split transient `(MlDsa65Certificate, DetachedWitnessBundle)` into `PrunableAuthArchive`
        // while keeping `BlockArchive` witness-free and cert-free (`RFC-004` §4.3).
        let (cold_block_bytes, hot_auth_rec) = match cbor2::from_slice::<
            crate::consensus_node::QtnSimplexBlock,
        >(finalized.simplex_block)
        {
            Ok(mut parsed_blk) => {
                let detached_witnesses = parsed_blk.detached_witnesses.take();
                let cold_bytes = cbor2::to_canonical_vec(&parsed_blk)
                    .map_err(|e| format!("encode witness-stripped QtnSimplexBlock: {e}"))?;
                (
                    cold_bytes,
                    StoredHotAuthRecord {
                        simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
                        detached_witnesses,
                    },
                )
            }
            Err(_) => (
                finalized.simplex_block.to_vec(),
                StoredHotAuthRecord {
                    simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
                    detached_witnesses: None,
                },
            ),
        };
        self.commit_pre_split(
            finalized.ledger_block,
            finalized.simplex_digest,
            finalized.certified_digest,
            delta,
            cold_block_bytes,
            hot_auth_rec,
        )
        .await
    }

    /// The live committer owns the block and can detach its witnesses before
    /// the only serialization. The original block header remains available.
    pub(crate) async fn commit_entry(
        &mut self,
        entry: &mut crate::consensus_node::FinalizedSimplexEntry,
        delta: &StateDelta,
    ) -> Result<StorageCommitSummary, String> {
        let witnesses = entry.simplex_block.detached_witnesses.take();
        let cold = cbor2::to_canonical_vec(&entry.simplex_block)
            .map_err(|e| format!("encode cold Simplex block: {e}"))?;
        let hot = StoredHotAuthRecord {
            simplex_finality_cert: std::mem::take(&mut entry.encoded_certificate).into(),
            detached_witnesses: witnesses,
        };
        self.commit_pre_split(
            &entry.ledger_block,
            crate::consensus_node::digest_bytes(&entry.digest),
            crate::consensus_node::digest_bytes(&entry.certified_digest),
            delta,
            cold,
            hot,
        )
        .await
    }

    async fn commit_pre_split(
        &mut self,
        blk: &FinalizedPublicBlock,
        simplex_digest: [u8; 32],
        certified_digest: [u8; 32],
        delta: &StateDelta,
        cold_block_bytes: Vec<u8>,
        hot_auth_rec: StoredHotAuthRecord,
    ) -> Result<StorageCommitSummary, String> {
        self.check_not_poisoned()?;
        let height = blk.height;
        let hdr = blk.header_hash();

        // Idempotent guard if an already-committed block is re-delivered.
        if let Some(anchor) = &self.commit_anchor {
            if height <= anchor.height {
                return Ok(StorageCommitSummary {
                    height: anchor.height,
                    state_root: self.try_state_root()?,
                    block_mmb_root: self.block_mmb_root()?,
                    block_mmb_leaves: self.try_block_mmb_leaves()?,
                    ct_mmb_root: self.ct_mmb_root()?,
                    ct_mmb_leaves: self.try_ct_mmb_leaves()?,
                });
            }
            if height != anchor.height + 1 {
                return Err(format!(
                    "non-contiguous commit_block: store at #{}, got #{}",
                    anchor.height, height
                ));
            }
        } else if height != 1 {
            return Err(format!(
                "commit_block on unseeded store expected height #1, got #{height}"
            ));
        }

        // Pre-validate `StoredBlockRecord` size AND verify any leftover uncommitted Window-A
        // archive entry BEFORE mutating any pillar! Because Commonware's `Archive::put` is a
        // silent no-op when `height` already exists, a conflicting Window-A entry MUST fail
        // loudly here instead of silently persisting the wrong block.
        let expected_block_leaf_idx = self.try_block_mmb_leaves()?;
        let rec = StoredBlockRecord {
            summary: blk.to_summary(format!("simplex-h{height}")),
            simplex_finality_cert: ByteBuf::new(),
            block_mmb_leaf_index: expected_block_leaf_idx,
            simplex_digest: ByteArray::new(simplex_digest),
            simplex_block: ByteBuf::from(cold_block_bytes),
            certified_digest: ByteArray::new(certified_digest),
        };
        rec.validate_encoded_size()?;

        let archive_already_present = match self
            .try_archive_ref()?
            .get_by_index(height)
            .await
            .map_err(|e| format!("BlockArchive Window-A pre-check #{height} failed: {e}"))?
        {
            Some(existing) => {
                let hdr_hex = hex::encode(hdr);
                if *existing.simplex_digest != simplex_digest
                    || existing.summary.header_hash_hex != hdr_hex
                    || existing.simplex_block != rec.simplex_block
                    || existing.certified_digest != rec.certified_digest
                    || existing.block_mmb_leaf_index != expected_block_leaf_idx
                {
                    return Err(format!(
                        "WINDOW_A_ARCHIVE_MISMATCH: BlockArchive already holds a different uncommitted record at height #{height} (existing digest={}, incoming digest={})",
                        hex::encode(*existing.simplex_digest),
                        hex::encode(simplex_digest),
                    ));
                }
                true
            }
            None => false,
        };

        // Window A can leave either archive ahead independently. Check before
        // touching any journal, including an incoming block with no hot data.
        let hot_already_present = if let Some(old) = self
            .try_auth_archive_ref()?
            .get(ArchiveIdentifier::Index(height))
            .await
            .map_err(|e| format!("PrunableAuthArchive Window-A pre-check #{height} failed: {e}"))?
        {
            if old.detached_witnesses != hot_auth_rec.detached_witnesses
                || old.simplex_finality_cert != hot_auth_rec.simplex_finality_cert
            {
                return Err(format!("WINDOW_A_HOT_AUTH_MISMATCH at height #{height}"));
            }
            true
        } else {
            false
        };

        let cached = self
            .speculative_batches
            .remove(&simplex_digest)
            .filter(|c| {
                c.height == height
                    && c.header_hash == hdr
                    && self
                        .db
                        .as_ref()
                        .is_some_and(|db| db.validate_batch(&c.qmdb_batch).is_ok())
            });

        // Pre-verify `blk.ct_mmb_root` unconditionally in release builds BEFORE mutating
        // `BlockMmb` or `MtcTiledLogStore` (`S07`):
        let expected_post_ct_root = if let Some(ref c) = cached {
            c.post_mtc_frontier.ct_commitment_root()
        } else {
            let mut frontier = self.mtc_store.inner().frontier();
            for (track, entry) in &delta.appended_mtc_entries {
                frontier.append_entry(*track, entry)?;
            }
            frontier.ct_commitment_root()
        };
        if expected_post_ct_root != blk.ct_mmb_root {
            return Err(format!(
                "CT_MMB_ROOT_MISMATCH: finalized block #{} carries ct_mmb_root={}, computed frontier={}",
                height,
                hex::encode(blk.ct_mmb_root),
                hex::encode(expected_post_ct_root),
            ));
        }

        // =====================================================================
        // Step 1: Stage the finalized Simplex digest at leaf H - 1.
        // =====================================================================
        self.append_header_digest(&simplex_digest, false).await?;
        if let Some(ref c) = cached {
            if self.header_log.root_hash() != c.post_header_log_frontier.root_hash() {
                self.poisoned = true;
                return Err("HEADER_LOG_SPECULATIVE_FRONTIER_MISMATCH".into());
            }
        }

        // =====================================================================
        // Step 2: Stage the ordered MTC journal frames and update both tiled logs.
        // =====================================================================
        let sealed_counts = |store: &MtcTiledLogStore| {
            [
                MtcCaTrack::TrackAPublicWebPki,
                MtcCaTrack::TrackBSovereignAgent,
            ]
            .map(|track| store.current_log(track).tree_size() / 256)
        };
        let old_seals = sealed_counts(&self.mtc_store);
        self.append_mtc_entries(&delta.appended_mtc_entries, false)
            .await?;
        let actual_post_ct_root = self.mtc_store.ct_mmb_root();
        if actual_post_ct_root != blk.ct_mmb_root {
            self.poisoned = true;
            return Err(format!(
                "CT_MMB_ROOT_POST_APPEND_MISMATCH: store ct_mmb_root={} != block #{} ct_mmb_root={}",
                hex::encode(actual_post_ct_root),
                height,
                hex::encode(blk.ct_mmb_root),
            ));
        }
        if let Some(ref c) = cached {
            if actual_post_ct_root != c.post_mtc_frontier.ct_commitment_root() {
                self.poisoned = true;
                return Err("CT_MMB_ROOT_SPECULATIVE_FRONTIER_MISMATCH".into());
            }
        }

        let block_mmb_leaves = self.try_block_mmb_leaves()?;
        let block_mmb_root = self.block_mmb_root()?;
        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root = self.ct_mmb_root()?;
        let ct_mmb_root_arr: [u8; 32] = ct_mmb_root.into();

        // =====================================================================
        // Step 3: Write cold witness-free `StoredBlockRecord` to `BlockArchive` and hot
        //         `(MlDsa65Certificate, DetachedWitnessBundle)` to `PrunableAuthArchive` & sync.
        // =====================================================================
        if !archive_already_present {
            let arch = self.take_archive()?;
            let arch = match arch
                .put(height, FixedBytes::new(simplex_digest), &rec)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("BlockArchive put #{height} failed: {e}"));
                }
            };
            self.archive = Some(arch);
        }
        let write_hot = !hot_already_present
            && (!hot_auth_rec.simplex_finality_cert.is_empty()
                || hot_auth_rec.detached_witnesses.is_some());
        if write_hot {
            let arch = self.take_auth_archive()?;
            self.auth_archive = Some(
                arch.put(height, FixedBytes::new(simplex_digest), &hot_auth_rec)
                    .await
                    .map_err(|e| {
                        self.poisoned = true;
                        format!("PrunableAuthArchive put #{height} failed: {e}")
                    })?,
            );
        }
        // All four pre-WAL writes must be durable before QMDB can advance.
        // A failed or cancelled barrier leaves the engine unusable until reopen.
        let header = self.take_header_journal()?;
        let mtc = self.take_mtc_journal()?;
        let cold = self.take_archive()?;
        let hot = self.take_auth_archive()?;
        self.poisoned = true;
        let (header, mtc, cold, hot) = futures::try_join!(
            async { header.sync().await.map_err(|e| format!("header sync: {e}")) },
            async {
                if delta.appended_mtc_entries.is_empty() {
                    Ok(mtc)
                } else {
                    mtc.sync().await.map_err(|e| format!("MTC sync: {e}"))
                }
            },
            async {
                if archive_already_present {
                    Ok(cold)
                } else {
                    cold.sync()
                        .await
                        .map_err(|e| format!("BlockArchive sync: {e}"))
                }
            },
            async {
                if write_hot {
                    hot.sync().await.map_err(|e| format!("hot auth sync: {e}"))
                } else {
                    Ok(hot)
                }
            },
        )?;
        self.header_journal = Some(header);
        self.mtc_journal = Some(mtc);
        self.archive = Some(cold);
        self.auth_archive = Some(hot);
        self.poisoned = false;

        // =====================================================================
        // Step 4 (Authoritative WAL Commit Point): Apply `QtnStateDb` batch + `commit().await`.
        // =====================================================================
        let qmdb_batch = match cached {
            Some(c) => c.qmdb_batch,
            None => {
                let wal_meta = WalCommitMeta {
                    height,
                    block_mmb_leaves,
                    ct_mmb_leaves,
                    ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
                    ct_journal_ordinals: self.mtc_journal_ordinals,
                };
                let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
                    .map_err(|e| format!("encode WalCommitMeta: {e}"))?;
                let mut batch = self.try_db_ref()?.new_batch();
                for (k, opt_v) in delta.to_kv_writes()? {
                    batch = batch.write(FixedBytes::new(k), opt_v);
                }
                batch
                    .with_metadata(Some(wal_meta_bytes))
                    .merkleize(self.try_db_ref()?)
                    .await
                    .map_err(|e| format!("QtnStateDb merkleize failed: {e}"))?
            }
        };

        let db = self.take_db()?;
        let db = match db.apply_batch(qmdb_batch).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("QtnStateDb apply_batch #{height} failed: {e}"));
            }
        };
        let mut db = match db.commit().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("QtnStateDb commit #{height} failed: {e}"));
            }
        };
        let state_root = db.root();
        let state_root_arr: [u8; 32] = state_root.into();

        // =====================================================================
        // Step 5: Periodic `sync_boundary` pruning + `db.sync()` recovery-watermark advancement,
        //         then mirror `CommitAnchor` into `HeadMeta`.
        // =====================================================================
        let prune_interval = self.profile.prune_interval_blocks();
        let do_periodic_maintenance = height.is_multiple_of(prune_interval);
        if do_periodic_maintenance {
            let boundary = db.sync_boundary();
            if *boundary > 0 {
                db = match db.prune(boundary).await {
                    Ok(d) => d,
                    Err(e) => {
                        self.poisoned = true;
                        return Err(format!("QtnStateDb prune({boundary:?}) failed: {e}"));
                    }
                };
            }
            // Advance `variable::Journal` recovery watermark and persist grafted bitmap metadata
            // so cold restarts never replay an unbounded commit tail.
            db = match db.sync().await {
                Ok(d) => d,
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("QtnStateDb periodic sync #{height} failed: {e}"));
                }
            };
        }
        self.db = Some(db);

        if do_periodic_maintenance {
            if let ArchiveMode::ValidatorPrunable { retention_blocks } = self.profile.archive_mode()
            {
                if height > retention_blocks {
                    let arch = self.take_archive()?;
                    match arch.prune_if_supported(height - retention_blocks).await {
                        Ok(a) => self.archive = Some(a),
                        Err(e) => {
                            self.poisoned = true;
                            return Err(format!("BlockArchive prune failed: {e}"));
                        }
                    }
                }
            }
            if height > AUTH_HOT_RETENTION_BLOCKS && self.max_landmark_covered_height() > 0 {
                let target_cutoff = height - AUTH_HOT_RETENTION_BLOCKS;
                let _ = self.prune_hot_auth_up_to_nosync(target_cutoff).await?;
            }
        }

        // Evict stale speculative sibling batches at or below `height`.
        self.speculative_batches.retain(|_, b| b.height > height);
        self.prepared_batches.retain(|_, b| b.height > height);

        let block_mmb_root_arr: [u8; 32] = block_mmb_root.into();
        let anchor = CommitAnchor {
            height,
            header_hash: ByteArray::new(hdr),
            simplex_digest: ByteArray::new(simplex_digest),
            state_root: ByteArray::new(state_root_arr),
            block_mmb_leaves,
            block_mmb_root: ByteArray::new(block_mmb_root_arr),
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let anchor_bytes =
            cbor2::to_canonical_vec(&anchor).map_err(|e| format!("encode CommitAnchor: {e}"))?;
        {
            let mut meta = self.take_head_meta()?;
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            self.head_meta = Some(meta);
            self.head_dirty = true;
            if height.is_multiple_of(16) {
                self.flush_head().await?;
            }
        }
        self.commit_anchor = Some(anchor);
        self.checkpoint_bodies = Default::default();
        if self.mtc_store.inner().is_disk_backed() && old_seals != sealed_counts(&self.mtc_store) {
            self.persist_mtc_aux_metadata().await?;
        }
        if height.is_multiple_of(256) {
            let _ = self.header_log.save_sealed_frontier();
        }

        Ok(StorageCommitSummary {
            height,
            state_root,
            block_mmb_root,
            block_mmb_leaves,
            ct_mmb_root,
            ct_mmb_leaves,
        })
    }

    // =========================================================================
    // Single-Hop BlockArchive & Direct Typed QtnStateDb Queries + Proofs
    // =========================================================================

    fn try_auth_archive_ref(
        &self,
    ) -> Result<&PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>, String> {
        self.check_not_poisoned()?;
        self.auth_archive
            .as_ref()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: PrunableAuthArchive handle missing".into())
    }

    fn take_auth_archive(
        &mut self,
    ) -> Result<PrunableArchive<EightCap, E, FixedBytes<32>, StoredHotAuthRecord>, String> {
        self.check_not_poisoned()?;
        self.auth_archive
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: PrunableAuthArchive handle missing".into())
    }

    async fn rehydrate_hot_auth_if_available(
        &self,
        mut rec: StoredBlockRecord,
    ) -> Result<StoredBlockRecord, String> {
        let height = rec.summary.height;
        if height == 0 || height < self.hot_pruned_below_height {
            return Ok(rec);
        }
        if let Some(hot) = self
            .try_auth_archive_ref()?
            .get(ArchiveIdentifier::Index(height))
            .await
            .map_err(|e| format!("PrunableAuthArchive get(#{height}) failed: {e}"))?
        {
            if rec.simplex_finality_cert.is_empty() {
                rec.simplex_finality_cert = hot.simplex_finality_cert;
            }
            if let Some(wit) = hot.detached_witnesses {
                if let Ok(mut blk) = cbor2::from_slice::<crate::consensus_node::QtnSimplexBlock>(
                    &rec.simplex_block,
                ) {
                    if blk.detached_witnesses.is_none() {
                        blk.detached_witnesses = Some(wit);
                        if let Ok(full_bytes) = cbor2::to_canonical_vec(&blk) {
                            rec.simplex_block = ByteBuf::from(full_bytes);
                        }
                    }
                }
            }
        }
        Ok(rec)
    }

    /// Reads the raw cold witness-stripped `StoredBlockRecord` from `BlockArchive` without
    /// querying `PrunableAuthArchive` (used by tests & cold-storage inspection).
    pub async fn get_cold_block_record(
        &self,
        height: u64,
    ) -> Result<Option<StoredBlockRecord>, String> {
        let committed = self.committed_height();
        if height == 0 || height > committed {
            return Ok(None);
        }
        self.try_archive_ref()?
            .get_by_index(height)
            .await
            .map_err(|e| format!("BlockArchive get(#{height}) failed: {e}"))
    }

    /// Single-hop historical block lookup by height (`Identifier::Index(height)`), gated behind
    /// the `committed_height` Window-A visibility wall and transparently re-attaching hot
    /// `(MlDsa65Certificate, DetachedWitnessBundle)` when `height >= hot_pruned_below_height`.
    pub async fn get_block_record(&self, height: u64) -> Result<Option<StoredBlockRecord>, String> {
        let Some(rec) = self.get_cold_block_record(height).await? else {
            return Ok(None);
        };
        Ok(Some(self.rehydrate_hot_auth_if_available(rec).await?))
    }

    /// Single-hop historical block lookup by Simplex digest (`Identifier::Key(&FixedBytes<32>)`),
    /// gated behind the `committed_height` Window-A visibility wall.
    pub async fn get_block_record_by_simplex_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<StoredBlockRecord>, String> {
        let committed = self.committed_height();
        if committed == 0 {
            return Ok(None);
        }
        let rec = self
            .try_archive_ref()?
            .get_by_key(&FixedBytes::new(*digest))
            .await
            .map_err(|e| format!("BlockArchive get(key) failed: {e}"))?;
        let Some(rec) = rec.filter(|r| r.summary.height > 0 && r.summary.height <= committed) else {
            return Ok(None);
        };
        Ok(Some(self.rehydrate_hot_auth_if_available(rec).await?))
    }

    /// Borrows the unified RFC 9162 `L1HeaderTiledLog` (`RFC-004` §3.1).
    pub fn header_log(&self) -> &L1HeaderTiledLog {
        &self.header_log
    }

    /// Highest block height covered by any durably persisted `L1LandmarkRecord` (`0` if none).
    pub fn max_landmark_covered_height(&self) -> u64 {
        self.landmarks.values().map(|r| r.tree_size).max().unwrap_or(0)
    }

    /// Lowest block height whose per-block `MlDsa65Certificate` and `DetachedWitnessBundle` remain
    /// in `PrunableAuthArchive` (`0` if nothing has been pruned yet).
    pub fn hot_pruned_below_height(&self) -> u64 {
        self.hot_pruned_below_height
    }

    /// Returns all permanently retained `L1LandmarkRecord`s in ascending `landmark_id` order.
    pub fn landmarks_list(&self) -> Vec<L1LandmarkRecord> {
        self.landmarks.values().cloned().collect()
    }

    pub(crate) fn latest_landmark(&self) -> Option<&L1LandmarkRecord> {
        self.landmarks.values().next_back()
    }

    /// Looks up a permanently retained `L1LandmarkRecord` by `landmark_id`.
    pub fn landmark_by_id(&self, landmark_id: u64) -> Option<&L1LandmarkRecord> {
        self.landmarks.get(&landmark_id)
    }

    /// Returns the earliest permanently retained `L1LandmarkRecord` covering `height`
    /// (`record.tree_size >= height`), enabling zero-deadlock `LandmarkAnchored` catch-up (`RFC-004` §4.3).
    pub fn covering_landmark_for_height(&self, height: u64) -> Option<&L1LandmarkRecord> {
        self.landmarks.values().find(|r| r.tree_size >= height)
    }

    fn write_landmark_meta_to_head(&mut self) -> Result<(), String> {
        let meta_obj = PersistedLandmarkStoreMeta {
            latest_landmark_id: 0,
            hot_pruned_below_height: self.hot_pruned_below_height,
        };
        let bytes = cbor2::to_canonical_vec(&meta_obj)
            .map_err(|e| format!("encode PersistedLandmarkStoreMeta: {e}"))?;
        if let Some(ref mut hm) = self.head_meta {
            hm.put(meta_landmark_index_key(), bytes);
        }
        Ok(())
    }

    fn take_landmark_journal(&mut self) -> Result<VariableJournal<E, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.landmark_journal
            .take()
            .ok_or_else(|| "STORAGE_ENGINE_POISONED: LandmarkAnchorStore journal handle missing".into())
    }

    /// Durably appends an [`L1LandmarkRecord`] to the permanent `LandmarkAnchorStore` journal.
    pub async fn persist_l1_landmark(&mut self, record: L1LandmarkRecord) -> Result<(), String> {
        self.check_not_poisoned()?;
        let committed = self.committed_height();
        if record.landmark_id == 0 || record.tree_size == 0 || record.tree_size > committed {
            return Err("L1_LANDMARK_OUT_OF_COMMITTED_RANGE".into());
        }
        record.verify_frontier_step()?;
        let expected_post_root = self.header_log.historical_root(record.tree_size)?;
        if expected_post_root != *record.post_header_log_root {
            return Err("L1_LANDMARK_POST_ROOT_DISAGREES_WITH_HEADER_LOG".into());
        }
        let rec_bytes = cbor2::to_canonical_vec(&record)
            .map_err(|e| format!("encode L1LandmarkRecord: {e}"))?;
        if rec_bytes.len() > MAX_MTC_AUX_BYTES {
            return Err("L1_LANDMARK_RECORD_TOO_LARGE".into());
        }

        let journal = self.take_landmark_journal()?;
        let journal = match journal.append(&rec_bytes).await {
            Ok((journal, _)) => journal,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("LandmarkAnchorStore journal append failed: {e}"));
            }
        };
        match journal.sync().await {
            Ok(synced) => self.landmark_journal = Some(synced),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("LandmarkAnchorStore journal sync failed: {e}"));
            }
        }
        self.landmarks.insert(record.landmark_id, record);
        self.checkpoint_bodies = Default::default();
        self.landmark_bodies = Default::default();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn landmark_journal_len(&self) -> u64 {
        self.landmark_journal
            .as_ref()
            .map_or(0, |j| j.bounds().end.saturating_sub(j.bounds().start))
    }

    /// Upgrades an existing `L1LandmarkRecord`'s authentication proof from `QuorumCert` to a
    /// 58-query Proven Johnson-Bound `FinalityAggregateAir` `Stark` proof (`RFC-004` §4.1).
    ///
    /// Strictly idempotent (write-once per `landmark_id`): once a record already carries a valid
    /// `Stark` proof, duplicate upgrades return `Ok(false)` in `O(1)` without re-verifying the
    /// STARK or appending duplicate frames to `landmark_journal`.
    pub async fn upgrade_l1_landmark_stark(
        &mut self,
        landmark_id: u64,
        statement: qtn_zk::FinalityCheckpointStatement,
        stark_proof: Vec<u8>,
        validator_pks: &[[u8; qtn_core::ring::PK_BYTES]],
        pinned_root: &[u8; 32],
    ) -> Result<bool, String> {
        self.check_not_poisoned()?;
        let Some(mut existing) = self.landmarks.get(&landmark_id).cloned() else {
            return Ok(false);
        };
        if matches!(existing.auth, L1LandmarkAuthProof::Stark { .. }) {
            return Ok(false);
        }
        existing.auth = L1LandmarkAuthProof::Stark {
            statement,
            stark_proof: ByteBuf::from(stark_proof),
        };
        qtn_core::light_client::verify_l1_landmark_record(
            &existing,
            Some(validator_pks),
            Some(pinned_root),
        )?;
        self.persist_l1_landmark(existing).await?;
        Ok(true)
    }

    async fn prune_hot_auth_up_to_nosync(&mut self, requested_min_height: u64) -> Result<u64, String> {
        let max_covered = self.max_landmark_covered_height();
        if max_covered == 0 {
            return Ok(self.hot_pruned_below_height);
        }
        // Never prune per-block `MlDsa65Certificate`s above `max_covered`: every pruned block MUST
        // be covered by at least one permanent `L1LandmarkRecord` so catch-up never deadlocks!
        let safe_cutoff = requested_min_height.min(max_covered + 1);
        if safe_cutoff <= self.hot_pruned_below_height {
            return Ok(self.hot_pruned_below_height);
        }
        // Keep a round on one side of the hot/cold boundary. A hot settlement
        // must be able to check all seed ciphertexts, including after restart.
        let mut safe_cutoff = safe_cutoff;
        let global = self.get_global_economics().await?;
        let mut h = safe_cutoff.saturating_sub(1);
        while h >= self.hot_pruned_below_height.max(1) {
            let Some(rec) = self.get_cold_block_record(h).await? else {
                break;
            };
            let Ok(block) =
                cbor2::from_slice::<crate::consensus_node::QtnSimplexBlock>(&rec.simplex_block)
            else {
                break;
            };
            if block.settled_strong_beacon.is_some() {
                break;
            }
            let round = block.latest_strong_beacon_round;
            if global.as_ref().is_some_and(|g| {
                g.latest_strong_beacon_round == round
                    && (g.active_beacon_round_start_height >= h
                        || (g.beacon_window_blocks == 0 && g.beacon_window_slots == 0))
            }) {
                // Empty windows slide forward while L2 is offline. Avoid pinning
                // unrelated witnesses back to the last settlement in that case.
                break;
            }
            if round != 0 {
                let key = qtn_core::state_delta::beacon_round_state_key(round);
                if let Some(raw) = self.get_raw_state(&key).await? {
                    if let DecodedStateEntry::BeaconEntry(
                        qtn_core::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon },
                    ) = decode_state_db_entry(&key, &raw)?
                    {
                        safe_cutoff = strong_beacon
                            .resolved_height
                            .saturating_add(1)
                            .min(safe_cutoff);
                        break;
                    }
                }
            }
            if block.canonical_sys_ops.iter().any(|op| {
                matches!(
                    op,
                    qtn_core::block::CanonicalSysOpEntry::SubmitBeaconSeed { .. }
                )
            }) || block.canonical_txs.iter().any(|tx| {
                matches!(
                    tx.payload,
                    qtn_core::block::CanonicalTxPayload::SubmitBeaconSeed { .. }
                )
            }) {
                safe_cutoff = h;
            }
            h -= 1;
        }
        if safe_cutoff <= self.hot_pruned_below_height {
            return Ok(self.hot_pruned_below_height);
        }
        let auth_arch = self.take_auth_archive()?;
        match auth_arch.prune(safe_cutoff).await {
            Ok(a) => self.auth_archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("PrunableAuthArchive prune({safe_cutoff}) failed: {e}"));
            }
        }
        self.hot_pruned_below_height = safe_cutoff;
        self.checkpoint_bodies = Default::default();
        self.write_landmark_meta_to_head()?;
        Ok(safe_cutoff)
    }

    /// Physically prunes per-block `MlDsa65Certificate`s and `DetachedWitnessBundle`s below
    /// `min(requested_min_height, max_landmark_covered_height + 1)` from `PrunableAuthArchive` and
    /// durably syncs the updated pruning watermark into `HeadMeta` (`RFC-004` §4.3).
    pub async fn prune_hot_auth_up_to(&mut self, requested_min_height: u64) -> Result<u64, String> {
        self.check_not_poisoned()?;
        let prev = self.hot_pruned_below_height;
        let cutoff = self.prune_hot_auth_up_to_nosync(requested_min_height).await?;
        if cutoff > prev {
            let hm = self.take_head_meta()?;
            match hm.sync().await {
                Ok(synced) => self.head_meta = Some(synced),
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("HeadMeta sync after hot_auth prune failed: {e}"));
                }
            }
        }
        Ok(cutoff)
    }

    /// Serves `/chain/tlog/{checkpoint,landmarks,tile/*}` directly from `L1HeaderTiledLog` and
    /// `LandmarkAnchorStore` (`RFC-004` §4.2).
    pub fn serve_l1_header_tlog(
        &self,
        subpath: &str,
        want_cbor: bool,
    ) -> crate::mtc_tiled_store::TlogReply {
        self.check_not_poisoned()?;
        let clean = subpath.split('?').next().unwrap_or(subpath);
        // Keep one current page per encoding. Cursor pages are never retained.
        let cell = match clean {
            "checkpoint" => Some(&self.checkpoint_bodies[want_cbor as usize]),
            "landmarks" if !subpath.contains("after=") => {
                Some(&self.landmark_bodies[want_cbor as usize])
            }
            _ => None,
        };
        if let Some(bytes) = cell.and_then(|c| c.get()) {
            return Ok((
                if want_cbor {
                    "application/cbor"
                } else {
                    "application/json"
                },
                false,
                bytes.clone(),
            ));
        }
        let (ct, immutable, bytes): (&'static str, bool, Arc<[u8]>) = match clean {
            "checkpoint" => {
                let sz = self.header_log.tree_size();
                let root = self.header_log.root_hash();
                let latest_lm = self.landmarks.keys().next_back().copied().unwrap_or(0);
                if want_cbor {
                    let bytes = cbor2::to_canonical_vec(&(sz, ByteArray::new(root), latest_lm))
                        .map_err(|e| e.to_string())?;
                    Ok(("application/cbor", false, bytes.into()))
                } else {
                    let body = serde_json::to_vec(&serde_json::json!({
                        "tree_size": sz,
                        "root_hash_hex": hex::encode(root),
                        "latest_landmark_id": latest_lm,
                        "hot_pruned_below_height": self.hot_pruned_below_height,
                    }))
                    .unwrap_or_default();
                    Ok(("application/json", false, body.into()))
                }
            }
            "landmarks" => {
                // A 64-validator quorum certificate alone takes ~142 KB. Page
                // records before serialization to stay below the proxy's 16 MiB limit.
                let after = subpath.split_once('?').and_then(|(_, query)| {
                    query.split('&').find_map(|kv| kv.strip_prefix("after="))
                });
                let mut list: Vec<_> = if let Some(raw) = after {
                    let id = raw.parse::<u64>().map_err(|_| "INVALID_LANDMARK_CURSOR")?;
                    self.landmarks
                        .range((std::ops::Bound::Excluded(id), std::ops::Bound::Unbounded))
                        .take(8)
                        .map(|(_, record)| record)
                        .collect()
                } else {
                    self.landmarks.values().rev().take(8).collect()
                };
                if after.is_none() {
                    list.reverse();
                }
                if want_cbor {
                    let bytes = cbor2::to_canonical_vec(&list).map_err(|e| e.to_string())?;
                    Ok(("application/cbor", false, bytes.into()))
                } else {
                    let items: Vec<serde_json::Value> = list
                        .iter()
                        .map(|r| {
                            let auth_kind = match &r.auth {
                                L1LandmarkAuthProof::Stark { .. } => "simplex-stark",
                                L1LandmarkAuthProof::QuorumCert { .. } => "simplex-mldsa65",
                            };
                            serde_json::json!({
                                "landmark_id": r.landmark_id,
                                "epoch": r.epoch,
                                "epoch_landmark_idx": r.epoch_landmark_idx,
                                "tree_size": r.tree_size,
                                "post_header_log_root_hex": hex::encode(*r.post_header_log_root),
                                "auth_kind": auth_kind,
                                "landmark_cbor_hex": cbor2::to_canonical_vec(r).map(hex::encode).unwrap_or_default(),
                            })
                        })
                        .collect();
                    let body = serde_json::to_vec(&serde_json::json!({
                        "count": items.len(),
                        "landmarks": items,
                    }))
                    .unwrap_or_default();
                    Ok(("application/json", false, body.into()))
                }
            }
            p if p.starts_with("tile/") => {
                let (is_immutable, bytes) = self.header_log.serve_c2sp_hash_tile_path(p)?;
                Ok(("application/octet-stream", is_immutable, bytes))
            }
            other => Err(format!("UNKNOWN_C2SP_RESOURCE: {other}")),
        }?;
        if let Some(cell) = cell {
            let _ = cell.set(bytes.clone());
        }
        Ok((ct, immutable, bytes))
    }

    /// Returns `(current_end, next_start)` gap around `from_height` clamped to `committed_height`
    /// for `CH_BACKFILL` sync.
    pub fn next_archive_gap(&self, from_height: u64) -> (Option<u64>, Option<u64>) {
        let committed = self.committed_height();
        if committed == 0 || from_height > committed {
            return (None, None);
        }
        let Ok(arch) = self.try_archive_ref() else {
            return (None, None);
        };
        let (cur_end, next_start) = arch.next_gap(from_height);
        (
            cur_end.map(|e| e.min(committed)),
            next_start.filter(|&s| s <= committed),
        )
    }

    /// Returns up to `max_items` missing block heights starting at `from_height`, clamped to
    /// `committed_height`.
    pub fn missing_archive_heights(&self, from_height: u64, max_items: usize) -> Vec<u64> {
        let committed = self.committed_height();
        if committed == 0 || from_height > committed || max_items == 0 {
            return Vec::new();
        }
        let Ok(arch) = self.try_archive_ref() else {
            return Vec::new();
        };
        arch.missing_items(from_height, max_items)
            .into_iter()
            .filter(|&h| h <= committed)
            .collect()
    }

    pub async fn get_raw_state(&self, state_key: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.try_db_ref()?
            .get(&FixedBytes::new(*state_key))
            .await
            .map_err(|e| format!("QtnStateDb get failed: {e}"))
    }

    pub async fn get_global_economics(&self) -> Result<Option<GlobalEconomicsState>, String> {
        let key = global_state_key();
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::Global(g) => Ok(Some(g)),
                _ => Err("unexpected non-GLOBAL entry under global_state_key".into()),
            },
            None => Ok(None),
        }
    }

    pub async fn get_account(&self, id: AccountId) -> Result<Option<PasskeyAccountState>, String> {
        let key = acct_state_key(&id);
        match self.get_raw_state(&key).await? {
            Some(raw) => Ok(Some(decode_acct_value(&id, &raw)?)),
            None => Ok(None),
        }
    }

    pub async fn get_cert_state(
        &self,
        smt_key: &[u8; 32],
    ) -> Result<Option<PersistedCertState>, String> {
        let key = cert_state_key(smt_key);
        match self.get_raw_state(&key).await? {
            Some(raw) => Ok(Some(decode_cert_value(smt_key, &raw)?)),
            None => Ok(None),
        }
    }

    pub async fn get_identity(&self, uri: &str) -> Result<Option<IdentityRegistration>, String> {
        let key = ident_state_key(uri);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::Identity { registration, .. } => Ok(Some(registration)),
                _ => Err("unexpected non-IDENT entry".into()),
            },
            None => Ok(None),
        }
    }

    pub async fn get_l2_signer(
        &self,
        id: AccountId,
    ) -> Result<Option<L2SignerRegistration>, String> {
        let key = signer_state_key(&id);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::L2Signer(reg) => Ok(Some(reg)),
                _ => Err("unexpected non-SIGNER entry".into()),
            },
            None => Ok(None),
        }
    }

    /// Serve all authorization proofs while this actor owns one committed
    /// Current view. A later commit cannot splice different roots together.
    pub async fn threshold_proofs(
        &self,
        slot: ThresholdKeySlot,
        id: u64,
        history: Option<[u8; 32]>,
    ) -> Result<(u64, BTreeMap<[u8; 32], QtnVerifiableStateProof>), String> {
        let anchor = self.commit_anchor.as_ref().ok_or("missing proof anchor")?;
        let state = self
            .get_committee_epoch(slot)
            .await?
            .ok_or("missing slot")?;
        let mut keys = vec![global_state_key(), comm_state_key(slot)];
        let mut accounts: std::collections::BTreeSet<_> = state.members.values().copied().collect();
        if let Some(r) = state.pending_reshare {
            accounts.extend(r.target_members.values().copied());
        }
        if accounts.len() > 32 {
            return Err("invalid proof roster".into());
        }
        for a in accounts {
            keys.push(signer_state_key(&a));
            keys.push(acct_state_key(&a));
        }
        if let Some(record) = history {
            use qtn_core::{state_delta::history_state_key, threshold_history::EvidenceRecord};
            let k = history_state_key(&record);
            let raw = self.get_raw_state(&k).await?.ok_or("unknown batch")?;
            let DecodedStateEntry::ThresholdHistory(r) = decode_state_db_entry(&k, &raw)? else {
                return Err("not history".into());
            };
            let EvidenceRecord::Batch {
                signing, roster, ..
            } = r.body
            else {
                return Err("not a batch".into());
            };
            if id != 0 || signing.batch.attempt.order.key_slot != slot {
                return Err("wrong historical slot".into());
            }
            keys.extend([k, history_state_key(&roster)]);
        }
        if id != 0 {
            let key = qtn_core::state_delta::syscall_state_key(id);
            let raw = self.get_raw_state(&key).await?.ok_or("order not pending")?;
            let DecodedStateEntry::PendingSyscall(call) = decode_state_db_entry(&key, &raw)? else {
                return Err("wrong order".into());
            };
            let e = call.execution().ok_or("missing execution")?;
            if e.context.key_slot != slot {
                return Err("wrong slot".into());
            }
            keys.push(key);
            if let Some(spec) = &e.spec {
                let k = qtn_core::mtc_plants::cert_smt_key(
                    &spec.issuer_ski,
                    &spec.registration.serial_bytes,
                );
                keys.push(cert_state_key(&k));
                keys.extend(spec.uri_sans.iter().map(|s| ident_state_key(s)));
            }
        }
        let mut proofs = BTreeMap::new();
        for k in keys {
            let (root, p) = self.prove_state_key(&k).await?;
            if <[u8; 32]>::from(root) != *anchor.state_root {
                return Err("inconsistent proof anchor".into());
            }
            proofs.insert(k, p);
        }
        Ok((anchor.height, proofs))
    }

    pub async fn get_committee_epoch(
        &self,
        slot: ThresholdKeySlot,
    ) -> Result<Option<CommitteeEpochState>, String> {
        let key = comm_state_key(slot);
        match self.get_raw_state(&key).await? {
            Some(raw) => match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::CommitteeEpoch(st) => Ok(Some(st)),
                _ => Err("unexpected non-COMM entry".into()),
            },
            None => Ok(None),
        }
    }

    /// Generates an authenticated `KeyValueProof` (if `state_key` is active) or `ExclusionProof`
    /// (if `state_key` is absent/deleted/never-issued) against `QtnStateDb::root()` (`RFC-002 §8`).
    pub async fn prove_state_key(
        &self,
        state_key: &[u8; 32],
    ) -> Result<(Sha256Digest, QtnVerifiableStateProof), String> {
        let db = self.try_db_ref()?;
        let key_fb = FixedBytes::new(*state_key);
        let root = db.root();
        if let Some(_existing) = db
            .get(&key_fb)
            .await
            .map_err(|e| format!("QtnStateDb get before proof failed: {e}"))?
        {
            let (proof, value) = db
                .key_value_proof(&key_fb)
                .await
                .map_err(|e| format!("QtnStateDb key_value_proof failed: {e}"))?;
            Ok((
                root,
                QtnVerifiableStateProof::Inclusion {
                    encoded_value: ByteBuf::from(value),
                    proof_bytes: ByteBuf::from(proof.encode().to_vec()),
                },
            ))
        } else {
            let proof = db
                .exclusion_proof(&key_fb)
                .await
                .map_err(|e| format!("QtnStateDb exclusion_proof failed: {e}"))?;
            Ok((
                root,
                QtnVerifiableStateProof::Exclusion {
                    proof_bytes: ByteBuf::from(proof.encode().to_vec()),
                },
            ))
        }
    }

    /// Generates an atomically anchored `QtnStateDb` proof paired with the exact committed
    /// [`CommitAnchor`] and finalized [`StoredBlockRecord`] (carrying the 43-of-64 validator
    /// `MlDsa65Certificate`) at `anchor.height`.
    pub async fn prove_state_key_anchored(
        &self,
        state_key: &[u8; 32],
    ) -> Result<AnchoredStateProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let (root, proof) = self.prove_state_key(state_key).await?;
        if <[u8; 32]>::from(root) != *anchor.state_root {
            return Err("state_root diverged from CommitAnchor".into());
        }
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        Ok(AnchoredStateProof {
            anchor,
            block_record,
            state_key: *state_key,
            proof,
        })
    }

    /// Generates an `O(log N)` RFC 9162 `L1HeaderTiledLog` inclusion proof for finalized block leaf `leaf_idx` (`height - 1`).
    pub async fn prove_block_inclusion(&self, leaf_idx: u64) -> Result<QtnMmbProof, String> {
        self.check_not_poisoned()?;
        let tree_size = self.header_log.tree_size();
        let proof_bytes = self
            .header_log
            .build_inclusion_proof_at_size(tree_size, leaf_idx)?;
        Ok(L1HeaderInclusionProof {
            tree_size,
            leaf_idx,
            proof_bytes: ByteBuf::from(proof_bytes),
        })
    }

    /// Generates an `O(log N)` RFC 9162 `L1HeaderTiledLog` inclusion proof against historical
    /// snapshot `snapshot_size` (`leaf_idx < snapshot_size <= committed_height`), e.g. for
    /// [`qtn_core::block::SimplexAncestryProof`] (`snapshot_size = certified_height - 1`).
    pub fn prove_header_inclusion_at_size(
        &self,
        snapshot_size: u64,
        leaf_idx: u64,
    ) -> Result<Vec<u8>, String> {
        self.check_not_poisoned()?;
        self.header_log
            .build_inclusion_proof_at_size(snapshot_size, leaf_idx)
    }

    /// Generates an atomically anchored RFC 9162 `L1HeaderTiledLog` inclusion proof paired with
    /// `anchor` and `block_record`.
    pub async fn prove_block_inclusion_anchored(
        &self,
        leaf_idx: u64,
    ) -> Result<AnchoredMmbProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        let header_leaves = anchor.block_mmb_leaves.saturating_sub(1);
        if header_leaves > 0 && leaf_idx < header_leaves {
            if let Some(ref rec) = block_record {
                let hdr_root_bytes: [u8; 32] = hex::decode(&rec.summary.block_mmb_root_hex)
                    .map_err(|e| format!("decode archived block_mmb_root_hex: {e}"))?
                    .try_into()
                    .map_err(|_| "archived block_mmb_root_hex is not 32 bytes".to_string())?;
                let proof_bytes = self
                    .header_log
                    .build_inclusion_proof_at_size(header_leaves, leaf_idx)?;
                return Ok(AnchoredMmbProof {
                    anchor,
                    block_record,
                    leaf_idx,
                    inactive_peaks: 0,
                    root: Sha256Digest::from(hdr_root_bytes),
                    anchored_to_header_root: true,
                    proof_bytes,
                });
            }
        }
        let proof = self.prove_block_inclusion(leaf_idx).await?;
        let root = self.block_mmb_root()?;
        Ok(AnchoredMmbProof {
            anchor,
            block_record,
            leaf_idx,
            inactive_peaks: 0,
            root,
            anchored_to_header_root: false,
            proof_bytes: proof.proof_bytes.into_vec(),
        })
    }

    /// Generates an atomically anchored IETF PLANTS (`draft-09` §4.4 / RFC 9162) subtree inclusion
    /// proof for `(track, leaf_idx)` against `anchor.ct_mmb_root`.
    pub async fn prove_mtc_inclusion_anchored(
        &self,
        track: MtcCaTrack,
        leaf_idx: u64,
    ) -> Result<AnchoredMtcInclusionProof, String> {
        self.check_not_poisoned()?;
        let anchor = self
            .commit_anchor
            .clone()
            .ok_or_else(|| "store has no committed anchor yet".to_string())?;
        if self.mtc_store.ct_mmb_root() != *anchor.ct_mmb_root {
            return Err("ct_mmb_root diverged from CommitAnchor".into());
        }
        let log = self.mtc_store.current_log(track);
        let tree_size = log.tree_size();
        if leaf_idx >= tree_size {
            return Err(format!(
                "MTC leaf_idx {leaf_idx} >= {} tree_size {tree_size}",
                track.slug()
            ));
        }
        let entry = log.get_entry(leaf_idx)?;
        let encoded_entry = entry.encode()?;
        let inclusion_proof = log.build_inclusion_proof(0, tree_size, leaf_idx)?;
        let sibling_track = match track {
            MtcCaTrack::TrackAPublicWebPki => MtcCaTrack::TrackBSovereignAgent,
            MtcCaTrack::TrackBSovereignAgent => MtcCaTrack::TrackAPublicWebPki,
        };
        let sib_log = self.mtc_store.current_log(sibling_track);
        let block_record = if anchor.height > 0 {
            self.get_block_record(anchor.height).await?
        } else {
            None
        };
        Ok(AnchoredMtcInclusionProof {
            anchor,
            block_record,
            pen: self.mtc_store.pen(),
            track,
            log_number: log.log_number,
            leaf_idx,
            tree_size,
            track_root_hash: log.root_hash(),
            sibling_track_log_number: sib_log.log_number,
            sibling_track_tree_size: sib_log.tree_size(),
            sibling_track_root_hash: sib_log.root_hash(),
            historical_generations_digest: self.mtc_store.inner().historical_generations_digest(),
            encoded_entry,
            inclusion_proof,
        })
    }

    /// Verifies an RFC 9162 `L1HeaderTiledLog` inclusion proof for `simplex_digest` (`32 B`) against `root`.
    pub fn verify_mmb_inclusion(
        proof: &QtnMmbProof,
        leaf_idx: u64,
        leaf_bytes: &[u8],
        root: &Sha256Digest,
    ) -> bool {
        Self::verify_mmb_inclusion_with_inactive(proof, leaf_idx, leaf_bytes, 0, root)
    }

    pub fn verify_mmb_inclusion_with_inactive(
        proof: &QtnMmbProof,
        leaf_idx: u64,
        leaf_bytes: &[u8],
        inactive_peaks: usize,
        root: &Sha256Digest,
    ) -> bool {
        if inactive_peaks != 0 || proof.leaf_idx != leaf_idx {
            return false;
        }
        let Ok(simplex_digest): Result<&[u8; 32], _> = leaf_bytes.try_into() else {
            return false;
        };
        let expected_root: [u8; 32] = (*root).into();
        evaluate_subtree_inclusion_proof(
            0,
            proof.tree_size,
            leaf_idx,
            &l1_header_leaf_hash(simplex_digest),
            &proof.proof_bytes,
        )
        .is_ok_and(|r| r == expected_root)
    }

    #[cfg(test)]
    pub(crate) async fn simulate_window_a_partial_commit(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let blk = finalized.ledger_block;
        let height = blk.height;
        let block_leaf_idx = self
            .append_header_digest(&finalized.simplex_digest, true)
            .await?;

        self.append_mtc_entries_durable(&delta.appended_mtc_entries)
            .await?;

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-a-uncommitted"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.take_archive()?;
        let arch = match arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window A BlockArchive put failed: {e}"));
            }
        };
        match arch.sync().await {
            Ok(a) => self.archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window A BlockArchive sync failed: {e}"));
            }
        }
        Ok(())
    }

    /// Test-only fault-injection helper (`RFC-002 §5.3 Window B`): executes Steps 1–4 including
    /// the authoritative `QtnStateDb::commit().await`, then leaves `HeadMeta` UNSYNCED at the
    /// prior height so crash recovery must roll `HeadMeta` forward from `WalCommitMeta` + `BlockArchive`.
    #[cfg(test)]
    pub(crate) async fn simulate_window_b_commit_without_head_meta_sync(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<Sha256Digest, String> {
        self.check_not_poisoned()?;
        let blk = finalized.ledger_block;
        let height = blk.height;
        let block_leaf_idx = self
            .append_header_digest(&finalized.simplex_digest, true)
            .await?;

        self.append_mtc_entries_durable(&delta.appended_mtc_entries)
            .await?;

        let block_mmb_leaves = self.try_block_mmb_leaves()?;
        let ct_mmb_leaves = self.try_ct_mmb_leaves()?;
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-b-committed"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.take_archive()?;
        let arch = match arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B BlockArchive put failed: {e}"));
            }
        };
        match arch.sync().await {
            Ok(a) => self.archive = Some(a),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B BlockArchive sync failed: {e}"));
            }
        }

        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
            ct_journal_ordinals: self.mtc_journal_ordinals,
        };
        let wal_meta_bytes =
            cbor2::to_canonical_vec(&wal_meta).map_err(|e| format!("encode WalCommitMeta: {e}"))?;
        let mut batch = self.try_db_ref()?.new_batch();
        for (k, opt_v) in delta.to_kv_writes()? {
            batch = batch.write(FixedBytes::new(k), opt_v);
        }
        let merkleized = batch
            .with_metadata(Some(wal_meta_bytes))
            .merkleize(self.try_db_ref()?)
            .await
            .map_err(|e| format!("Window B QtnStateDb merkleize failed: {e}"))?;
        let db = self.take_db()?;
        let db = match db.apply_batch(merkleized).await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B QtnStateDb apply failed: {e}"));
            }
        };
        let db = match db.commit().await {
            Ok(d) => d,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("Window B QtnStateDb commit failed: {e}"));
            }
        };
        let root = db.root();
        self.db = Some(db);
        // Deliberately skip `head_meta.put` + `head_meta.sync()` to simulate Window B power cut!
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{deterministic, Runner as _};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes};
    use qtn_core::{
        chain_kernel::{
            derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
            SystemPrimitivePayload, MICRO_QTN,
        },
        dkg::run_distributed_keygen,
        fast_plane::FastConsensusPlane,
        mtc_plants::{
            cert_smt_key, encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus,
            CertRegistryLedger, CtCertRecord, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65,
        },
        p2p_node::{spawn_replica_tcp_daemon, NetworkedP2pCluster},
        pq_vetkd::run_pq_vetkd_dkg,
        shamir::setup_pairwise_prf_network,
        system_ops::SystemOp,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn make_small_chain(seed: u64) -> QuantumTrustChain {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (tr, reps) = run_distributed_keygen("qmdb-test-ica", 2, 3, &mut rng);
        let prf = setup_pairwise_prf_network(3, &mut rng);
        let (vetkd_mpk, vetkd_reps) = run_pq_vetkd_dkg(2, 3, &prf, &mut rng);
        let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5A; 32]);
        let coord_pk_bytes = coord_pk.into_bytes();
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=3u32 {
            let (addr, pk) = spawn_replica_tcp_daemon(
                tr.clone(),
                reps[&id].clone(),
                Some(vetkd_reps[&id].clone()),
                coord_pk_bytes,
                None,
            );
            addrs.insert(id, addr);
            pks.insert(id, pk);
        }
        let cluster = std::sync::Arc::new(NetworkedP2pCluster::new(
            addrs,
            pks,
            coord_sk.into_bytes(),
        ));
        let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
        let mut chain = QuantumTrustChain::new(
            CertRegistryLedger::new(),
            fast,
            cluster,
            tr,
            qtn_core::x509::DistinguishedName {
                country: "US".into(),
                organization: "QuantumTrust Test".into(),
                common_name: "QTN Test ICA".into(),
            },
            [0x11; 20],
            Vec::new(),
            Vec::new(),
            vetkd_mpk,
            std::collections::VecDeque::new(),
        );
        chain.chain_id = qtn_core::chain_kernel::DEFAULT_CHAIN_ID.into();
        chain
    }

    #[test]
    fn mtc_large_anchor_round_trips_and_removes_old_chunks() {
        deterministic::Runner::seeded(9961).start(|context| async move {
            let config = || MetadataConfig {
                partition: "large-anchor".into(),
                codec_config: ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ()),
            };
            let mut meta = Metadata::<_, U64, Vec<u8>>::init(context.child("write"), config())
                .await
                .unwrap();
            let mut aux = PersistedEngineMtcAux {
                committed_height: 3,
                journal_ordinals: 256,
                post_ct_mmb_leaves: 256,
                post_ct_mmb_root: ByteArray::new([8; 32]),
                // Two tracks, 64 checkpoints with 3 signatures each on the root and both covers.
                portable_store_bytes: ByteBuf::from(vec![7; 2 * 64 * 3 * 3 * 2420]),
            };
            write_mtc_aux(&mut meta, cbor2::to_canonical_vec(&aux).unwrap()).unwrap();
            drop(meta.sync().await.unwrap());
            let mut meta = Metadata::<_, U64, Vec<u8>>::init(context.child("read"), config())
                .await
                .unwrap();
            assert_eq!(read_mtc_aux(&meta).unwrap().unwrap(), aux);
            aux.portable_store_bytes = ByteBuf::from(vec![7; 10]);
            write_mtc_aux(&mut meta, cbor2::to_canonical_vec(&aux).unwrap()).unwrap();
            assert!(meta.get(&U64::new(META_PREFIX_MTC_AUX, 1)).is_none());
            assert_eq!(read_mtc_aux(&meta).unwrap().unwrap(), aux);
        });
    }

    #[test]
    fn portable_qmdb_matches_native_across_graft_boundaries() {
        use qtn_core::light_client::verify_qmdb_verifiable_state_proof_cbor as verify;
        deterministic::Runner::seeded(0x90DB_0003).start(|context| async move {
            let mut store = QtnStorageEngine::open_simulation(context.child("proofs"), "portable")
                .await
                .unwrap();
            let account = qtn_core::chain_kernel::AccountState {
                account_id: AccountId::from_u128(1 << 80),
                credentials: BTreeMap::new(),
                pq_lock: false,
                key_epoch: 1,
                tx_nonce: 7,
                locked_bond_uqtn: 0,
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: 42,
                minted_gas: 5,
                received_gas: 0,
                guardian_account: None,
                is_l2_signer: false,
                randao_nonce: 0,
                randao_commit: [0; 32].into(),
                unbond_unlock_unix_ms: 0,
            };
            let key = acct_state_key(&account.account_id);
            let value = qtn_core::state_delta::encode_acct_value(&account).unwrap();
            let mut keys = Vec::new();
            for count in [0u64, 1, 290, 640, 930] {
                if count > 0 {
                    let db = store.take_db().unwrap();
                    let mut batch = db.new_batch();
                    for i in keys.len() as u64..count {
                        let k = if i == 0 {
                            key
                        } else {
                            acct_state_key(&AccountId::from_u128((1 << 80) + i as u128))
                        };
                        keys.push(k);
                        let bytes = if i == 0 {
                            value.clone()
                        } else {
                            vec![i as u8; 160]
                        };
                        batch = batch.write(FixedBytes::new(k), Some(bytes));
                    }
                    let batch = batch.merkleize(&db).await.unwrap();
                    store.db = Some(db.apply_batch(batch).await.unwrap());
                }
                for k in keys
                    .iter()
                    .step_by(13)
                    .copied()
                    .chain([[0; 32], [0x70; 32], [255; 32]])
                {
                    let (root, proof) = store.prove_state_key(&k).await.unwrap();
                    let bytes = cbor2::to_canonical_vec(&proof).unwrap();
                    let expected = proof.verify(&k, &root).unwrap();
                    let root = <[u8; 32]>::from(root);
                    assert_eq!(verify(&k, &root, &bytes).unwrap().as_deref(), expected);
                    assert!(verify(&k, &[1; 32], &bytes).is_err());
                    if count != 0 && expected.is_none() {
                        assert!(verify(&key, &root, &bytes).is_err());
                    }
                    let mut bad = proof;
                    let raw = match &mut bad {
                        QtnVerifiableStateProof::Inclusion { proof_bytes, .. }
                        | QtnVerifiableStateProof::Exclusion { proof_bytes } => proof_bytes,
                    };
                    raw.push(0);
                    assert!(verify(&k, &root, &cbor2::to_canonical_vec(&bad).unwrap()).is_err());
                }
            }
        });
    }

    #[test]
    fn four_pillar_storage_engine_speculative_pipeline_proofs_and_cold_restart() {
        let runner = deterministic::Runner::seeded(0x90DB_0002);
        runner.start(|context| async move {
            let mut chain = make_small_chain(42);
            let (alice_pk, alice_sk) = ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
            let alice_pk_bytes = alice_pk.into_bytes().to_vec();
            let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
            let proposer = AccountId::GATEWAY_PROPOSER;

            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 500 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "alice-0".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk_bytes.into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();

            let genesis_digest = [0x10u8; 32];
            let mut store =
                QtnStorageEngine::open_simulation(context.child("store_run1"), "val-0")
                    .await
                    .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            // Block 1: Mint Gas + log a certificate record via speculative MerkleizedBatch pipeline.
            let quote = chain.gas_rate.quote_burn_uqtn(20).unwrap();
            let tx1 = sign_passkey_tx(
                alice,
                "alice-0",
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice,
                    gas_amount: 20,
                    max_burn_uqtn: quote * 2,
                },
                Some(&alice_sk),
                None,
            );
            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let tbs_a = (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_600_000,
                common_name: "storage.qtn.network".into(),
                dns_sans: vec!["storage.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x33; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap();
            let entry_a = MtcLogEntry::new_tbs_cert(tbs_a);
            let serial_u64 = encode_mtc_serial(1, 0).unwrap();
            let serial = serial_u64.to_be_bytes().to_vec();
            let smt_key = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial);
            let ct_rec = CtCertRecord {
                serial_bytes: serial.clone().into(),
                subject_dn: "CN=storage.qtn.network".into(),
                spki_sha256: ByteArray::new([0x33; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let sys_ops = vec![SystemOp::AppendMtcLogEntry {
                track: track_a,
                expected_log_number: 1,
                expected_index: 0,
                entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
                record_key: ByteArray::new(smt_key),
                height: 1,
                record: ct_rec.clone(),
                owner: alice,
            }];

            let prepared1 = chain
                .prepare_simplex_block(proposer, 1, 2_000, 1, [0x77; 32], sys_ops, vec![tx1])
                .unwrap();
            let (tok1, commitments1) = store
                .prepare_speculative_block(genesis_digest, 1, prepared1.state_delta())
                .await
                .unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prepared1, Some(commitments1))
                .unwrap();
            // A real Simplex header digest lets block #1 anchor an `L1LandmarkRecord` below.
            let mut header1 = blk1.to_standalone_simplex_header([0u8; 32], 0, None);
            header1.parent_header_log_root = ByteArray::new(store.header_log().root_hash());
            let digest1 = header1.simplex_digest();
            store
                .register_speculative_block(tok1, digest1, blk1.header_hash())
                .unwrap();

            let summary1 = store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk1,
                        simplex_digest: digest1,
                        simplex_block: b"simplex-cbor-1",
                        certificate: b"cert-1",
                        certified_digest: digest1,
                    },
                    &delta1,
                )
                .await
                .unwrap();

            assert_eq!(<[u8; 32]>::from(summary1.state_root), blk1.state_root);
            assert_eq!(summary1.block_mmb_leaves, 1);
            assert_eq!(summary1.ct_mmb_leaves, 1);
            assert_eq!(<[u8; 32]>::from(summary1.ct_mmb_root), blk1.ct_mmb_root);

            // Verify KeyValueProof for Alice & active CERT, and ExclusionProof for unissued CERT!
            let (root, alice_proof) = store.prove_state_key(&acct_state_key(&alice)).await.unwrap();
            assert!(alice_proof
                .verify(&acct_state_key(&alice), &root)
                .unwrap()
                .is_some());

            let (_, cert_proof) = store.prove_state_key(&cert_state_key(&smt_key)).await.unwrap();
            let cert_bytes = cert_proof
                .verify(&cert_state_key(&smt_key), &root)
                .unwrap()
                .expect("issued certificate must have KeyValueProof");
            let decoded_cert = decode_cert_value(&smt_key, cert_bytes).unwrap();
            assert_eq!(decoded_cert.owner, Some(alice));
            assert_eq!(decoded_cert.record, ct_rec);

            let unissued_key = cert_smt_key(&chain.ica_ski, &[0xFE; 8]);
            let (_, excl_proof) = store
                .prove_state_key(&cert_state_key(&unissued_key))
                .await
                .unwrap();
            assert!(
                excl_proof
                    .verify(&cert_state_key(&unissued_key), &root)
                    .unwrap()
                    .is_none(),
                "unissued certificate serial must produce valid ExclusionProof"
            );

            // Verify unified RFC 9162 L1HeaderTiledLog & Dual-Track MtcTiledLogStore inclusion proofs!
            let b_proof = store.prove_block_inclusion(0).await.unwrap();
            assert!(
                QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                    &b_proof,
                    0,
                    &digest1,
                    &summary1.block_mmb_root,
                )
            );
            let mtc_proof = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
            let verified_entry = mtc_proof.verify_against_ct_root(&blk1.ct_mmb_root).unwrap();
            assert_eq!(verified_entry, entry_a);
            // Unified ct_mmb_root invariant: standalone chain.cert_registry.root() == Simplex ct_mmb_root!
            assert_eq!(chain.cert_registry.root(), blk1.ct_mmb_root);

            // Single-hop BlockArchive lookups by height & Simplex digest!
            let by_h = store.get_block_record(1).await.unwrap().unwrap();
            let by_d = store
                .get_block_record_by_simplex_digest(&digest1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(by_h, by_d);

            // Permanent landmarks live in their own journal; records an earlier layout kept in
            // `HeadMeta` move there on the next open.
            let post_root = store.header_log().historical_root(1).unwrap();
            {
                use qtn_core::light_client::{
                    verify_qmdb_verifiable_state_proof_cbor, SimplexProofAuthCbor,
                    SimplexStateProofCbor, SimplexVerifierTrust, TrustedLandmarkAnchor,
                };
                let anchors = BTreeMap::from([(
                    1,
                    TrustedLandmarkAnchor {
                        chain_id: header1.chain_id.clone(),
                        landmark_id: 1,
                        tree_size: 1,
                        post_header_log_root: post_root.into(),
                    },
                )]);
                let trust = SimplexVerifierTrust {
                    trusted_landmarks: Some(&anchors),
                    ..Default::default()
                };
                let absent = acct_state_key(&AccountId::from_u128(1 << 99));
                let (_, missing) = store.prove_state_key(&absent).await.unwrap();
                let mut tampered = alice_proof.clone();
                let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &mut tampered else {
                    panic!("expected Alice inclusion");
                };
                encoded_value[0] ^= 1;
                let alice_key = acct_state_key(&alice);
                for (key, proof, valid) in [
                    (alice_key, &alice_proof, true),
                    (absent, &missing, true),
                    (alice_key, &tampered, false),
                ] {
                    let env = SimplexStateProofCbor {
                        state_key: key.into(),
                        verifiable_proof_cbor: cbor2::to_canonical_vec(proof).unwrap().into(),
                        target_header: header1.clone(),
                        auth: SimplexProofAuthCbor::Landmark {
                            landmark_id: 1,
                            landmark_tree_size: 1,
                            inclusion_proof: b_proof.proof_bytes.clone(),
                        },
                    };
                    let native = QtnVerifiableStateProof::verify_portable(&env, &key, &trust);
                    let portable =
                        env.verify(&key, &trust, verify_qmdb_verifiable_state_proof_cbor);
                    assert_eq!(native.is_ok(), valid);
                    assert_eq!(portable.is_ok(), valid);
                    if valid {
                        let (value, digest, pinned) = portable.unwrap();
                        assert!(pinned);
                        assert_eq!(digest, post_root);
                        assert_eq!(value, native.unwrap());
                        assert_eq!(value.is_some(), key == alice_key);
                    }
                }
            }
            let landmark = |landmark_id: u64| L1LandmarkRecord {
                landmark_id,
                epoch: header1.epoch,
                epoch_landmark_idx: (landmark_id - 1) as u32,
                tree_size: 1,
                post_header_log_root: ByteArray::new(post_root),
                header: header1.clone(),
                prev_frontier_peaks: Vec::new(),
                auth: L1LandmarkAuthProof::QuorumCert {
                    certified_epoch: header1.epoch,
                    certified_view: header1.view,
                    certified_parent_view: header1.parent_view,
                    certified_digest: ByteArray::new(digest1),
                    ancestry_proof: None,
                    signatures: Vec::new(),
                },
            };
            store.persist_l1_landmark(landmark(1)).await.unwrap();
            assert!(store
                .head_meta
                .as_ref()
                .unwrap()
                .get(&meta_landmark_record_key(1))
                .is_none());
            let legacy_index = PersistedLandmarkStoreMeta {
                latest_landmark_id: 2,
                hot_pruned_below_height: 0,
            };
            let mut meta = store.head_meta.take().unwrap();
            meta.put(
                meta_landmark_record_key(2),
                cbor2::to_canonical_vec(&landmark(2)).unwrap(),
            );
            meta.put(
                meta_landmark_index_key(),
                cbor2::to_canonical_vec(&legacy_index).unwrap(),
            );
            store.head_meta = Some(meta.sync().await.unwrap());

            // Cold restart & stream_range state reconstruction (zero ChainLedgerSnapshot on disk!).
            drop(store);
            let reopened =
                QtnStorageEngine::open_simulation(context.child("store_run2"), "val-0")
                    .await
                    .unwrap();
            assert_eq!(reopened.state_root(), summary1.state_root);
            assert_eq!(reopened.block_mmb_root().unwrap(), summary1.block_mmb_root);
            assert_eq!(reopened.ct_mmb_root().unwrap(), summary1.ct_mmb_root);

            let mut restored_chain = make_small_chain(42);
            let anchor = reopened
                .restore_chain_state(&mut restored_chain)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(anchor.height, 1);
            assert_eq!(restored_chain.height, chain.height);
            assert_eq!(restored_chain.accounts[&alice], chain.accounts[&alice]);
            assert_eq!(restored_chain.v8_state_root(), chain.v8_state_root());
            assert_eq!(restored_chain.cert_registry.root(), chain.cert_registry.root());

            assert_eq!(reopened.landmarks_list(), vec![landmark(1), landmark(2)]);
            let meta = reopened.head_meta.as_ref().unwrap();
            assert!(meta.get(&meta_landmark_record_key(2)).is_none());
            let index: PersistedLandmarkStoreMeta =
                cbor2::from_slice(meta.get(&meta_landmark_index_key()).unwrap()).unwrap();
            assert_eq!(index.latest_landmark_id, 0);
            drop(reopened);
            let third = QtnStorageEngine::open_simulation(context.child("store_run3"), "val-0")
                .await
                .unwrap();
            assert_eq!(third.landmarks_list(), vec![landmark(1), landmark(2)]);
            assert_eq!(third.landmark_journal_len(), 2);
        });
    }

    #[test]
    fn global_state_stays_constant_size_and_dual_track_mtc_appends_plus_revocation() {
        let runner = deterministic::Runner::seeded(0x90DB_0003);
        runner.start(|context| async move {
            let mut chain = make_small_chain(77);
            let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xB1; 32]);
            let alice_pk_bytes = alice_pk.into_bytes().to_vec();
            let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
            let proposer = AccountId::GATEWAY_PROPOSER;
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice,
                    add_bond_uqtn: 1_000 * MICRO_QTN,
                    add_liquid_uqtn: 500 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "alice-0".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk_bytes.into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();

            let genesis_digest = [0x22u8; 32];
            let mut store =
                QtnStorageEngine::open_simulation(context.child("store_ct1"), "val-ct")
                    .await
                    .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            // Block 1: Append Track A + Track B MTC entries AND revoke Track A entry in the same block!
            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let track_b = MtcCaTrack::TrackBSovereignAgent;
            let entry_a = MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                    track: track_a,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_600_000,
                    common_name: "same-block.qtn.network".into(),
                    dns_sans: vec!["same-block.qtn.network".into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [0x44; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            );
            let entry_b = MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_b.ca_id(QTN_DEFAULT_PEN),
                    track: track_b,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_600_000,
                    common_name: "agent-b.qtn.network".into(),
                    dns_sans: vec![],
                    ip_sans: vec![],
                    uri_sans: vec![format!("qtn://{alice}/agent-1")],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [0x45; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            );
            let serial_a = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
            let smt_key = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_a);
            let exp_h = 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2;
            let issued = CtCertRecord {
                serial_bytes: serial_a.clone().into(),
                subject_dn: "CN=same-block.qtn.network".into(),
                spki_sha256: ByteArray::new([0x44; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: exp_h,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let serial_b =
                encode_mtc_serial(qtn_core::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER, 0)
                    .unwrap()
                    .to_be_bytes()
                    .to_vec();
            let issued_b = CtCertRecord {
                serial_bytes: serial_b.clone().into(),
                subject_dn: "CN=agent-b.qtn.network".into(),
                spki_sha256: ByteArray::new([0x45; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: exp_h,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let smt_key_b = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_b);
            let revoked = CtCertRecord {
                status: CertLifecycleStatus::Revoked { reason_code: 1 },
                ..issued.clone()
            };
            let sys_ops = vec![
                SystemOp::AppendMtcLogEntry {
                    track: track_a,
                    expected_log_number: 1,
                    expected_index: 0,
                    entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
                    record_key: ByteArray::new(smt_key),
                    height: 1,
                    record: issued.clone(),
                    owner: alice,
                },
                SystemOp::AppendMtcLogEntry {
                    track: track_b,
                    expected_log_number: qtn_core::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER,
                    expected_index: 0,
                    entry_tls: ByteBuf::from(entry_b.encode().unwrap()),
                    record_key: ByteArray::new(smt_key_b),
                    height: 1,
                    record: issued_b,
                    owner: alice,
                },
                SystemOp::RevokeCertRecord {
                    record_key: ByteArray::new(smt_key),
                    reason_code: 1,
                    revocation_utc: "700101000002Z".into(),
                    height: 1,
                },
            ];
            let prep = chain
                .prepare_simplex_block(proposer, 1, 2_000, 1, [0x99; 32], sys_ops, vec![])
                .unwrap();
            assert_eq!(prep.state_delta().appended_mtc_entries.len(), 2);

            let (tok1, c1) = store
                .prepare_speculative_block(genesis_digest, 1, prep.state_delta())
                .await
                .unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prep, Some(c1))
                .unwrap();
            let d1 = [0xC1; 32];
            store
                .register_speculative_block(tok1, d1, blk1.header_hash())
                .unwrap();
            let sum1 = store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk1,
                        simplex_digest: d1,
                        simplex_block: b"sb1",
                        certificate: b"cert1",
                        certified_digest: d1,
                    },
                    &delta1,
                )
                .await
                .unwrap();
            assert_eq!(sum1.ct_mmb_leaves, 2);
            assert_eq!(<[u8; 32]>::from(sum1.ct_mmb_root), chain.cert_registry.root());

            // Both Track A and Track B MTC leaves verify against sum1.ct_mmb_root!
            let pa = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
            let pb = store.prove_mtc_inclusion_anchored(track_b, 0).await.unwrap();
            assert_eq!(
                pa.verify_against_ct_root(&blk1.ct_mmb_root).unwrap(),
                entry_a
            );
            assert_eq!(
                pb.verify_against_ct_root(&blk1.ct_mmb_root).unwrap(),
                entry_b
            );
            let active_cert = store.get_cert_state(&smt_key).await.unwrap().unwrap();
            assert_eq!(active_cert.record, revoked);

            // GLOBAL state value must stay tiny & constant-size (< 512 B) even after staking rewards accrue.
            let global_raw = store
                .get_raw_state(&global_state_key())
                .await
                .unwrap()
                .unwrap();
            assert!(
                global_raw.len() < 512,
                "GLOBAL value must remain O(1) constant size, got {} bytes",
                global_raw.len()
            );

            // Cold restart must reproduce exact staking rewards + active revoked certificate!
            let pending_before = chain
                .staking_rewards
                .pending
                .get(&alice)
                .cloned()
                .unwrap_or_default();
            assert!(pending_before.total().unwrap() > 0);
            // Simulate a synced but uncommitted dual-track journal suffix.
            store
                .append_mtc_entries_durable(&[
                    (track_a, entry_a.clone()),
                    (track_b, entry_b.clone()),
                ])
                .await
                .unwrap();
            assert_eq!(store.mtc_journal.as_ref().unwrap().size(), 4);
            drop(store);
            let dir = std::env::temp_dir().join(format!(
                "qtn-ct-replay-{}-{}",
                std::process::id(),
                qtn_core::clock::unix_now_ms()
            ));
            let open = |label| {
                QtnStorageEngine::open_with_mtc_dir(
                    context.child(label),
                    "val-ct",
                    Sequential,
                    StorageProfile::simulation_default(),
                    Some(dir.clone()),
                )
            };
            let first = open("store_ct2").await.unwrap();
            assert_eq!(first.mtc_journal.as_ref().unwrap().size(), 2);
            assert_eq!(
                first.mtc_tiled_store().ct_mmb_root(),
                chain.cert_registry.root()
            );
            drop(first);
            // Opening tiles alone exercises the dual marker without journal repair.
            let tiles = MtcTiledLogStore::open_or_init(&dir, QTN_DEFAULT_PEN).unwrap();
            assert_eq!(tiles.ct_mmb_root(), chain.cert_registry.root());
            drop(tiles);
            let reopened = open("store_ct3").await.unwrap();
            let mut restored = make_small_chain(77);
            reopened.restore_chain_state(&mut restored).await.unwrap();
            assert_eq!(
                restored
                    .staking_rewards
                    .pending
                    .get(&alice)
                    .cloned()
                    .unwrap_or_default(),
                pending_before
            );
            assert_eq!(restored.v8_state_root(), chain.v8_state_root());
            drop(reopened);
            std::fs::remove_dir_all(dir).unwrap();
        });
    }

    #[test]
    fn window_a_visibility_wall_and_mismatch_rejection_plus_stored_record_v2_codec() {
        let runner = deterministic::Runner::seeded(0x90DB_0004);
        runner.start(|context| async move {
            let mut chain = make_small_chain(88);
            let proposer = AccountId::GATEWAY_PROPOSER;
            let genesis_digest = [0x30u8; 32];
            let mut store =
                QtnStorageEngine::open_simulation(context.child("wa_run1"), "val-wa")
                    .await
                    .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            // Commit Block #1 normally.
            let prep1 = chain
                .prepare_simplex_block(proposer, 1, 2_000, 1, [0x01; 32], vec![], vec![])
                .unwrap();
            let (tok1, c1) = store
                .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                .await
                .unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prep1, Some(c1))
                .unwrap();
            let d1 = [0xD1; 32];
            store
                .register_speculative_block(tok1, d1, blk1.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk1,
                        simplex_digest: d1,
                        simplex_block: b"block-1",
                        certificate: b"cert-1",
                        certified_digest: d1,
                    },
                    &delta1,
                )
                .await
                .unwrap();

            // Test discard_prepared_batch on an abandoned speculative batch.
            let (drop_tok, _) = store
                .prepare_speculative_block(d1, 2, &delta1)
                .await
                .unwrap();
            assert!(store.discard_prepared_batch(drop_tok));
            assert!(!store.discard_prepared_batch(drop_tok));

            // Simulate Window-A partial commit for Block #2 (synced to archive, NOT committed in QtnStateDb).
            let prep2 = chain
                .prepare_simplex_block(proposer, 2, 4_000, 2, [0x02; 32], vec![], vec![])
                .unwrap();
            let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, None).unwrap();
            let d2 = [0xD2; 32];
            store
                .simulate_window_a_partial_commit(
                    FinalizedBlockArchive {
                        ledger_block: &blk2,
                        simplex_digest: d2,
                        simplex_block: b"block-2",
                        certificate: b"cert-2",
                        certified_digest: d2,
                    },
                    &delta2,
                )
                .await
                .unwrap();

            // A power loss can leave both archives ahead of QMDB.
            let auth = store.take_auth_archive().unwrap();
            store.auth_archive = Some(
                auth.put(
                    2,
                    FixedBytes::new(d2),
                    &StoredHotAuthRecord {
                        simplex_finality_cert: b"cert-2".to_vec().into(),
                        detached_witnesses: None,
                    },
                )
                .await
                .unwrap()
                .sync()
                .await
                .unwrap(),
            );

            // Visibility wall MUST hide uncommitted height #2!
            assert_eq!(store.committed_height(), 1);
            assert!(store.get_block_record(2).await.unwrap().is_none());
            assert!(store
                .get_block_record_by_simplex_digest(&d2)
                .await
                .unwrap()
                .is_none());
            assert_eq!(store.next_archive_gap(1), (Some(1), None));

            // Reopen after crash: BlockMmb rolls back to 1, archive still holds uncommitted #2.
            drop(store);
            let mut reopened =
                QtnStorageEngine::open_simulation(context.child("wa_run2"), "val-wa")
                    .await
                    .unwrap();
            assert_eq!(reopened.committed_height(), 1);
            assert!(reopened.get_block_record(2).await.unwrap().is_none());

            // Attempting to commit a DIFFERENT block at height #2 must fail loudly WITHOUT poisoning!
            let err = reopened
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk2,
                        simplex_digest: [0xEE; 32],
                        simplex_block: b"conflicting-block-2",
                        certificate: b"cert-conflict",
                        certified_digest: [0xEE; 32],
                    },
                    &delta2,
                )
                .await
                .unwrap_err();
            assert!(
                err.contains("WINDOW_A_ARCHIVE_MISMATCH"),
                "expected WINDOW_A_ARCHIVE_MISMATCH, got: {err}"
            );
            assert!(
                !reopened.is_poisoned(),
                "pre-check mismatch must not poison the storage engine"
            );

            let different_witnesses = StoredHotAuthRecord {
                simplex_finality_cert: b"cert-2".to_vec().into(),
                detached_witnesses: Some(DetachedWitnessBundle {
                    sysop_witnesses: vec![],
                    tx_witnesses: vec![],
                }),
            };
            let err = reopened
                .commit_pre_split(
                    &blk2,
                    d2,
                    d2,
                    &delta2,
                    b"block-2".to_vec(),
                    different_witnesses,
                )
                .await
                .unwrap_err();
            assert!(err.contains("WINDOW_A_HOT_AUTH_MISMATCH"), "{err}");
            assert!(!reopened.is_poisoned());
            assert_eq!(reopened.header_log.tree_size(), 1);

            // Committing the MATCHING block #2 succeeds cleanly and exposes height #2!
            reopened
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk2,
                        simplex_digest: d2,
                        simplex_block: b"block-2",
                        certificate: b"cert-2",
                        certified_digest: d2,
                    },
                    &delta2,
                )
                .await
                .unwrap();
            assert_eq!(reopened.committed_height(), 2);
            let got2 = reopened.get_block_record(2).await.unwrap().unwrap();
            assert_eq!(*got2.simplex_digest, d2);
            assert_eq!(got2.simplex_block.as_slice(), b"block-2");

            // StoredBlockRecord v2 codec roundtrip & oversize rejection.
            let encoded = got2.encode();
            let decoded = StoredBlockRecord::decode_cfg(encoded, &()).unwrap();
            assert_eq!(decoded, got2);

            let mut huge = got2.clone();
            huge.simplex_block = ByteBuf::from(vec![0u8; MAX_STORED_BLOCK_RECORD_BYTES + 1]);
            assert!(huge.validate_encoded_size().is_err());
            drop(huge);

            // Window B may now span multiple ordinary commits. No explicit
            // sync between the last durable QMDB update and dropping the store.
            let expected_root = reopened.block_mmb_root().unwrap();
            assert!(reopened.head_dirty);
            drop(reopened);
            let recovered = QtnStorageEngine::open_simulation(context.child("wb_run"), "val-wa")
                .await
                .unwrap();
            assert_eq!(recovered.committed_height(), 2);
            assert_eq!(recovered.block_mmb_root().unwrap(), expected_root);
            assert_eq!(*recovered.commit_anchor().unwrap().simplex_digest, d2);
        });
    }

    #[test]
    fn mtc_multi_generation_rotation_pruning_checkpoint_persistence_and_s07_ct_root_guard() {
        use fips204::traits::Signer as _;
        use qtn_core::mtc_plants::{MtcCosignature, TrustAnchorId};

        let runner = deterministic::Runner::seeded(0x90DB_0005);
        runner.start(|context| async move {
            let mut chain = make_small_chain(99);
            let (alice_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xC9; 32]);
            let alice_pk_bytes = alice_pk.into_bytes().to_vec();
            let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
            let proposer = AccountId::GATEWAY_PROPOSER;
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 500 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "alice-0".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk_bytes.into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();

            let genesis_digest = [0x50u8; 32];
            let mut store =
                QtnStorageEngine::open_simulation(context.child("rot_run1"), "val-rot")
                    .await
                    .unwrap();
            store
                .seed_genesis_if_empty(&chain, genesis_digest)
                .await
                .unwrap();

            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let entry_g1 = MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                    track: track_a,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_100_000,
                    common_name: "gen1.qtn.network".into(),
                    dns_sans: vec!["gen1.qtn.network".into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [0x61; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            );
            let serial_g1 = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
            let key_g1 = leaf_or_mtc_cert_smt_key(&chain.ica_ski, QTN_DEFAULT_PEN, &serial_g1);
            let rec_g1 = CtCertRecord {
                serial_bytes: serial_g1.into(),
                subject_dn: "CN=gen1.qtn.network".into(),
                spki_sha256: ByteArray::new([0x61; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 1 + (1_750_100_000 - 1_750_000_000 + 1) / 2,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let prep1 = chain
                .prepare_simplex_block(
                    proposer,
                    1,
                    2_000,
                    1,
                    [0x71; 32],
                    vec![SystemOp::AppendMtcLogEntry {
                        track: track_a,
                        expected_log_number: 1,
                        expected_index: 0,
                        entry_tls: ByteBuf::from(entry_g1.encode().unwrap()),
                        record_key: ByteArray::new(key_g1),
                        height: 1,
                        record: rec_g1,
                        owner: alice,
                    }],
                    vec![],
                )
                .unwrap();
            let (tok1, c1) = store
                .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                .await
                .unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prep1, Some(c1))
                .unwrap();

            // `S07`: Tampering `blk.ct_mmb_root` MUST fail closed BEFORE Step 1 without poisoning!
            let mut tampered_blk1 = blk1.clone();
            tampered_blk1.ct_mmb_root = [0xFE; 32];
            let s07_err = store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &tampered_blk1,
                        simplex_digest: [0xEE; 32],
                        simplex_block: b"tampered",
                        certificate: b"cert",
                        certified_digest: [0xEE; 32],
                    },
                    &delta1,
                )
                .await
                .unwrap_err();
            assert!(s07_err.contains("CT_MMB_ROOT_MISMATCH"), "got: {s07_err}");
            assert!(!store.is_poisoned(), "pre-Step-1 S07 check must not poison store");
            assert_eq!(store.block_mmb_leaves(), 0);

            // Commit legitimate Block #1.
            let d1 = [0xE1; 32];
            store
                .register_speculative_block(tok1, d1, blk1.header_hash())
                .unwrap();
            store
                .commit_block(
                    FinalizedBlockArchive {
                        ledger_block: &blk1,
                        simplex_digest: d1,
                        simplex_block: b"blk-1",
                        certificate: b"cert-1",
                        certified_digest: d1,
                    },
                    &delta1,
                )
                .await
                .unwrap();

            // Mint checkpoint + landmark on gen 1 (`M06` enforces CA + >= 2 mirrors on Track A),
            // rotate 2x (gen 1 -> gen 2 -> gen 3), and prune expired gen 1 & gen 2 (`S05`, `S06`, `M08`)!
            let (_ca_pk, ca_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x71; 32]);
            let (_m1_pk, m1_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x72; 32]);
            let (_m2_pk, m2_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x73; 32]);
            let tai = track_a.ca_id(QTN_DEFAULT_PEN);
            let m1_id = TrustAnchorId::from_arc_list(&[56_558, 1]).unwrap();
            let m2_id = TrustAnchorId::from_arc_list(&[56_559, 1]).unwrap();
            {
                use fips204::traits::SerDes;
                use qtn_core::mtc_plants::{
                    build_unsigned_mtc_ca_certificate_der, MtcCaCertificateParams,
                    MtcCosignerPolicy, MtcCosignerSigAlg, MtcVerifierContext, TrustedCosignerKey,
                    MTC_MIN_SERIAL, TRACK_A_MAX_SERIAL,
                };
                let der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
                    ca_id: tai.clone(),
                    cosigner_alg: MtcCosignerSigAlg::MlDsa65,
                    cosigner_public_key: _ca_pk.into_bytes().to_vec(),
                    serial_number: 1,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_900_000_000,
                    min_serial: MTC_MIN_SERIAL,
                    max_serial: TRACK_A_MAX_SERIAL,
                })
                .unwrap();
                let mirrors = [(&m1_id, _m1_pk, "one"), (&m2_id, _m2_pk, "two")]
                    .into_iter()
                    .map(|(id, pk, org)| TrustedCosignerKey {
                        cosigner_id: id.clone(),
                        operator_org_id: org.into(),
                        is_ca_cosigner: false,
                        sig_alg: MtcCosignerSigAlg::MlDsa65,
                        public_key_bytes: pk.into_bytes().to_vec(),
                    })
                    .collect();
                store.pin_mtc_cosigners(
                    MtcVerifierContext::from_ca_certificate_der(
                        &der,
                        track_a,
                        MtcCosignerPolicy::track_a_cqrp(),
                        track_a.default_max_lifetime_secs(),
                        mirrors,
                        vec![],
                        vec![],
                    )
                    .unwrap(),
                );
            }
            store
                .mint_mtc_checkpoint_durable(track_a, 1_750_000_050, |sub| {
                    let msg = sub.to_signing_bytes()?;
                    let sig = ca_sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                    Ok(vec![MtcCosignature {
                        cosigner_id: tai.clone(),
                        signature: ByteBuf::from(sig.to_vec()),
                    }])
                })
                .await
                .unwrap();
            let saved = store
                .mtc_tiled_store()
                .current_log(track_a)
                .latest_checkpoint
                .clone()
                .unwrap();
            let mut invalid = saved.clone();
            invalid.root_hash = ByteArray::new([0; 32]);
            assert!(store
                .publish_mtc_checkpoint_durable(track_a, invalid)
                .await
                .is_err());
            assert_eq!(
                store
                    .mtc_tiled_store()
                    .current_log(track_a)
                    .latest_checkpoint
                    .as_ref(),
                Some(&saved)
            );
            let under_cosigned_err = store
                .allocate_mtc_landmark_durable(
                    track_a,
                    1_750_000_060,
                    track_a.default_max_lifetime_secs(),
                )
                .await
                .unwrap_err();
            assert!(
                under_cosigned_err.contains("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM"),
                "got: {under_cosigned_err}"
            );

            store
                .mint_mtc_checkpoint_durable(track_a, 1_750_000_100, |sub| {
                    let mut out = Vec::with_capacity(3);
                    for (id, sk) in [(&tai, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                        let mut s = sub.clone();
                        s.cosigner_id = id.clone();
                        let msg = s.to_signing_bytes()?;
                        let sig = sk.try_sign(&msg, b"").map_err(|e| e.to_string())?;
                        out.push(MtcCosignature {
                            cosigner_id: id.clone(),
                            signature: ByteBuf::from(sig.to_vec()),
                        });
                    }
                    Ok(out)
                })
                .await
                .unwrap();
            let lm = store
                .allocate_mtc_landmark_durable(
                    track_a,
                    1_750_000_200,
                    track_a.default_max_lifetime_secs(),
                )
                .await
                .unwrap();
            assert!(lm.is_some());
            assert_eq!(store.rotate_mtc_log_durable(track_a).await.unwrap(), 2);
            assert_eq!(store.rotate_mtc_log_durable(track_a).await.unwrap(), 3);
            let pruned = store
                .prune_expired_mtc_logs_durable(track_a, 1_750_200_000)
                .await
                .unwrap();
            assert_eq!(pruned, vec![1, 2]);
            let expected_root_after_prune = store.ct_mmb_root().unwrap();
            let expected_retired = store
                .mtc_tiled_store()
                .inner()
                .track_a_retired_ranges
                .clone();
            assert!(!expected_retired.is_empty());

            // Cold restart MUST recover active generation #3, retired serial ranges, and exact `ct_mmb_root` (`S05`)!
            drop(store);
            let reopened =
                QtnStorageEngine::open_simulation(context.child("rot_run2"), "val-rot")
                    .await
                    .unwrap();
            assert_eq!(reopened.ct_mmb_root().unwrap(), expected_root_after_prune);
            assert_eq!(reopened.mtc_tiled_store().current_log_number(track_a), 3);
            assert_eq!(
                reopened
                    .mtc_tiled_store()
                    .inner()
                    .track_a_retired_ranges,
                expected_retired
            );
        });
    }
}
