//! Clean-Slate Four-Pillar Storage Engine on Commonware `2026.11.0` (`RFC-002`).
//!
//! Generic over any Commonware storage runtime `E: commonware_storage::Context + Spawner + Supervisor`
//! and parallelization strategy `S: commonware_parallel::Strategy` (`commonware_parallel::Rayon`
//! in `qtn-validator`, `commonware_parallel::Sequential` in deterministic `chaos_sim` tests):
//!
//! 1. **Pillar 1 (`BlockMmb` & `CtMmb`)**: `mmb::full::Mmb<E, Sha256Digest, S>` using
//!    `StandardHasher::<Sha256>::new(Bagging::BackwardFold)` (delayed-merge Merkle Mountain Belt).
//! 2. **Pillar 2 (`BlockArchive`)**: `archive::prunable::Archive` (validator 28-day window) or
//!    `archive::immutable::Archive` (`--archive-mode` permanent history) with `zstd` level-3
//!    compression and single-hop dual indexing (`Identifier::Index(height)` &
//!    `Identifier::Key(&FixedBytes<32>(simplex_digest))`).
//! 3. **Pillar 3 (`QtnStateDb`)**: `qmdb::current::ordered::variable::partitioned::p256::Db` over
//!    `mmb::Family` (`GRAFT_CHUNK_BYTES = 32`, grafting height `h = 8`) providing the single
//!    authoritative `QtnStateDb::root()` (`state_root`) with both `KeyValueProof` and
//!    `ExclusionProof` support.
//! 4. **Pillar 4 (`HeadMeta`)**: `metadata::Metadata<E, U64, Vec<u8>>` dual-blob ping-pong + CRC32
//!    storing the one-time `GenesisStaticAnchor` and the `CommitAnchor` mirror.

use bytes::{BufMut, Bytes};
use cbor2::Cbor;
use commonware_codec::{
    Buf, Decode, Encode, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write,
};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{buffer::paged::CacheRef, Spawner, Supervisor};
use commonware_storage::{
    archive::{
        self, immutable::Archive as ImmutableArchive, immutable::Config as ImmutableArchiveConfig,
        prunable::Archive as PrunableArchive, prunable::Config as PrunableArchiveConfig,
        Archive as _, Identifier as ArchiveIdentifier,
    },
    journal::{
        authenticated::{Config as AuthenticatedJournalConfig, ResidentHeight},
        contiguous::variable::Config as VariableJournalConfig,
    },
    merkle::{batch as merkle_batch, Bagging, Proof as MerkleProof},
    metadata::{Config as MetadataConfig, Metadata},
    mmb::{
        self,
        full::{Config as MmbConfig, Mmb},
        Location as MmbLocation, StandardHasher as MmbHasher,
    },
    qmdb::{
        any::ordered::Update as OrderedUpdate,
        current::{
            batch::MerkleizedBatch as QmdbMerkleizedBatch,
            ordered::{
                proof::constant::{ExclusionProof, KeyValueProof},
                variable::partitioned::p256::{Config as QtnStateDbConfig, Db as QtnPartitionedDb},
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
    block::{FinalizedBlockSummary, FinalizedPublicBlock},
    chain_kernel::{PasskeyAccountState, QuantumTrustChain},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    identity::IdentityRegistration,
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

/// Default production page-cache budget (`256 MiB` = `16,384` × `16 KiB` pages, `RFC-002 §7.1`).
pub const DEFAULT_PRODUCTION_PAGE_CACHE_MB: usize = 256;

const META_PREFIX_GENESIS: u8 = 0;
const META_PREFIX_ANCHOR: u8 = 1;

fn meta_genesis_key() -> U64 {
    U64::new(META_PREFIX_GENESIS, 0)
}

fn meta_commit_anchor_key() -> U64 {
    U64::new(META_PREFIX_ANCHOR, 0)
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

/// Append-only Merkle Mountain Belt (`RFC-002 §2.1 Pillar 1`).
pub type QtnMmb<E, S = Sequential> = Mmb<E, Sha256Digest, S>;

/// Inclusion proof over an append-only `BlockMmb` or `CtMmb`.
pub type QtnMmbProof = MerkleProof<mmb::Family, Sha256Digest>;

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

type QtnMmbBatchArc<S> = Arc<merkle_batch::MerkleizedBatch<mmb::Family, Sha256Digest, S>>;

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
    /// Production NVMe tuning (`16 KiB` pages, `ResidentHeight = 3`, `init_concurrency = 8`,
    /// `65,536` / `16,384` section sizes, `1 MiB` buffers, `zstd(3)`).
    Production {
        page_cache_mb: usize,
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
    },
    /// Lightweight simulation & unit-test tuning (`4 KiB` pages, `ResidentHeight = 5`,
    /// small sections for fast multi-section pruning & `storage::faulty` torn-write tests).
    Simulation {
        archive_mode: ArchiveMode,
        prune_interval_blocks: u64,
    },
}

impl StorageProfile {
    pub fn production(page_cache_mb: usize, archive_mode: bool) -> Self {
        Self::Production {
            page_cache_mb: page_cache_mb.max(16),
            archive_mode: if archive_mode {
                ArchiveMode::FullImmutable
            } else {
                ArchiveMode::default()
            },
            prune_interval_blocks: DEFAULT_PRUNE_INTERVAL_BLOCKS,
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

impl Write for StoredBlockRecord {
    fn write(&self, buf: &mut impl BufMut) {
        let encoded = cbor2::to_canonical_vec(self).expect("StoredBlockRecord canonical CBOR");
        (encoded.len() as u32).write(buf);
        buf.put_slice(&encoded);
    }
}

impl EncodeSize for StoredBlockRecord {
    fn encode_size(&self) -> usize {
        let encoded = cbor2::to_canonical_vec(self).expect("StoredBlockRecord canonical CBOR");
        4 + encoded.len()
    }
}

impl Read for StoredBlockRecord {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        let len = u32::read(buf)? as usize;
        if len > MAX_STORED_BLOCK_RECORD_BYTES {
            return Err(CodecError::InvalidLength(len));
        }
        if buf.remaining() < len {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = vec![0u8; len];
        buf.copy_to_slice(&mut raw);
        cbor2::from_slice(&raw).map_err(|_| CodecError::Invalid("StoredBlockRecord", "invalid CBOR"))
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
    ct_mmb_batch: QtnMmbBatchArc<S>,
    has_ct_appends: bool,
    parent_block_mmb_batch: Option<QtnMmbBatchArc<S>>,
}

/// Registered speculative batch indexed by `simplex_digest`, enabling multi-view child chaining
/// (`parent_batch.new_batch()`) and zero-rehash atomic commits in `Reporter::report`.
struct RegisteredSpeculativeBatch<S: Strategy> {
    height: u64,
    header_hash: [u8; 32],
    qmdb_batch: QtnQmdbBatchArc<S>,
    ct_mmb_batch: QtnMmbBatchArc<S>,
    has_ct_appends: bool,
    post_block_mmb_batch: QtnMmbBatchArc<S>,
}

/// Clean-Slate Four-Pillar Storage Engine (`RFC-002`).
pub struct QtnStorageEngine<E: StorageContext + Spawner + Supervisor, S: Strategy = Sequential> {
    db: Option<QtnStateDb<E, S>>,
    block_mmb: Option<QtnMmb<E, S>>,
    ct_mmb: Option<QtnMmb<E, S>>,
    archive: Option<BlockArchiveBackend<E>>,
    head_meta: Option<Metadata<E, U64, Vec<u8>>>,
    hasher: MmbHasher<Sha256>,
    profile: StorageProfile,
    commit_anchor: Option<CommitAnchor>,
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
    /// alignment against `QtnStateDb`'s authoritative WAL commit metadata.
    pub async fn open(
        context: E,
        partition_prefix: &str,
        strategy: S,
        profile: StorageProfile,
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
            StorageProfile::Production { page_cache_mb, .. } => {
                // 16 KiB pages: 64 pages per MiB (256 MiB => 16,384 pages).
                let pages = NonZeroUsize::new((page_cache_mb.max(16)) * 64).unwrap();
                (
                    CacheRef::new(NZU16!(16_384), pages),
                    ResidentHeight::new(3).expect("valid resident height 3"),
                    NZU64!(65_536),
                    NZU64!(16_384),
                    NZU64!(65_536),
                    NZUsize!(1024 * 1024),
                    NZUsize!(1024 * 1024),
                    NZUsize!(4 * 1024 * 1024),
                    NZUsize!(8),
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
                codec_config: ((0..=QTN_STATE_MAX_VALUE_BYTES).into(), ()),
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

        // 3. Open Pillar 1 (`BlockMmb` & `CtMmb`) with Ahead truncation (`init_at_most`) to
        //    discard any uncommitted Window-A leaves beyond `WalCommitMeta`.
        let hasher: MmbHasher<Sha256> = MmbHasher::new(Bagging::BackwardFold);
        let block_mmb_cfg = MmbConfig {
            journal_partition: format!("{partition_prefix}-block-mmb-journal"),
            metadata_partition: format!("{partition_prefix}-block-mmb-meta"),
            items_per_blob: mmb_items_per_blob,
            write_buffer: write_buf,
            replay_buffer: replay_buf,
            strategy: strategy.clone(),
            page_cache: page_cache.clone(),
        };
        let block_mmb = QtnMmb::<E, S>::init_at_most(
            context.child("block_mmb"),
            &hasher,
            block_mmb_cfg,
            MmbLocation::new(target_block_leaves),
        )
        .await
        .map_err(|e| format!("BlockMmb init_at_most({target_block_leaves}) failed: {e}"))?;

        let ct_mmb_cfg = MmbConfig {
            journal_partition: format!("{partition_prefix}-ct-mmb-journal"),
            metadata_partition: format!("{partition_prefix}-ct-mmb-meta"),
            items_per_blob: mmb_items_per_blob,
            write_buffer: write_buf,
            replay_buffer: replay_buf,
            strategy,
            page_cache: page_cache.clone(),
        };
        let ct_mmb = QtnMmb::<E, S>::init_at_most(
            context.child("ct_mmb"),
            &hasher,
            ct_mmb_cfg,
            MmbLocation::new(target_ct_leaves),
        )
        .await
        .map_err(|e| format!("CtMmb init_at_most({target_ct_leaves}) failed: {e}"))?;

        if *block_mmb.leaves() != target_block_leaves {
            return Err(format!(
                "4-pillar invariant violation: BlockMmb leaves {} != WalCommitMeta {}",
                *block_mmb.leaves(),
                target_block_leaves
            ));
        }
        if *ct_mmb.leaves() != target_ct_leaves {
            return Err(format!(
                "4-pillar invariant violation: CtMmb leaves {} != WalCommitMeta {}",
                *ct_mmb.leaves(),
                target_ct_leaves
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
                let arch = ImmutableArchive::init(
                    context.child("block_archive"),
                    ImmutableArchiveConfig {
                        metadata_partition: format!("{partition_prefix}-imm-archive-meta"),
                        freezer_table_partition: format!("{partition_prefix}-imm-freezer-table"),
                        freezer_table_initial_size: 65_536,
                        freezer_table_resize_frequency: 4,
                        freezer_table_resize_chunk_size: 8_192,
                        freezer_key_partition: format!("{partition_prefix}-imm-freezer-key"),
                        freezer_key_page_cache: page_cache,
                        freezer_value_partition: format!("{partition_prefix}-imm-freezer-val"),
                        freezer_value_target_size: 64 * 1024 * 1024,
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

        // 5. Reconcile `CommitAnchor` & roll `HeadMeta` forward if a Window-B crash interrupted
        //    execution between Step 4 (`QtnStateDb::commit`) and Step 5 (`HeadMeta::sync`).
        let commit_anchor = if let Some(wm) = wal_meta {
            let state_root_arr: [u8; 32] = db.root().into();
            let block_mmb_root_arr: [u8; 32] = block_mmb
                .root(&hasher, 0)
                .map_err(|e| format!("BlockMmb root failed: {e}"))?
                .into();
            let ct_mmb_root_arr: [u8; 32] = ct_mmb
                .root(&hasher, 0)
                .map_err(|e| format!("CtMmb root failed: {e}"))?
                .into();
            if ct_mmb_root_arr != *wm.ct_mmb_root {
                return Err("4-pillar invariant violation: CtMmb root disagrees with WalCommitMeta".into());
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
                        && a.ct_mmb_leaves == wm.ct_mmb_leaves
                        && *a.ct_mmb_root == ct_mmb_root_arr =>
                {
                    a
                }
                maybe_prev => {
                    let (header_hash, simplex_digest) = if wm.height == 0 {
                        let sd = maybe_prev
                            .filter(|p| p.height == 0)
                            .map_or([0u8; 32], |p| *p.simplex_digest);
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
                        ct_mmb_leaves: wm.ct_mmb_leaves,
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

        Ok(Self {
            db: Some(db),
            block_mmb: Some(block_mmb),
            ct_mmb: Some(ct_mmb),
            archive: Some(archive),
            head_meta: Some(head_meta),
            hasher,
            profile,
            commit_anchor,
            next_prep_token: 1,
            prepared_batches: BTreeMap::new(),
            speculative_batches: BTreeMap::new(),
        })
    }

    fn db_ref(&self) -> &QtnStateDb<E, S> {
        self.db.as_ref().expect("QtnStateDb active")
    }

    fn block_mmb_ref(&self) -> &QtnMmb<E, S> {
        self.block_mmb.as_ref().expect("BlockMmb active")
    }

    fn ct_mmb_ref(&self) -> &QtnMmb<E, S> {
        self.ct_mmb.as_ref().expect("CtMmb active")
    }

    fn archive_ref(&self) -> &BlockArchiveBackend<E> {
        self.archive.as_ref().expect("BlockArchive active")
    }

    fn head_meta_ref(&self) -> &Metadata<E, U64, Vec<u8>> {
        self.head_meta.as_ref().expect("HeadMeta active")
    }

    /// Authoritative `QtnStateDb::root()` (`state_root`).
    pub fn state_root(&self) -> Sha256Digest {
        self.db_ref().root()
    }

    /// Current `BlockMmb::root()` (`inactive_peaks = 0`).
    pub fn block_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.block_mmb_ref()
            .root(&self.hasher, 0)
            .map_err(|e| format!("BlockMmb root failed: {e}"))
    }

    pub fn block_mmb_leaves(&self) -> u64 {
        *self.block_mmb_ref().leaves()
    }

    /// Current `CtMmb::root()` (`inactive_peaks = 0`).
    pub fn ct_mmb_root(&self) -> Result<Sha256Digest, String> {
        self.ct_mmb_root_with_inactive(0)
    }

    /// `CtMmb::root()` with leading `inactive_peaks` folded into a single prefix accumulator
    /// (`RFC-002 §2.1 Pillar 1`, >100-day expired CT window folding).
    pub fn ct_mmb_root_with_inactive(&self, inactive_peaks: usize) -> Result<Sha256Digest, String> {
        self.ct_mmb_ref()
            .root(&self.hasher, inactive_peaks)
            .map_err(|e| format!("CtMmb root(inactive={inactive_peaks}) failed: {e}"))
    }

    pub fn ct_mmb_leaves(&self) -> u64 {
        *self.ct_mmb_ref().leaves()
    }

    pub fn commit_anchor(&self) -> Option<&CommitAnchor> {
        self.commit_anchor.as_ref()
    }

    pub fn genesis_static_anchor(&self) -> Result<Option<GenesisStaticAnchor>, String> {
        match self.head_meta_ref().get(&meta_genesis_key()) {
            Some(bytes) => cbor2::from_slice(bytes)
                .map(Some)
                .map_err(|e| format!("decode GenesisStaticAnchor: {e}")),
            None => Ok(None),
        }
    }

    /// Seeds height-0 genesis state into `HeadMeta` (`GenesisStaticAnchor` + height-0 `CommitAnchor`),
    /// `CtMmb` (if genesis carries pre-logged certificates), and `QtnStateDb` if the database has
    /// not yet committed any anchor. Idempotent on already-initialized stores.
    pub async fn seed_genesis_if_empty(
        &mut self,
        genesis_chain: &QuantumTrustChain,
        genesis_simplex_digest: [u8; 32],
    ) -> Result<CommitAnchor, String> {
        if let Some(existing) = &self.commit_anchor {
            return Ok(existing.clone());
        }

        let static_anchor = genesis_chain.export_genesis_static_anchor();
        let static_bytes = cbor2::to_canonical_vec(&static_anchor)
            .map_err(|e| format!("encode GenesisStaticAnchor: {e}"))?;
        {
            let mut meta = self.head_meta.take().expect("HeadMeta active");
            meta.put(meta_genesis_key(), static_bytes);
            meta = meta
                .sync()
                .await
                .map_err(|e| format!("HeadMeta genesis sync failed: {e}"))?;
            self.head_meta = Some(meta);
        }

        let full_delta = genesis_chain.export_full_state_delta();
        if !full_delta.appended_ct_records.is_empty() {
            let mmb = self.ct_mmb.take().expect("CtMmb active");
            let mut batch = mmb.new_batch();
            for rec in &full_delta.appended_ct_records {
                batch = batch.add(&self.hasher, &rec.canonical_bytes());
            }
            let merkleized = batch.merkleize(mmb.mem(), &self.hasher);
            let mmb = mmb
                .apply_batch(&merkleized)
                .map_err(|e| format!("CtMmb genesis apply_batch failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("CtMmb genesis sync failed: {e}"))?;
            self.ct_mmb = Some(mmb);
        }

        let ct_mmb_leaves = self.ct_mmb_leaves();
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();
        let wal_meta = WalCommitMeta {
            height: genesis_chain.height,
            block_mmb_leaves: 0,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
            .map_err(|e| format!("encode genesis WalCommitMeta: {e}"))?;

        let db = self.db.take().expect("QtnStateDb active");
        let mut batch = db.new_batch();
        for (k, opt_v) in full_delta.to_kv_writes()? {
            batch = batch.write(FixedBytes::new(k), opt_v);
        }
        let merkleized = batch
            .with_metadata(Some(wal_meta_bytes))
            .merkleize(&db)
            .await
            .map_err(|e| format!("QtnStateDb genesis merkleize failed: {e}"))?;
        let db = db
            .apply_batch(merkleized)
            .await
            .map_err(|e| format!("QtnStateDb genesis apply_batch failed: {e}"))?
            .commit()
            .await
            .map_err(|e| format!("QtnStateDb genesis commit failed: {e}"))?;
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
            let mut meta = self.head_meta.take().expect("HeadMeta active");
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            meta = meta
                .sync()
                .await
                .map_err(|e| format!("HeadMeta anchor sync failed: {e}"))?;
            self.head_meta = Some(meta);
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
        let Some(anchor) = self.commit_anchor.clone() else {
            return Ok(None);
        };
        if anchor.height == 0 && self.db_ref().is_empty() {
            return Ok(None);
        }
        let static_anchor = self
            .genesis_static_anchor()?
            .ok_or("corrupt store: CommitAnchor exists without GenesisStaticAnchor in HeadMeta")?;

        let mut entries: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        {
            let stream = self.db_ref().stream_range(..);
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
        let committed_height = self.commit_anchor.as_ref().map_or(0, |a| a.height);
        let committed_digest = self
            .commit_anchor
            .as_ref()
            .map_or([0u8; 32], |a| *a.simplex_digest);

        let (mut qmdb_unmerkleized, mut ct_unmerkleized, parent_block_mmb_batch, block_mmb_root_arr) =
            if height == committed_height + 1 && parent_simplex_digest == committed_digest {
                let b_root: [u8; 32] = self.block_mmb_root()?.into();
                let ct_base = merkle_batch::MerkleizedBatch::from_mem_with_strategy(
                    self.ct_mmb_ref().mem(),
                    self.ct_mmb_ref().strategy().clone(),
                );
                (self.db_ref().new_batch(), ct_base.new_batch(), None, b_root)
            } else if let Some(parent) = self.speculative_batches.get(&parent_simplex_digest) {
                if parent.height + 1 != height {
                    return Err(format!(
                        "speculative parent height mismatch: parent {} vs child {}",
                        parent.height, height
                    ));
                }
                let b_root: [u8; 32] = parent
                    .post_block_mmb_batch
                    .root(&self.hasher, 0)
                    .map_err(|e| format!("speculative parent BlockMmb root failed: {e}"))?
                    .into();
                (
                    parent.qmdb_batch.new_batch::<Sha256>(),
                    parent.ct_mmb_batch.new_batch(),
                    Some(Arc::clone(&parent.post_block_mmb_batch)),
                    b_root,
                )
            } else if height == committed_height + 1 {
                // Fallback when height == 1 on a store opened without an explicit genesis digest match.
                let b_root: [u8; 32] = self.block_mmb_root()?.into();
                let ct_base = merkle_batch::MerkleizedBatch::from_mem_with_strategy(
                    self.ct_mmb_ref().mem(),
                    self.ct_mmb_ref().strategy().clone(),
                );
                (self.db_ref().new_batch(), ct_base.new_batch(), None, b_root)
            } else {
                return Err(format!(
                    "missing speculative or committed parent {} for height #{} (committed #{})",
                    hex::encode(parent_simplex_digest),
                    height,
                    committed_height
                ));
            };

        let has_ct_appends = !delta.appended_ct_records.is_empty();
        for rec in &delta.appended_ct_records {
            ct_unmerkleized = ct_unmerkleized.add(&self.hasher, &rec.canonical_bytes());
        }
        let ct_mmb_batch = ct_unmerkleized.merkleize(self.ct_mmb_ref().mem(), &self.hasher);
        let ct_mmb_leaves = *ct_mmb_batch.leaves();
        let ct_mmb_root_arr: [u8; 32] = ct_mmb_batch
            .root(&self.hasher, 0)
            .map_err(|e| format!("speculative CtMmb root failed: {e}"))?
            .into();

        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves: height,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
            .map_err(|e| format!("encode speculative WalCommitMeta: {e}"))?;

        for (k, opt_v) in delta.to_kv_writes()? {
            qmdb_unmerkleized = qmdb_unmerkleized.write(FixedBytes::new(k), opt_v);
        }
        let qmdb_batch = qmdb_unmerkleized
            .with_metadata(Some(wal_meta_bytes))
            .merkleize(self.db_ref())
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
                ct_mmb_batch,
                has_ct_appends,
                parent_block_mmb_batch,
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

    /// Phase 2 of the speculative consensus pipeline (`RFC-002 §4.1`):
    /// binds the sealed `(simplex_digest, header_hash)` to `prep_token` so descendant proposals
    /// can chain onto it and `commit_block` can commit it directly without re-hashing.
    pub fn register_speculative_block(
        &mut self,
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
    ) -> Result<(), String> {
        let Some(prep) = self.prepared_batches.remove(&prep_token) else {
            return Err(format!("unknown speculative prep_token {prep_token}"));
        };
        let _ = prep.parent_simplex_digest;
        let block_unmerkleized = match prep.parent_block_mmb_batch {
            Some(parent_b) => parent_b.new_batch(),
            None => merkle_batch::MerkleizedBatch::from_mem_with_strategy(
                self.block_mmb_ref().mem(),
                self.block_mmb_ref().strategy().clone(),
            )
            .new_batch(),
        };
        let post_block_mmb_batch = block_unmerkleized
            .add(&self.hasher, &header_hash)
            .merkleize(self.block_mmb_ref().mem(), &self.hasher);

        self.speculative_batches.insert(
            simplex_digest,
            RegisteredSpeculativeBatch {
                height: prep.height,
                header_hash,
                qmdb_batch: prep.qmdb_batch,
                ct_mmb_batch: prep.ct_mmb_batch,
                has_ct_appends: prep.has_ct_appends,
                post_block_mmb_batch,
            },
        );
        Ok(())
    }

    /// Executes the 5-step atomic commit across `BlockMmb`, `CtMmb`, `BlockArchive`, `QtnStateDb`
    /// (the authoritative WAL Commit Point), and `HeadMeta`, plus periodic `sync_boundary` pruning
    /// (`RFC-002 §5.2`).
    ///
    /// Reuses the cached speculative `MerkleizedBatch` when available (zero re-merkleization!).
    pub async fn commit_block(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<StorageCommitSummary, String> {
        let blk = finalized.ledger_block;
        let height = blk.height;
        let hdr = blk.header_hash();

        // Idempotent guard if an already-committed block is re-delivered.
        if let Some(anchor) = &self.commit_anchor {
            if height <= anchor.height {
                return Ok(StorageCommitSummary {
                    height: anchor.height,
                    state_root: self.state_root(),
                    block_mmb_root: self.block_mmb_root()?,
                    block_mmb_leaves: self.block_mmb_leaves(),
                    ct_mmb_root: self.ct_mmb_root()?,
                    ct_mmb_leaves: self.ct_mmb_leaves(),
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

        let cached = self
            .speculative_batches
            .remove(&finalized.simplex_digest)
            .filter(|c| {
                c.height == height
                    && c.header_hash == hdr
                    && self.db_ref().validate_batch(&c.qmdb_batch).is_ok()
            });

        // =====================================================================
        // Step 1: Append finalized `header_hash` (`leaf_idx = H - 1`) to `BlockMmb` & sync.
        // =====================================================================
        let block_leaf_idx = {
            let mmb = self.block_mmb.take().expect("BlockMmb active");
            let leaf_idx = *mmb.leaves();
            let mmb = if let Some(ref c) = cached {
                mmb.apply_batch(&c.post_block_mmb_batch)
                    .map_err(|e| format!("BlockMmb cached apply_batch failed: {e}"))?
            } else {
                let batch = mmb
                    .new_batch()
                    .add(&self.hasher, &hdr)
                    .merkleize(mmb.mem(), &self.hasher);
                mmb.apply_batch(&batch)
                    .map_err(|e| format!("BlockMmb apply_batch failed: {e}"))?
            };
            let mmb = mmb
                .sync()
                .await
                .map_err(|e| format!("BlockMmb sync failed: {e}"))?;
            self.block_mmb = Some(mmb);
            leaf_idx
        };

        // =====================================================================
        // Step 2: Append ordered `delta.appended_ct_records` to `CtMmb` & sync.
        // =====================================================================
        if !delta.appended_ct_records.is_empty() {
            let mmb = self.ct_mmb.take().expect("CtMmb active");
            let mmb = match cached.as_ref().filter(|c| c.has_ct_appends) {
                Some(c) => mmb
                    .apply_batch(&c.ct_mmb_batch)
                    .map_err(|e| format!("CtMmb cached apply_batch failed: {e}"))?,
                None => {
                    let mut batch = mmb.new_batch();
                    for rec in &delta.appended_ct_records {
                        batch = batch.add(&self.hasher, &rec.canonical_bytes());
                    }
                    let merkleized = batch.merkleize(mmb.mem(), &self.hasher);
                    mmb.apply_batch(&merkleized)
                        .map_err(|e| format!("CtMmb apply_batch failed: {e}"))?
                }
            };
            let mmb = mmb
                .sync()
                .await
                .map_err(|e| format!("CtMmb sync failed: {e}"))?;
            self.ct_mmb = Some(mmb);
        }

        let block_mmb_leaves = self.block_mmb_leaves();
        let block_mmb_root = self.block_mmb_root()?;
        let ct_mmb_leaves = self.ct_mmb_leaves();
        let ct_mmb_root = self.ct_mmb_root()?;
        let ct_mmb_root_arr: [u8; 32] = ct_mmb_root.into();

        // =====================================================================
        // Step 3: Write `StoredBlockRecord` to `BlockArchive` (dual-indexed by `H` & `simplex_digest`) & sync.
        // =====================================================================
        let rec = StoredBlockRecord {
            summary: blk.to_summary("simplex-finalized"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        {
            let arch = self.archive.take().expect("BlockArchive active");
            let arch = arch
                .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
                .await
                .map_err(|e| format!("BlockArchive put #{height} failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("BlockArchive sync #{height} failed: {e}"))?;
            self.archive = Some(arch);
        }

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
                };
                let wal_meta_bytes = cbor2::to_canonical_vec(&wal_meta)
                    .map_err(|e| format!("encode WalCommitMeta: {e}"))?;
                let mut batch = self.db_ref().new_batch();
                for (k, opt_v) in delta.to_kv_writes()? {
                    batch = batch.write(FixedBytes::new(k), opt_v);
                }
                batch
                    .with_metadata(Some(wal_meta_bytes))
                    .merkleize(self.db_ref())
                    .await
                    .map_err(|e| format!("QtnStateDb merkleize failed: {e}"))?
            }
        };

        let mut db = self.db.take().expect("QtnStateDb active");
        db = db
            .apply_batch(qmdb_batch)
            .await
            .map_err(|e| format!("QtnStateDb apply_batch #{height} failed: {e}"))?
            .commit()
            .await
            .map_err(|e| format!("QtnStateDb commit #{height} failed: {e}"))?;
        let state_root = db.root();
        let state_root_arr: [u8; 32] = state_root.into();

        // =====================================================================
        // Step 5: Mirror `CommitAnchor` into `HeadMeta` & run periodic `sync_boundary` pruning.
        // =====================================================================
        let prune_interval = self.profile.prune_interval_blocks();
        if height.is_multiple_of(prune_interval) {
            let boundary = db.sync_boundary();
            if *boundary > 0 {
                db = db
                    .prune(boundary)
                    .await
                    .map_err(|e| format!("QtnStateDb prune({boundary:?}) failed: {e}"))?;
            }
            if let ArchiveMode::ValidatorPrunable { retention_blocks } = self.profile.archive_mode() {
                if height > retention_blocks {
                    let arch = self.archive.take().expect("BlockArchive active");
                    let arch = arch
                        .prune_if_supported(height - retention_blocks)
                        .await
                        .map_err(|e| format!("BlockArchive prune failed: {e}"))?;
                    self.archive = Some(arch);
                }
            }
        }
        self.db = Some(db);

        // Evict stale speculative sibling batches at or below `height`.
        self.speculative_batches.retain(|_, b| b.height > height);
        self.prepared_batches.retain(|_, b| b.height > height);

        let block_mmb_root_arr: [u8; 32] = block_mmb_root.into();
        let anchor = CommitAnchor {
            height,
            header_hash: ByteArray::new(hdr),
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            state_root: ByteArray::new(state_root_arr),
            block_mmb_leaves,
            block_mmb_root: ByteArray::new(block_mmb_root_arr),
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let anchor_bytes =
            cbor2::to_canonical_vec(&anchor).map_err(|e| format!("encode CommitAnchor: {e}"))?;
        {
            let mut meta = self.head_meta.take().expect("HeadMeta active");
            meta.put(meta_commit_anchor_key(), anchor_bytes);
            meta = meta
                .sync()
                .await
                .map_err(|e| format!("HeadMeta sync #{height} failed: {e}"))?;
            self.head_meta = Some(meta);
        }
        self.commit_anchor = Some(anchor);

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

    /// Single-hop historical block lookup by height (`Identifier::Index(height)`).
    pub async fn get_block_record(&self, height: u64) -> Result<Option<StoredBlockRecord>, String> {
        self.archive_ref()
            .get_by_index(height)
            .await
            .map_err(|e| format!("BlockArchive get(#{height}) failed: {e}"))
    }

    /// Single-hop historical block lookup by Simplex digest (`Identifier::Key(&FixedBytes<32>)`).
    pub async fn get_block_record_by_simplex_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<StoredBlockRecord>, String> {
        self.archive_ref()
            .get_by_key(&FixedBytes::new(*digest))
            .await
            .map_err(|e| format!("BlockArchive get(key) failed: {e}"))
    }

    /// Returns `(current_end, next_start)` gap around `from_height` for `CH_BACKFILL` sync.
    pub fn next_archive_gap(&self, from_height: u64) -> (Option<u64>, Option<u64>) {
        self.archive_ref().next_gap(from_height)
    }

    /// Returns up to `max_items` missing block heights starting at `from_height`.
    pub fn missing_archive_heights(&self, from_height: u64, max_items: usize) -> Vec<u64> {
        self.archive_ref().missing_items(from_height, max_items)
    }

    pub async fn get_raw_state(&self, state_key: &[u8; 32]) -> Result<Option<Vec<u8>>, String> {
        self.db_ref()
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
        let key_fb = FixedBytes::new(*state_key);
        let root = self.state_root();
        if let Some(_existing) = self
            .db_ref()
            .get(&key_fb)
            .await
            .map_err(|e| format!("QtnStateDb get before proof failed: {e}"))?
        {
            let (proof, value) = self
                .db_ref()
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
            let proof = self
                .db_ref()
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

    /// Generates an `O(log N)` `BlockMmb` inclusion proof for finalized block leaf `leaf_idx` (`height - 1`).
    pub async fn prove_block_inclusion(&self, leaf_idx: u64) -> Result<QtnMmbProof, String> {
        self.block_mmb_ref()
            .proof(&self.hasher, MmbLocation::new(leaf_idx), 0)
            .await
            .map_err(|e| format!("BlockMmb proof({leaf_idx}) failed: {e}"))
    }

    /// Generates an `O(log N)` `CtMmb` inclusion proof for CT leaf `leaf_idx`.
    pub async fn prove_ct_inclusion(&self, leaf_idx: u64) -> Result<QtnMmbProof, String> {
        self.prove_ct_inclusion_with_inactive(leaf_idx, 0).await
    }

    pub async fn prove_ct_inclusion_with_inactive(
        &self,
        leaf_idx: u64,
        inactive_peaks: usize,
    ) -> Result<QtnMmbProof, String> {
        self.ct_mmb_ref()
            .proof(&self.hasher, MmbLocation::new(leaf_idx), inactive_peaks)
            .await
            .map_err(|e| format!("CtMmb proof({leaf_idx}, inactive={inactive_peaks}) failed: {e}"))
    }

    /// Verifies a `BlockMmb` or `CtMmb` inclusion proof (`Bagging::BackwardFold`) against `root`.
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
        let hasher: MmbHasher<Sha256> = MmbHasher::new(Bagging::BackwardFold);
        if proof.inactive_peaks != inactive_peaks {
            return false;
        }
        proof.verify_element_inclusion(&hasher, MmbLocation::new(leaf_idx), leaf_bytes, root)
    }

    /// Test-only fault-injection helper (`RFC-002 §5.3 Window A`): executes Steps 1–3
    /// (`BlockMmb` + `CtMmb` + `BlockArchive` synced on disk) and deliberately halts BEFORE
    /// Step 4 (`QtnStateDb::commit`), leaving `BlockMmb`, `CtMmb`, and `BlockArchive` ahead of
    /// `QtnStateDb`'s authoritative `WalCommitMeta`.
    #[cfg(test)]
    pub(crate) async fn simulate_window_a_partial_commit(
        &mut self,
        finalized: FinalizedBlockArchive<'_>,
        delta: &StateDelta,
    ) -> Result<(), String> {
        let blk = finalized.ledger_block;
        let height = blk.height;
        let hdr = blk.header_hash();

        let block_leaf_idx = {
            let mmb = self.block_mmb.take().expect("BlockMmb active");
            let leaf_idx = *mmb.leaves();
            let batch = mmb
                .new_batch()
                .add(&self.hasher, &hdr)
                .merkleize(mmb.mem(), &self.hasher);
            let mmb = mmb
                .apply_batch(&batch)
                .map_err(|e| format!("Window A BlockMmb apply failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("Window A BlockMmb sync failed: {e}"))?;
            self.block_mmb = Some(mmb);
            leaf_idx
        };

        if !delta.appended_ct_records.is_empty() {
            let mmb = self.ct_mmb.take().expect("CtMmb active");
            let mut batch = mmb.new_batch();
            for rec in &delta.appended_ct_records {
                batch = batch.add(&self.hasher, &rec.canonical_bytes());
            }
            let merkleized = batch.merkleize(mmb.mem(), &self.hasher);
            let mmb = mmb
                .apply_batch(&merkleized)
                .map_err(|e| format!("Window A CtMmb apply failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("Window A CtMmb sync failed: {e}"))?;
            self.ct_mmb = Some(mmb);
        }

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-a-uncommitted"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.archive.take().expect("BlockArchive active");
        let arch = arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
            .map_err(|e| format!("Window A BlockArchive put failed: {e}"))?
            .sync()
            .await
            .map_err(|e| format!("Window A BlockArchive sync failed: {e}"))?;
        self.archive = Some(arch);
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
        let blk = finalized.ledger_block;
        let height = blk.height;
        let hdr = blk.header_hash();

        let block_leaf_idx = {
            let mmb = self.block_mmb.take().expect("BlockMmb active");
            let leaf_idx = *mmb.leaves();
            let batch = mmb
                .new_batch()
                .add(&self.hasher, &hdr)
                .merkleize(mmb.mem(), &self.hasher);
            let mmb = mmb
                .apply_batch(&batch)
                .map_err(|e| format!("Window B BlockMmb apply failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("Window B BlockMmb sync failed: {e}"))?;
            self.block_mmb = Some(mmb);
            leaf_idx
        };

        if !delta.appended_ct_records.is_empty() {
            let mmb = self.ct_mmb.take().expect("CtMmb active");
            let mut batch = mmb.new_batch();
            for rec in &delta.appended_ct_records {
                batch = batch.add(&self.hasher, &rec.canonical_bytes());
            }
            let merkleized = batch.merkleize(mmb.mem(), &self.hasher);
            let mmb = mmb
                .apply_batch(&merkleized)
                .map_err(|e| format!("Window B CtMmb apply failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("Window B CtMmb sync failed: {e}"))?;
            self.ct_mmb = Some(mmb);
        }

        let block_mmb_leaves = self.block_mmb_leaves();
        let ct_mmb_leaves = self.ct_mmb_leaves();
        let ct_mmb_root_arr: [u8; 32] = self.ct_mmb_root()?.into();

        let rec = StoredBlockRecord {
            summary: blk.to_summary("window-b-committed"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmb_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let arch = self.archive.take().expect("BlockArchive active");
        let arch = arch
            .put(height, FixedBytes::new(finalized.simplex_digest), &rec)
            .await
            .map_err(|e| format!("Window B BlockArchive put failed: {e}"))?
            .sync()
            .await
            .map_err(|e| format!("Window B BlockArchive sync failed: {e}"))?;
        self.archive = Some(arch);

        let wal_meta = WalCommitMeta {
            height,
            block_mmb_leaves,
            ct_mmb_leaves,
            ct_mmb_root: ByteArray::new(ct_mmb_root_arr),
        };
        let wal_meta_bytes =
            cbor2::to_canonical_vec(&wal_meta).map_err(|e| format!("encode WalCommitMeta: {e}"))?;
        let mut batch = self.db_ref().new_batch();
        for (k, opt_v) in delta.to_kv_writes()? {
            batch = batch.write(FixedBytes::new(k), opt_v);
        }
        let merkleized = batch
            .with_metadata(Some(wal_meta_bytes))
            .merkleize(self.db_ref())
            .await
            .map_err(|e| format!("Window B QtnStateDb merkleize failed: {e}"))?;
        let db = self.db.take().expect("QtnStateDb active");
        let db = db
            .apply_batch(merkleized)
            .await
            .map_err(|e| format!("Window B QtnStateDb apply failed: {e}"))?
            .commit()
            .await
            .map_err(|e| format!("Window B QtnStateDb commit failed: {e}"))?;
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
        p2p_node::{spawn_replica_tcp_daemon, NetworkedP2pCluster},
        pq_vetkd::run_pq_vetkd_dkg,
        shamir::setup_pairwise_prf_network,
        smt_ct::{cert_smt_key, CertLifecycleStatus, CtCertRecord},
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
            qtn_core::smt_ct::SparseMerklePkiTree::new(),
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
            let serial = vec![0x01, 0x02, 0x03, 0x04];
            let smt_key = cert_smt_key(&chain.ica_ski, &serial);
            let ct_rec = CtCertRecord {
                serial_bytes: serial.clone().into(),
                subject_dn: "CN=storage.qtn.network".into(),
                spki_sha256: ByteArray::new([0x33; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 10_000,
                status: CertLifecycleStatus::Active,
            };
            let sys_ops = vec![
                SystemOp::UpsertCertRecord {
                    record_key: ByteArray::new(smt_key),
                    record: ct_rec.clone(),
                    height: 1,
                },
                SystemOp::SetCertOwner {
                    serial_be: serial.into(),
                    owner: alice,
                },
            ];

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
            let digest1 = [0xB1; 32];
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

            // Verify BlockMmb & CtMmb BackwardFold inclusion proofs!
            let b_proof = store.prove_block_inclusion(0).await.unwrap();
            assert!(
                QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                    &b_proof,
                    0,
                    &blk1.header_hash(),
                    &summary1.block_mmb_root,
                )
            );
            let ct_proof = store.prove_ct_inclusion(0).await.unwrap();
            assert!(
                QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                    &ct_proof,
                    0,
                    &ct_rec.canonical_bytes(),
                    &summary1.ct_mmb_root,
                )
            );

            // Single-hop BlockArchive lookups by height & Simplex digest!
            let by_h = store.get_block_record(1).await.unwrap().unwrap();
            let by_d = store
                .get_block_record_by_simplex_digest(&digest1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(by_h, by_d);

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
        });
    }
}
