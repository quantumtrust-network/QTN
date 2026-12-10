//! Authenticated Persistent Storage Engine on Commonware `QMDB` & `MMR` (`RFC-001` §4.1).
//!
//! Generic over any Commonware storage runtime `E: commonware_storage::Context`, allowing the
//! exact same storage code to run on `commonware_runtime::tokio` in production (`qtn-validator`)
//! and on `commonware_runtime::deterministic` in the Byzantine chaos simulator with full crash &
//! cold-restart reproducibility:
//!
//! - **QMDB (`qmdb::any::unordered::variable::Db`)**: persists accounts, certificate ownership,
//!   identity registry bindings, L2 signer registrations, committee epochs, slashing ledger entries,
//!   finalized block records (the full Simplex block plus its `ML-DSA-65` finality certificate,
//!   indexed by height and by Simplex digest), and canonical ledger checkpoints under an
//!   authenticated Merkle root.
//! - **Block Archive MMR (`mmr::full::Mmr`)**: append-only Merkle Mountain Range committing every
//!   finalized block header hash with succinct `O(log N)` inclusion proofs.
//! - **Certificate Transparency MMR (`mmr::full::Mmr`)**: append-only dense CT leaf history
//!   directly preparing Track A for IETF PLANTS append-only dense MTC migration.

use cbor2::Cbor;
use commonware_cryptography::{sha256::Digest as Sha256Digest, Hasher as _, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::{buffer::paged::CacheRef, Spawner, Supervisor};
use commonware_storage::{
    journal::{authenticated, contiguous::variable::Config as VariableJournalConfig},
    merkle::{Bagging::ForwardFold, Proof as MerkleProof},
    mmr::{
        self,
        full::{Config as MmrConfig, Mmr},
        Location as MmrLocation, StandardHasher as MmrHasher,
    },
    qmdb::any::unordered::variable::{Config as QmdbConfig, Db as QmdbVariableDb},
    translator::TwoCap,
    Context as StorageContext,
};
use commonware_utils::{NZU16, NZU64, NZUsize};
use qtn_core::{
    account_id::AccountId,
    block::{FinalizedBlockSummary, FinalizedPublicBlock},
    chain_kernel::{ChainLedgerSnapshot, PasskeyAccountState, QuantumTrustChain},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot},
    identity::IdentityRegistration,
    stable_codec::{from_compact_slice, to_canonical_compact_vec},
};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeSet;
use std::num::{NonZeroU16, NonZeroUsize};

const QMDB_PAGE_SIZE: NonZeroU16 = NZU16!(4096);
const QMDB_PAGE_CACHE_PAGES: NonZeroUsize = NZUsize!(256);
const QMDB_MAX_VALUE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per record (supports full snapshots + certs)

/// Concrete variable-value authenticated QMDB type specialized over Commonware MMR + SHA-256.
pub type QtnQmdb<E> =
    QmdbVariableDb<mmr::Family, E, Sha256Digest, Vec<u8>, Sha256, TwoCap, Sequential>;

/// Concrete journal-backed append-only MMR type specialized over SHA-256.
pub type QtnMmr<E> = Mmr<E, Sha256Digest, Sequential>;

/// Concrete MMR inclusion proof type for block archive & dense CT history.
pub type QtnMmrProof = MerkleProof<mmr::Family, Sha256Digest>;

/// Canonical head pointer persisted inside QMDB under [`meta_head_key`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct QmdbHeadMetadata {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 4)]
    pub block_state_root: ByteArray<32>,
    #[cbor(key = 5)]
    pub block_mmr_leaves: u64,
    #[cbor(key = 6)]
    pub ct_mmr_leaves: u64,
    /// Simplex digest of the finalized block this checkpoint was taken at: the anchor a
    /// restarted validator verifies later blocks on top of.
    #[cbor(key = 7)]
    pub simplex_digest: ByteArray<32>,
}

/// Durable finalized block archive entry stored in QMDB, indexed by height (and by Simplex digest
/// through [`simplex_digest_key`]).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredBlockRecord {
    #[cbor(key = 1)]
    pub summary: FinalizedBlockSummary,
    /// Encoded `MlDsa65Certificate` of the Simplex finalization that committed this block.
    #[cbor(key = 2)]
    pub simplex_finality_cert: ByteBuf,
    #[cbor(key = 3)]
    pub block_mmr_leaf_index: u64,
    #[cbor(key = 4)]
    pub simplex_digest: ByteArray<32>,
    /// Canonical CBOR of the full Simplex block (served to lagging peers and RPC clients).
    #[cbor(key = 5)]
    pub simplex_block: ByteBuf,
    /// Simplex digest the certificate finalizes: this block, or a descendant whose finalization
    /// committed it as an ancestor.
    #[cbor(key = 6)]
    pub certified_digest: ByteArray<32>,
}

/// A finalized Simplex block to archive together with the ledger state it produced.
pub struct FinalizedBlockArchive<'a> {
    pub ledger_block: &'a FinalizedPublicBlock,
    pub simplex_digest: [u8; 32],
    /// Canonical CBOR of the Simplex block.
    pub simplex_block: &'a [u8],
    /// Encoded `MlDsa65Certificate` of the finalization that committed the block.
    pub certificate: &'a [u8],
    /// Simplex digest `certificate` finalizes (this block or a descendant).
    pub certified_digest: [u8; 32],
}

/// Summary returned after committing a finalized block & state transition to QMDB + MMRs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QmdbCommitSummary {
    pub height: u64,
    pub qmdb_root: Sha256Digest,
    pub block_mmr_root: Sha256Digest,
    pub block_mmr_leaves: u64,
    pub ct_mmr_root: Sha256Digest,
    pub ct_mmr_leaves: u64,
}

/// Domain-separated QMDB key helpers.
pub fn acct_key(id: AccountId) -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-ACCT-V1|", id.as_bytes()])
}

pub fn cert_owner_key(serial_be: &[u8]) -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-CERT-OWNER-V1|", serial_be])
}

pub fn identity_key(uri: &str) -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-IDENT-V1|", uri.as_bytes()])
}

pub fn committee_key(slot: ThresholdKeySlot) -> Sha256Digest {
    let tag = [slot.tag_byte()];
    Sha256::hash(&[b"QTN-QMDB-COMMITTEE-V1|", &tag])
}

pub fn l2_signer_key(id: AccountId) -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-L2-SIGNER-V1|", id.as_bytes()])
}

pub fn slash_ledger_key(
    slot: ThresholdKeySlot,
    bundle_id: u64,
    slot_idx: u32,
    acct: AccountId,
) -> Sha256Digest {
    let tag = [slot.tag_byte()];
    let bid = bundle_id.to_be_bytes();
    let sidx = slot_idx.to_be_bytes();
    Sha256::hash(&[b"QTN-QMDB-SLASH-V1|", &tag, &bid, &sidx, acct.as_bytes()])
}

pub fn block_body_key(height: u64) -> Sha256Digest {
    let h = height.to_be_bytes();
    Sha256::hash(&[b"QTN-QMDB-BLOCK-V1|", &h])
}

/// Index key mapping a finalized block's Simplex digest to its height (`u64` big-endian).
pub fn simplex_digest_key(digest: &[u8; 32]) -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-SIMPLEX-DIGEST-V1|", digest])
}

pub fn meta_head_key() -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-META-HEAD-V1|"])
}

pub fn snapshot_checkpoint_key() -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-SNAPSHOT-CHECKPOINT-V1|"])
}

pub fn ct_leaf_index_key() -> Sha256Digest {
    Sha256::hash(&[b"QTN-QMDB-CT-SEEN-KEYS-V1|"])
}

/// Unified Commonware `QMDB` + dual `MMR` (block archive + append-only CT log) storage engine.
pub struct QtnQmdbMmrStore<E: StorageContext> {
    db: Option<QtnQmdb<E>>,
    block_mmr: Option<QtnMmr<E>>,
    ct_mmr: Option<QtnMmr<E>>,
    hasher: MmrHasher<Sha256>,
    /// Tracks which SMT-CT certificate keys have already been appended to `ct_mmr`.
    archived_ct_keys: BTreeSet<[u8; 32]>,
}

impl<E: StorageContext + Supervisor + Spawner> QtnQmdbMmrStore<E> {
    /// Opens or initializes QMDB + Block Archive MMR + Certificate Transparency MMR under
    /// `partition_prefix`. Survives unclean crashes and cold restarts cleanly.
    pub async fn open(context: E, partition_prefix: &str) -> Result<Self, String> {
        let page_cache = CacheRef::new(QMDB_PAGE_SIZE, QMDB_PAGE_CACHE_PAGES);
        let qmdb_cfg = QmdbConfig {
            merkle: authenticated::Config {
                partition: format!("{partition_prefix}-qmdb-merkle"),
                replay_buffer: NZUsize!(64 * 1024),
                strategy: Sequential,
                resident_height: Default::default(),
            },
            log: VariableJournalConfig {
                partition: format!("{partition_prefix}-qmdb-log"),
                items_per_section: NZU64!(1024),
                write_buffer: NZUsize!(64 * 1024),
                replay_buffer: NZUsize!(64 * 1024),
                compression: None,
                codec_config: ((), ((0..=QMDB_MAX_VALUE_BYTES).into(), ())),
                page_cache: page_cache.clone(),
            },
            translator: TwoCap,
            init_cache: Some(NZUsize!(4096)),
            init_buffer: NZUsize!(1024 * 1024),
            init_concurrency: NZUsize!(1),
        };
        let db = QtnQmdb::init(context.child("qmdb"), qmdb_cfg, None)
            .await
            .map_err(|e| format!("QMDB init failed: {e}"))?;

        let hasher: MmrHasher<Sha256> = MmrHasher::new(ForwardFold);
        let block_mmr_cfg = MmrConfig {
            journal_partition: format!("{partition_prefix}-block-mmr-journal"),
            metadata_partition: format!("{partition_prefix}-block-mmr-meta"),
            items_per_blob: NZU64!(1024),
            write_buffer: NZUsize!(64 * 1024),
            replay_buffer: NZUsize!(64 * 1024),
            strategy: Sequential,
            page_cache: page_cache.clone(),
        };
        let block_mmr = Mmr::init(context.child("block_mmr"), &hasher, block_mmr_cfg)
            .await
            .map_err(|e| format!("Block MMR init failed: {e}"))?;

        let ct_mmr_cfg = MmrConfig {
            journal_partition: format!("{partition_prefix}-ct-mmr-journal"),
            metadata_partition: format!("{partition_prefix}-ct-mmr-meta"),
            items_per_blob: NZU64!(1024),
            write_buffer: NZUsize!(64 * 1024),
            replay_buffer: NZUsize!(64 * 1024),
            strategy: Sequential,
            page_cache,
        };
        let ct_mmr = Mmr::init(context.child("ct_mmr"), &hasher, ct_mmr_cfg)
            .await
            .map_err(|e| format!("CT MMR init failed: {e}"))?;

        let archived_ct_keys: BTreeSet<[u8; 32]> = match db
            .get(&ct_leaf_index_key())
            .await
            .map_err(|e| format!("QMDB read ct_leaf_index failed: {e}"))?
        {
            Some(bytes) => {
                let raw: Vec<ByteArray<32>> = cbor2::from_slice(&bytes)
                    .map_err(|e| format!("decode archived_ct_keys failed: {e}"))?;
                raw.into_iter().map(|b| *b).collect()
            }
            None => BTreeSet::new(),
        };

        Ok(Self {
            db: Some(db),
            block_mmr: Some(block_mmr),
            ct_mmr: Some(ct_mmr),
            hasher,
            archived_ct_keys,
        })
    }

    fn db_ref(&self) -> &QtnQmdb<E> {
        self.db.as_ref().expect("QMDB active")
    }

    fn block_mmr_ref(&self) -> &QtnMmr<E> {
        self.block_mmr.as_ref().expect("block MMR active")
    }

    fn ct_mmr_ref(&self) -> &QtnMmr<E> {
        self.ct_mmr.as_ref().expect("CT MMR active")
    }

    /// Returns the authenticated QMDB operations root digest.
    pub fn qmdb_root(&self) -> Sha256Digest {
        self.db_ref().root()
    }

    /// Returns the current Block Archive MMR root digest.
    pub fn block_mmr_root(&self) -> Result<Sha256Digest, String> {
        self.block_mmr_ref()
            .root(&self.hasher, 0)
            .map_err(|e| format!("block MMR root failed: {e}"))
    }

    /// Returns the number of finalized blocks archived in the Block MMR.
    pub fn block_mmr_leaves(&self) -> u64 {
        *self.block_mmr_ref().leaves()
    }

    /// Returns the current Certificate Transparency MMR root digest.
    pub fn ct_mmr_root(&self) -> Result<Sha256Digest, String> {
        self.ct_mmr_ref()
            .root(&self.hasher, 0)
            .map_err(|e| format!("CT MMR root failed: {e}"))
    }

    /// Returns the number of CT certificate leaves archived in the CT MMR.
    pub fn ct_mmr_leaves(&self) -> u64 {
        *self.ct_mmr_ref().leaves()
    }

    /// Generates an `O(log N)` MMR inclusion proof for historical block leaf `leaf_idx`.
    pub async fn prove_block_inclusion(&self, leaf_idx: u64) -> Result<QtnMmrProof, String> {
        self.block_mmr_ref()
            .proof(&self.hasher, MmrLocation::new(leaf_idx), 0)
            .await
            .map_err(|e| format!("block MMR proof failed: {e}"))
    }

    /// Generates an `O(log N)` MMR inclusion proof for append-only CT leaf `leaf_idx`.
    pub async fn prove_ct_inclusion(&self, leaf_idx: u64) -> Result<QtnMmrProof, String> {
        self.ct_mmr_ref()
            .proof(&self.hasher, MmrLocation::new(leaf_idx), 0)
            .await
            .map_err(|e| format!("CT MMR proof failed: {e}"))
    }

    /// Verifies an MMR inclusion proof against `root` for raw `leaf_bytes` at `leaf_idx`.
    pub fn verify_mmr_inclusion(
        proof: &QtnMmrProof,
        leaf_idx: u64,
        leaf_bytes: &[u8],
        root: &Sha256Digest,
    ) -> bool {
        let hasher: MmrHasher<Sha256> = MmrHasher::new(ForwardFold);
        proof.verify_element_inclusion(&hasher, MmrLocation::new(leaf_idx), leaf_bytes, root)
    }

    /// Atomically persists the full `QuantumTrustChain` state (accounts, certificate owners,
    /// identity bindings, L2 signers, committee epochs, slashing ledger, canonical snapshot
    /// checkpoint) to QMDB, archives the finalized block (by height and Simplex digest), appends
    /// its header hash to the Block MMR, and appends any newly issued CT records to the
    /// append-only CT MMR.
    pub async fn commit_ledger_state(
        &mut self,
        chain: &QuantumTrustChain,
        finalized: FinalizedBlockArchive<'_>,
    ) -> Result<QmdbCommitSummary, String> {
        let blk = finalized.ledger_block;

        // 1. Append finalized block hash to the Block Archive MMR (and sync).
        let block_leaf_idx = {
            let mmr = self.block_mmr.take().expect("block MMR active");
            let leaf_idx = *mmr.leaves();
            let hdr = blk.header_hash();
            let batch = mmr
                .new_batch()
                .add(&self.hasher, &hdr)
                .merkleize(mmr.mem(), &self.hasher);
            let mmr = mmr
                .apply_batch(&batch)
                .map_err(|e| format!("block MMR apply_batch failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("block MMR sync failed: {e}"))?;
            self.block_mmr = Some(mmr);
            leaf_idx
        };

        // 2. Append any newly logged CT records to the append-only CT MMR.
        let mut new_ct_keys = Vec::new();
        for (smt_key, rec) in &chain.smt_ct.records {
            if !self.archived_ct_keys.contains(smt_key) {
                let rec_cbor = cbor2::to_canonical_vec(rec)
                    .map_err(|e| format!("encode CT record failed: {e}"))?;
                new_ct_keys.push((*smt_key, rec_cbor));
            }
        }
        if !new_ct_keys.is_empty() {
            let mmr = self.ct_mmr.take().expect("CT MMR active");
            let mut batch = mmr.new_batch();
            for (_k, bytes) in &new_ct_keys {
                batch = batch.add(&self.hasher, bytes);
            }
            let merkleized = batch.merkleize(mmr.mem(), &self.hasher);
            let mmr = mmr
                .apply_batch(&merkleized)
                .map_err(|e| format!("CT MMR apply_batch failed: {e}"))?
                .sync()
                .await
                .map_err(|e| format!("CT MMR sync failed: {e}"))?;
            self.ct_mmr = Some(mmr);
            for (k, _) in new_ct_keys {
                self.archived_ct_keys.insert(k);
            }
        }

        // 3. Batch-write accounts, cert owners, identities, L2 signers, committee epochs,
        //    slashing ledger, block archive record, head metadata, and full snapshot checkpoint.
        let db = self.db.take().expect("QMDB active");
        let mut batch = db.new_batch();

        for (&acct_id, acct_state) in &chain.accounts {
            let val = to_canonical_compact_vec(acct_state)
                .map_err(|e| format!("encode account {acct_id}: {e}"))?;
            batch = batch.write(acct_key(acct_id), Some(val));
        }
        for (serial_be, &owner) in &chain.cert_owners {
            batch = batch.write(cert_owner_key(serial_be), Some(owner.as_bytes().to_vec()));
        }
        for (uri, reg) in &chain.identity_registry {
            let val = cbor2::to_canonical_vec(reg)
                .map_err(|e| format!("encode identity {uri}: {e}"))?;
            batch = batch.write(identity_key(uri), Some(val));
        }
        for (&acct_id, reg) in &chain.l2_signers {
            let val = cbor2::to_canonical_vec(reg)
                .map_err(|e| format!("encode L2 signer {acct_id}: {e}"))?;
            batch = batch.write(l2_signer_key(acct_id), Some(val));
        }
        for (&slot, epoch_state) in &chain.committee_epochs {
            let val = cbor2::to_canonical_vec(epoch_state)
                .map_err(|e| format!("encode committee {slot:?}: {e}"))?;
            batch = batch.write(committee_key(slot), Some(val));
        }
        for &(slot, bid, sidx, acct) in &chain.processed_fraud_proofs {
            batch = batch.write(slash_ledger_key(slot, bid, sidx, acct), Some(vec![1u8]));
        }

        let rec = StoredBlockRecord {
            summary: blk.to_summary("simplex-finalized"),
            simplex_finality_cert: ByteBuf::from(finalized.certificate.to_vec()),
            block_mmr_leaf_index: block_leaf_idx,
            simplex_digest: ByteArray::new(finalized.simplex_digest),
            simplex_block: ByteBuf::from(finalized.simplex_block.to_vec()),
            certified_digest: ByteArray::new(finalized.certified_digest),
        };
        let val = cbor2::to_canonical_vec(&rec)
            .map_err(|e| format!("encode StoredBlockRecord #{}: {e}", blk.height))?;
        batch = batch.write(block_body_key(blk.height), Some(val));
        batch = batch.write(
            simplex_digest_key(&finalized.simplex_digest),
            Some(blk.height.to_be_bytes().to_vec()),
        );

        let snap = chain.export_ledger_snapshot();
        let snap_bytes = to_canonical_compact_vec(&snap)
            .map_err(|e| format!("encode ChainLedgerSnapshot: {e}"))?;
        batch = batch.write(snapshot_checkpoint_key(), Some(snap_bytes));

        let archived_vec: Vec<ByteArray<32>> = self
            .archived_ct_keys
            .iter()
            .copied()
            .map(ByteArray::new)
            .collect();
        let archived_bytes = cbor2::to_canonical_vec(&archived_vec)
            .map_err(|e| format!("encode archived_ct_keys: {e}"))?;
        batch = batch.write(ct_leaf_index_key(), Some(archived_bytes));

        let head = QmdbHeadMetadata {
            chain_id: chain.chain_id.clone(),
            height: chain.height,
            header_hash: ByteArray::new(chain.last_block_header_hash),
            block_state_root: ByteArray::new(blk.block_state_root),
            block_mmr_leaves: self.block_mmr_leaves(),
            ct_mmr_leaves: self.ct_mmr_leaves(),
            simplex_digest: ByteArray::new(finalized.simplex_digest),
        };
        let head_bytes =
            cbor2::to_canonical_vec(&head).map_err(|e| format!("encode head metadata: {e}"))?;
        batch = batch.write(meta_head_key(), Some(head_bytes));

        let merkleized = batch
            .merkleize(&db)
            .await
            .map_err(|e| format!("QMDB merkleize failed: {e}"))?;
        let db = db
            .apply_batch(merkleized)
            .await
            .map_err(|e| format!("QMDB apply_batch failed: {e}"))?
            .commit()
            .await
            .map_err(|e| format!("QMDB commit failed: {e}"))?;
        let qmdb_root = db.root();
        self.db = Some(db);

        Ok(QmdbCommitSummary {
            height: chain.height,
            qmdb_root,
            block_mmr_root: self.block_mmr_root()?,
            block_mmr_leaves: self.block_mmr_leaves(),
            ct_mmr_root: self.ct_mmr_root()?,
            ct_mmr_leaves: self.ct_mmr_leaves(),
        })
    }

    /// Reads an account directly from QMDB.
    pub async fn get_account(&self, id: AccountId) -> Result<Option<PasskeyAccountState>, String> {
        match self
            .db_ref()
            .get(&acct_key(id))
            .await
            .map_err(|e| format!("QMDB get_account failed: {e}"))?
        {
            Some(bytes) => Ok(Some(from_compact_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Reads an identity URI registration directly from QMDB.
    pub async fn get_identity(&self, uri: &str) -> Result<Option<IdentityRegistration>, String> {
        match self
            .db_ref()
            .get(&identity_key(uri))
            .await
            .map_err(|e| format!("QMDB get_identity failed: {e}"))?
        {
            Some(bytes) => cbor2::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("decode identity: {e}")),
            None => Ok(None),
        }
    }

    /// Reads an L2 signer registration directly from QMDB.
    pub async fn get_l2_signer(
        &self,
        id: AccountId,
    ) -> Result<Option<L2SignerRegistration>, String> {
        match self
            .db_ref()
            .get(&l2_signer_key(id))
            .await
            .map_err(|e| format!("QMDB get_l2_signer failed: {e}"))?
        {
            Some(bytes) => cbor2::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("decode L2 signer: {e}")),
            None => Ok(None),
        }
    }

    /// Reads a committee epoch state directly from QMDB.
    pub async fn get_committee_epoch(
        &self,
        slot: ThresholdKeySlot,
    ) -> Result<Option<CommitteeEpochState>, String> {
        match self
            .db_ref()
            .get(&committee_key(slot))
            .await
            .map_err(|e| format!("QMDB get_committee_epoch failed: {e}"))?
        {
            Some(bytes) => cbor2::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("decode committee epoch: {e}")),
            None => Ok(None),
        }
    }

    /// Reads a persisted historical block archive record by height.
    pub async fn get_block_record(&self, height: u64) -> Result<Option<StoredBlockRecord>, String> {
        match self
            .db_ref()
            .get(&block_body_key(height))
            .await
            .map_err(|e| format!("QMDB get_block_record failed: {e}"))?
        {
            Some(bytes) => cbor2::from_slice(&bytes)
                .map(Some)
                .map_err(|e| format!("decode block record: {e}")),
            None => Ok(None),
        }
    }

    /// Reads a persisted finalized block record by its Simplex digest.
    pub async fn get_block_record_by_simplex_digest(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<StoredBlockRecord>, String> {
        let Some(height_bytes) = self
            .db_ref()
            .get(&simplex_digest_key(digest))
            .await
            .map_err(|e| format!("QMDB get simplex digest index failed: {e}"))?
        else {
            return Ok(None);
        };
        let height = <[u8; 8]>::try_from(height_bytes.as_slice())
            .map(u64::from_be_bytes)
            .map_err(|_| "corrupt simplex digest index entry".to_string())?;
        self.get_block_record(height).await
    }

    /// Loads the latest persisted head metadata + canonical [`ChainLedgerSnapshot`] for cold restart.
    pub async fn load_latest_checkpoint(
        &self,
    ) -> Result<Option<(QmdbHeadMetadata, ChainLedgerSnapshot)>, String> {
        let Some(head_bytes) = self
            .db_ref()
            .get(&meta_head_key())
            .await
            .map_err(|e| format!("QMDB get head failed: {e}"))?
        else {
            return Ok(None);
        };
        let Some(snap_bytes) = self
            .db_ref()
            .get(&snapshot_checkpoint_key())
            .await
            .map_err(|e| format!("QMDB get snapshot failed: {e}"))?
        else {
            return Ok(None);
        };
        let head: QmdbHeadMetadata =
            cbor2::from_slice(&head_bytes).map_err(|e| format!("decode head: {e}"))?;
        let snap: ChainLedgerSnapshot = from_compact_slice(&snap_bytes)?;
        Ok(Some((head, snap)))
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
        smt_ct::{CertLifecycleStatus, CtCertRecord},
        system_ops::SystemOp,
    };
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::BTreeMap;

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
    fn qmdb_mmr_store_persists_proves_and_recovers_after_cold_restart() {
        let runner = deterministic::Runner::seeded(0x90DB_0001);
        runner.start(|context| async move {
            let mut chain = make_small_chain(77);
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
            let pk_bytes = pk.into_bytes();
            let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice,
                    add_bond_uqtn: 500 * MICRO_QTN,
                    add_liquid_uqtn: 20 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "alice-pq".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_bytes.to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();

            // Log one CT certificate record so CT MMR gets populated too.
            let ct_rec = CtCertRecord {
                serial_bytes: ByteBuf::from(vec![1, 2, 3, 4]),
                subject_dn: "CN=qmdb.qtn.test".into(),
                spki_sha256: ByteArray::new([0xAB; 32]),
                status: CertLifecycleStatus::Active,
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 1000,
            };
            let smt_key = qtn_core::smt_ct::cert_smt_key(&[0x11; 20], &[1, 2, 3, 4]);
            chain
                .apply_system_op(SystemOp::UpsertCertRecord {
                    record_key: ByteArray::new(smt_key),
                    height: 1,
                    record: ct_rec.clone(),
                })
                .unwrap();

            let mint_rate = chain.next_block_gas_mint_rate_uqtn();
            let tx = sign_passkey_tx(
                alice,
                "alice-pq",
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice,
                    gas_amount: 10,
                    max_burn_uqtn: 12 * mint_rate,
                },
                Some(&sk),
                None,
            );
            let blk = chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx])
                .unwrap();

            let mut store = QtnQmdbMmrStore::open(context.child("store_run1"), "val-0")
                .await
                .unwrap();
            let summary = store
                .commit_ledger_state(
                    &chain,
                    FinalizedBlockArchive {
                        ledger_block: &blk,
                        simplex_digest: [0xD1; 32],
                        simplex_block: b"simplex-block-cbor",
                        certificate: b"simplex-cert-bytes",
                        certified_digest: [0xD1; 32],
                    },
                )
                .await
                .unwrap();
            assert_eq!(summary.height, blk.height);
            assert_eq!(summary.block_mmr_leaves, 1);
            assert_eq!(summary.ct_mmr_leaves, 1);

            // Verify real MMR inclusion proofs for both the block archive and dense CT log!
            let blk_proof = store.prove_block_inclusion(0).await.unwrap();
            assert!(QtnQmdbMmrStore::<deterministic::Context>::verify_mmr_inclusion(
                &blk_proof,
                0,
                &blk.header_hash(),
                &summary.block_mmr_root,
            ));
            let ct_cbor = cbor2::to_canonical_vec(&ct_rec).unwrap();
            let ct_proof = store.prove_ct_inclusion(0).await.unwrap();
            assert!(QtnQmdbMmrStore::<deterministic::Context>::verify_mmr_inclusion(
                &ct_proof,
                0,
                &ct_cbor,
                &summary.ct_mmr_root,
            ));

            // Simulate cold restart: drop store and reopen from the exact same partitions!
            drop(store);
            let reopened = QtnQmdbMmrStore::open(context.child("store_run2"), "val-0")
                .await
                .unwrap();
            assert_eq!(reopened.qmdb_root(), summary.qmdb_root);
            assert_eq!(reopened.block_mmr_root().unwrap(), summary.block_mmr_root);
            assert_eq!(reopened.ct_mmr_root().unwrap(), summary.ct_mmr_root);

            let loaded_alice = reopened.get_account(alice).await.unwrap().unwrap();
            assert_eq!(loaded_alice.total_gas(), 10);
            let rec = reopened.get_block_record(blk.height).await.unwrap().unwrap();
            assert_eq!(rec.simplex_finality_cert.as_ref(), b"simplex-cert-bytes");
            assert_eq!(rec.simplex_block.as_ref(), b"simplex-block-cbor");
            assert_eq!(*rec.certified_digest, [0xD1; 32]);
            // The same record is reachable through its Simplex digest; unknown digests are not.
            let by_digest = reopened
                .get_block_record_by_simplex_digest(&[0xD1; 32])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(by_digest, rec);
            assert!(reopened
                .get_block_record_by_simplex_digest(&[0xD2; 32])
                .await
                .unwrap()
                .is_none());
            let (head, snap) = reopened.load_latest_checkpoint().await.unwrap().unwrap();
            assert_eq!(head.height, blk.height);
            assert_eq!(*head.simplex_digest, [0xD1; 32]);
            assert_eq!(snap.height, blk.height);
        });
    }
}
