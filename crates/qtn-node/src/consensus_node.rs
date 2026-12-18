//! Commonware `simplex` L1 BFT Consensus Engine wired to `qtn_core::QuantumTrustChain`
//! (`RFC-001` §4.1).
//!
//! - Uses [`MlDsa65SimplexScheme`] (attributable independent FIPS 204 `ML-DSA-65` signatures)
//!   under the `N3f1` fault model (`43-of-64` quorum on QTN's 64-validator L1 committee).
//! - Wires [`QtnSimplexAutomaton`] as Commonware's `Automaton`, `CertifiableAutomaton`, `Relay`,
//!   and `Reporter`:
//!   - `propose(context)` executes queued mempool transactions deterministically via
//!     `QuantumTrustChain::execute_simplex_block` on top of the exact parent state named in
//!     `context.parent`.
//!   - `verify(context, payload)` fetches the [`QtnSimplexBlock`] over `CH_BACKFILL` if missing,
//!     re-executes it against the parent snapshot + speculative [`QtnStorageEngine`] `MerkleizedBatch`,
//!     and accepts iff the recomputed `V8` `(state_root, block_mmb_root, ct_mmb_root)` and
//!     `header_hash` match byte-for-byte.
//!   - `report(activity)` persists finalized blocks (with their `MlDsa65Certificate` and incremental
//!     [`StateDelta`]) across the four [`QtnStorageEngine`] pillars (`QtnStateDb`, `BlockArchive`,
//!     `BlockMmb`, `CtMmb`, `HeadMeta`), notifies subscribed L2 `qtn-signer`s, and extracts attributable
//!     [`SigningFraudEvidence::L1ConsensusEquivocation`] proofs whenever Simplex detects
//!     `ConflictingNotarize`, `ConflictingFinalize`, or `NullifyFinalize`.
//! - Only the latest finalized blocks stay in memory; older ones are served to peers and RPC
//!   clients from the QMDB archive. A validator more than [`MAX_BACKWARD_WALK_BLOCKS`] behind
//!   catches up with forward `RequestFinalized` batches, each authenticated by the finalization
//!   certificate of its last block and the parent-digest chain back to the local finalized tip.

use crate::mldsa_scheme::{
    activity_to_l1_equivocation, MlDsa65Certificate, MlDsa65PublicKey, MlDsa65SimplexScheme,
};
use crate::storage_engine::{
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, QtnStorageEngine,
    StorageCommitSummary,
};
use cbor2::Cbor;
use commonware_actor::Feedback;
use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    simplex::{
        self,
        elector::{Config as ElectorConfig, Elector as _, RoundRobin},
        types::{Activity, Context as SimplexContext, Proposal, Subject as SimplexSubject},
        ForwardPolicy, Plan, SkipBudget, SkipPolicy,
    },
    types::{Epoch, Round, View, ViewDelta},
    Automaton, CertifiableAutomaton, Relay, Reporter,
};
use commonware_cryptography::{
    certificate::{Scheme as _, Verifier as _},
    sha256::Digest as Sha256Digest,
    Hasher as _, Sha256, Signer as _,
};
use commonware_p2p::{Blocker, Receiver as P2pReceiver, Recipients, Sender as P2pSender};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{
    buffer::paged::CacheRef, Clock, Handle, IoBuf, Metrics, Spawner, Storage, Supervisor,
};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    channel::{fallible::OneshotExt, oneshot},
    NZU16, NZUsize, NonZeroDuration,
};
use fips204::ml_dsa_65;
use futures::StreamExt as _;
use qtn_core::{
    account_id::AccountId,
    block::{
        compute_tx_subtree_root, verify_block_body_and_invariants, verify_canonical_sysops_root,
        CanonicalSysOpEntry, CanonicalTxEntry, DetachedWitnessBundle, FinalizedPublicBlock,
        L1LandmarkAuthProof, L1LandmarkRecord, SimplexAncestryProof, SimplexHeader,
        SIMPLEX_HEADER_VERSION,
    },
    chain_kernel::{
        ChainAuthSnapshot, ChainLedgerSnapshot, ExternalBlockCommitments, PasskeyAccountState,
        PreparedSimplexBlock, QuantumTrustChain, SignedPasskeyTx, StateDelta,
    },
    clock::{
        ChainClock, MAX_FUTURE_CLOCK_SKEW_MS, MIN_BLOCK_TIMESTAMP_STEP_MS, MIN_BURST_PACE_MS,
        SLOT_MS, TARGET_SIMPLEX_PACE_MS,
    },
    committee::SigningFraudEvidence,
    dkg::{run_distributed_keygen, PqKeyTranscript},
    fast_plane::FastConsensusPlane,
    p2p_node::NetworkedP2pCluster,
    pq_vetkd::{run_pq_vetkd_dkg, PqVetKdMasterPublicKey},
    ring::{os_seeded_rng, PK_BYTES},
    shamir::setup_pairwise_prf_network,
    system_ops::SystemOp,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use rand_core::CryptoRng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum serialized bytes accepted/sent for a single `CH_BACKFILL` message (`4 MiB`, aligned
/// with the P2P transport `max_message_size`).
pub const MAX_BACKFILL_MSG_BYTES: usize = 4 * 1024 * 1024;

/// Default number of most recent finalized entries kept in memory (older blocks are served from
/// the QMDB archive).
pub const MAX_FINALIZED_LOG_ENTRIES: usize = 512;

/// Upper bound on not-yet-verified blocks buffered from `CH_BACKFILL` peers.
pub const MAX_RECEIVED_RAW_BLOCKS: usize = 1_024;

/// Upper bound on pending transactions buffered in the local validator mempool (`RFC-004` §8).
pub const MAX_MEMPOOL_TXS: usize = 16_384;

/// Maximum user transactions considered in a single Simplex block proposal (`RFC-004` §5.2).
pub const MAX_PROPOSAL_USER_TXS: usize = 1_024;
/// One serialized 40,576-byte KEM, encrypted seed, scope and CBOR framing.
const BEACON_SEED_WIRE_RESERVE_BYTES: usize = 42 * 1024;

/// Maximum `SystemOp::Threshold` commands considered in a single Simplex block proposal.
pub const MAX_PROPOSAL_THRESHOLD_CMDS: usize = 128;

/// Maximum `SystemOp::EnqueueGatewayOrder` items considered in a single Simplex block proposal.
pub const MAX_PROPOSAL_GATEWAY_ORDERS: usize = 64;

/// Maximum queued threshold commands in `QtnConsensusState::threshold_pool`.
const MAX_THRESHOLD_POOL_CMDS: usize = 256;

/// Maximum queued gateway orders in `QtnConsensusState::order_pool`.
const MAX_GATEWAY_ORDER_POOL: usize = 256;

/// Wire framing reserve inside `MAX_BACKFILL_MSG_BYTES` (`4 MiB`).
const PROPOSAL_WIRE_RESERVE_BYTES: usize = 384 * 1024;

/// Largest gap above the finalized tip that is closed by walking parent digests backward over
/// `CH_BACKFILL`; a validator further behind catches up with forward `RequestFinalized` batches
/// instead, so it never buffers the whole gap.
pub const MAX_BACKWARD_WALK_BLOCKS: u64 = 32;

/// Soft block-count limit of one `FinalizedBatch`.
pub const MAX_SYNC_BATCH_BLOCKS: usize = 64;

/// Hard block-count limit accepted on an incoming `FinalizedBatch` (bounds per-message CPU work
/// while leaving ample headroom for consecutive uncertified ancestor chains).
pub const MAX_SYNC_BATCH_ACCEPT_BLOCKS: usize = 256;

/// Soft encoded-size limit of one `FinalizedBatch`.
pub const MAX_SYNC_BATCH_BYTES: usize = 1024 * 1024;

/// Hard encoded-size limit of one `FinalizedBatch` (leaving room for a 43-of-64 `ML-DSA-65`
/// certificate and CBOR framing inside the 4 MiB P2P message limit).
const MAX_SYNC_BATCH_HARD_BYTES: usize = 3 * 1024 * 1024;

/// Absolute wire budget used ONLY when no self-certified cut has been reached yet, so a single
/// >3 MiB block or pair of large uncertified ancestors cannot permanently stall sync.
const MAX_SYNC_BATCH_FIRST_CUT_BYTES: usize = MAX_BACKFILL_MSG_BYTES - 256 * 1024;

/// An unanswered `RequestFinalized` is re-sent after this many further catch-up triggers.
const SYNC_RETRY_AFTER: u32 = 32;

/// Finalizations kept while their blocks are still backfilling (a newer finalization also
/// commits every older one, so the oldest are dropped first).
const MAX_DEFERRED_FINALIZATIONS: usize = 64;

/// Maximum concurrent archive read replies dispatched by `spawn_backfill_actor` so read floods
/// cannot starve `AnnounceBlock` / `FinalizedBatch` ingestion or `QMDB` commits.
const MAX_CONCURRENT_ARCHIVE_REPLIES: usize = 8;

/// Maximum queued read requests retained in `spawn_qmdb_committer` behind prioritized commits.
const MAX_QUEUED_ARCHIVE_READS: usize = 128;

/// Maximum user transactions per `CH_MEMPOOL_BATCH` [`MicroBatch`] (`RFC-004` §6.1).
pub const MAX_MICRO_BATCH_TXS: usize = 64;

/// Maximum system operations per [`MicroBatch`] (`RFC-004` §6.1).
pub const MAX_MICRO_BATCH_SYSOPS: usize = 32;

/// Soft wire-size cap of one [`MicroBatch`] (`256 KiB`, `RFC-004` §6.1).
pub const MAX_MICRO_BATCH_BYTES: usize = 256 * 1024;

/// Total memory ceiling of [`VerifiedBatchStore`] (`32 MiB`, `RFC-004` §8).
pub const MAX_VERIFIED_BATCH_STORE_BYTES: usize = 32 * 1024 * 1024;

/// Per-validator batch retention cap in [`VerifiedBatchStore`] (`16` batches/validator, `RFC-004` §8).
pub const MAX_BATCHES_PER_VALIDATOR: usize = 16;

/// Hard upper bound on [`MicroBatchSliceRef`] references per [`CompactProposal`] (`32 * 64 = 2,048` txs).
pub const MAX_COMPACT_PROPOSAL_BATCH_SLICES: usize = 32;

/// Hard upper bound on unbatched inline tail transactions in a [`CompactProposal`] (`<= 16` txs).
pub const MAX_COMPACT_PROPOSAL_INLINE_TXS: usize = 16;

/// Hard upper bound on unbatched inline CBOR payload in a [`CompactProposal`] (`<= 64 KiB`).
pub const MAX_COMPACT_PROPOSAL_INLINE_BYTES: usize = 64 * 1024;

/// Primary validator micro-batch flush cadence (`50 ms`, `RFC-004` §6.1).
pub const MICRO_BATCH_PRIMARY_WINDOW_MS: u64 = 50;

/// Backup validator silent deduplication observation window (`250 ms`, `RFC-004` §6.1).
pub const MICRO_BATCH_BACKUP_DEDUP_WINDOW_MS: u64 = 250;

/// Retry interval for non-blocking missing `MicroBatch` pulls (`150 ms`, `RFC-004` §6.2).
pub const COMPACT_PROPOSAL_FETCH_RETRY_MS: u64 = 150;

/// Global upper bound on concurrent [`CompactProposal`] assemblies awaiting missing micro-batches.
pub const MAX_PENDING_BATCH_ASSEMBLIES: usize = 16;

/// Deterministic sender-hashed `(primary, backup)` validator index assignment (`RFC-004` §6.1):
/// `primary = u64::from_le_bytes(sender[0..8]) % N`, `backup = (primary + 1) % N`.
#[inline]
pub fn primary_backup_validators_for_sender(
    sender: &AccountId,
    n_validators: usize,
) -> (usize, usize) {
    let n = n_validators.max(1);
    let prefix = u64::from_le_bytes(
        sender.as_bytes()[0..8]
            .try_into()
            .expect("AccountId is 16 bytes"),
    );
    let primary = (prefix % (n as u64)) as usize;
    let backup = (primary + 1) % n;
    (primary, backup)
}

/// Shared genesis parameters needed by every validator to boot an identical headless
/// [`QuantumTrustChain`] state machine with zero local TCP sockets.
#[derive(Clone)]
pub struct QtnGenesisTemplate {
    pub(crate) trust: Option<Arc<crate::genesis::Trust>>,
    pub chain_id: String,
    pub genesis_unix_ms: u64,
    pub ica_transcript: Arc<PqKeyTranscript>,
    pub vetkd_mpk: Arc<PqVetKdMasterPublicKey>,
    pub genesis_snapshot: ChainLedgerSnapshot,
    pub validator_accounts: BTreeMap<MlDsa65PublicKey, AccountId>,
}

impl QtnGenesisTemplate {
    /// Builds a deterministic genesis template from `seed` (used by tests, simulations, and
    /// reproducible multi-host devnet launches).
    pub fn deterministic(
        chain_id: impl Into<String>,
        seed: u64,
        genesis_unix_ms: u64,
        validator_accounts: BTreeMap<MlDsa65PublicKey, AccountId>,
    ) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (ica_transcript, _) = run_distributed_keygen("qtn-simplex-ica", 2, 3, &mut rng);
        let ica_transcript = Arc::new(ica_transcript);
        let prf = setup_pairwise_prf_network(3, &mut rng);
        let (vetkd_mpk, _) = run_pq_vetkd_dkg(2, 3, &prf, &mut rng);
        let vetkd_mpk = Arc::new(vetkd_mpk);
        let chain_id = chain_id.into();
        let chain = Self::build_empty_chain(
            &chain_id,
            genesis_unix_ms,
            Arc::clone(&ica_transcript),
            Arc::clone(&vetkd_mpk),
        );
        let genesis_snapshot = chain.export_ledger_snapshot();
        Self {
            trust: None,
            chain_id,
            genesis_unix_ms,
            ica_transcript,
            vetkd_mpk,
            genesis_snapshot,
            validator_accounts,
        }
    }

    /// Replaces `self.genesis_snapshot` from a configured genesis [`QuantumTrustChain`], clearing
    /// `pending_system_ops` so genesis state setup is baked into height 0 rather than re-emitted
    /// inside block #1.
    pub fn set_genesis_state_from_chain(&mut self, chain: &mut QuantumTrustChain) {
        chain.pending_system_ops.clear();
        self.genesis_snapshot = chain.export_ledger_snapshot();
    }

    /// Instantiates a fresh headless [`QuantumTrustChain`] restored to `snapshot` (zero OS TCP
    /// sockets or background threads), heap-allocated to keep thread stack usage small.
    pub fn instantiate_chain(
        &self,
        snapshot: &ChainLedgerSnapshot,
    ) -> Result<Box<QuantumTrustChain>, String> {
        let mut chain = Self::build_empty_chain(
            &self.chain_id,
            self.genesis_unix_ms,
            Arc::clone(&self.ica_transcript),
            Arc::clone(&self.vetkd_mpk),
        );
        if let Some(trust) = &self.trust {
            if snapshot.chain_id != self.chain_id || !snapshot.threshold_accounting.signed_genesis {
                return Err("foreign snapshot".into());
            }
            chain.dacme_attestor_pks = trust.attestors.clone();
            chain.ica_dn = trust.anchor.ica_dn();
            chain.ica_ski = *trust.anchor.ica_ski;
            chain.root_cert_der = trust.anchor.root_cert_der.to_vec();
            chain.ica_cert_der = trust.anchor.ica_cert_der.to_vec();
        }
        chain.restore_ledger_snapshot(snapshot.clone())?;
        if !self.validator_accounts.is_empty() && chain.beacon_l1_validators.is_empty() {
            chain.set_beacon_l1_validators(self.validator_accounts.values().copied());
        }
        Ok(chain)
    }

    fn build_empty_chain(
        chain_id: &str,
        genesis_unix_ms: u64,
        ica_transcript: Arc<PqKeyTranscript>,
        vetkd_mpk: Arc<PqVetKdMasterPublicKey>,
    ) -> Box<QuantumTrustChain> {
        let mut rng = ChaCha20Rng::seed_from_u64(0x97A0_C0DE);
        let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
        let empty_cluster = Arc::new(NetworkedP2pCluster::new(
            BTreeMap::new(),
            BTreeMap::new(),
            [0u8; ml_dsa_65::SK_LEN],
        ));
        let mut chain = Box::new(QuantumTrustChain::new(
            qtn_core::mtc_plants::CertRegistryLedger::new(),
            fast,
            empty_cluster,
            (*ica_transcript).clone(),
            qtn_core::x509::DistinguishedName {
                country: "US".into(),
                organization: "QuantumTrust Network".into(),
                common_name: "QuantumTrust ICA".into(),
            },
            [0x51; 20],
            Vec::new(),
            Vec::new(),
            (*vetkd_mpk).clone(),
            VecDeque::new(),
        ));
        chain.chain_id = chain_id.to_string();
        chain.clock = ChainClock::Manual;
        chain.genesis_unix_ms = genesis_unix_ms;
        chain.last_block_timestamp_ms = genesis_unix_ms;
        chain.beacon_window_blocks = qtn_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
        chain.beacon_window_slots = if genesis_unix_ms > 0 {
            qtn_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS
        } else {
            0
        };
        chain
    }

    /// Canonical Simplex genesis digest at view `0` anchoring `Floor::Genesis`.
    pub fn genesis_digest(&self) -> Sha256Digest {
        if let Some(t) = &self.trust {
            return Sha256Digest::from(t.digest);
        }
        Sha256::hash(&[
            b"QTN-SIMPLEX-GENESIS-V1|",
            self.chain_id.as_bytes(),
            self.genesis_snapshot.last_block_header_hash.as_ref(),
        ])
    }
}

/// Canonical CBOR block proposal ordered by Commonware `simplex` and replicated over `CH_BACKFILL`
/// (`RFC-004` §3.2–§3.3: `SimplexHeader` voting + surgical detached PQ witnesses).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct QtnSimplexBlock {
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_ops: Vec<SystemOp>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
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
    /// Authoritative `latest_strong_beacon` active after executing this block (`B02`, `B10`, `R2-TB-04`).
    #[cbor(key = 16)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    /// Authoritative `latest_strong_beacon_round` active after executing this block (`B02`, `B10`).
    #[cbor(key = 17)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    /// Present only on blocks that resolve a `StrongBeacon` round (`B03`, `B10` offline proof).
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_strong_beacon: Option<qtn_core::state_delta::StrongBeaconRecord>,
    /// Authoritative `chain_id` committed inside the finalized Simplex block digest (`R2-TB-04`).
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chain_id: String,
    /// Fixed-size (`~460 B`) `SimplexHeader` directly signed by Simplex `Notarize` / `Finalize` votes (`RFC-004` §3.2).
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<SimplexHeader>,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_txs: Vec<CanonicalTxEntry>,
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_witnesses: Option<DetachedWitnessBundle>,
}

impl QtnSimplexBlock {
    /// Returns the committed `~460 B` [`SimplexHeader`] (synthesizing one deterministically if
    /// constructed from a legacy struct-literal unit test without `header`).
    pub fn effective_simplex_header(&self) -> SimplexHeader {
        if let Some(ref h) = self.header {
            return h.clone();
        }
        let tx_ids: Vec<_> = self
            .txs
            .iter()
            .map(SignedPasskeyTx::signing_digest)
            .collect();
        let sys_root = if !self.canonical_sys_ops.is_empty() {
            qtn_core::system_ops::compute_canonical_system_ops_root(&self.canonical_sys_ops)
        } else {
            qtn_core::system_ops::compute_system_ops_root(&self.system_ops)
        };
        let wit_root = match &self.detached_witnesses {
            Some(w) => w.subtree_root(),
            None => {
                let mut sysop_witnesses = Vec::with_capacity(self.system_ops.len());
                for op in &self.system_ops {
                    sysop_witnesses.push(op.split_witness().1);
                }
                let mut tx_witnesses = Vec::with_capacity(self.txs.len());
                for tx in &self.txs {
                    tx_witnesses.push(tx.split_witness().1);
                }
                DetachedWitnessBundle {
                    sysop_witnesses,
                    tx_witnesses,
                }
                .subtree_root()
            }
        };
        SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: self.chain_id.clone(),
            epoch: self.epoch,
            view: self.view,
            parent_view: self.parent_view,
            parent_digest: self.parent_digest,
            proposer_validator_idx: 0,
            proposer_account: self.proposer_account,
            height: self.height,
            timestamp_unix_ms: self.timestamp_unix_ms,
            block_state_root: self.expected_block_state_root,
            header_hash: self.expected_header_hash,
            state_root: ByteArray::new([0u8; 32]),
            parent_header_log_root: ByteArray::new([0u8; 32]),
            ct_mmb_root: ByteArray::new([0u8; 32]),
            tx_subtree_root: ByteArray::new(compute_tx_subtree_root(&tx_ids)),
            system_ops_subtree_root: ByteArray::new(sys_root),
            receipts_subtree_root: ByteArray::new(qtn_core::mtc_plants::EMPTY_TREE_SHA256),
            witness_subtree_root: ByteArray::new(wit_root),
            tx_count: self.tx_count() as u32,
            system_op_count: self.system_op_count() as u32,
            block_entropy: self.block_entropy,
            randao_reveal: self.randao_reveal,
            next_randao_commit: self.next_randao_commit,
            latest_strong_beacon: self.latest_strong_beacon,
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            settled_strong_beacon: self.settled_strong_beacon.clone(),
        }
    }

    /// Deterministic SHA-256 commitment used as the Commonware `simplex` voting payload digest:
    /// signs `SimplexHeader::simplex_digest()` (`"QTN-SIMPLEX-HEADER|" || cbor`, `RFC-004` §3.2).
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::from(self.effective_simplex_header().simplex_digest())
    }

    #[inline]
    pub fn tx_count(&self) -> usize {
        if self.header.is_some() || !self.canonical_txs.is_empty() {
            self.canonical_txs.len()
        } else {
            self.txs.len()
        }
    }

    #[inline]
    pub fn system_op_count(&self) -> usize {
        if self.header.is_some() || !self.canonical_sys_ops.is_empty() {
            self.canonical_sys_ops.len()
        } else {
            self.system_ops.len()
        }
    }

    pub fn tx_ids(&self) -> Vec<[u8; 32]> {
        if self.header.is_some() || !self.canonical_txs.is_empty() {
            self.canonical_txs.iter().map(CanonicalTxEntry::tx_id).collect()
        } else {
            self.txs.iter().map(SignedPasskeyTx::signing_digest).collect()
        }
    }

    fn verify_envelope(
        &self,
        scheme: &MlDsa65SimplexScheme,
        chain_id: &str,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        let block = self;
        let hdr = block
            .header
            .as_ref()
            .ok_or("SIMPLEX_VERIFY: missing SimplexHeader")?;
        if hdr.version != SIMPLEX_HEADER_VERSION
            || hdr.chain_id != chain_id
            || hdr.chain_id != block.chain_id
            || hdr.tx_count as usize > MAX_PROPOSAL_USER_TXS
            || hdr.epoch != block.epoch
            || hdr.view != block.view
            || hdr.parent_view != block.parent_view
            || hdr.parent_digest != block.parent_digest
            || hdr.proposer_account != block.proposer_account
            || hdr.height != block.height
            || hdr.timestamp_unix_ms != block.timestamp_unix_ms
            || hdr.block_state_root != block.expected_block_state_root
            || hdr.header_hash != block.expected_header_hash
            || hdr.block_entropy != block.block_entropy
            || hdr.randao_reveal != block.randao_reveal
            || hdr.next_randao_commit != block.next_randao_commit
            || hdr.latest_strong_beacon != block.latest_strong_beacon
            || hdr.latest_strong_beacon_round != block.latest_strong_beacon_round
            || hdr.settled_strong_beacon != block.settled_strong_beacon
            || hdr.tx_count as usize != block.canonical_txs.len()
            || hdr.system_op_count as usize != block.canonical_sys_ops.len()
            || !block.txs.is_empty()
            || !block.system_ops.is_empty()
        {
            return Err("SIMPLEX_VERIFY: SimplexHeader envelope mismatch".into());
        }
        let participants = scheme.participants();
        let idx = hdr.proposer_validator_idx as usize;
        if idx >= participants.len() || participants[idx].as_array() != &*block.proposer_pk {
            return Err("SIMPLEX_VERIFY: proposer_validator_idx mismatches proposer_pk".into());
        }
        if !witness_free_replay {
            let Some(ref witnesses) = block.detached_witnesses else {
                return Err(
                    "SIMPLEX_VERIFY: detached_witnesses required on SimplexHeader block".into(),
                );
            };
            if witnesses.subtree_root() != *hdr.witness_subtree_root {
                return Err("SIMPLEX_VERIFY: witness_subtree_root mismatch".into());
            }
        }
        for tx in &block.canonical_txs {
            tx.payload.validate_canonical()?;
        }
        if compute_tx_subtree_root(&block.tx_ids()) != *hdr.tx_subtree_root {
            return Err("SIMPLEX_VERIFY: tx_subtree_root mismatch".into());
        }
        if !verify_canonical_sysops_root(&block.canonical_sys_ops, &hdr.system_ops_subtree_root) {
            return Err("SIMPLEX_VERIFY: system_ops_subtree_root mismatch".into());
        }
        Ok(())
    }

    fn matches_ledger_roots(&self, ledger: &FinalizedPublicBlock) -> bool {
        self.header.as_ref().is_none_or(|hdr| {
            ledger.state_root == *hdr.state_root
                && ledger.block_mmb_root == *hdr.parent_header_log_root
                && ledger.ct_mmb_root == *hdr.ct_mmb_root
                && ledger.tx_merkle_root == *hdr.tx_subtree_root
                && ledger.system_ops_root == *hdr.system_ops_subtree_root
                && ledger.receipts_root == *hdr.receipts_subtree_root
        })
    }

    pub fn reconstruct_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if !self.txs.is_empty() && self.canonical_txs.is_empty() {
            return Ok(self.txs.clone());
        }
        let Some(ref w) = self.detached_witnesses else {
            if self.canonical_txs.is_empty() {
                return Ok(Vec::new());
            }
            return Err("SIMPLEX_BLOCK_MISSING_WITNESSES: detached_witnesses absent".into());
        };
        if self.canonical_txs.len() != w.tx_witnesses.len() {
            return Err("SIMPLEX_BLOCK_WITNESS_COUNT_MISMATCH: tx_witnesses count".into());
        }
        self.canonical_txs
            .iter()
            .zip(w.tx_witnesses.iter())
            .map(|(c, tw)| c.reattach_witness(tw))
            .collect()
    }

    pub fn reconstruct_system_ops(&self) -> Result<Vec<SystemOp>, String> {
        if !self.system_ops.is_empty() && self.canonical_sys_ops.is_empty() {
            return Ok(self.system_ops.clone());
        }
        let Some(ref w) = self.detached_witnesses else {
            if self.canonical_sys_ops.is_empty() {
                return Ok(Vec::new());
            }
            return Err("SIMPLEX_BLOCK_MISSING_WITNESSES: detached_witnesses absent".into());
        };
        if self.canonical_sys_ops.len() != w.sysop_witnesses.len() {
            return Err("SIMPLEX_BLOCK_WITNESS_COUNT_MISMATCH: sysop_witnesses count".into());
        }
        self.canonical_sys_ops
            .iter()
            .zip(w.sysop_witnesses.iter())
            .map(|(c, sw)| c.reattach_witness(sw))
            .collect()
    }

    pub fn reconstruct_witness_free_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if !self.txs.is_empty() && self.canonical_txs.is_empty() {
            return Ok(self.txs.clone());
        }
        self.canonical_txs
            .iter()
            .map(CanonicalTxEntry::into_witness_free_tx)
            .collect()
    }

    pub fn reconstruct_witness_free_system_ops(&self) -> Result<Vec<SystemOp>, String> {
        if !self.system_ops.is_empty() && self.canonical_sys_ops.is_empty() {
            return Ok(self.system_ops.clone());
        }
        self.canonical_sys_ops
            .iter()
            .map(CanonicalSysOpEntry::into_witness_free_sysop)
            .collect()
    }
}

/// Finality authentication carried by [`QtnBackfillMessage::FinalizedBatch`] (`RFC-004` §4.3).
///
/// Eliminates the >24h catch-up deadlock after `PrunableAuthArchive` prunes per-block
/// `MlDsa65Certificate`s and `DetachedWitnessBundle`s: cold batches authenticate directly against
/// the next permanently retained [`L1LandmarkRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum BatchFinalityAuth {
    /// Hot-window direct `MlDsa65Certificate` over the last block in `blocks`.
    DirectQuorumCert {
        #[cbor(key = 1)]
        certificate: ByteBuf,
    },
    /// Cold-window (>24h, witness-pruned) permanent Landmark anchor covering `last_block.height <= landmark.tree_size`.
    LandmarkAnchored {
        #[cbor(key = 2)]
        landmark: Box<L1LandmarkRecord>,
        #[cbor(key = 3)]
        end_header_inclusion_proof: ByteBuf,
    },
}

/// Wire protocol messages carried on the dedicated `CH_LANDMARK_WOTS = 10` P2P channel (`RFC-004` §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum LandmarkWotsWireMessage {
    /// Piggybacked per-validator WOTS-C share + 11-level local slot Merkle siblings (`~4.48 KB`).
    Share {
        #[cbor(key = 1)]
        share: qtn_zk::LandmarkWotsShare,
    },
    /// Asynchronously aggregated 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK proof.
    StarkReady {
        #[cbor(key = 2)]
        landmark_id: u64,
        #[cbor(key = 3)]
        statement: qtn_zk::FinalityCheckpointStatement,
        #[cbor(key = 4)]
        stark_proof: ByteBuf,
    },
}

/// Pre-disseminated transaction micro-batch broadcast on `CH_MEMPOOL_BATCH = 9` (`RFC-004` §6.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MicroBatch {
    #[cbor(key = 1)]
    pub origin_validator_idx: u16,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub batch_seq: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tx_entries: Vec<CanonicalTxEntry>,
    #[cbor(key = 6)]
    pub witnesses: DetachedWitnessBundle,
}

impl MicroBatch {
    /// Splits `sys_ops` (`<= 32`) and `txs` (`<= 64`) into a canonical [`MicroBatch`].
    pub fn from_txs_and_sysops(
        origin_validator_idx: u16,
        epoch: u64,
        batch_seq: u64,
        sys_ops: &[SystemOp],
        txs: &[SignedPasskeyTx],
    ) -> Result<Self, String> {
        if txs.is_empty() && sys_ops.is_empty() {
            return Err("MICRO_BATCH_EMPTY".into());
        }
        if txs.len() > MAX_MICRO_BATCH_TXS {
            return Err("MICRO_BATCH_TOO_MANY_TXS".into());
        }
        if sys_ops.len() > MAX_MICRO_BATCH_SYSOPS {
            return Err("MICRO_BATCH_TOO_MANY_SYSOPS".into());
        }
        let mut c_sys = Vec::with_capacity(sys_ops.len());
        let mut w_sys = Vec::with_capacity(sys_ops.len());
        for op in sys_ops {
            let (c, w) = op.split_witness();
            c_sys.push(c);
            w_sys.push(w);
        }
        let mut c_txs = Vec::with_capacity(txs.len());
        let mut w_txs = Vec::with_capacity(txs.len());
        for tx in txs {
            let (c, w) = tx.split_witness();
            c_txs.push(c);
            w_txs.push(w);
        }
        Ok(Self {
            origin_validator_idx,
            epoch,
            batch_seq,
            sys_ops: c_sys,
            tx_entries: c_txs,
            witnesses: DetachedWitnessBundle {
                sysop_witnesses: w_sys,
                tx_witnesses: w_txs,
            },
        })
    }

    /// Deterministic SHA-256 digest committing the full `MicroBatch` (including witnesses).
    pub fn batch_digest(&self) -> [u8; 32] {
        let raw = cbor2::to_canonical_vec(self).expect("MicroBatch canonical CBOR");
        digest_bytes(&Sha256::hash(&[b"QTN-MICRO-BATCH-V1|", &raw]))
    }

    pub fn reconstruct_txs(&self) -> Result<Vec<SignedPasskeyTx>, String> {
        if self.tx_entries.len() > MAX_MICRO_BATCH_TXS
            || self.tx_entries.len() != self.witnesses.tx_witnesses.len()
        {
            return Err("MICRO_BATCH_TX_WITNESS_COUNT_MISMATCH".into());
        }
        self.tx_entries
            .iter()
            .zip(self.witnesses.tx_witnesses.iter())
            .map(|(c, w)| c.reattach_witness(w))
            .collect()
    }

    /// Only the authenticated proposer may announce its own seed. Transaction
    /// batches can still be relayed in response to a digest-specific request.
    fn admissible_origin(
        &self,
        peer: &MlDsa65PublicKey,
        origin: &MlDsa65PublicKey,
        template: &QtnGenesisTemplate,
        requested: bool,
    ) -> bool {
        if self.sys_ops.is_empty() {
            return !self.tx_entries.is_empty()
                && self.witnesses.sysop_witnesses.is_empty()
                && (peer == origin || requested);
        }
        if !self.tx_entries.is_empty() || !self.witnesses.tx_witnesses.is_empty() {
            return false;
        }
        let [op @ CanonicalSysOpEntry::SubmitBeaconSeed { round, account, .. }] =
            self.sys_ops.as_slice()
        else {
            return false;
        };
        let [witness @ qtn_core::block::SysOpWitnessEntry::BeaconSeed { ciphertext }] =
            self.witnesses.sysop_witnesses.as_slice()
        else {
            return false;
        };
        if peer != origin
            || *round == 0
            || account.is_system_reserved()
            || template.validator_accounts.get(origin) != Some(account)
            || ciphertext.encrypted_payload.len() != 32
        {
            return false;
        }
        let scope = qtn_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: *round }
            .canonical_scope_for_chain(&template.chain_id);
        ciphertext
            .validate_structure(&scope, qtn_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
            .is_ok()
            && op.reattach_witness(witness).is_ok()
    }

    fn seed_round(&self) -> Option<u64> {
        if !self.tx_entries.is_empty() {
            return None;
        }
        match self.sys_ops.as_slice() {
            [CanonicalSysOpEntry::SubmitBeaconSeed { round, .. }] => Some(*round),
            _ => None,
        }
    }

    pub fn reconstruct_sys_ops(&self) -> Result<Vec<SystemOp>, String> {
        if self.sys_ops.len() > MAX_MICRO_BATCH_SYSOPS
            || self.sys_ops.len() != self.witnesses.sysop_witnesses.len()
        {
            return Err("MICRO_BATCH_SYSOP_WITNESS_COUNT_MISMATCH".into());
        }
        self.sys_ops
            .iter()
            .zip(self.witnesses.sysop_witnesses.iter())
            .map(|(c, w)| c.reattach_witness(w))
            .collect()
    }
}

/// Wire protocol messages carried on `CH_MEMPOOL_BATCH = 9` (`RFC-004` §6.1–§6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum MicroBatchWireMessage {
    AnnounceMicroBatch {
        #[cbor(key = 1)]
        batch: MicroBatch,
    },
    RequestMicroBatch {
        #[cbor(key = 2)]
        origin_validator_idx: u16,
        #[cbor(key = 3)]
        batch_digest: ByteArray<32>,
    },
}

/// `54 B` logical micro-batch slice reference inside a [`CompactProposal`] (`RFC-004` §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct MicroBatchSliceRef {
    #[cbor(key = 1)]
    pub origin_validator_idx: u16,
    #[cbor(key = 2)]
    pub batch_seq: u64,
    #[cbor(key = 3)]
    pub batch_digest: ByteArray<32>,
    /// Bit `i == 1` selects `batch.tx_entries[i]` (`<= 64` txs).
    #[cbor(key = 4)]
    pub tx_accept_mask: u64,
    /// Bit `j == 1` selects `batch.sys_ops[j]` (`<= 32` ops).
    #[cbor(key = 5)]
    pub sysop_accept_mask: u32,
}

/// Compact micro-batch-referenced Simplex block proposal (`~1.35 KB` for 1,000 txs, `RFC-004` §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CompactProposal {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub header: SimplexHeader,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_slices: Vec<MicroBatchSliceRef>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_txs: Vec<CanonicalTxEntry>,
    #[cbor(key = 6)]
    pub inline_witnesses: DetachedWitnessBundle,
}

#[derive(Clone)]
struct StoredMicroBatch {
    batch: MicroBatch,
    encoded_bytes: usize,
    tx_pos: BTreeMap<[u8; 32], usize>,
}

type BatchFetchRequest = (Vec<MlDsa65PublicKey>, MicroBatchWireMessage);

/// Dual-capped (`<= 32 MiB`, `<= 16` batches/validator) verified micro-batch cache (`RFC-004` §6.1–§6.2).
#[derive(Default)]
pub struct VerifiedBatchStore {
    batches: BTreeMap<[u8; 32], StoredMicroBatch>,
    global_fifo: VecDeque<[u8; 32]>,
    per_validator_fifo: BTreeMap<u16, VecDeque<[u8; 32]>>,
    tx_to_batch: BTreeMap<[u8; 32], ([u8; 32], usize)>,
    observed_tx_ids: BTreeSet<[u8; 32]>,
    observed_tx_fifo: VecDeque<[u8; 32]>,
    total_bytes: usize,
    micro_batch_enabled: bool,
    settled_beacon_round: u64,
    requester: Option<futures::channel::mpsc::UnboundedSender<BatchFetchRequest>>,
    broadcast_count: u64,
    backup_failover_broadcast_count: u64,
    backup_silent_dedup_count: u64,
}

impl VerifiedBatchStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn batch_count(&self) -> usize {
        self.batches.len()
    }

    pub fn validator_batch_count(&self, validator_idx: u16) -> usize {
        self.per_validator_fifo
            .get(&validator_idx)
            .map_or(0, VecDeque::len)
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.broadcast_count,
            self.backup_failover_broadcast_count,
            self.backup_silent_dedup_count,
        )
    }

    pub fn contains_batch(&self, digest: &[u8; 32]) -> bool {
        self.batches.contains_key(digest)
    }

    pub fn get_batch(&self, digest: &[u8; 32]) -> Option<&MicroBatch> {
        self.batches.get(digest).map(|s| &s.batch)
    }

    pub fn has_observed_tx(&self, tx_id: &[u8; 32]) -> bool {
        self.observed_tx_ids.contains(tx_id)
    }

    // Keep at most one seed per origin for the active round within both
    // budgets. If only protected seeds remain, the hard byte cap still wins.
    fn eviction_candidate(&self, fifo: &VecDeque<[u8; 32]>) -> Option<[u8; 32]> {
        let active = self.settled_beacon_round.saturating_add(1);
        fifo.iter()
            .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) != Some(active))
            .or_else(|| fifo.front())
            .copied()
    }

    fn evict_digest(&mut self, digest: &[u8; 32]) {
        if let Some(removed) = self.batches.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.encoded_bytes);
            if let Some(vf) = self
                .per_validator_fifo
                .get_mut(&removed.batch.origin_validator_idx)
            {
                vf.retain(|d| d != digest);
            }
            for tx_id in removed.tx_pos.keys() {
                if self
                    .tx_to_batch
                    .get(tx_id)
                    .is_some_and(|(bd, _)| bd == digest)
                {
                    self.tx_to_batch.remove(tx_id);
                }
            }
        }
        self.global_fifo.retain(|d| d != digest);
    }

    /// Inserts an already-verified [`MicroBatch`] while enforcing `<= 16` batches/validator and `<= 32 MiB` total.
    pub fn insert_verified_batch(&mut self, batch: MicroBatch) -> [u8; 32] {
        let digest = batch.batch_digest();
        let ids: Vec<_> = batch
            .tx_entries
            .iter()
            .map(CanonicalTxEntry::tx_id)
            .collect();
        self.insert_indexed(batch, digest, &ids)
    }

    fn insert_indexed(
        &mut self,
        batch: MicroBatch,
        digest: [u8; 32],
        ids: &[[u8; 32]],
    ) -> [u8; 32] {
        debug_assert_eq!(batch.tx_entries.len(), ids.len());
        if self.batches.contains_key(&digest) {
            return digest;
        }
        let encoded_bytes = cbor2::serialized_size(&batch)
            .ok()
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(1024);
        if encoded_bytes > MAX_VERIFIED_BATCH_STORE_BYTES {
            return digest;
        }
        if let Some(round) = batch.seed_round() {
            // A restarted origin may use a different sequence number. Never
            // let multiple announcements for one draw occupy multiple slots.
            if let Some(old) = self
                .per_validator_fifo
                .get(&batch.origin_validator_idx)
                .and_then(|fifo| {
                    fifo.iter()
                        .find(|d| self.get_batch(d).and_then(MicroBatch::seed_round) == Some(round))
                })
                .copied()
            {
                self.evict_digest(&old);
            }
        }
        while self.validator_batch_count(batch.origin_validator_idx) >= MAX_BATCHES_PER_VALIDATOR {
            let fifo = &self.per_validator_fifo[&batch.origin_validator_idx];
            let oldest = self
                .eviction_candidate(fifo)
                .expect("nonempty validator FIFO");
            self.evict_digest(&oldest);
        }
        while self.total_bytes.saturating_add(encoded_bytes) > MAX_VERIFIED_BATCH_STORE_BYTES {
            let oldest = self
                .eviction_candidate(&self.global_fifo)
                .expect("nonempty batch FIFO");
            self.evict_digest(&oldest);
        }
        let mut tx_pos = BTreeMap::new();
        for (idx, &tx_id) in ids.iter().enumerate() {
            tx_pos.insert(tx_id, idx);
            self.tx_to_batch.insert(tx_id, (digest, idx));
            if self.observed_tx_ids.insert(tx_id) {
                self.observed_tx_fifo.push_back(tx_id);
                while self.observed_tx_fifo.len() > MAX_MEMPOOL_TXS * 2 {
                    if let Some(old_tx) = self.observed_tx_fifo.pop_front() {
                        self.observed_tx_ids.remove(&old_tx);
                    }
                }
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(encoded_bytes);
        self.global_fifo.push_back(digest);
        self.per_validator_fifo
            .entry(batch.origin_validator_idx)
            .or_default()
            .push_back(digest);
        self.batches.insert(
            digest,
            StoredMicroBatch {
                batch,
                encoded_bytes,
                tx_pos,
            },
        );
        digest
    }
}

impl CompactProposal {
    fn for_announcement(block: &QtnSimplexBlock, store: &VerifiedBatchStore) -> Option<Self> {
        if !store.micro_batch_enabled {
            return None;
        }
        Self::from_block_and_store(block, store).filter(|cp| {
            !cp.batch_slices.is_empty()
                || cp
                    .inline_sys_ops
                    .iter()
                    .any(|op| matches!(op, CanonicalSysOpEntry::SubmitBeaconSeed { .. }))
        })
    }

    /// Compresses a sealed [`QtnSimplexBlock`] into a `~1.35 KB` [`CompactProposal`] referencing
    /// known [`MicroBatch`]es in `store` (`RFC-004` §6.2). Returns `None` if more than `16`
    /// transactions (`> 64 KiB`) are unbatched so the caller can fall back to `AnnounceBlock`.
    pub fn from_block_and_store(
        block: &QtnSimplexBlock,
        store: &VerifiedBatchStore,
    ) -> Option<Self> {
        let header = block.header.clone()?;
        let witnesses = block.detached_witnesses.as_ref()?;
        if block.canonical_txs.len() != witnesses.tx_witnesses.len()
            || block.canonical_sys_ops.len() != witnesses.sysop_witnesses.len()
        {
            return None;
        }
        let mut batch_slices: Vec<MicroBatchSliceRef> = Vec::new();
        // The proposer seed is a prefix, before threshold commands and gateway orders.
        // Match the exact witness as well as the canonical commitment.
        let mut op_cursor = 0;
        if let Some(fifo) = store.per_validator_fifo.get(&header.proposer_validator_idx) {
            while matches!(
                block.canonical_sys_ops.get(op_cursor),
                Some(CanonicalSysOpEntry::SubmitBeaconSeed { .. })
            ) && batch_slices.len() < MAX_COMPACT_PROPOSAL_BATCH_SLICES
            {
                let Some(slice) = fifo.iter().rev().find_map(|digest| {
                    let batch = store.get_batch(digest)?;
                    let i = batch
                        .sys_ops
                        .iter()
                        .position(|op| op == &block.canonical_sys_ops[op_cursor])?;
                    if i >= MAX_MICRO_BATCH_SYSOPS
                        || batch.witnesses.sysop_witnesses.get(i)
                            != Some(&witnesses.sysop_witnesses[op_cursor])
                    {
                        return None;
                    }
                    Some(MicroBatchSliceRef {
                        origin_validator_idx: batch.origin_validator_idx,
                        batch_seq: batch.batch_seq,
                        batch_digest: ByteArray::new(*digest),
                        tx_accept_mask: 0,
                        sysop_accept_mask: 1 << i,
                    })
                }) else {
                    break;
                };
                batch_slices.push(slice);
                op_cursor += 1;
            }
        }
        let mut cursor = 0usize;
        while cursor < block.canonical_txs.len()
            && batch_slices.len() < MAX_COMPACT_PROPOSAL_BATCH_SLICES
        {
            let first_id = block.canonical_txs[cursor].tx_id();
            let Some(&(bd, first_pos)) = store.tx_to_batch.get(&first_id) else {
                break;
            };
            let Some(stored) = store.batches.get(&bd) else {
                break;
            };
            if first_pos >= 64
                || stored.batch.tx_entries.get(first_pos) != Some(&block.canonical_txs[cursor])
                || stored.batch.witnesses.tx_witnesses.get(first_pos)
                    != Some(&witnesses.tx_witnesses[cursor])
            {
                break;
            }
            let mut mask = 1u64 << first_pos;
            let mut last_pos = first_pos;
            cursor += 1;
            while cursor < block.canonical_txs.len() {
                let next_id = block.canonical_txs[cursor].tx_id();
                let Some(&(nbd, npos)) = store.tx_to_batch.get(&next_id) else {
                    break;
                };
                if nbd != bd
                    || npos <= last_pos
                    || npos >= 64
                    || stored.batch.tx_entries.get(npos) != Some(&block.canonical_txs[cursor])
                    || stored.batch.witnesses.tx_witnesses.get(npos)
                        != Some(&witnesses.tx_witnesses[cursor])
                {
                    break;
                }
                mask |= 1u64 << npos;
                last_pos = npos;
                cursor += 1;
            }
            batch_slices.push(MicroBatchSliceRef {
                origin_validator_idx: stored.batch.origin_validator_idx,
                batch_seq: stored.batch.batch_seq,
                batch_digest: ByteArray::new(bd),
                tx_accept_mask: mask,
                sysop_accept_mask: 0,
            });
        }

        let rem_txs = block.canonical_txs.len() - cursor;
        if rem_txs > MAX_COMPACT_PROPOSAL_INLINE_TXS {
            return None;
        }
        let inline_sys_ops = block.canonical_sys_ops[op_cursor..].to_vec();
        let inline_txs = block.canonical_txs[cursor..].to_vec();
        let inline_witnesses = DetachedWitnessBundle {
            sysop_witnesses: witnesses.sysop_witnesses[op_cursor..].to_vec(),
            tx_witnesses: witnesses.tx_witnesses[cursor..].to_vec(),
        };
        let inline_bytes = cbor2::serialized_size(&(&inline_sys_ops, &inline_txs, &inline_witnesses))
            .ok()
            .and_then(|n| usize::try_from(n).ok())?;
        if inline_bytes > MAX_COMPACT_PROPOSAL_INLINE_BYTES {
            return None;
        }
        Some(Self {
            version: 1,
            header,
            batch_slices,
            inline_sys_ops,
            inline_txs,
            inline_witnesses,
        })
    }

    /// Attempts to assemble the full [`QtnSimplexBlock`] from `store`.
    /// - Returns `Ok(Ok(block))` when all referenced micro-batches are present and match all header roots.
    /// - Returns `Ok(Err(missing))` (`Vec<(origin_validator_idx, batch_digest)>`) when batches are missing.
    /// - Returns `Err(reason)` if the proposal violates structural bounds or header subtree roots.
    pub fn try_assemble_block(
        &self,
        store: &VerifiedBatchStore,
        participants: &[MlDsa65PublicKey],
    ) -> Result<Result<QtnSimplexBlock, Vec<(u16, [u8; 32])>>, String> {
        if self.version != 1 || self.header.version != SIMPLEX_HEADER_VERSION {
            return Err("COMPACT_PROPOSAL_UNSUPPORTED_VERSION".into());
        }
        if self.batch_slices.len() > MAX_COMPACT_PROPOSAL_BATCH_SLICES {
            return Err("COMPACT_PROPOSAL_TOO_MANY_BATCH_SLICES".into());
        }
        if self.header.tx_count as usize > MAX_PROPOSAL_USER_TXS
            || self.header.system_op_count as usize
                > MAX_PROPOSAL_THRESHOLD_CMDS + MAX_PROPOSAL_GATEWAY_ORDERS + 1
        {
            return Err("COMPACT_PROPOSAL_TOO_MANY_ENTRIES".into());
        }
        for tx in &self.inline_txs {
            tx.payload.validate_canonical()?;
        }
        if self.inline_txs.len() > MAX_COMPACT_PROPOSAL_INLINE_TXS {
            return Err("COMPACT_PROPOSAL_TOO_MANY_INLINE_TXS".into());
        }
        if self.inline_txs.len() != self.inline_witnesses.tx_witnesses.len()
            || self.inline_sys_ops.len() != self.inline_witnesses.sysop_witnesses.len()
        {
            return Err("COMPACT_PROPOSAL_INLINE_WITNESS_COUNT_MISMATCH".into());
        }
        let inline_sz = cbor2::serialized_size(&(
            &self.inline_sys_ops,
            &self.inline_txs,
            &self.inline_witnesses,
        ))
        .map_err(|e| e.to_string())?;
        if inline_sz > MAX_COMPACT_PROPOSAL_INLINE_BYTES as u64 {
            return Err("COMPACT_PROPOSAL_INLINE_PAYLOAD_TOO_LARGE".into());
        }
        let prop_idx = self.header.proposer_validator_idx as usize;
        let proposer_pk = participants
            .get(prop_idx)
            .ok_or("COMPACT_PROPOSAL_PROPOSER_OUT_OF_RANGE")?;

        let mut missing = Vec::new();
        for s in &self.batch_slices {
            if (s.origin_validator_idx as usize) >= participants.len() {
                return Err("COMPACT_PROPOSAL_SLICE_ORIGIN_OUT_OF_RANGE".into());
            }
            if !store.contains_batch(&s.batch_digest) {
                if !missing.iter().any(|(_, d)| d == &*s.batch_digest) {
                    missing.push((s.origin_validator_idx, *s.batch_digest));
                }
            }
        }
        if !missing.is_empty() {
            return Ok(Err(missing));
        }

        let mut canonical_sys_ops = Vec::with_capacity(self.header.system_op_count as usize);
        let mut sysop_witnesses = Vec::with_capacity(self.header.system_op_count as usize);
        let mut canonical_txs = Vec::with_capacity(self.header.tx_count as usize);
        let mut tx_witnesses = Vec::with_capacity(self.header.tx_count as usize);

        for s in &self.batch_slices {
            let batch = store
                .get_batch(&s.batch_digest)
                .ok_or("COMPACT_PROPOSAL_MISSING_BATCH")?;
            if batch.origin_validator_idx != s.origin_validator_idx
                || batch.batch_seq != s.batch_seq
            {
                return Err("COMPACT_PROPOSAL_SLICE_META_MISMATCH".into());
            }
            if s.sysop_accept_mask != 0 {
                if batch.sys_ops.len() < 32
                    && (s.sysop_accept_mask >> batch.sys_ops.len()) != 0
                {
                    return Err("COMPACT_PROPOSAL_SYSOP_MASK_OUT_OF_BOUNDS".into());
                }
                for j in 0..batch.sys_ops.len() {
                    if ((s.sysop_accept_mask >> j) & 1) == 1 {
                        canonical_sys_ops.push(batch.sys_ops[j].clone());
                        sysop_witnesses.push(batch.witnesses.sysop_witnesses[j].clone());
                    }
                }
            }
            if s.tx_accept_mask != 0 {
                if batch.tx_entries.len() < 64
                    && (s.tx_accept_mask >> batch.tx_entries.len()) != 0
                {
                    return Err("COMPACT_PROPOSAL_TX_MASK_OUT_OF_BOUNDS".into());
                }
                for i in 0..batch.tx_entries.len() {
                    if ((s.tx_accept_mask >> i) & 1) == 1 {
                        canonical_txs.push(batch.tx_entries[i].clone());
                        tx_witnesses.push(batch.witnesses.tx_witnesses[i].clone());
                    }
                }
            }
        }
        canonical_sys_ops.extend_from_slice(&self.inline_sys_ops);
        sysop_witnesses.extend_from_slice(&self.inline_witnesses.sysop_witnesses);
        canonical_txs.extend_from_slice(&self.inline_txs);
        tx_witnesses.extend_from_slice(&self.inline_witnesses.tx_witnesses);

        if canonical_txs.len() != self.header.tx_count as usize
            || canonical_sys_ops.len() != self.header.system_op_count as usize
        {
            return Err("COMPACT_PROPOSAL_ASSEMBLED_COUNT_MISMATCH".into());
        }
        let tx_ids: Vec<[u8; 32]> = canonical_txs.iter().map(CanonicalTxEntry::tx_id).collect();
        if compute_tx_subtree_root(&tx_ids) != *self.header.tx_subtree_root {
            return Err("COMPACT_PROPOSAL_TX_SUBTREE_ROOT_MISMATCH".into());
        }
        if !verify_canonical_sysops_root(&canonical_sys_ops, &self.header.system_ops_subtree_root) {
            return Err("COMPACT_PROPOSAL_SYSOPS_SUBTREE_ROOT_MISMATCH".into());
        }
        let detached = DetachedWitnessBundle {
            sysop_witnesses,
            tx_witnesses,
        };
        if detached.subtree_root() != *self.header.witness_subtree_root {
            return Err("COMPACT_PROPOSAL_WITNESS_SUBTREE_ROOT_MISMATCH".into());
        }

        Ok(Ok(QtnSimplexBlock {
            epoch: self.header.epoch,
            view: self.header.view,
            parent_view: self.header.parent_view,
            parent_digest: self.header.parent_digest,
            proposer_pk: ByteArray::new(*proposer_pk.as_array()),
            proposer_account: self.header.proposer_account,
            height: self.header.height,
            timestamp_unix_ms: self.header.timestamp_unix_ms,
            block_entropy: self.header.block_entropy,
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: self.header.block_state_root,
            expected_header_hash: self.header.header_hash,
            randao_reveal: self.header.randao_reveal,
            next_randao_commit: self.header.next_randao_commit,
            latest_strong_beacon: self.header.latest_strong_beacon,
            latest_strong_beacon_round: self.header.latest_strong_beacon_round,
            settled_strong_beacon: self.header.settled_strong_beacon.clone(),
            chain_id: self.header.chain_id.clone(),
            header: Some(self.header.clone()),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(detached),
        }))
    }
}

/// Wire protocol messages carried on the dedicated `CH_BACKFILL` multiplexed P2P channel.
#[derive(Clone, Debug, Cbor)]
pub enum QtnBackfillMessage {
    /// Broadcasts a proposed or requested [`QtnSimplexBlock`].
    AnnounceBlock {
        #[cbor(key = 1)]
        block: QtnSimplexBlock,
    },
    /// Requests the full [`QtnSimplexBlock`] matching `digest` from peers.
    RequestBlock {
        #[cbor(key = 2)]
        digest: ByteArray<32>,
    },
    /// Asks a peer for consecutive finalized blocks starting at `from_height` (catch-up).
    RequestFinalized {
        #[cbor(key = 3)]
        from_height: u64,
    },
    /// Consecutive finalized blocks answering `RequestFinalized`. Authenticated either by the last
    /// block's direct `certificate` (hot window) or by `auth = Some(LandmarkAnchored { .. })` (cold >24h window).
    FinalizedBatch {
        #[cbor(key = 4)]
        blocks: Vec<QtnSimplexBlock>,
        #[cbor(key = 5)]
        #[serde(default)]
        certificate: ByteBuf,
        #[cbor(key = 6)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<BatchFinalityAuth>,
    },
    /// Broadcasts a compact micro-batch-referenced proposal (`~1.35 KB` for 1,000 txs, `RFC-004` §6.2).
    AnnounceCompactProposal {
        #[cbor(key = 7)]
        proposal: CompactProposal,
    },
}

/// One finalized L1 block entry certified by a real `MlDsa65Certificate` (`>= 2f + 1` validators).
#[derive(Clone, Debug)]
pub struct FinalizedSimplexEntry {
    pub epoch: u64,
    pub view: u64,
    pub height: u64,
    pub digest: Sha256Digest,
    /// Digest of the block `certificate` finalizes: this block, or a descendant whose
    /// finalization committed this block as an ancestor.
    pub certified_digest: Sha256Digest,
    pub simplex_block: QtnSimplexBlock,
    pub ledger_block: FinalizedPublicBlock,
    pub certificate: MlDsa65Certificate,
    pub encoded_certificate: Vec<u8>,
}

/// A finalized block as served by `/rpc/block/{height}`, from memory or the QMDB archive.
#[derive(Clone, Debug)]
pub struct FinalizedBlockInfo {
    pub digest: Sha256Digest,
    /// Digest of the block `encoded_certificate` finalizes (this block or a descendant).
    pub certified_digest: Sha256Digest,
    pub simplex_block: QtnSimplexBlock,
    pub tx_count: usize,
    pub certificate_signers: usize,
    pub encoded_certificate: Vec<u8>,
}

impl From<&FinalizedSimplexEntry> for FinalizedBlockInfo {
    fn from(e: &FinalizedSimplexEntry) -> Self {
        Self {
            digest: e.digest,
            certified_digest: e.certified_digest,
            simplex_block: e.simplex_block.clone(),
            tx_count: e.ledger_block.tx_count,
            certificate_signers: e.certificate.signers.count(),
            encoded_certificate: e.encoded_certificate.clone(),
        }
    }
}

/// Consecutive finalized blocks authenticated either by the last block's `MlDsa65Certificate` or
/// by a permanent `L1LandmarkRecord` (`RFC-004` §4.3).
#[derive(Clone, Debug)]
pub struct FinalizedRange {
    pub blocks: Vec<QtnSimplexBlock>,
    pub certificate: Vec<u8>,
    pub auth: Option<BatchFinalityAuth>,
}

/// Accumulates consecutive finalized blocks for a `FinalizedBatch`, cutting only after a block
/// that carries its own finalization certificate (which then authenticates the whole batch).
#[derive(Default)]
struct BatchBuilder {
    blocks: Vec<QtnSimplexBlock>,
    bytes: usize,
    cut: Option<(usize, Vec<u8>)>,
}

impl BatchBuilder {
    /// Adds the next finalized block; returns `false` once the batch is full.
    fn push(
        &mut self,
        block: QtnSimplexBlock,
        encoded_len: usize,
        own_certificate: Option<&[u8]>,
    ) -> bool {
        // Cold catch-up entries have neither witnesses nor a direct certificate.
        // A later hot cut cannot authenticate them in strict replay mode.
        if block.header.is_some() && block.detached_witnesses.is_none() {
            return false;
        }
        let own_certificate = own_certificate.filter(|cert| !cert.is_empty());
        let next_bytes = self.bytes.saturating_add(encoded_len);
        let cert_len = own_certificate.map_or(0, <[u8]>::len);
        let total_with_cert = next_bytes.saturating_add(cert_len).saturating_add(64);
        // Once we already have a valid self-certified cut, respect `MAX_SYNC_BATCH_HARD_BYTES`;
        // before the first cut, allow up to `MAX_SYNC_BATCH_FIRST_CUT_BYTES` so large blocks or
        // uncertified ancestor runs cannot stall catch-up.
        let limit = if self.cut.is_some() {
            MAX_SYNC_BATCH_HARD_BYTES
        } else {
            MAX_SYNC_BATCH_FIRST_CUT_BYTES
        };
        if total_with_cert > limit || self.blocks.len() >= MAX_SYNC_BATCH_ACCEPT_BLOCKS {
            return false;
        }
        self.bytes = next_bytes;
        self.blocks.push(block);
        match own_certificate {
            Some(cert) => {
                self.cut = Some((self.blocks.len(), cert.to_vec()));
                self.blocks.len() < MAX_SYNC_BATCH_BLOCKS
                    && self.bytes < MAX_SYNC_BATCH_BYTES
            }
            None => true,
        }
    }

    fn finish(mut self) -> Option<FinalizedRange> {
        let (len, certificate) = self.cut?;
        self.blocks.truncate(len);
        Some(FinalizedRange {
            blocks: self.blocks,
            certificate,
            auth: None,
        })
    }
}

/// Follow-up work for the `CH_BACKFILL` actor after handling one message.
#[derive(Default)]
struct BackfillActions {
    /// Missing parent digests to request from the peer.
    request_blocks: Vec<Sha256Digest>,
    /// Height to request the next `FinalizedBatch` from, when catching up.
    request_finalized_from: Option<u64>,
    /// Newly finalized entries and their incremental [`StateDelta`]s to persist.
    committed: Vec<(FinalizedSimplexEntry, StateDelta)>,
    /// Verified permanent [`L1LandmarkRecord`]s obtained during cold `LandmarkAnchored` catch-up.
    landmarks_to_persist: Vec<L1LandmarkRecord>,
}

pub(crate) fn digest_bytes(digest: &Sha256Digest) -> [u8; 32] {
    digest.as_ref().try_into().expect("32-byte digest")
}

pub(crate) fn extract_cert_signatures(cert: &MlDsa65Certificate) -> Option<Vec<(u16, ByteBuf)>> {
    let mut out = Vec::with_capacity(cert.signatures.len());
    for (signer, lazy_sig) in cert.signers.iter().zip(cert.signatures.iter()) {
        let sig = lazy_sig.get()?;
        let idx = u16::try_from(usize::from(signer)).ok()?;
        out.push((idx, ByteBuf::from(sig.as_ref().to_vec())));
    }
    Some(out)
}

fn is_l1_landmark_boundary(
    genesis_ms: u64,
    height: u64,
    timestamp_ms: u64,
    emission_slots: u64,
) -> bool {
    if genesis_ms == 0 {
        return height > 0
            && height.is_multiple_of(qtn_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS);
    }
    let slot = qtn_core::clock::wall_slot(genesis_ms, timestamp_ms);
    let window = qtn_core::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
    // Even after a long gap the emission cap spans more than one complete window.
    slot / window > slot.saturating_sub(emission_slots) / window
}

/// Checks that `certificate` is a valid Simplex finalization of `header`.
pub(crate) fn verify_header_finalization(
    scheme: &MlDsa65SimplexScheme,
    header: &SimplexHeader,
    certificate: &MlDsa65Certificate,
) -> bool {
    let digest = Sha256Digest::from(header.simplex_digest());
    let round = Round::new(Epoch::new(header.epoch), View::new(header.view));
    let proposal = Proposal::new(round, View::new(header.parent_view), digest);
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_F1A1);
    scheme.verify_certificate(
        &mut rng,
        SimplexSubject::Finalize {
            proposal: &proposal,
        },
        certificate,
        &Sequential,
    )
}

/// Checks that `certificate` is a valid Simplex finalization of `block` (with digest `digest`).
pub(crate) fn verify_finalization(
    scheme: &MlDsa65SimplexScheme,
    block: &QtnSimplexBlock,
    digest: Sha256Digest,
    certificate: &MlDsa65Certificate,
) -> bool {
    let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
    let proposal = Proposal::new(round, View::new(block.parent_view), digest);
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_F1A1);
    scheme.verify_certificate(
        &mut rng,
        SimplexSubject::Finalize {
            proposal: &proposal,
        },
        certificate,
        &Sequential,
    )
}

#[derive(Clone, Copy, Debug)]
struct BlockAnchorMeta {
    height: u64,
    last_block_timestamp_ms: u64,
}

struct CachedBlock {
    simplex_block: QtnSimplexBlock,
    ledger_block: FinalizedPublicBlock,
    state_delta: StateDelta,
}

pub(crate) struct PendingProposal {
    parent_digest: Sha256Digest,
    proposer_account: AccountId,
    accepted_txs: Vec<SignedPasskeyTx>,
    prepared: PreparedSimplexBlock,
}

type PendingVerify = (
    SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    oneshot::Sender<bool>,
);

/// Lightweight read-only summary for `/rpc/status`, avoiding cloning the full [`ChainLedgerSnapshot`].
#[derive(Clone, Debug)]
pub struct ConsensusStatusSummary {
    pub chain_id: String,
    pub height: u64,
    pub finalized_count: usize,
    pub genesis_unix_ms: u64,
    pub last_block_timestamp_ms: u64,
    pub last_block_header_hash: [u8; 32],
    pub fast_beacon: [u8; 32],
    pub latest_strong_beacon: [u8; 32],
    pub latest_strong_beacon_round: u64,
    pub beacon_window_blocks: u64,
    pub beacon_window_slots: u64,
    pub beacon_buffer_count: usize,
    pub proposal_lag_warnings_total: u64,
    pub total_supply_uqtn: u64,
    pub total_gas_supply: u64,
    pub observed_equivocations: usize,
    pub last_storage_commit: Option<StorageCommitSummary>,
}

/// Shared local consensus + execution state for one `qtn-validator` node.
pub struct QtnConsensusState {
    pub template: Arc<QtnGenesisTemplate>,
    pub scheme: MlDsa65SimplexScheme,
    pub genesis_digest: Sha256Digest,
    /// Lightweight 16-byte `(height, last_block_timestamp_ms)` anchor for `genesis_digest` and
    /// every verified candidate/finalized digest (`MT-01`: zero full-state snapshot copies).
    snapshots: BTreeMap<Sha256Digest, BlockAnchorMeta>,
    /// Verified block cache keyed by [`QtnSimplexBlock::digest`].
    verified_blocks: BTreeMap<Sha256Digest, CachedBlock>,
    /// Raw blocks received over `CH_BACKFILL` awaiting verification or parent resolution.
    received_raw: BTreeMap<Sha256Digest, QtnSimplexBlock>,
    /// Pending `Automaton::verify` requests waiting for a block digest to arrive on `CH_BACKFILL`.
    pending_verifies: BTreeMap<Sha256Digest, Vec<PendingVerify>>,
    /// Pending `Automaton::verify` requests whose block arrived before its parent was verified.
    waiting_on_parent: BTreeMap<Sha256Digest, Vec<(Sha256Digest, PendingVerify)>>,
    /// Pending user / fraud-proof transactions waiting for inclusion in a proposed block.
    mempool: VecDeque<SignedPasskeyTx>,
    threshold_pool: BTreeMap<(u64, u8), qtn_core::threshold::Command>,
    threshold_revision: u64,
    mempool_revision: u64,
    order_revision: u64,
    idle_wakeup: Option<futures::channel::oneshot::Sender<()>>,
    beacon_mpk: Option<Arc<qtn_core::pq_vetkd::ValidatedVetKdMpk>>,
    cached_local_beacon_seed: Option<Arc<SystemOp>>,
    order_pool: BTreeMap<[u8; 32], qtn_core::threshold::GatewayOrder>,
    mempool_seen: BTreeSet<[u8; 32]>,
    /// Most recent canonical finalized chain entries (consecutive heights), capped at
    /// `finalized_log_cap`.
    finalized_log: Vec<FinalizedSimplexEntry>,
    /// In-memory finalized window size (defaults to [`MAX_FINALIZED_LOG_ENTRIES`]).
    finalized_log_cap: usize,
    /// Total number of blocks finalized by this validator (not capped like `finalized_log`).
    finalized_total: usize,
    /// Digests of finalized blocks in the retained window plus `tip_digest` (bounded).
    finalized_digests: BTreeSet<Sha256Digest>,
    /// Simplex digest of the latest finalized block (genesis or the restored checkpoint anchor
    /// before the first finalization).
    tip_digest: Sha256Digest,
    /// `(epoch, view)` of the latest finalized block committed in this session (used to ignore
    /// stale historical finalizations already evicted from `finalized_digests`).
    tip_epoch: u64,
    validator_epoch: Option<u64>,
    tip_view: u64,
    /// Finalizations whose blocks were still backfilling when the finality certificate arrived
    /// (at most [`MAX_DEFERRED_FINALIZATIONS`], oldest dropped first).
    deferred_finalizations: VecDeque<(u64, u64, Sha256Digest, MlDsa65Certificate)>,
    /// `from_height` of the outstanding `RequestFinalized`, how many catch-up triggers were
    /// suppressed since it was sent, rotating cursor across validator peers, and highest peer
    /// block height observed.
    sync_requested: Option<u64>,
    sync_suppressed: u32,
    sync_peer_cursor: usize,
    highest_announced_height: u64,
    /// Single authoritative finalized ledger state machine (`MT-01`: mutated incrementally in `O(Δ)`).
    canonical_chain: Box<QuantumTrustChain>,
    pub(crate) beacon_tip: Arc<RwLock<Arc<crate::validator_rpc::TipBeaconBundleCache>>>,
    /// Lock-free persistent `rpds` account-credential & `dACME` snapshot updated in `O(Δ log A)`
    /// on block finalization so RPC & micro-batch workers verify signatures outside the mutex (`RFC-004` §5.3).
    auth_snapshot: Arc<RwLock<Arc<ChainAuthSnapshot>>>,
    /// Attributable Simplex equivocation evidence extracted from `Activity` reports.
    equivocations: Vec<(MlDsa65PublicKey, SigningFraudEvidence)>,
    /// Waiters triggered whenever `finalized_log.len()` reaches or exceeds target count.
    finality_waiters: Vec<(usize, oneshot::Sender<FinalizedSimplexEntry>)>,
    /// Latest four-pillar storage commit summary (when durable storage is attached).
    last_storage_commit: Option<StorageCommitSummary>,
    /// When `true` (storage-backed consensus node), synchronous `verify_standalone_block`
    /// MUST reject any un-preverified block instead of silently hashing standalone V8 roots.
    require_external_commitments: bool,
    /// Secret master seed for this validator's stateless-seed `RANDAO` chain (`r_k`, `C_{k+1}`)
    /// and deterministic `StrongBeacon` FO-IBE seed encryption.
    randao_master_seed: Zeroizing<[u8; 32]>,
    /// Optional monotonic wall-clock source (unix ms). Used ONLY for proposal timestamp selection
    /// (`max(parent_ts + 1, now_ms)`) and live `+5s` (`MAX_FUTURE_CLOCK_SKEW_MS`) consensus voting;
    /// historical replay / catch-up never reads `wall_clock_ms`.
    wall_clock_ms: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    proposal_lag_warnings_total: std::sync::atomic::AtomicU64,
    last_lag_warning: Option<std::time::Instant>,
    /// Local monotonic receipt instant for each verified/finalized parent block (`R2-TB-07`:
    /// anchors proposal pacing to local arrival time so a `+4.9s` forward-skewed Byzantine parent
    /// cannot stall the next honest leader past `leader_timeout`).
    parent_received_instant: BTreeMap<Sha256Digest, std::time::Instant>,
    /// Optional pinned WOTS-C `validator_set_root` (`FinalityAggregateAir` upper 6-level root)
    /// authenticating `L1LandmarkAuthProof::Stark` records during P2P catch-up (`RFC-004` §4.1).
    wots_validator_set_root: Option<[u8; 32]>,
    /// Subscribers notified asynchronously whenever a new [`L1LandmarkRecord`] is persisted.
    landmark_notifiers: Vec<futures::channel::mpsc::UnboundedSender<L1LandmarkRecord>>,
    /// Shared verified micro-batch store (`CH_MEMPOOL_BATCH = 9`, `RFC-004` §6.1–§6.2).
    pub batch_store: Arc<Mutex<VerifiedBatchStore>>,
    /// Newly admitted local transactions awaiting routing by [`spawn_micro_batch_actor`].
    micro_batch_outbox: VecDeque<SignedPasskeyTx>,
}

/// Cached next-leader speculative proposal built during the Notarize vote-aggregation RTT window
/// (`RFC-004` §6.3, `~0 ms` zero-latency proposal emission on view entry).
pub(crate) struct PrebuiltNextProposal {
    pub epoch: u64,
    pub view: u64,
    pub parent_view: u64,
    pub parent_digest: Sha256Digest,
    pub predicted_ts_ms: u64,
    pub threshold_revision: u64,
    pub mempool_revision: u64,
    pub order_revision: u64,
    pub prep_token: Option<u64>,
    pub digest: Sha256Digest,
    pub block: QtnSimplexBlock,
    pub header_hash: [u8; 32],
}

fn transient_proposal_error(err: &str) -> bool {
    [
        "BLOCK_GAS_LIMIT_EXCEEDED",
        "GAS_WINDOW_MINT_CAP_EXCEEDED",
        "BLOCK_RATE_LIMITED",
        "SIGNING_DISPUTE_STILL_OPEN",
        "UNBOND_COOLDOWN_ACTIVE",
        "threshold backlog full",
        "vetKD order already pending for caller",
        "TIMELOCK_LOCKED",
        "RESHARE_PHASE_NOT_DUE",
        "VETKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN",
    ]
    .iter()
    .any(|e| err.contains(e))
}

impl QtnConsensusState {
    pub fn new(template: QtnGenesisTemplate, scheme: MlDsa65SimplexScheme) -> Self {
        let genesis_digest = template.genesis_digest();
        let mut canonical_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("valid QtnGenesisTemplate snapshot");
        // Keep ONLY the `~4 KiB` frontier-only MTC commitment tracker in `canonical_chain` so
        // `QtnStorageEngine` is the single disk-backed MTC tile owner (`R2-MT-02`).
        canonical_chain.cert_registry.mtc_logs =
            canonical_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        let mut snapshots = BTreeMap::new();
        snapshots.insert(
            genesis_digest,
            BlockAnchorMeta {
                height: canonical_chain.height,
                last_block_timestamp_ms: canonical_chain.last_block_timestamp_ms,
            },
        );
        let mut randao_master_seed = Zeroizing::new([0u8; 32]);
        match scheme.signing_key() {
            Some(sk) => {
                randao_master_seed =
                    qtn_core::chain_kernel::derive_validator_randao_master_seed(sk.seed_bytes());
            }
            None => os_seeded_rng().fill(&mut *randao_master_seed),
        }
        let initial_auth_snapshot = Arc::new(RwLock::new(Arc::new(ChainAuthSnapshot::from_chain(
            &canonical_chain,
        ))));
        Self {
            template: Arc::new(template),
            scheme,
            genesis_digest,
            snapshots,
            verified_blocks: BTreeMap::new(),
            received_raw: BTreeMap::new(),
            pending_verifies: BTreeMap::new(),
            waiting_on_parent: BTreeMap::new(),
            mempool: VecDeque::new(),
            threshold_pool: BTreeMap::new(),
            threshold_revision: 0,
            mempool_revision: 0,
            order_revision: 0,
            idle_wakeup: None,
            beacon_mpk: qtn_core::pq_vetkd::ValidatedVetKdMpk::try_new(
                canonical_chain.vetkd_mpk.clone(),
            )
            .ok()
            .map(Arc::new),
            cached_local_beacon_seed: None,
            order_pool: BTreeMap::new(),
            mempool_seen: BTreeSet::new(),
            finalized_log: Vec::new(),
            finalized_log_cap: MAX_FINALIZED_LOG_ENTRIES,
            finalized_total: 0,
            finalized_digests: BTreeSet::new(),
            tip_digest: genesis_digest,
            tip_epoch: 0,
            validator_epoch: None,
            tip_view: 0,
            deferred_finalizations: VecDeque::new(),
            sync_requested: None,
            sync_suppressed: 0,
            sync_peer_cursor: 0,
            highest_announced_height: 0,
            beacon_tip: Arc::new(RwLock::new(Arc::new(
                crate::validator_rpc::TipBeaconBundleCache::new(&canonical_chain),
            ))),
            canonical_chain,
            auth_snapshot: initial_auth_snapshot,
            equivocations: Vec::new(),
            finality_waiters: Vec::new(),
            last_storage_commit: None,
            require_external_commitments: false,
            randao_master_seed,
            wall_clock_ms: None,
            proposal_lag_warnings_total: Default::default(),
            last_lag_warning: None,
            parent_received_instant: {
                let mut m = BTreeMap::new();
                m.insert(genesis_digest, std::time::Instant::now());
                m
            },
            wots_validator_set_root: None,
            landmark_notifiers: Vec::new(),
            batch_store: Arc::new(Mutex::new(VerifiedBatchStore::new())),
            micro_batch_outbox: VecDeque::new(),
        }
    }

    /// Pins the active epoch's WOTS-C `validator_set_root` (`FinalityAggregateAir` upper Merkle root).
    pub fn set_wots_validator_set_root(&mut self, root: [u8; 32]) {
        self.wots_validator_set_root = Some(root);
    }

    /// Returns the pinned WOTS-C `validator_set_root`, if configured.
    pub fn wots_validator_set_root(&self) -> Option<[u8; 32]> {
        self.wots_validator_set_root
    }

    /// Subscribes to newly persisted local [`L1LandmarkRecord`]s (used by [`spawn_landmark_wots_actor`]).
    pub fn subscribe_landmarks(
        &mut self,
    ) -> futures::channel::mpsc::UnboundedReceiver<L1LandmarkRecord> {
        let (tx, rx) = futures::channel::mpsc::unbounded();
        self.landmark_notifiers.push(tx);
        rx
    }

    pub(crate) fn notify_landmark_persisted(&mut self, record: &L1LandmarkRecord) {
        self.landmark_notifiers
            .retain(|tx| tx.unbounded_send(record.clone()).is_ok());
    }

    /// Enqueues a signed transaction into this validator's local mempool (deduplicated and capped
    /// at [`MAX_MEMPOOL_TXS`]) and stages it for `CH_MEMPOOL_BATCH` primary/backup dissemination.
    pub fn submit_tx(&mut self, tx: SignedPasskeyTx) -> bool {
        self.try_submit_tx(tx).unwrap_or(false)
    }

    fn wake_proposer(&mut self) {
        if let Some(wake) = self.idle_wakeup.take() {
            let _ = wake.send(());
        }
    }

    fn has_pending_work(&self) -> bool {
        !self.mempool.is_empty() || !self.threshold_pool.is_empty() || !self.order_pool.is_empty()
    }

    pub(crate) fn try_submit_tx(&mut self, tx: SignedPasskeyTx) -> Result<bool, &'static str> {
        let digest = tx.signing_digest();
        if self.mempool_seen.contains(&digest) {
            return Ok(false);
        }
        if self.mempool.len() >= MAX_MEMPOOL_TXS {
            return Err("MEMPOOL_FULL");
        }
        self.mempool_seen.insert(digest);
        if self.micro_batch_outbox.len() >= MAX_MEMPOOL_TXS {
            self.micro_batch_outbox.pop_front();
        }
        self.micro_batch_outbox.push_back(tx.clone());
        self.mempool.push_back(tx);
        self.mempool_revision = self.mempool_revision.wrapping_add(1);
        self.wake_proposer();
        Ok(true)
    }

    /// Ingests pre-verified transactions from a network [`MicroBatch`] into `mempool` without
    /// re-queuing them into `micro_batch_outbox` (preventing re-broadcast loops).
    pub(crate) fn ingest_verified_micro_batch_txs(
        &mut self,
        txs: Vec<SignedPasskeyTx>,
        ids: Vec<[u8; 32]>,
    ) -> usize {
        debug_assert_eq!(txs.len(), ids.len());
        let mut added = 0usize;
        for (tx, digest) in txs.into_iter().zip(ids) {
            if self.mempool_seen.contains(&digest) || self.mempool.len() >= MAX_MEMPOOL_TXS {
                continue;
            }
            if self
                .canonical_chain
                .accounts
                .get(&tx.sender)
                .is_some_and(|a| tx.nonce <= a.tx_nonce)
            {
                continue;
            }
            self.mempool_seen.insert(digest);
            self.mempool.push_back(tx);
            added += 1;
        }
        if added != 0 {
            self.mempool_revision = self.mempool_revision.wrapping_add(1);
            self.wake_proposer();
        }
        added
    }

    /// Number of signed transactions currently queued in this validator's local mempool.
    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    /// Looks up a verified or raw received [`QtnSimplexBlock`] cached by consensus digest.
    #[cfg(test)]
    pub(crate) fn block_by_digest(&self, d: &Sha256Digest) -> Option<QtnSimplexBlock> {
        self.verified_blocks
            .get(d)
            .map(|c| c.simplex_block.clone())
            .or_else(|| self.received_raw.get(d).cloned())
    }

    pub(crate) fn drain_micro_batch_outbox(&mut self, max_items: usize) -> Vec<SignedPasskeyTx> {
        let take = self.micro_batch_outbox.len().min(max_items);
        self.micro_batch_outbox.drain(..take).collect()
    }

    /// Returns this validator's participant index (`0..N`) if it is an active signer in `scheme`.
    pub fn local_validator_index(&self) -> Option<u16> {
        let my_pk = self.scheme.signing_key()?.public_key();
        self.scheme
            .participants()
            .iter()
            .position(|p| p == &my_pk)
            .and_then(|i| u16::try_from(i).ok())
    }

    /// Returns `Some(my_pk)` if this validator is Commonware `RoundRobin::<Sha256>`'s scheduled
    /// leader for `(epoch, view)` (`RFC-004` §6.3).
    pub fn is_local_round_robin_leader(&self, epoch: u64, view: u64) -> Option<MlDsa65PublicKey> {
        let my_pk = self.scheme.signing_key()?.public_key();
        let participants = self.scheme.participants();
        if participants.is_empty() {
            return None;
        }
        let elector =
            <RoundRobin<Sha256> as ElectorConfig<MlDsa65SimplexScheme>>::build(
                RoundRobin::<Sha256>::default(),
                participants,
            );
        let leader_idx = elector.elect(Round::new(Epoch::new(epoch), View::new(view)), ());
        let elected_pk = participants.get(usize::from(leader_idx))?;
        (elected_pk == &my_pk).then_some(my_pk)
    }

    /// Exports a full `ChainLedgerSnapshot` on demand for explicit checkpointing/tests (`MT-01`).
    pub fn canonical_snapshot(&self) -> ChainLedgerSnapshot {
        self.canonical_chain
            .try_export_ledger_snapshot()
            .expect("canonical_chain snapshot export failed")
    }

    /// Fallible full snapshot export propagating serialization errors (`MT-01`).
    pub fn try_canonical_snapshot(&self) -> Result<ChainLedgerSnapshot, String> {
        self.canonical_chain.try_export_ledger_snapshot()
    }

    fn publish_beacon_tip(&self) {
        self.batch_store.lock().unwrap().settled_beacon_round =
            self.canonical_chain.latest_strong_beacon_round;
        let tip = Arc::new(crate::validator_rpc::TipBeaconBundleCache::new(
            &self.canonical_chain,
        ));
        *self.beacon_tip.write().unwrap() = tip;
    }

    pub(crate) fn beacon_entry(
        &self,
        key: &[u8; 32],
    ) -> Option<qtn_core::state_delta::BeaconNamespaceEntry> {
        self.canonical_chain.beacon_entries.get(key).cloned()
    }

    /// Lightweight status snapshot for `/rpc/status` without cloning `ChainLedgerSnapshot`.
    pub fn status_summary(&self) -> ConsensusStatusSummary {
        ConsensusStatusSummary {
            chain_id: self.canonical_chain.chain_id.clone(),
            height: self.canonical_chain.height,
            finalized_count: self.finalized_total,
            genesis_unix_ms: self.canonical_chain.genesis_unix_ms,
            last_block_timestamp_ms: self.canonical_chain.last_block_timestamp_ms,
            last_block_header_hash: self.canonical_chain.last_block_header_hash,
            fast_beacon: self.canonical_chain.fast_beacon,
            latest_strong_beacon: self.canonical_chain.latest_strong_beacon,
            latest_strong_beacon_round: self.canonical_chain.latest_strong_beacon_round,
            beacon_window_blocks: self.canonical_chain.beacon_window_blocks,
            beacon_window_slots: self.canonical_chain.beacon_window_slots,
            beacon_buffer_count: self.canonical_chain.beacon_buffer.len(),
            proposal_lag_warnings_total: self
                .proposal_lag_warnings_total
                .load(std::sync::atomic::Ordering::Relaxed),
            total_supply_uqtn: self.canonical_chain.total_liquid_and_locked_supply_uqtn,
            total_gas_supply: self.canonical_chain.total_gas_supply,
            observed_equivocations: self.equivocations.len(),
            last_storage_commit: self.last_storage_commit.clone(),
        }
    }

    /// Returns a read-only summary of all currently pending threshold syscalls and active vetKD
    /// perturbation-pool headroom for autonomous restartable order drivers (`B12`).
    pub fn pending_threshold_orders_summary(&self) -> serde_json::Value {
        let vetkd_epoch = self
            .canonical_chain
            .committee_epochs
            .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
            .map(|s| s.epoch)
            .unwrap_or(1);
        let vetkd_threshold = self
            .canonical_chain
            .committee_epochs
            .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
            .map(|s| s.threshold)
            .unwrap_or(self.canonical_chain.vetkd_mpk.threshold);
        let remaining_slots = self
            .canonical_chain
            .threshold_accounting
            .vetkd_epoch_remaining_slots(vetkd_epoch);
        let usage = &self.canonical_chain.threshold_accounting;
        let budget = usage.vetkd_budget().ok().flatten().map(|b| {
            serde_json::json!({
                "master_key_id": hex::encode(*b.key_id), "used": b.used, "scheduled": b.scheduled,
                "targeted": b.targeted, "pending": b.pending, "maintenance": b.maintenance,
                "recovery": b.recovery, "free": b.free().ok(), "used_new": b.used_new,
                "state_key": hex::encode(qtn_core::state_delta::vetkd_budget_state_key(&b.key_id)),
            })
        });
        let orders: Vec<serde_json::Value> = self
            .canonical_chain
            .pending_syscalls
            .iter()
            .map(|call| {
                let exec = call.execution();
                let (kind, scope, identity) = match call {
                    qtn_core::chain_kernel::QueuedThresholdSyscall::VetKdDerive {
                        enforced_scope,
                        identity,
                        ..
                    } => ("vetkd_derive", Some(enforced_scope.as_str()), Some(identity.as_str())),
                    qtn_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign { .. } => {
                        ("x509_sign", None, None)
                    }
                };
                let (
                    expires_at_height,
                    beacon_round,
                    attempt,
                    attempt_deadline,
                    active_authorization_id_hex,
                    active_signers,
                ) = match exec {
                    Some(e) => (
                        e.context.expires_at_height,
                        e.beacon_round,
                        e.next_attempt,
                        e.attempt_deadline,
                        e.derivation
                            .as_ref()
                            .map(|d| hex::encode(*d.attempt.authorization_id)),
                        e.derivation.as_ref().map(|d| d.signers.clone()),
                    ),
                    None => (0, None, 0, 0, None, None),
                };
                serde_json::json!({
                    "call_id": call.call_id(),
                    "kind": kind,
                    "signing_purpose": exec.and_then(|e| (kind == "x509_sign").then_some(
                        if e.crl.is_some() { "crl" } else if e.self_test.is_some() { "self_test" } else { "leaf" }
                    )),
                    "key_slot": exec.map(|e| e.context.key_slot.tag_byte()),
                    "key_id": exec.map(|e| hex::encode(*e.context.key_id)),
                    "issuer_threshold": exec.filter(|_| kind == "x509_sign")
                        .and_then(|e| self.canonical_chain.committee_epochs.get(&e.context.key_slot)).map(|s| s.threshold),
                    "signing_batch": exec.and_then(|e| e.signing.as_ref()).map(|s| serde_json::json!({
                        "bundle_id": s.manifest.bundle_id,
                        "batch": s.batch.batch_idx,
                        "context_hex": qtn_zk::threshold::hash("BatchContext", &s.batch).ok().map(hex::encode),
                        "lock_hex": s.lock.as_ref().and_then(|l| qtn_zk::threshold::hash("SigningDecision", l).ok()).map(hex::encode)
                    })),
                    "enqueued_height": call.enqueued_height(),
                    "expires_at_height": expires_at_height,
                    "beacon_round": beacon_round,
                    "enforced_scope": scope,
                    "identity": identity,
                    "next_attempt": attempt,
                    "attempt_deadline": attempt_deadline,
                    "active_authorization_id_hex": active_authorization_id_hex,
                    "active_decision_hex": exec.and_then(|e| e.derivation.as_ref())
                        .and_then(|d| qtn_zk::threshold::hash("VetKdDecision", d).ok()).map(hex::encode),
                    "active_signers": active_signers,
                })
            })
            .collect();
        serde_json::json!({
            "chain_id": self.canonical_chain.chain_id,
            "height": self.canonical_chain.height,
            "vetkd_epoch": vetkd_epoch,
            "vetkd_budget": budget,
            "vetkd_capacity": self.canonical_chain.threshold_accounting.vetkd_epoch_pool_capacity(vetkd_epoch),
            "vetkd_threshold": vetkd_threshold,
            "vetkd_epoch_remaining_slots": remaining_slots,
            "pending_orders": orders,
        })
    }

    /// Returns a clone of the shared lock-free `ChainAuthSnapshot` handle so HTTP RPC & micro-batch
    /// workers can verify `ML-DSA-65` / `ES256` / `dACME` signatures outside `Mutex<QtnConsensusState>`.
    pub fn auth_snapshot_handle(&self) -> Arc<RwLock<Arc<ChainAuthSnapshot>>> {
        Arc::clone(&self.auth_snapshot)
    }

    /// Reads the latest immutable `ChainAuthSnapshot` (`O(1)` `Arc` clone).
    pub fn current_auth_snapshot(&self) -> Arc<ChainAuthSnapshot> {
        self.auth_snapshot.read().unwrap().clone()
    }

    /// `O(log A)` single-account lookup for `/rpc/account/{id}` without cloning `ChainLedgerSnapshot`.
    pub fn account_state(&self, id: AccountId) -> Option<PasskeyAccountState> {
        self.canonical_chain.accounts.get(&id).cloned()
    }

    /// Verifies Passkey signature/nonce/ratchet rules for `tx` against the sender account alone,
    /// avoiding a full `ChainLedgerSnapshot` clone on every `POST /rpc/tx`.
    pub fn verify_passkey_tx(&self, tx: &SignedPasskeyTx) -> Result<(), String> {
        self.current_auth_snapshot()
            .verify_mempool_tx_admission(tx)
            .map(|_| ())
    }

    /// Configures whether synchronous verification forbids fallback to standalone `None` commitments.
    pub fn set_require_external_commitments(&mut self, required: bool) {
        self.require_external_commitments = required;
    }

    /// Attaches a monotonic wall-clock source (unix ms) for proposal timestamp selection and live
    /// `+5s` (`MAX_FUTURE_CLOCK_SKEW_MS`) future-skew vote gating (`QTN-BFT-CLOCK-BEACON-V1` §2.1).
    pub fn set_wall_clock(&mut self, clock: impl Fn() -> u64 + Send + Sync + 'static) {
        self.wall_clock_ms = Some(Arc::new(clock));
    }

    fn next_proposal_timestamp_ms(&self, parent_ts_ms: u64) -> u64 {
        let floor = parent_ts_ms.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS);
        match &self.wall_clock_ms {
            Some(clock) => clock().max(floor),
            None => parent_ts_ms.saturating_add(SLOT_MS),
        }
    }

    /// Returns the number of finalized L1 blocks observed by this validator.
    pub fn finalized_count(&self) -> usize {
        self.finalized_total
    }

    /// Returns the retained (most recent [`MAX_FINALIZED_LOG_ENTRIES`]) finalized L1 entries in
    /// canonical order.
    pub fn finalized_entries(&self) -> Vec<FinalizedSimplexEntry> {
        self.finalized_log.clone()
    }

    /// Returns up to the last `n` retained finalized entries.
    pub fn finalized_tail(&self, n: usize) -> Vec<FinalizedSimplexEntry> {
        let start = self.finalized_log.len().saturating_sub(n);
        self.finalized_log[start..].to_vec()
    }

    /// Sets how many recent finalized blocks stay in memory (at least `1`); older ones are
    /// served from the QMDB archive.
    pub fn set_finalized_log_cap(&mut self, cap: usize) {
        self.finalized_log_cap = cap.max(1);
    }

    fn retained_entry(&self, height: u64) -> Option<&FinalizedSimplexEntry> {
        let first = self.finalized_log.first()?.height;
        let idx = usize::try_from(height.checked_sub(first)?).ok()?;
        self.finalized_log.get(idx).filter(|e| e.height == height)
    }

    /// Returns the retained finalized entry at `height`, if any.
    pub fn finalized_entry_at(&self, height: u64) -> Option<FinalizedSimplexEntry> {
        self.retained_entry(height).cloned()
    }

    /// Returns the finalized block at `height` if it is still in the in-memory window.
    pub fn finalized_info_at(&self, height: u64) -> Option<FinalizedBlockInfo> {
        self.retained_entry(height).map(FinalizedBlockInfo::from)
    }

    /// Consecutive retained finalized blocks from `from_height` for a catching-up peer, or `None`
    /// when `from_height` is outside the in-memory window (the QMDB archive serves older ones).
    pub fn finalized_range(&self, from_height: u64) -> Option<FinalizedRange> {
        let first = self.finalized_log.first()?.height;
        let start = usize::try_from(from_height.checked_sub(first)?).ok()?;
        let mut batch = BatchBuilder::default();
        for e in self.finalized_log.get(start..)? {
            let encoded_len = cbor2::serialized_size(&e.simplex_block)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(usize::MAX);
            let own_certificate =
                (e.certified_digest == e.digest).then_some(e.encoded_certificate.as_slice());
            if !batch.push(e.simplex_block.clone(), encoded_len, own_certificate) {
                break;
            }
        }
        batch.finish()
    }

    /// Returns all attributable Simplex equivocation proofs captured by this validator.
    pub fn observed_equivocations(&self) -> Vec<(MlDsa65PublicKey, SigningFraudEvidence)> {
        self.equivocations.clone()
    }

    /// Returns the latest four-pillar storage commit summary, if storage is attached.
    pub fn last_storage_commit(&self) -> Option<StorageCommitSummary> {
        self.last_storage_commit.clone()
    }

    /// Records the latest four-pillar storage commit summary.
    pub fn set_last_storage_commit(&mut self, summary: StorageCommitSummary) {
        self.last_storage_commit = Some(summary);
    }

    /// Registers a oneshot fired once this validator has finalized at least `target_count` blocks.
    pub fn wait_for_finalized_count(
        &mut self,
        target_count: usize,
    ) -> oneshot::Receiver<FinalizedSimplexEntry> {
        let (tx, rx) = oneshot::channel();
        if self.finalized_total >= target_count {
            if let Some(last) = self.finalized_log.last().cloned() {
                tx.send_lossy(last);
                return rx;
            }
        }
        self.finality_waiters.push((target_count, tx));
        rx
    }

    /// Looks up a known block (verified, raw, or recently finalized) by digest for serving
    /// `RequestBlock` backfill.
    pub fn get_known_block(&self, digest: &Sha256Digest) -> Option<QtnSimplexBlock> {
        self.verified_blocks
            .get(digest)
            .map(|c| c.simplex_block.clone())
            .or_else(|| self.received_raw.get(digest).cloned())
            .or_else(|| {
                self.finalized_log
                    .iter()
                    .rev()
                    .find(|e| e.digest == *digest)
                    .map(|e| e.simplex_block.clone())
            })
    }

    /// Restores canonical state from a persisted QMDB checkpoint after cold restart.
    /// `anchor_digest` is the Simplex digest of the finalized block the checkpoint was taken at;
    /// it becomes the finalized ancestor that later blocks are verified and committed on top of.
    pub fn is_signed_genesis(&self) -> bool {
        self.canonical_chain.threshold_accounting.signed_genesis
    }

    pub fn restore_checkpoint(&mut self, anchor_digest: Sha256Digest, snap: ChainLedgerSnapshot) {
        let mut restored_chain = self
            .template
            .instantiate_chain(&snap)
            .expect("restore_checkpoint failed to instantiate chain");
        restored_chain.cert_registry.mtc_logs =
            restored_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        self.restore_checkpoint_chain(anchor_digest, restored_chain);
    }

    /// Directly installs an already-restored `Box<QuantumTrustChain>` on cold boot without an
    /// extra `O(N)` `export_ledger_snapshot()` + `instantiate_chain()` round-trip (`R2-MT-02`).
    pub fn restore_checkpoint_chain(
        &mut self,
        anchor_digest: Sha256Digest,
        mut restored_chain: Box<QuantumTrustChain>,
    ) {
        restored_chain.cert_registry.mtc_logs =
            restored_chain.cert_registry.mtc_logs.to_frontier_only_clone();
        let restored_height = restored_chain.height;
        let restored_ts = restored_chain.last_block_timestamp_ms;
        self.snapshots.retain(|d, _| *d == anchor_digest);
        self.snapshots.insert(
            anchor_digest,
            BlockAnchorMeta {
                height: restored_height,
                last_block_timestamp_ms: restored_ts,
            },
        );
        self.finalized_digests.clear();
        self.finalized_digests.insert(anchor_digest);
        self.tip_digest = anchor_digest;
        self.tip_epoch = 0;
        self.tip_view = 0;
        self.finalized_total = usize::try_from(restored_height).unwrap_or(usize::MAX);
        *self.auth_snapshot.write().unwrap() =
            Arc::new(ChainAuthSnapshot::from_chain(&restored_chain));
        self.canonical_chain = restored_chain;
        self.publish_beacon_tip();
    }

    /// Temporarily steps `self.canonical_chain` forward from `self.tip_digest` along `0..k`
    /// unfinalized verified ancestors to `parent_digest` in `O(Δ log N)`, executes `f`, and
    /// unconditionally rolls back to `self.tip_digest` (`MT-01`).
    fn with_parent_chain<R>(
        &mut self,
        parent_digest: Sha256Digest,
        f: impl FnOnce(&mut QuantumTrustChain) -> Result<R, String>,
    ) -> Result<R, String> {
        let mut path = Vec::new();
        let mut cursor = parent_digest;
        while cursor != self.tip_digest {
            let cached = self
                .verified_blocks
                .get(&cursor)
                .ok_or("MISSING_PARENT_SNAPSHOT")?;
            let p_next = Sha256Digest::from(*cached.simplex_block.parent_digest);
            path.push((
                digest_bytes(&cursor),
                cached.state_delta.clone(),
                cached.ledger_block.header_hash(),
            ));
            cursor = p_next;
        }
        path.reverse();
        let mut undos = Vec::with_capacity(path.len());
        let mut apply_err: Option<String> = None;
        for (sd, delta, hh) in &path {
            match self.canonical_chain.apply_state_delta_reversible(delta, *hh, None) {
                Ok(u) => {
                    undos.push(u);
                    if let Err(e) = self
                        .canonical_chain
                        .advance_header_log_with_simplex_digest(sd)
                    {
                        apply_err = Some(e);
                        break;
                    }
                }
                Err(e) => {
                    apply_err = Some(e);
                    break;
                }
            }
        }
        if let Some(e) = apply_err {
            for prev_u in undos.into_iter().rev() {
                let _ = prev_u.rollback(&mut self.canonical_chain);
            }
            return Err(e);
        }
        let res = f(&mut self.canonical_chain);
        let mut rollback_err: Option<String> = None;
        for u in undos.into_iter().rev() {
            if let Err(e) = u.rollback(&mut self.canonical_chain) {
                if rollback_err.is_none() {
                    rollback_err = Some(e);
                }
            }
        }
        if let Some(e) = rollback_err {
            return Err(format!("SPECULATIVE_STATE_ROLLBACK_FAILED: {e}"));
        }
        res
    }

    fn proposer_account_for(&self, leader: &MlDsa65PublicKey) -> AccountId {
        self.template
            .validator_accounts
            .get(leader)
            .copied()
            .unwrap_or(AccountId::GATEWAY_PROPOSER)
    }

    /// Fallback proposal `block_entropy` used only in synthetic unsigned tests where the proposer
    /// account is not registered in `chain.accounts`; registered validators always derive
    /// stateless-seed `RANDAO` (`r_k`, `C_{k+1}`) and set `block_entropy = fast_beacon_h`.
    fn fallback_proposal_entropy(&self, epoch: u64, view: u64, parent: &Sha256Digest) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-SIMPLEX-ENTROPY-V2|");
        h.update(*self.randao_master_seed);
        h.update(epoch.to_be_bytes());
        h.update(view.to_be_bytes());
        h.update(parent.as_ref());
        h.finalize().into()
    }

    /// The startup roster epoch is a floor until the finalized tip catches up.
    pub fn active_simplex_epoch(&self) -> u64 {
        self.validator_epoch
            .map_or(self.tip_epoch, |epoch| epoch.max(self.tip_epoch))
    }

    /// Bind RPC lookup to the same roster epoch as the running engine,
    /// including immediately after a cold restart with an empty live tip.
    pub fn set_validator_epoch(&mut self, epoch: u64) {
        self.validator_epoch = Some(epoch);
    }

    /// Returns the strictly sorted L1 Simplex validator public keys (`1,952 B` each) for building
    /// portable `simplex-mldsa65-v1` light-client proofs (`B10`, `B11`, `R2-TB-04`).
    pub fn validator_pks_sorted(&self) -> Vec<[u8; PK_BYTES]> {
        self.scheme
            .participants()
            .iter()
            .map(|pk| *pk.as_array())
            .collect()
    }

    /// Collects the consecutive finalized successor blocks from `target_height + 1` up to the
    /// block matching `certified_digest` so offline light clients can verify descendant-certified
    /// finality (`B10`, `B11`).
    pub fn finalized_ancestry_suffix(
        &self,
        target_height: u64,
        target_digest: Sha256Digest,
        certified_digest: Sha256Digest,
    ) -> Option<Vec<QtnSimplexBlock>> {
        if target_digest == certified_digest {
            return Some(Vec::new());
        }
        let mut suffix = Vec::new();
        let mut expected_h = target_height.saturating_add(1);
        for entry in &self.finalized_log {
            if entry.height < expected_h {
                continue;
            }
            if entry.height != expected_h {
                return None;
            }
            suffix.push(entry.simplex_block.clone());
            if entry.digest == certified_digest {
                return Some(suffix);
            }
            expected_h = expected_h.saturating_add(1);
        }
        None
    }

    /// Deterministically builds an FO-IBE encrypted 32-byte `StrongBeacon` seed `SystemOp` for
    /// `proposer_account` on `chain` when an active `VetKd` committee is collecting seeds for
    /// `latest_strong_beacon_round + 1` and the collection window is still open (`R2-TB-01`, `R2-TB-02`).
    fn maybe_build_beacon_seed_sysop(
        randao_master_seed: &[u8; 32],
        validated: Option<&qtn_core::pq_vetkd::ValidatedVetKdMpk>,
        cached: &mut Option<Arc<SystemOp>>,
        chain: &QuantumTrustChain,
        proposer_account: AccountId,
        next_height: u64,
        next_ts: u64,
    ) -> Option<Arc<SystemOp>> {
        if !chain.strong_beacon_enabled() || proposer_account.is_system_reserved() {
            return None;
        }
        if !chain.beacon_l1_validators.is_empty()
            && !chain.beacon_l1_validators.contains(&proposer_account)
        {
            return None;
        }
        let acct = chain.accounts.get(&proposer_account)?;
        if acct.locked_bond_uqtn < qtn_core::chain_kernel::MIN_BEACON_CONTRIBUTOR_BOND_UQTN {
            return None;
        }
        let vetkd_ready = chain
            .committee_epochs
            .get(&qtn_core::committee::ThresholdKeySlot::VetKd)
            .is_some_and(|st| {
                (!chain.threshold_accounting.signed_genesis
                    || chain
                        .threshold_accounting
                        .active(qtn_core::committee::ThresholdKeySlot::VetKd, st.epoch))
                    && !chain.threshold_accounting.master.retired
                    && chain.threshold_accounting.master.used
                        < chain.threshold_accounting.master.limit
                    && chain.threshold_accounting.vetkd_epoch_remaining_slots(st.epoch) > 0
            });
        if !vetkd_ready
            || chain
                .threshold_accounting
                .vetkd_budget()
                .ok()?
                .is_some_and(|b| b.free().unwrap_or(0) < qtn_core::pq_vetkd::lifecycle::ATTEMPTS)
        {
            return None;
        }
        let active_round = chain.latest_strong_beacon_round.saturating_add(1);
        let next_slot = if chain.genesis_unix_ms > 0 {
            qtn_core::clock::wall_slot(chain.genesis_unix_ms, next_ts)
        } else {
            next_height
        };
        if chain.is_beacon_round_frozen_at(active_round, next_height, next_slot)
            || chain.beacon_buffer.contains_key(&(active_round, proposer_account))
        {
            return None;
        }
        let current_count = chain
            .beacon_buffer
            .range((active_round, AccountId::MIN)..=(active_round, AccountId::MAX))
            .count();
        if current_count >= chain.max_beacon_seed_contributors() {
            return None;
        }

        let validated = validated.filter(|mpk| mpk.mpk_digest() == &*chain.vetkd_mpk.mpk_digest)?;
        if matches!(cached.as_deref(), Some(SystemOp::SubmitBeaconSeed { round, account, .. })
            if *round == active_round && *account == proposer_account)
        {
            return cached.clone();
        }
        let mut seed_h = Sha3_256::new();
        seed_h.update(b"QTN-STRONG-BEACON-VALIDATOR-SEED-V1|");
        seed_h.update(randao_master_seed);
        seed_h.update((chain.chain_id.len() as u32).to_be_bytes());
        seed_h.update(chain.chain_id.as_bytes());
        seed_h.update(proposer_account.as_bytes());
        seed_h.update(active_round.to_be_bytes());
        let secret_seed = Zeroizing::new(<[u8; 32]>::from(seed_h.finalize()));

        let mut rng_h = Sha3_256::new();
        rng_h.update(b"QTN-STRONG-BEACON-IBE-RNG-V1|");
        rng_h.update(randao_master_seed);
        rng_h.update((chain.chain_id.len() as u32).to_be_bytes());
        rng_h.update(chain.chain_id.as_bytes());
        rng_h.update(proposer_account.as_bytes());
        rng_h.update(active_round.to_be_bytes());
        let mut enc_rng = ChaCha20Rng::from_seed(rng_h.finalize().into());

        let enforced_scope = qtn_core::pq_vetkd::VetKdIdentityScope::BeaconRound {
            round: active_round,
        }
        .canonical_scope_for_chain(&chain.chain_id);
        let ciphertext = validated
            .encrypt(
                &enforced_scope,
                qtn_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
                secret_seed.as_slice(),
                &mut enc_rng,
            )
            .ok()?;
        let op = Arc::new(SystemOp::SubmitBeaconSeed {
            round: active_round,
            account: proposer_account,
            ciphertext,
        });
        *cached = Some(op.clone());
        Some(op)
    }

    /// Drops cached snapshots / blocks at or below the finalized tip (keeping the tip itself as
    /// the parent of the next proposals), verify requests Simplex has abandoned, and finalized
    /// entries beyond the in-memory window.
    fn prune_after_finalization(&mut self, tip_digest: Sha256Digest, tip_height: u64) {
        self.snapshots
            .retain(|d, s| *d == tip_digest || s.height > tip_height);
        self.parent_received_instant
            .retain(|d, _| self.snapshots.contains_key(d));
        self.verified_blocks
            .retain(|d, c| *d == tip_digest || c.ledger_block.height > tip_height);
        self.received_raw.retain(|_, b| b.height > tip_height);
        self.pending_verifies.retain(|_, waiters| {
            waiters.retain(|(_, tx)| !tx.is_closed());
            !waiters.is_empty()
        });
        self.waiting_on_parent.retain(|_, waiters| {
            waiters.retain(|(_, (_, tx))| !tx.is_closed());
            !waiters.is_empty()
        });
        if self.finalized_log.len() > self.finalized_log_cap {
            let excess = self.finalized_log.len() - self.finalized_log_cap;
            self.finalized_log.drain(..excess);
        }
        // Keep `finalized_digests` bounded to the retained window plus `tip_digest`.
        self.finalized_digests.clear();
        self.finalized_digests.insert(tip_digest);
        for e in &self.finalized_log {
            self.finalized_digests.insert(e.digest);
        }
    }

    /// Keeps a finalization whose blocks are still backfilling (bounded; a newer finalization
    /// also commits all older ones as ancestors).
    fn defer_finalization(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate: MlDsa65Certificate,
    ) {
        if self
            .deferred_finalizations
            .iter()
            .any(|(_, _, d, _)| *d == digest)
        {
            return;
        }
        if self.deferred_finalizations.len() >= MAX_DEFERRED_FINALIZATIONS {
            self.deferred_finalizations.pop_front();
        }
        self.deferred_finalizations
            .push_back((epoch, view, digest, certificate));
    }

    /// Commits every deferred finalization whose ancestor chain is now verified.
    fn retry_deferred_finalizations(&mut self) -> Vec<(FinalizedSimplexEntry, StateDelta)> {
        let mut committed = Vec::new();
        for (ep, vw, d, cert) in std::mem::take(&mut self.deferred_finalizations) {
            match self.try_commit_finalization(ep, vw, d, cert.clone()) {
                Some(entries) => committed.extend(entries),
                None => self.deferred_finalizations.push_back((ep, vw, d, cert)),
            }
        }
        committed
    }

    /// Returns the height to send a forward `RequestFinalized` from, or `None` while an identical
    /// request is outstanding (it is re-sent after [`SYNC_RETRY_AFTER`] suppressed triggers).
    fn next_sync_request(&mut self) -> Option<u64> {
        let from_height = self.canonical_chain.height.saturating_add(1);
        if self.sync_requested == Some(from_height) && self.sync_suppressed < SYNC_RETRY_AFTER {
            self.sync_suppressed += 1;
            return None;
        }
        self.sync_requested = Some(from_height);
        self.sync_suppressed = 0;
        Some(from_height)
    }

    /// Selects up to 3 distinct validator committee peers (rotating cursor, excluding self) for
    /// `RequestFinalized`, optionally including `preferred` when it is not self. That prevents a
    /// single unresponsive or Byzantine peer from starving catch-up.
    fn pick_sync_peers(&mut self, preferred: Option<&MlDsa65PublicKey>) -> Vec<MlDsa65PublicKey> {
        let own_pk = self.scheme.signing_key().map(|sk| sk.public_key());
        let peers: Vec<MlDsa65PublicKey> = self
            .scheme
            .participants()
            .iter()
            .filter(|pk| own_pk.as_ref() != Some(*pk))
            .cloned()
            .collect();
        if peers.is_empty() {
            return Vec::new();
        }
        let mut chosen = Vec::with_capacity(3);
        if let Some(p) = preferred {
            if own_pk.as_ref() != Some(p) && peers.iter().any(|x| x == p) {
                chosen.push(p.clone());
            }
        }
        let n = peers.len();
        let start = self.sync_peer_cursor % n;
        self.sync_peer_cursor = self.sync_peer_cursor.wrapping_add(1);
        for offset in 0..n {
            if chosen.len() >= 3 {
                break;
            }
            let cand = &peers[(start + offset) % n];
            if !chosen.iter().any(|x| x == cand) {
                chosen.push(cand.clone());
            }
        }
        chosen
    }

    /// Forces an immediate retry height after receiving an invalid/forged `FinalizedBatch` from
    /// a Byzantine peer (clears suppression so the rotated honest peers are queried immediately).
    fn retry_sync_after_bad_batch(&mut self) -> Option<u64> {
        self.sync_requested = None;
        self.sync_suppressed = 0;
        if self.highest_announced_height > self.canonical_chain.height
            || !self.deferred_finalizations.is_empty()
        {
            self.next_sync_request()
        } else {
            None
        }
    }

    /// A relay may forward signatures but cannot authorize a transition.
    /// Verify outside the consensus mutex and admit only against that exact tip.
    pub fn submit_threshold(
        state: &Mutex<Self>,
        cmd: qtn_core::threshold::Command,
    ) -> Result<bool, String> {
        enum PreflightContext {
            SelfTest {
                chain_id: String,
                height: u64,
                accounting: qtn_core::threshold::Accounting,
                committee: qtn_core::committee::CommitteeEpochState,
                regs: BTreeMap<AccountId, qtn_core::committee::L2SignerRegistration>,
            },
            Order {
                height: u64,
                call: qtn_core::chain_kernel::QueuedThresholdSyscall,
                committee: qtn_core::committee::CommitteeEpochState,
                registrations: BTreeMap<AccountId, qtn_core::committee::L2SignerRegistration>,
                accounting: qtn_core::threshold::Accounting,
                tbs: Option<Vec<u8>>,
            },
        }

        let (expected_tip, master, preflight_ctx) = {
            let st = state.lock().map_err(|_| "consensus unavailable")?;
            if !st.may_enqueue(&cmd)? {
                return Ok(false);
            }
            let c = &st.canonical_chain;
            let height = c.height.checked_add(1).ok_or("height overflow")?;
            let eligible_reg = |id: AccountId, mut reg: qtn_core::committee::L2SignerRegistration| {
                let bonded = c
                    .accounts
                    .get(&id)
                    .is_some_and(|a| a.locked_bond_uqtn >= qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN);
                reg.active &= bonded;
                (id, reg)
            };

            let ctx = if let qtn_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                &cmd.action
            {
                let slot = grant.target.slot;
                if cmd.call_id != 0
                    || c.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    })
                {
                    return Err("invalid or duplicate ceremony grant".into());
                }
                let committee = c
                    .committee_epochs
                    .get(&slot)
                    .cloned()
                    .ok_or("missing committee")?;
                let regs = c
                    .l2_signers
                    .iter()
                    .map(|(&id, r)| eligible_reg(id, r.clone()))
                    .collect();
                PreflightContext::SelfTest {
                    chain_id: c.chain_id.clone(),
                    height,
                    accounting: c.threshold_accounting.clone(),
                    committee,
                    regs,
                }
            } else {
                let call = c
                    .pending_syscalls
                    .iter()
                    .find(|q| q.call_id() == cmd.call_id)
                    .cloned()
                    .ok_or("unknown threshold order")?;
                let e = call.execution().ok_or("inactive threshold order")?;
                let slot = e.context.key_slot;
                let base_comm = c
                    .committee_epochs
                    .get(&slot)
                    .ok_or("inactive committee")?;
                let projected = e
                    .self_test
                    .as_ref()
                    .map(|test| qtn_core::threshold::candidate(base_comm, test.rotation, height))
                    .transpose()?;
                let committee = projected.unwrap_or_else(|| base_comm.clone());
                let members: BTreeSet<_> = committee.members.values().copied().collect();
                let registrations = c
                    .l2_signers
                    .iter()
                    .filter(|(k, _)| members.contains(k))
                    .map(|(&id, r)| eligible_reg(id, r.clone()))
                    .collect();
                let mut tbs = None;
                if let (Some(crl), qtn_core::threshold::Action::DeliverSigningReceipt { .. }) =
                    (&e.crl, &cmd.action)
                {
                    let entries = qtn_core::orders::CrlOrder::entries_at(
                        &c.cert_registry,
                        &crl.issuer_ski,
                        e.context.enqueued_height,
                    )?;
                    tbs = Some(crl.reconstruct(&entries)?);
                }
                PreflightContext::Order {
                    height,
                    call,
                    committee,
                    registrations,
                    accounting: c.threshold_accounting.clone(),
                    tbs,
                }
            };
            (
                st.tip_digest,
                Arc::clone(&st.template.vetkd_mpk),
                ctx,
            )
        };

        match preflight_ctx {
            PreflightContext::SelfTest {
                chain_id,
                height,
                accounting,
                committee,
                regs,
            } => {
                if let qtn_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                    &cmd.action
                {
                    grant.verify(
                        &chain_id,
                        height,
                        &accounting,
                        &committee,
                        &regs,
                        &master,
                    )?;
                }
            }
            PreflightContext::Order {
                height,
                call,
                committee,
                registrations,
                accounting,
                tbs,
            } => {
                let roster = qtn_core::threshold::Roster {
                    state: &committee,
                    registrations: &registrations,
                };
                cmd.preflight(
                    height,
                    &call,
                    &roster,
                    &accounting,
                    tbs.as_deref(),
                    &master,
                )?;
            }
        }

        let mut st = state.lock().map_err(|_| "consensus unavailable")?;
        if st.tip_digest != expected_tip {
            return Err("head advanced, retry against new order".into());
        }
        if !st.may_enqueue(&cmd)? {
            return Ok(false);
        }
        st.threshold_pool.insert(cmd.pool_key(), cmd);
        st.threshold_revision = st.threshold_revision.wrapping_add(1);
        st.wake_proposer();
        Ok(true)
    }

    fn may_enqueue(&self, cmd: &qtn_core::threshold::Command) -> Result<bool, String> {
        if let Some(current) = self.threshold_pool.get(&cmd.pool_key()) {
            if current == cmd {
                return Ok(false);
            }
            if current.priority() >= cmd.priority() {
                return Err("equal or higher priority action already queued".into());
            }
        } else if self.threshold_pool.len() >= MAX_THRESHOLD_POOL_CMDS {
            return Err("threshold queue full".into());
        }
        Ok(true)
    }

    fn check_order_capacity(
        &self,
        order: &qtn_core::threshold::GatewayOrder,
    ) -> Result<(), String> {
        for tx in std::iter::once(&order.request).chain(&order.fee) {
            if self.order_pool.values().any(|other| {
                std::iter::once(&other.request)
                    .chain(&other.fee)
                    .any(|t| t.sender == tx.sender && t.nonce == tx.nonce)
            }) {
                return Err("conflicting queued order nonce".into());
            }
        }
        if self.order_pool.len() >= MAX_GATEWAY_ORDER_POOL {
            return Err("gateway queue full".into());
        }
        Ok(())
    }

    pub fn submit_gateway_order(
        state: &Mutex<Self>,
        order: qtn_core::threshold::GatewayOrder,
    ) -> Result<bool, String> {
        let id = order.request.signing_digest();
        let (expected_tip, chain_id, sender_accts, proposer, view, fallback_entropy) = {
            let st = state.lock().map_err(|_| "consensus unavailable")?;
            if st.order_pool.contains_key(&id) {
                return Ok(false);
            }
            st.check_order_capacity(&order)?;
            let pk = st
                .scheme
                .signing_key()
                .ok_or("observer cannot propose")?
                .public_key();
            let view = st.tip_view.saturating_add(1);
            let mut sender_accts = BTreeMap::new();
            for tx in std::iter::once(&order.request).chain(order.fee.as_ref()) {
                let acct = st
                    .canonical_chain
                    .accounts
                    .get(&tx.sender)
                    .cloned()
                    .ok_or("unknown order sender")?;
                sender_accts.insert(tx.sender, acct);
            }
            (
                st.tip_digest,
                st.canonical_chain.chain_id.clone(),
                sender_accts,
                st.proposer_account_for(&pk),
                view,
                st.fallback_proposal_entropy(st.tip_epoch, view, &st.tip_digest),
            )
        };
        for tx in std::iter::once(&order.request).chain(order.fee.as_ref()) {
            QuantumTrustChain::verify_passkey_auth_on(&chain_id, &sender_accts, tx)?;
        }
        let mut st = state.lock().map_err(|_| "consensus unavailable")?;
        if st.tip_digest != expected_tip {
            return Err("head advanced, retry against new order".into());
        }
        if st.order_pool.contains_key(&id) {
            return Ok(false);
        }
        st.check_order_capacity(&order)?;
        let next_h = st
            .canonical_chain
            .height
            .checked_add(1)
            .ok_or("height overflow")?;
        let next_ts = st.next_proposal_timestamp_ms(st.canonical_chain.last_block_timestamp_ms);
        let randao_pair = st.canonical_chain.accounts.get(&proposer).map(|acct| {
            qtn_core::chain_kernel::derive_randao_step(
                &st.randao_master_seed,
                &st.canonical_chain.chain_id,
                proposer,
                acct.randao_nonce,
            )
        });
        let _ = st
            .canonical_chain
            .prepare_simplex_block_speculative_with_randao(
                proposer,
                next_h,
                next_ts,
                view,
                fallback_entropy,
                randao_pair,
                vec![SystemOp::EnqueueGatewayOrder {
                    order: order.clone(),
                }],
                vec![],
                false,
            )?;
        st.order_pool.insert(id, order);
        st.order_revision = st.order_revision.wrapping_add(1);
        st.wake_proposer();
        Ok(true)
    }

    pub fn head_report(
        &self,
        challenge: [u8; 32],
        action: [u8; 32],
    ) -> Result<crate::authorization::HeadReport, String> {
        let key = self.scheme.signing_key().ok_or("missing validator key")?;
        let mut report = crate::authorization::HeadReport {
            chain_id: self.template.chain_id.clone(),
            height: self.canonical_chain.height,
            digest: ByteArray::new(digest_bytes(&self.tip_digest)),
            challenge: ByteArray::new(challenge),
            action: ByteArray::new(action),
            validator: ByteArray::new(*key.raw_pk_bytes()),
            signature: ByteBuf::new(),
        };
        report.signature = ByteBuf::from(
            key.sign_deterministic(crate::authorization::HEAD_DOMAIN, &report.message()?)
                .as_array()
                .to_vec(),
        );
        Ok(report)
    }

    pub(crate) fn prepare_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    ) -> Option<PendingProposal> {
        self.prepare_proposal_with_timestamp(context, None, true)
    }

    pub(crate) fn prepare_proposal_with_timestamp(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        explicit_ts_ms: Option<u64>,
        mutate_pools: bool,
    ) -> Option<PendingProposal> {
        let parent_digest = context.parent.1;
        let parent_meta = *self.snapshots.get(&parent_digest)?;
        let proposer_account = self.proposer_account_for(&context.leader);
        let next_height = parent_meta.height.saturating_add(1);
        let min_ts = parent_meta
            .last_block_timestamp_ms
            .saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS);
        let next_ts = match explicit_ts_ms {
            Some(ts) => ts.max(min_ts),
            None => self.next_proposal_timestamp_ms(parent_meta.last_block_timestamp_ms),
        };
        let view_round = context.round.view().get();
        let need_standalone_v8 = !self.require_external_commitments;
        let fallback_entropy = self.fallback_proposal_entropy(
            context.round.epoch().get(),
            view_round,
            &parent_digest,
        );
        let local_randao_seed = Zeroizing::new(*self.randao_master_seed);

        let beacon_mpk = self.beacon_mpk.clone();
        let mut seed_cache = self.cached_local_beacon_seed.clone();
        let mut budget =
            MAX_BACKFILL_MSG_BYTES - PROPOSAL_WIRE_RESERVE_BYTES - BEACON_SEED_WIRE_RESERVE_BYTES;
        let mut candidate_batch: Vec<SignedPasskeyTx> = self
            .mempool
            .iter()
            .take(MAX_PROPOSAL_USER_TXS)
            .filter(|t| {
                let Some(size) = cbor2::serialized_size(*t)
                    .ok()
                    .and_then(|n| usize::try_from(n).ok())
                else {
                    return false;
                };
                if size > budget {
                    return false;
                }
                budget -= size;
                true
            })
            .cloned()
            .collect();
        // Sort same-sender pipelined transactions by ascending `nonce` while preserving relative
        // arrival order across distinct senders so multi-tx sender bursts execute contiguously!
        let mut first_pos: BTreeMap<AccountId, usize> = BTreeMap::new();
        for (idx, tx) in candidate_batch.iter().enumerate() {
            first_pos.entry(tx.sender).or_insert(idx);
        }
        candidate_batch.sort_by_key(|tx| (first_pos[&tx.sender], tx.nonce));

        let mut commands: Vec<_> = self.threshold_pool.values().cloned().collect();
        commands.sort_by_key(|cmd| std::cmp::Reverse(cmd.priority()));
        let mut selected_cmds = Vec::new();
        for cmd in commands.into_iter().take(MAX_PROPOSAL_THRESHOLD_CMDS) {
            let Some(size) = cbor2::serialized_size(&cmd)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if size + 8 <= budget {
                budget -= size + 8;
                selected_cmds.push(cmd);
            }
        }
        let mut selected_orders = Vec::new();
        for order in self
            .order_pool
            .values()
            .take(MAX_PROPOSAL_GATEWAY_ORDERS)
        {
            let Some(size) = cbor2::serialized_size(order)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
            else {
                continue;
            };
            if size + 8 <= budget {
                budget -= size + 8;
                selected_orders.push(order.clone());
            }
        }
        let on_finalized_tip = parent_digest == self.tip_digest;

        let (
            prepared,
            accepted_txs,
            permanently_rejected,
            deferred_digests,
            stale_threshold_keys,
            stale_order_digests,
        ) = self
            .with_parent_chain(parent_digest, |chain| {
                let randao_pair = chain.accounts.get(&proposer_account).map(|acct| {
                    qtn_core::chain_kernel::derive_randao_step(
                        &local_randao_seed,
                        &chain.chain_id,
                        proposer_account,
                        acct.randao_nonce,
                    )
                });
                let beacon_seed_ops: Vec<SystemOp> = Self::maybe_build_beacon_seed_sysop(
                    &local_randao_seed,
                    beacon_mpk.as_deref(),
                    &mut seed_cache,
                    chain,
                    proposer_account,
                    next_height,
                    next_ts,
                )
                .into_iter()
                .map(|op| (*op).clone())
                .collect();

                let outcome = chain.prepare_simplex_block_filtered_with_randao(
                    proposer_account,
                    next_height,
                    next_ts,
                    view_round,
                    fallback_entropy,
                    randao_pair,
                    beacon_seed_ops,
                    selected_cmds,
                    selected_orders,
                    candidate_batch,
                    need_standalone_v8,
                )?;

                let mut permanently_rejected = BTreeSet::new();
                let mut deferred_digests = BTreeSet::new();
                for (d, _sender, tx_nonce, expected_nonce, err) in outcome.rejected_txs {
                    let is_future_nonce = tx_nonce > expected_nonce;
                    let is_transient_limit = transient_proposal_error(&err);
                    if on_finalized_tip && !is_future_nonce && !is_transient_limit {
                        permanently_rejected.insert(d);
                    } else {
                        deferred_digests.insert(d);
                    }
                }
                let stale_cmds = if on_finalized_tip {
                    outcome.stale_threshold_keys
                } else {
                    Vec::new()
                };
                let stale_orders = if on_finalized_tip {
                    outcome
                        .rejected_order_digests
                        .into_iter()
                        .filter(|(_, err)| !transient_proposal_error(err))
                        .map(|(d, _)| d)
                        .collect()
                } else {
                    Vec::new()
                };

                Ok((
                    outcome.prepared,
                    outcome.accepted_txs,
                    permanently_rejected,
                    deferred_digests,
                    stale_cmds,
                    stale_orders,
                ))
            })
            .ok()?;
        self.cached_local_beacon_seed = seed_cache;

        if mutate_pools {
            if !permanently_rejected.is_empty() {
                self.mempool
                    .retain(|t| !permanently_rejected.contains(&t.signing_digest()));
                for d in &permanently_rejected {
                    self.mempool_seen.remove(d);
                }
            }
            if !deferred_digests.is_empty() {
                let mut deferred_txs = Vec::new();
                let mut kept = VecDeque::with_capacity(self.mempool.len());
                while let Some(t) = self.mempool.pop_front() {
                    if deferred_digests.contains(&t.signing_digest()) {
                        deferred_txs.push(t);
                    } else {
                        kept.push_back(t);
                    }
                }
                kept.extend(deferred_txs);
                self.mempool = kept;
            }
            for key in stale_threshold_keys {
                self.threshold_pool.remove(&key);
            }
            for order_digest in stale_order_digests {
                self.order_pool.remove(&order_digest);
            }
        }
        Some(PendingProposal {
            parent_digest,
            proposer_account,
            accepted_txs,
            prepared,
        })
    }

    pub(crate) fn finish_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        pending: PendingProposal,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Option<(Sha256Digest, QtnSimplexBlock, [u8; 32])> {
        let (ledger_block, state_delta) = pending
            .prepared
            .seal_standalone(&self.template.chain_id, external_commitments)
            .ok()?;
        verify_block_body_and_invariants(&ledger_block, None).ok()?;

        let header_hash = ledger_block.header_hash();
        let parent_arr: [u8; 32] = pending.parent_digest.as_ref().try_into().ok()?;
        let settled_strong_beacon = state_delta.beacon_entries.values().find_map(|opt| match opt {
            Some(qtn_core::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon }) => {
                Some(strong_beacon.clone())
            }
            _ => None,
        });
        let proposer_validator_idx = self
            .scheme
            .participants()
            .iter()
            .position(|v| v == &context.leader)
            .and_then(|i| u16::try_from(i).ok())?;
        let (canonical_sys_ops, canonical_txs, witnesses) = ledger_block.split_canonical_body();
        let header = SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: self.template.chain_id.clone(),
            epoch: context.round.epoch().get(),
            view: context.round.view().get(),
            parent_view: context.parent.0.get(),
            parent_digest: ByteArray::new(parent_arr),
            proposer_validator_idx,
            proposer_account: pending.proposer_account,
            height: ledger_block.height,
            timestamp_unix_ms: ledger_block.timestamp_unix_ms,
            block_state_root: ByteArray::new(ledger_block.block_state_root),
            header_hash: ByteArray::new(header_hash),
            state_root: ByteArray::new(ledger_block.state_root),
            parent_header_log_root: ByteArray::new(ledger_block.block_mmb_root),
            ct_mmb_root: ByteArray::new(ledger_block.ct_mmb_root),
            tx_subtree_root: ByteArray::new(ledger_block.tx_merkle_root),
            system_ops_subtree_root: ByteArray::new(ledger_block.system_ops_root),
            receipts_subtree_root: ByteArray::new(ledger_block.receipts_root),
            witness_subtree_root: ByteArray::new(witnesses.subtree_root()),
            tx_count: ledger_block.tx_count as u32,
            system_op_count: ledger_block.system_ops.len() as u32,
            block_entropy: ByteArray::new(ledger_block.block_entropy),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: state_delta.global_economics.latest_strong_beacon,
            latest_strong_beacon_round: state_delta.global_economics.latest_strong_beacon_round,
            settled_strong_beacon: settled_strong_beacon.clone(),
        };
        let _ = pending.accepted_txs;
        let simplex_block = QtnSimplexBlock {
            epoch: context.round.epoch().get(),
            view: context.round.view().get(),
            parent_view: context.parent.0.get(),
            parent_digest: ByteArray::new(parent_arr),
            proposer_pk: ByteArray::new(*context.leader.as_array()),
            proposer_account: pending.proposer_account,
            height: ledger_block.height,
            timestamp_unix_ms: ledger_block.timestamp_unix_ms,
            block_entropy: ByteArray::new(ledger_block.block_entropy),
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(header_hash),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: state_delta.global_economics.latest_strong_beacon,
            latest_strong_beacon_round: state_delta.global_economics.latest_strong_beacon_round,
            settled_strong_beacon,
            chain_id: self.template.chain_id.clone(),
            header: Some(header),
            canonical_sys_ops,
            canonical_txs,
            detached_witnesses: Some(witnesses),
        };
        let digest = simplex_block.digest();
        self.snapshots.insert(
            digest,
            BlockAnchorMeta {
                height: ledger_block.height,
                last_block_timestamp_ms: ledger_block.timestamp_unix_ms,
            },
        );
        self.parent_received_instant
            .entry(digest)
            .or_insert_with(std::time::Instant::now);
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: simplex_block.clone(),
                ledger_block,
                state_delta,
            },
        );
        Some((digest, simplex_block, header_hash))
    }

    #[cfg(test)]
    fn build_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    ) -> Option<(Sha256Digest, QtnSimplexBlock)> {
        let pending = self.prepare_proposal(context)?;
        let (digest, block, _) = self.finish_proposal(context, pending, None)?;
        Some((digest, block))
    }

    fn prepare_standalone_verification_with_mode(
        &mut self,
        block: &QtnSimplexBlock,
        need_standalone_v8: bool,
        witness_free_replay: bool,
    ) -> Result<Option<PreparedSimplexBlock>, String> {
        block.verify_envelope(&self.scheme, &self.template.chain_id, witness_free_replay)?;
        let (reconstructed_sys_ops, reconstructed_txs) = if witness_free_replay {
            (
                block.reconstruct_witness_free_system_ops()?,
                block.reconstruct_witness_free_txs()?,
            )
        } else {
            (block.reconstruct_system_ops()?, block.reconstruct_txs()?)
        };
        if reconstructed_sys_ops.iter().any(|op| {
            !matches!(
                op,
                SystemOp::Threshold { .. }
                    | SystemOp::EnqueueGatewayOrder { .. }
                    | SystemOp::SubmitBeaconSeed { .. }
            )
        }) {
            return Err("unauthorized standalone operation in Simplex proposal".into());
        }
        if cbor2::serialized_size(block).map_err(|e| e.to_string())?
            > (MAX_BACKFILL_MSG_BYTES - 256 * 1024) as u64
        {
            return Err("oversized Simplex proposal".into());
        }
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(None);
        }
        let parent_digest = Sha256Digest::from(*block.parent_digest);
        let parent_meta = *self
            .snapshots
            .get(&parent_digest)
            .ok_or("MISSING_PARENT_SNAPSHOT")?;
        if block.height != parent_meta.height.saturating_add(1) {
            return Err("SIMPLEX_VERIFY: non-contiguous block height".into());
        }
        if block.timestamp_unix_ms <= parent_meta.last_block_timestamp_ms {
            return Err(
                "SIMPLEX_VERIFY: block timestamp must strictly exceed parent timestamp".into(),
            );
        }
        let randao_pair =
            if *block.randao_reveal != [0u8; 32] || *block.next_randao_commit != [0u8; 32] {
                Some((*block.randao_reveal, *block.next_randao_commit))
            } else {
                None
            };
        let prepared = self.with_parent_chain(parent_digest, |chain| {
            chain.prepare_simplex_block_speculative_with_randao_mode(
                block.proposer_account,
                block.height,
                block.timestamp_unix_ms,
                block.view,
                *block.block_entropy,
                randao_pair,
                reconstructed_sys_ops,
                reconstructed_txs,
                need_standalone_v8,
                witness_free_replay,
                block
                    .header
                    .as_ref()
                    .and_then(|h| h.settled_strong_beacon.as_ref()),
            )
        })?;
        Ok(Some(prepared))
    }

    fn finish_standalone_verification(
        &mut self,
        block: &QtnSimplexBlock,
        prepared: PreparedSimplexBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<Sha256Digest, String> {
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(digest);
        }
        let (recomputed, state_delta) =
            prepared.seal_standalone(&self.template.chain_id, external_commitments)?;
        verify_block_body_and_invariants(&recomputed, None)?;
        let expected_settled_sb = state_delta.beacon_entries.values().find_map(|opt| match opt {
            Some(qtn_core::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon }) => {
                Some(strong_beacon.clone())
            }
            _ => None,
        });
        if (!block.chain_id.is_empty() && block.chain_id != self.template.chain_id)
            || recomputed.block_entropy != *block.block_entropy
            || recomputed.pos_seal.randao_reveal != block.randao_reveal
            || recomputed.pos_seal.next_randao_commit != block.next_randao_commit
            || block.latest_strong_beacon != state_delta.global_economics.latest_strong_beacon
            || block.latest_strong_beacon_round
                != state_delta.global_economics.latest_strong_beacon_round
            || block.settled_strong_beacon != expected_settled_sb
        {
            return Err(
                "SIMPLEX_VERIFY: recomputed RANDAO / StrongBeacon header fields mismatch".into(),
            );
        }
        if recomputed.block_state_root != *block.expected_block_state_root {
            return Err("SIMPLEX_VERIFY: recomputed V8 block_state_root mismatch".into());
        }
        if recomputed.header_hash() != *block.expected_header_hash {
            return Err("SIMPLEX_VERIFY: recomputed header_hash mismatch".into());
        }
        if !block.matches_ledger_roots(&recomputed) {
            return Err(
                "SIMPLEX_VERIFY: recomputed SimplexHeader subtree/state roots mismatch".into(),
            );
        }
        self.snapshots.insert(
            digest,
            BlockAnchorMeta {
                height: recomputed.height,
                last_block_timestamp_ms: recomputed.timestamp_unix_ms,
            },
        );
        self.parent_received_instant
            .entry(digest)
            .or_insert_with(std::time::Instant::now);
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: block.clone(),
                ledger_block: recomputed,
                state_delta,
            },
        );
        Ok(digest)
    }

    fn verify_standalone_block(&mut self, block: &QtnSimplexBlock) -> Result<Sha256Digest, String> {
        self.verify_standalone_block_with_mode(block, false)
    }

    fn verify_standalone_block_with_mode(
        &mut self,
        block: &QtnSimplexBlock,
        witness_free_replay: bool,
    ) -> Result<Sha256Digest, String> {
        let digest = block.digest();
        if let Some(cached) = self.verified_blocks.get(&digest) {
            // Only the header is hashed. A different envelope needs its own checks.
            if cached.simplex_block != *block {
                block.verify_envelope(
                    &self.scheme,
                    &self.template.chain_id,
                    witness_free_replay,
                )?;
            }
            return Ok(digest);
        }
        if self.require_external_commitments {
            return Err(
                "SIMPLEX_VERIFY: external storage commitments required (block not preverified)"
                    .into(),
            );
        }
        let Some(prepared) =
            self.prepare_standalone_verification_with_mode(block, true, witness_free_replay)?
        else {
            return Ok(digest);
        };
        self.finish_standalone_verification(block, prepared, None)
    }

    pub(crate) fn verify_landmark_batch_auth(
        &self,
        landmark: &L1LandmarkRecord,
        last_block: &QtnSimplexBlock,
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        if landmark.header.chain_id != self.template.chain_id {
            return Err("SIMPLEX_SYNC: Landmark chain_id mismatch".into());
        }
        if matches!(landmark.auth, L1LandmarkAuthProof::Stark { .. })
            && self.wots_validator_set_root.is_none()
        {
            return Err(
                "SIMPLEX_SYNC: Stark landmark rejected because no wots_validator_set_root is pinned"
                    .into(),
            );
        }
        let pks = self.validator_pks_sorted();
        let trusted = qtn_core::light_client::verify_l1_landmark_record(
            landmark,
            Some(&pks),
            self.wots_validator_set_root.as_ref(),
        )
        .map_err(|e| format!("SIMPLEX_SYNC: invalid Landmark record: {e}"))?;
        trusted
            .verify_target_header(&last_block.effective_simplex_header(), inclusion_proof)
            .map_err(|e| format!("SIMPLEX_SYNC: Landmark header inclusion failed: {e}"))
    }

    fn verify_block_against_context(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
        digest: Sha256Digest,
        block: &QtnSimplexBlock,
    ) -> Result<(), String> {
        if block.digest() != digest {
            return Err("SIMPLEX_VERIFY: block digest mismatch".into());
        }
        if block.epoch != context.round.epoch().get() || block.view != context.round.view().get() {
            return Err("SIMPLEX_VERIFY: round (epoch, view) mismatch".into());
        }
        if block.parent_view != context.parent.0.get()
            || block.parent_digest.as_ref() != context.parent.1.as_ref()
        {
            return Err("SIMPLEX_VERIFY: parent mismatch".into());
        }
        if block.proposer_pk.as_ref() != context.leader.as_ref() {
            return Err("SIMPLEX_VERIFY: leader public key mismatch".into());
        }
        let expected_proposer = self.proposer_account_for(&context.leader);
        if block.proposer_account != expected_proposer {
            return Err("SIMPLEX_VERIFY: proposer account mismatch".into());
        }
        if let Some(clock) = &self.wall_clock_ms {
            let local_now = clock();
            let max_allowed = local_now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS);
            if block.timestamp_unix_ms > max_allowed {
                return Err(format!(
                    "SIMPLEX_VERIFY: proposal timestamp {} exceeds MAX_FUTURE_CLOCK_SKEW_MS (+5s) above local clock (max {})",
                    block.timestamp_unix_ms, max_allowed
                ));
            }
            // `R2-TB-07` & `B07`: Emit an operational lag warning when a live block timestamp trails
            // local wall clock by more than 60s (never rejects historical recovery blocks).
            if local_now.saturating_sub(block.timestamp_unix_ms) > 60_000 {
                self.proposal_lag_warnings_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if self.last_lag_warning.is_none_or(|last| {
                    last.elapsed()
                        >= Duration::from_millis(qtn_core::clock::CLOCK_WARNING_INTERVAL_MS)
                }) {
                    self.last_lag_warning = Some(std::time::Instant::now());
                    eprintln!(
                        "[qtn-node] WARNING: live Simplex proposal #{} trails local clock by {} ms",
                        block.height,
                        local_now.saturating_sub(block.timestamp_unix_ms)
                    );
                }
            }
        }
        self.verify_standalone_block(block)?;
        Ok(())
    }

    /// Ingests a block received on `CH_BACKFILL`, resolves any waiting `verify` / parent chains,
    /// and returns the follow-up requests plus newly committed finalizations.
    fn ingest_received_block(&mut self, block: QtnSimplexBlock) -> BackfillActions {
        let digest = block.digest();
        let tip_height = self.canonical_chain.height;
        // Blocks at or below the finalized tip are either already finalized or dead forks.
        if block.height <= tip_height {
            return BackfillActions::default();
        }
        // Too far ahead to walk back one parent at a time: catch up with finalized batches.
        if block.height > tip_height.saturating_add(MAX_BACKWARD_WALK_BLOCKS)
            && !self
                .snapshots
                .contains_key(&Sha256Digest::from(*block.parent_digest))
        {
            self.highest_announced_height = self.highest_announced_height.max(block.height);
            return BackfillActions {
                request_finalized_from: self.next_sync_request(),
                ..BackfillActions::default()
            };
        }
        // Unverified peer blocks are buffered only up to a bound.
        if !self.received_raw.contains_key(&digest)
            && self.received_raw.len() >= MAX_RECEIVED_RAW_BLOCKS
        {
            return BackfillActions::default();
        }
        self.received_raw.entry(digest).or_insert(block);
        BackfillActions {
            request_blocks: self.cascade(VecDeque::from([digest])),
            request_finalized_from: None,
            committed: self.retry_deferred_finalizations(),
            landmarks_to_persist: Vec::new(),
        }
    }

    /// Queues verify requests and buffered blocks that were waiting on the verified block `d`.
    fn enqueue_ready_children(&mut self, d: Sha256Digest, queue: &mut VecDeque<Sha256Digest>) {
        if let Some(children) = self.waiting_on_parent.remove(&d) {
            for (child_d, pv) in children {
                self.pending_verifies.entry(child_d).or_default().push(pv);
                queue.push_back(child_d);
            }
        }
        let ready_children: Vec<Sha256Digest> = self
            .received_raw
            .iter()
            .filter(|(cd, b)| {
                !self.verified_blocks.contains_key(*cd) && Sha256Digest::from(*b.parent_digest) == d
            })
            .map(|(cd, _)| *cd)
            .collect();
        queue.extend(ready_children);
    }

    /// Verifies the buffered blocks in `queue` whose parents are known, answering their pending
    /// verify requests and cascading to their children. Returns the missing parent digests.
    fn cascade(&mut self, mut queue: VecDeque<Sha256Digest>) -> Vec<Sha256Digest> {
        let mut missing_parents = Vec::new();
        while let Some(d) = queue.pop_front() {
            let Some(raw) = self.received_raw.get(&d).cloned() else {
                continue;
            };
            let parent_d = Sha256Digest::from(*raw.parent_digest);
            if !self.snapshots.contains_key(&parent_d) {
                missing_parents.push(parent_d);
                if let Some(waiters) = self.pending_verifies.remove(&d) {
                    for pv in waiters {
                        self.waiting_on_parent.entry(parent_d).or_default().push((d, pv));
                    }
                }
                continue;
            }

            let standalone_ok = self.verify_standalone_block(&raw).is_ok();
            if let Some(waiters) = self.pending_verifies.remove(&d) {
                for (ctx, tx) in waiters {
                    let ok = standalone_ok
                        && self.verify_block_against_context(&ctx, d, &raw).is_ok();
                    tx.send_lossy(ok);
                }
            }
            if standalone_ok {
                self.enqueue_ready_children(d, &mut queue);
            }
        }
        missing_parents
    }

    /// Applies a `FinalizedBatch` from a peer. The blocks must extend this validator's finalized
    /// tip through their parent digests and either the hot `MlDsa65Certificate` or a permanent
    /// `BatchFinalityAuth::LandmarkAnchored` anchor must finalize the last block (`RFC-004` §4.3).
    #[allow(dead_code)]
    fn apply_finalized_batch(
        &mut self,
        blocks: Vec<QtnSimplexBlock>,
        certificate: &[u8],
    ) -> Result<BackfillActions, String> {
        self.apply_finalized_batch_with_auth(blocks, certificate, None)
    }

    fn apply_finalized_batch_with_auth(
        &mut self,
        blocks: Vec<QtnSimplexBlock>,
        certificate: &[u8],
        auth: Option<&BatchFinalityAuth>,
    ) -> Result<BackfillActions, String> {
        if blocks.len() > MAX_SYNC_BATCH_ACCEPT_BLOCKS {
            return Err("SIMPLEX_SYNC: batch exceeds maximum accepted block count".into());
        }
        let tip_height = self.canonical_chain.height;
        let blocks: Vec<QtnSimplexBlock> = blocks
            .into_iter()
            .filter(|b| b.height > tip_height)
            .collect();
        let Some(last) = blocks.last() else {
            return Ok(BackfillActions::default());
        };
        let batch_len = blocks.len();
        let mut digests = Vec::with_capacity(batch_len);
        let mut parent = self.tip_digest;
        for b in &blocks {
            if Sha256Digest::from(*b.parent_digest) != parent {
                return Err("SIMPLEX_SYNC: batch does not extend the finalized tip".into());
            }
            parent = b.digest();
            digests.push(parent);
        }
        let participants = self.scheme.participants().len();
        let mut landmarks_to_persist = Vec::new();
        let (witness_free, maybe_cert) = match auth {
            Some(BatchFinalityAuth::LandmarkAnchored {
                landmark,
                end_header_inclusion_proof,
            }) => {
                self.verify_landmark_batch_auth(landmark, last, end_header_inclusion_proof)?;
                if last.height == landmark.tree_size {
                    landmarks_to_persist.push((**landmark).clone());
                }
                (true, None)
            }
            Some(BatchFinalityAuth::DirectQuorumCert { certificate: c }) => {
                let decoded = MlDsa65Certificate::decode_cfg(c.to_vec(), &participants)
                    .map_err(|e| format!("SIMPLEX_SYNC: invalid certificate encoding: {e}"))?;
                if !verify_finalization(&self.scheme, last, parent, &decoded) {
                    return Err("SIMPLEX_SYNC: certificate does not finalize the last block".into());
                }
                (false, Some(decoded))
            }
            None => {
                let decoded = MlDsa65Certificate::decode_cfg(certificate.to_vec(), &participants)
                    .map_err(|e| format!("SIMPLEX_SYNC: invalid certificate encoding: {e}"))?;
                if !verify_finalization(&self.scheme, last, parent, &decoded) {
                    return Err("SIMPLEX_SYNC: certificate does not finalize the last block".into());
                }
                (false, Some(decoded))
            }
        };
        let (epoch, view) = (last.epoch, last.view);
        for b in &blocks {
            self.verify_standalone_block_with_mode(b, witness_free)?;
        }
        if !witness_free {
            // Answer live verify requests for hot blocks while their parent snapshots are cached.
            for (b, d) in blocks.iter().zip(&digests) {
                if let Some(waiters) = self.pending_verifies.remove(d) {
                    for (ctx, tx) in waiters {
                        let ok = self.verify_block_against_context(&ctx, *d, b).is_ok();
                        tx.send_lossy(ok);
                    }
                }
            }
        }
        let mut committed = self
            .try_commit_finalization_inner(epoch, view, parent, maybe_cert)
            .ok_or("SIMPLEX_SYNC: verified batch could not be committed")?;
        let mut queue = VecDeque::new();
        self.enqueue_ready_children(parent, &mut queue);
        let request_blocks = self.cascade(queue);
        committed.extend(self.retry_deferred_finalizations());
        let still_behind = witness_free
            || batch_len >= MAX_SYNC_BATCH_BLOCKS
            || self.canonical_chain.height < self.highest_announced_height
            || !self.deferred_finalizations.is_empty();
        let request_finalized_from = if still_behind {
            self.next_sync_request()
        } else {
            self.sync_suppressed = 0;
            None
        };
        Ok(BackfillActions {
            request_blocks,
            request_finalized_from,
            committed,
            landmarks_to_persist,
        })
    }

    /// Commits a finalized digest (and any unfinalized verified ancestors) in height order.
    /// Returns `None` if an ancestor is still missing over `CH_BACKFILL` (the caller defers it).
    fn try_commit_finalization(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate: MlDsa65Certificate,
    ) -> Option<Vec<(FinalizedSimplexEntry, StateDelta)>> {
        self.try_commit_finalization_inner(epoch, view, digest, Some(certificate))
    }

    fn try_commit_finalization_inner(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate_opt: Option<MlDsa65Certificate>,
    ) -> Option<Vec<(FinalizedSimplexEntry, StateDelta)>> {
        if digest == self.tip_digest || self.finalized_digests.contains(&digest) {
            return Some(Vec::new());
        }
        // Ignore stale historical finalizations whose round is at or below our already-committed
        // tip and whose block was pruned out of memory.
        if self.tip_view > 0
            && (epoch, view) <= (self.tip_epoch, self.tip_view)
            && !self.verified_blocks.contains_key(&digest)
        {
            return Some(Vec::new());
        }
        let mut chain_digests = Vec::new();
        let mut cursor = digest;
        while cursor != self.genesis_digest
            && cursor != self.tip_digest
            && !self.finalized_digests.contains(&cursor)
        {
            let cached = self.verified_blocks.get(&cursor)?;
            let parent_bytes = *cached.simplex_block.parent_digest;
            chain_digests.push(cursor);
            cursor = Sha256Digest::from(parent_bytes);
        }
        chain_digests.reverse();

        let (certificate, encoded_cert) = match certificate_opt {
            Some(cert) => {
                let enc = cert.encode().to_vec();
                (cert, enc)
            }
            None => (
                MlDsa65Certificate::empty_placeholder(self.scheme.participants().len()),
                Vec::new(),
            ),
        };
        let mut committed = Vec::with_capacity(chain_digests.len());
        for d in chain_digests {
            let cached = self.verified_blocks.get(&d)?;
            let tx_digests: BTreeSet<[u8; 32]> =
                cached.simplex_block.tx_ids().into_iter().collect();
            self.mempool
                .retain(|t| !tx_digests.contains(&t.signing_digest()));
            for td in &tx_digests {
                self.mempool_seen.remove(td);
            }
            let (header_hash, summary) = (
                cached.ledger_block.header_hash(),
                cached
                    .ledger_block
                    .to_summary(format!("simplex-e{epoch}-v{view}")),
            );
            self.canonical_chain
                .commit_finalized_state_delta(&cached.state_delta, header_hash, summary)
                .ok()?;
            self.canonical_chain
                .advance_header_log_with_simplex_digest(&digest_bytes(&d))
                .ok()?;
            let next_auth = self
                .current_auth_snapshot()
                .updated_with_delta(&cached.state_delta);
            *self.auth_snapshot.write().unwrap() = Arc::new(next_auth);
            let entry = FinalizedSimplexEntry {
                epoch: if d == digest {
                    epoch
                } else {
                    cached.simplex_block.epoch
                },
                view: if d == digest {
                    view
                } else {
                    cached.simplex_block.view
                },
                height: cached.ledger_block.height,
                digest: d,
                certified_digest: digest,
                simplex_block: cached.simplex_block.clone(),
                ledger_block: cached.ledger_block.clone(),
                certificate: certificate.clone(),
                encoded_certificate: encoded_cert.clone(),
            };
            self.finalized_digests.insert(d);
            self.finalized_log.push(entry.clone());
            self.finalized_total += 1;
            committed.push((entry, cached.state_delta.clone()));
        }

        if let Some((last_entry, _)) = committed.last() {
            for (entry, _) in &committed {
                for op in &entry.ledger_block.system_ops {
                    if let SystemOp::Threshold { command } = op {
                        self.threshold_pool.remove(&command.pool_key());
                    }
                    if let SystemOp::EnqueueGatewayOrder { order } = op {
                        self.order_pool.remove(&order.request.signing_digest());
                    }
                }
            }
            let c = &self.canonical_chain;
            self.threshold_pool.retain(|(id, _), command| {
                if let qtn_core::threshold::Action::AuthorizeCommitteeSelfTest { grant } =
                    &command.action
                {
                    let t = &grant.target;
                    let seq = c
                        .threshold_accounting
                        .ceremonies
                        .get(&t.slot)
                        .map_or(0, |s| s.sequence);
                    return seq.checked_add(1) == Some(t.sequence)
                        && c.committee_epochs.get(&t.slot).is_some_and(|state| {
                            qtn_core::threshold::candidate(
                                state,
                                t.rotation,
                                c.height.saturating_add(1),
                            )
                            .is_ok_and(|candidate| candidate.epoch == t.epoch)
                        });
                }
                c.pending_syscalls.iter().any(|q| q.call_id() == *id)
            });
            // Also sweep any mempool txs whose nonce has been consumed by the newly committed state
            // (including losers of same-nonce races on non-proposing validators).
            if !self.mempool.is_empty() || !self.order_pool.is_empty() {
                let accts = &self.canonical_chain.accounts;
                self.order_pool.retain(|_, order| {
                    std::iter::once(&order.request)
                        .chain(&order.fee)
                        .all(|t| accts.get(&t.sender).is_some_and(|a| t.nonce > a.tx_nonce))
                });
                let mut stale = Vec::new();
                self.mempool.retain(|t| {
                    let is_stale = accts.get(&t.sender).is_some_and(|a| t.nonce <= a.tx_nonce);
                    if is_stale {
                        stale.push(t.signing_digest());
                    }
                    !is_stale
                });
                for d in stale {
                    self.mempool_seen.remove(&d);
                }
            }
            let cur_len = self.finalized_total;
            let mut still_waiting = Vec::new();
            for (target, tx) in self.finality_waiters.drain(..) {
                if cur_len >= target {
                    tx.send_lossy(last_entry.clone());
                } else {
                    still_waiting.push((target, tx));
                }
            }
            self.finality_waiters = still_waiting;
            let (tip_digest, tip_height) = (last_entry.digest, last_entry.height);
            self.tip_digest = tip_digest;
            self.tip_epoch = last_entry.epoch;
            self.tip_view = last_entry.view;
            self.prune_after_finalization(tip_digest, tip_height);
            self.publish_beacon_tip();
        }
        Some(committed)
    }
}

/// Requests served by the four-pillar storage task ([`spawn_qmdb_committer`]), which owns
/// [`QtnStorageEngine`].
pub enum ArchiveRequest {
    /// Phase 1 of speculative block merkleization (`QtnStateDb` + `CtMmb` + parent `BlockMmb`).
    SpeculativePrepare {
        parent_digest: [u8; 32],
        height: u64,
        delta: Box<StateDelta>,
        reply: oneshot::Sender<Result<(u64, ExternalBlockCommitments), String>>,
    },
    /// Phase 2 of speculative block registration (binds `(simplex_digest, header_hash)` to `prep_token`).
    SpeculativeRegister {
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
    },
    /// Discards an unsealed speculative batch after proposal sealing or verification fails.
    SpeculativeDiscard(u64),
    /// Atomically commits a newly finalized block and its incremental [`StateDelta`] across all 4 pillars.
    Commit(Box<FinalizedSimplexEntry>, Box<StateDelta>),
    /// Single-hop archived finalized block by Simplex digest (`RequestBlock` backfill).
    Block(Sha256Digest, oneshot::Sender<Option<QtnSimplexBlock>>),
    /// Archived finalized blocks from a height (`RequestFinalized` catch-up).
    Range(u64, oneshot::Sender<Option<FinalizedRange>>),
    /// One archived finalized block by height (`/rpc/block/{height}`).
    Info(u64, oneshot::Sender<Option<FinalizedBlockInfo>>),
    /// Atomically anchored verifiable `QtnStateDb` proof (`KeyValueProof` or `ExclusionProof`).
    ProveState([u8; 32], oneshot::Sender<Option<AnchoredStateProof>>),
    /// Point lookup for archive-only proof servers. No QMDB inclusion path is needed.
    ReadBeacon(
        [u8; 32],
        oneshot::Sender<Option<Option<qtn_core::state_delta::BeaconNamespaceEntry>>>,
    ),
    /// Both lookups run in one read-queue turn, with no intervening commit.
    OrderStatus(
        u64,
        oneshot::Sender<Option<Option<(&'static str, AnchoredStateProof)>>>,
    ),
    ThresholdProofs(
        qtn_core::committee::ThresholdKeySlot,
        u64,
        Option<[u8; 32]>,
        oneshot::Sender<
            Option<(
                u64,
                BTreeMap<[u8; 32], crate::storage_engine::QtnVerifiableStateProof>,
            )>,
        >,
    ),
    /// Atomically anchored verifiable RFC 9162 `L1HeaderTiledLog` inclusion proof.
    ProveBlockMmb(u64, oneshot::Sender<Option<AnchoredMmbProof>>),
    /// Builds an `O(log N)` `< 1.1 KB` [`SimplexAncestryProof`] from `target_height` into `certified_digest`.
    BuildAncestryProof {
        target_height: u64,
        certified_digest: [u8; 32],
        reply: oneshot::Sender<Option<SimplexAncestryProof>>,
    },
    /// Atomically anchored verifiable IETF PLANTS / RFC 9162 `MtcTiledLogStore` subtree inclusion proof.
    ProveMtcLog(
        qtn_core::mtc_plants::MtcCaTrack,
        u64,
        oneshot::Sender<Option<AnchoredMtcInclusionProof>>,
    ),
    /// Static `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` resource (`checkpoint`, `landmarks`, `tile/*`).
    ServeMtcTlog {
        track: qtn_core::mtc_plants::MtcCaTrack,
        log_number: u16,
        subpath: String,
        now_unix: u64,
        reply: oneshot::Sender<Option<crate::mtc_tiled_store::TlogReply>>,
    },
    /// Publishes an externally cosigned `MtcCheckpoint` onto `QtnStorageEngine` and optionally
    /// allocates a Landmark strictly up to that cosigned checkpoint boundary (`R2-MT-03`).
    PublishMtcCheckpoint {
        track: qtn_core::mtc_plants::MtcCaTrack,
        checkpoint: qtn_core::mtc_plants::tiled_log::MtcCheckpoint,
        allocate_landmark: bool,
        now_unix: u64,
        reply: oneshot::Sender<
            Option<Result<Option<qtn_core::mtc_plants::tiled_log::MtcLandmarkRecord>, String>>,
        >,
    },
    /// Durably persists a verified [`L1LandmarkRecord`] obtained via cold `LandmarkAnchored` sync.
    PersistLandmark(Box<L1LandmarkRecord>),
    /// Upgrades a persisted [`L1LandmarkRecord`] from `QuorumCert` to a 58-query `FinalityAggregateAir` `Stark`.
    UpgradeLandmarkStark {
        landmark_id: u64,
        statement: qtn_zk::FinalityCheckpointStatement,
        stark_proof: Vec<u8>,
        reply: oneshot::Sender<Option<Result<bool, String>>>,
    },
    /// Physically prunes hot `(MlDsa65Certificate, DetachedWitnessBundle)` entries below `cutoff`
    /// (clamped to `max_landmark_covered_height + 1`).
    PruneHotAuthUpTo(u64, oneshot::Sender<Option<Result<u64, String>>>),
    /// Lists all permanently retained [`L1LandmarkRecord`]s.
    GetLandmarks(oneshot::Sender<Option<Vec<L1LandmarkRecord>>>),
    /// Resolves a Landmark proof bundle `(landmark, post_root_inclusion_proof, optional_qc_ancestry_proof)`
    /// for `target_height` (`known_landmark_id` if specified, else earliest covering Landmark).
    ResolveLandmarkAuth {
        target_height: u64,
        known_landmark_id: Option<u64>,
        reply: oneshot::Sender<
            Option<(L1LandmarkRecord, Vec<u8>, Option<SimplexAncestryProof>)>,
        >,
    },
    /// Serves `/rpc/tlog/{checkpoint,landmarks,tile/*}` (`/chain/tlog/*`) from `L1HeaderTiledLog`.
    ServeL1HeaderTlog {
        subpath: String,
        want_cbor: bool,
        reply: oneshot::Sender<Option<crate::mtc_tiled_store::TlogReply>>,
    },
    /// Finds the latest already-committed self-certified hot block above `min_after_height` in `epoch`.
    LatestSelfCertifiedCut {
        min_after_height: u64,
        epoch: u64,
        reply: oneshot::Sender<Option<FinalizedBlockInfo>>,
    },
}

/// Channel to the four-pillar storage engine task.
pub type ArchiveSender = futures::channel::mpsc::UnboundedSender<ArchiveRequest>;

/// Sends `make(reply)` to the storage task and waits for its answer (`None` without storage).
async fn query_archive<T>(
    archive: Option<&ArchiveSender>,
    make: impl FnOnce(oneshot::Sender<Option<T>>) -> ArchiveRequest,
) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    archive?.unbounded_send(make(tx)).ok()?;
    rx.await.ok().flatten()
}

/// Blocking variant of `query_archive` for plain threads (the validator RPC server). Must not
/// be called from inside an async runtime.
pub fn query_archive_blocking<T>(
    archive: Option<&ArchiveSender>,
    make: impl FnOnce(oneshot::Sender<Option<T>>) -> ArchiveRequest,
) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    archive?.unbounded_send(make(tx)).ok()?;
    rx.blocking_recv().ok().flatten()
}

/// Commonware `simplex` `Automaton` + `CertifiableAutomaton` + `Relay` + `Reporter` for one QTN
/// validator node.
#[derive(Clone)]
pub struct QtnSimplexAutomaton<S: P2pSender<PublicKey = MlDsa65PublicKey>> {
    pub state: Arc<Mutex<QtnConsensusState>>,
    backfill_sender: Arc<Mutex<S>>,
    archive: Option<ArchiveSender>,
    use_storage_commitments: bool,
    slot_timer: Option<Arc<dyn Fn(u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>>,
    pace_proposals: bool,
    pub(crate) prebuilt_next: Arc<Mutex<Option<PrebuiltNextProposal>>>,
    prebuilt_hits: Arc<std::sync::atomic::AtomicU64>,
    prebuild_tx: Option<futures::channel::mpsc::Sender<(u64, u64, Sha256Digest)>>,
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> QtnSimplexAutomaton<S> {
    pub fn new(
        state: Arc<Mutex<QtnConsensusState>>,
        backfill_sender: S,
        archive: Option<ArchiveSender>,
    ) -> Self {
        let use_storage_commitments = archive.is_some();
        let pace_proposals = {
            let mut st = state.lock().unwrap();
            st.set_require_external_commitments(use_storage_commitments);
            st.template.trust.is_some()
        };
        Self {
            state,
            backfill_sender: Arc::new(Mutex::new(backfill_sender)),
            archive,
            use_storage_commitments,
            slot_timer: None,
            pace_proposals,
            prebuilt_next: Arc::new(Mutex::new(None)),
            prebuilt_hits: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            prebuild_tx: None,
        }
    }

    fn with_prebuild_worker(mut self, context: impl Spawner) -> Self {
        // A busy worker can skip a speculative opportunity. Voting never waits
        // for preparation of the next proposal or for its storage reply.
        let (tx, mut rx) = futures::channel::mpsc::channel(1);
        let worker = self.clone();
        context.spawn(move |_| async move {
            while let Some((epoch, view, parent)) = rx.next().await {
                worker
                    .prebuild_next_leader_proposal(epoch, view, parent)
                    .await;
            }
        });
        self.prebuild_tx = Some(tx);
        self
    }

    /// Number of cached proposals reused by `Automaton::propose`.
    pub fn prebuilt_proposal_hits(&self) -> u64 {
        self.prebuilt_hits
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Signed networks pace proposals with an async clock (`2,000 ms` idle, `250 ms` when
    /// mempool / threshold / gateway work is queued), and all live networks damp run-ahead skew.
    /// Replay remains deterministic and needs no wall-clock reads.
    pub fn with_slot_timer<C: Clock + Send + Sync + 'static>(mut self, clock: C) -> Self {
        self.slot_timer = Some(Arc::new(move |ms| {
            Box::pin(clock.sleep_until(std::time::UNIX_EPOCH + Duration::from_millis(ms)))
        }));
        self
    }

    /// Configures this validator as a mixed-cluster archive observer (used in large heterogeneous
    /// simulations where only a subset of simulated nodes attach disk storage): finalized blocks
    /// and incremental [`StateDelta`]s still commit across all four [`QtnStorageEngine`] pillars,
    /// while consensus headers remain compatible with diskless simulation peers.
    pub fn with_observer_only_archive(mut self) -> Self {
        self.use_storage_commitments = false;
        self.state
            .lock()
            .unwrap()
            .set_require_external_commitments(false);
        self
    }

    fn send_backfill(&self, recipients: Recipients<MlDsa65PublicKey>, msg: &QtnBackfillMessage) {
        if let Ok(bytes) = cbor2::to_canonical_vec(msg) {
            if bytes.len() <= MAX_BACKFILL_MSG_BYTES {
                let mut sender = self.backfill_sender.lock().unwrap();
                let _ = sender.send(recipients, IoBuf::from(bytes), true);
            }
        }
    }

    /// Broadcasts `CompactProposal` (`~1.35 KB` for 1,000 txs) whenever `CH_MEMPOOL_BATCH` is active
    /// and referenced micro-batches cover the block; otherwise broadcasts `AnnounceBlock`.
    fn announce_proposal_or_block(&self, block: QtnSimplexBlock) {
        let compact_opt = {
            let bs_arc = self.state.lock().unwrap().batch_store.clone();
            let bs = bs_arc.lock().unwrap();
            CompactProposal::for_announcement(&block, &bs)
        };
        if let Some(proposal) = compact_opt {
            self.send_backfill(
                Recipients::All,
                &QtnBackfillMessage::AnnounceCompactProposal { proposal },
            );
        } else {
            self.send_backfill(Recipients::All, &QtnBackfillMessage::AnnounceBlock { block });
        }
    }

    /// Speculatively pre-builds this validator's `view + 1` proposal during the `100–250 ms`
    /// Notarize vote-aggregation RTT window whenever `RoundRobin::<Sha256>` schedules us as the
    /// next leader (`RFC-004` §6.3).
    pub async fn prebuild_next_leader_proposal(
        &self,
        parent_epoch: u64,
        parent_view: u64,
        parent_digest: Sha256Digest,
    ) -> bool {
        let next_view = parent_view.saturating_add(1);
        let setup = {
            let mut st = self.state.lock().unwrap();
            let Some(my_pk) = st.is_local_round_robin_leader(parent_epoch, next_view) else {
                return false;
            };
            let Some(&parent_meta) = st.snapshots.get(&parent_digest) else {
                return false;
            };
            let revisions = (
                st.threshold_revision,
                st.mempool_revision,
                st.order_revision,
            );
            let has_pending_work = st.has_pending_work();
            let expected_pace_ms = if self.pace_proposals {
                if has_pending_work {
                    MIN_BURST_PACE_MS
                } else {
                    TARGET_SIMPLEX_PACE_MS.min(1_500)
                }
            } else {
                0
            };
            let elapsed = st
                .parent_received_instant
                .get(&parent_digest)
                .map_or(0, |t| t.elapsed().as_millis() as u64);
            let predicted_ts_ms = match &st.wall_clock_ms {
                Some(clock) => clock()
                    .saturating_add(expected_pace_ms.saturating_sub(elapsed))
                    .max(parent_meta.last_block_timestamp_ms.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS)),
                None => parent_meta.last_block_timestamp_ms.saturating_add(SLOT_MS),
            };
            let next_ctx = SimplexContext {
                round: Round::new(Epoch::new(parent_epoch), View::new(next_view)),
                leader: my_pk,
                parent: (View::new(parent_view), parent_digest),
            };
            let Some(pending) =
                st.prepare_proposal_with_timestamp(&next_ctx, Some(predicted_ts_ms), false)
            else {
                return false;
            };
            Some((next_ctx, predicted_ts_ms, revisions, pending))
        };
        let Some((
            next_ctx,
            predicted_ts_ms,
            (threshold_revision, mempool_revision, order_revision),
            pending,
        )) = setup
        else {
            return false;
        };
        let Ok(opt_spec) = self
            .speculative_prepare_on_store(
                digest_bytes(&pending.parent_digest),
                pending.prepared.height(),
                pending.prepared.state_delta().clone(),
            )
            .await
        else {
            return false;
        };
        let prep_token = opt_spec.map(|(tok, _)| tok);
        let external_commitments = opt_spec.map(|(_, c)| c);
        let finished = {
            let mut st = self.state.lock().unwrap();
            st.finish_proposal(&next_ctx, pending, external_commitments)
        };
        let Some((digest, block, header_hash)) = finished else {
            if let Some(tok) = prep_token {
                self.speculative_discard_on_store(tok);
            }
            return false;
        };
        let prev = self
            .prebuilt_next
            .lock()
            .unwrap()
            .replace(PrebuiltNextProposal {
                epoch: parent_epoch,
                view: next_view,
                parent_view,
                parent_digest,
                predicted_ts_ms,
                threshold_revision,
                mempool_revision,
                order_revision,
                prep_token,
                digest,
                block,
                header_hash,
            });
        if let Some(old) = prev {
            if let Some(old_tok) = old.prep_token {
                self.speculative_discard_on_store(old_tok);
            }
        }
        true
    }

    fn push_commits(&self, committed: Vec<(FinalizedSimplexEntry, StateDelta)>) {
        if let Some(ref tx) = self.archive {
            for (entry, delta) in committed {
                let _ = tx.unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta)));
            }
        }
    }

    fn push_landmarks(&self, landmarks: Vec<L1LandmarkRecord>) {
        if let Some(ref tx) = self.archive {
            for lm in landmarks {
                let _ = tx.unbounded_send(ArchiveRequest::PersistLandmark(Box::new(lm)));
            }
        }
    }

    async fn speculative_prepare_on_store(
        &self,
        parent_digest: [u8; 32],
        height: u64,
        delta: StateDelta,
    ) -> Result<Option<(u64, ExternalBlockCommitments)>, String> {
        if !self.use_storage_commitments {
            return Ok(None);
        }
        let Some(ref archive_tx) = self.archive else {
            return Ok(None);
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        archive_tx
            .unbounded_send(ArchiveRequest::SpeculativePrepare {
                parent_digest,
                height,
                delta: Box::new(delta),
                reply: reply_tx,
            })
            .map_err(|_| "storage committer channel closed".to_string())?;
        let res = reply_rx
            .await
            .map_err(|_| "storage committer dropped speculative prepare reply".to_string())??;
        Ok(Some(res))
    }

    fn speculative_register_on_store(
        &self,
        prep_token: u64,
        simplex_digest: [u8; 32],
        header_hash: [u8; 32],
    ) {
        if self.use_storage_commitments {
            if let Some(ref archive_tx) = self.archive {
                let _ = archive_tx.unbounded_send(ArchiveRequest::SpeculativeRegister {
                    prep_token,
                    simplex_digest,
                    header_hash,
                });
            }
        }
    }

    fn speculative_discard_on_store(&self, prep_token: u64) {
        if self.use_storage_commitments {
            if let Some(ref archive_tx) = self.archive {
                let _ = archive_tx.unbounded_send(ArchiveRequest::SpeculativeDiscard(prep_token));
            }
        }
    }

    /// Verifies `block` against speculative `QtnStorageEngine` commitments (when storage is
    /// attached) and registers its `MerkleizedBatch` so `Reporter::report` commits with zero re-hashing.
    async fn preverify_block_with_storage(
        &self,
        block: &QtnSimplexBlock,
    ) -> Result<Sha256Digest, String> {
        self.preverify_block_with_storage_mode(block, false).await
    }

    async fn preverify_block_with_storage_mode(
        &self,
        block: &QtnSimplexBlock,
        witness_free_replay: bool,
    ) -> Result<Sha256Digest, String> {
        if !self.use_storage_commitments || self.archive.is_none() {
            return self
                .state
                .lock()
                .unwrap()
                .verify_standalone_block_with_mode(block, witness_free_replay);
        }
        let prep_opt = {
            let mut st = self.state.lock().unwrap();
            st.prepare_standalone_verification_with_mode(block, false, witness_free_replay)?
        };
        let Some(prepared) = prep_opt else {
            return Ok(block.digest());
        };
        let delta_clone = prepared.state_delta().clone();
        let Some((prep_token, commitments)) = self
            .speculative_prepare_on_store(*block.parent_digest, block.height, delta_clone)
            .await?
        else {
            return Err("storage commitments enabled but speculative prepare returned None".into());
        };
        let finish_res = {
            let mut st = self.state.lock().unwrap();
            st.finish_standalone_verification(block, prepared, Some(commitments))
        };
        match finish_res {
            Ok(digest) => {
                self.speculative_register_on_store(
                    prep_token,
                    digest_bytes(&digest),
                    *block.expected_header_hash,
                );
                Ok(digest)
            }
            Err(e) => {
                self.speculative_discard_on_store(prep_token);
                Err(e)
            }
        }
    }

    /// Pre-verifies any buffered `received_raw` descendants rooted at `parent_digest` using real
    /// `QtnStorageEngine` commitments so subsequent synchronous `cascade` never falls back to
    /// standalone commitments.
    async fn preverify_ready_children_of(&self, parent_digest: Sha256Digest) {
        if !self.use_storage_commitments || self.archive.is_none() {
            return;
        }
        let initial_children: Vec<QtnSimplexBlock> = {
            let st = self.state.lock().unwrap();
            st.received_raw
                .iter()
                .filter(|(cd, b)| {
                    !st.verified_blocks.contains_key(*cd)
                        && Sha256Digest::from(*b.parent_digest) == parent_digest
                })
                .map(|(_, b)| b.clone())
                .collect()
        };
        for child in initial_children {
            self.preverify_ready_chain(&child).await;
        }
    }

    /// Pre-verifies any buffered `received_raw` chain starting at `seed` whose parent snapshot is
    /// already known, populating `verified_blocks` with real `QtnStorageEngine` commitments before
    /// synchronous `cascade` / `retry_deferred_finalizations` run.
    async fn preverify_ready_chain(&self, seed: &QtnSimplexBlock) {
        if !self.use_storage_commitments || self.archive.is_none() {
            return;
        }
        let mut queue: VecDeque<QtnSimplexBlock> = VecDeque::from([seed.clone()]);
        while let Some(blk) = queue.pop_front() {
            let parent_known = {
                let st = self.state.lock().unwrap();
                let d = blk.digest();
                if st.verified_blocks.contains_key(&d) {
                    true
                } else {
                    st.snapshots
                        .contains_key(&Sha256Digest::from(*blk.parent_digest))
                }
            };
            if !parent_known {
                continue;
            }
            if let Ok(verified_d) = self.preverify_block_with_storage(&blk).await {
                let children: Vec<QtnSimplexBlock> = {
                    let st = self.state.lock().unwrap();
                    st.received_raw
                        .iter()
                        .filter(|(cd, b)| {
                            !st.verified_blocks.contains_key(*cd)
                                && Sha256Digest::from(*b.parent_digest) == verified_d
                        })
                        .map(|(_, b)| b.clone())
                        .collect()
                };
                queue.extend(children);
            }
        }
    }

    fn run_network_actions(
        &self,
        peer: &MlDsa65PublicKey,
        request_blocks: Vec<Sha256Digest>,
        request_finalized: Option<(u64, Vec<MlDsa65PublicKey>)>,
    ) {
        for d in request_blocks {
            self.send_backfill(
                Recipients::One(peer.clone()),
                &QtnBackfillMessage::RequestBlock {
                    digest: ByteArray::new(digest_bytes(&d)),
                },
            );
        }
        if let Some((from_height, targets)) = request_finalized {
            if !targets.is_empty() {
                self.send_backfill(
                    Recipients::Some(targets),
                    &QtnBackfillMessage::RequestFinalized { from_height },
                );
            }
        }
    }

    pub fn retry_missing_backfills(&self) {
        let missing: Vec<Sha256Digest> = {
            let st = self.state.lock().unwrap();
            let mut set = BTreeSet::new();
            for (_, _, d, _) in &st.deferred_finalizations {
                if !st.verified_blocks.contains_key(d) {
                    set.insert(*d);
                }
            }
            for d in st.waiting_on_parent.keys() {
                if !st.snapshots.contains_key(d) {
                    set.insert(*d);
                }
            }
            set.into_iter().collect()
        };
        for d in missing {
            self.send_backfill(
                Recipients::All,
                &QtnBackfillMessage::RequestBlock {
                    digest: ByteArray::new(digest_bytes(&d)),
                },
            );
        }
    }
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> Automaton for QtnSimplexAutomaton<S> {
    type Context = SimplexContext<Sha256Digest, MlDsa65PublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let (tx, rx) = oneshot::channel();
        if let Some(timer) = &self.slot_timer {
            // `R2-TB-07`: Anchor proposal pacing to LOCAL monotonic receipt time of the parent
            // block (capped strictly below `leader_timeout / 2`, <= 1,500 ms idle / <= 250 ms
            // burst) so a Byzantine leader pushing `parent_ts` forward by up to +5 s cannot stall
            // the next honest leader into view-change timeouts!
            let mut wake_on_work = None;
            let next = {
                let mut st = self.state.lock().unwrap();
                let now = st
                    .wall_clock_ms
                    .as_ref()
                    .map(|c| c())
                    .unwrap_or_else(qtn_core::clock::monotonic_unix_now_ms);
                let elapsed_since_parent_ms = st
                    .parent_received_instant
                    .get(&context.parent.1)
                    .map(|t| t.elapsed().as_millis() as u64)
                    .unwrap_or(TARGET_SIMPLEX_PACE_MS);
                if self.pace_proposals {
                    let has_pending_work = st.has_pending_work();
                    if !has_pending_work
                        && elapsed_since_parent_ms < TARGET_SIMPLEX_PACE_MS.min(1_500)
                    {
                        let (wake, rx) = futures::channel::oneshot::channel();
                        st.idle_wakeup = Some(wake);
                        wake_on_work = Some((
                            rx,
                            now.saturating_add(
                                MIN_BURST_PACE_MS.saturating_sub(elapsed_since_parent_ms),
                            ),
                        ));
                    }
                    let pace = if has_pending_work {
                        MIN_BURST_PACE_MS
                    } else {
                        TARGET_SIMPLEX_PACE_MS.min(1_500)
                    };
                    let remaining = pace.saturating_sub(elapsed_since_parent_ms);
                    (remaining > 0).then(|| now.saturating_add(remaining))
                } else {
                    let parent_ts = st
                        .snapshots
                        .get(&context.parent.1)
                        .map(|s| s.last_block_timestamp_ms);
                    if let Some(ts) = parent_ts {
                        let half_skew = MAX_FUTURE_CLOCK_SKEW_MS / 2;
                        if ts.saturating_add(MIN_BLOCK_TIMESTAMP_STEP_MS)
                            > now.saturating_add(half_skew)
                        {
                            // Bound unpaced dev wait to <= 250 ms so 600 ms leader_timeout is never tripped.
                            Some(now.saturating_add(MIN_BURST_PACE_MS))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(ms) = next {
                if let Some((wake, burst_at)) = wake_on_work {
                    if let futures::future::Either::Right((Ok(()), _)) =
                        futures::future::select(timer(ms), wake).await
                    {
                        if let Some(worker) = &mut self.prebuild_tx {
                            let _ = worker.try_send((
                                context.round.epoch().get(),
                                context.parent.0.get(),
                                context.parent.1,
                            ));
                        }
                        timer(burst_at).await;
                    }
                } else {
                    timer(ms).await;
                }
            }
        }
        // Check `PrebuiltNextProposal` zero-latency reuse gate (`RFC-004` §6.3):
        if let Some(pre) = self.prebuilt_next.lock().unwrap().take() {
            let reuse_ok = {
                let st = self.state.lock().unwrap();
                let ts_ok = st
                    .wall_clock_ms
                    .as_ref()
                    .is_none_or(|clock| pre.predicted_ts_ms <= clock().saturating_add(500));
                pre.epoch == context.round.epoch().get()
                    && pre.view == context.round.view().get()
                    && pre.parent_view == context.parent.0.get()
                    && pre.parent_digest == context.parent.1
                    && ts_ok
                    && st.threshold_revision == pre.threshold_revision
                    && st.mempool_revision == pre.mempool_revision
                    && st.order_revision == pre.order_revision
            };
            if reuse_ok {
                if let Some(tok) = pre.prep_token {
                    self.speculative_register_on_store(
                        tok,
                        digest_bytes(&pre.digest),
                        pre.header_hash,
                    );
                }
                self.prebuilt_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.announce_proposal_or_block(pre.block);
                tx.send_lossy(pre.digest);
                return rx;
            } else if let Some(tok) = pre.prep_token {
                self.speculative_discard_on_store(tok);
            }
        }
        let pending = {
            let mut st = self.state.lock().unwrap();
            st.prepare_proposal(&context)
        };
        if let Some(pending) = pending {
            let spec = self
                .speculative_prepare_on_store(
                    digest_bytes(&pending.parent_digest),
                    pending.prepared.height(),
                    pending.prepared.state_delta().clone(),
                )
                .await;
            if let Ok(opt_spec) = spec {
                let external_commitments = opt_spec.map(|(_, c)| c);
                let finished = {
                    let mut st = self.state.lock().unwrap();
                    st.finish_proposal(&context, pending, external_commitments)
                };
                if let Some((digest, block, header_hash)) = finished {
                    if let Some((prep_token, _)) = opt_spec {
                        self.speculative_register_on_store(
                            prep_token,
                            digest_bytes(&digest),
                            header_hash,
                        );
                    }
                    self.announce_proposal_or_block(block);
                    tx.send_lossy(digest);
                } else if let Some((prep_token, _)) = opt_spec {
                    self.speculative_discard_on_store(prep_token);
                }
            }
        }
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();

        let known_with_parent = {
            let st = self.state.lock().unwrap();
            st.get_known_block(&payload)
                .filter(|_| st.snapshots.contains_key(&context.parent.1))
        };
        if let Some(raw) = known_with_parent {
            // `R2-TB-07` & RFC §2.1: If a live proposal timestamp is moderately ahead
            // (`+SKEW < ts - now <= 2*SKEW`), asynchronously suspend until it enters `+SKEW`
            // instead of immediately rejecting an honest leader with small NTP drift.
            if let Some(timer) = &self.slot_timer {
                let suspend_until = {
                    let st = self.state.lock().unwrap();
                    st.wall_clock_ms.as_ref().and_then(|clock| {
                        let now = clock();
                        let max_now = now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS);
                        let max_suspend = now.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS * 2);
                        if raw.timestamp_unix_ms > max_now && raw.timestamp_unix_ms <= max_suspend {
                            Some(raw.timestamp_unix_ms.saturating_sub(MAX_FUTURE_CLOCK_SKEW_MS))
                        } else {
                            None
                        }
                    })
                };
                if let Some(target_ms) = suspend_until {
                    timer(target_ms).await;
                }
            }
            let pre_ok = self.preverify_block_with_storage(&raw).await.is_ok();
            let ok = pre_ok && {
                let mut st = self.state.lock().unwrap();
                st.verify_block_against_context(&context, payload, &raw).is_ok()
            };
            tx.send_lossy(ok);
            if ok {
                if let Some(worker) = &mut self.prebuild_tx {
                    let _ = worker.try_send((
                        context.round.epoch().get(),
                        context.round.view().get(),
                        payload,
                    ));
                }
            }
            return rx;
        }

        let request_digests = {
            let mut st = self.state.lock().unwrap();
            if st.get_known_block(&payload).is_some() {
                st.waiting_on_parent
                    .entry(context.parent.1)
                    .or_default()
                    .push((payload, (context.clone(), tx)));
                vec![context.parent.1]
            } else {
                st.pending_verifies
                    .entry(payload)
                    .or_default()
                    .push((context.clone(), tx));
                let mut reqs = vec![payload];
                if !st.snapshots.contains_key(&context.parent.1) {
                    reqs.push(context.parent.1);
                }
                reqs
            }
        };

        for d in request_digests {
            let arr: [u8; 32] = d.as_ref().try_into().expect("32-byte digest");
            self.send_backfill(
                Recipients::All,
                &QtnBackfillMessage::RequestBlock {
                    digest: ByteArray::new(arr),
                },
            );
        }
        rx
    }
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> CertifiableAutomaton for QtnSimplexAutomaton<S> {}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> Relay for QtnSimplexAutomaton<S> {
    type Digest = Sha256Digest;
    type PublicKey = MlDsa65PublicKey;
    type Plan = Plan<MlDsa65PublicKey>;

    fn broadcast(&mut self, payload: Self::Digest, _plan: Self::Plan) -> Feedback {
        let block = {
            let st = self.state.lock().unwrap();
            st.get_known_block(&payload)
        };
        if let Some(block) = block {
            self.announce_proposal_or_block(block);
        }
        Feedback::Ok
    }
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> Reporter for QtnSimplexAutomaton<S> {
    type Activity = Activity<MlDsa65SimplexScheme, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match &activity {
            Activity::Finalization(fin) => {
                let epoch = fin.proposal.round.epoch().get();
                let view = fin.proposal.round.view().get();
                let digest = fin.proposal.payload;
                let cert = fin.certificate.clone();
                let missing = {
                    let mut st = self.state.lock().unwrap();
                    match st.try_commit_finalization(epoch, view, digest, cert.clone()) {
                        Some(items) => {
                            // Enqueue archive commits while holding `state` so no concurrent
                            // archive lookup can race ahead of newly evicted in-memory entries.
                            self.push_commits(items);
                            None
                        }
                        None => {
                            st.defer_finalization(epoch, view, digest, cert);
                            Some(digest)
                        }
                    }
                };
                if let Some(d) = missing {
                    self.send_backfill(
                        Recipients::All,
                        &QtnBackfillMessage::RequestBlock {
                            digest: ByteArray::new(digest_bytes(&d)),
                        },
                    );
                }
            }
            Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_) => {
                let mut st = self.state.lock().unwrap();
                if let Some(pair) = activity_to_l1_equivocation(&st.scheme, &activity) {
                    st.equivocations.push(pair);
                }
            }
            _ => {}
        }
        Feedback::Ok
    }
}

/// Spawns the `CH_BACKFILL` receiver actor servicing `AnnounceBlock` / `RequestBlock` and the
/// `RequestFinalized` / `FinalizedBatch` catch-up exchange.
///
/// Archive read replies (`RequestBlock` / `RequestFinalized`) execute concurrently in a bounded
/// `FuturesUnordered` pool with per-peer `RequestFinalized` serialization so a malicious peer
/// cannot stall block ingestion or flood the QMDB committer.
pub fn spawn_backfill_actor<E, S, R>(
    context: E,
    automaton: QtnSimplexAutomaton<S>,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock + Supervisor,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let in_flight_sync_peers: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>> =
        Arc::new(Mutex::new(BTreeSet::new()));
    let pending_assemblies: Arc<Mutex<BTreeSet<(u64, u64)>>> =
        Arc::new(Mutex::new(BTreeSet::new()));
    context.spawn(move |inner_ctx| async move {
        let mut in_flight: futures::stream::FuturesUnordered<
            Pin<Box<dyn Future<Output = ()> + Send>>,
        > = futures::stream::FuturesUnordered::new();

        loop {
            let next_msg = {
                let mut recv_fut = std::pin::pin!(receiver.recv());
                loop {
                    if in_flight.is_empty() {
                        break recv_fut.await;
                    }
                    match futures::future::select(in_flight.next(), &mut recv_fut).await {
                        futures::future::Either::Left((_, _)) => continue,
                        futures::future::Either::Right((msg, _)) => break msg,
                    }
                }
            };
            let Ok((sender_pk, bytes)) = next_msg else {
                break;
            };
            if bytes.len() > MAX_BACKFILL_MSG_BYTES {
                continue;
            }
            let Ok(msg) = cbor2::from_slice::<QtnBackfillMessage>(bytes.as_ref()) else {
                continue;
            };
            match msg {
                QtnBackfillMessage::AnnounceBlock { block } => {
                    let should_preverify = {
                        let st = automaton.state.lock().unwrap();
                        let tip_h = st.canonical_chain.height;
                        let digest = block.digest();
                        let valid_proposer = MlDsa65PublicKey::from_bytes(*block.proposer_pk)
                            .ok()
                            .is_some_and(|pk| {
                                st.scheme.participants().iter().any(|p| p == &pk)
                                    && block.proposer_account == st.proposer_account_for(&pk)
                            });
                        let within_capacity = st.received_raw.contains_key(&digest)
                            || st.received_raw.len() < MAX_RECEIVED_RAW_BLOCKS;
                        valid_proposer
                            && within_capacity
                            && block.height > tip_h
                            && block.height <= tip_h.saturating_add(MAX_BACKWARD_WALK_BLOCKS)
                    };
                    if should_preverify {
                        automaton.preverify_ready_chain(&block).await;
                    }
                    let (req_blocks, req_fin) = {
                        let mut st = automaton.state.lock().unwrap();
                        let actions = st.ingest_received_block(block);
                        automaton.push_commits(actions.committed);
                        let req_fin = actions
                            .request_finalized_from
                            .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                        (actions.request_blocks, req_fin)
                    };
                    automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                }
                QtnBackfillMessage::RequestBlock { digest } => {
                    let target = Sha256Digest::from(*digest);
                    let in_memory = automaton.state.lock().unwrap().get_known_block(&target);
                    if let Some(block) = in_memory {
                        automaton.send_backfill(
                            Recipients::One(sender_pk),
                            &QtnBackfillMessage::AnnounceBlock { block },
                        );
                    } else if in_flight.len() < MAX_CONCURRENT_ARCHIVE_REPLIES {
                        let auto = automaton.clone();
                        in_flight.push(Box::pin(async move {
                            let block = query_archive(auto.archive.as_ref(), |tx| {
                                ArchiveRequest::Block(target, tx)
                            })
                            .await;
                            if let Some(block) = block {
                                auto.send_backfill(
                                    Recipients::One(sender_pk),
                                    &QtnBackfillMessage::AnnounceBlock { block },
                                );
                            }
                        }));
                    }
                }
                QtnBackfillMessage::RequestFinalized { from_height } => {
                    let in_memory = automaton.state.lock().unwrap().finalized_range(from_height);
                    if let Some(range) = in_memory {
                        automaton.send_backfill(
                            Recipients::One(sender_pk),
                            &QtnBackfillMessage::FinalizedBatch {
                                blocks: range.blocks,
                                certificate: ByteBuf::from(range.certificate),
                                auth: range.auth,
                            },
                        );
                    } else if in_flight.len() < MAX_CONCURRENT_ARCHIVE_REPLIES {
                        let peer_allowed = in_flight_sync_peers
                            .lock()
                            .unwrap()
                            .insert(sender_pk.clone());
                        if !peer_allowed {
                            continue;
                        }
                        let auto = automaton.clone();
                        let peers_set = Arc::clone(&in_flight_sync_peers);
                        in_flight.push(Box::pin(async move {
                            let range = query_archive(auto.archive.as_ref(), |tx| {
                                ArchiveRequest::Range(from_height, tx)
                            })
                            .await;
                            peers_set.lock().unwrap().remove(&sender_pk);
                            if let Some(range) = range {
                                auto.send_backfill(
                                    Recipients::One(sender_pk),
                                    &QtnBackfillMessage::FinalizedBatch {
                                        blocks: range.blocks,
                                        certificate: ByteBuf::from(range.certificate),
                                        auth: range.auth,
                                    },
                                );
                            }
                        }));
                    }
                }
                QtnBackfillMessage::FinalizedBatch {
                    blocks,
                    certificate,
                    auth,
                } => {
                    if automaton.use_storage_commitments
                        && automaton.archive.is_some()
                        && blocks.len() <= MAX_SYNC_BATCH_ACCEPT_BLOCKS
                    {
                        let filtered: Option<(Vec<QtnSimplexBlock>, bool)> = {
                            let st = automaton.state.lock().unwrap();
                            let tip_h = st.canonical_chain.height;
                            let cand: Vec<QtnSimplexBlock> =
                                blocks.iter().filter(|b| b.height > tip_h).cloned().collect();
                            if let Some(last) = cand.last() {
                                let mut parent = st.tip_digest;
                                let mut linked = true;
                                for b in &cand {
                                    if Sha256Digest::from(*b.parent_digest) != parent {
                                        linked = false;
                                        break;
                                    }
                                    parent = b.digest();
                                }
                                let n = st.scheme.participants().len();
                                match auth.as_ref() {
                                    Some(BatchFinalityAuth::LandmarkAnchored {
                                        landmark,
                                        end_header_inclusion_proof,
                                    }) => (linked
                                        && st
                                            .verify_landmark_batch_auth(
                                                landmark,
                                                last,
                                                end_header_inclusion_proof,
                                            )
                                            .is_ok())
                                    .then_some((cand, true)),
                                    Some(BatchFinalityAuth::DirectQuorumCert {
                                        certificate: c,
                                    }) => (linked
                                        && MlDsa65Certificate::decode_cfg(c.to_vec(), &n)
                                            .is_ok_and(|cert| {
                                                verify_finalization(&st.scheme, last, parent, &cert)
                                            }))
                                    .then_some((cand, false)),
                                    None => (linked
                                        && MlDsa65Certificate::decode_cfg(certificate.to_vec(), &n)
                                            .is_ok_and(|cert| {
                                                verify_finalization(&st.scheme, last, parent, &cert)
                                            }))
                                    .then_some((cand, false)),
                                }
                            } else {
                                None
                            }
                        };
                        if let Some((valid_blocks, witness_free)) = filtered {
                            let mut last_verified: Option<Sha256Digest> = None;
                            for b in &valid_blocks {
                                match automaton
                                    .preverify_block_with_storage_mode(b, witness_free)
                                    .await
                                {
                                    Ok(d) => last_verified = Some(d),
                                    Err(_) => {
                                        last_verified = None;
                                        break;
                                    }
                                }
                            }
                            if let Some(tip_d) = last_verified {
                                automaton.preverify_ready_children_of(tip_d).await;
                            }
                        }
                    }
                    let (req_blocks, req_fin) = {
                        let mut st = automaton.state.lock().unwrap();
                        match st.apply_finalized_batch_with_auth(
                            blocks,
                            &certificate,
                            auth.as_ref(),
                        ) {
                            Ok(actions) => {
                                automaton.push_commits(actions.committed);
                                automaton.push_landmarks(actions.landmarks_to_persist);
                                let req_fin = actions
                                    .request_finalized_from
                                    .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                                (actions.request_blocks, req_fin)
                            }
                            Err(_) => {
                                let req_fin = st.retry_sync_after_bad_batch().map(|h| {
                                    let targets: Vec<MlDsa65PublicKey> = st
                                        .pick_sync_peers(None)
                                        .into_iter()
                                        .filter(|p| p != &sender_pk)
                                        .collect();
                                    (h, targets)
                                });
                                (Vec::new(), req_fin)
                            }
                        }
                    };
                    automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                }
                QtnBackfillMessage::AnnounceCompactProposal { proposal } => {
                    // Non-blocking `CompactProposal` assembly (`RFC-004` §6.2):
                    // NEVER `.await` missing micro-batches inside the `CH_BACKFILL` receive loop!
                    let (check_res, participants, batch_store_arc) = {
                        let st = automaton.state.lock().unwrap();
                        let tip_h = st.canonical_chain.height;
                        let parts: Vec<MlDsa65PublicKey> =
                            st.scheme.participants().iter().cloned().collect();
                        let prop_idx = proposal.header.proposer_validator_idx as usize;
                        let valid_proposer = parts.get(prop_idx).is_some_and(|pk| {
                            pk == &sender_pk
                                && proposal.header.proposer_account == st.proposer_account_for(pk)
                        });
                        let ok_window = valid_proposer
                            && st.received_raw.len() < MAX_RECEIVED_RAW_BLOCKS
                            && proposal.header.height > tip_h
                            && proposal.header.height
                                <= tip_h.saturating_add(MAX_BACKWARD_WALK_BLOCKS);
                        (ok_window, parts, Arc::clone(&st.batch_store))
                    };
                    if !check_res {
                        continue;
                    }
                    let attempt = {
                        let bs = batch_store_arc.lock().unwrap();
                        proposal.try_assemble_block(&bs, &participants)
                    };
                    match attempt {
                        Ok(Ok(block)) => {
                            automaton.preverify_ready_chain(&block).await;
                            let (req_blocks, req_fin) = {
                                let mut st = automaton.state.lock().unwrap();
                                let actions = st.ingest_received_block(block);
                                automaton.push_commits(actions.committed);
                                let req_fin = actions
                                    .request_finalized_from
                                    .map(|h| (h, st.pick_sync_peers(Some(&sender_pk))));
                                (actions.request_blocks, req_fin)
                            };
                            automaton.run_network_actions(&sender_pk, req_blocks, req_fin);
                        }
                        Ok(Err(initial_missing)) => {
                            let round_key = (proposal.header.epoch, proposal.header.view);
                            let admitted = {
                                let mut pa = pending_assemblies.lock().unwrap();
                                if pa.len() >= MAX_PENDING_BATCH_ASSEMBLIES
                                    || pa.contains(&round_key)
                                {
                                    false
                                } else {
                                    pa.insert(round_key);
                                    true
                                }
                            };
                            if !admitted {
                                continue;
                            }
                            let auto = automaton.clone();
                            let pa_arc = Arc::clone(&pending_assemblies);
                            let timer_ctx = inner_ctx.child("batch_pull");
                            let proposer_peer = sender_pk.clone();
                            in_flight.push(Box::pin(async move {
                                let mut missing = initial_missing;
                                let mut assembled: Option<QtnSimplexBlock> = None;
                                // 3 concurrent fetch waves (`0 ms`, `+150 ms`, `+300 ms`), polling every 25 ms:
                                for wave in 0..3usize {
                                    if wave > 0 {
                                        let cur = {
                                            let bs = batch_store_arc.lock().unwrap();
                                            proposal.try_assemble_block(&bs, &participants)
                                        };
                                        match cur {
                                            Ok(Ok(blk)) => {
                                                assembled = Some(blk);
                                                break;
                                            }
                                            Ok(Err(m)) => missing = m,
                                            Err(_) => break,
                                        }
                                    }
                                    {
                                        let bs = batch_store_arc.lock().unwrap();
                                        if let Some(ref req_tx) = bs.requester {
                                            for &(orig_idx, bd) in &missing {
                                                let mut targets = vec![proposer_peer.clone()];
                                                if let Some(orig_pk) =
                                                    participants.get(orig_idx as usize)
                                                {
                                                    if orig_pk != &proposer_peer {
                                                        targets.push(orig_pk.clone());
                                                    }
                                                }
                                                let _ = req_tx.unbounded_send((
                                                    targets,
                                                    MicroBatchWireMessage::RequestMicroBatch {
                                                        origin_validator_idx: orig_idx,
                                                        batch_digest: ByteArray::new(bd),
                                                    },
                                                ));
                                            }
                                        }
                                    }
                                    let polls = (COMPACT_PROPOSAL_FETCH_RETRY_MS / 25).max(1);
                                    for _ in 0..polls {
                                        timer_ctx.sleep(Duration::from_millis(25)).await;
                                        let cur = {
                                            let bs = batch_store_arc.lock().unwrap();
                                            proposal.try_assemble_block(&bs, &participants)
                                        };
                                        if let Ok(Ok(blk)) = cur {
                                            assembled = Some(blk);
                                            break;
                                        }
                                    }
                                    if assembled.is_some() {
                                        break;
                                    }
                                }
                                pa_arc.lock().unwrap().remove(&round_key);
                                if let Some(block) = assembled {
                                    auto.preverify_ready_chain(&block).await;
                                    let (req_blocks, req_fin) = {
                                        let mut st = auto.state.lock().unwrap();
                                        let actions = st.ingest_received_block(block);
                                        auto.push_commits(actions.committed);
                                        let req_fin = actions
                                            .request_finalized_from
                                            .map(|h| (h, st.pick_sync_peers(Some(&proposer_peer))));
                                        (actions.request_blocks, req_fin)
                                    };
                                    auto.run_network_actions(&proposer_peer, req_blocks, req_fin);
                                }
                            }));
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    })
}

/// Admission rule for each transaction of a received [`MicroBatch`] (`RFC-004` §6.1).
///
/// A transaction whose nonce is already finalized is a primary/backup duplicate: no block can
/// include it again and proposers mask it out, so it must not discard the rest of the batch.
fn micro_batch_tx_admissible(auth: &ChainAuthSnapshot, tx: &SignedPasskeyTx) -> bool {
    auth.get_account(&tx.sender)
        .is_some_and(|acct| tx.nonce <= acct.tx_nonce)
        || auth.verify_mempool_tx_admission(tx).is_ok()
}

/// Spawns the `CH_MEMPOOL_BATCH = 9` deterministic Primary (`50 ms` batch broadcast) + Backup
/// (`250 ms` silent deduplication watch queue) micro-batch dissemination actor (`RFC-004` §6.1).
///
/// - Primary (`hash(tx.sender) % N == local_validator_idx`): flushes up to `64` txs (`<= 256 KiB`)
///   every `50 ms` into a [`MicroBatch`] broadcast once to all peers.
/// - Backup (`(primary + 1) % N == local_validator_idx` or direct RPC submission): watches for
///   `250 ms`; if `primary` broadcasts a [`MicroBatch`] containing `tx_id` within `250 ms`, drops
///   `tx` silently (**0 duplicate network broadcasts**); only broadcasts a failover [`MicroBatch`]
///   if `primary` stays silent past `250 ms`!
/// - Incoming [`MicroBatch`] signatures are verified **outside `Mutex<QtnConsensusState>`** using
///   Rayon + `Arc<ChainAuthSnapshot>`.
pub fn spawn_micro_batch_actor<E, S, R>(
    context: E,
    state: Arc<Mutex<QtnConsensusState>>,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock + Supervisor,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let (fetch_tx, mut fetch_rx) = futures::channel::mpsc::unbounded::<BatchFetchRequest>();
    let (batch_store, auth_handle, template, participants, my_idx_opt) = {
        let st = state.lock().unwrap();
        let bs = Arc::clone(&st.batch_store);
        {
            let mut g = bs.lock().unwrap();
            g.micro_batch_enabled = true;
            g.settled_beacon_round = st.canonical_chain.latest_strong_beacon_round;
            g.requester = Some(fetch_tx);
        }
        let parts: Vec<MlDsa65PublicKey> = st.scheme.participants().iter().cloned().collect();
        (
            bs,
            st.auth_snapshot_handle(),
            Arc::clone(&st.template),
            parts,
            st.local_validator_index(),
        )
    };
    context.spawn(move |ctx| async move {
        let n_vals = participants.len().max(1);
        let mut announced_round = None;
        let mut next_batch_seq: u64 = 1;
        let mut primary_queue: VecDeque<SignedPasskeyTx> = VecDeque::new();
        let mut backup_watch_queue: VecDeque<(Duration, [u8; 32], SignedPasskeyTx)> =
            VecDeque::new();
        let start_now = ctx.current();
        let flush_interval = Duration::from_millis(MICRO_BATCH_PRIMARY_WINDOW_MS);
        let mut next_flush = start_now + flush_interval;
        let mut requested_batches = VecDeque::new();

        let flush_chunks =
            |queue: &mut VecDeque<SignedPasskeyTx>,
             is_failover: bool,
             my_idx: u16,
             epoch: u64,
             seq: &mut u64,
             bs_arc: &Arc<Mutex<VerifiedBatchStore>>,
             sender: &mut S| {
                while !queue.is_empty() {
                    let mut chunk = Vec::with_capacity(MAX_MICRO_BATCH_TXS);
                    let mut chunk_bytes = 0usize;
                    while let Some(front) = queue.front() {
                        if chunk.len() >= MAX_MICRO_BATCH_TXS {
                            break;
                        }
                        let sz = cbor2::serialized_size(front)
                            .ok()
                            .and_then(|n| usize::try_from(n).ok())
                            .unwrap_or(4096);
                        if !chunk.is_empty() && chunk_bytes.saturating_add(sz) > MAX_MICRO_BATCH_BYTES
                        {
                            break;
                        }
                        chunk_bytes = chunk_bytes.saturating_add(sz);
                        chunk.push(queue.pop_front().unwrap());
                    }
                    if let Ok(batch) =
                        MicroBatch::from_txs_and_sysops(my_idx, epoch, *seq, &[], &chunk)
                    {
                        *seq = seq.saturating_add(1);
                        if let Ok(wire) = cbor2::to_canonical_vec(
                            &MicroBatchWireMessage::AnnounceMicroBatch { batch: batch.clone() },
                        ) {
                            // Larger individual transactions use the full-block path. Never
                            // reference a batch the receiving actor would discard.
                            if wire.len() > MAX_MICRO_BATCH_BYTES + 16 * 1024 {
                                continue;
                            }
                            let mut bs = bs_arc.lock().unwrap();
                            bs.insert_verified_batch(batch);
                            bs.broadcast_count = bs.broadcast_count.saturating_add(1);
                            if is_failover {
                                bs.backup_failover_broadcast_count =
                                    bs.backup_failover_broadcast_count.saturating_add(1);
                            }
                            drop(bs);
                            let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                        }
                    }
                }
            };

        loop {
            enum MbEvent<B> {
                Tick,
                Fetch(BatchFetchRequest),
                Net((MlDsa65PublicKey, B)),
                Closed,
            }
            let ev = {
                // Receiving a batch or a fetch request must not postpone the next flush.
                let mut tick_fut = std::pin::pin!(ctx.sleep_until(next_flush));
                let mut fetch_fut = std::pin::pin!(fetch_rx.next());
                let mut net_fut = std::pin::pin!(receiver.recv());
                match futures::future::select(
                    futures::future::select(tick_fut.as_mut(), fetch_fut.as_mut()),
                    net_fut.as_mut(),
                )
                .await
                {
                    futures::future::Either::Left((futures::future::Either::Left(_), _)) => {
                        MbEvent::Tick
                    }
                    futures::future::Either::Left((
                        futures::future::Either::Right((Some(req), _)),
                        _,
                    )) => MbEvent::Fetch(req),
                    futures::future::Either::Left((
                        futures::future::Either::Right((None, _)),
                        _,
                    )) => MbEvent::Closed,
                    futures::future::Either::Right((Ok(pair), _)) => MbEvent::Net(pair),
                    futures::future::Either::Right((Err(_), _)) => MbEvent::Closed,
                }
            };

            match ev {
                MbEvent::Closed => break,
                MbEvent::Fetch((targets, msg)) => {
                    if !targets.is_empty() {
                        if let MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } = &msg
                        {
                            if requested_batches.len()
                                >= MAX_PENDING_BATCH_ASSEMBLIES * MAX_COMPACT_PROPOSAL_BATCH_SLICES
                            {
                                requested_batches.pop_front();
                            }
                            requested_batches.push_back(**batch_digest);
                        }
                        if let Ok(wire) = cbor2::to_canonical_vec(&msg) {
                            let _ = sender.send(Recipients::Some(targets), IoBuf::from(wire), true);
                        }
                    }
                }
                MbEvent::Tick => {
                    next_flush = ctx.current() + flush_interval;
                    let Some(my_idx) = my_idx_opt else {
                        continue;
                    };
                    let now_elapsed = ctx
                        .current()
                        .duration_since(start_now)
                        .unwrap_or(Duration::ZERO);
                    let (epoch, newly_submitted, seed) = {
                        let mut st = state.lock().unwrap();
                        let round = st
                            .canonical_chain
                            .latest_strong_beacon_round
                            .saturating_add(1);
                        let seed = if announced_round != Some(round) {
                            let account = st.proposer_account_for(&participants[my_idx as usize]);
                            let ts = st.next_proposal_timestamp_ms(
                                st.canonical_chain.last_block_timestamp_ms,
                            );
                            let st = &mut *st;
                            QtnConsensusState::maybe_build_beacon_seed_sysop(
                                &st.randao_master_seed,
                                st.beacon_mpk.as_deref(),
                                &mut st.cached_local_beacon_seed,
                                &st.canonical_chain,
                                account,
                                st.canonical_chain.height.saturating_add(1),
                                ts,
                            )
                            .map(|op| (round, op))
                        } else {
                            None
                        };
                        (
                            st.tip_epoch,
                            st.drain_micro_batch_outbox(MAX_PROPOSAL_USER_TXS),
                            seed,
                        )
                    };
                    if let Some((round, op)) = seed {
                        if let Ok(batch) = MicroBatch::from_txs_and_sysops(
                            my_idx,
                            epoch,
                            next_batch_seq,
                            std::slice::from_ref(op.as_ref()),
                            &[],
                        ) {
                            next_batch_seq = next_batch_seq.saturating_add(1);
                            let msg = MicroBatchWireMessage::AnnounceMicroBatch {
                                batch: batch.clone(),
                            };
                            if let Ok(wire) = cbor2::to_canonical_vec(&msg) {
                                // Until the transport accepts a broadcast, the proposal must
                                // carry the seed inline. Retry on the next tick under backpressure.
                                if !sender
                                    .send(Recipients::All, IoBuf::from(wire), true)
                                    .is_empty()
                                {
                                    batch_store.lock().unwrap().insert_verified_batch(batch);
                                    announced_round = Some(round);
                                }
                            }
                        }
                    }
                    for tx in newly_submitted {
                        let (primary, _backup) =
                            primary_backup_validators_for_sender(&tx.sender, n_vals);
                        if primary == my_idx as usize {
                            primary_queue.push_back(tx);
                        } else if backup_watch_queue.len() < MAX_MEMPOOL_TXS {
                            backup_watch_queue.push_back((now_elapsed, tx.signing_digest(), tx));
                        }
                    }
                    if !primary_queue.is_empty() {
                        flush_chunks(
                            &mut primary_queue,
                            false,
                            my_idx,
                            epoch,
                            &mut next_batch_seq,
                            &batch_store,
                            &mut sender,
                        );
                    }
                    if !backup_watch_queue.is_empty() {
                        let mut expired_failover = VecDeque::new();
                        let mut retained = VecDeque::new();
                        let mut deduped = 0u64;
                        {
                            let bs = batch_store.lock().unwrap();
                            while let Some((enq_at, tx_id, tx)) = backup_watch_queue.pop_front() {
                                if bs.has_observed_tx(&tx_id) {
                                    deduped += 1;
                                    continue;
                                }
                                if now_elapsed.saturating_sub(enq_at)
                                    >= Duration::from_millis(MICRO_BATCH_BACKUP_DEDUP_WINDOW_MS)
                                {
                                    expired_failover.push_back((tx_id, tx));
                                } else {
                                    retained.push_back((enq_at, tx_id, tx));
                                }
                            }
                        }
                        backup_watch_queue = retained;
                        if deduped > 0 {
                            batch_store.lock().unwrap().backup_silent_dedup_count += deduped;
                        }
                        if !expired_failover.is_empty() {
                            // Confirm tx hasn't already been finalized on-chain before failover broadcast:
                            let still_pending: VecDeque<SignedPasskeyTx> = {
                                let st = state.lock().unwrap();
                                expired_failover
                                    .into_iter()
                                    .filter_map(|(id, tx)| {
                                        st.mempool_seen.contains(&id).then_some(tx)
                                    })
                                    .collect()
                            };
                            let mut to_flush = still_pending;
                            if !to_flush.is_empty() {
                                flush_chunks(
                                    &mut to_flush,
                                    true,
                                    my_idx,
                                    epoch,
                                    &mut next_batch_seq,
                                    &batch_store,
                                    &mut sender,
                                );
                            }
                        }
                    }
                }
                MbEvent::Net((peer_pk, raw)) => {
                    if raw.len() > MAX_MICRO_BATCH_BYTES + 16 * 1024 {
                        continue;
                    }
                    let Ok(msg) = cbor2::from_slice::<MicroBatchWireMessage>(raw.as_ref()) else {
                        continue;
                    };
                    match msg {
                        MicroBatchWireMessage::AnnounceMicroBatch { batch } => {
                            let orig = batch.origin_validator_idx as usize;
                            if orig >= participants.len() {
                                continue;
                            }
                            let digest = batch.batch_digest();
                            if !batch.admissible_origin(
                                &peer_pk,
                                &participants[orig],
                                &template,
                                requested_batches.contains(&digest),
                            ) {
                                continue;
                            }
                            requested_batches.retain(|d| *d != digest);
                            if batch_store.lock().unwrap().contains_batch(&digest) {
                                continue;
                            }
                            let Ok(txs) = batch.reconstruct_txs() else {
                                continue;
                            };
                            // Verify ALL Passkey + PoP + dACME signatures in parallel OUTSIDE `Mutex<QtnConsensusState>`!
                            let auth_snap = auth_handle.read().unwrap().clone();
                            let all_valid = {
                                use rayon::prelude::*;
                                txs.par_iter()
                                    .all(|tx| micro_batch_tx_admissible(&auth_snap, tx))
                            };
                            if !all_valid {
                                continue;
                            }
                            let ids: Vec<_> = batch
                                .tx_entries
                                .iter()
                                .map(CanonicalTxEntry::tx_id)
                                .collect();
                            let batch_tx_ids: BTreeSet<_> = ids.iter().copied().collect();
                            let before_watch = backup_watch_queue.len();
                            backup_watch_queue.retain(|(_, id, _)| !batch_tx_ids.contains(id));
                            let removed_watch = (before_watch - backup_watch_queue.len()) as u64;
                            {
                                let mut bs = batch_store.lock().unwrap();
                                bs.insert_indexed(batch, digest, &ids);
                                bs.backup_silent_dedup_count += removed_watch;
                            }
                            state
                                .lock()
                                .unwrap()
                                .ingest_verified_micro_batch_txs(txs, ids);
                        }
                        MicroBatchWireMessage::RequestMicroBatch { batch_digest, .. } => {
                            let found = batch_store
                                .lock()
                                .unwrap()
                                .get_batch(&batch_digest)
                                .cloned();
                            if let Some(batch) = found {
                                if let Ok(wire) = cbor2::to_canonical_vec(
                                    &MicroBatchWireMessage::AnnounceMicroBatch { batch },
                                ) {
                                    let _ = sender.send(
                                        Recipients::One(peer_pk),
                                        IoBuf::from(wire),
                                        true,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

/// Reads archived finalized blocks from `from_height` into a `FinalizedBatch` (`RFC-004` §4.3):
/// - Within the hot window (`>= hot_pruned_below_height`), uses per-block `MlDsa65Certificate` cuts.
/// - Within the cold witness-pruned window (`< hot_pruned_below_height`), authenticates up to
///   `MAX_SYNC_BATCH_BLOCKS` consecutive blocks directly against the covering permanent
///   [`L1LandmarkRecord`] + RFC 9162 header inclusion proof (`BatchFinalityAuth::LandmarkAnchored`).
async fn archived_range<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &QtnStorageEngine<E, S>,
    from_height: u64,
) -> Option<FinalizedRange> {
    if from_height >= store.hot_pruned_below_height() {
        let mut batch = BatchBuilder::default();
        let mut height = from_height;
        while let Ok(Some(rec)) = store.get_block_record(height).await {
            let Ok(block) = cbor2::from_slice::<QtnSimplexBlock>(&rec.simplex_block) else {
                break;
            };
            let own_certificate = (rec.certified_digest == rec.simplex_digest)
                .then_some(rec.simplex_finality_cert.as_ref());
            if !batch.push(block, rec.simplex_block.len(), own_certificate) {
                break;
            }
            height += 1;
        }
        if let Some(hot_range) = batch.finish() {
            return Some(hot_range);
        }
    }

    // Cold (>24h pruned) catch-up path anchored to the next permanent `L1LandmarkRecord`:
    let landmark = store.covering_landmark_for_height(from_height)?.clone();
    let mut blocks = Vec::new();
    let mut bytes: usize = 0;
    let mut height = from_height;
    while height <= landmark.tree_size && blocks.len() < MAX_SYNC_BATCH_BLOCKS {
        if from_height < store.hot_pruned_below_height()
            && height >= store.hot_pruned_below_height()
        {
            break;
        }
        let Ok(Some(rec)) = store.get_cold_block_record(height).await else {
            break;
        };
        let next_bytes = bytes.saturating_add(rec.simplex_block.len());
        if !blocks.is_empty() && next_bytes > MAX_SYNC_BATCH_BYTES {
            break;
        }
        if next_bytes > MAX_SYNC_BATCH_FIRST_CUT_BYTES {
            break;
        }
        let Ok(block) = cbor2::from_slice::<QtnSimplexBlock>(&rec.simplex_block) else {
            break;
        };
        bytes = next_bytes;
        blocks.push(block);
        height += 1;
    }
    let last = blocks.last()?;
    let end_proof = store
        .prove_header_inclusion_at_size(landmark.tree_size, last.height - 1)
        .ok()?;
    Some(FinalizedRange {
        blocks,
        certificate: Vec::new(),
        auth: Some(BatchFinalityAuth::LandmarkAnchored {
            landmark: Box::new(landmark),
            end_header_inclusion_proof: ByteBuf::from(end_proof),
        }),
    })
}

/// Reads one archived finalized block for `/rpc/block/{height}` (supports both hot certified and
/// cold >24h pruned blocks).
async fn archived_info<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &QtnStorageEngine<E, S>,
    height: u64,
    participants: usize,
) -> Option<FinalizedBlockInfo> {
    let rec = store.get_block_record(height).await.ok()??;
    let simplex_block = cbor2::from_slice::<QtnSimplexBlock>(&rec.simplex_block).ok()?;
    let certificate_signers = if rec.simplex_finality_cert.is_empty() {
        0
    } else {
        MlDsa65Certificate::decode_cfg(rec.simplex_finality_cert.to_vec(), &participants)
            .ok()?
            .signers
            .count()
    };
    Some(FinalizedBlockInfo {
        digest: Sha256Digest::from(*rec.simplex_digest),
        certified_digest: Sha256Digest::from(*rec.certified_digest),
        simplex_block,
        tx_count: rec.summary.tx_count,
        certificate_signers,
        encoded_certificate: rec.simplex_finality_cert.into_vec(),
    })
}

async fn persist_certified_landmark<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &mut QtnStorageEngine<E, S>,
    header: SimplexHeader,
    certified: &FinalizedSimplexEntry,
) -> Result<L1LandmarkRecord, String> {
    let latest = store.latest_landmark();
    let height = header.height;
    let ancestry_proof = if height == certified.height {
        None
    } else {
        Some(SimplexAncestryProof {
            certified_header: certified.simplex_block.effective_simplex_header(),
            inclusion_proof: store
                .prove_header_inclusion_at_size(certified.height - 1, height - 1)?
                .into(),
        })
    };
    let record = L1LandmarkRecord {
        landmark_id: latest.map_or(1, |r| r.landmark_id.saturating_add(1)),
        epoch: header.epoch,
        epoch_landmark_idx: latest
            .filter(|r| r.epoch == header.epoch)
            .map_or(0, |r| r.epoch_landmark_idx.saturating_add(1)),
        tree_size: height,
        post_header_log_root: store.header_log().historical_root(height)?.into(),
        prev_frontier_peaks: store.header_log().active_peaks_at_size(height - 1)?,
        header,
        auth: L1LandmarkAuthProof::QuorumCert {
            certified_epoch: certified.epoch,
            certified_view: certified.view,
            certified_parent_view: certified.simplex_block.parent_view,
            certified_digest: digest_bytes(&certified.digest).into(),
            ancestry_proof,
            signatures: extract_cert_signatures(&certified.certificate)
                .ok_or("L1_LANDMARK_CERTIFICATE_DECODE_FAILED")?,
        },
    };
    store.persist_l1_landmark(record.clone()).await?;
    Ok(record)
}

/// Spawns the durable four-pillar [`QtnStorageEngine`] task (`RFC-002 §4.1 & §5.2`):
/// services speculative `MerkleizedBatch` preparation/registration, executes the 5-step atomic
/// finality commit with zero re-hashing, and answers single-hop archive & verifiable proof queries.
///
/// Consensus pipeline operations (`SpeculativePrepare`, `SpeculativeRegister`, `Commit`) always
/// execute ahead of queued archive/RPC reads so read floods cannot stall BFT finality.
/// Optional multi-host MTC checkpoint + landmark auto-publisher hook attached to
/// [`spawn_qmdb_committer_with_mtc_publisher`] (`R2-MT-03`).
pub type MtcCommitCheckpointFn = Box<
    dyn FnMut(
            qtn_core::mtc_plants::MtcCaTrack,
            &qtn_core::mtc_plants::tiled_log::MtcTiledIssuanceLog,
            u64,
        ) -> Result<Option<qtn_core::mtc_plants::tiled_log::MtcCheckpoint>, String>
        + Send,
>;

pub fn spawn_qmdb_committer<E, S>(
    context: E,
    store: QtnStorageEngine<E, S>,
    state: Arc<Mutex<QtnConsensusState>>,
    rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    spawn_qmdb_committer_with_mtc_publisher(context, store, state, rx, None)
}

/// Spawns the durable four-pillar [`QtnStorageEngine`] task with an optional automatic MTC
/// checkpoint + landmark publisher (`R2-MT-03`).
pub fn spawn_qmdb_committer_with_mtc_publisher<E, S>(
    context: E,
    mut store: QtnStorageEngine<E, S>,
    state: Arc<Mutex<QtnConsensusState>>,
    mut rx: futures::channel::mpsc::UnboundedReceiver<ArchiveRequest>,
    mut mtc_publisher: Option<MtcCommitCheckpointFn>,
) -> Handle<()>
where
    E: StorageContext + Spawner + Supervisor,
    S: Strategy,
{
    context.spawn(move |_| async move {
        if store.commit_anchor().is_none() {
            let (template, genesis_digest) = {
                let st = state.lock().unwrap();
                (st.template.clone(), st.genesis_digest)
            };
            if let Ok(genesis_chain) = template.instantiate_chain(&template.genesis_snapshot) {
                if let Err(e) = store
                    .seed_genesis_if_empty(&genesis_chain, digest_bytes(&genesis_digest))
                    .await
                {
                    eprintln!("FATAL: QtnStorageEngine genesis seed failed: {e}");
                    if store.is_poisoned() {
                        return;
                    }
                }
            }
        }

        let participants = state.lock().unwrap().scheme.participants().len();
        let mut priority_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut read_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut pending_landmark_boundaries: Vec<(SimplexHeader, [u8; 32])> = Vec::new();
        let mut closed = false;

        let route = |req: ArchiveRequest,
                     priority: &mut VecDeque<ArchiveRequest>,
                     reads: &mut VecDeque<ArchiveRequest>| {
            match req {
                ArchiveRequest::SpeculativePrepare { .. }
                | ArchiveRequest::SpeculativeRegister { .. }
                | ArchiveRequest::SpeculativeDiscard(_)
                | ArchiveRequest::Commit(_, _)
                | ArchiveRequest::PublishMtcCheckpoint { .. }
                | ArchiveRequest::PersistLandmark(_)
                | ArchiveRequest::UpgradeLandmarkStark { .. }
                | ArchiveRequest::PruneHotAuthUpTo(_, _) => priority.push_back(req),
                other => {
                    if reads.len() >= MAX_QUEUED_ARCHIVE_READS {
                        let _ = reads.pop_front();
                    }
                    reads.push_back(other);
                }
            }
        };

        loop {
            loop {
                match rx.try_recv() {
                    Ok(r) => route(r, &mut priority_queue, &mut read_queue),
                    Err(futures::channel::mpsc::TryRecvError::Closed) => {
                        closed = true;
                        break;
                    }
                    Err(futures::channel::mpsc::TryRecvError::Empty) => break,
                }
            }
            if priority_queue.is_empty() && read_queue.is_empty() {
                if let Err(e) = store.flush_head().await {
                    eprintln!("FATAL: failed to flush storage head: {e}");
                    break;
                }
                if closed {
                    break;
                }
                match rx.next().await {
                    Some(r) => route(r, &mut priority_queue, &mut read_queue),
                    None => break,
                }
                continue;
            }
            if let Some(req) = priority_queue.pop_front() {
                match req {
                    ArchiveRequest::SpeculativePrepare {
                        parent_digest,
                        height,
                        delta,
                        reply,
                    } => {
                        let res = store
                            .prepare_speculative_block(parent_digest, height, &delta)
                            .await;
                        reply.send_lossy(res);
                    }
                    ArchiveRequest::SpeculativeRegister {
                        prep_token,
                        simplex_digest,
                        header_hash,
                    } => {
                        let _ = store.register_speculative_block(
                            prep_token,
                            simplex_digest,
                            header_hash,
                        );
                    }
                    ArchiveRequest::SpeculativeDiscard(prep_token) => {
                        let _ = store.discard_prepared_batch(prep_token);
                    }
                    ArchiveRequest::Commit(mut entry, delta) => {
                        let certified = !entry.encoded_certificate.is_empty();
                        match store.commit_entry(&mut entry, &delta).await {
                            Ok(summary) => {
                                state.lock().unwrap().set_last_storage_commit(summary);
                                if certified {
                                    if is_l1_landmark_boundary(
                                        delta.global_economics.genesis_unix_ms,
                                        entry.height,
                                        entry.ledger_block.timestamp_unix_ms,
                                        entry.ledger_block.emission_slots,
                                    ) {
                                        pending_landmark_boundaries.push((
                                            entry.simplex_block.effective_simplex_header(),
                                            digest_bytes(&entry.certified_digest),
                                        ));
                                    }
                                    // One certificate may finalize several boundaries. Assign their
                                    // ids and WOTS slots in height order, including the direct cut.
                                    if entry.certified_digest == entry.digest {
                                        for (header, cert_digest) in pending_landmark_boundaries.drain(..) {
                                            if cert_digest != digest_bytes(&entry.digest) {
                                                continue;
                                            }
                                            match persist_certified_landmark(&mut store, header, &entry).await {
                                                Ok(record) => state.lock().unwrap().notify_landmark_persisted(&record),
                                                Err(e) => eprintln!("[qtn-validator] L1 landmark persistence failed: {e}"),
                                            }
                                        }
                                    }
                                }
                                if !delta.appended_mtc_entries.is_empty() {
                                    if let Some(ref mut publish_fn) = mtc_publisher {
                                        let now_unix = (entry.ledger_block.timestamp_unix_ms / 1_000).max(1);
                                        for track in [
                                            qtn_core::mtc_plants::MtcCaTrack::TrackAPublicWebPki,
                                            qtn_core::mtc_plants::MtcCaTrack::TrackBSovereignAgent,
                                        ] {
                                            if !delta
                                                .appended_mtc_entries
                                                .iter()
                                                .any(|(t, _)| *t == track)
                                            {
                                                continue;
                                            }
                                            let cp_opt = {
                                                let log_ref = store.mtc_tiled_store().current_log(track);
                                                publish_fn(track, log_ref, now_unix)
                                            };
                                            match cp_opt {
                                                Ok(Some(cp)) => {
                                                    let result = match store
                                                        .publish_mtc_checkpoint_durable(track, cp)
                                                        .await
                                                    {
                                                        Ok(()) => store
                                                            .allocate_mtc_landmark_durable(
                                                                track,
                                                                now_unix,
                                                                track.default_max_lifetime_secs(),
                                                            )
                                                            .await
                                                            .map(|_| ())
                                                            .map_err(|e| format!("CHECKPOINT_COMMITTED_LANDMARK_PENDING: {e}")),
                                                        Err(e) => Err(e),
                                                    };
                                                    if let Err(e) = result {
                                                        eprintln!(
                                                            "[qtn-validator] MTC auto-checkpoint publish failed for {}: {e}",
                                                            track.slug()
                                                        );
                                                    }
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    eprintln!(
                                                        "[qtn-validator] MTC auto-checkpoint publish skipped for {}: {e}",
                                                        track.slug()
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "FATAL: QtnStorageEngine commit_block #{} failed: {e}",
                                    entry.height
                                );
                                if store.is_poisoned() {
                                    eprintln!(
                                        "FATAL: QtnStorageEngine poisoned; halting committer task"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    ArchiveRequest::PublishMtcCheckpoint {
                        track,
                        checkpoint,
                        allocate_landmark,
                        now_unix,
                        reply,
                    } => {
                        let res = async {
                            if !checkpoint.has_complete_note_meta() {
                                return Err("MISSING_CHECKPOINT_NOTE_KEY_ID_META".to_string());
                            }
                            let _ = checkpoint.to_c2sp_checkpoint_text()?;
                            store.publish_mtc_checkpoint_durable(track, checkpoint).await?;
                            if allocate_landmark {
                                store
                                    .allocate_mtc_landmark_durable(
                                        track,
                                        now_unix.max(1),
                                        track.default_max_lifetime_secs(),
                                    )
                                    .await.map_err(|e| format!("CHECKPOINT_COMMITTED_LANDMARK_PENDING: {e}"))
                            } else {
                                Ok(None)
                            }
                        }
                        .await;
                        reply.send_lossy(Some(res));
                    }
                    ArchiveRequest::PersistLandmark(lm) => {
                        if store.landmark_by_id(lm.landmark_id).is_none()
                            && store.max_landmark_covered_height() < lm.tree_size
                        {
                            if let Err(e) = store.persist_l1_landmark(*lm).await {
                                eprintln!("[qtn-validator] L1 landmark persistence failed: {e}");
                            }
                        }
                    }
                    ArchiveRequest::UpgradeLandmarkStark {
                        landmark_id,
                        statement,
                        stark_proof,
                        reply,
                    } => {
                        let (root, pks) = {
                            let st = state.lock().unwrap();
                            (st.wots_validator_set_root(), st.validator_pks_sorted())
                        };
                        let res = if let Some(pin) = root {
                            store.upgrade_l1_landmark_stark(
                                landmark_id, statement, stark_proof, &pks, &pin,
                            ).await
                        } else {
                            Err("L1_LANDMARK_MISSING_WOTS_VALIDATOR_SET_ROOT".into())
                        };
                        reply.send_lossy(Some(res));
                    }
                    ArchiveRequest::PruneHotAuthUpTo(cutoff, reply) => {
                        let res = store.prune_hot_auth_up_to(cutoff).await;
                        reply.send_lossy(Some(res));
                    }
                    _ => unreachable!(),
                }
            } else if let Some(req) = read_queue.pop_front() {
                match req {
                    ArchiveRequest::Block(digest, reply) => {
                        let block = store
                            .get_block_record_by_simplex_digest(&digest_bytes(&digest))
                            .await
                            .ok()
                            .flatten()
                            .and_then(|rec| cbor2::from_slice(&rec.simplex_block).ok());
                        reply.send_lossy(block);
                    }
                    ArchiveRequest::Range(from_height, reply) => {
                        reply.send_lossy(archived_range(&store, from_height).await);
                    }
                    ArchiveRequest::Info(height, reply) => {
                        reply.send_lossy(archived_info(&store, height, participants).await);
                    }
                    ArchiveRequest::OrderStatus(id, reply) => {
                        let status = async {
                            for (kind, key) in [
                                ("receipt", qtn_core::state_delta::receipt_state_key(id)),
                                ("pending", qtn_core::state_delta::syscall_state_key(id)),
                            ] {
                                let proof = store.prove_state_key_anchored(&key).await.ok()?;
                                if matches!(
                                    proof.proof,
                                    crate::storage_engine::QtnVerifiableStateProof::Inclusion { .. }
                                ) {
                                    return Some(Some((kind, proof)));
                                }
                            }
                            Some(None)
                        }
                        .await;
                        reply.send_lossy(status);
                    }
                    ArchiveRequest::ThresholdProofs(slot, id, history, reply) => {
                        reply.send_lossy(store.threshold_proofs(slot, id, history).await.ok());
                    }
                    ArchiveRequest::ReadBeacon(key, reply) => {
                        use qtn_core::state_delta::{decode_state_db_entry, DecodedStateEntry};
                        let value = match store.get_raw_state(&key).await {
                            Ok(Some(raw)) => match decode_state_db_entry(&key, &raw) {
                                Ok(DecodedStateEntry::BeaconEntry(entry)) => Some(Some(entry)),
                                _ => None,
                            },
                            Ok(None) => Some(None),
                            Err(_) => None,
                        };
                        reply.send_lossy(value);
                    }
                    ArchiveRequest::ProveState(state_key, reply) => {
                        reply.send_lossy(store.prove_state_key_anchored(&state_key).await.ok());
                    }
                    ArchiveRequest::ProveBlockMmb(leaf_idx, reply) => {
                        reply.send_lossy(store.prove_block_inclusion_anchored(leaf_idx).await.ok());
                    }
                    ArchiveRequest::BuildAncestryProof {
                        target_height,
                        certified_digest,
                        reply,
                    } => {
                        let out = async {
                            let cert_rec = store
                                .get_block_record_by_simplex_digest(&certified_digest)
                                .await
                                .ok()??;
                            let cert_blk: QtnSimplexBlock =
                                cbor2::from_slice(&cert_rec.simplex_block).ok()?;
                            let certified_header = cert_blk.effective_simplex_header();
                            if target_height == 0 || target_height >= certified_header.height {
                                return None;
                            }
                            let proof_bytes = store
                                .prove_header_inclusion_at_size(
                                    certified_header.height - 1,
                                    target_height - 1,
                                )
                                .ok()?;
                            Some(SimplexAncestryProof {
                                certified_header,
                                inclusion_proof: ByteBuf::from(proof_bytes),
                            })
                        }
                        .await;
                        reply.send_lossy(out);
                    }
                    ArchiveRequest::ProveMtcLog(track, leaf_idx, reply) => {
                        reply.send_lossy(
                            store
                                .prove_mtc_inclusion_anchored(track, leaf_idx)
                                .await
                                .ok(),
                        );
                    }
                    ArchiveRequest::ServeMtcTlog {
                        track,
                        log_number,
                        subpath,
                        now_unix,
                        reply,
                    } => {
                        reply.send_lossy(Some(store.serve_mtc_http_resource(
                            track,
                            log_number,
                            &subpath,
                            now_unix,
                        )));
                    }
                    ArchiveRequest::GetLandmarks(reply) => {
                        reply.send_lossy(Some(store.landmarks_list()));
                    }
                    ArchiveRequest::ResolveLandmarkAuth {
                        target_height,
                        known_landmark_id,
                        reply,
                    } => {
                        let out = (|| {
                            if target_height == 0 {
                                return None;
                            }
                            let lm = match known_landmark_id {
                                Some(id) => store
                                    .landmark_by_id(id)
                                    .filter(|r| target_height <= r.tree_size)?
                                    .clone(),
                                None => store.covering_landmark_for_height(target_height)?.clone(),
                            };
                            let post_proof = store
                                .prove_header_inclusion_at_size(lm.tree_size, target_height - 1)
                                .ok()?;
                            let qc_anc = match &lm.auth {
                                L1LandmarkAuthProof::QuorumCert { ancestry_proof, .. } => {
                                    let cert_hdr = match ancestry_proof {
                                        Some(anc) => anc.certified_header.clone(),
                                        None => lm.header.clone(),
                                    };
                                    if target_height < cert_hdr.height {
                                        let p = store
                                            .prove_header_inclusion_at_size(
                                                cert_hdr.height - 1,
                                                target_height - 1,
                                            )
                                            .ok()?;
                                        Some(SimplexAncestryProof {
                                            certified_header: cert_hdr,
                                            inclusion_proof: ByteBuf::from(p),
                                        })
                                    } else {
                                        None
                                    }
                                }
                                L1LandmarkAuthProof::Stark { .. } => None,
                            };
                            Some((lm, post_proof, qc_anc))
                        })();
                        reply.send_lossy(out);
                    }
                    ArchiveRequest::ServeL1HeaderTlog {
                        subpath,
                        want_cbor,
                        reply,
                    } => {
                        reply.send_lossy(Some(store.serve_l1_header_tlog(&subpath, want_cbor)));
                    }
                    ArchiveRequest::LatestSelfCertifiedCut {
                        min_after_height,
                        epoch,
                        reply,
                    } => {
                        let out = async {
                            let top = store.committed_height();
                            let floor = store
                                .hot_pruned_below_height()
                                .max(min_after_height.saturating_add(1))
                                .max(top.saturating_sub(64));
                            if top < floor {
                                return None;
                            }
                            for h in (floor..=top).rev() {
                                if let Some(info) = archived_info(&store, h, participants).await {
                                    if info.simplex_block.epoch == epoch
                                        && info.digest == info.certified_digest
                                        && !info.encoded_certificate.is_empty()
                                    {
                                        return Some(info);
                                    }
                                }
                            }
                            None
                        }
                        .await;
                        reply.send_lossy(out);
                    }
                    _ => unreachable!(),
                }
            }
        }
    })
}

/// Per-validator WOTS-C two-layer Landmark STARK aggregator configuration (`RFC-004` §4.1).
#[derive(Clone)]
pub struct LandmarkWotsNodeConfig {
    pub local_validator_id: u32,
    pub local_seed: Arc<Zeroizing<[u8; 32]>>,
    pub local_tree: Arc<qtn_zk::ValidatorWotsEpochTree>,
    pub validator_wots_epoch_roots: Arc<Vec<[u8; 32]>>,
    /// Raw Poseidon2 Merkle root committed in-circuit by `FinalityAggregateAir`.
    pub wots_validator_merkle_root: [u8; 32],
    /// Light-client 32-byte WOTS trust anchor binding `(wots_validator_merkle_root, validator_count)`.
    pub wots_validator_set_root: [u8; 32],
    pub val_tree_depth: u32,
    pub quorum_threshold: u32,
}

impl LandmarkWotsNodeConfig {
    /// Builds this validator's `2,048`-slot (`WOTS_SLOT_TREE_DEPTH = 11`) epoch tree (`< 15 ms`,
    /// `< 128 KiB` RAM) and binds the committee's 32-byte `validator_wots_epoch_roots` table.
    pub fn build_for_epoch(
        local_validator_id: u32,
        epoch: u64,
        local_seed: [u8; 32],
        validator_wots_epoch_roots: Vec<[u8; 32]>,
        quorum_threshold: u32,
    ) -> Result<Self, String> {
        let local_seed = Zeroizing::new(local_seed);
        if quorum_threshold as usize
            != qtn_core::committee::bft_quorum(validator_wots_epoch_roots.len())
        {
            return Err("LANDMARK_WOTS_INVALID_QUORUM".into());
        }
        let local_tree = qtn_zk::ValidatorWotsEpochTree::build_from_seed(
            &local_seed,
            local_validator_id,
            epoch,
            qtn_zk::WOTS_SLOT_TREE_DEPTH,
        )?;
        if (local_validator_id as usize) >= validator_wots_epoch_roots.len()
            || validator_wots_epoch_roots[local_validator_id as usize] != local_tree.wots_epoch_root
        {
            return Err("LANDMARK_WOTS_LOCAL_ROOT_MISMATCH_WITH_ROSTER".into());
        }
        let (wots_validator_merkle_root, val_tree_depth, _) =
            qtn_zk::build_validator_merkle_tree(&validator_wots_epoch_roots)?;
        let wots_validator_set_root = qtn_zk::compute_wots_validator_set_anchor(
            &wots_validator_merkle_root,
            validator_wots_epoch_roots.len() as u32,
        );
        Ok(Self {
            local_validator_id,
            local_seed: Arc::new(local_seed),
            local_tree: Arc::new(local_tree),
            validator_wots_epoch_roots: Arc::new(validator_wots_epoch_roots),
            wots_validator_merkle_root,
            wots_validator_set_root,
            val_tree_depth,
            quorum_threshold,
        })
    }
}

const EARLY_LANDMARKS: usize = 32;

/// Before the first local landmark there is no trusted height to filter on.
/// A burst of early IDs must never permanently close the buffer to new IDs.
fn early_share_bucket<T: Default>(buffer: &mut BTreeMap<u64, T>, id: u64) -> &mut T {
    if buffer.len() >= EARLY_LANDMARKS && !buffer.contains_key(&id) {
        buffer.pop_first();
    }
    buffer.entry(id).or_default()
}

/// Spawns the `CH_LANDMARK_WOTS = 10` piggybacked WOTS-C share broadcaster + asynchronous
/// 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK aggregator (`RFC-004` §4.1).
pub fn spawn_landmark_wots_actor<E, S, R>(
    context: E,
    cfg: LandmarkWotsNodeConfig,
    state: Arc<Mutex<QtnConsensusState>>,
    archive: ArchiveSender,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner + Clock,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let mut lm_rx = {
        let mut st = state.lock().unwrap();
        st.set_wots_validator_set_root(cfg.wots_validator_set_root);
        st.subscribe_landmarks()
    };
    context.shared(true).spawn(move |ctx| async move {
        let mut fallback_timers = futures::stream::FuturesUnordered::new();
        let mut eligible = BTreeSet::new();
        let mut local_landmarks: BTreeMap<u64, (L1LandmarkRecord, [u8; 32], u64)> = BTreeMap::new();
        let mut collected_shares: BTreeMap<u64, BTreeMap<u32, qtn_zk::LandmarkWotsShare>> =
            BTreeMap::new();
        let mut buffered_unverified: BTreeMap<u64, BTreeMap<u32, qtn_zk::LandmarkWotsShare>> =
            BTreeMap::new();
        let mut proven_landmarks: BTreeSet<u64> = BTreeSet::new();
        let mut latest_local_id = 0u64;

        let try_prove_and_broadcast =
            |lm_id: u64,
             lm_rec: &L1LandmarkRecord,
             ckpt_digest: [u8; 32],
             salt: u64,
             shares_map: &BTreeMap<u32, qtn_zk::LandmarkWotsShare>,
             eligible: &BTreeSet<u64>,
             proven_set: &mut BTreeSet<u64>,
             cfg: &LandmarkWotsNodeConfig,
             archive: &ArchiveSender,
             sender: &mut S| {
                if !eligible.contains(&lm_id)
                    || proven_set.contains(&lm_id)
                    || (shares_map.len() as u32) < cfg.quorum_threshold
                {
                    return;
                }
                let selected: Vec<qtn_zk::LandmarkWotsShare> = shares_map
                    .values()
                    .take(cfg.quorum_threshold as usize)
                    .cloned()
                    .collect();
                let stmt = qtn_zk::FinalityCheckpointStatement {
                    checkpoint_slot: qtn_zk::landmark_checkpoint_slot(
                        lm_rec.epoch,
                        lm_rec.epoch_landmark_idx,
                    ),
                    quorum_threshold: cfg.quorum_threshold,
                    tree_depth: cfg.val_tree_depth,
                    checkpoint_digest: ByteArray::new(ckpt_digest),
                    validator_set_root: ByteArray::new(cfg.wots_validator_merkle_root),
                    slot_tree_depth: qtn_zk::WOTS_SLOT_TREE_DEPTH,
                    epoch_landmark_idx: lm_rec.epoch_landmark_idx,
                    validator_count: cfg.validator_wots_epoch_roots.len() as u32,
                };
                if let Ok(proof_bytes) = qtn_zk::prove_landmark_finality_aggregate(
                    &stmt,
                    &cfg.validator_wots_epoch_roots,
                    &selected,
                    salt,
                ) {
                    proven_set.insert(lm_id);
                    let (tx, _rx) = oneshot::channel();
                    let _ = archive.unbounded_send(ArchiveRequest::UpgradeLandmarkStark {
                        landmark_id: lm_id,
                        statement: stmt.clone(),
                        stark_proof: proof_bytes.clone(),
                        reply: tx,
                    });
                    if let Ok(wire) = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::StarkReady {
                        landmark_id: lm_id,
                        statement: stmt,
                        stark_proof: ByteBuf::from(proof_bytes),
                    }) {
                        let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                    }
                }
            };

        loop {
            let event = {
                let mut next_lm = std::pin::pin!(lm_rx.next());
                let mut recv_p2p = std::pin::pin!(receiver.recv());
                let mut inbound =
                    std::pin::pin!(futures::future::select(next_lm.as_mut(), recv_p2p.as_mut()));
                let inbound = if fallback_timers.is_empty() {
                    inbound.await
                } else {
                    match futures::future::select(fallback_timers.next(), inbound.as_mut()).await {
                        futures::future::Either::Left((Some(id), _)) => {
                            eligible.insert(id);
                            if let (Some((lm, digest, salt)), Some(shares)) =
                                (local_landmarks.get(&id), collected_shares.get(&id))
                            {
                                try_prove_and_broadcast(
                                    id,
                                    lm,
                                    *digest,
                                    *salt,
                                    shares,
                                    &eligible,
                                    &mut proven_landmarks,
                                    &cfg,
                                    &archive,
                                    &mut sender,
                                );
                            }
                            continue;
                        }
                        futures::future::Either::Left((None, _)) => continue,
                        futures::future::Either::Right((msg, _)) => msg,
                    }
                };
                match inbound {
                    futures::future::Either::Left((lm_opt, _)) => {
                        let Some(lm) = lm_opt else {
                            break;
                        };
                        Ok(lm)
                    }
                    futures::future::Either::Right((p2p_res, _)) => match p2p_res {
                        Ok((_peer, raw)) => Err(raw),
                        Err(_) => break,
                    },
                }
            };

            match event {
                Ok(lm) => {
                    // Only local finalized landmarks advance the window.
                    latest_local_id = latest_local_id.max(lm.landmark_id);
                    let floor = latest_local_id.saturating_sub(511);
                    proven_landmarks.retain(|id| *id >= floor);
                    eligible.retain(|id| *id >= floor);
                    buffered_unverified.retain(|id, _| {
                        *id >= latest_local_id.saturating_sub(EARLY_LANDMARKS as u64)
                            && *id <= latest_local_id.saturating_add(EARLY_LANDMARKS as u64)
                    });
                    if lm.landmark_id < floor {
                        continue;
                    }
                    if matches!(lm.auth, L1LandmarkAuthProof::Stark { .. }) {
                        proven_landmarks.insert(lm.landmark_id);
                        continue;
                    }
                    if lm.epoch != cfg.local_tree.epoch
                        || lm.epoch_landmark_idx >= qtn_zk::WOTS_SLOTS_PER_EPOCH as u32
                    {
                        continue;
                    }
                    let ckpt_digest = qtn_zk::compute_landmark_checkpoint_digest(
                        &lm.header.chain_id,
                        lm.epoch,
                        lm.landmark_id,
                        lm.epoch_landmark_idx,
                        lm.tree_size,
                        &lm.header.simplex_digest(),
                        &lm.post_header_log_root,
                        &lm.header.state_root,
                        &lm.header.ct_mmb_root,
                        &lm.header.latest_strong_beacon,
                        &cfg.wots_validator_merkle_root,
                    );
                    let (salt, _) = qtn_zk::find_target_sum_salt(
                        &ckpt_digest,
                        &cfg.wots_validator_merkle_root,
                    );
                    let lm_id = lm.landmark_id;
                    let count = cfg.validator_wots_epoch_roots.len() as u64;
                    let primary = lm_id % count;
                    if primary == u64::from(cfg.local_validator_id) {
                        eligible.insert(lm_id);
                    } else if (primary + 1) % count == u64::from(cfg.local_validator_id) {
                        let timer = ctx.sleep(Duration::from_secs(5));
                        fallback_timers.push(async move {
                            timer.await;
                            lm_id
                        });
                    }
                    if let Ok(my_share) = cfg.local_tree.sign_landmark_share(
                        &cfg.local_seed,
                        lm_id,
                        lm.epoch_landmark_idx,
                        lm.tree_size,
                        &ckpt_digest,
                        &cfg.wots_validator_merkle_root,
                        salt,
                    ) {
                        if let Ok(wire) = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::Share {
                            share: my_share.clone(),
                        }) {
                            let _ = sender.send(Recipients::All, IoBuf::from(wire), true);
                        }
                        collected_shares
                            .entry(lm_id)
                            .or_default()
                            .insert(cfg.local_validator_id, my_share);
                    }
                    if let Some(early) = buffered_unverified.remove(&lm_id) {
                        for (vid, sh) in early {
                            if (vid as usize) < cfg.validator_wots_epoch_roots.len()
                                && sh.target_sum_salt == salt
                                && sh.epoch_landmark_idx == lm.epoch_landmark_idx
                                && qtn_zk::verify_landmark_wots_share(
                                    &sh,
                                    qtn_zk::WOTS_SLOT_TREE_DEPTH,
                                    &ckpt_digest,
                                    &cfg.wots_validator_merkle_root,
                                    &cfg.validator_wots_epoch_roots[vid as usize],
                                )
                                .is_ok()
                            {
                                collected_shares.entry(lm_id).or_default().insert(vid, sh);
                            }
                        }
                    }
                    local_landmarks.insert(lm_id, (lm.clone(), ckpt_digest, salt));
                    if local_landmarks.len() > 32 {
                        if let Some(&oldest) = local_landmarks.keys().next() {
                            local_landmarks.remove(&oldest);
                            collected_shares.remove(&oldest);
                        }
                    }
                    if let Some(map) = collected_shares.get(&lm_id) {
                        try_prove_and_broadcast(
                            lm_id,
                            &lm,
                            ckpt_digest,
                            salt,
                            map,
                            &eligible,
                            &mut proven_landmarks,
                            &cfg,
                            &archive,
                            &mut sender,
                        );
                    }
                }
                Err(raw) => {
                    if raw.len() > MAX_BACKFILL_MSG_BYTES {
                        continue;
                    }
                    let Ok(msg) = cbor2::from_slice::<LandmarkWotsWireMessage>(raw.as_ref()) else {
                        continue;
                    };
                    match msg {
                        LandmarkWotsWireMessage::Share { share } => {
                            let vid = share.validator_id;
                            if (vid as usize) >= cfg.validator_wots_epoch_roots.len() {
                                continue;
                            }
                            let lm_id = share.landmark_id;
                            if lm_id < latest_local_id.saturating_sub(511)
                                || proven_landmarks.contains(&lm_id)
                            {
                                continue;
                            }
                            if let Some((lm, ckpt_digest, salt)) = local_landmarks.get(&lm_id) {
                                if share.target_sum_salt == *salt
                                    && share.epoch_landmark_idx == lm.epoch_landmark_idx
                                    && !collected_shares
                                        .get(&lm_id)
                                        .is_some_and(|m| m.contains_key(&vid))
                                    && qtn_zk::verify_landmark_wots_share(
                                        &share,
                                        qtn_zk::WOTS_SLOT_TREE_DEPTH,
                                        ckpt_digest,
                                        &cfg.wots_validator_merkle_root,
                                        &cfg.validator_wots_epoch_roots[vid as usize],
                                    )
                                    .is_ok()
                                {
                                    let entry_map = collected_shares.entry(lm_id).or_default();
                                    entry_map.insert(vid, share);
                                    try_prove_and_broadcast(
                                        lm_id,
                                        lm,
                                        *ckpt_digest,
                                        *salt,
                                        entry_map,
                                        &eligible,
                                        &mut proven_landmarks,
                                        &cfg,
                                        &archive,
                                        &mut sender,
                                    );
                                }
                            } else if lm_id
                                >= latest_local_id.saturating_sub(EARLY_LANDMARKS as u64)
                                && (latest_local_id == 0
                                    || lm_id
                                        <= latest_local_id.saturating_add(EARLY_LANDMARKS as u64))
                            {
                                let m = early_share_bucket(&mut buffered_unverified, lm_id);
                                if m.len() < cfg.validator_wots_epoch_roots.len() {
                                    m.entry(vid).or_insert(share);
                                }
                            }
                        }
                        LandmarkWotsWireMessage::StarkReady {
                            landmark_id,
                            statement,
                            stark_proof,
                        } => {
                            if landmark_id < latest_local_id.saturating_sub(511)
                                || proven_landmarks.contains(&landmark_id)
                                || *statement.validator_set_root != cfg.wots_validator_merkle_root
                                || statement.validator_count as usize
                                    != cfg.validator_wots_epoch_roots.len()
                            {
                                continue;
                            }
                            // Pre-verify the 58-query STARK proof OFF `spawn_qmdb_committer`'s
                            // critical `priority_queue` so invalid/replayed `StarkReady` broadcasts
                            // never stall speculative block merkleization or commits.
                            let candidate_lm = match local_landmarks.get(&landmark_id) {
                                Some((lm, _, _)) => Some(lm.clone()),
                                None => query_archive(Some(&archive), |reply| {
                                    ArchiveRequest::ResolveLandmarkAuth {
                                        target_height: 1,
                                        known_landmark_id: Some(landmark_id),
                                        reply,
                                    }
                                })
                                .await
                                .map(|(lm, _, _)| lm),
                            };
                            let Some(mut candidate) = candidate_lm else {
                                continue;
                            };
                            if matches!(candidate.auth, L1LandmarkAuthProof::Stark { .. }) {
                                proven_landmarks.insert(landmark_id);
                                continue;
                            }
                            candidate.auth = L1LandmarkAuthProof::Stark {
                                statement: statement.clone(),
                                stark_proof: stark_proof.clone(),
                            };
                            if qtn_core::light_client::verify_l1_landmark_record(
                                &candidate,
                                None,
                                Some(&cfg.wots_validator_set_root),
                            )
                            .is_err()
                            {
                                continue;
                            }
                            let upgraded = query_archive(Some(&archive), |reply| {
                                ArchiveRequest::UpgradeLandmarkStark {
                                    landmark_id,
                                    statement,
                                    stark_proof: stark_proof.into_vec(),
                                    reply,
                                }
                            })
                            .await;
                            if matches!(upgraded, Some(Ok(_))) {
                                proven_landmarks.insert(landmark_id);
                            }
                        }
                    }
                }
            }
        }
    })
}

/// Tuning parameters for a QTN Commonware `simplex` L1 validator engine.
#[derive(Clone, Debug)]
pub struct SimplexTimingConfig {
    pub epoch: u64,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub fetch_timeout: Duration,
    pub skip_timeout: Duration,
    pub view_retention: u64,
}

impl Default for SimplexTimingConfig {
    /// Production defaults matching QTN's `2.0 s` slot budget (`RFC-001` §4.1).
    fn default() -> Self {
        Self {
            epoch: 0,
            leader_timeout: Duration::from_millis(600),
            certification_timeout: Duration::from_millis(1_400),
            timeout_retry: Duration::from_secs(4),
            fetch_timeout: Duration::from_millis(500),
            skip_timeout: Duration::from_secs(6),
            view_retention: 64,
        }
    }
}

/// Starts a Commonware `simplex::Engine` parameterized over an explicit [`Strategy`] (`Rayon` in
/// `qtn-validator`, `Sequential` in deterministic simulations, `RFC-002 §7.2`).
#[allow(clippy::too_many_arguments)]
pub fn start_simplex_engine_with_strategy<E, ST, B, SV, RV, SC, RC, SR, RR, SB>(
    context: E,
    partition: String,
    scheme: MlDsa65SimplexScheme,
    strategy: ST,
    page_cache: CacheRef,
    blocker: B,
    automaton: QtnSimplexAutomaton<SB>,
    genesis_digest: Sha256Digest,
    timing: &SimplexTimingConfig,
    votes: (SV, RV),
    certs: (SC, RC),
    resolver: (SR, RR),
) -> Handle<()>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    ST: Strategy,
    B: Blocker<PublicKey = MlDsa65PublicKey>,
    SV: P2pSender<PublicKey = MlDsa65PublicKey>,
    RV: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SC: P2pSender<PublicKey = MlDsa65PublicKey>,
    RC: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SR: P2pSender<PublicKey = MlDsa65PublicKey>,
    RR: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SB: P2pSender<PublicKey = MlDsa65PublicKey>,
{
    let automaton = automaton.with_prebuild_worker(context.child("prebuild"));
    let cfg = simplex::Config {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker,
        automaton: automaton.clone(),
        relay: automaton.clone(),
        reporter: automaton,
        track_historical_votes: true,
        strategy,
        partition,
        mailbox_size: NZUsize!(1024),
        epoch: Epoch::new(timing.epoch),
        floor: simplex::Floor::Genesis(genesis_digest),
        replay_buffer: NZUsize!(256 * 1024),
        write_buffer: NZUsize!(256 * 1024),
        page_cache,
        leader_timeout: timing.leader_timeout,
        certification_timeout: timing.certification_timeout,
        timeout_retry: timing.timeout_retry,
        view_retention: ViewDelta::new(timing.view_retention),
        skip: SkipPolicy::Enabled {
            timeout: timing.skip_timeout,
            budget: SkipBudget::Participants,
        },
        fetch_timeout: NonZeroDuration::new(timing.fetch_timeout)
            .expect("fetch_timeout must be non-zero"),
        fetch_retry_delay: Duration::from_millis(100),
        forward: ForwardPolicy::SilentLeader,
    };
    let engine = simplex::Engine::new(context, cfg);
    engine.start(votes, certs, resolver)
}

/// Starts a complete Commonware `simplex::Engine` using `Sequential` strategy (simulation default).
#[allow(clippy::too_many_arguments)]
pub fn start_simplex_engine<E, B, SV, RV, SC, RC, SR, RR, SB>(
    context: E,
    partition: String,
    scheme: MlDsa65SimplexScheme,
    blocker: B,
    automaton: QtnSimplexAutomaton<SB>,
    genesis_digest: Sha256Digest,
    timing: &SimplexTimingConfig,
    votes: (SV, RV),
    certs: (SC, RC),
    resolver: (SR, RR),
) -> Handle<()>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<PublicKey = MlDsa65PublicKey>,
    SV: P2pSender<PublicKey = MlDsa65PublicKey>,
    RV: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SC: P2pSender<PublicKey = MlDsa65PublicKey>,
    RC: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SR: P2pSender<PublicKey = MlDsa65PublicKey>,
    RR: P2pReceiver<PublicKey = MlDsa65PublicKey>,
    SB: P2pSender<PublicKey = MlDsa65PublicKey>,
{
    let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(256));
    start_simplex_engine_with_strategy(
        context,
        partition,
        scheme,
        Sequential,
        page_cache,
        blocker,
        automaton,
        genesis_digest,
        timing,
        votes,
        certs,
        resolver,
    )
}

fn matches_finalized_ledger(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
) -> bool {
    let first = &entry.simplex_block;
    let l = &entry.ledger_block;
    let Ok(rec_txs) = first.reconstruct_txs() else {
        return false;
    };
    let Ok(rec_sysops) = first.reconstruct_system_ops() else {
        return false;
    };
    if first.header.is_some() {
        if first.verify_envelope(verifier, &l.chain_id, false).is_err()
            || !first.matches_ledger_roots(l)
        {
            return false;
        }
    } else if !first.canonical_txs.is_empty()
        || !first.canonical_sys_ops.is_empty()
        || first.detached_witnesses.is_some()
    {
        return false;
    }
    if entry.digest != first.digest()
        || (entry.epoch, entry.view, entry.height) != (first.epoch, first.view, first.height)
        || first.view <= first.parent_view
        || l.height != first.height
        || l.timestamp_unix_ms != first.timestamp_unix_ms
        || l.block_entropy != *first.block_entropy
        || l.pos_seal.proposer_account != first.proposer_account
        || l.pos_seal.randao_reveal != first.randao_reveal
        || l.pos_seal.next_randao_commit != first.next_randao_commit
        || l.txs != rec_txs
        || l.system_ops != rec_sysops
        || l.block_state_root != *first.expected_block_state_root
        || l.header_hash() != *first.expected_header_hash
        || l.recompute_state_root() != l.block_state_root
        || verify_block_body_and_invariants(l, None).is_err()
    {
        return false;
    }
    true
}

/// Helper verifying that a [`FinalizedSimplexEntry`]'s `MlDsa65Certificate` passes independent
/// FIPS 204 quorum verification under `verifier` (used by L2 `qtn-signer`s & light clients).
/// The entry's `digest`, `epoch`, `view` and `height` must all match its Simplex block. Only
/// entries finalized by their own certificate (`certified_digest == digest`) verify on their own;
/// an ancestor's certificate finalizes the descendant `certified_digest`.
pub fn verify_finalized_simplex_entry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
) -> bool {
    verify_finalized_ancestry(verifier, entry, &[])
}

/// Verifies indirect descendant-certified finality in `O(log N)` (`< 2 µs`, zero intermediate
/// full blocks!) using an RFC 9162 `L1HeaderTiledLog` [`SimplexAncestryProof`] (`RFC-004` §3.1).
pub fn verify_finalized_header_ancestry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
    ancestry_proof: Option<&SimplexAncestryProof>,
) -> bool {
    if !matches_finalized_ledger(verifier, entry) {
        return false;
    }
    let first = &entry.simplex_block;
    let target_hdr = first.effective_simplex_header();
    match ancestry_proof {
        None => {
            entry.digest == entry.certified_digest
                && verify_header_finalization(verifier, &target_hdr, &entry.certificate)
        }
        Some(proof) => {
            let cert_digest = Sha256Digest::from(proof.certified_header.simplex_digest());
            cert_digest == entry.certified_digest
                && (proof.certified_header.proposer_validator_idx as usize)
                    < verifier.participants().len()
                && proof.verify_target(&target_hdr).is_ok()
                && verify_header_finalization(verifier, &proof.certified_header, &entry.certificate)
        }
    }
}

/// The certificate may name a descendant.
pub fn verify_finalized_ancestry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
    suffix: &[QtnSimplexBlock],
) -> bool {
    if !matches_finalized_ledger(verifier, entry) {
        return false;
    }
    let first = &entry.simplex_block;
    let mut prev = first;
    for next in suffix {
        if (first.header.is_some()
            && next
                .verify_envelope(verifier, &first.chain_id, false)
                .is_err())
            || next.epoch != prev.epoch
            || next.view <= prev.view
            || next.parent_view != prev.view
            || prev.height.checked_add(1) != Some(next.height)
            || next.timestamp_unix_ms <= prev.timestamp_unix_ms
            || *next.parent_digest != digest_bytes(&prev.digest())
        {
            return false;
        }
        prev = next;
    }
    let digest = prev.digest();
    digest == entry.certified_digest
        && verify_finalization(verifier, prev, digest, &entry.certificate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey};
    use crate::pq_transport::{
        CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER, CH_CONSENSUS_VOTES,
    };
    use commonware_p2p::simulated::{Config as SimConfig, Link, Network as SimNetwork, Oracle};
    use commonware_runtime::{deterministic, Quota, Runner as _};
    use commonware_utils::{iter::NonEmpty, ordered::Set, probability, TryCollect, NZU32};
    use fips204::traits::SerDes;
    use qtn_core::{
        chain_kernel::{
            derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
            SystemPrimitivePayload, MICRO_QTN,
        },
        system_ops::SystemOp,
    };

    #[test]
    fn early_wots_shares_can_progress_after_buffer_saturation() {
        let mut early = BTreeMap::<u64, usize>::new();
        for id in 1..=32 {
            *early_share_bucket(&mut early, id) = 1;
        }
        *early_share_bucket(&mut early, 2) += 1;
        assert_eq!(early.len(), 32);
        assert_eq!(early[&2], 2);
        *early_share_bucket(&mut early, 33) = 1;
        assert!(!early.contains_key(&1));
        assert_eq!(early[&33], 1);
        assert_eq!(early.len(), 32);
    }

    #[test]
    fn micro_batch_admission_keeps_batches_with_finalized_duplicates() {
        let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x41; 32]).public_key();
        let val_accts = BTreeMap::from([(
            val_pk.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0),
        )]);
        let template = QtnGenesisTemplate::deterministic(
            qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
            0x4242,
            1_750_000_000_000,
            val_accts,
        );
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let user_sk = MlDsa65PrivateKey::from_seed_bytes([0xA7; 32]);
        let user_pk = user_sk.public_key();
        let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, user_pk.as_array(), 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: user,
                add_bond_uqtn: MICRO_QTN,
                add_liquid_uqtn: 10 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "user-0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: user_pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        let fips =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sk.raw_sk_bytes()).unwrap();
        let tx = sign_passkey_tx(
            user,
            "user-0",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: user,
                gas_amount: 1,
                max_burn_uqtn: MICRO_QTN,
            },
            Some(&fips),
            None,
        );
        let mut forged = tx.clone();
        forged.nonce = 2;
        let auth = ChainAuthSnapshot::from_chain(&chain);
        assert!(micro_batch_tx_admissible(&auth, &tx));
        assert!(!micro_batch_tx_admissible(&auth, &forged));
        // Once the other copy of `tx` finalizes, this duplicate must not sink its batch.
        chain.accounts.get_mut(&user).unwrap().tx_nonce = 1;
        let auth = ChainAuthSnapshot::from_chain(&chain);
        assert!(micro_batch_tx_admissible(&auth, &tx));
        assert!(!micro_batch_tx_admissible(&auth, &forged));
    }

    #[test]
    fn active_simplex_epoch_follows_finalization_after_startup() {
        let (template, schemes) = four_validator_setup(0x65);
        let mut st = QtnConsensusState::new(template, schemes[0].clone());
        st.set_validator_epoch(0);
        assert_eq!(st.active_simplex_epoch(), 0);
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(1), View::new(1)),
            leader: schemes[0].signing_key().unwrap().public_key(),
            parent: (View::new(0), st.genesis_digest),
        };
        let (digest, block) = st.build_proposal(&ctx).unwrap();
        let cert = finalization_certificate(&schemes, &block, digest);
        st.try_commit_finalization(1, 1, digest, cert).unwrap();
        assert_eq!(st.active_simplex_epoch(), 1);
        st.set_validator_epoch(2);
        assert_eq!(st.active_simplex_epoch(), 2);
    }

    #[test]
    fn landmark_boundaries_follow_elapsed_slots_including_bursts_and_gaps() {
        let genesis = 1_750_000_000_000;
        assert!(!is_l1_landmark_boundary(genesis, 30, genesis + 7_500, 0));
        assert!(is_l1_landmark_boundary(genesis, 113, genesis + 60_000, 1));
        assert!(!is_l1_landmark_boundary(genesis, 114, genesis + 60_250, 0));
        assert!(is_l1_landmark_boundary(genesis, 115, genesis + 124_000, 32));
        assert!(is_l1_landmark_boundary(0, 30, 0, 1));
    }

    #[test]
    fn simplex_4_validators_finalize_blocks_with_mldsa65_certs_and_qmdb_mmr() {
        let runner = deterministic::Runner::seeded(0x51AB_0004);
        runner.start(|context| async move {
            let n = 4usize;
            let sks: Vec<MlDsa65PrivateKey> = (0..n)
                .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x40 + i as u8; 32]))
                .collect();
            let pks: Vec<MlDsa65PublicKey> = sks.iter().map(|s| s.public_key()).collect();
            let participants: Set<MlDsa65PublicKey> =
                pks.iter().cloned().try_collect().expect("unique PKs");

            // Build shared genesis with 4 bonded validators + 1 funded user Alice.
            let mut val_accts = BTreeMap::new();
            for pk in &pks {
                let acct =
                    derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
                val_accts.insert(pk.clone(), acct);
            }
            let mut template = QtnGenesisTemplate::deterministic(
                qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
                0xABCD,
                1_750_000_000_000,
                val_accts.clone(),
            );
            let mut genesis_chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            for (i, pk) in pks.iter().enumerate() {
                genesis_chain
                    .apply_system_op(SystemOp::RegisterAccount {
                        account: val_accts[pk],
                        add_bond_uqtn: 1_000 * MICRO_QTN,
                        add_liquid_uqtn: 50 * MICRO_QTN,
                        credential: PasskeyCredential {
                            cred_id: format!("val-{i}"),
                            alg: CosePasskeyAlg::MlDsa65PostQuantum,
                            public_key_bytes: pk.as_array().to_vec().into(),
                        },
                        derivation_nonce: 0,
                        pq_lock: true,
                    })
                    .unwrap();
            }
            let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0x99; 32]);
            let alice_pk = alice_sk.public_key();
            let alice_acct =
                derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);
            genesis_chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: alice_acct,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 50 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "alice-pq".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: alice_pk.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            template.set_genesis_state_from_chain(&mut genesis_chain);
            let mint_rate = genesis_chain.next_block_gas_mint_rate_uqtn();

            // Boot simulated authenticated P2P network across all 4 validators.
            let (sim_net, oracle) = SimNetwork::new_with_peers(
                context.child("sim_net"),
                SimConfig {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                pks.clone(),
            )
            .await;
            sim_net.start();

            let link = Link {
                latency: Duration::from_millis(15),
                jitter: Duration::from_millis(5),
                success_rate: probability!(1.0),
            };
            for i in 0..n {
                for j in 0..n {
                    if i != j {
                        oracle
                            .add_link(pks[i].clone(), pks[j].clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            let mut states = Vec::new();
            let mut waiters = Vec::new();

            // Prepare a real ML-DSA-65 Passkey tx for Alice (BurnQtnForGas).
            let alice_fips_sk =
                fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
            let alice_tx = sign_passkey_tx(
                alice_acct,
                "alice-pq",
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice_acct,
                    gas_amount: 25,
                    max_burn_uqtn: 30 * mint_rate,
                },
                Some(&alice_fips_sk),
                None,
            );

            for i in 0..n {
                let scheme = MlDsa65SimplexScheme::signer(
                    default_simplex_namespace(),
                    participants.clone(),
                    sks[i].clone(),
                )
                .unwrap();
                let (state, _archive) =
                    spawn_sim_validator(&context, &oracle, i, scheme, &template).await;
                state.lock().unwrap().submit_tx(alice_tx.clone());
                waiters.push(state.lock().unwrap().wait_for_finalized_count(3));
                states.push(state);
            }

            // Wait until ALL 4 validators finalize >= 3 real blocks.
            for w in waiters {
                let _ = w.await.expect("finalization waiter");
            }
            // Give the async QMDB/MMR committer a tick to flush the 3rd block.
            context.sleep(Duration::from_millis(50)).await;

            let verifier =
                MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants);
            let ref_entries = states[0].lock().unwrap().finalized_entries();
            assert!(ref_entries.len() >= 3);
            for e in &ref_entries[..3] {
                assert!(
                    verify_finalized_simplex_entry(&verifier, e),
                    "finalized block #{} must carry a valid FIPS 204 ML-DSA-65 quorum certificate",
                    e.height
                );
            }

            // Zero forks: every validator agrees byte-for-byte on heights 1..=3 & V7 state roots!
            for i in 1..n {
                let entries = states[i].lock().unwrap().finalized_entries();
                assert!(entries.len() >= 3);
                for k in 0..3 {
                    assert_eq!(entries[k].height, ref_entries[k].height);
                    assert_eq!(entries[k].digest, ref_entries[k].digest);
                    assert_eq!(
                        entries[k].ledger_block.block_state_root,
                        ref_entries[k].ledger_block.block_state_root
                    );
                }
            }

            // Alice's BurnQtnForGas tx landed and every validator's QMDB/MMR committed!
            for i in 0..n {
                let st = states[i].lock().unwrap();
                let snap = st.canonical_snapshot();
                let alice_state = snap
                    .accounts
                    .iter()
                    .find(|a| a.account_id == alice_acct)
                    .expect("alice account present");
                assert_eq!(alice_state.total_gas(), 25);
                let commit = st.last_storage_commit().expect("QtnStorageEngine commit present");
                assert!(commit.block_mmb_leaves >= 3);
            }
        });
    }

    #[test]
    fn proposals_evict_failing_txs_and_verifiers_pin_block_time() {
        use commonware_consensus::types::Round;

        let sk = MlDsa65PrivateKey::from_seed_bytes([0x31; 32]);
        let pk = sk.public_key();
        let participants: Set<MlDsa65PublicKey> =
            [pk.clone()].into_iter().try_collect().expect("unique PKs");
        let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        let mut template = QtnGenesisTemplate::deterministic(
            qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
            0x3E3E,
            1_750_000_000_000,
            [(pk.clone(), val_acct)].into(),
        );
        let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0x98; 32]);
        let alice_pk = alice_sk.public_key();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);
        let mut genesis_chain = template.instantiate_chain(&template.genesis_snapshot).unwrap();
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 50 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis_chain);
        let mint_rate = genesis_chain.next_block_gas_mint_rate_uqtn();
        let genesis_digest = template.genesis_digest();

        // Two txs sharing nonce 1: only one can ever land, the other must leave the mempool.
        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let burn = |gas_amount: u64| {
            sign_passkey_tx(
                alice,
                "alice-pq",
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice,
                    gas_amount,
                    max_burn_uqtn: 30 * mint_rate,
                },
                Some(&alice_fips_sk),
                None,
            )
        };
        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants.clone(), sk)
                .unwrap();
        let mut proposer = QtnConsensusState::new(template.clone(), scheme.clone());
        assert!(proposer.submit_tx(burn(25)));
        assert!(proposer.submit_tx(burn(26)));

        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: pk.clone(),
            parent: (View::new(0), genesis_digest),
        };
        let (_, block) = proposer.build_proposal(&ctx).expect("proposal");
        assert_eq!(block.canonical_txs.len(), 1);
        assert_eq!(block.reconstruct_txs().unwrap().len(), 1);
        assert_eq!(proposer.mempool.len(), 1, "the conflicting tx must be evicted");

        // An independent verifier accepts the honest block, rejects outer/header envelope skew,
        // rejects non-monotonic timestamps, and rejects tampered timestamps.
        let mut verifier = QtnConsensusState::new(template, scheme);
        let mut desynced = block.clone();
        desynced.timestamp_unix_ms = 1_750_000_000_000;
        assert!(verifier.verify_standalone_block(&desynced).is_err());

        let mut non_monotonic = block.clone();
        non_monotonic.timestamp_unix_ms = 1_750_000_000_000;
        if let Some(ref mut h) = non_monotonic.header {
            h.timestamp_unix_ms = 1_750_000_000_000;
        }
        let err = verifier.verify_standalone_block(&non_monotonic).unwrap_err();
        assert!(err.contains("timestamp"), "{err}");

        let mut skewed = block.clone();
        skewed.timestamp_unix_ms += 3_600_000;
        if let Some(ref mut h) = skewed.header {
            h.timestamp_unix_ms += 3_600_000;
        }
        assert!(verifier.verify_standalone_block(&skewed).is_err());
        verifier.verify_standalone_block(&block).unwrap();
        // A digest hit cannot make a different envelope valid.
        assert!(verifier.verify_standalone_block(&desynced).is_err());
        let mut missing = block.clone();
        missing.detached_witnesses = None;
        assert!(verifier.verify_standalone_block(&missing).is_err());
    }

    #[test]
    fn idle_leader_wakes_and_rejects_stale_empty_prebuild() {
        deterministic::Runner::seeded(0xB017).start(|context| async move {
            let (mut template, schemes) = four_validator_setup(0x51);
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let key = MlDsa65PrivateKey::from_seed_bytes([0x79; 32]);
            let alg = CosePasskeyAlg::MlDsa65PostQuantum;
            let sender = derive_account_id(alg, key.public_key().as_array(), 0);
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: sender,
                    add_bond_uqtn: 10 * MICRO_QTN,
                    add_liquid_uqtn: MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "idle".into(),
                        alg,
                        public_key_bytes: key.public_key().as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            template.set_genesis_state_from_chain(&mut chain);
            let mut st = QtnConsensusState::new(template, schemes[0].clone());
            let view = (1..=4)
                .find(|v| st.is_local_round_robin_leader(0, *v).is_some())
                .unwrap();
            let leader = st.is_local_round_robin_leader(0, view).unwrap();
            let genesis = st.genesis_digest;
            let now = chain.last_block_timestamp_ms + 1;
            st.set_wall_clock(move || now);
            let participants = st.scheme.participants().iter().cloned().collect::<Vec<_>>();
            let (net, oracle) = SimNetwork::new_with_peers(
                context.child("idle"),
                SimConfig {
                    max_size: MAX_BACKFILL_MSG_BYTES as u32,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                participants,
            )
            .await;
            net.start();
            let (sender_bf, _rx) = oracle
                .control(leader.clone())
                .register(CH_BACKFILL, Quota::per_second(NZU32!(10)))
                .await
                .unwrap();
            let state = Arc::new(Mutex::new(st));
            let mut auto = QtnSimplexAutomaton::new(state.clone(), sender_bf, None);
            auto.pace_proposals = true;
            auto.slot_timer = Some(Arc::new(move |until| {
                Box::pin(async move {
                    if until > now + MIN_BURST_PACE_MS {
                        futures::future::pending::<()>().await;
                    }
                })
            }));
            let (refresh, mut requested) = futures::channel::mpsc::channel(1);
            auto.prebuild_tx = Some(refresh);
            assert!(
                auto.prebuild_next_leader_proposal(0, view - 1, genesis)
                    .await
            );
            assert_eq!(
                auto.prebuilt_next
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .block
                    .tx_count(),
                0
            );
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(view)),
                leader,
                parent: (View::new(view - 1), genesis),
            };
            let mut propose = Box::pin(auto.propose(ctx));
            assert!(futures::poll!(propose.as_mut()).is_pending());
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(*key.raw_sk_bytes()).unwrap();
            let tx = sign_passkey_tx(
                sender,
                "idle",
                1,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: sender,
                    gas_amount: 5,
                    max_burn_uqtn: MICRO_QTN,
                },
                Some(&sk),
                None,
            );
            assert!(state.lock().unwrap().submit_tx(tx));
            let digest = propose.await.await.unwrap();
            assert_eq!(requested.next().await, Some((0, view - 1, genesis)));
            assert_eq!(auto.prebuilt_proposal_hits(), 0);
            assert_eq!(
                state
                    .lock()
                    .unwrap()
                    .block_by_digest(&digest)
                    .unwrap()
                    .tx_count(),
                1
            );
        });
    }

    #[test]
    fn micro_batch_rejects_unbound_or_malformed_seed_announcements() {
        let (template, schemes) = four_validator_setup(0x2D);
        let parts = schemes[0].participants();
        let origin = parts.get(0).unwrap();
        let other = parts.get(1).unwrap();
        let account = template.validator_accounts[origin];
        let scope = qtn_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: 7 }
            .canonical_scope_for_chain(&template.chain_id);
        let ciphertext = qtn_core::pq_vetkd::pq_vetkd_encrypt(
            &template.vetkd_mpk,
            &scope,
            "seed",
            &[1; 32],
            &mut ChaCha20Rng::seed_from_u64(19),
        );
        let seed = |account, round, ciphertext| SystemOp::SubmitBeaconSeed {
            account,
            round,
            ciphertext,
        };
        let batch = |ops: &[SystemOp]| MicroBatch::from_txs_and_sysops(0, 0, 1, ops, &[]).unwrap();
        let valid = seed(account, 7, ciphertext.clone());
        let mut good = batch(std::slice::from_ref(&valid));
        let accepts = |b: &MicroBatch| b.admissible_origin(origin, origin, &template, false);
        assert!(accepts(&good));
        assert!(!good.admissible_origin(other, origin, &template, true));
        let signer = ml_dsa_65::PrivateKey::try_from_bytes(
            *schemes[0].signing_key().unwrap().raw_sk_bytes(),
        )
        .unwrap();
        let tx = sign_passkey_tx(
            account,
            "origin",
            1,
            SystemPrimitivePayload::ClaimStakingRewards,
            Some(&signer),
            None,
        );
        let mixed =
            MicroBatch::from_txs_and_sysops(0, 0, 1, std::slice::from_ref(&valid), &[tx]).unwrap();
        assert!(!accepts(&mixed));
        assert_eq!(mixed.seed_round(), None);
        assert!(!accepts(&batch(&[valid.clone(), valid])));
        assert!(!accepts(&batch(&[SystemOp::SlashValidator {
            account,
            slash_uqtn: 1
        }])));
        assert!(!accepts(&batch(&[seed(
            template.validator_accounts[other],
            7,
            ciphertext.clone()
        )])));
        assert!(!accepts(&batch(&[seed(account, 8, ciphertext.clone())])));
        let mut short = ciphertext.clone();
        short.encrypted_payload.pop();
        assert!(!accepts(&batch(&[seed(account, 7, short)])));
        let mut bad_kem = ciphertext;
        bad_kem.kem_packed.pop();
        assert!(!accepts(&batch(&[seed(account, 7, bad_kem)])));
        let CanonicalSysOpEntry::SubmitBeaconSeed {
            ciphertext_digest, ..
        } = &mut good.sys_ops[0]
        else {
            unreachable!()
        };
        ciphertext_digest[0] ^= 1;
        assert!(!accepts(&good));
        good.sys_ops.clear();
        assert!(!accepts(&good));
    }

    #[test]
    fn compact_beacon_seed_batch_is_small_and_reconstructs_exact_witness() {
        deterministic::Runner::seeded(0x4B01).start(|context| async move {
            let (mut template, schemes) = four_validator_setup(0x4B);
            let pk = schemes[0].signing_key().unwrap().public_key();
            let account = template.validator_accounts[&pk];
            let mut genesis = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            genesis
                .apply_system_op(SystemOp::RegisterAccount {
                    account,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: "proposer".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            template.set_genesis_state_from_chain(&mut genesis);
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(1)),
                leader: pk.clone(),
                parent: (View::new(0), template.genesis_digest()),
            };
            let mut st = QtnConsensusState::new(template, schemes[0].clone());
            let scope = qtn_core::pq_vetkd::VetKdIdentityScope::BeaconRound { round: 1 }
                .canonical_scope_for_chain(&st.template.chain_id);
            let op = SystemOp::SubmitBeaconSeed {
                round: 1,
                account,
                ciphertext: st
                    .beacon_mpk
                    .as_ref()
                    .unwrap()
                    .encrypt(
                        &scope,
                        qtn_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
                        &[7; 32],
                        &mut ChaCha20Rng::seed_from_u64(9),
                    )
                    .unwrap(),
            };
            assert!(cbor2::serialized_size(&op).unwrap() <= BEACON_SEED_WIRE_RESERVE_BYTES as u64);
            let mut db = QtnStorageEngine::open_simulation(context.child("seed"), "seed")
                .await
                .unwrap();
            let parent = digest_bytes(&ctx.parent.1);
            db.seed_genesis_if_empty(&st.canonical_chain, parent)
                .await
                .unwrap();
            let prepared = st
                .canonical_chain
                .prepare_simplex_block_speculative(
                    account,
                    1,
                    st.template.genesis_unix_ms + 2_000,
                    1,
                    [0; 32],
                    vec![op.clone()],
                    vec![],
                    false,
                )
                .unwrap();
            let (token, commitments) = db
                .prepare_speculative_block(parent, 1, prepared.state_delta())
                .await
                .unwrap();
            let pending = PendingProposal {
                parent_digest: ctx.parent.1,
                proposer_account: account,
                accepted_txs: vec![],
                prepared,
            };
            let (digest, block, hash) = st
                .finish_proposal(&ctx, pending, Some(commitments))
                .unwrap();
            let hdr = block.header.as_ref().unwrap();
            let batch = MicroBatch::from_txs_and_sysops(
                hdr.proposer_validator_idx,
                hdr.epoch,
                1,
                &[op],
                &[],
            )
            .unwrap();
            let participants = st.scheme.participants().iter().cloned().collect::<Vec<_>>();
            let mut store = VerifiedBatchStore::new();
            store.micro_batch_enabled = true;
            // The leader can propose before the first dissemination tick. No
            // synthetic digest or missing-batch request is needed in this case.
            let inline = CompactProposal::for_announcement(&block, &store).unwrap();
            assert_eq!(store.batch_count(), 0);
            assert!(inline.batch_slices.is_empty());
            assert_eq!(inline.inline_sys_ops, block.canonical_sys_ops);
            assert!(
                cbor2::serialized_size(&inline).unwrap() < MAX_COMPACT_PROPOSAL_INLINE_BYTES as u64
            );
            assert_eq!(
                inline
                    .try_assemble_block(&store, &participants)
                    .unwrap()
                    .unwrap(),
                block
            );

            let origin = hdr.proposer_validator_idx;
            let seed_digest = store.insert_verified_batch(batch);
            let signer = ml_dsa_65::PrivateKey::try_from_bytes(
                *schemes[0].signing_key().unwrap().raw_sk_bytes(),
            )
            .unwrap();
            let tx = sign_passkey_tx(
                account,
                "proposer",
                1,
                SystemPrimitivePayload::ClaimStakingRewards,
                Some(&signer),
                None,
            );
            let ordinary = |seq| {
                MicroBatch::from_txs_and_sysops(
                    origin,
                    hdr.epoch,
                    seq,
                    &[],
                    std::slice::from_ref(&tx),
                )
                .unwrap()
            };
            for seq in 2..=2 * MAX_BATCHES_PER_VALIDATOR as u64 {
                store.insert_verified_batch(ordinary(seq));
            }
            assert_eq!(
                store.validator_batch_count(origin),
                MAX_BATCHES_PER_VALIDATOR
            );
            assert!(store.contains_batch(&seed_digest));
            assert!(store.total_bytes() <= MAX_VERIFIED_BATCH_STORE_BYTES);
            let cp = CompactProposal::for_announcement(&block, &store).unwrap();
            assert_eq!(*cp.batch_slices[0].batch_digest, seed_digest);
            let bytes = cbor2::to_canonical_vec(&cp).unwrap();
            eprintln!(
                "seed block {} B, compact proposal {} B",
                cbor2::serialized_size(&block).unwrap(),
                bytes.len()
            );
            assert!(bytes.len() <= 2048);
            assert_eq!(cp.batch_slices[0].sysop_accept_mask, 1);
            assert!(cp.inline_sys_ops.is_empty());
            assert!(cp
                .try_assemble_block(&VerifiedBatchStore::new(), &participants)
                .unwrap()
                .is_err());
            let reconstructed = cp
                .try_assemble_block(&store, &participants)
                .unwrap()
                .unwrap();
            store.settled_beacon_round = 1;
            store.insert_verified_batch(ordinary(100));
            assert!(!store.contains_batch(&seed_digest));
            assert_eq!(
                CompactProposal::for_announcement(&block, &store).unwrap(),
                inline
            );
            assert_eq!(
                cbor2::to_canonical_vec(&block).unwrap(),
                cbor2::to_canonical_vec(&reconstructed).unwrap()
            );
            let id = digest_bytes(&digest);
            db.register_speculative_block(token, id, hash).unwrap();
            let cached = &st.verified_blocks[&digest];
            db.commit_block(
                crate::storage_engine::FinalizedBlockArchive {
                    ledger_block: &cached.ledger_block,
                    simplex_digest: id,
                    simplex_block: &cbor2::to_canonical_vec(&reconstructed).unwrap(),
                    certificate: b"test-cert",
                    certified_digest: id,
                },
                &cached.state_delta,
            )
            .await
            .unwrap();
            let cold = db.get_cold_block_record(1).await.unwrap().unwrap();
            assert!(cold.simplex_block.len() < 4096);
            let k = qtn_core::state_delta::beacon_buf_state_key(1, &account);
            assert!(db.get_raw_state(&k).await.unwrap().unwrap().len() < 128);
            drop(db);
            let reopened = QtnStorageEngine::open_simulation(context.child("reopen"), "seed")
                .await
                .unwrap();
            reopened.restore_chain_state(&mut genesis).await.unwrap();
            let restored = &genesis.beacon_buffer[&(1, account)];
            assert!(restored.ciphertext.is_some());
            assert_eq!(
                Some(restored),
                cached.state_delta.beacon_buffer[&(1, account)].as_ref()
            );
        });
    }

    #[test]
    fn malicious_future_timestamp_rejected_by_voters_while_lagging_catchup_succeeds() {
        use commonware_consensus::types::Round;

        let (template, schemes) = four_validator_setup(0x71);
        let base_ms = 1_750_000_000_000u64;
        let leader_pk = schemes[0].signing_key().unwrap().public_key();
        let ctx = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: leader_pk.clone(),
            parent: (View::new(0), template.genesis_digest()),
        };

        // Case 1: Malicious leader sets its wall clock +60s into the future and builds a
        // state-root-consistent proposal. Honest voters at `base_ms + 2_000` MUST refuse to vote.
        let mut malicious_leader = QtnConsensusState::new(template.clone(), schemes[0].clone());
        malicious_leader.set_wall_clock(move || base_ms + 60_000);
        let (bad_digest, bad_block) = malicious_leader.build_proposal(&ctx).expect("bad proposal");
        assert_eq!(bad_block.timestamp_unix_ms, base_ms + 60_000);

        for scheme in &schemes[1..] {
            let mut honest_voter = QtnConsensusState::new(template.clone(), scheme.clone());
            honest_voter.set_wall_clock(move || base_ms + 2_000);
            let err = honest_voter
                .verify_block_against_context(&ctx, bad_digest, &bad_block)
                .unwrap_err();
            assert!(
                err.contains("MAX_FUTURE_CLOCK_SKEW_MS"),
                "unexpected vote error: {err}"
            );
        }

        // Case 2: Honest quorum finalizes a block at `base_ms + 2_000`. A lagging validator whose
        // local wall clock is 30 seconds behind (`base_ms - 28_000`) MUST still accept the
        // 3-of-4 certified FinalizedBatch during catch-up!
        let mut honest_leader = QtnConsensusState::new(template.clone(), schemes[0].clone());
        honest_leader.set_wall_clock(move || base_ms + 2_000);
        let (good_digest, good_block) = honest_leader.build_proposal(&ctx).expect("good proposal");
        let cert = finalization_certificate(&schemes, &good_block, good_digest);

        let mut ahead = QtnConsensusState::new(template.clone(), schemes[2].clone());
        ahead.set_wall_clock(move || base_ms + 70_000);
        for _ in 0..2 {
            ahead
                .verify_block_against_context(&ctx, good_digest, &good_block)
                .unwrap();
        }
        assert_eq!(ahead.status_summary().proposal_lag_warnings_total, 2);
        let mut lagging_validator = QtnConsensusState::new(template, schemes[3].clone());
        lagging_validator.set_wall_clock(move || base_ms - 28_000);
        let actions = lagging_validator
            .apply_finalized_batch(vec![good_block], cert.encode().as_ref())
            .expect("lagging validator catch-up must never consult local wall clock");
        assert_eq!(actions.committed.len(), 1);
        assert_eq!(lagging_validator.canonical_chain.height, 1);
    }

    /// Wires one validator into the simulated network: consensus state, QMDB/MMR archive task,
    /// `CH_BACKFILL` actor and Simplex engine.
    async fn spawn_sim_validator(
        context: &deterministic::Context,
        oracle: &Oracle<MlDsa65PublicKey, deterministic::Context>,
        index: usize,
        scheme: MlDsa65SimplexScheme,
        template: &QtnGenesisTemplate,
    ) -> (Arc<Mutex<QtnConsensusState>>, ArchiveSender) {
        let quota = Quota::per_second(NZU32!(500));
        let pk = scheme
            .signing_key()
            .expect("validator signing key")
            .public_key();
        let vctx = context.child("validator").with_attribute("index", index);
        let ctrl = oracle.control(pk.clone());
        let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
        let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
        let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
        let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

        let state = Arc::new(Mutex::new(QtnConsensusState::new(
            template.clone(),
            scheme.clone(),
        )));
        let (archive, archive_rx) = futures::channel::mpsc::unbounded();
        let store = QtnStorageEngine::open_simulation(vctx.child("store"), &format!("val-{index}"))
            .await
            .unwrap();
        spawn_qmdb_committer(vctx.child("committer"), store, Arc::clone(&state), archive_rx);
        let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive.clone()));
        spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
        start_simplex_engine(
            vctx.child("engine"),
            format!("qtn-simplex-val-{index}"),
            scheme,
            oracle.control(pk),
            automaton,
            template.genesis_digest(),
            &SimplexTimingConfig::default(),
            votes,
            certs,
            resolver,
        );
        (state, archive)
    }

    /// Four validators' signing schemes and a matching empty genesis template.
    fn four_validator_setup(seed: u8) -> (QtnGenesisTemplate, Vec<MlDsa65SimplexScheme>) {
        let sks: Vec<MlDsa65PrivateKey> = (0..4u8)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([seed.wrapping_add(i); 32]))
            .collect();
        let participants: Set<MlDsa65PublicKey> = sks
            .iter()
            .map(|s| s.public_key())
            .try_collect()
            .expect("unique PKs");
        let accounts = participants
            .iter()
            .map(|pk| {
                let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
                (pk.clone(), acct)
            })
            .collect();
        let template = QtnGenesisTemplate::deterministic(
            qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
            u64::from(seed),
            1_750_000_000_000,
            accounts,
        );
        let schemes = sks
            .into_iter()
            .map(|sk| {
                MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants.clone(), sk)
                    .unwrap()
            })
            .collect();
        (template, schemes)
    }

    /// A Simplex finalization of `block` signed by validators `0..3` (a 3-of-4 quorum).
    fn finalization_certificate(
        schemes: &[MlDsa65SimplexScheme],
        block: &QtnSimplexBlock,
        digest: Sha256Digest,
    ) -> MlDsa65Certificate {
        let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
        let proposal = Proposal::new(round, View::new(block.parent_view), digest);
        let votes: Vec<_> = schemes[..3]
            .iter()
            .map(|s| {
                s.sign::<Sha256Digest>(SimplexSubject::Finalize {
                    proposal: &proposal,
                })
                .unwrap()
            })
            .collect();
        schemes[0]
            .assemble(
                NonEmpty::new(votes[0].clone(), votes[1..].iter().cloned()),
                &Sequential,
            )
            .unwrap()
    }

    #[test]
    fn lagging_validator_catches_up_from_archived_finalized_batches() {
        let runner = deterministic::Runner::seeded(0x51AB_0005);
        runner.start(|context| async move {
            let (template, schemes) = four_validator_setup(0x60);
            let leader = schemes[0].signing_key().unwrap().public_key();

            // Validator 0 builds and finalizes 70 blocks, keeping only 8 in memory. Every 5th
            // block has no certificate of its own: the next block's finalization commits it.
            let source = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                schemes[0].clone(),
            )));
            let mut committed = Vec::new();
            {
                let mut src = source.lock().unwrap();
                src.set_finalized_log_cap(8);
                let mut parent = (View::new(0), src.genesis_digest);
                for h in 1..=70u64 {
                    let ctx = SimplexContext {
                        round: Round::new(Epoch::new(0), View::new(h)),
                        leader: leader.clone(),
                        parent,
                    };
                    let (digest, block) = src.build_proposal(&ctx).expect("proposal");
                    assert_eq!(block.height, h);
                    if h % 5 != 0 || h == 70 {
                        let cert = finalization_certificate(&schemes, &block, digest);
                        committed.extend(src.try_commit_finalization(0, h, digest, cert).unwrap());
                    }
                    parent = (View::new(h), digest);
                }
                assert_eq!(src.finalized_count(), 70);
                assert!(src.finalized_info_at(1).is_none(), "block #1 left the memory window");
            }
            assert_eq!(committed.len(), 70);
            let entry = |h: usize| committed[h - 1].0.clone();
            assert!(verify_finalized_simplex_entry(&schemes[1], &entry(6)));
            let mut inconsistent = entry(6);
            inconsistent.simplex_block.latest_strong_beacon_round += 1;
            assert!(!verify_finalized_simplex_entry(&schemes[1], &inconsistent));
            assert!(!verify_finalized_header_ancestry(
                &schemes[1],
                &inconsistent,
                None
            ));
            assert_eq!(entry(5).certified_digest, entry(6).digest);
            assert!(!verify_finalized_simplex_entry(&schemes[1], &entry(5)));
            assert!(verify_finalized_ancestry(
                &schemes[1],
                &entry(5),
                &[entry(6).simplex_block]
            ));
            assert!(!verify_finalized_ancestry(
                &schemes[1],
                &entry(5),
                &[entry(7).simplex_block]
            ));
            let mut forged = entry(6).simplex_block;
            forged.parent_digest[0] ^= 1;
            assert!(!verify_finalized_ancestry(
                &schemes[1],
                &entry(5),
                &[forged]
            ));

            // Persist everything through the four-pillar QtnStorageEngine archive task.
            let store = QtnStorageEngine::open_simulation(context.child("store"), "sync-source")
                .await
                .unwrap();
            let (archive, archive_rx) = futures::channel::mpsc::unbounded();
            spawn_qmdb_committer(context.child("archive"), store, Arc::clone(&source), archive_rx);
            for (e, delta) in committed.iter().cloned() {
                archive
                    .unbounded_send(ArchiveRequest::Commit(Box::new(e), Box::new(delta)))
                    .unwrap();
            }
            let archive = Some(&archive);

            // RPC and backfill lookups reach blocks that left the memory window.
            let info = query_archive(archive, |tx| ArchiveRequest::Info(1, tx))
                .await
                .expect("archived block #1");
            assert_eq!(info.digest, entry(1).digest);
            assert_eq!(info.certified_digest, entry(1).digest);
            assert_eq!(info.certificate_signers, 3);
            assert_eq!(info.encoded_certificate, entry(1).encoded_certificate);
            let info5 = query_archive(archive, |tx| ArchiveRequest::Info(5, tx))
                .await
                .unwrap();
            assert_eq!(info5.certified_digest, entry(6).digest);
            let by_digest =
                query_archive(archive, |tx| ArchiveRequest::Block(entry(1).digest, tx)).await;
            assert_eq!(by_digest, Some(entry(1).simplex_block));
            assert!(query_archive(archive, |tx| ArchiveRequest::Info(71, tx))
                .await
                .is_none());

            // A validator 70 blocks behind asks for finalized batches instead of walking 70
            // parents back, with one outstanding request at a time; a block within the walk
            // range is buffered and its parent requested.
            let mut lagging = QtnConsensusState::new(template.clone(), schemes[3].clone());
            let near = lagging.ingest_received_block(entry(3).simplex_block);
            assert_eq!(near.request_blocks, vec![entry(2).digest]);
            assert_eq!(near.request_finalized_from, None);
            let far = lagging.ingest_received_block(entry(70).simplex_block);
            assert_eq!(far.request_finalized_from, Some(1));
            let again = lagging.ingest_received_block(entry(69).simplex_block);
            assert_eq!(again.request_finalized_from, None);

            // The archive serves the first batch: cut at the first self-certified block at or
            // beyond 64 blocks.
            let first = query_archive(archive, |tx| ArchiveRequest::Range(1, tx))
                .await
                .expect("archived batch");
            assert_eq!(first.blocks.len(), 64);
            assert_eq!(first.blocks.last().unwrap().height, 64);

            // Forged or mismatched batches are rejected without touching state.
            let mut bad_cert = first.certificate.clone();
            *bad_cert.last_mut().unwrap() ^= 0x01;
            assert!(lagging.apply_finalized_batch(first.blocks.clone(), &bad_cert).is_err());
            assert!(lagging
                .apply_finalized_batch(first.blocks.clone(), &entry(63).encoded_certificate)
                .is_err());
            assert!(lagging
                .apply_finalized_batch(first.blocks[1..].to_vec(), &first.certificate)
                .is_err());
            let mut forged = first.blocks.clone();
            forged[63].timestamp_unix_ms += SLOT_MS;
            assert!(lagging.apply_finalized_batch(forged, &first.certificate).is_err());
            assert_eq!(lagging.canonical_snapshot().height, 0);

            // The archived batch, then the in-memory remainder, bring it to the source's tip.
            let applied = lagging
                .apply_finalized_batch(first.blocks, &first.certificate)
                .unwrap();
            assert_eq!(applied.committed.len(), 64);
            assert_eq!(applied.request_finalized_from, Some(65));
            let rest = source
                .lock()
                .unwrap()
                .finalized_range(65)
                .expect("in-memory batch");
            assert_eq!(rest.blocks.len(), 6);
            let applied = lagging
                .apply_finalized_batch(rest.blocks, &rest.certificate)
                .unwrap();
            assert_eq!(applied.committed.len(), 6);
            let src_snap = source.lock().unwrap().canonical_snapshot();
            let lag_snap = lagging.canonical_snapshot();
            assert_eq!(lag_snap.height, 70);
            assert_eq!(lag_snap.last_block_header_hash, src_snap.last_block_header_hash);
            assert_eq!(lagging.finalized_count(), 70);
            assert_eq!(
                lagging.finalized_entry_at(70).unwrap().digest,
                entry(70).digest
            );
        });
    }

    #[test]
    fn late_validator_catches_up_through_finalized_batches() {
        let runner = deterministic::Runner::seeded(0x51AB_0006);
        runner.start(|context| async move {
            let (template, schemes) = four_validator_setup(0x70);
            let pks: Vec<MlDsa65PublicKey> = schemes
                .iter()
                .map(|s| s.signing_key().unwrap().public_key())
                .collect();
            let (sim_net, oracle) = SimNetwork::new_with_peers(
                context.child("sim_net"),
                SimConfig {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                pks.clone(),
            )
            .await;
            sim_net.start();
            let link = Link {
                latency: Duration::from_millis(15),
                jitter: Duration::from_millis(5),
                success_rate: probability!(1.0),
            };
            for a in &pks {
                for b in &pks {
                    if a != b {
                        oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                    }
                }
            }

            // Validators 0..3 (a 3-of-4 quorum) run alone, keeping only 8 blocks in memory.
            let mut nodes = Vec::new();
            for (i, scheme) in schemes.iter().take(3).enumerate() {
                let node = spawn_sim_validator(&context, &oracle, i, scheme.clone(), &template).await;
                node.0.lock().unwrap().set_finalized_log_cap(8);
                nodes.push(node);
            }
            let head_start = nodes[0].0.lock().unwrap().wait_for_finalized_count(40);
            head_start.await.expect("head start");
            let behind = nodes[0].0.lock().unwrap().canonical_snapshot().height;
            assert!(behind > MAX_BACKWARD_WALK_BLOCKS);

            // Validator 3 starts from genesis, too far behind to walk parents back.
            let (late, late_archive) =
                spawn_sim_validator(&context, &oracle, 3, schemes[3].clone(), &template).await;
            let target = behind as usize + 3;
            let mut caught_up = false;
            for _ in 0..600 {
                if late.lock().unwrap().finalized_count() >= target {
                    caught_up = true;
                    break;
                }
                context.sleep(Duration::from_millis(100)).await;
            }
            assert!(
                caught_up,
                "late validator finalized {} of {target} blocks",
                late.lock().unwrap().finalized_count()
            );
            assert!(
                late.lock().unwrap().sync_requested.is_some(),
                "the gap was closed with RequestFinalized batches"
            );

            // It rebuilt the same chain and archived it too.
            for h in [1, behind] {
                let src = query_archive(Some(&nodes[0].1), |tx| ArchiveRequest::Info(h, tx))
                    .await
                    .expect("source archive");
                let mine = query_archive(Some(&late_archive), |tx| ArchiveRequest::Info(h, tx))
                    .await
                    .expect("late validator archive");
                assert_eq!(mine.digest, src.digest, "block #{h}");
            }
        });
    }

    #[test]
    fn cold_restart_bounds_mempool_and_resilient_sync_guards() {
        let (mut template, schemes) = four_validator_setup(0x88);
        let leader = schemes[0].signing_key().unwrap().public_key();
        let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xA7; 32]);
        let alice_pk = alice_sk.public_key();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);
        let mut genesis_chain = template.instantiate_chain(&template.genesis_snapshot).unwrap();
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 100 * MICRO_QTN,
                add_liquid_uqtn: 50 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis_chain);
        let mint_rate = genesis_chain.next_block_gas_mint_rate_uqtn();
        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let burn = |nonce: u64, gas_amount: u64| {
            sign_passkey_tx(
                alice,
                "alice-pq",
                nonce,
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice,
                    gas_amount,
                    max_burn_uqtn: 30 * mint_rate,
                },
                Some(&alice_fips_sk),
                None,
            )
        };

        // 1. Out-of-order gap future nonce (3 before 1 & 2) must be rotated/preserved rather than
        //    evicted, and once nonce 2 arrives out-of-order (after 3), per-sender nonce sorting
        //    executes 2 & 3 together in block 2 while `mempool_seen` drains cleanly.
        let mut st = QtnConsensusState::new(template.clone(), schemes[0].clone());
        st.set_finalized_log_cap(4);
        assert!(st.submit_tx(burn(3, 10)));
        assert!(st.submit_tx(burn(1, 10)));

        let ctx1 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: leader.clone(),
            parent: (View::new(0), st.genesis_digest),
        };
        let (d1, b1) = st.build_proposal(&ctx1).expect("block 1");
        assert_eq!(b1.canonical_txs.len(), 1);
        assert_eq!(b1.canonical_txs[0].nonce, 1);
        assert_eq!(st.mempool.len(), 2, "future nonce 3 must NOT be evicted");
        // A different proposer already consumed the request or payer nonce.
        // No local proposal retry is needed to free either queue position.
        let order = |request, fee| qtn_core::threshold::GatewayOrder { request, fee };
        st.order_pool.insert([1; 32], order(burn(1, 9), None));
        assert!(st.check_order_capacity(&order(burn(1, 8), None)).is_err());
        assert!(st
            .check_order_capacity(&order(burn(3, 8), Some(burn(1, 4))))
            .is_err());
        st.order_pool
            .insert([2; 32], order(burn(3, 8), Some(burn(1, 4))));
        assert!(transient_proposal_error("BLOCK_GAS_LIMIT_EXCEEDED"));
        assert!(!transient_proposal_error("invalid signature"));
        let c1 = finalization_certificate(&schemes, &b1, d1);
        st.try_commit_finalization(0, 1, d1, c1).unwrap();
        assert!(st.order_pool.is_empty());
        assert_eq!(st.mempool.len(), 1);
        assert_eq!(
            st.mempool_seen.len(),
            1,
            "finalized tx 1 must leave mempool_seen"
        );

        assert!(st.submit_tx(burn(2, 10)));
        let ctx2 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(2)),
            leader: leader.clone(),
            parent: (View::new(1), d1),
        };
        let (d2, b2) = st.build_proposal(&ctx2).expect("block 2");
        assert_eq!(b2.canonical_txs.len(), 2);
        assert_eq!(b2.canonical_txs[0].nonce, 2);
        assert_eq!(
            b2.canonical_txs[1].nonce, 3,
            "preserved future nonce 3 now executes cleanly behind pipelined nonce 2"
        );
        let c2 = finalization_certificate(&schemes, &b2, d2);
        st.try_commit_finalization(0, 2, d2, c2).unwrap();
        assert!(st.mempool.is_empty() && st.mempool_seen.is_empty());

        // 2. Finalize 10 more blocks with cap=4 and assert `finalized_digests` stays bounded.
        let mut parent = (View::new(2), d2);
        let mut last_d = d2;
        for h in 3..=12u64 {
            let ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(h)),
                leader: leader.clone(),
                parent,
            };
            let (d, b) = st.build_proposal(&ctx).unwrap();
            let c = finalization_certificate(&schemes, &b, d);
            st.try_commit_finalization(0, h, d, c).unwrap();
            parent = (View::new(h), d);
            last_d = d;
        }
        assert_eq!(st.finalized_count(), 12);
        assert!(
            st.finalized_digests.len() <= 5,
            "finalized_digests must stay bounded by finalized_log_cap + 1, got {}",
            st.finalized_digests.len()
        );

        // 3. Cold restart restores `finalized_total` to `snap.height` and drops genesis snapshot.
        let snap12 = st.canonical_snapshot();
        let mut restarted = QtnConsensusState::new(template.clone(), schemes[3].clone());
        restarted.restore_checkpoint(last_d, snap12);
        assert_eq!(restarted.finalized_count(), 12);
        assert_eq!(restarted.canonical_snapshot().height, 12);
        assert!(!restarted.snapshots.contains_key(&restarted.genesis_digest));
        assert!(restarted.snapshots.contains_key(&last_d));

        // 4. `pick_sync_peers` chooses multiple distinct peers (never self) and rotates;
        //    `retry_sync_after_bad_batch` clears suppression immediately after a forged batch.
        let peers_a = restarted.pick_sync_peers(Some(&leader));
        assert_eq!(peers_a.len(), 3);
        let self_pk = schemes[3].signing_key().unwrap().public_key();
        assert!(!peers_a.contains(&self_pk));
        restarted.highest_announced_height = 80;
        assert_eq!(restarted.next_sync_request(), Some(13));
        assert_eq!(restarted.next_sync_request(), None, "suppressed while in flight");
        assert_eq!(
            restarted.retry_sync_after_bad_batch(),
            Some(13),
            "bad batch immediately clears suppression for retry against rotated peers"
        );

        // 5. `BatchBuilder` allows a >3 MiB first self-certified block (up to 4 MiB - 256 KiB)
        //    instead of stalling with `None`, while `apply_finalized_batch` rejects oversized counts.
        let mut bb = BatchBuilder::default();
        assert!(!bb.push(b1.clone(), MAX_SYNC_BATCH_HARD_BYTES + 128 * 1024, Some(&[0xAA; 1024])));
        let single = bb.finish().expect("first large self-certified block must not stall");
        assert_eq!(single.blocks.len(), 1);
        let too_many = vec![b1; MAX_SYNC_BATCH_ACCEPT_BLOCKS + 1];
        let err = restarted
            .apply_finalized_batch(too_many, &[])
            .err()
            .expect("oversized batch must be rejected");
        assert!(err.contains("maximum accepted block count"), "{err}");
    }

    #[test]
    fn finalized_batch_preverifies_buffered_children_with_storage_commitments() {
        let runner = deterministic::Runner::seeded(0x51AB_0099);
        runner.start(|context| async move {
            let (template, schemes) = four_validator_setup(0x99);
            let pks: Vec<MlDsa65PublicKey> = schemes
                .iter()
                .map(|s| s.signing_key().unwrap().public_key())
                .collect();
            let (sim_net, oracle) = SimNetwork::new_with_peers(
                context.child("sim_net"),
                SimConfig {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                pks.clone(),
            )
            .await;
            sim_net.start();
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for a in &pks {
                for b in &pks {
                    if a != b {
                        oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                    }
                }
            }

            let quota = Quota::per_second(NZU32!(500));
            let (mut peer0_tx, _peer0_rx) = oracle
                .control(pks[0].clone())
                .register(CH_BACKFILL, quota)
                .await
                .unwrap();
            let (val3_tx, val3_rx) = oracle
                .control(pks[3].clone())
                .register(CH_BACKFILL, quota)
                .await
                .unwrap();

            // Producer (validator 0) builds blocks 1..=4 with REAL QtnStorageEngine commitments.
            let mut prod_store =
                QtnStorageEngine::open_simulation(context.child("prod_store"), "prod")
                    .await
                    .unwrap();
            let genesis_chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            prod_store
                .seed_genesis_if_empty(&genesis_chain, digest_bytes(&template.genesis_digest()))
                .await
                .unwrap();
            let mut prod_state = QtnConsensusState::new(template.clone(), schemes[0].clone());
            let mut parent = (View::new(0), template.genesis_digest());
            let mut blocks = Vec::new();
            let mut digests = Vec::new();
            let mut certs = Vec::new();
            for h in 1..=4u64 {
                let ctx = SimplexContext {
                    round: Round::new(Epoch::new(0), View::new(h)),
                    leader: pks[0].clone(),
                    parent,
                };
                let pending = prod_state.prepare_proposal(&ctx).unwrap();
                let (tok, commitments) = prod_store
                    .prepare_speculative_block(
                        digest_bytes(&parent.1),
                        h,
                        pending.prepared.state_delta(),
                    )
                    .await
                    .unwrap();
                let (d, blk, hdr) = prod_state
                    .finish_proposal(&ctx, pending, Some(commitments))
                    .unwrap();
                prod_store
                    .register_speculative_block(tok, digest_bytes(&d), hdr)
                    .unwrap();
                let cert = finalization_certificate(&schemes, &blk, d);
                let committed = prod_state
                    .try_commit_finalization(0, h, d, cert.clone())
                    .unwrap();
                let (entry, delta) = committed.into_iter().next().unwrap();
                let sb = cbor2::to_canonical_vec(&entry.simplex_block).unwrap();
                prod_store
                    .commit_block(
                        crate::storage_engine::FinalizedBlockArchive {
                            ledger_block: &entry.ledger_block,
                            simplex_digest: digest_bytes(&entry.digest),
                            simplex_block: &sb,
                            certificate: &entry.encoded_certificate,
                            certified_digest: digest_bytes(&entry.certified_digest),
                        },
                        &delta,
                    )
                    .await
                    .unwrap();
                parent = (View::new(h), d);
                blocks.push(blk);
                digests.push(d);
                certs.push(cert);
            }

            // Catching-up validator 3 runs with REAL storage commitments (`use_storage_commitments == true`).
            let val3_state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                schemes[3].clone(),
            )));
            let val3_store =
                QtnStorageEngine::open_simulation(context.child("val3_store"), "val3")
                    .await
                    .unwrap();
            let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();
            spawn_qmdb_committer(
                context.child("val3_committer"),
                val3_store,
                Arc::clone(&val3_state),
                archive_rx,
            );
            let mut val3_auto =
                QtnSimplexAutomaton::new(Arc::clone(&val3_state), val3_tx, Some(archive_tx));
            spawn_backfill_actor(context.child("val3_backfill"), val3_auto.clone(), val3_rx);

            // Buffer Block #4 + a pending verify(ctx4, d4) BEFORE blocks 1..=3 arrive!
            let ctx4 = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(4)),
                leader: pks[0].clone(),
                parent: (View::new(3), digests[2]),
            };
            let verify_rx = val3_auto.verify(ctx4, digests[3]).await;
            let announce4 = cbor2::to_canonical_vec(&QtnBackfillMessage::AnnounceBlock {
                block: blocks[3].clone(),
            })
            .unwrap();
            let _ = peer0_tx.send(Recipients::One(pks[3].clone()), IoBuf::from(announce4), true);
            context.sleep(Duration::from_millis(30)).await;

            // Now deliver FinalizedBatch([1, 2, 3])! Block #4 MUST be preverified with real
            // QtnStorageEngine commitments before cascade answers `verify_rx`.
            let batch123 = cbor2::to_canonical_vec(&QtnBackfillMessage::FinalizedBatch {
                blocks: blocks[0..3].to_vec(),
                certificate: ByteBuf::from(certs[2].encode().to_vec()),
                auth: None,
            })
            .unwrap();
            let _ = peer0_tx.send(Recipients::One(pks[3].clone()), IoBuf::from(batch123), true);

            let verified = verify_rx.await.expect("verify_rx must be answered");
            assert!(
                verified,
                "buffered child block #4 must verify cleanly with QtnStorageEngine commitments after FinalizedBatch([1..=3])"
            );
            assert_eq!(val3_state.lock().unwrap().canonical_snapshot().height, 3);
            assert!(val3_state
                .lock()
                .unwrap()
                .verified_blocks
                .contains_key(&digests[3]));
        });
    }

    #[test]
    fn wave_l1_3_hot_auth_pruning_landmark_wots_stark_and_cold_catchup_from_genesis() {
        use crate::pq_transport::CH_LANDMARK_WOTS;
        let runner = deterministic::Runner::seeded(0x51AB_3133);
        runner.start(|context| async move {
            let (template, schemes) = four_validator_setup(0x77);
            let pks: Vec<MlDsa65PublicKey> = schemes
                .iter()
                .map(|s| s.signing_key().unwrap().public_key())
                .collect();
            let (sim_net, oracle) = SimNetwork::new_with_peers(
                context.child("sim_net"),
                SimConfig {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                pks.clone(),
            )
            .await;
            sim_net.start();
            let link = Link {
                latency: Duration::from_millis(2),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for a in &pks {
                for b in &pks {
                    if a != b {
                        oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                    }
                }
            }

            let quota = Quota::per_second(NZU32!(500));
            let (val0_bf_tx, val0_bf_rx) = oracle
                .control(pks[0].clone())
                .register(CH_BACKFILL, quota)
                .await
                .unwrap();
            let (val3_bf_tx, val3_bf_rx) = oracle
                .control(pks[3].clone())
                .register(CH_BACKFILL, quota)
                .await
                .unwrap();

            // Build 4-validator 2,048-slot WOTS epoch trees and spawn `CH_LANDMARK_WOTS` actors on validators 0..3!
            let mut wots_seeds = Vec::new();
            let mut wots_roots = Vec::new();
            for vid in 0..4u32 {
                let mut seed = [0u8; 32];
                seed[0..4].copy_from_slice(&vid.to_le_bytes());
                seed[31] = 0xC3;
                let tree = qtn_zk::ValidatorWotsEpochTree::build_from_seed(
                    &seed,
                    vid,
                    0,
                    qtn_zk::WOTS_SLOT_TREE_DEPTH,
                )
                .unwrap();
                wots_roots.push(tree.wots_epoch_root);
                wots_seeds.push(seed);
            }
            let wots_cfgs: Vec<LandmarkWotsNodeConfig> = (0..4u32)
                .map(|vid| {
                    LandmarkWotsNodeConfig::build_for_epoch(
                        vid,
                        0,
                        wots_seeds[vid as usize],
                        wots_roots.clone(),
                        3,
                    )
                    .unwrap()
                })
                .collect();
            let pinned_wots_root = wots_cfgs[0].wots_validator_set_root;

            // Boot Validator 0 with real `QtnStorageEngine` + `spawn_qmdb_committer` + `spawn_backfill_actor` + `spawn_landmark_wots_actor`.
            let val0_state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                schemes[0].clone(),
            )));
            val0_state.lock().unwrap().set_finalized_log_cap(2);
            let val0_store =
                QtnStorageEngine::open_simulation(context.child("val0_store"), "val0")
                    .await
                    .unwrap();
            let (val0_arch_tx, val0_arch_rx) = futures::channel::mpsc::unbounded();
            spawn_qmdb_committer(
                context.child("val0_committer"),
                val0_store,
                Arc::clone(&val0_state),
                val0_arch_rx,
            );
            let val0_auto = QtnSimplexAutomaton::new(
                Arc::clone(&val0_state),
                val0_bf_tx,
                Some(val0_arch_tx.clone()),
            );
            spawn_backfill_actor(context.child("val0_bf"), val0_auto.clone(), val0_bf_rx);

            let (w0_tx, w0_rx) = oracle
                .control(pks[0].clone())
                .register(CH_LANDMARK_WOTS, quota)
                .await
                .unwrap();
            let (mut w1_tx, _w1_rx) = oracle
                .control(pks[1].clone())
                .register(CH_LANDMARK_WOTS, quota)
                .await
                .unwrap();
            let (mut w2_tx, _w2_rx) = oracle
                .control(pks[2].clone())
                .register(CH_LANDMARK_WOTS, quota)
                .await
                .unwrap();
            // Run the backup prover (WOTS index 2 for landmark 1) on the source.
            spawn_landmark_wots_actor(
                context.child("val0_wots"),
                wots_cfgs[2].clone(),
                Arc::clone(&val0_state),
                val0_arch_tx.clone(),
                w0_tx,
                w0_rx,
            );

            // Prepare a funded user Passkey transaction (`BurnQtnForGas` + `AnchorTimestampDigest`) so cold blocks carry real 3.3 KB PQ witnesses!
            let sender_sk = schemes[0].signing_key().unwrap().clone();
            let (_, fips_sk) = <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(
                sender_sk.seed_bytes(),
            );
            let sender_acct = *template.validator_accounts.get(&pks[0]).unwrap();
            let tsa_digest_5 = [0x55; 32];
            let burn_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
                &template.chain_id,
                sender_acct,
                "val-0",
                1,
                qtn_core::chain_kernel::SystemPrimitivePayload::BurnQtnForGas {
                    recipient: sender_acct,
                    gas_amount: 10,
                    max_burn_uqtn: 50 * qtn_core::chain_kernel::MICRO_QTN,
                },
                Some(&fips_sk),
                None,
            );
            let tsa_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
                &template.chain_id,
                sender_acct,
                "val-0",
                2,
                qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new(tsa_digest_5),
                },
                Some(&fips_sk),
                None,
            );

            // Finalize 35 blocks on Validator 0 (crossing Landmark #1 at height 30!).
            let mut parent = (View::new(0), template.genesis_digest());
            let mut blk35 = None;
            for h in 1..=35u64 {
                if h == 4 {
                    val0_state.lock().unwrap().submit_tx(burn_tx.clone());
                } else if h == 5 {
                    val0_state.lock().unwrap().submit_tx(tsa_tx.clone());
                }
                let ctx = SimplexContext {
                    round: Round::new(Epoch::new(0), View::new(h)),
                    leader: pks[0].clone(),
                    parent,
                };
                let pending = val0_state.lock().unwrap().prepare_proposal(&ctx).unwrap();
                let (tok, commitments) = val0_auto
                    .speculative_prepare_on_store(
                        digest_bytes(&parent.1),
                        h,
                        pending.prepared.state_delta().clone(),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                let (d, blk, hdr) = val0_state
                    .lock()
                    .unwrap()
                    .finish_proposal(&ctx, pending, Some(commitments))
                    .unwrap();
                val0_auto.speculative_register_on_store(tok, digest_bytes(&d), hdr);
                let cert = finalization_certificate(&schemes, &blk, d);
                let committed = val0_state
                    .lock()
                    .unwrap()
                    .try_commit_finalization(0, h, d, cert)
                    .unwrap();
                val0_auto.push_commits(committed);
                // Wait for committer to commit height `h` so next block's speculative prepare sees committed parent.
                loop {
                    if val0_state
                        .lock()
                        .unwrap()
                        .last_storage_commit
                        .as_ref()
                        .is_some_and(|s| s.height >= h)
                    {
                        break;
                    }
                    context.sleep(Duration::from_millis(2)).await;
                }
                if h == 35 {
                    blk35 = Some(blk);
                }
                parent = (View::new(h), d);
            }

            // Verify Landmark #1 (`tree_size = 30`) was automatically created and persisted!
            let landmarks = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
                .await
                .unwrap();
            assert_eq!(landmarks.len(), 1);
            assert_eq!(landmarks[0].landmark_id, 1);
            assert_eq!(landmarks[0].tree_size, 30);

            // Physically prune per-block `MlDsa65Certificate`s and `DetachedWitnessBundle`s below height 31!
            let pruned_cutoff = query_archive(Some(&val0_arch_tx), |tx| {
                ArchiveRequest::PruneHotAuthUpTo(35, tx)
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                pruned_cutoff, 31,
                "PruneHotAuthUpTo(35) must clamp safely to max_landmark_covered_height + 1 (31)"
            );
            let info5 = query_archive(Some(&val0_arch_tx), |tx| ArchiveRequest::Info(5, tx))
                .await
                .unwrap();
            assert!(
                info5.encoded_certificate.is_empty(),
                "pruned block #5 must have 0-byte certificate"
            );
            assert!(
                info5.simplex_block.detached_witnesses.is_none(),
                "pruned block #5 must be witness-free"
            );

            // Also test upgrading Landmark #1 to a 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK over `CH_LANDMARK_WOTS`!
            let pinned_wots_merkle_root = wots_cfgs[0].wots_validator_merkle_root;
            let lm1 = &landmarks[0];
            let ckpt_digest = qtn_zk::compute_landmark_checkpoint_digest(
                &lm1.header.chain_id,
                lm1.epoch,
                lm1.landmark_id,
                lm1.epoch_landmark_idx,
                lm1.tree_size,
                &lm1.header.simplex_digest(),
                &lm1.post_header_log_root,
                &lm1.header.state_root,
                &lm1.header.ct_mmb_root,
                &lm1.header.latest_strong_beacon,
                &pinned_wots_merkle_root,
            );
            let (salt, _) = qtn_zk::find_target_sum_salt(&ckpt_digest, &pinned_wots_merkle_root);
            let shares: Vec<qtn_zk::LandmarkWotsShare> = (0..2usize)
                .map(|vid| {
                    wots_cfgs[vid]
                        .local_tree
                        .sign_landmark_share(
                            &wots_seeds[vid],
                            1,
                            lm1.epoch_landmark_idx,
                            lm1.tree_size,
                            &ckpt_digest,
                            &pinned_wots_merkle_root,
                            salt,
                        )
                        .unwrap()
                })
                .collect();
            let stmt = qtn_zk::FinalityCheckpointStatement {
                checkpoint_slot: qtn_zk::landmark_checkpoint_slot(0, 0),
                quorum_threshold: 3,
                tree_depth: 2,
                checkpoint_digest: ByteArray::new(ckpt_digest),
                validator_set_root: ByteArray::new(pinned_wots_merkle_root),
                slot_tree_depth: qtn_zk::WOTS_SLOT_TREE_DEPTH,
                epoch_landmark_idx: 0,
                validator_count: 4,
            };
            // An unsuccessful upgrade must leave the fallback timer active.
            let early = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::StarkReady {
                landmark_id: 1,
                statement: stmt,
                stark_proof: ByteBuf::new(),
            }).unwrap();
            let _ = w1_tx.send(Recipients::One(pks[0].clone()), IoBuf::from(early), true);
            for (share, tx) in shares.into_iter().zip([&mut w1_tx, &mut w2_tx]) {
                let wire = cbor2::to_canonical_vec(&LandmarkWotsWireMessage::Share { share }).unwrap();
                let _ = tx.send(Recipients::One(pks[0].clone()), IoBuf::from(wire), true);
            }
            context.sleep(Duration::from_secs(5)).await;
            for _ in 0..50 {
                let lms = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
                    .await
                    .unwrap();
                if matches!(lms[0].auth, L1LandmarkAuthProof::Stark { .. }) {
                    break;
                }
                context.sleep(Duration::from_millis(5)).await;
            }
            let upgraded_lms = query_archive(Some(&val0_arch_tx), ArchiveRequest::GetLandmarks)
                .await
                .unwrap();
            assert!(
                matches!(upgraded_lms[0].auth, L1LandmarkAuthProof::Stark { .. }),
                "Landmark #1 must upgrade cleanly to 58-query FinalityAggregateAir STARK"
            );
            let lm = &upgraded_lms[0];
            let roster = val0_state.lock().unwrap().validator_pks_sorted();
            assert!(qtn_core::light_client::verify_l1_landmark_record(
                lm, Some(&roster), None,
            ).is_err());
            // Light client with ONLY the 32-byte `pinned_wots_root` (`validator_pks == None`) verifies!
            qtn_core::light_client::verify_l1_landmark_record(lm, None, Some(&pinned_wots_root))
                .unwrap();
            // Duplicate `UpgradeLandmarkStark` is write-once (`Ok(false)`) and must not re-append.
            if let L1LandmarkAuthProof::Stark {
                ref statement,
                ref stark_proof,
            } = lm.auth
            {
                let dup = query_archive(Some(&val0_arch_tx), |reply| {
                    ArchiveRequest::UpgradeLandmarkStark {
                        landmark_id: 1,
                        statement: statement.clone(),
                        stark_proof: stark_proof.clone().into_vec(),
                        reply,
                    }
                })
                .await
                .unwrap();
                assert_eq!(
                    dup,
                    Ok(false),
                    "duplicate STARK upgrade must short-circuit without re-appending to landmark_journal"
                );
            }
            // Lying about `validator_count` (`3` instead of `4`) to downgrade quorum fails the 32B anchor pin!
            let mut downgraded_count = lm.clone();
            if let L1LandmarkAuthProof::Stark { statement, .. } = &mut downgraded_count.auth {
                statement.validator_count = 3;
            }
            assert_eq!(
                qtn_core::light_client::verify_l1_landmark_record(
                    &downgraded_count,
                    None,
                    Some(&pinned_wots_root),
                )
                .unwrap_err(),
                "L1_LANDMARK_UNTRUSTED_WOTS_VALIDATOR_SET_ROOT"
            );
            let mut wrong_quorum = lm.clone();
            if let L1LandmarkAuthProof::Stark { statement, .. } = &mut wrong_quorum.auth {
                statement.quorum_threshold = 1;
            }
            assert_eq!(
                qtn_core::light_client::verify_l1_landmark_record(
                    &wrong_quorum, Some(&roster), Some(&pinned_wots_root),
                ).unwrap_err(),
                "L1_LANDMARK_INVALID_QUORUM"
            );

            // Non-power-of-two validator set (`n = 5`, `quorum = 4`, `tree_depth = 3`, `capacity = 8`)
            // MUST verify cleanly when a light client pins ONLY the 32-byte `wots_validator_set_root` (`validator_pks = None`)!
            {
                let mut roots5 = Vec::with_capacity(5);
                let mut seeds5 = Vec::with_capacity(5);
                let mut trees5 = Vec::with_capacity(5);
                for vid in 0..5u32 {
                    let seed = [0x90 + vid as u8; 32];
                    let tree = qtn_zk::ValidatorWotsEpochTree::build_from_seed(
                        &seed,
                        vid,
                        0,
                        qtn_zk::WOTS_SLOT_TREE_DEPTH,
                    )
                    .unwrap();
                    roots5.push(tree.wots_epoch_root);
                    seeds5.push(seed);
                    trees5.push(tree);
                }
                let cfg5 =
                    LandmarkWotsNodeConfig::build_for_epoch(0, 0, seeds5[0], roots5.clone(), 4)
                        .unwrap();
                assert_eq!(cfg5.val_tree_depth, 3);
                let ckpt5 = qtn_zk::compute_landmark_checkpoint_digest(
                    &lm.header.chain_id,
                    lm.epoch,
                    lm.landmark_id,
                    lm.epoch_landmark_idx,
                    lm.tree_size,
                    &lm.header.simplex_digest(),
                    &lm.post_header_log_root,
                    &lm.header.state_root,
                    &lm.header.ct_mmb_root,
                    &lm.header.latest_strong_beacon,
                    &cfg5.wots_validator_merkle_root,
                );
                let (salt5, _) =
                    qtn_zk::find_target_sum_salt(&ckpt5, &cfg5.wots_validator_merkle_root);
                let shares5: Vec<_> = [0usize, 1, 3, 4]
                    .into_iter()
                    .map(|vid| {
                        trees5[vid]
                            .sign_landmark_share(
                                &seeds5[vid],
                                lm.landmark_id,
                                lm.epoch_landmark_idx,
                                lm.tree_size,
                                &ckpt5,
                                &cfg5.wots_validator_merkle_root,
                                salt5,
                            )
                            .unwrap()
                    })
                    .collect();
                let stmt5 = qtn_zk::FinalityCheckpointStatement {
                    checkpoint_slot: qtn_zk::landmark_checkpoint_slot(0, 0),
                    quorum_threshold: 4,
                    tree_depth: 3,
                    checkpoint_digest: ByteArray::new(ckpt5),
                    validator_set_root: ByteArray::new(cfg5.wots_validator_merkle_root),
                    slot_tree_depth: qtn_zk::WOTS_SLOT_TREE_DEPTH,
                    epoch_landmark_idx: 0,
                    validator_count: 5,
                };
                let proof5 =
                    qtn_zk::prove_landmark_finality_aggregate(&stmt5, &roots5, &shares5, salt5)
                        .unwrap();
                let mut lm5 = lm.clone();
                lm5.auth = L1LandmarkAuthProof::Stark {
                    statement: stmt5,
                    stark_proof: ByteBuf::from(proof5),
                };
                let anchor5 = qtn_core::light_client::verify_l1_landmark_record(
                    &lm5,
                    None,
                    Some(&cfg5.wots_validator_set_root),
                )
                .expect("5-validator STARK landmark must verify with only 32B pinned WOTS anchor");
                assert_eq!(anchor5.tree_size, lm.tree_size);
            }
            let (_, path, _) = query_archive(Some(&val0_arch_tx), |reply| {
                ArchiveRequest::ResolveLandmarkAuth {
                    target_height: lm.tree_size, known_landmark_id: None, reply,
                }
            }).await.unwrap();
            lm.verify_header_inclusion(&lm.header, &path).unwrap();

            // Now boot a fresh Validator 3 at height 0 (with `pinned_wots_root`) and trigger catch-up from Validator 0!
            let val3_state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                schemes[3].clone(),
            )));
            val3_state
                .lock()
                .unwrap()
                .set_wots_validator_set_root(pinned_wots_root);
            let val3_store =
                QtnStorageEngine::open_simulation(context.child("val3_store"), "val3")
                    .await
                    .unwrap();
            let (val3_arch_tx, val3_arch_rx) = futures::channel::mpsc::unbounded();
            spawn_qmdb_committer(
                context.child("val3_committer"),
                val3_store,
                Arc::clone(&val3_state),
                val3_arch_rx,
            );
            let val3_auto = QtnSimplexAutomaton::new(
                Arc::clone(&val3_state),
                val3_bf_tx,
                Some(val3_arch_tx.clone()),
            );
            spawn_backfill_actor(context.child("val3_bf"), val3_auto.clone(), val3_bf_rx);

            // Announce block #35 (> MAX_BACKWARD_WALK_BLOCKS = 32 ahead of 0) so Validator 3 triggers `RequestFinalized`!
            val0_auto.send_backfill(
                Recipients::One(pks[3].clone()),
                &QtnBackfillMessage::AnnounceBlock {
                    block: blk35.unwrap(),
                },
            );

            for _ in 0..120 {
                if val3_state.lock().unwrap().canonical_snapshot().height == 35 {
                    break;
                }
                context.sleep(Duration::from_millis(10)).await;
            }
            let snap0 = val0_state.lock().unwrap().canonical_snapshot();
            let snap3 = val3_state.lock().unwrap().canonical_snapshot();
            assert_eq!(snap3.height, 35, "Validator 3 must catch up across pruned cold blocks 1..=30 and hot blocks 31..=35 without deadlock");
            assert_eq!(
                snap3.last_block_header_hash, snap0.last_block_header_hash,
                "witness-free LandmarkAnchored catch-up must reproduce identical state & header hashes"
            );
            for _ in 0..40 {
                if val3_state
                    .lock()
                    .unwrap()
                    .last_storage_commit
                    .as_ref()
                    .is_some_and(|s| s.height == 35)
                {
                    break;
                }
                context.sleep(Duration::from_millis(5)).await;
            }
            let val3_lms = query_archive(Some(&val3_arch_tx), ArchiveRequest::GetLandmarks)
                .await
                .unwrap();
            assert_eq!(
                val3_lms.len(),
                1,
                "catching-up Validator 3 must also persist verified L1LandmarkRecord #1"
            );
            // A node that caught up from cold history must be able to bootstrap the next node.
            assert!(val3_state.lock().unwrap().finalized_range(1).is_none());
            let relayed = query_archive(Some(&val3_arch_tx), |tx| ArchiveRequest::Range(1, tx))
                .await
                .unwrap();
            assert!(matches!(relayed.auth, Some(BatchFinalityAuth::LandmarkAnchored { .. })));
            assert_eq!(relayed.blocks.last().unwrap().height, 30);
            assert!(!val3_state.lock().unwrap().finalized_range(31).unwrap().certificate.is_empty());
        });
    }

    #[test]
    fn wave_l1_4_primary_backup_silent_dedup_failover_ghost_batch_and_prebuilt_proposal() {
        let runner = deterministic::Runner::seeded(0x51AB_4144);
        runner.start(|context| async move {
            let (mut template, schemes) = four_validator_setup(0x88);
            let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xE4; 32]);
            let alice_pk = alice_sk.public_key();
            let alice_acct = qtn_core::chain_kernel::derive_account_id(
                qtn_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
                alice_pk.as_array(),
                0,
            );
            let mint_rate;
            {
                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                chain
                    .apply_system_op(SystemOp::RegisterAccount {
                        account: alice_acct,
                        add_bond_uqtn: 50 * qtn_core::chain_kernel::MICRO_QTN,
                        add_liquid_uqtn: 50 * qtn_core::chain_kernel::MICRO_QTN,
                        credential: qtn_core::chain_kernel::PasskeyCredential {
                            cred_id: "alice-w4".into(),
                            alg: qtn_core::chain_kernel::CosePasskeyAlg::MlDsa65PostQuantum,
                            public_key_bytes: alice_pk.as_array().to_vec().into(),
                        },
                        derivation_nonce: 0,
                        pq_lock: true,
                    })
                    .unwrap();
                mint_rate = chain.next_block_gas_mint_rate_uqtn();
                template.set_genesis_state_from_chain(&mut chain);
            }

            let participants: Vec<MlDsa65PublicKey> =
                schemes[0].participants().iter().cloned().collect();
            // Align schemes in sorted participant order `0..4` so `schemes_sorted[idx]` has `local_validator_index() == Some(idx as u16)`.
            let schemes_sorted: Vec<MlDsa65SimplexScheme> = participants
                .iter()
                .map(|pk| {
                    schemes
                        .iter()
                        .find(|s| &s.signing_key().unwrap().public_key() == pk)
                        .unwrap()
                        .clone()
                })
                .collect();

            let (sim_net, oracle) = SimNetwork::new_with_peers(
                context.child("sim_net_w4"),
                SimConfig {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(8),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
                participants.clone(),
            )
            .await;
            sim_net.start();
            let link = Link {
                latency: Duration::from_millis(2),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for a in &participants {
                for b in &participants {
                    if a != b {
                        oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
                    }
                }
            }

            let quota = Quota::per_second(NZU32!(500));
            let mut states = Vec::new();
            let mut automatons = Vec::new();
            let mut mb_handles = Vec::new();

            const STORE_LABELS: [&str; 4] = ["w4_store_0", "w4_store_1", "w4_store_2", "w4_store_3"];
            const COMMIT_LABELS: [&str; 4] = [
                "w4_committer_0",
                "w4_committer_1",
                "w4_committer_2",
                "w4_committer_3",
            ];
            const BF_LABELS: [&str; 4] = ["w4_bf_0", "w4_bf_1", "w4_bf_2", "w4_bf_3"];
            const MB_LABELS: [&str; 4] = ["w4_mb_0", "w4_mb_1", "w4_mb_2", "w4_mb_3"];

            for (idx, pk) in participants.iter().enumerate() {
                let st = Arc::new(Mutex::new(QtnConsensusState::new(
                    template.clone(),
                    schemes_sorted[idx].clone(),
                )));
                let store = QtnStorageEngine::open_simulation(
                    context.child(STORE_LABELS[idx]),
                    STORE_LABELS[idx],
                )
                .await
                .unwrap();
                let (arch_tx, arch_rx) = futures::channel::mpsc::unbounded();
                spawn_qmdb_committer(
                    context.child(COMMIT_LABELS[idx]),
                    store,
                    Arc::clone(&st),
                    arch_rx,
                );
                let (bf_tx, bf_rx) = oracle
                    .control(pk.clone())
                    .register(CH_BACKFILL, quota)
                    .await
                    .unwrap();
                let (mb_tx, mb_rx) = oracle
                    .control(pk.clone())
                    .register(crate::pq_transport::CH_MEMPOOL_BATCH, quota)
                    .await
                    .unwrap();
                let auto = QtnSimplexAutomaton::new(Arc::clone(&st), bf_tx, Some(arch_tx));
                spawn_backfill_actor(context.child(BF_LABELS[idx]), auto.clone(), bf_rx);
                let mb_h = spawn_micro_batch_actor(
                    context.child(MB_LABELS[idx]),
                    Arc::clone(&st),
                    mb_tx,
                    mb_rx,
                );
                states.push(st);
                automatons.push(auto);
                mb_handles.push(Some(mb_h));
            }

            let alice_fips_sk =
                fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
            let tx1 = qtn_core::chain_kernel::sign_passkey_tx(
                alice_acct,
                "alice-w4",
                1,
                qtn_core::chain_kernel::SystemPrimitivePayload::BurnQtnForGas {
                    recipient: alice_acct,
                    gas_amount: 10,
                    max_burn_uqtn: 15 * mint_rate,
                },
                Some(&alice_fips_sk),
                None,
            );
            let tx1_id = tx1.signing_digest();
            let (primary, backup) = primary_backup_validators_for_sender(&alice_acct, 4);
            assert_ne!(primary, backup);

            // 1. Healthy primary + backup dual-delivery: primary broadcasts in ~50 ms; backup
            //    observes within 250 ms and performs ZERO duplicate broadcasts!
            states[primary].lock().unwrap().submit_tx(tx1.clone());
            states[backup].lock().unwrap().submit_tx(tx1.clone());
            // Fetch traffic arrives more often than the flush interval.
            let store = states[primary].lock().unwrap().batch_store.clone();
            let requester = store.lock().unwrap().requester.clone().unwrap();
            for _ in 0..16 {
                requester.unbounded_send((
                    vec![],
                    MicroBatchWireMessage::RequestMicroBatch {
                        origin_validator_idx: primary as u16,
                        batch_digest: ByteArray::new([0xEE; 32]),
                    },
                )).unwrap();
                context.sleep(Duration::from_millis(20)).await;
            }

            for idx in 0..4 {
                let has_tx1 = states[idx]
                    .lock()
                    .unwrap()
                    .batch_store
                    .lock()
                    .unwrap()
                    .has_observed_tx(&tx1_id);
                assert!(has_tx1, "validator {idx} must observe tx1 via CH_MEMPOOL_BATCH");
            }
            {
                let bs_primary = states[primary].lock().unwrap().batch_store.clone();
                let bs_backup = states[backup].lock().unwrap().batch_store.clone();
                assert_eq!(bs_primary.lock().unwrap().broadcast_count, 1);
                assert!(
                    bs_backup.lock().unwrap().backup_silent_dedup_count >= 1,
                    "backup validator must silently deduplicate primary's micro-batch"
                );
                assert_eq!(
                    bs_backup.lock().unwrap().backup_failover_broadcast_count,
                    0,
                    "backup validator must emit 0 duplicate broadcasts when primary is healthy"
                );
                assert_eq!(bs_backup.lock().unwrap().broadcast_count, 0);
            }

            // 2. Crash/partition primary's micro-batch actor: backup automatically takes over
            //    after 250 ms (`backup_failover_broadcast_count == 1`)!
            if let Some(h) = mb_handles[primary].take() {
                h.abort();
            }
            let tx2 = qtn_core::chain_kernel::sign_passkey_tx(
                alice_acct,
                "alice-w4",
                2,
                qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new([0x44; 32]),
                },
                Some(&alice_fips_sk),
                None,
            );
            let tx2_id = tx2.signing_digest();
            states[backup].lock().unwrap().submit_tx(tx2.clone());
            context.sleep(Duration::from_millis(340)).await;

            {
                let bs_backup = states[backup].lock().unwrap().batch_store.clone();
                assert_eq!(
                    bs_backup.lock().unwrap().backup_failover_broadcast_count,
                    1,
                    "backup validator must broadcast failover MicroBatch after 250 ms primary silence"
                );
            }
            for idx in 0..4 {
                if idx == primary {
                    continue;
                }
                let has_tx2 = states[idx]
                    .lock()
                    .unwrap()
                    .batch_store
                    .lock()
                    .unwrap()
                    .has_observed_tx(&tx2_id);
                assert!(has_tx2, "live validator {idx} must receive backup failover MicroBatch");
            }

            // 3. Propose Block #1 via `Automaton::propose` on the scheduled view-1 leader!
            let leader1_idx = (0..4usize)
                .find(|&i| {
                    states[i]
                        .lock()
                        .unwrap()
                        .is_local_round_robin_leader(0, 1)
                        .is_some()
                })
                .expect("view 1 must have a unique RoundRobin leader");
            // Ensure leader1 also has tx1 & tx2 if leader1 == primary (whose mb actor was aborted before tx2):
            states[leader1_idx].lock().unwrap().submit_tx(tx2.clone());
            let genesis_d = states[leader1_idx].lock().unwrap().genesis_digest;
            let ctx1 = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(1)),
                leader: participants[leader1_idx].clone(),
                parent: (View::new(0), genesis_d),
            };
            let prop1_rx = automatons[leader1_idx].propose(ctx1.clone()).await;
            let d1 = prop1_rx.await.unwrap();
            let blk1 = states[leader1_idx]
                .lock()
                .unwrap()
                .block_by_digest(&d1)
                .expect("block #1 cached on proposer");
            assert_eq!(blk1.canonical_txs.len(), 2);

            // Verify `CompactProposal` compresses the 2-PQ-tx block from >7 KB to <1.2 KB and reconstructs byte-for-byte!
            let full_cbor = cbor2::to_canonical_vec(&blk1).unwrap();
            let compact1 = {
                let bs_arc = states[backup].lock().unwrap().batch_store.clone();
                let bs = bs_arc.lock().unwrap();
                CompactProposal::from_block_and_store(&blk1, &bs)
                    .expect("CompactProposal built from VerifiedBatchStore")
            };
            let compact_cbor = cbor2::to_canonical_vec(&compact1).unwrap();
            assert!(
                full_cbor.len() > 6_500 && compact_cbor.len() < 1_500,
                "CompactProposal must compress full PQ block ({} B) below 1.5 KB (got {} B)",
                full_cbor.len(),
                compact_cbor.len()
            );
            {
                let bs_arc = states[backup].lock().unwrap().batch_store.clone();
                let bs = bs_arc.lock().unwrap();
                let rebuilt = compact1
                    .try_assemble_block(&bs, &participants)
                    .unwrap()
                    .expect("all batch slices present");
                assert_eq!(
                    cbor2::to_canonical_vec(&rebuilt).unwrap(),
                    full_cbor,
                    "CompactProposal::try_assemble_block must reconstruct QtnSimplexBlock byte-for-byte"
                );
            }

            // 4. Byzantine Ghost-Batch HoL test + Next-Leader Vote-Window Prebuild (`§6.3`):
            //    Find the RoundRobin leader for `view = 2`!
            let leader2_idx = (0..4usize)
                .find(|&i| {
                    states[i]
                        .lock()
                        .unwrap()
                        .is_local_round_robin_leader(0, 2)
                        .is_some()
                })
                .expect("view 2 must have a unique RoundRobin leader");
            // Ensure leader2 has observed both micro-batches (if leader2 == primary, copy tx2 batch into its store):
            if leader2_idx == primary {
                let backup_batches: Vec<MicroBatch> = {
                    let bs_arc = states[backup].lock().unwrap().batch_store.clone();
                    let bs = bs_arc.lock().unwrap();
                    bs.batches.values().map(|e| e.batch.clone()).collect()
                };
                let bs_arc = states[leader2_idx].lock().unwrap().batch_store.clone();
                let mut bs = bs_arc.lock().unwrap();
                for b in backup_batches {
                    bs.insert_verified_batch(b);
                }
            }

            // Inject a Byzantine `AnnounceCompactProposal` referencing a non-existent ghost `batch_digest`
            // directly to `leader2`, immediately followed by the legitimate `CompactProposal` for Block #1!
            let mut ghost_proposal = compact1.clone();
            ghost_proposal.header.view = 99;
            ghost_proposal.batch_slices[0].batch_digest = ByteArray::new([0xEE; 32]);
            let sender_idx = (leader2_idx + 1) % 4;
            automatons[sender_idx].send_backfill(
                Recipients::One(participants[leader2_idx].clone()),
                &QtnBackfillMessage::AnnounceCompactProposal {
                    proposal: ghost_proposal,
                },
            );
            automatons[sender_idx].send_backfill(
                Recipients::One(participants[leader2_idx].clone()),
                &QtnBackfillMessage::AnnounceCompactProposal {
                    proposal: compact1.clone(),
                },
            );
            // Within just 25 ms (well below the 150-450 ms ghost fetch retries!), `leader2` must have
            // assembled & ingested legitimate Block #1 without head-of-line blocking!
            context.sleep(Duration::from_millis(25)).await;
            assert!(
                states[leader2_idx].lock().unwrap().block_by_digest(&d1).is_some(),
                "legitimate CompactProposal must assemble immediately without HoL blocking behind ghost batch pull"
            );

            // Queue a tx3 in `leader2`'s mempool BEFORE `leader2` verifies Block #1 so `prebuild_next_leader_proposal`
            // pre-executes tx3 during `verify(ctx1, d1)`!
            let tx3 = qtn_core::chain_kernel::sign_passkey_tx(
                alice_acct,
                "alice-w4",
                3,
                qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new([0x55; 32]),
                },
                Some(&alice_fips_sk),
                None,
            );
            states[leader2_idx].lock().unwrap().submit_tx(tx3);

            let mut auto2 = automatons[leader2_idx].clone()
                .with_prebuild_worker(context.child("prebuild"));
            let ver1_rx = auto2.verify(ctx1.clone(), d1).await;
            assert!(ver1_rx.await.unwrap(), "leader2 must verify Block #1");
            context.sleep(Duration::from_millis(10)).await;

            // Now trigger `propose` for `view = 2` on `leader2` — must hit `PrebuiltNextProposal` in ~0 ms!
            let ctx2 = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(2)),
                leader: participants[leader2_idx].clone(),
                parent: (View::new(1), d1),
            };
            let prop2_rx = auto2.propose(ctx2.clone()).await;
            let d2 = prop2_rx.await.unwrap();
            assert_eq!(
                auto2.prebuilt_proposal_hits(),
                1,
                "next-leader Automaton::propose must hit prebuilt vote-window proposal"
            );
            let blk2 = states[leader2_idx]
                .lock()
                .unwrap()
                .block_by_digest(&d2)
                .expect("prebuilt Block #2 registered");
            assert_eq!(blk2.height, 2);
            assert_eq!(blk2.canonical_txs.len(), 1);

            // Also verify clean SpeculativeDiscard on view skip (prebuild for view 3, then propose on view 7):
            let leader3_idx = (0..4usize)
                .find(|&i| {
                    states[i]
                        .lock()
                        .unwrap()
                        .is_local_round_robin_leader(0, 3)
                        .is_some()
                })
                .unwrap();
            if leader3_idx != leader2_idx {
                automatons[leader2_idx].send_backfill(
                    Recipients::One(participants[leader3_idx].clone()),
                    &QtnBackfillMessage::AnnounceBlock { block: blk1.clone() },
                );
                automatons[leader2_idx].send_backfill(
                    Recipients::One(participants[leader3_idx].clone()),
                    &QtnBackfillMessage::AnnounceBlock { block: blk2.clone() },
                );
                context.sleep(Duration::from_millis(30)).await;
            }
            assert!(
                automatons[leader3_idx]
                    .prebuild_next_leader_proposal(0, 2, d2)
                    .await,
                "scheduled view-3 leader must prebuild proposal on parent view 2"
            );
            let mut auto3 = automatons[leader3_idx].clone();
            let skipped_ctx = SimplexContext {
                round: Round::new(Epoch::new(0), View::new(7)),
                leader: participants[leader3_idx].clone(),
                parent: (View::new(2), d2),
            };
            let d_skipped = auto3.propose(skipped_ctx).await.await.unwrap();
            assert_eq!(
                auto3.prebuilt_proposal_hits(),
                0,
                "skipped view must discard stale prebuilt proposal and build fresh proposal cleanly"
            );
            assert!(states[leader3_idx]
                .lock()
                .unwrap()
                .block_by_digest(&d_skipped)
                .is_some());
        });
    }
}
