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
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, FinalizedBlockArchive,
    QtnStorageEngine, StorageCommitSummary,
};
use cbor2::Cbor;
use commonware_actor::Feedback;
use commonware_codec::{Decode, Encode};
use commonware_consensus::{
    simplex::{
        self,
        elector::RoundRobin,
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
    block::{verify_block_body_and_invariants, FinalizedPublicBlock},
    chain_kernel::{
        ChainLedgerSnapshot, ExternalBlockCommitments, PasskeyAccountState, PreparedSimplexBlock,
        QuantumTrustChain, SignedPasskeyTx, StateDelta,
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
use std::sync::{Arc, Mutex};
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

/// Upper bound on pending transactions buffered in the local validator mempool.
pub const MAX_MEMPOOL_TXS: usize = 4_096;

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

/// Canonical CBOR block proposal ordered by Commonware `simplex` and replicated over `CH_BACKFILL`.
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
}

impl QtnSimplexBlock {
    /// Deterministic SHA-256 commitment used as the Commonware `simplex` payload digest.
    pub fn digest(&self) -> Sha256Digest {
        let bytes = cbor2::to_canonical_vec(self).expect("QtnSimplexBlock canonical CBOR");
        Sha256::hash(&[b"QTN-SIMPLEX-BLOCK-V1|", &bytes])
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
    /// Consecutive finalized blocks answering `RequestFinalized`. `certificate` is the encoded
    /// Simplex finalization of the last block, which commits to the others through their parent
    /// digests.
    FinalizedBatch {
        #[cbor(key = 4)]
        blocks: Vec<QtnSimplexBlock>,
        #[cbor(key = 5)]
        certificate: ByteBuf,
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

/// Consecutive finalized blocks ending at a block finalized by its own `certificate`.
#[derive(Clone, Debug)]
pub struct FinalizedRange {
    pub blocks: Vec<QtnSimplexBlock>,
    pub certificate: Vec<u8>,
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
}

pub(crate) fn digest_bytes(digest: &Sha256Digest) -> [u8; 32] {
    digest.as_ref().try_into().expect("32-byte digest")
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
    /// Local monotonic receipt instant for each verified/finalized parent block (`R2-TB-07`:
    /// anchors proposal pacing to local arrival time so a `+4.9s` forward-skewed Byzantine parent
    /// cannot stall the next honest leader past `leader_timeout`).
    parent_received_instant: BTreeMap<Sha256Digest, std::time::Instant>,
}

fn transient_proposal_error(err: &str) -> bool {
    [
        "BLOCK_GAS_LIMIT_EXCEEDED",
        "GAS_WINDOW_MINT_CAP_EXCEEDED",
        "BLOCK_RATE_LIMITED",
        "SIGNING_DISPUTE_STILL_OPEN",
        "UNBOND_COOLDOWN_ACTIVE",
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
            order_pool: BTreeMap::new(),
            mempool_seen: BTreeSet::new(),
            finalized_log: Vec::new(),
            finalized_log_cap: MAX_FINALIZED_LOG_ENTRIES,
            finalized_total: 0,
            finalized_digests: BTreeSet::new(),
            tip_digest: genesis_digest,
            tip_epoch: 0,
            tip_view: 0,
            deferred_finalizations: VecDeque::new(),
            sync_requested: None,
            sync_suppressed: 0,
            sync_peer_cursor: 0,
            highest_announced_height: 0,
            canonical_chain,
            equivocations: Vec::new(),
            finality_waiters: Vec::new(),
            last_storage_commit: None,
            require_external_commitments: false,
            randao_master_seed,
            wall_clock_ms: None,
            parent_received_instant: {
                let mut m = BTreeMap::new();
                m.insert(genesis_digest, std::time::Instant::now());
                m
            },
        }
    }

    /// Enqueues a signed transaction into this validator's local mempool (deduplicated and capped
    /// at [`MAX_MEMPOOL_TXS`]).
    pub fn submit_tx(&mut self, tx: SignedPasskeyTx) -> bool {
        let digest = tx.signing_digest();
        if self.mempool_seen.contains(&digest) || self.mempool.len() >= MAX_MEMPOOL_TXS {
            return false;
        }
        self.mempool_seen.insert(digest);
        self.mempool.push_back(tx);
        true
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
            "vetkd_capacity": self.canonical_chain.threshold_accounting.vetkd_epoch_pool_capacity(vetkd_epoch),
            "vetkd_threshold": vetkd_threshold,
            "vetkd_epoch_remaining_slots": remaining_slots,
            "pending_orders": orders,
        })
    }

    /// `O(log A)` single-account lookup for `/rpc/account/{id}` without cloning `ChainLedgerSnapshot`.
    pub fn account_state(&self, id: AccountId) -> Option<PasskeyAccountState> {
        self.canonical_chain.accounts.get(&id).cloned()
    }

    /// Verifies Passkey signature/nonce/ratchet rules for `tx` against the sender account alone,
    /// avoiding a full `ChainLedgerSnapshot` clone on every `POST /rpc/tx`.
    pub fn verify_passkey_tx(&self, tx: &SignedPasskeyTx) -> Result<(), String> {
        let mut sender_only = BTreeMap::new();
        if let Some(acct) = self.canonical_chain.accounts.get(&tx.sender) {
            sender_only.insert(tx.sender, acct.clone());
        }
        QuantumTrustChain::verify_passkey_auth_on(
            &self.canonical_chain.chain_id,
            &sender_only,
            tx,
        )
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
        self.canonical_chain = restored_chain;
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
                cached.state_delta.clone(),
                cached.ledger_block.header_hash(),
            ));
            cursor = p_next;
        }
        path.reverse();
        let mut undos = Vec::with_capacity(path.len());
        for (delta, hh) in &path {
            match self.canonical_chain.apply_state_delta_reversible(delta, *hh, None) {
                Ok(u) => undos.push(u),
                Err(e) => {
                    for prev_u in undos.into_iter().rev() {
                        let _ = prev_u.rollback(&mut self.canonical_chain);
                    }
                    return Err(e);
                }
            }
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
        chain: &QuantumTrustChain,
        proposer_account: AccountId,
        next_height: u64,
        next_ts: u64,
    ) -> Option<SystemOp> {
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
        if !vetkd_ready {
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
        let ciphertext = qtn_core::pq_vetkd::pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &enforced_scope,
            qtn_core::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
            secret_seed.as_slice(),
            &mut enc_rng,
        );
        Some(SystemOp::SubmitBeaconSeed {
            round: active_round,
            account: proposer_account,
            ciphertext,
        })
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
        } else if self.threshold_pool.len() >= 64 {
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
        if self.order_pool.len() >= 64 {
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
        let parent_digest = context.parent.1;
        let parent_meta = *self.snapshots.get(&parent_digest)?;
        let proposer_account = self.proposer_account_for(&context.leader);
        let next_height = parent_meta.height.saturating_add(1);
        let next_ts = self.next_proposal_timestamp_ms(parent_meta.last_block_timestamp_ms);
        let view_round = context.round.view().get();
        let need_standalone_v8 = !self.require_external_commitments;
        let fallback_entropy = self.fallback_proposal_entropy(
            context.round.epoch().get(),
            view_round,
            &parent_digest,
        );
        let local_randao_seed = Zeroizing::new(*self.randao_master_seed);

        let mut budget = MAX_BACKFILL_MSG_BYTES - 512 * 1024;
        let candidate_batch: Vec<SignedPasskeyTx> = self
            .mempool
            .iter()
            .take(16)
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

        let mut commands: Vec<_> = self.threshold_pool.values().cloned().collect();
        commands.sort_by_key(|cmd| std::cmp::Reverse(cmd.priority()));
        let raw_ops: Vec<SystemOp> = commands
            .into_iter()
            .take(32)
            .map(|command| SystemOp::Threshold { command })
            .chain(
                self.order_pool
                    .values()
                    .take(8)
                    .cloned()
                    .map(|order| SystemOp::EnqueueGatewayOrder { order }),
            )
            .collect();
        let on_finalized_tip = parent_digest == self.tip_digest;

        let (prepared, accepted_txs, permanently_rejected, deferred_digests, stale) = self
            .with_parent_chain(parent_digest, |chain| {
                let randao_pair = chain.accounts.get(&proposer_account).map(|acct| {
                    qtn_core::chain_kernel::derive_randao_step(
                        &local_randao_seed,
                        &chain.chain_id,
                        proposer_account,
                        acct.randao_nonce,
                    )
                });
                let beacon_seed_op = Self::maybe_build_beacon_seed_sysop(
                    &local_randao_seed,
                    chain,
                    proposer_account,
                    next_height,
                    next_ts,
                );

                let mut permanently_rejected = BTreeSet::new();
                let mut deferred_digests = BTreeSet::new();
                let (mut best_prep, accepted_txs) = if candidate_batch.is_empty() {
                    let prep = chain.prepare_simplex_block_speculative_with_randao(
                        proposer_account,
                        next_height,
                        next_ts,
                        view_round,
                        fallback_entropy,
                        randao_pair,
                        Vec::new(),
                        Vec::new(),
                        need_standalone_v8,
                    )?;
                    (prep, Vec::new())
                } else {
                    match chain.prepare_simplex_block_speculative_with_randao(
                        proposer_account,
                        next_height,
                        next_ts,
                        view_round,
                        fallback_entropy,
                        randao_pair,
                        Vec::new(),
                        candidate_batch.clone(),
                        need_standalone_v8,
                    ) {
                        Ok(prep) => (prep, candidate_batch),
                        Err(_) => {
                            let mut accepted_txs = Vec::new();
                            for tx in candidate_batch {
                                let mut combined = accepted_txs.clone();
                                combined.push(tx.clone());
                                match chain.prepare_simplex_block_speculative_with_randao(
                                    proposer_account,
                                    next_height,
                                    next_ts,
                                    view_round,
                                    fallback_entropy,
                                    randao_pair,
                                    Vec::new(),
                                    combined,
                                    false,
                                ) {
                                    Ok(_) => accepted_txs.push(tx),
                                    Err(err) => {
                                        let d = tx.signing_digest();
                                        let expected_nonce = chain
                                            .accounts
                                            .get(&tx.sender)
                                            .map_or(0, |a| a.tx_nonce)
                                            .saturating_add(1);
                                        let is_future_nonce = tx.nonce > expected_nonce;
                                        let is_transient_limit = transient_proposal_error(&err);
                                        if on_finalized_tip
                                            && !is_future_nonce
                                            && !is_transient_limit
                                        {
                                            permanently_rejected.insert(d);
                                        } else {
                                            deferred_digests.insert(d);
                                        }
                                    }
                                }
                            }
                            let prep = chain.prepare_simplex_block_speculative_with_randao(
                                proposer_account,
                                next_height,
                                next_ts,
                                view_round,
                                fallback_entropy,
                                randao_pair,
                                Vec::new(),
                                accepted_txs.clone(),
                                need_standalone_v8,
                            )?;
                            (prep, accepted_txs)
                        }
                    }
                };

                let mut bytes = usize::try_from(
                    cbor2::serialized_size(&accepted_txs).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                let mut candidates = Vec::new();
                for op in beacon_seed_op.into_iter().chain(raw_ops) {
                    let size = usize::try_from(
                        cbor2::serialized_size(&op).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    if bytes + size <= MAX_BACKFILL_MSG_BYTES - 512 * 1024 {
                        bytes += size;
                        candidates.push(op);
                    }
                }
                let mut selected = Vec::new();
                let mut stale = Vec::new();
                let mut work = vec![candidates];
                for _ in 0..work[0].len().saturating_mul(2).saturating_sub(1) {
                    let Some(mut group) = work.pop() else { break };
                    if group.is_empty() {
                        break;
                    }
                    let proposed = selected.iter().chain(&group).cloned().collect();
                    match chain.prepare_simplex_block_speculative_with_randao(
                        proposer_account,
                        next_height,
                        next_ts,
                        view_round,
                        fallback_entropy,
                        randao_pair,
                        proposed,
                        accepted_txs.clone(),
                        need_standalone_v8,
                    ) {
                        Ok(p) => {
                            selected.extend(group);
                            best_prep = p;
                        }
                        Err(_) if group.len() > 1 => {
                            let right = group.split_off(group.len() / 2);
                            work.push(right);
                            work.push(group);
                        }
                        Err(err)
                            if on_finalized_tip && !transient_proposal_error(&err) =>
                        {
                            stale.extend(group);
                        }
                        Err(_) => {}
                    }
                }
                Ok((
                    best_prep,
                    accepted_txs,
                    permanently_rejected,
                    deferred_digests,
                    stale,
                ))
            })
            .ok()?;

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
        for op in stale {
            match op {
                SystemOp::Threshold { command } => {
                    self.threshold_pool.remove(&command.pool_key());
                }
                SystemOp::EnqueueGatewayOrder { order } => {
                    self.order_pool.remove(&order.request.signing_digest());
                }
                _ => {}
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
            system_ops: ledger_block.system_ops.clone(),
            txs: pending.accepted_txs,
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(header_hash),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: state_delta.global_economics.latest_strong_beacon,
            latest_strong_beacon_round: state_delta.global_economics.latest_strong_beacon_round,
            settled_strong_beacon,
            chain_id: self.template.chain_id.clone(),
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

    fn prepare_standalone_verification(
        &mut self,
        block: &QtnSimplexBlock,
        need_standalone_v8: bool,
    ) -> Result<Option<PreparedSimplexBlock>, String> {
        if block.system_ops.iter().any(|op| {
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
            chain.prepare_simplex_block_speculative_with_randao(
                block.proposer_account,
                block.height,
                block.timestamp_unix_ms,
                block.view,
                *block.block_entropy,
                randao_pair,
                block.system_ops.clone(),
                block.txs.clone(),
                need_standalone_v8,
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
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(digest);
        }
        if self.require_external_commitments {
            return Err(
                "SIMPLEX_VERIFY: external storage commitments required (block not preverified)"
                    .into(),
            );
        }
        let Some(prepared) = self.prepare_standalone_verification(block, true)? else {
            return Ok(digest);
        };
        self.finish_standalone_verification(block, prepared, None)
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
                eprintln!(
                    "[qtn-node] WARNING: live Simplex proposal #{} timestamp {} trails local clock {} by {} ms",
                    block.height,
                    block.timestamp_unix_ms,
                    local_now,
                    local_now.saturating_sub(block.timestamp_unix_ms)
                );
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
    /// tip through their parent digests and the certificate must finalize the last one (which
    /// thereby finalizes them all); every block is re-executed before the batch is committed.
    fn apply_finalized_batch(
        &mut self,
        blocks: Vec<QtnSimplexBlock>,
        certificate: &[u8],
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
        let certificate = MlDsa65Certificate::decode_cfg(certificate.to_vec(), &participants)
            .map_err(|e| format!("SIMPLEX_SYNC: invalid certificate encoding: {e}"))?;
        if !verify_finalization(&self.scheme, last, parent, &certificate) {
            return Err("SIMPLEX_SYNC: certificate does not finalize the last block".into());
        }
        let (epoch, view) = (last.epoch, last.view);
        for b in &blocks {
            self.verify_standalone_block(b)?;
        }
        // Answer verify requests for these blocks while their parent snapshots are still cached.
        for (b, d) in blocks.iter().zip(&digests) {
            if let Some(waiters) = self.pending_verifies.remove(d) {
                for (ctx, tx) in waiters {
                    let ok = self.verify_block_against_context(&ctx, *d, b).is_ok();
                    tx.send_lossy(ok);
                }
            }
        }
        let mut committed = self
            .try_commit_finalization(epoch, view, parent, certificate)
            .ok_or("SIMPLEX_SYNC: verified batch could not be committed")?;
        let mut queue = VecDeque::new();
        self.enqueue_ready_children(parent, &mut queue);
        let request_blocks = self.cascade(queue);
        committed.extend(self.retry_deferred_finalizations());
        // Only keep requesting batches when we are still likely behind (a full batch arrived,
        // a higher block was announced, or deferred finalizations remain); otherwise avoid an
        // unnecessary archive miss at the tip.
        let still_behind = batch_len >= MAX_SYNC_BATCH_BLOCKS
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

        let encoded_cert = certificate.encode().to_vec();
        let mut committed = Vec::with_capacity(chain_digests.len());
        for d in chain_digests {
            let cached = self.verified_blocks.get(&d)?;
            let tx_digests: BTreeSet<[u8; 32]> = cached
                .simplex_block
                .txs
                .iter()
                .map(SignedPasskeyTx::signing_digest)
                .collect();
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
                for op in &entry.simplex_block.system_ops {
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
    /// Atomically anchored verifiable `BlockMmb` inclusion proof (`BackwardFold`).
    ProveBlockMmb(u64, oneshot::Sender<Option<AnchoredMmbProof>>),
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
        reply: oneshot::Sender<Option<Result<(&'static str, bool, Vec<u8>), String>>>,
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
        }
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

    fn push_commits(&self, committed: Vec<(FinalizedSimplexEntry, StateDelta)>) {
        if let Some(ref tx) = self.archive {
            for (entry, delta) in committed {
                let _ = tx.unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta)));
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
        if !self.use_storage_commitments || self.archive.is_none() {
            return self.state.lock().unwrap().verify_standalone_block(block);
        }
        let prep_opt = {
            let mut st = self.state.lock().unwrap();
            st.prepare_standalone_verification(block, false)?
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
            let next = {
                let st = self.state.lock().unwrap();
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
                    let has_pending_work = !st.mempool.is_empty()
                        || !st.threshold_pool.is_empty()
                        || !st.order_pool.is_empty();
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
                timer(ms).await;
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
                    self.send_backfill(Recipients::All, &QtnBackfillMessage::AnnounceBlock { block });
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
            self.send_backfill(Recipients::All, &QtnBackfillMessage::AnnounceBlock { block });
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
    E: Spawner,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    let in_flight_sync_peers: Arc<Mutex<BTreeSet<MlDsa65PublicKey>>> =
        Arc::new(Mutex::new(BTreeSet::new()));
    context.spawn(move |_| async move {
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
                                    },
                                );
                            }
                        }));
                    }
                }
                QtnBackfillMessage::FinalizedBatch {
                    blocks,
                    certificate,
                } => {
                    if automaton.use_storage_commitments
                        && automaton.archive.is_some()
                        && blocks.len() <= MAX_SYNC_BATCH_ACCEPT_BLOCKS
                    {
                        let filtered: Option<Vec<QtnSimplexBlock>> = {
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
                                let cert_ok = linked
                                    && MlDsa65Certificate::decode_cfg(certificate.to_vec(), &n)
                                        .is_ok_and(|c| {
                                            verify_finalization(&st.scheme, last, parent, &c)
                                        });
                                cert_ok.then_some(cand)
                            } else {
                                None
                            }
                        };
                        if let Some(valid_blocks) = filtered {
                            let mut last_verified: Option<Sha256Digest> = None;
                            for b in &valid_blocks {
                                match automaton.preverify_block_with_storage(b).await {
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
                        match st.apply_finalized_batch(blocks, &certificate) {
                            Ok(actions) => {
                                automaton.push_commits(actions.committed);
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
            }
        }
    })
}

/// Reads archived finalized blocks from `from_height` into a `FinalizedBatch`.
async fn archived_range<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &QtnStorageEngine<E, S>,
    from_height: u64,
) -> Option<FinalizedRange> {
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
    batch.finish()
}

/// Reads one archived finalized block for `/rpc/block/{height}`.
async fn archived_info<E: StorageContext + Spawner + Supervisor, S: Strategy>(
    store: &QtnStorageEngine<E, S>,
    height: u64,
    participants: usize,
) -> Option<FinalizedBlockInfo> {
    let rec = store.get_block_record(height).await.ok()??;
    let simplex_block = cbor2::from_slice::<QtnSimplexBlock>(&rec.simplex_block).ok()?;
    let certificate =
        MlDsa65Certificate::decode_cfg(rec.simplex_finality_cert.to_vec(), &participants).ok()?;
    Some(FinalizedBlockInfo {
        digest: Sha256Digest::from(*rec.simplex_digest),
        certified_digest: Sha256Digest::from(*rec.certified_digest),
        simplex_block,
        tx_count: rec.summary.tx_count,
        certificate_signers: certificate.signers.count(),
        encoded_certificate: rec.simplex_finality_cert.into_vec(),
    })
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

        let mut priority_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut read_queue: VecDeque<ArchiveRequest> = VecDeque::new();
        let mut closed = false;

        let route = |req: ArchiveRequest,
                     priority: &mut VecDeque<ArchiveRequest>,
                     reads: &mut VecDeque<ArchiveRequest>| {
            match req {
                ArchiveRequest::SpeculativePrepare { .. }
                | ArchiveRequest::SpeculativeRegister { .. }
                | ArchiveRequest::SpeculativeDiscard(_)
                | ArchiveRequest::Commit(_, _)
                | ArchiveRequest::PublishMtcCheckpoint { .. } => priority.push_back(req),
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
                    ArchiveRequest::Commit(entry, delta) => {
                        let Ok(simplex_block) = cbor2::to_canonical_vec(&entry.simplex_block) else {
                            continue;
                        };
                        let archived = FinalizedBlockArchive {
                            ledger_block: &entry.ledger_block,
                            simplex_digest: digest_bytes(&entry.digest),
                            simplex_block: &simplex_block,
                            certificate: &entry.encoded_certificate,
                            certified_digest: digest_bytes(&entry.certified_digest),
                        };
                        match store.commit_block(archived, &delta).await {
                            Ok(summary) => {
                                state.lock().unwrap().set_last_storage_commit(summary);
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
                                                    if store
                                                        .publish_mtc_checkpoint_durable(track, cp)
                                                        .await
                                                        .is_ok()
                                                    {
                                                        let _ = store
                                                            .allocate_mtc_landmark_durable(
                                                                track,
                                                                now_unix,
                                                                track.default_max_lifetime_secs(),
                                                            )
                                                            .await;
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
                        let participants = state.lock().unwrap().scheme.participants().len();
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
                    ArchiveRequest::ProveState(state_key, reply) => {
                        reply.send_lossy(store.prove_state_key_anchored(&state_key).await.ok());
                    }
                    ArchiveRequest::ProveBlockMmb(leaf_idx, reply) => {
                        reply.send_lossy(store.prove_block_inclusion_anchored(leaf_idx).await.ok());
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
                    _ => unreachable!(),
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

/// The certificate may name a descendant. Header hashes alone do not commit
/// the canonical Simplex payload. Require every intervening full block.
pub fn verify_finalized_ancestry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
    suffix: &[QtnSimplexBlock],
) -> bool {
    let first = &entry.simplex_block;
    let l = &entry.ledger_block;
    if entry.digest != first.digest()
        || (entry.epoch, entry.view, entry.height) != (first.epoch, first.view, first.height)
        || first.view <= first.parent_view
        || l.height != first.height
        || l.timestamp_unix_ms != first.timestamp_unix_ms
        || l.block_entropy != *first.block_entropy
        || l.pos_seal.proposer_account != first.proposer_account
        || l.pos_seal.randao_reveal != first.randao_reveal
        || l.pos_seal.next_randao_commit != first.next_randao_commit
        || l.txs != first.txs
        || l.system_ops != first.system_ops
        || l.block_state_root != *first.expected_block_state_root
        || l.header_hash() != *first.expected_header_hash
        || l.recompute_state_root() != l.block_state_root
        || verify_block_body_and_invariants(l, None).is_err()
    {
        return false;
    }
    let mut prev = first;
    for next in suffix {
        if next.epoch != prev.epoch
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
        assert_eq!(block.txs.len(), 1);
        assert_eq!(proposer.mempool.len(), 1, "the conflicting tx must be evicted");

        // An independent verifier accepts the honest block, rejects non-monotonic timestamps,
        // and rejects tampered timestamps.
        let mut verifier = QtnConsensusState::new(template, scheme);
        let mut non_monotonic = block.clone();
        non_monotonic.timestamp_unix_ms = 1_750_000_000_000;
        let err = verifier.verify_standalone_block(&non_monotonic).unwrap_err();
        assert!(err.contains("timestamp"), "{err}");

        let mut skewed = block.clone();
        skewed.timestamp_unix_ms += 3_600_000;
        assert!(verifier.verify_standalone_block(&skewed).is_err());
        verifier.verify_standalone_block(&block).unwrap();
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

        // 1. Out-of-order future nonce (2 before 1) must be rotated/preserved rather than evicted,
        //    and both land across consecutive finalized blocks while `mempool_seen` drains cleanly.
        let mut st = QtnConsensusState::new(template.clone(), schemes[0].clone());
        st.set_finalized_log_cap(4);
        assert!(st.submit_tx(burn(2, 10)));
        assert!(st.submit_tx(burn(1, 10)));

        let ctx1 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(1)),
            leader: leader.clone(),
            parent: (View::new(0), st.genesis_digest),
        };
        let (d1, b1) = st.build_proposal(&ctx1).expect("block 1");
        assert_eq!(b1.txs.len(), 1);
        assert_eq!(b1.txs[0].nonce, 1);
        assert_eq!(st.mempool.len(), 2, "future nonce 2 must NOT be evicted");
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

        let ctx2 = SimplexContext {
            round: Round::new(Epoch::new(0), View::new(2)),
            leader: leader.clone(),
            parent: (View::new(1), d1),
        };
        let (d2, b2) = st.build_proposal(&ctx2).expect("block 2");
        assert_eq!(b2.txs.len(), 1);
        assert_eq!(
            b2.txs[0].nonce, 2,
            "preserved future nonce 2 now executes cleanly"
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
                        FinalizedBlockArchive {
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
}
