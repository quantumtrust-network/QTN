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
//!     re-executes it against the parent snapshot via `execute_simplex_block` +
//!     `verify_block_body_and_invariants`, and accepts iff the recomputed `V7` `block_state_root`
//!     and `header_hash` match byte-for-byte.
//!   - `report(activity)` persists finalized blocks (with their `MlDsa65Certificate`) into
//!     [`QtnQmdbMmrStore`] (`QMDB` + `Block MMR` + `CT MMR`), notifies subscribed L2 `qtn-signer`s,
//!     and extracts attributable [`SigningFraudEvidence::L1ConsensusEquivocation`] proofs whenever
//!     Simplex detects `ConflictingNotarize`, `ConflictingFinalize`, or `NullifyFinalize`.

use crate::mldsa_scheme::{
    activity_to_l1_equivocation, MlDsa65Certificate, MlDsa65PublicKey, MlDsa65SimplexScheme,
};
use crate::storage_engine::{QmdbCommitSummary, QtnQmdbMmrStore};
use cbor2::Cbor;
use commonware_actor::Feedback;
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::{
        self,
        elector::RoundRobin,
        types::{Activity, Context as SimplexContext},
        ForwardPolicy, Plan, SkipBudget, SkipPolicy,
    },
    types::{Epoch, View, ViewDelta},
    Automaton, CertifiableAutomaton, Relay, Reporter,
};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Hasher as _, Sha256};
use commonware_p2p::{Blocker, Receiver as P2pReceiver, Recipients, Sender as P2pSender};
use commonware_parallel::Sequential;
use commonware_runtime::{
    buffer::paged::CacheRef, Clock, Handle, IoBuf, Metrics, Spawner, Storage,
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
    chain_kernel::{ChainLedgerSnapshot, QuantumTrustChain, SignedPasskeyTx},
    clock::{ChainClock, SLOT_MS},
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
use serde_bytes::ByteArray;
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

/// Maximum serialized bytes accepted for a single `CH_BACKFILL` message (`8 MiB`, accommodating
/// multi-proof Plonky3 STARK dispute/reshare batches).
pub const MAX_BACKFILL_MSG_BYTES: usize = 8 * 1024 * 1024;

/// Most recent finalized entries kept in memory (older blocks live in the QMDB block archive).
pub const MAX_FINALIZED_LOG_ENTRIES: usize = 512;

/// Upper bound on not-yet-verified blocks buffered from `CH_BACKFILL` peers.
pub const MAX_RECEIVED_RAW_BLOCKS: usize = 1_024;

/// Shared genesis parameters needed by every validator to boot an identical headless
/// [`QuantumTrustChain`] state machine with zero local TCP sockets.
#[derive(Clone)]
pub struct QtnGenesisTemplate {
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
        chain.restore_ledger_snapshot(snapshot.clone())?;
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
            qtn_core::smt_ct::SparseMerklePkiTree::new(),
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
        chain.last_block_timestamp_ms = genesis_unix_ms;
        chain
    }

    /// Canonical Simplex genesis digest at view `0` anchoring `Floor::Genesis`.
    pub fn genesis_digest(&self) -> Sha256Digest {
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
}

/// One finalized L1 block entry certified by a real `MlDsa65Certificate` (`>= 2f + 1` validators).
#[derive(Clone, Debug)]
pub struct FinalizedSimplexEntry {
    pub epoch: u64,
    pub view: u64,
    pub height: u64,
    pub digest: Sha256Digest,
    pub simplex_block: QtnSimplexBlock,
    pub ledger_block: FinalizedPublicBlock,
    pub certificate: MlDsa65Certificate,
    pub encoded_certificate: Vec<u8>,
}

struct CachedBlock {
    simplex_block: QtnSimplexBlock,
    ledger_block: FinalizedPublicBlock,
    post_snapshot: ChainLedgerSnapshot,
}

type PendingVerify = (
    SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    oneshot::Sender<bool>,
);

/// Shared local consensus + execution state for one `qtn-validator` node.
pub struct QtnConsensusState {
    pub template: QtnGenesisTemplate,
    pub scheme: MlDsa65SimplexScheme,
    pub genesis_digest: Sha256Digest,
    /// Post-state snapshot for `genesis_digest` and every verified candidate/finalized digest.
    snapshots: BTreeMap<Sha256Digest, ChainLedgerSnapshot>,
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
    mempool_seen: BTreeSet<[u8; 32]>,
    /// Most recent canonical finalized chain entries (strictly increasing height & view), capped
    /// at [`MAX_FINALIZED_LOG_ENTRIES`].
    finalized_log: Vec<FinalizedSimplexEntry>,
    /// Total number of blocks finalized by this validator (not capped like `finalized_log`).
    finalized_total: usize,
    finalized_digests: BTreeSet<Sha256Digest>,
    /// Finalizations whose blocks were still backfilling when the finality certificate arrived.
    deferred_finalizations: Vec<(u64, u64, Sha256Digest, MlDsa65Certificate)>,
    /// Latest canonical finalized snapshot.
    canonical_snapshot: ChainLedgerSnapshot,
    /// Attributable Simplex equivocation evidence extracted from `Activity` reports.
    equivocations: Vec<(MlDsa65PublicKey, SigningFraudEvidence)>,
    /// Waiters triggered whenever `finalized_log.len()` reaches or exceeds target count.
    finality_waiters: Vec<(usize, oneshot::Sender<FinalizedSimplexEntry>)>,
    /// Latest QMDB/MMR commit summary (when durable storage is attached).
    last_storage_commit: Option<QmdbCommitSummary>,
    /// Secret PRF key for this validator's proposal `block_entropy` (certificate serials must not
    /// be derivable from public data).
    entropy_key: Zeroizing<[u8; 32]>,
}

impl QtnConsensusState {
    pub fn new(template: QtnGenesisTemplate, scheme: MlDsa65SimplexScheme) -> Self {
        let genesis_digest = template.genesis_digest();
        let mut snapshots = BTreeMap::new();
        snapshots.insert(genesis_digest, template.genesis_snapshot.clone());
        let canonical_snapshot = template.genesis_snapshot.clone();
        let mut entropy_key = Zeroizing::new([0u8; 32]);
        match scheme.signing_key() {
            Some(sk) => {
                let mut h = Sha3_256::new();
                h.update(b"QTN-SIMPLEX-ENTROPY-KEY-V1|");
                h.update(sk.seed_bytes());
                entropy_key.copy_from_slice(&h.finalize());
            }
            None => os_seeded_rng().fill(&mut *entropy_key),
        }
        Self {
            template,
            scheme,
            genesis_digest,
            snapshots,
            verified_blocks: BTreeMap::new(),
            received_raw: BTreeMap::new(),
            pending_verifies: BTreeMap::new(),
            waiting_on_parent: BTreeMap::new(),
            mempool: VecDeque::new(),
            mempool_seen: BTreeSet::new(),
            finalized_log: Vec::new(),
            finalized_total: 0,
            finalized_digests: BTreeSet::new(),
            deferred_finalizations: Vec::new(),
            canonical_snapshot,
            equivocations: Vec::new(),
            finality_waiters: Vec::new(),
            last_storage_commit: None,
            entropy_key,
        }
    }

    /// Enqueues a signed transaction into this validator's local mempool (deduplicated).
    pub fn submit_tx(&mut self, tx: SignedPasskeyTx) -> bool {
        let digest = tx.signing_digest();
        if self.mempool_seen.insert(digest) {
            self.mempool.push_back(tx);
            true
        } else {
            false
        }
    }

    /// Returns a clone of the current canonical finalized snapshot.
    pub fn canonical_snapshot(&self) -> ChainLedgerSnapshot {
        self.canonical_snapshot.clone()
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

    /// Returns the retained finalized entry at `height`, if any.
    pub fn finalized_entry_at(&self, height: u64) -> Option<FinalizedSimplexEntry> {
        self.finalized_log.iter().find(|e| e.height == height).cloned()
    }

    /// Returns all attributable Simplex equivocation proofs captured by this validator.
    pub fn observed_equivocations(&self) -> Vec<(MlDsa65PublicKey, SigningFraudEvidence)> {
        self.equivocations.clone()
    }

    /// Returns the latest QMDB/MMR storage commit summary, if storage is attached.
    pub fn last_storage_commit(&self) -> Option<QmdbCommitSummary> {
        self.last_storage_commit.clone()
    }

    /// Records the latest QMDB/MMR commit summary.
    pub fn set_last_storage_commit(&mut self, summary: QmdbCommitSummary) {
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
    pub fn restore_checkpoint(&mut self, anchor_digest: Sha256Digest, snap: ChainLedgerSnapshot) {
        self.snapshots.insert(anchor_digest, snap.clone());
        self.finalized_digests.insert(anchor_digest);
        self.canonical_snapshot = snap;
    }

    fn proposer_account_for(&self, leader: &MlDsa65PublicKey) -> AccountId {
        self.template
            .validator_accounts
            .get(leader)
            .copied()
            .unwrap_or(AccountId::GATEWAY_PROPOSER)
    }

    /// This proposer's `block_entropy` for `(epoch, view, parent)`: a keyed PRF only the
    /// proposer can evaluate, so certificate serials are not derivable from public data while
    /// re-proposing the same round stays deterministic.
    fn proposal_entropy(&self, epoch: u64, view: u64, parent: &Sha256Digest) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-SIMPLEX-ENTROPY-V2|");
        h.update(*self.entropy_key);
        h.update(epoch.to_be_bytes());
        h.update(view.to_be_bytes());
        h.update(parent.as_ref());
        h.finalize().into()
    }

    /// Drops cached snapshots / blocks at or below the finalized tip (keeping the tip itself as
    /// the parent of the next proposals) and caps the in-memory finalized log.
    fn prune_after_finalization(&mut self, tip_digest: Sha256Digest, tip_height: u64) {
        self.snapshots
            .retain(|d, s| *d == tip_digest || s.height > tip_height);
        self.verified_blocks
            .retain(|d, c| *d == tip_digest || c.ledger_block.height > tip_height);
        self.received_raw.retain(|_, b| b.height > tip_height);
        if self.finalized_log.len() > MAX_FINALIZED_LOG_ENTRIES {
            let excess = self.finalized_log.len() - MAX_FINALIZED_LOG_ENTRIES;
            self.finalized_log.drain(..excess);
        }
    }

    fn build_proposal(
        &mut self,
        context: &SimplexContext<Sha256Digest, MlDsa65PublicKey>,
    ) -> Option<(Sha256Digest, QtnSimplexBlock)> {
        let parent_digest = context.parent.1;
        let parent_snap = self.snapshots.get(&parent_digest)?.clone();
        let proposer_account = self.proposer_account_for(&context.leader);
        let next_height = parent_snap.height.saturating_add(1);
        let next_ts = parent_snap.last_block_timestamp_ms.saturating_add(SLOT_MS);
        let entropy = self.proposal_entropy(
            context.round.epoch().get(),
            context.round.view().get(),
            &parent_digest,
        );

        // Fast path: try executing the whole candidate batch at once (up to 16 txs); fall back to
        // per-tx filtering only if a tx in the batch is invalid/stale against `parent_snap`.
        let candidate_batch: Vec<SignedPasskeyTx> = self.mempool.iter().take(16).cloned().collect();
        let (chain, ledger_block, accepted_txs) = if candidate_batch.is_empty() {
            let mut chain = self.template.instantiate_chain(&parent_snap).ok()?;
            let blk = chain
                .execute_simplex_block(
                    proposer_account,
                    next_height,
                    next_ts,
                    context.round.view().get(),
                    entropy,
                    Vec::new(),
                    Vec::new(),
                )
                .ok()?;
            (chain, blk, Vec::new())
        } else {
            let mut full_chain = self.template.instantiate_chain(&parent_snap).ok()?;
            match full_chain.execute_simplex_block(
                proposer_account,
                next_height,
                next_ts,
                context.round.view().get(),
                entropy,
                Vec::new(),
                candidate_batch.clone(),
            ) {
                Ok(blk) => (full_chain, blk, candidate_batch),
                Err(_) => {
                    let mut accepted_txs = Vec::new();
                    let mut rejected = BTreeSet::new();
                    for tx in candidate_batch {
                        let mut trial = self.template.instantiate_chain(&parent_snap).ok()?;
                        let mut combined = accepted_txs.clone();
                        combined.push(tx.clone());
                        if trial
                            .execute_simplex_block(
                                proposer_account,
                                next_height,
                                next_ts,
                                context.round.view().get(),
                                entropy,
                                Vec::new(),
                                combined,
                            )
                            .is_ok()
                        {
                            accepted_txs.push(tx);
                        } else {
                            rejected.insert(tx.signing_digest());
                        }
                    }
                    let mut chain = self.template.instantiate_chain(&parent_snap).ok()?;
                    let blk = chain
                        .execute_simplex_block(
                            proposer_account,
                            next_height,
                            next_ts,
                            context.round.view().get(),
                            entropy,
                            Vec::new(),
                            accepted_txs.clone(),
                        )
                        .ok()?;
                    // The block builds without them, so these txs fail on their own (consumed
                    // nonce, invalid payload); left in place they would sit at the head of the
                    // mempool forever and starve valid ones.
                    self.mempool
                        .retain(|t| !rejected.contains(&t.signing_digest()));
                    for d in &rejected {
                        self.mempool_seen.remove(d);
                    }
                    (chain, blk, accepted_txs)
                }
            }
        };
        verify_block_body_and_invariants(&ledger_block, None).ok()?;

        let post_snapshot = chain.export_ledger_snapshot();
        let parent_arr: [u8; 32] = parent_digest.as_ref().try_into().ok()?;
        let simplex_block = QtnSimplexBlock {
            epoch: context.round.epoch().get(),
            view: context.round.view().get(),
            parent_view: context.parent.0.get(),
            parent_digest: ByteArray::new(parent_arr),
            proposer_pk: ByteArray::new(*context.leader.as_array()),
            proposer_account,
            height: ledger_block.height,
            timestamp_unix_ms: ledger_block.timestamp_unix_ms,
            block_entropy: ByteArray::new(entropy),
            system_ops: ledger_block.system_ops.clone(),
            txs: accepted_txs,
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(ledger_block.header_hash()),
        };
        let digest = simplex_block.digest();
        self.snapshots.insert(digest, post_snapshot.clone());
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: simplex_block.clone(),
                ledger_block,
                post_snapshot,
            },
        );
        Some((digest, simplex_block))
    }

    fn verify_standalone_block(&mut self, block: &QtnSimplexBlock) -> Result<Sha256Digest, String> {
        let digest = block.digest();
        if self.verified_blocks.contains_key(&digest) {
            return Ok(digest);
        }
        let parent_digest = Sha256Digest::from(*block.parent_digest);
        let parent_snap = self
            .snapshots
            .get(&parent_digest)
            .ok_or("MISSING_PARENT_SNAPSHOT")?
            .clone();
        if block.height != parent_snap.height.saturating_add(1) {
            return Err("SIMPLEX_VERIFY: non-contiguous block height".into());
        }
        // Honest proposers advance block time by exactly one slot; anything else would let a
        // Byzantine leader skew the chain clock (revocation dates, validity windows).
        if block.timestamp_unix_ms != parent_snap.last_block_timestamp_ms.saturating_add(SLOT_MS) {
            return Err("SIMPLEX_VERIFY: block timestamp must be parent timestamp + SLOT_MS".into());
        }
        // `block_entropy` is the proposer's secret-keyed PRF output (see `proposal_entropy`), so
        // it is taken as proposed; the block digest certified by the quorum commits to it.
        let mut chain = self.template.instantiate_chain(&parent_snap)?;
        let recomputed = chain.execute_simplex_block(
            block.proposer_account,
            block.height,
            block.timestamp_unix_ms,
            block.view,
            *block.block_entropy,
            block.system_ops.clone(),
            block.txs.clone(),
        )?;
        verify_block_body_and_invariants(&recomputed, None)?;
        if recomputed.block_state_root != *block.expected_block_state_root {
            return Err("SIMPLEX_VERIFY: recomputed V7 block_state_root mismatch".into());
        }
        if recomputed.header_hash() != *block.expected_header_hash {
            return Err("SIMPLEX_VERIFY: recomputed header_hash mismatch".into());
        }
        let post_snapshot = chain.export_ledger_snapshot();
        self.snapshots.insert(digest, post_snapshot.clone());
        self.verified_blocks.insert(
            digest,
            CachedBlock {
                simplex_block: block.clone(),
                ledger_block: recomputed,
                post_snapshot,
            },
        );
        Ok(digest)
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
        self.verify_standalone_block(block)?;
        Ok(())
    }

    /// Ingests a block received on `CH_BACKFILL`, resolves any waiting `verify` / parent chains,
    /// and returns `(missing_parent_digests_to_request, newly_committed_finalizations)`.
    fn ingest_received_block(
        &mut self,
        block: QtnSimplexBlock,
    ) -> (
        Vec<Sha256Digest>,
        Vec<(FinalizedSimplexEntry, ChainLedgerSnapshot)>,
    ) {
        let digest = block.digest();
        // Blocks at or below the finalized tip are either already finalized or dead forks, and
        // unverified peer blocks are buffered only up to a bound.
        if block.height <= self.canonical_snapshot.height
            || (!self.received_raw.contains_key(&digest)
                && self.received_raw.len() >= MAX_RECEIVED_RAW_BLOCKS)
        {
            return (Vec::new(), Vec::new());
        }
        self.received_raw
            .entry(digest)
            .or_insert_with(|| block.clone());
        let mut missing_parents = Vec::new();

        // Try verifying this block and cascading to any children waiting on it.
        let mut queue = VecDeque::new();
        queue.push_back(digest);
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
                if let Some(children) = self.waiting_on_parent.remove(&d) {
                    for (child_d, pv) in children {
                        self.pending_verifies.entry(child_d).or_default().push(pv);
                        queue.push_back(child_d);
                    }
                }
                // Also try any raw received blocks whose parent is `d`.
                let ready_children: Vec<Sha256Digest> = self
                    .received_raw
                    .iter()
                    .filter(|(cd, b)| {
                        !self.verified_blocks.contains_key(*cd)
                            && Sha256Digest::from(*b.parent_digest) == d
                    })
                    .map(|(cd, _)| *cd)
                    .collect();
                for cd in ready_children {
                    queue.push_back(cd);
                }
            }
        }

        // Retry any deferred finalizations whose ancestor chain is now complete.
        let mut committed = Vec::new();
        let deferred = std::mem::take(&mut self.deferred_finalizations);
        for (ep, vw, fin_d, cert) in deferred {
            if let Some(entries) = self.try_commit_finalization(ep, vw, fin_d, cert.clone()) {
                committed.extend(entries);
            } else {
                self.deferred_finalizations.push((ep, vw, fin_d, cert));
            }
        }

        (missing_parents, committed)
    }

    /// Commits a finalized digest (and any unfinalized verified ancestors) in height order.
    /// Returns `None` if an ancestor is still missing over `CH_BACKFILL` (the caller defers it).
    fn try_commit_finalization(
        &mut self,
        epoch: u64,
        view: u64,
        digest: Sha256Digest,
        certificate: MlDsa65Certificate,
    ) -> Option<Vec<(FinalizedSimplexEntry, ChainLedgerSnapshot)>> {
        if self.finalized_digests.contains(&digest) {
            return Some(Vec::new());
        }
        let mut chain_digests = Vec::new();
        let mut cursor = digest;
        while cursor != self.genesis_digest && !self.finalized_digests.contains(&cursor) {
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
            self.canonical_snapshot = cached.post_snapshot.clone();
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
                simplex_block: cached.simplex_block.clone(),
                ledger_block: cached.ledger_block.clone(),
                certificate: certificate.clone(),
                encoded_certificate: encoded_cert.clone(),
            };
            self.finalized_digests.insert(d);
            self.finalized_log.push(entry.clone());
            self.finalized_total += 1;
            committed.push((entry, cached.post_snapshot.clone()));
        }

        if let Some((last_entry, _)) = committed.last() {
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
            self.prune_after_finalization(tip_digest, tip_height);
        }
        Some(committed)
    }
}

/// Async channel forwarding newly finalized blocks to the background QMDB/MMR committer.
pub type FinalityCommitSender =
    futures::channel::mpsc::UnboundedSender<(FinalizedSimplexEntry, ChainLedgerSnapshot)>;

/// Commonware `simplex` `Automaton` + `CertifiableAutomaton` + `Relay` + `Reporter` for one QTN
/// validator node.
#[derive(Clone)]
pub struct QtnSimplexAutomaton<S: P2pSender<PublicKey = MlDsa65PublicKey>> {
    pub state: Arc<Mutex<QtnConsensusState>>,
    backfill_sender: Arc<Mutex<S>>,
    commit_tx: Option<FinalityCommitSender>,
}

impl<S: P2pSender<PublicKey = MlDsa65PublicKey>> QtnSimplexAutomaton<S> {
    pub fn new(
        state: Arc<Mutex<QtnConsensusState>>,
        backfill_sender: S,
        commit_tx: Option<FinalityCommitSender>,
    ) -> Self {
        Self {
            state,
            backfill_sender: Arc::new(Mutex::new(backfill_sender)),
            commit_tx,
        }
    }

    fn send_backfill(&self, recipients: Recipients<MlDsa65PublicKey>, msg: &QtnBackfillMessage) {
        if let Ok(bytes) = cbor2::to_canonical_vec(msg) {
            if bytes.len() <= MAX_BACKFILL_MSG_BYTES {
                let mut sender = self.backfill_sender.lock().unwrap();
                let _ = sender.send(recipients, IoBuf::from(bytes), true);
            }
        }
    }

    fn push_commits(&self, committed: Vec<(FinalizedSimplexEntry, ChainLedgerSnapshot)>) {
        if let Some(ref tx) = self.commit_tx {
            for item in committed {
                let _ = tx.unbounded_send(item);
            }
        }
    }

    /// Re-requests any missing block digests referenced by deferred finalizations or
    /// parent-waiting verifications (useful after a network partition heals).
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
            let arr: [u8; 32] = d.as_ref().try_into().expect("32-byte digest");
            self.send_backfill(
                Recipients::All,
                &QtnBackfillMessage::RequestBlock {
                    digest: ByteArray::new(arr),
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
        let built = {
            let mut st = self.state.lock().unwrap();
            st.build_proposal(&context)
        };
        if let Some((digest, block)) = built {
            self.send_backfill(Recipients::All, &QtnBackfillMessage::AnnounceBlock { block });
            tx.send_lossy(digest);
        }
        rx
    }

    async fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();

        let request_digests = {
            let mut st = self.state.lock().unwrap();
            if let Some(raw) = st.get_known_block(&payload) {
                if st.snapshots.contains_key(&context.parent.1) {
                    let ok = st
                        .verify_block_against_context(&context, payload, &raw)
                        .is_ok();
                    tx.send_lossy(ok);
                    Vec::new()
                } else {
                    st.waiting_on_parent
                        .entry(context.parent.1)
                        .or_default()
                        .push((payload, (context.clone(), tx)));
                    vec![context.parent.1]
                }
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
                let (committed, missing) = {
                    let mut st = self.state.lock().unwrap();
                    match st.try_commit_finalization(epoch, view, digest, cert.clone()) {
                        Some(items) => (items, None),
                        None => {
                            st.deferred_finalizations.push((epoch, view, digest, cert));
                            (Vec::new(), Some(digest))
                        }
                    }
                };
                self.push_commits(committed);
                if let Some(d) = missing {
                    let arr: [u8; 32] = d.as_ref().try_into().expect("32-byte digest");
                    self.send_backfill(
                        Recipients::All,
                        &QtnBackfillMessage::RequestBlock {
                            digest: ByteArray::new(arr),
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

/// Spawns the `CH_BACKFILL` receiver actor servicing `AnnounceBlock` and `RequestBlock`.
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
    context.spawn(move |_| async move {
        while let Ok((sender_pk, bytes)) = receiver.recv().await {
            if bytes.len() > MAX_BACKFILL_MSG_BYTES {
                continue;
            }
            let Ok(msg) = cbor2::from_slice::<QtnBackfillMessage>(bytes.as_ref()) else {
                continue;
            };
            match msg {
                QtnBackfillMessage::AnnounceBlock { block } => {
                    let (missing_parents, committed) = {
                        let mut st = automaton.state.lock().unwrap();
                        st.ingest_received_block(block)
                    };
                    automaton.push_commits(committed);
                    for parent_d in missing_parents {
                        let arr: [u8; 32] = parent_d.as_ref().try_into().expect("32-byte digest");
                        automaton.send_backfill(
                            Recipients::One(sender_pk.clone()),
                            &QtnBackfillMessage::RequestBlock {
                                digest: ByteArray::new(arr),
                            },
                        );
                    }
                }
                QtnBackfillMessage::RequestBlock { digest } => {
                    let target = Sha256Digest::from(*digest);
                    let found = {
                        let st = automaton.state.lock().unwrap();
                        st.get_known_block(&target)
                    };
                    if let Some(block) = found {
                        automaton.send_backfill(
                            Recipients::One(sender_pk),
                            &QtnBackfillMessage::AnnounceBlock { block },
                        );
                    }
                }
            }
        }
    })
}

/// Spawns the durable Commonware `QMDB` + `MMR` committer task persisting every finalized block.
pub fn spawn_qmdb_committer<E>(
    context: E,
    mut store: QtnQmdbMmrStore<E>,
    state: Arc<Mutex<QtnConsensusState>>,
    mut rx: futures::channel::mpsc::UnboundedReceiver<(FinalizedSimplexEntry, ChainLedgerSnapshot)>,
) -> Handle<()>
where
    E: StorageContext + Spawner,
{
    context.spawn(move |_| async move {
        while let Some((entry, snap)) = rx.next().await {
            let template = { state.lock().unwrap().template.clone() };
            if let Ok(chain) = template.instantiate_chain(&snap) {
                let simplex_digest: Option<[u8; 32]> = entry.digest.as_ref().try_into().ok();
                if let Ok(summary) = store
                    .commit_ledger_state(
                        &chain,
                        Some(&entry.ledger_block),
                        Some(&entry.encoded_certificate),
                        simplex_digest,
                    )
                    .await
                {
                    state.lock().unwrap().set_last_storage_commit(summary);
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

/// Starts a complete Commonware `simplex::Engine` for one QTN L1 validator using
/// [`MlDsa65SimplexScheme`] and [`QtnSimplexAutomaton`].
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
    let cfg = simplex::Config {
        scheme,
        elector: RoundRobin::<Sha256>::default(),
        blocker,
        automaton: automaton.clone(),
        relay: automaton.clone(),
        reporter: automaton,
        track_historical_votes: true,
        strategy: Sequential,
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

/// Helper verifying that a [`FinalizedSimplexEntry`]'s `MlDsa65Certificate` passes independent
/// FIPS 204 quorum verification under `verifier` (used by L2 `qtn-signer`s & light clients).
pub fn verify_finalized_simplex_entry(
    verifier: &MlDsa65SimplexScheme,
    entry: &FinalizedSimplexEntry,
) -> bool {
    use commonware_consensus::{
        simplex::types::{Proposal, Subject as SimplexSubject},
        types::Round,
    };
    use commonware_cryptography::certificate::Verifier as _;
    let round = Round::new(Epoch::new(entry.epoch), View::new(entry.view));
    let proposal = Proposal::new(round, View::new(entry.simplex_block.parent_view), entry.digest);
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_F1A1);
    verifier.verify_certificate(
        &mut rng,
        SimplexSubject::Finalize {
            proposal: &proposal,
        },
        &entry.certificate,
        &Sequential,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey};
    use crate::pq_transport::{
        CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER, CH_CONSENSUS_VOTES,
    };
    use commonware_cryptography::Signer as _;
    use commonware_p2p::simulated::{Config as SimConfig, Link, Network as SimNetwork};
    use commonware_runtime::{deterministic, Quota, Runner as _, Supervisor as _};
    use commonware_utils::{ordered::Set, probability, TryCollect, NZU32};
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
            let genesis_digest = template.genesis_digest();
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

            let quota = Quota::per_second(NZU32!(500));
            let timing = SimplexTimingConfig::default();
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
                let vctx = context.child("validator").with_attribute("index", i);
                let ctrl = oracle.control(pks[i].clone());
                let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
                let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
                let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
                let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

                let scheme = MlDsa65SimplexScheme::signer(
                    default_simplex_namespace(),
                    participants.clone(),
                    sks[i].clone(),
                )
                .unwrap();
                let state = Arc::new(Mutex::new(QtnConsensusState::new(
                    template.clone(),
                    scheme.clone(),
                )));
                state.lock().unwrap().submit_tx(alice_tx.clone());
                waiters.push(state.lock().unwrap().wait_for_finalized_count(3));

                let (commit_tx, commit_rx) = futures::channel::mpsc::unbounded();
                let store = QtnQmdbMmrStore::open(vctx.child("store"), &format!("val-{i}"))
                    .await
                    .unwrap();
                spawn_qmdb_committer(
                    vctx.child("committer"),
                    store,
                    Arc::clone(&state),
                    commit_rx,
                );

                let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(commit_tx));
                spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
                start_simplex_engine(
                    vctx.child("engine"),
                    format!("qtn-simplex-val-{i}"),
                    scheme,
                    oracle.control(pks[i].clone()),
                    automaton,
                    genesis_digest,
                    &timing,
                    votes,
                    certs,
                    resolver,
                );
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
                let commit = st.last_storage_commit().expect("QMDB commit present");
                assert!(commit.block_mmr_leaves >= 3);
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

        // An independent verifier accepts the honest block but not a skewed block time.
        let mut verifier = QtnConsensusState::new(template, scheme);
        let mut skewed = block.clone();
        skewed.timestamp_unix_ms += 3_600_000;
        let err = verifier.verify_standalone_block(&skewed).unwrap_err();
        assert!(err.contains("timestamp"), "{err}");
        verifier.verify_standalone_block(&block).unwrap();
    }
}
