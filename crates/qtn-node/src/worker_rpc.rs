//! A local supervisor relays typed jobs over a private framed pipe. Each
//! holder fetches its own quorum reports, Simplex packet and Current proofs.
//! The supervisor receives votes and encrypted outputs, never vault contents.
use crate::{
    authorization::VerifiedOrder,
    ceremony_net::{Mesh, Network, Peer, SealedDelivery, StoredKey},
    mldsa_scheme::MlDsa65PrivateKey,
    signer_worker::{CheckedBatch, CheckedWinner, DeliveryResult, Inbox},
};
use crate::{
    authorization::{FreshnessChallenge, HeadReport, VerifiedHead},
    consensus_node::{digest_bytes, QtnGenesisTemplate, QtnSimplexBlock},
    finality_wire::FinalityPacket,
    gateway_edge::UpstreamKeepAlivePool,
    genesis::PublicGenesis,
    mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme},
    signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind},
    signer_worker::action_digest,
    storage_engine::QtnVerifiableStateProof,
};
use cbor2::Cbor;
use commonware_storage::Context;
use commonware_utils::{ordered::Set, TryCollect};
use qtn_core::{
    chain_kernel::{derive_account_id, CosePasskeyAlg, MIN_L2_SIGNER_BOND_UQTN},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    mp12_mpc::{InteractiveObliviousSampleG, ObliviousSampleGStepOut, VetKdSampleGRoundMsg},
    p2p_node::sign_threshold_vote,
    pq_vetkd::{protocol::Contribution, VETKD_DELTA_Z_PACKED_BYTES},
    state_delta::*,
    threshold::{candidate, Id, Roster, TestGrant, TestTarget, VetKdAggregatedReceipt},
};
use qtn_core::{
    pki_chain::DAcmeReplicaAttestation as Attestation,
    signing_batch::{DeferredProof, DirectedCiphertext, ShareDefense, SignedHeader, SlotLeaf},
    threshold::{DeliveryReady, Headers, Manifest, SigningAttempt, Votes},
    threshold_history::{BroadcastFrame, Replay},
    x509::RevokedEntry,
};
use qtn_mpc::active::{ceremony::Plan, signing::Prepared, LocalMpcParticipant};
use qtn_zk::threshold::{decode, hash, Hash};
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::SocketAddr,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
mod pool;
pub use pool::LOW_WATER as VETKD_LOW_WATER;
pub(crate) mod sample_g;

pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
/// Maximum single worker RPC frame (`18 MiB`, comfortably accommodating up to
/// `MAX_VETKD_THRESHOLD = 21` `~706 KB` Module-MP12 `Contribution`s; callers may also stream one
/// contribution per frame via [`Job::WitnessBegin`]/[`Job::WitnessPart`]/[`Job::WitnessFinish`], `V12`).
pub const MAX_JOB: usize = 18 * 1024 * 1024;
type Proofs = BTreeMap<Hash, QtnVerifiableStateProof>;

#[derive(Cbor)]
pub struct ProofBundle {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub packet: ByteBuf,
    #[cbor(key = 3)]
    pub suffix: Vec<QtnSimplexBlock>,
    #[cbor(key = 4)]
    pub proofs: BTreeMap<Id, QtnVerifiableStateProof>,
}

#[derive(Cbor)]
pub enum Job {
    ApproveTest {
        #[cbor(key = 1)]
        grant: TestGrant,
    },
    ApproveDerivation {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 3)]
        signers: Vec<u32>,
    },
    Refill {
        #[cbor(key = 23)]
        capacity: u64,
        #[cbor(key = 24)]
        finish: bool,
    },
    PrepareSampleG {
        #[cbor(key = 3)]
        signers: Vec<u32>,
    },
    RunVetKdSampleG {
        #[cbor(key = 25)]
        prepared: Option<Id>,
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    VetKdSampleGBegin {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    /// Advances an active Oblivious Active-Secure `SampleG` session by one round (`R2-VK-01`, `V03`).
    VetKdSampleGStep {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 22)]
        incoming: Vec<VetKdSampleGRoundMsg>,
    },
    Derive {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 21)]
        #[serde(default)]
        delta_z_packed: ByteBuf,
    },
    ProveDisputedDerivation {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 21)]
        delta_z_packed: ByteBuf,
    },
    Witness {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 5)]
        shares: Vec<Contribution>,
    },
    /// Chunked per-contribution witness session open (`V12`), keeping each wire frame `< 1 MiB`
    /// while binding `(call_id, decision, total_shares, ordered indices, session_digest)`.
    WitnessBegin {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 14)]
        total_shares: u32,
        #[cbor(key = 15)]
        session_digest: Id,
    },
    WitnessPart {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 16)]
        index: u32,
        #[cbor(key = 17)]
        share: Contribution,
    },
    WitnessFinish {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 15)]
        session_digest: Id,
    },
    Status,
    /// Refresh the authenticated height even on an otherwise idle holder.
    Sweep,
    Prepare {
        #[cbor(key = 6)]
        manifest: Manifest,
        #[cbor(key = 7)]
        batch: u32,
        #[cbor(key = 8)]
        participants: Vec<u32>,
    },
    Signing {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 9)]
        evidence: Vec<Attestation>,
        #[cbor(key = 10)]
        step: SigningStep,
    },
    CloseVetKd {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    /// Local operator-sealed SignerVaultData, never plaintext via the pipe.
    StageRotation {
        #[cbor(key = 11)]
        rotation: Id,
        #[cbor(key = 12)]
        encrypted: ByteBuf,
    },
    Candidate {
        #[cbor(key = 11)]
        rotation: Id,
        #[cbor(key = 13)]
        request: ByteBuf,
    },
    ReconcileRotation,
    Discard,
    CancelVetKd {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
}

/// Canonical issuer input supplied by the offline scheduler for one
/// (call, attempt). The worker independently verifies the allocation and TBS.
#[derive(Cbor)]
pub struct IssuerJob {
    #[cbor(key = 1)]
    pub authorization_id: Id,
    #[cbor(key = 2)]
    pub manifest: Manifest,
    #[cbor(key = 3)]
    pub leaves: Vec<SlotLeaf>,
    #[cbor(key = 4)]
    pub evidence: Vec<Attestation>,
    #[cbor(key = 5)]
    pub revocations: Vec<(ByteBuf, String, u8)>,
}

#[derive(Clone, Cbor)]
pub struct DeliveryInput {
    #[cbor(key = 1)]
    pub leaves: Vec<SlotLeaf>,
    #[cbor(key = 2)]
    pub paths: Vec<Vec<Id>>,
    #[cbor(key = 3)]
    pub revocations: Vec<(ByteBuf, String, u8)>,
}
impl DeliveryInput {
    fn entries(&self) -> Vec<RevokedEntry> {
        self.revocations
            .iter()
            .map(|(s, t, r)| RevokedEntry {
                serial_be: s.to_vec(),
                revocation_utc: t.clone(),
                reason_code: *r,
            })
            .collect()
    }
}
#[derive(Cbor)]
pub enum SigningStep {
    Allocate {
        #[cbor(key = 1)]
        manifest: Manifest,
    },
    Send {
        #[cbor(key = 2)]
        input: DeliveryInput,
    },
    Receive {
        #[cbor(key = 2)]
        input: DeliveryInput,
        #[cbor(key = 3)]
        messages: Vec<(SignedHeader, DirectedCiphertext)>,
    },
    ApproveLock {
        #[cbor(key = 4)]
        headers: Headers,
        #[cbor(key = 5)]
        ready: BTreeMap<u32, DeliveryReady>,
    },
    Answer {
        #[cbor(key = 6)]
        header: Id,
        #[cbor(key = 7)]
        delivery: DirectedCiphertext,
        #[cbor(key = 8)]
        complaint: ByteBuf,
    },
    Evaluate,
    Release {
        #[cbor(key = 9)]
        votes: Votes,
    },
    Close,
}
/// Maximum concurrent Oblivious `SampleG` sessions per worker (`V10`, enforced BEFORE WAL writes).
const MAX_CONCURRENT_SAMPLE_G_SESSIONS: usize = 4;

#[derive(Default)]
struct Session {
    pool: Option<pool::PendingPool>,
    preparation: Option<sample_g::Preparation>,
    rejected: Option<(u64, u64, Id, Id, Vec<Attestation>)>,
    prep: BTreeMap<(u64, u32), (Hash, Prepared, usize, Mesh)>,
    inbox: Option<(u64, Inbox, ByteArray<64>)>,
    deferred: Option<(u64, DeferredProof)>,
    winner: Option<(u64, CheckedWinner<Mesh>)>,
    staged_witness: Option<(u64, Id, u32, Id, Vec<Contribution>)>,
    /// Concurrent Oblivious `SampleG` sessions keyed by `(call_id, decision)` (`V10`, cap `4`).
    vetkd_sample_g: BTreeMap<(u64, Id), (std::time::Instant, u64, InteractiveObliviousSampleG)>,
    // One-shot reuse only for the very same call and pinned certified head.
    vetkd_witness: Option<(u64, Id, VerifiedOrder)>,
    /// Completed `SampleG` `(delta_z_digest, final_transcript_digest)` bindings ready for `Job::Derive`.
    vetkd_ready_slots: BTreeMap<(u64, Id), ([u8; 32], [u8; 32])>,
}
impl Session {
    fn cancel_vetkd(&mut self, key: (u64, Id)) {
        self.vetkd_sample_g.remove(&key);
        self.vetkd_ready_slots.remove(&key);
        if self
            .vetkd_witness
            .as_ref()
            .is_some_and(|(c, d, _)| (*c, *d) == key)
        {
            self.vetkd_witness = None;
        }
        if self
            .staged_witness
            .as_ref()
            .is_some_and(|s| (s.0, s.1) == key)
        {
            self.staged_witness = None;
        }
    }
    fn reap<E: Context>(&mut self, v: &IsolatedSignerVault<E>) {
        self.vetkd_sample_g
            .retain(|_, (last, _, _)| last.elapsed() < Duration::from_secs(90));
        self.prep.retain(|(b, _), _| !v.closed(*b));
        if self.deferred.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.deferred = None;
        }
        if self.inbox.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.inbox = None;
        }
        if self.winner.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.winner = None;
        }
        if self.rejected.as_ref().is_some_and(|x| v.closed(x.0)) {
            self.rejected = None;
        }
    }
    fn retire(&mut self, bundle: u64) {
        self.prep.retain(|(id, _), _| *id != bundle);
        if self.deferred.as_ref().is_some_and(|x| x.0 == bundle) {
            self.deferred = None;
        }
        if self.inbox.as_ref().is_some_and(|x| x.0 == bundle) {
            self.inbox = None;
        }
        if self.winner.as_ref().is_some_and(|x| x.0 == bundle) {
            self.winner = None;
        }
        if self.rejected.as_ref().is_some_and(|x| x.0 == bundle) {
            self.rejected = None;
        }
    }
}
/// Only public inputs from the verified order. Authentication keys are
/// deliberately absent: the issuer must use its own worker pins.
#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct DefenseContext {
    #[cbor(key = 1)]
    pub signing: SigningAttempt,
    #[cbor(key = 2)]
    pub mu: ByteArray<64>,
    #[cbor(key = 3)]
    pub shares: Headers,
}

#[derive(Cbor)]
pub enum Reply {
    SampleGPreparation {
        #[cbor(key = 39)]
        prepared: Option<Id>,
    },
    Refilling {
        #[cbor(key = 38)]
        pool_ready: bool,
    },
    Refilled {
        #[cbor(key = 37)]
        payload: ByteBuf,
    },
    Vote {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 2)]
        digest: Id,
        #[cbor(key = 3)]
        signature: ByteBuf,
    },
    Share {
        #[cbor(key = 4)]
        contribution: Contribution,
    },
    Witness {
        #[cbor(key = 5)]
        receipt: VetKdAggregatedReceipt,
    },
    Status {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 6)]
        height: u64,
        #[cbor(key = 7)]
        consumed: u64,
    },
    Refused {
        #[cbor(key = 8)]
        reason: String,
    },
    Prepared {
        #[cbor(key = 2)]
        digest: Id,
    },
    Outbox {
        #[cbor(key = 9)]
        header: SignedHeader,
        #[cbor(key = 10)]
        deliveries: Vec<DirectedCiphertext>,
    },
    Ready {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 11)]
        ready: DeliveryReady,
    },
    Answer {
        #[cbor(key = 12)]
        replay: Replay,
        #[cbor(key = 27)]
        defense: Option<ShareDefense>,
        #[cbor(key = 36)]
        historical_shares: Headers,
    },
    Evaluated {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 13)]
        slot: Option<u8>,
        #[cbor(key = 14)]
        checks_root: Id,
        #[cbor(key = 3)]
        signature: ByteBuf,
    },
    Released {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 3)]
        signature: ByteBuf,
        #[cbor(key = 15)]
        ack: ByteBuf,
    },
    WitnessAck {
        #[cbor(key = 16)]
        accepted: u32,
    },
    VetKdSampleGRound {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 17)]
        mpk_digest: Id,
        #[cbor(key = 18)]
        epoch: u64,
        #[cbor(key = 19)]
        session_id: u64,
        #[cbor(key = 20)]
        slot_id: u64,
        #[cbor(key = 24)]
        msg: VetKdSampleGRoundMsg,
    },
    VetKdSampleGDone {
        #[cbor(key = 1)]
        node: u32,
        #[cbor(key = 23)]
        delta_z_packed: ByteBuf,
        #[cbor(key = 25)]
        delta_z_digest: Id,
        #[cbor(key = 26)]
        final_transcript_digest: Id,
    },
    Discarded,
    MpcFault {
        #[cbor(key = 28)]
        anchor: Id,
        #[cbor(key = 29)]
        frames: Vec<BroadcastFrame>,
        #[cbor(key = 30)]
        response: Option<(SignedHeader, ShareDefense)>,
        #[cbor(key = 34)]
        context: Box<DefenseContext>,
        #[cbor(key = 35)]
        peer_error: Option<String>,
    },
    Complaint {
        #[cbor(key = 28)]
        anchor: Id,
        #[cbor(key = 31)]
        sender: u32,
        #[cbor(key = 32)]
        original: Id,
        #[cbor(key = 33)]
        complaint: ByteBuf,
        #[cbor(key = 34)]
        context: Box<DefenseContext>,
    },
}

/// Computes the deterministic stream digest binding `(call_id, decision, total_shares, ordered shares)`
/// for chunked [`Job::WitnessBegin`] / [`Job::WitnessPart`] / [`Job::WitnessFinish`] streaming (`V12`).
pub fn witness_session_digest(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Id, String> {
    let mut claims = Vec::with_capacity(shares.len());
    for (idx, c) in shares.iter().enumerate() {
        claims.push((idx as u32, c.node, c.claim()?));
    }
    Ok(Id::new(hash(
        "WitnessStreamV3",
        &(call_id, decision, shares.len() as u32, claims),
    )?))
}

/// Streams a `Contribution` slice to a worker over `WitnessBegin -> WitnessPart* -> WitnessFinish`
/// so every individual CBOR wire frame stays `< 1 MiB` regardless of committee threshold (`V12`).
pub fn stream_witness_to_worker(
    reader: &mut impl Read,
    writer: &mut impl Write,
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
) -> Result<Reply, String> {
    let mut replies = stream_witness(call_id, decision, shares, |job| {
        write_frame(writer, job)?;
        let raw = read_frame(reader)?.ok_or("worker closed stream")?;
        Ok(vec![(0, decode(&raw, MAX_JOB)?)])
    })?;
    Ok(replies.pop().ok_or("missing witness reply")?.1)
}

/// Share the framing and acknowledgement checks between a pipe and the
/// supervised fan-out. There is only one contribution in flight at a time.
pub fn stream_witness(
    call_id: u64,
    decision: Id,
    shares: &[Contribution],
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<Vec<(u32, Reply)>, String> {
    let session_digest = witness_session_digest(call_id, decision, shares)?;
    let mut roster = None;
    for n in 0..=shares.len() {
        let job = if n == 0 {
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares: shares.len() as u32,
                session_digest,
            }
        } else {
            Job::WitnessPart {
                call_id,
                decision,
                index: (n - 1) as u32,
                share: shares[n - 1].clone(),
            }
        };
        let replies = exchange(&job)?;
        let participants: Vec<_> = replies.iter().map(|r| r.0).collect();
        if participants.is_empty()
            || *roster.get_or_insert_with(|| participants.clone()) != participants
        {
            return Err("witness participant change".into());
        }
        if replies
            .iter()
            .any(|(_, r)| matches!(r, Reply::Refused { .. }))
        {
            return Ok(replies);
        }
        if !replies
            .iter()
            .all(|(_, r)| matches!(r,Reply::WitnessAck {accepted} if *accepted == n as u32))
        {
            return Err("unexpected witness acknowledgement".into());
        }
    }
    let replies = exchange(&Job::WitnessFinish {
        call_id,
        decision,
        session_digest,
    })?;
    if !replies.iter().map(|r| r.0).eq(roster.unwrap_or_default()) {
        return Err("missing witness".into());
    }
    Ok(replies)
}

/// Drives the synchronized Distributed Secret `SampleG` (`VK-01`) + optimistic `Job::Derive` (`VK-06`)
/// across `threshold` live `qtn-signer` worker pipes (`0` critical-path STARKs!).
pub fn drive_distributed_vetkd_derive_on_pipes<R: Read, W: Write>(
    pipes: &mut [(u32, &mut R, &mut W)],
    call_id: u64,
    decision: Id,
    enforced_scope: &str,
    enforced_identity: &str,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let _ = (enforced_scope, enforced_identity);
    drive_vetkd_rounds(call_id, decision, |job| {
        let mut framed = Vec::new();
        write_frame(&mut framed, job)?;
        let mut replies = Vec::with_capacity(pipes.len());
        // Dispatch to all peers before waiting. No worker depends on the
        // previous worker's result within one round.
        for (_, _, writer) in pipes.iter_mut() {
            writer
                .write_all(&framed)
                .and_then(|_| writer.flush())
                .map_err(|e| e.to_string())?;
        }
        for (id, reader, _) in pipes.iter_mut() {
            let raw = read_frame(*reader)?.ok_or("worker closed stream")?;
            replies.push((*id, decode(&raw, MAX_JOB)?));
        }
        Ok(replies)
    })
}

/// The transport must return one reply per participant for each barrier.
pub fn drive_vetkd_rounds(
    call_id: u64,
    decision: Id,
    mut exchange: impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let result = drive_vetkd_inner(call_id, decision, &mut exchange);
    if result.is_err() {
        // Only remove ephemeral state. Never undo durable consumption.
        let _ = exchange(&Job::CancelVetKd { call_id, decision });
    }
    result
}

fn drive_vetkd_inner(
    call_id: u64,
    decision: Id,
    exchange: &mut impl FnMut(&Job) -> Result<Vec<(u32, Reply)>, String>,
) -> Result<(Vec<Contribution>, Vec<u8>), String> {
    let mut meta: Option<(Id, u64, u64, u64)> = None;
    let mut current_msgs: Vec<VetKdSampleGRoundMsg> = Vec::new();

    let begin_job = Job::VetKdSampleGBegin { call_id, decision };
    for (expected_id, reply) in exchange(&begin_job)? {
        match reply {
            Reply::VetKdSampleGRound {
                node,
                mpk_digest,
                epoch,
                session_id,
                slot_id,
                msg,
            } if node == expected_id && msg.sender_id == expected_id => {
                if let Some((md, ep, sid, sl)) = meta {
                    if (md, ep, sid, sl) != (mpk_digest, epoch, session_id, slot_id) {
                        return Err("SampleG metadata disagreement across workers".into());
                    }
                } else {
                    meta = Some((mpk_digest, epoch, session_id, slot_id));
                }
                current_msgs.push(msg);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected VetKdSampleGBegin reply".into()),
        }
    }
    let meta = meta.ok_or("empty worker pipe list")?;
    let participants: Vec<_> = current_msgs.iter().map(|m| m.sender_id).collect();
    if participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("unordered SampleG participants".into());
    }

    let delta_z_packed = loop {
        let step_job = Job::VetKdSampleGStep {
            call_id,
            decision,
            incoming: current_msgs,
        };
        let mut next_msgs = Vec::new();
        let mut agreed_done: Option<(Vec<u8>, Id, Id)> = None;
        let replies = exchange(&step_job)?;
        if !replies.iter().map(|(id, _)| id).eq(participants.iter()) {
            return Err("SampleG participant change".into());
        }
        for (expected_id, reply) in replies {
            match reply {
                Reply::VetKdSampleGRound {
                    node,
                    msg,
                    mpk_digest,
                    epoch,
                    session_id,
                    slot_id,
                } if node == expected_id
                    && msg.sender_id == expected_id
                    && (mpk_digest, epoch, session_id, slot_id) == meta =>
                {
                    next_msgs.push(msg);
                }
                Reply::VetKdSampleGDone {
                    node,
                    delta_z_packed,
                    delta_z_digest,
                    final_transcript_digest,
                } if node == expected_id && delta_z_packed.len() == VETKD_DELTA_Z_PACKED_BYTES => {
                    let dz = delta_z_packed.into_vec();
                    if let Some((ref prev_dz, prev_dig, tr)) = agreed_done {
                        if tr != final_transcript_digest
                            || prev_dig != delta_z_digest
                            || prev_dz != &dz
                        {
                            return Err(
                                "Oblivious SampleG delta disagreement across workers".into()
                            );
                        }
                    } else {
                        agreed_done = Some((dz, delta_z_digest, final_transcript_digest));
                    }
                }
                Reply::Refused { reason } => return Err(reason),
                _ => return Err("unexpected VetKdSampleGStep reply".into()),
            }
        }
        if let Some((dz, _, _)) = agreed_done {
            if !next_msgs.is_empty() {
                return Err("Oblivious SampleG round desync across workers".into());
            }
            break dz;
        }
        current_msgs = next_msgs;
    };

    let derive_job = Job::Derive {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.clone()),
    };
    let mut shares = Vec::new();
    for (expected_id, reply) in exchange(&derive_job)? {
        match reply {
            Reply::Share { contribution } if contribution.node == expected_id => {
                shares.push(contribution);
            }
            Reply::Refused { reason } => return Err(reason),
            _ => return Err("unexpected Job::Derive reply".into()),
        }
    }
    if !shares
        .iter()
        .map(|c| c.node)
        .eq(participants.iter().copied())
    {
        return Err("missing derivation share".into());
    }
    Ok((shares, delta_z_packed))
}

/// Dispute-fallback coordinator over worker pipes (`R2-VK-02`): requests deterministic
/// `Job::ProveDisputedDerivation` STARK proofs from every signer in `pipes`, returning
/// `(received_contributions, refusing_or_erroring_signers)` so faulty signers can be slashed.
pub fn drive_vetkd_dispute_on_pipes(
    pipes: &mut [(u32, &mut dyn Read, &mut dyn Write)],
    call_id: u64,
    decision: Id,
    delta_z_packed: &[u8],
) -> (Vec<Contribution>, BTreeMap<u32, String>) {
    let mut scratch = Vec::with_capacity(128 * 1024);
    let mut ask = |r: &mut dyn Read, w: &mut dyn Write, job: &Job| -> Result<Reply, String> {
        scratch.clear();
        scratch.extend_from_slice(&[0u8; 4]);
        cbor2::to_canonical_vec_into(job, &mut scratch).map_err(|e| e.to_string())?;
        let payload_len = scratch.len() - 4;
        if payload_len > MAX_JOB {
            return Err("oversized worker request".into());
        }
        scratch[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
        w.write_all(&scratch)
            .and_then(|_| w.flush())
            .map_err(|e| e.to_string())?;
        let raw = read_frame(&mut *r)?.ok_or("worker closed stream")?;
        decode(&raw, MAX_JOB)
    };
    let job = Job::ProveDisputedDerivation {
        call_id,
        decision,
        delta_z_packed: ByteBuf::from(delta_z_packed.to_vec()),
    };
    let mut shares = Vec::with_capacity(pipes.len());
    let mut faults = BTreeMap::new();
    for (expected_id, r, w) in pipes.iter_mut() {
        match ask(*r, *w, &job) {
            Ok(Reply::Share { contribution }) if contribution.node == *expected_id => {
                shares.push(contribution);
            }
            Ok(Reply::Refused { reason }) => {
                faults.insert(*expected_id, reason);
            }
            Ok(_) => {
                faults.insert(
                    *expected_id,
                    "unexpected ProveDisputedDerivation reply".into(),
                );
            }
            Err(e) => {
                faults.insert(*expected_id, e);
            }
        }
    }
    shares.sort_by_key(|c| c.node);
    (shares, faults)
}

pub fn read_frame(reader: &mut (impl Read + ?Sized)) -> Result<Option<Vec<u8>>, String> {
    let mut len = [0; 4];
    if reader.read(&mut len[..1]).map_err(|e| e.to_string())? == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut len[1..])
        .map_err(|e| e.to_string())?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_JOB {
        return Err("invalid worker frame size".into());
    }
    let mut bytes = vec![0; n];
    reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok(Some(bytes))
}
pub fn write_frame(
    writer: &mut (impl Write + ?Sized),
    msg: &impl serde::Serialize,
) -> Result<(), String> {
    let mut framed = vec![0u8; 4];
    cbor2::to_canonical_vec_into(msg, &mut framed).map_err(|e| e.to_string())?;
    let payload_len = framed.len() - 4;
    if payload_len > MAX_JOB {
        return Err("oversized worker response".into());
    }
    framed[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
    writer
        .write_all(&framed)
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())
}

struct HeadRequest {
    index: usize,
    address: SocketAddr,
    body: std::sync::Weak<Vec<u8>>,
    until: std::time::Instant,
    reply: std::sync::mpsc::Sender<(usize, HeadReport)>,
}

// A worker processes one authenticated challenge at a time. Keep enough
// readers to make progress even if f endpoints stall. Allow the tail of
// the preceding flight to drain, skipping any expired challenges.
fn head_readers(
    http: &UpstreamKeepAlivePool,
    n: usize,
) -> Result<std::sync::mpsc::SyncSender<HeadRequest>, String> {
    use std::sync::{mpsc, Arc, Mutex};
    let (tx, rx) = mpsc::sync_channel::<HeadRequest>(2 * n);
    let rx = Arc::new(Mutex::new(rx));
    let f = n.saturating_sub(qtn_core::chain_kernel::bft_quorum(n));
    for _ in 0..(f + 4).min(n) {
        let (queue, client) = (rx.clone(), http.clone());
        std::thread::Builder::new()
            .name("threshold-head".into())
            .spawn(move || loop {
                let request = match queue.lock() {
                    Ok(reader) => reader.recv(),
                    Err(_) => return,
                };
                let Ok(req) = request else { return };
                let Some(body) = req.body.upgrade() else {
                    continue;
                };
                let Some(left) = req.until.checked_duration_since(std::time::Instant::now()) else {
                    continue;
                };
                if let Ok(r) = fetch(&client, req.address, "/rpc/threshold/head", &body, left)
                    .and_then(|b| decode::<HeadReport>(&b, 8192))
                {
                    let _ = req.reply.send((req.index, r));
                }
            })
            .map_err(|e| e.to_string())?;
    }
    Ok(tx)
}

fn reuse_signing_head(
    elapsed: Duration,
    at_fetch: Option<(u64, Hash)>,
    current: Option<(u64, Hash)>,
    certified: (u64, Hash),
    fresh: bool,
) -> bool {
    elapsed < Duration::from_millis(600)
        && fresh
        && (current == at_fetch || current == Some(certified))
}

#[test]
fn signing_head_survives_pin_only_within_the_same_fresh_window() {
    let before = (10, [1; 32]);
    let head = (11, [2; 32]);
    let hit = |ms, current, fresh| {
        reuse_signing_head(
            Duration::from_millis(ms),
            Some(before),
            current,
            head,
            fresh,
        )
    };
    assert!(hit(1, Some(before), true));
    assert!(hit(599, Some(head), true));
    assert!(!hit(600, Some(head), true));
    assert!(!hit(20, Some(head), false));
    assert!(!hit(20, Some((11, [3; 32])), true));
    assert!(!hit(20, Some((12, head.1)), true));
    assert!(!hit(20, None, true));
    assert!(reuse_signing_head(Duration::ZERO, None, None, head, true));
}

pub struct WorkerNetwork {
    http: UpstreamKeepAlivePool,
    reports: std::sync::mpsc::SyncSender<HeadRequest>,
    genesis: QtnGenesisTemplate,
    dev_vetkd: Option<StoredKey>,
    scheme: MlDsa65SimplexScheme,
    validators: Vec<(MlDsa65PublicKey, SocketAddr)>,
    peers: BTreeMap<u32, Peer>,
    successor_peers: BTreeMap<u32, Peer>,
    dev: bool,
}

fn fetch(
    http: &UpstreamKeepAlivePool,
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let (code, _, ty, _, _, bytes) = http.forward_http(
        &addr.to_string(),
        if body.is_empty() { "GET" } else { "POST" },
        path,
        "application/cbor",
        "application/cbor",
        body,
        timeout,
    )?;
    if code != 200 || ty != "application/cbor" {
        return Err(format!("validator proof request failed ({code})"));
    }
    Ok(bytes)
}

// Only an exact tip with > f signed reports and a quorum at or below it
// can pass FreshnessChallenge. Unsupported outliers get no proof-fetch slots.
fn proof_sources(reports: &[(u64, Hash, usize)], failures: &[usize], rotate: usize) -> Vec<usize> {
    let n = failures.len();
    let q = qtn_core::chain_kernel::bft_quorum(n);
    let mut groups = BTreeMap::new();
    for &(h, d, _) in reports {
        *groups.entry((h, d)).or_insert(0usize) += 1;
    }
    let Some((&(h, d), _)) = groups.iter().rev().find(|((h, d), count)| {
        **count > n.saturating_sub(q)
            && reports
                .iter()
                .filter(|(height, digest, _)| height < h || (height == h && digest == d))
                .count()
                >= q
    }) else {
        return vec![];
    };
    let mut ids: Vec<_> = reports
        .iter()
        .filter(|(height, digest, _)| *height == h && *digest == d)
        .map(|r| r.2)
        .collect();
    ids.sort_unstable_by_key(|&i| (failures[i], (i + rotate) % n));
    ids
}

#[test]
fn failed_begin_cancels_only_its_decision() {
    let decision = Id::new([7; 32]);
    let mut cancelled = false;
    let result = drive_vetkd_rounds(17, decision, |job| match job {
        Job::VetKdSampleGBegin { .. } => Err("peer exited".into()),
        Job::CancelVetKd {
            call_id,
            decision: d,
        } => {
            assert_eq!((*call_id, *d), (17, decision));
            cancelled = true;
            Ok(Vec::new())
        }
        _ => panic!("unexpected continuation"),
    });
    assert!(result.is_err() && cancelled);
    let mut live = Session::default();
    live.vetkd_ready_slots
        .insert((17, decision), ([0; 32], [0; 32]));
    live.vetkd_ready_slots
        .insert((18, decision), ([0; 32], [0; 32]));
    live.cancel_vetkd((17, decision));
    assert_eq!(
        live.vetkd_ready_slots.keys().copied().collect::<Vec<_>>(),
        vec![(18, decision)]
    );
}

#[test]
fn unsupported_high_reports_do_not_take_proof_flights() {
    for bad in [12, 21] {
        let reports = (0..64)
            .map(|i| (if i < bad { u64::MAX } else { 7 }, [1; 32], i))
            .collect::<Vec<_>>();
        let mut failures = vec![0; 64];
        failures[bad] = 1;
        let selected = proof_sources(&reports, &failures, 0);
        assert_eq!(selected.len(), 64 - bad);
        assert!(selected.iter().all(|&i| i >= bad));
        assert_eq!(selected.last(), Some(&bad));
    }
}

impl WorkerNetwork {
    pub fn load(chain: &str, genesis: &[u8], pins: &str, dev: bool) -> Result<Self, String> {
        let mut validators = Vec::new();
        let mut keys = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for line in pins.split(',') {
            let (pk, addr) = line
                .split_once('@')
                .ok_or("expected validator PK@IP:PORT")?;
            let pk = MlDsa65PublicKey::from_bytes(
                hex::decode(pk)
                    .map_err(|_| "invalid validator key")?
                    .try_into()
                    .map_err(|_| "wrong validator key size")?,
            )
            .map_err(|_| "bad public key")?;
            let addr = addr
                .parse::<SocketAddr>()
                .map_err(|_| "invalid validator RPC address")?;
            let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
            if dev && !addr.ip().is_loopback()
                || !seen.insert(addr)
                || keys.insert(pk.clone(), account).is_some()
            {
                return Err("duplicate validator or invalid dev address".into());
            }
            validators.push((pk, addr));
        }
        let roster: Set<_> = keys
            .keys()
            .cloned()
            .try_collect()
            .map_err(|_| "invalid validator set")?;
        let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), roster);
        let (genesis, dev_vetkd) = if dev {
            let verified = PublicGenesis::load_local_testnet(genesis, chain, keys)?;
            let document: PublicGenesis = decode(genesis, 8 * 1024 * 1024)?;
            let transcript = document
                .dkg_transcripts
                .get(&Slot::VetKd)
                .ok_or("missing genesis vetKD transcript")?;
            let key = StoredKey::dev_vetkd(&verified, *transcript)?;
            (verified, Some(key))
        } else {
            (PublicGenesis::load(genesis, chain, keys)?, None)
        };
        let http = UpstreamKeepAlivePool::new();
        Ok(Self {
            reports: head_readers(&http, validators.len())?,
            http,
            genesis,
            dev_vetkd,
            scheme,
            validators,
            peers: BTreeMap::new(),
            successor_peers: BTreeMap::new(),
            dev,
        })
    }
    fn vetkd_key<'a, E: Context>(
        &'a self,
        v: &'a IsolatedSignerVault<E>,
    ) -> Result<&'a StoredKey, String> {
        if let Some(key) = v.data.offline.as_ref() {
            return Ok(key);
        }
        let key = self.dev_vetkd.as_ref().ok_or("missing stored committee")?;
        if !self.dev
            || v.data.epoch != 1
            || v.data.key_slot != Slot::VetKd
            || key.commitments.get(&v.data.node_id).map(|c| **c) != Some(v.verified_commitment()?)
        {
            return Err("wrong dev genesis vetKD opening".into());
        }
        Ok(key)
    }

    pub fn with_peers(mut self, bytes: &[u8]) -> Result<Self, String> {
        self.peers = decode(bytes, 128 * 1024)?;
        if self.peers.len() > qtn_core::committee::MAX_COMMITTEE_MEMBERS
            || self.peers.values().any(|p| {
                p.addr
                    .parse::<SocketAddr>()
                    .map_or(true, |a| self.dev && !a.ip().is_loopback())
            })
        {
            return Err("invalid worker peers".into());
        }
        Ok(self)
    }
    pub fn with_successor_peers(mut self, bytes: &[u8]) -> Result<Self, String> {
        let old = std::mem::take(&mut self.peers);
        let mut config = self.with_peers(bytes)?;
        config.successor_peers = std::mem::replace(&mut config.peers, old);
        Ok(config)
    }
    fn fresh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
    ) -> Result<(VerifiedHead, Proofs), String> {
        self.fresh_with_history(v, id, action, None)
    }
    fn fresh_with_history<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
        history: Option<Id>,
    ) -> Result<(VerifiedHead, Proofs), String> {
        let checkpoint = v
            .verified_checkpoint()?
            .map(|(h, d, _, _)| (h, d))
            .unwrap_or((0, digest_bytes(&self.genesis.genesis_digest())));
        let mut path = format!("/rpc/threshold/proofs/{}/{id}", v.data.key_slot.tag_byte());
        if let Some(anchor) = history {
            path.push('/');
            path.push_str(&hex::encode(*anchor));
        }
        let quorum = qtn_core::chain_kernel::bft_quorum(self.validators.len());
        let chain = &self.genesis.chain_id;
        // Preserve the durable checkpoint for the entire challenge. The
        // high point of certified replies is an additional rollback guard.
        let mut observed = checkpoint;
        let mut failures = vec![0usize; self.validators.len()];
        let mut last = "proof unavailable".to_owned();
        for turn in 0..4 {
            let challenge = FreshnessChallenge::new(action, Duration::from_secs(8));
            let now = std::time::Instant::now();
            let deadline = now + Duration::from_secs(8);
            let collect_until = now + Duration::from_secs(3);
            let body = std::sync::Arc::new(challenge.body());
            let mut reports = Vec::new();
            let mut sources = Vec::new();
            let found = (|| -> Result<Option<(VerifiedHead, Proofs)>, String> {
                let (tx, rx) = std::sync::mpsc::channel();
                for (idx, (_, addr)) in self.validators.iter().enumerate() {
                    self.reports
                        .try_send(HeadRequest {
                            index: idx,
                            address: *addr,
                            body: std::sync::Arc::downgrade(&body),
                            until: collect_until,
                            reply: tx.clone(),
                        })
                        .map_err(|_| "validator poll queue unavailable")?;
                }
                drop(tx);
                let mut tried = BTreeSet::new();
                let accept = |idx: usize,
                              r: HeadReport,
                              sources: &mut Vec<_>,
                              reports: &mut Vec<HeadReport>| {
                    if r.height >= checkpoint.0
                        && (r.height != checkpoint.0 || *r.digest == checkpoint.1)
                        && challenge.authenticates(chain, &self.validators[idx].0, &r)
                    {
                        sources.push((r.height, *r.digest, idx));
                        reports.push(r);
                    }
                };
                loop {
                    for (i, r) in rx.try_iter() {
                        accept(i, r, &mut sources, &mut reports);
                    }
                    let wave = proof_sources(&sources, &failures, turn + v.data.node_id as usize)
                        .into_iter()
                        .filter(|idx| tried.insert(*idx))
                        .take(4)
                        .collect::<Vec<_>>();
                    if reports.len() < quorum || wave.is_empty() {
                        let Some(left) =
                            collect_until.checked_duration_since(std::time::Instant::now())
                        else {
                            break;
                        };
                        let Ok((i, r)) = rx.recv_timeout(left) else {
                            break;
                        };
                        accept(i, r, &mut sources, &mut reports);
                        continue;
                    }
                    let Some(left) = deadline.checked_duration_since(std::time::Instant::now())
                    else {
                        break;
                    };
                    if left < Duration::from_millis(150) {
                        break;
                    }
                    // Each wave is joined before another starts. Rotate away
                    // from every failed source on subsequent challenges.
                    let until =
                        deadline.min(std::time::Instant::now() + Duration::from_millis(1500));
                    let replies = std::thread::scope(|scope| {
                        let (tx, rx) = std::sync::mpsc::channel();
                        for idx in wave {
                            let (addr, path, send) = (self.validators[idx].1, &path, tx.clone());
                            failures[idx] += 1;
                            let _ = std::thread::Builder::new().spawn_scoped(scope, move || {
                                if let Some(left) =
                                    until.checked_duration_since(std::time::Instant::now())
                                {
                                    let _ = send.send(fetch(&self.http, addr, path, &[], left));
                                }
                            });
                        }
                        drop(tx);
                        rx.into_iter().collect::<Vec<_>>()
                    });
                    for reply in replies {
                        for (i, r) in rx.try_iter() {
                            accept(i, r, &mut sources, &mut reports);
                        }
                        let mut conflict = false;
                        let attempt = (|| {
                            let bundle: ProofBundle = decode(&reply?, MAX_BUNDLE)?;
                            if bundle.suffix.len() > 32 || bundle.height < observed.0 {
                                return Err("invalid finality range".into());
                            }
                            let entry = FinalityPacket::verify(
                                &bundle.packet,
                                &self.scheme,
                                chain,
                                bundle.height,
                                &bundle.suffix,
                            )?;
                            let digest = digest_bytes(&entry.digest);
                            if entry.height == observed.0 && digest != observed.1 {
                                conflict = true;
                                return Err("conflicting certified tip".into());
                            }
                            observed = (entry.height, digest);
                            let head = challenge.verify_candidate(
                                &self.scheme,
                                chain,
                                checkpoint,
                                &reports,
                                &entry,
                                &bundle.suffix,
                                &self.genesis,
                            )?;
                            let proofs = bundle.proofs.into_iter().map(|(k, p)| (*k, p)).collect();
                            head.check_bundle(v.data.key_slot, id, &proofs)?;
                            if let Some(key) = history {
                                head.historical_batch(&proofs, key)?;
                            }
                            Ok((head, proofs))
                        })();
                        match attempt {
                            Ok(pair) => return Ok(Some(pair)),
                            Err(err) if conflict => return Err(err),
                            Err(err) => last = err,
                        }
                    }
                }
                Ok(None)
            })()?;
            if let Some(pair) = found {
                pair.0.still_fresh()?;
                return Ok(pair);
            }
        }
        Err(last)
    }

    async fn retire_superseded<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<(), String> {
        let Some(local) = v.data.offline.as_ref() else {
            return Ok(());
        };
        let Some((_, _, _, scope)) = v.verified_checkpoint()? else {
            return Ok(());
        };
        if local.chain != self.genesis.chain_id {
            return Err("foreign chain".into());
        }
        let (head, proofs) =
            self.fresh(v, 0, action_digest("RetireEpoch", v.data.node_id, &scope)?)?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        if state.epoch <= v.data.epoch {
            return Ok(());
        }
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing global".into());
        };
        let (h, d) = head.checkpoint();
        if !g.threshold_accounting.signed_genesis || g.height != h {
            return Err("invalid retirement proof".into());
        }
        g.threshold_accounting
            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        g.threshold_accounting.require_active(Some(&state), slot)?;
        head.still_fresh()?;
        v.checkpoint(h, d, g.threshold_accounting.master.used, scope)
            .await?;
        v.erase_superseded(pass).await
    }
    /// Resolve a staged rotation at worker startup. A failed test keeps
    /// the prior epoch usable; activation retires the encrypted backup.
    pub async fn reconcile_rotation<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<(), String> {
        let Some(rotation) = v.pending_rotation()? else {
            return self.retire_superseded(v, pass).await;
        };
        let next = v.staged.as_ref().ok_or("no staged key")?;
        let node = next.node_id;
        let action = action_digest("ResolveEpoch", node, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let slot = v.data.key_slot;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = g.threshold_accounting;
        let local = next.offline.as_ref().ok_or("missing DKG context")?;
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        usage.require_active(Some(&state), slot)?;
        let (height, digest) = head.checkpoint();
        if !usage.signed_genesis || local.chain != head.chain_id() || g.height != height {
            return Err("wrong rotation chain".into());
        }
        let active = state.epoch == next.epoch;
        if !active && state.epoch.checked_add(1) != Some(next.epoch) {
            return Err("unrelated rotation state".into());
        }
        let testing = !active && candidate(&state, Some(rotation), height).is_ok();
        let (_, _, _, scope) = v
            .verified_checkpoint()?
            .ok_or("missing rotation checkpoint")?;
        let key_output = Id::new(hash(
            "CommitteeKeys",
            &(
                &state.public_key_bytes,
                &state.share_commitments,
                &state.pairwise_seed_commitments,
            ),
        )?);
        let mut roster = BTreeMap::new();
        if active {
            for (i, account) in &state.members {
                let DecodedStateEntry::L2Signer(reg) =
                    head.lookup(&proofs, signer_state_key(account))?
                else {
                    return Err("missing activated member".into());
                };
                let transport = state.transport_keys.get(i).unwrap_or(&reg.kem_ek);
                roster.insert(
                    *i,
                    Id::new(hash("OfflinePeer", &(i, reg.auth_pk, transport))?),
                );
            }
        }
        let activate = active
            && local.output == key_output
            && local.roster == roster
            && state
                .share_commitments
                .get(&node)
                .is_some_and(|c| next.active_share_commitment().ok() == Some(**c))
            && state.transport_keys.get(&node) == Some(&next.kem_ek);
        head.still_fresh()?;
        v.checkpoint(height, digest, usage.master.used, scope)
            .await?;
        if testing {
            return Ok(());
        }
        v.resolve_rotation(activate, pass).await
    }

    /// Local resharing caller supplies only its new private material. Obtain
    /// the replacement public roster independently from the validators.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_epoch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        rotation: Id,
        shares: Vec<u64>,
        vetkd_payload: Option<ByteBuf>,
        salt: Hash,
        seeds: BTreeMap<u32, Hash>,
        ek: [u8; fips203::ml_kem_768::EK_LEN],
        dk: Zeroizing<[u8; fips203::ml_kem_768::DK_LEN]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        let mut shares = Zeroizing::new(shares);
        let mut vetkd_payload = vetkd_payload;
        let mut salt = Zeroizing::new(salt);
        let secrets = Zeroizing::new(seeds.into_iter().collect::<Vec<_>>());
        if v.pending_rotation()?.is_some() {
            self.reconcile_rotation(v, passphrase).await?;
        }
        let action = action_digest("RotateEpoch", v.data.node_id, &rotation)?;
        let (head, proofs) = self.fresh(v, 0, action)?;
        let verified = head.rotation(&proofs, rotation, &v.data)?;
        let epoch = v.data.epoch.checked_add(1).ok_or("epoch overflow")?;
        let res = v
            .install_rotation(
                epoch,
                std::mem::take(&mut *shares),
                vec![],
                vetkd_payload.take(),
                std::mem::take(&mut *salt),
                secrets.iter().copied().collect(),
                ek,
                dk,
                Some(verified),
                passphrase,
            )
            .await;
        if let Some(mut buf) = vetkd_payload {
            buf.as_mut().zeroize();
        }
        res
    }

    async fn approve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        job: &Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let slot = v.data.key_slot;
        let (id, stage, proposed) = match job {
            Job::ApproveTest { grant } if grant.votes.is_empty() && grant.target.slot == slot => {
                (0, "AuthorizeCommitteeSelfTest", grant.digest()?)
            }
            Job::ApproveDerivation { call_id, signers }
                if *call_id > 0
                    && slot == Slot::VetKd
                    && (2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&signers.len())
                    && signers.windows(2).all(|w| w[0] < w[1])
                    && signers.contains(&node) =>
            {
                (
                    *call_id,
                    "AuthorizeVetKdAttempt",
                    hash("DerivationSelection", &(call_id, signers))?,
                )
            }
            _ => return Err("invalid approval request".into()),
        };
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &proposed)?)?;
        let (height, digest) = head.checkpoint();
        let read = |key| head.lookup(&proofs, key);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &g.threshold_accounting;
        let master = &self.genesis.vetkd_mpk;
        usage.validate(master.master_key_id()?)?;
        if !usage.signed_genesis || g.height != height {
            return Err("untrusted head".into());
        }
        let DecodedStateEntry::CommitteeEpoch(current) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let chain = &self.genesis.chain_id;
        let call = if id == 0 {
            None
        } else {
            let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
                return Err("missing order".into());
            };
            call.validate_pending(chain, usage, &self.genesis.ica_transcript.pk_bytes)?;
            Some(call)
        };
        let test = match job {
            Job::ApproveTest { grant } => Some(&grant.target),
            _ => call
                .as_ref()
                .and_then(|c| c.execution())
                .and_then(|e| e.self_test.as_ref()),
        };
        let target = if let Some(t) = test {
            candidate(&current, t.rotation, height)?
        } else {
            usage.require_active(Some(&current), slot)?;
            current.clone()
        };
        let mut regs = BTreeMap::new();
        for account in target.members.values() {
            let DecodedStateEntry::L2Signer(mut reg) = read(signer_state_key(account))? else {
                return Err("missing member".into());
            };
            let DecodedStateEntry::Account(a) = read(acct_state_key(account))? else {
                return Err("missing bond".into());
            };
            reg.active &= a.is_l2_signer && a.locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN;
            regs.insert(*account, reg);
        }
        let (key_id, binding) = match job {
            Job::ApproveTest { grant } => {
                let t = &grant.target;
                if t != &TestTarget::next(chain, usage, &current, &regs, height)? {
                    return Err("wrong self-test grant".into());
                }
                grant.verify_inputs(master)?;
                (t.key_id, proposed)
            }
            Job::ApproveDerivation { signers, .. } => {
                let e = call
                    .as_ref()
                    .and_then(|v| v.execution())
                    .ok_or("missing order")?;
                if e.context.key_slot != Slot::VetKd
                    || e.context.call_id != id
                    || e.current().is_some()
                    || height >= e.context.expires_at_height
                    || height >= e.valid_through
                    || e.next_attempt >= 5
                    || usage.master.retired
                    || usage.master.used >= usage.master.limit
                    || usage.vetkd_epoch_remaining_slots(target.epoch) == 0
                    || signers.iter().any(|i| {
                        target
                            .members
                            .get(i)
                            .and_then(|a| regs.get(a))
                            .is_none_or(|m| !m.active)
                    })
                {
                    return Err("derivation not authorized".into());
                }
                // `V04`: Verify local perturbation slot availability BEFORE voting for `AuthorizeVetKdAttempt`!
                let next_slot_id = *usage.vetkd_epoch_used.get(&target.epoch).unwrap_or(&0);
                let local_rep =
                    v.load_cached_vetkd_share(target.epoch, master.for_epoch(&target)?.as_ref())?;
                if !local_rep.has_available_slot(next_slot_id) {
                    return Err(format!(
                        "VETKD_PERTURBATION_POOL_EXHAUSTED: local vault missing slot_id={next_slot_id}"
                    ));
                }
                if let Some(t) = test {
                    t.resolve(chain, usage, &current, &regs, height)?;
                }
                let roster = Roster {
                    state: &target,
                    registrations: &regs,
                };
                let a = e.authorization(&roster, &(signers, roster.pair_root()?))?;
                (e.context.key_id, *a.authorization_id)
            }
            _ => return Err("unexpected job".into()),
        };
        if v.using_staged && test.and_then(|t| t.rotation) != v.pending_rotation()? {
            return Err("not a candidate self-test".into());
        }
        let mut member = local_member(node, &target, &regs)?;
        if let Some(k) = target.transport_keys.get(&node) {
            member.kem_ek = k.clone();
        }
        let (scope, key) = v.local_identity(chain, key_id, &target, &member)?;
        v.checkpoint(height, digest, usage.master.used, scope)
            .await?;
        v.observe_slot_usage(
            target.epoch,
            height,
            usage
                .vetkd_epoch_used
                .get(&target.epoch)
                .copied()
                .unwrap_or_default(),
        )?;
        // These are competing public proposals. Only a finalized
        // authorization can consume a session or release a share.
        head.still_fresh()?;
        let signature = sign_threshold_vote(node, stage, &binding, key.raw_sk_bytes())?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(binding),
            signature,
        })
    }
    // Close signs only a retirement digest. The worker must be eligible,
    // but it need not authorize the failed order or any other participant.
    async fn close_vote<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        expected: Id,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        let stage = "CloseThresholdAttempt";
        if id == 0 {
            return Err("missing call".into());
        }
        let (head, proofs) = self.fresh(v, id, action_digest(stage, node, &expected)?)?;
        let read = |k| head.lookup(&proofs, k);
        let DecodedStateEntry::Global(g) = read(global_state_key())? else {
            return Err("missing global".into());
        };
        let DecodedStateEntry::PendingSyscall(call) = read(syscall_state_key(id))? else {
            return Err("missing order".into());
        };
        let usage = &g.threshold_accounting;
        let (h, d) = head.checkpoint();
        usage.validate(self.genesis.vetkd_mpk.master_key_id()?)?;
        call.validate_pending(
            &self.genesis.chain_id,
            usage,
            &self.genesis.ica_transcript.pk_bytes,
        )?;
        let e = call.execution().ok_or("missing execution")?;
        let attempt = e.current().ok_or("no attempt")?;
        let slot = e.context.key_slot;
        let digest = hash(stage, e)?;
        let bound = if let Some(s) = &e.signing {
            hash("BatchContext", &s.batch)?
        } else {
            hash(
                "VetKdDecision",
                e.derivation.as_ref().ok_or("missing decision")?,
            )?
        };
        if slot != v.data.key_slot
            || call.call_id() != id
            || !usage.signed_genesis
            || g.height != h
            || *expected != bound
            || v.using_staged
                && e.self_test.as_ref().and_then(|t| t.rotation) != v.pending_rotation()?
        {
            return Err("wrong close context".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) = read(comm_state_key(slot))? else {
            return Err("missing committee".into());
        };
        let target = if let Some(t) = &e.self_test {
            candidate(&state, t.rotation, h)?
        } else {
            usage.require_active(Some(&state), slot)?;
            state
        };
        if attempt.exec_epoch != target.epoch {
            return Err("wrong close epoch".into());
        }
        let who = target.members.get(&node).ok_or("not a member")?;
        let DecodedStateEntry::L2Signer(mut m) = read(signer_state_key(who))? else {
            return Err("no member".into());
        };
        let DecodedStateEntry::Account(a) = read(acct_state_key(who))? else {
            return Err("no bond".into());
        };
        if !a.is_l2_signer || a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN {
            return Err("insufficient bond".into());
        }
        if let Some(ek) = target.transport_keys.get(&node) {
            m.kem_ek = ek.clone();
        }
        let (scope, key) =
            v.local_identity(&self.genesis.chain_id, e.context.key_id, &target, &m)?;
        head.still_fresh()?;
        v.checkpoint(h, d, usage.master.used, scope).await?;
        if let Some(s) = &e.signing {
            if s.manifest.holders.contains(&node) {
                v.close_bundle(
                    s.batch.bundle_id,
                    *e.context.key_id,
                    *e.context.request_digest,
                )
                .await?;
                live.retire(s.batch.bundle_id);
            }
        }
        head.still_fresh()?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(digest),
            signature: sign_threshold_vote(node, stage, &digest, key.raw_sk_bytes())?,
        })
    }

    async fn run<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        job: Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        live.reap(v);
        match job {
            Job::PrepareSampleG { signers } => return self.prepare_sample_g(v, live, signers),
            Job::VetKdSampleGStep {
                call_id,
                decision,
                incoming,
            } => {
                let key = (call_id, decision);
                let Some((last, deadline, st)) = live.vetkd_sample_g.get_mut(&key) else {
                    return Err("no active VetKdSampleGBegin session for order".into());
                };
                if v.data.epoch != st.epoch
                    || v.data.key_slot != Slot::VetKd
                    || v.verified_checkpoint()?
                        .is_none_or(|(h, _, _, _)| h > *deadline)
                {
                    live.cancel_vetkd(key);
                    return Err("expired SampleG session".into());
                }
                // `reap` drops idle sessions only; an advancing relay stays live.
                *last = std::time::Instant::now();
                let session_id = st.session_id;
                let slot_id = st.slot_id;
                return match st.step(incoming) {
                    Ok(ObliviousSampleGStepOut::NextRound(msg)) => Ok(Reply::VetKdSampleGRound {
                        node,
                        mpk_digest: Id::new(*self.genesis.vetkd_mpk.mpk_digest),
                        epoch: v.data.epoch,
                        session_id,
                        slot_id,
                        msg,
                    }),
                    Ok(ObliviousSampleGStepOut::Done {
                        delta_z_packed,
                        delta_z_digest,
                        final_transcript_digest,
                    }) => {
                        live.vetkd_sample_g.remove(&key);
                        if live.vetkd_ready_slots.len() >= 16 {
                            if let Some(oldest) = live.vetkd_ready_slots.keys().next().copied() {
                                live.vetkd_ready_slots.remove(&oldest);
                            }
                        }
                        live.vetkd_ready_slots
                            .insert(key, (delta_z_digest, final_transcript_digest));
                        Ok(Reply::VetKdSampleGDone {
                            node,
                            delta_z_packed: ByteBuf::from(delta_z_packed),
                            delta_z_digest: Id::new(delta_z_digest),
                            final_transcript_digest: Id::new(final_transcript_digest),
                        })
                    }
                    Err(e) => {
                        live.vetkd_sample_g.remove(&key);
                        Err(e)
                    }
                };
            }
            Job::CancelVetKd { call_id, decision } => {
                live.cancel_vetkd((call_id, decision));
                return Ok(Reply::Discarded);
            }
            Job::CloseVetKd { call_id, decision } if v.data.key_slot == Slot::VetKd => {
                let reply = self.close_vote(v, live, call_id, decision).await?;
                live.cancel_vetkd((call_id, decision));
                return Ok(reply);
            }
            Job::Prepare {
                manifest,
                batch,
                participants,
            } => return self.prepare(v, live, &manifest, batch, &participants).await,
            Job::Signing {
                call_id,
                decision,
                evidence,
                step,
            } => {
                return self
                    .signing(v, live, call_id, decision, &evidence, step)
                    .await
            }
            Job::Discard => {
                *live = Session::default();
                return Ok(Reply::Discarded);
            }
            _ => {}
        }
        let (call_id, decision, stage) = match &job {
            Job::Status | Job::Sweep => {
                if matches!(job, Job::Sweep) {
                    let previous = v.verified_checkpoint()?.map(|c| c.3);
                    // A spare holder may never have signed an order. Its
                    // pinned issuer identifies the initial sweep challenge.
                    if let Some(binding) =
                        previous.or_else(|| v.data.offline.as_ref().map(|k| *k.key_id))
                    {
                        // Fixture holders may have no offline transcript. Bind
                        // them to this chain via the verified local identity below.
                        if v.data
                            .offline
                            .as_ref()
                            .is_some_and(|key| key.chain != self.genesis.chain_id)
                        {
                            return Err("wrong chain".into());
                        }
                        let (head, proofs) =
                            self.fresh(v, 0, action_digest("Sweep", node, &binding)?)?;
                        let (height, digest) = head.checkpoint();
                        let DecodedStateEntry::Global(g) =
                            head.lookup(&proofs, global_state_key())?
                        else {
                            return Err("missing accounting".into());
                        };
                        g.threshold_accounting
                            .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
                        if !g.threshold_accounting.signed_genesis || g.height != height {
                            return Err("invalid sweep checkpoint".into());
                        }
                        let scope = if previous.is_none() || v.data.offline.is_none() {
                            let slot = v.data.key_slot;
                            let DecodedStateEntry::CommitteeEpoch(state) =
                                head.lookup(&proofs, comm_state_key(slot))?
                            else {
                                return Err("missing sweep committee".into());
                            };
                            let who = state.members.get(&node).ok_or("missing sweep member")?;
                            let DecodedStateEntry::L2Signer(mut m) =
                                head.lookup(&proofs, signer_state_key(who))?
                            else {
                                return Err("missing signer".into());
                            };
                            if let Some(ek) = state.transport_keys.get(&node) {
                                m.kem_ek = ek.clone();
                            }
                            let key = if slot == Slot::VetKd {
                                g.threshold_accounting.master.master_key_id
                            } else {
                                Id::new(hash("IssuerKey", &state.public_key_bytes)?)
                            };
                            let checked =
                                v.local_identity(&self.genesis.chain_id, key, &state, &m)?.0;
                            if previous.is_some_and(|s| s != checked) {
                                return Err("wrong sweep scope".into());
                            }
                            checked
                        } else {
                            binding
                        };
                        head.still_fresh()?;
                        v.checkpoint(height, digest, g.threshold_accounting.master.used, scope)
                            .await?;
                        if let Some(local) = &v.data.offline {
                            let issuer = (v.data.key_slot.tag_byte(), local.key_id, v.data.epoch);
                            if let Some(ranges) = g.threshold_accounting.spent_bundles.get(&issuer)
                            {
                                v.sweep_spent_stock(ranges).await?;
                            }
                        }
                    }
                }
                return Ok(Reply::Status {
                    node,
                    height: v.verified_checkpoint()?.map_or(0, |c| c.0),
                    consumed: v.consumed_vetkd_count() as u64,
                });
            }
            Job::ApproveTest { .. } | Job::ApproveDerivation { .. } => {
                return self.approve(v, &job).await
            }
            Job::VetKdSampleGBegin { call_id, decision }
            | Job::RunVetKdSampleG {
                call_id, decision, ..
            } => (*call_id, *decision, "VetKdSampleGBegin"),
            Job::Derive {
                call_id, decision, ..
            } => (*call_id, *decision, "DeriveAndWitness"),
            Job::ProveDisputedDerivation {
                call_id, decision, ..
            } => (*call_id, *decision, "ProveDisputedDerivation"),
            Job::Witness {
                call_id,
                decision,
                shares,
            } if (2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&shares.len()) => {
                (*call_id, *decision, "DeriveAndWitness")
            }
            _ => return Err("invalid job".into()),
        };
        if v.data.key_slot != Slot::VetKd || call_id == 0 {
            return Err("wrong holder or order".into());
        }
        let cached = if matches!(job, Job::Witness { .. }) {
            let checkpoint = v.verified_checkpoint()?;
            live.vetkd_witness
                .take()
                .filter(|(id, digest, auth)| {
                    (*id, *digest) == (call_id, decision)
                        && auth.call().is_ok()
                        && checkpoint
                            .is_some_and(|(h, d, _, _)| h == auth.height && d == auth.head())
                })
                .map(|(_, _, auth)| auth)
        } else {
            None
        };
        let action = action_digest(stage, node, &decision)?;
        let auth = match cached {
            Some(auth) => auth,
            None => self.authorize_vetkd(v, call_id, decision, action)?,
        };
        let master = self.genesis.vetkd_mpk.for_epoch(&auth.state)?;
        match job {
            Job::RunVetKdSampleG { prepared, .. } => {
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err("WORKER_VETKD_BUSY".into());
                }
                // Release every background link before reusing the fixed
                // endpoint. Even a finished pool task may contain a live actor.
                live.pool = None;
                let prepared = match (prepared, live.preparation.take()) {
                    (Some(digest), Some(work)) => Some(work.take(digest, v.data.epoch)?),
                    (Some(_), None) => return Err("missing SampleG preparation".into()),
                    (None, _) => None,
                };
                let (mut mesh, session) = self.sample_g_mesh(v, &auth, decision)?;
                let (state, _, _, msg) = v
                    .vetkd_sample_g_begin(&auth, &master, true, prepared)
                    .await?;
                let (delta, binding) = sample_g::run(&mut mesh, session, state, msg)?;
                let action = action_digest("DeriveAndWitness", node, &decision)?;
                let fresh = self.authorize_vetkd(v, call_id, decision, action)?;
                let fresh_master = self.genesis.vetkd_mpk.for_epoch(&fresh.state)?;
                let contribution = v
                    .derive_once(&fresh, &fresh_master, &delta, Some(binding))
                    .await?;
                live.vetkd_witness = Some((call_id, decision, fresh));
                Ok(Reply::Share { contribution })
            }
            Job::VetKdSampleGBegin { .. } => {
                // `V10`: Enforce bounded concurrent SampleG session limit BEFORE writing the WAL tombstone!
                let key = (call_id, decision);
                if live.vetkd_sample_g.contains_key(&key) {
                    return Err("VETKD_SAMPLEG_SESSION_ALREADY_ACTIVE".into());
                }
                if live.vetkd_sample_g.len() >= MAX_CONCURRENT_SAMPLE_G_SESSIONS {
                    return Err(
                        "WORKER_VETKD_BUSY: concurrent SampleG session limit reached".into(),
                    );
                }
                let (state, session_id, slot_id, msg) =
                    v.vetkd_sample_g_begin(&auth, &master, false, None).await?;
                let e = auth.call()?.execution().ok_or("missing execution")?;
                let deadline = e
                    .attempt_deadline
                    .min(e.context.expires_at_height)
                    .min(e.valid_through);
                live.vetkd_sample_g
                    .insert(key, (std::time::Instant::now(), deadline, state));
                live.vetkd_ready_slots.remove(&key);
                Ok(Reply::VetKdSampleGRound {
                    node,
                    mpk_digest: Id::new(*self.genesis.vetkd_mpk.mpk_digest),
                    epoch: v.data.epoch,
                    session_id,
                    slot_id,
                    msg,
                })
            }
            Job::Derive { delta_z_packed, .. } => {
                let ready_binding = live.vetkd_ready_slots.remove(&(call_id, decision));
                let contribution = v
                    .derive_once(&auth, &master, &delta_z_packed, ready_binding)
                    .await?;
                live.vetkd_witness = Some((call_id, decision, auth));
                Ok(Reply::Share { contribution })
            }
            Job::ProveDisputedDerivation { delta_z_packed, .. } => {
                let contribution = v
                    .prove_disputed_derivation(auth, &master, &delta_z_packed)
                    .await?;
                // Proving can outlive the initial head challenge.
                let (head, proofs) = self.fresh(v, call_id, action)?;
                let auth = head.authorize(
                    action,
                    call_id,
                    &self.genesis.ica_transcript.pk_bytes,
                    &[],
                    &proofs,
                    *decision,
                    false,
                )?;
                v.pin(&auth, stage).await?;
                auth.call()?;
                Ok(Reply::Share { contribution })
            }
            Job::Witness { shares, .. } => Ok(Reply::Witness {
                receipt: v.witness_derivation(auth, &master, &shares).await?,
            }),
            _ => Err("invalid stage".into()),
        }
    }

    async fn dispatch<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        staged: &mut Session,
        pass: &[u8],
        job: Job,
    ) -> Result<Reply, String> {
        match job {
            Job::Refill { capacity, finish } => {
                if capacity == 0 {
                    live.pool = None;
                    return Ok(Reply::Discarded);
                }
                if live.pool.as_ref().is_some_and(|p| p.capacity != capacity) {
                    return Err("different refill in progress".into());
                }
                if finish {
                    let p = live
                        .pool
                        .take()
                        .filter(|p| p.ready())
                        .ok_or("refill not ready")?;
                    let payload = self.finish_pool(v, pass, p).await?;
                    return Ok(Reply::Refilled {
                        payload: ByteBuf::from(
                            cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())?,
                        ),
                    });
                }
                if live.pool.is_none() {
                    live.preparation = None;
                    live.pool = Some(self.start_pool(v, pass, capacity, true).await?);
                }
                return Ok(Reply::Refilling {
                    pool_ready: live.pool.as_ref().is_some_and(|p| p.ready()),
                });
            }
            Job::WitnessBegin {
                call_id,
                decision,
                total_shares,
                session_digest,
            } => {
                if v.data.key_slot != Slot::VetKd
                    || call_id == 0
                    || !(2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD as u32).contains(&total_shares)
                {
                    return Err("invalid WitnessBegin parameters".into());
                }
                live.staged_witness = Some((
                    call_id,
                    decision,
                    total_shares,
                    session_digest,
                    Vec::with_capacity(total_shares as usize),
                ));
                return Ok(Reply::WitnessAck { accepted: 0 });
            }
            Job::WitnessPart {
                call_id,
                decision,
                index,
                share,
            } => {
                let Some((cid, dec, total, _, ref mut collected)) = live.staged_witness else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || index != collected.len() as u32
                    || index >= total
                {
                    live.staged_witness = None;
                    return Err("out-of-order or mismatched WitnessPart".into());
                }
                collected.push(share);
                return Ok(Reply::WitnessAck {
                    accepted: collected.len() as u32,
                });
            }
            Job::WitnessFinish {
                call_id,
                decision,
                session_digest,
            } => {
                let Some((cid, dec, total, exp_digest, collected)) = live.staged_witness.take()
                else {
                    return Err("no active WitnessBegin stream".into());
                };
                if cid != call_id
                    || dec != decision
                    || exp_digest != session_digest
                    || collected.len() != total as usize
                    || witness_session_digest(call_id, decision, &collected)? != session_digest
                {
                    return Err("WitnessFinish digest or share count mismatch".into());
                }
                return self
                    .run(
                        v,
                        live,
                        Job::Witness {
                            call_id,
                            decision,
                            shares: collected,
                        },
                    )
                    .await;
            }
            Job::StageRotation {
                rotation,
                encrypted,
            } => {
                if v.pending_rotation()?.is_some() {
                    return Err("invalid or pending rotation".into());
                }
                let mut incoming = v.decode_transition(&encrypted, pass)?;
                if incoming.auth_sk_seed != v.data.auth_sk_seed
                    || incoming.key_slot != v.data.key_slot
                    || Some(incoming.epoch) != v.data.epoch.checked_add(1)
                {
                    return Err("foreign rotation envelope".into());
                }
                let ek = incoming
                    .kem_ek
                    .as_slice()
                    .try_into()
                    .map_err(|_| "wrong EK length")?;
                let dk = Zeroizing::new(
                    incoming
                        .kem_dk
                        .as_slice()
                        .try_into()
                        .map_err(|_| "wrong DK length")?,
                );
                let joining = v.data.offline.is_none();
                if joining {
                    let transfer = incoming
                        .offline
                        .take()
                        .ok_or("missing sealed committee transcript")?;
                    if incoming.key_slot != Slot::VetKd {
                        transfer.signing_transcript(incoming.key_slot, incoming.epoch)?;
                    }
                    v.data.offline = Some(transfer);
                }
                let result = self
                    .rotate_epoch(
                        v,
                        rotation,
                        std::mem::take(&mut incoming.share_coeffs),
                        incoming.vetkd_mp12_payload.take(),
                        *incoming.share_salt,
                        incoming
                            .pairwise_seeds
                            .iter()
                            .map(|(&i, s)| (i, **s))
                            .collect(),
                        ek,
                        dk,
                        pass,
                    )
                    .await;
                if joining && (result.is_err() || *rotation != [0; 32]) {
                    v.data.offline = None;
                }
                if result.is_ok() && *rotation == [0; 32] {
                    *live = Session::default();
                }
                result?;
                *staged = Session::default();
                self.run(v, live, Job::Status).await
            }
            Job::Sweep if v.staged.is_none() && v.data.offline.is_some() => {
                self.reconcile_pool(v, pass).await?;
                let reply = self.run(v, live, Job::Sweep).await?;
                self.retire_superseded(v, pass).await?;
                if v.data.offline.is_none() {
                    *live = Session::default();
                }
                Ok(reply)
            }
            Job::ReconcileRotation => {
                let before = v.data.epoch;
                self.reconcile_rotation(v, pass).await?;
                self.reconcile_pool(v, pass).await?;
                if before != v.data.epoch {
                    *live = Session::default();
                }
                if v.pending_rotation()?.is_none() {
                    *staged = Session::default();
                }
                self.run(v, live, Job::Status).await
            }
            Job::Candidate { rotation, request } => {
                if v.pending_rotation()? != Some(rotation) {
                    return Err("wrong staged rotation".into());
                }
                let job = decode::<Job>(&request, MAX_JOB)?;
                // Candidate and active epochs share the worker's endpoint.
                if matches!(job, Job::RunVetKdSampleG { .. }) {
                    live.pool = None;
                    live.preparation = None;
                }
                v.swap_staged()?;
                let result = Box::pin(self.run(v, staged, job)).await;
                staged.reap(v);
                v.swap_staged()?;
                result
            }
            other => self.run(v, live, other).await,
        }
    }

    pub async fn serve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        mut input: impl Read,
        mut out: impl Write,
    ) -> Result<(), String> {
        let mut live = Session::default();
        let mut staged = Session::default();
        while let Some(b) = read_frame(&mut input)? {
            let reply = match decode(&b, MAX_JOB) {
                Ok(job) => Box::pin(self.dispatch(v, &mut live, &mut staged, pass, job)).await,
                Err(_) => Err("malformed worker job".into()),
            }
            .unwrap_or_else(|reason| Reply::Refused {
                reason: reason.chars().take(256).collect(),
            });
            live.reap(v);
            write_frame(&mut out, &reply)?;
            if v.is_poisoned() {
                return Err("vault I/O failed".into());
            }
        }
        Ok(())
    }
}
fn local_member(
    id: u32,
    state: &CommitteeEpochState,
    regs: &BTreeMap<qtn_core::account_id::AccountId, L2SignerRegistration>,
) -> Result<L2SignerRegistration, String> {
    state
        .members
        .get(&id)
        .and_then(|a| regs.get(a))
        .cloned()
        .ok_or_else(|| "wrong worker identity".into())
}

impl WorkerNetwork {
    // Only operator-pinned endpoints may receive authenticated connections.
    // The ledger and DKG must independently agree on the corresponding keys.
    fn group<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
        auth: Option<&VerifiedOrder>,
    ) -> Result<(Network, Hash), String> {
        let key = v
            .data
            .offline
            .as_ref()
            .ok_or("missing local DKG transcript")?;
        if key.chain != self.genesis.chain_id
            || v.data.key_slot == Slot::VetKd
            || ids.iter().any(|i| !m.holders.contains(i))
            || m.width == 0
        {
            return Err("unavailable signing group".into());
        }
        let mut peers = BTreeMap::new();
        for &id in ids {
            let peer = [&self.peers, &self.successor_peers]
                .into_iter()
                .filter_map(|p| p.get(&id))
                .find(|peer| {
                    hash("OfflinePeer", &(id, &peer.auth, &peer.transport))
                        .ok()
                        .map(Id::new)
                        .as_ref()
                        == key.roster.get(&id)
                })
                .ok_or("MPC endpoint not locally pinned")?;
            let tag = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
            if key.roster.get(&id) != Some(&tag)
                || auth.is_some_and(|a| {
                    a.members.get(&id).is_none_or(|reg| {
                        !reg.active || reg.auth_pk != peer.auth || reg.kem_ek != peer.transport
                    })
                })
            {
                return Err("wrong MPC member".into());
            }
            peers.insert(id, peer.clone());
        }
        let plan = Plan {
            chain: key.chain.clone(),
            slot: v.data.key_slot,
            epoch: v.data.epoch,
            number: m.bundle_id,
            key: key.key_id,
            participants: ids.to_vec(),
            roster_root: Network::root(&peers)?,
            width: m.width,
            proving_parallelism: 1,
        };
        let network = Network { plan, peers };
        // Bind the codec before opening the mesh, including speculative
        // first-batch preparation. No fallback to a different wire format.
        let digest = hash(
            "Inventory",
            &(
                qtn_mpc::active::FQ6_WIRE_DOMAIN,
                Id::new(network.validate(&v.data)?),
                m,
                batch,
            ),
        )?;
        Ok((network, digest))
    }

    async fn prepare<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        m: &Manifest,
        batch: u32,
        ids: &[u32],
    ) -> Result<Reply, String> {
        let resumed = if v.is_bundle_consumed(m.bundle_id) {
            let (_, id, previous, expected, evidence) =
                live.rejected.as_ref().ok_or("missing local rejection")?;
            let stage = "PrepareNextBatch";
            let action = action_digest(stage, v.data.node_id, expected)?;
            let (head, proofs) = self.fresh(v, *id, action)?;
            let DecodedStateEntry::PendingSyscall(call) =
                head.lookup(&proofs, syscall_state_key(*id))?
            else {
                return Err("no pending continuation".into());
            };
            let e = call.execution().ok_or("no signing order")?;
            let s = e.signing.as_ref().ok_or("no active batch")?;
            if s.lock.is_some()
                || s.participants != ids
                || s.manifest != *m
                || s.batch.batch_idx != batch
                || e.previous != *previous
            {
                return Err("unconfirmed rejection or changed MPC group".into());
            }
            let auth = head.authorize(
                action,
                *id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                &proofs,
                **expected,
                false,
            )?;
            v.pin(&auth, stage).await?;
            auth.call()?;
            Some(auth)
        } else {
            None
        };
        let (network, digest) = self.group(v, m, batch, ids, resumed.as_ref())?;
        let plan = &network.plan;
        let slots = qtn_zk::threshold::batch_slots(plan.slot.tag_byte(), m.width, batch)?;
        // Allow one four-slot wave or several narrower test batches.
        // The same total bound applies to all precomputed local test inventory.
        if self.dev
            && live
                .prep
                .values()
                .map(|(_, _, width, _)| width)
                .sum::<usize>()
                + slots.len()
                > 4
        {
            return Err("local test workers permit at most four prepared slots".into());
        }
        if live.prep.len() >= qtn_zk::threshold::SLOTS
            || live.prep.keys().any(|k| k.0 != m.bundle_id)
            || live.inbox.is_some()
            || live.winner.is_some()
        {
            return Err("another inventory is live".into());
        }
        v.check_preparation(*plan.key, m, batch)?;
        let io = SealedDelivery::for_network(&network, &v.data)?;
        let mesh = Mesh::connect_online(&network, &v.data, &io, digest)?;
        if let Some(auth) = &resumed {
            auth.call()?;
        }
        v.record_authorized(ConsumedNonceFrame {
            kind: Kind::Prepare,
            key_slot: plan.slot,
            epoch: plan.epoch,
            primary_id: m.bundle_id,
            sub_slot: batch,
            bitmap: 0,
            key_id: *plan.key,
            request_digest: *m.prep_id,
            binding_digest: digest,
        })
        .await?;
        let required = v
            .data
            .offline
            .as_ref()
            .ok_or("missing offline roster")?
            .threshold();
        let f = required.checked_sub(1).ok_or("missing threshold")? / 2;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let keys = network.peers.iter().map(|(&i, p)| (i, *p.auth)).collect();
        let actor = LocalMpcParticipant::new(
            v.data.node_id,
            f,
            digest,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;
        let (prep, mesh) = Prepared::make_with_transport(actor, slots.len())?;
        let root = Id::new(prep.root());
        live.prep
            .insert((m.bundle_id, batch), (digest, prep, slots.len(), mesh));
        Ok(Reply::Prepared { digest: root })
    }

    async fn signing<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        id: u64,
        decision: Id,
        evidence: &[Attestation],
        step: SigningStep,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        if id == 0 || v.data.key_slot == Slot::VetKd {
            return Err("not a signing holder".into());
        }
        let stage = match &step {
            SigningStep::Allocate { .. } => "BeginSigningAttempt",
            SigningStep::Send { .. } => "SendBatch",
            SigningStep::Receive { .. } => "ReceiveBatch",
            SigningStep::ApproveLock { .. } => "ApproveLock",
            SigningStep::Evaluate => "EnterMpc",
            SigningStep::Release { .. } => "OpenWinner",
            SigningStep::Answer { .. } => "AnswerDelivery",
            SigningStep::Close => return self.close_vote(v, live, id, decision).await,
        };
        let action = action_digest(stage, node, &decision)?;
        if let SigningStep::Answer {
            header,
            delivery,
            complaint,
        } = step
        {
            // decision identifies the immutable Batch history entry, even
            // after rejection, close, order delivery or committee rotation.
            let (head, proofs) = self.fresh_with_history(v, 0, action, Some(decision))?;
            let (signing, state, regs) = head.historical_batch(&proofs, decision)?;
            let order = &signing.batch.attempt.order;
            if order.call_id != id || state.key_slot != v.data.key_slot {
                return Err("wrong historical order".into());
            }
            let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
                return Err("missing accounting".into());
            };
            let (h, d) = head.checkpoint();
            if g.height != h || !g.threshold_accounting.signed_genesis {
                return Err("wrong historical head".into());
            }
            g.threshold_accounting
                .validate(self.genesis.vetkd_mpk.master_key_id()?)?;
            let (_, _, _, scope) = v
                .verified_checkpoint()?
                .ok_or("missing signer checkpoint")?;
            v.checkpoint(h, d, g.threshold_accounting.master.used, scope)
                .await?;
            let replay = v.answer_delivery(&signing, &regs, header, delivery, complaint)?;
            head.still_fresh()?;
            let defense = if live
                .deferred
                .as_ref()
                .is_some_and(|(_, p)| p.original() == header)
            {
                let (_, pending) = live.deferred.take().ok_or("missing dispute witness")?;
                let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                // A failed optional proof must not suppress a signed replay.
                pending.prove(key.raw_sk_bytes()).ok()
            } else {
                // After restart only the encrypted, recipient-specific Replay
                // seed survives. Never reconstruct a spent nonce to prove it.
                None
            };
            return Ok(Reply::Answer {
                replay,
                defense,
                historical_shares: state.share_commitments,
            });
        }
        let proposal = if let SigningStep::Allocate { manifest } = &step {
            Some(manifest)
        } else {
            None
        };
        let locked = matches!(&step, SigningStep::Evaluate | SigningStep::Release { .. });
        // One RPC, one call, one validator-signed action. A pinned head may
        // be reused only within its original freshness window, never across
        // decisions or epochs. Pinning this same head is an expected advance.
        let mut cache: Option<(
            std::time::Instant,
            Option<(u64, Hash)>,
            VerifiedHead,
            Proofs,
        )> = None;
        let mut authorize = |vault: &IsolatedSignerVault<E>, proposal: Option<&Manifest>| {
            let checkpoint = vault.verified_checkpoint()?.map(|(h, d, _, _)| (h, d));
            if cache.as_ref().is_none_or(|(start, at_fetch, head, _)| {
                !reuse_signing_head(
                    start.elapsed(),
                    *at_fetch,
                    checkpoint,
                    head.checkpoint(),
                    head.still_fresh().is_ok(),
                )
            }) {
                let now = std::time::Instant::now();
                let (head, proofs) = self.fresh(vault, id, action)?;
                cache = Some((now, checkpoint, head, proofs));
            }
            let (_, _, head, proofs) = cache.as_ref().ok_or("missing certified signing head")?;
            head.verify_order(
                action,
                id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                proofs,
                *decision,
                locked,
                proposal,
            )
        };
        let auth = authorize(v, proposal)?;
        let e = auth.call()?.execution().ok_or("no signing order")?;
        if e.context.key_slot != v.data.key_slot {
            return Err("wrong holder slot".into());
        }
        let vote = |digest, signature| Reply::Vote {
            node,
            digest: Id::new(digest),
            signature,
        };
        match step {
            SigningStep::Allocate { manifest } => {
                let key = v.pin(&auth, stage).await?;
                v.check_bundle(*e.context.key_id, &manifest)?;
                v.assign_bundle(manifest.bundle_id, &e.context, *decision)
                    .await?;
                auth.call()?;
                Ok(vote(
                    *decision,
                    sign_threshold_vote(node, stage, &decision, key.raw_sk_bytes())?,
                ))
            }
            SigningStep::Send { input } => {
                let s = e.signing.as_ref().ok_or("missing signing authorization")?;
                if s.participants.contains(&node) {
                    let (_, expected) = self.group(
                        v,
                        &s.manifest,
                        s.batch.batch_idx,
                        &s.participants,
                        Some(&auth),
                    )?;
                    if live
                        .prep
                        .get(&(s.batch.bundle_id, s.batch.batch_idx))
                        .is_none_or(|(d, _, _, _)| *d != expected)
                    {
                        return Err("prepare the finalized successor before sending".into());
                    }
                }
                let (header, deliveries, deferred) = v
                    .build_batch(&auth, &input.leaves, &input.paths, &input.entries())
                    .await?;
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                if renewed
                    .call()?
                    .execution()
                    .and_then(|e| e.signing.as_ref())
                    .is_none_or(|s| s.lock.is_some())
                {
                    return Err("signing batch already locked".into());
                }
                live.deferred = Some((s.batch.bundle_id, deferred));
                Ok(Reply::Outbox { header, deliveries })
            }
            SigningStep::Receive { input, messages } => {
                if live.inbox.as_ref().is_some_and(|(b, _, _)| {
                    e.signing.as_ref().is_none_or(|s| s.batch.bundle_id != *b)
                }) || live.winner.is_some()
                {
                    return Err("worker busy".into());
                }
                let signing = e.signing.as_ref().ok_or("missing signing attempt")?;
                let entries = input.entries();
                // Retain the public FIPS message representative with the inbox.
                // The later evaluation job has no CRL entries to reconstruct it.
                let call = auth.call()?;
                let qtn_core::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
                    tbs_der,
                    ..
                } = call
                else {
                    return Err("wrong signing purpose".into());
                };
                let crl = e
                    .crl
                    .as_ref()
                    .map(|c| c.reconstruct(&entries))
                    .transpose()?;
                let pk = auth
                    .state
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid issuer")?;
                let mu = ByteArray::new(qtn_core::ring::compute_mu(
                    &qtn_core::ring::compute_tr(pk),
                    crl.as_deref().unwrap_or(tbs_der.as_slice()),
                    call.signing_context(),
                ));
                let context = Box::new(DefenseContext {
                    signing: signing.clone(),
                    mu,
                    shares: auth.state.share_commitments.clone(),
                });
                let result = v
                    .receive_batch(auth, &input.leaves, &input.paths, &messages, &entries)
                    .await?;
                match result {
                    DeliveryResult::Ready(inbox, ready) => {
                        live.inbox = Some((context.signing.batch.bundle_id, inbox, mu));
                        Ok(Reply::Ready { node, ready })
                    }
                    DeliveryResult::Complaint {
                        anchor,
                        sender,
                        header,
                        complaint,
                    } => Ok(Reply::Complaint {
                        anchor,
                        sender,
                        original: header,
                        complaint,
                        context,
                    }),
                }
            }
            SigningStep::ApproveLock { headers, ready } => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let digest = s.selection_digest(&headers, &ready)?;
                let ids: Vec<_> = ready.keys().copied().collect();
                let (_, material) =
                    self.group(v, &s.manifest, s.batch.batch_idx, &ids, Some(&auth))?;
                if live
                    .prep
                    .get(&(s.batch.bundle_id, s.batch.batch_idx))
                    .is_none_or(|(d, _, _, _)| d != &material)
                {
                    return Err("no preprocessing for selected participants".into());
                }
                let sig = v
                    .approve_lock(
                        auth,
                        &live.inbox.as_ref().ok_or("empty inbox")?.1,
                        &headers,
                        &ready,
                    )
                    .await?;
                Ok(vote(digest, sig))
            }
            SigningStep::Answer { .. } => unreachable!(),
            SigningStep::Evaluate => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let position = (s.batch.bundle_id, s.batch.batch_idx);
                let (_, material) = self.group(
                    v,
                    &s.manifest,
                    s.batch.batch_idx,
                    &s.participants,
                    Some(&auth),
                )?;
                if live
                    .prep
                    .get(&position)
                    .is_none_or(|(d, _, _, _)| *d != material)
                    || live.inbox.as_ref().is_none_or(|(b, _, _)| *b != position.0)
                {
                    return Err("no matching inventory or inbox".into());
                }
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let (_, prep, _, mesh) =
                    live.prep.remove(&position).ok_or("missing preprocessing")?;
                let mesh = mesh.into_evaluation(material, *decision)?;
                let current = authorize(v, None)?;
                let (_, inbox, mu) = live.inbox.take().ok_or("empty inbox")?;
                let anchor = inbox.anchor(&current)?;
                let pending = live.deferred.take().filter(|(bundle, p)| {
                    *bundle == position.0
                        && s.lock.as_ref().and_then(|l| l.headers.get(&node)) == Some(&p.original())
                });
                let mut batch = v.enter_mpc(current, inbox, mesh).await?;
                let log = batch.participant.record_broadcasts();
                let checked = match v.evaluate_prepared(batch, &tr, prep, material) {
                    Ok(result) => result,
                    Err(reason) => {
                        let response = if reason == "CARRY_ENVELOPE_VIOLATION_POISONED_SHARE" {
                            let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
                            // Keep the independently recorded frames even if
                            // the one-shot witness cannot satisfy the relation.
                            pending.and_then(|(_, p)| {
                                let h = p.header.clone();
                                p.prove(key.raw_sk_bytes()).ok().map(|proof| (h, proof))
                            })
                        } else {
                            None
                        };
                        eprintln!("[worker] evaluation aborted: {reason}");
                        return Ok(Reply::MpcFault {
                            anchor,
                            frames: log.take(),
                            response,
                            context: Box::new(DefenseContext {
                                signing: s.clone(),
                                mu,
                                shares: auth.state.share_commitments.clone(),
                            }),
                            peer_error: reason.starts_with("mpc peer ").then_some(reason),
                        });
                    }
                };
                drop(pending);
                drop(log.take());
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                renewed.call()?;
                let (slot, checks_root, signature) = match checked {
                    CheckedBatch::Rejected { checks_root, vote } => {
                        let lock = s.lock.as_ref().ok_or("missing lock")?;
                        let previous = Id::new(hash("BatchRejected", &(lock, checks_root))?);
                        live.rejected = if s.batch.is_last() {
                            None
                        } else {
                            let expected = Id::new(hash("BatchContext", &s.next_batch(previous)?)?);
                            Some((position.0, id, previous, expected, evidence.to_vec()))
                        };
                        (None, checks_root, vote)
                    }
                    CheckedBatch::Accepted {
                        winner,
                        slot,
                        checks_root,
                        vote,
                    } => {
                        live.winner = Some((position.0, winner));
                        (Some(slot), checks_root, vote)
                    }
                };
                Ok(Reply::Evaluated {
                    node,
                    slot,
                    checks_root,
                    signature,
                })
            }
            SigningStep::Release { votes } => {
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .verified_transcript(&auth.state)?;
                let bundle = e
                    .signing
                    .as_ref()
                    .ok_or("missing signing attempt")?
                    .batch
                    .bundle_id;
                if live.winner.as_ref().is_none_or(|(id, _)| *id != bundle) {
                    return Err("no winner for bundle".into());
                }
                v.validate_winner(
                    &auth,
                    &live.winner.as_ref().ok_or("missing winner")?.1,
                    &tr,
                    &votes,
                )?;
                let (_, checked) = live.winner.take().ok_or("no checked winner")?;
                let (result, ack) = v.release_checked(auth, checked, &tr, &votes).await?;
                live.retire(bundle);
                Ok(Reply::Released {
                    node,
                    signature: result.signature.to_vec().into(),
                    ack,
                })
            }
            SigningStep::Close => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::pq_vetkd::{AggregatedEncryptedVetKdShare, VetKdAnchorSlotOpeningV3};
    use serde_bytes::ByteArray;

    fn realistic_full_size_contribution(node: u32) -> Contribution {
        Contribution {
            node,
            output: AggregatedEncryptedVetKdShare {
                u_sum_packed: ByteBuf::from(vec![0x11; 8 * 960]),
                v_sum_packed: ByteBuf::from(vec![0x22; 84 * 960]),
                share_count: 1,
            },
            commitments: vec![
                ByteArray::new([0x01; 32]),
                ByteArray::new([0x02; 32]),
                ByteArray::new([0x03; 32]),
            ],
            // Real 112x4096 VetKdExtractShareAir STARK proof is ~260-264 KB:
            proof: ByteBuf::from(vec![node as u8; 264_000]),
            signature: ByteBuf::from(vec![0x5A; 3_400]),
            anchor_opening: VetKdAnchorSlotOpeningV3 {
                yr_packed: ByteBuf::from(vec![0x33; 172_800]),
                zr_packed: ByteBuf::from(vec![0x44; 172_800]),
                epoch_pad_commitment: ByteArray::new([0x04; 32]),
                slot_id: 0,
                perturb_commitment: ByteArray::new([0x05; 32]),
                v_off_packed: ByteBuf::from(vec![0x66; 5_760]),
                slot_merkle_siblings: vec![ByteArray::new([0x07; 32]); 5],
                slot_index: 0,
                total_slots: 32,
                slots_root: ByteArray::new([0x08; 32]),
            },
            delta_z_packed: ByteBuf::from(vec![0x77; 28_800]),
        }
    }

    #[test]
    fn nine_of_thirteen_vetkd_contributions_round_trip_both_streamed_and_framed() {
        let shares: Vec<Contribution> = (1..=9).map(realistic_full_size_contribution).collect();
        let decision = Id::new([0xAB; 32]);

        // 1. Single-frame `Job::Witness` with 9 full-size (~707 KB each, > 6.35 MB total)
        //    Module-MP12 contributions succeeds cleanly through `write_frame` -> `read_frame` (`V12`).
        let full_job = Job::Witness {
            call_id: 7,
            decision,
            shares: shares.clone(),
        };
        let mut wire = Vec::new();
        write_frame(&mut wire, &full_job).expect("9-share Job::Witness must fit MAX_JOB");
        assert!(wire.len() > 6 * 1024 * 1024);
        let mut cursor = std::io::Cursor::new(wire);
        let raw = read_frame(&mut cursor).unwrap().unwrap();
        let decoded: Job = decode(&raw, MAX_JOB).unwrap();
        match decoded {
            Job::Witness {
                call_id,
                shares: dec_shares,
                ..
            } => {
                assert_eq!(call_id, 7);
                assert_eq!(dec_shares.len(), 9);
            }
            _ => panic!("expected Job::Witness"),
        }

        // 2. Chunked per-contribution `stream_witness_to_worker` keeps EVERY individual frame < 800 KiB
        //    and binds exact count, order, and `session_digest` (`V12`).
        let expected_digest = witness_session_digest(7, decision, &shares).unwrap();
        let mut swapped = shares.clone();
        swapped.swap(0, 1);
        assert_ne!(
            witness_session_digest(7, decision, &swapped).unwrap(),
            expected_digest,
            "reordering contributions must invalidate witness_session_digest"
        );

        let (mut client_sock, mut worker_sock) =
            std::os::unix::net::UnixStream::pair().expect("unix socket pair");
        let server_shares = shares.clone();
        let handle = std::thread::spawn(move || {
            let mut staged: Option<(u64, Id, u32, Id, Vec<Contribution>)> = None;
            loop {
                let frame = read_frame(&mut worker_sock).unwrap().unwrap();
                assert!(
                    frame.len() < 800 * 1024,
                    "chunked witness frame must stay < 800 KiB, got {} B",
                    frame.len()
                );
                let job: Job = decode(&frame, MAX_JOB).unwrap();
                match job {
                    Job::WitnessBegin {
                        call_id,
                        decision,
                        total_shares,
                        session_digest,
                    } => {
                        staged =
                            Some((call_id, decision, total_shares, session_digest, Vec::new()));
                        write_frame(&mut worker_sock, &Reply::WitnessAck { accepted: 0 }).unwrap();
                    }
                    Job::WitnessPart { index, share, .. } => {
                        let (_, _, _, _, ref mut vec) = staged.as_mut().unwrap();
                        assert_eq!(index, vec.len() as u32);
                        vec.push(share);
                        write_frame(
                            &mut worker_sock,
                            &Reply::WitnessAck {
                                accepted: vec.len() as u32,
                            },
                        )
                        .unwrap();
                    }
                    Job::WitnessFinish {
                        call_id,
                        decision,
                        session_digest,
                    } => {
                        let (cid, dec, tot, exp, vec) = staged.take().unwrap();
                        assert_eq!(
                            (cid, dec, tot as usize, exp),
                            (call_id, decision, vec.len(), session_digest)
                        );
                        assert_eq!(
                            witness_session_digest(call_id, decision, &vec).unwrap(),
                            session_digest
                        );
                        assert_eq!(vec, server_shares);
                        write_frame(
                            &mut worker_sock,
                            &Reply::Status {
                                node: 5,
                                height: 42,
                                consumed: 1,
                            },
                        )
                        .unwrap();
                        break;
                    }
                    _ => panic!("unexpected job variant"),
                }
            }
        });
        let mut reader = client_sock.try_clone().unwrap();
        let reply =
            stream_witness_to_worker(&mut reader, &mut client_sock, 7, decision, &shares).unwrap();
        assert!(matches!(
            reply,
            Reply::Status {
                node: 5,
                height: 42,
                ..
            }
        ));
        handle.join().unwrap();
    }
}
