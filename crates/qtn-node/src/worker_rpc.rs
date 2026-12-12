//! A local supervisor relays typed jobs over a private framed pipe. Each
//! holder fetches its own quorum reports, Simplex packet and Current proofs.
//! The supervisor receives votes and encrypted outputs, never vault contents.
use crate::{
    authorization::VerifiedOrder,
    ceremony_net::{Mesh, Network, Peer, SealedDelivery},
    mldsa_scheme::MlDsa65PrivateKey,
    signer_worker::{CheckedBatch, CheckedWinner, Inbox},
};
use crate::{
    authorization::{FreshnessChallenge, HeadReport, VerifiedHead},
    consensus_node::{digest_bytes, QtnGenesisTemplate, QtnSimplexBlock},
    finality_wire::FinalityPacket,
    gateway_edge::forward_http_once,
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
    p2p_node::sign_threshold_vote,
    pq_vetkd::protocol::Contribution,
    state_delta::*,
    threshold::{candidate, Id, Roster, TestGrant, TestTarget, VetKdAggregatedReceipt},
};
use qtn_core::{
    pki_chain::DAcmeReplicaAttestation as Attestation,
    signing_batch::{DirectedCiphertext, SignedHeader, SlotLeaf},
    threshold::{DeliveryReady, Headers, Manifest, Votes},
    threshold_history::Replay,
    x509::RevokedEntry,
};
use qtn_mpc::active::{ceremony::Plan, signing::Prepared, LocalMpcParticipant};
use qtn_zk::threshold::{decode, hash, Hash};
use serde_bytes::ByteBuf;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::SocketAddr,
    time::Duration,
};
use zeroize::Zeroizing;
pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
pub const MAX_JOB: usize = 6 * 1024 * 1024;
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
    Derive {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
    },
    Witness {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 4)]
        decision: Id,
        #[cbor(key = 5)]
        shares: Vec<Contribution>,
    },
    Status,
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
    Discard,
}

#[derive(Cbor)]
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
#[derive(Default)]
struct Session {
    prep: BTreeMap<(u64, u32), (Hash, Prepared)>,
    inbox: Option<Inbox>,
    winner: Option<CheckedWinner<Mesh>>,
}
#[derive(Cbor)]
pub enum Reply {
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
    Discarded,
}

pub fn read_frame(reader: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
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
pub fn write_frame(writer: &mut impl Write, msg: &impl serde::Serialize) -> Result<(), String> {
    let bytes = cbor2::to_canonical_vec(msg).map_err(|e| e.to_string())?;
    if bytes.len() > MAX_JOB {
        return Err("oversized worker response".into());
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| writer.write_all(&bytes))
        .and_then(|_| writer.flush())
        .map_err(|e| e.to_string())
}

pub struct WorkerNetwork {
    genesis: QtnGenesisTemplate,
    scheme: MlDsa65SimplexScheme,
    validators: Vec<(MlDsa65PublicKey, SocketAddr)>,
    peers: BTreeMap<u32, Peer>,
    dev: bool,
}

fn fetch(addr: SocketAddr, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let (code, _, ty, bytes) = forward_http_once(
        &addr.to_string(),
        if body.is_empty() { "GET" } else { "POST" },
        path,
        "application/cbor",
        body,
        Duration::from_secs(3),
    )?;
    if code != 200 || ty != "application/cbor" {
        return Err(format!("validator proof request failed ({code})"));
    }
    Ok(bytes)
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
        let genesis = if dev {
            PublicGenesis::load_local_testnet(genesis, chain, keys)?
        } else {
            PublicGenesis::load(genesis, chain, keys)?
        };
        Ok(Self {
            genesis,
            scheme,
            validators,
            peers: BTreeMap::new(),
            dev,
        })
    }
    pub fn with_peers(mut self, bytes: &[u8]) -> Result<Self, String> {
        self.peers = decode(bytes, 128 * 1024)?;
        if self.peers.len() > 16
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
    fn fresh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        id: u64,
        action: Hash,
    ) -> Result<(VerifiedHead, Proofs), String> {
        let checkpoint = v
            .verified_checkpoint()?
            .map(|(h, d, _, _)| (h, d))
            .unwrap_or((0, digest_bytes(&self.genesis.genesis_digest())));
        let path = format!("/rpc/threshold/proofs/{}/{id}", v.data.key_slot.tag_byte());
        let mut last = "proof unavailable".to_owned();
        for turn in 0..4 {
            let challenge = FreshnessChallenge::new(action, Duration::from_secs(8));
            let body = challenge.body();
            let reports = std::thread::scope(|s| {
                let pending: Vec<_> = self
                    .validators
                    .iter()
                    .map(|(pk, addr)| {
                        let body = &body;
                        s.spawn(move || {
                            let bytes = fetch(*addr, "/rpc/threshold/head", body).ok()?;
                            let r: HeadReport = decode(&bytes, 8192).ok()?;
                            (pk.as_array() == &*r.validator).then_some(r)
                        })
                    })
                    .collect();
                pending
                    .into_iter()
                    .filter_map(|t| t.join().ok().flatten())
                    .collect::<Vec<_>>()
            });
            if reports.len() < qtn_core::chain_kernel::bft_quorum(self.validators.len()) {
                return Err("not enough independent validator reports".into());
            }
            let highest = reports
                .iter()
                .map(|r| r.height)
                .max()
                .ok_or("no current head")?;
            let sources: Vec<_> = self
                .validators
                .iter()
                .filter(|(pk, _)| {
                    reports
                        .iter()
                        .any(|r| r.height == highest && pk.as_array() == &*r.validator)
                })
                .collect();
            let addr = sources[(v.data.node_id as usize + turn) % sources.len()].1;
            let bundle: ProofBundle =
                match fetch(addr, &path, &[]).and_then(|b| decode(&b, MAX_BUNDLE)) {
                    Ok(v) => v,
                    Err(e) => {
                        last = e;
                        continue;
                    }
                };
            if bundle.height != highest || bundle.suffix.len() > 32 {
                last = "head advanced while fetching proofs".into();
                continue;
            }
            let entry = FinalityPacket::verify(
                &bundle.packet,
                &self.scheme,
                &self.genesis.chain_id,
                bundle.height,
                &bundle.suffix,
            )?;
            let verified = challenge.verify(
                &self.scheme,
                &self.genesis.chain_id,
                checkpoint,
                &reports,
                &entry,
                &bundle.suffix,
                &self.genesis,
            )?;
            return Ok((
                verified,
                bundle.proofs.into_iter().map(|(k, v)| (*k, v)).collect(),
            ));
        }
        Err(last)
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
                    && signers.len() == 9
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
            let DecodedStateEntry::L2Signer(reg) = read(signer_state_key(account))? else {
                return Err("missing member".into());
            };
            let DecodedStateEntry::Account(a) = read(acct_state_key(account))? else {
                return Err("missing bond".into());
            };
            if reg.active && a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN {
                return Err("ineligible signer".into());
            }
            regs.insert(*account, reg);
        }
        let (kind, number, index, key_id, request, binding) = match job {
            Job::ApproveTest { grant } => {
                let t = &grant.target;
                if t != &TestTarget::next(chain, usage, &current, &regs, height)? {
                    return Err("wrong self-test grant".into());
                }
                grant.verify_inputs(master)?;
                (
                    Kind::TestApproval,
                    t.sequence,
                    0,
                    t.key_id,
                    t.challenge,
                    proposed,
                )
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
                if let Some(t) = test {
                    t.resolve(chain, usage, &current, &regs, height)?;
                }
                let roster = Roster {
                    state: &target,
                    registrations: &regs,
                };
                let a = e.authorization(&roster, &(signers, roster.pair_root()?))?;
                (
                    Kind::AttemptApproval,
                    id,
                    u32::from(e.next_attempt),
                    e.context.key_id,
                    e.context.request_digest,
                    *a.authorization_id,
                )
            }
            _ => return Err("unexpected job".into()),
        };
        let mut member = local_member(node, &target, &regs)?;
        if let Some(k) = target.transport_keys.get(&node) {
            member.kem_ek = k.clone();
        }
        let (scope, key) = v.local_identity(chain, key_id, &target, &member)?;
        v.checkpoint(height, digest, usage.master.used, scope)
            .await?;
        v.pin_approval(ConsumedNonceFrame {
            kind,
            key_slot: slot,
            epoch: target.epoch,
            primary_id: number,
            sub_slot: index,
            bitmap: 0,
            key_id: *key_id,
            request_digest: *request,
            binding_digest: binding,
        })
        .await?;
        head.still_fresh()?;
        let signature = sign_threshold_vote(node, stage, &binding, key.raw_sk_bytes())?;
        Ok(Reply::Vote {
            node,
            digest: Id::new(binding),
            signature,
        })
    }
    async fn run<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        live: &mut Session,
        job: Job,
    ) -> Result<Reply, String> {
        let node = v.data.node_id;
        match job {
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
            Job::Status => {
                return Ok(Reply::Status {
                    node,
                    height: v.verified_checkpoint()?.map_or(0, |c| c.0),
                    consumed: v.consumed_vetkd_count() as u64,
                })
            }
            Job::ApproveTest { .. } | Job::ApproveDerivation { .. } => {
                return self.approve(v, &job).await
            }
            Job::Derive { call_id, decision } => (*call_id, *decision, "Derive"),
            Job::Witness {
                call_id,
                decision,
                shares,
            } if shares.len() == 9 => (*call_id, *decision, "WitnessDerivation"),
            _ => return Err("invalid job".into()),
        };
        if v.data.key_slot != Slot::VetKd || call_id == 0 {
            return Err("wrong holder or order".into());
        }
        let action = action_digest(stage, node, &decision)?;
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
        match job {
            Job::Derive { .. } => {
                let contribution = v.derive_once(auth, &self.genesis.vetkd_mpk).await?;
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
                receipt: v
                    .witness_derivation(auth, &self.genesis.vetkd_mpk, &shares)
                    .await?,
            }),
            _ => Err("invalid stage".into()),
        }
    }

    pub async fn serve<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        mut input: impl Read,
        mut out: impl Write,
    ) -> Result<(), String> {
        let mut live = Session::default();
        while let Some(b) = read_frame(&mut input)? {
            let reply = match decode(&b, MAX_JOB) {
                Ok(job) => Box::pin(self.run(v, &mut live, job)).await,
                Err(_) => Err("malformed worker job".into()),
            }
            .unwrap_or_else(|reason| Reply::Refused {
                reason: reason.chars().take(256).collect(),
            });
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
            let peer = self
                .peers
                .get(&id)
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
        let digest = hash(
            "Inventory",
            &(Id::new(network.validate(&v.data)?), m, batch),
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
        let (network, digest) = self.group(v, m, batch, ids, None)?;
        let plan = &network.plan;
        let slots = qtn_zk::threshold::batch_slots(plan.slot.tag_byte(), m.width, batch)?;
        // Never accumulate a committee's worth of online triples on one
        // loopback machine. One slot alone contains over 500,000 triples.
        if self.dev && (!live.prep.is_empty() || slots.len() != 1) {
            return Err("local test workers permit one prepared slot at a time".into());
        }
        if live.prep.len() >= 18
            || live.prep.keys().any(|k| k.0 != m.bundle_id)
            || live.inbox.is_some()
            || live.winner.is_some()
        {
            return Err("another inventory is live".into());
        }
        v.check_bundle(*plan.key, m)?;
        let io = SealedDelivery::for_network(&network, &v.data)?;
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
        let mesh = Mesh::connect_for(&network, &v.data, &io, digest)?;
        let f = if plan.slot == Slot::Root { 5 } else { 4 };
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
        let prep = Prepared::make(actor, slots.len())?;
        let root = Id::new(prep.root());
        live.prep.insert((m.bundle_id, batch), (digest, prep));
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
            SigningStep::Close => "CloseThresholdAttempt",
        };
        let action = action_digest(stage, node, &decision)?;
        let proposal = if let SigningStep::Allocate { manifest } = &step {
            Some(manifest)
        } else {
            None
        };
        let locked = matches!(&step, SigningStep::Evaluate | SigningStep::Release { .. });
        let authorize = |vault: &IsolatedSignerVault<E>, proposal: Option<&Manifest>| {
            let (head, proofs) = self.fresh(vault, id, action)?;
            head.verify_order(
                action,
                id,
                &self.genesis.ica_transcript.pk_bytes,
                evidence,
                &proofs,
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
                v.pin_approval(ConsumedNonceFrame {
                    kind: Kind::AttemptApproval,
                    key_slot: e.context.key_slot,
                    epoch: auth.state.epoch,
                    primary_id: id,
                    sub_slot: u32::from(e.next_attempt),
                    bitmap: 0,
                    key_id: *e.context.key_id,
                    request_digest: *e.context.request_digest,
                    binding_digest: *decision,
                })
                .await?;
                auth.call()?;
                Ok(vote(
                    *decision,
                    sign_threshold_vote(node, stage, &decision, key.raw_sk_bytes())?,
                ))
            }
            SigningStep::Send { input } => {
                let (header, deliveries) = v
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
                Ok(Reply::Outbox { header, deliveries })
            }
            SigningStep::Receive { input, messages } => {
                if live.inbox.is_some() || live.winner.is_some() {
                    return Err("worker busy".into());
                }
                let (inbox, ready) = v
                    .receive_batch(
                        auth,
                        &input.leaves,
                        &input.paths,
                        &messages,
                        &input.entries(),
                    )
                    .await?;
                live.inbox = Some(inbox);
                Ok(Reply::Ready { node, ready })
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
                    .is_none_or(|(d, _)| d != &material)
                {
                    return Err("no preprocessing for selected participants".into());
                }
                let sig = v
                    .approve_lock(
                        auth,
                        live.inbox.as_ref().ok_or("empty inbox")?,
                        &headers,
                        &ready,
                    )
                    .await?;
                Ok(vote(digest, sig))
            }
            SigningStep::Answer {
                header,
                delivery,
                complaint,
            } => Ok(Reply::Answer {
                replay: v.answer_delivery(auth, header, delivery, complaint).await?,
            }),
            SigningStep::Evaluate => {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                let position = (s.batch.bundle_id, s.batch.batch_idx);
                let (net, material) = self.group(
                    v,
                    &s.manifest,
                    s.batch.batch_idx,
                    &s.participants,
                    Some(&auth),
                )?;
                let (saved, prep) = live.prep.remove(&position).ok_or("missing preprocessing")?;
                if saved != material {
                    return Err("inventory mismatch".into());
                }
                let inbox = live.inbox.take().ok_or("empty inbox")?;
                let tr = v
                    .data
                    .offline
                    .as_ref()
                    .ok_or("missing local key")?
                    .signing_transcript(v.data.key_slot, v.data.epoch)?;
                let io = SealedDelivery::for_network(&net, &v.data)?;
                let mesh = Mesh::connect_for(&net, &v.data, &io, *decision)?;
                let current = authorize(v, None)?;
                let batch = v.enter_mpc(current, inbox, mesh).await?;
                let checked = v.evaluate_prepared(batch, &tr, prep, material)?;
                let renewed = authorize(v, None)?;
                v.pin(&renewed, stage).await?;
                renewed.call()?;
                let (slot, checks_root, signature) = match checked {
                    CheckedBatch::Rejected { checks_root, vote } => (None, checks_root, vote),
                    CheckedBatch::Accepted {
                        winner,
                        slot,
                        checks_root,
                        vote,
                    } => {
                        live.winner = Some(winner);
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
                    .signing_transcript(v.data.key_slot, v.data.epoch)?;
                let checked = live.winner.take().ok_or("no checked winner")?;
                let (result, ack) = v.release_checked(auth, checked, &tr, &votes).await?;
                live.prep.clear();
                Ok(Reply::Released {
                    node,
                    signature: result.signature.to_vec().into(),
                    ack,
                })
            }
            SigningStep::Close => {
                let key = v.pin(&auth, stage).await?;
                let digest = hash("CloseThresholdAttempt", &e)?;
                auth.call()?;
                Ok(vote(
                    digest,
                    sign_threshold_vote(node, stage, &digest, key.raw_sk_bytes())?,
                ))
            }
        }
    }
}
