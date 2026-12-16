//! The supervisor names a finalized decision. All SampleG traffic stays
//! between its authenticated participants, including the final transcript echo.
use super::*;
use crate::ceremony_net::MeshAbort;
use qtn_mpc::active::{MpcTransport, Packet};

pub(crate) const DOMAIN: u8 = 47;
pub(crate) const MAX_PACKET: usize = 4 * qtn_core::mp12_mpc::MAX_VETKD_MPC_PACKET_SCALARS + 4096;

impl WorkerNetwork {
    pub(super) fn authorize_vetkd<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        call_id: u64,
        decision: Id,
        action: Hash,
    ) -> Result<VerifiedOrder, String> {
        let (head, proofs) = self.fresh(v, call_id, action)?;
        head.authorize(
            action,
            call_id,
            &self.genesis.ica_transcript.pk_bytes,
            &[],
            &proofs,
            *decision,
            false,
        )
    }

    pub(super) fn sample_g_mesh<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        auth: &VerifiedOrder,
        decision: Id,
    ) -> Result<(Mesh, Hash), String> {
        let e = auth.call()?.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        if d.signers.len() != auth.state.threshold
            || !d.signers.contains(&v.data.node_id)
            || d.signers.windows(2).any(|w| w[0] >= w[1])
            || auth.expected != *decision
        {
            return Err("wrong SampleG quorum".into());
        }
        let mut peers = BTreeMap::new();
        for &id in &d.signers {
            let member = auth.members.get(&id).ok_or("missing SampleG participant")?;
            let peer = [&self.peers, &self.successor_peers]
                .into_iter()
                .filter_map(|m| m.get(&id))
                .find(|p| member.active && member.auth_pk == p.auth && member.kem_ek == p.transport)
                .ok_or_else(|| format!("unverified SampleG endpoint {id}"))?;
            if let Some(key) = &v.data.offline {
                let tag = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
                if key.roster.get(&id) != Some(&tag) {
                    return Err("SampleG DKG pin mismatch".into());
                }
            }
            peers.insert(id, peer.clone());
        }
        let net = Network {
            plan: Plan {
                chain: e.context.chain_id.clone(),
                slot: Slot::VetKd,
                key: e.context.key_id,
                epoch: auth.state.epoch,
                number: d.session_id,
                participants: d.signers.clone(),
                roster_root: Network::root(&peers)?,
                width: 1,
                proving_parallelism: 1,
            },
            peers,
        };
        let session = hash("vetkd-sample-g", &(decision, net.plan.roster_root))?;
        let io = SealedDelivery::for_network(&net, &v.data)?;
        Ok((Mesh::connect_online(&net, &v.data, &io, session)?, session))
    }
}

pub(super) fn run(
    mesh: &mut Mesh,
    session: Hash,
    mut state: InteractiveObliviousSampleG,
    mut msg: VetKdSampleGRoundMsg,
) -> Result<(Vec<u8>, (Hash, Hash)), String> {
    let node = state.node_id;
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() >= Duration::from_secs(60) {
            return Err("SampleG session expired".into());
        }
        let round = u64::from(msg.round) + 1;
        let packet = |receiver, payload, previous, phase, round| Packet {
            session,
            sender: node,
            receiver,
            previous,
            domain: DOMAIN,
            phase,
            round,
            payload: Zeroizing::new(payload),
            signature: Vec::new(),
        };
        let packets = state
            .signer_set
            .iter()
            .map(|&id| {
                let payload =
                    cbor2::to_canonical_vec(&msg.for_recipient(id)).map_err(|e| e.to_string())?;
                Ok::<_, String>(packet(id, payload, *msg.prev_transcript_digest, 0, round))
            })
            .collect::<Result<_, _>>()?;
        let mut incoming = Vec::with_capacity(state.signer_set.len());
        for p in mesh.exchange(packets)? {
            let m: VetKdSampleGRoundMsg = decode(&p.payload, MAX_PACKET)?;
            if m.sender_id != p.sender
                || !m.auth_sig.is_empty()
                || !p.signature.is_empty()
                || m.private_envelopes
                    .iter()
                    .any(|(&id, env)| id != node && !env.ciphertext.is_empty())
            {
                return Err("invalid SampleG mesh sender or envelope".into());
            }
            incoming.push(m);
        }
        match state.step(incoming)? {
            ObliviousSampleGStepOut::NextRound(m) => msg = m,
            ObliviousSampleGStepOut::Done {
                delta_z_packed,
                delta_z_digest,
                final_transcript_digest,
            } => {
                let echo = state
                    .signer_set
                    .iter()
                    .map(|&id| {
                        packet(
                            id,
                            delta_z_digest.to_vec(),
                            final_transcript_digest,
                            1,
                            round + 1,
                        )
                    })
                    .collect();
                if mesh
                    .exchange(echo)?
                    .iter()
                    .any(|p| p.payload.as_slice() != delta_z_digest || !p.signature.is_empty())
                {
                    return Err("SampleG transcript mismatch".into());
                }
                eprintln!(
                    "[vetkd] sample_g_rounds={round} elapsed_ms={}",
                    start.elapsed().as_millis()
                );
                return Ok((delta_z_packed, (delta_z_digest, final_transcript_digest)));
            }
        }
    }
}

use qtn_core::mp12_mpc::{prepare_on_links, PreparedSampleG};

pub(super) struct Preparation {
    ids: Vec<u32>,
    epoch: u64,
    abort: MeshAbort,
    task: Option<std::thread::JoinHandle<Result<PreparedSampleG, String>>>,
    data: Option<PreparedSampleG>,
}

impl Drop for Preparation {
    fn drop(&mut self) {
        self.abort.shutdown();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

impl Preparation {
    fn start(
        mut mesh: Mesh,
        session: Hash,
        node: u32,
        epoch: u64,
        ids: Vec<u32>,
    ) -> Result<Self, String> {
        let abort = mesh.abort_handle()?;
        let seeds = mesh.preparation_seeds()?;
        let members = ids.clone();
        let task = std::thread::Builder::new()
            .name("vetkd-prepare".into())
            .spawn(move || prepare_group(&mut mesh, session, node, epoch, &members, seeds))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            ids,
            epoch,
            abort,
            task: Some(task),
            data: None,
        })
    }

    fn poll(&mut self) -> Result<Option<Id>, String> {
        if self.task.as_ref().is_some_and(|t| t.is_finished()) {
            let task = self.task.take().ok_or("missing preparation task")?;
            self.data = Some(task.join().map_err(|_| "preparation stopped")??);
            self.abort = MeshAbort::default();
        }
        Ok(self.data.as_ref().map(|p| Id::new(p.digest())))
    }

    fn poll_slot(
        slot: &mut Option<Self>,
        ids: &[u32],
        epoch: u64,
    ) -> Result<Option<Option<Id>>, String> {
        let Some(p) = slot.as_mut() else {
            return Ok(None);
        };
        if p.ids != ids || p.epoch != epoch {
            *slot = None;
            return Ok(None);
        }
        match p.poll() {
            Ok(prepared) => Ok(Some(prepared)),
            Err(e) => {
                *slot = None;
                Err(e)
            }
        }
    }

    pub(super) fn take(mut self, digest: Id, epoch: u64) -> Result<PreparedSampleG, String> {
        if self.epoch != epoch || self.poll()? != Some(digest) {
            return Err("stale SampleG preparation".into());
        }
        self.data
            .take()
            .ok_or_else(|| "missing SampleG preparation".into())
    }
}

impl WorkerNetwork {
    pub(super) fn prepare_sample_g<E: Context>(
        &self,
        v: &IsolatedSignerVault<E>,
        live: &mut Session,
        ids: Vec<u32>,
    ) -> Result<Reply, String> {
        if ids.is_empty() {
            live.preparation = None;
            return Ok(Reply::Discarded);
        }
        // A completed refill still owns the Mesh used by the final vote.
        if live.pool.is_some() {
            return Ok(Reply::SampleGPreparation { prepared: None });
        }
        let node = v.data.node_id;
        let epoch = v.data.epoch;
        let key = self.vetkd_key(v)?;
        if v.data.key_slot != Slot::VetKd
            || key.chain != self.genesis.chain_id
            || v.pending_rotation()?.is_some()
            || key.threshold() != ids.len()
            || ids.len() < 3
            || !ids.contains(&node)
            || ids.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("invalid preparation group".into());
        }
        if let Some(prepared) = Preparation::poll_slot(&mut live.preparation, &ids, epoch)? {
            return Ok(Reply::SampleGPreparation { prepared });
        }
        let peers = select_preparation_peers(&self.peers, &self.successor_peers, &ids, &key.roster)?;
        let net = Network {
            plan: Plan {
                chain: key.chain.clone(),
                slot: Slot::VetKd,
                key: key.key_id,
                epoch,
                number: 1,
                participants: ids.clone(),
                roster_root: Network::root(&peers)?,
                width: 1,
                proving_parallelism: 1,
            },
            peers,
        };
        let session = hash("VetKdPreparation", &net.plan)?;
        let io = SealedDelivery::for_network(&net, &v.data)?;
        let mesh = Mesh::connect_online(&net, &v.data, &io, session)?;
        live.preparation = Some(Preparation::start(mesh, session, node, epoch, ids)?);
        Ok(Reply::SampleGPreparation { prepared: None })
    }
}

fn select_preparation_peers(
    primary: &BTreeMap<u32, Peer>,
    successor: &BTreeMap<u32, Peer>,
    ids: &[u32],
    roster: &BTreeMap<u32, Id>,
) -> Result<BTreeMap<u32, Peer>, String> {
    let mut peers = BTreeMap::new();
    for &id in ids {
        let expected = roster.get(&id).ok_or("unverified preparation peer")?;
        let mut found = None;
        for table in [primary, successor] {
            let Some(peer) = table.get(&id) else {
                continue;
            };
            let pin = Id::new(hash("OfflinePeer", &(id, &peer.auth, &peer.transport))?);
            if pin == *expected {
                found = Some(peer.clone());
                break;
            }
        }
        let peer = found.ok_or("unverified preparation peer")?;
        peers.insert(id, peer);
    }
    Ok(peers)
}

fn prepare_group(
    mesh: &mut Mesh,
    session: Hash,
    node: u32,
    epoch: u64,
    members: &[u32],
    seeds: BTreeMap<u32, Hash>,
) -> Result<PreparedSampleG, String> {
    prepare_on_links(
        node,
        epoch,
        members,
        seeds,
        session,
        |r, previous, packets| {
            let out = packets
                .into_iter()
                .map(|(receiver, payload)| Packet {
                    session,
                    sender: node,
                    receiver,
                    round: u64::from(r) + 1,
                    domain: DOMAIN,
                    phase: 2,
                    previous,
                    payload,
                    signature: vec![],
                })
                .collect();
            mesh.exchange(out)?
                .into_iter()
                .map(|p| {
                    if !p.signature.is_empty() {
                        return Err("unexpected preparation signature".into());
                    }
                    Ok((p.sender, p.payload))
                })
                .collect()
        },
    )
}

#[cfg(test)]
#[test]
fn preparation_peers_follow_rotated_pins_and_clear_failed_polls() {
    let peer = |id: u32, transport: u8| Peer {
        addr: format!("127.0.0.1:{}", 19000 + id),
        auth: ByteArray::new([id as u8; qtn_core::ring::PK_BYTES]),
        transport: ByteBuf::from(vec![transport; 32]),
    };
    let pin = |id: u32, p: &Peer| {
        Id::new(hash("OfflinePeer", &(id, &p.auth, &p.transport)).unwrap())
    };
    let primary = BTreeMap::from([(1, peer(1, 1)), (2, peer(2, 1)), (3, peer(3, 1))]);
    let successor = BTreeMap::from([(1, peer(1, 2)), (2, peer(2, 2)), (4, peer(4, 2))]);
    let rotated_roster = successor
        .iter()
        .map(|(&id, p)| (id, pin(id, p)))
        .collect::<BTreeMap<_, _>>();
    let selected =
        select_preparation_peers(&primary, &successor, &[1, 2, 4], &rotated_roster).unwrap();
    assert_eq!(selected, successor);
    assert!(select_preparation_peers(&primary, &BTreeMap::new(), &[1, 2, 4], &rotated_roster).is_err());

    let mut failed = Some(Preparation {
        ids: vec![1, 2, 3],
        epoch: 1,
        abort: MeshAbort::default(),
        task: Some(std::thread::spawn(|| Err("mpc peer 2: connection timeout".into()))),
        data: None,
    });
    while !failed.as_ref().unwrap().task.as_ref().unwrap().is_finished() {
        std::thread::sleep(Duration::from_millis(1));
    }
    let err = Preparation::poll_slot(&mut failed, &[1, 2, 3], 1).unwrap_err();
    assert_eq!(err, "mpc peer 2: connection timeout");
    assert!(failed.is_none());
    assert_eq!(Preparation::poll_slot(&mut failed, &[1, 2, 3], 1).unwrap(), None);
}

#[cfg(test)]
#[test]
fn cancelling_preparation_releases_the_listener_port() {
    crate::ceremony_net::assert_mesh_released_on_drop(|mesh, session| {
        Preparation::start(mesh, session, 1, 1, vec![1, 2, 3]).unwrap()
    });
}

#[cfg(test)]
#[test]
fn mesh_routes_private_sample_g_and_recovers_the_identity() {
    use crate::signer_vault::SignerVaultData;
    use qtn_core::pq_vetkd::*;
    use rand::SeedableRng;

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(4321);
    let books = qtn_core::shamir::setup_pairwise_prf_network(7, &mut rng);
    let (master, reps) =
        run_pq_vetkd_dkg_with_ids(1, 5, &[1, 2, 3, 4, 5, 6, 7], 1, &books, &mut rng).unwrap();
    let ids = vec![1, 2, 4, 5, 7];
    let mut peers = BTreeMap::new();
    let mut vaults = Vec::new();
    let mut sockets = Vec::new();
    for &node in &ids {
        let v =
            SignerVaultData::generate_fresh(node, Slot::VetKd, 1, vec![], vec![], BTreeMap::new());
        let key = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
        let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        peers.insert(
            node,
            Peer {
                addr: sock.local_addr().unwrap().to_string(),
                auth: ByteArray::new(*key.raw_pk_bytes()),
                transport: v.kem_ek.clone(),
            },
        );
        sockets.push(sock);
        vaults.push(v);
    }
    let net = Network {
        plan: Plan {
            chain: "bench".into(),
            slot: Slot::VetKd,
            key: Id::new(master.master_key_id().unwrap()),
            epoch: 1,
            number: 42,
            participants: ids.clone(),
            roster_root: Network::root(&peers).unwrap(),
            width: 1,
            proving_parallelism: 1,
        },
        peers,
    };
    let session = hash("vetkd-sample-g", &(Id::new([9; 32]), net.plan.roster_root)).unwrap();
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    drop(sockets);
    let preparation = hash("VetKdPreparation", &net.plan).unwrap();
    let mut jobs = std::thread::scope(|scope| {
        let mut handles = vec![];
        for v in &vaults {
            let (net, ids) = (&net, ids.clone());
            handles.push(scope.spawn(move || {
                let io = SealedDelivery::for_network(net, v).unwrap();
                let mesh = Mesh::connect_online(net, v, &io, preparation).unwrap();
                Preparation::start(mesh, preparation, v.node_id, 1, ids).unwrap()
            }));
        }
        handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    // Only the first worker has seen an idle status poll. The rest must
    // harvest their completed job directly when the order arrives.
    let until = std::time::Instant::now() + Duration::from_secs(90);
    while jobs.iter().any(|p| !p.task.as_ref().unwrap().is_finished()) {
        assert!(std::time::Instant::now() < until, "preparation timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
    let digest = jobs[0].poll().unwrap().unwrap();
    let shares = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (v, job) in vaults.iter().zip(jobs) {
            let (net, ids, rep, tpk) = (&net, &ids, &reps[&v.node_id], &tpk);
            handles.push(scope.spawn(move || {
                let prepared = job.take(digest, 1).unwrap();
                let io = SealedDelivery::for_network(net, v).unwrap();
                let mut mesh = Mesh::connect_online(net, v, &io, session).unwrap();
                let (state, msg) = InteractiveObliviousSampleG::start_prepared(
                    rep,
                    ids,
                    42,
                    0,
                    "test",
                    "alice",
                    None,
                    None,
                    Some(prepared),
                )
                .unwrap();
                let (delta, _) = run(&mut mesh, session, state, msg).unwrap();
                replica_derive_encrypted_vetkd_share_with_delta(
                    rep, ids, 42, 0, "test", "alice", None, tpk, &delta,
                )
                .unwrap()
            }));
        }
        handles
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    let agg = aggregate_encrypted_vetkd_shares(&shares, ids.len()).unwrap();
    client_recover_and_verify_identity_key(&master, &tsk, "test", "alice", &agg).unwrap();
}
