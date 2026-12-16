//! All-holder replenishment. Only the operator signs the transaction. A ready vote is released only
//! after every holder has persisted the same prospective committee output.
use super::*;
use crate::ceremony_net::MeshAbort;
use qtn_core::{
    chain_kernel::SystemPrimitivePayload,
    pq_vetkd::{
        vetkd_epoch_header, ReplicaVetKdShare, SecretMatrix, VETKD_RESHARE_SELFTEST_SLOT_ID,
    },
};
use qtn_mpc::vetkd_trapdoor_dkg::{
    run_offline_perturbation_pool_replenish_mpc, run_schur_factor_lr_mpc, TrapdoorMpcChannel,
};

type Generated = (LocalMpcParticipant<Mesh>, Option<ReplicaVetKdShare>);

pub(super) struct PendingPool {
    pub capacity: u64,
    start: u64,
    state: CommitteeEpochState,
    current: Hash,
    resume: Option<crate::signer_vault::SignerVaultData>,
    abort: MeshAbort,
    generation: Option<std::thread::JoinHandle<Result<Generated, String>>>,
}

impl PendingPool {
    pub fn ready(&self) -> bool {
        self.generation
            .as_ref()
            .is_some_and(|task| task.is_finished())
    }
}

impl Drop for PendingPool {
    fn drop(&mut self) {
        // finish_pool takes ownership of the actor for the readiness vote.
        if let Some(task) = self.generation.take() {
            self.abort.shutdown();
            let _ = task.join();
        }
    }
}

pub const LOW_WATER: u64 = qtn_core::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64 / 2;

/// Negotiate once per batch series. Even a single missing cache entry
/// requires *all* participants to take the same distributed factorization path.
fn generate_slots<C: TrapdoorMpcChannel>(
    actor: &mut C,
    rep: &mut ReplicaVetKdShare,
    start: u64,
    new_capacity: u64,
) -> Result<(), String> {
    let n = actor.member_ids().len();
    let threshold = rep.mpk.threshold;
    if rep.node_id != actor.local_id() || n != rep.mpk.num_parties || !(2..=n).contains(&threshold)
    {
        return Err("wrong refill participant or threshold".into());
    }
    let flags = actor.broadcast_public(44, &[u8::from(rep.lr_q2_share.is_some())])?;
    if flags.len() != n
        || flags
            .iter()
            .any(|flag| !matches!(flag.as_slice(), [0] | [1]))
    {
        return Err("invalid Schur cache status".into());
    }
    if flags.iter().any(|flag| flag[0] == 0) {
        rep.lr_q2_share = Some(SecretMatrix(run_schur_factor_lr_mpc(
            actor,
            threshold - 1,
            (n - threshold).min((n - 1) / 2),
            &rep.r_trap_share,
        )?));
    }
    let factor = rep
        .lr_q2_share
        .as_deref()
        .ok_or("inconsistent Schur cache status")?;
    let mut cursor = start;
    while cursor < new_capacity {
        let count = (new_capacity - cursor).min(4) as usize;
        let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
            actor,
            rep.epoch,
            threshold,
            cursor,
            count,
            &rep.mpk,
            &rep.r_trap_share,
            factor,
        )?;
        for (id, slot) in slots {
            rep.public_anchor
                .perturb_commitments
                .insert(id, Id::new(slot.perturbation_commitment));
            rep.perturbation_pool.insert(id, slot);
        }
        rep.public_anchor.pool_v_off_packed.extend(public);

        cursor += count as u64;
    }
    Ok(())
}

fn pool_output(state: &CommitteeEpochState, headers: &Headers) -> Result<Id, String> {
    hash(
        "CommitteeKeys",
        &(
            &state.public_key_bytes,
            headers,
            &state.pairwise_seed_commitments,
        ),
    )
    .map(Id::new)
}

impl WorkerNetwork {
    /// Keep serving the old pool until the exact new commitments are finalized.
    pub async fn reconcile_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<(), String> {
        let Some(next) = v.pending_pool(pass)? else {
            return Ok(());
        };
        let node = v.data.node_id;
        let proposed = next.active_share_commitment()?;
        let (head, proofs) =
            self.fresh(v, 0, action_digest("ReplenishVetKdPool", node, &proposed)?)?;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing pool committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing pool accounting".into());
        };
        if state.epoch != next.epoch
            || state.share_commitments.get(&node).map(|x| **x) != Some(proposed)
        {
            return Ok(());
        }
        let output = pool_output(&state, &state.share_commitments)?;
        if next.offline.as_ref().map(|k| k.output) != Some(output) {
            return Err("different finalized pool roster".into());
        }
        let (height, digest) = head.checkpoint();
        let (_, _, _, scope) = v.verified_checkpoint()?.ok_or("missing pool checkpoint")?;
        head.still_fresh()?;
        v.checkpoint(height, digest, g.threshold_accounting.master.used, scope)
            .await?;
        v.accept_pool(next, proposed).await
    }

    pub async fn replenish_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        new_capacity: u64,
    ) -> Result<SystemPrimitivePayload, String> {
        let pending = self.start_pool(v, pass, new_capacity, false).await?;
        self.finish_pool(v, pass, pending).await
    }

    pub(super) async fn start_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        new_capacity: u64,
        automatic: bool,
    ) -> Result<PendingPool, String> {
        let node = v.data.node_id;
        let epoch = v.data.epoch;
        if v.data.key_slot != Slot::VetKd || v.pending_rotation()?.is_some() {
            return Err("replenishment requires the active vetKD vault".into());
        }
        self.vetkd_key(v)?;
        let chain = &self.genesis.chain_id;
        let intent = hash("ReplenishVetKdPool", &(chain, epoch, new_capacity))?;
        let (head, proofs) =
            self.fresh(v, 0, action_digest("ReplenishVetKdPool", node, &intent)?)?;
        let DecodedStateEntry::CommitteeEpoch(state) =
            head.lookup(&proofs, comm_state_key(Slot::VetKd))?
        else {
            return Err("missing pool committee".into());
        };
        let DecodedStateEntry::Global(g) = head.lookup(&proofs, global_state_key())? else {
            return Err("missing pool accounting".into());
        };
        let usage = &g.threshold_accounting;
        let master = self.genesis.vetkd_mpk.for_epoch(&state)?;
        usage.validate(master.master_key_id()?)?;
        usage.require_active(Some(&state), Slot::VetKd)?;
        let start = usage.vetkd_epoch_pool_capacity(epoch);
        if !usage.signed_genesis
            || usage.master.retired
            || state.epoch != epoch
            || state.pending_reshare.is_some()
            || new_capacity <= start
            || new_capacity > qtn_core::threshold::MASTER_LIMIT
            || !self.peers.keys().eq(state.members.keys())
        {
            return Err("wrong epoch, capacity or peer set for pool".into());
        }
        if automatic
            && (usage.vetkd_epoch_remaining_slots(epoch) > LOW_WATER
                || new_capacity
                    != start
                        .saturating_add(LOW_WATER)
                        .min(qtn_core::threshold::MASTER_LIMIT))
        {
            return Err("unconfirmed automatic refill request".into());
        }
        if new_capacity - start > 4095 {
            return Err("requested batch exceeds the active anchor window".into());
        }
        let mut regs = BTreeMap::new();
        for (&id, who) in &state.members {
            let DecodedStateEntry::L2Signer(mut reg) =
                head.lookup(&proofs, signer_state_key(who))?
            else {
                return Err("missing pool member".into());
            };
            if let Some(ek) = state.transport_keys.get(&id) {
                reg.kem_ek = ek.clone();
            }
            if !reg.active
                || self.peers[&id].auth != reg.auth_pk
                || self.peers[&id].transport != reg.kem_ek
            {
                return Err("unavailable or unpinned pool member".into());
            }
            regs.insert(*who, reg);
        }
        let roster = Roster {
            state: &state,
            registrations: &regs,
        }
        .root()?;
        let (scope, sk) = v.local_identity(
            chain,
            usage.master.master_key_id,
            &state,
            &local_member(node, &state, &regs)?,
        )?;
        let (h, d) = head.checkpoint();
        head.still_fresh()?;
        v.checkpoint(h, d, usage.master.used, scope).await?;
        v.observe_slot_usage(
            epoch,
            h,
            usage
                .vetkd_epoch_used
                .get(&epoch)
                .copied()
                .unwrap_or_default(),
        )?;
        let net = Network {
            plan: Plan {
                chain: chain.clone(),
                slot: Slot::VetKd,
                key: usage.master.master_key_id,
                epoch,
                number: new_capacity,
                participants: state.members.keys().copied().collect(),
                roster_root: Network::root(&self.peers)?,
                width: 0,
                proving_parallelism: 1,
            },
            peers: self.peers.clone(),
        };
        let session = hash(
            "ReplenishVetKdPool",
            &(chain, epoch, start, new_capacity, roster),
        )?;
        let io = SealedDelivery::for_network(&net, &v.data)?;
        let mesh = if automatic {
            Mesh::connect_online(&net, &v.data, &io, session)?
        } else {
            Mesh::connect_for(&net, &v.data, &io, session)?
        };
        let abort = mesh.abort_handle()?;
        let keys = net.peers.iter().map(|(&id, p)| (id, *p.auth)).collect();
        let mut actor = LocalMpcParticipant::new(
            node,
            (state.threshold - 1) / 2,
            session,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            mesh,
        )?;
        let pending = v.pending_pool(pass)?;
        let old_output = pending
            .as_ref()
            .and_then(|x| x.offline.as_ref())
            .map(|x| x.output);
        let versions =
            actor.broadcast_public(40, old_output.as_ref().map_or(&[], |x| x.as_slice()))?;
        let resume = !versions[0].is_empty() && versions.iter().all(|b| b == &versions[0]);
        let current = v.verified_commitment()?;
        let work = if resume {
            None
        } else {
            let mut rep = (*v.load_cached_vetkd_share(epoch, &master)?).clone();
            if rep
                .public_anchor
                .perturb_commitments
                .keys()
                .any(|&slot| slot >= start && slot != VETKD_RESHARE_SELFTEST_SLOT_ID)
            {
                return Err("overlapping pool slots".into());
            }
            v.restore_public_slots(&mut rep)?;
            let live: BTreeSet<_> = rep
                .public_anchor
                .perturb_commitments
                .keys()
                .copied()
                .filter(|&id| v.has_slot_record(&rep, id))
                .collect();
            rep.public_anchor
                .perturb_commitments
                .retain(|id, _| live.contains(id));
            rep.public_anchor
                .pool_v_off_packed
                .retain(|id, _| live.contains(id));
            if live.len() + (new_capacity - start) as usize > 4096 {
                return Err("active vetKD anchor window full".into());
            }
            rep.runtime_slots
                .lock()
                .map_err(|_| "poisoned slot cache")?
                .loaded_spill_cache
                .clear();
            Some(rep)
        };
        // The background thread owns the mesh and an immutable epoch snapshot.
        // Only the worker event loop can publish records to the active vault.
        let generation = std::thread::Builder::new()
            .name("vetkd-refill".into())
            .spawn(move || {
                let Some(mut rep) = work else {
                    return Ok((actor, None));
                };
                generate_slots(&mut actor, &mut rep, start, new_capacity)?;
                Ok((actor, Some(rep)))
            })
            .map_err(|e| e.to_string())?;
        Ok(PendingPool {
            capacity: new_capacity,
            start,
            state,
            current,
            resume: pending.filter(|_| resume),
            abort,
            generation: Some(generation),
        })
    }

    pub(super) async fn finish_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        mut pending: PendingPool,
    ) -> Result<SystemPrimitivePayload, String> {
        let (mut actor, generated) = pending
            .generation
            .take()
            .ok_or("missing refill task")?
            .join()
            .map_err(|_| "refill thread stopped")??;
        let new_capacity = pending.capacity;
        let start = pending.start;
        let current = pending.current;
        let resume = pending.resume.take();
        let state = &pending.state;
        let node = v.data.node_id;
        let epoch = state.epoch;
        if v.data.epoch != epoch
            || v.pending_rotation()?.is_some()
            || v.verified_commitment()? != current
        {
            return Err("pool epoch or active commitment changed".into());
        }
        let chain = &self.genesis.chain_id;
        let master = self.genesis.vetkd_mpk.for_epoch(state)?;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let old_output = resume
            .as_ref()
            .and_then(|n| n.offline.as_ref())
            .map(|k| k.output);
        let mut next = if let Some(rep) = generated {
            v.save_pool_slots(&rep, start, new_capacity).await?;
            let mut bytes = vetkd_epoch_header(&rep)?;
            let mut next = v.data.clone();
            if let Some(old) = next.vetkd_mp12_payload.as_mut() {
                old.as_mut().zeroize();
            }
            next.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *bytes)));
            next
        } else {
            resume.ok_or("missing saved pool")?
        };
        let restored = qtn_core::committee::vetkd_share_from_vault_bytes(
            node,
            epoch,
            &master,
            next.vetkd_mp12_payload
                .as_ref()
                .ok_or("missing pool payload")?,
            next.pairwise_prf_book(),
        )?;
        if !v.has_slot_record(&restored, start)
            || !v.has_slot_record(&restored, new_capacity - 1)
            || v.has_slot_record(&restored, new_capacity)
        {
            return Err("wrong staged pool boundary".into());
        }
        let local = restored.public_anchor.anchor_commitment(epoch, node)?;
        let commitments = actor.broadcast_public(41, &local)?;
        let mut headers = Headers::new();
        for (&id, raw) in state.members.keys().zip(commitments) {
            let digest = raw.try_into().map_err(|_| "wrong commitment length")?;
            let _ = qtn_zk::poseidon::bytes_to_digest(&digest)?;
            headers.insert(id, Id::new(digest));
        }
        let output = pool_output(state, &headers)?;
        if old_output.is_some_and(|old| old != output) {
            return Err("inconsistent saved pool".into());
        }
        // A directly provisioned dev vault has no offline DKG record yet.
        // Persist its verified epoch-one context with the new commitments.
        let mut key = self.vetkd_key(v)?.clone();
        key.output = output;
        key.commitments.clone_from(&headers);
        next.offline = Some(key);
        v.stage_pool(&next, pass).await?;
        if actor
            .broadcast_public(42, output.as_slice())?
            .iter()
            .any(|b| b.as_slice() != output.as_slice())
        {
            return Err("pool readiness disagreement".into());
        }
        let digest = hash(
            "ReplenishVetKdPool",
            &(chain, epoch, new_capacity, &headers),
        )?;
        let vote = sign_threshold_vote(node, "ReplenishVetKdPool", &digest, sk.raw_sk_bytes())?;
        let mut votes = Votes::new();
        for (&id, sig) in state.members.keys().zip(actor.broadcast_public(43, &vote)?) {
            qtn_core::p2p_node::verify_threshold_vote(
                id,
                "ReplenishVetKdPool",
                &digest,
                &sig,
                &self.peers[&id].auth,
            )?;
            votes.insert(id, ByteBuf::from(sig));
        }
        Ok(SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
            epoch,
            new_capacity,
            new_share_commitments: headers,
            votes,
        })
    }
}

#[cfg(test)]
#[test]
fn dev_epoch_refills_and_repairs_a_single_missing_factor() {
    use qtn_core::{
        pq_vetkd::{
            aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
            derive_quorum_encrypted_vetkd_shares, generate_transport_keypair,
            replica_vetkd_share_from_vault_bytes, reshare_pq_vetkd_committee_with_ids,
            run_pq_vetkd_dkg_with_ids, vetkd_ibe_encrypt,
        },
        shamir::setup_pairwise_prf_network_for_ids,
    };
    use qtn_mpc::{
        aead_channel::MpcPeerPrivateIdentity, vetkd_trapdoor_dkg::build_scoped_aead_endpoints,
    };
    use rand::SeedableRng;

    // A detached header is sufficient to start a refill. Rehydrate only
    // the public offsets from the old slots, as the worker does.
    fn reload(rep: &ReplicaVetKdShare) -> ReplicaVetKdShare {
        let raw = vetkd_epoch_header(rep).unwrap();
        let mut restored = replica_vetkd_share_from_vault_bytes(
            rep.node_id,
            rep.epoch,
            &rep.mpk,
            &raw,
            rep.prf_book.clone(),
        )
        .unwrap();
        assert!(restored.lr_q2_share.as_deref() == rep.lr_q2_share.as_deref());
        restored
            .public_anchor
            .restore_public_slots(|id, _| Some(rep.public_anchor.pool_v_off_packed[&id].to_vec()))
            .unwrap();
        restored
    }

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(44);
    let ids = [2, 8, 21, 30];
    let first = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (master, initial) = run_pq_vetkd_dkg_with_ids(1, 3, &ids, 1, &first, &mut rng).unwrap();
    let next = setup_pairwise_prf_network_for_ids(&ids, &mut rng);
    let (rotated, reshared) =
        reshare_pq_vetkd_committee_with_ids(&initial, 2, 3, &ids, 1, &next, &mut rng).unwrap();
    let ct = vetkd_ibe_encrypt(&master, "chain:test|pool", "alice", b"refilled", &mut rng);
    let keys = ids
        .iter()
        .map(|&id| {
            (
                id,
                MpcPeerPrivateIdentity::from_seeds(id, &[id as u8; 32], &[id as u8; 64]),
            )
        })
        .collect();
    for (epoch, mpk, mut reps) in [(1, master, initial), (2, rotated, reshared)] {
        assert!(reps.values().all(|r| r.lr_q2_share.is_some()));
        if epoch == 2 {
            reps.get_mut(&21).unwrap().lr_q2_share = None;
        }
        let links =
            build_scoped_aead_endpoints("test", epoch, [epoch as u8; 32], &keys, &mut rng).unwrap();
        let refilled = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (node, mut link) in links {
                let mut rep = reload(&reps[&node]);
                handles.push(scope.spawn(move || {
                    generate_slots(&mut link, &mut rep, 1, 2).unwrap();
                    assert!(rep.lr_q2_share.is_some());
                    assert!(reload(&rep).lr_q2_share.is_some());
                    (node, rep)
                }));
            }
            handles
                .into_iter()
                .map(|task| task.join().unwrap())
                .collect::<BTreeMap<_, _>>()
        });
        if epoch == 1 {
            assert!(ids
                .iter()
                .all(|id| refilled[id].lr_q2_share.as_deref() == reps[id].lr_q2_share.as_deref()));
        }
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let (shares, _) = derive_quorum_encrypted_vetkd_shares(
            &refilled,
            &ids[..3],
            epoch,
            1,
            "chain:test|pool",
            "alice",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let aggregate = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
        assert_eq!(
            client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &aggregate).unwrap(),
            b"refilled"
        );
    }
}

#[cfg(test)]
#[test]
fn cancelling_a_refill_interrupts_the_actor_before_rebinding() {
    crate::ceremony_net::assert_mesh_released_on_drop(|mesh, session| {
        let abort = mesh.abort_handle().unwrap();
        let key = MlDsa65PrivateKey::from_seed_bytes([1; 32]);
        let keys = (1..=3)
            .map(|id| {
                (
                    id,
                    *MlDsa65PrivateKey::from_seed_bytes([id as u8; 32]).raw_pk_bytes(),
                )
            })
            .collect();
        let mut actor = LocalMpcParticipant::new(
            1,
            1,
            session,
            keys,
            Zeroizing::new(*key.raw_sk_bytes()),
            mesh,
        )
        .unwrap();
        let generation = std::thread::spawn(move || {
            actor.broadcast_public(44, &[1])?;
            Ok((actor, None))
        });
        PendingPool {
            capacity: 2,
            start: 1,
            current: [1; 32],
            resume: None,
            state: test_pool_state(),
            abort,
            generation: Some(generation),
        }
    });
}

#[cfg(test)]
fn test_pool_state() -> CommitteeEpochState {
    CommitteeEpochState {
        key_slot: Slot::VetKd,
        epoch: 1,
        threshold: 3,
        public_key_bytes: ByteBuf::new(),
        transport_keys: Default::default(),
        members: Default::default(),
        share_commitments: Default::default(),
        pending_reshare: None,
        pairwise_seed_commitments: Default::default(),
        pair_versions: Default::default(),
        active_signing_disputes: Default::default(),
    }
}

#[cfg(test)]
#[test]
fn dev_pool_uses_genesis_commitments_and_epoch_transport_pins() {
    let mut genesis = QtnGenesisTemplate::deterministic("pool", 7, 0, BTreeMap::new());
    let mut state = test_pool_state();
    let snapshot = &mut genesis.genesis_snapshot;
    let transcript = Id::new([11; 32]);
    let mut expected = BTreeMap::new();
    for id in 1..=3u32 {
        let key = MlDsa65PrivateKey::from_seed_bytes([id as u8; 32]);
        let auth_pk = ByteArray::new(*key.raw_pk_bytes());
        let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &*auth_pk, 0);
        let kem_ek = ByteBuf::from(vec![id as u8; 32]);
        state.members.insert(id, account);
        state.share_commitments.insert(id, Id::new([id as u8; 32]));
        if id == 2 {
            state.transport_keys.insert(id, ByteBuf::from(vec![9; 32]));
        }
        let transport = state.transport_keys.get(&id).unwrap_or(&kem_ek);
        expected.insert(
            id,
            Id::new(hash("OfflinePeer", &(id, &auth_pk, transport)).unwrap()),
        );
        snapshot.l2_signers.push((
            account,
            L2SignerRegistration {
                account,
                auth_pk,
                kem_ek,
                active: true,
                endpoint_hint: String::new(),
                registered_height: 0,
                key_lock_until_height: 0,
            },
        ));
    }
    snapshot.committee_epochs.push((Slot::VetKd, state.clone()));
    let key = StoredKey::dev_vetkd(&genesis, transcript).unwrap();
    assert_eq!(key.transcript_root, transcript);
    assert_eq!(key.roster, expected);
    assert_eq!(key.commitments, state.share_commitments);
    assert_eq!(key.output, pool_output(&state, &key.commitments).unwrap());
    genesis.genesis_snapshot.l2_signers.pop();
    assert!(StoredKey::dev_vetkd(&genesis, transcript).is_err());
}
