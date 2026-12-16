//! All-holder replenishment. Only the operator signs the transaction. A ready vote is released only
//! after every holder has persisted the same prospective committee output.
use super::*;
use qtn_core::{
    chain_kernel::SystemPrimitivePayload,
    pq_vetkd::{vetkd_epoch_header, VETKD_RESHARE_SELFTEST_SLOT_ID},
};
use qtn_mpc::vetkd_trapdoor_dkg::{
    run_offline_perturbation_pool_replenish_mpc, TrapdoorMpcChannel,
};

type Generated = (
    LocalMpcParticipant<Mesh>,
    Option<qtn_core::pq_vetkd::ReplicaVetKdShare>,
);

pub(super) struct PendingPool {
    pub capacity: u64,
    start: u64,
    state: CommitteeEpochState,
    current: Hash,
    resume: Option<crate::signer_vault::SignerVaultData>,
    generation: std::thread::JoinHandle<Result<Generated, String>>,
}

impl PendingPool {
    pub fn ready(&self) -> bool {
        self.generation.is_finished()
    }
}

pub const LOW_WATER: u64 = qtn_core::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64 / 2;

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
        let threshold = state.threshold;
        // The background thread owns the mesh and an immutable epoch snapshot.
        // Only the worker event loop can publish records to the active vault.
        let generation = std::thread::Builder::new()
            .name("vetkd-refill".into())
            .spawn(move || {
                let Some(mut rep) = work else {
                    return Ok((actor, None));
                };
                let mut cursor = start;
                while cursor < new_capacity {
                    let count = (new_capacity - cursor).min(4) as usize;
                    let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
                        &mut actor,
                        epoch,
                        threshold,
                        cursor,
                        count,
                        &rep.mpk,
                        &rep.r_trap_share,
                        rep.lr_q2_share
                            .as_ref()
                            .ok_or("missing epoch Schur factor")?,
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
                Ok((actor, Some(rep)))
            })
            .map_err(|e| e.to_string())?;
        Ok(PendingPool {
            capacity: new_capacity,
            start,
            state,
            current,
            resume: pending.filter(|_| resume),
            generation,
        })
    }

    pub(super) async fn finish_pool<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
        pending: PendingPool,
    ) -> Result<SystemPrimitivePayload, String> {
        let PendingPool {
            capacity: new_capacity,
            start,
            state,
            current,
            resume,
            generation,
        } = pending;
        let (mut actor, generated) = generation.join().map_err(|_| "refill thread stopped")??;
        let node = v.data.node_id;
        let epoch = state.epoch;
        if v.data.epoch != epoch
            || v.pending_rotation()?.is_some()
            || v.verified_commitment()? != current
        {
            return Err("pool epoch or active commitment changed".into());
        }
        let chain = &self.genesis.chain_id;
        let master = self.genesis.vetkd_mpk.for_epoch(&state)?;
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
        let output = pool_output(&state, &headers)?;
        if old_output.is_some_and(|old| old != output) {
            return Err("inconsistent saved pool".into());
        }
        next.offline
            .as_mut()
            .ok_or("missing stored committee")?
            .output = output;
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
