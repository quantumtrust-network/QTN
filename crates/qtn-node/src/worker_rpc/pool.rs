//! Operator-driven, all-holder replenishment. A ready vote is released only
//! after every holder has persisted the same prospective committee output.
use super::*;
use qtn_core::{
    chain_kernel::SystemPrimitivePayload,
    pq_vetkd::{try_replica_vetkd_share_to_vault_bytes, VETKD_RESHARE_SELFTEST_SLOT_ID},
};
use qtn_mpc::vetkd_trapdoor_dkg::{
    run_offline_perturbation_pool_replenish_mpc, TrapdoorMpcChannel,
};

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
        // Reject impossible requests before running the offline ceremony.
        // Exact inner and encrypted sizes are checked again before voting.
        let min_slot_bytes = (qtn_core::pq_vetkd::VETKD_MP12_PERTURB_POLYS
            + qtn_core::pq_vetkd::VETKD_M1_MP12)
            * qtn_core::pq_vetkd::POLY_MP12_PACKED_BYTES;
        if new_capacity as usize > qtn_core::pq_vetkd::MAX_VETKD_VAULT_BYTES / min_slot_bytes {
            return Err("pool exceeds recoverable vault capacity".into());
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
        let mesh = Mesh::connect_for(&net, &v.data, &io, session)?;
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
        let mut next = if resume {
            pending.ok_or("missing saved pool")?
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
            // Small batches keep the offline matrix work bounded. Retain old
            // openings for pending orders and disputes until epoch retirement.
            let mut cursor = start;
            while cursor < new_capacity {
                let count = (new_capacity - cursor).min(4) as usize;
                let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
                    &mut actor,
                    epoch,
                    state.threshold,
                    cursor,
                    count,
                    &master,
                    &rep.r_trap_share,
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
            let mut bytes = try_replica_vetkd_share_to_vault_bytes(&rep)?;
            let mut next = v.data.clone();
            if let Some(old) = next.vetkd_mp12_payload.as_mut() {
                old.as_mut().zeroize();
            }
            next.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *bytes)));
            next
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
        if !restored.has_available_slot(start)
            || !restored.has_available_slot(new_capacity - 1)
            || restored.has_available_slot(new_capacity)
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
        if resume && old_output != Some(output) {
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
