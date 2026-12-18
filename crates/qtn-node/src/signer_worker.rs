//! Single-holder operations. Each method consumes a fresh state authorization.
//! The caller must acquire a new challenge after any catch-up or delay.
use crate::{
    authorization::VerifiedOrder,
    mldsa_scheme::MlDsa65PrivateKey,
    signer_vault::{
        ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind, VetKdDerivedBinding,
    },
};
use commonware_storage::Context;
use qtn_core::{
    chain_kernel::QueuedThresholdSyscall as Call,
    mp12_mpc::{InteractiveObliviousSampleG, VetKdSampleGRoundMsg},
    pq_vetkd::{
        compute_vetkd_delta_z_digest,
        protocol::{Contribution, Session},
        PqVetKdMasterPublicKey,
    },
    ring::{os_seeded_rng, PK_BYTES},
    signing_batch::{DeferredProof, SigningBatch, SlotLeaf},
    threshold::{Id, VetKdDecision},
};
use qtn_core::{
    dkg::PqKeyTranscript,
    p2p_node::sign_threshold_vote,
    signing_batch::{DirectedCiphertext, Received, SignedHeader},
    threshold::{DeliveryReady, SigningDecision, VetKdAggregatedReceipt, Votes},
};
use qtn_mpc::active::{
    signing::{check_batch, release_winner, Inventory, Winner},
    LocalMpcParticipant, MpcTransport,
};
use qtn_zk::threshold::{hash, Hash, Opening};
use serde_bytes::{ByteBuf, Bytes};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub fn action_digest(stage: &str, node: u32, expected: &Hash) -> Result<Hash, String> {
    hash("SignerAction", &(21u8, stage, node, Bytes::new(expected)))
}

impl<E: Context> IsolatedSignerVault<E> {
    pub(crate) async fn pin(
        &mut self,
        auth: &VerifiedOrder,
        stage: &str,
    ) -> Result<MlDsa65PrivateKey, String> {
        let call = auth.call()?;
        let e = call.execution().ok_or("missing authorization")?;
        if self.using_staged
            && e.self_test.as_ref().and_then(|t| t.rotation) != self.pending_rotation()?
        {
            return Err("candidate cannot process business orders".into());
        }
        let id = self.data.node_id;
        if auth.action != action_digest(stage, id, &auth.expected)? {
            return Err("wrong signer action".into());
        }
        let member = auth.members.get(&id).ok_or("unregistered holder")?;
        let (scope, key) =
            self.local_identity(&e.context.chain_id, e.context.key_id, &auth.state, member)?;
        if self.imported_mode() {
            self.checkpoint_master(
                auth.height,
                auth.head(),
                auth.usage,
                auth.epoch_slots_used,
                scope,
                e.context.key_id,
            )
            .await?;
        } else {
            self.checkpoint(auth.height, auth.head(), auth.usage, scope)
                .await?;
        }
        Ok(key)
    }

    pub(crate) fn local_identity(
        &self,
        chain: &str,
        key_id: Id,
        state: &qtn_core::committee::CommitteeEpochState,
        member: &qtn_core::committee::L2SignerRegistration,
    ) -> Result<(Hash, MlDsa65PrivateKey), String> {
        let id = self.data.node_id;
        let key = MlDsa65PrivateKey::from_seed_bytes(*self.data.auth_sk_seed);
        if self.data.offline.as_ref().is_some_and(|v| {
            v.chain != chain || v.key_id != key_id || v.threshold() != state.threshold
        }) {
            return Err("foreign DKG material".into());
        }
        if !member.active
            || self.data.epoch != state.epoch
            || self.data.key_slot != state.key_slot
            || key.raw_pk_bytes() != &*member.auth_pk
            || self.data.kem_ek != member.kem_ek
        {
            return Err("incorrect identity or action".into());
        }
        let share = if self.imported_mode() {
            self.imported_commitment(&key_id)?
        } else {
            self.verified_commitment()?
        };
        if state.share_commitments.get(&id).map(|v| **v) != Some(share) {
            return Err("inactive share".into());
        }
        let scope = hash(
            "VaultScope",
            &(
                21u8,
                chain,
                state.key_slot.tag_byte(),
                if self.imported_mode() {
                    Id::new([0; 32])
                } else {
                    key_id
                },
                member.account,
                &member.auth_pk,
            ),
        )?;
        Ok((scope, key))
    }
    /// Step 1 of Oblivious Active-Secure `SampleG` (`R2-VK-01`, `V03`, `V09`): verifies L1
    /// `VetKdDecision`, atomically records `derivation_frame(d)` in the `128 B` `fixed::Journal`
    /// WAL before opening the slot. Return the initial Mesh or signed relay
    /// message alongside the live [`InteractiveObliviousSampleG`] state machine.
    pub(crate) async fn vetkd_sample_g_begin(
        &mut self,
        auth: &VerifiedOrder,
        mpk: &PqVetKdMasterPublicKey,
        direct: bool,
        prepared: Option<qtn_core::mp12_mpc::PreparedSampleG>,
    ) -> Result<(InteractiveObliviousSampleG, u64, u64, VetKdSampleGRoundMsg), String> {
        let key = self.pin(auth, "VetKdSampleGBegin").await?;
        let call = auth.call()?;
        let Call::VetKdDerive {
            enforced_scope,
            identity,
            ciphertext,
            tpk,
            ..
        } = call
        else {
            return Err("wrong key purpose".into());
        };
        let e = call.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        let node = self.data.node_id;
        if !d.signers.contains(&node) || mpk.master_key_id()? != *e.context.key_id {
            return Err("unauthorized derivation".into());
        }
        let rep = self.load_cached_vetkd_share(auth.state.epoch, mpk)?;
        let session = Session {
            chain: &e.context.chain_id,
            epoch: auth.state.epoch,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: hash("VetKdDecision", d)?,
            request: *e.context.request_digest,
            signers: &d.signers,
            master: mpk,
            scope: enforced_scope,
            identity,
            ct: ciphertext.as_ref(),
            tpk,
            versions: &auth.state.pair_versions,
        };
        session.check_local_roots(&rep, &auth.state.pairwise_seed_commitments)?;
        // `V03`: Collect all signer `ML-DSA-65` auth PKs directly from the authenticated L1 roster!
        let mut peer_auth_pks: BTreeMap<u32, [u8; PK_BYTES]> = BTreeMap::new();
        for &sid in &d.signers {
            let member = auth
                .members
                .get(&sid)
                .ok_or_else(|| format!("missing authenticated L1 roster member {sid}"))?;
            let pk_arr: [u8; PK_BYTES] = member
                .auth_pk
                .as_slice()
                .try_into()
                .map_err(|_| "invalid L1 member auth_pk len".to_string())?;
            peer_auth_pks.insert(sid, pk_arr);
        }
        let frame = derivation_frame(d)?;
        self.record_authorized(frame).await?;
        self.open_reserved_slot(&rep, &frame)?;
        auth.call()?;
        let (state, round0_msg) = InteractiveObliviousSampleG::start_prepared(
            &rep,
            &d.signers,
            d.session_id,
            d.slot_id,
            enforced_scope,
            identity,
            (!direct).then(|| *key.raw_sk_bytes()),
            (!direct).then_some(peer_auth_pks),
            prepared,
        )?;
        Ok((state, d.session_id, d.slot_id, round0_msg))
    }

    /// Optimistic (`0`-STARK, `< 1.5 ms`) encrypted share derivation after Oblivious `SampleG` (`VK-06`, `V02`).
    pub(crate) async fn derive_once(
        &mut self,
        auth: &VerifiedOrder,
        mpk: &PqVetKdMasterPublicKey,
        delta_z_packed: &[u8],
        ready_binding: Option<([u8; 32], [u8; 32])>,
    ) -> Result<Contribution, String> {
        let key = self.pin(auth, "DeriveAndWitness").await?;
        let call = auth.call()?;
        let Call::VetKdDerive {
            enforced_scope,
            identity,
            ciphertext,
            tpk,
            ..
        } = call
        else {
            return Err("wrong key purpose".into());
        };
        let e = call.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        let node = self.data.node_id;
        if !d.signers.contains(&node) || mpk.master_key_id()? != *e.context.key_id {
            return Err("unauthorized derivation".into());
        }
        let frame = derivation_frame(d)?;
        let Some((expected_delta_digest, transcript_digest)) = ready_binding else {
            // Re-invoking `record_authorized` triggers the exact `"WAL ..."` single-use rejection
            // when a session was already consumed (e.g., across process crash & restart), or fails
            // closed if `SampleG` was bypassed!
            if self.latest_vetkd_session(&frame).is_some() {
                self.record_authorized(frame).await?;
            }
            return Err("VetKd Oblivious SampleG not completed for session".into());
        };
        let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
        if delta_z_digest != expected_delta_digest {
            return Err("VETKD_DERIVE_DELTA_Z_DIGEST_MISMATCH".into());
        }
        let Some(prior) = self.latest_vetkd_session(&frame) else {
            return Err("missing WAL reservation for VetKd session".into());
        };
        if prior.binding_digest != frame.binding_digest {
            return Err("conflicting WAL reservation for VetKd session".into());
        }
        let rep = self.load_cached_vetkd_share(auth.state.epoch, mpk)?;
        let decision_hash = hash("VetKdDecision", d)?;
        let session = Session {
            chain: &e.context.chain_id,
            epoch: auth.state.epoch,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: decision_hash,
            request: *e.context.request_digest,
            signers: &d.signers,
            master: mpk,
            scope: enforced_scope,
            identity,
            ct: ciphertext.as_ref(),
            tpk,
            versions: &auth.state.pair_versions,
        };
        session.check_local_roots(&rep, &auth.state.pairwise_seed_commitments)?;
        auth.call()?;
        self.open_reserved_slot(&rep, &frame)?;
        let contrib = session.contribute(&rep, delta_z_packed, key.raw_sk_bytes())?;
        let claim = contrib.claim()?;
        // `V02`: Persist `(decision, epoch, session_id, slot_id, delta_z_digest, transcript_digest, output_digest)`
        // durably in `vault_meta` BEFORE returning the optimistic share!
        self.record_frame_binding(
            &frame,
            &VetKdDerivedBinding {
                decision: serde_bytes::ByteArray::new(decision_hash),
                epoch: auth.state.epoch,
                session_id: d.session_id,
                slot_id: d.slot_id,
                delta_z_digest: serde_bytes::ByteArray::new(delta_z_digest),
                transcript_digest: serde_bytes::ByteArray::new(transcript_digest),
                output_digest: claim.output_digest,
                path: Some(contrib.delivery_path()?),
                retain_through: e
                    .attempt_deadline
                    .saturating_add(
                        qtn_core::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS,
                    )
                    .saturating_add(
                        qtn_core::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS,
                    ),
            },
        )
        .await?;
        auth.call()?;
        Ok(contrib)
    }

    /// Dispute-only Plonky3 `112 x 4,096` `VetKdExtractShareAir` STARK prover (`VK-06`, `V02`),
    /// reproducing the exact optimistic `(U_i, V_i)` ONLY for the durably bound `delta_z_digest`
    /// recorded in `vault_meta` across restarts!
    pub async fn prove_disputed_derivation(
        &mut self,
        auth: VerifiedOrder,
        mpk: &PqVetKdMasterPublicKey,
        delta_z_packed: &[u8],
    ) -> Result<Contribution, String> {
        let key = self.pin(&auth, "ProveDisputedDerivation").await?;
        let call = auth.call()?;
        let Call::VetKdDerive {
            enforced_scope,
            identity,
            ciphertext,
            tpk,
            ..
        } = call
        else {
            return Err("wrong key purpose".into());
        };
        let e = call.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        let node = self.data.node_id;
        if !d.signers.contains(&node) || mpk.master_key_id()? != *e.context.key_id {
            return Err("unauthorized derivation".into());
        }
        let frame = derivation_frame(d)?;
        let Some(prior) = self.latest_vetkd_session(&frame) else {
            return Err("dispute proof refused: session was never WAL-authorized on this holder".into());
        };
        if prior.binding_digest != frame.binding_digest {
            return Err("conflicting WAL reservation for disputed VetKd session".into());
        }
        let decision_hash = hash("VetKdDecision", d)?;
        let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
        // `V02`: Strictly bind dispute proof generation to the persisted `delta_z_digest` from `derive_once`!
        let Some(binding) = self.frame_binding(&frame)? else {
            return Err("VETKD_DISPUTE_MISSING_PERSISTED_BINDING".into());
        };
        if *binding.delta_z_digest != delta_z_digest
            || binding.epoch != auth.state.epoch
            || binding.session_id != d.session_id
            || binding.slot_id != d.slot_id
        {
            return Err("VETKD_DISPUTE_DELTA_Z_BINDING_MISMATCH".into());
        }
        let rep = self.load_cached_vetkd_share(auth.state.epoch, mpk)?;
        let session = Session {
            chain: &e.context.chain_id,
            epoch: auth.state.epoch,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: decision_hash,
            request: *e.context.request_digest,
            signers: &d.signers,
            master: mpk,
            scope: enforced_scope,
            identity,
            ct: ciphertext.as_ref(),
            tpk,
            versions: &auth.state.pair_versions,
        };
        session.check_local_roots(&rep, &auth.state.pairwise_seed_commitments)?;
        auth.call()?;
        self.open_reserved_slot(&rep, &frame)?;
        let contrib = session.prove_bound_dispute(
            &rep,
            delta_z_packed,
            key.raw_sk_bytes(),
            &mut os_seeded_rng(),
            Some((
                binding.path.as_ref().ok_or("missing delivery path")?,
                &binding.output_digest,
            )),
        )?;
        let claim = contrib.claim()?;
        if claim.output_digest != binding.output_digest {
            return Err("VETKD_DISPUTE_OUTPUT_DIGEST_DRIFT".into());
        }
        Ok(contrib)
    }

    /// Post-delivery dispute prover (`V05`): allows a signer to generate its deterministic
    /// `VetKdExtractShareAir` STARK proof AFTER `DeliverVetKdReceipt` has removed the order from
    /// pending, bound strictly to the finalized `VetKdDecision`, `ShareInput`, WAL reservation, and
    /// persisted [`VetKdDerivedBinding`] (`V02`)!
    pub async fn prove_disputed_derivation_post_delivery(
        &mut self,
        d: &VetKdDecision,
        input: &qtn_core::pq_vetkd::protocol::ShareInput,
        mpk: &PqVetKdMasterPublicKey,
        pair_versions: &BTreeMap<(u32, u32), u64>,
        delta_z_packed: &[u8],
    ) -> Result<Contribution, String> {
        let node = self.data.node_id;
        if !d.signers.contains(&node) || mpk.master_key_id()? != *d.attempt.order.key_id {
            return Err("unauthorized post-delivery dispute proof".into());
        }
        let frame = derivation_frame(d)?;
        let Some(prior) = self.latest_vetkd_session(&frame) else {
            return Err("post-delivery dispute refused: session was never WAL-authorized".into());
        };
        if prior.binding_digest != frame.binding_digest {
            return Err("conflicting WAL reservation for post-delivery dispute".into());
        }
        let decision_hash = hash("VetKdDecision", d)?;
        let delta_z_digest = compute_vetkd_delta_z_digest(delta_z_packed);
        let Some(binding) = self.frame_binding(&frame)? else {
            return Err("VETKD_DISPUTE_MISSING_PERSISTED_BINDING".into());
        };
        if *binding.delta_z_digest != delta_z_digest
            || binding.epoch != d.attempt.exec_epoch
            || binding.session_id != d.session_id
            || binding.slot_id != d.slot_id
        {
            return Err("VETKD_DISPUTE_DELTA_Z_BINDING_MISMATCH".into());
        }
        let rep = self.load_cached_vetkd_share(d.attempt.exec_epoch, mpk)?;
        let key = MlDsa65PrivateKey::from_seed_bytes(*self.data.auth_sk_seed);
        let session = Session {
            chain: &d.attempt.order.chain_id,
            epoch: d.attempt.exec_epoch,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: decision_hash,
            request: *d.attempt.order.request_digest,
            signers: &d.signers,
            master: mpk,
            scope: &input.scope,
            identity: &input.identity,
            ct: None,
            tpk: &input.tpk,
            versions: pair_versions,
        };
        self.open_reserved_slot(&rep, &frame)?;
        let contrib = session.prove_bound_dispute(
            &rep,
            delta_z_packed,
            key.raw_sk_bytes(),
            &mut os_seeded_rng(),
            Some((
                binding.path.as_ref().ok_or("missing delivery path")?,
                &binding.output_digest,
            )),
        )?;
        let claim = contrib.claim()?;
        if claim.output_digest != binding.output_digest {
            return Err("VETKD_DISPUTE_OUTPUT_DIGEST_DRIFT".into());
        }
        Ok(contrib)
    }
    /// The process adapter obtains a second head after proving, before handing
    /// any delivery to its supervisor.
    pub(crate) async fn build_batch(
        &mut self,
        auth: &VerifiedOrder,
        leaves: &[SlotLeaf],
        paths: &[Vec<Id>],
        revocations: &[qtn_core::x509::RevokedEntry],
    ) -> Result<(SignedHeader, Vec<DirectedCiphertext>, DeferredProof), String> {
        let key = self.pin(&auth, "SendBatch").await?;
        let call = auth.call()?;
        let Call::ThresholdX509Sign { tbs_der, .. } = call else {
            return Err("not a leaf".into());
        };
        let e = call.execution().ok_or("missing order")?;
        let crl = if let Some(crl) = &e.crl {
            Some(crl.reconstruct(revocations)?)
        } else {
            None
        };
        let tbs_der = crl.as_deref().unwrap_or(tbs_der.as_slice());
        let s = e.signing.as_ref().ok_or("missing signing authorization")?;
        let id = self.data.node_id;
        if s.lock.is_some()
            || !s.manifest.holders.contains(&id)
            || (!s.senders.is_empty() && !s.senders.contains(&id))
            || hash("BatchContext", &s.batch)? != auth.expected
        {
            return Err("inactive sender or batch".into());
        }
        let transport: BTreeMap<_, _> = auth
            .members
            .iter()
            .map(|(&id, m)| (id, m.kem_ek.clone()))
            .collect();
        let batch = SigningBatch {
            context: &s.batch,
            width: s.manifest.width,
            threshold: auth.state.threshold,
            slots_root: s.manifest.slots_root,
            leaves,
            paths,
            issuer: auth
                .state
                .public_key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "invalid issuer")?,
            tbs: tbs_der,
            ctx: call.signing_context(),
            shares: &auth.state.share_commitments,
            transport: &transport,
        };
        batch.preflight(id)?;
        auth.call()?;
        let mut frame = ConsumedNonceFrame {
            kind: Kind::Reserve,
            key_slot: e.context.key_slot,
            epoch: self.data.epoch,
            primary_id: s.batch.bundle_id,
            sub_slot: s.batch.batch_idx,
            bitmap: 0,
            key_id: *e.context.key_id,
            request_digest: *e.context.request_digest,
            binding_digest: auth.expected,
        };
        if s.batch.batch_idx == 0 {
            self.assign_bundle(
                s.batch.bundle_id,
                &e.context,
                *s.batch.attempt.authorization_id,
            )
            .await?;
            self.record_authorized(frame).await?;
        } else if !s.participants.contains(&id) {
            // An S-only sender has no MPC decision in its journal. A fresh
            // proof of the next batch attests to unanimous prior rejection.
            let old = self
                .latest_reservation(&frame)
                .ok_or("missing sender reservation")?;
            if old.kind != Kind::ConsumeSlots
                || old.sub_slot.checked_add(1) != Some(s.batch.batch_idx)
                || old.request_digest != frame.request_digest
                || !s.senders.contains(&id)
            {
                return Err("wrong sender batch".into());
            }
            self.record_authorized(ConsumedNonceFrame {
                kind: Kind::SenderAdvance,
                binding_digest: *e.previous,
                ..old
            })
            .await?;
        }
        frame.kind = Kind::ConsumeSlots;
        frame.bitmap = (1u32 << (*s.batch.slot_indices.last().ok_or("empty batch")? + 1)) - 1;
        self.record_authorized(frame).await?;
        let nonces = self
            .take_nonces(frame, &s.manifest, &s.batch.slot_indices)
            .await?;
        auth.call()?;
        let (out, pending) = batch.send_deferred(
            id,
            Opening {
                coeffs: self.data.share_coeffs.clone(),
                salt: *self.data.share_salt,
            },
            nonces,
            key.raw_sk_bytes(),
        )?;
        self.retain_delivery(s, batch.digest(&out.header)?, &out)
            .await?;
        Ok((out.header, out.deliveries, pending))
    }

    /// Never reveal to a coordinator based on an unsigned request. Authenticate
    /// the complaint, the exact retained path and the current authorization.
    pub(crate) fn answer_delivery(
        &self,
        s: &qtn_core::threshold::SigningAttempt,
        members: &BTreeMap<u32, qtn_core::committee::L2SignerRegistration>,
        header: Id,
        delivery: DirectedCiphertext,
        complaint: ByteBuf,
    ) -> Result<qtn_core::threshold_history::Replay, String> {
        let key = MlDsa65PrivateKey::from_seed_bytes(*self.data.auth_sk_seed);
        let (&sender, _) = members
            .iter()
            .find(|(_, r)| &*r.auth_pk == key.raw_pk_bytes())
            .ok_or("unknown historical sender")?;
        let j = delivery.receiver;
        if sender == j || !s.manifest.holders.contains(&sender) {
            return Err("invalid delivery parties".into());
        }
        let member = members.get(&j).ok_or("unknown recipient")?;
        let message = Id::new(hash(
            "CiphertextDoesNotOpen",
            &(header, j, &delivery.ciphertext),
        )?);
        qtn_core::p2p_node::verify_threshold_vote(
            j,
            "CiphertextDoesNotOpen",
            &message,
            &complaint,
            &member.auth_pk,
        )?;
        let seed = Id::new(*self.open_complaint(s, header, &delivery)?);
        let digest = hash("DeliveryResponse", &(message, seed))?;
        let response =
            sign_threshold_vote(sender, "DeliveryResponse", &digest, key.raw_sk_bytes())?;
        Ok(qtn_core::threshold_history::Replay {
            delivery,
            complaint,
            seed,
            response,
        })
    }
    async fn accept_decision(&mut self, auth: VerifiedOrder) -> Result<Hash, String> {
        self.pin(&auth, "EnterMpc").await?;
        let e = auth.call()?.execution().ok_or("missing order")?;
        let s = e.signing.as_ref().ok_or("missing signing order")?;
        let lock = s.lock.as_ref().ok_or("unsigned decision")?;
        let digest = hash("SigningDecision", lock)?;
        if !s.participants.contains(&self.data.node_id) || auth.expected != digest {
            return Err("not a participant".into());
        }
        let frame = ConsumedNonceFrame {
            kind: Kind::Decision,
            key_slot: e.context.key_slot,
            epoch: self.data.epoch,
            primary_id: s.batch.bundle_id,
            sub_slot: s.batch.batch_idx,
            bitmap: (1u32 << (*s.batch.slot_indices.last().ok_or("empty batch")? + 1)) - 1,
            key_id: *e.context.key_id,
            request_digest: *e.context.request_digest,
            binding_digest: digest,
        };
        // Members in M outside S may only receive in this batch.
        let sent = ConsumedNonceFrame {
            kind: Kind::ConsumeSlots,
            binding_digest: hash("BatchContext", &s.batch)?,
            ..frame
        };
        if self.latest_reservation(&frame) != Some(sent) {
            if s.senders.contains(&self.data.node_id) {
                return Err("missing local send barrier".into());
            }
            if s.batch.batch_idx == 0 {
                self.assign_bundle(
                    s.batch.bundle_id,
                    &e.context,
                    *s.batch.attempt.authorization_id,
                )
                .await?;
                self.record_authorized(ConsumedNonceFrame {
                    kind: Kind::Reserve,
                    bitmap: 0,
                    ..sent
                })
                .await?;
            }
            self.record_authorized(sent).await?;
        }
        self.record_authorized(frame).await?;
        self.record_authorized(ConsumedNonceFrame {
            kind: Kind::Material,
            binding_digest: *s.batch.mpc_material_root,
            primary_id: s.batch.bundle_id,
            bitmap: 0,
            sub_slot: s.batch.batch_idx,
            ..frame
        })
        .await?;
        Ok(digest)
    }
}
fn derivation_frame(d: &VetKdDecision) -> Result<ConsumedNonceFrame, String> {
    let c = &d.attempt.order;
    Ok(ConsumedNonceFrame {
        kind: Kind::VetKdSession,
        key_slot: c.key_slot,
        epoch: d.attempt.exec_epoch,
        primary_id: d.session_id,
        sub_slot: d.use_index.try_into().map_err(|_| "invalid use index")?,
        bitmap: u32::try_from(d.slot_id).map_err(|_| "vetKD slot_id overflow")?,
        key_id: *c.key_id,
        request_digest: *c.request_digest,
        binding_digest: hash("VetKdDecision", d)?,
    })
}

/// Decrypted evaluations never leave their recipient. Selection can discard
/// extra senders, but it cannot substitute a header from a different batch.
pub struct Inbox {
    batch: Hash,
    tbs: Vec<u8>,
    ctx: &'static [u8],
    inputs: BTreeMap<u32, Received>,
    w1: Vec<[u8; qtn_core::ring::W1_BYTES]>,
}

pub(crate) enum DeliveryResult {
    Ready(Inbox, DeliveryReady),
    Complaint {
        anchor: Id,
        sender: u32,
        header: Id,
        complaint: ByteBuf,
    },
}
impl Inbox {
    pub(crate) fn anchor(&self, auth: &VerifiedOrder) -> Result<Id, String> {
        Self::batch_anchor(auth, &self.tbs, self.ctx)
    }
    fn batch_anchor(auth: &VerifiedOrder, tbs: &[u8], ctx: &[u8]) -> Result<Id, String> {
        use qtn_core::{
            ring::{compute_mu, compute_tr},
            threshold_history::{EvidenceRecord, Record},
        };
        let signing = auth
            .call()?
            .execution()
            .and_then(|e| e.signing.as_ref())
            .ok_or("missing batch")?;
        let regs: BTreeMap<_, _> = auth
            .members
            .values()
            .map(|r| (r.account, r.clone()))
            .collect();
        let roster = Record::committee(auth.height, &auth.state, &regs)?.id;
        let pk = auth
            .state
            .public_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "bad issuer")?;
        let mu = serde_bytes::ByteArray::new(compute_mu(&compute_tr(pk), tbs, ctx));
        Ok(Record::new(
            auth.height,
            EvidenceRecord::Batch {
                signing: signing.clone(),
                roster,
                mu,
            },
        )?
        .id)
    }
}
pub struct LocalBatch<T> {
    pub(crate) participant: LocalMpcParticipant<T>,
    decision: SigningDecision,
    tbs: Vec<u8>,
    ctx: &'static [u8],
    inputs: Zeroizing<Vec<Vec<u64>>>,
    w1: Vec<[u8; qtn_core::ring::W1_BYTES]>,
    issuer: Vec<u8>,
}
pub struct CheckedWinner<T> {
    participant: LocalMpcParticipant<T>,
    inventory: Inventory,
    decision: SigningDecision,
    winner: Winner,
    tbs: Vec<u8>,
    ctx: &'static [u8],
}

pub enum CheckedBatch<T> {
    Rejected {
        checks_root: Id,
        vote: ByteBuf,
    },
    Accepted {
        winner: CheckedWinner<T>,
        vote: ByteBuf,
        slot: u8,
        checks_root: Id,
    },
}

impl<E: Context> IsolatedSignerVault<E> {
    pub(crate) async fn receive_batch(
        &mut self,
        auth: VerifiedOrder,
        leaves: &[SlotLeaf],
        paths: &[Vec<Id>],
        messages: &[(SignedHeader, DirectedCiphertext)],
        revocations: &[qtn_core::x509::RevokedEntry],
    ) -> Result<DeliveryResult, String> {
        let key = self.pin(&auth, "ReceiveBatch").await?;
        let call = auth.call()?;
        let Call::ThresholdX509Sign { tbs_der, .. } = call else {
            return Err("wrong purpose".into());
        };
        let e = call.execution().ok_or("missing order")?;
        let s = e.signing.as_ref().ok_or("missing batch")?;
        let id = self.data.node_id;
        if s.lock.is_some()
            || !s.manifest.holders.contains(&id)
            || (!s.participants.is_empty() && !s.participants.contains(&id))
            || messages.len() < auth.state.threshold
            || messages.len() > s.manifest.holders.len()
            || hash("BatchContext", &s.batch)? != auth.expected
        {
            return Err("wrong receiver or delivery coverage".into());
        }
        let tbs = match &e.crl {
            Some(c) => c.reconstruct(revocations)?,
            None => tbs_der.to_vec(),
        };
        let transport = auth
            .members
            .iter()
            .map(|(&id, m)| (id, m.kem_ek.clone()))
            .collect();
        let batch = SigningBatch {
            context: &s.batch,
            width: s.manifest.width,
            threshold: auth.state.threshold,
            slots_root: s.manifest.slots_root,
            leaves,
            paths,
            issuer: auth
                .state
                .public_key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "invalid issuer")?,
            tbs: &tbs,
            ctx: call.signing_context(),
            shares: &auth.state.share_commitments,
            transport: &transport,
        };
        let mut inputs = BTreeMap::new();
        let mut headers = BTreeMap::new();
        for (h, c) in messages {
            let member = auth.members.get(&h.sender).ok_or("unknown sender")?;
            if !member.active
                || c.receiver != id
                || !s.manifest.holders.contains(&h.sender)
                || inputs.contains_key(&h.sender)
                || (!s.senders.is_empty() && !s.senders.contains(&h.sender))
            {
                return Err("invalid delivery position".into());
            }
            let Some(opened) =
                batch.receive_or_complain(h, c, &member.auth_pk, &self.data.kem_dk)?
            else {
                if id == h.sender {
                    return Err("invalid self delivery".into());
                }
                let header = batch.digest(h)?;
                let anchor = Inbox::batch_anchor(&auth, &tbs, call.signing_context())?;
                let digest = hash("CiphertextDoesNotOpen", &(header, id, &c.ciphertext))?;
                let complaint =
                    sign_threshold_vote(id, "CiphertextDoesNotOpen", &digest, key.raw_sk_bytes())?;
                return Ok(DeliveryResult::Complaint {
                    anchor,
                    sender: h.sender,
                    header,
                    complaint,
                });
            };
            headers.insert(h.sender, opened.digest);
            inputs.insert(h.sender, opened);
        }
        let digest = hash("DeliveryReady", &(&s.batch, id, &headers))?;
        // Each sender digest is write-once. Replays may add senders, never remove or replace one.
        self.confirm_headers(
            ConsumedNonceFrame {
                kind: Kind::Ready,
                key_slot: e.context.key_slot,
                epoch: self.data.epoch,
                primary_id: s.batch.bundle_id,
                sub_slot: s.batch.batch_idx,
                bitmap: 0,
                key_id: *e.context.key_id,
                request_digest: *e.context.request_digest,
                binding_digest: digest,
            },
            &headers,
        )
        .await?;
        auth.call()?;
        let signature = sign_threshold_vote(id, "DeliveryReady", &digest, key.raw_sk_bytes())?;
        Ok(DeliveryResult::Ready(
            Inbox {
                ctx: call.signing_context(),
                batch: auth.expected,
                inputs,
                w1: leaves.iter().map(|l| *l.w1).collect(),
                tbs,
            },
            DeliveryReady { headers, signature },
        ))
    }

    /// Called only for a locally approved candidate, after checking the
    /// recipient's own inbox. The L1 lock remains the sole execution permit.
    pub async fn approve_lock(
        &mut self,
        auth: VerifiedOrder,
        inbox: &Inbox,
        headers: &qtn_core::threshold::Headers,
        ready: &BTreeMap<u32, DeliveryReady>,
    ) -> Result<ByteBuf, String> {
        let key = self.pin(&auth, "ApproveLock").await?;
        let s = auth
            .call()?
            .execution()
            .and_then(|e| e.signing.as_ref())
            .ok_or("missing signing attempt")?;
        let id = self.data.node_id;
        let own = ready.get(&id).ok_or("not selected")?;
        if s.lock.is_some()
            || auth.expected != inbox.batch
            || headers.len() != auth.state.threshold
            || ready.len() < auth.state.threshold
            || headers
                .keys()
                .chain(ready.keys())
                .any(|i| !s.manifest.holders.contains(i))
            || headers.iter().any(|(i, h)| {
                inbox.inputs.get(i).map(|x| &x.digest) != Some(h) || own.headers.get(i) != Some(h)
            })
        {
            return Err("unapproved lock selection".into());
        }
        let digest = hash("DeliveryReady", &(&s.batch, id, &own.headers))?;
        qtn_core::p2p_node::verify_threshold_vote(
            id,
            "DeliveryReady",
            &digest,
            &own.signature,
            key.raw_pk_bytes(),
        )?;
        sign_threshold_vote(
            id,
            "LockSelection",
            &s.selection_digest(headers, ready)?,
            key.raw_sk_bytes(),
        )
    }

    pub async fn enter_mpc<T: MpcTransport>(
        &mut self,
        auth: VerifiedOrder,
        mut inbox: Inbox,
        transport: T,
    ) -> Result<LocalBatch<T>, String> {
        let lock = auth
            .call()?
            .execution()
            .and_then(|e| e.signing.as_ref())
            .and_then(|s| s.lock.clone())
            .ok_or("not locked")?;
        if inbox.batch != hash("BatchContext", &lock.batch)? {
            return Err("wrong delivery round".into());
        }
        let selected = lock
            .senders
            .iter()
            .map(|id| inbox.inputs.remove(id).ok_or("missing locked share"))
            .collect::<Result<Vec<_>, _>>()?;
        let inputs = qtn_core::signing_batch::combine_with_threshold(
            &lock,
            auth.state.threshold,
            self.data.node_id,
            selected,
        )?;
        let keys = lock
            .participants
            .iter()
            .map(|id| {
                auth.members
                    .get(id)
                    .map(|r| (*id, *r.auth_pk))
                    .ok_or("unknown participant")
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let issuer = auth.state.public_key_bytes.to_vec();
        let f = (auth.state.threshold - 1) / 2;
        let digest = self.accept_decision(auth).await?;
        let sk = MlDsa65PrivateKey::from_seed_bytes(*self.data.auth_sk_seed);
        let participant = LocalMpcParticipant::new(
            self.data.node_id,
            f,
            digest,
            keys,
            Zeroizing::new(*sk.raw_sk_bytes()),
            transport,
        )?;
        Ok(LocalBatch {
            participant,
            decision: lock,
            inputs,
            w1: inbox.w1,
            tbs: inbox.tbs,
            ctx: inbox.ctx,
            issuer,
        })
    }

    /// Provisioning limits are public. Exhaustion aborts the whole session.
    pub fn evaluate_local<T: MpcTransport>(
        &self,
        mut batch: LocalBatch<T>,
        tr: &PqKeyTranscript,
        triples: usize,
        bits: usize,
        masks: usize,
    ) -> Result<CheckedBatch<T>, String> {
        let p = &mut batch.participant;
        if batch.issuer != tr.pk_bytes || p.node_id() != self.data.node_id || self.is_poisoned() {
            return Err("wrong MPC holder or key".into());
        }
        let needed = qtn_mpc::active::signing::ResourcePlan::for_batch(batch.w1.len(), 0)?;
        if bits < needed.dabits || triples < needed.binary_triples || masks < needed.input_masks {
            return Err("insufficient signing inventory".into());
        }
        let inventory = Inventory::prepare(p, masks)?;
        self.evaluate(batch, tr, inventory)
    }

    pub(crate) fn evaluate_prepared<T: MpcTransport>(
        &self,
        mut batch: LocalBatch<T>,
        tr: &PqKeyTranscript,
        prepared: qtn_mpc::active::signing::Prepared,
        material: Hash,
    ) -> Result<CheckedBatch<T>, String> {
        if batch.issuer != tr.pk_bytes
            || batch.participant.node_id() != self.data.node_id
            || self.is_poisoned()
        {
            return Err("wrong holder or issuer".into());
        }
        let inventory = prepared.bind(&mut batch.participant, material, &batch.decision)?;
        self.evaluate(batch, tr, inventory)
    }

    fn evaluate<T: MpcTransport>(
        &self,
        mut batch: LocalBatch<T>,
        tr: &PqKeyTranscript,
        mut inventory: Inventory,
    ) -> Result<CheckedBatch<T>, String> {
        let p = &mut batch.participant;
        let winner = check_batch(
            p,
            &mut inventory,
            &batch.decision,
            tr,
            &batch.tbs,
            batch.ctx,
            &batch.w1,
            batch.inputs,
        )?;
        let checks_root = Id::new(p.transcript());
        let sk = MlDsa65PrivateKey::from_seed_bytes(*self.data.auth_sk_seed);
        let sign = |purpose: &str, digest: Hash| {
            sign_threshold_vote(self.data.node_id, purpose, &digest, sk.raw_sk_bytes())
        };
        if let Some(w) = winner {
            let vote = sign("OpenWinner", w.digest()?)?;
            let slot = w.slot;
            Ok(CheckedBatch::Accepted {
                slot,
                checks_root,
                vote,
                winner: CheckedWinner {
                    participant: batch.participant,
                    inventory,
                    decision: batch.decision,
                    winner: w,
                    tbs: batch.tbs,
                    ctx: batch.ctx,
                },
            })
        } else {
            let vote = sign(
                "BatchRejected",
                hash("BatchRejected", &(&batch.decision, checks_root))?,
            )?;
            Ok(CheckedBatch::Rejected { checks_root, vote })
        }
    }

    pub(crate) fn validate_winner<T: MpcTransport>(
        &self,
        auth: &VerifiedOrder,
        checked: &CheckedWinner<T>,
        tr: &PqKeyTranscript,
        votes: &Votes,
    ) -> Result<(), String> {
        let lock = auth
            .call()?
            .execution()
            .and_then(|e| e.signing.as_ref())
            .and_then(|s| s.lock.as_ref())
            .ok_or("missing decision")?;
        let digest = hash("SigningDecision", lock)?;
        let slot = checked.winner.slot;
        checked
            .winner
            .check_context(tr, &checked.tbs, checked.ctx)?;
        let open = checked.winner.digest()?;
        if checked.decision != *lock
            || auth.expected != digest
            || checked.participant.node_id() != self.data.node_id
            || tr.pk_bytes.as_slice() != auth.state.public_key_bytes.as_slice()
            || !lock.batch.slot_indices.contains(&slot)
            || !votes.keys().eq(&lock.participants)
        {
            return Err("winner does not match lock".into());
        }
        for (&id, vote) in votes {
            let member = auth
                .members
                .get(&id)
                .filter(|m| m.active)
                .ok_or("inactive participant")?;
            qtn_core::p2p_node::verify_threshold_vote(
                id,
                "OpenWinner",
                &open,
                vote,
                &member.auth_pk,
            )?;
        }
        Ok(())
    }

    /// Opening requires a separate fresh authorization. Even if verification
    /// or the last MAC check fails, a synced permit can never be exercised twice.
    pub async fn release_checked<T: MpcTransport>(
        &mut self,
        auth: VerifiedOrder,
        mut checked: CheckedWinner<T>,
        tr: &PqKeyTranscript,
        votes: &Votes,
    ) -> Result<(qtn_core::signer::CombinedThresholdSignature, ByteBuf), String> {
        let key = self.pin(&auth, "OpenWinner").await?;
        self.validate_winner(&auth, &checked, tr, votes)?;
        let lock = &checked.decision;
        let digest = hash("SigningDecision", lock)?;
        let slot = checked.winner.slot;
        let open = checked.winner.digest()?;
        let c = &lock.batch.attempt.order;
        let decision = ConsumedNonceFrame {
            kind: Kind::Decision,
            key_slot: c.key_slot,
            epoch: self.data.epoch,
            primary_id: lock.batch.bundle_id,
            sub_slot: lock.batch.batch_idx,
            bitmap: (1u32 << (*lock.batch.slot_indices.last().ok_or("empty batch")? + 1)) - 1,
            key_id: *c.key_id,
            request_digest: *c.request_digest,
            binding_digest: digest,
        };
        if self.latest_reservation(&decision) != Some(decision) {
            return Err("missing durable decision".into());
        }
        self.record_authorized(ConsumedNonceFrame {
            kind: Kind::OpenWinner,
            binding_digest: open,
            ..decision
        })
        .await?;
        let result = release_winner(
            &mut checked.participant,
            checked.inventory,
            checked.winner,
            votes,
            tr,
            &checked.tbs,
            checked.ctx,
            |expected| {
                auth.call()?;
                if expected != open {
                    return Err("permit mismatch".into());
                }
                Ok(())
            },
        )?;
        auth.call()?;
        let ack = hash(
            "ReleaseAck",
            &(
                Id::new(digest),
                slot,
                Bytes::new(&Sha256::digest(&checked.tbs)),
                Bytes::new(&Sha256::digest(result.signature)),
            ),
        )?;
        Ok((
            result,
            sign_threshold_vote(self.data.node_id, "ReleaseAck", &ack, key.raw_sk_bytes())?,
        ))
    }

    /// An active witness may be outside S. It must reverify every contribution.
    pub async fn witness_derivation(
        &mut self,
        auth: VerifiedOrder,
        mpk: &PqVetKdMasterPublicKey,
        shares: &[Contribution],
    ) -> Result<VetKdAggregatedReceipt, String> {
        let key = self.pin(&auth, "DeriveAndWitness").await?;
        let call = auth.call()?;
        let Call::VetKdDerive {
            enforced_scope,
            identity,
            ciphertext,
            tpk,
            ..
        } = call
        else {
            return Err("wrong purpose".into());
        };
        let e = call.execution().ok_or("missing execution")?;
        let d = e.derivation.as_ref().ok_or("missing decision")?;
        if hash("VetKdDecision", d)? != auth.expected || mpk.master_key_id()? != *e.context.key_id {
            return Err("wrong derivation".into());
        }
        let keys = auth
            .members
            .iter()
            .filter(|(_, m)| m.active)
            .map(|(&id, m)| (id, *m.auth_pk))
            .collect();
        let session = Session {
            chain: &e.context.chain_id,
            epoch: auth.state.epoch,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: auth.expected,
            request: *e.context.request_digest,
            signers: &d.signers,
            master: mpk,
            scope: enforced_scope,
            identity,
            ct: ciphertext.as_ref(),
            tpk,
            versions: &auth.state.pair_versions,
        };
        let aggregate = session.aggregate(shares, &keys, &auth.state.share_commitments)?;
        let output_digests: BTreeMap<u32, Id> = shares
            .iter()
            .map(|c| Ok((c.node, Id::new(*c.claim()?.output_digest))))
            .collect::<Result<_, String>>()?;
        let contributions_root = Id::new(hash("VetKdContributions", &shares)?);
        let message = hash(
            "VetKdAggregatedReceipt",
            &(d, contributions_root, &output_digests, &aggregate),
        )?;
        auth.call()?;
        let id = self.data.node_id;
        let vote = sign_threshold_vote(id, "VetKdAggregatedReceipt", &message, key.raw_sk_bytes())?;
        Ok(VetKdAggregatedReceipt {
            contributions_root,
            aggregate,
            witnesses: BTreeMap::from([(id, vote)]),
            output_digests,
        })
    }
}
