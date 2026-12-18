//! Committee self tests use ordinary attempts and WAL positions, with a
//! different purpose and a fixed message. No caller-supplied signing bytes.
use super::*;
use crate::{
    committee::CommitteeEpochPhase,
    pq_vetkd::{
        client_decrypt_with_vetkd_share, generate_transport_keypair, PqTransportPublicKey,
        PqTransportSecretKey, PqVetKdCiphertext, PqVetKdMasterPublicKey,
    },
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

pub const SELF_TEST_CTX: &[u8] = b"qtn-committee-self-test-21";
pub const SELF_TEST_SCOPE: &str = "sys:vetkd::committee-self-test-21";

#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct CeremonyState {
    #[cbor(key = 1)]
    pub active_epoch: u64,
    #[cbor(key = 2)]
    pub sequence: u64,
    #[cbor(key = 3)]
    pub passed_rotation: Option<RotationPass>,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RotationPass {
    #[cbor(key = 1)]
    pub target: TestTarget,
    #[cbor(key = 2)]
    pub receipt: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TestTarget {
    #[cbor(key = 1)]
    #[serde(with = "slot_wire")]
    pub slot: Slot,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub rotation: Option<Id>,
    #[cbor(key = 4)]
    pub sequence: u64,
    #[cbor(key = 5)]
    pub roster_root: Id,
    #[cbor(key = 6)]
    pub challenge: Id,
    #[cbor(key = 7)]
    pub key_id: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TestGrant {
    #[cbor(key = 1)]
    pub target: TestTarget,
    #[cbor(key = 2)]
    pub ciphertext: Option<PqVetKdCiphertext>,
    #[cbor(key = 3)]
    pub votes: Votes,
}

impl Accounting {
    pub fn active(&self, slot: Slot, epoch: u64) -> bool {
        !self.signed_genesis
            || self
                .ceremonies
                .get(&slot)
                .is_some_and(|s| s.active_epoch == epoch && epoch != 0)
    }
    pub fn require_active(
        &self,
        state: Option<&CommitteeEpochState>,
        slot: Slot,
    ) -> Result<(), String> {
        if self.signed_genesis
            && state.is_none_or(|s| s.key_slot != slot || !self.active(slot, s.epoch))
        {
            return Err("COMMITTEE_SELF_TEST_REQUIRED".into());
        }
        Ok(())
    }
}

/// Project only the frozen candidate. A pending reshare never authorizes
/// business operations by the incoming holders.
pub fn candidate(
    state: &CommitteeEpochState,
    rotation: Option<Id>,
    h: u64,
) -> Result<CommitteeEpochState, String> {
    let mut target = state.clone();
    if let Some(id) = rotation {
        let s = target.pending_reshare.take().ok_or("missing rotation")?;
        let CommitteeEpochPhase::SelfTest { deadline_height } = s.phase else {
            return Err("candidate not frozen".into());
        };
        if id == Id::new([0; 32])
            || s.rotation_id != Some(id)
            || h > deadline_height
            || state.epoch.checked_add(1) != Some(s.target_epoch)
            || !s.target_members.keys().eq(s.new_share_commitments.keys())
            || !s.target_members.keys().eq(s.transport_keys.keys())
        {
            return Err("stale or incomplete self-test target".into());
        }
        target.epoch = s.target_epoch;
        target.threshold = s.target_threshold;
        target.members = s.target_members;
        target.transport_keys = s.transport_keys;
        target.share_commitments = s.new_share_commitments;
        target.pairwise_seed_commitments = s.target_pairs;
        target.pair_versions = s.target_pair_versions;
        target.active_signing_disputes.clear();
    } else if state.epoch != 1 || state.pending_reshare.is_some() {
        return Err("not a genesis target".into());
    }
    Ok(target)
}

impl TestTarget {
    pub fn next(
        chain: &str,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        h: u64,
    ) -> Result<Self, String> {
        let status = usage
            .ceremonies
            .get(&state.key_slot)
            .cloned()
            .unwrap_or_default();
        let sequence = status
            .sequence
            .checked_add(1)
            .ok_or("self-test sequence overflow")?;
        Self::at(chain, usage, state, regs, h, sequence)
    }
    fn at(
        chain: &str,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        h: u64,
        sequence: u64,
    ) -> Result<Self, String> {
        if !usage.signed_genesis || chain.is_empty() {
            return Err("signed genesis required".into());
        }
        let slot = state.key_slot;
        let status = usage.ceremonies.get(&slot).cloned().unwrap_or_default();
        let (rotation, seed) = if status.active_epoch == 0 {
            (None, None)
        } else {
            let s = state
                .pending_reshare
                .as_ref()
                .ok_or("committee already active")?;
            let id = s.rotation_id.ok_or("unbound rotation")?;
            if status.active_epoch != state.epoch
                || status
                    .passed_rotation
                    .as_ref()
                    .is_some_and(|p| p.target.rotation == Some(id))
            {
                return Err("self-test already complete or wrong epoch".into());
            }
            (Some(id), Some(s.test_message_digest))
        };
        let target = candidate(state, rotation, h)?;
        let r = Roster {
            state: &target,
            registrations: regs,
        };
        let root = r.root()?;
        r.group(&target.members.keys().copied().collect::<Vec<_>>(), false)?;
        let (key_id, pairs) = if slot == Slot::VetKd {
            if usage.master.retired {
                return Err("retired master".into());
            }
            (usage.master.master_key_id, Some(r.pair_root()?))
        } else {
            (Id::new(hash("IssuerKey", &target.public_key_bytes)?), None)
        };
        let challenge = Id::new(hash(
            "CommitteeTestChallenge",
            &(
                VERSION,
                chain,
                slot.tag_byte(),
                key_id,
                target.epoch,
                root,
                rotation,
                seed,
                sequence,
                pairs,
            ),
        )?);
        Ok(Self {
            slot,
            epoch: target.epoch,
            sequence,
            rotation,
            roster_root: root,
            key_id,
            challenge,
        })
    }
    pub fn resolve(
        &self,
        chain: &str,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        h: u64,
    ) -> Result<CommitteeEpochState, String> {
        if usage.ceremonies.get(&self.slot).map(|s| s.sequence) != Some(self.sequence)
            || Self::at(chain, usage, state, regs, h, self.sequence)? != *self
        {
            return Err("self-test target changed".into());
        }
        candidate(state, self.rotation, h)
    }
    /// Rebuild the challenge from the frozen roster, share commitments,
    /// pair versions and chain at activation. The receipt is single-use.
    pub fn check_pass(
        chain: &str,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        h: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let mut prior = usage.clone();
        let pass = prior
            .ceremonies
            .get_mut(&state.key_slot)
            .and_then(|s| s.passed_rotation.take())
            .ok_or("missing finalized rotation self-test")?;
        if pass.target.rotation.is_none() || pass.receipt.as_slice() != receipt {
            return Err("wrong rotation self-test receipt".into());
        }
        pass.target.resolve(chain, &prior, state, regs, h)?;
        Ok(())
    }
    pub fn identity(&self) -> String {
        hex::encode(*self.challenge)
    }
    /// Public, disposable test transport. It can only decrypt the domain-bound
    /// test ciphertext. The actual master-key use is charged as usual.
    pub fn transport(&self) -> Result<(PqTransportPublicKey, PqTransportSecretKey), String> {
        let mut rng = ChaCha20Rng::from_seed(hash("TestTransport", self)?);
        Ok(generate_transport_keypair(&mut rng))
    }
}

impl TestGrant {
    pub fn digest(&self) -> Result<Hash, String> {
        hash(
            "AuthorizeCommitteeSelfTest",
            &(&self.target, &self.ciphertext),
        )
    }
    pub fn verify_inputs(&self, master: &PqVetKdMasterPublicKey) -> Result<(), String> {
        let t = &self.target;
        match (&self.ciphertext, t.slot) {
            (Some(ct), Slot::VetKd)
                if ct.canister_scope == SELF_TEST_SCOPE
                    && ct.identity == t.identity()
                    && ct.encrypted_payload.len() == 32
                    && master.master_key_id()? == *t.key_id =>
            {
                ct.validate_structure(SELF_TEST_SCOPE, &t.identity())?;
                Ok(())
            }
            (None, Slot::Root | Slot::Ica) => Ok(()),
            _ => Err("invalid committee test input".into()),
        }
    }
    pub fn verify(
        &self,
        chain: &str,
        h: u64,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        master: &PqVetKdMasterPublicKey,
    ) -> Result<(), String> {
        self.verify_with_mode(chain, h, usage, state, regs, master, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_mode(
        &self,
        chain: &str,
        h: u64,
        usage: &Accounting,
        state: &CommitteeEpochState,
        regs: &BTreeMap<AccountId, L2SignerRegistration>,
        master: &PqVetKdMasterPublicKey,
        witness_free: bool,
    ) -> Result<(), String> {
        if self.target != TestTarget::next(chain, usage, state, regs, h)? {
            return Err("wrong test target".into());
        }
        let target = candidate(state, self.target.rotation, h)?;
        let r = Roster {
            state: &target,
            registrations: regs,
        };
        r.check_with_mode(
            "AuthorizeCommitteeSelfTest",
            self.digest()?,
            &self.votes,
            None,
            false,
            witness_free,
        )?;
        if self.target.slot == Slot::VetKd && usage.master.used >= usage.master.limit {
            return Err("MASTER_EXHAUSTED".into());
        }
        self.verify_inputs(master)
    }

    pub(crate) fn enqueue(
        &self,
        chain: &str,
        h: u64,
        call_id: u64,
        usage: &mut Accounting,
    ) -> Result<Call, String> {
        let t = &self.target;
        let payer = AccountId::GATEWAY_PROPOSER;
        let mut call = if let Some(ct) = &self.ciphertext {
            Call::VetKdDerive {
                call_id,
                enqueued_height: h,
                caller_account: payer,
                enforced_scope: SELF_TEST_SCOPE.into(),
                identity: t.identity(),
                ciphertext: Some(ct.clone()),
                tpk: t.transport()?.0,
                paid_gas: 0,
                execution: None,
            }
        } else {
            Call::ThresholdX509Sign {
                call_id,
                enqueued_height: h,
                caller_account: payer,
                signer_quorum: vec![],
                serial_be: ByteBuf::new(),
                tbs_der: ByteBuf::from(t.challenge.to_vec()),
                paid_gas: 0,
                execution: None,
            }
        };
        let expires = h.checked_add(TTL).ok_or("self-test deadline overflow")?;
        let context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot: t.slot,
            key_id: t.key_id,
            call_id,
            enqueued_height: h,
            expires_at_height: expires,
            request_digest: call.test_digest(chain, t)?,
        };
        *call.execution_mut() = Some(PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: 0,
            next_attempt: 0,
            attempt_deadline: 0,
            previous: Id::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through: expires,
            spec: None,
            crl: None,
            fee_digest: Id::new([0; 32]),
            self_test: Some(t.clone()),
            beacon_round: None,
            beacon_seed_set_root: None,
            vetkd_base_fee: None,
        });
        if t.slot == Slot::VetKd {
            usage.hold_vetkd(h, true)?;
        }
        let s = usage.ceremonies.entry(t.slot).or_default();
        s.sequence = t.sequence;
        s.passed_rotation = None;
        Ok(call)
    }
}
impl Call {
    fn test_digest(&self, chain: &str, t: &TestTarget) -> Result<Id, String> {
        let mut body = self.clone();
        *body.execution_mut() = None;
        Ok(Id::new(hash(
            "CommitteeSelfTest",
            &(VERSION, chain, t, body),
        )?))
    }
    pub(super) fn validate_test(
        &self,
        chain: &str,
        usage: &Accounting,
        e: &PendingSyscallEntry,
        t: &TestTarget,
    ) -> Result<(), String> {
        let c = &e.context;
        if !usage.signed_genesis
            || c.chain_id != chain
            || c.version != VERSION
            || c.call_id != self.call_id()
            || c.call_id == 0
            || c.call_id >= VETKD_BASE_SESSION_LIMIT
            || c.enqueued_height != self.enqueued_height()
            || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
            || e.valid_through != c.expires_at_height
            || c.key_slot != t.slot
            || c.key_id != t.key_id
            || t.sequence == 0
            || usage
                .ceremonies
                .get(&t.slot)
                .is_none_or(|s| s.sequence != t.sequence)
            || *e.fee_digest != [0; 32]
            || e.current().is_some() != (e.attempt_deadline != 0)
            || self.caller_account() != AccountId::GATEWAY_PROPOSER
            || e.debited_account != self.caller_account()
            || self.paid_gas() != 0
            || e.paid_gas != 0
            || e.spec.is_some()
            || e.crl.is_some()
            || e.attempt_deadline > e.valid_through
            || c.request_digest != self.test_digest(chain, t)?
            || e.current().is_some_and(|a| {
                a.order != *c
                    || a.exec_epoch != t.epoch
                    || a.roster_root != t.roster_root
                    || a.attempt.checked_add(1) != Some(e.next_attempt)
            })
        {
            return Err("invalid self-test order".into());
        }
        match self {
            Call::VetKdDerive {
                enforced_scope,
                identity,
                ciphertext,
                tpk,
                ..
            } if t.slot == Slot::VetKd
                && e.signing.is_none()
                && e.next_attempt <= 5
                && t.key_id == usage.master.master_key_id
                && enforced_scope == SELF_TEST_SCOPE
                && identity == &t.identity()
                && ciphertext
                    .as_ref()
                    .is_some_and(|ct| ct.canister_scope == SELF_TEST_SCOPE && ct.identity == *identity)
                && *tpk == t.transport()?.0
                && e.derivation.as_ref().is_none_or(|d| {
                    d.use_index > 0
                        && d.use_index <= usage.master.used
                        && d.session_id == (c.call_id | ((d.attempt.attempt as u64) << 56))
                }) =>
            {
                Ok(())
            }
            Call::ThresholdX509Sign {
                serial_be,
                tbs_der,
                signer_quorum,
                ..
            } if t.slot != Slot::VetKd
                && e.derivation.is_none()
                && e.next_attempt <= 12
                && serial_be.is_empty()
                && signer_quorum.is_empty()
                && tbs_der.as_slice() == t.challenge.as_slice() =>
            {
                Ok(())
            }
            _ => Err("wrong self-test purpose".into()),
        }
    }
    pub fn signing_context(&self) -> &'static [u8] {
        if self.execution().is_some_and(|e| e.self_test.is_some()) {
            SELF_TEST_CTX
        } else {
            b""
        }
    }
    pub(crate) fn finish_test(
        &self,
        t: &TestTarget,
        usage: &mut Accounting,
        master: &PqVetKdMasterPublicKey,
        h: u64,
        action: &Action,
    ) -> Result<Receipt, String> {
        match (self, action) {
            (
                Call::VetKdDerive {
                    ciphertext: Some(ciphertext),
                    ..
                },
                Action::DeliverVetKdReceipt { derivation },
            ) => {
                let (_, secret) = t.transport()?;
                let actual = client_decrypt_with_vetkd_share(
                    master,
                    &secret,
                    ciphertext,
                    &derivation.aggregate,
                )?;
                if actual != t.challenge.as_slice() {
                    return Err("vetKD self-test decryption failed".into());
                }
            }
            (Call::ThresholdX509Sign { .. }, Action::DeliverSigningReceipt { .. }) => {}
            _ => return Err("unexpected self-test result".into()),
        }
        let proof = compute_test_passed_proof(t, self.call_id(), h, action)?;
        let s = usage
            .ceremonies
            .get_mut(&t.slot)
            .ok_or("missing self-test sequence")?;
        if t.rotation.is_some() {
            s.passed_rotation = Some(RotationPass {
                target: t.clone(),
                receipt: proof,
            });
        } else {
            s.active_epoch = t.epoch;
        }
        Ok(Receipt::CommitteeTestPassed {
            call_id: self.call_id(),
            completed_height: h,
            proof,
        })
    }
}
