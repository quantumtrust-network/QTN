//! Fresh, proof-carrying L2 authorization. A challenge is consumed by verification.
//! The latest report must have a verified finalization and all state reads must
//! be against that exact ledger root. No historical Current database is assumed.
use crate::{
    consensus_node::{
        digest_bytes, verify_finalized_ancestry, FinalizedSimplexEntry, QtnSimplexBlock,
    },
    mldsa_scheme::{MlDsa65PublicKey, MlDsa65Signature, MlDsa65SimplexScheme},
    storage_engine::QtnVerifiableStateProof,
};
use cbor2::Cbor;
use commonware_cryptography::{
    certificate::Scheme as _, sha256::Digest as Sha256Digest, Verifier as _,
};
use qtn_core::{
    chain_kernel::{bft_quorum, QueuedThresholdSyscall, ThresholdSyscallReceipt},
    ring::PK_BYTES,
    state_delta::*,
    threshold::{Id, Roster},
};
use qtn_zk::threshold::{hash, Hash};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

pub const HEAD_DOMAIN: &[u8] = b"QTN-THRESHOLD-21-HEAD";
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct HeadReport {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub digest: Id,
    #[cbor(key = 4)]
    pub challenge: Id,
    #[cbor(key = 5)]
    pub action: Id,
    #[cbor(key = 6)]
    pub validator: ByteArray<PK_BYTES>,
    #[cbor(key = 7)]
    pub signature: ByteBuf,
}

impl HeadReport {
    pub fn message(&self) -> Result<Hash, String> {
        hash(
            "HeadReport",
            &(
                &self.chain_id,
                self.height,
                self.digest,
                self.challenge,
                self.action,
                &self.validator,
            ),
        )
    }
}

pub struct FreshnessChallenge {
    challenge: Hash,
    action: Hash,
    start: Instant,
    limit: Duration,
}
impl FreshnessChallenge {
    pub fn new(action: Hash, limit: Duration) -> Self {
        Self {
            challenge: qtn_core::ring::os_seeded_rng().random(),
            action,
            start: Instant::now(),
            limit,
        }
    }
    pub fn body(&self) -> Vec<u8> {
        [self.challenge, self.action].concat()
    }
    pub fn verify(
        self,
        scheme: &MlDsa65SimplexScheme,
        chain: &str,
        checkpoint: (u64, Hash),
        reports: &[HeadReport],
        entry: &FinalizedSimplexEntry,
        suffix: &[QtnSimplexBlock],
        genesis: &crate::consensus_node::QtnGenesisTemplate,
    ) -> Result<VerifiedHead, String> {
        let validators = scheme.participants();
        let trust = genesis.trust.clone().ok_or("signed genesis required")?;
        if trust.anchor.chain_id != chain
            || !validators.iter().eq(genesis.validator_accounts.keys())
            || (checkpoint.0 == 0 && checkpoint.1 != digest_bytes(&genesis.genesis_digest()))
        {
            return Err("validator set or genesis mismatch".into());
        }
        if validators.len() != trust.validator_count
            || reports.len() < bft_quorum(validators.len())
            || reports.len() > validators.len()
            || entry.ledger_block.chain_id != chain
            || entry.height < checkpoint.0
            || self.start.elapsed() > self.limit
        {
            return Err("insufficient fresh head reports".into());
        }
        let mut seen = BTreeSet::new();
        let mut heads = BTreeMap::from([checkpoint]);
        for r in reports {
            let pk = MlDsa65PublicKey::from_bytes(*r.validator).map_err(|_| "bad validator")?;
            let sig = MlDsa65Signature::from_bytes(
                r.signature
                    .as_ref()
                    .try_into()
                    .map_err(|_| "bad report signature")?,
            );
            if !validators.iter().any(|p| p == &pk)
                || r.chain_id != chain
                || *r.challenge != self.challenge
                || *r.action != self.action
                || !pk.verify(HEAD_DOMAIN, &r.message()?, &sig)
                || !seen.insert(pk)
                || heads
                    .insert(r.height, *r.digest)
                    .is_some_and(|d| d != *r.digest)
            {
                return Err("conflicting or unauthenticated report".into());
            }
        }
        if heads.last_key_value() != Some((&entry.height, &digest_bytes(&entry.digest)))
            || !reports.iter().any(|r| r.height == entry.height)
            || !verify_finalized_ancestry(scheme, entry, suffix)
        {
            return Err("missing latest finalization".into());
        }
        for block in std::iter::once(&entry.simplex_block).chain(suffix) {
            if !genesis.validator_accounts.iter().any(|(v, account)| {
                v.as_array() == &*block.proposer_pk && account == &block.proposer_account
            }) {
                return Err("unknown proposer".into());
            }
        }
        if self.start.elapsed() > self.limit {
            return Err("head challenge expired".into());
        }
        Ok(VerifiedHead {
            trust,
            chain: chain.to_owned(),
            height: entry.height,
            digest: digest_bytes(&entry.digest),
            state_root: entry.ledger_block.state_root,
            action: self.action,
            started: self.start,
            limit: self.limit,
        })
    }
}

pub struct VerifiedOrder {
    head: Hash,
    call: QueuedThresholdSyscall,
    started: Instant,
    limit: Duration,
    pub(crate) height: u64,
    pub(crate) state: qtn_core::committee::CommitteeEpochState,
    pub(crate) members: BTreeMap<u32, qtn_core::committee::L2SignerRegistration>,
    pub(crate) usage: u64,
    pub(crate) action: Hash,
    pub(crate) expected: Hash,
}
impl VerifiedOrder {
    pub fn head(&self) -> Hash {
        self.head
    }
    pub fn call(&self) -> Result<&QueuedThresholdSyscall, String> {
        if self.started.elapsed() > self.limit {
            return Err("order authorization expired".into());
        }
        Ok(&self.call)
    }
    pub fn into_call(self) -> Result<QueuedThresholdSyscall, String> {
        if self.started.elapsed() > self.limit {
            return Err("order authorization expired".into());
        }
        Ok(self.call)
    }
}
pub struct VerifiedHead {
    trust: std::sync::Arc<crate::genesis::Trust>,
    chain: String,
    height: u64,
    digest: Hash,
    state_root: Hash,
    action: Hash,
    started: Instant,
    limit: Duration,
}
impl VerifiedHead {
    pub fn checkpoint(&self) -> (u64, Hash) {
        (self.height, self.digest)
    }
    pub fn verify_receipt(
        &self,
        id: u64,
        proof: &QtnVerifiableStateProof,
    ) -> Result<ThresholdSyscallReceipt, String> {
        let key = receipt_state_key(id);
        let raw = proof
            .verify(&key, &Sha256Digest::from(self.state_root))?
            .ok_or("no terminal receipt")?;
        let DecodedStateEntry::CompletedReceipt(receipt) = decode_state_db_entry(&key, raw)? else {
            return Err("incorrect receipt namespace".into());
        };
        if receipt.completed_height() > self.height || encode_receipt_value(&receipt)? != raw {
            return Err("invalid receipt".into());
        }
        Ok(receipt)
    }
    pub(crate) fn lookup(
        &self,
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
        key: Hash,
    ) -> Result<DecodedStateEntry, String> {
        let proof = proofs.get(&key).ok_or("missing state proof")?;
        let bytes = proof
            .verify(&key, &Sha256Digest::from(self.state_root))?
            .ok_or("required key excluded")?;
        let entry = decode_state_db_entry(&key, bytes)?;
        let canonical = match &entry {
            DecodedStateEntry::Account(a) => encode_acct_value(a)?,
            DecodedStateEntry::PendingSyscall(c) => encode_syscall_value(c)?,
            DecodedStateEntry::Global(g) => encode_global_value(g)?,
            DecodedStateEntry::CommitteeEpoch(s) => encode_comm_value(s)?,
            DecodedStateEntry::L2Signer(r) => encode_signer_value(r)?,
            DecodedStateEntry::Certificate { smt_key, state } => encode_cert_value(smt_key, state)?,
            _ => return Err("wrong proof kind".into()),
        };
        if canonical != bytes {
            return Err("noncanonical state proof".into());
        }
        Ok(entry)
    }

    pub(crate) fn still_fresh(&self) -> Result<(), String> {
        if self.started.elapsed() > self.limit {
            Err("head challenge expired".into())
        } else {
            Ok(())
        }
    }

    /// Exact Current membership against the verified head. The action digest
    /// must bind the stage, intended order and expected lock for this call.
    pub fn authorize(
        self,
        action: Hash,
        call_id: u64,
        issuer: &[u8; PK_BYTES],
        attestations: &[qtn_core::pki_chain::DAcmeReplicaAttestation],
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
        expected: Hash,
        require_lock: bool,
    ) -> Result<VerifiedOrder, String> {
        self.verify_order(
            action,
            call_id,
            issuer,
            attestations,
            proofs,
            expected,
            require_lock,
            None,
        )
    }

    pub(crate) fn verify_order(
        self,
        action: Hash,
        call_id: u64,
        issuer: &[u8; PK_BYTES],
        attestations: &[qtn_core::pki_chain::DAcmeReplicaAttestation],
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
        expected: Hash,
        require_lock: bool,
        proposal: Option<&qtn_core::threshold::Manifest>,
    ) -> Result<VerifiedOrder, String> {
        let lookup = |key| self.lookup(proofs, key);
        let DecodedStateEntry::PendingSyscall(call) = lookup(syscall_state_key(call_id))? else {
            return Err("not pending".into());
        };
        let DecodedStateEntry::Global(global) = lookup(global_state_key())? else {
            return Err("missing accounting".into());
        };
        let usage = &global.threshold_accounting;
        use sha2::{Digest, Sha256};
        if !usage.signed_genesis
            || self.trust.anchor.ica_transcript_pk_sha256
                != Some(Id::new(Sha256::digest(issuer).into()))
        {
            return Err("wrong genesis issuer".into());
        }
        usage.validate(self.trust.anchor.vetkd_mpk.master_key_id()?)?;
        call.validate_pending(&self.chain, usage, issuer)?;
        let e = call.execution().ok_or("missing execution")?;
        if proposal.is_some() {
            if e.current().is_some()
                || require_lock
                || e.next_attempt >= 12
                || e.context.key_slot == qtn_core::committee::ThresholdKeySlot::VetKd
            {
                return Err("not eligible for a signing attempt".into());
            }
        } else if e.current().is_none() {
            return Err("missing attempt".into());
        }
        if global.height != self.height
            || proposal.is_none() && self.height >= e.attempt_deadline
            || self.height >= e.context.expires_at_height
            || self.height > e.valid_through
            || self.action != action
        {
            return Err("expired or wrong action".into());
        }
        let DecodedStateEntry::CommitteeEpoch(state) = lookup(comm_state_key(e.context.key_slot))?
        else {
            return Err("missing committee".into());
        };
        let target = if let Some(t) = &e.self_test {
            qtn_core::threshold::candidate(&state, t.rotation, self.height)?
        } else {
            usage.require_active(Some(&state), e.context.key_slot)?;
            state.clone()
        };
        let mut registrations = BTreeMap::new();
        for account in target.members.values() {
            let DecodedStateEntry::L2Signer(reg) = lookup(signer_state_key(account))? else {
                return Err("missing signer".into());
            };
            let DecodedStateEntry::Account(a) = lookup(acct_state_key(account))? else {
                return Err("missing signer bond".into());
            };
            if reg.active
                && (!a.is_l2_signer
                    || a.locked_bond_uqtn < qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN)
            {
                return Err("ineligible signer".into());
            }
            registrations.insert(*account, reg);
        }
        if let Some(t) = &e.self_test {
            t.resolve(&self.chain, usage, &state, &registrations, self.height)?;
        }
        let state = target;
        let roster = Roster {
            state: &state,
            registrations: &registrations,
        };
        if let Some(s) = &e.signing {
            if s.lock.is_some()
                && s.participants.iter().chain(&s.senders).any(|id| {
                    state
                        .members
                        .get(id)
                        .and_then(|k| registrations.get(k))
                        .is_none_or(|r| !r.active)
                })
            {
                return Err("inactive locked member".into());
            }
            if *e.context.key_id != hash("IssuerKey", &state.public_key_bytes)? {
                return Err("committee issuer mismatch".into());
            }
        }
        if let Some(a) = e.current() {
            if state.epoch != a.exec_epoch || roster.root()? != a.roster_root {
                return Err("stale committee".into());
            }
        }
        let actual = if e.signing.is_some() || proposal.is_some() {
            if let Some(t) = &e.self_test {
                if t.slot != state.key_slot || !attestations.is_empty() {
                    return Err("incorrect self-test context".into());
                }
            } else if let Some(crl) = &e.crl {
                if usage
                    .crls
                    .get(&e.context.key_slot)
                    .is_some_and(|c| c.number >= crl.number)
                    || global.last_block_timestamp_ms / 1000
                        >= crl
                            .this_update
                            .saturating_add(qtn_core::orders::CRL_LIFETIME / 2)
                {
                    return Err("stale CRL".into());
                }
            } else {
                let spec = e.spec.as_ref().ok_or("missing order spec")?;
                if attestations.len() > qtn_core::chain_kernel::MAX_DACME_ATTESTATIONS_PER_TX
                    || spec.issuer_ski != self.trust.anchor.ica_ski
                    || spec.cdp != qtn_core::pki_chain::DEFAULT_PUBLIC_CRL_URL
                    || spec.aia != qtn_core::pki_chain::DEFAULT_PUBLIC_ICA_URL
                    || *spec.authorization_digest != hash("DacmeEvidence", &attestations)?
                    || global.last_block_timestamp_ms / 1000 > spec.caa_valid_through_secs
                {
                    return Err("invalid issuance evidence".into());
                }
                // Require a same-root inclusion or exclusion for each prior
                // binding. Absence in the proof bundle is never an exclusion.
                let mut registry = qtn_core::identity::IdentityRegistry::new();
                for uri in &spec.uri_sans {
                    let key = ident_state_key(uri);
                    let proof = proofs.get(&key).ok_or("missing identity proof")?;
                    if let Some(bytes) = proof.verify(&key, &Sha256Digest::from(self.state_root))? {
                        let DecodedStateEntry::Identity {
                            uri: bound,
                            registration,
                        } = decode_state_db_entry(&key, bytes)?
                        else {
                            return Err("wrong identity proof".into());
                        };
                        if &bound != uri || encode_ident_value(uri, &registration)? != bytes {
                            return Err("invalid identity binding".into());
                        }
                        registry.insert(bound, registration);
                    }
                }
                if !spec.identities_valid(call.caller_account(), &registry) {
                    return Err("identity changed".into());
                }
                crate::local_tbs::verify_order_policy(
                    &call,
                    spec,
                    self.height,
                    global.last_block_timestamp_ms / 1000,
                    &self.trust.attestors,
                    attestations,
                )?;
                let key = qtn_core::smt_ct::cert_smt_key(
                    &spec.issuer_ski,
                    &spec.registration.serial_bytes,
                );
                let DecodedStateEntry::Certificate { state: cert, .. } =
                    lookup(cert_state_key(&key))?
                else {
                    return Err("no registration".into());
                };
                if cert.record != spec.registration
                    || cert.owner != Some(call.caller_account())
                    || cert.revocation_date.is_some()
                {
                    return Err("registration changed".into());
                }
            }
            if let Some(m) = proposal {
                let high_water = if state.key_slot == qtn_core::committee::ThresholdKeySlot::Ica {
                    usage.ica_high_water
                } else {
                    usage.root_high_water
                };
                if m.bundle_id <= high_water
                    || m.bundle_id >= 0xffff_ffff_0000_0001
                    || *e.context.key_id != hash("IssuerKey", &state.public_key_bytes)?
                    || m.holders.len() < state.threshold
                    || m.holders.windows(2).any(|w| w[0] >= w[1])
                    || m.holders.iter().any(|i| {
                        state
                            .members
                            .get(i)
                            .and_then(|k| registrations.get(k))
                            .is_none_or(|r| !r.active)
                    })
                {
                    return Err("invalid or spent signing manifest".into());
                }
                qtn_zk::threshold::batch_slots(state.key_slot.tag_byte(), m.width, 0)?;
                *e.authorization(&roster, m)?.authorization_id
            } else {
                let s = e.signing.as_ref().ok_or("no signing attempt")?;
                if require_lock {
                    hash("SigningDecision", s.lock.as_ref().ok_or("not locked")?)?
                } else {
                    hash("BatchContext", &s.batch)?
                }
            }
        } else {
            let d = e.derivation.as_ref().ok_or("no derivation")?;
            if usage.master.retired
                || d.pair_version_root != roster.pair_root()?
                || d.signers.iter().any(|i| {
                    state
                        .members
                        .get(i)
                        .and_then(|a| registrations.get(a))
                        .is_none_or(|m| !m.active)
                })
            {
                return Err("retired key or pair version".into());
            }
            hash("VetKdDecision", d)?
        };
        if actual != expected || self.started.elapsed() > self.limit {
            return Err("decision mismatch or stale head".into());
        }
        let members = state
            .members
            .iter()
            .map(|(&id, acct)| {
                let mut reg = registrations[acct].clone();
                if let Some(k) = state.transport_keys.get(&id) {
                    reg.kem_ek = k.clone();
                }
                (id, reg)
            })
            .collect();
        Ok(VerifiedOrder {
            head: self.digest,
            call,
            started: self.started,
            limit: self.limit,
            height: self.height,
            state,
            members,
            usage: usage.master.used,
            action: self.action,
            expected,
        })
    }
}
