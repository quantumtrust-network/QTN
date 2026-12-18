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
    pub(crate) fn authenticates(&self, chain: &str, pk: &MlDsa65PublicKey, r: &HeadReport) -> bool {
        if self.start.elapsed() >= self.limit
            || r.chain_id != chain
            || pk.as_array() != &*r.validator
            || *r.challenge != self.challenge
            || *r.action != self.action
        {
            return false;
        }
        let Ok(bytes) = r.signature.as_ref().try_into() else {
            return false;
        };
        let sig = MlDsa65Signature::from_bytes(bytes);
        r.message().is_ok_and(|m| pk.verify(HEAD_DOMAIN, &m, &sig))
    }

    /// Invalid reports carry no authority. Count each pinned identity once
    /// and require support for the exact certified tip. Unsupported higher
    /// claims neither take proof slots nor count toward a lower quorum.
    fn quorum(
        &self,
        chain: &str,
        validators: impl Iterator<Item = MlDsa65PublicKey>,
        reports: &[HeadReport],
        checkpoint: (u64, Hash),
        tip: (u64, Hash),
    ) -> bool {
        let pins: BTreeSet<_> = validators.collect();
        if tip.0 < checkpoint.0 || (tip.0 == checkpoint.0 && tip.1 != checkpoint.1) {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut matched = 0;
        for r in reports {
            if r.height < checkpoint.0
                || r.height > tip.0
                || r.height == tip.0 && *r.digest != tip.1
                || r.height == checkpoint.0 && *r.digest != checkpoint.1
            {
                continue;
            }
            let Ok(pk) = MlDsa65PublicKey::from_bytes(*r.validator) else {
                continue;
            };
            if !pins.contains(&pk) || seen.contains(&pk) || !self.authenticates(chain, &pk, r) {
                continue;
            }
            matched += usize::from(r.height == tip.0);
            seen.insert(pk);
        }
        // An exact tip needs at least one honest reporter. A lagging
        // quorum plus a lone historical certificate cannot authorize work.
        matched > pins.len().saturating_sub(bft_quorum(pins.len()))
            && seen.len() >= bft_quorum(pins.len())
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
        self.verify_candidate(scheme, chain, checkpoint, reports, entry, suffix, genesis)
    }
    pub(crate) fn verify_candidate(
        &self,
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
        if !self.quorum(
            chain,
            validators.iter().cloned(),
            reports,
            checkpoint,
            (entry.height, digest_bytes(&entry.digest)),
        ) || !verify_finalized_ancestry(scheme, entry, suffix)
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
    pub(crate) epoch_slots_used: u64,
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
            // History decoding already verifies canonical CBOR, key and digest.
            DecodedStateEntry::ThresholdHistory(_) => return Ok(entry),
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

    /// Reject malformed or incomplete source responses before selecting a
    /// provider. Policy checks below still decode and verify their own keys.
    pub(crate) fn check_bundle(
        &self,
        slot: qtn_core::committee::ThresholdKeySlot,
        id: u64,
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
    ) -> Result<(), String> {
        let DecodedStateEntry::CommitteeEpoch(state) = self.lookup(proofs, comm_state_key(slot))?
        else {
            return Err("missing slot".into());
        };
        let mut keys = vec![global_state_key()];
        let candidates = state
            .pending_reshare
            .iter()
            .flat_map(|r| r.target_members.values());
        let accounts: BTreeSet<_> = state.members.values().chain(candidates).collect();
        for a in accounts {
            keys.extend([acct_state_key(a), signer_state_key(a)]);
        }
        if id != 0 {
            let DecodedStateEntry::PendingSyscall(call) =
                self.lookup(proofs, syscall_state_key(id))?
            else {
                return Err("missing order".into());
            };
            if let Some(spec) = call.execution().and_then(|e| e.spec.as_ref()) {
                keys.push(cert_state_key(&qtn_core::mtc_plants::cert_smt_key(
                    &spec.issuer_ski,
                    &spec.registration.serial_bytes,
                )));
                keys.extend(spec.uri_sans.iter().map(|uri| ident_state_key(uri)));
            }
        }
        let root = Sha256Digest::from(self.state_root);
        for key in keys {
            proofs
                .get(&key)
                .ok_or("incomplete proof bundle")?
                .verify(&key, &root)?;
        }
        self.still_fresh()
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
        &self,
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
            || self.height >= e.valid_through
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
            let DecodedStateEntry::L2Signer(mut reg) = lookup(signer_state_key(account))? else {
                return Err("missing signer".into());
            };
            let DecodedStateEntry::Account(a) = lookup(acct_state_key(account))? else {
                return Err("missing signer bond".into());
            };
            reg.active &= a.is_l2_signer
                && a.locked_bond_uqtn >= qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN;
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
                    || *spec.authorization_digest
                        != qtn_core::pki_chain::compute_dacme_evidence_digest(&attestations)?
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
                let key = qtn_core::mtc_plants::cert_smt_key(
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
                if !usage.can_allocate(&e.context, state.epoch, m.bundle_id)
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
            epoch_slots_used: usage
                .vetkd_epoch_used
                .get(&state.epoch)
                .copied()
                .unwrap_or_default(),
            state,
            members,
            usage: usage.master.used,
            action: self.action,
            expected,
        })
    }
}

#[test]
fn fresh_reports_require_independent_valid_signatures_and_certified_tip() {
    use crate::mldsa_scheme::MlDsa65PrivateKey;
    use commonware_cryptography::Signer as _;
    let c = FreshnessChallenge::new([5; 32], Duration::from_secs(8));
    let keys: Vec<_> = (1..=4)
        .map(|i| MlDsa65PrivateKey::from_seed_bytes([i; 32]))
        .collect();
    let report = |i: usize, h, d| {
        let key = &keys[i];
        let mut r = HeadReport {
            chain_id: "test".into(),
            height: h,
            challenge: Id::new(c.challenge),
            action: Id::new(c.action),
            digest: Id::new([d; 32]),
            validator: ByteArray::new(*key.raw_pk_bytes()),
            signature: ByteBuf::new(),
        };
        r.signature = ByteBuf::from(
            key.sign_deterministic(HEAD_DOMAIN, &r.message().unwrap())
                .as_array()
                .to_vec(),
        );
        r
    };
    let valid = |rows: &[HeadReport]| {
        c.quorum(
            "test",
            keys.iter().map(|k| k.public_key()),
            rows,
            (0, [1; 32]),
            (7, [7; 32]),
        )
    };
    let mut rows = vec![
        report(0, 7, 7),
        report(1, 7, 7),
        report(2, 7, 7),
        report(3, u64::MAX, 9),
    ];
    assert!(valid(&rows));
    let at = |rows: &[HeadReport], floor| {
        c.quorum(
            "test",
            keys.iter().map(|k| k.public_key()),
            rows,
            floor,
            (7, [7; 32]),
        )
    };
    let mut mixed = vec![report(0, 7, 7), report(1, 7, 7), report(2, 5, 5)];
    assert!(!at(&mixed, (6, [6; 32])));
    mixed[2] = report(2, 6, 5);
    assert!(!at(&mixed, (6, [6; 32])));
    mixed[2] = report(2, 6, 6);
    assert!(at(&mixed, (6, [6; 32])));
    mixed[1] = report(1, 0, 1);
    assert!(!valid(&mixed));
    rows[3] = report(3, 7, 9);
    assert!(valid(&rows));
    rows[3].signature[0] ^= 1;
    assert!(valid(&rows));
    rows[2] = rows[0].clone();
    assert!(!valid(&rows));
    rows[2] = report(2, 7, 7);
    rows[2].action = Id::new([4; 32]);
    assert!(!valid(&rows));
}

/// Derived from same-root proofs for the frozen candidate or the immediately
/// succeeding active committee. Peer hashes never come from the supervisor.
pub(crate) struct VerifiedRotation {
    pub(crate) height: u64,
    pub(crate) head: Hash,
    pub(crate) used: u64,
    pub(crate) scope: Hash,
    pub(crate) pending: Option<Id>,
    chain: String,
    key: Id,
    pub(crate) node: u32,
    epoch: u64,
    slot: qtn_core::committee::ThresholdKeySlot,
    roster: BTreeMap<u32, Id>,
    threshold: usize,
    output: Id,
    commitment: Id,
    pairs: BTreeMap<u32, (u64, Id)>,
}
impl VerifiedHead {
    pub(crate) fn chain_id(&self) -> &str {
        &self.chain
    }
    pub(crate) fn rotation(
        &self,
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
        rotation: Id,
        local: &crate::signer_vault::SignerVaultData,
    ) -> Result<VerifiedRotation, String> {
        use qtn_core::{committee::ThresholdKeySlot as Slot, threshold::candidate};
        let slot = local.key_slot;
        let node = local.node_id;
        let local_key = local.offline.as_ref().ok_or("no DKG key")?;
        let DecodedStateEntry::Global(g) = self.lookup(proofs, global_state_key())? else {
            return Err("missing accounting".into());
        };
        let DecodedStateEntry::CommitteeEpoch(current) =
            self.lookup(proofs, comm_state_key(slot))?
        else {
            return Err("missing committee".into());
        };
        let usage = &g.threshold_accounting;
        usage.validate(self.trust.anchor.vetkd_mpk.master_key_id()?)?;
        usage.require_active(Some(&current), slot)?;
        if self.action != crate::signer_worker::action_digest("RotateEpoch", node, &rotation)?
            || !usage.signed_genesis
            || g.height != self.height
            || self.chain != local_key.chain
        {
            return Err("untrusted rotation".into());
        }
        let (target, pending) = if current.epoch == local.epoch {
            (
                candidate(&current, Some(rotation), self.height)?,
                Some(rotation),
            )
        } else if local.epoch.checked_add(1) == Some(current.epoch) && *rotation == [0; 32] {
            // Catch up a holder that missed the test. Only the already active,
            // authenticated successor may use this path.
            (current.clone(), None)
        } else {
            return Err("stale or skipped rotation".into());
        };
        let mut regs = BTreeMap::new();
        for acct in target.members.values() {
            let DecodedStateEntry::L2Signer(reg) = self.lookup(proofs, signer_state_key(acct))?
            else {
                return Err("missing member".into());
            };
            let DecodedStateEntry::Account(a) = self.lookup(proofs, acct_state_key(acct))? else {
                return Err("missing bond".into());
            };
            if !reg.active
                || !a.is_l2_signer
                || a.locked_bond_uqtn < qtn_core::chain_kernel::MIN_L2_SIGNER_BOND_UQTN
            {
                return Err("ineligible rotation member".into());
            }
            regs.insert(*acct, reg);
        }
        let roster = Roster {
            state: &target,
            registrations: &regs,
        };
        roster.root()?;
        let key = if slot == Slot::VetKd {
            roster.pair_root()?;
            if usage.master.retired {
                return Err("retired master".into());
            }
            usage.master.master_key_id
        } else {
            Id::new(hash("IssuerKey", &target.public_key_bytes)?)
        };
        let public = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*local.auth_sk_seed);
        let (&node, me) = target
            .members
            .iter()
            .find(|(_, acct)| {
                regs.get(*acct)
                    .is_some_and(|r| &*r.auth_pk == public.raw_pk_bytes())
            })
            .ok_or("missing local member")?;
        let auth = &regs[me].auth_pk;
        if key != local_key.key_id
            || &**auth
                != crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*local.auth_sk_seed)
                    .raw_pk_bytes()
        {
            return Err("wrong rotation identity".into());
        }
        let scope = hash(
            "VaultScope",
            &(21u8, &self.chain, slot.tag_byte(), key, me, auth),
        )?;
        let mut hashes = BTreeMap::new();
        for (&id, acct) in &target.members {
            let ek = target
                .transport_keys
                .get(&id)
                .ok_or("missing epoch transport")?;
            qtn_zk::validate_ml_kem_768_ek(ek)?;
            hashes.insert(
                id,
                Id::new(hash("OfflinePeer", &(id, &regs[acct].auth_pk, ek))?),
            );
        }
        let output = Id::new(hash(
            "CommitteeKeys",
            &(
                &target.public_key_bytes,
                &target.share_commitments,
                &target.pairwise_seed_commitments,
            ),
        )?);
        let mut pairs = BTreeMap::new();
        if slot == Slot::VetKd {
            for &peer in target.members.keys().filter(|&&p| p != node) {
                let k = (peer.min(node), peer.max(node));
                pairs.insert(
                    peer,
                    (
                        target.pair_versions[&k],
                        target.pairwise_seed_commitments[&k],
                    ),
                );
            }
        }
        self.still_fresh()?;
        Ok(VerifiedRotation {
            pending,
            height: self.height,
            head: self.digest,
            used: usage.master.used,
            scope,
            chain: self.chain.clone(),
            key,
            node,
            epoch: target.epoch,
            slot,
            threshold: target.threshold,
            roster: hashes,
            output,
            commitment: target.share_commitments[&node],
            pairs,
        })
    }
}
impl VerifiedRotation {
    pub(crate) fn bind(
        &self,
        old: &crate::ceremony_net::StoredKey,
        next: &crate::signer_vault::SignerVaultData,
    ) -> Result<crate::ceremony_net::StoredKey, String> {
        let pk = crate::mldsa_scheme::MlDsa65PrivateKey::from_seed_bytes(*next.auth_sk_seed);
        let tag = Id::new(hash(
            "OfflinePeer",
            &(
                self.node,
                serde_bytes::Bytes::new(pk.raw_pk_bytes()),
                &next.kem_ek,
            ),
        )?);
        if old.key_id != self.key
            || old.chain != self.chain
            || next.node_id != self.node
            || self.epoch != next.epoch
            || next.key_slot != self.slot
            || self.roster.get(&self.node) != Some(&tag)
            || !next.pairwise_seeds.keys().eq(self.pairs.keys())
            || next.active_share_commitment()? != *self.commitment
        {
            return Err("rotation data differs from verified target".into());
        }
        for (&peer, (version, root)) in &self.pairs {
            let ctx = hash(
                "PairRoot",
                &(
                    21u8,
                    &self.chain,
                    3u8,
                    self.key,
                    self.epoch,
                    self.node.min(peer),
                    self.node.max(peer),
                    version,
                ),
            )?;
            if qtn_zk::vetkd_air::pair::derive(&ctx, &next.pairwise_seeds[&peer]) != **root {
                return Err("wrong rotated pair seed".into());
            }
        }
        let mut updated = old.clone();
        updated.roster = self.roster.clone();
        updated.epoch_threshold = Some(self.threshold);
        updated.output = self.output;
        Ok(updated)
    }
}

#[test]
fn rotated_roster_survives_restart_and_abort_restores_prior_epoch() {
    use crate::{
        ceremony_net::StoredKey,
        mldsa_scheme::MlDsa65PrivateKey,
        signer_vault::{IsolatedSignerVault, SignerVaultData},
    };
    use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
    use qtn_core::committee::ThresholdKeySlot as Slot;
    use zeroize::Zeroizing;
    deterministic::Runner::seeded(213).start(|ctx| async move {
        let mut old = SignerVaultData::generate_fresh(
            1,
            Slot::Ica,
            1,
            vec![1; 1280],
            vec![],
            BTreeMap::new(),
        );
        let issuer = StoredKey::test_issuer("rotation");
        let key = issuer.key_id;
        old.offline = Some(issuer);
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("create"),
            "rotate",
            old.clone(),
            b"pass",
            50,
        )
        .await
        .unwrap();
        let (ek, dk) = qtn_zk::ml_kem_768_keygen().unwrap();
        let auth = MlDsa65PrivateKey::from_seed_bytes(*old.auth_sk_seed);
        let tag = Id::new(
            hash(
                "OfflinePeer",
                &(
                    1u32,
                    serde_bytes::Bytes::new(auth.raw_pk_bytes()),
                    serde_bytes::Bytes::new(&ek),
                ),
            )
            .unwrap(),
        );
        let salt = [9; 32];
        let shares = vec![3; 1280];
        let commitment = Id::new(
            qtn_zk::compute_share_commitment(2, Slot::Ica.share_profile(), 2, 1, &shares, &salt)
                .unwrap(),
        );
        let verified = || VerifiedRotation {
            height: 10,
            head: [11; 32],
            scope: [5; 32],
            used: 0,
            chain: "rotation".into(),
            threshold: 2,
            key,
            slot: Slot::Ica,
            node: 1,
            epoch: 2,
            commitment,
            roster: BTreeMap::from([
                (1, tag),
                (2, Id::new([2; 32])),
                (3, Id::new([3; 32])),
            ]),
            pairs: BTreeMap::new(),
            pending: Some(Id::new([88; 32])),
            output: Id::new([6; 32]),
        };
        assert!(v
            .install_rotation(
                2,
                shares.clone(),
                vec![],
                None,
                [0; 32],
                BTreeMap::new(),
                ek,
                Zeroizing::new(dk),
                Some(verified()),
                b"pass"
            )
            .await
            .is_err());
        assert_eq!(v.data, old);
        v.install_rotation(
            2,
            shares.clone(),
            vec![],
            None,
            salt,
            BTreeMap::new(),
            ek,
            Zeroizing::new(dk),
            Some(verified()),
            b"pass",
        )
        .await
        .unwrap();
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("recover"), "rotate", b"pass", 50)
                .await
                .unwrap();
        assert_eq!(v.data, old);
        let offline = v.staged.as_ref().unwrap().offline.as_ref().unwrap();
        assert_eq!(offline.roster[&1], tag);
        assert_eq!(offline.threshold(), 2);
        assert_eq!(
            offline.signing_transcript(Slot::Ica, 2).unwrap().generation,
            2
        );
        v.resolve_rotation(false, b"pass").await.unwrap();
        assert_eq!(v.data, old);
        assert_eq!(v.verified_checkpoint().unwrap().unwrap().0, 10);
        v.install_rotation(
            2,
            shares,
            vec![],
            None,
            salt,
            BTreeMap::new(),
            ek,
            Zeroizing::new(dk),
            Some(verified()),
            b"pass",
        )
        .await
        .unwrap();
        v.resolve_rotation(true, b"pass").await.unwrap();
        assert!(v.pending_rotation().unwrap().is_none());
        assert_eq!(v.data.epoch, 2);
    });
}

impl VerifiedHead {
    pub(crate) fn historical_batch(
        &self,
        proofs: &BTreeMap<Hash, QtnVerifiableStateProof>,
        anchor: Id,
    ) -> Result<
        (
            qtn_core::threshold::SigningAttempt,
            qtn_core::committee::CommitteeEpochState,
            BTreeMap<u32, qtn_core::committee::L2SignerRegistration>,
        ),
        String,
    > {
        use qtn_core::threshold_history::EvidenceRecord;
        let read = |id: Id| {
            let DecodedStateEntry::ThresholdHistory(r) =
                self.lookup(proofs, history_state_key(&id))?
            else {
                return Err("missing historical record".to_string());
            };
            r.validate()?;
            if r.until < self.height || r.id != id {
                return Err("expired history".into());
            }
            Ok(r.body)
        };
        let EvidenceRecord::Batch {
            signing, roster, ..
        } = read(anchor)?
        else {
            return Err("not a batch".into());
        };
        let EvidenceRecord::Committee {
            state,
            registration,
        } = read(roster)?
        else {
            return Err("not a committee".into());
        };
        let a = &signing.batch.attempt;
        if a.order.chain_id != self.chain
            || a.exec_epoch != state.epoch
            || a.order.key_slot != state.key_slot
            || a.order.expires_at_height <= self.height
            || registration.keys().ne(state.members.keys())
        {
            return Err("wrong dispute epoch or deadline".into());
        }
        self.still_fresh()?;
        Ok((signing, state, registration))
    }
}
