//! Bounded evidence anchors. The committee and delivery positions come from
//! the ledger, never from the reporter. Roots and signed bytes are public.
use crate::{
    account_id::AccountId,
    chain_kernel::L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
    committee::{CommitteeEpochState as State, L2SignerRegistration as Reg},
    mtc_plants::MapRead,
    p2p_node::verify_threshold_vote,
    signing_batch::DirectedCiphertext,
    threshold::{Id, SigningAttempt, VetKdDecision},
};
use cbor2::Cbor;
use qtn_zk::{
    delivery::{Delivery, Tree},
    threshold::{decode, hash, Position, VERSION},
};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use std::collections::BTreeMap;

/// Immutable snapshots share tree nodes. Both indices change together in the
/// staged snapshot. Only records are encoded, never the derived expiry index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    records: rpds::RedBlackTreeMapSync<Id, Record>,
    expiry: rpds::RedBlackTreeMapSync<(u64, Id), ()>,
}
impl Default for History {
    fn default() -> Self {
        Self {
            records: rpds::RedBlackTreeMapSync::new_sync(),
            expiry: rpds::RedBlackTreeMapSync::new_sync(),
        }
    }
}
impl History {
    pub(crate) fn has_expired(&self, height: u64) -> bool {
        self.expiry
            .first()
            .is_some_and(|(&(until, _), _)| until < height)
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
    pub fn get(&self, id: &Id) -> Option<&Record> {
        self.records.get(id)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Id, &Record)> {
        self.records.iter()
    }
    pub fn contains_key(&self, id: &Id) -> bool {
        self.records.contains_key(id)
    }
    pub(crate) fn put(&mut self, r: Record) {
        if let Some(old) = self.records.get(&r.id) {
            self.expiry.remove_mut(&(old.until, r.id));
        }
        self.expiry.insert_mut((r.until, r.id), ());
        self.records.insert_mut(r.id, r);
    }
    pub(crate) fn restore(&mut self, id: Id, record: Record) -> Result<(), String> {
        if id != record.id || self.contains_key(&id) {
            return Err("duplicate or mismatched history".into());
        }
        record.validate()?;
        self.put(record);
        Ok(())
    }
    pub(crate) fn expire(&mut self, height: u64, dirty: &mut std::collections::BTreeSet<Id>) {
        while let Some((&(until, id), _)) = self.expiry.first() {
            if until >= height {
                break;
            }
            self.expiry.remove_mut(&(until, id));
            self.records.remove_mut(&id);
            dirty.insert(id);
        }
    }
}
impl serde::Serialize for History {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.records.iter())
    }
}
impl<'de> serde::Deserialize<'de> for History {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Reader;
        impl<'de> serde::de::Visitor<'de> for Reader {
            type Value = History;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("threshold history map")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<History, A::Error> {
                let mut history = History::default();
                while let Some((id, record)) = map.next_entry()? {
                    history
                        .restore(id, record)
                        .map_err(serde::de::Error::custom)?;
                }
                Ok(history)
            }
        }
        d.deserialize_map(Reader)
    }
}

#[test]
fn expiry_is_inclusive_renewable_and_fork_local_after_restore() {
    let mut history = History::default();
    let id = Id::new([1; 32]);
    let record = |height| Record::new(height, EvidenceRecord::Slash { event: id }).unwrap();
    history.put(record(1));
    let original = history.clone();
    history.put(record(4));
    assert_eq!(history.expiry.size(), 1);
    let mut restored: History = decode(&cbor2::to_canonical_vec(&history).unwrap(), 1024).unwrap();
    let mut dirty = std::collections::BTreeSet::new();
    restored.expire(record(4).until, &mut dirty);
    assert!(dirty.is_empty());
    restored.expire(record(4).until + 1, &mut dirty);
    assert_eq!(dirty.into_iter().collect::<Vec<_>>(), [id]);
    assert!(restored.is_empty());
    assert_eq!(original.get(&id), Some(&record(1)));
    assert_eq!(history.get(&id), Some(&record(4)));
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Record {
    #[cbor(key = 1)]
    pub id: Id,
    #[cbor(key = 2)]
    pub until: u64,
    #[cbor(key = 3)]
    pub body: EvidenceRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum EvidenceRecord {
    Committee {
        #[cbor(key = 1)]
        state: State,
        #[cbor(key = 2)]
        registration: BTreeMap<u32, Reg>,
    },
    Batch {
        #[cbor(key = 3)]
        signing: SigningAttempt,
        #[cbor(key = 4)]
        roster: Id,
        #[cbor(key = 7)]
        mu: ByteArray<64>,
    },
    Derivation {
        #[cbor(key = 5)]
        derivation: VetKdDecision,
        #[cbor(key = 8)]
        input_digest: Id,
        #[cbor(key = 4)]
        roster: Id,
    },
    Slash {
        #[cbor(key = 6)]
        event: Id,
    },
}
impl Record {
    pub fn new(height: u64, body: EvidenceRecord) -> Result<Self, String> {
        let id = match &body {
            EvidenceRecord::Slash { event } => *event,
            _ => Id::new(hash("History", &body)?),
        };
        Ok(Self {
            id,
            until: height
                .checked_add(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS)
                .ok_or("history height overflow")?,
            body,
        })
    }
    pub fn validate(&self) -> Result<(), String> {
        let expected = match &self.body {
            EvidenceRecord::Slash { event } => *event,
            _ => Id::new(hash("History", &self.body)?),
        };
        if self.id != expected {
            return Err("history record digest mismatch".into());
        }
        Ok(())
    }
    pub fn committee<R: MapRead<AccountId, Reg>>(
        height: u64,
        state: &State,
        regs: &R,
    ) -> Result<Self, String> {
        let mut public = state.clone();
        public.pending_reshare = None;
        public.active_signing_disputes.clear();
        let mut registration = BTreeMap::new();
        for (&id, a) in &state.members {
            let mut reg = regs.map_get(a).ok_or("missing historical signer")?.clone();
            if let Some(k) = state.transport_keys.get(&id) {
                reg.kem_ek = k.clone();
            }
            registration.insert(id, reg);
        }
        Self::new(
            height,
            EvidenceRecord::Committee {
                state: public,
                registration,
            },
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct HeaderClaim {
    #[cbor(key = 1)]
    pub commitments: Vec<Id>,
    #[cbor(key = 2)]
    pub ciphertext_root: Id,
    #[cbor(key = 3)]
    pub proof_digest: Id,
    #[cbor(key = 4)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Replay {
    #[cbor(key = 1)]
    pub delivery: DirectedCiphertext,
    #[cbor(key = 2)]
    pub complaint: ByteBuf,
    #[cbor(key = 3)]
    pub seed: Id,
    #[cbor(key = 4)]
    pub response: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct HeaderEvidence {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub batch_anchor: Id,
    #[cbor(key = 3)]
    pub sender: u32,
    #[cbor(key = 4)]
    pub first: HeaderClaim,
    #[cbor(key = 5)]
    pub second: Option<HeaderClaim>,
    #[cbor(key = 6)]
    pub replay: Option<Replay>,
}

impl HeaderClaim {
    pub(crate) fn digest(&self, s: &SigningAttempt, id: u32) -> Result<(Id, Id), String> {
        let core = Id::new(hash(
            "HeaderCore",
            &(&s.batch, id, &self.commitments, s.manifest.slots_root),
        )?);
        Ok((
            core,
            Id::new(hash(
                "SignAndShareHeader",
                &(core, self.ciphertext_root, self.proof_digest),
            )?),
        ))
    }
}
/// A signed proof can itself fill 512 KiB. Leave room for the authenticated
/// Module-MP12 anchor opening, output, paths and votes, below the 1 MiB transaction cap.
pub const MAX_FRAUD_EVIDENCE_BYTES: usize = qtn_zk::threshold::MAX_PROOF + 384 * 1024;

pub struct Verdict {
    pub id: Id,
    pub culprit: AccountId,
    pub bps: u64,
}
impl HeaderEvidence {
    pub fn verify(
        chain: &str,
        height: u64,
        history: &History,
        bytes: &[u8],
    ) -> Result<Verdict, String> {
        let report: Self = decode(bytes, MAX_FRAUD_EVIDENCE_BYTES)?;
        report.evaluate(chain, height, history)
    }
    fn evaluate(&self, chain: &str, height: u64, history: &History) -> Result<Verdict, String> {
        let report = self;
        let get = |id: &Id| {
            history
                .get(id)
                .filter(|r| height <= r.until)
                .map(|r| &r.body)
                .ok_or("unknown or expired evidence anchor")
        };
        let EvidenceRecord::Batch {
            signing: s, roster, ..
        } = get(&report.batch_anchor)?
        else {
            return Err("bad batch anchor".into());
        };
        let EvidenceRecord::Committee {
            state,
            registration,
        } = get(roster)?
        else {
            return Err("bad roster anchor".into());
        };
        let a = &s.batch.attempt;
        let c = &a.order;
        let sender = report.sender;
        if report.version != VERSION
            || c.chain_id != chain
            || a.exec_epoch != state.epoch
            || c.key_slot != state.key_slot
            || !s.manifest.holders.contains(&sender)
        {
            return Err("invalid header position".into());
        }
        let signer = registration.get(&sender).ok_or("unknown sender")?;
        let verify = |h: &HeaderClaim| -> Result<(Id, Id), String> {
            if h.commitments.len() != 1 + s.batch.slot_indices.len() * (state.members.len() + 2) {
                return Err("invalid evidence shape".into());
            }
            let (core, d) = h.digest(s, sender)?;
            verify_threshold_vote(
                sender,
                "SignAndShareHeader",
                &d,
                &h.signature,
                &signer.auth_pk,
            )?;
            Ok((core, d))
        };
        let (core, first) = verify(&report.first)?;
        let (culprit, receiver, bps) = match (&report.second, &report.replay) {
            (Some(h), None) => {
                if verify(h)?.1 == first {
                    return Err("identical header".into());
                }
                (signer.account, 0, crate::committee::SLASH_BPS_SIGNING_FRAUD)
            }
            (None, Some(r)) => {
                let ct = &r.delivery;
                let j = ct.receiver;
                let recipient = registration.get(&j).ok_or("unknown receiver")?;
                let n = state.members.len();
                if sender == j || j == 0 || j as usize > n {
                    return Err("invalid complaint position".into());
                }
                Tree::verify(
                    "SigningCiphertexts",
                    report.first.ciphertext_root,
                    j as usize - 1,
                    n,
                    &ct.ciphertext,
                    &ct.path,
                )?;
                // The complaint explicitly asserts that the signed bytes cannot open D.
                let complaint =
                    Id::new(hash("CiphertextDoesNotOpen", &(first, j, &ct.ciphertext))?);
                verify_threshold_vote(
                    j,
                    "CiphertextDoesNotOpen",
                    &complaint,
                    &r.complaint,
                    &recipient.auth_pk,
                )?;
                let answer = hash("DeliveryResponse", &(complaint, r.seed))?;
                verify_threshold_vote(
                    sender,
                    "DeliveryResponse",
                    &answer,
                    &r.response,
                    &signer.auth_pk,
                )?;
                let commitments: Vec<_> = (0..s.batch.slot_indices.len())
                    .map(|i| *report.first.commitments[2 + j as usize + (n + 2) * i])
                    .collect();
                let d = Delivery {
                    header: *core,
                    pos: Position {
                        slot: c.key_slot.tag_byte(),
                        epoch: a.exec_epoch,
                        bundle: s.batch.bundle_id,
                        sender,
                    },
                    receiver: j,
                    slots: &s.batch.slot_indices,
                    ek: &recipient.kem_ek,
                    commitments: &commitments,
                };
                let valid = d.replay(&r.seed, &ct.ciphertext)?;
                (
                    if valid {
                        recipient.account
                    } else {
                        signer.account
                    },
                    j,
                    crate::committee::SLASH_BPS_COMPLAINT_FAULT,
                )
            }
            _ => return Err("ambiguous or incomplete evidence".into()),
        };
        let action = hash("HeaderAction", &(&s.batch, sender, receiver))?;
        let id = Id::new(hash(
            "SlashEvent",
            &(
                chain,
                c.key_slot.tag_byte(),
                c.key_id,
                a.exec_epoch,
                bps,
                Bytes::new(&action),
                culprit,
            ),
        )?);
        if history.contains_key(&id) {
            return Err("duplicate threshold fraud proof".into());
        }
        Ok(Verdict { id, culprit, bps })
    }
}

use crate::pq_vetkd::protocol::{Contribution, MaskClaim, Pair, ShareInput};

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum FraudEvidence {
    Signing {
        #[cbor(key = 1)]
        header: HeaderEvidence,
    },
    InvalidShareProof {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 8)]
        signed: crate::signing_batch::SignedHeader,
        #[cbor(key = 9)]
        leaves: Vec<crate::signing_batch::SlotLeaf>,
        #[cbor(key = 10)]
        paths: Vec<Vec<Id>>,
    },
    InvalidVetKdShareProof {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 11)]
        input: ShareInput,
        #[cbor(key = 12)]
        contribution: Contribution,
    },
    VetKdShareEquivocation {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 3)]
        left: MaskClaim,
        #[cbor(key = 4)]
        right: MaskClaim,
    },
    VetKdPairwiseMaskForgery {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 3)]
        left: MaskClaim,
        #[cbor(key = 4)]
        right: MaskClaim,
        #[cbor(key = 5)]
        session_seed: Id,
        #[cbor(key = 6)]
        proof: ByteBuf,
        #[cbor(key = 7)]
        subject: u32,
    },
}
impl FraudEvidence {
    pub fn verify(
        chain: &str,
        height: u64,
        history: &History,
        bytes: &[u8],
    ) -> Result<Verdict, String> {
        let evidence: Self = decode(bytes, MAX_FRAUD_EVIDENCE_BYTES)?;
        let (anchor, left, right, session_seed, proof, subject) = match evidence {
            Self::Signing { header } => return header.evaluate(chain, height, history),
            Self::InvalidShareProof {
                anchor,
                signed,
                leaves,
                paths,
            } => {
                return verify_invalid_share(chain, height, history, anchor, signed, leaves, paths)
            }
            Self::InvalidVetKdShareProof {
                anchor,
                input,
                contribution,
            } => {
                return verify_invalid_derivation(
                    chain,
                    height,
                    history,
                    anchor,
                    &input,
                    &contribution,
                )
            }
            Self::VetKdShareEquivocation {
                anchor,
                left,
                right,
            } => {
                let (d, _, regs, _) = derivation_anchor(chain, height, history, anchor)?;
                if left.node != right.node || !d.signers.contains(&left.node) {
                    return Err("wrong share position".into());
                }
                let member = regs.get(&left.node).ok_or("unknown issuer")?;
                let decision = hash("VetKdDecision", d)?;
                let verify = |claim: &MaskClaim| -> Result<_, String> {
                    let message = claim.message(decision, d.session_id, d.use_index)?;
                    verify_threshold_vote(
                        claim.node,
                        "VetKdShare",
                        &message,
                        &claim.signature,
                        &member.auth_pk,
                    )?;
                    Ok(message)
                };
                if verify(&left)? == verify(&right)? {
                    return Err("identical share statement".into());
                }
                return share_verdict(chain, history, d, left.node, member.account);
            }
            Self::VetKdPairwiseMaskForgery {
                anchor,
                left,
                right,
                session_seed,
                proof,
                subject,
            } => (anchor, left, right, session_seed, proof, subject),
        };
        let (d, state, registration, _) = derivation_anchor(chain, height, history, anchor)?;
        let ab = (left.node, right.node);
        if ab.0 >= ab.1
            || ![ab.0, ab.1].contains(&subject)
            || !d.signers.contains(&ab.0)
            || !d.signers.contains(&ab.1)
        {
            return Err("wrong pair or version".into());
        }
        let root = state
            .pairwise_seed_commitments
            .get(&ab)
            .ok_or("unknown root")?;
        let decision = hash("VetKdDecision", d)?;
        let claim = |a: &MaskClaim, peer: u32| -> Result<Id, String> {
            let signer = registration.get(&a.node).ok_or("unknown signer")?;
            if a.commitments.len() != 2 + d.signers.len()
                || a.commitments.first() != state.share_commitments.get(&a.node)
            {
                return Err("incorrect commitment layout".into());
            }
            verify_threshold_vote(
                a.node,
                "VetKdShare",
                &a.message(decision, d.session_id, d.use_index)?,
                &a.signature,
                &signer.auth_pk,
            )?;
            let pos = d
                .signers
                .iter()
                .filter(|&&n| n != a.node)
                .position(|&n| n == peer)
                .ok_or("wrong peer")?;
            Ok(a.commitments[3 + pos])
        };
        let x = claim(&left, ab.1)?;
        let y = claim(&right, ab.0)?;
        if x == y {
            return Err("no pair conflict".into());
        }
        let expected =
            Pair::at(d, ab, state.pair_versions[&ab])?.resolve(**root, *session_seed, &proof)?;
        if expected == *(if subject == ab.0 { x } else { y }) {
            return Err("claim matches proven mask".into());
        }
        share_verdict(chain, history, d, subject, registration[&subject].account)
    }
}

// A single signed contribution can be described by a bad proof, multiple
// mask conflicts or a second statement. All identify the same act.
fn share_verdict(
    chain: &str,
    history: &History,
    d: &VetKdDecision,
    node: u32,
    culprit: crate::account_id::AccountId,
) -> Result<Verdict, String> {
    let c = &d.attempt.order;
    let action = Id::new(hash(
        "VetKdShareAction",
        &(Id::new(hash("VetKdDecision", d)?), node),
    )?);
    let id = Id::new(hash(
        "SlashEvent",
        &(
            chain,
            c.key_slot.tag_byte(),
            c.key_id,
            d.attempt.exec_epoch,
            "VetKdShare",
            action,
            culprit,
        ),
    )?);
    if history.contains_key(&id) {
        return Err("duplicate threshold fraud proof".into());
    }
    Ok(Verdict {
        id,
        culprit,
        bps: crate::committee::SLASH_BPS_SIGNING_FRAUD,
    })
}

fn derivation_anchor<'a>(
    chain: &str,
    height: u64,
    history: &'a History,
    anchor: Id,
) -> Result<(&'a VetKdDecision, &'a State, &'a BTreeMap<u32, Reg>, Id), String> {
    let get = |id: &Id| {
        history
            .get(id)
            .filter(|r| height <= r.until)
            .map(|r| &r.body)
            .ok_or("missing derivation history")
    };
    let EvidenceRecord::Derivation {
        derivation: d,
        roster,
        input_digest,
    } = get(&anchor)?
    else {
        return Err("missing derivation".into());
    };
    let EvidenceRecord::Committee {
        state,
        registration,
    } = get(roster)?
    else {
        return Err("missing roster".into());
    };
    let c = &d.attempt.order;
    if c.chain_id != chain
        || c.version != VERSION
        || c.key_slot != crate::committee::ThresholdKeySlot::VetKd
        || state.epoch != d.attempt.exec_epoch
        || state.key_slot != c.key_slot
        || d.signers.len() != state.threshold
        || d.pair_version_root != crate::threshold::pair_version_root(state)?
    {
        return Err("wrong derivation anchor".into());
    }
    Ok((d, state, registration, *input_digest))
}

fn verify_invalid_derivation(
    chain: &str,
    height: u64,
    history: &History,
    anchor: Id,
    input: &ShareInput,
    c: &Contribution,
) -> Result<Verdict, String> {
    let (d, state, registration, digest) = derivation_anchor(chain, height, history, anchor)?;
    if !d.signers.contains(&c.node) || input.digest()? != digest {
        return Err("unbound derivation evidence".into());
    }
    let member = registration.get(&c.node).ok_or("unknown signer")?;
    let decision = hash("VetKdDecision", d)?;
    verify_threshold_vote(
        c.node,
        "VetKdShare",
        &c.claim()?.message(decision, d.session_id, d.use_index)?,
        &c.signature,
        &member.auth_pk,
    )?;
    if !input.mismatch(d, state, c)? {
        return Err("valid derivation proof".into());
    }
    share_verdict(chain, history, d, c.node, member.account)
}

fn verify_invalid_share(
    chain: &str,
    height: u64,
    history: &History,
    anchor: Id,
    signed: crate::signing_batch::SignedHeader,
    leaves: Vec<crate::signing_batch::SlotLeaf>,
    paths: Vec<Vec<Id>>,
) -> Result<Verdict, String> {
    use crate::ring::{compute_c_tilde, sample_in_ball};
    use qtn_zk::threshold::{batch_slots, SignAndShare};
    let get = |id: &Id| {
        history
            .get(id)
            .filter(|r| height <= r.until)
            .map(|r| &r.body)
            .ok_or("missing signing history")
    };
    let EvidenceRecord::Batch {
        signing: s,
        roster,
        mu,
    } = get(&anchor)?
    else {
        return Err("missing signing allocation".into());
    };
    let EvidenceRecord::Committee {
        state,
        registration,
    } = get(roster)?
    else {
        return Err("missing signer history".into());
    };
    let c = &s.batch.attempt.order;
    let sender = signed.sender;
    let n = state.members.len();
    let slots = batch_slots(c.key_slot.tag_byte(), s.manifest.width, s.batch.batch_idx)?;
    if c.chain_id != chain
        || c.version != VERSION
        || c.key_slot != state.key_slot
        || s.batch.attempt.exec_epoch != state.epoch
        || !s.manifest.holders.contains(&sender)
        || slots != s.batch.slot_indices
        || leaves.len() != slots.len()
        || paths.len() != slots.len()
    {
        return Err("bad allocation or evidence shape".into());
    }
    let member = registration.get(&sender).ok_or("unknown signer")?;
    let claim = HeaderClaim {
        commitments: signed.commitments,
        ciphertext_root: signed.ciphertext_root,
        proof_digest: Id::new(hash("ShareProof", &signed.proof)?),
        signature: signed.signature,
    };
    let (core, digest) = claim.digest(s, sender)?;
    verify_threshold_vote(
        sender,
        "SignAndShareHeader",
        &digest,
        &claim.signature,
        &member.auth_pk,
    )?;
    let expected = state
        .share_commitments
        .get(&sender)
        .ok_or("missing member commitment")?;
    let mut mismatch = claim.commitments.len() != 1 + (n + 2) * slots.len()
        || claim.commitments.first() != Some(expected)
        || claim
            .commitments
            .iter()
            .any(|x| qtn_zk::poseidon::bytes_to_digest(x).is_err());
    let mut challenges = Vec::new();
    for (i, ((&slot, leaf), path)) in slots.iter().zip(&leaves).zip(&paths).enumerate() {
        if slot != leaf.slot || !leaf.nonces.contains_key(&sender) {
            return Err("invalid nonce evidence".into());
        }
        Tree::verify(
            "SigningSlots",
            s.manifest.slots_root,
            slot as usize,
            18,
            &cbor2::to_canonical_vec(leaf).map_err(|e| e.to_string())?,
            path,
        )?;
        mismatch |= leaf.nonces.get(&sender) != claim.commitments.get(1 + i * (n + 2));
        challenges.push(
            sample_in_ball(&compute_c_tilde(mu, &leaf.w1))
                .0
                .map(|x| x as u64),
        );
    }
    let commitments: Vec<_> = claim.commitments.iter().map(|x| **x).collect();
    let stmt = SignAndShare {
        pos: Position {
            slot: c.key_slot.tag_byte(),
            epoch: state.epoch,
            bundle: s.batch.bundle_id,
            sender,
        },
        width: s.manifest.width,
        batch: s.batch.batch_idx,
        context: *core,
        ciphertext_root: *claim.ciphertext_root,
        challenges: &challenges,
        commitments: &commitments,
    };
    if !mismatch && !stmt.proves_mismatch(&signed.proof)? {
        return Err("valid share proof".into());
    }
    // The same unique header position is also used for equivocation evidence.
    let action = hash("HeaderAction", &(&s.batch, sender, 0u32))?;
    let bps = crate::committee::SLASH_BPS_SIGNING_FRAUD;
    let culprit = member.account;
    let id = Id::new(hash(
        "SlashEvent",
        &(
            chain,
            c.key_slot.tag_byte(),
            c.key_id,
            state.epoch,
            bps,
            Bytes::new(&action),
            culprit,
        ),
    )?);
    if history.contains_key(&id) {
        return Err("duplicate threshold fraud proof".into());
    }
    Ok(Verdict { id, culprit, bps })
}
