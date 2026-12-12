//! Bounded evidence anchors. The committee and delivery positions come from
//! the ledger, never from the reporter. Roots and signed bytes are public.
use crate::{
    account_id::AccountId,
    chain_kernel::L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
    committee::{CommitteeEpochState as State, L2SignerRegistration as Reg},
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

pub type History = BTreeMap<Id, Record>;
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
    pub fn committee(
        height: u64,
        state: &State,
        regs: &BTreeMap<AccountId, Reg>,
    ) -> Result<Self, String> {
        let mut public = state.clone();
        public.pending_reshare = None;
        public.active_signing_disputes.clear();
        let mut registration = BTreeMap::new();
        for (&id, a) in &state.members {
            let mut reg = regs.get(a).ok_or("missing historical signer")?.clone();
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
        let report: Self = decode(bytes, crate::committee::MAX_RESHARE_PAYLOAD_BYTES)?;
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

use crate::pq_vetkd::protocol::{MaskClaim, Pair};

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
        let evidence: Self = decode(bytes, crate::committee::MAX_RESHARE_PAYLOAD_BYTES)?;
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
            Self::VetKdPairwiseMaskForgery {
                anchor,
                left,
                right,
                session_seed,
                proof,
                subject,
            } => (anchor, left, right, session_seed, proof, subject),
        };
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
        let ab = (left.node, right.node);
        if c.chain_id != chain
            || c.version != VERSION
            || c.key_slot != crate::committee::ThresholdKeySlot::VetKd
            || state.epoch != d.attempt.exec_epoch
            || state.key_slot != c.key_slot
            || d.signers.len() != 9
            || ab.0 >= ab.1
            || ![ab.0, ab.1].contains(&subject)
            || !d.signers.contains(&ab.0)
            || !d.signers.contains(&ab.1)
            || *d.pair_version_root
                != hash(
                    "PairVersions",
                    &(state.epoch, &state.pairwise_seed_commitments),
                )?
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
            if a.commitments.len() != 12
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
        let expected = Pair::at(d, ab)?.resolve(**root, *session_seed, &proof)?;
        if expected == *(if subject == ab.0 { x } else { y }) {
            return Err("claim matches proven mask".into());
        }
        let culprit = registration[&subject].account;
        let action = Id::new(hash(
            "PairAction",
            &(Id::new(decision), d.session_id, ab, state.epoch),
        )?);
        let id = Id::new(hash(
            "SlashEvent",
            &(
                chain,
                c.key_slot.tag_byte(),
                c.key_id,
                state.epoch,
                "VetKdPairwiseMaskForgery",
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
        || signed.commitments.len() != 1 + (n + 2) * slots.len()
        || signed.commitments.first() != state.share_commitments.get(&sender)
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
    let mut challenges = Vec::new();
    for (i, ((&slot, leaf), path)) in slots.iter().zip(&leaves).zip(&paths).enumerate() {
        if slot != leaf.slot || leaf.nonces.get(&sender) != claim.commitments.get(1 + i * (n + 2)) {
            return Err("wrong nonce commitment".into());
        }
        Tree::verify(
            "SigningSlots",
            s.manifest.slots_root,
            slot as usize,
            18,
            &cbor2::to_canonical_vec(leaf).map_err(|e| e.to_string())?,
            path,
        )?;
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
    if !stmt.proves_mismatch(&signed.proof)? {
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
