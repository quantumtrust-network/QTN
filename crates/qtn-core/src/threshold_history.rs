//! Bounded evidence anchors. The committee and delivery positions come from
//! the ledger, never from the reporter. Roots and signed bytes are public.
use crate::{
    account_id::AccountId,
    chain_kernel::L2_SIGNER_UNBOND_COOLDOWN_BLOCKS,
    committee::{CommitteeEpochState as State, L2SignerRegistration as Reg},
    mtc_plants::MapRead,
    p2p_node::verify_threshold_vote,
    signing_batch::{DirectedCiphertext, ShareDefense, SignedHeader, SlotLeaf},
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
    pub(crate) fn remove(&mut self, id: &Id) {
        if let Some(old) = self.records.get(id) {
            let until = old.until;
            self.expiry.remove_mut(&(until, *id));
            self.records.remove_mut(id);
        }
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

/// Challenge window after optimistic `DeliverVetKdReceipt` during which the original requester may
/// open a post-delivery dispute without exposing private `tsk` (`V05`: `1,800` blocks = ~1 h).
pub const VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS: u64 = 1_800;
/// Bounded response window during which every selected signer must answer an open post-delivery
/// challenge with its deterministic `VetKdExtractShareAir` STARK proof (`V05`: `300` blocks = ~10 m).
pub const VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS: u64 = 300;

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
    /// Post-delivery optimistic `PQ-vetKD` receipt evidence & challenge state (`V05`).
    /// Keyed immutably by `vetkd_delivery_anchor_id(derivation_anchor, contributions_root)`.
    VetKdDelivery {
        #[cbor(key = 9)]
        derivation_anchor: Id,
        #[cbor(key = 10)]
        call_id: u64,
        #[cbor(key = 11)]
        contributions_root: Id,
        #[cbor(key = 12)]
        requester: AccountId,
        #[cbor(key = 13)]
        paid_gas: u64,
        #[cbor(key = 14)]
        delivered_height: u64,
        #[cbor(key = 15)]
        challenge_until_height: u64,
        #[cbor(key = 16)]
        #[serde(default)]
        response_deadline_height: u64,
        #[cbor(key = 17)]
        #[serde(default)]
        proven_signers: Vec<u32>,
        #[cbor(key = 18)]
        #[serde(default)]
        resolved: bool,
        #[cbor(key = 19)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        debited_account: Option<AccountId>,
        #[cbor(key = 20)]
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        output_digests: BTreeMap<u32, Id>,
        #[cbor(key = 21)]
        #[serde(default)]
        aggregate_digest: Id,
        #[cbor(key = 22)]
        #[serde(default)]
        public_tpk_verified: bool,
        #[cbor(key = 23)]
        #[serde(default)]
        enqueued_height: u64,
    },
}

/// Deterministic anchor ID for a delivered optimistic `PQ-vetKD` receipt (`V05`).
pub fn vetkd_delivery_anchor_id(
    derivation_anchor: Id,
    contributions_root: Id,
) -> Result<Id, String> {
    Ok(Id::new(hash(
        "VetKdDeliveryAnchor",
        &(derivation_anchor, contributions_root),
    )?))
}

impl Record {
    pub fn new(height: u64, body: EvidenceRecord) -> Result<Self, String> {
        let id = match &body {
            EvidenceRecord::Slash { event } => *event,
            EvidenceRecord::VetKdDelivery {
                derivation_anchor,
                contributions_root,
                ..
            } => vetkd_delivery_anchor_id(*derivation_anchor, *contributions_root)?,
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
            EvidenceRecord::VetKdDelivery {
                derivation_anchor,
                contributions_root,
                ..
            } => vetkd_delivery_anchor_id(*derivation_anchor, *contributions_root)?,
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
    pub(crate) fn digest(
        &self,
        s: &SigningAttempt,
        id: u32,
        mu: &ByteArray<64>,
    ) -> Result<(Id, Id), String> {
        header_digest(
            s,
            id,
            mu,
            &self.commitments,
            self.ciphertext_root,
            self.proof_digest,
        )
    }
}

fn header_digest(
    s: &SigningAttempt,
    id: u32,
    mu: &ByteArray<64>,
    commitments: &[Id],
    ciphertext_root: Id,
    proof_digest: Id,
) -> Result<(Id, Id), String> {
    let core = Id::new(hash(
        "HeaderCore",
        &(&s.batch, id, commitments, s.manifest.slots_root, mu),
    )?);
    Ok((
        core,
        Id::new(hash(
            "SignAndShareHeader",
            &(core, ciphertext_root, proof_digest),
        )?),
    ))
}

/// The evidence decoder allows room for the signed proof and authenticated
/// inputs. Admission also enforces the enclosing transaction size limit.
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
            signing: s,
            roster,
            mu,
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
            let (core, d) = h.digest(s, sender, mu)?;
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
                let idx = state
                    .members
                    .keys()
                    .position(|i| *i == j)
                    .ok_or("unknown complaint recipient")?;
                if sender == j || j == 0 {
                    return Err("invalid complaint position".into());
                }
                Tree::verify(
                    "SigningCiphertexts",
                    report.first.ciphertext_root,
                    idx,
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
                    .map(|i| *report.first.commitments[3 + idx + (n + 2) * i])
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

use crate::pq_vetkd::protocol::{Contribution, MaskClaim, ShareInput};

/// Public, receiver-independent commitment to an actual online broadcast.
/// Directed packets are never eligible and no MPC payload is disclosed.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BroadcastFrame {
    #[cbor(key = 1)]
    pub decision: Id,
    #[cbor(key = 2)]
    pub round: u64,
    #[cbor(key = 3)]
    pub sender: u32,
    #[cbor(key = 4)]
    pub payload_digest: Id,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
}
impl BroadcastFrame {
    pub fn digest(&self) -> Result<[u8; 32], String> {
        hash(
            "SigningBroadcast",
            &(self.decision, self.round, self.sender, self.payload_digest),
        )
    }
    pub fn verify(&self, pk: &[u8; crate::ring::PK_BYTES]) -> Result<(), String> {
        if self.round == 0 {
            return Err("empty broadcast round".into());
        }
        verify_threshold_vote(
            self.sender,
            "SigningBroadcast",
            &self.digest()?,
            &self.signature,
            pk,
        )
    }
}

fn verify_broadcast_pair(
    chain: &str,
    height: u64,
    history: &History,
    anchor: Id,
    a: &BroadcastFrame,
    b: &BroadcastFrame,
) -> Result<Verdict, String> {
    let get = |id: &Id| {
        history
            .get(id)
            .filter(|r| height <= r.until)
            .map(|r| &r.body)
            .ok_or("expired broadcast history")
    };
    let EvidenceRecord::Batch {
        signing, roster, ..
    } = get(&anchor)?
    else {
        return Err("missing locked batch".into());
    };
    let EvidenceRecord::Committee {
        state,
        registration,
    } = get(roster)?
    else {
        return Err("missing signing roster".into());
    };
    let lock = signing.lock.as_ref().ok_or("broadcast before lock")?;
    let attempt = &signing.batch.attempt;
    if attempt.order.chain_id != chain
        || attempt.order.version != VERSION
        || attempt.order.key_slot != state.key_slot
        || attempt.exec_epoch != state.epoch
        || lock.batch != signing.batch
        || !lock.participants.contains(&a.sender)
        || *a.decision != hash("SigningDecision", lock)?
        || a.decision != b.decision
        || a.round != b.round
        || a.sender != b.sender
        || a.payload_digest == b.payload_digest
    {
        return Err("not an equivocation at the locked position".into());
    }
    let signer = registration.get(&a.sender).ok_or("missing participant")?;
    a.verify(&signer.auth_pk)?;
    b.verify(&signer.auth_pk)?;
    let culprit = signer.account;
    let bps = crate::committee::SLASH_BPS_SIGNING_FRAUD;
    // One event per participant per decision, independent of evidence order.
    let id = Id::new(hash(
        "SigningBroadcastSlash",
        &(chain, a.decision, a.sender, culprit),
    )?);
    if history.contains_key(&id) {
        return Err("duplicate threshold fraud proof".into());
    }
    Ok(Verdict { id, culprit, bps })
}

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
    MpcEquivocation {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 13)]
        first_frame: BroadcastFrame,
        #[cbor(key = 14)]
        second_frame: BroadcastFrame,
    },
    InvalidSigningDefense {
        #[cbor(key = 2)]
        anchor: Id,
        #[cbor(key = 8)]
        signed: crate::signing_batch::SignedHeader,
        #[cbor(key = 9)]
        leaves: Vec<crate::signing_batch::SlotLeaf>,
        #[cbor(key = 10)]
        paths: Vec<Vec<Id>>,
        #[cbor(key = 15)]
        defense: ShareDefense,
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
        match evidence {
            Self::Signing { header } => header.evaluate(chain, height, history),
            Self::InvalidShareProof {
                anchor,
                signed,
                leaves,
                paths,
            } => verify_invalid_share(chain, height, history, anchor, signed, leaves, paths, None),
            Self::MpcEquivocation {
                anchor,
                first_frame,
                second_frame,
            } => verify_broadcast_pair(chain, height, history, anchor, &first_frame, &second_frame),
            Self::InvalidSigningDefense {
                anchor,
                signed,
                leaves,
                paths,
                defense,
            } => verify_invalid_share(
                chain,
                height,
                history,
                anchor,
                signed,
                leaves,
                paths,
                Some(defense),
            ),
            Self::InvalidVetKdShareProof {
                anchor,
                input,
                contribution,
            } => verify_invalid_derivation(chain, height, history, anchor, &input, &contribution),
            Self::VetKdShareEquivocation {
                anchor,
                left,
                right,
            } => {
                let (d, state, regs, _) = derivation_anchor(chain, height, history, anchor)?;
                if left.node != right.node || !d.signers.contains(&left.node) {
                    return Err("wrong share position".into());
                }
                let member = regs.get(&left.node).ok_or("unknown issuer")?;
                let decision = hash("VetKdDecision", d)?;
                let verify = |claim: &MaskClaim| -> Result<_, String> {
                    if claim.commitments.len() != 3
                        || claim.commitments.first() != state.share_commitments.get(&claim.node)
                    {
                        return Err("incorrect commitment layout".into());
                    }
                    let message = claim.message(decision, d.session_id, d.use_index)?;
                    verify_threshold_vote(
                        claim.node,
                        claim.vote_tag(),
                        &message,
                        &claim.signature,
                        &member.auth_pk,
                    )?;
                    Ok(message)
                };
                let left_msg = verify(&left)?;
                let right_msg = verify(&right)?;
                if left.is_dispute_proof == right.is_dispute_proof {
                    if left_msg == right_msg {
                        return Err("identical share statement".into());
                    }
                    // `V01`: Honest dispute STARK retries produce the exact same semantic output
                    // `(output_digest, delta_z_digest, anchor_root)` even if a proof retry occurs;
                    // only divergent semantic share outputs constitute slashable equivocation!
                    if left.is_dispute_proof
                        && left.output_digest == right.output_digest
                        && left.delta_z_digest == right.delta_z_digest
                        && left.commitments[0] == right.commitments[0]
                    {
                        return Err("consistent dispute share".into());
                    }
                } else if left.output_digest == right.output_digest
                    && left.delta_z_digest == right.delta_z_digest
                    && left.commitments[0] == right.commitments[0]
                {
                    return Err("consistent optimistic and dispute share".into());
                }
                share_verdict(chain, history, d, left.node, member.account)
            }
        }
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
    let claim = c.claim()?;
    if !claim.is_dispute_proof {
        return Err("optimistic share cannot be submitted as invalid STARK proof".into());
    }
    verify_threshold_vote(
        c.node,
        "VetKdShare",
        &claim.message(decision, d.session_id, d.use_index)?,
        &c.signature,
        &member.auth_pk,
    )?;
    if !input.mismatch(d, state, c)? {
        return Err("valid derivation proof".into());
    }
    share_verdict(chain, history, d, c.node, member.account)
}

/// Evaluates a signer's post-delivery dispute STARK submission (`V05`):
/// returns `Ok(None)` if the STARK proof is valid AND matches the witness-certified
/// `expected_output_digest` (exonerating `c.node`), or `Ok(Some(Verdict))` if the signed proof
/// equivocates against `expected_output_digest` or fails `VetKdExtractShareAir` verification.
pub fn evaluate_vetkd_challenge_proof(
    chain: &str,
    height: u64,
    history: &History,
    derivation_anchor_id: Id,
    expected_output_digest: Option<&Id>,
    input: &ShareInput,
    c: &Contribution,
) -> Result<Option<Verdict>, String> {
    let (d, state, registration, digest) =
        derivation_anchor(chain, height, history, derivation_anchor_id)?;
    if !d.signers.contains(&c.node) || input.digest()? != digest {
        return Err("unbound derivation evidence".into());
    }
    let member = registration.get(&c.node).ok_or("unknown signer")?;
    let decision = hash("VetKdDecision", d)?;
    let claim = c.claim()?;
    if !claim.is_dispute_proof {
        return Err("post-delivery challenge requires full dispute STARK proof".into());
    }
    verify_threshold_vote(
        c.node,
        "VetKdShare",
        &claim.message(decision, d.session_id, d.use_index)?,
        &c.signature,
        &member.auth_pk,
    )?;
    let output_mismatch = expected_output_digest.is_some_and(|exp| *claim.output_digest != **exp);
    if output_mismatch || input.mismatch(d, state, c)? {
        Ok(Some(share_verdict(
            chain,
            history,
            d,
            c.node,
            member.account,
        )?))
    } else {
        Ok(None)
    }
}

/// Validates an optional post-delivery invalid-aggregate refund proof (`V05`): verifies that
/// `input` matches `derivation_anchor_id`, `delivered_aggregate` hashes to `expected_aggregate_digest`,
/// `tsk_cbor` is the unique valid ternary Ring-LWE secret key for `input.tpk`, and key recovery
/// under `(master, tsk)` genuinely fails (`is_err()`), preventing false refund claims on valid deliveries.
pub fn verify_vetkd_invalid_delivery_refund_proof(
    chain: &str,
    height: u64,
    history: &History,
    derivation_anchor_id: Id,
    expected_aggregate_digest: Id,
    base_mpk: &crate::pq_vetkd::VetKdIbeMasterPublicKeyV3,
    input: &ShareInput,
    delivered_aggregate: &crate::pq_vetkd::AggregatedEncryptedVetKdShare,
    tsk_cbor: &[u8],
) -> Result<(), String> {
    let (_d, state, _registration, digest) =
        derivation_anchor(chain, height, history, derivation_anchor_id)?;
    if input.digest()? != digest {
        return Err("VETKD_REFUND_PROOF_INPUT_MISMATCH".into());
    }
    let agg_digest = Id::new(hash("VetKdAggregate", delivered_aggregate)?);
    if agg_digest != expected_aggregate_digest {
        return Err("VETKD_REFUND_PROOF_AGGREGATE_MISMATCH".into());
    }
    let tsk = crate::pq_vetkd::PqTransportSecretKey::from_cbor_bytes(tsk_cbor)?;
    crate::pq_vetkd::verify_transport_keypair(&input.tpk, &tsk)?;
    let master = base_mpk.for_epoch(state)?;
    if crate::pq_vetkd::client_recover_and_verify_identity_key(
        &master,
        &tsk,
        &input.scope,
        &input.identity,
        delivered_aggregate,
    )
    .is_ok()
    {
        return Err("VETKD_DELIVERED_AGGREGATE_IS_VALID".into());
    }
    Ok(())
}

/// Public inputs for the same signed share check on the issuer and on L1.
/// The caller supplies the pinned signer key and the authoritative committee
/// commitments separately from the signed response.
pub struct ShareCheck<'a> {
    pub signing: &'a SigningAttempt,
    pub mu: &'a ByteArray<64>,
    pub members: &'a [u32],
    pub threshold: usize,
    pub commitment: &'a Id,
    pub auth_pk: &'a [u8; crate::ring::PK_BYTES],
}

impl ShareCheck<'_> {
    /// Only a signed contradiction is `Ok(true)`. A valid proof is
    /// `Ok(false)`. An unauthenticated or inconclusive response is an error.
    pub fn mismatch(
        &self,
        signed: &SignedHeader,
        leaves: &[SlotLeaf],
        paths: &[Vec<Id>],
        defense: Option<&ShareDefense>,
        expected_header: Option<Id>,
    ) -> Result<bool, String> {
        use crate::ring::{compute_c_tilde, sample_in_ball};
        use qtn_zk::threshold::{batch_slots, SignAndShare};
        let s = self.signing;
        let c = &s.batch.attempt.order;
        let sender = signed.sender;
        let n = self.members.len();
        let slots = batch_slots(c.key_slot.tag_byte(), s.manifest.width, s.batch.batch_idx)?;
        if c.version != VERSION
            || !s.manifest.holders.contains(&sender)
            || slots != s.batch.slot_indices
            || leaves.len() != slots.len()
            || paths.len() != slots.len()
        {
            return Err("bad allocation or evidence shape".into());
        }
        let (core, digest) = header_digest(
            s,
            sender,
            self.mu,
            &signed.commitments,
            signed.ciphertext_root,
            Id::new(hash("ShareProof", &signed.proof)?),
        )?;
        verify_threshold_vote(
            sender,
            "SignAndShareHeader",
            &digest,
            &signed.signature,
            self.auth_pk,
        )?;
        if expected_header.is_some_and(|id| id != digest) {
            return Err("wrong signed header for this dispute".into());
        }
        let mut mismatch = signed.commitments.len() != 1 + (n + 2) * slots.len()
            || signed.commitments.first() != Some(self.commitment)
            || signed
                .commitments
                .iter()
                .any(|x| qtn_zk::poseidon::bytes_to_digest(x).is_err());
        let mut challenges = Vec::new();
        for (i, ((&slot, leaf), path)) in slots.iter().zip(leaves).zip(paths).enumerate() {
            if slot != leaf.slot || !leaf.nonces.contains_key(&sender) {
                return Err("invalid nonce evidence".into());
            }
            Tree::verify(
                "SigningSlots",
                s.manifest.slots_root,
                slot as usize,
                qtn_zk::threshold::SLOTS,
                &cbor2::to_canonical_vec(leaf).map_err(|e| e.to_string())?,
                path,
            )?;
            mismatch |= leaf.nonces.get(&sender) != signed.commitments.get(1 + i * (n + 2));
            challenges.push(
                sample_in_ball(&compute_c_tilde(self.mu, &leaf.w1))
                    .0
                    .map(|x| x as u64),
            );
        }
        let commitments: Vec<_> = signed.commitments.iter().map(|x| **x).collect();
        let stmt = SignAndShare {
            pos: Position {
                slot: c.key_slot.tag_byte(),
                epoch: s.batch.attempt.exec_epoch,
                bundle: s.batch.bundle_id,
                sender,
            },
            width: s.manifest.width,
            batch: s.batch.batch_idx,
            members: self.members,
            threshold: self.threshold,
            context: *core,
            ciphertext_root: *signed.ciphertext_root,
            challenges: &challenges,
            commitments: &commitments,
        };
        let proof = if let Some(response) = defense {
            if !signed.proof.is_empty() {
                return Err("defense requires optimistic header".into());
            }
            verify_threshold_vote(
                sender,
                "SignAndShareDefense",
                &response.digest(digest)?,
                &response.signature,
                self.auth_pk,
            )?;
            &response.proof
        } else {
            // Silence is not a cryptographic contradiction. A signed malformed
            // commitment remains independently attributable.
            if signed.proof.is_empty() && !mismatch {
                return Err("optimistic header alone is not fraud".into());
            }
            &signed.proof
        };
        Ok(mismatch || stmt.proves_mismatch(proof)?)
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
    defense: Option<ShareDefense>,
) -> Result<Verdict, String> {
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
    if c.chain_id != chain
        || c.key_slot != state.key_slot
        || s.batch.attempt.exec_epoch != state.epoch
    {
        return Err("bad allocation or evidence shape".into());
    }
    let member = registration.get(&sender).ok_or("unknown signer")?;
    let members: Vec<_> = state.members.keys().copied().collect();
    let check = ShareCheck {
        signing: s,
        mu,
        members: &members,
        threshold: state.threshold,
        commitment: state
            .share_commitments
            .get(&sender)
            .ok_or("missing member commitment")?,
        auth_pk: &member.auth_pk,
    };
    if !check.mismatch(&signed, &leaves, &paths, defense.as_ref(), None)? {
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
