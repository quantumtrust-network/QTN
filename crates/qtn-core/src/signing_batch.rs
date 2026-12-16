//! Directed, optimistic signing batch with an on-demand proof. The verifier derives c from
//! the pinned TBS, public key and Merkle-authenticated w1. No v_i is published.
use crate::{
    p2p_node::{sign_threshold_vote, verify_threshold_vote},
    ring::{
        compute_c_tilde, compute_mu, compute_tr, os_seeded_rng, sample_in_ball, PK_BYTES, W1_BYTES,
    },
    threshold::{BatchContext, Headers, Id, SigningDecision},
};
use cbor2::Cbor;
use qtn_zk::{
    delivery::{Delivery, Tree},
    field_ext::lagrange_weights_at,
    threshold::{batch_slots, hash, Block, Hash, Opening, Position, SignAndShare, MAX_PROOF},
    MLDSA_COEFFS, Q_MLDSA,
};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SlotLeaf {
    #[cbor(key = 1)]
    pub slot: u8,
    #[cbor(key = 2)]
    pub w1: ByteArray<W1_BYTES>,
    #[cbor(key = 3)]
    pub nonces: Headers,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedHeader {
    #[cbor(key = 1)]
    pub sender: u32,
    #[cbor(key = 2)]
    pub commitments: Vec<Id>,
    #[cbor(key = 3)]
    pub ciphertext_root: Id,
    #[cbor(key = 4)]
    pub proof: ByteBuf,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DirectedCiphertext {
    #[cbor(key = 1)]
    pub receiver: u32,
    #[cbor(key = 2)]
    pub ciphertext: ByteBuf,
    #[cbor(key = 3)]
    pub path: Vec<Id>,
}

/// A defense is a separate signed statement about the original header.
/// Signing a second header with a populated proof would itself be equivocation.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ShareDefense {
    #[cbor(key = 1)]
    pub proof: ByteBuf,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

impl ShareDefense {
    pub fn digest(&self, original: Id) -> Result<Hash, String> {
        hash("SignAndShareDefense", &(original, &self.proof))
    }
}

/// Volatile only. All private openings wipe themselves when this batch
/// completes or aborts. No serialization, clone, or retry of this witness.
pub struct DeferredProof {
    pub header: SignedHeader,
    original: Id,
    pos: Position,
    width: u8,
    batch: u32,
    members: Vec<u32>,
    threshold: usize,
    context: Hash,
    challenges: Vec<[u64; 256]>,
    witness: Vec<Opening>,
}

impl DeferredProof {
    pub fn original(&self) -> Id {
        self.original
    }

    pub fn prove(self, sk: &[u8; 4032]) -> Result<ShareDefense, String> {
        let commitments: Vec<_> = self.header.commitments.iter().map(|c| **c).collect();
        let statement = SignAndShare {
            pos: self.pos,
            width: self.width,
            batch: self.batch,
            members: &self.members,
            threshold: self.threshold,
            context: self.context,
            ciphertext_root: *self.header.ciphertext_root,
            challenges: &self.challenges,
            commitments: &commitments,
        };
        let proof = statement.prove(&self.witness)?;
        statement.verify(&proof)?;
        let mut defense = ShareDefense {
            proof: proof.into(),
            signature: ByteBuf::new(),
        };
        defense.signature = sign_threshold_vote(
            self.pos.sender,
            "SignAndShareDefense",
            &defense.digest(self.original)?,
            sk,
        )?;
        Ok(defense)
    }
}

pub struct Outbox {
    pub header: SignedHeader,
    pub deliveries: Vec<DirectedCiphertext>,
    /// Store in the bounded encrypted dispute partition only.
    pub seeds: Zeroizing<Vec<Hash>>,
}
pub struct SigningBatch<'a> {
    pub context: &'a BatchContext,
    pub width: u8,
    pub threshold: usize,
    pub slots_root: Id,
    pub leaves: &'a [SlotLeaf],
    pub paths: &'a [Vec<Id>],
    pub issuer: &'a [u8; PK_BYTES],
    pub tbs: &'a [u8],
    pub ctx: &'a [u8],
    pub shares: &'a Headers,
    pub transport: &'a BTreeMap<u32, ByteBuf>,
}
impl SlotLeaf {
    pub fn tree(leaves: &[Self]) -> Result<Tree, String> {
        if leaves.len() != qtn_zk::threshold::SLOTS
            || leaves.iter().enumerate().any(|(i, l)| i != l.slot as usize)
        {
            return Err("bad manifest ordering".into());
        }
        let bytes = leaves
            .iter()
            .map(|l| cbor2::to_canonical_vec(l).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Tree::new("SigningSlots", &bytes)
    }
}
impl SigningBatch<'_> {
    fn pos(&self, sender: u32) -> Position {
        Position {
            slot: self.context.attempt.order.key_slot.tag_byte(),
            epoch: self.context.attempt.exec_epoch,
            bundle: self.context.bundle_id,
            sender,
        }
    }
    fn members(&self) -> Vec<u32> {
        self.shares.keys().copied().collect()
    }
    fn challenges(&self, sender: u32) -> Result<Vec<[u64; 256]>, String> {
        let slots = batch_slots(self.pos(sender).slot, self.width, self.context.batch_idx)?;
        let n = self.shares.len();
        if self.context.slot_indices != slots
            || self.leaves.len() != slots.len()
            || self.paths.len() != slots.len()
            || self.tbs.is_empty()
            || !(self.ctx.is_empty() || self.ctx == crate::threshold::SELF_TEST_CTX)
            || *self.context.attempt.order.key_id != hash("IssuerKey", &Bytes::new(self.issuer))?
            || n < 2
            || n > crate::committee::MAX_COMMITTEE_MEMBERS
            || self.threshold < 2
            || self.threshold > n
            || self
                .shares
                .keys()
                .any(|&id| !(1..=qtn_zk::poseidon::MAX_HEADER_NODE_ID).contains(&id))
            || !self.transport.keys().eq(self.shares.keys())
            || !self.shares.contains_key(&sender)
        {
            return Err("invalid signing context".into());
        }
        let mu = compute_mu(&compute_tr(self.issuer), self.tbs, self.ctx);
        let mut challenges = Vec::new();
        for ((slot, l), path) in slots.into_iter().zip(self.leaves).zip(self.paths) {
            if l.slot != slot || !l.nonces.contains_key(&sender) {
                return Err("wrong slot".into());
            }
            Tree::verify(
                "SigningSlots",
                self.slots_root,
                slot as usize,
                qtn_zk::threshold::SLOTS,
                &cbor2::to_canonical_vec(l).map_err(|e| e.to_string())?,
                path,
            )?;
            challenges.push(
                sample_in_ball(&compute_c_tilde(&mu, &l.w1))
                    .0
                    .map(|v| v as u64),
            );
        }
        Ok(challenges)
    }
    /// Validate all public inputs before the vault reserves or consumes any slot.
    pub fn preflight(&self, sender: u32) -> Result<(), String> {
        self.challenges(sender)?;
        self.pos(sender).profile()?;
        for ek in self.transport.values() {
            qtn_zk::validate_ml_kem_768_ek(ek)?;
        }
        Ok(())
    }
    fn core(&self, sender: u32, commitments: &[Id]) -> Result<Hash, String> {
        hash(
            "HeaderCore",
            &(
                self.context,
                sender,
                commitments,
                self.slots_root,
                ByteArray::new(compute_mu(&compute_tr(self.issuer), self.tbs, self.ctx)),
            ),
        )
    }
    pub fn digest(&self, h: &SignedHeader) -> Result<Id, String> {
        let core = self.core(h.sender, &h.commitments)?;
        let proof = hash("ShareProof", &h.proof)?;
        Ok(ByteArray::new(hash(
            "SignAndShareHeader",
            &(Bytes::new(&core), h.ciphertext_root, Bytes::new(&proof)),
        )?))
    }
    fn delivery<'a>(
        &'a self,
        core: Hash,
        sender: u32,
        j: u32,
        commitments: &'a [Hash],
    ) -> Result<Delivery<'a>, String> {
        let ek = self.transport.get(&j).ok_or("unknown receiver")?;
        Ok(Delivery {
            header: core,
            pos: self.pos(sender),
            receiver: j,
            slots: &self.context.slot_indices,
            ek,
            commitments,
        })
    }
    /// Takes ownership of this batch's nonce openings. The caller must journal
    /// the reservation and cumulative slot bitmap before invoking it.
    pub fn send(
        &self,
        sender: u32,
        secret: Opening,
        nonces: Vec<Opening>,
        sk: &[u8; 4032],
    ) -> Result<Outbox, String> {
        self.send_deferred(sender, secret, nonces, sk)
            .map(|(out, _)| out)
    }
    pub fn send_deferred(
        &self,
        sender: u32,
        secret: Opening,
        nonces: Vec<Opening>,
        sk: &[u8; 4032],
    ) -> Result<(Outbox, DeferredProof), String> {
        let challenges = self.challenges(sender)?;
        let pos = self.pos(sender);
        let members = self.members();
        let n = members.len();
        let degree = (self.threshold - 1) / 2;
        let mut rng = os_seeded_rng();
        if nonces.len() != challenges.len()
            || pos.commit(Block::Secret, &secret)? != *self.shares[&sender]
        {
            return Err("invalid private signing material".into());
        }
        let mut witness = vec![secret];
        let mut com = vec![self.shares[&sender]];
        for ((nonce, leaf), challenge) in nonces.into_iter().zip(self.leaves).zip(&challenges) {
            let s = leaf.slot;
            if pos.commit(Block::Nonce(s), &nonce)? != *leaf.nonces[&sender] {
                return Err("wrong nonce".into());
            }
            let mut q = Opening {
                coeffs: vec![0; MLDSA_COEFFS],
                salt: rng.random(),
            };
            let mut shares: Vec<_> = (0..n)
                .map(|_| Opening {
                    coeffs: Vec::with_capacity(MLDSA_COEFFS),
                    salt: rng.random(),
                })
                .collect();
            for l in 0..5 {
                let mut v = Zeroizing::new([0u64; 512]);
                for (i, &ci) in challenge.iter().enumerate() {
                    for j in 0..256 {
                        v[i + j] += ci * witness[0].coeffs[l * 256 + j];
                    }
                }
                for k in 0..256 {
                    let index = 256 * l + k;
                    q.coeffs[index] = v[k + 256] % Q_MLDSA;
                    let constant =
                        (v[k] + nonce.coeffs[index] + Q_MLDSA - q.coeffs[index]) % Q_MLDSA;
                    let higher = Zeroizing::new(
                        (0..degree)
                            .map(|_| rng.random_range(0..Q_MLDSA))
                            .collect::<Vec<_>>(),
                    );
                    for (&member_id, o) in members.iter().zip(shares.iter_mut()) {
                        let x = member_id as u64;
                        let high = higher.iter().fold(0, |a, &y| (a * x + y) % Q_MLDSA);
                        o.coeffs.push((high * x + constant) % Q_MLDSA);
                    }
                }
            }
            com.push(leaf.nonces[&sender]);
            witness.push(nonce);
            com.push(ByteArray::new(pos.commit(Block::Quotient(s), &q)?));
            witness.push(q);
            for (&member_id, o) in members.iter().zip(shares) {
                com.push(ByteArray::new(
                    pos.commit(Block::Delivery(s, member_id), &o)?,
                ));
                witness.push(o);
            }
        }
        let core = self.core(sender, &com)?;
        let mut ciphertexts = Vec::new();
        let mut seeds = Zeroizing::new(Vec::new());
        for (idx, &receiver_id) in members.iter().enumerate() {
            let indices: Vec<_> = (0..challenges.len())
                .map(|i| 3 + i * (n + 2) + idx)
                .collect();
            let values: Vec<_> = indices.iter().map(|&i| &witness[i]).collect();
            let cs: Vec<_> = indices.iter().map(|&i| *com[i]).collect();
            seeds.push(rng.random());
            ciphertexts.push(
                self.delivery(core, sender, receiver_id, &cs)?
                    .encrypt(&seeds[idx], &values)?,
            );
        }
        let tree = Tree::new("SigningCiphertexts", &ciphertexts)?;
        let mut header = SignedHeader {
            sender,
            commitments: com,
            ciphertext_root: tree.root(),
            proof: ByteBuf::new(),
            signature: ByteBuf::new(),
        };
        header.signature =
            sign_threshold_vote(sender, "SignAndShareHeader", &*self.digest(&header)?, sk)?;
        let mut deliveries = Vec::new();
        for (i, ct) in ciphertexts.into_iter().enumerate() {
            deliveries.push(DirectedCiphertext {
                receiver: members[i],
                ciphertext: ByteBuf::from(ct),
                path: tree.path(i)?,
            });
        }
        let pending = DeferredProof {
            original: self.digest(&header)?,
            header: header.clone(),
            pos,
            width: self.width,
            batch: self.context.batch_idx,
            members,
            threshold: self.threshold,
            context: core,
            challenges,
            witness,
        };
        Ok((
            Outbox {
                header,
                deliveries,
                seeds,
            },
            pending,
        ))
    }
    pub fn receive(
        &self,
        h: &SignedHeader,
        delivery: &DirectedCiphertext,
        auth: &[u8; PK_BYTES],
        dk: &[u8],
    ) -> Result<Received, String> {
        self.receive_or_complain(h, delivery, auth, dk)?
            .ok_or_else(|| "delivery does not open".into())
    }

    /// Only a Merkle-authenticated ciphertext from a signed header can
    /// generate a complaint. Local key errors and unsigned input abort.
    pub fn receive_or_complain(
        &self,
        h: &SignedHeader,
        delivery: &DirectedCiphertext,
        auth: &[u8; PK_BYTES],
        dk: &[u8],
    ) -> Result<Option<Received>, String> {
        let challenges = self.challenges(h.sender)?;
        let members = self.members();
        let n = members.len();
        let Ok(idx) = members.binary_search(&delivery.receiver) else {
            return Err("invalid signed header".into());
        };
        if h.proof.len() > MAX_PROOF
            || h.commitments.len() != 1 + challenges.len() * (n + 2)
            || h.commitments[0] != self.shares[&h.sender]
        {
            return Err("invalid signed header".into());
        }
        let digest = self.digest(h)?;
        verify_threshold_vote(h.sender, "SignAndShareHeader", &digest, &h.signature, auth)?;
        let mut cs = Vec::new();
        for (i, leaf) in self.leaves.iter().enumerate() {
            if h.commitments[1 + i * (n + 2)] != leaf.nonces[&h.sender] {
                return Err("manifest nonce mismatch".into());
            }
            cs.push(*h.commitments[3 + idx + i * (n + 2)]);
        }
        Tree::verify(
            "SigningCiphertexts",
            h.ciphertext_root,
            idx,
            n,
            &delivery.ciphertext,
            &delivery.path,
        )?;
        let core = self.core(h.sender, &h.commitments)?;
        for commitment in &h.commitments {
            let _ = qtn_zk::poseidon::bytes_to_digest(commitment)?;
        }
        if !h.proof.is_empty() {
            let raw: Vec<_> = h.commitments.iter().map(|x| **x).collect();
            let stmt = SignAndShare {
                pos: self.pos(h.sender),
                width: self.width,
                batch: self.context.batch_idx,
                members: &members,
                threshold: self.threshold,
                context: core,
                ciphertext_root: *h.ciphertext_root,
                challenges: &challenges,
                commitments: &raw,
            };
            stmt.verify(&h.proof)?;
        }
        if delivery.ciphertext.len() != 1104 + 3712 * challenges.len() {
            return Ok(None);
        }
        let direction = self.delivery(core, h.sender, delivery.receiver, &cs)?;
        let Some(values) = direction.decrypt_authenticated(dk, &delivery.ciphertext)? else {
            return Ok(None);
        };
        Ok(Some(Received {
            sender: h.sender,
            receiver: delivery.receiver,
            digest,
            values,
        }))
    }
}

pub struct Received {
    sender: u32,
    receiver: u32,
    pub digest: Id,
    values: Vec<Opening>,
}
/// Compute only this recipient's degree-f evaluations. No sender's constant is reconstructed.
pub fn combine(
    d: &SigningDecision,
    receiver: u32,
    inputs: Vec<Received>,
) -> Result<Zeroizing<Vec<Vec<u64>>>, String> {
    combine_with_threshold(d, d.senders.len(), receiver, inputs)
}

/// Computes this recipient's degree-`f` evaluations while checking the authoritative `threshold`.
pub fn combine_with_threshold(
    d: &SigningDecision,
    threshold: usize,
    receiver: u32,
    inputs: Vec<Received>,
) -> Result<Zeroizing<Vec<Vec<u64>>>, String> {
    let slots = d.batch.slot_indices.len();
    if slots == 0
        || slots > qtn_zk::threshold::SLOTS
        || threshold < 2
        || d.senders.len() != threshold
        || d.participants.len() < threshold
        || d.senders.windows(2).any(|w| w[0] >= w[1])
        || !d.participants.contains(&receiver)
        || !inputs
            .iter()
            .map(|v| v.sender)
            .eq(d.senders.iter().copied())
    {
        return Err("wrong contribution set".into());
    }
    let weights = lagrange_weights_at(&d.senders, 0, Q_MLDSA)?;
    let mut result = Zeroizing::new(vec![vec![0; MLDSA_COEFFS]; slots]);
    for (r, w) in inputs.into_iter().zip(weights) {
        if r.receiver != receiver
            || r.values.len() != slots
            || d.headers.get(&r.sender) != Some(&r.digest)
        {
            return Err("wrong lock".into());
        }
        for (dst, o) in result.iter_mut().zip(&r.values) {
            for (x, &y) in dst.iter_mut().zip(&o.coeffs) {
                *x = (*x + w * y) % Q_MLDSA;
            }
        }
    }
    Ok(result)
}

#[test]
fn sender_proves_and_recipient_opens_only_its_directed_share() {
    use crate::committee::ThresholdKeySlot;
    use crate::threshold::{AttemptContext, OrderContext};
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use qtn_zk::ml_kem_768_keygen_from_seed;
    let pos = Position {
        slot: 2,
        epoch: 9,
        bundle: 11,
        sender: 1,
    };
    let secret = Opening {
        coeffs: vec![4; 1280],
        salt: [21; 32],
    };
    let nonce = Opening {
        coeffs: vec![11; 1280],
        salt: [39; 32],
    };
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[22; 32]);
    let issuer = pk.into_bytes();
    let key_id = Id::new(hash("IssuerKey", &Bytes::new(&issuer)).unwrap());
    let order = OrderContext {
        version: 21,
        chain_id: "test".into(),
        key_slot: ThresholdKeySlot::Ica,
        key_id,
        call_id: 4,
        enqueued_height: 100,
        expires_at_height: 250,
        request_digest: Id::new([5; 32]),
    };
    let context = BatchContext {
        attempt: AttemptContext {
            order,
            exec_epoch: 9,
            roster_root: Id::new([2; 32]),
            attempt: 0,
            authorization_id: Id::new([3; 32]),
            policy_version: 21,
        },
        bundle_id: 11,
        manifest_root: Id::new([4; 32]),
        batch_idx: 0,
        slot_indices: vec![0],
        mpc_material_root: Id::new([5; 32]),
    };
    let mut transport = BTreeMap::new();
    let mut shares = Headers::new();
    let dynamic_ids = [3u32, 9, 17, 25, 42];
    let pos = Position {
        slot: pos.slot,
        epoch: pos.epoch,
        bundle: pos.bundle,
        sender: dynamic_ids[0],
    };
    for (idx, &id) in dynamic_ids.iter().enumerate() {
        let (ek, _) = ml_kem_768_keygen_from_seed([(idx + 1) as u8; 32], [4; 32]);
        transport.insert(id, ByteBuf::from(ek.to_vec()));
        shares.insert(id, Id::new([id as u8; 32]));
    }
    shares.insert(
        dynamic_ids[0],
        Id::new(pos.commit(Block::Secret, &secret).unwrap()),
    );
    let mut leaves: Vec<_> = (0..16)
        .map(|slot| SlotLeaf {
            slot,
            w1: ByteArray::new([1; 768]),
            nonces: shares.clone(),
        })
        .collect();
    leaves[0].nonces.insert(
        dynamic_ids[0],
        Id::new(pos.commit(Block::Nonce(0), &nonce).unwrap()),
    );
    let t = SlotLeaf::tree(&leaves).unwrap();
    let mut b = SigningBatch {
        context: &context,
        width: 1,
        threshold: 3,
        slots_root: t.root(),
        leaves: &leaves[..1],
        paths: &[t.path(0).unwrap()],
        issuer: &issuer,
        tbs: b"authorized tbs",
        ctx: b"",
        shares: &shares,
        transport: &transport,
    };
    b.preflight(dynamic_ids[0]).unwrap();
    b.ctx = crate::threshold::SELF_TEST_CTX;
    b.preflight(dynamic_ids[0]).unwrap();
    b.ctx = crate::committee::RESHARE_SELFTEST_SIG_CTX;
    assert!(b.preflight(dynamic_ids[0]).is_err());
    b.ctx = crate::threshold::SELF_TEST_CTX;
    let key = Zeroizing::new(sk.into_bytes());
    let (out, deferred) = b
        .send_deferred(dynamic_ids[0], secret, vec![nonce], &key)
        .unwrap();
    let (_, dk) = ml_kem_768_keygen_from_seed([3; 32], [4; 32]);
    assert!(out.header.proof.is_empty());
    let defense = deferred.prove(&key).unwrap();
    let digest = defense.digest(b.digest(&out.header).unwrap()).unwrap();
    verify_threshold_vote(
        dynamic_ids[0],
        "SignAndShareDefense",
        &digest,
        &defense.signature,
        &issuer,
    )
    .unwrap();
    let msg = &out.deliveries[2];
    assert_eq!(msg.receiver, dynamic_ids[2]);
    let got = b.receive(&out.header, msg, &issuer, &dk).unwrap();
    assert_eq!(got.values.len(), 1);
    assert!(b
        .receive(&out.header, &out.deliveries[1], &issuer, &dk)
        .is_err());
    // An unsigned change to a ciphertext cannot trigger a complaint. A
    // sender-authenticated bad opening for the exact same recipient can.
    let mut altered = msg.clone();
    altered.ciphertext[1104] ^= 1;
    assert!(b
        .receive_or_complain(&out.header, &altered, &issuer, &dk)
        .is_err());
    let mut ciphertexts: Vec<_> = out
        .deliveries
        .iter()
        .map(|r| r.ciphertext.to_vec())
        .collect();
    ciphertexts[2] = altered.ciphertext.to_vec();
    let tree = Tree::new("SigningCiphertexts", &ciphertexts).unwrap();
    altered.path = tree.path(2).unwrap();
    let mut signed = out.header.clone();
    signed.ciphertext_root = tree.root();
    signed.signature = sign_threshold_vote(
        signed.sender,
        "SignAndShareHeader",
        &b.digest(&signed).unwrap(),
        &key,
    )
    .unwrap();
    assert!(b
        .receive_or_complain(&signed, &altered, &issuer, &dk)
        .unwrap()
        .is_none());
    b.tbs = b"substituted";
    assert!(b.receive(&out.header, msg, &issuer, &dk).is_err());
}

#[test]
fn both_issuer_tests_preflight_before_nonce_consumption() {
    use crate::{
        committee::ThresholdKeySlot as Slot,
        threshold::{AttemptContext, OrderContext, SELF_TEST_CTX},
    };
    for (slot, threshold, ids) in [
        (Slot::Root, 11usize, (1..=16u32).collect::<Vec<_>>()),
        (Slot::Ica, 9usize, (1..=13u32).collect::<Vec<_>>()),
        (Slot::Ica, 3usize, vec![4u32, 11, 23, 37, 51]),
    ] {
        let issuer = [5; PK_BYTES];
        let z = Id::new([0; 32]);
        let order = OrderContext {
            version: 21,
            chain_id: "self-test".into(),
            key_slot: slot,
            key_id: Id::new(hash("IssuerKey", &Bytes::new(&issuer)).unwrap()),
            call_id: 9,
            enqueued_height: 1,
            expires_at_height: 151,
            request_digest: z,
        };
        let attempt = AttemptContext {
            order,
            exec_epoch: 1,
            roster_root: z,
            attempt: 0,
            authorization_id: z,
            policy_version: 21,
        };
        let context = BatchContext {
            attempt,
            bundle_id: 42,
            manifest_root: z,
            batch_idx: 0,
            slot_indices: vec![0],
            mpc_material_root: z,
        };
        let shares: Headers = ids.iter().map(|&i| (i, z)).collect();
        let ek = qtn_zk::ml_kem_768_keygen_from_seed([1; 32], [2; 32]).0;
        let transport = ids
            .iter()
            .map(|&i| (i, ByteBuf::from(ek.to_vec())))
            .collect();
        let leaves: Vec<_> = (0..16)
            .map(|slot| SlotLeaf {
                slot,
                w1: ByteArray::new([0; W1_BYTES]),
                nonces: shares.clone(),
            })
            .collect();
        let tree = SlotLeaf::tree(&leaves).unwrap();
        let paths = [tree.path(0).unwrap()];
        let mut batch = SigningBatch {
            context: &context,
            width: 1,
            threshold,
            slots_root: tree.root(),
            leaves: &leaves[..1],
            paths: &paths,
            issuer: &issuer,
            tbs: &[1; 32],
            ctx: SELF_TEST_CTX,
            shares: &shares,
            transport: &transport,
        };
        let last_id = *ids.last().unwrap();
        batch.preflight(last_id).unwrap();
        batch.ctx = b"";
        batch.preflight(last_id).unwrap();
        batch.ctx = crate::committee::RESHARE_SELFTEST_SIG_CTX;
        assert!(batch.preflight(last_id).is_err());
        batch.ctx = SELF_TEST_CTX;
        let wrong = [tree.path(1).unwrap()];
        batch.paths = &wrong;
        assert!(batch.preflight(last_id).is_err());
    }
}
