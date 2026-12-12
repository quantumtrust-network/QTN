//! Directed, proof-carrying online signing batch. The verifier derives c from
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

pub struct Outbox {
    pub header: SignedHeader,
    pub deliveries: Vec<DirectedCiphertext>,
    /// Store in the bounded encrypted dispute partition only.
    pub seeds: Zeroizing<Vec<Hash>>,
}
pub struct SigningBatch<'a> {
    pub context: &'a BatchContext,
    pub width: u8,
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
        if leaves.len() != 18 || leaves.iter().enumerate().any(|(i, l)| i != l.slot as usize) {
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
    fn n(&self) -> usize {
        if self.context.attempt.order.key_slot.tag_byte() == 1 {
            16
        } else {
            13
        }
    }
    fn challenges(&self, sender: u32) -> Result<Vec<[u64; 256]>, String> {
        let slots = batch_slots(self.pos(sender).slot, self.width, self.context.batch_idx)?;
        if self.context.slot_indices != slots
            || self.leaves.len() != slots.len()
            || self.paths.len() != slots.len()
            || self.tbs.is_empty()
            || !(self.ctx.is_empty() || self.ctx == crate::committee::RESHARE_SELFTEST_SIG_CTX)
            || *self.context.attempt.order.key_id != hash("IssuerKey", &Bytes::new(self.issuer))?
            || !self.shares.keys().copied().eq(1..=self.n() as u32)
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
                18,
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
    fn core(&self, sender: u32, commitments: &[Id]) -> Result<Hash, String> {
        hash(
            "HeaderCore",
            &(self.context, sender, commitments, self.slots_root),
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
        let challenges = self.challenges(sender)?;
        let pos = self.pos(sender);
        let n = self.n();
        let degree = (n - 1) / 3;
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
                    for (idx, o) in shares.iter_mut().enumerate() {
                        let x = idx as u64 + 1;
                        let high = higher.iter().fold(0, |a, &y| (a * x + y) % Q_MLDSA);
                        o.coeffs.push((high * x + constant) % Q_MLDSA);
                    }
                }
            }
            com.push(leaf.nonces[&sender]);
            witness.push(nonce);
            com.push(ByteArray::new(pos.commit(Block::Quotient(s), &q)?));
            witness.push(q);
            for (i, o) in shares.into_iter().enumerate() {
                com.push(ByteArray::new(
                    pos.commit(Block::Delivery(s, i as u32 + 1), &o)?,
                ));
                witness.push(o);
            }
        }
        let core = self.core(sender, &com)?;
        let mut ciphertexts = Vec::new();
        let mut seeds = Zeroizing::new(Vec::new());
        for j in 1..=n {
            let indices: Vec<_> = (0..challenges.len())
                .map(|i| 3 + i * (n + 2) + j - 1)
                .collect();
            let values: Vec<_> = indices.iter().map(|&i| &witness[i]).collect();
            let cs: Vec<_> = indices.iter().map(|&i| *com[i]).collect();
            seeds.push(rng.random());
            ciphertexts.push(
                self.delivery(core, sender, j as u32, &cs)?
                    .encrypt(&seeds[j - 1], &values)?,
            );
        }
        let tree = Tree::new("SigningCiphertexts", &ciphertexts)?;
        let raw: Vec<_> = com.iter().map(|x| **x).collect();
        let stmt = SignAndShare {
            pos,
            width: self.width,
            batch: self.context.batch_idx,
            context: core,
            ciphertext_root: *tree.root(),
            challenges: &challenges,
            commitments: &raw,
        };
        let proof = stmt.prove(&witness)?;
        drop(witness);
        let mut header = SignedHeader {
            sender,
            commitments: com,
            ciphertext_root: tree.root(),
            proof: ByteBuf::from(proof),
            signature: ByteBuf::new(),
        };
        header.signature =
            sign_threshold_vote(sender, "SignAndShareHeader", &*self.digest(&header)?, sk)?;
        let mut deliveries = Vec::new();
        for (i, ct) in ciphertexts.into_iter().enumerate() {
            deliveries.push(DirectedCiphertext {
                receiver: i as u32 + 1,
                ciphertext: ByteBuf::from(ct),
                path: tree.path(i)?,
            });
        }
        Ok(Outbox {
            header,
            deliveries,
            seeds,
        })
    }
    pub fn receive(
        &self,
        h: &SignedHeader,
        delivery: &DirectedCiphertext,
        auth: &[u8; PK_BYTES],
        dk: &[u8],
    ) -> Result<Received, String> {
        let challenges = self.challenges(h.sender)?;
        let n = self.n();
        let j = delivery.receiver as usize;
        if j == 0
            || j > n
            || h.proof.len() > MAX_PROOF
            || h.commitments.len() != 1 + challenges.len() * (n + 2)
            || h.commitments[0] != self.shares[&h.sender]
            || delivery.ciphertext.len() != 1104 + 3712 * challenges.len()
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
            cs.push(*h.commitments[2 + j + i * (n + 2)]);
        }
        Tree::verify(
            "SigningCiphertexts",
            h.ciphertext_root,
            j - 1,
            n,
            &delivery.ciphertext,
            &delivery.path,
        )?;
        let core = self.core(h.sender, &h.commitments)?;
        let raw: Vec<_> = h.commitments.iter().map(|x| **x).collect();
        let stmt = SignAndShare {
            pos: self.pos(h.sender),
            width: self.width,
            batch: self.context.batch_idx,
            context: core,
            ciphertext_root: *h.ciphertext_root,
            challenges: &challenges,
            commitments: &raw,
        };
        stmt.verify(&h.proof)?;
        let values = self
            .delivery(core, h.sender, delivery.receiver, &cs)?
            .decrypt(dk, &delivery.ciphertext)?;
        Ok(Received {
            sender: h.sender,
            receiver: delivery.receiver,
            digest,
            values,
        })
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
    let slots = d.batch.slot_indices.len();
    let t = if d.batch.attempt.order.key_slot.tag_byte() == 1 {
        11
    } else {
        9
    };
    if slots == 0
        || slots > 6
        || !d.participants.contains(&receiver)
        || d.senders.len() != t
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
    for i in 1..=13 {
        let (ek, _) = ml_kem_768_keygen_from_seed([i as u8; 32], [4; 32]);
        transport.insert(i, ByteBuf::from(ek.to_vec()));
        shares.insert(i, Id::new([i as u8; 32]));
    }
    shares.insert(1, Id::new(pos.commit(Block::Secret, &secret).unwrap()));
    let mut leaves: Vec<_> = (0..18)
        .map(|slot| SlotLeaf {
            slot,
            w1: ByteArray::new([1; 768]),
            nonces: shares.clone(),
        })
        .collect();
    leaves[0]
        .nonces
        .insert(1, Id::new(pos.commit(Block::Nonce(0), &nonce).unwrap()));
    let t = SlotLeaf::tree(&leaves).unwrap();
    let mut b = SigningBatch {
        context: &context,
        width: 1,
        slots_root: t.root(),
        leaves: &leaves[..1],
        paths: &[t.path(0).unwrap()],
        issuer: &issuer,
        tbs: b"authorized tbs",
        ctx: b"",
        shares: &shares,
        transport: &transport,
    };
    let out = b
        .send(1, secret, vec![nonce], &Zeroizing::new(sk.into_bytes()))
        .unwrap();
    let (_, dk) = ml_kem_768_keygen_from_seed([3; 32], [4; 32]);
    let msg = &out.deliveries[2];
    let got = b.receive(&out.header, msg, &issuer, &dk).unwrap();
    assert_eq!(got.values.len(), 1);
    assert!(b
        .receive(&out.header, &out.deliveries[1], &issuer, &dk)
        .is_err());
    b.tbs = b"substituted";
    assert!(b.receive(&out.header, msg, &issuer, &dk).is_err());
}
