//! Per-recipient batch delivery with public deterministic complaint replay.
//! The caller verifies identity signatures, roster keys and the ciphertext path
//! before accepting an opening or a response to a dispute.
use crate::{
    kem_delivery::*,
    threshold::{hash, Block, Hash, Opening, Position, VERSION},
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, Key, KeyInit, Nonce,
};
use fips203::{
    ml_kem_768 as kem,
    traits::{Decaps, Encaps, SerDes},
};
use serde_bytes::{ByteArray, Bytes};
use zeroize::{Zeroize, Zeroizing};
type Digest = ByteArray<32>;

pub struct Tree {
    layers: Vec<Vec<Digest>>,
    count: usize,
}
fn leaf(name: &str, i: usize, n: usize, value: &[u8]) -> Result<Digest, String> {
    Ok(ByteArray::new(hash(
        "TreeLeaf",
        &(name, i, n, Bytes::new(value)),
    )?))
}
fn parent(name: &str, level: usize, left: Digest, right: Digest) -> Result<Digest, String> {
    Ok(ByteArray::new(hash(
        "TreeNode",
        &(name, level, left, right),
    )?))
}
impl Tree {
    pub fn new(name: &str, values: &[Vec<u8>]) -> Result<Self, String> {
        let count = values.len();
        if !(1..=4096).contains(&count) || name.is_empty() {
            return Err("invalid tree size or purpose".into());
        }
        let mut row = Vec::new();
        for (i, value) in values.iter().enumerate() {
            row.push(leaf(name, i, count, value)?);
        }
        Self::from_leaf_hashes(name, row)
    }

    /// Cache a leaf for the exact ordered set. The count and position are
    /// committed, so a changed window must rehash the retained public leaves.
    pub fn leaf_hash(name: &str, i: usize, n: usize, value: &[u8]) -> Result<Digest, String> {
        if i >= n || name.is_empty() || n > 4096 {
            return Err("invalid leaf".into());
        }
        leaf(name, i, n, value)
    }

    /// Build a tree from locally authenticated leaf digests.
    pub fn from_leaf_hashes(name: &str, mut row: Vec<Digest>) -> Result<Self, String> {
        let count = row.len();
        if !(1..=4096).contains(&count) || name.is_empty() {
            return Err("invalid tree size or purpose".into());
        }
        for i in count..count.next_power_of_two() {
            row.push(ByteArray::new(hash("TreeEmpty", &(name, i, count))?));
        }
        let mut layers = vec![row];
        while layers.last().unwrap().len() > 1 {
            let mut up = Vec::new();
            for pair in layers.last().unwrap().chunks_exact(2) {
                up.push(parent(name, layers.len() - 1, pair[0], pair[1])?);
            }
            layers.push(up);
        }
        Ok(Self { layers, count })
    }
    pub fn root(&self) -> Digest {
        self.layers.last().unwrap()[0]
    }
    pub fn path(&self, mut i: usize) -> Result<Vec<Digest>, String> {
        if i >= self.count {
            return Err("bad index".into());
        }
        Ok(self.layers[..self.layers.len() - 1]
            .iter()
            .map(|row| {
                let x = row[i ^ 1];
                i >>= 1;
                x
            })
            .collect())
    }
    pub fn verify(
        name: &str,
        root: Digest,
        mut i: usize,
        n: usize,
        value: &[u8],
        path: &[Digest],
    ) -> Result<(), String> {
        if name.is_empty()
            || !(1..=4096).contains(&n)
            || i >= n
            || path.len() != n.next_power_of_two().ilog2() as usize
        {
            return Err("bad path".into());
        }
        let mut node = leaf(name, i, n, value)?;
        for (level, &sibling) in path.iter().enumerate() {
            node = if i & 1 == 0 {
                parent(name, level, node, sibling)?
            } else {
                parent(name, level, sibling, node)?
            };
            i >>= 1;
        }
        if node != root {
            return Err("invalid Merkle path".into());
        }
        Ok(())
    }
}

pub struct Delivery<'a> {
    pub header: Hash,
    pub pos: Position,
    pub receiver: u32,
    pub slots: &'a [u8],
    pub ek: &'a [u8],
    pub commitments: &'a [Hash],
}
impl Delivery<'_> {
    fn aad(&self) -> Result<Hash, String> {
        self.pos.profile()?;
        if self.pos.slot == 3
            || !(1..=crate::poseidon::MAX_HEADER_NODE_ID).contains(&self.receiver)
            || self.slots.is_empty()
            || self.slots.len() > crate::threshold::SLOTS
            || self.commitments.len() != self.slots.len()
            || self
                .slots
                .iter()
                .any(|&s| (s as usize) >= crate::threshold::SLOTS)
            || self.slots.windows(2).any(|p| p[0] + 1 != p[1])
        {
            return Err("bad delivery parameters".into());
        }
        validate_ml_kem_768_ek(self.ek)?;
        let fingerprint = hash("TransportKey", &Bytes::new(self.ek))?;
        hash(
            "SigningDelivery",
            &(
                VERSION,
                Bytes::new(&self.header),
                self.pos.slot,
                self.pos.epoch,
                self.pos.bundle,
                self.pos.sender,
                self.receiver,
                self.slots,
                Bytes::new(&fingerprint),
            ),
        )
    }
    fn cipher(&self, aad: &Hash, ss: Hash, kem_ct: &[u8]) -> Result<ChaCha20Poly1305, String> {
        let secret = Zeroizing::new(ss);
        let mut key = hash(
            "SigningAeadKey",
            &(Bytes::new(aad), Bytes::new(&*secret), Bytes::new(kem_ct)),
        )?;
        let c = ChaCha20Poly1305::new(&Key::from(key));
        key.zeroize();
        Ok(c)
    }
    fn encaps(&self, seed: &Hash) -> Result<(Hash, [u8; 1088]), String> {
        let ek = kem::EncapsKey::try_from_bytes(self.ek.try_into().map_err(|_| "bad KEM key")?)
            .map_err(|_| "bad KEM key")?;
        let (ss, ct) = ek.encaps_from_seed(seed);
        Ok((ss.into_bytes(), ct.into_bytes()))
    }
    pub fn encrypt(&self, seed: &Hash, values: &[&Opening]) -> Result<Vec<u8>, String> {
        let aad = self.aad()?;
        if values.len() != self.slots.len() {
            return Err("bad delivery width".into());
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(3712 * values.len()));
        for (i, v) in values.iter().enumerate() {
            if self
                .pos
                .commit(Block::Delivery(self.slots[i], self.receiver), v)?
                != self.commitments[i]
            {
                return Err("wrong delivery opening".into());
            }
            let packed = Zeroizing::new(pack_mldsa_plaintext(&v.coeffs, &v.salt)?);
            plaintext.extend_from_slice(&packed);
        }
        let (ss, ct) = self.encaps(seed)?;
        let c = self.cipher(&aad, ss, &ct)?;
        let mut out = ct.to_vec();
        out.extend(
            c.encrypt(
                &Nonce::from([0; 12]),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "encryption failed")?,
        );
        Ok(out)
    }
    fn open(&self, aad: &Hash, ss: Hash, ct: &[u8]) -> Result<Vec<Opening>, String> {
        let c = self.cipher(aad, ss, &ct[..1088])?;
        let bytes = Zeroizing::new(
            c.decrypt(
                &Nonce::from([0; 12]),
                Payload {
                    msg: &ct[1088..],
                    aad,
                },
            )
            .map_err(|_| "delivery authentication failed")?,
        );
        let mut result = Vec::new();
        for (i, chunk) in bytes.chunks_exact(3712).enumerate() {
            let (coeffs, salt) = unpack_mldsa_plaintext(chunk)?;
            let o = Opening { coeffs, salt };
            if self
                .pos
                .commit(Block::Delivery(self.slots[i], self.receiver), &o)?
                != self.commitments[i]
            {
                return Err("delivery commitment mismatch".into());
            }
            result.push(o);
        }
        Ok(result)
    }
    fn size(&self, ct: &[u8]) -> Result<(), String> {
        if ct.len() != 1104 + 3712 * self.slots.len() {
            return Err("invalid ciphertext length".into());
        }
        Ok(())
    }
    pub fn decrypt(&self, dk: &[u8], ct: &[u8]) -> Result<Vec<Opening>, String> {
        self.decrypt_authenticated(dk, ct)?
            .ok_or_else(|| "delivery authentication failed".into())
    }
    /// None identifies a failure opening a well-framed ciphertext. Callers
    /// must authenticate both the sender and Merkle path before reporting it.
    pub fn decrypt_authenticated(
        &self,
        dk: &[u8],
        ct: &[u8],
    ) -> Result<Option<Vec<Opening>>, String> {
        let aad = self.aad()?;
        self.size(ct)?;
        let encoded = Zeroizing::new(<[u8; kem::DK_LEN]>::try_from(dk).map_err(|_| "bad DK size")?);
        let dk = kem::DecapsKey::try_from_bytes(*encoded).map_err(|_| "bad DK")?;
        let c = kem::CipherText::try_from_bytes(ct[..1088].try_into().unwrap())
            .map_err(|_| "bad ciphertext")?;
        let ss = dk
            .try_decaps(&c)
            .map_err(|_| "decapsulation failed")?
            .into_bytes();
        Ok(self.open(&aad, ss, ct).ok())
    }
    /// A false response is meaningful only when the sender signed this exact
    /// seed, ciphertext and position. Silence is not a response.
    pub fn replay(&self, seed: &Hash, ct: &[u8]) -> Result<bool, String> {
        let aad = self.aad()?;
        if self.size(ct).is_err() {
            return Ok(false);
        }
        let (mut ss, expected) = self.encaps(seed)?;
        if expected != ct[..1088] {
            ss.zeroize();
            return Ok(false);
        }
        Ok(self.open(&aad, ss, ct).is_ok())
    }
}
#[test]
fn directed_replay_and_path_bind_the_recipient() {
    let (ek, dk) = ml_kem_768_keygen_from_seed([1; 32], [2; 32]);
    let pos = Position {
        slot: 2,
        epoch: 3,
        bundle: 4,
        sender: 5,
    };
    let o = Opening {
        coeffs: vec![1234; 1280],
        salt: [9; 32],
    };
    let com = [pos.commit(Block::Delivery(1, 2), &o).unwrap()];
    let mut d = Delivery {
        header: [1; 32],
        pos,
        receiver: 2,
        slots: &[1],
        ek: &ek,
        commitments: &com,
    };
    let c = d.encrypt(&[11; 32], &[&o]).unwrap();
    assert_eq!(c.len(), 4816);
    assert_eq!(d.decrypt(&dk, &c).unwrap()[0].coeffs, o.coeffs);
    assert!(d.replay(&[11; 32], &c).unwrap());
    assert!(!d.replay(&[10; 32], &c).unwrap());
    for bad in [
        &[][..],
        &c[..c.len() - 1],
        &[c.clone(), vec![0]].concat()[..],
    ] {
        assert!(!d.replay(&[11; 32], bad).unwrap());
        assert!(d.decrypt(&dk, bad).is_err());
    }
    d.receiver = 0;
    assert!(d.replay(&[11; 32], &[]).is_err());
    d.receiver = 1;
    assert!(d.decrypt(&dk, &c).is_err());
    let t = Tree::new("Signing", &[vec![], c.clone(), vec![]]).unwrap();
    let path = t.path(1).unwrap();
    Tree::verify("Signing", t.root(), 1, 3, &c, &path).unwrap();
    assert!(Tree::verify("Signing", t.root(), 0, 3, &c, &path).is_err());
    assert!(Tree::verify("Signing", t.root(), 1, 3, &c, &path[..1]).is_err());
}
