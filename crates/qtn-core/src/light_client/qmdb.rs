//! Standalone verifier for the ordered, variable-value QtnStateDb wire format.
//! One active operation is proven in a backward-bagged MMB. Each 256 operations
//! share a 32-byte bitmap, grafted at height 8 once that node exists.
//! Keep the differential tests in qtn-node in sync with any storage changes.

use super::Hash256;
use cbor2::Cbor;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256};

const MAX_VALUE: usize = 1 << 20;
const MAX_LEAVES: u64 = 0x4000_0000_0000_001e;
const GRAFT_HEIGHT: u32 = 8;
const CHUNK_BITS: u64 = 1 << GRAFT_HEIGHT;

// Same integer-keyed envelope as qtn-node's QtnVerifiableStateProof.
#[derive(Cbor)]
enum WireProof {
    Inclusion {
        #[cbor(key = 1)]
        encoded_value: ByteBuf,
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
    Exclusion {
        #[cbor(key = 2)]
        proof_bytes: ByteBuf,
    },
}

/// Verify a QtnStateDb proof against an independently authenticated root.
/// Returns the encoded value for inclusion, or None for proven absence.
pub fn verify_qmdb_verifiable_state_proof_cbor(
    expected_key: &Hash256,
    expected_state_root: &Hash256,
    verifiable_proof_cbor: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    // At most 62 peaks and 62 siblings, plus fixed fields and one bounded value.
    if verifiable_proof_cbor.len() > MAX_VALUE + 8192 {
        return Err("QMDB_PROOF_TOO_LARGE".into());
    }
    let mut decoder = cbor2::de::Deserializer::from_slice(verifiable_proof_cbor);
    let proof =
        WireProof::deserialize(&mut decoder).map_err(|e| format!("QMDB_INVALID_CBOR: {e}"))?;
    if decoder.offset() != verifiable_proof_cbor.len() {
        return Err("QMDB_TRAILING_CBOR".into());
    }
    let (value, bytes) = match proof {
        WireProof::Inclusion {
            encoded_value,
            proof_bytes,
        } => {
            if encoded_value.len() > MAX_VALUE {
                return Err("QMDB_VALUE_TOO_LARGE".into());
            }
            (Some(encoded_value.into_vec()), proof_bytes)
        }
        WireProof::Exclusion { proof_bytes } => (None, proof_bytes),
    };
    let root =
        reconstruct_root(expected_key, value.as_deref(), &bytes).ok_or("QMDB_INVALID_PROOF")?;
    if &root != expected_state_root {
        return Err("QMDB_ROOT_MISMATCH".into());
    }
    Ok(value)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    // Commonware UInt uses canonical unsigned LEB128 for locations and lengths.
    fn uint(&mut self) -> Option<u64> {
        let mut n = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            if (shift == 63 && byte > 1) || (shift > 0 && byte == 0) {
                return None;
            }
            n |= u64::from(byte & 0x7f) << shift;
            if byte < 128 {
                return Some(n);
            }
        }
        None
    }

    fn value(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.uint()?).ok()?;
        if len > MAX_VALUE {
            return None;
        }
        self.take(len)
    }

    fn hash(&mut self) -> Option<&'a Hash256> {
        self.take(32)?.try_into().ok()
    }

    fn optional_hash(&mut self) -> Option<Option<&'a Hash256>> {
        match self.byte()? {
            0 => Some(None),
            1 => Some(Some(self.hash()?)),
            _ => None,
        }
    }
}

fn hash_uint(h: &mut Sha256, mut n: u64) {
    while n >= 128 {
        h.update([n as u8 | 0x80]);
        n >>= 7;
    }
    h.update([n as u8]);
}

fn leaf_position(loc: u64) -> u64 {
    2 * loc - u64::from((loc + 1).ilog2())
}

enum Claim<'a> {
    Inclusion(&'a [u8]),
    Gap,
    Empty,
}

fn operation_digest(
    reader: &mut Reader<'_>,
    key: &Hash256,
    claim: Claim<'_>,
    loc: u64,
) -> Option<Hash256> {
    let mut h = Sha256::new();
    h.update(leaf_position(loc).to_be_bytes());
    let tail = reader.0;
    match claim {
        Claim::Inclusion(value) => {
            h.update([1]); // ordered Update
            h.update(key);
            hash_uint(&mut h, value.len() as u64);
            h.update(value);
            h.update(reader.hash()?);
        }
        Claim::Gap => {
            let prev = reader.hash()?;
            reader.value()?;
            let next = reader.hash()?;
            // A single active key wraps to itself. Neither endpoint is absent.
            let inside = if prev < next {
                prev < key && key < next
            } else {
                prev < key || key < next
            };
            if !inside {
                return None;
            }
            h.update([1]);
            h.update(tail); // canonical predecessor update
        }
        Claim::Empty => {
            match reader.byte()? {
                0 => (),
                1 => {
                    reader.value()?;
                }
                _ => return None,
            }
            h.update([0]); // Commit(metadata, inactivity_floor == loc)
            h.update(tail);
            hash_uint(&mut h, loc);
        }
    }
    reader.0.is_empty().then(|| h.finalize().into())
}

fn pair(left: &Hash256, right: &Hash256) -> Hash256 {
    Sha256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

fn grafted_root(
    leaves: u64,
    loc: u64,
    inactive: usize,
    digests: &[Hash256],
    bitmap: &Hash256,
    mut node: Hash256,
) -> Option<Hash256> {
    // The i-th peak from the right has height i or i+1, selected by bit i of N+1.
    let count = (leaves + 1).ilog2() as usize;
    if inactive > count {
        return None;
    }
    let mut start = 0;
    let (before, height) = (0..count).rev().enumerate().find_map(|(index, i)| {
        let height = i + (((leaves + 1) >> i) & 1) as usize;
        let end = start + (1 << height);
        if loc < end {
            return Some((index, height));
        }
        start = end;
        None
    })?;

    // The wire carries a folded inactive prefix, individual boundary peaks,
    // a backward-folded active suffix, then left-to-right siblings.
    let folded = inactive.min(before);
    let prefix = before - folded + usize::from(folded != 0);
    let suffix =
        inactive.saturating_sub(before + 1) + usize::from(count > inactive.max(before + 1));
    if digests.len() != prefix + suffix + height {
        return None;
    }
    let (other, siblings) = digests.split_at(prefix + suffix);
    let offset = loc - start;
    let (left, right) = siblings.split_at_checked(offset.count_ones() as usize)?;
    let mut left = left.iter().rev();
    let mut right = right.iter();
    for level in 1..=height {
        let half = 1u64 << (level - 1);
        let (a, b) = if offset & half == 0 {
            (&node, right.next()?)
        } else {
            (left.next()?, &node)
        };
        // MMB parents are appended one position after their delayed birth leaf.
        let birth = start + ((offset >> level) << level) + 3 * half - 2;
        let pos = leaf_position(birth) + 1;
        node = Sha256::new()
            .chain_update(pos.to_be_bytes())
            .chain_update(a)
            .chain_update(b)
            .finalize()
            .into();
        if level == GRAFT_HEIGHT as usize {
            node = pair(bitmap, &node);
        }
    }

    let mut peaks = other.to_vec();
    peaks.insert(prefix, node);
    let boundary = (inactive - folded + usize::from(folded != 0)).max(1);
    let (old, active) = peaks.split_at_checked(boundary)?;
    let mut folded_peaks = old.iter().copied().reduce(|a, b| pair(&a, &b))?;
    if let Some(bag) = active.iter().rev().copied().reduce(|b, a| pair(&a, &b)) {
        folded_peaks = pair(&folded_peaks, &bag);
    }
    let mut h = Sha256::new();
    h.update([1, 1]); // MMB family, backward bagging
    h.update(leaves.to_be_bytes());
    if inactive != 0 {
        h.update((inactive as u64).to_be_bytes());
    }
    h.update(folded_peaks);
    Some(h.finalize().into())
}

fn reconstruct_root(key: &Hash256, value: Option<&[u8]>, bytes: &[u8]) -> Option<Hash256> {
    let mut reader = Reader(bytes);
    let claim = match value {
        Some(value) => Claim::Inclusion(value),
        None => match reader.byte()? {
            0 => Claim::Gap,
            1 => Claim::Empty,
            _ => return None,
        },
    };
    let loc = reader.uint()?;
    let bitmap = reader.hash()?;
    let leaves = reader.uint()?;
    if leaves > MAX_LEAVES
        || loc >= leaves
        || bitmap[(loc % CHUNK_BITS / 8) as usize] & (1 << (loc % 8)) == 0
    {
        return None;
    }
    let inactive = usize::try_from(reader.uint()?).ok()?;
    let n = reader.uint()?;
    if n > 124 {
        return None;
    }
    let (digests, _) = reader.take(n as usize * 32)?.as_chunks::<32>();
    let pending = reader.optional_hash()?;
    let partial = reader.optional_hash()?;
    let ops_root = reader.hash()?;
    let operation = operation_digest(&mut reader, key, claim, loc)?;

    // A full chunk remains pending for 127 leaves until its height-8 merge.
    // Pending and partial chunks are committed separately from the grafted tree.
    let complete = leaves / CHUNK_BITS;
    let remainder = leaves % CHUNK_BITS;
    let grafted = leaves.saturating_sub(CHUNK_BITS / 2 - 1) / CHUNK_BITS;
    if pending.is_some() != (complete > grafted) || partial.is_some() != (remainder != 0) {
        return None;
    }
    let chunk = loc / CHUNK_BITS;
    if chunk >= grafted {
        let digest: Hash256 = Sha256::digest(bitmap).into();
        if digest
            != *if chunk == complete {
                partial?
            } else {
                pending?
            }
        {
            return None;
        }
    }
    let root = grafted_root(leaves, loc, inactive, digests, bitmap, operation)?;
    let mut h = Sha256::new();
    h.update(ops_root);
    h.update(root);
    if let Some(d) = pending {
        h.update(d);
    }
    if let Some(d) = partial {
        h.update(remainder.to_be_bytes());
        h.update(d);
    }
    Some(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qmdb_uint_is_canonical_and_bounded() {
        for (bytes, expected) in [
            (&[0][..], 0),
            (&[0x80, 1], 128),
            (
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
                u64::MAX,
            ),
        ] {
            assert_eq!(Reader(bytes).uint(), Some(expected));
            let mut h = Sha256::new();
            hash_uint(&mut h, expected);
            assert_eq!(h.finalize(), Sha256::digest(bytes));
        }
        for bytes in [&[0x80][..], &[0x81, 0], &[0xff; 10]] {
            assert_eq!(Reader(bytes).uint(), None);
        }
    }

    #[test]
    fn qmdb_empty_commit_binds_activity_bitmap_and_exact_proof_length() {
        let key = [1; 32];
        let mut bitmap = [0; 32];
        bitmap[0] = 1;
        // Commit(None, floor = 0), one active operation, no siblings or pending chunk.
        let mut proof = vec![1, 0];
        proof.extend_from_slice(&bitmap);
        proof.extend_from_slice(&[1, 0, 0, 0, 1]);
        proof.extend_from_slice(&Sha256::digest(bitmap));
        proof.extend_from_slice(&[8; 32]);
        proof.push(0);
        let root = reconstruct_root(&key, None, &proof).unwrap();
        let verify = |raw: &[u8]| {
            let bytes = cbor2::to_canonical_vec(&WireProof::Exclusion {
                proof_bytes: raw.to_vec().into(),
            })
            .unwrap();
            verify_qmdb_verifiable_state_proof_cbor(&key, &root, &bytes)
        };
        assert_eq!(verify(&proof), Ok(None));
        for end in 0..proof.len() {
            assert!(verify(&proof[..end]).is_err());
        }
        proof[2] = 0;
        assert!(verify(&proof).is_err());
        proof[2] = 3;
        assert!(verify(&proof).is_err());
        proof[2] = 1;
        proof.push(0);
        assert!(verify(&proof).is_err());
    }
}
