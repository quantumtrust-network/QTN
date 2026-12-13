//! Path-Compressed Radix / Patricia Sparse Merkle Certificate Transparency & Revocation Tree.
//!
//! Uses RFC 6962 / RFC 9162 domain separation (`0x00` leaf, `0x01` internal node) over SHA3-256
//! and bitmask-compressed audit paths (`CompressedSmtProof`, `QTCT` binary framing).
//!
//! ## Storage Refactoring (RFC-002)
//! - Eliminates the uncompacted 256-level `nodes: BTreeMap<(u16, Hash256), Hash256>` (`256 * N`
//!   intermediate entries in RAM) in favor of a path-compressed binary Patricia trie (`<= 2N - 1`
//!   nodes total, zero empty or unary intermediate nodes).
//! - Unary path segments fold against the precomputed `empty_hashes` table on the fly in
//!   `O(log N)`, producing bit-for-bit identical 256-level roots and `CompressedSmtProof`s for
//!   X.509v3 `1.3.6.1.4.1.56555.1.1` extensions and CQRP MTC handshakes at <1% of the memory footprint.
//! - Multi-host validators persist authoritative certificate state in `QtnStateDb` (`CERT`
//!   namespace -> `PersistedCertState`) and append lifecycle events to `CtMmb`.

use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;

pub type Hash256 = [u8; 32];
pub type Bytes32 = ByteArray<32>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum CertLifecycleStatus {
    PendingIssuance {
        #[cbor(key = 2)]
        call_id: u64,
    },
    /// A terminal registration, never an issued certificate or a CRL entry.
    CanceledIssuance {
        #[cbor(key = 2)]
        call_id: u64,
        #[cbor(key = 1)]
        reason_code: u8,
    },
    Active,
    Revoked {
        #[cbor(key = 1)]
        reason_code: u8,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CtCertRecord {
    #[cbor(key = 1)]
    pub serial_bytes: ByteBuf,
    #[cbor(key = 2)]
    pub subject_dn: String,
    #[cbor(key = 3)]
    pub spki_sha256: Bytes32,
    #[cbor(key = 4)]
    pub logged_at_height: u64,
    #[cbor(key = 5)]
    pub updated_at_height: u64,
    /// Protocol-committed expiry block height (included in `leaf_hash()`!).
    #[cbor(key = 6)]
    pub expires_at_height: u64,
    #[cbor(key = 7)]
    pub status: CertLifecycleStatus,
}

impl CtCertRecord {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        assert!(
            self.serial_bytes.len() <= u8::MAX as usize,
            "certificate serial length exceeds 255 bytes"
        );
        let subj = self.subject_dn.as_bytes();
        assert!(
            subj.len() <= u16::MAX as usize,
            "subject_dn length exceeds 65535 bytes"
        );
        let mut out = Vec::with_capacity(144);
        out.extend_from_slice(b"QTN-CT-LEAF-V3|");
        out.push(self.serial_bytes.len() as u8);
        out.extend_from_slice(&self.serial_bytes);
        out.extend_from_slice(&(subj.len() as u16).to_be_bytes());
        out.extend_from_slice(subj);
        out.extend_from_slice(&*self.spki_sha256);
        out.extend_from_slice(&self.logged_at_height.to_be_bytes());
        out.extend_from_slice(&self.updated_at_height.to_be_bytes());
        out.extend_from_slice(&self.expires_at_height.to_be_bytes());
        match self.status {
            CertLifecycleStatus::PendingIssuance { call_id } => {
                out.push(0x03);
                out.extend_from_slice(&call_id.to_be_bytes());
            }
            CertLifecycleStatus::CanceledIssuance {
                call_id,
                reason_code,
            } => {
                out.push(0x04);
                out.extend_from_slice(&call_id.to_be_bytes());
                out.push(reason_code);
            }
            CertLifecycleStatus::Active => {
                out.push(0x01);
                out.push(0x00);
            }
            CertLifecycleStatus::Revoked { reason_code } => {
                out.push(0x02);
                out.push(reason_code);
            }
        }
        out
    }

    pub fn leaf_hash(&self) -> Hash256 {
        let mut h = Sha3_256::new();
        h.update([0x00]); // Leaf domain separator
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

#[inline]
pub fn hash_internal(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update([0x01]); // Internal node domain separator
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn cert_smt_key(issuer_ski: &[u8; 20], serial_bytes: &[u8]) -> Hash256 {
    let mut h = Sha3_256::new();
    h.update(b"QTN-SMT-KEY-V1|");
    h.update(issuer_ski);
    h.update(serial_bytes);
    h.finalize().into()
}

#[inline]
fn get_bit_msb(key: &Hash256, depth: usize) -> bool {
    let byte = key[depth / 8];
    let shift = 7 - (depth % 8);
    ((byte >> shift) & 1) == 1
}

/// First bit index in `from_depth..256` where `a` and `b` differ, or `256` when identical.
#[inline]
fn first_diff_bit(a: &Hash256, b: &Hash256, from_depth: usize) -> usize {
    let start_byte = from_depth / 8;
    for byte_idx in start_byte..32 {
        let mut xor = a[byte_idx] ^ b[byte_idx];
        if byte_idx == start_byte {
            let skip = from_depth % 8;
            if skip > 0 {
                xor &= 0xFFu8 >> skip;
            }
        }
        if xor != 0 {
            return byte_idx * 8 + (xor.leading_zeros() as usize);
        }
    }
    256
}

#[inline]
fn prefix_key(key: &Hash256, bit_len: usize) -> Hash256 {
    let mut out = [0u8; 32];
    let full_bytes = bit_len / 8;
    let rem_bits = bit_len % 8;
    out[..full_bytes].copy_from_slice(&key[..full_bytes]);
    if rem_bits > 0 && full_bytes < 32 {
        let mask = !((1u8 << (8 - rem_bits)) - 1);
        out[full_bytes] = key[full_bytes] & mask;
    }
    out
}

/// Folds a subtree hash at `from_depth` up to `to_depth` (`to_depth <= from_depth`) along unary
/// empty-sibling edges of `key`.
#[inline]
fn fold_unary(
    mut cur: Hash256,
    from_depth: usize,
    to_depth: usize,
    key: &Hash256,
    empty_hashes: &[Hash256; 257],
) -> Hash256 {
    for d in (to_depth..from_depth).rev() {
        let empty = &empty_hashes[d + 1];
        cur = if get_bit_msb(key, d) {
            hash_internal(empty, &cur)
        } else {
            hash_internal(&cur, empty)
        };
    }
    cur
}

/// Compact bitmask-compressed Sparse Merkle Inclusion / Status Proof.
/// Fixed header is `110` bytes + `32 * non_empty_siblings.len()` bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSmtProof {
    pub block_height: u64,
    pub state_root: Hash256,
    pub key: Hash256,
    /// 32-byte bitmask: bit `d` is 1 iff level `d` (`0..256`) has a non-empty sibling.
    pub non_empty_bitmap: [u8; 32],
    pub non_empty_siblings: Vec<Hash256>,
}

impl CompressedSmtProof {
    /// Deterministic binary serialization for embedding inside X.509v3 extension `1.3.6.1.4.1.56555.1.1`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(4 + 8 + 32 + 32 + 32 + 2 + self.non_empty_siblings.len() * 32);
        out.extend_from_slice(b"QTCT"); // 4-byte magic
        out.extend_from_slice(&self.block_height.to_be_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.non_empty_bitmap);
        out.extend_from_slice(&(self.non_empty_siblings.len() as u16).to_be_bytes());
        for sib in &self.non_empty_siblings {
            out.extend_from_slice(sib);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 110 || &bytes[0..4] != b"QTCT" {
            return Err("invalid QTCT proof header");
        }
        let block_height = u64::from_be_bytes(bytes[4..12].try_into().unwrap());
        let state_root: Hash256 = bytes[12..44].try_into().unwrap();
        let key: Hash256 = bytes[44..76].try_into().unwrap();
        let non_empty_bitmap: [u8; 32] = bytes[76..108].try_into().unwrap();
        let count = u16::from_be_bytes(bytes[108..110].try_into().unwrap()) as usize;
        if count > 256 || bytes.len() != 110 + count * 32 {
            return Err("invalid or truncated QTCT sibling list");
        }
        let mut non_empty_siblings = Vec::with_capacity(count);
        for i in 0..count {
            let start = 110 + i * 32;
            non_empty_siblings.push(bytes[start..start + 32].try_into().unwrap());
        }
        Ok(Self {
            block_height,
            state_root,
            key,
            non_empty_bitmap,
            non_empty_siblings,
        })
    }

    /// Verifies that `record` (or `None` for non-existence proof) is committed at `self.key` under `self.state_root`.
    pub fn verify(&self, record: Option<&CtCertRecord>, empty_hashes: &[Hash256; 257]) -> bool {
        let mut cur = match record {
            Some(rec) => rec.leaf_hash(),
            None => empty_hashes[256],
        };
        let mut sib_iter = self.non_empty_siblings.iter();
        for depth in (0..256).rev() {
            let has_non_empty = get_bit_msb(&self.non_empty_bitmap, depth);
            let sibling = if has_non_empty {
                match sib_iter.next() {
                    Some(s) => *s,
                    None => return false,
                }
            } else {
                empty_hashes[depth + 1]
            };
            if get_bit_msb(&self.key, depth) {
                cur = hash_internal(&sibling, &cur);
            } else {
                cur = hash_internal(&cur, &sibling);
            }
        }
        sib_iter.next().is_none() && cur == self.state_root
    }
}

#[derive(Clone, Debug, Cbor)]
pub struct SmtTreeSnapshot {
    #[cbor(key = 1)]
    pub block_height: u64,
    #[cbor(key = 2)]
    pub expected_root: Bytes32,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<(Bytes32, CtCertRecord)>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revocation_dates: Vec<(Bytes32, String)>,
}

/// Path-compressed binary Patricia node storing only populated leaves and true branching splits
/// (`<= 2N - 1` nodes for `N` certificates; zero unary intermediate nodes).
#[derive(Clone, Debug)]
enum PatriciaNode {
    Leaf {
        key: Hash256,
        leaf_hash: Hash256,
    },
    Branch {
        split_depth: u16,
        prefix: Hash256,
        node_hash: Hash256,
        /// Cached folded hash of `left` at depth `split_depth + 1`.
        left_hash: Hash256,
        /// Cached folded hash of `right` at depth `split_depth + 1`.
        right_hash: Hash256,
        left: Box<PatriciaNode>,
        right: Box<PatriciaNode>,
    },
}

impl PatriciaNode {
    #[inline]
    fn representative_key(&self) -> &Hash256 {
        match self {
            Self::Leaf { key, .. } => key,
            Self::Branch { prefix, .. } => prefix,
        }
    }

    #[inline]
    fn node_depth(&self) -> usize {
        match self {
            Self::Leaf { .. } => 256,
            Self::Branch { split_depth, .. } => *split_depth as usize,
        }
    }

    #[inline]
    fn raw_hash(&self) -> Hash256 {
        match self {
            Self::Leaf { leaf_hash, .. } => *leaf_hash,
            Self::Branch { node_hash, .. } => *node_hash,
        }
    }

    #[inline]
    fn hash_at(&self, target_depth: usize, empty_hashes: &[Hash256; 257]) -> Hash256 {
        debug_assert!(target_depth <= self.node_depth());
        fold_unary(
            self.raw_hash(),
            self.node_depth(),
            target_depth,
            self.representative_key(),
            empty_hashes,
        )
    }

    fn insert(
        self,
        cur_depth: usize,
        key: Hash256,
        leaf_hash: Hash256,
        empty_hashes: &[Hash256; 257],
    ) -> Self {
        let nd = self.node_depth();
        let diff = first_diff_bit(self.representative_key(), &key, cur_depth);
        if diff < nd {
            let new_leaf = Box::new(Self::Leaf { key, leaf_hash });
            let (left, right) = if get_bit_msb(&key, diff) {
                (Box::new(self), new_leaf)
            } else {
                (new_leaf, Box::new(self))
            };
            let left_h = left.hash_at(diff + 1, empty_hashes);
            let right_h = right.hash_at(diff + 1, empty_hashes);
            return Self::Branch {
                split_depth: diff as u16,
                prefix: prefix_key(&key, diff),
                node_hash: hash_internal(&left_h, &right_h),
                left_hash: left_h,
                right_hash: right_h,
                left,
                right,
            };
        }

        match self {
            Self::Leaf { .. } => Self::Leaf { key, leaf_hash },
            Self::Branch {
                split_depth,
                prefix,
                mut left_hash,
                mut right_hash,
                mut left,
                mut right,
                ..
            } => {
                let sd = split_depth as usize;
                if get_bit_msb(&key, sd) {
                    *right = right.insert(sd + 1, key, leaf_hash, empty_hashes);
                    right_hash = right.hash_at(sd + 1, empty_hashes);
                } else {
                    *left = left.insert(sd + 1, key, leaf_hash, empty_hashes);
                    left_hash = left.hash_at(sd + 1, empty_hashes);
                }
                Self::Branch {
                    split_depth,
                    prefix,
                    node_hash: hash_internal(&left_hash, &right_hash),
                    left_hash,
                    right_hash,
                    left,
                    right,
                }
            }
        }
    }

    fn node_count(&self) -> usize {
        match self {
            Self::Leaf { .. } => 1,
            Self::Branch { left, right, .. } => 1 + left.node_count() + right.node_count(),
        }
    }
}

pub fn compute_empty_hashes() -> [Hash256; 257] {
    let mut table = [[0u8; 32]; 257];
    for d in (0..256).rev() {
        table[d] = hash_internal(&table[d + 1], &table[d + 1]);
    }
    table
}

#[derive(Clone)]
pub struct SparseMerklePkiTree {
    pub empty_hashes: [Hash256; 257],
    trie_root: Option<PatriciaNode>,
    cached_root: Hash256,
    pub records: BTreeMap<Hash256, CtCertRecord>,
    /// Preserves original RFC 5280 `revocationDate` per certificate key.
    pub revocation_dates: BTreeMap<Hash256, String>,
    pub block_height: u64,
}

impl SparseMerklePkiTree {
    pub fn new() -> Self {
        let empty_hashes = compute_empty_hashes();
        let cached_root = empty_hashes[0];
        Self {
            empty_hashes,
            trie_root: None,
            cached_root,
            records: BTreeMap::new(),
            revocation_dates: BTreeMap::new(),
            block_height: 0,
        }
    }

    pub fn root(&self) -> Hash256 {
        self.cached_root
    }

    /// Total allocated Patricia trie nodes (`0` when empty, `<= 2 * records.len() - 1` otherwise).
    pub fn allocated_node_count(&self) -> usize {
        self.trie_root.as_ref().map_or(0, PatriciaNode::node_count)
    }

    /// Exports compact self-verifying snapshot entries (key -> record, revocation dates, height, root).
    pub fn to_snapshot(&self) -> SmtTreeSnapshot {
        SmtTreeSnapshot {
            block_height: self.block_height,
            expected_root: ByteArray::new(self.root()),
            records: self
                .records
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
            revocation_dates: self
                .revocation_dates
                .iter()
                .map(|(k, v)| (ByteArray::new(*k), v.clone()))
                .collect(),
        }
    }

    /// Rebuilds the compressed Patricia SMT deterministically from persisted leaf records and verifies root equality.
    pub fn from_snapshot(snap: SmtTreeSnapshot) -> Result<Self, String> {
        let mut tree = Self::new();
        for (k, rec) in snap.records {
            tree.upsert_record(k.into_array(), rec, snap.block_height);
        }
        tree.block_height = snap.block_height;
        for (k, dt) in snap.revocation_dates {
            tree.revocation_dates.insert(k.into_array(), dt);
        }
        if tree.root() != snap.expected_root.into_array() {
            return Err("SMT-CT snapshot integrity check failed: reconstructed root mismatch".into());
        }
        Ok(tree)
    }

    pub fn upsert_record(&mut self, key: Hash256, record: CtCertRecord, new_height: u64) -> Hash256 {
        self.block_height = new_height;
        let leaf_hash = record.leaf_hash();
        self.records.insert(key, record);
        let next_root = match self.trie_root.take() {
            None => PatriciaNode::Leaf { key, leaf_hash },
            Some(existing) => existing.insert(0, key, leaf_hash, &self.empty_hashes),
        };
        self.cached_root = next_root.hash_at(0, &self.empty_hashes);
        self.trie_root = Some(next_root);
        self.cached_root
    }

    /// Inserts or updates a record while refusing to overwrite an already-revoked entry back to
    /// `Active` (revocation is strictly monotonic once committed).
    pub fn try_upsert_record(
        &mut self,
        key: Hash256,
        record: CtCertRecord,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if matches!(
            self.records.get(&key).map(|r| &r.status),
            Some(
                CertLifecycleStatus::Revoked { .. } | CertLifecycleStatus::CanceledIssuance { .. }
            )
        ) {
            return Err("SMT_RECORD_ALREADY_REVOKED: cannot overwrite a revoked certificate record");
        }
        Ok(self.upsert_record(key, record, new_height))
    }

    /// Revokes a subscriber certificate record using only CA/B BR §7.2.2 subscriber reason codes
    /// (`{0, 1, 3, 4, 5, 9}`).
    pub fn revoke_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_REVOCATION_REASON: allowed reasonCodes are 0, 1, 3, 4, 5, 9");
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    /// Revokes a CA certificate record, permitting RFC 5280 CA reason codes including
    /// `cACompromise(2)` and `aACompromise(10)` in addition to subscriber reasons.
    pub fn revoke_ca_certificate_at(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        const CA_REVOCATION_REASONS: [u8; 8] = [0, 1, 2, 3, 4, 5, 9, 10];
        if !CA_REVOCATION_REASONS.contains(&reason_code) {
            return Err("INVALID_CA_REVOCATION_REASON: allowed CA reasonCodes are 0, 1, 2, 3, 4, 5, 9, 10");
        }
        self.revoke_record_unchecked_reason(key, reason_code, revocation_utc, new_height)
    }

    fn revoke_record_unchecked_reason(
        &mut self,
        key: &Hash256,
        reason_code: u8,
        revocation_utc: &str,
        new_height: u64,
    ) -> Result<Hash256, &'static str> {
        if crate::time_util::parse_x509_time(revocation_utc).is_none() {
            return Err("INVALID_REVOCATION_TIME: expected an RFC 5280 UTCTime/GeneralizedTime");
        }
        let mut rec = self
            .records
            .get(key)
            .cloned()
            .ok_or("certificate not found in Sparse Merkle CT tree")?;
        rec.status = match rec.status {
            CertLifecycleStatus::PendingIssuance { call_id } => {
                if !crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
                    return Err("invalid cancellation reason");
                }
                CertLifecycleStatus::CanceledIssuance {
                    call_id,
                    reason_code,
                }
            }
            CertLifecycleStatus::Active => {
                self.revocation_dates
                    .insert(*key, revocation_utc.to_string());
                CertLifecycleStatus::Revoked { reason_code }
            }
            _ => return Err("certificate is already revoked or canceled"),
        };
        rec.updated_at_height = new_height;
        Ok(self.upsert_record(*key, rec, new_height))
    }

    pub fn generate_proof(&self, key: &Hash256) -> CompressedSmtProof {
        let mut bitmap = [0u8; 32];
        let mut top_down_siblings: Vec<(usize, Hash256)> = Vec::new();

        if let Some(mut cur) = self.trie_root.as_ref() {
            let mut cur_depth = 0usize;
            loop {
                let nd = cur.node_depth();
                let diff = first_diff_bit(cur.representative_key(), key, cur_depth);
                if diff < nd {
                    let sib_hash = cur.hash_at(diff + 1, &self.empty_hashes);
                    if sib_hash != self.empty_hashes[diff + 1] {
                        top_down_siblings.push((diff, sib_hash));
                    }
                    break;
                }
                match cur {
                    PatriciaNode::Leaf { .. } => break,
                    PatriciaNode::Branch {
                        split_depth,
                        left_hash,
                        right_hash,
                        left,
                        right,
                        ..
                    } => {
                        let sd = *split_depth as usize;
                        let (next_child, sib_hash) = if get_bit_msb(key, sd) {
                            (right.as_ref(), *left_hash)
                        } else {
                            (left.as_ref(), *right_hash)
                        };
                        if sib_hash != self.empty_hashes[sd + 1] {
                            top_down_siblings.push((sd, sib_hash));
                        }
                        cur = next_child;
                        cur_depth = sd + 1;
                    }
                }
            }
        }

        let mut non_empty_siblings = Vec::with_capacity(top_down_siblings.len());
        for (depth, sib_hash) in top_down_siblings.into_iter().rev() {
            bitmap[depth / 8] |= 1u8 << (7 - (depth % 8));
            non_empty_siblings.push(sib_hash);
        }

        CompressedSmtProof {
            block_height: self.block_height,
            state_root: self.root(),
            key: *key,
            non_empty_bitmap: bitmap,
            non_empty_siblings,
        }
    }
}

impl Default for SparseMerklePkiTree {
    fn default() -> Self {
        Self::new()
    }
}
