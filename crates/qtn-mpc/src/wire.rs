//! Postcard wire framing for `crates/qtn-mpc` Profile P2 multi-host ceremonies transmitted over
//! Commonware's dedicated `CH_MPC_OFFLINE` multiplexed P2P channel (`RFC-001` §3.3 & §4.1).

use qtn_core::ring::{SIG_BYTES, W1_BYTES};
use qtn_core::shamir::NodeId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

/// Maximum wire frame size for a single `CH_MPC_OFFLINE` message (`1 MiB`).
pub const MAX_MPC_WIRE_FRAME_BYTES: usize = 1024 * 1024;

/// Typed protocol message carried over Commonware's `CH_MPC_OFFLINE` channel between `qtn-signer`
/// replicas during dealerless DKG, offline nonce preprocessing, and private MPC rejection signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MpcOfflineWireMessage {
    /// Dealerless DKG round message carrying a dealer's Shamir share payload for one peer.
    DkgShareContribution {
        ceremony_id: u64,
        key_slot_tag: u8,
        epoch: u64,
        from_node: NodeId,
        to_node: NodeId,
        round: u16,
        payload: ByteBuf,
    },
    /// Dealerless DKG opening of public `t_full = A * s_1 + s_2 (mod q)` share.
    DkgPublicTShare {
        ceremony_id: u64,
        key_slot_tag: u8,
        epoch: u64,
        from_node: NodeId,
        t_share_bytes: ByteBuf,
        share_poseidon_commitment: [u8; 32],
    },
    /// Offline Nonce MPC round message (`mod 2*gamma1` / `edaBit` / oblivious `HighBits`).
    NoncePreprocessingRound {
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        to_node: NodeId,
        round: u16,
        payload: ByteBuf,
    },
    /// Public publication of ONLY the truncated 4-bit `w_1 = HighBits(A * y)` and Poseidon2 `Y_i`.
    NonceSlotFinalized {
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        w1_encoded: ByteBuf,
        nonce_poseidon_commitment: [u8; 32],
    },
    /// Online Private MPC Rejection: single-slot degree-`d` re-sharing between the `t` signers.
    PrivateSignSlotReshare {
        signing_session_id: u64,
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        to_node: NodeId,
        z_reshare_bytes: ByteBuf,
        blind_reshare_bytes: ByteBuf,
    },
    /// Online Private MPC Rejection: opening of the SINGLE 1-bit `accept` gate for `(bundle, slot)`.
    PrivateSignAcceptBitShare {
        signing_session_id: u64,
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        accept_bit_share: u8,
    },
    /// Online Private MPC Rejection: finalized winning FIPS 204 signature (`3,309` bytes).
    PrivateSignFinalized {
        signing_session_id: u64,
        bundle_id: u64,
        winning_slot: u16,
        rejected_slots_zeroized: u16,
        signature: ByteBuf,
    },
}

impl MpcOfflineWireMessage {
    pub fn encode_wire(&self) -> Result<Vec<u8>, String> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| format!("MPC_WIRE_ENCODE_FAILED: {e}"))?;
        if bytes.len() > MAX_MPC_WIRE_FRAME_BYTES {
            return Err(format!(
                "MPC_WIRE_FRAME_TOO_LARGE: {} B > {} B",
                bytes.len(),
                MAX_MPC_WIRE_FRAME_BYTES
            ));
        }
        Ok(bytes)
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_MPC_WIRE_FRAME_BYTES {
            return Err(format!(
                "MPC_WIRE_FRAME_INVALID_LEN: {} B (max {})",
                bytes.len(),
                MAX_MPC_WIRE_FRAME_BYTES
            ));
        }
        let (msg, rest) = postcard::take_from_bytes::<Self>(bytes)
            .map_err(|e| format!("MPC_WIRE_DECODE_FAILED: {e}"))?;
        if !rest.is_empty() || msg.encode_wire()? != bytes {
            return Err("noncanonical MPC data".into());
        }
        match &msg {
            Self::DkgShareContribution { key_slot_tag, .. }
            | Self::DkgPublicTShare { key_slot_tag, .. }
                if !(1..=3).contains(key_slot_tag) =>
            {
                return Err("invalid MPC key slot".into())
            }
            Self::NoncePreprocessingRound { slot_idx, .. }
            | Self::NonceSlotFinalized { slot_idx, .. }
            | Self::PrivateSignSlotReshare { slot_idx, .. }
            | Self::PrivateSignAcceptBitShare { slot_idx, .. }
            | Self::PrivateSignFinalized {
                winning_slot: slot_idx,
                ..
            } if (*slot_idx as usize) >= qtn_zk::threshold::SLOTS => {
                return Err("invalid MPC nonce slot".into())
            }
            _ => {}
        }
        let max_node = qtn_zk::poseidon::MAX_HEADER_NODE_ID;
        match &msg {
            Self::DkgShareContribution {
                from_node, to_node, ..
            }
            | Self::NoncePreprocessingRound {
                from_node, to_node, ..
            }
            | Self::PrivateSignSlotReshare {
                from_node, to_node, ..
            } if !(1..=max_node).contains(from_node) || !(1..=max_node).contains(to_node) => {
                return Err("invalid MPC endpoint".into())
            }
            Self::DkgPublicTShare { from_node, .. }
            | Self::NonceSlotFinalized { from_node, .. }
            | Self::PrivateSignAcceptBitShare { from_node, .. }
                if !(1..=max_node).contains(from_node) =>
            {
                return Err("invalid MPC sender".into())
            }
            Self::NonceSlotFinalized { w1_encoded, .. } if w1_encoded.len() != W1_BYTES => {
                return Err(format!(
                    "MPC_WIRE_INVALID_W1_LEN: expected {}, got {}",
                    W1_BYTES,
                    w1_encoded.len()
                ));
            }
            Self::PrivateSignFinalized { signature, .. } if signature.len() != SIG_BYTES => {
                return Err(format!(
                    "MPC_WIRE_INVALID_SIG_LEN: expected {}, got {}",
                    SIG_BYTES,
                    signature.len()
                ));
            }
            _ => {}
        }
        Ok(msg)
    }
}

/// One authenticated object per assembler. Allocate only after the caller has
/// checked the sender's session and its in-flight byte budget.
// Leave room for signatures and Merkle paths inside a 256 KiB MPC packet.
pub const FRAGMENT_BYTES: usize = 240 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldedDeal {
    Root,
    Ica,
    VetKd,
    DynamicMlDsa { slot_tag: u8, degree: u8 },
    DynamicVetKd { degree: u8 },
}
impl FoldedDeal {
    pub fn for_slot_degree(
        slot: qtn_core::committee::ThresholdKeySlot,
        degree: usize,
    ) -> Result<Self, String> {
        use qtn_core::committee::ThresholdKeySlot;
        let d_u8: u8 = degree.try_into().map_err(|_| "fold degree overflow")?;
        if d_u8 == 0 || d_u8 > 63 {
            return Err("invalid fold degree".into());
        }
        Ok(match (slot, d_u8) {
            (ThresholdKeySlot::Root, 10) => Self::Root,
            (ThresholdKeySlot::Ica, 8) => Self::Ica,
            (ThresholdKeySlot::VetKd, 8) => Self::VetKd,
            (ThresholdKeySlot::VetKd, d) => Self::DynamicVetKd { degree: d },
            (s, d) => Self::DynamicMlDsa {
                slot_tag: s.tag_byte(),
                degree: d,
            },
        })
    }

    pub fn kind_tag(self) -> u8 {
        match self {
            Self::Root => 1,
            Self::Ica => 2,
            Self::VetKd => 3,
            Self::DynamicMlDsa { slot_tag, degree } => (slot_tag << 6) | (degree & 0x3F),
            Self::DynamicVetKd { degree } => (3u8 << 6) | (degree & 0x3F),
        }
    }

    fn is_vetkd(self) -> bool {
        matches!(self, Self::VetKd | Self::DynamicVetKd { .. })
    }

    pub fn pack(self, coeffs: &[u64]) -> Result<Vec<u8>, String> {
        let (bits, modulus) = if self.is_vetkd() {
            (52, qtn_zk::Q_VETKD)
        } else {
            (23, qtn_zk::Q_MLDSA)
        };
        if coeffs.len() != self.bytes() * 8 / bits {
            return Err("wrong folded dimensions".into());
        }
        let mut out = Vec::with_capacity(self.bytes());
        let (mut acc, mut used) = (0u64, 0usize);
        for &x in coeffs {
            if x >= modulus {
                return Err("noncanonical fold".into());
            }
            acc |= x << used;
            used += bits;
            while used >= 8 {
                out.push(acc as u8);
                acc >>= 8;
                used -= 8;
            }
        }
        Ok(out)
    }
    pub fn unpack(self, data: &[u8]) -> Result<Vec<u64>, String> {
        if data.len() != self.bytes() {
            return Err("wrong folded length".into());
        }
        let (bits, modulus) = if self.is_vetkd() {
            (52, qtn_zk::Q_VETKD)
        } else {
            (23, qtn_zk::Q_MLDSA)
        };
        let mut out = Vec::with_capacity(self.bytes() * 8 / bits);
        let (mut acc, mut used) = (0u64, 0usize);
        for &byte in data {
            acc |= u64::from(byte) << used;
            used += 8;
            if used >= bits {
                let x = acc & ((1u64 << bits) - 1);
                if x >= modulus {
                    return Err("noncanonical fold".into());
                }
                out.push(x);
                acc >>= bits;
                used -= bits;
            }
        }
        Ok(out)
    }

    pub fn bytes(self) -> usize {
        match self {
            Self::Ica => 176_640,
            Self::Root => 220_800,
            Self::VetKd => 1_597_440,
            // `MASKS(6) * degree * 1280 * 23 / 8 = degree * 22_080`.
            Self::DynamicMlDsa { degree, .. } => (degree as usize) * 22_080,
            // `MASKS(6) * degree * 5120 * 52 / 8 = degree * 199_680`.
            Self::DynamicVetKd { degree } => (degree as usize) * 199_680,
        }
    }
}
use qtn_core::p2p_node::{sign_threshold_vote, verify_threshold_vote};
use qtn_zk::{
    delivery::Tree,
    threshold::{hash, Hash},
};
use serde_bytes::ByteArray;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fragment {
    pub version: u8,
    pub session: ByteArray<32>,
    pub sender: u32,
    pub receiver: u32,
    pub kind: u8,
    pub index: u8,
    pub count: u8,
    pub total: u32,
    pub root: ByteArray<32>,
    pub path: Vec<ByteArray<32>>,
    pub payload: ByteBuf,
    pub signature: ByteBuf,
}
impl Fragment {
    fn digest(&self) -> Result<Hash, String> {
        hash(
            "OfflineFragment",
            &(
                self.version,
                7u8,
                self.session,
                self.sender,
                self.receiver,
                self.kind,
                self.index,
                self.count,
                self.total,
                self.root,
                &self.path,
                &self.payload,
            ),
        )
    }
    pub fn split(
        session: Hash,
        sender: u32,
        receiver: u32,
        kind: FoldedDeal,
        bytes: &[u8],
        sk: &[u8; 4032],
    ) -> Result<Vec<Self>, String> {
        let max_node = qtn_zk::poseidon::MAX_HEADER_NODE_ID;
        if bytes.len() != kind.bytes()
            || !(1..=max_node).contains(&sender)
            || !(1..=max_node).contains(&receiver)
            || session == [0; 32]
        {
            return Err("bad offline object".into());
        }
        let parts: Vec<_> = bytes.chunks(FRAGMENT_BYTES).map(|x| x.to_vec()).collect();
        let tree = Tree::new("OfflineFragments", &parts)?;
        let count = parts.len() as u8;
        let mut out = Vec::new();
        for (i, p) in parts.into_iter().enumerate() {
            let mut f = Self {
                version: 21,
                session: ByteArray::new(session),
                sender,
                receiver,
                kind: kind.kind_tag(),
                index: i as u8,
                count,
                total: bytes.len() as u32,
                root: tree.root(),
                path: tree.path(i)?,
                payload: ByteBuf::from(p),
                signature: ByteBuf::new(),
            };
            f.signature = sign_threshold_vote(sender, "OfflineFragment", &f.digest()?, sk)?;
            out.push(f);
        }
        Ok(out)
    }
}
pub struct Assembly {
    session: Hash,
    sender: u32,
    receiver: u32,
    kind: FoldedDeal,
    root: Hash,
    parts: Vec<Option<ByteBuf>>,
    started: std::time::Instant,
    timeout: std::time::Duration,
}
impl Assembly {
    pub fn new(
        session: Hash,
        sender: u32,
        receiver: u32,
        kind: FoldedDeal,
        root: Hash,
        timeout: std::time::Duration,
    ) -> Result<Self, String> {
        let max_node = qtn_zk::poseidon::MAX_HEADER_NODE_ID;
        if session == [0; 32]
            || !(1..=max_node).contains(&sender)
            || !(1..=max_node).contains(&receiver)
            || root == [0; 32]
            || timeout.is_zero()
        {
            return Err("invalid fragment session".into());
        }
        Ok(Self {
            session,
            sender,
            receiver,
            kind,
            root,
            parts: vec![None; kind.bytes().div_ceil(FRAGMENT_BYTES)],
            started: std::time::Instant::now(),
            timeout,
        })
    }
    pub fn accept(&mut self, bytes: &[u8], pk: &[u8; 1952]) -> Result<bool, String> {
        if bytes.len() > FRAGMENT_BYTES + 8192 || self.started.elapsed() > self.timeout {
            return Err("fragment too large or expired".into());
        }
        let (part, rest) =
            postcard::take_from_bytes::<Fragment>(bytes).map_err(|e| e.to_string())?;
        let i = part.index as usize;
        if !rest.is_empty()
            || postcard::to_allocvec(&part).map_err(|e| e.to_string())? != bytes
            || part.version != 21
            || *part.session != self.session
            || *part.root != self.root
            || part.sender != self.sender
            || part.receiver != self.receiver
            || part.kind != self.kind.kind_tag()
            || part.count as usize != self.parts.len()
            || i >= self.parts.len()
            || part.total as usize != self.kind.bytes()
            || part.payload.len() != (self.kind.bytes() - i * FRAGMENT_BYTES).min(FRAGMENT_BYTES)
        {
            return Err("invalid fragment envelope".into());
        }
        Tree::verify(
            "OfflineFragments",
            part.root,
            i,
            self.parts.len(),
            &part.payload,
            &part.path,
        )?;
        verify_threshold_vote(
            self.sender,
            "OfflineFragment",
            &part.digest()?,
            &part.signature,
            pk,
        )?;
        if self.parts[i].as_ref().is_some_and(|p| *p != part.payload) {
            return Err("conflicting fragment".into());
        }
        self.parts[i] = Some(part.payload);
        Ok(self.parts.iter().all(Option::is_some))
    }
    pub fn finish(self) -> Result<Vec<u8>, String> {
        if self.started.elapsed() > self.timeout || self.parts.iter().any(Option::is_none) {
            return Err("expired or incomplete object".into());
        }
        let parts: Vec<_> = self
            .parts
            .into_iter()
            .flatten()
            .map(ByteBuf::into_vec)
            .collect();
        if *Tree::new("OfflineFragments", &parts)?.root() != self.root {
            return Err("object root mismatch".into());
        }
        Ok(parts.concat())
    }
}

#[test]
fn fragments_are_bounded_order_independent_and_never_zero_filled() {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[2; 32]);
    let key = pk.into_bytes();
    let kind = FoldedDeal::VetKd;
    let bytes = vec![29; kind.bytes()];
    let parts = Fragment::split([7; 32], 5, 2, kind, &bytes, &sk.into_bytes()).unwrap();
    assert_eq!(parts.len(), 7);
    let mut a = Assembly::new(
        [7; 32],
        5,
        2,
        kind,
        *parts[0].root,
        std::time::Duration::from_secs(15),
    )
    .unwrap();
    assert!(Assembly::new(
        [0; 32],
        5,
        2,
        kind,
        *parts[0].root,
        std::time::Duration::from_secs(1)
    )
    .is_err());
    let mut bad = parts[0].clone();
    bad.payload[3] ^= 1;
    assert!(a
        .accept(&postcard::to_allocvec(&bad).unwrap(), &key)
        .is_err());
    assert!(!a
        .accept(&postcard::to_allocvec(&parts[1]).unwrap(), &key)
        .unwrap());
    for f in parts.iter().rev() {
        let packet = postcard::to_allocvec(f).unwrap();
        assert!(packet.len() < MAX_MPC_WIRE_FRAME_BYTES);
        a.accept(&packet, &key).unwrap();
    }
    assert_eq!(a.finish().unwrap(), bytes);
}

#[test]
fn wire_enforces_canonical_endpoints() {
    let msg = |from_node, to_node| MpcOfflineWireMessage::DkgShareContribution {
        ceremony_id: 1,
        key_slot_tag: 2,
        epoch: 1,
        from_node,
        to_node,
        round: 1,
        payload: ByteBuf::new(),
    };
    let decode = MpcOfflineWireMessage::decode_wire;
    let mut bytes = msg(1, 2).encode_wire().unwrap();
    assert_eq!(decode(&bytes).unwrap(), msg(1, 2));
    bytes.splice(..1, [0x80, 0]);
    assert!(decode(&bytes).is_err());
    for m in [msg(0, 2), msg(1, 0)] {
        assert!(decode(&m.encode_wire().unwrap()).is_err());
    }
}

#[test]
fn folds_are_exactly_packed_and_canonical() {
    for kind in [FoldedDeal::Root, FoldedDeal::Ica, FoldedDeal::VetKd] {
        let bits = if kind == FoldedDeal::VetKd { 52 } else { 23 };
        let xs = (0..kind.bytes() * 8 / bits)
            .map(|i| (i as u64 * 17) % qtn_zk::Q_MLDSA)
            .collect::<Vec<_>>();
        let bytes = kind.pack(&xs).unwrap();
        assert_eq!(kind.unpack(&bytes).unwrap(), xs);
        assert!(kind.unpack(&vec![255; kind.bytes()]).is_err());
        assert!(Assembly::new(
            [1; 32],
            1,
            2,
            kind,
            [0; 32],
            std::time::Duration::from_secs(1)
        )
        .is_err());
    }
}
