//! Isolated Encrypted Local Vault & Commonware Fixed-Frame Nonce WAL for Standalone `qtn-signer`
//! L2 Threshold & `PQ-vetKD` Replicas (`RFC-001` §4.2 & `RFC-002` §6).
//!
//! - **Zero Master Seed**: Never reads or holds `devnet_keys.cbor` or any peer's secret share.
//! - Stores strictly THIS replica's own `ML-DSA-65` identity seed, FIPS 203 `ML-KEM-768`
//!   decapsulation key, current epoch threshold share + Pedersen blind + Poseidon2 blinding salt
//!   `rho_i^(e)`, and this replica's own pairwise PRF seeds.
//! - Encrypts the canonical CBOR vault payload with `ChaCha20-Poly1305` keyed via a hardened
//!   Argon2id KDF (unique 16-byte random salt, 12-byte random nonce,
//!   header bound as AEAD AAD) and persists it inside Commonware [`Metadata`] (dual-blob ping-pong
//!   + `CRC32`), ensuring power-loss atomic epoch rotations (`rotate_epoch`) with strict `Drop`
//!   zeroization of retired shares.
//! - Replaces raw `std::fs::OpenOptions` text files with Commonware's fixed-size append-only WAL
//!   [`fixed::Journal<E, ConsumedNonceFrame>`](commonware_storage::journal::contiguous::fixed::Journal) (`128 B` logical frame packed inside `PageCache`
//!   pages with page-level `CRC32`), requiring `append` + `sync` BEFORE releasing any partial
//!   signature or `PQ-vetKD` share and integrating seamlessly with `commonware_runtime::deterministic`
//!   + `storage::faulty` torn-write chaos tests (`RFC-002 §6 & §8.3`).

use bytes::BufMut;
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, Write};
use commonware_runtime::{buffer::paged::CacheRef, ReadOptions};
use commonware_storage::{
    journal::contiguous::{
        fixed::{Config as FixedJournalConfig, Journal as FixedJournal},
        Contiguous as _,
    },
    metadata::{Config as MetadataConfig, Metadata},
    Context as StorageContext,
};
use commonware_utils::{sequence::prefixed_u64::U64, NZU16, NZU64, NZUsize};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use futures::{pin_mut, StreamExt};
use qtn_core::{
    committee::ThresholdKeySlot,
    ring::{os_seeded_rng, Poly, L},
    shamir::{NodeId, PairwisePrfBook},
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

#[path = "signer_material.rs"]
mod material;
#[path = "signer_vetkd_slots.rs"]
mod slots;
#[path = "signer_vetkd_masters.rs"]
mod masters;

const VAULT_MAGIC: &[u8; 8] = b"QTNVLT21";
const VAULT_FORMAT_VERSION: u16 = 26;
const VAULT_HEADER_LEN: usize = 8 + 2 + 16 + 12; // magic + version + salt + nonce = 38 B
pub const VAULT_KDF_ROUNDS: u32 = 100_000;
/// Production RFC 9106 Argon2id memory parameter (`65,536 KiB` = `64 MiB`, `X-03`).
pub const VAULT_ARGON2_M_COST_KIB: u32 = 65_536;
/// Production RFC 9106 Argon2id time cost (`3` passes over 64 MiB memory, `X-03`).
pub const VAULT_ARGON2_T_COST: u32 = 3;
/// Production RFC 9106 Argon2id parallelism (`1` lane, deterministic memory footprint).
pub const VAULT_ARGON2_P_COST: u32 = 1;
const MAX_ENCRYPTED_VAULT_BYTES: usize = 32 * 1024 * 1024;
const VAULT_BLOB_META_KEY_PREFIX: u8 = 0;
/// Metadata key prefix for persisted [`VetKdDerivedBinding`] records (`V02`, disjoint from `0..=80`).
const VETKD_DERIVED_BINDING_PREFIX: u8 = 120;

/// Persistent binding written atomically to `vault_meta` when an optimistic `PQ-vetKD` share is
/// derived (`V02`), preventing post-restart dispute replay under a forged `delta_z_packed`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdDerivedBinding {
    #[cbor(key = 1)]
    pub decision: ByteArray<32>,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub session_id: u64,
    #[cbor(key = 4)]
    pub slot_id: u64,
    #[cbor(key = 5)]
    pub delta_z_digest: ByteArray<32>,
    #[cbor(key = 6)]
    pub transcript_digest: ByteArray<32>,
    #[cbor(key = 7)]
    pub output_digest: ByteArray<32>,
    #[cbor(key = 8)]
    pub retain_through: u64,
    #[cbor(key = 9)]
    pub path: Option<qtn_core::pq_vetkd::protocol::DeliveryPath>,
}

/// Sentinel `sub_slot` written by [`IsolatedSignerVault::consume_bundle`] to tombstone an entire
/// `bundle_id` (blocking every `sub_slot` of that bundle across restarts and epochs).
pub const WHOLE_BUNDLE_SUB_SLOT: u32 = u32::MAX;

/// Discriminator for [`ConsumedNonceFrame::kind`] (`RFC-002 §6`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NonceTombstoneKind {
    /// Consumed FIPS 204 `ML-DSA-65` pre-signing nonce bundle / slot (`kind = 1`).
    MlDsaBundleSlot = 1,
    /// Consumed `PQ-vetKD` threshold derivation session (`kind = 2`).
    VetKdSession = 2,
    OfflineFreeze = 3,
    Reserve = 4,
    ConsumeSlots = 5,
    Decision = 6,
    Material = 7,
    OpenWinner = 8,
    Close = 9,
    Ready = 10,
    // 11 and 12 retired. Unfinalized candidate votes are not exclusive.
    OfflineStart = 13,
    Prepare = 14,
    GenesisApproval = 15,
    SenderAdvance = 16,
}

impl NonceTombstoneKind {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(raw: u8) -> Result<Self, CodecError> {
        match raw {
            1 => Ok(Self::MlDsaBundleSlot),
            2 => Ok(Self::VetKdSession),
            3 => Ok(Self::OfflineFreeze),
            4 => Ok(Self::Reserve),
            5 => Ok(Self::ConsumeSlots),
            6 => Ok(Self::Decision),
            7 => Ok(Self::Material),
            8 => Ok(Self::OpenWinner),
            9 => Ok(Self::Close),
            10 => Ok(Self::Ready),
            13 => Ok(Self::OfflineStart),
            14 => Ok(Self::Prepare),
            15 => Ok(Self::GenesisApproval),
            16 => Ok(Self::SenderAdvance),
            _ => Err(CodecError::Invalid(
                "NonceTombstoneKind",
                "unknown protocol 21 WAL kind",
            )),
        }
    }
}

pub const fn slot_to_u8(slot: ThresholdKeySlot) -> u8 {
    slot.tag_byte()
}

pub const fn slot_from_u8(raw: u8) -> Result<ThresholdKeySlot, CodecError> {
    match raw {
        1 => Ok(ThresholdKeySlot::Root),
        2 => Ok(ThresholdKeySlot::Ica),
        3 => Ok(ThresholdKeySlot::VetKd),
        _ => Err(CodecError::Invalid(
            "ThresholdKeySlot",
            "unknown protocol 21 key slot",
        )),
    }
}

pub const ALL_SLOTS: u32 = (1 << (qtn_zk::threshold::SLOTS as u32)) - 1;

/// Protocol 21 fixed journal record. Integer fields are big endian. Version,
/// flags and reserved bytes are implicit constants in the in-memory type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConsumedNonceFrame {
    pub kind: NonceTombstoneKind,
    pub key_slot: ThresholdKeySlot,
    pub epoch: u64,
    pub primary_id: u64,
    pub sub_slot: u32,
    pub bitmap: u32,
    pub key_id: [u8; 32],
    pub request_digest: [u8; 32],
    pub binding_digest: [u8; 32],
}
impl ConsumedNonceFrame {
    /// Isolated development tombstone. Live reservations use full digests.
    pub fn mldsa_bundle_slot(
        key_slot: ThresholdKeySlot,
        epoch: u64,
        primary_id: u64,
        sub_slot: u32,
        tag: [u8; 7],
    ) -> Self {
        let bitmap = if sub_slot == WHOLE_BUNDLE_SUB_SLOT {
            ALL_SLOTS
        } else {
            1u32.checked_shl(sub_slot).unwrap_or(0)
        };
        Self {
            kind: NonceTombstoneKind::MlDsaBundleSlot,
            key_slot,
            epoch,
            primary_id,
            sub_slot,
            bitmap,
            key_id: [0; 32],
            request_digest: [0; 32],
            binding_digest: Sha3_256::digest(tag).into(),
        }
    }
    pub fn vetkd_session(
        key_slot: ThresholdKeySlot,
        epoch: u64,
        primary_id: u64,
        tag: [u8; 7],
    ) -> Self {
        Self {
            kind: NonceTombstoneKind::VetKdSession,
            bitmap: 0,
            ..Self::mldsa_bundle_slot(key_slot, epoch, primary_id, 0, tag)
        }
    }
    fn canonical(&self) -> bool {
        use NonceTombstoneKind::*;
        if self.kind != VetKdSession && self.bitmap & !ALL_SLOTS != 0 {
            return false;
        }
        match self.kind {
            MlDsaBundleSlot => {
                self.key_id == [0; 32]
                    && self.request_digest == [0; 32]
                    && (if self.sub_slot == WHOLE_BUNDLE_SUB_SLOT {
                        self.bitmap == ALL_SLOTS
                    } else {
                        (self.sub_slot as usize) < qtn_zk::threshold::SLOTS
                            && self.bitmap == 1 << self.sub_slot
                    })
            }
            VetKdSession => {
                if self.key_id == [0; 32] {
                    self.bitmap == 0 && self.sub_slot == 0 && self.request_digest == [0; 32]
                } else {
                    self.key_slot == ThresholdKeySlot::VetKd
                        && (1..=qtn_core::threshold::MASTER_LIMIT)
                            .contains(&u64::from(self.sub_slot))
                        && u64::from(self.bitmap) < qtn_core::threshold::MASTER_LIMIT
                        && self.primary_id >> 56 < 5
                        && self.primary_id & ((1 << 56) - 1) != 0
                }
            }
            GenesisApproval => {
                self.epoch == 1 && self.primary_id == 1 && self.bitmap == 0 && self.sub_slot == 0
            }
            SenderAdvance => {
                self.key_slot != ThresholdKeySlot::VetKd
                    && (self.sub_slot as usize) + 1 < qtn_zk::threshold::SLOTS
                    && self.bitmap != 0
            }
            OfflineStart | OfflineFreeze => {
                self.primary_id != 0 && self.bitmap == 0 && self.sub_slot == 0
            }
            Prepare => {
                self.key_slot != ThresholdKeySlot::VetKd
                    && self.primary_id > 0
                    && self.bitmap == 0
                    && (self.sub_slot as usize) < qtn_zk::threshold::SLOTS
            }
            Material => self.bitmap == 0,
            Ready => {
                // `S03`: `bitmap` stores the exact sender `NodeId` (`1..=MAX_HEADER_NODE_ID = 65_535`)
                // directly so rotated/sparse committees with `NodeId > 16` persist and recover cleanly.
                self.bitmap >= 1
                    && self.bitmap <= qtn_zk::poseidon::MAX_HEADER_NODE_ID
                    && (self.sub_slot as usize) < qtn_zk::threshold::SLOTS
                    && self.key_slot != ThresholdKeySlot::VetKd
            }
            Reserve => self.sub_slot == 0 && self.bitmap == 0,
            Decision | ConsumeSlots | OpenWinner => {
                self.bitmap != 0 && (self.sub_slot as usize) < qtn_zk::threshold::SLOTS
            }
            Close => self.bitmap == ALL_SLOTS,
        }
    }
}
impl FixedSize for ConsumedNonceFrame {
    const SIZE: usize = 128;
}
impl Write for ConsumedNonceFrame {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(&[21, self.kind.to_u8(), slot_to_u8(self.key_slot), 0]);
        self.epoch.write(buf);
        self.primary_id.write(buf);
        self.sub_slot.write(buf);
        self.bitmap.write(buf);
        buf.put_u32(0);
        buf.put_slice(&self.key_id);
        buf.put_slice(&self.request_digest);
        buf.put_slice(&self.binding_digest);
    }
}
impl Read for ConsumedNonceFrame {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < Self::SIZE {
            return Err(CodecError::EndOfBuffer);
        }
        if buf.get_u8() != 21 {
            return Err(CodecError::Invalid("WAL", "unsupported version"));
        }
        let kind = NonceTombstoneKind::from_u8(buf.get_u8())?;
        let key_slot = slot_from_u8(buf.get_u8())?;
        if buf.get_u8() != 0 {
            return Err(CodecError::Invalid("WAL", "unknown flags"));
        }
        let mut frame = Self {
            kind,
            key_slot,
            epoch: buf.get_u64(),
            primary_id: buf.get_u64(),
            sub_slot: buf.get_u32(),
            bitmap: buf.get_u32(),
            key_id: [0; 32],
            request_digest: [0; 32],
            binding_digest: [0; 32],
        };
        if buf.get_u32() != 0 {
            return Err(CodecError::Invalid("WAL", "nonzero reserved bytes"));
        }
        buf.copy_to_slice(&mut frame.key_id);
        buf.copy_to_slice(&mut frame.request_digest);
        buf.copy_to_slice(&mut frame.binding_digest);
        if !frame.canonical() {
            return Err(CodecError::Invalid("WAL", "noncanonical frame"));
        }
        Ok(frame)
    }
}

type ReservationKey = (ThresholdKeySlot, [u8; 32], u64, u64);
#[derive(Clone, Default)]
struct JournalIndex {
    reservations: BTreeMap<ReservationKey, ConsumedNonceFrame>,
    approvals: BTreeMap<(NonceTombstoneKind, ReservationKey, u32), ConsumedNonceFrame>,
    started: BTreeMap<(ThresholdKeySlot, [u8; 32], u64), u64>,
    frozen: BTreeSet<ReservationKey>,
    ready: BTreeMap<(ReservationKey, u32), BTreeMap<u32, [u8; 32]>>,
    materials: BTreeSet<(ThresholdKeySlot, [u8; 32], u64, [u8; 32])>,
    derived: BTreeMap<([u8; 32], u64), ConsumedNonceFrame>,
    uses: BTreeSet<([u8; 32], u32)>,
    epoch_slots: BTreeSet<([u8; 32], u64, u32)>,
}
impl JournalIndex {
    fn accept(&mut self, f: ConsumedNonceFrame) -> Result<(), String> {
        use NonceTombstoneKind::*;
        if !f.canonical()
            || f.key_id == [0; 32]
            || f.request_digest == [0; 32]
            || f.binding_digest == [0; 32]
            || f.epoch == 0
        {
            return Err("invalid scoped tombstone".into());
        }
        let k = (f.key_slot, f.key_id, f.epoch, f.primary_id);
        let ok = match f.kind {
            GenesisApproval | Prepare => {
                if let std::collections::btree_map::Entry::Vacant(v) =
                    self.approvals.entry((f.kind, k, f.sub_slot))
                {
                    v.insert(f);
                    true
                } else {
                    false
                }
            }
            OfflineStart => {
                let last = self
                    .started
                    .entry((f.key_slot, f.key_id, f.epoch))
                    .or_default();
                if f.primary_id <= *last {
                    false
                } else {
                    *last = f.primary_id;
                    true
                }
            }
            OfflineFreeze => self.frozen.insert(k),
            Ready => {
                let entries = self.ready.entry((k, f.sub_slot)).or_default();
                let sender = f.bitmap;
                if let std::collections::btree_map::Entry::Vacant(v) = entries.entry(sender) {
                    v.insert(f.binding_digest);
                    true
                } else {
                    false
                }
            }
            Material => self
                .materials
                .insert((f.key_slot, f.key_id, f.epoch, f.binding_digest)),
            VetKdSession => {
                // The per-master use index never resets. The slot number resets at rotation.
                let slot_id = f.bitmap;
                if self.derived.contains_key(&(f.key_id, f.primary_id))
                    || self.uses.contains(&(f.key_id, f.sub_slot))
                    || self.epoch_slots.contains(&(f.key_id, f.epoch, slot_id))
                {
                    false
                } else {
                    self.derived.insert((f.key_id, f.primary_id), f);
                    self.uses.insert((f.key_id, f.sub_slot));
                    self.epoch_slots.insert((f.key_id, f.epoch, slot_id));
                    true
                }
            }
            Reserve
                if f.key_slot != ThresholdKeySlot::VetKd && !self.reservations.contains_key(&k) =>
            {
                self.reservations.insert(k, f);
                true
            }
            ConsumeSlots | Decision | SenderAdvance | OpenWinner | Close => {
                let last = self.reservations.get_mut(&k).ok_or("unreserved bundle")?;
                if last.request_digest != f.request_digest || last.kind == Close {
                    return Err("closed or conflicting reservation".into());
                }
                let valid = match f.kind {
                    ConsumeSlots => {
                        (last.kind == Reserve && f.sub_slot == 0
                            || matches!(last.kind, Decision | SenderAdvance)
                                && f.sub_slot == last.sub_slot + 1)
                            && f.bitmap != last.bitmap
                            && f.bitmap & last.bitmap == last.bitmap
                            && f.bitmap & (f.bitmap + 1) == 0
                    }
                    Decision | SenderAdvance => {
                        last.kind == ConsumeSlots
                            && last.sub_slot == f.sub_slot
                            && last.bitmap == f.bitmap
                    }
                    OpenWinner => {
                        last.kind == Decision
                            && last.sub_slot == f.sub_slot
                            && last.bitmap == f.bitmap
                    }
                    Close => true,
                    _ => false,
                };
                if valid {
                    *last = f;
                }
                valid
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err("replayed or out-of-order WAL transition".into())
        }
    }
    fn retire(&mut self) {
        for f in self.reservations.values_mut() {
            f.kind = NonceTombstoneKind::Close;
            f.bitmap = ALL_SLOTS;
        }
    }
}

/// Plaintext payload encrypted inside the `qtn-signer` vault (strictly zeroized on drop; `Debug`
/// redacts every secret field).
#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct SignerVaultData {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub key_slot: ThresholdKeySlot,
    #[cbor(key = 3)]
    pub epoch: u64,
    /// Persistent `ML-DSA-65` identity seed (`32 B`) for `COSE_Sign1` and P2P PQ-mTLS.
    #[cbor(key = 4)]
    pub auth_sk_seed: ByteArray<32>,
    /// Persistent FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
    #[cbor(key = 5)]
    pub kem_ek: ByteBuf,
    /// Persistent FIPS 203 `ML-KEM-768` decapsulation key (`2,400 B`).
    #[cbor(key = 6)]
    pub kem_dk: ByteBuf,
    /// Current epoch canonical `ML-DSA-65` share coefficients (`1,280` mod `q` for `Root`/`Ica`;
    /// strictly empty for `VetKd`).
    #[cbor(key = 7)]
    pub share_coeffs: Vec<u64>,
    /// Optional legacy blinding vector coefficients (strictly empty for `VetKd`).
    #[cbor(key = 8)]
    pub blind_coeffs: Vec<u64>,
    /// Private 32-byte blinding salt `rho_i^(e)` opening on-chain Poseidon2 commitment `C_i^(e)`.
    #[cbor(key = 9)]
    pub share_salt: ByteArray<32>,
    /// Only THIS replica's shared pairwise PRF seeds (`peer_id -> 32 B seed`).
    #[cbor(key = 10)]
    pub pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 11)]
    pub offline: Option<crate::ceremony_net::StoredKey>,
    /// Compact Module-MP12 `PQ-vetKD` V3 vault payload (`ByteBuf`, encrypted slot records live separately).
    #[cbor(key = 12)]
    pub vetkd_mp12_payload: Option<ByteBuf>,
}

impl std::fmt::Debug for SignerVaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerVaultData")
            .field("node_id", &self.node_id)
            .field("key_slot", &self.key_slot)
            .field("epoch", &self.epoch)
            .field("share_coeffs_len", &self.share_coeffs.len())
            .field(
                "vetkd_mp12_payload_len",
                &self.vetkd_mp12_payload.as_ref().map_or(0, |b| b.len()),
            )
            .field(
                "pairwise_peers",
                &self.pairwise_seeds.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for SignerVaultData {
    fn drop(&mut self) {
        (*self.auth_sk_seed).zeroize();
        self.kem_dk.as_mut().zeroize();
        self.share_coeffs.zeroize();
        self.blind_coeffs.zeroize();
        (*self.share_salt).zeroize();
        if let Some(ref mut buf) = self.vetkd_mp12_payload {
            buf.as_mut().zeroize();
        }
        for seed in self.pairwise_seeds.values_mut() {
            (**seed).zeroize();
        }
    }
}

impl SignerVaultData {
    /// Generates a fresh standalone `qtn-signer` vault identity (independent `ML-DSA-65` +
    /// `ML-KEM-768` keypairs) with zero reliance on any shared genesis seed.
    pub fn generate_fresh(
        node_id: NodeId,
        key_slot: ThresholdKeySlot,
        epoch: u64,
        share_coeffs: Vec<u64>,
        blind_coeffs: Vec<u64>,
        pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
    ) -> Self {
        let mut rng = os_seeded_rng();
        let mut auth_seed = Zeroizing::new([0u8; 32]);
        let mut kem_d = Zeroizing::new([0u8; 32]);
        let mut kem_z = Zeroizing::new([0u8; 32]);
        let mut share_salt = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *auth_seed);
        rng.fill(&mut *kem_d);
        rng.fill(&mut *kem_z);
        rng.fill(&mut *share_salt);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*kem_d, *kem_z);
        Self {
            node_id,
            key_slot,
            epoch,
            auth_sk_seed: ByteArray::new(*auth_seed),
            kem_ek: ByteBuf::from(ek.into_bytes().to_vec()),
            kem_dk: ByteBuf::from(dk.into_bytes().to_vec()),
            share_coeffs,
            blind_coeffs,
            offline: None,
            share_salt: ByteArray::new(*share_salt),
            pairwise_seeds: pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
            vetkd_mp12_payload: None,
        }
    }

    /// Generates a fresh `ThresholdKeySlot::VetKd` vault holding a compact binary
    /// Module-MP12 `vetkd_mp12_payload`.
    pub fn generate_fresh_vetkd(
        node_id: NodeId,
        epoch: u64,
        mut vetkd_payload: Zeroizing<Vec<u8>>,
        pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
    ) -> Self {
        let mut data = Self::generate_fresh(
            node_id,
            ThresholdKeySlot::VetKd,
            epoch,
            Vec::new(),
            Vec::new(),
            pairwise_seeds,
        );
        if !vetkd_payload.is_empty() {
            data.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *vetkd_payload)));
        }
        data
    }

    /// Returns `true` iff this vault holds active provisioned secret share material.
    pub fn has_active_share(&self) -> bool {
        match self.key_slot {
            ThresholdKeySlot::VetKd => self
                .vetkd_mp12_payload
                .as_ref()
                .is_some_and(|b| !b.is_empty()),
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => !self.share_coeffs.is_empty(),
        }
    }

    /// Enforces current share semantics and algebraically verifies `VetKd` vault openings (`Z07`, `V14`).
    pub fn validate_share_semantics(&self) -> Result<(), String> {
        match self.key_slot {
            ThresholdKeySlot::VetKd => {
                if !self.share_coeffs.is_empty() || !self.blind_coeffs.is_empty() {
                    return Err(
                        "VAULT_CORRUPT: VetKd vault must not contain legacy u64 share_coeffs/blind_coeffs"
                            .into(),
                    );
                }
                if let Some(ref raw) = self.vetkd_mp12_payload {
                    if raw.is_empty() {
                        return Err("VAULT_CORRUPT: empty VetKd MP12 payload".into());
                    }
                    let _ = qtn_core::committee::compute_vetkd_vault_bytes_share_commitment(
                        self.epoch,
                        self.node_id,
                        raw,
                    )?;
                }
                Ok(())
            }
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                if self.vetkd_mp12_payload.is_some() {
                    return Err(
                        "VAULT_CORRUPT: ML-DSA-65 vault must not contain VetKd MP12 payload".into(),
                    );
                }
                if !self.share_coeffs.is_empty() {
                    if self.share_coeffs.len() != qtn_zk::MLDSA_COEFFS {
                        return Err(format!(
                            "VAULT_CORRUPT: expected {} ML-DSA-65 share coeffs, got {}",
                            qtn_zk::MLDSA_COEFFS,
                            self.share_coeffs.len()
                        ));
                    }
                    if self.share_coeffs.iter().any(|&c| c >= qtn_zk::Q_MLDSA) {
                        return Err("VAULT_CORRUPT: non-canonical ML-DSA-65 share coeff".into());
                    }
                }
                Ok(())
            }
        }
    }

    /// Computes and verifies this vault's active Poseidon2 share/anchor commitment `C_i^(e)`
    /// across both `ML-DSA-65` (`Root`/`Ica`) and Module-MP12 `VetKd` (`Z07`, `V13`, `V14`).
    pub fn active_share_commitment(&self) -> Result<[u8; 32], String> {
        match self.key_slot {
            ThresholdKeySlot::VetKd => {
                if !self.share_coeffs.is_empty() || !self.blind_coeffs.is_empty() {
                    return Err("legacy vetKD vault share".into());
                }
                let raw = self
                    .vetkd_mp12_payload
                    .as_ref()
                    .ok_or_else(|| "UNPROVISIONED_VETKD_VAULT_SHARE".to_string())?;
                qtn_core::committee::compute_vetkd_vault_bytes_share_commitment(
                    self.epoch,
                    self.node_id,
                    raw,
                )
            }
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                self.validate_share_semantics()?;
                qtn_zk::compute_share_commitment(
                    self.key_slot.tag_byte(),
                    self.key_slot.share_profile(),
                    self.epoch,
                    self.node_id,
                    &self.share_coeffs,
                    &self.share_salt,
                )
            }
        }
    }

    /// Reconstructs this replica's `ML-DSA-65` `[Poly; L]` secret share from `share_coeffs`.
    pub fn mldsa_s1_share(&self) -> Result<[Poly; L], String> {
        qtn_core::committee::mldsa_share_from_u64(&self.share_coeffs)
    }

    /// Reconstructs this replica's [`PairwisePrfBook`] from its local `pairwise_seeds`.
    pub fn pairwise_prf_book(&self) -> PairwisePrfBook {
        PairwisePrfBook {
            peer_seeds: self
                .pairwise_seeds
                .iter()
                .map(|(&id, s)| (id, **s))
                .collect(),
        }
    }
}

fn derive_vault_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    kdf_rounds: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if kdf_rounds == 0 {
        return Err("VAULT_KDF_INVALID: kdf_rounds must be >= 1".into());
    }
    let (m_cost_kib, t_cost, p_cost) = if kdf_rounds >= VAULT_KDF_ROUNDS {
        (
            VAULT_ARGON2_M_COST_KIB,
            VAULT_ARGON2_T_COST,
            VAULT_ARGON2_P_COST,
        )
    } else {
        // Lightweight deterministic test profile (`256 KiB`, `1` pass) used exclusively when
        // tests call `create_with_rounds(..., < 100_000)` under the 16 GB RAM host guardrail.
        (256u32, 1u32, 1u32)
    };
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| format!("VAULT_KDF_PARAMS_INVALID: {e}"))?;
    let mut domain_salt = Zeroizing::new([0u8; 32]);
    let mut h = Sha3_256::new();
    h.update(b"QTN-SIGNER-VAULT-ARGON2ID-V24|");
    h.update(VAULT_FORMAT_VERSION.to_be_bytes());
    h.update(m_cost_kib.to_be_bytes());
    h.update(t_cost.to_be_bytes());
    h.update(p_cost.to_be_bytes());
    h.update(salt);
    domain_salt.copy_from_slice(&h.finalize());

    let mut out_key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, domain_salt.as_slice(), &mut *out_key)
        .map_err(|e| format!("VAULT_ARGON2ID_FAILED: {e}"))?;
    Ok(out_key)
}

/// Encrypts `data` into the canonical `QTNVLT21` wire format with fresh random salt & nonce.
pub fn encrypt_vault_bytes(
    data: &SignerVaultData,
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    data.validate_share_semantics()?;
    let mut rng = os_seeded_rng();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt);
    rng.fill(&mut nonce_bytes);

    let mut header = Vec::with_capacity(VAULT_HEADER_LEN);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let plaintext = Zeroizing::new(
        cbor2::to_canonical_vec(data).map_err(|e| format!("vault CBOR encode failed: {e}"))?,
    );
    if plaintext.len() > MAX_ENCRYPTED_VAULT_BYTES - VAULT_HEADER_LEN - 16 {
        return Err("vault exceeds recoverable metadata limit".into());
    }
    let key = derive_vault_key(passphrase, &salt, kdf_rounds)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| "vault AEAD key init failed".to_string())?;
    let ciphertext = cipher
        .encrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| "vault AEAD encryption failed".to_string())?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates `QTNVLT21` ciphertext bytes using `passphrase`.
pub fn decrypt_vault_bytes(
    raw: &[u8],
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<SignerVaultData, String> {
    if raw.len() < VAULT_HEADER_LEN + 16 || raw.len() > MAX_ENCRYPTED_VAULT_BYTES {
        return Err("VAULT_CORRUPT: payload shorter than header + AEAD tag".into());
    }
    if &raw[..8] != VAULT_MAGIC {
        return Err("VAULT_CORRUPT: invalid magic header".into());
    }
    let ver = u16::from_be_bytes([raw[8], raw[9]]);
    if ver != VAULT_FORMAT_VERSION {
        return Err(format!("VAULT_UNSUPPORTED_VERSION: {ver}"));
    }
    let salt: [u8; 16] = raw[10..26].try_into().unwrap();
    let nonce_bytes: [u8; 12] = raw[26..38].try_into().unwrap();
    let header = &raw[..VAULT_HEADER_LEN];
    let ciphertext = &raw[VAULT_HEADER_LEN..];

    let key = derive_vault_key(passphrase, &salt, kdf_rounds)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| "vault AEAD key init failed".to_string())?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| "VAULT_AUTH_FAILED: wrong passphrase or tampered vault".to_string())?,
    );
    let decoded: SignerVaultData = cbor2::from_slice(&plaintext)
        .map_err(|e| format!("VAULT_CORRUPT: CBOR decode failed: {e}"))?;
    decoded.validate_share_semantics()?;
    Ok(decoded)
}

fn vault_blob_meta_key() -> U64 {
    U64::new(VAULT_BLOB_META_KEY_PREFIX, 0)
}

fn fixed_wal_config(partition_prefix: &str) -> FixedJournalConfig {
    FixedJournalConfig {
        partition: format!("{partition_prefix}-nonce-wal"),
        items_per_blob: NZU64!(4_096),
        page_cache: CacheRef::new(NZU16!(4_096), NZUsize!(64)),
        write_buffer: NZUsize!(32 * 1024),
        replay_buffer: NZUsize!(64 * 1024),
    }
}

/// Type alias matching `RFC-002 §6.1`.
pub type SignerVault<E> = IsolatedSignerVault<E>;

/// Commonware-backed isolated L2 signer vault (`RFC-002 §6`):
/// - Dual-blob ping-pong + `CRC32` [`Metadata`] for encrypted `QTNVLT21` key share storage;
/// - Fixed-frame [`FixedJournal<E, ConsumedNonceFrame>`] (`128 B` logical frames inside `CRC32`-protected
///   `PageCache` pages) for crash-safe Nonce and `PQ-vetKD` session tombstones.
pub struct IsolatedSignerVault<E: StorageContext> {
    kdf_rounds: u32,
    pub data: SignerVaultData,
    pub(crate) staged: Option<SignerVaultData>,
    pub(crate) using_staged: bool,
    vault_meta: Option<Metadata<E, U64, Vec<u8>>>,
    nonce_meta: Option<Metadata<E, U64, Vec<u8>>>,
    vetkd_slots: Option<Metadata<E, slots::SlotKey, Vec<u8>>>,
    dispute_meta: Option<Metadata<E, material::DeliveryKey, Vec<u8>>>,
    wal: Option<FixedJournal<E, ConsumedNonceFrame>>,
    poisoned: bool,
    journal_index: JournalIndex,
    consumed_bundle_slots: BTreeSet<(ThresholdKeySlot, u64, u64, u32)>,
    consumed_whole_bundles: BTreeSet<u64>,
    consumed_any_slot_bundles: BTreeSet<u64>,
    legacy_vetkd_sessions: BTreeSet<u64>,
    cached_vetkd_share: Option<VerifiedPool>,
}

// The public data field is also used by fixture builders. Compare the exact
// serialized value so replacing a payload cannot reuse the prior verification.
struct VerifiedPool {
    bytes: Zeroizing<Vec<u8>>,
    commitment: [u8; 32],
    share: Arc<qtn_core::pq_vetkd::ReplicaVetKdShare>,
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    /// Returns `true` if a prior ownership-consuming WAL or Metadata I/O failure left the vault
    /// handle unavailable. Callers must drop and re-open the vault to recover cleanly.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    fn check_not_poisoned(&self) -> Result<(), String> {
        if self.poisoned {
            Err("SIGNER_VAULT_POISONED: reopen IsolatedSignerVault after storage I/O failure".into())
        } else {
            Ok(())
        }
    }

    fn take_wal(&mut self) -> Result<FixedJournal<E, ConsumedNonceFrame>, String> {
        self.check_not_poisoned()?;
        self.wal
            .take()
            .ok_or_else(|| "SIGNER_VAULT_POISONED: signer WAL handle missing".into())
    }

    fn take_vault_meta(&mut self) -> Result<Metadata<E, U64, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        // Persist the high-water mark with the next metadata write, never
        // pay a second sync for an individual journal frame.
        let size = self.wal.as_ref().ok_or("missing signer WAL")?.size();
        let mut meta = self.vault_meta.take().ok_or("missing signer metadata")?;
        meta.put(U64::new(0, 1), size.to_be_bytes().to_vec());
        Ok(meta)
    }

    fn matching_pool(&self) -> Option<&VerifiedPool> {
        let cached = self.cached_vetkd_share.as_ref()?;
        let data = &self.data;
        (data.key_slot == ThresholdKeySlot::VetKd
            && data.node_id == cached.share.node_id
            && data.epoch == cached.share.epoch
            && data.share_coeffs.is_empty()
            && data.blind_coeffs.is_empty()
            && cached.bytes.as_slice() == data.vetkd_mp12_payload.as_ref()?.as_slice())
        .then_some(cached)
    }

    pub(crate) fn verified_commitment(&self) -> Result<[u8; 32], String> {
        if let Some(cached) = self.matching_pool() {
            return Ok(cached.commitment);
        }
        self.data.active_share_commitment()
    }

    pub fn load_cached_vetkd_share(
        &mut self,
        epoch: u64,
        mpk: &qtn_core::pq_vetkd::PqVetKdMasterPublicKey,
    ) -> Result<Arc<qtn_core::pq_vetkd::ReplicaVetKdShare>, String> {
        self.check_not_poisoned()?;
        if self.data.vetkd_mp12_payload.is_none() {
            return self.load_imported_master(epoch, mpk);
        }
        let raw_payload = self
            .data
            .vetkd_mp12_payload
            .as_ref()
            .ok_or("unprovisioned VetKd MP12 vault payload")?;
        let node = self.data.node_id;
        if let Some(cached) = self.matching_pool() {
            if cached.share.epoch == epoch && &cached.share.mpk == mpk {
                return Ok(Arc::clone(&cached.share));
            }
        }
        let rep = qtn_core::committee::vetkd_share_from_vault_bytes(
            node,
            epoch,
            mpk,
            raw_payload,
            self.data.pairwise_prf_book(),
        )?;
        let key_id = mpk.master_key_id()?;
        {
            let mut rt = rep
                .runtime_slots
                .lock()
                .map_err(|_| "slot cache poisoned")?;
            rt.detached_slots.extend(
                rep.public_anchor
                    .perturb_commitments
                    .keys()
                    .copied()
                    .filter(|&id| self.has_slot_record(&rep, id)),
            );
            for f in self
                .journal_index
                .derived
                .values()
                .filter(|f| f.key_id == key_id && f.epoch == epoch)
            {
                let slot = u64::from(f.bitmap);
                rt.reserved_slots.insert(slot, f.primary_id);
                if let Some(b) = self.load_vetkd_derived_binding(f.primary_id, &f.binding_digest)? {
                    if b.slot_id != slot || b.epoch != epoch {
                        return Err("vetKD WAL and persisted binding disagree".into());
                    }
                    rt.consumed_slots
                        .insert(slot, (b.session_id, *b.delta_z_digest));
                }
            }
        }
        let arc = Arc::new(rep);
        self.cached_vetkd_share = Some(VerifiedPool {
            commitment: arc.public_anchor.anchor_commitment(epoch, node)?,
            share: Arc::clone(&arc),
            bytes: Zeroizing::new(raw_payload.to_vec()),
        });
        Ok(arc)
    }

    fn vetkd_binding_meta_key(session: u64) -> U64 {
        U64::new(VETKD_DERIVED_BINDING_PREFIX, session)
    }

    /// Persists the exact `(decision, epoch, session_id, slot_id, delta_z_digest, transcript_digest, output_digest)`
    /// binding durably in `vault_meta` BEFORE returning an optimistic share (`V02`).
    pub async fn record_vetkd_derived_binding(
        &mut self,
        binding: &VetKdDerivedBinding,
    ) -> Result<(), String> {
        let key = Self::vetkd_binding_meta_key(binding.session_id);
        if let Some(existing) =
            self.load_vetkd_derived_binding(binding.session_id, &binding.decision)?
        {
            if existing != *binding {
                return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
            }
            return Ok(());
        }
        let raw = cbor2::to_canonical_vec(binding)
            .map_err(|e| format!("encode VetKdDerivedBinding failed: {e}"))?;
        let mut meta = self.take_vault_meta()?;
        meta.put(key, raw);
        let synced = meta.sync().await.map_err(|e| {
            self.poisoned = true;
            format!("sync VetKdDerivedBinding failed: {e}")
        })?;
        self.vault_meta = Some(synced);
        Ok(())
    }

    /// Loads the persisted [`VetKdDerivedBinding`] for `decision`, if any (`V02`).
    pub fn load_vetkd_derived_binding(
        &self,
        session: u64,
        decision: &[u8; 32],
    ) -> Result<Option<VetKdDerivedBinding>, String> {
        self.check_not_poisoned()?;
        let meta = self
            .vault_meta
            .as_ref()
            .ok_or("SIGNER_VAULT_POISONED: signer vault Metadata handle missing")?;
        let key = Self::vetkd_binding_meta_key(session);
        let Some(raw) = meta.get(&key) else {
            return Ok(None);
        };
        let b: VetKdDerivedBinding = cbor2::from_slice(raw)
            .map_err(|e| format!("decode VetKdDerivedBinding failed: {e}"))?;
        if b.session_id != session || *b.decision != *decision {
            return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
        }
        Ok(Some(b))
    }

    /// Creates and durably persists a new encrypted vault and empty fixed-frame WAL in `context`.
    /// Refuses to overwrite an already-initialized vault (`VAULT_ALREADY_EXISTS`).
    pub async fn create(
        context: E,
        partition_prefix: &str,
        data: SignerVaultData,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        Self::create_with_rounds(
            context,
            partition_prefix,
            data,
            passphrase,
            VAULT_KDF_ROUNDS,
        )
        .await
    }

    pub async fn create_with_rounds(
        context: E,
        partition_prefix: &str,
        data: SignerVaultData,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        let mut vault_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("vault_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-vault-enc"),
                codec_config: ((0..=MAX_ENCRYPTED_VAULT_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("init signer vault Metadata failed: {e}"))?;
        if vault_meta.get(&vault_blob_meta_key()).is_some() {
            return Err(format!(
                "VAULT_ALREADY_EXISTS: encrypted signer vault already initialized under '{partition_prefix}'; refusing overwrite"
            ));
        }
        let mut vetkd_slots =
            Some(material::partition(&context, partition_prefix, "vetkd_slots").await?);
        let mut data = data;
        slots::provision(&mut vetkd_slots, &mut data, None).await?;
        let enc = encrypt_vault_bytes(&data, passphrase, kdf_rounds)?;
        vault_meta.put(vault_blob_meta_key(), enc);
        vault_meta = vault_meta
            .sync()
            .await
            .map_err(|e| format!("sync signer vault Metadata failed: {e}"))?;

        let wal = FixedJournal::<E, ConsumedNonceFrame>::init(
            context.child("nonce_wal"),
            fixed_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("init signer fixed::Journal WAL failed: {e}"))?
        .sync()
        .await
        .map_err(|e| format!("initial sync signer fixed::Journal WAL failed: {e}"))?;

        if let Some(w) = vault_meta.get(&U64::new(0, 1)) {
            let expected = u64::from_be_bytes(
                w.as_slice()
                    .try_into()
                    .map_err(|_| "corrupt WAL watermark")?,
            );
            if wal.bounds().start != 0 || wal.size() < expected {
                return Err("missing or rolled-back signer WAL".into());
            }
        }
        let mut vault = Self {
            kdf_rounds,
            staged: None,
            using_staged: false,
            data,
            vault_meta: Some(vault_meta),
            vetkd_slots,
            nonce_meta: Some(material::partition(&context, partition_prefix, "nonce_stock").await?),
            dispute_meta: Some(
                material::partition(&context, partition_prefix, "dispute_seeds").await?,
            ),
            wal: Some(wal),
            poisoned: false,
            journal_index: JournalIndex::default(),
            consumed_bundle_slots: BTreeSet::new(),
            consumed_whole_bundles: BTreeSet::new(),
            consumed_any_slot_bundles: BTreeSet::new(),
            legacy_vetkd_sessions: BTreeSet::new(),
            cached_vetkd_share: None,
        };
        vault.replay_existing_wal().await?;
        vault.discard_interrupted().await?;
        if let Some(rotation) = vault.pending_rotation()? {
            let raw = vault
                .vault_meta
                .as_ref()
                .and_then(|m| m.get(&U64::new(0, 3)))
                .ok_or("missing staged epoch")?;
            let next = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
            if next.key_slot != vault.data.key_slot
                || next.auth_sk_seed != vault.data.auth_sk_seed
                || vault.data.epoch.checked_add(1) != Some(next.epoch)
                || *rotation == [0; 32]
            {
                return Err("invalid staged epoch".into());
            }
            vault.staged = Some(next);
            vault.swap_staged()?;
            vault.discard_interrupted().await?;
            vault.swap_staged()?;
        }
        vault.journal_index.retire();
        Ok(vault)
    }

    /// Opens an existing encrypted vault from `Metadata` and replays all intact `CRC32`-verified
    /// [`ConsumedNonceFrame`] tombstones from `fixed::Journal` (`RFC-002 §6.2`).
    pub async fn open(
        context: E,
        partition_prefix: &str,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        Self::open_with_rounds(context, partition_prefix, passphrase, VAULT_KDF_ROUNDS).await
    }

    pub async fn open_with_rounds(
        context: E,
        partition_prefix: &str,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        let vault_meta = Metadata::<E, U64, Vec<u8>>::init(
            context.child("vault_meta"),
            MetadataConfig {
                partition: format!("{partition_prefix}-vault-enc"),
                codec_config: ((0..=MAX_ENCRYPTED_VAULT_BYTES).into(), ()),
            },
        )
        .await
        .map_err(|e| format!("open signer vault Metadata failed: {e}"))?;
        let raw = vault_meta.get(&vault_blob_meta_key()).ok_or_else(|| {
            format!(
                "VAULT_NOT_FOUND: no encrypted signer vault initialized under '{partition_prefix}'"
            )
        })?;
        let data = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
        let vetkd_slots =
            Some(material::partition(&context, partition_prefix, "vetkd_slots").await?);

        let wal = FixedJournal::<E, ConsumedNonceFrame>::init(
            context.child("nonce_wal"),
            fixed_wal_config(partition_prefix),
        )
        .await
        .map_err(|e| format!("recover signer fixed::Journal WAL failed: {e}"))?;

        if let Some(w) = vault_meta.get(&U64::new(0, 1)) {
            let expected = u64::from_be_bytes(
                w.as_slice()
                    .try_into()
                    .map_err(|_| "corrupt WAL watermark")?,
            );
            if wal.bounds().start != 0 || wal.size() < expected {
                return Err("missing or rolled-back signer WAL".into());
            }
        }
        let mut vault = Self {
            kdf_rounds,
            staged: None,
            using_staged: false,
            data,
            vault_meta: Some(vault_meta),
            vetkd_slots,
            nonce_meta: Some(material::partition(&context, partition_prefix, "nonce_stock").await?),
            dispute_meta: Some(
                material::partition(&context, partition_prefix, "dispute_seeds").await?,
            ),
            wal: Some(wal),
            poisoned: false,
            journal_index: JournalIndex::default(),
            consumed_bundle_slots: BTreeSet::new(),
            consumed_whole_bundles: BTreeSet::new(),
            consumed_any_slot_bundles: BTreeSet::new(),
            legacy_vetkd_sessions: BTreeSet::new(),
            cached_vetkd_share: None,
        };
        vault.replay_existing_wal().await?;
        vault.discard_interrupted().await?;
        if let Some(rotation) = vault.pending_rotation()? {
            let raw = vault
                .vault_meta
                .as_ref()
                .and_then(|m| m.get(&U64::new(0, 3)))
                .ok_or("missing staged epoch")?;
            let next = decrypt_vault_bytes(raw, passphrase, kdf_rounds)?;
            if next.key_slot != vault.data.key_slot
                || next.auth_sk_seed != vault.data.auth_sk_seed
                || vault.data.epoch.checked_add(1) != Some(next.epoch)
                || *rotation == [0; 32]
            {
                return Err("invalid staged epoch".into());
            }
            vault.staged = Some(next);
            vault.swap_staged()?;
            vault.discard_interrupted().await?;
            vault.swap_staged()?;
        }
        vault.journal_index.retire();
        Ok(vault)
    }

    async fn replay_existing_wal(&mut self) -> Result<(), String> {
        self.check_not_poisoned()?;
        let frames = {
            let wal = self
                .wal
                .as_ref()
                .ok_or_else(|| "SIGNER_VAULT_POISONED: signer WAL handle missing".to_string())?;
            let bounds = wal.bounds();
            if bounds.start >= bounds.end {
                return Ok(());
            }
            let stream = wal
                .replay(bounds, NZUsize!(64 * 1024), ReadOptions::default())
                .await
                .map_err(|e| format!("replay signer fixed::Journal WAL failed: {e}"))?;
            pin_mut!(stream);
            let mut out = Vec::new();
            while let Some(batch_res) = stream.next().await {
                let batch = batch_res
                    .map_err(|e| format!("corrupt frame in signer fixed::Journal WAL: {e}"))?;
                out.extend(batch.items);
            }
            out
        };
        // An abandoned self-test may leave tombstones for the next epoch.
        // Keep them, including their original request and master bindings.
        let maximum = match self
            .vault_meta
            .as_ref()
            .and_then(|m| m.get(&U64::new(0, 5)))
        {
            Some(raw) => u64::from_be_bytes(
                raw.as_slice()
                    .try_into()
                    .map_err(|_| "bad WAL epoch bound")?,
            ),
            None => self.data.epoch,
        };
        if maximum < self.data.epoch || maximum > self.data.epoch.saturating_add(1) {
            return Err("wrong WAL epoch bound".into());
        }
        for frame in &frames {
            if frame.key_slot != self.data.key_slot || frame.epoch > maximum {
                return Err("WAL identity mismatch".into());
            }
            if frame.key_id != [0; 32] {
                self.journal_index.accept(*frame)?;
            }
            self.record_frame_in_memory(frame);
        }
        Ok(())
    }

    fn record_frame_in_memory(&mut self, frame: &ConsumedNonceFrame) {
        match frame.kind {
            NonceTombstoneKind::MlDsaBundleSlot => {
                self.consumed_any_slot_bundles.insert(frame.primary_id);
                if frame.sub_slot == WHOLE_BUNDLE_SUB_SLOT {
                    self.consumed_whole_bundles.insert(frame.primary_id);
                } else {
                    self.consumed_bundle_slots.insert((
                        frame.key_slot,
                        frame.epoch,
                        frame.primary_id,
                        frame.sub_slot,
                    ));
                }
            }
            NonceTombstoneKind::VetKdSession => {
                // Scoped sessions already have an exact (K, session) index.
                if frame.key_id == [0; 32] {
                    self.legacy_vetkd_sessions.insert(frame.primary_id);
                } else {
                    if let Some(cached) = self.matching_pool().filter(|p| {
                        p.share.epoch == frame.epoch
                            && p.share.mpk.master_key_id().ok() == Some(frame.key_id)
                    }) {
                        cached
                            .share
                            .runtime_slots
                            .lock()
                            .unwrap()
                            .reserved_slots
                            .insert(u64::from(frame.bitmap), frame.primary_id);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn verified_checkpoint(&self) -> Result<Option<(u64, [u8; 32], u64, [u8; 32])>, String> {
        self.check_not_poisoned()?;
        let meta = self.vault_meta.as_ref().ok_or("missing vault metadata")?;
        let Some(v) = meta.get(&U64::new(0, 2)) else {
            return Ok(None);
        };
        if v.len() != 80 {
            return Err("invalid checkpoint".into());
        }
        Ok(Some((
            u64::from_be_bytes(v[..8].try_into().unwrap()),
            v[8..40].try_into().unwrap(),
            u64::from_be_bytes(v[40..48].try_into().unwrap()),
            v[48..].try_into().unwrap(),
        )))
    }
    pub(crate) async fn checkpoint(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        scope: [u8; 32],
    ) -> Result<(), String> {
        self.checkpoint_inner(h, digest, usage, scope, None, None)
            .await
    }

    pub(crate) async fn checkpoint_inner(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        scope: [u8; 32],
        watermarks: Option<Vec<u8>>,
        observed: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        if let Some((old, prior, used, identity)) = self.verified_checkpoint()? {
            if h < old || (h == old && digest != prior) || usage < used || identity != scope {
                return Err("rollback or foreign vault".into());
            }
        }
        if watermarks.is_none() && self.verified_checkpoint()? == Some((h, digest, usage, scope)) {
            return Ok(());
        }
        self.retire_allocations(Some(h)).await?;
        self.expire_disputes(h).await?;
        self.expire_vetkd_slots(h, observed).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;

        if let Some(watermarks) = watermarks {
            meta.put(masters::watermark_key(), watermarks);
        }
        meta.put(
            U64::new(0, 2),
            [
                h.to_be_bytes().as_slice(),
                &digest,
                &usage.to_be_bytes(),
                &scope,
            ]
            .concat(),
        );
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("sync checkpoint failed: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn latest_reservation(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Option<ConsumedNonceFrame> {
        self.journal_index
            .reservations
            .get(&(frame.key_slot, frame.key_id, frame.epoch, frame.primary_id))
            .copied()
    }

    pub(crate) fn latest_vetkd_session(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Option<ConsumedNonceFrame> {
        self.journal_index
            .derived
            .get(&(frame.key_id, frame.primary_id))
            .copied()
            .filter(|f| f.key_slot == frame.key_slot && f.epoch == frame.epoch)
    }

    pub(crate) async fn confirm_headers(
        &mut self,
        f: ConsumedNonceFrame,
        headers: &qtn_core::threshold::Headers,
    ) -> Result<(), String> {
        let key = ((f.key_slot, f.key_id, f.epoch, f.primary_id), f.sub_slot);
        if f.kind != NonceTombstoneKind::Ready
            || headers
                .keys()
                .any(|&i| i == 0 || i > qtn_zk::poseidon::MAX_HEADER_NODE_ID)
            || self.journal_index.ready.get(&key).is_some_and(|prior| {
                prior
                    .iter()
                    .any(|(i, d)| headers.get(i).is_none_or(|h| **h != *d))
            })
        {
            return Err("conflicting or shrinking delivery coverage".into());
        }
        // `S03` + `S06`: Validate all new sender headers first, then append all frames and perform
        // one WAL sync for the entire batch before returning ready.
        let mut new_frames = Vec::new();
        for (&i, h) in headers {
            if !self
                .journal_index
                .ready
                .get(&key)
                .is_some_and(|old| old.contains_key(&i))
            {
                new_frames.push(ConsumedNonceFrame {
                    bitmap: i,
                    binding_digest: **h,
                    ..f
                });
            }
        }
        if !new_frames.is_empty() {
            self.record_authorized_batch(&new_frames).await?;
        }
        Ok(())
    }

    /// Validate the entire batch before any append and sync once before release.
    async fn record_authorized_batch(
        &mut self,
        frames: &[ConsumedNonceFrame],
    ) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if frames.is_empty() {
            return Err("empty WAL batch".into());
        }
        for frame in frames {
            if frame.key_slot != self.data.key_slot || frame.epoch != self.data.epoch {
                return Err("wrong WAL epoch or slot".into());
            }
            if !frame.canonical() {
                return Err("invalid WAL frame".into());
            }
        }
        // Ready rows only insert new (reservation, batch, sender) keys. Check
        // against history by lookup and detect duplicates locally in O(batch) space.
        let mut staged = JournalIndex::default();
        for &frame in frames {
            if frame.kind != NonceTombstoneKind::Ready {
                return Err("only ready headers can be batched".into());
            }
            let k = (frame.key_slot, frame.key_id, frame.epoch, frame.primary_id);
            if self
                .journal_index
                .ready
                .get(&(k, frame.sub_slot))
                .is_some_and(|row| row.contains_key(&frame.bitmap))
            {
                return Err("replayed ready header".into());
            }
            staged.accept(frame)?;
        }
        let wal = self.take_wal()?;
        self.poisoned = true;
        let mut cur_wal = wal;
        let mut last_pos = 0u64;
        for frame in frames {
            match cur_wal.append(frame).await {
                Ok((w, pos)) => {
                    cur_wal = w;
                    last_pos = pos;
                }
                Err(e) => {
                    self.poisoned = true;
                    return Err(format!("append signer WAL frame batch failed: {e}"));
                }
            }
        }
        let wal = match cur_wal.sync().await {
            Ok(w) => w,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync signer WAL frame batch failed: {e}"));
            }
        };
        self.wal = Some(wal);
        for (key, row) in staged.ready {
            self.journal_index.ready.entry(key).or_default().extend(row);
        }
        self.poisoned = false;
        for frame in frames {
            self.record_frame_in_memory(frame);
        }
        Ok(last_pos)
    }

    pub(crate) async fn pin_approval(&mut self, f: ConsumedNonceFrame) -> Result<(), String> {
        self.check_not_poisoned()?;
        if !matches!(f.kind, NonceTombstoneKind::GenesisApproval) {
            return Err("invalid approval kind".into());
        }
        let pos = (
            f.kind,
            (f.key_slot, f.key_id, f.epoch, f.primary_id),
            f.sub_slot,
        );
        if let Some(saved) = self.journal_index.approvals.get(&pos) {
            return if *saved == f {
                Ok(())
            } else {
                Err("conflicting approval".into())
            };
        }
        self.record_authorized(f).await.map(|_| ())
    }

    /// Apply only after a fresh authorization check. Never release on cancellation or I/O error.
    pub async fn record_authorized(&mut self, frame: ConsumedNonceFrame) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if frame.key_slot != self.data.key_slot || frame.epoch != self.data.epoch {
            return Err("wrong WAL epoch or slot".into());
        }
        if frame.kind == NonceTombstoneKind::VetKdSession {
            self.check_scoped_reservation(&frame)?;
        }
        self.journal_index.accept(frame)?;
        self.append_and_sync_frame(frame).await
    }

    async fn append_and_sync_frame(&mut self, frame: ConsumedNonceFrame) -> Result<u64, String> {
        if !frame.canonical() {
            return Err("invalid WAL frame".into());
        }
        let wal = self.take_wal()?;
        self.poisoned = true;
        let (wal, pos) = match wal.append(&frame).await {
            Ok(pair) => pair,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("append signer WAL frame failed: {e}"));
            }
        };
        let wal = match wal.sync().await {
            Ok(w) => w,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync signer WAL frame failed: {e}"));
            }
        };
        if matches!(
            frame.kind,
            NonceTombstoneKind::Close | NonceTombstoneKind::OpenWinner
        ) {
            // The synced reservation is authoritative on restart. Coalesce
            // ciphertext cleanup into the next stock and checkpoint writes.
            self.vault_meta
                .as_mut()
                .ok_or("missing vault")?
                .remove(&U64::new(
                    material::bank(frame.epoch) + material::ALLOCATION,
                    frame.primary_id,
                ));
            let stock = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
            for i in 1..=qtn_zk::threshold::SLOTS as u8 {
                stock.remove(&U64::new(material::bank(frame.epoch) + i, frame.primary_id));
            }
        }
        self.wal = Some(wal);
        self.poisoned = false;
        self.record_frame_in_memory(&frame);
        Ok(pos)
    }

    /// Appends a [`ConsumedNonceFrame`] WITHOUT calling `sync()` — strictly for `storage::faulty`
    /// power-loss torn-write tests simulating a crash mid-write before `sync()` completes.
    #[cfg(test)]
    pub(crate) async fn append_unsynced_frame_for_fault_test(
        &mut self,
        frame: ConsumedNonceFrame,
    ) -> Result<u64, String> {
        let wal = self.take_wal()?;
        self.poisoned = true;
        let (wal, pos) = match wal.append(&frame).await {
            Ok(pair) => pair,
            Err(e) => {
                self.poisoned = true;
                return Err(format!("append unsynced WAL frame failed: {e}"));
            }
        };
        self.wal = Some(wal);
        self.poisoned = false;
        Ok(pos)
    }

    /// Atomically tombstones `(key_slot, epoch, bundle_id, sub_slot)` in `fixed::Journal` (`append`
    /// + `sync`) BEFORE releasing any signature share (`RFC-002 §6.2`).
    ///
    /// Distinct `sub_slot`s of the same `bundle_id` may be consumed independently unless the whole
    /// bundle was tombstoned via [`Self::consume_bundle`].
    pub async fn consume_bundle_slot(
        &mut self,
        bundle_id: u64,
        sub_slot: u32,
        reserved_tag: [u8; 7],
    ) -> Result<u64, String> {
        self.check_not_poisoned()?;
        let key = (self.data.key_slot, self.data.epoch, bundle_id, sub_slot);
        if self.scoped_spent(bundle_id)
            || self.consumed_whole_bundles.contains(&bundle_id)
            || (sub_slot == WHOLE_BUNDLE_SUB_SLOT
                && self.consumed_any_slot_bundles.contains(&bundle_id))
            || self.consumed_bundle_slots.contains(&key)
        {
            return Err(format!(
                "NONCE_REUSE_ABORT: bundle_id {bundle_id} (slot {sub_slot}) already tombstoned in WAL"
            ));
        }
        let frame = ConsumedNonceFrame::mldsa_bundle_slot(
            self.data.key_slot,
            self.data.epoch,
            bundle_id,
            sub_slot,
            reserved_tag,
        );
        self.append_and_sync_frame(frame).await
    }

    /// Atomically tombstones the entire `bundle_id` (`sub_slot = WHOLE_BUNDLE_SUB_SLOT`) in
    /// `fixed::Journal` (`append` + `sync`), blocking all slots of `bundle_id` permanently.
    pub async fn consume_bundle(&mut self, bundle_id: u64) -> Result<u64, String> {
        self.consume_bundle_slot(bundle_id, WHOLE_BUNDLE_SUB_SLOT, [0u8; 7])
            .await
    }

    /// Atomically tombstones a `PQ-vetKD` `session_id` in `fixed::Journal` (`append` + `sync`).
    pub async fn consume_vetkd_session(&mut self, session_id: u64) -> Result<u64, String> {
        self.check_not_poisoned()?;
        if self.legacy_vetkd_sessions.contains(&session_id) {
            return Err(format!(
                "VETKD_REPLAY_ABORT: session_id {session_id} already tombstoned in WAL"
            ));
        }
        let frame = ConsumedNonceFrame::vetkd_session(
            self.data.key_slot,
            self.data.epoch,
            session_id,
            [0u8; 7],
        );
        self.append_and_sync_frame(frame).await
    }

    pub(crate) fn closed(&self, bundle: u64) -> bool {
        self.data
            .offline
            .as_ref()
            .and_then(|k| {
                self.journal_index.reservations.get(&(
                    self.data.key_slot,
                    *k.key_id,
                    self.data.epoch,
                    bundle,
                ))
            })
            .is_some_and(|r| {
                matches!(
                    r.kind,
                    NonceTombstoneKind::Close | NonceTombstoneKind::OpenWinner
                )
            })
    }

    fn scoped_spent(&self, id: u64) -> bool {
        if let Some(key) = &self.data.offline {
            self.journal_index.reservations.contains_key(&(
                self.data.key_slot,
                *key.key_id,
                self.data.epoch,
                id,
            ))
        } else {
            self.journal_index
                .reservations
                .keys()
                .any(|&(slot, _, epoch, bundle)| {
                    slot == self.data.key_slot && epoch == self.data.epoch && bundle == id
                })
        }
    }
    pub fn is_bundle_consumed(&self, bundle_id: u64) -> bool {
        self.scoped_spent(bundle_id) || self.consumed_any_slot_bundles.contains(&bundle_id)
    }

    pub fn is_bundle_slot_consumed(&self, bundle_id: u64, sub_slot: u32) -> bool {
        self.scoped_spent(bundle_id)
            || self.consumed_whole_bundles.contains(&bundle_id)
            || self.consumed_bundle_slots.contains(&(
                self.data.key_slot,
                self.data.epoch,
                bundle_id,
                sub_slot,
            ))
    }

    /// Legacy (unscoped) sessions only. Scoped WAL records never reserve this namespace.
    pub fn is_vetkd_session_consumed(&self, session_id: u64) -> bool {
        self.is_vetkd_session_consumed_for(&[0; 32], session_id)
    }

    pub fn is_vetkd_session_consumed_for(&self, key_id: &[u8; 32], session_id: u64) -> bool {
        if *key_id == [0; 32] {
            self.legacy_vetkd_sessions.contains(&session_id)
        } else {
            self.journal_index
                .derived
                .contains_key(&(*key_id, session_id))
        }
    }

    pub fn consumed_bundle_count(&self) -> usize {
        self.consumed_any_slot_bundles.len() + self.journal_index.reservations.len()
    }

    pub fn consumed_vetkd_count(&self) -> usize {
        self.legacy_vetkd_sessions.len() + self.journal_index.derived.len()
    }

    pub fn wal_frame_count(&self) -> u64 {
        self.wal.as_ref().map_or(0, FixedJournal::size)
    }

    pub(crate) async fn install_dkg(
        &mut self,
        next: SignerVaultData,
        passphrase: &[u8],
    ) -> Result<(), String> {
        if self.data.has_active_share()
            || self.data.offline.is_some()
            || self.data.key_slot != next.key_slot
            || self.data.node_id != next.node_id
            || self.data.epoch != next.epoch
            || next.offline.is_none()
        {
            return Err("cannot replace an active DKG".into());
        }
        let mut next = next;
        slots::provision(&mut self.vetkd_slots, &mut next, Some(&mut self.poisoned)).await?;
        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.put(vault_blob_meta_key(), enc);
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("DKG persistence: {e}"))?,
        );
        self.data = next;
        self.poisoned = false;
        Ok(())
    }
    /// The pool candidate is encrypted independently and never replaces the
    /// active vault until its exact commitment is observed in finalized state.
    pub(crate) fn pending_pool(&self, pass: &[u8]) -> Result<Option<SignerVaultData>, String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        meta.get(&U64::new(0, 6))
            .map(|raw| decrypt_vault_bytes(raw, pass, self.kdf_rounds))
            .transpose()
    }

    pub(crate) async fn stage_pool(
        &mut self,
        next: &SignerVaultData,
        pass: &[u8],
    ) -> Result<(), String> {
        if next.node_id != self.data.node_id
            || next.epoch != self.data.epoch
            || next.key_slot != ThresholdKeySlot::VetKd
            || self.data.key_slot != next.key_slot
            || self.pending_rotation()?.is_some()
        {
            return Err("wrong pool epoch".into());
        }
        let blob = encrypt_vault_bytes(next, pass, self.kdf_rounds)?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.put(U64::new(0, 6), blob);
        self.vault_meta = Some(meta.sync().await.map_err(|e| format!("stage pool: {e}"))?);
        self.poisoned = false;
        Ok(())
    }

    pub(crate) async fn accept_pool(
        &mut self,
        next: SignerVaultData,
        expected: [u8; 32],
    ) -> Result<(), String> {
        if next.node_id != self.data.node_id
            || next.epoch != self.data.epoch
            || next.key_slot != ThresholdKeySlot::VetKd
            || next.active_share_commitment()? != expected
        {
            return Err("pool candidate commitment mismatch".into());
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        let key = U64::new(0, 6);
        let enc = meta.get(&key).ok_or("missing staged pool")?.clone();
        meta.put(vault_blob_meta_key(), enc);
        meta.remove(&key);
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("activate pool: {e}"))?,
        );
        self.data = next;
        self.cached_vetkd_share = None;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn pending_rotation(&self) -> Result<Option<serde_bytes::ByteArray<32>>, String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        match (meta.get(&U64::new(0, 3)), meta.get(&U64::new(0, 4))) {
            (Some(_), Some(id)) => Ok(Some(serde_bytes::ByteArray::new(
                id.as_slice().try_into().map_err(|_| "bad rotation id")?,
            ))),
            (None, None) => Ok(None),
            _ => Err("incomplete rotation backup".into()),
        }
    }

    pub(crate) async fn erase_superseded(&mut self, pass: &[u8]) -> Result<(), String> {
        if self.staged.is_some() || self.using_staged {
            return Err("resolve staged epoch first".into());
        }
        let blank = SignerVaultData {
            auth_sk_seed: self.data.auth_sk_seed,
            node_id: self.data.node_id,
            epoch: self.data.epoch,
            key_slot: self.data.key_slot,
            share_salt: ByteArray::new([0; 32]),
            share_coeffs: vec![],
            blind_coeffs: vec![],
            pairwise_seeds: BTreeMap::new(),
            kem_ek: ByteBuf::new(),
            kem_dk: ByteBuf::new(),
            offline: None,
            vetkd_mp12_payload: None,
        };
        let sealed = encrypt_vault_bytes(&blank, pass, self.kdf_rounds)?;
        self.retire_allocations(None).await?;
        self.erase_nonce_bank(self.data.epoch).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        meta.remove(&U64::new(0, 6));
        meta.put(vault_blob_meta_key(), sealed);
        self.vault_meta = Some(meta.sync().await.map_err(|e| format!("retire sync: {e}"))?);
        self.cached_vetkd_share = None;
        self.data = blank;
        self.poisoned = false;
        self.erase_vetkd_epoch(self.data.epoch).await?;
        Ok(())
    }

    pub(crate) fn swap_staged(&mut self) -> Result<(), String> {
        let next = self.staged.as_mut().ok_or("no staged epoch")?;
        self.cached_vetkd_share = None;
        std::mem::swap(&mut self.data, next);
        self.using_staged = !self.using_staged;
        Ok(())
    }
    pub(crate) fn decode_transition(
        &self,
        data: &[u8],
        pass: &[u8],
    ) -> Result<SignerVaultData, String> {
        decrypt_vault_bytes(data, pass, self.kdf_rounds)
    }
    /// Consume all abandoned assignments before deleting the losing bank.
    /// Keep both epochs' unexpired, individually encrypted complaint records.
    pub(crate) async fn resolve_rotation(
        &mut self,
        active: bool,
        pass: &[u8],
    ) -> Result<(), String> {
        self.pending_rotation()?.ok_or("no rotation pending")?;
        if self.using_staged {
            return Err("cannot resolve from staged context".into());
        }
        let raw = self
            .vault_meta
            .as_ref()
            .and_then(|m| m.get(&U64::new(0, 3)))
            .ok_or("missing staged key")?
            .clone();
        if self.staged.as_ref() != Some(&self.decode_transition(&raw, pass)?) {
            return Err("staged key mismatch".into());
        }
        if !active {
            self.swap_staged()?;
        }
        let epoch = self.data.epoch;
        let retired = self.retire_allocations(None).await;
        if !active {
            self.swap_staged()?;
        }
        retired?;
        self.erase_nonce_bank(epoch).await?;
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if active {
            meta.remove(&U64::new(0, 6));
            meta.put(vault_blob_meta_key(), raw);
        }
        meta.remove(&U64::new(0, 3));
        meta.remove(&U64::new(0, 4));
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("rotation sync: {e}"))?,
        );
        if active {
            self.cached_vetkd_share = None;
            self.data = self.staged.take().ok_or("missing activated epoch")?;
        }
        self.staged = None;
        self.poisoned = false;
        self.erase_vetkd_epoch(epoch).await?;
        Ok(())
    }

    /// Phase 4 Epoch Rotation & Old-Epoch Erasure (`RFC-001` §2.2 & `RFC-002` §6.3):
    /// Atomically persists the new epoch's reshared secret & fresh pairwise seeds via Commonware
    /// ping-pong [`Metadata`] (`put` + `sync`), then zeroizes the retired epoch's in-memory share!
    pub async fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        self.install_rotation(
            new_epoch,
            new_share_coeffs,
            new_blind_coeffs,
            None,
            new_share_salt,
            new_pairwise_seeds,
            new_kem_ek,
            new_kem_dk,
            None,
            passphrase,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn install_rotation(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_vetkd_payload: Option<ByteBuf>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        new_kem_ek: [u8; ml_kem_768::EK_LEN],
        new_kem_dk: Zeroizing<[u8; ml_kem_768::DK_LEN]>,
        rotation: Option<crate::authorization::VerifiedRotation>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        if self.has_scoped_masters()? {
            return Err("batch handover required for imported vetKD masters".into());
        }
        // Build a separate payload. Replacing fields on a clone would drop
        // copies of the retired secrets before SignerVaultData::drop.
        let mut next = SignerVaultData {
            node_id: rotation.as_ref().map_or(self.data.node_id, |r| r.node),
            key_slot: self.data.key_slot,
            epoch: new_epoch,
            offline: None,
            auth_sk_seed: self.data.auth_sk_seed,
            share_coeffs: new_share_coeffs,
            blind_coeffs: new_blind_coeffs,
            share_salt: ByteArray::new(new_share_salt),
            pairwise_seeds: new_pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
            kem_ek: ByteBuf::from(new_kem_ek.to_vec()),
            kem_dk: ByteBuf::from(new_kem_dk.to_vec()),
            vetkd_mp12_payload: new_vetkd_payload,
        };
        self.check_not_poisoned()?;
        if self.data.epoch.checked_add(1) != Some(new_epoch) {
            return Err(format!(
                "INVALID_EPOCH_ROTATION: new_epoch {} does not follow {}",
                new_epoch, self.data.epoch
            ));
        }
        if next.kem_ek == self.data.kem_ek {
            return Err("reused epoch transport key".into());
        }
        let ek = ml_kem_768::EncapsKey::try_from_bytes(new_kem_ek)
            .map_err(|_| "invalid transport public key")?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*new_kem_dk)
            .map_err(|_| "invalid transport secret key")?;
        let (ss, ct) = ek.try_encaps().map_err(|_| "encapsulation failed")?;
        let recovered = dk.try_decaps(&ct).map_err(|_| "decapsulation failed")?;
        if ss != recovered {
            return Err("mismatched epoch transport key pair".into());
        }

        match (&self.data.offline, rotation.as_ref()) {
            (None, None) => {}
            (Some(old), Some(target)) => {
                next.offline = Some(target.bind(old, &next)?);
                self.checkpoint(target.height, target.head, target.used, target.scope)
                    .await?;
            }
            _ => return Err("missing authenticated roster transition".into()),
        }
        if self.pending_rotation()?.is_some() {
            return Err("resolve existing rotation first".into());
        }
        let pending = rotation.as_ref().and_then(|r| r.pending);
        let mut next = next;
        slots::provision(&mut self.vetkd_slots, &mut next, Some(&mut self.poisoned)).await?;
        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        if pending.is_none() {
            self.retire_allocations(None).await?;
            self.erase_nonce_bank(self.data.epoch).await?;
        }
        let mut meta = self.take_vault_meta()?;
        self.poisoned = true;
        if let Some(id) = pending {
            meta.put(U64::new(0, 3), enc);
            meta.put(U64::new(0, 4), id.to_vec());
        } else {
            meta.put(vault_blob_meta_key(), enc);
        }
        if pending.is_none() {
            meta.remove(&U64::new(0, 6));
        }
        meta.put(U64::new(0, 5), new_epoch.to_be_bytes().to_vec());
        match meta.sync().await {
            Ok(meta) => self.vault_meta = Some(meta),
            Err(e) => {
                self.poisoned = true;
                return Err(format!("sync rotated signer vault Metadata failed: {e}"));
            }
        }

        if pending.is_some() {
            self.staged = Some(next);
        } else {
            self.cached_vetkd_share = None;
            self.data = next;
            self.erase_vetkd_epoch(new_epoch - 1).await?;
        }
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};
    use commonware_runtime::{
        deterministic::{self, FaultConfig, PartialWriteMode, WriteConfig},
        Runner as _, Supervisor as _,
    };
    use commonware_utils::probability;

    #[test]
    fn consumed_nonce_frame_is_exact_128_bytes_and_roundtrips() {
        assert_eq!(ConsumedNonceFrame::SIZE, 128);
        let f = ConsumedNonceFrame::mldsa_bundle_slot(
            ThresholdKeySlot::Ica,
            7,
            42_001,
            3,
            *b"QTN-TBS",
        );
        let bytes = f.encode();
        assert_eq!(bytes.len(), 128);
        let decoded = ConsumedNonceFrame::decode(bytes).unwrap();
        assert_eq!(decoded, f);
    }

    #[test]
    fn scoped_wal_requires_monotone_batches_and_burns_in_flight_on_recovery() {
        use NonceTombstoneKind::*;
        let mut index = JournalIndex::default();
        let reserve = ConsumedNonceFrame {
            kind: Reserve,
            key_slot: ThresholdKeySlot::Ica,
            epoch: 7,
            primary_id: 20,
            sub_slot: 0,
            bitmap: 0,
            key_id: [1; 32],
            request_digest: [2; 32],
            binding_digest: [3; 32],
        };
        let sent = ConsumedNonceFrame {
            kind: ConsumeSlots,
            bitmap: 3,
            ..reserve
        };
        let lock = ConsumedNonceFrame {
            kind: Decision,
            ..sent
        };
        assert!(index.accept(sent).is_err());
        index.accept(reserve).unwrap();
        assert!(index.accept(reserve).is_err());
        index.accept(sent).unwrap();
        assert!(index.accept(sent).is_err());
        assert!(index
            .accept(ConsumedNonceFrame {
                request_digest: [9; 32],
                ..lock
            })
            .is_err());
        let ready = ConsumedNonceFrame {
            kind: Ready,
            bitmap: 1,
            ..reserve
        };
        index.accept(ready).unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                binding_digest: [9; 32],
                ..ready
            })
            .is_err());
        index.accept(lock).unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                sub_slot: 1,
                bitmap: 12,
                ..sent
            })
            .is_err());
        index
            .accept(ConsumedNonceFrame {
                sub_slot: 1,
                bitmap: 15,
                ..sent
            })
            .unwrap();
        index.retire();
        assert!(index
            .accept(ConsumedNonceFrame {
                sub_slot: 1,
                bitmap: 15,
                ..lock
            })
            .is_err());
        let sid = ConsumedNonceFrame {
            kind: VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            sub_slot: 1,
            ..reserve
        };
        index.accept(sid).unwrap();
        let rotated = ConsumedNonceFrame {
            epoch: 8,
            sub_slot: 20,
            primary_id: 71,
            bitmap: 0,
            ..sid
        };
        index.accept(rotated).unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                primary_id: 72,
                sub_slot: 21,
                ..rotated
            })
            .is_err());
        assert!(index
            .accept(ConsumedNonceFrame {
                primary_id: 72,
                bitmap: 1,
                ..rotated
            })
            .is_err());
        index
            .accept(ConsumedNonceFrame {
                primary_id: 72,
                sub_slot: 21,
                bitmap: 1,
                ..rotated
            })
            .unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                epoch: 8,
                sub_slot: 2,
                ..sid
            })
            .is_err());
        assert!(index
            .accept(ConsumedNonceFrame {
                primary_id: 31,
                ..sid
            })
            .is_err());
        for kind in [
            GenesisApproval,
            Prepare,
            OfflineStart,
            OfflineFreeze,
        ] {
            let op = ConsumedNonceFrame {
                kind,
                epoch: 1,
                primary_id: 1,
                ..reserve
            };
            assert_eq!(ConsumedNonceFrame::decode(op.encode()).unwrap(), op);
            index.accept(op).unwrap();
            assert!(index
                .accept(ConsumedNonceFrame {
                    binding_digest: [99; 32],
                    ..op
                })
                .is_err());
        }
        let reserve = ConsumedNonceFrame {
            primary_id: 100,
            ..reserve
        };
        let sent = ConsumedNonceFrame {
            kind: ConsumeSlots,
            bitmap: 1,
            ..reserve
        };
        index.accept(reserve).unwrap();
        index.accept(sent).unwrap();
        index
            .accept(ConsumedNonceFrame {
                kind: SenderAdvance,
                ..sent
            })
            .unwrap();
        assert!(index
            .accept(ConsumedNonceFrame {
                kind: OpenWinner,
                ..sent
            })
            .is_err());
        index
            .accept(ConsumedNonceFrame {
                bitmap: 3,
                sub_slot: 1,
                ..sent
            })
            .unwrap();
        for offset in [0, 1, 2, 3, 24, 28, 31] {
            let mut bad = reserve.encode().to_vec();
            bad[offset] = 0xff;
            assert!(ConsumedNonceFrame::decode(bytes::Bytes::from(bad)).is_err());
        }
    }

    #[test]
    fn derived_bindings_use_full_session_and_decision_across_restart() {
        use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
        deterministic::Runner::seeded(193).start(|ctx| async move {
            let data = SignerVaultData::generate_fresh(
                1,
                ThresholdKeySlot::Ica,
                1,
                vec![1; 1280],
                vec![],
                BTreeMap::new(),
            );
            let mut vault = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "binding",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let mut binding = VetKdDerivedBinding {
                retain_through: u64::MAX,
                path: None,
                decision: ByteArray::new([1; 32]),
                epoch: 1,
                session_id: 9,
                slot_id: 1,
                delta_z_digest: ByteArray::new([2; 32]),
                transcript_digest: ByteArray::new([3; 32]),
                output_digest: ByteArray::new([4; 32]),
            };
            vault.record_vetkd_derived_binding(&binding).await.unwrap();
            let old = binding.clone();
            binding.decision[31] ^= 1;
            assert!(vault.record_vetkd_derived_binding(&binding).await.is_err());
            binding.session_id |= 1 << 56;
            vault.record_vetkd_derived_binding(&binding).await.unwrap();
            drop(vault);
            let vault =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "binding", b"pass", 50)
                    .await
                    .unwrap();
            assert!(vault
                .load_vetkd_derived_binding(old.session_id, &binding.decision)
                .is_err());
            for b in [old, binding] {
                assert_eq!(
                    vault
                        .load_vetkd_derived_binding(b.session_id, &b.decision)
                        .unwrap(),
                    Some(b)
                );
            }
        });
    }

    #[test]
    fn durable_reservation_cannot_resume_after_open() {
        deterministic::Runner::seeded(231).start(|ctx| async move {
            let data = SignerVaultData::generate_fresh(
                2,
                ThresholdKeySlot::Ica,
                1,
                vec![1; 1280],
                vec![],
                BTreeMap::new(),
            );
            let mut vault = IsolatedSignerVault::create_with_rounds(
                ctx.child("a"),
                "scoped",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            let reserve = ConsumedNonceFrame {
                kind: NonceTombstoneKind::Reserve,
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                primary_id: 7,
                sub_slot: 0,
                bitmap: 0,
                key_id: [1; 32],
                request_digest: [2; 32],
                binding_digest: [3; 32],
            };
            vault.record_authorized(reserve).await.unwrap();
            drop(vault);
            let mut vault =
                IsolatedSignerVault::open_with_rounds(ctx.child("b"), "scoped", b"pass", 50)
                    .await
                    .unwrap();
            assert!(vault.is_bundle_consumed(7));
            assert!(vault.record_authorized(reserve).await.is_err());
            assert!(vault
                .record_authorized(ConsumedNonceFrame {
                    kind: NonceTombstoneKind::ConsumeSlots,
                    bitmap: 3,
                    ..reserve
                })
                .await
                .is_err());
        });
    }

    #[test]
    fn encrypted_signer_vault_persists_enforces_fixed_journal_wal_and_rotates_epoch() {
        let runner = deterministic::Runner::seeded(0x5174_6E01);
        runner.start(|context| async move {
            let share = vec![42u64; 1280];
            let blind = vec![7u64; 1536];
            let pairs: BTreeMap<NodeId, [u8; 32]> = [(2, [0x22; 32]), (3, [0x33; 32])].into();
            let data = SignerVaultData::generate_fresh(
                1,
                ThresholdKeySlot::Ica,
                1,
                share.clone(),
                blind,
                pairs,
            );
            let expected_ek = data.kem_ek.clone();

            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("create"),
                "signer-1",
                data,
                b"correct-horse-battery",
                100,
            )
            .await
            .unwrap();
            vault.consume_bundle(10).await.unwrap();
            vault.consume_vetkd_session(99).await.unwrap();
            assert!(vault.consume_bundle(10).await.is_err());
            assert!(vault.consume_vetkd_session(99).await.is_err());

            // Drop open exclusive handles before reopening the same Commonware Metadata partition.
            drop(vault);

            // Wrong passphrase must fail AEAD authentication.
            let bad_err = IsolatedSignerVault::open_with_rounds(
                context.child("bad_open"),
                "signer-1",
                b"wrong-passphrase",
                100,
            )
            .await
            .err()
            .expect("wrong passphrase must fail");
            assert!(
                bad_err.contains("VAULT_AUTH_FAILED"),
                "unexpected bad passphrase error: {bad_err}"
            );

            // Cold restart reloads exact share & 128-byte fixed::Journal WAL tombstones.
            let mut reopened = IsolatedSignerVault::open_with_rounds(
                context.child("reopen"),
                "signer-1",
                b"correct-horse-battery",
                100,
            )
            .await
            .unwrap();
            assert_eq!(reopened.data.epoch, 1);
            assert_eq!(reopened.data.kem_ek, expected_ek);
            assert_eq!(reopened.data.share_coeffs, share);
            assert!(reopened.is_bundle_consumed(10));
            assert!(reopened.is_vetkd_session_consumed(99));
            assert!(reopened.consume_bundle(10).await.is_err());

            // Rotate epoch 1 -> 2 atomically in Metadata and verify after cold restart.
            let (ek, dk) = qtn_zk::ml_kem_768_keygen().unwrap();
            let dk = Zeroizing::new(dk);
            let wrong = Zeroizing::new(qtn_zk::ml_kem_768_keygen().unwrap().1);
            assert!(reopened
                .rotate_epoch(
                    2,
                    vec![],
                    vec![],
                    [0; 32],
                    BTreeMap::new(),
                    ek,
                    wrong,
                    b"correct-horse-battery"
                )
                .await
                .is_err());
            assert_eq!(reopened.data.epoch, 1);
            assert_eq!(reopened.data.kem_ek, expected_ek);
            reopened
                .rotate_epoch(
                    2,
                    vec![99u64; 1280],
                    vec![11u64; 1536],
                    [0xEF; 32],
                    [(2, [0x44; 32])].into(),
                    ek,
                    dk.clone(),
                    b"correct-horse-battery",
                )
                .await
                .unwrap();
            drop(reopened);

            let after_rot = IsolatedSignerVault::open_with_rounds(
                context.child("after_rot"),
                "signer-1",
                b"correct-horse-battery",
                100,
            )
            .await
            .unwrap();
            assert_eq!(after_rot.data.epoch, 2);
            assert_eq!(after_rot.data.kem_ek.as_slice(), ek);
            assert!(after_rot.data.kem_dk.as_slice() == *dk);
            assert_eq!(after_rot.data.share_coeffs[0], 99);
            assert_eq!(*after_rot.data.share_salt, [0xEF; 32]);
            assert!(after_rot.is_bundle_consumed(10));
            assert!(after_rot.is_vetkd_session_consumed(99));
        });
    }

    #[test]
    fn signer_vault_survives_faulty_torn_writes_and_crash_recovery_with_zero_nonce_reuse() {
        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(0.45),
            mode: PartialWriteMode::Subset,
        });
        let cfg = deterministic::Config::default()
            .with_seed(0x5174_6E99)
            .with_storage_fault_config(faults);

        // Run 1: create vault, durably tombstone bundles 1..=8 & vetKD sessions 101..=104, rotate
        // epoch to 2, then append an unsynced tail frame right as power is cut (`start_and_recover`).
        let (_, ckpt1) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
            let data = SignerVaultData::generate_fresh(
                7,
                ThresholdKeySlot::Ica,
                1,
                vec![17u64; 1280],
                vec![5u64; 1536],
                [(1, [0x11; 32])].into(),
            );
            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("v1"),
                "faulty-signer-7",
                data,
                b"pq-threshold-pass",
                50,
            )
            .await
            .unwrap();
            for b in 1..=8 {
                vault.consume_bundle(b).await.unwrap();
            }
            for s in 101..=104 {
                vault.consume_vetkd_session(s).await.unwrap();
            }
            let (ek, dk) = qtn_zk::ml_kem_768_keygen().unwrap();
            vault
                .rotate_epoch(
                    2,
                    vec![88u64; 1280],
                    vec![9u64; 1536],
                    [0xAB; 32],
                    [(1, [0x77; 32])].into(),
                    ek,
                    Zeroizing::new(dk),
                    b"pq-threshold-pass",
                )
                .await
                .unwrap();
            // The reserve must survive loss of the subsequent protocol 21
            // bitmap. Neither a missing nor a torn tail may reopen this bundle.
            let reserve = ConsumedNonceFrame {
                kind: NonceTombstoneKind::Reserve,
                key_slot: ThresholdKeySlot::Ica,
                epoch: 2,
                primary_id: 999,
                sub_slot: 0,
                bitmap: 0,
                key_id: [1; 32],
                request_digest: [2; 32],
                binding_digest: [3; 32],
            };
            vault.record_authorized(reserve).await.unwrap();
            let _ = vault
                .append_unsynced_frame_for_fault_test(ConsumedNonceFrame {
                    kind: NonceTombstoneKind::ConsumeSlots,
                    bitmap: 3,
                    ..reserve
                })
                .await;
        });

        // Run 2: recover after torn-write crash, assert EVERY synced nonce tombstone & rotated epoch
        // share survived intact with zero nonce reuse, and continue appending new frames cleanly!
        deterministic::Runner::from(ckpt1).start(|context| async move {
            *context.storage_fault_config().write() = FaultConfig::default();
            let mut vault = IsolatedSignerVault::open_with_rounds(
                context.child("v2"),
                "faulty-signer-7",
                b"pq-threshold-pass",
                50,
            )
            .await
            .unwrap();
            assert_eq!(vault.data.epoch, 2);
            assert_eq!(vault.data.share_coeffs[0], 88);
            for b in 1..=8 {
                assert!(
                    vault.is_bundle_consumed(b),
                    "durable bundle {b} must remain tombstoned after torn-write crash"
                );
                assert!(vault.consume_bundle(b).await.is_err());
            }
            for s in 101..=104 {
                assert!(vault.is_vetkd_session_consumed(s));
                assert!(vault.consume_vetkd_session(s).await.is_err());
            }
            assert!(vault.is_bundle_consumed(999));
            assert!(vault.is_bundle_slot_consumed(999, 17));
            assert!(vault.consume_bundle(999).await.is_err());
            // Fresh bundle after recovery succeeds cleanly.
            vault.consume_bundle(1_000).await.unwrap();
            assert!(vault.is_bundle_consumed(1_000));
        });
    }

    #[test]
    fn signer_vault_refuses_overwrite_supports_independent_sub_slots_and_handles_write_faults_without_panic() {
        // 1. Overwrite guard & independent sub_slot consumption across restart.
        let runner = deterministic::Runner::seeded(0x5174_6E55);
        runner.start(|context| async move {
            let data = SignerVaultData::generate_fresh(
                3,
                ThresholdKeySlot::Ica,
                1,
                vec![7u64; 1280],
                vec![3u64; 1536],
                BTreeMap::new(),
            );
            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("v_create"),
                "signer-slots",
                data.clone(),
                b"vault-pass",
                50,
            )
            .await
            .unwrap();

            // Distinct sub-slots of bundle 42 must succeed independently!
            vault.consume_bundle_slot(42, 0, *b"SLOT000").await.unwrap();
            vault.consume_bundle_slot(42, 1, *b"SLOT001").await.unwrap();
            assert!(vault.consume_bundle_slot(42, 0, *b"SLOT000").await.is_err());
            assert!(vault.consume_bundle(42).await.is_err());
            assert!(vault.is_bundle_slot_consumed(42, 0));
            assert!(vault.is_bundle_slot_consumed(42, 1));
            assert!(!vault.is_bundle_slot_consumed(42, 2));

            // Whole-bundle consumption blocks EVERY slot of bundle 50.
            vault.consume_bundle(50).await.unwrap();
            assert!(vault.is_bundle_slot_consumed(50, 0));
            assert!(vault.is_bundle_slot_consumed(50, 7));
            assert!(vault.consume_bundle_slot(50, 7, [0u8; 7]).await.is_err());
            drop(vault);

            // Second `create_with_rounds` on the same partition must refuse overwrite!
            let dup_err = IsolatedSignerVault::create_with_rounds(
                context.child("v_overwrite"),
                "signer-slots",
                data,
                b"other-pass",
                50,
            )
            .await
            .err()
            .expect("second create must refuse overwrite");
            assert!(
                dup_err.contains("VAULT_ALREADY_EXISTS"),
                "unexpected overwrite error: {dup_err}"
            );

            // Reopen preserves slot-level granularity!
            let mut reopened = IsolatedSignerVault::open_with_rounds(
                context.child("v_reopen"),
                "signer-slots",
                b"vault-pass",
                50,
            )
            .await
            .unwrap();
            assert!(reopened.is_bundle_slot_consumed(42, 0));
            assert!(reopened.is_bundle_slot_consumed(42, 1));
            assert!(!reopened.is_bundle_slot_consumed(42, 2));
            reopened
                .consume_bundle_slot(42, 2, *b"SLOT002")
                .await
                .unwrap();
            assert!(reopened.consume_bundle_slot(50, 3, [0u8; 7]).await.is_err());
        });

        // 2. Non-zero write failure_rate must poison cleanly (return Err) instead of panicking!
        let cfg = deterministic::Config::default()
            .with_seed(0x5174_6E77)
            .with_storage_fault_config(FaultConfig::default());
        let (_, ckpt) = deterministic::Runner::new(cfg).start_and_recover(|context| async move {
            let data = SignerVaultData::generate_fresh(
                4,
                ThresholdKeySlot::Ica,
                1,
                vec![13u64; 1280],
                vec![5u64; 1536],
                BTreeMap::new(),
            );
            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("vf_init"),
                "signer-io-err",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            vault.consume_bundle(1).await.unwrap();

            // Inject 100% write failures so the next WAL sync MUST fail cleanly without panicking.
            *context.storage_fault_config().write() = FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(1.0),
                retention_rate: probability!(0.0),
                mode: PartialWriteMode::Subset,
            });
            let mut hit_err = false;
            for b in 2..=10u64 {
                if let Err(e) = vault.consume_bundle(b).await {
                    hit_err = true;
                    assert!(
                        vault.is_poisoned(),
                        "failed ownership-consuming WAL sync must mark vault poisoned (err={e})"
                    );
                    break;
                }
            }
            assert!(hit_err, "100% write fault must surface Err from consume_bundle");
            // Subsequent call on poisoned handle MUST return Err (zero `.expect()` panic!).
            let follow_err = vault.consume_bundle(99).await.unwrap_err();
            assert!(
                follow_err.contains("SIGNER_VAULT_POISONED"),
                "expected SIGNER_VAULT_POISONED, got: {follow_err}"
            );
        });

        // Clear faults and reopen cleanly: durable bundle 1 survived!
        deterministic::Runner::from(ckpt).start(|context| async move {
            *context.storage_fault_config().write() = FaultConfig::default();
            let mut recovered = IsolatedSignerVault::open_with_rounds(
                context.child("vf_recover"),
                "signer-io-err",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(!recovered.is_poisoned());
            assert!(recovered.is_bundle_consumed(1));
            recovered.consume_bundle(200).await.unwrap();
            assert!(recovered.is_bundle_consumed(200));
        });
    }

    #[test]
    fn vault_v23_rejects_v22_headers_and_mismatched_vetkd_openings() {
        use qtn_core::committee::vetkd_share_to_vault_bytes;
        use qtn_core::pq_vetkd::run_pq_vetkd_dkg;
        use qtn_core::shamir::setup_pairwise_prf_network;
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;

        let mut rng = ChaCha20Rng::seed_from_u64(0x5632_3301);
        let prf = setup_pairwise_prf_network(5, &mut rng);
        let (_mpk, reps) = run_pq_vetkd_dkg(3, 5, &prf, &mut rng);
        let good_vetkd = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            vetkd_share_to_vault_bytes(&reps[&1]),
            prf[&1].peer_seeds.clone(),
        );
        let mut raw_enc = encrypt_vault_bytes(&good_vetkd, b"v23-pass", 50).unwrap();
        let reopened = decrypt_vault_bytes(&raw_enc, b"v23-pass", 50).unwrap();
        assert!(reopened.has_active_share());
        assert_eq!(
            reopened.active_share_commitment().unwrap(),
            reps[&1].public_anchor.anchor_commitment(1, 1).unwrap()
        );

        // Downgrading the vault header to an older format MUST be rejected immediately at open (`Z07`, `X-03`),
        // and `kdf_rounds == 0` must fail closed:
        assert!(encrypt_vault_bytes(&good_vetkd, b"v24-pass", 0).is_err());
        raw_enc[8..10].copy_from_slice(&23u16.to_be_bytes());
        let ver23_err = decrypt_vault_bytes(&raw_enc, b"v23-pass", 50).unwrap_err();
        assert!(ver23_err.contains("VAULT_UNSUPPORTED_VERSION: 23"));
        raw_enc[8..10].copy_from_slice(&22u16.to_be_bytes());
        let ver_err = decrypt_vault_bytes(&raw_enc, b"v23-pass", 50).unwrap_err();
        assert!(ver_err.contains("VAULT_UNSUPPORTED_VERSION: 22"));

        // VetKd vault carrying legacy u64 `share_coeffs` MUST be rejected (`Z07`):
        let legacy_stuffed = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::VetKd,
            1,
            vec![1, 2, 3],
            vec![],
            BTreeMap::new(),
        );
        assert!(encrypt_vault_bytes(&legacy_stuffed, b"v23-pass", 50).is_err());

        // Tampered VetKd private trapdoor opening inside vault MUST be rejected (`V14`):
        let mut bad_rep = reps[&1].clone();
        bad_rep.s_pad[0][0][0] = if bad_rep.s_pad[0][0][0] == 1 { -1 } else { 1 };
        let bad_vetkd = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            vetkd_share_to_vault_bytes(&bad_rep),
            prf[&1].peer_seeds.clone(),
        );
        assert!(encrypt_vault_bytes(&bad_vetkd, b"v23-pass", 50).is_err());
    }

    #[test]
    fn detached_vetkd_slots_survive_restart_and_expire_only_after_disputes() {
        use qtn_core::pq_vetkd::{
            replica_vetkd_share_to_vault_bytes, run_pq_vetkd_dkg_with_ids, vetkd_epoch_header,
        };
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(351);
        let books = qtn_core::shamir::setup_pairwise_prf_network(4, &mut rng);
        let (master, mut reps) =
            run_pq_vetkd_dkg_with_ids(2, 3, &[1, 2, 3, 4], 1, &books, &mut rng).unwrap();
        let mut rep = reps.remove(&1).unwrap();
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            2,
            replica_vetkd_share_to_vault_bytes(&rep),
            books[&1].peer_seeds.clone(),
        );
        // Exercise real-sized independent envelopes without a distributed
        // ceremony. These duplicate polynomials are only a storage fixture.
        let template = rep.perturbation_pool[&0].clone();
        let flat = Zeroizing::new(
            template
                .perturb_polys
                .iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
        );
        for id in 1..=440 {
            let mut slot = template.clone();
            slot.slot_id = id;
            rng.fill(&mut slot.salt_perturb);
            slot.perturbation_commitment =
                qtn_zk::compute_mp12_perturbation_commitment(2, id, 1, &flat, &slot.salt_perturb)
                    .unwrap();
            rep.public_anchor
                .perturb_commitments
                .insert(id, ByteArray::new(slot.perturbation_commitment));
            rep.public_anchor
                .pool_v_off_packed
                .insert(id, ByteBuf::from(slot.v_off_packed.clone()));
            rep.perturbation_pool.insert(id, slot);
        }
        let frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::VetKdSession,
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 2,
            primary_id: 42,
            sub_slot: 810,
            bitmap: 440,
            key_id: master.master_key_id().unwrap(),
            request_digest: [1; 32],
            binding_digest: [2; 32],
        };
        assert_eq!(
            ConsumedNonceFrame::decode(
                ConsumedNonceFrame {
                    bitmap: 1_000_000,
                    ..frame
                }
                .encode()
            )
            .unwrap()
            .bitmap,
            1_000_000
        );
        let binding = VetKdDerivedBinding {
            decision: ByteArray::new(frame.binding_digest),
            epoch: 2,
            session_id: 42,
            slot_id: 440,
            delta_z_digest: ByteArray::new([3; 32]),
            transcript_digest: ByteArray::new([4; 32]),
            output_digest: ByteArray::new([5; 32]),
            retain_through: 101,
            path: None,
        };
        deterministic::Runner::seeded(351).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("first"),
                "stock",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            v.save_pool_slots(&rep, 1, 441).await.unwrap();
            let mut next = v.data.clone();
            let mut header = vetkd_epoch_header(&rep).unwrap();
            assert!(header.len() < MAX_ENCRYPTED_VAULT_BYTES / 8);
            next.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *header)));
            let root = next.active_share_commitment().unwrap();
            v.stage_pool(&next, b"pass").await.unwrap();
            v.accept_pool(next, root).await.unwrap();
            drop(rep);
            let loaded = v.load_cached_vetkd_share(2, &master).unwrap();
            assert!(loaded.has_available_slot(440));
            assert!(loaded.perturbation_pool.is_empty());
            assert!(v.open_reserved_slot(&loaded, &frame).is_err());
            v.record_authorized(frame).await.unwrap();
            assert!(!loaded.has_available_slot(440));
            v.open_reserved_slot(&loaded, &frame).unwrap();
            v.record_vetkd_derived_binding(&binding).await.unwrap();
            drop(loaded);
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("recovered"), "stock", b"pass", 50)
                    .await
                    .unwrap();
            let loaded = v.load_cached_vetkd_share(2, &master).unwrap();
            assert!(!loaded.has_available_slot(440));
            assert_eq!(
                loaded.runtime_slots.lock().unwrap().consumed_slots[&440],
                (42, [3; 32])
            );
            assert!(v
                .record_authorized(ConsumedNonceFrame {
                    primary_id: 43,
                    sub_slot: 811,
                    ..frame
                })
                .await
                .is_err());
            v.observe_legacy_slot_usage(2, 60, 439).unwrap();
            v.checkpoint(101, [1; 32], 810, [11; 32]).await.unwrap();
            v.open_reserved_slot(&loaded, &frame).unwrap();
            v.checkpoint(102, [2; 32], 810, [11; 32]).await.unwrap();
            assert!(v.open_reserved_slot(&loaded, &frame).is_err());
            assert!(v.has_slot_record(&loaded, 439));
            assert!(!v.has_slot_record(&loaded, 438));
            assert!(v
                .load_vetkd_derived_binding(42, &frame.binding_digest)
                .unwrap()
                .is_none());
            assert!(v.record_authorized(frame).await.is_err());
        });
    }

    #[test]
    fn staged_pool_survives_restart_and_needs_finalized_commitment() {
        use qtn_core::pq_vetkd::{
            replenish_vetkd_perturbation_pool_dev, run_pq_vetkd_dkg,
            try_replica_vetkd_share_to_vault_bytes,
        };
        use rand::SeedableRng;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(3921);
        let books = qtn_core::shamir::setup_pairwise_prf_network(4, &mut rng);
        let (master, mut replicas) = run_pq_vetkd_dkg(3, 4, &books, &mut rng);
        let old = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            try_replica_vetkd_share_to_vault_bytes(&replicas[&1]).unwrap(),
            books[&1].peer_seeds.clone(),
        );
        let first = replenish_vetkd_perturbation_pool_dev(&mut replicas, 1, &mut rng).unwrap()[0];
        let dir = std::env::temp_dir().join(format!(
            "qtn-stage-test-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        assert!(
            replicas
                .get_mut(&1)
                .unwrap()
                .attach_perturbation_spill_dir(&dir)
                .unwrap()
                > 0
        );
        let mut next = old.clone();
        let mut bytes = try_replica_vetkd_share_to_vault_bytes(&replicas[&1]).unwrap();
        next.vetkd_mp12_payload.as_mut().unwrap().as_mut().zeroize();
        next.vetkd_mp12_payload = Some(ByteBuf::from(std::mem::take(&mut *bytes)));
        let expected = next.active_share_commitment().unwrap();
        drop(replicas);
        std::fs::remove_dir_all(dir).unwrap();
        commonware_runtime::deterministic::Runner::seeded(123).start(|context| async move {
            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("initial"),
                "pool",
                old,
                b"pass",
                50,
            )
            .await
            .unwrap();
            slots::provision(&mut vault.vetkd_slots, &mut next, Some(&mut vault.poisoned))
                .await
                .unwrap();
            vault.stage_pool(&next, b"pass").await.unwrap();
            drop(vault);
            let mut vault = IsolatedSignerVault::open_with_rounds(
                context.child("recovery"),
                "pool",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(!vault
                .load_cached_vetkd_share(1, &master)
                .unwrap()
                .has_available_slot(first));
            let staged = vault.pending_pool(b"pass").unwrap().unwrap();
            assert!(vault.accept_pool(staged, [0; 32]).await.is_err());
            let staged = vault.pending_pool(b"pass").unwrap().unwrap();
            vault.accept_pool(staged, expected).await.unwrap();
            assert!(vault
                .load_cached_vetkd_share(1, &master)
                .unwrap()
                .has_available_slot(first));
            drop(vault);
            let mut vault = IsolatedSignerVault::open_with_rounds(
                context.child("activated"),
                "pool",
                b"pass",
                50,
            )
            .await
            .unwrap();
            assert!(vault.pending_pool(b"pass").unwrap().is_none());
            assert!(vault
                .load_cached_vetkd_share(1, &master)
                .unwrap()
                .has_available_slot(first));
        });
    }

    #[test]
    fn test_s03_s06_large_node_id_and_batched_confirm_headers() {
        use commonware_runtime::deterministic;
        use qtn_core::threshold::{Headers, Id};

        let key_id = [0x77u8; 32];
        let req_digest = [0x88u8; 32];
        let sparse_ids: Vec<u32> = vec![101, 205, 512, 1024, 4096, 16384, 32768, 60000, 65535];
        let mut headers: Headers = BTreeMap::new();
        for &id in &sparse_ids {
            headers.insert(id, Id::new([(id & 0xFF) as u8 ^ 0xA5; 32]));
        }

        let headers_first = headers.clone();
        let (_, ckpt) = deterministic::Runner::default().start_and_recover(|context| async move {
            let mut vault = IsolatedSignerVault::create_with_rounds(
                context.child("s03_s06"),
                "signer-s03-s06",
                SignerVaultData::generate_fresh(
                    101,
                    ThresholdKeySlot::Ica,
                    1,
                    vec![],
                    vec![],
                    BTreeMap::new(),
                ),
                b"pass",
                50,
            )
            .await
            .unwrap();

            let base_frame = ConsumedNonceFrame {
                kind: NonceTombstoneKind::Ready,
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                primary_id: 7,
                sub_slot: 0,
                bitmap: 0,
                key_id,
                request_digest: req_digest,
                binding_digest: [0u8; 32],
            };

            // `S03` + `S06`: Confirming 9 sparse large NodeIds (`101..=65535`) succeeds in ONE batched sync!
            vault.confirm_headers(base_frame, &headers_first).await.unwrap();
            // Idempotent re-confirmation of same headers succeeds with 0 new writes:
            vault.confirm_headers(base_frame, &headers_first).await.unwrap();

            // Conflicting digest for any large NodeId MUST be rejected:
            let mut conflicting = headers_first.clone();
            conflicting.insert(65535, Id::new([0xFF; 32]));
            assert!(vault.confirm_headers(base_frame, &conflicting).await.is_err());

            // Shrinking coverage MUST be rejected:
            let mut shrunk = headers_first.clone();
            shrunk.remove(&101);
            assert!(vault.confirm_headers(base_frame, &shrunk).await.is_err());
        });

        // Cold restart recovery MUST preserve all 9 exact sparse large NodeIds (`101..=65535`)!
        deterministic::Runner::from(ckpt).start(|context| async move {
            let mut recovered = IsolatedSignerVault::open_with_rounds(
                context.child("s03_s06_reopen"),
                "signer-s03-s06",
                b"pass",
                50,
            )
            .await
            .unwrap();
            let base_frame = ConsumedNonceFrame {
                kind: NonceTombstoneKind::Ready,
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                primary_id: 7,
                sub_slot: 0,
                bitmap: 0,
                key_id,
                request_digest: req_digest,
                binding_digest: [0u8; 32],
            };
            // Re-confirming original headers after restart passes, while adding a 10th sparse NodeId works:
            let mut extended = headers.clone();
            extended.insert(65000, Id::new([0x33; 32]));
            recovered
                .confirm_headers(base_frame, &extended)
                .await
                .unwrap();
            // Rejecting conflict on a recovered large NodeId proves exact NodeId persisted across WAL reload:
            let mut conflict = extended.clone();
            conflict.insert(60000, Id::new([0x01; 32]));
            assert!(recovered.confirm_headers(base_frame, &conflict).await.is_err());
        });
    }
}
