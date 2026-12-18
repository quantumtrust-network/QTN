//! Short-lived secret material. Individual slot and receiver envelopes use
//! epoch-local keying and distinct AAD. Only ciphertext enters Metadata.
use super::*;
use qtn_core::{
    signing_batch::{Outbox, SlotLeaf},
    threshold::{Id, Manifest, SigningAttempt},
};
use qtn_zk::{
    delivery::Tree,
    threshold::{hash, Block, Hash, Opening, Position},
};

const FIRST_NONCE: u8 = 1;
pub(super) const ALLOCATION: u8 = 19;
const FIRST_DELIVERY: u8 = 64;
const MAX_BUNDLES: usize = 32;
const MAX_DISPUTE_BATCHES: usize = 1024;
const SEALED_SEED: usize = 12 + 32 + 16;
const OPENING_SIZE: usize = 32 + L * 256 * 4;

// Only the active epoch and its immediate successor can coexist. The
// retiring bank is cleared before it can be selected for a third epoch.
pub(super) fn bank(epoch: u64) -> u8 {
    if epoch % 2 == 1 {
        0
    } else {
        20
    }
}
fn nonce_key(epoch: u64, bundle: u64, slot: u8) -> U64 {
    U64::new(bank(epoch) + FIRST_NONCE + slot, bundle)
}
// A dispute can outlive two epoch rotations. Include the entire epoch,
// bundle and batch instead of reusing one of the two nonce banks.
pub(super) type DeliveryKey = commonware_utils::sequence::fixed_bytes::FixedBytes<17>;
fn delivery_key(s: &SigningAttempt) -> Result<DeliveryKey, String> {
    if s.batch.batch_idx as usize >= qtn_zk::threshold::SLOTS {
        return Err("invalid delivery batch".into());
    }
    let mut key = [0; 17];
    key[0] = FIRST_DELIVERY + s.batch.batch_idx as u8;
    key[1..9].copy_from_slice(&s.batch.attempt.exec_epoch.to_be_bytes());
    key[9..].copy_from_slice(&s.batch.bundle_id.to_be_bytes());
    Ok(DeliveryKey::new(key))
}
fn bundle_context(id: Hash, m: &Manifest) -> Result<Hash, String> {
    hash("VaultNonce", &(Id::new(id), m))
}

impl SignerVaultData {
    fn material_cipher(&self, key: &impl AsRef<[u8]>) -> ChaCha20Poly1305 {
        let mut h = Sha3_256::new();
        h.update(b"QTN-THRESHOLD-21-VAULT-MATERIAL|");
        h.update([slot_to_u8(self.key_slot)]);
        h.update(key.as_ref());
        if key.as_ref()[0] >= FIRST_DELIVERY {
            // The holder identity persists across transport rotation and
            // renumbering. Used for dispute seeds and scoped retention records.
            h.update(b"Dispute");
            h.update(self.auth_sk_seed.as_slice());
        } else {
            h.update(self.node_id.to_be_bytes());
            h.update(self.epoch.to_be_bytes());
            h.update(self.kem_dk.as_slice());
        }
        let secret = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        ChaCha20Poly1305::new((&*secret).into())
    }
    pub(super) fn seal_material(
        &self,
        key: &impl AsRef<[u8]>,
        aad: &[u8],
        value: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nonce: [u8; 12] = os_seeded_rng().random();
        let mut out = nonce.to_vec();
        out.extend(
            self.material_cipher(key)
                .encrypt((&nonce).into(), Payload { aad, msg: value })
                .map_err(|_| "material encryption failed")?,
        );
        Ok(out)
    }
    pub(super) fn open_material(
        &self,
        key: &impl AsRef<[u8]>,
        aad: &[u8],
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let nonce: [u8; 12] = data
            .get(..12)
            .ok_or("truncated material")?
            .try_into()
            .unwrap();
        self.material_cipher(key)
            .decrypt(
                (&nonce).into(),
                Payload {
                    aad,
                    msg: &data[12..],
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| "material authentication failed".into())
    }
}

type Meta<E> = Metadata<E, U64, Vec<u8>>;
pub(super) async fn partition<E: StorageContext, K: commonware_utils::Span>(
    context: &E,
    prefix: &str,
    name: &'static str,
) -> Result<Metadata<E, K, Vec<u8>>, String> {
    Metadata::init(
        context.child(name),
        MetadataConfig {
            partition: format!("{prefix}-{name}"),
            codec_config: ((0..=MAX_ENCRYPTED_VAULT_BYTES).into(), ()),
        },
    )
    .await
    .map_err(|e| format!("open {name}: {e}"))
}
impl<E: StorageContext> IsolatedSignerVault<E> {
    async fn sync_stock(&mut self) -> Result<(), String> {
        self.poisoned = true;
        let stock = self.nonce_meta.take().ok_or("missing nonce stock")?;
        self.nonce_meta = Some(
            stock
                .sync()
                .await
                .map_err(|e| format!("sync nonce stock: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }
    async fn sync_disputes(&mut self) -> Result<(), String> {
        self.poisoned = true;
        let seeds = self
            .dispute_meta
            .take()
            .ok_or("missing dispute partition")?;
        self.dispute_meta = Some(
            seeds
                .sync()
                .await
                .map_err(|e| format!("sync dispute seeds: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }
    pub(super) async fn expire_disputes(&mut self, height: u64) -> Result<(), String> {
        let meta = self
            .dispute_meta
            .as_mut()
            .ok_or("missing dispute partition")?;
        let expired: Vec<_> = meta
            .keys()
            .filter(|k| {
                meta.get(k)
                    .and_then(|v| v.get(..8))
                    .is_none_or(|raw| height >= u64::from_be_bytes(raw.try_into().unwrap()))
            })
            .cloned()
            .collect();
        if expired.is_empty() {
            return Ok(());
        }
        for key in expired {
            meta.remove(&key);
        }
        self.sync_disputes().await
    }
    pub(super) async fn erase_nonce_bank(&mut self, epoch: u64) -> Result<(), String> {
        let stock = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
        let keys: Vec<_> = stock
            .keys()
            .filter(|k| (bank(epoch) + FIRST_NONCE..bank(epoch) + ALLOCATION).contains(&k.prefix()))
            .cloned()
            .collect();
        for k in keys {
            stock.remove(&k);
        }
        self.sync_stock().await
    }
    async fn sync_material(&mut self, meta: Meta<E>) -> Result<(), String> {
        self.poisoned = true;
        self.vault_meta = Some(
            meta.sync()
                .await
                .map_err(|e| format!("sync encrypted signer material: {e}"))?,
        );
        self.poisoned = false;
        Ok(())
    }
    pub(super) async fn discard_interrupted(&mut self) -> Result<(), String> {
        self.retire_allocations(None).await?;
        let meta = self.nonce_meta.as_ref().ok_or("missing vault")?;
        let keys: Vec<_> = meta
            .keys()
            .cloned()
            .filter(|k| {
                (bank(self.data.epoch) + FIRST_NONCE..=bank(self.data.epoch) + ALLOCATION)
                    .contains(&k.prefix())
                    && self.is_bundle_consumed(k.value())
            })
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        let meta = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
        for k in keys {
            meta.remove(&k);
        }
        self.sync_stock().await
    }

    /// Spare holders never vote to allocate and therefore have no local
    /// expiry. Reclaim their unused ciphertexts only from finalized spent
    /// ranges for this exact issuer and epoch. A range can have gaps.
    pub(crate) async fn sweep_spent_stock(
        &mut self,
        ranges: &BTreeMap<u64, u64>,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let base = bank(self.data.epoch);
        let main = self.vault_meta.as_ref().ok_or("missing vault")?;
        let stock = self.nonce_meta.as_ref().ok_or("missing nonce stock")?;
        let stale: Vec<_> = stock
            .keys()
            .filter(|k| {
                let bundle = k.value();
                (base + FIRST_NONCE..base + ALLOCATION).contains(&k.prefix())
                    && ranges
                        .range(..=bundle)
                        .next_back()
                        .is_some_and(|(_, &end)| bundle <= end)
                    && main.get(&U64::new(base + ALLOCATION, bundle)).is_none()
                    && !self.is_bundle_consumed(bundle)
            })
            .cloned()
            .collect();
        if stale.is_empty() {
            return Ok(());
        }
        let stock = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
        for k in stale {
            stock.remove(&k);
        }
        self.sync_stock().await
    }

    /// Import only a locally verified offline manifest. Match every opening
    /// to its position and verify the complete tree before persisting any.
    pub async fn stage_nonce_bundle(
        &mut self,
        key_id: Hash,
        m: &Manifest,
        leaves: &[SlotLeaf],
        nonces: Vec<Opening>,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let bundle = m.bundle_id;
        let node = self.data.node_id;
        let meta = self.nonce_meta.as_ref().ok_or("missing vault")?;
        let slots_len = qtn_zk::threshold::SLOTS;
        if bundle == 0
            || self.data.key_slot == ThresholdKeySlot::VetKd
            || key_id == [0; 32]
            || !m.holders.contains(&node)
            || leaves.len() != slots_len
            || nonces.len() != slots_len
            || self.is_bundle_consumed(bundle)
            || self
                .vault_meta
                .as_ref()
                .ok_or("missing vault")?
                .get(&U64::new(bank(self.data.epoch) + ALLOCATION, bundle))
                .is_some()
            || meta.keys().any(|k| {
                (bank(self.data.epoch) + FIRST_NONCE..=bank(self.data.epoch) + ALLOCATION)
                    .contains(&k.prefix())
                    && k.value() == bundle
            })
            || meta
                .keys()
                .filter(|k| {
                    (bank(self.data.epoch) + FIRST_NONCE..bank(self.data.epoch) + ALLOCATION)
                        .contains(&k.prefix())
                })
                .count()
                + slots_len
                > MAX_BUNDLES * slots_len
        {
            return Err("invalid, spent or excess nonce bundle".into());
        }
        let slot = self.data.key_slot.tag_byte();
        qtn_zk::threshold::batch_slots(slot, m.width, 0)?;
        let pos = Position {
            slot,
            epoch: self.data.epoch,
            bundle,
            sender: node,
        };
        let raw = leaves
            .iter()
            .map(|l| cbor2::to_canonical_vec(l).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        if Tree::new("SigningSlots", &raw)?.root() != m.slots_root {
            return Err("wrong slots root".into());
        }
        let aad = bundle_context(key_id, m)?;
        let mut sealed = Vec::new();
        for (i, (leaf, o)) in leaves.iter().zip(&nonces).enumerate() {
            if i != leaf.slot as usize
                || o.coeffs.len() != L * 256
                || leaf.nonces.get(&node) != Some(&Id::new(pos.commit(Block::Nonce(leaf.slot), o)?))
            {
                return Err("wrong offline opening".into());
            }
            let mut plain = Zeroizing::new(Vec::with_capacity(OPENING_SIZE));
            plain.extend(o.salt);
            for &x in &o.coeffs {
                plain.extend((x as u32).to_be_bytes());
            }
            let k = nonce_key(self.data.epoch, bundle, leaf.slot);
            sealed.push((k.clone(), self.data.seal_material(&k, &aad, &plain)?));
        }
        let meta = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
        for (k, v) in sealed {
            meta.put(k, v);
        }
        self.sync_stock().await
    }

    /// Journal the lifetime before releasing an allocation vote, including
    /// holders that will never be selected as senders or MPC participants.
    pub(crate) async fn assign_bundle(
        &mut self,
        bundle: u64,
        order: &qtn_core::threshold::OrderContext,
        authorization: Hash,
    ) -> Result<(), String> {
        let k = U64::new(bank(self.data.epoch) + ALLOCATION, bundle);
        let data = [
            order.expires_at_height.to_be_bytes().as_slice(),
            order.key_id.as_slice(),
            order.request_digest.as_slice(),
            &authorization,
        ]
        .concat();
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        if let Some(old) = meta.get(&k) {
            if *self.data.open_material(&k, b"Allocation", old)? != data {
                return Err("conflicting bundle assignment".into());
            }
            return Ok(());
        }
        let sealed = self.data.seal_material(&k, b"Allocation", &data)?;
        let mut meta = self.take_vault_meta()?;
        meta.put(k, sealed);
        self.sync_material(meta).await
    }

    /// None means cold recovery. No runtime state can authorize continuation.
    pub(super) async fn retire_allocations(&mut self, height: Option<u64>) -> Result<(), String> {
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let mut retired = Vec::new();
        for k in meta
            .keys()
            .filter(|k| k.prefix() == bank(self.data.epoch) + ALLOCATION)
        {
            let raw = self.data.open_material(
                k,
                b"Allocation",
                meta.get(k).ok_or("missing allocation")?,
            )?;
            if raw.len() != 104 {
                return Err("corrupt allocation".into());
            }
            let until = u64::from_be_bytes(raw[..8].try_into().unwrap());
            if height.is_none_or(|h| h >= until) {
                retired.push((
                    k.value(),
                    raw[8..40].try_into().unwrap(),
                    raw[40..72].try_into().unwrap(),
                ));
            }
        }
        for (bundle, key, request) in retired {
            self.close_bundle(bundle, key, request).await?;
        }
        Ok(())
    }

    pub(crate) async fn close_bundle(
        &mut self,
        bundle: u64,
        key_id: Hash,
        request_digest: Hash,
    ) -> Result<(), String> {
        let k = U64::new(bank(self.data.epoch) + ALLOCATION, bundle);
        if let Some(raw) = self.vault_meta.as_ref().ok_or("missing vault")?.get(&k) {
            let data = self.data.open_material(&k, b"Allocation", raw)?;
            if data.len() != 104 || data[8..40] != key_id || data[40..72] != request_digest {
                return Err("wrong bundle assignment".into());
            }
        }
        let mut frame = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Reserve,
            key_slot: self.data.key_slot,
            epoch: self.data.epoch,
            primary_id: bundle,
            sub_slot: 0,
            bitmap: 0,
            key_id,
            request_digest,
            binding_digest: hash(
                "RetireBundle",
                &(Id::new(key_id), bundle, Id::new(request_digest)),
            )?,
        };
        if let Some(last) = self.latest_reservation(&frame) {
            if last.request_digest != request_digest {
                return Err("wrong bundle assignment".into());
            }
            if last.kind == NonceTombstoneKind::Close {
                // A crash can leave an older allocation snapshot behind a
                // synced close. Do not carry its ciphertext into a reused bank.
                self.vault_meta.as_mut().ok_or("missing vault")?.remove(&k);
                return Ok(());
            }
            frame.sub_slot = last.sub_slot;
        } else {
            self.record_authorized(frame).await?;
        }
        frame.kind = NonceTombstoneKind::Close;
        frame.bitmap = ALL_SLOTS;
        self.record_authorized(frame).await?;
        Ok(())
    }

    /// After reservation, only the immediate successor of a durable decision
    /// may use still-sealed slots. The worker additionally checks L1 rejection.
    pub(crate) fn check_preparation(
        &self,
        key_id: Hash,
        m: &Manifest,
        batch: u32,
    ) -> Result<(), String> {
        let slots = qtn_zk::threshold::batch_slots(self.data.key_slot.tag_byte(), m.width, batch)?;
        if !m.holders.contains(&self.data.node_id) {
            return Err("unheld bundle".into());
        }
        if self.is_bundle_consumed(m.bundle_id) {
            let last = self
                .journal_index
                .reservations
                .get(&(self.data.key_slot, key_id, self.data.epoch, m.bundle_id))
                .ok_or("missing prior decision")?;
            if last.kind != NonceTombstoneKind::Decision
                || last.sub_slot.checked_add(1) != Some(batch)
                || last.bitmap != (1u32 << slots[0]) - 1
            {
                return Err("closed, stale or noncontiguous batch".into());
            }
        }
        self.check_slots(key_id, m, slots)
    }

    /// Check every authenticated envelope before voting to allocate this manifest.
    /// Do not retain an opening or mark it reusable after a restart.
    pub(crate) fn check_bundle(&self, key_id: Hash, m: &Manifest) -> Result<(), String> {
        self.check_not_poisoned()?;
        if self.is_bundle_consumed(m.bundle_id) || !m.holders.contains(&self.data.node_id) {
            return Err("spent or unheld bundle".into());
        }
        self.check_slots(key_id, m, 0..qtn_zk::threshold::SLOTS as u8)
    }
    fn check_slots(
        &self,
        key_id: Hash,
        m: &Manifest,
        slots: impl IntoIterator<Item = u8>,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let meta = self.nonce_meta.as_ref().ok_or("missing vault")?;
        let aad = bundle_context(key_id, m)?;
        for i in slots {
            let k = nonce_key(self.data.epoch, m.bundle_id, i);
            let data = meta.get(&k).ok_or("missing offline slot")?;
            if self.data.open_material(&k, &aad, data)?.len() != OPENING_SIZE {
                return Err("invalid encrypted slot".into());
            }
        }
        Ok(())
    }

    /// Read and durably discard only after the fsynced ConsumeSlots barrier.
    pub(crate) async fn take_nonces(
        &mut self,
        frame: ConsumedNonceFrame,
        m: &Manifest,
        slots: &[u8],
    ) -> Result<Vec<Opening>, String> {
        self.check_not_poisoned()?;
        if frame.kind != NonceTombstoneKind::ConsumeSlots
            || self.latest_reservation(&frame) != Some(frame)
            || frame.primary_id != m.bundle_id
            || frame.epoch != self.data.epoch
            || slots
                != qtn_zk::threshold::batch_slots(
                    frame.key_slot.tag_byte(),
                    m.width,
                    frame.sub_slot,
                )?
        {
            return Err("missing nonce WAL barrier".into());
        }
        let meta = self.nonce_meta.as_ref().ok_or("missing vault")?;
        let aad = bundle_context(frame.key_id, m)?;
        let mut out = Vec::with_capacity(slots.len());
        for &i in slots {
            let k = nonce_key(self.data.epoch, m.bundle_id, i);
            let bytes = meta.get(&k).ok_or("missing offline nonce")?;
            let raw = self.data.open_material(&k, &aad, bytes)?;
            if raw.len() != OPENING_SIZE || frame.bitmap & (1 << i) == 0 {
                return Err("invalid nonce slot".into());
            }
            out.push(Opening {
                salt: raw[..32].try_into().unwrap(),
                coeffs: raw[32..]
                    .chunks_exact(4)
                    .map(|x| u32::from_be_bytes(x.try_into().unwrap()) as u64)
                    .collect(),
            });
        }
        let meta = self.nonce_meta.as_mut().ok_or("missing nonce stock")?;
        for &i in slots {
            meta.remove(&nonce_key(self.data.epoch, m.bundle_id, i));
        }
        // WAL replay invalidates the full interrupted allocation on recovery.
        Ok(out)
    }

    /// Store a separate authenticated envelope for each possible complaint.
    /// The original ciphertext and path must be supplied again by the receiver.
    pub(crate) async fn retain_delivery(
        &mut self,
        s: &SigningAttempt,
        header: Id,
        out: &Outbox,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        let k = delivery_key(s)?;
        let until = s.batch.attempt.order.expires_at_height;
        let meta = self.dispute_meta.as_ref().ok_or("missing vault")?;
        let n = out.deliveries.len();
        let max_node = qtn_zk::poseidon::MAX_HEADER_NODE_ID;
        if meta.get(&k).is_some()
            || meta.keys().count() >= MAX_DISPUTE_BATCHES
            || out.seeds.len() != n
            || !(2..=qtn_core::committee::MAX_COMMITTEE_MEMBERS).contains(&n)
            || out
                .deliveries
                .iter()
                .any(|d| !(1..=max_node).contains(&d.receiver))
            || out
                .deliveries
                .windows(2)
                .any(|w| w[0].receiver >= w[1].receiver)
        {
            return Err("invalid or full delivery retention".into());
        }
        let mut sealed = until.to_be_bytes().to_vec();
        sealed.extend_from_slice(&*header);
        for (i, (delivery, seed)) in out.deliveries.iter().zip(out.seeds.iter()).enumerate() {
            Tree::verify(
                "SigningCiphertexts",
                out.header.ciphertext_root,
                i,
                n,
                &delivery.ciphertext,
                &delivery.path,
            )?;
            let aad = delivery_aad(&s.batch, until, header, delivery)?;
            sealed.extend(delivery.receiver.to_be_bytes());
            sealed.extend(self.data.seal_material(&k, &aad, seed)?);
        }
        let meta = self
            .dispute_meta
            .as_mut()
            .ok_or("missing dispute partition")?;
        meta.put(k, sealed);
        self.sync_disputes().await
    }

    pub(crate) fn open_complaint(
        &self,
        s: &SigningAttempt,
        header: Id,
        delivery: &qtn_core::signing_batch::DirectedCiphertext,
    ) -> Result<Zeroizing<Hash>, String> {
        let height = self.verified_checkpoint()?.ok_or("missing checkpoint")?.0;
        self.check_not_poisoned()?;
        let k = delivery_key(s)?;
        let data = self
            .dispute_meta
            .as_ref()
            .and_then(|m| m.get(&k))
            .ok_or("delivery seed unavailable")?;
        let until = s.batch.attempt.order.expires_at_height;
        let entry_len = 4 + SEALED_SEED;
        if data.get(..8) != Some(until.to_be_bytes().as_slice())
            || data.get(8..40) != Some(header.as_slice())
            || height >= until
            || !(1..=qtn_zk::poseidon::MAX_HEADER_NODE_ID).contains(&delivery.receiver)
            || (data.len() - 40) % entry_len != 0
        {
            return Err("expired or invalid complaint".into());
        }
        let raw = data[40..]
            .chunks_exact(entry_len)
            .find(|chunk| u32::from_be_bytes(chunk[..4].try_into().unwrap()) == delivery.receiver)
            .map(|chunk| &chunk[4..])
            .ok_or("unknown receiver")?;
        let plain =
            self.data
                .open_material(&k, &delivery_aad(&s.batch, until, header, delivery)?, raw)?;
        Ok(Zeroizing::new(
            plain
                .as_slice()
                .try_into()
                .map_err(|_| "wrong seed length")?,
        ))
    }
}

fn delivery_aad(
    batch: &qtn_core::threshold::BatchContext,
    until: u64,
    header: Id,
    delivery: &qtn_core::signing_batch::DirectedCiphertext,
) -> Result<Hash, String> {
    hash("VaultDelivery", &(batch, until, header, delivery))
}

#[test]
fn sealed_slots_and_individual_complaints_survive_only_their_windows() {
    use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
    use qtn_core::{
        signing_batch::{DirectedCiphertext, SignedHeader},
        threshold::{AttemptContext, BatchContext, OrderContext},
    };
    deterministic::Runner::seeded(151).start(|ctx| async move {
        let slot = ThresholdKeySlot::Ica;
        let data =
            SignerVaultData::generate_fresh(1, slot, 1, vec![1; 1280], vec![], BTreeMap::new());
        let mut v = IsolatedSignerVault::create_with_rounds(
            ctx.child("start"),
            "store",
            data,
            b"secret",
            50,
        )
        .await
        .unwrap();
        let pos = Position {
            slot: slot.tag_byte(),
            epoch: 1,
            bundle: 17,
            sender: 1,
        };
        let nonces: Vec<_> = (0..16)
            .map(|i| Opening {
                coeffs: vec![i; 1280],
                salt: [i as u8; 32],
            })
            .collect();
        let leaves: Vec<_> = nonces
            .iter()
            .enumerate()
            .map(|(i, x)| SlotLeaf {
                slot: i as u8,
                w1: ByteArray::new([0; qtn_core::ring::W1_BYTES]),
                nonces: BTreeMap::from([(
                    1,
                    Id::new(pos.commit(Block::Nonce(i as u8), x).unwrap()),
                )]),
            })
            .collect();
        let raw = leaves
            .iter()
            .map(|l| cbor2::to_canonical_vec(l).unwrap())
            .collect::<Vec<_>>();
        let id = Id::new([5; 32]);
        let manifest = Manifest {
            bundle_id: 17,
            holders: (1..=13).collect(),
            width: 2,
            slots_root: Tree::new("SigningSlots", &raw).unwrap().root(),
            bind_transcript_root: id,
            prep_id: id,
        };
        v.stage_nonce_bundle(*id, &manifest, &leaves, nonces)
            .await
            .unwrap();
        v.check_bundle(*id, &manifest).unwrap();
        let mut changed = manifest.clone();
        changed.prep_id = Id::new([88; 32]);
        assert!(v.check_bundle(*id, &changed).is_err());
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("recover"), "store", b"secret", 50)
                .await
                .unwrap();
        let order = OrderContext {
            version: 21,
            chain_id: "store".into(),
            key_slot: slot,
            key_id: id,
            call_id: 7,
            enqueued_height: 1,
            expires_at_height: 151,
            request_digest: id,
        };
        for bundle in [18, 19] {
            v.assign_bundle(bundle, &order, [6; 32]).await.unwrap();
            v.assign_bundle(bundle, &order, [6; 32]).await.unwrap();
            assert!(v.assign_bundle(bundle, &order, [7; 32]).await.is_err());
            let mut changed = order.clone();
            changed.request_digest = Id::new([77; 32]);
            assert!(v.assign_bundle(bundle, &changed, [6; 32]).await.is_err());
        }
        assert!(v.close_bundle(18, *id, [77; 32]).await.is_err());
        assert!(!v.is_bundle_consumed(18));
        v.close_bundle(18, *id, *id).await.unwrap();
        assert!(v.is_bundle_consumed(18));
        assert!(!v.is_bundle_consumed(19));
        assert!(v
            .vault_meta
            .as_ref()
            .unwrap()
            .get(&U64::new(ALLOCATION, 18))
            .is_none());
        let reserve = ConsumedNonceFrame {
            kind: NonceTombstoneKind::Reserve,
            key_slot: slot,
            epoch: 1,
            primary_id: 17,
            sub_slot: 0,
            bitmap: 0,
            key_id: *id,
            request_digest: *id,
            binding_digest: *id,
        };
        let sent = ConsumedNonceFrame {
            kind: NonceTombstoneKind::ConsumeSlots,
            bitmap: 3,
            ..reserve
        };
        assert!(v.take_nonces(sent, &manifest, &[0, 1]).await.is_err());
        v.record_authorized(reserve).await.unwrap();
        v.record_authorized(sent).await.unwrap();
        let slots = v.take_nonces(sent, &manifest, &[0, 1]).await.unwrap();
        assert_eq!(slots[1].coeffs, vec![1; 1280]);
        assert!(v.take_nonces(sent, &manifest, &[0, 1]).await.is_err());
        assert!(v.check_preparation(*id, &manifest, 1).is_err());
        v.record_authorized(ConsumedNonceFrame {
            kind: NonceTombstoneKind::Decision,
            ..sent
        })
        .await
        .unwrap();
        v.check_preparation(*id, &manifest, 1).unwrap();
        // An idle alternate has no allocation of its own for bundle 20.
        // Keep the live reservation, another local allocation, a gap and
        // the staged epoch even when their bundle numbers overlap.
        let stock = v.nonce_meta.as_mut().unwrap();
        for (epoch, bundle) in [(1, 19), (1, 20), (1, 21), (2, 20)] {
            stock.put(nonce_key(epoch, bundle, 0), vec![1]);
        }
        v.sweep_spent_stock(&BTreeMap::from([(17, 20), (22, 23)]))
            .await
            .unwrap();
        let stock = v.nonce_meta.as_ref().unwrap();
        assert!(stock.get(&nonce_key(1, 20, 0)).is_none());
        for (epoch, bundle) in [(1, 19), (1, 21), (2, 20)] {
            assert!(stock.get(&nonce_key(epoch, bundle, 0)).is_some());
        }
        v.check_preparation(*id, &manifest, 1).unwrap();
        assert!(v.check_preparation(*id, &manifest, 0).is_err());
        assert!(v.check_preparation(*id, &manifest, 2).is_err());
        assert!(v.check_preparation(*id, &changed, 1).is_err());
        let s = SigningAttempt {
            manifest,
            senders: vec![],
            participants: vec![],
            lock: None,
            batch: BatchContext {
                attempt: AttemptContext {
                    order: OrderContext {
                        version: 21,
                        chain_id: "store".into(),
                        key_slot: slot,
                        key_id: id,
                        call_id: 1,
                        enqueued_height: 1,
                        expires_at_height: 151,
                        request_digest: id,
                    },
                    exec_epoch: 1,
                    roster_root: id,
                    attempt: 0,
                    authorization_id: id,
                    policy_version: 21,
                },
                bundle_id: 17,
                manifest_root: id,
                batch_idx: 0,
                slot_indices: vec![0, 1],
                mpc_material_root: id,
            },
        };
        let raw: Vec<_> = (1..=13).map(|i| vec![i; 33]).collect();
        let tree = Tree::new("SigningCiphertexts", &raw).unwrap();
        let out = Outbox {
            header: SignedHeader {
                sender: 1,
                commitments: vec![],
                ciphertext_root: tree.root(),
                proof: ByteBuf::new(),
                signature: ByteBuf::new(),
            },
            deliveries: raw
                .into_iter()
                .enumerate()
                .map(|(i, ct)| DirectedCiphertext {
                    receiver: i as u32 + 1,
                    ciphertext: ct.into(),
                    path: tree.path(i).unwrap(),
                })
                .collect(),
            seeds: Zeroizing::new((1..=13).map(|i| [i; 32]).collect()),
        };
        v.checkpoint(3, [6; 32], 0, [1; 32]).await.unwrap();
        v.retain_delivery(&s, id, &out).await.unwrap();
        let mut successor = s.clone();
        successor.batch.batch_idx = 1;
        v.retain_delivery(&successor, id, &out).await.unwrap();
        let mut rotated = s.clone();
        rotated.batch.attempt.exec_epoch += 2;
        assert_ne!(delivery_key(&rotated).unwrap(), delivery_key(&s).unwrap());
        assert!(v
            .retain_delivery(&s, Id::new([77; 32]), &out)
            .await
            .is_err());
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("again"), "store", b"secret", 50)
                .await
                .unwrap();
        assert!(v
            .nonce_meta
            .as_ref()
            .unwrap()
            .get(&nonce_key(1, 20, 0))
            .is_none());
        assert!(v
            .nonce_meta
            .as_ref()
            .unwrap()
            .get(&nonce_key(1, 21, 0))
            .is_some());
        assert!(v
            .nonce_meta
            .as_ref()
            .unwrap()
            .get(&nonce_key(1, 17, 2))
            .is_none());
        // A closed attempt, elapsed batch TTL, new KEM key and new
        // evaluation point must not strand the old recipient's complaint.
        v.close_bundle(17, *id, *id).await.unwrap();
        v.checkpoint(40, [7; 32], 0, [1; 32]).await.unwrap();
        let (ek, dk) = qtn_zk::ml_kem_768_keygen().unwrap();
        v.rotate_epoch(
            2,
            vec![4; 1280],
            vec![],
            [7; 32],
            BTreeMap::new(),
            ek,
            Zeroizing::new(dk),
            b"secret",
        )
        .await
        .unwrap();
        v.data.node_id = 5;
        assert!(!v.is_bundle_consumed(17));
        let delivery = &out.deliveries[1];
        assert_eq!(
            *v.open_complaint(&successor, id, delivery).unwrap(),
            [2; 32]
        );
        assert!(v.open_complaint(&s, Id::new([77; 32]), delivery).is_err());
        assert!(*v.open_complaint(&s, id, delivery).unwrap() == [2; 32]);
        let mut changed = delivery.clone();
        changed.receiver = 3;
        assert!(v.open_complaint(&s, id, &changed).is_err());
        changed = delivery.clone();
        changed.path.clear();
        assert!(v.open_complaint(&s, id, &changed).is_err());
        v.checkpoint(151, [9; 32], 0, [1; 32]).await.unwrap();
        assert!(!v.is_bundle_consumed(19));
        assert!(v
            .journal_index
            .reservations
            .contains_key(&(slot, *id, 1, 19)));
        assert!(v
            .vault_meta
            .as_ref()
            .unwrap()
            .get(&U64::new(ALLOCATION, 19))
            .is_none());
        assert!(v.open_complaint(&s, id, delivery).is_err());
        assert!(v
            .dispute_meta
            .as_ref()
            .unwrap()
            .get(&delivery_key(&s).unwrap())
            .is_none());
    });
}
