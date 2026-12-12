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
const FIRST_DELIVERY: u8 = 32;
const MAX_BUNDLES: usize = 32;
const MAX_DISPUTE_BATCHES: usize = 1024;
const SEALED_SEED: usize = 12 + 32 + 16;
const OPENING_SIZE: usize = 32 + L * 256 * 4;

fn nonce_key(bundle: u64, slot: u8) -> U64 {
    U64::new(FIRST_NONCE + slot, bundle)
}
fn delivery_key(bundle: u64, batch: u32) -> Result<U64, String> {
    if batch >= 18 {
        return Err("invalid delivery batch".into());
    }
    Ok(U64::new(FIRST_DELIVERY + batch as u8, bundle))
}
fn bundle_context(id: Hash, m: &Manifest) -> Result<Hash, String> {
    hash("VaultNonce", &(Id::new(id), m))
}

impl SignerVaultData {
    fn material_cipher(&self, key: &U64) -> ChaCha20Poly1305 {
        let mut h = Sha3_256::new();
        h.update(b"QTN-THRESHOLD-21-VAULT-MATERIAL|");
        h.update([slot_to_u8(self.key_slot)]);
        h.update(self.node_id.to_be_bytes());
        h.update(self.epoch.to_be_bytes());
        h.update(key.as_ref());
        h.update(self.kem_dk.as_slice());
        let secret = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        ChaCha20Poly1305::new((&*secret).into())
    }
    fn seal_material(&self, key: &U64, aad: &[u8], value: &[u8]) -> Result<Vec<u8>, String> {
        let nonce: [u8; 12] = os_seeded_rng().random();
        let mut out = nonce.to_vec();
        out.extend(
            self.material_cipher(key)
                .encrypt((&nonce).into(), Payload { aad, msg: value })
                .map_err(|_| "material encryption failed")?,
        );
        Ok(out)
    }
    fn open_material(
        &self,
        key: &U64,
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
pub(super) fn discard_retired<E: StorageContext>(
    meta: &mut Meta<E>,
    height: u64,
    retire_epoch: bool,
) {
    let keys: Vec<_> = meta
        .keys()
        .cloned()
        .filter(|k| {
            if k.prefix() == 0 {
                return false;
            }
            if retire_epoch {
                return true;
            }
            if k.prefix() < FIRST_DELIVERY {
                return false;
            }
            let deadline = meta
                .get(k)
                .and_then(|v| v.get(..8))
                .map(|b| u64::from_be_bytes(b.try_into().unwrap()));
            deadline.is_none_or(|d| height >= d)
        })
        .collect();
    for k in keys {
        meta.remove(&k);
    }
}
impl<E: StorageContext> IsolatedSignerVault<E> {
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
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let keys: Vec<_> = meta
            .keys()
            .cloned()
            .filter(|k| {
                (FIRST_NONCE..FIRST_DELIVERY).contains(&k.prefix())
                    && self.is_bundle_consumed(k.value())
            })
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        let mut meta = self.take_vault_meta()?;
        for k in keys {
            meta.remove(&k);
        }
        self.sync_material(meta).await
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
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        if bundle == 0
            || self.data.key_slot == ThresholdKeySlot::VetKd
            || key_id == [0; 32]
            || !m.holders.contains(&node)
            || leaves.len() != 18
            || nonces.len() != 18
            || self.is_bundle_consumed(bundle)
            || meta.keys().any(|k| k.prefix() > 0 && k.value() == bundle)
            || meta
                .keys()
                .filter(|k| (FIRST_NONCE..FIRST_DELIVERY).contains(&k.prefix()))
                .count()
                + 18
                > MAX_BUNDLES * 18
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
            let k = nonce_key(bundle, leaf.slot);
            sealed.push((k.clone(), self.data.seal_material(&k, &aad, &plain)?));
        }
        let mut meta = self.take_vault_meta()?;
        for (k, v) in sealed {
            meta.put(k, v);
        }
        self.sync_material(meta).await
    }

    /// Check every authenticated envelope before voting to allocate this manifest.
    /// Do not retain an opening or mark it reusable after a restart.
    pub(crate) fn check_bundle(&self, key_id: Hash, m: &Manifest) -> Result<(), String> {
        self.check_not_poisoned()?;
        if self.is_bundle_consumed(m.bundle_id) || !m.holders.contains(&self.data.node_id) {
            return Err("spent or unheld bundle".into());
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let aad = bundle_context(key_id, m)?;
        for i in 0..18 {
            let k = nonce_key(m.bundle_id, i);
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
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let aad = bundle_context(frame.key_id, m)?;
        let mut out = Vec::with_capacity(slots.len());
        for &i in slots {
            let k = nonce_key(m.bundle_id, i);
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
        let mut meta = self.take_vault_meta()?;
        for &i in slots {
            meta.remove(&nonce_key(m.bundle_id, i));
        }
        self.sync_material(meta).await?;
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
        let k = delivery_key(s.batch.bundle_id, s.batch.batch_idx)?;
        let until = s.batch.attempt.order.expires_at_height;
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let n = out.deliveries.len();
        if meta.get(&k).is_some()
            || meta.keys().filter(|k| k.prefix() >= FIRST_DELIVERY).count() >= MAX_DISPUTE_BATCHES
            || out.seeds.len() != n
            || !matches!(n, 13 | 16)
        {
            return Err("invalid or full delivery retention".into());
        }
        let mut sealed = until.to_be_bytes().to_vec();
        for (i, (delivery, seed)) in out.deliveries.iter().zip(out.seeds.iter()).enumerate() {
            if delivery.receiver as usize != i + 1 {
                return Err("bad recipient".into());
            }
            Tree::verify(
                "SigningCiphertexts",
                out.header.ciphertext_root,
                i,
                n,
                &delivery.ciphertext,
                &delivery.path,
            )?;
            let aad = delivery_aad(until, header, delivery)?;
            sealed.extend(self.data.seal_material(&k, &aad, seed)?);
        }
        let mut meta = self.take_vault_meta()?;
        meta.put(k, sealed);
        self.sync_material(meta).await
    }

    pub(crate) fn open_complaint(
        &self,
        s: &SigningAttempt,
        header: Id,
        delivery: &qtn_core::signing_batch::DirectedCiphertext,
    ) -> Result<Zeroizing<Hash>, String> {
        let height = self.verified_checkpoint()?.ok_or("missing checkpoint")?.0;
        let k = delivery_key(s.batch.bundle_id, s.batch.batch_idx)?;
        let data = self
            .vault_meta
            .as_ref()
            .and_then(|m| m.get(&k))
            .ok_or("delivery seed unavailable")?;
        let until = s.batch.attempt.order.expires_at_height;
        if data.get(..8) != Some(until.to_be_bytes().as_slice())
            || height >= until
            || delivery.receiver == self.data.node_id
            || !(1..=16).contains(&delivery.receiver)
        {
            return Err("expired or invalid complaint".into());
        }
        let start = 8 + (delivery.receiver as usize - 1) * SEALED_SEED;
        let raw = data
            .get(start..start + SEALED_SEED)
            .ok_or("unknown receiver")?;
        let plain = self
            .data
            .open_material(&k, &delivery_aad(until, header, delivery)?, raw)?;
        Ok(Zeroizing::new(
            plain
                .as_slice()
                .try_into()
                .map_err(|_| "wrong seed length")?,
        ))
    }
}

fn delivery_aad(
    until: u64,
    header: Id,
    delivery: &qtn_core::signing_batch::DirectedCiphertext,
) -> Result<Hash, String> {
    hash("VaultDelivery", &(until, header, delivery))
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
        let nonces: Vec<_> = (0..18)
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
        drop(v);
        let mut v =
            IsolatedSignerVault::open_with_rounds(ctx.child("again"), "store", b"secret", 50)
                .await
                .unwrap();
        assert!(v
            .vault_meta
            .as_ref()
            .unwrap()
            .get(&nonce_key(17, 2))
            .is_none());
        let delivery = &out.deliveries[1];
        assert!(*v.open_complaint(&s, id, delivery).unwrap() == [2; 32]);
        let mut changed = delivery.clone();
        changed.receiver = 3;
        assert!(v.open_complaint(&s, id, &changed).is_err());
        changed = delivery.clone();
        changed.path.clear();
        assert!(v.open_complaint(&s, id, &changed).is_err());
        v.checkpoint(151, [9; 32], 0, [1; 32]).await.unwrap();
        assert!(v.open_complaint(&s, id, delivery).is_err());
        assert!(v
            .vault_meta
            .as_ref()
            .unwrap()
            .get(&delivery_key(17, 0).unwrap())
            .is_none());
    });
}
