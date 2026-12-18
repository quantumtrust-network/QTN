//! Independent, epoch-bound slot envelopes. Publish the epoch header last.
//! Candidate and active slots may coexist until finality selects a commitment.
use super::*;
use qtn_core::pq_vetkd::{split_vetkd_provisioning, ReplicaVetKdShare};

pub(super) type SlotKey = commonware_utils::sequence::fixed_bytes::FixedBytes<49>;
type SlotStore<E> = Metadata<E, SlotKey, Vec<u8>>;

fn slot_key(epoch: u64, slot: u64, commitment: &[u8; 32]) -> SlotKey {
    let mut key = [0; 49];
    key[0] = 42; // epoch-local material, disjoint from nonce and delivery keys
    key[1..9].copy_from_slice(&epoch.to_be_bytes());
    key[9..17].copy_from_slice(&slot.to_be_bytes());
    key[17..].copy_from_slice(commitment);
    SlotKey::new(key)
}

const PUBLIC_LEN: usize =
    qtn_core::pq_vetkd::VETKD_K_MP12 * qtn_core::pq_vetkd::POLY_MP12_PACKED_BYTES;

fn save<E: StorageContext>(
    store: &mut SlotStore<E>,
    data: &SignerVaultData,
    slot: u64,
    commitment: &[u8; 32],
    public: &[u8],
    raw: &[u8],
) -> Result<(), String> {
    if public.len() != PUBLIC_LEN {
        return Err("wrong slot public length".into());
    }
    let key = slot_key(data.epoch, slot, commitment);
    if let Some(old) = store.get(&key) {
        // A retry may retain an old opening but must never overwrite it.
        if old.get(..PUBLIC_LEN) != Some(public)
            || data
                .open_material(&key, public, &old[PUBLIC_LEN..])?
                .as_slice()
                != raw
        {
            return Err("conflicting vetKD slot".into());
        }
    } else {
        let mut record = public.to_vec();
        record.extend(data.seal_material(&key, public, raw)?);
        store.put(key, record);
    }
    Ok(())
}

pub(super) async fn provision<E: StorageContext>(
    store: &mut Option<SlotStore<E>>,
    data: &mut SignerVaultData,
    poisoned: Option<&mut bool>,
) -> Result<(), String> {
    let Some(raw) = data.vetkd_mp12_payload.as_ref() else {
        return Ok(());
    };
    let entries = store.as_mut().ok_or("missing vetKD slot partition")?;
    let mut header =
        split_vetkd_provisioning(data.epoch, data.node_id, raw, |id, com, public, bytes| {
            save(entries, data, id, com, public, bytes)
        })?;
    if let Some(p) = poisoned {
        *p = true;
        sync(store).await?;
        *p = false;
    } else {
        sync(store).await?;
    }
    if let Some(mut old) = data
        .vetkd_mp12_payload
        .replace(ByteBuf::from(std::mem::take(&mut *header)))
    {
        old.as_mut().zeroize();
    }
    Ok(())
}

pub(super) async fn sync<E: StorageContext>(
    store: &mut Option<SlotStore<E>>,
) -> Result<(), String> {
    let entries = store.take().ok_or("missing vetKD slot partition")?;
    *store = Some(
        entries
            .sync()
            .await
            .map_err(|e| format!("sync vetKD slots: {e}"))?,
    );
    Ok(())
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(crate) async fn save_pool_slots(
        &mut self,
        rep: &ReplicaVetKdShare,
        start: u64,
        end: u64,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        if rep.node_id != self.data.node_id || rep.epoch != self.data.epoch || start >= end {
            return Err("wrong vetKD slot batch".into());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        for id in start..end {
            let commitment = rep
                .public_anchor
                .perturb_commitments
                .get(&id)
                .ok_or("missing slot commitment")?;
            save(
                store,
                &self.data,
                id,
                commitment,
                &rep.public_anchor.pool_v_off_packed[&id],
                &rep.encode_vault_slot(id)?,
            )?;
        }
        self.poisoned = true;
        sync(&mut self.vetkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    pub(crate) fn restore_public_slots(&self, rep: &mut ReplicaVetKdShare) -> Result<(), String> {
        let store = self.vetkd_slots.as_ref().ok_or("missing slot store")?;
        let epoch = rep.epoch;
        rep.public_anchor.restore_public_slots(|id, com| {
            store
                .get(&slot_key(epoch, id, com))
                .and_then(|v| v.get(..PUBLIC_LEN))
                .map(|v| v.to_vec())
        })
    }

    pub(crate) fn has_slot_record(&self, rep: &ReplicaVetKdShare, id: u64) -> bool {
        rep.public_anchor
            .perturb_commitments
            .get(&id)
            .is_some_and(|com| {
                self.vetkd_slots
                    .as_ref()
                    .is_some_and(|m| m.get(&slot_key(rep.epoch, id, com)).is_some())
            })
    }

    pub(crate) fn open_reserved_slot(
        &self,
        rep: &ReplicaVetKdShare,
        frame: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        self.check_not_poisoned()?;
        if frame.kind != NonceTombstoneKind::VetKdSession
            || self.latest_vetkd_session(frame) != Some(*frame)
            || frame.epoch != rep.epoch
            || frame.key_id != rep.mpk.master_key_id()?
            || rep.node_id != self.data.node_id
        {
            return Err("missing matching vetKD slot reservation".into());
        }
        let id = u64::from(frame.bitmap);
        let com = rep
            .public_anchor
            .perturb_commitments
            .get(&id)
            .ok_or("unanchored vetKD slot")?;
        if self.data.vetkd_mp12_payload.is_none() {
            return self.open_imported_slot(rep, frame, com);
        }
        let key = slot_key(rep.epoch, id, com);
        let record = self
            .vetkd_slots
            .as_ref()
            .and_then(|m| m.get(&key))
            .ok_or("missing vetKD slot")?;
        let public = record.get(..PUBLIC_LEN).ok_or("truncated vetKD record")?;
        let raw = self
            .data
            .open_material(&key, public, &record[PUBLIC_LEN..])?;
        rep.load_vault_slot(id, &raw)
    }

    pub(super) async fn erase_vetkd_epoch(&mut self, epoch: u64) -> Result<(), String> {
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        let keys: Vec<_> = store
            .keys()
            .filter(|k| k.as_ref()[0] == 42 && k.as_ref()[1..9] == epoch.to_be_bytes())
            .cloned()
            .collect();
        if keys.is_empty() {
            return Ok(());
        }
        for key in keys {
            store.remove(&key);
        }
        self.poisoned = true;
        sync(&mut self.vetkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    /// A holder is often outside the selected quorum. Remember the first
    /// certified observation of an allocated prefix so those slots and
    /// abandoned reservations can also be collected after the attempt TTL.
    pub(super) fn observe_legacy_slot_usage(
        &mut self,
        epoch: u64,
        h: u64,
        used: u64,
    ) -> Result<(), String> {
        if used == 0 || self.data.key_slot != ThresholdKeySlot::VetKd || self.data.epoch != epoch {
            return Ok(());
        }
        let meta = self.vault_meta.as_mut().ok_or("missing vault")?;
        let key = U64::new(121, epoch);
        if meta.get(&key).is_none() {
            meta.put(key, [h.to_be_bytes(), used.to_be_bytes()].concat());
        }
        Ok(())
    }

    pub(super) async fn expire_vetkd_slots(
        &mut self,
        h: u64,
        observed: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        if self.data.key_slot != ThresholdKeySlot::VetKd {
            return Ok(());
        }
        if self.imported_mode() {
            return self.expire_imported_slots(h, observed).await;
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault")?;
        let mut expired = BTreeSet::new();
        let mut retained = BTreeSet::new();
        let epoch = self.data.epoch;
        let watermark = U64::new(121, epoch);
        let mut before = 0;
        if let Some(raw) = meta.get(&watermark) {
            if raw.len() != 16 {
                return Err("invalid slot watermark".into());
            }
            let seen = u64::from_be_bytes(raw[..8].try_into().unwrap());
            if h > seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL) {
                before = u64::from_be_bytes(raw[8..].try_into().unwrap());
            }
        }
        for k in meta
            .keys()
            .filter(|k| k.prefix() == VETKD_DERIVED_BINDING_PREFIX)
        {
            let b: VetKdDerivedBinding = cbor2::from_slice(meta.get(k).ok_or("missing binding")?)
                .map_err(|e| format!("invalid vetKD binding: {e}"))?;
            if h > b.retain_through {
                expired.insert((b.epoch, b.slot_id, b.session_id));
            } else {
                retained.insert((b.epoch, b.slot_id));
            }
        }
        if expired.is_empty() && before == 0 {
            return Ok(());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing slot partition")?;
        let retired: BTreeSet<_> = expired.iter().map(|&(e, i, _)| (e, i)).collect();
        let keys: Vec<_> = store
            .keys()
            .filter(|key| {
                let k: &[u8] = key.as_ref();
                if k[0] != 42 {
                    return false;
                }
                let pair = (
                    u64::from_be_bytes(k[1..9].try_into().unwrap()),
                    u64::from_be_bytes(k[9..17].try_into().unwrap()),
                );
                (retired.contains(&pair) || (pair.0 == epoch && pair.1 < before))
                    && !retained.contains(&pair)
            })
            .cloned()
            .collect();
        if !keys.is_empty() {
            for key in keys {
                let raw: &[u8] = key.as_ref();
                let e = u64::from_be_bytes(raw[1..9].try_into().unwrap());
                let id = u64::from_be_bytes(raw[9..17].try_into().unwrap());
                store.remove(&key);
                if let Some(c) = self
                    .cached_vetkd_share
                    .as_ref()
                    .filter(|c| c.share.epoch == e)
                {
                    let mut rt = c
                        .share
                        .runtime_slots
                        .lock()
                        .map_err(|_| "poisoned slot cache")?;
                    rt.loaded_spill_cache.remove(&id);
                    rt.detached_slots.remove(&id);
                }
            }
            self.poisoned = true;
            sync(&mut self.vetkd_slots).await?;
            self.poisoned = false;
        }
        if before > 0 {
            self.vault_meta
                .as_mut()
                .ok_or("missing vault")?
                .remove(&watermark);
        }
        for (_, _, sid) in expired {
            self.vault_meta
                .as_mut()
                .ok_or("missing vault")?
                .remove(&Self::vetkd_binding_meta_key(sid));
        }
        Ok(())
    }
}
