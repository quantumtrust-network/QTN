//! Same-roster multi-master vault. The existing FixedBytes<49> keys fit a
//! full K, epoch and slot/session, so an ordinal allocator and its crash
//! consistency boundary are unnecessary. Legacy slot tag 42 is disjoint.
use super::*;
use qtn_core::pq_vetkd::{
    replica_vetkd_share_from_vault_bytes, split_vetkd_provisioning,
    try_replica_vetkd_share_to_vault_bytes, PqVetKdMasterPublicKey, ReplicaVetKdShare,
};
use slots::SlotKey;

// Storage tags below FIRST_DELIVERY. Slot and header keys are epoch-local.
const SLOT: u8 = 43;
const HEADER: u8 = 44;
const BINDING: u8 = 45;
const RETIRED: u8 = 46;
const OBSERVED: u8 = 47;

// The same 49-byte storage address, in a distinct material-key namespace.
// Only retention records survive erasure of the old transport key. Never
// use the persistent identity for a slot or a trapdoor header.
fn retention_key(key: &SlotKey) -> [u8; 49] {
    let mut raw: [u8; 49] = key.as_ref().try_into().unwrap();
    debug_assert!(matches!(raw[0], BINDING | OBSERVED));
    raw[0] |= 0x80;
    raw
}

// Commonware calls Vec<u8>::read_cfg separately for each value, not for
// the concatenated partition. No additional cumulative limit is implied.
fn check_value_size(n: usize) -> Result<(), String> {
    if n > MAX_ENCRYPTED_VAULT_BYTES {
        return Err("VETKD_METADATA_VALUE_TOO_LARGE".into());
    }
    Ok(())
}

fn address(tag: u8, epoch: u64, id: u64, master: &[u8; 32]) -> SlotKey {
    let mut raw = [0; 49];
    raw[0] = tag;
    raw[1..9].copy_from_slice(&epoch.to_be_bytes());
    raw[9..17].copy_from_slice(&id.to_be_bytes());
    raw[17..].copy_from_slice(master);
    SlotKey::new(raw)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    fn scoped_store(&self) -> Result<&Metadata<E, SlotKey, Vec<u8>>, String> {
        self.check_not_poisoned()?;
        self.vetkd_slots
            .as_ref()
            .ok_or_else(|| "missing vetKD slot partition".into())
    }

    pub(super) fn has_scoped_masters(&self) -> Result<bool, String> {
        Ok(self.scoped_store()?.keys().any(|k| k.as_ref()[0] == HEADER))
    }

    fn check_master_live(&self, master: &[u8; 32]) -> Result<(), String> {
        if self
            .scoped_store()?
            .get(&address(RETIRED, 0, 0, master))
            .is_some()
        {
            return Err("MASTER_RETIRED".into());
        }
        Ok(())
    }

    async fn sync_scoped(&mut self) -> Result<(), String> {
        self.poisoned = true;
        slots::sync(&mut self.vetkd_slots).await?;
        self.poisoned = false;
        Ok(())
    }

    /// Provision after validating the finalized (K, epoch, node) anchor and
    /// genesis seed externally. Use the node's existing encrypted identity
    /// vault, with no legacy single-key header. Never replace a live key.
    pub async fn import_vetkd_master(
        &mut self,
        master: &[u8; 32],
        rho: &[u8; 32],
        anchor: &[u8; 32],
        share: &ReplicaVetKdShare,
    ) -> Result<(), String> {
        self.check_master_live(master)?;
        let epoch = self.data.epoch;
        let header_key = address(HEADER, epoch, 0, master);
        if self.data.key_slot != ThresholdKeySlot::VetKd
            || self.data.vetkd_mp12_payload.is_some()
            || self.staged.is_some()
            || share.epoch != epoch
            || share.node_id != self.data.node_id
            || share.mpk.master_key_id()? != *master
            || *share.mpk.rho_a != *rho
            || share
                .public_anchor
                .anchor_commitment(epoch, share.node_id)?
                != *anchor
            || self.scoped_store()?.get(&header_key).is_some()
        {
            return Err("INVALID_VETKD_MASTER_PROVISIONING".into());
        }
        let payload = try_replica_vetkd_share_to_vault_bytes(share)?;
        // Do not mutate Metadata before validating and sealing every record.
        // One partition sync publishes the complete package and header.
        let mut writes = Vec::new();
        let header =
            split_vetkd_provisioning(epoch, share.node_id, &payload, |slot, com, _, bytes| {
                let key = address(SLOT, epoch, slot, master);
                let sealed = self.data.seal_material(&key, com, bytes)?;
                check_value_size(sealed.len())?;
                writes.push((key, sealed));
                Ok(())
            })?;
        let mut value = anchor.to_vec();
        value.extend(self.data.seal_material(&header_key, anchor, &header)?);
        check_value_size(value.len())?;
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for (key, value) in writes {
            store.put(key, value);
        }
        store.put(header_key, value);
        self.sync_scoped().await
    }

    pub(super) fn load_imported_master(
        &self,
        epoch: u64,
        mpk: &PqVetKdMasterPublicKey,
    ) -> Result<Arc<ReplicaVetKdShare>, String> {
        let master = mpk.master_key_id()?;
        self.check_master_live(&master)?;
        if self.data.key_slot != ThresholdKeySlot::VetKd || epoch != self.data.epoch {
            return Err("wrong imported master epoch".into());
        }
        let store = self.scoped_store()?;
        let key = address(HEADER, epoch, 0, &master);
        let record = store.get(&key).ok_or("UNKNOWN_MASTER")?;
        let anchor = record.get(..32).ok_or("truncated vetKD header")?;
        let raw = self.data.open_material(&key, anchor, &record[32..])?;
        let share = replica_vetkd_share_from_vault_bytes(
            self.data.node_id,
            epoch,
            mpk,
            &raw,
            self.data.pairwise_prf_book(),
        )?;
        if share
            .public_anchor
            .anchor_commitment(epoch, share.node_id)?
            != anchor
        {
            return Err("mismatched imported anchor".into());
        }
        {
            let mut rt = share
                .runtime_slots
                .lock()
                .map_err(|_| "poisoned slot cache")?;
            for &slot in share.public_anchor.perturb_commitments.keys() {
                if store.get(&address(SLOT, epoch, slot, &master)).is_some() {
                    rt.detached_slots.insert(slot);
                }
            }
            for (_, frame) in self
                .journal_index
                .derived
                .range((master, 0)..=(master, u64::MAX))
            {
                if frame.epoch != epoch {
                    continue;
                }
                let slot = u64::from(frame.bitmap);
                rt.reserved_slots.insert(slot, frame.primary_id);
                if let Some(b) = self.frame_binding(frame)? {
                    rt.consumed_slots
                        .insert(slot, (frame.primary_id, *b.delta_z_digest));
                }
            }
        }
        Ok(Arc::new(share))
    }

    pub(super) fn open_imported_slot(
        &self,
        rep: &ReplicaVetKdShare,
        frame: &ConsumedNonceFrame,
        com: &[u8; 32],
    ) -> Result<(), String> {
        self.check_master_live(&frame.key_id)?;
        let id = u64::from(frame.bitmap);
        let key = address(SLOT, frame.epoch, id, &frame.key_id);
        let record = self
            .scoped_store()?
            .get(&key)
            .ok_or("missing imported slot")?;
        let raw = self.data.open_material(&key, com, record)?;
        // open_reserved_slot has verified the exact durable WAL frame.
        rep.runtime_slots
            .lock()
            .map_err(|_| "slot cache poisoned")?
            .reserved_slots
            .insert(id, frame.primary_id);
        rep.load_vault_slot(id, &raw)
    }

    pub(crate) fn frame_binding(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Result<Option<VetKdDerivedBinding>, String> {
        if self.latest_vetkd_session(frame) != Some(*frame) {
            return Err("missing exact WAL reservation".into());
        }
        if self.data.vetkd_mp12_payload.is_some() {
            return self.load_vetkd_derived_binding(frame.primary_id, &frame.binding_digest);
        }
        self.check_master_live(&frame.key_id)?;
        let key = address(BINDING, frame.epoch, frame.primary_id, &frame.key_id);
        let Some(record) = self.scoped_store()?.get(&key) else {
            return Ok(None);
        };
        let raw = self
            .data
            .open_material(&retention_key(&key), &frame.binding_digest, record)
            .or_else(|err| {
                // Initial scoped imports sealed bindings with epoch material.
                // Never skip an unreadable record or try another master.
                if frame.epoch != self.data.epoch {
                    return Err(err);
                }
                self.data.open_material(&key, &frame.binding_digest, record)
            })?;
        let binding: VetKdDerivedBinding = cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
        check_binding(frame, &binding)?;
        Ok(Some(binding))
    }

    pub(crate) async fn record_frame_binding(
        &mut self,
        frame: &ConsumedNonceFrame,
        b: &VetKdDerivedBinding,
    ) -> Result<(), String> {
        check_binding(frame, b)?;
        if let Some(prior) = self.frame_binding(frame)? {
            return if &prior == b {
                Ok(())
            } else {
                Err("VETKD_DERIVED_BINDING_CONFLICT".into())
            };
        }
        if self.data.vetkd_mp12_payload.is_some() {
            return self.record_vetkd_derived_binding(b).await;
        }
        let key = address(BINDING, frame.epoch, frame.primary_id, &frame.key_id);
        let raw = Zeroizing::new(cbor2::to_canonical_vec(b).map_err(|e| e.to_string())?);
        if self
            .scoped_store()?
            .get(&address(SLOT, frame.epoch, b.slot_id, &frame.key_id))
            .is_none()
        {
            return Err("missing imported slot".into());
        }
        let sealed = self
            .data
            .seal_material(&retention_key(&key), &frame.binding_digest, &raw)?;
        check_value_size(sealed.len())?;
        self.vetkd_slots
            .as_mut()
            .ok_or("missing vetKD slots")?
            .put(key, sealed);
        self.sync_scoped().await
    }

    /// Local storage primitive, called only after external finality and
    /// retention checks. This does not claim physical erasure on flash.
    pub async fn retire_imported_vetkd_master(
        &mut self,
        master: &[u8; 32],
        height: u64,
    ) -> Result<(), String> {
        self.check_master_live(master)?;
        let store = self.scoped_store()?;
        let mut keys = Vec::new();
        let mut found = false;
        for k in store.keys() {
            let raw: &[u8] = k.as_ref();
            if raw[17..] != *master || !matches!(raw[0], HEADER | SLOT | BINDING | OBSERVED) {
                continue;
            }
            found |= raw[0] == HEADER;
            if raw[0] == BINDING && self.binding_at(k)?.retain_through >= height {
                return Err("VETKD_DISPUTE_RETENTION".into());
            }
            keys.push(k.clone());
        }
        if height == 0 || !found {
            return Err("UNKNOWN_MASTER".into());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for k in keys {
            store.remove(&k);
        }
        store.put(
            address(RETIRED, 0, 0, master),
            height.to_be_bytes().to_vec(),
        );
        self.sync_scoped().await
    }

    /// Scan live records, not the entire lifetime WAL. A missing or mismatched
    /// authorization must never turn into permission to drop dispute evidence.
    fn binding_at(&self, key: &SlotKey) -> Result<VetKdDerivedBinding, String> {
        let raw: &[u8] = key.as_ref();
        let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
        let session = u64::from_be_bytes(raw[9..17].try_into().unwrap());
        let master = raw[17..].try_into().unwrap();
        let frame = self
            .journal_index
            .derived
            .get(&(master, session))
            .filter(|f| f.epoch == epoch)
            .ok_or("missing binding reservation")?;
        self.frame_binding(frame)?
            .ok_or_else(|| "missing scoped binding".into())
    }

    /// A certified prefix is epoch-local. Keep its first observation until
    /// the attempt deadline passes, even if other masters advance faster.
    /// Delete each expired binding and slot in the same Metadata sync.
    pub(super) async fn expire_imported_slots(
        &mut self,
        h: u64,
        observation: Option<([u8; 32], u64)>,
    ) -> Result<(), String> {
        let store = self.scoped_store()?;
        let mut retired = BTreeSet::new();
        let mut retained = BTreeSet::new();
        let mut before = BTreeMap::<([u8; 32], u64), u64>::new();
        for key in store.keys() {
            let raw: &[u8] = key.as_ref();
            let master: [u8; 32] = raw[17..].try_into().unwrap();
            match raw[0] {
                BINDING => {
                    let b = self.binding_at(key)?;
                    let slot = address(SLOT, b.epoch, b.slot_id, &master);
                    if h > b.retain_through {
                        retired.insert(slot);
                        retired.insert(key.clone());
                    } else {
                        retained.insert(slot);
                    }
                }
                OBSERVED => {
                    let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
                    let record = store.get(key).ok_or("missing slot observation")?;
                    let bytes = self.data.open_material(&retention_key(key), &[], record)?;
                    let seen = u64::from_be_bytes(
                        bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| "invalid scoped slot observation")?,
                    );
                    let used = u64::from_be_bytes(raw[9..17].try_into().unwrap());
                    if h > seen.saturating_add(qtn_core::threshold::ATTEMPT_TTL) {
                        let end = before.entry((master, epoch)).or_default();
                        *end = (*end).max(used);
                        retired.insert(key.clone());
                    }
                }
                _ => {}
            }
        }
        // Store each distinct, still-relevant prefix once. A later advance
        // must neither extend the first deadline nor require a future vote
        // on this K before the newer slots can be reclaimed.
        let pending = observation.filter(|(k, used)| {
            *used != 0
                && store
                    .get(&address(OBSERVED, self.data.epoch, *used, k))
                    .is_none()
        });
        let mut put = None;
        if !before.is_empty() || pending.is_some() {
            for key in store.keys() {
                let raw: &[u8] = key.as_ref();
                if raw[0] != SLOT || retained.contains(key) || retired.contains(key) {
                    continue;
                }
                let epoch = u64::from_be_bytes(raw[1..9].try_into().unwrap());
                let slot = u64::from_be_bytes(raw[9..17].try_into().unwrap());
                let master: [u8; 32] = raw[17..].try_into().unwrap();
                if before.get(&(master, epoch)).is_some_and(|&end| slot < end) {
                    retired.insert(key.clone());
                } else if let Some((k, used)) = pending {
                    if put.is_none() && master == k && epoch == self.data.epoch && slot < used {
                        let key = address(OBSERVED, epoch, used, &master);
                        let sealed =
                            self.data
                                .seal_material(&retention_key(&key), &[], &h.to_be_bytes())?;
                        put = Some((key, sealed));
                    }
                }
            }
        }
        if retired.is_empty() && put.is_none() {
            return Ok(());
        }
        let store = self.vetkd_slots.as_mut().ok_or("missing vetKD slots")?;
        for key in retired {
            store.remove(&key);
        }
        if let Some((key, value)) = put {
            store.put(key, value);
        }
        self.sync_scoped().await
    }

    pub(super) fn check_scoped_reservation(
        &self,
        frame: &ConsumedNonceFrame,
    ) -> Result<(), String> {
        self.check_master_live(&frame.key_id)?;
        if self.data.vetkd_mp12_payload.is_none()
            && self.has_scoped_masters()?
            && self
                .scoped_store()?
                .get(&address(
                    SLOT,
                    frame.epoch,
                    u64::from(frame.bitmap),
                    &frame.key_id,
                ))
                .is_none()
        {
            return Err("UNKNOWN_MASTER_OR_SLOT".into());
        }
        Ok(())
    }
}

fn check_binding(frame: &ConsumedNonceFrame, b: &VetKdDerivedBinding) -> Result<(), String> {
    if frame.kind != NonceTombstoneKind::VetKdSession
        || b.session_id != frame.primary_id
        || *b.decision != frame.binding_digest
        || b.epoch != frame.epoch
        || b.slot_id != u64::from(frame.bitmap)
    {
        return Err("VETKD_DERIVED_BINDING_CONFLICT".into());
    }
    Ok(())
}

pub(super) fn watermark_key() -> U64 {
    U64::new(122, 0)
}

impl<E: StorageContext> IsolatedSignerVault<E> {
    pub(crate) fn imported_mode(&self) -> bool {
        self.data.key_slot == ThresholdKeySlot::VetKd && self.data.vetkd_mp12_payload.is_none()
    }

    pub(crate) fn imported_commitment(&self, master: &[u8; 32]) -> Result<[u8; 32], String> {
        self.check_master_live(master)?;
        let key = address(HEADER, self.data.epoch, 0, master);
        let record = self.scoped_store()?.get(&key).ok_or("UNKNOWN_MASTER")?;
        let anchor = record.get(..32).ok_or("truncated vetKD header")?;
        // Authenticate the header before treating it as evidence of custody.
        let _raw = self.data.open_material(&key, anchor, &record[32..])?;
        Ok(anchor.try_into().unwrap())
    }

    pub(crate) async fn checkpoint_accounting(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: &qtn_core::threshold::Accounting,
        scope: [u8; 32],
    ) -> Result<(), String> {
        let epoch = self.data.epoch;
        let slots = usage
            .vetkd_epoch_used
            .get(&epoch)
            .copied()
            .unwrap_or_default();
        if self.imported_mode() {
            self.checkpoint_master(
                h,
                digest,
                usage.master.used,
                slots,
                scope,
                usage.master.master_key_id,
            )
            .await
        } else {
            self.checkpoint(h, digest, usage.master.used, scope).await?;
            self.observe_legacy_slot_usage(epoch, h, slots)
        }
    }

    pub(crate) async fn checkpoint_master(
        &mut self,
        h: u64,
        digest: [u8; 32],
        usage: u64,
        epoch_slots_used: u64,
        scope: [u8; 32],
        master: ByteArray<32>,
    ) -> Result<(), String> {
        self.check_master_live(&master)?;
        if !self.imported_mode()
            || epoch_slots_used > usage
            || usage > qtn_core::threshold::MASTER_LIMIT
            || self
                .scoped_store()?
                .get(&address(HEADER, self.data.epoch, 0, &master))
                .is_none()
        {
            return Err("invalid master watermark".into());
        }
        let meta = self.vault_meta.as_ref().ok_or("missing vault metadata")?;
        let mut marks: BTreeMap<ByteArray<32>, (u64, u64)> = match meta.get(&watermark_key()) {
            None => BTreeMap::new(),
            Some(v) => cbor2::from_slice(v).map_err(|e| e.to_string())?,
        };
        if marks
            .get(&master)
            .is_some_and(|&(ep, used)| self.data.epoch < ep || usage < used)
        {
            return Err("vetKD master watermark rollback".into());
        }
        let updated = (self.data.epoch, usage);
        let changes = if marks.insert(master, updated) == Some(updated) {
            None
        } else {
            Some(cbor2::to_canonical_vec(&marks).map_err(|e| e.to_string())?)
        };
        self.checkpoint_inner(
            h,
            digest,
            0,
            scope,
            changes,
            Some((*master, epoch_slots_used)),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{deterministic, Runner as _, Supervisor as _};
    use qtn_core::{pq_vetkd::run_pq_vetkd_dkg_with_rho, shamir::setup_pairwise_prf_network};
    use rand::SeedableRng;

    type Fixture = (ReplicaVetKdShare, ConsumedNonceFrame, VetKdDerivedBinding);

    fn fixture(n: u8) -> (SignerVaultData, [u8; 32], Vec<Fixture>) {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(147);
        let books = setup_pairwise_prf_network(5, &mut rng);
        let data = SignerVaultData::generate_fresh_vetkd(
            1,
            1,
            Zeroizing::new(vec![]),
            books[&1].peer_seeds.clone(),
        );
        let rho = [47; 32];
        let mut fixtures = vec![];
        for tag in 1..=n {
            let (mpk, mut shares) =
                run_pq_vetkd_dkg_with_rho(1, 3, &[1, 2, 3, 4, 5], 1, &books, rho, &mut rng)
                    .unwrap();
            let rep = shares.remove(&1).unwrap();
            let frame = ConsumedNonceFrame {
                kind: NonceTombstoneKind::VetKdSession,
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                primary_id: 1,
                sub_slot: 1,
                bitmap: 0,
                key_id: mpk.master_key_id().unwrap(),
                request_digest: [tag; 32],
                binding_digest: [tag + 1; 32],
            };
            let binding = VetKdDerivedBinding {
                decision: ByteArray::new(frame.binding_digest),
                epoch: 1,
                session_id: 1,
                slot_id: 0,
                delta_z_digest: ByteArray::new([tag + 2; 32]),
                transcript_digest: ByteArray::new([3; 32]),
                output_digest: ByteArray::new([4; 32]),
                retain_through: 101,
                path: None,
            };
            fixtures.push((rep, frame, binding));
        }
        (data, rho, fixtures)
    }

    #[test]
    fn multi_master_unsynced_tail_cannot_release_a_slot_or_erase_another_binding() {
        use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
        use commonware_utils::probability;
        let cfg = deterministic::Config::default()
            .with_seed(205)
            .with_storage_fault_config(FaultConfig::default().write(WriteConfig {
                failure_rate: probability!(0.0),
                retention_rate: probability!(0.45),
                mode: PartialWriteMode::Subset,
            }));
        let (data, rho, fixtures) = fixture(2);
        let ((first, binding, second), snapshot) = deterministic::Runner::new(cfg)
            .start_and_recover(|ctx| async move {
                let mut v = IsolatedSignerVault::create_with_rounds(
                    ctx.child("writer"),
                    "torn",
                    data,
                    b"pass",
                    50,
                )
                .await
                .unwrap();
                for (rep, f, _) in &fixtures {
                    let root = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                    v.import_vetkd_master(&f.key_id, &rho, &root, rep)
                        .await
                        .unwrap();
                }
                let (_, f, b) = &fixtures[0];
                v.record_authorized(*f).await.unwrap();
                v.record_frame_binding(f, b).await.unwrap();
                let (other, tail, b2) = &fixtures[1];
                let loaded = v.load_cached_vetkd_share(1, &other.mpk).unwrap();
                v.append_unsynced_frame_for_fault_test(*tail).await.unwrap();
                assert!(v.open_reserved_slot(&loaded, tail).is_err());
                assert!(v.record_frame_binding(tail, b2).await.is_err());
                (*f, b.clone(), *tail)
            });
        deterministic::Runner::from(snapshot).start(|ctx| async move {
            *ctx.storage_fault_config().write() = FaultConfig::default();
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "torn", b"pass", 50)
                    .await
                    .unwrap();
            assert_eq!(v.frame_binding(&first).unwrap(), Some(binding));
            assert!(v.record_authorized(first).await.is_err());
            // A fully written unsynced frame might survive. In that case
            // burn it. An absent tail did not release anything before crash.
            if v.latest_vetkd_session(&second).is_some() {
                assert!(v.record_authorized(second).await.is_err());
            } else {
                v.record_authorized(second).await.unwrap();
            }
            assert_eq!(v.frame_binding(&second).unwrap(), None);
        });
    }

    #[test]
    fn multi_master_retention_is_inclusive_and_isolated_across_restart_and_epochs() {
        assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES).is_ok());
        assert!(check_value_size(MAX_ENCRYPTED_VAULT_BYTES + 1).is_err());
        let (data, rho, mut fixtures) = fixture(3);
        fixtures[1].2.retain_through = 150;
        deterministic::Runner::seeded(148).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "prune",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (i, (rep, f, b)) in fixtures.iter().enumerate() {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                v.import_vetkd_master(&f.key_id, &rho, &anchor, rep)
                    .await
                    .unwrap();
                if i < 2 {
                    v.record_authorized(*f).await.unwrap();
                    v.record_frame_binding(f, b).await.unwrap();
                }
            }
            let (_, first, b) = &fixtures[0];
            let (_, other, longer) = &fixtures[1];
            let (_, skipped, _) = &fixtures[2];
            let slot = |f: &ConsumedNonceFrame| address(SLOT, 1, 0, &f.key_id);
            let scope = [52; 32];
            // Lifetime use is independent of the physical cursor. The third
            // key has no allocation in this epoch until the following block.
            for (f, used) in [(first, 1), (skipped, 0)] {
                v.checkpoint_master(40, [40; 32], 100, used, scope, ByteArray::new(f.key_id))
                    .await
                    .unwrap();
            }
            v.checkpoint_master(41, [41; 32], 101, 1, scope, ByteArray::new(skipped.key_id))
                .await
                .unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "prune", b"pass", 50)
                    .await
                    .unwrap();
            let ttl = qtn_core::threshold::ATTEMPT_TTL;
            v.checkpoint(41 + ttl, [71; 32], 0, scope).await.unwrap();
            assert!(v.scoped_store().unwrap().get(&slot(skipped)).is_some());
            v.checkpoint(42 + ttl, [72; 32], 0, scope).await.unwrap();
            assert!(v.scoped_store().unwrap().get(&slot(skipped)).is_none());
            v.checkpoint(101, [101; 32], 0, scope).await.unwrap();
            assert_eq!(v.frame_binding(first).unwrap().as_ref(), Some(b));
            assert!(v.scoped_store().unwrap().get(&slot(first)).is_some());
            v.checkpoint(102, [102; 32], 0, scope).await.unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("after"), "prune", b"pass", 50)
                    .await
                    .unwrap();
            assert!(v.scoped_store().unwrap().get(&slot(first)).is_none());
            assert!(v.frame_binding(first).unwrap().is_none());
            assert!(v.record_frame_binding(first, b).await.is_err());
            assert!(v.record_authorized(*first).await.is_err());
            assert_eq!(v.consumed_vetkd_count(), 2);
            assert_eq!(v.frame_binding(other).unwrap().as_ref(), Some(longer));
            assert!(v.scoped_store().unwrap().get(&slot(other)).is_some());

            // Simulate an old, unreshared header with its transport key gone.
            // The public rotation path still requires explicit reprovisioning.
            v.data.epoch = 2;
            v.data.kem_dk[0] ^= 1;
            assert_eq!(
                v.retire_imported_vetkd_master(&other.key_id, 150)
                    .await
                    .unwrap_err(),
                "VETKD_DISPUTE_RETENTION",
            );
            v.retire_imported_vetkd_master(&other.key_id, 151)
                .await
                .unwrap();
            assert_eq!(
                v.check_master_live(&other.key_id).unwrap_err(),
                "MASTER_RETIRED"
            );
            let store = v.scoped_store().unwrap();
            assert!(store.get(&slot(other)).is_none());
            assert!(store.get(&address(HEADER, 1, 0, &other.key_id)).is_none());
            assert!(store.get(&address(BINDING, 1, 1, &other.key_id)).is_none());
            assert!(store.get(&address(HEADER, 1, 0, &first.key_id)).is_some());
        });
    }

    #[test]
    fn multi_master_one_vault_shared_wal_and_retirement() {
        let (data, rho, fixtures) = fixture(5);
        deterministic::Runner::seeded(147).start(|ctx| async move {
            let mut v = IsolatedSignerVault::create_with_rounds(
                ctx.child("writer"),
                "multi",
                data,
                b"pass",
                50,
            )
            .await
            .unwrap();
            for (i, (rep, f, b)) in fixtures.iter().enumerate() {
                let anchor = rep.public_anchor.anchor_commitment(1, 1).unwrap();
                assert!(v
                    .import_vetkd_master(&f.key_id, &rho, &[0; 32], rep)
                    .await
                    .is_err());
                v.import_vetkd_master(&f.key_id, &rho, &anchor, rep)
                    .await
                    .unwrap();
                assert_eq!(v.imported_commitment(&f.key_id).unwrap(), anchor);
                v.checkpoint_master(
                    42,
                    [51; 32],
                    (5 - i) as u64,
                    1,
                    [52; 32],
                    ByteArray::new(f.key_id),
                )
                .await
                .unwrap();
                let loaded = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                assert!(v.open_reserved_slot(&loaded, f).is_err());
                assert!(v.record_frame_binding(f, b).await.is_err());
                v.record_authorized(*f).await.unwrap();
                v.open_reserved_slot(&loaded, f).unwrap();
                v.record_frame_binding(f, b).await.unwrap();
                assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
                assert_eq!(v.consumed_vetkd_count(), i + 1);
            }
            assert!(!v.is_vetkd_session_consumed(1));
            assert!(!v.is_vetkd_session_consumed_for(&[99; 32], 1));
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("reader"), "multi", b"pass", 50)
                    .await
                    .unwrap();
            assert_eq!(v.wal_frame_count(), 5);
            assert_eq!(v.consumed_vetkd_count(), 5);
            for (rep, f, b) in &fixtures {
                assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
                assert_eq!(v.frame_binding(f).unwrap().as_ref(), Some(b));
                let loaded = v.load_cached_vetkd_share(1, &rep.mpk).unwrap();
                assert!(!loaded.has_available_slot(0));
                assert!(v.record_authorized(*f).await.is_err());
                let mut reuse = *f;
                reuse.primary_id = 2;
                assert!(v.record_authorized(reuse).await.is_err());
                reuse.sub_slot = 2;
                assert!(v.record_authorized(reuse).await.is_err());
                assert!(v
                    .checkpoint_master(43, [53; 32], 0, 0, [52; 32], ByteArray::new(f.key_id))
                    .await
                    .is_err());
                assert!(v
                    .retire_imported_vetkd_master(&f.key_id, 101)
                    .await
                    .is_err());
            }
            let (first, f, _) = &fixtures[0];
            v.retire_imported_vetkd_master(&f.key_id, 102)
                .await
                .unwrap();
            drop(v);
            let mut v =
                IsolatedSignerVault::open_with_rounds(ctx.child("retired"), "multi", b"pass", 50)
                    .await
                    .unwrap();
            assert!(v.load_cached_vetkd_share(1, &first.mpk).is_err());
            assert_eq!(v.consumed_vetkd_count(), 5);
            assert!(v.is_vetkd_session_consumed_for(&f.key_id, f.primary_id));
            assert!(v
                .import_vetkd_master(
                    &f.key_id,
                    &rho,
                    &first.public_anchor.anchor_commitment(1, 1).unwrap(),
                    first
                )
                .await
                .is_err());
            let (other, next, b) = &fixtures[1];
            assert!(v.load_cached_vetkd_share(1, &other.mpk).is_ok());
            assert_eq!(v.frame_binding(next).unwrap().as_ref(), Some(b));
        });
    }
}
