//! `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` Height-8 (`8,192 B` Immutable Tile) Dual-Track
//! MTC Log Storage Engine & Independent Mirror Cosigner Auditor (`QTN-REFACTOR-MTC-V3` §4.2 / `W1B.5`).
//!
//! Provides:
//! - [`MtcTiledLogStore`]: Node-level persistent dual-track (`TrackA <PEN>.1` / `TrackB <PEN>.2`)
//!   height-8 tiled log store with staged block batch commit, `Checkpoint` & `LandmarkBundle`
//!   publishing, unified 32-byte `ct_mmb_root` commitment, and `O(1)` retired-log directory pruning.
//! - [`MtcMirrorCosignerNode`]: Independent Mirror/Witness Cosigner state machine that pulls
//!   incremental entry bundles & tiles, verifies append-only RFC 9162 / PLANTS §4.4 subtree
//!   consistency proofs, audits Track A / Track B X.509 policy compliance on every new entry,
//!   and signs `CosignedSubtree` checkpoints and batch covering subtrees.

use fips204::ml_dsa_44;
use fips204::traits::{KeyGen, SerDes};
pub use qtn_core::mtc_plants::tiled_log::{
    format_c2sp_entry_bundle_path, format_c2sp_hash_tile_path, format_c2sp_tile_index_path,
    parse_c2sp_tile_rel_path, AlignedSubtreeDigest, C2spTileRequest, MtcCheckpoint,
    MtcDualTrackTiledStore, MtcLandmarkBundle, MtcLandmarkRecord, MtcTiledIssuanceLog,
    MTC_FULL_TILE_BYTES, MTC_TILE_HEIGHT, MTC_TILE_WIDTH,
};
use qtn_core::mtc_plants::{
    assemble_landmark_relative_mtc_x509_der, assemble_standalone_mtc_x509_der,
    sign_cosigned_subtree_mldsa44, verify_subtree_consistency_proof, CosignedSubtree, MtcCaTrack,
    MtcCosignature, MtcCosignerSigAlg, MtcLogEntry, MtcLogEntryPayload, RevokedSerialRange,
    TrustAnchorId, TrustedCosignerKey, EMPTY_TREE_SHA256, ML_DSA_44_SK_BYTES, QTN_DEFAULT_PEN,
};
use qtn_core::ring::ct_eq_bytes;
use serde_bytes::ByteBuf;
use std::collections::BTreeMap;
use std::path::Path;
use zeroize::Zeroize;

/// Staged per-block MTC log append buffer (zero full-tree `.clone()` during speculative execution!).
#[derive(Clone, Debug, Default)]
pub struct MtcPendingLogBatch {
    pub track_a_entries: Vec<MtcLogEntry>,
    pub track_b_entries: Vec<MtcLogEntry>,
}

impl MtcPendingLogBatch {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.track_a_entries.is_empty() && self.track_b_entries.is_empty()
    }

    pub fn push(&mut self, track: MtcCaTrack, entry: MtcLogEntry) {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_entries.push(entry),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_entries.push(entry),
        }
    }
}

/// Result of committing an [`MtcPendingLogBatch`] into [`MtcTiledLogStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcCommittedBatchOutcome {
    pub track_a_log_number: u16,
    pub track_a_first_index: u64,
    pub track_a_serials: Vec<u64>,
    pub track_b_log_number: u16,
    pub track_b_first_index: u64,
    pub track_b_serials: Vec<u64>,
    pub ct_mmb_root: [u8; 32],
}

/// Node-level dual-track Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` storage engine (`W1B.5`).
#[derive(Clone, Debug)]
pub struct MtcTiledLogStore {
    inner: MtcDualTrackTiledStore,
}

impl MtcTiledLogStore {
    /// Creates an in-memory dual-track tiled MTC store.
    pub fn new_in_memory(pen: u64) -> Self {
        Self {
            inner: MtcDualTrackTiledStore::new_in_memory(pen),
        }
    }

    /// Wraps an existing [`MtcDualTrackTiledStore`] (used by cold-restart snapshot recovery).
    pub fn from_inner(inner: MtcDualTrackTiledStore) -> Self {
        Self { inner }
    }

    /// Creates an in-memory dual-track tiled MTC store under [`QTN_DEFAULT_PEN`].
    pub fn default_in_memory() -> Self {
        Self::new_in_memory(QTN_DEFAULT_PEN)
    }

    /// Opens or initializes a persistent disk-backed dual-track height-8 tiled MTC store at `base_dir`.
    pub fn open_or_init(base_dir: impl AsRef<Path>, pen: u64) -> Result<Self, String> {
        Ok(Self {
            inner: MtcDualTrackTiledStore::open_or_init(base_dir, pen)?,
        })
    }

    #[inline]
    pub fn inner(&self) -> &MtcDualTrackTiledStore {
        &self.inner
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut MtcDualTrackTiledStore {
        &mut self.inner
    }

    #[inline]
    pub fn pen(&self) -> u64 {
        self.inner.pen
    }

    #[inline]
    pub fn ct_mmb_root(&self) -> [u8; 32] {
        self.inner.ct_commitment_root()
    }

    #[inline]
    pub fn current_log(&self, track: MtcCaTrack) -> &MtcTiledIssuanceLog {
        self.inner.current_log(track)
    }

    #[inline]
    pub fn current_log_number(&self, track: MtcCaTrack) -> u16 {
        self.inner.current_log(track).log_number
    }

    #[inline]
    pub fn current_log_mut(&mut self, track: MtcCaTrack) -> &mut MtcTiledIssuanceLog {
        self.inner.current_log_mut(track)
    }

    #[inline]
    pub fn log(&self, track: MtcCaTrack, log_number: u16) -> Option<&MtcTiledIssuanceLog> {
        self.inner.log(track, log_number)
    }

    #[inline]
    pub fn log_mut(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
    ) -> Option<&mut MtcTiledIssuanceLog> {
        self.inner.log_mut(track, log_number)
    }

    /// Atomically appends a block's staged Track A and Track B entries and returns the updated
    /// deterministic `ct_mmb_root` (`<= 2 ms` per 1,000 entries, all-or-nothing across tracks, `S02`).
    pub fn commit_pending_batch(
        &mut self,
        batch: &MtcPendingLogBatch,
    ) -> Result<MtcCommittedBatchOutcome, String> {
        let (
            (track_a_log_number, track_a_first_index, track_a_serials),
            (track_b_log_number, track_b_first_index, track_b_serials),
        ) = self
            .inner
            .append_dual_track_atomic(&batch.track_a_entries, &batch.track_b_entries)?;
        let ct_mmb_root = self.inner.ct_commitment_root();
        Ok(MtcCommittedBatchOutcome {
            track_a_log_number,
            track_a_first_index,
            track_a_serials,
            track_b_log_number,
            track_b_first_index,
            track_b_serials,
            ct_mmb_root,
        })
    }

    /// Serves a `C2SP mtc-tlog@v0.2.0` / `tlog-tiles@v1.0.0` resource (`checkpoint`, `landmarks`,
    /// `consistency`, `tile/<L>/...`, `tile/entries/...`, `M08`, `S09`).
    pub fn serve_http_resource(
        &self,
        track: MtcCaTrack,
        log_number: u16,
        subpath: &str,
        now_unix: u64,
    ) -> Result<(&'static str, bool, Vec<u8>), String> {
        let log = self
            .log(track, log_number)
            .ok_or_else(|| format!("UNKNOWN_OR_PRUNED_MTC_LOG: {}/{log_number}", track.slug()))?;
        let (subpath_only, query_str) = subpath.split_once('?').unwrap_or((subpath, ""));
        match subpath_only {
            "checkpoint" => {
                let cp = log
                    .latest_checkpoint
                    .as_ref()
                    .ok_or_else(|| "CHECKPOINT_NOT_YET_MINTED".to_string())?;
                let wants_cbor = query_str
                    .split('&')
                    .any(|kv| kv.eq_ignore_ascii_case("format=cbor"));
                if wants_cbor {
                    let cbor = cbor2::to_canonical_vec(cp)
                        .map_err(|e| format!("ENCODE_CHECKPOINT_CBOR: {e}"))?;
                    Ok(("application/cbor", false, cbor))
                } else {
                    Ok((
                        "text/plain; charset=utf-8",
                        false,
                        cp.to_c2sp_checkpoint_text()?.into_bytes(),
                    ))
                }
            }
            "landmarks" => Ok((
                "text/plain; charset=utf-8",
                false,
                log.landmarks
                    .encode_c2sp_landmarks_text(now_unix)
                    .into_bytes(),
            )),
            "consistency" => {
                let mut old_opt: Option<u64> = None;
                let mut start_opt: Option<u64> = None;
                let mut end_opt: Option<u64> = None;
                let mut new_opt: Option<u64> = None;
                for pair in query_str.split('&') {
                    if pair.is_empty() {
                        continue;
                    }
                    let Some((k, v)) = pair.split_once('=') else {
                        return Err("INVALID_C2SP_CONSISTENCY_QUERY".into());
                    };
                    let parsed = v
                        .parse::<u64>()
                        .map_err(|_| format!("INVALID_C2SP_CONSISTENCY_PARAM: '{k}'"))?;
                    match k {
                        "old" => old_opt = Some(parsed),
                        "start" => start_opt = Some(parsed),
                        "end" => end_opt = Some(parsed),
                        "new" => new_opt = Some(parsed),
                        _ => {}
                    }
                }
                let range = if let (Some(s), Some(e)) = (start_opt, end_opt) {
                    Some((s, e))
                } else {
                    old_opt.map(|o| (0u64, o))
                };
                let (Some((start_sz, end_sz)), Some(new_sz)) = (range, new_opt) else {
                    return Err(
                        "INVALID_C2SP_CONSISTENCY_QUERY: need ?old=&new= or ?start=&end=&new="
                            .into(),
                    );
                };
                let proof = log
                    .build_consistency_proof(new_sz, start_sz, end_sz)
                    .map_err(|e| format!("INVALID_C2SP_CONSISTENCY_RANGE: {e}"))?;
                Ok(("application/octet-stream", false, proof))
            }
            other if other.starts_with("tile/") => {
                let req = parse_c2sp_tile_rel_path(other)?;
                let is_immutable = match req {
                    C2spTileRequest::HashTile { partial_width, .. }
                    | C2spTileRequest::EntryBundle { partial_width, .. } => partial_width.is_none(),
                };
                let body = log.serve_c2sp_tile_path(other)?;
                Ok(("application/octet-stream", is_immutable, body))
            }
            _ => Err(format!("UNSUPPORTED_MTC_TLOG_RESOURCE: '{subpath_only}'")),
        }
    }

    /// Assembles a **Standalone MTC** (`draft-09` §6.3) for `(track, log_number, index)` against
    /// `log.latest_checkpoint`.
    pub fn build_standalone_cert_der(
        &self,
        track: MtcCaTrack,
        log_number: u16,
        index: u64,
        spki_der: &[u8],
    ) -> Result<Vec<u8>, String> {
        let log = self
            .log(track, log_number)
            .ok_or_else(|| "MTC_LOG_NOT_FOUND".to_string())?;
        let cp = log
            .latest_checkpoint
            .as_ref()
            .ok_or_else(|| "MTC_CHECKPOINT_NOT_AVAILABLE".to_string())?;
        let (sub, sigs) = cp
            .covering_for_index(index)
            .ok_or_else(|| "LATEST_CHECKPOINT_DOES_NOT_COVER_ENTRY_INDEX".to_string())?;
        let entry = log.get_entry(index)?;
        let MtcLogEntryPayload::TbsCertEntry(tbs) = entry.payload else {
            return Err("CANNOT_ASSEMBLE_CERT_FOR_NULL_ENTRY".into());
        };
        let inc_proof = log.build_inclusion_proof(sub.start, sub.end, index)?;
        assemble_standalone_mtc_x509_der(
            &tbs,
            entry.extensions,
            log_number,
            index,
            spki_der,
            sub.start,
            sub.end,
            inc_proof,
            sigs.to_vec(),
        )
    }

    /// Assembles a **0-signature Landmark-Relative MTC** (`draft-09` §6.4.4) once a Landmark covers `index`,
    /// returning `Ok(None)` while `index >= latest_landmark.tree_size` (so ACME serves `202 Accepted` + `Retry-After`).
    pub fn try_build_landmark_relative_cert_der(
        &self,
        track: MtcCaTrack,
        log_number: u16,
        index: u64,
        spki_der: &[u8],
    ) -> Result<Option<(u64, Vec<u8>)>, String> {
        let log = self
            .log(track, log_number)
            .ok_or_else(|| "MTC_LOG_NOT_FOUND".to_string())?;
        let Some((lm_no, sub)) = log.landmarks.select_landmark_subtree_for_index(index) else {
            return Ok(None);
        };
        let entry = log.get_entry(index)?;
        let MtcLogEntryPayload::TbsCertEntry(tbs) = entry.payload else {
            return Err("CANNOT_ASSEMBLE_CERT_FOR_NULL_ENTRY".into());
        };
        let inc_proof = log.build_inclusion_proof(sub.start, sub.end, index)?;
        let der = assemble_landmark_relative_mtc_x509_der(
            &tbs,
            entry.extensions,
            log_number,
            index,
            spki_der,
            sub.start,
            sub.end,
            inc_proof,
        )?;
        Ok(Some((lm_no, der)))
    }

    /// Rotates `track` to `current_log_number + 1`.
    pub fn rotate_to_next_log(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        self.inner.rotate_to_next_log(track)
    }

    /// `O(1)` whole-directory pruning of expired historical log generations (`log_no < current_log_number`).
    pub fn prune_expired_logs(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        self.inner.prune_expired_logs(track, now_unix)
    }

    pub fn retired_revoked_ranges(&self, track: MtcCaTrack) -> &[RevokedSerialRange] {
        match track {
            MtcCaTrack::TrackAPublicWebPki => &self.inner.track_a_retired_ranges,
            MtcCaTrack::TrackBSovereignAgent => &self.inner.track_b_retired_ranges,
        }
    }
}

/// Independent Mirror/Witness Cosigner state machine (`draft-09` §5.3.2 & `C2SP tlog-mirror` / `tlog-witness`).
///
/// Enforces append-only Merkle consistency AND Track A / Track B X.509 policy auditing before
/// issuing any `CosignedSubtree` signature (`Zeroize` on secret key drop).
pub struct MtcMirrorCosignerNode {
    pub cosigner_id: TrustAnchorId,
    pub operator_org_id: String,
    sk_bytes: [u8; ML_DSA_44_SK_BYTES],
    pub pk_bytes: Vec<u8>,
    /// Verified consistent `(tree_size, root_hash)` per `(track, log_number)`.
    verified_views: BTreeMap<(MtcCaTrack, u16), (u64, [u8; 32])>,
}

impl Drop for MtcMirrorCosignerNode {
    fn drop(&mut self) {
        self.sk_bytes.zeroize();
    }
}

impl MtcMirrorCosignerNode {
    pub fn from_seed(
        cosigner_id: TrustAnchorId,
        operator_org_id: impl Into<String>,
        seed: [u8; 32],
    ) -> Self {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed);
        Self {
            cosigner_id,
            operator_org_id: operator_org_id.into(),
            sk_bytes: sk.into_bytes(),
            pk_bytes: pk.into_bytes().to_vec(),
            verified_views: BTreeMap::new(),
        }
    }

    pub fn trusted_key(&self) -> TrustedCosignerKey {
        TrustedCosignerKey {
            cosigner_id: self.cosigner_id.clone(),
            operator_org_id: self.operator_org_id.clone(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: self.pk_bytes.clone(),
        }
    }

    /// Syncs new entries from `log`, verifies append-only consistency from the Mirror's previously
    /// observed view `(old_size, old_root) -> (new_size, new_root)`, audits every newly appended
    /// `MTCLogEntry` against `log.track` policy, verifies `target` subtree consistency with
    /// `(new_size, new_root)`, and signs `target` (`CosignedSubtree`).
    pub fn sync_audit_and_cosign(
        &mut self,
        log: &MtcTiledIssuanceLog,
        target: &CosignedSubtree,
    ) -> Result<MtcCosignature, String> {
        let expected_log_id = log.ca_id.issuance_log_id(log.log_number)?;
        if target.log_id != expected_log_id {
            return Err("MIRROR_TARGET_LOG_ID_MISMATCH".into());
        }
        let new_size = log.tree_size();
        let new_root = log.root_hash();
        let key = (log.track, log.log_number);
        let (old_size, old_root) = self
            .verified_views
            .get(&key)
            .copied()
            .unwrap_or((0, EMPTY_TREE_SHA256));

        if new_size < old_size {
            return Err("MIRROR_DETECTED_TREE_ROLLBACK_SPLIT_VIEW".into());
        }
        if new_size == old_size {
            if !ct_eq_bytes(&new_root, &old_root) {
                return Err("MIRROR_DETECTED_SAME_SIZE_ROOT_EQUIVOCATION".into());
            }
        } else {
            // 1. Verify append-only consistency `[0, old_size) -> new_size`:
            let cp_proof = log.build_consistency_proof(new_size, 0, old_size)?;
            verify_subtree_consistency_proof(
                new_size,
                0,
                old_size,
                &old_root,
                &new_root,
                &cp_proof,
            )?;

            // 2. Pull & audit all newly added entries `old_size .. new_size`:
            for idx in old_size..new_size {
                let entry = log.get_entry(idx)?;
                audit_log_entry_for_track(&log.ca_id, log.track, &entry)?;
            }
            self.verified_views.insert(key, (new_size, new_root));
        }

        // 3. Verify that the requested `target` subtree `[start, end)` is consistent with `(new_size, new_root)`:
        let sub_proof = log.build_consistency_proof(new_size, target.start, target.end)?;
        verify_subtree_consistency_proof(
            new_size,
            target.start,
            target.end,
            &target.subtree_hash,
            &new_root,
            &sub_proof,
        )?;

        // 4. Sign `CosignedSubtree` under this Mirror Cosigner's `cosigner_id` (`ML-DSA-44`, `MT-08`):
        let sk = ml_dsa_44::PrivateKey::try_from_bytes(self.sk_bytes)
            .map_err(|_| "MIRROR_SK_DECODE_FAILED".to_string())?;
        let my_target = CosignedSubtree {
            cosigner_id: self.cosigner_id.clone(),
            timestamp: target.timestamp,
            log_id: target.log_id.clone(),
            start: target.start,
            end: target.end,
            subtree_hash: target.subtree_hash,
        };
        let sig = sign_cosigned_subtree_mldsa44(&sk, &my_target)?;
        Ok(MtcCosignature {
            cosigner_id: self.cosigner_id.clone(),
            signature: ByteBuf::from(sig),
        })
    }
}

fn audit_log_entry_for_track(
    expected_ca_id: &TrustAnchorId,
    track: MtcCaTrack,
    entry: &MtcLogEntry,
) -> Result<(), String> {
    if !entry.extensions.is_empty() {
        return Err("MIRROR_REJECTS_UNRECOGNIZED_LOG_ENTRY_EXTENSIONS".into());
    }
    match &entry.payload {
        MtcLogEntryPayload::NullEntry => Ok(()),
        MtcLogEntryPayload::TbsCertEntry(tbs) => {
            if &tbs.issuer_ca_id()? != expected_ca_id {
                return Err("MIRROR_REJECTS_ENTRY_ISSUER_MISMATCH".into());
            }
            tbs.validate_for_track(track)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::mtc_plants::{
        build_tbs_certificate_log_entry, build_unsigned_mtc_ca_certificate_der,
        verify_mtc_certificate, MtcAuthMode, MtcCaCertificateParams, MtcCosignerPolicy,
        MtcLeafCertParams, MtcVerifierContext, MtcVerifyError, MTC_MIN_SERIAL,
        TRACK_A_MAX_CERT_LIFETIME_SECS, TRACK_A_SHORTLIVED_LIFETIME_SECS,
    };
    use qtn_core::x509::DistinguishedName;
    use std::time::Instant;

    #[test]
    fn tiled_store_1000_append_sub_2ms_c2sp_tiles_cold_restart_mirror_audit_and_o1_pruning() {
        assert_eq!(MTC_TILE_HEIGHT, 8);
        assert_eq!(MTC_TILE_WIDTH, 256);
        assert_eq!(MTC_FULL_TILE_BYTES, 8_192);
        assert_eq!(format_c2sp_tile_index_path(0), "000");
        assert_eq!(format_c2sp_tile_index_path(1_234_067), "x001/x234/067");
        assert_eq!(
            format_c2sp_hash_tile_path(0, 3, Some(232)),
            "tile/0/003.p/232"
        );
        assert_eq!(
            format_c2sp_entry_bundle_path(2, None),
            "tile/entries/002"
        );

        let ca_id = MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN);
        let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x51; 32]);
        let ca_pk_bytes = ca_pk.into_bytes();
        let base_t = 1_785_000_000u64;
        let ca_cert_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca_id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: ca_pk_bytes.to_vec(),
            serial_number: 1,
            not_before_unix: base_t - 86_400,
            not_after_unix: base_t + 365 * 86_400,
            min_serial: MTC_MIN_SERIAL,
            max_serial: (100u64 << 48) | 0xFFFF_FFFF_FFFF,
        })
        .unwrap();

        let (leaf_pk, _) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x62; 32]);
        let leaf_pk_bytes = leaf_pk.into_bytes();
        let mut entries_1000 = Vec::with_capacity(1_000);
        let mut spki_1000 = Vec::new();
        for i in 0..1_000usize {
            let dn = DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: format!("host-{i}.quantumtrust.network"),
            }
            .to_der();
            let params = MtcLeafCertParams::track_a_tls_server_mldsa65(
                ca_id.clone(),
                dn,
                &leaf_pk_bytes,
                vec![
                    format!("host-{i}.quantumtrust.network"),
                    format!("cdn-{i}.quantumtrust.network"),
                ],
                Vec::new(),
                base_t,
                base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS - 1,
            );
            let (tbs_e, spki_der) = build_tbs_certificate_log_entry(&params).unwrap();
            if i == 0 {
                spki_1000 = spki_der;
            }
            entries_1000.push(MtcLogEntry::tbs_cert(tbs_e));
        }

        // 1. Hard Gate 4 Benchmark: in-memory single-block append of `1,000` log entries MUST take `<= 2.0 ms`!
        let mut batch = MtcPendingLogBatch::new();
        batch.track_a_entries = entries_1000.clone();
        // Warm page cache once, then measure best-of-3 to avoid OS scheduler preemption spikes:
        let _ = MtcTiledLogStore::default_in_memory()
            .commit_pending_batch(&batch)
            .unwrap();
        let mut best_ms = f64::MAX;
        let mut outcome_opt = None;
        for _ in 0..3 {
            let mut mem_store = MtcTiledLogStore::default_in_memory();
            let t0 = Instant::now();
            let out = mem_store.commit_pending_batch(&batch).unwrap();
            let ms = t0.elapsed().as_secs_f64() * 1_000.0;
            if ms < best_ms {
                best_ms = ms;
            }
            outcome_opt = Some(out);
        }
        let elapsed_ms = best_ms;
        let outcome = outcome_opt.unwrap();
        println!(
            "[Wave 1B Gate] 1,000-entry tiled Merkle append + root commitment = {elapsed_ms:.3} ms"
        );
        assert_eq!(outcome.track_a_log_number, 1);
        assert_eq!(outcome.track_a_first_index, 0);
        assert_eq!(outcome.track_a_serials.len(), 1_000);
        assert_ne!(outcome.ct_mmb_root, [0u8; 32]);
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed_ms <= 2.0,
            "1,000-entry MTC tiled log append exceeded 2.0 ms gate: {elapsed_ms:.3} ms"
        );

        // 2. Persistent disk-backed store: `8,192 B` immutable tiles, cold-restart, Mirror Cosigners, Landmark & O(1) pruning!
        let tmp_dir = std::env::temp_dir().join(format!(
            "qtn-mtc-tiled-w1b-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        {
            let mut disk_store = MtcTiledLogStore::open_or_init(&tmp_dir, QTN_DEFAULT_PEN).unwrap();
            let fsync_before = disk_store
                .current_log(MtcCaTrack::TrackAPublicWebPki)
                .fsync_count();
            let disk_out = disk_store.commit_pending_batch(&batch).unwrap();
            assert_eq!(disk_out.ct_mmb_root, outcome.ct_mmb_root);
            // MT-03 + MT-04 regression assertions:
            // - Only unsealed tail (< 256 entries) stays permanently resident outside bounded LRU!
            // - Group-commit WAL executes 1 WAL fsync + 2*3 immutable 256-item tile fsyncs = 7 fsyncs
            //   total for a 1,000-entry block (0 partial `.p/` renames, 0 `meta.cbor` rewrites)!
            let disk_log = disk_store.current_log(MtcCaTrack::TrackAPublicWebPki);
            assert_eq!(disk_log.uncached_resident_entry_count(), 232);
            assert_eq!(
                disk_log.fsync_count() - fsync_before,
                7,
                "expected 1 WAL fsync + 6 sealed 256-item tile fsyncs, got {}",
                disk_log.fsync_count() - fsync_before
            );

            // Verify 3 sealed full `8,192 B` tiles (`000`, `001`, `002`) + partial `003.p/232` (`3*256 + 232 = 1000`):
            for full_idx in 0..3u64 {
                let (_, imm, tile_bytes) = disk_store
                    .serve_http_resource(
                        MtcCaTrack::TrackAPublicWebPki,
                        1,
                        &format!("tile/0/{full_idx:03}"),
                        base_t + 10,
                    )
                    .unwrap();
                assert!(imm);
                assert_eq!(tile_bytes.len(), MTC_FULL_TILE_BYTES);
            }
            let (_, imm_p, partial_bytes) = disk_store
                .serve_http_resource(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    "tile/0/003.p/232",
                    base_t + 10,
                )
                .unwrap();
            assert!(!imm_p);
            assert_eq!(partial_bytes.len(), 232 * 32);

            // Level-1 partial hash tile `tile/1/000.p/3` holds the 3 roots of the 3 full height-8 tiles!
            let (_, _, lvl1_partial) = disk_store
                .serve_http_resource(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    "tile/1/000.p/3",
                    base_t + 10,
                )
                .unwrap();
            assert_eq!(lvl1_partial.len(), 3 * 32);

            // Two independent Mirror Cosigner nodes pull, verify consistency, audit policy & cosign!
            let mut mirror_a = MtcMirrorCosignerNode::from_seed(
                TrustAnchorId::from_arcs(&[32_473, 1]).unwrap(),
                "mirror-org-one",
                [0x71; 32],
            );
            let mut mirror_b = MtcMirrorCosignerNode::from_seed(
                TrustAnchorId::from_arcs(&[44_888, 1]).unwrap(),
                "mirror-org-two",
                [0x72; 32],
            );

            // Before Landmark allocation, `try_build_landmark_relative_cert_der` returns `None` (`202 Accepted`):
            assert!(disk_store
                .try_build_landmark_relative_cert_der(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    777,
                    &spki_1000,
                )
                .unwrap()
                .is_none());

            // Mint Checkpoint with CA Cosigner + 2 independent Mirror Cosigners (`ML-DSA-44` + distinct witness timestamps; `MT-08`):
            let log_ref_clone = disk_store
                .current_log(MtcCaTrack::TrackAPublicWebPki)
                .clone();
            let m1_ts = base_t + 11;
            let m2_ts = base_t + 12;
            let mut cp = disk_store
                .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
                .mint_checkpoint(base_t + 10, |target| {
                    let ca_sig = MtcCosignature {
                        cosigner_id: ca_id.clone(),
                        signature: ByteBuf::from(
                            sign_cosigned_subtree_mldsa44(
                                &ca_sk,
                                &CosignedSubtree {
                                    cosigner_id: ca_id.clone(),
                                    ..target.clone()
                                },
                            )
                            .unwrap(),
                        ),
                    };
                    let mut t1 = target.clone();
                    if t1.timestamp > 0 {
                        t1.timestamp = m1_ts;
                    }
                    let mut t2 = target.clone();
                    if t2.timestamp > 0 {
                        t2.timestamp = m2_ts;
                    }
                    let m1_sig = mirror_a.sync_audit_and_cosign(&log_ref_clone, &t1)?;
                    let m2_sig = mirror_b.sync_audit_and_cosign(&log_ref_clone, &t2)?;
                    Ok(vec![ca_sig, m1_sig, m2_sig])
                })
                .unwrap();
            cp.record_cosigner_note_meta(
                ca_id.clone(),
                MtcCosignerSigAlg::MlDsa44,
                &ca_pk_bytes,
                base_t + 10,
            )
            .unwrap();
            cp.record_cosigner_note_meta(
                mirror_a.cosigner_id.clone(),
                MtcCosignerSigAlg::MlDsa44,
                &mirror_a.pk_bytes,
                m1_ts,
            )
            .unwrap();
            cp.record_cosigner_note_meta(
                mirror_b.cosigner_id.clone(),
                MtcCosignerSigAlg::MlDsa44,
                &mirror_b.pk_bytes,
                m2_ts,
            )
            .unwrap();
            {
                let log = disk_store.current_log_mut(MtcCaTrack::TrackAPublicWebPki);
                log.latest_checkpoint = Some(cp.clone());
                log.flush_checkpoint_note_meta(base_t + 10).unwrap();
            }

            // Standalone MTC for entry `777` verifies immediately!
            let standalone_777 = disk_store
                .build_standalone_cert_der(MtcCaTrack::TrackAPublicWebPki, 1, 777, &spki_1000)
                .unwrap();
            let mut verifier_ctx = MtcVerifierContext::from_ca_certificate_der(
                &ca_cert_der,
                MtcCaTrack::TrackAPublicWebPki,
                MtcCosignerPolicy::track_a_cqrp(),
                TRACK_A_MAX_CERT_LIFETIME_SECS,
                vec![mirror_a.trusted_key(), mirror_b.trusted_key()],
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            let v_st =
                verify_mtc_certificate(&standalone_777, &verifier_ctx, base_t + 20).unwrap();
            assert_eq!(v_st.entry_index, 777);

            // Allocate Landmark #1 and verify `landmarks` C2SP text & 0-signature Landmark-Relative MTC!
            let lm1 = disk_store
                .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
                .allocate_landmark(base_t + 60, TRACK_A_SHORTLIVED_LIFETIME_SECS)
                .unwrap()
                .unwrap();
            assert_eq!(lm1.landmark_number, 1);
            assert_eq!(lm1.tree_size, 1_000);

            let (_, _, lm_doc_bytes) = disk_store
                .serve_http_resource(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    "landmarks",
                    base_t + 60,
                )
                .unwrap();
            let parsed_lms = MtcLandmarkBundle::decode_c2sp_landmarks_text(
                core::str::from_utf8(&lm_doc_bytes).unwrap(),
                base_t + 60,
            )
            .unwrap();
            assert_eq!(parsed_lms.len(), 2); // Landmark 1 (active) + Landmark 0 (`0 0` expired boundary)

            for ts in disk_store
                .current_log(MtcCaTrack::TrackAPublicWebPki)
                .landmarks
                .active_trusted_subtrees(base_t + 60)
            {
                verifier_ctx.upsert_trusted_landmark_subtree(ts).unwrap();
            }
            let (lm_used, lm_cert_777) = disk_store
                .try_build_landmark_relative_cert_der(
                    MtcCaTrack::TrackAPublicWebPki,
                    1,
                    777,
                    &spki_1000,
                )
                .unwrap()
                .unwrap();
            assert_eq!(lm_used, 1);
            let v_lm = verify_mtc_certificate(&lm_cert_777, &verifier_ctx, base_t + 60).unwrap();
            assert_eq!(
                v_lm.auth_mode,
                MtcAuthMode::LandmarkRelative { landmark_number: 1 }
            );
        }

        // 3. Cold-restart recovery from disk + generation rotation (`log 1 -> log 2`) + `O(1)` directory pruning!
        {
            let mut reopened = MtcTiledLogStore::open_or_init(&tmp_dir, QTN_DEFAULT_PEN).unwrap();
            assert_eq!(reopened.ct_mmb_root(), outcome.ct_mmb_root);
            assert_eq!(
                reopened
                    .current_log(MtcCaTrack::TrackAPublicWebPki)
                    .tree_size(),
                1_000
            );

            let next_no = reopened
                .rotate_to_next_log(MtcCaTrack::TrackAPublicWebPki)
                .unwrap();
            assert_eq!(next_no, 2);
            // Sub-tile batch (16 entries in log-2, no 256-entry boundary) executes EXACTLY 1 group-commit fsync (`MT-04`):
            {
                let log2 = reopened.current_log_mut(MtcCaTrack::TrackAPublicWebPki);
                let ca2 = log2.ca_id.clone();
                let mut sub_entries = Vec::with_capacity(16);
                for k in 0..16u64 {
                    let dn = DistinguishedName {
                        country: String::new(),
                        organization: String::new(),
                        common_name: format!("sub-{k}.quantumtrust.network"),
                    }
                    .to_der();
                    let (tbs, _) = build_tbs_certificate_log_entry(
                        &MtcLeafCertParams::track_a_tls_server_mldsa65(
                            ca2.clone(),
                            dn,
                            &leaf_pk_bytes,
                            vec![format!("sub-{k}.quantumtrust.network")],
                            Vec::new(),
                            base_t,
                            base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS,
                        ),
                    )
                    .unwrap();
                    sub_entries.push(MtcLogEntry {
                        payload: qtn_core::mtc_plants::MtcLogEntryPayload::TbsCertEntry(tbs),
                        extensions: Vec::new(),
                    });
                }
                let f0 = log2.fsync_count();
                let _ = log2.append_entries(&sub_entries).unwrap();
                assert_eq!(log2.fsync_count() - f0, 1);
            }

            // Before `log-1` expires (`base_t + 100`), pruning does NOT touch `log-1`!
            assert!(reopened
                .prune_expired_logs(MtcCaTrack::TrackAPublicWebPki, base_t + 100)
                .unwrap()
                .is_empty());
            assert!(tmp_dir.join("track-a").join("log-1").exists());

            // After `log-1`'s `max_not_after_unix` passes, `prune_expired_logs` removes `log-1/` in `O(1)`
            // and records its 48-bit serial space into `retired_revoked_ranges`!
            let after_exp = base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS + 10;
            let pruned = reopened
                .prune_expired_logs(MtcCaTrack::TrackAPublicWebPki, after_exp)
                .unwrap();
            assert_eq!(pruned, vec![1]);
            assert!(!tmp_dir.join("track-a").join("log-1").exists());
            let retired = reopened.retired_revoked_ranges(MtcCaTrack::TrackAPublicWebPki);
            assert_eq!(retired.len(), 1);
            assert!(retired[0].contains((1u64 << 48) | 777));
            assert!(!retired[0].contains((2u64 << 48) | 0));

            // Confirm `MtcVerifyError::SerialRevoked` triggers when retired ranges are loaded:
            let ctx_retired = MtcVerifierContext::from_ca_certificate_der(
                &ca_cert_der,
                MtcCaTrack::TrackAPublicWebPki,
                MtcCosignerPolicy::track_a_cqrp(),
                TRACK_A_MAX_CERT_LIFETIME_SECS,
                Vec::new(),
                Vec::new(),
                retired.to_vec(),
            )
            .unwrap();
            // Build a cert with log 1 serial that hasn't wall-clock expired yet to isolate serial revocation check:
            let dn0 = DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "late.quantumtrust.network".into(),
            }
            .to_der();
            let (late_entry, late_spki) = build_tbs_certificate_log_entry(
                &MtcLeafCertParams::track_a_tls_server_mldsa65(
                    ca_id,
                    dn0,
                    &leaf_pk_bytes,
                    vec!["late.quantumtrust.network".into()],
                    Vec::new(),
                    after_exp,
                    after_exp + 3_600,
                ),
            )
            .unwrap();
            let late_cert = assemble_landmark_relative_mtc_x509_der(
                &late_entry,
                Vec::new(),
                1,
                777,
                &late_spki,
                777,
                778,
                Vec::new(),
            )
            .unwrap();
            assert_eq!(
                verify_mtc_certificate(&late_cert, &ctx_retired, after_exp + 10),
                Err(MtcVerifyError::SerialRevoked((1u64 << 48) | 777))
            );
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
