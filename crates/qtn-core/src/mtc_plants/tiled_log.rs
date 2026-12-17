//! Height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles@v1.0.0` + `C2SP mtc-tlog@v0.2.0`
//! Dual-Track Append-Only Tiled Issuance Log Engine (`QTN-REFACTOR-MTC-V3` §4.2 / `MT-03`, `MT-04`, `MT-08`).
//!
//! ## Key Architectural Properties
//! - **Bounded Memory (`O(log N)` Frontier + Unsealed Tails + LRU `8 KiB` Tile Cache, `MT-03`)**:
//!   Disk-backed logs never retain historical `levels` or `encoded_entries` in RAM. Resident state is
//!   strictly bounded to the 48-peak [`MtcSingleLogFrontier`] (`1.5 KiB`), `<= 7` unsealed hash tails
//!   (`< 57 KiB`), `< 256` unsealed entry tails (`~64 KiB`), and a fixed-capacity LRU cache of
//!   immutable `8,192 B` tiles. Rendered sealed HTTP bodies have a separate 8 MiB limit per log.
//! - **`O(log N)` Cold Start (`MT-03`)**:
//!   `open_from_dir` restores `meta.cbor` (`frontier` + unsealed tails as of the latest checkpoint),
//!   replays only the post-checkpoint delta from `append.wal`, and validates landmarks/checkpoints
//!   against sealed hash tiles in `O(log N)` without scanning or double-decoding historical entries.
//! - **Group-Commit WAL (`1` `fsync` per block) & Zero `.p/<W>` File Leak (`MT-04`)**:
//!   `append_entries` writes immutable full tiles only when a 256-entry boundary seals (unlinking any
//!   legacy `.p` directory) and appends a single integrity-checked frame to `append.wal` with 1 `fsync`.
//!   Partial `.p/<W>` tiles are served directly from the in-memory tail or sealed tile prefix.

use super::subtree::{
    find_covering_subtrees, is_valid_subtree_in_tree, mtc_leaf_hash, mtc_node_hash,
    EMPTY_TREE_SHA256,
};
use super::verify::{MtcVerifierContext, RevokedSerialRange, TrustedLandmarkSubtree};
use super::{
    encode_mtc_serial, CosignedSubtree, MtcCaTrack, MtcCosignature, MtcCosignerSigAlg, MtcLogEntry,
    MtcLogEntryPayload, TrustAnchorId, MTC_MAX_LOG_ENTRY_BYTES, MTC_MAX_TREE_SIZE, QTN_DEFAULT_PEN,
    TRACK_A_INITIAL_LOG_NUMBER, TRACK_A_MAX_LOG_NUMBER, TRACK_B_INITIAL_LOG_NUMBER,
    TRACK_B_MAX_LOG_NUMBER,
};
use crate::ring::ct_eq_bytes;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

/// `C2SP tlog-tiles@v1.0.0` tile height (`H = 8`, `2^8 = 256` items per full tile).
pub const MTC_TILE_HEIGHT: usize = 8;
/// Number of hashes or log entries in one full height-8 tile (`256`).
pub const MTC_TILE_WIDTH: usize = 1 << MTC_TILE_HEIGHT;
/// Exact byte size of one full immutable hash tile (`256 * 32 = 8,192 B`).
pub const MTC_FULL_TILE_BYTES: usize = MTC_TILE_WIDTH * 32;

pub(crate) const MIRROR_MAX_CLOCK_SKEW_SECS: u64 = 300;

const MAX_LRU_HASH_TILES: usize = 128; // 128 * 8 KiB = 1 MiB
const MAX_LRU_ENTRY_TILES: usize = 16; // ~1 MiB
const WAL_FRAME_MAGIC: [u8; 4] = *b"MTC2";

/// Formats a 0-based tile index `N` into the `C2SP tlog-tiles@v1.0.0` decimal directory path:
/// `0 -> "000"`, `67 -> "067"`, `1234067 -> "x001/x234/067"`.
pub fn format_c2sp_tile_index_path(mut tile_index: u64) -> String {
    let mut groups = Vec::with_capacity(4);
    groups.push(format!("{:03}", tile_index % 1_000));
    tile_index /= 1_000;
    while tile_index > 0 {
        groups.push(format!("x{:03}", tile_index % 1_000));
        tile_index /= 1_000;
    }
    groups.reverse();
    groups.join("/")
}

/// Formats a full or partial hash tile relative URL/file path (`tile/<L>/<N>` or `tile/<L>/<N>.p/<W>`).
pub fn format_c2sp_hash_tile_path(
    level: u8,
    tile_index: u64,
    partial_width: Option<u16>,
) -> String {
    let idx = format_c2sp_tile_index_path(tile_index);
    match partial_width {
        None | Some(256) => format!("tile/{level}/{idx}"),
        Some(w) => format!("tile/{level}/{idx}.p/{w}"),
    }
}

/// Formats a full or partial entry-bundle relative URL/file path (`tile/entries/<N>` or `tile/entries/<N>.p/<W>`).
pub fn format_c2sp_entry_bundle_path(tile_index: u64, partial_width: Option<u16>) -> String {
    let idx = format_c2sp_tile_index_path(tile_index);
    match partial_width {
        None | Some(256) => format!("tile/entries/{idx}"),
        Some(w) => format!("tile/entries/{idx}.p/{w}"),
    }
}

/// Parsed `C2SP tlog-tiles` relative path request (`tile/...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum C2spTileRequest {
    HashTile {
        level: u8,
        tile_index: u64,
        /// `None` => full tile (`256`); `Some(w)` => partial tile (`1 <= w <= 255`).
        partial_width: Option<u16>,
    },
    EntryBundle {
        tile_index: u64,
        partial_width: Option<u16>,
    },
}

/// Strictly parses a `C2SP tlog-tiles@v1.0.0` relative path under `<log_prefix>/`.
pub fn parse_c2sp_tile_rel_path(rel_path: &str) -> Result<C2spTileRequest, String> {
    let rest = rel_path
        .strip_prefix("tile/")
        .ok_or_else(|| "TILE_PATH_MUST_START_WITH_TILE_SLASH".to_string())?;
    let (head, tail) = rest
        .split_once('/')
        .ok_or_else(|| "MALFORMED_C2SP_TILE_PATH".to_string())?;
    let (tile_index, partial_width) = parse_c2sp_index_and_partial(tail)?;
    if head == "entries" {
        Ok(C2spTileRequest::EntryBundle {
            tile_index,
            partial_width,
        })
    } else {
        if head.len() > 1 && head.starts_with('0') {
            return Err("NON_CANONICAL_TILE_LEVEL".into());
        }
        let level: u8 = head
            .parse()
            .map_err(|_| "INVALID_C2SP_TILE_LEVEL".to_string())?;
        if level > 6 {
            return Err("C2SP_TILE_LEVEL_EXCEEDS_UINT48_HEIGHT".into());
        }
        Ok(C2spTileRequest::HashTile {
            level,
            tile_index,
            partial_width,
        })
    }
}

fn parse_c2sp_index_and_partial(s: &str) -> Result<(u64, Option<u16>), String> {
    let (idx_part, partial_width) = if let Some((lhs, rhs)) = s.split_once(".p/") {
        if rhs.is_empty() || (rhs.len() > 1 && rhs.starts_with('0')) {
            return Err("NON_CANONICAL_PARTIAL_TILE_WIDTH".into());
        }
        let w: u16 = rhs
            .parse()
            .map_err(|_| "INVALID_PARTIAL_TILE_WIDTH".to_string())?;
        if !(1..=255).contains(&w) {
            return Err("PARTIAL_TILE_WIDTH_MUST_BE_1_TO_255".into());
        }
        (lhs, Some(w))
    } else {
        (s, None)
    };

    let segs: Vec<&str> = idx_part.split('/').collect();
    if segs.is_empty() {
        return Err("EMPTY_TILE_INDEX_PATH".into());
    }
    let mut acc = 0u64;
    for (i, seg) in segs.iter().enumerate() {
        let is_last = i + 1 == segs.len();
        let digits = if is_last {
            if seg.len() != 3 || !seg.bytes().all(|b| b.is_ascii_digit()) {
                return Err("INVALID_FINAL_TILE_INDEX_SEGMENT".into());
            }
            *seg
        } else {
            let d = seg
                .strip_prefix('x')
                .ok_or_else(|| "INTERMEDIATE_TILE_SEGMENT_MISSING_X_PREFIX".to_string())?;
            if d.len() != 3 || !d.bytes().all(|b| b.is_ascii_digit()) {
                return Err("INVALID_INTERMEDIATE_TILE_SEGMENT".into());
            }
            if i == 0 && d == "000" {
                return Err("NON_MINIMAL_LEADING_X000_TILE_SEGMENT".into());
            }
            d
        };
        let val: u64 = digits.parse().unwrap();
        acc = acc
            .checked_mul(1_000)
            .and_then(|v| v.checked_add(val))
            .ok_or("TILE_INDEX_OVERFLOW_U64")?;
    }
    let max_tile_index = MTC_MAX_TREE_SIZE / (MTC_TILE_WIDTH as u64);
    if acc > max_tile_index {
        return Err("TILE_INDEX_EXCEEDS_UINT48_TREE_DOMAIN".into());
    }
    Ok((acc, partial_width))
}

/// Computes the deterministic 4-byte `c2sp.org/signed-note` key identifier binding the cosigner's
/// name, PQ key-type byte (`0x06` for `ML-DSA-44` per `c2sp.org/tlog-checkpoint@v1.1.0`, `0x65`
/// for `ML-DSA-65`), and raw public key bytes:
/// `SHA-256(cosigner_name || "\n" || [alg_type_byte] || raw_public_key)[0..4]` (`M03`, `MT-08`).
pub fn compute_c2sp_cosigner_key_id(
    cosigner_name: &str,
    alg: MtcCosignerSigAlg,
    raw_public_key: &[u8],
) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(cosigner_name.as_bytes());
    h.update(b"\n");
    h.update([alg.c2sp_note_type_byte()]);
    h.update(raw_public_key);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

/// Per-cosigner `c2sp.org/signed-note` witness metadata (`key_id` + independent witness timestamp; `MT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcSignedNoteMeta {
    #[cbor(key = 1)]
    pub cosigner_id: TrustAnchorId,
    #[cbor(key = 2)]
    pub key_id: ByteArray<4>,
    #[cbor(key = 3)]
    pub timestamp_unix: u64,
}

/// Aligned subtree descriptor `(start, end, subtree_hash)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct AlignedSubtreeDigest {
    #[cbor(key = 1)]
    pub start: u64,
    #[cbor(key = 2)]
    pub end: u64,
    #[cbor(key = 3)]
    pub subtree_hash: ByteArray<32>,
}

/// Published checkpoint & batch covering-subtree cosignature bundle (`draft-09` §5.3 & §6.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcCheckpoint {
    #[cbor(key = 1)]
    pub ca_id: TrustAnchorId,
    #[cbor(key = 2)]
    pub log_number: u16,
    #[cbor(key = 3)]
    pub timestamp_unix: u64,
    #[cbor(key = 4)]
    pub prev_tree_size: u64,
    #[cbor(key = 5)]
    pub tree_size: u64,
    #[cbor(key = 6)]
    pub root_hash: ByteArray<32>,
    #[cbor(key = 7)]
    pub left_covering: AlignedSubtreeDigest,
    #[cbor(key = 8)]
    pub right_covering: AlignedSubtreeDigest,
    /// Full-tree checkpoint signatures (`timestamp > 0, start = 0, end = tree_size`).
    #[cbor(key = 9)]
    pub checkpoint_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `left_covering`.
    #[cbor(key = 10)]
    pub left_subtree_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `right_covering`.
    #[cbor(key = 11)]
    pub right_subtree_signatures: Vec<MtcCosignature>,
    /// Per-cosigner PK-bound 4-byte `signed-note` key IDs and witness timestamps (`MT-08`).
    #[cbor(key = 12)]
    #[serde(default)]
    pub checkpoint_note_meta: Vec<MtcSignedNoteMeta>,
}

impl MtcCheckpoint {
    pub(crate) fn validate_covering_ranges(&self) -> Result<(), String> {
        let expected = find_covering_subtrees(self.prev_tree_size, self.tree_size)?;
        let actual = (
            (self.left_covering.start, self.left_covering.end),
            (self.right_covering.start, self.right_covering.end),
        );
        if actual != expected {
            return Err("CORRUPT_CHECKPOINT_COVERING_SUBTREE_BOUNDS".into());
        }
        Ok(())
    }

    /// Each nonempty covering subtree needs its own quorum over timestamp zero,
    /// even when its range coincides with the timestamped full-tree checkpoint.
    pub fn verify_quorum(&self, ctx: &MtcVerifierContext) -> Result<(), String> {
        if self.ca_id != ctx.ca_id
            || !ctx.track.allows_log_number(self.log_number)
            || self.timestamp_unix == 0
            || self.tree_size == 0
        {
            return Err("LANDMARK_CHECKPOINT_TRUST_MISMATCH".into());
        }
        self.validate_covering_ranges()?;
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;
        let origin = log_id.to_mtc_origin_string()?;
        let minimum = match ctx.track {
            MtcCaTrack::TrackAPublicWebPki => 2,
            MtcCaTrack::TrackBSovereignAgent => 1,
        }
        .max(ctx.policy.min_independent_mirror_orgs);

        let verify_subtree_quorum = |sigs: &[MtcCosignature],
                                     sub: AlignedSubtreeDigest,
                                     use_note_ts: bool|
         -> Result<(), String> {
            if sub.start == sub.end {
                return if sigs.is_empty() && *sub.subtree_hash == EMPTY_TREE_SHA256 {
                    Ok(())
                } else {
                    Err("CORRUPT_EMPTY_CHECKPOINT_COVERING_SUBTREE".into())
                };
            }
            if !sigs.is_sorted_by(|a, b| {
                super::compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes())
                    .is_lt()
            }) {
                return Err("CHECKPOINT_COSIGNER_IDS_NOT_STRICTLY_INCREASING".into());
            }
            let mut ca = false;
            let mut orgs = std::collections::BTreeSet::new();
            for sig in sigs {
                let Some(key) = ctx.prepared_cosigner(sig.cosigner_id.as_bytes()) else {
                    continue;
                };
                let timestamp = if !use_note_ts {
                    0
                } else if self.checkpoint_note_meta.is_empty() {
                    self.timestamp_unix
                } else {
                    let meta = self
                        .checkpoint_note_meta
                        .iter()
                        .find(|m| m.cosigner_id == sig.cosigner_id)
                        .ok_or("MISSING_CHECKPOINT_NOTE_KEY_ID_META")?;
                    if *meta.key_id != key.kid
                        || meta.timestamp_unix == 0
                        || (key.key.is_ca_cosigner && meta.timestamp_unix != self.timestamp_unix)
                        || meta.timestamp_unix.abs_diff(self.timestamp_unix)
                            > MIRROR_MAX_CLOCK_SKEW_SECS
                    {
                        return Err("INVALID_CHECKPOINT_NOTE_META".into());
                    }
                    meta.timestamp_unix
                };
                let target = CosignedSubtree {
                    cosigner_id: sig.cosigner_id.clone(),
                    timestamp,
                    log_id: log_id.clone(),
                    start: sub.start,
                    end: sub.end,
                    subtree_hash: *sub.subtree_hash,
                };
                if key.verify(&target, &origin, &sig.signature) {
                    if key.key.is_ca_cosigner {
                        ca = true;
                    } else {
                        orgs.insert(key.key.operator_org_id.as_str());
                    }
                }
            }
            if !ca || orgs.len() < minimum {
                return Err("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM".into());
            }
            Ok(())
        };
        verify_subtree_quorum(
            &self.checkpoint_signatures,
            AlignedSubtreeDigest {
                start: 0,
                end: self.tree_size,
                subtree_hash: self.root_hash,
            },
            true,
        )?;
        verify_subtree_quorum(&self.left_subtree_signatures, self.left_covering, false)?;
        verify_subtree_quorum(&self.right_subtree_signatures, self.right_covering, false)
    }

    /// Records the PK-bound 4-byte `c2sp.org/signed-note` key ID and witness timestamp for a cosigner (`MT-08`).
    pub fn record_cosigner_note_meta(
        &mut self,
        cosigner_id: TrustAnchorId,
        alg: MtcCosignerSigAlg,
        raw_pk: &[u8],
        witness_timestamp_unix: u64,
    ) -> Result<(), String> {
        let cname = cosigner_id.to_mtc_origin_string()?;
        let kid = compute_c2sp_cosigner_key_id(&cname, alg, raw_pk);
        if let Some(existing) = self
            .checkpoint_note_meta
            .iter_mut()
            .find(|m| m.cosigner_id == cosigner_id)
        {
            existing.key_id = ByteArray::new(kid);
            existing.timestamp_unix = witness_timestamp_unix;
        } else {
            self.checkpoint_note_meta.push(MtcSignedNoteMeta {
                cosigner_id,
                key_id: ByteArray::new(kid),
                timestamp_unix: witness_timestamp_unix,
            });
        }
        Ok(())
    }

    /// Returns `true` iff `checkpoint_signatures` is non-empty and every signature has a recorded
    /// PK-bound `MtcSignedNoteMeta` entry (`M03`, `R2-MT-05`).
    pub fn has_complete_note_meta(&self) -> bool {
        !self.checkpoint_signatures.is_empty()
            && self.checkpoint_signatures.iter().all(|cs| {
                self.checkpoint_note_meta
                    .iter()
                    .any(|m| m.cosigner_id == cs.cosigner_id)
            })
    }

    /// Formats the `c2sp.org/tlog-checkpoint` + `c2sp.org/signed-note` text document (`M03`, `M07`, `MT-08`, `R2-MT-05`):
    /// - 3-line body: `<origin>\n<tree_size>\n<base64(root_hash)>\n`
    /// - Blank line separator `\n`
    /// - Standard `signed-note` signature lines:
    ///   `— <signer_name> <base64(key_id_4B || witness_timestamp_u64_be || signature_bytes)>\n`
    ///
    /// Fails closed with `MISSING_CHECKPOINT_NOTE_KEY_ID_META` if any cosigner signature lacks
    /// public-key-bound `checkpoint_note_meta` (never falls back to hashing an empty public key).
    pub fn to_c2sp_checkpoint_text(&self) -> Result<String, String> {
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;
        let origin = log_id.to_mtc_origin_string()?;
        let root_b64 = BASE64_STD.encode(*self.root_hash);
        let mut text = format!("{origin}\n{}\n{root_b64}\n", self.tree_size);
        if !self.checkpoint_signatures.is_empty() {
            text.push('\n');
            for cs in &self.checkpoint_signatures {
                let cname = cs.cosigner_id.to_mtc_origin_string()?;
                let meta = self
                    .checkpoint_note_meta
                    .iter()
                    .find(|m| m.cosigner_id == cs.cosigner_id)
                    .ok_or_else(|| format!("MISSING_CHECKPOINT_NOTE_KEY_ID_META: {cname}"))?;
                let key_id = *meta.key_id;
                let ts = meta.timestamp_unix;
                let mut raw_sig = Vec::with_capacity(4 + 8 + cs.signature.len());
                raw_sig.extend_from_slice(&key_id);
                raw_sig.extend_from_slice(&ts.to_be_bytes());
                raw_sig.extend_from_slice(&cs.signature);
                let sig_b64 = BASE64_STD.encode(&raw_sig);
                text.push_str(&format!("— {cname} {sig_b64}\n"));
            }
        }
        Ok(text)
    }

    /// Strictly parses and cryptographically verifies a `c2sp.org/signed-note` MTC checkpoint
    /// against `ctx`'s CA Trust Anchor and independent Mirror Cosigner quorum policy (`M01`, `M07`, `MT-08`).
    /// Returns `(tree_size, root_hash, min_verified_witness_timestamp_unix)`.
    pub fn parse_and_verify_c2sp_signed_note(
        text: &str,
        ctx: &MtcVerifierContext,
        expected_log_number: u16,
    ) -> Result<(u64, [u8; 32], u64), String> {
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("INVALID_SIGNED_NOTE_NEWLINE_TERMINATION".into());
        }
        let Some((note_body, sig_block)) = text.split_once("\n\n") else {
            return Err("UNSIGNED_C2SP_CHECKPOINT_NOTE".into());
        };
        let body_lines: Vec<&str> = note_body.split('\n').collect();
        if body_lines.len() != 3 {
            return Err("INVALID_C2SP_CHECKPOINT_BODY_LINE_COUNT".into());
        }
        let expected_log_id = ctx.ca_id.issuance_log_id(expected_log_number)?;
        let expected_origin = expected_log_id.to_mtc_origin_string()?;
        if body_lines[0] != expected_origin {
            return Err(format!(
                "CHECKPOINT_ORIGIN_MISMATCH: expected '{}', got '{}'",
                expected_origin, body_lines[0]
            ));
        }
        let size_s = body_lines[1];
        if size_s.is_empty() || (size_s.len() > 1 && size_s.starts_with('0')) {
            return Err("NON_CANONICAL_CHECKPOINT_TREE_SIZE".into());
        }
        let tree_size: u64 = size_s
            .parse()
            .map_err(|_| "INVALID_CHECKPOINT_TREE_SIZE".to_string())?;
        if tree_size > MTC_MAX_TREE_SIZE {
            return Err("CHECKPOINT_TREE_SIZE_EXCEEDS_UINT48".into());
        }
        let root_vec = BASE64_STD
            .decode(body_lines[2])
            .map_err(|_| "INVALID_CHECKPOINT_ROOT_BASE64".to_string())?;
        let root_hash: [u8; 32] = root_vec
            .try_into()
            .map_err(|_| "INVALID_CHECKPOINT_ROOT_HASH_LEN".to_string())?;

        let sig_block_trimmed = sig_block
            .strip_suffix('\n')
            .ok_or("EMPTY_SIGNED_NOTE_SIGNATURE_BLOCK")?;
        if sig_block_trimmed.is_empty() {
            return Err("EMPTY_SIGNED_NOTE_SIGNATURE_BLOCK".into());
        }

        let mut ca_ok = false;
        let mut mirror_orgs = std::collections::BTreeSet::new();
        // Per `c2sp.org/signed-note@v1.1.0`, lines are uniquely keyed by `(signer_name, key_id_4b)`
        // so the same cosigner can co-sign under an old and rotated key during key rollover (`M03`).
        let mut seen_signer_key_ids: std::collections::BTreeSet<(Vec<u8>, [u8; 4])> =
            std::collections::BTreeSet::new();
        let mut verified_cosigner_ids: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut mismatched_trusted_cosigners: std::collections::BTreeSet<Vec<u8>> =
            std::collections::BTreeSet::new();
        let mut min_ts = u64::MAX;

        for line in sig_block_trimmed.split('\n') {
            let Some(rest) = line.strip_prefix("— ") else {
                return Err("MALFORMED_SIGNED_NOTE_SIGNATURE_PREFIX".into());
            };
            let Some((signer_name, b64_blob)) = rest.split_once(' ') else {
                return Err("MALFORMED_SIGNED_NOTE_SIGNATURE_COLUMNS".into());
            };
            if signer_name.is_empty() || b64_blob.is_empty() || b64_blob.contains(' ') {
                return Err("SIGNED_NOTE_EXTRA_SIGNATURE_COLUMNS_FORBIDDEN".into());
            }
            let raw = BASE64_STD
                .decode(b64_blob)
                .map_err(|_| "INVALID_SIGNED_NOTE_SIGNATURE_BASE64".to_string())?;
            if raw.len() <= 12 {
                return Err("TRUNCATED_SIGNED_NOTE_COSIGNATURE_BLOB".into());
            }
            let key_id: [u8; 4] = raw[0..4].try_into().unwrap();
            let Some(dotted) = signer_name.strip_prefix(super::MTC_PEN_ORIGIN_PREFIX) else {
                continue;
            };
            let Ok(cosigner_id) = TrustAnchorId::from_dotted_ascii(dotted) else {
                continue;
            };
            let cid_bytes = cosigner_id.as_bytes().to_vec();
            if !seen_signer_key_ids.insert((cid_bytes.clone(), key_id)) {
                return Err("DUPLICATE_COSIGNER_KEY_ID_LINE_IN_SIGNED_NOTE".into());
            }
            let Some(prepared) = ctx.prepared_cosigner(&cid_bytes) else {
                continue;
            };
            let trusted = &prepared.key;
            if signer_name != prepared.name || key_id != prepared.kid {
                // Could be a rotated key line for the same cosigner; track mismatch and continue.
                mismatched_trusted_cosigners.insert(cid_bytes);
                continue;
            }
            let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
            if ts == 0 {
                return Err("CHECKPOINT_COSIGNATURE_TIMESTAMP_MUST_BE_NONZERO".into());
            }
            let sig_bytes = &raw[12..];
            let target = CosignedSubtree {
                cosigner_id: trusted.cosigner_id.clone(),
                timestamp: ts,
                log_id: expected_log_id.clone(),
                start: 0,
                end: tree_size,
                subtree_hash: root_hash,
            };
            if prepared.verify(&target, &expected_origin, sig_bytes) {
                min_ts = min_ts.min(ts);
                verified_cosigner_ids.insert(cid_bytes);
                if trusted.is_ca_cosigner {
                    ca_ok = true;
                } else {
                    mirror_orgs.insert(trusted.operator_org_id.trim().to_ascii_lowercase());
                }
            }
        }

        let ca_satisfied = !ctx.policy.require_ca_cosigner || ca_ok;
        if !ca_satisfied || mirror_orgs.len() < ctx.policy.min_independent_mirror_orgs {
            if mismatched_trusted_cosigners
                .iter()
                .any(|cid| !verified_cosigner_ids.contains(cid))
            {
                return Err("SIGNED_NOTE_KEY_ID_MISMATCH".into());
            }
            return Err(format!(
                "CHECKPOINT_QUORUM_INSUFFICIENT: ca_ok={ca_ok}, verified_mirror_orgs={}/{}",
                mirror_orgs.len(),
                ctx.policy.min_independent_mirror_orgs
            ));
        }
        Ok((
            tree_size,
            root_hash,
            if min_ts == u64::MAX { 0 } else { min_ts },
        ))
    }

    /// Selects the covering subtree & cosignatures for an entry `index` in `[prev_tree_size, tree_size)`.
    pub fn covering_for_index(
        &self,
        index: u64,
    ) -> Option<(AlignedSubtreeDigest, &[MtcCosignature])> {
        if index >= self.left_covering.start && index < self.left_covering.end {
            Some((self.left_covering, &self.left_subtree_signatures))
        } else if index >= self.right_covering.start && index < self.right_covering.end {
            Some((self.right_covering, &self.right_subtree_signatures))
        } else {
            None
        }
    }
}

/// Single Landmark entry in an issuance log's append-only Landmark sequence (`draft-09` §6.4.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLandmarkRecord {
    #[cbor(key = 1)]
    pub landmark_number: u64,
    #[cbor(key = 2)]
    pub tree_size: u64,
    #[cbor(key = 3)]
    pub expiry_unix: u64,
    #[cbor(key = 4)]
    pub left_subtree: AlignedSubtreeDigest,
    #[cbor(key = 5)]
    pub right_subtree: AlignedSubtreeDigest,
}

impl MtcLandmarkRecord {
    /// Landmark zero (`L = 0, tree_size = 0, expiry = 0, subtrees = [0, 0), [0, 0)`; `draft-09` §6.4.1).
    pub fn landmark_zero() -> Self {
        let empty = AlignedSubtreeDigest {
            start: 0,
            end: 0,
            subtree_hash: ByteArray::new(EMPTY_TREE_SHA256),
        };
        Self {
            landmark_number: 0,
            tree_size: 0,
            expiry_unix: 0,
            left_subtree: empty,
            right_subtree: empty,
        }
    }

    #[inline]
    pub const fn is_active(&self, now_unix: u64) -> bool {
        self.landmark_number > 0 && self.expiry_unix > now_unix
    }
}

/// Append-only Landmark sequence & `c2sp.org/mtc-tlog` `landmarks` publisher (`draft-09` §6.4.1–§6.4.4).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLandmarkBundle {
    #[cbor(key = 1)]
    pub log_number: u16,
    /// Consecutively numbered landmarks starting at `records[0] == Landmark 0`.
    #[cbor(key = 2)]
    pub records: Vec<MtcLandmarkRecord>,
}

impl MtcLandmarkBundle {
    pub fn new(log_number: u16) -> Self {
        Self {
            log_number,
            records: vec![MtcLandmarkRecord::landmark_zero()],
        }
    }

    #[inline]
    pub fn latest_landmark_number(&self) -> u64 {
        (self.records.len().saturating_sub(1)) as u64
    }

    #[inline]
    pub fn latest_tree_size(&self) -> u64 {
        self.records.last().map_or(0, |r| r.tree_size)
    }

    /// Exports all active landmark subtrees (`expiry_unix > now_unix`) for relying-party verification.
    pub fn active_trusted_subtrees(&self, now_unix: u64) -> Vec<TrustedLandmarkSubtree> {
        let mut out = Vec::new();
        let first = self.records.partition_point(|r| r.expiry_unix <= now_unix);
        for rec in &self.records[first..] {
            if !rec.is_active(now_unix) {
                continue;
            }
            for sub in [rec.left_subtree, rec.right_subtree] {
                if sub.start < sub.end {
                    out.push(TrustedLandmarkSubtree {
                        log_number: self.log_number,
                        landmark_number: rec.landmark_number,
                        start: sub.start,
                        end: sub.end,
                        subtree_hash: *sub.subtree_hash,
                        expiry_unix: rec.expiry_unix,
                    });
                }
            }
        }
        out
    }

    /// Selects the lowest-numbered Landmark `L` with `L.tree_size > index` and returns
    /// `(landmark_number, covering_subtree)` per `draft-09` §6.4.4.
    pub fn select_landmark_subtree_for_index(
        &self,
        index: u64,
    ) -> Option<(u64, AlignedSubtreeDigest)> {
        let pos = self.records.partition_point(|r| r.tree_size <= index);
        let rec = self.records.get(pos)?;
        [rec.left_subtree, rec.right_subtree]
            .into_iter()
            .find(|s| (s.start..s.end).contains(&index))
            .map(|s| (rec.landmark_number, s))
    }

    /// Formats the `c2sp.org/mtc-tlog` `landmarks` document.
    pub fn encode_c2sp_landmarks_text(&self, now_unix: u64) -> String {
        let latest = self.latest_landmark_number();
        let mut out = format!("{latest}\n");
        for rec in self.records.iter().rev() {
            out.push_str(&format!("{} {}\n", rec.tree_size, rec.expiry_unix));
            if !rec.is_active(now_unix) {
                break;
            }
        }
        out
    }

    /// Strictly parses and validates a `c2sp.org/mtc-tlog` `landmarks` text document at `now_unix` (`M15`).
    pub fn decode_c2sp_landmarks_text(
        text: &str,
        now_unix: u64,
    ) -> Result<Vec<(u64, u64, u64)>, String> {
        if text.is_empty() || !text.ends_with('\n') || text.contains('\r') {
            return Err("INVALID_C2SP_LANDMARKS_NEWLINE_FORMAT".into());
        }
        let parse_strict_u64 = |s: &str, err_tag: &'static str| -> Result<u64, String> {
            if s.is_empty()
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err(err_tag.into());
            }
            s.parse::<u64>().map_err(|_| err_tag.to_string())
        };
        let body = &text[..text.len() - 1];
        let mut lines = body.split('\n');
        let first = lines.next().ok_or("EMPTY_C2SP_LANDMARKS_DOC")?;
        let latest = parse_strict_u64(first, "INVALID_LATEST_LANDMARK_HEADER")?;
        if latest > MTC_MAX_TREE_SIZE {
            return Err("LANDMARK_NUMBER_EXCEEDS_UINT48_BOUND".into());
        }
        let mut out = Vec::new();
        let mut prev_size: Option<u64> = None;
        let mut prev_exp: Option<u64> = None;
        let mut saw_expired = false;

        for (i, line) in lines.enumerate() {
            if line.is_empty() {
                return Err("EMPTY_LINE_FORBIDDEN_IN_C2SP_LANDMARKS".into());
            }
            let lm_no = latest
                .checked_sub(i as u64)
                .ok_or("C2SP_LANDMARKS_COUNT_EXCEEDS_LATEST_NUMBER")?;
            let (sz_s, exp_s) = line
                .split_once(' ')
                .ok_or("MALFORMED_C2SP_LANDMARK_ENTRY_LINE")?;
            if exp_s.contains(' ') {
                return Err("EXTRA_COLUMNS_IN_C2SP_LANDMARK_LINE".into());
            }
            let sz = parse_strict_u64(sz_s, "INVALID_LANDMARK_TREE_SIZE")?;
            if sz > MTC_MAX_TREE_SIZE {
                return Err("LANDMARK_TREE_SIZE_EXCEEDS_UINT48_CAPACITY".into());
            }
            let exp = parse_strict_u64(exp_s, "INVALID_LANDMARK_EXPIRY")?;
            if lm_no == 0 && (sz != 0 || exp != 0) {
                return Err("LANDMARK_ZERO_MUST_BE_0_0".into());
            }
            if lm_no > 0 && sz == 0 {
                return Err("POSITIVE_LANDMARK_MUST_HAVE_NONZERO_TREE_SIZE".into());
            }
            if let (Some(ps), Some(pe)) = (prev_size, prev_exp) {
                if sz >= ps || exp > pe {
                    return Err("C2SP_LANDMARKS_NOT_MONOTONICALLY_DECREASING".into());
                }
            }
            if lm_no == 0 || exp <= now_unix {
                saw_expired = true;
            }
            prev_size = Some(sz);
            prev_exp = Some(exp);
            out.push((lm_no, sz, exp));
        }
        if out.is_empty() || !saw_expired {
            return Err("C2SP_LANDMARKS_MISSING_EXPIRED_ANCHOR_ENTRY".into());
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, Cbor)]
struct PersistedGenerationMeta {
    #[cbor(key = 1)]
    ca_id: TrustAnchorId,
    #[cbor(key = 2)]
    track: MtcCaTrack,
    #[cbor(key = 3)]
    log_number: u16,
    #[cbor(key = 4)]
    tree_size: u64,
    #[cbor(key = 5)]
    max_not_after_unix: u64,
    #[cbor(key = 6)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 7)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 8)]
    frontier_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 9)]
    tail_hash_tiles: Vec<Vec<ByteArray<32>>>,
    #[cbor(key = 10)]
    tail_entries: Vec<ByteBuf>,
    #[cbor(key = 11)]
    #[serde(default)]
    recent_checkpoints: Vec<MtcCheckpoint>,
}

/// Bounded ring-buffer cap on recent published checkpoints retained per log generation (`M10`).
pub const MTC_RECENT_CHECKPOINTS_CAP: usize = 64;

/// `O(Δ)` undo token for reverting a single-log append batch without re-reading `0..target_size`
/// (`R2-MT-01`, `M07`).
#[derive(Clone, Debug)]
pub struct MtcSingleLogUndo {
    pub log_number: u16,
    prev_frontier: MtcSingleLogFrontier,
    prev_tail_hash_tiles: [Vec<[u8; 32]>; 7],
    prev_tail_entries: Vec<Arc<[u8]>>,
    prev_mem_hash_lens: [usize; 7],
    prev_mem_entry_len: usize,
    prev_max_not_after_unix: u64,
    prev_wal_len: Option<u64>,
}

/// `O(Δ)` undo token for reverting a dual-track atomic append across Track A and Track B (`R2-MT-01`).
#[derive(Clone, Debug, Default)]
pub struct MtcDualTrackUndo {
    pub track_a: Option<MtcSingleLogUndo>,
    pub track_b: Option<MtcSingleLogUndo>,
}

#[derive(Clone, Debug, Cbor)]
struct WalAppendFrame {
    #[cbor(key = 1)]
    start_index: u64,
    #[cbor(key = 2)]
    batch_max_na: u64,
    #[cbor(key = 3)]
    entries: Vec<ByteBuf>,
}

#[derive(Debug, Default)]
struct BoundedTileLruCache {
    hash_order: VecDeque<(u8, u64)>,
    hash_map: BTreeMap<(u8, u64), Arc<[[u8; 32]; MTC_TILE_WIDTH]>>,
    http: BTreeMap<String, Arc<[u8]>>,
    http_order: VecDeque<String>,
    http_bytes: usize,
    entry_order: VecDeque<u64>,
    entry_map: BTreeMap<u64, Arc<Vec<u8>>>,
}

/// Bounded immutable wire bodies. Do not hold the mutex during disk I/O.
fn tile_body(
    cache: &Mutex<BoundedTileLruCache>,
    path: &str,
    sealed: bool,
    load: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Arc<[u8]>, String> {
    if !sealed {
        return load().map(Into::into);
    }
    if let Some(hit) = cache.lock().unwrap().http.get(path).cloned() {
        return Ok(hit);
    }
    let bytes: Arc<[u8]> = load()?.into();
    const LIMIT: usize = 8 * 1024 * 1024;
    if bytes.len() <= LIMIT {
        let mut c = cache.lock().unwrap();
        if !c.http.contains_key(path) {
            while c.http_bytes + bytes.len() > LIMIT || c.http.len() >= 1024 {
                let key = c.http_order.pop_front().unwrap();
                c.http_bytes -= c.http.remove(&key).unwrap().len();
            }
            c.http_order.push_back(path.to_owned());
            c.http_bytes += bytes.len();
            c.http.insert(path.to_owned(), bytes.clone());
        }
    }
    Ok(bytes)
}

impl BoundedTileLruCache {
    fn get_hash_tile(&mut self, lvl: u8, idx: u64) -> Option<Arc<[[u8; 32]; MTC_TILE_WIDTH]>> {
        let tile = self.hash_map.get(&(lvl, idx)).cloned()?;
        if let Some(pos) = self.hash_order.iter().position(|&k| k == (lvl, idx)) {
            self.hash_order.remove(pos);
        }
        self.hash_order.push_back((lvl, idx));
        Some(tile)
    }

    fn insert_hash_tile(&mut self, lvl: u8, idx: u64, tile: Arc<[[u8; 32]; MTC_TILE_WIDTH]>) {
        if self.hash_map.contains_key(&(lvl, idx)) {
            if let Some(pos) = self.hash_order.iter().position(|&k| k == (lvl, idx)) {
                self.hash_order.remove(pos);
            }
        } else if self.hash_map.len() >= MAX_LRU_HASH_TILES {
            if let Some(evict) = self.hash_order.pop_front() {
                self.hash_map.remove(&evict);
            }
        }
        self.hash_map.insert((lvl, idx), tile);
        self.hash_order.push_back((lvl, idx));
    }

    fn get_entry_tile(&mut self, idx: u64) -> Option<Arc<Vec<u8>>> {
        let bundle = self.entry_map.get(&idx).cloned()?;
        if let Some(pos) = self.entry_order.iter().position(|&k| k == idx) {
            self.entry_order.remove(pos);
        }
        self.entry_order.push_back(idx);
        Some(bundle)
    }

    fn insert_entry_tile(&mut self, idx: u64, bundle: Arc<Vec<u8>>) {
        if self.entry_map.contains_key(&idx) {
            if let Some(pos) = self.entry_order.iter().position(|&k| k == idx) {
                self.entry_order.remove(pos);
            }
        } else if self.entry_map.len() >= MAX_LRU_ENTRY_TILES {
            if let Some(evict) = self.entry_order.pop_front() {
                self.entry_map.remove(&evict);
            }
        }
        self.entry_map.insert(idx, bundle);
        self.entry_order.push_back(idx);
    }

    fn evict_hash_tile(&mut self, lvl: u8, idx: u64) {
        if self.hash_map.remove(&(lvl, idx)).is_some() {
            if let Some(pos) = self.hash_order.iter().position(|&k| k == (lvl, idx)) {
                self.hash_order.remove(pos);
            }
        }
    }

    fn evict_entry_tile(&mut self, idx: u64) {
        if self.entry_map.remove(&idx).is_some() {
            if let Some(pos) = self.entry_order.iter().position(|&k| k == idx) {
                self.entry_order.remove(pos);
            }
        }
    }
}

#[derive(Debug)]
struct RenderedLandmarks {
    count: usize,
    expired: usize,
    body: Arc<[u8]>,
}

type SharedHashTiles = Arc<Vec<Arc<[[u8; 32]; MTC_TILE_WIDTH]>>>;

/// One append-only height-8 tiled issuance log generation `(track, log_number)` (`MT-03`, `MT-04`).
#[derive(Clone, Debug)]
pub struct MtcTiledIssuanceLog {
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub log_number: u16,
    frontier: MtcSingleLogFrontier,
    /// Unsealed tail hashes per tile level `L = 0..=6` (`< 256` hashes per level).
    tail_hash_tiles: [Vec<[u8; 32]>; 7],
    /// Unsealed tail entry wires (`< 256` entries).
    tail_entries: Vec<Arc<[u8]>>,
    /// Sealed tile lists are shared until a seal or rollback changes that level.
    mem_hash_tiles: [SharedHashTiles; 7],
    /// In-memory-only sealed 256-entry bundles (`Arc`-shared; empty in disk mode).
    mem_entry_tiles: Arc<Vec<Arc<Vec<u8>>>>,
    /// Bounded `~2 MiB` LRU cache for disk-backed immutable tiles (`MT-03`).
    disk_cache: Arc<Mutex<BoundedTileLruCache>>,
    /// Counter of disk `fsync` calls performed by this log handle (`MT-04` observability).
    fsync_ops: Arc<AtomicU64>,
    pub max_not_after_unix: u64,
    pub latest_checkpoint: Option<MtcCheckpoint>,
    checkpoint_bodies: [std::sync::OnceLock<Arc<[u8]>>; 2],
    landmarks_body: Arc<Mutex<Option<RenderedLandmarks>>>,
    append_file: Arc<Mutex<Option<fs::File>>>,
    /// Bounded history of recent published checkpoints (up to [`MTC_RECENT_CHECKPOINTS_CAP`]) so
    /// already-settled orders can recover covering subtrees even after later checkpoints advance (`M10`).
    pub recent_checkpoints: Vec<Arc<MtcCheckpoint>>,
    pub landmarks: Arc<MtcLandmarkBundle>,
    log_dir: Option<PathBuf>,
    /// When `true`, retains ONLY the `1.5 KiB` binary-carry `frontier` and `max_not_after_unix`
    /// (zero tile/entry buffers, zero disk I/O) — used by `qtn-validator`'s canonical chain so
    /// `QtnStorageEngine` is the single disk-backed tile owner (`R2-MT-02`).
    frontier_only: bool,
}

type PreparedAppendBatch = (u64, Vec<Vec<u8>>, Vec<[u8; 32]>, u64, Vec<u64>);

impl MtcTiledIssuanceLog {
    pub fn new(
        ca_id: TrustAnchorId,
        track: MtcCaTrack,
        log_number: u16,
        log_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if log_number == 0 {
            return Err("MTC_LOG_NUMBER_ZERO_FORBIDDEN".into());
        }
        if let Some(ref dir) = log_dir {
            fs::create_dir_all(dir).map_err(|e| format!("CREATE_LOG_DIR_FAILED: {e}"))?;
        }
        let out = Self {
            ca_id,
            track,
            log_number,
            frontier: MtcSingleLogFrontier::new(log_number),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tail_entries: Vec::new(),
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: 0,
            latest_checkpoint: None,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            recent_checkpoints: Vec::new(),
            landmarks: Arc::new(MtcLandmarkBundle::new(log_number)),
            log_dir,
            frontier_only: false,
        };
        if out.log_dir.is_some() {
            out.persist_checkpoint_and_compact_wal(0, false)?;
        }
        Ok(out)
    }

    /// Number of disk `fsync` calls executed on this log instance (`MT-04`).
    #[inline]
    pub fn fsync_count(&self) -> u64 {
        self.fsync_ops.load(AtomicOrdering::Relaxed)
    }

    /// Number of entry wires permanently resident outside the bounded LRU cache (`< 256` in disk mode; `MT-03`).
    #[inline]
    pub fn uncached_resident_entry_count(&self) -> usize {
        self.mem_entry_tiles.len() * MTC_TILE_WIDTH + self.tail_entries.len()
    }

    #[inline]
    pub fn is_frontier_only(&self) -> bool {
        self.frontier_only
    }

    /// Creates a lightweight `O(1)` (`~1.5 KiB`) frontier-only view of this log (`R2-MT-02`).
    pub fn to_frontier_only_clone(&self) -> Self {
        Self {
            ca_id: self.ca_id.clone(),
            track: self.track,
            log_number: self.log_number,
            frontier: self.frontier,
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tail_entries: Vec::new(),
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: self.max_not_after_unix,
            latest_checkpoint: None,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            recent_checkpoints: Vec::new(),
            landmarks: Arc::new(MtcLandmarkBundle::new(self.log_number)),
            log_dir: None,
            frontier_only: true,
        }
    }

    /// Recovers an existing `MtcTiledIssuanceLog` generation from its on-disk `C2SP tlog-tiles` directory
    /// in **`O(log N + Δ_wal)`** (`MT-03`).
    pub fn open_from_dir(log_dir: PathBuf) -> Result<Self, String> {
        Self::open_from_dir_internal(log_dir, None)
    }

    /// Recovers and cross-verifies an on-disk generation against caller-pinned `(ca_id, track, log_number)` (`S04`).
    pub fn open_from_dir_verified(
        log_dir: PathBuf,
        expected_ca_id: &TrustAnchorId,
        expected_track: MtcCaTrack,
        expected_log_number: u16,
    ) -> Result<Self, String> {
        Self::open_from_dir_internal(
            log_dir,
            Some((expected_ca_id, expected_track, expected_log_number)),
        )
    }

    fn open_from_dir_internal(
        log_dir: PathBuf,
        expected: Option<(&TrustAnchorId, MtcCaTrack, u16)>,
    ) -> Result<Self, String> {
        let meta_bytes = fs::read(log_dir.join("meta.cbor"))
            .map_err(|e| format!("READ_LOG_META_FAILED: {e}"))?;
        let meta: PersistedGenerationMeta = cbor2::from_slice(&meta_bytes)
            .map_err(|e| format!("DECODE_LOG_META_FAILED: {e}"))?;
        if !meta.track.allows_log_number(meta.log_number) {
            return Err("DISK_LOG_META_TRACK_LOG_NUMBER_MISMATCH".into());
        }
        if let Some((exp_ca, exp_track, exp_no)) = expected {
            if &meta.ca_id != exp_ca || meta.track != exp_track || meta.log_number != exp_no {
                return Err("DISK_LOG_META_IDENTITY_MISMATCH".into());
            }
        }
        if meta.tree_size > MTC_MAX_TREE_SIZE {
            return Err("DISK_LOG_META_TREE_SIZE_EXCEEDS_UINT48".into());
        }
        if meta.frontier_peaks.len() != 48 || meta.tail_hash_tiles.len() != 7 {
            return Err("DISK_LOG_META_MALFORMED_FRONTIER_OR_TAILS".into());
        }
        let mut peaks = [ByteArray::new([0u8; 32]); 48];
        for (i, p) in meta.frontier_peaks.into_iter().enumerate() {
            peaks[i] = p;
        }
        let mut tail_hash_tiles: [Vec<[u8; 32]>; 7] = core::array::from_fn(|_| Vec::new());
        for (lvl, raw_lvl) in meta.tail_hash_tiles.into_iter().enumerate() {
            let expected_rem = ((meta.tree_size >> (lvl * MTC_TILE_HEIGHT)) % (MTC_TILE_WIDTH as u64)) as usize;
            if raw_lvl.len() != expected_rem {
                return Err("DISK_LOG_META_TAIL_HASH_LEN_MISMATCH".into());
            }
            tail_hash_tiles[lvl] = raw_lvl.into_iter().map(|b| *b).collect();
        }
        let expected_entry_rem = (meta.tree_size % (MTC_TILE_WIDTH as u64)) as usize;
        if meta.tail_entries.len() != expected_entry_rem {
            return Err("DISK_LOG_META_TAIL_ENTRY_LEN_MISMATCH".into());
        }
        let mut tail_entries = Vec::with_capacity(expected_entry_rem);
        for raw_e in meta.tail_entries {
            let v = raw_e.into_vec();
            let entry = MtcLogEntry::decode(&v)?;
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                if tbs.issuer_ca_id()? != meta.ca_id {
                    return Err("DISK_LOG_ENTRY_ISSUER_MISMATCH".into());
                }
            }
            tail_entries.push(v.into());
        }

        let mut out = Self {
            ca_id: meta.ca_id,
            track: meta.track,
            log_number: meta.log_number,
            frontier: MtcSingleLogFrontier {
                log_number: meta.log_number,
                tree_size: meta.tree_size,
                peaks,
            },
            tail_hash_tiles,
            tail_entries,
            mem_hash_tiles: Default::default(),
            mem_entry_tiles: Default::default(),
            disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
            fsync_ops: Arc::new(AtomicU64::new(0)),
            max_not_after_unix: meta.max_not_after_unix,
            latest_checkpoint: meta.latest_checkpoint,
            checkpoint_bodies: Default::default(),
            landmarks_body: Default::default(),
            append_file: Default::default(),
            recent_checkpoints: meta.recent_checkpoints.into_iter().map(Arc::new).collect(),
            landmarks: Arc::new(meta.landmarks),
            log_dir: Some(log_dir.clone()),
            frontier_only: false,
        };

        // Replay any uncompacted group-commit frames from `append.wal`, truncating and syncing
        // any torn trailing bytes before accepting subsequent appends (`M06`):
        let wal_path = log_dir.join("append.wal");
        if wal_path.exists() {
            use std::io::Read;
            let file =
                fs::File::open(&wal_path).map_err(|e| format!("READ_APPEND_WAL_FAILED: {e}"))?;
            let len = file.metadata().map_err(|e| e.to_string())?.len();
            let mut reader = std::io::BufReader::new(file);
            let mut valid_pos = 0u64;
            let mut frame = Vec::new();
            while len - valid_pos >= 40 {
                frame.resize(40, 0);
                reader.read_exact(&mut frame).map_err(|e| e.to_string())?;
                let size = u32::from_be_bytes(frame[4..8].try_into().unwrap()) as usize;
                if frame[..4] != WAL_FRAME_MAGIC {
                    return Err("CORRUPT_MTC_APPEND_WAL_MAGIC".into());
                }
                if size as u64 > len - valid_pos - 40 {
                    break;
                }
                frame.resize(40 + size, 0);
                reader
                    .read_exact(&mut frame[40..])
                    .map_err(|e| e.to_string())?;
                valid_pos += out.replay_wal_bytes(&frame)? as u64;
            }
            if valid_pos < len {
                let f = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_OPEN_FAILED: {e}"))?;
                f.set_len(valid_pos)
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_LEN_FAILED: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("TRUNCATE_TORN_MTC_WAL_SYNC_FAILED: {e}"))?;
                out.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
            }
        }

        // Cross-check frontier peaks against persisted sealed hash tiles in `O(log N)`:
        let n = out.tree_size();
        if n > 0 {
            let tile_root = out.subtree_hash(0, n)?;
            if !ct_eq_bytes(&tile_root, &out.root_hash()) {
                return Err("DISK_LOG_FRONTIER_TILE_ROOT_MISMATCH".into());
            }
        }
        out.validate_landmarks_and_checkpoint_integrity()?;
        Ok(out)
    }

    fn replay_wal_bytes(&mut self, raw: &[u8]) -> Result<usize, String> {
        let mut pos = 0usize;
        while pos < raw.len() {
            if pos + 40 > raw.len() {
                // Torn trailing header from abrupt power loss before `fsync`: stop cleanly at last durable frame.
                break;
            }
            if raw[pos..pos + 4] != WAL_FRAME_MAGIC {
                return Err("CORRUPT_MTC_APPEND_WAL_MAGIC".into());
            }
            let frame_len =
                u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let expected_digest = &raw[pos + 8..pos + 40];
            if pos + 40 + frame_len > raw.len() {
                // Torn trailing payload before `fsync`: ignore uncommitted tail.
                break;
            }
            let payload = &raw[pos + 40..pos + 40 + frame_len];
            let actual_digest: [u8; 32] = Sha256::digest(payload).into();
            if !ct_eq_bytes(&actual_digest, expected_digest) {
                return Err("CORRUPT_MTC_APPEND_WAL_CHECKSUM".into());
            }
            pos += 40 + frame_len;

            let frame: WalAppendFrame = cbor2::from_slice(payload)
                .map_err(|e| format!("DECODE_MTC_APPEND_WAL_FRAME: {e}"))?;
            if frame.start_index < self.tree_size() {
                continue;
            }
            if frame.start_index != self.tree_size() {
                return Err("MTC_APPEND_WAL_GAP_DETECTED".into());
            }
            let mut wires = Vec::with_capacity(frame.entries.len());
            let mut leaves = Vec::with_capacity(frame.entries.len());
            let mut batch_max_na = self.max_not_after_unix.max(frame.batch_max_na);
            for b in frame.entries {
                let v = b.into_vec();
                let entry = MtcLogEntry::decode(&v)?;
                if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                    if tbs.issuer_ca_id()? != self.ca_id {
                        return Err("WAL_LOG_ENTRY_ISSUER_MISMATCH".into());
                    }
                    let (_, na) = tbs.validity_unix()?;
                    batch_max_na = batch_max_na.max(na);
                }
                leaves.push(mtc_leaf_hash(&v));
                wires.push(v);
            }
            let _ = self.ingest_validated_batch_in_memory(&wires, &leaves, batch_max_na, true)?;
        }
        Ok(pos)
    }

    /// Validates that persisted `landmarks` and `latest_checkpoint` match this log's Merkle tiles (`M05`, `S04`).
    pub fn validate_landmarks_and_checkpoint_integrity(&self) -> Result<(), String> {
        let cur_n = self.tree_size();
        if self.landmarks.log_number != self.log_number || self.landmarks.records.is_empty() {
            return Err("CORRUPT_LANDMARK_BUNDLE_HEADER".into());
        }
        if self.landmarks.records[0] != MtcLandmarkRecord::landmark_zero() {
            return Err("CORRUPT_LANDMARK_ZERO_ANCHOR".into());
        }
        for (idx, rec) in self.landmarks.records.iter().enumerate().skip(1) {
            let prev = &self.landmarks.records[idx - 1];
            if rec.landmark_number != idx as u64
                || rec.tree_size <= prev.tree_size
                || rec.tree_size > cur_n
                || rec.expiry_unix < prev.expiry_unix
            {
                return Err("CORRUPT_LANDMARK_SEQUENCE_MONOTONICITY".into());
            }
            for sub in [rec.left_subtree, rec.right_subtree] {
                if sub.start < sub.end {
                    let expected = self.subtree_hash(sub.start, sub.end)?;
                    if !ct_eq_bytes(&expected, &*sub.subtree_hash) {
                        return Err("CORRUPT_LANDMARK_SUBTREE_HASH_MISMATCH".into());
                    }
                } else if sub.start != sub.end || *sub.subtree_hash != EMPTY_TREE_SHA256 {
                    return Err("CORRUPT_EMPTY_LANDMARK_SUBTREE".into());
                }
            }
        }
        if let Some(ref cp) = self.latest_checkpoint {
            if cp.ca_id != self.ca_id || cp.log_number != self.log_number || cp.tree_size > cur_n {
                return Err("CORRUPT_CHECKPOINT_METADATA_BOUNDS".into());
            }
            let expected_root = if cp.tree_size == cur_n {
                self.root_hash()
            } else {
                self.subtree_hash_internal(0, cp.tree_size)?
            };
            if !ct_eq_bytes(&*cp.root_hash, &expected_root) {
                return Err("CORRUPT_CHECKPOINT_ROOT_HASH_MISMATCH".into());
            }
            cp.validate_covering_ranges()?;
            for sub in [cp.left_covering, cp.right_covering] {
                if sub.start < sub.end {
                    let expected = self.subtree_hash(sub.start, sub.end)?;
                    if !ct_eq_bytes(&expected, &*sub.subtree_hash) {
                        return Err("CORRUPT_CHECKPOINT_COVERING_SUBTREE_MISMATCH".into());
                    }
                } else if *sub.subtree_hash != EMPTY_TREE_SHA256 {
                    return Err("CORRUPT_EMPTY_CHECKPOINT_COVERING_SUBTREE".into());
                }
            }
        }
        Ok(())
    }

    #[inline]
    pub fn tree_size(&self) -> u64 {
        self.frontier.tree_size
    }

    /// Exports the compact `O(1)` `Copy` binary-carry RFC 9162 peak frontier of this log (`48 * 32 B`).
    #[inline]
    pub fn frontier(&self) -> MtcSingleLogFrontier {
        self.frontier
    }

    /// Truncates an in-memory or disk-backed log back to `target_size` leaves and restores exact
    /// `max_not_after_unix` / `latest_checkpoint` metadata (`S03`, `MT-02`).
    pub fn truncate_to_size(&mut self, target_size: u64) -> Result<(), String> {
        let cur = self.tree_size();
        if target_size > cur {
            return Err(format!(
                "MTC_TRUNCATE_OUT_OF_RANGE: target {target_size} > current {cur}"
            ));
        }
        if target_size == cur {
            return Ok(());
        }
        if self.landmarks.latest_tree_size() > target_size {
            return Err("MTC_TRUNCATE_PAST_PUBLISHED_LANDMARK_FORBIDDEN".into());
        }
        // Rebuild one tile at a time before touching the live log or files.
        let mut rebuilt = Self::new(self.ca_id.clone(), self.track, self.log_number, None)?;
        rebuilt.log_dir = self.log_dir.clone();
        for idx in 0..target_size.div_ceil(MTC_TILE_WIDTH as u64) {
            let n = (target_size - idx * MTC_TILE_WIDTH as u64).min(MTC_TILE_WIDTH as u64) as usize;
            let raw = self.read_entry_bundle(idx, (n < MTC_TILE_WIDTH).then_some(n as u16))?;
            let mut wires = Vec::with_capacity(n);
            decode_entry_bundle_unchecked(&raw, n, &mut wires)?;
            let mut leaves = Vec::with_capacity(n);
            let mut max_na = 0;
            for wire in &wires {
                if let MtcLogEntryPayload::TbsCertEntry(tbs) = MtcLogEntry::decode(wire)?.payload {
                    max_na = max_na.max(tbs.validity_unix()?.1);
                }
                leaves.push(mtc_leaf_hash(wire));
            }
            rebuilt.ingest_validated_batch_in_memory(&wires, &leaves, max_na, false)?;
        }
        if let Some(ref dir) = self.log_dir {
            let old_entry_bundles = cur / (MTC_TILE_WIDTH as u64);
            let new_entry_bundles = target_size / (MTC_TILE_WIDTH as u64);
            for b_idx in new_entry_bundles..old_entry_bundles {
                let _ = fs::remove_file(dir.join(format_c2sp_entry_bundle_path(b_idx, None)));
            }
            for lvl in 0..7u8 {
                let shift = ((lvl as usize) + 1) * MTC_TILE_HEIGHT;
                let old_tiles = if shift < 64 { cur >> shift } else { 0 };
                let new_tiles = if shift < 64 { target_size >> shift } else { 0 };
                for t_idx in new_tiles..old_tiles {
                    let _ = fs::remove_file(dir.join(format_c2sp_hash_tile_path(lvl, t_idx, None)));
                }
            }
            *self.disk_cache.lock().unwrap() = BoundedTileLruCache::default();
        }
        self.disk_cache = Default::default();
        self.frontier = rebuilt.frontier;
        self.tail_entries = rebuilt.tail_entries;
        self.tail_hash_tiles = rebuilt.tail_hash_tiles;
        self.mem_hash_tiles = rebuilt.mem_hash_tiles;
        self.mem_entry_tiles = rebuilt.mem_entry_tiles;
        self.max_not_after_unix = rebuilt.max_not_after_unix;
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|cp| cp.tree_size > target_size)
        {
            self.latest_checkpoint = None;
            self.checkpoint_bodies = Default::default();
        }
        self.recent_checkpoints.retain(|cp| cp.tree_size <= target_size);
        if self.log_dir.is_some() {
            self.persist_checkpoint_and_compact_wal(0, false)?;
        }
        Ok(())
    }

    fn collect_all_entry_wires_up_to(&self, limit: u64) -> Result<Vec<Vec<u8>>, String> {
        let n = limit as usize;
        let full = n / MTC_TILE_WIDTH;
        let rem = n % MTC_TILE_WIDTH;
        let mut out = Vec::with_capacity(n);
        for b_idx in 0..full as u64 {
            let raw = self.read_entry_bundle(b_idx, None)?;
            decode_entry_bundle_unchecked(&raw, MTC_TILE_WIDTH, &mut out)?;
        }
        if rem > 0 {
            let raw = self.read_entry_bundle(full as u64, Some(rem as u16))?;
            decode_entry_bundle_unchecked(&raw, rem, &mut out)?;
        }
        Ok(out)
    }

    /// `O(1)` root hash evaluation from the incremental 48-peak binary-carry frontier.
    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.frontier.root_hash()
    }

    /// Pre-validates an append batch without mutating in-memory or on-disk log state (`S08`).
    pub fn validate_append_batch(&self, entries: &[MtcLogEntry]) -> Result<(), String> {
        let _ = self.prepare_append_batch(entries)?;
        Ok(())
    }

    fn prepare_append_batch(&self, entries: &[MtcLogEntry]) -> Result<PreparedAppendBatch, String> {
        let start_index = self.tree_size();
        if entries.is_empty() {
            return Ok((
                start_index,
                Vec::new(),
                Vec::new(),
                self.max_not_after_unix,
                Vec::new(),
            ));
        }
        let new_size = start_index
            .checked_add(entries.len() as u64)
            .ok_or("MTC_TREE_SIZE_U64_OVERFLOW")?;
        if new_size > MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        let mut batch_wires = Vec::with_capacity(entries.len());
        let mut batch_leaves = Vec::with_capacity(entries.len());
        let mut batch_max_na = self.max_not_after_unix;
        let mut serials = Vec::with_capacity(entries.len());
        let mut validated_issuer = None;
        for (off, entry) in entries.iter().enumerate() {
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                // Reuse the issuer check only for byte-identical DER in this batch.
                let issuer = tbs.issuer_tlv.as_slice();
                if validated_issuer != Some(issuer) {
                    if tbs.issuer_ca_id()? != self.ca_id {
                        return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
                    }
                    validated_issuer = Some(issuer);
                }
                batch_max_na = batch_max_na.max(tbs.validate_and_get_expiry(self.track)?);
            }
            let wire = entry.encode()?;
            batch_leaves.push(mtc_leaf_hash(&wire));
            batch_wires.push(wire);
            serials.push(encode_mtc_serial(
                self.log_number,
                start_index + (off as u64),
            )?);
        }
        Ok((
            start_index,
            batch_wires,
            batch_leaves,
            batch_max_na,
            serials,
        ))
    }

    #[allow(clippy::type_complexity)]
    fn ingest_validated_batch_in_memory(
        &mut self,
        batch_wires: &[Vec<u8>],
        batch_leaves: &[[u8; 32]],
        batch_max_na: u64,
        ensure_sealed_on_disk: bool,
    ) -> Result<
        (
            Vec<(u8, u64, Arc<[[u8; 32]; MTC_TILE_WIDTH]>)>,
            Vec<(u64, Arc<Vec<u8>>)>,
        ),
        String,
    > {
        if self.frontier_only {
            for leaf in batch_leaves {
                self.frontier.append_leaf_hash(*leaf)?;
            }
            self.max_not_after_unix = self.max_not_after_unix.max(batch_max_na);
            return Ok((Vec::new(), Vec::new()));
        }
        let is_disk = self.log_dir.is_some();
        let mut newly_sealed_hashes = Vec::new();
        let mut newly_sealed_entries = Vec::new();

        for (wire, &leaf_h) in batch_wires.iter().zip(batch_leaves.iter()) {
            let prev_size = self.frontier.tree_size;
            let _ = self.frontier.append_leaf_hash(leaf_h)?;

            self.tail_entries.push(Arc::from(wire.as_slice()));
            if self.tail_entries.len() == MTC_TILE_WIDTH {
                let b_idx = prev_size / (MTC_TILE_WIDTH as u64);
                let encoded = Arc::new(encode_entry_bundle_slice(&self.tail_entries));
                self.tail_entries.clear();
                if is_disk {
                    newly_sealed_entries.push((b_idx, encoded));
                } else {
                    Arc::make_mut(&mut self.mem_entry_tiles).push(encoded);
                }
            }

            self.tail_hash_tiles[0].push(leaf_h);
            let mut lvl = 0usize;
            while self.tail_hash_tiles[lvl].len() == MTC_TILE_WIDTH {
                let total_before_seal = (prev_size + 1) >> (lvl * MTC_TILE_HEIGHT);
                let t_idx = (total_before_seal / (MTC_TILE_WIDTH as u64)) - 1;
                let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
                arr.copy_from_slice(&self.tail_hash_tiles[lvl]);
                self.tail_hash_tiles[lvl].clear();
                let parent_h = fold_power_of_two_hashes(&arr);
                let arc_tile = Arc::new(arr);
                if is_disk {
                    newly_sealed_hashes.push((lvl as u8, t_idx, arc_tile));
                } else {
                    Arc::make_mut(&mut self.mem_hash_tiles[lvl]).push(arc_tile);
                }
                if lvl + 1 < 7 {
                    self.tail_hash_tiles[lvl + 1].push(parent_h);
                    lvl += 1;
                } else {
                    break;
                }
            }
        }
        self.max_not_after_unix = self.max_not_after_unix.max(batch_max_na);

        if ensure_sealed_on_disk {
            if let Some(ref dir) = self.log_dir {
                for (lvl, t_idx, tile) in &newly_sealed_hashes {
                    let rel = format_c2sp_hash_tile_path(*lvl, *t_idx, None);
                    let path = dir.join(&rel);
                    if !path.exists() {
                        let mut bytes = Vec::with_capacity(MTC_FULL_TILE_BYTES);
                        for h in tile.iter() {
                            bytes.extend_from_slice(h);
                        }
                        write_immutable_tile_no_dir_sync(&path, &bytes, &self.fsync_ops)?;
                    }
                    cleanup_sealed_partial_dir(dir, &rel);
                    self.disk_cache
                        .lock()
                        .unwrap()
                        .insert_hash_tile(*lvl, *t_idx, Arc::clone(tile));
                }
                for (b_idx, bundle) in &newly_sealed_entries {
                    let rel = format_c2sp_entry_bundle_path(*b_idx, None);
                    let path = dir.join(&rel);
                    if !path.exists() {
                        write_immutable_tile_no_dir_sync(&path, bundle, &self.fsync_ops)?;
                    }
                    cleanup_sealed_partial_dir(dir, &rel);
                    self.disk_cache
                        .lock()
                        .unwrap()
                        .insert_entry_tile(*b_idx, Arc::clone(bundle));
                }
            }
        }
        Ok((newly_sealed_hashes, newly_sealed_entries))
    }

    /// Captures an `O(1)` in-memory / WAL undo snapshot of this log generation (`R2-MT-01`),
    /// supporting both `frontier_only` validator logs and full tiled logs without reading entry tiles.
    pub fn capture_undo(&self) -> MtcSingleLogUndo {
        self.capture_undo_for_append(false)
    }

    fn capture_undo_for_append(&self, journaled: bool) -> MtcSingleLogUndo {
        let saved_wal_len = if journaled {
            None
        } else if let Some(ref dir) = self.log_dir {
            let wal_path = dir.join("append.wal");
            Some(fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0))
        } else {
            None
        };
        MtcSingleLogUndo {
            log_number: self.log_number,
            prev_frontier: self.frontier,
            prev_tail_hash_tiles: self.tail_hash_tiles.clone(),
            prev_tail_entries: self.tail_entries.clone(),
            prev_mem_hash_lens: core::array::from_fn(|i| self.mem_hash_tiles[i].len()),
            prev_mem_entry_len: self.mem_entry_tiles.len(),
            prev_max_not_after_unix: self.max_not_after_unix,
            prev_wal_len: saved_wal_len,
        }
    }

    fn apply_prepared_append(
        &mut self,
        start_index: u64,
        batch_wires: Vec<Vec<u8>>,
        batch_leaves: Vec<[u8; 32]>,
        batch_max_na: u64,
        journaled: bool,
    ) -> Result<Option<MtcSingleLogUndo>, String> {
        if batch_wires.is_empty() {
            return Ok(None);
        }
        let undo = self.capture_undo_for_append(journaled);

        let res = (|| -> Result<(), String> {
            let (sealed_h, sealed_e) = self.ingest_validated_batch_in_memory(
                &batch_wires,
                &batch_leaves,
                batch_max_na,
                false,
            )?;
            if let Some(ref dir) = self.log_dir {
                // 1. Write any newly sealed full 256-item immutable tiles (only crosses boundary once per 256 entries)
                //    and garbage-collect any superseded `.p/` partial directory (`MT-04`):
                for (lvl, t_idx, tile) in sealed_h {
                    let rel = format_c2sp_hash_tile_path(lvl, t_idx, None);
                    let mut bytes = Vec::with_capacity(MTC_FULL_TILE_BYTES);
                    for h in tile.iter() {
                        bytes.extend_from_slice(h);
                    }
                    write_immutable_tile_no_dir_sync(&dir.join(&rel), &bytes, &self.fsync_ops)?;
                    cleanup_sealed_partial_dir(dir, &rel);
                    self.disk_cache
                        .lock()
                        .unwrap()
                        .insert_hash_tile(lvl, t_idx, tile);
                }
                for (b_idx, bundle) in sealed_e {
                    let rel = format_c2sp_entry_bundle_path(b_idx, None);
                    write_immutable_tile_no_dir_sync(&dir.join(&rel), &bundle, &self.fsync_ops)?;
                    cleanup_sealed_partial_dir(dir, &rel);
                    self.disk_cache
                        .lock()
                        .unwrap()
                        .insert_entry_tile(b_idx, bundle);
                }
                // The node already journals these exact entries in the pre-QMDB
                // barrier. Standalone callers still require the local WAL.
                if journaled {
                    return Ok(());
                }
                // 2. Single group-commit WAL append + 1 `fsync` per batch (`MT-04`):
                let frame = WalAppendFrame {
                    start_index,
                    batch_max_na,
                    entries: batch_wires.into_iter().map(ByteBuf::from).collect(),
                };
                let payload = cbor2::to_canonical_vec(&frame)
                    .map_err(|e| format!("ENCODE_MTC_WAL_FRAME: {e}"))?;
                let len_u32 =
                    u32::try_from(payload.len()).map_err(|_| "MTC_WAL_FRAME_TOO_LARGE")?;
                let digest: [u8; 32] = Sha256::digest(&payload).into();
                let mut record = Vec::with_capacity(40 + payload.len());
                record.extend_from_slice(&WAL_FRAME_MAGIC);
                record.extend_from_slice(&len_u32.to_be_bytes());
                record.extend_from_slice(&digest);
                record.extend_from_slice(&payload);

                let wal_path = dir.join("append.wal");
                let mut handle = self.append_file.lock().unwrap();
                if handle.is_none() {
                    *handle = Some(
                        OpenOptions::new()
                            .create(true)
                            .append(true)
                            .open(&wal_path)
                            .map_err(|e| format!("OPEN_MTC_WAL_FAILED: {e}"))?,
                    );
                }
                let f = handle.as_mut().unwrap();
                f.write_all(&record)
                    .map_err(|e| format!("WRITE_MTC_WAL_FAILED: {e}"))?;
                f.sync_data()
                    .map_err(|e| format!("FSYNC_MTC_WAL_FAILED: {e}"))?;
                self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
            }
            Ok(())
        })();

        if let Err(e) = res {
            // Roll back both in-memory state and any newly written disk tiles / partial WAL (`S02`, `M07`):
            let _ = self.rollback_undo(undo);
            return Err(e);
        }
        Ok(Some(undo))
    }

    /// Reverts an append batch in **`O(Δ)`** time without re-reading `0..target_size` (`R2-MT-01`, `M07`).
    pub fn rollback_undo(&mut self, undo: MtcSingleLogUndo) -> Result<(), String> {
        if undo.log_number != self.log_number {
            return Err(format!(
                "MTC_UNDO_LOG_NUMBER_MISMATCH: expected {}, got {}",
                self.log_number, undo.log_number
            ));
        }
        let target_size = undo.prev_frontier.tree_size;
        let cur_size = self.tree_size();
        if target_size > cur_size {
            return Err(format!(
                "MTC_UNDO_OUT_OF_RANGE: target {target_size} > current {cur_size}"
            ));
        }
        if self.landmarks.latest_tree_size() > target_size {
            return Err("MTC_ROLLBACK_PAST_PUBLISHED_LANDMARK_FORBIDDEN".into());
        }
        if let Some(ref dir) = self.log_dir {
            let old_entry_bundles = cur_size / (MTC_TILE_WIDTH as u64);
            let new_entry_bundles = target_size / (MTC_TILE_WIDTH as u64);
            let mut cache = self.disk_cache.lock().unwrap();
            for b_idx in new_entry_bundles..old_entry_bundles {
                let _ = fs::remove_file(dir.join(format_c2sp_entry_bundle_path(b_idx, None)));
                cache.evict_entry_tile(b_idx);
            }
            for lvl in 0..7u8 {
                let shift = ((lvl as usize) + 1) * MTC_TILE_HEIGHT;
                let old_tiles = if shift < 64 { cur_size >> shift } else { 0 };
                let new_tiles = if shift < 64 { target_size >> shift } else { 0 };
                for t_idx in new_tiles..old_tiles {
                    let _ = fs::remove_file(dir.join(format_c2sp_hash_tile_path(lvl, t_idx, None)));
                    cache.evict_hash_tile(lvl, t_idx);
                }
            }
            drop(cache);
            if let Some(prev_wal_len) = undo.prev_wal_len {
                let wal_path = dir.join("append.wal");
                if wal_path.exists() {
                    let f = OpenOptions::new()
                        .write(true)
                        .open(&wal_path)
                        .map_err(|e| format!("ROLLBACK_OPEN_MTC_WAL_FAILED: {e}"))?;
                    f.set_len(prev_wal_len)
                        .map_err(|e| format!("ROLLBACK_TRUNCATE_MTC_WAL_FAILED: {e}"))?;
                    f.sync_all()
                        .map_err(|e| format!("ROLLBACK_SYNC_MTC_WAL_FAILED: {e}"))?;
                    self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
        }
        if target_size / 256 != cur_size / 256 {
            self.disk_cache = Default::default();
        }
        self.frontier = undo.prev_frontier;
        self.tail_hash_tiles = undo.prev_tail_hash_tiles;
        self.tail_entries = undo.prev_tail_entries;
        for (i, &len) in undo.prev_mem_hash_lens.iter().enumerate() {
            if self.mem_hash_tiles[i].len() > len {
                Arc::make_mut(&mut self.mem_hash_tiles[i]).truncate(len);
            }
        }
        if self.mem_entry_tiles.len() > undo.prev_mem_entry_len {
            Arc::make_mut(&mut self.mem_entry_tiles).truncate(undo.prev_mem_entry_len);
        }
        self.max_not_after_unix = undo.prev_max_not_after_unix;
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|cp| cp.tree_size > target_size)
        {
            self.latest_checkpoint = None;
            self.checkpoint_bodies = Default::default();
        }
        self.recent_checkpoints.retain(|cp| cp.tree_size <= target_size);
        Ok(())
    }

    /// Appends a batch of `MtcLogEntry` records atomically, returning `(first_index, serial_numbers)`.
    pub fn append_entries(&mut self, entries: &[MtcLogEntry]) -> Result<(u64, Vec<u64>), String> {
        let (first_index, serials, _undo) = self.append_entries_reversible(entries)?;
        Ok((first_index, serials))
    }

    /// Appends a batch of `MtcLogEntry` records atomically and returns an `O(Δ)` [`MtcSingleLogUndo`]
    /// handle (`R2-MT-01`).
    pub fn append_entries_reversible(
        &mut self,
        entries: &[MtcLogEntry],
    ) -> Result<(u64, Vec<u64>, Option<MtcSingleLogUndo>), String> {
        if entries.is_empty() {
            return Ok((self.tree_size(), Vec::new(), None));
        }
        let (start_index, batch_wires, batch_leaves, batch_max_na, serials) =
            self.prepare_append_batch(entries)?;
        let undo = self.apply_prepared_append(
            start_index,
            batch_wires,
            batch_leaves,
            batch_max_na,
            false,
        )?;
        Ok((start_index, serials, undo))
    }

    fn load_sealed_hash_tile(
        &self,
        lvl: u8,
        tile_index: u64,
    ) -> Result<Arc<[[u8; 32]; MTC_TILE_WIDTH]>, String> {
        if self.log_dir.is_none() {
            return self.mem_hash_tiles[lvl as usize]
                .get(tile_index as usize)
                .cloned()
                .ok_or_else(|| "MEM_HASH_TILE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self.disk_cache.lock().unwrap().get_hash_tile(lvl, tile_index) {
            return Ok(hit);
        }
        let dir = self.log_dir.as_ref().unwrap();
        let rel = format_c2sp_hash_tile_path(lvl, tile_index, None);
        let raw = fs::read(dir.join(rel)).map_err(|e| format!("READ_SEALED_HASH_TILE: {e}"))?;
        if raw.len() != MTC_FULL_TILE_BYTES {
            return Err("CORRUPT_SEALED_HASH_TILE_SIZE".into());
        }
        let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
        for (i, slot) in arr.iter_mut().enumerate() {
            slot.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
        }
        let arc = Arc::new(arr);
        self.disk_cache
            .lock()
            .unwrap()
            .insert_hash_tile(lvl, tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    fn load_sealed_entry_tile(&self, tile_index: u64) -> Result<Arc<Vec<u8>>, String> {
        if self.log_dir.is_none() {
            return self
                .mem_entry_tiles
                .get(tile_index as usize)
                .cloned()
                .ok_or_else(|| "MEM_ENTRY_BUNDLE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self.disk_cache.lock().unwrap().get_entry_tile(tile_index) {
            return Ok(hit);
        }
        let dir = self.log_dir.as_ref().unwrap();
        let rel = format_c2sp_entry_bundle_path(tile_index, None);
        let raw =
            fs::read(dir.join(rel)).map_err(|e| format!("READ_SEALED_ENTRY_BUNDLE: {e}"))?;
        let arc = Arc::new(raw);
        self.disk_cache
            .lock()
            .unwrap()
            .insert_entry_tile(tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    /// Evaluates any power-of-two aligned node `(h, node_idx)` (`size = 1 << h`, `start = node_idx << h`)
    /// from a single height-8 tile at level `L = h / 8`.
    fn aligned_power_of_two_node_hash(&self, h: usize, node_idx: u64) -> Result<[u8; 32], String> {
        let lvl = h / MTC_TILE_HEIGHT;
        let intra_h = h % MTC_TILE_HEIGHT;
        if lvl > 6 {
            return Err("SUBTREE_HEIGHT_EXCEEDS_UINT48".into());
        }
        let span = 1usize << intra_h;
        let base_idx = node_idx << intra_h;
        let tile_idx = base_idx / (MTC_TILE_WIDTH as u64);
        let offset = (base_idx % (MTC_TILE_WIDTH as u64)) as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_idx < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(lvl as u8, tile_idx)?;
            Ok(fold_power_of_two_hashes(&tile[offset..offset + span]))
        } else if tile_idx == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(offset..offset + span)
                .ok_or("TAIL_HASH_SLICE_OUT_OF_BOUNDS")?;
            Ok(fold_power_of_two_hashes(slice))
        } else {
            Err("SUBTREE_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Computes `MTH(D[start:end])` for any valid aligned subtree `[start, end)` in **`O(log(end - start))`**.
    pub fn subtree_hash(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let n = self.tree_size();
        if !is_valid_subtree_in_tree(start, end, n) {
            return Err(format!("INVALID_SUBTREE_QUERY: [{start}, {end}) in n={n}"));
        }
        if start == 0 && end == n {
            return Ok(self.root_hash());
        }
        self.subtree_hash_internal(start, end)
    }

    fn subtree_hash_internal(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let size = end - start;
        if size == 0 {
            return Ok(EMPTY_TREE_SHA256);
        }
        if size.is_power_of_two() {
            let h = size.trailing_zeros() as usize;
            return self.aligned_power_of_two_node_hash(h, start >> h);
        }
        let h = (63 - (size - 1).leading_zeros()) as usize;
        let k = 1u64 << h;
        let left = self.aligned_power_of_two_node_hash(h, start >> h)?;
        let right = self.subtree_hash_internal(start + k, end)?;
        Ok(mtc_node_hash(&left, &right))
    }

    /// Constructs the concatenated 32-byte-hash subtree inclusion proof for `index` in `[start, end)`
    /// in **`O(log(end - start))`**.
    pub fn build_inclusion_proof(
        &self,
        start: u64,
        end: u64,
        index: u64,
    ) -> Result<Vec<u8>, String> {
        let n = self.tree_size();
        if !is_valid_subtree_in_tree(start, end, n) {
            return Err(format!("INVALID_SUBTREE: [{start}, {end}) in n={n}"));
        }
        if index < start || index >= end {
            return Err(format!(
                "INDEX_OUT_OF_SUBTREE_RANGE: index {index} not in [{start}, {end})"
            ));
        }
        let mut out = Vec::with_capacity(48 * 32);
        self.append_inclusion_fast(start, end, index, &mut out)?;
        Ok(out)
    }

    fn append_inclusion_fast(
        &self,
        start: u64,
        end: u64,
        index: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let size = end - start;
        if size <= 1 {
            return Ok(());
        }
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        let split = start + k;
        if index < split {
            self.append_inclusion_fast(start, split, index, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(split, end)?);
        } else {
            self.append_inclusion_fast(split, end, index, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(start, split)?);
        }
        Ok(())
    }

    /// Constructs the `SUBTREE_PROOF(start, end, D_n)` consistency proof for snapshot size `n <= self.tree_size()`
    /// in **`O(log n)`**.
    pub fn build_consistency_proof(
        &self,
        snapshot_tree_size: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, String> {
        if snapshot_tree_size > self.tree_size()
            || !is_valid_subtree_in_tree(start, end, snapshot_tree_size)
        {
            return Err(format!(
                "INVALID_CONSISTENCY_QUERY: [{start}, {end}) in snapshot={snapshot_tree_size}"
            ));
        }
        if start == end {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(48 * 32);
        self.append_subproof_fast(0, snapshot_tree_size, start, end, true, &mut out)?;
        Ok(out)
    }

    fn append_subproof_fast(
        &self,
        base: u64,
        n: u64,
        rel_start: u64,
        rel_end: u64,
        omit_base: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if rel_start == 0 && rel_end == n {
            if !omit_base {
                out.extend_from_slice(&self.subtree_hash_internal(base, base + n)?);
            }
            return Ok(());
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if rel_end <= k {
            self.append_subproof_fast(base, k, rel_start, rel_end, omit_base, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base + k, base + n)?);
        } else if k <= rel_start {
            self.append_subproof_fast(base + k, n - k, rel_start - k, rel_end - k, omit_base, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base, base + k)?);
        } else {
            debug_assert_eq!(rel_start, 0);
            self.append_subproof_fast(base + k, n - k, 0, rel_end - k, false, out)?;
            out.extend_from_slice(&self.subtree_hash_internal(base, base + k)?);
        }
        Ok(())
    }

    /// Reads a static `8,192 B` full hash tile (`partial_width == None`) or partial hash tile
    /// (`partial_width == Some(w)`) directly from sealed tiles or the live unsealed tail.
    pub fn read_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_HASH_TILE_PARTIAL_WIDTH".into()),
        };
        if tile_level > 6 {
            return Err("HASH_TILE_LEVEL_NOT_YET_POPULATED".into());
        }
        let lvl = tile_level as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_index < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(tile_level, tile_index)?;
            let mut out = Vec::with_capacity(width * 32);
            for h in &tile[..width] {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else if tile_index == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(..width)
                .ok_or("HASH_TILE_OUT_OF_BOUNDS")?;
            let mut out = Vec::with_capacity(width * 32);
            for h in slice {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else {
            Err("HASH_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Reads a `C2SP mtc-tlog` entry bundle (`[uint16_be(len) || MTCLogEntry]*` for `256` or `W` entries).
    pub fn read_entry_bundle(
        &self,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_ENTRY_BUNDLE_PARTIAL_WIDTH".into()),
        };
        let sealed_bundles = self.tree_size() / (MTC_TILE_WIDTH as u64);
        if tile_index < sealed_bundles {
            let full_raw = self.load_sealed_entry_tile(tile_index)?;
            if width == MTC_TILE_WIDTH {
                return Ok((*full_raw).clone());
            }
            slice_entry_bundle_prefix(&full_raw, width)
        } else if tile_index == sealed_bundles {
            let slice = self
                .tail_entries
                .get(..width)
                .ok_or("ENTRY_BUNDLE_OUT_OF_BOUNDS")?;
            Ok(encode_entry_bundle_slice(slice))
        } else {
            Err("ENTRY_BUNDLE_OUT_OF_BOUNDS".into())
        }
    }

    /// Serves any `C2SP tlog-tiles` relative path (`tile/<L>/...` or `tile/entries/...`).
    pub fn serve_c2sp_tile_path(&self, rel_path: &str) -> Result<Arc<[u8]>, String> {
        let request = parse_c2sp_tile_rel_path(rel_path)?;
        let sealed = match request {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width: None,
            } => level <= 6 && tile_index < self.tree_size() >> (8 * (level + 1)),
            C2spTileRequest::EntryBundle {
                tile_index,
                partial_width: None,
            } => tile_index < self.tree_size() / 256,
            _ => false,
        };
        tile_body(&self.disk_cache, rel_path, sealed, || match request {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width,
            } => self.read_hash_tile(level, tile_index, partial_width),
            C2spTileRequest::EntryBundle {
                tile_index,
                partial_width,
            } => self.read_entry_bundle(tile_index, partial_width),
        })
    }

    pub fn checkpoint_body(&self, cbor: bool) -> Result<Arc<[u8]>, String> {
        let cp = self
            .latest_checkpoint
            .as_ref()
            .ok_or("CHECKPOINT_NOT_YET_MINTED")?;
        let cell = &self.checkpoint_bodies[cbor as usize];
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let bytes = if cbor {
            cbor2::to_canonical_vec(cp).map_err(|e| e.to_string())?
        } else {
            cp.to_c2sp_checkpoint_text()?.into_bytes()
        };
        Ok(cell.get_or_init(|| bytes.into()).clone())
    }

    pub fn landmarks_body(&self, now: u64) -> Arc<[u8]> {
        let records = &self.landmarks.records;
        let expired = records.partition_point(|r| !r.is_active(now));
        let mut cache = self.landmarks_body.lock().unwrap();
        if let Some(hit) = cache
            .as_ref()
            .filter(|c| c.count == records.len() && c.expired == expired)
        {
            return hit.body.clone();
        }
        let body: Arc<[u8]> = self
            .landmarks
            .encode_c2sp_landmarks_text(now)
            .into_bytes()
            .into();
        *cache = Some(RenderedLandmarks {
            count: records.len(),
            expired,
            body: body.clone(),
        });
        body
    }

    /// Reads raw `MTCLogEntry` at 0-based `index` (hitting tail or LRU entry-bundle cache).
    pub fn get_entry(&self, index: u64) -> Result<MtcLogEntry, String> {
        if index >= self.tree_size() {
            return Err(format!("MTC_ENTRY_NOT_FOUND: index={index}"));
        }
        let sealed_bundles = self.tree_size() / (MTC_TILE_WIDTH as u64);
        let b_idx = index / (MTC_TILE_WIDTH as u64);
        let intra = (index % (MTC_TILE_WIDTH as u64)) as usize;
        if b_idx == sealed_bundles {
            let wire = self
                .tail_entries
                .get(intra)
                .ok_or_else(|| format!("MTC_ENTRY_NOT_FOUND: index={index}"))?;
            MtcLogEntry::decode(wire)
        } else {
            let raw = self.load_sealed_entry_tile(b_idx)?;
            let wire = extract_nth_entry_from_bundle(&raw, intra)?;
            MtcLogEntry::decode(wire)
        }
    }

    /// Replay each bundle once, starting at a previously verified frontier.
    pub fn audit_entries_through(
        &self,
        mut frontier: MtcSingleLogFrontier,
        end: u64,
    ) -> Result<MtcSingleLogFrontier, String> {
        if frontier.log_number != self.log_number
            || frontier.tree_size > end
            || end > self.tree_size()
        {
            return Err("MIRROR_INVALID_ENTRY_RANGE".into());
        }
        let width = MTC_TILE_WIDTH as u64;
        while frontier.tree_size < end {
            let tile = frontier.tree_size / width;
            let skip = (frontier.tree_size % width) as usize;
            let count = (end - tile * width).min(width) as usize;
            let bytes = if count == MTC_TILE_WIDTH {
                self.load_sealed_entry_tile(tile)?
            } else {
                Arc::new(self.read_entry_bundle(tile, Some(count as u16))?)
            };
            audit_and_fold_entry_bundle(
                &bytes,
                count,
                skip,
                self.track,
                &self.ca_id,
                &mut frontier,
            )?;
        }
        Ok(frontier)
    }

    /// Publishes a new `MtcCheckpoint` covering `[prev_checkpoint_size, current_tree_size)` (`draft-09` §6.3).
    pub fn mint_checkpoint<F>(
        &mut self,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, None, true, sign_fn)
    }

    /// Stages a CA-only checkpoint in memory without writing `meta.cbor` or compacting `append.wal`
    /// on disk before independent Mirror Cosigner quorum verification completes (`MT-02`, `M03`).
    pub fn mint_checkpoint_in_memory_only<F>(
        &mut self,
        timestamp_unix: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, None, false, sign_fn)
    }

    /// Mints an in-memory checkpoint covering `[prev_size_override, tree_size)` so already-settled
    /// entries remain cosignable even after later checkpoints advance (`M10`).
    pub fn mint_checkpoint_in_memory_with_prev_size<F>(
        &mut self,
        timestamp_unix: u64,
        prev_size_override: u64,
        sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        self.mint_checkpoint_inner(timestamp_unix, Some(prev_size_override), false, sign_fn)
    }

    fn mint_checkpoint_inner<F>(
        &mut self,
        timestamp_unix: u64,
        prev_size_override: Option<u64>,
        persist_on_disk: bool,
        mut sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        if timestamp_unix == 0 {
            return Err("CHECKPOINT_TIMESTAMP_MUST_BE_NON_ZERO".into());
        }
        let tree_size = self.tree_size();
        let prev_size = match prev_size_override {
            Some(p) if p <= tree_size => p,
            Some(_) => return Err("CHECKPOINT_PREV_SIZE_EXCEEDS_TREE_SIZE".into()),
            None => self.latest_checkpoint.as_ref().map_or(0, |cp| cp.tree_size),
        };
        let root_hash = self.root_hash();
        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, tree_size)?;
        let lh = self.subtree_hash_internal(ls, le)?;
        let rh = self.subtree_hash_internal(rs, re)?;
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;

        let mut cp_sigs = sign_fn(&CosignedSubtree {
            cosigner_id: self.ca_id.clone(),
            timestamp: timestamp_unix,
            log_id: log_id.clone(),
            start: 0,
            end: tree_size,
            subtree_hash: root_hash,
        })?;
        canonicalize_cosigs(&mut cp_sigs)?;

        let mut left_sigs = if ls < le {
            let mut s = sign_fn(&CosignedSubtree {
                cosigner_id: self.ca_id.clone(),
                timestamp: 0,
                log_id: log_id.clone(),
                start: ls,
                end: le,
                subtree_hash: lh,
            })?;
            canonicalize_cosigs(&mut s)?;
            s
        } else {
            Vec::new()
        };
        let mut right_sigs = if rs < re {
            let mut s = sign_fn(&CosignedSubtree {
                cosigner_id: self.ca_id.clone(),
                timestamp: 0,
                log_id,
                start: rs,
                end: re,
                subtree_hash: rh,
            })?;
            canonicalize_cosigs(&mut s)?;
            s
        } else {
            Vec::new()
        };
        if ls == 0 && le == tree_size && rs == re {
            right_sigs.clear();
        }
        if ls == le {
            left_sigs.clear();
        }

        let cp = MtcCheckpoint {
            ca_id: self.ca_id.clone(),
            log_number: self.log_number,
            timestamp_unix,
            prev_tree_size: prev_size,
            tree_size,
            root_hash: ByteArray::new(root_hash),
            left_covering: AlignedSubtreeDigest {
                start: ls,
                end: le,
                subtree_hash: ByteArray::new(lh),
            },
            right_covering: AlignedSubtreeDigest {
                start: rs,
                end: re,
                subtree_hash: ByteArray::new(rh),
            },
            checkpoint_signatures: cp_sigs,
            left_subtree_signatures: left_sigs,
            right_subtree_signatures: right_sigs,
            checkpoint_note_meta: Vec::new(),
        };
        if persist_on_disk {
            self.persist_local_checkpoint(cp.clone(), timestamp_unix)?;
        } else {
            self.record_published_checkpoint(cp.clone());
        }
        Ok(cp)
    }

    /// Installation of an external bundle always requires locally pinned keys.
    /// A staged CA-only head can be audited but cannot become a landmark.
    pub fn install_checkpoint(
        &mut self,
        cp: MtcCheckpoint,
        now: u64,
        trust: &MtcVerifierContext,
    ) -> Result<(), String> {
        if trust.track != self.track || cp.ca_id != self.ca_id || cp.log_number != self.log_number {
            return Err("CHECKPOINT_LOG_MISMATCH".into());
        }
        cp.verify_quorum(trust)?;
        self.persist_local_checkpoint(cp, now)
    }

    fn persist_local_checkpoint(&mut self, cp: MtcCheckpoint, now: u64) -> Result<(), String> {
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|prev| cp.tree_size < prev.tree_size)
        {
            return Err("CHECKPOINT_TREE_SIZE_REGRESSION".into());
        }
        let previous = self.latest_checkpoint.replace(cp.clone());
        if let Err(e) = self.validate_landmarks_and_checkpoint_integrity() {
            self.latest_checkpoint = previous;
            return Err(e);
        }
        let history = self.recent_checkpoints.clone();
        self.record_published_checkpoint(cp);
        if let Err(e) = self.persist_checkpoint_and_compact_wal(now, false) {
            self.latest_checkpoint = previous;
            self.recent_checkpoints = history;
            return Err(e);
        }
        Ok(())
    }

    /// Records `cp` as the latest checkpoint and retains it in the bounded `recent_checkpoints`
    /// ring buffer so already-settled orders remain completable across subsequent checkpoints (`M10`).
    pub fn record_published_checkpoint(&mut self, cp: MtcCheckpoint) {
        self.checkpoint_bodies = Default::default();
        self.latest_checkpoint = Some(cp.clone());
        if let Some(pos) = self.recent_checkpoints.iter().position(|c| {
            c.tree_size == cp.tree_size
                && c.left_covering == cp.left_covering
                && c.right_covering == cp.right_covering
        }) {
            self.recent_checkpoints[pos] = Arc::new(cp);
        } else {
            self.recent_checkpoints.push(Arc::new(cp));
            if self.recent_checkpoints.len() > MTC_RECENT_CHECKPOINTS_CAP {
                let drop_n = self.recent_checkpoints.len() - MTC_RECENT_CHECKPOINTS_CAP;
                self.recent_checkpoints.drain(0..drop_n);
            }
        }
    }

    /// Looks up any published checkpoint (`latest_checkpoint` or bounded `recent_checkpoints`) that
    /// contains a cosigned covering subtree for `index` (`M10`).
    pub fn find_covering_checkpoint_for_index(&self, index: u64) -> Option<MtcCheckpoint> {
        if let Some(ref cp) = self.latest_checkpoint {
            if cp.tree_size > index && cp.covering_for_index(index).is_some() {
                return Some(cp.clone());
            }
        }
        for cp in self.recent_checkpoints.iter().rev() {
            if cp.tree_size > index && cp.covering_for_index(index).is_some() {
                return Some((**cp).clone());
            }
        }
        None
    }

    /// Computes a valid aligned covering subtree `(start, end, subtree_hash)` inside `[0, tree_size)`
    /// containing `index` (`draft-09` §4.2), used as a fallback for targeted cosigning if `index`
    /// predates all cached `recent_checkpoints` (`M10`).
    pub fn aligned_covering_subtree_for_index(&self, index: u64) -> Result<AlignedSubtreeDigest, String> {
        let n = self.tree_size();
        if index >= n {
            return Err("MTC_COVERING_INDEX_OUT_OF_RANGE".into());
        }
        let ((ls, le), (rs, re)) = find_covering_subtrees(index, n)?;
        let (start, end) = if index >= ls && index < le {
            (ls, le)
        } else if index >= rs && index < re {
            (rs, re)
        } else {
            (index, index + 1)
        };
        let subtree_hash = self.subtree_hash_internal(start, end)?;
        Ok(AlignedSubtreeDigest {
            start,
            end,
            subtree_hash: ByteArray::new(subtree_hash),
        })
    }

    /// Persists updated `checkpoint_note_meta` (`MT-08`, `M03`) to `meta.cbor` and `checkpoint` on disk if disk-backed.
    pub fn flush_checkpoint_note_meta(&self, now_unix: u64) -> Result<(), String> {
        if self.log_dir.is_some() {
            self.persist_checkpoint_and_compact_wal(now_unix, true)?;
        }
        Ok(())
    }

    /// Allocates a new Landmark strictly up to the latest policy-cosigned checkpoint boundary (`draft-09` §6.4.2, `M06`).
    pub fn allocate_landmark(
        &mut self,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
        trust: &MtcVerifierContext,
    ) -> Result<Option<MtcLandmarkRecord>, String> {
        let prev_rec = self.landmarks.records.last().unwrap();
        let Some(ref cp) = self.latest_checkpoint else {
            if self.tree_size() == prev_rec.tree_size {
                return Ok(None);
            }
            return Err("LANDMARK_REQUIRES_COSIGNED_CHECKPOINT".into());
        };
        if trust.track != self.track
            || cp.ca_id != self.ca_id
            || cp.log_number != self.log_number
            || cp.tree_size > self.tree_size()
            || *cp.root_hash != self.subtree_hash_internal(0, cp.tree_size)?
        {
            return Err("LANDMARK_CHECKPOINT_LOG_MISMATCH".into());
        }
        cp.verify_quorum(trust)?;
        let target_size = cp.tree_size;
        if target_size <= prev_rec.tree_size {
            return Ok(None);
        }
        let prev_size = prev_rec.tree_size;
        let prev_exp = prev_rec.expiry_unix;
        let lm_number = prev_rec.landmark_number + 1;
        let expiry_unix = now_unix
            .saturating_add(max_cert_lifetime_secs)
            .max(self.max_not_after_unix.saturating_add(1))
            .max(prev_exp);

        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, target_size)?;
        let lh = self.subtree_hash_internal(ls, le)?;
        let rh = self.subtree_hash_internal(rs, re)?;
        let rec = MtcLandmarkRecord {
            landmark_number: lm_number,
            tree_size: target_size,
            expiry_unix,
            left_subtree: AlignedSubtreeDigest {
                start: ls,
                end: le,
                subtree_hash: ByteArray::new(lh),
            },
            right_subtree: AlignedSubtreeDigest {
                start: rs,
                end: re,
                subtree_hash: ByteArray::new(rh),
            },
        };
        self.landmarks_body = Default::default();
        Arc::make_mut(&mut self.landmarks).records.push(rec.clone());
        if self.log_dir.is_some() {
            if let Err(e) = self.persist_checkpoint_and_compact_wal(now_unix, false) {
                Arc::make_mut(&mut self.landmarks).records.pop();
                return Err(e);
            }
        }
        Ok(Some(rec))
    }

    fn persist_checkpoint_and_compact_wal(
        &self,
        now_unix: u64,
        require_checkpoint_note_meta: bool,
    ) -> Result<(), String> {
        let Some(ref dir) = self.log_dir else {
            return Ok(());
        };
        let meta = PersistedGenerationMeta {
            ca_id: self.ca_id.clone(),
            track: self.track,
            log_number: self.log_number,
            tree_size: self.tree_size(),
            max_not_after_unix: self.max_not_after_unix,
            latest_checkpoint: self.latest_checkpoint.clone(),
            landmarks: (*self.landmarks).clone(),
            frontier_peaks: self.frontier.peaks.to_vec(),
            tail_hash_tiles: self
                .tail_hash_tiles
                .iter()
                .map(|lvl| lvl.iter().copied().map(ByteArray::new).collect())
                .collect(),
            tail_entries: self
                .tail_entries
                .iter()
                .map(|wire| ByteBuf::from(wire.as_ref()))
                .collect(),
            recent_checkpoints: self
                .recent_checkpoints
                .iter()
                .map(|cp| (**cp).clone())
                .collect(),
        };
        let meta_cbor = cbor2::to_canonical_vec(&meta)
            .map_err(|e| format!("ENCODE_LOG_META_CBOR_FAILED: {e}"))?;

        let lm_text = self.landmarks.encode_c2sp_landmarks_text(now_unix);
        atomic_write_file_counted(&dir.join("landmarks"), lm_text.as_bytes(), &self.fsync_ops)?;

        if let Some(ref cp) = self.latest_checkpoint {
            if cp.has_complete_note_meta() || require_checkpoint_note_meta {
                let cp_text = cp.to_c2sp_checkpoint_text()?;
                atomic_write_file_counted(&dir.join("checkpoint"), cp_text.as_bytes(), &self.fsync_ops)?;
            }
        }

        // Publish the authoritative metadata only after all derived files succeeded.
        atomic_write_file_counted(&dir.join("meta.cbor"), &meta_cbor, &self.fsync_ops)?;
        // Truncate `append.wal` now that `meta.cbor` durably anchors `tree_size` + tails (`MT-04`):
        let wal_path = dir.join("append.wal");
        if wal_path.exists() {
            let f = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&wal_path)
                .map_err(|e| format!("TRUNCATE_MTC_WAL_FAILED: {e}"))?;
            f.sync_data()
                .map_err(|e| format!("FSYNC_TRUNCATED_MTC_WAL_FAILED: {e}"))?;
            self.fsync_ops.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok(())
    }
}

fn fold_power_of_two_hashes(slice: &[[u8; 32]]) -> [u8; 32] {
    debug_assert!(!slice.is_empty() && slice.len().is_power_of_two());
    if slice.len() == 1 {
        return slice[0];
    }
    let mut buf = [[0u8; 32]; MTC_TILE_WIDTH / 2];
    let mut width = slice.len() / 2;
    for i in 0..width {
        buf[i] = mtc_node_hash(&slice[2 * i], &slice[2 * i + 1]);
    }
    while width > 1 {
        width /= 2;
        for i in 0..width {
            buf[i] = mtc_node_hash(&buf[2 * i], &buf[2 * i + 1]);
        }
    }
    buf[0]
}

fn cleanup_sealed_partial_dir(base_dir: &Path, full_rel_path: &str) {
    let partial_dir = base_dir.join(format!("{full_rel_path}.p"));
    if partial_dir.exists() {
        let _ = fs::remove_dir_all(&partial_dir);
    }
}

fn encode_entry_bundle_slice(entries: &[Arc<[u8]>]) -> Vec<u8> {
    let total: usize = entries.iter().map(|e| 2 + e.len()).sum();
    let mut out = Vec::with_capacity(total);
    for e in entries {
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
        out.extend_from_slice(e);
    }
    out
}

fn slice_entry_bundle_prefix(raw: &[u8], target_count: usize) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while count < target_count {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + 2 + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        pos += 2 + len;
        count += 1;
    }
    Ok(raw[..pos].to_vec())
}

fn extract_nth_entry_from_bundle(raw: &[u8], target_idx: usize) -> Result<&[u8], String> {
    let mut pos = 0usize;
    let mut idx = 0usize;
    while pos < raw.len() {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        if idx == target_idx {
            return Ok(&raw[pos..pos + len]);
        }
        pos += len;
        idx += 1;
    }
    Err("ENTRY_INDEX_NOT_IN_BUNDLE".into())
}

/// Split a bundle once, audit the unseen suffix and fold in log order.
pub fn audit_and_fold_entry_bundle(
    raw: &[u8],
    expected_count: usize,
    skip_prefix_count: usize,
    track: MtcCaTrack,
    expected_ca_id: &TrustAnchorId,
    frontier: &mut MtcSingleLogFrontier,
) -> Result<(), String> {
    use rayon::prelude::*;
    if expected_count > MTC_TILE_WIDTH || skip_prefix_count > expected_count {
        return Err("MIRROR_ENTRY_BUNDLE_COUNT_MISMATCH".into());
    }
    let mut entries = Vec::with_capacity(expected_count - skip_prefix_count);
    let mut rest = raw;
    for i in 0..expected_count {
        let len = u16::from_be_bytes(
            rest.get(..2)
                .ok_or("MIRROR_TRUNCATED_ENTRY_BUNDLE_LEN")?
                .try_into()
                .unwrap(),
        ) as usize;
        let wire = rest
            .get(2..2 + len)
            .ok_or("MIRROR_TRUNCATED_ENTRY_BUNDLE_BODY")?;
        if i >= skip_prefix_count {
            entries.push(wire);
        }
        rest = &rest[2 + len..];
    }
    if !rest.is_empty() {
        return Err("MIRROR_ENTRY_BUNDLE_COUNT_MISMATCH".into());
    }
    let audit = |entry_wire: &&[u8]| -> Result<[u8; 32], String> {
        let entry = MtcLogEntry::decode(entry_wire)?;
        if !entry.extensions.is_empty() {
            return Err("MIRROR_ENTRY_NON_EMPTY_EXTENSIONS_FORBIDDEN".into());
        }
        if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
            if &tbs.issuer_ca_id()? != expected_ca_id {
                return Err("MIRROR_ENTRY_CA_ID_MISMATCH".into());
            }
            tbs.validate_for_track(track)?;
        }
        Ok(mtc_leaf_hash(entry_wire))
    };
    let mut next = *frontier;
    if entries.len() >= 32 {
        let hashes: Result<Vec<_>, _> = entries.par_iter().map(audit).collect();
        for leaf in hashes? {
            next.append_leaf_hash(leaf)?;
        }
    } else {
        for wire in &entries {
            next.append_leaf_hash(audit(wire)?)?;
        }
    }
    *frontier = next;
    Ok(())
}

fn decode_entry_bundle_unchecked(
    raw: &[u8],
    expected_count: usize,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), String> {
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < raw.len() {
        if pos + 2 > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_LEN".into());
        }
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if len > MTC_MAX_LOG_ENTRY_BYTES || pos + len > raw.len() {
            return Err("TRUNCATED_ENTRY_BUNDLE_RECORD_DATA".into());
        }
        out.push(raw[pos..pos + len].to_vec());
        pos += len;
        count += 1;
    }
    if count != expected_count {
        return Err(format!(
            "ENTRY_BUNDLE_COUNT_MISMATCH: expected {expected_count}, got {count}"
        ));
    }
    Ok(())
}

pub(crate) fn canonicalize_cosigs(sigs: &mut Vec<MtcCosignature>) -> Result<(), String> {
    sigs.sort_by(|a, b| {
        super::compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes())
    });
    for w in sigs.windows(2) {
        if w[0].cosigner_id == w[1].cosigner_id {
            return Err("DUPLICATE_COSIGNER_ID_IN_CHECKPOINT".into());
        }
    }
    Ok(())
}

fn write_immutable_tile_no_dir_sync(
    target: &Path,
    bytes: &[u8],
    fsync_counter: &AtomicU64,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("MKDIR_FAILED: {e}"))?;
    }
    let tmp = target.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("CREATE_TMP_FAILED: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("WRITE_TMP_FAILED: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("FSYNC_TILE_FAILED: {e}"))?;
        fsync_counter.fetch_add(1, AtomicOrdering::Relaxed);
    }
    fs::rename(&tmp, target).map_err(|e| format!("ATOMIC_RENAME_FAILED: {e}"))
}

fn atomic_write_file_counted(
    target: &Path,
    bytes: &[u8],
    fsync_counter: &AtomicU64,
) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("MKDIR_FAILED: {e}"))?;
    }
    let tmp = target.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("CREATE_TMP_FAILED: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("WRITE_TMP_FAILED: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("FSYNC_TMP_FAILED: {e}"))?;
        fsync_counter.fetch_add(1, AtomicOrdering::Relaxed);
    }
    fs::rename(&tmp, target).map_err(|e| format!("ATOMIC_RENAME_FAILED: {e}"))?;
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let dir =
                fs::File::open(parent).map_err(|e| format!("OPEN_PARENT_DIR_FAILED: {e}"))?;
            dir.sync_all()
                .map_err(|e| format!("FSYNC_PARENT_DIR_FAILED: {e}"))?;
            fsync_counter.fetch_add(1, AtomicOrdering::Relaxed);
        }
    }
    Ok(())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let dummy = AtomicU64::new(0);
    atomic_write_file_counted(target, bytes, &dummy)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PortableGenerationSnapshot {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    encoded_entries: Vec<ByteBuf>,
    #[cbor(key = 3)]
    max_not_after_unix: u64,
    #[cbor(key = 4)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 5)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 6)]
    #[serde(default)]
    recent_checkpoints: Vec<MtcCheckpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PortableDualTrackStoreSnapshot {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<PortableGenerationSnapshot>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<PortableGenerationSnapshot>,
}

#[derive(Clone, Debug, Cbor)]
struct PersistedDualTrackIndex {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_active_logs: Vec<u16>,
    #[cbor(key = 4)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_active_logs: Vec<u16>,
    #[cbor(key = 7)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
}

/// Atomic dual-track commit watermark persisted in `dual_commit.cbor` so crash recovery never
/// exposes a unilateral Track A disk commit if Track B failed to persist (`M07`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedDualTrackCommitMarker {
    #[cbor(key = 1)]
    track_a_log: u16,
    #[cbor(key = 2)]
    track_a_size: u64,
    #[cbor(key = 3)]
    track_b_log: u16,
    #[cbor(key = 4)]
    track_b_size: u64,
}

/// Snapshots share the generation directory and clone only a written log.
#[derive(Clone, Debug, Default)]
struct Generations(Arc<BTreeMap<u16, Arc<MtcTiledIssuanceLog>>>);

impl std::ops::Deref for Generations {
    type Target = BTreeMap<u16, Arc<MtcTiledIssuanceLog>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Generations {
    fn insert(&mut self, id: u16, log: MtcTiledIssuanceLog) {
        Arc::make_mut(&mut self.0).insert(id, Arc::new(log));
    }
    fn remove(&mut self, id: &u16) -> Option<Arc<MtcTiledIssuanceLog>> {
        Arc::make_mut(&mut self.0).remove(id)
    }
    fn get_mut(&mut self, id: &u16) -> Option<&mut MtcTiledIssuanceLog> {
        Arc::make_mut(&mut self.0).get_mut(id).map(Arc::make_mut)
    }
}

impl FromIterator<(u16, MtcTiledIssuanceLog)> for Generations {
    fn from_iter<I: IntoIterator<Item = (u16, MtcTiledIssuanceLog)>>(iter: I) -> Self {
        Self(Arc::new(
            iter.into_iter()
                .map(|(id, log)| (id, Arc::new(log)))
                .collect(),
        ))
    }
}

/// Dual-track height-8 log store with one commitment and per-generation pruning.
#[derive(Clone, Debug)]
pub struct MtcDualTrackTiledStore {
    pub pen: u64,
    base_dir: Option<PathBuf>,
    track_a_logs: Generations,
    pub track_a_current_log: u16,
    pub track_a_retired_ranges: Vec<RevokedSerialRange>,
    track_b_logs: Generations,
    pub track_b_current_log: u16,
    pub track_b_retired_ranges: Vec<RevokedSerialRange>,
}

impl MtcDualTrackTiledStore {
    pub fn new_in_memory(pen: u64) -> Self {
        let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
        let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
        let mut track_a_logs = Generations::default();
        track_a_logs.insert(
            TRACK_A_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_a,
                MtcCaTrack::TrackAPublicWebPki,
                TRACK_A_INITIAL_LOG_NUMBER,
                None,
            )
            .unwrap(),
        );
        let mut track_b_logs = Generations::default();
        track_b_logs.insert(
            TRACK_B_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_b,
                MtcCaTrack::TrackBSovereignAgent,
                TRACK_B_INITIAL_LOG_NUMBER,
                None,
            )
            .unwrap(),
        );
        Self {
            pen,
            base_dir: None,
            track_a_logs,
            track_a_current_log: TRACK_A_INITIAL_LOG_NUMBER,
            track_a_retired_ranges: Vec::new(),
            track_b_logs,
            track_b_current_log: TRACK_B_INITIAL_LOG_NUMBER,
            track_b_retired_ranges: Vec::new(),
        }
    }

    pub fn open_or_init(base_dir: impl AsRef<Path>, pen: u64) -> Result<Self, String> {
        let base_dir = base_dir.as_ref().to_path_buf();
        fs::create_dir_all(&base_dir).map_err(|e| format!("CREATE_STORE_BASE_DIR_FAILED: {e}"))?;
        let index_path = base_dir.join("store_index.cbor");
        if index_path.exists() {
            let raw = fs::read(&index_path).map_err(|e| format!("READ_STORE_INDEX_FAILED: {e}"))?;
            let idx: PersistedDualTrackIndex =
                cbor2::from_slice(&raw).map_err(|e| format!("DECODE_STORE_INDEX_FAILED: {e}"))?;
            if idx.pen != pen {
                return Err(format!(
                    "STORE_INDEX_PEN_MISMATCH: disk {} != caller {}",
                    idx.pen, pen
                ));
            }
            if !MtcCaTrack::TrackAPublicWebPki.allows_log_number(idx.track_a_current_log)
                || !MtcCaTrack::TrackBSovereignAgent.allows_log_number(idx.track_b_current_log)
            {
                return Err("STORE_INDEX_CURRENT_LOG_TRACK_PARTITION_INVALID".into());
            }
            if !idx.track_a_active_logs.contains(&idx.track_a_current_log)
                || !idx.track_b_active_logs.contains(&idx.track_b_current_log)
            {
                return Err("CORRUPT_STORE_INDEX_MISSING_CURRENT_GENERATION".into());
            }
            let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
            let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
            let mut track_a_logs = Generations::default();
            for log_no in idx.track_a_active_logs {
                let dir = Self::generation_dir(&base_dir, MtcCaTrack::TrackAPublicWebPki, log_no);
                track_a_logs.insert(
                    log_no,
                    MtcTiledIssuanceLog::open_from_dir_verified(
                        dir,
                        &ca_a,
                        MtcCaTrack::TrackAPublicWebPki,
                        log_no,
                    )?,
                );
            }
            let mut track_b_logs = Generations::default();
            for log_no in idx.track_b_active_logs {
                let dir = Self::generation_dir(&base_dir, MtcCaTrack::TrackBSovereignAgent, log_no);
                track_b_logs.insert(
                    log_no,
                    MtcTiledIssuanceLog::open_from_dir_verified(
                        dir,
                        &ca_b,
                        MtcCaTrack::TrackBSovereignAgent,
                        log_no,
                    )?,
                );
            }
            let mut reopened = Self {
                pen: idx.pen,
                base_dir: Some(base_dir.clone()),
                track_a_logs,
                track_a_current_log: idx.track_a_current_log,
                track_a_retired_ranges: idx.track_a_retired_ranges,
                track_b_logs,
                track_b_current_log: idx.track_b_current_log,
                track_b_retired_ranges: idx.track_b_retired_ranges,
            };
            // Reconcile against shared dual-track commit watermark (`M07`): if crash occurred after
            // flushing Track A's WAL but before Track B & `dual_commit.cbor` committed, roll back
            // the uncommitted unilateral tail cleanly.
            let commit_marker_path = base_dir.join("dual_commit.cbor");
            if commit_marker_path.exists() {
                let raw_m = fs::read(&commit_marker_path)
                    .map_err(|e| format!("READ_DUAL_COMMIT_MARKER_FAILED: {e}"))?;
                let marker: PersistedDualTrackCommitMarker = cbor2::from_slice(&raw_m)
                    .map_err(|e| format!("DECODE_DUAL_COMMIT_MARKER_FAILED: {e}"))?;
                if let Some(la) = reopened.track_a_logs.get_mut(&marker.track_a_log) {
                    if la.tree_size() > marker.track_a_size {
                        la.truncate_to_size(marker.track_a_size)?;
                    }
                }
                if let Some(lb) = reopened.track_b_logs.get_mut(&marker.track_b_log) {
                    if lb.tree_size() > marker.track_b_size {
                        lb.truncate_to_size(marker.track_b_size)?;
                    }
                }
            }
            reopened.sweep_retired_directories();
            return Ok(reopened);
        }

        let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
        let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
        let dir_a1 = Self::generation_dir(
            &base_dir,
            MtcCaTrack::TrackAPublicWebPki,
            TRACK_A_INITIAL_LOG_NUMBER,
        );
        let dir_b1 = Self::generation_dir(
            &base_dir,
            MtcCaTrack::TrackBSovereignAgent,
            TRACK_B_INITIAL_LOG_NUMBER,
        );
        let mut track_a_logs = Generations::default();
        track_a_logs.insert(
            TRACK_A_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_a,
                MtcCaTrack::TrackAPublicWebPki,
                TRACK_A_INITIAL_LOG_NUMBER,
                Some(dir_a1),
            )?,
        );
        let mut track_b_logs = Generations::default();
        track_b_logs.insert(
            TRACK_B_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_b,
                MtcCaTrack::TrackBSovereignAgent,
                TRACK_B_INITIAL_LOG_NUMBER,
                Some(dir_b1),
            )?,
        );
        let store = Self {
            pen,
            base_dir: Some(base_dir),
            track_a_logs,
            track_a_current_log: TRACK_A_INITIAL_LOG_NUMBER,
            track_a_retired_ranges: Vec::new(),
            track_b_logs,
            track_b_current_log: TRACK_B_INITIAL_LOG_NUMBER,
            track_b_retired_ranges: Vec::new(),
        };
        store.persist_index()?;
        store.persist_dual_commit_marker()?;
        Ok(store)
    }

    #[inline]
    pub fn default_in_memory() -> Self {
        Self::new_in_memory(QTN_DEFAULT_PEN)
    }

    #[inline]
    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }

    pub fn persist_dual_commit_marker(&self) -> Result<(), String> {
        let Some(ref base) = self.base_dir else {
            return Ok(());
        };
        let marker = PersistedDualTrackCommitMarker {
            track_a_log: self.track_a_current_log,
            track_a_size: self.current_log(MtcCaTrack::TrackAPublicWebPki).tree_size(),
            track_b_log: self.track_b_current_log,
            track_b_size: self.current_log(MtcCaTrack::TrackBSovereignAgent).tree_size(),
        };
        let bytes = cbor2::to_canonical_vec(&marker)
            .map_err(|e| format!("ENCODE_DUAL_COMMIT_MARKER_FAILED: {e}"))?;
        atomic_write_file(&base.join("dual_commit.cbor"), &bytes)
    }

    fn generation_dir(base: &Path, track: MtcCaTrack, log_number: u16) -> PathBuf {
        base.join(track.slug()).join(format!("log-{log_number}"))
    }

    fn persist_index(&self) -> Result<(), String> {
        let Some(ref base) = self.base_dir else {
            return Ok(());
        };
        let idx = PersistedDualTrackIndex {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_active_logs: self.track_a_logs.keys().copied().collect(),
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_b_current_log: self.track_b_current_log,
            track_b_active_logs: self.track_b_logs.keys().copied().collect(),
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
        };
        let bytes = cbor2::to_canonical_vec(&idx)
            .map_err(|e| format!("ENCODE_STORE_INDEX_FAILED: {e}"))?;
        atomic_write_file(&base.join("store_index.cbor"), &bytes)
    }

    pub fn current_log_number(&self, track: MtcCaTrack) -> u16 {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_current_log,
            MtcCaTrack::TrackBSovereignAgent => self.track_b_current_log,
        }
    }

    pub fn log(&self, track: MtcCaTrack, log_number: u16) -> Option<&MtcTiledIssuanceLog> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get(&log_number).map(Arc::as_ref),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get(&log_number).map(Arc::as_ref),
        }
    }

    pub fn log_mut(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
    ) -> Option<&mut MtcTiledIssuanceLog> {
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get_mut(&log_number),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get_mut(&log_number),
        }
    }

    pub fn current_log(&self, track: MtcCaTrack) -> &MtcTiledIssuanceLog {
        let no = self.current_log_number(track);
        self.log(track, no).expect("current MTC log always present")
    }

    pub fn current_log_mut(&mut self, track: MtcCaTrack) -> &mut MtcTiledIssuanceLog {
        let no = self.current_log_number(track);
        self.log_mut(track, no)
            .expect("current MTC log always present")
    }

    pub fn append_to_current_log(
        &mut self,
        track: MtcCaTrack,
        entries: &[MtcLogEntry],
    ) -> Result<(u16, u64, Vec<u64>), String> {
        let log_no = self.current_log_number(track);
        let (first_idx, serials, undo) = self
            .current_log_mut(track)
            .append_entries_reversible(entries)?;
        if let Err(e) = self.persist_dual_commit_marker() {
            if let Some(u) = undo {
                let _ = self.current_log_mut(track).rollback_undo(u);
            }
            return Err(e);
        }
        Ok((log_no, first_idx, serials))
    }

    pub fn append_dual_track_atomic(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>)), String> {
        let (res_a, res_b, _undo) =
            self.append_dual_track_atomic_reversible(track_a_entries, track_b_entries)?;
        Ok((res_a, res_b))
    }

    /// Atomically appends Track A and Track B batches across both memory and disk (`M07`) and
    /// returns an **`O(Δ)`** [`MtcDualTrackUndo`] handle (`R2-MT-01`).
    #[allow(clippy::type_complexity)]
    pub fn append_dual_track_atomic_reversible(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>), MtcDualTrackUndo), String> {
        self.append_dual_inner(track_a_entries, track_b_entries, false)
    }

    /// For QtnStorageEngine only. The caller must journal each entry before
    /// committing QMDB, and checkpoint both tails at each seal or rotation.
    pub fn append_journaled(&mut self, a: &[MtcLogEntry], b: &[MtcLogEntry]) -> Result<(), String> {
        self.append_dual_inner(a, b, true).map(|_| ())
    }

    pub fn checkpoint_journaled_tails(&self) -> Result<(), String> {
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            self.current_log(track)
                .persist_checkpoint_and_compact_wal(0, false)?;
        }
        self.persist_dual_commit_marker()
    }

    #[allow(clippy::type_complexity)]
    fn append_dual_inner(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
        journaled: bool,
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>), MtcDualTrackUndo), String> {
        let log_a_no = self.track_a_current_log;
        let log_b_no = self.track_b_current_log;
        let prep_a = self
            .track_a_logs
            .get(&log_a_no)
            .ok_or("MISSING_ACTIVE_TRACK_A_GENERATION")?
            .prepare_append_batch(track_a_entries)?;
        let prep_b = self
            .track_b_logs
            .get(&log_b_no)
            .ok_or("MISSING_ACTIVE_TRACK_B_GENERATION")?
            .prepare_append_batch(track_b_entries)?;

        let undo_a = self
            .track_a_logs
            .get_mut(&log_a_no)
            .unwrap()
            .apply_prepared_append(prep_a.0, prep_a.1, prep_a.2, prep_a.3, journaled)?;

        let undo_b = match self
            .track_b_logs
            .get_mut(&log_b_no)
            .unwrap()
            .apply_prepared_append(prep_b.0, prep_b.1, prep_b.2, prep_b.3, journaled)
        {
            Ok(u) => u,
            Err(e) => {
                if let Some(ua) = undo_a {
                    let _ = self.track_a_logs.get_mut(&log_a_no).unwrap().rollback_undo(ua);
                }
                return Err(e);
            }
        };

        if !journaled && (undo_a.is_some() || undo_b.is_some()) {
            if let Err(e) = self.persist_dual_commit_marker() {
                if let Some(ub) = undo_b {
                    let _ = self.track_b_logs.get_mut(&log_b_no).unwrap().rollback_undo(ub);
                }
                if let Some(ua) = undo_a {
                    let _ = self.track_a_logs.get_mut(&log_a_no).unwrap().rollback_undo(ua);
                }
                return Err(e);
            }
        }
        Ok((
            (log_a_no, prep_a.0, prep_a.4),
            (log_b_no, prep_b.0, prep_b.4),
            MtcDualTrackUndo {
                track_a: undo_a,
                track_b: undo_b,
            },
        ))
    }

    /// Captures an `O(1)` dual-track undo checkpoint before applying `SystemOp::AppendMtcLogEntry`
    /// (`R2-MT-01`, `R2-MT-02`), working identically on `frontier_only` and full tiled stores.
    pub fn capture_dual_track_undo(&self, touch_a: bool, touch_b: bool) -> MtcDualTrackUndo {
        MtcDualTrackUndo {
            track_a: touch_a
                .then(|| self.current_log(MtcCaTrack::TrackAPublicWebPki).capture_undo()),
            track_b: touch_b
                .then(|| self.current_log(MtcCaTrack::TrackBSovereignAgent).capture_undo()),
        }
    }

    /// Reverts a dual-track append in **`O(Δ)`** time without re-reading existing tiles (`R2-MT-01`).
    pub fn rollback_dual_track_undo(&mut self, undo: MtcDualTrackUndo) -> Result<(), String> {
        let mut first_err: Option<String> = None;
        if let Some(ua) = undo.track_a {
            let log_no = ua.log_number;
            if let Some(log) = self.track_a_logs.get_mut(&log_no) {
                if let Err(e) = log.rollback_undo(ua) {
                    first_err = Some(e);
                }
            } else {
                first_err = Some(format!("MISSING_TRACK_A_UNDO_LOG: {log_no}"));
            }
        }
        if let Some(ub) = undo.track_b {
            let log_no = ub.log_number;
            if let Some(log) = self.track_b_logs.get_mut(&log_no) {
                if let Err(e) = log.rollback_undo(ub) {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            } else if first_err.is_none() {
                first_err = Some(format!("MISSING_TRACK_B_UNDO_LOG: {log_no}"));
            }
        }
        if self.base_dir.is_some() {
            if let Err(e) = self.persist_dual_commit_marker() {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn historical_generations_digest(&self) -> [u8; 32] {
        let has_hist_a = self.track_a_logs.len() > 1 || !self.track_a_retired_ranges.is_empty();
        let has_hist_b = self.track_b_logs.len() > 1 || !self.track_b_retired_ranges.is_empty();
        if !has_hist_a && !has_hist_b {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"QTN-MTC-HIST-GENS-V3|");
        h.update((self.track_a_logs.len().saturating_sub(1) as u32).to_be_bytes());
        for (&no, log) in self.track_a_logs.iter() {
            if no != self.track_a_current_log {
                h.update(no.to_be_bytes());
                h.update(log.tree_size().to_be_bytes());
                h.update(log.root_hash());
            }
        }
        h.update((self.track_a_retired_ranges.len() as u32).to_be_bytes());
        for r in &self.track_a_retired_ranges {
            h.update(r.start_inclusive.to_be_bytes());
            h.update(r.end_inclusive.to_be_bytes());
        }
        h.update((self.track_b_logs.len().saturating_sub(1) as u32).to_be_bytes());
        for (&no, log) in self.track_b_logs.iter() {
            if no != self.track_b_current_log {
                h.update(no.to_be_bytes());
                h.update(log.tree_size().to_be_bytes());
                h.update(log.root_hash());
            }
        }
        h.update((self.track_b_retired_ranges.len() as u32).to_be_bytes());
        for r in &self.track_b_retired_ranges {
            h.update(r.start_inclusive.to_be_bytes());
            h.update(r.end_inclusive.to_be_bytes());
        }
        h.finalize().into()
    }

    pub fn ct_commitment_root(&self) -> [u8; 32] {
        let la = self.current_log(MtcCaTrack::TrackAPublicWebPki);
        let lb = self.current_log(MtcCaTrack::TrackBSovereignAgent);
        let hist = self.historical_generations_digest();
        if self.track_a_current_log == TRACK_A_INITIAL_LOG_NUMBER
            && self.track_b_current_log == TRACK_B_INITIAL_LOG_NUMBER
            && la.tree_size() == 0
            && lb.tree_size() == 0
            && hist == [0u8; 32]
        {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"QTN-MTC-DUAL-TRACK-ROOT-V3|");
        h.update(self.pen.to_be_bytes());
        h.update(self.track_a_current_log.to_be_bytes());
        h.update(la.tree_size().to_be_bytes());
        h.update(la.root_hash());
        h.update(self.track_b_current_log.to_be_bytes());
        h.update(lb.tree_size().to_be_bytes());
        h.update(lb.root_hash());
        if hist != [0u8; 32] {
            h.update(hist);
        }
        h.finalize().into()
    }

    pub fn rotate_to_next_log(&mut self, track: MtcCaTrack) -> Result<u16, String> {
        let cur = self.current_log_number(track);
        let max_no = match track {
            MtcCaTrack::TrackAPublicWebPki => TRACK_A_MAX_LOG_NUMBER,
            MtcCaTrack::TrackBSovereignAgent => TRACK_B_MAX_LOG_NUMBER,
        };
        if cur >= max_no {
            return Err("MTC_LOG_NUMBER_EXHAUSTED_IN_TRACK_PARTITION".into());
        }
        let next = cur + 1;
        let ca_id = track.ca_id(self.pen);
        let was_frontier_only = self.current_log(track).is_frontier_only();
        if self.base_dir.is_some() && !was_frontier_only {
            self.current_log(track)
                .persist_checkpoint_and_compact_wal(0, false)?;
        }
        let dir = if was_frontier_only {
            None
        } else {
            self.base_dir
                .as_ref()
                .map(|b| Self::generation_dir(b, track, next))
        };
        let mut new_log = MtcTiledIssuanceLog::new(ca_id, track, next, dir)?;
        if was_frontier_only {
            new_log = new_log.to_frontier_only_clone();
        }
        match track {
            MtcCaTrack::TrackAPublicWebPki => {
                self.track_a_logs.insert(next, new_log);
                self.track_a_current_log = next;
            }
            MtcCaTrack::TrackBSovereignAgent => {
                self.track_b_logs.insert(next, new_log);
                self.track_b_current_log = next;
            }
        }
        self.persist_index()?;
        self.persist_dual_commit_marker()?;
        Ok(next)
    }

    // The retired index is already durable. Rename first so serving stops
    // immediately. A later sweep retries interrupted physical deletion.
    fn retire_directory(dir: &Path) {
        let retired = dir.with_extension("retired");
        if dir.exists() && fs::rename(dir, &retired).is_err() {
            return;
        }
        if !retired.exists() {
            return;
        }
        // One worker and a bounded set of outstanding paths across all stores.
        // If full, a later sweep retries the already-renamed generation.
        use std::sync::{mpsc, OnceLock};
        static PENDING: Mutex<std::collections::BTreeSet<PathBuf>> =
            Mutex::new(std::collections::BTreeSet::new());
        static WORKER: OnceLock<Option<mpsc::SyncSender<PathBuf>>> = OnceLock::new();
        let worker = WORKER.get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<PathBuf>(64);
            std::thread::Builder::new()
                .name("mtc-prune".into())
                .spawn(move || {
                    while let Ok(path) = rx.recv() {
                        let _ = fs::remove_dir_all(&path);
                        PENDING.lock().unwrap().remove(&path);
                    }
                })
                .ok()
                .map(|_| tx)
        });
        if let Some(tx) = worker {
            let mut pending = PENDING.lock().unwrap();
            if pending.insert(retired.clone()) && tx.try_send(retired.clone()).is_err() {
                pending.remove(&retired);
            }
        }
    }

    fn sweep_retired_directories(&self) {
        let Some(ref base) = self.base_dir else {
            return;
        };
        for (track, ranges) in [
            (MtcCaTrack::TrackAPublicWebPki, &self.track_a_retired_ranges),
            (MtcCaTrack::TrackBSovereignAgent, &self.track_b_retired_ranges),
        ] {
            for r in ranges {
                let no = (r.start_inclusive >> 48) as u16;
                if r.start_inclusive == ((no as u64) << 48)
                    && r.end_inclusive == (((no as u64) << 48) | 0x0000_FFFF_FFFF_FFFF)
                {
                    let dir = Self::generation_dir(base, track, no);
                    Self::retire_directory(&dir);
                }
            }
        }
    }

    pub fn prune_expired_logs(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Vec<u16>, String> {
        let cur_no = self.current_log_number(track);
        let candidates: Vec<u16> = {
            let logs = match track {
                MtcCaTrack::TrackAPublicWebPki => &self.track_a_logs,
                MtcCaTrack::TrackBSovereignAgent => &self.track_b_logs,
            };
            logs.iter()
                .filter_map(|(&no, log)| {
                    (no < cur_no && now_unix > log.max_not_after_unix).then_some(no)
                })
                .collect()
        };
        if candidates.is_empty() {
            self.sweep_retired_directories();
            return Ok(Vec::new());
        }

        let mut dirs_to_unlink = Vec::with_capacity(candidates.len());
        {
            let (logs, retired) = match track {
                MtcCaTrack::TrackAPublicWebPki => {
                    (&mut self.track_a_logs, &mut self.track_a_retired_ranges)
                }
                MtcCaTrack::TrackBSovereignAgent => {
                    (&mut self.track_b_logs, &mut self.track_b_retired_ranges)
                }
            };
            for &no in &candidates {
                let start_s = (no as u64) << 48;
                let end_s = start_s | 0x0000_FFFF_FFFF_FFFF;
                let range = RevokedSerialRange::inclusive(start_s, end_s);
                if !retired.contains(&range) {
                    retired.push(range);
                }
                if let Some(removed) = logs.remove(&no) {
                    if let Some(dir) = removed.log_dir.clone() {
                        dirs_to_unlink.push(dir);
                    }
                }
            }
        }
        self.persist_index()?;

        for dir in dirs_to_unlink {
            Self::retire_directory(&dir);
        }
        Ok(candidates)
    }

    #[inline]
    pub fn is_disk_backed(&self) -> bool {
        self.base_dir.is_some()
    }

    #[inline]
    pub fn is_frontier_only(&self) -> bool {
        self.track_a_logs.values().any(|l| l.is_frontier_only())
            || self.track_b_logs.values().any(|l| l.is_frontier_only())
    }

    /// Returns an `O(1)` (`~4 KiB`) frontier-only mirror of this store with identical
    /// `ct_commitment_root()`, `tree_size()`, and `frontier()`, holding zero entry wires (`R2-MT-02`).
    pub fn to_frontier_only_clone(&self) -> Self {
        Self {
            pen: self.pen,
            base_dir: None,
            track_a_logs: self
                .track_a_logs
                .iter()
                .map(|(&no, l)| (no, l.to_frontier_only_clone()))
                .collect(),
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_b_logs: self
                .track_b_logs
                .iter()
                .map(|(&no, l)| (no, l.to_frontier_only_clone()))
                .collect(),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
        }
    }

    /// Encodes a compact `b"MTFO"` frontier-only snapshot (`O(generations)`, zero entry wires; `R2-MT-02`).
    pub fn to_frontier_only_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Vec<FrontierOnlyGenCbor> {
            map.iter()
                .map(|(&no, log)| FrontierOnlyGenCbor {
                    log_number: no,
                    tree_size: log.frontier.tree_size,
                    frontier_peaks: log.frontier.peaks.to_vec(),
                    max_not_after_unix: log.max_not_after_unix,
                })
                .collect()
        };
        let snap = FrontierOnlyDualTrackStoreCbor {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs),
        };
        let body = cbor2::to_canonical_vec(&snap)
            .map_err(|e| format!("ENCODE_MTC_FRONTIER_ONLY: {e}"))?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(b"MTFO");
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decodes a `b"MTFO"` frontier-only snapshot if `bytes` starts with `b"MTFO"` (`R2-MT-02`).
    pub fn from_frontier_only_bytes(bytes: &[u8]) -> Result<Option<Self>, String> {
        if !bytes.starts_with(b"MTFO") {
            return Ok(None);
        }
        let snap: FrontierOnlyDualTrackStoreCbor = cbor2::from_slice(&bytes[4..])
            .map_err(|e| format!("DECODE_MTC_FRONTIER_ONLY: {e}"))?;
        let restore_gens = |track: MtcCaTrack,
                            gens: Vec<FrontierOnlyGenCbor>,
                            cur_no: u16|
         -> Result<Generations, String> {
            let ca_id = track.ca_id(snap.pen);
            let mut out = Generations::default();
            for g in gens {
                if !track.allows_log_number(g.log_number) || g.frontier_peaks.len() != 48 {
                    return Err("INVALID_FRONTIER_ONLY_GEN".into());
                }
                let mut peaks = [ByteArray::new([0u8; 32]); 48];
                for (i, p) in g.frontier_peaks.into_iter().enumerate() {
                    peaks[i] = p;
                }
                out.insert(
                    g.log_number,
                    MtcTiledIssuanceLog {
                        ca_id: ca_id.clone(),
                        track,
                        log_number: g.log_number,
                        frontier: MtcSingleLogFrontier {
                            log_number: g.log_number,
                            tree_size: g.tree_size,
                            peaks,
                        },
                        tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
                        tail_entries: Vec::new(),
                        mem_hash_tiles: Default::default(),
                        mem_entry_tiles: Default::default(),
                        disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
                        fsync_ops: Arc::new(AtomicU64::new(0)),
                        max_not_after_unix: g.max_not_after_unix,
                        latest_checkpoint: None,
                        checkpoint_bodies: Default::default(),
                        landmarks_body: Default::default(),
                        append_file: Default::default(),
                        recent_checkpoints: Vec::new(),
                        landmarks: Arc::new(MtcLandmarkBundle::new(g.log_number)),
                        log_dir: None,
                        frontier_only: true,
                    },
                );
            }
            if !out.contains_key(&cur_no) {
                return Err("FRONTIER_ONLY_MISSING_CURRENT_GEN".into());
            }
            Ok(out)
        };
        Ok(Some(Self {
            pen: snap.pen,
            base_dir: None,
            track_a_logs: restore_gens(
                MtcCaTrack::TrackAPublicWebPki,
                snap.track_a_generations,
                snap.track_a_current_log,
            )?,
            track_a_current_log: snap.track_a_current_log,
            track_a_retired_ranges: snap.track_a_retired_ranges,
            track_b_logs: restore_gens(
                MtcCaTrack::TrackBSovereignAgent,
                snap.track_b_generations,
                snap.track_b_current_log,
            )?,
            track_b_current_log: snap.track_b_current_log,
            track_b_retired_ranges: snap.track_b_retired_ranges,
        }))
    }

    /// Inspects a `b"MTDA"` disk-anchor payload without requiring a tile directory, returning
    /// `(track_a_current_log, track_b_current_log, track_a_retired, track_b_retired)` so in-memory
    /// journal replay can skip pruned generations and align rotations before applying metadata (`M08`).
    #[allow(clippy::type_complexity)]
    pub fn inspect_disk_anchor_layout(
        anchor_bytes: &[u8],
    ) -> Result<Option<(u16, u16, Vec<RevokedSerialRange>, Vec<RevokedSerialRange>)>, String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(None);
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        Ok(Some((
            anchor.track_a_current_log,
            anchor.track_b_current_log,
            anchor.track_a_retired_ranges,
            anchor.track_b_retired_ranges,
        )))
    }

    /// Removes a retired/pruned log generation in memory (used during journal replay when an
    /// in-memory store skips previously pruned generations; `M08`).
    pub fn drop_retired_generation_in_memory(
        &mut self,
        track: MtcCaTrack,
        log_number: u16,
        range: RevokedSerialRange,
    ) {
        let (logs, retired) = match track {
            MtcCaTrack::TrackAPublicWebPki => {
                (&mut self.track_a_logs, &mut self.track_a_retired_ranges)
            }
            MtcCaTrack::TrackBSovereignAgent => {
                (&mut self.track_b_logs, &mut self.track_b_retired_ranges)
            }
        };
        logs.remove(&log_number);
        if !retired.contains(&range) {
            retired.push(range);
        }
    }

    /// Exports an `O(1)` lightweight disk-anchor reference (`< 1 KiB`, zero entry wires) when this
    /// dual-track store is backed by an on-disk `mtc_tiles` directory (`MT-02`).
    pub fn to_disk_anchor_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Vec<DiskGenerationAnchorCbor> {
            map.iter()
                .map(|(&no, log)| DiskGenerationAnchorCbor {
                    log_number: no,
                    tree_size: log.tree_size(),
                    root_hash: ByteArray::new(log.root_hash()),
                    max_not_after_unix: log.max_not_after_unix,
                    latest_checkpoint: log.latest_checkpoint.clone(),
                    landmarks: (*log.landmarks).clone(),
                    recent_checkpoints: log
                        .recent_checkpoints
                        .iter()
                        .map(|cp| (**cp).clone())
                        .collect(),
                })
                .collect()
        };
        let anchor = DiskDualTrackStoreAnchorCbor {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs),
        };
        let body = cbor2::to_canonical_vec(&anchor)
            .map_err(|e| format!("ENCODE_MTC_DISK_ANCHOR: {e}"))?;
        let mut out = Vec::with_capacity(4 + body.len());
        out.extend_from_slice(b"MTDA");
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Opens `base_dir` in `O(log N + Δ_wal)` and reconciles any crash-tail entries / checkpoints
    /// against `anchor_bytes` if `anchor_bytes` is a `b"MTDA"` disk-anchor reference (`MT-02`).
    /// Returns `Ok(None)` if `anchor_bytes` is a portable in-memory snapshot instead.
    pub fn open_and_reconcile_disk_anchor(
        base_dir: PathBuf,
        anchor_bytes: &[u8],
    ) -> Result<Option<Self>, String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(None);
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        let mut store = Self::open_or_init(base_dir, anchor.pen)?;
        store.apply_disk_anchor_reconcile(anchor, true)?;
        Ok(Some(store))
    }

    /// Re-applies checkpoint / landmark / retired-range metadata from a `b"MTDA"` disk anchor
    /// onto an already-replayed disk store (`MT-02`).
    pub fn apply_disk_anchor_meta(&mut self, anchor_bytes: &[u8]) -> Result<(), String> {
        if !anchor_bytes.starts_with(b"MTDA") {
            return Ok(());
        }
        let anchor: DiskDualTrackStoreAnchorCbor = cbor2::from_slice(&anchor_bytes[4..])
            .map_err(|e| format!("DECODE_MTC_DISK_ANCHOR: {e}"))?;
        self.apply_disk_anchor_reconcile(anchor, false)
    }

    fn apply_disk_anchor_reconcile(
        &mut self,
        anchor: DiskDualTrackStoreAnchorCbor,
        allow_truncate: bool,
    ) -> Result<(), String> {
        if anchor.pen != self.pen {
            return Err("MTC_DISK_ANCHOR_PEN_MISMATCH".into());
        }
        self.track_a_current_log = anchor.track_a_current_log;
        self.track_a_retired_ranges = anchor.track_a_retired_ranges;
        self.track_b_current_log = anchor.track_b_current_log;
        self.track_b_retired_ranges = anchor.track_b_retired_ranges;

        for (track, gens) in [
            (MtcCaTrack::TrackAPublicWebPki, anchor.track_a_generations),
            (MtcCaTrack::TrackBSovereignAgent, anchor.track_b_generations),
        ] {
            let map = match track {
                MtcCaTrack::TrackAPublicWebPki => &mut self.track_a_logs,
                MtcCaTrack::TrackBSovereignAgent => &mut self.track_b_logs,
            };
            for g in gens {
                let Some(log) = map.get_mut(&g.log_number) else {
                    return Err(format!(
                        "MTC_DISK_ANCHOR_MISSING_ON_DISK_GENERATION: track={} log={}",
                        track.slug(),
                        g.log_number
                    ));
                };
                if log.tree_size() > g.tree_size {
                    if !allow_truncate {
                        return Err("MTC_DISK_ANCHOR_UNEXPECTED_EXTRA_ENTRIES".into());
                    }
                    // Crash occurred after `mtc_tiles/append.wal` flush before `state.cbor`/`gateway.wal`:
                    // roll back uncommitted tail entries before replaying `gateway.wal`.
                    if log.landmarks.latest_tree_size() > g.tree_size {
                        log.landmarks = Arc::new(g.landmarks.clone());
                    }
                    log.truncate_to_size(g.tree_size)?;
                } else if log.tree_size() < g.tree_size {
                    return Err(format!(
                        "MTC_DISK_ANCHOR_TRUNCATED_ON_DISK_GENERATION: expected {}, found {}",
                        g.tree_size,
                        log.tree_size()
                    ));
                }
                if log.root_hash() != *g.root_hash {
                    return Err("MTC_DISK_ANCHOR_ROOT_HASH_MISMATCH".into());
                }
                log.max_not_after_unix = g.max_not_after_unix.max(log.max_not_after_unix);
                log.latest_checkpoint = g.latest_checkpoint;
                log.checkpoint_bodies = Default::default();
                log.landmarks_body = Default::default();
                log.recent_checkpoints = g.recent_checkpoints.into_iter().map(Arc::new).collect();
                log.landmarks = Arc::new(g.landmarks);
                log.validate_landmarks_and_checkpoint_integrity()?;
                if log.log_dir.is_some() {
                    log.persist_checkpoint_and_compact_wal(0, false)?;
                }
            }
        }
        self.persist_index()?;
        self.persist_dual_commit_marker()?;
        Ok(())
    }

    pub fn to_portable_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &Generations| -> Result<Vec<PortableGenerationSnapshot>, String> {
            let mut out = Vec::with_capacity(map.len());
            for (&no, log) in map.iter() {
                let all_wires = log.collect_all_entry_wires_up_to(log.tree_size())?;
                out.push(PortableGenerationSnapshot {
                    log_number: no,
                    encoded_entries: all_wires.into_iter().map(ByteBuf::from).collect(),
                    max_not_after_unix: log.max_not_after_unix,
                    latest_checkpoint: log.latest_checkpoint.clone(),
                    landmarks: (*log.landmarks).clone(),
                    recent_checkpoints: log
                        .recent_checkpoints
                        .iter()
                        .map(|cp| (**cp).clone())
                        .collect(),
                });
            }
            Ok(out)
        };
        let snap = PortableDualTrackStoreSnapshot {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs)?,
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs)?,
        };
        cbor2::to_canonical_vec(&snap).map_err(|e| format!("ENCODE_MTC_STORE_SNAPSHOT: {e}"))
    }

    pub fn from_portable_snapshot_bytes(bytes: &[u8]) -> Result<Self, String> {
        let snap: PortableDualTrackStoreSnapshot =
            cbor2::from_slice(bytes).map_err(|e| format!("DECODE_MTC_STORE_SNAPSHOT: {e}"))?;
        if !MtcCaTrack::TrackAPublicWebPki.allows_log_number(snap.track_a_current_log)
            || !MtcCaTrack::TrackBSovereignAgent.allows_log_number(snap.track_b_current_log)
        {
            return Err("MTC_STORE_SNAPSHOT_INVALID_CURRENT_LOG_PARTITION".into());
        }
        let restore_gens = |track: MtcCaTrack,
                            gens: Vec<PortableGenerationSnapshot>,
                            current_no: u16|
         -> Result<Generations, String> {
            let ca_id = track.ca_id(snap.pen);
            let mut out = Generations::default();
            for g in gens {
                if !track.allows_log_number(g.log_number) || out.contains_key(&g.log_number) {
                    return Err("MTC_STORE_SNAPSHOT_INVALID_OR_DUPLICATE_GENERATION".into());
                }
                let mut log = MtcTiledIssuanceLog::new(ca_id.clone(), track, g.log_number, None)?;
                let mut wires = Vec::with_capacity(g.encoded_entries.len());
                let mut leaves = Vec::with_capacity(g.encoded_entries.len());
                let mut recomputed_max_na = 0u64;
                for raw in g.encoded_entries {
                    let v = raw.into_vec();
                    let entry = MtcLogEntry::decode(&v)?;
                    if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                        if tbs.issuer_ca_id()? != ca_id {
                            return Err("MTC_STORE_SNAPSHOT_ENTRY_CA_ID_MISMATCH".into());
                        }
                        let (_, na) = tbs.validity_unix()?;
                        recomputed_max_na = recomputed_max_na.max(na);
                    }
                    leaves.push(mtc_leaf_hash(&v));
                    wires.push(v);
                }
                if !wires.is_empty() {
                    let _ = log.ingest_validated_batch_in_memory(
                        &wires,
                        &leaves,
                        g.max_not_after_unix.max(recomputed_max_na),
                        false,
                    )?;
                } else {
                    log.max_not_after_unix = g.max_not_after_unix;
                }
                log.latest_checkpoint = g.latest_checkpoint;
                log.checkpoint_bodies = Default::default();
                log.landmarks_body = Default::default();
                log.recent_checkpoints = g.recent_checkpoints.into_iter().map(Arc::new).collect();
                log.landmarks = Arc::new(g.landmarks);
                log.validate_landmarks_and_checkpoint_integrity()?;
                out.insert(g.log_number, log);
            }
            if !out.contains_key(&current_no) {
                return Err("MTC_STORE_SNAPSHOT_MISSING_CURRENT_GENERATION".into());
            }
            Ok(out)
        };
        let track_a_logs = restore_gens(
            MtcCaTrack::TrackAPublicWebPki,
            snap.track_a_generations,
            snap.track_a_current_log,
        )?;
        let track_b_logs = restore_gens(
            MtcCaTrack::TrackBSovereignAgent,
            snap.track_b_generations,
            snap.track_b_current_log,
        )?;
        Ok(Self {
            pen: snap.pen,
            base_dir: None,
            track_a_logs,
            track_a_current_log: snap.track_a_current_log,
            track_a_retired_ranges: snap.track_a_retired_ranges,
            track_b_logs,
            track_b_current_log: snap.track_b_current_log,
            track_b_retired_ranges: snap.track_b_retired_ranges,
        })
    }

    pub fn frontier(&self) -> MtcDualTrackFrontier {
        MtcDualTrackFrontier {
            pen: self.pen,
            track_a: self.current_log(MtcCaTrack::TrackAPublicWebPki).frontier(),
            track_b: self.current_log(MtcCaTrack::TrackBSovereignAgent).frontier(),
            historical_generations_digest: self.historical_generations_digest(),
        }
    }

    #[inline]
    pub fn total_active_entries(&self) -> u64 {
        self.current_log(MtcCaTrack::TrackAPublicWebPki).tree_size()
            + self.current_log(MtcCaTrack::TrackBSovereignAgent).tree_size()
    }
}

#[derive(Clone, Debug, Cbor)]
struct FrontierOnlyGenCbor {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    tree_size: u64,
    #[cbor(key = 3)]
    frontier_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 4)]
    max_not_after_unix: u64,
}

#[derive(Clone, Debug, Cbor)]
struct FrontierOnlyDualTrackStoreCbor {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<FrontierOnlyGenCbor>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<FrontierOnlyGenCbor>,
}

#[derive(Clone, Debug, Cbor)]
struct DiskGenerationAnchorCbor {
    #[cbor(key = 1)]
    log_number: u16,
    #[cbor(key = 2)]
    tree_size: u64,
    #[cbor(key = 3)]
    root_hash: ByteArray<32>,
    #[cbor(key = 4)]
    max_not_after_unix: u64,
    #[cbor(key = 5)]
    latest_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 6)]
    landmarks: MtcLandmarkBundle,
    #[cbor(key = 7)]
    #[serde(default)]
    recent_checkpoints: Vec<MtcCheckpoint>,
}

#[derive(Clone, Debug, Cbor)]
struct DiskDualTrackStoreAnchorCbor {
    #[cbor(key = 1)]
    pen: u64,
    #[cbor(key = 2)]
    track_a_current_log: u16,
    #[cbor(key = 3)]
    track_a_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 4)]
    track_a_generations: Vec<DiskGenerationAnchorCbor>,
    #[cbor(key = 5)]
    track_b_current_log: u16,
    #[cbor(key = 6)]
    track_b_retired_ranges: Vec<RevokedSerialRange>,
    #[cbor(key = 7)]
    track_b_generations: Vec<DiskGenerationAnchorCbor>,
}

/// Compact `Copy` (`1,546 B`) RFC 9162 binary-carry peak accumulator for one MTC issuance log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtcSingleLogFrontier {
    pub log_number: u16,
    pub tree_size: u64,
    pub peaks: [ByteArray<32>; 48],
}

impl MtcSingleLogFrontier {
    pub const fn new(log_number: u16) -> Self {
        Self {
            log_number,
            tree_size: 0,
            peaks: [ByteArray::new([0u8; 32]); 48],
        }
    }

    pub fn append_leaf_hash(&mut self, leaf_hash: [u8; 32]) -> Result<(u16, u64, u64), String> {
        if self.tree_size >= MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        let index = self.tree_size;
        let serial = encode_mtc_serial(self.log_number, index)?;
        let mut cur = leaf_hash;
        let mut m = self.tree_size;
        let mut h = 0usize;
        while (m & 1) == 1 {
            cur = mtc_node_hash(&self.peaks[h], &cur);
            self.peaks[h] = ByteArray::new([0u8; 32]);
            m >>= 1;
            h += 1;
        }
        self.peaks[h] = ByteArray::new(cur);
        self.tree_size += 1;
        Ok((self.log_number, index, serial))
    }

    pub fn append_entry(
        &mut self,
        expected_ca_id: &TrustAnchorId,
        entry: &MtcLogEntry,
    ) -> Result<(u16, u64, u64), String> {
        if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
            if &tbs.issuer_ca_id()? != expected_ca_id {
                return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
            }
        }
        let wire = entry.encode()?;
        self.append_leaf_hash(mtc_leaf_hash(&wire))
    }

    pub fn root_hash(&self) -> [u8; 32] {
        if self.tree_size == 0 {
            return EMPTY_TREE_SHA256;
        }
        let mut acc: Option<[u8; 32]> = None;
        let mut mask = self.tree_size;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            let peak = *self.peaks[h];
            acc = Some(match acc {
                None => peak,
                Some(right) => mtc_node_hash(&peak, &right),
            });
            mask &= mask - 1;
        }
        acc.unwrap_or(EMPTY_TREE_SHA256)
    }

    /// Exports the `popcount(self.tree_size)` active peak hashes in ascending bit-height order.
    pub fn active_peaks(&self) -> Vec<ByteArray<32>> {
        let mut out = Vec::with_capacity(self.tree_size.count_ones() as usize);
        let mut mask = self.tree_size;
        while mask != 0 {
            let h = mask.trailing_zeros() as usize;
            out.push(self.peaks[h]);
            mask &= mask - 1;
        }
        out
    }

    /// Reconstructs a frontier at `tree_size` from its `popcount(tree_size)` ascending active peaks.
    pub fn from_active_peaks(
        log_number: u16,
        tree_size: u64,
        active_peaks: &[ByteArray<32>],
    ) -> Result<Self, String> {
        if tree_size > MTC_MAX_TREE_SIZE {
            return Err("MTC_LOG_EXCEEDS_UINT48_CAPACITY".into());
        }
        if active_peaks.len() != tree_size.count_ones() as usize {
            return Err("MTC_FRONTIER_ACTIVE_PEAKS_COUNT_MISMATCH".into());
        }
        let mut peaks = [ByteArray::new([0u8; 32]); 48];
        let mut mask = tree_size;
        for &p in active_peaks {
            let h = mask.trailing_zeros() as usize;
            if h >= peaks.len() {
                return Err("MTC_FRONTIER_PEAK_HEIGHT_OUT_OF_RANGE".into());
            }
            peaks[h] = p;
            mask &= mask - 1;
        }
        Ok(Self {
            log_number,
            tree_size,
            peaks,
        })
    }
}

/// Compact `Copy` (`3,104 B`) Dual-Track (`Track A <PEN>.1` + `Track B <PEN>.2`) speculative frontier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtcDualTrackFrontier {
    pub pen: u64,
    pub track_a: MtcSingleLogFrontier,
    pub track_b: MtcSingleLogFrontier,
    pub historical_generations_digest: [u8; 32],
}

impl MtcDualTrackFrontier {
    pub const fn new(pen: u64) -> Self {
        Self {
            pen,
            track_a: MtcSingleLogFrontier::new(TRACK_A_INITIAL_LOG_NUMBER),
            track_b: MtcSingleLogFrontier::new(TRACK_B_INITIAL_LOG_NUMBER),
            historical_generations_digest: [0u8; 32],
        }
    }

    #[inline]
    pub const fn default_qtn() -> Self {
        Self::new(QTN_DEFAULT_PEN)
    }

    #[inline]
    pub const fn total_leaves(&self) -> u64 {
        self.track_a.tree_size + self.track_b.tree_size
    }

    pub fn append_entry(
        &mut self,
        track: MtcCaTrack,
        entry: &MtcLogEntry,
    ) -> Result<(u16, u64, u64), String> {
        let ca_id = track.ca_id(self.pen);
        match track {
            MtcCaTrack::TrackAPublicWebPki => self.track_a.append_entry(&ca_id, entry),
            MtcCaTrack::TrackBSovereignAgent => self.track_b.append_entry(&ca_id, entry),
        }
    }

    pub fn ct_commitment_root(&self) -> [u8; 32] {
        if self.track_a.log_number == TRACK_A_INITIAL_LOG_NUMBER
            && self.track_b.log_number == TRACK_B_INITIAL_LOG_NUMBER
            && self.track_a.tree_size == 0
            && self.track_b.tree_size == 0
            && self.historical_generations_digest == [0u8; 32]
        {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"QTN-MTC-DUAL-TRACK-ROOT-V3|");
        h.update(self.pen.to_be_bytes());
        h.update(self.track_a.log_number.to_be_bytes());
        h.update(self.track_a.tree_size.to_be_bytes());
        h.update(self.track_a.root_hash());
        h.update(self.track_b.log_number.to_be_bytes());
        h.update(self.track_b.tree_size.to_be_bytes());
        h.update(self.track_b.root_hash());
        if self.historical_generations_digest != [0u8; 32] {
            h.update(self.historical_generations_digest);
        }
        h.finalize().into()
    }
}

/// Computes the canonical RFC 9162 leaf hash for finalized L1 block header `simplex_digest`
/// (`mtc_leaf_hash(b"QTN-L1-HDR|" || simplex_digest)`, `RFC-004` §3.2).
#[inline]
pub fn l1_header_leaf_hash(simplex_digest: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 11 + 32];
    preimage[..11].copy_from_slice(b"QTN-L1-HDR|");
    preimage[11..].copy_from_slice(simplex_digest);
    mtc_leaf_hash(&preimage)
}

/// Unified height-8 (`8,192 B` immutable tile) RFC 9162 L1 Block Header Transparency Log
/// (`RFC-004` §3.1, replacing `BlockMmb` across `qtn-core`, `qtn-node`, and `qtn-cli`).
///
/// Every finalized block `height >= 1` occupies 0-based leaf index `leaf_idx = height - 1` with
/// leaf hash [`l1_header_leaf_hash`]`(&simplex_digest)`. Thus `SimplexHeader(height).parent_header_log_root`
/// equals `MTH(D[0:height-1])`, and any descendant block `H + k` (`k >= 1`) or Landmark `L`
/// directly authenticates `SimplexHeader(H)` via a single `< 640 B` RFC 9162 inclusion proof.
#[derive(Clone, Debug)]
pub struct L1HeaderTiledLog {
    frontier: MtcSingleLogFrontier,
    tail_hash_tiles: [Vec<[u8; 32]>; 7],
    mem_hash_tiles: [Vec<Arc<[[u8; 32]; MTC_TILE_WIDTH]>>; 7],
    tile_dir: Option<PathBuf>,
    disk_cache: Arc<Mutex<BoundedTileLruCache>>,
    fsync_ops: Arc<AtomicU64>,
}

#[derive(Cbor)]
struct SealedHeaderFrontier {
    #[cbor(key = 1)]
    size: u64,
    #[cbor(key = 2)]
    peaks: Vec<ByteArray<32>>,
}

impl Default for L1HeaderTiledLog {
    fn default() -> Self {
        Self::new_in_memory()
    }
}

impl L1HeaderTiledLog {
    pub fn new_in_memory() -> Self {
        Self {
            frontier: MtcSingleLogFrontier::new(1),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            mem_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tile_dir: None,
            disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
            fsync_ops: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_tile_dir(tile_dir: Option<PathBuf>) -> Result<Self, String> {
        if let Some(ref dir) = tile_dir {
            fs::create_dir_all(dir)
                .map_err(|e| format!("CREATE_L1_HEADER_TILE_DIR_FAILED: {e}"))?;
        }
        Ok(Self {
            frontier: MtcSingleLogFrontier::new(1),
            tail_hash_tiles: core::array::from_fn(|_| Vec::new()),
            mem_hash_tiles: core::array::from_fn(|_| Vec::new()),
            tile_dir,
            disk_cache: Arc::new(Mutex::new(BoundedTileLruCache::default())),
            fsync_ops: Arc::new(AtomicU64::new(0)),
        })
    }

    #[inline]
    pub const fn tree_size(&self) -> u64 {
        self.frontier.tree_size
    }

    #[inline]
    pub const fn frontier(&self) -> MtcSingleLogFrontier {
        self.frontier
    }

    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.frontier.root_hash()
    }

    /// Persist an optional acceleration hint only. Higher-level partial tiles
    /// are needed to serve historical paths after restart, even at a leaf seal.
    /// Keep them out of the compact frontier and validate them against its peaks.
    pub fn save_sealed_frontier(&self) -> Result<(), String> {
        let Some(dir) = &self.tile_dir else {
            return Ok(());
        };
        let size = self.tree_size();
        if size == 0 || !size.is_multiple_of(MTC_TILE_WIDTH as u64) {
            return Ok(());
        }
        let mut tails = Vec::new();
        for tile in &self.tail_hash_tiles[1..] {
            tails.extend_from_slice(tile.as_flattened());
        }
        let bytes = cbor2::to_canonical_vec(&SealedHeaderFrontier {
            size,
            peaks: self.frontier.active_peaks(),
        })
        .map_err(|e| e.to_string())?;
        // A crash between renames is harmless. Both files are disposable.
        for (name, data) in [("frontier.tails", tails), ("frontier.cbor", bytes)] {
            let tmp = dir.join(format!("{name}.tmp"));
            fs::write(&tmp, data)
                .and_then(|_| fs::rename(tmp, dir.join(name)))
                .map_err(|e| format!("save L1 frontier: {e}"))?;
        }
        Ok(())
    }

    /// Load only a sealed prefix. Callers must compare the replayed root to
    /// an independently persisted commit anchor before exposing any data.
    pub fn load_sealed_frontier(&mut self, limit: u64) -> Option<u64> {
        let dir = self.tile_dir.as_ref()?;
        let path = dir.join("frontier.cbor");
        if path.metadata().ok()?.len() > 2560 {
            return None;
        }
        let SealedHeaderFrontier { size, peaks } = cbor2::from_slice(&fs::read(path).ok()?).ok()?;
        if size == 0 || size > limit || !size.is_multiple_of(MTC_TILE_WIDTH as u64) {
            return None;
        }
        let frontier = MtcSingleLogFrontier::from_active_peaks(1, size, &peaks).ok()?;
        let path = dir.join("frontier.tails");
        if path.metadata().ok()?.len() > 6 * MTC_FULL_TILE_BYTES as u64 {
            return None;
        }
        let bytes = fs::read(path).ok()?;
        let (chunks, remainder) = bytes.as_chunks::<32>();
        let mut chunks = chunks.iter();
        if !remainder.is_empty() {
            return None;
        }
        let mut tails: [Vec<[u8; 32]>; 7] = Default::default();
        for (level, tile) in tails.iter_mut().enumerate().skip(1) {
            let offset = level * MTC_TILE_HEIGHT;
            let width = ((size >> offset) & 255) as usize;
            for _ in 0..width {
                tile.push(*chunks.next()?);
            }
            let mut end = width;
            while end != 0 {
                let bit = end.trailing_zeros() as usize;
                let start = end - (1 << bit);
                if fold_power_of_two_hashes(&tile[start..end])
                    != **frontier.peaks.get(offset + bit)?
                {
                    return None;
                }
                end = start;
            }
        }
        if chunks.next().is_some() {
            return None;
        }
        self.frontier = frontier;
        self.tail_hash_tiles = tails;
        Some(size)
    }

    /// Appends a finalized block header's `simplex_digest` at `leaf_idx = self.tree_size()`,
    /// sealing immutable `8,192 B` height-8 tiles whenever a `256`-entry boundary is crossed.
    pub fn append_header_digest(&mut self, simplex_digest: &[u8; 32]) -> Result<u64, String> {
        self.append_raw_leaf_hash(l1_header_leaf_hash(simplex_digest))
    }

    /// Appends a batch of finalized block `simplex_digest`s sequentially.
    pub fn append_header_digests(&mut self, digests: &[[u8; 32]]) -> Result<(), String> {
        for d in digests {
            self.append_header_digest(d)?;
        }
        Ok(())
    }

    pub fn append_raw_leaf_hash(&mut self, leaf_h: [u8; 32]) -> Result<u64, String> {
        let prev_size = self.frontier.tree_size;
        let _ = self.frontier.append_leaf_hash(leaf_h)?;
        let is_disk = self.tile_dir.is_some();

        self.tail_hash_tiles[0].push(leaf_h);
        let mut lvl = 0usize;
        while self.tail_hash_tiles[lvl].len() == MTC_TILE_WIDTH {
            let total_before_seal = (prev_size + 1) >> (lvl * MTC_TILE_HEIGHT);
            let t_idx = (total_before_seal / (MTC_TILE_WIDTH as u64)) - 1;
            let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
            arr.copy_from_slice(&self.tail_hash_tiles[lvl]);
            self.tail_hash_tiles[lvl].clear();
            let parent_h = fold_power_of_two_hashes(&arr);
            let arc_tile = Arc::new(arr);
            if let Some(ref dir) = self.tile_dir {
                let rel = format_c2sp_hash_tile_path(lvl as u8, t_idx, None);
                let path = dir.join(&rel);
                if !path.exists() {
                    let mut bytes = Vec::with_capacity(MTC_FULL_TILE_BYTES);
                    for h in arc_tile.iter() {
                        bytes.extend_from_slice(h);
                    }
                    write_immutable_tile_no_dir_sync(&path, &bytes, &self.fsync_ops)?;
                }
                cleanup_sealed_partial_dir(dir, &rel);
                self.disk_cache
                    .lock()
                    .unwrap()
                    .insert_hash_tile(lvl as u8, t_idx, Arc::clone(&arc_tile));
            }
            if !is_disk {
                self.mem_hash_tiles[lvl].push(arc_tile);
            }
            if lvl + 1 < 7 {
                self.tail_hash_tiles[lvl + 1].push(parent_h);
                lvl += 1;
            } else {
                break;
            }
        }
        Ok(prev_size)
    }

    fn load_sealed_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
    ) -> Result<Arc<[[u8; 32]; MTC_TILE_WIDTH]>, String> {
        let lvl = tile_level as usize;
        if self.tile_dir.is_none() {
            return self
                .mem_hash_tiles
                .get(lvl)
                .and_then(|v| v.get(tile_index as usize))
                .cloned()
                .ok_or_else(|| "L1_HDR_MEM_TILE_OUT_OF_BOUNDS".to_string());
        }
        if let Some(hit) = self
            .disk_cache
            .lock()
            .unwrap()
            .get_hash_tile(tile_level, tile_index)
        {
            return Ok(hit);
        }
        let dir = self.tile_dir.as_ref().unwrap();
        let rel = format_c2sp_hash_tile_path(tile_level, tile_index, None);
        let raw = fs::read(dir.join(rel)).map_err(|e| format!("READ_L1_HDR_SEALED_TILE: {e}"))?;
        if raw.len() != MTC_FULL_TILE_BYTES {
            return Err("CORRUPT_L1_HDR_SEALED_TILE_LEN".into());
        }
        let mut arr = [[0u8; 32]; MTC_TILE_WIDTH];
        for (i, chunk) in raw.chunks_exact(32).enumerate() {
            arr[i].copy_from_slice(chunk);
        }
        let arc = Arc::new(arr);
        self.disk_cache
            .lock()
            .unwrap()
            .insert_hash_tile(tile_level, tile_index, Arc::clone(&arc));
        Ok(arc)
    }

    fn aligned_power_of_two_node_hash(&self, h: usize, node_idx: u64) -> Result<[u8; 32], String> {
        let lvl = h / MTC_TILE_HEIGHT;
        let intra_h = h % MTC_TILE_HEIGHT;
        if lvl > 6 {
            return Err("SUBTREE_HEIGHT_EXCEEDS_UINT48".into());
        }
        let span = 1usize << intra_h;
        let base_idx = node_idx << intra_h;
        let tile_idx = base_idx / (MTC_TILE_WIDTH as u64);
        let offset = (base_idx % (MTC_TILE_WIDTH as u64)) as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_idx < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(lvl as u8, tile_idx)?;
            Ok(fold_power_of_two_hashes(&tile[offset..offset + span]))
        } else if tile_idx == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(offset..offset + span)
                .ok_or("L1_HDR_TAIL_HASH_SLICE_OUT_OF_BOUNDS")?;
            Ok(fold_power_of_two_hashes(slice))
        } else {
            Err("L1_HDR_SUBTREE_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Computes historical snapshot root `MTH(D[0:snapshot_size])` for any `snapshot_size <= self.tree_size()`
    /// in **`O(log(snapshot_size))`**.
    pub fn historical_root(&self, snapshot_size: u64) -> Result<[u8; 32], String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_SNAPSHOT_OUT_OF_RANGE: snapshot {snapshot_size} > tree_size {}",
                self.tree_size()
            ));
        }
        if snapshot_size == self.tree_size() {
            return Ok(self.root_hash());
        }
        self.range_hash_internal(0, snapshot_size)
    }

    fn range_hash_internal(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let size = end - start;
        if size == 0 {
            return Ok(EMPTY_TREE_SHA256);
        }
        if size.is_power_of_two() {
            let h = size.trailing_zeros() as usize;
            return self.aligned_power_of_two_node_hash(h, start >> h);
        }
        let h = (63 - (size - 1).leading_zeros()) as usize;
        let k = 1u64 << h;
        let left = self.aligned_power_of_two_node_hash(h, start >> h)?;
        let right = self.range_hash_internal(start + k, end)?;
        Ok(mtc_node_hash(&left, &right))
    }

    /// Builds an RFC 9162 inclusion proof (`<= 48 * 32 B`, `< 640 B` for `<= 10^6` blocks) for
    /// 0-based `leaf_idx` against any historical tree snapshot `snapshot_size` (`leaf_idx < snapshot_size <= self.tree_size()`).
    /// Verifies directly with [`super::subtree::evaluate_subtree_inclusion_proof`]`(0, snapshot_size, leaf_idx, &proof, leaf_hash)`.
    pub fn build_inclusion_proof_at_size(
        &self,
        snapshot_size: u64,
        leaf_idx: u64,
    ) -> Result<Vec<u8>, String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_INCLUSION_SNAPSHOT_EXCEEDS_TREE: {snapshot_size} > {}",
                self.tree_size()
            ));
        }
        if leaf_idx >= snapshot_size {
            return Err(format!(
                "L1_HDR_LEAF_OUT_OF_RANGE: leaf_idx {leaf_idx} >= snapshot_size {snapshot_size}"
            ));
        }
        let mut out = Vec::with_capacity(24 * 32);
        self.append_inclusion_range(0, snapshot_size, leaf_idx, &mut out)?;
        Ok(out)
    }

    fn append_inclusion_range(
        &self,
        start: u64,
        end: u64,
        index: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        let size = end - start;
        if size <= 1 {
            return Ok(());
        }
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        let split = start + k;
        if index < split {
            self.append_inclusion_range(start, split, index, out)?;
            out.extend_from_slice(&self.range_hash_internal(split, end)?);
        } else {
            self.append_inclusion_range(split, end, index, out)?;
            out.extend_from_slice(&self.range_hash_internal(start, split)?);
        }
        Ok(())
    }

    /// Builds an RFC 9162 consistency proof (`SUBTREE_PROOF(0, old_size, D_{new_size})`) proving
    /// `MTH(D[0:old_size])` is a prefix of `MTH(D[0:new_size])` in **`O(log(new_size))`**.
    pub fn build_prefix_consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<u8>, String> {
        if old_size > new_size || new_size > self.tree_size() {
            return Err(format!(
                "INVALID_L1_HDR_CONSISTENCY_SIZES: old={old_size}, new={new_size}, cur={}",
                self.tree_size()
            ));
        }
        if old_size == 0 || old_size == new_size {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(24 * 32);
        self.append_consistency_subproof(0, new_size, old_size, true, &mut out)?;
        Ok(out)
    }

    fn append_consistency_subproof(
        &self,
        base: u64,
        n: u64,
        m: u64,
        omit_base: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), String> {
        if m == n {
            if !omit_base {
                out.extend_from_slice(&self.range_hash_internal(base, base + n)?);
            }
            return Ok(());
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if m <= k {
            self.append_consistency_subproof(base, k, m, omit_base, out)?;
            out.extend_from_slice(&self.range_hash_internal(base + k, base + n)?);
        } else {
            self.append_consistency_subproof(base + k, n - k, m - k, false, out)?;
            out.extend_from_slice(&self.range_hash_internal(base, base + k)?);
        }
        Ok(())
    }

    /// Computes the `popcount(snapshot_size)` active RFC 9162 peak hashes at any historical
    /// `snapshot_size <= self.tree_size()` in ascending bit-height order (`<= 20` 32B hashes).
    pub fn active_peaks_at_size(&self, snapshot_size: u64) -> Result<Vec<ByteArray<32>>, String> {
        if snapshot_size > self.tree_size() {
            return Err(format!(
                "L1_HDR_SNAPSHOT_OUT_OF_RANGE: requested {snapshot_size} > current {}",
                self.tree_size()
            ));
        }
        let mut cursor = snapshot_size;
        let mut mask = snapshot_size;
        let mut out = Vec::with_capacity(snapshot_size.count_ones() as usize);
        while mask != 0 {
            let h = mask.trailing_zeros();
            let span = 1u64 << h;
            let start = cursor - span;
            out.push(ByteArray::new(self.range_hash_internal(start, cursor)?));
            cursor = start;
            mask &= mask - 1;
        }
        Ok(out)
    }

    /// Serves a static `C2SP tlog-tiles@v1.0.0` hash tile (`tile/<L>/<N>` or `tile/<L>/<N>.p/<W>`)
    /// for `/chain/tlog/tile/*` (`8,192 B` full tiles, `Cache-Control: immutable`).
    pub fn read_hash_tile(
        &self,
        tile_level: u8,
        tile_index: u64,
        partial_width: Option<u16>,
    ) -> Result<Vec<u8>, String> {
        let width = match partial_width {
            None => MTC_TILE_WIDTH,
            Some(w) if (1..=255).contains(&w) => w as usize,
            _ => return Err("INVALID_L1_HDR_TILE_PARTIAL_WIDTH".into()),
        };
        if tile_level > 6 {
            return Err("L1_HDR_TILE_LEVEL_OUT_OF_RANGE".into());
        }
        let lvl = tile_level as usize;
        let total_at_lvl = self.tree_size() >> (lvl * MTC_TILE_HEIGHT);
        let sealed_at_lvl = total_at_lvl / (MTC_TILE_WIDTH as u64);

        if tile_index < sealed_at_lvl {
            let tile = self.load_sealed_hash_tile(tile_level, tile_index)?;
            let mut out = Vec::with_capacity(width * 32);
            for h in &tile[..width] {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else if tile_index == sealed_at_lvl {
            let slice = self.tail_hash_tiles[lvl]
                .get(..width)
                .ok_or("L1_HDR_TILE_OUT_OF_BOUNDS")?;
            let mut out = Vec::with_capacity(width * 32);
            for h in slice {
                out.extend_from_slice(h);
            }
            Ok(out)
        } else {
            Err("L1_HDR_TILE_OUT_OF_BOUNDS".into())
        }
    }

    /// Parses and serves a relative `tile/<L>/...` hash tile path, returning `(is_immutable_full_tile, bytes)`.
    pub fn serve_c2sp_hash_tile_path(&self, rel_path: &str) -> Result<(bool, Arc<[u8]>), String> {
        match parse_c2sp_tile_rel_path(rel_path)? {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width,
            } => {
                let sealed = partial_width.is_none()
                    && level <= 6
                    && tile_index < self.tree_size() >> (8 * (level + 1));
                let bytes = tile_body(&self.disk_cache, rel_path, sealed, || {
                    self.read_hash_tile(level, tile_index, partial_width)
                })?;
                Ok((partial_width.is_none(), bytes))
            }
            C2spTileRequest::EntryBundle { .. } => {
                Err("L1_HDR_TLOG_SERVES_HASH_TILES_ONLY".into())
            }
        }
    }
}

#[cfg(test)]
mod frontier_tests {
    use super::*;
    use crate::mtc_plants::TbsCertLogEntryParams;

    #[test]
    fn mtc_checkpoint_binds_both_coverings_and_witness_times() {
        use crate::mtc_plants::{
            build_unsigned_mtc_ca_certificate_der, sign_cosigned_subtree_mldsa44,
            MtcCaCertificateParams, MtcCosignerPolicy, TrustedCosignerKey, MTC_MIN_SERIAL,
        };
        use fips204::{
            ml_dsa_44,
            traits::{KeyGen, SerDes},
        };

        let now = 1_780_000_000;
        let track = MtcCaTrack::TrackAPublicWebPki;
        let ca = track.ca_id(QTN_DEFAULT_PEN);
        let ids = [
            ca.clone(),
            TrustAnchorId::from_arcs(&[32_473, 1]).unwrap(),
            TrustAnchorId::from_arcs(&[44_123, 2]).unwrap(),
        ];
        let keys = [1, 2, 3].map(|seed| ml_dsa_44::KG::keygen_from_seed(&[seed; 32]));
        let alg = MtcCosignerSigAlg::MlDsa44;
        let der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca.clone(),
            cosigner_alg: alg,
            cosigner_public_key: keys[0].0.clone().into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: now - 500,
            not_after_unix: now + 86_400,
            min_serial: MTC_MIN_SERIAL,
            max_serial: (2 << 48) - 1,
        })
        .unwrap();
        let mirrors = (1..=2)
            .map(|i| TrustedCosignerKey {
                cosigner_id: ids[i].clone(),
                operator_org_id: format!("org-{i}"),
                is_ca_cosigner: false,
                sig_alg: alg,
                public_key_bytes: keys[i].0.clone().into_bytes().to_vec(),
            })
            .collect();
        let trust = MtcVerifierContext::from_ca_certificate_der(
            &der,
            track,
            MtcCosignerPolicy::track_a_cqrp(),
            track.default_max_lifetime_secs(),
            mirrors,
            vec![],
            vec![],
        )
        .unwrap();
        let mut log = MtcTiledIssuanceLog::new(ca, track, 1, None).unwrap();
        log.append_entries(&[(); 3].map(|_| MtcLogEntry::null_entry()))
            .unwrap();
        let sign = |sub: &CosignedSubtree| {
            ids.iter()
                .zip(&keys)
                .map(|(id, (_, sk))| {
                    let subject = CosignedSubtree {
                        cosigner_id: id.clone(),
                        ..sub.clone()
                    };
                    Ok(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: sign_cosigned_subtree_mldsa44(sk, &subject)?.into(),
                    })
                })
                .collect::<Result<Vec<_>, String>>()
        };
        let cp = log.mint_checkpoint(now, sign).unwrap();
        assert!(cp.right_covering.start < cp.right_covering.end);
        log.install_checkpoint(cp.clone(), now, &trust).unwrap();
        let reject = |log: &mut MtcTiledIssuanceLog, bad: MtcCheckpoint| {
            assert!(bad.verify_quorum(&trust).is_err());
            let prev = log.latest_checkpoint.clone();
            assert!(log.install_checkpoint(bad, now, &trust).is_err());
            assert_eq!(log.latest_checkpoint, prev);
        };
        let mut bad = cp.clone();
        bad.left_subtree_signatures
            .retain(|s| s.cosigner_id != ids[2]);
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.left_subtree_signatures[0].signature[0] ^= 1;
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.right_subtree_signatures.clear();
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.left_covering = AlignedSubtreeDigest {
            start: 0,
            end: 0,
            subtree_hash: EMPTY_TREE_SHA256.into(),
        };
        bad.right_covering = bad.left_covering;
        bad.left_subtree_signatures.clear();
        bad.right_subtree_signatures.clear();
        assert!(log.persist_local_checkpoint(bad.clone(), now).is_err());
        reject(&mut log, bad);
        let mut bad = cp.clone();
        bad.prev_tree_size = bad.tree_size + 1;
        reject(&mut log, bad);
        for group in 0..3 {
            let mut bad = cp.clone();
            let sigs = match group {
                0 => &mut bad.checkpoint_signatures,
                1 => &mut bad.left_subtree_signatures,
                _ => &mut bad.right_subtree_signatures,
            };
            sigs.swap(0, 1);
            reject(&mut log, bad);
        }
        let mut bad = cp.clone();
        bad.checkpoint_signatures
            .push(bad.checkpoint_signatures.last().unwrap().clone());
        reject(&mut log, bad);

        for ts in [now - 300, now + 300, now - 301, now + 301, 1] {
            let mut witnessed = cp.clone();
            for (i, id) in ids.iter().enumerate() {
                let key = trust.trusted_cosigner(id.as_bytes()).unwrap();
                witnessed
                    .record_cosigner_note_meta(
                        id.clone(),
                        alg,
                        &key.public_key_bytes,
                        if i == 2 { ts } else { now },
                    )
                    .unwrap();
            }
            let subject = CosignedSubtree {
                cosigner_id: ids[2].clone(),
                timestamp: ts,
                log_id: cp.ca_id.issuance_log_id(1).unwrap(),
                start: 0,
                end: cp.tree_size,
                subtree_hash: *cp.root_hash,
            };
            witnessed
                .checkpoint_signatures
                .iter_mut()
                .find(|s| s.cosigner_id == ids[2])
                .unwrap()
                .signature = sign_cosigned_subtree_mldsa44(&keys[2].1, &subject)
                .unwrap()
                .into();
            if now.abs_diff(ts) == 300 {
                log.install_checkpoint(witnessed, now, &trust).unwrap();
            } else {
                reject(&mut log, witnessed);
            }
        }
        let mut unchanged = log.mint_checkpoint(now, sign).unwrap();
        unchanged.verify_quorum(&trust).unwrap();
        unchanged.right_subtree_signatures = cp.right_subtree_signatures;
        reject(&mut log, unchanged);
    }

    #[test]
    fn mtc_sealed_header_hint_restores_upper_tiles_and_rejects_torn_data() {
        let dir = std::env::temp_dir().join(format!("qtn-frontier-{}", std::process::id()));
        let mut log = L1HeaderTiledLog::with_tile_dir(Some(dir.clone())).unwrap();
        for i in 0u64..768 {
            log.append_header_digest(&mtc_leaf_hash(&i.to_be_bytes()))
                .unwrap();
        }
        log.save_sealed_frontier().unwrap();
        assert!(dir.join("frontier.cbor").metadata().unwrap().len() < 2560);
        let mut restored = L1HeaderTiledLog::with_tile_dir(Some(dir.clone())).unwrap();
        assert_eq!(restored.load_sealed_frontier(767), None);
        assert_eq!(restored.load_sealed_frontier(800), Some(768));
        let tail = [[91; 32]; 32];
        restored.append_header_digests(&tail).unwrap();
        log.append_header_digests(&tail).unwrap();
        assert_eq!(restored.root_hash(), log.root_hash());
        for idx in [0, 256, 767, 798] {
            assert_eq!(
                log.build_inclusion_proof_at_size(800, idx).unwrap(),
                restored.build_inclusion_proof_at_size(800, idx).unwrap()
            );
        }
        let (_, a) = log.serve_c2sp_hash_tile_path("tile/0/000").unwrap();
        let (_, b) = log.serve_c2sp_hash_tile_path("tile/0/000").unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        fs::write(dir.join("frontier.tails"), [0; 96]).unwrap();
        assert!(restored.load_sealed_frontier(800).is_none());
        fs::write(dir.join("frontier.cbor"), b"truncated").unwrap();
        assert!(restored.load_sealed_frontier(800).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mtc_copy_on_write_and_single_pass_bundle_ranges() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let mut store = MtcDualTrackTiledStore::default_in_memory();
        store
            .append_to_current_log(track, &vec![MtcLogEntry::null_entry(); 513])
            .unwrap();
        let snapshot = store.clone();
        assert!(std::ptr::eq(
            store.current_log(track),
            snapshot.current_log(track)
        ));
        let before = snapshot.current_log(track);
        let first = before
            .audit_entries_through(MtcSingleLogFrontier::new(1), 37)
            .unwrap();
        let end = before.audit_entries_through(first, 513).unwrap();
        assert_eq!(end.root_hash(), before.root_hash());
        store
            .append_to_current_log(track, &[MtcLogEntry::null_entry()])
            .unwrap();
        assert!(Arc::ptr_eq(
            &before.mem_entry_tiles,
            &store.current_log(track).mem_entry_tiles
        ));
        assert!(Arc::ptr_eq(
            &before.mem_hash_tiles[0],
            &store.current_log(track).mem_hash_tiles[0]
        ));
        assert_eq!(before.tree_size(), 513);
        assert_eq!(store.current_log(track).tree_size(), 514);
        let mut next = first;
        assert!(
            audit_and_fold_entry_bundle(&[0, 6, 0], 1, 0, track, &before.ca_id, &mut next).is_err()
        );
        assert_eq!(next, first);
    }

    #[test]
    fn dual_track_frontier_matches_tiled_store_and_bounds_disk_memory_and_fsync() {
        let mut store = MtcDualTrackTiledStore::default_in_memory();
        let mut frontier = MtcDualTrackFrontier::default_qtn();
        assert_eq!(store.ct_commitment_root(), [0u8; 32]);
        assert_eq!(frontier.ct_commitment_root(), [0u8; 32]);

        let now = 1_780_000_000u64;
        for i in 0..270u64 {
            let track = if i % 2 == 0 {
                MtcCaTrack::TrackAPublicWebPki
            } else {
                MtcCaTrack::TrackBSovereignAgent
            };
            let entry = match track {
                MtcCaTrack::TrackAPublicWebPki => {
                    let tbs = TbsCertLogEntryParams {
                        issuer_ca_id: track.ca_id(QTN_DEFAULT_PEN),
                        track,
                        not_before_unix: now,
                        not_after_unix: now + 7 * 86_400 - 1,
                        common_name: format!("h{i}.mtc.example"),
                        dns_sans: vec![format!("h{i}.mtc.example")],
                        ip_sans: vec![],
                        uri_sans: vec![],
                        email_sans: vec![],
                        spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [((i & 0xFF) as u8) ^ 0x5A; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()
                    .unwrap();
                    MtcLogEntry::new_tbs_cert(tbs)
                }
                MtcCaTrack::TrackBSovereignAgent => {
                    let tbs = TbsCertLogEntryParams {
                        issuer_ca_id: track.ca_id(QTN_DEFAULT_PEN),
                        track,
                        not_before_unix: now,
                        not_after_unix: now + 30 * 86_400 - 1,
                        common_name: String::new(),
                        dns_sans: vec![],
                        ip_sans: vec![],
                        uri_sans: vec![format!("urn:qtn:agent:{i}")],
                        email_sans: vec![],
                        spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                        spki_sha256: [((i & 0xFF) as u8) ^ 0xA5; 32],
                        subject_key_id: None,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()
                    .unwrap();
                    MtcLogEntry::new_tbs_cert(tbs)
                }
            };
            let (l1, idx1, s1) = store
                .append_to_current_log(track, std::slice::from_ref(&entry))
                .unwrap();
            let (l2, idx2, s2) = frontier.append_entry(track, &entry).unwrap();
            assert_eq!((l1, idx1, s1[0]), (l2, idx2, s2));
            assert_eq!(frontier, store.frontier());
            assert_eq!(frontier.ct_commitment_root(), store.ct_commitment_root());
        }

        // Verify disk-backed mode bounds uncached resident entries (< 256) and uses 1 fsync per non-sealing batch (`MT-03`, `MT-04`):
        let tmp = std::env::temp_dir().join(format!(
            "qtn-mt03-mt04-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut dlog = MtcTiledIssuanceLog::new(
            MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
            MtcCaTrack::TrackAPublicWebPki,
            1,
            Some(tmp.clone()),
        )
        .unwrap();
        let mut batch300 = Vec::with_capacity(300);
        for i in 0..300u64 {
            let tbs = TbsCertLogEntryParams {
                issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
                track: MtcCaTrack::TrackAPublicWebPki,
                not_before_unix: now,
                not_after_unix: now + 7 * 86_400 - 1 - i.abs_diff(150),
                common_name: format!("d{i}.mtc.example"),
                dns_sans: vec![format!("d{i}.mtc.example")],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: crate::mtc_plants::DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [(i & 0xFF) as u8; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            }
            .encode_entry()
            .unwrap();
            batch300.push(MtcLogEntry::new_tbs_cert(tbs));
        }
        // A valid first entry must not mask a later issuer mismatch or policy error.
        let MtcLogEntryPayload::TbsCertEntry(second) = &batch300[1].payload else {
            unreachable!()
        };
        let mut wrong_issuer = second.clone();
        wrong_issuer.issuer_tlv = MtcCaTrack::TrackBSovereignAgent
            .ca_id(QTN_DEFAULT_PEN)
            .to_pkix_dn_der()
            .into();
        let mut missing_extensions = second.clone();
        missing_extensions.tail_tlvs.clear();
        for (invalid, expected) in [
            (wrong_issuer, "LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID"),
            (missing_extensions, "MTC_ENTRY_MISSING_EXTENSIONS"),
        ] {
            let pair = [batch300[0].clone(), MtcLogEntry::tbs_cert(invalid)];
            assert_eq!(dlog.append_entries(&pair).unwrap_err(), expected);
        }
        assert_eq!(dlog.tree_size(), 0);
        dlog.append_entries(&batch300).unwrap();
        assert_eq!(dlog.max_not_after_unix, now + 7 * 86_400 - 1);
        assert_eq!(dlog.uncached_resident_entry_count(), 300 - 256);
        let fsync_before = dlog.fsync_count();
        dlog.append_entries(&batch300[..10]).unwrap();
        assert_eq!(
            dlog.fsync_count() - fsync_before,
            1,
            "non-sealing block append must perform exactly 1 group-commit WAL fsync (`MT-04`)"
        );
        let root_expected = dlog.root_hash();
        drop(dlog);
        let reopened = MtcTiledIssuanceLog::open_from_dir(tmp.clone()).unwrap();
        assert_eq!(reopened.tree_size(), 310);
        assert_eq!(reopened.root_hash(), root_expected);
        assert_eq!(reopened.get_entry(5).unwrap(), batch300[5]);
        assert_eq!(reopened.get_entry(305).unwrap(), batch300[5]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn mtc_journaled_rotation_checkpoints_retiring_generation_for_anchor_reopen() {
        let track = MtcCaTrack::TrackAPublicWebPki;
        let tmp = std::env::temp_dir().join(format!(
            "qtn-mtc-journaled-rotate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, QTN_DEFAULT_PEN).unwrap();
        store
            .append_journaled(&vec![MtcLogEntry::null_entry(); 5], &[])
            .unwrap();
        let log1_root = store.log(track, 1).unwrap().root_hash();
        let next = store.rotate_to_next_log(track).unwrap();
        assert_eq!(next, 2);
        store
            .append_journaled(&vec![MtcLogEntry::null_entry(); 3], &[])
            .unwrap();
        store.checkpoint_journaled_tails().unwrap();
        let log2_root = store.log(track, 2).unwrap().root_hash();
        let expected_ct_root = store.ct_commitment_root();
        let anchor = store.to_disk_anchor_bytes().unwrap();
        drop(store);

        let reopened = MtcDualTrackTiledStore::open_and_reconcile_disk_anchor(tmp.clone(), &anchor)
            .unwrap()
            .expect("MTDA disk anchor should reopen disk store");
        assert_eq!(reopened.current_log_number(track), 2);
        assert_eq!(reopened.log(track, 1).unwrap().tree_size(), 5);
        assert_eq!(reopened.log(track, 1).unwrap().root_hash(), log1_root);
        assert_eq!(reopened.log(track, 2).unwrap().tree_size(), 3);
        assert_eq!(reopened.log(track, 2).unwrap().root_hash(), log2_root);
        assert_eq!(reopened.ct_commitment_root(), expected_ct_root);
        let _ = fs::remove_dir_all(&tmp);
    }
}
