//! Height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles@v1.0.0` + `C2SP mtc-tlog@v0.2.0`
//! Dual-Track Append-Only Tiled Issuance Log Engine (`QTN-REFACTOR-MTC-V3` §4.2 / `W1B.5`).
//!
//! ## Key Architectural Properties
//! - **Height-8 Flat Dyadic Layout (`256` hashes × `32 B` = `8,192 B` per full tile)**:
//!   `levels[h]` stores all completed full subtrees of size `2^h`; `tile/<L>/<N>` (`h = 8 * L`)
//!   is a zero-rehash contiguous `8,192 B` slice `&levels[8 * L][256 * N .. 256 * (N + 1)]`.
//! - **`O(1)` Amortized Batch Append (`<= 2 ms` per 1,000 entries) & `O(log N)` Proofs**:
//!   Appending `B` entries computes `2B` SHA-256 hashes total and flushes only newly completed
//!   `8,192 B` full tiles + trailing partial tile/entry bundle; `subtree_hash`, `inclusion_proof`,
//!   and `consistency_proof` execute in `O(log N)` using `levels[h]` with zero `O(N)` tree scans.
//! - **Generation Lifecycle & `O(1)` Whole-Directory Pruning**:
//!   Rotating `current_log_number` freezes older logs; once `now_unix > old_log.max_not_after_unix`,
//!   `prune_expired_logs` unlinks `log-<N>/` via `remove_dir_all` in `O(1)` and records the retired
//!   `[N << 48, (N << 48) | (2^48 - 1)]` range into `RevokedSerialRange`.

use super::subtree::{
    find_covering_subtrees, is_valid_subtree_in_tree, mtc_leaf_hash, mtc_node_hash,
    EMPTY_TREE_SHA256,
};
use super::verify::{MtcVerifierContext, RevokedSerialRange, TrustedLandmarkSubtree};
use super::{
    encode_mtc_serial, verify_cosigned_subtree_signature, CosignedSubtree, MtcCaTrack,
    MtcCosignature, MtcLogEntry, MtcLogEntryPayload, TrustAnchorId, MTC_MAX_LOG_ENTRY_BYTES,
    MTC_MAX_TREE_SIZE, QTN_DEFAULT_PEN, TRACK_A_INITIAL_LOG_NUMBER, TRACK_A_MAX_LOG_NUMBER,
    TRACK_B_INITIAL_LOG_NUMBER, TRACK_B_MAX_LOG_NUMBER,
};
use crate::ring::ct_eq_bytes;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// `C2SP tlog-tiles@v1.0.0` tile height (`H = 8`, `2^8 = 256` items per full tile).
pub const MTC_TILE_HEIGHT: usize = 8;
/// Number of hashes or log entries in one full height-8 tile (`256`).
pub const MTC_TILE_WIDTH: usize = 1 << MTC_TILE_HEIGHT;
/// Exact byte size of one full immutable hash tile (`256 * 32 = 8,192 B`).
pub const MTC_FULL_TILE_BYTES: usize = MTC_TILE_WIDTH * 32;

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
pub fn format_c2sp_hash_tile_path(level: u8, tile_index: u64, partial_width: Option<u16>) -> String {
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

/// Computes the deterministic 4-byte `c2sp.org/signed-note` key identifier for an MTC cosigner
/// (`SHA-256(cosigner_name || "\n\x04")[0..4]`, `M07`).
pub fn compute_c2sp_cosigner_key_id(cosigner_name: &str) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(cosigner_name.as_bytes());
    h.update(b"\n\x04");
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

///Aligned subtree descriptor `(start, end, subtree_hash)`.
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
    /// Full-tree checkpoint signatures (`timestamp == timestamp_unix > 0, start = 0, end = tree_size`).
    #[cbor(key = 9)]
    pub checkpoint_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `left_covering`.
    #[cbor(key = 10)]
    pub left_subtree_signatures: Vec<MtcCosignature>,
    /// Standalone certificate subtree cosignatures (`timestamp == 0`) for `right_covering`.
    #[cbor(key = 11)]
    pub right_subtree_signatures: Vec<MtcCosignature>,
}

impl MtcCheckpoint {
    /// Formats the `c2sp.org/tlog-checkpoint` + `c2sp.org/signed-note` text document (`M07`):
    /// - 3-line body: `<origin>\n<tree_size>\n<base64(root_hash)>\n`
    /// - Blank line separator `\n`
    /// - Standard `signed-note` signature lines:
    ///   `— <signer_name> <base64(key_id_4B || timestamp_u64_be || signature_bytes)>\n`
    ///   (no extra whitespace-separated timestamp column; `ML-DSA-65` + QTN PEN profile).
    pub fn to_c2sp_checkpoint_text(&self) -> Result<String, String> {
        let log_id = self.ca_id.issuance_log_id(self.log_number)?;
        let origin = log_id.to_mtc_origin_string()?;
        let root_b64 = BASE64_STD.encode(*self.root_hash);
        let mut text = format!("{origin}\n{}\n{root_b64}\n", self.tree_size);
        if !self.checkpoint_signatures.is_empty() {
            text.push('\n');
            for cs in &self.checkpoint_signatures {
                let cname = cs.cosigner_id.to_mtc_origin_string()?;
                let key_id = compute_c2sp_cosigner_key_id(&cname);
                let mut raw_sig = Vec::with_capacity(4 + 8 + cs.signature.len());
                raw_sig.extend_from_slice(&key_id);
                raw_sig.extend_from_slice(&self.timestamp_unix.to_be_bytes());
                raw_sig.extend_from_slice(&cs.signature);
                let sig_b64 = BASE64_STD.encode(&raw_sig);
                text.push_str(&format!("— {cname} {sig_b64}\n"));
            }
        }
        Ok(text)
    }

    /// Strictly parses and cryptographically verifies a `c2sp.org/signed-note` MTC checkpoint
    /// against `ctx`'s CA Trust Anchor and independent Mirror Cosigner quorum policy (`M01`, `M07`).
    /// Returns `(tree_size, root_hash, verified_timestamp_unix)`.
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

        let sig_block_trimmed = &sig_block[..sig_block.len() - 1];
        if sig_block_trimmed.is_empty() {
            return Err("EMPTY_SIGNED_NOTE_SIGNATURE_BLOCK".into());
        }

        let mut ca_ok = false;
        let mut mirror_orgs = std::collections::BTreeSet::new();
        let mut seen_signers = std::collections::BTreeSet::new();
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
            let Some(dotted) = signer_name.strip_prefix(super::MTC_PEN_ORIGIN_PREFIX) else {
                continue; // Ignore unrecognized non-PEN note signers
            };
            let Ok(cosigner_id) = TrustAnchorId::from_dotted_ascii(dotted) else {
                continue;
            };
            if !seen_signers.insert(cosigner_id.as_bytes().to_vec()) {
                return Err("DUPLICATE_COSIGNER_LINE_IN_SIGNED_NOTE".into());
            }
            let raw = BASE64_STD
                .decode(b64_blob)
                .map_err(|_| "INVALID_SIGNED_NOTE_SIGNATURE_BASE64".to_string())?;
            if raw.len() <= 12 {
                return Err("TRUNCATED_SIGNED_NOTE_COSIGNATURE_BLOB".into());
            }
            let expected_kid = compute_c2sp_cosigner_key_id(signer_name);
            if raw[0..4] != expected_kid {
                return Err("SIGNED_NOTE_KEY_ID_MISMATCH".into());
            }
            let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
            if ts == 0 {
                return Err("CHECKPOINT_COSIGNATURE_TIMESTAMP_MUST_BE_NONZERO".into());
            }
            let sig_bytes = &raw[12..];
            let Some(trusted) = ctx.trusted_cosigner(cosigner_id.as_bytes()) else {
                continue;
            };
            let target = CosignedSubtree {
                cosigner_id: trusted.cosigner_id.clone(),
                timestamp: ts,
                log_id: expected_log_id.clone(),
                start: 0,
                end: tree_size,
                subtree_hash: root_hash,
            };
            if verify_cosigned_subtree_signature(
                trusted.sig_alg,
                &trusted.public_key_bytes,
                &target,
                sig_bytes,
            )
            .is_ok()
            {
                min_ts = min_ts.min(ts);
                if trusted.is_ca_cosigner {
                    ca_ok = true;
                } else {
                    mirror_orgs.insert(trusted.operator_org_id.as_str());
                }
            }
        }

        let ca_satisfied = !ctx.policy.require_ca_cosigner || ca_ok;
        if !ca_satisfied || mirror_orgs.len() < ctx.policy.min_independent_mirror_orgs {
            return Err(format!(
                "CHECKPOINT_QUORUM_INSUFFICIENT: ca_ok={ca_ok}, verified_mirror_orgs={}/{}",
                mirror_orgs.len(),
                ctx.policy.min_independent_mirror_orgs
            ));
        }
        Ok((tree_size, root_hash, if min_ts == u64::MAX { 0 } else { min_ts }))
    }

    /// Selects the covering subtree & cosignatures for an entry `index` in `[prev_tree_size, tree_size)`.
    pub fn covering_for_index(&self, index: u64) -> Option<(AlignedSubtreeDigest, &[MtcCosignature])> {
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
        for rec in &self.records {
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
        for rec in self.records.iter().skip(1) {
            if rec.tree_size > index {
                if index >= rec.left_subtree.start && index < rec.left_subtree.end {
                    return Some((rec.landmark_number, rec.left_subtree));
                }
                if index >= rec.right_subtree.start && index < rec.right_subtree.end {
                    return Some((rec.landmark_number, rec.right_subtree));
                }
            }
        }
        None
    }

    /// Formats the `c2sp.org/mtc-tlog` `landmarks` document:
    /// Line 1: `<latest_landmark>`, followed by `<tree_size> <expiry_unix>` moving backward down to
    /// and including the first expired landmark (`Landmark 0` at `0 0` always anchors the cutoff!).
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

    /// Strictly parses and validates a `c2sp.org/mtc-tlog` `landmarks` text document at `now_unix`
    /// (`M15`: enforces trailing `\n`, forbids `\r`, whitespace padding, empty lines, leading zeros,
    /// and `tree_size > MTC_MAX_TREE_SIZE`), returning `(landmark_number, tree_size, expiry_unix)`
    /// entries in descending landmark order.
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
}

/// One append-only height-8 tiled issuance log generation `(track, log_number)`.
#[derive(Clone, Debug)]
pub struct MtcTiledIssuanceLog {
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub log_number: u16,
    /// `levels[0]` = leaf hashes; `levels[h]` = completed full `2^h`-leaf internal node hashes.
    levels: Vec<Vec<[u8; 32]>>,
    /// Encoded `MTCLogEntry` wire bytes (`<= 65,535 B` each) for `tile/entries/...` bundles.
    encoded_entries: Vec<Vec<u8>>,
    /// Maximum `notAfter` timestamp among all `tbs_cert_entry` leaves appended to this log.
    pub max_not_after_unix: u64,
    pub latest_checkpoint: Option<MtcCheckpoint>,
    pub landmarks: MtcLandmarkBundle,
    /// Number of full tiles (`256` items) already flushed to disk per tile level `L` (`0..=6`).
    flushed_full_hash_tiles: [u64; 7],
    flushed_full_entry_tiles: u64,
    log_dir: Option<PathBuf>,
}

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
            levels: vec![Vec::new()],
            encoded_entries: Vec::new(),
            max_not_after_unix: 0,
            latest_checkpoint: None,
            landmarks: MtcLandmarkBundle::new(log_number),
            flushed_full_hash_tiles: [0; 7],
            flushed_full_entry_tiles: 0,
            log_dir,
        };
        if out.log_dir.is_some() {
            out.persist_metadata_and_tails(0)?;
        }
        Ok(out)
    }

    /// Recovers an existing `MtcTiledIssuanceLog` generation from its on-disk `C2SP tlog-tiles` directory.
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
        let n = meta.tree_size as usize;
        let full_bundles = (n / MTC_TILE_WIDTH) as u64;
        let rem = n % MTC_TILE_WIDTH;

        let mut encoded_entries = Vec::with_capacity(n);
        for b_idx in 0..full_bundles {
            let rel = format_c2sp_entry_bundle_path(b_idx, None);
            let raw = fs::read(log_dir.join(rel))
                .map_err(|e| format!("READ_FULL_ENTRY_BUNDLE_FAILED: {e}"))?;
            decode_entry_bundle_into(&raw, MTC_TILE_WIDTH, &mut encoded_entries)?;
        }
        if rem > 0 {
            let rel = format_c2sp_entry_bundle_path(full_bundles, Some(rem as u16));
            let raw = fs::read(log_dir.join(rel))
                .map_err(|e| format!("READ_PARTIAL_ENTRY_BUNDLE_FAILED: {e}"))?;
            decode_entry_bundle_into(&raw, rem, &mut encoded_entries)?;
        }

        let mut levels: Vec<Vec<[u8; 32]>> = vec![Vec::with_capacity(n)];
        let mut recomputed_max_na = 0u64;
        for entry_wire in &encoded_entries {
            let entry = MtcLogEntry::decode(entry_wire)?;
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                if tbs.issuer_ca_id()? != meta.ca_id {
                    return Err("DISK_LOG_ENTRY_ISSUER_MISMATCH".into());
                }
                let (_, na) = tbs.validity_unix()?;
                recomputed_max_na = recomputed_max_na.max(na);
            }
            levels[0].push(mtc_leaf_hash(entry_wire));
        }
        rebuild_upper_levels_from(&mut levels);

        let mut flushed_full_hash_tiles = [0u64; 7];
        for (lvl, slot) in flushed_full_hash_tiles.iter_mut().enumerate() {
            let tree_h = lvl * MTC_TILE_HEIGHT;
            if tree_h < levels.len() {
                *slot = (levels[tree_h].len() / MTC_TILE_WIDTH) as u64;
            }
        }

        let out = Self {
            ca_id: meta.ca_id,
            track: meta.track,
            log_number: meta.log_number,
            levels,
            encoded_entries,
            max_not_after_unix: meta.max_not_after_unix.max(recomputed_max_na),
            latest_checkpoint: meta.latest_checkpoint,
            landmarks: meta.landmarks,
            flushed_full_hash_tiles,
            flushed_full_entry_tiles: full_bundles,
            log_dir: Some(log_dir),
        };
        out.validate_landmarks_and_checkpoint_integrity()?;
        Ok(out)
    }

    /// Validates that persisted `landmarks` and `latest_checkpoint` match this log's rebuilt Merkle tree (`M05`, `S04`).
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
            if cp.tree_size == cur_n && !ct_eq_bytes(&*cp.root_hash, &self.root_hash()) {
                return Err("CORRUPT_CHECKPOINT_ROOT_HASH_MISMATCH".into());
            }
            for sub in [cp.left_covering, cp.right_covering] {
                if sub.start < sub.end {
                    let expected = self.subtree_hash(sub.start, sub.end)?;
                    if !ct_eq_bytes(&expected, &*sub.subtree_hash) {
                        return Err("CORRUPT_CHECKPOINT_COVERING_SUBTREE_MISMATCH".into());
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    pub fn tree_size(&self) -> u64 {
        self.levels[0].len() as u64
    }

    #[inline]
    pub fn encoded_entries(&self) -> &[Vec<u8>] {
        &self.encoded_entries
    }

    /// Exports the compact `O(1)` `Copy` binary-carry RFC 9162 peak frontier of this log (`48 * 32 B`).
    pub fn frontier(&self) -> MtcSingleLogFrontier {
        let n = self.tree_size();
        let mut peaks = [ByteArray::new([0u8; 32]); 48];
        let mut prefix = 0u64;
        for h in (0..48).rev() {
            let bit = 1u64 << h;
            if (n & bit) != 0 {
                peaks[h] = ByteArray::new(self.levels[h][(prefix >> h) as usize]);
                prefix += bit;
            }
        }
        MtcSingleLogFrontier {
            log_number: self.log_number,
            tree_size: n,
            peaks,
        }
    }

    /// Truncates an in-memory log back to `target_size` leaves and restores exact
    /// `max_not_after_unix` / `latest_checkpoint` metadata (`S03`).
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
        if self.log_dir.is_some() {
            return Err("MTC_TRUNCATE_DISK_BACKED_UNSUPPORTED".into());
        }
        if self.landmarks.latest_tree_size() > target_size {
            return Err("MTC_TRUNCATE_PAST_PUBLISHED_LANDMARK_FORBIDDEN".into());
        }
        let n = target_size as usize;
        self.encoded_entries.truncate(n);
        self.levels.truncate(1);
        self.levels[0].truncate(n);
        rebuild_upper_levels_from(&mut self.levels);

        let mut recomputed_max_na = 0u64;
        for wire in &self.encoded_entries {
            if let Ok(entry) = MtcLogEntry::decode(wire) {
                if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                    if let Ok((_, na)) = tbs.validity_unix() {
                        recomputed_max_na = recomputed_max_na.max(na);
                    }
                }
            }
        }
        self.max_not_after_unix = recomputed_max_na;
        if self
            .latest_checkpoint
            .as_ref()
            .is_some_and(|cp| cp.tree_size > target_size)
        {
            self.latest_checkpoint = None;
        }
        Ok(())
    }

    #[inline]
    pub fn root_hash(&self) -> [u8; 32] {
        self.subtree_hash(0, self.tree_size())
            .expect("0..tree_size is always a valid aligned subtree")
    }

    /// Pre-validates an append batch without mutating in-memory or on-disk log state (`S08`).
    pub fn validate_append_batch(&self, entries: &[MtcLogEntry]) -> Result<(), String> {
        let _ = self.prepare_append_batch(entries)?;
        Ok(())
    }

    fn prepare_append_batch(
        &self,
        entries: &[MtcLogEntry],
    ) -> Result<(u64, Vec<Vec<u8>>, Vec<[u8; 32]>, u64, Vec<u64>), String> {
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
        for (off, entry) in entries.iter().enumerate() {
            if let MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload {
                if tbs.issuer_ca_id()? != self.ca_id {
                    return Err("LOG_ENTRY_ISSUER_DOES_NOT_MATCH_CA_ID".into());
                }
                tbs.validate_for_track(self.track)?;
                let (_, na) = tbs.validity_unix()?;
                if na > batch_max_na {
                    batch_max_na = na;
                }
            }
            let wire = entry.encode()?;
            batch_leaves.push(mtc_leaf_hash(&wire));
            batch_wires.push(wire);
            serials.push(encode_mtc_serial(
                self.log_number,
                start_index + (off as u64),
            )?);
        }
        Ok((start_index, batch_wires, batch_leaves, batch_max_na, serials))
    }

    fn apply_prepared_append(
        &mut self,
        start_index: u64,
        batch_wires: Vec<Vec<u8>>,
        batch_leaves: Vec<[u8; 32]>,
        batch_max_na: u64,
    ) -> Result<(), String> {
        if batch_wires.is_empty() {
            return Ok(());
        }
        let prev_max_na = self.max_not_after_unix;
        let prev_hash_flushed = self.flushed_full_hash_tiles;
        let prev_entry_flushed = self.flushed_full_entry_tiles;
        self.levels[0].extend_from_slice(&batch_leaves);
        self.encoded_entries.extend(batch_wires);
        self.max_not_after_unix = batch_max_na;
        rebuild_upper_levels_from(&mut self.levels);

        if self.log_dir.is_some() {
            if let Err(e) = self.flush_newly_sealed_tiles_and_tails(0) {
                // Roll back in-memory buffers so memory never advances ahead of failed disk I/O (`S02`):
                let n = start_index as usize;
                self.encoded_entries.truncate(n);
                self.levels.truncate(1);
                self.levels[0].truncate(n);
                rebuild_upper_levels_from(&mut self.levels);
                self.max_not_after_unix = prev_max_na;
                self.flushed_full_hash_tiles = prev_hash_flushed;
                self.flushed_full_entry_tiles = prev_entry_flushed;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Appends a batch of `MtcLogEntry` records atomically, returning `(first_index, serial_numbers)`
    /// and flushing any newly sealed `8,192 B` immutable tiles to disk (`<= 2 ms` per 1,000 entries).
    pub fn append_entries(&mut self, entries: &[MtcLogEntry]) -> Result<(u64, Vec<u64>), String> {
        if entries.is_empty() {
            return Ok((self.tree_size(), Vec::new()));
        }
        let (start_index, batch_wires, batch_leaves, batch_max_na, serials) =
            self.prepare_append_batch(entries)?;
        self.apply_prepared_append(start_index, batch_wires, batch_leaves, batch_max_na)?;
        Ok((start_index, serials))
    }

    /// Computes `MTH(D[start:end])` for any valid aligned subtree `[start, end)` in **`O(log(end - start))`**!
    pub fn subtree_hash(&self, start: u64, end: u64) -> Result<[u8; 32], String> {
        let n = self.tree_size();
        if !is_valid_subtree_in_tree(start, end, n) {
            return Err(format!("INVALID_SUBTREE_QUERY: [{start}, {end}) in n={n}"));
        }
        Ok(self.subtree_hash_unchecked(start, end))
    }

    #[inline]
    fn subtree_hash_unchecked(&self, start: u64, end: u64) -> [u8; 32] {
        let size = end - start;
        if size == 0 {
            return EMPTY_TREE_SHA256;
        }
        if size.is_power_of_two() {
            let h = size.trailing_zeros() as usize;
            return self.levels[h][(start >> h) as usize];
        }
        let h = (63 - (size - 1).leading_zeros()) as usize;
        let k = 1u64 << h;
        let left = self.levels[h][(start >> h) as usize];
        let right = self.subtree_hash_unchecked(start + k, end);
        mtc_node_hash(&left, &right)
    }

    /// Constructs the concatenated 32-byte-hash subtree inclusion proof for `index` in `[start, end)`
    /// in **`O(log(end - start))`** (`<= 48` lookups, zero `O(N)` scans!).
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
        self.append_inclusion_fast(start, end, index, &mut out);
        Ok(out)
    }

    fn append_inclusion_fast(&self, start: u64, end: u64, index: u64, out: &mut Vec<u8>) {
        let size = end - start;
        if size <= 1 {
            return;
        }
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        let split = start + k;
        if index < split {
            self.append_inclusion_fast(start, split, index, out);
            out.extend_from_slice(&self.subtree_hash_unchecked(split, end));
        } else {
            self.append_inclusion_fast(split, end, index, out);
            out.extend_from_slice(&self.subtree_hash_unchecked(start, split));
        }
    }

    /// Constructs the `SUBTREE_PROOF(start, end, D_n)` consistency proof for snapshot size `n <= self.tree_size()`
    /// in **`O(log n)`**!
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
        self.append_subproof_fast(0, snapshot_tree_size, start, end, true, &mut out);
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
    ) {
        if rel_start == 0 && rel_end == n {
            if !omit_base {
                out.extend_from_slice(&self.subtree_hash_unchecked(base, base + n));
            }
            return;
        }
        let k = 1u64 << (63 - (n - 1).leading_zeros());
        if rel_end <= k {
            self.append_subproof_fast(base, k, rel_start, rel_end, omit_base, out);
            out.extend_from_slice(&self.subtree_hash_unchecked(base + k, base + n));
        } else if k <= rel_start {
            self.append_subproof_fast(base + k, n - k, rel_start - k, rel_end - k, omit_base, out);
            out.extend_from_slice(&self.subtree_hash_unchecked(base, base + k));
        } else {
            debug_assert_eq!(rel_start, 0);
            self.append_subproof_fast(base + k, n - k, 0, rel_end - k, false, out);
            out.extend_from_slice(&self.subtree_hash_unchecked(base, base + k));
        }
    }

    /// Reads a static `8,192 B` full hash tile (`partial_width == None`) or partial hash tile
    /// (`partial_width == Some(w)`) directly from the height-8 flat level slices (`0` re-hashes!).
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
        let tree_h = (tile_level as usize) * MTC_TILE_HEIGHT;
        if tree_h >= self.levels.len() {
            return Err("HASH_TILE_LEVEL_NOT_YET_POPULATED".into());
        }
        let start_u64 = tile_index
            .checked_mul(MTC_TILE_WIDTH as u64)
            .ok_or("HASH_TILE_INDEX_OVERFLOW")?;
        let end_u64 = start_u64
            .checked_add(width as u64)
            .ok_or("HASH_TILE_END_OVERFLOW")?;
        if end_u64 > MTC_MAX_TREE_SIZE {
            return Err("HASH_TILE_EXCEEDS_UINT48_CAPACITY".into());
        }
        let start = usize::try_from(start_u64).map_err(|_| "HASH_TILE_INDEX_USIZE_OVERFLOW")?;
        let end = usize::try_from(end_u64).map_err(|_| "HASH_TILE_END_USIZE_OVERFLOW")?;
        let slice = self.levels[tree_h]
            .get(start..end)
            .ok_or("HASH_TILE_OUT_OF_BOUNDS")?;
        let mut out = Vec::with_capacity(width * 32);
        for h in slice {
            out.extend_from_slice(h);
        }
        Ok(out)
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
        let start_u64 = tile_index
            .checked_mul(MTC_TILE_WIDTH as u64)
            .ok_or("ENTRY_BUNDLE_INDEX_OVERFLOW")?;
        let end_u64 = start_u64
            .checked_add(width as u64)
            .ok_or("ENTRY_BUNDLE_END_OVERFLOW")?;
        if end_u64 > MTC_MAX_TREE_SIZE {
            return Err("ENTRY_BUNDLE_EXCEEDS_UINT48_CAPACITY".into());
        }
        let start = usize::try_from(start_u64).map_err(|_| "ENTRY_BUNDLE_INDEX_USIZE_OVERFLOW")?;
        let end = usize::try_from(end_u64).map_err(|_| "ENTRY_BUNDLE_END_USIZE_OVERFLOW")?;
        let slice = self
            .encoded_entries
            .get(start..end)
            .ok_or("ENTRY_BUNDLE_OUT_OF_BOUNDS")?;
        Ok(encode_entry_bundle_slice(slice))
    }

    /// Serves any `C2SP tlog-tiles` relative path (`tile/<L>/...` or `tile/entries/...`).
    pub fn serve_c2sp_tile_path(&self, rel_path: &str) -> Result<Vec<u8>, String> {
        match parse_c2sp_tile_rel_path(rel_path)? {
            C2spTileRequest::HashTile {
                level,
                tile_index,
                partial_width,
            } => self.read_hash_tile(level, tile_index, partial_width),
            C2spTileRequest::EntryBundle {
                tile_index,
                partial_width,
            } => self.read_entry_bundle(tile_index, partial_width),
        }
    }

    /// Reads raw `MTCLogEntry` at 0-based `index`.
    pub fn get_entry(&self, index: u64) -> Result<MtcLogEntry, String> {
        let wire = self
            .encoded_entries
            .get(index as usize)
            .ok_or_else(|| format!("MTC_ENTRY_NOT_FOUND: index={index}"))?;
        MtcLogEntry::decode(wire)
    }

    /// Publishes a new `MtcCheckpoint` covering `[prev_checkpoint_size, current_tree_size)` (`draft-09` §6.3),
    /// calling `sign_fn(cosigned_subtree)` to collect sorted cosignatures for the checkpoint and
    /// its `<= 2` covering subtrees.
    pub fn mint_checkpoint<F>(
        &mut self,
        timestamp_unix: u64,
        mut sign_fn: F,
    ) -> Result<MtcCheckpoint, String>
    where
        F: FnMut(&CosignedSubtree) -> Result<Vec<MtcCosignature>, String>,
    {
        if timestamp_unix == 0 {
            return Err("CHECKPOINT_TIMESTAMP_MUST_BE_NON_ZERO".into());
        }
        let prev_size = self
            .latest_checkpoint
            .as_ref()
            .map_or(0, |cp| cp.tree_size);
        let tree_size = self.tree_size();
        let root_hash = self.root_hash();
        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, tree_size)?;
        let lh = self.subtree_hash_unchecked(ls, le);
        let rh = self.subtree_hash_unchecked(rs, re);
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
            // Single aligned subtree `[0, tree_size)` covers everything cleanly:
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
        };
        self.latest_checkpoint = Some(cp.clone());
        if self.log_dir.is_some() {
            self.persist_metadata_and_tails(timestamp_unix)?;
        }
        Ok(cp)
    }

    /// Allocates a new Landmark strictly up to the latest policy-cosigned checkpoint boundary
    /// (`draft-09` §6.4.2, `M06` — uncheckpointed leaves are never promoted to Landmarks!).
    pub fn allocate_landmark(
        &mut self,
        now_unix: u64,
        max_cert_lifetime_secs: u64,
    ) -> Result<Option<MtcLandmarkRecord>, String> {
        let prev_rec = self.landmarks.records.last().unwrap();
        let Some(ref cp) = self.latest_checkpoint else {
            if self.tree_size() == prev_rec.tree_size {
                return Ok(None);
            }
            return Err("LANDMARK_REQUIRES_COSIGNED_CHECKPOINT".into());
        };
        let has_ca_sig = cp
            .checkpoint_signatures
            .iter()
            .any(|s| s.cosigner_id == self.ca_id);
        let mirror_sig_count = cp
            .checkpoint_signatures
            .iter()
            .filter(|s| s.cosigner_id != self.ca_id)
            .count();
        let min_mirrors = match self.track {
            MtcCaTrack::TrackAPublicWebPki => 2,
            MtcCaTrack::TrackBSovereignAgent => 0,
        };
        if !has_ca_sig || mirror_sig_count < min_mirrors {
            return Err("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM".into());
        }
        let target_size = cp.tree_size;
        if target_size > self.tree_size() {
            return Err("LANDMARK_CHECKPOINT_EXCEEDS_LOG_TREE_SIZE".into());
        }
        if target_size <= prev_rec.tree_size {
            return Ok(None);
        }
        let prev_size = prev_rec.tree_size;
        let prev_exp = prev_rec.expiry_unix;
        let lm_number = prev_rec.landmark_number + 1;
        // `draft-09` §6.4.1: expiry MUST be >= previous landmark expiry AND >= every covered entry's `notAfter`!
        let expiry_unix = now_unix
            .saturating_add(max_cert_lifetime_secs)
            .max(self.max_not_after_unix.saturating_add(1))
            .max(prev_exp);

        let ((ls, le), (rs, re)) = find_covering_subtrees(prev_size, target_size)?;
        let rec = MtcLandmarkRecord {
            landmark_number: lm_number,
            tree_size: target_size,
            expiry_unix,
            left_subtree: AlignedSubtreeDigest {
                start: ls,
                end: le,
                subtree_hash: ByteArray::new(self.subtree_hash_unchecked(ls, le)),
            },
            right_subtree: AlignedSubtreeDigest {
                start: rs,
                end: re,
                subtree_hash: ByteArray::new(self.subtree_hash_unchecked(rs, re)),
            },
        };
        self.landmarks.records.push(rec.clone());
        if self.log_dir.is_some() {
            self.persist_metadata_and_tails(now_unix)?;
        }
        Ok(Some(rec))
    }

    fn flush_newly_sealed_tiles_and_tails(&mut self, now_unix: u64) -> Result<(), String> {
        let Some(ref dir) = self.log_dir else {
            return Ok(());
        };
        let dir = dir.clone();

        // 1. Write any newly completed immutable `8,192 B` full hash tiles across levels `0..=6`:
        for lvl in 0..7usize {
            let tree_h = lvl * MTC_TILE_HEIGHT;
            if tree_h >= self.levels.len() {
                break;
            }
            let completed_full = (self.levels[tree_h].len() / MTC_TILE_WIDTH) as u64;
            while self.flushed_full_hash_tiles[lvl] < completed_full {
                let t_idx = self.flushed_full_hash_tiles[lvl];
                let bytes = self.read_hash_tile(lvl as u8, t_idx, None)?;
                debug_assert_eq!(bytes.len(), MTC_FULL_TILE_BYTES);
                let rel = format_c2sp_hash_tile_path(lvl as u8, t_idx, None);
                atomic_write_file(&dir.join(rel), &bytes)?;
                self.flushed_full_hash_tiles[lvl] += 1;
            }
            // Write trailing partial hash tile `.p/<W>` if non-empty:
            let rem = self.levels[tree_h].len() % MTC_TILE_WIDTH;
            if rem > 0 {
                let bytes = self.read_hash_tile(lvl as u8, completed_full, Some(rem as u16))?;
                let rel = format_c2sp_hash_tile_path(lvl as u8, completed_full, Some(rem as u16));
                atomic_write_file(&dir.join(rel), &bytes)?;
            }
        }

        // 2. Write any newly completed full entry bundles (`256` entries) + trailing partial bundle:
        let completed_bundles = (self.encoded_entries.len() / MTC_TILE_WIDTH) as u64;
        while self.flushed_full_entry_tiles < completed_bundles {
            let b_idx = self.flushed_full_entry_tiles;
            let bytes = self.read_entry_bundle(b_idx, None)?;
            let rel = format_c2sp_entry_bundle_path(b_idx, None);
            atomic_write_file(&dir.join(rel), &bytes)?;
            self.flushed_full_entry_tiles += 1;
        }
        let rem_e = self.encoded_entries.len() % MTC_TILE_WIDTH;
        if rem_e > 0 {
            let bytes = self.read_entry_bundle(completed_bundles, Some(rem_e as u16))?;
            let rel = format_c2sp_entry_bundle_path(completed_bundles, Some(rem_e as u16));
            atomic_write_file(&dir.join(rel), &bytes)?;
        }

        self.persist_metadata_and_tails(now_unix)
    }

    fn persist_metadata_and_tails(&self, now_unix: u64) -> Result<(), String> {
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
            landmarks: self.landmarks.clone(),
        };
        let meta_cbor = cbor2::to_canonical_vec(&meta)
            .map_err(|e| format!("ENCODE_LOG_META_CBOR_FAILED: {e}"))?;
        atomic_write_file(&dir.join("meta.cbor"), &meta_cbor)?;

        let lm_text = self.landmarks.encode_c2sp_landmarks_text(now_unix);
        atomic_write_file(&dir.join("landmarks"), lm_text.as_bytes())?;

        if let Some(ref cp) = self.latest_checkpoint {
            let cp_text = cp.to_c2sp_checkpoint_text()?;
            atomic_write_file(&dir.join("checkpoint"), cp_text.as_bytes())?;
        }
        Ok(())
    }
}

fn rebuild_upper_levels_from(levels: &mut Vec<Vec<[u8; 32]>>) {
    let mut h = 0usize;
    loop {
        let pairs = levels[h].len() / 2;
        if pairs == 0 {
            break;
        }
        if h + 1 >= levels.len() {
            levels.push(Vec::with_capacity(pairs));
        }
        let already = levels[h + 1].len();
        if already < pairs {
            let mut newly_built = Vec::with_capacity(pairs - already);
            for k in already..pairs {
                let left = &levels[h][2 * k];
                let right = &levels[h][2 * k + 1];
                newly_built.push(mtc_node_hash(left, right));
            }
            levels[h + 1].extend_from_slice(&newly_built);
        }
        h += 1;
    }
}

fn encode_entry_bundle_slice(entries: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = entries.iter().map(|e| 2 + e.len()).sum();
    let mut out = Vec::with_capacity(total);
    for e in entries {
        out.extend_from_slice(&(e.len() as u16).to_be_bytes());
        out.extend_from_slice(e);
    }
    out
}

fn decode_entry_bundle_into(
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
        let slice = &raw[pos..pos + len];
        let _ = MtcLogEntry::decode(slice)?;
        out.push(slice.to_vec());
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

fn canonicalize_cosigs(sigs: &mut Vec<MtcCosignature>) -> Result<(), String> {
    sigs.sort_by(|a, b| super::compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes()));
    for w in sigs.windows(2) {
        if w[0].cosigner_id == w[1].cosigner_id {
            return Err("DUPLICATE_COSIGNER_ID_IN_CHECKPOINT".into());
        }
    }
    Ok(())
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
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
    }
    fs::rename(&tmp, target).map_err(|e| format!("ATOMIC_RENAME_FAILED: {e}"))?;
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let dir =
                fs::File::open(parent).map_err(|e| format!("OPEN_PARENT_DIR_FAILED: {e}"))?;
            dir.sync_all()
                .map_err(|e| format!("FSYNC_PARENT_DIR_FAILED: {e}"))?;
        }
    }
    Ok(())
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

/// Dual-Track (`Track A <PEN>.1` + `Track B <PEN>.2`) Height-8 Tiled MTC Log Store
/// with `O(1)` retired-generation whole-directory pruning and unified `ct_mmb_root` commitment.
#[derive(Clone, Debug)]
pub struct MtcDualTrackTiledStore {
    pub pen: u64,
    base_dir: Option<PathBuf>,
    track_a_logs: BTreeMap<u16, MtcTiledIssuanceLog>,
    pub track_a_current_log: u16,
    pub track_a_retired_ranges: Vec<RevokedSerialRange>,
    track_b_logs: BTreeMap<u16, MtcTiledIssuanceLog>,
    pub track_b_current_log: u16,
    pub track_b_retired_ranges: Vec<RevokedSerialRange>,
}

impl MtcDualTrackTiledStore {
    /// Creates an in-memory dual-track tiled MTC store (partitioning `log_number` space into
    /// `TRACK_A_INITIAL_LOG_NUMBER = 1` and `TRACK_B_INITIAL_LOG_NUMBER = 0x8001` for disjoint 64-bit serials).
    pub fn new_in_memory(pen: u64) -> Self {
        let ca_a = MtcCaTrack::TrackAPublicWebPki.ca_id(pen);
        let ca_b = MtcCaTrack::TrackBSovereignAgent.ca_id(pen);
        let mut track_a_logs = BTreeMap::new();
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
        let mut track_b_logs = BTreeMap::new();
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

    /// Opens or initializes a persistent disk-backed dual-track height-8 tiled MTC store at `base_dir`.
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
            let mut track_a_logs = BTreeMap::new();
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
            let mut track_b_logs = BTreeMap::new();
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
            let reopened = Self {
                pen: idx.pen,
                base_dir: Some(base_dir),
                track_a_logs,
                track_a_current_log: idx.track_a_current_log,
                track_a_retired_ranges: idx.track_a_retired_ranges,
                track_b_logs,
                track_b_current_log: idx.track_b_current_log,
                track_b_retired_ranges: idx.track_b_retired_ranges,
            };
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
        let mut track_a_logs = BTreeMap::new();
        track_a_logs.insert(
            TRACK_A_INITIAL_LOG_NUMBER,
            MtcTiledIssuanceLog::new(
                ca_a,
                MtcCaTrack::TrackAPublicWebPki,
                TRACK_A_INITIAL_LOG_NUMBER,
                Some(dir_a1),
            )?,
        );
        let mut track_b_logs = BTreeMap::new();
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
        Ok(store)
    }

    #[inline]
    pub fn default_in_memory() -> Self {
        Self::new_in_memory(QTN_DEFAULT_PEN)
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
            MtcCaTrack::TrackAPublicWebPki => self.track_a_logs.get(&log_number),
            MtcCaTrack::TrackBSovereignAgent => self.track_b_logs.get(&log_number),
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

    /// Appends `entries` strictly to `track`'s current active issuance log (`draft-09` §5.2).
    pub fn append_to_current_log(
        &mut self,
        track: MtcCaTrack,
        entries: &[MtcLogEntry],
    ) -> Result<(u16, u64, Vec<u64>), String> {
        let log_no = self.current_log_number(track);
        let (first_idx, serials) = self.current_log_mut(track).append_entries(entries)?;
        Ok((log_no, first_idx, serials))
    }

    /// Atomically pre-validates and commits `track_a_entries` and `track_b_entries` across both
    /// tracks (`S02`): if either track fails validation or disk tile flushing, neither track advances!
    pub fn append_dual_track_atomic(
        &mut self,
        track_a_entries: &[MtcLogEntry],
        track_b_entries: &[MtcLogEntry],
    ) -> Result<((u16, u64, Vec<u64>), (u16, u64, Vec<u64>)), String> {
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

        let prev_a_max_na = self.track_a_logs[&log_a_no].max_not_after_unix;
        self.track_a_logs
            .get_mut(&log_a_no)
            .unwrap()
            .apply_prepared_append(prep_a.0, prep_a.1, prep_a.2, prep_a.3)?;

        if let Err(e) = self
            .track_b_logs
            .get_mut(&log_b_no)
            .unwrap()
            .apply_prepared_append(prep_b.0, prep_b.1, prep_b.2, prep_b.3)
        {
            if !track_a_entries.is_empty() {
                let la = self.track_a_logs.get_mut(&log_a_no).unwrap();
                let n = prep_a.0 as usize;
                la.encoded_entries.truncate(n);
                la.levels.truncate(1);
                la.levels[0].truncate(n);
                rebuild_upper_levels_from(&mut la.levels);
                la.max_not_after_unix = prev_a_max_na;
            }
            return Err(e);
        }
        Ok(((log_a_no, prep_a.0, prep_a.4), (log_b_no, prep_b.0, prep_b.4)))
    }

    /// Commits all retained non-current generations and retired serial ranges into a compact 32-byte
    /// digest (`[0u8; 32]` when only the current active generations exist with zero retired ranges, `S05`).
    pub fn historical_generations_digest(&self) -> [u8; 32] {
        let has_hist_a = self.track_a_logs.len() > 1 || !self.track_a_retired_ranges.is_empty();
        let has_hist_b = self.track_b_logs.len() > 1 || !self.track_b_retired_ranges.is_empty();
        if !has_hist_a && !has_hist_b {
            return [0u8; 32];
        }
        let mut h = Sha256::new();
        h.update(b"QTN-MTC-HIST-GENS-V3|");
        h.update((self.track_a_logs.len().saturating_sub(1) as u32).to_be_bytes());
        for (&no, log) in &self.track_a_logs {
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
        for (&no, log) in &self.track_b_logs {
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

    /// Deterministically commits the dual-track active + retained historical log state into the
    /// unified 32-byte `ct_mmb_root` (`[0u8; 32]` when both logs are empty at initial genesis, `S05`).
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

    /// Rotates `track` to `current_log_number + 1` (`draft-09` §5.2), freezing the previous log
    /// so it can be cleanly pruned in `O(1)` once all its certificates expire.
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
        let dir = self
            .base_dir
            .as_ref()
            .map(|b| Self::generation_dir(b, track, next));
        let new_log = MtcTiledIssuanceLog::new(ca_id, track, next, dir)?;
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
        Ok(next)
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
                    if dir.exists() {
                        let _ = fs::remove_dir_all(&dir);
                    }
                }
            }
        }
    }

    /// Two-phase generation retirement (`S06`):
    /// 1. **Logical retirement (`O(1)` per expired generation)**: atomically records
    ///    `[log_no << 48, (log_no << 48) | 0xFFFF_FFFF_FFFF]` into `retired_ranges`, drops `log_no`
    ///    from the active generation index, and `fsync`s `store_index.cbor` **before** unlinking
    ///    any files on disk (so an interrupted prune can never leave `store_index.cbor` pointing
    ///    at a deleted directory!).
    /// 2. **Physical reclamation (idempotent, proportional to generation tile count)**: removes
    ///    `<base_dir>/<track>/log-<log_no>/` (also retried automatically by `sweep_retired_directories`).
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
                MtcCaTrack::TrackAPublicWebPki => (
                    &mut self.track_a_logs,
                    &mut self.track_a_retired_ranges,
                ),
                MtcCaTrack::TrackBSovereignAgent => (
                    &mut self.track_b_logs,
                    &mut self.track_b_retired_ranges,
                ),
            };
            for &no in &candidates {
                let start_s = (no as u64) << 48;
                let end_s = start_s | 0x0000_FFFF_FFFF_FFFF;
                let range = RevokedSerialRange::inclusive(start_s, end_s);
                if !retired.contains(&range) {
                    retired.push(range);
                }
                if let Some(removed) = logs.remove(&no) {
                    if let Some(dir) = removed.log_dir {
                        dirs_to_unlink.push(dir);
                    }
                }
            }
        }
        // Persist logical retirement index FIRST before unlinking directories (`S06`):
        self.persist_index()?;

        for dir in dirs_to_unlink {
            if dir.exists() {
                fs::remove_dir_all(&dir)
                    .map_err(|e| format!("PRUNE_REMOVE_DIR_FAILED: {e}"))?;
            }
        }
        Ok(candidates)
    }

    /// Serializes all retained generations, entries, landmarks, checkpoints, and retired ranges into
    /// canonical CBOR bytes for `CertRegistrySnapshot` / `QtnStorageEngine` recovery (`M05`, `S05`).
    pub fn to_portable_snapshot_bytes(&self) -> Result<Vec<u8>, String> {
        let export_gens = |map: &BTreeMap<u16, MtcTiledIssuanceLog>| -> Vec<PortableGenerationSnapshot> {
            map.iter()
                .map(|(&no, log)| PortableGenerationSnapshot {
                    log_number: no,
                    encoded_entries: log
                        .encoded_entries
                        .iter()
                        .map(|e| ByteBuf::from(e.clone()))
                        .collect(),
                    max_not_after_unix: log.max_not_after_unix,
                    latest_checkpoint: log.latest_checkpoint.clone(),
                    landmarks: log.landmarks.clone(),
                })
                .collect()
        };
        let snap = PortableDualTrackStoreSnapshot {
            pen: self.pen,
            track_a_current_log: self.track_a_current_log,
            track_a_retired_ranges: self.track_a_retired_ranges.clone(),
            track_a_generations: export_gens(&self.track_a_logs),
            track_b_current_log: self.track_b_current_log,
            track_b_retired_ranges: self.track_b_retired_ranges.clone(),
            track_b_generations: export_gens(&self.track_b_logs),
        };
        cbor2::to_canonical_vec(&snap).map_err(|e| format!("ENCODE_MTC_STORE_SNAPSHOT: {e}"))
    }

    /// Reconstructs and cryptographically verifies an in-memory `MtcDualTrackTiledStore` (including
    /// historical rotated generations, active landmarks, checkpoints, and retired ranges; `M05`, `S05`).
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
         -> Result<BTreeMap<u16, MtcTiledIssuanceLog>, String> {
            let ca_id = track.ca_id(snap.pen);
            let mut out = BTreeMap::new();
            for g in gens {
                if !track.allows_log_number(g.log_number) || out.contains_key(&g.log_number) {
                    return Err("MTC_STORE_SNAPSHOT_INVALID_OR_DUPLICATE_GENERATION".into());
                }
                let n = g.encoded_entries.len();
                let mut encoded_entries = Vec::with_capacity(n);
                let mut levels = vec![Vec::with_capacity(n)];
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
                    levels[0].push(mtc_leaf_hash(&v));
                    encoded_entries.push(v);
                }
                rebuild_upper_levels_from(&mut levels);
                let log = MtcTiledIssuanceLog {
                    ca_id: ca_id.clone(),
                    track,
                    log_number: g.log_number,
                    levels,
                    encoded_entries,
                    max_not_after_unix: g.max_not_after_unix.max(recomputed_max_na),
                    latest_checkpoint: g.latest_checkpoint,
                    landmarks: g.landmarks,
                    flushed_full_hash_tiles: [0; 7],
                    flushed_full_entry_tiles: 0,
                    log_dir: None,
                };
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

    /// Exports the compact `Copy` (`3,136 B`) dual-track binary-carry peak frontier for `O(1)`
    /// speculative block execution without cloning any tile buffers (`W4.1` + `W4.2`).
    pub fn frontier(&self) -> MtcDualTrackFrontier {
        MtcDualTrackFrontier {
            pen: self.pen,
            track_a: self.current_log(MtcCaTrack::TrackAPublicWebPki).frontier(),
            track_b: self.current_log(MtcCaTrack::TrackBSovereignAgent).frontier(),
            historical_generations_digest: self.historical_generations_digest(),
        }
    }

    /// Total appended entries across both active issuance logs.
    #[inline]
    pub fn total_active_entries(&self) -> u64 {
        self.current_log(MtcCaTrack::TrackAPublicWebPki).tree_size()
            + self.current_log(MtcCaTrack::TrackBSovereignAgent).tree_size()
    }
}

/// Compact `Copy` (`1,546 B`) RFC 9162 binary-carry peak accumulator for one MTC issuance log.
///
/// Appending a leaf takes `O(1)` amortized (`<= 48` SHA-256 node hashes) and `root_hash()` folds
/// set-bit peaks from lowest set bit to highest set bit, producing the **100% bit-identical**
/// RFC 9162 `MTH(D_n)` as [`MtcTiledIssuanceLog::root_hash`].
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

    /// Appends one pre-hashed RFC 9162 leaf (`SHA-256(0x00 || entry_tls)`), returning
    /// `(log_number, index, serial_u64)`.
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

    /// Appends one `MtcLogEntry` after validating its canonical TLS encoding.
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

    /// Folds active binary peaks into the exact RFC 9162 `MTH(D_n)` tree head.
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
}

/// Compact `Copy` (`3,104 B`) Dual-Track (`Track A <PEN>.1` + `Track B <PEN>.2`) speculative
/// frontier producing bit-for-bit identical `ct_mmb_root` commitments across standalone
/// `CertRegistryOverlay` and Commonware Simplex `QtnStorageEngine` (`W4.1` + `W4.2`).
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

    /// Produces the exact unified 32-byte `ct_mmb_root` matching
    /// [`MtcDualTrackTiledStore::ct_commitment_root`] bit-for-bit (`[0u8; 32]` at empty genesis).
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

#[cfg(test)]
mod frontier_tests {
    use super::*;
    use crate::mtc_plants::TbsCertLogEntryParams;

    #[test]
    fn dual_track_frontier_matches_tiled_store_for_all_sizes() {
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
    }
}
