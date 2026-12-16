//! Mandatory Clock-Anchored 12-Step IETF PLANTS MTC Verifier (`draft-ietf-plants-merkle-tree-certs-09` §7.2).
//!
//! Eliminates all three critical vulnerabilities of the legacy prototype:
//! 1. **Mandatory `now_unix: u64` parameter** (no clock-free verification API exists): enforces
//!    both X.509 `notBefore <= now_unix <= notAfter`, track `max_cert_lifetime_secs`, AND active
//!    landmark `expiry_unix > now_unix` so old certificates + old tree heads/landmarks never replay.
//! 2. **Mandatory Track A Cosigner Quorum**: enforces `CA Cosigner` + **`>= 2` distinct independent
//!    Mirror Cosigner organizations** (clamped against downgrade on `TrackAPublicWebPki`).
//! 3. **Single-Pass Zero-Allocation Full-TBS Leaf Reconstruction**: hashes every X.509 field
//!    (`version`, `issuer`, `validity`, `subject`, `spki_alg`, `SHA-256(DER(SPKI))`, and full
//!    `extensions` including every secondary SAN and EKU) in `<= 5 µs` on Landmark-Relative MTCs.

use super::{
    compare_cosigner_ids, decode_mtc_serial, encode_mtc_serial, evaluate_subtree_inclusion_proof,
    extract_spki_alg_and_key_bytes, is_valid_subtree, parse_der_positive_u64,
    parse_der_validity_seq, parse_unsigned_mtc_ca_certificate_der, read_uint48_be,
    validate_der_bit_string, validate_mtc_leaf_extensions_policy,
    verify_mtc_revocation_status_signature, CosignedSubtree, MtcCaTrack, MtcCosignerSigAlg,
    TrustAnchorId, DER_ALG_ID_MTC_PROOF, MTC_LOG_ENTRY_TYPE_TBS_CERT, MTC_MAX_TREE_SIZE,
    MTC_MIN_SERIAL,
};
use crate::csr::DerReader;
use crate::ring::ct_eq_bytes;
use cbor2::Cbor;
use core::cmp::Ordering;
use fips204::{
    ml_dsa_44, ml_dsa_65,
    traits::{SerDes, Verifier},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Half-open revoked serial range `[start_inclusive, end_exclusive)` (`draft-09` §7.1 & §7.5).
///
/// Use [`RevokedSerialRange::inclusive`] for closed intervals `[min, max]` (including `max == u64::MAX`)
/// and [`RevokedSerialRange::single`] for single-certificate revocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub struct RevokedSerialRange {
    #[cbor(key = 1)]
    pub start_inclusive: u64,
    #[cbor(key = 2)]
    pub end_inclusive: u64,
}

impl RevokedSerialRange {
    #[inline]
    pub const fn inclusive(start_inclusive: u64, end_inclusive: u64) -> Self {
        Self {
            start_inclusive,
            end_inclusive,
        }
    }

    #[inline]
    pub const fn single(serial: u64) -> Self {
        Self {
            start_inclusive: serial,
            end_inclusive: serial,
        }
    }

    /// Half-open `[start, end)` helper; returns `None` if `start >= end`.
    #[inline]
    pub const fn half_open(start: u64, end: u64) -> Option<Self> {
        if start < end {
            Some(Self {
                start_inclusive: start,
                end_inclusive: end - 1,
            })
        } else {
            None
        }
    }

    #[inline]
    pub const fn contains(&self, serial: u64) -> bool {
        serial >= self.start_inclusive && serial <= self.end_inclusive
    }
}

/// Predistributed trusted Landmark subtree (`draft-09` §6.4.1 & §7.4).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TrustedLandmarkSubtree {
    #[cbor(key = 1)]
    pub log_number: u16,
    #[cbor(key = 2)]
    pub landmark_number: u64,
    #[cbor(key = 3)]
    pub start: u64,
    #[cbor(key = 4)]
    pub end: u64,
    #[cbor(key = 5)]
    pub subtree_hash: [u8; 32],
    #[cbor(key = 6)]
    pub expiry_unix: u64,
}

/// Configured CA or external Mirror/Witness Cosigner public key (`draft-09` §7.1 & §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedCosignerKey {
    pub cosigner_id: TrustAnchorId,
    /// Independent operator organization identifier (e.g. `"qtn-ca"`, `"cloudflare-mirror"`, `"digicert-mirror"`).
    /// Multiple keys sharing the same `operator_org_id` count as **at most 1** independent Mirror organization!
    pub operator_org_id: String,
    pub is_ca_cosigner: bool,
    pub sig_alg: MtcCosignerSigAlg,
    pub public_key_bytes: Vec<u8>,
}

impl TrustedCosignerKey {
    /// Load the mirror roster from an operator-selected cosigners.json document.
    pub fn mirrors_from_json(cosigners_json: &serde_json::Value) -> Result<Vec<Self>, String> {
        let mut mirror_cosigners = Vec::new();
        if let Some(arr) = cosigners_json["mirrorCosigners"].as_array() {
            for item in arr {
                let id_hex = item["cosignerIdRelOidHex"]
                    .as_str()
                    .ok_or("mirrorCosigners entry missing cosignerIdRelOidHex")?;
                let id_bytes = hex::decode(id_hex).map_err(|e| e.to_string())?;
                let cosigner_id = TrustAnchorId::from_der_relative_oid(&id_bytes)?;
                let operator_org_id = item["operatorOrg"]
                    .as_str()
                    .ok_or("mirrorCosigners entry missing operatorOrg")?
                    .to_string();
                let pk_hex = item["publicKeyHex"]
                    .as_str()
                    .ok_or("mirrorCosigners entry missing publicKeyHex")?;
                let public_key_bytes = hex::decode(pk_hex).map_err(|e| e.to_string())?;
                let sig_alg = match item["alg"].as_str().unwrap_or("ML-DSA-65") {
                    "ML-DSA-65" => MtcCosignerSigAlg::MlDsa65,
                    "ML-DSA-44" => MtcCosignerSigAlg::MlDsa44,
                    other => return Err(format!("unsupported cosigner alg '{}'", other)),
                };
                mirror_cosigners.push(TrustedCosignerKey {
                    cosigner_id,
                    operator_org_id,
                    is_ca_cosigner: false,
                    sig_alg,
                    public_key_bytes,
                });
            }
        }

        Ok(mirror_cosigners)
    }
}

// Keep the parsed key inseparable from the immutable identity and key ID.
// Caller-owned TrustedCosignerKey fields may change between configurations.
#[derive(Clone)]
enum ParsedPublicKey {
    Small(Arc<ml_dsa_44::PublicKey>),
    Large(Arc<ml_dsa_65::PublicKey>),
}

#[derive(Clone)]
pub(super) struct PreparedCosigner {
    pub key: TrustedCosignerKey,
    pub name: String,
    pub kid: [u8; 4],
    parsed: ParsedPublicKey,
}

impl std::fmt::Debug for PreparedCosigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedCosigner")
            .field("name", &self.name)
            .field("kid", &self.kid)
            .finish()
    }
}

impl PreparedCosigner {
    fn new(key: TrustedCosignerKey) -> Result<Self, String> {
        let name = key.cosigner_id.to_mtc_origin_string()?;
        let kid = super::tiled_log::compute_c2sp_cosigner_key_id(
            &name,
            key.sig_alg,
            &key.public_key_bytes,
        );
        let pk = key.public_key_bytes.as_slice();
        let parsed = match key.sig_alg {
            MtcCosignerSigAlg::MlDsa44 => ParsedPublicKey::Small(Arc::new(
                ml_dsa_44::PublicKey::try_from_bytes(
                    pk.try_into().map_err(|_| "INVALID_ML_DSA_44_PK_LEN")?,
                )
                .map_err(|_| "MALFORMED_ML_DSA_44_PK")?,
            )),
            MtcCosignerSigAlg::MlDsa65 => ParsedPublicKey::Large(Arc::new(
                ml_dsa_65::PublicKey::try_from_bytes(
                    pk.try_into().map_err(|_| "INVALID_ML_DSA_65_PK_LEN")?,
                )
                .map_err(|_| "MALFORMED_ML_DSA_65_PK")?,
            )),
        };
        Ok(Self {
            key,
            name,
            kid,
            parsed,
        })
    }

    pub(super) fn verify(&self, target: &CosignedSubtree, origin: &str, sig: &[u8]) -> bool {
        let Ok(msg) = target.signing_bytes_with_origins(&self.name, origin) else {
            return false;
        };
        match &self.parsed {
            ParsedPublicKey::Small(pk) => sig.try_into().is_ok_and(|s| pk.verify(&msg, s, b"")),
            ParsedPublicKey::Large(pk) => sig.try_into().is_ok_and(|s| pk.verify(&msg, s, b"")),
        }
    }
}

/// Relying-party cosigner quorum policy (`draft-09` §7.3 & Chrome CQRP `QTN-REFACTOR-MTC-V3` §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtcCosignerPolicy {
    pub require_ca_cosigner: bool,
    pub min_independent_mirror_orgs: usize,
}

impl MtcCosignerPolicy {
    /// Mandatory Track A public WebPKI CQRP policy: 1 CA Cosigner + `>= 2` independent Mirror orgs.
    pub const fn track_a_cqrp() -> Self {
        Self {
            require_ca_cosigner: true,
            min_independent_mirror_orgs: 2,
        }
    }

    /// Default Track B sovereign / AI-agent policy: 1 CA Cosigner + `>= 1` independent Mirror/Witness org.
    pub const fn track_b_default() -> Self {
        Self {
            require_ca_cosigner: true,
            min_independent_mirror_orgs: 1,
        }
    }
}

/// Structured verification failure reasons returned by [`verify_mtc_certificate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MtcVerifyError {
    MalformedDer(&'static str),
    InvalidSignatureAlgorithm(&'static str),
    MalformedMtcProof(String),
    IssuerMismatch,
    CertificateNotYetValid { now_unix: u64, not_before_unix: u64 },
    CertificateExpired { now_unix: u64, not_after_unix: u64 },
    CertificateLifetimeExceedsPolicy { lifetime_secs: u64, max_secs: u64 },
    SerialOutOfCaBounds { serial: u64, min_serial: u64, max_serial: u64 },
    SerialRevoked(u64),
    RevocationStatusExpired { issued_at_unix: u64, expires_at_unix: u64, now_unix: u64 },
    RevocationStatusNotYetValid { issued_at_unix: u64, now_unix: u64 },
    InvalidSerialLogNumber,
    PolicyViolation(&'static str),
    SubtreeInclusionFailed(String),
    LandmarkSubtreeHashMismatch,
    LandmarkExpired { landmark_number: u64, expiry_unix: u64, now_unix: u64 },
    InsufficientCosignerQuorum {
        ca_cosigner_ok: bool,
        verified_mirror_orgs: usize,
        required_mirror_orgs: usize,
    },
}

impl core::fmt::Display for MtcVerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// How the verified MTC subtree was authenticated (`draft-09` §7.2 Steps 11 vs 12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MtcAuthMode {
    /// Authenticated in `O(log N)` hashes with **0 asymmetric signature verifications** via an active Landmark.
    LandmarkRelative { landmark_number: u64 },
    /// Authenticated via live CA Cosigner + independent Mirror Cosigner quorum (`timestamp == 0`).
    StandaloneCosigned {
        verified_cosigner_ids: Vec<TrustAnchorId>,
        verified_mirror_orgs: Vec<String>,
    },
}

/// Output of a successful 12-step [`verify_mtc_certificate`] invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMtcCertificate {
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub serial_number: u64,
    pub log_number: u16,
    pub entry_index: u64,
    pub subtree_start: u64,
    pub subtree_end: u64,
    pub entry_hash: [u8; 32],
    pub subtree_hash: [u8; 32],
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub auth_mode: MtcAuthMode,
}

/// Relying-party verification context anchored to a single MTC CA Trust Anchor (`draft-09` §7.1).
#[derive(Clone, Debug)]
pub struct MtcVerifierContext {
    pub ca_id: TrustAnchorId,
    expected_issuer_dn_tlv: Vec<u8>,
    pub track: MtcCaTrack,
    pub min_serial: u64,
    pub max_serial: u64,
    pub max_cert_lifetime_secs: u64,
    pub policy: MtcCosignerPolicy,
    /// Implicit CA serial-bound revocation ranges (`[0, min_serial)` and `(max_serial, u64::MAX]`).
    base_serial_bound_ranges: Vec<RevokedSerialRange>,
    revoked_ranges: Vec<RevokedSerialRange>,
    /// Freshness window of the currently loaded CA-signed revocation status (`M05`).
    pub revocation_status_issued_at_unix: Option<u64>,
    pub revocation_status_expires_at_unix: Option<u64>,
    /// Keyed by `(log_number, start, end)` for `O(log K)` zero-allocation Landmark lookup.
    trusted_subtrees: BTreeMap<(u16, u64, u64), TrustedLandmarkSubtree>,
    /// Keyed by binary `cosigner_id` bytes for zero-allocation lookup.
    trusted_cosigners: BTreeMap<Vec<u8>, PreparedCosigner>,
}

impl MtcVerifierContext {
    /// Constructs a hardened `MtcVerifierContext` from an RFC 9925 unsigned MTC CA certificate DER,
    /// external Mirror Cosigner keys, active Landmark subtrees, and revoked serial ranges.
    ///
    /// Note: For `MtcCaTrack::TrackAPublicWebPki`, `require_ca_cosigner` is unconditionally forced
    /// to `true` and `min_independent_mirror_orgs` is clamped to `>= 2` (zero downgrade backdoors).
    pub fn from_ca_certificate_der(
        ca_cert_der: &[u8],
        track: MtcCaTrack,
        policy: MtcCosignerPolicy,
        max_cert_lifetime_secs: u64,
        mirror_cosigners: Vec<TrustedCosignerKey>,
        landmarks: Vec<TrustedLandmarkSubtree>,
        mut revoked_ranges: Vec<RevokedSerialRange>,
    ) -> Result<Self, String> {
        let parsed = parse_unsigned_mtc_ca_certificate_der(ca_cert_der)?;
        track.validate_ca_id_and_serial_bounds(
            &parsed.ca_id,
            parsed.min_serial,
            parsed.max_serial,
        )?;
        let enforced_policy = match track {
            MtcCaTrack::TrackAPublicWebPki => MtcCosignerPolicy {
                require_ca_cosigner: true,
                min_independent_mirror_orgs: policy.min_independent_mirror_orgs.max(2),
            },
            MtcCaTrack::TrackBSovereignAgent => MtcCosignerPolicy {
                require_ca_cosigner: true,
                min_independent_mirror_orgs: policy.min_independent_mirror_orgs,
            },
        };
        let enforced_max_lifetime = max_cert_lifetime_secs
            .min(track.default_max_lifetime_secs())
            .max(1);

        // `draft-09` §7.1: implicit revoked ranges `[0, minSerial)` and `(maxSerial, 2^64 - 1]`:
        let mut base_serial_bound_ranges = Vec::with_capacity(2);
        if let Some(low) = RevokedSerialRange::half_open(0, parsed.min_serial) {
            base_serial_bound_ranges.push(low);
            revoked_ranges.push(low);
        }
        if parsed.max_serial < u64::MAX {
            let high = RevokedSerialRange::inclusive(parsed.max_serial + 1, u64::MAX);
            base_serial_bound_ranges.push(high);
            revoked_ranges.push(high);
        }

        let ca_pen = super::decode_relative_oid_arcs(parsed.ca_id.as_bytes())?[0];
        let mut trusted_cosigners = BTreeMap::new();
        let mut seen_public_keys = BTreeSet::new();
        let mut pen_to_org: BTreeMap<u64, String> = BTreeMap::new();
        seen_public_keys.insert(parsed.cosigner_public_key.clone());
        // `draft-09` §5.4 & §7.1: CA Cosigner ID is identical to CA ID!
        trusted_cosigners.insert(
            parsed.ca_id.as_bytes().to_vec(),
            TrustedCosignerKey {
                cosigner_id: parsed.ca_id.clone(),
                operator_org_id: "__ca_cosigner__".into(),
                is_ca_cosigner: true,
                sig_alg: parsed.cosigner_alg,
                public_key_bytes: parsed.cosigner_public_key,
            },
        );
        for mut mc in mirror_cosigners {
            if mc.is_ca_cosigner || mc.cosigner_id == parsed.ca_id {
                return Err("MIRROR_COSIGNER_MUST_NOT_COLLIDE_WITH_CA_COSIGNER".into());
            }
            let mc_pen = super::decode_relative_oid_arcs(mc.cosigner_id.as_bytes())?[0];
            if mc_pen == ca_pen {
                return Err("MIRROR_COSIGNER_MUST_NOT_SHARE_CA_ENTERPRISE_PEN".into());
            }
            let norm_org = mc.operator_org_id.trim().to_ascii_lowercase();
            if norm_org.is_empty() || norm_org == "__ca_cosigner__" {
                return Err("MIRROR_COSIGNER_REQUIRES_DISTINCT_OPERATOR_ORG_ID".into());
            }
            if mc.public_key_bytes.len() != mc.sig_alg.pk_len() {
                return Err("MIRROR_COSIGNER_INVALID_PK_LEN".into());
            }
            if trusted_cosigners.contains_key(mc.cosigner_id.as_bytes()) {
                return Err("MIRROR_COSIGNER_DUPLICATE_COSIGNER_ID".into());
            }
            if !seen_public_keys.insert(mc.public_key_bytes.clone()) {
                return Err("MIRROR_COSIGNER_DUPLICATE_PUBLIC_KEY".into());
            }
            if let Some(prev_org) = pen_to_org.get(&mc_pen) {
                if prev_org != &norm_org {
                    return Err("MIRROR_COSIGNER_PEN_OPERATOR_ORG_CONFLICT".into());
                }
            } else {
                pen_to_org.insert(mc_pen, norm_org.clone());
            }
            // Persist the canonical trimmed lowercase org ID so all downstream quorum counts
            // (Standalone, signed-note checkpoints, gateway) deduplicate consistently (`M01`).
            mc.operator_org_id = norm_org;
            trusted_cosigners.insert(mc.cosigner_id.as_bytes().to_vec(), mc);
        }

        let mut trusted_subtrees = BTreeMap::new();
        for lm in landmarks {
            if lm.log_number == 0 || !is_valid_subtree(lm.start, lm.end) {
                return Err("INVALID_TRUSTED_LANDMARK_SUBTREE".into());
            }
            if !track.allows_log_number(lm.log_number) {
                return Err(format!(
                    "TRUSTED_LANDMARK_LOG_NUMBER_TRACK_MISMATCH: log {} not allowed on {}",
                    lm.log_number,
                    track.slug()
                ));
            }
            // Landmark 0 (`[0, 0)`, `expiry = 0`) is never active (`draft-09` §6.4.1):
            if lm.landmark_number == 0 || lm.start == lm.end {
                continue;
            }
            let max_idx_serial = encode_mtc_serial(lm.log_number, lm.end - 1)?;
            let min_idx_serial = encode_mtc_serial(lm.log_number, lm.start)?;
            if min_idx_serial < parsed.min_serial || max_idx_serial > parsed.max_serial {
                return Err("TRUSTED_LANDMARK_SUBTREE_OUTSIDE_CA_SERIAL_BOUNDS".into());
            }
            let key = (lm.log_number, lm.start, lm.end);
            if let Some(prev) = trusted_subtrees.get(&key) {
                if prev != &lm {
                    return Err("CONFLICTING_DUPLICATE_TRUSTED_LANDMARK_SUBTREE".into());
                }
            } else {
                trusted_subtrees.insert(key, lm);
            }
        }

        let mut normalized_revoked = revoked_ranges;
        normalize_revoked_ranges(&mut normalized_revoked);
        let expected_issuer_dn_tlv = parsed.ca_id.to_pkix_dn_der();
        Ok(Self {
            ca_id: parsed.ca_id,
            expected_issuer_dn_tlv,
            track,
            min_serial: parsed.min_serial,
            max_serial: parsed.max_serial,
            max_cert_lifetime_secs: enforced_max_lifetime,
            policy: enforced_policy,
            base_serial_bound_ranges,
            revoked_ranges: normalized_revoked,
            revocation_status_issued_at_unix: None,
            revocation_status_expires_at_unix: None,
            trusted_subtrees,
            trusted_cosigners: trusted_cosigners
                .into_iter()
                .map(|(id, key)| Ok((id, PreparedCosigner::new(key)?)))
                .collect::<Result<_, String>>()?,
        })
    }

    /// Inserts and merges `range` into the sorted non-overlapping revocation interval set (`MT-07`).
    pub fn add_revoked_range(&mut self, range: RevokedSerialRange) {
        if range.start_inclusive > range.end_inclusive {
            return;
        }
        let idx = self
            .revoked_ranges
            .partition_point(|r| r.start_inclusive <= range.start_inclusive);
        self.revoked_ranges.insert(idx, range);
        normalize_revoked_ranges(&mut self.revoked_ranges);
    }

    /// Batch-inserts an arbitrary iterator of revoked serial ranges in `O(R log R)` total time with
    /// a single sort + merge pass (`R2-MT-04`).
    pub fn add_revoked_ranges_batch(&mut self, ranges: impl IntoIterator<Item = RevokedSerialRange>) {
        let prev_len = self.revoked_ranges.len();
        self.revoked_ranges
            .extend(ranges.into_iter().filter(|r| r.start_inclusive <= r.end_inclusive));
        if self.revoked_ranges.len() > prev_len {
            normalize_revoked_ranges(&mut self.revoked_ranges);
        }
    }

    /// Sets the freshness window `[issued_at_unix, expires_at_unix]` enforced on every
    /// [`verify_mtc_certificate`] call against `now_unix` (`M05`).
    pub fn set_revocation_status_validity(
        &mut self,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<(), String> {
        if expires_at_unix < issued_at_unix {
            return Err("MTC_REVOCATION_STATUS_INVALID_VALIDITY_WINDOW".into());
        }
        self.revocation_status_issued_at_unix = Some(issued_at_unix);
        self.revocation_status_expires_at_unix = Some(expires_at_unix);
        Ok(())
    }

    /// Cryptographically verifies a CA-signed revocation status payload against this context's
    /// pinned CA Cosigner key at `now_unix`, then atomically replaces the active revocation range
    /// set (`O(R log R)`) and refreshes its expiry deadline (`M05`, `R2-MT-04`).
    #[allow(clippy::too_many_arguments)]
    pub fn update_verified_revocation_status(
        &mut self,
        issued_at_unix: u64,
        expires_at_unix: u64,
        current_log_number: u16,
        revoked_serials: &[u64],
        retired_ranges: &[RevokedSerialRange],
        signature_bytes: &[u8],
        now_unix: u64,
    ) -> Result<(), String> {
        if self
            .revocation_status_issued_at_unix
            .is_some_and(|prev| issued_at_unix < prev)
        {
            return Err("STALE_MTC_REVOCATION_STATUS_ROLLBACK".into());
        }
        let ca_key = self
            .trusted_cosigner(self.ca_id.as_bytes())
            .ok_or("MTC_VERIFIER_MISSING_CA_COSIGNER_KEY")?;
        verify_mtc_revocation_status_signature(
            &self.ca_id,
            ca_key.sig_alg,
            &ca_key.public_key_bytes,
            issued_at_unix,
            expires_at_unix,
            current_log_number,
            revoked_serials,
            retired_ranges,
            signature_bytes,
            now_unix,
        )?;
        let mut next_ranges = Vec::with_capacity(
            self.base_serial_bound_ranges.len() + retired_ranges.len() + revoked_serials.len(),
        );
        next_ranges.extend_from_slice(&self.base_serial_bound_ranges);
        next_ranges.extend_from_slice(retired_ranges);
        next_ranges.extend(revoked_serials.iter().copied().map(RevokedSerialRange::single));
        normalize_revoked_ranges(&mut next_ranges);
        self.revoked_ranges = next_ranges;
        self.revocation_status_issued_at_unix = Some(issued_at_unix);
        self.revocation_status_expires_at_unix = Some(expires_at_unix);
        Ok(())
    }

    pub fn revoke_single_serial(&mut self, serial: u64) {
        self.add_revoked_range(RevokedSerialRange::single(serial));
    }

    pub fn upsert_trusted_landmark_subtree(&mut self, lm: TrustedLandmarkSubtree) -> Result<(), String> {
        if lm.log_number == 0 || !is_valid_subtree(lm.start, lm.end) {
            return Err("INVALID_TRUSTED_LANDMARK_SUBTREE".into());
        }
        if !self.track.allows_log_number(lm.log_number) {
            return Err("TRUSTED_LANDMARK_LOG_NUMBER_TRACK_MISMATCH".into());
        }
        if lm.landmark_number > 0 && lm.start < lm.end {
            let max_idx_serial = encode_mtc_serial(lm.log_number, lm.end - 1)?;
            let min_idx_serial = encode_mtc_serial(lm.log_number, lm.start)?;
            if min_idx_serial < self.min_serial || max_idx_serial > self.max_serial {
                return Err("TRUSTED_LANDMARK_SUBTREE_OUTSIDE_CA_SERIAL_BOUNDS".into());
            }
            let key = (lm.log_number, lm.start, lm.end);
            if let Some(prev) = self.trusted_subtrees.get(&key) {
                if prev != &lm {
                    return Err("CONFLICTING_DUPLICATE_TRUSTED_LANDMARK_SUBTREE".into());
                }
            } else {
                self.trusted_subtrees.insert(key, lm);
            }
        }
        Ok(())
    }

    /// `O(log R)` binary search over sorted, merged, disjoint `revoked_ranges` (`MT-07`).
    #[inline]
    pub fn is_serial_revoked(&self, serial: u64) -> bool {
        let idx = self
            .revoked_ranges
            .partition_point(|r| r.start_inclusive <= serial);
        idx > 0 && serial <= self.revoked_ranges[idx - 1].end_inclusive
    }

    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn verify_mirror_signature(
        &self,
        id: &TrustAnchorId,
        target: &CosignedSubtree,
        sig: &[u8],
    ) -> Result<bool, String> {
        let Some(key) = self.prepared_cosigner(id.as_bytes()) else {
            return Ok(false);
        };
        Ok(!key.key.is_ca_cosigner
            && key.verify(target, &target.log_id.to_mtc_origin_string()?, sig))
    }

    pub fn trusted_cosigner(&self, cosigner_id_bytes: &[u8]) -> Option<&TrustedCosignerKey> {
        self.prepared_cosigner(cosigner_id_bytes).map(|v| &v.key)
    }

    pub(super) fn prepared_cosigner(&self, id: &[u8]) -> Option<&PreparedCosigner> {
        self.trusted_cosigners.get(id)
    }
}

fn normalize_revoked_ranges(ranges: &mut Vec<RevokedSerialRange>) {
    ranges.retain(|r| r.start_inclusive <= r.end_inclusive);
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|r| (r.start_inclusive, r.end_inclusive));
    let mut write = 0usize;
    for read in 1..ranges.len() {
        let next = ranges[read];
        if next.start_inclusive <= ranges[write].end_inclusive.saturating_add(1) {
            if next.end_inclusive > ranges[write].end_inclusive {
                ranges[write].end_inclusive = next.end_inclusive;
            }
        } else {
            write += 1;
            ranges[write] = next;
        }
    }
    ranges.truncate(write + 1);
}

struct BorrowedCosignature<'a> {
    cosigner_id_bytes: &'a [u8],
    sig_bytes: &'a [u8],
}

struct BorrowedMtcProof<'a> {
    extensions_wire: &'a [u8],
    start: u64,
    end: u64,
    inclusion_proof: &'a [u8],
    signatures_wire: &'a [u8],
}

impl<'a> BorrowedMtcProof<'a> {
    /// Zero-allocation wire validation of `MTCProof` (`draft-09` §6.2 & §7.2 Step 2).
    #[inline]
    fn parse(raw: &'a [u8]) -> Result<Self, MtcVerifyError> {
        if raw.len() < 2 + 6 + 6 + 2 + 3 {
            return Err(MtcVerifyError::MalformedMtcProof(
                "MTCProof shorter than 19-byte minimum header".into(),
            ));
        }
        let ext_total = u16::from_be_bytes([raw[0], raw[1]]) as usize;
        let ext_end = 2 + ext_total;
        if ext_end + 17 > raw.len() {
            return Err(MtcVerifyError::MalformedMtcProof(
                "MTCProof extensions exceed buffer".into(),
            ));
        }
        // Validate strictly ascending unique `extension_type`s with zero allocation:
        let mut cur = 2usize;
        let mut prev_ext: Option<u16> = None;
        while cur < ext_end {
            if cur + 4 > ext_end {
                return Err(MtcVerifyError::MalformedMtcProof(
                    "truncated MTCLogEntryExtension header".into(),
                ));
            }
            let et = u16::from_be_bytes([raw[cur], raw[cur + 1]]);
            let el = u16::from_be_bytes([raw[cur + 2], raw[cur + 3]]) as usize;
            cur += 4;
            if let Some(p) = prev_ext {
                if et <= p {
                    return Err(MtcVerifyError::MalformedMtcProof(
                        "MTCLogEntryExtension types not strictly ascending".into(),
                    ));
                }
            }
            prev_ext = Some(et);
            if cur + el > ext_end {
                return Err(MtcVerifyError::MalformedMtcProof(
                    "truncated MTCLogEntryExtension body".into(),
                ));
            }
            cur += el;
        }
        let extensions_wire = &raw[..ext_end];

        let mut pos = ext_end;
        let start = read_uint48_be(&raw[pos..pos + 6]);
        pos += 6;
        let end = read_uint48_be(&raw[pos..pos + 6]);
        pos += 6;
        if start > MTC_MAX_TREE_SIZE || end > MTC_MAX_TREE_SIZE {
            return Err(MtcVerifyError::MalformedMtcProof(
                "uint48 bounds out of range".into(),
            ));
        }

        let inc_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if !inc_len.is_multiple_of(32) || pos + inc_len + 3 > raw.len() {
            return Err(MtcVerifyError::MalformedMtcProof(
                "invalid or truncated inclusion_proof".into(),
            ));
        }
        let inclusion_proof = &raw[pos..pos + inc_len];
        pos += inc_len;

        let sigs_len =
            ((raw[pos] as usize) << 16) | ((raw[pos + 1] as usize) << 8) | (raw[pos + 2] as usize);
        pos += 3;
        if pos + sigs_len != raw.len() {
            return Err(MtcVerifyError::MalformedMtcProof(
                "trailing or truncated bytes after MTCProof.signatures".into(),
            ));
        }
        let signatures_wire = &raw[pos..];

        // Validate cosignature framing & strict `compare_cosigner_ids` ascending uniqueness upfront
        // (even on Landmark-Relative fast path, per `draft-09` §6.2 & §7.2 Step 2!):
        let mut s_pos = 0usize;
        let mut prev_id: Option<&[u8]> = None;
        while s_pos < signatures_wire.len() {
            let id_len = signatures_wire[s_pos] as usize;
            s_pos += 1;
            if id_len == 0
                || id_len > TrustAnchorId::MAX_BYTES
                || s_pos + id_len + 2 > signatures_wire.len()
            {
                return Err(MtcVerifyError::MalformedMtcProof(
                    "invalid cosigner_id length in MTCProof".into(),
                ));
            }
            let id_b = &signatures_wire[s_pos..s_pos + id_len];
            s_pos += id_len;
            validate_relative_oid_fast(id_b)?;
            if let Some(prev) = prev_id {
                if compare_cosigner_ids(prev, id_b) != Ordering::Less {
                    return Err(MtcVerifyError::MalformedMtcProof(
                        "cosigner_ids not strictly ordered or contain duplicate".into(),
                    ));
                }
            }
            prev_id = Some(id_b);
            let sig_len =
                u16::from_be_bytes([signatures_wire[s_pos], signatures_wire[s_pos + 1]]) as usize;
            s_pos += 2;
            if s_pos + sig_len > signatures_wire.len() {
                return Err(MtcVerifyError::MalformedMtcProof(
                    "truncated cosignature payload".into(),
                ));
            }
            s_pos += sig_len;
        }

        Ok(Self {
            extensions_wire,
            start,
            end,
            inclusion_proof,
            signatures_wire,
        })
    }

    fn iter_signatures(&self) -> impl Iterator<Item = BorrowedCosignature<'a>> {
        struct Iter<'b> {
            buf: &'b [u8],
            pos: usize,
        }
        impl<'b> Iterator for Iter<'b> {
            type Item = BorrowedCosignature<'b>;
            fn next(&mut self) -> Option<Self::Item> {
                if self.pos >= self.buf.len() {
                    return None;
                }
                let id_len = self.buf[self.pos] as usize;
                self.pos += 1;
                let id_b = &self.buf[self.pos..self.pos + id_len];
                self.pos += id_len;
                let sig_len =
                    u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]) as usize;
                self.pos += 2;
                let sig_b = &self.buf[self.pos..self.pos + sig_len];
                self.pos += sig_len;
                Some(BorrowedCosignature {
                    cosigner_id_bytes: id_b,
                    sig_bytes: sig_b,
                })
            }
        }
        Iter {
            buf: self.signatures_wire,
            pos: 0,
        }
    }
}

#[inline]
fn validate_relative_oid_fast(raw: &[u8]) -> Result<(), MtcVerifyError> {
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw[pos] == 0x80 {
            return Err(MtcVerifyError::MalformedMtcProof(
                "non-minimal RELATIVE-OID arc leading 0x80".into(),
            ));
        }
        let mut acc: u64 = 0;
        let mut done = false;
        while pos < raw.len() {
            let b = raw[pos];
            pos += 1;
            if acc > (u64::MAX >> 7) {
                return Err(MtcVerifyError::MalformedMtcProof(
                    "RELATIVE-OID arc exceeds u64".into(),
                ));
            }
            acc = (acc << 7) | ((b & 0x7F) as u64);
            if (b & 0x80) == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return Err(MtcVerifyError::MalformedMtcProof(
                "unterminated RELATIVE-OID arc".into(),
            ));
        }
    }
    Ok(())
}

/// Validates leaf X.509v3 extensions against the shared RFC 5280 and Track A / Track B isolation
/// policy (`M11`, zero heap allocations).
fn validate_leaf_extensions_policy(
    exts_seq: &[u8],
    subject_is_empty: bool,
    track: MtcCaTrack,
) -> Result<(), MtcVerifyError> {
    validate_mtc_leaf_extensions_policy(exts_seq, subject_is_empty, track).map_err(|msg| {
        if msg.starts_with("empty X.509")
            || msg.starts_with("invalid ")
            || msg.starts_with("trailing ")
            || msg.starts_with("non-canonical ")
            || msg == "empty or trailing EKU"
        {
            MtcVerifyError::MalformedDer(msg)
        } else {
            MtcVerifyError::PolicyViolation(msg)
        }
    })
}

/// Unverified discovery hint only. Call verify_mtc_certificate before trusting any field.
pub fn mtc_landmark_target(cert_der: &[u8]) -> Result<Option<(u64, u64)>, MtcVerifyError> {
    let (_, proof) = parse_certificate_proof(cert_der)?;
    Ok(proof
        .signatures_wire
        .is_empty()
        .then_some((proof.start, proof.end)))
}

fn parse_certificate_proof(
    cert_der: &[u8],
) -> Result<(&[u8], BorrowedMtcProof<'_>), MtcVerifyError> {
    // Outer `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("outer Certificate is not a DER SEQUENCE"))?;
    if !top.is_empty() {
        return Err(MtcVerifyError::MalformedDer(
            "trailing bytes after outer Certificate SEQUENCE",
        ));
    }

    let mut cr = DerReader::new(cert_seq);
    let (tbs_body, _) = cr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("TBSCertificate is not a DER SEQUENCE"))?;
    let (_, outer_alg_tlv) = cr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("outer signatureAlgorithm is not a SEQUENCE"))?;
    let (sig_bs_body, _) = cr
        .expect_tag(0x03)
        .map_err(|_| MtcVerifyError::MalformedDer("signatureValue is not a BIT STRING"))?;
    if !cr.is_empty() {
        return Err(MtcVerifyError::MalformedDer(
            "extra fields in outer Certificate SEQUENCE",
        ));
    }

    // Step 1 (outer): Check outer `signatureAlgorithm == id-alg-mtcProof` with omitted parameters
    if outer_alg_tlv != DER_ALG_ID_MTC_PROOF {
        return Err(MtcVerifyError::InvalidSignatureAlgorithm(
            "outer signatureAlgorithm must be id-alg-mtcProof with omitted parameters",
        ));
    }
    // Step 2: Check `signatureValue` is an exact multiple of 8 bits (`unused_bits == 0`) & decode `MTCProof`
    if sig_bs_body.is_empty() || sig_bs_body[0] != 0 {
        return Err(MtcVerifyError::MalformedMtcProof(
            "signatureValue BIT STRING must have 0 unused bits".into(),
        ));
    }
    let proof = BorrowedMtcProof::parse(&sig_bs_body[1..])?;

    Ok((tbs_body, proof))
}

/// Mandatory clock-anchored 12-step IETF PLANTS MTC verifier (`draft-ietf-plants-merkle-tree-certs-09` §7.2).
///
/// Requires explicit wall-clock `now_unix` (seconds since UNIX Epoch) and [`MtcVerifierContext`].
pub fn verify_mtc_certificate(
    cert_der: &[u8],
    ctx: &MtcVerifierContext,
    now_unix: u64,
) -> Result<VerifiedMtcCertificate, MtcVerifyError> {
    let (tbs_body, proof) = parse_certificate_proof(cert_der)?;

    // Parse `TBSCertificate` in strict DER order:
    let mut tr = DerReader::new(tbs_body);
    let (ver_body, version_tlv) = tr
        .expect_tag(0xA0)
        .map_err(|_| MtcVerifyError::MalformedDer("TBSCertificate version must be explicit [0]"))?;
    if ver_body != [0x02, 0x01, 0x02] {
        return Err(MtcVerifyError::MalformedDer("TBSCertificate version must be v3(2)"));
    }

    let (serial_bytes, _) = tr
        .expect_tag(0x02)
        .map_err(|_| MtcVerifyError::MalformedDer("serialNumber is not a DER INTEGER"))?;
    // Step 3: `serial` positive and `<= 2^64 - 1`
    let serial = parse_der_positive_u64(serial_bytes)
        .map_err(|_| MtcVerifyError::MalformedDer("serialNumber must be positive 64-bit minimal DER"))?;

    // Step 1 (inner): `TBSCertificate.signature == id-alg-mtcProof` with omitted parameters
    let (_, inner_alg_tlv) = tr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("TBSCertificate.signature is not a SEQUENCE"))?;
    if inner_alg_tlv != DER_ALG_ID_MTC_PROOF {
        return Err(MtcVerifyError::InvalidSignatureAlgorithm(
            "TBSCertificate.signature must be id-alg-mtcProof with omitted parameters",
        ));
    }

    // Issuer MUST match the MTC CA's PKIX DN (`id-rdna-trustAnchorID` RELATIVE-OID):
    let (_, issuer_tlv) = tr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("issuer is not a DER SEQUENCE"))?;
    if issuer_tlv != ctx.expected_issuer_dn_tlv.as_slice() {
        return Err(MtcVerifyError::IssuerMismatch);
    }

    // Mandatory Wall-Clock Validity & Lifetime Enforcement:
    let (val_body, validity_tlv) = tr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("validity is not a DER SEQUENCE"))?;
    let (not_before_unix, not_after_unix) = parse_der_validity_seq(val_body)
        .map_err(|_| MtcVerifyError::MalformedDer("non-canonical X.509 Validity timestamps"))?;
    if now_unix < not_before_unix {
        return Err(MtcVerifyError::CertificateNotYetValid {
            now_unix,
            not_before_unix,
        });
    }
    if now_unix > not_after_unix {
        return Err(MtcVerifyError::CertificateExpired {
            now_unix,
            not_after_unix,
        });
    }
    let lifetime_secs = (not_after_unix - not_before_unix).saturating_add(1);
    if lifetime_secs > ctx.max_cert_lifetime_secs {
        return Err(MtcVerifyError::CertificateLifetimeExceedsPolicy {
            lifetime_secs,
            max_secs: ctx.max_cert_lifetime_secs,
        });
    }

    let (_, subject_tlv) = tr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("subject is not a DER SEQUENCE"))?;
    let (_, spki_tlv) = tr
        .expect_tag(0x30)
        .map_err(|_| MtcVerifyError::MalformedDer("subjectPublicKeyInfo is not a DER SEQUENCE"))?;
    let (spki_alg_tlv, _) = extract_spki_alg_and_key_bytes(spki_tlv)
        .map_err(|_| MtcVerifyError::MalformedDer("malformed SubjectPublicKeyInfo"))?;

    // Capture exact slice after `subjectPublicKeyInfo` for single-pass `entry_hash` (`§7.2` step 10),
    // while strictly validating optional `[1]`, `[2]`, and `[3] extensions`!
    let mut saw_extensions = false;
    let mut last_opt_tag = 0u8;
    let consumed_up_to_spki =
        (spki_tlv.as_ptr() as usize + spki_tlv.len()) - (tbs_body.as_ptr() as usize);
    let tail_after_spki = &tbs_body[consumed_up_to_spki..];

    while !tr.is_empty() {
        let (tag, body, _) = tr
            .next_tlv()
            .map_err(|_| MtcVerifyError::MalformedDer("malformed optional field after SPKI"))?;
        match tag {
            0x81 if last_opt_tag < 0x81 => {
                validate_der_bit_string(body)
                    .map_err(|_| MtcVerifyError::MalformedDer("invalid issuerUniqueID"))?;
                last_opt_tag = 0x81;
            }
            0x82 if last_opt_tag < 0x82 => {
                validate_der_bit_string(body)
                    .map_err(|_| MtcVerifyError::MalformedDer("invalid subjectUniqueID"))?;
                last_opt_tag = 0x82;
            }
            0xA3 if last_opt_tag < 0xA3 => {
                let mut er = DerReader::new(body);
                let (exts_seq, _) = er
                    .expect_tag(0x30)
                    .map_err(|_| MtcVerifyError::MalformedDer("invalid extensions [3] SEQUENCE"))?;
                if !er.is_empty() {
                    return Err(MtcVerifyError::MalformedDer(
                        "trailing bytes inside extensions [3]",
                    ));
                }
                validate_leaf_extensions_policy(
                    exts_seq,
                    subject_tlv == [0x30, 0x00],
                    ctx.track,
                )?;
                saw_extensions = true;
                last_opt_tag = 0xA3;
            }
            _ => {
                return Err(MtcVerifyError::MalformedDer(
                    "unexpected or out-of-order tag after SPKI",
                ));
            }
        }
    }
    if !saw_extensions {
        return Err(MtcVerifyError::PolicyViolation(
            "X.509v3 leaf MTC MUST contain extensions [3]",
        ));
    }

    // Step 3 & 4: Check CA serial bounds, revocation-status freshness (`M05`), & `RevokedSerialRange`s
    if let (Some(issued_at_unix), Some(expires_at_unix)) = (
        ctx.revocation_status_issued_at_unix,
        ctx.revocation_status_expires_at_unix,
    ) {
        const MAX_CLOCK_SKEW_SECS: u64 = 300;
        if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < issued_at_unix {
            return Err(MtcVerifyError::RevocationStatusNotYetValid {
                issued_at_unix,
                now_unix,
            });
        }
        if now_unix > expires_at_unix {
            return Err(MtcVerifyError::RevocationStatusExpired {
                issued_at_unix,
                expires_at_unix,
                now_unix,
            });
        }
    }
    if serial < MTC_MIN_SERIAL || serial < ctx.min_serial || serial > ctx.max_serial {
        return Err(MtcVerifyError::SerialOutOfCaBounds {
            serial,
            min_serial: ctx.min_serial,
            max_serial: ctx.max_serial,
        });
    }
    if ctx.is_serial_revoked(serial) {
        return Err(MtcVerifyError::SerialRevoked(serial));
    }

    // Step 5: Split `serial = (log_number << 48) | index`
    let (log_number, entry_index) =
        decode_mtc_serial(serial).map_err(|_| MtcVerifyError::InvalidSerialLogNumber)?;
    if !ctx.track.allows_log_number(log_number) {
        return Err(MtcVerifyError::InvalidSerialLogNumber);
    }

    // Steps 7–9 (Single-Pass `entry_hash` equivalence per `draft-09` §7.2 lines 2776–2817):
    let spki_sha256: [u8; 32] = Sha256::digest(spki_tlv).into();
    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update([0x00u8]);
    leaf_hasher.update(proof.extensions_wire);
    leaf_hasher.update(MTC_LOG_ENTRY_TYPE_TBS_CERT.to_be_bytes());
    leaf_hasher.update(version_tlv);
    leaf_hasher.update(issuer_tlv);
    leaf_hasher.update(validity_tlv);
    leaf_hasher.update(subject_tlv);
    leaf_hasher.update(spki_alg_tlv);
    leaf_hasher.update([0x04u8, 0x20u8]);
    leaf_hasher.update(spki_sha256);
    leaf_hasher.update(tail_after_spki);
    let entry_hash: [u8; 32] = leaf_hasher.finalize().into();

    // Step 10: Evaluate subtree inclusion proof
    let subtree_hash = evaluate_subtree_inclusion_proof(
        proof.start,
        proof.end,
        entry_index,
        &entry_hash,
        proof.inclusion_proof,
    )
    .map_err(MtcVerifyError::SubtreeInclusionFailed)?;

    // Step 11: Active Trusted Landmark Subtree Fast Path (`0` asymmetric signature checks!)
    if let Some(lm) = ctx.trusted_subtrees.get(&(log_number, proof.start, proof.end)) {
        if now_unix < lm.expiry_unix {
            if !ct_eq_bytes(&subtree_hash, &lm.subtree_hash) {
                return Err(MtcVerifyError::LandmarkSubtreeHashMismatch);
            }
            return Ok(VerifiedMtcCertificate {
                ca_id: ctx.ca_id.clone(),
                track: ctx.track,
                serial_number: serial,
                log_number,
                entry_index,
                subtree_start: proof.start,
                subtree_end: proof.end,
                entry_hash,
                subtree_hash,
                not_before_unix,
                not_after_unix,
                auth_mode: MtcAuthMode::LandmarkRelative {
                    landmark_number: lm.landmark_number,
                },
            });
        } else if proof.signatures_wire.is_empty() {
            return Err(MtcVerifyError::LandmarkExpired {
                landmark_number: lm.landmark_number,
                expiry_unix: lm.expiry_unix,
                now_unix,
            });
        }
    }

    // Step 6 & Step 12: Standalone Cosigner Policy Path (`timestamp == 0`)
    let log_id = ctx
        .ca_id
        .issuance_log_id(log_number)
        .map_err(|_| MtcVerifyError::InvalidSerialLogNumber)?;

    let origin = log_id
        .to_mtc_origin_string()
        .map_err(|_| MtcVerifyError::InvalidSerialLogNumber)?;
    let mut ca_cosigner_ok = false;
    let mut verified_cosigner_ids = Vec::new();
    let mut verified_mirror_orgs_set: BTreeSet<&str> = BTreeSet::new();

    for cs in proof.iter_signatures() {
        // `draft-09` §7.2 Step 12: Unrecognized cosigners (including GREASE) MUST be ignored.
        let Some(prepared) = ctx.prepared_cosigner(cs.cosigner_id_bytes) else {
            continue;
        };
        let trusted_key = &prepared.key;
        let target = CosignedSubtree {
            cosigner_id: trusted_key.cosigner_id.clone(),
            timestamp: 0,
            log_id: log_id.clone(),
            start: proof.start,
            end: proof.end,
            subtree_hash,
        };
        if prepared.verify(&target, &origin, cs.sig_bytes) {
            verified_cosigner_ids.push(trusted_key.cosigner_id.clone());
            if trusted_key.is_ca_cosigner {
                ca_cosigner_ok = true;
            } else {
                verified_mirror_orgs_set.insert(trusted_key.operator_org_id.as_str());
            }
        }
    }

    let ca_satisfied = !ctx.policy.require_ca_cosigner || ca_cosigner_ok;
    let mirror_count = verified_mirror_orgs_set.len();
    if !ca_satisfied || mirror_count < ctx.policy.min_independent_mirror_orgs {
        return Err(MtcVerifyError::InsufficientCosignerQuorum {
            ca_cosigner_ok,
            verified_mirror_orgs: mirror_count,
            required_mirror_orgs: ctx.policy.min_independent_mirror_orgs,
        });
    }

    Ok(VerifiedMtcCertificate {
        ca_id: ctx.ca_id.clone(),
        track: ctx.track,
        serial_number: serial,
        log_number,
        entry_index,
        subtree_start: proof.start,
        subtree_end: proof.end,
        entry_hash,
        subtree_hash,
        not_before_unix,
        not_after_unix,
        auth_mode: MtcAuthMode::StandaloneCosigned {
            verified_cosigner_ids,
            verified_mirror_orgs: verified_mirror_orgs_set
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mtc_plants::{
        assemble_landmark_relative_mtc_x509_der, assemble_mtc_x509_certificate_der,
        assemble_standalone_mtc_x509_der, build_subtree_inclusion_proof_from_leaf_hashes,
        build_tbs_certificate_log_entry, build_unsigned_mtc_ca_certificate_der,
        mth_from_leaf_hashes, sign_cosigned_subtree_mldsa44, MtcCaCertificateParams,
        MtcCosignature, MtcLeafCertParams, MtcLogEntry, MtcProof, OID_ALG_MTC_PROOF,
        OID_ML_DSA_44, QTN_DEFAULT_PEN, TRACK_A_MAX_CERT_LIFETIME_SECS,
        TRACK_A_SHORTLIVED_LIFETIME_SECS,
    };
    use crate::x509::{
        der_bit_string, der_oid, der_seq, der_uint_u64, DistinguishedName, OID_KP_CLIENT_AUTH,
        OID_KP_SERVER_AUTH,
    };
    use fips204::{
        ml_dsa_44, ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use serde_bytes::ByteBuf;
    use std::time::Instant;

    fn sample_dn(cn: &str) -> Vec<u8> {
        DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: cn.into(),
        }
        .to_der()
    }

    struct TrackAFixture {
        ca_id: TrustAnchorId,
        ca_cert_der: Vec<u8>,
        ca_sk: ml_dsa_44::PrivateKey,
        mirror1_id: TrustAnchorId,
        mirror1_sk: ml_dsa_44::PrivateKey,
        mirror1_key: TrustedCosignerKey,
        mirror2_id: TrustAnchorId,
        mirror2_sk: ml_dsa_44::PrivateKey,
        mirror2_key: TrustedCosignerKey,
        mirror1_same_org_key2: (TrustAnchorId, ml_dsa_44::PrivateKey, TrustedCosignerKey),
        leaves: Vec<(super::super::TbsCertificateLogEntry, Vec<u8>)>,
        leaf_hashes: Vec<[u8; 32]>,
    }

    fn build_track_a_fixture() -> TrackAFixture {
        let ca_id = MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN);
        let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x11; 32]);
        let ca_cert_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca_id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: ca_pk.into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: 1_750_000_000,
            not_after_unix: 1_900_000_000,
            min_serial: MTC_MIN_SERIAL,
            max_serial: (10u64 << 48) | 0xFFFF_FFFF_FFFF,
        })
        .unwrap();

        let mirror1_id = TrustAnchorId::from_arcs(&[32_473, 1]).unwrap();
        let (m1_pk, mirror1_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x22; 32]);
        let mirror1_key = TrustedCosignerKey {
            cosigner_id: mirror1_id.clone(),
            operator_org_id: "mirror-org-alpha".into(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: m1_pk.into_bytes().to_vec(),
        };

        let mirror2_id = TrustAnchorId::from_arcs(&[44_123, 7, 1]).unwrap();
        let (m2_pk, mirror2_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x33; 32]);
        let mirror2_key = TrustedCosignerKey {
            cosigner_id: mirror2_id.clone(),
            operator_org_id: "mirror-org-beta".into(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: m2_pk.into_bytes().to_vec(),
        };

        // Second key operated by `mirror-org-alpha` (same org — MUST NOT satisfy 2-independent-org quorum!)
        let m1b_id = TrustAnchorId::from_arcs(&[32_473, 2]).unwrap();
        let (m1b_pk, m1b_sk) = ml_dsa_44::KG::keygen_from_seed(&[0x44; 32]);
        let m1b_key = TrustedCosignerKey {
            cosigner_id: m1b_id.clone(),
            operator_org_id: "mirror-org-alpha".into(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: m1b_pk.into_bytes().to_vec(),
        };

        let base_t = 1_780_000_000u64;
        let mut leaves = Vec::with_capacity(16);
        let mut leaf_hashes = Vec::with_capacity(16);
        for idx in 0..16u8 {
            let (l_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0x80 + idx; 32]);
            let l_pk_b = l_pk.into_bytes();
            let params = MtcLeafCertParams::track_a_tls_server_mldsa65(
                ca_id.clone(),
                sample_dn(&format!("svc-{idx}.quantumtrust.network")),
                &l_pk_b,
                vec![
                    format!("svc-{idx}.quantumtrust.network"),
                    format!("api-{idx}.quantumtrust.network"),
                ],
                vec!["203.0.113.10".parse().unwrap()],
                base_t,
                base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS - 1,
            );
            let (tbs_entry, spki_der) = build_tbs_certificate_log_entry(&params).unwrap();
            let log_entry = MtcLogEntry::tbs_cert(tbs_entry.clone());
            leaf_hashes.push(log_entry.leaf_hash().unwrap());
            leaves.push((tbs_entry, spki_der));
        }

        TrackAFixture {
            ca_id,
            ca_cert_der,
            ca_sk,
            mirror1_id,
            mirror1_sk,
            mirror1_key,
            mirror2_id,
            mirror2_sk,
            mirror2_key,
            mirror1_same_org_key2: (m1b_id, m1b_sk, m1b_key),
            leaves,
            leaf_hashes,
        }
    }

    #[test]
    fn mtc_landmark_requires_authenticated_independent_organizations_on_both_tracks() {
        use crate::mtc_plants::{
            tiled_log::MtcTiledIssuanceLog, MTC_MAX_SERIAL, TRACK_B_MIN_SERIAL,
        };
        let fx = build_track_a_fixture();
        let now = 1_780_100_000;
        let (mut aliases, sk) = (fx.mirror1_same_org_key2.2, fx.mirror1_same_org_key2.1);
        aliases.operator_org_id = "  MIRROR-Org-Alpha ".into();
        let track = MtcCaTrack::TrackAPublicWebPki;
        let trust = MtcVerifierContext::from_ca_certificate_der(
            &fx.ca_cert_der,
            track,
            MtcCosignerPolicy::track_a_cqrp(),
            track.default_max_lifetime_secs(),
            vec![fx.mirror1_key, fx.mirror2_key, aliases.clone()],
            vec![],
            vec![],
        )
        .unwrap();
        let mut log = MtcTiledIssuanceLog::new(fx.ca_id.clone(), track, 1, None).unwrap();
        log.append_entries(&[MtcLogEntry::null_entry()]).unwrap();
        let mut cp = log
            .mint_checkpoint(now, |sub| {
                [
                    (&fx.ca_id, &fx.ca_sk),
                    (&fx.mirror1_id, &fx.mirror1_sk),
                    (&aliases.cosigner_id, &sk),
                ]
                .into_iter()
                .map(|(id, sk)| {
                    Ok(MtcCosignature {
                        cosigner_id: id.clone(),
                        signature: sign_cosigned_subtree_mldsa44(
                            sk,
                            &CosignedSubtree {
                                cosigner_id: id.clone(),
                                ..sub.clone()
                            },
                        )?
                        .into(),
                    })
                })
                .collect()
            })
            .unwrap();
        assert!(log.install_checkpoint(cp.clone(), now, &trust).is_err());
        assert!(log.allocate_landmark(now, 42, &trust).is_err());
        for id in [
            TrustAnchorId::from_arcs(&[88_888, 1]).unwrap(),
            fx.mirror2_id,
        ] {
            cp.checkpoint_signatures.push(MtcCosignature {
                cosigner_id: id,
                signature: vec![0; 2420].into(),
            });
            log.latest_checkpoint = Some(cp.clone());
            assert!(log.allocate_landmark(now, 42, &trust).is_err());
        }
        assert_eq!(log.landmarks.latest_landmark_number(), 0);

        let track = MtcCaTrack::TrackBSovereignAgent;
        let id = track.ca_id(QTN_DEFAULT_PEN);
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[0x66; 32]);
        let der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: pk.into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: now - 1,
            not_after_unix: now + 86_400,
            min_serial: TRACK_B_MIN_SERIAL,
            max_serial: MTC_MAX_SERIAL,
        })
        .unwrap();
        let trust = MtcVerifierContext::from_ca_certificate_der(
            &der,
            track,
            MtcCosignerPolicy::track_b_default(),
            track.default_max_lifetime_secs(),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let mut log = MtcTiledIssuanceLog::new(id.clone(), track, 0x8001, None).unwrap();
        log.append_entries(&[MtcLogEntry::null_entry()]).unwrap();
        log.mint_checkpoint(now, |sub| {
            Ok(vec![MtcCosignature {
                cosigner_id: id.clone(),
                signature: sign_cosigned_subtree_mldsa44(&sk, sub)?.into(),
            }])
        })
        .unwrap();
        assert!(log.allocate_landmark(now, 42, &trust).is_err());
    }

    #[test]
    fn standalone_and_landmark_relative_mtc_roundtrip_grease_and_sub_5us_fast_path() {
        let fx = build_track_a_fixture();
        let log_number = 1u16;
        let log_id = fx.ca_id.issuance_log_id(log_number).unwrap();
        let now_unix = 1_780_100_000u64;

        // 1. Standalone MTC on aligned batch subtree `[8, 13)` covering index `10`:
        let (start, end, index) = (8u64, 13u64, 10u64);
        let subtree_hash = mth_from_leaf_hashes(&fx.leaf_hashes[8..13]);
        let inc_proof =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes[..13], start, end, index)
                .unwrap();

        let sign_for = |cid: &TrustAnchorId, sk: &ml_dsa_44::PrivateKey| -> MtcCosignature {
            let sig = sign_cosigned_subtree_mldsa44(
                sk,
                &CosignedSubtree {
                    cosigner_id: cid.clone(),
                    timestamp: 0,
                    log_id: log_id.clone(),
                    start,
                    end,
                    subtree_hash,
                },
            )
            .unwrap();
            MtcCosignature {
                cosigner_id: cid.clone(),
                signature: ByteBuf::from(sig),
            }
        };

        // Include CA Cosigner + 2 independent Mirror Cosigners + 1 unrecognized GREASE cosignature (`draft-09` §6.2)!
        let grease = MtcCosignature {
            cosigner_id: TrustAnchorId::from_arcs(&[999_999, 42]).unwrap(),
            signature: ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        };
        let standalone_der = assemble_standalone_mtc_x509_der(
            &fx.leaves[10].0,
            Vec::new(),
            log_number,
            index,
            &fx.leaves[10].1,
            start,
            end,
            inc_proof,
            vec![
                sign_for(&fx.mirror2_id, &fx.mirror2_sk),
                grease,
                sign_for(&fx.ca_id, &fx.ca_sk),
                sign_for(&fx.mirror1_id, &fx.mirror1_sk),
            ],
        )
        .unwrap();

        // Landmark 1 covers `[0, 16)` with expiry `base_t + 7d`:
        let lm_subtree_hash = mth_from_leaf_hashes(&fx.leaf_hashes[0..16]);
        let lm_inc_proof =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes, 0, 16, index).unwrap();
        let landmark_der = assemble_landmark_relative_mtc_x509_der(
            &fx.leaves[10].0,
            Vec::new(),
            log_number,
            index,
            &fx.leaves[10].1,
            0,
            16,
            lm_inc_proof,
        )
        .unwrap();
        // Landmark-Relative MTC carries 0 signatures (< 3.2 KB), saving > 7.2 KB vs 3-signature ML-DSA-44 Standalone MTC
        // (and ML-DSA-44 Standalone MTC itself saves ~2.7 KB vs ML-DSA-65 Standalone MTC; `MT-08`):
        assert!(
            landmark_der.len() < 3_200
                && landmark_der.len() + 7_200 < standalone_der.len()
                && standalone_der.len() < 10_600,
            "landmark_der={} B vs standalone_der={} B",
            landmark_der.len(),
            standalone_der.len()
        );

        let ctx = MtcVerifierContext::from_ca_certificate_der(
            &fx.ca_cert_der,
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
            TRACK_A_MAX_CERT_LIFETIME_SECS,
            vec![
                fx.mirror1_key.clone(),
                fx.mirror2_key.clone(),
                fx.mirror1_same_org_key2.2.clone(),
            ],
            vec![TrustedLandmarkSubtree {
                log_number: 1,
                landmark_number: 1,
                start: 0,
                end: 16,
                subtree_hash: lm_subtree_hash,
                expiry_unix: 1_780_000_000 + TRACK_A_SHORTLIVED_LIFETIME_SECS,
            }],
            Vec::new(),
        )
        .unwrap();

        // Verify Standalone MTC:
        let v_standalone = verify_mtc_certificate(&standalone_der, &ctx, now_unix).unwrap();
        assert_eq!(v_standalone.entry_hash, fx.leaf_hashes[10]);
        assert_eq!(v_standalone.log_number, 1);
        assert_eq!(v_standalone.entry_index, 10);
        assert!(matches!(
            v_standalone.auth_mode,
            MtcAuthMode::StandaloneCosigned { ref verified_mirror_orgs, .. }
            if verified_mirror_orgs.len() == 2
        ));

        // Verify Landmark-Relative MTC & benchmark `10,000` iterations (`<= 5.0 µs` hard gate):
        let v_lm = verify_mtc_certificate(&landmark_der, &ctx, now_unix).unwrap();
        assert_eq!(v_lm.entry_hash, fx.leaf_hashes[10]);
        assert_eq!(
            v_lm.auth_mode,
            MtcAuthMode::LandmarkRelative { landmark_number: 1 }
        );

        let iters = 10_000u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            let res = verify_mtc_certificate(std::hint::black_box(&landmark_der), &ctx, now_unix)
                .unwrap();
            std::hint::black_box(res.serial_number);
        }
        let avg_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
        println!(
            "[Wave 1B Gate] Landmark-Relative MTC verify avg = {avg_us:.3} us (cert_size = {} B)",
            landmark_der.len()
        );
        #[cfg(not(debug_assertions))]
        assert!(
            avg_us <= 5.0,
            "Landmark-Relative MTC verify exceeded 5.0 us budget: {avg_us:.3} us"
        );
    }

    #[test]
    fn negative_matrix_rejects_expired_replay_missing_mirror_tampered_san_spki_alg_and_revoked_range() {
        let fx = build_track_a_fixture();
        let log_number = 1u16;
        let log_id = fx.ca_id.issuance_log_id(log_number).unwrap();
        let base_t = 1_780_000_000u64;
        let valid_now = base_t + 3_600;
        let expired_now = base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS + 10;

        let subtree_hash = mth_from_leaf_hashes(&fx.leaf_hashes[0..16]);
        let inc_proof =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes, 0, 16, 5).unwrap();
        let mk_sig = |cid: &TrustAnchorId, sk: &ml_dsa_44::PrivateKey| -> MtcCosignature {
            MtcCosignature {
                cosigner_id: cid.clone(),
                signature: ByteBuf::from(
                    sign_cosigned_subtree_mldsa44(
                        sk,
                        &CosignedSubtree {
                            cosigner_id: cid.clone(),
                            timestamp: 0,
                            log_id: log_id.clone(),
                            start: 0,
                            end: 16,
                            subtree_hash,
                        },
                    )
                    .unwrap(),
                ),
            }
        };

        let standalone_valid = assemble_standalone_mtc_x509_der(
            &fx.leaves[5].0,
            Vec::new(),
            log_number,
            5,
            &fx.leaves[5].1,
            0,
            16,
            inc_proof.clone(),
            vec![
                mk_sig(&fx.ca_id, &fx.ca_sk),
                mk_sig(&fx.mirror1_id, &fx.mirror1_sk),
                mk_sig(&fx.mirror2_id, &fx.mirror2_sk),
            ],
        )
        .unwrap();
        let landmark_valid = assemble_landmark_relative_mtc_x509_der(
            &fx.leaves[5].0,
            Vec::new(),
            log_number,
            5,
            &fx.leaves[5].1,
            0,
            16,
            inc_proof.clone(),
        )
        .unwrap();

        let mut ctx = MtcVerifierContext::from_ca_certificate_der(
            &fx.ca_cert_der,
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
            TRACK_A_MAX_CERT_LIFETIME_SECS,
            vec![
                fx.mirror1_key.clone(),
                fx.mirror2_key.clone(),
                fx.mirror1_same_org_key2.2.clone(),
            ],
            vec![TrustedLandmarkSubtree {
                log_number: 1,
                landmark_number: 1,
                start: 0,
                end: 16,
                subtree_hash,
                expiry_unix: base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS,
            }],
            Vec::new(),
        )
        .unwrap();

        // 1. Expired certificate + old tree head / old landmark MUST BE REJECTED!
        assert!(matches!(
            verify_mtc_certificate(&standalone_valid, &ctx, expired_now),
            Err(MtcVerifyError::CertificateExpired { .. })
        ));
        assert!(matches!(
            verify_mtc_certificate(&landmark_valid, &ctx, expired_now),
            Err(MtcVerifyError::CertificateExpired { .. })
        ));
        assert!(matches!(
            verify_mtc_certificate(&standalone_valid, &ctx, base_t - 1),
            Err(MtcVerifyError::CertificateNotYetValid { .. })
        ));

        // 1b. Conflicting duplicate landmark insertion MUST fail closed (`M15`), and an active
        //     certificate against an EXPIRED landmark MUST ALSO BE REJECTED!
        let mut ctx_expired_lm = ctx.clone();
        assert!(ctx_expired_lm
            .upsert_trusted_landmark_subtree(TrustedLandmarkSubtree {
                log_number: 1,
                landmark_number: 1,
                start: 0,
                end: 16,
                subtree_hash,
                expiry_unix: valid_now,
            })
            .is_err());
        ctx_expired_lm.trusted_subtrees.clear();
        ctx_expired_lm
            .upsert_trusted_landmark_subtree(TrustedLandmarkSubtree {
                log_number: 1,
                landmark_number: 1,
                start: 0,
                end: 16,
                subtree_hash,
                expiry_unix: valid_now, // `now_unix < expiry_unix` fails at `now_unix == expiry_unix`!
            })
            .unwrap();
        assert!(matches!(
            verify_mtc_certificate(&landmark_valid, &ctx_expired_lm, valid_now),
            Err(MtcVerifyError::LandmarkExpired { .. })
        ));

        // 2. Missing 2nd independent Mirror cosigner (only 1 mirror, OR 2 mirrors from the SAME org)!
        let mut ctx_no_lm = ctx.clone();
        ctx_no_lm.trusted_subtrees.clear();
        let only_one_mirror_der = assemble_standalone_mtc_x509_der(
            &fx.leaves[5].0,
            Vec::new(),
            log_number,
            5,
            &fx.leaves[5].1,
            0,
            16,
            inc_proof.clone(),
            vec![
                mk_sig(&fx.ca_id, &fx.ca_sk),
                mk_sig(&fx.mirror1_id, &fx.mirror1_sk),
            ],
        )
        .unwrap();
        assert!(matches!(
            verify_mtc_certificate(&only_one_mirror_der, &ctx_no_lm, valid_now),
            Err(MtcVerifyError::InsufficientCosignerQuorum {
                ca_cosigner_ok: true,
                verified_mirror_orgs: 1,
                required_mirror_orgs: 2
            })
        ));

        let same_org_two_mirrors_der = assemble_standalone_mtc_x509_der(
            &fx.leaves[5].0,
            Vec::new(),
            log_number,
            5,
            &fx.leaves[5].1,
            0,
            16,
            inc_proof.clone(),
            vec![
                mk_sig(&fx.ca_id, &fx.ca_sk),
                mk_sig(&fx.mirror1_id, &fx.mirror1_sk),
                mk_sig(&fx.mirror1_same_org_key2.0, &fx.mirror1_same_org_key2.1),
            ],
        )
        .unwrap();
        assert!(matches!(
            verify_mtc_certificate(&same_org_two_mirrors_der, &ctx_no_lm, valid_now),
            Err(MtcVerifyError::InsufficientCosignerQuorum {
                ca_cosigner_ok: true,
                verified_mirror_orgs: 1,
                required_mirror_orgs: 2
            })
        ));

        // 3. Tampered secondary SAN (`api-5.quantumtrust.network` -> `evil5.quantumtrust.network`)!
        let mut tampered_san_cert = landmark_valid.clone();
        let needle = b"api-5.quantumtrust.network";
        let replacement = b"evil5.quantumtrust.network";
        let pos = tampered_san_cert
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("secondary SAN present in TBSCertificate");
        tampered_san_cert[pos..pos + needle.len()].copy_from_slice(replacement);
        assert!(matches!(
            verify_mtc_certificate(&tampered_san_cert, &ctx, valid_now),
            Err(MtcVerifyError::LandmarkSubtreeHashMismatch)
        ));
        let mut tampered_san_standalone = standalone_valid.clone();
        let pos_s = tampered_san_standalone
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        tampered_san_standalone[pos_s..pos_s + needle.len()].copy_from_slice(replacement);
        assert!(matches!(
            verify_mtc_certificate(&tampered_san_standalone, &ctx_no_lm, valid_now),
            Err(MtcVerifyError::InsufficientCosignerQuorum {
                ca_cosigner_ok: false,
                verified_mirror_orgs: 0,
                ..
            })
        ));

        // 4. Tampered SPKI algorithm OID (and non-empty NULL parameters on `id-alg-mtcProof`)!
        let mut wrong_spki_alg_entry = fx.leaves[5].0.clone();
        wrong_spki_alg_entry.spki_alg_tlv = ByteBuf::from(der_seq(&[der_oid(OID_ML_DSA_44)]));
        // Even if an attacker swaps the SPKI algorithm TLV inside the raw X.509 TBS bytes:
        let mut tampered_spki_alg_cert = landmark_valid.clone();
        let mldsa65_alg_der = der_seq(&[der_oid(crate::x509::OID_ML_DSA_65)]);
        let mldsa44_alg_der = der_seq(&[der_oid(OID_ML_DSA_44)]);
        assert_eq!(mldsa65_alg_der.len(), mldsa44_alg_der.len());
        let alg_pos = tampered_spki_alg_cert
            .windows(mldsa65_alg_der.len())
            .position(|w| w == mldsa65_alg_der.as_slice())
            .expect("SPKI ML-DSA-65 AlgorithmIdentifier present");
        tampered_spki_alg_cert[alg_pos..alg_pos + mldsa44_alg_der.len()]
            .copy_from_slice(&mldsa44_alg_der);
        // Rejected by strict SPKI key-length/algorithm validation or leaf hash mismatch!
        assert!(verify_mtc_certificate(&tampered_spki_alg_cert, &ctx, valid_now).is_err());

        // `id-alg-mtcProof` with explicit ASN.1 NULL (`05 00`) parameters MUST BE REJECTED!
        let bad_alg_with_null = der_seq(&[der_oid(OID_ALG_MTC_PROOF), vec![0x05, 0x00]]);
        let serial_tlv = der_uint_u64(super::super::encode_mtc_serial(1, 5).unwrap());
        let bad_tbs = der_seq(&[
            fx.leaves[5].0.version_tlv.to_vec(),
            serial_tlv,
            bad_alg_with_null.clone(),
            fx.leaves[5].0.issuer_tlv.to_vec(),
            fx.leaves[5].0.validity_tlv.to_vec(),
            fx.leaves[5].0.subject_tlv.to_vec(),
            fx.leaves[5].1.clone(),
            fx.leaves[5].0.tail_tlvs.to_vec(),
        ]);
        let valid_proof = MtcProof::new_canonical(Vec::new(), 0, 16, inc_proof.clone(), Vec::new())
            .unwrap()
            .encode()
            .unwrap();
        let bad_null_param_cert = der_seq(&[
            bad_tbs,
            bad_alg_with_null,
            der_bit_string(&valid_proof, 0),
        ]);
        assert!(matches!(
            verify_mtc_certificate(&bad_null_param_cert, &ctx, valid_now),
            Err(MtcVerifyError::InvalidSignatureAlgorithm(_))
        ));

        // 5. Serial inside `RevokedSerialRange` MUST BE REJECTED on both Landmark & Standalone paths!
        let target_serial = super::super::encode_mtc_serial(1, 5).unwrap();
        ctx.add_revoked_range(RevokedSerialRange::inclusive(
            target_serial - 1,
            target_serial + 2,
        ));
        assert_eq!(
            verify_mtc_certificate(&landmark_valid, &ctx, valid_now),
            Err(MtcVerifyError::SerialRevoked(target_serial))
        );
        assert_eq!(
            verify_mtc_certificate(&standalone_valid, &ctx, valid_now),
            Err(MtcVerifyError::SerialRevoked(target_serial))
        );

        // Neighbor index `6` (inside `[4, 7]`) is ALSO revoked, while index `8` (outside `[4, 7]`) verifies!
        let inc6 =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes, 0, 16, 6).unwrap();
        let lm6 = assemble_landmark_relative_mtc_x509_der(
            &fx.leaves[6].0,
            Vec::new(),
            1,
            6,
            &fx.leaves[6].1,
            0,
            16,
            inc6,
        )
        .unwrap();
        assert_eq!(
            verify_mtc_certificate(&lm6, &ctx, valid_now),
            Err(MtcVerifyError::SerialRevoked(target_serial + 1))
        );
        let inc8 =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes, 0, 16, 8).unwrap();
        let lm8 = assemble_landmark_relative_mtc_x509_der(
            &fx.leaves[8].0,
            Vec::new(),
            1,
            8,
            &fx.leaves[8].1,
            0,
            16,
            inc8,
        )
        .unwrap();
        assert!(verify_mtc_certificate(&lm8, &ctx, valid_now).is_ok());

        // 6. Cross-track isolation: Track B (`<PEN>.2`) cert or `clientAuth` EKU rejected by Track A!
        let track_b_ca_id = MtcCaTrack::TrackBSovereignAgent.ca_id(QTN_DEFAULT_PEN);
        let (tb_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xEE; 32]);
        let tb_params = MtcLeafCertParams {
            ca_id: track_b_ca_id,
            track: MtcCaTrack::TrackBSovereignAgent,
            subject_der: sample_dn("agent-1"),
            not_before_unix: base_t,
            not_after_unix: base_t + 86_400,
            spki_der: crate::x509::encode_spki_ml_dsa_65(&tb_pk.into_bytes()),
            dns_sans: Vec::new(),
            ip_sans: Vec::new(),
            uri_sans: vec!["spiffe://qtn.sovereign/agent/1".into()],
            email_sans: Vec::new(),
            eku_oids: vec![OID_KP_SERVER_AUTH.to_vec(), OID_KP_CLIENT_AUTH.to_vec()],
            crl_dp_url: None,
            ca_issuers_url: None,
        };
        let (tb_entry, tb_spki) = build_tbs_certificate_log_entry(&tb_params).unwrap();
        let tb_proof = MtcProof::new_canonical(Vec::new(), 0, 1, Vec::new(), Vec::new()).unwrap();
        let tb_cert = assemble_mtc_x509_certificate_der(&tb_entry, 1, 0, &tb_spki, &tb_proof).unwrap();
        assert_eq!(
            verify_mtc_certificate(&tb_cert, &ctx, valid_now),
            Err(MtcVerifyError::IssuerMismatch)
        );
    }

    #[test]
    fn revoked_ranges_100k_binary_search_stays_sub_5us() {
        let fx = build_track_a_fixture();
        let now_unix = 1_780_100_000u64;
        let lm_subtree_hash = mth_from_leaf_hashes(&fx.leaf_hashes[0..16]);
        let lm_inc_proof =
            build_subtree_inclusion_proof_from_leaf_hashes(&fx.leaf_hashes, 0, 16, 10).unwrap();
        let landmark_der = assemble_landmark_relative_mtc_x509_der(
            &fx.leaves[10].0,
            Vec::new(),
            1,
            10,
            &fx.leaves[10].1,
            0,
            16,
            lm_inc_proof,
        )
        .unwrap();

        // Build 100,000 unsorted, disjoint + overlapping revoked serial ranges excluding index 10 (`MT-07`):
        let base_s = 1u64 << 48;
        let mut ranges = Vec::with_capacity(100_000);
        for i in (0..100_000u64).rev() {
            let s = base_s + 1_000 + i * 2;
            ranges.push(RevokedSerialRange::single(s));
        }
        let mut ctx = MtcVerifierContext::from_ca_certificate_der(
            &fx.ca_cert_der,
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
            TRACK_A_MAX_CERT_LIFETIME_SECS,
            vec![fx.mirror1_key.clone(), fx.mirror2_key.clone()],
            vec![TrustedLandmarkSubtree {
                log_number: 1,
                landmark_number: 1,
                start: 0,
                end: 16,
                subtree_hash: lm_subtree_hash,
                expiry_unix: 1_780_000_000 + TRACK_A_SHORTLIVED_LIFETIME_SECS,
            }],
            ranges,
        )
        .unwrap();
        // `from_ca_certificate_der` adds 2 guard ranges (`< min_serial` and `> max_serial`):
        assert_eq!(ctx.revoked_ranges.len(), 100_002);

        let iters = 2_000u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            let v = verify_mtc_certificate(std::hint::black_box(&landmark_der), &ctx, now_unix)
                .unwrap();
            std::hint::black_box(v.serial_number);
        }
        let avg_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);
        println!("[MT-07] Landmark-Relative verify with 100k revoked ranges = {avg_us:.3} us");
        #[cfg(not(debug_assertions))]
        assert!(
            avg_us <= 5.0,
            "O(log R) 100k-revocation verify exceeded 5.0 us gate: {avg_us:.3} us"
        );

        // Inserting index 10's serial MUST still immediately reject via O(log R) binary search:
        ctx.add_revoked_range(RevokedSerialRange::single(base_s + 10));
        assert_eq!(
            verify_mtc_certificate(&landmark_der, &ctx, now_unix),
            Err(MtcVerifyError::SerialRevoked(base_s + 10))
        );
    }
}
