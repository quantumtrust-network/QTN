//! IETF PLANTS Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs-09`) Core Protocol.
//!
//! Implements:
//! - **`W1B.1`**: `draft-ietf-tls-trust-anchor-ids-08` `TrustAnchorId` (`RELATIVE-OID` `1..=32` B),
//!   PKIX Distinguished Name (`id-rdna-trustAnchorID = 1.3.6.1.5.5.7.25.3`), `compare_cosigner_ids`,
//!   strict physical Track A (`<PEN>.1`) vs Track B (`<PEN>.2`) split, and RFC 9925 unsigned MTC CA
//!   trust-anchor certificates (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`).
//! - **`W1B.2`**: Deterministic 64-bit `serialNumber = (log_number << 48) | index`, full-fidelity
//!   DER `TBSCertificateLogEntry`, TLS-presentation `MTCLogEntry` (omitting outer `SEQUENCE` tag/len
//!   for single-pass leaf hashing), `CosignedSubtree` (`"subtree/v1\n\0"`), `MTCProof`, and X.509v3
//!   Standalone & 0-signature Landmark-Relative certificate assemblers (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`).
//! - **`W1B.3`**: [`subtree`] — RFC 9162 & PLANTS §4 aligned subtrees, covering subtrees, inclusion
//!   and consistency proofs (verified against all Appendix C.1 & C.2 official test vectors).
//! - **`W1B.4`**: [`verify`] — Mandatory clock-anchored 12-step MTC verifier (`<= 5 µs` Landmark fast path).

pub mod ledger;
pub mod subtree;
pub mod tiled_log;
pub mod verify;

use crate::csr::DerReader;
use crate::ring::{ct_eq_bytes, PK_BYTES, SIG_BYTES};
use crate::time_util::format_x509_time_from_unix;
use crate::x509::{
    der_bit_string, der_bool, der_octet_string, der_oid, der_seq, der_set, der_tlv, der_uint_u64,
    der_utf8_string, encode_spki_ml_dsa_65, encode_x509_time, from_pem, to_pem, OID_AD_CA_ISSUERS,
    OID_EXT_AIA, OID_EXT_AKI, OID_EXT_BASIC_CONSTRAINTS, OID_EXT_CDP, OID_EXT_EKU,
    OID_EXT_KEY_USAGE, OID_EXT_SAN, OID_EXT_SKI, OID_KP_CLIENT_AUTH, OID_KP_EMAIL_PROTECTION,
    OID_KP_SERVER_AUTH, OID_ML_DSA_65,
};
use cbor2::Cbor;
use core::cmp::Ordering;
use fips204::{
    ml_dsa_44, ml_dsa_65,
    traits::{SerDes, Signer, Verifier},
};
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

pub use ledger::{
    cert_smt_key, Bytes32, CertLifecycleStatus, CertRegistryLedger, CertRegistryOverlay,
    CertRegistryRead, CertRegistrySnapshot, CertRegistryUndo, CertRegistryWrite, CtCertRecord,
    Hash256, MapRead, MapWrite, OverlayMap, OverlayMapDelta, OverlaySet, OverlaySetDelta,
    RewardLedgerOverlay, RewardLedgerUndo, CHROME_CQRP_SHORTLIVED_BLOCKS,
    DEFAULT_LEAF_VALIDITY_BLOCKS,
};
pub use subtree::{
    build_subtree_consistency_proof_from_leaf_hashes,
    build_subtree_inclusion_proof_from_leaf_hashes, evaluate_subtree_inclusion_proof,
    find_covering_subtrees, is_valid_subtree, is_valid_subtree_in_tree, mtc_leaf_hash,
    mtc_node_hash, mth_from_leaf_hashes, verify_subtree_consistency_proof,
    verify_subtree_inclusion_proof, EMPTY_TREE_SHA256,
};
pub use tiled_log::{l1_header_leaf_hash, L1HeaderTiledLog, MtcDualTrackFrontier, MtcSingleLogFrontier};
pub use verify::{
    verify_mtc_certificate, MtcAuthMode, MtcCosignerPolicy, MtcVerifierContext, MtcVerifyError,
    RevokedSerialRange, TrustedCosignerKey, TrustedLandmarkSubtree, VerifiedMtcCertificate,
};

/// Default QuantumTrust Network prototype IANA Private Enterprise Number (`1.3.6.1.4.1.56555`).
pub const QTN_DEFAULT_PEN: u64 = 56_555;

/// `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`, parameters MUST be ABSENT; `draft-09` §6.2 & Appendix A).
pub const OID_ALG_MTC_PROOF: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43];

/// Exact DER `AlgorithmIdentifier` for `id-alg-mtcProof` with omitted parameters (`12` bytes).
pub const DER_ALG_ID_MTC_PROOF: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43,
];

/// `id-pe-mtcCertificationAuthority-SHA256` (`1.3.6.1.5.5.7.1.38`, CRITICAL = TRUE; `draft-09` §5.5).
pub const OID_EXT_MTC_CA_SHA256: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x26];

/// `c2sp.org/mtc-tlog@v0.2.0` non-critical log URL prefix extension (`1.3.6.1.4.1.64829.2.2`,
/// `extnValue` = DER `IA5String` URL prefix for `/checkpoint`, `/landmarks`, and `/tile/*`, `M07`, `MT-08`).
///
/// > **Interoperability Profile Notice (`M07`, `MT-08`)**: QTN's default MTC profile uses
/// > `ML-DSA-44` cosigners (matching `c2sp.org/mtc-tlog` / Chrome CQRP) and QTN PEN `TrustAnchorId`
/// > (`1.3.6.1.4.1.56555.<track>`) over standard `c2sp.org/signed-note` checkpoint framing (with
/// > PK-bound 4-byte key IDs and per-mirror witness timestamps) + height-8 `C2SP tlog-tiles` layout.
pub const OID_EXT_C2SP_MTC_LOG_PREFIX: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x83, 0xFA, 0x3D, 0x02, 0x02];

/// `id-rdna-trustAnchorID` (`1.3.6.1.5.5.7.25.3`, value type `RELATIVE-OID` tag `0x0D`;
/// `draft-ietf-tls-trust-anchor-ids-08` §4.1).
pub const OID_RDNA_TRUST_ANCHOR_ID: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03];

/// RFC 9925 `id-alg-unsigned` (`1.3.6.1.5.5.7.6.36`, parameters MUST be ABSENT).
pub const OID_ALG_UNSIGNED_RFC9925: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24];

/// Exact DER `AlgorithmIdentifier` for RFC 9925 `id-alg-unsigned` (`12` bytes).
pub const DER_ALG_ID_UNSIGNED_RFC9925: [u8; 12] = [
    0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24,
];

/// RFC 9925 `id-rdna-unsigned` (`1.3.6.1.5.5.7.25.1`, zero-length `UTF8String` placeholder issuer).
pub const OID_RDNA_UNSIGNED_RFC9925: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x01];

/// NIST CSOR OID for pure `id-ml-dsa-44` (`2.16.840.1.101.3.4.3.17`, RFC 9881).
pub const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];

/// Exact DER `AlgorithmIdentifier` for pure `ML-DSA-65` (`2.16.840.1.101.3.4.3.18`, parameters ABSENT; `13` bytes).
pub const DER_ALG_ID_ML_DSA_65: [u8; 13] = [
    0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
];

/// `ML-DSA-44` raw public key, secret key, and signature byte sizes (FIPS 204).
pub const ML_DSA_44_PK_BYTES: usize = 1_312;
pub const ML_DSA_44_SK_BYTES: usize = 2_560;
pub const ML_DSA_44_SIG_BYTES: usize = 2_420;

/// Minimum allowed MTC serial number (`2^48 = 281,474,976,710,656`, `log_number = 1, index = 0`).
pub const MTC_MIN_SERIAL: u64 = 1u64 << 48;
/// Maximum allowed MTC serial number (`2^64 - 1`).
pub const MTC_MAX_SERIAL: u64 = u64::MAX;
/// Initial & maximum `log_number` partition for Track A (`<PEN>.1`, `1..=32768`) and Track B
/// (`<PEN>.2`, `32769..=65535`), guaranteeing globally disjoint 64-bit MTC serial numbers across tracks.
pub const TRACK_A_INITIAL_LOG_NUMBER: u16 = 1;
pub const TRACK_A_MAX_LOG_NUMBER: u16 = 0x8000;
pub const TRACK_B_INITIAL_LOG_NUMBER: u16 = 0x8001;
pub const TRACK_B_MAX_LOG_NUMBER: u16 = u16::MAX;
pub const TRACK_A_MAX_SERIAL: u64 = ((TRACK_B_INITIAL_LOG_NUMBER as u64) << 48) - 1;
pub const TRACK_B_MIN_SERIAL: u64 = (TRACK_B_INITIAL_LOG_NUMBER as u64) << 48;
/// Maximum tree size expressible by 48-bit `end` in `MTCProof` (`2^48 - 1`; `draft-09` §5.2 & §6.2).
pub const MTC_MAX_TREE_SIZE: u64 = (1u64 << 48) - 1;
/// Maximum zero-based entry index in an issuance log (`2^48 - 2`, since `end <= 2^48 - 1`).
pub const MTC_MAX_ENTRY_INDEX: u64 = MTC_MAX_TREE_SIZE - 1;
/// Maximum encoded byte length of an `MTCLogEntry` (`65,535` B; `draft-09` §5.2.1).
pub const MTC_MAX_LOG_ENTRY_BYTES: usize = u16::MAX as usize;

/// `MTCLogEntryType` values (`draft-09` §5.2.1 & §13.2.1 Table 5).
pub const MTC_LOG_ENTRY_TYPE_NULL: u16 = 0x0000;
pub const MTC_LOG_ENTRY_TYPE_TBS_CERT: u16 = 0x0001;

/// Fixed 12-byte `CosignedSubtree` domain-separation label (`"subtree/v1\n\0"`, `draft-09` §5.3.1).
pub const COSIGNED_SUBTREE_LABEL_V1: [u8; 12] = *b"subtree/v1\n\0";

/// Prefix for `cosigner_name` and `log_origin` (`"oid/1.3.6.1.4.1."`, 16 bytes; `draft-09` §5.3.1).
pub const MTC_PEN_ORIGIN_PREFIX: &str = "oid/1.3.6.1.4.1.";

/// Chrome CQRP maximum public WebPKI leaf lifetime (`47 days = 4,060,800 s`).
pub const TRACK_A_MAX_CERT_LIFETIME_SECS: u64 = 47 * 86_400;
/// Recommended short-lived MTC leaf lifetime (`7 days = 604,800 s`).
pub const TRACK_A_SHORTLIVED_LIFETIME_SECS: u64 = 7 * 86_400;
/// Track B sovereign / AI-agent / mTLS maximum leaf lifetime (`90 days = 7,776,000 s`).
pub const TRACK_B_MAX_CERT_LIFETIME_SECS: u64 = 90 * 86_400;

///PEM label for `TBSCertificateLogEntry` (`draft-09` §5.2.1).
pub const PEM_LABEL_TBS_CERT_LOG_ENTRY: &str = "TBS CERTIFICATE LOG ENTRY";

// ============================================================================
// W1B.1 — `TrustAnchorId`, Dual-Track CA Isolation & RFC 9925 Unsigned CA Cert
// ============================================================================

/// Strictly isolated QuantumTrust Network MTC CA tracks (`QTN-REFACTOR-MTC-V3` §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Cbor)]
pub enum MtcCaTrack {
    /// Track A (`<PEN>.1`): Public WebPKI / Chrome CQRP (`id-kp-serverAuth` only, DNS/IP SAN only,
    /// requires CA Cosigner + `>= 2` independent Mirror Cosigner organizations).
    TrackAPublicWebPki,
    /// Track B (`<PEN>.2`): Sovereign / AI-Agent / mTLS PKI (`serverAuth`/`clientAuth`/URI SANs).
    TrackBSovereignAgent,
}

impl MtcCaTrack {
    #[inline]
    pub const fn arc(self) -> u64 {
        match self {
            Self::TrackAPublicWebPki => 1,
            Self::TrackBSovereignAgent => 2,
        }
    }

    #[inline]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::TrackAPublicWebPki => "track-a",
            Self::TrackBSovereignAgent => "track-b",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "track-a" | "a" | "A" => Some(Self::TrackAPublicWebPki),
            "track-b" | "b" | "B" => Some(Self::TrackBSovereignAgent),
            _ => None,
        }
    }

    #[inline]
    pub const fn default_max_lifetime_secs(self) -> u64 {
        match self {
            Self::TrackAPublicWebPki => TRACK_A_MAX_CERT_LIFETIME_SECS,
            Self::TrackBSovereignAgent => TRACK_B_MAX_CERT_LIFETIME_SECS,
        }
    }

    /// Returns the CA Trust Anchor ID (`<pen>.1` for Track A, `<pen>.2` for Track B).
    /// Per `draft-09` §5.4, the CA Cosigner ID is identical to this CA ID.
    pub fn ca_id(self, pen: u64) -> TrustAnchorId {
        TrustAnchorId::from_arcs(&[pen, self.arc()]).expect("valid 2-arc PEN CA TrustAnchorId")
    }

    #[inline]
    pub const fn initial_log_number(self) -> u16 {
        match self {
            Self::TrackAPublicWebPki => TRACK_A_INITIAL_LOG_NUMBER,
            Self::TrackBSovereignAgent => TRACK_B_INITIAL_LOG_NUMBER,
        }
    }

    /// Returns `true` iff `log_number` belongs to this track's disjoint partition (`1..=0x8000`
    /// for Track A, `0x8001..=0xFFFF` for Track B; `M14`).
    #[inline]
    pub const fn allows_log_number(self, log_number: u16) -> bool {
        match self {
            Self::TrackAPublicWebPki => {
                log_number >= TRACK_A_INITIAL_LOG_NUMBER && log_number <= TRACK_A_MAX_LOG_NUMBER
            }
            Self::TrackBSovereignAgent => log_number >= TRACK_B_INITIAL_LOG_NUMBER,
        }
    }

    /// Validates that `ca_id` has sub-arc `1` (Track A) or `2` (Track B) and that `[min_serial, max_serial]`
    /// falls strictly inside this track's disjoint 64-bit serial partition (`M14`).
    pub fn validate_ca_id_and_serial_bounds(
        self,
        ca_id: &TrustAnchorId,
        min_serial: u64,
        max_serial: u64,
    ) -> Result<(), String> {
        let arcs = decode_relative_oid_arcs(ca_id.as_bytes())?;
        if arcs.len() < 2 || arcs[1] != self.arc() {
            return Err(format!(
                "MTC_CA_ID_TRACK_MISMATCH: CA ID arcs {arcs:?} do not match track {} (expected arc {})",
                self.slug(),
                self.arc()
            ));
        }
        let (part_min, part_max) = match self {
            Self::TrackAPublicWebPki => (MTC_MIN_SERIAL, TRACK_A_MAX_SERIAL),
            Self::TrackBSovereignAgent => (TRACK_B_MIN_SERIAL, MTC_MAX_SERIAL),
        };
        if min_serial < part_min || max_serial > part_max || min_serial > max_serial {
            return Err(format!(
                "MTC_CA_SERIAL_BOUNDS_TRACK_MISMATCH: [{min_serial:#x}, {max_serial:#x}] outside {} partition [{part_min:#x}, {part_max:#x}]",
                self.slug()
            ));
        }
        Ok(())
    }
}

/// Deterministic 20-byte ledger namespace key for an MTC CA (`SHA-256("QTN-MTC-ISSUER-SKI-V3|" || ca_id)[..20]`),
/// isolating Track A and Track B MTC records from the traditional X.509 ICA CRL (`M10`).
pub fn mtc_issuer_ski_20(ca_id: &TrustAnchorId) -> [u8; 20] {
    let mut h = Sha256::new();
    h.update(b"QTN-MTC-ISSUER-SKI-V3|");
    h.update(ca_id.as_bytes());
    let d = h.finalize();
    d[..20].try_into().unwrap()
}

/// Resolves the authoritative 20-byte ledger issuer SKI for `serial_be`:
/// - 8-byte MTC serials `>= MTC_MIN_SERIAL` map to `mtc_issuer_ski_20(&track.ca_id(pen))`
///   via `log_number = (serial >> 48) as u16` (`1..=0x8000` -> Track A, `0x8001..=0xFFFF` -> Track B),
///   keeping MTC revocations completely isolated from the traditional X.509 ICA CRL (`M10`).
/// - Traditional 16-byte X.509 leaf serials map to `*ica_ski`.
pub fn resolve_leaf_or_mtc_issuer_ski(ica_ski: &[u8; 20], pen: u64, serial_be: &[u8]) -> [u8; 20] {
    if let Ok(arr) = <[u8; 8]>::try_from(serial_be) {
        let s = u64::from_be_bytes(arr);
        if s >= MTC_MIN_SERIAL {
            let log_no = (s >> 48) as u16;
            let track = if MtcCaTrack::TrackAPublicWebPki.allows_log_number(log_no) {
                MtcCaTrack::TrackAPublicWebPki
            } else {
                MtcCaTrack::TrackBSovereignAgent
            };
            return mtc_issuer_ski_20(&track.ca_id(pen));
        }
    }
    *ica_ski
}

/// Computes the canonical 32-byte `CertRegistryLedger` key for either a traditional ICA leaf serial
/// or a 64-bit PLANTS MTC serial (`M10`).
pub fn leaf_or_mtc_cert_smt_key(ica_ski: &[u8; 20], pen: u64, serial_be: &[u8]) -> Hash256 {
    let ski = resolve_leaf_or_mtc_issuer_ski(ica_ski, pen, serial_be);
    cert_smt_key(&ski, serial_be)
}

/// Canonical comparison of binary `TrustAnchorID` / `cosigner_id` byte slices (`draft-09` §6.2):
/// shorter byte strings come first; equal-length byte strings are ordered lexicographically.
#[inline]
pub fn compare_cosigner_ids(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Binary ASN.1 `RELATIVE-OID` (`1..=32` bytes) under `1.3.6.1.4.1` (`draft-ietf-tls-trust-anchor-ids-08` §4).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Cbor)]
pub struct TrustAnchorId {
    #[cbor(key = 1)]
    bytes: ByteBuf,
}

impl PartialOrd for TrustAnchorId {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TrustAnchorId {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        compare_cosigner_ids(&self.bytes, &other.bytes)
    }
}

impl TrustAnchorId {
    /// Maximum binary `TrustAnchorID` length (`32` octets; `draft-ietf-tls-trust-anchor-ids-08` §4).
    pub const MAX_BYTES: usize = 32;

    /// Validates and constructs a `TrustAnchorId` from raw ASN.1 `RELATIVE-OID` contents octets.
    pub fn from_der_relative_oid(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > Self::MAX_BYTES {
            return Err(format!(
                "INVALID_TRUST_ANCHOR_ID_LEN: {} outside 1..={}",
                raw.len(),
                Self::MAX_BYTES
            ));
        }
        // Validate canonical minimal base-128 VLQ subidentifiers and u64 bounds:
        let _ = decode_relative_oid_arcs(raw)?;
        Ok(Self {
            bytes: ByteBuf::from(raw.to_vec()),
        })
    }

    /// Encodes a non-empty slice of unsigned integer OID arcs into a canonical `TrustAnchorId`.
    pub fn from_arcs(arcs: &[u64]) -> Result<Self, String> {
        if arcs.is_empty() {
            return Err("EMPTY_TRUST_ANCHOR_ID_ARCS".into());
        }
        let mut out = Vec::with_capacity(arcs.len() * 2);
        for &arc in arcs {
            encode_base128_arc(arc, &mut out);
        }
        if out.len() > Self::MAX_BYTES {
            return Err(format!(
                "TRUST_ANCHOR_ID_TOO_LONG: {} bytes > {}",
                out.len(),
                Self::MAX_BYTES
            ));
        }
        Ok(Self {
            bytes: ByteBuf::from(out),
        })
    }

    /// Alias for [`Self::from_arcs`].
    #[inline]
    pub fn from_arc_list(arcs: &[u64]) -> Result<Self, String> {
        Self::from_arcs(arcs)
    }

    /// Parses dotted-decimal ASCII representation (e.g. `"56555.1"` or `"32473.1.0.1"`).
    pub fn from_dotted_ascii(s: &str) -> Result<Self, String> {
        if s.is_empty() {
            return Err("EMPTY_TRUST_ANCHOR_ID_STRING".into());
        }
        let mut arcs = Vec::new();
        for part in s.split('.') {
            if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
                return Err(format!("NON_CANONICAL_OID_ARC: '{part}'"));
            }
            let v: u64 = part
                .parse()
                .map_err(|_| format!("INVALID_OID_ARC_INTEGER: '{part}'"))?;
            arcs.push(v);
        }
        Self::from_arcs(&arcs)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_arcs(&self) -> Result<Vec<u64>, String> {
        decode_relative_oid_arcs(&self.bytes)
    }

    pub fn to_dotted_ascii(&self) -> Result<String, String> {
        let arcs = self.to_arcs()?;
        let parts: Vec<String> = arcs.into_iter().map(|a| a.to_string()).collect();
        Ok(parts.join("."))
    }

    /// Returns `"oid/1.3.6.1.4.1.<dotted>"` for `CosignedSubtree.cosigner_name` / `log_origin` (`§5.3.1`).
    pub fn to_mtc_origin_string(&self) -> Result<String, String> {
        let s = format!("{MTC_PEN_ORIGIN_PREFIX}{}", self.to_dotted_ascii()?);
        if s.len() > 255 {
            return Err("MTC_ORIGIN_STRING_EXCEEDS_255_BYTES".into());
        }
        Ok(s)
    }

    /// Child OID `{caID logs(0) log_number}` (`log_number in 1..=65535`; `draft-09` §5.1 & §5.2).
    pub fn issuance_log_id(&self, log_number: u16) -> Result<Self, String> {
        if log_number == 0 {
            return Err("MTC_LOG_NUMBER_ZERO_FORBIDDEN".into());
        }
        let mut arcs = self.to_arcs()?;
        arcs.push(0);
        arcs.push(log_number as u64);
        Self::from_arcs(&arcs)
    }

    /// Child OID `{caID landmarks(1) log_number landmark_number}` (`draft-09` §5.1).
    pub fn landmark_id(&self, log_number: u16, landmark_number: u64) -> Result<Self, String> {
        if log_number == 0 || landmark_number == 0 {
            return Err("MTC_LANDMARK_OID_REQUIRES_POSITIVE_NUMBERS".into());
        }
        let mut arcs = self.to_arcs()?;
        arcs.push(1);
        arcs.push(log_number as u64);
        arcs.push(landmark_number);
        Self::from_arcs(&arcs)
    }

    /// Child OID `{caID landmarkGroups(2) log_number landmark_number}` (`draft-09` §5.1).
    pub fn landmark_group_id(
        &self,
        log_number: u16,
        landmark_number: u64,
    ) -> Result<Self, String> {
        if log_number == 0 || landmark_number == 0 {
            return Err("MTC_LANDMARK_GROUP_OID_REQUIRES_POSITIVE_NUMBERS".into());
        }
        let mut arcs = self.to_arcs()?;
        arcs.push(2);
        arcs.push(log_number as u64);
        arcs.push(landmark_number);
        Self::from_arcs(&arcs)
    }

    /// Encodes the PKIX Distinguished Name `Name` (`SEQUENCE { SET { SEQUENCE { id-rdna-trustAnchorID, RELATIVE-OID } } }`)
    /// per `draft-ietf-tls-trust-anchor-ids-08` §4.1 & `draft-09` §5.1 / §5.5.
    pub fn to_pkix_dn_der(&self) -> Vec<u8> {
        let atv = der_seq(&[
            der_oid(OID_RDNA_TRUST_ANCHOR_ID),
            der_tlv(0x0D, &self.bytes),
        ]);
        der_seq(&[der_set(&[atv])])
    }

    /// Parses a PKIX `Name` TLV (including outer `0x30`) containing a single `id-rdna-trustAnchorID` RDN.
    pub fn from_pkix_dn_tlv(name_tlv: &[u8]) -> Result<Self, String> {
        let mut outer = DerReader::new(name_tlv);
        let (seq_body, _) = outer.expect_tag(0x30)?;
        if !outer.is_empty() {
            return Err("TRAILING_BYTES_AFTER_PKIX_NAME".into());
        }
        Self::from_pkix_dn_seq_content(seq_body)
    }

    /// Parses the inner contents of a PKIX `Name` `SEQUENCE`.
    pub fn from_pkix_dn_seq_content(seq_body: &[u8]) -> Result<Self, String> {
        let mut r = DerReader::new(seq_body);
        let (set_body, _) = r.expect_tag(0x31)?;
        if !r.is_empty() {
            return Err("MTC_CA_DN_MUST_HAVE_SINGLE_RDN".into());
        }
        let mut sr = DerReader::new(set_body);
        let (atv_body, _) = sr.expect_tag(0x30)?;
        if !sr.is_empty() {
            return Err("MTC_CA_RDN_MUST_HAVE_SINGLE_ATTRIBUTE".into());
        }
        let mut ar = DerReader::new(atv_body);
        let (oid_bytes, _) = ar.expect_tag(0x06)?;
        if oid_bytes != OID_RDNA_TRUST_ANCHOR_ID {
            return Err("UNEXPECTED_MTC_DN_ATTRIBUTE_OID".into());
        }
        let (rel_oid, _) = ar.expect_tag(0x0D)?;
        if !ar.is_empty() {
            return Err("TRAILING_BYTES_IN_TRUST_ANCHOR_ID_ATV".into());
        }
        Self::from_der_relative_oid(rel_oid)
    }
}

fn encode_base128_arc(mut val: u64, out: &mut Vec<u8>) {
    let mut stack = [0u8; 10];
    stack[0] = (val & 0x7F) as u8;
    let mut len = 1usize;
    val >>= 7;
    while val > 0 {
        stack[len] = ((val & 0x7F) as u8) | 0x80;
        len += 1;
        val >>= 7;
    }
    for i in (0..len).rev() {
        out.push(stack[i]);
    }
}

fn decode_relative_oid_arcs(raw: &[u8]) -> Result<Vec<u64>, String> {
    if raw.is_empty() {
        return Err("EMPTY_RELATIVE_OID".into());
    }
    let mut arcs = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw[pos] == 0x80 {
            return Err("NON_MINIMAL_RELATIVE_OID_LEADING_0X80".into());
        }
        let mut acc: u64 = 0;
        let mut terminated = false;
        while pos < raw.len() {
            let b = raw[pos];
            pos += 1;
            if acc > (u64::MAX >> 7) {
                return Err("RELATIVE_OID_ARC_OVERFLOW_U64".into());
            }
            acc = (acc << 7) | ((b & 0x7F) as u64);
            if (b & 0x80) == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err("UNTERMINATED_RELATIVE_OID_ARC".into());
        }
        arcs.push(acc);
    }
    Ok(arcs)
}

/// Supported post-quantum signature algorithms for MTC Cosigners (`draft-09` §5.3.3 & RFC 9881).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Cbor)]
pub enum MtcCosignerSigAlg {
    /// Pure `ML-DSA-65` (`2.16.840.1.101.3.4.3.18`, PK `1,952 B`, sig `3,309 B`).
    MlDsa65,
    /// Pure `ML-DSA-44` (`2.16.840.1.101.3.4.3.17`, PK `1,312 B`, sig `2,420 B`).
    MlDsa44,
}

impl MtcCosignerSigAlg {
    #[inline]
    pub const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::MlDsa65 => OID_ML_DSA_65,
            Self::MlDsa44 => OID_ML_DSA_44,
        }
    }

    #[inline]
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa65 => PK_BYTES,
            Self::MlDsa44 => ML_DSA_44_PK_BYTES,
        }
    }

    #[inline]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa65 => SIG_BYTES,
            Self::MlDsa44 => ML_DSA_44_SIG_BYTES,
        }
    }

    #[inline]
    pub const fn sk_len(self) -> usize {
        match self {
            Self::MlDsa65 => 4_032,
            Self::MlDsa44 => ML_DSA_44_SK_BYTES,
        }
    }

    /// Algorithm-specific key-type discriminator byte hashed into `c2sp.org/signed-note` 4-byte
    /// key IDs (`SHA-256(name || "\n" || [type_byte] || raw_pk)[0..4]`).
    ///
    /// - `ML-DSA-44`: `0x06` per `c2sp.org/tlog-checkpoint@v1.1.0` timestamped ML-DSA-44 checkpoints (`M03`).
    /// - `ML-DSA-65`: `0x65` (QTN experimental extension; Track A checkpoints always use `ML-DSA-44`).
    #[inline]
    pub const fn c2sp_note_type_byte(self) -> u8 {
        match self {
            Self::MlDsa44 => 0x06,
            Self::MlDsa65 => 0x65,
        }
    }

    pub fn from_oid_bytes(oid: &[u8]) -> Result<Self, String> {
        if oid == OID_ML_DSA_65 {
            Ok(Self::MlDsa65)
        } else if oid == OID_ML_DSA_44 {
            Ok(Self::MlDsa44)
        } else {
            Err("UNSUPPORTED_MTC_COSIGNER_SIG_ALG_OID".into())
        }
    }

    pub fn alg_id_der(self) -> Vec<u8> {
        der_seq(&[der_oid(self.oid_bytes())])
    }

    pub fn encode_spki_der(self, pk_bytes: &[u8]) -> Result<Vec<u8>, String> {
        if pk_bytes.len() != self.pk_len() {
            return Err(format!(
                "INVALID_COSIGNER_PK_LEN: expected {}, got {}",
                self.pk_len(),
                pk_bytes.len()
            ));
        }
        Ok(der_seq(&[self.alg_id_der(), der_bit_string(pk_bytes, 0)]))
    }
}

/// Parameters for building an RFC 9925 unsigned MTC CA Trust Anchor Certificate (`draft-09` §5.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcCaCertificateParams {
    pub ca_id: TrustAnchorId,
    pub cosigner_alg: MtcCosignerSigAlg,
    pub cosigner_public_key: Vec<u8>,
    pub serial_number: u64,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub min_serial: u64,
    pub max_serial: u64,
}

/// Parsed & validated MTC CA Trust Anchor configuration extracted from an RFC 9925 CA certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMtcCaCertificate {
    pub ca_id: TrustAnchorId,
    pub cosigner_alg: MtcCosignerSigAlg,
    pub cosigner_public_key: Vec<u8>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub min_serial: u64,
    pub max_serial: u64,
    pub log_prefix_url: Option<String>,
    /// All candidate C2SP log URL prefixes decoded from `SEQUENCE SIZE (1..MAX) OF IA5String` (`M04`).
    pub log_prefix_urls: Vec<String>,
}

fn encode_x509_ext(oid: &[u8], critical: bool, extn_value_der: &[u8]) -> Vec<u8> {
    if critical {
        der_seq(&[
            der_oid(oid),
            der_bool(true),
            der_octet_string(extn_value_der),
        ])
    } else {
        der_seq(&[der_oid(oid), der_octet_string(extn_value_der)])
    }
}

/// Builds an RFC 9925 unsigned X.509v3 MTC CA Trust Anchor Certificate (`draft-09` §5.5).
///
/// - `TBSCertificate.signature` & `Certificate.signatureAlgorithm` = `id-alg-unsigned` (`1.3.6.1.5.5.7.6.36`, parameters ABSENT)
/// - `Certificate.signatureValue` = empty `BIT STRING` (`03 01 00`)
/// - `issuer` = RFC 9925 `id-rdna-unsigned` (`1.3.6.1.5.5.7.25.1`) with zero-length `UTF8String`
/// - `subject` = `ca_id` PKIX DN (`id-rdna-trustAnchorID`)
/// - Critical `basicConstraints` (`cA = TRUE, pathLenConstraint = 0`), critical `keyUsage` (`keyCertSign`),
///   `subjectKeyIdentifier` = binary `ca_id`, and critical `id-pe-mtcCertificationAuthority-SHA256`
pub fn build_unsigned_mtc_ca_certificate_der(
    params: &MtcCaCertificateParams,
) -> Result<Vec<u8>, String> {
    let default_slug = match decode_relative_oid_arcs(params.ca_id.as_bytes()) {
        Ok(arcs) if arcs.get(1) == Some(&2) => "track-b",
        _ => "track-a",
    };
    let default_prefix = format!("https://pki.quantumtrust.network/mtc/{default_slug}");
    build_unsigned_mtc_ca_certificate_der_with_log_prefix(params, Some(&default_prefix))
}

/// Builds an RFC 9925 unsigned X.509v3 MTC CA Trust Anchor Certificate with an optional single
/// non-critical `1.3.6.1.4.1.64829.2.2` log URL prefix encoded as `SEQUENCE SIZE (1..MAX) OF IA5String`
/// per `c2sp.org/mtc-tlog@v0.2.0` (`M04`, `M07`).
pub fn build_unsigned_mtc_ca_certificate_der_with_log_prefix(
    params: &MtcCaCertificateParams,
    log_prefix_url: Option<&str>,
) -> Result<Vec<u8>, String> {
    match log_prefix_url {
        Some(url) => build_unsigned_mtc_ca_certificate_der_with_log_prefixes(params, &[url]),
        None => build_unsigned_mtc_ca_certificate_der_with_log_prefixes(params, &[]),
    }
}

/// Builds an RFC 9925 unsigned X.509v3 MTC CA Trust Anchor Certificate with one or more non-critical
/// `1.3.6.1.4.1.64829.2.2` log URL prefixes encoded as `SEQUENCE SIZE (1..MAX) OF IA5String`
/// per `c2sp.org/mtc-tlog@v0.2.0` (`M04`).
pub fn build_unsigned_mtc_ca_certificate_der_with_log_prefixes(
    params: &MtcCaCertificateParams,
    log_prefix_urls: &[&str],
) -> Result<Vec<u8>, String> {
    if params.serial_number == 0 {
        return Err("CA_CERT_SERIAL_MUST_BE_POSITIVE".into());
    }
    if params.not_after_unix < params.not_before_unix {
        return Err("CA_CERT_INVALID_VALIDITY_ORDER".into());
    }
    if params.min_serial < MTC_MIN_SERIAL || params.min_serial > params.max_serial {
        return Err(format!(
            "INVALID_MTC_CA_SERIAL_BOUNDS: [{:#x}, {:#x}]",
            params.min_serial, params.max_serial
        ));
    }

    let version = der_tlv(0xA0, &der_uint_u64(2));
    let serial = der_uint_u64(params.serial_number);
    let sig_alg = DER_ALG_ID_UNSIGNED_RFC9925.to_vec();
    let issuer = der_seq(&[der_set(&[der_seq(&[
        der_oid(OID_RDNA_UNSIGNED_RFC9925),
        der_utf8_string(""),
    ])])]);
    let validity = der_seq(&[
        encode_x509_time(&format_x509_time_from_unix(params.not_before_unix)),
        encode_x509_time(&format_x509_time_from_unix(params.not_after_unix)),
    ]);
    let subject = params.ca_id.to_pkix_dn_der();
    let spki = params
        .cosigner_alg
        .encode_spki_der(&params.cosigner_public_key)?;

    // Extensions:
    // 1. BasicConstraints (CRITICAL): cA = TRUE, pathLenConstraint = 0
    let bc_ext = encode_x509_ext(
        OID_EXT_BASIC_CONSTRAINTS,
        true,
        &der_seq(&[der_bool(true), der_uint_u64(0)]),
    );
    // 2. KeyUsage (CRITICAL): keyCertSign (bit 5 -> 0x04, 2 unused bits)
    let ku_ext = encode_x509_ext(OID_EXT_KEY_USAGE, true, &der_bit_string(&[0x04], 2));
    // 3. SubjectKeyIdentifier (non-critical): binary `ca_id` (`draft-09` §5.5)
    let ski_ext = encode_x509_ext(
        OID_EXT_SKI,
        false,
        &der_octet_string(params.ca_id.as_bytes()),
    );
    // 4. `id-pe-mtcCertificationAuthority-SHA256` (CRITICAL = TRUE; `draft-09` §5.5 & Appendix A)
    let mtc_ca_ext_val = der_seq(&[
        params.cosigner_alg.alg_id_der(),
        der_uint_u64(params.min_serial),
        der_uint_u64(params.max_serial),
    ]);
    let mtc_ca_ext = encode_x509_ext(OID_EXT_MTC_CA_SHA256, true, &mtc_ca_ext_val);
    let mut ca_exts = vec![bc_ext, ku_ext, ski_ext, mtc_ca_ext];

    // 5. Non-critical `1.3.6.1.4.1.64829.2.2` log prefix URLs (`SEQUENCE SIZE (1..MAX) OF IA5String`, `c2sp.org/mtc-tlog@v0.2.0`, `M04`):
    if !log_prefix_urls.is_empty() {
        let mut ia5_items = Vec::with_capacity(log_prefix_urls.len());
        for prefix in log_prefix_urls {
            let trimmed = prefix.trim_end_matches('/');
            if trimmed.is_empty() || !trimmed.is_ascii() {
                return Err("INVALID_MTC_CA_LOG_PREFIX_URL".into());
            }
            ia5_items.push(der_tlv(0x16, trimmed.as_bytes()));
        }
        let prefix_seq = der_seq(&ia5_items);
        ca_exts.push(encode_x509_ext(OID_EXT_C2SP_MTC_LOG_PREFIX, false, &prefix_seq));
    }

    let exts_wrapper = der_tlv(0xA3, &der_seq(&ca_exts));
    let tbs = der_seq(&[
        version,
        serial,
        sig_alg.clone(),
        issuer,
        validity,
        subject,
        spki,
        exts_wrapper,
    ]);

    Ok(der_seq(&[tbs, sig_alg, der_bit_string(&[], 0)]))
}

/// Strictly parses and validates an RFC 9925 unsigned X.509v3 MTC CA Trust Anchor Certificate (`§5.5` & `§7.1`).
pub fn parse_unsigned_mtc_ca_certificate_der(
    cert_der: &[u8],
) -> Result<ParsedMtcCaCertificate, String> {
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("TRAILING_BYTES_IN_CA_CERTIFICATE".into());
    }
    let mut cr = DerReader::new(cert_seq);
    let (tbs_body, _) = cr.expect_tag(0x30)?;
    let (_, outer_alg_tlv) = cr.expect_tag(0x30)?;
    let (sig_bitstr, _) = cr.expect_tag(0x03)?;
    if !cr.is_empty() {
        return Err("EXTRA_FIELDS_IN_CA_CERTIFICATE".into());
    }
    if outer_alg_tlv != DER_ALG_ID_UNSIGNED_RFC9925 {
        return Err("CA_CERT_OUTER_ALG_MUST_BE_RFC9925_UNSIGNED".into());
    }
    if sig_bitstr != [0x00] {
        return Err("CA_CERT_RFC9925_SIGNATURE_VALUE_MUST_BE_EMPTY".into());
    }

    let mut tr = DerReader::new(tbs_body);
    let (ver_inner, _) = tr.expect_tag(0xA0)?;
    if ver_inner != [0x02, 0x01, 0x02] {
        return Err("CA_CERT_MUST_BE_X509_V3".into());
    }
    let (serial_bytes, _) = tr.expect_tag(0x02)?;
    let _ = parse_der_positive_u64(serial_bytes)?;
    let (_, inner_alg_tlv) = tr.expect_tag(0x30)?;
    if inner_alg_tlv != DER_ALG_ID_UNSIGNED_RFC9925 {
        return Err("CA_CERT_INNER_ALG_MUST_BE_RFC9925_UNSIGNED".into());
    }
    let (_issuer_body, _) = tr.expect_tag(0x30)?;
    let (val_body, _) = tr.expect_tag(0x30)?;
    let (not_before_unix, not_after_unix) = parse_der_validity_seq(val_body)?;
    let (subj_body, _) = tr.expect_tag(0x30)?;
    let ca_id = TrustAnchorId::from_pkix_dn_seq_content(subj_body)?;

    let (spki_body, _) = tr.expect_tag(0x30)?;
    let (spki_alg, cosigner_public_key) = parse_cosigner_spki_seq(spki_body)?;

    let (exts_explicit, _) = tr.expect_tag(0xA3)?;
    if !tr.is_empty() {
        return Err("TRAILING_FIELDS_IN_CA_TBS".into());
    }
    let mut er_outer = DerReader::new(exts_explicit);
    let (exts_seq, _) = er_outer.expect_tag(0x30)?;
    if !er_outer.is_empty() {
        return Err("TRAILING_BYTES_IN_CA_EXTENSIONS_WRAPPER".into());
    }

    let mut saw_bc = false;
    let mut saw_ku = false;
    let mut mtc_ca_params: Option<(MtcCosignerSigAlg, u64, u64)> = None;
    let mut log_prefix_urls: Vec<String> = Vec::new();
    let mut saw_log_prefix_ext = false;

    let mut er = DerReader::new(exts_seq);
    while !er.is_empty() {
        let (ext_body, _) = er.expect_tag(0x30)?;
        let (oid, critical, val_octets) = parse_x509_extension_seq(ext_body)?;
        if oid == OID_EXT_BASIC_CONSTRAINTS {
            if saw_bc {
                return Err("DUPLICATE_BASIC_CONSTRAINTS_IN_CA".into());
            }
            let mut bcr = DerReader::new(val_octets);
            let (bc_seq, _) = bcr.expect_tag(0x30)?;
            if !bcr.is_empty() {
                return Err("TRAILING_BYTES_IN_CA_BASIC_CONSTRAINTS".into());
            }
            let mut s = DerReader::new(bc_seq);
            let (ca_bool, _) = s.expect_tag(0x01)?;
            if ca_bool != [0xFF] {
                return Err("MTC_CA_BASIC_CONSTRAINTS_CA_MUST_BE_TRUE".into());
            }
            if !s.is_empty() {
                let (plen, _) = s.expect_tag(0x02)?;
                let _ = parse_der_nonneg_u64(plen)?;
                if !s.is_empty() {
                    return Err("EXTRA_FIELDS_IN_CA_BASIC_CONSTRAINTS".into());
                }
            }
            saw_bc = true;
        } else if oid == OID_EXT_KEY_USAGE {
            if saw_ku {
                return Err("DUPLICATE_KEY_USAGE_IN_CA".into());
            }
            let mut kur = DerReader::new(val_octets);
            let (bs, _) = kur.expect_tag(0x03)?;
            if !kur.is_empty() {
                return Err("TRAILING_BYTES_IN_CA_KEY_USAGE".into());
            }
            validate_der_bit_string(bs)?;
            // Bit 5 (`keyCertSign`) in ASN.1 NAMED BIT LIST is mask `0x04` of first content byte (`bs[1]`):
            if bs.len() < 2 || (bs[1] & 0x04) == 0 {
                return Err("MTC_CA_KEY_USAGE_MUST_ASSERT_KEY_CERT_SIGN".into());
            }
            saw_ku = true;
        } else if oid == OID_EXT_SKI {
            let mut skir = DerReader::new(val_octets);
            let (ski_bytes, _) = skir.expect_tag(0x04)?;
            if !skir.is_empty() || ski_bytes != ca_id.as_bytes() {
                return Err("MTC_CA_SKI_MUST_MATCH_BINARY_CA_ID".into());
            }
        } else if oid == OID_EXT_MTC_CA_SHA256 {
            if !critical {
                return Err("MTC_CA_EXTENSION_MUST_BE_CRITICAL".into());
            }
            if mtc_ca_params.is_some() {
                return Err("DUPLICATE_MTC_CA_EXTENSION".into());
            }
            let mut mr = DerReader::new(val_octets);
            let (m_seq, _) = mr.expect_tag(0x30)?;
            if !mr.is_empty() {
                return Err("TRAILING_BYTES_IN_MTC_CA_EXTENSION".into());
            }
            let mut ms = DerReader::new(m_seq);
            let (alg_seq, _) = ms.expect_tag(0x30)?;
            let ext_alg = parse_cosigner_alg_seq(alg_seq)?;
            let (min_b, _) = ms.expect_tag(0x02)?;
            let (max_b, _) = ms.expect_tag(0x02)?;
            if !ms.is_empty() {
                return Err("EXTRA_FIELDS_IN_MTC_CA_EXTENSION".into());
            }
            let min_s = parse_der_positive_u64(min_b)?;
            let max_s = parse_der_positive_u64(max_b)?;
            if min_s < MTC_MIN_SERIAL || min_s > max_s {
                return Err("INVALID_MTC_CA_SERIAL_RANGE".into());
            }
            mtc_ca_params = Some((ext_alg, min_s, max_s));
        } else if oid == OID_EXT_C2SP_MTC_LOG_PREFIX {
            if critical {
                return Err("MTC_CA_LOG_PREFIX_EXTENSION_MUST_NOT_BE_CRITICAL".into());
            }
            if saw_log_prefix_ext {
                return Err("DUPLICATE_MTC_CA_LOG_PREFIX_EXTENSION".into());
            }
            saw_log_prefix_ext = true;
            let mut pr = DerReader::new(val_octets);
            let (seq_body, _) = pr
                .expect_tag(0x30)
                .map_err(|_| "INVALID_MTC_CA_LOG_PREFIX_EXTENSION_VALUE: expected SEQUENCE OF IA5String".to_string())?;
            if !pr.is_empty() || seq_body.is_empty() {
                return Err("INVALID_MTC_CA_LOG_PREFIX_EXTENSION_VALUE".into());
            }
            let mut sr = DerReader::new(seq_body);
            while !sr.is_empty() {
                let (pbytes, _) = sr
                    .expect_tag(0x16)
                    .map_err(|_| "INVALID_MTC_CA_LOG_PREFIX_EXTENSION_ELEMENT: expected IA5String".to_string())?;
                let s = std::str::from_utf8(pbytes)
                    .map_err(|_| "NON_UTF8_MTC_CA_LOG_PREFIX_URL".to_string())?;
                let trimmed = s.trim_end_matches('/');
                if trimmed.is_empty() || !trimmed.is_ascii() {
                    return Err("INVALID_MTC_CA_LOG_PREFIX_URL_STRING".into());
                }
                log_prefix_urls.push(trimmed.to_string());
            }
        } else if critical {
            return Err("UNRECOGNIZED_CRITICAL_EXTENSION_IN_MTC_CA".into());
        }
    }

    if !saw_bc || !saw_ku {
        return Err("MTC_CA_MISSING_BASIC_CONSTRAINTS_OR_KEY_USAGE".into());
    }
    let (ext_alg, min_serial, max_serial) =
        mtc_ca_params.ok_or_else(|| "MISSING_MTC_CA_SHA256_EXTENSION".to_string())?;
    if ext_alg != spki_alg {
        return Err("MTC_CA_EXT_SIG_ALG_MISMATCH_WITH_SPKI".into());
    }

    let log_prefix_url = log_prefix_urls.first().cloned();
    Ok(ParsedMtcCaCertificate {
        ca_id,
        cosigner_alg: spki_alg,
        cosigner_public_key,
        not_before_unix,
        not_after_unix,
        min_serial,
        max_serial,
        log_prefix_url,
        log_prefix_urls,
    })
}

// ============================================================================
// W1B.2 — 64-Bit Serials, `TBSCertificateLogEntry`, `MTCLogEntry`, `CosignedSubtree`, `MTCProof`
// ============================================================================

/// Encodes `serialNumber = ((log_number as u64) << 48) | index` (`draft-09` §6.2).
#[inline]
pub fn encode_mtc_serial(log_number: u16, index: u64) -> Result<u64, String> {
    if log_number == 0 {
        return Err("MTC_LOG_NUMBER_ZERO_FORBIDDEN".into());
    }
    if index > MTC_MAX_ENTRY_INDEX {
        return Err(format!(
            "MTC_ENTRY_INDEX_OVERFLOW: {index} > {MTC_MAX_ENTRY_INDEX}"
        ));
    }
    Ok(((log_number as u64) << 48) | index)
}

/// Decodes a 64-bit MTC `serialNumber` into `(log_number, index)` (`draft-09` §7.2 Step 5).
#[inline]
pub fn decode_mtc_serial(serial: u64) -> Result<(u16, u64), String> {
    let log_number = (serial >> 48) as u16;
    if log_number == 0 {
        return Err("MTC_SERIAL_LOG_NUMBER_ZERO".into());
    }
    let index = serial & 0x0000_FFFF_FFFF_FFFF;
    if index > MTC_MAX_ENTRY_INDEX {
        return Err("MTC_SERIAL_INDEX_EXCEEDS_MAX_48BIT_TREE".into());
    }
    Ok((log_number, index))
}

/// Extensible `MTCLogEntryExtension` (`draft-09` §5.2.1 & §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLogEntryExtension {
    #[cbor(key = 1)]
    pub extension_type: u16,
    #[cbor(key = 2)]
    pub extension_data: ByteBuf,
}

/// Validates that `extensions` have strictly ascending unique `extension_type`s and fit in `<0..2^16-1>`.
pub fn encode_mtc_extensions(exts: &[MtcLogEntryExtension], out: &mut Vec<u8>) -> Result<(), String> {
    let mut prev: Option<u16> = None;
    let mut total_body = 0usize;
    for ext in exts {
        if let Some(p) = prev {
            if ext.extension_type <= p {
                return Err("MTC_EXTENSIONS_NOT_STRICTLY_ASCENDING_UNIQUE".into());
            }
        }
        prev = Some(ext.extension_type);
        if ext.extension_data.len() > u16::MAX as usize {
            return Err("MTC_EXTENSION_DATA_EXCEEDS_U16".into());
        }
        total_body = total_body
            .checked_add(4 + ext.extension_data.len())
            .ok_or("MTC_EXTENSIONS_LEN_OVERFLOW")?;
    }
    if total_body > u16::MAX as usize {
        return Err("MTC_EXTENSIONS_VECTOR_EXCEEDS_U16".into());
    }
    out.extend_from_slice(&(total_body as u16).to_be_bytes());
    for ext in exts {
        out.extend_from_slice(&ext.extension_type.to_be_bytes());
        out.extend_from_slice(&(ext.extension_data.len() as u16).to_be_bytes());
        out.extend_from_slice(&ext.extension_data);
    }
    Ok(())
}

/// Decodes `MTCLogEntryExtension extensions<0..2^16-1>` at `buf[pos..]`, returning `(exts, raw_wire_slice_with_u16_len, next_pos)`.
pub fn decode_mtc_extensions(
    buf: &[u8],
    pos: usize,
) -> Result<(Vec<MtcLogEntryExtension>, &[u8], usize), String> {
    if pos + 2 > buf.len() {
        return Err("EOF_READING_MTC_EXTENSIONS_LEN".into());
    }
    let total_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let end = pos + 2 + total_len;
    if end > buf.len() {
        return Err("EOF_READING_MTC_EXTENSIONS_BODY".into());
    }
    let wire_slice = &buf[pos..end];
    let mut cur = pos + 2;
    let mut out = Vec::new();
    let mut prev: Option<u16> = None;
    while cur < end {
        if cur + 4 > end {
            return Err("TRUNCATED_MTC_EXTENSION_HEADER".into());
        }
        let ext_type = u16::from_be_bytes([buf[cur], buf[cur + 1]]);
        let data_len = u16::from_be_bytes([buf[cur + 2], buf[cur + 3]]) as usize;
        cur += 4;
        if let Some(p) = prev {
            if ext_type <= p {
                return Err("MTC_EXTENSIONS_NOT_STRICTLY_ASCENDING_UNIQUE".into());
            }
        }
        prev = Some(ext_type);
        if cur + data_len > end {
            return Err("TRUNCATED_MTC_EXTENSION_DATA".into());
        }
        out.push(MtcLogEntryExtension {
            extension_type: ext_type,
            extension_data: ByteBuf::from(buf[cur..cur + data_len].to_vec()),
        });
        cur += data_len;
    }
    Ok((out, wire_slice, end))
}

/// Full-fidelity canonical DER `TBSCertificateLogEntry` (`draft-09` §5.2.1 & Appendix A).
///
/// Preserves the exact DER TLVs of `version`, `issuer`, `validity`, `subject`, optional
/// `issuerUniqueID` / `subjectUniqueID`, and `extensions` (including all multi-domain SANs and EKUs),
/// while replacing the multi-KB post-quantum `subjectPublicKeyInfo` with `subjectPublicKeyAlgorithm`
/// + `SHA-256(DER(subjectPublicKeyInfo))`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct TbsCertificateLogEntry {
    #[cbor(key = 1)]
    pub version_tlv: ByteBuf,
    #[cbor(key = 2)]
    pub issuer_tlv: ByteBuf,
    #[cbor(key = 3)]
    pub validity_tlv: ByteBuf,
    #[cbor(key = 4)]
    pub subject_tlv: ByteBuf,
    #[cbor(key = 5)]
    pub spki_alg_tlv: ByteBuf,
    #[cbor(key = 6)]
    pub spki_sha256: ByteArray<32>,
    #[cbor(key = 7)]
    pub tail_tlvs: ByteBuf,
}

impl TbsCertificateLogEntry {
    /// Encodes the DER **contents octets** of `TBSCertificateLogEntry` (omitting the outer `SEQUENCE`
    /// tag and length octets, as required by `MTCLogEntry.tbs_cert_entry_data` in `draft-09` §5.2.1).
    pub fn to_inner_contents_der(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.inner_contents_der_len());
        self.append_inner_contents_der(&mut out);
        out
    }

    fn inner_contents_der_len(&self) -> usize {
        self.version_tlv.len()
            + self.issuer_tlv.len()
            + self.validity_tlv.len()
            + self.subject_tlv.len()
            + self.spki_alg_tlv.len()
            + 34
            + self.tail_tlvs.len()
    }

    fn append_inner_contents_der(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.version_tlv);
        out.extend_from_slice(&self.issuer_tlv);
        out.extend_from_slice(&self.validity_tlv);
        out.extend_from_slice(&self.subject_tlv);
        out.extend_from_slice(&self.spki_alg_tlv);
        out.push(0x04);
        out.push(0x20);
        out.extend_from_slice(&*self.spki_sha256);
        out.extend_from_slice(&self.tail_tlvs);
    }

    /// Encodes the full ASN.1 `TBSCertificateLogEntry` `SEQUENCE` DER (for standalone inspection / PEM).
    pub fn to_der_sequence(&self) -> Vec<u8> {
        der_tlv(0x30, &self.to_inner_contents_der())
    }

    /// Encodes as RFC 7468 PEM with label `"TBS CERTIFICATE LOG ENTRY"` (`draft-09` §5.2.1).
    pub fn to_pem(&self) -> String {
        to_pem(PEM_LABEL_TBS_CERT_LOG_ENTRY, &self.to_der_sequence())
    }

    /// Parses from RFC 7468 `"TBS CERTIFICATE LOG ENTRY"` PEM.
    pub fn from_pem(pem_str: &str) -> Result<Self, String> {
        let (lbl, der) = from_pem(pem_str)?;
        if lbl != PEM_LABEL_TBS_CERT_LOG_ENTRY {
            return Err(format!("UNEXPECTED_PEM_LABEL: {lbl}"));
        }
        Self::from_der_sequence(&der)
    }

    /// Strictly parses a DER `TBSCertificateLogEntry` `SEQUENCE` (with outer `0x30`).
    pub fn from_der_sequence(der_seq_bytes: &[u8]) -> Result<Self, String> {
        let mut outer = DerReader::new(der_seq_bytes);
        let (inner, _) = outer.expect_tag(0x30)?;
        if !outer.is_empty() {
            return Err("TRAILING_BYTES_AFTER_TBS_CERT_LOG_ENTRY_SEQ".into());
        }
        Self::from_inner_contents_der(inner)
    }

    /// Strictly parses the DER contents octets of `TBSCertificateLogEntry` (without outer `0x30`).
    pub fn from_inner_contents_der(inner: &[u8]) -> Result<Self, String> {
        let mut r = DerReader::new(inner);
        let (ver_body, ver_tlv) = r.expect_tag(0xA0)?;
        if ver_body != [0x02, 0x01, 0x02] {
            return Err("TBS_LOG_ENTRY_VERSION_MUST_BE_V3".into());
        }
        let (issuer_body, issuer_tlv) = r.expect_tag(0x30)?;
        let _ = TrustAnchorId::from_pkix_dn_seq_content(issuer_body)?;
        let (val_body, validity_tlv) = r.expect_tag(0x30)?;
        let _ = parse_der_validity_seq(val_body)?;
        let (_subj_body, subject_tlv) = r.expect_tag(0x30)?;
        let (alg_body, spki_alg_tlv) = r.expect_tag(0x30)?;
        validate_spki_alg_seq(alg_body)?;
        let (hash_bytes, _) = r.expect_tag(0x04)?;
        let spki_sha256: [u8; 32] = hash_bytes
            .try_into()
            .map_err(|_| "TBS_LOG_ENTRY_SPKI_HASH_MUST_BE_32_BYTES".to_string())?;

        // Remaining optional fields: `[1] IMPLICIT issuerUniqueID`, `[2] IMPLICIT subjectUniqueID`,
        // `[3] EXPLICIT extensions` in strictly increasing tag order.
        let mut tail = Vec::new();
        let mut last_opt_tag = 0u8;
        while !r.is_empty() {
            let (tag, body, full_tlv) = r.next_tlv()?;
            match tag {
                0x81 if last_opt_tag < 0x81 => {
                    validate_der_bit_string(body)?;
                    last_opt_tag = 0x81;
                }
                0x82 if last_opt_tag < 0x82 => {
                    validate_der_bit_string(body)?;
                    last_opt_tag = 0x82;
                }
                0xA3 if last_opt_tag < 0xA3 => {
                    let mut er = DerReader::new(body);
                    let (exts_seq, _) = er.expect_tag(0x30)?;
                    if !er.is_empty() || exts_seq.is_empty() {
                        return Err("INVALID_TBS_LOG_ENTRY_EXTENSIONS_WRAPPER".into());
                    }
                    last_opt_tag = 0xA3;
                }
                _ => return Err(format!("INVALID_OPTIONAL_TAG_IN_TBS_LOG_ENTRY: {tag:#04x}")),
            }
            tail.extend_from_slice(full_tlv);
        }

        Ok(Self {
            version_tlv: ByteBuf::from(ver_tlv.to_vec()),
            issuer_tlv: ByteBuf::from(issuer_tlv.to_vec()),
            validity_tlv: ByteBuf::from(validity_tlv.to_vec()),
            subject_tlv: ByteBuf::from(subject_tlv.to_vec()),
            spki_alg_tlv: ByteBuf::from(spki_alg_tlv.to_vec()),
            spki_sha256: ByteArray::new(spki_sha256),
            tail_tlvs: ByteBuf::from(tail),
        })
    }

    /// Extracts `(not_before_unix, not_after_unix)` from `validity_tlv`.
    pub fn validity_unix(&self) -> Result<(u64, u64), String> {
        let mut r = DerReader::new(&self.validity_tlv);
        let (val_body, _) = r.expect_tag(0x30)?;
        parse_der_validity_seq(val_body)
    }

    /// Extracts the issuer `TrustAnchorId` (`CA ID`).
    pub fn issuer_ca_id(&self) -> Result<TrustAnchorId, String> {
        TrustAnchorId::from_pkix_dn_tlv(&self.issuer_tlv)
    }

    /// Alias for [`Self::from_der_sequence`] (full outer `SEQUENCE` DER).
    #[inline]
    pub fn from_full_der(der_seq_bytes: &[u8]) -> Result<Self, String> {
        Self::from_der_sequence(der_seq_bytes)
    }

    /// Validates this `TBSCertificateLogEntry` against `track` lifetime, `cA=FALSE`, SAN, and EKU
    /// policy (enforced by independent Mirror Cosigners before cosigning any new log slice).
    pub fn validate_for_track(&self, track: MtcCaTrack) -> Result<(), String> {
        self.validate_and_get_expiry(track).map(|_| ())
    }

    fn validate_and_get_expiry(&self, track: MtcCaTrack) -> Result<u64, String> {
        let (nb, na) = self.validity_unix()?;
        if na < nb {
            return Err("MTC_ENTRY_INVALID_VALIDITY_ORDER".into());
        }
        let lifetime = na.saturating_sub(nb).saturating_add(1);
        if lifetime > track.default_max_lifetime_secs() {
            return Err(format!(
                "MTC_ENTRY_LIFETIME_EXCEEDS_TRACK_POLICY: {}s > {}s",
                lifetime,
                track.default_max_lifetime_secs()
            ));
        }
        let mut r = DerReader::new(&self.tail_tlvs);
        let mut exts_body_opt: Option<&[u8]> = None;
        while !r.is_empty() {
            let (tag, body, _) = r.next_tlv()?;
            if tag == 0xA3 {
                let mut er = DerReader::new(body);
                let (seq, _) = er.expect_tag(0x30)?;
                exts_body_opt = Some(seq);
            }
        }
        let subject_is_empty = self.subject_tlv.as_slice() == [0x30, 0x00];
        let exts_seq = exts_body_opt.ok_or("MTC_ENTRY_MISSING_EXTENSIONS")?;
        validate_mtc_leaf_extensions_policy(exts_seq, subject_is_empty, track)?;
        Ok(na)
    }
}

/// Shared zero-allocation X.509v3 leaf extension policy enforced identically across log admission
/// (`TbsCertificateLogEntry::validate_for_track`), external Mirror Cosigner auditing, and relying-party
/// verification (`verify_mtc_certificate`) (`M11`).
///
/// Rejects:
/// - empty extension sequences or malformed DER TLVs,
/// - duplicate extension OIDs (for ANY OID, per RFC 5280 §4.2),
/// - `BasicConstraints` missing or non-empty (in DER, `cA = FALSE` MUST be `SEQUENCE {}`),
/// - `KeyUsage` asserting `keyCertSign` (bit 5) or non-canonical BIT STRING encoding,
/// - missing/empty `SubjectAltName`, non-critical SAN with empty Subject (`RFC 5280 §4.2.1.6`),
///   or forbidden GeneralName types for the CA track,
/// - Track A missing or non-pure `id-kp-serverAuth` `ExtendedKeyUsage`,
/// - any unrecognized critical extension.
pub fn validate_mtc_leaf_extensions_policy(
    exts_seq: &[u8],
    subject_is_empty: bool,
    track: MtcCaTrack,
) -> Result<(), &'static str> {
    if exts_seq.is_empty() {
        return Err("empty X.509 extensions SEQUENCE");
    }
    let mut r = DerReader::new(exts_seq);
    let mut saw_san = false;
    let mut saw_eku = false;
    let mut saw_bc = false;
    let mut saw_ku = false;
    let mut seen_oids: [&[u8]; 32] = [&[]; 32];
    let mut seen_count = 0usize;
    let mut cur_offset = 0usize;

    while !r.is_empty() {
        let (ext_body, ext_tlv) = r
            .expect_tag(0x30)
            .map_err(|_| "invalid Extension SEQUENCE")?;
        let (oid, critical, val_octets) = parse_x509_extension_seq(ext_body)
            .map_err(|_| "invalid Extension TLV")?;

        if seen_count <= seen_oids.len() {
            if seen_oids[..seen_count].contains(&oid) {
                return Err("duplicate X.509 extension OID");
            }
            if seen_count < seen_oids.len() {
                seen_oids[seen_count] = oid;
            }
            seen_count += 1;
        } else {
            // Zero-allocation fallback scan over prior extensions when >32 extensions exist.
            let mut prev = DerReader::new(&exts_seq[..cur_offset]);
            while !prev.is_empty() {
                let (pbody, _) = prev
                    .expect_tag(0x30)
                    .map_err(|_| "invalid Extension SEQUENCE")?;
                let (poid, _, _) = parse_x509_extension_seq(pbody)
                    .map_err(|_| "invalid Extension TLV")?;
                if poid == oid {
                    return Err("duplicate X.509 extension OID");
                }
            }
        }
        cur_offset += ext_tlv.len();

        if oid == OID_EXT_BASIC_CONSTRAINTS {
            if saw_bc {
                return Err("duplicate BasicConstraints");
            }
            saw_bc = true;
            let mut bcr = DerReader::new(val_octets);
            let (bc_seq, _) = bcr
                .expect_tag(0x30)
                .map_err(|_| "invalid BasicConstraints")?;
            if !bcr.is_empty() {
                return Err("trailing bytes in BasicConstraints");
            }
            // In DER, `DEFAULT FALSE` MUST be omitted, so end-entity `BasicConstraints` MUST be `SEQUENCE {}`.
            if !bc_seq.is_empty() {
                return Err(
                    "leaf certificate BasicConstraints MUST have cA = FALSE (empty DER SEQUENCE)",
                );
            }
        } else if oid == OID_EXT_KEY_USAGE {
            if saw_ku {
                return Err("duplicate KeyUsage");
            }
            saw_ku = true;
            let mut kur = DerReader::new(val_octets);
            let (bs, _) = kur
                .expect_tag(0x03)
                .map_err(|_| "invalid KeyUsage BIT STRING")?;
            if !kur.is_empty() || validate_der_bit_string(bs).is_err() {
                return Err("non-canonical KeyUsage BIT STRING");
            }
            if bs.len() >= 2 && (bs[1] & 0x04) != 0 {
                return Err("leaf certificate MUST NOT assert keyCertSign");
            }
        } else if oid == OID_EXT_EKU {
            if saw_eku {
                return Err("duplicate ExtendedKeyUsage");
            }
            saw_eku = true;
            let mut ekur = DerReader::new(val_octets);
            let (eku_seq, _) = ekur
                .expect_tag(0x30)
                .map_err(|_| "invalid EKU SEQUENCE")?;
            if !ekur.is_empty() || eku_seq.is_empty() {
                return Err("empty or trailing EKU");
            }
            let mut er = DerReader::new(eku_seq);
            let mut eku_count = 0usize;
            while !er.is_empty() {
                let (kp_oid, _) = er.expect_tag(0x06).map_err(|_| "invalid EKU OID")?;
                eku_count += 1;
                if track == MtcCaTrack::TrackAPublicWebPki && kp_oid != OID_KP_SERVER_AUTH {
                    return Err("Track A leaf EKU MUST contain only id-kp-serverAuth");
                }
            }
            if track == MtcCaTrack::TrackAPublicWebPki && eku_count != 1 {
                return Err("Track A leaf EKU MUST contain exactly id-kp-serverAuth");
            }
        } else if oid == OID_EXT_SAN {
            if saw_san {
                return Err("duplicate SubjectAltName");
            }
            if subject_is_empty && !critical {
                return Err("RFC 5280 §4.2.1.6: SubjectAltName MUST be critical when Subject is empty");
            }
            saw_san = true;
            let mut sanr = DerReader::new(val_octets);
            let (san_seq, _) = sanr
                .expect_tag(0x30)
                .map_err(|_| "invalid SAN SEQUENCE")?;
            if !sanr.is_empty() || san_seq.is_empty() {
                return Err("empty or trailing SAN");
            }
            let mut gr = DerReader::new(san_seq);
            while !gr.is_empty() {
                let (gn_tag, gn_val, _) = gr
                    .next_tlv()
                    .map_err(|_| "invalid GeneralName TLV")?;
                match gn_tag {
                    // dNSName `[2] IA5String`
                    0x82 => {
                        if gn_val.is_empty() || !gn_val.is_ascii() {
                            return Err("empty or non-ASCII dNSName SAN");
                        }
                    }
                    // iPAddress `[7] OCTET STRING` (4B IPv4 or 16B IPv6)
                    0x87 => {
                        if gn_val.len() != 4 && gn_val.len() != 16 {
                            return Err("iPAddress SAN must be 4 or 16 octets");
                        }
                    }
                    // uniformResourceIdentifier `[6]` / rfc822Name `[1]` allowed ONLY on Track B!
                    0x86 | 0x81 if track == MtcCaTrack::TrackBSovereignAgent => {
                        if gn_val.is_empty() || !gn_val.is_ascii() {
                            return Err("empty or non-ASCII Track B URI/Email SAN");
                        }
                    }
                    _ => {
                        return Err("forbidden GeneralName type for CA track");
                    }
                }
            }
        } else if critical {
            return Err("unrecognized critical extension in leaf MTC");
        }
    }

    if !saw_bc {
        return Err("leaf MTC MUST contain BasicConstraints (cA = FALSE)");
    }
    if !saw_san {
        return Err("leaf MTC MUST contain SubjectAltName");
    }
    if track == MtcCaTrack::TrackAPublicWebPki && !saw_eku {
        return Err("Track A leaf MTC MUST contain id-kp-serverAuth EKU");
    }
    Ok(())
}

/// TLS-presentation `MTCLogEntry` (`draft-09` §5.2.1, max `65,535` bytes).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcLogEntry {
    #[cbor(key = 1)]
    pub extensions: Vec<MtcLogEntryExtension>,
    #[cbor(key = 2)]
    pub payload: MtcLogEntryPayload,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum MtcLogEntryPayload {
    NullEntry,
    TbsCertEntry(TbsCertificateLogEntry),
}

impl MtcLogEntry {
    pub fn null_entry() -> Self {
        Self {
            extensions: Vec::new(),
            payload: MtcLogEntryPayload::NullEntry,
        }
    }

    pub fn tbs_cert(entry: TbsCertificateLogEntry) -> Self {
        Self {
            extensions: Vec::new(),
            payload: MtcLogEntryPayload::TbsCertEntry(entry),
        }
    }

    #[inline]
    pub fn new_tbs_cert(entry: TbsCertificateLogEntry) -> Self {
        Self::tbs_cert(entry)
    }

    /// Encodes `MTCLogEntry` in exact `draft-09` §5.2.1 TLS presentation wire format.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let (entry_type, tbs) = match &self.payload {
            MtcLogEntryPayload::NullEntry => (MTC_LOG_ENTRY_TYPE_NULL, None),
            MtcLogEntryPayload::TbsCertEntry(tbs) => (MTC_LOG_ENTRY_TYPE_TBS_CERT, Some(tbs)),
        };
        // The extension length and entry type take two bytes each. Write the DER
        // directly into the wire buffer instead of allocating a second copy.
        let tbs_len = tbs.map_or(0, TbsCertificateLogEntry::inner_contents_der_len);
        let mut out = Vec::with_capacity(4 + tbs_len);
        encode_mtc_extensions(&self.extensions, &mut out)?;
        out.extend_from_slice(&entry_type.to_be_bytes());
        if let Some(tbs) = tbs {
            tbs.append_inner_contents_der(&mut out);
        }
        if out.len() > MTC_MAX_LOG_ENTRY_BYTES {
            return Err(format!(
                "MTC_LOG_ENTRY_TOO_LARGE: {} > {}",
                out.len(),
                MTC_MAX_LOG_ENTRY_BYTES
            ));
        }
        Ok(out)
    }

    /// Strictly decodes `MTCLogEntry` from wire bytes (`<= 65,535` bytes, zero trailing bytes).
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MTC_MAX_LOG_ENTRY_BYTES {
            return Err("MTC_LOG_ENTRY_EXCEEDS_65535_BYTES".into());
        }
        let (extensions, _, pos) = decode_mtc_extensions(raw, 0)?;
        if pos + 2 > raw.len() {
            return Err("EOF_READING_MTC_LOG_ENTRY_TYPE".into());
        }
        let entry_type = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
        let rest = &raw[pos + 2..];
        let payload = match entry_type {
            MTC_LOG_ENTRY_TYPE_NULL => {
                if !rest.is_empty() {
                    return Err("NON_EMPTY_BODY_FOR_NULL_LOG_ENTRY".into());
                }
                MtcLogEntryPayload::NullEntry
            }
            MTC_LOG_ENTRY_TYPE_TBS_CERT => {
                let tbs = TbsCertificateLogEntry::from_inner_contents_der(rest)?;
                MtcLogEntryPayload::TbsCertEntry(tbs)
            }
            other => return Err(format!("UNKNOWN_MTC_LOG_ENTRY_TYPE: {other:#06x}")),
        };
        Ok(Self {
            extensions,
            payload,
        })
    }

    /// Computes RFC 9162 leaf hash `SHA-256(0x00 || encode(self))`.
    pub fn leaf_hash(&self) -> Result<[u8; 32], String> {
        Ok(mtc_leaf_hash(&self.encode()?))
    }
}

/// TLS-presentation `CosignedSubtree` signature input (`draft-09` §5.3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignedSubtree {
    pub cosigner_id: TrustAnchorId,
    /// MUST be `0` for `MTCProof` subtree signatures; `> 0` ONLY for full checkpoints (`start == 0, end == tree_size`).
    pub timestamp: u64,
    pub log_id: TrustAnchorId,
    pub start: u64,
    pub end: u64,
    pub subtree_hash: [u8; 32],
}

impl CosignedSubtree {
    pub fn to_signing_bytes(&self) -> Result<Vec<u8>, String> {
        self.signing_bytes_with_origins(
            &self.cosigner_id.to_mtc_origin_string()?,
            &self.log_id.to_mtc_origin_string()?,
        )
    }

    fn signing_bytes_with_origins(
        &self,
        cosigner_name: &str,
        log_origin: &str,
    ) -> Result<Vec<u8>, String> {
        if !is_valid_subtree(self.start, self.end) {
            return Err(format!(
                "COSIGNED_SUBTREE_NOT_ALIGNED: [{}, {})",
                self.start, self.end
            ));
        }
        if self.timestamp != 0 && self.start != 0 {
            return Err("NON_ZERO_TIMESTAMP_ONLY_ALLOWED_ON_FULL_CHECKPOINT".into());
        }
        if cosigner_name.is_empty()
            || cosigner_name.len() > 255
            || log_origin.is_empty()
            || log_origin.len() > 255
        {
            return Err("COSIGNED_SUBTREE_ORIGIN_NAME_LEN_OUT_OF_RANGE".into());
        }

        let mut out = Vec::with_capacity(12 + 1 + cosigner_name.len() + 8 + 1 + log_origin.len() + 48);
        out.extend_from_slice(&COSIGNED_SUBTREE_LABEL_V1);
        out.push(cosigner_name.len() as u8);
        out.extend_from_slice(cosigner_name.as_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.push(log_origin.len() as u8);
        out.extend_from_slice(log_origin.as_bytes());
        out.extend_from_slice(&self.start.to_be_bytes());
        out.extend_from_slice(&self.end.to_be_bytes());
        out.extend_from_slice(&self.subtree_hash);
        Ok(out)
    }
}

/// Signs a `CosignedSubtree` with pure deterministic `ML-DSA-65` (`ctx = b""`).
pub fn sign_cosigned_subtree_mldsa65(
    sk: &ml_dsa_65::PrivateKey,
    target: &CosignedSubtree,
) -> Result<Vec<u8>, String> {
    let msg = target.to_signing_bytes()?;
    let sig = sk
        .try_sign(&msg, b"")
        .map_err(|_| "ML_DSA_65_COSIGN_FAILED".to_string())?;
    Ok(sig.to_vec())
}

/// Signs a `CosignedSubtree` with pure deterministic `ML-DSA-44` (`ctx = b""`; `MT-08`).
pub fn sign_cosigned_subtree_mldsa44(
    sk: &ml_dsa_44::PrivateKey,
    target: &CosignedSubtree,
) -> Result<Vec<u8>, String> {
    let msg = target.to_signing_bytes()?;
    let sig = sk
        .try_sign(&msg, b"")
        .map_err(|_| "ML_DSA_44_COSIGN_FAILED".to_string())?;
    Ok(sig.to_vec())
}

/// Signs an arbitrary raw message under `(alg, sk_bytes)` (`ctx = b""`).
pub fn sign_raw_cosigner_msg(
    alg: MtcCosignerSigAlg,
    sk_bytes: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, String> {
    match alg {
        MtcCosignerSigAlg::MlDsa44 => {
            let sk_arr: [u8; ML_DSA_44_SK_BYTES] = sk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_44_SK_LEN".to_string())?;
            let sk = ml_dsa_44::PrivateKey::try_from_bytes(sk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_44_SK".to_string())?;
            let sig = sk
                .try_sign(msg, b"")
                .map_err(|_| "ML_DSA_44_SIGN_FAILED".to_string())?;
            Ok(sig.to_vec())
        }
        MtcCosignerSigAlg::MlDsa65 => {
            let sk_arr: [u8; 4_032] = sk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_65_SK_LEN".to_string())?;
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_65_SK".to_string())?;
            let sig = sk
                .try_sign(msg, b"")
                .map_err(|_| "ML_DSA_65_SIGN_FAILED".to_string())?;
            Ok(sig.to_vec())
        }
    }
}

/// Signs a `CosignedSubtree` under `(alg, sk_bytes)` (`ctx = b""`).
pub fn sign_cosigned_subtree(
    alg: MtcCosignerSigAlg,
    sk_bytes: &[u8],
    target: &CosignedSubtree,
) -> Result<Vec<u8>, String> {
    let msg = target.to_signing_bytes()?;
    sign_raw_cosigner_msg(alg, sk_bytes, &msg)
}

/// Verifies a cosigner signature (`ML-DSA-65` or `ML-DSA-44`, `ctx = b""`) over `CosignedSubtree`.
pub fn verify_cosigned_subtree_signature(
    alg: MtcCosignerSigAlg,
    pk_bytes: &[u8],
    target: &CosignedSubtree,
    sig_bytes: &[u8],
) -> Result<(), String> {
    let msg = target.to_signing_bytes()?;
    match alg {
        MtcCosignerSigAlg::MlDsa65 => {
            let pk_arr: [u8; PK_BYTES] = pk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_65_PK_LEN".to_string())?;
            let sig_arr: [u8; SIG_BYTES] = sig_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_65_SIG_LEN".to_string())?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_65_PK".to_string())?;
            if pk.verify(&msg, &sig_arr, b"") {
                Ok(())
            } else {
                Err("ML_DSA_65_COSIGNATURE_VERIFY_FAILED".into())
            }
        }
        MtcCosignerSigAlg::MlDsa44 => {
            let pk_arr: [u8; ML_DSA_44_PK_BYTES] = pk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_44_PK_LEN".to_string())?;
            let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = sig_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_44_SIG_LEN".to_string())?;
            let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_44_PK".to_string())?;
            if pk.verify(&msg, &sig_arr, b"") {
                Ok(())
            } else {
                Err("ML_DSA_44_COSIGNATURE_VERIFY_FAILED".into())
            }
        }
    }
}

/// Single `Cosignature` inside `MTCProof.signatures` (`draft-09` §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcCosignature {
    #[cbor(key = 1)]
    pub cosigner_id: TrustAnchorId,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

/// TLS-presentation `MTCProof` carried inside `Certificate.signatureValue` (`draft-09` §6.2).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcProof {
    #[cbor(key = 1)]
    pub extensions: Vec<MtcLogEntryExtension>,
    #[cbor(key = 2)]
    pub start: u64,
    #[cbor(key = 3)]
    pub end: u64,
    #[cbor(key = 4)]
    pub inclusion_proof: ByteBuf,
    /// Strictly ascending by `compare_cosigner_ids` with NO duplicate `cosigner_id`s.
    #[cbor(key = 5)]
    pub signatures: Vec<MtcCosignature>,
}

impl MtcProof {
    /// Canonicalizes `signatures` into strict `compare_cosigner_ids` order and rejects duplicates.
    pub fn new_canonical(
        extensions: Vec<MtcLogEntryExtension>,
        start: u64,
        end: u64,
        inclusion_proof: Vec<u8>,
        mut signatures: Vec<MtcCosignature>,
    ) -> Result<Self, String> {
        if start > MTC_MAX_TREE_SIZE || end > MTC_MAX_TREE_SIZE {
            return Err("MTC_PROOF_BOUNDS_EXCEED_UINT48".into());
        }
        if !is_valid_subtree(start, end) {
            return Err(format!("MTC_PROOF_INVALID_SUBTREE: [{start}, {end})"));
        }
        if !inclusion_proof.len().is_multiple_of(32) || inclusion_proof.len() > u16::MAX as usize {
            return Err("MTC_PROOF_INVALID_INCLUSION_PROOF_LEN".into());
        }
        signatures.sort_by(|a, b| compare_cosigner_ids(a.cosigner_id.as_bytes(), b.cosigner_id.as_bytes()));
        for pair in signatures.windows(2) {
            if pair[0].cosigner_id == pair[1].cosigner_id {
                return Err("DUPLICATE_COSIGNER_ID_IN_MTC_PROOF".into());
            }
        }
        Ok(Self {
            extensions,
            start,
            end,
            inclusion_proof: ByteBuf::from(inclusion_proof),
            signatures,
        })
    }

    /// Encodes `MTCProof` in exact `draft-09` §6.2 TLS presentation format.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.start > MTC_MAX_TREE_SIZE || self.end > MTC_MAX_TREE_SIZE {
            return Err("MTC_PROOF_UINT48_OVERFLOW".into());
        }
        if !self.inclusion_proof.len().is_multiple_of(32)
            || self.inclusion_proof.len() > u16::MAX as usize
        {
            return Err("MTC_PROOF_INVALID_INCLUSION_PROOF_LEN".into());
        }

        let mut sigs_wire = Vec::new();
        let mut prev_id: Option<&[u8]> = None;
        for cs in &self.signatures {
            let id_b = cs.cosigner_id.as_bytes();
            if id_b.is_empty() || id_b.len() > 255 {
                return Err("INVALID_COSIGNER_ID_LEN".into());
            }
            if let Some(prev) = prev_id {
                if compare_cosigner_ids(prev, id_b) != Ordering::Less {
                    return Err("MTC_PROOF_COSIGNATURES_NOT_STRICTLY_ORDERED".into());
                }
            }
            prev_id = Some(id_b);
            if cs.signature.len() > u16::MAX as usize {
                return Err("MTC_COSIGNATURE_EXCEEDS_U16_LEN".into());
            }
            sigs_wire.push(id_b.len() as u8);
            sigs_wire.extend_from_slice(id_b);
            sigs_wire.extend_from_slice(&(cs.signature.len() as u16).to_be_bytes());
            sigs_wire.extend_from_slice(&cs.signature);
        }
        if sigs_wire.len() > 0x00FF_FFFF {
            return Err("MTC_PROOF_SIGNATURES_EXCEED_U24_LEN".into());
        }

        let mut out = Vec::with_capacity(24 + self.inclusion_proof.len() + sigs_wire.len());
        encode_mtc_extensions(&self.extensions, &mut out)?;
        out.extend_from_slice(&self.start.to_be_bytes()[2..8]); // uint48
        out.extend_from_slice(&self.end.to_be_bytes()[2..8]); // uint48
        out.extend_from_slice(&(self.inclusion_proof.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.inclusion_proof);
        let s_len = sigs_wire.len() as u32;
        out.extend_from_slice(&s_len.to_be_bytes()[1..4]); // uint24
        out.extend_from_slice(&sigs_wire);
        Ok(out)
    }

    /// Strictly decodes `MTCProof` from `signatureValue` bytes (`draft-09` §6.2 & §7.2 Step 2).
    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        let (extensions, _, mut pos) = decode_mtc_extensions(raw, 0)?;
        if pos + 6 + 6 + 2 > raw.len() {
            return Err("EOF_READING_MTC_PROOF_HEADER".into());
        }
        let start = read_uint48_be(&raw[pos..pos + 6]);
        pos += 6;
        let end = read_uint48_be(&raw[pos..pos + 6]);
        pos += 6;
        let inc_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        pos += 2;
        if !inc_len.is_multiple_of(32) || pos + inc_len + 3 > raw.len() {
            return Err("INVALID_OR_TRUNCATED_MTC_PROOF_INCLUSION_BYTES".into());
        }
        let inclusion_proof = ByteBuf::from(raw[pos..pos + inc_len].to_vec());
        pos += inc_len;

        let sigs_len =
            ((raw[pos] as usize) << 16) | ((raw[pos + 1] as usize) << 8) | (raw[pos + 2] as usize);
        pos += 3;
        if pos + sigs_len != raw.len() {
            return Err("MTC_PROOF_TRAILING_OR_TRUNCATED_SIGNATURES_BYTES".into());
        }

        let mut signatures = Vec::new();
        let mut prev_id_bytes: Option<&[u8]> = None;
        let end_pos = raw.len();
        while pos < end_pos {
            let id_len = raw[pos] as usize;
            pos += 1;
            if id_len == 0 || pos + id_len + 2 > end_pos {
                return Err("INVALID_COSIGNATURE_ID_FIELD".into());
            }
            let id_slice = &raw[pos..pos + id_len];
            pos += id_len;
            if let Some(prev) = prev_id_bytes {
                if compare_cosigner_ids(prev, id_slice) != Ordering::Less {
                    return Err("MTC_PROOF_COSIGNER_IDS_NOT_STRICTLY_ASCENDING_UNIQUE".into());
                }
            }
            prev_id_bytes = Some(id_slice);
            let cosigner_id = TrustAnchorId::from_der_relative_oid(id_slice)?;
            let sig_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
            pos += 2;
            if pos + sig_len > end_pos {
                return Err("TRUNCATED_COSIGNATURE_BYTES".into());
            }
            let signature = ByteBuf::from(raw[pos..pos + sig_len].to_vec());
            pos += sig_len;
            signatures.push(MtcCosignature {
                cosigner_id,
                signature,
            });
        }

        Ok(Self {
            extensions,
            start,
            end,
            inclusion_proof,
            signatures,
        })
    }
}

#[inline]
pub(crate) fn read_uint48_be(b: &[u8]) -> u64 {
    ((b[0] as u64) << 40)
        | ((b[1] as u64) << 32)
        | ((b[2] as u64) << 24)
        | ((b[3] as u64) << 16)
        | ((b[4] as u64) << 8)
        | (b[5] as u64)
}

/// High-level leaf certificate parameters for building a Track A or Track B `TBSCertificateLogEntry`
/// + matching DER `SubjectPublicKeyInfo`.
#[derive(Clone, Debug)]
pub struct MtcLeafCertParams {
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub subject_der: Vec<u8>,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    /// Full DER-encoded `SubjectPublicKeyInfo` (`ML-DSA-65`, `ML-DSA-44`, or `P-256`).
    pub spki_der: Vec<u8>,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub uri_sans: Vec<String>,
    pub email_sans: Vec<String>,
    /// Extended Key Usage OIDs (e.g. `vec![OID_KP_SERVER_AUTH.to_vec()]` for Track A).
    pub eku_oids: Vec<Vec<u8>>,
    pub crl_dp_url: Option<String>,
    pub ca_issuers_url: Option<String>,
}

impl MtcLeafCertParams {
    /// Convenience constructor for an `ML-DSA-65` Track A public TLS server leaf certificate.
    pub fn track_a_tls_server_mldsa65(
        ca_id: TrustAnchorId,
        subject_der: Vec<u8>,
        subject_pk: &[u8; PK_BYTES],
        dns_sans: Vec<String>,
        ip_sans: Vec<IpAddr>,
        not_before_unix: u64,
        not_after_unix: u64,
    ) -> Self {
        Self {
            ca_id,
            track: MtcCaTrack::TrackAPublicWebPki,
            subject_der,
            not_before_unix,
            not_after_unix,
            spki_der: encode_spki_ml_dsa_65(subject_pk),
            dns_sans,
            ip_sans,
            uri_sans: Vec::new(),
            email_sans: Vec::new(),
            eku_oids: vec![OID_KP_SERVER_AUTH.to_vec()],
            crl_dp_url: None,
            ca_issuers_url: None,
        }
    }
}

/// Validates `params` against `params.track` policy and constructs `(TbsCertificateLogEntry, spki_der)`.
pub fn build_tbs_certificate_log_entry(
    params: &MtcLeafCertParams,
) -> Result<(TbsCertificateLogEntry, Vec<u8>), String> {
    if params.not_after_unix < params.not_before_unix {
        return Err("LEAF_INVALID_VALIDITY_WINDOW".into());
    }
    let lifetime = params
        .not_after_unix
        .saturating_sub(params.not_before_unix)
        .saturating_add(1);
    if lifetime > params.track.default_max_lifetime_secs() {
        return Err(format!(
            "LEAF_LIFETIME_EXCEEDS_TRACK_POLICY: {}s > {}s",
            lifetime,
            params.track.default_max_lifetime_secs()
        ));
    }

    if params.track == MtcCaTrack::TrackAPublicWebPki {
        if !params.uri_sans.is_empty() || !params.email_sans.is_empty() {
            return Err("TRACK_A_FORBIDS_URI_AND_EMAIL_SANS".into());
        }
        if params.dns_sans.is_empty() && params.ip_sans.is_empty() {
            return Err("TRACK_A_REQUIRES_DNS_OR_IP_SAN".into());
        }
        if params.eku_oids.len() != 1 || params.eku_oids[0].as_slice() != OID_KP_SERVER_AUTH {
            return Err("TRACK_A_REQUIRES_PURE_SERVER_AUTH_EKU".into());
        }
    } else if params.dns_sans.is_empty()
        && params.ip_sans.is_empty()
        && params.uri_sans.is_empty()
        && params.email_sans.is_empty()
    {
        return Err("TRACK_B_REQUIRES_AT_LEAST_ONE_SAN".into());
    }

    // Parse & validate `spki_der` and extract `spki_alg_tlv` + `subjectPublicKey` bytes for SKI:
    let (spki_alg_tlv, spk_raw) = extract_spki_alg_and_key_bytes(&params.spki_der)?;
    let spki_sha256: [u8; 32] = Sha256::digest(&params.spki_der).into();
    let ski_digest = Sha256::digest(spk_raw);
    let subject_ski = &ski_digest[..20];

    // Validate `subject_der` is a canonical DER SEQUENCE:
    let mut sub_r = DerReader::new(&params.subject_der);
    let _ = sub_r.expect_tag(0x30)?;
    if !sub_r.is_empty() {
        return Err("TRAILING_BYTES_IN_LEAF_SUBJECT_DER".into());
    }

    let version_tlv = der_tlv(0xA0, &der_uint_u64(2));
    let issuer_tlv = params.ca_id.to_pkix_dn_der();
    let validity_tlv = der_seq(&[
        encode_x509_time(&format_x509_time_from_unix(params.not_before_unix)),
        encode_x509_time(&format_x509_time_from_unix(params.not_after_unix)),
    ]);

    let mut exts = Vec::with_capacity(7);
    // 1. BasicConstraints (CRITICAL): `cA = FALSE` (`SEQUENCE {}` minimal DER)
    exts.push(encode_x509_ext(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq(&[])));
    // 2. KeyUsage (CRITICAL): `digitalSignature` (bit 0 -> 0x80, 7 unused bits)
    exts.push(encode_x509_ext(
        OID_EXT_KEY_USAGE,
        true,
        &der_bit_string(&[0x80], 7),
    ));
    // 3. SubjectKeyIdentifier
    exts.push(encode_x509_ext(
        OID_EXT_SKI,
        false,
        &der_octet_string(subject_ski),
    ));
    // 4. AuthorityKeyIdentifier = binary `ca_id` (matches MTC CA's SKI!)
    exts.push(encode_x509_ext(
        OID_EXT_AKI,
        false,
        &der_seq(&[der_tlv(0x80, params.ca_id.as_bytes())]),
    ));
    // 5. ExtendedKeyUsage
    if !params.eku_oids.is_empty() {
        for oid in &params.eku_oids {
            if oid != OID_KP_SERVER_AUTH
                && oid != OID_KP_CLIENT_AUTH
                && oid != OID_KP_EMAIL_PROTECTION
            {
                return Err("UNSUPPORTED_LEAF_EKU_OID".into());
            }
        }
        let oids_der: Vec<Vec<u8>> = params.eku_oids.iter().map(|o| der_oid(o)).collect();
        exts.push(encode_x509_ext(OID_EXT_EKU, false, &der_seq(&oids_der)));
    }
    // 6. SubjectAltName (preserves ALL multi-domain DNS, IP, URI, and Email SANs!)
    let mut gns = Vec::new();
    for email in &params.email_sans {
        validate_ia5_san(email)?;
        gns.push(der_tlv(0x81, email.as_bytes()));
    }
    for dns in &params.dns_sans {
        validate_ia5_san(dns)?;
        gns.push(der_tlv(0x82, dns.as_bytes()));
    }
    for uri in &params.uri_sans {
        validate_ia5_san(uri)?;
        gns.push(der_tlv(0x86, uri.as_bytes()));
    }
    for ip in &params.ip_sans {
        match ip {
            IpAddr::V4(v4) => gns.push(der_tlv(0x87, &v4.octets())),
            IpAddr::V6(v6) => gns.push(der_tlv(0x87, &v6.octets())),
        }
    }
    let san_critical = params.subject_der.as_slice() == [0x30, 0x00];
    exts.push(encode_x509_ext(OID_EXT_SAN, san_critical, &der_seq(&gns)));

    if let Some(ref cdp_url) = params.crl_dp_url {
        let uri_gn = der_tlv(0x86, cdp_url.as_bytes());
        let dp_name = der_tlv(0xA0, &der_tlv(0xA0, &uri_gn));
        exts.push(encode_x509_ext(
            OID_EXT_CDP,
            false,
            &der_seq(&[der_seq(&[dp_name])]),
        ));
    }
    if let Some(ref aia_url) = params.ca_issuers_url {
        let access_desc = der_seq(&[
            der_oid(OID_AD_CA_ISSUERS),
            der_tlv(0x86, aia_url.as_bytes()),
        ]);
        exts.push(encode_x509_ext(OID_EXT_AIA, false, &der_seq(&[access_desc])));
    }

    let exts_wrapper = der_tlv(0xA3, &der_seq(&exts));
    let entry = TbsCertificateLogEntry {
        version_tlv: ByteBuf::from(version_tlv),
        issuer_tlv: ByteBuf::from(issuer_tlv),
        validity_tlv: ByteBuf::from(validity_tlv),
        subject_tlv: ByteBuf::from(params.subject_der.clone()),
        spki_alg_tlv: ByteBuf::from(spki_alg_tlv.to_vec()),
        spki_sha256: ByteArray::new(spki_sha256),
        tail_tlvs: ByteBuf::from(exts_wrapper),
    };
    Ok((entry, params.spki_der.clone()))
}

fn validate_ia5_san(s: &str) -> Result<(), String> {
    if s.is_empty() || !s.is_ascii() {
        return Err("INVALID_NON_ASCII_OR_EMPTY_IA5_SAN".into());
    }
    Ok(())
}

/// Assembles a standard RFC 5280 X.509v3 `Certificate` DER (`id-alg-mtcProof`, parameters ABSENT)
/// from a `TbsCertificateLogEntry`, `(log_number, index)`, `spki_der`, and an `MtcProof` (`draft-09` §6.2).
pub fn assemble_mtc_x509_certificate_der(
    entry: &TbsCertificateLogEntry,
    log_number: u16,
    index: u64,
    spki_der: &[u8],
    proof: &MtcProof,
) -> Result<Vec<u8>, String> {
    let serial = encode_mtc_serial(log_number, index)?;
    let (spki_alg_tlv, _) = extract_spki_alg_and_key_bytes(spki_der)?;
    if spki_alg_tlv != entry.spki_alg_tlv.as_slice() {
        return Err("SPKI_ALGORITHM_MISMATCH_WITH_LOG_ENTRY".into());
    }
    let spki_hash: [u8; 32] = Sha256::digest(spki_der).into();
    if !ct_eq_bytes(&spki_hash, &*entry.spki_sha256) {
        return Err("SPKI_SHA256_MISMATCH_WITH_LOG_ENTRY".into());
    }
    if index < proof.start || index >= proof.end {
        return Err("MTC_PROOF_SUBTREE_DOES_NOT_COVER_ENTRY_INDEX".into());
    }

    let serial_tlv = der_uint_u64(serial);
    let sig_alg_tlv = DER_ALG_ID_MTC_PROOF.to_vec();
    let tbs_der = der_seq(&[
        entry.version_tlv.to_vec(),
        serial_tlv,
        sig_alg_tlv.clone(),
        entry.issuer_tlv.to_vec(),
        entry.validity_tlv.to_vec(),
        entry.subject_tlv.to_vec(),
        spki_der.to_vec(),
        entry.tail_tlvs.to_vec(),
    ]);

    let proof_wire = proof.encode()?;
    Ok(der_seq(&[
        tbs_der,
        sig_alg_tlv,
        der_bit_string(&proof_wire, 0),
    ]))
}

/// Assembles a **Standalone MTC** (`draft-09` §6.3) carrying canonicalized `CA Cosigner` + Mirror cosignatures.
pub fn assemble_standalone_mtc_x509_der(
    entry: &TbsCertificateLogEntry,
    extensions: Vec<MtcLogEntryExtension>,
    log_number: u16,
    index: u64,
    spki_der: &[u8],
    start: u64,
    end: u64,
    inclusion_proof: Vec<u8>,
    cosignatures: Vec<MtcCosignature>,
) -> Result<Vec<u8>, String> {
    if cosignatures.is_empty() {
        return Err("STANDALONE_MTC_REQUIRES_COSIGNATURES".into());
    }
    let proof = MtcProof::new_canonical(extensions, start, end, inclusion_proof, cosignatures)?;
    assemble_mtc_x509_certificate_der(entry, log_number, index, spki_der, &proof)
}

/// Parameters for encoding a `TBSCertificateLogEntry` directly from a 32-byte `spki_sha256`
/// commitment (used both by on-chain `RegisterMtcCert` and ACME `/acme/finalize/{id}`).
#[derive(Clone, Debug)]
pub struct TbsCertLogEntryParams {
    pub issuer_ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub common_name: String,
    pub dns_sans: Vec<String>,
    pub ip_sans: Vec<IpAddr>,
    pub uri_sans: Vec<String>,
    pub email_sans: Vec<String>,
    pub spki_alg_tlv: Vec<u8>,
    pub spki_sha256: [u8; 32],
    pub subject_key_id: Option<[u8; 20]>,
    pub authority_key_id: Option<Vec<u8>>,
    pub aia_ca_issuers_url: Option<String>,
}

impl TbsCertLogEntryParams {
    pub fn encode_entry(&self) -> Result<TbsCertificateLogEntry, String> {
        if self.not_after_unix < self.not_before_unix {
            return Err("LEAF_INVALID_VALIDITY_WINDOW".into());
        }
        let mut alg_r = DerReader::new(&self.spki_alg_tlv);
        let (alg_body, _) = alg_r.expect_tag(0x30)?;
        if !alg_r.is_empty() {
            return Err("TRAILING_BYTES_IN_SPKI_ALG_TLV".into());
        }
        validate_spki_alg_seq(alg_body)?;

        let subject_der = crate::x509::DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: self.common_name.clone(),
        }
        .to_der();

        let version_tlv = der_tlv(0xA0, &der_uint_u64(2));
        let issuer_tlv = self.issuer_ca_id.to_pkix_dn_der();
        let validity_tlv = der_seq(&[
            encode_x509_time(&format_x509_time_from_unix(self.not_before_unix)),
            encode_x509_time(&format_x509_time_from_unix(self.not_after_unix)),
        ]);

        let ski: [u8; 20] = self
            .subject_key_id
            .unwrap_or_else(|| self.spki_sha256[..20].try_into().unwrap());
        let aki_bytes: &[u8] = self
            .authority_key_id
            .as_deref()
            .unwrap_or_else(|| self.issuer_ca_id.as_bytes());

        let mut exts = Vec::with_capacity(7);
        exts.push(encode_x509_ext(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq(&[])));
        exts.push(encode_x509_ext(
            OID_EXT_KEY_USAGE,
            true,
            &der_bit_string(&[0x80], 7),
        ));
        exts.push(encode_x509_ext(OID_EXT_SKI, false, &der_octet_string(&ski)));
        exts.push(encode_x509_ext(
            OID_EXT_AKI,
            false,
            &der_seq(&[der_tlv(0x80, aki_bytes)]),
        ));

        let eku_oids: Vec<Vec<u8>> = match self.track {
            MtcCaTrack::TrackAPublicWebPki => vec![der_oid(OID_KP_SERVER_AUTH)],
            MtcCaTrack::TrackBSovereignAgent => {
                vec![der_oid(OID_KP_SERVER_AUTH), der_oid(OID_KP_CLIENT_AUTH)]
            }
        };
        exts.push(encode_x509_ext(OID_EXT_EKU, false, &der_seq(&eku_oids)));

        let mut gns = Vec::new();
        for email in &self.email_sans {
            validate_ia5_san(email)?;
            gns.push(der_tlv(0x81, email.as_bytes()));
        }
        for dns in &self.dns_sans {
            validate_ia5_san(dns)?;
            gns.push(der_tlv(0x82, dns.as_bytes()));
        }
        for uri in &self.uri_sans {
            validate_ia5_san(uri)?;
            gns.push(der_tlv(0x86, uri.as_bytes()));
        }
        for ip in &self.ip_sans {
            match ip {
                IpAddr::V4(v4) => gns.push(der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => gns.push(der_tlv(0x87, &v6.octets())),
            }
        }
        let san_critical = subject_der.as_slice() == [0x30, 0x00];
        exts.push(encode_x509_ext(OID_EXT_SAN, san_critical, &der_seq(&gns)));

        if let Some(ref aia_url) = self.aia_ca_issuers_url {
            let access_desc = der_seq(&[
                der_oid(OID_AD_CA_ISSUERS),
                der_tlv(0x86, aia_url.as_bytes()),
            ]);
            exts.push(encode_x509_ext(OID_EXT_AIA, false, &der_seq(&[access_desc])));
        }

        let exts_wrapper = der_tlv(0xA3, &der_seq(&exts));
        let entry = TbsCertificateLogEntry {
            version_tlv: ByteBuf::from(version_tlv),
            issuer_tlv: ByteBuf::from(issuer_tlv),
            validity_tlv: ByteBuf::from(validity_tlv),
            subject_tlv: ByteBuf::from(subject_der),
            spki_alg_tlv: ByteBuf::from(self.spki_alg_tlv.clone()),
            spki_sha256: ByteArray::new(self.spki_sha256),
            tail_tlvs: ByteBuf::from(exts_wrapper),
        };
        entry.validate_for_track(self.track)?;
        Ok(entry)
    }
}

/// Domain-separation prefix for CA-signed MTC revocation & retired-generation status responses (`M04`).
pub const MTC_REVOCATION_STATUS_SIG_LABEL: &[u8; 30] = b"QTN-MTC-REVOCATION-STATUS-V3\n\0";

/// Default freshness TTL (`3,600 s` = 1 hour) for CA-signed MTC revocation status responses (`M04`).
pub const MTC_REVOCATION_STATUS_TTL_SECS: u64 = 3_600;

/// Encodes the canonical binary message signed by the Track's MTC CA Cosigner over
/// `(ca_id, issued_at_unix, expires_at_unix, current_log_number, revoked_serials, retired_ranges)` (`M04`).
pub fn encode_mtc_revocation_status_signing_payload(
    ca_id: &TrustAnchorId,
    issued_at_unix: u64,
    expires_at_unix: u64,
    current_log_number: u16,
    revoked_serials: &[u64],
    retired_ranges: &[RevokedSerialRange],
) -> Result<Vec<u8>, String> {
    if expires_at_unix < issued_at_unix {
        return Err("INVALID_MTC_REVOCATION_STATUS_WINDOW".into());
    }
    let ca_bytes = ca_id.as_bytes();
    let ca_len = u8::try_from(ca_bytes.len()).map_err(|_| "CA_ID_TOO_LONG")?;
    let rev_len =
        u32::try_from(revoked_serials.len()).map_err(|_| "TOO_MANY_MTC_REVOKED_SERIALS")?;
    let ret_len =
        u32::try_from(retired_ranges.len()).map_err(|_| "TOO_MANY_MTC_RETIRED_RANGES")?;
    let mut out = Vec::with_capacity(
        30 + 1 + ca_bytes.len() + 8 + 8 + 2 + 4 + revoked_serials.len() * 8 + 4 + retired_ranges.len() * 16,
    );
    out.extend_from_slice(MTC_REVOCATION_STATUS_SIG_LABEL);
    out.push(ca_len);
    out.extend_from_slice(ca_bytes);
    out.extend_from_slice(&issued_at_unix.to_be_bytes());
    out.extend_from_slice(&expires_at_unix.to_be_bytes());
    out.extend_from_slice(&current_log_number.to_be_bytes());
    out.extend_from_slice(&rev_len.to_be_bytes());
    for &s in revoked_serials {
        out.extend_from_slice(&s.to_be_bytes());
    }
    out.extend_from_slice(&ret_len.to_be_bytes());
    for r in retired_ranges {
        out.extend_from_slice(&r.start_inclusive.to_be_bytes());
        out.extend_from_slice(&r.end_inclusive.to_be_bytes());
    }
    Ok(out)
}

/// Verifies a CA-signed MTC revocation status payload under `(cosigner_alg, ca_cosigner_pk)`
/// and enforces the freshness window `[issued_at_unix - skew, expires_at_unix]` at `now_unix` (`M04`).
#[allow(clippy::too_many_arguments)]
pub fn verify_mtc_revocation_status_signature(
    ca_id: &TrustAnchorId,
    cosigner_alg: MtcCosignerSigAlg,
    ca_cosigner_pk: &[u8],
    issued_at_unix: u64,
    expires_at_unix: u64,
    current_log_number: u16,
    revoked_serials: &[u64],
    retired_ranges: &[RevokedSerialRange],
    signature_bytes: &[u8],
    now_unix: u64,
) -> Result<(), String> {
    const MAX_CLOCK_SKEW_SECS: u64 = 300;
    if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < issued_at_unix {
        return Err("MTC_REVOCATION_STATUS_IN_FUTURE".into());
    }
    if now_unix > expires_at_unix {
        return Err("MTC_REVOCATION_STATUS_EXPIRED".into());
    }
    let msg = encode_mtc_revocation_status_signing_payload(
        ca_id,
        issued_at_unix,
        expires_at_unix,
        current_log_number,
        revoked_serials,
        retired_ranges,
    )?;
    verify_raw_cosigner_sig(cosigner_alg, ca_cosigner_pk, &msg, signature_bytes)
}

fn verify_raw_cosigner_sig(
    alg: MtcCosignerSigAlg,
    pk_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    match alg {
        MtcCosignerSigAlg::MlDsa65 => {
            let pk_arr: [u8; PK_BYTES] = pk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_65_PK_LEN".to_string())?;
            let sig_arr: [u8; SIG_BYTES] = sig_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_65_SIG_LEN".to_string())?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_65_PK".to_string())?;
            if pk.verify(msg, &sig_arr, b"") {
                Ok(())
            } else {
                Err("MTC_REVOCATION_STATUS_SIGNATURE_INVALID".into())
            }
        }
        MtcCosignerSigAlg::MlDsa44 => {
            let pk_arr: [u8; ML_DSA_44_PK_BYTES] = pk_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_44_PK_LEN".to_string())?;
            let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = sig_bytes
                .try_into()
                .map_err(|_| "INVALID_ML_DSA_44_SIG_LEN".to_string())?;
            let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "MALFORMED_ML_DSA_44_PK".to_string())?;
            if pk.verify(msg, &sig_arr, b"") {
                Ok(())
            } else {
                Err("MTC_REVOCATION_STATUS_SIGNATURE_INVALID".into())
            }
        }
    }
}

/// Validates a full DER `SubjectPublicKeyInfo` and returns `(spki_alg_tlv, spki_sha256, subject_ski_20)`
/// from a single verified DER parse (`M12`).
pub fn validate_and_extract_leaf_spki_der(
    spki_der: &[u8],
) -> Result<(Vec<u8>, [u8; 32], [u8; 20]), String> {
    let (alg_tlv, spk_raw) = extract_spki_alg_and_key_bytes(spki_der)?;
    let spki_sha256: [u8; 32] = Sha256::digest(spki_der).into();
    let ski_digest = Sha256::digest(spk_raw);
    let subject_ski: [u8; 20] = ski_digest[..20].try_into().unwrap();
    Ok((alg_tlv.to_vec(), spki_sha256, subject_ski))
}

/// Extracts `(serial_u64, spki_der)` from any `id-alg-mtcProof` X.509v3 leaf certificate
/// without restricting the leaf's subject public-key algorithm (`M14`).
pub fn extract_mtc_x509_serial_and_spki(cert_der: &[u8]) -> Result<(u64, Vec<u8>), String> {
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("TRAILING_BYTES_IN_MTC_CERTIFICATE".into());
    }
    let mut cr = DerReader::new(cert_seq);
    let (tbs_body, _) = cr.expect_tag(0x30)?;
    let (_, outer_alg_tlv) = cr.expect_tag(0x30)?;
    if outer_alg_tlv != DER_ALG_ID_MTC_PROOF {
        return Err("NOT_AN_MTC_PROOF_CERTIFICATE".into());
    }
    let mut tr = DerReader::new(tbs_body);
    let _ = tr.expect_tag(0xA0)?;
    let (serial_bytes, _) = tr.expect_tag(0x02)?;
    let serial = parse_der_positive_u64(serial_bytes)?;
    let (_, inner_alg_tlv) = tr.expect_tag(0x30)?;
    if inner_alg_tlv != DER_ALG_ID_MTC_PROOF {
        return Err("MTC_TBS_ALG_MISMATCH".into());
    }
    let _ = tr.expect_tag(0x30)?; // issuer
    let _ = tr.expect_tag(0x30)?; // validity
    let _ = tr.expect_tag(0x30)?; // subject
    let (_, spki_tlv) = tr.expect_tag(0x30)?;
    Ok((serial, spki_tlv.to_vec()))
}

/// Extracts `(serial_u64, ml_dsa_65_pk)` from an `id-alg-mtcProof` leaf certificate for
/// certificate-key-signed revocation flows that require an `ML-DSA-65` subject key.
pub fn extract_mtc_x509_serial_and_mldsa65_pk(
    cert_der: &[u8],
) -> Result<(u64, [u8; PK_BYTES]), String> {
    let (serial, spki_tlv) = extract_mtc_x509_serial_and_spki(cert_der)?;
    let (alg_tlv, key_bytes) = extract_spki_alg_and_key_bytes(&spki_tlv)?;
    if alg_tlv != DER_ALG_ID_ML_DSA_65 {
        return Err("MTC_CERT_SPKI_NOT_ML_DSA_65".into());
    }
    let pk: [u8; PK_BYTES] = key_bytes
        .try_into()
        .map_err(|_| "INVALID_ML_DSA_65_PK_LEN_IN_MTC".to_string())?;
    Ok((serial, pk))
}

/// Extracts `(authority_key_identifier_octets, der_serial_number_content_octets)` directly from any
/// X.509v3 certificate DER (traditional or MTC `id-alg-mtcProof`) for exact RFC 9773 §4.1 `certID`
/// construction (`base64url(aki_key_id) || "." || base64url(der_serial_content)`, `M09`).
pub fn extract_x509_aki_and_der_serial_content(
    cert_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("TRAILING_BYTES_IN_X509_CERTIFICATE".into());
    }
    let mut cr = DerReader::new(cert_seq);
    let (tbs_body, _) = cr.expect_tag(0x30)?;
    let _ = cr.expect_tag(0x30)?;
    let _ = cr.expect_tag(0x03)?;
    if !cr.is_empty() {
        return Err("EXTRA_FIELDS_IN_X509_CERTIFICATE".into());
    }
    let mut tr = DerReader::new(tbs_body);
    let _ = tr.expect_tag(0xA0)?; // version [0]
    let (serial_content, _) = tr.expect_tag(0x02)?;
    validate_minimal_der_integer(serial_content)?;
    if (serial_content[0] & 0x80) != 0 {
        return Err("NEGATIVE_X509_SERIAL_FORBIDDEN".into());
    }
    let _ = tr.expect_tag(0x30)?; // signature
    let _ = tr.expect_tag(0x30)?; // issuer
    let _ = tr.expect_tag(0x30)?; // validity
    let _ = tr.expect_tag(0x30)?; // subject
    let _ = tr.expect_tag(0x30)?; // subjectPublicKeyInfo
    while !tr.is_empty() {
        let (tag, body, _) = tr.next_tlv()?;
        if tag == 0xA3 {
            let mut er_outer = DerReader::new(body);
            let (exts_seq, _) = er_outer.expect_tag(0x30)?;
            let mut er = DerReader::new(exts_seq);
            while !er.is_empty() {
                let (ext_body, _) = er.expect_tag(0x30)?;
                let (oid, _crit, val_octets) = parse_x509_extension_seq(ext_body)?;
                if oid == OID_EXT_AKI {
                    let mut ar = DerReader::new(val_octets);
                    let (aki_seq, _) = ar.expect_tag(0x30)?;
                    let mut kr = DerReader::new(aki_seq);
                    while !kr.is_empty() {
                        let (ktag, kbody, _) = kr.next_tlv()?;
                        if ktag == 0x80 && !kbody.is_empty() {
                            return Ok((kbody.to_vec(), serial_content.to_vec()));
                        }
                    }
                }
            }
        }
    }
    Err("X509_CERT_MISSING_AKI_KEY_IDENTIFIER".into())
}

/// Assembles a **0-signature Landmark-Relative MTC** (`draft-09` §6.4.4).
pub fn assemble_landmark_relative_mtc_x509_der(
    entry: &TbsCertificateLogEntry,
    extensions: Vec<MtcLogEntryExtension>,
    log_number: u16,
    index: u64,
    spki_der: &[u8],
    landmark_subtree_start: u64,
    landmark_subtree_end: u64,
    inclusion_proof: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let proof = MtcProof::new_canonical(
        extensions,
        landmark_subtree_start,
        landmark_subtree_end,
        inclusion_proof,
        Vec::new(),
    )?;
    assemble_mtc_x509_certificate_der(entry, log_number, index, spki_der, &proof)
}

// ============================================================================
// Internal Strict DER Parsing Helpers (Shared with `verify.rs`)
// ============================================================================

#[inline]
pub(crate) fn validate_minimal_der_integer(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("EMPTY_DER_INTEGER".into());
    }
    if bytes.len() >= 2 {
        if bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
            return Err("NON_MINIMAL_DER_INTEGER_LEADING_ZERO".into());
        }
        if bytes[0] == 0xFF && (bytes[1] & 0x80) != 0 {
            return Err("NON_MINIMAL_DER_INTEGER_LEADING_FF".into());
        }
    }
    Ok(())
}

/// Parses a strictly positive minimal DER `INTEGER` in `1..=u64::MAX`.
pub(crate) fn parse_der_positive_u64(bytes: &[u8]) -> Result<u64, String> {
    let v = parse_der_nonneg_u64(bytes)?;
    if v == 0 {
        return Err("DER_INTEGER_MUST_BE_POSITIVE".into());
    }
    Ok(v)
}

/// Parses a non-negative minimal DER `INTEGER` in `0..=u64::MAX`.
pub(crate) fn parse_der_nonneg_u64(bytes: &[u8]) -> Result<u64, String> {
    validate_minimal_der_integer(bytes)?;
    if (bytes[0] & 0x80) != 0 {
        return Err("NEGATIVE_DER_INTEGER".into());
    }
    let digits = if bytes.len() > 1 && bytes[0] == 0x00 {
        &bytes[1..]
    } else {
        bytes
    };
    if digits.len() > 8 {
        return Err("DER_INTEGER_EXCEEDS_U64".into());
    }
    let mut acc = 0u64;
    for &b in digits {
        acc = (acc << 8) | (b as u64);
    }
    Ok(acc)
}

pub(crate) fn validate_der_bit_string(body: &[u8]) -> Result<&[u8], String> {
    if body.is_empty() {
        return Err("EMPTY_DER_BIT_STRING".into());
    }
    let unused = body[0];
    if unused > 7 {
        return Err("INVALID_BIT_STRING_UNUSED_BITS_GT_7".into());
    }
    let raw = &body[1..];
    if raw.is_empty() {
        if unused != 0 {
            return Err("EMPTY_BIT_STRING_MUST_HAVE_ZERO_UNUSED_BITS".into());
        }
    } else if unused > 0 {
        let mask = (1u8 << unused) - 1;
        if (raw[raw.len() - 1] & mask) != 0 {
            return Err("NON_ZERO_TRAILING_PADDING_BITS_IN_DER_BIT_STRING".into());
        }
    }
    Ok(raw)
}

/// Zero-allocation strict RFC 5280 §4.1.2.5 `UTCTime` (`0x17`) / `GeneralizedTime` (`0x18`) parser.
pub(crate) fn parse_der_x509_time_tlv(tag: u8, bytes: &[u8]) -> Result<u64, String> {
    use crate::time_util::{civil_from_days, days_from_civil, SECS_PER_DAY};

    let (expected_len, is_utc) = match tag {
        0x17 => (13usize, true),
        0x18 => (15usize, false),
        _ => return Err("INVALID_X509_TIME_ASN1_TAG".into()),
    };
    if bytes.len() != expected_len || bytes[expected_len - 1] != b'Z' {
        return Err("INVALID_X509_TIME_LENGTH_OR_ZONE".into());
    }
    let digits = &bytes[..expected_len - 1];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err("NON_DIGIT_IN_X509_TIME".into());
    }
    let d2 = |s: &[u8]| ((s[0] - b'0') as i64) * 10 + ((s[1] - b'0') as i64);
    let (year, rest) = if is_utc {
        let yy = d2(&digits[0..2]);
        // RFC 5280 §4.1.2.5.1: yy >= 50 -> 19yy, yy < 50 -> 20yy (reject < 1970 UNIX epoch)
        let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        if !(1970..=2049).contains(&yr) {
            return Err("UTC_TIME_YEAR_OUT_OF_RFC5280_RANGE".into());
        }
        (yr, &digits[2..])
    } else {
        let yr = d2(&digits[0..2]) * 100 + d2(&digits[2..4]);
        // RFC 5280 §4.1.2.5: dates through 2049 MUST use UTCTime, >= 2050 MUST use GeneralizedTime
        if yr < 2050 {
            return Err("GENERALIZED_TIME_BEFORE_2050_FORBIDDEN_BY_RFC5280".into());
        }
        (yr, &digits[4..])
    };
    let month = d2(&rest[0..2]) as u32;
    let day = d2(&rest[2..4]) as u32;
    let hour = d2(&rest[4..6]);
    let minute = d2(&rest[6..8]);
    let second = d2(&rest[8..10]);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err("X509_TIME_COMPONENT_OUT_OF_RANGE".into());
    }
    let days = days_from_civil(year, month, day);
    // Exact calendar round-trip check rejects Feb 29 on non-leap years / Apr 31 / etc. in O(1) integer math!
    if civil_from_days(days) != (year, month, day) {
        return Err("IMPOSSIBLE_CALENDAR_DATE_IN_X509_TIME".into());
    }
    Ok((days * SECS_PER_DAY + hour * 3_600 + minute * 60 + second) as u64)
}

pub(crate) fn parse_der_validity_seq(val_body: &[u8]) -> Result<(u64, u64), String> {
    let mut r = DerReader::new(val_body);
    let (nb_tag, nb_bytes, _) = r.next_tlv()?;
    let (na_tag, na_bytes, _) = r.next_tlv()?;
    if !r.is_empty() {
        return Err("EXTRA_FIELDS_IN_X509_VALIDITY".into());
    }
    let nb = parse_der_x509_time_tlv(nb_tag, nb_bytes)?;
    let na = parse_der_x509_time_tlv(na_tag, na_bytes)?;
    if na < nb {
        return Err("X509_VALIDITY_NOT_AFTER_BEFORE_NOT_BEFORE".into());
    }
    Ok((nb, na))
}

pub(crate) fn parse_x509_extension_seq(ext_body: &[u8]) -> Result<(&[u8], bool, &[u8]), String> {
    let mut r = DerReader::new(ext_body);
    let (oid, _) = r.expect_tag(0x06)?;
    let (next_tag, next_val, _) = r.next_tlv()?;
    let (critical, val_octets) = if next_tag == 0x01 {
        if next_val.len() != 1 {
            return Err("INVALID_DER_BOOLEAN_LEN".into());
        }
        // RFC 5280 DER: DEFAULT FALSE MUST be omitted; if present in DER, BOOLEAN MUST be TRUE (`0xFF`)!
        let crit = match next_val[0] {
            0xFF => true,
            0x00 => return Err("NON_DER_EXPLICIT_DEFAULT_FALSE_CRITICALITY".into()),
            _ => return Err("NON_DER_BOOLEAN_VALUE".into()),
        };
        let (oct, _) = r.expect_tag(0x04)?;
        (crit, oct)
    } else if next_tag == 0x04 {
        (false, next_val)
    } else {
        return Err("INVALID_X509_EXTENSION_FIELD_TAG".into());
    };
    if !r.is_empty() {
        return Err("EXTRA_FIELDS_IN_X509_EXTENSION".into());
    }
    Ok((oid, critical, val_octets))
}

fn parse_cosigner_alg_seq(alg_seq: &[u8]) -> Result<MtcCosignerSigAlg, String> {
    let mut r = DerReader::new(alg_seq);
    let (oid, _) = r.expect_tag(0x06)?;
    if !r.is_empty() {
        return Err("RFC9881_ML_DSA_PARAMETERS_MUST_BE_ABSENT".into());
    }
    MtcCosignerSigAlg::from_oid_bytes(oid)
}

fn parse_cosigner_spki_seq(spki_body: &[u8]) -> Result<(MtcCosignerSigAlg, Vec<u8>), String> {
    let mut r = DerReader::new(spki_body);
    let (alg_seq, _) = r.expect_tag(0x30)?;
    let alg = parse_cosigner_alg_seq(alg_seq)?;
    let (bs_body, _) = r.expect_tag(0x03)?;
    if !r.is_empty() {
        return Err("EXTRA_FIELDS_IN_COSIGNER_SPKI".into());
    }
    let pk = validate_der_bit_string(bs_body)?;
    if bs_body[0] != 0 || pk.len() != alg.pk_len() {
        return Err("INVALID_COSIGNER_SPKI_PUBLIC_KEY_LENGTH".into());
    }
    Ok((alg, pk.to_vec()))
}

pub(crate) fn validate_spki_alg_seq(alg_body: &[u8]) -> Result<(), String> {
    let mut r = DerReader::new(alg_body);
    let (oid, _) = r.expect_tag(0x06)?;
    if oid.is_empty() {
        return Err("EMPTY_SPKI_ALG_OID".into());
    }
    if oid == OID_ML_DSA_65 || oid == OID_ML_DSA_44 {
        if !r.is_empty() {
            return Err("RFC9881_ML_DSA_SPKI_PARAMETERS_MUST_BE_ABSENT".into());
        }
    } else if !r.is_empty() {
        let _ = r.next_tlv()?;
        if !r.is_empty() {
            return Err("TRAILING_PARAMS_IN_SPKI_ALG".into());
        }
    }
    Ok(())
}

pub(crate) fn extract_spki_alg_and_key_bytes(spki_der: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut outer = DerReader::new(spki_der);
    let (spki_body, _) = outer.expect_tag(0x30)?;
    if !outer.is_empty() {
        return Err("TRAILING_BYTES_IN_SPKI_DER".into());
    }
    let mut r = DerReader::new(spki_body);
    let (alg_body, alg_tlv) = r.expect_tag(0x30)?;
    validate_spki_alg_seq(alg_body)?;
    let (bs_body, _) = r.expect_tag(0x03)?;
    if !r.is_empty() {
        return Err("EXTRA_FIELDS_IN_SPKI_SEQ".into());
    }
    let spk_raw = validate_der_bit_string(bs_body)?;
    if bs_body[0] != 0 || spk_raw.is_empty() {
        return Err("INVALID_SPKI_BIT_STRING".into());
    }
    if alg_body == &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
        && spk_raw.len() != PK_BYTES
    {
        return Err("INVALID_ML_DSA_65_LEAF_SPKI_KEY_LEN".into());
    }
    if alg_body == &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]
        && spk_raw.len() != ML_DSA_44_PK_BYTES
    {
        return Err("INVALID_ML_DSA_44_LEAF_SPKI_KEY_LEN".into());
    }
    Ok((alg_tlv, spk_raw))
}
