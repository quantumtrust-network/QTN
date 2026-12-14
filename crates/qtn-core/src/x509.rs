//! Pure-Rust Deterministic ASN.1 DER / PEM X.509v3 Certificate & X.509v2 CRL Encoder (v0.3.0).
//! Strictly compliant with IETF RFC 5280 and IETF RFC 9881 (`id-ml-dsa-65` OID `2.16.840.1.101.3.4.3.18`,
//! `AlgorithmIdentifier.parameters` MUST BE ABSENT, raw 1,952-byte SPKI BIT STRING, `ctx = b""`).
//!
//! v0.3.0 compliance fixes:
//! - Separated `CertProfile::EndEntityTlsServer` (pure `id-kp-serverAuth` EKU per Chrome Root Program
//!   policy) from `CertProfile::EndEntitySmime` (pure `id-kp-emailProtection` EKU).
//! - Added `generate_random_serial_16()` generating 126 bits of positive random serial entropy
//!   (exceeding CA/B Forum Baseline Requirements §7.1's 64-bit minimum).
//! - Added `encode_x509_time()` choosing `UTCTime` (< 2050) vs `GeneralizedTime` (>= 2050).
//! - Fixed `der_encode_len()` to support lengths up to `u32::MAX` (`0x84`) without silent truncation.

use crate::ring::{PK_BYTES, SIG_BYTES};
use rand::{Rng, RngExt};
use sha2::{Digest, Sha256};

/// NIST CSOR OID for pure `id-ml-dsa-65`: `2.16.840.1.101.3.4.3.18` (RFC 9881)
pub const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

// Standard X.500 AttributeType OIDs
pub const OID_COUNTRY_NAME: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6
pub const OID_ORG_NAME: &[u8] = &[0x55, 0x04, 0x0A]; // 2.5.4.10
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3

// Standard RFC 5280 X.509v3 Extension OIDs
pub const OID_EXT_SKI: &[u8] = &[0x55, 0x1D, 0x0E]; // 2.5.29.14 SubjectKeyIdentifier
pub const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F]; // 2.5.29.15 KeyUsage
pub const OID_EXT_SAN: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17 SubjectAltName
pub const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13]; // 2.5.29.19 BasicConstraints
pub const OID_EXT_CRL_REASON: &[u8] = &[0x55, 0x1D, 0x15]; // 2.5.29.21 CRLReason
pub const OID_EXT_CDP: &[u8] = &[0x55, 0x1D, 0x1F]; // 2.5.29.31 CRLDistributionPoints
pub const OID_EXT_AKI: &[u8] = &[0x55, 0x1D, 0x23]; // 2.5.29.35 AuthorityKeyIdentifier
pub const OID_EXT_EKU: &[u8] = &[0x55, 0x1D, 0x25]; // 2.5.29.37 ExtendedKeyUsage
pub const OID_EXT_AIA: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]; // 1.3.6.1.5.5.7.1.1 AuthorityInfoAccess
pub const OID_AD_CA_ISSUERS: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02]; // 1.3.6.1.5.5.7.48.2 id-ad-caIssuers

// Standard EKU Purpose OIDs
pub const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub const OID_KP_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
pub const OID_KP_EMAIL_PROTECTION: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04];

/// Generates a CA/B Forum BR §7.1 compliant 16-byte positive random serial number (126 bits entropy).
pub fn generate_random_serial_16<R: Rng>(rng: &mut R) -> Vec<u8> {
    let mut serial = [0u8; 16];
    rng.fill(&mut serial);
    // Keep MSB 0 (positive two's-complement) and bit 6 set (always exact 16-byte minimal DER)
    serial[0] = (serial[0] & 0x3F) | 0x40;
    serial.to_vec()
}

/// 16-byte serial derived from a block's proposer CSPRNG entropy (same shape as
/// [`generate_random_serial_16`]): `SHA3-256("QTN-TX-SERIAL-V7|" || entropy || index)`. The serial
/// is unpredictable before the block is produced (CA/B BR §7.1: >= 64 bits of CSPRNG output)
/// and reproducible from the block afterwards (deterministic replay).
pub fn derive_serial_16(block_entropy: &[u8; 32], index: u64) -> Vec<u8> {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(b"QTN-TX-SERIAL-V7|");
    h.update(block_entropy);
    h.update(index.to_be_bytes());
    let d = h.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&d[..16]);
    serial[0] = (serial[0] & 0x3F) | 0x40;
    serial.to_vec()
}

pub fn der_encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        assert!(len <= u32::MAX as usize, "DER length exceeds u32::MAX");
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    der_encode_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x30, &body)
}

pub fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for it in items {
        body.extend_from_slice(it);
    }
    der_tlv(0x31, &body)
}

pub fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xFF } else { 0x00 }])
}

pub fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

pub fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

pub fn der_printable_string(s: &str) -> Vec<u8> {
    der_tlv(0x13, s.as_bytes())
}

pub fn der_utc_time(yy_mm_dd_hh_mm_ss_z: &str) -> Vec<u8> {
    der_tlv(0x17, yy_mm_dd_hh_mm_ss_z.as_bytes())
}

pub fn der_generalized_time(yyyy_mm_dd_hh_mm_ss_z: &str) -> Vec<u8> {
    der_tlv(0x18, yyyy_mm_dd_hh_mm_ss_z.as_bytes())
}

/// RFC 5280 §4.1.2.5: encodes 13-char `YYMMDDHHMMSSZ` as `UTCTime` (<2050) and 15-char
/// `YYYYMMDDHHMMSSZ` as `GeneralizedTime` (>=2050).
pub fn encode_x509_time(ts: &str) -> Vec<u8> {
    if ts.len() == 15 {
        der_generalized_time(ts)
    } else {
        der_utc_time(ts)
    }
}

/// Encodes a non-negative integer in minimal big-endian signed two's-complement DER form.
pub fn der_uint_bytes(be_bytes: &[u8]) -> Vec<u8> {
    let first_nonzero = be_bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(be_bytes.len());
    let trimmed = if first_nonzero == be_bytes.len() {
        &[0u8][..]
    } else {
        &be_bytes[first_nonzero..]
    };
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(trimmed);
    der_tlv(0x02, &body)
}

pub fn der_uint_u64(val: u64) -> Vec<u8> {
    der_uint_bytes(&val.to_be_bytes())
}

pub fn der_bit_string(raw_bytes: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + raw_bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(raw_bytes);
    der_tlv(0x03, &body)
}

/// RFC 9881 Section 2: `AlgorithmIdentifier` for `id-ml-dsa-65` MUST omit `parameters`.
/// Exact hex: `30 0B 06 09 60 86 48 01 65 03 04 03 12`.
pub fn alg_id_ml_dsa_65() -> Vec<u8> {
    der_seq(&[der_oid(OID_ML_DSA_65)])
}

/// RFC 9881 Section 4: `SubjectPublicKeyInfo` carrying raw 1,952-byte `ML-DSA-65` public key (`1,974 B` total).
pub fn encode_spki_ml_dsa_65(pk_bytes: &[u8; PK_BYTES]) -> Vec<u8> {
    der_seq(&[alg_id_ml_dsa_65(), der_bit_string(pk_bytes, 0)])
}

/// Computes RFC 7093 Method 1 Subject Key Identifier: leftmost 160 bits (20 bytes) of SHA-256(subjectPublicKey).
pub fn compute_ski_20(pk_bytes: &[u8; PK_BYTES]) -> [u8; 20] {
    let digest = Sha256::digest(pk_bytes);
    digest[..20].try_into().unwrap()
}

#[derive(Clone, Debug)]
pub struct DistinguishedName {
    pub country: String,
    pub organization: String,
    pub common_name: String,
}

impl DistinguishedName {
    pub fn to_der(&self) -> Vec<u8> {
        let mut rdns = Vec::with_capacity(3);
        if !self.country.is_empty() {
            rdns.push(der_set(&[der_seq(&[
                der_oid(OID_COUNTRY_NAME),
                der_printable_string(&self.country),
            ])]));
        }
        if !self.organization.is_empty() {
            rdns.push(der_set(&[der_seq(&[
                der_oid(OID_ORG_NAME),
                der_utf8_string(&self.organization),
            ])]));
        }
        if !self.common_name.is_empty() {
            rdns.push(der_set(&[der_seq(&[
                der_oid(OID_COMMON_NAME),
                der_utf8_string(&self.common_name),
            ])]));
        }
        der_seq(&rdns)
    }

    pub fn display_dn(&self) -> String {
        format!(
            "C={}, O={}, CN={}",
            self.country, self.organization, self.common_name
        )
    }
}

/// Strict X.509 certificate profiles aligned with Chrome Root Program EKU isolation
/// (Track A public TLS uses pure `serverAuth`; Track B sovereign workloads may select
/// `EndEntityTlsClient` or `EndEntityMtlsDual` with optional URI/SPIFFE SANs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, cbor2::Cbor)]
pub enum CertProfile {
    RootCa {
        #[cbor(key = 1)]
        path_len: u8,
    },
    IntermediateCa {
        #[cbor(key = 1)]
        path_len: u8,
    },
    /// Dedicated public TLS server authentication profile (pure `id-kp-serverAuth` EKU).
    EndEntityTlsServer,
    /// Dedicated TLS client / workload authentication profile (pure `id-kp-clientAuth` EKU).
    EndEntityTlsClient,
    /// Track B sovereign mutual-TLS (mTLS) profile (`serverAuth` + `clientAuth`, NOT for public WebPKI).
    EndEntityMtlsDual,
    /// Dedicated S/MIME email protection profile (pure `id-kp-emailProtection` EKU).
    EndEntitySmime,
}

#[derive(Clone, Debug)]
pub struct TbsCertParams {
    pub serial_be: Vec<u8>,
    pub issuer: DistinguishedName,
    pub subject: DistinguishedName,
    /// `YYMMDDHHMMSSZ` (`UTCTime`, < 2050) or `YYYYMMDDHHMMSSZ` (`GeneralizedTime`, >= 2050).
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub subject_pk: [u8; PK_BYTES],
    pub issuer_ski: [u8; 20],
    pub profile: CertProfile,
    pub dns_sans: Vec<String>,
    pub email_sans: Vec<String>,
    /// Optional RFC 5280 URI SANs (e.g. `spiffe://...` or `agent://...` for Track B mTLS).
    pub uri_sans: Vec<String>,
    /// Optional RFC 5280 CRL Distribution Point HTTP URL (`2.5.29.31`).
    pub crl_dp_url: Option<String>,
    /// Optional RFC 5280 Authority Information Access `id-ad-caIssuers` URL (`1.3.6.1.5.5.7.1.1`).
    pub ca_issuers_url: Option<String>,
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

fn encode_key_usage_ca() -> Vec<u8> {
    // Bits 5 (keyCertSign) & 6 (cRLSign) => 0x06, unused bits = 1
    der_bit_string(&[0x06], 1)
}

fn encode_key_usage_leaf() -> Vec<u8> {
    // Bit 0 (digitalSignature) => 0x80, unused bits = 7
    der_bit_string(&[0x80], 7)
}

/// Builds deterministic ASN.1 DER `TBSCertificate` ready for `ML-DSA-65` signing (`ctx = b""`).
pub fn build_tbs_certificate_der(params: &TbsCertParams) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_uint_u64(2));
    let serial = der_uint_bytes(&params.serial_be);
    let sig_alg = alg_id_ml_dsa_65();
    let issuer = params.issuer.to_der();
    let validity = der_seq(&[
        encode_x509_time(&params.not_before_utc),
        encode_x509_time(&params.not_after_utc),
    ]);
    let subject = params.subject.to_der();
    let san_critical = subject == [0x30, 0x00];
    let spki = encode_spki_ml_dsa_65(&params.subject_pk);

    let subject_ski = compute_ski_20(&params.subject_pk);
    let mut exts = Vec::new();

    // 1. BasicConstraints (critical)
    let bc_val = match params.profile {
        CertProfile::RootCa { path_len } | CertProfile::IntermediateCa { path_len } => {
            der_seq(&[der_bool(true), der_uint_u64(path_len as u64)])
        }
        CertProfile::EndEntityTlsServer
        | CertProfile::EndEntityTlsClient
        | CertProfile::EndEntityMtlsDual
        | CertProfile::EndEntitySmime => der_seq(&[]),
    };
    exts.push(encode_x509_ext(OID_EXT_BASIC_CONSTRAINTS, true, &bc_val));

    // 2. KeyUsage (critical)
    let ku_val = match params.profile {
        CertProfile::RootCa { .. } | CertProfile::IntermediateCa { .. } => encode_key_usage_ca(),
        CertProfile::EndEntityTlsServer
        | CertProfile::EndEntityTlsClient
        | CertProfile::EndEntityMtlsDual
        | CertProfile::EndEntitySmime => encode_key_usage_leaf(),
    };
    exts.push(encode_x509_ext(OID_EXT_KEY_USAGE, true, &ku_val));

    // 3. SubjectKeyIdentifier (non-critical)
    exts.push(encode_x509_ext(
        OID_EXT_SKI,
        false,
        &der_octet_string(&subject_ski),
    ));

    // 4. AuthorityKeyIdentifier (non-critical)
    let aki_key_id = der_tlv(0x80, &params.issuer_ski);
    exts.push(encode_x509_ext(
        OID_EXT_AKI,
        false,
        &der_seq(&[aki_key_id]),
    ));

    // 5. Leaf-specific strictly isolated EKU & SubjectAltName
    match params.profile {
        CertProfile::EndEntityTlsServer => {
            let eku_val = der_seq(&[der_oid(OID_KP_SERVER_AUTH)]);
            exts.push(encode_x509_ext(OID_EXT_EKU, false, &eku_val));

            let general_names: Vec<Vec<u8>> = params
                .dns_sans
                .iter()
                .map(|dns| der_tlv(0x82, dns.as_bytes()))
                .collect();
            if !general_names.is_empty() {
                exts.push(encode_x509_ext(
                    OID_EXT_SAN,
                    san_critical,
                    &der_seq(&general_names),
                ));
            }
        }
        CertProfile::EndEntityTlsClient => {
            let eku_val = der_seq(&[der_oid(OID_KP_CLIENT_AUTH)]);
            exts.push(encode_x509_ext(OID_EXT_EKU, false, &eku_val));

            let mut general_names: Vec<Vec<u8>> = params
                .dns_sans
                .iter()
                .map(|dns| der_tlv(0x82, dns.as_bytes()))
                .collect();
            for uri in &params.uri_sans {
                general_names.push(der_tlv(0x86, uri.as_bytes()));
            }
            if !general_names.is_empty() {
                exts.push(encode_x509_ext(
                    OID_EXT_SAN,
                    san_critical,
                    &der_seq(&general_names),
                ));
            }
        }
        CertProfile::EndEntityMtlsDual => {
            let eku_val = der_seq(&[der_oid(OID_KP_SERVER_AUTH), der_oid(OID_KP_CLIENT_AUTH)]);
            exts.push(encode_x509_ext(OID_EXT_EKU, false, &eku_val));

            let mut general_names: Vec<Vec<u8>> = params
                .dns_sans
                .iter()
                .map(|dns| der_tlv(0x82, dns.as_bytes()))
                .collect();
            for uri in &params.uri_sans {
                general_names.push(der_tlv(0x86, uri.as_bytes()));
            }
            if !general_names.is_empty() {
                exts.push(encode_x509_ext(
                    OID_EXT_SAN,
                    san_critical,
                    &der_seq(&general_names),
                ));
            }
        }
        CertProfile::EndEntitySmime => {
            let eku_val = der_seq(&[der_oid(OID_KP_EMAIL_PROTECTION)]);
            exts.push(encode_x509_ext(OID_EXT_EKU, false, &eku_val));

            let general_names: Vec<Vec<u8>> = params
                .email_sans
                .iter()
                .map(|email| der_tlv(0x81, email.as_bytes()))
                .collect();
            if !general_names.is_empty() {
                exts.push(encode_x509_ext(
                    OID_EXT_SAN,
                    san_critical,
                    &der_seq(&general_names),
                ));
            }
        }
        CertProfile::RootCa { .. } | CertProfile::IntermediateCa { .. } => {}
    }

    // 5b. RFC 5280 CRL Distribution Points (`2.5.29.31`) when configured
    if let Some(ref cdp_url) = params.crl_dp_url {
        let uri_gn = der_tlv(0x86, cdp_url.as_bytes());
        let full_name = der_tlv(0xA0, &uri_gn);
        let dp_name = der_tlv(0xA0, &full_name);
        let cdp_val = der_seq(&[der_seq(&[dp_name])]);
        exts.push(encode_x509_ext(OID_EXT_CDP, false, &cdp_val));
    }

    // 5c. RFC 5280 Authority Information Access `id-ad-caIssuers` (`1.3.6.1.5.5.7.1.1`) when configured
    if let Some(ref aia_url) = params.ca_issuers_url {
        let access_desc = der_seq(&[
            der_oid(OID_AD_CA_ISSUERS),
            der_tlv(0x86, aia_url.as_bytes()),
        ]);
        let aia_val = der_seq(&[access_desc]);
        exts.push(encode_x509_ext(OID_EXT_AIA, false, &aia_val));
    }

    let exts_wrapper = der_tlv(0xA3, &der_seq(&exts));

    der_seq(&[
        version,
        serial,
        sig_alg,
        issuer,
        validity,
        subject,
        spki,
        exts_wrapper,
    ])
}

/// Wraps `TBSCertificate` DER + 3,309-byte `ML-DSA-65` signature into final X.509v3 `Certificate` DER.
pub fn assemble_x509_certificate_der(tbs_der: &[u8], signature: &[u8; SIG_BYTES]) -> Vec<u8> {
    der_seq(&[
        tbs_der.to_vec(),
        alg_id_ml_dsa_65(),
        der_bit_string(signature, 0),
    ])
}

/// CRL reason codes a subscriber may request (RFC 5280 §5.3.1, CA/B Forum BR §7.2.2):
/// `unspecified(0)` (encoded by OMITTING the reasonCode extension), `keyCompromise(1)`,
/// `affiliationChanged(3)`, `superseded(4)`, `cessationOfOperation(5)`, `privilegeWithdrawn(9)`.
/// `cACompromise(2)`, `certificateHold(6)`, `removeFromCRL(8)` and `aACompromise(10)` are never
/// accepted for subscriber certificates.
pub const SUBSCRIBER_REVOCATION_REASONS: [u8; 6] = [0, 1, 3, 4, 5, 9];
/// `superseded(4)`: used when an identity record is rotated.
pub const REVOCATION_REASON_SUPERSEDED: u8 = 4;

/// Rejects CRL reason codes outside [`SUBSCRIBER_REVOCATION_REASONS`].
pub fn validate_subscriber_revocation_reason(reason_code: u8) -> Result<(), String> {
    if SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) {
        Ok(())
    } else {
        Err(format!(
            "INVALID_REVOCATION_REASON: reasonCode {} not allowed (allowed: 0, 1, 3, 4, 5, 9)",
            reason_code
        ))
    }
}

#[derive(Clone, Debug)]
pub struct RevokedEntry {
    pub serial_be: Vec<u8>,
    pub revocation_utc: String,
    pub reason_code: u8,
}

/// Builds RFC 5280 X.509v2 `TBSCertList` DER for `ML-DSA-65` CRL signing.
pub fn build_tbs_crl_der(
    issuer: &DistinguishedName,
    issuer_ski: &[u8; 20],
    this_update_utc: &str,
    next_update_utc: &str,
    crl_number: u64,
    revoked: &[RevokedEntry],
) -> Vec<u8> {
    let version = der_uint_u64(1); // v2(1)
    let sig_alg = alg_id_ml_dsa_65();
    let issuer_der = issuer.to_der();
    let this_upd = encode_x509_time(this_update_utc);
    let next_upd = encode_x509_time(next_update_utc);

    let mut revoked_seqs = Vec::with_capacity(revoked.len());
    for entry in revoked {
        let mut fields = vec![
            der_uint_bytes(&entry.serial_be),
            encode_x509_time(&entry.revocation_utc),
        ];
        // RFC 5280 §5.3.1 / CA/B BR §7.2.2: `unspecified(0)` MUST be expressed by omitting the
        // reasonCode extension (and with it the whole crlEntryExtensions field).
        if entry.reason_code != 0 {
            let reason_enum = der_tlv(0x0A, &[entry.reason_code]);
            fields.push(der_seq(&[encode_x509_ext(OID_EXT_CRL_REASON, false, &reason_enum)]));
        }
        revoked_seqs.push(der_seq(&fields));
    }

    let aki_ext = encode_x509_ext(
        OID_EXT_AKI,
        false,
        &der_seq(&[der_tlv(0x80, issuer_ski)]),
    );
    let crl_num_ext = encode_x509_ext(&[0x55, 0x1D, 0x14], false, &der_uint_u64(crl_number));
    let crl_exts = der_tlv(0xA0, &der_seq(&[aki_ext, crl_num_ext]));

    let mut items = vec![version, sig_alg, issuer_der, this_upd, next_upd];
    if !revoked_seqs.is_empty() {
        items.push(der_seq(&revoked_seqs));
    }
    items.push(crl_exts);
    der_seq(&items)
}

pub fn assemble_x509_crl_der(tbs_crl_der: &[u8], signature: &[u8; SIG_BYTES]) -> Vec<u8> {
    der_seq(&[
        tbs_crl_der.to_vec(),
        alg_id_ml_dsa_65(),
        der_bit_string(signature, 0),
    ])
}

/// RFC 7468 PEM encoder (64-char base64 lines).
pub fn to_pem(label: &str, der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 63) as usize] as char);
        b64.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            b64.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(TABLE[(n & 63) as usize] as char);
        } else {
            b64.push('=');
        }
    }

    let mut pem = String::new();
    pem.push_str(&format!("-----BEGIN {}-----\n", label));
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {}-----\n", label));
    pem
}

/// Decodes the first RFC 7468 PEM block into `(label, der_bytes)`.
pub fn from_pem(pem: &str) -> Result<(String, Vec<u8>), String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    let mut label: Option<String> = None;
    let mut b64 = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
            if let Some(lbl) = rest.strip_suffix("-----") {
                if label.is_none() {
                    label = Some(lbl.to_string());
                }
                continue;
            }
        }
        if let Some(ref lbl) = label {
            if trimmed == format!("-----END {}-----", lbl) {
                let der = STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|e| format!("invalid PEM base64: {}", e))?;
                return Ok((lbl.clone(), der));
            }
            b64.push_str(trimmed);
        }
    }
    Err("no complete PEM block found".into())
}
