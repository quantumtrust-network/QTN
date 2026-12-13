//! Pure-Rust Strict ASN.1 DER Reader, RFC 2986 + RFC 9881 `ML-DSA-65` PKCS#10 CSR Parser & PoP Verifier,
//! and Issuer-Verified X.509v3 Certificate Serial / SPKI Extractor (v0.3.0 Hardened).
//!
//! v0.3.0 fixes:
//! - Enforces strict DER minimal length encoding (rejects non-canonical BER lengths & leading zeros).
//! - Rejects trailing bytes in `CertificationRequest` and `Certificate`.
//! - Adds `verify_and_extract_x509_cert_serial_and_pk()` verifying the issuer CA's `ML-DSA-65`
//!   signature over `TBSCertificate` so attackers cannot submit forged certs to `/acme/revoke-cert`.

use crate::ring::{PK_BYTES, SIG_BYTES};
use crate::x509::{
    DistinguishedName, OID_COMMON_NAME, OID_COUNTRY_NAME, OID_EXT_SAN, OID_ML_DSA_65, OID_ORG_NAME,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};

const OID_PKCS9_EXT_REQ: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E]; // 1.2.840.113549.1.9.14

#[derive(Clone, Copy)]
pub struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Reads one canonical DER TLV element, returning `(tag, value_slice, full_tlv_slice)`.
    /// Rejects non-minimal BER length encodings (ITU-T X.690 §10.1).
    pub fn next_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let start = self.pos;
        if self.pos + 2 > self.buf.len() {
            return Err("unexpected EOF reading DER tag/len".to_string());
        }
        let tag = self.buf[self.pos];
        let len_b = self.buf[self.pos + 1];
        self.pos += 2;

        let len = if len_b & 0x80 == 0 {
            len_b as usize
        } else {
            let n_octets = (len_b & 0x7F) as usize;
            if n_octets == 0 || n_octets > 4 || self.pos + n_octets > self.buf.len() {
                return Err("invalid DER length octets".to_string());
            }
            // Strict DER: no leading 0x00 octet in long-form length
            if self.buf[self.pos] == 0x00 {
                return Err("non-canonical DER length: leading zero octet".to_string());
            }
            let mut acc = 0usize;
            for _ in 0..n_octets {
                acc = (acc << 8) | (self.buf[self.pos] as usize);
                self.pos += 1;
            }
            // Strict DER: lengths < 128 MUST use short form
            if acc < 128 {
                return Err("non-canonical DER length: must use short form for < 128".to_string());
            }
            acc
        };

        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "DER element length overflow".to_string())?;
        if end > self.buf.len() {
            return Err("DER element length exceeds buffer".to_string());
        }
        let val = &self.buf[self.pos..end];
        self.pos = end;
        let full = &self.buf[start..self.pos];
        Ok((tag, val, full))
    }

    pub fn expect_tag(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), String> {
        let (tag, val, full) = self.next_tlv()?;
        if tag != expected {
            return Err(format!(
                "expected DER tag 0x{:02X}, got 0x{:02X}",
                expected, tag
            ));
        }
        Ok((val, full))
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedPkcs10Csr {
    pub subject: DistinguishedName,
    pub subject_pk: [u8; PK_BYTES],
    pub dns_sans: Vec<String>,
    pub email_sans: Vec<String>,
    pub uri_sans: Vec<String>,
}

fn verify_mldsa65_alg_id(seq_content: &[u8]) -> Result<(), String> {
    let mut r = DerReader::new(seq_content);
    let (oid_bytes, _) = r.expect_tag(0x06)?;
    if oid_bytes != OID_ML_DSA_65 {
        return Err("unsupported AlgorithmIdentifier OID (expected RFC 9881 id-ml-dsa-65)".into());
    }
    if !r.is_empty() {
        return Err(
            "RFC 9881 violation: ML-DSA-65 AlgorithmIdentifier parameters MUST be absent".into(),
        );
    }
    Ok(())
}

fn parse_x500_name(name_seq: &[u8]) -> Result<DistinguishedName, String> {
    let mut r = DerReader::new(name_seq);
    let mut country = String::new();
    let mut organization = String::new();
    let mut common_name = String::new();

    while !r.is_empty() {
        let (set_val, _) = r.expect_tag(0x31)?;
        let mut set_r = DerReader::new(set_val);
        while !set_r.is_empty() {
            let (atv_val, _) = set_r.expect_tag(0x30)?;
            let mut atv_r = DerReader::new(atv_val);
            let (oid, _) = atv_r.expect_tag(0x06)?;
            let (_, str_bytes, _) = atv_r.next_tlv()?;
            if !atv_r.is_empty() {
                return Err("trailing bytes in AttributeTypeAndValue".into());
            }
            let text = std::str::from_utf8(str_bytes)
                .map_err(|_| "invalid UTF-8 in X.500 Name attribute")?
                .to_string();
            if oid == OID_COUNTRY_NAME {
                country = text;
            } else if oid == OID_ORG_NAME {
                organization = text;
            } else if oid == OID_COMMON_NAME {
                common_name = text;
            }
        }
    }
    Ok(DistinguishedName {
        country,
        organization,
        common_name,
    })
}

fn parse_csr_attributes(
    attr_content: &[u8],
) -> Result<(Vec<String>, Vec<String>, Vec<String>), String> {
    let mut dns_sans = Vec::new();
    let mut email_sans = Vec::new();
    let mut uri_sans = Vec::new();
    let mut r = DerReader::new(attr_content);

    while !r.is_empty() {
        let (attr_seq, _) = r.expect_tag(0x30)?;
        let mut ar = DerReader::new(attr_seq);
        let (attr_oid, _) = ar.expect_tag(0x06)?;
        if attr_oid != OID_PKCS9_EXT_REQ {
            continue;
        }
        let (set_val, _) = ar.expect_tag(0x31)?;
        let mut sr = DerReader::new(set_val);
        let (exts_seq, _) = sr.expect_tag(0x30)?;
        let mut er = DerReader::new(exts_seq);
        while !er.is_empty() {
            let (ext_seq, _) = er.expect_tag(0x30)?;
            let mut x = DerReader::new(ext_seq);
            let (ext_oid, _) = x.expect_tag(0x06)?;
            let (next_tag, next_val, _) = x.next_tlv()?;
            let extn_octets = if next_tag == 0x01 {
                x.expect_tag(0x04)?.0
            } else if next_tag == 0x04 {
                next_val
            } else {
                return Err("malformed CSR X.509 extension".into());
            };

            if ext_oid == OID_EXT_SAN {
                let mut san_outer = DerReader::new(extn_octets);
                let (gn_seq, _) = san_outer.expect_tag(0x30)?;
                let mut gnr = DerReader::new(gn_seq);
                while !gnr.is_empty() {
                    let (gn_tag, gn_val, _) = gnr.next_tlv()?;
                    if gn_tag == 0x82 {
                        dns_sans.push(
                            std::str::from_utf8(gn_val)
                                .map_err(|_| "invalid IA5String DNS SAN")?
                                .to_lowercase(),
                        );
                    } else if gn_tag == 0x81 {
                        email_sans.push(
                            std::str::from_utf8(gn_val)
                                .map_err(|_| "invalid IA5String email SAN")?
                                .to_string(),
                        );
                    } else if gn_tag == 0x86 {
                        uri_sans.push(
                            std::str::from_utf8(gn_val)
                                .map_err(|_| "invalid IA5String URI SAN")?
                                .to_string(),
                        );
                    }
                }
            }
        }
    }
    crate::orders::canonical_sans(&mut dns_sans, &mut email_sans, &mut uri_sans)?;
    Ok((dns_sans, email_sans, uri_sans))
}

/// Parses an ASN.1 DER PKCS#10 `CertificationRequest` and cryptographically verifies the
/// applicant's `ML-DSA-65` Proof-of-Possession signature (`ctx = b""` per RFC 9881).
pub fn parse_and_verify_mldsa65_csr(csr_der: &[u8]) -> Result<VerifiedPkcs10Csr, String> {
    let mut top = DerReader::new(csr_der);
    let (outer_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("trailing bytes after PKCS#10 CertificationRequest".into());
    }

    let mut r = DerReader::new(outer_seq);
    let (cri_body, cri_full_der) = r.expect_tag(0x30)?;
    let (sig_alg_body, _) = r.expect_tag(0x30)?;
    verify_mldsa65_alg_id(sig_alg_body)?;
    let (sig_bitstr, _) = r.expect_tag(0x03)?;
    if !r.is_empty() {
        return Err("trailing elements inside PKCS#10 CertificationRequest".into());
    }
    if sig_bitstr.len() != 1 + SIG_BYTES || sig_bitstr[0] != 0x00 {
        return Err(format!(
            "invalid ML-DSA-65 CSR signature BIT STRING length: {}",
            sig_bitstr.len()
        ));
    }
    let sig_bytes: [u8; SIG_BYTES] = sig_bitstr[1..].try_into().unwrap();

    let mut cr = DerReader::new(cri_body);
    let (ver_bytes, _) = cr.expect_tag(0x02)?;
    if ver_bytes != [0x00] {
        return Err("unsupported PKCS#10 CSR version".into());
    }
    let (subj_seq, _) = cr.expect_tag(0x30)?;
    let subject = parse_x500_name(subj_seq)?;

    let (spki_seq, _) = cr.expect_tag(0x30)?;
    let mut spki_r = DerReader::new(spki_seq);
    let (pk_alg_seq, _) = spki_r.expect_tag(0x30)?;
    verify_mldsa65_alg_id(pk_alg_seq)?;
    let (pk_bitstr, _) = spki_r.expect_tag(0x03)?;
    if !spki_r.is_empty() {
        return Err("trailing bytes in CSR SubjectPublicKeyInfo".into());
    }
    if pk_bitstr.len() != 1 + PK_BYTES || pk_bitstr[0] != 0x00 {
        return Err("invalid ML-DSA-65 SPKI BIT STRING length in CSR".into());
    }
    let subject_pk: [u8; PK_BYTES] = pk_bitstr[1..].try_into().unwrap();

    let mut dns_sans = Vec::new();
    let mut email_sans = Vec::new();
    let mut uri_sans = Vec::new();
    if !cr.is_empty() {
        let (attr_tag, attr_val, _) = cr.next_tlv()?;
        if attr_tag == 0xA0 {
            let (d, e, u) = parse_csr_attributes(attr_val)?;
            dns_sans = d;
            email_sans = e;
            uri_sans = u;
        } else {
            return Err(format!("unexpected CSR attribute tag 0x{:02X}", attr_tag));
        }
    }
    if !cr.is_empty() {
        return Err("trailing bytes in CertificationRequestInfo".into());
    }

    let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(subject_pk)
        .map_err(|_| "malformed ML-DSA-65 public key in CSR")?;
    if !fips_pk.verify(cri_full_der, &sig_bytes, b"") {
        return Err(
            "PKCS#10 CSR ML-DSA-65 Proof-of-Possession signature verification FAILED".into(),
        );
    }

    Ok(VerifiedPkcs10Csr {
        subject,
        subject_pk,
        dns_sans,
        email_sans,
        uri_sans,
    })
}

/// Cryptographically verifies that `cert_der` was signed by `issuer_pk_bytes` (`ML-DSA-65`, `ctx = b""`)
/// before extracting `(serial_be_bytes, subject_pk_bytes)` for RFC 8555 §7.6 `POST /acme/revoke-cert`.
pub fn verify_and_extract_x509_cert_serial_and_pk(
    cert_der: &[u8],
    issuer_pk_bytes: &[u8; PK_BYTES],
) -> Result<(Vec<u8>, [u8; PK_BYTES]), String> {
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("trailing bytes after X.509 Certificate".into());
    }
    let mut r = DerReader::new(cert_seq);
    let (tbs_seq, tbs_full_der) = r.expect_tag(0x30)?;
    let (sig_alg_body, _) = r.expect_tag(0x30)?;
    verify_mldsa65_alg_id(sig_alg_body)?;
    let (sig_bitstr, _) = r.expect_tag(0x03)?;
    if !r.is_empty() {
        return Err("trailing elements inside X.509 Certificate".into());
    }
    if sig_bitstr.len() != 1 + SIG_BYTES || sig_bitstr[0] != 0x00 {
        return Err("invalid ML-DSA-65 signature BIT STRING in certificate".into());
    }
    let sig_bytes: [u8; SIG_BYTES] = sig_bitstr[1..].try_into().unwrap();
    let issuer_pk = ml_dsa_65::PublicKey::try_from_bytes(*issuer_pk_bytes)
        .map_err(|_| "invalid issuer ML-DSA-65 public key")?;
    if !issuer_pk.verify(tbs_full_der, &sig_bytes, b"") {
        return Err("certificate was NOT issued by this CA (signature verification failed)".into());
    }

    let mut tr = DerReader::new(tbs_seq);
    let (first_tag, _, _) = tr.next_tlv()?;
    let serial_raw = if first_tag == 0xA0 {
        tr.expect_tag(0x02)?.0
    } else {
        return Err("expected X.509v3 explicit version tag".into());
    };
    if serial_raw.is_empty() || (serial_raw[0] & 0x80 != 0) {
        return Err("invalid or negative X.509 serial number".into());
    }
    let serial_trimmed = if serial_raw.len() > 1 && serial_raw[0] == 0x00 {
        serial_raw[1..].to_vec()
    } else {
        serial_raw.to_vec()
    };

    let _sig_alg = tr.expect_tag(0x30)?;
    let _issuer = tr.expect_tag(0x30)?;
    let _validity = tr.expect_tag(0x30)?;
    let _subject = tr.expect_tag(0x30)?;
    let (spki_seq, _) = tr.expect_tag(0x30)?;

    let mut sr = DerReader::new(spki_seq);
    let (pk_alg, _) = sr.expect_tag(0x30)?;
    verify_mldsa65_alg_id(pk_alg)?;
    let (pk_bitstr, _) = sr.expect_tag(0x03)?;
    if !sr.is_empty() {
        return Err("trailing bytes in certificate SPKI".into());
    }
    if pk_bitstr.len() != 1 + PK_BYTES || pk_bitstr[0] != 0x00 {
        return Err("invalid ML-DSA-65 SPKI in certificate".into());
    }
    let pk: [u8; PK_BYTES] = pk_bitstr[1..].try_into().unwrap();
    Ok((serial_trimmed, pk))
}

/// Unverified extraction helper (use `verify_and_extract_x509_cert_serial_and_pk` on trust boundaries!).
pub fn parse_x509_cert_serial_and_pk(cert_der: &[u8]) -> Result<(Vec<u8>, [u8; PK_BYTES]), String> {
    let (serial, _, pk) = parse_certificate_fields(cert_der)?;
    Ok((serial, pk))
}

pub(crate) fn root_crl_issuer(
    cert_der: &[u8],
    expected: &[u8],
) -> Result<DistinguishedName, String> {
    let (_, name, pk) = parse_certificate_fields(cert_der)?;
    if pk.as_slice() != expected {
        return Err("root key mismatch".into());
    }
    parse_x500_name(name)
}
fn parse_certificate_fields(cert_der: &[u8]) -> Result<(Vec<u8>, &[u8], [u8; PK_BYTES]), String> {
    let mut top = DerReader::new(cert_der);
    let (cert_seq, _) = top.expect_tag(0x30)?;
    if !top.is_empty() {
        return Err("trailing bytes after X.509 Certificate".into());
    }
    let mut r = DerReader::new(cert_seq);
    let (tbs_seq, _) = r.expect_tag(0x30)?;
    let mut tr = DerReader::new(tbs_seq);
    let (first_tag, _, _) = tr.next_tlv()?;
    let serial_raw = if first_tag == 0xA0 {
        tr.expect_tag(0x02)?.0
    } else {
        return Err("expected X.509v3 explicit version tag".into());
    };
    let serial_trimmed = if serial_raw.len() > 1 && serial_raw[0] == 0x00 {
        serial_raw[1..].to_vec()
    } else {
        serial_raw.to_vec()
    };
    let _sig_alg = tr.expect_tag(0x30)?;
    let _issuer = tr.expect_tag(0x30)?;
    let _validity = tr.expect_tag(0x30)?;
    let (subject, _) = tr.expect_tag(0x30)?;
    let (spki_seq, _) = tr.expect_tag(0x30)?;
    let mut sr = DerReader::new(spki_seq);
    let (pk_alg, _) = sr.expect_tag(0x30)?;
    verify_mldsa65_alg_id(pk_alg)?;
    let (pk_bitstr, _) = sr.expect_tag(0x03)?;
    if pk_bitstr.len() != 1 + PK_BYTES || pk_bitstr[0] != 0x00 {
        return Err("invalid ML-DSA-65 SPKI in certificate".into());
    }
    let pk: [u8; PK_BYTES] = pk_bitstr[1..].try_into().unwrap();
    Ok((serial_trimmed, subject, pk))
}
