//! Deterministic order reconstruction shared by execution and independent signers.
use crate::{
    mtc_plants::{
        cert_smt_key, CertLifecycleStatus, CertRegistryRead, CertRegistrySnapshot, CtCertRecord,
        MapRead,
    },
    p2p_node::is_safe_acme_dns_identifier,
    ring::PK_BYTES,
    threshold::{Id, OrderContext},
    x509::*,
};
use cbor2::Cbor;
use qtn_zk::threshold::{hash, Hash, VERSION};
use serde_bytes::{ByteArray, Bytes};
use sha2::{Digest, Sha256};

pub fn derive_x509_serial(
    chain: &str,
    issuer: &Hash,
    entropy: &Hash,
    call_id: u64,
) -> Result<Vec<u8>, String> {
    if chain.is_empty() || call_id == 0 || call_id >= 1 << 56 {
        return Err("invalid serial context".into());
    }
    let digest = hash(
        "X509Serial",
        &(chain, Bytes::new(issuer), Bytes::new(entropy), call_id),
    )?;
    let mut serial = digest[..16].to_vec();
    serial[0] = (serial[0] & 0x3f) | 0x40;
    Ok(serial)
}

pub fn canonical_sans(
    dns: &mut Vec<String>,
    email: &mut Vec<String>,
    uri: &mut Vec<String>,
) -> Result<(), String> {
    for d in dns.iter_mut() {
        d.make_ascii_lowercase();
        if !is_safe_acme_dns_identifier(d) {
            return Err("invalid DNS SAN".into());
        }
    }
    for mail in email.iter_mut() {
        let (user, host) = mail.split_once('@').ok_or("invalid email SAN")?;
        let h = host.to_ascii_lowercase();
        if user.is_empty()
            || !user.bytes().all(|c| c.is_ascii_graphic())
            || !crate::p2p_node::is_safe_dns_name(&h)
        {
            return Err("invalid email SAN".into());
        }
        *mail = format!("{user}@{h}");
    }
    for u in uri.iter_mut() {
        let (scheme, rest) = u.split_once(':').ok_or("invalid URI")?;
        let scheme = scheme.to_ascii_lowercase();
        let mut value = format!("{scheme}:{rest}");
        if let Some(r) = rest.strip_prefix("//").filter(|_| scheme != "qtn") {
            let n = r.find(['/', '?', '#']).unwrap_or(r.len());
            value = format!("{scheme}://{}{}", r[..n].to_ascii_lowercase(), &r[n..]);
        } else if scheme == "did" {
            if let Some(r) = rest.strip_prefix("web:") {
                let n = r.find(':').unwrap_or(r.len());
                value = format!("did:web:{}{}", r[..n].to_ascii_lowercase(), &r[n..]);
            }
        }
        crate::identity::classify_identity_uri(&value)?;
        *u = value;
    }
    for v in [dns, email, uri] {
        v.sort();
        v.dedup();
    }
    Ok(())
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AuthorizedOrderSpec {
    #[cbor(key = 1)]
    pub issuer_country: String,
    #[cbor(key = 2)]
    pub issuer_org: String,
    #[cbor(key = 3)]
    pub issuer_cn: String,
    #[cbor(key = 4)]
    pub issuer_ski: ByteArray<20>,
    #[cbor(key = 5)]
    pub entropy: Id,
    #[cbor(key = 6)]
    pub issued_secs: u64,
    #[cbor(key = 7)]
    pub validity_days: u64,
    #[cbor(key = 8)]
    pub subject_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 9)]
    pub common_name: String,
    #[cbor(key = 10)]
    pub dns_sans: Vec<String>,
    #[cbor(key = 11)]
    pub registration: CtCertRecord,
    #[cbor(key = 13)]
    pub tx_index: u64,
    #[cbor(key = 14)]
    pub cdp: String,
    #[cbor(key = 15)]
    pub aia: String,
    #[cbor(key = 16)]
    pub authorization_digest: Id,
    #[cbor(key = 17)]
    pub tbs_sha256: Id,
    #[cbor(key = 18)]
    pub caa_valid_through_secs: u64,
    #[cbor(key = 19)]
    pub profile: CertProfile,
    #[cbor(key = 20)]
    pub uri_sans: Vec<String>,
    #[cbor(key = 21)]
    pub email_sans: Vec<String>,
    /// One version (including absence) for every canonical URI.
    #[cbor(key = 22)]
    pub previous_identities: Vec<Option<crate::identity::IdentityRegistration>>,
}

/// Resolve only against canonical SANs. URI identifiers (including
/// account IDs and paths) keep their case-sensitive bytes.
pub fn subject_common_name(cn: &str, dns: &[String], uris: &[String]) -> Result<String, String> {
    if let Some(first) = dns.first() {
        let name = if cn.is_empty() {
            first.clone()
        } else {
            cn.to_ascii_lowercase()
        };
        if dns.contains(&name) {
            return Ok(name);
        }
    } else if let Some(first) = uris.first() {
        if cn.is_empty() || cn == first {
            return Ok(first.clone());
        }
    }
    Err("subject CN must match an authorized SAN".into())
}

/// Return the exact set requiring dACME proof. A URI host need not be
/// emitted as a DNS SAN. Account and opaque URIs carry no DNS authority.
pub fn required_domains(
    profile: CertProfile,
    dns: &[String],
    email: &[String],
    uri: &[String],
) -> Result<Vec<String>, String> {
    if !email.is_empty() || uri.len() > 16 || dns.len() > 100 {
        return Err("unsupported email SAN or too many identifiers".into());
    }
    match profile {
        CertProfile::EndEntityTlsServer if !dns.is_empty() && uri.is_empty() => {}
        CertProfile::EndEntityTlsClient if !dns.is_empty() || !uri.is_empty() => {}
        CertProfile::EndEntityMtlsDual if !dns.is_empty() => {}
        _ => return Err("unapproved leaf profile or SAN combination".into()),
    }
    let mut names = dns.to_vec();
    for u in uri {
        if let crate::identity::IdentityAuthority::Dns(host) =
            crate::identity::classify_identity_uri(u)?
        {
            names.push(host);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

impl AuthorizedOrderSpec {
    pub fn identities_valid<R: MapRead<String, crate::identity::IdentityRegistration>>(
        &self,
        caller: crate::account_id::AccountId,
        registry: &R,
    ) -> bool {
        self.uri_sans.len() == self.previous_identities.len()
            && self
                .uri_sans
                .iter()
                .zip(&self.previous_identities)
                .all(|(uri, old)| {
                    registry.map_get(uri) == old.as_ref()
                        && crate::identity::authorize_identity_claim(registry, uri, caller, |_| {
                            Ok(())
                        })
                        .is_ok()
                })
    }
    pub fn render(
        &self,
        chain: &str,
        issuer: &Hash,
        call: u64,
        height: u64,
    ) -> Result<Vec<u8>, String> {
        let serial = derive_x509_serial(chain, issuer, &self.entropy, call)?;
        let r = &self.registration;
        let _key = cert_smt_key(&self.issuer_ski, &serial);
        let (mut dns, mut email, mut uri) = (
            self.dns_sans.clone(),
            self.email_sans.clone(),
            self.uri_sans.clone(),
        );
        canonical_sans(&mut dns, &mut email, &mut uri)?;
        required_domains(self.profile, &dns, &email, &uri)?;
        if dns != self.dns_sans
            || email != self.email_sans
            || uri != self.uri_sans
            || self.previous_identities.len() != uri.len()
            || subject_common_name(&self.common_name, &dns, &uri)? != self.common_name
            || !matches!(self.validity_days, 7 | 90)
            || r.status != (CertLifecycleStatus::PendingIssuance { call_id: call })
            || r.serial_bytes.as_slice() != serial
            || r.logged_at_height != height
            || r.updated_at_height != height
            || *r.spki_sha256
                != <[u8; 32]>::from(Sha256::digest(encode_spki_ml_dsa_65(&self.subject_pk)))
        {
            return Err("invalid issuance registration".into());
        }
        let subject = DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: self.common_name.clone(),
        };
        if r.subject_dn != subject.display_dn() {
            return Err("registration subject mismatch".into());
        }
        let (_, _, not_before_utc, not_after_utc) =
            crate::time_util::leaf_validity_window_at(self.issued_secs, self.validity_days as i64);
        Ok(build_tbs_certificate_der(&TbsCertParams {
            serial_be: serial,
            issuer: DistinguishedName {
                country: self.issuer_country.clone(),
                organization: self.issuer_org.clone(),
                common_name: self.issuer_cn.clone(),
            },
            subject,
            not_before_utc,
            not_after_utc,
            subject_pk: *self.subject_pk,
            issuer_ski: *self.issuer_ski,
            profile: self.profile,
            dns_sans: dns,
            email_sans: email,
            uri_sans: uri,
            crl_dp_url: Some(self.cdp.clone()),
            ca_issuers_url: Some(self.aia.clone()),
        }))
    }
}
pub fn build_canonical_order_tbs_v2(
    c: &OrderContext,
    spec: &AuthorizedOrderSpec,
) -> Result<Vec<u8>, String> {
    let tbs = spec.render(&c.chain_id, &c.key_id, c.call_id, c.enqueued_height)?;
    if c.version != VERSION || *spec.tbs_sha256 != <[u8; 32]>::from(Sha256::digest(&tbs)) {
        return Err("TBS digest mismatch".into());
    }
    Ok(tbs)
}

#[test]
fn type_specific_identity_and_serial_domains() {
    let mut dns = vec!["EXAMPLE.org".to_string(), "example.org".to_string()];
    let mut email = vec!["User@ExAmple.org".into()];
    let mut uri = vec![
        "https://EXAMPLE.org/Path?Q=X#A".into(),
        "urn:test:Hello".into(),
    ];
    for x in [1, 2] {
        let id = crate::account_id::AccountId::from([x; 16]);
        uri.push(format!("qtn://{id}/User"));
    }
    let original = uri[2..].to_vec();
    canonical_sans(&mut dns, &mut email, &mut uri).unwrap();
    assert_eq!(dns, ["example.org"]);
    assert_eq!(email, ["User@example.org"]);
    assert!(original.iter().all(|x| uri.contains(x)));
    assert!(uri.contains(&"https://example.org/Path?Q=X#A".to_string()));
    let entropy = [7; 32];
    let serial = derive_x509_serial("qtn", &[5; 32], &entropy, 1).unwrap();
    assert_ne!(serial, derive_serial_16(&entropy, 1));
    assert_ne!(
        serial,
        derive_x509_serial("qtn", &[5; 32], &entropy, 2).unwrap()
    );
}

/// Compact metadata for CRLs. Full lists are rebuilt from the authenticated
/// revocation set, never copied into the proposal or each committee vote.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CrlOrder {
    #[cbor(key = 1)]
    pub issuer_country: String,
    #[cbor(key = 2)]
    pub issuer_org: String,
    #[cbor(key = 3)]
    pub issuer_cn: String,
    #[cbor(key = 4)]
    pub issuer_ski: ByteArray<20>,
    #[cbor(key = 5)]
    pub this_update: u64,
    #[cbor(key = 6)]
    pub number: u64,
    #[cbor(key = 7)]
    pub revocations: Id,
    #[cbor(key = 8)]
    pub tbs_sha256: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CrlHead {
    #[cbor(key = 1)]
    pub call_id: u64,
    #[cbor(key = 2)]
    pub number: u64,
    #[cbor(key = 3)]
    pub issued: u64,
    #[cbor(key = 4)]
    pub revocations: Id,
}

pub const CRL_LIFETIME: u64 = 7 * 86400;
impl CrlOrder {
    pub fn entries<T: CertRegistryRead>(
        tree: &T,
        ski: &[u8; 20],
    ) -> Result<Vec<RevokedEntry>, String> {
        Self::entries_at(tree, ski, u64::MAX)
    }
    /// The signed CrlRequest fixes the cutoff to its enqueue height.
    pub fn entries_at<T: CertRegistryRead>(
        tree: &T,
        ski: &[u8; 20],
        snapshot_height: u64,
    ) -> Result<Vec<RevokedEntry>, String> {
        let mut entries = Vec::new();
        tree.cert_revocation_dates_for_each(|key, date| {
            let r = tree.cert_get(key).ok_or("missing revoked record")?;
            if r.updated_at_height > snapshot_height || *key != cert_smt_key(ski, &r.serial_bytes) {
                return Ok(());
            }
            let CertLifecycleStatus::Revoked { reason_code } = r.status else {
                return Err("invalid revocation state".into());
            };
            entries.push(RevokedEntry {
                serial_be: r.serial_bytes.to_vec(),
                reason_code,
                revocation_utc: date.to_owned(),
            });
            Ok(())
        })?;
        entries.sort_by(|a, b| a.serial_be.cmp(&b.serial_be));
        Ok(entries)
    }
    pub fn entries_from_snapshot(
        &self,
        tree: &CertRegistrySnapshot,
        snapshot_height: u64,
    ) -> Result<Vec<RevokedEntry>, String> {
        let dates: std::collections::BTreeMap<_, _> =
            tree.revocation_dates.iter().map(|(k, v)| (*k, v)).collect();
        let mut entries = Vec::new();
        for (key, r) in &tree.records {
            if let CertLifecycleStatus::Revoked { reason_code } = r.status {
                if r.updated_at_height <= snapshot_height
                    && **key == cert_smt_key(&self.issuer_ski, &r.serial_bytes)
                {
                    entries.push(RevokedEntry {
                        serial_be: r.serial_bytes.to_vec(),
                        reason_code,
                        revocation_utc: (*dates.get(key).ok_or("missing revocation date")?).clone(),
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.serial_be.cmp(&b.serial_be));
        Ok(entries)
    }
    pub fn version(entries: &[RevokedEntry]) -> Result<Id, String> {
        if entries.windows(2).any(|w| w[0].serial_be >= w[1].serial_be) {
            return Err("unsorted or duplicate revocations".into());
        }
        let input: Vec<_> = entries
            .iter()
            .map(|e| (Bytes::new(&e.serial_be), e.reason_code, &e.revocation_utc))
            .collect();
        Ok(Id::new(hash("Revocations", &input)?))
    }
    fn render(&self, entries: &[RevokedEntry]) -> Result<Vec<u8>, String> {
        use crate::time_util::format_x509_time_from_unix as time;
        if self.number == 0 || Self::version(entries)? != self.revocations {
            return Err("wrong CRL contents".into());
        }
        let next = self
            .this_update
            .checked_add(CRL_LIFETIME)
            .ok_or("CRL time overflow")?;
        Ok(build_tbs_crl_der(
            &DistinguishedName {
                country: self.issuer_country.clone(),
                organization: self.issuer_org.clone(),
                common_name: self.issuer_cn.clone(),
            },
            &self.issuer_ski,
            &time(self.this_update),
            &time(next),
            self.number,
            entries,
        ))
    }
    pub fn prepare(
        dn: &DistinguishedName,
        ski: [u8; 20],
        time: u64,
        number: u64,
        entries: &[RevokedEntry],
    ) -> Result<Self, String> {
        let mut order = Self {
            issuer_country: dn.country.clone(),
            issuer_org: dn.organization.clone(),
            issuer_cn: dn.common_name.clone(),
            issuer_ski: ByteArray::new(ski),
            this_update: time,
            number,
            revocations: Self::version(entries)?,
            tbs_sha256: Id::new([0; 32]),
        };
        order.tbs_sha256 = Id::new(Sha256::digest(order.render(entries)?).into());
        Ok(order)
    }
    pub fn reconstruct(&self, entries: &[RevokedEntry]) -> Result<Vec<u8>, String> {
        let tbs = self.render(entries)?;
        if *self.tbs_sha256 != <[u8; 32]>::from(Sha256::digest(&tbs)) {
            return Err("CRL digest mismatch".into());
        }
        Ok(tbs)
    }
}
#[test]
fn newer_revocation_changes_next_crl_but_preserves_frozen_snapshot() {
    let issuer = crate::pki_chain::QuantumTrustPkiBlockchain::genesis_dns().0;
    let c = CrlOrder::prepare(&issuer, [42; 20], 1_750_000_000, 1, &[]).unwrap();
    c.reconstruct(&[]).unwrap();
    let mut tree = crate::mtc_plants::CertRegistryLedger::new();
    let k = cert_smt_key(&[42; 20], &[11]);
    tree.upsert_record(
        k,
        CtCertRecord {
            serial_bytes: serde_bytes::ByteBuf::from(vec![11]),
            subject_dn: "issued".into(),
            spki_sha256: Id::new([1; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 80,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        },
        1,
    );
    let before = crate::mtc_plants::CertRegistryOverlay::new(&tree);
    assert!(before
        .crl_entries_if_changed(&[42; 20], Some(c.revocations))
        .unwrap()
        .is_none());
    let frozen = before.frozen_crl_tbs(&c, 2).unwrap().unwrap();
    assert!(std::sync::Arc::ptr_eq(
        &frozen,
        &before.frozen_crl_tbs(&c, 2).unwrap().unwrap()
    ));
    tree.revoke_certificate_at(&k, 4, "250101000000Z", 3)
        .unwrap();
    let after = crate::mtc_plants::CertRegistryOverlay::new(&tree);
    assert_eq!(
        after
            .crl_entries_if_changed(&[42; 20], Some(c.revocations))
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(after.frozen_crl_tbs(&c, 2).unwrap().unwrap(), frozen);
    c.reconstruct(&CrlOrder::entries_at(&tree, &[42; 20], 2).unwrap())
        .unwrap();
    assert_eq!(CrlOrder::entries_at(&tree, &[42; 20], 3).unwrap().len(), 1);
    let entries = [RevokedEntry {
        serial_be: vec![11],
        revocation_utc: "250101000000Z".into(),
        reason_code: 4,
    }];
    assert!(c.reconstruct(&entries).is_err());
    let next = CrlOrder::prepare(&issuer, [42; 20], 1_750_000_012, 2, &entries).unwrap();
    assert_ne!(c.tbs_sha256, next.tbs_sha256);
    assert!(CrlOrder::prepare(&issuer, [42; 20], 1_750_000_012, 0, &entries).is_err());
}

#[test]
fn subject_names_preserve_account_and_uri_case() {
    let uri = vec!["qtn://AbCdefGhijKlMnopqRsTuQ/Path".to_owned()];
    assert_eq!(subject_common_name("", &[], &uri).unwrap(), uri[0]);
    assert_eq!(subject_common_name(&uri[0], &[], &uri).unwrap(), uri[0]);
    assert!(subject_common_name(&uri[0].to_ascii_lowercase(), &[], &uri).is_err());
    let mut dns = vec!["*.Example.COM".to_string()];
    canonical_sans(&mut dns, &mut vec![], &mut vec![]).unwrap();
    assert_eq!(
        subject_common_name("*.EXAMPLE.com", &dns, &[]).unwrap(),
        "*.example.com"
    );
}
