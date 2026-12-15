//! On-chain identity registry: who may bind which identity URI.
//!
//! A single registry in `QuantumTrustChain` is used by every path that binds an identity URI to
//! an account: `RegisterMtcCert` transactions, `/pki/iccsa/{register,rotate}`, ACME `dns:`
//! bindings and Track B URI SANs. The rules:
//!
//! - **DNS authority needs proof**: `scheme://<dns-name>/...` and `did:web:<dns-name>` identities
//!   need FRESH proof of DNS control on every (re-)binding: a `dACME` attestation quorum on-chain,
//!   or a valid ACME authorization held by the same account at the gateway. As in the WebPKI, DNS
//!   control is the authority: a fresh proof also transfers ownership (the previous holder's
//!   record is superseded).
//! - **Account-scoped identities** (`qtn://<AccountId>/...`) belong to that account only.
//! - **Opaque identities** (`urn:`, `did:` other than `did:web`) are first come, owner only:
//!   once registered they can only be re-bound by their owner. Revoking the current record keeps
//!   ownership, so the name can not be squatted afterwards.
//! - The `dns:` scheme is reserved for ACME-validated bindings (written by the gateway only).
//!   Every other scheme without an authority component (`mailto:`, ...) is rejected.

use crate::account_id::AccountId;
use crate::mtc_plants::{CertLifecycleStatus, CtCertRecord, Hash256, MapRead};
use crate::p2p_node::is_safe_dns_name;
use cbor2::Cbor;
use serde_bytes::ByteArray;
use std::collections::BTreeMap;

/// Maximum identity URI length (bytes).
pub const MAX_IDENTITY_URI_BYTES: usize = 256;

/// Which authority controls an identity URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityAuthority {
    /// `scheme://<dns-name>/...` or `did:web:<dns-name>`: needs proof of control of the name.
    Dns(String),
    /// `qtn://<AccountId>/...`: implicitly owned by that account.
    Account(AccountId),
    /// `urn:...` / `did:<method>:...` (non-web): first come, first served.
    Opaque,
}

/// Registry entry for one identity URI.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct IdentityRegistration {
    #[cbor(key = 1)]
    pub owner: AccountId,
    /// SMT-CT key of the record CURRENTLY bound to this identity.
    #[cbor(key = 2)]
    pub record_key: ByteArray<32>,
    #[cbor(key = 3)]
    pub registered_height: u64,
    #[cbor(key = 4)]
    pub updated_height: u64,
}

pub type IdentityRegistry = BTreeMap<String, IdentityRegistration>;

/// Parses and classifies an identity URI. Rejects anything ambiguous: uppercase schemes or hosts,
/// userinfo, ports, whitespace/control characters, unsupported schemes and the reserved `dns:`.
pub fn classify_identity_uri(uri: &str) -> Result<IdentityAuthority, String> {
    if uri.is_empty() || uri.len() > MAX_IDENTITY_URI_BYTES {
        return Err(format!(
            "INVALID_IDENTITY_URI: must be 1..={} bytes",
            MAX_IDENTITY_URI_BYTES
        ));
    }
    if !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("INVALID_IDENTITY_URI: only visible ASCII characters are allowed".into());
    }
    let (scheme, rest) = uri
        .split_once(':')
        .ok_or("INVALID_IDENTITY_URI: missing scheme")?;
    let mut sb = scheme.bytes();
    let scheme_ok = sb.next().is_some_and(|b| b.is_ascii_lowercase())
        && sb.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b));
    if !scheme_ok {
        return Err("INVALID_IDENTITY_URI: scheme must match [a-z][a-z0-9+.-]*".into());
    }
    if scheme == "dns" {
        return Err(
            "INVALID_IDENTITY_URI: the 'dns:' namespace is reserved for ACME-validated bindings"
                .into(),
        );
    }
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = &after[..end];
        if authority.is_empty() || authority.contains(['@', ':']) {
            return Err(
                "INVALID_IDENTITY_URI: authority must be a bare host (no userinfo or port)".into(),
            );
        }
        if scheme == "qtn" {
            let id: AccountId = authority
                .parse()
                .map_err(|_| "INVALID_IDENTITY_URI: qtn://<AccountId>/... needs a valid AccountId")?;
            return Ok(IdentityAuthority::Account(id));
        }
        return dns_authority(authority);
    }
    match scheme {
        "did" => {
            let Some((method, id)) = rest.split_once(':') else {
                return Err("INVALID_IDENTITY_URI: did:<method>:<id> expected".into());
            };
            // W3C DID Core §3.1: method names are strictly lowercase `[a-z0-9]+`. Rejecting
            // uppercase prevents `did:WEB:example.com` from bypassing `did:web:` DNS proofs.
            if method.is_empty()
                || !method
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                || id.is_empty()
            {
                return Err(
                    "INVALID_IDENTITY_URI: DID method must match [a-z0-9]+ with non-empty id".into(),
                );
            }
            if method == "web" {
                let host = id.split(':').next().unwrap_or_default();
                dns_authority(host)
            } else {
                Ok(IdentityAuthority::Opaque)
            }
        }
        "urn" => {
            let Some((nid, nss)) = rest.split_once(':') else {
                return Err("INVALID_IDENTITY_URI: urn:<nid>:<nss> expected".into());
            };
            // Canonical lowercase URN NID prevents case-alias squatting (`urn:DMSG:` vs `urn:dmsg:`).
            let mut nb = nid.bytes();
            let nid_ok = nb
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && nb.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !nid.ends_with('-');
            if !nid_ok || nss.is_empty() {
                return Err(
                    "INVALID_IDENTITY_URI: URN namespace id must be lowercase [a-z0-9-] with non-empty nss".into(),
                );
            }
            Ok(IdentityAuthority::Opaque)
        }
        _ => Err(
            "INVALID_IDENTITY_URI: use scheme://<dns-name>/..., qtn://<AccountId>/..., urn:<nid>:<nss> or did:<method>:<id>"
                .into(),
        ),
    }
}

fn dns_authority(host: &str) -> Result<IdentityAuthority, String> {
    if host != host.to_ascii_lowercase() || !host.contains('.') || !is_safe_dns_name(host) {
        return Err(format!(
            "INVALID_IDENTITY_URI: authority '{}' must be a lowercase multi-label DNS name",
            host
        ));
    }
    Ok(IdentityAuthority::Dns(host.to_string()))
}

/// Checks whether `claimant` may (re-)bind `uri`. `prove_dns(host)` must confirm that `claimant`
/// currently controls `host`; it is only called for DNS-authority identities.
pub fn authorize_identity_claim<R: MapRead<String, IdentityRegistration>>(
    registry: &R,
    uri: &str,
    claimant: AccountId,
    prove_dns: impl FnOnce(&str) -> Result<(), String>,
) -> Result<IdentityAuthority, String> {
    let authority = classify_identity_uri(uri)?;
    match &authority {
        // DNS control is the authority (and a fresh proof transfers ownership).
        IdentityAuthority::Dns(host) => prove_dns(host).map_err(|e| {
            format!("IDENTITY_DNS_PROOF_REQUIRED: control of '{}' not proven: {}", host, e)
        })?,
        IdentityAuthority::Account(id) => {
            if *id != claimant {
                return Err(format!(
                    "IDENTITY_ACCOUNT_SCOPE_MISMATCH: '{}' belongs to account {}",
                    uri, id
                ));
            }
        }
        IdentityAuthority::Opaque => {
            if let Some(reg) = registry.map_get(uri) {
                if reg.owner != claimant {
                    return Err(format!(
                        "IDENTITY_OWNED_BY_ANOTHER_ACCOUNT: '{}' is registered to {}",
                        uri, reg.owner
                    ));
                }
            }
        }
    }
    Ok(authority)
}

/// `true` if `uri`'s DNS authority is exactly one of `validated_dns_names` (Track B URI SANs:
/// the host must be validated in the SAME ACME order).
pub fn uri_authority_within(uri: &str, validated_dns_names: &[String]) -> bool {
    matches!(classify_identity_uri(uri), Ok(IdentityAuthority::Dns(host)) if validated_dns_names.contains(&host))
}

/// Authorizes `PQ-vetKD` key extraction under [`crate::pq_vetkd::VetKdIdentityScope::VerifiedDomain`]
/// identically across both on-chain transactions (`chain_kernel`) and HTTP gateway requests (`acme_server`) (`V02`).
///
/// Unlike [`authorize_identity_claim`] (which checks eligibility to *register* a new binding),
/// extraction never creates a binding and therefore requires **existing active, non-expired
/// ownership** or **fresh proof of DNS control**:
/// - `IdentityAuthority::Account(owner)` (`qtn://<AccountId>/...`): `owner == requester` (no DNS evidence allowed).
/// - `IdentityAuthority::Opaque` (`urn:`, non-web `did:`): must ALREADY exist in `identities` with
///   `reg.owner == requester` AND an `Active` `cert_records` entry with `current_height <= rec.expires_at_height`.
///   Unregistered, expired, revoked, or third-party opaque identities are strictly rejected.
/// - `IdentityAuthority::Dns(host)` (`scheme://<dns>/...`, `did:web:<dns>`): allowed either when
///   `identities` holds an `Active`, non-expired (`current_height <= rec.expires_at_height`) binding
///   owned by `requester` (with `!has_extra_dns_evidence`), OR when `prove_fresh_dns(host)` succeeds.
/// Height-only wrapper delegating to [`authorize_vetkd_verified_domain_extraction_at_time`]
/// with `current_unix_secs = 0` (used by clockless unit tests).
pub fn authorize_vetkd_verified_domain_extraction<RI, RC>(
    identities: &RI,
    cert_records: &RC,
    uri: &str,
    requester: AccountId,
    current_height: u64,
    has_extra_dns_evidence: bool,
    prove_fresh_dns: impl FnOnce(&str) -> Result<(), String>,
) -> Result<IdentityAuthority, String>
where
    RI: MapRead<String, IdentityRegistration>,
    RC: MapRead<Hash256, CtCertRecord>,
{
    authorize_vetkd_verified_domain_extraction_at_time(
        identities,
        cert_records,
        uri,
        requester,
        current_height,
        0,
        has_extra_dns_evidence,
        prove_fresh_dns,
    )
}

/// Physical BFT wall-clock aware `VerifiedDomain` / `Opaque` authorization (`V06`):
/// when `rec.expires_at_unix_secs > 0 && current_unix_secs > 0`, validates expiry strictly against
/// finalized BFT wall-clock time (`current_unix_secs <= rec.expires_at_unix_secs`) so slow-block
/// stalls cannot extend expired bindings and burst blocks cannot expire active bindings early.
#[allow(clippy::too_many_arguments)]
pub fn authorize_vetkd_verified_domain_extraction_at_time<RI, RC>(
    identities: &RI,
    cert_records: &RC,
    uri: &str,
    requester: AccountId,
    current_height: u64,
    current_unix_secs: u64,
    has_extra_dns_evidence: bool,
    prove_fresh_dns: impl FnOnce(&str) -> Result<(), String>,
) -> Result<IdentityAuthority, String>
where
    RI: MapRead<String, IdentityRegistration>,
    RC: MapRead<Hash256, CtCertRecord>,
{
    let authority = classify_identity_uri(uri)?;
    let active_unexpired_owned = match identities.map_get(uri) {
        Some(reg) if reg.owner == requester => cert_records.map_get(&*reg.record_key).is_some_and(
            |rec| {
                let not_expired = if rec.expires_at_unix_secs > 0 && current_unix_secs > 0 {
                    current_unix_secs <= rec.expires_at_unix_secs
                } else {
                    current_height <= rec.expires_at_height
                };
                rec.status == CertLifecycleStatus::Active && not_expired
            },
        ),
        _ => false,
    };

    match &authority {
        IdentityAuthority::Account(owner) => {
            if has_extra_dns_evidence {
                return Err(
                    "VETKD_UNEXPECTED_DACME_EVIDENCE: account-scoped qtn:// URI does not accept DNS attestations"
                        .into(),
                );
            }
            if *owner != requester {
                return Err(format!(
                    "IDENTITY_ACCOUNT_SCOPE_MISMATCH: '{}' belongs to account {}",
                    uri, owner
                ));
            }
        }
        IdentityAuthority::Opaque => {
            if has_extra_dns_evidence {
                return Err(
                    "VETKD_UNEXPECTED_DACME_EVIDENCE: opaque URI does not accept DNS attestations"
                        .into(),
                );
            }
            let Some(reg) = identities.map_get(uri) else {
                return Err(format!(
                    "VETKD_UNREGISTERED_IDENTITY: '{}' has no active on-chain identity binding",
                    uri
                ));
            };
            if reg.owner != requester {
                return Err(format!(
                    "IDENTITY_OWNED_BY_ANOTHER_ACCOUNT: '{}' is registered to {}",
                    uri, reg.owner
                ));
            }
            if !active_unexpired_owned {
                return Err(format!(
                    "VETKD_INACTIVE_OR_EXPIRED_IDENTITY: '{}' binding is revoked or expired at height {}",
                    uri, current_height
                ));
            }
        }
        IdentityAuthority::Dns(host) => {
            if !(active_unexpired_owned && !has_extra_dns_evidence) {
                prove_fresh_dns(host).map_err(|e| {
                    format!(
                        "IDENTITY_DNS_PROOF_REQUIRED: active unexpired binding or fresh DNS proof required for '{}': {}",
                        host, e
                    )
                })?;
            }
        }
    }
    Ok(authority)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_identity_uris() {
        let acct = AccountId::from_bytes([7u8; 16]);
        assert_eq!(
            classify_identity_uri("spiffe://bank.example/payments"),
            Ok(IdentityAuthority::Dns("bank.example".into()))
        );
        assert_eq!(
            classify_identity_uri("did:web:bank.example:users:alice"),
            Ok(IdentityAuthority::Dns("bank.example".into()))
        );
        assert_eq!(
            classify_identity_uri(&format!("qtn://{}/agent/1", acct)),
            Ok(IdentityAuthority::Account(acct))
        );
        assert_eq!(classify_identity_uri("urn:dmsg:alice:v1"), Ok(IdentityAuthority::Opaque));
        assert_eq!(classify_identity_uri("did:key:z6Mkh"), Ok(IdentityAuthority::Opaque));
        for bad in [
            "",
            "dns:bank.example",
            "DNS:bank.example",
            "Spiffe://bank.example/x",
            "spiffe://Bank.example/x",
            "spiffe://user@bank.example/x",
            "spiffe://bank.example:443/x",
            "spiffe://localhost/x",
            "spiffe:///x",
            "mailto:alice@bank.example",
            "urn:",
            "did:web:",
            "agent://a b/x",
            "qtn://not-an-account/x",
        ] {
            assert!(classify_identity_uri(bad).is_err(), "{bad} must be rejected");
        }
        assert!(classify_identity_uri(&format!("urn:x:{}", "a".repeat(300))).is_err());
    }

    #[test]
    fn registry_ownership_and_dns_proof() {
        let alice = AccountId::from_bytes([0xA1; 16]);
        let mallory = AccountId::from_bytes([0xB2; 16]);
        let mut reg = IdentityRegistry::new();
        reg.insert(
            "urn:dmsg:alice".into(),
            IdentityRegistration {
                owner: alice,
                record_key: ByteArray::new([1; 32]),
                registered_height: 1,
                updated_height: 1,
            },
        );
        assert!(authorize_identity_claim(&reg, "urn:dmsg:alice", alice, |_| Ok(())).is_ok());
        assert!(authorize_identity_claim(&reg, "urn:dmsg:alice", mallory, |_| Ok(()))
            .unwrap_err()
            .contains("IDENTITY_OWNED_BY_ANOTHER_ACCOUNT"));
        reg.insert(
            "spiffe://bank.example/p".into(),
            IdentityRegistration {
                owner: alice,
                record_key: ByteArray::new([2; 32]),
                registered_height: 1,
                updated_height: 1,
            },
        );
        // Without fresh DNS proof nobody (not even the owner) can re-bind a DNS identity ...
        for who in [alice, mallory] {
            assert!(authorize_identity_claim(&reg, "spiffe://bank.example/p", who, |_| Err(
                "no authz".into()
            ))
            .unwrap_err()
            .contains("IDENTITY_DNS_PROOF_REQUIRED"));
        }
        // ... and a fresh proof is authoritative (domain transfer).
        assert!(authorize_identity_claim(&reg, "spiffe://bank.example/p", mallory, |h| {
            assert_eq!(h, "bank.example");
            Ok(())
        })
        .is_ok());
        let scoped = format!("qtn://{}/agent", alice);
        assert!(authorize_identity_claim(&reg, &scoped, alice, |_| Ok(())).is_ok());
        assert!(authorize_identity_claim(&reg, &scoped, mallory, |_| Ok(()))
            .unwrap_err()
            .contains("IDENTITY_ACCOUNT_SCOPE_MISMATCH"));
        assert!(uri_authority_within(
            "spiffe://gw-1.dmsg.net/agent",
            &["gw-1.dmsg.net".to_string()]
        ));
        assert!(!uri_authority_within(
            "spiffe://quantumtrust.network/agent",
            &["gw-1.dmsg.net".to_string()]
        ));
    }

    #[test]
    fn vetkd_verified_domain_extraction_rejects_unregistered_expired_revoked_and_foreign_bindings() {
        use serde_bytes::ByteBuf;

        let alice = AccountId::from_bytes([10u8; 16]);
        let mallory = AccountId::from_bytes([20u8; 16]);
        let mut reg = IdentityRegistry::new();
        let mut certs: BTreeMap<Hash256, CtCertRecord> = BTreeMap::new();

        // 1. Unregistered `urn:` and non-web `did:` MUST be rejected (`V02`)!
        for uri in ["urn:qtn:service:vault", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"] {
            let err = authorize_vetkd_verified_domain_extraction(
                &reg,
                &certs,
                uri,
                alice,
                100,
                false,
                |_| Ok(()),
            )
            .unwrap_err();
            assert!(err.contains("VETKD_UNREGISTERED_IDENTITY"), "{err}");
        }

        // 2. Active unexpired `urn:` binding succeeds for owner, fails for other account, fails after expiry or revocation!
        let k_urn = [0x11u8; 32];
        reg.insert(
            "urn:qtn:service:vault".into(),
            IdentityRegistration {
                owner: alice,
                record_key: ByteArray::new(k_urn),
                registered_height: 10,
                updated_height: 10,
            },
        );
        certs.insert(
            k_urn,
            CtCertRecord {
                serial_bytes: ByteBuf::from(vec![1]),
                subject_dn: "CN=vault".into(),
                spki_sha256: ByteArray::new([0xAA; 32]),
                logged_at_height: 10,
                updated_at_height: 10,
                expires_at_height: 200,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            },
        );
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "urn:qtn:service:vault",
            alice,
            200,
            false,
            |_| Err("no dns".into()),
        )
        .is_ok());
        // Foreign caller rejected:
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "urn:qtn:service:vault",
            mallory,
            100,
            false,
            |_| Ok(()),
        )
        .unwrap_err()
        .contains("IDENTITY_OWNED_BY_ANOTHER_ACCOUNT"));
        // Expired at height 201 rejected!
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "urn:qtn:service:vault",
            alice,
            201,
            false,
            |_| Ok(()),
        )
        .unwrap_err()
        .contains("VETKD_INACTIVE_OR_EXPIRED_IDENTITY"));
        // Revoked record rejected even before height 200!
        certs.get_mut(&k_urn).unwrap().status = CertLifecycleStatus::Revoked { reason_code: 4 };
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "urn:qtn:service:vault",
            alice,
            150,
            false,
            |_| Ok(()),
        )
        .unwrap_err()
        .contains("VETKD_INACTIVE_OR_EXPIRED_IDENTITY"));

        // 3. DNS URI: active unexpired binding succeeds without fresh DNS; once expired or re-bound to mallory, requires fresh DNS!
        let k_dns = [0x22u8; 32];
        reg.insert(
            "https://api.bank.example/v1".into(),
            IdentityRegistration {
                owner: alice,
                record_key: ByteArray::new(k_dns),
                registered_height: 50,
                updated_height: 50,
            },
        );
        certs.insert(
            k_dns,
            CtCertRecord {
                serial_bytes: ByteBuf::from(vec![2]),
                subject_dn: "CN=api.bank.example".into(),
                spki_sha256: ByteArray::new([0xBB; 32]),
                logged_at_height: 50,
                updated_at_height: 50,
                expires_at_height: 300,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            },
        );
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "https://api.bank.example/v1",
            alice,
            300,
            false,
            |_| Err("no fresh dns".into()),
        )
        .is_ok());
        // Expired at 301 without fresh DNS -> rejected!
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "https://api.bank.example/v1",
            alice,
            301,
            false,
            |_| Err("no fresh dns".into()),
        )
        .unwrap_err()
        .contains("IDENTITY_DNS_PROOF_REQUIRED"));
        // Fresh DNS proof succeeds even after expiry or domain transfer to mallory:
        assert!(authorize_vetkd_verified_domain_extraction(
            &reg,
            &certs,
            "https://api.bank.example/v1",
            mallory,
            301,
            true,
            |h| {
                assert_eq!(h, "api.bank.example");
                Ok(())
            },
        )
        .is_ok());
    }
}
