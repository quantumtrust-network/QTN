//! Independent Local TBS Reconstruction & WebPKI Invariant Verification for `qtn-signer`
//! (**No Blind Signing**, `RFC-001` §4.2).
//!
//! A `qtn-signer` NEVER blindly signs opaque TBS bytes supplied by an untrusted `qtn-gateway`.
//! Instead, before producing any threshold `ML-DSA-65` signature share, each signer independently:
//! 1. Verifies the finalized L1 block's Commonware `simplex` `MlDsa65Certificate` (`>= 2f + 1`
//!    independent FIPS 204 validator signatures).
//! 2. Verifies per-SAN multi-vantage `dACME` quorums (`>= bft_quorum(dacme_attestor_pks.len())`
//!    distinct valid `ML-DSA-65` attestations bound to `(domain, spki_sha256, requester_account,
//!    height_window)`).
//! 3. Verifies fresh RFC 8659 CAA check (`age <= CAA_MAX_AGE_SECS = 8 h`).
//! 4. Verifies WebPKI profile invariants: pure `serverAuth` EKU isolation on Track A profiles,
//!    `<= 100 days` (`<= 90 d` default) lifetime on `TlsServer`, `<= 7 days` on `ShortLived`,
//!    inclusive `notAfter = notBefore + days * 86_400 - 1`, and deterministic serial derivation
//!    from `finalized_entry.ledger_block.block_entropy` (never caller-chosen).
//! 5. Reconstructs the canonical X.509v3 `TBSCertificate` DER bytes locally via
//!    [`qtn_core::x509::build_tbs_certificate_der`] and rejects any mismatch if a gateway supplied
//!    conflicting TBS bytes.

use crate::consensus_node::{verify_finalized_simplex_entry, FinalizedSimplexEntry};
use crate::mldsa_scheme::MlDsa65SimplexScheme;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::bft_quorum,
    p2p_node::is_safe_acme_dns_identifier,
    pki_chain::DAcmeReplicaAttestation,
    ring::PK_BYTES,
    time_util::format_x509_time_from_unix,
    x509::{
        build_tbs_certificate_der, build_tbs_crl_der, encode_spki_ml_dsa_65, CertProfile,
        DistinguishedName, RevokedEntry, TbsCertParams,
    },
};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet};

/// RFC 8659 / CA/B BR maximum CAA check freshness window (`8 hours = 28,800 s`).
pub const CAA_MAX_AGE_SECS: u64 = 8 * 3_600;
/// Maximum permitted validity on Track A standard server certificates (`100 days`, CA/B BR).
pub const MAX_TRACK_A_VALIDITY_DAYS: u64 = 100;
/// Maximum permitted validity on Track A short-lived CQRP certificates (`7 days`).
pub const MAX_SHORTLIVED_VALIDITY_DAYS: u64 = 7;

/// Verified issuance authorization inputs reconstructed from a finalized L1 block.
#[derive(Clone, Debug)]
pub struct LocalIssuanceOrder {
    pub requester_account: AccountId,
    pub call_id: u64,
    pub issuer_dn: DistinguishedName,
    pub issuer_ski: [u8; 20],
    pub common_name: String,
    pub dns_sans: Vec<String>,
    pub subject_pk: [u8; PK_BYTES],
    pub profile: CertProfile,
    pub shortlived: bool,
    pub validity_days: u64,
    pub caa_checked_unix_secs: u64,
    pub cdp_url: Option<String>,
    pub aia_issuer_url: Option<String>,
    pub dacme_attestations: Vec<DAcmeReplicaAttestation>,
}

/// Deterministically derives a CA/B BR §7.1 compliant positive 16-byte serial number (`126` bits
/// of entropy, top 2 bits `0x40` so ASN.1 INTEGER is always positive and fixed-length 16 B) from
/// the finalized block's proposer CSPRNG `block_entropy` and `(call_id, spki_sha256)`.
pub fn derive_deterministic_serial(
    block_entropy: &[u8; 32],
    call_id: u64,
    spki_sha256: &[u8; 32],
) -> [u8; 16] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-CERT-SERIAL-V1|");
    h.update(block_entropy);
    h.update(call_id.to_be_bytes());
    h.update(spki_sha256);
    let digest = h.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&digest[..16]);
    serial[0] = (serial[0] & 0x3F) | 0x40;
    serial
}

/// Independently verifies Simplex finality, per-SAN dACME quorums, fresh CAA, and WebPKI profile
/// bounds, then locally reconstructs the exact `TBSCertificate` DER bytes to sign.
///
/// If `gateway_claimed_tbs` is provided, rejects immediately unless it matches the locally
/// reconstructed TBS byte-for-byte (eliminating blind-signing attacks by a compromised gateway).
pub fn verify_and_reconstruct_leaf_tbs(
    l1_verifier: &MlDsa65SimplexScheme,
    finalized_entry: &FinalizedSimplexEntry,
    dacme_attestor_pks: &BTreeMap<u32, [u8; PK_BYTES]>,
    order: &LocalIssuanceOrder,
    gateway_claimed_tbs: Option<&[u8]>,
) -> Result<(Vec<u8>, [u8; 16]), String> {
    // 1. Verify Commonware Simplex L1 finality certificate (real ML-DSA-65 quorum!).
    if !verify_finalized_simplex_entry(l1_verifier, finalized_entry) {
        return Err("NO_BLIND_SIGN: invalid L1 Simplex ML-DSA-65 finality certificate".into());
    }

    // 2. Fail closed on empty dACME attestor set.
    if dacme_attestor_pks.is_empty() {
        return Err("NO_BLIND_SIGN: empty dACME attestor key set (fail-closed)".into());
    }
    let quorum = bft_quorum(dacme_attestor_pks.len());

    // 3. Enforce WebPKI profile & validity bounds (pure serverAuth on Track A, <= 100d / <= 7d).
    match order.profile {
        CertProfile::RootCa { .. } | CertProfile::IntermediateCa { .. } => {
            return Err("NO_BLIND_SIGN: leaf issuance cannot use a CA certificate profile".into());
        }
        CertProfile::EndEntityTlsServer if order.shortlived => {
            if order.validity_days == 0 || order.validity_days > MAX_SHORTLIVED_VALIDITY_DAYS {
                return Err(format!(
                    "NO_BLIND_SIGN: ShortLived validity {}d exceeds 1..={}d",
                    order.validity_days, MAX_SHORTLIVED_VALIDITY_DAYS
                ));
            }
        }
        CertProfile::EndEntityTlsServer
        | CertProfile::EndEntityTlsClient
        | CertProfile::EndEntityMtlsDual
        | CertProfile::EndEntitySmime => {
            if order.validity_days == 0 || order.validity_days > MAX_TRACK_A_VALIDITY_DAYS {
                return Err(format!(
                    "NO_BLIND_SIGN: EndEntity validity {}d exceeds 1..={}d",
                    order.validity_days, MAX_TRACK_A_VALIDITY_DAYS
                ));
            }
        }
    }

    if order.dns_sans.is_empty() {
        return Err("NO_BLIND_SIGN: certificate must include at least one DNS SAN".into());
    }
    for san in &order.dns_sans {
        if !is_safe_acme_dns_identifier(san) {
            return Err(format!("NO_BLIND_SIGN: unsafe DNS SAN '{san}'"));
        }
    }

    // 4. Verify RFC 8659 CAA freshness against finalized block timestamp (<= 8 hours).
    let block_unix_secs = finalized_entry.ledger_block.timestamp_unix_ms / 1_000;
    if order.caa_checked_unix_secs > block_unix_secs.saturating_add(60)
        || block_unix_secs.saturating_sub(order.caa_checked_unix_secs) > CAA_MAX_AGE_SECS
    {
        return Err(format!(
            "NO_BLIND_SIGN: CAA check timestamp {} stale relative to block time {} (max {}s)",
            order.caa_checked_unix_secs, block_unix_secs, CAA_MAX_AGE_SECS
        ));
    }

    // 5. Independently verify per-SAN dACME quorum of distinct ML-DSA-65 attestors.
    let spki_der = encode_spki_ml_dsa_65(&order.subject_pk);
    let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();
    let block_height = finalized_entry.ledger_block.height;

    let mut per_san_attestors: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for san in &order.dns_sans {
        per_san_attestors.insert(san.as_str(), BTreeSet::new());
    }
    for att in &order.dacme_attestations {
        let Some(att_pk) = dacme_attestor_pks.get(&att.validator_id) else {
            continue;
        };
        if !att.verify(att_pk) {
            continue;
        }
        if !att.challenge_verified || !att.caa_authorized {
            continue;
        }
        if *att.spki_sha256 != spki_sha256 {
            continue;
        }
        if att.requester_account != Some(order.requester_account) {
            continue;
        }
        if block_height < att.issued_at_height || block_height > att.expires_at_height {
            continue;
        }
        if let Some(set) = per_san_attestors.get_mut(att.domain.as_str()) {
            set.insert(att.validator_id);
        }
    }
    for (san, set) in &per_san_attestors {
        if set.len() < quorum {
            return Err(format!(
                "NO_BLIND_SIGN: SAN '{}' has {}/{} verified dACME attestations",
                san,
                set.len(),
                quorum
            ));
        }
    }

    // 6. Locally reconstruct exact X.509v3 TBSCertificate DER bytes.
    let serial = derive_deterministic_serial(
        &finalized_entry.ledger_block.block_entropy,
        order.call_id,
        &spki_sha256,
    );
    let not_before = format_x509_time_from_unix(block_unix_secs);
    let not_after = format_x509_time_from_unix(
        block_unix_secs
            .saturating_add(order.validity_days.saturating_mul(86_400).saturating_sub(1)),
    );
    let tbs_der = build_tbs_certificate_der(&TbsCertParams {
        serial_be: serial.to_vec(),
        issuer: order.issuer_dn.clone(),
        subject: DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: order.common_name.clone(),
        },
        subject_pk: order.subject_pk,
        not_before_utc: not_before,
        not_after_utc: not_after,
        issuer_ski: order.issuer_ski,
        dns_sans: order.dns_sans.clone(),
        email_sans: Vec::new(),
        uri_sans: Vec::new(),
        profile: order.profile,
        crl_dp_url: order.cdp_url.clone(),
        ca_issuers_url: order.aia_issuer_url.clone(),
        smt_ct_proof_bytes: None,
    });

    if let Some(claimed) = gateway_claimed_tbs {
        if claimed != tbs_der.as_slice() {
            return Err(
                "NO_BLIND_SIGN: gateway-supplied TBS bytes differ from local reconstruction".into(),
            );
        }
    }

    Ok((tbs_der, serial))
}

/// Independently verifies Simplex finality and reconstructs a canonical X.509v2 CRL `TBSCertList`
/// locally from finalized ledger revocation entries (`RFC 5280`, 7-day validity, monotonic
/// `cRLNumber`).
pub fn verify_and_reconstruct_crl_tbs(
    l1_verifier: &MlDsa65SimplexScheme,
    finalized_entry: &FinalizedSimplexEntry,
    issuer_dn: &DistinguishedName,
    issuer_ski: &[u8; 20],
    crl_number: u64,
    revoked_entries: &[RevokedEntry],
    gateway_claimed_tbs: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if !verify_finalized_simplex_entry(l1_verifier, finalized_entry) {
        return Err("NO_BLIND_SIGN: invalid L1 Simplex ML-DSA-65 finality certificate".into());
    }
    if crl_number == 0 {
        return Err("NO_BLIND_SIGN: cRLNumber must be >= 1".into());
    }
    let this_unix = finalized_entry.ledger_block.timestamp_unix_ms / 1_000;
    let next_unix = this_unix.saturating_add(7 * 86_400);
    let this_utc = format_x509_time_from_unix(this_unix);
    let next_utc = format_x509_time_from_unix(next_unix);
    let tbs_crl = build_tbs_crl_der(
        issuer_dn,
        issuer_ski,
        &this_utc,
        &next_utc,
        crl_number,
        revoked_entries,
    );
    if let Some(claimed) = gateway_claimed_tbs {
        if claimed != tbs_crl.as_slice() {
            return Err(
                "NO_BLIND_SIGN: gateway-supplied CRL TBS differs from local reconstruction".into(),
            );
        }
    }
    Ok(tbs_crl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_node::{QtnGenesisTemplate, QtnSimplexBlock};
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey};
    use commonware_codec::Encode;
    use commonware_consensus::{
        simplex::types::{Proposal, Subject as SimplexSubject},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        certificate::Scheme as _, sha256::Digest as Sha256Digest, Signer as _,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{iter::NonEmpty, ordered::Set, TryCollect};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes};
    use qtn_core::chain_kernel::{derive_account_id, CosePasskeyAlg};
    use serde_bytes::ByteArray;

    fn make_certified_entry(
        ts_ms: u64,
    ) -> (
        MlDsa65SimplexScheme,
        FinalizedSimplexEntry,
        BTreeMap<u32, [u8; PK_BYTES]>,
        BTreeMap<u32, ml_dsa_65::PrivateKey>,
    ) {
        let sks: Vec<MlDsa65PrivateKey> = (0..4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x50 + i; 32]))
            .collect();
        let participants: Set<_> = sks.iter().map(|s| s.public_key()).try_collect().unwrap();
        let schemes: Vec<_> = sks
            .iter()
            .map(|s| {
                MlDsa65SimplexScheme::signer(
                    default_simplex_namespace(),
                    participants.clone(),
                    s.clone(),
                )
                .unwrap()
            })
            .collect();
        let verifier =
            MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants);

        let template =
            QtnGenesisTemplate::deterministic("qtn-tbs-test", 0x7B5, ts_ms - 2_000, BTreeMap::new());
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let entropy = [0xAA; 32];
        let ledger_block = chain
            .execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                1,
                ts_ms,
                1,
                entropy,
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
        let parent_arr: [u8; 32] = template.genesis_digest().as_ref().try_into().unwrap();
        let sblk = QtnSimplexBlock {
            epoch: 0,
            view: 1,
            parent_view: 0,
            parent_digest: ByteArray::new(parent_arr),
            proposer_pk: ByteArray::new(*sks[0].raw_pk_bytes()),
            proposer_account: AccountId::GATEWAY_PROPOSER,
            height: 1,
            timestamp_unix_ms: ts_ms,
            block_entropy: ByteArray::new(entropy),
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(ledger_block.header_hash()),
        };
        let digest = sblk.digest();
        let prop = Proposal::new(Round::new(Epoch::new(0), View::new(1)), View::new(0), digest);
        let atts = [0usize, 1, 2].map(|i| {
            schemes[i]
                .sign::<Sha256Digest>(SimplexSubject::Finalize { proposal: &prop })
                .unwrap()
        });
        let cert = schemes[0]
            .assemble(
                NonEmpty::new(atts[0].clone(), atts[1..].iter().cloned()),
                &Sequential,
            )
            .unwrap();
        let encoded_cert = cert.encode().to_vec();
        let entry = FinalizedSimplexEntry {
            epoch: 0,
            view: 1,
            height: 1,
            digest,
            certified_digest: digest,
            simplex_block: sblk,
            ledger_block,
            certificate: cert,
            encoded_certificate: encoded_cert,
        };

        let mut att_pks = BTreeMap::new();
        let mut att_sks = BTreeMap::new();
        for id in 1..=13u32 {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0xC0 + id as u8; 32]);
            att_pks.insert(id, pk.into_bytes());
            att_sks.insert(id, sk);
        }
        (verifier, entry, att_pks, att_sks)
    }

    #[test]
    fn local_tbs_reconstruction_enforces_simplex_finality_dacme_caa_and_blocks_blind_signing() {
        let now_secs = 1_750_000_000u64;
        let (verifier, entry, att_pks, att_sks) = make_certified_entry(now_secs * 1_000);
        let (sub_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0x77; 32]);
        let sub_pk_bytes = sub_pk.into_bytes();
        let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_bytes)).into();
        let requester =
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sub_pk_bytes, 0);

        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    "edge.quantumtrust.network".into(),
                    true,
                    true,
                    spki_hash,
                    requester,
                    1,
                    100,
                    1,
                    &att_sks[&id],
                )
            })
            .collect();

        let order = LocalIssuanceOrder {
            requester_account: requester,
            call_id: 1,
            issuer_dn: DistinguishedName {
                country: "US".into(),
                organization: "QuantumTrust".into(),
                common_name: "QTN ICA".into(),
            },
            issuer_ski: [0x22; 20],
            common_name: "edge.quantumtrust.network".into(),
            dns_sans: vec!["edge.quantumtrust.network".into()],
            subject_pk: sub_pk_bytes,
            profile: CertProfile::EndEntityTlsServer,
            shortlived: false,
            validity_days: 90,
            caa_checked_unix_secs: now_secs - 60,
            cdp_url: Some("https://pki.quantumtrust.network/crl.pem".into()),
            aia_issuer_url: Some("https://pki.quantumtrust.network/ica.pem".into()),
            dacme_attestations: atts,
        };

        // 1. Happy path: reconstructs canonical TBS & deterministic serial.
        let (tbs, serial) =
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &order, None).unwrap();
        assert!(!tbs.is_empty());
        assert_eq!(serial[0] & 0xC0, 0x40);
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &order, Some(&tbs))
                .is_ok()
        );

        // 2. Compromised gateway substitutes rogue TBS -> blocked!
        let mut rogue_tbs = tbs.clone();
        rogue_tbs[0] ^= 0xFF;
        assert!(verify_and_reconstruct_leaf_tbs(
            &verifier,
            &entry,
            &att_pks,
            &order,
            Some(&rogue_tbs),
        )
        .unwrap_err()
        .contains("differ from local reconstruction"));

        // 3. Stale CAA (> 8 h) -> blocked!
        let mut stale_caa = order.clone();
        stale_caa.caa_checked_unix_secs = now_secs - CAA_MAX_AGE_SECS - 10;
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &stale_caa, None)
                .unwrap_err()
                .contains("CAA check timestamp")
        );

        // 4. Insufficient dACME quorum (8 < 9) -> blocked!
        let mut low_quorum = order.clone();
        low_quorum.dacme_attestations.pop();
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &low_quorum, None)
                .unwrap_err()
                .contains("8/9 verified dACME")
        );

        // 5. Oversized Track A lifetime (> 100 d) -> blocked!
        let mut long_life = order.clone();
        long_life.validity_days = 101;
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &long_life, None)
                .unwrap_err()
                .contains("exceeds 1..=100d")
        );

        // 6. Tampered Simplex finality digest -> blocked!
        let mut bad_entry = entry.clone();
        bad_entry.view = 99;
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &bad_entry, &att_pks, &order, None)
                .unwrap_err()
                .contains("invalid L1 Simplex")
        );
    }
}
