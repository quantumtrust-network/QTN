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

use crate::consensus_node::{verify_finalized_ancestry, FinalizedSimplexEntry, QtnSimplexBlock};
use crate::mldsa_scheme::MlDsa65SimplexScheme;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::bft_quorum,
    p2p_node::is_safe_acme_dns_identifier,
    pki_chain::DAcmeReplicaAttestation,
    ring::PK_BYTES,
    x509::{encode_spki_ml_dsa_65, CertProfile, DistinguishedName},
};
use sha2::{Digest as Sha2Digest, Sha256};

use std::collections::{BTreeMap, BTreeSet};

/// RFC 8659 / CA/B BR maximum CAA check freshness window (`8 hours = 28,800 s`).
pub use qtn_core::pki_chain::CAA_MAX_AGE_SECS;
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
    pub uri_sans: Vec<String>,
    pub email_sans: Vec<String>,
    pub subject_pk: [u8; PK_BYTES],
    pub profile: CertProfile,
    pub shortlived: bool,
    pub validity_days: u64,
    pub caa_checked_unix_secs: u64,
    pub cdp_url: Option<String>,
    pub aia_issuer_url: Option<String>,
    pub dacme_attestations: Vec<DAcmeReplicaAttestation>,
}

/// Policy checks alone are never an execution authorization.
fn validate_leaf_policy(
    block_unix_secs: u64,
    block_height: u64,
    dacme_attestor_pks: &BTreeMap<u32, [u8; PK_BYTES]>,
    order: &LocalIssuanceOrder,
) -> Result<(), String> {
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

    let required = qtn_core::orders::required_domains(
        order.profile,
        &order.dns_sans,
        &order.email_sans,
        &order.uri_sans,
    )?;
    if required.is_empty() {
        return if order.dacme_attestations.is_empty() {
            Ok(())
        } else {
            Err("unexpected DNS evidence".into())
        };
    }
    for san in &required {
        if !is_safe_acme_dns_identifier(san) {
            return Err(format!("NO_BLIND_SIGN: unsafe DNS SAN '{san}'"));
        }
    }

    // 4. Verify RFC 8659 CAA freshness against finalized block timestamp (<= 8 hours).
    if order.caa_checked_unix_secs > block_unix_secs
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

    let mut per_san_attestors: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for san in &required {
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
        if !att.is_fresh_at(block_height) || att.caa_valid_through(block_unix_secs).is_none() {
            continue;
        }
        if let Some(set) = per_san_attestors.get_mut(att.domain.to_ascii_lowercase().as_str()) {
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

    Ok(())
}

/// Use only the attestors pinned in the signed genesis and the evidence
/// committed by this order. Domain control and CAA must both still be valid.
pub(crate) fn verify_order_policy(
    call: &qtn_core::chain_kernel::QueuedThresholdSyscall,
    spec: &qtn_core::orders::AuthorizedOrderSpec,
    height: u64,
    now: u64,
    keys: &BTreeMap<u32, [u8; PK_BYTES]>,
    attestations: &[DAcmeReplicaAttestation],
) -> Result<(), String> {
    let order = LocalIssuanceOrder {
        requester_account: call.caller_account(),
        call_id: call.call_id(),
        issuer_dn: DistinguishedName {
            country: spec.issuer_country.clone(),
            organization: spec.issuer_org.clone(),
            common_name: spec.issuer_cn.clone(),
        },
        issuer_ski: *spec.issuer_ski,
        common_name: spec.common_name.clone(),
        dns_sans: spec.dns_sans.clone(),
        uri_sans: spec.uri_sans.clone(),
        email_sans: spec.email_sans.clone(),
        subject_pk: *spec.subject_pk,
        profile: spec.profile,
        shortlived: spec.validity_days == 7,
        validity_days: spec.validity_days,
        caa_checked_unix_secs: spec
            .caa_valid_through_secs
            .checked_sub(CAA_MAX_AGE_SECS)
            .ok_or("invalid CAA deadline")?,
        cdp_url: Some(spec.cdp.clone()),
        aia_issuer_url: Some(spec.aia.clone()),
        dacme_attestations: attestations.to_vec(),
    };
    validate_leaf_policy(now, height, keys, &order)
}

/// The proof-bearing authorization is consumed. An empty certified block with
/// an externally supplied order cannot authorize a signature.
pub fn verify_and_reconstruct_leaf_tbs(
    l1_verifier: &MlDsa65SimplexScheme,
    finalized_entry: &FinalizedSimplexEntry,
    dacme_attestor_pks: &BTreeMap<u32, [u8; PK_BYTES]>,
    order: &LocalIssuanceOrder,
    authorized: Option<crate::authorization::VerifiedOrder>,
    gateway_claimed_tbs: Option<&[u8]>,
) -> Result<(Vec<u8>, [u8; 16]), String> {
    verify_and_reconstruct_leaf_with_ancestry(
        l1_verifier,
        finalized_entry,
        &[],
        dacme_attestor_pks,
        order,
        authorized,
        gateway_claimed_tbs,
    )
}

/// A certified descendant may finalize an earlier issuance block.
pub fn verify_and_reconstruct_leaf_with_ancestry(
    l1_verifier: &MlDsa65SimplexScheme,
    finalized_entry: &FinalizedSimplexEntry,
    suffix: &[QtnSimplexBlock],
    dacme_attestor_pks: &BTreeMap<u32, [u8; PK_BYTES]>,
    order: &LocalIssuanceOrder,
    authorized: Option<crate::authorization::VerifiedOrder>,
    gateway_claimed_tbs: Option<&[u8]>,
) -> Result<(Vec<u8>, [u8; 16]), String> {
    if suffix.len() > 32 || !verify_finalized_ancestry(l1_verifier, finalized_entry, suffix) {
        return Err("NO_BLIND_SIGN: invalid L1 Simplex ML-DSA-65 finality certificate".into());
    }
    validate_leaf_policy(
        finalized_entry.ledger_block.timestamp_unix_ms / 1000,
        finalized_entry.height,
        dacme_attestor_pks,
        order,
    )?;
    let verified = authorized.ok_or("NO_BLIND_SIGN: current order proof required")?;
    if verified.head() != crate::consensus_node::digest_bytes(&finalized_entry.digest) {
        return Err("NO_BLIND_SIGN: head mismatch".into());
    }
    let call = verified.into_call()?;
    let e = call.execution().ok_or("unapproved order")?;
    let spec = e.spec.as_ref().ok_or("not a leaf order")?;
    if call.call_id() != order.call_id
        || call.caller_account() != order.requester_account
        || *spec.subject_pk != order.subject_pk
        || spec.common_name != order.common_name
        || spec.dns_sans != order.dns_sans
        || spec.issuer_country != order.issuer_dn.country
        || spec.issuer_org != order.issuer_dn.organization
        || spec.issuer_cn != order.issuer_dn.common_name
        || *spec.issuer_ski != order.issuer_ski
        || spec.validity_days != order.validity_days
        || order.shortlived != (spec.validity_days == 7)
        || spec.profile != order.profile
        || spec.uri_sans != order.uri_sans
        || spec.email_sans != order.email_sans
        || order.cdp_url.as_ref() != Some(&spec.cdp)
        || order.aia_issuer_url.as_ref() != Some(&spec.aia)
        || *spec.authorization_digest
            != qtn_core::pki_chain::compute_dacme_evidence_digest(&order.dacme_attestations)?
    {
        return Err("NO_BLIND_SIGN: mismatched authorization".into());
    }
    let tbs = qtn_core::orders::build_canonical_order_tbs_v2(&e.context, spec)?;
    if gateway_claimed_tbs.is_some_and(|claimed| claimed != tbs) {
        return Err("NO_BLIND_SIGN: TBS mismatch".into());
    }
    Ok((
        tbs,
        spec.registration
            .serial_bytes
            .as_ref()
            .try_into()
            .map_err(|_| "bad serial")?,
    ))
}

/// Validates complete, serial-ordered revocations against a proven pending
/// CRL. A different list, issuer or number changes the committed digest.
pub fn verify_and_reconstruct_crl_tbs(
    authorization: crate::authorization::VerifiedOrder,
    revocations: &[qtn_core::x509::RevokedEntry],
) -> Result<Vec<u8>, String> {
    let call = authorization.into_call()?;
    call.execution()
        .and_then(|e| e.crl.as_ref())
        .ok_or("missing CRL authorization")?
        .reconstruct(revocations)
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
        let verifier = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants);

        let template = QtnGenesisTemplate::deterministic(
            "qtn-tbs-test",
            0x7B5,
            ts_ms - 2_000,
            BTreeMap::new(),
        );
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
            block_entropy: ByteArray::new(ledger_block.block_entropy),
            system_ops: Vec::new(),
            txs: Vec::new(),
            expected_block_state_root: ByteArray::new(ledger_block.block_state_root),
            expected_header_hash: ByteArray::new(ledger_block.header_hash()),
            randao_reveal: ledger_block.pos_seal.randao_reveal,
            next_randao_commit: ledger_block.pos_seal.next_randao_commit,
            latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
            latest_strong_beacon_round: chain.latest_strong_beacon_round,
            settled_strong_beacon: None,
            chain_id: chain.chain_id.clone(),
            header: None,
            canonical_sys_ops: Vec::new(),
            canonical_txs: Vec::new(),
            detached_witnesses: None,
        };
        let digest = sblk.digest();
        let prop = Proposal::new(
            Round::new(Epoch::new(0), View::new(1)),
            View::new(0),
            digest,
        );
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
        let requester = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sub_pk_bytes, 0);

        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound_at(
                    id,
                    "edge.quantumtrust.network".into(),
                    true,
                    true,
                    spki_hash,
                    requester,
                    1,
                    100,
                    1,
                    now_secs - 60,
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
            uri_sans: vec![],
            email_sans: vec![],
            subject_pk: sub_pk_bytes,
            profile: CertProfile::EndEntityTlsServer,
            shortlived: false,
            validity_days: 90,
            caa_checked_unix_secs: now_secs - 60,
            cdp_url: Some("https://pki.quantumtrust.network/crl.pem".into()),
            aia_issuer_url: Some("https://pki.quantumtrust.network/ica.pem".into()),
            dacme_attestations: atts,
        };

        validate_leaf_policy(now_secs, 1, &att_pks, &order).unwrap();
        use crate::finality_wire::FinalityPacket;
        let wire = FinalityPacket::encode(&entry).unwrap();
        let decoded = FinalityPacket::verify(&wire, &verifier, "qtn-tbs-test", 1, &[]).unwrap();
        assert_eq!(decoded.digest, entry.digest);
        assert!(FinalityPacket::verify(&wire, &verifier, "other-chain", 1, &[]).is_err());
        assert!(FinalityPacket::verify(&wire, &verifier, "qtn-tbs-test", 2, &[]).is_err());
        let mut tampered = order.clone();
        tampered.dacme_attestations[0].caa_checked_unix_secs += 1;
        assert!(validate_leaf_policy(now_secs, 1, &att_pks, &tampered).is_err());
        let end = now_secs - 60 + CAA_MAX_AGE_SECS;
        validate_leaf_policy(end, 1, &att_pks, &order).unwrap();
        // A caller-provided fresh timestamp cannot extend a signed observation.
        tampered = order.clone();
        tampered.caa_checked_unix_secs = end;
        assert!(validate_leaf_policy(end + 1, 1, &att_pks, &tampered).is_err());
        assert!(
            verify_and_reconstruct_leaf_tbs(&verifier, &entry, &att_pks, &order, None, None)
                .unwrap_err()
                .contains("current order proof")
        );
        let mut substituted = entry.clone();
        substituted.ledger_block.block_entropy[0] ^= 1;
        assert!(!verify_finalized_ancestry(&verifier, &substituted, &[]));
        let mut wrong_root = entry.clone();
        wrong_root.ledger_block.state_root[0] ^= 1;
        assert!(!verify_finalized_ancestry(&verifier, &wrong_root, &[]));

        // 3. Stale CAA (> 8 h) -> blocked!
        let mut stale_caa = order.clone();
        stale_caa.caa_checked_unix_secs = now_secs - CAA_MAX_AGE_SECS - 10;
        assert!(verify_and_reconstruct_leaf_tbs(
            &verifier, &entry, &att_pks, &stale_caa, None, None
        )
        .unwrap_err()
        .contains("CAA check timestamp"));

        // 4. Insufficient dACME quorum (8 < 9) -> blocked!
        let mut low_quorum = order.clone();
        low_quorum.dacme_attestations.pop();
        assert!(verify_and_reconstruct_leaf_tbs(
            &verifier,
            &entry,
            &att_pks,
            &low_quorum,
            None,
            None
        )
        .unwrap_err()
        .contains("8/9 verified dACME"));

        // 5. Oversized Track A lifetime (> 100 d) -> blocked!
        let mut long_life = order.clone();
        long_life.validity_days = 101;
        assert!(verify_and_reconstruct_leaf_tbs(
            &verifier, &entry, &att_pks, &long_life, None, None
        )
        .unwrap_err()
        .contains("exceeds 1..=100d"));

        // 6. Tampered Simplex finality digest -> blocked!
        let mut bad_entry = entry.clone();
        bad_entry.view = 99;
        assert!(verify_and_reconstruct_leaf_tbs(
            &verifier, &bad_entry, &att_pks, &order, None, None
        )
        .unwrap_err()
        .contains("invalid L1 Simplex"));
    }
}
