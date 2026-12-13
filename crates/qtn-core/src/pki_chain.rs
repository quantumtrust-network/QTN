//! QuantumTrust Network PKI Blockchain State Machine (v0.3.0 Hardened).
//!
//! v0.3.0 security & compliance fixes:
//! - Validates **EVERY DNS SAN** (not just `dns_sans.first()`) against `>= threshold` distinct
//!   validator attestations.
//! - Supports cryptographic `ML-DSA-65` signatures on `DAcmeReplicaAttestation` (`validator_auth_pks`).
//! - Enforces 90-day leaf validity (`<= 100 days` Chrome March 2027 cap) and pure `serverAuth` EKU.
//! - Uses 126-bit CSPRNG random serials (`generate_random_serial_16`) per CA/B BR §7.1.
//! - Commits `expires_at_height` inside every `CtCertRecord` leaf.
//! - Preserves each revoked certificate's original RFC 5280 `revocationDate` on CRL regeneration.

use crate::account_id::AccountId;
use crate::csr::verify_and_extract_x509_cert_serial_and_pk;
use crate::dkg::{run_distributed_keygen, PqKeyTranscript, ReplicaState};
use crate::mtc_cqrp::DEFAULT_LEAF_VALIDITY_BLOCKS;
use crate::ring::{hedged_rng, subseed_rng, PK_BYTES, SIG_BYTES};
use crate::shamir::{validate_signer_set, NodeId};
use crate::signer::{
    evaluate_single_slot_shares, replica_create_single_slot_share, ThresholdSignError,
};
use crate::smt_ct::{
    cert_smt_key, CertLifecycleStatus, CompressedSmtProof, CtCertRecord, Hash256,
    SparseMerklePkiTree,
};
use crate::stash::{NonceSamplingMode, PqPreSignatureStash, PRESIG_BUNDLE_SLOTS_V3};
use crate::time_util::{
    leaf_validity_window, x509_offset_days_utc, DEFAULT_LEAF_VALIDITY_DAYS,
};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, compute_ski_20, encode_spki_ml_dsa_65, generate_random_serial_16,
    CertProfile, DistinguishedName, RevokedEntry, TbsCertParams,
};
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

pub const DEFAULT_PUBLIC_CRL_URL: &str = "https://pki.quantumtrust.network/crl.pem";
/// CRL issued by the ROOT CA (lists revoked CA certificates); the ICA certificate's CDP points
/// here, so the intermediate itself can be revoked (an ICA can not revoke itself in its own CRL).
pub const DEFAULT_PUBLIC_ROOT_CRL_URL: &str = "https://pki.quantumtrust.network/root-crl.pem";
pub const DEFAULT_PUBLIC_ICA_URL: &str = "https://pki.quantumtrust.network/ica.pem";

const DACME_ATT_CTX: &[u8] = b"qtn-dacme-chain-attest-v3";

/// Maximum validity window of a `dACME` validator attestation (`14,400` 2 s slots = 8 hours,
/// aligned with the CA/B BR §3.2.2.8 CAA reuse limit).
pub const DACME_ATTESTATION_MAX_TTL_BLOCKS: u64 = 14_400;
pub const CAA_MAX_AGE_SECS: u64 = 8 * 3_600;

/// Multi-vantage `dACME` domain validation attestation signed by validator `validator_id`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DAcmeReplicaAttestation {
    #[cbor(key = 1)]
    pub validator_id: NodeId,
    #[cbor(key = 2)]
    pub domain: String,
    #[cbor(key = 3)]
    pub caa_authorized: bool,
    #[cbor(key = 4)]
    pub challenge_verified: bool,
    #[cbor(key = 5)]
    pub spki_sha256: ByteArray<32>,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
    /// Chain height at which the validator observed fresh domain control.
    #[cbor(key = 7)]
    #[serde(default)]
    pub issued_at_height: u64,
    /// Last chain height at which this attestation may be redeemed on-chain.
    #[cbor(key = 8)]
    #[serde(default)]
    pub expires_at_height: u64,
    /// On-chain account authorized to redeem this attestation (mandatory on `QuantumTrustChain`).
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_account: Option<AccountId>,
    /// Unique per-request nonce preventing identical attestation digests across renewals.
    #[cbor(key = 10)]
    #[serde(default)]
    pub nonce: u64,
    #[cbor(key = 11)]
    pub caa_checked_unix_secs: u64,
}

impl DAcmeReplicaAttestation {
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(144);
        buf.extend_from_slice(b"QTN-DACME-CHAIN-V21|");
        buf.extend_from_slice(&self.validator_id.to_be_bytes());
        buf.extend_from_slice(&(self.domain.len() as u32).to_be_bytes());
        buf.extend_from_slice(self.domain.as_bytes());
        buf.push(u8::from(self.caa_authorized));
        buf.push(u8::from(self.challenge_verified));
        buf.extend_from_slice(&*self.spki_sha256);
        buf.extend_from_slice(&self.issued_at_height.to_be_bytes());
        buf.extend_from_slice(&self.expires_at_height.to_be_bytes());
        match self.requester_account {
            Some(acct) => {
                buf.push(1);
                buf.extend_from_slice(acct.as_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf.extend_from_slice(&self.caa_checked_unix_secs.to_be_bytes());
        buf
    }

    /// Unique replay-protection digest (`SHA3-256("QTN-DACME-DIGEST-V21|" || canonical_message)`).
    pub fn digest(&self) -> Hash256 {
        let mut h = <sha3::Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-DACME-DIGEST-V21|");
        sha3::Digest::update(&mut h, self.canonical_message());
        sha3::Digest::finalize(h).into()
    }

    /// Returns `true` if the attestation's `[issued_at_height, expires_at_height]` window covers
    /// `at_height` and stays within [`DACME_ATTESTATION_MAX_TTL_BLOCKS`].
    pub fn is_fresh_at(&self, at_height: u64) -> bool {
        self.issued_at_height <= at_height
            && at_height <= self.expires_at_height
            && self.expires_at_height.saturating_sub(self.issued_at_height)
                <= DACME_ATTESTATION_MAX_TTL_BLOCKS
    }

    pub fn caa_valid_through(&self, now: u64) -> Option<u64> {
        let checked = self.caa_checked_unix_secs;
        let expires = checked.checked_add(CAA_MAX_AGE_SECS)?;
        (self.caa_authorized && checked != 0 && checked <= now && now <= expires).then_some(expires)
    }

    /// Signs a fresh, account-bound, single-use `dACME` attestation for on-chain redemption.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_bound(
        validator_id: NodeId,
        domain: String,
        caa_authorized: bool,
        challenge_verified: bool,
        spki_sha256: Hash256,
        requester_account: AccountId,
        issued_at_height: u64,
        expires_at_height: u64,
        nonce: u64,
        validator_sk: &ml_dsa_65::PrivateKey,
    ) -> Self {
        Self::sign_bound_at(
            validator_id,
            domain,
            caa_authorized,
            challenge_verified,
            spki_sha256,
            requester_account,
            issued_at_height,
            expires_at_height,
            nonce,
            0,
            validator_sk,
        )
    }

    /// Signed-genesis orders require the actual time of the CAA observation.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_bound_at(
        validator_id: NodeId,
        domain: String,
        caa_authorized: bool,
        challenge_verified: bool,
        spki_sha256: Hash256,
        requester_account: AccountId,
        issued_at_height: u64,
        expires_at_height: u64,
        nonce: u64,
        caa_checked_unix_secs: u64,
        validator_sk: &ml_dsa_65::PrivateKey,
    ) -> Self {
        let mut att = Self {
            validator_id,
            domain: domain.to_lowercase(),
            caa_authorized,
            challenge_verified,
            spki_sha256: ByteArray::new(spki_sha256),
            signature: ByteBuf::new(),
            issued_at_height,
            expires_at_height,
            requester_account: Some(requester_account),
            nonce,
            caa_checked_unix_secs,
        };
        let msg = att.canonical_message();
        att.signature = ByteBuf::from(
            validator_sk
                .try_sign(&msg, DACME_ATT_CTX)
                .expect("ML-DSA-65 dACME sign")
                .to_vec(),
        );
        att
    }

    /// Signs an account-unbound attestation for standalone `QuantumTrustPkiBlockchain` checks
    /// (`QuantumTrustChain` requires [`Self::sign_bound`] with an explicit requester account).
    pub fn sign_new(
        validator_id: NodeId,
        domain: String,
        caa_authorized: bool,
        challenge_verified: bool,
        spki_sha256: Hash256,
        validator_sk: &ml_dsa_65::PrivateKey,
    ) -> Self {
        let mut att = Self {
            validator_id,
            domain: domain.to_lowercase(),
            caa_authorized,
            challenge_verified,
            spki_sha256: ByteArray::new(spki_sha256),
            signature: ByteBuf::new(),
            issued_at_height: 0,
            expires_at_height: DACME_ATTESTATION_MAX_TTL_BLOCKS,
            requester_account: None,
            nonce: 0,
            caa_checked_unix_secs: 0,
        };
        let msg = att.canonical_message();
        att.signature = ByteBuf::from(
            validator_sk
                .try_sign(&msg, DACME_ATT_CTX)
                .expect("ML-DSA-65 dACME sign")
                .to_vec(),
        );
        att
    }

    pub fn verify(&self, validator_pk_bytes: &[u8; PK_BYTES]) -> bool {
        let Ok(sig_arr): Result<[u8; SIG_BYTES], _> = self.signature.as_ref().try_into() else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*validator_pk_bytes) else {
            return false;
        };
        pk.verify(&self.canonical_message(), &sig_arr, DACME_ATT_CTX)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PkiBlockHeader {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub smt_ct_state_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub active_certs: usize,
    #[cbor(key = 4)]
    pub revoked_certs: usize,
}

#[derive(Clone, Debug)]
pub struct IssuedPkiCertificate {
    pub serial_be: Vec<u8>,
    pub subject_dn: String,
    pub cert_der: Vec<u8>,
    pub smt_key: Hash256,
    pub smt_proof: CompressedSmtProof,
    pub logged_at_height: u64,
    pub expires_at_height: u64,
    pub winning_bundle_slot: usize,
}

/// Width (number of parallel nonce slots) of every pre-signature bundle.
pub const PRESIG_BUNDLE_WIDTH: usize = 18;
/// Upper bound on pre-signature bundles consumed by ONE signing request before giving up.
/// With `B = 18` slots the per-bundle all-reject probability is `~2%` (`ML-DSA-65` needs `~5.1`
/// attempts per signature), so exhausting 32 bundles (`~10^-55`) only happens under a
/// fault/attack — never loop forever while holding locks.
pub const MAX_THRESHOLD_SIGN_ATTEMPTS: usize = 32;

/// In-process trusted-dealer threshold CA committee (devnet Root CA and simulations).
///
/// > **Trust model**: this struct holds EVERY replica share plus the dealer-side nonce generator in
/// > a single process. It demonstrates the threshold signing math only; it does NOT provide
/// > threshold security against compromise of the hosting process.
pub struct ThresholdCaCommittee {
    pub name: String,
    pub transcript: PqKeyTranscript,
    pub replicas: BTreeMap<NodeId, ReplicaState>,
    pub validator_auth_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    pub validator_auth_sks: BTreeMap<NodeId, [u8; ml_dsa_65::SK_LEN]>,
    next_bundle_id: u64,
    pub dn: DistinguishedName,
    pub ski: [u8; 20],
    /// Long-term secret mixed into every hedged nonce stream ([`hedged_rng`]).
    nonce_secret: [u8; 32],
}

impl Drop for ThresholdCaCommittee {
    fn drop(&mut self) {
        self.nonce_secret.zeroize();
        for sk in self.validator_auth_sks.values_mut() {
            sk.zeroize();
        }
    }
}

impl ThresholdCaCommittee {
    pub fn bootstrap<R: Rng>(
        name: &str,
        threshold: usize,
        num_parties: usize,
        dn: DistinguishedName,
        rng: &mut R,
    ) -> Self {
        let (transcript, replicas) = run_distributed_keygen(name, threshold, num_parties, rng);
        let ski = compute_ski_20(&transcript.pk_bytes);

        let mut validator_auth_pks = BTreeMap::new();
        let mut validator_auth_sks = BTreeMap::new();
        for id in 1..=(num_parties as u32) {
            let mut seed = [0u8; 32];
            rng.fill(&mut seed);
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            seed.zeroize();
            validator_auth_pks.insert(id, pk.into_bytes());
            validator_auth_sks.insert(id, sk.into_bytes());
        }
        let mut nonce_secret = [0u8; 32];
        rng.fill(&mut nonce_secret);

        Self {
            name: name.to_string(),
            transcript,
            replicas,
            validator_auth_pks,
            validator_auth_sks,
            next_bundle_id: 1,
            dn,
            ski,
            nonce_secret,
        }
    }

    /// Advances the local next pre-signature bundle counter monotonically.
    pub fn set_next_bundle_id(&mut self, next: u64) {
        self.next_bundle_id = next.max(1);
    }

    /// Helper for local tests/simulations: signs a verified dACME attestation as validator `id`.
    pub fn sign_dacme_attestation(
        &self,
        validator_id: NodeId,
        domain: &str,
        spki_sha256: Hash256,
    ) -> DAcmeReplicaAttestation {
        let sk_bytes = self.validator_auth_sks[&validator_id];
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_bytes).expect("valid validator sk");
        DAcmeReplicaAttestation::sign_new(
            validator_id,
            domain.to_string(),
            true,
            true,
            spki_sha256,
            &sk,
        )
    }

    /// Executes an in-process threshold `ML-DSA-65` signature over `msg` with context `ctx`.
    ///
    /// - Pre-signature nonces are ALWAYS drawn from a fresh [`hedged_rng`] (OS entropy mixed with
    ///   the committee secret) — never from a caller-supplied or deterministic stream.
    /// - Retries on FIPS 204 rejection are bounded by [`MAX_THRESHOLD_SIGN_ATTEMPTS`].
    /// - Any identifiable-abort / input error aborts immediately (never retried).
    pub fn threshold_sign(
        &mut self,
        signer_set: &[NodeId],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        if ctx.len() > 255
            || self.transcript.threshold < 2
            || signer_set.len() != self.transcript.threshold
        {
            return Err("invalid threshold signing inputs".into());
        }
        validate_signer_set(signer_set, self.transcript.threshold)?;
        if let Some(missing) = signer_set.iter().find(|id| !self.replicas.contains_key(id)) {
            return Err(format!("signer {} is not a member of committee {}", missing, self.name));
        }
        let min_dealers = (self.transcript.num_parties - self.transcript.threshold) + 1;
        let mut nonce_rng = hedged_rng(&format!("{}/presig-nonce", self.name), &self.nonce_secret);
        for _ in 0..MAX_THRESHOLD_SIGN_ATTEMPTS {
            let bid = self.next_bundle_id;
            self.next_bundle_id = self
                .next_bundle_id
                .checked_add(1)
                .ok_or("bundle_id overflow")?;
            let (pub_b, nonces_b) = PqPreSignatureStash::generate_bundle_with_id(
                bid,
                &self.transcript,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum {
                    num_dealers: min_dealers,
                },
                &mut nonce_rng,
            );
            for slot in 0..pub_b.bundle_width {
                let shares: Vec<_> = signer_set
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &self.transcript,
                            &self.replicas[&id],
                            &pub_b,
                            &nonces_b[&id],
                            signer_set,
                            slot,
                            msg,
                            ctx,
                        )
                    })
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("THRESHOLD_SIGN_ABORTED ({}): {:?}", self.name, e))?;
                match evaluate_single_slot_shares(
                    &self.transcript,
                    &pub_b,
                    signer_set,
                    slot,
                    &shares,
                    None,
                    Some(&self.replicas),
                    Some(&nonces_b),
                    msg,
                    ctx,
                ) {
                    Ok(Some(done)) => return Ok((done.signature, done.winning_slot)),
                    Ok(None) => continue,
                    Err(ThresholdSignError::AllSlotsRejected { .. }) => break,
                    Err(e) => return Err(format!("THRESHOLD_SIGN_ABORTED ({}): {:?}", self.name, e)),
                }
            }
        }
        Err(format!(
            "THRESHOLD_SIGN_EXHAUSTED ({}): no accepted slot after {} pre-signature bundles",
            self.name, MAX_THRESHOLD_SIGN_ATTEMPTS
        ))
    }

    /// Threshold `ML-DSA-65` signature over an X.509 `TBSCertificate`/`TBSCertList`
    /// (RFC 9881 mandatory empty context `ctx = b""`).
    pub fn threshold_sign_x509_tbs(
        &mut self,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.threshold_sign(signer_set, tbs_der, b"")
    }
}

/// Root and Issuing CA certificates produced by the one-time genesis signing ceremony.
/// Persisted next to the genesis seed (`devnet_keys.cbor`) so restarts NEVER re-run the ceremony.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisCertificates {
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
}

/// Dual-root governance track distinguishing public WebPKI compliance from sovereign native PKI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RootTrack {
    /// Track A: Public Chrome CQRP / CCADB compliance root (HSM-backed cosigning + IETF PLANTS MTC).
    PublicCqrpCompliant,
    /// Track B: Native sovereign root (immediate revenue: AI Agents, mTLS, `dMsg`, Web3).
    SovereignNative,
}

pub struct QuantumTrustPkiBlockchain {
    pub height: u64,
    pub smt_ct: SparseMerklePkiTree,
    pub blocks: Vec<PkiBlockHeader>,
    /// Heap-allocated (large lattice transcripts) to keep stack usage small.
    pub root_ca: Box<ThresholdCaCommittee>,
    pub ica_apac: Box<ThresholdCaCommittee>,
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
}

impl QuantumTrustPkiBlockchain {
    /// Fresh genesis ceremony with a random master seed (simulations & unit tests).
    pub fn genesis<R: Rng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let out = Self::genesis_from_seed(&seed, None).expect("fresh genesis ceremony");
        seed.zeroize();
        out
    }

    pub(crate) fn genesis_dns() -> (DistinguishedName, DistinguishedName) {
        (
            DistinguishedName {
                country: "SG".to_string(),
                organization: "QuantumTrust Authority".to_string(),
                common_name: "QuantumTrust Root G1".to_string(),
            },
            DistinguishedName {
                country: "SG".to_string(),
                organization: "QuantumTrust Authority".to_string(),
                common_name: "QuantumTrust Issuing CA G1".to_string(),
            },
        )
    }

    /// Deterministically re-derives the `11-of-16` Root and `9-of-13` Issuing CA committees from
    /// independent sub-seeds of `master_seed`, then either:
    /// - **restores** `persisted` Root/ICA certificates (verifying both signatures and that their
    ///   SPKIs match the re-derived committee keys) WITHOUT running any signing ceremony, or
    /// - **runs** the one-time genesis signing ceremony with hedged (OS-entropy) nonces & serials.
    pub fn genesis_from_seed(
        master_seed: &[u8; 32],
        persisted: Option<&GenesisCertificates>,
    ) -> Result<Self, String> {
        let (root_dn, ica_dn) = Self::genesis_dns();
        let root_ca = Box::new(ThresholdCaCommittee::bootstrap(
            "root-ca-g1",
            11,
            16,
            root_dn,
            &mut subseed_rng(master_seed, "pki/root-ca-g1"),
        ));
        let ica_apac = Box::new(ThresholdCaCommittee::bootstrap(
            "ica-apac-g1",
            9,
            13,
            ica_dn,
            &mut subseed_rng(master_seed, "pki/ica-apac-g1"),
        ));
        match persisted {
            Some(certs) => Self::restore_genesis(root_ca, ica_apac, certs),
            None => Self::sign_genesis(root_ca, ica_apac),
        }
    }

    fn genesis_records(
        root_ca: &ThresholdCaCommittee,
        ica_apac: &ThresholdCaCommittee,
        root_serial: &[u8],
        ica_serial: &[u8],
    ) -> (CtCertRecord, Hash256, CtCertRecord, Hash256) {
        let root_spki_hash: Hash256 =
            Sha256::digest(encode_spki_ml_dsa_65(&root_ca.transcript.pk_bytes)).into();
        let root_rec = CtCertRecord {
            serial_bytes: ByteBuf::from(root_serial.to_vec()),
            subject_dn: root_ca.dn.display_dn(),
            spki_sha256: ByteArray::new(root_spki_hash),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 1 + 10 * 365 * 43_200,
            status: CertLifecycleStatus::Active,
        };
        let ica_spki_hash: Hash256 =
            Sha256::digest(encode_spki_ml_dsa_65(&ica_apac.transcript.pk_bytes)).into();
        let ica_rec = CtCertRecord {
            serial_bytes: ByteBuf::from(ica_serial.to_vec()),
            subject_dn: ica_apac.dn.display_dn(),
            spki_sha256: ByteArray::new(ica_spki_hash),
            logged_at_height: 2,
            updated_at_height: 2,
            expires_at_height: 2 + 5 * 365 * 43_200,
            status: CertLifecycleStatus::Active,
        };
        (
            root_rec,
            cert_smt_key(&root_ca.ski, root_serial),
            ica_rec,
            cert_smt_key(&root_ca.ski, ica_serial),
        )
    }

    fn header(height: u64, root: Hash256, active: usize) -> PkiBlockHeader {
        PkiBlockHeader {
            height,
            smt_ct_state_root: ByteArray::new(root),
            active_certs: active,
            revoked_certs: 0,
        }
    }

    /// Genesis ceremony:
    /// - Block #1: `11-of-16` Threshold Root CA self-signs Root X.509v3 Certificate & logs in CT tree.
    /// - Block #2: `11-of-16` Threshold Root CA signs `9-of-13` Issuing CA Certificate & logs in CT tree.
    fn sign_genesis(
        mut root_ca: Box<ThresholdCaCommittee>,
        ica_apac: Box<ThresholdCaCommittee>,
    ) -> Result<Self, String> {
        let mut smt_ct = SparseMerklePkiTree::new();
        let mut serial_rng = hedged_rng("pki/genesis-serials", &[]);
        let root_serial = generate_random_serial_16(&mut serial_rng);
        let ica_serial = generate_random_serial_16(&mut serial_rng);
        let (root_rec, root_smt_key, ica_rec, ica_smt_key) =
            Self::genesis_records(&root_ca, &ica_apac, &root_serial, &ica_serial);

        // --- Block #1: Root CA Genesis Certificate (10-year root) ---
        let root_state_1 = smt_ct.upsert_record(root_smt_key, root_rec, 1);
        let root_proof = smt_ct.generate_proof(&root_smt_key);
        let mut blocks = vec![Self::header(1, root_state_1, 1)];

        let ca_not_before = x509_offset_days_utc(-1);
        let root_not_after = x509_offset_days_utc(10 * 365);
        let ica_not_after = x509_offset_days_utc(5 * 365);

        let root_tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: root_serial,
            issuer: root_ca.dn.clone(),
            subject: root_ca.dn.clone(),
            not_before_utc: ca_not_before.clone(),
            not_after_utc: root_not_after,
            subject_pk: root_ca.transcript.pk_bytes,
            issuer_ski: root_ca.ski,
            profile: CertProfile::RootCa { path_len: 1 },
            dns_sans: vec![],
            email_sans: vec![],
            uri_sans: vec![],
            crl_dp_url: None,
            ca_issuers_url: None,
            smt_ct_proof_bytes: Some(root_proof.to_bytes()),
        });
        let root_quorum: Vec<NodeId> = (1..=root_ca.transcript.threshold as u32).collect();
        let (root_sig, _) = root_ca.threshold_sign_x509_tbs(&root_quorum, &root_tbs)?;
        let root_cert_der = assemble_x509_certificate_der(&root_tbs, &root_sig);

        // --- Block #2: Root CA Signs Intermediate CA Certificate (5-year ICA) ---
        let root_state_2 = smt_ct.upsert_record(ica_smt_key, ica_rec, 2);
        let ica_proof = smt_ct.generate_proof(&ica_smt_key);
        blocks.push(Self::header(2, root_state_2, 2));

        let ica_tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: ica_serial,
            issuer: root_ca.dn.clone(),
            subject: ica_apac.dn.clone(),
            not_before_utc: ca_not_before,
            not_after_utc: ica_not_after,
            subject_pk: ica_apac.transcript.pk_bytes,
            issuer_ski: root_ca.ski,
            profile: CertProfile::IntermediateCa { path_len: 0 },
            dns_sans: vec![],
            email_sans: vec![],
            uri_sans: vec![],
            crl_dp_url: Some(DEFAULT_PUBLIC_ROOT_CRL_URL.to_string()),
            ca_issuers_url: None,
            smt_ct_proof_bytes: Some(ica_proof.to_bytes()),
        });
        let (ica_sig, _) = root_ca.threshold_sign_x509_tbs(&root_quorum, &ica_tbs)?;
        let ica_cert_der = assemble_x509_certificate_der(&ica_tbs, &ica_sig);

        Ok(Self {
            height: 2,
            smt_ct,
            blocks,
            root_ca,
            ica_apac,
            root_cert_der,
            ica_cert_der,
        })
    }

    /// Restores the genesis PKI state from persisted certificates without signing anything.
    fn restore_genesis(
        root_ca: Box<ThresholdCaCommittee>,
        ica_apac: Box<ThresholdCaCommittee>,
        certs: &GenesisCertificates,
    ) -> Result<Self, String> {
        let root_pk = root_ca.transcript.pk_bytes;
        let (root_serial, root_subject_pk) =
            verify_and_extract_x509_cert_serial_and_pk(&certs.root_cert_der, &root_pk)
                .map_err(|e| format!("persisted Root CA certificate rejected: {}", e))?;
        if root_subject_pk != root_pk {
            return Err("persisted Root CA certificate does not match the re-derived Root key".into());
        }
        let (ica_serial, ica_subject_pk) =
            verify_and_extract_x509_cert_serial_and_pk(&certs.ica_cert_der, &root_pk)
                .map_err(|e| format!("persisted Issuing CA certificate rejected: {}", e))?;
        if ica_subject_pk != ica_apac.transcript.pk_bytes {
            return Err("persisted Issuing CA certificate does not match the re-derived ICA key".into());
        }
        let (root_rec, root_smt_key, ica_rec, ica_smt_key) =
            Self::genesis_records(&root_ca, &ica_apac, &root_serial, &ica_serial);
        let mut smt_ct = SparseMerklePkiTree::new();
        let r1 = smt_ct.upsert_record(root_smt_key, root_rec, 1);
        let r2 = smt_ct.upsert_record(ica_smt_key, ica_rec, 2);
        Ok(Self {
            height: 2,
            smt_ct,
            blocks: vec![Self::header(1, r1, 1), Self::header(2, r2, 2)],
            root_ca,
            ica_apac,
            root_cert_der: certs.root_cert_der.clone(),
            ica_cert_der: certs.ica_cert_der.clone(),
        })
    }

    pub fn genesis_certificates(&self) -> GenesisCertificates {
        GenesisCertificates {
            root_cert_der: self.root_cert_der.clone(),
            ica_cert_der: self.ica_cert_der.clone(),
        }
    }

    /// Issues an End-Entity TLS Server X.509v3 `ML-DSA-65` Certificate (pure `serverAuth` EKU,
    /// 90-day lifetime `<= 100-day` Chrome 2027 cap) ONLY if **EVERY** requested DNS SAN has
    /// `>= 9-of-13` cryptographically verified `dACME` validator attestations!
    #[allow(clippy::too_many_arguments)]
    pub fn issue_end_entity_cert<R: Rng>(
        &mut self,
        serial_be_opt: Option<Vec<u8>>,
        subject_dn: DistinguishedName,
        subject_pk: [u8; PK_BYTES],
        dns_sans: Vec<String>,
        dacme_attestations: &[DAcmeReplicaAttestation],
        rng: &mut R,
    ) -> Result<IssuedPkiCertificate, String> {
        if dns_sans.is_empty() {
            return Err("at least 1 DNS SAN required".into());
        }
        let spki_der = encode_spki_ml_dsa_65(&subject_pk);
        let spki_sha256: Hash256 = Sha256::digest(&spki_der).into();

        // 1. Verify EVERY DNS SAN has `>= threshold` distinct, cryptographically signed attestations!
        let mut normalized_sans = Vec::with_capacity(dns_sans.len());
        let mut common_validators: Option<BTreeSet<NodeId>> = None;
        for raw_dom in &dns_sans {
            let dom = raw_dom.to_lowercase();
            let valid_for_dom: BTreeSet<NodeId> = dacme_attestations
                .iter()
                .filter(|att| {
                    att.domain.to_lowercase() == dom
                        && att.caa_authorized
                        && att.challenge_verified
                        && att.spki_sha256 == spki_sha256
                        && att.is_fresh_at(self.height.saturating_add(1))
                        && self
                            .ica_apac
                            .validator_auth_pks
                            .get(&att.validator_id)
                            .is_some_and(|pk| att.verify(pk))
                })
                .map(|att| att.validator_id)
                .collect();

            if valid_for_dom.len() < self.ica_apac.transcript.threshold {
                return Err(
                    "insufficient cryptographically signed dACME attestations for one or more SANs"
                        .into(),
                );
            }
            common_validators = Some(match common_validators {
                None => valid_for_dom,
                Some(prev) => prev.intersection(&valid_for_dom).copied().collect(),
            });
            normalized_sans.push(dom);
        }

        let signer_candidates = common_validators.unwrap_or_default();
        if signer_candidates.len() < self.ica_apac.transcript.threshold {
            return Err("insufficient overlapping dACME validator quorum across all DNS SANs".into());
        }

        // Enforce CN ∈ dns_sans (if non-empty)
        if !subject_dn.common_name.is_empty()
            && !normalized_sans.contains(&subject_dn.common_name.to_lowercase())
        {
            return Err("subject CN must match one of the dACME-validated DNS SANs".into());
        }

        let serial_be = serial_be_opt.unwrap_or_else(|| generate_random_serial_16(rng));
        if serial_be.len() < 8 {
            return Err("CA/B BR §7.1 requires serial numbers with >= 64 bits (>= 8 bytes)".into());
        }

        // 2. Commit Precertificate Record to Sparse Merkle CT State Tree with committed expiry
        self.height += 1;
        let logged_at = self.height;
        let expires_at = logged_at + DEFAULT_LEAF_VALIDITY_BLOCKS;
        let smt_key = cert_smt_key(&self.ica_apac.ski, &serial_be);
        let rec = CtCertRecord {
            serial_bytes: ByteBuf::from(serial_be.clone()),
            subject_dn: subject_dn.display_dn(),
            spki_sha256: ByteArray::new(spki_sha256),
            logged_at_height: logged_at,
            updated_at_height: logged_at,
            expires_at_height: expires_at,
            status: CertLifecycleStatus::Active,
        };
        let state_root = self.smt_ct.upsert_record(smt_key, rec, logged_at);
        let smt_proof = self.smt_ct.generate_proof(&smt_key);

        let active = self
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let revoked = self.smt_ct.records.len() - active;
        self.blocks.push(PkiBlockHeader {
            height: logged_at,
            smt_ct_state_root: ByteArray::new(state_root),
            active_certs: active,
            revoked_certs: revoked,
        });

        // 3. Build RFC 9881 X.509v3 TBSCertificate (dynamic UTC, 90-day lifetime <= 100d Chrome cap, pure serverAuth)
        let (_, _, not_before_utc, not_after_utc) = leaf_validity_window(DEFAULT_LEAF_VALIDITY_DAYS);
        let tbs_der = build_tbs_certificate_der(&TbsCertParams {
            serial_be: serial_be.clone(),
            issuer: self.ica_apac.dn.clone(),
            subject: subject_dn.clone(),
            not_before_utc,
            not_after_utc,
            subject_pk,
            issuer_ski: self.ica_apac.ski,
            profile: CertProfile::EndEntityTlsServer,
            dns_sans: normalized_sans,
            email_sans: vec![],
            uri_sans: vec![],
            crl_dp_url: Some(DEFAULT_PUBLIC_CRL_URL.to_string()),
            ca_issuers_url: Some(DEFAULT_PUBLIC_ICA_URL.to_string()),
            smt_ct_proof_bytes: Some(smt_proof.to_bytes()),
        });

        // 4. Execute `9-of-13` Threshold `ML-DSA-65` Signature (`ctx = b""`)
        let signer_set: Vec<NodeId> = signer_candidates
            .into_iter()
            .take(self.ica_apac.transcript.threshold)
            .collect();
        let (sig, winning_slot) = self
            .ica_apac
            .threshold_sign_x509_tbs(&signer_set, &tbs_der)?;
        let cert_der = assemble_x509_certificate_der(&tbs_der, &sig);

        Ok(IssuedPkiCertificate {
            serial_be,
            subject_dn: subject_dn.display_dn(),
            cert_der,
            smt_key,
            smt_proof,
            logged_at_height: logged_at,
            expires_at_height: expires_at,
            winning_bundle_slot: winning_slot,
        })
    }

    /// Revokes a certificate in the Sparse Merkle State Tree and signs an RFC 5280 X.509v2 CRL,
    /// preserving every previously revoked certificate's original `revocationDate`.
    pub fn revoke_and_issue_crl(
        &mut self,
        serial_be: &[u8],
        reason_code: u8,
        revocation_utc: &str,
    ) -> Result<(CompressedSmtProof, Vec<u8>), String> {
        self.height += 1;
        let smt_key = cert_smt_key(&self.ica_apac.ski, serial_be);
        let state_root = self.smt_ct.revoke_certificate_at(
            &smt_key,
            reason_code,
            revocation_utc,
            self.height,
        )?;
        let rev_proof = self.smt_ct.generate_proof(&smt_key);

        let active = self
            .smt_ct
            .records
            .values()
            .filter(|r| r.status == CertLifecycleStatus::Active)
            .count();
        let revoked_count = self.smt_ct.records.len() - active;
        self.blocks.push(PkiBlockHeader {
            height: self.height,
            smt_ct_state_root: ByteArray::new(state_root),
            active_certs: active,
            revoked_certs: revoked_count,
        });

        let mut revoked_entries = Vec::new();
        for (key, rec) in &self.smt_ct.records {
            if *key != cert_smt_key(&self.ica_apac.ski, &rec.serial_bytes) {
                continue;
            }
            if let CertLifecycleStatus::Revoked { reason_code: rc } = rec.status {
                let orig_date = self
                    .smt_ct
                    .revocation_dates
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| revocation_utc.to_string());
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.to_vec(),
                    revocation_utc: orig_date,
                    reason_code: rc,
                });
            }
        }

        let next_update_utc = x509_offset_days_utc(7);
        let tbs_crl = build_tbs_crl_der(
            &self.ica_apac.dn,
            &self.ica_apac.ski,
            revocation_utc,
            &next_update_utc,
            self.height,
            &revoked_entries,
        );
        let signer_set: Vec<NodeId> = (1..=self.ica_apac.transcript.threshold as u32).collect();
        let (crl_sig, _) = self
            .ica_apac
            .threshold_sign_x509_tbs(&signer_set, &tbs_crl)?;
        let crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);

        Ok((rev_proof, crl_der))
    }
}
