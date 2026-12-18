//! QuantumTrust Network `v0.5.0` Unified Dual-Plane ACME v2 Gateway, Chain RPC & CBOR Persistence.
//!
//! ## Core Unified Devnet Loop Capabilities (`v0.5.0`)
//! 1. **Single Source of Truth (`pub chain: QuantumTrustChain`)**: ACME issuance, revocation,
//!    `PQ-ICCSA` lifecycle, and `PQ-vetKD` derivations directly settle pure-BME capacity-anchored
//!    **`Gas`** (minted solely via 100% permanent `QTN` burns) or **Web2 EAB Sponsor on-demand
//!    `QTN -> Gas` burns** on the live PoS-BFT chain ledger — producing real `43-of-64` PQ-finalized blocks!
//! 2. **Dynamic Real UTC Clock (`time_util`)**: Eliminates all hardcoded certificate, CRL, and ARI
//!    timestamps; computes dynamic **RFC 9773 ARI** renewal windows (with immediate renewal upon
//!    revocation and `Retry-After: 21600`).
//! 3. **Automatic Pre-Signature Pool Replenishment**: Calls `chain.ensure_presig_bundles(2, 4)`
//!    over authenticated CBOR/`COSE_Sign1` TCP RPC so issuance never stalls after 15 certificates.
//! 4. **Live Rolling MTC Tree Head + CBOR Support**: Re-signs `SignedMtcTreeHead` (`11-of-16` Root
//!    quorum + 2 independent mirror cosignatures) after every SMT-CT mutation; exposes
//!    `GET /pki/mtc/tree-head[?format=cbor]` and `GET /pki/mtc/bundle/{serial_hex}[?format=cbor]`.
//! 5. **Standard ACME Interoperability (RFC 8555)**:
//!    - Accepts BOTH **`ML-DSA-65` (`kty: AKP`, RFC 9964)** AND standard **`ES256` (`kty: EC, P-256`)**
//!      account JWS keys (for Certbot / Caddy / Lego onboarding).
//!    - **`POST /acme/key-change`** (RFC 8555 §7.3.5 nested JWS) allowing `ES256 -> ML-DSA-65`
//!      upgrade with optional irreversible `pqLock: true` quantum ratchet.
//!    - **`POST /acme/acct/{id}`** (update contacts / deactivate) & **`POST /acme/acct/{id}/orders`**.
//!    - **RFC 8555 §7.3.4 External Account Binding (`EAB`, `HS256`)** for Web2 zero-token Sponsor billing.
//!    - **`http-01`** (loopback devnet OR real DNS + private-IP SSRF guard) **AND `dns-01`**
//!      (pure-Rust RFC 1035 UDP TXT queries supporting **wildcard `*.example.com`** identifiers!).
//!    - **Certificate profiles** (`tls-server` 90d pure `serverAuth`, `shortlived` 7d CQRP pure
//!      `serverAuth`, `tls-client` 90d pure `clientAuth`, `mtls` 90d Track B dual EKU + URI SANs).
//!    - Leaf X.509v3 **CDP** (`/pki/crl.pem`) and **AIA `caIssuers`** (`/pki/ica.pem`).
//! 6. **Atomic Canonical CBOR Disk Persistence (`--data-dir`)**: Wires per-replica `fsync`ed WAL
//!    tombstones (`wal/replica-{id}.wal`), `devnet_keys.cbor` (`0o600`), and `state.cbor` (`cbor2`).
//! 7. **Chain Ledger RPC & Observability**: `/chain/status`, `/chain/reserve-votes`, `/chain/account/{id}`,
//!    `/chain/blocks`, `/chain/block/{h}`, `/chain/receipt/{id}`, `/chain/audit/smt`, `POST /chain/tx` (CBOR & JSON),
//!    `POST /chain/faucet` (devnet-only), `/pki/iccsa/revoke`, `/pki/iccsa/rotate`, `/metrics`.

use crate::account_id::{canonicalize_public_key_bytes, parse_u128_nonce_str};
use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
use crate::chain_kernel::{
    acct_state_key, block_base_emission_uqtn, derive_account_id,
    validate_vetkd_identity_suffix, validate_vetkd_request, AccountId,
    ChainLedgerSnapshot, CosePasskeyAlg, FaucetAccountOpening, GatewayFeeReceipt,
    GatewayOperation, PasskeyCredential, PresigCoordinator, QuantumTrustChain, SignedPasskeyTx,
    SystemPrimitivePayload, BURN_RECYCLE_BPS,
    EMISSION_DECAY_STEP_BLOCKS, EPOCH_BLOCKS, GAS_COST_LIGHT_STATE, GAS_COST_MTC_ENTRY,
    GAS_COST_MTC_SHORTLIVED, GAS_COST_PQ_VETKD, GAS_COST_REVOCATION, GAS_COST_THRESHOLD_X509,
    GAS_COST_THRESHOLD_X509_SHORTLIVED, GAS_RATE_WINDOW_BLOCKS, INITIAL_BLOCK_REWARD_UQTN,
    INSURANCE_POOL_CAP_BPS, MAX_BLOCK_GAS, MAX_BLOCK_SUMMARIES, RETENTION_PRUNE_BATCH, MAX_GAS_MINT_RATE_UQTN, MICRO_QTN,
    MIN_GAS_MINT_RATE_UQTN, POOL_SHARE_ARCHIVE_BPS, POOL_SHARE_INSURANCE_BPS,
    POOL_SHARE_SIGNER_BPS, POOL_SHARE_TREASURY_BPS, POOL_SHARE_VALIDATOR_BPS,
    TAIL_BLOCK_REWARD_UQTN, TREASURY_POOL_MAX_BPS,
};
use crate::committee::{
    compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
    vetkd_share_from_vault_bytes, vetkd_share_to_vault_bytes, ThresholdKeySlot,
};
use crate::csr::{parse_and_verify_mldsa65_csr, verify_and_extract_x509_cert_serial_and_pk};
use crate::dkg::{run_distributed_keygen, PqKeyTranscript, ReplicaState};
use crate::system_ops::SystemOp;
use crate::fast_plane::{
    ConsensusBlockSignature, ConsensusPurpose, ConsensusSession, FastConsensusPlane,
    PqIccsaCredential,
};
use crate::identity::{
    authorize_identity_claim, authorize_vetkd_verified_domain_extraction_at_time,
};
use crate::block::FinalizedPublicBlock;
use crate::mtc_plants::tiled_log::{
    format_c2sp_entry_bundle_path, MtcCheckpoint, MtcDualTrackTiledStore, MtcLandmarkBundle,
    MtcSingleLogFrontier, MIRROR_MAX_CLOCK_SKEW_SECS, MTC_TILE_WIDTH,
};
use crate::mtc_plants::{
    assemble_landmark_relative_mtc_x509_der, assemble_standalone_mtc_x509_der,
    build_unsigned_mtc_ca_certificate_der_with_log_prefix, cert_smt_key,
    encode_mtc_revocation_status_signing_payload, encode_mtc_serial,
    extract_mtc_x509_serial_and_mldsa65_pk, extract_x509_aki_and_der_serial_content,
    find_covering_subtrees, is_valid_subtree_in_tree, leaf_or_mtc_cert_smt_key, mtc_issuer_ski_20,
    sign_cosigned_subtree_mldsa44, verify_mtc_certificate, verify_subtree_consistency_proof,
    CertLifecycleStatus, CertRegistryLedger, CosignedSubtree, CtCertRecord, Hash256,
    MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy, MtcCosignerSigAlg, MtcCosignature,
    MtcLogEntry, MtcLogEntryPayload, MtcVerifierContext, RevokedSerialRange, TbsCertLogEntryParams,
    TbsCertificateLogEntry, TrustAnchorId, TrustedCosignerKey, CHROME_CQRP_SHORTLIVED_BLOCKS,
    DEFAULT_LEAF_VALIDITY_BLOCKS, DER_ALG_ID_ML_DSA_65, ML_DSA_44_PK_BYTES, ML_DSA_44_SIG_BYTES,
    ML_DSA_44_SK_BYTES, MTC_MAX_SERIAL, MTC_MIN_SERIAL, MTC_REVOCATION_STATUS_TTL_SECS,
    QTN_DEFAULT_PEN,
};
use crate::p2p_node::{
    check_caa_issuance, is_safe_acme_dns_identifier, load_wal_tombstones, system_dns_resolver,
    try_spawn_replica_tcp_daemon_with_identity_on, NetworkedP2pCluster, ReplicaTransportIdentity,
    SignedNodeAcmeAttestation, CAA_ISSUER_DOMAIN, GATEWAY_VETKD_SESSION_NAMESPACE,
    VETKD_BASE_SESSION_LIMIT,
};
use crate::pki_chain::{
    GenesisCertificates, PkiBlockHeader, QuantumTrustPkiBlockchain, DEFAULT_PUBLIC_ROOT_CRL_URL,
};
use crate::pq_vetkd::{
    run_pq_vetkd_dkg, PqTransportPublicKey, PqVetKdCiphertext, VetKdIbeMasterPublicKeyV3,
    VetKdIdentityScope,
};
use crate::ring::{
    compute_tr, ct_eq_bytes, derive_subseed, expand_a, hedged_rng, os_seeded_rng, pk_encode,
    power2round_vec, subseed_rng, Poly, K, PK_BYTES, Q, SIG_BYTES,
};
use crate::shamir::{setup_pairwise_prf_network, NodeId, PairwisePrfBook};
use crate::stash::PreSignatureBundlePublic;
use crate::state_delta::{cert_state_key, prove_standalone_v8_state_key, V8StateProof};
use crate::storage::{
    committee_transcripts_path, load_cbor_if_exists, load_compact_cbor_if_exists,
    load_or_create_devnet_keystore, persist_genesis_certificates, replica_vault_path,
    replica_wal_path, root_replica_wal_path, save_cbor_atomic, save_compact_cbor_atomic,
    state_snapshot_path, DevnetKeystoreFile, STORAGE_SCHEMA_VERSION,
};
use crate::time_util::{
    compute_ari_window_rfc3339, format_rfc3339_from_unix, format_x509_time_from_unix,
    leaf_validity_window, parse_x509_time, unix_now_secs, x509_now_utc, x509_offset_days_utc,
    DEFAULT_LEAF_VALIDITY_DAYS, SHORTLIVED_LEAF_VALIDITY_DAYS,
};
use crate::x509::{
    assemble_x509_certificate_der, assemble_x509_crl_der, build_tbs_certificate_der,
    build_tbs_crl_der, compute_ski_20, encode_spki_ml_dsa_65, generate_random_serial_16, to_pem,
    validate_subscriber_revocation_reason, CertProfile, DistinguishedName, RevokedEntry,
    TbsCertParams,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::{ml_dsa_44, ml_dsa_65};
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use p256::ecdsa::signature::Verifier as P256Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::Sec1Point;
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use cbor2::Cbor;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_ACTIVE_NONCES: usize = 10_000;
const MAX_CONCURRENT_HTTP_CONNS: usize = 128;

const MAX_MIRROR_RPC_BODY_BYTES: usize = 16 * 1024;
const MAX_MIRROR_UPSTREAM_BODY_BYTES: usize = 1024 * 1024;
const MIRROR_HTTP_DEADLINE: Duration = Duration::from_secs(10);
const MAX_MIRROR_CONCURRENT_CONNS: usize = 16;
const MIRROR_NONCE_REPLAY_CACHE_CAP: usize = 256;
const GATEWAY_WAL_COMPACT_INTERVAL: u32 = 64;
const GATEWAY_WAL_FRAME_MAGIC: [u8; 4] = *b"GWL1";

pub const DEFAULT_DEVNET_SPONSOR_KID: &str = "devnet-sponsor-1";
pub const DEFAULT_DEVNET_SPONSOR_SECRET: &str = "qtn-devnet-sponsor-hmac-secret-v4";
pub const DEFAULT_DEVNET_OPERATOR_TOKEN: &str = "qtn-devnet-operator-token-v3";
pub const GATEWAY_PROPOSER_ACCOUNT: AccountId = AccountId::GATEWAY_PROPOSER;

/// Configuration for launching a QuantumTrust `v0.5.0` Unified ACME v2 & Chain RPC Node.
///
/// [`GatewayConfig::default`] is **secure by default**: public-DNS HTTP-01 with the private-IP
/// SSRF guard, no faucet, no ACME welcome grant and no EAB sponsor keys. Local development
/// conveniences must be enabled explicitly ([`GatewayConfig::devnet_local`] / `--dev`).
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    pub bind_addr: String,
    /// Optional external base URL when deployed behind an HTTPS reverse proxy (e.g. Caddy/Nginx).
    pub public_base_url: Option<String>,
    /// Loopback HTTP-01 challenge port (only used when `allow_loopback_http01 == true`).
    pub default_http01_port: u16,
    /// `true` ONLY for local loopback testing (`127.0.0.1:<port>`, whoever controls that local
    /// port can pass HTTP-01 for ANY domain); `false` (default) resolves real public DNS port 80
    /// and blocks private/loopback IP ranges (SSRF protection).
    pub allow_loopback_http01: bool,
    /// Optional DNS resolver `ip:port` for RFC 8555 §8.4 `dns-01` TXT challenges and RFC 8659
    /// CAA checks (e.g. `1.1.1.1:53` or a local mock UDP resolver `127.0.0.1:18853`).
    pub dns_resolver: Option<String>,
    /// Optional directory for persistent `state.cbor`, `devnet_keys.cbor`, and `wal/replica-*.wal`.
    pub data_dir: Option<PathBuf>,
    /// Enables the UNAUTHENTICATED `POST /chain/faucet` (local devnets only; default `false`).
    pub devnet_faucet_enabled: bool,
    /// When `true`, newly created non-EAB ACME accounts receive a welcome onboarding grant
    /// (`50 QTN` liquid + `1,000 Gas` minted by burning `QTN` at the active rate) so Certbot/E2E
    /// exercise real pure-BME `Gas` consumption & `QTN` burns. Default `false`.
    pub auto_fund_devnet_acme: bool,
    /// Registered Web2 Sponsor EAB HMAC-SHA256 keys (`kid -> raw secret bytes`). Default: none.
    pub sponsor_eab_keys: BTreeMap<String, Vec<u8>>,
    /// Optional explicit mapping of sponsor `kid -> AccountId` (standard registered on-chain account).
    /// When omitted on devnet genesis, a real `ML-DSA-65` keypair is generated and its `AccountId`
    /// is derived deterministically via `derive_account_id(ML-DSA-65, pk, 0)`.
    pub sponsor_account_overrides: BTreeMap<String, AccountId>,
    /// Required bearer token for operator-only control routes (`POST /pki/mtc/{track}/advance-landmark`, `M06`).
    /// When `None` (default), manual operator landmark advancement fails closed with `403`.
    pub operator_bearer_token: Option<String>,
    /// Periodic automatic Landmark progression interval in seconds (`0` disables background thread, `M06`).
    pub mtc_landmark_interval_secs: u64,
    /// Optional external independent Mirror Cosigner endpoints (`M02`). When empty, local devnet
    /// startup spawns 2 isolated `MtcMirrorCosignerDaemon` services with independent OS-CSPRNG keys
    /// persisted in `<data_dir>/mirrors/mirror-*.cbor` (zero gateway access to mirror private keys).
    pub external_mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint>,
    /// Explicit acknowledgement (`--dev` or [`GatewayConfig::devnet_local`]) that this single-host
    /// `qtn-core` simulator derives Root/ICA `ML-DSA-65` and `PQ-vetKD` trapdoor keys from a local
    /// `genesis_seed` (`X-02`). Defaults to `false` (fails closed in [`start_gateway_with_config`]).
    pub dev_simulation_acknowledged: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:18880".to_string(),
            public_base_url: None,
            default_http01_port: 18881,
            allow_loopback_http01: false,
            dns_resolver: None,
            data_dir: None,
            devnet_faucet_enabled: false,
            auto_fund_devnet_acme: false,
            sponsor_eab_keys: BTreeMap::new(),
            sponsor_account_overrides: BTreeMap::new(),
            operator_bearer_token: None,
            mtc_landmark_interval_secs: DEFAULT_MTC_LANDMARK_INTERVAL_SECS,
            external_mtc_mirrors: Vec::new(),
            dev_simulation_acknowledged: false,
        }
    }
}

impl GatewayConfig {
    /// Single-host developer profile (`qtn-core --serve --dev-single-host-direct-sign --dev`): loopback HTTP-01, devnet faucet,
    /// ACME welcome grant and the well-known devnet EAB sponsor key. NEVER expose such a node.
    pub fn devnet_local() -> Self {
        let mut cfg = Self::default();
        cfg.enable_devnet_conveniences();
        cfg
    }

    /// Turns on every insecure local-development convenience (see [`Self::devnet_local`]).
    pub fn enable_devnet_conveniences(&mut self) {
        self.dev_simulation_acknowledged = true;
        self.allow_loopback_http01 = true;
        self.devnet_faucet_enabled = true;
        self.auto_fund_devnet_acme = true;
        self.enable_devnet_sponsor();
        if self.operator_bearer_token.is_none() {
            self.operator_bearer_token = Some(DEFAULT_DEVNET_OPERATOR_TOKEN.to_string());
        }
    }

    /// Registers the publicly known devnet EAB sponsor (`devnet-sponsor-1`).
    pub fn enable_devnet_sponsor(&mut self) {
        self.sponsor_eab_keys.insert(
            DEFAULT_DEVNET_SPONSOR_KID.to_string(),
            DEFAULT_DEVNET_SPONSOR_SECRET.as_bytes().to_vec(),
        );
    }

    /// Lists the enabled features that are unsafe on a network-reachable node.
    pub fn insecure_dev_features(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.allow_loopback_http01 {
            out.push("loopback HTTP-01 (any local process can validate any domain)");
        }
        if self.devnet_faucet_enabled {
            out.push("unauthenticated POST /chain/faucet");
        }
        if self.auto_fund_devnet_acme {
            out.push("ACME welcome grant (free QTN + Gas per new account)");
        }
        if self
            .sponsor_eab_keys
            .get(DEFAULT_DEVNET_SPONSOR_KID)
            .is_some_and(|k| k.as_slice() == DEFAULT_DEVNET_SPONSOR_SECRET.as_bytes())
        {
            out.push("publicly known devnet EAB sponsor secret");
        }
        if self.operator_bearer_token.as_deref() == Some(DEFAULT_DEVNET_OPERATOR_TOKEN) {
            out.push("publicly known devnet operator bearer token");
        }
        out
    }

    /// `true` when the HTTP listener or the advertised base URL is reachable beyond loopback.
    pub fn is_network_exposed(&self) -> bool {
        let bind_loopback = self
            .bind_addr
            .parse::<SocketAddr>()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false);
        !bind_loopback || self.public_base_url.is_some()
    }
}

/// Handle returned by [`start_gateway_with_config`] supporting clean shutdown (for restarts & tests).
#[derive(Clone)]
pub struct GatewayShutdownHandle {
    stop_flag: Arc<AtomicBool>,
    listen_addr: SocketAddr,
    mirror_daemons: Vec<MtcMirrorCosignerDaemonHandle>,
}

fn poke_gateway_listener(addr: SocketAddr) {
    let target = match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    };
    let _ = TcpStream::connect_timeout(&target, Duration::from_millis(100));
}

impl GatewayShutdownHandle {
    pub fn stop(&self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        poke_gateway_listener(self.listen_addr);
        for m in &self.mirror_daemons {
            m.stop();
        }
    }

    /// Returns handles to any locally spawned independent Mirror Cosigner daemons (so integration
    /// & chaos tests can take an independent mirror offline to verify fail-closed Track A quorum).
    pub fn local_mirror_handles(&self) -> &[MtcMirrorCosignerDaemonHandle] {
        &self.mirror_daemons
    }
}

/// Dual-algorithm ACME JWK supporting BOTH **RFC 9964 `ML-DSA-65` (`kty = "AKP"`)** AND
/// standard **RFC 7518 `ES256` (`kty = "EC", crv = "P-256"`)** for Certbot / Caddy / Lego!
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcmeJwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "pub", default, skip_serializing_if = "Option::is_none")]
    pub pub_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// Backwards-compatible alias for `v0.3.0` imports.
pub type PqJwk = AcmeJwk;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedAcmeKey {
    MlDsa65([u8; PK_BYTES]),
    Es256Sec1(Vec<u8>),
}

impl DecodedAcmeKey {
    pub fn from_credential(cred: &PasskeyCredential) -> Result<Self, String> {
        match cred.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_| format!("expected {}B ML-DSA-65 public key", PK_BYTES))?;
                Ok(Self::MlDsa65(arr))
            }
            CosePasskeyAlg::Es256Classical => {
                let canonical = canonicalize_public_key_bytes(cred.alg, &cred.public_key_bytes)
                    .map_err(|e| e.to_string())?;
                Ok(Self::Es256Sec1(canonical))
            }
        }
    }

    pub fn cose_alg(&self) -> CosePasskeyAlg {
        match self {
            Self::MlDsa65(_) => CosePasskeyAlg::MlDsa65PostQuantum,
            Self::Es256Sec1(_) => CosePasskeyAlg::Es256Classical,
        }
    }

    pub fn jws_alg_name(&self) -> &'static str {
        match self {
            Self::MlDsa65(_) => "ML-DSA-65",
            Self::Es256Sec1(_) => "ES256",
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa65(a) => a.as_slice(),
            Self::Es256Sec1(v) => v.as_slice(),
        }
    }

    pub fn verify_jws_signature(&self, signing_input: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::MlDsa65(pk_arr) => {
                let sig_arr: [u8; SIG_BYTES] = sig_bytes
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 JWS signature length (expected 3309 B)")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_arr)
                    .map_err(|_| "malformed ML-DSA-65 public key")?;
                if pk.verify(signing_input, &sig_arr, b"") {
                    Ok(())
                } else {
                    Err("ML-DSA-65 JWS signature verification failed".into())
                }
            }
            Self::Es256Sec1(sec1) => {
                let sig = P256Signature::from_slice(sig_bytes)
                    .map_err(|_| "invalid ES256 JWS signature length (expected 64 B raw r||s)")?;
                let vk = P256VerifyingKey::from_sec1_bytes(sec1)
                    .map_err(|_| "malformed NIST P-256 public key")?;
                vk.verify(signing_input, &sig)
                    .map_err(|_| "ES256 (NIST P-256) JWS signature verification failed".into())
            }
        }
    }
}

impl AcmeJwk {
    pub fn from_mldsa65_pk(pk: &[u8; PK_BYTES]) -> Self {
        Self {
            kty: "AKP".into(),
            alg: Some("ML-DSA-65".into()),
            pub_b64: Some(URL_SAFE_NO_PAD.encode(pk)),
            crv: None,
            x: None,
            y: None,
        }
    }

    pub fn from_p256_sec1(sec1: &[u8]) -> Result<Self, String> {
        let vk = P256VerifyingKey::from_sec1_bytes(sec1)
            .map_err(|_| "invalid NIST P-256 SEC1 public key")?;
        let pt = vk.to_sec1_point(false);
        let x = pt.x().ok_or("missing P-256 x")?;
        let y = pt.y().ok_or("missing P-256 y")?;
        Ok(Self {
            kty: "EC".into(),
            alg: None,
            pub_b64: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(x)),
            y: Some(URL_SAFE_NO_PAD.encode(y)),
        })
    }

    pub fn decode_key(&self) -> Result<DecodedAcmeKey, String> {
        match self.kty.as_str() {
            "AKP" => {
                if self.alg.as_deref() != Some("ML-DSA-65") {
                    return Err("AKP JWK requires alg='ML-DSA-65' (RFC 9964)".into());
                }
                let pub_b64 = self
                    .pub_b64
                    .as_deref()
                    .ok_or("AKP JWK missing 'pub' parameter")?;
                let raw = URL_SAFE_NO_PAD
                    .decode(pub_b64)
                    .map_err(|_| "invalid base64url in AKP JWK 'pub'")?;
                let arr: [u8; PK_BYTES] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| format!("expected {}B ML-DSA-65 public key in JWK", PK_BYTES))?;
                ml_dsa_65::PublicKey::try_from_bytes(arr)
                    .map_err(|_| "malformed ML-DSA-65 public key")?;
                Ok(DecodedAcmeKey::MlDsa65(arr))
            }
            "EC" => {
                if self.crv.as_deref() != Some("P-256") {
                    return Err("EC JWK requires crv='P-256' (ES256)".into());
                }
                if let Some(ref a) = self.alg {
                    if a != "ES256" {
                        return Err("EC P-256 JWK alg must be 'ES256' if present".into());
                    }
                }
                let xb = URL_SAFE_NO_PAD
                    .decode(self.x.as_deref().ok_or("EC JWK missing 'x'")?)
                    .map_err(|_| "invalid base64url in EC JWK 'x'")?;
                let yb = URL_SAFE_NO_PAD
                    .decode(self.y.as_deref().ok_or("EC JWK missing 'y'")?)
                    .map_err(|_| "invalid base64url in EC JWK 'y'")?;
                let xa: [u8; 32] = xb.try_into().map_err(|_| "P-256 x must be 32 bytes")?;
                let ya: [u8; 32] = yb.try_into().map_err(|_| "P-256 y must be 32 bytes")?;
                let pt = Sec1Point::from_affine_coordinates(&xa.into(), &ya.into(), false);
                let vk = P256VerifyingKey::from_sec1_point(&pt)
                    .map_err(|_| "invalid P-256 curve point in JWK")?;
                Ok(DecodedAcmeKey::Es256Sec1(
                    vk.to_sec1_point(true).as_bytes().to_vec(),
                ))
            }
            other => Err(format!(
                "unsupported JWK kty '{}' (expected 'AKP' for ML-DSA-65 or 'EC' for P-256 ES256)",
                other
            )),
        }
    }

    /// Computes exact **RFC 7638** canonical JSON JWK Thumbprint (strict lexicographic key order).
    pub fn rfc7638_thumbprint(&self) -> String {
        let canonical = if self.kty == "EC" {
            format!(
                r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
                self.crv.as_deref().unwrap_or(""),
                self.x.as_deref().unwrap_or(""),
                self.y.as_deref().unwrap_or("")
            )
        } else {
            format!(
                r#"{{"alg":"{}","kty":"{}","pub":"{}"}}"#,
                self.alg.as_deref().unwrap_or(""),
                self.kty,
                self.pub_b64.as_deref().unwrap_or("")
            )
        };
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 for RFC 8555 §7.3.4 External Account Binding (`HS256`).
fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_key_pad = [0x36u8; 64];
    let mut o_key_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_key_pad[i] ^= k_block[i];
        o_key_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn verify_eab_hs256(
    eab_val: &Value,
    expected_url: &str,
    outer_jwk: &AcmeJwk,
    sponsor_keys: &BTreeMap<String, Vec<u8>>,
) -> Result<String, String> {
    let prot_b64 = eab_val["protected"]
        .as_str()
        .ok_or("EAB missing protected")?;
    let pay_b64 = eab_val["payload"].as_str().ok_or("EAB missing payload")?;
    let sig_b64 = eab_val["signature"]
        .as_str()
        .ok_or("EAB missing signature")?;

    let prot_bytes = URL_SAFE_NO_PAD
        .decode(prot_b64)
        .map_err(|_| "EAB bad protected base64url")?;
    let prot_json: Value =
        serde_json::from_slice(&prot_bytes).map_err(|_| "EAB bad protected JSON")?;
    if prot_json["alg"].as_str() != Some("HS256") {
        return Err("EAB requires alg='HS256' (RFC 8555 §7.3.4)".into());
    }
    if prot_json["url"].as_str() != Some(expected_url) {
        return Err("EAB protected url mismatch".into());
    }
    let kid = prot_json["kid"]
        .as_str()
        .ok_or("EAB protected header missing 'kid'")?;
    let secret = sponsor_keys
        .get(kid)
        .ok_or_else(|| format!("unknown EAB sponsor kid '{}'", kid))?;

    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| "EAB bad payload base64url")?;
    let bound_jwk: AcmeJwk =
        serde_json::from_slice(&pay_bytes).map_err(|_| "EAB payload must be account JWK")?;
    if bound_jwk.rfc7638_thumbprint() != outer_jwk.rfc7638_thumbprint() {
        return Err("EAB payload JWK does not match outer account JWK".into());
    }

    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "EAB bad signature base64url")?;
    let signing_input = format!("{}.{}", prot_b64, pay_b64);
    let expected = hmac_sha256(secret, signing_input.as_bytes());
    if !ct_eq_bytes(&sig, &expected) {
        return Err("EAB HMAC-SHA256 signature verification failed".into());
    }
    Ok(kid.to_string())
}

fn compute_rfc9773_cert_id_from_der(cert_der: &[u8]) -> Result<String, String> {
    let (aki_bytes, der_serial_content) = extract_x509_aki_and_der_serial_content(cert_der)?;
    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&aki_bytes),
        URL_SAFE_NO_PAD.encode(&der_serial_content)
    ))
}

/// Fast-plane SMT-root certificates kept in memory (each is a large lattice signature).
const MAX_CONSENSUS_SIGS_IN_MEMORY: usize = 256;

/// Maximum age of a CAA check at issuance time (CA/B Forum BR §3.2.2.8: 8 hours).
const CAA_MAX_AGE_SECS: u64 = crate::pki_chain::CAA_MAX_AGE_SECS;

/// `nextUpdate - thisUpdate` of both CRLs (days).
pub const CRL_VALIDITY_DAYS: u64 = 7;
/// CRLs are re-signed on revocation, and when fetched while older than this (half of the
/// `nextUpdate` horizon).
pub const CRL_REFRESH_SECS: u64 = CRL_VALIDITY_DAYS * 86_400 / 2;

/// DNS proof for a Track B URI SAN: the URI host must be one of the order's DNS identifiers
/// (which are validated by the same order before finalization).
fn order_validates_host(order_domains: &[String], host: &str) -> Result<(), String> {
    if order_domains.iter().any(|d| d == host) {
        Ok(())
    } else {
        Err("the URI host must also be a dns identifier of this order".into())
    }
}

fn is_safe_uri_san(uri: &str) -> bool {
    !uri.is_empty()
        && uri.len() <= 256
        && uri.contains("://")
        && uri.bytes().all(|b| b.is_ascii_graphic())
        && !uri.to_lowercase().starts_with("dns:")
}

#[derive(Clone, Debug, Deserialize)]
struct JwsFlattened {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize)]
struct JwsProtectedHeader {
    alg: String,
    #[serde(default)]
    nonce: Option<String>,
    url: String,
    #[serde(default)]
    jwk: Option<AcmeJwk>,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AcmeAccountStatus {
    Valid,
    Deactivated,
}

impl AcmeAccountStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Deactivated => "deactivated",
        }
    }
}

/// Lightweight RFC 8555 ACME protocol metadata keyed directly by the unified 16-byte `AccountId`.
///
/// Authoritative public key credentials (`credentials`) and the quantum ratchet (`pq_lock`) live
/// exclusively on-chain in `QuantumTrustChain.accounts[&account_id]` (single source of truth,
/// zero split-brain!). PII (`contacts`) stays off-chain and `deactivated` only halts ACME access
/// without freezing on-chain `QTN` balances or stake.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAccountMeta {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub active_cred_id: String,
    #[cbor(key = 3)]
    pub thumbprint: String,
    #[cbor(key = 4)]
    pub contacts: Vec<String>,
    #[cbor(key = 5)]
    pub status: AcmeAccountStatus,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
}

/// Compatibility alias for [`AcmeAccountMeta`].
pub type AcmeAccount = AcmeAccountMeta;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAuthz {
    #[cbor(key = 1)]
    pub authz_id: String,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub account_id: AccountId,
    #[cbor(key = 4)]
    pub domain: String,
    #[cbor(key = 5)]
    pub wildcard: bool,
    #[cbor(key = 6)]
    pub status: String,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_chall_id: Option<String>,
    #[cbor(key = 8)]
    pub dns_chall_id: String,
    #[cbor(key = 9)]
    pub token: String,
    #[cbor(key = 10)]
    pub http_chall_status: String,
    #[cbor(key = 11)]
    pub dns_chall_status: String,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<SignedNodeAcmeAttestation>,
    /// UNIX time of the last successful RFC 8659 CAA check (0 = not checked / CAA disabled).
    #[cbor(key = 13)]
    #[serde(default)]
    pub caa_checked_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeOrder {
    #[cbor(key = 1)]
    pub order_id: String,
    #[cbor(key = 2)]
    pub account_id: AccountId,
    #[cbor(key = 3)]
    pub domains: Vec<String>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_sans: Vec<String>,
    #[cbor(key = 5)]
    pub profile_name: String, // "tls-server" | "shortlived" | "tls-client" | "mtls"
    #[cbor(key = 6)]
    pub status: String,
    #[cbor(key = 7)]
    pub expires_rfc3339: String,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authz_ids: Vec<String>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial_hex: Option<String>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_cert_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CertAriMeta {
    #[cbor(key = 1)]
    pub serial_be: ByteBuf,
    #[cbor(key = 2)]
    pub cert_id: String,
    #[cbor(key = 3)]
    pub ari_cert_id: String,
    #[cbor(key = 4)]
    pub profile_name: String,
    #[cbor(key = 5)]
    pub not_before_unix: u64,
    #[cbor(key = 6)]
    pub not_after_unix: u64,
    #[cbor(key = 7)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IccsaRegisterRequest {
    pub identity_uri: String,
    pub spki_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IccsaRevokeRequest {
    pub identity_uri: String,
    #[serde(default)]
    pub reason_code: u8,
}

/// Explicit K0 input. No fallback from an unknown ID to an implicit MPK.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyedVetKdDeriveHttpRequest {
    /// Lowercase hexadecimal, exactly 32 bytes.
    pub master_key_id: String,
    pub scope: VetKdIdentityScope,
    pub identity_suffix: String,
    pub transport: crate::pq_vetkd::TransportKeyRef,
}

impl KeyedVetKdDeriveHttpRequest {
    pub fn resolve(self, chain: &str, key: &[u8; 32]) -> Result<VetKdDeriveHttpRequest, String> {
        if self.master_key_id != hex::encode(key) {
            return Err("UNKNOWN_MASTER".into());
        }
        let tpk = self
            .transport
            .resolve_legacy(chain, &self.scope, &self.identity_suffix)?;
        Ok(VetKdDeriveHttpRequest {
            identity_suffix: self.identity_suffix,
            scope: Some(self.scope),
            ciphertext: None,
            transport_public_key: tpk,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VetKdDeriveHttpRequest {
    /// Identity suffix (`sub_identity`). When `scope` is omitted, gateway scopes to
    /// `"sys:vetkd::acme-gateway"` + `"{account_id}:{identity_suffix}"`.
    pub identity_suffix: String,
    /// Optional explicit V3 [`VetKdIdentityScope`] (`AccountPrivate`, `VerifiedDomain`, `TimeLock`).
    #[serde(default)]
    pub scope: Option<VetKdIdentityScope>,
    /// Optional ciphertext (`None` for pure offline V3 identity-key extraction!).
    #[serde(default)]
    pub ciphertext: Option<PqVetKdCiphertext>,
    pub transport_public_key: PqTransportPublicKey,
}

/// Canonical CBOR record for an issued IETF PLANTS MTC order (`zero` `*_hex` fields; Red Line #3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct IssuedMtcCertMeta {
    #[cbor(key = 1)]
    pub cert_id: String,
    #[cbor(key = 2)]
    pub track: MtcCaTrack,
    #[cbor(key = 3)]
    pub log_number: u16,
    #[cbor(key = 4)]
    pub index: u64,
    #[cbor(key = 5)]
    pub serial_u64: u64,
    #[cbor(key = 6)]
    pub tbs_entry_der: ByteBuf,
    #[cbor(key = 7)]
    pub spki_der: ByteBuf,
    #[cbor(key = 8)]
    pub standalone_cert_der: ByteBuf,
    #[cbor(key = 9)]
    pub issued_unix: u64,
    #[cbor(key = 10)]
    pub not_after_unix: u64,
    #[cbor(key = 11)]
    pub subject_pk: ByteArray<PK_BYTES>,
}

/// Durable post-settlement MTC finalize progress record (`M13`): binds an ACME `order_id` to its
/// committed `(track, log_number, index, serial_u64)` leaf and `fee_receipt_json` immediately
/// after `settle_gateway_operation` succeeds so any subsequent checkpoint/cosigner/DER/IO failure
/// or cold restart resumes idempotently without double-charging Gas or appending a second leaf!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SettledMtcOrderProgress {
    #[cbor(key = 1)]
    pub order_id: String,
    #[cbor(key = 2)]
    pub cert_id: String,
    #[cbor(key = 3)]
    pub track: MtcCaTrack,
    #[cbor(key = 4)]
    pub log_number: u16,
    #[cbor(key = 5)]
    pub index: u64,
    #[cbor(key = 6)]
    pub serial_u64: u64,
    #[cbor(key = 7)]
    pub tbs_entry_der: ByteBuf,
    #[cbor(key = 8)]
    pub spki_der: ByteBuf,
    #[cbor(key = 9)]
    pub subject_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 10)]
    pub not_before_unix: u64,
    #[cbor(key = 11)]
    pub not_after_unix: u64,
    #[cbor(key = 12)]
    pub fee_receipt_json: String,
}

/// Dual-track CBOR response returned by `GET /pki/mtc/tree-head?format=cbor` (`A09`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcDualTrackTreeHeadCbor {
    #[cbor(key = 1)]
    pub mtc_window_id: u64,
    #[cbor(key = 2)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 3)]
    pub track_a_log_number: u16,
    #[cbor(key = 4)]
    pub track_a_tree_size: u64,
    #[cbor(key = 5)]
    pub track_a_root_hash: ByteArray<32>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_a_checkpoint: Option<MtcCheckpoint>,
    #[cbor(key = 7)]
    pub track_b_log_number: u16,
    #[cbor(key = 8)]
    pub track_b_tree_size: u64,
    #[cbor(key = 9)]
    pub track_b_root_hash: ByteArray<32>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track_b_checkpoint: Option<MtcCheckpoint>,
}

#[derive(Clone, Debug, Deserialize)]
struct FaucetHttpRequest {
    account_id: String,
    #[serde(default)]
    derivation_nonce: Option<String>,
    #[serde(default)]
    cred_id: Option<String>,
    #[serde(default)]
    alg: Option<String>, // "ML-DSA-65" | "ES256"
    #[serde(default)]
    public_key_hex: Option<String>,
    #[serde(default)]
    pq_lock: bool,
    /// Hex `COSE_Sign1` Proof-of-Possession (mandatory when the account does not exist yet).
    #[serde(default)]
    pop_hex: Option<String>,
    #[serde(default)]
    add_bond_uqtn: u64,
    #[serde(default)]
    add_liquid_uqtn: u64,
    #[serde(default)]
    add_gas: u64,
}

/// Complete CBOR-serializable gateway + chain snapshot stored atomically at `<data_dir>/state.cbor`.
#[derive(Clone, Debug, Cbor)]
pub(crate) struct GatewayPersistentSnapshot {
    #[cbor(key = 1)]
    pub(crate) schema_version: u32,
    #[cbor(key = 2)]
    pub(crate) root_cert_der: ByteBuf,
    #[cbor(key = 3)]
    pub(crate) ica_cert_der: ByteBuf,
    #[cbor(key = 4)]
    pub(crate) latest_crl_der: ByteBuf,
    #[cbor(key = 6)]
    pub(crate) mtc_window_id: u64,
    #[cbor(key = 7)]
    pub(crate) next_vetkd_session: u64,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sponsor_accounts: Vec<(String, AccountId)>,
    // Keys 9/10 (gateway-local ICCSA index/owners) retired in schema 7: identities now live in
    // the on-chain `QuantumTrustChain::identity_registry` (`chain_snapshot`, ledger key 23).
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) blocks: Vec<PkiBlockHeader>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) accounts: Vec<AcmeAccountMeta>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) orders: Vec<AcmeOrder>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) authzs: Vec<AcmeAuthz>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) chall_to_authz: Vec<(String, (String, String))>, // chall_id -> (authz_id, "http-01"|"dns-01")
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) issued_certs_pem_chain: Vec<(String, String)>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cert_id_to_account: Vec<(String, AccountId)>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) cert_ari_meta: Vec<CertAriMeta>,
    #[cbor(key = 19)]
    pub(crate) chain_snapshot: ChainLedgerSnapshot,
    /// Last issued CRL number (persisted so RFC 5280 §5.2.3 monotonicity survives restarts).
    #[cbor(key = 20)]
    #[serde(default)]
    pub(crate) last_crl_number: u64,
    /// `thisUpdate` (UNIX s) of `latest_crl_der`.
    #[cbor(key = 21)]
    #[serde(default)]
    pub(crate) crl_this_update_unix: u64,
    /// Persisted IETF PLANTS MTC order records (Standalone + Landmark-Relative assembly).
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) issued_mtc_certs: Vec<IssuedMtcCertMeta>,
    /// Persisted per-track last Landmark promotion timestamp (`M05`, `M06`).
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) mtc_last_landmark_unix: Vec<(MtcCaTrack, u64)>,
    /// Persisted settled MTC orders awaiting idempotent post-settlement completion (`M13`).
    #[cbor(key = 24)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) pending_settled_mtc_orders: Vec<SettledMtcOrderProgress>,
}

/// Default Landmark progression interval (`1 hour = 3,600 s`, `draft-09` §6.4.2).
pub const DEFAULT_MTC_LANDMARK_INTERVAL_SECS: u64 = 3_600;

/// Public endpoint metadata for an independent external Mirror Cosigner service (`M02`, `MT-08`:
/// `AcmeGatewayState` holds ONLY `ML-DSA-44` public key + TCP/HTTP address, NEVER mirror private keys!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalMirrorCosignerEndpoint {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub pk_bytes: [u8; ML_DSA_44_PK_BYTES],
    pub rpc_addr: SocketAddr,
}

/// Authenticated `/cosign` RPC trigger (`MT-05`: carries NO `source_http_addr`, NO `ca_pk_bytes`,
/// and NO caller-supplied `now_unix`, preventing SSRF, TOFU key poisoning, and clock spoofing).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct MirrorCosignRpcRequest {
    #[cbor(key = 1)]
    track: MtcCaTrack,
    #[cbor(key = 2)]
    log_no: u16,
    #[cbor(key = 3)]
    request_unix_secs: u64,
    #[cbor(key = 4)]
    request_nonce: ByteArray<16>,
    #[cbor(key = 5)]
    ca_auth_sig: ByteBuf,
}

fn encode_mirror_cosign_auth_msg(
    track: MtcCaTrack,
    log_no: u16,
    request_unix_secs: u64,
    request_nonce: &[u8; 16],
) -> [u8; 54] {
    let mut out = [0u8; 54];
    out[..27].copy_from_slice(b"QTN-MIRROR-COSIGN-AUTH-V2|\x00");
    out[26] = match track {
        MtcCaTrack::TrackAPublicWebPki => 1,
        MtcCaTrack::TrackBSovereignAgent => 2,
    };
    out[27..29].copy_from_slice(&log_no.to_be_bytes());
    out[29..37].copy_from_slice(&request_unix_secs.to_be_bytes());
    out[37..53].copy_from_slice(request_nonce);
    out[53] = 0x44;
    out
}

/// Full checkpoint + covering-subtree cosignature bundle returned by an independent Mirror Cosigner (`M03`, `MT-08`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MirrorCosignBundle {
    #[cbor(key = 1)]
    pub checkpoint_sig: MtcCosignature,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_covering_sig: Option<MtcCosignature>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_covering_sig: Option<MtcCosignature>,
    /// Independent witness observation timestamp signed into `checkpoint_sig` (`MT-08`).
    #[cbor(key = 4)]
    pub witness_timestamp_unix: u64,
}

#[derive(Clone, Cbor)]
struct PersistedMirrorFrontierCbor {
    #[cbor(key = 1)]
    track: MtcCaTrack,
    #[cbor(key = 2)]
    log_number: u16,
    #[cbor(key = 3)]
    tree_size: u64,
    #[cbor(key = 4)]
    peaks: Vec<ByteArray<32>>,
}

#[derive(Clone, Cbor)]
struct PersistedMirrorVaultCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    cosigner_id: TrustAnchorId,
    #[cbor(key = 3)]
    operator_org: String,
    #[cbor(key = 4)]
    pk_bytes: ByteArray<ML_DSA_44_PK_BYTES>,
    #[cbor(key = 5)]
    sk_bytes: ByteBuf,
    #[cbor(key = 6)]
    frontiers: Vec<PersistedMirrorFrontierCbor>,
}

impl Drop for PersistedMirrorVaultCbor {
    fn drop(&mut self) {
        self.sk_bytes.as_mut().zeroize();
    }
}

/// Lifecycle & availability handle for an isolated independent [`MtcMirrorCosignerDaemon`] (`M02`).
#[derive(Clone)]
pub struct MtcMirrorCosignerDaemonHandle {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub rpc_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    online_flag: Arc<AtomicBool>,
}

impl MtcMirrorCosignerDaemonHandle {
    pub fn stop(&self) {
        if self.stop_flag.swap(true, Ordering::SeqCst) {
            return;
        }
        poke_gateway_listener(self.rpc_addr);
    }

    /// Simulates network partition / outage on this independent mirror cosigner (`M02`, `M13`).
    pub fn set_online(&self, online: bool) {
        self.online_flag.store(online, Ordering::SeqCst);
    }

    pub fn is_online(&self) -> bool {
        self.online_flag.load(Ordering::SeqCst)
    }
}

/// Standalone pull-based HTTP Mirror Cosigner auditor & `ML-DSA-44` signer (`M02`, `M03`, `MT-05..08`).
///
/// Requires locally pinned CA Cosigner public keys (zero TOFU over HTTP), pulls
/// `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` over bounded-deadline TCP/HTTP,
/// verifies the CA Cosigner signature, enforces same-size root equality (`tree_size == prev_size`),
/// verifies RFC 9162 consistency proof (`prev_size -> tree_size`) + covering subtree inclusion,
/// advances its persisted [`MtcSingleLogFrontier`] leaf-by-leaf over audited incremental entries
/// `prev_size..tree_size` to prove `frontier.root_hash() == cp.root_hash`, persists the frontier
/// before signing, and emits BOTH `witness_timestamp_unix > 0` checkpoint AND `timestamp == 0`
/// covering-subtree `ML-DSA-44` cosignatures.
pub struct MtcHttpMirrorCosignerClient {
    pub cosigner_id: TrustAnchorId,
    pub operator_org: String,
    pub ca_id: TrustAnchorId,
    pub track: MtcCaTrack,
    pub pen: u64,
    pub pk_bytes: [u8; ML_DSA_44_PK_BYTES],
    signing_key: Arc<ml_dsa_44::PrivateKey>,
    verified_frontiers: BTreeMap<(MtcCaTrack, u16), MtcSingleLogFrontier>,
    pinned_ca_pks: BTreeMap<MtcCaTrack, MirrorSource>,
    vault_path: Option<PathBuf>,
}

#[test]
fn mtc_isolated_mirror_vault_round_trip() {
    let dir = std::env::temp_dir().join(format!("qtn-mtc-vault-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let open = || {
        MtcHttpMirrorCosignerClient::load_or_generate_isolated(
            Some(dir.join("vault.cbor")),
            TrustAnchorId::from_arcs(&[32_473, 1]).unwrap(),
            "mirror-org",
            QTN_DEFAULT_PEN,
        )
        .unwrap()
    };
    let mut client = open();
    let pk = ml_dsa_44::PublicKey::try_from_bytes(client.pk_bytes).unwrap();
    client.verified_frontiers.insert(
        (MtcCaTrack::TrackAPublicWebPki, 1),
        MtcSingleLogFrontier::new(1),
    );
    client.persist_vault().unwrap();
    let restored = open();
    assert_eq!(
        restored.trusted_cosigner_key(),
        client.trusted_cosigner_key()
    );
    assert_eq!(restored.verified_frontiers, client.verified_frontiers);
    let signature = restored
        .signing_key
        .try_sign(b"vault round trip", b"")
        .unwrap();
    assert!(pk.verify(b"vault round trip", &signature, b""));
    fs::remove_dir_all(dir).unwrap();
}

impl MtcHttpMirrorCosignerClient {
    pub fn from_seed(
        seed: &[u8; 32],
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        track: MtcCaTrack,
        pen: u64,
    ) -> Self {
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
        Self {
            cosigner_id,
            operator_org: operator_org.into(),
            ca_id: track.ca_id(pen),
            track,
            pen,
            pk_bytes: pk.into_bytes(),
            signing_key: Arc::new(sk),
            verified_frontiers: BTreeMap::new(),
            pinned_ca_pks: BTreeMap::new(),
            vault_path: None,
        }
    }

    /// Loads an existing `0o600` isolated mirror vault from `vault_path`, or generates a fresh
    /// independent `ML-DSA-44` keypair directly from OS CSPRNG (NEVER from `genesis_seed`, `M02`, `MT-08`)!
    pub fn load_or_generate_isolated(
        vault_path: Option<PathBuf>,
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        pen: u64,
    ) -> Result<Self, String> {
        let org = operator_org.into();
        if let Some(ref vp) = vault_path {
            if let Some(loaded) = load_cbor_if_exists::<PersistedMirrorVaultCbor>(vp)? {
                if loaded.schema_version != STORAGE_SCHEMA_VERSION {
                    return Err(format!(
                        "unsupported mirror vault schema_version {} (expected {})",
                        loaded.schema_version, STORAGE_SCHEMA_VERSION
                    ));
                }
                if loaded.cosigner_id != cosigner_id {
                    return Err("MIRROR_VAULT_COSIGNER_ID_MISMATCH".into());
                }
                let mut sk_arr = [0u8; ML_DSA_44_SK_BYTES];
                if loaded.sk_bytes.len() != ML_DSA_44_SK_BYTES {
                    return Err("MIRROR_VAULT_INVALID_SK_LEN".into());
                }
                sk_arr.copy_from_slice(&loaded.sk_bytes);
                let _ = ml_dsa_44::PublicKey::try_from_bytes(*loaded.pk_bytes)
                    .map_err(|_| "MIRROR_VAULT_INVALID_PK".to_string())?;
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(sk_arr).map_err(|_| {
                    sk_arr.zeroize();
                    "MIRROR_VAULT_INVALID_SK".to_string()
                })?;
                sk_arr.zeroize();
                let mut frontiers = BTreeMap::new();
                for pf in &loaded.frontiers {
                    if pf.peaks.len() != 48 {
                        return Err("MIRROR_VAULT_INVALID_FRONTIER_PEAKS_LEN".into());
                    }
                    let mut peaks = [ByteArray::new([0u8; 32]); 48];
                    peaks.copy_from_slice(&pf.peaks);
                    frontiers.insert(
                        (pf.track, pf.log_number),
                        MtcSingleLogFrontier {
                            log_number: pf.log_number,
                            tree_size: pf.tree_size,
                            peaks,
                        },
                    );
                }
                return Ok(Self {
                    cosigner_id,
                    operator_org: loaded.operator_org.clone(),
                    ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(pen),
                    track: MtcCaTrack::TrackAPublicWebPki,
                    pen,
                    pk_bytes: *loaded.pk_bytes,
                    signing_key: Arc::new(sk),
                    verified_frontiers: frontiers,
                    pinned_ca_pks: BTreeMap::new(),
                    vault_path,
                });
            }
        }
        let mut rng = os_seeded_rng();
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
        xi.zeroize();
        let client = Self {
            cosigner_id,
            operator_org: org,
            ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(pen),
            track: MtcCaTrack::TrackAPublicWebPki,
            pen,
            pk_bytes: pk.into_bytes(),
            signing_key: Arc::new(sk),
            verified_frontiers: BTreeMap::new(),
            pinned_ca_pks: BTreeMap::new(),
            vault_path,
        };
        client.persist_vault()?;
        Ok(client)
    }

    pub fn pin_ca_public_key(&mut self, track: MtcCaTrack, ca_pk: [u8; ML_DSA_44_PK_BYTES]) {
        self.pinned_ca_pks.remove(&track);
        if let Ok(pk) = ml_dsa_44::PublicKey::try_from_bytes(ca_pk) {
            self.pinned_ca_pks.insert(
                track,
                MirrorSource {
                    ca_pk: Arc::new(pk),
                    idle: Default::default(),
                },
            );
        }
    }

    fn persist_vault(&self) -> Result<(), String> {
        let Some(ref vp) = self.vault_path else {
            return Ok(());
        };
        let frontiers = self
            .verified_frontiers
            .iter()
            .map(|(&(t, no), f)| PersistedMirrorFrontierCbor {
                track: t,
                log_number: no,
                tree_size: f.tree_size,
                peaks: f.peaks.to_vec(),
            })
            .collect();
        let raw_sk = zeroize::Zeroizing::new(self.signing_key.as_ref().clone().into_bytes());
        let mut vault = PersistedMirrorVaultCbor {
            schema_version: STORAGE_SCHEMA_VERSION,
            cosigner_id: self.cosigner_id.clone(),
            operator_org: self.operator_org.clone(),
            pk_bytes: ByteArray::new(self.pk_bytes),
            sk_bytes: ByteBuf::from(raw_sk.to_vec()),
            frontiers,
        };
        let result = save_cbor_atomic(vp, &vault, true);
        vault.sk_bytes.as_mut().zeroize();
        result
    }

    pub fn trusted_cosigner_key(&self) -> TrustedCosignerKey {
        TrustedCosignerKey {
            cosigner_id: self.cosigner_id.clone(),
            operator_org_id: self.operator_org.clone(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: self.pk_bytes.to_vec(),
        }
    }

    fn resolve_pinned_ca_pk(&self, track: MtcCaTrack) -> Result<MirrorSource, String> {
        self.pinned_ca_pks
            .get(&track)
            .cloned()
            .ok_or_else(|| format!("MIRROR_CA_PK_NOT_PINNED: track={}", track.slug()))
    }

    fn snapshot_audit_state(
        &self,
        track: MtcCaTrack,
        log_no: u16,
    ) -> Result<(MirrorSource, MtcSingleLogFrontier, u64), String> {
        if !track.allows_log_number(log_no) {
            return Err(format!("MIRROR_LOG_NUMBER_OUTSIDE_TRACK_PARTITION: {log_no}"));
        }
        let ca_pk_arr = self.resolve_pinned_ca_pk(track)?;
        let prev_frontier = self
            .verified_frontiers
            .get(&(track, log_no))
            .copied()
            .unwrap_or_else(|| MtcSingleLogFrontier::new(log_no));
        Ok((ca_pk_arr, prev_frontier, self.pen))
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_audited_and_sign(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        base_prev_size: u64,
        staged_frontier: Option<MtcSingleLogFrontier>,
        cp: &MtcCheckpoint,
        right_needed: bool,
        witness_timestamp_unix: u64,
    ) -> Result<MirrorCosignBundle, String> {
        let cur_frontier = self
            .verified_frontiers
            .get(&(track, log_no))
            .copied()
            .unwrap_or_else(|| MtcSingleLogFrontier::new(log_no));
        if cp.tree_size < cur_frontier.tree_size {
            return Err("MIRROR_SPLIT_VIEW_TREE_SIZE_REGRESSION".into());
        }
        if cp.tree_size == cur_frontier.tree_size {
            if *cp.root_hash != cur_frontier.root_hash() {
                return Err("MIRROR_SPLIT_VIEW_SAME_SIZE_ROOT_MISMATCH".into());
            }
        } else if let Some(next_frontier) = staged_frontier {
            if cur_frontier.tree_size != base_prev_size {
                return Err("MIRROR_CONCURRENT_FRONTIER_ADVANCE_RETRY".into());
            }
            // Persist BEFORE publishing/signing: if `persist_vault()` fails, restore the exact
            // previous in-memory frontier so a retry never hits the same-size signing shortcut
            // on an unpersisted tree head (`M02`).
            let prev_entry = self.verified_frontiers.insert((track, log_no), next_frontier);
            if let Err(e) = self.persist_vault() {
                match prev_entry {
                    Some(old) => {
                        self.verified_frontiers.insert((track, log_no), old);
                    }
                    None => {
                        self.verified_frontiers.remove(&(track, log_no));
                    }
                }
                return Err(e);
            }
        }

        let ca_id = track.ca_id(self.pen);
        let log_id = ca_id.issuance_log_id(log_no)?;
        let sk = &self.signing_key;
        let cp_sig = sign_cosigned_subtree_mldsa44(
            sk,
            &CosignedSubtree {
                cosigner_id: self.cosigner_id.clone(),
                timestamp: witness_timestamp_unix,
                log_id: log_id.clone(),
                start: 0,
                end: cp.tree_size,
                subtree_hash: *cp.root_hash,
            },
        )?;
        let checkpoint_sig = MtcCosignature {
            cosigner_id: self.cosigner_id.clone(),
            signature: ByteBuf::from(cp_sig),
        };
        let left_covering_sig = if cp.left_covering.start < cp.left_covering.end {
            let s = sign_cosigned_subtree_mldsa44(
                sk,
                &CosignedSubtree {
                    cosigner_id: self.cosigner_id.clone(),
                    timestamp: 0,
                    log_id: log_id.clone(),
                    start: cp.left_covering.start,
                    end: cp.left_covering.end,
                    subtree_hash: *cp.left_covering.subtree_hash,
                },
            )?;
            Some(MtcCosignature {
                cosigner_id: self.cosigner_id.clone(),
                signature: ByteBuf::from(s),
            })
        } else {
            None
        };
        let right_covering_sig = if right_needed {
            let s = sign_cosigned_subtree_mldsa44(
                sk,
                &CosignedSubtree {
                    cosigner_id: self.cosigner_id.clone(),
                    timestamp: 0,
                    log_id,
                    start: cp.right_covering.start,
                    end: cp.right_covering.end,
                    subtree_hash: *cp.right_covering.subtree_hash,
                },
            )?;
            Some(MtcCosignature {
                cosigner_id: self.cosigner_id.clone(),
                signature: ByteBuf::from(s),
            })
        } else {
            None
        };

        Ok(MirrorCosignBundle {
            checkpoint_sig,
            left_covering_sig,
            right_covering_sig,
            witness_timestamp_unix,
        })
    }

    /// Pulls `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/entries/*}` from `addr`,
    /// verifies the pinned CA Cosigner signature, same-size root equality, append-only consistency,
    /// leaf-by-leaf incremental root matching via [`MtcSingleLogFrontier`], and covering-subtree
    /// proofs, persists the frontier, and returns BOTH checkpoint (`witness_timestamp_unix > 0`) AND
    /// covering-subtree (`timestamp == 0`) `ML-DSA-44` cosignatures (`M03`, `MT-05..08`).
    pub fn pull_audit_and_cosign_bundle_for_track(
        &mut self,
        addr: SocketAddr,
        track: MtcCaTrack,
        log_no: u16,
        witness_now_unix: u64,
    ) -> Result<(MtcCheckpoint, MirrorCosignBundle), String> {
        let witness_ts = witness_now_unix.max(1);
        let (ca_pk_arr, prev_frontier, pen) = self.snapshot_audit_state(track, log_no)?;
        let (cp, staged_frontier, right_needed) = audit_upstream_mtc_log_without_lock(
            addr,
            track,
            log_no,
            pen,
            ca_pk_arr,
            prev_frontier,
            witness_ts,
        )?;
        let bundle = self.commit_audited_and_sign(
            track,
            log_no,
            prev_frontier.tree_size,
            staged_frontier,
            &cp,
            right_needed,
            witness_ts,
        )?;
        Ok((cp, bundle))
    }

    /// Convenience wrapper auditing `self.track` at `log_no` and returning `(checkpoint, checkpoint_sig)`.
    pub fn pull_audit_and_cosign_over_http(
        &mut self,
        addr: SocketAddr,
        log_no: u16,
        now_unix: u64,
    ) -> Result<(MtcCheckpoint, MtcCosignature), String> {
        let track = self.track;
        let (cp, bundle) =
            self.pull_audit_and_cosign_bundle_for_track(addr, track, log_no, now_unix)?;
        Ok((cp, bundle.checkpoint_sig))
    }
}

/// Lock-free upstream HTTP pull and cryptographic audit (`MT-06`: executes completely outside the
/// mirror daemon's frontier `Mutex` so slow upstream network I/O never stalls other threads).
fn audit_upstream_mtc_log_without_lock(
    addr: SocketAddr,
    track: MtcCaTrack,
    log_no: u16,
    pen: u64,
    source: MirrorSource,
    prev_frontier: MtcSingleLogFrontier,
    witness_now_unix: u64,
) -> Result<(MtcCheckpoint, Option<MtcSingleLogFrontier>, bool), String> {
    let ca_id = track.ca_id(pen);
    let ca_pk = &source.ca_pk;
    let slug = track.slug();
    let (status_cp, cp_bytes) = source.get(
        addr,
        &format!("/mtc/{slug}/{log_no}/checkpoint"),
        Some("application/cbor"),
    )?;
    if status_cp != 200 {
        return Err(format!("MIRROR_HTTP_CHECKPOINT_STATUS_{status_cp}"));
    }
    let cp: MtcCheckpoint =
        cbor2::from_slice(&cp_bytes).map_err(|e| format!("MIRROR_DECODE_CHECKPOINT: {e}"))?;
    if cp.ca_id != ca_id || cp.log_number != log_no || cp.timestamp_unix == 0 {
        return Err("MIRROR_CHECKPOINT_ORIGIN_OR_TIMESTAMP_MISMATCH".into());
    }
    cp.validate_covering_ranges()?;
    if witness_now_unix.abs_diff(cp.timestamp_unix) > MIRROR_MAX_CLOCK_SKEW_SECS {
        return Err(format!(
            "MIRROR_CHECKPOINT_CLOCK_SKEW_EXCEEDED: witness={witness_now_unix}, ca={}",
            cp.timestamp_unix
        ));
    }

    let log_id = ca_id.issuance_log_id(log_no)?;
    verify_ca_cosig_in_list(
        &ca_id,
        ca_pk,
        &CosignedSubtree {
            cosigner_id: ca_id.clone(),
            timestamp: cp.timestamp_unix,
            log_id: log_id.clone(),
            start: 0,
            end: cp.tree_size,
            subtree_hash: *cp.root_hash,
        },
        &cp.checkpoint_signatures,
    )?;
    if cp.left_covering.start < cp.left_covering.end {
        verify_ca_cosig_in_list(
            &ca_id,
            ca_pk,
            &CosignedSubtree {
                cosigner_id: ca_id.clone(),
                timestamp: 0,
                log_id: log_id.clone(),
                start: cp.left_covering.start,
                end: cp.left_covering.end,
                subtree_hash: *cp.left_covering.subtree_hash,
            },
            &cp.left_subtree_signatures,
        )?;
    }
    let right_needed = cp.right_covering.start < cp.right_covering.end
        && !(cp.left_covering.start == 0
            && cp.left_covering.end == cp.tree_size
            && cp.right_covering.start == cp.right_covering.end);
    if right_needed {
        verify_ca_cosig_in_list(
            &ca_id,
            ca_pk,
            &CosignedSubtree {
                cosigner_id: ca_id.clone(),
                timestamp: 0,
                log_id,
                start: cp.right_covering.start,
                end: cp.right_covering.end,
                subtree_hash: *cp.right_covering.subtree_hash,
            },
            &cp.right_subtree_signatures,
        )?;
    }

    let (status_lm, lm_bytes) =
        source.get(addr, &format!("/mtc/{slug}/{log_no}/landmarks"), None)?;
    if status_lm != 200 {
        return Err(format!("MIRROR_HTTP_LANDMARKS_STATUS_{status_lm}"));
    }
    let lm_text =
        String::from_utf8(lm_bytes).map_err(|_| "MIRROR_LANDMARKS_NOT_UTF8".to_string())?;
    let _ = MtcLandmarkBundle::decode_c2sp_landmarks_text(&lm_text, witness_now_unix)?;

    let prev_size = prev_frontier.tree_size;
    let prev_root = prev_frontier.root_hash();
    if cp.tree_size < prev_size {
        return Err("MIRROR_SPLIT_VIEW_TREE_SIZE_REGRESSION".into());
    }
    let next_frontier_opt = if cp.tree_size == prev_size {
        if *cp.root_hash != prev_root {
            return Err("MIRROR_SPLIT_VIEW_SAME_SIZE_ROOT_MISMATCH".into());
        }
        None
    } else {
        if prev_size > 0 {
            let (st_cons, proof) = source.get(
                addr,
                &format!(
                    "/mtc/{slug}/{log_no}/consistency?old={prev_size}&new={}",
                    cp.tree_size
                ),
                None,
            )?;
            if st_cons != 200 {
                return Err(format!("MIRROR_HTTP_CONSISTENCY_STATUS_{st_cons}"));
            }
            verify_subtree_consistency_proof(
                cp.tree_size,
                0,
                prev_size,
                &prev_root,
                &*cp.root_hash,
                &proof,
            )
            .map_err(|e| format!("MIRROR_HTTP_CONSISTENCY_FAILED: {e:?}"))?;
        }

        let mut staged_frontier = prev_frontier;
        let first_tile = prev_size / (MTC_TILE_WIDTH as u64);
        let skip_in_first_tile = (prev_size % (MTC_TILE_WIDTH as u64)) as usize;
        let total_full_tiles = cp.tree_size / (MTC_TILE_WIDTH as u64);
        let rem_entries = (cp.tree_size % (MTC_TILE_WIDTH as u64)) as u16;
        for t_idx in first_tile..total_full_tiles {
            let rel = format_c2sp_entry_bundle_path(t_idx, None);
            let (st_t, bundle) = source.get(addr, &format!("/mtc/{slug}/{log_no}/{rel}"), None)?;
            if st_t != 200 {
                return Err(format!("MIRROR_HTTP_FULL_ENTRY_TILE_STATUS_{st_t}"));
            }
            let skip = if t_idx == first_tile {
                skip_in_first_tile
            } else {
                0
            };
            crate::mtc_plants::tiled_log::audit_and_fold_entry_bundle(
                &bundle,
                MTC_TILE_WIDTH,
                skip,
                track,
                &ca_id,
                &mut staged_frontier,
            )?;
        }
        if rem_entries > 0 {
            let rel = format_c2sp_entry_bundle_path(total_full_tiles, Some(rem_entries));
            let (st_t, bundle) = source.get(addr, &format!("/mtc/{slug}/{log_no}/{rel}"), None)?;
            if st_t != 200 {
                return Err(format!("MIRROR_HTTP_PARTIAL_ENTRY_TILE_STATUS_{st_t}"));
            }
            let skip = if total_full_tiles == first_tile {
                skip_in_first_tile
            } else {
                0
            };
            crate::mtc_plants::tiled_log::audit_and_fold_entry_bundle(
                &bundle,
                rem_entries as usize,
                skip,
                track,
                &ca_id,
                &mut staged_frontier,
            )?;
        }
        if staged_frontier.tree_size != cp.tree_size || staged_frontier.root_hash() != *cp.root_hash {
            return Err("MIRROR_INCREMENTAL_LEAF_ROOT_HASH_MISMATCH".into());
        }
        Some(staged_frontier)
    };

    let ((exp_ls, exp_le), (exp_rs, exp_re)) =
        find_covering_subtrees(cp.prev_tree_size, cp.tree_size)?;
    if (cp.left_covering.start, cp.left_covering.end) != (exp_ls, exp_le)
        || (cp.right_covering.start, cp.right_covering.end) != (exp_rs, exp_re)
    {
        return Err("MIRROR_COVERING_SUBTREE_BOUNDS_MISMATCH".into());
    }
    for (s, e, sub_hash) in [
        (
            cp.left_covering.start,
            cp.left_covering.end,
            *cp.left_covering.subtree_hash,
        ),
        (
            cp.right_covering.start,
            cp.right_covering.end,
            *cp.right_covering.subtree_hash,
        ),
    ] {
        if s < e {
            if !is_valid_subtree_in_tree(s, e, cp.tree_size) {
                return Err("MIRROR_INVALID_COVERING_SUBTREE_RANGE".into());
            }
            if s == 0 && e == cp.tree_size {
                if sub_hash != *cp.root_hash {
                    return Err("MIRROR_FULL_COVERING_SUBTREE_HASH_MISMATCH".into());
                }
            } else {
                let (st_sub, sub_proof) = source.get(
                    addr,
                    &format!(
                        "/mtc/{slug}/{log_no}/consistency?start={s}&end={e}&new={}",
                        cp.tree_size
                    ),
                    None,
                )?;
                if st_sub != 200 {
                    return Err(format!("MIRROR_COVERING_CONSISTENCY_STATUS_{st_sub}"));
                }
                verify_subtree_consistency_proof(
                    cp.tree_size,
                    s,
                    e,
                    &sub_hash,
                    &*cp.root_hash,
                    &sub_proof,
                )
                .map_err(|e| format!("MIRROR_COVERING_SUBTREE_PROOF_FAILED: {e:?}"))?;
            }
        }
    }

    Ok((cp, next_frontier_opt, right_needed))
}

/// Independent TCP/HTTP Mirror Cosigner daemon (`M02`, `M03`, `MT-05..08`).
///
/// Owns its isolated `ML-DSA-44` private key (`0o600` vault), pinned upstream `source_http_addr`,
/// pinned CA Cosigner `ML-DSA-44` public keys, and audited [`MtcSingleLogFrontier`] state in a
/// separate service listener; rejects unauthenticated, SSRF, or oversized HTTP requests.
pub struct MtcMirrorCosignerDaemon;

impl MtcMirrorCosignerDaemon {
    pub fn spawn(
        bind_addr: &str,
        vault_path: Option<PathBuf>,
        cosigner_id: TrustAnchorId,
        operator_org: impl Into<String>,
        pen: u64,
        pinned_source_http_addr: SocketAddr,
        pinned_ca_pks: BTreeMap<MtcCaTrack, [u8; ML_DSA_44_PK_BYTES]>,
    ) -> Result<(ExternalMirrorCosignerEndpoint, MtcMirrorCosignerDaemonHandle), String> {
        if pinned_ca_pks.is_empty() {
            return Err("MIRROR_DAEMON_REQUIRES_PINNED_CA_PKS".into());
        }
        let org = operator_org.into();
        let mut client = MtcHttpMirrorCosignerClient::load_or_generate_isolated(
            vault_path,
            cosigner_id.clone(),
            org.clone(),
            pen,
        )?;
        for (&track, &pk) in &pinned_ca_pks {
            client.pin_ca_public_key(track, pk);
        }
        let pk_bytes = client.pk_bytes;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("bind MtcMirrorCosignerDaemon {bind_addr}: {e}"))?;
        let rpc_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let online_flag = Arc::new(AtomicBool::new(true));
        let stop_srv = Arc::clone(&stop_flag);
        let online_srv = Arc::clone(&online_flag);
        if client.pinned_ca_pks.len() != pinned_ca_pks.len() {
            return Err("MIRROR_INVALID_CA_ML_DSA_44_PK".into());
        }
        let pinned_map = Arc::new(client.pinned_ca_pks.clone());
        let shared_client = Arc::new(Mutex::new(client));
        let replay_nonces: Arc<Mutex<VecDeque<([u8; 16], u64)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let active_workers = Arc::new(AtomicUsize::new(0));

        thread::spawn(move || {
            for conn in listener.incoming() {
                if stop_srv.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = conn else {
                    continue;
                };
                if !online_srv.load(Ordering::SeqCst) {
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "text/plain",
                        &[],
                        b"MIRROR_COSIGNER_OFFLINE",
                    );
                    continue;
                }
                if active_workers.load(Ordering::Relaxed) >= MAX_MIRROR_CONCURRENT_CONNS {
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "text/plain",
                        &[],
                        b"MIRROR_COSIGNER_BUSY",
                    );
                    continue;
                }
                let worker_ctr = Arc::clone(&active_workers);
                worker_ctr.fetch_add(1, Ordering::Relaxed);
                let client_arc = Arc::clone(&shared_client);
                let pinned_arc = Arc::clone(&pinned_map);
                let nonces_arc = Arc::clone(&replay_nonces);

                thread::spawn(move || {
                    struct WorkerGuard(Arc<AtomicUsize>);
                    impl Drop for WorkerGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    let _guard = WorkerGuard(worker_ctr);

                    let deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
                    let req = match read_http_request_with_limits(
                        &mut stream,
                        deadline,
                        MAX_MIRROR_RPC_BODY_BYTES,
                    ) {
                        Ok(r) => r,
                        Err(HttpReadError::PayloadTooLarge) => {
                            write_http_response(
                                &mut stream,
                                413,
                                "Payload Too Large",
                                "text/plain",
                                &[],
                                b"MIRROR_RPC_PAYLOAD_TOO_LARGE",
                            );
                            return;
                        }
                        Err(HttpReadError::Malformed) => return,
                    };
                    if req.method != "POST" || req.path != "/cosign" {
                        write_http_response(
                            &mut stream,
                            404,
                            "Not Found",
                            "text/plain",
                            &[],
                            b"not found",
                        );
                        return;
                    }
                    let rpc_req: MirrorCosignRpcRequest = match cbor2::from_slice(&req.body) {
                        Ok(r) => r,
                        Err(e) => {
                            write_http_response(
                                &mut stream,
                                400,
                                "Bad Request",
                                "text/plain",
                                &[],
                                e.to_string().as_bytes(),
                            );
                            return;
                        }
                    };
                    let Some(MirrorSource { ca_pk, .. }) = pinned_arc.get(&rpc_req.track) else {
                        write_http_response(
                            &mut stream,
                            403,
                            "Forbidden",
                            "text/plain",
                            &[],
                            b"MIRROR_TRACK_CA_NOT_PINNED",
                        );
                        return;
                    };
                    let mirror_now = unix_now_secs().max(1);
                    if mirror_now.abs_diff(rpc_req.request_unix_secs) > MIRROR_MAX_CLOCK_SKEW_SECS {
                        write_http_response(
                            &mut stream,
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_TIMESTAMP_SKEW",
                        );
                        return;
                    }
                    let Ok(sig_arr) =
                        <[u8; ML_DSA_44_SIG_BYTES]>::try_from(rpc_req.ca_auth_sig.as_slice())
                    else {
                        write_http_response(
                            &mut stream,
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_SIG_LEN_INVALID",
                        );
                        return;
                    };
                    let auth_msg = encode_mirror_cosign_auth_msg(
                        rpc_req.track,
                        rpc_req.log_no,
                        rpc_req.request_unix_secs,
                        &rpc_req.request_nonce,
                    );
                    if !ca_pk.verify(&auth_msg, &sig_arr, b"") {
                        write_http_response(
                            &mut stream,
                            401,
                            "Unauthorized",
                            "text/plain",
                            &[],
                            b"MIRROR_AUTH_SIGNATURE_INVALID",
                        );
                        return;
                    }
                    {
                        let mut nonces = nonces_arc.lock().unwrap();
                        while let Some(&(_, ts)) = nonces.front() {
                            if mirror_now.saturating_sub(ts) > MIRROR_MAX_CLOCK_SKEW_SECS {
                                nonces.pop_front();
                            } else {
                                break;
                            }
                        }
                        if nonces.iter().any(|(n, _)| n == &*rpc_req.request_nonce) {
                            write_http_response(
                                &mut stream,
                                401,
                                "Unauthorized",
                                "text/plain",
                                &[],
                                b"MIRROR_AUTH_REPLAYED_NONCE",
                            );
                            return;
                        }
                        if nonces.len() >= MIRROR_NONCE_REPLAY_CACHE_CAP {
                            // Never evict live-window nonces (`R2-MT-05`): shed excess traffic with 429.
                            write_http_response(
                                &mut stream,
                                429,
                                "Too Many Requests",
                                "text/plain",
                                &[],
                                b"MIRROR_NONCE_CACHE_FULL",
                            );
                            return;
                        }
                        nonces.push_back((*rpc_req.request_nonce, mirror_now));
                    }

                    // Step 1: Read lightweight frontier snapshot under brief lock.
                    let snap_res = client_arc
                        .lock()
                        .unwrap()
                        .snapshot_audit_state(rpc_req.track, rpc_req.log_no);
                    let (ca_pk_snap, prev_frontier, pen_snap) = match snap_res {
                        Ok(v) => v,
                        Err(e) => {
                            write_http_response(
                                &mut stream,
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                            return;
                        }
                    };

                    // Step 2: Pull & audit upstream log WITHOUT holding `client_arc` Mutex (`MT-06`)!
                    let audit_res = audit_upstream_mtc_log_without_lock(
                        pinned_source_http_addr,
                        rpc_req.track,
                        rpc_req.log_no,
                        pen_snap,
                        ca_pk_snap,
                        prev_frontier,
                        mirror_now,
                    );
                    let (cp, staged_frontier, right_needed) = match audit_res {
                        Ok(v) => v,
                        Err(e) => {
                            write_http_response(
                                &mut stream,
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                            return;
                        }
                    };

                    // Step 3: Commit audited frontier & emit `ML-DSA-44` signatures under brief lock.
                    let commit_res = client_arc.lock().unwrap().commit_audited_and_sign(
                        rpc_req.track,
                        rpc_req.log_no,
                        prev_frontier.tree_size,
                        staged_frontier,
                        &cp,
                        right_needed,
                        mirror_now,
                    );
                    match commit_res {
                        Ok(bundle) => {
                            let body = cbor2::to_canonical_vec(&bundle).unwrap();
                            write_http_response(
                                &mut stream,
                                200,
                                "OK",
                                "application/cbor",
                                &[],
                                &body,
                            );
                        }
                        Err(e) => {
                            write_http_response(
                                &mut stream,
                                422,
                                "Unprocessable Entity",
                                "text/plain",
                                &[],
                                e.as_bytes(),
                            );
                        }
                    }
                });
            }
        });

        let norm_org = org.trim().to_ascii_lowercase();
        Ok((
            ExternalMirrorCosignerEndpoint {
                cosigner_id: cosigner_id.clone(),
                operator_org: norm_org.clone(),
                pk_bytes,
                rpc_addr,
            },
            MtcMirrorCosignerDaemonHandle {
                cosigner_id,
                operator_org: norm_org,
                rpc_addr,
                stop_flag,
                online_flag,
            },
        ))
    }
}

fn verify_ca_cosig_in_list(
    ca_id: &TrustAnchorId,
    ca_pk: &ml_dsa_44::PublicKey,
    target: &CosignedSubtree,
    sigs: &[MtcCosignature],
) -> Result<(), String> {
    let Some(ca_sig) = sigs.iter().find(|s| &s.cosigner_id == ca_id) else {
        return Err("MIRROR_CHECKPOINT_MISSING_CA_COSIGNATURE".into());
    };
    let sig_arr: [u8; ML_DSA_44_SIG_BYTES] = ca_sig
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "MIRROR_CA_COSIG_INVALID_LEN".to_string())?;
    let payload = target.to_signing_bytes()?;
    if !ca_pk.verify(&payload, &sig_arr, b"") {
        return Err("MIRROR_CA_COSIGNATURE_VERIFICATION_FAILED".into());
    }
    Ok(())
}

fn verify_mirror_cosig_for_subtree(
    mirror_id: &TrustAnchorId,
    trust: &MtcVerifierContext,
    sub: &CosignedSubtree,
    cosig: &MtcCosignature,
) -> Result<(), String> {
    if &cosig.cosigner_id != mirror_id {
        return Err("MIRROR_RESPONSE_COSIGNER_ID_MISMATCH".into());
    }
    if !trust.verify_mirror_signature(mirror_id, sub, &cosig.signature)? {
        return Err("MIRROR_RESPONSE_SIGNATURE_INVALID".into());
    }
    Ok(())
}

/// Bounded HTTP/1.1 response reader with strict wall-clock deadline, bounded header line lengths,
/// bounded header count, and pre-allocation `Content-Length` cap (`MT-06`).
fn read_bounded_http_response(
    stream: TcpStream,
    deadline: Instant,
    max_body_bytes: usize,
    err_prefix: &str,
) -> Result<(u16, Vec<u8>, Option<TcpStream>), String> {
    let refresh_deadline = |s: &TcpStream| -> Result<(), String> {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("{err_prefix}_DEADLINE_EXCEEDED"))?;
        s.set_read_timeout(Some(rem)).map_err(|e| e.to_string())
    };
    let read_hdr_line = |reader: &mut BufReader<TcpStream>| -> Result<String, String> {
        refresh_deadline(reader.get_ref())?;
        let mut buf = Vec::new();
        let n = reader
            .take((MAX_HEADER_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("{err_prefix}_READ_HEADER_FAILED: {e}"))?;
        if n == 0 {
            return Err(format!("{err_prefix}_UNEXPECTED_EOF"));
        }
        if buf.len() > MAX_HEADER_LINE_BYTES {
            return Err(format!("{err_prefix}_HEADER_LINE_TOO_LONG"));
        }
        String::from_utf8(buf).map_err(|_| format!("{err_prefix}_HEADER_NOT_UTF8"))
    };

    let mut reader = BufReader::new(stream);
    let status_line = read_hdr_line(&mut reader)?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("{err_prefix}_BAD_STATUS_LINE"))?;

    let mut content_len: Option<usize> = None;
    let mut reusable = status_line.starts_with("HTTP/1.1 ");
    let mut header_count = 0usize;
    loop {
        let line = read_hdr_line(&mut reader)?;
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(format!("{err_prefix}_TOO_MANY_HEADERS"));
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("connection")
                && v.split(',').any(|s| s.trim().eq_ignore_ascii_case("close"))
            {
                reusable = false;
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err(format!("{err_prefix}_UNSUPPORTED_TRANSFER_ENCODING"));
            }
            if k.trim().eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Err(format!("{err_prefix}_DUPLICATE_CONTENT_LENGTH"));
                }
                let parsed: usize = v
                    .trim()
                    .parse()
                    .map_err(|_| format!("{err_prefix}_INVALID_CONTENT_LENGTH"))?;
                if parsed > max_body_bytes {
                    return Err(format!(
                        "{err_prefix}_BODY_TOO_LARGE: {parsed} > {max_body_bytes}"
                    ));
                }
                content_len = Some(parsed);
            }
        }
    }

    let target_cap = content_len.unwrap_or(0).min(64 * 1024);
    let mut body = Vec::with_capacity(target_cap);
    let mut chunk = [0u8; 8192];
    if let Some(expected_len) = content_len {
        while body.len() < expected_len {
            refresh_deadline(reader.get_ref())?;
            let want = (expected_len - body.len()).min(chunk.len());
            let n = reader
                .read(&mut chunk[..want])
                .map_err(|e| format!("{err_prefix}_READ_BODY_FAILED: {e}"))?;
            if n == 0 {
                return Err(format!("{err_prefix}_TRUNCATED_BODY"));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    } else {
        loop {
            refresh_deadline(reader.get_ref())?;
            let n = reader
                .read(&mut chunk)
                .map_err(|e| format!("{err_prefix}_READ_BODY_FAILED: {e}"))?;
            if n == 0 {
                break;
            }
            if body.len() + n > max_body_bytes {
                return Err(format!("{err_prefix}_BODY_TOO_LARGE_NO_CL"));
            }
            body.extend_from_slice(&chunk[..n]);
        }
    }
    let reuse = reusable && content_len.is_some() && reader.buffer().is_empty();
    Ok((status_code, body, reuse.then(|| reader.into_inner())))
}

fn call_external_mirror_cosigner(
    endpoint: &ExternalMirrorCosignerEndpoint,
    req_cbor: &[u8],
) -> Result<MirrorCosignBundle, String> {
    let deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
    let mut s = TcpStream::connect_timeout(&endpoint.rpc_addr, Duration::from_secs(5))
        .map_err(|e| format!("MIRROR_RPC_CONNECT_FAILED({}): {e}", endpoint.operator_org))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let hdr = format!(
        "POST /cosign HTTP/1.1\r\nHost: {}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.rpc_addr,
        req_cbor.len()
    );
    s.write_all(hdr.as_bytes())
        .and_then(|()| s.write_all(req_cbor))
        .map_err(|e| format!("MIRROR_RPC_WRITE_FAILED({}): {e}", endpoint.operator_org))?;
    let (status_code, body, _) =
        read_bounded_http_response(s, deadline, MAX_MIRROR_RPC_BODY_BYTES, "MIRROR_RPC")?;
    if status_code != 200 {
        return Err(format!(
            "MIRROR_RPC_REJECTED({}, HTTP {}): {}",
            endpoint.operator_org,
            status_code,
            String::from_utf8_lossy(&body)
        ));
    }
    cbor2::from_slice(&body).map_err(|e| format!("MIRROR_RPC_DECODE_FAILED: {e}"))
}

/// At most one idle connection per pinned source. A stale socket can
/// replay an idempotent GET once, on the original absolute deadline.
#[derive(Clone)]
struct MirrorSource {
    ca_pk: Arc<ml_dsa_44::PublicKey>,
    idle: Arc<Mutex<Option<(SocketAddr, TcpStream)>>>,
}

impl MirrorSource {
    fn get(
        &self,
        addr: SocketAddr,
        path: &str,
        accept: Option<&str>,
    ) -> Result<(u16, Vec<u8>), String> {
        let deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
        let acc = accept
            .map(|a| format!("Accept: {a}\r\n"))
            .unwrap_or_default();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{acc}Connection: keep-alive\r\n\r\n");
        let request = |mut s: TcpStream| -> Result<(u16, Vec<u8>), String> {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or("MIRROR_HTTP_DEADLINE_EXCEEDED")?;
            s.set_write_timeout(Some(remaining.min(Duration::from_secs(5))))
                .map_err(|e| e.to_string())?;
            s.write_all(req.as_bytes())
                .map_err(|e| format!("MIRROR_HTTP_WRITE_FAILED: {e}"))?;
            let (status, body, idle) = read_bounded_http_response(
                s,
                deadline,
                MAX_MIRROR_UPSTREAM_BODY_BYTES,
                "MIRROR_HTTP",
            )?;
            if let Some(stream) = idle {
                *self.idle.lock().unwrap() = Some((addr, stream));
            }
            Ok((status, body))
        };
        let cached = self.idle.lock().unwrap().take();
        if let Some((_, stream)) = cached.filter(|(peer, _)| *peer == addr) {
            match request(stream) {
                Err(e)
                    if e == "MIRROR_HTTP_UNEXPECTED_EOF"
                        || e.starts_with("MIRROR_HTTP_WRITE_FAILED")
                        || e.starts_with("MIRROR_HTTP_READ_HEADER_FAILED") => {}
                result => return result,
            }
        }
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or("MIRROR_HTTP_DEADLINE_EXCEEDED")?;
        let stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(5)))
            .map_err(|e| format!("MIRROR_HTTP_CONNECT_FAILED: {e}"))?;
        request(stream)
    }
}

/// Cap on unsealed zero-Gas gateway operations (`new-account`, `key-change`) buffered within a
/// single wall-clock slot burst; keeps headroom below `MAX_PENDING_SYSTEM_OPS` (revocations are
/// always exempt).
const MAX_PENDING_FREE_SYSTEM_OPS: usize = 256;

/// Releases an in-flight `/pki/vetkd/derive` Gas reservation if the thread unwinds while the
/// gateway mutex is released across network RPCs.
struct InflightVetKdGuard {
    state: Arc<Mutex<AcmeGatewayState>>,
    billed_account: AccountId,
    reserved_gas: u64,
    public_timelock_secs: Option<u64>,
    released: bool,
}

impl InflightVetKdGuard {
    fn release_locked(&mut self, st: &mut AcmeGatewayState) {
        if !self.released {
            if let Some(v) = st.inflight_vetkd_gas.get_mut(&self.billed_account) {
                *v = v.saturating_sub(self.reserved_gas);
                if *v == 0 {
                    st.inflight_vetkd_gas.remove(&self.billed_account);
                }
            }
            if let Some(secs) = self.public_timelock_secs {
                st.inflight_public_timelocks.remove(&secs);
            }
            self.released = true;
        }
    }
}

/// Cached read-only `V8` proof snapshot for the latest finalized block (`B17`).
/// Built at most once per `(height, header_hash)` and shared via `Arc` so proofs & JSON encode
/// completely outside the global gateway mutex.
#[derive(Debug)]
struct CachedV8ProofIndex {
    height: u64,
    header_hash: Hash256,
    state_root: Hash256,
    kv_map: BTreeMap<Hash256, Vec<u8>>,
    block_json: Value,
    sig_cbor_hex: String,
    pk_cbor_hex: String,
    pk_digest_hex: String,
}

impl Drop for InflightVetKdGuard {
    fn drop(&mut self) {
        if !self.released {
            let state = Arc::clone(&self.state);
            if let Ok(mut st) = state.lock() {
                self.release_locked(&mut st);
            };
        }
    }
}

/// Cached CA-signed `/pki/mtc/{track}/cosigners.json` payload (`M12`).
#[derive(Clone, Debug)]
struct CachedMtcCosignersStatus {
    revision: u64,
    log_number: u16,
    tree_size: u64,
    root_hash: [u8; 32],
    retired_len: usize,
    landmarks_valid_until: u64,
    issued_unix: u64,
    expires_unix: u64,
    body_bytes: Vec<u8>,
}

pub struct AcmeGatewayState {
    pub base_url: String,
    pub local_http_addr: SocketAddr,
    pub config: GatewayConfig,
    /// **Single source of truth** for the PoS-BFT ledger, accounts, pure-BME `Gas`, SMT-CT tree,
    /// `43-of-64` consensus plane, `13`-node P2P TCP cluster, `PQ-vetKD` MPK, and pre-sig stash!
    pub chain: QuantumTrustChain,
    /// Lock-free published view of `chain.cert_registry.mtc_logs` so `/mtc/*` tile/checkpoint/consistency
    /// reads from external HTTP Mirror Cosigners never contend or deadlock on the gateway `Mutex` (`M02`, `M03`).
    pub mtc_http_view: Arc<RwLock<MtcDualTrackTiledStore>>,
    /// Isolated `11-of-16` Root CA P2P TCP cluster (`0` in-process secret shares on the gateway, `T01`).
    pub root_p2p_cluster: Arc<NetworkedP2pCluster>,
    pub root_transcript: PqKeyTranscript,
    pub root_dn: DistinguishedName,
    pub root_ski: [u8; 20],
    root_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    root_presig_holders: BTreeMap<u64, BTreeSet<NodeId>>,
    root_next_bundle_id: u64,
    root_presig_generated: u64,
    pub root_pk_bytes: [u8; PK_BYTES],
    /// Track A (`<PEN>.1`) and Track B (`<PEN>.2`) RFC 9925 unsigned MTC CA Trust Anchor DERs (`ML-DSA-44`; `MT-08`).
    pub mtc_track_a_ca_der: Vec<u8>,
    pub mtc_track_b_ca_der: Vec<u8>,
    pub mtc_track_a_ca_pk: [u8; ML_DSA_44_PK_BYTES],
    pub mtc_track_b_ca_pk: [u8; ML_DSA_44_PK_BYTES],
    mtc_track_a_ca_sk: Arc<ml_dsa_44::PrivateKey>,
    mtc_track_b_ca_sk: Arc<ml_dsa_44::PrivateKey>,
    /// Independent external Mirror Cosigner TCP/HTTP endpoints (`0` mirror secret keys in gateway memory, `M02`).
    pub mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint>,
    mtc_checkpoint_trust: BTreeMap<MtcCaTrack, Arc<MtcVerifierContext>>,
    pub mtc_last_landmark_unix: BTreeMap<MtcCaTrack, u64>,
    pub issued_mtc_certs: BTreeMap<String, IssuedMtcCertMeta>,
    /// Settled MTC orders bound to their committed leaf & fee receipt awaiting idempotent post-settlement completion (`M13`).
    pub pending_settled_mtc_orders: BTreeMap<String, SettledMtcOrderProgress>,
    /// Test-only fault injection hook for post-settlement MTC finalize steps (`"checkpoint"` | `"assemble"`, `M13`).
    pub fail_next_mtc_post_settle_step: Option<&'static str>,
    pub mtc_window_id: u64,
    /// Incremental per-track revoked MTC serial sets updated on revocation/restore (`M12`: avoids
    /// `O(N_total_certs)` full registry scans on every `GET /pki/mtc/{track}/cosigners.json`).
    pub mtc_revoked_serials: BTreeMap<MtcCaTrack, BTreeSet<u64>>,
    /// Monotonic revision bumped on MTC revocations, retirements, or restores to invalidate cached
    /// signed `cosigners.json` responses immediately (`M12`).
    pub mtc_status_revision: u64,
    cleaned_retired_generations: usize,
    mirror_in_flight: Arc<Mutex<BTreeSet<SocketAddr>>>,
    mtc_checkpoint_in_flight: bool,
    mtc_cosigners_cache: Mutex<BTreeMap<MtcCaTrack, CachedMtcCosignersStatus>>,
    /// Revoked certificate serials whose in-memory revocation succeeded but disk persistence failed,
    /// allowing idempotent HTTP retry to flush durability without returning `alreadyRevoked` (`M13`).
    pub unpersisted_revocations: BTreeSet<Vec<u8>>,
    pub latest_crl_der: Vec<u8>,
    /// Root-signed CRL of revoked CA certificates (CDP of the ICA certificate).
    pub latest_root_crl_der: Vec<u8>,
    /// `thisUpdate` (UNIX s) of the current ICA / Root CRLs; re-signed when older than
    /// [`CRL_REFRESH_SECS`] so relying parties never see an expired `nextUpdate`.
    pub(crate) crl_this_update_unix: u64,
    pub(crate) root_crl_this_update_unix: u64,
    /// Last CRL number issued (monotonic across both CRL scopes).
    pub(crate) last_crl_number: u64,
    pub block_consensus_sigs: BTreeMap<u64, ConsensusBlockSignature>,
    pub next_vetkd_session: u64,
    /// In-memory `Gas` reservations for concurrent `/pki/vetkd/derive` RPCs running without the lock.
    pub(crate) inflight_vetkd_gas: BTreeMap<AccountId, u64>,
    /// In-flight public UTC timelock derivations deduplicated across concurrent `/pki/vetkd/derive` calls (`R2-TB-05`).
    pub(crate) inflight_public_timelocks: BTreeSet<u64>,
    /// Per-finalized-block cached `V8` proof index shared via `Arc` (`B17`).
    cached_v8_proof_index: Mutex<Option<Arc<CachedV8ProofIndex>>>,
    /// Maps EAB sponsor `kid` -> standard registered on-chain `AccountId`.
    pub sponsor_accounts: BTreeMap<String, AccountId>,
    pub blocks: Vec<PkiBlockHeader>,
    pub active_nonces: BTreeSet<String>,
    pub nonce_order: VecDeque<String>,
    pub accounts: BTreeMap<AccountId, AcmeAccountMeta>,
    pub orders: BTreeMap<String, AcmeOrder>,
    pub authzs: BTreeMap<String, AcmeAuthz>,
    /// `chall_id -> (authz_id, "http-01" | "dns-01")`
    pub chall_to_authz: BTreeMap<String, (String, String)>,
    pub issued_certs_pem_chain: BTreeMap<String, String>,
    pub cert_id_to_account: BTreeMap<String, AccountId>,
    pub cert_ari_by_id: BTreeMap<String, CertAriMeta>,
    pub cert_ari_by_serial: BTreeMap<Vec<u8>, String>,
    pub metrics_http_requests: u64,
    pub metrics_certs_issued: u64,
    pub metrics_certs_revoked: u64,
    pub metrics_vetkd_derived: u64,
    pub rng: ChaCha20Rng,
    wal_tracker: Mutex<GatewayWalTracker>,
    shutdown_handle: Option<GatewayShutdownHandle>,
}

impl Drop for AcmeGatewayState {
    fn drop(&mut self) {
        if let Some(h) = self.shutdown_handle.take() {
            h.stop();
        }
    }
}

impl AcmeGatewayState {
    pub fn issue_nonce(&mut self) -> String {
        while self.nonce_order.len() >= MAX_ACTIVE_NONCES {
            if let Some(oldest) = self.nonce_order.pop_front() {
                self.active_nonces.remove(&oldest);
            }
        }
        let mut raw = [0u8; 16];
        self.rng.fill(&mut raw);
        let n = URL_SAFE_NO_PAD.encode(raw);
        self.active_nonces.insert(n.clone());
        self.nonce_order.push_back(n.clone());
        n
    }

    fn random_id(&mut self, prefix: &str) -> String {
        let mut raw = [0u8; 12];
        self.rng.fill(&mut raw);
        format!("{}-{}", prefix, hex::encode(raw))
    }

    pub fn p2p_threshold_sign_tbs(
        &mut self,
        signer_set: &[NodeId],
        tbs_der: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.chain.p2p_threshold_sign(signer_set, tbs_der)
    }

    pub fn sync_mtc_http_view(&self) {
        // A mirror must see the same staged checkpoint for its whole audit.
        if self.mtc_checkpoint_in_flight {
            return;
        }
        *self.mtc_http_view.write().unwrap() = self.chain.cert_registry.mtc_logs.clone();
    }

    /// Rebuilds the incremental per-track revoked MTC serial index from `cert_registry` (used once
    /// on startup / cold restore) and bumps `mtc_status_revision` (`M12`).
    pub fn rebuild_mtc_revoked_index(&mut self) {
        let mut by_track: BTreeMap<MtcCaTrack, BTreeSet<u64>> = BTreeMap::new();
        by_track.insert(MtcCaTrack::TrackAPublicWebPki, BTreeSet::new());
        by_track.insert(MtcCaTrack::TrackBSovereignAgent, BTreeSet::new());
        for rec in self.chain.cert_registry.records.values() {
            if matches!(rec.status, CertLifecycleStatus::Revoked { .. })
                && rec.serial_bytes.len() == 8
            {
                let s = u64::from_be_bytes(rec.serial_bytes.as_slice().try_into().unwrap());
                if s >= MTC_MIN_SERIAL {
                    let log_no = (s >> 48) as u16;
                    if MtcCaTrack::TrackAPublicWebPki.allows_log_number(log_no) {
                        by_track
                            .entry(MtcCaTrack::TrackAPublicWebPki)
                            .or_default()
                            .insert(s);
                    } else if MtcCaTrack::TrackBSovereignAgent.allows_log_number(log_no) {
                        by_track
                            .entry(MtcCaTrack::TrackBSovereignAgent)
                            .or_default()
                            .insert(s);
                    }
                }
            }
        }
        self.mtc_revoked_serials = by_track;
        self.invalidate_mtc_status_cache();
    }

    /// Records a newly revoked MTC serial in `O(log R)` and invalidates cached status (`M12`).
    pub fn note_revoked_cert_serial(&mut self, serial_be: &[u8]) {
        if serial_be.len() == 8 {
            let s = u64::from_be_bytes(serial_be.try_into().unwrap());
            if s >= MTC_MIN_SERIAL {
                let log_no = (s >> 48) as u16;
                if MtcCaTrack::TrackAPublicWebPki.allows_log_number(log_no) {
                    self.mtc_revoked_serials
                        .entry(MtcCaTrack::TrackAPublicWebPki)
                        .or_default()
                        .insert(s);
                    self.invalidate_mtc_status_cache();
                } else if MtcCaTrack::TrackBSovereignAgent.allows_log_number(log_no) {
                    self.mtc_revoked_serials
                        .entry(MtcCaTrack::TrackBSovereignAgent)
                        .or_default()
                        .insert(s);
                    self.invalidate_mtc_status_cache();
                }
            }
        }
    }

    pub fn invalidate_mtc_status_cache(&mut self) {
        self.mtc_status_revision = self.mtc_status_revision.saturating_add(1);
        self.mtc_cosigners_cache.lock().unwrap().clear();
    }

    /// Runs the CA Cosigner (`CA Cosigner ID == CA ID`) + independent external TCP/HTTP Mirror
    /// Cosigner services (`M02`, `M03`).
    pub fn mint_mtc_checkpoint_for_track(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        let log_no = self.chain.cert_registry.mtc_logs.current_log_number(track);
        self.mint_mtc_checkpoint_for_log_inner(track, log_no, now_unix, None)
    }

    /// Mints a policy-cosigned checkpoint on `(track, log_no)` whose covering subtrees are
    /// guaranteed to cover `prev_size_override` when set (`M10`).
    fn mint_mtc_checkpoint_for_log_inner(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        now_unix: u64,
        prev_size_override: Option<u64>,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        let collect = self.prepare_checkpoint(track, log_no, now_unix, prev_size_override)?;
        self.finish_checkpoint(track, collect())
    }

    fn prepare_checkpoint(
        &mut self,
        track: MtcCaTrack,
        log_no: u16,
        now_unix: u64,
        prev_size_override: Option<u64>,
    ) -> Result<
        impl FnOnce() -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> + use<>,
        String,
    > {
        if self.mtc_checkpoint_in_flight {
            return Err("MTC_CHECKPOINT_BUSY".into());
        }
        let now_unix = now_unix.max(1);
        let ca_id = track.ca_id(QTN_DEFAULT_PEN);
        let (ca_pk_bytes, ca_sk) = match track {
            MtcCaTrack::TrackAPublicWebPki => {
                (self.mtc_track_a_ca_pk, self.mtc_track_a_ca_sk.clone())
            }
            MtcCaTrack::TrackBSovereignAgent => {
                (self.mtc_track_b_ca_pk, self.mtc_track_b_ca_sk.clone())
            }
        };

        // Stage a CA-only signed checkpoint in memory on a cloned store and publish it to
        // `mtc_http_view` (without writing `meta.cbor` to disk before mirror quorum succeeds; `MT-02`, `M03`):
        let mut staged_store = self.chain.cert_registry.mtc_logs.clone();
        let mut staged_cp = {
            let staged_log = staged_store
                .log_mut(track, log_no)
                .ok_or_else(|| format!("MTC_LOG_GENERATION_NOT_FOUND: {}/{log_no}", track.slug()))?;
            let sign_ca = |sub: &CosignedSubtree| {
                let mut ca_sub = sub.clone();
                ca_sub.cosigner_id = ca_id.clone();
                let ca_sig = sign_cosigned_subtree_mldsa44(&ca_sk, &ca_sub)?;
                Ok(vec![MtcCosignature {
                    cosigner_id: ca_id.clone(),
                    signature: ByteBuf::from(ca_sig),
                }])
            };
            match prev_size_override {
                Some(prev_sz) => {
                    staged_log.mint_checkpoint_in_memory_with_prev_size(now_unix, prev_sz, sign_ca)?
                }
                None => staged_log.mint_checkpoint_in_memory_only(now_unix, sign_ca)?,
            }
        };
        staged_cp.record_cosigner_note_meta(
            ca_id.clone(),
            MtcCosignerSigAlg::MlDsa44,
            &ca_pk_bytes,
            staged_cp.timestamp_unix,
        )?;
        staged_store
            .log_mut(track, log_no)
            .unwrap()
            .record_published_checkpoint(staged_cp.clone());

        let req_unix = unix_now_secs().max(1);
        let mut req_nonce = [0u8; 16];
        self.rng.fill(&mut req_nonce);
        let auth_msg = encode_mirror_cosign_auth_msg(track, log_no, req_unix, &req_nonce);
        let ca_auth_sig = ca_sk
            .try_sign(&auth_msg, b"")
            .map_err(|_| "MTC_CA_MIRROR_AUTH_SIGN_FAILED".to_string())?;
        let rpc_req = cbor2::to_canonical_vec(&MirrorCosignRpcRequest {
            track,
            log_no,
            request_unix_secs: req_unix,
            request_nonce: ByteArray::new(req_nonce),
            ca_auth_sig: ByteBuf::from(ca_auth_sig.to_vec()),
        })
        .map_err(|e| format!("encode MirrorCosignRpcRequest: {e}"))?;

        let log_id = ca_id.issuance_log_id(log_no)?;
        let left_needed = staged_cp.left_covering.start < staged_cp.left_covering.end;
        let right_needed = staged_cp.right_covering.start < staged_cp.right_covering.end
            && !(staged_cp.left_covering.start == 0
                && staged_cp.left_covering.end == staged_cp.tree_size
                && staged_cp.right_covering.start == staged_cp.right_covering.end);

        let mirrors = self.mtc_mirrors.clone();
        let in_flight = self.mirror_in_flight.clone();
        let trust = self.mtc_checkpoint_trust[&track].clone();
        self.mtc_checkpoint_in_flight = true;
        *self.mtc_http_view.write().unwrap() = staged_store;
        Ok(move || {
            let mut mirror_bundles: Vec<(ExternalMirrorCosignerEndpoint, MirrorCosignBundle)> =
                Vec::new();
            let mut mirror_errors: Vec<String> = Vec::new();
            let policy = match track {
                MtcCaTrack::TrackAPublicWebPki => MtcCosignerPolicy::track_a_cqrp(),
                MtcCaTrack::TrackBSovereignAgent => MtcCosignerPolicy::track_b_default(),
            };
            let mut distinct_mirror_orgs = BTreeSet::new();
            let (sender, replies) = std::sync::mpsc::channel();
            let request = Arc::new(rpc_req);
            for endpoint in mirrors {
                // A slow mirror cannot accumulate one outstanding call per issuance.
                let addr = endpoint.rpc_addr;
                if !in_flight.lock().unwrap().insert(addr) {
                    continue;
                }
                let active = in_flight.clone();
                let tx = sender.clone();
                let req = request.clone();
                if let Err(e) =
                    std::thread::Builder::new()
                        .name("mtc-cosign".into())
                        .spawn(move || {
                            let result = call_external_mirror_cosigner(&endpoint, &req);
                            active.lock().unwrap().remove(&addr);
                            let _ = tx.send((endpoint, result));
                        })
                {
                    in_flight.lock().unwrap().remove(&addr);
                    mirror_errors.push(e.to_string());
                }
            }
            drop(sender);
            let mut deadline = Instant::now() + MIRROR_HTTP_DEADLINE;
            let mut reached = false;
            while let Ok((endpoint, result)) =
                replies.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                match result {
                    Ok(bundle) => {
                        if bundle.witness_timestamp_unix == 0
                            || bundle
                                .witness_timestamp_unix
                                .abs_diff(staged_cp.timestamp_unix)
                                > MIRROR_MAX_CLOCK_SKEW_SECS
                        {
                            mirror_errors.push(format!(
                                "{}: invalid witness_timestamp_unix {}",
                                endpoint.operator_org, bundle.witness_timestamp_unix
                            ));
                            continue;
                        }
                        let cp_sub = CosignedSubtree {
                            cosigner_id: ca_id.clone(),
                            timestamp: bundle.witness_timestamp_unix,
                            log_id: log_id.clone(),
                            start: 0,
                            end: staged_cp.tree_size,
                            subtree_hash: *staged_cp.root_hash,
                        };
                        if let Err(e) = verify_mirror_cosig_for_subtree(
                            &endpoint.cosigner_id,
                            &trust,
                            &cp_sub,
                            &bundle.checkpoint_sig,
                        ) {
                            mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                            continue;
                        }
                        if left_needed {
                            let Some(ref lsig) = bundle.left_covering_sig else {
                                mirror_errors.push(format!(
                                    "{}: missing left_covering_sig",
                                    endpoint.operator_org
                                ));
                                continue;
                            };
                            let lsub = CosignedSubtree {
                                cosigner_id: ca_id.clone(),
                                timestamp: 0,
                                log_id: log_id.clone(),
                                start: staged_cp.left_covering.start,
                                end: staged_cp.left_covering.end,
                                subtree_hash: *staged_cp.left_covering.subtree_hash,
                            };
                            if let Err(e) = verify_mirror_cosig_for_subtree(
                                &endpoint.cosigner_id,
                                &trust,
                                &lsub,
                                lsig,
                            ) {
                                mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                                continue;
                            }
                        }
                        if right_needed {
                            let Some(ref rsig) = bundle.right_covering_sig else {
                                mirror_errors.push(format!(
                                    "{}: missing right_covering_sig",
                                    endpoint.operator_org
                                ));
                                continue;
                            };
                            let rsub = CosignedSubtree {
                                cosigner_id: ca_id.clone(),
                                timestamp: 0,
                                log_id: log_id.clone(),
                                start: staged_cp.right_covering.start,
                                end: staged_cp.right_covering.end,
                                subtree_hash: *staged_cp.right_covering.subtree_hash,
                            };
                            if let Err(e) = verify_mirror_cosig_for_subtree(
                                &endpoint.cosigner_id,
                                &trust,
                                &rsub,
                                rsig,
                            ) {
                                mirror_errors.push(format!("{}: {e}", endpoint.operator_org));
                                continue;
                            }
                        }
                        let org = endpoint.operator_org.trim().to_ascii_lowercase();
                        if !org.is_empty() {
                            distinct_mirror_orgs.insert(org);
                        }
                        mirror_bundles.push((endpoint, bundle));
                    }
                    Err(e) => mirror_errors.push(e),
                }
                if !reached && distinct_mirror_orgs.len() >= policy.min_independent_mirror_orgs {
                    reached = true;
                    deadline = deadline.min(Instant::now() + Duration::from_millis(15));
                }
            }

            if distinct_mirror_orgs.len() < policy.min_independent_mirror_orgs {
                return Err(format!(
                "MTC_INSUFFICIENT_MIRROR_COSIGNER_QUORUM: track={} requires >= {} distinct independent mirrors, got {} (errors: [{}])",
                track.slug(),
                policy.min_independent_mirror_orgs,
                distinct_mirror_orgs.len(),
                mirror_errors.join("; ")
            ));
            }

            let mut cp = staged_cp;
            for (ep, bundle) in mirror_bundles {
                cp.record_cosigner_note_meta(
                    ep.cosigner_id,
                    MtcCosignerSigAlg::MlDsa44,
                    &ep.pk_bytes,
                    bundle.witness_timestamp_unix,
                )?;
                cp.checkpoint_signatures.push(bundle.checkpoint_sig);
                if left_needed {
                    cp.left_subtree_signatures
                        .push(bundle.left_covering_sig.ok_or("missing left signature")?);
                }
                if right_needed {
                    cp.right_subtree_signatures
                        .push(bundle.right_covering_sig.ok_or("missing right signature")?);
                }
            }
            for sigs in [
                &mut cp.checkpoint_signatures,
                &mut cp.left_subtree_signatures,
                &mut cp.right_subtree_signatures,
            ] {
                crate::mtc_plants::tiled_log::canonicalize_cosigs(sigs)?;
            }
            Ok(cp)
        })
    }

    fn finish_checkpoint(
        &mut self,
        track: MtcCaTrack,
        result: Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String>,
    ) -> Result<crate::mtc_plants::tiled_log::MtcCheckpoint, String> {
        self.mtc_checkpoint_in_flight = false;
        let published = result.and_then(|cp| {
            let log = self
                .chain
                .cert_registry
                .mtc_logs
                .log_mut(track, cp.log_number)
                .ok_or("MTC_LOG_GENERATION_NOT_FOUND")?;
            if log.tree_size() != cp.tree_size || log.root_hash() != *cp.root_hash {
                return Err("MTC_CHECKPOINT_TREE_CHANGED".into());
            }
            log.install_checkpoint(
                cp.clone(),
                cp.timestamp_unix,
                &self.mtc_checkpoint_trust[&track],
            )?;
            self.mtc_window_id = self.mtc_window_id.saturating_add(1);
            self.invalidate_mtc_status_cache();
            Ok(cp)
        });
        self.sync_mtc_http_view();
        published
    }

    /// Advances `track`'s active issuance log Landmark sequence strictly up to the latest
    /// policy-cosigned checkpoint (`draft-09` §6.4.2, `M06`).
    pub fn advance_mtc_landmark(
        &mut self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<Option<crate::mtc_plants::tiled_log::MtcLandmarkRecord>, String> {
        let needs_cp = {
            let log = self.chain.cert_registry.mtc_logs.current_log(track);
            let cp_sz = log.latest_checkpoint.as_ref().map_or(0, |c| c.tree_size);
            log.tree_size() > cp_sz
        };
        if needs_cp {
            self.mint_mtc_checkpoint_for_track(track, now_unix)?;
        }
        let max_life = match track {
            MtcCaTrack::TrackAPublicWebPki => 47 * 86_400,
            MtcCaTrack::TrackBSovereignAgent => 90 * 86_400,
        };
        let rec = self
            .chain
            .cert_registry
            .mtc_logs
            .current_log_mut(track)
            .allocate_landmark(now_unix, max_life, &self.mtc_checkpoint_trust[&track])?;
        if rec.is_some() {
            self.mtc_last_landmark_unix.insert(track, now_unix);
            self.invalidate_mtc_status_cache();
            self.sync_mtc_http_view();
        }
        Ok(rec)
    }

    /// Seconds remaining until the next Landmark promotion window (`>= 1`).
    pub fn seconds_until_next_landmark(&self, track: MtcCaTrack, now_unix: u64) -> u64 {
        let interval = if self.config.mtc_landmark_interval_secs > 0 {
            self.config.mtc_landmark_interval_secs
        } else {
            DEFAULT_MTC_LANDMARK_INTERVAL_SECS
        };
        let last = self.mtc_last_landmark_unix.get(&track).copied().unwrap_or(now_unix);
        let next = last.saturating_add(interval);
        next.saturating_sub(now_unix).max(1)
    }

    /// Builds a complete 12-step [`MtcVerifierContext`] for `track` at `now_unix` (including
    /// active Landmarks, CA Cosigner + 2 independent Mirror Cosigners, and revoked serials).
    pub fn build_mtc_verifier_context(
        &self,
        track: MtcCaTrack,
        now_unix: u64,
    ) -> Result<MtcVerifierContext, String> {
        let mut ctx = (*self.mtc_checkpoint_trust[&track]).clone();
        let log = self.chain.cert_registry.mtc_logs.current_log(track);
        let landmarks = log.landmarks.active_trusted_subtrees(now_unix);
        let retired = match track {
            MtcCaTrack::TrackAPublicWebPki => &self.chain.cert_registry.mtc_logs.track_a_retired_ranges,
            MtcCaTrack::TrackBSovereignAgent => &self.chain.cert_registry.mtc_logs.track_b_retired_ranges,
        };
        let mut revoked_ranges: Vec<RevokedSerialRange> = retired.clone();
        for rec in self.chain.cert_registry.records.values() {
            if matches!(rec.status, CertLifecycleStatus::Revoked { .. })
                && rec.serial_bytes.len() == 8
            {
                let s = u64::from_be_bytes(rec.serial_bytes.as_slice().try_into().unwrap());
                if s >= MTC_MIN_SERIAL && track.allows_log_number((s >> 48) as u16) {
                    revoked_ranges.push(RevokedSerialRange::single(s));
                }
            }
        }
        for lm in landmarks {
            ctx.upsert_trusted_landmark_subtree(lm)?;
        }
        ctx.add_revoked_ranges_batch(revoked_ranges);
        Ok(ctx)
    }

    /// Completes checkpoint cosigning, RFC 9162 inclusion proof, Standalone MTC DER assembly, and
    /// ARI registration for an already-settled MTC order (`M13`: idempotent across post-settlement
    /// errors and cold restarts — zero duplicate leaf append and zero duplicate Gas deduction).
    pub fn complete_settled_mtc_order(
        &mut self,
        order_id: &str,
        now_unix: u64,
    ) -> Result<(AcmeOrder, Value), String> {
        let prog = self
            .pending_settled_mtc_orders
            .get(order_id)
            .cloned()
            .ok_or_else(|| format!("missing pending_settled_mtc_orders entry for '{order_id}'"))?;

        if self.fail_next_mtc_post_settle_step.take() == Some("checkpoint") {
            return Err("INJECTED_POST_SETTLEMENT_CHECKPOINT_FAILURE".into());
        }

        // First search `latest_checkpoint` AND bounded `recent_checkpoints` on `prog.log_number` (`M10`).
        // If no cached checkpoint covers `prog.index`, mint a new checkpoint covering `[prog.index, tree_size)`
        // (using normal progression if `latest_checkpoint` has not passed `prog.index`, or targeted
        // `prev_size_override = prog.index` if later checkpoints already advanced past `prog.index`).
        let existing_cp = self
            .chain
            .cert_registry
            .mtc_logs
            .log(prog.track, prog.log_number)
            .and_then(|l| l.find_covering_checkpoint_for_index(prog.index));
        let cp = match existing_cp {
            Some(c) => c,
            None => {
                let latest_sz = self
                    .chain
                    .cert_registry
                    .mtc_logs
                    .log(prog.track, prog.log_number)
                    .and_then(|l| l.latest_checkpoint.as_ref().map(|c| c.tree_size))
                    .unwrap_or(0);
                let prev_override = if latest_sz > prog.index {
                    Some(prog.index)
                } else {
                    None
                };
                self.mint_mtc_checkpoint_for_log_inner(
                    prog.track,
                    prog.log_number,
                    now_unix,
                    prev_override,
                )?
            }
        };
        let (cov_sub, cov_sigs) = cp
            .covering_for_index(prog.index)
            .ok_or("MTC checkpoint covering subtree missing settled index")?;
        let inc_proof = self
            .chain
            .cert_registry
            .mtc_logs
            .log(prog.track, prog.log_number)
            .ok_or("settled MTC log generation not found")?
            .build_inclusion_proof(cov_sub.start, cov_sub.end, prog.index)?;

        if self.fail_next_mtc_post_settle_step.take() == Some("assemble") {
            return Err("INJECTED_POST_SETTLEMENT_ASSEMBLE_FAILURE".into());
        }

        let tbs_entry = TbsCertificateLogEntry::from_full_der(&prog.tbs_entry_der)?;
        let standalone_der = assemble_standalone_mtc_x509_der(
            &tbs_entry,
            Vec::new(),
            prog.log_number,
            prog.index,
            &prog.spki_der,
            cov_sub.start,
            cov_sub.end,
            inc_proof,
            cov_sigs.to_vec(),
        )?;

        let serial_be = prog.serial_u64.to_be_bytes().to_vec();
        let serial_hex = hex::encode(&serial_be);
        let ari_cert_id = compute_rfc9773_cert_id_from_der(&standalone_der)?;
        let cert_id = prog.cert_id.clone();
        let account_id = self
            .orders
            .get(order_id)
            .map(|o| o.account_id)
            .ok_or("settled ACME order missing")?;
        let profile_name = self.orders[order_id].profile_name.clone();

        // Offload `standalone_der` to `<data_dir>/certs/{cert_id}.der` when disk-backed, and never
        // duplicate MTC certificates in `issued_certs_pem_chain` (`MT-02`).
        let offloaded = self.persist_offloaded_cert_der(&cert_id, &standalone_der)?;
        let tiled = offloaded && self.chain.cert_registry.mtc_logs.is_disk_backed();
        let mem_standalone_der = if offloaded {
            ByteBuf::new()
        } else {
            ByteBuf::from(standalone_der)
        };
        self.issued_mtc_certs.insert(
            cert_id.clone(),
            IssuedMtcCertMeta {
                cert_id: cert_id.clone(),
                track: prog.track,
                log_number: prog.log_number,
                index: prog.index,
                serial_u64: prog.serial_u64,
                tbs_entry_der: if tiled {
                    ByteBuf::new()
                } else {
                    prog.tbs_entry_der
                },
                spki_der: if tiled { ByteBuf::new() } else { prog.spki_der },
                standalone_cert_der: mem_standalone_der,
                issued_unix: now_unix,
                not_after_unix: prog.not_after_unix,
                subject_pk: prog.subject_pk,
            },
        );
        self.cert_id_to_account.insert(cert_id.clone(), account_id);
        self.cert_ari_by_serial
            .insert(serial_be.clone(), ari_cert_id.clone());
        self.cert_ari_by_id.insert(
            ari_cert_id.clone(),
            CertAriMeta {
                serial_be: ByteBuf::from(serial_be),
                cert_id: cert_id.clone(),
                ari_cert_id: ari_cert_id.clone(),
                profile_name,
                not_before_unix: prog.not_before_unix,
                not_after_unix: prog.not_after_unix,
                revoked: false,
            },
        );
        let ord_mut = self.orders.get_mut(order_id).unwrap();
        ord_mut.status = "valid".into();
        ord_mut.cert_id = Some(cert_id);
        ord_mut.cert_serial_hex = Some(serial_hex);
        ord_mut.ari_cert_id = Some(ari_cert_id);
        let ord_clone = ord_mut.clone();
        self.pending_settled_mtc_orders.remove(order_id);
        self.metrics_certs_issued += 1;
        self.prune_expired_ephemeral_acme_state(now_unix);
        self.sync_mtc_http_view();
        self.persist_snapshot();

        let fee_json: Value =
            serde_json::from_str(&prog.fee_receipt_json).unwrap_or_else(|_| json!({}));
        Ok((ord_clone, fee_json))
    }

    pub fn roll_mtc_tree_head(&mut self) {
        let now = unix_now_secs();
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            let size = self.chain.cert_registry.mtc_logs.current_log(track).tree_size();
            let prev = self
                .chain
                .cert_registry
                .mtc_logs
                .current_log(track)
                .latest_checkpoint
                .as_ref()
                .map_or(0, |c| c.tree_size);
            if size > prev {
                let _ = self.mint_mtc_checkpoint_for_track(track, now);
            }
        }
    }

    /// Monotonic CRL number (`max(last + 1, unix_now)`, RFC 5280 §5.2.3), persisted across
    /// restarts in `state.cbor` (key 20) so same-second revocations or clock rollbacks never emit
    /// duplicate or decreasing CRL numbers.
    fn next_crl_number(&mut self) -> u64 {
        self.last_crl_number = self.last_crl_number.saturating_add(1).max(unix_now_secs());
        self.last_crl_number
    }

    /// Re-signs the ICA and Root CRLs when they are older than [`CRL_REFRESH_SECS`] (half of
    /// the `nextUpdate` horizon), so a quiet CA never publishes an expired CRL.
    fn refresh_crls_if_stale(&mut self) {
        self.refresh_crls_if_stale_at(unix_now_secs());
    }

    pub(crate) fn refresh_crls_if_stale_at(&mut self, now: u64) {
        let mut refreshed = false;
        if now >= self.crl_this_update_unix.saturating_add(CRL_REFRESH_SECS) {
            match self.rebuild_and_sign_crl(&x509_now_utc()) {
                Ok(()) => refreshed = true,
                Err(e) => eprintln!("[qtn-core] WARNING: ICA CRL refresh failed: {}", e),
            }
        }
        if now >= self.root_crl_this_update_unix.saturating_add(CRL_REFRESH_SECS) {
            match self.rebuild_and_sign_root_crl() {
                Ok(()) => refreshed = true,
                Err(e) => eprintln!("[qtn-core] WARNING: Root CRL refresh failed: {}", e),
            }
        }
        if refreshed {
            self.persist_snapshot();
        }
    }

    /// Signs the Root CA's CRL: every revoked SMT-CT record issued by the Root (i.e. CA
    /// certificates, keyed `cert_smt_key(root_ski, serial)`), executed across the isolated
    /// `11-of-16` `root_p2p_cluster` TCP replica daemons (`0` secret shares on the gateway, `T01`).
    fn rebuild_and_sign_root_crl(&mut self) -> Result<(), String> {
        let this_unix = unix_now_secs();
        let this_update_utc = format_x509_time_from_unix(this_unix);
        let root_ski = self.root_ski;
        let revoked_entries: Vec<RevokedEntry> = self
            .chain
            .cert_registry
            .records
            .iter()
            .filter(|(key, rec)| **key == cert_smt_key(&root_ski, &rec.serial_bytes))
            .filter_map(|(key, rec)| match rec.status {
                CertLifecycleStatus::Revoked { reason_code } => Some(RevokedEntry {
                    serial_be: rec.serial_bytes.to_vec(),
                    revocation_utc: self
                        .chain
                        .cert_registry
                        .revocation_dates
                        .get(key)
                        .cloned()
                        .unwrap_or_else(|| this_update_utc.clone()),
                    reason_code,
                }),
                _ => None,
            })
            .collect();
        let crl_number = self.next_crl_number();
        let tbs_crl = build_tbs_crl_der(
            &self.root_dn,
            &root_ski,
            &this_update_utc,
            &format_x509_time_from_unix(this_unix + CRL_VALIDITY_DAYS * 86_400),
            crl_number,
            &revoked_entries,
        );
        let root_quorum: Vec<NodeId> = (1..=self.root_transcript.threshold as u32).collect();
        let mut root_coord = PresigCoordinator {
            p2p_cluster: &self.root_p2p_cluster,
            ica_transcript: &self.root_transcript,
            public_bundle_queue: &mut self.root_bundle_queue,
            presig_holders: &mut self.root_presig_holders,
            next_bundle_id: &mut self.root_next_bundle_id,
            presig_bundles_generated: &mut self.root_presig_generated,
        };
        let (sig, _) = root_coord.threshold_sign(&root_quorum, &tbs_crl)?;
        self.latest_root_crl_der = assemble_x509_crl_der(&tbs_crl, &sig);
        self.root_crl_this_update_unix = this_unix;
        Ok(())
    }

    fn rebuild_and_sign_crl(&mut self, this_update_utc: &str) -> Result<(), String> {
        let mut revoked_entries = Vec::new();
        let ica_ski = self.chain.ica_ski;
        for (key, rec) in &self.chain.cert_registry.records {
            // Only include certificates issued by this ICA (never leak Root-issued CA revocations).
            if *key != cert_smt_key(&ica_ski, &rec.serial_bytes) {
                continue;
            }
            if let CertLifecycleStatus::Revoked { reason_code } = rec.status {
                let orig_date = self
                    .chain
                    .cert_registry
                    .revocation_dates
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| this_update_utc.to_string());
                revoked_entries.push(RevokedEntry {
                    serial_be: rec.serial_bytes.to_vec(),
                    revocation_utc: orig_date,
                    reason_code,
                });
            }
        }
        let this_unix = parse_x509_time(this_update_utc).unwrap_or_else(unix_now_secs);
        let next_update_utc = format_x509_time_from_unix(this_unix + CRL_VALIDITY_DAYS * 86_400);
        let crl_number = self.next_crl_number();
        let tbs_crl = build_tbs_crl_der(
            &self.chain.ica_dn,
            &self.chain.ica_ski,
            this_update_utc,
            &next_update_utc,
            crl_number,
            &revoked_entries,
        );
        // Preferred quorum; unreachable members are swapped for live replicas.
        let signer_set: Vec<NodeId> = (1..=self.chain.ica_transcript.threshold as u32).collect();
        let (crl_sig, _) = self.p2p_threshold_sign_tbs(&signer_set, &tbs_crl)?;
        self.latest_crl_der = assemble_x509_crl_der(&tbs_crl, &crl_sig);
        self.crl_this_update_unix = this_unix;
        Ok(())
    }

    fn certify_smt_root(&mut self, height: u64, smt_root: Hash256) -> ConsensusBlockSignature {
        let q: Vec<u32> = (1..=self.chain.fast_consensus.pk.threshold as u32).collect();
        // Distinct purpose from the block-finality signature at the same height: separate
        // challenge domain and pairwise-mask stream.
        let r1 = self.chain.fast_consensus.preprocess_round1(
            &q,
            ConsensusSession {
                purpose: ConsensusPurpose::SmtRootCertification,
                height,
                view_round: 0,
                state_root: smt_root,
            },
            &mut self.rng,
        );
        let sig = self.chain.fast_consensus.certify(r1);
        self.block_consensus_sigs.insert(height, sig.clone());
        while self.block_consensus_sigs.len() > MAX_CONSENSUS_SIGS_IN_MEMORY {
            self.block_consensus_sigs.pop_first();
        }
        sig
    }

    fn offloaded_cert_der_path(dir: &Path, cert_id: &str) -> Result<PathBuf, String> {
        if cert_id.is_empty()
            || !cert_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("INVALID_CERT_ID_CHARS".into());
        }
        Ok(dir.join("certs").join(format!("{cert_id}.der")))
    }

    /// Writes `der` once to `<data_dir>/certs/{cert_id}.der` when `--data-dir` is configured (`MT-02`).
    fn persist_offloaded_cert_der(&self, cert_id: &str, der: &[u8]) -> Result<bool, String> {
        let Some(ref dir) = self.config.data_dir else {
            return Ok(false);
        };
        let cert_path = Self::offloaded_cert_der_path(dir, cert_id)?;
        if let Some(parent) = cert_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create certs dir {}: {e}", parent.display()))?;
        }
        let tmp_path = cert_path.with_extension("der.tmp");
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;
        f.write_all(der)
            .and_then(|()| f.sync_data())
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
        fs::rename(&tmp_path, &cert_path)
            .map_err(|e| format!("rename {}: {e}", cert_path.display()))?;
        Ok(true)
    }

    /// Loads an issued certificate's PEM chain on demand from in-memory map, `IssuedMtcCertMeta`,
    /// or `<data_dir>/certs/{cert_id}.der` (`MT-02`).
    pub fn load_issued_cert_pem_chain(&self, cert_id: &str) -> Option<String> {
        if let Some(pem) = self.issued_certs_pem_chain.get(cert_id) {
            return Some(pem.clone());
        }
        if let Some(meta) = self.issued_mtc_certs.get(cert_id) {
            if !meta.standalone_cert_der.is_empty() {
                return Some(to_pem("CERTIFICATE", &meta.standalone_cert_der));
            }
            if let Some(ref dir) = self.config.data_dir {
                if let Ok(path) = Self::offloaded_cert_der_path(dir, cert_id) {
                    if let Ok(der) = fs::read(&path) {
                        return Some(to_pem("CERTIFICATE", &der));
                    }
                }
            }
            return None;
        }
        if self.cert_id_to_account.contains_key(cert_id) {
            if let Some(ref dir) = self.config.data_dir {
                if let Ok(path) = Self::offloaded_cert_der_path(dir, cert_id) {
                    if let Ok(leaf_der) = fs::read(&path) {
                        return Some(format!(
                            "{}{}{}",
                            to_pem("CERTIFICATE", &leaf_der),
                            to_pem("CERTIFICATE", &self.chain.ica_cert_der),
                            to_pem("CERTIFICATE", &self.chain.root_cert_der),
                        ));
                    }
                }
            }
        }
        None
    }

    /// Prunes expired ACME `orders` (> 24 h past `expires_rfc3339`), orphaned `authzs` /
    /// `chall_to_authz`, and caps `self.blocks` to prevent unbounded in-RAM growth (`MT-02`).
    pub fn prune_expired_ephemeral_acme_state(&mut self, now_unix: u64) {
        // Retirement happens only after every leaf in a generation has expired.
        // Avoid scanning the full certificate history on every issuance.
        let logs = &self.chain.cert_registry.mtc_logs;
        let retired_count = logs.track_a_retired_ranges.len() + logs.track_b_retired_ranges.len();
        if retired_count != self.cleaned_retired_generations {
            let mut retry = false;
            self.issued_mtc_certs.retain(|id, meta| {
                if meta.not_after_unix >= now_unix
                    || logs.log(meta.track, meta.log_number).is_some()
                {
                    return true;
                }
                let ranges = match meta.track {
                    MtcCaTrack::TrackAPublicWebPki => &logs.track_a_retired_ranges,
                    MtcCaTrack::TrackBSovereignAgent => &logs.track_b_retired_ranges,
                };
                if !ranges.iter().any(|r| {
                    r.start_inclusive <= meta.serial_u64 && meta.serial_u64 <= r.end_inclusive
                }) {
                    return true;
                }
                if let Some(dir) = &self.config.data_dir {
                    if let Ok(path) = Self::offloaded_cert_der_path(dir, id) {
                        if fs::remove_file(path)
                            .is_err_and(|e| e.kind() != std::io::ErrorKind::NotFound)
                        {
                            retry = true;
                            return true;
                        }
                    }
                }
                self.cert_id_to_account.remove(id);
                if let Some(ari) = self
                    .cert_ari_by_serial
                    .remove(meta.serial_u64.to_be_bytes().as_slice())
                {
                    self.cert_ari_by_id.remove(&ari);
                }
                false
            });
            if !retry {
                self.cleaned_retired_generations = retired_count;
            }
        }
        let cutoff_rfc3339 = format_rfc3339_from_unix(now_unix.saturating_sub(86_400));
        let pending = &self.pending_settled_mtc_orders;
        self.orders.retain(|oid, ord| {
            ord.expires_rfc3339.as_str() >= cutoff_rfc3339.as_str() || pending.contains_key(oid)
        });
        let live_orders = &self.orders;
        self.authzs
            .retain(|_, az| live_orders.contains_key(&az.order_id));
        let live_authzs = &self.authzs;
        self.chall_to_authz
            .retain(|_, (aid, _)| live_authzs.contains_key(aid));
        if self.blocks.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.blocks.len() - MAX_BLOCK_SUMMARIES;
            self.blocks.drain(..excess);
        }
    }

    fn build_ephemeral_meta_cbor(&self) -> Result<GatewayWalEphemeralMetaCbor, String> {
        let mtc_disk_anchor = if self.chain.cert_registry.mtc_logs.is_disk_backed() {
            Some(ByteBuf::from(
                self.chain.cert_registry.mtc_logs.to_disk_anchor_bytes()?,
            ))
        } else {
            None
        };
        Ok(GatewayWalEphemeralMetaCbor {
            latest_crl_der: ByteBuf::from(self.latest_crl_der.clone()),
            mtc_window_id: self.mtc_window_id,
            next_vetkd_session: self.next_vetkd_session,
            sponsor_accounts: self
                .sponsor_accounts
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            blocks: self.blocks.clone(),
            accounts: self.accounts.values().cloned().collect(),
            orders: self.orders.values().cloned().collect(),
            authzs: self.authzs.values().cloned().collect(),
            chall_to_authz: self
                .chall_to_authz
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            issued_certs_pem_chain: self
                .issued_certs_pem_chain
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            cert_id_to_account: self
                .cert_id_to_account
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            cert_ari_meta: self.cert_ari_by_id.values().cloned().collect(),
            last_crl_number: self.last_crl_number,
            crl_this_update_unix: self.crl_this_update_unix,
            issued_mtc_certs: self.issued_mtc_certs.values().cloned().collect(),
            mtc_last_landmark_unix: self
                .mtc_last_landmark_unix
                .iter()
                .map(|(&t, &ts)| (t, ts))
                .collect(),
            pending_settled_mtc_orders: self
                .pending_settled_mtc_orders
                .values()
                .cloned()
                .collect(),
            mtc_disk_anchor,
        })
    }

    /// Writes a full compacted `<data_dir>/state.cbor` checkpoint and truncates `<data_dir>/gateway.wal` (`MT-02`).
    pub fn persist_full_compacted_snapshot(&self) {
        let Some(ref dir) = self.config.data_dir else {
            return;
        };
        let mut tracker = self.wal_tracker.lock().unwrap();
        let _ = self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
    }

    fn persist_full_compacted_snapshot_locked(
        &self,
        dir: &Path,
        tracker: &mut GatewayWalTracker,
    ) -> Result<(), String> {
        let snap = GatewayPersistentSnapshot {
            schema_version: STORAGE_SCHEMA_VERSION,
            root_cert_der: ByteBuf::from(self.chain.root_cert_der.clone()),
            ica_cert_der: ByteBuf::from(self.chain.ica_cert_der.clone()),
            latest_crl_der: ByteBuf::from(self.latest_crl_der.clone()),
            mtc_window_id: self.mtc_window_id,
            next_vetkd_session: self.next_vetkd_session,
            sponsor_accounts: self
                .sponsor_accounts
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            blocks: self.blocks.clone(),
            accounts: self.accounts.values().cloned().collect(),
            orders: self.orders.values().cloned().collect(),
            authzs: self.authzs.values().cloned().collect(),
            chall_to_authz: self
                .chall_to_authz
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            issued_certs_pem_chain: self
                .issued_certs_pem_chain
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            cert_id_to_account: self
                .cert_id_to_account
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            cert_ari_meta: self.cert_ari_by_id.values().cloned().collect(),
            chain_snapshot: self.chain.export_ledger_snapshot(),
            last_crl_number: self.last_crl_number,
            crl_this_update_unix: self.crl_this_update_unix,
            issued_mtc_certs: self.issued_mtc_certs.values().cloned().collect(),
            mtc_last_landmark_unix: self
                .mtc_last_landmark_unix
                .iter()
                .map(|(&t, &ts)| (t, ts))
                .collect(),
            pending_settled_mtc_orders: self
                .pending_settled_mtc_orders
                .values()
                .cloned()
                .collect(),
        };
        let path = state_snapshot_path(dir);
        save_compact_cbor_atomic(&path, &snap, false).map_err(|e| {
            let msg = format!("failed to persist {}: {}", path.display(), e);
            eprintln!("[qtn-core] WARNING: {msg}");
            msg
        })?;
        let wal_path = gateway_wal_path(dir);
        let f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&wal_path)
            .map_err(|e| {
                let msg = format!("failed to reset {}: {}", wal_path.display(), e);
                eprintln!("[qtn-core] WARNING: {msg}");
                msg
            })?;
        f.sync_data().map_err(|e| {
            let msg = format!("failed to fsync reset {}: {}", wal_path.display(), e);
            eprintln!("[qtn-core] WARNING: {msg}");
            msg
        })?;
        tracker.wal_file = Some(f);
        tracker.last_persisted_chain_height = self.chain.height;
        tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
        tracker.frames_since_compact = 0;
        tracker.initialized = true;
        self.chain
            .arm_wal_baseline_state_root(self.chain.v8_state_root());
        Ok(())
    }

    /// Persists gateway + chain ledger mutations incrementally to `<data_dir>/gateway.wal` (or falls
    /// back to atomic full snapshot compaction) and surfaces any persistence failure as `Err` (`M13`).
    pub fn try_persist_snapshot(&self) -> Result<(), String> {
        let Some(ref dir) = self.config.data_dir else {
            return Ok(());
        };
        let mut tracker = self.wal_tracker.lock().unwrap();
        let cur_state_root = self.chain.v8_state_root();
        let expected_baseline = *self.chain.wal_baseline_state_root.lock().unwrap();
        if !tracker.initialized
            || tracker.frames_since_compact + 1 >= GATEWAY_WAL_COMPACT_INTERVAL
            || !self.chain.pending_system_ops.is_empty()
            || self.chain.height < tracker.last_persisted_chain_height
            || self.chain.wal_unjournaled_mutation.load(Ordering::SeqCst)
            || expected_baseline != Some(cur_state_root)
        {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        }

        let delta_blocks_res: Result<Vec<PersistedWalBlockCbor>, String> =
            if self.chain.height == tracker.last_persisted_chain_height {
                if self.chain.last_block_header_hash != tracker.last_persisted_header_hash {
                    Err("same-height header hash mismatch".into())
                } else {
                    Ok(Vec::new())
                }
            } else {
                let slice: Vec<&FinalizedPublicBlock> = self
                    .chain
                    .finalized_chain
                    .iter()
                    .filter(|b| b.height > tracker.last_persisted_chain_height)
                    .collect();
                if slice.is_empty() || slice.last().unwrap().height != self.chain.height {
                    Err("missing finalized blocks in memory".into())
                } else {
                    let mut prev_hash = tracker.last_persisted_header_hash;
                    let mut out = Vec::with_capacity(slice.len());
                    let mut link_err: Option<String> = None;
                    for b in slice {
                        if b.prev_block_hash != prev_hash {
                            link_err = Some("WAL delta block hash linkage gap".into());
                            break;
                        }
                        prev_hash = b.header_hash();
                        let b_next_bid = self
                            .chain
                            .block_next_bundle_ids
                            .get(&b.height)
                            .copied()
                            .unwrap_or(self.chain.next_bundle_id);
                        match PersistedWalBlockCbor::from_block(b, b_next_bid) {
                            Ok(wb) => out.push(wb),
                            Err(e) => {
                                link_err = Some(e);
                                break;
                            }
                        }
                    }
                    match link_err {
                        Some(e) => Err(e),
                        None if prev_hash != self.chain.last_block_header_hash => {
                            Err("WAL head hash mismatch".into())
                        }
                        None => Ok(out),
                    }
                }
            };
        let (Ok(new_blocks), Ok(meta)) = (delta_blocks_res, self.build_ephemeral_meta_cbor()) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };

        let frame = GatewayWalFrameCbor {
            base_height: tracker.last_persisted_chain_height,
            target_height: self.chain.height,
            new_blocks,
            meta,
        };
        let Ok(payload) = cbor2::to_canonical_vec(&frame) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };
        let Ok(len_u32) = u32::try_from(payload.len()) else {
            return self.persist_full_compacted_snapshot_locked(dir, &mut tracker);
        };
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let mut record = Vec::with_capacity(40 + payload.len());
        record.extend_from_slice(&GATEWAY_WAL_FRAME_MAGIC);
        record.extend_from_slice(&len_u32.to_be_bytes());
        record.extend_from_slice(&digest);
        record.extend_from_slice(&payload);

        if tracker.wal_file.is_none() {
            let wal_path = gateway_wal_path(dir);
            if let Ok(f) = OpenOptions::new().create(true).append(true).open(&wal_path) {
                tracker.wal_file = Some(f);
            }
        }
        let wrote_ok = if let Some(ref mut f) = tracker.wal_file {
            f.write_all(&record).and_then(|()| f.sync_data()).is_ok()
        } else {
            false
        };
        if wrote_ok {
            tracker.last_persisted_chain_height = self.chain.height;
            tracker.last_persisted_header_hash = self.chain.last_block_header_hash;
            tracker.frames_since_compact += 1;
            Ok(())
        } else {
            tracker.wal_file = None;
            self.persist_full_compacted_snapshot_locked(dir, &mut tracker)
        }
    }

    /// Best-effort wrapper around [`Self::try_persist_snapshot`] for background / non-critical updates.
    pub fn persist_snapshot(&self) {
        let _ = self.try_persist_snapshot();
    }

    /// DNS proof for gateway identity bindings: `Ok` if `account` holds a `valid` ACME
    /// authorization for `host` (exact name, or a wildcard authorization for its parent) whose
    /// order has not expired yet.
    pub fn account_dns_authorization(
        &self,
        account: AccountId,
        host: &str,
        now_rfc3339: &str,
    ) -> Result<(), String> {
        let covered = |az: &AcmeAuthz| match az.domain.strip_prefix("*.") {
            Some(base) if az.wildcard => host.split_once('.').is_some_and(|(_, parent)| parent == base),
            _ => !az.wildcard && az.domain == host,
        };
        let ok = self.authzs.values().any(|az| {
            az.account_id == account
                && az.status == "valid"
                && covered(az)
                && self
                    .orders
                    .get(&az.order_id)
                    .is_some_and(|o| o.expires_rfc3339.as_str() > now_rfc3339)
        });
        if ok {
            Ok(())
        } else {
            Err(format!(
                "no current valid ACME authorization for '{}' held by this account",
                host
            ))
        }
    }

    /// Resolver for RFC 8659 CAA checks: `--dns-resolver` when configured; otherwise in public
    /// mode the first `/etc/resolv.conf` nameserver (none configured => empty address => every
    /// lookup fails => issuance is denied, i.e. fail closed). `None` (CAA skipped) ONLY in local
    /// loopback development mode without a resolver.
    fn caa_resolver(&self) -> Option<String> {
        match (&self.config.dns_resolver, self.config.allow_loopback_http01) {
            (Some(r), _) => Some(r.clone()),
            (None, false) => Some(system_dns_resolver().unwrap_or_default()),
            (None, true) => None,
        }
    }

    fn resolve_sponsor(&self, acct: &AcmeAccountMeta) -> Option<(AccountId, String)> {
        acct.sponsor_id.as_ref().and_then(|sid| {
            self.sponsor_accounts
                .get(sid)
                .copied()
                .map(|aid| (aid, sid.clone()))
        })
    }

    fn sync_block_header_snapshot(&mut self) {
        let active_cnt = self.chain.cert_registry.active_count() as usize;
        let rev_cnt = self.chain.cert_registry.revoked_count() as usize;
        self.blocks.push(PkiBlockHeader {
            height: self.chain.height,
            smt_ct_state_root: ByteArray::new(self.chain.cert_registry.root()),
            active_certs: active_cnt,
            revoked_certs: rev_cnt,
        });
        if self.blocks.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.blocks.len() - MAX_BLOCK_SUMMARIES;
            self.blocks.drain(..excess);
        }
    }

    fn build_iccsa_credential(
        &mut self,
        identity_uri: String,
        smt_key: &Hash256,
        rec: &CtCertRecord,
    ) -> Result<PqIccsaCredential, String> {
        let kv_map = self.chain.build_standalone_v8_kv_map()?;
        let v8_root = crate::state_delta::compute_standalone_v8_state_root(&kv_map);
        let queried_key = cert_state_key(smt_key);
        let V8StateProof::Inclusion(v8_cert_proof) =
            prove_standalone_v8_state_key(&kv_map, &queried_key)
        else {
            return Err("ICCSA_MISSING_V8_CERT_STATE_PROOF".into());
        };
        let cur_h = self.chain.height;
        let blk_sig = match self.block_consensus_sigs.get(&cur_h).cloned() {
            Some(sig) if *sig.state_root == v8_root => sig,
            _ => self.certify_smt_root(cur_h, v8_root),
        };
        Ok(PqIccsaCredential {
            identity_uri,
            record_serial: rec.serial_bytes.clone(),
            spki_sha256: rec.spki_sha256,
            logged_at_height: rec.logged_at_height,
            updated_at_height: rec.updated_at_height,
            expires_at_height: rec.expires_at_height,
            is_active: rec.status == CertLifecycleStatus::Active,
            v8_cert_proof,
            block_consensus_sig: blk_sig,
        })
    }

    /// Extracts an owned `QuantumTrustChain` (used by local Rust simulation/unit tests).
    pub fn detach_chain_for_test(&mut self) -> QuantumTrustChain {
        let cluster = Arc::clone(&self.chain.p2p_cluster);
        let fast = FastConsensusPlane::bootstrap(43, 64, &mut self.rng);
        let smt = std::mem::take(&mut self.chain.cert_registry);
        let bundles = std::mem::take(&mut self.chain.public_bundle_queue);
        let holders = std::mem::take(&mut self.chain.presig_holders);
        let next_bid = self.chain.next_bundle_id;
        let mut c = QuantumTrustChain::new(
            smt,
            fast,
            cluster,
            self.chain.ica_transcript.clone(),
            self.chain.ica_dn.clone(),
            self.chain.ica_ski,
            self.chain.root_cert_der.clone(),
            self.chain.ica_cert_der.clone(),
            self.chain.vetkd_mpk.clone(),
            bundles,
        );
        c.presig_holders = holders;
        c.next_bundle_id = next_bid;
        c
    }
}

/// Backwards-compatible quick launcher for LOCAL devnet & tests ([`GatewayConfig::devnet_local`]).
pub fn start_networked_qtn_acme_cluster(
    bind_addr: &str,
    default_http01_port: u16,
) -> (SocketAddr, Arc<Mutex<AcmeGatewayState>>) {
    let cfg = GatewayConfig {
        bind_addr: bind_addr.to_string(),
        default_http01_port,
        ..GatewayConfig::devnet_local()
    };
    let (addr, st, _handle) =
        start_gateway_with_config(cfg).expect("start networked qtn acme cluster");
    (addr, st)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedCommitteeTranscriptCbor {
    #[cbor(key = 1)]
    key_id: String,
    #[cbor(key = 2)]
    key_slot_tag: u8,
    #[cbor(key = 3)]
    threshold: usize,
    #[cbor(key = 4)]
    num_parties: usize,
    #[cbor(key = 5)]
    dealer_count: usize,
    #[cbor(key = 6)]
    generation: u64,
    #[cbor(key = 7)]
    rho: ByteArray<32>,
    #[cbor(key = 8)]
    t_full_coeffs: Vec<u64>,
    #[cbor(key = 9)]
    pk_bytes: ByteArray<PK_BYTES>,
    #[cbor(key = 10)]
    s1_poseidon_commitments: BTreeMap<NodeId, ByteArray<32>>,
}

impl PersistedCommitteeTranscriptCbor {
    fn from_native(tr: &PqKeyTranscript) -> Self {
        let mut t_full_coeffs = Vec::with_capacity(K * 256);
        for poly in &tr.t_full {
            for &c in &poly.0 {
                t_full_coeffs.push(crate::ring::mod_q(c as i64) as u64);
            }
        }
        Self {
            key_id: tr.key_id.clone(),
            key_slot_tag: tr.key_slot_tag,
            threshold: tr.threshold,
            num_parties: tr.num_parties,
            dealer_count: tr.dealer_count,
            generation: tr.generation,
            rho: ByteArray::new(tr.rho),
            t_full_coeffs,
            pk_bytes: ByteArray::new(tr.pk_bytes),
            s1_poseidon_commitments: tr
                .s1_poseidon_commitments
                .iter()
                .map(|(&id, &com)| (id, ByteArray::new(com)))
                .collect(),
        }
    }

    fn try_into_native(self) -> Result<PqKeyTranscript, String> {
        if self.t_full_coeffs.len() != K * 256 || self.t_full_coeffs.iter().any(|&c| c >= Q as u64) {
            return Err("CORRUPT_COMMITTEE_TRANSCRIPT: invalid t_full_coeffs".into());
        }
        let t_full: [Poly; K] = core::array::from_fn(|k| {
            Poly(core::array::from_fn(|i| self.t_full_coeffs[k * 256 + i] as i32))
        });
        let rho = *self.rho;
        let (t1, t0) = power2round_vec(&t_full);
        let pk_bytes = pk_encode(&rho, &t1);
        if pk_bytes != *self.pk_bytes {
            return Err("CORRUPT_COMMITTEE_TRANSCRIPT: pk_bytes mismatch".into());
        }
        let tr = compute_tr(&pk_bytes);
        let a_hat = expand_a(&rho);
        Ok(PqKeyTranscript {
            key_id: self.key_id,
            key_slot_tag: self.key_slot_tag,
            threshold: self.threshold,
            num_parties: self.num_parties,
            dealer_count: self.dealer_count,
            generation: self.generation,
            rho,
            a_hat,
            t_full,
            t1,
            t0,
            pk_bytes,
            tr,
            s1_poseidon_commitments: self
                .s1_poseidon_commitments
                .into_iter()
                .map(|(id, com)| (id, *com))
                .collect(),
            pairwise_seed_commitments: BTreeMap::new(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct PersistedCommitteeDirectoryCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    root_transcript: PersistedCommitteeTranscriptCbor,
    #[cbor(key = 3)]
    ica_transcript: PersistedCommitteeTranscriptCbor,
    #[cbor(key = 4)]
    vetkd_mpk: VetKdIbeMasterPublicKeyV3,
    #[cbor(key = 5)]
    vetkd_epoch: u64,
    #[cbor(key = 6)]
    vetkd_anchor_comms: BTreeMap<NodeId, ByteArray<32>>,
}

/// Per-replica isolated `0o600` vault file (`<data_dir>/replicas/{root,ica}-replica-{id}.cbor`,
/// `T01`). Holds strictly ONE replica's own key share + transport identity (`Zeroize` on drop).
#[derive(Clone, PartialEq, Eq, Cbor)]
struct PersistedLocalReplicaVaultCbor {
    #[cbor(key = 1)]
    schema_version: u32,
    #[cbor(key = 2)]
    node_id: NodeId,
    #[cbor(key = 3)]
    key_slot_tag: u8,
    #[cbor(key = 4)]
    generation: u64,
    #[cbor(key = 5)]
    auth_pk_bytes: ByteArray<PK_BYTES>,
    #[cbor(key = 6)]
    auth_sk_bytes: ByteBuf,
    #[cbor(key = 7)]
    kem_ek_bytes: ByteBuf,
    #[cbor(key = 8)]
    kem_dk_bytes: ByteBuf,
    #[cbor(key = 9)]
    s1_share_coeffs: Vec<u64>,
    #[cbor(key = 10)]
    s1_salt: ByteArray<32>,
    #[cbor(key = 11)]
    mldsa_pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
    #[cbor(key = 12)]
    vetkd_mp12_payload: Option<ByteBuf>,
    #[cbor(key = 13)]
    vetkd_pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
}

impl Drop for PersistedLocalReplicaVaultCbor {
    fn drop(&mut self) {
        self.auth_sk_bytes.as_mut().zeroize();
        self.kem_dk_bytes.as_mut().zeroize();
        self.s1_share_coeffs.zeroize();
        (*self.s1_salt).zeroize();
        for s in self.mldsa_pairwise_seeds.values_mut() {
            (**s).zeroize();
        }
        if let Some(ref mut raw) = self.vetkd_mp12_payload {
            raw.as_mut().zeroize();
        }
        for s in self.vetkd_pairwise_seeds.values_mut() {
            (**s).zeroize();
        }
    }
}

impl PersistedLocalReplicaVaultCbor {
    fn from_native(
        key_slot_tag: u8,
        generation: u64,
        rep: &ReplicaState,
        identity: &ReplicaTransportIdentity,
        vetkd: Option<&crate::pq_vetkd::ReplicaVetKdShare>,
    ) -> Self {
        let (vetkd_mp12_payload, vetkd_pairwise_seeds) = match vetkd {
            Some(vs) => {
                let mut raw = vetkd_share_to_vault_bytes(vs);
                let payload = ByteBuf::from(std::mem::take(&mut *raw));
                let seeds = vs
                    .prf_book
                    .peer_seeds
                    .iter()
                    .map(|(&peer, &s)| (peer, ByteArray::new(s)))
                    .collect();
                (Some(payload), seeds)
            }
            None => (None, BTreeMap::new()),
        };
        Self {
            schema_version: STORAGE_SCHEMA_VERSION,
            node_id: rep.node_id,
            key_slot_tag,
            generation,
            auth_pk_bytes: ByteArray::new(identity.auth_pk_bytes),
            auth_sk_bytes: ByteBuf::from(identity.auth_sk_bytes.to_vec()),
            kem_ek_bytes: ByteBuf::from(identity.kem_ek_bytes.to_vec()),
            kem_dk_bytes: ByteBuf::from(identity.kem_dk_bytes.to_vec()),
            s1_share_coeffs: mldsa_share_to_u64(&rep.s1_share),
            s1_salt: ByteArray::new(rep.s1_salt),
            mldsa_pairwise_seeds: rep
                .prf_book
                .peer_seeds
                .iter()
                .map(|(&peer, &s)| (peer, ByteArray::new(s)))
                .collect(),
            vetkd_mp12_payload,
            vetkd_pairwise_seeds,
        }
    }

    fn into_verified_native(
        self,
        expected_node_id: NodeId,
        expected_slot: ThresholdKeySlot,
        transcript: &PqKeyTranscript,
        vetkd_opt: Option<(&VetKdIbeMasterPublicKeyV3, u64, &[u8; 32])>,
    ) -> Result<
        (
            ReplicaState,
            ReplicaTransportIdentity,
            Option<crate::pq_vetkd::ReplicaVetKdShare>,
        ),
        String,
    > {
        if self.schema_version != STORAGE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported replica vault schema_version {} (expected {})",
                self.schema_version, STORAGE_SCHEMA_VERSION
            ));
        }
        if self.node_id != expected_node_id
            || self.key_slot_tag != expected_slot.tag_byte()
            || self.generation != transcript.generation
        {
            return Err(format!(
                "REPLICA_VAULT_HEADER_MISMATCH for node #{}",
                expected_node_id
            ));
        }
        let auth_sk_bytes: [u8; ml_dsa_65::SK_LEN] = self
            .auth_sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid auth_sk length".to_string())?;
        let kem_ek_bytes: [u8; qtn_zk::ML_KEM_768_EK_BYTES] = self
            .kem_ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid kem_ek length".to_string())?;
        let kem_dk_bytes: [u8; qtn_zk::ML_KEM_768_DK_BYTES] = self
            .kem_dk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "REPLICA_VAULT_CORRUPT: invalid kem_dk length".to_string())?;
        let s1_share = mldsa_share_from_u64(&self.s1_share_coeffs)?;
        let s1_salt = *self.s1_salt;
        let actual_com = compute_mldsa_share_commitment(
            expected_slot,
            self.generation,
            expected_node_id,
            &s1_share,
            &s1_salt,
        )?;
        let expected_com = transcript
            .s1_poseidon_commitments
            .get(&expected_node_id)
            .ok_or_else(|| format!("missing commitment for replica #{expected_node_id}"))?;
        if !ct_eq_bytes(&actual_com, expected_com) {
            return Err(format!(
                "REPLICA_VAULT_COMMITMENT_MISMATCH for replica #{}",
                expected_node_id
            ));
        }
        let rep = ReplicaState {
            node_id: expected_node_id,
            s1_share,
            s1_salt,
            prf_book: PairwisePrfBook {
                peer_seeds: self
                    .mldsa_pairwise_seeds
                    .iter()
                    .map(|(&peer, s)| (peer, **s))
                    .collect(),
            },
        };
        let identity = ReplicaTransportIdentity {
            auth_pk_bytes: *self.auth_pk_bytes,
            auth_sk_bytes,
            kem_ek_bytes,
            kem_dk_bytes,
        };
        let vetkd_share = match vetkd_opt {
            Some((mpk, vet_epoch, expected_anchor)) => {
                let raw = self
                    .vetkd_mp12_payload
                    .as_ref()
                    .ok_or_else(|| "REPLICA_VAULT_MISSING_VETKD_PAYLOAD".to_string())?;
                let prf = PairwisePrfBook {
                    peer_seeds: self
                        .vetkd_pairwise_seeds
                        .iter()
                        .map(|(&peer, s)| (peer, **s))
                        .collect(),
                };
                let vs = vetkd_share_from_vault_bytes(
                    expected_node_id,
                    vet_epoch,
                    mpk,
                    raw.as_slice(),
                    prf,
                )?;
                let anchor_com = vs
                    .public_anchor
                    .anchor_commitment(vet_epoch, expected_node_id)?;
                if !ct_eq_bytes(&anchor_com, expected_anchor) {
                    return Err(format!(
                        "REPLICA_VAULT_VETKD_ANCHOR_MISMATCH for replica #{}",
                        expected_node_id
                    ));
                }
                Some(vs)
            }
            None => None,
        };
        Ok((rep, identity, vetkd_share))
    }
}

#[allow(clippy::too_many_arguments)]
fn build_or_restore_genesis_registry(
    root_dn: &DistinguishedName,
    root_ski: &[u8; 20],
    root_transcript: &PqKeyTranscript,
    ica_dn: &DistinguishedName,
    ica_transcript: &PqKeyTranscript,
    persisted: Option<&GenesisCertificates>,
    root_p2p_cluster: &Arc<NetworkedP2pCluster>,
    root_bundle_queue: &mut VecDeque<PreSignatureBundlePublic>,
    root_presig_holders: &mut BTreeMap<u64, BTreeSet<NodeId>>,
    root_next_bundle_id: &mut u64,
    root_presig_generated: &mut u64,
) -> Result<(CertRegistryLedger, Vec<PkiBlockHeader>, GenesisCertificates), String> {
    let (root_cert_der, ica_cert_der, root_serial, ica_serial) = match persisted {
        Some(certs) => {
            let root_pk = root_transcript.pk_bytes;
            let (rs, r_sub_pk) =
                verify_and_extract_x509_cert_serial_and_pk(&certs.root_cert_der, &root_pk)
                    .map_err(|e| format!("persisted Root CA certificate rejected: {e}"))?;
            if r_sub_pk != root_pk {
                return Err(
                    "persisted Root CA certificate does not match the Root committee key".into(),
                );
            }
            let (is, i_sub_pk) =
                verify_and_extract_x509_cert_serial_and_pk(&certs.ica_cert_der, &root_pk)
                    .map_err(|e| format!("persisted Issuing CA certificate rejected: {e}"))?;
            if i_sub_pk != ica_transcript.pk_bytes {
                return Err(
                    "persisted Issuing CA certificate does not match the ICA committee key".into(),
                );
            }
            (
                certs.root_cert_der.clone(),
                certs.ica_cert_der.clone(),
                rs,
                is,
            )
        }
        None => {
            let mut serial_rng = hedged_rng("pki/genesis-serials", &[]);
            let rs = generate_random_serial_16(&mut serial_rng);
            let is = generate_random_serial_16(&mut serial_rng);
            let ca_not_before = x509_offset_days_utc(-1);
            let root_not_after = x509_offset_days_utc(10 * 365);
            let ica_not_after = x509_offset_days_utc(5 * 365);

            let root_tbs = build_tbs_certificate_der(&TbsCertParams {
                serial_be: rs.clone(),
                issuer: root_dn.clone(),
                subject: root_dn.clone(),
                not_before_utc: ca_not_before.clone(),
                not_after_utc: root_not_after,
                subject_pk: root_transcript.pk_bytes,
                issuer_ski: *root_ski,
                profile: CertProfile::RootCa { path_len: 1 },
                dns_sans: vec![],
                email_sans: vec![],
                uri_sans: vec![],
                crl_dp_url: None,
                ca_issuers_url: None,
            });
            let ica_tbs = build_tbs_certificate_der(&TbsCertParams {
                serial_be: is.clone(),
                issuer: root_dn.clone(),
                subject: ica_dn.clone(),
                not_before_utc: ca_not_before,
                not_after_utc: ica_not_after,
                subject_pk: ica_transcript.pk_bytes,
                issuer_ski: *root_ski,
                profile: CertProfile::IntermediateCa { path_len: 0 },
                dns_sans: vec![],
                email_sans: vec![],
                uri_sans: vec![],
                crl_dp_url: Some(DEFAULT_PUBLIC_ROOT_CRL_URL.to_string()),
                ca_issuers_url: None,
            });

            let root_quorum: Vec<NodeId> = (1..=root_transcript.threshold as u32).collect();
            let mut root_coord = PresigCoordinator {
                p2p_cluster: root_p2p_cluster,
                ica_transcript: root_transcript,
                public_bundle_queue: root_bundle_queue,
                presig_holders: root_presig_holders,
                next_bundle_id: root_next_bundle_id,
                presig_bundles_generated: root_presig_generated,
            };
            let (root_sig, _) = root_coord.threshold_sign(&root_quorum, &root_tbs)?;
            let (ica_sig, _) = root_coord.threshold_sign(&root_quorum, &ica_tbs)?;
            (
                assemble_x509_certificate_der(&root_tbs, &root_sig),
                assemble_x509_certificate_der(&ica_tbs, &ica_sig),
                rs,
                is,
            )
        }
    };

    let root_spki_hash: Hash256 =
        Sha256::digest(encode_spki_ml_dsa_65(&root_transcript.pk_bytes)).into();
    let root_rec = CtCertRecord {
        serial_bytes: ByteBuf::from(root_serial.clone()),
        subject_dn: root_dn.display_dn(),
        spki_sha256: ByteArray::new(root_spki_hash),
        logged_at_height: 1,
        updated_at_height: 1,
        expires_at_height: 1 + 10 * 365 * 43_200,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: 0,
    };
    let ica_spki_hash: Hash256 =
        Sha256::digest(encode_spki_ml_dsa_65(&ica_transcript.pk_bytes)).into();
    let ica_rec = CtCertRecord {
        serial_bytes: ByteBuf::from(ica_serial.clone()),
        subject_dn: ica_dn.display_dn(),
        spki_sha256: ByteArray::new(ica_spki_hash),
        logged_at_height: 2,
        updated_at_height: 2,
        expires_at_height: 2 + 5 * 365 * 43_200,
        status: CertLifecycleStatus::Active,
        expires_at_unix_secs: 0,
    };

    let mut cert_registry = CertRegistryLedger::new();
    let r1 = cert_registry.upsert_record(cert_smt_key(root_ski, &root_serial), root_rec, 1);
    let r2 = cert_registry.upsert_record(cert_smt_key(root_ski, &ica_serial), ica_rec, 2);
    let blocks = vec![
        PkiBlockHeader {
            height: 1,
            smt_ct_state_root: ByteArray::new(r1),
            active_certs: 1,
            revoked_certs: 0,
        },
        PkiBlockHeader {
            height: 2,
            smt_ct_state_root: ByteArray::new(r2),
            active_certs: 2,
            revoked_certs: 0,
        },
    ];
    Ok((
        cert_registry,
        blocks,
        GenesisCertificates {
            root_cert_der,
            ica_cert_der,
        },
    ))
}

/// Launches the full `v0.5.0` Unified ACME v2 + Isolated Root (`11-of-16`) & ICA (`9-of-13`)
/// P2P Replica Clusters + Chain RPC (`T01`, `T02`).
///
/// If `config.data_dir` is set, reloads each replica from its own `0o600` vault file
/// (`<data_dir>/replicas/{root,ica}-replica-{id}.cbor`) + WAL tombstones without re-running DKG
/// from a master seed, and restores the canonical CBOR state snapshot!
pub fn start_gateway_with_config(
    config: GatewayConfig,
) -> Result<(SocketAddr, Arc<Mutex<AcmeGatewayState>>, GatewayShutdownHandle), String> {
    if !config.dev_simulation_acknowledged {
        return Err(
            "SECURITY_BOUNDARY: single-host qtn-core simulator derives Root/ICA ML-DSA-65 and PQ-vetKD \
             trapdoor keys from genesis_seed; pass --dev (or GatewayConfig::devnet_local) to acknowledge \
             isolated development simulation"
                .into(),
        );
    }
    eprintln!(
        "[qtn-core] [DEV-SIMULATION-ONLY] Single-host simulator active: Root/ICA ML-DSA-65 & PQ-vetKD \
         trapdoor shares in this process derive from genesis_seed. Use multi-host qtn-validator + \
         qtn-signer + qtn-gateway for non-simulation deployments."
    );
    let mut os_rng = os_seeded_rng();
    let (mut keystore, fresh_keystore) = if let Some(ref dir) = config.data_dir {
        load_or_create_devnet_keystore(dir, &mut os_rng)?
    } else {
        let mut s = [0u8; 32];
        os_rng.fill(&mut s);
        let ks = DevnetKeystoreFile {
            schema_version: STORAGE_SCHEMA_VERSION,
            warning: "EPHEMERAL IN-MEMORY DEVNET KEYSTORE".into(),
            genesis_seed: ByteArray::new(s),
            root_cert_der: ByteBuf::new(),
            ica_cert_der: ByteBuf::new(),
        };
        s.zeroize();
        (ks, true)
    };
    let mut genesis_seed: [u8; 32] = *keystore.genesis_seed;
    let persisted_genesis = keystore.genesis_certificates();
    let (root_dn, ica_dn) = QuantumTrustPkiBlockchain::genesis_dns();

    let mut coord_seed = derive_subseed(&genesis_seed, "p2p/coordinator-identity");
    let (coord_pk, coord_sk) = ml_dsa_65::KG::keygen_from_seed(&coord_seed);
    coord_seed.zeroize();
    let coord_pk_bytes = coord_pk.into_bytes();
    let coord_sk_bytes = coord_sk.into_bytes();

    // Load prior snapshot BEFORE provisioning nonce bundles so we skip all WAL-consumed IDs!
    let prior_snap: Option<GatewayPersistentSnapshot> = if let Some(ref dir) = config.data_dir {
        let sp = state_snapshot_path(dir);
        let loaded = load_compact_cbor_if_exists::<GatewayPersistentSnapshot>(&sp)?;
        if let Some(ref s) = loaded {
            if s.schema_version != STORAGE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported state.cbor schema_version {} (expected {}; clean --data-dir for pure-BME Gas genesis)",
                    s.schema_version, STORAGE_SCHEMA_VERSION
                ));
            }
        }
        loaded
    } else {
        None
    };

    // Either reload each isolated Root (`1..=16`) & ICA (`1..=13`) replica from its own `0o600`
    // vault file on cold restart, OR run multi-contributor DKG once on fresh boot and persist
    // per-replica `0o600` vaults before moving every share into isolated TCP daemons (`T01`).
    let loaded_dir_opt: Option<PersistedCommitteeDirectoryCbor> = match config.data_dir.as_ref() {
        Some(dir) if !fresh_keystore => {
            let cp = committee_transcripts_path(dir);
            let dir_meta = load_cbor_if_exists::<PersistedCommitteeDirectoryCbor>(&cp)?
                .ok_or_else(|| {
                    format!(
                        "missing isolated committee transcripts {} for existing --data-dir",
                        cp.display()
                    )
                })?;
            if dir_meta.schema_version != STORAGE_SCHEMA_VERSION {
                return Err(format!(
                    "unsupported committee_transcripts.cbor schema_version {} (expected {})",
                    dir_meta.schema_version, STORAGE_SCHEMA_VERSION
                ));
            }
            Some(dir_meta)
        }
        _ => None,
    };

    let (
        root_transcript,
        ica_transcript,
        vetkd_mpk,
        vetkd_epoch,
        vetkd_anchor_comms,
        root_p2p_cluster,
        p2p_cluster,
        min_next_root_bundle_id,
        min_next_ica_bundle_id,
    ) = if let (Some(dir), Some(dir_meta)) = (config.data_dir.as_ref(), loaded_dir_opt) {
        let root_tr = dir_meta.root_transcript.try_into_native()?;
        let ica_tr = dir_meta.ica_transcript.try_into_native()?;
        let v_mpk = dir_meta.vetkd_mpk;
        let v_epoch = dir_meta.vetkd_epoch;
        let v_anchors: BTreeMap<NodeId, [u8; 32]> = dir_meta
            .vetkd_anchor_comms
            .into_iter()
            .map(|(id, com)| (id, *com))
            .collect();

        let mut root_addrs = BTreeMap::new();
        let mut root_auth_pks = BTreeMap::new();
        let mut min_root_bid = 1u64;
        for id in 1..=(root_tr.num_parties as u32) {
            let vp = replica_vault_path(dir, "root", id);
            let vault_cbor = load_cbor_if_exists::<PersistedLocalReplicaVaultCbor>(&vp)?
                .ok_or_else(|| format!("missing Root replica vault {}", vp.display()))?;
            let (rep_secret, identity, _) =
                vault_cbor.into_verified_native(id, ThresholdKeySlot::Root, &root_tr, None)?;
            let wal_p = root_replica_wal_path(dir, id);
            let (consumed_bids, _, _) = load_wal_tombstones(&wal_p)?;
            if let Some(&max_b) = consumed_bids.iter().next_back() {
                min_root_bid = min_root_bid.max(max_b.saturating_add(1));
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                root_tr.clone(),
                rep_secret,
                None,
                identity,
                coord_pk_bytes,
                Some(wal_p),
            )?;
            root_addrs.insert(id, sock);
            root_auth_pks.insert(id, auth_pk);
        }

        let mut node_addrs = BTreeMap::new();
        let mut node_auth_pks = BTreeMap::new();
        let mut min_ica_bid = 1u64;
        let mut min_next_vetkd_slot = 0u64;
        for id in 1..=(ica_tr.num_parties as u32) {
            let vp = replica_vault_path(dir, "ica", id);
            let vault_cbor = load_cbor_if_exists::<PersistedLocalReplicaVaultCbor>(&vp)?
                .ok_or_else(|| format!("missing ICA replica vault {}", vp.display()))?;
            let expected_anchor = v_anchors
                .get(&id)
                .ok_or_else(|| format!("missing vetKD anchor commitment for replica #{id}"))?;
            let (rep_secret, identity, vet_secret) = vault_cbor.into_verified_native(
                id,
                ThresholdKeySlot::Ica,
                &ica_tr,
                Some((&v_mpk, v_epoch, expected_anchor)),
            )?;
            let wal_p = replica_wal_path(dir, id);
            let (consumed_bids, _, slots) = load_wal_tombstones(&wal_p)?;
            if let Some(&max_b) = consumed_bids.iter().next_back() {
                min_ica_bid = min_ica_bid.max(max_b.saturating_add(1));
            }
            for &(_ep, sl) in &slots {
                min_next_vetkd_slot = min_next_vetkd_slot.max(sl.saturating_add(1));
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                ica_tr.clone(),
                rep_secret,
                vet_secret,
                identity,
                coord_pk_bytes,
                Some(wal_p),
            )?;
            node_addrs.insert(id, sock);
            node_auth_pks.insert(id, auth_pk);
        }

        let root_cluster = Arc::new(NetworkedP2pCluster::new(
            root_addrs,
            root_auth_pks,
            coord_sk_bytes,
        ));
        let ica_cluster = Arc::new(NetworkedP2pCluster::new(
            node_addrs,
            node_auth_pks,
            coord_sk_bytes,
        ));
        ica_cluster.configure_vetkd_verifier(
            v_mpk.clone(),
            v_epoch,
            v_anchors.clone(),
            min_next_vetkd_slot,
        );
        (
            root_tr,
            ica_tr,
            v_mpk,
            v_epoch,
            v_anchors,
            root_cluster,
            ica_cluster,
            min_root_bid,
            min_ica_bid,
        )
    } else {
        let (root_tr, mut root_replicas) = run_distributed_keygen(
            "root-ca-g1",
            11,
            16,
            &mut subseed_rng(&genesis_seed, "pki/root-ca-g1"),
        );
        let (ica_tr, mut ica_replicas) = run_distributed_keygen(
            "ica-apac-g1",
            9,
            13,
            &mut subseed_rng(&genesis_seed, "pki/ica-apac-g1"),
        );
        let vetkd_prf =
            setup_pairwise_prf_network(13, &mut subseed_rng(&genesis_seed, "vetkd/pairwise-prf"));
        let (v_mpk, mut vetkd_rep_shares) = run_pq_vetkd_dkg(
            9,
            13,
            &vetkd_prf,
            &mut subseed_rng(&genesis_seed, "vetkd/dkg-9-of-13"),
        );

        let mut v_anchors = BTreeMap::new();
        let mut v_epoch = 1u64;
        for (&id, vs) in &vetkd_rep_shares {
            v_epoch = vs.epoch;
            let com = vs
                .public_anchor
                .anchor_commitment(vs.epoch, id)
                .map_err(|e| format!("compute vetKD anchor commitment for replica #{id}: {e}"))?;
            v_anchors.insert(id, com);
        }

        let mut root_addrs = BTreeMap::new();
        let mut root_auth_pks = BTreeMap::new();
        let mut min_root_bid = 1u64;
        for id in 1..=(root_tr.num_parties as u32) {
            let rep_secret = root_replicas.remove(&id).unwrap();
            let identity = ReplicaTransportIdentity::generate()?;
            if let Some(ref dir) = config.data_dir {
                let vault_cbor = PersistedLocalReplicaVaultCbor::from_native(
                    ThresholdKeySlot::Root.tag_byte(),
                    root_tr.generation,
                    &rep_secret,
                    &identity,
                    None,
                );
                save_cbor_atomic(&replica_vault_path(dir, "root", id), &vault_cbor, true)?;
            }
            let wal_opt = config.data_dir.as_ref().map(|d| root_replica_wal_path(d, id));
            if let Some(ref wp) = wal_opt {
                let (consumed_bids, _, _) = load_wal_tombstones(wp)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_root_bid = min_root_bid.max(max_b.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                root_tr.clone(),
                rep_secret,
                None,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            root_addrs.insert(id, sock);
            root_auth_pks.insert(id, auth_pk);
        }

        let mut node_addrs = BTreeMap::new();
        let mut node_auth_pks = BTreeMap::new();
        let mut min_ica_bid = 1u64;
        let mut min_next_vetkd_slot = 0u64;
        for id in 1..=(ica_tr.num_parties as u32) {
            let rep_secret = ica_replicas.remove(&id).unwrap();
            let vet_secret = vetkd_rep_shares.remove(&id);
            let identity = ReplicaTransportIdentity::generate()?;
            if let Some(ref dir) = config.data_dir {
                let vault_cbor = PersistedLocalReplicaVaultCbor::from_native(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ica_tr.generation,
                    &rep_secret,
                    &identity,
                    vet_secret.as_ref(),
                );
                save_cbor_atomic(&replica_vault_path(dir, "ica", id), &vault_cbor, true)?;
            }
            let wal_opt = config.data_dir.as_ref().map(|d| replica_wal_path(d, id));
            if let Some(ref wp) = wal_opt {
                let (consumed_bids, _, slots) = load_wal_tombstones(wp)?;
                if let Some(&max_b) = consumed_bids.iter().next_back() {
                    min_ica_bid = min_ica_bid.max(max_b.saturating_add(1));
                }
                for &(_ep, sl) in &slots {
                    min_next_vetkd_slot = min_next_vetkd_slot.max(sl.saturating_add(1));
                }
            }
            let (sock, auth_pk) = try_spawn_replica_tcp_daemon_with_identity_on(
                "127.0.0.1:0",
                ica_tr.clone(),
                rep_secret,
                vet_secret,
                identity,
                coord_pk_bytes,
                wal_opt,
            )?;
            node_addrs.insert(id, sock);
            node_auth_pks.insert(id, auth_pk);
        }

        assert!(
            root_replicas.is_empty() && ica_replicas.is_empty() && vetkd_rep_shares.is_empty(),
            "Gateway MUST hold zero Root CA, zero ICA, and zero PQ-vetKD secret shares"
        );

        if let Some(ref dir) = config.data_dir {
            let dir_meta = PersistedCommitteeDirectoryCbor {
                schema_version: STORAGE_SCHEMA_VERSION,
                root_transcript: PersistedCommitteeTranscriptCbor::from_native(&root_tr),
                ica_transcript: PersistedCommitteeTranscriptCbor::from_native(&ica_tr),
                vetkd_mpk: v_mpk.clone(),
                vetkd_epoch: v_epoch,
                vetkd_anchor_comms: v_anchors
                    .iter()
                    .map(|(&id, &com)| (id, ByteArray::new(com)))
                    .collect(),
            };
            save_cbor_atomic(&committee_transcripts_path(dir), &dir_meta, true)?;
        }

        let root_cluster = Arc::new(NetworkedP2pCluster::new(
            root_addrs,
            root_auth_pks,
            coord_sk_bytes,
        ));
        let ica_cluster = Arc::new(NetworkedP2pCluster::new(
            node_addrs,
            node_auth_pks,
            coord_sk_bytes,
        ));
        ica_cluster.configure_vetkd_verifier(
            v_mpk.clone(),
            v_epoch,
            v_anchors.clone(),
            min_next_vetkd_slot,
        );
        (
            root_tr,
            ica_tr,
            v_mpk,
            v_epoch,
            v_anchors,
            root_cluster,
            ica_cluster,
            min_root_bid,
            min_ica_bid,
        )
    };
    let _ = (vetkd_epoch, vetkd_anchor_comms);

    let root_pk_bytes = root_transcript.pk_bytes;
    let root_ski = compute_ski_20(&root_pk_bytes);
    let ica_ski = compute_ski_20(&ica_transcript.pk_bytes);
    let mut root_bundle_queue = VecDeque::new();
    let mut root_presig_holders = BTreeMap::new();
    let mut root_next_bundle_id = min_next_root_bundle_id.max(1);
    let mut root_presig_generated = 0u64;

    let (genesis_cert_registry, genesis_blocks, genesis_certs) = build_or_restore_genesis_registry(
        &root_dn,
        &root_ski,
        &root_transcript,
        &ica_dn,
        &ica_transcript,
        persisted_genesis.as_ref(),
        &root_p2p_cluster,
        &mut root_bundle_queue,
        &mut root_presig_holders,
        &mut root_next_bundle_id,
        &mut root_presig_generated,
    )?;
    if persisted_genesis.is_none() {
        if let Some(ref dir) = config.data_dir {
            persist_genesis_certificates(dir, &mut keystore, &genesis_certs)?;
        }
    }

    // Derive Track A (`<PEN>.1`) & Track B (`<PEN>.2`) MTC CA Cosigners (`ML-DSA-44`, `MT-08`);
    // independent Mirror Cosigner daemons use their OWN isolated OS-CSPRNG `0o600` vaults (`M02`)!
    let derive_mtc_ca_mldsa44 =
        |label: &str| -> ([u8; ML_DSA_44_PK_BYTES], Arc<ml_dsa_44::PrivateKey>) {
            let mut xi = derive_subseed(&genesis_seed, label);
            let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&xi);
            xi.zeroize();
            (pk.into_bytes(), Arc::new(sk))
        };
    let (mtc_track_a_ca_pk, mtc_track_a_ca_sk) =
        derive_mtc_ca_mldsa44("mtc/v3/ca-cosigner/track-a");
    let (mtc_track_b_ca_pk, mtc_track_b_ca_sk) =
        derive_mtc_ca_mldsa44("mtc/v3/ca-cosigner/track-b");

    let fast_consensus = FastConsensusPlane::bootstrap(
        43,
        64,
        &mut subseed_rng(&genesis_seed, "consensus/fast-plane-43-of-64"),
    );

    let mut chain = QuantumTrustChain::new(
        genesis_cert_registry,
        fast_consensus,
        p2p_cluster,
        ica_transcript,
        ica_dn,
        ica_ski,
        genesis_certs.root_cert_der,
        genesis_certs.ica_cert_der,
        vetkd_mpk,
        VecDeque::new(),
    );
    chain.next_bundle_id = chain.next_bundle_id.max(min_next_ica_bundle_id);
    chain.set_local_randao_seed_from_genesis(&genesis_seed);

    // Ensure `next_bundle_id` starts strictly past any persisted/WAL-consumed bundle IDs!
    let mut sponsor_accounts: BTreeMap<String, AccountId> = config.sponsor_account_overrides.clone();
    // Wall-clock slot heights on the gateway (a restored snapshot keeps its original genesis).
    let initial_genesis_ms = unix_now_ms();
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: initial_genesis_ms,
    };
    chain.genesis_unix_ms = initial_genesis_ms;
    chain.beacon_window_blocks = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
    let mut prior_snap = prior_snap;
    if let Some(ref mut snap) = prior_snap {
        // Keep the cryptographically verified genesis certificates loaded from `devnet_keys.cbor`;
        // refuse any snapshot whose stored Root/ICA DER bytes diverge from the verified ceremony.
        if snap.root_cert_der.as_slice() != chain.root_cert_der.as_slice()
            || snap.ica_cert_der.as_slice() != chain.ica_cert_der.as_slice()
        {
            return Err(
                "corrupt state.cbor: Root/ICA certificates do not match verified devnet_keys.cbor"
                    .into(),
            );
        }
        let mtc_dir = config.data_dir.as_ref().map(|d| d.join("mtc_tiles"));
        chain.restore_ledger_snapshot_with_mtc_dir(snap.chain_snapshot.clone(), mtc_dir)?;
        if let Some(ref dir) = config.data_dir {
            replay_gateway_wal_if_exists(dir, &mut chain, snap)?;
        }
        chain.next_bundle_id = chain.next_bundle_id.max(min_next_ica_bundle_id);
        if chain.clock == ChainClock::Manual {
            let g_ms = if chain.genesis_unix_ms > 0 {
                chain.genesis_unix_ms
            } else {
                unix_now_ms()
            };
            chain.clock = ChainClock::WallClock {
                genesis_unix_ms: g_ms,
            };
        }
        if chain.genesis_unix_ms == 0 {
            let clock_g = chain.clock.genesis_unix_ms();
            chain.genesis_unix_ms = if clock_g > 0 {
                clock_g
            } else {
                initial_genesis_ms
            };
        }
        if chain.beacon_window_blocks == 0 {
            chain.beacon_window_blocks = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_BLOCKS;
        }
        if chain.beacon_window_slots == 0 && chain.genesis_unix_ms > 0 {
            chain.beacon_window_slots = crate::chain_kernel::DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
        }
        chain.set_local_randao_seed_from_genesis(&genesis_seed);
        for (kid, aid) in &snap.sponsor_accounts {
            sponsor_accounts.entry(kid.clone()).or_insert(*aid);
        }
        root_next_bundle_id = root_next_bundle_id
            .max(min_next_root_bundle_id)
            .max(snap.mtc_window_id.saturating_add(16));
    } else {
        if let Some(ref dir) = config.data_dir {
            chain.cert_registry.mtc_logs =
                MtcDualTrackTiledStore::open_or_init(dir.join("mtc_tiles"), QTN_DEFAULT_PEN)?;
        }
        chain.public_bundle_queue = VecDeque::new();

        // Seed devnet EAB sponsor accounts as standard derived user accounts (10,000 QTN liquid each)
        for kid in config.sponsor_eab_keys.keys() {
            let mut s_seed = derive_subseed(&genesis_seed, &format!("eab/sponsor-account/{}", kid));
            let (spk, _) = ml_dsa_65::KG::keygen_from_seed(&s_seed);
            s_seed.zeroize();
            let pk_bytes = spk.into_bytes();
            let sid = sponsor_accounts
                .get(kid)
                .copied()
                .unwrap_or_else(|| derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0));
            sponsor_accounts.insert(kid.clone(), sid);
            if !chain.accounts.contains_key(&sid) {
                // Journaled `RegisterAccount` system operation (sealed into the next block).
                let _ = chain.apply_system_op(SystemOp::SeedSponsorAccount {
                    account: sid,
                    add_bond_uqtn: 100 * MICRO_QTN,
                    add_liquid_uqtn: 10_000 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: format!("sponsor-{}", kid),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
                    },
                    pq_lock: true,
                });
            }
        }
    }

    genesis_seed.zeroize();
    drop(keystore);

    // Ensure 2 dealerless 16-slot pre-signature bundles (32 parallel slots) are warm on startup.
    chain.ensure_presig_bundles(2, 2)?;

    let http_listener = TcpListener::bind(&config.bind_addr)
        .map_err(|e| format!("bind ACME HTTP listener {}: {}", config.bind_addr, e))?;
    http_listener
        .set_nonblocking(false)
        .map_err(|e| e.to_string())?;
    let local_http_addr = http_listener.local_addr().map_err(|e| e.to_string())?;
    let base_url = config
        .public_base_url
        .as_deref()
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("http://{}", local_http_addr));

    // Embed live `{base_url}/mtc/{track}` in non-critical `1.3.6.1.4.1.64829.2.2` on MTC CA certs (`M07`):
    let ca_nb_unix = 1_700_000_000u64;
    let ca_na_unix = 2_050_000_000u64;
    let track_a_prefix = format!("{base_url}/mtc/track-a");
    let track_b_prefix = format!("{base_url}/mtc/track-b");
    let mtc_track_a_ca_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
        &MtcCaCertificateParams {
            ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: mtc_track_a_ca_pk.to_vec(),
            serial_number: 1,
            not_before_unix: ca_nb_unix,
            not_after_unix: ca_na_unix,
            min_serial: MTC_MIN_SERIAL,
            max_serial: crate::mtc_plants::TRACK_A_MAX_SERIAL,
        },
        Some(&track_a_prefix),
    )?;
    let mtc_track_b_ca_der = build_unsigned_mtc_ca_certificate_der_with_log_prefix(
        &MtcCaCertificateParams {
            ca_id: MtcCaTrack::TrackBSovereignAgent.ca_id(QTN_DEFAULT_PEN),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: mtc_track_b_ca_pk.to_vec(),
            serial_number: 2,
            not_before_unix: ca_nb_unix,
            not_after_unix: ca_na_unix,
            min_serial: crate::mtc_plants::TRACK_B_MIN_SERIAL,
            max_serial: MTC_MAX_SERIAL,
        },
        Some(&track_b_prefix),
    )?;

    // Connect to configured external independent Mirror Cosigner services or spawn 2 isolated
    // TCP/HTTP Mirror Cosigner daemons with OS-CSPRNG `0o600` vaults (`M02`, `M03`, `MT-05..08`):
    let mut spawned_mirror_handles = Vec::new();
    let mtc_mirrors: Vec<ExternalMirrorCosignerEndpoint> = if !config.external_mtc_mirrors.is_empty() {
        config.external_mtc_mirrors.clone()
    } else {
        let mut pinned_ca_pks = BTreeMap::new();
        pinned_ca_pks.insert(MtcCaTrack::TrackAPublicWebPki, mtc_track_a_ca_pk);
        pinned_ca_pks.insert(MtcCaTrack::TrackBSovereignAgent, mtc_track_b_ca_pk);
        let mut eps = Vec::with_capacity(2);
        for (pen_m, org) in [
            (56_556u64, "eu-mirror-1.example"),
            (56_557u64, "us-mirror-1.example"),
        ] {
            let vault_path = config
                .data_dir
                .as_ref()
                .map(|d| d.join("mirrors").join(format!("mirror-{pen_m}.cbor")));
            let (ep, handle) = MtcMirrorCosignerDaemon::spawn(
                "127.0.0.1:0",
                vault_path,
                TrustAnchorId::from_arc_list(&[pen_m, 1])?,
                org,
                QTN_DEFAULT_PEN,
                local_http_addr,
                pinned_ca_pks.clone(),
            )?;
            eps.push(ep);
            spawned_mirror_handles.push(handle);
        }
        eps
    };

    let mut mtc_checkpoint_trust = BTreeMap::new();
    for (track, der, policy) in [
        (
            MtcCaTrack::TrackAPublicWebPki,
            &mtc_track_a_ca_der,
            MtcCosignerPolicy::track_a_cqrp(),
        ),
        (
            MtcCaTrack::TrackBSovereignAgent,
            &mtc_track_b_ca_der,
            MtcCosignerPolicy::track_b_default(),
        ),
    ] {
        let keys = mtc_mirrors
            .iter()
            .map(|m| TrustedCosignerKey {
                cosigner_id: m.cosigner_id.clone(),
                operator_org_id: m.operator_org.clone(),
                is_ca_cosigner: false,
                sig_alg: MtcCosignerSigAlg::MlDsa44,
                public_key_bytes: m.pk_bytes.to_vec(),
            })
            .collect();
        mtc_checkpoint_trust.insert(
            track,
            Arc::new(MtcVerifierContext::from_ca_certificate_der(
                der,
                track,
                policy,
                track.default_max_lifetime_secs(),
                keys,
                vec![],
                vec![],
            )?),
        );
    }

    let boot_now_unix = unix_now_secs();
    let mut mtc_last_landmark_unix = BTreeMap::new();
    mtc_last_landmark_unix.insert(MtcCaTrack::TrackAPublicWebPki, boot_now_unix);
    mtc_last_landmark_unix.insert(MtcCaTrack::TrackBSovereignAgent, boot_now_unix);
    let mtc_http_view = Arc::new(RwLock::new(chain.cert_registry.mtc_logs.clone()));
    let landmark_interval_secs = config.mtc_landmark_interval_secs;

    let mut state = AcmeGatewayState {
        base_url,
        local_http_addr,
        config,
        chain,
        mtc_http_view: Arc::clone(&mtc_http_view),
        root_p2p_cluster,
        root_transcript,
        root_dn,
        root_ski,
        root_bundle_queue,
        root_presig_holders,
        root_next_bundle_id,
        root_presig_generated,
        root_pk_bytes,
        mtc_track_a_ca_der,
        mtc_track_b_ca_der,
        mtc_track_a_ca_pk,
        mtc_track_b_ca_pk,
        mtc_track_a_ca_sk,
        mtc_track_b_ca_sk,
        mtc_checkpoint_trust,
        mtc_mirrors,
        mtc_last_landmark_unix,
        issued_mtc_certs: BTreeMap::new(),
        pending_settled_mtc_orders: BTreeMap::new(),
        fail_next_mtc_post_settle_step: None,
        mtc_window_id: 1,
        cleaned_retired_generations: 0,
        mirror_in_flight: Default::default(),
        mtc_checkpoint_in_flight: false,
        mtc_revoked_serials: BTreeMap::new(),
        mtc_status_revision: 1,
        mtc_cosigners_cache: Mutex::new(BTreeMap::new()),
        unpersisted_revocations: BTreeSet::new(),
        latest_crl_der: Vec::new(),
        latest_root_crl_der: Vec::new(),
        crl_this_update_unix: 0,
        root_crl_this_update_unix: 0,
        last_crl_number: 0,
        block_consensus_sigs: BTreeMap::new(),
        next_vetkd_session: 1,
        inflight_vetkd_gas: BTreeMap::new(),
        inflight_public_timelocks: BTreeSet::new(),
        cached_v8_proof_index: Mutex::new(None),
        sponsor_accounts,
        blocks: genesis_blocks,
        active_nonces: BTreeSet::new(),
        nonce_order: VecDeque::new(),
        accounts: BTreeMap::new(),
        orders: BTreeMap::new(),
        authzs: BTreeMap::new(),
        chall_to_authz: BTreeMap::new(),
        issued_certs_pem_chain: BTreeMap::new(),
        cert_id_to_account: BTreeMap::new(),
        cert_ari_by_id: BTreeMap::new(),
        cert_ari_by_serial: BTreeMap::new(),
        metrics_http_requests: 0,
        metrics_certs_issued: 0,
        metrics_certs_revoked: 0,
        metrics_vetkd_derived: 0,
        rng: os_rng,
        wal_tracker: Mutex::new(GatewayWalTracker::default()),
        shutdown_handle: None,
    };

    if let Some(snap) = prior_snap {
        state.latest_crl_der = snap.latest_crl_der.into_vec();
        state.last_crl_number = snap.last_crl_number;
        state.crl_this_update_unix = snap.crl_this_update_unix;
        state.mtc_window_id = snap.mtc_window_id;
        state.next_vetkd_session = snap.next_vetkd_session;
        state
            .chain
            .p2p_cluster
            .advance_min_vetkd_perturb_slot(snap.next_vetkd_session.saturating_sub(1));
        state.blocks = snap.blocks;
        state.accounts = snap
            .accounts
            .into_iter()
            .map(|a| (a.account_id, a))
            .collect();
        state.orders = snap
            .orders
            .into_iter()
            .map(|o| (o.order_id.clone(), o))
            .collect();
        state.authzs = snap
            .authzs
            .into_iter()
            .map(|mut a| {
                // Any in-flight challenge from before a crash/restart is no longer running:
                // reset back to `pending` so it cannot stay permanently wedged.
                if a.status == "pending" {
                    if a.http_chall_status == "processing" {
                        a.http_chall_status = "pending".into();
                    }
                    if a.dns_chall_status == "processing" {
                        a.dns_chall_status = "pending".into();
                    }
                }
                (a.authz_id.clone(), a)
            })
            .collect();
        state.chall_to_authz = snap.chall_to_authz.into_iter().collect();
        state.issued_certs_pem_chain = snap.issued_certs_pem_chain.into_iter().collect();
        state.cert_id_to_account = snap.cert_id_to_account.into_iter().collect();
        for m in snap.cert_ari_meta {
            state
                .cert_ari_by_serial
                .insert(m.serial_be.to_vec(), m.ari_cert_id.clone());
            state.cert_ari_by_id.insert(m.ari_cert_id.clone(), m);
        }
        for mtc_m in snap.issued_mtc_certs {
            state.issued_mtc_certs.insert(mtc_m.cert_id.clone(), mtc_m);
        }
        for (track, ts) in snap.mtc_last_landmark_unix {
            state.mtc_last_landmark_unix.insert(track, ts);
        }
        for prog in snap.pending_settled_mtc_orders {
            state
                .pending_settled_mtc_orders
                .insert(prog.order_id.clone(), prog);
        }
        state.mtc_window_id = snap.mtc_window_id;
        state.rebuild_mtc_revoked_index();
        state.sync_mtc_http_view();
        // Re-certify latest V8 state root so ICCSA fetches work immediately after restart
        let cur_h = state.chain.height;
        let cur_r = state.chain.v8_state_root();
        state.certify_smt_root(cur_h, cur_r);
    } else {
        state.sync_mtc_http_view();
        let cur_h = state.chain.height;
        let cur_r = state.chain.v8_state_root();
        state.certify_smt_root(cur_h, cur_r);
        let now_utc = x509_now_utc();
        state.rebuild_and_sign_crl(&now_utc)?;
        state.persist_snapshot();
    }
    // The Root CRL is cheap to re-sign and not persisted: issue it on every start and compact
    // `state.cbor` + truncate `gateway.wal` so subsequent operations stream lightweight WAL frames.
    state.rebuild_and_sign_root_crl()?;
    state.persist_full_compacted_snapshot();

    let shared = Arc::new(Mutex::new(state));
    let shared_srv = Arc::downgrade(&shared);
    let view_srv = Arc::clone(&mtc_http_view);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let shutdown_handle = GatewayShutdownHandle {
        stop_flag: Arc::clone(&stop_flag),
        listen_addr: local_http_addr,
        mirror_daemons: spawned_mirror_handles,
    };
    shared.lock().unwrap().shutdown_handle = Some(shutdown_handle.clone());

    thread::spawn(move || {
        for conn in http_listener.incoming() {
            if stop_srv.load(Ordering::SeqCst) {
                break;
            }
            let Some(st) = shared_srv.upgrade() else {
                break;
            };
            if let Ok(mut stream) = conn {
                if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_HTTP_CONNS {
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let vw = Arc::clone(&view_srv);
                let ctr = Arc::clone(&active_conns);
                ctr.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    struct ConnGuard(Arc<AtomicUsize>);
                    impl Drop for ConnGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    let _guard = ConnGuard(ctr);
                    handle_http_connection(stream, st, vw);
                });
            }
        }
    });

    // Ensure any uncheckpointed restored MTC leaves are checkpointed now that `http_listener` is live:
    {
        let mut st = shared.lock().unwrap();
        let saved_win = st.mtc_window_id;
        st.roll_mtc_tree_head();
        if st.mtc_window_id < saved_win {
            st.mtc_window_id = saved_win;
        }
        st.sync_mtc_http_view();
    }

    // Background periodic Landmark promotion scheduler (`M06`: advances landmarks strictly up to
    // policy-cosigned checkpoints so clients polling `/acme/cert/{id}/landmark` transition `202 -> 200`
    // automatically without manual operator POSTs):
    if landmark_interval_secs > 0 {
        let sched_state = Arc::downgrade(&shared);
        let sched_stop = Arc::clone(&stop_flag);
        let poll_ms = (landmark_interval_secs.saturating_mul(250)).clamp(200, 1_000);
        thread::spawn(move || {
            while !sched_stop.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(poll_ms));
                if sched_stop.load(Ordering::SeqCst) {
                    break;
                }
                let Some(sched_arc) = sched_state.upgrade() else {
                    break;
                };
                let Ok(mut st) = sched_arc.lock() else {
                    break;
                };
                let interval = st.config.mtc_landmark_interval_secs;
                if interval == 0 {
                    continue;
                }
                let now_unix = unix_now_secs();
                let mut advanced_any = false;
                for track in [
                    MtcCaTrack::TrackAPublicWebPki,
                    MtcCaTrack::TrackBSovereignAgent,
                ] {
                    let last = st.mtc_last_landmark_unix.get(&track).copied().unwrap_or(0);
                    if now_unix < last.saturating_add(interval) {
                        continue;
                    }
                    let has_unlandmarked = {
                        let log = st.chain.cert_registry.mtc_logs.current_log(track);
                        log.tree_size() > log.landmarks.latest_tree_size()
                    };
                    if has_unlandmarked {
                        let (guard, ready) = ensure_checkpoint(
                            &sched_arc,
                            st,
                            CheckpointFor::Landmark(track),
                            now_unix,
                        );
                        st = guard;
                        if let Ok(Some(_)) =
                            ready.and_then(|_| st.advance_mtc_landmark(track, now_unix))
                        {
                            advanced_any = true;
                        }
                    } else {
                        st.mtc_last_landmark_unix.insert(track, now_unix);
                    }
                }
                if advanced_any {
                    st.persist_snapshot();
                }
            }
        });
    }

    Ok((local_http_addr, shared, shutdown_handle))
}

#[derive(Default)]
struct GatewayWalTracker {
    initialized: bool,
    last_persisted_chain_height: u64,
    last_persisted_header_hash: Hash256,
    frames_since_compact: u32,
    wal_file: Option<File>,
}

fn gateway_wal_path(dir: &Path) -> PathBuf {
    dir.join("gateway.wal")
}

#[derive(Clone, Debug, Cbor)]
struct GatewayWalEphemeralMetaCbor {
    #[cbor(key = 1)]
    latest_crl_der: ByteBuf,
    #[cbor(key = 2)]
    mtc_window_id: u64,
    #[cbor(key = 3)]
    next_vetkd_session: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sponsor_accounts: Vec<(String, AccountId)>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocks: Vec<PkiBlockHeader>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    accounts: Vec<AcmeAccountMeta>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    orders: Vec<AcmeOrder>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    authzs: Vec<AcmeAuthz>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    chall_to_authz: Vec<(String, (String, String))>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    issued_certs_pem_chain: Vec<(String, String)>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cert_id_to_account: Vec<(String, AccountId)>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cert_ari_meta: Vec<CertAriMeta>,
    #[cbor(key = 13)]
    last_crl_number: u64,
    #[cbor(key = 14)]
    crl_this_update_unix: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    issued_mtc_certs: Vec<IssuedMtcCertMeta>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    mtc_last_landmark_unix: Vec<(MtcCaTrack, u64)>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_settled_mtc_orders: Vec<SettledMtcOrderProgress>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mtc_disk_anchor: Option<ByteBuf>,
}

#[derive(Clone, Debug, Cbor)]
struct PersistedWalBlockCbor {
    #[cbor(key = 1)]
    chain_id: String,
    #[cbor(key = 2)]
    height: u64,
    #[cbor(key = 3)]
    prev_block_hash: ByteArray<32>,
    #[cbor(key = 4)]
    state_root: ByteArray<32>,
    #[cbor(key = 5)]
    block_mmb_root: ByteArray<32>,
    #[cbor(key = 6)]
    ct_mmb_root: ByteArray<32>,
    #[cbor(key = 7)]
    tx_merkle_root: ByteArray<32>,
    #[cbor(key = 8)]
    pending_syscalls_root: ByteArray<32>,
    #[cbor(key = 9)]
    receipts_root: ByteArray<32>,
    #[cbor(key = 10)]
    block_state_root: ByteArray<32>,
    #[cbor(key = 11)]
    tx_count: u64,
    #[cbor(key = 12)]
    gas_minted: u64,
    #[cbor(key = 13)]
    gas_consumed: u64,
    #[cbor(key = 14)]
    gas_mint_rate_uqtn: u64,
    #[cbor(key = 15)]
    reserve_rate_uqtn: u64,
    #[cbor(key = 16)]
    total_gas_supply: u64,
    #[cbor(key = 17)]
    gas_mint_burned_uqtn: u64,
    #[cbor(key = 18)]
    insurance_overflow_burned_uqtn: u64,
    #[cbor(key = 19)]
    burned_uqtn: u64,
    #[cbor(key = 20)]
    burn_recycled_uqtn: u64,
    #[cbor(key = 21)]
    validator_pool_uqtn: u64,
    #[cbor(key = 22)]
    signer_pool_uqtn: u64,
    #[cbor(key = 23)]
    archive_pool_uqtn: u64,
    #[cbor(key = 24)]
    treasury_pool_uqtn: u64,
    #[cbor(key = 25)]
    insurance_pool_uqtn: u64,
    #[cbor(key = 26)]
    total_supply_uqtn: u64,
    #[cbor(key = 27)]
    cumulative_burned_uqtn: u64,
    #[cbor(key = 28)]
    pos_seal: crate::block::ServiceStakedPosSeal,
    #[cbor(key = 29)]
    fast_plane_finality_sig: ConsensusBlockSignature,
    #[cbor(key = 30)]
    delivered_receipts: Vec<crate::stable_codec::ThresholdSyscallReceiptRepr>,
    #[cbor(key = 31)]
    timestamp_unix_ms: u64,
    #[cbor(key = 32)]
    gas_refunded: u64,
    #[cbor(key = 33)]
    emission_slots: u64,
    #[cbor(key = 34)]
    txs: Vec<SignedPasskeyTx>,
    #[cbor(key = 35)]
    system_ops: Vec<SystemOp>,
    #[cbor(key = 36)]
    system_ops_root: ByteArray<32>,
    #[cbor(key = 37)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gateway_fee: Option<crate::system_ops::GatewayFeeRecord>,
    #[cbor(key = 38)]
    block_entropy: ByteArray<32>,
    #[cbor(key = 39)]
    #[serde(default)]
    next_bundle_id: u64,
}

impl PersistedWalBlockCbor {
    fn from_block(b: &FinalizedPublicBlock, next_bundle_id: u64) -> Result<Self, String> {
        use crate::stable_codec::StableCodec;
        let mut delivered_receipts = Vec::with_capacity(b.delivered_receipts.len());
        for r in &b.delivered_receipts {
            delivered_receipts.push(r.to_repr()?);
        }
        Ok(Self {
            chain_id: b.chain_id.clone(),
            height: b.height,
            prev_block_hash: ByteArray::new(b.prev_block_hash),
            state_root: ByteArray::new(b.state_root),
            block_mmb_root: ByteArray::new(b.block_mmb_root),
            ct_mmb_root: ByteArray::new(b.ct_mmb_root),
            tx_merkle_root: ByteArray::new(b.tx_merkle_root),
            pending_syscalls_root: ByteArray::new(b.pending_syscalls_root),
            receipts_root: ByteArray::new(b.receipts_root),
            block_state_root: ByteArray::new(b.block_state_root),
            tx_count: b.tx_count as u64,
            gas_minted: b.gas_minted,
            gas_consumed: b.gas_consumed,
            gas_mint_rate_uqtn: b.gas_mint_rate_uqtn,
            reserve_rate_uqtn: b.reserve_rate_uqtn,
            total_gas_supply: b.total_gas_supply,
            gas_mint_burned_uqtn: b.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: b.insurance_overflow_burned_uqtn,
            burned_uqtn: b.burned_uqtn,
            burn_recycled_uqtn: b.burn_recycled_uqtn,
            validator_pool_uqtn: b.validator_pool_uqtn,
            signer_pool_uqtn: b.signer_pool_uqtn,
            archive_pool_uqtn: b.archive_pool_uqtn,
            treasury_pool_uqtn: b.treasury_pool_uqtn,
            insurance_pool_uqtn: b.insurance_pool_uqtn,
            total_supply_uqtn: b.total_supply_uqtn,
            cumulative_burned_uqtn: b.cumulative_burned_uqtn,
            pos_seal: b.pos_seal.clone(),
            fast_plane_finality_sig: b.fast_plane_finality_sig.clone(),
            delivered_receipts,
            timestamp_unix_ms: b.timestamp_unix_ms,
            gas_refunded: b.gas_refunded,
            emission_slots: b.emission_slots,
            txs: b.txs.clone(),
            system_ops: b.system_ops.clone(),
            system_ops_root: ByteArray::new(b.system_ops_root),
            gateway_fee: b.gateway_fee.clone(),
            block_entropy: ByteArray::new(b.block_entropy),
            next_bundle_id,
        })
    }

    fn into_block(self) -> Result<FinalizedPublicBlock, String> {
        use crate::stable_codec::StableCodec;
        let mut delivered_receipts = Vec::with_capacity(self.delivered_receipts.len());
        for r in self.delivered_receipts {
            delivered_receipts.push(crate::chain_kernel::ThresholdSyscallReceipt::from_repr(r)?);
        }
        Ok(FinalizedPublicBlock {
            chain_id: self.chain_id,
            height: self.height,
            prev_block_hash: *self.prev_block_hash,
            state_root: *self.state_root,
            block_mmb_root: *self.block_mmb_root,
            ct_mmb_root: *self.ct_mmb_root,
            tx_merkle_root: *self.tx_merkle_root,
            pending_syscalls_root: *self.pending_syscalls_root,
            receipts_root: *self.receipts_root,
            block_state_root: *self.block_state_root,
            tx_count: self.tx_count as usize,
            gas_minted: self.gas_minted,
            gas_consumed: self.gas_consumed,
            gas_mint_rate_uqtn: self.gas_mint_rate_uqtn,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: self.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: self.insurance_overflow_burned_uqtn,
            burned_uqtn: self.burned_uqtn,
            burn_recycled_uqtn: self.burn_recycled_uqtn,
            validator_pool_uqtn: self.validator_pool_uqtn,
            signer_pool_uqtn: self.signer_pool_uqtn,
            archive_pool_uqtn: self.archive_pool_uqtn,
            treasury_pool_uqtn: self.treasury_pool_uqtn,
            insurance_pool_uqtn: self.insurance_pool_uqtn,
            total_supply_uqtn: self.total_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            pos_seal: self.pos_seal,
            fast_plane_finality_sig: self.fast_plane_finality_sig,
            delivered_receipts,
            timestamp_unix_ms: self.timestamp_unix_ms,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            txs: self.txs,
            system_ops: self.system_ops,
            system_ops_root: *self.system_ops_root,
            gateway_fee: self.gateway_fee,
            block_entropy: *self.block_entropy,
        })
    }
}

#[derive(Clone, Debug, Cbor)]
struct GatewayWalFrameCbor {
    #[cbor(key = 1)]
    base_height: u64,
    #[cbor(key = 2)]
    target_height: u64,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    new_blocks: Vec<PersistedWalBlockCbor>,
    #[cbor(key = 4)]
    meta: GatewayWalEphemeralMetaCbor,
}

fn replay_gateway_wal_if_exists(
    dir: &Path,
    chain: &mut QuantumTrustChain,
    snap: &mut GatewayPersistentSnapshot,
) -> Result<(), String> {
    let wal_path = gateway_wal_path(dir);
    if !wal_path.exists() {
        return Ok(());
    }
    let raw = fs::read(&wal_path)
        .map_err(|e| format!("read {}: {e}", wal_path.display()))?;
    if raw.is_empty() {
        return Ok(());
    }
    let consensus_pk = chain.fast_consensus.pk.clone();
    let mut pos = 0usize;
    let mut last_meta: Option<GatewayWalEphemeralMetaCbor> = None;
    while pos < raw.len() {
        if pos + 40 > raw.len() {
            // Torn trailing header from abrupt power loss before `fsync`.
            break;
        }
        if raw[pos..pos + 4] != GATEWAY_WAL_FRAME_MAGIC {
            return Err("corrupt gateway.wal: invalid frame magic".into());
        }
        let frame_len = u32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let expected_digest = &raw[pos + 8..pos + 40];
        if pos + 40 + frame_len > raw.len() {
            // Torn trailing payload before `fsync`.
            break;
        }
        let payload = &raw[pos + 40..pos + 40 + frame_len];
        let actual_digest: [u8; 32] = Sha256::digest(payload).into();
        if !ct_eq_bytes(&actual_digest, expected_digest) {
            return Err("corrupt gateway.wal: frame SHA-256 checksum mismatch".into());
        }
        pos += 40 + frame_len;

        let frame: GatewayWalFrameCbor = cbor2::from_slice(payload)
            .map_err(|e| format!("decode gateway.wal frame: {e}"))?;
        if frame.target_height < chain.height {
            continue;
        }
        if frame.base_height > chain.height {
            return Err(format!(
                "corrupt gateway.wal: height gap (chain={}, frame_base={})",
                chain.height, frame.base_height
            ));
        }
        for wb in frame.new_blocks {
            let wb_next_bid = wb.next_bundle_id;
            let blk = wb.into_block()?;
            if blk.height <= chain.height {
                continue;
            }
            if wb_next_bid > chain.next_bundle_id {
                chain.next_bundle_id = wb_next_bid;
            }
            chain.replay_block(&blk, &consensus_pk)?;
        }
        if chain.height != frame.target_height {
            return Err(format!(
                "corrupt gateway.wal: post-replay height {} != target {}",
                chain.height, frame.target_height
            ));
        }
        last_meta = Some(frame.meta);
    }

    if let Some(meta) = last_meta {
        if let Some(ref anchor) = meta.mtc_disk_anchor {
            chain
                .cert_registry
                .mtc_logs
                .apply_disk_anchor_meta(anchor)?;
        }
        snap.latest_crl_der = meta.latest_crl_der;
        snap.mtc_window_id = meta.mtc_window_id;
        snap.next_vetkd_session = meta.next_vetkd_session;
        snap.sponsor_accounts = meta.sponsor_accounts;
        snap.blocks = meta.blocks;
        snap.accounts = meta.accounts;
        snap.orders = meta.orders;
        snap.authzs = meta.authzs;
        snap.chall_to_authz = meta.chall_to_authz;
        snap.issued_certs_pem_chain = meta.issued_certs_pem_chain;
        snap.cert_id_to_account = meta.cert_id_to_account;
        snap.cert_ari_meta = meta.cert_ari_meta;
        snap.last_crl_number = meta.last_crl_number;
        snap.crl_this_update_unix = meta.crl_this_update_unix;
        snap.issued_mtc_certs = meta.issued_mtc_certs;
        snap.mtc_last_landmark_unix = meta.mtc_last_landmark_unix;
        snap.pending_settled_mtc_orders = meta.pending_settled_mtc_orders;
    }
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum HttpReadError {
    Malformed,
    PayloadTooLarge,
}

fn read_bounded_line_with_deadline(
    reader: &mut BufReader<&mut TcpStream>,
    deadline: Instant,
    max_bytes: usize,
) -> Option<String> {
    let rem = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())?;
    let _ = reader.get_ref().set_read_timeout(Some(rem));
    let mut buf = Vec::new();
    let n = reader.take((max_bytes + 1) as u64).read_until(b'\n', &mut buf).ok()?;
    if n == 0 || buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn parse_query_params(raw_q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in raw_q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        } else {
            out.insert(pair.to_string(), String::new());
        }
    }
    out
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpReadError> {
    read_http_request_with_limits(
        stream,
        Instant::now() + Duration::from_secs(10),
        MAX_HTTP_BODY_BYTES,
    )
}

fn read_http_request_with_limits(
    stream: &mut TcpStream,
    deadline: Instant,
    max_body_bytes: usize,
) -> Result<HttpRequest, HttpReadError> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(stream);
    let req_line = read_bounded_line_with_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES)
        .ok_or(HttpReadError::Malformed)?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(HttpReadError::Malformed);
    }
    let method = parts[0].to_string();
    let raw_target = parts[1];
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query_params(q)),
        None => (raw_target.to_string(), BTreeMap::new()),
    };

    let mut headers = BTreeMap::new();
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line_with_deadline(&mut reader, deadline, MAX_HEADER_LINE_BYTES)
            .ok_or(HttpReadError::Malformed)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADERS {
            return Err(HttpReadError::Malformed);
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = match headers.get("content-length") {
        Some(v) => v.parse().map_err(|_| HttpReadError::Malformed)?,
        None => 0,
    };
    if content_len > max_body_bytes {
        return Err(HttpReadError::PayloadTooLarge);
    }
    let mut body = Vec::with_capacity(content_len.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    while body.len() < content_len {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(HttpReadError::Malformed)?;
        let _ = reader.get_ref().set_read_timeout(Some(rem));
        let want = (content_len - body.len()).min(chunk.len());
        let n = reader
            .read(&mut chunk[..want])
            .map_err(|_| HttpReadError::Malformed)?;
        if n == 0 {
            return Err(HttpReadError::Malformed);
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn wants_cbor(req: &HttpRequest) -> bool {
    req.query.get("format").map(String::as_str) == Some("cbor")
        || req
            .headers
            .get("accept")
            .is_some_and(|a| a.contains("application/cbor"))
}

fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    status_text: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let has_custom_cc = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Cache-Control"));
    let default_cc = if has_custom_cc {
        ""
    } else {
        "Cache-Control: no-store\r\n"
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n",
        status_code,
        status_text,
        content_type,
        body.len(),
        default_cc
    );
    for (k, v) in extra_headers {
        let safe_v = v.replace(['\r', '\n'], "");
        head.push_str(&format!("{}: {}\r\n", k, safe_v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

enum VerifiedJwsCaller {
    NewOrJwk {
        jwk: AcmeJwk,
        decoded: DecodedAcmeKey,
    },
    ExistingAccount(AcmeAccount),
}

fn verify_acme_jws(
    state: &mut AcmeGatewayState,
    expected_path: &str,
    raw_body: &[u8],
    allow_jwk: bool,
) -> Result<(VerifiedJwsCaller, Vec<u8>), (u16, String, String)> {
    let jws: JwsFlattened = serde_json::from_slice(raw_body).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("invalid JWS JSON: {}", e),
        )
    })?;

    let prot_bytes = URL_SAFE_NO_PAD.decode(&jws.protected).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad protected b64url".into(),
        )
    })?;
    let hdr: JwsProtectedHeader = serde_json::from_slice(&prot_bytes).map_err(|e| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            format!("bad protected JSON: {}", e),
        )
    })?;

    if hdr.alg != "ML-DSA-65" && hdr.alg != "ES256" {
        return Err((
            400,
            "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
            "supported JWS algorithms: 'ML-DSA-65' (RFC 9964) and 'ES256' (NIST P-256)".into(),
        ));
    }

    let expected_url = format!("{}{}", state.base_url, expected_path);
    if hdr.url != expected_url {
        return Err((
            400,
            "urn:ietf:params:acme:error:unauthorized".into(),
            format!("JWS url mismatch: expected {}, got {}", expected_url, hdr.url),
        ));
    }

    let nonce = hdr.nonce.ok_or_else(|| {
        (
            400,
            "urn:ietf:params:acme:error:badNonce".into(),
            "missing ACME Replay-Nonce".into(),
        )
    })?;
    if !state.active_nonces.remove(&nonce) {
        return Err((
            400,
            "urn:ietf:params:acme:error:badNonce".into(),
            "missing, expired, or replayed ACME Replay-Nonce".into(),
        ));
    }

    let (caller, decoded_key) = match (hdr.jwk, hdr.kid) {
        (Some(jwk), None) if allow_jwk => {
            let dk = jwk
                .decode_key()
                .map_err(|e| (400, "urn:ietf:params:acme:error:badPublicKey".into(), e))?;
            if dk.jws_alg_name() != hdr.alg {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
                    format!("JWS alg '{}' does not match JWK key type", hdr.alg),
                ));
            }
            (
                VerifiedJwsCaller::NewOrJwk {
                    jwk,
                    decoded: dk.clone(),
                },
                dk,
            )
        }
        (None, Some(kid)) => {
            let expected_prefix = format!("{}/acme/acct/", state.base_url);
            let Some(raw_id) = kid.strip_prefix(&expected_prefix) else {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("malformed account kid: {}", kid),
                ));
            };
            let acct_id = AccountId::from_base64url(raw_id).map_err(|e| {
                (
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("invalid canonical AccountId in kid '{}': {}", kid, e),
                )
            })?;
            let acct = state.accounts.get(&acct_id).cloned().ok_or_else(|| {
                (
                    400,
                    "urn:ietf:params:acme:error:accountDoesNotExist".into(),
                    format!("unknown account kid: {}", kid),
                )
            })?;
            if acct.status != AcmeAccountStatus::Valid {
                return Err((
                    403,
                    "urn:ietf:params:acme:error:unauthorized".into(),
                    format!("ACME account '{}' is {}", acct_id, acct.status.as_str()),
                ));
            }
            // Single source of truth: read authoritative `pq_lock` and credential directly from L1 state!
            let chain_acct = state.chain.accounts.get(&acct_id).ok_or_else(|| {
                (
                    500,
                    "urn:ietf:params:acme:error:serverInternal".into(),
                    format!("missing on-chain state for account '{}'", acct_id),
                )
            })?;
            if chain_acct.pq_lock && hdr.alg == "ES256" {
                return Err((
                    403,
                    "urn:ietf:params:acme:error:unauthorized".into(),
                    "QUANTUM_RATCHET_REJECTED: pq_lock active on chain; classical ES256 barred"
                        .into(),
                ));
            }
            let active_cred = chain_acct
                .credentials
                .get(&acct.active_cred_id)
                .ok_or_else(|| {
                    (
                        403,
                        "urn:ietf:params:acme:error:unauthorized".into(),
                        format!(
                            "ACME active credential '{}' has been revoked on chain",
                            acct.active_cred_id
                        ),
                    )
                })?;
            let dk = DecodedAcmeKey::from_credential(active_cred)
                .map_err(|e| (500, "urn:ietf:params:acme:error:serverInternal".into(), e))?;
            if dk.jws_alg_name() != hdr.alg {
                return Err((
                    400,
                    "urn:ietf:params:acme:error:badSignatureAlgorithm".into(),
                    format!(
                        "JWS alg '{}' does not match registered account key '{}'",
                        hdr.alg,
                        dk.jws_alg_name()
                    ),
                ));
            }
            (VerifiedJwsCaller::ExistingAccount(acct), dk)
        }
        _ => {
            return Err((
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "JWS must specify exactly one of jwk or kid".into(),
            ))
        }
    };

    let sig_vec = URL_SAFE_NO_PAD.decode(&jws.signature).map_err(|_| {
        (
            400,
            "urn:ietf:params:acme:error:malformed".into(),
            "bad JWS signature b64url".into(),
        )
    })?;
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    decoded_key
        .verify_jws_signature(signing_input.as_bytes(), &sig_vec)
        .map_err(|e| (403, "urn:ietf:params:acme:error:unauthorized".into(), e))?;

    let payload_bytes = if jws.payload.is_empty() {
        Vec::new()
    } else {
        URL_SAFE_NO_PAD.decode(&jws.payload).map_err(|_| {
            (
                400,
                "urn:ietf:params:acme:error:malformed".into(),
                "bad JWS payload b64url".into(),
            )
        })?
    };

    Ok((caller, payload_bytes))
}

fn send_acme_problem(
    stream: &mut TcpStream,
    state: &mut AcmeGatewayState,
    status: u16,
    err_type: &str,
    detail: &str,
) {
    let fresh_nonce = state.issue_nonce();
    let body = serde_json::to_vec_pretty(&json!({
        "type": err_type,
        "detail": detail,
        "status": status,
    }))
    .unwrap();
    write_http_response(
        stream,
        status,
        "Error",
        "application/problem+json",
        &[("Replay-Nonce", fresh_nonce)],
        &body,
    );
}

fn format_order_json(base_url: &str, order: &AcmeOrder) -> Value {
    let mut idents: Vec<Value> = order
        .domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    for u in &order.uri_sans {
        idents.push(json!({ "type": "uri", "value": u }));
    }
    let authzs: Vec<String> = order
        .authz_ids
        .iter()
        .map(|id| format!("{}/acme/authz/{}", base_url, id))
        .collect();
    let mut obj = json!({
        "status": order.status,
        "expires": order.expires_rfc3339,
        "profile": order.profile_name,
        "identifiers": idents,
        "authorizations": authzs,
        "finalize": format!("{}/acme/finalize/{}", base_url, order.order_id),
    });
    if let Some(ref cid) = order.cert_id {
        obj["certificate"] = json!(format!("{}/acme/cert/{}", base_url, cid));
        if matches!(order.profile_name.as_str(), "mtc" | "mtc-track-a" | "mtc-track-b") {
            obj["qtnMtcLandmarkCertificate"] =
                json!(format!("{}/acme/cert/{}/landmark", base_url, cid));
        }
    }
    if let Some(ref serial) = order.cert_serial_hex {
        obj["qtnSerialHex"] = json!(serial);
    }
    if let Some(ref ari) = order.ari_cert_id {
        obj["qtnAriCertId"] = json!(ari);
    }
    obj
}

fn format_account_json(base_url: &str, acct: &AcmeAccountMeta, chain: &QuantumTrustChain) -> Value {
    let ledger = chain.accounts.get(&acct.account_id);
    let active_alg = ledger
        .and_then(|a| a.credentials.get(&acct.active_cred_id))
        .map(|c| match c.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => "ML-DSA-65",
            CosePasskeyAlg::Es256Classical => "ES256",
        })
        .unwrap_or("revoked");
    json!({
        "accountId": acct.account_id,
        "status": acct.status.as_str(),
        "contact": acct.contacts,
        "orders": format!("{}/acme/acct/{}/orders", base_url, acct.account_id),
        "activeCredId": acct.active_cred_id,
        "jwkThumbprint": acct.thumbprint,
        "jwkAlg": active_alg,
        "pqLock": ledger.map(|a| a.pq_lock).unwrap_or(false),
        "sponsorId": acct.sponsor_id,
        "chainLiquidUqtn": ledger.map(|a| a.liquid_uqtn).unwrap_or(0),
        "chainLockedBondUqtn": ledger.map(|a| a.locked_bond_uqtn).unwrap_or(0),
        "chainMintedGas": ledger.map(|a| a.minted_gas).unwrap_or(0),
        "chainReceivedGas": ledger.map(|a| a.received_gas).unwrap_or(0),
        "chainTotalGas": ledger.map(|a| a.total_gas()).unwrap_or(0),
    })
}

/// Maps a gateway-operation error to an ACME problem `(status, type)`.
fn gateway_op_problem(e: &str) -> (u16, &'static str) {
    if e.contains("BLOCK_RATE_LIMITED") || e.contains("SYSTEM_OP_BACKLOG") {
        (429, "urn:ietf:params:acme:error:rateLimited")
    } else {
        (403, "urn:ietf:params:acme:error:unauthorized")
    }
}

fn finalized_block_proof_header_json(blk: &crate::block::FinalizedPublicBlock) -> Value {
    json!({
        "chainId": blk.chain_id,
        "height": blk.height,
        "timestampUnixMs": blk.timestamp_unix_ms,
        "prevBlockHashHex": hex::encode(blk.prev_block_hash),
        "stateRootHex": hex::encode(blk.state_root),
        "blockMmbRootHex": hex::encode(blk.block_mmb_root),
        "ctMmbRootHex": hex::encode(blk.ct_mmb_root),
        "txMerkleRootHex": hex::encode(blk.tx_merkle_root),
        "pendingSyscallsRootHex": hex::encode(blk.pending_syscalls_root),
        "receiptsRootHex": hex::encode(blk.receipts_root),
        "totalSupplyUqtn": blk.total_supply_uqtn,
        "cumulativeBurnedUqtn": blk.cumulative_burned_uqtn,
        "totalGasSupply": blk.total_gas_supply,
        "gasMintRateUqtn": blk.gas_mint_rate_uqtn,
        "reserveRateUqtn": blk.reserve_rate_uqtn,
        "gasRefunded": blk.gas_refunded,
        "emissionSlots": blk.emission_slots,
        "systemOpsRootHex": hex::encode(blk.system_ops_root),
        "blockEntropyHex": hex::encode(blk.block_entropy),
        "accountingRootHex": hex::encode(blk.accounting_root()),
        "blockStateRootHex": hex::encode(blk.block_state_root),
    })
}

/// JSON account-proof bundle for `GET /chain/account/{id}/proof` (verified by
/// [`crate::light_client::verify_account_proof_json`]).
pub(crate) fn account_proof_json(
    chain: &QuantumTrustChain,
    id: &AccountId,
) -> Result<Value, (u16, String)> {
    let acct = chain
        .accounts
        .get(id)
        .ok_or((404, "account not found".to_string()))?;
    let blk = chain
        .finalized_chain
        .last()
        .ok_or((409, "no finalized block yet".to_string()))?;
    if chain.v8_state_root() != blk.state_root {
        return Err((
            409,
            "account state changed after the latest block; retry after the next block".to_string(),
        ));
    }
    let (state_hash, proof) = chain
        .account_proof(id)
        .ok_or((404, "account not found".to_string()))?;
    let account_cbor = cbor2::to_canonical_vec(acct).map_err(|e| (500, e.to_string()))?;
    let proof_cbor = cbor2::to_canonical_vec(&proof).map_err(|e| (500, e.to_string()))?;
    let sig_cbor =
        cbor2::to_canonical_vec(&blk.fast_plane_finality_sig).map_err(|e| (500, e.to_string()))?;
    let pk_cbor =
        cbor2::to_canonical_vec(&chain.fast_consensus.pk).map_err(|e| (500, e.to_string()))?;
    let block_json = finalized_block_proof_header_json(blk);
    Ok(json!({
        "proofFormat": "standalone-v8",
        "accountId": id,
        "stateKeyHex": hex::encode(acct_state_key(id)),
        "accountCborHex": hex::encode(account_cbor),
        "accountStateHashHex": hex::encode(state_hash),
        "stateProofCborHex": hex::encode(proof_cbor),
        "block": block_json,
        "finalitySignatureCborHex": hex::encode(sig_cbor),
        "consensusPublicKeyCborHex": hex::encode(pk_cbor),
        "consensusPkDigestHex": hex::encode(chain.fast_consensus.pk.digest()),
    }))
}

impl AcmeGatewayState {
    /// Returns a cached read-only `V8` proof snapshot for the latest finalized block (`B17`),
    /// building the sorted state map AT MOST ONCE per finalized `(height, header_hash)` and
    /// verifying `v8_state_root == blk.state_root` in the same pass.
    fn get_or_build_v8_proof_index(&self) -> Result<Arc<CachedV8ProofIndex>, (u16, String)> {
        let blk = self
            .chain
            .finalized_chain
            .last()
            .ok_or((409, "no finalized block yet".to_string()))?;
        if !self.chain.pending_system_ops.is_empty() {
            return Err((
                409,
                "chain state has unsealed pending system ops; retry after the next block"
                    .to_string(),
            ));
        }
        let header_hash = blk.header_hash();
        {
            let guard = self.cached_v8_proof_index.lock().unwrap();
            if let Some(ref idx) = *guard {
                if idx.height == blk.height
                    && idx.header_hash == header_hash
                    && idx.state_root == blk.state_root
                {
                    return Ok(Arc::clone(idx));
                }
            }
        }
        let (root, kv_map) = self
            .chain
            .export_v8_state_index()
            .map_err(|e| (500, e))?;
        if root != blk.state_root {
            return Err((
                409,
                "chain state changed after the latest block; retry after the next block"
                    .to_string(),
            ));
        }
        let sig_cbor = cbor2::to_canonical_vec(&blk.fast_plane_finality_sig)
            .map_err(|e| (500, e.to_string()))?;
        let pk_cbor = cbor2::to_canonical_vec(&self.chain.fast_consensus.pk)
            .map_err(|e| (500, e.to_string()))?;
        let idx = Arc::new(CachedV8ProofIndex {
            height: blk.height,
            header_hash,
            state_root: root,
            kv_map,
            block_json: finalized_block_proof_header_json(blk),
            sig_cbor_hex: hex::encode(sig_cbor),
            pk_cbor_hex: hex::encode(pk_cbor),
            pk_digest_hex: hex::encode(self.chain.fast_consensus.pk.digest()),
        });
        *self.cached_v8_proof_index.lock().unwrap() = Some(Arc::clone(&idx));
        Ok(idx)
    }
}

fn state_proof_json_from_index(
    idx: &CachedV8ProofIndex,
    state_key: &Hash256,
) -> Result<Value, (u16, String)> {
    let proof = crate::state_delta::prove_standalone_v8_state_key(&idx.kv_map, state_key);
    let kind = match &proof {
        crate::state_delta::V8StateProof::Inclusion(_) => "inclusion",
        crate::state_delta::V8StateProof::Exclusion { .. } => "exclusion",
    };
    let proof_cbor = cbor2::to_canonical_vec(&proof).map_err(|e| (500, e.to_string()))?;
    Ok(json!({
        "proofFormat": "standalone-v8",
        "kind": kind,
        "stateKeyHex": hex::encode(state_key),
        "stateProofCborHex": hex::encode(proof_cbor),
        "block": idx.block_json.clone(),
        "finalitySignatureCborHex": idx.sig_cbor_hex.clone(),
        "consensusPublicKeyCborHex": idx.pk_cbor_hex.clone(),
        "consensusPkDigestHex": idx.pk_digest_hex.clone(),
    }))
}

fn format_chain_account_json(chain: &QuantumTrustChain, acct_id: &AccountId) -> Option<Value> {
    let a = chain.accounts.get(acct_id)?;
    let rewards = chain
        .staking_rewards
        .pending
        .get(acct_id)
        .copied()
        .unwrap_or_default();
    let creds: Vec<Value> = a
        .credentials
        .values()
        .map(|c| {
            json!({
                "credId": c.cred_id,
                "coseAlg": c.alg as i32,
                "algName": match c.alg {
                    CosePasskeyAlg::Es256Classical => "ES256",
                    CosePasskeyAlg::MlDsa65PostQuantum => "ML-DSA-65",
                },
                "publicKeyBytesLen": c.public_key_bytes.len(),
                "coseKeyCborHex": c.to_cose_key_cbor().map(hex::encode).unwrap_or_default(),
            })
        })
        .collect();
    let dels: Vec<Value> = chain
        .delegations
        .iter()
        .filter(|((d, _), _)| d == acct_id)
        .map(|((_, v), &amt)| json!({ "validator": v, "amountUqtn": amt }))
        .collect();
    Some(json!({
        "accountId": a.account_id,
        "isSystemReserved": a.account_id.is_system_reserved(),
        "systemId": a.account_id.as_system_u32(),
        "pqLock": a.pq_lock,
        "isL2Signer": a.is_l2_signer,
        "keyEpoch": a.key_epoch,
        "txNonce": a.tx_nonce,
        "liquidUqtn": a.liquid_uqtn,
        "lockedBondUqtn": a.locked_bond_uqtn,
        "delegatedUqtn": a.delegated_uqtn,
        "delegatedInAsValidatorUqtn": chain.validator_delegated_stake_uqtn(acct_id),
        "unbondingUqtn": a.unbonding_uqtn,
        "unbondUnlockHeight": a.unbond_unlock_height,
        "mintedGas": a.minted_gas,
        "receivedGas": a.received_gas,
        "totalGas": a.total_gas(),
        "guardianAccount": a.guardian_account,
        "reserveRateVoteUqtn": chain.reserve_rate_votes.get(acct_id),
        "pendingStakingRewards": {
            "validatorUqtn": rewards.validator_uqtn,
            "signerUqtn": rewards.signer_uqtn,
        },
        "credentials": creds,
        "delegations": dels,
    }))
}

fn parse_account_id_str(s: &str) -> Result<AccountId, String> {
    AccountId::from_base64url(s).map_err(|e| e.to_string())
}

fn parse_mtc_track_slug(slug: &str) -> Result<MtcCaTrack, String> {
    match slug {
        "track-a" => Ok(MtcCaTrack::TrackAPublicWebPki),
        "track-b" => Ok(MtcCaTrack::TrackBSovereignAgent),
        other => Err(format!("unknown MTC track '{}' (expected 'track-a' or 'track-b')", other)),
    }
}

fn profile_spec(name: &str) -> Result<(CertProfile, i64, u64, bool, Option<MtcCaTrack>), String> {
    match name {
        "tls-server" | "" => Ok((
            CertProfile::EndEntityTlsServer,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            false,
            None,
        )),
        "shortlived" => Ok((
            CertProfile::EndEntityTlsServer,
            SHORTLIVED_LEAF_VALIDITY_DAYS,
            CHROME_CQRP_SHORTLIVED_BLOCKS,
            false,
            None,
        )),
        "tls-client" => Ok((
            CertProfile::EndEntityTlsClient,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            None,
        )),
        "mtls" => Ok((
            CertProfile::EndEntityMtlsDual,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            None,
        )),
        "mtc" | "mtc-track-a" => Ok((
            CertProfile::EndEntityTlsServer,
            SHORTLIVED_LEAF_VALIDITY_DAYS,
            CHROME_CQRP_SHORTLIVED_BLOCKS,
            false,
            Some(MtcCaTrack::TrackAPublicWebPki),
        )),
        "mtc-track-b" => Ok((
            CertProfile::EndEntityMtlsDual,
            DEFAULT_LEAF_VALIDITY_DAYS,
            DEFAULT_LEAF_VALIDITY_BLOCKS,
            true,
            Some(MtcCaTrack::TrackBSovereignAgent),
        )),
        other => Err(format!(
            "unknown ACME profile '{}' (supported: tls-server, shortlived, tls-client, mtls, mtc, mtc-track-a, mtc-track-b)",
            other
        )),
    }
}

fn extract_operator_bearer_token(req: &HttpRequest) -> Option<&str> {
    if let Some(tok) = req.headers.get("x-qtn-operator-token") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(rest) = auth.trim().strip_prefix("Bearer ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

// The caller has already authenticated the request and, for issuance, persisted
// its settled leaf. Only the mirror I/O runs with the gateway mutex released.
enum CheckpointFor<'a> {
    Order(&'a str),
    Landmark(MtcCaTrack),
}
fn ensure_checkpoint<'a>(
    shared: &'a Mutex<AcmeGatewayState>,
    mut st: std::sync::MutexGuard<'a, AcmeGatewayState>,
    target: CheckpointFor<'_>,
    now: u64,
) -> (
    std::sync::MutexGuard<'a, AcmeGatewayState>,
    Result<(), String>,
) {
    let (track, log_no, previous) = match target {
        CheckpointFor::Order(id) => {
            let Some(p) = st.pending_settled_mtc_orders.get(id) else {
                return (st, Err("missing settled order".into()));
            };
            let Some(log) = st.chain.cert_registry.mtc_logs.log(p.track, p.log_number) else {
                return (st, Err("missing settled generation".into()));
            };
            if log.find_covering_checkpoint_for_index(p.index).is_some() {
                return (st, Ok(()));
            }
            (
                p.track,
                p.log_number,
                log.latest_checkpoint
                    .as_ref()
                    .filter(|cp| cp.tree_size > p.index)
                    .map(|_| p.index),
            )
        }
        CheckpointFor::Landmark(track) => {
            let log = st.chain.cert_registry.mtc_logs.current_log(track);
            if log.tree_size() <= log.latest_checkpoint.as_ref().map_or(0, |cp| cp.tree_size) {
                return (st, Ok(()));
            }
            (track, log.log_number, None)
        }
    };
    let collect = match st.prepare_checkpoint(track, log_no, now, previous) {
        Ok(job) => job,
        Err(e) => return (st, Err(e)),
    };
    drop(st);
    let result = collect();
    let mut st = shared.lock().unwrap();
    let done = st.finish_checkpoint(track, result).map(|_| ());
    (st, done)
}

fn handle_http_connection(
    mut stream: TcpStream,
    shared_state: Arc<Mutex<AcmeGatewayState>>,
    mtc_http_view: Arc<RwLock<MtcDualTrackTiledStore>>,
) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpReadError::PayloadTooLarge) => {
            write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/problem+json",
                &[],
                br#"{"type":"urn:ietf:params:acme:error:malformed","detail":"HTTP request body exceeds 2 MiB limit","status":413}"#,
            );
            return;
        }
        Err(HttpReadError::Malformed) => return,
    };

    // Lock-free `C2SP mtc-tlog@v0.2.0` / `tlog-tiles@v1.0.0` static & cacheable endpoints
    // (`/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}`, `M02`, `M03`, `M07`):
    // Served directly from `mtc_http_view` so external HTTP Mirror Cosigners can pull tiles and
    // checkpoints concurrently while `/acme/finalize/{id}` holds `shared_state`.
    if req.method == "GET" && req.path.starts_with("/mtc/") {
        let rest = req.path.strip_prefix("/mtc/").unwrap_or("");
        let mut segs = rest.splitn(3, '/');
        let (Some(track_slug), Some(log_no_str), Some(subpath)) =
            (segs.next(), segs.next(), segs.next())
        else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"malformed /mtc path");
            return;
        };
        let (Ok(track), Ok(log_no)) = (parse_mtc_track_slug(track_slug), log_no_str.parse::<u16>())
        else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"invalid track or log_no");
            return;
        };
        if subpath == "checkpoint" {
            let needs_mint = {
                let view = mtc_http_view.read().unwrap();
                view.log(track, log_no)
                    .is_some_and(|l| l.latest_checkpoint.is_none() && l.tree_size() > 0)
                    && view.current_log_number(track) == log_no
            };
            if needs_mint {
                let mut st = shared_state.lock().unwrap();
                let _ = st.mint_mtc_checkpoint_for_track(track, unix_now_secs());
            }
            let view = mtc_http_view.read().unwrap();
            let Some(log) = view.log(track, log_no) else {
                write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"log not found");
                return;
            };
            let cbor = wants_cbor(&req);
            let bytes = log.checkpoint_body(cbor);
            drop(view);
            match bytes {
                Ok(bytes) => write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    if cbor {
                        "application/cbor"
                    } else {
                        "text/plain; charset=utf-8"
                    },
                    &[("Cache-Control", "no-store".into())],
                    &bytes,
                ),
                Err(e) if e == "CHECKPOINT_NOT_YET_MINTED" => write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    "text/plain",
                    &[],
                    b"empty log checkpoint",
                ),
                Err(e) => {
                    write_http_response(&mut stream, 500, "Error", "text/plain", &[], e.as_bytes())
                }
            }
            return;
        }
        let view = mtc_http_view.read().unwrap();
        let Some(log) = view.log(track, log_no) else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"log not found");
            return;
        };
        if subpath == "landmarks" {
            let txt = log.landmarks_body(unix_now_secs());
            drop(view);
            write_http_response(
                &mut stream,
                200,
                "OK",
                "text/plain; charset=utf-8",
                &[("Cache-Control", "no-store".to_string())],
                &txt,
            );
            return;
        }
        if subpath == "consistency" {
            let new_sz = req.query.get("new").and_then(|s| s.parse::<u64>().ok());
            let range_opt = if let (Some(s_str), Some(e_str)) =
                (req.query.get("start"), req.query.get("end"))
            {
                s_str
                    .parse::<u64>()
                    .ok()
                    .zip(e_str.parse::<u64>().ok())
            } else {
                req.query
                    .get("old")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|old| (0u64, old))
            };
            let (Some((start_sz, end_sz)), Some(new_sz)) = (range_opt, new_sz) else {
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    &[],
                    b"need ?old=&new= or ?start=&end=&new=",
                );
                return;
            };
            match log.build_consistency_proof(new_sz, start_sz, end_sz) {
                Ok(proof) => write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[("Cache-Control", "no-store".to_string())],
                    &proof,
                ),
                Err(e) => write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], e.as_bytes()),
            }
            return;
        }
        if subpath.starts_with("tile/") {
            let is_partial = subpath.contains(".p/");
            let cache_hdr = if is_partial {
                "no-store"
            } else {
                "public, max-age=31536000, immutable"
            };
            let tile = log.serve_c2sp_tile_path(subpath);
            drop(view);
            match tile {
                Ok(tile_bytes) => write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/octet-stream",
                    &[("Cache-Control", cache_hdr.to_string())],
                    &tile_bytes,
                ),
                Err(e) => {
                    let status = if e.starts_with("INVALID_C2SP_")
                        || e.starts_with("UNKNOWN_C2SP_")
                        || e.starts_with("MALFORMED_C2SP_")
                    {
                        (400, "Bad Request")
                    } else {
                        (404, "Not Found")
                    };
                    write_http_response(&mut stream, status.0, status.1, "text/plain", &[], e.as_bytes());
                }
            }
            return;
        }
        write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"unknown /mtc subpath");
        return;
    }

    shared_state.lock().unwrap().metrics_http_requests += 1;

    // -------------------------------------------------------------------------
    // 1. Public ACME Discovery, Nonce, & Dynamic RFC 9773 ARI
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/acme/directory" {
        let st = shared_state.lock().unwrap();
        let base_url = &st.base_url;
        let profiles_json = json!({
            "tls-server": "Public/sovereign TLS server cert (pure serverAuth EKU, 90 days)",
            "shortlived": "Chrome CQRP short-lived TLS server cert (pure serverAuth EKU, 7 days)",
            "tls-client": "Track B workload/Agent client auth cert (pure clientAuth EKU, 90 days, URI SANs)",
            "mtls": "Track B sovereign mutual TLS cert (serverAuth + clientAuth EKU, 90 days, URI SANs)",
            "mtc": "IETF PLANTS Track A Public WebPKI Merkle Tree Certificate (id-alg-mtcProof, 7 days)",
            "mtc-track-a": "IETF PLANTS Track A Public WebPKI Merkle Tree Certificate (<PEN>.1, 7 days)",
            "mtc-track-b": "IETF PLANTS Track B Sovereign Agent Merkle Tree Certificate (<PEN>.2, 90 days, URI SANs)"
        });
        let dir = serde_json::to_vec_pretty(&json!({
            "newNonce": format!("{}/acme/new-nonce", base_url),
            "newAccount": format!("{}/acme/new-account", base_url),
            "newOrder": format!("{}/acme/new-order", base_url),
            "revokeCert": format!("{}/acme/revoke-cert", base_url),
            "keyChange": format!("{}/acme/key-change", base_url),
            "renewalInfo": format!("{}/acme/renewal-info", base_url),
            "meta": {
                "version": "0.5.0-devnet-prototype",
                "chainId": st.chain.chain_id,
                "caaIdentities": ["quantumtrust.network"],
                "externalAccountRequired": !st.config.auto_fund_devnet_acme,
                "supportedAccountJwsAlgs": ["ML-DSA-65", "ES256"],
                "supportedChallenges": if st.config.dns_resolver.is_some() {
                    json!(["http-01", "dns-01"])
                } else {
                    json!(["http-01"])
                },
                "profiles": profiles_json,
                "pqSignatureSuite": "FIPS-204 ML-DSA-65 (RFC 9881 OID 2.16.840.1.101.3.4.3.18; JOSE/COSE RFC 9964)",
                "fastConsensusPlane": "43-of-64 Lattice BFT (Q_C=2^52-4095, N=2560, >=128-bit PQ)",
                "vetKdPlane": "Module-MP12 Offline FO-IBE + KoalaBear STARK Threshold Extraction (Q_MP12=1073479681, N=256)",
                "cqrpMtcTreeHead": format!("{}/pki/mtc/tree-head", base_url),
                "mtcTrackACa": format!("{}/pki/mtc/track-a/ca.pem", base_url),
                "mtcTrackBCa": format!("{}/pki/mtc/track-b/ca.pem", base_url),
                "chainStatus": format!("{}/chain/status", base_url),
                "reserveVotes": format!("{}/chain/reserve-votes", base_url),
                "randomnessLatest": format!("{}/chain/randomness/latest", base_url),
                "timelockUtcPrefix": format!("{}/chain/timelock/utc/", base_url),
                "timestampAuthority": format!("{}/pki/tsa/timestamp", base_url),
            }
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &dir);
        return;
    }

    if req.path == "/acme/new-nonce" && (req.method == "HEAD" || req.method == "GET") {
        let nonce = shared_state.lock().unwrap().issue_nonce();
        let (code, msg) = if req.method == "HEAD" {
            (200, "OK")
        } else {
            (204, "No Content")
        };
        write_http_response(
            &mut stream,
            code,
            msg,
            "text/plain",
            &[("Replay-Nonce", nonce)],
            &[],
        );
        return;
    }

    // Dynamic RFC 9773 ACME Renewal Information (ARI) endpoint
    if req.method == "GET" && req.path.starts_with("/acme/renewal-info/") {
        let cert_id_param = req.path.strip_prefix("/acme/renewal-info/").unwrap_or("");
        let st = shared_state.lock().unwrap();
        let meta_opt = st.cert_ari_by_id.get(cert_id_param).cloned().or_else(|| {
            hex::decode(cert_id_param)
                .ok()
                .and_then(|s| st.cert_ari_by_serial.get(&s))
                .and_then(|aid| st.cert_ari_by_id.get(aid))
                .cloned()
        });
        let Some(meta) = meta_opt else {
            let body = serde_json::to_vec_pretty(&json!({
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": format!("unknown ARI certID '{}'", cert_id_param),
                "status": 404,
            }))
            .unwrap();
            write_http_response(&mut stream, 404, "Not Found", "application/problem+json", &[], &body);
            return;
        };
        let (start, end) =
            compute_ari_window_rfc3339(meta.not_before_unix, meta.not_after_unix, meta.revoked);
        let body = serde_json::to_vec_pretty(&json!({
            "suggestedWindow": {
                "start": start,
                "end": end,
            },
            "explanationURL": if meta.revoked {
                "https://quantumtrust.network/docs/ari#revoked-immediate-renewal"
            } else {
                "https://quantumtrust.network/docs/ari#scheduled-renewal"
            },
            "qtnRevoked": meta.revoked,
            "qtnProfile": meta.profile_name,
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Retry-After", "21600".to_string())],
            &body,
        );
        return;
    }

    // -------------------------------------------------------------------------
    // 2. Public PKI, IETF PLANTS Dual-Track MTC Trust Anchors, C2SP Tiles, & Metrics
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/pki/mtc/tree-head" {
        let st = shared_state.lock().unwrap();
        let log_a = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log(MtcCaTrack::TrackAPublicWebPki);
        let log_b = st
            .chain
            .cert_registry
            .mtc_logs
            .current_log(MtcCaTrack::TrackBSovereignAgent);
        if wants_cbor(&req) {
            let payload = MtcDualTrackTreeHeadCbor {
                mtc_window_id: st.mtc_window_id,
                ct_mmb_root: ByteArray::new(st.chain.cert_registry.root()),
                track_a_log_number: log_a.log_number,
                track_a_tree_size: log_a.tree_size(),
                track_a_root_hash: ByteArray::new(log_a.root_hash()),
                track_a_checkpoint: log_a.latest_checkpoint.clone(),
                track_b_log_number: log_b.log_number,
                track_b_tree_size: log_b.tree_size(),
                track_b_root_hash: ByteArray::new(log_b.root_hash()),
                track_b_checkpoint: log_b.latest_checkpoint.clone(),
            };
            let cbor = cbor2::to_canonical_vec(&payload).unwrap();
            write_http_response(&mut stream, 200, "OK", "application/cbor", &[], &cbor);
            return;
        }
        let mirrors_json: Vec<Value> = st
            .mtc_mirrors
            .iter()
            .map(|m| {
                json!({
                    "cosignerIdRelOidHex": hex::encode(m.cosigner_id.as_bytes()),
                    "operatorOrg": m.operator_org,
                    "alg": "ML-DSA-44",
                    "publicKeyHex": hex::encode(m.pk_bytes),
                })
            })
            .collect();
        let track_a_json = json!({
            "caIdRelOidHex": hex::encode(log_a.ca_id.as_bytes()),
            "logNumber": log_a.log_number,
            "treeSize": log_a.tree_size(),
            "rootHashHex": hex::encode(log_a.root_hash()),
            "latestLandmark": log_a.landmarks.latest_landmark_number(),
        });
        let track_b_json = json!({
            "caIdRelOidHex": hex::encode(log_b.ca_id.as_bytes()),
            "logNumber": log_b.log_number,
            "treeSize": log_b.tree_size(),
            "rootHashHex": hex::encode(log_b.root_hash()),
            "latestLandmark": log_b.landmarks.latest_landmark_number(),
        });
        let body = serde_json::to_vec_pretty(&json!({
            "mtcWindowId": st.mtc_window_id,
            "ctMmbRootHex": hex::encode(st.chain.cert_registry.root()),
            "mirrorCosigners": mirrors_json,
            "trackA": track_a_json,
            "trackB": track_b_json,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if let Some(rest) = req.path.strip_prefix("/pki/mtc/") {
        if let Some((track_slug, action)) = rest.split_once('/') {
            let Ok(track) = parse_mtc_track_slug(track_slug) else {
                write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"unknown MTC track");
                return;
            };
            if req.method == "GET" && action == "ca.pem" {
                let st = shared_state.lock().unwrap();
                let der = match track {
                    MtcCaTrack::TrackAPublicWebPki => &st.mtc_track_a_ca_der,
                    MtcCaTrack::TrackBSovereignAgent => &st.mtc_track_b_ca_der,
                };
                let pem = to_pem("CERTIFICATE", der);
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/x-pem-file",
                    &[],
                    pem.as_bytes(),
                );
                return;
            }
            if req.method == "GET" && action == "cosigners.json" {
                // O(R_revoked) incremental index + TTL-cached signed payload; ML-DSA-44 signing runs
                // OUTSIDE the global `shared_state` lock so status queries never stall issuance/revocation (`M12`).
                let now_unix = unix_now_secs();
                let (
                    cached_hit,
                    revision_snap,
                    ca_id_snap,
                    ca_pk_snap,
                    ca_sk,
                    log_number_snap,
                    tree_size_snap,
                    root_hash_snap,
                    revoked_serials,
                    retired_ranges,
                    mirrors_snap,
                    landmarks_snap,
                    landmarks_valid_until,
                ) = {
                    let st = shared_state.lock().unwrap();
                    let log = st.chain.cert_registry.mtc_logs.current_log(track);
                    let log_number = log.log_number;
                    let tree_size = log.tree_size();
                    let root_hash = log.root_hash();
                    let retired = match track {
                        MtcCaTrack::TrackAPublicWebPki => {
                            &st.chain.cert_registry.mtc_logs.track_a_retired_ranges
                        }
                        MtcCaTrack::TrackBSovereignAgent => {
                            &st.chain.cert_registry.mtc_logs.track_b_retired_ranges
                        }
                    };
                    let hit = st
                        .mtc_cosigners_cache
                        .lock()
                        .unwrap()
                        .get(&track)
                        .filter(|c| {
                            c.revision == st.mtc_status_revision
                                && c.log_number == log_number
                                && c.tree_size == tree_size
                                && c.root_hash == root_hash
                                && c.retired_len == retired.len()
                                && now_unix < c.landmarks_valid_until
                                && now_unix >= c.issued_unix
                                && now_unix
                                    < c.issued_unix
                                        .saturating_add((MTC_REVOCATION_STATUS_TTL_SECS / 2).max(1))
                                && now_unix < c.expires_unix
                        })
                        .map(|c| c.body_bytes.clone());
                    if let Some(cached_body) = hit {
                        (
                            Some(cached_body),
                            0,
                            log.ca_id.clone(),
                            [0u8; ML_DSA_44_PK_BYTES],
                            st.mtc_track_a_ca_sk.clone(),
                            0,
                            0,
                            [0u8; 32],
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            Vec::new(),
                            0,
                        )
                    } else {
                        let active_lms = log.landmarks.active_trusted_subtrees(now_unix);
                        let lm_expiry = active_lms.first().map_or(u64::MAX, |lm| lm.expiry_unix);
                        let (ca_pk, ca_sk) = match track {
                            MtcCaTrack::TrackAPublicWebPki => {
                                (st.mtc_track_a_ca_pk, st.mtc_track_a_ca_sk.clone())
                            }
                            MtcCaTrack::TrackBSovereignAgent => {
                                (st.mtc_track_b_ca_pk, st.mtc_track_b_ca_sk.clone())
                            }
                        };
                        let rev_vec: Vec<u64> = st
                            .mtc_revoked_serials
                            .get(&track)
                            .map(|set| set.iter().copied().collect())
                            .unwrap_or_default();
                        (
                            None,
                            st.mtc_status_revision,
                            log.ca_id.clone(),
                            ca_pk,
                            ca_sk,
                            log_number,
                            tree_size,
                            root_hash,
                            rev_vec,
                            retired.clone(),
                            st.mtc_mirrors.clone(),
                            active_lms,
                            lm_expiry,
                        )
                    }
                };
                if let Some(body) = cached_hit {
                    write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                    return;
                }

                let status_issued_unix = now_unix;
                let status_expires_unix = now_unix.saturating_add(MTC_REVOCATION_STATUS_TTL_SECS);
                let status_payload = match encode_mtc_revocation_status_signing_payload(
                    &ca_id_snap,
                    status_issued_unix,
                    status_expires_unix,
                    log_number_snap,
                    &revoked_serials,
                    &retired_ranges,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        write_http_response(
                            &mut stream,
                            500,
                            "Error",
                            "text/plain",
                            &[],
                            e.as_bytes(),
                        );
                        return;
                    }
                };
                let Ok(status_sig) = ca_sk.try_sign(&status_payload, b"") else {
                    write_http_response(
                        &mut stream,
                        500,
                        "Error",
                        "text/plain",
                        &[],
                        b"CA sign error",
                    );
                    return;
                };
                let retired_json: Vec<Value> = retired_ranges
                    .iter()
                    .map(|r| {
                        json!({
                            "startInclusive": r.start_inclusive,
                            "endInclusive": r.end_inclusive,
                        })
                    })
                    .collect();
                let mirrors_json: Vec<Value> = mirrors_snap
                    .iter()
                    .map(|m| {
                        json!({
                            "cosignerIdRelOidHex": hex::encode(m.cosigner_id.as_bytes()),
                            "operatorOrg": m.operator_org,
                            "alg": "ML-DSA-44",
                            "publicKeyHex": hex::encode(m.pk_bytes),
                        })
                    })
                    .collect();
                let landmarks_json: Vec<Value> = landmarks_snap
                    .into_iter()
                    .map(|lm| {
                        json!({
                            "logNumber": lm.log_number,
                            "landmarkNumber": lm.landmark_number,
                            "start": lm.start,
                            "end": lm.end,
                            "subtreeHashHex": hex::encode(lm.subtree_hash),
                            "expiryUnix": lm.expiry_unix,
                        })
                    })
                    .collect();
                let body = serde_json::to_vec_pretty(&json!({
                    "track": track.slug(),
                    "caIdRelOidHex": hex::encode(ca_id_snap.as_bytes()),
                    "caCosignerPublicKeyHex": hex::encode(ca_pk_snap),
                    "currentLogNumber": log_number_snap,
                    "treeSize": tree_size_snap,
                    "rootHashHex": hex::encode(root_hash_snap),
                    "mirrorCosigners": mirrors_json,
                    "activeLandmarkSubtrees": landmarks_json,
                    "revokedSerials": revoked_serials,
                    "retiredSerialRanges": retired_json,
                    "statusIssuedAtUnix": status_issued_unix,
                    "statusExpiresAtUnix": status_expires_unix,
                    "statusSignatureHex": hex::encode(status_sig),
                }))
                .unwrap();
                {
                    let st = shared_state.lock().unwrap();
                    if st.mtc_status_revision == revision_snap {
                        st.mtc_cosigners_cache.lock().unwrap().insert(
                            track,
                            CachedMtcCosignersStatus {
                                revision: revision_snap,
                                log_number: log_number_snap,
                                tree_size: tree_size_snap,
                                root_hash: root_hash_snap,
                                retired_len: retired_ranges.len(),
                                landmarks_valid_until,
                                issued_unix: status_issued_unix,
                                expires_unix: status_expires_unix,
                                body_bytes: body.clone(),
                            },
                        );
                    }
                }
                write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                return;
            }
            if req.method == "POST" && action == "advance-landmark" {
                let st = shared_state.lock().unwrap();
                let Some(ref expected_tok) = st.config.operator_bearer_token else {
                    let body = serde_json::to_vec_pretty(&json!({
                        "error": "OPERATOR_TOKEN_NOT_CONFIGURED: manual landmark promotion is disabled"
                    }))
                    .unwrap();
                    write_http_response(&mut stream, 403, "Forbidden", "application/json", &[], &body);
                    return;
                };
                let Some(provided_tok) = extract_operator_bearer_token(&req) else {
                    let body = serde_json::to_vec_pretty(&json!({
                        "error": "OPERATOR_AUTH_REQUIRED: pass Authorization: Bearer <token> or X-QTN-Operator-Token"
                    }))
                    .unwrap();
                    write_http_response(&mut stream, 401, "Unauthorized", "application/json", &[], &body);
                    return;
                };
                if !ct_eq_bytes(provided_tok.as_bytes(), expected_tok.as_bytes()) {
                    let body = serde_json::to_vec_pretty(&json!({
                        "error": "OPERATOR_AUTH_FORBIDDEN: invalid operator bearer token"
                    }))
                    .unwrap();
                    write_http_response(&mut stream, 403, "Forbidden", "application/json", &[], &body);
                    return;
                }
                let now_unix = unix_now_secs();
                let (mut st, ready) =
                    ensure_checkpoint(&shared_state, st, CheckpointFor::Landmark(track), now_unix);
                match ready.and_then(|_| st.advance_mtc_landmark(track, now_unix)) {
                    Ok(Some(rec)) => {
                        st.persist_snapshot();
                        let body = serde_json::to_vec_pretty(&json!({
                            "landmarkAllocated": true,
                            "landmarkNumber": rec.landmark_number,
                            "treeSize": rec.tree_size,
                            "expiryUnix": rec.expiry_unix,
                        }))
                        .unwrap();
                        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                    }
                    Ok(None) => {
                        let body = serde_json::to_vec_pretty(&json!({
                            "landmarkAllocated": false,
                            "detail": "no new checkpointed MTC entries since previous Landmark",
                        }))
                        .unwrap();
                        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                    }
                    Err(e) => {
                        let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                        write_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "application/json",
                            &[],
                            &body,
                        );
                    }
                }
                return;
            }
        }
    }

    if req.method == "GET" && req.path == "/pki/root.pem" {
        let pem = to_pem("CERTIFICATE", &shared_state.lock().unwrap().chain.root_cert_der);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/x-pem-file",
            &[],
            pem.as_bytes(),
        );
        return;
    }

    if req.method == "GET" && req.path == "/pki/ica.pem" {
        let pem = to_pem("CERTIFICATE", &shared_state.lock().unwrap().chain.ica_cert_der);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/x-pem-file",
            &[],
            pem.as_bytes(),
        );
        return;
    }

    if req.method == "GET" && (req.path == "/pki/crl.pem" || req.path == "/pki/root-crl.pem") {
        let mut st = shared_state.lock().unwrap();
        st.refresh_crls_if_stale();
        let der = if req.path == "/pki/crl.pem" {
            &st.latest_crl_der
        } else {
            &st.latest_root_crl_der
        };
        let pem = to_pem("X509 CRL", der);
        drop(st);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/pkix-crl",
            &[],
            pem.as_bytes(),
        );
        return;
    }

    if req.method == "GET" && req.path == "/pki/consensus-pk" {
        let body = serde_json::to_vec(&shared_state.lock().unwrap().chain.fast_consensus.pk).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    // Project only the single K0 actually committed in GLOBAL. Never label
    // the simulator's use counter as a Protocol 21 budget or fabricate routes.
    if req.method == "GET"
        && (req.path == "/pki/vetkd/keys" || req.path.starts_with("/pki/vetkd/keys/"))
    {
        let result = (|| -> Result<Value, (u16, String)> {
            let requested = req.path.strip_prefix("/pki/vetkd/keys/");
            let (idx, key, mpk) = {
                let st = shared_state.lock().unwrap();
                let key = hex::encode(*st.chain.threshold_accounting.master.master_key_id);
                if requested.is_some_and(|id| id != key) {
                    return Err((404, "UNKNOWN_MASTER".into()));
                }
                let mpk = requested.map(|_| st.chain.vetkd_mpk.clone());
                (st.get_or_build_v8_proof_index()?, key, mpk)
            };
            let mut body =
                state_proof_json_from_index(&idx, &crate::state_delta::global_state_key())?;
            body["legacyMasterKeyId"] = json!(key);
            if let Some(mpk) = mpk {
                let bytes = cbor2::to_canonical_vec(&mpk).map_err(|e| (500, e.to_string()))?;
                body["mpkCborHex"] = json!(hex::encode(bytes));
            }
            Ok(body)
        })();
        let (code, reason, body) = match result {
            Ok(v) => (200, "OK", v),
            Err((404, e)) => (404, "Not Found", json!({"error":e})),
            Err((409, e)) => (409, "Conflict", json!({"error":e})),
            Err((_, e)) => (500, "Internal Server Error", json!({"error":e})),
        };
        write_http_response(
            &mut stream,
            code,
            reason,
            "application/json",
            &[("Cache-Control", "no-store".to_string())],
            &serde_json::to_vec(&body).unwrap(),
        );
        return;
    }

    if req.method == "GET" && req.path == "/pki/vetkd/mpk" {
        let body = {
            let st = shared_state.lock().unwrap();
            let mut mpk = st.chain.vetkd_mpk.clone();
            if let Some(state) = st
                .chain
                .committee_epochs
                .get(&crate::committee::ThresholdKeySlot::VetKd)
            {
                mpk.threshold = state.threshold;
                mpk.num_parties = state.members.len();
            }
            serde_json::to_vec(&mpk).unwrap()
        };
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/pki/iccsa/credential/") {
        let hex_uri = req.path.strip_prefix("/pki/iccsa/credential/").unwrap();
        let Ok(uri_bytes) = hex::decode(hex_uri) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad hex uri");
            return;
        };
        let Ok(uri_str) = String::from_utf8(uri_bytes) else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad utf8 uri");
            return;
        };
        let mut st = shared_state.lock().unwrap();
        let Some(smt_key) = st.chain.identity_registry.get(&uri_str).map(|r| *r.record_key) else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"not found");
            return;
        };
        let Some(rec) = st.chain.cert_registry.records.get(&smt_key).cloned() else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"missing record");
            return;
        };
        match st.build_iccsa_credential(uri_str, &smt_key, &rec) {
            Ok(cred) => {
                if wants_cbor(&req) {
                    let cbor = cbor2::to_canonical_vec(&cred).unwrap();
                    write_http_response(&mut stream, 200, "OK", "application/cbor", &[], &cbor);
                } else {
                    let body = serde_json::to_vec(&cred).unwrap();
                    write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                }
            }
            Err(e) => {
                write_http_response(&mut stream, 500, "Error", "text/plain", &[], e.as_bytes());
            }
        }
        return;
    }

    if req.method == "GET" && req.path == "/pki/status" {
        let (health, height, smt_root, active, revoked, q_len, mtc_win, persisted, burned) = {
            let st = shared_state.lock().unwrap();
            let h = st.chain.p2p_cluster.query_cluster_health();
            let act = st.chain.cert_registry.active_count() as usize;
            let rev = st.chain.cert_registry.revoked_count() as usize;
            (
                h,
                st.chain.height,
                hex::encode(st.chain.cert_registry.root()),
                act,
                rev,
                st.chain.public_bundle_queue.len(),
                st.mtc_window_id,
                st.config.data_dir.is_some(),
                st.chain.cumulative_burned_uqtn,
            )
        };
        let body = serde_json::to_vec_pretty(&json!({
            "version": "0.5.0-devnet-prototype",
            "blockHeight": height,
            "smtCtStateRoot": smt_root,
            "mtcWindowId": mtc_win,
            "activeCertificates": active,
            "revokedCertificates": revoked,
            "availablePreSigBundles": q_len,
            "autoReplenishEnabled": true,
            "persistentStorageEnabled": persisted,
            "cumulativeBurnedUqtn": burned,
            "gatewayHoldsZeroSecretShares": true,
            "p2pRpcAuthEnforced": true,
            "onlineP2pNodes": health.len(),
            "nodes": health,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/metrics" {
        let st = shared_state.lock().unwrap();
        let active = st.chain.cert_registry.active_count() as usize;
        let revoked = st.chain.cert_registry.revoked_count() as usize;
        let min_vetkd_slots = st
            .chain
            .p2p_cluster
            .query_cluster_health()
            .into_iter()
            .filter(|h| h.vetkd_enabled)
            .map(|h| h.available_vetkd_slots)
            .min()
            .unwrap_or(0);
        let out = format!(
            "# HELP qtn_block_height Current finalized PoS-BFT block height\n\
             # TYPE qtn_block_height gauge\n\
             qtn_block_height {}\n\
             # HELP qtn_mtc_window_id Current rolling SignedMtcTreeHead window ID\n\
             # TYPE qtn_mtc_window_id gauge\n\
             qtn_mtc_window_id {}\n\
             # HELP qtn_active_certificates Number of active SMT-CT records\n\
             # TYPE qtn_active_certificates gauge\n\
             qtn_active_certificates {}\n\
             # HELP qtn_revoked_certificates Number of revoked SMT-CT records\n\
             # TYPE qtn_revoked_certificates gauge\n\
             qtn_revoked_certificates {}\n\
             # HELP qtn_presig_bundles_available Ready 9-of-13 pre-signature bundles\n\
             # TYPE qtn_presig_bundles_available gauge\n\
             qtn_presig_bundles_available {}\n\
             # HELP qtn_presig_refills_total Auto-replenished pre-signature bundles\n\
             # TYPE qtn_presig_refills_total counter\n\
             qtn_presig_refills_total {}\n\
             # HELP qtn_total_supply_uqtn Total QTN supply in micro-QTN\n\
             # TYPE qtn_total_supply_uqtn gauge\n\
             qtn_total_supply_uqtn {}\n\
             # HELP qtn_cumulative_burned_uqtn Total permanently burned micro-QTN\n\
             # TYPE qtn_cumulative_burned_uqtn counter\n\
             qtn_cumulative_burned_uqtn {}\n\
             # HELP qtn_gas_mint_rate_uqtn Active pure-BME QTN-to-Gas burn rate (uQTN per 1 Gas)\n\
             # TYPE qtn_gas_mint_rate_uqtn gauge\n\
             qtn_gas_mint_rate_uqtn {}\n\
             # HELP qtn_gas_reserve_rate_uqtn Active BFT validator-median reserve floor rate (uQTN per 1 Gas)\n\
             # TYPE qtn_gas_reserve_rate_uqtn gauge\n\
             qtn_gas_reserve_rate_uqtn {}\n\
             # HELP qtn_base_block_reward_uqtn Current smooth exponential base block reward (uQTN)\n\
             # TYPE qtn_base_block_reward_uqtn gauge\n\
             qtn_base_block_reward_uqtn {}\n\
             # HELP qtn_burn_recycled_per_block_uqtn Additional per-block reward from 30d EMA burn recycling (uQTN)\n\
             # TYPE qtn_burn_recycled_per_block_uqtn gauge\n\
             qtn_burn_recycled_per_block_uqtn {}\n\
             # HELP qtn_ema_daily_burned_uqtn Smoothed 30-day EMA daily Gas-mint burned uQTN\n\
             # TYPE qtn_ema_daily_burned_uqtn gauge\n\
             qtn_ema_daily_burned_uqtn {}\n\
             # HELP qtn_gas_supply_total Total unspent Gas supply (minted_gas + received_gas)\n\
             # TYPE qtn_gas_supply_total gauge\n\
             qtn_gas_supply_total {}\n\
             # HELP qtn_gas_minted_total Cumulative Gas minted via QTN burn or devnet faucet\n\
             # TYPE qtn_gas_minted_total counter\n\
             qtn_gas_minted_total {}\n\
             # HELP qtn_gas_consumed_total Cumulative Gas consumed across finalized blocks\n\
             # TYPE qtn_gas_consumed_total counter\n\
             qtn_gas_consumed_total {}\n\
             # HELP qtn_active_stake_uqtn Total actively bonded and delegated micro-QTN\n\
             # TYPE qtn_active_stake_uqtn gauge\n\
             qtn_active_stake_uqtn {}\n\
             # HELP qtn_accounts_total Registered Passkey chain accounts\n\
             # TYPE qtn_accounts_total gauge\n\
             qtn_accounts_total {}\n\
             # HELP qtn_http_requests_total Total HTTP requests handled\n\
             # TYPE qtn_http_requests_total counter\n\
             qtn_http_requests_total {}\n\
             # HELP qtn_certs_issued_total Certificates issued via ACME finalize\n\
             # TYPE qtn_certs_issued_total counter\n\
             qtn_certs_issued_total {}\n\
             # HELP qtn_certs_revoked_total Certificates revoked via ACME revoke-cert\n\
             # TYPE qtn_certs_revoked_total counter\n\
             qtn_certs_revoked_total {}\n\
             # HELP qtn_vetkd_derived_total Successful PQ-vetKD derivations\n\
             # TYPE qtn_vetkd_derived_total counter\n\
             qtn_vetkd_derived_total {}\n\
             # HELP qtn_vetkd_perturbation_slots_available Minimum available PQ-vetKD perturbation slots across active replicas\n\
             # TYPE qtn_vetkd_perturbation_slots_available gauge\n\
             qtn_vetkd_perturbation_slots_available {}\n",
            st.chain.height,
            st.mtc_window_id,
            active,
            revoked,
            st.chain.public_bundle_queue.len(),
            st.chain.presig_bundles_generated,
            st.chain.total_liquid_and_locked_supply_uqtn,
            st.chain.cumulative_burned_uqtn,
            st.chain.gas_rate.mint_rate_uqtn,
            st.chain.gas_rate.reserve_rate_uqtn,
            block_base_emission_uqtn(st.chain.height.saturating_add(1)),
            st.chain.emission_ema.per_block_recycle_uqtn(),
            st.chain.emission_ema.ema_daily_burned_uqtn,
            st.chain.total_gas_supply,
            st.chain.cumulative_gas_minted,
            st.chain.cumulative_gas_consumed,
            st.chain.total_active_stake_uqtn(),
            st.chain.accounts.len(),
            st.metrics_http_requests,
            st.metrics_certs_issued,
            st.metrics_certs_revoked,
            st.metrics_vetkd_derived,
            min_vetkd_slots,
        );
        write_http_response(
            &mut stream,
            200,
            "OK",
            "text/plain; version=0.0.4; charset=utf-8",
            &[],
            out.as_bytes(),
        );
        return;
    }

    // -------------------------------------------------------------------------
    // 3. Sovereign PoS-BFT Chain Ledger RPC (`/chain/*`)
    // -------------------------------------------------------------------------
    if req.method == "GET" && req.path == "/chain/status" {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        let vote_median = c.current_reserve_vote_median_uqtn();
        let next_reserve = c.gas_rate.next_epoch_reserve_rate(vote_median);
        let active_slot = if c.genesis_unix_ms > 0 {
            crate::clock::wall_slot(
                c.genesis_unix_ms,
                unix_now_ms().max(c.last_block_timestamp_ms),
            )
        } else {
            c.height.saturating_add(1)
        };
        let next_window_slot = (c.gas_rate.window_index + 1).saturating_mul(GAS_RATE_WINDOW_BLOCKS);
        let gas_json = json!({
            "mintRateUqtn": c.gas_rate.mint_rate_uqtn,
            "nextBlockMintRateUqtn": c.next_block_gas_mint_rate_uqtn(),
            "quotedAtSlot": active_slot,
            "projectedNextWindowRateUqtn": c.gas_rate.next_window_rate(c.total_gas_supply),
            "reserveRateUqtn": c.gas_rate.reserve_rate_uqtn,
            "currentVoteMedianUqtn": vote_median,
            "projectedNextReserveRateUqtn": next_reserve,
            "reserveEpoch": c.gas_rate.reserve_epoch,
            "nextReserveEpochSlot": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
            "nextReserveEpochHeight": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
            "reserveVoteCount": c.reserve_rate_votes.len(),
            "minMintRateUqtn": MIN_GAS_MINT_RATE_UQTN,
            "maxMintRateUqtn": MAX_GAS_MINT_RATE_UQTN,
            "windowIndex": c.gas_rate.window_index,
            "windowBlocks": GAS_RATE_WINDOW_BLOCKS,
            "nextWindowSlot": next_window_slot,
            "nextWindowHeight": next_window_slot,
            "targetGasPerWindow": c.gas_rate.target_gas_per_window,
            "maxMintPerWindow": c.gas_rate.max_mint_per_window(),
            "remainingMintCapacity": c.gas_rate.remaining_mint_capacity(),
            "windowGasMinted": c.gas_rate.window_gas_minted,
            "windowGasConsumed": c.gas_rate.window_gas_consumed,
            "overhangBufferGas": c.gas_rate.overhang_buffer_gas(),
            "overhangPressureGas": c.gas_rate.overhang_pressure_gas(c.total_gas_supply),
            "overhangBrakeActive": c.total_gas_supply > c.gas_rate.overhang_buffer_gas(),
            "totalGasSupply": c.total_gas_supply,
            "cumulativeGasMinted": c.cumulative_gas_minted,
            "cumulativeGasConsumed": c.cumulative_gas_consumed,
            "maxBlockGas": MAX_BLOCK_GAS,
            "costs": {
                "lightState": GAS_COST_LIGHT_STATE,
                "submitBeaconSeed": crate::chain_kernel::GAS_COST_BEACON_SEED,
                "mtcShortlived": GAS_COST_MTC_SHORTLIVED,
                "mtcEntry": GAS_COST_MTC_ENTRY,
                "revocation": GAS_COST_REVOCATION,
                "pqVetkd": GAS_COST_PQ_VETKD,
                "thresholdX509Shortlived": GAS_COST_THRESHOLD_X509_SHORTLIVED,
                "thresholdX509": GAS_COST_THRESHOLD_X509,
            },
        });
        let emission_json = json!({
            "baseBlockRewardUqtn": block_base_emission_uqtn(active_slot),
            "baseEmissionPerSlotUqtn": block_base_emission_uqtn(active_slot),
            "burnRecycledPerBlockUqtn": c.emission_ema.per_block_recycle_uqtn(),
            "initialBlockRewardUqtn": INITIAL_BLOCK_REWARD_UQTN,
            "tailBlockRewardUqtn": TAIL_BLOCK_REWARD_UQTN,
            "decayStepBlocks": EMISSION_DECAY_STEP_BLOCKS,
            "burnRecycleBps": BURN_RECYCLE_BPS,
            "emaDailyBurnedUqtn": c.emission_ema.ema_daily_burned_uqtn,
            "epochBurnedUqtn": c.emission_ema.epoch_burned_uqtn,
            "poolSharesBps": {
                "validator": POOL_SHARE_VALIDATOR_BPS,
                "signer": POOL_SHARE_SIGNER_BPS,
                "archive": POOL_SHARE_ARCHIVE_BPS,
                "treasury": POOL_SHARE_TREASURY_BPS,
                "insurance": POOL_SHARE_INSURANCE_BPS,
            },
            "treasuryMaxBps": TREASURY_POOL_MAX_BPS,
            "insuranceCapBps": INSURANCE_POOL_CAP_BPS,
        });
        let (pending_v, pending_s) = c.staking_rewards.pending_totals();
        let pools_json = json!({
            "validatorPoolAccount": c.validator_pool_account,
            "validatorPoolUqtn": c.accounts.get(&c.validator_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
            "validatorRewardsPendingUqtn": pending_v,
            "validatorRewardsCarryUqtn": c.staking_rewards.validator_carry_uqtn,
            "signerRewardsPendingUqtn": pending_s,
            "signerRewardsCarryUqtn": c.staking_rewards.signer_carry_uqtn,
            "signerPoolAccount": c.signer_pool_account,
            "signerPoolUqtn": c.accounts.get(&c.signer_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
            "archivePoolAccount": c.archive_pool_account,
            "archivePoolUqtn": c.accounts.get(&c.archive_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
            "insurancePoolAccount": c.insurance_pool_account,
            "insurancePoolUqtn": c.accounts.get(&c.insurance_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
            "insurancePoolCapUqtn": c.insurance_pool_cap_uqtn(),
            "treasuryPoolAccount": c.treasury_pool_account,
            "treasuryPoolUqtn": c.accounts.get(&c.treasury_pool_account).map(|a| a.liquid_uqtn).unwrap_or(0),
        });
        let beacon_json = json!({
            "fastBeaconHex": hex::encode(c.fast_beacon),
            "latestStrongBeaconHex": hex::encode(c.latest_strong_beacon),
            "latestStrongBeaconRound": c.latest_strong_beacon_round,
            "beaconWindowBlocks": c.beacon_window_blocks,
            "beaconWindowSlots": c.beacon_window_slots,
            "thresholdEntropy": c.latest_strong_beacon_round > 0 && c.latest_strong_beacon != [0u8; 32],
            "pendingBeaconSeedsInBuffer": c.beacon_buffer.len(),
            "archivedBeaconNamespaceEntries": c.beacon_entries.len(),
        });
        let (jumps, drift) = crate::clock::clock_health();
        let clock_json = json!({
            "clockJumpEventsTotal": jumps,
            "lastClockDriftMs": drift,
            "mode": if c.clock == ChainClock::Manual { "manual" } else { "wall-clock" },
            "genesisUnixMs": if c.genesis_unix_ms > 0 { c.genesis_unix_ms } else { c.clock.genesis_unix_ms() },
            "slotMs": SLOT_MS,
            "currentSlot": c.clock.slot_at(unix_now_ms()),
            "lastBlockTimestampMs": c.last_block_timestamp_ms,
        });
        let body = serde_json::to_vec_pretty(&json!({
            "version": "0.5.0-devnet-prototype",
            "chainId": c.chain_id,
            "height": c.height,
            "clock": clock_json,
            "beacon": beacon_json,
            "consensusPkDigestHex": hex::encode(c.fast_consensus.pk.digest()),
            "smtCtRootHex": hex::encode(c.cert_registry.root()),
            "ctMmbRootHex": hex::encode(c.cert_registry.root()),
            "lastBlockHeaderHashHex": hex::encode(c.last_block_header_hash),
            "mtcWindowId": st.mtc_window_id,
            "totalSupplyUqtn": c.total_liquid_and_locked_supply_uqtn,
            "cumulativeBurnedUqtn": c.cumulative_burned_uqtn,
            "cumulativeSlashedUqtn": c.cumulative_slashed_uqtn,
            "totalActiveStakeUqtn": c.total_active_stake_uqtn(),
            "gas": gas_json,
            "emission": emission_json,
            "accountCount": c.accounts.len(),
            "acmeAccountCount": st.accounts.len(),
            "availablePreSigBundles": c.public_bundle_queue.len(),
            "nextBundleId": c.next_bundle_id,
            "pendingSyscalls": c.pending_syscalls.len(),
            "completedReceipts": c.completed_receipts.len(),
            "pools": pools_json,
            "sponsorAccounts": st.sponsor_accounts,
            "config": {
                "persistentDataDir": st.config.data_dir.is_some(),
                "devnetFaucetEnabled": st.config.devnet_faucet_enabled,
                "autoFundDevnetAcme": st.config.auto_fund_devnet_acme,
                "allowLoopbackHttp01": st.config.allow_loopback_http01,
                "dns01Enabled": st.config.dns_resolver.is_some(),
            }
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path == "/chain/reserve-votes" {
        let st = shared_state.lock().unwrap();
        let c = &st.chain;
        let vote_median = c.current_reserve_vote_median_uqtn();
        let next_reserve = c.gas_rate.next_epoch_reserve_rate(vote_median);
        let votes: Vec<Value> = c
            .reserve_rate_votes
            .iter()
            .map(|(validator, &vote_uqtn)| {
                json!({
                    "validator": validator,
                    "voteUqtn": vote_uqtn,
                    "effectiveStakeUqtn": c.effective_validator_stake_uqtn(validator),
                })
            })
            .collect();
        let body = serde_json::to_vec_pretty(&json!({
            "reserveRateUqtn": c.gas_rate.reserve_rate_uqtn,
            "reserveEpoch": c.gas_rate.reserve_epoch,
            "nextReserveEpochHeight": (c.gas_rate.reserve_epoch + 1).saturating_mul(EPOCH_BLOCKS),
            "currentVoteMedianUqtn": vote_median,
            "projectedNextReserveRateUqtn": next_reserve,
            "minMintRateUqtn": MIN_GAS_MINT_RATE_UQTN,
            "maxMintRateUqtn": MAX_GAS_MINT_RATE_UQTN,
            "voteCount": votes.len(),
            "votes": votes,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    // Light-client proof: unified V8 inclusion/exclusion proof for any 32-byte hashed state key.
    if req.method == "GET" && req.path.starts_with("/chain/state/proof/") {
        let key_hex = req.path.strip_prefix("/chain/state/proof/").unwrap_or("");
        let (code, body) = match hex::decode(key_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        {
            None => (
                400,
                json!({ "error": "state_key must be 32 bytes (64 hex chars)" }),
            ),
            Some(state_key) => {
                let idx_res = shared_state.lock().unwrap().get_or_build_v8_proof_index();
                match idx_res.and_then(|idx| state_proof_json_from_index(&idx, &state_key)) {
                    Ok(v) => (200, v),
                    Err((c, e)) => (c, json!({ "error": e })),
                }
            }
        };
        let reason = match code {
            200 => "OK",
            400 => "Bad Request",
            409 => "Conflict",
            _ => "Internal Server Error",
        };
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        write_http_response(&mut stream, code, reason, "application/json", &[], &bytes);
        return;
    }

    // Public PQ-drand randomness beacon endpoints (`QTN-BFT-CLOCK-BEACON-V1` §4.1; `B02`, `B03`, `B17`, `R2-TB-03`).
    if req.method == "GET" && req.path == "/chain/randomness/latest" {
        let snap = {
            let st = shared_state.lock().unwrap();
            let c = &st.chain;
            let meta = (
                c.chain_id.clone(),
                c.height,
                c.last_block_timestamp_ms,
                c.fast_beacon,
                c.latest_strong_beacon,
                c.latest_strong_beacon_round,
                c.beacon_window_blocks,
                c.beacon_window_slots,
                c.latest_strong_beacon_round > 0 && c.latest_strong_beacon != [0u8; 32],
            );
            (st.get_or_build_v8_proof_index(), meta)
        };
        let (
            idx_res,
            (
                chain_id,
                height,
                last_ts,
                fast_beacon,
                latest_strong,
                strong_round,
                win_blocks,
                win_slots,
                threshold_entropy,
            ),
        ) = snap;
        let (code, reason, body) = match idx_res
            .and_then(|idx| state_proof_json_from_index(&idx, &crate::state_delta::global_state_key()))
        {
            Ok(mut bundle) => {
                bundle["beaconKind"] = json!("latest");
                bundle["chainId"] = json!(chain_id);
                bundle["height"] = json!(height);
                bundle["timestampUnixMs"] = json!(last_ts);
                bundle["fastBeaconHex"] = json!(hex::encode(fast_beacon));
                bundle["latestStrongBeaconHex"] = json!(hex::encode(latest_strong));
                bundle["strongBeaconRound"] = json!(strong_round);
                bundle["beaconWindowBlocks"] = json!(win_blocks);
                bundle["beaconWindowSlots"] = json!(win_slots);
                bundle["thresholdEntropy"] = json!(threshold_entropy);
                (200, "OK", bundle)
            }
            Err((409, e)) => (409, "Conflict", json!({ "error": e })),
            Err((code, e)) => (code, "Internal Server Error", json!({ "error": e })),
        };
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        write_http_response(&mut stream, code, reason, "application/json", &[], &bytes);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/chain/randomness/round/") {
        let round_str = req
            .path
            .strip_prefix("/chain/randomness/round/")
            .unwrap_or("");
        let Ok(round) = round_str.parse::<u64>().ok().filter(|r| *r > 0).ok_or(()) else {
            let body =
                serde_json::to_vec_pretty(&json!({ "error": "round must be a positive integer" }))
                    .unwrap();
            write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        };
        let round_key = crate::state_delta::beacon_round_state_key(round);
        let fetched = {
            let st = shared_state.lock().unwrap();
            let c = &st.chain;
            match c.beacon_entries.get(&round_key) {
                Some(crate::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon }) => {
                    Ok((
                        c.chain_id.clone(),
                        strong_beacon.clone(),
                        st.get_or_build_v8_proof_index(),
                    ))
                }
                _ => Err(c.latest_strong_beacon_round),
            }
        };
        let (chain_id, strong_beacon, idx_res) = match fetched {
            Ok(v) => v,
            Err(latest_round) => {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": format!("StrongBeacon round {} not yet resolved", round),
                    "latestStrongBeaconRound": latest_round,
                }))
                .unwrap();
                write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body);
                return;
            }
        };
        let (code, reason, body) = match idx_res
            .and_then(|idx| state_proof_json_from_index(&idx, &round_key))
        {
            Ok(mut bundle) => {
                bundle["beaconKind"] = json!("round");
                bundle["chainId"] = json!(chain_id);
                bundle["strongBeaconRound"] = json!(strong_beacon.round);
                bundle["targetHeight"] = json!(strong_beacon.target_height);
                bundle["resolvedHeight"] = json!(strong_beacon.resolved_height);
                bundle["resolvedTimestampUnixMs"] = json!(strong_beacon.resolved_timestamp_unix_ms);
                bundle["strongBeaconHex"] = json!(hex::encode(*strong_beacon.beacon_output));
                bundle["contributorCount"] = json!(strong_beacon.contributor_count);
                bundle["minContributors"] = json!(strong_beacon.min_contributors);
                bundle["weak"] = json!(strong_beacon.weak);
                bundle["thresholdEntropy"] = json!(!strong_beacon.weak && strong_beacon.contributor_count > 0);
                bundle["seedSetRootHex"] = json!(hex::encode(*strong_beacon.seed_set_root));
                bundle["slashedCount"] = json!(strong_beacon.slashed_contributors.len());
                bundle["slashedContributors"] = json!(strong_beacon.slashed_contributors);
                bundle["skDigestHex"] = json!(hex::encode(*strong_beacon.sk_digest));
                (200, "OK", bundle)
            }
            Err((409, e)) => (409, "Conflict", json!({ "error": e })),
            Err((code, e)) => (code, "Internal Server Error", json!({ "error": e })),
        };
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        write_http_response(&mut stream, code, reason, "application/json", &[], &bytes);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/chain/randomness/") {
        let h_str = req.path.strip_prefix("/chain/randomness/").unwrap_or("");
        let Ok(target_h) = h_str.parse::<u64>().ok().filter(|h| *h > 0).ok_or(()) else {
            let body =
                serde_json::to_vec_pretty(&json!({ "error": "height must be a positive integer" }))
                    .unwrap();
            write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        };
        let fetched = {
            let st = shared_state.lock().unwrap();
            let c = &st.chain;
            match c.finalized_chain.iter().find(|b| b.height == target_h) {
                Some(blk) => {
                    let is_tip = blk.height == c.height;
                    let tip_idx = if is_tip {
                        st.get_or_build_v8_proof_index().ok()
                    } else {
                        None
                    };
                    Ok((
                        c.chain_id.clone(),
                        blk.clone(),
                        c.fast_consensus.pk.clone(),
                        is_tip,
                        c.latest_strong_beacon,
                        c.latest_strong_beacon_round,
                        tip_idx,
                    ))
                }
                None => Err(c.height),
            }
        };
        let (chain_id, blk, consensus_pk, is_tip, tip_strong, tip_round, tip_idx) = match fetched {
            Ok(v) => v,
            Err(current_h) => {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": format!("finalized block #{} not found", target_h),
                    "currentHeight": current_h,
                }))
                .unwrap();
                write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body);
                return;
            }
        };
        let sig_cbor = cbor2::to_canonical_vec(&blk.fast_plane_finality_sig).unwrap_or_default();
        let pk_cbor = cbor2::to_canonical_vec(&consensus_pk).unwrap_or_default();
        let block_json = finalized_block_proof_header_json(&blk);
        // `B02` / `R2-TB-04`: NEVER attach current tip's `latestStrongBeaconHex` to a historical
        // block without a matching `GLOBAL` state proof!
        let mut bundle = json!({
            "proofFormat": "standalone-v8",
            "beaconKind": "height",
            "chainId": chain_id,
            "height": blk.height,
            "timestampUnixMs": blk.timestamp_unix_ms,
            "fastBeaconHex": hex::encode(blk.block_entropy),
            "randaoRevealHex": hex::encode(*blk.pos_seal.randao_reveal),
            "nextRandaoCommitHex": hex::encode(*blk.pos_seal.next_randao_commit),
            "strongBeaconIncluded": false,
            "block": block_json,
            "finalitySignatureCborHex": hex::encode(sig_cbor),
            "consensusPublicKeyCborHex": hex::encode(pk_cbor),
            "consensusPkDigestHex": hex::encode(consensus_pk.digest()),
        });
        if is_tip {
            if let Some(idx) = tip_idx {
                if let Ok(tip_proof) =
                    state_proof_json_from_index(&idx, &crate::state_delta::global_state_key())
                {
                    bundle["strongBeaconIncluded"] = json!(true);
                    bundle["latestStrongBeaconHex"] = json!(hex::encode(tip_strong));
                    bundle["strongBeaconRound"] = json!(tip_round);
                    bundle["stateKeyHex"] = tip_proof["stateKeyHex"].clone();
                    bundle["stateProofCborHex"] = tip_proof["stateProofCborHex"].clone();
                }
            }
        }
        let bytes = serde_json::to_vec_pretty(&bundle).unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &bytes);
        return;
    }

    // Public PQ UTC Timelock release endpoint (`QTN-BFT-CLOCK-BEACON-V1` §4.2; `B08`, `B17`, `B18`).
    if req.method == "GET"
        && (req.path.starts_with("/chain/timelock/utc/") || req.path.starts_with("/chain/timelock/"))
    {
        if let Some(requested) = req.query.get("key_id") {
            let key = *shared_state
                .lock()
                .unwrap()
                .chain
                .threshold_accounting
                .master
                .master_key_id;
            if requested != &hex::encode(key) {
                write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    "application/json",
                    &[],
                    br#"{"error":"UNKNOWN_MASTER"}"#,
                );
                return;
            }
        }
        let raw_secs = req
            .path
            .strip_prefix("/chain/timelock/utc/")
            .or_else(|| req.path.strip_prefix("/chain/timelock/"))
            .unwrap_or("");
        let Ok(unlock_unix_secs) = raw_secs.parse::<u64>() else {
            let body = serde_json::to_vec_pretty(&json!({
                "error": "unlock_unix_secs must be an unsigned integer"
            }))
            .unwrap();
            write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        };
        let tl_key = crate::state_delta::timelock_utc_state_key(unlock_unix_secs);
        let fetched = {
            let st = shared_state.lock().unwrap();
            let c = &st.chain;
            if let Some(crate::state_delta::BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
                c.beacon_entries.get(&tl_key)
            {
                Ok((
                    c.chain_id.clone(),
                    timelock_key.clone(),
                    st.get_or_build_v8_proof_index().ok(),
                ))
            } else {
                Err(c.last_block_timestamp_ms)
            }
        };
        if let Ok((chain_id, timelock_key, idx_opt)) = fetched {
            let wants_cbor = req.query.get("format").is_some_and(|f| f == "cbor")
                || req
                    .headers
                    .get("accept")
                    .is_some_and(|a| a.contains("application/cbor"));
            if wants_cbor {
                // `B18`: Only the write-once raw CBOR key bytes carry `immutable` + `Vary: Accept`.
                let cbor_hdrs = [
                    (
                        "Cache-Control",
                        "public, max-age=31536000, immutable".to_string(),
                    ),
                    ("Vary", "Accept".to_string()),
                ];
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/cbor",
                    &cbor_hdrs,
                    &timelock_key.packed_sk_cbor,
                );
                return;
            }
            let enforced_scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }
                .canonical_scope_for_chain(&chain_id);
            let mut body = idx_opt
                .and_then(|idx| state_proof_json_from_index(&idx, &tl_key).ok())
                .unwrap_or_else(|| json!({}));
            body["status"] = json!("unlocked");
            body["unlockUnixSecs"] = json!(unlock_unix_secs);
            body["extractedHeight"] = json!(timelock_key.resolved_height);
            body["extractedTimestampUnixMs"] = json!(timelock_key.resolved_timestamp_unix_ms);
            body["mpkDigestHex"] = json!(hex::encode(*timelock_key.mpk_digest));
            body["enforcedScope"] = json!(enforced_scope);
            body["identity"] = json!(crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY);
            body["packedSkBytes"] = json!(timelock_key.packed_sk_cbor.len());
            body["packedSkCborHex"] = json!(hex::encode(&timelock_key.packed_sk_cbor));
            let bytes = serde_json::to_vec_pretty(&body).unwrap();
            // `B18`: Dynamic proof JSON varies with chain tip height, so use short cache + `Vary: Accept`.
            let json_hdrs = [
                ("Cache-Control", "public, max-age=60".to_string()),
                ("Vary", "Accept".to_string()),
            ];
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &json_hdrs,
                &bytes,
            );
            return;
        }
        // `B08`: Gate 425 strictly on finalized chain BFT timestamp (matching multi-host validator_rpc!).
        let bft_ts_ms = fetched.unwrap_err();
        let bft_secs = bft_ts_ms / 1_000;
        if bft_secs < unlock_unix_secs {
            let retry_after = unlock_unix_secs - bft_secs;
            let body = serde_json::to_vec_pretty(&json!({
                "status": "locked",
                "error": "TIMELOCK_LOCKED",
                "unlockUnixSecs": unlock_unix_secs,
                "bftTimestampUnixMs": bft_ts_ms,
                "retryAfterSecs": retry_after,
            }))
            .unwrap();
            write_http_response(
                &mut stream,
                425,
                "Too Early",
                "application/json",
                &[("Retry-After", retry_after.to_string())],
                &body,
            );
            return;
        }
        let body = serde_json::to_vec_pretty(&json!({
            "status": "awaiting_extraction",
            "error": "TIMELOCK_NOT_ARCHIVED_YET",
            "unlockUnixSecs": unlock_unix_secs,
            "bftTimestampUnixMs": bft_ts_ms,
            "detail": "timelock UTC reached; extract once via POST /pki/vetkd/derive with public tpk to archive permanently",
        }))
        .unwrap();
        write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body);
        return;
    }

    // Light-client proof: account -> V8 unified state root -> block state root -> finality sig.
    if req.method == "GET"
        && req.path.starts_with("/chain/account/")
        && req.path.ends_with("/proof")
    {
        let raw_id = req
            .path
            .strip_prefix("/chain/account/")
            .and_then(|r| r.strip_suffix("/proof"))
            .unwrap_or("");
        let st = shared_state.lock().unwrap();
        let (code, body) = match parse_account_id_str(raw_id) {
            Err(e) => (400, json!({ "error": e })),
            Ok(id) => match account_proof_json(&st.chain, &id) {
                Ok(v) => (200, v),
                Err((c, e)) => (c, json!({ "error": e })),
            },
        };
        let reason = match code {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            _ => "Conflict",
        };
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        write_http_response(&mut stream, code, reason, "application/json", &[], &bytes);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/chain/account/") {
        let raw_id = req.path.strip_prefix("/chain/account/").unwrap_or("");
        let acct_id = match parse_account_id_str(raw_id) {
            Ok(id) => id,
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
                return;
            }
        };
        let st = shared_state.lock().unwrap();
        match format_chain_account_json(&st.chain, &acct_id) {
            Some(v) => {
                let body = serde_json::to_vec_pretty(&v).unwrap();
                write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
            }
            None => {
                write_http_response(
                    &mut stream,
                    404,
                    "Not Found",
                    "application/json",
                    &[],
                    br#"{"error":"account not found"}"#,
                );
            }
        }
        return;
    }

    if req.method == "GET" && req.path == "/chain/blocks" {
        let from_h: u64 = req
            .query
            .get("from")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let limit: usize = req
            .query
            .get("limit")
            .and_then(|v| v.parse().ok())
            .unwrap_or(50)
            .min(200);
        let st = shared_state.lock().unwrap();
        let slice: Vec<_> = st
            .chain
            .block_summaries
            .iter()
            .filter(|b| b.height >= from_h)
            .take(limit)
            .cloned()
            .collect();
        let body = serde_json::to_vec_pretty(&json!({
            "chainId": st.chain.chain_id,
            "currentHeight": st.chain.height,
            "count": slice.len(),
            "blocks": slice,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "GET" && req.path.starts_with("/chain/block/") {
        let h_str = req.path.strip_prefix("/chain/block/").unwrap_or("");
        let Ok(h) = h_str.parse::<u64>() else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad height");
            return;
        };
        let st = shared_state.lock().unwrap();
        if let Some(summary) = st.chain.block_summaries.iter().find(|b| b.height == h) {
            let mut v = serde_json::to_value(summary).unwrap();
            // Full body while the block is retained in memory: the audit trail of every gateway
            // system operation and user transaction behind the committed state root.
            if let Some(full) = st.chain.finalized_chain.iter().find(|b| b.height == h) {
                v["body"] = json!({
                    "blockEntropyHex": hex::encode(full.block_entropy),
                    "systemOps": full.system_ops,
                    "gatewayFee": full.gateway_fee,
                    "txs": full.txs,
                });
            }
            let body = serde_json::to_vec_pretty(&v).unwrap();
            write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        } else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"block not found");
        }
        return;
    }

    if req.method == "GET" && req.path.starts_with("/chain/receipt/") {
        let id_str = req.path.strip_prefix("/chain/receipt/").unwrap_or("");
        let Ok(cid) = id_str.parse::<u64>() else {
            write_http_response(&mut stream, 400, "Bad Request", "text/plain", &[], b"bad call_id");
            return;
        };
        let st = shared_state.lock().unwrap();
        if let Some(rec) = st.chain.completed_receipts.get(&cid) {
            let body = serde_json::to_vec_pretty(rec).unwrap();
            write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        } else {
            write_http_response(&mut stream, 404, "Not Found", "text/plain", &[], b"receipt not found");
        }
        return;
    }

    if req.method == "GET" && req.path == "/chain/audit/smt" {
        let st = shared_state.lock().unwrap();
        let entries: Vec<Value> = st
            .chain
            .cert_registry
            .records
            .iter()
            .map(|(k, r)| {
                json!({
                    "smtKeyHex": hex::encode(k),
                    "serialHex": hex::encode(&r.serial_bytes),
                    "subjectDn": r.subject_dn,
                    "spkiSha256Hex": hex::encode(*r.spki_sha256),
                    "loggedAtHeight": r.logged_at_height,
                    "updatedAtHeight": r.updated_at_height,
                    "expiresAtHeight": r.expires_at_height,
                    "status": match r.status {
                        CertLifecycleStatus::PendingIssuance { call_id } => json!({"pending": call_id}),
                        CertLifecycleStatus::CanceledIssuance { call_id, reason_code } => json!({"canceled":call_id,"reason":reason_code}),
                        CertLifecycleStatus::Active => json!("active"),
                        CertLifecycleStatus::Revoked { reason_code } => json!({"revoked": reason_code}),
                    },
                    "revocationDateUtc": st.chain.cert_registry.revocation_dates.get(k),
                })
            })
            .collect();
        let body = serde_json::to_vec_pretty(&json!({
            "blockHeight": st.chain.height,
            "smtRootHex": hex::encode(st.chain.cert_registry.root()),
            "mtcWindowId": st.mtc_window_id,
            "recordCount": entries.len(),
            "records": entries,
        }))
        .unwrap();
        write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
        return;
    }

    if req.method == "POST" && req.path == "/chain/faucet" {
        let mut st = shared_state.lock().unwrap();
        if !st.config.devnet_faucet_enabled {
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                &[],
                br#"{"error":"devnet faucet is disabled on this node"}"#,
            );
            return;
        }
        let Ok(freq) = serde_json::from_slice::<FaucetHttpRequest>(&req.body) else {
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                &[],
                br#"{"error":"invalid faucet JSON payload"}"#,
            );
            return;
        };
        let acct_id = match parse_account_id_str(&freq.account_id) {
            Ok(id) => id,
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
                return;
            }
        };
        let derivation_nonce: u128 = match freq.derivation_nonce.as_deref() {
            Some(ns) => match parse_u128_nonce_str(ns) {
                Ok(n) => n,
                Err(e) => {
                    let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                    write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
                    return;
                }
            },
            None => 0,
        };
        let opening = match (&freq.cred_id, &freq.alg, &freq.public_key_hex, &freq.pop_hex) {
            (Some(cid), Some(alg_s), Some(pk_hex), Some(pop_hex)) => {
                let (Ok(pk_bytes), Ok(pop_bytes)) = (hex::decode(pk_hex), hex::decode(pop_hex))
                else {
                    write_http_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        "application/json",
                        &[],
                        br#"{"error":"invalid public_key_hex or pop_hex"}"#,
                    );
                    return;
                };
                let alg = match alg_s.as_str() {
                    "ML-DSA-65" | "-49" | "mldsa65" => CosePasskeyAlg::MlDsa65PostQuantum,
                    "ES256" | "-7" | "es256" => CosePasskeyAlg::Es256Classical,
                    _ => {
                        write_http_response(
                            &mut stream,
                            400,
                            "Bad Request",
                            "application/json",
                            &[],
                            br#"{"error":"alg must be ML-DSA-65 or ES256"}"#,
                        );
                        return;
                    }
                };
                Some(FaucetAccountOpening {
                    credential: PasskeyCredential {
                        cred_id: cid.clone(),
                        alg,
                        public_key_bytes: ByteBuf::from(pk_bytes),
                    },
                    derivation_nonce,
                    pq_lock: freq.pq_lock,
                    pop_cose_sign1: ByteBuf::from(pop_bytes),
                })
            }
            _ => None,
        };
        // Recorded as a `FaucetCredit` system operation and sealed in its own block.
        let res = st.chain.settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: acct_id,
                note: "devnet-faucet".into(),
                ops: vec![SystemOp::FaucetCredit {
                    account: acct_id,
                    opening,
                    add_bond_uqtn: freq.add_bond_uqtn,
                    add_liquid_uqtn: freq.add_liquid_uqtn,
                    add_gas: freq.add_gas,
                }],
                ..Default::default()
            },
        );
        match res {
            Ok(_) => {
                st.sync_block_header_snapshot();
                st.persist_snapshot();
                let resp = format_chain_account_json(&st.chain, &acct_id).unwrap();
                let body = serde_json::to_vec_pretty(&resp).unwrap();
                write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
            }
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            }
        }
        return;
    }

    // Submit a `COSE_Sign1`-signed Passkey transaction (`application/cbor` via `cbor2` OR JSON!)
    if req.method == "POST" && req.path == "/chain/tx" {
        let is_cbor = req
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.contains("application/cbor"));
        let tx_res: Result<SignedPasskeyTx, String> = if is_cbor {
            cbor2::from_slice(&req.body).map_err(|e| format!("CBOR tx decode error: {}", e))
        } else {
            serde_json::from_slice(&req.body).map_err(|e| format!("JSON tx decode error: {}", e))
        };
        let tx = match tx_res {
            Ok(t) => t,
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({ "error": e })).unwrap();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
                return;
            }
        };
        let mut st = shared_state.lock().unwrap();
        let prev_smt_root = st.chain.cert_registry.root();
        let mut revoked_serials: Vec<Vec<u8>> = match &tx.payload {
            SystemPrimitivePayload::RevokeCert { serial_be, .. } => vec![serial_be.to_vec()],
            SystemPrimitivePayload::RegisterMtcCert { identity_uri, .. } => st
                .chain
                .identity_registry
                .get(identity_uri)
                .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                .map(|r| vec![r.serial_bytes.to_vec()])
                .unwrap_or_default(),
            SystemPrimitivePayload::RequestThresholdX509Cert { uri_sans, .. } => uri_sans
                .iter()
                .filter_map(|uri| {
                    st.chain
                        .identity_registry
                        .get(uri)
                        .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                        .map(|r| r.serial_bytes.to_vec())
                })
                .collect(),
            _ => Vec::new(),
        };
        let is_explicit_revoke = matches!(&tx.payload, SystemPrimitivePayload::RevokeCert { .. });
        match st
            .chain
            .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![tx])
        {
            Ok(blk) => {
                let smt_root = st.chain.cert_registry.root();
                st.certify_smt_root(blk.height, blk.state_root);
                st.sync_block_header_snapshot();
                if smt_root != prev_smt_root {
                    st.roll_mtc_tree_head();
                }
                for serial_be in revoked_serials.drain(..) {
                    st.note_revoked_cert_serial(&serial_be);
                    if let Some(ari_id) = st.cert_ari_by_serial.get(&serial_be).cloned() {
                        if let Some(meta) = st.cert_ari_by_id.get_mut(&ari_id) {
                            meta.revoked = true;
                        }
                    }
                    if is_explicit_revoke {
                        let rev_utc = format_x509_time_from_unix(blk.timestamp_unix_ms / 1_000);
                        if let Err(e) = st.rebuild_and_sign_crl(&rev_utc) {
                            st.crl_this_update_unix = 0; // force retry on next GET /pki/crl.pem
                            eprintln!(
                                "[qtn-core] WARNING: ICA CRL refresh after on-chain RevokeCert failed: {}",
                                e
                            );
                        }
                        st.metrics_certs_revoked += 1;
                    }
                }
                if let Err(persist_err) = st.try_persist_snapshot() {
                    let body = serde_json::to_vec_pretty(&json!({
                        "error": format!("PERSISTENCE_FAILED: {persist_err}"),
                    }))
                    .unwrap();
                    write_http_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "application/json",
                        &[],
                        &body,
                    );
                    return;
                }
                let summary = blk.to_summary(if is_cbor {
                    "rpc-tx-cbor"
                } else {
                    "rpc-tx-json"
                });
                if wants_cbor(&req) {
                    let cbor = cbor2::to_canonical_vec(&summary).unwrap();
                    write_http_response(&mut stream, 200, "OK", "application/cbor", &[], &cbor);
                } else {
                    let body = serde_json::to_vec_pretty(&json!({
                        "status": "finalized",
                        "encoding": if is_cbor { "cbor" } else { "json" },
                        "block": summary,
                    }))
                    .unwrap();
                    write_http_response(&mut stream, 200, "OK", "application/json", &[], &body);
                }
            }
            Err(e) => {
                let body = serde_json::to_vec_pretty(&json!({
                    "status": "rejected",
                    "error": e,
                }))
                .unwrap();
                write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            }
        }
        return;
    }

    // -------------------------------------------------------------------------
    // 4. JWS-Authenticated Track B `PQ-ICCSA` (register / rotate / revoke) & `PQ-vetKD`
    // -------------------------------------------------------------------------
    if req.path == "/pki/iccsa/register" || req.path == "/pki/iccsa/rotate" {
        let is_rotate = req.path == "/pki/iccsa/rotate";
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Ok(reg_req) = serde_json::from_slice::<IccsaRegisterRequest>(&payload) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "bad iccsa register json",
            );
            return;
        };
        // Identity registry rules (see `crate::identity`): DNS-authority URIs need a CURRENT
        // valid ACME authorization for the host held by this account; opaque URIs are owner-only;
        // `qtn://<AccountId>/` belongs to that account.
        let now_rfc3339 = format_rfc3339_from_unix(unix_now_secs());
        if let Err(e) = authorize_identity_claim(
            &st.chain.identity_registry,
            &reg_req.identity_uri,
            acct.account_id,
            |host| st.account_dns_authorization(acct.account_id, host, &now_rfc3339),
        ) {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
            return;
        }
        let existing_owner = st
            .chain
            .identity_registry
            .get(&reg_req.identity_uri)
            .map(|r| r.owner);
        if is_rotate && existing_owner != Some(acct.account_id) {
            send_acme_problem(
                &mut stream,
                &mut st,
                404,
                "urn:ietf:params:acme:error:malformed",
                "cannot rotate an identity_uri this account has not registered",
            );
            return;
        }
        let Ok(spki_vec) = hex::decode(&reg_req.spki_sha256_hex) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad spki hex");
            return;
        };
        let Ok(spki_sha256): Result<Hash256, _> = spki_vec.as_slice().try_into() else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "need 32B spki hash");
            return;
        };

        let sponsor = st.resolve_sponsor(&acct);
        let serial_be = generate_random_serial_16(&mut st.rng);
        let smt_key = cert_smt_key(&st.chain.ica_ski, &serial_be);
        let target_height = match st.chain.next_block_height() {
            Ok(h) => h,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 429, "urn:ietf:params:acme:error:rateLimited", &e);
                return;
            }
        };
        let expires_at = target_height + DEFAULT_LEAF_VALIDITY_BLOCKS;
        let now_bft_secs = (st.chain.last_block_timestamp_ms / 1_000).max(unix_now_secs());
        let expires_at_unix_secs = now_bft_secs.saturating_add(DEFAULT_LEAF_VALIDITY_BLOCKS * 2 - 1);
        let rec = CtCertRecord {
            serial_bytes: ByteBuf::from(serial_be.clone()),
            subject_dn: reg_req.identity_uri.clone(),
            spki_sha256: ByteArray::new(spki_sha256),
            logged_at_height: target_height,
            updated_at_height: target_height,
            expires_at_height: expires_at,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs,
        };
        let note = if is_rotate {
            format!("iccsa-rotate:{}", reg_req.identity_uri)
        } else {
            format!("iccsa-register:{}", reg_req.identity_uri)
        };
        let superseded_serial_opt = st
            .chain
            .identity_registry
            .get(&reg_req.identity_uri)
            .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
            .map(|r| r.serial_bytes.to_vec());
        // Rotation / DNS-proven transfer: the previous identity record is superseded (reason 4)
        // in the same block, so its old offline credentials stop verifying against fresh roots.
        let ops = vec![
            SystemOp::SupersedeIdentity {
                height: target_height,
                revocation_utc: x509_now_utc(),
                identity_uri: reg_req.identity_uri.clone(),
            },
            SystemOp::UpsertCertRecord {
                record_key: ByteArray::new(smt_key),
                height: target_height,
                record: rec,
            },
            SystemOp::BindIdentity {
                record_key: ByteArray::new(smt_key),
                height: target_height,
                owner: acct.account_id,
                identity_uri: reg_req.identity_uri.clone(),
            },
            SystemOp::SetCertOwner {
                serial_be: ByteBuf::from(serial_be.clone()),
                owner: acct.account_id,
            },
        ];
        if let Err(e) = st.chain.settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: acct.account_id,
                sponsor,
                gas_cost: GAS_COST_MTC_ENTRY,
                note,
                ops,
                at_height: Some(target_height),
            },
        ) {
            let (code, kind) = gateway_op_problem(&e);
            send_acme_problem(&mut stream, &mut st, code, kind, &e);
            return;
        }
        if let Some(old_s) = superseded_serial_opt {
            st.note_revoked_cert_serial(&old_s);
        }
        st.sync_block_header_snapshot();
        st.roll_mtc_tree_head();
        let Some(committed_rec) = st.chain.cert_registry.records.get(&smt_key).cloned() else {
            send_acme_problem(
                &mut stream,
                &mut st,
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "missing committed ICCSA record",
            );
            return;
        };
        let cred = match st.build_iccsa_credential(reg_req.identity_uri, &smt_key, &committed_rec) {
            Ok(c) => c,
            Err(e) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        st.persist_snapshot();
        let nonce = st.issue_nonce();
        if wants_cbor(&req) {
            let cbor = cbor2::to_canonical_vec(&cred).unwrap();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/cbor",
                &[("Replay-Nonce", nonce)],
                &cbor,
            );
        } else {
            let body = serde_json::to_vec(&cred).unwrap();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce)],
                &body,
            );
        }
        return;
    }

    if req.path == "/pki/iccsa/revoke" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Ok(rreq) = serde_json::from_slice::<IccsaRevokeRequest>(&payload) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad iccsa revoke json");
            return;
        };
        let Some(reg) = st.chain.identity_registry.get(&rreq.identity_uri).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "identity_uri not found");
            return;
        };
        if reg.owner != acct.account_id {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "account does not own this identity_uri",
            );
            return;
        }
        if let Err(e) = validate_subscriber_revocation_reason(rreq.reason_code) {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badRevocationReason", &e);
            return;
        }
        let smt_key: Hash256 = *reg.record_key;
        let rev_utc = x509_now_utc();
        let target_height = st.chain.next_block_height().unwrap_or(st.chain.height + 1);
        if let Err(e) = st.chain.apply_system_op(SystemOp::RevokeCertRecord {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            reason_code: rreq.reason_code,
            revocation_utc: rev_utc.clone(),
        }) {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:alreadyRevoked", &e);
            return;
        }
        let sponsor = st.resolve_sponsor(&acct);
        let fee_rcpt = st
            .chain
            .settle_gateway_operation(
                GATEWAY_PROPOSER_ACCOUNT,
                GatewayOperation {
                    payer_account: acct.account_id,
                    sponsor,
                    gas_cost: GAS_COST_REVOCATION,
                    note: format!("iccsa-revoke:{}", rreq.identity_uri),
                    ..Default::default()
                },
            )
            .ok()
            .map(|(_, r)| r);
        if let Some(rec) = st.chain.cert_registry.records.get(&smt_key) {
            let s_be = rec.serial_bytes.to_vec();
            st.note_revoked_cert_serial(&s_be);
        }
        let cur_h = st.chain.height;
        let v8_root = st.chain.v8_state_root();
        st.sync_block_header_snapshot();
        st.certify_smt_root(cur_h, v8_root);
        st.roll_mtc_tree_head();
        if let Err(persist_err) = st.try_persist_snapshot() {
            send_acme_problem(
                &mut stream,
                &mut st,
                503,
                "urn:ietf:params:acme:error:serverInternal",
                &format!("REVOCATION_PERSISTENCE_FAILED: {persist_err}"),
            );
            return;
        }
        let nonce = st.issue_nonce();
        let body = serde_json::to_vec_pretty(&json!({
            "status": "revoked",
            "identityUri": rreq.identity_uri,
            "revokedAtUtc": rev_utc,
            "blockHeight": target_height,
            "feeReceipt": fee_rcpt,
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &body,
        );
        return;
    }

    if req.path == "/pki/vetkd/derive" {
        let parsed = {
            let mut st = shared_state.lock().unwrap();
            let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
                Ok(v) => v,
                Err((c, t, d)) => {
                    send_acme_problem(&mut stream, &mut st, c, &t, &d);
                    return;
                }
            };
            let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
                return;
            };
            let vreq = match serde_json::from_slice::<KeyedVetKdDeriveHttpRequest>(&payload) {
                Ok(keyed) => match keyed.resolve(
                    &st.chain.chain_id,
                    &st.chain.threshold_accounting.master.master_key_id,
                ) {
                    Ok(req) => req,
                    Err(e) => {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:malformed",
                            &e,
                        );
                        return;
                    }
                },
                Err(_) => {
                    let Ok(legacy) = serde_json::from_slice::<VetKdDeriveHttpRequest>(&payload)
                    else {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:malformed",
                            "bad vetkd derive json",
                        );
                        return;
                    };
                    legacy
                }
            };
            let allow_empty_tl = matches!(
                vreq.scope,
                Some(VetKdIdentityScope::TimeLockUnixSec { .. })
            ) && vreq.identity_suffix.is_empty();
            if !allow_empty_tl {
                if let Err(e) = validate_vetkd_identity_suffix(&vreq.identity_suffix) {
                    send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
                    return;
                }
            }
            let (scope, bound_id) = match &vreq.scope {
                None => (
                    crate::pq_vetkd::vetkd_bind_chain_scope(
                        &st.chain.chain_id,
                        "sys:vetkd::acme-gateway",
                    )
                    .unwrap_or_else(|_| "sys:vetkd::acme-gateway".to_string()),
                    format!("{}:{}", acct.account_id, vreq.identity_suffix),
                ),
                Some(sc) => {
                    match sc {
                        VetKdIdentityScope::AccountPrivate { owner } => {
                            if owner.is_system_reserved() || *owner != acct.account_id {
                                send_acme_problem(
                                    &mut stream,
                                    &mut st,
                                    403,
                                    "urn:ietf:params:acme:error:unauthorized",
                                    "VETKD_UNAUTHORIZED_ACCOUNT_SCOPE: owner must match caller AccountId",
                                );
                                return;
                            }
                        }
                        VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                            let now_bft_secs = if st.chain.last_block_timestamp_ms > 0 {
                                st.chain.last_block_timestamp_ms / 1_000
                            } else {
                                unix_now_secs()
                            };
                            let now_rfc3339 = format_rfc3339_from_unix(now_bft_secs);
                            let check_height = st
                                .chain
                                .next_block_height()
                                .unwrap_or(st.chain.height.saturating_add(1));
                            if let Err(e) = authorize_vetkd_verified_domain_extraction_at_time(
                                &st.chain.identity_registry,
                                &st.chain.cert_registry.records,
                                identity_uri,
                                acct.account_id,
                                check_height,
                                now_bft_secs,
                                false,
                                |host| st.account_dns_authorization(acct.account_id, host, &now_rfc3339),
                            ) {
                                send_acme_problem(
                                    &mut stream,
                                    &mut st,
                                    403,
                                    "urn:ietf:params:acme:error:unauthorized",
                                    &e,
                                );
                                return;
                            }
                        }
                        VetKdIdentityScope::TimeLock { unlock_height } => {
                            if st.chain.height < *unlock_height {
                                let detail = format!(
                                    "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                    st.chain.height, unlock_height
                                );
                                send_acme_problem(
                                    &mut stream,
                                    &mut st,
                                    403,
                                    "urn:ietf:params:acme:error:unauthorized",
                                    &detail,
                                );
                                return;
                            }
                        }
                        VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                            // `B08`: Gate single-host UTC timelock extraction strictly on finalized
                            // BFT chain timestamp (matching multi-host validator_rpc & chain kernel).
                            // On an idle `WallClock` gateway where physical wall time has already reached
                            // `unlock_unix_secs`, seal a clock-advance block first so `last_block_timestamp_ms`
                            // reflects current finalized time.
                            if matches!(st.chain.clock, ChainClock::WallClock { .. })
                                && st.chain.last_block_timestamp_ms / 1_000 < *unlock_unix_secs
                                && crate::clock::monotonic_unix_now_ms() / 1_000 >= *unlock_unix_secs
                                && st.chain.can_seal_without_run_ahead()
                            {
                                if let Ok(blk) = st
                                    .chain
                                    .produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![])
                                {
                                    st.certify_smt_root(blk.height, blk.state_root);
                                    st.sync_block_header_snapshot();
                                }
                            }
                            let bft_ts_ms = st.chain.last_block_timestamp_ms;
                            let bft_secs = bft_ts_ms / 1_000;
                            if bft_secs < *unlock_unix_secs {
                                let retry_after = unlock_unix_secs - bft_secs;
                                let fresh_nonce = st.issue_nonce();
                                let detail = format!(
                                    "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                    bft_secs, unlock_unix_secs
                                );
                                let body = serde_json::to_vec_pretty(&json!({
                                    "type": "urn:ietf:params:acme:error:unauthorized",
                                    "detail": detail,
                                    "status": 425,
                                    "bft_timestamp_unix_ms": bft_ts_ms,
                                    "unlock_unix_secs": unlock_unix_secs,
                                    "retry_after_secs": retry_after,
                                }))
                                .unwrap();
                                write_http_response(
                                    &mut stream,
                                    425,
                                    "Too Early",
                                    "application/problem+json",
                                    &[
                                        ("Replay-Nonce", fresh_nonce),
                                        ("Retry-After", retry_after.to_string()),
                                    ],
                                    &body,
                                );
                                return;
                            }
                        }
                        VetKdIdentityScope::BeaconRound { .. } => {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                403,
                                "urn:ietf:params:acme:error:unauthorized",
                                "VETKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus",
                            );
                            return;
                        }
                    }
                let bound_identity = crate::pq_vetkd::normalize_vetkd_sub_identity(
                    sc,
                    &vreq.identity_suffix,
                )
                .to_string();
                (
                    sc.canonical_scope_for_chain(&st.chain.chain_id),
                    bound_identity,
                )
                }
            };
            let val_res = match &vreq.ciphertext {
                Some(ct) => validate_vetkd_request(
                    &st.chain.vetkd_mpk,
                    &scope,
                    &bound_id,
                    ct,
                    &vreq.transport_public_key,
                ),
                None => st
                    .chain
                    .vetkd_mpk
                    .validate()
                    .and_then(|_| vreq.transport_public_key.validate()),
            };
            if let Err(e) = val_res {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
                return;
            }
            let sponsor = st.resolve_sponsor(&acct);
            let billed_account = sponsor
                .as_ref()
                .map(|(sid_acct, _)| *sid_acct)
                .unwrap_or(acct.account_id);
            let already_reserved = st
                .inflight_vetkd_gas
                .get(&billed_account)
                .copied()
                .unwrap_or(0);
            let total_needed = already_reserved.saturating_add(GAS_COST_PQ_VETKD);
            if let Err(e) = st
                .chain
                .preflight_gateway_fee(acct.account_id, sponsor, total_needed)
            {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
                return;
            }
            // `R2-TB-05` & `B18`: Deduplicate public UTC timelock extractions BEFORE touching replicas
            // or reserving Gas so archived public keys cannot be re-derived or overwritten.
            let mut public_timelock_secs: Option<u64> = None;
            if let Some(VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }) = &vreq.scope {
                if bound_id.is_empty()
                    || bound_id == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                {
                    let (pub_tpk, _) = crate::pq_vetkd::derive_public_transport_keypair(
                        &st.chain.chain_id,
                        &scope,
                        &bound_id,
                    );
                    if vreq.transport_public_key == pub_tpk {
                        let tl_key = crate::state_delta::timelock_utc_state_key(*unlock_unix_secs);
                        if st.chain.beacon_entries.contains_key(&tl_key) {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                409,
                                "urn:ietf:params:acme:error:malformed",
                                &format!(
                                    "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived; fetch GET /chain/timelock/utc/{}",
                                    unlock_unix_secs, unlock_unix_secs
                                ),
                            );
                            return;
                        }
                        if st.inflight_public_timelocks.contains(unlock_unix_secs) {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                429,
                                "urn:ietf:params:acme:error:rateLimited",
                                &format!(
                                    "TIMELOCK_DERIVATION_IN_FLIGHT: public UTC timelock {} is already being derived; retry GET /chain/timelock/utc/{}",
                                    unlock_unix_secs, unlock_unix_secs
                                ),
                            );
                            return;
                        }
                        public_timelock_secs = Some(*unlock_unix_secs);
                    }
                }
            }
            if st.next_vetkd_session == 0 || st.next_vetkd_session >= VETKD_BASE_SESSION_LIMIT {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    500,
                    "urn:ietf:params:acme:error:serverInternal",
                    "VETKD_SESSION_SPACE_EXHAUSTED: gateway vetKD session counter overlaps retry/namespace bits",
                );
                return;
            }
            *st.inflight_vetkd_gas.entry(billed_account).or_insert(0) += GAS_COST_PQ_VETKD;
            if let Some(secs) = public_timelock_secs {
                st.inflight_public_timelocks.insert(secs);
            }
            let sid = GATEWAY_VETKD_SESSION_NAMESPACE | st.next_vetkd_session;
            st.next_vetkd_session += 1;
            (acct, billed_account, sid, scope, bound_id, vreq, public_timelock_secs)
        };
        let (acct, billed_account, session_id, enforced_scope, enforced_identity, vreq, public_timelock_secs) = parsed;
        let mut vetkd_guard = InflightVetKdGuard {
            state: Arc::clone(&shared_state),
            billed_account,
            reserved_gas: GAS_COST_PQ_VETKD,
            public_timelock_secs,
            released: false,
        };

        let (cluster, threshold, master) = {
            let st = shared_state.lock().unwrap();
            let active_t = st
                .chain
                .committee_epochs
                .get(&crate::committee::ThresholdKeySlot::VetKd)
                .map(|s| s.threshold)
                .unwrap_or(st.chain.vetkd_mpk.threshold);
            let mut master = st.chain.vetkd_mpk.clone();
            master.threshold = active_t;
            (Arc::clone(&st.chain.p2p_cluster), active_t, master)
        };
        let agg_res = cluster.derive_vetkd_with_live_quorum_optional_ct(
            session_id,
            &enforced_scope,
            &enforced_identity,
            threshold,
            vreq.ciphertext.as_ref(),
            &vreq.transport_public_key,
        );
        let mut st = shared_state.lock().unwrap();
        vetkd_guard.release_locked(&mut st);
        match agg_res {
            Ok(agg) => {
                let mut ops = Vec::new();
                let mut pinned_height = None;
                if let Some(VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }) = &vreq.scope
                {
                    if enforced_identity.is_empty()
                        || enforced_identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                    {
                        let (pub_tpk, pub_tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                            &st.chain.chain_id,
                            &enforced_scope,
                            &enforced_identity,
                        );
                        if vreq.transport_public_key == pub_tpk {
                            if let Ok(next_h) = st.chain.next_block_height() {
                                if let Ok(sk_tl) =
                                    crate::pq_vetkd::client_recover_and_verify_identity_key(
                                        &master,
                                        &pub_tsk,
                                        &enforced_scope,
                                        &enforced_identity,
                                        &agg,
                                    )
                                {
                                    if let Ok(packed_cbor) = sk_tl.to_compact_cbor_bytes() {
                                        let bft_ts_ms = st.chain.last_block_timestamp_ms;
                                        pinned_height = Some(next_h);
                                        ops.push(SystemOp::ArchivePublicTimelockKey {
                                            unlock_unix_secs: *unlock_unix_secs,
                                            height: next_h,
                                            timestamp_unix_ms: bft_ts_ms,
                                            packed_sk_cbor: ByteBuf::from(packed_cbor),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                let sponsor = st.resolve_sponsor(&acct);
                if let Err(e) = st.chain.settle_gateway_operation(
                    GATEWAY_PROPOSER_ACCOUNT,
                    GatewayOperation {
                        payer_account: acct.account_id,
                        sponsor,
                        gas_cost: GAS_COST_PQ_VETKD,
                        note: format!("vetkd-derive:{}", vreq.identity_suffix),
                        ops,
                        at_height: pinned_height,
                    },
                ) {
                    let (code, kind) = gateway_op_problem(&e);
                    send_acme_problem(&mut stream, &mut st, code, kind, &e);
                    return;
                }
                let ch = st.chain.height;
                let cr = st.chain.v8_state_root();
                st.certify_smt_root(ch, cr);
                st.sync_block_header_snapshot();
                st.metrics_vetkd_derived += 1;
                st.persist_snapshot();
                let nonce = st.issue_nonce();
                let body = serde_json::to_vec(&agg).unwrap();
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce)],
                    &body,
                );
            }
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
            }
        }
        return;
    }

    // Post-Quantum Trusted Timestamp Authority lookup (`B21`: retrieve previously anchored token).
    if req.method == "GET" && req.path.starts_with("/pki/tsa/timestamp/") {
        let raw_hex = req.path.strip_prefix("/pki/tsa/timestamp/").unwrap_or("");
        let Ok(digest) = hex::decode(raw_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(())
        else {
            let body = serde_json::to_vec_pretty(&json!({
                "error": "digestHex must be 32 bytes (64 hex chars)"
            }))
            .unwrap();
            write_http_response(&mut stream, 400, "Bad Request", "application/json", &[], &body);
            return;
        };
        let tsa_key = crate::state_delta::tsa_digest_state_key(&digest);
        let fetched = {
            let st = shared_state.lock().unwrap();
            match st.chain.beacon_entries.get(&tsa_key) {
                Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor {
                    timestamp_anchor,
                }) => Ok((timestamp_anchor.clone(), st.get_or_build_v8_proof_index())),
                _ => Err(()),
            }
        };
        let (anchor, idx_res) = match fetched {
            Ok(v) => v,
            Err(()) => {
                let body = serde_json::to_vec_pretty(&json!({
                    "error": "TSA_DIGEST_NOT_FOUND: digest has not been timestamped on-chain"
                }))
                .unwrap();
                write_http_response(&mut stream, 404, "Not Found", "application/json", &[], &body);
                return;
            }
        };
        let (code, reason, body) = match idx_res
            .and_then(|idx| state_proof_json_from_index(&idx, &tsa_key))
        {
            Ok(mut token) => {
                token["status"] = json!("anchored");
                token["digestHex"] = json!(hex::encode(*anchor.digest));
                token["submitter"] = json!(anchor.submitter.to_string());
                token["anchoredHeight"] = json!(anchor.anchored_height);
                token["anchoredTimestampUnixMs"] = json!(anchor.timestamp_unix_ms);
                token["fastBeaconHex"] = json!(hex::encode(*anchor.fast_beacon));
                token["latestStrongBeaconHex"] = json!(hex::encode(*anchor.latest_strong_beacon));
                (200, "OK", token)
            }
            Err((409, e)) => (409, "Conflict", json!({ "error": e })),
            Err((c, e)) => (c, "Internal Server Error", json!({ "error": e })),
        };
        let bytes = serde_json::to_vec_pretty(&body).unwrap();
        write_http_response(&mut stream, code, reason, "application/json", &[], &bytes);
        return;
    }

    // Post-Quantum Trusted Timestamp Authority (`QTN-BFT-CLOCK-BEACON-V1` §4.3; `B09`, `B21`, `R2-TB-06`).
    if req.method == "POST" && req.path == "/pki/tsa/timestamp" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Ok(p_json) = serde_json::from_slice::<Value>(&payload) else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "bad /pki/tsa/timestamp JSON payload",
            );
            return;
        };
        let raw_hex = p_json
            .get("digestHex")
            .or_else(|| p_json.get("digest_hex"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let Ok(digest) = hex::decode(raw_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or(())
        else {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                "digestHex must be 32 bytes (64 hex chars)",
            );
            return;
        };
        let tsa_key = crate::state_delta::tsa_digest_state_key(&digest);
        // A public digest has one authoritative first anchor, regardless of the retrying account.
        if let Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor {
            timestamp_anchor,
        }) = st.chain.beacon_entries.get(&tsa_key).cloned()
        {
            if let Err(e) = st.try_persist_snapshot() {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    503,
                    "urn:ietf:params:acme:error:serverInternal",
                    &format!("TSA_PERSISTENCE_FAILED: {e}"),
                );
                return;
            }
            let idx = match st.get_or_build_v8_proof_index() {
                Ok(v) => v,
                Err((c, e)) => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        c,
                        "urn:ietf:params:acme:error:serverInternal",
                        &e,
                    );
                    return;
                }
            };
            let nonce = st.issue_nonce();
            drop(st);
            let mut token = match state_proof_json_from_index(&idx, &tsa_key) {
                Ok(v) => v,
                Err((c, e)) => {
                    let mut st = shared_state.lock().unwrap();
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        c,
                        "urn:ietf:params:acme:error:serverInternal",
                        &e,
                    );
                    return;
                }
            };
            token["status"] = json!("anchored");
            token["idempotentRetry"] = json!(true);
            token["alreadyAnchored"] = json!(true);
            token["digestHex"] = json!(hex::encode(*timestamp_anchor.digest));
            token["submitter"] = json!(timestamp_anchor.submitter.to_string());
            token["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
            token["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
            token["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
            token["latestStrongBeaconHex"] =
                json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
            let body = serde_json::to_vec_pretty(&token).unwrap();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce)],
                &body,
            );
            return;
        }
        let target_height = match st.chain.next_block_height() {
            Ok(h) => h,
            Err(e) => {
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(&mut stream, &mut st, code, kind, &e);
                return;
            }
        };
        let sponsor = st.resolve_sponsor(&acct);
        // `B09` / `R2-TB-06`: `execute_fee_block` stamps the exact sealed block's `(height, timestamp_unix_ms, fast_beacon)`.
        if let Err(e) = st.chain.settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: acct.account_id,
                sponsor,
                gas_cost: GAS_COST_LIGHT_STATE,
                note: format!("tsa-anchor:{}", &hex::encode(digest)[..16]),
                ops: vec![SystemOp::AnchorTimestampDigest {
                    digest: ByteArray::new(digest),
                    height: target_height,
                    timestamp_unix_ms: 0,
                    owner: acct.account_id,
                }],
                at_height: Some(target_height),
            },
        ) {
            let (code, kind) = gateway_op_problem(&e);
            send_acme_problem(&mut stream, &mut st, code, kind, &e);
            return;
        }
        let ch = st.chain.height;
        let cr = st.chain.v8_state_root();
        st.certify_smt_root(ch, cr);
        st.sync_block_header_snapshot();
        if let Err(e) = st.try_persist_snapshot() {
            send_acme_problem(
                &mut stream,
                &mut st,
                503,
                "urn:ietf:params:acme:error:serverInternal",
                &format!("TSA_PERSISTENCE_FAILED: {e}"),
            );
            return;
        }
        let Some(crate::state_delta::BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
            st.chain.beacon_entries.get(&tsa_key).cloned()
        else {
            send_acme_problem(
                &mut stream,
                &mut st,
                500,
                "urn:ietf:params:acme:error:serverInternal",
                "TSA_ANCHOR_MISSING_AFTER_SETTLEMENT",
            );
            return;
        };
        let idx = match st.get_or_build_v8_proof_index() {
            Ok(v) => v,
            Err((c, e)) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    c,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        let nonce = st.issue_nonce();
        drop(st);
        let mut token = match state_proof_json_from_index(&idx, &tsa_key) {
            Ok(v) => v,
            Err((c, e)) => {
                let mut st = shared_state.lock().unwrap();
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    c,
                    "urn:ietf:params:acme:error:serverInternal",
                    &e,
                );
                return;
            }
        };
        token["status"] = json!("anchored");
        token["digestHex"] = json!(hex::encode(*timestamp_anchor.digest));
        token["submitter"] = json!(timestamp_anchor.submitter.to_string());
        token["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
        token["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
        token["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
        token["latestStrongBeaconHex"] = json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
        let body = serde_json::to_vec_pretty(&token).unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &body,
        );
        return;
    }

    // -------------------------------------------------------------------------
    // 5. Standard RFC 8555 ACME v2 Routes (ML-DSA-65 + ES256 + EAB + keyChange)
    // -------------------------------------------------------------------------
    if req.path == "/acme/new-account" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, true) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::NewOrJwk { jwk, decoded } = caller else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "new-account requires jwk");
            return;
        };
        let req_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let contacts: Vec<String> = req_json["contact"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let only_return_existing = req_json["onlyReturnExisting"].as_bool().unwrap_or(false);

        let explicit_nonce: Option<u128> = match req_json.get("accountNonce") {
            Some(Value::Null) | None => None,
            Some(Value::String(ns)) => match parse_u128_nonce_str(ns) {
                Ok(n) => Some(n),
                Err(e) => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:malformed",
                        &format!("invalid accountNonce: {}", e),
                    );
                    return;
                }
            },
            Some(_) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    "accountNonce must be a canonical unsigned base-10 string",
                );
                return;
            }
        };
        let explicit_expected_id: Option<AccountId> = match req_json.get("accountId") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => match AccountId::from_base64url(s) {
                Ok(id) => Some(id),
                Err(e) => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:malformed",
                        &format!("invalid accountId: {}", e),
                    );
                    return;
                }
            },
            Some(_) => {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    "accountId must be a 22-char canonical base64url string",
                );
                return;
            }
        };

        let thumbprint = jwk.rfc7638_thumbprint();
        if explicit_nonce.is_none() {
            if let Some(existing) = st.accounts.values().find(|a| a.thumbprint == thumbprint).cloned() {
                if let Some(exp) = explicit_expected_id {
                    if exp != existing.account_id {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            409,
                            "urn:ietf:params:acme:error:conflict",
                            "accountId does not match existing ACME account for this JWK",
                        );
                        return;
                    }
                }
                let loc = format!("{}/acme/acct/{}", st.base_url, existing.account_id);
                let resp = serde_json::to_vec_pretty(&format_account_json(&st.base_url, &existing, &st.chain)).unwrap();
                let nonce = st.issue_nonce();
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    "application/json",
                    &[("Replay-Nonce", nonce), ("Location", loc)],
                    &resp,
                );
                return;
            }
        }

        let derivation_nonce = explicit_nonce.unwrap_or(0);
        let acct_id = derive_account_id(decoded.cose_alg(), decoded.as_bytes(), derivation_nonce);
        if let Some(exp) = explicit_expected_id {
            if exp != acct_id {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    400,
                    "urn:ietf:params:acme:error:malformed",
                    &format!(
                        "ACCOUNT_ID_DERIVATION_MISMATCH: expected {}, derived {}",
                        exp, acct_id
                    ),
                );
                return;
            }
        }
        if let Err(e) = acct_id.ensure_registrable() {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:malformed",
                &e.to_string(),
            );
            return;
        }

        if let Some(existing) = st.accounts.get(&acct_id).cloned() {
            if existing.thumbprint != thumbprint {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    409,
                    "urn:ietf:params:acme:error:conflict",
                    "ACCOUNT_ID_ALREADY_EXISTS: ACME account exists with a different JWK",
                );
                return;
            }
            let loc = format!("{}/acme/acct/{}", st.base_url, existing.account_id);
            let resp = serde_json::to_vec_pretty(&format_account_json(&st.base_url, &existing, &st.chain)).unwrap();
            let nonce = st.issue_nonce();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce), ("Location", loc)],
                &resp,
            );
            return;
        }
        if only_return_existing {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:accountDoesNotExist",
                "account does not exist",
            );
            return;
        }
        if st.accounts.values().any(|a| a.thumbprint == thumbprint) {
            send_acme_problem(
                &mut stream,
                &mut st,
                409,
                "urn:ietf:params:acme:error:conflict",
                "JWK is already bound to another ACME account",
            );
            return;
        }

        // Optional RFC 8555 §7.3.4 External Account Binding (HS256 Sponsor binding!)
        let sponsor_id = if let Some(eab_val) = req_json.get("externalAccountBinding") {
            let expected_url = format!("{}/acme/new-account", st.base_url);
            match verify_eab_hs256(eab_val, &expected_url, &jwk, &st.config.sponsor_eab_keys) {
                Ok(kid) => Some(kid),
                Err(e) => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        &e,
                    );
                    return;
                }
            }
        } else {
            None
        };

        let active_cred_id = if let Some(chain_acct) = st.chain.accounts.get(&acct_id) {
            if let Some(matched) = chain_acct.credentials.values().find(|c| {
                c.alg == decoded.cose_alg() && c.public_key_bytes.as_ref() == decoded.as_bytes()
            }) {
                if chain_acct.pq_lock && matched.alg == CosePasskeyAlg::Es256Classical {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        "QUANTUM_RATCHET_REJECTED: pq_lock active on chain; classical ES256 barred",
                    );
                    return;
                }
                matched.cred_id.clone()
            } else {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    409,
                    "urn:ietf:params:acme:error:conflict",
                    "chain account exists with a different credential set",
                );
                return;
            }
        } else {
            let auto_fund = sponsor_id.is_none() && st.config.auto_fund_devnet_acme;
            let welcome_gas = 1_000u64;
            let do_welcome_burn =
                auto_fund && st.chain.gas_rate.remaining_mint_capacity() >= welcome_gas;
            let gas_burn_seed = if do_welcome_burn {
                st.chain
                    .gas_rate
                    .quote_burn_uqtn(welcome_gas)
                    .unwrap_or(0)
            } else {
                0
            };
            let init_liquid = if auto_fund {
                (50 * MICRO_QTN).saturating_add(gas_burn_seed)
            } else {
                0
            };
            let cid = "acme-1".to_string();
            let mut ops = vec![SystemOp::RegisterAccount {
                account: acct_id,
                add_bond_uqtn: 0,
                add_liquid_uqtn: init_liquid,
                credential: PasskeyCredential {
                    cred_id: cid.clone(),
                    alg: decoded.cose_alg(),
                    public_key_bytes: ByteBuf::from(decoded.as_bytes().to_vec()),
                },
                derivation_nonce,
                pq_lock: false,
            }];
            // Devnet welcome grant: 1,000 prepaid Gas via a real 100%-burn BME conversion (only
            // seeded and burned when the current Gas window has mint capacity left).
            if do_welcome_burn {
                ops.push(SystemOp::MintGasByBurn {
                    payer: acct_id,
                    recipient: acct_id,
                    gas_amount: welcome_gas,
                    max_burn_uqtn: gas_burn_seed,
                });
            }
            // Seal immediately only when the wall clock has already advanced past `chain.height`;
            // during same-slot bursts, journal atomically without consuming run-ahead slots so
            // unfunded 0-Gas `new-account` traffic cannot lock the chain in `BLOCK_RATE_LIMITED`.
            let apply_res = if st.chain.can_seal_without_run_ahead() {
                st.chain
                    .settle_gateway_operation(
                        GATEWAY_PROPOSER_ACCOUNT,
                        GatewayOperation {
                            payer_account: acct_id,
                            note: "acme-new-account".into(),
                            ops,
                            ..Default::default()
                        },
                    )
                    .map(|_| true)
            } else if st.chain.pending_system_ops.len().saturating_add(ops.len())
                > MAX_PENDING_FREE_SYSTEM_OPS
            {
                Err(format!(
                    "SYSTEM_OP_BACKLOG: too many unsealed free account operations (cap {}); retry shortly",
                    MAX_PENDING_FREE_SYSTEM_OPS
                ))
            } else {
                st.chain.apply_system_ops_atomic(ops).map(|()| false)
            };
            match apply_res {
                Ok(sealed) => {
                    if sealed {
                        st.sync_block_header_snapshot();
                    }
                }
                Err(e) => {
                    let (code, kind) = if e.contains("BLOCK_RATE_LIMITED") || e.contains("SYSTEM_OP_BACKLOG") {
                        gateway_op_problem(&e)
                    } else {
                        (400, "urn:ietf:params:acme:error:malformed")
                    };
                    send_acme_problem(&mut stream, &mut st, code, kind, &e);
                    return;
                }
            }
            cid
        };

        let acct = AcmeAccountMeta {
            account_id: acct_id,
            active_cred_id,
            thumbprint,
            contacts,
            status: AcmeAccountStatus::Valid,
            sponsor_id,
        };
        let resp = serde_json::to_vec_pretty(&format_account_json(&st.base_url, &acct, &st.chain)).unwrap();
        st.accounts.insert(acct_id, acct);
        st.persist_snapshot();
        let loc = format!("{}/acme/acct/{}", st.base_url, acct_id);
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            201,
            "Created",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &resp,
        );
        return;
    }

    // RFC 8555 §7.3.5 `POST /acme/key-change` (supports ES256 -> ML-DSA-65 upgrade + pqLock!)
    if req.path == "/acme/key-change" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Ok(inner) = serde_json::from_slice::<JwsFlattened>(&payload) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "key-change requires nested inner JWS");
            return;
        };
        let Ok(ip_bytes) = URL_SAFE_NO_PAD.decode(&inner.protected) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad inner protected b64url");
            return;
        };
        let Ok(ihdr) = serde_json::from_slice::<JwsProtectedHeader>(&ip_bytes) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad inner protected JSON");
            return;
        };
        let expected_url = format!("{}/acme/key-change", st.base_url);
        if ihdr.url != expected_url {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "inner key-change url mismatch");
            return;
        }
        let Some(new_jwk) = ihdr.jwk else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "inner JWS must include new jwk");
            return;
        };
        let new_decoded = match new_jwk.decode_key() {
            Ok(k) => k,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badPublicKey", &e);
                return;
            }
        };
        if new_decoded.jws_alg_name() != ihdr.alg {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badSignatureAlgorithm", "inner alg/jwk mismatch");
            return;
        }
        let Ok(isig) = URL_SAFE_NO_PAD.decode(&inner.signature) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad inner signature b64url");
            return;
        };
        let inner_input = format!("{}.{}", inner.protected, inner.payload);
        if let Err(e) = new_decoded.verify_jws_signature(inner_input.as_bytes(), &isig) {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
            return;
        }
        let Ok(ipay_bytes) = URL_SAFE_NO_PAD.decode(&inner.payload) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "bad inner payload b64url");
            return;
        };
        let ipay: Value = serde_json::from_slice(&ipay_bytes).unwrap_or_else(|_| json!({}));
        let expected_kid = format!("{}/acme/acct/{}", st.base_url, acct.account_id);
        if ipay["account"].as_str() != Some(expected_kid.as_str()) {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "inner account kid mismatch");
            return;
        }
        let Ok(old_key_jwk) = serde_json::from_value::<AcmeJwk>(ipay["oldKey"].clone()) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "inner payload missing valid oldKey JWK");
            return;
        };
        if old_key_jwk.rfc7638_thumbprint() != acct.thumbprint {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "oldKey does not match current account key");
            return;
        }
        let req_pq_lock = ipay["pqLock"].as_bool().unwrap_or(false);
        let revoke_old_chain_key = ipay["revokeOldChainKey"].as_bool().unwrap_or(false);
        let chain_pq_lock = st
            .chain
            .accounts
            .get(&acct.account_id)
            .map(|a| a.pq_lock)
            .unwrap_or(false);
        if (chain_pq_lock || req_pq_lock) && new_decoded.cose_alg() != CosePasskeyAlg::MlDsa65PostQuantum {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                "QUANTUM_RATCHET_REJECTED: pqLock requires ML-DSA-65 new account key",
            );
            return;
        }
        let new_tp = new_jwk.rfc7638_thumbprint();
        if st
            .accounts
            .values()
            .any(|a| a.account_id != acct.account_id && a.thumbprint == new_tp)
        {
            send_acme_problem(
                &mut stream,
                &mut st,
                409,
                "urn:ietf:params:acme:error:conflict",
                "new key is already bound to another ACME account",
            );
            return;
        }

        let old_cred_id = acct.active_cred_id.clone();
        let new_alg = new_decoded.cose_alg();
        let new_key = new_decoded.as_bytes().to_vec();
        // Recorded as a `RotateCredential` system operation; only seals its own block when the
        // wall clock has advanced past `chain.height` (otherwise batched into the next block so
        // 0-Gas key changes cannot exhaust `MAX_RUN_AHEAD_SLOTS`).
        let rot_op = SystemOp::RotateCredential {
            account: acct.account_id,
            alg: new_alg,
            public_key_bytes: ByteBuf::from(new_key.clone()),
            enable_pq_lock: req_pq_lock,
            revoke_cred_id: revoke_old_chain_key.then(|| old_cred_id.clone()),
        };
        let rot_res = if st.chain.can_seal_without_run_ahead() {
            st.chain
                .settle_gateway_operation(
                    GATEWAY_PROPOSER_ACCOUNT,
                    GatewayOperation {
                        payer_account: acct.account_id,
                        note: "acme-key-change".into(),
                        ops: vec![rot_op],
                        ..Default::default()
                    },
                )
                .map(|_| true)
        } else if st.chain.pending_system_ops.len() >= MAX_PENDING_FREE_SYSTEM_OPS {
            Err(format!(
                "SYSTEM_OP_BACKLOG: too many unsealed free account operations (cap {}); retry shortly",
                MAX_PENDING_FREE_SYSTEM_OPS
            ))
        } else {
            st.chain.apply_system_ops_atomic(vec![rot_op]).map(|()| false)
        };
        match rot_res {
            Ok(sealed) => {
                if sealed {
                    st.sync_block_header_snapshot();
                }
            }
            Err(e) => {
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(&mut stream, &mut st, code, kind, &e);
                return;
            }
        }
        let Some(new_cid) = st.chain.accounts.get(&acct.account_id).and_then(|a| {
            a.credentials
                .values()
                .find(|c| c.alg == new_alg && c.public_key_bytes.as_slice() == new_key.as_slice())
                .map(|c| c.cred_id.clone())
        }) else {
            send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", "rotated credential missing");
            return;
        };
        let updated = {
            let entry = st.accounts.get_mut(&acct.account_id).unwrap();
            entry.active_cred_id = new_cid;
            entry.thumbprint = new_tp;
            entry.clone()
        };
        st.persist_snapshot();
        let resp = serde_json::to_vec_pretty(&format_account_json(&st.base_url, &updated, &st.chain)).unwrap();
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &resp,
        );
        return;
    }

    // RFC 8555 §7.1.2.1 `POST /acme/acct/{id}/orders` & §7.3.2/§7.3.6 `POST /acme/acct/{id}`
    if let Some(rest) = req.path.strip_prefix("/acme/acct/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        if let Some(raw_acct_id) = rest.strip_suffix("/orders") {
            let Ok(path_id) = AccountId::from_base64url(raw_acct_id) else {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "invalid AccountId in path");
                return;
            };
            if acct.account_id != path_id {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
                return;
            }
            let list: Vec<String> = st
                .orders
                .values()
                .filter(|o| o.account_id == path_id)
                .map(|o| format!("{}/acme/order/{}", st.base_url, o.order_id))
                .collect();
            let nonce = st.issue_nonce();
            let body = serde_json::to_vec_pretty(&json!({ "orders": list })).unwrap();
            write_http_response(&mut stream, 200, "OK", "application/json", &[("Replay-Nonce", nonce)], &body);
            return;
        }
        let Ok(path_id) = AccountId::from_base64url(rest) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "invalid AccountId in path");
            return;
        };
        if acct.account_id != path_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        if !payload.is_empty() {
            let pval: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
            if let Some(arr) = pval["contact"].as_array() {
                let contacts: Vec<String> =
                    arr.iter().filter_map(|v| v.as_str().map(String::from)).collect();
                st.accounts.get_mut(&acct.account_id).unwrap().contacts = contacts;
            }
            if pval["status"].as_str() == Some("deactivated") {
                st.accounts.get_mut(&acct.account_id).unwrap().status = AcmeAccountStatus::Deactivated;
            }
            st.persist_snapshot();
        }
        let updated = st.accounts[&acct.account_id].clone();
        let resp = serde_json::to_vec_pretty(&format_account_json(&st.base_url, &updated, &st.chain)).unwrap();
        let nonce = st.issue_nonce();
        write_http_response(&mut stream, 200, "OK", "application/json", &[("Replay-Nonce", nonce)], &resp);
        return;
    }

    if req.path == "/acme/new-order" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let profile_name = body_val["profile"]
            .as_str()
            .unwrap_or("tls-server")
            .to_string();
        let (_, _, _, allow_uri_sans, _) = match profile_spec(&profile_name) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:invalidProfile", &e);
                return;
            }
        };

        let mut domains = Vec::new();
        let mut uri_sans = Vec::new();
        if let Some(arr) = body_val["identifiers"].as_array() {
            for ident in arr {
                match (ident["type"].as_str(), ident["value"].as_str()) {
                    (Some("dns"), Some(v)) => domains.push(v.to_lowercase()),
                    (Some("uri"), Some(v)) => {
                        if !allow_uri_sans {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                400,
                                "urn:ietf:params:acme:error:rejectedIdentifier",
                                "URI SAN identifiers are only permitted on Track B profiles ('tls-client' / 'mtls')",
                            );
                            return;
                        }
                        if !is_safe_uri_san(v) {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                400,
                                "urn:ietf:params:acme:error:rejectedIdentifier",
                                "invalid URI SAN identifier",
                            );
                            return;
                        }
                        uri_sans.push(v.to_string());
                    }
                    _ => {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            400,
                            "urn:ietf:params:acme:error:unsupportedIdentifier",
                            "supported identifier types: 'dns' (and 'uri' on Track B mtls/tls-client)",
                        );
                        return;
                    }
                }
            }
        }

        for u in &uri_sans {
            if let Err(e) = authorize_identity_claim(
                &st.chain.identity_registry,
                u,
                acct.account_id,
                |host| order_validates_host(&domains, host),
            ) {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:rejectedIdentifier", &e);
                return;
            }
        }
        if domains.is_empty()
            || domains.len() > 100
            || uri_sans.len() > 16
            || !domains.iter().all(|d| is_safe_acme_dns_identifier(d))
        {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "1..=100 valid RFC 1035 dns identifiers required (wildcards require dns-01)",
            );
            return;
        }
        if domains.iter().any(|d| d.starts_with("*.")) && st.config.dns_resolver.is_none() {
            send_acme_problem(
                &mut stream,
                &mut st,
                400,
                "urn:ietf:params:acme:error:rejectedIdentifier",
                "wildcard identifiers require dns-01 (start node with --dns-resolver <ip:port>)",
            );
            return;
        }

        let order_id = st.random_id("ord");
        let mut authz_ids = Vec::with_capacity(domains.len());
        for dom in &domains {
            let is_wildcard = dom.starts_with("*.");
            let authz_id = st.random_id("authz");
            let mut tok_bytes = [0u8; 24];
            st.rng.fill(&mut tok_bytes);
            let token = URL_SAFE_NO_PAD.encode(tok_bytes);

            let http_chall_id = if is_wildcard {
                None
            } else {
                let cid = st.random_id("chall");
                st.chall_to_authz
                    .insert(cid.clone(), (authz_id.clone(), "http-01".into()));
                Some(cid)
            };
            let dns_chall_id = st.random_id("dchall");
            st.chall_to_authz
                .insert(dns_chall_id.clone(), (authz_id.clone(), "dns-01".into()));

            st.authzs.insert(
                authz_id.clone(),
                AcmeAuthz {
                    authz_id: authz_id.clone(),
                    order_id: order_id.clone(),
                    account_id: acct.account_id.clone(),
                    domain: dom.clone(),
                    wildcard: is_wildcard,
                    status: "pending".into(),
                    http_chall_id,
                    dns_chall_id,
                    token,
                    caa_checked_unix: 0,
                    http_chall_status: "pending".into(),
                    dns_chall_status: "pending".into(),
                    attestations: Vec::new(),
                },
            );
            authz_ids.push(authz_id);
        }

        let order = AcmeOrder {
            order_id: order_id.clone(),
            account_id: acct.account_id,
            domains,
            uri_sans,
            profile_name,
            status: "pending".into(),
            expires_rfc3339: format_rfc3339_from_unix(unix_now_secs().saturating_add(7 * 86_400)),
            authz_ids,
            cert_id: None,
            cert_serial_hex: None,
            ari_cert_id: None,
        };
        let resp_val = format_order_json(&st.base_url, &order);
        let loc = format!("{}/acme/order/{}", st.base_url, order_id);
        st.orders.insert(order_id, order);
        st.persist_snapshot();
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            201,
            "Created",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &serde_json::to_vec_pretty(&resp_val).unwrap(),
        );
        return;
    }

    if let Some(authz_id) = req.path.strip_prefix("/acme/authz/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, _) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Some(authz) = st.authzs.get(authz_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "authz not found");
            return;
        };
        if authz.account_id != acct.account_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        let mut challenges = Vec::new();
        if let Some(ref hcid) = authz.http_chall_id {
            challenges.push(json!({
                "type": "http-01",
                "url": format!("{}/acme/chall/{}", st.base_url, hcid),
                "status": authz.http_chall_status,
                "token": authz.token,
            }));
        }
        if st.config.dns_resolver.is_some() || authz.wildcard {
            challenges.push(json!({
                "type": "dns-01",
                "url": format!("{}/acme/chall/{}", st.base_url, authz.dns_chall_id),
                "status": authz.dns_chall_status,
                "token": authz.token,
            }));
        }
        let ident_val = authz.domain.strip_prefix("*.").unwrap_or(&authz.domain);
        let mut resp = json!({
            "status": authz.status,
            "identifier": { "type": "dns", "value": ident_val },
            "challenges": challenges,
            "qtnDacmeValidations": authz.attestations.len(),
        });
        if authz.wildcard {
            resp["wildcard"] = json!(true);
        }
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &serde_json::to_vec_pretty(&resp).unwrap(),
        );
        return;
    }

    if let Some(chall_id) = req.path.strip_prefix("/acme/chall/") {
        enum ChallengeTask {
            Http01 {
                order_id: String,
                authz_id: String,
                domain: String,
                token: String,
                expected_ka: String,
                target_addr: String,
                allow_loopback: bool,
                attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
            },
            Dns01 {
                order_id: String,
                authz_id: String,
                domain: String,
                token: String,
                resolver_addr: String,
                expected_txt: String,
                attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
            },
        }

        let task = {
            let mut st = shared_state.lock().unwrap();
            let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
                Ok(v) => v,
                Err((c, t, d)) => {
                    send_acme_problem(&mut stream, &mut st, c, &t, &d);
                    return;
                }
            };
            let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
                return;
            };
            let Some((aid, ctype)) = st.chall_to_authz.get(chall_id).cloned() else {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "challenge not found");
                return;
            };
            let authz = st.authzs[&aid].clone();
            if authz.account_id != acct.account_id {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
                return;
            }
            let now_rfc = format_rfc3339_from_unix(unix_now_secs());
            let Some(parent_order) = st.orders.get(&authz.order_id) else {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "parent order not found");
                return;
            };
            if parent_order.status != "pending" || parent_order.expires_rfc3339 <= now_rfc {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:orderNotReady",
                    "order is not pending or has expired",
                );
                return;
            }
            // Validation runs outside the lock: reject starting if EITHER challenge (`http-01` or
            // `dns-01`) on this authorization is already `processing`, preventing sibling races.
            if authz.status != "pending"
                || authz.http_chall_status == "processing"
                || authz.dns_chall_status == "processing"
            {
                let detail = format!(
                    "authorization is '{}' (http-01='{}', dns-01='{}'; only one pending challenge may validate at a time)",
                    authz.status, authz.http_chall_status, authz.dns_chall_status
                );
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", &detail);
                return;
            }
            let expected_account = acct.account_id;
            let expected_thumbprint = acct.thumbprint.clone();
            let ka = format!("{}.{}", authz.token, acct.thumbprint);
            let selected_ids = st
                .chain
                .dacme_subset_at(st.chain.height, &authz.domain)
                .expect("current finalized dACME sampling anchor");
            let attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]> = selected_ids
                .into_iter()
                .filter_map(|id| st.chain.dacme_attestor_pks.get(&id).map(|pk| (id, *pk)))
                .collect();
            let task = if ctype == "dns-01" {
                let Some(resolver_addr) = st.config.dns_resolver.clone() else {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:unsupportedContact",
                        "dns-01 disabled (configure --dns-resolver <ip:port>)",
                    );
                    return;
                };
                let expected_txt = URL_SAFE_NO_PAD.encode(Sha256::digest(ka.as_bytes()));
                ChallengeTask::Dns01 {
                    order_id: authz.order_id,
                    authz_id: aid.clone(),
                    domain: authz.domain,
                    token: authz.token,
                    resolver_addr,
                    expected_txt,
                    attestor_pks,
                }
            } else {
                let p_json: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
                let (target_addr, allow_loopback) = if st.config.allow_loopback_http01 {
                    let port = match p_json["http01Port"].as_u64() {
                        Some(p) if p == st.config.default_http01_port as u64 => {
                            st.config.default_http01_port
                        }
                        Some(_) => {
                            send_acme_problem(
                                &mut stream,
                                &mut st,
                                403,
                                "urn:ietf:params:acme:error:unauthorized",
                                "SSRF defense: arbitrary http01Port overrides are rejected",
                            );
                            return;
                        }
                        None => st.config.default_http01_port,
                    };
                    (format!("127.0.0.1:{}", port), true)
                } else {
                    if p_json.get("http01Port").is_some() {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            "SSRF defense: http01Port override forbidden in public DNS mode",
                        );
                        return;
                    }
                    ("AUTO_DNS".to_string(), false)
                };
                ChallengeTask::Http01 {
                    order_id: authz.order_id,
                    authz_id: aid.clone(),
                    domain: authz.domain,
                    token: authz.token,
                    expected_ka: ka,
                    target_addr,
                    allow_loopback,
                    attestor_pks,
                }
            };
            if let Some(az) = st.authzs.get_mut(&aid) {
                if ctype == "dns-01" {
                    az.dns_chall_status = "processing".into();
                } else {
                    az.http_chall_status = "processing".into();
                }
            }
            (task, st.caa_resolver(), expected_account, expected_thumbprint)
        };
        let (task, caa_resolver, expected_account, expected_thumbprint) = task;
        // RFC 8659 CAA (network-bound, outside the lock): checked before any validator works.
        let caa_check = |domain: &str| -> Result<(), String> {
            match &caa_resolver {
                Some(r) => check_caa_issuance(r, domain, CAA_ISSUER_DOMAIN),
                None => Ok(()),
            }
        };

        let (order_id, authz_id, domain, token, ctype_str, attestor_pks, attestations) = match task {
            ChallengeTask::Http01 {
                order_id,
                authz_id,
                domain,
                token,
                expected_ka,
                target_addr,
                allow_loopback,
                attestor_pks,
            } => {
                // Network-bound (attestors fetch an attacker-controlled URL): run it WITHOUT
                // holding the gateway lock so one slow target can not stall every request.
                let cluster = Arc::clone(&shared_state.lock().unwrap().chain.p2p_cluster);
                let atts = caa_check(&domain).map(|_| {
                    cluster.broadcast_verify_http01_for(
                        &attestor_pks,
                        &order_id,
                        &domain,
                        &target_addr,
                        &token,
                        &expected_ka,
                        allow_loopback,
                    )
                });
                (order_id, authz_id, domain, token, "http-01", attestor_pks, atts)
            }
            ChallengeTask::Dns01 {
                order_id,
                authz_id,
                domain,
                token,
                resolver_addr,
                expected_txt,
                attestor_pks,
            } => {
                let cluster = Arc::clone(&shared_state.lock().unwrap().chain.p2p_cluster);
                let atts = caa_check(&domain).map(|_| {
                    cluster.broadcast_verify_dns01_for(
                        &attestor_pks,
                        &order_id,
                        &domain,
                        &resolver_addr,
                        &expected_txt,
                    )
                });
                (order_id, authz_id, domain, token, "dns-01", attestor_pks, atts)
            }
        };

        let mut st = shared_state.lock().unwrap();
        // Re-verify state after re-acquiring the lock so concurrent challenge completions, order
        // transitions/expiration, or mid-flight `keyChange` cannot resurrect `invalid` orders or
        // reset `valid` orders back to `ready`.
        let now_rfc = format_rfc3339_from_unix(unix_now_secs());
        let state_still_valid = st.authzs.get(&authz_id).is_some_and(|az| {
            let cs = if ctype_str == "dns-01" {
                &az.dns_chall_status
            } else {
                &az.http_chall_status
            };
            az.status == "pending" && cs == "processing"
        }) && st
            .orders
            .get(&order_id)
            .is_some_and(|o| o.status == "pending" && o.expires_rfc3339 > now_rfc)
            && st.accounts.get(&expected_account).is_some_and(|a| {
                a.status == AcmeAccountStatus::Valid && a.thumbprint == expected_thumbprint
            });
        if !state_still_valid {
            if let Some(az) = st.authzs.get_mut(&authz_id) {
                let cs = if ctype_str == "dns-01" {
                    &mut az.dns_chall_status
                } else {
                    &mut az.http_chall_status
                };
                if cs == "processing" {
                    *cs = "invalid".into();
                }
            }
            send_acme_problem(
                &mut stream,
                &mut st,
                409,
                "urn:ietf:params:acme:error:orderNotReady",
                "authorization, order, or account key changed while validation was in flight",
            );
            return;
        }
        let (raw_attestations, caa_error) = match attestations {
            Ok(a) => (a, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        // Re-check against the CURRENT `dacme_attestor_pks` & `dacme_quorum()` after re-acquiring
        // the lock so an empty set always fails closed and removed/rotated attestors never count.
        let threshold = st.chain.dacme_quorum();
        let mut seen_attestors = BTreeSet::new();
        let attestations: Vec<SignedNodeAcmeAttestation> = raw_attestations
            .into_iter()
            .filter(|a| {
                st.chain
                    .dacme_attestor_pks
                    .get(&a.node_id)
                    .is_some_and(|cur_pk| attestor_pks.get(&a.node_id) == Some(cur_pk))
                    && seen_attestors.insert(a.node_id)
            })
            .collect();
        if caa_error.is_some() || attestations.len() < threshold {
            if let Some(az) = st.authzs.get_mut(&authz_id) {
                az.status = "invalid".into();
                if ctype_str == "dns-01" {
                    az.dns_chall_status = "invalid".into();
                } else {
                    az.http_chall_status = "invalid".into();
                }
            }
            if let Some(ord) = st.orders.get_mut(&order_id) {
                ord.status = "invalid".into();
            }
            st.persist_snapshot();
            if let Some(e) = caa_error {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:caa", &e);
                return;
            }
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:unauthorized",
                &format!(
                    "dACME {} consensus failed for '{}': only {}/{} attestors verified",
                    ctype_str,
                    domain,
                    attestations.len(),
                    threshold
                ),
            );
            return;
        }

        let verified_count = attestations.len();
        if let Some(az) = st.authzs.get_mut(&authz_id) {
            az.status = "valid".into();
            if ctype_str == "dns-01" {
                az.dns_chall_status = "valid".into();
            } else {
                az.http_chall_status = "valid".into();
            }
            az.attestations = attestations;
            if caa_resolver.is_some() {
                az.caa_checked_unix = unix_now_secs();
            }
        }
        let all_valid = st
            .orders
            .get(&order_id)
            .map(|o| {
                o.authz_ids
                    .iter()
                    .all(|id| st.authzs.get(id).is_some_and(|a| a.status == "valid"))
            })
            .unwrap_or(false);
        if all_valid {
            if let Some(ord) = st.orders.get_mut(&order_id) {
                ord.status = "ready".into();
            }
        }
        st.persist_snapshot();
        let nonce = st.issue_nonce();
        let resp = serde_json::to_vec_pretty(&json!({
            "type": ctype_str,
            "url": format!("{}/acme/chall/{}", st.base_url, chall_id),
            "status": "valid",
            "token": token,
            "qtnDacmeVerifiedNodes": verified_count,
        }))
        .unwrap();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[
                ("Replay-Nonce", nonce),
                (
                    "Link",
                    format!("<{}/acme/authz/{}>;rel=\"up\"", st.base_url, authz_id),
                ),
            ],
            &resp,
        );
        return;
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/finalize/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Some(order) = st.orders.get(order_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "order not found");
            return;
        };
        if order.account_id != acct.account_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        // Idempotent retry path for already-settled MTC orders (`M13`):
        // - If `order.status == "valid"`, return the finalized order JSON directly without re-billing!
        // - If `order.status == "processing"` with a recorded `SettledMtcOrderProgress`, verify CSR
        //   public key match and resume checkpoint/DER completion without appending a second leaf!
        if order.status == "valid" {
            let resp = format_order_json(&st.base_url, &order);
            let nonce = st.issue_nonce();
            let loc = format!("{}/acme/order/{}", st.base_url, order_id);
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/json",
                &[("Replay-Nonce", nonce), ("Location", loc)],
                &serde_json::to_vec_pretty(&resp).unwrap(),
            );
            return;
        }
        if order.status == "processing" && st.pending_settled_mtc_orders.contains_key(order_id) {
            let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
            if let Some(csr_b64) = body_val["csr"].as_str() {
                let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
                    send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badCSR", "invalid base64url csr");
                    return;
                };
                let verified_csr = match parse_and_verify_mldsa65_csr(&csr_der) {
                    Ok(c) => c,
                    Err(e) => {
                        send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:badCSR", &e);
                        return;
                    }
                };
                let expected_pk = *st.pending_settled_mtc_orders[order_id].subject_pk;
                if verified_csr.subject_pk != expected_pk {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:badCSR",
                        "retry CSR subject public key does not match settled MTC order",
                    );
                    return;
                }
            }
            let now_unix = unix_now_secs();
            let (mut st, ready) =
                ensure_checkpoint(&shared_state, st, CheckpointFor::Order(order_id), now_unix);
            match ready.and_then(|_| st.complete_settled_mtc_order(order_id, now_unix)) {
                Ok((ord_clone, fee_json)) => {
                    let mut resp = format_order_json(&st.base_url, &ord_clone);
                    resp["qtnFeeReceipt"] = fee_json;
                    resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
                    let nonce = st.issue_nonce();
                    let loc = format!("{}/acme/order/{}", st.base_url, order_id);
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        &[("Replay-Nonce", nonce), ("Location", loc)],
                        &serde_json::to_vec_pretty(&resp).unwrap(),
                    );
                }
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                }
            }
            return;
        }
        if order.status != "ready" {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:orderNotReady",
                &format!("order status is '{}', expected 'ready'", order.status),
            );
            return;
        }
        if order.expires_rfc3339 <= format_rfc3339_from_unix(unix_now_secs()) {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:orderNotReady",
                "order has expired",
            );
            return;
        }
        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let Some(csr_b64) = body_val["csr"].as_str() else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "missing csr field");
            return;
        };
        let Ok(csr_der) = URL_SAFE_NO_PAD.decode(csr_b64) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badCSR", "invalid base64url csr");
            return;
        };
        let verified_csr = match parse_and_verify_mldsa65_csr(&csr_der) {
            Ok(c) => c,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:badCSR", &e);
                return;
            }
        };
        if !verified_csr.email_sans.is_empty() {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "unverified email SANs are forbidden in DV TLS / mTLS certificates",
            );
            return;
        }

        let (cert_profile, validity_days, validity_blocks, allow_uri_sans, mtc_track_opt) =
            match profile_spec(&order.profile_name) {
                Ok(s) => s,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:invalidProfile", &e);
                    return;
                }
            };
        if !allow_uri_sans && !verified_csr.uri_sans.is_empty() {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                "URI SANs are forbidden on public TLS profiles ('tls-server' / 'shortlived')",
            );
            return;
        }
        let mut final_uri_sans = order.uri_sans.clone();
        // Re-check URI SAN authority at finalize time (the registry may have changed since the
        // order was created): DNS-authority URIs must use a host validated in THIS order.
        for u in &order.uri_sans {
            if let Err(e) = authorize_identity_claim(
                &st.chain.identity_registry,
                u,
                acct.account_id,
                |host| order_validates_host(&order.domains, host),
            ) {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:rejectedIdentifier", &e);
                return;
            }
        }
        if !verified_csr.uri_sans.is_empty() {
            let mut cu = verified_csr.uri_sans.clone();
            cu.sort();
            cu.dedup();
            let mut ou = order.uri_sans.clone();
            ou.sort();
            ou.dedup();
            if cu != ou {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:badCSR",
                    "CSR URI SANs do not match authorized order URI identifiers",
                );
                return;
            }
            final_uri_sans = ou;
        }

        let mut csr_domains = verified_csr.dns_sans.clone();
        csr_domains.sort();
        csr_domains.dedup();
        let mut ord_domains = order.domains.clone();
        ord_domains.sort();
        ord_domains.dedup();
        if csr_domains != ord_domains {
            send_acme_problem(
                &mut stream,
                &mut st,
                403,
                "urn:ietf:params:acme:error:badCSR",
                &format!(
                    "CSR DNS SANs {:?} do not match dACME authorized identifiers {:?}",
                    csr_domains, ord_domains
                ),
            );
            return;
        }

        let cn = if verified_csr.subject.common_name.is_empty() {
            ord_domains[0].clone()
        } else {
            let lower_cn = verified_csr.subject.common_name.to_lowercase();
            if !ord_domains.contains(&lower_cn) {
                send_acme_problem(
                    &mut stream,
                    &mut st,
                    403,
                    "urn:ietf:params:acme:error:badCSR",
                    "CSR Subject CN must match one of the dACME-validated DNS SANs",
                );
                return;
            }
            lower_cn
        };
        let sanitized_subject = DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: cn,
        };

        // Every order SAN must hold its own dACME attestor quorum (re-checked here as defence in
        // depth; challenge validation only marks an authz valid once the quorum is reached).
        let caa_enforced = st.caa_resolver().is_some();
        let now_unix = unix_now_secs();
        let quorum = st.chain.dacme_quorum();
        for aid in &order.authz_ids {
            let az = &st.authzs[aid];
            if az.status != "valid" {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:orderNotReady", "incomplete authz");
                return;
            }
            // CA/B BR 3.2.2.8: CAA must have been checked within 8 hours before issuance.
            if caa_enforced && now_unix.saturating_sub(az.caa_checked_unix) > CAA_MAX_AGE_SECS {
                let detail = format!(
                    "CAA check for '{}' is older than 8 hours; create a new order",
                    az.domain
                );
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:caa", &detail);
                return;
            }
            let attestors: BTreeSet<NodeId> = az
                .attestations
                .iter()
                .map(|a| a.node_id)
                .filter(|id| st.chain.dacme_attestor_pks.contains_key(id))
                .collect();
            if attestors.len() < quorum {
                let detail = format!(
                    "authorization for '{}' holds only {}/{} dACME attestor confirmations",
                    az.domain,
                    attestors.len(),
                    quorum
                );
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &detail);
                return;
            }
        }
        let spki_der = encode_spki_ml_dsa_65(&verified_csr.subject_pk);
        let spki_sha256: Hash256 = Sha256::digest(&spki_der).into();
        let target_height = match st.chain.next_block_height() {
            Ok(h) => h,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 429, "urn:ietf:params:acme:error:rateLimited", &e);
                return;
            }
        };
        let expires_at = target_height + validity_blocks;
        let finalize_utc = x509_now_utc();
        let (nb_unix, na_unix, not_before_utc, not_after_utc) = leaf_validity_window(validity_days);
        let sponsor = st.resolve_sponsor(&acct);

        // ---------------------------------------------------------------------
        // Branch A: Standard IETF PLANTS Merkle Tree Certificate (`mtc*`) (`W4.4`)
        // ---------------------------------------------------------------------
        if let Some(mtc_track) = mtc_track_opt {
            let finalize_gas = if mtc_track == MtcCaTrack::TrackAPublicWebPki {
                GAS_COST_MTC_SHORTLIVED
            } else {
                GAS_COST_MTC_ENTRY
            };
            if let Err(e) =
                st.chain
                    .preflight_gateway_fee(acct.account_id, sponsor.clone(), finalize_gas)
            {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
                return;
            }
            let aia_url = format!("{}/pki/mtc/{}/ca.pem", st.base_url, mtc_track.slug());
            let tbs_entry = match (TbsCertLogEntryParams {
                issuer_ca_id: mtc_track.ca_id(QTN_DEFAULT_PEN),
                track: mtc_track,
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                common_name: sanitized_subject.common_name.clone(),
                dns_sans: csr_domains.clone(),
                ip_sans: Vec::new(),
                uri_sans: final_uri_sans.clone(),
                email_sans: Vec::new(),
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256,
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: Some(aia_url),
            })
            .encode_entry()
            {
                Ok(e) => e,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:badCSR", &e);
                    return;
                }
            };
            let tbs_entry_der = tbs_entry.to_der_sequence();
            let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry.clone());
            let entry_tls = match mtc_entry.encode() {
                Ok(b) => b,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badCSR", &e);
                    return;
                }
            };
            let log_no = st.chain.cert_registry.mtc_logs.current_log_number(mtc_track);
            let index = st
                .chain
                .cert_registry
                .mtc_logs
                .current_log(mtc_track)
                .tree_size();
            let serial_u64 = match encode_mtc_serial(log_no, index) {
                Ok(s) => s,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                    return;
                }
            };
            let serial_be = serial_u64.to_be_bytes().to_vec();
            let smt_key = cert_smt_key(
                &mtc_issuer_ski_20(&mtc_track.ca_id(QTN_DEFAULT_PEN)),
                &serial_be,
            );
            let rec = CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be.clone()),
                subject_dn: sanitized_subject.display_dn(),
                spki_sha256: ByteArray::new(spki_sha256),
                logged_at_height: target_height,
                updated_at_height: target_height,
                expires_at_height: expires_at,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: na_unix,
            };

            let superseded_mtc_serials: Vec<Vec<u8>> = final_uri_sans
                .iter()
                .filter_map(|uri| {
                    st.chain
                        .identity_registry
                        .get(uri)
                        .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                        .map(|r| r.serial_bytes.to_vec())
                })
                .collect();
            let mut ops: Vec<SystemOp> = final_uri_sans
                .iter()
                .map(|uri| SystemOp::SupersedeIdentity {
                    height: target_height,
                    revocation_utc: finalize_utc.clone(),
                    identity_uri: uri.clone(),
                })
                .collect();
            ops.push(SystemOp::AppendMtcLogEntry {
                track: mtc_track,
                expected_log_number: log_no,
                expected_index: index,
                entry_tls: ByteBuf::from(entry_tls),
                record_key: ByteArray::new(smt_key),
                height: target_height,
                record: rec,
                owner: acct.account_id,
            });
            ops.extend(
                csr_domains
                    .iter()
                    .map(|d| format!("dns:{}", d))
                    .chain(final_uri_sans.iter().cloned())
                    .map(|uri| SystemOp::BindIdentity {
                        record_key: ByteArray::new(smt_key),
                        height: target_height,
                        owner: acct.account_id,
                        identity_uri: uri,
                    }),
            );

            let fee_rcpt: GatewayFeeReceipt = match st.chain.settle_gateway_operation(
                GATEWAY_PROPOSER_ACCOUNT,
                GatewayOperation {
                    payer_account: acct.account_id,
                    sponsor,
                    gas_cost: finalize_gas,
                    note: format!("acme-finalize-mtc:{}:{}", order.profile_name, ord_domains.join(",")),
                    ops,
                    at_height: Some(target_height),
                },
            ) {
                Ok((blk, r)) => {
                    st.certify_smt_root(blk.height, blk.state_root);
                    r
                }
                Err(e) => {
                    let (code, kind) = gateway_op_problem(&e);
                    send_acme_problem(&mut stream, &mut st, code, kind, &e);
                    return;
                }
            };
            for old_s in superseded_mtc_serials {
                st.note_revoked_cert_serial(&old_s);
            }
            st.sync_block_header_snapshot();
            st.sync_mtc_http_view();

            // Persist committed leaf position & fee receipt BEFORE attempting external cosigning
            // or DER assembly so any post-settlement error or crash resumes idempotently (`M13`):
            let cert_id = st.random_id("cert");
            let fee_rcpt_json = serde_json::to_string(&fee_rcpt).unwrap_or_else(|_| "{}".into());
            st.pending_settled_mtc_orders.insert(
                order_id.to_string(),
                SettledMtcOrderProgress {
                    order_id: order_id.to_string(),
                    cert_id,
                    track: mtc_track,
                    log_number: log_no,
                    index,
                    serial_u64,
                    tbs_entry_der: ByteBuf::from(tbs_entry_der),
                    spki_der: ByteBuf::from(spki_der),
                    subject_pk: ByteArray::new(verified_csr.subject_pk),
                    not_before_unix: nb_unix,
                    not_after_unix: na_unix,
                    fee_receipt_json: fee_rcpt_json,
                },
            );
            if let Some(ord_mut) = st.orders.get_mut(order_id) {
                ord_mut.status = "processing".into();
            }
            st.persist_snapshot();

            let (mut st, ready) =
                ensure_checkpoint(&shared_state, st, CheckpointFor::Order(order_id), now_unix);
            match ready.and_then(|_| st.complete_settled_mtc_order(order_id, now_unix)) {
                Ok((ord_clone, fee_json)) => {
                    let mut resp = format_order_json(&st.base_url, &ord_clone);
                    resp["qtnFeeReceipt"] = fee_json;
                    resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
                    let nonce = st.issue_nonce();
                    let loc = format!("{}/acme/order/{}", st.base_url, order_id);
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        "application/json",
                        &[("Replay-Nonce", nonce), ("Location", loc)],
                        &serde_json::to_vec_pretty(&resp).unwrap(),
                    );
                }
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                }
            }
            return;
        }

        // ---------------------------------------------------------------------
        // Branch B: Threshold-Signed `ML-DSA-65` X.509v3 Certificate
        // ---------------------------------------------------------------------
        let signer_set: Vec<NodeId> = (1..=st.chain.ica_transcript.threshold as u32).collect();
        let serial_be = generate_random_serial_16(&mut st.rng);
        let smt_key = cert_smt_key(&st.chain.ica_ski, &serial_be);
        let rec = CtCertRecord {
            serial_bytes: ByteBuf::from(serial_be.clone()),
            subject_dn: sanitized_subject.display_dn(),
            spki_sha256: ByteArray::new(spki_sha256),
            logged_at_height: target_height,
            updated_at_height: target_height,
            expires_at_height: expires_at,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: na_unix,
        };
        let cdp_url = format!("{}/pki/crl.pem", st.base_url);
        let aia_url = format!("{}/pki/ica.pem", st.base_url);
        let tbs_der = build_tbs_certificate_der(&TbsCertParams {
            serial_be: serial_be.clone(),
            issuer: st.chain.ica_dn.clone(),
            subject: sanitized_subject,
            not_before_utc,
            not_after_utc,
            subject_pk: verified_csr.subject_pk,
            issuer_ski: st.chain.ica_ski,
            profile: cert_profile,
            dns_sans: csr_domains.clone(),
            email_sans: vec![],
            uri_sans: final_uri_sans.clone(),
            crl_dp_url: Some(cdp_url),
            ca_issuers_url: Some(aia_url),
        });

        let finalize_gas = if order.profile_name == "shortlived" {
            GAS_COST_THRESHOLD_X509_SHORTLIVED
        } else {
            GAS_COST_THRESHOLD_X509
        };
        if let Err(e) = st
            .chain
            .preflight_gateway_fee(acct.account_id, sponsor.clone(), finalize_gas)
        {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", &e);
            return;
        }

        let (sig_bytes, _win_slot) = match st.p2p_threshold_sign_tbs(&signer_set, &tbs_der) {
            Ok(s) => s,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                return;
            }
        };

        let superseded_x509_serials: Vec<Vec<u8>> = final_uri_sans
            .iter()
            .filter_map(|uri| {
                st.chain
                    .identity_registry
                    .get(uri)
                    .and_then(|reg| st.chain.cert_registry.records.get(&*reg.record_key))
                    .map(|r| r.serial_bytes.to_vec())
            })
            .collect();
        let mut ops: Vec<SystemOp> = final_uri_sans
            .iter()
            .map(|uri| SystemOp::SupersedeIdentity {
                height: target_height,
                revocation_utc: finalize_utc.clone(),
                identity_uri: uri.clone(),
            })
            .collect();
        ops.push(SystemOp::UpsertCertRecord {
            record_key: ByteArray::new(smt_key),
            height: target_height,
            record: rec,
        });
        ops.push(SystemOp::SetCertOwner {
            serial_be: ByteBuf::from(serial_be.clone()),
            owner: acct.account_id,
        });
        ops.extend(
            csr_domains
                .iter()
                .map(|d| format!("dns:{}", d))
                .chain(final_uri_sans.iter().cloned())
                .map(|uri| SystemOp::BindIdentity {
                    record_key: ByteArray::new(smt_key),
                    height: target_height,
                    owner: acct.account_id,
                    identity_uri: uri,
                }),
        );
        let fee_rcpt: GatewayFeeReceipt = match st.chain.settle_gateway_operation(
            GATEWAY_PROPOSER_ACCOUNT,
            GatewayOperation {
                payer_account: acct.account_id,
                sponsor,
                gas_cost: finalize_gas,
                note: format!("acme-finalize:{}:{}", order.profile_name, ord_domains.join(",")),
                ops,
                at_height: Some(target_height),
            },
        ) {
            Ok((blk, r)) => {
                st.certify_smt_root(blk.height, blk.state_root);
                r
            }
            Err(e) => {
                let (code, kind) = gateway_op_problem(&e);
                send_acme_problem(&mut stream, &mut st, code, kind, &e);
                return;
            }
        };
        for old_s in superseded_x509_serials {
            st.note_revoked_cert_serial(&old_s);
        }
        st.sync_block_header_snapshot();
        st.roll_mtc_tree_head();

        let leaf_der = assemble_x509_certificate_der(&tbs_der, &sig_bytes);
        let full_chain_pem = format!(
            "{}{}{}",
            to_pem("CERTIFICATE", &leaf_der),
            to_pem("CERTIFICATE", &st.chain.ica_cert_der),
            to_pem("CERTIFICATE", &st.chain.root_cert_der)
        );
        let cert_id = st.random_id("cert");
        let serial_hex = hex::encode(&serial_be);
        let ari_cert_id = match compute_rfc9773_cert_id_from_der(&leaf_der) {
            Ok(id) => id,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                return;
            }
        };

        let offloaded_leaf = match st.persist_offloaded_cert_der(&cert_id, &leaf_der) {
            Ok(flag) => flag,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                return;
            }
        };
        if !offloaded_leaf {
            st.issued_certs_pem_chain
                .insert(cert_id.clone(), full_chain_pem);
        }
        st.cert_id_to_account.insert(cert_id.clone(), acct.account_id);
        st.cert_ari_by_serial
            .insert(serial_be.clone(), ari_cert_id.clone());
        st.cert_ari_by_id.insert(
            ari_cert_id.clone(),
            CertAriMeta {
                serial_be: ByteBuf::from(serial_be),
                cert_id: cert_id.clone(),
                ari_cert_id: ari_cert_id.clone(),
                profile_name: order.profile_name,
                not_before_unix: nb_unix,
                not_after_unix: na_unix,
                revoked: false,
            },
        );
        let ord_mut = st.orders.get_mut(order_id).unwrap();
        ord_mut.status = "valid".into();
        ord_mut.cert_id = Some(cert_id);
        ord_mut.cert_serial_hex = Some(serial_hex);
        ord_mut.ari_cert_id = Some(ari_cert_id);
        let ord_clone = ord_mut.clone();
        st.metrics_certs_issued += 1;
        st.prune_expired_ephemeral_acme_state(unix_now_secs());
        st.persist_snapshot();

        let mut resp = format_order_json(&st.base_url, &ord_clone);
        resp["qtnFeeReceipt"] = serde_json::to_value(&fee_rcpt).unwrap();
        resp["qtnMtcWindowId"] = json!(st.mtc_window_id);
        let nonce = st.issue_nonce();
        let loc = format!("{}/acme/order/{}", st.base_url, order_id);
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce), ("Location", loc)],
            &serde_json::to_vec_pretty(&resp).unwrap(),
        );
        return;
    }

    if let Some(order_id) = req.path.strip_prefix("/acme/order/") {
        let mut st = shared_state.lock().unwrap();
        let (caller, _) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
            return;
        };
        let Some(mut order) = st.orders.get(order_id).cloned() else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "order not found");
            return;
        };
        if order.account_id != acct.account_id {
            send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
            return;
        }
        if order.status == "processing" && st.pending_settled_mtc_orders.contains_key(order_id) {
            let now = unix_now_secs();
            let (guard, ready) =
                ensure_checkpoint(&shared_state, st, CheckpointFor::Order(order_id), now);
            st = guard;
            if let Ok((completed, _)) =
                ready.and_then(|_| st.complete_settled_mtc_order(order_id, now))
            {
                order = completed;
            }
        }
        let resp = format_order_json(&st.base_url, &order);
        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            &serde_json::to_vec_pretty(&resp).unwrap(),
        );
        return;
    }

    if let Some(cert_rest) = req.path.strip_prefix("/acme/cert/") {
        let mut st = shared_state.lock().unwrap();
        let is_landmark_req = cert_rest.ends_with("/landmark");
        let cert_id = cert_rest.strip_suffix("/landmark").unwrap_or(cert_rest);

        if !(is_landmark_req && req.method == "GET") {
            let (caller, _) = match verify_acme_jws(&mut st, &req.path, &req.body, false) {
                Ok(v) => v,
                Err((c, t, d)) => {
                    send_acme_problem(&mut stream, &mut st, c, &t, &d);
                    return;
                }
            };
            let VerifiedJwsCaller::ExistingAccount(acct) = caller else {
                return;
            };
            if st.cert_id_to_account.get(cert_id) != Some(&acct.account_id) {
                send_acme_problem(&mut stream, &mut st, 403, "urn:ietf:params:acme:error:unauthorized", "wrong account");
                return;
            }
        }

        if is_landmark_req {
            let Some(meta) = st.issued_mtc_certs.get(cert_id).cloned() else {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "MTC cert not found");
                return;
            };
            let now_unix = unix_now_secs();
            let retry_after = st.seconds_until_next_landmark(meta.track, now_unix);
            let Some(log) = st
                .chain
                .cert_registry
                .mtc_logs
                .log(meta.track, meta.log_number)
            else {
                send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "MTC log retired");
                return;
            };
            let Some((lm_no, sub)) = log.landmarks.select_landmark_subtree_for_index(meta.index) else {
                let nonce = st.issue_nonce();
                let body = serde_json::to_vec_pretty(&json!({
                    "status": "pending-landmark",
                    "certId": meta.cert_id,
                    "track": meta.track.slug(),
                    "logNumber": meta.log_number,
                    "entryIndex": meta.index,
                    "retryAfterSeconds": retry_after,
                }))
                .unwrap();
                write_http_response(
                    &mut stream,
                    202,
                    "Accepted",
                    "application/json",
                    &[
                        ("Replay-Nonce", nonce),
                        ("Retry-After", retry_after.to_string()),
                    ],
                    &body,
                );
                return;
            };
            let inc_proof = match log.build_inclusion_proof(sub.start, sub.end, meta.index) {
                Ok(p) => p,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                    return;
                }
            };
            // The log commits the SPKI hash. Rebuild the exact ML-DSA SPKI
            // from the retained subject key and let assembly check that hash.
            let tbs_result = if meta.tbs_entry_der.is_empty() {
                log.get_entry(meta.index)
                    .and_then(|entry| match entry.payload {
                        MtcLogEntryPayload::TbsCertEntry(tbs) => Ok(tbs),
                        _ => Err("MTC_CERT_ENTRY_MISSING".into()),
                    })
            } else {
                TbsCertificateLogEntry::from_full_der(&meta.tbs_entry_der)
            };
            let tbs_entry = match tbs_result {
                Ok(t) => t,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                    return;
                }
            };
            let lm_der = match assemble_landmark_relative_mtc_x509_der(
                &tbs_entry,
                Vec::new(),
                meta.log_number,
                meta.index,
                &encode_spki_ml_dsa_65(&meta.subject_pk),
                sub.start,
                sub.end,
                inc_proof,
            ) {
                Ok(d) => d,
                Err(e) => {
                    send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
                    return;
                }
            };
            let pem = to_pem("CERTIFICATE", &lm_der);
            let nonce = st.issue_nonce();
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/pem-certificate-chain",
                &[
                    ("Replay-Nonce", nonce),
                    ("X-MTC-Landmark-Number", lm_no.to_string()),
                ],
                pem.as_bytes(),
            );
            return;
        }

        let Some(pem) = st.load_issued_cert_pem_chain(cert_id) else {
            send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", "cert not found");
            return;
        };
        let is_mtc = st.issued_mtc_certs.contains_key(cert_id);
        let base_url = st.base_url.clone();
        let nonce = st.issue_nonce();
        if is_mtc {
            let link = format!(
                "<{}/acme/cert/{}/landmark>; rel=\"acme-optional-alternate\"",
                base_url, cert_id
            );
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/pem-certificate-chain",
                &[("Replay-Nonce", nonce), ("Link", link)],
                pem.as_bytes(),
            );
        } else {
            write_http_response(
                &mut stream,
                200,
                "OK",
                "application/pem-certificate-chain",
                &[("Replay-Nonce", nonce)],
                pem.as_bytes(),
            );
        }
        return;
    }

    if req.path == "/acme/revoke-cert" {
        let mut st = shared_state.lock().unwrap();
        let (caller, payload) = match verify_acme_jws(&mut st, &req.path, &req.body, true) {
            Ok(v) => v,
            Err((c, t, d)) => {
                send_acme_problem(&mut stream, &mut st, c, &t, &d);
                return;
            }
        };
        let body_val: Value = serde_json::from_slice(&payload).unwrap_or_else(|_| json!({}));
        let Some(cert_b64) = body_val["certificate"].as_str() else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "missing certificate field");
            return;
        };
        // CA/B BR §7.2.2: subscribers may only use reasons 0, 1, 3, 4, 5 and 9 (no
        // cACompromise, certificateHold, removeFromCRL or aACompromise). Non-integer / negative
        // values are rejected instead of being silently coerced to 0 (`unspecified`).
        let reason_u64 = match body_val.get("reason") {
            None | Some(Value::Null) => 0u64,
            Some(v) => match v.as_u64() {
                Some(n) => n,
                None => {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        400,
                        "urn:ietf:params:acme:error:badRevocationReason",
                        "INVALID_REVOCATION_REASON: 'reason' must be a non-negative integer",
                    );
                    return;
                }
            },
        };
        let reason_code = match u8::try_from(reason_u64)
            .map_err(|_| format!("INVALID_REVOCATION_REASON: reasonCode {} out of range", reason_u64))
            .and_then(|r| validate_subscriber_revocation_reason(r).map(|()| r))
        {
            Ok(r) => r,
            Err(e) => {
                send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:badRevocationReason", &e);
                return;
            }
        };
        let Ok(cert_der) = URL_SAFE_NO_PAD.decode(cert_b64) else {
            send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:malformed", "invalid base64url certificate");
            return;
        };
        let (serial_be, cert_pk) = match verify_and_extract_x509_cert_serial_and_pk(
            &cert_der,
            &st.chain.ica_transcript.pk_bytes,
        ) {
            Ok(v) => v,
            Err(x509_err) => {
                // Also support revoking standard IETF PLANTS `id-alg-mtcProof` MTCs at `0 Gas`:
                let now_unix = unix_now_secs();
                let mut mtc_verified = None;
                if let Ok((s_u64, spk)) = extract_mtc_x509_serial_and_mldsa65_pk(&cert_der) {
                    for track in [
                        MtcCaTrack::TrackAPublicWebPki,
                        MtcCaTrack::TrackBSovereignAgent,
                    ] {
                        if let Ok(ctx) = st.build_mtc_verifier_context(track, now_unix) {
                            match verify_mtc_certificate(&cert_der, &ctx, now_unix) {
                                Ok(_) => {
                                    mtc_verified = Some((s_u64.to_be_bytes().to_vec(), spk));
                                    break;
                                }
                                Err(crate::mtc_plants::MtcVerifyError::SerialRevoked(_)) => {
                                    let sb = s_u64.to_be_bytes().to_vec();
                                    if st.unpersisted_revocations.contains(&sb) {
                                        mtc_verified = Some((sb, spk));
                                        break;
                                    }
                                    send_acme_problem(
                                        &mut stream,
                                        &mut st,
                                        400,
                                        "urn:ietf:params:acme:error:alreadyRevoked",
                                        "certificate has already been revoked",
                                    );
                                    return;
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                match mtc_verified {
                    Some(v) => v,
                    None => {
                        send_acme_problem(
                            &mut stream,
                            &mut st,
                            403,
                            "urn:ietf:params:acme:error:unauthorized",
                            &x509_err,
                        );
                        return;
                    }
                }
            }
        };

        let billing_acct: Option<AccountId> = match caller {
            VerifiedJwsCaller::NewOrJwk { decoded, .. } => {
                if decoded != DecodedAcmeKey::MlDsa65(cert_pk) {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        "JWK does not match certificate public key",
                    );
                    return;
                }
                // Emergency self-revocation by compromised cert key: bill owning account if known
                st.chain.cert_owners.get(&serial_be).copied()
            }
            VerifiedJwsCaller::ExistingAccount(acct) => {
                if st.chain.cert_owners.get(&serial_be) != Some(&acct.account_id) {
                    send_acme_problem(
                        &mut stream,
                        &mut st,
                        403,
                        "urn:ietf:params:acme:error:unauthorized",
                        "ACME account does not own this certificate",
                    );
                    return;
                }
                Some(acct.account_id)
            }
        };

        let smt_key = leaf_or_mtc_cert_smt_key(&st.chain.ica_ski, QTN_DEFAULT_PEN, &serial_be);
        let is_traditional_ica_cert = smt_key == cert_smt_key(&st.chain.ica_ski, &serial_be);
        let rev_utc = x509_now_utc();
        // If a previous revocation attempt succeeded in memory but failed disk persistence (`M13`),
        // allow an idempotent retry to flush persistence instead of rejecting with `alreadyRevoked`.
        let retrying_unpersisted = st.unpersisted_revocations.contains(&serial_be);
        let mut already_applied = false;
        if retrying_unpersisted {
            already_applied = true;
        } else {
            // The revocation is applied and journaled first: it is NEVER blocked by billing or by the
            // block rate (public WebPKI rule). The blocks below seal it; if none can be produced right
            // now, the next block will.
            let target_height = st.chain.next_block_height().unwrap_or(st.chain.height + 1);
            if let Err(e) = st.chain.apply_system_op(SystemOp::RevokeCertRecord {
                record_key: ByteArray::new(smt_key),
                height: target_height,
                reason_code,
                revocation_utc: rev_utc.clone(),
            }) {
                if e.contains("already revoked") {
                    send_acme_problem(&mut stream, &mut st, 400, "urn:ietf:params:acme:error:alreadyRevoked", "certificate has already been revoked");
                } else {
                    send_acme_problem(&mut stream, &mut st, 404, "urn:ietf:params:acme:error:malformed", &e);
                }
                return;
            }
        }

        if !already_applied {
            // Settle the revocation fee when balance / sponsor permit; otherwise fall back to a
            // protocol-subsidized 0-Gas block (key-compromise revocation by the certificate key).
            if let Some(owner_id) = billing_acct {
                let sponsor = st
                    .accounts
                    .get(&owner_id)
                    .and_then(|m| st.resolve_sponsor(m));
                let res = st.chain.settle_gateway_operation(
                    GATEWAY_PROPOSER_ACCOUNT,
                    GatewayOperation {
                        payer_account: owner_id,
                        sponsor,
                        gas_cost: GAS_COST_REVOCATION,
                        note: format!("acme-revoke:{}", hex::encode(&serial_be)),
                        ..Default::default()
                    },
                );
                if res.is_err() {
                    let _ = st.chain.settle_gateway_operation(
                        GATEWAY_PROPOSER_ACCOUNT,
                        GatewayOperation {
                            payer_account: owner_id,
                            note: format!("acme-emergency-revoke:{}", hex::encode(&serial_be)),
                            ..Default::default()
                        },
                    );
                }
            } else {
                let _ = st.chain.produce_and_finalize_block(GATEWAY_PROPOSER_ACCOUNT, vec![]);
            }

            // Always update ARI, incremental MTC revocation index, certified state root, and MTC tree head
            // BEFORE persistence so even during a disk outage in-memory status immediately reflects revocation.
            if let Some(ari_id) = st.cert_ari_by_serial.get(&serial_be).cloned() {
                if let Some(meta) = st.cert_ari_by_id.get_mut(&ari_id) {
                    meta.revoked = true;
                }
            }
            st.note_revoked_cert_serial(&serial_be);
            let cur_h = st.chain.height;
            let v8_root = st.chain.v8_state_root();
            st.sync_block_header_snapshot();
            st.certify_smt_root(cur_h, v8_root);
            st.roll_mtc_tree_head();
            st.metrics_certs_revoked += 1;
        }
        let crl_res = if is_traditional_ica_cert {
            let r = st.rebuild_and_sign_crl(&rev_utc);
            if r.is_err() {
                st.crl_this_update_unix = 0; // force retry on next GET /pki/crl.pem
            }
            r
        } else {
            Ok(())
        };
        if let Err(persist_err) = st.try_persist_snapshot() {
            // Keep the revocation active in memory (`M13`), mark serial for idempotent retry, and
            // surface HTTP 503 instead of falsely confirming durability with HTTP 200!
            st.unpersisted_revocations.insert(serial_be);
            send_acme_problem(
                &mut stream,
                &mut st,
                503,
                "urn:ietf:params:acme:error:serverInternal",
                &format!("REVOCATION_PERSISTENCE_FAILED: {persist_err}"),
            );
            return;
        }
        if let Err(e) = crl_res {
            st.unpersisted_revocations.insert(serial_be);
            send_acme_problem(&mut stream, &mut st, 500, "urn:ietf:params:acme:error:serverInternal", &e);
            return;
        }
        st.unpersisted_revocations.remove(&serial_be);

        let nonce = st.issue_nonce();
        write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json",
            &[("Replay-Nonce", nonce)],
            b"",
        );
        return;
    }

    let mut st = shared_state.lock().unwrap();
    send_acme_problem(
        &mut stream,
        &mut st,
        404,
        "urn:ietf:params:acme:error:malformed",
        "unknown endpoint",
    );
}
