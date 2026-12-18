//! `qtn-cli` (`v0.5.0`) — Zero-Dependency User & Developer CLI for QuantumTrust Network.
//!
//! Supports:
//! - Post-quantum `ML-DSA-65` (`COSE -49`, RFC 9964) & classical `ES256` (`COSE -7`, P-256) keygen
//! - High-speed parallel zero-private-key vanity `AccountId` mining (`vanity`, `keygen --prefix/--suffix`)
//! - Devnet faucet funding & account inspection (balances, pure-BME `Gas`, `COSE_Key`)
//! - Signed `COSE_Sign1` on-chain transactions via **CBOR (`application/cbor`, `cbor2`)** or JSON:
//!   `burn-gas`, `transfer-gas`, `transfer`, `bond`, `unbond`, `claim`, `delegate`, `undelegate`,
//!   `add-key`, `revoke-key`, `register-account`, `set-guardian`
//! - Track B **`PQ-ICCSA`** register / rotate / get / revoke (JWS authenticated)
//! - Track B **Module-MP12 Offline `PQ-vetKD` V3** (`vetkd keygen-tpk|encrypt|extract-key|recover-key|decrypt|derive`)
//! - Dual-Track **IETF PLANTS MTC** (`draft-ietf-plants-merkle-tree-certs-09`) `C2SP mtc-tlog` fetch
//! - Offline cryptographic **`verify cert`** (RFC 9881 `ML-DSA-65`) and **`mtc-verify` / `verify mtc`**
//!   (mandatory clock-anchored 12-step IETF PLANTS verifier for Standalone & 0-sig Landmark-Relative MTCs)

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use p256::ecdsa::signature::Signer as P256Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use qtn_core::account_id::{
    canonicalize_public_key_bytes, mine_vanity_account_id, parse_u128_nonce_str,
    try_derive_user_account_id, VanityFilter,
};
use qtn_core::acme_server::{
    AcmeJwk, IccsaRegisterRequest, IccsaRevokeRequest, KeyedVetKdDeriveHttpRequest,
    VetKdDeriveHttpRequest,
};
use qtn_core::block::{L1LandmarkAuthProof, L1LandmarkRecord};
use qtn_core::chain_kernel::{
    sign_account_registration_pop, sign_passkey_tx_for_chain, AccountId, CosePasskeyAlg,
    PasskeyCredential, SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
};
use qtn_core::csr::{parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
use qtn_core::light_client::{
    compute_simplex_validator_set_digest, sha3_256_digest, verify_account_proof_json,
    verify_l1_landmark_record, verify_qmdb_verifiable_state_proof_cbor,
    verify_randomness_beacon_proof_cbor, verify_randomness_beacon_proof_json,
    verify_timestamp_token_cbor, verify_timestamp_token_json, SimplexStateProofCbor,
    SimplexVerifierTrust, TrustedLandmarkAnchor,
};
use qtn_core::mtc_plants::tiled_log::MtcCheckpoint;
use qtn_core::mtc_plants::{
    extract_mtc_x509_serial_and_spki, is_valid_subtree_in_tree,
    parse_unsigned_mtc_ca_certificate_der, verify_mtc_certificate,
    verify_mtc_revocation_status_signature, verify_subtree_consistency_proof, MtcAuthMode,
    MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext, RevokedSerialRange, TrustedCosignerKey,
    TrustedLandmarkSubtree,
};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, generate_transport_keypair, try_pq_vetkd_encrypt,
    vetkd_ibe_decrypt, AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqTransportSecretKey,
    PqVetKdCiphertext, PqVetKdMasterPublicKey, TransportKeyRef, ValidatedVetKdMpk,
    VetKdDerivedIdentityKeyV3, VetKdEnvelope, VetKdIdentityScope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
};
use zeroize::{Zeroize, Zeroizing};
use qtn_core::ring::os_seeded_rng;
use qtn_core::time_util::unix_now_secs;
use qtn_core::x509::from_pem;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

const DEFAULT_URL: &str = "http://127.0.0.1:18880";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct KeyFile {
    version: u32,
    cred_id: String,
    alg: String, // "ML-DSA-65" | "ES256"
    account_id: String,
    derivation_nonce: String,
    public_key_hex: String,
    secret_key_hex: String,
    cose_key_cbor_hex: String,
    jwk: AcmeJwk,
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        self.secret_key_hex.zeroize();
    }
}

impl KeyFile {
    fn load(path: &str) -> Result<Self, String> {
        let data = Zeroizing::new(
            fs::read_to_string(path).map_err(|e| format!("read key file {}: {}", path, e))?,
        );
        if let Ok(raw_val) = serde_json::from_str::<Value>(&data) {
            if let Some(v) = raw_val.get("version").and_then(Value::as_u64) {
                if v != 5 {
                    return Err(format!(
                        "unsupported keyfile {} version {} (expected 5 for v0.5.0 unified AccountId; re-generate with `qtn-cli keygen`)",
                        path, v
                    ));
                }
            }
        }
        serde_json::from_str(&data).map_err(|e| format!("parse key file {}: {}", path, e))
    }

    fn save(&self, path: &str) -> Result<(), String> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let body = Zeroizing::new(serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?);
        // Create the secret key file with mode 0600 at open(2) time (no world-readable window),
        // writing through a sibling temp file + rename so a crash never leaves a torn key file.
        let tmp = format!("{}.tmp", path);
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp).map_err(|e| format!("create {}: {}", tmp, e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("chmod {}: {}", tmp, e))?;
            }
            f.write_all(&body).map_err(|e| format!("write {}: {}", tmp, e))?;
            f.sync_all().map_err(|e| format!("fsync {}: {}", tmp, e))?;
        }
        fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {}", tmp, path, e))?;
        Ok(())
    }

    fn account_id(&self) -> Result<AccountId, String> {
        AccountId::from_base64url(&self.account_id).map_err(|e| e.to_string())
    }

    fn derivation_nonce(&self) -> Result<u128, String> {
        parse_u128_nonce_str(&self.derivation_nonce)
    }

    fn acme_kid(&self, base_url: &str) -> String {
        format!("{}/acme/acct/{}", base_url.trim_end_matches('/'), self.account_id)
    }

    fn sign_registration_pop(&self, chain_id: &str, pq_lock: bool) -> Result<Vec<u8>, String> {
        let acct_id = self.account_id()?;
        let dnonce = self.derivation_nonce()?;
        let mut sk_raw =
            Zeroizing::new(hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?);
        let pop = match self.alg.as_str() {
            "ML-DSA-65" => {
                let mut sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                sk_raw.zeroize();
                let sk_res = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr);
                sk_arr.zeroize();
                let sk = sk_res.map_err(|_| "malformed ML-DSA-65 secret key")?;
                sign_account_registration_pop(
                    chain_id,
                    acct_id,
                    dnonce,
                    &self.cred_id,
                    pq_lock,
                    Some(&sk),
                    None,
                )
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&sk_raw)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                sign_account_registration_pop(
                    chain_id,
                    acct_id,
                    dnonce,
                    &self.cred_id,
                    pq_lock,
                    None,
                    Some(&sk),
                )
            }
            other => return Err(format!("unsupported alg '{}'", other)),
        };
        Ok(pop)
    }

    fn cose_alg(&self) -> Result<CosePasskeyAlg, String> {
        match self.alg.as_str() {
            "ML-DSA-65" => Ok(CosePasskeyAlg::MlDsa65PostQuantum),
            "ES256" => Ok(CosePasskeyAlg::Es256Classical),
            other => Err(format!("unsupported key alg '{}'", other)),
        }
    }

    fn to_credential(&self) -> Result<PasskeyCredential, String> {
        Ok(PasskeyCredential {
            cred_id: self.cred_id.clone(),
            alg: self.cose_alg()?,
            public_key_bytes: hex::decode(&self.public_key_hex)
                .map_err(|e| e.to_string())?
                .into(),
        })
    }

    fn sign_jws_bytes(&self, signing_input: &[u8]) -> Result<Vec<u8>, String> {
        let mut sk_raw =
            Zeroizing::new(hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?);
        match self.alg.as_str() {
            "ML-DSA-65" => {
                let mut sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                sk_raw.zeroize();
                let sk_res = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr);
                sk_arr.zeroize();
                let sk = sk_res.map_err(|_| "malformed ML-DSA-65 secret key")?;
                Ok(sk
                    .try_sign(signing_input, b"")
                    .map_err(|_| "ML-DSA-65 JWS sign failed")?
                    .to_vec())
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&sk_raw)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                let sig: P256Signature = sk.sign(signing_input);
                Ok(sig.to_bytes().to_vec())
            }
            other => Err(format!("unsupported alg '{}'", other)),
        }
    }

    fn sign_passkey_tx_payload(
        &self,
        chain_id: &str,
        nonce: u64,
        payload: SystemPrimitivePayload,
    ) -> Result<qtn_core::chain_kernel::SignedPasskeyTx, String> {
        let sender = self.account_id()?;
        let mut sk_raw =
            Zeroizing::new(hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?);
        let tx = match self.alg.as_str() {
            "ML-DSA-65" => {
                let mut sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                sk_raw.zeroize();
                let sk_res = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr);
                sk_arr.zeroize();
                let sk = sk_res.map_err(|_| "malformed ML-DSA-65 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    Some(&sk),
                    None,
                )
            }
            "ES256" => {
                let sk = P256SigningKey::from_slice(&sk_raw)
                    .map_err(|_| "malformed NIST P-256 secret key")?;
                sign_passkey_tx_for_chain(
                    chain_id,
                    sender,
                    &self.cred_id,
                    nonce,
                    payload,
                    None,
                    Some(&sk),
                )
            }
            other => return Err(format!("unsupported alg '{}'", other)),
        };
        Ok(tx)
    }
}

struct HttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

const HTTP_ROUTING_HINT: &str = "For HTTPS, pass --url http://<host:port> (or --log-prefix http://...) to route via a local gateway or TLS terminator";

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("qtn-cli supports http:// URLs. {HTTP_ROUTING_HINT}"))?;
    match rest.split_once('/') {
        Some((host, path)) => Ok((host.to_string(), format!("/{}", path))),
        None => Ok((rest.to_string(), "/".to_string())),
    }
}

fn http_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
) -> Result<HttpResp, String> {
    http_until(
        method,
        url,
        content_type,
        accept,
        body,
        Instant::now() + Duration::from_secs(90),
    )
}
fn http_until(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
    deadline: Instant,
) -> Result<HttpResp, String> {
    const LIMIT: usize = 16 * 1024 * 1024 + 16384;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "HTTP deadline expired".to_string())
    };
    if url.bytes().any(|b| b <= 32 || b == 127) {
        return Err("invalid HTTP URL".into());
    }
    let (host_port, path) = parse_http_url(url)?;
    let addr = if host_port.contains(':') {
        host_port.clone()
    } else {
        format!("{}:80", host_port)
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(
                addr.to_socket_addrs()
                    .map(|addresses| addresses.collect::<Vec<_>>()),
            );
        })
        .map_err(|e| e.to_string())?;
    let addresses = rx
        .recv_timeout(left()?)
        .map_err(|_| "DNS timeout")?
        .map_err(|e| e.to_string())?;
    let mut conn = None;
    for socket in addresses {
        if let Ok(s) = TcpStream::connect_timeout(&socket, left()?) {
            conn = Some(s);
            break;
        }
    }
    let mut stream = conn.ok_or("HTTP connection failed")?;
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: qtn-cli/0.5.0\r\nConnection: close\r\n",
        method, path, host_port
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if let Some(ac) = accept {
        req.push_str(&format!("Accept: {}\r\n", ac));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    for mut part in [req.as_bytes(), body] {
        while !part.is_empty() {
            stream
                .set_write_timeout(Some(left()?))
                .map_err(|e| e.to_string())?;
            let n = stream.write(part).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("short HTTP write".into());
            }
            part = &part[n..];
        }
    }
    let mut raw = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        stream
            .set_read_timeout(Some(left()?))
            .map_err(|e| e.to_string())?;
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if raw.len() + n > LIMIT {
            return Err("oversized HTTP response".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    if sep > 16384 || raw.len() - sep - 4 > 16 * 1024 * 1024 {
        return Err("oversized HTTP message".into());
    }
    let head_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = head_str.lines();
    let status_line = lines.next().ok_or("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad HTTP status line: {}", status_line))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    Ok(HttpResp {
        status,
        headers,
        body: raw[sep + 4..].to_vec(),
    })
}

// QMDB and Simplex stay in the optional local validator binary. Only
// explicitly pinned local keys are passed into its offline verifier.
fn verify_threshold_status(
    base: &str,
    id: u64,
    chain: &str,
    file: &str,
    dev: bool,
    status: &Value,
    deadline: Instant,
) -> Result<(), String> {
    use std::process::{Command, Stdio};
    if fs::metadata(file).map_err(|e| e.to_string())?.len() > 512 * 1024 {
        return Err("oversized key list".into());
    }
    let keys: Vec<String> = serde_json::from_slice(&fs::read(file).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let get = |path: &str| -> Result<Vec<u8>, String> {
        let r = http_until(
            "GET",
            &format!("{base}/chain/{path}"),
            None,
            None,
            &[],
            deadline,
        )?;
        if r.status != 200 {
            return Err("finality proof unavailable".into());
        }
        Ok(r.body)
    };
    let height = status["anchor_height"]
        .as_u64()
        .ok_or("missing proof height")?;
    let packet = get(&format!("threshold/finality/{height}"))?;
    let mut suffix = Vec::new();
    let mut digest = status["simplex_digest_hex"]
        .as_str()
        .ok_or("missing digest")?
        .to_owned();
    let target = status["certified_digest_hex"]
        .as_str()
        .ok_or("missing certified digest")?;
    let mut bytes = 0usize;
    while digest != target {
        if suffix.len() >= 32 {
            return Err("finality suffix too long".into());
        }
        let h = height
            .checked_add(suffix.len() as u64 + 1)
            .ok_or("height overflow")?;
        let block: Value =
            serde_json::from_slice(&get(&format!("block/{h}"))?).map_err(|e| e.to_string())?;
        digest = block["digest_hex"]
            .as_str()
            .ok_or("missing chain link")?
            .to_owned();
        let encoded = block["simplex_block_cbor_hex"]
            .as_str()
            .ok_or("missing block")?;
        bytes += encoded.len();
        if bytes > 8 * 1024 * 1024 {
            return Err("oversized finality path".into());
        }
        suffix.push(encoded.to_owned());
    }
    let input = json!({"id":id,"chain":chain,"keys":keys,"dev":dev,"height":height,
        "packet":hex::encode(packet),"suffix":suffix,"kind":status["type"],
        "proof":status["verifiable_proof_cbor_hex"],"value":status["encoded_value_hex"]});
    let executable = env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("qtn-validator");
    let mut verifier = Command::new(executable)
        .arg("--verify-threshold-status")
        .env_clear()
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| format!("local qtn-validator verifier unavailable: {e}"))?;
    let write = serde_json::to_writer(
        verifier.stdin.take().ok_or("missing verifier pipe")?,
        &input,
    );
    let result = verifier.wait().map_err(|e| e.to_string())?;
    write.map_err(|e| e.to_string())?;
    if !result.success() {
        return Err("unverified threshold status".into());
    }
    Ok(())
}

fn fetch_acme_nonce(base_url: &str) -> Result<String, String> {
    let r = http_request("HEAD", &format!("{}/acme/new-nonce", base_url), None, None, &[])?;
    r.headers
        .get("replay-nonce")
        .cloned()
        .ok_or("server omitted Replay-Nonce header".into())
}

fn make_jws_with_base(
    key: &KeyFile,
    base_url: &str,
    url: &str,
    nonce: &str,
    use_jwk: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let prot = if use_jwk {
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "jwk": key.jwk,
        })
    } else {
        json!({
            "alg": key.alg,
            "nonce": nonce,
            "url": url,
            "kid": key.acme_kid(base_url),
        })
    };
    let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
    let pay_b64 = if payload.is_empty() {
        String::new()
    } else {
        URL_SAFE_NO_PAD.encode(payload)
    };
    let signing_input = format!("{}.{}", prot_b64, pay_b64);
    let sig = key.sign_jws_bytes(signing_input.as_bytes())?;
    let body = json!({
        "protected": prot_b64,
        "payload": pay_b64,
        "signature": URL_SAFE_NO_PAD.encode(sig),
    });
    Ok(serde_json::to_vec(&body).unwrap())
}

fn ensure_acme_account(key: &KeyFile, base_url: &str) -> Result<String, String> {
    let nonce = fetch_acme_nonce(base_url)?;
    let url = format!("{}/acme/new-account", base_url);
    let payload = serde_json::to_vec(&json!({
        "termsOfServiceAgreed": true,
        "accountNonce": key.derivation_nonce,
        "accountId": key.account_id,
    }))
    .unwrap();
    let jws = make_jws_with_base(key, base_url, &url, &nonce, true, &payload)?;
    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
    if r.status != 200 && r.status != 201 {
        return Err(format!(
            "new-account failed ({}): {}",
            r.status,
            String::from_utf8_lossy(&r.body)
        ));
    }
    let kid = r
        .headers
        .get("location")
        .cloned()
        .ok_or("new-account missing Location header")?;
    Ok(kid)
}

fn parse_account_id(s: &str) -> Result<AccountId, String> {
    AccountId::from_base64url(s.trim()).map_err(|e| e.to_string())
}

fn parse_qtn_to_uqtn(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if let Some((whole_s, frac_s)) = trimmed.split_once('.') {
        let whole: u64 = if whole_s.is_empty() {
            0
        } else {
            whole_s.parse().map_err(|_| format!("bad QTN amount '{}'", s))?
        };
        if frac_s.len() > 6 || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("QTN supports at most 6 decimal places: '{}'", s));
        }
        let padded = format!("{:0<6}", frac_s);
        let frac: u64 = padded.parse().unwrap();
        whole
            .checked_mul(MICRO_QTN)
            .and_then(|v| v.checked_add(frac))
            .ok_or("QTN amount overflow".into())
    } else {
        let whole: u64 = trimmed.parse().map_err(|_| format!("bad QTN amount '{}'", s))?;
        whole.checked_mul(MICRO_QTN).ok_or("QTN amount overflow".into())
    }
}

/// Supports both `--flag value` (including values starting with `-`, such as Base64URL AccountIds)
/// and `--flag=value`.
fn get_opt(args: &[String], flag: &str) -> Option<String> {
    let eq_prefix = format!("{}=", flag);
    for i in 0..args.len() {
        if let Some(val) = args[i].strip_prefix(&eq_prefix) {
            return Some(val.to_string());
        }
        if args[i] == flag {
            if let Some(next) = args.get(i + 1) {
                return Some(next.clone());
            }
        }
    }
    None
}

/// Strict variant of [`get_opt`]: fails when `flag` is given at the end of `argv` without a
/// value, so security flags such as `--consensus-pk-digest` can never silently downgrade to `None`.
fn get_opt_checked(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let eq_prefix = format!("{}=", flag);
    for i in 0..args.len() {
        if let Some(val) = args[i].strip_prefix(&eq_prefix) {
            if val.is_empty() {
                return Err(format!("flag '{}' requires a non-empty value", flag));
            }
            return Ok(Some(val.to_string()));
        }
        if args[i] == flag {
            return match args.get(i + 1) {
                Some(next) => Ok(Some(next.clone())),
                None => Err(format!("flag '{}' requires a value", flag)),
            };
        }
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn fetch_next_nonce(base_url: &str, account_id: &str) -> Result<(String, u64), String> {
    let st_r = http_request("GET", &format!("{}/chain/status", base_url), None, None, &[])?;
    let st_v: Value = serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
    let chain_id = st_v["chainId"]
        .as_str()
        .or_else(|| st_v["chain_id"].as_str())
        .unwrap_or(DEFAULT_CHAIN_ID)
        .to_string();

    let ac_r = http_request(
        "GET",
        &format!("{}/chain/account/{}", base_url, account_id),
        None,
        None,
        &[],
    )?;
    if ac_r.status != 200 {
        return Err(format!(
            "account {} not found on chain (fund first via `qtn-cli faucet`): {}",
            account_id,
            String::from_utf8_lossy(&ac_r.body)
        ));
    }
    let ac_v: Value = serde_json::from_slice(&ac_r.body).map_err(|e| e.to_string())?;
    let cur_nonce = ac_v["txNonce"]
        .as_u64()
        .or_else(|| ac_v["tx_nonce"].as_u64())
        .ok_or("missing account nonce")?;
    Ok((
        chain_id,
        cur_nonce.checked_add(1).ok_or("account nonce overflow")?,
    ))
}

fn submit_signed_tx(
    base_url: &str,
    chain_id: &str,
    nonce: u64,
    key: &KeyFile,
    payload: SystemPrimitivePayload,
    use_cbor: bool,
) -> Result<(), String> {
    let tx = key.sign_passkey_tx_payload(chain_id, nonce, payload)?;
    let url = format!("{}/chain/tx", base_url);
    let resp = if use_cbor {
        let cbor = cbor2::to_canonical_vec(&tx).map_err(|e| e.to_string())?;
        http_request("POST", &url, Some("application/cbor"), Some("application/json"), &cbor)?
    } else {
        let json_bytes = serde_json::to_vec(&tx).map_err(|e| e.to_string())?;
        http_request("POST", &url, Some("application/json"), Some("application/json"), &json_bytes)?
    };
    println!("{}", String::from_utf8_lossy(&resp.body));
    if !matches!(resp.status, 200 | 202) {
        return Err(format!("transaction rejected (HTTP {})", resp.status));
    }
    Ok(())
}

fn print_help() {
    let use_color = std::io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none();
    let (gold, dim, bold, reset) = if use_color {
        ("\x1b[38;2;217;164;65m", "\x1b[2m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let version = env!("CARGO_PKG_VERSION");
    println!(
        "  ■ ■ ■ {dim}□{reset}   {bold}QuantumTrust Network{reset}  {dim}qtn-cli v{version}{reset}\n  \
         ■ {dim}□ □{reset} ■   Sovereign Post-Quantum PKI & Key-Derivation CLI\n  \
         ■ {dim}□{reset} {gold}◆{reset} ■   {dim}FIPS 204 ML-DSA-65 · 11-of-16 Root G1 · COSE -49{reset}\n  \
         {dim}□{reset} ■ ■ {gold}◆{reset}   {dim}CAA: 0 issue \"quantumtrust.network\"{reset}\n"
    );
    println!(
        r#"GLOBAL FLAGS:
  --url <URL>     Node HTTP base URL (default: http://127.0.0.1:18880)

NOTE ON ACCOUNT IDS:
  Every account uses a single unified 16-byte AccountId encoded as 22 canonical Base64URL
  characters (no padding, 22nd char in {{A, Q, g, w}}). System IDs 0..=u32::MAX start with
  AAAAAAAAAAAAAAAA and cannot be registered. Values starting with '-' can also be passed as
  --id=-xxx or --to=-xxx.

COMMANDS:
  threshold status --call-id <id> --url <gateway> [--validator-keys <keys.json> --chain-id <chain> [--dev]]
      Fetch the pending order or receipt and its unverified QMDB proof.
  threshold order --cbor-file <order.cbor> --url <gateway>
      Submit a signed protocol 21 GatewayOrder. HTTP 202 only confirms queue admission.
  keygen --alg mldsa65|es256 --out <key.json> [--cred-id <id>] [--prefix <pat>] [--suffix <pat>] [--ignore-case] [--threads <n>]
      Generate a FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) or NIST P-256 ES256 (COSE -7) Passkey.
      Optionally mines a vanity AccountId (single Keccak-f[1600] per attempt for both algorithms).

  vanity (--key <key.json> [--out <key.json>] | --alg mldsa65|es256 --pubkey <hex>) [--prefix <pat>] [--suffix <pat>] [--ignore-case] [--threads <n>]
      Parallel zero-private-key vanity AccountId miner (finds derivation_nonce: u128).

  status
      Print live PoS-BFT chain status, E-RoT emission/burn totals, reward pools, and P2P health.

  reserve-votes
      Inspect active validator reserve Gas rate (r_reserve) votes and stake-weighted median.

  faucet --key <key.json> [--liquid 100] [--bond 20] [--gas 0] [--pq-lock]
      Register (verifying derivation_nonce) or fund an account on a local devnet node.

  account (--key <key.json> | --id <22-b64url>)
      Inspect QTN balances, prepaid Gas balance, nonce, pq_lock, delegations, and COSE_Key CBOR.

  blocks [--from 0] [--limit 20]
      List finalized PoS-BFT block summaries.

  audit-smt
      Dump the Sparse Merkle CT transparency tree & revocation history.

  tx <SUBCOMMAND> --key <key.json> [--cbor]
      Sign & submit a COSE_Sign1 transaction (use --cbor for compact RFC 8949 binary CBOR):
        replenish-vetkd  --cbor-file <pool.cbor> (committee-approved capacity change)
        burn-gas         --gas <UNITS> [--to <22-b64url>] [--max-qtn <QTN>] [--slippage-bps 1250]
                         (100% permanent QTN burn -> 1-hop minted_gas; works even at 0 Gas balance!)
        transfer-gas     --to <22-b64url> --gas <UNITS>
                         (1-hop transfer: sender.minted_gas -> recipient.received_gas, non-retransferable)
        set-reserve-rate --rate <QTN>
                         (validator Passkey vote on next 24h epoch r_reserve floor, in QTN per 1 Gas)
        transfer         --to <22-b64url> --amount <QTN>
        bond             --amount <QTN>
        unbond           --amount <QTN>
        claim            (withdraw matured unbonding stake)
        claim-rewards    (withdraw pending validator / L2 signer staking rewards)
        delegate         --validator <22-b64url> --amount <QTN>
        undelegate       --validator <22-b64url> --amount <QTN>
        add-key          --new-key <new.json> [--enable-pq-lock]
        revoke-key       --cred-id <id>
        set-guardian     --guardian <22-b64url | none>
        register-account --new-key <new.json> [--bond <QTN>] [--liquid <QTN>] [--pq-lock]
                         (automatically attaches mandatory COSE_Sign1 PoP signed by --new-key)

    iccsa <register|rotate|get|revoke>
      register --key <key.json> --uri <uri> --spki-hash <64-hex>
      rotate   --key <key.json> --uri <uri> --spki-hash <64-hex>
      get      --uri <uri>
      revoke   --key <key.json> --uri <uri> [--reason 0]

  mtc <tree-head|ca|cosigners|checkpoint|landmarks>
      tree-head  [--out <file>]
      ca         [--track track-a|track-b] [--out <ca.pem>]
      cosigners  [--track track-a|track-b] [--out <cosigners.json>]
      checkpoint [--track track-a|track-b] [--log <number>] [--out <checkpoint.txt>]
      landmarks  [--track track-a|track-b] [--log <number>] [--out <landmarks.txt>]

  mtc-verify --cert <mtc.pem|der> --ca <ca.pem|der> --cosigners <cosigners.json> [--revocation-status <status.json>] [--save-evidence <file> | --evidence <file>] [--track track-a|track-b] [--now <unix>] [--allow-unpinned] [--allow-missing-revocation]
      Mandatory clock-anchored 12-step IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`)
      verifier for both Standalone cosigned MTCs and 0-signature Landmark-Relative MTCs.
      Requires locally pinned `--ca` and `--cosigners`, verifies `c2sp.org/signed-note` checkpoints
      & `/consistency` proofs before trusting any Landmark (`§7.4`), and enforces CA-signed fresh
      revocation & retired-generation status.

  vetkd <keygen-tpk|verify-key|encrypt|extract-key|recover-key|decrypt|derive|timelock-encrypt|timelock-decrypt>
      verify-key       --chain-id <id> --key-id <64-hex> --min-height <h> --consensus-pk-digest <64-hex> --out <mpk.cbor>
      keygen-tpk       --out-tpk <tpk.cbor> --out-tsk <tsk.cbor>
      encrypt          [--mpk <mpk.cbor|json>] [--key <key.json>] [--scope-account <id> | --scope-domain <uri> | --scope-timelock <h> | --scope-timelock-utc <secs>] --suffix <id> --message <text> --out <ct.json|cbor>
                       [--envelope --chain-id <id>] (explicit typed scope, canonical CBOR)
      extract-key      --key <key.json> [--suffix <id>] [--scope-account <id> | --scope-domain <uri> | --scope-timelock <h> | --scope-timelock-utc <secs>] [--public-tpk] --out <sk_id.cbor>
                       (1-round RLWE-blinded extraction with zero ciphertext uploaded + 0-STARK algebraic check)
      recover-key      --mpk <mpk.cbor|json> --tsk <tsk.cbor> --agg-share <agg.cbor|json> --scope <str> --identity <str> --out <sk_id.cbor>
      decrypt          --mpk <mpk.cbor|json> --sk-id <sk_id.cbor> --ct <ct.json|cbor>
                       [--envelope --chain-id <id>] (requires a matching MPK and identity key)
      derive           --key <key.json> --ct <ct.json>
      timelock-encrypt --mpk <mpk.cbor|json> --unlock-utc <unix_secs> [--public-pulse] [--chain-id <id>] [--identity <id>] (--in <plain> | --message <text>) --out <ct.cbor|json>
                       [--envelope] [--master-key-id <64hex>] (either selects canonical CBOR)
      timelock-decrypt --mpk <mpk.cbor|json> [--key <tl_key.cbor|json>] --in <ct.cbor|json> [--out <plain>]
                       [--chain-id <id>] [--envelope] [--master-key-id <64hex>] (auto-detects envelopes, fetches public key material if --key is omitted)

  beacon <landmarks|get|verify|tsa|tsa-get|verify-tsa>
      landmarks  [--cbor] [--out <landmarks.cbor|json>] [--trusted-pk <validators.json>] [--wots-root <64-hex>] [--allow-unpinned]
      get        [--height <h> | --round <r>] [--known-landmark <id>] [--cbor] [--out <proof.cbor|json>]
      verify     --proof <proof.cbor|json> [--landmarks <landmarks.cbor|json>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--wots-root <64-hex>] [--allow-unpinned] [--domain <str>] [--context-hex <hex>]
      tsa        --key <key.json> (--file <doc> | --digest-hex <64-hex>) [--multi-host] [--known-landmark <id>] [--cbor] [--out <token.cbor|json>]
      tsa-get    (--file <doc> | --digest-hex <64-hex>) [--known-landmark <id>] [--cbor] [--out <token.cbor|json>]
      verify-tsa --token <token.cbor|json> [--landmarks <landmarks.cbor|json>] [--file <doc> | --digest-hex <64-hex>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--wots-root <64-hex>] [--allow-unpinned]

  verify <cert|mtc|account-proof|timestamp-token>
      cert            --cert <leaf.pem|der> --issuer <ica.pem|der>
      mtc             --cert <mtc.pem|der> [--ca <ca.pem|der>] [--cosigners <cosigners.json>] [--track track-a|track-b] [--now <unix>]
      account-proof   [--id <22-b64url>] [--proof <proof.cbor|json>] [--cbor] [--known-landmark <id>] [--omit-pks]
                      [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>]
                      [--wots-root <64-hex>] [--landmarks <landmarks.cbor|json>] [--allow-unpinned]
      timestamp-token --token <token.json> [--file <doc> | --digest-hex <64-hex>] [--trusted-pk <pk.cbor|validators.json> | --consensus-pk-digest <64-hex> | --validator-set-digest <64-hex>] [--allow-unpinned]"#
    );
}

fn write_secret_0600(path: &str, body: &[u8]) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let tmp = format!("{}.tmp", path);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| format!("create {}: {}", tmp, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {}", tmp, e))?;
        }
        f.write_all(body).map_err(|e| format!("write {}: {}", tmp, e))?;
        f.sync_all().map_err(|e| format!("fsync {}: {}", tmp, e))?;
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename {} -> {}: {}", tmp, path, e))?;
    Ok(())
}

fn mtc_log_number(track: MtcCaTrack, explicit: Option<String>) -> Result<u16, String> {
    let Some(s) = explicit else {
        return Ok(track.initial_log_number());
    };
    let n = s.parse().map_err(|_| format!("invalid --log {s}"))?;
    if !track.allows_log_number(n) {
        return Err(format!("log {n} does not belong to {}", track.slug()));
    }
    Ok(n)
}

#[test]
fn mtc_log_defaults_and_explicit_generations() {
    use MtcCaTrack::*;
    assert_eq!(mtc_log_number(TrackAPublicWebPki, None).unwrap(), 1);
    assert_eq!(mtc_log_number(TrackBSovereignAgent, None).unwrap(), 32769);
    assert_eq!(
        mtc_log_number(TrackBSovereignAgent, Some("32770".into())).unwrap(),
        32770
    );
    for bad in ["x", "0", "32768", "65536"] {
        assert!(mtc_log_number(TrackBSovereignAgent, Some(bad.into())).is_err());
    }
}

fn parse_cli_track(s: &str) -> Result<MtcCaTrack, String> {
    match s.trim() {
        "track-a" | "a" | "A" => Ok(MtcCaTrack::TrackAPublicWebPki),
        "track-b" | "b" | "B" => Ok(MtcCaTrack::TrackBSovereignAgent),
        other => Err(format!("unknown MTC track '{}' (expected track-a or track-b)", other)),
    }
}

fn vetkd_chain_id(args: &[String], base_url: &str, offline: bool) -> Result<String, String> {
    if let Some(id) = get_opt_checked(args, "--chain-id")? {
        qtn_core::pq_vetkd::vetkd_bind_chain_scope(&id, "check")?;
        return Ok(id);
    }
    if offline && get_opt_checked(args, "--mpk")?.is_some() {
        return Ok(DEFAULT_CHAIN_ID.to_owned());
    }
    let response = http_request("GET", &format!("{base_url}/chain/status"), None, None, &[])?;
    let status: Value = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
    status["chainId"]
        .as_str()
        .or_else(|| status["chain_id"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| "missing chainId, specify --chain-id".into())
}

fn load_vetkd_mpk(args: &[String], base_url: &str) -> Result<PqVetKdMasterPublicKey, String> {
    if has_flag(args, "--envelope") && get_opt_checked(args, "--mpk")?.is_none() {
        return Err("--envelope requires an authenticated local --mpk file".into());
    }
    let mpk: PqVetKdMasterPublicKey = if let Some(p) = get_opt(args, "--mpk") {
        let raw = fs::read(&p).map_err(|e| format!("read MPK {}: {}", p, e))?;
        if p.ends_with(".cbor") {
            cbor2::from_slice(&raw).map_err(|e| format!("decode MPK CBOR: {}", e))?
        } else {
            serde_json::from_slice(&raw).map_err(|e| format!("decode MPK JSON: {}", e))?
        }
    } else {
        let mpk_r = http_request("GET", &format!("{}/pki/vetkd/mpk", base_url), None, None, &[])?;
        if mpk_r.status != 200 {
            return Err(format!("GET /pki/vetkd/mpk failed HTTP {}", mpk_r.status));
        }
        serde_json::from_slice(&mpk_r.body).map_err(|e| e.to_string())?
    };
    mpk.validate()?;
    Ok(mpk)
}

/// A typed ciphertext never selects an unauthenticated MPK from the gateway.
/// A caller-supplied pin also requires the typed format, even on decryption.
fn timelock_mpk(
    args: &[String],
    base_url: &str,
    detected_envelope: bool,
) -> Result<(PqVetKdMasterPublicKey, Option<[u8; 32]>), String> {
    let pin = get_opt_checked(args, "--master-key-id")?;
    let typed = detected_envelope || has_flag(args, "--envelope") || pin.is_some();
    if typed && get_opt_checked(args, "--mpk")?.is_none() {
        return Err("timelock envelope requires an authenticated local --mpk file".into());
    }
    let mpk = load_vetkd_mpk(args, base_url)?;
    if !typed {
        return Ok((mpk, None));
    }
    let id = mpk.master_key_id()?;
    if let Some(hex_id) = pin {
        let mut expected = [0; 32];
        hex::decode_to_slice(hex_id, &mut expected)
            .map_err(|_| "--master-key-id requires 64 hex digits")?;
        if id != expected {
            return Err("--master-key-id does not match --mpk".into());
        }
    }
    Ok((mpk, Some(id)))
}

enum TimelockCiphertext {
    Envelope(VetKdEnvelope),
    Legacy(PqVetKdCiphertext),
}

impl TimelockCiphertext {
    fn decode(raw: &[u8]) -> Result<Self, String> {
        // The first byte is the CBOR map length. 0x51 is the value of field 1.
        // Never retry a failed envelope parse as a legacy ciphertext.
        match raw.first() {
            Some(0xa9) => VetKdEnvelope::from_canonical_bytes(raw).map(Self::Envelope),
            Some(0xa6) => cbor2::from_slice(raw)
                .map(Self::Legacy)
                .map_err(|e| e.to_string()),
            _ => {
                let mut value: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
                let ct = value
                    .get_mut("ciphertext")
                    .map(Value::take)
                    .unwrap_or(value);
                serde_json::from_value(ct)
                    .map(Self::Legacy)
                    .map_err(|e| e.to_string())
            }
        }
    }

    fn route(&self, chain: &str, master: Option<[u8; 32]>) -> Result<(u64, &str), String> {
        match self {
            Self::Envelope(env) => {
                if env.chain_id != chain || Some(*env.master_key_id) != master {
                    return Err("VETKD_ENVELOPE_CONTEXT_MISMATCH".into());
                }
                let VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } = &env.scope else {
                    return Err("expected a UTC timelock envelope".into());
                };
                Ok((*unlock_unix_secs, &env.identity))
            }
            Self::Legacy(ct) => {
                if master.is_some() {
                    return Err("expected a UTC timelock envelope".into());
                }
                let unlock_unix_secs = ct
                    .canister_scope
                    .strip_prefix(&format!("chain:{chain}|timelock-utc:"))
                    .and_then(|s| s.parse().ok())
                    .ok_or("expected a UTC timelock on the selected chain")?;
                let scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
                let (tag, identity) = scope.extraction_input(chain, &ct.identity)?;
                ct.validate_structure(&tag, identity)?;
                Ok((unlock_unix_secs, identity))
            }
        }
    }
}

fn resolve_cli_vetkd_scope(args: &[String]) -> Result<Option<VetKdIdentityScope>, String> {
    if let Some(acct_s) = get_opt(args, "--scope-account") {
        let owner = parse_account_id(&acct_s)?;
        Ok(Some(VetKdIdentityScope::AccountPrivate { owner }))
    } else if let Some(uri) = get_opt(args, "--scope-domain") {
        Ok(Some(VetKdIdentityScope::VerifiedDomain { identity_uri: uri }))
    } else if let Some(h_s) = get_opt(args, "--scope-timelock") {
        let unlock_height = h_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --scope-timelock height '{}'", h_s))?;
        Ok(Some(VetKdIdentityScope::TimeLock { unlock_height }))
    } else if let Some(utc_s) = get_opt(args, "--scope-timelock-utc") {
        let unlock_unix_secs = utc_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --scope-timelock-utc UNIX timestamp '{}'", utc_s))?;
        Ok(Some(VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }))
    } else {
        Ok(None)
    }
}

fn resolve_cli_pinned_consensus_digest(args: &[String]) -> Result<Option<[u8; 32]>, String> {
    if let Some(pk_path) = get_opt_checked(args, "--trusted-pk")? {
        let raw = fs::read(&pk_path).map_err(|e| format!("read {}: {}", pk_path, e))?;
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok(bytes) = hex::decode(s.trim()) {
                if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                    return Ok(Some(arr));
                }
                if let Ok(pk) =
                    cbor2::from_slice::<qtn_core::fast_plane::ConsensusPublicKey>(&bytes)
                {
                    return Ok(Some(pk.digest()));
                }
            }
            if let Ok(v) = serde_json::from_str::<Value>(s) {
                if let Some(hex_d) = v
                    .get("consensusPkDigestHex")
                    .or_else(|| v.get("consensus_pk_digest_hex"))
                    .or_else(|| v.get("validatorSetDigestHex"))
                    .or_else(|| v.get("validator_set_digest_hex"))
                    .and_then(Value::as_str)
                {
                    let bytes = hex::decode(hex_d.trim())
                        .map_err(|e| format!("decode pinned digest hex: {e}"))?;
                    let arr: [u8; 32] = bytes
                        .try_into()
                        .map_err(|_| "pinned digest hex must be 32 bytes")?;
                    return Ok(Some(arr));
                }
                let maybe_pks = v
                    .as_array()
                    .or_else(|| v.get("validatorPksHex").and_then(Value::as_array))
                    .or_else(|| v.get("validator_public_keys_hex").and_then(Value::as_array))
                    .or_else(|| v.get("validatorPublicKeysHex").and_then(Value::as_array))
                    .or_else(|| v.get("validators").and_then(Value::as_array));
                if let Some(arr) = maybe_pks {
                    let mut pks: Vec<[u8; 1952]> = Vec::with_capacity(arr.len());
                    for item in arr {
                        let hex_s = item
                            .as_str()
                            .or_else(|| item.get("publicKeyHex").and_then(Value::as_str))
                            .or_else(|| item.get("pkHex").and_then(Value::as_str))
                            .ok_or("validator list entry missing hex public key")?;
                        let raw_pk = hex::decode(hex_s.trim())
                            .map_err(|e| format!("decode validator pk hex: {e}"))?;
                        let pk_arr: [u8; 1952] = raw_pk.try_into().map_err(|_| {
                            "validator ML-DSA-65 public key must be 1952 bytes".to_string()
                        })?;
                        pks.push(pk_arr);
                    }
                    if !pks.is_empty() {
                        pks.sort();
                        pks.dedup();
                        return Ok(Some(compute_simplex_validator_set_digest(&pks)));
                    }
                }
            }
        }
        let pk: qtn_core::fast_plane::ConsensusPublicKey = cbor2::from_slice(&raw)
            .map_err(|e| format!("decode ConsensusPublicKey CBOR {}: {}", pk_path, e))?;
        return Ok(Some(pk.digest()));
    }
    if let Some(h) = get_opt_checked(args, "--consensus-pk-digest")?
        .or(get_opt_checked(args, "--validator-set-digest")?)
    {
        let arr: [u8; 32] = hex::decode(h.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--consensus-pk-digest / --validator-set-digest must be 64 hex characters")?;
        return Ok(Some(arr));
    }
    Ok(None)
}

#[derive(Default)]
struct CliSimplexTrustOwned {
    allow_unpinned: bool,
    pinned_digest: Option<[u8; 32]>,
    validator_pks: Option<Vec<[u8; 1952]>>,
    wots_root: Option<[u8; 32]>,
    trusted_landmarks: BTreeMap<u64, TrustedLandmarkAnchor>,
    unpinned_landmarks: bool,
}

impl CliSimplexTrustOwned {
    fn verifier(&self) -> SimplexVerifierTrust<'_> {
        SimplexVerifierTrust {
            allow_unpinned: self.allow_unpinned,
            pinned_validator_set_digest: self.pinned_digest.as_ref(),
            cached_validator_pks: self.validator_pks.as_deref(),
            pinned_wots_validator_root: self.wots_root.as_ref(),
            trusted_landmarks: Some(&self.trusted_landmarks),
        }
    }

    fn read_landmark(
        &mut self,
        record: &L1LandmarkRecord,
        allow_unpinned: bool,
    ) -> Result<TrustedLandmarkAnchor, String> {
        match &record.auth {
            L1LandmarkAuthProof::QuorumCert { .. } => {
                if self.validator_pks.is_some() {
                    return verify_l1_landmark_record(
                        record,
                        self.validator_pks.as_deref(),
                        self.wots_root.as_ref(),
                    );
                }
                if !allow_unpinned {
                    return Err("L1_LANDMARK_UNPINNED: quorum certificates require --trusted-pk <validators.json>, STARK proofs require --wots-root <64-hex>".into());
                }
                record.verify_frontier_step()?;
                self.unpinned_landmarks = true;
                Ok(TrustedLandmarkAnchor {
                    chain_id: record.header.chain_id.clone(),
                    landmark_id: record.landmark_id,
                    tree_size: record.tree_size,
                    post_header_log_root: record.post_header_log_root,
                })
            }
            L1LandmarkAuthProof::Stark { statement, .. } => {
                if let Some(ref pin) = self.wots_root {
                    return verify_l1_landmark_record(
                        record,
                        self.validator_pks.as_deref(),
                        Some(pin),
                    );
                }
                if !allow_unpinned {
                    return Err("L1_LANDMARK_UNPINNED: quorum certificates require --trusted-pk <validators.json>, STARK proofs require --wots-root <64-hex>".into());
                }
                // TOFU (`--allow-unpinned`) still verifies the 58-query STARK proof, checkpoint
                // digest, slot binding, and BFT quorum bound against the self-declared anchor.
                let unpinned_anchor = qtn_core::light_client::compute_simplex_wots_anchor(
                    &statement.validator_set_root,
                    statement.validator_count,
                );
                let anchor = verify_l1_landmark_record(
                    record,
                    self.validator_pks.as_deref(),
                    Some(&unpinned_anchor),
                )?;
                self.unpinned_landmarks = true;
                Ok(anchor)
            }
        }
    }
}

fn decode_landmarks_json(raw: &[u8]) -> Result<Vec<L1LandmarkRecord>, String> {
    let v: Value = serde_json::from_slice(raw).map_err(|e| e.to_string())?;
    v.get("landmarks")
        .unwrap_or(&v)
        .as_array()
        .ok_or("invalid landmarks JSON format")?
        .iter()
        .map(|item| {
            let encoded = item["landmark_cbor_hex"]
                .as_str()
                .ok_or("missing landmark_cbor_hex")?;
            let bytes = hex::decode(encoded).map_err(|e| e.to_string())?;
            cbor2::from_slice(&bytes).map_err(|e| e.to_string())
        })
        .collect()
}

fn proof_request(mut path: String, args: &[String]) -> Result<(String, &'static str), String> {
    let mut query = Vec::new();
    if let Some(id) = get_opt_checked(args, "--known-landmark")? {
        let id = id.parse::<u64>().map_err(|_| "invalid --known-landmark")?;
        query.push(format!("known_landmark={id}"));
    }
    if has_flag(args, "--omit-pks") {
        query.push("omit_pks=1".into());
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    let accept = if has_flag(args, "--cbor") {
        "application/cbor"
    } else {
        "application/json"
    };
    Ok((path, accept))
}

fn output_proof(body: &[u8], args: &[String]) -> Result<(), String> {
    let out = get_opt_checked(args, "--out")?;
    if let Some(name) = &out {
        fs::write(name, body).map_err(|e| format!("write {name}: {e}"))?;
    }
    if has_flag(args, "--cbor") {
        println!(
            "{}",
            json!({"format": "application/cbor", "bytes": body.len(), "out": out})
        );
    } else {
        println!("{}", String::from_utf8_lossy(body));
    }
    Ok(())
}

fn load_cli_simplex_trust_bundle(args: &[String]) -> Result<CliSimplexTrustOwned, String> {
    let mut out = CliSimplexTrustOwned {
        allow_unpinned: has_flag(args, "--allow-unpinned"),
        pinned_digest: resolve_cli_pinned_consensus_digest(args)?,
        ..Default::default()
    };
    if let Some(w_hex) = get_opt_checked(args, "--wots-root")? {
        let arr: [u8; 32] = hex::decode(w_hex.trim())
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("--wots-root must be 64 hex characters")?;
        out.wots_root = Some(arr);
    }
    if let Some(pk_path) = get_opt_checked(args, "--trusted-pk")? {
        let raw = fs::read(&pk_path).map_err(|e| format!("read {}: {}", pk_path, e))?;
        if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
            if out.wots_root.is_none() {
                if let Some(wh) = v
                    .get("wots_validator_set_root_hex")
                    .or_else(|| v.get("wotsValidatorSetRootHex"))
                    .and_then(Value::as_str)
                {
                    if let Ok(arr) = hex::decode(wh.trim())
                        .ok()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .ok_or(())
                    {
                        out.wots_root = Some(arr);
                    }
                }
            }
            let maybe_pks = v
                .as_array()
                .or_else(|| v.get("validator_public_keys_hex").and_then(Value::as_array))
                .or_else(|| v.get("validatorPublicKeysHex").and_then(Value::as_array))
                .or_else(|| v.get("validatorPksHex").and_then(Value::as_array))
                .or_else(|| v.get("validators").and_then(Value::as_array));
            if let Some(arr) = maybe_pks {
                let mut pks: Vec<[u8; 1952]> = Vec::with_capacity(arr.len());
                for item in arr {
                    if let Some(hex_s) = item
                        .as_str()
                        .or_else(|| item.get("publicKeyHex").and_then(Value::as_str))
                        .or_else(|| item.get("pkHex").and_then(Value::as_str))
                    {
                        let raw_pk = hex::decode(hex_s.trim())
                            .map_err(|e| format!("decode validator pk hex: {e}"))?;
                        let pk_arr: [u8; 1952] = raw_pk.try_into().map_err(|_| {
                            "validator ML-DSA-65 public key must be 1952 bytes".to_string()
                        })?;
                        pks.push(pk_arr);
                    }
                }
                if !pks.is_empty() {
                    pks.sort();
                    pks.dedup();
                    let digest = compute_simplex_validator_set_digest(&pks);
                    if out.pinned_digest.is_some_and(|pin| pin != digest) {
                        return Err("validator public keys do not match the pinned digest".into());
                    }
                    out.pinned_digest = Some(digest);
                    out.validator_pks = Some(pks);
                }
            }
        }
    }
    if let Some(lm_path) = get_opt_checked(args, "--landmarks")? {
        let raw = fs::read(&lm_path).map_err(|e| format!("read {}: {}", lm_path, e))?;
        if let Ok(anchors) = cbor2::from_slice::<Vec<TrustedLandmarkAnchor>>(&raw) {
            for a in anchors {
                out.trusted_landmarks.insert(a.landmark_id, a);
            }
        } else {
            let records = cbor2::from_slice::<Vec<L1LandmarkRecord>>(&raw)
                .or_else(|_| decode_landmarks_json(&raw))?;
            for r in &records {
                let anchor = out.read_landmark(r, has_flag(args, "--allow-unpinned"))?;
                out.trusted_landmarks.insert(anchor.landmark_id, anchor);
            }
        }
    }
    Ok(out)
}

fn account_summary(a: &qtn_core::chain_kernel::AccountState) -> Value {
    json!({
        "liquidUqtn": a.liquid_uqtn,
        "lockedBondUqtn": a.locked_bond_uqtn,
        "delegatedUqtn": a.delegated_uqtn,
        "unbondingUqtn": a.unbonding_uqtn,
        "mintedGas": a.minted_gas,
        "receivedGas": a.received_gas,
        "txNonce": a.tx_nonce,
        "keyEpoch": a.key_epoch,
        "pqLock": a.pq_lock,
        "isL2Signer": a.is_l2_signer,
        "credentials": a.credentials.len(),
    })
}

fn verify_cli_account_proof(args: &[String], base_url: &str) -> Result<Value, String> {
    use qtn_core::state_delta::{
        acct_state_key, decode_acct_value, decode_state_db_entry, DecodedStateEntry,
    };
    let expected = get_opt_checked(args, "--id")?
        .map(|i| parse_account_id(&i))
        .transpose()?;
    let raw = if let Some(path) = get_opt_checked(args, "--proof")? {
        fs::read(&path).map_err(|e| format!("read {path}: {e}"))?
    } else {
        let id =
            expected.ok_or("verify account-proof requires --proof <file> or --id <22-b64url>")?;
        let (url, accept) = proof_request(format!("{base_url}/chain/account/{id}/proof"), args)?;
        let response = http_request("GET", &url, None, Some(accept), &[])?;
        if response.status != 200 {
            return Err(format!(
                "proof fetch failed (HTTP {}): {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            ));
        }
        response.body
    };
    let env: SimplexStateProofCbor = if raw.trim_ascii_start().starts_with(b"{") {
        let body: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        if body["proof_format"] != "qmdb-current-v8" && body.get("simplexHeaderCborHex").is_none() {
            let pin = resolve_cli_pinned_consensus_digest(args)?;
            let verified = verify_account_proof_json(&body, expected.as_ref(), pin.as_ref())?;
            return Ok(json!({
                "status": if verified.consensus_pk_pinned { "VALID" } else { "UNPINNED" },
                "accountId": verified.account.account_id.to_string(),
                "chainId": verified.chain_id,
                "provenAtHeight": verified.height,
                "blockTimestampUnixMs": verified.timestamp_unix_ms,
                "blockStateRootHex": hex::encode(verified.block_state_root),
                "consensusPkDigestHex": hex::encode(verified.consensus_pk_digest),
                "consensusKeyPinned": verified.consensus_pk_pinned,
                "account": account_summary(&verified.account),
            }));
        }
        SimplexStateProofCbor::from_json(&body)?
    } else {
        cbor2::from_slice(&raw).map_err(|e| format!("decode SimplexStateProofCbor: {e}"))?
    };
    let owned = load_cli_simplex_trust_bundle(args)?;
    let key = expected
        .as_ref()
        .map(acct_state_key)
        .unwrap_or(*env.state_key);
    let (value, digest, pinned) = env.verify(
        &key,
        &owned.verifier(),
        verify_qmdb_verifiable_state_proof_cbor,
    )?;
    let pinned = pinned && !owned.unpinned_landmarks;
    // With no requested ID, recover the preimage only from an authenticated ACCT
    // record and check it against the proven state key. Absence has no preimage.
    let (id, account) = match (expected, value) {
        (Some(id), Some(bytes)) => (id, Some(decode_acct_value(&id, &bytes)?)),
        (None, Some(bytes)) => {
            let DecodedStateEntry::Account(a) = decode_state_db_entry(&key, &bytes)? else {
                return Err("ACCOUNT_PROOF_INVALID: expected an ACCT record".into());
            };
            (a.account_id, Some(a))
        }
        (Some(id), None) => (id, None),
        (None, None) => return Err("account exclusion proof requires --id".into()),
    };
    let header = &env.target_header;
    Ok(json!({
        "status": if pinned { "VALID" } else { "UNPINNED" },
        "accountId": id.to_string(),
        "chainId": header.chain_id,
        "provenAtHeight": header.height,
        "blockTimestampUnixMs": header.timestamp_unix_ms,
        "blockStateRootHex": hex::encode(*header.block_state_root),
        "stateRootHex": hex::encode(*header.state_root),
        "consensusPkDigestHex": hex::encode(digest),
        "consensusKeyPinned": pinned,
        "exists": account.is_some(),
        "account": account.as_ref().map(account_summary),
    }))
}

fn preferred_mtc_log_prefix(urls: &[String]) -> Option<&str> {
    urls.iter()
        .find(|u| u.starts_with("https://"))
        .or_else(|| urls.iter().find(|u| u.starts_with("http://")))
        .map(String::as_str)
}

fn run_mtc_verify_cli(args: &[String], base_url: &str) -> Result<(), String> {
    let cert_p = get_opt_checked(args, "--cert")?.ok_or("mtc-verify requires --cert <mtc.pem|der>")?;
    let cert_der = load_cert_der(&cert_p)?;
    let now_unix: u64 = match get_opt_checked(args, "--now")? {
        Some(s) => s
            .parse::<u64>()
            .map_err(|_| format!("invalid --now UNIX timestamp '{}'", s))?,
        None => unix_now_secs(),
    };
    let explicit_track = get_opt_checked(args, "--track")?
        .map(|s| parse_cli_track(&s))
        .transpose()?;
    let ca_opt = get_opt_checked(args, "--ca")?;
    let cosigners_opt = get_opt_checked(args, "--cosigners")?;
    let allow_unpinned = has_flag(args, "--allow-unpinned");
    let allow_missing_revocation = has_flag(args, "--allow-missing-revocation");
    let trust_pinned = ca_opt.is_some() && cosigners_opt.is_some();
    if !trust_pinned && !allow_unpinned {
        return Err(
            "MTC_UNPINNED_TRUST_ANCHORS: pass locally pinned --ca <ca.pem> and --cosigners <cosigners.json> (or pass --allow-unpinned for structural-only inspection)"
                .into(),
        );
    }

    let (cert_serial_u64, _) = extract_mtc_x509_serial_and_spki(&cert_der)?;
    let cert_log_no = (cert_serial_u64 >> 48) as u16;
    let target =
        qtn_core::mtc_plants::verify::mtc_landmark_target(&cert_der).map_err(|e| e.to_string())?;
    let evidence = get_opt_checked(args, "--evidence")?
        .map(|p| -> Result<Value, String> {
            if !trust_pinned {
                return Err("--evidence requires pinned --ca and --cosigners".into());
            }
            let doc: Value = serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            if doc["serialNumber"].as_u64() != Some(cert_serial_u64) {
                return Err("wrong MTC evidence serial".into());
            }
            Ok(doc)
        })
        .transpose()?;
    let mut exported_checkpoint = None;
    let mut exported_subtrees = Vec::new();
    let inferred_track = if MtcCaTrack::TrackAPublicWebPki.allows_log_number(cert_log_no) {
        MtcCaTrack::TrackAPublicWebPki
    } else {
        MtcCaTrack::TrackBSovereignAgent
    };
    let track_for_fetch = explicit_track.unwrap_or(inferred_track);

    let cosigners_json: Value = match &cosigners_opt {
        Some(cp) => {
            let raw = fs::read(cp).map_err(|e| format!("read {}: {}", cp, e))?;
            serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {}", cp, e))?
        }
        None => {
            let url = format!("{}/pki/mtc/{}/cosigners.json", base_url, track_for_fetch.slug());
            let r = http_request("GET", &url, None, None, &[])?;
            if r.status != 200 {
                return Err(format!("fetch {} failed HTTP {}", url, r.status));
            }
            serde_json::from_slice(&r.body).map_err(|e| e.to_string())?
        }
    };

    let track = match explicit_track {
        Some(t) => t,
        None => match cosigners_json["track"].as_str() {
            Some(s) => parse_cli_track(s)?,
            None => track_for_fetch,
        },
    };

    let ca_der = match &ca_opt {
        Some(ca_p) => load_cert_der(ca_p)?,
        None => {
            let url = format!("{}/pki/mtc/{}/ca.pem", base_url, track.slug());
            let r = http_request("GET", &url, None, None, &[])?;
            if r.status != 200 {
                return Err(format!("fetch {} failed HTTP {}", url, r.status));
            }
            let pem_s = String::from_utf8(r.body).map_err(|_| "invalid UTF-8 CA PEM")?;
            from_pem(&pem_s)?.1
        }
    };
    let parsed_ca = parse_unsigned_mtc_ca_certificate_der(&ca_der)?;

    let mirror_cosigners = TrustedCosignerKey::mirrors_from_json(&cosigners_json)?;

    // Discover C2SP log prefix URL from `--log-prefix`, explicit `--url`, or CA extension
    // `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`, `M04`, `M07`, `M15`):
    let explicit_url = get_opt_checked(args, "--url")?;
    let checkpoint_file_opt = get_opt_checked(args, "--checkpoint-file")?;
    let landmarks_file_opt = get_opt_checked(args, "--landmarks-file")?;
    let log_prefix_url = if let Some(lp) = get_opt_checked(args, "--log-prefix")? {
        lp.trim_end_matches('/').to_string()
    } else if let Some(ref u) = explicit_url {
        format!("{}/mtc/{}", u.trim_end_matches('/'), track.slug())
    } else if let Some(http_prefix) = preferred_mtc_log_prefix(&parsed_ca.log_prefix_urls) {
        http_prefix.trim_end_matches('/').to_string()
    } else if let Some(ref ext_prefix) = parsed_ca.log_prefix_url {
        if ext_prefix.starts_with("http://") || ext_prefix.starts_with("https://") {
            ext_prefix.trim_end_matches('/').to_string()
        } else {
            format!("{}/mtc/{}", base_url.trim_end_matches('/'), track.slug())
        }
    } else {
        format!("{}/mtc/{}", base_url.trim_end_matches('/'), track.slug())
    };
    let gateway_base_for_status = if let Some(ref u) = explicit_url {
        u.trim_end_matches('/').to_string()
    } else if let Some(stripped) = log_prefix_url.strip_suffix(&format!("/mtc/{}", track.slug())) {
        stripped.to_string()
    } else {
        base_url.trim_end_matches('/').to_string()
    };

    // Enforce CA-signed fresh revocation & retired-generation status (`M04`):
    let mut revoked_ranges = Vec::new();
    if let Some(rev_s) = get_opt_checked(args, "--revoked-serial")? {
        let serial = rev_s
            .parse::<u64>()
            .map_err(|_| format!("invalid --revoked-serial '{}'", rev_s))?;
        revoked_ranges.push(RevokedSerialRange::single(serial));
    }
    let rev_status_doc: Option<Value> = if let Some(doc) = &evidence {
        Some(doc["revocationStatus"].clone())
    } else if let Some(rp) = get_opt_checked(args, "--revocation-status")? {
        let raw = fs::read(&rp).map_err(|e| format!("read {}: {}", rp, e))?;
        Some(serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {}", rp, e))?)
    } else {
        let status_url = format!(
            "{}/pki/mtc/{}/cosigners.json",
            gateway_base_for_status,
            track.slug()
        );
        match http_request("GET", &status_url, None, None, &[]) {
            Ok(r) if r.status == 200 => {
                Some(serde_json::from_slice(&r.body).map_err(|e| e.to_string())?)
            }
            Ok(r) if allow_missing_revocation => {
                let _ = r;
                None
            }
            Ok(r) => {
                return Err(format!(
                    "MTC_REVOCATION_STATUS_UNAVAILABLE: GET {} returned HTTP {}",
                    status_url, r.status
                ));
            }
            Err(_) if allow_missing_revocation => None,
            Err(e) => {
                return Err(format!(
                    "MTC_REVOCATION_STATUS_UNAVAILABLE: {} (pass --revocation-status <file> or --allow-missing-revocation)",
                    e
                ));
            }
        }
    };

    let mut revocation_verified = false;
    let mut verified_rev_window: Option<(u64, u64)> = None;
    if let Some(ref sdoc) = rev_status_doc {
        let sig_hex = sdoc["statusSignatureHex"].as_str().ok_or(
            "MTC_REVOCATION_STATUS_UNSIGNED: missing statusSignatureHex in revocation status response",
        )?;
        let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("bad statusSignatureHex: {e}"))?;
        let issued_at = sdoc["statusIssuedAtUnix"]
            .as_u64()
            .ok_or("missing statusIssuedAtUnix")?;
        let expires_at = sdoc["statusExpiresAtUnix"]
            .as_u64()
            .ok_or("missing statusExpiresAtUnix")?;
        let cur_log_u64 = sdoc["currentLogNumber"]
            .as_u64()
            .ok_or("missing currentLogNumber")?;
        let cur_log_no =
            u16::try_from(cur_log_u64).map_err(|_| "currentLogNumber out of u16 range")?;
        let mut rev_serials = Vec::new();
        if let Some(arr) = sdoc["revokedSerials"].as_array() {
            for v in arr {
                let s = v.as_u64().ok_or("invalid revokedSerials entry")?;
                rev_serials.push(s);
            }
        }
        let mut ret_ranges = Vec::new();
        if let Some(arr) = sdoc["retiredSerialRanges"].as_array() {
            for item in arr {
                let start_inc = item["startInclusive"]
                    .as_u64()
                    .ok_or("missing retiredSerialRanges.startInclusive")?;
                let end_inc = item["endInclusive"]
                    .as_u64()
                    .ok_or("missing retiredSerialRanges.endInclusive")?;
                if start_inc > end_inc {
                    return Err("INVALID_RETIRED_SERIAL_RANGE_ORDER".into());
                }
                ret_ranges.push(RevokedSerialRange::inclusive(start_inc, end_inc));
            }
        }
        verify_mtc_revocation_status_signature(
            &parsed_ca.ca_id,
            parsed_ca.cosigner_alg,
            &parsed_ca.cosigner_public_key,
            issued_at,
            expires_at,
            cur_log_no,
            &rev_serials,
            &ret_ranges,
            &sig_bytes,
            now_unix,
        )?;
        for s in rev_serials {
            revoked_ranges.push(RevokedSerialRange::single(s));
        }
        revoked_ranges.extend(ret_ranges);
        verified_rev_window = Some((issued_at, expires_at));
        revocation_verified = true;
    }

    let policy = match track {
        MtcCaTrack::TrackAPublicWebPki => MtcCosignerPolicy::track_a_cqrp(),
        MtcCaTrack::TrackBSovereignAgent => MtcCosignerPolicy::track_b_default(),
    };
    // Initialize verifier context with ZERO pre-trusted landmarks (`M01`); landmarks are admitted
    // ONLY after verifying a policy-cosigned `c2sp.org/signed-note` checkpoint AND RFC 9162
    // consistency proof against that checkpoint root (`PLANTS draft-09` §7.4)!
    let mut ctx = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track,
        policy,
        track.default_max_lifetime_secs(),
        mirror_cosigners,
        Vec::new(),
        revoked_ranges,
    )?;
    if let Some((issued_at, expires_at)) = verified_rev_window {
        ctx.set_revocation_status_validity(issued_at, expires_at)?;
    }

    // Load offline `--landmarks-file <path>` if provided (`M15`):
    let offline_landmarks_doc: Option<Value> = match &landmarks_file_opt {
        Some(lp) => {
            let raw = fs::read(lp).map_err(|e| format!("read --landmarks-file {lp}: {e}"))?;
            Some(
                serde_json::from_slice(&raw)
                    .map_err(|e| format!("parse --landmarks-file {lp}: {e}"))?,
            )
        }
        None => None,
    };

    // Load signed-note checkpoint from offline `--checkpoint-file <path>` (`M15`) or discover via HTTP:
    let mut landmark_discovery_error: Option<String> = None;
    let cp_text_opt: Option<String> = if target.is_none() {
        None
    } else if let Some(doc) = &evidence {
        Some(
            doc["checkpoint"]
                .as_str()
                .ok_or("missing signed checkpoint in evidence")?
                .to_owned(),
        )
    } else if let Some(ref cp_path) = checkpoint_file_opt {
        let raw = fs::read_to_string(cp_path)
            .map_err(|e| format!("read --checkpoint-file {cp_path}: {e}"))?;
        Some(raw)
    } else if log_prefix_url.starts_with("https://") {
        landmark_discovery_error = Some(format!(
            "BUILTIN_CLI_HTTP_NO_TLS: discovered HTTPS log prefix '{log_prefix_url}'. {HTTP_ROUTING_HINT}. Offline verification accepts --checkpoint-file <file> --landmarks-file <file>"
        ));
        None
    } else {
        let cp_url = format!("{}/{}/checkpoint", log_prefix_url, cert_log_no);
        match http_request("GET", &cp_url, None, Some("text/plain"), &[]) {
            Ok(cp_resp) if cp_resp.status == 200 => Some(
                String::from_utf8(cp_resp.body)
                    .map_err(|_| "checkpoint not valid UTF-8".to_string())?,
            ),
            Ok(cp_resp) => {
                landmark_discovery_error = Some(format!(
                    "checkpoint discovery GET {cp_url} returned HTTP {}",
                    cp_resp.status
                ));
                None
            }
            Err(e) => {
                landmark_discovery_error = Some(format!("checkpoint discovery GET {cp_url} failed: {e}"));
                None
            }
        }
    };

    if let Some(cp_text) = cp_text_opt {
        let (cp_tree_size, cp_root_hash, _cp_timestamp) =
            MtcCheckpoint::parse_and_verify_c2sp_signed_note(&cp_text, &ctx, cert_log_no)?;
        exported_checkpoint = Some(cp_text);
        let lm_source = evidence
            .as_ref()
            .or(offline_landmarks_doc.as_ref())
            .or(rev_status_doc.as_ref())
            .unwrap_or(&cosigners_json);
        let lm_array = lm_source
            .as_array()
            .or_else(|| lm_source["activeLandmarkSubtrees"].as_array());
        if let Some(arr) = lm_array {
            for item in arr {
                if item["logNumber"].as_u64() != Some(cert_log_no as u64)
                    || item["start"].as_u64().zip(item["end"].as_u64()) != target
                {
                    continue;
                }
                let mut exported = item.clone();
                let raw_log_no = item["logNumber"].as_u64().ok_or("missing logNumber")?;
                let lm_log_no = u16::try_from(raw_log_no)
                    .map_err(|_| format!("landmark logNumber {} exceeds u16::MAX", raw_log_no))?;
                if lm_log_no != cert_log_no {
                    continue;
                }
                let lm_no = item["landmarkNumber"]
                    .as_u64()
                    .ok_or("missing landmarkNumber")?;
                let start = item["start"].as_u64().ok_or("missing start")?;
                let end = item["end"].as_u64().ok_or("missing end")?;
                let expiry_unix = item["expiryUnix"].as_u64().ok_or("missing expiryUnix")?;
                let h_hex = item["subtreeHashHex"]
                    .as_str()
                    .ok_or("activeLandmarkSubtrees entry missing subtreeHashHex")?;
                let subtree_hash: [u8; 32] = hex::decode(h_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "landmark subtreeHashHex must be 32 bytes")?;
                if end > cp_tree_size || !is_valid_subtree_in_tree(start, end, cp_tree_size) {
                    return Err("MTC_LANDMARK_OUTSIDE_VERIFIED_CHECKPOINT_TREE".into());
                }
                if start == 0 && end == cp_tree_size {
                    if subtree_hash != cp_root_hash {
                        return Err("MTC_LANDMARK_ROOT_MISMATCH_WITH_SIGNED_CHECKPOINT".into());
                    }
                } else {
                    // Offline consistency proof via `consistencyProofHex` when provided (`M15`),
                    // else online fetch from `{log_prefix_url}/{cert_log_no}/consistency`.
                    let proof_bytes = if let Some(pf_hex) = item["consistencyProofHex"].as_str() {
                        hex::decode(pf_hex)
                            .map_err(|e| format!("invalid landmark consistencyProofHex: {e}"))?
                    } else if checkpoint_file_opt.is_some() || evidence.is_some() {
                        return Err(format!(
                            "MTC_OFFLINE_LANDMARK_MISSING_CONSISTENCY_PROOF: landmark #{lm_no} [{start},{end}) requires consistencyProofHex when checkpoint tree_size={cp_tree_size}"
                        ));
                    } else {
                        let cons_url = format!(
                            "{}/{}/consistency?start={}&end={}&new={}",
                            log_prefix_url, cert_log_no, start, end, cp_tree_size
                        );
                        let cons_resp = http_request("GET", &cons_url, None, None, &[])?;
                        if cons_resp.status != 200 {
                            return Err(format!(
                                "MTC_LANDMARK_CONSISTENCY_FETCH_FAILED: HTTP {}",
                                cons_resp.status
                            ));
                        }
                        cons_resp.body
                    };
                    exported["consistencyProofHex"] = json!(hex::encode(&proof_bytes));
                    verify_subtree_consistency_proof(
                        cp_tree_size,
                        start,
                        end,
                        &subtree_hash,
                        &cp_root_hash,
                        &proof_bytes,
                    )
                    .map_err(|e| format!("MTC_LANDMARK_CONSISTENCY_PROOF_INVALID: {e}"))?;
                }
                ctx.upsert_trusted_landmark_subtree(TrustedLandmarkSubtree {
                    log_number: lm_log_no,
                    landmark_number: lm_no,
                    start,
                    end,
                    subtree_hash,
                    expiry_unix,
                })?;
                exported_subtrees.push(exported);
                break;
            }
        }
    }

    let verified = verify_mtc_certificate(&cert_der, &ctx, now_unix).map_err(|e| {
        if let Some(ref disc_err) = landmark_discovery_error {
            format!("MTC_VERIFY_FAILED: {} (landmark discovery note: {})", e, disc_err)
        } else {
            format!("MTC_VERIFY_FAILED: {}", e)
        }
    })?;

    if let Some(path) = get_opt_checked(args, "--save-evidence")? {
        if !revocation_verified || !trust_pinned {
            return Err(
                "evidence export requires pinned trust and signed revocation status".into(),
            );
        }
        let doc = json!({
            "serialNumber": cert_serial_u64,
            "revocationStatus": rev_status_doc,
            "checkpoint": exported_checkpoint,
            "activeLandmarkSubtrees": exported_subtrees,
        });
        fs::write(path, serde_json::to_vec(&doc).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let auth_json = match verified.auth_mode {
        MtcAuthMode::LandmarkRelative { landmark_number } => json!({
            "mode": "LandmarkRelative",
            "asymmetricSignaturesVerified": 0,
            "landmarkNumber": landmark_number,
        }),
        MtcAuthMode::StandaloneCosigned {
            verified_cosigner_ids,
            verified_mirror_orgs,
        } => json!({
            "mode": "StandaloneCosigned",
            "verifiedCosignerCount": verified_cosigner_ids.len(),
            "verifiedMirrorOrgs": verified_mirror_orgs,
        }),
    };

    let status_str = if trust_pinned {
        "VALID"
    } else {
        "STRUCTURAL_VALID_UNPINNED"
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": status_str,
            "trustPinned": trust_pinned,
            "revocationStatusVerified": revocation_verified,
            "discoveredLogPrefixUrl": log_prefix_url,
            "standard": "draft-ietf-plants-merkle-tree-certs-09",
            "track": verified.track.slug(),
            "caIdRelOidHex": hex::encode(verified.ca_id.as_bytes()),
            "serialNumber": verified.serial_number,
            "serialHex": format!("{:016x}", verified.serial_number),
            "logNumber": verified.log_number,
            "entryIndex": verified.entry_index,
            "subtreeStart": verified.subtree_start,
            "subtreeEnd": verified.subtree_end,
            "entryHashHex": hex::encode(verified.entry_hash),
            "subtreeHashHex": hex::encode(verified.subtree_hash),
            "notBeforeUnix": verified.not_before_unix,
            "notAfterUnix": verified.not_after_unix,
            "verifiedAtUnix": now_unix,
            "authentication": auth_json,
        }))
        .unwrap()
    );
    Ok(())
}

fn load_cert_der(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("read {}: {}", path, e))?;
    if raw.starts_with(b"-----BEGIN ") {
        let s = String::from_utf8(raw).map_err(|_| "invalid UTF-8 PEM")?;
        Ok(from_pem(&s)?.1)
    } else {
        Ok(raw)
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return Ok(());
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("qtn-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let base_url = get_opt(&args, "--url")
        .unwrap_or_else(|| DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string();

    match args[0].as_str() {
        "threshold" => {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut status_id = None;
            let response = match args.get(1).map(String::as_str) {
                Some("status") => {
                    let id = get_opt_checked(&args, "--call-id")?
                        .ok_or("expected --call-id")?
                        .parse::<u64>()
                        .map_err(|_| "invalid call id")?;
                    if !(1..1 << 56).contains(&id) {
                        return Err("invalid call id".into());
                    }
                    status_id = Some(id);
                    http_until(
                        "GET",
                        &format!("{base_url}/chain/threshold/{id}"),
                        None,
                        Some("application/json"),
                        &[],
                        deadline,
                    )?
                }
                Some("order") => {
                    let file =
                        get_opt_checked(&args, "--cbor-file")?.ok_or("expected --cbor-file")?;
                    let bytes = std::fs::read(file).map_err(|e| e.to_string())?;
                    if bytes.len() > 1024 * 1024 {
                        return Err("order exceeds 1 MiB".into());
                    }
                    let order: qtn_core::threshold::GatewayOrder =
                        cbor2::from_slice(&bytes).map_err(|e| e.to_string())?;
                    if bytes != cbor2::to_canonical_vec(&order).map_err(|e| e.to_string())? {
                        return Err("noncanonical GatewayOrder".into());
                    }
                    http_request(
                        "POST",
                        &format!("{base_url}/chain/threshold/order"),
                        Some("application/cbor"),
                        Some("application/json"),
                        &bytes,
                    )?
                }
                _ => return Err("expected threshold status or threshold order".into()),
            };
            if !matches!(response.status, 200 | 202) {
                return Err(format!("threshold HTTP {}", response.status));
            }
            let data: serde_json::Value =
                serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
            if let Some(file) = get_opt_checked(&args, "--validator-keys")? {
                let id = status_id.ok_or("verification requires threshold status")?;
                let chain = get_opt_checked(&args, "--chain-id")?.ok_or("expected --chain-id")?;
                verify_threshold_status(
                    &base_url,
                    id,
                    &chain,
                    &file,
                    has_flag(&args, "--dev"),
                    &data,
                    deadline,
                )?;
            } else {
                println!("{}", serde_json::json!({"verified":false,"response":data}));
            }
        }
        "keygen" => {
            let alg_in = get_opt(&args, "--alg").unwrap_or_else(|| "mldsa65".to_string());
            let out = get_opt(&args, "--out").ok_or("keygen requires --out <key.json>")?;
            let prefix = get_opt(&args, "--prefix").unwrap_or_default();
            let suffix = get_opt(&args, "--suffix").unwrap_or_default();
            let ignore_case = has_flag(&args, "--ignore-case");
            let threads: usize = get_opt(&args, "--threads")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let vanity_filter = if !prefix.is_empty() || !suffix.is_empty() {
                Some(VanityFilter::new(&prefix, &suffix, ignore_case)?)
            } else {
                None
            };
            let mut rng = os_seeded_rng();
            let (cose_alg, alg_label, cred_id, pk_bytes, sk_hex, jwk) =
                match alg_in.to_lowercase().as_str() {
                    "mldsa65" | "ml-dsa-65" | "-49" => {
                        let mut xi = [0u8; 32];
                        rng.fill(&mut xi);
                        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
                        let pk_b = pk.into_bytes();
                        let cred_id =
                            get_opt(&args, "--cred-id").unwrap_or_else(|| "pq-key-1".into());
                        (
                            CosePasskeyAlg::MlDsa65PostQuantum,
                            "ML-DSA-65".to_string(),
                            cred_id,
                            pk_b.to_vec(),
                            hex::encode(sk.into_bytes()),
                            AcmeJwk::from_mldsa65_pk(&pk_b),
                        )
                    }
                    "es256" | "p256" | "-7" => {
                        let sk = loop {
                            let mut b = [0u8; 32];
                            rng.fill(&mut b);
                            if let Ok(k) = P256SigningKey::from_slice(&b) {
                                break k;
                            }
                        };
                        let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
                        let cred_id =
                            get_opt(&args, "--cred-id").unwrap_or_else(|| "es256-key-1".into());
                        let jwk = AcmeJwk::from_p256_sec1(&pk_sec1)?;
                        (
                            CosePasskeyAlg::Es256Classical,
                            "ES256".to_string(),
                            cred_id,
                            pk_sec1,
                            hex::encode(sk.to_bytes()),
                            jwk,
                        )
                    }
                    other => {
                        return Err(format!("unsupported --alg '{}' (use mldsa65 or es256)", other))
                    }
                };
            let cred = PasskeyCredential {
                cred_id: cred_id.clone(),
                alg: cose_alg,
                public_key_bytes: pk_bytes.clone().into(),
            };
            let t0 = Instant::now();
            let (acct_id, dnonce, attempts) = if let Some(ref filter) = vanity_filter {
                mine_vanity_account_id(cose_alg, &pk_bytes, filter, threads)?
            } else {
                let id = try_derive_user_account_id(cose_alg, &pk_bytes, 0)
                    .map_err(|e| e.to_string())?;
                (id, 0u128, 1u64)
            };
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let kf = KeyFile {
                version: 5,
                cred_id,
                alg: alg_label,
                account_id: acct_id.to_base64url(),
                derivation_nonce: dnonce.to_string(),
                public_key_hex: hex::encode(&pk_bytes),
                secret_key_hex: sk_hex,
                cose_key_cbor_hex: hex::encode(cred.to_cose_key_cbor()?),
                jwk,
            };
            kf.save(&out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "savedTo": out,
                    "alg": kf.alg,
                    "credId": kf.cred_id,
                    "accountId": kf.account_id,
                    "accountIdU128": acct_id.to_u128().to_string(),
                    "accountIdHex": hex::encode(acct_id.to_bytes()),
                    "uxChecksum": acct_id.ux_checksum(),
                    "derivationNonce": kf.derivation_nonce,
                    "vanityAttempts": attempts,
                    "elapsedMs": elapsed_ms,
                    "jwkThumbprint": kf.jwk.rfc7638_thumbprint(),
                    "coseKeyCborBytes": kf.cose_key_cbor_hex.len() / 2,
                }))
                .unwrap()
            );
        }
        "vanity" => {
            let prefix = get_opt(&args, "--prefix").unwrap_or_default();
            let suffix = get_opt(&args, "--suffix").unwrap_or_default();
            let ignore_case = has_flag(&args, "--ignore-case");
            let threads: usize = get_opt(&args, "--threads")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let filter = VanityFilter::new(&prefix, &suffix, ignore_case)?;

            if let Some(kp) = get_opt(&args, "--key") {
                let mut kf = KeyFile::load(&kp)?;
                let alg = kf.cose_alg()?;
                let pk_raw = hex::decode(&kf.public_key_hex).map_err(|e| e.to_string())?;
                let t0 = Instant::now();
                let (acct_id, dnonce, attempts) =
                    mine_vanity_account_id(alg, &pk_raw, &filter, threads)?;
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                kf.account_id = acct_id.to_base64url();
                kf.derivation_nonce = dnonce.to_string();
                let out_path = get_opt(&args, "--out").unwrap_or(kp);
                kf.save(&out_path)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "savedTo": out_path,
                        "alg": kf.alg,
                        "accountId": kf.account_id,
                        "derivationNonce": kf.derivation_nonce,
                        "expectedAttempts": filter.expected_attempts() as u64,
                        "attempts": attempts,
                        "elapsedMs": elapsed_ms,
                    }))
                    .unwrap()
                );
            } else if let Some(pk_hex) = get_opt(&args, "--pubkey") {
                let alg_in = get_opt(&args, "--alg").unwrap_or_else(|| "mldsa65".to_string());
                let alg = match alg_in.to_lowercase().as_str() {
                    "mldsa65" | "ml-dsa-65" | "-49" => CosePasskeyAlg::MlDsa65PostQuantum,
                    "es256" | "p256" | "-7" => CosePasskeyAlg::Es256Classical,
                    other => {
                        return Err(format!("unsupported --alg '{}' (use mldsa65 or es256)", other))
                    }
                };
                let pk_raw = hex::decode(pk_hex.trim()).map_err(|e| e.to_string())?;
                let canonical_pk =
                    canonicalize_public_key_bytes(alg, &pk_raw).map_err(|e| e.to_string())?;
                let t0 = Instant::now();
                let (acct_id, dnonce, attempts) =
                    mine_vanity_account_id(alg, &canonical_pk, &filter, threads)?;
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "mode": "zero-private-key",
                        "alg": if alg == CosePasskeyAlg::MlDsa65PostQuantum { "ML-DSA-65" } else { "ES256" },
                        "accountId": acct_id.to_base64url(),
                        "derivationNonce": dnonce.to_string(),
                        "expectedAttempts": filter.expected_attempts() as u64,
                        "attempts": attempts,
                        "elapsedMs": elapsed_ms,
                    }))
                    .unwrap()
                );
            } else {
                return Err("vanity requires --key <key.json> or --pubkey <hex>".into());
            }
        }
        "status" => {
            let cs = http_request("GET", &format!("{}/chain/status", base_url), None, None, &[])?;
            let ps = http_request("GET", &format!("{}/pki/status", base_url), None, None, &[])?;
            let cv: Value = serde_json::from_slice(&cs.body).unwrap_or(json!({}));
            let pv: Value = serde_json::from_slice(&ps.body).unwrap_or(json!({}));
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "chain": cv,
                    "p2pOnlineNodes": pv["onlineP2pNodes"],
                    "activeCertificates": pv["activeCertificates"],
                    "revokedCertificates": pv["revokedCertificates"],
                    "autoReplenishEnabled": pv["autoReplenishEnabled"],
                }))
                .unwrap()
            );
        }
        "faucet" => {
            let key_path = get_opt(&args, "--key").ok_or("faucet requires --key <key.json>")?;
            let kf = KeyFile::load(&key_path)?;
            let liquid = parse_qtn_to_uqtn(&get_opt(&args, "--liquid").unwrap_or_else(|| "100".into()))?;
            let bond = parse_qtn_to_uqtn(&get_opt(&args, "--bond").unwrap_or_else(|| "20".into()))?;
            let add_gas: u64 = get_opt(&args, "--gas")
                .unwrap_or_else(|| "0".into())
                .parse()
                .map_err(|_| "invalid --gas integer")?;
            let pq_lock = has_flag(&args, "--pq-lock");
            let st_r = http_request("GET", &format!("{}/chain/status", base_url), None, None, &[])?;
            let st_v: Value = serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
            let chain_id = st_v["chainId"].as_str().unwrap_or(DEFAULT_CHAIN_ID).to_string();
            // Mandatory COSE_Sign1 Proof-of-Possession (only consulted when opening a NEW account;
            // existing accounts are topped up and their credentials are never modified).
            let pop = kf.sign_registration_pop(&chain_id, pq_lock)?;
            let body = serde_json::to_vec(&json!({
                "account_id": kf.account_id,
                "derivation_nonce": kf.derivation_nonce,
                "cred_id": kf.cred_id,
                "alg": kf.alg,
                "public_key_hex": kf.public_key_hex,
                "pop_hex": hex::encode(pop),
                "pq_lock": pq_lock,
                "add_bond_uqtn": bond,
                "add_liquid_uqtn": liquid,
                "add_gas": add_gas,
            }))
            .unwrap();
            let r = http_request(
                "POST",
                &format!("{}/chain/faucet", base_url),
                Some("application/json"),
                None,
                &body,
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
            if r.status != 200 {
                return Err(format!("faucet error HTTP {}", r.status));
            }
        }
        "account" => {
            let id_str = if let Some(kp) = get_opt(&args, "--key") {
                KeyFile::load(&kp)?.account_id.clone()
            } else if let Some(id) = get_opt(&args, "--id") {
                parse_account_id(&id)?.to_base64url()
            } else {
                return Err("account requires --key <key.json> or --id <22-b64url>".into());
            };
            let r = http_request(
                "GET",
                &format!("{}/chain/account/{}", base_url, id_str),
                None,
                None,
                &[],
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
            if r.status != 200 {
                return Err(format!("account lookup failed HTTP {}", r.status));
            }
        }
        "blocks" => {
            let from = get_opt(&args, "--from").unwrap_or_else(|| "0".into());
            let limit = get_opt(&args, "--limit").unwrap_or_else(|| "20".into());
            let r = http_request(
                "GET",
                &format!("{}/chain/blocks?from={}&limit={}", base_url, from, limit),
                None,
                None,
                &[],
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
        }
        "audit-smt" => {
            let r = http_request("GET", &format!("{}/chain/audit/smt", base_url), None, None, &[])?;
            println!("{}", String::from_utf8_lossy(&r.body));
        }
        "reserve-votes" => {
            let r = http_request(
                "GET",
                &format!("{}/chain/reserve-votes", base_url),
                None,
                None,
                &[],
            )?;
            println!("{}", String::from_utf8_lossy(&r.body));
            if r.status != 200 {
                return Err(format!("reserve-votes failed HTTP {}", r.status));
            }
        }
        "tx" => {
            let sub = args.get(1).ok_or("tx requires a subcommand (see --help)")?;
            let kp = get_opt(&args, "--key").ok_or("tx requires --key <key.json>")?;
            let kf = KeyFile::load(&kp)?;
            let use_cbor = has_flag(&args, "--cbor") || sub == "replenish-vetkd";
            let (chain_id, nonce) = fetch_next_nonce(&base_url, &kf.account_id)?;
            let payload = match sub.as_str() {
                "replenish-vetkd" => {
                    let file =
                        get_opt_checked(&args, "--cbor-file")?.ok_or("expected --cbor-file")?;
                    let raw = fs::read(file).map_err(|e| e.to_string())?;
                    let payload: SystemPrimitivePayload =
                        cbor2::from_slice(&raw).map_err(|e| e.to_string())?;
                    if !matches!(
                        payload,
                        SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
                    ) || cbor2::to_canonical_vec(&payload).map_err(|e| e.to_string())? != raw
                    {
                        return Err("expected canonical ReplenishVetKdPerturbationPool".into());
                    }
                    payload
                }
                "burn-gas" => {
                    let gas_amount: u64 = get_opt(&args, "--gas")
                        .ok_or("burn-gas requires --gas <UNITS>")?
                        .parse()
                        .map_err(|_| "invalid --gas integer")?;
                    let recipient = match get_opt(&args, "--to") {
                        Some(r) => parse_account_id(&r)?,
                        None => kf.account_id()?,
                    };
                    let max_burn_uqtn = if let Some(m) = get_opt(&args, "--max-qtn") {
                        parse_qtn_to_uqtn(&m)?
                    } else {
                        let slippage_bps: u64 = get_opt(&args, "--slippage-bps")
                            .unwrap_or_else(|| "1250".into())
                            .parse()
                            .map_err(|_| "invalid --slippage-bps integer")?;
                        let st_r = http_request(
                            "GET",
                            &format!("{}/chain/status", base_url),
                            None,
                            None,
                            &[],
                        )?;
                        let st_v: Value =
                            serde_json::from_slice(&st_r.body).map_err(|e| e.to_string())?;
                        let rate = st_v["gas"]["nextBlockMintRateUqtn"]
                            .as_u64()
                            .or_else(|| st_v["gas"]["mintRateUqtn"].as_u64())
                            .ok_or("missing gas.nextBlockMintRateUqtn in /chain/status")?;
                        let ac_r = http_request(
                            "GET",
                            &format!("{}/chain/account/{}", base_url, kf.account_id),
                            None,
                            None,
                            &[],
                        )?;
                        let ac_v: Value =
                            serde_json::from_slice(&ac_r.body).map_err(|e| e.to_string())?;
                        let cur_gas = ac_v["totalGas"].as_u64().unwrap_or(0);
                        let total_units = if cur_gas >= 1 {
                            gas_amount
                        } else {
                            gas_amount.checked_add(1).ok_or("gas_amount overflow")?
                        };
                        let base = (total_units as u128)
                            .checked_mul(rate as u128)
                            .ok_or("gas quote overflow")?;
                        let with_slip = base
                            .saturating_mul(10_000u128 + slippage_bps as u128)
                            .div_ceil(10_000u128);
                        u64::try_from(with_slip).map_err(|_| "max_burn_uqtn overflow")?
                    };
                    SystemPrimitivePayload::BurnQtnForGas {
                        recipient,
                        gas_amount,
                        max_burn_uqtn,
                    }
                }
                "transfer-gas" => SystemPrimitivePayload::TransferGas {
                    to: parse_account_id(
                        &get_opt(&args, "--to").ok_or("transfer-gas requires --to")?,
                    )?,
                    amount: get_opt(&args, "--gas")
                        .ok_or("transfer-gas requires --gas <UNITS>")?
                        .parse()
                        .map_err(|_| "invalid --gas integer")?,
                },
                "set-reserve-rate" => SystemPrimitivePayload::SetReserveGasRateVote {
                    reserve_rate_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--rate")
                            .ok_or("set-reserve-rate requires --rate <QTN>")?,
                    )?,
                },
                "transfer" => SystemPrimitivePayload::TransferQtn {
                    to: parse_account_id(&get_opt(&args, "--to").ok_or("transfer requires --to")?)?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("transfer requires --amount")?,
                    )?,
                },
                "bond" => SystemPrimitivePayload::BondStake {
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("bond requires --amount")?,
                    )?,
                },
                "unbond" => SystemPrimitivePayload::InitiateUnbond {
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("unbond requires --amount")?,
                    )?,
                },
                "claim" => SystemPrimitivePayload::ClaimUnbonded,
                "claim-rewards" => SystemPrimitivePayload::ClaimStakingRewards,
                "delegate" => SystemPrimitivePayload::DelegateStake {
                    validator_account: parse_account_id(
                        &get_opt(&args, "--validator").ok_or("delegate requires --validator")?,
                    )?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("delegate requires --amount")?,
                    )?,
                },
                "undelegate" => SystemPrimitivePayload::UndelegateStake {
                    validator_account: parse_account_id(
                        &get_opt(&args, "--validator").ok_or("undelegate requires --validator")?,
                    )?,
                    amount_uqtn: parse_qtn_to_uqtn(
                        &get_opt(&args, "--amount").ok_or("undelegate requires --amount")?,
                    )?,
                },
                "add-key" => {
                    let nk = KeyFile::load(
                        &get_opt(&args, "--new-key").ok_or("add-key requires --new-key")?,
                    )?;
                    SystemPrimitivePayload::RotateOrAddPasskey {
                        new_cred: nk.to_credential()?,
                        enable_pq_lock: has_flag(&args, "--enable-pq-lock"),
                    }
                }
                "revoke-key" => SystemPrimitivePayload::RevokePasskey {
                    cred_id: get_opt(&args, "--cred-id").ok_or("revoke-key requires --cred-id")?,
                },
                "set-guardian" => {
                    let g = get_opt(&args, "--guardian").ok_or("set-guardian requires --guardian")?;
                    let guardian_account = if g == "none" {
                        None
                    } else {
                        Some(parse_account_id(&g)?)
                    };
                    SystemPrimitivePayload::SetGuardianRecovery { guardian_account }
                }
                "register-account" => {
                    let nk = KeyFile::load(
                        &get_opt(&args, "--new-key")
                            .ok_or("register-account requires --new-key")?,
                    )?;
                    let bond = parse_qtn_to_uqtn(&get_opt(&args, "--bond").unwrap_or_else(|| "0".into()))?;
                    let liq = parse_qtn_to_uqtn(&get_opt(&args, "--liquid").unwrap_or_else(|| "0".into()))?;
                    let pq_lock = has_flag(&args, "--pq-lock");
                    let initial_pop = nk.sign_registration_pop(&chain_id, pq_lock)?;
                    SystemPrimitivePayload::RegisterAccount {
                        new_account_id: nk.account_id()?,
                        initial_cred: nk.to_credential()?,
                        derivation_nonce: nk.derivation_nonce()?,
                        initial_pop: initial_pop.into(),
                        pq_lock,
                        initial_bond_uqtn: bond,
                        initial_liquid_uqtn: liq,
                    }
                }
                other => return Err(format!("unknown tx subcommand '{}'", other)),
            };
            submit_signed_tx(&base_url, &chain_id, nonce, &kf, payload, use_cbor)?;
        }
        "iccsa" => {
            let sub = args.get(1).ok_or("iccsa requires register|rotate|get|revoke")?;
            match sub.as_str() {
                "register" | "rotate" => {
                    let kp = get_opt(&args, "--key").ok_or("requires --key")?;
                    let kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kf, &base_url)?;
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let spki_hash = get_opt(&args, "--spki-hash").ok_or("requires --spki-hash")?;
                    let url = format!("{}/pki/iccsa/{}", base_url, sub);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&IccsaRegisterRequest {
                        identity_uri: uri,
                        spki_sha256_hex: spki_hash,
                    })
                    .unwrap();
                    let jws = make_jws_with_base(&kf, &base_url, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa {} failed HTTP {}", sub, r.status));
                    }
                }
                "get" => {
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let url = format!("{}/pki/iccsa/credential/{}", base_url, hex::encode(uri.as_bytes()));
                    let r = http_request("GET", &url, None, None, &[])?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa get failed HTTP {}", r.status));
                    }
                }
                "revoke" => {
                    let kp = get_opt(&args, "--key").ok_or("requires --key")?;
                    let kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kf, &base_url)?;
                    let uri = get_opt(&args, "--uri").ok_or("requires --uri")?;
                    let reason: u8 = get_opt(&args, "--reason")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    let url = format!("{}/pki/iccsa/revoke", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&IccsaRevokeRequest {
                        identity_uri: uri,
                        reason_code: reason,
                    })
                    .unwrap();
                    let jws = make_jws_with_base(&kf, &base_url, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    println!("{}", String::from_utf8_lossy(&r.body));
                    if r.status != 200 {
                        return Err(format!("iccsa revoke failed HTTP {}", r.status));
                    }
                }
                other => return Err(format!("unknown iccsa subcommand '{}'", other)),
            }
        }
        "mtc" => {
            let sub = args
                .get(1)
                .ok_or("mtc requires tree-head|ca|cosigners|checkpoint|landmarks")?;
            let track = get_opt(&args, "--track")
                .map(|s| parse_cli_track(&s))
                .transpose()?
                .unwrap_or(MtcCaTrack::TrackAPublicWebPki);
            let log_no = mtc_log_number(track, get_opt_checked(&args, "--log")?)?;
            let url = match sub.as_str() {
                "tree-head" => format!("{}/pki/mtc/tree-head", base_url),
                "ca" => format!("{}/pki/mtc/{}/ca.pem", base_url, track.slug()),
                "cosigners" => format!("{}/pki/mtc/{}/cosigners.json", base_url, track.slug()),
                "checkpoint" => format!("{}/mtc/{}/{}/checkpoint", base_url, track.slug(), log_no),
                "landmarks" => format!("{}/mtc/{}/{}/landmarks", base_url, track.slug(), log_no),
                other => return Err(format!("unknown mtc subcommand '{}'", other)),
            };
            let r = http_request("GET", &url, None, None, &[])?;
            if r.status != 200 {
                return Err(format!("mtc {} failed HTTP {}", sub, r.status));
            }
            if let Some(out) = get_opt(&args, "--out") {
                fs::write(&out, &r.body).map_err(|e| e.to_string())?;
                println!("Saved {} bytes to {}", r.body.len(), out);
            } else {
                println!("{}", String::from_utf8_lossy(&r.body));
            }
        }
        "mtc-verify" => {
            run_mtc_verify_cli(&args, &base_url)?;
        }
        "vetkd-keygen-tpk" | "vetkd-encrypt" | "vetkd-recover-key" | "vetkd-decrypt" | "vetkd" => {
            let sub = match args[0].as_str() {
                "vetkd-keygen-tpk" => "keygen-tpk",
                "vetkd-encrypt" => "encrypt",
                "vetkd-recover-key" => "recover-key",
                "vetkd-decrypt" => "decrypt",
                _ => args
                    .get(1)
                    .map(String::as_str)
                    .ok_or("vetkd requires keygen-tpk|verify-key|encrypt|extract-key|recover-key|decrypt|derive")?,
            };
            match sub {
                "verify-key" => {
                    let chain = get_opt_checked(&args, "--chain-id")?.ok_or("missing --chain-id")?;
                    let key: [u8; 32] = hex::decode(
                        get_opt_checked(&args, "--key-id")?.ok_or("missing --key-id")?,
                    )
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or("--key-id requires 64 hex digits")?;
                    let minimum = get_opt_checked(&args, "--min-height")?
                        .ok_or("missing --min-height")?
                        .parse::<u64>()
                        .map_err(|_| "invalid --min-height")?;
                    let pin = resolve_cli_pinned_consensus_digest(&args)?
                        .ok_or("verify-key requires a pinned consensus key digest")?;
                    let out = get_opt_checked(&args, "--out")?
                        .filter(|p| p.ends_with(".cbor"))
                        .ok_or("verify-key requires --out <mpk.cbor>")?;
                    let url = format!("{base_url}/pki/vetkd/keys/{}", hex::encode(key));
                    let response = http_request("GET", &url, None, None, &[])?;
                    if response.status != 200 {
                        return Err(format!("vetKD key directory HTTP {}", response.status));
                    }
                    let body = serde_json::from_slice(&response.body).map_err(|e| e.to_string())?;
                    let (height, mpk) = qtn_core::light_client::verify_vetkd_legacy_key_json(
                        &body, &chain, minimum, &pin, &key,
                    )?;
                    let bytes = cbor2::to_canonical_vec(mpk.raw_mpk()).map_err(|e| e.to_string())?;
                    fs::write(&out, bytes).map_err(|e| e.to_string())?;
                    println!("{}", json!({"masterKeyId": hex::encode(key),
                        "chainId": chain, "height": height, "out": out}));
                }
                "keygen-tpk" => {
                    let out_tpk = get_opt(&args, "--out-tpk")
                        .ok_or("keygen-tpk requires --out-tpk <tpk.cbor>")?;
                    let out_tsk = get_opt(&args, "--out-tsk")
                        .ok_or("keygen-tpk requires --out-tsk <tsk.cbor>")?;
                    let mut rng = os_seeded_rng();
                    let (tpk, tsk) = generate_transport_keypair(&mut rng);
                    let tpk_bytes = cbor2::to_canonical_vec(&tpk).map_err(|e| e.to_string())?;
                    let tsk_bytes = tsk.to_cbor_bytes()?;
                    fs::write(&out_tpk, &tpk_bytes).map_err(|e| e.to_string())?;
                    write_secret_0600(&out_tsk, &tsk_bytes)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "generated",
                            "tpkBytes": tpk_bytes.len(),
                            "tskBytes": tsk_bytes.len(),
                            "tpkPath": out_tpk,
                            "tskPath": out_tsk,
                        }))
                        .unwrap()
                    );
                }
                "encrypt" => {
                    let mpk = load_vetkd_mpk(&args, &base_url)?;
                    let suffix = get_opt(&args, "--suffix")
                        .or_else(|| get_opt(&args, "--identity"))
                        .ok_or("encrypt requires --suffix <id>")?;
                    let msg = get_opt(&args, "--message")
                        .ok_or("encrypt requires --message <text>")?;
                    let out = get_opt(&args, "--out")
                        .ok_or("encrypt requires --out <ct.json|cbor>")?;
                    let chain_id = vetkd_chain_id(&args, &base_url, true)?;
                    let explicit_scope = resolve_cli_vetkd_scope(&args)?;
                    let (scope_str, identity_str, scope_opt) = if let Some(sc) = explicit_scope {
                        let (s, id) = sc.extraction_input(&chain_id, &suffix)?;
                        (s, id.to_owned(), Some(sc))
                    } else if let Some(raw_sc) = get_opt(&args, "--raw-scope") {
                        (raw_sc, suffix.clone(), None)
                    } else {
                        qtn_core::chain_kernel::validate_vetkd_identity_suffix(&suffix)?;
                        let kp = get_opt(&args, "--key").ok_or(
                            "encrypt requires --key <key.json> or an offline scope (--scope-account / --scope-domain / --scope-timelock)",
                        )?;
                        let kf = KeyFile::load(&kp)?;
                        (
                            qtn_core::pq_vetkd::vetkd_bind_chain_scope(
                                &chain_id,
                                "sys:vetkd::acme-gateway",
                            )?,
                            format!("{}:{}", kf.account_id, suffix),
                            None,
                        )
                    };
                    let mut rng = os_seeded_rng();
                    if has_flag(&args, "--envelope") {
                        let scope = scope_opt.ok_or("--envelope requires a typed --scope-*")?;
                        let env = ValidatedVetKdMpk::try_new(mpk)?.seal(
                            &chain_id,
                            scope,
                            &identity_str,
                            msg.as_bytes(),
                            &mut rng,
                        )?;
                        let bytes = cbor2::to_canonical_vec(&env).map_err(|e| e.to_string())?;
                        fs::write(&out, &bytes).map_err(|e| e.to_string())?;
                        println!(
                            "{}",
                            json!({"masterKeyId":hex::encode(&*env.master_key_id),
                            "suite":env.suite,"chainId":chain_id,"bytes":bytes.len(),"out":out})
                        );
                        return Ok(());
                    }
                    let ct = try_pq_vetkd_encrypt(&mpk, &scope_str, &identity_str, msg.as_bytes(), &mut rng)?;
                    let wire_len = ct.compact_wire_bytes();
                    if out.ends_with(".cbor") {
                        let cbor = cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?;
                        fs::write(&out, &cbor).map_err(|e| e.to_string())?;
                    } else {
                        let envelope = json!({
                            "identitySuffix": suffix,
                            "scope": scope_opt,
                            "enforcedScope": scope_str,
                            "enforcedIdentity": identity_str,
                            "compactWireBytes": wire_len,
                            "ciphertext": ct,
                        });
                        fs::write(&out, serde_json::to_vec(&envelope).unwrap())
                            .map_err(|e| e.to_string())?;
                    }
                    println!(
                        "Encrypted {} bytes offline (Module-MP12 FO-IBE, 0 STARK, 0 Gas: {} / {}, packed {} B) -> {}",
                        msg.len(),
                        scope_str,
                        identity_str,
                        wire_len,
                        out
                    );
                }
                "extract-key" => {
                    let kp = get_opt(&args, "--key")
                        .ok_or("extract-key requires --key <key.json>")?;
                    let kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kf, &base_url)?;
                    let mpk = load_vetkd_mpk(&args, &base_url)?;
                    let explicit_scope = resolve_cli_vetkd_scope(&args)?;
                    let is_utc_timelock = matches!(
                        explicit_scope,
                        Some(VetKdIdentityScope::TimeLockUnixSec { .. })
                    );
                    let suffix = match get_opt(&args, "--suffix") {
                        Some(s) => s,
                        None if is_utc_timelock => DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string(),
                        None => return Err("extract-key requires --suffix <id>".into()),
                    };
                    let out = get_opt(&args, "--out")
                        .ok_or("extract-key requires --out <sk_id.cbor>")?;
                    let chain_id = vetkd_chain_id(&args, &base_url, false)?;
                    let suffix = match &explicit_scope {
                        Some(sc) => sc.extraction_input(&chain_id, &suffix)?.1.to_owned(),
                        None => {
                            qtn_core::chain_kernel::validate_vetkd_identity_suffix(&suffix)?;
                            suffix
                        }
                    };
                    let (scope_str, id_str) = match &explicit_scope {
                        Some(sc) => (sc.canonical_scope_for_chain(&chain_id), suffix.clone()),
                        None => (
                            qtn_core::pq_vetkd::vetkd_bind_chain_scope(
                                &chain_id,
                                "sys:vetkd::acme-gateway",
                            )?,
                            format!("{}:{}", kf.account_id, suffix),
                        ),
                    };
                    let public_scope = matches!(
                        explicit_scope,
                        Some(
                            VetKdIdentityScope::TimeLock { .. }
                                | VetKdIdentityScope::TimeLockUnixSec { .. }
                        )
                    ) && id_str == DEFAULT_PUBLIC_TIMELOCK_IDENTITY;
                    let inline =
                        get_opt(&args, "--tpk").is_some() || get_opt(&args, "--tsk").is_some();
                    if has_flag(&args, "--public-tpk") && (!public_scope || inline) {
                        return Err(
                            "--public-tpk requires a public timelock and no inline keys".into()
                        );
                    }
                    let use_public_tpk = has_flag(&args, "--public-tpk")
                        || (is_utc_timelock && public_scope && !inline);
                    let (tpk, tsk) = if use_public_tpk {
                        derive_public_transport_keypair(&chain_id, &scope_str, &id_str)
                    } else {
                        match (get_opt(&args, "--tpk"), get_opt(&args, "--tsk")) {
                            (Some(tpk_p), Some(tsk_p)) => {
                                let tpk: PqTransportPublicKey = cbor2::from_slice(
                                    &fs::read(&tpk_p).map_err(|e| e.to_string())?,
                                )
                                .map_err(|e| format!("decode tpk CBOR: {}", e))?;
                                let tsk_raw =
                                    Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
                                let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
                                (tpk, tsk)
                            }
                            (None, None) => {
                                let mut rng = os_seeded_rng();
                                generate_transport_keypair(&mut rng)
                            }
                            _ => return Err("pass both --tpk and --tsk, or omit both".into()),
                        }
                    };
                    let url = format!("{}/pki/vetkd/derive", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = if use_public_tpk {
                        serde_json::to_vec(&KeyedVetKdDeriveHttpRequest {
                            master_key_id: hex::encode(mpk.master_key_id()?),
                            identity_suffix: suffix.clone(),
                            scope: explicit_scope.clone().ok_or("missing public scope")?,
                            transport: TransportKeyRef::PublicDeterministic,
                        })
                    } else {
                        serde_json::to_vec(&VetKdDeriveHttpRequest {
                            identity_suffix: suffix.clone(),
                            scope: explicit_scope.clone(),
                            ciphertext: None,
                            transport_public_key: tpk,
                        })
                    }
                    .map_err(|e| e.to_string())?;
                    let jws = make_jws_with_base(&kf, &base_url, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    if r.status != 200 {
                        return Err(format!(
                            "vetkd extract-key failed HTTP {}: {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                        ));
                    }
                    let agg: AggregatedEncryptedVetKdShare =
                        serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                    let sk_id = client_recover_and_verify_identity_key(
                        &mpk, &tsk, &scope_str, &id_str, &agg,
                    )?;
                    let sk_cbor = Zeroizing::new(if use_public_tpk || has_flag(&args, "--compact") {
                        sk_id.to_compact_cbor_bytes()?
                    } else {
                        sk_id.to_cbor_bytes()?
                    });
                    write_secret_0600(&out, &sk_cbor)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "extracted_and_verified",
                            "scope": scope_str,
                            "identity": id_str,
                            "publicTransportKey": use_public_tpk,
                            "skIdCborBytes": sk_cbor.len(),
                            "outPath": out,
                        }))
                        .unwrap()
                    );
                }
                "recover-key" => {
                    let mpk = load_vetkd_mpk(&args, &base_url)?;
                    let tsk_p = get_opt(&args, "--tsk")
                        .ok_or("recover-key requires --tsk <tsk.cbor>")?;
                    let agg_p = get_opt(&args, "--agg-share")
                        .ok_or("recover-key requires --agg-share <agg.cbor|json>")?;
                    let scope_str = get_opt(&args, "--scope")
                        .ok_or("recover-key requires --scope <canonical_scope>")?;
                    let id_str = get_opt(&args, "--identity")
                        .ok_or("recover-key requires --identity <sub_identity>")?;
                    let out = get_opt(&args, "--out")
                        .ok_or("recover-key requires --out <sk_id.cbor>")?;
                    let tsk_raw = Zeroizing::new(fs::read(&tsk_p).map_err(|e| e.to_string())?);
                    let tsk = PqTransportSecretKey::from_cbor_bytes(&tsk_raw)?;
                    let agg_raw = fs::read(&agg_p).map_err(|e| e.to_string())?;
                    let agg: AggregatedEncryptedVetKdShare = if agg_p.ends_with(".cbor") {
                        cbor2::from_slice(&agg_raw).map_err(|e| e.to_string())?
                    } else {
                        serde_json::from_slice(&agg_raw).map_err(|e| e.to_string())?
                    };
                    let sk_id = client_recover_and_verify_identity_key(
                        &mpk, &tsk, &scope_str, &id_str, &agg,
                    )?;
                    let sk_cbor = Zeroizing::new(sk_id.to_cbor_bytes()?);
                    write_secret_0600(&out, &sk_cbor)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "recovered_and_verified",
                            "scope": scope_str,
                            "identity": id_str,
                            "skIdCborBytes": sk_cbor.len(),
                            "outPath": out,
                        }))
                        .unwrap()
                    );
                }
                "decrypt" => {
                    let mpk = load_vetkd_mpk(&args, &base_url)?;
                    let sk_p = get_opt(&args, "--sk-id")
                        .ok_or("decrypt requires --sk-id <sk_id.cbor>")?;
                    let ct_p = get_opt(&args, "--ct")
                        .ok_or("decrypt requires --ct <ct.cbor|json>")?;
                    let sk_raw = Zeroizing::new(fs::read(&sk_p).map_err(|e| e.to_string())?);
                    let sk_id = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &sk_raw)?;
                    let ct_raw = fs::read(&ct_p).map_err(|e| e.to_string())?;
                    let pt = Zeroizing::new(if has_flag(&args, "--envelope") {
                        let chain_id = vetkd_chain_id(&args, &base_url, true)?;
                        let env = VetKdEnvelope::from_canonical_bytes(&ct_raw)?;
                        ValidatedVetKdMpk::try_new(mpk)?.open(&chain_id, &sk_id, env)?
                    } else {
                        let ct: PqVetKdCiphertext = if ct_p.ends_with(".cbor") {
                            cbor2::from_slice(&ct_raw).map_err(|e| e.to_string())?
                        } else {
                            let env_v: Value =
                                serde_json::from_slice(&ct_raw).map_err(|e| e.to_string())?;
                            if env_v.get("ciphertext").is_some() {
                                serde_json::from_value(env_v["ciphertext"].clone())
                                    .map_err(|e| e.to_string())?
                            } else {
                                serde_json::from_value(env_v).map_err(|e| e.to_string())?
                            }
                        };
                        vetkd_ibe_decrypt(&mpk, &sk_id, &ct)?
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "decrypted_offline",
                            "plaintextUtf8": String::from_utf8_lossy(&pt),
                            "plaintextHex": hex::encode(&pt),
                        }))
                        .unwrap()
                    );
                }
                "derive" => {
                    let kp = get_opt(&args, "--key")
                        .ok_or("vetkd derive requires --key <key.json>")?;
                    let kf = KeyFile::load(&kp)?;
                    ensure_acme_account(&kf, &base_url)?;
                    let mpk = load_vetkd_mpk(&args, &base_url)?;
                    let ct_path = get_opt(&args, "--ct")
                        .ok_or("derive requires --ct <ct.json>")?;
                    let env_v: Value = serde_json::from_slice(
                        &fs::read(&ct_path).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    let suffix = env_v["identitySuffix"]
                        .as_str()
                        .ok_or("missing identitySuffix")?
                        .to_string();
                    let scope_opt: Option<VetKdIdentityScope> = env_v
                        .get("scope")
                        .filter(|v| !v.is_null())
                        .cloned()
                        .map(serde_json::from_value)
                        .transpose()
                        .map_err(|e| e.to_string())?;
                    let ct: PqVetKdCiphertext =
                        serde_json::from_value(env_v["ciphertext"].clone())
                            .map_err(|e| e.to_string())?;
                    let mut rng = os_seeded_rng();
                    let (tpk, tsk) = generate_transport_keypair(&mut rng);
                    let url = format!("{}/pki/vetkd/derive", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&VetKdDeriveHttpRequest {
                        identity_suffix: suffix,
                        scope: scope_opt,
                        ciphertext: None,
                        transport_public_key: tpk,
                    })
                    .unwrap();
                    let jws = make_jws_with_base(&kf, &base_url, &url, &nonce, false, &pay)?;
                    let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                    if r.status != 200 {
                        return Err(format!(
                            "vetkd derive failed HTTP {}: {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                        ));
                    }
                    let agg: AggregatedEncryptedVetKdShare =
                        serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                    let pt = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "decrypted",
                            "plaintextUtf8": String::from_utf8_lossy(&pt),
                            "plaintextHex": hex::encode(&pt),
                            "aggSharePackedBytes": agg.compact_wire_bytes(),
                        }))
                        .unwrap()
                    );
                }
                "timelock-encrypt" => {
                    let (mpk, master) = timelock_mpk(&args, &base_url, false)?;
                    let unlock_unix_secs: u64 = get_opt(&args, "--unlock-utc")
                        .ok_or("timelock-encrypt requires --unlock-utc <unix_secs>")?
                        .parse()
                        .map_err(|_| "invalid --unlock-utc UNIX timestamp")?;
                    let chain_id = vetkd_chain_id(&args, &base_url, true)?;
                    let identity_str = get_opt(&args, "--identity")
                        .unwrap_or_else(|| DEFAULT_PUBLIC_TIMELOCK_IDENTITY.to_string());
                    let requested = unlock_unix_secs;
                    let unlock_unix_secs = if has_flag(&args, "--public-pulse") {
                        if !identity_str.is_empty()
                            && identity_str != DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                        {
                            return Err("--public-pulse requires the public identity".into());
                        }
                        let aligned = qtn_core::pq_vetkd::lifecycle::public_pulse(requested)?;
                        eprintln!(
                            "Requested UTC {requested}, effective UTC {aligned}, delay {} s",
                            aligned - requested
                        );
                        aligned
                    } else {
                        requested
                    };
                    let plain = Zeroizing::new(if let Some(in_p) = get_opt(&args, "--in") {
                        fs::read(&in_p).map_err(|e| format!("read {}: {}", in_p, e))?
                    } else if let Some(m) =
                        get_opt(&args, "--message").or_else(|| get_opt(&args, "--msg"))
                    {
                        m.into_bytes()
                    } else {
                        return Err(
                            "timelock-encrypt requires --in <plain_file> or --message <text>"
                                .into(),
                        );
                    });
                    let out = get_opt(&args, "--out")
                        .ok_or("timelock-encrypt requires --out <ct.cbor|json>")?;
                    let scope = VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
                    let (scope_str, identity_str) =
                        scope.extraction_input(&chain_id, &identity_str)?;
                    let mut rng = os_seeded_rng();
                    let mut result = json!({
                        "status": "timelock_encrypted_offline",
                        "requestedUnixSecs": requested,
                        "alignmentDelaySecs": unlock_unix_secs - requested,
                        "unlockUnixSecs": unlock_unix_secs,
                        "chainId": chain_id,
                        "enforcedScope": scope_str,
                        "identity": identity_str,
                        "plaintextBytes": plain.len(),
                        "outPath": out,
                    });
                    let bytes = if let Some(id) = master {
                        if out.ends_with(".json") {
                            return Err("timelock envelopes require CBOR output".into());
                        }
                        let env = ValidatedVetKdMpk::try_new(mpk)?.seal(
                            &chain_id,
                            scope,
                            identity_str,
                            &plain,
                            &mut rng,
                        )?;
                        result["masterKeyId"] = json!(hex::encode(id));
                        result["suite"] = json!(env.suite);
                        result["compactWireBytes"] = json!(
                            env.kem_packed.len() + env.encrypted_payload.len() + env.aead_tag.len()
                        );
                        cbor2::to_canonical_vec(&env).map_err(|e| e.to_string())?
                    } else {
                        let ct =
                            try_pq_vetkd_encrypt(&mpk, &scope_str, identity_str, &plain, &mut rng)?;
                        let wire_len = ct.compact_wire_bytes();
                        result["compactWireBytes"] = json!(wire_len);
                        if out.ends_with(".cbor") || out.ends_with(".ct") {
                            cbor2::to_canonical_vec(&ct).map_err(|e| e.to_string())?
                        } else {
                            serde_json::to_vec_pretty(&json!({
                                "identitySuffix": identity_str,
                                "unlockUnixSecs": unlock_unix_secs,
                                "scope": scope,
                                "enforcedScope": scope_str,
                                "enforcedIdentity": identity_str,
                                "compactWireBytes": wire_len,
                                "ciphertext": ct,
                            }))
                            .map_err(|e| e.to_string())?
                        }
                    };
                    fs::write(&out, &bytes).map_err(|e| e.to_string())?;
                    result["bytes"] = json!(bytes.len());
                    println!("{}", serde_json::to_string_pretty(&result).unwrap());
                }
                "timelock-decrypt" => {
                    let in_p = get_opt(&args, "--in")
                        .or_else(|| get_opt(&args, "--ct"))
                        .ok_or("timelock-decrypt requires --in <ct.cbor|json>")?;
                    let ct_raw = fs::read(&in_p).map_err(|e| format!("read {}: {}", in_p, e))?;
                    let ct = TimelockCiphertext::decode(&ct_raw)?;
                    let (mpk, master) = timelock_mpk(
                        &args,
                        &base_url,
                        matches!(ct, TimelockCiphertext::Envelope(_)),
                    )?;
                    let chain_id = vetkd_chain_id(&args, &base_url, true)?;
                    let (unlock_secs, identity) = ct.route(&chain_id, master)?;
                    if let Some(utc) = get_opt_checked(&args, "--unlock-utc")? {
                        if utc.parse::<u64>().ok() != Some(unlock_secs) {
                            return Err("--unlock-utc does not match the ciphertext".into());
                        }
                    }
                    let key_raw: Zeroizing<Vec<u8>> =
                        if let Some(key_p) = get_opt_checked(&args, "--key")? {
                            Zeroizing::new(
                                fs::read(&key_p).map_err(|e| format!("read {}: {}", key_p, e))?,
                            )
                        } else {
                            if identity != DEFAULT_PUBLIC_TIMELOCK_IDENTITY {
                                return Err("custom timelock identities require --key".into());
                            }
                            let mut url = format!("{base_url}/chain/timelock/utc/{unlock_secs}");
                            if let Some(id) = master {
                                url.push_str(&format!("?key_id={}", hex::encode(id)));
                            }
                            let r = http_request("GET", &url, None, Some("application/json"), &[])?;
                            if r.status != 200 {
                                return Err(format!(
                                    "GET /chain/timelock/utc/{} returned HTTP {}: {}",
                                    unlock_secs,
                                    r.status,
                                    String::from_utf8_lossy(&r.body)
                                ));
                            }
                            Zeroizing::new(r.body)
                        };
                    let sk_cbor: Zeroizing<Vec<u8>> =
                        if let Ok(v) = serde_json::from_slice::<Value>(&key_raw) {
                            let hex_s = v
                                .get("packedSkCborHex")
                                .or_else(|| v.get("packed_sk_cbor_hex"))
                                .and_then(Value::as_str)
                                .ok_or("timelock key JSON missing packedSkCborHex")?;
                            Zeroizing::new(hex::decode(hex_s.trim()).map_err(|e| e.to_string())?)
                        } else {
                            key_raw
                        };
                    let sk_id = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk, &sk_cbor)?;
                    let pt = Zeroizing::new(match ct {
                        TimelockCiphertext::Envelope(env) => {
                            ValidatedVetKdMpk::try_new(mpk)?.open(&chain_id, &sk_id, env)?
                        }
                        TimelockCiphertext::Legacy(ct) => vetkd_ibe_decrypt(&mpk, &sk_id, &ct)?,
                    });
                    let out_opt = get_opt(&args, "--out");
                    if let Some(ref out_p) = out_opt {
                        fs::write(out_p, &*pt).map_err(|e| format!("write {}: {}", out_p, e))?;
                    }
                    let mut resp = json!({
                        "status": "timelock_decrypted_offline",
                        "scope": sk_id.canister_scope,
                        "plaintextBytes": pt.len(),
                        "outPath": out_opt,
                    });
                    if let Some(id) = master {
                        resp["masterKeyId"] = json!(hex::encode(id));
                    }
                    if out_opt.is_none() {
                        resp["plaintextUtf8"] = json!(String::from_utf8_lossy(&pt));
                    }
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                }
                other => return Err(format!("unknown vetkd subcommand '{}'", other)),
            }
        }
        "beacon" => {
            let sub = args
                .get(1)
                .ok_or("beacon requires landmarks|get|verify|tsa|tsa-get|verify-tsa")?;
            match sub.as_str() {
                "landmarks" => {
                    let use_cbor = has_flag(&args, "--cbor");
                    let accept = if use_cbor {
                        "application/cbor"
                    } else {
                        "application/json"
                    };
                    let mut trust = load_cli_simplex_trust_bundle(&args)?;
                    let allow_unpinned = has_flag(&args, "--allow-unpinned");
                    let mut verified_anchors = Vec::new();
                    let mut json_items = Vec::new();
                    let mut raw_records = Vec::new();
                    let mut after = 0;
                    let out = get_opt_checked(&args, "--out")?;
                    loop {
                        let url = format!("{base_url}/chain/tlog/landmarks?after={after}");
                        let r = http_request("GET", &url, None, Some(accept), &[])?;
                        if r.status != 200 {
                            return Err(format!(
                                "beacon landmarks failed HTTP {}: {}",
                                r.status,
                                String::from_utf8_lossy(&r.body)
                            ));
                        }
                        let records: Vec<L1LandmarkRecord> = if use_cbor {
                            cbor2::from_slice(&r.body)
                                .map_err(|e| format!("decode landmarks CBOR: {e}"))?
                        } else {
                            decode_landmarks_json(&r.body)?
                        };
                        if records.is_empty() {
                            break;
                        }
                        for rec in &records {
                            if rec.landmark_id <= after {
                                return Err("landmark ids must increase between pages".into());
                            }
                            after = rec.landmark_id;
                            verified_anchors.push(trust.read_landmark(rec, allow_unpinned)?);
                        }
                        if out.is_some() {
                            if !use_cbor {
                                let page: Value =
                                    serde_json::from_slice(&r.body).map_err(|e| e.to_string())?;
                                json_items.extend_from_slice(
                                    page["landmarks"].as_array().ok_or("missing landmarks")?,
                                );
                            } else if allow_unpinned {
                                raw_records.extend(records);
                            }
                        }
                    }
                    let pinned = !trust.unpinned_landmarks
                        && (trust.validator_pks.is_some() || trust.wots_root.is_some());
                    if let Some(out) = out {
                        // Only verified records become reusable local trust anchors.
                        let bytes = if use_cbor && pinned {
                            cbor2::to_canonical_vec(&verified_anchors).map_err(|e| e.to_string())?
                        } else if use_cbor {
                            cbor2::to_canonical_vec(&raw_records).map_err(|e| e.to_string())?
                        } else {
                            serde_json::to_vec(
                                &json!({"count":json_items.len(), "landmarks":json_items}),
                            )
                            .map_err(|e| e.to_string())?
                        };
                        fs::write(&out, bytes).map_err(|e| format!("write {out}: {e}"))?;
                    }
                    let summary: Vec<Value> = verified_anchors
                        .iter()
                        .map(|a| {
                            json!({
                                "landmarkId": a.landmark_id,
                                "chainId": a.chain_id,
                                "treeSize": a.tree_size,
                                "postHeaderLogRootHex": hex::encode(*a.post_header_log_root),
                            })
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": if pinned { "VALID" } else { "UNPINNED" },
                            "count": summary.len(),
                            "landmarks": summary,
                        }))
                        .unwrap()
                    );
                }
                "get" => {
                    let path = if let Some(r) = get_opt(&args, "--round") {
                        format!("{}/chain/randomness/round/{}", base_url, r)
                    } else if let Some(h) = get_opt(&args, "--height") {
                        format!("{}/chain/randomness/{}", base_url, h)
                    } else {
                        format!("{}/chain/randomness/latest", base_url)
                    };
                    let (path, accept) = proof_request(path, &args)?;
                    let r = http_request("GET", &path, None, Some(accept), &[])?;
                    if r.status != 200 {
                        return Err(format!(
                            "beacon get failed HTTP {}: {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                        ));
                    }
                    output_proof(&r.body, &args)?;
                }
                "verify" => {
                    let proof_path = get_opt(&args, "--proof")
                        .ok_or("beacon verify requires --proof <proof.cbor|json>")?;
                    let raw_proof =
                        fs::read(&proof_path).map_err(|e| format!("read {}: {}", proof_path, e))?;
                    let allow_unpinned = has_flag(&args, "--allow-unpinned");
                    let domain_opt = get_opt(&args, "--domain");
                    let ctx_bytes = if let Some(h) = get_opt(&args, "--context-hex") {
                        hex::decode(h.trim()).map_err(|e| format!("context-hex: {e}"))?
                    } else if let Some(c) = get_opt(&args, "--context") {
                        c.into_bytes()
                    } else {
                        Vec::new()
                    };
                    let derive_arg = domain_opt
                        .as_deref()
                        .map(|d| (d, ctx_bytes.as_slice()));
                    let v = if !has_flag(&args, "--cbor")
                        && serde_json::from_slice::<Value>(&raw_proof).is_ok()
                    {
                        let bundle: Value =
                            serde_json::from_slice(&raw_proof).map_err(|e| e.to_string())?;
                        let pin = resolve_cli_pinned_consensus_digest(&args)?;
                        verify_randomness_beacon_proof_json(&bundle, pin.as_ref(), derive_arg)?
                    } else {
                        let owned_trust = load_cli_simplex_trust_bundle(&args)?;
                        let mut verified = verify_randomness_beacon_proof_cbor(
                            &raw_proof,
                            &owned_trust.verifier(),
                            derive_arg,
                        )?;
                        verified.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
                        verified
                    };
                    let status = if v.consensus_pk_pinned { "VALID" } else { "UNPINNED" };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": status,
                            "beaconKind": v.kind,
                            "chainId": v.chain_id,
                            "height": v.height,
                            "proofHeight": v.proof_height,
                            "timestampUnixMs": v.timestamp_unix_ms,
                            "fastBeaconHex": hex::encode(v.fast_beacon),
                            "latestStrongBeaconHex": v.strong_beacon_verified.then(|| hex::encode(v.latest_strong_beacon)),
                            "strongBeaconRound": v.strong_beacon_round,
                            "strongBeaconVerified": v.strong_beacon_verified,
                            "weak": v.weak,
                            "contributorCount": v.contributor_count,
                            "minContributors": v.min_contributors,
                            "derivedRandomnessHex": v.derived_randomness.map(hex::encode),
                            "stateRootHex": hex::encode(v.state_root),
                            "blockStateRootHex": hex::encode(v.block_state_root),
                            "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
                            "consensusKeyPinned": v.consensus_pk_pinned,
                        }))
                        .unwrap()
                    );
                    if !v.consensus_pk_pinned && !allow_unpinned {
                        return Err(format!(
                            "BEACON_PROOF_UNPINNED: consensus key / validator set {} is not pinned. Re-run with --consensus-pk-digest {} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                            hex::encode(v.consensus_pk_digest),
                            hex::encode(v.consensus_pk_digest),
                        ));
                    }
                }
                "tsa" => {
                    let kp = get_opt(&args, "--key")
                        .ok_or("beacon tsa requires --key <key.json>")?;
                    let kf = KeyFile::load(&kp)?;
                    let digest: [u8; 32] = if let Some(fp) = get_opt(&args, "--file") {
                        let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
                        sha3_256_digest(&data)
                    } else if let Some(dh) = get_opt(&args, "--digest-hex") {
                        hex::decode(dh.trim())
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .ok_or("--digest-hex must be 64 hex characters")?
                    } else {
                        return Err(
                            "beacon tsa requires --file <doc> or --digest-hex <64-hex>".into(),
                        );
                    };
                    let digest_hex = hex::encode(digest);
                    if has_flag(&args, "--multi-host") {
                        let (chain_id, nonce) = fetch_next_nonce(&base_url, &kf.account_id)?;
                        let use_cbor = has_flag(&args, "--cbor");
                        let payload = SystemPrimitivePayload::AnchorTimestampDigest {
                            digest: digest.into(),
                        };
                        submit_signed_tx(&base_url, &chain_id, nonce, &kf, payload, use_cbor)?;
                        // Poll GET /pki/tsa/timestamp/{digestHex} until the finalized block anchors it (`B11`).
                        let (poll_url, accept) = proof_request(
                            format!("{base_url}/pki/tsa/timestamp/{digest_hex}"),
                            &args,
                        )?;
                        let mut token_body: Option<Vec<u8>> = None;
                        for _ in 0..30 {
                            let r = http_request("GET", &poll_url, None, Some(accept), &[])?;
                            if r.status == 200 {
                                token_body = Some(r.body);
                                break;
                            }
                            if r.status != 404 {
                                return Err(format!(
                                    "beacon tsa poll failed HTTP {}: {}",
                                    r.status,
                                    String::from_utf8_lossy(&r.body)
                                ));
                            }
                            std::thread::sleep(Duration::from_millis(500));
                        }
                        let body = token_body.ok_or_else(|| {
                            format!(
                                "timed out waiting for finalized timestamp token at {}",
                                poll_url
                            )
                        })?;
                        output_proof(&body, &args)?;
                    } else {
                        ensure_acme_account(&kf, &base_url)?;
                        let url = format!("{}/pki/tsa/timestamp", base_url);
                        let nonce = fetch_acme_nonce(&base_url)?;
                        let pay = serde_json::to_vec(&json!({
                            "digestHex": digest_hex,
                        }))
                        .unwrap();
                        let jws = make_jws_with_base(&kf, &base_url, &url, &nonce, false, &pay)?;
                        let r = http_request("POST", &url, Some("application/jose+json"), None, &jws)?;
                        if r.status != 200 {
                            return Err(format!(
                                "beacon tsa failed HTTP {}: {}",
                                r.status,
                                String::from_utf8_lossy(&r.body)
                            ));
                        }
                        if let Some(out) = get_opt(&args, "--out") {
                            fs::write(&out, &r.body).map_err(|e| format!("write {}: {}", out, e))?;
                        }
                        println!("{}", String::from_utf8_lossy(&r.body));
                    }
                }
                "tsa-get" => {
                    let digest: [u8; 32] = if let Some(fp) = get_opt(&args, "--file") {
                        let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
                        sha3_256_digest(&data)
                    } else if let Some(dh) = get_opt(&args, "--digest-hex") {
                        hex::decode(dh.trim())
                            .ok()
                            .and_then(|b| b.try_into().ok())
                            .ok_or("--digest-hex must be 64 hex characters")?
                    } else {
                        return Err(
                            "beacon tsa-get requires --file <doc> or --digest-hex <64-hex>".into(),
                        );
                    };
                    let url = format!("{}/pki/tsa/timestamp/{}", base_url, hex::encode(digest));
                    let (url, accept) = proof_request(url, &args)?;
                    let r = http_request("GET", &url, None, Some(accept), &[])?;
                    if r.status != 200 {
                        return Err(format!(
                            "beacon tsa-get failed HTTP {}: {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                        ));
                    }
                    output_proof(&r.body, &args)?;
                }
                "verify-tsa" => {
                    let token_path = get_opt(&args, "--token")
                        .ok_or("beacon verify-tsa requires --token <token.cbor|json>")?;
                    let raw_token =
                        fs::read(&token_path).map_err(|e| format!("read {}: {}", token_path, e))?;
                    let expected_digest: Option<[u8; 32]> =
                        if let Some(fp) = get_opt(&args, "--file") {
                            let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
                            Some(sha3_256_digest(&data))
                        } else if let Some(dh) = get_opt(&args, "--digest-hex") {
                            Some(
                                hex::decode(dh.trim())
                                    .ok()
                                    .and_then(|b| b.try_into().ok())
                                    .ok_or("--digest-hex must be 64 hex characters")?,
                            )
                        } else {
                            None
                        };
                    let allow_unpinned = has_flag(&args, "--allow-unpinned");
                    let v = if !has_flag(&args, "--cbor")
                        && serde_json::from_slice::<Value>(&raw_token).is_ok()
                    {
                        let bundle: Value =
                            serde_json::from_slice(&raw_token).map_err(|e| e.to_string())?;
                        let pin = resolve_cli_pinned_consensus_digest(&args)?;
                        verify_timestamp_token_json(
                            &bundle,
                            expected_digest.as_ref(),
                            pin.as_ref(),
                        )?
                    } else {
                        let owned_trust = load_cli_simplex_trust_bundle(&args)?;
                        let mut verified = verify_timestamp_token_cbor(
                            &raw_token,
                            expected_digest.as_ref(),
                            &owned_trust.verifier(),
                        )?;
                        verified.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
                        verified
                    };
                    let status = if v.consensus_pk_pinned { "VALID" } else { "UNPINNED" };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": status,
                            "digestHex": hex::encode(v.digest),
                            "submitter": v.submitter.to_string(),
                            "anchoredHeight": v.anchored_height,
                            "anchoredTimestampUnixMs": v.anchored_timestamp_unix_ms,
                            "fastBeaconHex": hex::encode(v.fast_beacon),
                            "latestStrongBeaconHex": hex::encode(v.latest_strong_beacon),
                            "chainId": v.chain_id,
                            "provenAtHeight": v.proven_at_height,
                            "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
                            "consensusKeyPinned": v.consensus_pk_pinned,
                        }))
                        .unwrap()
                    );
                    if !v.consensus_pk_pinned && !allow_unpinned {
                        return Err(format!(
                            "TSA_TOKEN_UNPINNED: consensus key / validator set {} is not pinned. Re-run with --consensus-pk-digest {} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                            hex::encode(v.consensus_pk_digest),
                            hex::encode(v.consensus_pk_digest),
                        ));
                    }
                }
                other => return Err(format!("unknown beacon subcommand '{}'", other)),
            }
        }
        "verify" => {
            let sub = args.get(1).ok_or("verify requires cert|mtc|account-proof")?;
            match sub.as_str() {
                "cert" => {
                    let cert_p = get_opt(&args, "--cert").ok_or("verify cert requires --cert")?;
                    let issuer_p = get_opt(&args, "--issuer").ok_or("verify cert requires --issuer")?;
                    let cert_der = load_cert_der(&cert_p)?;
                    let issuer_der = load_cert_der(&issuer_p)?;
                    let (_, issuer_pk) = parse_x509_cert_serial_and_pk(&issuer_der)?;
                    let (serial_be, subj_pk) =
                        verify_and_extract_x509_cert_serial_and_pk(&cert_der, &issuer_pk)?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "VALID",
                            "signatureAlgorithm": "ML-DSA-65 (RFC 9881, 2.16.840.1.101.3.4.3.18)",
                            "serialHex": hex::encode(&serial_be),
                            "serialBytes": serial_be.len(),
                            "subjectPublicKeyBytes": subj_pk.len(),
                        }))
                        .unwrap()
                    );
                }
                "mtc" => {
                    run_mtc_verify_cli(&args, &base_url)?;
                }
                "account-proof" => {
                    let report = verify_cli_account_proof(&args, &base_url)?;
                    println!("{}", serde_json::to_string_pretty(&report).unwrap());
                    if report["consensusKeyPinned"] != true && !has_flag(&args, "--allow-unpinned")
                    {
                        let digest = report["consensusPkDigestHex"].as_str().unwrap_or_default();
                        return Err(format!(
                            "ACCOUNT_PROOF_UNPINNED: consensus key / validator set {digest} is not pinned. Re-run with --consensus-pk-digest {digest} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                        ));
                    }
                }
                "timestamp-token" => {
                    let token_path = get_opt(&args, "--token")
                        .ok_or("verify timestamp-token requires --token <token.cbor|json>")?;
                    let raw_token =
                        fs::read(&token_path).map_err(|e| format!("read {}: {}", token_path, e))?;
                    let expected_digest: Option<[u8; 32]> =
                        if let Some(fp) = get_opt(&args, "--file") {
                            let data = fs::read(&fp).map_err(|e| format!("read {}: {}", fp, e))?;
                            Some(sha3_256_digest(&data))
                        } else if let Some(dh) = get_opt(&args, "--digest-hex") {
                            Some(
                                hex::decode(dh.trim())
                                    .ok()
                                    .and_then(|b| b.try_into().ok())
                                    .ok_or("--digest-hex must be 64 hex characters")?,
                            )
                        } else {
                            None
                        };
                    let allow_unpinned = has_flag(&args, "--allow-unpinned");
                    let v = if !has_flag(&args, "--cbor")
                        && serde_json::from_slice::<Value>(&raw_token).is_ok()
                    {
                        let bundle: Value =
                            serde_json::from_slice(&raw_token).map_err(|e| e.to_string())?;
                        let pin = resolve_cli_pinned_consensus_digest(&args)?;
                        verify_timestamp_token_json(
                            &bundle,
                            expected_digest.as_ref(),
                            pin.as_ref(),
                        )?
                    } else {
                        let owned_trust = load_cli_simplex_trust_bundle(&args)?;
                        let mut verified = verify_timestamp_token_cbor(
                            &raw_token,
                            expected_digest.as_ref(),
                            &owned_trust.verifier(),
                        )?;
                        verified.consensus_pk_pinned &= !owned_trust.unpinned_landmarks;
                        verified
                    };
                    let status = if v.consensus_pk_pinned { "VALID" } else { "UNPINNED" };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": status,
                            "digestHex": hex::encode(v.digest),
                            "submitter": v.submitter.to_string(),
                            "anchoredHeight": v.anchored_height,
                            "anchoredTimestampUnixMs": v.anchored_timestamp_unix_ms,
                            "fastBeaconHex": hex::encode(v.fast_beacon),
                            "latestStrongBeaconHex": hex::encode(v.latest_strong_beacon),
                            "chainId": v.chain_id,
                            "provenAtHeight": v.proven_at_height,
                            "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
                            "consensusKeyPinned": v.consensus_pk_pinned,
                        }))
                        .unwrap()
                    );
                    if !v.consensus_pk_pinned && !allow_unpinned {
                        return Err(format!(
                            "TSA_TOKEN_UNPINNED: consensus key / validator set {} is not pinned. Re-run with --consensus-pk-digest {} (or --trusted-pk <file>) after confirming out of band, or pass --allow-unpinned for explicit TOFU.",
                            hex::encode(v.consensus_pk_digest),
                            hex::encode(v.consensus_pk_digest),
                        ));
                    }
                }
                other => return Err(format!("unknown verify subcommand '{}'", other)),
            }
        }
        other => return Err(format!("unknown command '{}' (run `qtn-cli --help`)", other)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_tsa_and_beacon_fetch_use_the_same_proof_options() {
        let args = ["--cbor", "--known-landmark", "7", "--omit-pks"].map(String::from);
        for path in [
            "/chain/account/id/proof",
            "/pki/tsa/timestamp/00",
            "/chain/randomness/12",
        ] {
            let (url, accept) = proof_request(path.into(), &args).unwrap();
            assert_eq!(url, format!("{path}?known_landmark=7&omit_pks=1"));
            assert_eq!(accept, "application/cbor");
        }
    }

    #[test]
    fn mtc_prefers_tls_and_unpinned_inspection_requires_explicit_flag() {
        let urls = ["http://dev".into(), "https://public".into()];
        assert_eq!(preferred_mtc_log_prefix(&urls), Some("https://public"));
        assert_eq!(preferred_mtc_log_prefix(&urls[..1]), Some("http://dev"));
        let guidance = parse_http_url("https://public").unwrap_err();
        assert!(guidance.contains("--log-prefix http://") && guidance.contains("--url http://"));
        assert!(
            !load_cli_simplex_trust_bundle(&[])
                .unwrap()
                .verifier()
                .allow_unpinned
        );
        assert!(
            load_cli_simplex_trust_bundle(&["--allow-unpinned".into()])
                .unwrap()
                .verifier()
                .allow_unpinned
        );
    }

    #[test]
    fn trusted_validator_file_must_agree_with_its_digest() {
        let file = std::env::temp_dir().join(format!("qtn-roster-{}.json", std::process::id()));
        let args = ["--trusted-pk".to_owned(), file.display().to_string()];
        let roster = [[7u8; 1952]];
        let digest = compute_simplex_validator_set_digest(&roster);
        for pin in [[0u8; 32], digest] {
            let value = json!({
                "validator_public_keys_hex": [hex::encode(roster[0])],
                "consensus_pk_digest_hex": hex::encode(pin),
            });
            fs::write(&file, value.to_string()).unwrap();
            assert_eq!(load_cli_simplex_trust_bundle(&args).is_ok(), pin == digest);
        }
        fs::remove_file(file).unwrap();
    }

    fn first_header() -> qtn_core::block::SimplexHeader {
        use qtn_core::block::{SimplexHeader, SIMPLEX_HEADER_VERSION};
        use qtn_core::mtc_plants::MtcSingleLogFrontier;

        let empty_frontier = MtcSingleLogFrontier::new(1);
        SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            epoch: 0,
            view: 2,
            parent_view: 1,
            parent_digest: [0x11; 32].into(),
            proposer_validator_idx: 0,
            proposer_account: AccountId::GATEWAY_PROPOSER,
            height: 1,
            timestamp_unix_ms: 1_750_000_002_000,
            block_state_root: [0x22; 32].into(),
            header_hash: [0x33; 32].into(),
            state_root: [0x44; 32].into(),
            parent_header_log_root: empty_frontier.root_hash().into(),
            ct_mmb_root: [0x55; 32].into(),
            tx_subtree_root: [0x66; 32].into(),
            system_ops_subtree_root: [0x77; 32].into(),
            receipts_subtree_root: [0x88; 32].into(),
            witness_subtree_root: [0x99; 32].into(),
            tx_count: 0,
            system_op_count: 0,
            block_entropy: [0xAA; 32].into(),
            randao_reveal: [0xBB; 32].into(),
            next_randao_commit: [0xCC; 32].into(),
            latest_strong_beacon: [0xDD; 32].into(),
            latest_strong_beacon_round: 0,
            settled_strong_beacon: None,
        }
    }

    #[test]
    fn verify_account_proof_offline_authenticates_all_simplex_tiers() {
        use qtn_core::committee::{
            encode_commonware_varint_u64, qtn_mldsa65_namespaced_payload,
            QTN_COMMONWARE_MLDSA65_CTX, QTN_SIMPLEX_BASE_NAMESPACE,
        };
        use qtn_core::light_client::{test_stark_landmark, SimplexProofAuthCbor};
        use qtn_core::state_delta::acct_state_key;

        // Real one-account vector from storage_engine::tests::portable_qmdb_matches_native_across_graft_boundaries.
        let id = AccountId::from_u128(1 << 80);
        let mut header = first_header();
        let root: [u8; 32] =
            hex::decode("9f1a27c39099cfda522cb5fd16e293922edc42ae9304c6a09d0be32fb121e0c2")
                .unwrap()
                .try_into()
                .unwrap();
        header.state_root = root.into();
        let proof = hex::decode(concat!(
            "a169496e636c7573696f6ea201581d02a5015000000000000100000000000000",
            "000000040105070a182a0b050258c6020c000000000000000000000000000000",
            "000000000000000000000000000000000400028475d2c425784e24901ff9087b",
            "a0cba593cfab173db627c3fdc2b0fc5254aa44f85121f2cb81025823a232d446",
            "d446b8a6dd33b386e4daf13a509564fa75a11b00012c50785a40875293a2bbac",
            "e907621c10bbc81775e43e53c485cd4100543c28159a4a5c463546fb19bf5e86",
            "f6a3d5895f3a8d6ec7a0708eef94ecea0fb4604e8e52f2fa635111828e77bc88",
            "fd38933ec749323a7c356734f2dee17035af5aefd1"
        ))
        .unwrap();
        let mut env = SimplexStateProofCbor {
            state_key: acct_state_key(&id).into(),
            verifiable_proof_cbor: proof.into(),
            target_header: header.clone(),
            auth: SimplexProofAuthCbor::Landmark {
                landmark_id: 1,
                landmark_tree_size: 1,
                inclusion_proof: vec![].into(),
            },
        };
        let dir = std::env::temp_dir().join(format!("qtn-account-proof-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("proof");
        let landmarks = dir.join("landmarks.cbor");
        let roster = dir.join("validators.json");
        let verify = |extra: &[&str]| {
            let mut args = vec!["--proof".to_owned(), file.display().to_string()];
            args.extend(extra.iter().map(|s| s.to_string()));
            verify_cli_account_proof(&args, "")
        };
        let check = |report: Value| {
            assert_eq!(report["status"], "VALID");
            assert_eq!(report["accountId"], id.to_string());
            assert_eq!(report["account"]["liquidUqtn"], 42);
            assert_eq!(report["account"]["txNonce"], 7);
            assert_eq!(report["exists"], true);
        };
        let (lm, pin) = test_stark_landmark(&header);
        let anchor = verify_l1_landmark_record(&lm, None, Some(&pin)).unwrap();
        let pin = hex::encode(pin);
        fs::write(&landmarks, cbor2::to_canonical_vec(&vec![anchor]).unwrap()).unwrap();
        let compact = cbor2::to_canonical_vec(&env).unwrap();
        assert!(compact.len() < 1024);
        fs::write(&file, compact).unwrap();
        assert!(verify(&[]).is_err());
        check(verify(&["--landmarks", landmarks.to_str().unwrap()]).unwrap());

        // Exercise the gateway request and binary response through the same CLI entry point.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let response = fs::read(&file).unwrap();
        let server = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = BufReader::new(&socket).lines().map(Result::unwrap);
            assert_eq!(
                request.next().unwrap(),
                format!("GET /chain/account/{id}/proof?known_landmark=1&omit_pks=1 HTTP/1.1")
            );
            let headers: Vec<_> = request.take_while(|s| !s.is_empty()).collect();
            assert!(headers.iter().any(|s| s == "Accept: application/cbor"));
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\n\r\n",
                response.len()
            )
            .unwrap();
            socket.write_all(&response).unwrap();
        });
        let args = [
            "--id",
            &id.to_string(),
            "--known-landmark",
            "1",
            "--omit-pks",
            "--cbor",
            "--landmarks",
            landmarks.to_str().unwrap(),
        ]
        .map(String::from);
        check(verify_cli_account_proof(&args, &url).unwrap());
        server.join().unwrap();

        env.auth = SimplexProofAuthCbor::Stark {
            landmark: Box::new(lm),
            inclusion_proof: vec![].into(),
        };
        fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
        check(verify(&["--id", &id.to_string(), "--wots-root", &pin]).unwrap());
        assert!(verify(&["--allow-unpinned", "--wots-root", &"00".repeat(32)]).is_err());

        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x76; 32]);
        let pk = pk.into_bytes();
        let digest = compute_simplex_validator_set_digest(&[pk]);
        let mut subject = vec![];
        for n in [header.epoch, header.view, header.parent_view] {
            encode_commonware_varint_u64(n, &mut subject);
        }
        subject.extend_from_slice(&header.simplex_digest());
        let ns = [QTN_SIMPLEX_BASE_NAMESPACE, b"_FINALIZE"].concat();
        let payload = qtn_mldsa65_namespaced_payload(&ns, &subject);
        let signature = sk.try_sign(&payload, QTN_COMMONWARE_MLDSA65_CTX).unwrap();
        env.auth = SimplexProofAuthCbor::Mldsa65 {
            validator_set_digest: digest.into(),
            validator_pks: vec![pk.to_vec().into()],
            ancestry_proof: None,
            signatures: vec![(0, signature.to_vec().into())],
        };
        let body = json!({
            "proof_format": "qmdb-current-v8",
            "simplexHeaderCborHex": hex::encode(cbor2::to_canonical_vec(&header).unwrap()),
            "simplexAuthCborHex": hex::encode(cbor2::to_canonical_vec(&env.auth).unwrap()),
            "state_root_hex": hex::encode(root),
            "state_key_hex": hex::encode(*env.state_key),
            "anchor_height": 1,
            "verifiable_proof_cbor_hex": hex::encode(&env.verifiable_proof_cbor),
            "accountId": "forged", "exists": false, "account": {"liquidUqtn": 123456},
        });
        fs::write(&file, body.to_string()).unwrap();
        assert_eq!(verify(&[]).unwrap_err(), "SIMPLEX_PROOF_UNPINNED");
        assert_eq!(verify(&["--allow-unpinned"]).unwrap()["status"], "UNPINNED");
        check(verify(&["--validator-set-digest", &hex::encode(digest)]).unwrap());
        assert!(verify(&[
            "--allow-unpinned",
            "--id",
            &AccountId::from_u128(1 << 81).to_string()
        ])
        .is_err());
        if let SimplexProofAuthCbor::Mldsa65 { validator_pks, .. } = &mut env.auth {
            validator_pks.clear();
        }
        let args = ["--trusted-pk", roster.to_str().unwrap()];
        fs::write(
            &roster,
            json!({"validator_public_keys_hex":[hex::encode(pk)]}).to_string(),
        )
        .unwrap();
        fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
        check(verify(&args).unwrap());
        env.verifiable_proof_cbor[30] ^= 1;
        fs::write(&file, cbor2::to_canonical_vec(&env).unwrap()).unwrap();
        assert_eq!(verify(&args).unwrap_err(), "QMDB_ROOT_MISMATCH");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn allow_unpinned_tofu_still_rejects_forged_or_empty_stark_landmarks() {
        use qtn_core::light_client::FinalityCheckpointStatement;
        let header = first_header();
        let post_root = header.header_leaf_hash();
        let forged_record = L1LandmarkRecord {
            landmark_id: 1,
            epoch: 0,
            epoch_landmark_idx: 0,
            tree_size: 1,
            post_header_log_root: post_root.into(),
            header,
            prev_frontier_peaks: Vec::new(),
            auth: L1LandmarkAuthProof::Stark {
                statement: FinalityCheckpointStatement {
                    validator_set_root: [0x01; 32].into(),
                    checkpoint_digest: [0x02; 32].into(),
                    checkpoint_slot: 0,
                    quorum_threshold: 3,
                    tree_depth: 2,
                    slot_tree_depth: 11,
                    epoch_landmark_idx: 0,
                    validator_count: 4,
                },
                stark_proof: Vec::<u8>::new().into(),
            },
        };
        let mut trust = CliSimplexTrustOwned::default();
        assert!(
            trust.read_landmark(&forged_record, true).is_err(),
            "--allow-unpinned must still verify the STARK proof instead of accepting empty bytes"
        );
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
