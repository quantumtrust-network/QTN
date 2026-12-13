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
//! - Track B **`PQ-vetKD`** encrypt (ZK-proof) & JWS-authenticated threshold derive + decrypt
//! - Rolling **MTC** tree head & handshake bundle fetch (JSON or canonical CBOR)
//! - Offline cryptographic **`verify cert`** (RFC 9881 `ML-DSA-65`) and **`verify mtc`** (root sig +
//!   independent mirror cosignatures + committed expiry + `CompressedSmtProof`)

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
use qtn_core::acme_server::{AcmeJwk, IccsaRegisterRequest, IccsaRevokeRequest, VetKdDeriveHttpRequest};
use qtn_core::chain_kernel::{
    sign_account_registration_pop, sign_passkey_tx_for_chain, AccountId, CosePasskeyAlg,
    PasskeyCredential, SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
};
use qtn_core::csr::{parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
use qtn_core::light_client::verify_account_proof_json;
use qtn_core::mtc_cqrp::{MtcTlsHandshakeBundle, SignedMtcTreeHead};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
    AggregatedEncryptedVetKdShare, PqVetKdCiphertext, PqVetKdMasterPublicKey,
};
use qtn_core::ring::{os_seeded_rng, PK_BYTES};
use qtn_core::smt_ct::compute_empty_hashes;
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

impl KeyFile {
    fn load(path: &str) -> Result<Self, String> {
        let data = fs::read_to_string(path).map_err(|e| format!("read key file {}: {}", path, e))?;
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
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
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
        let sk_raw = hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?;
        let pop = match self.alg.as_str() {
            "ML-DSA-65" => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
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
        let sk_raw = hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?;
        match self.alg.as_str() {
            "ML-DSA-65" => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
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
        let sk_raw = hex::decode(&self.secret_key_hex).map_err(|e| e.to_string())?;
        let tx = match self.alg.as_str() {
            "ML-DSA-65" => {
                let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                    .try_into()
                    .map_err(|_| "invalid ML-DSA-65 secret key length")?;
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                    .map_err(|_| "malformed ML-DSA-65 secret key")?;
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

fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("qtn-cli built-in client supports http:// URLs (for HTTPS, terminate TLS locally or use curl)")?;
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
        Instant::now() + Duration::from_secs(30),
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
    let cur_nonce = ac_v["txNonce"].as_u64().unwrap_or(0);
    Ok((chain_id, cur_nonce + 1))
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
    if resp.status != 200 {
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

  mtc <tree-head|bundle>
      tree-head [--cbor] [--out <file>]
      bundle    --serial <hex> [--cbor] [--out <file>]

  vetkd <encrypt|derive>
      encrypt --key <key.json> --suffix <id> --message <text> --out <ct.json>
      derive  --key <key.json> --ct <ct.json>

  verify <cert|mtc|account-proof>
      cert          --cert <leaf.pem|der> --issuer <ica.pem|der>
      mtc           --tree-head <th.json|cbor> --bundle <b.json|cbor> [--root-pk-hex <hex>] [--min-cosigs 2]
      account-proof (--id <22-b64url> | --proof <proof.json>) [--consensus-pk-digest <64-hex>]
                    (light client: account leaf -> Merkle path -> V7 state root -> 43-of-64
                     BlockFinality signature; pin the consensus key digest to avoid TOFU)"#
    );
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
                        let pk_sec1 = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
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
                KeyFile::load(&kp)?.account_id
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
            let use_cbor = has_flag(&args, "--cbor");
            let (chain_id, nonce) = fetch_next_nonce(&base_url, &kf.account_id)?;
            let payload = match sub.as_str() {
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
            let sub = args.get(1).ok_or("mtc requires tree-head|bundle")?;
            let use_cbor = has_flag(&args, "--cbor");
            let suffix = if use_cbor { "?format=cbor" } else { "" };
            let url = match sub.as_str() {
                "tree-head" => format!("{}/pki/mtc/tree-head{}", base_url, suffix),
                "bundle" => {
                    let serial = get_opt(&args, "--serial").ok_or("bundle requires --serial <hex>")?;
                    format!("{}/pki/mtc/bundle/{}{}", base_url, serial, suffix)
                }
                other => return Err(format!("unknown mtc subcommand '{}'", other)),
            };
            let accept = if use_cbor { Some("application/cbor") } else { None };
            let r = http_request("GET", &url, None, accept, &[])?;
            if r.status != 200 {
                return Err(format!("mtc {} failed HTTP {}", sub, r.status));
            }
            if let Some(out) = get_opt(&args, "--out") {
                fs::write(&out, &r.body).map_err(|e| e.to_string())?;
                println!("Saved {} bytes to {}", r.body.len(), out);
            } else if use_cbor {
                println!("{}", hex::encode(&r.body));
            } else {
                println!("{}", String::from_utf8_lossy(&r.body));
            }
        }
        "vetkd" => {
            let sub = args.get(1).ok_or("vetkd requires encrypt|derive")?;
            let kp = get_opt(&args, "--key").ok_or("vetkd requires --key <key.json>")?;
            let kf = KeyFile::load(&kp)?;
            ensure_acme_account(&kf, &base_url)?;
            let acct_id = kf.account_id.clone();
            let mpk_r = http_request("GET", &format!("{}/pki/vetkd/mpk", base_url), None, None, &[])?;
            let mpk: PqVetKdMasterPublicKey =
                serde_json::from_slice(&mpk_r.body).map_err(|e| e.to_string())?;

            match sub.as_str() {
                "encrypt" => {
                    let suffix = get_opt(&args, "--suffix").ok_or("encrypt requires --suffix <id>")?;
                    let msg = get_opt(&args, "--message").ok_or("encrypt requires --message <text>")?;
                    let out = get_opt(&args, "--out").ok_or("encrypt requires --out <ct.json>")?;
                    let scope = "sys:vetkd::acme-gateway";
                    let identity = format!("{}:{}", acct_id, suffix);
                    let mut rng = os_seeded_rng();
                    let ct = pq_vetkd_encrypt(&mpk, scope, &identity, msg.as_bytes(), &mut rng);
                    let envelope = json!({
                        "identitySuffix": suffix,
                        "enforcedScope": scope,
                        "enforcedIdentity": identity,
                        "compactWireBytes": ct.compact_wire_bytes(),
                        "ciphertext": ct,
                    });
                    fs::write(&out, serde_json::to_vec(&envelope).unwrap())
                        .map_err(|e| e.to_string())?;
                    println!(
                        "Encrypted {} bytes (ZK-proof bound to {} / {}, packed {} B) -> {}",
                        msg.len(),
                        scope,
                        identity,
                        ct.compact_wire_bytes(),
                        out
                    );
                }
                "derive" => {
                    let ct_path = get_opt(&args, "--ct").ok_or("derive requires --ct <ct.json>")?;
                    let env_v: Value = serde_json::from_slice(
                        &fs::read(&ct_path).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                    let suffix = env_v["identitySuffix"]
                        .as_str()
                        .ok_or("missing identitySuffix")?
                        .to_string();
                    let ct: PqVetKdCiphertext =
                        serde_json::from_value(env_v["ciphertext"].clone())
                            .map_err(|e| e.to_string())?;
                    let mut rng = os_seeded_rng();
                    let (tpk, tsk) = generate_transport_keypair(&mut rng);
                    let url = format!("{}/pki/vetkd/derive", base_url);
                    let nonce = fetch_acme_nonce(&base_url)?;
                    let pay = serde_json::to_vec(&VetKdDeriveHttpRequest {
                        identity_suffix: suffix,
                        ciphertext: ct.clone(),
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
                other => return Err(format!("unknown vetkd subcommand '{}'", other)),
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
                    let th_p = get_opt(&args, "--tree-head").ok_or("verify mtc requires --tree-head")?;
                    let b_p = get_opt(&args, "--bundle").ok_or("verify mtc requires --bundle")?;
                    let min_cosigs: usize = get_opt(&args, "--min-cosigs")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(2);
                    let th_raw = fs::read(&th_p).map_err(|e| e.to_string())?;
                    let (th, root_pk_from_file, witnesses) = if th_p.ends_with(".cbor") {
                        (SignedMtcTreeHead::from_cbor_bytes(&th_raw)?, None, BTreeMap::new())
                    } else {
                        let v: Value =
                            serde_json::from_slice(&th_raw).map_err(|e| e.to_string())?;
                        let sth: SignedMtcTreeHead = if v.get("signedTreeHead").is_some() {
                            serde_json::from_value(v["signedTreeHead"].clone())
                                .map_err(|e| e.to_string())?
                        } else {
                            serde_json::from_value(v.clone()).map_err(|e| e.to_string())?
                        };
                        let rpk = v["rootPublicKeyHex"].as_str().map(String::from);
                        let mut wm = BTreeMap::new();
                        if let Some(obj) = v["mirrorWitnessPublicKeysHex"].as_object() {
                            for (k, val) in obj {
                                if let Some(hs) = val.as_str() {
                                    let b = hex::decode(hs).map_err(|e| e.to_string())?;
                                    let arr: [u8; PK_BYTES] = b
                                        .try_into()
                                        .map_err(|_| "bad witness PK length")?;
                                    wm.insert(k.clone(), arr);
                                }
                            }
                        }
                        (sth, rpk, wm)
                    };
                    let root_pk_hex = get_opt(&args, "--root-pk-hex")
                        .or(root_pk_from_file)
                        .ok_or("provide --root-pk-hex <hex> (or pass JSON containing rootPublicKeyHex)")?;
                    let root_pk: [u8; PK_BYTES] = hex::decode(&root_pk_hex)
                        .map_err(|e| e.to_string())?
                        .try_into()
                        .map_err(|_| "root PK must be 1952 bytes")?;
                    let b_raw = fs::read(&b_p).map_err(|e| e.to_string())?;
                    let bundle = if b_p.ends_with(".cbor") {
                        MtcTlsHandshakeBundle::from_cbor_bytes(&b_raw)?
                    } else {
                        serde_json::from_slice(&b_raw).map_err(|e| e.to_string())?
                    };
                    let empty_hashes = compute_empty_hashes();
                    bundle.verify_for_chrome_cqrs(&root_pk, &th, &empty_hashes)?;
                    let verified_cosigs = if !witnesses.is_empty() {
                        th.verify_mirror_cosignatures(&witnesses, min_cosigs)?
                    } else {
                        0
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "VALID",
                            "origin": th.origin,
                            "windowId": th.window_id,
                            "finalizedBlockHeight": th.finalized_block_height,
                            "serialHex": bundle.serial_hex,
                            "subjectDn": bundle.subject_dn,
                            "expiresAtHeight": bundle.expires_at_height,
                            "proofBytes": bundle.compact_smt_proof_bytes.len(),
                            "verifiedMirrorCosignatures": verified_cosigs,
                            "hsmAttestationMode": th.hsm_attestation_mode,
                        }))
                        .unwrap()
                    );
                }
                "account-proof" => {
                    let bundle: Value = match get_opt(&args, "--proof") {
                        Some(path) => serde_json::from_slice(
                            &fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?,
                        )
                        .map_err(|e| e.to_string())?,
                        None => {
                            let id = get_opt(&args, "--id")
                                .ok_or("verify account-proof requires --proof <file.json> or --id <22-b64url>")?;
                            let id = parse_account_id(&id)?;
                            let r = http_request(
                                "GET",
                                &format!("{}/chain/account/{}/proof", base_url, id),
                                None,
                                Some("application/json"),
                                &[],
                            )?;
                            if r.status != 200 {
                                return Err(format!(
                                    "proof fetch failed (HTTP {}): {}",
                                    r.status,
                                    String::from_utf8_lossy(&r.body)
                                ));
                            }
                            serde_json::from_slice(&r.body).map_err(|e| e.to_string())?
                        }
                    };
                    let expected = get_opt_checked(&args, "--id")?
                        .map(|i| parse_account_id(&i))
                        .transpose()?;
                    let pin: Option<[u8; 32]> = get_opt_checked(&args, "--consensus-pk-digest")?
                        .map(|h| {
                            hex::decode(h.trim())
                                .ok()
                                .and_then(|b| b.try_into().ok())
                                .ok_or("--consensus-pk-digest must be 64 hex characters")
                        })
                        .transpose()?;
                    let v = verify_account_proof_json(&bundle, expected.as_ref(), pin.as_ref())?;
                    let a = &v.account;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "status": "VALID",
                            "accountId": a.account_id.to_string(),
                            "chainId": v.chain_id,
                            "provenAtHeight": v.height,
                            "blockTimestampUnixMs": v.timestamp_unix_ms,
                            "blockStateRootHex": hex::encode(v.block_state_root),
                            "consensusPkDigestHex": hex::encode(v.consensus_pk_digest),
                            "consensusKeyPinned": v.consensus_pk_pinned,
                            "account": {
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
                            },
                        }))
                        .unwrap()
                    );
                    if !v.consensus_pk_pinned {
                        eprintln!(
                            "WARNING: consensus key NOT pinned (trust on first use). Re-run with --consensus-pk-digest {} after confirming it out of band.",
                            hex::encode(v.consensus_pk_digest)
                        );
                    }
                }
                other => return Err(format!("unknown verify subcommand '{}'", other)),
            }
        }
        other => return Err(format!("unknown command '{}' (run `qtn-cli --help`)", other)),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}
