//! Lightweight HTTP/1.1 RPC Server for `qtn-validator` (`RFC-001` §4.2 & `RFC-002` §8.2).
//!
//! Exposes read-only consensus/state queries, verifiable `QtnStateDb` (`KeyValueProof` /
//! `ExclusionProof`) and `BlockMmb` / `CtMmb` (`BackwardFold`) proof endpoints, and `POST /rpc/tx`
//! mempool submission directly from the validator's [`QtnConsensusState`] and four-pillar
//! [`QtnStorageEngine`](crate::storage_engine::QtnStorageEngine).

use crate::consensus_node::{
    query_archive_blocking, ArchiveRequest, ArchiveSender, FinalizedBlockInfo, QtnConsensusState,
};
use crate::mldsa_scheme::MlDsa65PublicKey;
use crate::storage_engine::QtnVerifiableStateProof;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{QuantumTrustChain, SignedPasskeyTx},
    smt_ct::CertLifecycleStatus,
    state_delta::{acct_state_key, cert_state_key, decode_acct_value, decode_cert_value},
};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Maximum HTTP request body accepted by `qtn-validator` RPC (`512 KiB`).
pub const MAX_RPC_BODY_BYTES: usize = 512 * 1024;
/// Maximum HTTP header block size (`16 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Parsed lightweight HTTP/1.1 request.
#[derive(Debug)]
pub(crate) struct SimpleHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Reads one HTTP/1.1 request from `stream` with strict header & body size bounds.
pub(crate) fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<SimpleHttpRequest, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err("HTTP header too large".into());
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("connection closed before headers complete".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "HTTP headers are not valid UTF-8")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_string();
    let raw_target = parts.next().ok_or("missing HTTP target")?;
    let (path_part, query_part) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let path = path_part.to_string();
    let query = query_part.to_string();

    let mut content_length: usize = 0;
    let mut content_type = String::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "content-length" {
                content_length = v_trim
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length")?;
            } else if k_lower == "content-type" {
                content_type = v_trim.to_string();
            }
        }
    }
    if content_length > max_body_bytes {
        return Err(format!(
            "HTTP body length {content_length} exceeds limit {max_body_bytes}"
        ));
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = stream
            .read(&mut chunk[..to_read])
            .map_err(|e| format!("read body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while reading HTTP body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(SimpleHttpRequest {
        method,
        path,
        query,
        content_type,
        body,
    })
}

/// Writes an HTTP/1.1 response with `Connection: close`.
pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-QTN-Version: {}\r\n\r\n",
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub(crate) fn write_json(stream: &mut TcpStream, status: u16, reason: &str, val: serde_json::Value) {
    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(stream, status, reason, "application/json", &body);
}

/// Running handle for a background `qtn-validator` HTTP RPC server.
pub struct ValidatorRpcHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ValidatorRpcHandle {
    /// Signals the listener loop to exit cleanly and joins the background thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for ValidatorRpcHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Spawns the `qtn-validator` HTTP/1.1 RPC server on `bind_addr`. With `archive`, finalized
/// blocks older than the in-memory window and verifiable `QtnStateDb` / `MMB` proofs are served
/// directly from the four-pillar [`QtnStorageEngine`](crate::storage_engine::QtnStorageEngine).
pub fn spawn_validator_rpc_server(
    bind_addr: SocketAddr,
    state: Arc<Mutex<QtnConsensusState>>,
    validator_pk: MlDsa65PublicKey,
    archive: Option<ArchiveSender>,
) -> Result<ValidatorRpcHandle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("bind validator RPC {bind_addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let pk_hex = hex::encode(validator_pk.as_array());

    let join = thread::spawn(move || {
        while !stop_bg.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_validator_rpc_connection(&mut stream, &state, archive.as_ref(), &pk_hex);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Ok(ValidatorRpcHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

/// `/rpc/block/{height}` response body. The Simplex block's expected `V8` roots and entropy are
/// the ones every validator re-derived when it verified the block.
fn finalized_block_json(info: &FinalizedBlockInfo) -> serde_json::Value {
    let b = &info.simplex_block;
    let simplex_block_cbor_hex = cbor2::to_canonical_vec(b)
        .map(hex::encode)
        .unwrap_or_default();
    json!({
        "height": b.height,
        "epoch": b.epoch,
        "view": b.view,
        "digest_hex": hex::encode(info.digest.as_ref()),
        "certified_digest_hex": hex::encode(info.certified_digest.as_ref()),
        "block_state_root_hex": hex::encode(*b.expected_block_state_root),
        "header_hash_hex": hex::encode(*b.expected_header_hash),
        "block_entropy_hex": hex::encode(*b.block_entropy),
        "timestamp_unix_ms": b.timestamp_unix_ms,
        "tx_count": info.tx_count,
        "certificate_signers": info.certificate_signers,
        "certificate_hex": hex::encode(&info.encoded_certificate),
        "simplex_block_cbor_hex": simplex_block_cbor_hex,
    })
}

fn parse_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid {label} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes (64 hex chars)"))
}

fn parse_query_usize(query: &str, key: &str) -> Result<Option<usize>, String> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid query parameter '{key}={v}'"))?;
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

fn serialize_verifiable_proof_json(
    state_key: &[u8; 32],
    state_root: &[u8],
    proof: &QtnVerifiableStateProof,
) -> serde_json::Value {
    let proof_cbor_hex = cbor2::to_canonical_vec(proof)
        .map(hex::encode)
        .unwrap_or_default();
    match proof {
        QtnVerifiableStateProof::Inclusion {
            encoded_value,
            proof_bytes,
        } => json!({
            "kind": "inclusion",
            "state_key_hex": hex::encode(state_key),
            "state_root_hex": hex::encode(state_root),
            "encoded_value_hex": hex::encode(encoded_value.as_slice()),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
        QtnVerifiableStateProof::Exclusion { proof_bytes } => json!({
            "kind": "exclusion",
            "state_key_hex": hex::encode(state_key),
            "state_root_hex": hex::encode(state_root),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
    }
}

fn handle_validator_rpc_connection(
    stream: &mut TcpStream,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    validator_pk_hex: &str,
) {
    let req = match read_http_request(stream, MAX_RPC_BODY_BYTES) {
        Ok(r) => r,
        Err(e) => {
            write_json(stream, 400, "Bad Request", json!({ "error": e }));
            return;
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "status": "ok",
                    "role": "qtn-validator",
                    "version": env!("CARGO_PKG_VERSION"),
                }),
            );
        }
        ("GET", "/rpc/status") => {
            let st = state.lock().unwrap();
            let snap = st.canonical_snapshot();
            let commit_json = st.last_storage_commit().map(|c| {
                json!({
                    "height": c.height,
                    "state_root_hex": hex::encode(c.state_root),
                    "block_mmb_root_hex": hex::encode(c.block_mmb_root),
                    "block_mmb_leaves": c.block_mmb_leaves,
                    "ct_mmb_root_hex": hex::encode(c.ct_mmb_root),
                    "ct_mmb_leaves": c.ct_mmb_leaves,
                })
            });
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "role": "qtn-validator",
                    "chain_id": snap.chain_id,
                    "height": snap.height,
                    "finalized_count": st.finalized_count(),
                    "validator_pk_hex": validator_pk_hex,
                    "last_block_header_hash_hex": hex::encode(*snap.last_block_header_hash),
                    "total_supply_uqtn": snap.total_liquid_and_locked_supply_uqtn,
                    "total_gas_supply": snap.total_gas_supply,
                    "observed_equivocations": st.observed_equivocations().len(),
                    "last_storage_commit": commit_json,
                }),
            );
        }
        ("GET", "/rpc/finalized") => {
            let (finalized_count, entries) = {
                let st = state.lock().unwrap();
                (st.finalized_count(), st.finalized_tail(32))
            };
            let blocks: Vec<serde_json::Value> = entries
                .iter()
                .map(|e| {
                    json!({
                        "height": e.height,
                        "epoch": e.epoch,
                        "view": e.view,
                        "digest_hex": hex::encode(e.digest.as_ref()),
                        "block_state_root_hex": hex::encode(e.ledger_block.block_state_root),
                        "state_root_hex": hex::encode(e.ledger_block.state_root),
                        "block_mmb_root_hex": hex::encode(e.ledger_block.block_mmb_root),
                        "ct_mmb_root_hex": hex::encode(e.ledger_block.ct_mmb_root),
                        "header_hash_hex": hex::encode(e.ledger_block.header_hash()),
                        "tx_count": e.ledger_block.tx_count,
                        "certificate_signers": e.certificate.signers.count(),
                    })
                })
                .collect();
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "finalized_count": finalized_count,
                    "blocks": blocks,
                }),
            );
        }
        ("GET", p) if p.starts_with("/rpc/account/") && p.ends_with("/proof") => {
            let id_str = &p["/rpc/account/".len()..p.len() - "/proof".len()];
            let acct_id = match AccountId::from_base64url(id_str) {
                Ok(a) => a,
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("invalid AccountId: {e}") }),
                    );
                    return;
                }
            };
            let state_key = acct_state_key(&acct_id);
            let Some((state_root, proof)) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveState(state_key, tx)
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let mut body = serialize_verifiable_proof_json(&state_key, state_root.as_ref(), &proof);
            body["account_id"] = json!(acct_id.to_string());
            let decoded_acct = match &proof {
                QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                    decode_acct_value(&acct_id, encoded_value.as_slice()).ok()
                }
                QtnVerifiableStateProof::Exclusion { .. } => None,
            };
            if let Some(a) = decoded_acct {
                body["exists"] = json!(true);
                body["account"] = json!({
                    "account_id": a.account_id.to_string(),
                    "liquid_uqtn": a.liquid_uqtn,
                    "locked_bond_uqtn": a.locked_bond_uqtn,
                    "minted_gas": a.minted_gas,
                    "received_gas": a.received_gas,
                    "total_gas": a.total_gas(),
                    "tx_nonce": a.tx_nonce,
                    "pq_lock": a.pq_lock,
                    "is_l2_signer": a.is_l2_signer,
                    "credential_count": a.credentials.len(),
                });
            } else {
                body["exists"] = json!(false);
            }
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/account/") => {
            let id_str = &p["/rpc/account/".len()..];
            let acct_id = match AccountId::from_base64url(id_str) {
                Ok(a) => a,
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("invalid AccountId: {e}") }),
                    );
                    return;
                }
            };
            let snap = state.lock().unwrap().canonical_snapshot();
            if let Some(a) = snap.accounts.iter().find(|a| a.account_id == acct_id) {
                write_json(
                    stream,
                    200,
                    "OK",
                    json!({
                        "account_id": a.account_id.to_string(),
                        "liquid_uqtn": a.liquid_uqtn,
                        "locked_bond_uqtn": a.locked_bond_uqtn,
                        "minted_gas": a.minted_gas,
                        "received_gas": a.received_gas,
                        "total_gas": a.total_gas(),
                        "tx_nonce": a.tx_nonce,
                        "pq_lock": a.pq_lock,
                        "is_l2_signer": a.is_l2_signer,
                        "credential_count": a.credentials.len(),
                    }),
                );
            } else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": "account not found" }),
                );
            }
        }
        ("GET", p) if p.starts_with("/rpc/cert/") && p.ends_with("/proof") => {
            let smt_hex = &p["/rpc/cert/".len()..p.len() - "/proof".len()];
            let smt_key = match parse_hex_32(smt_hex, "smt_key") {
                Ok(k) => k,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let state_key = cert_state_key(&smt_key);
            let Some((state_root, proof)) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveState(state_key, tx)
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let mut body = serialize_verifiable_proof_json(&state_key, state_root.as_ref(), &proof);
            body["smt_key_hex"] = json!(hex::encode(smt_key));
            let decoded_cert = match &proof {
                QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                    decode_cert_value(&smt_key, encoded_value.as_slice()).ok()
                }
                QtnVerifiableStateProof::Exclusion { .. } => None,
            };
            if let Some(cs) = decoded_cert {
                let (status, reason_code) = match cs.record.status {
                    CertLifecycleStatus::Active => ("active", None),
                    CertLifecycleStatus::Revoked { reason_code } => ("revoked", Some(reason_code)),
                };
                body["status"] = json!(status);
                body["revocation_reason_code"] = json!(reason_code);
                body["owner_account_id"] = json!(cs.owner.map(|o| o.to_string()));
                body["serial_hex"] = json!(hex::encode(&cs.record.serial_bytes));
                body["subject_dn"] = json!(cs.record.subject_dn);
                body["logged_at_height"] = json!(cs.record.logged_at_height);
                body["updated_at_height"] = json!(cs.record.updated_at_height);
                body["expires_at_height"] = json!(cs.record.expires_at_height);
                body["revocation_date"] = json!(cs.revocation_date);
            } else {
                body["status"] = json!("never_issued");
            }
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/state/proof/") => {
            let key_hex = &p["/rpc/state/proof/".len()..];
            let state_key = match parse_hex_32(key_hex, "state_key") {
                Ok(k) => k,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let Some((state_root, proof)) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveState(state_key, tx)
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let body = serialize_verifiable_proof_json(&state_key, state_root.as_ref(), &proof);
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/mmb/block/") && p.ends_with("/proof") => {
            let idx_str = &p["/rpc/mmb/block/".len()..p.len() - "/proof".len()];
            let Ok(leaf_idx) = idx_str.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid BlockMmb leaf_idx" }),
                );
                return;
            };
            let Some((root, proof_bytes)) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveBlockMmb(leaf_idx, tx)
            }) else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("BlockMmb leaf {leaf_idx} proof not found") }),
                );
                return;
            };
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "leaf_idx": leaf_idx,
                    "height": leaf_idx + 1,
                    "block_mmb_root_hex": hex::encode(root),
                    "proof_hex": hex::encode(proof_bytes),
                }),
            );
        }
        ("GET", p) if p.starts_with("/rpc/mmb/ct/") && p.ends_with("/proof") => {
            let idx_str = &p["/rpc/mmb/ct/".len()..p.len() - "/proof".len()];
            let Ok(leaf_idx) = idx_str.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid CtMmb leaf_idx" }),
                );
                return;
            };
            let inactive_peaks = match parse_query_usize(&req.query, "inactive_peaks") {
                Ok(v) => v.unwrap_or(0),
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let Some((root, proof_bytes)) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveCtMmb(leaf_idx, inactive_peaks, tx)
            }) else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("CtMmb leaf {leaf_idx} proof not found") }),
                );
                return;
            };
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "leaf_idx": leaf_idx,
                    "inactive_peaks": inactive_peaks,
                    "ct_mmb_root_hex": hex::encode(root),
                    "proof_hex": hex::encode(proof_bytes),
                }),
            );
        }
        ("GET", p) if p.starts_with("/rpc/block/") => {
            let h_str = &p["/rpc/block/".len()..];
            let Ok(height) = h_str.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid block height" }),
                );
                return;
            };
            // Recent blocks come from memory, older finalized ones from BlockArchive.
            let in_memory = state.lock().unwrap().finalized_info_at(height);
            let info = in_memory.or_else(|| {
                query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx))
            });
            if let Some(info) = info {
                write_json(stream, 200, "OK", finalized_block_json(&info));
            } else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("finalized block #{height} not found") }),
                );
            }
        }
        ("POST", "/rpc/tx") => {
            let raw_cbor = if req
                .content_type
                .to_ascii_lowercase()
                .contains("application/cbor")
            {
                req.body
            } else {
                match serde_json::from_slice::<serde_json::Value>(&req.body) {
                    Ok(v) => match v.get("tx_cbor_hex").and_then(|x| x.as_str()) {
                        Some(h) => match hex::decode(h) {
                            Ok(b) => b,
                            Err(_) => {
                                write_json(
                                    stream,
                                    400,
                                    "Bad Request",
                                    json!({ "error": "invalid tx_cbor_hex" }),
                                );
                                return;
                            }
                        },
                        None => {
                            write_json(
                                stream,
                                400,
                                "Bad Request",
                                json!({ "error": "expected application/cbor or JSON {tx_cbor_hex}" }),
                            );
                            return;
                        }
                    },
                    Err(_) => req.body,
                }
            };

            let tx: SignedPasskeyTx = match cbor2::from_slice(&raw_cbor) {
                Ok(t) => t,
                Err(e) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("invalid SignedPasskeyTx CBOR: {e}") }),
                    );
                    return;
                }
            };

            let mut st = state.lock().unwrap();
            let snap = st.canonical_snapshot();
            let acct_map: std::collections::BTreeMap<_, _> = snap
                .accounts
                .into_iter()
                .map(|a| (a.account_id, a))
                .collect();
            if let Err(e) = QuantumTrustChain::verify_passkey_auth_on(&snap.chain_id, &acct_map, &tx)
            {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("PASSKEY_AUTH_REJECTED: {e}") }),
                );
                return;
            }
            let digest_hex = hex::encode(tx.signing_digest());
            let inserted = st.submit_tx(tx);
            write_json(
                stream,
                202,
                "Accepted",
                json!({
                    "accepted": true,
                    "deduplicated": !inserted,
                    "tx_digest_hex": digest_hex,
                }),
            );
        }
        _ => {
            write_json(
                stream,
                404,
                "Not Found",
                json!({ "error": format!("unknown route {} {}", req.method, req.path) }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_node::{spawn_qmdb_committer, FinalizedSimplexEntry, QtnGenesisTemplate, QtnSimplexBlock};
    use crate::gateway_edge::forward_http_once;
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey, MlDsa65SimplexScheme};
    use crate::storage_engine::{QtnMmbProof, QtnStorageEngine};
    use commonware_codec::Decode;
    use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
    use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
    use commonware_utils::{ordered::Set, TryCollect};
    use qtn_core::{
        chain_kernel::{derive_account_id, CosePasskeyAlg, PasskeyCredential, MICRO_QTN},
        smt_ct::{cert_smt_key, CertLifecycleStatus, CtCertRecord},
        system_ops::SystemOp,
    };
    use serde_bytes::ByteArray;
    use std::collections::BTreeMap;

    #[test]
    fn validator_rpc_serves_verifiable_state_and_mmb_proofs() {
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x55; 32]);
        let pk = sk.public_key();
        let participants: Set<MlDsa65PublicKey> =
            [pk.clone()].into_iter().try_collect().unwrap();
        let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

        let mut template = QtnGenesisTemplate::deterministic(
            "qtn-rpc-proof-test",
            0x9191,
            1_750_000_000_000,
            BTreeMap::from([(pk.clone(), val_acct)]),
        );
        let mut genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: val_acct,
                add_bond_uqtn: 1_000 * MICRO_QTN,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "val-0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis_chain);
        let genesis_digest = template.genesis_digest();
        let ica_ski = genesis_chain.ica_ski;

        let p0 = commonware_utils::ordered::Quorum::index(&participants, &pk).unwrap();
        let dummy_signers =
            commonware_cryptography::certificate::Signers::try_from((&participants, vec![p0]))
                .unwrap();
        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk).unwrap();
        let state = Arc::new(Mutex::new(QtnConsensusState::new(template.clone(), scheme)));
        let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();

        let rpc = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&state),
            pk.clone(),
            Some(archive_tx.clone()),
        )
        .unwrap();
        let rpc_addr = rpc.local_addr.to_string();

        let tmp_dir = std::env::temp_dir().join(format!(
            "qtn_validator_rpc_proof_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let rt_cfg = cw_tokio::Config::default().with_storage_directory(tmp_dir.clone());
        cw_tokio::Runner::new(rt_cfg).start(|context| async move {
            let store =
                QtnStorageEngine::open_simulation(context.child("store"), "rpc-proof-val")
                    .await
                    .unwrap();
            let _committer = spawn_qmdb_committer(
                context.child("committer"),
                store,
                Arc::clone(&state),
                archive_rx,
            );

            // Commit Block #1 with a CT certificate record via ArchiveRequest::Commit!
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let serial = vec![0xAB, 0xCD, 0x01];
            let smt_key = cert_smt_key(&ica_ski, &serial);
            let ct_rec = CtCertRecord {
                serial_bytes: serial.clone().into(),
                subject_dn: "CN=rpc-proof.qtn.network".into(),
                spki_sha256: ByteArray::new([0x77; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 100_000,
                status: CertLifecycleStatus::Active,
            };
            let sys_ops = vec![
                SystemOp::UpsertCertRecord {
                    record_key: ByteArray::new(smt_key),
                    height: 1,
                    record: ct_rec.clone(),
                },
                SystemOp::SetCertOwner {
                    serial_be: serial.into(),
                    owner: val_acct,
                },
            ];
            let prep = chain
                .prepare_simplex_block(
                    val_acct,
                    1,
                    1_750_000_002_000,
                    1,
                    [0x12; 32],
                    sys_ops.clone(),
                    vec![],
                )
                .unwrap();
            let (blk1, delta1) = chain.finalize_prepared_simplex_block(prep, None).unwrap();
            let sblock = QtnSimplexBlock {
                epoch: 0,
                view: 1,
                parent_view: 0,
                parent_digest: ByteArray::new(
                    genesis_digest.as_ref().try_into().expect("32B"),
                ),
                proposer_pk: ByteArray::new(*pk.as_array()),
                proposer_account: val_acct,
                height: 1,
                timestamp_unix_ms: 1_750_000_002_000,
                block_entropy: ByteArray::new([0x12; 32]),
                system_ops: sys_ops,
                txs: vec![],
                expected_block_state_root: ByteArray::new(blk1.block_state_root),
                expected_header_hash: ByteArray::new(blk1.header_hash()),
            };
            let sdigest = sblock.digest();
            let dummy_cert = crate::mldsa_scheme::MlDsa65Certificate {
                signers: dummy_signers,
                signatures: Vec::new(),
            };
            let entry = FinalizedSimplexEntry {
                epoch: 0,
                view: 1,
                height: 1,
                digest: sdigest,
                certified_digest: sdigest,
                simplex_block: sblock,
                ledger_block: blk1.clone(),
                certificate: dummy_cert,
                encoded_certificate: vec![],
            };
            archive_tx
                .unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta1)))
                .unwrap();

            // Query RPC proofs from a blocking thread (`query_archive_blocking` requires non-async thread).
            let addr_clone = rpc_addr.clone();
            let hdr_hash = blk1.header_hash();
            let ct_bytes = ct_rec.canonical_bytes();
            let res = std::thread::spawn(move || {
                for _ in 0..50 {
                    let (code, _, _, body) = forward_http_once(
                        &addr_clone,
                        "GET",
                        "/rpc/status",
                        "",
                        &[],
                        Duration::from_secs(2),
                    )
                    .unwrap();
                    assert_eq!(code, 200);
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    if v["last_storage_commit"]["height"].as_u64() == Some(1) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }

                // 1. Account inclusion proof:
                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    &format!("/rpc/account/{val_acct}/proof"),
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(v["kind"], "inclusion");
                assert_eq!(v["exists"], true);
                let root_bytes: [u8; 32] =
                    hex::decode(v["state_root_hex"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                let root_digest = Sha256Digest::from(root_bytes);
                let proof: QtnVerifiableStateProof = cbor2::from_slice(
                    &hex::decode(v["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let key_bytes: [u8; 32] =
                    hex::decode(v["state_key_hex"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap();
                assert!(proof.verify(&key_bytes, &root_digest).unwrap().is_some());

                // 2. Certificate active inclusion proof + never-issued exclusion proof:
                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    &format!("/rpc/cert/{}/proof", hex::encode(smt_key)),
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let cv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(cv["status"], "active");
                assert_eq!(cv["subject_dn"], "CN=rpc-proof.qtn.network");

                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    &format!("/rpc/cert/{}/proof", hex::encode([0xEE; 32])),
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(ev["kind"], "exclusion");
                assert_eq!(ev["status"], "never_issued");
                let eproof: QtnVerifiableStateProof = cbor2::from_slice(
                    &hex::decode(ev["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let ekey: [u8; 32] = hex::decode(ev["state_key_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                assert!(eproof.verify(&ekey, &root_digest).unwrap().is_none());

                // 3. BlockMmb & CtMmb proofs:
                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    "/rpc/mmb/block/0/proof",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let bv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let b_root = Sha256Digest::from(
                    <[u8; 32]>::try_from(
                        hex::decode(bv["block_mmb_root_hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                );
                let b_proof = QtnMmbProof::decode_cfg(
                    bytes::Bytes::from(hex::decode(bv["proof_hex"].as_str().unwrap()).unwrap()),
                    &4096usize,
                )
                .unwrap();
                assert!(QtnStorageEngine::<cw_tokio::Context>::verify_mmb_inclusion(
                    &b_proof, 0, &hdr_hash, &b_root
                ));

                let (code, _, _, body) = forward_http_once(
                    &addr_clone,
                    "GET",
                    "/rpc/mmb/ct/0/proof?inactive_peaks=0",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let ctv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let ct_root = Sha256Digest::from(
                    <[u8; 32]>::try_from(
                        hex::decode(ctv["ct_mmb_root_hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                );
                let ct_proof = QtnMmbProof::decode_cfg(
                    bytes::Bytes::from(hex::decode(ctv["proof_hex"].as_str().unwrap()).unwrap()),
                    &4096usize,
                )
                .unwrap();
                assert!(QtnStorageEngine::<cw_tokio::Context>::verify_mmb_inclusion(
                    &ct_proof, 0, &ct_bytes, &ct_root
                ));
            });
            res.join().unwrap();
        });

        rpc.shutdown();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
