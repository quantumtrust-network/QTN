//! Lightweight HTTP/1.1 RPC Server for `qtn-validator` (`RFC-001` §4.2).
//!
//! Exposes read-only consensus/state queries and `POST /rpc/tx` mempool submission directly from
//! the validator's [`QtnConsensusState`], enabling stateless `qtn-gateway` edges, `qtn-signer`
//! daemons (which independently verify Simplex finality certificates before signing), and
//! `qtn-cli` / SDK light clients to interact with a multi-host validator cluster.

use crate::consensus_node::{
    query_archive_blocking, ArchiveRequest, ArchiveSender, FinalizedBlockInfo, QtnConsensusState,
};
use crate::mldsa_scheme::MlDsa65PublicKey;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{QuantumTrustChain, SignedPasskeyTx},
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
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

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
/// blocks older than the in-memory window are served from the QMDB archive.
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

/// `/rpc/block/{height}` response body. The Simplex block's expected roots and entropy are the
/// ones every validator re-derived when it verified the block.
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
                    "qmdb_root_hex": hex::encode(c.qmdb_root),
                    "block_mmr_root_hex": hex::encode(c.block_mmr_root),
                    "block_mmr_leaves": c.block_mmr_leaves,
                    "ct_mmr_root_hex": hex::encode(c.ct_mmr_root),
                    "ct_mmr_leaves": c.ct_mmr_leaves,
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
            // Recent blocks come from memory, older finalized ones from the QMDB archive.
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
