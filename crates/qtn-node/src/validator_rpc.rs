//! Lightweight HTTP/1.1 RPC Server for `qtn-validator` (`RFC-001` §4.2 & `RFC-002` §8.2).
//!
//! Exposes read-only consensus/state queries, verifiable `QtnStateDb` (`KeyValueProof` /
//! `ExclusionProof`) and `BlockMmb` / `CtMmb` (`BackwardFold`) proof endpoints, and `POST /rpc/tx`
//! mempool submission directly from the validator's [`QtnConsensusState`] and four-pillar
//! [`QtnStorageEngine`](crate::storage_engine::QtnStorageEngine).

use crate::consensus_node::{
    query_archive_blocking, ArchiveRequest, ArchiveSender, FinalizedBlockInfo, QtnConsensusState,
};
use crate::mldsa_scheme::{MlDsa65Certificate, MlDsa65PublicKey};
use crate::storage_engine::{
    AnchoredMmbProof, AnchoredMtcInclusionProof, AnchoredStateProof, CommitAnchor,
    QtnVerifiableStateProof, StoredBlockRecord,
};
use commonware_codec::Decode;
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{ChainAuthSnapshot, SignedPasskeyTx},
    light_client::compute_simplex_validator_set_digest,
    mtc_plants::{CertLifecycleStatus, MtcCaTrack},
    state_delta::{
        acct_state_key, beacon_round_state_key, cert_state_key, decode_acct_value,
        decode_cert_value, decode_state_db_entry, global_state_key, timelock_utc_state_key,
        tsa_digest_state_key, BeaconNamespaceEntry, DecodedStateEntry,
    },
    time_util::unix_now_secs,
};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, RwLock,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Maximum HTTP request body accepted by `qtn-validator` RPC (`512 KiB`).
pub const MAX_RPC_BODY_BYTES: usize = 512 * 1024;
pub const MAX_TX_HTTP_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TX_CBOR_BYTES: usize = 1024 * 1024;

fn body_limit(method: &str, path: &str, default: usize) -> usize {
    match (method, path, default) {
        (
            "POST",
            "/rpc/tx" | "/chain/tx" | "/rpc/tx/batch" | "/chain/tx/batch",
            MAX_RPC_BODY_BYTES,
        ) => MAX_TX_HTTP_BYTES,
        (
            "POST",
            "/rpc/threshold"
            | "/chain/threshold"
            | "/rpc/threshold/order"
            | "/chain/threshold/order",
            MAX_RPC_BODY_BYTES,
        ) => MAX_TX_CBOR_BYTES,
        _ => default,
    }
}
/// Maximum HTTP header block size (`16 KiB`).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

std::thread_local! {
    static RESPONSE_KEEP_ALIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Parsed lightweight HTTP/1.1 request.
#[derive(Debug)]
pub struct SimpleHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_type: String,
    pub accept: String,
    pub keep_alive: bool,
    pub body: Vec<u8>,
}

/// A slow client occupies one bounded pending slot, never a request worker.
struct PendingRequest {
    stream: TcpStream,
    until: std::time::Instant,
    head: Vec<u8>,
    parsed: Option<(SimpleHttpRequest, usize)>,
}
impl PendingRequest {
    fn poll(&mut self, limit: usize) -> Result<bool, String> {
        let mut chunk = [0; 16384];
        let n = match self.stream.read(&mut chunk) {
            Ok(0) => {
                if self.head.is_empty() && self.parsed.is_none() {
                    return Err("idle EOF".into());
                }
                return Err("early EOF".into());
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false)
            }
            Err(e) => return Err(e.to_string()),
        };
        if let Some((req, _)) = &mut self.parsed {
            req.body.extend_from_slice(&chunk[..n]);
        } else {
            let start = self.head.len().saturating_sub(3);
            self.head.extend_from_slice(&chunk[..n]);
            let Some(end) = self.head[start..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| start + i + 4)
            else {
                if self.head.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err("HTTP header too large".into());
                }
                return Ok(false);
            };
            if end > MAX_HTTP_HEADER_BYTES {
                return Err("HTTP header too large".into());
            }
            self.parsed = Some(parse_head(&self.head, end, limit)?);
            self.head = Vec::new();
        }
        let (req, expected) = self.parsed.as_ref().ok_or("missing headers")?;
        if req.body.len() > *expected {
            return Err("unexpected data after request".into());
        }
        Ok(req.body.len() == *expected)
    }
}
fn parse_head(
    buf: &[u8],
    header_end: usize,
    max_body_bytes: usize,
) -> Result<(SimpleHttpRequest, usize), String> {
    let header_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| "HTTP headers are not valid UTF-8")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or("missing HTTP request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing HTTP method")?.to_string();
    let raw_target = parts.next().ok_or("missing HTTP target")?;
    let (path_part, query_part) = raw_target.split_once('?').unwrap_or((raw_target, ""));
    let path = path_part.to_string();
    let query = query_part.to_string();

    let max_body_bytes = body_limit(&method, &path, max_body_bytes);
    let mut saw_length = false;
    let mut content_length: usize = 0;
    let mut content_type = String::new();
    let mut accept = String::new();
    let mut keep_alive = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "transfer-encoding" {
                return Err("Transfer-Encoding unsupported".into());
            }
            if k_lower == "content-length" {
                if saw_length {
                    return Err("duplicate Content-Length".into());
                }
                saw_length = true;
                content_length = v_trim
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length")?;
            } else if k_lower == "content-type" {
                content_type = v_trim.to_string();
            } else if k_lower == "accept" {
                accept = v_trim.to_string();
            } else if k_lower == "connection" {
                keep_alive = v_trim.to_ascii_lowercase().contains("keep-alive");
            }
        }
    }
    if content_length > max_body_bytes {
        return Err(format!(
            "HTTP body length {content_length} exceeds limit {max_body_bytes}"
        ));
    }

    if buf.len() - header_end > content_length {
        return Err("unexpected data after request".into());
    }
    Ok((
        SimpleHttpRequest {
            method,
            path,
            query,
            content_type,
            accept,
            keep_alive,
            body: buf[header_end..].to_vec(),
        },
        content_length,
    ))
}

/// No unauthenticated POSTs to a holder status endpoint.
pub fn read_signer_status_request(stream: &mut TcpStream, r: &SimpleHttpRequest) -> bool {
    if r.method == "GET" && matches!(r.path.as_str(), "/" | "/health" | "/status") {
        return true;
    }
    write_json(
        stream,
        400,
        "Bad Request",
        json!({"error":"status endpoint only"}),
    );
    false
}

/// Writes an HTTP/1.1 response with `Connection: close`.
pub fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    write_http_response_with_cache(stream, status, reason, content_type, None, body);
}

/// Writes an HTTP/1.1 response with an optional `Cache-Control` header (`S09`).
pub fn write_http_response_with_cache(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cache_control: Option<&str>,
    body: &[u8],
) {
    write_http_response_with_headers(stream, status, reason, content_type, cache_control, None, body);
}

/// Writes an HTTP/1.1 response with optional `Cache-Control` and `Retry-After` headers.
pub fn write_http_response_with_headers(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    cache_control: Option<&str>,
    retry_after: Option<&str>,
    body: &[u8],
) {
    let cache_line = cache_control
        .map(|cc| format!("Cache-Control: {cc}\r\n"))
        .unwrap_or_default();
    let retry_line = retry_after
        .map(|ra| format!("Retry-After: {ra}\r\n"))
        .unwrap_or_default();
    let conn_line = if RESPONSE_KEEP_ALIVE.with(std::cell::Cell::get) {
        "Connection: keep-alive\r\nKeep-Alive: timeout=15\r\n"
    } else {
        "Connection: close\r\n"
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         {cache_line}\
         {retry_line}\
         Content-Length: {}\r\n\
         {conn_line}\
         X-QTN-Version: {}\r\n\r\n",
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    let mut reply = crate::deadline_io::Timed::for_duration(stream, Duration::from_secs(5));
    if reply
        .write_all(header.as_bytes())
        .and_then(|_| reply.write_all(body))
        .is_err()
    {
        RESPONSE_KEEP_ALIVE.with(|c| c.set(false));
    }
}

pub(crate) fn write_json(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    val: serde_json::Value,
) {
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

/// Bounded concurrency for all lightweight HTTP listeners. No thread
/// creation per connection, no unbounded user-space accept queue.
pub fn serve_http(
    listener: TcpListener,
    stop: &AtomicBool,
    limit: usize,
    handler: impl Fn(&mut TcpStream, SimpleHttpRequest) + Sync,
) {
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    const PENDING: usize = 64;
    const BUFFER_BYTES: usize = 16 * 1024 * 1024;
    let (tx, rx) =
        std::sync::mpsc::sync_channel::<(TcpStream, Result<SimpleHttpRequest, String>)>(8);
    let (ka_tx, ka_rx) = std::sync::mpsc::sync_channel::<TcpStream>(PENDING);
    let rx = Mutex::new(rx);
    let rx = &rx;
    let ka_tx = &ka_tx;
    let handler = &handler;
    thread::scope(move |scope| {
        for _ in 0..4 {
            scope.spawn(move || loop {
                let item = rx.lock().unwrap().recv();
                let Ok((mut stream, r)) = item else {
                    break;
                };
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                match r {
                    Ok(req) => {
                        let want_ka = req.keep_alive;
                        RESPONSE_KEEP_ALIVE.with(|c| c.set(want_ka));
                        handler(&mut stream, req);
                        let recycle = RESPONSE_KEEP_ALIVE.with(|c| {
                            let cur = c.get();
                            c.set(false);
                            cur
                        });
                        if recycle && stream.set_nonblocking(true).is_ok() {
                            let _ = ka_tx.try_send(stream);
                        }
                    }
                    Err(e) => {
                        RESPONSE_KEEP_ALIVE.with(|c| c.set(false));
                        let (code, msg) = if e.starts_with("HTTP body length ") {
                            (413, "Payload Too Large")
                        } else {
                            (400, "Bad Request")
                        };
                        write_json(&mut stream, code, msg, json!({"error":e}));
                    }
                }
            });
        }
        let mut clients = std::collections::VecDeque::<PendingRequest>::new();
        while !stop.load(Ordering::Acquire) {
            while let Ok(recycled) = ka_rx.try_recv() {
                if clients.len() == PENDING {
                    clients.pop_front();
                }
                clients.push_back(PendingRequest {
                    stream: recycled,
                    head: Vec::new(),
                    parsed: None,
                    until: std::time::Instant::now() + Duration::from_secs(15),
                });
            }
            for _ in 0..16 {
                match listener.accept() {
                    Ok((stream, _)) if stream.set_nonblocking(true).is_ok() => {
                        if clients.len() == PENDING {
                            clients.pop_front();
                        }
                        clients.push_back(PendingRequest {
                            stream,
                            head: Vec::new(),
                            parsed: None,
                            until: std::time::Instant::now() + Duration::from_secs(5),
                        });
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => return,
                }
            }
            let mut buffered = 0;
            for _ in 0..clients.len() {
                let Some(mut c) = clients.pop_front() else {
                    break;
                };
                if std::time::Instant::now() >= c.until {
                    continue;
                }
                let result = match c.poll(limit) {
                    Ok(false) => {
                        let size = c.head.capacity()
                            + c.parsed.as_ref().map_or(0, |(r, _)| r.body.capacity());
                        if buffered + size <= BUFFER_BYTES {
                            buffered += size;
                            clients.push_back(c);
                        }
                        continue;
                    }
                    Ok(true) => Ok(c.parsed.take().unwrap().0),
                    Err(e) if e == "idle EOF" => continue,
                    Err(e) => Err(e),
                };
                let _ = tx.try_send((c.stream, result));
            }
            thread::sleep(Duration::from_millis(if clients.is_empty() {
                5
            } else {
                1
            }));
        }
    });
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
    let auth_handle = state.lock().unwrap().auth_snapshot_handle();

    let join = thread::spawn(move || {
        serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_validator_rpc_connection(
                stream,
                req,
                &state,
                &auth_handle,
                archive.as_ref(),
                &pk_hex,
            )
        });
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

fn parse_query_str<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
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

fn parse_query_u64(query: &str, key: &str) -> Result<Option<u64>, String> {
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                let parsed = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid query parameter '{key}={v}'"))?;
                return Ok(Some(parsed));
            }
        }
    }
    Ok(None)
}

fn wants_cbor(req: &SimpleHttpRequest) -> bool {
    parse_query_str(&req.query, "format") == Some("cbor")
        || req.accept.to_ascii_lowercase().contains("application/cbor")
}

fn wants_omit_pks(req: &SimpleHttpRequest) -> bool {
    matches!(
        parse_query_str(&req.query, "omit_pks"),
        Some("1" | "true" | "yes")
    )
}

fn attach_anchor_and_cert_fields(
    body: &mut serde_json::Value,
    anchor: &CommitAnchor,
    block_record: Option<&StoredBlockRecord>,
) {
    body["proof_format"] = json!("qmdb-current-v8");
    body["anchor_height"] = json!(anchor.height);
    body["header_hash_hex"] = json!(hex::encode(*anchor.header_hash));
    body["simplex_digest_hex"] = json!(hex::encode(*anchor.simplex_digest));
    if let Some(rec) = block_record {
        let summary_json = json!({
            "height": rec.summary.height,
            "header_hash_hex": rec.summary.header_hash_hex,
            "block_state_root_hex": rec.summary.block_state_root_hex,
            "state_root_hex": rec.summary.state_root_hex,
            "block_mmb_root_hex": rec.summary.block_mmb_root_hex,
            "ct_mmb_root_hex": rec.summary.ct_mmb_root_hex,
            "timestamp_unix_ms": rec.summary.timestamp_unix_ms,
            "tx_count": rec.summary.tx_count,
        });
        body["block_summary"] = summary_json;
        body["certified_digest_hex"] = json!(hex::encode(*rec.certified_digest));
        body["certificate_hex"] = json!(hex::encode(rec.simplex_finality_cert.as_slice()));
        body["simplex_block_cbor_hex"] = json!(hex::encode(rec.simplex_block.as_slice()));
    }
}

/// Serve state and account proofs from the same committed height as the QMDB root.
fn write_state_proof(
    stream: &mut TcpStream,
    req: &SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    anchored: &AnchoredStateProof,
    decorate: impl FnOnce(&mut serde_json::Value),
) {
    let known = match parse_query_u64(&req.query, "known_landmark") {
        Ok(v) => v,
        Err(e) => return write_json(stream, 400, "Bad Request", json!({"error":e})),
    };
    let omit = wants_omit_pks(req);
    let Some((header, auth)) =
        build_simplex_header_and_auth(state, archive, anchored.anchor.height, known, omit, true)
            .filter(|(h, _)| {
                h.height == anchored.anchor.height
                    && h.state_root == anchored.anchor.state_root
                    && h.simplex_digest() == *anchored.anchor.simplex_digest
            })
    else {
        return write_json(
            stream,
            503,
            "Service Unavailable",
            json!({"error":"state finality unavailable"}),
        );
    };
    if wants_cbor(req) {
        let result = cbor2::to_canonical_vec(&anchored.proof).and_then(|bytes| {
            cbor2::to_canonical_vec(&qtn_core::light_client::SimplexStateProofCbor {
                state_key: serde_bytes::ByteArray::new(anchored.state_key),
                verifiable_proof_cbor: bytes.into(),
                target_header: header,
                auth,
            })
        });
        return match result {
            Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
            Err(e) => write_json(
                stream,
                500,
                "Internal Server Error",
                json!({"error":e.to_string()}),
            ),
        };
    }
    let mut body = serialize_anchored_state_proof_json(anchored);
    decorate(&mut body);
    if !attach_simplex_auth(&mut body, header, auth, !omit && known.is_none(), true) {
        return write_json(
            stream,
            500,
            "Internal Server Error",
            json!({"error":"encode state finality"}),
        );
    }
    write_json(stream, 200, "OK", body);
}

/// Attaches portable `simplex-mldsa65` (`RFC-004` §3.1 & §4.2) offline verification fields:
/// sorted validator `ML-DSA-65` public keys, `~460 B` `SimplexHeader` CBOR, optional `< 1.1 KB`
/// RFC 9162 `L1HeaderTiledLog` [`qtn_core::block::SimplexAncestryProof`] (replacing multi-block
/// `ancestorChainCborHex`), and decoded `(signerIndex, signatureHex)` quorum signatures.
fn attach_portable_simplex_proof_fields(
    body: &mut serde_json::Value,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
) -> bool {
    let Some((header, auth)) =
        build_simplex_header_and_auth(state, archive, target_height, None, false, false)
    else {
        return false;
    };
    if !matches!(auth, qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 { .. }) {
        return false;
    }
    attach_simplex_auth(body, header, auth, false, false)
}

fn attach_simplex_auth(
    body: &mut serde_json::Value,
    header: qtn_core::block::SimplexHeader,
    auth: qtn_core::light_client::SimplexProofAuthCbor,
    legacy_block: bool,
    state_proof: bool,
) -> bool {
    use qtn_core::light_client::SimplexProofAuthCbor;
    let Ok(target_hdr_cbor) = cbor2::to_canonical_vec(&header) else {
        return false;
    };
    body["chainId"] = json!(header.chain_id);
    body["simplexHeaderCborHex"] = json!(hex::encode(target_hdr_cbor));
    let is_qc = matches!(auth, SimplexProofAuthCbor::Mldsa65 { .. });
    if !legacy_block || !is_qc {
        if let Some(fields) = body.as_object_mut() {
            fields.remove("simplex_block_cbor_hex");
            fields.remove("certificate_hex");
        }
    }
    if state_proof || !is_qc {
        let Ok(bytes) = cbor2::to_canonical_vec(&auth) else {
            return false;
        };
        body["simplexAuthCborHex"] = json!(hex::encode(bytes));
    }
    let SimplexProofAuthCbor::Mldsa65 {
        validator_set_digest,
        validator_pks,
        ancestry_proof,
        signatures,
    } = auth
    else {
        body["proofFormat"] = json!(if matches!(auth, SimplexProofAuthCbor::Landmark { .. }) {
            "simplex-landmark"
        } else {
            "simplex-stark"
        });
        return true;
    };
    let pk_hexes: Vec<String> = validator_pks.iter().map(hex::encode).collect();
    let sig_entries: Vec<_> = signatures
        .into_iter()
        .map(|(idx, sig)| json!({ "signerIndex": idx, "signatureHex": hex::encode(sig) }))
        .collect();
    body["proofFormat"] = json!("simplex-mldsa65");
    body["validatorPublicKeysHex"] = json!(pk_hexes);
    body["consensusPkDigestHex"] = json!(hex::encode(*validator_set_digest));
    if let Some(anc) = ancestry_proof {
        let Ok(anc_cbor) = cbor2::to_canonical_vec(&anc) else {
            return false;
        };
        body["ancestryProofCborHex"] = json!(hex::encode(anc_cbor));
    }
    body["certificateSignatures"] = json!(sig_entries);
    true
}

/// Builds a binary CBOR `(SimplexHeader, SimplexProofAuthCbor)` pair (`RFC-004` §4.2):
/// 1. When `known_landmark_id` covers `target_height`, emits `"simplex-landmark"` (`0` sigs, `< 5 µs`).
/// 2. When a `Stark`-upgraded Landmark covers `target_height`, emits `"simplex-stark"`.
/// 3. Otherwise emits `"simplex-mldsa65"` (omitting `validator_pks` when `omit_pks == true`).
fn build_simplex_header_and_auth(
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
    known_landmark_id: Option<u64>,
    omit_pks: bool,
    prefer_stark: bool,
) -> Option<(
    qtn_core::block::SimplexHeader,
    qtn_core::light_client::SimplexProofAuthCbor,
)> {
    let (pks, active_epoch, info_opt, inmem_ancestry_opt) = {
        let st = state.lock().unwrap();
        let pks = st.validator_pks_sorted();
        let info = st.finalized_info_at(target_height);
        let inmem_anc = info.as_ref().and_then(|i| {
            // Use the existing tiled log on storage-backed nodes. Reconstructing
            // every previous block while holding the state lock blocks voting.
            if archive.is_some() || i.digest == i.certified_digest {
                return None;
            }
            let suffix = st.finalized_ancestry_suffix(
                i.simplex_block.height,
                i.digest,
                i.certified_digest,
            )?;
            let cert_blk = suffix.last()?;
            let cert_hdr = cert_blk.effective_simplex_header();
            let mut log = qtn_core::mtc_plants::L1HeaderTiledLog::new_in_memory();
            for h in 1..cert_hdr.height {
                let hi = st.finalized_info_at(h)?;
                log.append_header_digest(&crate::consensus_node::digest_bytes(&hi.digest))
                    .ok()?;
            }
            let proof_bytes = log
                .build_inclusion_proof_at_size(cert_hdr.height - 1, target_height - 1)
                .ok()?;
            Some(qtn_core::block::SimplexAncestryProof {
                certified_header: cert_hdr,
                inclusion_proof: serde_bytes::ByteBuf::from(proof_bytes),
            })
        });
        (pks, st.active_simplex_epoch(), info, inmem_anc)
    };
    let mut info = info_opt.or_else(|| {
        query_archive_blocking(archive, |tx| ArchiveRequest::Info(target_height, tx))
    })?;
    let target_header = info.simplex_block.effective_simplex_header();

    if let Some(lm_id) = known_landmark_id {
        if let Some((lm, post_proof, _)) =
            query_archive_blocking(archive, |tx| ArchiveRequest::ResolveLandmarkAuth {
                target_height,
                known_landmark_id: Some(lm_id),
                reply: tx,
            })
        {
            return Some((
                target_header,
                qtn_core::light_client::SimplexProofAuthCbor::Landmark {
                    landmark_id: lm.landmark_id,
                    landmark_tree_size: lm.tree_size,
                    inclusion_proof: serde_bytes::ByteBuf::from(post_proof),
                },
            ));
        }
    }

    let covering_lm = query_archive_blocking(archive, |tx| ArchiveRequest::ResolveLandmarkAuth {
        target_height,
        known_landmark_id: None,
        reply: tx,
    });
    if let Some((ref lm, ref post_proof, _)) = covering_lm {
        if prefer_stark && matches!(lm.auth, qtn_core::block::L1LandmarkAuthProof::Stark { .. }) {
            return Some((
                target_header,
                qtn_core::light_client::SimplexProofAuthCbor::Stark {
                    landmark: Box::new(lm.clone()),
                    inclusion_proof: serde_bytes::ByteBuf::from(post_proof.clone()),
                },
            ));
        }
    }

    let pk_digest = compute_simplex_validator_set_digest(&pks);
    let pk_bufs = if omit_pks {
        Vec::new()
    } else {
        pks.iter()
            .map(|k| serde_bytes::ByteBuf::from(k.to_vec()))
            .collect()
    };

    // JSON clients use the ML-DSA roster. After a STARK upgrade and hot pruning,
    // any already-committed self-certified hot header in the active epoch proves the historical leaf
    // without racing uncommitted mid-batch descendants.
    if target_header.epoch < active_epoch
        || (info.encoded_certificate.is_empty()
            && covering_lm.as_ref().is_some_and(|(lm, _, _)| {
                matches!(lm.auth, qtn_core::block::L1LandmarkAuthProof::Stark { .. })
            }))
    {
        if let Some(cut) =
            query_archive_blocking(archive, |tx| ArchiveRequest::LatestSelfCertifiedCut {
                min_after_height: target_height,
                epoch: active_epoch,
                reply: tx,
            })
        {
            info.encoded_certificate = cut.encoded_certificate;
            info.certified_digest = cut.certified_digest;
        } else if target_header.epoch < active_epoch {
            // A previous roster's certificate cannot be paired with the active keys.
            info.encoded_certificate.clear();
        }
    }

    if !info.encoded_certificate.is_empty() {
        let ancestry_proof = if info.digest == info.certified_digest {
            None
        } else if let Some(anc) = inmem_ancestry_opt {
            Some(anc)
        } else {
            let cert_d = crate::consensus_node::digest_bytes(&info.certified_digest);
            Some(query_archive_blocking(archive, |tx| {
                ArchiveRequest::BuildAncestryProof {
                    target_height,
                    certified_digest: cert_d,
                    reply: tx,
                }
            })?)
        };
        let cert =
            MlDsa65Certificate::decode_cfg(info.encoded_certificate.clone(), &pks.len()).ok()?;
        let signatures = crate::consensus_node::extract_cert_signatures(&cert)?;
        return Some((
            target_header,
            qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 {
                validator_set_digest: serde_bytes::ByteArray::new(pk_digest),
                validator_pks: pk_bufs,
                ancestry_proof,
                signatures,
            },
        ));
    }

    let (lm, post_proof, qc_anc) = covering_lm?;
    let auth = match lm.auth {
        qtn_core::block::L1LandmarkAuthProof::Stark { .. } => {
            qtn_core::light_client::SimplexProofAuthCbor::Stark {
                landmark: Box::new(lm),
                inclusion_proof: post_proof.into(),
            }
        }
        qtn_core::block::L1LandmarkAuthProof::QuorumCert {
            certified_epoch,
            signatures,
            ..
        } if certified_epoch == active_epoch => {
            qtn_core::light_client::SimplexProofAuthCbor::Mldsa65 {
                validator_set_digest: serde_bytes::ByteArray::new(pk_digest),
                validator_pks: pk_bufs,
                ancestry_proof: qc_anc,
                signatures,
            }
        }
        _ => return None,
    };
    Some((target_header, auth))
}

fn extract_tsa_tx_subtree_proof_tuple(
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    anchored_height: u64,
    submitter: qtn_core::account_id::AccountId,
    digest: &[u8; 32],
) -> Option<(u32, qtn_core::block::CanonicalTxEntry, Vec<u8>)> {
    let info_opt = {
        let st = state.lock().unwrap();
        st.finalized_info_at(anchored_height)
    }
    .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(anchored_height, tx)));
    let info = info_opt?;
    let canon_txs: Vec<qtn_core::block::CanonicalTxEntry> =
        if !info.simplex_block.canonical_txs.is_empty() {
            info.simplex_block.canonical_txs.clone()
        } else {
            info.simplex_block
                .txs
                .iter()
                .map(|t| t.split_witness().0)
                .collect()
        };
    let tx_ids: Vec<[u8; 32]> = canon_txs.iter().map(|c| c.tx_id()).collect();
    for (ord, entry) in canon_txs.iter().enumerate() {
        if entry.sender == submitter
            && matches!(
                &entry.payload,
                qtn_core::block::CanonicalTxPayload::Standard {
                    payload: qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest { digest: d }
                } if &**d == digest
            )
        {
            let inc_proof = qtn_core::block::build_tx_inclusion_proof(&tx_ids, ord).ok()?;
            return Some((ord as u32, entry.clone(), inc_proof));
        }
    }
    None
}

/// Attaches `O(log N)` (`< 480 B`) intra-block `tx_subtree_root` inclusion proof fields for
/// `AnchorTimestampDigest` so light clients verify TSA tokens against `SimplexHeader` without
/// downloading the block body (`RFC-004` §3.2 & §4.2).
fn attach_tsa_tx_subtree_proof_fields(
    body: &mut serde_json::Value,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    anchored_height: u64,
    submitter: qtn_core::account_id::AccountId,
    digest: &[u8; 32],
) -> bool {
    let Some((ord, entry, inc_proof)) =
        extract_tsa_tx_subtree_proof_tuple(state, archive, anchored_height, submitter, digest)
    else {
        return false;
    };
    let Ok(entry_cbor) = cbor2::to_canonical_vec(&entry) else {
        return false;
    };
    body["tsaTxOrdinal"] = json!(ord as u64);
    body["tsaTxEntryCborHex"] = json!(hex::encode(entry_cbor));
    body["tsaTxInclusionProofHex"] = json!(hex::encode(inc_proof));
    true
}

fn serialize_anchored_state_proof_json(anchored: &AnchoredStateProof) -> serde_json::Value {
    let proof_cbor_hex = cbor2::to_canonical_vec(&anchored.proof)
        .map(hex::encode)
        .unwrap_or_default();
    let mut body = match &anchored.proof {
        QtnVerifiableStateProof::Inclusion {
            encoded_value,
            proof_bytes,
        } => json!({
            "kind": "inclusion",
            "state_key_hex": hex::encode(anchored.state_key),
            "state_root_hex": hex::encode(*anchored.anchor.state_root),
            "encoded_value_hex": hex::encode(encoded_value.as_slice()),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
        QtnVerifiableStateProof::Exclusion { proof_bytes } => json!({
            "kind": "exclusion",
            "state_key_hex": hex::encode(anchored.state_key),
            "state_root_hex": hex::encode(*anchored.anchor.state_root),
            "raw_proof_hex": hex::encode(proof_bytes.as_slice()),
            "verifiable_proof_cbor_hex": proof_cbor_hex,
        }),
    };
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn serialize_anchored_mmb_proof_json(anchored: &AnchoredMmbProof) -> serde_json::Value {
    let tree_size = if anchored.anchored_to_header_root {
        anchored.anchor.block_mmb_leaves.saturating_sub(1)
    } else {
        anchored.anchor.block_mmb_leaves
    };
    let mut body = json!({
        "leaf_idx": anchored.leaf_idx,
        "height": anchored.leaf_idx + 1,
        "tree_size": tree_size,
        "anchored_to_header_root": anchored.anchored_to_header_root,
        "block_mmb_root_hex": hex::encode(anchored.root),
        "post_commit_block_mmb_root_hex": hex::encode(*anchored.anchor.block_mmb_root),
        "proof_hex": hex::encode(&anchored.proof_bytes),
    });
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn serialize_anchored_mtc_proof_json(anchored: &AnchoredMtcInclusionProof) -> serde_json::Value {
    let mut body = json!({
        "pen": anchored.pen,
        "track": anchored.track.slug(),
        "log_number": anchored.log_number,
        "leaf_idx": anchored.leaf_idx,
        "tree_size": anchored.tree_size,
        "track_root_hash_hex": hex::encode(anchored.track_root_hash),
        "sibling_track_log_number": anchored.sibling_track_log_number,
        "sibling_track_tree_size": anchored.sibling_track_tree_size,
        "sibling_track_root_hash_hex": hex::encode(anchored.sibling_track_root_hash),
        "historical_generations_digest_hex": hex::encode(anchored.historical_generations_digest),
        "encoded_entry_hex": hex::encode(&anchored.encoded_entry),
        "inclusion_proof_hex": hex::encode(&anchored.inclusion_proof),
        "anchored_to_header_root": true,
        "ct_mmb_root_hex": hex::encode(*anchored.anchor.ct_mmb_root),
    });
    attach_anchor_and_cert_fields(&mut body, &anchored.anchor, anchored.block_record.as_ref());
    body
}

fn handle_validator_rpc_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    state: &Arc<Mutex<QtnConsensusState>>,
    auth_handle: &RwLock<Arc<ChainAuthSnapshot>>,
    archive: Option<&ArchiveSender>,
    validator_pk_hex: &str,
) {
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
            let summary = state.lock().unwrap().status_summary();
            let commit_json = summary.last_storage_commit.map(|c| {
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
                    "protocol_version": 21,
                    "storage_schema_version": qtn_core::storage::STORAGE_SCHEMA_VERSION,
                    "chain_id": summary.chain_id,
                    "height": summary.height,
                    "finalized_count": summary.finalized_count,
                    "genesis_unix_ms": summary.genesis_unix_ms,
                    "last_block_timestamp_ms": summary.last_block_timestamp_ms,
                    "validator_pk_hex": validator_pk_hex,
                    "last_block_header_hash_hex": hex::encode(summary.last_block_header_hash),
                    "fast_beacon_hex": hex::encode(summary.fast_beacon),
                    "latest_strong_beacon_hex": hex::encode(summary.latest_strong_beacon),
                    "latest_strong_beacon_round": summary.latest_strong_beacon_round,
                    "beacon_window_blocks": summary.beacon_window_blocks,
                    "beacon_window_slots": summary.beacon_window_slots,
                    "beacon_buffer_count": summary.beacon_buffer_count,
                    "total_supply_uqtn": summary.total_supply_uqtn,
                    "total_gas_supply": summary.total_gas_supply,
                    "observed_equivocations": summary.observed_equivocations,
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
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |body| {
                body["account_id"] = json!(acct_id.to_string());
                let decoded_acct = match &anchored.proof {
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
            });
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
            let auth_snap = auth_handle.read().unwrap().clone();
            if let Some(a) = auth_snap.get_account(&acct_id) {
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
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |body| {
                body["smt_key_hex"] = json!(hex::encode(smt_key));
                let decoded_cert = match &anchored.proof {
                    QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                        decode_cert_value(&smt_key, encoded_value.as_slice()).ok()
                    }
                    QtnVerifiableStateProof::Exclusion { .. } => None,
                };
                if let Some(cs) = decoded_cert {
                    let (status, reason_code) = match cs.record.status {
                        CertLifecycleStatus::PendingIssuance { .. } => ("pending", None),
                        CertLifecycleStatus::CanceledIssuance { reason_code, .. } => {
                            ("canceled", Some(reason_code))
                        }
                        CertLifecycleStatus::Active => ("active", None),
                        CertLifecycleStatus::Revoked { reason_code } => {
                            ("revoked", Some(reason_code))
                        }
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
            });
        }
        ("GET", "/rpc/threshold/pending") => {
            let body = state.lock().unwrap().pending_threshold_orders_summary();
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/threshold/proofs/") => {
            let result = (|| -> Result<Vec<u8>, String> {
                let (slot, id) = p["/rpc/threshold/proofs/".len()..]
                    .split_once('/')
                    .ok_or("missing slot or id")?;
                let slot =
                    crate::signer_vault::slot_from_u8(slot.parse().map_err(|_| "invalid slot")?)
                        .map_err(|_| "invalid slot")?;
                let (id, history) = match id.split_once('/') {
                    Some(("0", raw)) => {
                        let mut bytes = [0; 32];
                        hex::decode_to_slice(raw, &mut bytes).map_err(|_| "invalid anchor")?;
                        ("0", Some(bytes))
                    }
                    Some(_) => return Err("unexpected history key".into()),
                    None => (id, None),
                };
                let id = id.parse().map_err(|_| "invalid id")?;
                let (height, proofs) = query_archive_blocking(archive, |tx| {
                    ArchiveRequest::ThresholdProofs(slot, id, history, tx)
                })
                .ok_or("threshold proofs unavailable")?;
                let (entry, suffix) = {
                    let st = state.lock().map_err(|_| "unavailable")?;
                    let entry = st
                        .finalized_entry_at(height)
                        .ok_or("no retained finality for anchor")?;
                    let mut suffix = vec![];
                    let mut digest = entry.digest;
                    while digest != entry.certified_digest {
                        if suffix.len() >= 32 {
                            return Err("finalization path too long".into());
                        }
                        let next = st
                            .finalized_entry_at(
                                height
                                    .checked_add(suffix.len() as u64 + 1)
                                    .ok_or("height overflow")?,
                            )
                            .ok_or("missing finality suffix")?;
                        digest = next.digest;
                        suffix.push(next.simplex_block);
                    }
                    (entry, suffix)
                };
                let bundle = crate::worker_rpc::ProofBundle {
                    height,
                    packet: crate::finality_wire::FinalityPacket::encode(&entry)?.into(),
                    suffix,
                    proofs: proofs
                        .into_iter()
                        .map(|(k, p)| (serde_bytes::ByteArray::new(k), p))
                        .collect(),
                };
                let bytes = cbor2::to_canonical_vec(&bundle).map_err(|e| e.to_string())?;
                if bytes.len() > crate::worker_rpc::MAX_BUNDLE {
                    return Err("authorization bundle too large".into());
                }
                Ok(bytes)
            })();
            match result {
                Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
                Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
            }
        }
        ("GET", p) if p.starts_with("/rpc/threshold/finality/") => {
            let Ok(height) = p["/rpc/threshold/finality/".len()..].parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({"error":"invalid height"}),
                );
                return;
            };
            let entry = state.lock().unwrap().finalized_entry_at(height);
            let Some(entry) = entry else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({"error":"outside the retained finality window"}),
                );
                return;
            };
            match crate::finality_wire::FinalityPacket::encode(&entry) {
                Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
                Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
            }
        }
        ("GET", p) if p.starts_with("/rpc/threshold/") => {
            let Ok(id) = p["/rpc/threshold/".len()..].parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({"error":"invalid call id"}),
                );
                return;
            };
            let Some(proof) =
                query_archive_blocking(archive, |tx| ArchiveRequest::OrderStatus(id, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Unavailable",
                    json!({"error":"state proof unavailable"}),
                );
                return;
            };
            if let Some((kind, anchored)) = proof {
                let mut body = serialize_anchored_state_proof_json(&anchored);
                body["call_id"] = json!(id);
                body["type"] = json!(kind);
                write_json(stream, 200, "OK", body);
            } else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({"error":"call not in current state"}),
                );
            }
        }
        ("GET", "/rpc/validators" | "/chain/validators") => {
            let (chain_id, pks, wots_root) = {
                let st = state.lock().unwrap();
                (
                    st.status_summary().chain_id,
                    st.validator_pks_sorted(),
                    st.wots_validator_set_root(),
                )
            };
            let pk_digest = compute_simplex_validator_set_digest(&pks);
            let quorum = qtn_core::committee::bft_quorum(pks.len());
            if wants_cbor(&req) {
                let pk_bufs: Vec<serde_bytes::ByteBuf> = pks
                    .iter()
                    .map(|k| serde_bytes::ByteBuf::from(k.to_vec()))
                    .collect();
                let wots_opt = wots_root.map(serde_bytes::ByteArray::new);
                let Ok(bytes) = cbor2::to_canonical_vec(&(
                    chain_id,
                    serde_bytes::ByteArray::new(pk_digest),
                    wots_opt,
                    quorum as u64,
                    pk_bufs,
                )) else {
                    write_json(
                        stream,
                        500,
                        "Internal Server Error",
                        json!({"error":"encode validators CBOR failed"}),
                    );
                    return;
                };
                write_http_response_with_cache(
                    stream,
                    200,
                    "OK",
                    "application/cbor",
                    Some("public, max-age=3600"),
                    &bytes,
                );
            } else {
                let pk_hexes: Vec<String> = pks.iter().map(hex::encode).collect();
                let body = serde_json::to_vec(&json!({
                    "chain_id": chain_id,
                    "validator_count": pks.len(),
                    "quorum": quorum,
                    "consensus_pk_digest_hex": hex::encode(pk_digest),
                    "wots_validator_set_root_hex": wots_root.map(hex::encode),
                    "validator_public_keys_hex": pk_hexes,
                }))
                .unwrap_or_default();
                write_http_response_with_cache(
                    stream,
                    200,
                    "OK",
                    "application/json",
                    Some("public, max-age=3600"),
                    &body,
                );
            }
        }
        ("GET", p) if p.starts_with("/rpc/tlog/") || p.starts_with("/chain/tlog/") => {
            let mut subpath = p
                .strip_prefix("/rpc/tlog/")
                .or_else(|| p.strip_prefix("/chain/tlog/"))
                .unwrap_or("")
                .to_string();
            if subpath == "landmarks" && !req.query.is_empty() {
                subpath.push('?');
                subpath.push_str(&req.query);
            }
            let want_cbor = wants_cbor(&req);
            let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::ServeL1HeaderTlog {
                subpath,
                want_cbor,
                reply: tx,
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "L1HeaderTiledLog storage engine unavailable" }),
                );
                return;
            };
            match res {
                Ok((ct, is_immutable, bytes)) => {
                    let cc = if is_immutable {
                        "public, max-age=31536000, immutable"
                    } else {
                        "no-store"
                    };
                    write_http_response_with_cache(stream, 200, "OK", ct, Some(cc), &bytes);
                }
                Err(e) => {
                    let (code, reason) = if e == "INVALID_LANDMARK_CURSOR"
                        || e.starts_with("INVALID_C2SP_")
                        || e.starts_with("MALFORMED_")
                        || e.starts_with("UNKNOWN_L1_TLOG_")
                    {
                        (400, "Bad Request")
                    } else {
                        (404, "Not Found")
                    };
                    write_json(stream, code, reason, json!({ "error": e }));
                }
            }
        }
        ("GET", "/rpc/randomness/latest") => {
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let state_key = global_state_key();
            // `B10`: Never fall back to a proof-less HTTP 200 when archive proof engine is unavailable.
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let mut proven_height = anchored.anchor.height;
            let mut decoded_global = None;
            if let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &anchored.proof {
                if let Ok(DecodedStateEntry::Global(g)) =
                    decode_state_db_entry(&state_key, encoded_value.as_slice())
                {
                    proven_height = g.height;
                    decoded_global = Some(g);
                }
            }
            if wants_cbor(&req) {
                let Some((target_header, auth)) = build_simplex_header_and_auth(
                    state,
                    archive,
                    proven_height,
                    known_lm,
                    wants_omit_pks(&req),
                    true,
                ) else {
                    write_json(
                        stream,
                        503,
                        "Service Unavailable",
                        json!({ "error": "portable CBOR Simplex finality proof unavailable" }),
                    );
                    return;
                };
                let env = qtn_core::light_client::SimplexBeaconProofCbor {
                    version: 1,
                    beacon_kind: "latest".into(),
                    target_header,
                    auth,
                };
                match cbor2::to_canonical_vec(&env) {
                    Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
                    Err(e) => write_json(
                        stream,
                        500,
                        "Internal Server Error",
                        json!({"error": e.to_string()}),
                    ),
                }
                return;
            }
            let mut body = serialize_anchored_state_proof_json(&anchored);
            body["beacon_kind"] = json!("latest");
            body["beaconKind"] = json!("latest");
            if let Some(g) = decoded_global {
                body["height"] = json!(g.height);
                body["timestamp_unix_ms"] = json!(g.last_block_timestamp_ms);
                body["timestampUnixMs"] = json!(g.last_block_timestamp_ms);
                body["fast_beacon_hex"] = json!(hex::encode(*g.fast_beacon));
                body["fastBeaconHex"] = json!(hex::encode(*g.fast_beacon));
                body["latest_strong_beacon_hex"] = json!(hex::encode(*g.latest_strong_beacon));
                body["latestStrongBeaconHex"] = json!(hex::encode(*g.latest_strong_beacon));
                body["strong_beacon_round"] = json!(g.latest_strong_beacon_round);
                body["strongBeaconRound"] = json!(g.latest_strong_beacon_round);
                body["beacon_window_blocks"] = json!(g.beacon_window_blocks);
                body["beacon_window_slots"] = json!(g.beacon_window_slots);
            }
            if !attach_portable_simplex_proof_fields(&mut body, state, archive, proven_height) {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "portable Simplex finality proof unavailable" }),
                );
                return;
            }
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/randomness/round/") => {
            let raw_r = &p["/rpc/randomness/round/".len()..];
            let Ok(round) = raw_r.parse::<u64>().ok().filter(|r| *r > 0).ok_or(()) else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "round must be a positive integer" }),
                );
                return;
            };
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let state_key = beacon_round_state_key(round);
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let mut body = serialize_anchored_state_proof_json(&anchored);
            body["beacon_kind"] = json!("round");
            body["beaconKind"] = json!("round");
            body["strong_beacon_round"] = json!(round);
            body["strongBeaconRound"] = json!(round);
            if let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &anchored.proof {
                if let Ok(DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon,
                })) = decode_state_db_entry(&state_key, encoded_value.as_slice())
                {
                    if wants_cbor(&req) {
                        let Some((target_header, auth)) = build_simplex_header_and_auth(
                            state,
                            archive,
                            strong_beacon.resolved_height,
                            known_lm,
                            wants_omit_pks(&req),
                            true,
                        ) else {
                            write_json(
                                stream,
                                503,
                                "Service Unavailable",
                                json!({ "error": "portable CBOR Simplex finality proof unavailable" }),
                            );
                            return;
                        };
                        let env = qtn_core::light_client::SimplexBeaconProofCbor {
                            version: 1,
                            beacon_kind: "round".into(),
                            target_header,
                            auth,
                        };
                        match cbor2::to_canonical_vec(&env) {
                            Ok(bytes) => {
                                write_http_response(stream, 200, "OK", "application/cbor", &bytes)
                            }
                            Err(e) => write_json(
                                stream,
                                500,
                                "Internal Server Error",
                                json!({"error": e.to_string()}),
                            ),
                        }
                        return;
                    }
                    body["target_height"] = json!(strong_beacon.target_height);
                    body["resolved_height"] = json!(strong_beacon.resolved_height);
                    body["resolvedHeight"] = json!(strong_beacon.resolved_height);
                    body["resolved_timestamp_unix_ms"] =
                        json!(strong_beacon.resolved_timestamp_unix_ms);
                    body["resolvedTimestampUnixMs"] =
                        json!(strong_beacon.resolved_timestamp_unix_ms);
                    body["strong_beacon_hex"] = json!(hex::encode(*strong_beacon.beacon_output));
                    body["strongBeaconHex"] = json!(hex::encode(*strong_beacon.beacon_output));
                    body["contributor_count"] = json!(strong_beacon.contributor_count);
                    body["min_contributors"] = json!(strong_beacon.min_contributors);
                    body["weak"] = json!(strong_beacon.weak);
                    body["seed_set_root_hex"] = json!(hex::encode(*strong_beacon.seed_set_root));
                    body["slashed_count"] = json!(strong_beacon.slashed_contributors.len());
                    body["slashed_contributors"] = json!(strong_beacon.slashed_contributors);
                    body["sk_digest_hex"] = json!(hex::encode(*strong_beacon.sk_digest));
                    if !attach_portable_simplex_proof_fields(
                        &mut body,
                        state,
                        archive,
                        strong_beacon.resolved_height,
                    ) {
                        write_json(
                            stream,
                            503,
                            "Service Unavailable",
                            json!({ "error": "portable Simplex finality proof unavailable (historical block pruned)" }),
                        );
                        return;
                    }
                    write_json(stream, 200, "OK", body);
                    return;
                }
            }
            write_json(stream, 404, "Not Found", body);
        }
        ("GET", p) if p.starts_with("/rpc/randomness/") => {
            let raw_h = &p["/rpc/randomness/".len()..];
            let Ok(height) = raw_h.parse::<u64>().ok().filter(|h| *h > 0).ok_or(()) else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "height must be a positive integer" }),
                );
                return;
            };
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let in_memory = state.lock().unwrap().finalized_info_at(height);
            let info = in_memory
                .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
            let Some(info) = info else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("finalized block #{height} not found") }),
                );
                return;
            };
            if wants_cbor(&req) {
                let Some((target_header, auth)) = build_simplex_header_and_auth(
                    state,
                    archive,
                    height,
                    known_lm,
                    wants_omit_pks(&req),
                    true,
                ) else {
                    write_json(
                        stream,
                        503,
                        "Service Unavailable",
                        json!({ "error": "portable CBOR Simplex finality proof unavailable" }),
                    );
                    return;
                };
                let env = qtn_core::light_client::SimplexBeaconProofCbor {
                    version: 1,
                    beacon_kind: "height".into(),
                    target_header,
                    auth,
                };
                match cbor2::to_canonical_vec(&env) {
                    Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
                    Err(e) => write_json(
                        stream,
                        500,
                        "Internal Server Error",
                        json!({"error": e.to_string()}),
                    ),
                }
                return;
            }
            let mut body = finalized_block_json(&info);
            body["beacon_kind"] = json!("height");
            body["beaconKind"] = json!("height");
            body["timestampUnixMs"] = json!(info.simplex_block.timestamp_unix_ms);
            body["fast_beacon_hex"] = json!(hex::encode(*info.simplex_block.block_entropy));
            body["fastBeaconHex"] = json!(hex::encode(*info.simplex_block.block_entropy));
            body["latest_strong_beacon_hex"] =
                json!(hex::encode(*info.simplex_block.latest_strong_beacon));
            body["latestStrongBeaconHex"] =
                json!(hex::encode(*info.simplex_block.latest_strong_beacon));
            body["strong_beacon_round"] = json!(info.simplex_block.latest_strong_beacon_round);
            body["strongBeaconRound"] = json!(info.simplex_block.latest_strong_beacon_round);
            body["randao_reveal_hex"] = json!(hex::encode(*info.simplex_block.randao_reveal));
            body["next_randao_commit_hex"] =
                json!(hex::encode(*info.simplex_block.next_randao_commit));
            if !attach_portable_simplex_proof_fields(&mut body, state, archive, height) {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "portable Simplex finality proof unavailable (historical block pruned)" }),
                );
                return;
            }
            write_json(stream, 200, "OK", body);
        }
        ("GET", p) if p.starts_with("/rpc/tsa/") => {
            let raw_hex = &p["/rpc/tsa/".len()..];
            let digest = match parse_hex_32(raw_hex, "digest") {
                Ok(d) => d,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let state_key = tsa_digest_state_key(&digest);
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            let mut body = serialize_anchored_state_proof_json(&anchored);
            if let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &anchored.proof {
                if let Ok(DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::TimestampAnchor {
                    timestamp_anchor,
                })) = decode_state_db_entry(&state_key, encoded_value.as_slice())
                {
                    if wants_cbor(&req) {
                        let Some((ord, entry, inc_proof)) = extract_tsa_tx_subtree_proof_tuple(
                            state,
                            archive,
                            timestamp_anchor.anchored_height,
                            timestamp_anchor.submitter,
                            &timestamp_anchor.digest,
                        ) else {
                            write_json(
                                stream,
                                503,
                                "Service Unavailable",
                                json!({ "error": "TSA transaction subtree proof unavailable" }),
                            );
                            return;
                        };
                        let Some((target_header, auth)) = build_simplex_header_and_auth(
                            state,
                            archive,
                            timestamp_anchor.anchored_height,
                            known_lm,
                            wants_omit_pks(&req),
                            true,
                        ) else {
                            write_json(
                                stream,
                                503,
                                "Service Unavailable",
                                json!({ "error": "portable CBOR Simplex finality proof unavailable" }),
                            );
                            return;
                        };
                        let env = qtn_core::light_client::SimplexTsaProofCbor {
                            version: 1,
                            digest: timestamp_anchor.digest,
                            submitter: timestamp_anchor.submitter,
                            target_header,
                            tx_ordinal: ord,
                            tx_entry: entry,
                            tx_inclusion_proof: serde_bytes::ByteBuf::from(inc_proof),
                            auth,
                        };
                        match cbor2::to_canonical_vec(&env) {
                            Ok(bytes) => {
                                write_http_response(stream, 200, "OK", "application/cbor", &bytes)
                            }
                            Err(e) => write_json(
                                stream,
                                500,
                                "Internal Server Error",
                                json!({"error": e.to_string()}),
                            ),
                        }
                        return;
                    }
                    body["status"] = json!("anchored");
                    body["digestHex"] = json!(hex::encode(*timestamp_anchor.digest));
                    body["submitter"] = json!(timestamp_anchor.submitter.to_string());
                    body["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
                    body["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
                    body["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
                    body["latestStrongBeaconHex"] =
                        json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
                    if !attach_portable_simplex_proof_fields(
                        &mut body,
                        state,
                        archive,
                        timestamp_anchor.anchored_height,
                    ) || !attach_tsa_tx_subtree_proof_fields(
                        &mut body,
                        state,
                        archive,
                        timestamp_anchor.anchored_height,
                        timestamp_anchor.submitter,
                        &timestamp_anchor.digest,
                    ) {
                        write_json(
                            stream,
                            503,
                            "Service Unavailable",
                            json!({ "error": "portable Simplex finality proof unavailable (historical block pruned)" }),
                        );
                        return;
                    }
                    write_json(stream, 200, "OK", body);
                    return;
                }
            }
            write_json(stream, 404, "Not Found", body);
        }
        ("GET", p)
            if p.starts_with("/rpc/timelock/utc/") || p.starts_with("/rpc/timelock/") =>
        {
            let raw_secs = p
                .strip_prefix("/rpc/timelock/utc/")
                .or_else(|| p.strip_prefix("/rpc/timelock/"))
                .unwrap_or("");
            let Ok(unlock_unix_secs) = raw_secs.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "unlock_unix_secs must be an unsigned integer" }),
                );
                return;
            };
            let state_key = timelock_utc_state_key(unlock_unix_secs);
            // `B23`: Distinguish archive outage (HTTP 503) from authenticated non-inclusion (425 / 404)!
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            if let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &anchored.proof {
                if let Ok(DecodedStateEntry::BeaconEntry(
                    BeaconNamespaceEntry::PublicTimelockKey { timelock_key },
                )) = decode_state_db_entry(&state_key, encoded_value.as_slice())
                {
                    if parse_query_str(&req.query, "format") == Some("cbor") {
                        write_http_response_with_cache(
                            stream,
                            200,
                            "OK",
                            "application/cbor",
                            Some("public, max-age=31536000, immutable"),
                            &timelock_key.packed_sk_cbor,
                        );
                        return;
                    }
                    let mut body = serialize_anchored_state_proof_json(&anchored);
                    body["status"] = json!("unlocked");
                    body["unlock_unix_secs"] = json!(unlock_unix_secs);
                    body["extracted_height"] = json!(timelock_key.resolved_height);
                    body["extracted_timestamp_unix_ms"] =
                        json!(timelock_key.resolved_timestamp_unix_ms);
                    body["mpk_digest_hex"] = json!(hex::encode(*timelock_key.mpk_digest));
                    body["packed_sk_bytes"] = json!(timelock_key.packed_sk_cbor.len());
                    body["packed_sk_cbor_hex"] =
                        json!(hex::encode(&timelock_key.packed_sk_cbor));
                    let bytes = serde_json::to_vec(&body).unwrap_or_default();
                    // `B18`: Dynamic tip-anchored JSON proof uses short cache (immutable is only for raw CBOR key).
                    write_http_response_with_cache(
                        stream,
                        200,
                        "OK",
                        "application/json",
                        Some("public, max-age=60"),
                        &bytes,
                    );
                    return;
                }
            }
            let summary = state.lock().unwrap().status_summary();
            let bft_secs = summary.last_block_timestamp_ms / 1_000;
            if bft_secs < unlock_unix_secs {
                let retry = (unlock_unix_secs - bft_secs).to_string();
                let bytes = serde_json::to_vec(&json!({
                    "status": "locked",
                    "unlock_unix_secs": unlock_unix_secs,
                    "finalized_height": summary.height,
                    "bft_timestamp_unix_ms": summary.last_block_timestamp_ms,
                    "retry_after_secs": unlock_unix_secs - bft_secs,
                }))
                .unwrap_or_default();
                write_http_response_with_headers(
                    stream,
                    425,
                    "Too Early",
                    "application/json",
                    None,
                    Some(&retry),
                    &bytes,
                );
                return;
            }
            write_json(
                stream,
                404,
                "Not Found",
                json!({
                    "status": "awaiting_extraction",
                    "unlock_unix_secs": unlock_unix_secs,
                    "finalized_height": summary.height,
                    "bft_timestamp_unix_ms": summary.last_block_timestamp_ms,
                }),
            );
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
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(state_key, tx))
            else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "storage proof engine unavailable" }),
                );
                return;
            };
            write_state_proof(stream, &req, state, archive, &anchored, |_| {});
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
            let Some(anchored) =
                query_archive_blocking(archive, |tx| ArchiveRequest::ProveBlockMmb(leaf_idx, tx))
            else {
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
                serialize_anchored_mmb_proof_json(&anchored),
            );
        }
        ("GET", p) if p.starts_with("/rpc/mtc/") || p.starts_with("/mtc/") => {
            let rest = p
                .strip_prefix("/rpc/mtc/")
                .or_else(|| p.strip_prefix("/mtc/"))
                .unwrap_or("");
            let Some((track_slug, tail)) = rest.split_once('/') else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "expected /mtc/{track}/{log_no}/{resource}" }),
                );
                return;
            };
            let track = match track_slug {
                "track-a" => MtcCaTrack::TrackAPublicWebPki,
                "track-b" => MtcCaTrack::TrackBSovereignAgent,
                _ => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("unknown MTC track '{track_slug}'") }),
                    );
                    return;
                }
            };
            let Some((log_str, subpath)) = tail.split_once('/') else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "expected /mtc/{track}/{log_no}/{resource}" }),
                );
                return;
            };
            let Ok(log_number) = log_str.parse::<u16>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid MTC log_number" }),
                );
                return;
            };
            let subpath_owned = if subpath == "checkpoint" && wants_cbor(&req) {
                "checkpoint?format=cbor".to_owned()
            } else if req.query.is_empty() {
                subpath.to_string()
            } else {
                format!("{subpath}?{}", req.query)
            };
            let now_unix = unix_now_secs();
            let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::ServeMtcTlog {
                track,
                log_number,
                subpath: subpath_owned,
                now_unix,
                reply: tx,
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "MTC tiled log store unavailable" }),
                );
                return;
            };
            match res {
                Ok((ct, is_immutable, bytes)) => {
                    let cc = if is_immutable {
                        "public, max-age=31536000, immutable"
                    } else {
                        "no-store"
                    };
                    write_http_response_with_cache(stream, 200, "OK", ct, Some(cc), &bytes);
                }
                Err(e) => {
                    let (code, reason) = if e.starts_with("INVALID_C2SP_")
                        || e.starts_with("MALFORMED_")
                        || e.starts_with("UNKNOWN_C2SP_")
                    {
                        (400, "Bad Request")
                    } else {
                        (404, "Not Found")
                    };
                    write_json(stream, code, reason, json!({ "error": e }));
                }
            }
        }
        ("POST", p) if p.starts_with("/rpc/mtc/") && p.ends_with("/publish-checkpoint") => {
            // Multi-host MTC checkpoint + landmark durable publishing endpoint (`R2-MT-03`):
            let track_slug = &p["/rpc/mtc/".len()..p.len() - "/publish-checkpoint".len()];
            let track = match track_slug {
                "track-a" => MtcCaTrack::TrackAPublicWebPki,
                "track-b" => MtcCaTrack::TrackBSovereignAgent,
                _ => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("unknown MTC track '{track_slug}'") }),
                    );
                    return;
                }
            };
            let cp: qtn_core::mtc_plants::tiled_log::MtcCheckpoint =
                match cbor2::from_slice(&req.body) {
                    Ok(c) => c,
                    Err(e) => {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("invalid CBOR MtcCheckpoint: {e}") }),
                        );
                        return;
                    }
                };
            let allocate_landmark = req
                .query
                .split('&')
                .any(|kv| kv.eq_ignore_ascii_case("landmark=1") || kv.eq_ignore_ascii_case("landmark=true"));
            let now_unix = unix_now_secs().max(1);
            let Some(res) = query_archive_blocking(archive, |tx| ArchiveRequest::PublishMtcCheckpoint {
                track,
                checkpoint: cp,
                allocate_landmark,
                now_unix,
                reply: tx,
            }) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "MTC tiled log store unavailable" }),
                );
                return;
            };
            match res {
                Ok(lm_opt) => {
                    write_json(
                        stream,
                        200,
                        "OK",
                        json!({
                            "published": true,
                            "track": track.slug(),
                            "landmarkAllocated": lm_opt.is_some(),
                            "landmarkNumber": lm_opt.as_ref().map(|r| r.landmark_number),
                            "landmarkTreeSize": lm_opt.as_ref().map(|r| r.tree_size),
                        }),
                    );
                }
                Err(e) => {
                    write_json(stream, 422, "Unprocessable Entity", json!({ "error": e }));
                }
            }
        }
        ("GET", p) if p.starts_with("/rpc/mmb/ct/") && p.ends_with("/proof") => {
            let idx_str = &p["/rpc/mmb/ct/".len()..p.len() - "/proof".len()];
            let Ok(leaf_idx) = idx_str.parse::<u64>() else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid MTC leaf_idx" }),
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
            if inactive_peaks > 0 {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({
                        "error": "inactive_peaks > 0 is not supported on dual-track MtcTiledLogStore"
                    }),
                );
                return;
            }
            let track = match parse_query_str(&req.query, "track") {
                None | Some("track-a") => MtcCaTrack::TrackAPublicWebPki,
                Some("track-b") => MtcCaTrack::TrackBSovereignAgent,
                Some(other) => {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": format!("unknown MTC track '{other}'") }),
                    );
                    return;
                }
            };
            let Some(anchored) = query_archive_blocking(archive, |tx| {
                ArchiveRequest::ProveMtcLog(track, leaf_idx, tx)
            }) else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("MTC leaf {leaf_idx} proof not found") }),
                );
                return;
            };
            write_json(
                stream,
                200,
                "OK",
                serialize_anchored_mtc_proof_json(&anchored),
            );
        }
        ("GET", p)
            if (p.starts_with("/rpc/tx/") || p.starts_with("/chain/tx/"))
                && p.ends_with("/proof") =>
        {
            let inner = p
                .strip_prefix("/rpc/tx/")
                .or_else(|| p.strip_prefix("/chain/tx/"))
                .and_then(|s| s.strip_suffix("/proof"))
                .unwrap_or("");
            let Some((h_str, ord_str)) = inner.split_once('/') else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "expected /rpc/tx/{height}/{ordinal}/proof" }),
                );
                return;
            };
            let (Ok(height), Ok(ordinal)) = (h_str.parse::<u64>(), ord_str.parse::<usize>()) else {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "invalid height or ordinal" }),
                );
                return;
            };
            let known_lm = match parse_query_u64(&req.query, "known_landmark") {
                Ok(v) => v,
                Err(e) => {
                    write_json(stream, 400, "Bad Request", json!({ "error": e }));
                    return;
                }
            };
            let in_memory = state.lock().unwrap().finalized_info_at(height);
            let info = in_memory
                .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
            let Some(info) = info else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("finalized block #{height} not found") }),
                );
                return;
            };
            let canon_txs: Vec<qtn_core::block::CanonicalTxEntry> =
                if !info.simplex_block.canonical_txs.is_empty() {
                    info.simplex_block.canonical_txs.clone()
                } else {
                    info.simplex_block
                        .txs
                        .iter()
                        .map(|t| t.split_witness().0)
                        .collect()
                };
            let Some(tx_entry) = canon_txs.get(ordinal).cloned() else {
                write_json(
                    stream,
                    404,
                    "Not Found",
                    json!({ "error": format!("tx ordinal {ordinal} out of range (tx_count={})", canon_txs.len()) }),
                );
                return;
            };
            let tx_ids: Vec<[u8; 32]> = canon_txs.iter().map(|c| c.tx_id()).collect();
            let Ok(inc_proof) = qtn_core::block::build_tx_inclusion_proof(&tx_ids, ordinal) else {
                write_json(
                    stream,
                    500,
                    "Internal Server Error",
                    json!({ "error": "failed to build tx inclusion proof" }),
                );
                return;
            };
            let Some((target_header, auth)) = build_simplex_header_and_auth(
                state,
                archive,
                height,
                known_lm,
                wants_omit_pks(&req),
                true,
            ) else {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    json!({ "error": "Simplex finality proof unavailable" }),
                );
                return;
            };
            let env = qtn_core::light_client::SimplexTxProofCbor {
                version: 1,
                target_header,
                tx_ordinal: ordinal as u32,
                tx_entry: tx_entry.clone(),
                tx_inclusion_proof: serde_bytes::ByteBuf::from(inc_proof.clone()),
                auth,
            };
            let Ok(cbor_bytes) = cbor2::to_canonical_vec(&env) else {
                write_json(
                    stream,
                    500,
                    "Internal Server Error",
                    json!({ "error": "encode SimplexTxProofCbor failed" }),
                );
                return;
            };
            if wants_cbor(&req) {
                write_http_response(stream, 200, "OK", "application/cbor", &cbor_bytes);
            } else {
                write_json(
                    stream,
                    200,
                    "OK",
                    json!({
                        "height": height,
                        "tx_ordinal": ordinal,
                        "tx_id_hex": hex::encode(tx_entry.tx_id()),
                        "sender": tx_entry.sender.to_string(),
                        "tx_inclusion_proof_hex": hex::encode(inc_proof),
                        "tx_proof_cbor_hex": hex::encode(cbor_bytes),
                    }),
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
            // Recent blocks come from memory, older finalized ones from BlockArchive.
            let in_memory = state.lock().unwrap().finalized_info_at(height);
            let info = in_memory
                .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(height, tx)));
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
        ("POST", "/rpc/threshold/order") => {
            let res = qtn_zk::threshold::decode::<qtn_core::threshold::GatewayOrder>(
                &req.body,
                MAX_TX_CBOR_BYTES,
            )
            .and_then(|order| QtnConsensusState::submit_gateway_order(state, order));
            match res {
                Ok(added) => write_json(
                    stream,
                    202,
                    "Accepted",
                    json!({"accepted":true,"deduplicated":!added}),
                ),
                Err(e) => write_json(stream, 400, "Bad Request", json!({"error":e})),
            }
        }
        ("POST", "/rpc/threshold") => {
            let res = qtn_zk::threshold::decode::<qtn_core::threshold::Command>(
                &req.body,
                MAX_TX_CBOR_BYTES,
            )
            .and_then(|cmd| QtnConsensusState::submit_threshold(state, cmd));
            match res {
                Ok(added) => write_json(
                    stream,
                    202,
                    "Accepted",
                    json!({"accepted":true,"deduplicated":!added}),
                ),
                Err(e) => write_json(stream, 400, "Bad Request", json!({"error":e})),
            }
        }
        ("POST", "/rpc/threshold/head") => {
            if req.body.len() != 64 {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({"error":"expected 64 bytes"}),
                );
                return;
            }
            let report = state.lock().unwrap().head_report(
                req.body[..32].try_into().unwrap(),
                req.body[32..].try_into().unwrap(),
            );
            match report.and_then(|v| cbor2::to_canonical_vec(&v).map_err(|e| e.to_string())) {
                Ok(bytes) => write_http_response(stream, 200, "OK", "application/cbor", &bytes),
                Err(e) => write_json(stream, 503, "Unavailable", json!({"error":e})),
            }
        }
        ("POST", "/rpc/tx/batch" | "/chain/tx/batch") => {
            let txs: Vec<SignedPasskeyTx> = if req
                .content_type
                .to_ascii_lowercase()
                .contains("application/cbor")
            {
                match cbor2::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("invalid CBOR Vec<SignedPasskeyTx>: {e}") }),
                        );
                        return;
                    }
                }
            } else {
                let parsed_json: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("expected application/cbor or JSON {{txs_cbor_hex}}: {e}") }),
                        );
                        return;
                    }
                };
                let Some(arr) = parsed_json
                    .get("txs_cbor_hex")
                    .and_then(serde_json::Value::as_array)
                    .or_else(|| parsed_json.as_array())
                else {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({ "error": "expected JSON {txs_cbor_hex: [...]}" }),
                    );
                    return;
                };
                if arr.len() > crate::consensus_node::MAX_MICRO_BATCH_TXS {
                    write_json(
                        stream,
                        413,
                        "Payload Too Large",
                        json!({
                            "error": format!(
                                "tx batch count {} exceeds MAX_MICRO_BATCH_TXS ({})",
                                arr.len(),
                                crate::consensus_node::MAX_MICRO_BATCH_TXS
                            )
                        }),
                    );
                    return;
                }
                let mut decoded = Vec::with_capacity(arr.len());
                for (i, item) in arr.iter().enumerate() {
                    let Some(h) = item.as_str() else {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("txs_cbor_hex[{i}] must be a hex string") }),
                        );
                        return;
                    };
                    let Ok(raw) = hex::decode(h.trim()) else {
                        write_json(
                            stream,
                            400,
                            "Bad Request",
                            json!({ "error": format!("txs_cbor_hex[{i}] invalid hex") }),
                        );
                        return;
                    };
                    if raw.len() > MAX_TX_CBOR_BYTES {
                        write_json(
                            stream,
                            413,
                            "Payload Too Large",
                            json!({ "error": format!("tx[{i}] exceeds 1 MiB") }),
                        );
                        return;
                    }
                    match cbor2::from_slice::<SignedPasskeyTx>(&raw) {
                        Ok(tx) => decoded.push(tx),
                        Err(e) => {
                            write_json(
                                stream,
                                400,
                                "Bad Request",
                                json!({ "error": format!("tx[{i}] invalid CBOR: {e}") }),
                            );
                            return;
                        }
                    }
                }
                decoded
            };

            if txs.is_empty() {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": "tx batch must not be empty" }),
                );
                return;
            }
            if txs.len() > crate::consensus_node::MAX_MICRO_BATCH_TXS {
                write_json(
                    stream,
                    413,
                    "Payload Too Large",
                    json!({
                        "error": format!(
                            "tx batch count {} exceeds MAX_MICRO_BATCH_TXS ({})",
                            txs.len(),
                            crate::consensus_node::MAX_MICRO_BATCH_TXS
                        )
                    }),
                );
                return;
            }

            // Parallel Rayon signature verification completely OUTSIDE `Mutex<QtnConsensusState>`!
            let auth_snap = auth_handle.read().unwrap().clone();
            let verifications = auth_snap.preverify_tx_batch_parallel(&txs);

            let mut accepted_count = 0usize;
            let mut deduplicated_count = 0usize;
            let mut rejected_count = 0usize;
            let mut results = Vec::with_capacity(txs.len());
            {
                let mut st = state.lock().unwrap();
                for (tx, ver) in txs.into_iter().zip(verifications.into_iter()) {
                    let tx_id_hex = hex::encode(tx.signing_digest());
                    let result = ver
                        .map_err(|e| format!("PASSKEY_AUTH_REJECTED: {e}"))
                        .and_then(|_| st.try_submit_tx(tx).map_err(str::to_owned));
                    match result {
                        Ok(inserted) => {
                            accepted_count += 1;
                            if !inserted {
                                deduplicated_count += 1;
                            }
                            results.push(json!({
                                "accepted": true,
                                "deduplicated": !inserted,
                                "tx_digest_hex": tx_id_hex,
                            }));
                        }
                        Err(e) => {
                            rejected_count += 1;
                            results.push(json!({
                                "accepted": false,
                                "tx_digest_hex": tx_id_hex,
                                "error": e,
                            }));
                        }
                    }
                }
            }
            let status_code = if accepted_count > 0 { 202 } else { 400 };
            let reason = if accepted_count > 0 {
                "Accepted"
            } else {
                "Bad Request"
            };
            write_json(
                stream,
                status_code,
                reason,
                json!({
                    "accepted_count": accepted_count,
                    "deduplicated_count": deduplicated_count,
                    "rejected_count": rejected_count,
                    "results": results,
                }),
            );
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

            if raw_cbor.len() > MAX_TX_CBOR_BYTES {
                write_json(
                    stream,
                    413,
                    "Payload Too Large",
                    json!({"error":"transaction exceeds 1 MiB"}),
                );
                return;
            }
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

            // Verify ML-DSA-65 / ES256 / PoP / dACME completely OUTSIDE `Mutex<QtnConsensusState>`!
            let auth_snap = auth_handle.read().unwrap().clone();
            if let Err(e) = auth_snap.verify_mempool_tx_admission(&tx) {
                write_json(
                    stream,
                    400,
                    "Bad Request",
                    json!({ "error": format!("PASSKEY_AUTH_REJECTED: {e}") }),
                );
                return;
            }
            let digest_hex = hex::encode(tx.signing_digest());
            let submission = state.lock().unwrap().try_submit_tx(tx);
            let inserted = match submission {
                Ok(inserted) => inserted,
                Err(e) => {
                    write_json(stream, 503, "Service Unavailable", json!({ "error": e }));
                    return;
                }
            };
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
    use crate::consensus_node::{
        spawn_qmdb_committer, verify_finalization, FinalizedSimplexEntry, QtnGenesisTemplate,
        QtnSimplexBlock,
    };
    use crate::gateway_edge::{forward_http_once, spawn_gateway_edge_server, GatewayEdgeConfig};
    use crate::mldsa_scheme::{
        default_simplex_namespace, MlDsa65Certificate, MlDsa65PrivateKey, MlDsa65SimplexScheme,
    };
    use crate::storage_engine::{AnchoredMtcInclusionProof, CommitAnchor, QtnStorageEngine};
    use commonware_codec::{Decode, Encode};
    use commonware_consensus::{
        simplex::types::{Proposal, Subject as SimplexSubject},
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{
        certificate::Scheme as _, sha256::Digest as Sha256Digest, Signer as _,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
    use commonware_utils::{iter::NonEmpty, ordered::Set, TryCollect};
    use qtn_core::{
        chain_kernel::{derive_account_id, CosePasskeyAlg, PasskeyCredential, MICRO_QTN},
        mtc_plants::{
            encode_mtc_serial, CertLifecycleStatus, CtCertRecord, MtcLogEntry,
            TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
        },
        system_ops::SystemOp,
    };
    use serde_bytes::{ByteArray, ByteBuf};
    use std::collections::BTreeMap;

    fn sign_single_cert(
        scheme: &MlDsa65SimplexScheme,
        block: &QtnSimplexBlock,
        digest: Sha256Digest,
    ) -> MlDsa65Certificate {
        let round = Round::new(Epoch::new(block.epoch), View::new(block.view));
        let proposal = Proposal::new(round, View::new(block.parent_view), digest);
        let vote = scheme
            .sign::<Sha256Digest>(SimplexSubject::Finalize {
                proposal: &proposal,
            })
            .unwrap();
        scheme
            .assemble(NonEmpty::new(vote, std::iter::empty()), &Sequential)
            .unwrap()
    }

    #[test]
    fn validator_rpc_falls_back_to_verified_stark_across_epochs_without_cut() {
        use crate::consensus_node::FinalizedBlockInfo;
        use commonware_consensus::simplex::types::Context;
        use commonware_utils::channel::fallible::OneshotExt as _;
        use futures::StreamExt;
        use qtn_core::block::L1LandmarkAuthProof;
        use qtn_core::light_client::{
            test_stark_landmark, SimplexProofAuthCbor, SimplexVerifierTrust,
        };

        let sk = MlDsa65PrivateKey::from_seed_bytes([0x67; 32]);
        let pk = sk.public_key();
        let participants = [pk.clone()].into_iter().try_collect().unwrap();
        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk).unwrap();
        let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        let template = QtnGenesisTemplate::deterministic(
            "epoch-rpc",
            0x3134,
            1_750_000_000_000,
            BTreeMap::from([(pk.clone(), account)]),
        );
        let context = Context {
            round: Round::new(Epoch::new(1), View::new(1)),
            parent: (View::new(0), template.genesis_digest()),
            leader: pk,
        };
        let mut st = QtnConsensusState::new(template, scheme.clone());
        let pending = st
            .prepare_proposal_with_timestamp(&context, Some(1_750_000_002_000), false)
            .unwrap();
        let (digest, block, _) = st.finish_proposal(&context, pending, None).unwrap();
        let cert = sign_single_cert(&scheme, &block, digest);
        let target = block.effective_simplex_header();
        let (stark, pin) = test_stark_landmark(&target);
        let mut old_qc = stark.clone();
        old_qc.auth = L1LandmarkAuthProof::QuorumCert {
            certified_epoch: 1,
            certified_view: 1,
            certified_parent_view: 0,
            certified_digest: target.simplex_digest().into(),
            ancestry_proof: None,
            signatures: crate::consensus_node::extract_cert_signatures(&cert).unwrap(),
        };
        let info = FinalizedBlockInfo {
            digest,
            certified_digest: digest,
            simplex_block: block,
            tx_count: 0,
            certificate_signers: 1,
            encoded_certificate: cert.encode().to_vec(),
        };
        st.set_validator_epoch(2);
        let state = Arc::new(Mutex::new(st));
        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let worker = std::thread::spawn(move || {
            for lm in [stark.clone(), stark, old_qc] {
                let mut next = || futures::executor::block_on(rx.next()).unwrap();
                let ArchiveRequest::Info(1, reply) = next() else {
                    panic!("expected target lookup")
                };
                reply.send_lossy(Some(info.clone()));
                let ArchiveRequest::ResolveLandmarkAuth {
                    target_height: 1,
                    reply,
                    ..
                } = next()
                else {
                    panic!("expected landmark lookup")
                };
                reply.send_lossy(Some((lm, vec![], None)));
                let ArchiveRequest::LatestSelfCertifiedCut {
                    min_after_height: 1,
                    epoch: 2,
                    reply,
                } = next()
                else {
                    panic!("expected active epoch cut")
                };
                reply.send_lossy(None);
            }
        });
        let build = || build_simplex_header_and_auth(&state, Some(&tx), 1, None, false, false);
        let (header, auth) = build().unwrap();
        assert_eq!(header, target);
        assert!(matches!(auth, SimplexProofAuthCbor::Stark { .. }));
        let trust = SimplexVerifierTrust {
            pinned_wots_validator_root: Some(&pin),
            ..Default::default()
        };
        assert_eq!(auth.verify_header(&header, &trust).unwrap(), (1, pin, true));
        let mut legacy_json = json!({});
        assert!(
            !attach_portable_simplex_proof_fields(&mut legacy_json, &state, Some(&tx), 1),
            "legacy JSON beacon/TSA endpoints must fail closed rather than emit simplex-stark"
        );
        assert!(legacy_json.get("proofFormat").is_none());
        assert!(
            build().is_none(),
            "old QC must not be paired with the new roster"
        );
        worker.join().unwrap();
    }

    #[test]
    fn validator_rpc_serves_verifiable_state_and_mmb_proofs() {
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x55; 32]);
        let pk = sk.public_key();
        let participants: Set<MlDsa65PublicKey> = [pk.clone()].into_iter().try_collect().unwrap();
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

        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk).unwrap();
        let verifier_scheme = scheme.clone();
        let state = Arc::new(Mutex::new(QtnConsensusState::new(
            template.clone(),
            scheme.clone(),
        )));
        let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();

        let rpc = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&state),
            pk.clone(),
            Some(archive_tx.clone()),
        )
        .unwrap();
        let rpc_addr = rpc.local_addr.to_string();

        // Also attach a stateless gateway edge in front of the validator to test proof proxy routes!
        let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://edge.rpc-test.qtn".into(),
            upstream_validators: vec![rpc_addr.clone()],
            acme_upstream: None,
            upstream_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let gw_addr = gw.local_addr.to_string();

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

            // Commit Block #1 (with CT cert record) and Block #2 (empty) using real speculative
            // QtnStorageEngine commitments AND real ML-DSA-65 finality certificates!
            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let track_a = MtcCaTrack::TrackAPublicWebPki;
            let mtc_entry = MtcLogEntry::new_tbs_cert(
                (TbsCertLogEntryParams {
                    issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                    track: track_a,
                    not_before_unix: 1_750_000_000,
                    not_after_unix: 1_750_600_000,
                    common_name: "rpc-proof.qtn.network".into(),
                    dns_sans: vec!["rpc-proof.qtn.network".into()],
                    ip_sans: vec![],
                    uri_sans: vec![],
                    email_sans: vec![],
                    spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                    spki_sha256: [0x77; 32],
                    subject_key_id: None,
                    authority_key_id: None,
                    aia_ca_issuers_url: None,
                })
                .encode_entry()
                .unwrap(),
            );
            let mtc_entry_bytes = mtc_entry.encode().unwrap();
            let serial = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
            let smt_key = qtn_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                &ica_ski,
                QTN_DEFAULT_PEN,
                &serial,
            );
            let ct_rec = CtCertRecord {
                serial_bytes: serial.clone().into(),
                subject_dn: "CN=rpc-proof.qtn.network".into(),
                spki_sha256: ByteArray::new([0x77; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 1 + (1_750_600_000 - 1_750_000_000 + 1) / 2,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let sys_ops = vec![SystemOp::AppendMtcLogEntry {
                track: track_a,
                expected_log_number: 1,
                expected_index: 0,
                entry_tls: ByteBuf::from(mtc_entry_bytes.clone()),
                record_key: ByteArray::new(smt_key),
                height: 1,
                record: ct_rec.clone(),
                owner: val_acct,
            }];
            let prep1 = chain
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
            let (tx_p1, rx_p1) = commonware_utils::channel::oneshot::channel();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativePrepare {
                    parent_digest: genesis_digest.as_ref().try_into().unwrap(),
                    height: 1,
                    delta: Box::new(prep1.state_delta().clone()),
                    reply: tx_p1,
                })
                .unwrap();
            let (tok1, c1) = rx_p1.await.unwrap().unwrap();
            let (blk1, delta1) = chain
                .finalize_prepared_simplex_block(prep1, Some(c1))
                .unwrap();
            let (canonical_sys_ops, canonical_txs, witnesses) = blk1.split_canonical_body();
            let mut header = blk1.to_standalone_simplex_header(
                chain.latest_strong_beacon,
                chain.latest_strong_beacon_round,
                None,
            );
            header.epoch = 0;
            header.parent_digest = ByteArray::new(genesis_digest.as_ref().try_into().unwrap());
            let sblock1 = QtnSimplexBlock {
                epoch: 0,
                view: 1,
                parent_view: 0,
                parent_digest: ByteArray::new(genesis_digest.as_ref().try_into().unwrap()),
                proposer_pk: ByteArray::new(*pk.as_array()),
                proposer_account: val_acct,
                height: 1,
                timestamp_unix_ms: 1_750_000_002_000,
                block_entropy: ByteArray::new(blk1.block_entropy),
                system_ops: vec![],
                txs: vec![],
                expected_block_state_root: ByteArray::new(blk1.block_state_root),
                expected_header_hash: ByteArray::new(blk1.header_hash()),
                randao_reveal: blk1.pos_seal.randao_reveal,
                next_randao_commit: blk1.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                latest_strong_beacon_round: chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
                chain_id: chain.chain_id.clone(),
                header: Some(header),
                canonical_sys_ops,
                canonical_txs,
                detached_witnesses: Some(witnesses),
            };
            let sdigest1 = sblock1.digest();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativeRegister {
                    prep_token: tok1,
                    simplex_digest: sdigest1.as_ref().try_into().unwrap(),
                    header_hash: blk1.header_hash(),
                })
                .unwrap();
            let cert1 = sign_single_cert(&scheme, &sblock1, sdigest1);
            let entry1 = FinalizedSimplexEntry {
                epoch: 0,
                view: 1,
                height: 1,
                digest: sdigest1,
                certified_digest: sdigest1,
                simplex_block: sblock1,
                ledger_block: blk1.clone(),
                encoded_certificate: cert1.encode().to_vec(),
                certificate: cert1,
            };
            archive_tx
                .unbounded_send(ArchiveRequest::Commit(Box::new(entry1), Box::new(delta1)))
                .unwrap();

            // Block #2 commits Block #1's header_hash into Block #2's `block_mmb_root`!
            let prep2 = chain
                .prepare_simplex_block(
                    val_acct,
                    2,
                    1_750_000_004_000,
                    2,
                    [0x34; 32],
                    vec![],
                    vec![],
                )
                .unwrap();
            let (tx_p2, rx_p2) = commonware_utils::channel::oneshot::channel();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativePrepare {
                    parent_digest: sdigest1.as_ref().try_into().unwrap(),
                    height: 2,
                    delta: Box::new(prep2.state_delta().clone()),
                    reply: tx_p2,
                })
                .unwrap();
            let (tok2, c2) = rx_p2.await.unwrap().unwrap();
            let (blk2, delta2) = chain
                .finalize_prepared_simplex_block(prep2, Some(c2))
                .unwrap();
            let (canonical_sys_ops, canonical_txs, witnesses) = blk2.split_canonical_body();
            let mut header = blk2.to_standalone_simplex_header(
                chain.latest_strong_beacon,
                chain.latest_strong_beacon_round,
                None,
            );
            header.epoch = 0;
            header.parent_digest = ByteArray::new(sdigest1.as_ref().try_into().unwrap());
            let sblock2 = QtnSimplexBlock {
                epoch: 0,
                view: 2,
                parent_view: 1,
                parent_digest: ByteArray::new(sdigest1.as_ref().try_into().unwrap()),
                proposer_pk: ByteArray::new(*pk.as_array()),
                proposer_account: val_acct,
                height: 2,
                timestamp_unix_ms: 1_750_000_004_000,
                block_entropy: ByteArray::new(blk2.block_entropy),
                system_ops: vec![],
                txs: vec![],
                expected_block_state_root: ByteArray::new(blk2.block_state_root),
                expected_header_hash: ByteArray::new(blk2.header_hash()),
                randao_reveal: blk2.pos_seal.randao_reveal,
                next_randao_commit: blk2.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                latest_strong_beacon_round: chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
                chain_id: chain.chain_id.clone(),
                header: Some(header),
                canonical_sys_ops,
                canonical_txs,
                detached_witnesses: Some(witnesses),
            };
            let sdigest2 = sblock2.digest();
            archive_tx
                .unbounded_send(ArchiveRequest::SpeculativeRegister {
                    prep_token: tok2,
                    simplex_digest: sdigest2.as_ref().try_into().unwrap(),
                    header_hash: blk2.header_hash(),
                })
                .unwrap();
            let cert2 = sign_single_cert(&scheme, &sblock2, sdigest2);
            let entry2 = FinalizedSimplexEntry {
                epoch: 0,
                view: 2,
                height: 2,
                digest: sdigest2,
                certified_digest: sdigest2,
                simplex_block: sblock2,
                ledger_block: blk2.clone(),
                encoded_certificate: cert2.encode().to_vec(),
                certificate: cert2,
            };
            archive_tx
                .unbounded_send(ArchiveRequest::Commit(Box::new(entry2), Box::new(delta2)))
                .unwrap();

            // Query RPC proofs from a blocking thread (`query_archive_blocking` requires non-async thread).
            let addr_clone = rpc_addr.clone();
            let gw_clone = gw_addr.clone();
            let sdigest1_bytes: [u8; 32] = sdigest1.as_ref().try_into().unwrap();
            let expected_entry_bytes = mtc_entry_bytes.clone();
            let res = std::thread::spawn(move || {
                for _ in 0..80 {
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
                    if v["last_storage_commit"]["height"].as_u64() == Some(2) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }

                let assert_certified_bundle = |v: &serde_json::Value| {
                    assert_eq!(v["proof_format"], "qmdb-current-v8");
                    assert_eq!(v["anchor_height"], 2);
                    let sb_bytes =
                        hex::decode(v["simplex_block_cbor_hex"].as_str().unwrap()).unwrap();
                    let sb: QtnSimplexBlock = cbor2::from_slice(&sb_bytes).unwrap();
                    let cert_bytes = hex::decode(v["certificate_hex"].as_str().unwrap()).unwrap();
                    let cert = MlDsa65Certificate::decode_cfg(cert_bytes, &1usize).unwrap();
                    assert!(
                        verify_finalization(&verifier_scheme, &sb, sb.digest(), &cert),
                        "attached ML-DSA-65 finality certificate must verify Simplex block"
                    );
                    assert_eq!(
                        v["block_summary"]["header_hash_hex"].as_str().unwrap(),
                        hex::encode(*sb.expected_header_hash),
                        "block_summary header_hash must match certified Simplex block"
                    );
                };

                // 1. Self-verifying Account inclusion proof:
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
                assert_certified_bundle(&v);
                let env = qtn_core::light_client::SimplexStateProofCbor::from_json(&v).unwrap();
                let pin = qtn_core::light_client::compute_simplex_validator_set_digest(&[*pk.as_array()]);
                let trust = qtn_core::light_client::SimplexVerifierTrust {
                    pinned_validator_set_digest: Some(&pin),
                    ..Default::default()
                };
                let account_bytes = QtnVerifiableStateProof::verify_portable(
                    &env, &acct_state_key(&val_acct), &trust,
                ).unwrap().unwrap();
                assert_eq!(decode_acct_value(&val_acct, &account_bytes).unwrap().account_id, val_acct);
                assert_eq!(v["kind"], "inclusion");
                assert_eq!(v["exists"], true);
                assert_eq!(
                    v["state_root_hex"], v["block_summary"]["state_root_hex"],
                    "proved state_root must match certified block header state_root"
                );
                let root_bytes: [u8; 32] = hex::decode(v["state_root_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let root_digest = Sha256Digest::from(root_bytes);
                let proof: QtnVerifiableStateProof = cbor2::from_slice(
                    &hex::decode(v["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let key_bytes: [u8; 32] = hex::decode(v["state_key_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                assert!(proof.verify(&key_bytes, &root_digest).unwrap().is_some());

                // 2. Certificate active inclusion proof (via stateless gateway!) + never-issued exclusion proof:
                let (code, _, _, body) = forward_http_once(
                    &gw_clone,
                    "GET",
                    &format!("/chain/cert/{}/proof", hex::encode(smt_key)),
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let cv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_certified_bundle(&cv);
                assert_eq!(cv["status"], "active");
                assert_eq!(cv["subject_dn"], "CN=rpc-proof.qtn.network");

                let (code, _, _, body) = forward_http_once(
                    &gw_clone,
                    "GET",
                    &format!("/chain/state/proof/{}", hex::encode(cert_state_key(&[0xEE; 32]))),
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let ev: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_certified_bundle(&ev);
                assert_eq!(ev["kind"], "exclusion");
                let eproof: QtnVerifiableStateProof = cbor2::from_slice(
                    &hex::decode(ev["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let ekey: [u8; 32] = hex::decode(ev["state_key_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                assert!(eproof.verify(&ekey, &root_digest).unwrap().is_none());

                // 3. BlockMmb proof for historical Block #1 (`leaf_idx = 0`) anchored directly to
                //    certified Block #2's `block_summary.block_mmb_root_hex` (proxied via gateway!):
                let (code, _, _, body) = forward_http_once(
                    &gw_clone,
                    "GET",
                    "/chain/mmb/block/0/proof",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let bv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_certified_bundle(&bv);
                assert_eq!(bv["anchored_to_header_root"], true);
                assert_eq!(
                    bv["block_mmb_root_hex"], bv["block_summary"]["block_mmb_root_hex"],
                    "historical BlockMmb proof must anchor directly to certified head block header"
                );
                let b_root = Sha256Digest::from(
                    <[u8; 32]>::try_from(
                        hex::decode(bv["block_mmb_root_hex"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap(),
                );
                let b_proof = crate::storage_engine::L1HeaderInclusionProof {
                    tree_size: bv["tree_size"].as_u64().unwrap(),
                    leaf_idx: 0,
                    proof_bytes: serde_bytes::ByteBuf::from(
                        hex::decode(bv["proof_hex"].as_str().unwrap()).unwrap(),
                    ),
                };
                assert!(QtnStorageEngine::<cw_tokio::Context>::verify_mmb_inclusion(
                    &b_proof,
                    0,
                    &sdigest1_bytes,
                    &b_root
                ));

                // 4. Dual-Track MtcTiledLogStore RFC 9162 subtree inclusion proof anchored to
                //    certified Block #2 `ct_mmb_root_hex` + C2SP tlog-tiles entry bundle via gateway!
                let (code, _, _, body) = forward_http_once(
                    &gw_clone,
                    "GET",
                    "/chain/mmb/ct/0/proof?track=track-a",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(code, 200);
                let ctv: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_certified_bundle(&ctv);
                assert_eq!(ctv["anchored_to_header_root"], true);
                assert_eq!(ctv["ct_mmb_root_hex"], ctv["block_summary"]["ct_mmb_root_hex"]);
                let ct_root: [u8; 32] = hex::decode(ctv["ct_mmb_root_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let inc_bytes = hex::decode(ctv["inclusion_proof_hex"].as_str().unwrap()).unwrap();
                let reconstructed = AnchoredMtcInclusionProof {
                    anchor: CommitAnchor {
                        height: 2,
                        header_hash: ByteArray::new([0u8; 32]),
                        simplex_digest: ByteArray::new([0u8; 32]),
                        state_root: ByteArray::new([0u8; 32]),
                        block_mmb_leaves: 2,
                        block_mmb_root: ByteArray::new([0u8; 32]),
                        ct_mmb_leaves: 1,
                        ct_mmb_root: ByteArray::new(ct_root),
                    },
                    block_record: None,
                    pen: ctv["pen"].as_u64().unwrap(),
                    track: MtcCaTrack::TrackAPublicWebPki,
                    log_number: ctv["log_number"].as_u64().unwrap() as u16,
                    leaf_idx: ctv["leaf_idx"].as_u64().unwrap(),
                    tree_size: ctv["tree_size"].as_u64().unwrap(),
                    track_root_hash: hex::decode(ctv["track_root_hash_hex"].as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    sibling_track_log_number: ctv["sibling_track_log_number"].as_u64().unwrap() as u16,
                    sibling_track_tree_size: ctv["sibling_track_tree_size"].as_u64().unwrap(),
                    sibling_track_root_hash: hex::decode(
                        ctv["sibling_track_root_hash_hex"].as_str().unwrap(),
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                    historical_generations_digest: hex::decode(
                        ctv["historical_generations_digest_hex"].as_str().unwrap(),
                    )
                    .unwrap()
                    .try_into()
                    .unwrap(),
                    encoded_entry: hex::decode(ctv["encoded_entry_hex"].as_str().unwrap()).unwrap(),
                    inclusion_proof: inc_bytes,
                };
                assert_eq!(reconstructed.encoded_entry, expected_entry_bytes);
                reconstructed.verify_against_ct_root(&ct_root).unwrap();

                // Fetch C2SP tlog-tiles partial entry bundle directly through stateless gateway!
                let (tile_code, _, _, tile_body) = forward_http_once(
                    &gw_clone,
                    "GET",
                    "/mtc/track-a/1/tile/entries/000.p/1",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(tile_code, 200);
                let mut expected_bundle = Vec::with_capacity(2 + expected_entry_bytes.len());
                expected_bundle.extend_from_slice(&(expected_entry_bytes.len() as u16).to_be_bytes());
                expected_bundle.extend_from_slice(&expected_entry_bytes);
                assert_eq!(tile_body, expected_bundle);

                let (bad_code, _, _, _) = forward_http_once(
                    &gw_clone,
                    "GET",
                    "/chain/mmb/ct/0/proof?inactive_peaks=1",
                    "",
                    &[],
                    Duration::from_secs(2),
                )
                .unwrap();
                assert_eq!(
                    bad_code, 400,
                    "inactive_peaks > 0 must be rejected with 400 Bad Request until headers commit it"
                );
            });
            res.join().unwrap();
        });

        gw.shutdown();
        rpc.shutdown();
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    fn http_get_with_accept(host_port: &str, path: &str, accept: &str) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(host_port).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&raw[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let code: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut ct = String::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-type") {
                    ct = v.trim().to_string();
                }
            }
        }
        (code, ct, raw[end + 4..].to_vec())
    }

    #[test]
    fn wave_l1_3_cbor_zero_signature_landmark_beacon_tsa_and_tx_proofs() {
        let sk = MlDsa65PrivateKey::from_seed_bytes([0x66; 32]);
        let pk = sk.public_key();
        let participants: Set<MlDsa65PublicKey> = [pk.clone()].into_iter().try_collect().unwrap();
        let val_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

        let mut template = QtnGenesisTemplate::deterministic(
            "qtn-wave-l1-3-rpc",
            0x3133,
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
                add_liquid_uqtn: 500 * MICRO_QTN,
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

        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sk.clone())
                .unwrap();
        let state = Arc::new(Mutex::new(QtnConsensusState::new(
            template.clone(),
            scheme.clone(),
        )));
        state.lock().unwrap().set_finalized_log_cap(2);
        let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();

        let rpc = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&state),
            pk.clone(),
            Some(archive_tx.clone()),
        )
        .unwrap();
        let rpc_addr = rpc.local_addr.to_string();

        let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://edge.wave3.qtn".into(),
            upstream_validators: vec![rpc_addr.clone()],
            acme_upstream: None,
            upstream_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let gw_addr = gw.local_addr.to_string();

        let tmp_dir = std::env::temp_dir().join(format!(
            "qtn_wave_l1_3_rpc_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let rt_cfg = cw_tokio::Config::default().with_storage_directory(tmp_dir.clone());
        let join_res = cw_tokio::Runner::new(rt_cfg).start(|context| async move {
            use commonware_runtime::Clock as _;
            let store =
                QtnStorageEngine::open_simulation(context.child("store"), "wave3-rpc-val")
                    .await
                    .unwrap();
            spawn_qmdb_committer(
                context.child("committer"),
                store,
                Arc::clone(&state),
                archive_rx,
            );

            let (_, fips_sk) =
                <fips204::ml_dsa_65::KG as fips204::traits::KeyGen>::keygen_from_seed(
                    sk.seed_bytes(),
                );
            let tsa_digest = [0xC3; 32];
            let burn_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
                &template.chain_id,
                val_acct,
                "val-0",
                1,
                qtn_core::chain_kernel::SystemPrimitivePayload::BurnQtnForGas {
                    recipient: val_acct,
                    gas_amount: 8,
                    max_burn_uqtn: 40 * MICRO_QTN,
                },
                Some(&fips_sk),
                None,
            );
            let tsa_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
                &template.chain_id,
                val_acct,
                "val-0",
                2,
                qtn_core::chain_kernel::SystemPrimitivePayload::AnchorTimestampDigest {
                    digest: ByteArray::new(tsa_digest),
                },
                Some(&fips_sk),
                None,
            );

            let mut chain = template
                .instantiate_chain(&template.genesis_snapshot)
                .unwrap();
            let mut parent_digest: [u8; 32] =
                template.genesis_digest().as_ref().try_into().unwrap();
            for h in 1..=32u64 {
                let txs = if h == 11 {
                    vec![burn_tx.clone()]
                } else if h == 12 {
                    vec![tsa_tx.clone()]
                } else {
                    vec![]
                };
                let prepared = chain
                    .prepare_simplex_block(
                        val_acct,
                        h,
                        1_750_000_000_000 + h * 2_000,
                        h,
                        [h as u8; 32],
                        vec![],
                        txs.clone(),
                    )
                    .unwrap();
                let (reply_tx, reply_rx) = commonware_utils::channel::oneshot::channel();
                archive_tx
                    .unbounded_send(ArchiveRequest::SpeculativePrepare {
                        parent_digest,
                        height: h,
                        delta: Box::new(prepared.state_delta().clone()),
                        reply: reply_tx,
                    })
                    .unwrap();
                let (tok, commitments) = reply_rx.await.unwrap().unwrap();
                let (blk, delta) = chain
                    .finalize_prepared_simplex_block(prepared, Some(commitments))
                    .unwrap();
                let (canonical_sys_ops, canonical_txs, detached_witnesses) =
                    blk.split_canonical_body();
                let hdr = qtn_core::block::SimplexHeader {
                    version: qtn_core::block::SIMPLEX_HEADER_VERSION,
                    chain_id: chain.chain_id.clone(),
                    epoch: 0,
                    view: h,
                    parent_view: h - 1,
                    parent_digest: ByteArray::new(parent_digest),
                    proposer_validator_idx: 0,
                    proposer_account: val_acct,
                    height: h,
                    timestamp_unix_ms: blk.timestamp_unix_ms,
                    block_state_root: ByteArray::new(blk.block_state_root),
                    header_hash: ByteArray::new(blk.header_hash()),
                    state_root: ByteArray::new(blk.state_root),
                    parent_header_log_root: ByteArray::new(blk.block_mmb_root),
                    ct_mmb_root: ByteArray::new(blk.ct_mmb_root),
                    tx_subtree_root: ByteArray::new(blk.tx_merkle_root),
                    system_ops_subtree_root: ByteArray::new(blk.system_ops_root),
                    receipts_subtree_root: ByteArray::new(blk.receipts_root),
                    witness_subtree_root: ByteArray::new(detached_witnesses.subtree_root()),
                    tx_count: canonical_txs.len() as u32,
                    system_op_count: canonical_sys_ops.len() as u32,
                    block_entropy: ByteArray::new(blk.block_entropy),
                    randao_reveal: blk.pos_seal.randao_reveal,
                    next_randao_commit: blk.pos_seal.next_randao_commit,
                    latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                    latest_strong_beacon_round: chain.latest_strong_beacon_round,
                    settled_strong_beacon: None,
                };
                let sblock = QtnSimplexBlock {
                    epoch: 0,
                    view: h,
                    parent_view: h - 1,
                    parent_digest: ByteArray::new(parent_digest),
                    proposer_pk: ByteArray::new(*pk.as_array()),
                    proposer_account: val_acct,
                    height: h,
                    timestamp_unix_ms: blk.timestamp_unix_ms,
                    block_entropy: ByteArray::new(blk.block_entropy),
                    system_ops: vec![],
                    txs: vec![],
                    expected_block_state_root: ByteArray::new(blk.block_state_root),
                    expected_header_hash: ByteArray::new(blk.header_hash()),
                    randao_reveal: blk.pos_seal.randao_reveal,
                    next_randao_commit: blk.pos_seal.next_randao_commit,
                    latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                    latest_strong_beacon_round: chain.latest_strong_beacon_round,
                    settled_strong_beacon: None,
                    chain_id: chain.chain_id.clone(),
                    header: Some(hdr),
                    canonical_sys_ops,
                    canonical_txs,
                    detached_witnesses: Some(detached_witnesses),
                };
                let sd = sblock.digest();
                let sd_arr: [u8; 32] = sd.as_ref().try_into().unwrap();
                chain.advance_header_log_with_simplex_digest(&sd_arr).unwrap();
                archive_tx
                    .unbounded_send(ArchiveRequest::SpeculativeRegister {
                        prep_token: tok,
                        simplex_digest: sd_arr,
                        header_hash: blk.header_hash(),
                    })
                    .unwrap();
                let cert = sign_single_cert(&scheme, &sblock, sd);
                let entry = FinalizedSimplexEntry {
                    epoch: 0,
                    view: h,
                    height: h,
                    digest: sd,
                    certified_digest: sd,
                    simplex_block: sblock,
                    ledger_block: blk,
                    encoded_certificate: cert.encode().to_vec(),
                    certificate: cert,
                };
                archive_tx
                    .unbounded_send(ArchiveRequest::Commit(Box::new(entry), Box::new(delta)))
                    .unwrap();
                parent_digest = sd_arr;
            }

            // Wait for height 32 to commit, then prune hot auth up to height 31!
            for _ in 0..100 {
                if state
                    .lock()
                    .unwrap()
                    .status_summary()
                    .last_storage_commit
                    .is_some_and(|c| c.height == 32)
                {
                    break;
                }
                context.sleep(Duration::from_millis(5)).await;
            }
            let (p_tx, p_rx) = commonware_utils::channel::oneshot::channel();
            archive_tx
                .unbounded_send(ArchiveRequest::PruneHotAuthUpTo(32, p_tx))
                .unwrap();
            let cutoff = p_rx.await.unwrap().unwrap().unwrap();
            assert_eq!(cutoff, 31);

            let gw_clone = gw_addr.clone();
            let raw_pk = *pk.as_array();
            let expected_tsa_tx_id = tsa_tx.signing_digest();
            let (done_tx, done_rx) = commonware_utils::channel::oneshot::channel();
            let th = std::thread::spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // 1. Fetch `/chain/validators` and `/chain/tlog/landmarks` in CBOR through `qtn-gateway`:
                    let (v_code, v_ct, _v_body) =
                        http_get_with_accept(&gw_clone, "/chain/validators", "application/cbor");
                    assert_eq!(v_code, 200);
                    assert_eq!(v_ct, "application/cbor");

                    let (lm_code, lm_ct, lm_body) = http_get_with_accept(
                        &gw_clone,
                        "/chain/tlog/landmarks",
                        "application/cbor",
                    );
                    assert_eq!(lm_code, 200);
                    assert_eq!(lm_ct, "application/cbor");
                    let lms: Vec<qtn_core::block::L1LandmarkRecord> =
                        cbor2::from_slice(&lm_body).unwrap();
                    assert_eq!(lms.len(), 1);
                    let (page_code, _, page) = http_get_with_accept(
                        &gw_clone,
                        "/chain/tlog/landmarks?after=1",
                        "application/cbor",
                    );
                    assert_eq!(page_code, 200);
                    assert!(
                        cbor2::from_slice::<Vec<qtn_core::block::L1LandmarkRecord>>(&page)
                            .unwrap()
                            .is_empty()
                    );
                    let anchor = qtn_core::light_client::verify_l1_landmark_record(
                        &lms[0],
                        Some(std::slice::from_ref(&raw_pk)),
                        None,
                    )
                    .unwrap();
                    let mut trusted_map = BTreeMap::new();
                    trusted_map.insert(anchor.landmark_id, anchor);
                    let pk_digest =
                        compute_simplex_validator_set_digest(std::slice::from_ref(&raw_pk));
                    let trust = qtn_core::light_client::SimplexVerifierTrust {
                        pinned_validator_set_digest: Some(&pk_digest),
                        cached_validator_pks: Some(std::slice::from_ref(&raw_pk)),
                        pinned_wots_validator_root: None,
                        trusted_landmarks: Some(&trusted_map),
                        allow_unpinned: false,
                    };

                    // The same envelope binds account and arbitrary QMDB proofs.
                    let key = cert_state_key(&[0xee; 32]);
                    for accept in ["application/cbor", "application/json"] {
                        let (code, _, bytes) = http_get_with_accept(
                            &gw_clone,
                            &format!(
                                "/chain/state/proof/{}?omit_pks=1&known_landmark=1",
                                hex::encode(key)
                            ),
                            accept,
                        );
                        assert_eq!(code, 200, "{}", String::from_utf8_lossy(&bytes));
                        let env: qtn_core::light_client::SimplexStateProofCbor =
                            if accept == "application/cbor" {
                                cbor2::from_slice(&bytes).unwrap()
                            } else {
                                qtn_core::light_client::SimplexStateProofCbor::from_json(
                                    &serde_json::from_slice(&bytes).unwrap(),
                                )
                                .unwrap()
                            };
                        assert!(QtnVerifiableStateProof::verify_portable(&env, &key, &trust)
                            .unwrap()
                            .is_none());
                        assert!(
                            QtnVerifiableStateProof::verify_portable(&env, &[0; 32], &trust)
                                .is_err()
                        );
                    }

                    // 2. Fetch C2SP partial header tile `/chain/tlog/tile/0/000.p/32` (`32 * 32 = 1,024 B`):
                    let (t_code, t_ct, t_body) = http_get_with_accept(
                        &gw_clone,
                        "/chain/tlog/tile/0/000.p/32",
                        "application/octet-stream",
                    );
                    assert_eq!(t_code, 200);
                    assert_eq!(t_ct, "application/octet-stream");
                    assert_eq!(t_body.len(), 32 * 32);

                    // 3. 0-signature `"simplex-landmark"` CBOR Beacon proof on pruned cold block #12 (`<= 1,024 B`, `< 50 µs` verify!):
                    let (b_code, b_ct, b_body) = http_get_with_accept(
                        &gw_clone,
                        "/chain/randomness/12?known_landmark=1",
                        "application/cbor",
                    );
                    assert_eq!(
                        b_code,
                        200,
                        "beacon 12 body: {}",
                        String::from_utf8_lossy(&b_body)
                    );
                    assert_eq!(b_ct, "application/cbor");
                    eprintln!(
                        "[Wave L1-3] 0-sig Landmark CBOR Beacon proof size = {} B",
                        b_body.len()
                    );
                    assert!(
                        b_body.len() <= 1_024,
                        "0-sig Landmark CBOR Beacon proof must be <= 1,024 B, got {} B",
                        b_body.len()
                    );
                    let t0 = std::time::Instant::now();
                    let verified_beacon =
                        qtn_core::light_client::verify_randomness_beacon_proof_cbor(
                            &b_body,
                            &trust,
                            Some(("lottery-v1", b"round-12")),
                        )
                        .unwrap();
                    let elapsed_us = t0.elapsed().as_micros();
                    eprintln!(
                        "[Wave L1-3] 0-sig Landmark CBOR Beacon verify = {} µs",
                        elapsed_us
                    );
                    assert_eq!(verified_beacon.height, 12);
                    assert!(verified_beacon.consensus_pk_pinned);

                    // 4. 0-signature `"simplex-landmark"` CBOR TSA token on pruned cold block #12 (`<= 1,536 B`!):
                    let (tsa_code, tsa_ct, tsa_body) = http_get_with_accept(
                        &gw_clone,
                        &format!(
                            "/pki/tsa/timestamp/{}?known_landmark=1",
                            hex::encode(tsa_digest)
                        ),
                        "application/cbor",
                    );
                    assert_eq!(tsa_code, 200);
                    assert_eq!(tsa_ct, "application/cbor");
                    eprintln!(
                        "[Wave L1-3] 0-sig Landmark CBOR TSA token size = {} B",
                        tsa_body.len()
                    );
                    assert!(
                        tsa_body.len() <= 1_536,
                        "0-sig Landmark CBOR TSA token must be <= 1,536 B, got {} B",
                        tsa_body.len()
                    );
                    let verified_tsa = qtn_core::light_client::verify_timestamp_token_cbor(
                        &tsa_body,
                        Some(&tsa_digest),
                        &trust,
                    )
                    .unwrap();
                    assert_eq!(verified_tsa.anchored_height, 12);
                    assert!(verified_tsa.consensus_pk_pinned);

                    // 5. 0-signature `"simplex-landmark"` CBOR Tx inclusion proof (`/chain/tx/12/0/proof?known_landmark=1`):
                    let (tx_code, tx_ct, tx_body) = http_get_with_accept(
                        &gw_clone,
                        "/chain/tx/12/0/proof?known_landmark=1",
                        "application/cbor",
                    );
                    assert_eq!(tx_code, 200);
                    assert_eq!(tx_ct, "application/cbor");
                    let (hdr12, ord12, entry12, proof_h12) =
                        qtn_core::light_client::verify_tx_proof_cbor(&tx_body, &trust).unwrap();
                    assert_eq!(hdr12.height, 12);
                    assert_eq!(ord12, 0);
                    assert_eq!(entry12.tx_id(), expected_tsa_tx_id);
                    assert_eq!(proof_h12, 30);

                    // 6. Cold pruned block #12 WITHOUT `known_landmark` (and `?omit_pks=1`) falls back cleanly to Landmark's QuorumCert:
                    let (fb_code, _, fb_body) = http_get_with_accept(
                        &gw_clone,
                        "/chain/randomness/12?omit_pks=1",
                        "application/cbor",
                    );
                    assert_eq!(fb_code, 200);
                    let mut diagnostic = qtn_core::light_client::SimplexVerifierTrust {
                        cached_validator_pks: trust.cached_validator_pks,
                        ..Default::default()
                    };
                    assert_eq!(
                        qtn_core::light_client::verify_randomness_beacon_proof_cbor(
                            &fb_body,
                            &diagnostic,
                            None
                        )
                        .unwrap_err(),
                        "SIMPLEX_PROOF_UNPINNED"
                    );
                    let (_, _, direct_tsa) = http_get_with_accept(
                        &gw_clone,
                        &format!("/pki/tsa/timestamp/{}", hex::encode(tsa_digest)),
                        "application/cbor",
                    );
                    assert_eq!(
                        qtn_core::light_client::verify_timestamp_token_cbor(
                            &direct_tsa,
                            Some(&tsa_digest),
                            &diagnostic
                        )
                        .unwrap_err(),
                        "SIMPLEX_PROOF_UNPINNED"
                    );
                    diagnostic.allow_unpinned = true;
                    assert!(
                        !qtn_core::light_client::verify_randomness_beacon_proof_cbor(
                            &fb_body,
                            &diagnostic,
                            None
                        )
                        .unwrap()
                        .consensus_pk_pinned
                    );
                    assert!(
                        !qtn_core::light_client::verify_timestamp_token_cbor(
                            &direct_tsa,
                            Some(&tsa_digest),
                            &diagnostic
                        )
                        .unwrap()
                        .consensus_pk_pinned
                    );
                    let fb_verified = qtn_core::light_client::verify_randomness_beacon_proof_cbor(
                        &fb_body, &trust, None,
                    )
                    .unwrap();
                    assert_eq!(fb_verified.height, 12);
                    let (code, _, raw) =
                        http_get_with_accept(&gw_clone, "/chain/randomness/12", "application/json");
                    assert_eq!(code, 200);
                    let proof: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                    assert!(proof.get("simplex_block_cbor_hex").is_none());
                    let beacon = qtn_core::light_client::verify_randomness_beacon_proof_json(
                        &proof,
                        Some(&pk_digest),
                        None,
                    )
                    .unwrap();
                    assert_eq!(beacon.fast_beacon, verified_beacon.fast_beacon);
                    let (code, _, raw) = http_get_with_accept(
                        &gw_clone,
                        &format!("/pki/tsa/timestamp/{}", hex::encode(tsa_digest)),
                        "application/json",
                    );
                    assert_eq!(code, 200);
                    let token: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                    let tsa = qtn_core::light_client::verify_timestamp_token_json(
                        &token,
                        Some(&tsa_digest),
                        Some(&pk_digest),
                    )
                    .unwrap();
                    assert_eq!(tsa.anchored_height, verified_tsa.anchored_height);
                }));
                let _ = done_tx.send(outcome);
            });
            let outcome = done_rx.await.unwrap();
            let _ = th.join();
            drop(archive_tx);
            gw.shutdown();
            rpc.shutdown();
            outcome
        });

        let _ = std::fs::remove_dir_all(&tmp_dir);
        if let Err(payload) = join_res {
            std::panic::resume_unwind(payload);
        }
    }
}

#[test]
fn status_body_limit_cannot_be_raised_by_route() {
    for route in ["/rpc/tx", "/chain/threshold", "/rpc/threshold/order"] {
        assert_eq!(body_limit("POST", route, 0), 0);
        assert_eq!(
            body_limit("POST", route, MAX_RPC_BODY_BYTES),
            if route == "/rpc/tx" {
                MAX_TX_HTTP_BYTES
            } else {
                MAX_TX_CBOR_BYTES
            }
        );
    }
}

#[test]
fn idle_clients_cannot_block_bounded_threshold_request_reads() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let server = thread::spawn(move || {
        serve_http(listener, &signal, MAX_RPC_BODY_BYTES, |s, _| {
            write_json(s, 200, "OK", json!({}))
        })
    });
    let idle: Vec<_> = (0..8).map(|_| TcpStream::connect(addr).unwrap()).collect();
    for n in [
        MAX_TX_CBOR_BYTES - 1,
        MAX_TX_CBOR_BYTES,
        MAX_TX_CBOR_BYTES + 1,
    ] {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "POST /rpc/threshold/order HTTP/1.1\r\nContent-Length: {n}\r\n\r\n"
        )
        .unwrap();
        if n <= MAX_TX_CBOR_BYTES {
            stream.write_all(&vec![0; n]).unwrap();
        }
        let mut buf = [0; 12];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(
            &buf[9..],
            if n > MAX_TX_CBOR_BYTES {
                b"413"
            } else {
                b"200"
            }
        );
    }
    drop(idle);
    stop.store(true, Ordering::Release);
    server.join().unwrap();
}
