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
    chain_kernel::SignedPasskeyTx,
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
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Maximum HTTP request body accepted by `qtn-validator` RPC (`512 KiB`).
pub const MAX_RPC_BODY_BYTES: usize = 512 * 1024;
pub const MAX_TX_HTTP_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TX_CBOR_BYTES: usize = 1024 * 1024;

fn body_limit(method: &str, path: &str, default: usize) -> usize {
    match (method, path, default) {
        ("POST", "/rpc/tx" | "/chain/tx", MAX_RPC_BODY_BYTES) => MAX_TX_HTTP_BYTES,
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

/// Parsed lightweight HTTP/1.1 request.
#[derive(Debug)]
pub struct SimpleHttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_type: String,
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
            Ok(0) => return Err("early EOF".into()),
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
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         {cache_line}\
         {retry_line}\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-QTN-Version: {}\r\n\r\n",
        body.len(),
        env!("CARGO_PKG_VERSION")
    );
    let mut reply = crate::deadline_io::Timed::for_duration(stream, Duration::from_secs(5));
    let _ = reply
        .write_all(header.as_bytes())
        .and_then(|_| reply.write_all(body));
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
    let rx = Mutex::new(rx);
    let rx = &rx;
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
                    Ok(req) => handler(&mut stream, req),
                    Err(e) => {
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

    let join = thread::spawn(move || {
        serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_validator_rpc_connection(stream, req, &state, archive.as_ref(), &pk_hex)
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

/// Attaches portable `simplex-mldsa65-v1` offline verification fields (sorted validator ML-DSA-65
/// public keys, target `QtnSimplexBlock` CBOR, successor ancestry chain up to `certified_digest`,
/// and decoded `(signerIndex, signatureHex)` pairs) so `qtn-core::light_client` / `qtn-cli` can
/// verify multi-host randomness & TSA responses completely offline with zero `commonware-*` deps
/// (`B10`, `B11`, `R2-TB-04`, `R2-TB-06`).
fn attach_portable_simplex_proof_fields(
    body: &mut serde_json::Value,
    state: &Arc<Mutex<QtnConsensusState>>,
    archive: Option<&ArchiveSender>,
    target_height: u64,
) -> bool {
    let (chain_id, pks, info_opt, suffix_opt) = {
        let st = state.lock().unwrap();
        let cid = st.status_summary().chain_id;
        let pks = st.validator_pks_sorted();
        let info = st.finalized_info_at(target_height);
        let suffix = info.as_ref().and_then(|i| {
            st.finalized_ancestry_suffix(i.simplex_block.height, i.digest, i.certified_digest)
        });
        (cid, pks, info, suffix)
    };
    let Some(info) = info_opt
        .or_else(|| query_archive_blocking(archive, |tx| ArchiveRequest::Info(target_height, tx)))
    else {
        return false;
    };
    let mut suffix_blocks = match suffix_opt {
        Some(s) => s,
        None if info.digest == info.certified_digest => Vec::new(),
        None => {
            // Walk consecutive blocks from archive until `certified_digest` is reached (capped at 64).
            let mut acc = Vec::new();
            let mut h = info.simplex_block.height.saturating_add(1);
            let mut reached = false;
            for _ in 0..64 {
                let Some(next) =
                    query_archive_blocking(archive, |tx| ArchiveRequest::Info(h, tx))
                else {
                    break;
                };
                let d = next.digest;
                acc.push(next.simplex_block);
                if d == info.certified_digest {
                    reached = true;
                    break;
                }
                h = h.saturating_add(1);
            }
            if !reached {
                return false;
            }
            acc
        }
    };
    let Ok(cert) = MlDsa65Certificate::decode_cfg(info.encoded_certificate.clone(), &pks.len())
    else {
        return false;
    };
    let Ok(target_cbor) = cbor2::to_canonical_vec(&info.simplex_block) else {
        return false;
    };
    let mut ancestor_hex = Vec::with_capacity(suffix_blocks.len());
    for b in suffix_blocks.drain(..) {
        let Ok(raw) = cbor2::to_canonical_vec(&b) else {
            return false;
        };
        ancestor_hex.push(hex::encode(raw));
    }
    let mut sig_entries = Vec::with_capacity(cert.signatures.len());
    for (signer, lazy_sig) in cert.signers.iter().zip(cert.signatures.iter()) {
        let Some(sig) = lazy_sig.get() else {
            return false;
        };
        sig_entries.push(json!({
            "signerIndex": usize::from(signer) as u64,
            "signatureHex": hex::encode(sig.as_ref()),
        }));
    }
    let pk_digest = compute_simplex_validator_set_digest(&pks);
    let pk_hexes: Vec<String> = pks.iter().map(hex::encode).collect();
    body["proofFormat"] = json!("simplex-mldsa65-v1");
    body["chainId"] = json!(chain_id);
    body["validatorPublicKeysHex"] = json!(pk_hexes);
    body["consensusPkDigestHex"] = json!(hex::encode(pk_digest));
    body["simplexBlockCborHex"] = json!(hex::encode(target_cbor));
    body["ancestorChainCborHex"] = json!(ancestor_hex);
    body["certificateSignatures"] = json!(sig_entries);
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
    let mut body = json!({
        "leaf_idx": anchored.leaf_idx,
        "height": anchored.leaf_idx + 1,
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
            let mut body = serialize_anchored_state_proof_json(&anchored);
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
            let account = state.lock().unwrap().account_state(acct_id);
            if let Some(a) = account {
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
            let mut body = serialize_anchored_state_proof_json(&anchored);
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
        ("GET", "/rpc/randomness/latest") => {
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
            let mut body = serialize_anchored_state_proof_json(&anchored);
            body["beacon_kind"] = json!("latest");
            body["beaconKind"] = json!("latest");
            let mut proven_height = anchored.anchor.height;
            if let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &anchored.proof {
                if let Ok(DecodedStateEntry::Global(g)) =
                    decode_state_db_entry(&state_key, encoded_value.as_slice())
                {
                    proven_height = g.height;
                    body["height"] = json!(g.height);
                    body["timestamp_unix_ms"] = json!(g.last_block_timestamp_ms);
                    body["timestampUnixMs"] = json!(g.last_block_timestamp_ms);
                    body["fast_beacon_hex"] = json!(hex::encode(*g.fast_beacon));
                    body["fastBeaconHex"] = json!(hex::encode(*g.fast_beacon));
                    body["latest_strong_beacon_hex"] =
                        json!(hex::encode(*g.latest_strong_beacon));
                    body["latestStrongBeaconHex"] =
                        json!(hex::encode(*g.latest_strong_beacon));
                    body["strong_beacon_round"] = json!(g.latest_strong_beacon_round);
                    body["strongBeaconRound"] = json!(g.latest_strong_beacon_round);
                    body["beacon_window_blocks"] = json!(g.beacon_window_blocks);
                    body["beacon_window_slots"] = json!(g.beacon_window_slots);
                }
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
            let info = state
                .lock()
                .unwrap()
                .finalized_info_at(height)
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
            let body = serialize_anchored_state_proof_json(&anchored);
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
            let subpath_owned = if req.query.is_empty() {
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

            let mut st = state.lock().unwrap();
            if let Err(e) = st.verify_passkey_tx(&tx) {
                drop(st);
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
            drop(st);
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
    use crate::storage_engine::{AnchoredMtcInclusionProof, CommitAnchor, QtnMmbProof, QtnStorageEngine};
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
                system_ops: sys_ops,
                txs: vec![],
                expected_block_state_root: ByteArray::new(blk1.block_state_root),
                expected_header_hash: ByteArray::new(blk1.header_hash()),
                randao_reveal: blk1.pos_seal.randao_reveal,
                next_randao_commit: blk1.pos_seal.next_randao_commit,
                latest_strong_beacon: ByteArray::new(chain.latest_strong_beacon),
                latest_strong_beacon_round: chain.latest_strong_beacon_round,
                settled_strong_beacon: None,
                chain_id: chain.chain_id.clone(),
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
            let hdr_hash1 = blk1.header_hash();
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
                let b_proof = QtnMmbProof::decode_cfg(
                    bytes::Bytes::from(hex::decode(bv["proof_hex"].as_str().unwrap()).unwrap()),
                    &4096usize,
                )
                .unwrap();
                assert!(QtnStorageEngine::<cw_tokio::Context>::verify_mmb_inclusion(
                    &b_proof, 0, &hdr_hash1, &b_root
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
