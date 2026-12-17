//! Stateless Untrusted HTTP Edge Proxy for `qtn-gateway` (`RFC-001` §4.2).
//!
//! Security & trust boundary:
//! - Holds **ZERO** private keys, **ZERO** signing shares, **ZERO** plaintext nonces, and **ZERO**
//!   mutable ledger state.
//! - Horizontally scalable behind any L4/L7 load balancer.
//! - Proxies Chain RPC queries and signed transaction submissions to an ordered pool of upstream
//!   `qtn-validator` RPC nodes with automatic failover on connection/5xx errors.
//! - Serves RFC 8555 `/acme/directory` metadata referencing this stateless edge.

use crate::validator_rpc::{
    write_http_response_with_headers, write_json, SimpleHttpRequest, MAX_RPC_BODY_BYTES,
    MAX_TX_CBOR_BYTES,
};
use qtn_core::chain_kernel::SignedPasskeyTx;
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum pooled idle HTTP/1.1 Keep-Alive sockets retained per upstream `qtn-validator` endpoint.
pub const MAX_KEEPALIVE_CONNS_PER_UPSTREAM: usize = 4;

type UpstreamHttpReply = (
    u16,
    String,
    String,
    Option<String>,
    Option<String>,
    Vec<u8>,
);

enum KeepAliveAttemptErr {
    /// Socket broke before a response started (e.g., idle server timeout / peer close); safe to
    /// discard the pooled socket and retry once on a fresh TCP connection.
    Retryable(String),
    /// Protocol or mid-response error; do not replay non-idempotent requests blindly.
    Fatal(String),
}

impl KeepAliveAttemptErr {
    fn into_message(self) -> String {
        match self {
            Self::Retryable(m) | Self::Fatal(m) => m,
        }
    }
}

/// Bounded per-upstream HTTP/1.1 Keep-Alive connection pool eliminating per-request TCP handshakes
/// between `qtn-gateway` and `qtn-validator` (`RFC-004` §6.2).
#[derive(Clone)]
pub struct UpstreamKeepAlivePool {
    inner: Arc<UpstreamKeepAlivePoolInner>,
}

#[derive(Clone)]
struct ImmutableReply {
    content_type: String,
    cache_control: String,
    expires: Instant,
    body: Arc<[u8]>,
}

#[derive(Default)]
struct ImmutableTiles {
    bytes: usize,
    entries: BTreeMap<String, ImmutableReply>,
    order: std::collections::VecDeque<String>,
}

impl ImmutableTiles {
    fn insert(&mut self, path: &str, content_type: &str, cc: &str, body: Arc<[u8]>) {
        const LIMIT: usize = 32 * 1024 * 1024;
        if body.is_empty() || body.len() > LIMIT || path.len() > 256 {
            return;
        }
        // Cache only the explicit public immutable policy emitted for sealed tiles.
        let mut public = false;
        let mut immutable = false;
        let mut age = 0;
        for directive in cc.split(',').map(str::trim) {
            match directive {
                "public" => public = true,
                "immutable" => immutable = true,
                d if d.starts_with("max-age=") => age = d[8..].parse::<u64>().unwrap_or(0),
                _ => return,
            }
        }
        if !public || !immutable || age == 0 {
            return;
        }
        if let Some(prev) = self.entries.remove(path) {
            self.bytes -= prev.body.len();
            self.order.retain(|p| p != path);
        }
        while self.bytes + body.len() > LIMIT || self.entries.len() >= 4096 {
            let key = self.order.pop_front().unwrap();
            self.bytes -= self.entries.remove(&key).unwrap().body.len();
        }
        self.bytes += body.len();
        self.order.push_back(path.to_string());
        self.entries.insert(
            path.to_string(),
            ImmutableReply {
                content_type: content_type.to_string(),
                cache_control: cc.to_string(),
                expires: Instant::now() + Duration::from_secs(age.min(31_536_000)),
                body,
            },
        );
    }
}

struct UpstreamKeepAlivePoolInner {
    tiles: Mutex<ImmutableTiles>,
    idle: Mutex<BTreeMap<String, Vec<TcpStream>>>,
    reused_connections: AtomicU64,
    total_requests: AtomicU64,
}

impl Default for UpstreamKeepAlivePool {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamKeepAlivePool {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(UpstreamKeepAlivePoolInner {
                tiles: Mutex::default(),
                idle: Mutex::new(BTreeMap::new()),
                reused_connections: AtomicU64::new(0),
                total_requests: AtomicU64::new(0),
            }),
        }
    }

    pub fn reused_connections(&self) -> u64 {
        self.inner.reused_connections.load(Ordering::Relaxed)
    }

    pub fn total_requests(&self) -> u64 {
        self.inner.total_requests.load(Ordering::Relaxed)
    }

    pub fn idle_connection_count(&self) -> usize {
        self.inner
            .idle
            .lock()
            .unwrap()
            .values()
            .map(std::vec::Vec::len)
            .sum()
    }

    fn checkout(&self, host_port: &str) -> Option<TcpStream> {
        let mut guard = self.inner.idle.lock().unwrap();
        let sock = guard.get_mut(host_port).and_then(std::vec::Vec::pop)?;
        let _ = sock.set_nonblocking(false);
        Some(sock)
    }

    fn checkin(&self, host_port: &str, stream: TcpStream) {
        let mut guard = self.inner.idle.lock().unwrap();
        let bucket = guard.entry(host_port.to_string()).or_default();
        if bucket.len() < MAX_KEEPALIVE_CONNS_PER_UPSTREAM {
            bucket.push(stream);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn forward_http(
        &self,
        host_port: &str,
        method: &str,
        path: &str,
        content_type: &str,
        accept: &str,
        body: &[u8],
        timeout: Duration,
    ) -> Result<UpstreamHttpReply, String> {
        self.inner.total_requests.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or("invalid timeout")?;

        if let Some(mut pooled) = self.checkout(host_port) {
            match send_and_read_keepalive_http(
                &mut pooled,
                host_port,
                method,
                path,
                content_type,
                accept,
                body,
                deadline,
            ) {
                Ok((reply, can_recycle)) => {
                    self.inner
                        .reused_connections
                        .fetch_add(1, Ordering::Relaxed);
                    if can_recycle {
                        self.checkin(host_port, pooled);
                    }
                    return Ok(reply);
                }
                Err(KeepAliveAttemptErr::Retryable(_)) => {
                    // Stale idle socket closed by upstream; fall through to fresh connect.
                }
                Err(KeepAliveAttemptErr::Fatal(e)) => return Err(e),
            }
        }

        let addr = host_port
            .to_socket_addrs()
            .map_err(|e| format!("resolve {host_port}: {e}"))?
            .next()
            .ok_or_else(|| format!("no socket address for {host_port}"))?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("connect {host_port}: timeout expired"));
        }
        let mut conn = TcpStream::connect_timeout(&addr, remaining)
            .map_err(|e| format!("connect {host_port}: {e}"))?;
        let _ = conn.set_nodelay(true);
        match send_and_read_keepalive_http(
            &mut conn,
            host_port,
            method,
            path,
            content_type,
            accept,
            body,
            deadline,
        ) {
            Ok((reply, can_recycle)) => {
                if can_recycle {
                    self.checkin(host_port, conn);
                }
                Ok(reply)
            }
            Err(e) => Err(e.into_message()),
        }
    }
}

fn upstream_response_body_limit(method: &str, path: &str) -> usize {
    if method == "GET"
        && (path.starts_with("/rpc/threshold/")
            || path.starts_with("/rpc/block/")
            || path.starts_with("/rpc/randomness/")
            || path.starts_with("/rpc/timelock/")
            || path.starts_with("/rpc/tsa/")
            || path.starts_with("/rpc/validators")
            || path.starts_with("/rpc/tlog/")
            || path.starts_with("/rpc/tx/")
            || path.starts_with("/rpc/state/proof/")
            || path.starts_with("/rpc/mtc/")
            || path.starts_with("/mtc/")
            || path.ends_with("/proof"))
    {
        16 * 1024 * 1024
    } else {
        MAX_RPC_BODY_BYTES
    }
}

#[allow(clippy::too_many_arguments)]
fn send_and_read_keepalive_http(
    stream: &mut TcpStream,
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    deadline: Instant,
) -> Result<(UpstreamHttpReply, bool), KeepAliveAttemptErr> {
    let mut conn = crate::deadline_io::Timed::until(stream, deadline);
    let ct_header = if content_type.is_empty() {
        "application/json"
    } else {
        content_type
    };
    let accept_line = if accept.is_empty() {
        String::new()
    } else {
        format!("Accept: {accept}\r\n")
    };
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: {ct_header}\r\n\
         {accept_line}\
         Content-Length: {}\r\n\
         Connection: keep-alive\r\n\r\n",
        body.len()
    );
    conn.write_all(req_head.as_bytes())
        .map_err(|e| KeepAliveAttemptErr::Retryable(format!("write header: {e}")))?;
    if !body.is_empty() {
        conn.write_all(body)
            .map_err(|e| KeepAliveAttemptErr::Retryable(format!("write body: {e}")))?;
    }
    conn.flush()
        .map_err(|e| KeepAliveAttemptErr::Retryable(format!("flush: {e}")))?;

    const MAX_RESP_HEADER_BYTES: usize = 64 * 1024;
    let body_limit = upstream_response_body_limit(method, path);
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match conn.read(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err(KeepAliveAttemptErr::Retryable(
                        "upstream closed idle keep-alive connection".into(),
                    ));
                }
                return Err(KeepAliveAttemptErr::Fatal(
                    "malformed upstream HTTP response (EOF before headers)".into(),
                ));
            }
            Ok(n) => {
                let search_from = raw.len().saturating_sub(3);
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                    break search_from + pos;
                }
                if raw.len() > MAX_RESP_HEADER_BYTES {
                    return Err(KeepAliveAttemptErr::Fatal(
                        "upstream HTTP response headers exceeded 64 KiB".into(),
                    ));
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(KeepAliveAttemptErr::Retryable(format!(
                        "read upstream header: {e}"
                    )));
                }
                return Err(KeepAliveAttemptErr::Fatal(format!(
                    "read upstream response: {e}"
                )));
            }
        }
    };

    let head_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| KeepAliveAttemptErr::Fatal("non-UTF8 upstream headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing upstream status line".into()))?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http_ver = status_parts
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing HTTP version".into()))?;
    let status_code = status_parts
        .next()
        .ok_or_else(|| KeepAliveAttemptErr::Fatal("missing status code".into()))?
        .parse::<u16>()
        .map_err(|_| KeepAliveAttemptErr::Fatal("invalid status code".into()))?;
    let reason = status_parts.next().unwrap_or("OK").to_string();

    let mut resp_ct = "application/json".to_string();
    let mut resp_cc: Option<String> = None;
    let mut resp_ra: Option<String> = None;
    let mut content_length: Option<usize> = None;
    let mut resp_conn_close = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("content-type") {
                resp_ct = vt.to_string();
            } else if kt.eq_ignore_ascii_case("cache-control") {
                resp_cc = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("retry-after") {
                resp_ra = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("content-length") {
                let parsed = vt.parse::<usize>().map_err(|_| {
                    KeepAliveAttemptErr::Fatal("invalid upstream Content-Length".into())
                })?;
                content_length = Some(parsed);
            } else if kt.eq_ignore_ascii_case("connection") {
                resp_conn_close = vt.to_ascii_lowercase().contains("close");
            }
        }
    }

    let body_start = header_end + 4;
    let (resp_body, can_recycle) = if let Some(cl) = content_length {
        if cl > body_limit {
            return Err(KeepAliveAttemptErr::Fatal(
                "upstream response Content-Length exceeded size bound".into(),
            ));
        }
        let target_total = body_start + cl;
        while raw.len() < target_total {
            let need = (target_total - raw.len()).min(chunk.len());
            match conn.read(&mut chunk[..need]) {
                Ok(0) => {
                    return Err(KeepAliveAttemptErr::Fatal(
                        "unexpected EOF while reading upstream response body".into(),
                    ))
                }
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) => {
                    return Err(KeepAliveAttemptErr::Fatal(format!(
                        "read upstream body: {e}"
                    )))
                }
            }
        }
        let exact_match = raw.len() == target_total;
        (
            raw[body_start..target_total].to_vec(),
            !resp_conn_close && exact_match,
        )
    } else {
        loop {
            match conn.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if (raw.len() - body_start).saturating_add(n) > body_limit {
                        return Err(KeepAliveAttemptErr::Fatal(
                            "upstream response exceeded size bound".into(),
                        ));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    return Err(KeepAliveAttemptErr::Fatal(format!(
                        "read upstream body: {e}"
                    )))
                }
            }
        }
        (raw[body_start..].to_vec(), false)
    };

    Ok((
        (status_code, reason, resp_ct, resp_cc, resp_ra, resp_body),
        can_recycle,
    ))
}

/// Configuration for a stateless `qtn-gateway` edge node.
#[derive(Clone, Debug)]
pub struct GatewayEdgeConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    /// Upstream `qtn-validator` RPC `host:port` endpoints (or `http://host:port`).
    pub upstream_validators: Vec<String>,
    /// Optional upstream ACME / PKI service (`host:port` or `http://host:port`, e.g., `qtn-core --serve`).
    /// When set, all `/acme/*` and `/pki/*` routes are proxied cleanly to this upstream; when `None`,
    /// `/acme/directory` returns HTTP 501 instead of advertising dead 404 issuance URLs (`M09`).
    pub acme_upstream: Option<String>,
    pub upstream_timeout: Duration,
}

/// Running handle for a background stateless `qtn-gateway` server.
pub struct GatewayEdgeHandle {
    pub local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl GatewayEdgeHandle {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for GatewayEdgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn normalize_host_port(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or(raw.trim());
    trimmed.trim_end_matches('/').to_string()
}

/// Sends a single HTTP/1.1 request to one upstream `qtn-validator` host:port and parses `(status,
/// reason, content_type, body)`.
pub fn forward_http_once(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Vec<u8>), String> {
    let (code, reason, ct, _cc, resp_body) =
        forward_http_once_with_cache(host_port, method, path, content_type, body, timeout)?;
    Ok((code, reason, ct, resp_body))
}

/// Same as [`forward_http_once`], also returning any upstream `Cache-Control` header (`S09`).
pub fn forward_http_once_with_cache(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Vec<u8>), String> {
    let (code, reason, ct, cc, _ra, resp_body) =
        forward_http_once_with_headers(host_port, method, path, content_type, body, timeout)?;
    Ok((code, reason, ct, cc, resp_body))
}

fn forward_http_once_with_headers(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Option<String>, Vec<u8>), String> {
    forward_http_once_with_headers_and_accept(
        host_port,
        method,
        path,
        content_type,
        "",
        body,
        timeout,
    )
}

fn forward_http_once_with_headers_and_accept(
    host_port: &str,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Option<String>, Vec<u8>), String> {
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or("invalid timeout")?;
    let addr = host_port
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host_port}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {host_port}"))?;
    let mut conn = TcpStream::connect_timeout(
        &addr,
        deadline.saturating_duration_since(std::time::Instant::now()),
    )
    .map_err(|e| format!("connect {host_port}: {e}"))?;
    let mut conn = crate::deadline_io::Timed::until(&mut conn, deadline);

    let ct_header = if content_type.is_empty() {
        "application/json"
    } else {
        content_type
    };
    let accept_line = if accept.is_empty() {
        String::new()
    } else {
        format!("Accept: {accept}\r\n")
    };
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: {ct_header}\r\n\
         {accept_line}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(req_head.as_bytes())
        .map_err(|e| format!("write header: {e}"))?;
    if !body.is_empty() {
        conn.write_all(body)
            .map_err(|e| format!("write body: {e}"))?;
    }
    conn.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    // Proof bundles include a hex-encoded full proposal, finalization and
    // both raw and typed encodings of the Current inclusion proof.
    let limit = if method == "GET"
        && (path.starts_with("/rpc/threshold/")
            || path.starts_with("/rpc/block/")
            || path.starts_with("/rpc/randomness/")
            || path.starts_with("/rpc/timelock/")
            || path.starts_with("/rpc/tsa/")
            || path.starts_with("/rpc/validators")
            || path.starts_with("/rpc/tlog/")
            || path.starts_with("/rpc/tx/")
            || path.starts_with("/rpc/state/proof/")
            || path.starts_with("/rpc/mtc/")
            || path.starts_with("/mtc/")
            || path.ends_with("/proof"))
    {
        16 * 1024 * 1024
    } else {
        MAX_RPC_BODY_BYTES
    } + 16 * 1024;
    loop {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > limit {
                    return Err("upstream response exceeded size bound".into());
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e) => return Err(format!("read upstream response: {e}")),
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed upstream HTTP response")?;
    let head_str =
        std::str::from_utf8(&raw[..header_end]).map_err(|_| "non-UTF8 upstream headers")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("missing upstream status line")?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http_ver = status_parts.next().ok_or("missing HTTP version")?;
    let status_code = status_parts
        .next()
        .ok_or("missing status code")?
        .parse::<u16>()
        .map_err(|_| "invalid status code")?;
    let reason = status_parts.next().unwrap_or("OK").to_string();

    let mut resp_ct = "application/json".to_string();
    let mut resp_cc: Option<String> = None;
    let mut resp_ra: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-type") {
                resp_ct = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("cache-control") {
                resp_cc = Some(v.trim().to_string());
            } else if k.trim().eq_ignore_ascii_case("retry-after") {
                resp_ra = Some(v.trim().to_string());
            }
        }
    }
    let resp_body = raw[header_end + 4..].to_vec();
    Ok((status_code, reason, resp_ct, resp_cc, resp_ra, resp_body))
}

#[allow(clippy::too_many_arguments)]
fn forward_with_failover_accept(
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    method: &str,
    path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<UpstreamHttpReply, String> {
    if upstreams.is_empty() {
        return Err("no upstream qtn-validator RPC endpoints configured".into());
    }
    let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % upstreams.len();
    let mut last_err = String::new();
    let mut missing = None;
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or("invalid timeout")?;
    for offset in 0..upstreams.len() {
        let idx = (start + offset) % upstreams.len();
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match pool.forward_http(
            &upstreams[idx],
            method,
            path,
            content_type,
            accept,
            body,
            left,
        ) {
            Ok(response)
                if (response.0 == 404 || response.0 == 425)
                    && method == "GET"
                    && (path.strip_prefix("/rpc/threshold/").is_some_and(|s| {
                        s.split('?')
                            .next()
                            .is_some_and(|id| id.parse::<u64>().is_ok())
                    }) || path.starts_with("/rpc/threshold/finality/")
                        || path.starts_with("/rpc/block/")
                        || path.starts_with("/rpc/randomness/")
                        || path.starts_with("/rpc/timelock/")
                        || path.starts_with("/rpc/tlog/")
                        || path.starts_with("/rpc/tx/")
                        || path.starts_with("/rpc/tsa/")) =>
            {
                // Fall through across validators when an older/lagging replica reports 404 or
                // 425 Too Early (`B23`), returning it only if no fresher validator answers 200.
                missing = Some(response)
            }
            Ok((status, reason, ct, cc, ra, resp_body)) if status < 500 => {
                return Ok((status, reason, ct, cc, ra, resp_body));
            }
            Ok((status, reason, _, _, _, _)) => {
                last_err = format!("upstream {} returned {status} {reason}", upstreams[idx]);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    missing.ok_or_else(|| format!("all upstream validators failed: {last_err}"))
}

fn decode_single_tx_for_routing(req: &SimpleHttpRequest) -> Option<(SignedPasskeyTx, Vec<u8>)> {
    if req
        .content_type
        .to_ascii_lowercase()
        .contains("application/cbor")
    {
        if req.body.len() > MAX_TX_CBOR_BYTES {
            return None;
        }
        let tx: SignedPasskeyTx = cbor2::from_slice(&req.body).ok()?;
        Some((tx, req.body.clone()))
    } else {
        let v: serde_json::Value = serde_json::from_slice(&req.body).ok()?;
        let hex_str = v.get("tx_cbor_hex")?.as_str()?;
        let raw = hex::decode(hex_str.trim()).ok()?;
        if raw.len() > MAX_TX_CBOR_BYTES {
            return None;
        }
        let tx: SignedPasskeyTx = cbor2::from_slice(&raw).ok()?;
        Some((tx, raw))
    }
}

/// Maximum short grace period waited for the sibling (`backup` or `primary`) leg after the first
/// leg already returned an unambiguous `2xx` acceptance, so healthy local/LAN dual delivery stays
/// synchronized while a stalled partner detaches in `<= 100 ms` instead of blocking for `timeout`.
const DUAL_DELIVERY_PEER_GRACE: Duration = Duration::from_millis(100);
/// Maximum number of upstream validators fanned out to concurrently for threshold commands
/// (`/chain/threshold`, `/chain/threshold/order`). Because `threshold_pool` and `order_pool` are
/// validator-local (not P2P-gossiped), delivering only to one round-robin validator stalls
/// inclusion until that single node wins a leader slot — risking `ATTEMPT_TTL` expiry under load.
const MAX_THRESHOLD_FANOUT: usize = 4;
/// Hard cap on concurrent detached dual-delivery worker threads across the gateway process.
const MAX_BG_DELIVERY_WORKERS: usize = 256;
static ACTIVE_BG_DELIVERY_WORKERS: AtomicUsize = AtomicUsize::new(0);

struct BgDeliveryWorkerGuard;

impl BgDeliveryWorkerGuard {
    fn try_acquire_n(count: usize) -> Option<Vec<Self>> {
        if count == 0 {
            return Some(Vec::new());
        }
        let mut cur = ACTIVE_BG_DELIVERY_WORKERS.load(Ordering::Relaxed);
        loop {
            if cur + count > MAX_BG_DELIVERY_WORKERS {
                return None;
            }
            match ACTIVE_BG_DELIVERY_WORKERS.compare_exchange_weak(
                cur,
                cur + count,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((0..count).map(|_| Self).collect()),
                Err(actual) => cur = actual,
            }
        }
    }

    fn try_acquire_pair() -> Option<(Self, Self)> {
        let mut v = Self::try_acquire_n(2)?;
        Some((v.pop().unwrap(), v.pop().unwrap()))
    }
}

impl Drop for BgDeliveryWorkerGuard {
    fn drop(&mut self) {
        ACTIVE_BG_DELIVERY_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

fn is_full_success_tx_reply(path: &str, reply: &UpstreamHttpReply) -> bool {
    if reply.0 >= 400 {
        return false;
    }
    if path == "/rpc/tx/batch" {
        return serde_json::from_slice::<serde_json::Value>(&reply.5)
            .ok()
            .and_then(|v| v.get("rejected_count")?.as_u64())
            == Some(0);
    }
    true
}

fn merge_tx_replies(
    path: &str,
    first: UpstreamHttpReply,
    second: UpstreamHttpReply,
) -> UpstreamHttpReply {
    if path == "/rpc/tx/batch" && first.0 < 400 && second.0 < 400 {
        if let (Ok(v1), Ok(v2)) = (
            serde_json::from_slice::<serde_json::Value>(&first.5),
            serde_json::from_slice::<serde_json::Value>(&second.5),
        ) {
            if let (Some(r1), Some(r2)) = (
                v1.get("results").and_then(serde_json::Value::as_array),
                v2.get("results").and_then(serde_json::Value::as_array),
            ) {
                if r1.len() == r2.len() {
                    let mut merged = Vec::with_capacity(r1.len());
                    let mut accepted_count = 0usize;
                    let mut deduplicated_count = 0usize;
                    let mut rejected_count = 0usize;
                    for (a, b) in r1.iter().zip(r2.iter()) {
                        let a_ok = a.get("accepted").and_then(serde_json::Value::as_bool) == Some(true);
                        let b_ok = b.get("accepted").and_then(serde_json::Value::as_bool) == Some(true);
                        let pick = if a_ok || !b_ok { a.clone() } else { b.clone() };
                        if a_ok || b_ok {
                            accepted_count += 1;
                            if pick.get("deduplicated").and_then(serde_json::Value::as_bool)
                                == Some(true)
                            {
                                deduplicated_count += 1;
                            }
                        } else {
                            rejected_count += 1;
                        }
                        merged.push(pick);
                    }
                    if let Ok(body) = serde_json::to_vec(&json!({
                        "accepted_count": accepted_count,
                        "deduplicated_count": deduplicated_count,
                        "rejected_count": rejected_count,
                        "results": merged,
                    })) {
                        let (code, reason) = if accepted_count > 0 {
                            (202, "Accepted".to_string())
                        } else {
                            (first.0, first.1)
                        };
                        return (code, reason, first.2, first.3, first.4, body);
                    }
                }
            }
        }
    }
    if first.0 < 400 {
        first
    } else if second.0 < 400 {
        second
    } else {
        first
    }
}

fn deliver_single_upstream(
    upstream: &str,
    pool: &UpstreamKeepAlivePool,
    path: &str,
    cbor_body: &[u8],
    attempt_deadline: Instant,
) -> Result<UpstreamHttpReply, String> {
    let left = attempt_deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err("upstream delivery timed out".to_string());
    }
    let reply = pool.forward_http(upstream, "POST", path, "application/cbor", "", cbor_body, left)?;
    if reply.0 >= 500 {
        return Err(format!(
            "upstream {upstream} returned {} {}",
            reply.0, reply.1
        ));
    }
    Ok(reply)
}

fn deliver_to_primary_and_backup(
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    primary: usize,
    backup: usize,
    path: &str,
    cbor_body: &[u8],
    deadline: Instant,
) -> Result<UpstreamHttpReply, String> {
    let total_left = deadline.saturating_duration_since(Instant::now());
    if total_left.is_zero() {
        return Err("upstream delivery timed out".to_string());
    }
    // Reserve 1/3 of the deadline for failover to a 3rd+ upstream when both primary & backup fail.
    let pair_budget = if upstreams.len() > 2 {
        ((total_left * 2) / 3)
            .max(Duration::from_millis(200))
            .min(total_left)
    } else {
        total_left
    };
    let pair_deadline = Instant::now()
        .checked_add(pair_budget)
        .unwrap_or(deadline)
        .min(deadline);

    let pair = if primary == backup {
        deliver_single_upstream(&upstreams[primary], pool, path, cbor_body, pair_deadline)
    } else if let Some((g1, g2)) = BgDeliveryWorkerGuard::try_acquire_pair() {
        let (tx, rx) = std::sync::mpsc::channel::<Result<UpstreamHttpReply, String>>();
        let body_arc = Arc::<[u8]>::from(cbor_body);
        let path_owned = path.to_string();

        for (target_idx, guard) in [(primary, g1), (backup, g2)] {
            let tx_c = tx.clone();
            let up = upstreams[target_idx].clone();
            let pool_c = pool.clone();
            let path_c = path_owned.clone();
            let body_c = Arc::clone(&body_arc);
            thread::spawn(move || {
                let _guard = guard;
                let res =
                    deliver_single_upstream(&up, &pool_c, &path_c, &body_c, pair_deadline);
                let _ = tx_c.send(res);
            });
        }
        drop(tx);

        let wait_first = pair_deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait_first) {
            Ok(Ok(first)) => {
                if is_full_success_tx_reply(path, &first) {
                    let grace = DUAL_DELIVERY_PEER_GRACE
                        .min(pair_deadline.saturating_duration_since(Instant::now()));
                    if let Ok(Ok(second)) = rx.recv_timeout(grace) {
                        Ok(merge_tx_replies(path, first, second))
                    } else {
                        Ok(first)
                    }
                } else {
                    // First leg returned 4xx or partial rejection (e.g. 1-block lag); wait for sibling!
                    let rem = pair_deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(rem) {
                        Ok(Ok(second)) => Ok(merge_tx_replies(path, first, second)),
                        _ => Ok(first),
                    }
                }
            }
            Ok(Err(e1)) => {
                let rem = pair_deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(rem) {
                    Ok(Ok(second)) => Ok(second),
                    Ok(Err(e2)) => Err(format!("{e1}; {e2}")),
                    Err(_) => Err(e1),
                }
            }
            Err(_) => Err("upstream delivery timed out".to_string()),
        }
    } else {
        // Worker pool saturated: degrade gracefully to bounded sequential dual delivery.
        let half = (pair_budget / 2).max(Duration::from_millis(50));
        let d1 = Instant::now().checked_add(half).unwrap_or(pair_deadline).min(pair_deadline);
        let r1 = deliver_single_upstream(&upstreams[primary], pool, path, cbor_body, d1);
        let r2 = deliver_single_upstream(&upstreams[backup], pool, path, cbor_body, pair_deadline);
        match (r1, r2) {
            (Ok(a), Ok(b)) => Ok(merge_tx_replies(path, a, b)),
            (Ok(a), Err(_)) => Ok(a),
            (Err(_), Ok(b)) => Ok(b),
            (Err(e1), Err(_)) => Err(e1),
        }
    };

    let mut last_err = match pair {
        Ok(reply) => return Ok(reply),
        Err(e) => e,
    };
    for idx in 0..upstreams.len() {
        if idx != primary && idx != backup && Instant::now() < deadline {
            match deliver_single_upstream(&upstreams[idx], pool, path, cbor_body, deadline) {
                Ok(reply) => return Ok(reply),
                Err(e) => last_err = e,
            }
        }
    }
    Err(format!("all upstream validators failed: {last_err}"))
}

/// How long a mapping that covers every configured upstream is reused before it is re-read.
const PARTICIPANT_ROUTE_REFRESH: Duration = Duration::from_secs(300);
/// Retry interval while some upstreams are still unresolved (down, or not validators).
const PARTICIPANT_ROUTE_RETRY: Duration = Duration::from_secs(30);
/// Per-request timeout for the `/rpc/validators` and `/rpc/status` probes.
const PARTICIPANT_ROUTE_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Maps Simplex participant indices to configured upstreams (`RFC-004` §6.1).
///
/// A validator treats a transaction as its own primary work only when its index in the sorted
/// participant set equals `primary_backup_validators_for_sender`, so the gateway must route by
/// that index rather than by the order of `--validators`.
#[derive(Clone, Default)]
struct ParticipantRoutes {
    state: Arc<Mutex<ParticipantRouteState>>,
}

#[derive(Default)]
struct ParticipantRouteState {
    /// Lowercase hex validator public keys in participant order.
    participants: Vec<String>,
    /// `slots[participant_idx]` is the upstream serving that validator, if configured.
    slots: Vec<Option<usize>>,
    next_refresh: Option<Instant>,
    refreshing: bool,
}

struct RefreshingResetGuard<'a>(&'a Mutex<ParticipantRouteState>);

impl Drop for RefreshingResetGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut st) = self.0.lock() {
            st.refreshing = false;
        }
    }
}

impl ParticipantRoutes {
    /// Returns the `(primary, backup)` upstream indices for `sender`.
    fn route(
        &self,
        sender: &qtn_core::account_id::AccountId,
        upstreams: &[String],
        pool: &UpstreamKeepAlivePool,
        timeout: Duration,
    ) -> (usize, usize) {
        self.refresh_if_due(upstreams, pool, timeout);
        let slots = self.state.lock().unwrap().slots.clone();
        route_by_participant_slots(&slots, sender, upstreams.len())
    }

    fn refresh_if_due(&self, upstreams: &[String], pool: &UpstreamKeepAlivePool, timeout: Duration) {
        let is_initial = {
            let mut st = self.state.lock().unwrap();
            if st.refreshing || st.next_refresh.is_some_and(|at| Instant::now() < at) {
                return;
            }
            st.refreshing = true;
            st.next_refresh.is_none()
        };
        let probe_timeout = timeout.min(PARTICIPANT_ROUTE_PROBE_TIMEOUT);
        if is_initial {
            self.execute_refresh(upstreams, pool, probe_timeout);
        } else {
            let this = self.clone();
            let ups = upstreams.to_vec();
            let pool_c = pool.clone();
            thread::spawn(move || {
                this.execute_refresh(&ups, &pool_c, probe_timeout);
            });
        }
    }

    fn execute_refresh(
        &self,
        upstreams: &[String],
        pool: &UpstreamKeepAlivePool,
        probe_timeout: Duration,
    ) {
        let _reset = RefreshingResetGuard(&self.state);
        let resolved = resolve_participant_routes(upstreams, pool, probe_timeout);
        let mut st = self.state.lock().unwrap();
        let mut complete = false;
        if let Some((participants, mut slots)) = resolved {
            if participants == st.participants {
                // Keep upstreams that did not answer this time.
                for (slot, old) in slots.iter_mut().zip(&st.slots) {
                    if slot.is_none() {
                        *slot = *old;
                    }
                }
            }
            complete = (0..upstreams.len()).all(|up| slots.contains(&Some(up)));
            st.participants = participants;
            st.slots = slots;
        }
        let wait = if complete {
            PARTICIPANT_ROUTE_REFRESH
        } else {
            PARTICIPANT_ROUTE_RETRY
        };
        st.next_refresh = Some(Instant::now() + wait);
    }
}

/// Reads the participant order from any upstream and each upstream's own validator key concurrently.
fn resolve_participant_routes(
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    timeout: Duration,
) -> Option<(Vec<String>, Vec<Option<usize>>)> {
    let get_json = |upstream: &str, path: &str, budget: Duration| -> Option<serde_json::Value> {
        if budget.is_zero() {
            return None;
        }
        let reply = pool
            .forward_http(upstream, "GET", path, "", "application/json", &[], budget)
            .ok()?;
        if reply.0 != 200 {
            return None;
        }
        serde_json::from_slice(&reply.5).ok()
    };
    let overall_deadline = Instant::now() + timeout.saturating_mul(2);
    let participants = upstreams.iter().find_map(|upstream| {
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        get_json(upstream, "/rpc/validators", timeout.min(rem))?
            .get("validator_public_keys_hex")?
            .as_array()?
            .iter()
            .map(|pk| pk.as_str().map(str::to_ascii_lowercase))
            .collect::<Option<Vec<String>>>()
            .filter(|pks| !pks.is_empty())
    })?;
    let mut slots = vec![None; participants.len()];
    let pks: Vec<Option<String>> = thread::scope(|scope| {
        let handles: Vec<_> = upstreams
            .iter()
            .map(|upstream| {
                scope.spawn(move || {
                    let rem = overall_deadline.saturating_duration_since(Instant::now());
                    get_json(upstream, "/rpc/status", timeout.min(rem)).and_then(|status| {
                        status
                            .get("validator_pk_hex")?
                            .as_str()
                            .map(str::to_ascii_lowercase)
                    })
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().ok().flatten())
            .collect()
    });
    for (up_idx, maybe_pk) in pks.into_iter().enumerate() {
        let Some(pk) = maybe_pk else {
            continue;
        };
        if let Some(pos) = participants.iter().position(|p| *p == pk) {
            slots[pos].get_or_insert(up_idx);
        }
    }
    Some((participants, slots))
}

/// Picks the upstreams serving `sender`'s primary and backup validators. Without a resolved
/// mapping (or when those validators are not configured), falls back to hashing over upstreams.
fn route_by_participant_slots(
    slots: &[Option<usize>],
    sender: &qtn_core::account_id::AccountId,
    upstream_count: usize,
) -> (usize, usize) {
    let fallback =
        crate::consensus_node::primary_backup_validators_for_sender(sender, upstream_count);
    if slots.is_empty() {
        return fallback;
    }
    let (primary, backup) =
        crate::consensus_node::primary_backup_validators_for_sender(sender, slots.len());
    let first = slots[primary].or(slots[backup]).unwrap_or(fallback.0);
    let second = [slots[backup], Some(fallback.0), Some(fallback.1)]
        .into_iter()
        .flatten()
        .find(|&up| up != first)
        .unwrap_or(first);
    (first, second)
}

fn proxy_tx_primary_backup(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    req: &SimpleHttpRequest,
    timeout: Duration,
) {
    let Some((tx, raw_cbor)) = decode_single_tx_for_routing(req) else {
        // Malformed payload: forward once so validator returns its canonical 400/413 error JSON.
        proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "POST",
            "/rpc/tx",
            &req.content_type,
            &req.body,
            timeout,
        );
        return;
    };
    let (primary, backup) = routes.route(&tx.sender, upstreams, pool, timeout);
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": "invalid timeout" }),
        );
        return;
    };
    match deliver_to_primary_and_backup(
        upstreams, pool, primary, backup, "/rpc/tx", &raw_cbor, deadline,
    ) {
        Ok((status, reason, ct, cc, ra, resp_body)) => {
            write_http_response_with_headers(
                stream,
                status,
                &reason,
                &ct,
                cc.as_deref(),
                ra.as_deref(),
                &resp_body,
            );
        }
        Err(e) => {
            write_json(stream, 502, "Bad Gateway", json!({ "error": e }));
        }
    }
}

fn handle_gateway_tx_batch(
    stream: &mut TcpStream,
    upstreams: &[String],
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    req: &SimpleHttpRequest,
    timeout: Duration,
) {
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

    let total_txs = txs.len();
    let mut grouped: BTreeMap<(usize, usize), Vec<(usize, SignedPasskeyTx)>> = BTreeMap::new();
    for (orig_idx, tx) in txs.into_iter().enumerate() {
        let pair = routes.route(&tx.sender, upstreams, pool, timeout);
        grouped.entry(pair).or_default().push((orig_idx, tx));
    }

    let Some(deadline) = Instant::now().checked_add(timeout) else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": "invalid timeout" }),
        );
        return;
    };

    let mut ordered_results: Vec<Option<serde_json::Value>> = vec![None; total_txs];
    let mut accepted_count = 0usize;
    let mut deduplicated_count = 0usize;
    let mut rejected_count = 0usize;

    for ((primary, backup), entries) in grouped {
        let indices: Vec<usize> = entries.iter().map(|(i, _)| *i).collect();
        let sub_txs: Vec<SignedPasskeyTx> = entries.into_iter().map(|(_, t)| t).collect();
        let Ok(sub_cbor) = cbor2::to_canonical_vec(&sub_txs) else {
            write_json(
                stream,
                500,
                "Internal Server Error",
                json!({ "error": "encode sub-batch CBOR failed" }),
            );
            return;
        };
        let reply = match deliver_to_primary_and_backup(
            upstreams,
            pool,
            primary,
            backup,
            "/rpc/tx/batch",
            &sub_cbor,
            deadline,
        ) {
            Ok(r) => r,
            Err(e) => {
                write_json(stream, 502, "Bad Gateway", json!({ "error": e }));
                return;
            }
        };
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&reply.5) else {
            write_json(
                stream,
                502,
                "Bad Gateway",
                json!({ "error": "invalid JSON reply from upstream /rpc/tx/batch" }),
            );
            return;
        };
        let Some(sub_results) = parsed.get("results").and_then(serde_json::Value::as_array) else {
            // Upstream returned a top-level 4xx error without per-item `results`.
            let err_msg = parsed
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("batch rejected by validator");
            for (local_i, &orig_idx) in indices.iter().enumerate() {
                rejected_count += 1;
                ordered_results[orig_idx] = Some(json!({
                    "accepted": false,
                    "tx_digest_hex": hex::encode(sub_txs[local_i].signing_digest()),
                    "error": err_msg,
                }));
            }
            continue;
        };
        for (local_i, &orig_idx) in indices.iter().enumerate() {
            let item = sub_results.get(local_i).cloned().unwrap_or_else(|| {
                json!({
                    "accepted": false,
                    "tx_digest_hex": hex::encode(sub_txs[local_i].signing_digest()),
                    "error": "missing per-tx result from validator",
                })
            });
            if item.get("accepted").and_then(serde_json::Value::as_bool) == Some(true) {
                accepted_count += 1;
                if item
                    .get("deduplicated")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    deduplicated_count += 1;
                }
            } else {
                rejected_count += 1;
            }
            ordered_results[orig_idx] = Some(item);
        }
    }

    let final_results: Vec<serde_json::Value> = ordered_results
        .into_iter()
        .map(|opt| opt.unwrap_or_else(|| json!({ "accepted": false, "error": "unprocessed" })))
        .collect();
    let (code, reason) = if accepted_count > 0 {
        (202, "Accepted")
    } else {
        (400, "Bad Request")
    };
    write_json(
        stream,
        code,
        reason,
        json!({
            "accepted_count": accepted_count,
            "deduplicated_count": deduplicated_count,
            "rejected_count": rejected_count,
            "results": final_results,
        }),
    );
}

/// Spawns the stateless `qtn-gateway` HTTP edge server on `config.bind_addr`.
pub fn spawn_gateway_edge_server(config: GatewayEdgeConfig) -> Result<GatewayEdgeHandle, String> {
    if config.upstream_validators.is_empty() {
        return Err("qtn-gateway requires at least one upstream --validators RPC endpoint".into());
    }
    let listener = TcpListener::bind(config.bind_addr)
        .map_err(|e| format!("bind gateway edge {}: {e}", config.bind_addr))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    let upstreams: Vec<String> = config
        .upstream_validators
        .iter()
        .map(|u| normalize_host_port(u))
        .collect();
    let acme_upstream = config
        .acme_upstream
        .as_deref()
        .map(normalize_host_port)
        .filter(|s| !s.is_empty());
    let public_base_url = if config.public_base_url.trim().is_empty() {
        format!("http://{local_addr}")
    } else {
        config.public_base_url.trim_end_matches('/').to_string()
    };
    let timeout = config.upstream_timeout;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let rr_cursor = Arc::new(AtomicUsize::new(0));
    let keepalive_pool = Arc::new(UpstreamKeepAlivePool::new());
    let routes = ParticipantRoutes::default();

    let join = thread::spawn(move || {
        crate::validator_rpc::serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_gateway_connection(
                stream,
                req,
                &public_base_url,
                &upstreams,
                acme_upstream.as_deref(),
                &rr_cursor,
                &keepalive_pool,
                &routes,
                timeout,
            )
        });
    });

    Ok(GatewayEdgeHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

fn proxy_to_acme_upstream(
    stream: &mut TcpStream,
    acme_host: &str,
    method: &str,
    path_and_query: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) {
    let Ok(mut addrs) = acme_host.to_socket_addrs() else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": format!("resolve ACME upstream '{acme_host}' failed") }),
        );
        return;
    };
    let Some(addr) = addrs.next() else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": format!("no address for ACME upstream '{acme_host}'") }),
        );
        return;
    };
    let mut conn = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(c) => c,
        Err(e) => {
            write_json(
                stream,
                502,
                "Bad Gateway",
                json!({ "error": format!("connect ACME upstream {acme_host}: {e}") }),
            );
            return;
        }
    };
    let _ = conn.set_read_timeout(Some(timeout));
    let _ = conn.set_write_timeout(Some(timeout));
    let mut req_buf = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {acme_host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !content_type.is_empty() {
        req_buf.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    req_buf.push_str("\r\n");
    if conn.write_all(req_buf.as_bytes()).is_err() || (!body.is_empty() && conn.write_all(body).is_err()) {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": "write to ACME upstream failed" }),
        );
        return;
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let limit = 16 * 1024 * 1024 + 16 * 1024;
    loop {
        match conn.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > limit {
                    write_json(
                        stream,
                        502,
                        "Bad Gateway",
                        json!({ "error": "ACME upstream response exceeded size bound" }),
                    );
                    return;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(_) => {
                write_json(
                    stream,
                    502,
                    "Bad Gateway",
                    json!({ "error": "read from ACME upstream failed" }),
                );
                return;
            }
        }
    }
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": "malformed ACME upstream HTTP response" }),
        );
        return;
    };
    let Ok(head_str) = std::str::from_utf8(&raw[..header_end]) else {
        write_json(
            stream,
            502,
            "Bad Gateway",
            json!({ "error": "non-UTF8 ACME upstream headers" }),
        );
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(status_line) = lines.next() else {
        write_json(stream, 502, "Bad Gateway", json!({ "error": "missing status line" }));
        return;
    };
    let mut parts = status_line.splitn(3, ' ');
    let _ = parts.next();
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(502);
    let reason = parts.next().unwrap_or("OK");
    let mut resp_ct = "application/json".to_string();
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kn = k.trim();
            let vn = v.trim();
            if kn.eq_ignore_ascii_case("content-type") {
                resp_ct = vn.to_string();
            } else if kn.eq_ignore_ascii_case("replay-nonce")
                || kn.eq_ignore_ascii_case("location")
                || kn.eq_ignore_ascii_case("link")
                || kn.eq_ignore_ascii_case("retry-after")
                || kn.eq_ignore_ascii_case("cache-control")
                || kn.eq_ignore_ascii_case("vary")
            {
                extra_headers.push((kn.to_string(), vn.to_string()));
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let mut head = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body_slice.len()
    );
    for (k, v) in &extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body_slice.is_empty() {
        let _ = stream.write_all(body_slice);
    }
    let _ = stream.flush();
}

#[allow(clippy::too_many_arguments)]
fn handle_gateway_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    public_base_url: &str,
    upstreams: &[String],
    acme_upstream: Option<&str>,
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    routes: &ParticipantRoutes,
    timeout: Duration,
) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "status": "ok",
                    "role": "qtn-gateway",
                    "version": env!("CARGO_PKG_VERSION"),
                    "stateless": true,
                    "holds_private_keys": false,
                    "upstream_validators": upstreams,
                    "acme_upstream_configured": acme_upstream.is_some(),
                }),
            );
        }
        ("GET", "/gateway/status") => {
            let mut healthy = Vec::new();
            let mut unreachable = Vec::new();
            let mut max_height = 0u64;
            for u in upstreams {
                match pool.forward_http(u, "GET", "/rpc/status", "", "", &[], timeout) {
                    Ok((200, _, _, _, _, body)) => {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                            if let Some(h) = v.get("height").and_then(|x| x.as_u64()) {
                                max_height = max_height.max(h);
                            }
                        }
                        healthy.push(u.clone());
                    }
                    _ => unreachable.push(u.clone()),
                }
            }
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "role": "qtn-gateway",
                    "stateless": true,
                    "holds_private_keys": false,
                    "healthy_validators": healthy,
                    "unreachable_validators": unreachable,
                    "observed_max_height": max_height,
                    "keepalive_reused_connections": pool.reused_connections(),
                    "keepalive_idle_connections": pool.idle_connection_count(),
                    "keepalive_total_requests": pool.total_requests(),
                }),
            );
        }
        ("GET", p) if p.starts_with("/pki/tsa/timestamp/") || p.starts_with("/chain/tsa/") => {
            // `B11` / `R2-TB-06`: Multi-host PQ TSA proof lookup directly from L1 validators.
            let digest_hex = p
                .strip_prefix("/pki/tsa/timestamp/")
                .or_else(|| p.strip_prefix("/chain/tsa/"))
                .unwrap_or("");
            let upstream_path = append_query(format!("/rpc/tsa/{digest_hex}"), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        (_, p) if p.starts_with("/acme/") || p.starts_with("/pki/") => {
            // Proxy ACME & PKI routes to the configured `--acme-upstream` service (`M09`).
            // When no ACME backend is configured, fail honestly with 501 instead of advertising
            // dead 404 directory URLs.
            if let Some(acme_host) = acme_upstream {
                let target = append_query(p.to_string(), &req.query);
                proxy_to_acme_upstream(
                    stream,
                    acme_host,
                    &req.method,
                    &target,
                    &req.content_type,
                    &req.body,
                    timeout,
                );
            } else {
                write_json(
                    stream,
                    501,
                    "Not Implemented",
                    json!({
                        "error": "ACME_UPSTREAM_NOT_CONFIGURED",
                        "message": "This stateless qtn-gateway serves Chain RPC and C2SP /mtc/* tiles; pass --acme-upstream <HOST:PORT> to enable RFC 8555 ACME issuance and revocation.",
                        "publicBaseUrl": public_base_url,
                        "servedPrefixes": ["/health", "/gateway/status", "/chain/*", "/mtc/*"],
                    }),
                );
            }
        }
        ("GET", "/chain/status") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "GET",
            "/rpc/status",
            "",
            &[],
            timeout,
        ),
        ("GET", "/chain/finalized") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "GET",
            "/rpc/finalized",
            "",
            &[],
            timeout,
        ),
        ("GET", p) if p.starts_with("/chain/account/") => {
            let upstream_path = append_query(
                format!("/rpc/account/{}", &p["/chain/account/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/cert/") => {
            let upstream_path = append_query(
                format!("/rpc/cert/{}", &p["/chain/cert/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/state/proof/") => {
            let upstream_path = append_query(
                format!("/rpc/state/proof/{}", &p["/chain/state/proof/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/mmb/") => {
            let upstream_path = append_query(
                format!("/rpc/mmb/{}", &p["/chain/mmb/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/mtc/") => {
            let upstream_path =
                append_query(format!("/rpc/mtc/{}", &p["/mtc/".len()..]), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/validators") => {
            let upstream_path = append_query("/rpc/validators".to_string(), &req.query);
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/tlog/") => {
            let upstream_path = append_query(
                format!("/rpc/tlog/{}", &p["/chain/tlog/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/tx/") && p.ends_with("/proof") => {
            let upstream_path = append_query(
                format!("/rpc/tx/{}", &p["/chain/tx/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/randomness/") => {
            let upstream_path = append_query(
                format!("/rpc/randomness/{}", &p["/chain/randomness/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/timelock/") => {
            let upstream_path = append_query(
                format!("/rpc/timelock/{}", &p["/chain/timelock/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/block/") => {
            let upstream_path = append_query(
                format!("/rpc/block/{}", &p["/chain/block/".len()..]),
                &req.query,
            );
            proxy_to_validators_accept(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "GET",
                &upstream_path,
                "",
                &req.accept,
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/threshold/") => {
            let path = format!("/rpc/threshold/{}", &p["/chain/threshold/".len()..]);
            proxy_to_validators(
                stream, upstreams, rr_cursor, pool, "GET", &path, "", &[], timeout,
            )
        }
        ("POST", "/chain/threshold/order") => proxy_threshold_fanout(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "/rpc/threshold/order",
            &req.content_type,
            &req.body,
            timeout,
        ),
        ("POST", "/chain/threshold") => proxy_threshold_fanout(
            stream,
            upstreams,
            rr_cursor,
            pool,
            "/rpc/threshold",
            &req.content_type,
            &req.body,
            timeout,
        ),
        ("POST", "/chain/tx/batch") => {
            handle_gateway_tx_batch(stream, upstreams, pool, routes, &req, timeout);
        }
        ("POST", "/chain/tx") => {
            proxy_tx_primary_backup(stream, upstreams, rr_cursor, pool, routes, &req, timeout);
        }
        _ => {
            write_json(
                stream,
                404,
                "Not Found",
                json!({ "error": format!("unknown gateway route {} {}", req.method, req.path) }),
            );
        }
    }
}

fn append_query(path: String, query: &str) -> String {
    if query.is_empty() {
        path
    } else {
        format!("{path}?{query}")
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_threshold_fanout(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    upstream_path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) {
    let ct = if content_type.is_empty() {
        "application/cbor"
    } else {
        content_type
    };
    let res = if upstreams.len() <= 1 {
        forward_with_failover_accept(
            upstreams,
            rr_cursor,
            pool,
            "POST",
            upstream_path,
            ct,
            "",
            body,
            timeout,
        )
    } else {
        let fanout = upstreams.len().min(MAX_THRESHOLD_FANOUT);
        let Some(guards) = BgDeliveryWorkerGuard::try_acquire_n(fanout) else {
            return proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                pool,
                "POST",
                upstream_path,
                ct,
                body,
                timeout,
            );
        };
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            write_json(stream, 502, "Bad Gateway", json!({ "error": "invalid timeout" }));
            return;
        };
        let start = rr_cursor.fetch_add(1, Ordering::Relaxed) % upstreams.len();
        let (tx, rx) = std::sync::mpsc::channel::<Result<UpstreamHttpReply, String>>();
        let body_arc = Arc::<[u8]>::from(body);
        let path_owned = upstream_path.to_string();
        let ct_owned = ct.to_string();

        for (offset, guard) in guards.into_iter().enumerate() {
            let idx = (start + offset) % upstreams.len();
            let tx_c = tx.clone();
            let up = upstreams[idx].clone();
            let pool_c = pool.clone();
            let path_c = path_owned.clone();
            let ct_c = ct_owned.clone();
            let body_c = Arc::clone(&body_arc);
            thread::spawn(move || {
                let _guard = guard;
                let left = deadline.saturating_duration_since(Instant::now());
                let res = if left.is_zero() {
                    Err("upstream delivery timed out".to_string())
                } else {
                    match pool_c.forward_http(&up, "POST", &path_c, &ct_c, "", &body_c, left) {
                        Ok(reply) if reply.0 >= 500 => Err(format!(
                            "upstream {up} returned {} {}",
                            reply.0, reply.1
                        )),
                        other => other,
                    }
                };
                let _ = tx_c.send(res);
            });
        }
        drop(tx);

        let mut accepted: Option<UpstreamHttpReply> = None;
        let mut first_4xx: Option<UpstreamHttpReply> = None;
        let mut last_err = String::new();
        for _ in 0..fanout {
            let wait = deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                if last_err.is_empty() {
                    last_err = "upstream delivery timed out".to_string();
                }
                break;
            }
            match rx.recv_timeout(wait) {
                Ok(Ok(reply)) if reply.0 < 400 => {
                    accepted = Some(reply);
                    let grace_until = Instant::now() + DUAL_DELIVERY_PEER_GRACE;
                    while let Some(rem) = grace_until.checked_duration_since(Instant::now()) {
                        if rem.is_zero() || rx.recv_timeout(rem).is_err() {
                            break;
                        }
                    }
                    break;
                }
                Ok(Ok(reply)) => {
                    if first_4xx.is_none() {
                        first_4xx = Some(reply);
                    }
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => {
                    if last_err.is_empty() {
                        last_err = "upstream delivery timed out".to_string();
                    }
                    break;
                }
            }
        }
        if let Some(reply) = accepted {
            Ok(reply)
        } else if let Some(reply) = first_4xx {
            Ok(reply)
        } else {
            let mut fallback = Err(format!("all upstream validators failed: {last_err}"));
            for offset in fanout..upstreams.len() {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let idx = (start + offset) % upstreams.len();
                match pool.forward_http(&upstreams[idx], "POST", upstream_path, ct, "", body, left)
                {
                    Ok(reply) if reply.0 < 500 => {
                        fallback = Ok(reply);
                        break;
                    }
                    Ok(reply) => {
                        last_err = format!(
                            "upstream {} returned {} {}",
                            upstreams[idx], reply.0, reply.1
                        );
                        fallback = Err(format!("all upstream validators failed: {last_err}"));
                    }
                    Err(e) => {
                        last_err = e;
                        fallback = Err(format!("all upstream validators failed: {last_err}"));
                    }
                }
            }
            fallback
        }
    };
    match res {
        Ok((status, reason, ct, cc, ra, resp_body)) => {
            write_http_response_with_headers(
                stream,
                status,
                &reason,
                &ct,
                cc.as_deref(),
                ra.as_deref(),
                &resp_body,
            );
        }
        Err(e) => {
            write_json(stream, 502, "Bad Gateway", json!({ "error": e }));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn proxy_to_validators(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    method: &str,
    upstream_path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) {
    proxy_to_validators_accept(
        stream,
        upstreams,
        rr_cursor,
        pool,
        method,
        upstream_path,
        content_type,
        "",
        body,
        timeout,
    );
}

#[allow(clippy::too_many_arguments)]
fn proxy_to_validators_accept(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    pool: &UpstreamKeepAlivePool,
    method: &str,
    upstream_path: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    timeout: Duration,
) {
    let tile = method == "GET"
        && !upstream_path.contains(['?', '#'])
        && !upstream_path.contains(".p/")
        && (upstream_path.starts_with("/rpc/tlog/tile/")
            || (upstream_path.starts_with("/rpc/mtc/") && upstream_path.contains("/tile/")));
    // Public immutable proofs share the bounded cache with sealed tiles. The
    // query and representation both affect the validator's finality evidence.
    let proof = method == "GET"
        && (upstream_path.starts_with("/rpc/tsa/")
            || upstream_path.starts_with("/rpc/timelock/")
            || (upstream_path.starts_with("/rpc/randomness/")
                && !upstream_path.starts_with("/rpc/randomness/latest")));
    let cache_key = if proof {
        format!(
            "{}|{upstream_path}",
            accept.to_ascii_lowercase().contains("application/cbor")
        )
    } else {
        upstream_path.to_owned()
    };
    if tile || proof {
        let hit = pool
            .inner
            .tiles
            .lock()
            .unwrap()
            .entries
            .get(&cache_key)
            .cloned();
        if let Some(hit) = hit.filter(|hit| hit.expires > Instant::now()) {
            return write_http_response_with_headers(
                stream,
                200,
                "OK",
                &hit.content_type,
                Some(&hit.cache_control),
                None,
                &hit.body,
            );
        }
    }
    match forward_with_failover_accept(
        upstreams,
        rr_cursor,
        pool,
        method,
        upstream_path,
        content_type,
        accept,
        body,
        timeout,
    ) {
        Ok((status, reason, ct, cc, ra, resp_body)) => {
            if status == 200
                && ra.is_none()
                && ((tile && ct == "application/octet-stream")
                    || (proof && matches!(ct.as_str(), "application/json" | "application/cbor")))
            {
                if let Some(policy) = &cc {
                    pool.inner.tiles.lock().unwrap().insert(
                        &cache_key,
                        &ct,
                        policy,
                        resp_body.as_slice().into(),
                    );
                }
            }
            write_http_response_with_headers(
                stream,
                status,
                &reason,
                &ct,
                cc.as_deref(),
                ra.as_deref(),
                &resp_body,
            );
        }
        Err(e) => {
            write_json(stream, 502, "Bad Gateway", json!({ "error": e }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus_node::{QtnConsensusState, QtnGenesisTemplate};
    use crate::mldsa_scheme::{default_simplex_namespace, MlDsa65PrivateKey, MlDsa65SimplexScheme};
    use crate::validator_rpc::spawn_validator_rpc_server;
    use commonware_cryptography::Signer as _;
    use commonware_utils::{ordered::Set, TryCollect};
    use fips204::traits::SerDes;
    use qtn_core::{
        chain_kernel::{
            derive_account_id, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
            SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
        },
        system_ops::SystemOp,
    };
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[test]
    fn immutable_tile_cache_respects_policy_and_memory_limit() {
        let mut cache = ImmutableTiles::default();
        let body: Arc<[u8]> = vec![42; 8192].into();
        for cc in [
            "no-store",
            "public, immutable",
            "private, max-age=10, immutable",
            "public, max-age=10",
        ] {
            cache.insert("/a", "application/octet-stream", cc, body.clone());
            assert!(cache.entries.is_empty());
        }
        for n in 0..4097 {
            cache.insert(
                &n.to_string(),
                "application/octet-stream",
                "public, max-age=31536000, immutable",
                body.clone(),
            );
        }
        assert_eq!(cache.bytes, 32 * 1024 * 1024);
        assert!(!cache.entries.contains_key("0"));
        assert!(Arc::ptr_eq(&cache.entries["4096"].body, &body));
    }

    #[test]
    fn mtc_edge_forwards_accept_and_only_reuses_immutable_tiles() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = stop.clone();
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream_hits = hits.clone();
        let server = thread::spawn(move || {
            crate::validator_rpc::serve_http(
                listener,
                &shutdown,
                MAX_RPC_BODY_BYTES,
                |stream, req| {
                    if req.path == "/rpc/mtc/track-a/1/checkpoint" {
                        assert_eq!(req.accept, "application/cbor");
                        write_http_response_with_headers(
                            stream,
                            200,
                            "OK",
                            "application/cbor",
                            Some("no-store"),
                            None,
                            &[0xa0],
                        );
                    } else if req.path.starts_with("/rpc/mtc/track-a/1/tile/") {
                        upstream_hits.fetch_add(1, Ordering::Relaxed);
                        write_http_response_with_headers(
                            stream,
                            200,
                            "OK",
                            "application/octet-stream",
                            Some("public, max-age=31536000, immutable"),
                            None,
                            &[9; 8192],
                        );
                    } else {
                        write_json(stream, 404, "Not Found", json!({}));
                    }
                },
            );
        });
        let edge = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://edge.example".into(),
            upstream_validators: vec![upstream],
            acme_upstream: None,
            upstream_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let addr = edge.local_addr.to_string();
        for _ in 0..2 {
            let (code, _, ct, cc, _, bytes) = forward_http_once_with_headers_and_accept(
                &addr,
                "GET",
                "/mtc/track-a/1/checkpoint",
                "",
                "application/cbor",
                &[],
                Duration::from_secs(3),
            )
            .unwrap();
            assert_eq!(code, 200);
            assert_eq!(ct, "application/cbor");
            assert_eq!(cc.as_deref(), Some("no-store"));
            assert_eq!(bytes, [0xa0]);
            let (code, _, _, cc, bytes) = forward_http_once_with_cache(
                &addr,
                "GET",
                "/mtc/track-a/1/tile/0/000",
                "",
                &[],
                Duration::from_secs(3),
            )
            .unwrap();
            assert_eq!(code, 200);
            assert_eq!(cc.as_deref(), Some("public, max-age=31536000, immutable"));
            assert_eq!(bytes, [9; 8192]);
        }
        edge.shutdown();
        stop.store(true, Ordering::Release);
        server.join().unwrap();
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn backup_receives_transaction_while_primary_is_stalled() {
        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let backup = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstreams = [
            stalled.local_addr().unwrap().to_string(),
            backup.local_addr().unwrap().to_string(),
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown = stop.clone();
        let server = thread::spawn(move || {
            crate::validator_rpc::serve_http(
                backup,
                &shutdown,
                MAX_RPC_BODY_BYTES,
                |stream, req| {
                    assert_eq!(req.body, b"tx");
                    write_json(stream, 202, "Accepted", json!({"accepted": true}));
                },
            );
        });
        let reply = deliver_to_primary_and_backup(
            &upstreams,
            &UpstreamKeepAlivePool::new(),
            0,
            1,
            "/rpc/tx",
            b"tx",
            Instant::now() + Duration::from_millis(500),
        );
        stop.store(true, Ordering::Release);
        server.join().unwrap();
        assert_eq!(reply.unwrap().0, 202);
    }

    #[test]
    fn stalled_backup_does_not_block_healthy_primary_and_2xx_overrides_lagging_4xx() {
        let primary_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_backup = TcpListener::bind("127.0.0.1:0").unwrap();
        let lagging_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstreams = [
            primary_listener.local_addr().unwrap().to_string(),
            stalled_backup.local_addr().unwrap().to_string(),
            lagging_listener.local_addr().unwrap().to_string(),
        ];
        // Hold accepted sockets on `stalled_backup` open without replying so it truly stalls.
        let stop = Arc::new(AtomicBool::new(false));
        let stop_stalled = Arc::clone(&stop);
        let stall_thread = thread::spawn(move || {
            let _ = stalled_backup.set_nonblocking(true);
            let mut held = Vec::new();
            while !stop_stalled.load(Ordering::Acquire) {
                if let Ok((s, _)) = stalled_backup.accept() {
                    held.push(s);
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        let stop_p = Arc::clone(&stop);
        let primary_srv = thread::spawn(move || {
            crate::validator_rpc::serve_http(
                primary_listener,
                &stop_p,
                MAX_RPC_BODY_BYTES,
                |stream, _req| {
                    write_json(stream, 202, "Accepted", json!({"accepted": true}));
                },
            );
        });
        let stop_l = Arc::clone(&stop);
        let lagging_srv = thread::spawn(move || {
            crate::validator_rpc::serve_http(
                lagging_listener,
                &stop_l,
                MAX_RPC_BODY_BYTES,
                |stream, _req| {
                    write_json(
                        stream,
                        400,
                        "Bad Request",
                        json!({"error": "unknown sender PasskeyAccount"}),
                    );
                },
            );
        });

        let pool = UpstreamKeepAlivePool::new();
        // 1. Healthy primary (0) + stalled backup (1) on a 3,000 ms deadline must return 202 in well under 800 ms!
        let t0 = Instant::now();
        let reply = deliver_to_primary_and_backup(
            &upstreams,
            &pool,
            0,
            1,
            "/rpc/tx",
            b"tx",
            Instant::now() + Duration::from_millis(3_000),
        )
        .unwrap();
        assert_eq!(reply.0, 202);
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "stalled backup must not block healthy primary for full 3s deadline (took {:?})",
            t0.elapsed()
        );

        // 2. Lagging primary (2 -> 400 Bad Request) + up-to-date backup (0 -> 202 Accepted) must return 202!
        let reply_lag = deliver_to_primary_and_backup(
            &upstreams,
            &pool,
            2,
            0,
            "/rpc/tx",
            b"tx",
            Instant::now() + Duration::from_millis(1_500),
        )
        .unwrap();
        assert_eq!(
            reply_lag.0, 202,
            "backup 202 Accepted must override lagging primary 400 Bad Request"
        );

        stop.store(true, Ordering::Release);
        primary_srv.join().unwrap();
        lagging_srv.join().unwrap();
        stall_thread.join().unwrap();
    }

    #[test]
    fn stateless_gateway_proxies_to_validator_with_failover_and_verifies_passkey_tx() {
        let sks: Vec<MlDsa65PrivateKey> = (0..4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x60 + i as u8; 32]))
            .collect();
        let pks: Vec<_> = sks.iter().map(|s| s.public_key()).collect();
        let participants: Set<_> = pks.iter().cloned().try_collect().unwrap();

        let alice_sk = MlDsa65PrivateKey::from_seed_bytes([0xAA; 32]);
        let alice_pk = alice_sk.public_key();
        let alice_acct =
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, alice_pk.as_array(), 0);

        let mut val_accts = BTreeMap::new();
        for pk in &pks {
            val_accts.insert(
                pk.clone(),
                derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0),
            );
        }
        let mut template = QtnGenesisTemplate::deterministic(
            DEFAULT_CHAIN_ID,
            0x7777,
            1_750_000_000_000,
            val_accts,
        );
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice_acct,
                add_bond_uqtn: 50 * MICRO_QTN,
                add_liquid_uqtn: 20 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        let mint_rate = chain.next_block_gas_mint_rate_uqtn();
        template.set_genesis_state_from_chain(&mut chain);

        let scheme =
            MlDsa65SimplexScheme::signer(default_simplex_namespace(), participants, sks[0].clone())
                .unwrap();
        let state = Arc::new(Mutex::new(QtnConsensusState::new(template, scheme)));

        // Bind a real validator RPC server on an ephemeral loopback port.
        let val_handle = spawn_validator_rpc_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&state),
            pks[0].clone(),
            None,
        )
        .unwrap();

        // Reserve a dead port (bind & drop) to test automatic upstream failover.
        let dead_port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();

        let gw_handle = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://edge.qtn.test".into(),
            upstream_validators: vec![dead_port.to_string(), val_handle.local_addr.to_string()],
            acme_upstream: None,
            upstream_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let gw = gw_handle.local_addr.to_string();

        // 1. /health reports stateless = true & holds_private_keys = false.
        let (st, _, _, body) =
            forward_http_once(&gw, "GET", "/health", "", &[], Duration::from_secs(2)).unwrap();
        assert_eq!(st, 200);
        let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(health["stateless"], true);
        assert_eq!(health["holds_private_keys"], false);

        // 2. /chain/account/{alice} fails over past dead_port to healthy validator.
        let acct_path = format!("/chain/account/{alice_acct}");
        let (st, _, _, body) =
            forward_http_once(&gw, "GET", &acct_path, "", &[], Duration::from_secs(2)).unwrap();
        assert_eq!(st, 200);
        let acct_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(acct_json["liquid_uqtn"], 20 * MICRO_QTN);
        assert_eq!(acct_json["pq_lock"], true);

        // 3. Valid Passkey-signed tx submitted via stateless gateway lands in validator mempool.
        let alice_fips_sk =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*alice_sk.raw_sk_bytes()).unwrap();
        let tx = sign_passkey_tx(
            alice_acct,
            "alice-pq",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice_acct,
                gas_amount: 10,
                max_burn_uqtn: 15 * mint_rate,
            },
            Some(&alice_fips_sk),
            None,
        );
        let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
        let (st, _, _, body) = forward_http_once(
            &gw,
            "POST",
            "/chain/tx",
            "application/cbor",
            &tx_cbor,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st, 202);
        let tx_resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(tx_resp["accepted"], true);
        assert_eq!(tx_resp["deduplicated"], false);

        // 4. Forged tx signature is rejected (400) by validator RPC through gateway.
        let mut forged = tx.clone();
        forged.nonce = 2; // invalidates COSE_Sign1 over payload
        let forged_cbor = cbor2::to_canonical_vec(&forged).unwrap();
        let (st, _, _, _) = forward_http_once(
            &gw,
            "POST",
            "/chain/tx",
            "application/cbor",
            &forged_cbor,
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(st, 400);

        gw_handle.shutdown();
        val_handle.shutdown();
    }

    #[test]
    fn participant_routes_follow_validator_indices_not_flag_order() {
        let mut raw = [0u8; 16];
        raw[0] = 4; // primary = 4 % 3 = 1, backup = 2
        let sender = qtn_core::account_id::AccountId::from_bytes(raw);
        // `--validators` lists participants 2, 0, 1.
        let slots = [Some(1), Some(2), Some(0)];
        assert_eq!(route_by_participant_slots(&slots, &sender, 3), (2, 0));
        // Without a resolved mapping the gateway hashes over its upstreams.
        assert_eq!(route_by_participant_slots(&[], &sender, 3), (1, 2));
        // An unconfigured primary leaves the backup plus one other upstream.
        assert_eq!(
            route_by_participant_slots(&[Some(1), None, Some(0)], &sender, 2),
            (0, 1)
        );
    }

    #[test]
    fn wave_l1_4_gateway_keepalive_pool_and_sender_hashed_batch_dual_delivery() {
        let mut sks: Vec<MlDsa65PrivateKey> = (0..3)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x71 + i as u8; 32]))
            .collect();
        // Configure upstreams in reverse participant order: the gateway must still deliver to
        // each sender's primary and backup validators (`RFC-004` §6.1).
        sks.sort_by_key(|sk| std::cmp::Reverse(sk.public_key()));
        let pks: Vec<_> = sks.iter().map(|s| s.public_key()).collect();
        let participants: Set<_> = pks.iter().cloned().try_collect().unwrap();
        let ordered: Vec<_> = participants.iter().cloned().collect();
        let upstream_of = |participant: usize| {
            pks.iter()
                .position(|pk| *pk == ordered[participant])
                .unwrap()
        };

        let user_seeds = [[0xA1; 32], [0xB2; 32], [0xC3; 32]];
        let user_sks: Vec<MlDsa65PrivateKey> = user_seeds
            .iter()
            .map(|s| MlDsa65PrivateKey::from_seed_bytes(*s))
            .collect();
        let user_accts: Vec<_> = user_sks
            .iter()
            .map(|sk| {
                derive_account_id(
                    CosePasskeyAlg::MlDsa65PostQuantum,
                    sk.public_key().as_array(),
                    0,
                )
            })
            .collect();

        let mut val_accts = BTreeMap::new();
        for pk in &pks {
            val_accts.insert(
                pk.clone(),
                derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0),
            );
        }
        let mut template = QtnGenesisTemplate::deterministic(
            DEFAULT_CHAIN_ID,
            0x8888,
            1_750_000_000_000,
            val_accts,
        );
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        for (i, (&acct, sk)) in user_accts.iter().zip(user_sks.iter()).enumerate() {
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: acct,
                    add_bond_uqtn: 50 * MICRO_QTN,
                    add_liquid_uqtn: 50 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: format!("user-{i}"),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: sk.public_key().as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
        }
        let mint_rate = chain.next_block_gas_mint_rate_uqtn();
        template.set_genesis_state_from_chain(&mut chain);

        let mut states = Vec::new();
        let mut val_handles = Vec::new();
        let mut upstream_urls = Vec::new();
        for i in 0..3 {
            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                sks[i].clone(),
            )
            .unwrap();
            let st = Arc::new(Mutex::new(QtnConsensusState::new(template.clone(), scheme)));
            let h = spawn_validator_rpc_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&st),
                pks[i].clone(),
                None,
            )
            .unwrap();
            upstream_urls.push(h.local_addr.to_string());
            states.push(st);
            val_handles.push(h);
        }

        let gw_handle = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://edge-w4.qtn.test".into(),
            upstream_validators: upstream_urls,
            acme_upstream: None,
            upstream_timeout: Duration::from_secs(3),
        })
        .unwrap();
        let gw = gw_handle.local_addr.to_string();

        // 1. Single `POST /chain/tx` routes deterministically to `(primary, backup)` (2 of 3 validators, NOT all 3!).
        let fips0 =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[0].raw_sk_bytes()).unwrap();
        let tx0 = sign_passkey_tx(
            user_accts[0],
            "user-0",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: user_accts[0],
                gas_amount: 5,
                max_burn_uqtn: 10 * mint_rate,
            },
            Some(&fips0),
            None,
        );
        let tx0_cbor = cbor2::to_canonical_vec(&tx0).unwrap();
        let (st, _, _, _) = forward_http_once(
            &gw,
            "POST",
            "/chain/tx",
            "application/cbor",
            &tx0_cbor,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(st, 202);
        let (primary0, backup0) =
            crate::consensus_node::primary_backup_validators_for_sender(&user_accts[0], 3);
        let (p0, b0) = (upstream_of(primary0), upstream_of(backup0));
        assert_eq!(
            states[p0].lock().unwrap().local_validator_index(),
            Some(primary0 as u16)
        );
        let third0 = (0..3).find(|&i| i != p0 && i != b0).unwrap();
        assert_eq!(states[p0].lock().unwrap().mempool_len(), 1);
        assert_eq!(states[b0].lock().unwrap().mempool_len(), 1);
        assert_eq!(
            states[third0].lock().unwrap().mempool_len(),
            0,
            "non-(primary, backup) validator must receive 0 copies from gateway"
        );

        // 2. `POST /chain/tx/batch` groups heterogeneous senders by `(primary, backup)` over Keep-Alive,
        //    preserves caller input order, and handles mixed valid + invalid txs!
        let fips1 =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[1].raw_sk_bytes()).unwrap();
        let fips2 =
            fips204::ml_dsa_65::PrivateKey::try_from_bytes(*user_sks[2].raw_sk_bytes()).unwrap();
        let b_tx1 = sign_passkey_tx(
            user_accts[1],
            "user-1",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: user_accts[1],
                gas_amount: 5,
                max_burn_uqtn: 10 * mint_rate,
            },
            Some(&fips1),
            None,
        );
        let mut forged_tx = b_tx1.clone();
        forged_tx.nonce = 99;
        let b_tx2 = sign_passkey_tx(
            user_accts[2],
            "user-2",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: user_accts[2],
                gas_amount: 5,
                max_burn_uqtn: 10 * mint_rate,
            },
            Some(&fips2),
            None,
        );
        // Include duplicate `tx0`, valid `b_tx1`, invalid `forged_tx`, valid `b_tx2`:
        let batch_vec = vec![tx0.clone(), b_tx1.clone(), forged_tx.clone(), b_tx2.clone()];
        let batch_cbor = cbor2::to_canonical_vec(&batch_vec).unwrap();
        let (st, _, _, body) = forward_http_once(
            &gw,
            "POST",
            "/chain/tx/batch",
            "application/cbor",
            &batch_cbor,
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(st, 202);
        let resp: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp["accepted_count"], 3);
        assert_eq!(resp["deduplicated_count"], 1);
        assert_eq!(resp["rejected_count"], 1);
        let results = resp["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["accepted"], true);
        assert_eq!(results[0]["deduplicated"], true);
        assert_eq!(
            results[0]["tx_digest_hex"],
            hex::encode(tx0.signing_digest())
        );
        assert_eq!(results[1]["accepted"], true);
        assert_eq!(results[1]["deduplicated"], false);
        assert_eq!(
            results[1]["tx_digest_hex"],
            hex::encode(b_tx1.signing_digest())
        );
        assert_eq!(results[2]["accepted"], false);
        assert_eq!(results[3]["accepted"], true);
        assert_eq!(
            results[3]["tx_digest_hex"],
            hex::encode(b_tx2.signing_digest())
        );

        // 3. Issue two `/gateway/status` probes and verify persistent HTTP/1.1 Keep-Alive connection reuse!
        let _ =
            forward_http_once(&gw, "GET", "/gateway/status", "", &[], Duration::from_secs(3))
                .unwrap();
        let (st, _, _, status_body) =
            forward_http_once(&gw, "GET", "/gateway/status", "", &[], Duration::from_secs(3))
                .unwrap();
        assert_eq!(st, 200);
        let gw_status: serde_json::Value = serde_json::from_slice(&status_body).unwrap();
        let reused = gw_status["keepalive_reused_connections"].as_u64().unwrap();
        assert!(
            reused >= 4,
            "UpstreamKeepAlivePool must reuse persistent HTTP/1.1 sockets across upstream calls (got reused={reused})"
        );

        gw_handle.shutdown();
        for h in val_handles {
            h.shutdown();
        }
    }

    #[test]
    fn threshold_post_fans_out_across_validators_and_tolerates_lagging_peer() {
        let lagging = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstreams = vec![
            lagging.local_addr().unwrap().to_string(),
            peer_a.local_addr().unwrap().to_string(),
            peer_b.local_addr().unwrap().to_string(),
        ];
        let stop = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));

        let mut servers = Vec::new();
        {
            let shutdown = stop.clone();
            servers.push(thread::spawn(move || {
                crate::validator_rpc::serve_http(lagging, &shutdown, MAX_RPC_BODY_BYTES, |s, _| {
                    write_json(
                        s,
                        400,
                        "Bad Request",
                        json!({"error": "head advanced, retry against new order"}),
                    );
                });
            }));
        }
        for listener in [peer_a, peer_b] {
            let shutdown = stop.clone();
            let hits_c = hits.clone();
            servers.push(thread::spawn(move || {
                crate::validator_rpc::serve_http(listener, &shutdown, MAX_RPC_BODY_BYTES, |s, req| {
                    assert_eq!(req.path, "/rpc/threshold");
                    assert_eq!(req.body, b"cmd");
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    write_json(s, 202, "Accepted", json!({"accepted": true}));
                });
            }));
        }

        let gw = spawn_gateway_edge_server(GatewayEdgeConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            upstream_validators: upstreams,
            acme_upstream: None,
            public_base_url: "http://127.0.0.1".into(),
            upstream_timeout: Duration::from_secs(2),
        })
        .unwrap();
        let gw_addr = gw.local_addr.to_string();

        let (status, _, _, _) = forward_http_once(
            &gw_addr,
            "POST",
            "/chain/threshold",
            "application/cbor",
            b"cmd",
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(status, 202);
        let deadline = Instant::now() + Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "both healthy peers should receive the threshold command fan-out"
        );

        gw.shutdown();
        stop.store(true, Ordering::SeqCst);
        for s in servers {
            let _ = s.join();
        }
    }
}
