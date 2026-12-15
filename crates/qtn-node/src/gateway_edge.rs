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
};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Configuration for a stateless `qtn-gateway` edge node.
#[derive(Clone, Debug)]
pub struct GatewayEdgeConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    /// Upstream `qtn-validator` RPC `host:port` endpoints (or `http://host:port`).
    pub upstream_validators: Vec<String>,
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
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: {ct_header}\r\n\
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

fn forward_with_failover(
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, String, String, Option<String>, Option<String>, Vec<u8>), String> {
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
        match forward_http_once_with_headers(&upstreams[idx], method, path, content_type, body, left)
        {
            Ok(response)
                if response.0 == 404
                    && method == "GET"
                    && (path.strip_prefix("/rpc/threshold/").is_some_and(|s| {
                        s.split('?')
                            .next()
                            .is_some_and(|id| id.parse::<u64>().is_ok())
                    }) || path.starts_with("/rpc/threshold/finality/")
                        || path.starts_with("/rpc/block/")
                        || path.starts_with("/rpc/randomness/")
                        || path.starts_with("/rpc/timelock/")) =>
            {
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
    let public_base_url = if config.public_base_url.trim().is_empty() {
        format!("http://{local_addr}")
    } else {
        config.public_base_url.trim_end_matches('/').to_string()
    };
    let timeout = config.upstream_timeout;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let rr_cursor = Arc::new(AtomicUsize::new(0));

    let join = thread::spawn(move || {
        crate::validator_rpc::serve_http(listener, &stop_bg, MAX_RPC_BODY_BYTES, |stream, req| {
            handle_gateway_connection(
                stream,
                req,
                &public_base_url,
                &upstreams,
                &rr_cursor,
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

fn handle_gateway_connection(
    stream: &mut TcpStream,
    req: SimpleHttpRequest,
    public_base_url: &str,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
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
                }),
            );
        }
        ("GET", "/gateway/status") => {
            let mut healthy = Vec::new();
            let mut unreachable = Vec::new();
            let mut max_height = 0u64;
            for u in upstreams {
                match forward_http_once(u, "GET", "/rpc/status", "", &[], timeout) {
                    Ok((200, _, _, body)) => {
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
                }),
            );
        }
        ("GET", "/acme/directory") => {
            write_json(
                stream,
                200,
                "OK",
                json!({
                    "newNonce": format!("{public_base_url}/acme/new-nonce"),
                    "newAccount": format!("{public_base_url}/acme/new-account"),
                    "newOrder": format!("{public_base_url}/acme/new-order"),
                    "revokeCert": format!("{public_base_url}/acme/revoke-cert"),
                    "keyChange": format!("{public_base_url}/acme/key-change"),
                    "meta": {
                        "version": env!("CARGO_PKG_VERSION"),
                        "architecture": "stateless-edge-proxy",
                        "holdsPrivateKeys": false,
                        "externalAccountRequired": false
                    }
                }),
            );
        }
        ("GET", "/chain/status") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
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
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/cert/") => {
            let upstream_path = append_query(
                format!("/rpc/cert/{}", &p["/chain/cert/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/state/proof/") => {
            let upstream_path = append_query(
                format!("/rpc/state/proof/{}", &p["/chain/state/proof/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/mmb/") => {
            let upstream_path = append_query(
                format!("/rpc/mmb/{}", &p["/chain/mmb/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/mtc/") => {
            let upstream_path = append_query(
                format!("/rpc/mtc/{}", &p["/mtc/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/randomness/") => {
            let upstream_path = append_query(
                format!("/rpc/randomness/{}", &p["/chain/randomness/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/timelock/") => {
            let upstream_path = append_query(
                format!("/rpc/timelock/{}", &p["/chain/timelock/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/block/") => {
            let upstream_path = append_query(
                format!("/rpc/block/{}", &p["/chain/block/".len()..]),
                &req.query,
            );
            proxy_to_validators(
                stream,
                upstreams,
                rr_cursor,
                "GET",
                &upstream_path,
                "",
                &[],
                timeout,
            );
        }
        ("GET", p) if p.starts_with("/chain/threshold/") => {
            let path = format!("/rpc/threshold/{}", &p["/chain/threshold/".len()..]);
            proxy_to_validators(stream, upstreams, rr_cursor, "GET", &path, "", &[], timeout)
        }
        ("POST", "/chain/threshold/order") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            "POST",
            "/rpc/threshold/order",
            &req.content_type,
            &req.body,
            timeout,
        ),
        ("POST", "/chain/threshold") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            "POST",
            "/rpc/threshold",
            &req.content_type,
            &req.body,
            timeout,
        ),
        ("POST", "/chain/tx") => proxy_to_validators(
            stream,
            upstreams,
            rr_cursor,
            "POST",
            "/rpc/tx",
            &req.content_type,
            &req.body,
            timeout,
        ),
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
fn proxy_to_validators(
    stream: &mut TcpStream,
    upstreams: &[String],
    rr_cursor: &AtomicUsize,
    method: &str,
    upstream_path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
) {
    match forward_with_failover(
        upstreams,
        rr_cursor,
        method,
        upstream_path,
        content_type,
        body,
        timeout,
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
}
