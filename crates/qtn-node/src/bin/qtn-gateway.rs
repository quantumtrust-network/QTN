//! `qtn-gateway` — Stateless Untrusted HTTP / ACME / Chain-RPC Edge Binary (`RFC-001` §4.2).
//!
//! Security & process isolation boundary:
//! - Holds **ZERO** private keys, **ZERO** signing shares, **ZERO** nonces, and **ZERO** mutable
//!   ledger state.
//! - Horizontally scalable behind any L4/L7 load balancer; proxies all Chain RPC queries and
//!   Passkey-signed transactions across `--validators` with automatic failover.

use qtn_node::gateway_edge::{spawn_gateway_edge_server, GatewayEdgeConfig};
use std::net::SocketAddr;
use std::time::Duration;

const USAGE: &str = "\
qtn-gateway — QuantumTrust Network Stateless Untrusted HTTP Edge Proxy

USAGE:
  qtn-gateway --validators <HOST:PORT,...> [OPTIONS]

OPTIONS:
  --validators <HOST:PORT,...>  Comma-separated upstream qtn-validator RPC endpoints (required)
  --acme-upstream <HOST:PORT>   Optional upstream ACME/PKI server for /acme/* & /pki/* proxying
  --bind <IP:PORT>              HTTP edge listen address (default: 127.0.0.1:8443)
  --public-url <URL>            Public base URL advertised in /acme/directory
  --timeout-ms <U64>            Per-upstream RPC timeout in milliseconds (default: 3000)
  -V, --version                 Print version
  -h, --help                    Show this help message
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut bind_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut validators_raw = String::new();
    let mut acme_upstream: Option<String> = None;
    let mut public_url = String::new();
    let mut timeout_ms: u64 = 3_000;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "-V" | "--version" => {
                println!("qtn-gateway {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                bind_addr = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--validators" => {
                idx += 1;
                validators_raw = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --validators requires comma-separated <HOST:PORT,...>");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--acme-upstream" => {
                idx += 1;
                acme_upstream = Some(args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --acme-upstream requires <HOST:PORT>");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--public-url" => {
                idx += 1;
                public_url = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --public-url requires a URL");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--timeout-ms" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --timeout-ms requires a u64");
                    std::process::exit(2);
                });
                timeout_ms = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --timeout-ms '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            other => {
                eprintln!("error: unknown option '{other}'\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    let upstream_validators: Vec<String> = validators_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if upstream_validators.is_empty() {
        eprintln!("error: --validators <HOST:PORT,...> is required\n\n{USAGE}");
        std::process::exit(2);
    }

    let handle = spawn_gateway_edge_server(GatewayEdgeConfig {
        bind_addr,
        public_base_url: public_url,
        upstream_validators: upstream_validators.clone(),
        acme_upstream,
        upstream_timeout: Duration::from_millis(timeout_ms),
    })
    .unwrap_or_else(|e| {
        eprintln!("error: failed to start qtn-gateway: {e}");
        std::process::exit(1);
    });

    println!(
        "qtn-gateway {} listening on {} | stateless=true | holds_private_keys=false | upstreams={:?}",
        env!("CARGO_PKG_VERSION"),
        handle.local_addr,
        upstream_validators,
    );

    // Park cleanly until terminated by SIGINT/SIGTERM.
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}
