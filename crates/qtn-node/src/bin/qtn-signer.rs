//! `qtn-signer` — Isolated L2 Threshold CA & `PQ-vetKD` Signer Binary
//! (`RFC-001` §4.2 & `RFC-002` §6).
//!
//! Security & process isolation boundary:
//! - Holds ONLY THIS replica's encrypted vault inside Commonware ping-pong [`Metadata`](commonware_storage::metadata::Metadata)
//!   (`ChaCha20-Poly1305` + Argon2id + `CRC32`) and its fixed-frame `CRC32`-verified
//!   append-only Nonce WAL (`journal::contiguous::fixed::Journal<E, ConsumedNonceFrame>`, `128 B`).
//! - Refuses `devnet_keys.cbor`. The status daemon has no signing RPC.
//! - The reported upstream height is diagnostic only. The worker library
//!   requires separate authenticated finality and state proofs for each action.

use commonware_cryptography::Signer as _;
use commonware_runtime::{tokio as cw_tokio, Runner as _, Supervisor as _};
use qtn_core::{
    chain_kernel::{derive_account_id, CosePasskeyAlg},
    committee::ThresholdKeySlot,
};
use qtn_node::{
    gateway_edge::forward_http_once,
    mldsa_scheme::MlDsa65PrivateKey,
    signer_vault::{IsolatedSignerVault, SignerVaultData},
};

use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const SIGNER_PARTITION_PREFIX: &str = "qtn-signer";

const USAGE: &str = "\
qtn-signer — QuantumTrust Network Isolated L2 Threshold & PQ-vetKD Signer

USAGE:
  qtn-signer --init-vault --vault-dir <DIR> --node-id <U32> [--slot root|ica|vetkd] [--epoch <U64>]
  qtn-signer --inspect-vault --vault-dir <DIR>
  qtn-signer --mpc-self-test
  qtn-signer --ceremony <PLAN.cbor> --vault-dir <DIR>
  qtn-signer --endorse-genesis <FILE> --expect-digest <HEX> --vault-dir <DIR>
  qtn-signer --worker --genesis <FILE> --chain-id <ID> --validators <PK@IP:PORT,...> --vault-dir <DIR> [--dev]
  qtn-signer --driver --validator-rpc <HOST:PORT> --worker-specs <JSON> [--gateway <HOST:PORT>] [--poll-ms <U64>]
  qtn-signer --vault-dir <DIR> --validator-rpc <HOST:PORT> [--bind <IP:PORT>]

OPTIONS:
  --vault-dir <DIR>            Directory holding Commonware Metadata vault & fixed::Journal Nonce WAL (default: ./qtn-signer-vault)
  --passphrase-file <PATH>     Read vault passphrase from a 0600/0400 file, FIFO, or systemd credential path (recommended)
  --passphrase-stdin           Read single-line vault passphrase from stdin (not compatible with --worker)
  --passphrase-env <ENV>       [Deprecated] Environment variable containing vault passphrase (default fallback: QTN_SIGNER_PASSPHRASE)
  --init-vault                 Generate fresh isolated ML-DSA-65 + ML-KEM-768 keys in encrypted Commonware Metadata vault
  --inspect-vault              Decrypt vault and print public identity metadata (zero secrets), then exit
  --mpc-self-test              Run the 3-of-5 self-test (requires --features simulation)
  --node-id <U32>              1-based replica NodeId for --init-vault (default: 1)
  --slot <root|ica|vetkd>      Threshold key slot for --init-vault (default: ica)
  --epoch <U64>                Initial committee epoch for --init-vault (default: 1)
  --endorse-genesis <FILE>     Verify this holder's DKG and output its GenesisMember vote
  --expect-digest <HEX>        Independently pinned 32-byte PublicGenesis digest
  --ceremony <PLAN.cbor>       Run one locally pinned DKG or nonce ceremony, output public CBOR
  --successor-peers <FILE>     Locally pinned candidate peer roster for the worker
  --worker                     Serve bounded CBOR jobs on a private stdin/stdout pipe
  --driver                     Drive vetKD and StrongBeacon orders by default
  --issuer-jobs <DIR>          Drive leaf and CRL orders for --slot ica|root using local IssuerJob inputs
  --replenish-vetkd <CAPACITY> Run with --worker and --mpc-peers on every holder, output CBOR tx payload
  --worker-specs <JSON>        JSON array of {node_id, vault_dir, passphrase_file, genesis, chain_id, validators, dev?} for --driver
  --gateway <HOST:PORT>        Target gateway/validator RPC for submitting /chain/threshold commands (default: --validator-rpc)
  --poll-ms <U64>              Polling interval in ms for --driver (default: 1000)
  --genesis <FILE>             Signed public genesis for the worker
  --chain-id <ID>              Independently pinned chain ID
  --validators <LIST>          Pinned validator public keys and RPC addresses
  --mpc-peers <FILE>           Local canonical CBOR NodeId -> Peer map for signing MPC
  --dev                        Worker only, allow 4..63 pinned loopback test validators
  --validator-rpc <HOST:PORT>  Upstream qtn-validator RPC endpoint to follow finalized L1 blocks
  --bind <IP:PORT>             Local status / signer health bind address (default: 127.0.0.1:27656)
  -V, --version                Print version
  -h, --help                   Show this help message
";

#[derive(Clone, Debug)]
enum PassphraseSource {
    File(PathBuf),
    Stdin,
    Env(String),
}

fn trim_single_trailing_newline(buf: &mut Vec<u8>) {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
}

fn read_passphrase_from_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat --passphrase-file {}: {e}", path.display()))?;
    #[cfg(unix)]
    if meta.is_file() {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "SECURITY_BOUNDARY: --passphrase-file {} has insecure permissions {:04o}; chmod 0600 or 0400 required",
                path.display(),
                mode
            ));
        }
    }
    let mut raw = Zeroizing::new(
        std::fs::read(path)
            .map_err(|e| format!("failed to read --passphrase-file {}: {e}", path.display()))?,
    );
    trim_single_trailing_newline(&mut raw);
    if raw.is_empty() {
        return Err(format!("--passphrase-file {} is empty", path.display()));
    }
    Ok(raw)
}

fn read_passphrase(src: &PassphraseSource) -> Zeroizing<Vec<u8>> {
    match src {
        PassphraseSource::File(path) => read_passphrase_from_file(path).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        }),
        PassphraseSource::Stdin => {
            use std::io::BufRead;
            let mut line = Zeroizing::new(String::new());
            if let Err(e) = std::io::stdin().lock().read_line(&mut line) {
                eprintln!("error: failed to read vault passphrase from stdin: {e}");
                std::process::exit(2);
            }
            let mut raw = Zeroizing::new(core::mem::take(&mut *line).into_bytes());
            trim_single_trailing_newline(&mut raw);
            if raw.is_empty() {
                eprintln!("error: vault passphrase read from --passphrase-stdin is empty");
                std::process::exit(2);
            }
            raw
        }
        PassphraseSource::Env(env_var) => match std::env::var(env_var) {
            Ok(val) if !val.is_empty() => {
                eprintln!(
                    "warning: [X-03] reading vault passphrase from environment variable '{env_var}' \
                     is deprecated (visible via process environ / child inheritance); prefer \
                     --passphrase-file <0600-PATH> or --passphrase-stdin"
                );
                Zeroizing::new(val.into_bytes())
            }
            _ => {
                eprintln!(
                    "error: pass --passphrase-file <0600-PATH> or --passphrase-stdin \
                     (or deprecated '{env_var}' env var)"
                );
                std::process::exit(2);
            }
        },
    }
}

fn ensure_secure_vault_dir(dir: &std::path::Path, create_if_missing: bool) -> Result<(), String> {
    if create_if_missing {
        if dir.exists()
            && std::fs::read_dir(dir)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err("new signer vault requires an empty directory".into());
        }
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("create_dir_all({}): {e}", dir.display()))?;
    }
    #[cfg(unix)]
    if dir.exists() {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 ({}): {e}", dir.display()))?;
    }
    Ok(())
}

fn parse_slot(raw: &str) -> Result<ThresholdKeySlot, String> {
    match raw.to_ascii_lowercase().as_str() {
        "root" => Ok(ThresholdKeySlot::Root),
        "ica" => Ok(ThresholdKeySlot::Ica),
        "vetkd" => Ok(ThresholdKeySlot::VetKd),
        other => Err(format!(
            "invalid --slot '{other}'; expected one of: root, ica, vetkd"
        )),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut vault_dir = PathBuf::from("./qtn-signer-vault");
    let mut passphrase_src: Option<PassphraseSource> = None;
    let mut ceremony = None;
    let mut worker = false;
    let mut replenish = None;
    let mut driver = false;
    let mut worker_specs_path: Option<PathBuf> = None;
    let mut issuer_jobs = None;
    let mut gateway_rpc: Option<String> = None;
    let mut poll_ms: u64 = 1_000;
    let mut endorse = None;
    let mut expected = None;
    let mut dev = false;
    let mut genesis = None;
    let mut validators = None;
    let mut mpc_peers = None;
    let mut successor_peers = None;
    let mut chain_id = None;
    let mut init_vault = false;
    let mut inspect_vault = false;
    let mut mpc_self_test = false;
    let mut node_id: u32 = 1;
    let mut key_slot = ThresholdKeySlot::Ica;
    let mut epoch: u64 = 1;
    let mut validator_rpc: Option<String> = None;
    let mut bind_addr: SocketAddr = "127.0.0.1:27656".parse().unwrap();

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "-V" | "--version" => {
                println!("qtn-signer {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--ceremony" => {
                ceremony = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--ceremony requires a file");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--endorse-genesis" | "--expect-digest" => {
                let Some(arg) = args.get(idx + 1) else {
                    eprintln!("missing argument");
                    std::process::exit(2)
                };
                if args[idx] == "--endorse-genesis" {
                    endorse = Some(arg.clone());
                } else {
                    expected = Some(arg.clone());
                }
                idx += 2;
            }
            "--replenish-vetkd" => {
                replenish = Some(
                    args.get(idx + 1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or_else(|| {
                            eprintln!("--replenish-vetkd requires a new total capacity");
                            std::process::exit(2);
                        }),
                );
                idx += 2;
            }
            "--worker" => {
                worker = true;
                idx += 1;
            }
            "--driver" => {
                driver = true;
                idx += 1;
            }
            "--issuer-jobs" => {
                issuer_jobs = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--issuer-jobs requires an input directory");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--worker-specs" => {
                worker_specs_path = Some(args.get(idx + 1).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("--worker-specs requires a JSON file path");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--gateway" => {
                gateway_rpc = Some(args.get(idx + 1).cloned().unwrap_or_else(|| {
                    eprintln!("--gateway requires <HOST:PORT>");
                    std::process::exit(2)
                }));
                idx += 2;
            }
            "--poll-ms" => {
                poll_ms = args
                    .get(idx + 1)
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|ms| *ms >= 100)
                    .unwrap_or_else(|| {
                        eprintln!("--poll-ms requires an integer >= 100");
                        std::process::exit(2)
                    });
                idx += 2;
            }
            "--dev" => {
                dev = true;
                idx += 1;
            }
            "--validators" | "--chain-id" | "--genesis" | "--mpc-peers" | "--successor-peers" => {
                let Some(arg) = args.get(idx + 1) else {
                    eprintln!("missing value for {}", args[idx]);
                    std::process::exit(2)
                };
                let dest = match args[idx].as_str() {
                    "--validators" => &mut validators,
                    "--chain-id" => &mut chain_id,
                    "--mpc-peers" => &mut mpc_peers,
                    "--successor-peers" => &mut successor_peers,
                    _ => &mut genesis,
                };
                *dest = Some(arg.clone());
                idx += 2;
            }
            "--init-vault" => {
                init_vault = true;
                idx += 1;
            }
            "--inspect-vault" => {
                inspect_vault = true;
                idx += 1;
            }
            "--mpc-self-test" => {
                mpc_self_test = true;
                idx += 1;
            }
            "--vault-dir" => {
                idx += 1;
                vault_dir = PathBuf::from(args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --vault-dir requires a path");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--passphrase-file" => {
                idx += 1;
                let p = args.get(idx).map(PathBuf::from).unwrap_or_else(|| {
                    eprintln!("error: --passphrase-file requires a path");
                    std::process::exit(2);
                });
                if passphrase_src.replace(PassphraseSource::File(p)).is_some() {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--passphrase-stdin" => {
                if passphrase_src.replace(PassphraseSource::Stdin).is_some() {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--passphrase-env" => {
                idx += 1;
                let env_name = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --passphrase-env requires an env var name");
                    std::process::exit(2);
                });
                if passphrase_src
                    .replace(PassphraseSource::Env(env_name))
                    .is_some()
                {
                    eprintln!("error: specify at most one of --passphrase-file, --passphrase-stdin, --passphrase-env");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--node-id" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --node-id requires a u32");
                    std::process::exit(2);
                });
                node_id = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --node-id '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--slot" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --slot requires root|ica|vetkd");
                    std::process::exit(2);
                });
                key_slot = parse_slot(v).unwrap_or_else(|e| {
                    eprintln!("error: {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--epoch" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --epoch requires a u64");
                    std::process::exit(2);
                });
                epoch = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --epoch '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--validator-rpc" => {
                idx += 1;
                validator_rpc = Some(args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --validator-rpc requires <HOST:PORT>");
                    std::process::exit(2);
                }));
                idx += 1;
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
            other => {
                eprintln!("error: unknown option '{other}'\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    if issuer_jobs.is_some() && (!driver || key_slot == ThresholdKeySlot::VetKd)
        || (replenish.is_some() && !worker)
        || endorse.is_some() != expected.is_some()
        || [
            endorse.is_some(),
            ceremony.is_some(),
            worker,
            driver,
            init_vault,
            inspect_vault,
            mpc_self_test,
        ]
        .iter()
        .filter(|&&x| x)
        .count()
            > 1
        || (endorse.is_some() || worker || ceremony.is_some()) && validator_rpc.is_some()
        || !worker
            && (dev
                || mpc_peers.is_some()
                || successor_peers.is_some()
                || genesis.is_some()
                || chain_id.is_some()
                || validators.is_some())
    {
        eprintln!("conflicting signer modes or worker-only options");
        std::process::exit(2);
    }
    if driver {
        let upstream = validator_rpc.unwrap_or_else(|| {
            eprintln!("error: --driver requires --validator-rpc <HOST:PORT>");
            std::process::exit(2);
        });
        let specs_file = worker_specs_path.unwrap_or_else(|| {
            eprintln!("error: --driver requires --worker-specs <JSON>");
            std::process::exit(2);
        });
        let submit_target = gateway_rpc.unwrap_or_else(|| upstream.clone());
        if let Err(e) = run_autonomous_order_driver(
            &upstream,
            &submit_target,
            &specs_file,
            poll_ms,
            issuer_jobs.map(|p| (key_slot, p)),
        ) {
            eprintln!("qtn-signer --driver stopped: {e}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(not(feature = "simulation"))]
    if mpc_self_test {
        eprintln!("--mpc-self-test requires a build with --features simulation");
        std::process::exit(2);
    }
    #[cfg(feature = "simulation")]
    if mpc_self_test {
        use qtn_node::mpc_offline::ProfileP2CommitteeRuntime;
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;
        let mut rng = ChaCha20Rng::seed_from_u64(0x5174_6E50);
        let mut keys = BTreeMap::new();
        for id in 1..=5u32 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&id.to_be_bytes());
            seed[4] = 0xA4;
            keys.insert(id, MlDsa65PrivateKey::from_seed_bytes(seed));
        }
        let mut rt = ProfileP2CommitteeRuntime::bootstrap_dealerless(
            "qtn-mpc-selftest",
            "selftest-ica",
            2,
            3,
            5,
            keys,
            &mut rng,
        )
        .unwrap_or_else(|e| {
            eprintln!("error: Profile P2 dealerless DKG failed: {e}");
            std::process::exit(1);
        });
        let (bundle, _) = rt
            .preprocess_offline_bundle(16, &mut rng)
            .unwrap_or_else(|e| {
                eprintln!("error: Profile P2 offline Nonce MPC failed: {e}");
                std::process::exit(1);
            });
        let tbs = b"qtn-signer Profile P2 self-test TBS";
        let (sig, report, _) = rt
            .sign_private(&bundle, &[1, 3, 5], tbs, b"", &mut rng)
            .unwrap_or_else(|e| {
                eprintln!("error: Profile P2 private rejection signing failed: {e:?}");
                std::process::exit(1);
            });
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "status": "ok",
                "protocol_version": 21,
                "signing_ready": false,
                "mpc_profile": "profile-p2-in-process-simulation",
                "committee": "3-of-5",
                "simulation": true,
                "in_process_self_test": true,
                "private_rejection_mpc": true,
                "winning_slot": sig.winning_slot,
                "rejected_slots_zeroized": report.rejected_slots_zeroized,
                "opened_z_slots": report.opened_z_slots,
                "fips204_release_gate_verified": true,
            }))
            .unwrap()
        );
        return;
    }

    // Security invariant: refuse if the user pointed --vault-dir directly at a legacy devnet_keys.cbor.
    if vault_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "devnet_keys.cbor")
        || vault_dir.join("devnet_keys.cbor").exists()
    {
        eprintln!(
            "error: SECURITY_BOUNDARY: qtn-signer refuses legacy devnet_keys.cbor; use an isolated --vault-dir"
        );
        std::process::exit(2);
    }

    if let Err(e) = ensure_secure_vault_dir(&vault_dir, init_vault) {
        eprintln!(
            "error: failed to enforce 0700 permissions on --vault-dir {}: {e}",
            vault_dir.display()
        );
        std::process::exit(1);
    }

    if worker && matches!(passphrase_src, Some(PassphraseSource::Stdin)) {
        eprintln!("error: --passphrase-stdin cannot be combined with --worker (stdin carries CBOR jobs); use --passphrase-file");
        std::process::exit(2);
    }
    let resolved_passphrase_src =
        passphrase_src.unwrap_or_else(|| PassphraseSource::Env("QTN_SIGNER_PASSPHRASE".to_string()));
    let passphrase = read_passphrase(&resolved_passphrase_src);
    let vault_dir_display = vault_dir.display().to_string();
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(vault_dir);
    let runner = cw_tokio::Runner::new(rt_cfg);

    if init_vault {
        let max_id = if key_slot == ThresholdKeySlot::Root {
            16
        } else {
            13
        };
        if epoch == 0 || !(1..=max_id).contains(&node_id) {
            eprintln!("error: --epoch must be positive and --node-id in 1..={max_id}");
            std::process::exit(2);
        }
        runner.start(|context| async move {
            let data = SignerVaultData::generate_fresh(
                node_id,
                key_slot,
                epoch,
                Vec::new(),
                Vec::new(),
                BTreeMap::new(),
            );
            let vault = IsolatedSignerVault::create(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                data,
                &passphrase,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("error: failed to initialize signer vault in {vault_dir_display}: {e}");
                std::process::exit(1);
            });
            let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
            println!("initialized isolated Commonware signer vault at {vault_dir_display}");
            println!("node_id={}", vault.data.node_id);
            println!("key_slot={:?}", vault.data.key_slot);
            println!("epoch={}", vault.data.epoch);
            println!("signer_account_id={acct}");
            println!("auth_ml_dsa_65_pk_hex={}", hex::encode(auth_pk.as_array()));
            println!("kem_ml_kem_768_ek_hex={}", hex::encode(&vault.data.kem_ek));
        });
        return;
    }

    if inspect_vault {
        runner.start(|context| async move {
            let vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("error: failed to open signer vault in {vault_dir_display}: {e}");
                std::process::exit(1);
            });
            let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "role": "qtn-signer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node_id": vault.data.node_id,
                    "key_slot": format!("{:?}", vault.data.key_slot),
                    "epoch": vault.data.epoch,
                    "signer_account_id": acct.to_string(),
                    "auth_ml_dsa_65_pk_hex": hex::encode(auth_pk.as_array()),
                    "kem_ml_kem_768_ek_hex": hex::encode(&vault.data.kem_ek),
                    "has_active_share": vault.data.has_active_share(),
                    "pairwise_peers": vault.data.pairwise_seeds.len(),
                    "wal_backend": "commonware::journal::contiguous::fixed::Journal<ConsumedNonceFrame>",
                    "wal_frame_bytes": 128,
                    "wal_frames_total": vault.wal_frame_count(),
                    "wal_consumed_bundles": vault.consumed_bundle_count(),
                    "wal_consumed_vetkd_sessions": vault.consumed_vetkd_count(),
                    "blind_signing_allowed": false,
                    "protocol_version": 21, "signing_ready": vault.data.has_active_share(), "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "vetkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                }))
                .unwrap()
            );
        });
        return;
    }

    if let Some(path) = endorse {
        let result: Result<(), String> = runner.start(|context| async move {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let digest = hex::decode(expected.ok_or("missing approved digest")?)
                .map_err(|_| "invalid digest")?
                .try_into()
                .map_err(|_| "expected a 32-byte digest")?;
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            let vote = vault.endorse_genesis(&bytes, digest).await?;
            std::io::stdout()
                .write_all(&vote)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("genesis endorsement refused: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Some(path) = ceremony {
        let result: Result<(), String> = runner.start(|context| async move {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let plan: qtn_node::ceremony_net::Network =
                qtn_zk::threshold::decode(&bytes, 256 * 1024)?;
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            let output = plan.execute(&mut vault, &passphrase).await?;
            let public = cbor2::to_canonical_vec(&output).map_err(|e| e.to_string())?;
            std::io::stdout()
                .write_all(&public)
                .map_err(|e| e.to_string())
        });
        if let Err(e) = result {
            eprintln!("ceremony aborted: {e}");
            std::process::exit(1);
        }
        return;
    }
    if worker {
        let (Some(genesis), Some(chain), Some(pins)) = (genesis, chain_id, validators) else {
            eprintln!("--worker requires --genesis, --chain-id and --validators");
            std::process::exit(2)
        };
        let config = std::fs::read(genesis)
            .map_err(|e| e.to_string())
            .and_then(|raw| {
                qtn_node::worker_rpc::WorkerNetwork::load(&chain, &raw, &pins, dev).and_then(|w| {
                    let w = if let Some(path) = successor_peers {
                        w.with_successor_peers(&std::fs::read(path).map_err(|e| e.to_string())?)?
                    } else {
                        w
                    };
                    match mpc_peers {
                        Some(path) => {
                            w.with_peers(&std::fs::read(path).map_err(|e| e.to_string())?)
                        }
                        None => Ok(w),
                    }
                })
            })
            .unwrap_or_else(|e| {
                eprintln!("invalid worker network: {e}");
                std::process::exit(2)
            });
        let result: Result<(), String> = runner.start(|context| async move {
            let mut vault = IsolatedSignerVault::open(
                context.child("vault"),
                SIGNER_PARTITION_PREFIX,
                &passphrase,
            )
            .await?;
            config.reconcile_rotation(&mut vault, &passphrase).await?;
            config.reconcile_pool(&mut vault, &passphrase).await?;
            if let Some(capacity) = replenish {
                let op = config
                    .replenish_pool(&mut vault, &passphrase, capacity)
                    .await?;
                let raw = cbor2::to_canonical_vec(&op).map_err(|e| e.to_string())?;
                return std::io::stdout().write_all(&raw).map_err(|e| e.to_string());
            }
            config
                .serve(&mut vault, &passphrase, std::io::stdin(), std::io::stdout())
                .await
        });
        if let Err(e) = result {
            eprintln!("signer worker stopped: {e}");
            std::process::exit(1);
        }
        return;
    }

    let upstream_rpc = validator_rpc.unwrap_or_else(|| {
        eprintln!("error: --validator-rpc <HOST:PORT> is required in daemon mode");
        std::process::exit(2);
    });
    let upstream_clean = upstream_rpc
        .trim()
        .strip_prefix("http://")
        .or_else(|| upstream_rpc.trim().strip_prefix("https://"))
        .unwrap_or(upstream_rpc.trim())
        .trim_end_matches('/')
        .to_string();

    runner.start(|context| async move {
        let vault = IsolatedSignerVault::open(
            context.child("vault"),
            SIGNER_PARTITION_PREFIX,
            &passphrase,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: failed to open signer vault in {vault_dir_display}: {e}");
            std::process::exit(1);
        });
        let auth_pk = MlDsa65PrivateKey::from_seed_bytes(*vault.data.auth_sk_seed).public_key();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, auth_pk.as_array(), 0);
        let node_id = vault.data.node_id;
        let epoch = vault.data.epoch;
        let consumed_bundles = vault.consumed_bundle_count();
        let consumed_vetkd = vault.consumed_vetkd_count();
        let wal_frames = vault.wal_frame_count();
        let has_active_share = vault.data.has_active_share();

        let listener = TcpListener::bind(bind_addr).unwrap_or_else(|e| {
            eprintln!("error: bind qtn-signer status listener {bind_addr}: {e}");
            std::process::exit(1);
        });
        println!(
            "qtn-signer {} running | node_id={} | epoch={} | account={} | bind={} | validator_rpc={} | wal_frames={} | no_blind_signing=true",
            env!("CARGO_PKG_VERSION"),
            node_id,
            epoch,
            acct,
            listener.local_addr().unwrap(),
            upstream_clean,
            wal_frames,
        );

        let (done_tx, done_rx) = futures::channel::oneshot::channel::<()>();
        std::thread::spawn(move || {
            qtn_node::validator_rpc::serve_http(listener,&std::sync::atomic::AtomicBool::new(false),0,|stream,req|{
                if !qtn_node::validator_rpc::read_signer_status_request(stream,&req){return;}
                let validator_height = match forward_http_once(
                    &upstream_clean,
                    "GET",
                    "/rpc/status",
                    "",
                    &[],
                    Duration::from_secs(2),
                ) {
                    Ok((200, _, _, body)) => serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|v| v.get("height").and_then(|h| h.as_u64())),
                    _ => None,
                };
                let payload = serde_json::to_vec(&json!({
                    "status": "ok",
                    "role": "qtn-signer",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node_id": node_id,
                    "epoch": epoch,
                    "signer_account_id": acct.to_string(),
                    "blind_signing_allowed": false,
                    "has_active_share": has_active_share,
                    "protocol_version": 21, "signing_ready": has_active_share, "mpc_profile": "profile-p2-v3",
                    "dealerless_nonce_mpc": true,
                    "private_rejection_mpc": true,
                    "vetkd_extract_share_air": "plonky3-koalabear-mp12-112x4096",
                    "wal_backend": "commonware::journal::contiguous::fixed::Journal<ConsumedNonceFrame>",
                    "wal_frame_bytes": 128,
                    "wal_frames_total": wal_frames,
                    "wal_consumed_bundles": consumed_bundles,
                    "wal_consumed_vetkd_sessions": consumed_vetkd,
                    "validator_height": validator_height,
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                qtn_node::validator_rpc::write_http_response(stream,200,"OK","application/json",&payload);
            });
            let _ = done_tx.send(());
        });
        let _ = done_rx.await;
    });
}

#[derive(serde::Deserialize)]
struct DriverWorkerSpec {
    node_id: u32,
    vault_dir: String,
    passphrase_file: String,
    genesis: String,
    chain_id: String,
    validators: String,
    #[serde(default)]
    mpc_peers: Option<String>,
    #[serde(default)]
    dev: bool,
}

fn strip_http_prefix(raw: &str) -> String {
    raw.trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or(raw.trim())
        .trim_end_matches('/')
        .to_string()
}

use qtn_core::threshold::{Action, Command as ThresholdCommand, Id, VetKdAggregatedReceipt};
use qtn_node::worker_rpc::{self, Job, Reply};
use std::{
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    time::Instant,
};

// One bounded mailbox per worker. The supervisor can kill a wedged child
// even while the pipe thread is blocked in read_exact or write_all.
struct DriverWorker {
    child: Child,
    auth: Option<serde_bytes::ByteArray<{ qtn_core::ring::PK_BYTES }>>,
    requests: mpsc::SyncSender<Arc<Vec<u8>>>,
    replies: mpsc::Receiver<Result<Reply, String>>,
}
impl Drop for DriverWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl DriverWorker {
    fn start(sp: &DriverWorkerSpec) -> Result<Self, String> {
        let auth = if let Some(path) = &sp.mpc_peers {
            let peers: BTreeMap<u32, qtn_node::ceremony_net::Peer> = qtn_zk::threshold::decode(
                &std::fs::read(path).map_err(|e| e.to_string())?,
                128 * 1024,
            )?;
            Some(peers.get(&sp.node_id).ok_or("missing worker pin")?.auth)
        } else {
            None
        };
        let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        cmd.arg("--worker")
            .arg("--vault-dir")
            .arg(&sp.vault_dir)
            .arg("--passphrase-file")
            .arg(&sp.passphrase_file)
            .arg("--genesis")
            .arg(&sp.genesis)
            .arg("--chain-id")
            .arg(&sp.chain_id)
            .arg("--validators")
            .arg(&sp.validators);
        if let Some(ref mp) = sp.mpc_peers {
            cmd.arg("--mpc-peers").arg(mp);
        }
        if sp.dev {
            cmd.arg("--dev");
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("worker {}: {e}", sp.node_id))?;
        let mut input = child.stdin.take().ok_or("no worker stdin")?;
        let mut output = child.stdout.take().ok_or("no worker stdout")?;
        let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
        let (tx, replies) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            while let Ok(frame) = rx.recv() {
                let reply = (|| {
                    input
                        .write_all(&frame)
                        .and_then(|_| input.flush())
                        .map_err(|e| e.to_string())?;
                    let bytes = worker_rpc::read_frame(&mut output)?.ok_or("worker exited")?;
                    qtn_zk::threshold::decode(&bytes, worker_rpc::MAX_JOB)
                })();
                let failed = reply.is_err();
                if tx.send(reply).is_err() || failed {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            auth,
            requests,
            replies,
        })
    }
}

type Workers = BTreeMap<u32, DriverWorker>;
fn exchange(workers: &mut Workers, ids: &[u32], job: &Job) -> Result<Vec<(u32, Reply)>, String> {
    let mut frame = Vec::new();
    worker_rpc::write_frame(&mut frame, job)?;
    let frame = Arc::new(frame);
    let mut replies = Vec::with_capacity(ids.len());
    let mut failure = None;
    // Mesh phases require every participant to connect before any peer can finish.
    let mesh = matches!(
        job,
        Job::Prepare { .. }
            | Job::CloseVetKd { .. }
            | Job::PrepareSampleG { .. }
            | Job::Refill { .. }
            | Job::RunVetKdSampleG { .. }
            | Job::ApproveDerivation { .. }
            | Job::WitnessBegin { .. }
            | Job::WitnessPart { .. }
            | Job::WitnessFinish { .. }
            | Job::Signing {
                step: worker_rpc::SigningStep::Evaluate | worker_rpc::SigningStep::Release { .. },
                ..
            }
    );
    let recovery = matches!(
        job,
        Job::Discard
            | Job::Status
            | Job::Signing {
                step: worker_rpc::SigningStep::Close,
                ..
            }
    );
    let non_proving_signing = matches!(
        job,
        Job::Signing {
            step: worker_rpc::SigningStep::Allocate { .. }
                | worker_rpc::SigningStep::Send { .. }
                | worker_rpc::SigningStep::Receive { .. }
                | worker_rpc::SigningStep::ApproveLock { .. },
            ..
        }
    );
    let fanout = if mesh || recovery || non_proving_signing {
        ids.len().max(1)
    } else {
        4
    };
    for group in ids.chunks(fanout) {
        let mut pending = Vec::new();
        let until = Instant::now()
            + Duration::from_secs(match job {
                Job::Status | Job::Discard => 3,
                Job::RunVetKdSampleG { .. } => 75,
                Job::Signing {
                    step: worker_rpc::SigningStep::Close,
                    ..
                } => 12,
                Job::Signing { .. } | Job::Prepare { .. } => 35,
                _ => 30,
            });
        for &id in group {
            if workers
                .get(&id)
                .is_some_and(|w| w.requests.try_send(frame.clone()).is_ok())
            {
                pending.push(id);
            } else {
                workers.remove(&id);
                failure = Some(format!("worker {id} unavailable"));
            }
        }
        // Drain every peer even if another refused, so cancellation cannot
        // consume a stale reply from the last round.
        // Poll the whole flight against one deadline. A hung pipe must not hide
        // completed replies, and a timed-out pipe must never be reused.
        while !pending.is_empty() {
            pending.retain(|&id| match workers[&id].replies.try_recv() {
                Ok(Ok(reply)) => {
                    replies.push((id, reply));
                    false
                }
                Err(mpsc::TryRecvError::Empty) if Instant::now() < until => true,
                _ => {
                    workers.remove(&id);
                    failure = Some(format!("worker {id} exited or timed out"));
                    false
                }
            });
            if !pending.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    if !matches!(job, Job::Status) {
        replies.sort_by_key(|(id, _)| *id);
    }
    // A failed transport may be replaced before authorization. A close
    // only needs a quorum. Every MPC barrier still requires all replies.
    if let Some(e) = failure {
        if !recovery
            && !matches!(
                job,
                Job::ApproveDerivation { .. }
                    | Job::PrepareSampleG { .. }
                    | Job::RunVetKdSampleG { .. }
                    | Job::CloseVetKd { .. }
                    | Job::Signing {
                        step: worker_rpc::SigningStep::Evaluate,
                        ..
                    }
            )
        {
            return Err(e);
        }
    }
    Ok(replies)
}

/// A missing pipe prevents a lock but does not erase another worker's complaint.
struct DirectedReplies {
    replies: Vec<(u32, Reply)>,
    failed: BTreeSet<u32>,
}

/// Encode the whole flight before sending. Once dispatched, drain and preserve
/// every completed reply, retiring failed pipes so no late reply can be reused.
fn exchange_each(
    workers: &mut Workers,
    requests: &[(u32, Job)],
    until: Instant,
) -> Result<DirectedReplies, String> {
    if requests.is_empty() || requests.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
        return Err("invalid directed worker order".into());
    }
    let mut encoded = Vec::with_capacity(requests.len());
    for (id, job) in requests {
        let mut frame = Vec::new();
        worker_rpc::write_frame(&mut frame, job)?;
        encoded.push((*id, Arc::new(frame)));
    }
    let mut replies = Vec::with_capacity(encoded.len());
    let mut pending = Vec::with_capacity(encoded.len());
    let mut failed = BTreeSet::new();
    if Instant::now() >= until {
        return Err("directed worker deadline expired before dispatch".into());
    }
    for (id, frame) in encoded {
        if workers
            .get(&id)
            .is_some_and(|w| w.requests.try_send(frame).is_ok())
        {
            pending.push(id);
        } else {
            workers.remove(&id);
            failed.insert(id);
        }
    }
    while !pending.is_empty() {
        pending.retain(|&id| match workers[&id].replies.try_recv() {
            Ok(Ok(reply)) => {
                replies.push((id, reply));
                false
            }
            Err(mpsc::TryRecvError::Empty) if Instant::now() < until => true,
            _ => {
                workers.remove(&id);
                failed.insert(id);
                false
            }
        });
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    replies.sort_by_key(|(id, _)| *id);
    Ok(DirectedReplies { replies, failed })
}

#[derive(Default)]
struct VetKdHealth {
    excluded: BTreeMap<u32, Instant>,
    preparing: Vec<(u32, u32)>,
    prepared: Option<Id>,
    next_prepare: Option<Instant>,
}

impl VetKdHealth {
    fn cancel_preparation(&mut self, workers: &mut Workers) {
        self.prepared = None;
        let old: Vec<_> = self
            .preparing
            .drain(..)
            .filter_map(|(id, pid)| workers.get(&id).filter(|w| w.child.id() == pid).map(|_| id))
            .collect();
        if !old.is_empty() {
            let _ = exchange(workers, &old, &Job::PrepareSampleG { signers: vec![] });
        }
    }

    fn poll_preparation(
        &mut self,
        workers: &mut Workers,
        ids: &[u32],
    ) -> Result<Option<Id>, String> {
        let replies = exchange(
            workers,
            ids,
            &Job::PrepareSampleG {
                signers: ids.to_vec(),
            },
        )?;
        self.observe(ids, &replies);
        if !replies.iter().map(|r| r.0).eq(ids.iter().copied()) {
            return Err("missing preparation worker".into());
        }
        let mut agreed = None;
        let mut complete = true;
        for (_, reply) in replies {
            match reply {
                Reply::SampleGPreparation { prepared: Some(d) } => {
                    if *agreed.get_or_insert(d) != d {
                        return Err("preparation transcript mismatch".into());
                    }
                }
                Reply::SampleGPreparation { prepared: None } => complete = false,
                Reply::Refused { reason } => return Err(reason),
                _ => return Err("unexpected SampleG preparation status".into()),
            }
        }
        Ok(agreed.filter(|_| complete))
    }

    fn preparation_failed(&mut self, workers: &mut Workers, threshold: usize, error: String) {
        self.cancel_preparation(workers);
        let now = Instant::now();
        let healthy = workers
            .keys()
            .filter(|id| self.excluded.get(*id).is_none_or(|until| *until <= now))
            .count();
        let delay = if healthy >= threshold { 2 } else { 30 };
        self.next_prepare = Some(now + Duration::from_secs(delay));
        eprintln!("[driver] SampleG preparation failed, retry in {delay}s: {error}");
    }

    fn precompute(&mut self, workers: &mut Workers, threshold: usize) {
        if threshold < 3
            || workers.len() < threshold
            || self.next_prepare.is_some_and(|t| Instant::now() < t)
        {
            return;
        }
        let mut ids = self.candidates(workers.keys().copied(), threshold, 0);
        ids.truncate(threshold);
        ids.sort_unstable();
        let group: Vec<_> = ids
            .iter()
            .map(|&id| (id, workers[&id].child.id()))
            .collect();
        if group != self.preparing {
            self.cancel_preparation(workers);
            self.preparing = group;
        }
        if self.prepared.is_some() {
            return;
        }
        self.next_prepare = Some(Instant::now() + Duration::from_secs(1));
        match self.poll_preparation(workers, &ids) {
            Ok(ready) => self.prepared = ready,
            Err(e) => self.preparation_failed(workers, threshold, e),
        }
    }

    /// An order can arrive between the worker completing preparation and the
    /// next idle poll. Query the original processes once, without waiting for
    /// unfinished sampling. Never transfer material across a process restart.
    fn take_preparation(&mut self, workers: &mut Workers, signers: &[u32]) -> Option<Id> {
        if self.preparing.len() != signers.len()
            || self
                .preparing
                .iter()
                .zip(signers)
                .any(|(&(id, pid), &selected)| {
                    id != selected || workers.get(&id).is_none_or(|w| w.child.id() != pid)
                })
        {
            self.cancel_preparation(workers);
            return None;
        }
        let ready = match self.prepared.take() {
            Some(d) => Some(d),
            None => match self.poll_preparation(workers, signers) {
                Ok(d) => d,
                Err(e) => {
                    self.preparation_failed(workers, signers.len(), e);
                    return None;
                }
            },
        };
        if ready.is_some() {
            self.preparing.clear();
        } else {
            self.cancel_preparation(workers);
        }
        ready
    }

    fn exclude(&mut self, id: u32) {
        self.excluded
            .insert(id, Instant::now() + Duration::from_secs(20));
    }

    fn candidates(
        &mut self,
        ids: impl Iterator<Item = u32>,
        threshold: usize,
        attempt: usize,
    ) -> Vec<u32> {
        self.excluded.retain(|_, until| *until > Instant::now());
        let (mut live, mut cooling): (Vec<_>, Vec<_>) =
            ids.partition(|id| !self.excluded.contains_key(id));
        cooling.sort_by_key(|id| self.excluded[id]);
        live.extend(cooling.drain(..threshold.saturating_sub(live.len()).min(cooling.len())));
        if !live.is_empty() {
            let n = live.len();
            let start = (attempt % n) * n.saturating_sub(threshold).max(1) % n;
            live.rotate_left(start);
        }
        live.extend(cooling);
        live
    }

    fn observe(&mut self, ids: &[u32], replies: &[(u32, Reply)]) {
        // A disconnected peer often causes every other participant to abort.
        // Keep peer reports local. A single reporter cannot eject a healthy peer.
        let mut reports = BTreeMap::<u32, BTreeSet<u32>>::new();
        for &id in ids {
            let Some((_, reply)) = replies.iter().find(|r| r.0 == id) else {
                self.exclude(id);
                continue;
            };
            let Reply::Refused { reason } = reply else {
                continue;
            };
            let Some(report) = reason.strip_prefix("mpc peer ") else {
                self.exclude(id);
                continue;
            };
            let Some((peers, _)) = report.split_once(':') else {
                continue;
            };
            let peers = peers
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(peers);
            for peer in peers
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
            {
                if peer != id && ids.contains(&peer) {
                    reports.entry(peer).or_default().insert(id);
                }
            }
        }
        let f = ids.len().saturating_sub(1) / 2;
        for (peer, reporters) in reports {
            if reporters.len() > f {
                self.exclude(peer);
            }
        }
    }
}

fn approve_derivation(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    call_id: u64,
    threshold: usize,
    offset: usize,
) -> Result<Action, String> {
    let mut candidates = health.candidates(workers.keys().copied(), threshold, offset);
    while candidates.len() >= threshold {
        let mut signers = candidates[..threshold].to_vec();
        signers.sort_unstable();
        let job = Job::ApproveDerivation {
            call_id,
            signers: signers.clone(),
        };
        let mut by_digest = BTreeMap::<Id, BTreeMap<_, _>>::new();
        for (id, reply) in exchange(workers, &signers, &job)? {
            if let Reply::Vote {
                node,
                digest,
                signature,
            } = reply
            {
                if node == id
                    && workers[&id].auth.as_ref().is_none_or(|pk| {
                        qtn_core::p2p_node::verify_threshold_vote(
                            id,
                            "AuthorizeVetKdAttempt",
                            &digest,
                            &signature,
                            pk,
                        )
                        .is_ok()
                    })
                {
                    by_digest.entry(digest).or_default().insert(id, signature);
                }
            }
        }
        let votes = by_digest
            .into_values()
            .max_by_key(|g| g.len())
            .unwrap_or_default();
        for &id in &signers {
            if !votes.contains_key(&id) {
                health.exclude(id);
            }
        }
        if votes.len() == threshold {
            return Ok(Action::AuthorizeVetKdAttempt { signers, votes });
        }
        // No session has been consumed yet. Replace unavailable holders
        // and ask everyone to approve the new, exact signer set.
        candidates.retain(|i| !signers.contains(i) || votes.contains_key(i));
    }
    Err("insufficient holders with the next perturbation slot".into())
}

fn derive_receipt(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    signers: &[u32],
    call_id: u64,
    decision: Id,
) -> Result<Action, String> {
    let start = Instant::now();
    let direct = signers.iter().all(|id| workers[id].auth.is_some()) && signers.len() >= 3;
    let shares = if direct {
        let prepared = health.take_preparation(workers, signers);
        let replies = exchange(
            workers,
            signers,
            &Job::RunVetKdSampleG {
                call_id,
                decision,
                prepared,
            },
        )?;
        health.observe(signers, &replies);
        if !replies.iter().map(|r| r.0).eq(signers.iter().copied()) {
            return Err("missing SampleG worker".into());
        }
        replies
            .into_iter()
            .map(|(id, r)| match r {
                Reply::Share { contribution } if contribution.node == id => Ok(contribution),
                Reply::Refused { reason } => Err(format!("worker {id}: {reason}")),
                _ => Err("invalid mesh contribution".into()),
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        health.cancel_preparation(workers);
        // Standalone pipe fixtures do not have a pinned mesh roster.
        worker_rpc::drive_vetkd_rounds(call_id, decision, |job| {
            let replies = exchange(workers, signers, job)?;
            health.observe(signers, &replies);
            Ok(replies)
        })?
        .0
    };
    let mut combined: Option<VetKdAggregatedReceipt> = None;
    for (id, reply) in worker_rpc::stream_witness(call_id, decision, &shares, |job| {
        let replies = exchange(workers, signers, job)?;
        health.observe(signers, &replies);
        Ok(replies)
    })? {
        let Reply::Witness { receipt } = reply else {
            return Err(format!("witness {id} refused"));
        };
        if receipt.witnesses.len() != 1 || !receipt.witnesses.contains_key(&id) {
            return Err("wrong witness".into());
        }
        if let Some(c) = combined.as_mut() {
            if c.contributions_root != receipt.contributions_root
                || c.output_digests != receipt.output_digests
                || c.aggregate != receipt.aggregate
            {
                return Err("witness aggregate mismatch".into());
            }
            c.witnesses.extend(receipt.witnesses);
        } else {
            combined = Some(receipt);
        }
    }
    eprintln!(
        "[driver] call={call_id} direct_mesh={direct} workers={} derive_and_witness_ms={}",
        signers.len(),
        start.elapsed().as_millis()
    );
    Ok(Action::DeliverVetKdReceipt {
        derivation: combined.ok_or("no witnesses")?,
    })
}

fn close_attempt(
    workers: &mut Workers,
    call_id: u64,
    decision: Id,
    threshold: usize,
) -> Result<Action, String> {
    let ids: Vec<_> = workers.keys().copied().collect();
    let replies = exchange(workers, &ids, &Job::CloseVetKd { call_id, decision })?;
    let votes = issuer::close_quorum(replies, threshold, |node, digest, sig| {
        workers.get(&node).is_some_and(|w| {
            w.auth.as_ref().is_none_or(|key| {
                qtn_core::p2p_node::verify_threshold_vote(
                    node,
                    "CloseThresholdAttempt",
                    digest,
                    sig,
                    key,
                )
                .is_ok()
            })
        })
    })?;
    Ok(Action::CloseThresholdAttempt { votes })
}

fn save_driver_command(path: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&temp).map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::rename(&temp, path))
        .and_then(|_| std::fs::File::open(path.parent().unwrap()).and_then(|dir| dir.sync_all()))
        .map_err(|e| format!("persist driver command: {e}"))
}

fn pending_command(
    workers: &mut Workers,
    health: &mut VetKdHealth,
    path: &std::path::Path,
    call_id: u64,
    threshold: usize,
    attempt: u64,
    decision: Option<Id>,
    order: &serde_json::Value,
) -> Result<Vec<u8>, String> {
    let saved = match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.to_string()),
    };
    if let Some(bytes) = saved.as_ref().filter(|b| !b.is_empty()) {
        let cmd: ThresholdCommand = qtn_zk::threshold::decode(bytes, 1024 * 1024)?;
        if cmd.call_id != call_id {
            return Err("wrong persisted call".into());
        }
        return Ok(bytes.clone());
    }
    let action = if let Some(decision) = decision {
        if saved.is_some() {
            // Crash or failed round after Begin. Only a fresh attempt may
            // consume more material. Never rerun the old derivation.
            close_attempt(workers, call_id, decision, threshold)?
        } else {
            let signers: Vec<u32> = serde_json::from_value(order["active_signers"].clone())
                .map_err(|e| e.to_string())?;
            if signers.len() != threshold || signers.windows(2).any(|x| x[0] >= x[1]) {
                return Err("missing assigned workers".into());
            }
            save_driver_command(path, &[])?;
            let missing: Vec<_> = signers
                .iter()
                .copied()
                .filter(|i| !workers.contains_key(i))
                .collect();
            if !missing.is_empty() {
                for id in missing {
                    health.exclude(id);
                }
                close_attempt(workers, call_id, decision, threshold)?
            } else {
                derive_receipt(workers, health, &signers, call_id, decision)?
            }
        }
    } else {
        approve_derivation(workers, health, call_id, threshold, attempt as usize)?
    };
    let bytes = cbor2::to_canonical_vec(&ThresholdCommand { call_id, action })
        .map_err(|e| e.to_string())?;
    save_driver_command(path, &bytes)?;
    Ok(bytes)
}

#[path = "signer/issuer.rs"]
mod issuer;

/// Produce a quorum-signed payload for the operator. No account key or
/// transaction nonce is entrusted to the background worker.
#[derive(Default)]
struct PoolScheduler {
    in_flight: bool,
    after: Option<Instant>,
    failures: u32,
}

impl PoolScheduler {
    fn cancel(&mut self, workers: &mut Workers) {
        if std::mem::take(&mut self.in_flight) {
            let all: Vec<_> = workers.keys().copied().collect();
            let _ = exchange(
                workers,
                &all,
                &Job::Refill {
                    capacity: 0,
                    finish: false,
                },
            );
        }
    }

    fn poll(
        &mut self,
        workers: &mut Workers,
        health: &mut VetKdHealth,
        count: usize,
        dir: &std::path::Path,
        epoch: u64,
        capacity: u64,
        remaining: u64,
    ) {
        let now = Instant::now();
        if remaining > worker_rpc::VETKD_LOW_WATER
            || self.after.is_some_and(|t| now < t)
            || capacity >= qtn_core::threshold::MASTER_LIMIT
        {
            return;
        }
        let target = capacity
            .saturating_add(worker_rpc::VETKD_LOW_WATER)
            .min(qtn_core::threshold::MASTER_LIMIT);
        let path = dir.join(format!("pool-{epoch}-{target}.cbor"));
        if path.is_file() {
            self.cancel(workers);
            return;
        }
        let ids: Vec<_> = workers.keys().copied().collect();
        if ids.len() != count {
            self.cancel(workers);
            self.failures = (self.failures + 1).min(5);
            let delay = 5 << self.failures;
            self.after = Some(Instant::now() + Duration::from_secs(delay));
            eprintln!(
                "[driver] vetKD pool refill failed ({remaining} slots remaining), retry in {delay}s: missing holder"
            );
            return;
        }
        health.cancel_preparation(workers);
        self.in_flight = true;
        let mut run = || -> Result<bool, String> {
            let replies = exchange(
                workers,
                &ids,
                &Job::Refill {
                    capacity: target,
                    finish: false,
                },
            )?;
            let mut ready = true;
            for (_, r) in replies {
                match r {
                    Reply::Refilling { pool_ready: done } => ready &= done,
                    Reply::Refused { reason } => return Err(reason),
                    _ => return Err("unexpected refill reply".into()),
                }
            }
            if !ready {
                return Ok(false);
            }
            let mut proposal = None;
            for (_, r) in exchange(
                workers,
                &ids,
                &Job::Refill {
                    capacity: target,
                    finish: true,
                },
            )? {
                match r {
                    Reply::Refilled { payload } => {
                        if proposal.as_ref().is_some_and(|old| old != &payload) {
                            return Err("pool payload disagreement".into());
                        }
                        proposal = Some(payload);
                    }
                    Reply::Refused { reason } => return Err(reason),
                    _ => return Err("unexpected pool completion".into()),
                }
            }
            let raw = proposal.ok_or("no pool votes")?;
            let payload: qtn_core::chain_kernel::SystemPrimitivePayload =
                qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB)?;
            if !matches!(payload,qtn_core::chain_kernel::SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                epoch:e,new_capacity:c,ref votes,..} if epoch==e && target==c && votes.keys().eq(ids.iter()))
            {
                return Err("wrong epoch, capacity or incomplete pool votes".into());
            }
            save_driver_command(&path, &raw)?;
            eprintln!(
                "[driver] vetKD pool ready for operator signing: {}",
                path.display()
            );
            Ok(true)
        };

        match run() {
            Ok(finished) => {
                self.in_flight = !finished;
                if finished {
                    self.failures = 0;
                }
                self.after = Some(Instant::now() + Duration::from_secs(1));
            }
            Err(e) => {
                self.cancel(workers);
                self.failures = (self.failures + 1).min(5);
                let delay = 5 << self.failures;
                self.after = Some(Instant::now() + Duration::from_secs(delay));
                eprintln!("[driver] vetKD pool refill failed ({remaining} slots remaining), retry in {delay}s: {e}");
            }
        }
    }
}

fn run_autonomous_order_driver(
    validator_rpc: &str,
    submit_target: &str,
    specs_path: &std::path::Path,
    poll_ms: u64,
    issuer_jobs: Option<(ThresholdKeySlot, PathBuf)>,
) -> Result<(), String> {
    let specs: Vec<DriverWorkerSpec> =
        serde_json::from_slice(&std::fs::read(specs_path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("worker specs: {e}"))?;
    let chain = &specs.first().ok_or("no worker specs")?.chain_id;
    let mut ids = std::collections::BTreeSet::new();
    if specs
        .iter()
        .any(|s| &s.chain_id != chain || !ids.insert(s.node_id))
    {
        return Err("worker specs require one chain and distinct IDs".into());
    }
    let upstream = strip_http_prefix(validator_rpc);
    let submit = strip_http_prefix(submit_target);
    let submit_path = if submit == upstream {
        "/rpc/threshold"
    } else {
        "/chain/threshold"
    };
    let dir = specs_path.with_extension("driver");
    std::fs::create_dir_all(&dir).map_err(|e| format!("driver outbox: {e}"))?;
    let mut workers = Workers::new();
    let mut retry = BTreeMap::<PathBuf, Instant>::new();
    let mut last_capacity = None;
    if let Some((slot, input)) = &issuer_jobs {
        if !input.is_dir() {
            return Err("missing issuer input directory".into());
        }
        eprintln!(
            "[driver] {slot:?} issuer coordinator, inputs {}",
            input.display()
        );
    } else {
        eprintln!("[driver] vetKD and StrongBeacon enabled. Use a separate --issuer-jobs driver for each issuer.");
    }
    let mut issuer = issuer::Scheduler::default();
    let mut health = VetKdHealth::default();
    let mut refill = PoolScheduler::default();
    loop {
        workers.retain(|_, w| matches!(w.child.try_wait(), Ok(None)));
        for sp in &specs {
            if let std::collections::btree_map::Entry::Vacant(entry) = workers.entry(sp.node_id) {
                match DriverWorker::start(sp) {
                    Ok(w) => {
                        entry.insert(w);
                    }
                    Err(e) => eprintln!("[driver] {e}"),
                }
            }
        }
        if let Ok((200, _, _, body)) = forward_http_once(
            &upstream,
            "GET",
            "/rpc/threshold/pending",
            "",
            &[],
            Duration::from_secs(5),
        ) {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                let threshold = v["vetkd_threshold"].as_u64().unwrap_or(0) as usize;
                if let (Some(orders), Some(height), Some(remaining)) = (
                    v["pending_orders"].as_array(),
                    v["height"].as_u64(),
                    v["vetkd_epoch_remaining_slots"].as_u64(),
                ) {
                    if v["chain_id"].as_str() != Some(chain.as_str())
                        || !(2..=qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD).contains(&threshold)
                    {
                        return Err("unexpected chain or invalid threshold".into());
                    }
                    if let Some((slot, input)) = &issuer_jobs {
                        let mut idle = Duration::from_millis(poll_ms.max(100));
                        match issuer.poll(&mut workers, orders, *slot, height, input, &dir) {
                            Ok(Some(bytes)) => {
                                if !forward_http_once(
                                    &submit,
                                    "POST",
                                    submit_path,
                                    "application/cbor",
                                    &bytes,
                                    Duration::from_secs(5),
                                )
                                .is_ok_and(|(code, _, _, _)| (200..300).contains(&code))
                                {
                                    eprintln!("[driver] issuer submission unconfirmed");
                                } else {
                                    let start = Instant::now();
                                    issuer.after_admission(&mut workers);
                                    idle = idle.saturating_sub(start.elapsed());
                                }
                            }
                            Ok(None) => {}
                            Err(e) => eprintln!("[driver] issuer: {e}"),
                        }
                        std::thread::sleep(idle);
                        continue;
                    }
                    let current = (v["vetkd_epoch"].as_u64(), v["vetkd_capacity"].as_u64());
                    if last_capacity != Some(current) {
                        refill.cancel(&mut workers);
                        health.cancel_preparation(&mut workers);
                        let all: Vec<_> = workers.keys().copied().collect();
                        if exchange(&mut workers, &all, &Job::ReconcileRotation).is_ok_and(
                            |replies| {
                                replies
                                    .iter()
                                    .all(|(_, r)| matches!(r, Reply::Status { .. }))
                            },
                        ) {
                            last_capacity = Some(current);
                            refill = PoolScheduler::default();
                        }
                    }
                    let mut active = std::collections::BTreeSet::new();
                    for ord in orders {
                        if ord["kind"] != "vetkd_derive" {
                            continue;
                        }
                        let Some(call_id) = ord["call_id"].as_u64() else {
                            continue;
                        };
                        let attempt = ord["next_attempt"].as_u64().unwrap_or_default();
                        let decision = if ord["active_authorization_id_hex"].is_string() {
                            let Some(raw) = ord["active_decision_hex"].as_str() else {
                                continue;
                            };
                            let mut digest = [0; 32];
                            if hex::decode_to_slice(raw, &mut digest).is_err() {
                                continue;
                            }
                            Some(Id::new(digest))
                        } else {
                            None
                        };
                        // Replenishment changes roster commitments even without
                        // changing the attempt number. Rebuild only the proposal.
                        let tag = decision.map_or_else(
                            || {
                                format!(
                                    "a{attempt}-{}-{}",
                                    current.0.unwrap_or_default(),
                                    current.1.unwrap_or_default()
                                )
                            },
                            |d| hex::encode(*d),
                        );
                        let path = dir.join(format!("call-{call_id}-{tag}.cbor"));
                        active.insert(path.clone());
                        if height >= ord["expires_at_height"].as_u64().unwrap_or(0)
                            || decision.is_some()
                                && height >= ord["attempt_deadline"].as_u64().unwrap_or(0)
                            || decision.is_none() && remaining == 0
                            || retry.get(&path).is_some_and(|t| *t > Instant::now())
                        {
                            continue;
                        }
                        retry.insert(path.clone(), Instant::now() + Duration::from_secs(5));
                        // A refill is an all-holder exchange. Cancel it on the
                        // whole roster before a subset rebinds for an order.
                        if decision.is_some() && !path.exists() {
                            refill.cancel(&mut workers);
                        }
                        match pending_command(
                            &mut workers,
                            &mut health,
                            &path,
                            call_id,
                            threshold,
                            attempt,
                            decision,
                            ord,
                        ) {
                            Ok(bytes) => {
                                let result = forward_http_once(
                                    &submit,
                                    "POST",
                                    submit_path,
                                    "application/cbor",
                                    &bytes,
                                    Duration::from_secs(5),
                                );
                                if !result.is_ok_and(|(code, _, _, _)| (200..300).contains(&code)) {
                                    eprintln!("[driver] call={call_id} submission unconfirmed");
                                }
                            }
                            Err(e) => eprintln!("[driver] call={call_id} {e}"),
                        }
                    }
                    if last_capacity == Some(current)
                        && specs.iter().all(|sp| sp.mpc_peers.is_some())
                    {
                        if let (Some(epoch), Some(capacity)) = current {
                            // Preserve a warm group between approval and delivery.
                            // Otherwise keep replenishing even under sustained load.
                            if health.preparing.is_empty() || active.is_empty() || remaining == 0 {
                                refill.poll(
                                    &mut workers,
                                    &mut health,
                                    specs.len(),
                                    &dir,
                                    epoch,
                                    capacity,
                                    remaining,
                                );
                            }
                            if !refill.in_flight && remaining > 0 && active.is_empty() {
                                health.precompute(&mut workers, threshold);
                            }
                        }
                    }
                    // Only a change in finalized state retires an admitted command.
                    retry.retain(|p, _| active.contains(p));
                    for entry in std::fs::read_dir(&dir)
                        .map_err(|e| e.to_string())?
                        .flatten()
                    {
                        let path = entry.path();
                        if entry
                            .file_name()
                            .to_str()
                            .is_some_and(|s| s.starts_with("call-") && s.ends_with(".cbor"))
                            && !active.contains(&path)
                        {
                            std::fs::remove_file(path).map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(poll_ms.max(100)));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn mesh_timeouts_rotate_only_the_missing_holder() {
        let mut health = VetKdHealth::default();
        let ids: Vec<_> = (1..=9).collect();
        let errors = ids
            .iter()
            .filter(|&&id| id != 5)
            .map(|&id| {
                (
                    id,
                    Reply::Refused {
                        reason: if id < 5 {
                            "mpc peer [5]: inbound connection timeout"
                        } else {
                            "mpc peer 5: connection timeout"
                        }
                        .into(),
                    },
                )
            })
            .collect::<Vec<_>>();
        health.observe(&ids, &errors);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
        assert!(!health.candidates(1..=13, 9, 1)[..9].contains(&5));
    }

    #[test]
    fn multi_peer_reports_count_each_selected_reporter_once() {
        let ids: Vec<_> = (1..=9).collect();
        let refused = |node, reason: &str| {
            (
                node,
                Reply::Refused {
                    reason: reason.into(),
                },
            )
        };
        let mut health = VetKdHealth::default();
        let mut replies: Vec<_> = (1..=4)
            .map(|id| refused(id, "mpc peer [5, 8, 8, 42]: inbound connection timeout"))
            .collect();
        replies.extend([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")));
        // A peer error from 5 or 8 does not by itself identify the failed node.
        replies.push(refused(5, "mpc peer 5: connection timeout"));
        replies.push(refused(8, "mpc peer 8: connection timeout"));
        health.observe(&ids, &replies);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![5]);
        let next = [1, 2, 3, 4, 6, 7, 8, 9, 10];
        let replies = next.map(|id| refused(id, "mpc peer [8]: inbound connection timeout"));
        health.observe(&next, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![5, 8]
        );

        let mut health = VetKdHealth::default();
        let replies: Vec<_> = (1..=7)
            .map(|id| refused(id, "mpc peer [8, 9]: inbound connection timeout"))
            // Neither target has a local failure. Only the independent lists
            // above can cause both cooldowns in this round.
            .chain([8, 9].map(|id| refused(id, "mpc peer []: connection timeout")))
            .collect();
        health.observe(&ids, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![8, 9]
        );
        let retry = health.candidates(1..=13, 9, 1);
        assert!(retry[..9].iter().all(|id| !matches!(id, 8 | 9)));
        assert!(retry[..9].iter().filter(|&&id| id >= 10).count() >= 2);

        // Missing replies and local failures are actionable even when many
        // peers were affected, without cooling down the reporting holders.
        let mut health = VetKdHealth::default();
        let replies: Vec<_> = (1..=4)
            .map(|id| refused(id, "mpc peer [5, 8]: inbound connection timeout"))
            .chain([6, 7, 9].map(|id| refused(id, "mpc peer 5: connection timeout")))
            .chain([refused(8, "no available slot")])
            .collect();
        health.observe(&ids, &replies);
        assert_eq!(
            health.excluded.keys().copied().collect::<Vec<_>>(),
            vec![5, 8]
        );
    }

    #[test]
    fn orders_harvest_preparation_once_and_cancel_unfinished_or_changed_groups() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(AtomicUsize::new(0));
        let mut workers = Workers::new();
        let digest = Id::new([42; 32]);
        for node in 1..=4 {
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
            let (tx, replies) = mpsc::sync_channel(1);
            let (calls, cancelled, mode) = (calls.clone(), cancelled.clone(), mode.clone());
            std::thread::spawn(move || {
                while let Ok(frame) = rx.recv() {
                    let raw = worker_rpc::read_frame(&mut frame.as_slice())
                        .unwrap()
                        .unwrap();
                    let job = qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap();
                    let reply = match job {
                        Job::PrepareSampleG { signers } if signers.is_empty() => {
                            cancelled.fetch_add(1, Ordering::SeqCst);
                            Reply::Discarded
                        }
                        Job::PrepareSampleG { signers } => {
                            assert!(signers.contains(&node));
                            calls.fetch_add(1, Ordering::SeqCst);
                            match mode.load(Ordering::SeqCst) {
                                0 => Reply::SampleGPreparation { prepared: None },
                                2 if node == 2 => Reply::Refused {
                                    reason: "unavailable".into(),
                                },
                                _ => Reply::SampleGPreparation {
                                    prepared: Some(digest),
                                },
                            }
                        }
                        Job::Refill { capacity: 0, .. } => Reply::Discarded,
                        Job::Refill { finish: false, .. } => Reply::Refilling { pool_ready: false },
                        _ => panic!("unexpected job during preparation"),
                    };
                    if tx.send(Ok(reply)).is_err() {
                        break;
                    }
                }
            });
            workers.insert(
                node,
                DriverWorker {
                    child,
                    auth: None,
                    requests,
                    replies,
                },
            );
        }
        let mut health = VetKdHealth::default();
        health.precompute(&mut workers, 3);
        assert!(health.prepared.is_none());
        mode.store(1, Ordering::SeqCst);
        assert_eq!(
            health.take_preparation(&mut workers, &[1, 2, 3]),
            Some(digest)
        );
        assert_eq!(health.take_preparation(&mut workers, &[1, 2, 3]), None);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
        assert_eq!(cancelled.load(Ordering::SeqCst), 0);

        health.next_prepare = None;
        health.precompute(&mut workers, 4);
        assert_eq!(
            health.take_preparation(&mut workers, &[1, 2, 3, 4]),
            Some(digest)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 10);
        mode.store(0, Ordering::SeqCst);
        for ids in [[1, 2, 3], [1, 2, 4]] {
            health.next_prepare = None;
            health.precompute(&mut workers, 3);
            assert_eq!(health.take_preparation(&mut workers, &ids), None);
            assert!(health.preparing.is_empty());
        }
        assert_eq!(cancelled.load(Ordering::SeqCst), 6);
        assert_eq!(calls.load(Ordering::SeqCst), 19);

        // A failed preflight rotates to a healthy spare after a short delay.
        mode.store(2, Ordering::SeqCst);
        health.next_prepare = None;
        health.precompute(&mut workers, 3);
        assert_eq!(health.excluded.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert!(health.next_prepare.unwrap() <= Instant::now() + Duration::from_secs(2));
        health.next_prepare = None;
        health.precompute(&mut workers, 3);
        assert_eq!(health.prepared, Some(digest));

        let mut pool = PoolScheduler::default();
        let dir = std::env::temp_dir().join(format!("qtn-refill-test-{}", std::process::id()));
        // A missing holder must not cancel a warm preparation before any refill can start.
        pool.poll(&mut workers, &mut health, 5, &dir, 1, 64, 32);
        assert!(!pool.in_flight && health.prepared == Some(digest));
        pool.after = None;
        pool.poll(&mut workers, &mut health, 4, &dir, 1, 64, 32);
        assert!(pool.in_flight && health.preparing.is_empty() && health.prepared.is_none());
        pool.poll(&mut workers, &mut health, 4, &dir, 1, 64, 32);
        assert!(pool.in_flight);
        pool.cancel(&mut workers);
        assert!(!pool.in_flight);
    }

    #[test]
    fn vetkd_cooldown_avoids_failed_middle_holder() {
        let mut h = VetKdHealth::default();
        assert_eq!(
            &h.candidates(1..=13, 9, 1)[..9],
            &[5, 6, 7, 8, 9, 10, 11, 12, 13]
        );
        h.exclude(5);
        for attempt in 1..5 {
            assert!(!h.candidates(1..=13, 9, attempt)[..9].contains(&5));
        }
        assert!(h.candidates(1..=9, 9, 1)[..9].contains(&5));
    }

    #[test]
    fn driver_reselects_before_authorization_on_exit_and_empty_inventory() {
        // Exercise the same framed job queue as a real worker. One channel
        // closes, one holder refuses, and the others approve the final set.
        let mut workers = Workers::new();
        for node in 1..=5 {
            let child = Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (requests, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(1);
            let (tx, replies) = mpsc::sync_channel(1);
            if node == 1 {
                drop(rx);
            } else {
                std::thread::spawn(move || {
                    while let Ok(bytes) = rx.recv() {
                        let raw = worker_rpc::read_frame(&mut bytes.as_slice())
                            .unwrap()
                            .unwrap();
                        let Job::ApproveDerivation { call_id, signers } =
                            qtn_zk::threshold::decode(&raw, worker_rpc::MAX_JOB).unwrap()
                        else {
                            panic!("cannot consume a session during selection")
                        };
                        assert_eq!(call_id, 8);
                        let reply = if node == 2 {
                            Reply::Refused {
                                reason: "no available slot".into(),
                            }
                        } else {
                            Reply::Vote {
                                node,
                                digest: Id::new([signers[0] as u8; 32]),
                                signature: vec![signers[0] as u8].into(),
                            }
                        };
                        if tx.send(Ok(reply)).is_err() {
                            break;
                        }
                    }
                });
            }
            workers.insert(
                node,
                DriverWorker {
                    auth: None,
                    child,
                    requests,
                    replies,
                },
            );
        }
        let Action::AuthorizeVetKdAttempt { signers, votes } =
            approve_derivation(&mut workers, &mut VetKdHealth::default(), 8, 3, 0).unwrap()
        else {
            panic!("missing proposal")
        };
        assert_eq!(signers, [3, 4, 5]);
        assert!(votes.values().all(|v| v.as_slice() == [3]));
    }

    #[test]
    fn outbox_replays_exact_bytes_without_new_worker_calls() {
        let dir = std::env::temp_dir().join(format!(
            "qtn-driver-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("call-42-a1.cbor");
        let cmd = ThresholdCommand {
            call_id: 42,
            action: Action::AuthorizeVetKdAttempt {
                signers: vec![1, 2, 3],
                votes: BTreeMap::new(),
            },
        };
        let bytes = cbor2::to_canonical_vec(&cmd).unwrap();
        save_driver_command(&path, &bytes).unwrap();
        let mut workers = Workers::new();
        for _ in 0..2 {
            assert_eq!(
                pending_command(
                    &mut workers,
                    &mut VetKdHealth::default(),
                    &path,
                    42,
                    3,
                    1,
                    None,
                    &json!({})
                )
                .unwrap(),
                bytes
            );
        }
        save_driver_command(&path, &[]).unwrap();
        assert!(pending_command(
            &mut workers,
            &mut VetKdHealth::default(),
            &path,
            42,
            3,
            1,
            Some(Id::new([5; 32])),
            &json!({})
        )
        .unwrap_err()
        .contains("close quorum"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn passphrase_file_enforces_0600_and_trims_trailing_newline() {
        let path = std::env::temp_dir().join(format!(
            "qtn-signer-pwd-test-{}-{}",
            std::process::id(),
            qtn_core::clock::unix_now_ms()
        ));
        std::fs::write(&path, b"battery-staple-secret\r\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_passphrase_from_file(&path).unwrap_err();
        assert!(
            err.contains("SECURITY_BOUNDARY"),
            "world-readable passphrase file must be rejected: {err}"
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = read_passphrase_from_file(&path).unwrap();
        assert_eq!(ok.as_slice(), b"battery-staple-secret");
        let _ = std::fs::remove_file(&path);
    }
}
