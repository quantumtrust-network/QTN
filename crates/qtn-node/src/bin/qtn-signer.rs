//! `qtn-signer` — Isolated L2 Threshold CA & `PQ-vetKD` Signer Binary
//! (`RFC-001` §4.2 & `RFC-002` §6).
//!
//! Security & process isolation boundary:
//! - Holds ONLY THIS replica's encrypted vault inside Commonware ping-pong [`Metadata`](commonware_storage::metadata::Metadata)
//!   (`ChaCha20-Poly1305` + 100k-round SHA3-256 KDF + `CRC32`) and its fixed-frame `CRC32`-verified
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
    mpc_offline::ProfileP2CommitteeRuntime,
    signer_vault::{IsolatedSignerVault, SignerVaultData},
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::json;
use std::collections::BTreeMap;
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
  qtn-signer --vault-dir <DIR> --validator-rpc <HOST:PORT> [--bind <IP:PORT>]

OPTIONS:
  --vault-dir <DIR>            Directory holding Commonware Metadata vault & fixed::Journal Nonce WAL (default: ./qtn-signer-vault)
  --passphrase-file <PATH>     Read vault passphrase from a 0600/0400 file, FIFO, or systemd credential path (recommended)
  --passphrase-stdin           Read single-line vault passphrase from stdin (not compatible with --worker)
  --passphrase-env <ENV>       [Deprecated] Environment variable containing vault passphrase (default fallback: QTN_SIGNER_PASSPHRASE)
  --init-vault                 Generate fresh isolated ML-DSA-65 + ML-KEM-768 keys in encrypted Commonware Metadata vault
  --inspect-vault              Decrypt vault and print public identity metadata (zero secrets), then exit
  --mpc-self-test              Run an in-process 3-of-5 Profile P2 simulation self-test (DKG + Nonce MPC + private rejection check)
  --node-id <U32>              1-based replica NodeId for --init-vault (default: 1)
  --slot <root|ica|vetkd>      Threshold key slot for --init-vault (default: ica)
  --epoch <U64>                Initial committee epoch for --init-vault (default: 1)
  --endorse-genesis <FILE>     Verify this holder's DKG and output its GenesisMember vote
  --expect-digest <HEX>        Independently pinned 32-byte PublicGenesis digest
  --ceremony <PLAN.cbor>       Run one locally pinned DKG or nonce ceremony, output public CBOR
  --successor-peers <FILE>     Locally pinned candidate peer roster for the worker
  --worker                     Serve bounded CBOR jobs on a private stdin/stdout pipe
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
            "--worker" => {
                worker = true;
                idx += 1;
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

    if endorse.is_some() != expected.is_some()
        || [
            endorse.is_some(),
            ceremony.is_some(),
            worker,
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
    if mpc_self_test {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
