//! `qtn-validator` — Multi-Host Commonware `simplex` L1 BFT Validator Binary
//! (`RFC-001` §4.2 & `RFC-002` §7–§8).
//!
//! Security & process isolation boundary:
//! - Holds ONLY this validator's L1 FIPS 204 `ML-DSA-65` consensus key (zero L2 CA signing shares,
//!   zero signing nonce pools, zero `devnet_keys.cbor`).
//! - Speaks Commonware `authenticated::lookup` P2P over [`pq_hybrid_upgrader`] (`X25519 +
//!   FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` mutual authentication + `ChaCha20-Poly1305`).
//! - Persists canonical ledger state (`QtnStateDb` `current::ordered::variable::partitioned::p256`),
//!   dual-indexed compressed `BlockArchive`, and `BackwardFold` `BlockMmb` + `CtMmb` via the
//!   four-pillar [`QtnStorageEngine`] parameterized over [`commonware_parallel::Rayon`].
//! - Serves read-only state/block/finality queries, `KeyValueProof` / `ExclusionProof` / `MMB`
//!   verifiable proof endpoints, and Passkey-authenticated `POST /rpc/tx` over `--rpc-bind`.

use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
use commonware_p2p::{
    authenticated::lookup::{Config as LookupConfig, Network as LookupNetwork},
    Address, AddressableManager as _,
};
use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon};
use commonware_runtime::{
    buffer::paged::CacheRef, tokio as cw_tokio, Quota, Runner as _, Supervisor as _,
};
use commonware_utils::{
    ordered::{Map, Set},
    NZUsize, TryCollect, NZU16, NZU32,
};
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{
        derive_account_id, CosePasskeyAlg, PasskeyCredential, DEFAULT_CHAIN_ID, MICRO_QTN,
    },
    system_ops::SystemOp,
};
use qtn_node::{
    consensus_node::{
        spawn_backfill_actor, spawn_landmark_wots_actor, spawn_micro_batch_actor,
        spawn_qmdb_committer, start_simplex_engine_with_strategy, LandmarkWotsNodeConfig,
        QtnConsensusState, QtnGenesisTemplate, QtnSimplexAutomaton, SimplexTimingConfig,
    },
    mldsa_scheme::{
        default_simplex_namespace, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65SimplexScheme,
    },
    pq_transport::{
        pq_hybrid_upgrader, CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER,
        CH_CONSENSUS_VOTES, CH_DACME, CH_LANDMARK_WOTS, CH_MEMPOOL_BATCH, CH_MPC_OFFLINE,
        CH_RESHARE, CH_SIGNING, CH_VETKD,
    },
    storage_engine::{QtnStorageEngine, StorageProfile, DEFAULT_PRODUCTION_PAGE_CACHE_MB},
    validator_rpc::spawn_validator_rpc_server,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const USAGE: &str = "\
qtn-validator — QuantumTrust Network L1 BFT Validator (Commonware Simplex ML-DSA-65 + Four-Pillar QtnStorageEngine)

USAGE:
  qtn-validator [OPTIONS]

OPTIONS:
  --key-seed <64-HEX>              Dev only. Use QTN_VALIDATOR_SEED for deployed validators.
  --p2p-bind <IP:PORT>             Authenticated PQ-hybrid P2P listen address (default: 127.0.0.1:26656)
  --rpc-bind <IP:PORT>             Validator HTTP RPC listen address (default: 127.0.0.1:26657)
  --peers <PK_HEX@IP:PORT,...>     Comma-separated validator committee peers (including self)
  --data-dir <DIR>                 QtnStorageEngine + Simplex journal directory (default: ./qtn-validator-data)
  --mtc-trust <FILE>               Pin a local JSON CA and mirror roster (repeat for each track)
  --genesis <FILE>                  Quorum-signed public protocol 21 genesis (canonical CBOR)
  --dev                             Loopback only. With --genesis allow 4..63 signed test validators
  --chain-id <ID>                  Ledger chain_id (default: qtn-sovereign-devnet-5)
  --epoch <U64>                    Initial Simplex consensus epoch (default: 0)
  --page-cache-mb <MB>             Shared 16 KiB SLRU page cache budget in MiB (default: 256)
  --archive-mode                   Retain full genesis-to-tip immutable BlockArchive (disables 28-day validator pruning)
  --threads <N>                    Rayon parallel worker threads for QtnStateDb/MMB merkleization & ML-DSA-65 batch verify
  --verify-threshold-status        Verify a local CLI status proof on stdin and exit
  --print-pubkey                   Derive and print this validator's ML-DSA-65 public key hex & AccountId, then exit
                                   With --peers and QTN_LANDMARK_WOTS_SEED, also print the --epoch WOTS root
  -V, --version                    Print version
  -h, --help                       Show this help message
";

fn load_mtc_trust(path: &str) -> Result<qtn_core::mtc_plants::MtcVerifierContext, String> {
    use qtn_core::mtc_plants::{
        MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext, TrustedCosignerKey,
    };
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let doc: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let (track, policy) = match doc["track"].as_str() {
        Some("track-a") => (
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
        ),
        Some("track-b") => (
            MtcCaTrack::TrackBSovereignAgent,
            MtcCosignerPolicy::track_b_default(),
        ),
        _ => return Err("expected track-a or track-b".into()),
    };
    let der = hex::decode(doc["caDerHex"].as_str().ok_or("missing caDerHex")?)
        .map_err(|e| e.to_string())?;
    let mirrors = TrustedCosignerKey::mirrors_from_json(&doc)?;
    MtcVerifierContext::from_ca_certificate_der(
        &der,
        track,
        policy,
        track.default_max_lifetime_secs(),
        mirrors,
        vec![],
        vec![],
    )
}

fn parse_seed_hex(hex_str: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(hex_str.trim(), seed.as_mut_slice())
        .map_err(|_| "validator seed must be exactly 32 bytes (64 hex chars)".to_string())?;
    Ok(seed)
}

fn parse_peers(spec: &str) -> Result<Vec<(MlDsa65PublicKey, SocketAddr)>, String> {
    let mut out = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (pk_hex, addr_str) = item
            .split_once('@')
            .ok_or_else(|| format!("peer '{item}' must have format <pk_hex>@<ip:port>"))?;
        let pk_bytes = hex::decode(pk_hex).map_err(|e| format!("peer pk hex: {e}"))?;
        let pk_arr: [u8; qtn_core::ring::PK_BYTES] = pk_bytes.try_into().map_err(|_| {
            format!(
                "peer ML-DSA-65 pk must be {} bytes",
                qtn_core::ring::PK_BYTES
            )
        })?;
        let pk = MlDsa65PublicKey::from_bytes(pk_arr)
            .map_err(|e| format!("invalid peer ML-DSA-65 pk: {e}"))?;
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid peer socket address '{addr_str}': {e}"))?;
        out.push((pk, addr));
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--verify-threshold-status"] {
        use std::io::Read;
        let result = (|| -> Result<_, String> {
            let mut bytes = Vec::new();
            std::io::stdin()
                .lock()
                .take(40 * 1024 * 1024 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() > 40 * 1024 * 1024 {
                return Err("oversized proof".into());
            }
            let data = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            qtn_node::finality_wire::verify_status_bundle(&data)
        })();
        match result {
            Ok(v) => println!("{v}"),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        }
        return;
    }
    let mut seed_argument = false;
    let mut key_seed_hex: Option<String> = std::env::var("QTN_VALIDATOR_SEED").ok();
    let mut p2p_bind: SocketAddr = "127.0.0.1:26656".parse().unwrap();
    let mut rpc_bind: SocketAddr = "127.0.0.1:26657".parse().unwrap();
    let mut peers_spec = String::new();
    let mut data_dir = PathBuf::from("./qtn-validator-data");
    let mut chain_id = DEFAULT_CHAIN_ID.to_string();
    let mut epoch: u64 = 0;
    let mut page_cache_mb: usize = DEFAULT_PRODUCTION_PAGE_CACHE_MB;
    let mut archive_mode = false;
    let mut threads: usize = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut print_pubkey = false;
    let mut genesis_file = None;
    let mut mtc_trust = BTreeMap::new();
    let mut dev = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            "-V" | "--version" => {
                println!("qtn-validator {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--mtc-trust" => {
                let ctx = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing file".to_string())
                    .and_then(|p| load_mtc_trust(p))
                    .unwrap_or_else(|e| {
                        eprintln!("invalid --mtc-trust file: {e}");
                        std::process::exit(2)
                    });
                if mtc_trust.insert(ctx.track, ctx).is_some() {
                    eprintln!("duplicate --mtc-trust track");
                    std::process::exit(2)
                }
                idx += 2;
            }
            "--genesis" => {
                genesis_file = Some(PathBuf::from(args.get(idx + 1).unwrap_or_else(|| {
                    eprintln!("missing --genesis file");
                    std::process::exit(2)
                })));
                idx += 2;
            }
            "--dev" => {
                dev = true;
                idx += 1;
            }
            "--print-pubkey" => {
                print_pubkey = true;
                idx += 1;
            }
            "--archive-mode" => {
                archive_mode = true;
                idx += 1;
            }
            "--key-seed" => {
                seed_argument = true;
                idx += 1;
                key_seed_hex = Some(args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --key-seed requires a 64-char hex value");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--p2p-bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --p2p-bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                p2p_bind = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --p2p-bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--rpc-bind" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --rpc-bind requires <IP:PORT>");
                    std::process::exit(2);
                });
                rpc_bind = v.parse().unwrap_or_else(|e| {
                    eprintln!("error: invalid --rpc-bind '{v}': {e}");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--peers" => {
                idx += 1;
                peers_spec = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --peers requires <PK_HEX@IP:PORT,...>");
                    std::process::exit(2);
                });
                idx += 1;
            }
            "--data-dir" => {
                idx += 1;
                data_dir = PathBuf::from(args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --data-dir requires a path");
                    std::process::exit(2);
                }));
                idx += 1;
            }
            "--chain-id" => {
                idx += 1;
                chain_id = args.get(idx).cloned().unwrap_or_else(|| {
                    eprintln!("error: --chain-id requires a value");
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
            "--page-cache-mb" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --page-cache-mb requires a MiB value");
                    std::process::exit(2);
                });
                page_cache_mb = v.parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --page-cache-mb '{v}': {e}");
                    std::process::exit(2);
                });
                if page_cache_mb == 0 {
                    eprintln!("error: --page-cache-mb must be >= 1");
                    std::process::exit(2);
                }
                idx += 1;
            }
            "--threads" => {
                idx += 1;
                let v = args.get(idx).unwrap_or_else(|| {
                    eprintln!("error: --threads requires a positive integer");
                    std::process::exit(2);
                });
                threads = v.parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("error: invalid --threads '{v}': {e}");
                    std::process::exit(2);
                });
                if threads == 0 {
                    eprintln!("error: --threads must be >= 1");
                    std::process::exit(2);
                }
                idx += 1;
            }
            other => {
                eprintln!("error: unknown option '{other}'\n\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    if seed_argument && !dev {
        eprintln!("--key-seed requires --dev. Supply QTN_VALIDATOR_SEED for a validator.");
        std::process::exit(2);
    }
    let seed = match key_seed_hex {
        Some(h) => parse_seed_hex(&Zeroizing::new(h)).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        }),
        None => {
            eprintln!("error: --key-seed <64-hex> (or QTN_VALIDATOR_SEED) is required");
            std::process::exit(2);
        }
    };

    let sk = MlDsa65PrivateKey::from_seed_bytes(*seed);
    let pk = sk.public_key();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);

    if print_pubkey && peers_spec.is_empty() {
        println!("account_id={acct}");
        println!("ml_dsa_65_pk_hex={}", hex::encode(pk.as_array()));
        return;
    }

    let thread_count = std::num::NonZeroUsize::new(threads).expect("threads >= 1");
    let rayon = Rayon::new(ThreadPoolBuilder::new(thread_count)).unwrap_or_else(|e| {
        eprintln!("error: failed to initialize Rayon parallel strategy ({threads} threads): {e}");
        std::process::exit(1);
    });

    let mut peers_list = parse_peers(&peers_spec).unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(2);
    });
    if !peers_list.iter().any(|(p, _)| p == &pk) {
        peers_list.push((pk.clone(), p2p_bind));
    }

    let participants: Set<MlDsa65PublicKey> = peers_list
        .iter()
        .map(|(p, _)| p.clone())
        .try_collect()
        .unwrap_or_else(|e| {
            eprintln!("error: duplicate peer public keys: {e}");
            std::process::exit(2);
        });
    let local_idx = participants
        .iter()
        .position(|p| p == &pk)
        .expect("local peer") as u32;
    let wots_seed = || {
        let raw = Zeroizing::new(std::env::var("QTN_LANDMARK_WOTS_SEED").unwrap_or_default());
        parse_seed_hex(&raw).unwrap_or_else(|_| {
            eprintln!("expected a dedicated 32-byte QTN_LANDMARK_WOTS_SEED in hex");
            std::process::exit(2)
        })
    };
    if print_pubkey {
        println!("account_id={acct}");
        println!("ml_dsa_65_pk_hex={}", hex::encode(pk.as_array()));
        if std::env::var_os("QTN_LANDMARK_WOTS_SEED").is_some() {
            let tree = qtn_zk::ValidatorWotsEpochTree::build_from_seed(
                &wots_seed(),
                local_idx,
                epoch,
                qtn_zk::WOTS_SLOT_TREE_DEPTH,
            )
            .expect("valid WOTS tree depth");
            println!("validator_index={local_idx}");
            println!("wots_epoch_root_hex={}", hex::encode(tree.wots_epoch_root));
        }
        return;
    }
    let peer_map: Map<MlDsa65PublicKey, Address> = peers_list
        .iter()
        .map(|(p, a)| (p.clone(), (*a).into()))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap_or_else(|e| {
            eprintln!("error: peer map build failed: {e}");
            std::process::exit(2);
        });

    let mut val_accts: BTreeMap<MlDsa65PublicKey, AccountId> = BTreeMap::new();
    for p in participants.iter() {
        val_accts.insert(
            p.clone(),
            derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, p.as_array(), 0),
        );
    }

    if dev {
        if !p2p_bind.ip().is_loopback()
            || !rpc_bind.ip().is_loopback()
            || peers_list.iter().any(|(_, addr)| !addr.ip().is_loopback())
        {
            eprintln!("dev genesis requires loopback addresses");
            std::process::exit(2);
        }
    }
    let (template, genesis_chain) = if dev && genesis_file.is_none() {
        let mut template = QtnGenesisTemplate::deterministic(
            &chain_id,
            0x51AB_0050,
            1_750_000_000_000,
            val_accts.clone(),
        );
        let mut genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate genesis chain");
        for (i, p) in participants.iter().enumerate() {
            let v_acct = val_accts[p];
            genesis_chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: v_acct,
                    add_bond_uqtn: 1_000 * MICRO_QTN,
                    add_liquid_uqtn: 50 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: format!("val-{i}"),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: p.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .expect("register genesis validator");
        }
        template.set_genesis_state_from_chain(&mut genesis_chain);
        (template, genesis_chain)
    } else if let Some(path) = genesis_file {
        let template = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| {
                if dev {
                    qtn_node::genesis::PublicGenesis::load_local_testnet(
                        &bytes, &chain_id, val_accts,
                    )
                } else {
                    qtn_node::genesis::PublicGenesis::load(&bytes, &chain_id, val_accts)
                }
            })
            .unwrap_or_else(|e| {
                eprintln!("invalid validator genesis: {e}");
                std::process::exit(2)
            });
        let chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("validated genesis");
        (template, chain)
    } else {
        eprintln!("choose a signed --genesis file or the isolated --dev mode");
        std::process::exit(2)
    };
    let landmark_cfg = template.landmark_wots().map(|(signed_epoch, roots)| {
        LandmarkWotsNodeConfig::build_for_epoch(
            local_idx,
            *signed_epoch,
            *wots_seed(),
            roots.iter().map(|root| **root).collect(),
            qtn_core::committee::bft_quorum(participants.len()) as u32,
        )
        .unwrap_or_else(|e| {
            eprintln!("invalid validator WOTS configuration: {e}");
            std::process::exit(2)
        })
    });
    let genesis_digest = template.genesis_digest();
    let genesis_digest_bytes: [u8; 32] = genesis_digest
        .as_ref()
        .try_into()
        .expect("32-byte genesis digest");

    // Refuse foreign directories before Commonware initializes any partitions.
    if let Err(error) =
        qtn_node::genesis::bind_validator_directory(&data_dir, genesis_digest_bytes, pk.as_array())
    {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
    let scheme = MlDsa65SimplexScheme::signer(
        default_simplex_namespace(),
        participants.clone(),
        sk.clone(),
    )
    .expect("local validator key must be in participant set");

    let state = Arc::new(Mutex::new(QtnConsensusState::new(
        template.clone(),
        scheme.clone(),
    )));
    state.lock().unwrap().set_validator_epoch(epoch);
    state
        .lock()
        .unwrap()
        .set_wall_clock(qtn_core::clock::monotonic_unix_now_ms);

    let (archive_tx, archive_rx) = futures::channel::mpsc::unbounded();
    let rpc_handle = spawn_validator_rpc_server(
        rpc_bind,
        Arc::clone(&state),
        pk.clone(),
        Some(archive_tx.clone()),
    )
    .unwrap_or_else(|e| {
        eprintln!("error: failed to bind validator RPC: {e}");
        std::process::exit(1);
    });

    let storage_profile = StorageProfile::production(page_cache_mb, archive_mode, threads);
    println!(
        "qtn-validator {} starting | account={} | p2p={} | rpc={} | peers={} | threads={} | page_cache_mb={} | archive_mode={} | data_dir={}",
        env!("CARGO_PKG_VERSION"),
        acct,
        p2p_bind,
        rpc_handle.local_addr,
        participants.len(),
        threads,
        storage_profile.effective_page_cache_mb(),
        archive_mode,
        data_dir.display(),
    );

    let data_dir_display = data_dir.display().to_string();
    let rt_cfg = cw_tokio::Config::default().with_storage_directory(data_dir);
    let runner = cw_tokio::Runner::new(rt_cfg);
    runner.start(|context| async move {
        let p2p_cfg = LookupConfig::local(
            pq_hybrid_upgrader(sk),
            b"QTN-P2P-VALIDATOR-V21",
            p2p_bind,
            NZUsize!(participants.len().max(4)),
            4 * 1024 * 1024,
            NZUsize!(256),
        );
        let (mut p2p_net, mut oracle) = LookupNetwork::new(context.child("p2p"), p2p_cfg);
        oracle.track(0, peer_map);

        let quota = Quota::per_second(NZU32!(500));
        let votes = p2p_net.register(CH_CONSENSUS_VOTES, quota);
        let certs = p2p_net.register(CH_CONSENSUS_CERTS, quota);
        let resolver = p2p_net.register(CH_CONSENSUS_RESOLVER, quota);
        let (bf_tx, bf_rx) = p2p_net.register(CH_BACKFILL, quota);
        // Reserve auxiliary protocol channels on the same authenticated PQ-hybrid transport.
        let _dacme = p2p_net.register(CH_DACME, quota);
        let _reshare = p2p_net.register(CH_RESHARE, quota);
        let _signing = p2p_net.register(CH_SIGNING, quota);
        let _mpc = p2p_net.register(CH_MPC_OFFLINE, quota);
        let _vetkd = p2p_net.register(CH_VETKD, quota);
        let (mb_tx, mb_rx) = p2p_net.register(CH_MEMPOOL_BATCH, quota);
        let (wots_tx, wots_rx) = p2p_net.register(CH_LANDMARK_WOTS, quota);

        let mtc_tile_dir = std::path::PathBuf::from(&data_dir_display).join("mtc_tiles");
        let mut store = QtnStorageEngine::open_with_mtc_dir(
            context.child("store"),
            "qtn-validator",
            rayon.clone(),
            storage_profile,
            Some(mtc_tile_dir),
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: failed to open QtnStorageEngine in {data_dir_display}: {e}");
            std::process::exit(1);
        });

        for ctx in mtc_trust.into_values() {
            store.pin_mtc_cosigners(ctx);
        }
        store.check_genesis(&genesis_digest_bytes,&genesis_chain.export_genesis_static_anchor())
            .unwrap_or_else(|e|{eprintln!("refusing validator directory: {e}");std::process::exit(1)});
        let mut restored_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate base chain for cold-boot recovery");
        match store.restore_chain_state(&mut restored_chain).await {
            Ok(Some(anchor)) if anchor.height > 0 => {
                println!(
                    "qtn-validator recovered QtnStorageEngine state at height #{} | state_root={}",
                    anchor.height,
                    hex::encode(*anchor.state_root),
                );
                let mut st = state.lock().unwrap();
                st.restore_checkpoint_chain(
                    Sha256Digest::from(*anchor.simplex_digest),
                    restored_chain,
                );
                st.set_last_storage_commit(qtn_node::storage_engine::StorageCommitSummary {
                    height: anchor.height,
                    state_root: Sha256Digest::from(*anchor.state_root),
                    block_mmb_root: Sha256Digest::from(*anchor.block_mmb_root),
                    block_mmb_leaves: anchor.block_mmb_leaves,
                    ct_mmb_root: Sha256Digest::from(*anchor.ct_mmb_root),
                    ct_mmb_leaves: anchor.ct_mmb_leaves,
                });
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                store
                    .seed_genesis_if_empty(&genesis_chain, genesis_digest_bytes)
                    .await
                    .unwrap_or_else(|e| {
                        eprintln!("error: failed to seed genesis state into QtnStorageEngine: {e}");
                        std::process::exit(1);
                    });
            }
            Err(e) => {
                eprintln!(
                    "error: failed to restore QtnStorageEngine from {data_dir_display} (corrupt or incompatible storage, preserve the original directory for investigation): {e}"
                );
                std::process::exit(1);
            }
        }

        let _committer = spawn_qmdb_committer(
            context.child("committer"),
            store,
            Arc::clone(&state),
            archive_rx,
        );
        let signed = state.lock().unwrap().is_signed_genesis();
        if let Some(cfg) = landmark_cfg {
            spawn_landmark_wots_actor(
                context.child("landmark_wots"),
                cfg,
                Arc::clone(&state),
                archive_tx.clone(),
                wots_tx,
                wots_rx,
            );
        }
        let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, Some(archive_tx))
            .with_slot_timer(context.child("slot_timer"));
        let _backfill = spawn_backfill_actor(context.child("backfill"), automaton.clone(), bf_rx);
        let _micro_batch = spawn_micro_batch_actor(
            context.child("micro_batch"),
            Arc::clone(&state),
            mb_tx,
            mb_rx,
        );

        let mut timing = SimplexTimingConfig::default();
        timing.epoch = epoch;
        if signed{
            timing.leader_timeout=std::time::Duration::from_secs(4);
            timing.certification_timeout=std::time::Duration::from_secs(6);
            timing.skip_timeout=std::time::Duration::from_secs(12);
        }

        let p2p_handle = p2p_net.start();
        let simplex_page_cache = CacheRef::new(NZU16!(16_384), NZUsize!(256));
        let engine_handle = start_simplex_engine_with_strategy(
            context.child("simplex"),
            format!("qtn-simplex-epoch-{epoch}"),
            scheme,
            rayon,
            simplex_page_cache,
            oracle,
            automaton,
            genesis_digest,
            &timing,
            votes,
            certs,
            resolver,
        );

        let _ = futures::join!(p2p_handle, engine_handle);
    });

    rpc_handle.shutdown();
}
