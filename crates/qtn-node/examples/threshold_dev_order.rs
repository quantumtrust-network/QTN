//! Local process fixture for scripts/e2e_threshold_nodes.py. Only accepts an
//! ephemeral test identity and the fixed development chain used by that test.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use qtn_core::{
    chain_kernel::{
        compute_kernel_vetkd_scope, derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg,
        SystemPrimitivePayload as Tx,
    },
    pq_vetkd::{generate_transport_keypair, pq_vetkd_encrypt},
    ring::os_seeded_rng,
    threshold::GatewayOrder,
};
use qtn_node::consensus_node::QtnGenesisTemplate;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("verify") => {
            verify_proof();
            return;
        }
        Some("live-l2") => {
            let dir = std::path::PathBuf::from(
                std::env::args().nth(2).expect("live-l2 scratch directory"),
            );
            run_live_l2_multiprocess_e2e(&dir);
            return;
        }
        _ => {}
    }
    let seed = Zeroizing::new(std::env::var("QTN_E2E_EPHEMERAL_SEED").expect("e2e seed"));
    let mut raw = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(seed.as_bytes(), raw.as_mut_slice()).unwrap();
    let index: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    assert!(index < 4);
    let id = "qtn-e2e-21";
    let genesis =
        QtnGenesisTemplate::deterministic(id, 0x51AB_0050, 1_750_000_000_000, BTreeMap::new());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&raw);
    let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk.into_bytes(), 0);
    let sign = |nonce, payload| {
        sign_passkey_tx_for_chain(
            id,
            account,
            &format!("val-{index}"),
            nonce,
            payload,
            Some(&sk),
            None,
        )
    };
    let mint = sign(
        1,
        Tx::BurnQtnForGas {
            recipient: account,
            gas_amount: 100,
            max_burn_uqtn: 5_000_000,
        },
    );
    let mut rng = os_seeded_rng();
    let ciphertext = pq_vetkd_encrypt(
        &genesis.vetkd_mpk,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{account}:e2e"),
        b"test",
        &mut rng,
    );
    let (tpk, _) = generate_transport_keypair(&mut rng);
    let request = sign(
        2,
        Tx::CallAppVaultDerive {
            identity_suffix: "e2e".into(),
            ciphertext,
            tpk,
        },
    );
    let order = GatewayOrder { request, fee: None };
    println!(
        "{}",
        serde_json::json!({
            "account":account.to_string(),
            "mint":hex::encode(cbor2::to_canonical_vec(&mint).unwrap()),
            "order":hex::encode(cbor2::to_canonical_vec(&order).unwrap())
        })
    );
}

/// The local runner pins all four keys independently and supplies the proof
/// returned by the gateway. No process seed is needed for verification.
fn verify_proof() {
    use commonware_cryptography::sha256::Digest;
    use commonware_utils::{ordered::Set, TryCollect};
    use qtn_core::{
        chain_kernel::ThresholdSyscallReceipt,
        state_delta::{
            decode_state_db_entry, receipt_state_key, syscall_state_key, DecodedStateEntry,
        },
    };
    use qtn_node::{
        consensus_node::QtnSimplexBlock,
        finality_wire::FinalityPacket,
        mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme},
        storage_engine::QtnVerifiableStateProof,
    };
    let j: serde_json::Value = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let keys: Set<_> = j["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| MlDsa65PublicKey::from_bytes(raw(k).try_into().unwrap()).unwrap())
        .try_collect()
        .unwrap();
    assert_eq!(keys.len(), 4);
    let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), keys);
    let suffix: Vec<QtnSimplexBlock> = j["suffix"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| qtn_zk::threshold::decode(&raw(s), 4 * 1024 * 1024).unwrap())
        .collect();
    let entry = FinalityPacket::verify(
        &raw(&j["packet"]),
        &scheme,
        "qtn-e2e-21",
        j["height"].as_u64().unwrap(),
        &suffix,
    )
    .unwrap();
    let proof: QtnVerifiableStateProof =
        qtn_zk::threshold::decode(&raw(&j["proof"]), 2 * 1024 * 1024).unwrap();
    let pending = j["kind"] == "pending";
    let key = if pending {
        syscall_state_key(1)
    } else {
        receipt_state_key(1)
    };
    let value = proof
        .verify(&key, &Digest::from(entry.ledger_block.state_root))
        .unwrap()
        .unwrap();
    assert_eq!(hex::encode(value), j["value"].as_str().unwrap());
    match decode_state_db_entry(&key, value).unwrap() {
        DecodedStateEntry::PendingSyscall(c) if pending => {
            assert_eq!(c.call_id(), 1);
            assert_eq!(c.paid_gas(), 50);
            assert!(c.execution().unwrap().context.expires_at_height > entry.height);
        }
        DecodedStateEntry::CompletedReceipt(ThresholdSyscallReceipt::Expired {
            call_id: 1,
            refunded_gas: 50,
            completed_height,
            ..
        }) if !pending => {
            assert!(completed_height <= entry.height);
        }
        _ => panic!("unexpected proven state"),
    }
}

/// Runs an end-to-end signed-genesis multi-process cluster (`4 x qtn-validator` + `qtn-gateway` +
/// `10 x qtn-signer --worker`) exercising active L2 service completion (`A05`, `V12`):
/// 1. Finalized `CommitteeTestPassed` self-test (`call_id == 1`);
/// 2. Worker `#1` process restart + `128 B` WAL single-use session replay rejection (`consumed == 1`);
/// 3. Worker `#9` process exit + dynamic reselection to `{1..=8, 10}` for live user `CallAppVaultDerive`
///    order (`call_id == 2`), serialized 1 STARK prover at a time (`< 250 MB` RAM on 16 GB hosts);
/// 4. Streamed `V12` witness verification (`<= 384 KiB` frames), `FinalityPacket` + `QtnVerifiableStateProof`
///    receipt verification through `qtn-gateway`, and Module-MP12 plaintext decryption.
fn run_live_l2_multiprocess_e2e(dir: &std::path::Path) {
    use commonware_cryptography::{sha256::Digest, Signer as _};
    use commonware_runtime::{tokio as cw, Runner as _, Supervisor as _};
    use commonware_utils::{ordered::Set, TryCollect};
    use qtn_core::{
        account_id::AccountId,
        chain_kernel::{
            PasskeyCredential, QuantumTrustChain, ThresholdSyscallReceipt as Receipt,
            MIN_L2_SIGNER_BOND_UQTN,
        },
        committee::{
            compute_vetkd_share_commitment, vetkd_share_to_vault_bytes, CommitteeEpochState,
            L2SignerRegistration, ThresholdKeySlot as Slot,
        },
        p2p_node::sign_threshold_vote,
        pq_vetkd::{
            client_decrypt_with_vetkd_share, run_pq_vetkd_dkg, VetKdIdentityScope,
            DEFAULT_STRONG_BEACON_IDENTITY,
        },
        shamir::setup_pairwise_prf_network,
        stable_codec::to_canonical_compact_vec,
        state_delta::{
            beacon_buf_state_key, beacon_round_state_key, decode_state_db_entry, receipt_state_key,
            syscall_state_key, BeaconNamespaceEntry, DecodedStateEntry,
        },
        storage::STORAGE_SCHEMA_VERSION,
        system_ops::SystemOp,
        threshold::{
            Accounting, Action, Command as ThreshCmd, Id, TestGrant, TestTarget, Votes,
            SELF_TEST_SCOPE,
        },
    };
    use qtn_node::{
        consensus_node::QtnSimplexBlock,
        finality_wire::FinalityPacket,
        genesis::PublicGenesis,
        mldsa_scheme::{
            default_simplex_namespace, MlDsa65PrivateKey as Key, MlDsa65PublicKey,
            MlDsa65SimplexScheme,
        },
        signer_vault::{IsolatedSignerVault, SignerVaultData},
        storage_engine::QtnVerifiableStateProof,
        worker_rpc::{read_frame, stream_witness_to_worker, write_frame, Job, Reply, MAX_JOB},
    };
    use qtn_zk::threshold::{decode, hash};
    use rand::RngExt;
    use serde_bytes::ByteArray;
    use std::{
        io::{Read as _, Write as _},
        net::{TcpListener, TcpStream, ToSocketAddrs as _},
        process::{Child, Command as Process, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const LIVE_CHAIN: &str = "qtn-e2e-live-l2-21";
    type Pk = ByteArray<1952>;

    struct GuardedChild(Child);
    impl Drop for GuardedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let exe = std::env::current_exe().expect("current_exe");
    let bin_dir = exe
        .parent()
        .and_then(|p| p.parent())
        .expect("target/release directory");
    let validator_bin = bin_dir.join("qtn-validator");
    let gateway_bin = bin_dir.join("qtn-gateway");
    let signer_bin = bin_dir.join("qtn-signer");

    let mut rng = os_seeded_rng();
    let mk_key = |r: &mut rand_chacha::ChaCha20Rng| Key::from_seed_bytes(r.random());
    let reg_acct = |chain: &mut QuantumTrustChain, key: &Key| -> AccountId {
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let acct = derive_account_id(alg, key.raw_pk_bytes(), 0);
        chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: MIN_L2_SIGNER_BOND_UQTN,
                add_liquid_uqtn: 10_000_000,
                credential: PasskeyCredential {
                    cred_id: "holder".into(),
                    alg,
                    public_key_bytes: key.raw_pk_bytes().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        acct
    };

    let validators: Vec<Key> = (0..4).map(|_| mk_key(&mut rng)).collect();
    let passphrases = Zeroizing::new(
        (0..13)
            .map(|_| hex::encode(rng.random::<[u8; 32]>()))
            .collect::<Vec<_>>(),
    );
    let template = QtnGenesisTemplate::deterministic(
        LIVE_CHAIN,
        37,
        qtn_core::clock::unix_now_ms(),
        BTreeMap::new(),
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let wallet = mk_key(&mut rng);
    let caller = reg_acct(&mut chain, &wallet);
    let mut val_map = BTreeMap::new();
    let mut val0_acct = caller;
    let mut val1_acct = caller;
    for (idx, k) in validators.iter().enumerate() {
        let acct = reg_acct(&mut chain, k);
        if idx == 0 {
            val0_acct = acct;
        } else if idx == 1 {
            val1_acct = acct;
        }
        chain.accounts.get_mut(&acct).unwrap().randao_commit = ByteArray::new(
            qtn_node::genesis::initial_validator_randao_commit(LIVE_CHAIN, acct, k),
        );
        val_map.insert(k.public_key(), k);
    }

    let books = setup_pairwise_prf_network(13, &mut rng);
    let (master, replicas) = run_pq_vetkd_dkg(9, 13, &books, &mut rng);
    let master_id = Id::new(master.master_key_id().unwrap());
    chain.vetkd_mpk = master.clone();
    chain.ica_ski = qtn_core::x509::compute_ski_20(&chain.ica_transcript.pk_bytes);
    chain.threshold_accounting = Accounting::genesis(*master_id);
    chain.threshold_accounting.signed_genesis = true;
    chain.beacon_window_blocks = 28;

    let mut transcripts = BTreeMap::new();
    let mut identities = BTreeMap::new();
    for slot in [Slot::Root, Slot::Ica, Slot::VetKd] {
        let n = if slot == Slot::Root { 16 } else { 13 };
        let mut members = BTreeMap::new();
        let mut shares = BTreeMap::new();
        let mut pairs = BTreeMap::new();
        for i in 1..=n {
            let data = if slot == Slot::VetKd {
                let rep = &replicas[&i];
                SignerVaultData::generate_fresh_vetkd(
                    i,
                    1,
                    vetkd_share_to_vault_bytes(rep),
                    books[&i].peer_seeds.clone(),
                )
            } else {
                SignerVaultData::generate_fresh(i, slot, 1, vec![], vec![], BTreeMap::new())
            };
            let k = Key::from_seed_bytes(*data.auth_sk_seed);
            let a = reg_acct(&mut chain, &k);
            chain.accounts.get_mut(&a).unwrap().is_l2_signer = true;
            chain.l2_signers.insert(
                a,
                L2SignerRegistration {
                    account: a,
                    auth_pk: Pk::new(*k.raw_pk_bytes()),
                    kem_ek: data.kem_ek.clone(),
                    endpoint_hint: format!("worker-{i}"),
                    registered_height: 0,
                    active: true,
                    key_lock_until_height: 0,
                },
            );
            members.insert(i, a);
            if slot == Slot::VetKd {
                let rep = &replicas[&i];
                shares.insert(
                    i,
                    Id::new(compute_vetkd_share_commitment(1, i, rep).unwrap()),
                );
                for j in 1..i {
                    let p = hash(
                        "PairRoot",
                        &(21u8, LIVE_CHAIN, 3u8, master_id, 1u64, j, i, 1u64),
                    )
                    .unwrap();
                    pairs.insert(
                        (j, i),
                        Id::new(qtn_zk::vetkd_air::pair::derive(
                            &p,
                            books[&i].peer_seed(j).unwrap(),
                        )),
                    );
                }
                if i <= 10 {
                    let pwd = Zeroizing::new(passphrases[i as usize - 1].as_bytes().to_vec());
                    let cfg =
                        cw::Config::default().with_storage_directory(dir.join(format!("s{i}")));
                    cw::Runner::new(cfg).start(|c| async move {
                        IsolatedSignerVault::create(c.child("vault"), "qtn-signer", data, &pwd)
                            .await
                            .unwrap();
                    });
                }
            } else {
                // Valid canonical KoalaBear Poseidon2 digest (`A01` / `Z05`).
                let dummy =
                    hash("DummyCommit", &(slot.tag_byte(), i)).unwrap();
                let mut kb = [0u8; 32];
                for chunk in 0..8 {
                    let v = u32::from_le_bytes(dummy[chunk * 4..chunk * 4 + 4].try_into().unwrap())
                        % 0x7f00_0001;
                    kb[chunk * 4..chunk * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                shares.insert(i, Id::new(kb));
            }
            identities.insert((slot, i), k);
        }
        let pk = match slot {
            Slot::Ica => chain.ica_transcript.pk_bytes.to_vec(),
            Slot::Root => mk_key(&mut rng).raw_pk_bytes().to_vec(),
            Slot::VetKd => cbor2::to_canonical_vec(&master).unwrap(),
        };
        transcripts.insert(slot, Id::new(hash("DkgTr", &slot.tag_byte()).unwrap()));
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                key_slot: slot,
                epoch: 1,
                threshold: if n == 16 { 11 } else { 9 },
                public_key_bytes: pk.into(),
                members,
                share_commitments: shares,
                pending_reshare: None,
                transport_keys: BTreeMap::new(),
                pair_versions: pairs.keys().map(|&k| (k, 1)).collect(),
                pairwise_seed_commitments: pairs,
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();
    }

    let target = TestTarget::next(
        LIVE_CHAIN,
        &chain.threshold_accounting,
        &chain.committee_epochs[&Slot::VetKd],
        &chain.l2_signers,
        1,
    )
    .unwrap();
    let self_test_ct = pq_vetkd_encrypt(
        &master,
        SELF_TEST_SCOPE,
        &target.identity(),
        target.challenge.as_slice(),
        &mut rng,
    );
    chain.pending_system_ops.clear();
    let now_ms = qtn_core::clock::monotonic_unix_now_ms();
    chain.genesis_unix_ms = now_ms;
    chain.last_block_timestamp_ms = now_ms;
    let mut g = PublicGenesis {
        version: 21,
        schema: STORAGE_SCHEMA_VERSION,
        anchor: chain.export_genesis_static_anchor(),
        snapshot: to_canonical_compact_vec(&chain.export_ledger_snapshot())
            .unwrap()
            .into(),
        validators: val_map.keys().map(|k| Pk::new(*k.as_array())).collect(),
        attestors: (1..=13)
            .map(|i| (i, Pk::new(*mk_key(&mut rng).raw_pk_bytes())))
            .collect(),
        dkg_transcripts: transcripts,
        member_votes: BTreeMap::new(),
        validator_votes: Votes::new(),
        landmark_wots: None,
    };
    let g_digest = g.digest().unwrap();
    for ((slot, i), k) in identities {
        let msg = hash("GenesisMember", &(Id::new(g_digest), slot.tag_byte(), i)).unwrap();
        g.member_votes.insert(
            (slot, i),
            sign_threshold_vote(i, "GenesisMember", &msg, k.raw_sk_bytes()).unwrap(),
        );
    }
    for (idx, k) in val_map.values().enumerate() {
        let i = idx as u32 + 1;
        g.validator_votes.insert(
            i,
            sign_threshold_vote(i, "Genesis", &g_digest, k.raw_sk_bytes()).unwrap(),
        );
    }
    let genesis_path = dir.join("genesis");
    std::fs::write(&genesis_path, cbor2::to_canonical_vec(&g).unwrap()).unwrap();

    let socks: Vec<_> = (0..9)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<String> = socks
        .iter()
        .map(|s| s.local_addr().unwrap().to_string())
        .collect();
    let rpc = &addrs[0..4];
    let p2p = &addrs[4..8];
    let edge = &addrs[8];
    let fmt_peers = |ep: &[String]| -> String {
        validators
            .iter()
            .zip(ep)
            .map(|(k, a)| format!("{}@{a}", hex::encode(k.raw_pk_bytes())))
            .collect::<Vec<_>>()
            .join(",")
    };
    let validator_pins = fmt_peers(rpc);
    let p2p_roster = fmt_peers(p2p);
    drop(socks);

    let mut val_procs = Vec::new();
    for (i, v) in validators.iter().enumerate() {
        val_procs.push(GuardedChild(
            Process::new(&validator_bin)
                .args([
                    "--dev",
                    "--threads",
                    "1",
                    "--page-cache-mb",
                    "8",
                    "--chain-id",
                    LIVE_CHAIN,
                    "--peers",
                    &p2p_roster,
                    "--p2p-bind",
                    &p2p[i],
                    "--rpc-bind",
                    &rpc[i],
                    "--genesis",
                ])
                .arg(&genesis_path)
                .arg("--data-dir")
                .arg(dir.join(format!("v{i}")))
                .env("QTN_VALIDATOR_SEED", hex::encode(v.seed_bytes()))
                .env("RAYON_NUM_THREADS", "1")
                .env("TOKIO_WORKER_THREADS", "2")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        ));
    }
    let _edge_proc = GuardedChild(
        Process::new(&gateway_bin)
            .args(["--validators", &rpc.join(","), "--bind", edge])
            .env("RAYON_NUM_THREADS", "1")
            .env("TOKIO_WORKER_THREADS", "2")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let spawn_worker = |idx_1based: usize| -> GuardedChild {
        let pwd_path = dir.join(format!("s{idx_1based}.pass"));
        std::fs::write(&pwd_path, passphrases[idx_1based - 1].as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pwd_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        GuardedChild(
            Process::new(&signer_bin)
                .args(["--worker", "--dev", "--chain-id", LIVE_CHAIN, "--genesis"])
                .arg(&genesis_path)
                .arg("--vault-dir")
                .arg(dir.join(format!("s{idx_1based}")))
                .arg("--passphrase-file")
                .arg(&pwd_path)
                .args(["--validators", &validator_pins])
                .env("RAYON_NUM_THREADS", "1")
                .env("TOKIO_WORKER_THREADS", "2")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let mut workers: BTreeMap<u32, GuardedChild> =
        (1..=10u32).map(|i| (i, spawn_worker(i as usize))).collect();

    let worker_req = |proc: &mut GuardedChild, job: &Job| -> Reply {
        write_frame(proc.0.stdin.as_mut().unwrap(), job).unwrap();
        let b = read_frame(proc.0.stdout.as_mut().unwrap())
            .unwrap()
            .expect("worker EOF");
        decode(&b, MAX_JOB).unwrap()
    };
    // `Err` = transport failure (connect, I/O, timeout, malformed response); `Ok` = any status.
    let http_request = |addr: &str, path: &str, body: &[u8]| -> Result<(u16, Vec<u8>), String> {
        const MAX_RESP: usize = 16 * 1024 * 1024;
        let sock = addr
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("no socket address")?;
        let mut stream =
            TcpStream::connect_timeout(&sock, Duration::from_secs(5)).map_err(|e| e.to_string())?;
        // POSTs run the validator's threshold preflight (witness verification), which takes
        // seconds on a loaded 2-vCPU runner.
        let read_timeout = Duration::from_secs(if body.is_empty() { 10 } else { 60 });
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let method = if body.is_empty() { "GET" } else { "POST" };
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
        if !body.is_empty() {
            stream.write_all(body).map_err(|e| e.to_string())?;
        }
        stream.flush().map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_RESP {
                return Err("response too large".into());
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("malformed HTTP response")?;
        let code = std::str::from_utf8(&raw[..sep])
            .ok()
            .and_then(|h| h.lines().next())
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .ok_or("malformed HTTP status line")?;
        Ok((code, raw[sep + 4..].to_vec()))
    };
    let http_call = |addr: &str, path: &str, body: &[u8]| -> Option<Vec<u8>> {
        http_request(addr, path, body)
            .ok()
            .and_then(|(code, b)| (200..300).contains(&code).then_some(b))
    };
    // Submits a gateway command until a validator accepts it. Validators reject a command whose
    // preflight outlived the head ("head advanced, retry against new order"), which happens
    // routinely when blocks finalize faster than a slow host verifies the witnesses; that, 5xx and
    // transport errors are retried (resubmission is deduplicated), anything else fails at once.
    let post_until_accepted = |path: &str, body: &[u8]| {
        let t0 = Instant::now();
        loop {
            let last = match http_request(edge, path, body) {
                Ok((code, _)) if (200..300).contains(&code) => return,
                Ok((code, b)) => {
                    let text = String::from_utf8_lossy(&b).into_owned();
                    if code < 500 && !text.contains("head advanced") {
                        panic!("{path} rejected with HTTP {code}: {text}");
                    }
                    format!("HTTP {code}: {text}")
                }
                Err(e) => e,
            };
            if t0.elapsed() > Duration::from_secs(120) {
                panic!("{path} not accepted within 120 s (last: {last})");
            }
            thread::sleep(Duration::from_millis(250));
        }
    };
    let fetch_edge_finalized = |path: &str| -> Vec<u8> {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(12) {
            if let Some(raw) = http_call(edge, path, &[]) {
                return raw;
            }
            thread::sleep(Duration::from_millis(150));
        }
        panic!("timeout fetching finalized edge resource {path}");
    };
    let read_current = |addr: &str, call_id: u64| -> Option<DecodedStateEntry> {
        let b = http_call(addr, &format!("/rpc/threshold/{call_id}"), &[])?;
        let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
        let key = if v["type"] == "pending" {
            syscall_state_key(call_id)
        } else {
            receipt_state_key(call_id)
        };
        decode_state_db_entry(&key, &hex::decode(v["encoded_value_hex"].as_str()?).ok()?).ok()
    };
    let t_start = Instant::now();
    let wait_no = std::cell::Cell::new(0u32);
    let status_of = |addr: &str| -> String {
        http_call(addr, "/rpc/status", &[])
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "<unreachable>".into())
    };
    let wait_for = |mut pred: Box<dyn FnMut() -> Option<()>>| {
        wait_no.set(wait_no.get() + 1);
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(90) {
            if pred().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(150));
        }
        for call_id in 1..=3u64 {
            let kind = http_call(&rpc[0], &format!("/rpc/threshold/{call_id}"), &[])
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .map(|v| v["type"].to_string());
            let entry = read_current(&rpc[0], call_id)
                .map(|e| format!("{e:?}").chars().take(1200).collect::<String>());
            eprintln!("live-l2: call {call_id} ({kind:?}): {entry:?}");
        }
        panic!(
            "timeout waiting for live L2 convergence #{} (t+{:.1} s); status: {}",
            wait_no.get(),
            t_start.elapsed().as_secs_f64(),
            status_of(&rpc[0])
        );
    };

    wait_for(Box::new(|| {
        let vals_ok = rpc.iter().all(|a| {
            http_call(a, "/rpc/status", &[]).is_some_and(|b| {
                serde_json::from_slice::<serde_json::Value>(&b).unwrap()["height"]
                    .as_u64()
                    .unwrap()
                    >= 2
            })
        });
        let edge_ok = http_call(edge, "/chain/status", &[]).is_some();
        (vals_ok && edge_ok).then_some(())
    }));
    assert!(matches!(
        worker_req(workers.get_mut(&1).unwrap(), &Job::Status),
        Reply::Status { consumed: 0, .. }
    ));

    let collect_votes = |workers: &mut BTreeMap<u32, GuardedChild>,
                         ids: &[u32],
                         job: &Job|
     -> Votes {
        let mut out = Votes::new();
        let mut exp = None;
        for &id in ids {
            match worker_req(workers.get_mut(&id).unwrap(), job) {
                Reply::Vote {
                    node,
                    digest,
                    signature,
                } => {
                    assert_eq!(node, id);
                    assert_eq!(*exp.get_or_insert(digest), digest);
                    out.insert(node, signature);
                }
                Reply::Refused { reason } => {
                    panic!("worker #{id} vote refused: {reason}")
                }
                _ => panic!("unexpected worker #{id} vote reply"),
            }
        }
        out
    };

    let collect_witnesses = |workers: &mut BTreeMap<u32, GuardedChild>,
                             quorum: &[u32],
                             call_id: u64,
                             decision: Id,
                             shares: &[qtn_core::pq_vetkd::protocol::Contribution]|
     -> qtn_core::threshold::VetKdAggregatedReceipt {
        let mut combined: Option<qtn_core::threshold::VetKdAggregatedReceipt> = None;
        let replies: Vec<(u32, Reply)> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(quorum.len());
            for (&id, w) in workers.iter_mut() {
                if !quorum.contains(&id) {
                    continue;
                }
                let out = w.0.stdout.as_mut().unwrap();
                let inp = w.0.stdin.as_mut().unwrap();
                handles.push(s.spawn(move || {
                    let rep = stream_witness_to_worker(out, inp, call_id, decision, shares)
                        .expect("streamed V12 witness RPC");
                    (id, rep)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (id, rep) in replies {
            let Reply::Witness { receipt } = rep else {
                panic!("worker #{id} Witness({call_id}) failed");
            };
            let comb = combined.get_or_insert_with(|| receipt.clone());
            assert_eq!(comb.contributions_root, receipt.contributions_root);
            assert_eq!(comb.aggregate, receipt.aggregate);
            comb.witnesses.extend(receipt.witnesses);
        }
        combined.expect("non-empty witness quorum")
    };

    // 0. Pre-fund Gas for `caller`, `val0_acct` (honest L1 seed), and `val1_acct` (garbage L1 seed)
    // and submit StrongBeacon Round 1 seed commitments BEFORE starting `call_id = 1`'s 30-block
    // `ATTEMPT_TTL` clock (`R2-TB-02`: only certified L1 validators with >= 10 QTN bond may submit
    // `SubmitBeaconSeed`, at 50 Gas (`GAS_COST_BEACON_SEED`) on the user-tx path).
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(*wallet.raw_sk_bytes()).unwrap();
    let sign_tx = |n, payload| {
        sign_passkey_tx_for_chain(LIVE_CHAIN, caller, "holder", n, payload, Some(&sk), None)
    };
    let val1_bond_before: u64 = serde_json::from_slice::<serde_json::Value>(
        &http_call(&rpc[0], &format!("/rpc/account/{val1_acct}"), &[]).unwrap(),
    )
    .unwrap()["locked_bond_uqtn"]
        .as_u64()
        .unwrap();
    let r1_scope = VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(LIVE_CHAIN);
    let honest_val0_ct = pq_vetkd_encrypt(
        &master,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0xA1; 32],
        &mut rng,
    );
    let val0_sk = ml_dsa_65::PrivateKey::try_from_bytes(*validators[0].raw_sk_bytes()).unwrap();
    let val1_sk = ml_dsa_65::PrivateKey::try_from_bytes(*validators[1].raw_sk_bytes()).unwrap();
    post_until_accepted(
        "/chain/tx",
        &cbor2::to_canonical_vec(&sign_tx(
            1,
            Tx::BurnQtnForGas {
                recipient: caller,
                gas_amount: 100,
                max_burn_uqtn: 5_000_000,
            },
        ))
        .unwrap(),
    );
    post_until_accepted(
        "/chain/tx",
        &cbor2::to_canonical_vec(&sign_passkey_tx_for_chain(
            LIVE_CHAIN,
            val0_acct,
            "holder",
            1,
            Tx::BurnQtnForGas {
                recipient: val0_acct,
                gas_amount: 60,
                max_burn_uqtn: 5_000_000,
            },
            Some(&val0_sk),
            None,
        ))
        .unwrap(),
    );
    post_until_accepted(
        "/chain/tx",
        &cbor2::to_canonical_vec(&sign_passkey_tx_for_chain(
            LIVE_CHAIN,
            val1_acct,
            "holder",
            1,
            Tx::BurnQtnForGas {
                recipient: val1_acct,
                gas_amount: 60,
                max_burn_uqtn: 5_000_000,
            },
            Some(&val1_sk),
            None,
        ))
        .unwrap(),
    );
    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                let c_ok = http_call(a, &format!("/rpc/account/{caller}"), &[]).is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 1
                });
                let v0_ok = http_call(a, &format!("/rpc/account/{val0_acct}"), &[]).is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 1
                });
                let v1_ok = http_call(a, &format!("/rpc/account/{val1_acct}"), &[]).is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 1
                });
                c_ok && v0_ok && v1_ok
            })
            .then_some(())
    }));
    post_until_accepted(
        "/chain/tx",
        &cbor2::to_canonical_vec(&sign_passkey_tx_for_chain(
            LIVE_CHAIN,
            val0_acct,
            "holder",
            2,
            Tx::SubmitBeaconSeed {
                beacon_round: 1,
                ciphertext: honest_val0_ct,
            },
            Some(&val0_sk),
            None,
        ))
        .unwrap(),
    );
    let mut garbage_ct = pq_vetkd_encrypt(
        &master,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0xEE; 32],
        &mut rng,
    );
    garbage_ct.encrypted_payload[0] ^= 0xFF;
    post_until_accepted(
        "/chain/tx",
        &cbor2::to_canonical_vec(&sign_passkey_tx_for_chain(
            LIVE_CHAIN,
            val1_acct,
            "holder",
            2,
            Tx::SubmitBeaconSeed {
                beacon_round: 1,
                ciphertext: garbage_ct,
            },
            Some(&val1_sk),
            None,
        ))
        .unwrap(),
    );
    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                let v0_ok =
                    http_call(a, &format!("/rpc/account/{val0_acct}"), &[]).is_some_and(|b| {
                        serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 2
                    });
                let v1_ok =
                    http_call(a, &format!("/rpc/account/{val1_acct}"), &[]).is_some_and(|b| {
                        serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 2
                    });
                v0_ok && v1_ok
            })
            .then_some(())
    }));

    // 1. Committee Self-Test (`call_id == 1`) with initial quorum `1..=9`.
    let initial_quorum: Vec<u32> = (1..=9).collect();
    let mut grant = TestGrant {
        target,
        ciphertext: Some(self_test_ct),
        votes: Votes::new(),
    };
    grant.votes = collect_votes(
        &mut workers,
        &initial_quorum,
        &Job::ApproveTest {
            grant: grant.clone(),
        },
    );
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: 0,
            action: Action::AuthorizeCommitteeSelfTest { grant },
        })
        .unwrap(),
    );
    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| matches!(read_current(a, 1), Some(DecodedStateEntry::PendingSyscall(_))))
            .then_some(())
    }));

    let permits_1 = collect_votes(
        &mut workers,
        &initial_quorum,
        &Job::ApproveDerivation {
            call_id: 1,
            signers: initial_quorum.clone(),
        },
    );
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: 1,
            action: Action::AuthorizeVetKdAttempt {
                signers: initial_quorum.clone(),
                votes: permits_1,
            },
        })
        .unwrap(),
    );

    let wait_decision = |call_id: u64| -> (Id, String, String) {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(60) {
            let mut d = None;
            let mut meta = None;
            let mut all_ready = true;
            for a in rpc {
                let Some(DecodedStateEntry::PendingSyscall(c)) = read_current(a, call_id) else {
                    all_ready = false;
                    break;
                };
                let Some(entry) = c.execution() else {
                    all_ready = false;
                    break;
                };
                let Some(att) = entry.derivation.as_ref() else {
                    all_ready = false;
                    break;
                };
                let dig = Id::new(hash("VetKdDecision", att).unwrap());
                assert_eq!(*d.get_or_insert(dig), dig);
                let si = qtn_core::pq_vetkd::protocol::ShareInput::from_call(&c, att)
                    .expect("ShareInput::from_call");
                meta = Some((si.scope, si.identity));
            }
            if all_ready {
                if let (Some(dig), Some((sc, id_str))) = (d, meta) {
                    return (dig, sc, id_str);
                }
            }
            thread::sleep(Duration::from_millis(150));
        }
        panic!("timeout awaiting VetKdDecision for call #{call_id}");
    };

    let (dec1, scope1, ident1) = wait_decision(1);
    let (shares1, delta1) = {
        let mut pipes: Vec<_> = workers
            .iter_mut()
            .filter(|(id, _)| initial_quorum.contains(id))
            .map(|(&id, w)| {
                (
                    id,
                    w.0.stdout.as_mut().unwrap(),
                    w.0.stdin.as_mut().unwrap(),
                )
            })
            .collect();
        qtn_node::worker_rpc::drive_distributed_vetkd_derive_on_pipes(
            &mut pipes, 1, dec1, &scope1, &ident1,
        )
        .expect("distributed SampleG + optimistic Derive(1)")
    };

    let receipt1 = collect_witnesses(&mut workers, &initial_quorum, 1, dec1, &shares1);

    // Single-use WAL durability check across process kill & restart (`A05`) while `call_id = 1`
    // is still pending on-chain so the worker verifies the live order and hits its WAL guard:
    drop(workers.remove(&1).unwrap());
    workers.insert(1, spawn_worker(1));
    assert!(matches!(
        worker_req(workers.get_mut(&1).unwrap(), &Job::Status),
        Reply::Status { consumed: 1, .. }
    ));
    let Reply::Refused { reason } = worker_req(
        workers.get_mut(&1).unwrap(),
        &Job::VetKdSampleGBegin {
            call_id: 1,
            decision: dec1,
        },
    ) else {
        panic!("restarted worker #1 must refuse duplicate SampleGBegin on consumed session");
    };
    assert!(
        reason.contains("WAL"),
        "expected WAL single-use rejection, got: {reason}"
    );
    let Reply::Refused { reason } = worker_req(
        workers.get_mut(&1).unwrap(),
        &Job::Derive {
            call_id: 1,
            decision: dec1,
            delta_z_packed: delta1.into(),
        },
    ) else {
        panic!("restarted worker #1 must refuse duplicate Derive on consumed session");
    };
    assert!(
        reason.contains("WAL"),
        "expected WAL single-use rejection, got: {reason}"
    );

    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: 1,
            action: Action::DeliverVetKdReceipt {
                derivation: receipt1,
            },
        })
        .unwrap(),
    );
    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                matches!(
                    read_current(a, 1),
                    Some(DecodedStateEntry::CompletedReceipt(
                        Receipt::CommitteeTestPassed { .. }
                    ))
                )
            })
            .then_some(())
    }));

    // 2. Real User `CallAppVaultDerive` Order + Worker `#9` Exit & Reselection to `{1..=8, 10}` (`A05`)!
    let gas_before: u64 = serde_json::from_slice::<serde_json::Value>(
        &http_call(&rpc[0], &format!("/rpc/account/{caller}"), &[]).unwrap(),
    )
    .unwrap()["total_gas"]
        .as_u64()
        .unwrap();

    let user_ct = pq_vetkd_encrypt(
        &master,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{caller}:live-e2e"),
        b"live-l2-e2e-ok",
        &mut rng,
    );
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let user_order = GatewayOrder {
        request: sign_tx(
            2,
            Tx::CallAppVaultDerive {
                identity_suffix: "live-e2e".into(),
                ciphertext: user_ct.clone(),
                tpk,
            },
        ),
        fee: None,
    };
    post_until_accepted(
        "/chain/threshold/order",
        &cbor2::to_canonical_vec(&user_order).unwrap(),
    );

    // Discover `user_cid` (`caller_account == caller`) regardless of whether `StrongBeacon` Round 1
    // auto-enqueued as `call_id == 2` or `call_id == 3`!
    let user_cid_cell = std::cell::Cell::new(0u64);
    wait_for(Box::new(|| {
        for cand in [2u64, 3u64] {
            let found = rpc.iter().all(|a| {
                matches!(
                    read_current(a, cand),
                    Some(DecodedStateEntry::PendingSyscall(ref c)) if c.caller_account() == caller
                )
            });
            if found {
                user_cid_cell.set(cand);
                return Some(());
            }
        }
        None
    }));
    let user_cid = user_cid_cell.get();

    // Simulate worker `#9` crashing/exiting and reselect `{1, 2, 3, 4, 5, 6, 7, 8, 10}`!
    drop(workers.remove(&9).unwrap());
    let reselected: Vec<u32> = vec![1, 2, 3, 4, 5, 6, 7, 8, 10];
    let permits_2 = collect_votes(
        &mut workers,
        &reselected,
        &Job::ApproveDerivation {
            call_id: user_cid,
            signers: reselected.clone(),
        },
    );
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: user_cid,
            action: Action::AuthorizeVetKdAttempt {
                signers: reselected.clone(),
                votes: permits_2,
            },
        })
        .unwrap(),
    );

    let (dec2, scope2, ident2) = wait_decision(user_cid);
    let (shares2, _delta2) = {
        let mut pipes: Vec<_> = workers
            .iter_mut()
            .filter(|(id, _)| reselected.contains(id))
            .map(|(&id, w)| {
                (
                    id,
                    w.0.stdout.as_mut().unwrap(),
                    w.0.stdin.as_mut().unwrap(),
                )
            })
            .collect();
        qtn_node::worker_rpc::drive_distributed_vetkd_derive_on_pipes(
            &mut pipes, user_cid, dec2, &scope2, &ident2,
        )
        .expect("distributed SampleG + optimistic Derive(user)")
    };
    let receipt2 = collect_witnesses(&mut workers, &reselected, user_cid, dec2, &shares2);
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: user_cid,
            action: Action::DeliverVetKdReceipt {
                derivation: receipt2,
            },
        })
        .unwrap(),
    );

    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                matches!(
                    read_current(a, user_cid),
                    Some(DecodedStateEntry::CompletedReceipt(
                        Receipt::VetKdDerived { .. }
                    ))
                )
            })
            .then_some(())
    }));

    // Verify receipt + finality certificate + QMDB Current proof through `qtn-gateway`!
    let status_raw = fetch_edge_finalized(&format!("/chain/threshold/{user_cid}"));
    let status_json: serde_json::Value = serde_json::from_slice(&status_raw).unwrap();
    assert_eq!(status_json["type"], "receipt");
    let anchor_h = status_json["anchor_height"].as_u64().unwrap();
    let packet_raw = fetch_edge_finalized(&format!("/chain/threshold/finality/{anchor_h}"));
    let mut suffix_blocks: Vec<QtnSimplexBlock> = Vec::new();
    let mut cur_dig = status_json["simplex_digest_hex"].as_str().unwrap().to_string();
    let cert_dig = status_json["certified_digest_hex"].as_str().unwrap();
    while cur_dig != cert_dig {
        let b_raw = fetch_edge_finalized(&format!(
            "/chain/block/{}",
            anchor_h + 1 + suffix_blocks.len() as u64
        ));
        let b_json: serde_json::Value = serde_json::from_slice(&b_raw).unwrap();
        let sb = hex::decode(b_json["simplex_block_cbor_hex"].as_str().unwrap()).unwrap();
        suffix_blocks.push(decode(&sb, 4 * 1024 * 1024).unwrap());
        cur_dig = b_json["digest_hex"].as_str().unwrap().to_string();
    }
    let val_set: Set<MlDsa65PublicKey> = validators
        .iter()
        .map(|k| k.public_key())
        .try_collect()
        .unwrap();
    let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), val_set);
    let fin_entry =
        FinalityPacket::verify(&packet_raw, &scheme, LIVE_CHAIN, anchor_h, &suffix_blocks)
            .unwrap();
    let qmdb_proof: QtnVerifiableStateProof = decode(
        &hex::decode(status_json["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
        2 * 1024 * 1024,
    )
    .unwrap();
    let rcpt_key = receipt_state_key(user_cid);
    let proven_val = qmdb_proof
        .verify(&rcpt_key, &Digest::from(fin_entry.ledger_block.state_root))
        .unwrap()
        .unwrap();
    let DecodedStateEntry::CompletedReceipt(Receipt::VetKdDerived {
        call_id: proven_cid,
        aggregated_share,
        ..
    }) = decode_state_db_entry(&rcpt_key, proven_val).unwrap()
    else {
        panic!("expected proven VetKdDerived receipt");
    };
    assert_eq!(proven_cid, user_cid);
    let pt = client_decrypt_with_vetkd_share(&master, &tsk, &user_ct, &aggregated_share).unwrap();
    assert_eq!(pt, b"live-l2-e2e-ok");

    let Reply::Status {
        consumed: w1_consumed,
        ..
    } = worker_req(workers.get_mut(&1).unwrap(), &Job::Status)
    else {
        panic!("expected worker #1 status");
    };
    assert_eq!(w1_consumed, 2);
    let gas_after: u64 = serde_json::from_slice::<serde_json::Value>(
        &http_call(&rpc[0], &format!("/rpc/account/{caller}"), &[]).unwrap(),
    )
    .unwrap()["total_gas"]
        .as_u64()
        .unwrap();
    assert_eq!(gas_after, gas_before - 50);

    // 3. Live Multi-Process `StrongBeacon` Round 1 with Worker `#9` STILL Offline
    //    + 1 Garbage Ciphertext Contributor Slashed (`100 bps`) + `NS_BEACON_BUF` Zero-Residue Check!
    let sb_cid = if user_cid == 2 { 3 } else { 2 };
    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                matches!(
                    read_current(a, sb_cid),
                    Some(DecodedStateEntry::PendingSyscall(ref c))
                        if c.execution().and_then(|e| e.beacon_round) == Some(1)
                )
            })
            .then_some(())
    }));

    let permits_3 = collect_votes(
        &mut workers,
        &reselected,
        &Job::ApproveDerivation {
            call_id: sb_cid,
            signers: reselected.clone(),
        },
    );
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: sb_cid,
            action: Action::AuthorizeVetKdAttempt {
                signers: reselected.clone(),
                votes: permits_3,
            },
        })
        .unwrap(),
    );

    let (dec3, scope3, ident3) = wait_decision(sb_cid);
    assert_eq!(scope3, r1_scope);
    assert_eq!(ident3, DEFAULT_STRONG_BEACON_IDENTITY);
    let (shares3, _delta3) = {
        let mut pipes: Vec<_> = workers
            .iter_mut()
            .filter(|(id, _)| reselected.contains(id))
            .map(|(&id, w)| {
                (
                    id,
                    w.0.stdout.as_mut().unwrap(),
                    w.0.stdin.as_mut().unwrap(),
                )
            })
            .collect();
        qtn_node::worker_rpc::drive_distributed_vetkd_derive_on_pipes(
            &mut pipes, sb_cid, dec3, &scope3, &ident3,
        )
        .expect("distributed SampleG + optimistic Derive(sb) for StrongBeacon_1")
    };
    let receipt3 = collect_witnesses(&mut workers, &reselected, sb_cid, dec3, &shares3);
    post_until_accepted(
        "/chain/threshold",
        &cbor2::to_canonical_vec(&ThreshCmd {
            call_id: sb_cid,
            action: Action::DeliverVetKdReceipt {
                derivation: receipt3,
            },
        })
        .unwrap(),
    );

    wait_for(Box::new(|| {
        rpc.iter()
            .all(|a| {
                http_call(a, "/rpc/status", &[]).is_some_and(|b| {
                    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
                    // Proposers immediately auto-submit Round 2 seeds via `maybe_build_beacon_seed_sysop`
                    // on the very next block after Round 1 settles, so global `beacon_buffer_count`
                    // can already reflect Round 2; Round 1 zero-residue is proven below via QMDB
                    // exclusion proofs on `beacon_buf_state_key(1, ...)`.
                    v["latest_strong_beacon_round"].as_u64().unwrap_or(0) >= 1
                })
            })
            .then_some(())
    }));

    let round1_raw = fetch_edge_finalized("/chain/randomness/round/1");
    let round1_json: serde_json::Value = serde_json::from_slice(&round1_raw).unwrap();
    let sb_hex = round1_json["strong_beacon_hex"].as_str().unwrap().to_string();
    assert_eq!(sb_hex.len(), 64);
    assert_ne!(sb_hex, "00".repeat(32));
    assert!(round1_json["contributor_count"].as_u64().unwrap() >= 1);
    assert_eq!(round1_json["slashed_count"].as_u64().unwrap(), 1);

    // Independently verify the QMDB Current inclusion proof for `beacon_round_state_key(1)`!
    let sb_anchor_h = round1_json["anchor_height"].as_u64().unwrap();
    let sb_pkt_raw = fetch_edge_finalized(&format!("/chain/threshold/finality/{sb_anchor_h}"));
    let mut sb_suffix: Vec<QtnSimplexBlock> = Vec::new();
    let mut sb_cur_dig = round1_json["simplex_digest_hex"].as_str().unwrap().to_string();
    let sb_cert_dig = round1_json["certified_digest_hex"].as_str().unwrap();
    while sb_cur_dig != sb_cert_dig {
        let b_raw = fetch_edge_finalized(&format!(
            "/chain/block/{}",
            sb_anchor_h + 1 + sb_suffix.len() as u64
        ));
        let b_json: serde_json::Value = serde_json::from_slice(&b_raw).unwrap();
        let sb = hex::decode(b_json["simplex_block_cbor_hex"].as_str().unwrap()).unwrap();
        sb_suffix.push(decode(&sb, 4 * 1024 * 1024).unwrap());
        sb_cur_dig = b_json["digest_hex"].as_str().unwrap().to_string();
    }
    let sb_fin_entry =
        FinalityPacket::verify(&sb_pkt_raw, &scheme, LIVE_CHAIN, sb_anchor_h, &sb_suffix).unwrap();
    let sb_qmdb_proof: QtnVerifiableStateProof = decode(
        &hex::decode(round1_json["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
        2 * 1024 * 1024,
    )
    .unwrap();
    let sb_key = beacon_round_state_key(1);
    let sb_proven_val = sb_qmdb_proof
        .verify(&sb_key, &Digest::from(sb_fin_entry.ledger_block.state_root))
        .unwrap()
        .unwrap();
    let DecodedStateEntry::BeaconEntry(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        decode_state_db_entry(&sb_key, sb_proven_val).unwrap()
    else {
        panic!("expected proven StrongBeaconRecord round 1");
    };
    assert_eq!(hex::encode(*strong_beacon.beacon_output), sb_hex);
    assert_eq!(strong_beacon.slashed_contributors, vec![val1_acct]);

    // Cryptographically prove Round 1 `NS_BEACON_BUF` zero-residue via QMDB exclusion proofs on
    // every validator (independent of any Round 2 seeds auto-submitted in subsequent blocks).
    let mut round1_buf_remaining = 0usize;
    for acct in [val0_acct, val1_acct] {
        let buf_key = beacon_buf_state_key(1, &acct);
        let proof_path = format!("/rpc/state/proof/{}", hex::encode(buf_key));
        for a in rpc {
            let raw = http_call(a, &proof_path, &[])
                .unwrap_or_else(|| panic!("failed fetching {proof_path} from {a}"));
            let pj: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            if pj["kind"] != "exclusion" {
                round1_buf_remaining += 1;
                continue;
            }
            let root_bytes: [u8; 32] = hex::decode(pj["state_root_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let excl_proof: QtnVerifiableStateProof = decode(
                &hex::decode(pj["verifiable_proof_cbor_hex"].as_str().unwrap()).unwrap(),
                2 * 1024 * 1024,
            )
            .unwrap();
            assert_eq!(
                excl_proof.verify(&buf_key, &Digest::from(root_bytes)).unwrap(),
                None,
                "Round 1 NS_BEACON_BUF key for {acct} must be absent on {a}"
            );
        }
    }
    assert_eq!(
        round1_buf_remaining, 0,
        "all Round 1 NS_BEACON_BUF entries must be pruned after settlement"
    );

    let val1_bond_after: u64 = serde_json::from_slice::<serde_json::Value>(
        &http_call(&rpc[0], &format!("/rpc/account/{val1_acct}"), &[]).unwrap(),
    )
    .unwrap()["locked_bond_uqtn"]
        .as_u64()
        .unwrap();
    assert_eq!(
        val1_bond_after,
        val1_bond_before - val1_bond_before / 100,
        "garbage ciphertext validator must be slashed 1% (100 bps) on-chain"
    );

    let Reply::Status {
        consumed: w1_consumed_final,
        ..
    } = worker_req(workers.get_mut(&1).unwrap(), &Job::Status)
    else {
        panic!("expected worker #1 final status");
    };
    assert_eq!(w1_consumed_final, 3);

    println!(
        "{}",
        serde_json::json!({
            "status": "ok",
            "call_id": user_cid,
            "strong_beacon_call_id": sb_cid,
            "strong_beacon_round": 1,
            "strong_beacon_hex": sb_hex,
            "strong_beacon_contributors": strong_beacon.contributor_count,
            "strong_beacon_slashed": 1,
            "beacon_buffer_remaining": round1_buf_remaining,
            "anchor_height": anchor_h,
            "reselected_signers": reselected,
            "wal_consumed_worker_1": w1_consumed,
            "wal_consumed_worker_1_final": w1_consumed_final,
            "plaintext": String::from_utf8(pt).unwrap(),
        })
    );
}
