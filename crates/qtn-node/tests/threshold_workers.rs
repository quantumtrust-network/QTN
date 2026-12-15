//! Real validator and holder processes over loopback. The fixture creates
//! throwaway shares before launching the isolated workers. It is not a DKG test.
use commonware_cryptography::Signer as _;
use commonware_runtime::{tokio as cw, Runner as _, Supervisor as _};
use fips204::{ml_dsa_65, traits::SerDes};
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{
        compute_kernel_vetkd_scope, derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg,
        PasskeyCredential, QuantumTrustChain, SystemPrimitivePayload as Tx,
        ThresholdSyscallReceipt as Receipt, MIN_L2_SIGNER_BOND_UQTN,
    },
    committee::{
        compute_vetkd_share_commitment, vetkd_share_to_vault_bytes, CommitteeEpochState,
        L2SignerRegistration, ThresholdKeySlot as Slot,
    },
    p2p_node::sign_threshold_vote,
    pq_vetkd::{
        client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
        run_pq_vetkd_dkg,
    },
    ring::os_seeded_rng,
    shamir::setup_pairwise_prf_network,
    stable_codec::to_canonical_compact_vec,
    state_delta::{decode_state_db_entry, receipt_state_key, syscall_state_key, DecodedStateEntry},
    system_ops::SystemOp,
    threshold::{
        Accounting, Action, Command, GatewayOrder, Id, TestGrant, TestTarget, Votes,
        SELF_TEST_SCOPE,
    },
};
use qtn_node::{
    consensus_node::QtnGenesisTemplate,
    gateway_edge::forward_http_once,
    genesis::PublicGenesis,
    mldsa_scheme::MlDsa65PrivateKey as Key,
    signer_vault::{IsolatedSignerVault, SignerVaultData},
    worker_rpc::{read_frame, write_frame, Job, Reply, MAX_JOB},
};
use qtn_zk::threshold::{decode, hash};
use rand::RngExt;
use serde_bytes::ByteArray;
use std::{
    collections::BTreeMap,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command as Process, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const CHAIN: &str = "qtn-worker-loopback-21";
type Pk = ByteArray<1952>;
struct ChildProcess(Child);
impl Drop for ChildProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn account(chain: &mut QuantumTrustChain, key: &Key) -> AccountId {
    let alg = CosePasskeyAlg::MlDsa65PostQuantum;
    let account = derive_account_id(alg, key.raw_pk_bytes(), 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account,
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
    account
}
fn bytes(t: &impl serde::Serialize) -> Vec<u8> {
    cbor2::to_canonical_vec(t).unwrap()
}
fn key() -> Key {
    Key::from_seed_bytes(os_seeded_rng().random())
}
#[path = "threshold_workers/ica.rs"]
mod ica;

fn fixture(
    dir: &Path,
    validators: &[Key],
    pass: &[String],
    signing: bool,
) -> (
    PublicGenesis,
    TestGrant,
    Key,
    AccountId,
    Option<ica::Fixture>,
) {
    let mut rng = os_seeded_rng();
    let template = QtnGenesisTemplate::deterministic(
        CHAIN,
        31,
        qtn_core::clock::unix_now_ms(),
        BTreeMap::new(),
    );
    let mut chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    let wallet = key();
    let caller = account(&mut chain, &wallet);
    let mut val = BTreeMap::new();
    for k in validators {
        let acct = account(&mut chain, k);
        chain.accounts.get_mut(&acct).unwrap().randao_commit =
            ByteArray::new(qtn_node::genesis::initial_validator_randao_commit(CHAIN, acct, k));
        val.insert(k.public_key(), k);
    }
    let books = setup_pairwise_prf_network(13, &mut rng);
    let (master, replicas) = run_pq_vetkd_dkg(9, 13, &books, &mut rng);
    let master_id = Id::new(master.master_key_id().unwrap());
    chain.vetkd_mpk = master.clone();
    chain.ica_ski = qtn_core::x509::compute_ski_20(&chain.ica_transcript.pk_bytes);
    chain.threshold_accounting = Accounting::genesis(*master_id);
    chain.threshold_accounting.signed_genesis = true;
    let mut transcripts = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let issuance = signing.then(|| ica::install(dir, pass, &mut chain, &mut identities));
    for slot in [Slot::Root, Slot::Ica, Slot::VetKd] {
        if signing && slot == Slot::Ica {
            transcripts.insert(slot, issuance.as_ref().unwrap().transcript);
            continue;
        }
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
            let a = account(&mut chain, &k);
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
                    let p =
                        hash("PairRoot", &(21u8, CHAIN, 3u8, master_id, 1u64, j, i, 1u64)).unwrap();
                    pairs.insert(
                        (j, i),
                        Id::new(qtn_zk::vetkd_air::pair::derive(
                            &p,
                            books[&i].peer_seed(j).unwrap(),
                        )),
                    );
                }
                if !signing {
                    let pwd = Zeroizing::new(pass[i as usize - 1].as_bytes().to_vec());
                    let cfg =
                        cw::Config::default().with_storage_directory(dir.join(format!("s{i}")));
                    cw::Runner::new(cfg).start(|c| async move {
                        IsolatedSignerVault::create(c.child("vault"), "qtn-signer", data, &pwd)
                            .await
                            .unwrap();
                    });
                }
            } else {
                shares.insert(i, Id::new(rng.random()));
            }
            identities.insert((slot, i), k);
        }
        let pk = match slot {
            Slot::Ica => chain.ica_transcript.pk_bytes.to_vec(),
            Slot::Root => key().raw_pk_bytes().to_vec(),
            Slot::VetKd => bytes(&master),
        };
        transcripts.insert(slot, Id::new(rng.random()));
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
        CHAIN,
        &chain.threshold_accounting,
        &chain.committee_epochs[&if signing { Slot::Ica } else { Slot::VetKd }],
        &chain.l2_signers,
        1,
    )
    .unwrap();
    let ct = (!signing).then(|| {
        pq_vetkd_encrypt(
            &master,
            SELF_TEST_SCOPE,
            &target.identity(),
            target.challenge.as_slice(),
            &mut rng,
        )
    });
    chain.pending_system_ops.clear();
    let now_ms = qtn_core::clock::monotonic_unix_now_ms();
    chain.genesis_unix_ms = now_ms;
    chain.last_block_timestamp_ms = now_ms;
    let mut g = PublicGenesis {
        version: 21,
        schema: qtn_core::storage::STORAGE_SCHEMA_VERSION,
        anchor: chain.export_genesis_static_anchor(),
        snapshot: to_canonical_compact_vec(&chain.export_ledger_snapshot())
            .unwrap()
            .into(),
        validators: val.keys().map(|k| Pk::new(*k.as_array())).collect(),
        attestors: (1..=13)
            .map(|i| (i, Pk::new(*key().raw_pk_bytes())))
            .collect(),
        dkg_transcripts: transcripts,
        member_votes: BTreeMap::new(),
        validator_votes: Votes::new(),
        landmark_wots: None,
    };
    let digest = g.digest().unwrap();
    for ((slot, i), k) in identities {
        let msg = hash("GenesisMember", &(Id::new(digest), slot.tag_byte(), i)).unwrap();
        g.member_votes.insert(
            (slot, i),
            sign_threshold_vote(i, "GenesisMember", &msg, k.raw_sk_bytes()).unwrap(),
        );
    }
    for (index, k) in val.values().enumerate() {
        let i = index as u32 + 1;
        g.validator_votes.insert(
            i,
            sign_threshold_vote(i, "Genesis", &digest, k.raw_sk_bytes()).unwrap(),
        );
    }
    (
        g,
        TestGrant {
            target,
            ciphertext: ct,
            votes: Votes::new(),
        },
        wallet,
        caller,
        issuance,
    )
}
fn worker(dir: &Path, pins: &str, i: usize, pwd: &str) -> ChildProcess {
    let pwd_path = dir.join(format!("s{i}.pass"));
    std::fs::write(&pwd_path, pwd.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pwd_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut command = Process::new(env!("CARGO_BIN_EXE_qtn-signer"));
    let peers = dir.join("peers.cbor");
    if peers.is_file() {
        command.arg("--mpc-peers").arg(peers);
    }
    ChildProcess(
        command
            .args(["--worker", "--dev", "--chain-id", CHAIN, "--genesis"])
            .arg(dir.join("genesis"))
            .arg("--vault-dir")
            .arg(dir.join(format!("s{i}")))
            .arg("--passphrase-file")
            .arg(&pwd_path)
            .args(["--validators", pins])
            .env("RAYON_NUM_THREADS", "2")
            .env("TOKIO_WORKER_THREADS", "2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}
fn request(proc: &mut ChildProcess, j: &Job) -> Reply {
    write_frame(proc.0.stdin.as_mut().unwrap(), j).unwrap();
    let b = read_frame(proc.0.stdout.as_mut().unwrap())
        .unwrap()
        .expect("worker EOF");
    decode(&b, MAX_JOB).unwrap()
}
fn run(procs: &mut [ChildProcess], j: &Job) -> Vec<Reply> {
    thread::scope(|s| {
        let pending: Vec<_> = procs
            .iter_mut()
            .map(|p| s.spawn(move || request(p, j)))
            .collect();
        pending.into_iter().map(|x| x.join().unwrap()).collect()
    })
}
fn votes(procs: &mut [ChildProcess], j: &Job) -> Votes {
    let mut result = Votes::new();
    let mut expected = None;
    for reply in run(procs, j) {
        match reply {
            Reply::Vote {
                node,
                digest,
                signature,
            } => {
                assert_eq!(*expected.get_or_insert(digest), digest);
                assert!(result.insert(node, signature).is_none());
            }
            Reply::Refused { reason } => panic!("vote refused: {reason}"),
            _ => panic!("unexpected reply"),
        }
    }
    result
}
fn fetch(addr: &str, path: &str, body: &[u8]) -> Option<Vec<u8>> {
    let (code, _, _, raw) = forward_http_once(
        addr,
        if body.is_empty() { "GET" } else { "POST" },
        path,
        "application/cbor",
        body,
        Duration::from_secs(4),
    )
    .ok()?;
    (200..300).contains(&code).then_some(raw)
}
fn submit(addrs: &[String], path: &str, t: &impl serde::Serialize) {
    let raw = bytes(t);
    assert!(
        addrs
            .iter()
            .filter(|addr| fetch(addr, path, &raw).is_some())
            .count()
            > 0,
        "rejected {path}"
    );
}
fn wait<T>(mut read: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(t) = read() {
            return t;
        }
        assert!(
            start.elapsed() < Duration::from_secs(75),
            "timeout awaiting validators"
        );
        thread::sleep(Duration::from_millis(150));
    }
}
fn current(addr: &str, id: u64) -> Option<DecodedStateEntry> {
    let b = fetch(addr, &format!("/rpc/threshold/{id}"), &[])?;
    let v: serde_json::Value = serde_json::from_slice(&b).ok()?;
    let key = if v["type"] == "pending" {
        syscall_state_key(id)
    } else {
        receipt_state_key(id)
    };
    decode_state_db_entry(&key, &hex::decode(v["encoded_value_hex"].as_str()?).ok()?).ok()
}

#[test]
#[ignore = "dedicated host only: launches four validators and thirteen holders"]
fn signed_genesis_self_test_then_real_derivation_and_restart() {
    exercise(false);
}

#[test]
#[ignore = "dedicated host only: two complete MPC inventories and nine simultaneous share provers"]
fn two_batch_ica_workers_reject_then_release() {
    exercise(true);
}

fn exercise(signing: bool) {
    let mut rng = os_seeded_rng();
    let temp = Directory(std::env::temp_dir().join(format!("qtn-v21-{}", rng.random::<u128>())));
    let dir = &temp.0;
    std::fs::create_dir(dir).unwrap();
    let validators: Vec<_> = (0..4).map(|_| key()).collect();
    let pass = Zeroizing::new(
        (0..13)
            .map(|_| hex::encode(rng.random::<[u8; 32]>()))
            .collect::<Vec<_>>(),
    );
    let (genesis, mut grant, wallet, caller, issuance) = fixture(dir, &validators, &pass, signing);
    std::fs::write(dir.join("genesis"), bytes(&genesis)).unwrap();
    let sockets: Vec<_> = (0..8)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<_> = sockets
        .iter()
        .map(|s| s.local_addr().unwrap().to_string())
        .collect();
    let (rpc, p2p) = addrs.split_at(4);
    let peers = |addresses: &[String]| {
        validators
            .iter()
            .zip(addresses)
            .map(|(k, a)| format!("{}@{a}", hex::encode(k.raw_pk_bytes())))
            .collect::<Vec<_>>()
            .join(",")
    };
    let pins = peers(rpc);
    drop(sockets);
    let mut nodes = Vec::new();
    for (i, v) in validators.iter().enumerate() {
        nodes.push(ChildProcess(
            Process::new(env!("CARGO_BIN_EXE_qtn-validator"))
                .args([
                    "--dev",
                    "--threads",
                    "1",
                    "--page-cache-mb",
                    "8",
                    "--chain-id",
                    CHAIN,
                    "--peers",
                    &peers(p2p),
                    "--p2p-bind",
                    &p2p[i],
                    "--rpc-bind",
                    &rpc[i],
                    "--genesis",
                ])
                .arg(dir.join("genesis"))
                .arg("--data-dir")
                .arg(dir.join(format!("v{i}")))
                .env("QTN_VALIDATOR_SEED", hex::encode(v.seed_bytes()))
                .env("RAYON_NUM_THREADS", "1")
                .env("TOKIO_WORKER_THREADS", "2")
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        ));
    }
    let mut workers: Vec<_> = pass
        .iter()
        .take(if signing { 9 } else { 13 })
        .enumerate()
        .map(|(i, p)| worker(dir, &pins, i + 1, p))
        .collect();
    wait(|| {
        rpc.iter()
            .all(|addr| {
                fetch(addr, "/rpc/status", &[]).is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(&b).unwrap()["height"]
                        .as_u64()
                        .unwrap()
                        >= 2
                })
            })
            .then_some(())
    });
    if let Some(issuance) = issuance {
        return ica::exercise(issuance, &mut workers, rpc, grant);
    }
    // The private pipe must reject cross-slot signing operations before
    // touching a signing inventory, including in a signed-genesis network.
    use qtn_core::{signing_batch::DirectedCiphertext, threshold::Manifest};
    use qtn_node::worker_rpc::{DeliveryInput, SigningStep};
    let id = Id::new([5; 32]);
    let manifest = Manifest {
        bundle_id: 1,
        holders: (1..=13).collect(),
        width: 2,
        slots_root: id,
        bind_transcript_root: id,
        prep_id: id,
    };
    let input = || DeliveryInput {
        leaves: vec![],
        paths: vec![],
        revocations: vec![],
    };
    let w = &mut workers[0];
    assert!(matches!(
        request(w, &Job::ReconcileRotation),
        Reply::Status { .. }
    ));
    assert!(matches!(
        request(
            w,
            &Job::Prepare {
                manifest: manifest.clone(),
                batch: 0,
                participants: (1..=9).collect()
            }
        ),
        Reply::Refused { .. }
    ));
    for step in [
        SigningStep::Allocate { manifest },
        SigningStep::Send { input: input() },
        SigningStep::Receive {
            input: input(),
            messages: vec![],
        },
        SigningStep::ApproveLock {
            headers: BTreeMap::new(),
            ready: BTreeMap::new(),
        },
        SigningStep::Evaluate,
        SigningStep::Release {
            votes: Votes::new(),
        },
        SigningStep::Close,
        SigningStep::Answer {
            header: id,
            delivery: DirectedCiphertext {
                receiver: 1,
                ciphertext: vec![1].into(),
                path: vec![],
            },
            complaint: vec![1].into(),
        },
    ] {
        assert!(
            matches!(request(w,&Job::Signing{call_id:1,decision:id,evidence:vec![],step}),
            Reply::Refused{reason} if reason=="not a signing holder")
        );
    }
    let master = &genesis.anchor.vetkd_mpk;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(*wallet.raw_sk_bytes()).unwrap();
    let sign = |n, t| sign_passkey_tx_for_chain(CHAIN, caller, "holder", n, t, Some(&sk), None);
    let ct = pq_vetkd_encrypt(
        master,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{caller}:live"),
        b"live worker",
        &mut rng,
    );
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let order = GatewayOrder {
        request: sign(
            2,
            Tx::CallAppVaultDerive {
                identity_suffix: "live".into(),
                ciphertext: ct.clone(),
                tpk,
            },
        ),
        fee: None,
    };
    submit(
        rpc,
        "/rpc/tx",
        &sign(
            1,
            Tx::BurnQtnForGas {
                recipient: caller,
                gas_amount: 100,
                max_burn_uqtn: 5_000_000,
            },
        ),
    );
    wait(|| {
        rpc.iter()
            .all(|a| {
                fetch(a, &format!("/rpc/account/{caller}"), &[]).is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(&b).unwrap()["tx_nonce"] == 1
                })
            })
            .then_some(())
    });
    assert!(fetch(&rpc[0], "/rpc/threshold/order", &bytes(&order)).is_none());
    grant.votes = votes(
        &mut workers[..9],
        &Job::ApproveTest {
            grant: grant.clone(),
        },
    );
    let begin = Command {
        call_id: 0,
        action: Action::AuthorizeCommitteeSelfTest { grant },
    };
    submit(rpc, "/rpc/threshold", &begin);
    let participants: Vec<_> = (1..=9).collect();
    for call_id in 1..=2 {
        if call_id == 2 {
            submit(rpc, "/rpc/threshold/order", &order);
        }
        wait(|| {
            rpc.iter()
                .all(|a| {
                    matches!(
                        current(a, call_id),
                        Some(DecodedStateEntry::PendingSyscall(_))
                    )
                })
                .then_some(())
        });
        // An unfinalized proposal is replaceable if a replica goes offline.
        let mut abandoned = participants.clone();
        abandoned[8] = 10;
        assert!(matches!(
            request(
                &mut workers[0],
                &Job::ApproveDerivation {
                    call_id,
                    signers: abandoned,
                }
            ),
            Reply::Vote { .. }
        ));
        assert!(matches!(
            request(&mut workers[0], &Job::Sweep),
            Reply::Status { .. }
        ));
        let permits = votes(
            &mut workers[..9],
            &Job::ApproveDerivation {
                call_id,
                signers: participants.clone(),
            },
        );
        submit(
            rpc,
            "/rpc/threshold",
            &Command {
                call_id,
                action: Action::AuthorizeVetKdAttempt {
                    signers: participants.clone(),
                    votes: permits,
                },
            },
        );
        let (decision, enforced_scope, enforced_identity) = wait(|| {
            let mut d = None;
            let mut meta = None;
            for a in rpc {
                let DecodedStateEntry::PendingSyscall(call) = current(a, call_id)? else {
                    return None;
                };
                let entry = call.execution()?;
                let attempt = entry.derivation.as_ref()?;
                assert_eq!(attempt.use_index, call_id);
                assert_eq!(entry.self_test.is_some(), call_id == 1);
                let digest = Id::new(hash("VetKdDecision", attempt).unwrap());
                assert_eq!(*d.get_or_insert(digest), digest);
                let si = qtn_core::pq_vetkd::protocol::ShareInput::from_call(&call, attempt)
                    .expect("ShareInput::from_call");
                meta = Some((si.scope, si.identity));
            }
            let (sc, id_str) = meta?;
            Some((d?, sc, id_str))
        });
        let (shares, delta_z_packed) = {
            let mut pipes: Vec<_> = workers[..9]
                .iter_mut()
                .enumerate()
                .map(|(idx, w)| {
                    (
                        (idx as u32) + 1,
                        w.0.stdout.as_mut().unwrap(),
                        w.0.stdin.as_mut().unwrap(),
                    )
                })
                .collect();
            qtn_node::worker_rpc::drive_distributed_vetkd_derive_on_pipes(
                &mut pipes,
                call_id,
                decision,
                &enforced_scope,
                &enforced_identity,
            )
            .expect("distributed SampleG + optimistic Derive")
        };
        if call_id == 1 {
            let _ = workers[0].0.kill();
            workers[0].0.wait().unwrap();
            workers[0] = worker(dir, &pins, 1, &pass[0]);
            assert!(matches!(
                request(&mut workers[0], &Job::Status),
                Reply::Status { consumed: 1, .. }
            ));
            let Reply::Refused { reason } = request(
                &mut workers[0],
                &Job::VetKdSampleGBegin { call_id, decision },
            ) else {
                panic!("reused sid in SampleGBegin")
            };
            assert!(reason.contains("WAL"), "unexpected retry failure {reason}");
            let Reply::Refused { reason } = request(
                &mut workers[0],
                &Job::Derive {
                    call_id,
                    decision,
                    delta_z_packed: delta_z_packed.into(),
                },
            ) else {
                panic!("reused sid in Derive")
            };
            assert!(reason.contains("WAL"), "unexpected retry failure {reason}");
        }
        let mut result = None;
        for w in &mut workers[4..] {
            let stdin = w.0.stdin.as_mut().unwrap();
            let stdout = w.0.stdout.as_mut().unwrap();
            let reply = qtn_node::worker_rpc::stream_witness_to_worker(
                stdout, stdin, call_id, decision, &shares,
            )
            .expect("streamed per-contribution witness RPC");
            match reply {
                Reply::Witness { receipt } => {
                    let combined = result.get_or_insert_with(|| receipt.clone());
                    assert_eq!(combined.contributions_root, receipt.contributions_root);
                    assert_eq!(combined.aggregate, receipt.aggregate);
                    combined.witnesses.extend(receipt.witnesses);
                }
                Reply::Refused { reason } => panic!("witness refused: {reason}"),
                _ => panic!("wrong witness response"),
            }
        }
        let receipt = result.unwrap();
        assert_eq!(receipt.witnesses.len(), 9);
        let deliver = Command {
            call_id,
            action: Action::DeliverVetKdReceipt {
                derivation: receipt,
            },
        };
        submit(rpc, "/rpc/threshold", &deliver);
        let settled = wait(|| {
            let mut answer = None;
            for a in rpc {
                let DecodedStateEntry::CompletedReceipt(r) = current(a, call_id)? else {
                    return None;
                };
                assert_eq!(answer.get_or_insert_with(|| r.clone()), &r);
            }
            answer
        });
        match settled {
            Receipt::CommitteeTestPassed { .. } if call_id == 1 => {
                assert!(fetch(&rpc[0], "/rpc/threshold", &bytes(&begin)).is_none());
            }
            Receipt::VetKdDerived {
                aggregated_share, ..
            } if call_id == 2 => {
                assert_eq!(
                    client_decrypt_with_vetkd_share(master, &tsk, &ct, &aggregated_share).unwrap(),
                    b"live worker"
                );
            }
            _ => panic!("unexpected terminal receipt"),
        }
        assert!(fetch(&rpc[0], "/rpc/threshold", &bytes(&deliver)).is_none());
        eprintln!(
            "finalized call {call_id} with nine independent contributions and nine witnesses"
        );
    }
}
