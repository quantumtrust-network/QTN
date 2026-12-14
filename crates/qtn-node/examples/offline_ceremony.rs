//! Opt-in, resource-intensive test for an isolated machine. Run one disposable ceremony on loopback. Each participant owns a fresh
//! import-free vault, its private Shamir point and its authenticated sockets.
//! The coordinator only compares public outputs. No persisted key is exported.
use qtn_core::{
    committee::ThresholdKeySlot as Slot, p2p_node::verify_threshold_vote, ring::os_seeded_rng,
    threshold::Id,
};
use qtn_mpc::active::ceremony::Plan;
use qtn_node::ceremony_net::{Network, Peer, PublicOutput};
use qtn_zk::threshold::{decode, hash};
use rand::RngExt;
use serde_bytes::ByteArray;
use std::{
    collections::BTreeMap,
    net::TcpListener,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Instant,
};
use zeroize::Zeroizing;
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(c) = &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
fn main() {
    let start = Instant::now();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 2 || args[0] != "--run-isolated" {
        eprintln!("Refusing to launch 13 or 16 processes by default. Dedicated host only. Usage: offline_ceremony --run-isolated vetkd|ica|root");
        std::process::exit(2);
    }
    let slot_name = args[1].clone();
    let slot = match slot_name.as_str() {
        "vetkd" => Slot::VetKd,
        "ica" => Slot::Ica,
        "root" => Slot::Root,
        _ => panic!("expected vetkd, ica or root"),
    };
    let signer = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("qtn-signer");
    let dir = Temp(
        std::env::temp_dir().join(format!("qtn-offline-{}", os_seeded_rng().random::<u128>())),
    );
    let mut create = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create.create(&dir.0).unwrap();
    let n = if slot == Slot::Root { 16 } else { 13 };
    let mut pins = BTreeMap::new();
    let mut sockets = Vec::new();
    let mut commands = Vec::new();
    for id in 1..=n {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap().to_string();
        sockets.push(socket);
        let pwd = Zeroizing::new(hex::encode(os_seeded_rng().random::<[u8; 32]>()));
        let pwd_path = dir.0.join(format!("p{id}.pass"));
        std::fs::write(&pwd_path, pwd.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&pwd_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let launch = || {
            let mut c = Command::new(&signer);
            c.arg("--vault-dir")
                .arg(dir.0.join(format!("p{id}")))
                .arg("--passphrase-file")
                .arg(&pwd_path)
                .env("TOKIO_WORKER_THREADS", "1")
                .env("RAYON_NUM_THREADS", "1");
            c
        };
        let output = launch()
            .args([
                "--init-vault",
                "--slot",
                &slot_name,
                "--node-id",
                &id.to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "vault initialization failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let output = String::from_utf8(output.stdout).unwrap();
        let get = |key: &str| {
            hex::decode(output.lines().find_map(|l| l.strip_prefix(key)).unwrap()).unwrap()
        };
        pins.insert(
            id,
            Peer {
                addr,
                auth: ByteArray::new(get("auth_ml_dsa_65_pk_hex=").try_into().unwrap()),
                transport: get("kem_ml_kem_768_ek_hex=").into(),
            },
        );
        commands.push(launch());
    }
    let plan = Plan {
        chain: "qtn-ephemeral-ceremony".into(),
        slot,
        key: Id::new(os_seeded_rng().random()),
        epoch: 1,
        number: 1,
        roster_root: Network::root(&pins).unwrap(),
        participants: (1..=n).collect(),
        width: 0,
        proving_parallelism: 1,
    };
    let net = Network {
        plan: plan.clone(),
        peers: pins,
    };
    let path = dir.0.join("plan.cbor");
    std::fs::write(&path, cbor2::to_canonical_vec(&net).unwrap()).unwrap();
    drop(sockets);
    let mut children: Vec<_> = commands
        .into_iter()
        .map(|mut cmd| {
            ChildGuard(Some(
                cmd.arg("--ceremony")
                    .arg(&path)
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            ))
        })
        .collect();
    eprintln!("Started {n} independent {slot:?} holders with fresh keys");
    let mut common = None;
    for child in &mut children {
        let output = child.0.take().unwrap().wait_with_output().unwrap();
        assert!(output.status.success(), "ceremony process failed");
        let PublicOutput::Dkg {
            plan: p,
            public_key,
            commitments,
            pairs,
            transcript,
            votes,
        } = decode(&output.stdout, 1024 * 1024).unwrap()
        else {
            panic!("wrong result")
        };
        assert_eq!(plan, p);
        assert_eq!(votes.len(), n as usize);
        assert!(commitments.keys().eq(net.peers.keys()));
        let key_id = if slot == Slot::VetKd {
            assert_eq!(pairs.len(), (n as usize * (n as usize - 1)) / 2);
            let mpk: qtn_core::pq_vetkd::PqVetKdMasterPublicKey =
                decode(&public_key, 256 * 1024).unwrap();
            mpk.master_key_id().unwrap()
        } else {
            assert!(pairs.is_empty());
            assert_eq!(public_key.len(), 1952);
            hash("IssuerKey", &public_key).unwrap()
        };
        let digest = hash(
            "CommitteeOutput",
            &(&plan, Id::new(key_id), transcript, &commitments, &pairs),
        )
        .unwrap();
        for (id, sig) in votes {
            verify_threshold_vote(id, "CommitteeOutput", &digest, &sig, &net.peers[&id].auth)
                .unwrap();
        }
        assert_eq!(*common.get_or_insert(digest), digest);
    }
    println!("{n} holders agreed on the public {slot:?} DKG output and verified all binding proofs in {:?}",start.elapsed());
}
