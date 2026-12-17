//! Disposable acceptance vectors for scripts/accept_threshold_light.py.
//! No external keys, public listener, persisted user data or production mode.
//! DKG, the signed transport probe, and recovery are independent checks.
#[path = "threshold_light/ledger.rs"]
mod ledger;

use commonware_runtime::{tokio as runtime, Runner as _, Supervisor as _};
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use qtn_core::{
    committee::{compute_mldsa_share_commitment, ThresholdKeySlot as Slot},
    p2p_node::{sign_threshold_vote, verify_threshold_vote},
    pq_vetkd::*,
    ring::os_seeded_rng,
    shamir::setup_pairwise_prf_network,
    signer::ThresholdSignError,
    stash::NonceSamplingMode,
    threshold::{Id, SELF_TEST_CTX},
};
use qtn_mpc::{
    active::{
        ceremony::Plan, consistent_open, LocalMpcParticipant, MpcTransport, Packet, Qc3, Scalar,
    },
    mpc_sign_bundle_private, run_profile_p2_dkg, ProfileP2NoncePreprocessor,
};
use qtn_node::{
    ceremony_net::{Mesh, Network, Peer, SealedDelivery},
    mldsa_scheme::MlDsa65PrivateKey,
    signer_vault::{
        ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind, SignerVaultData,
    },
    worker_rpc::{read_frame, write_frame},
};
use qtn_zk::{
    field_ext::Fq6,
    threshold::{decode, hash},
    vetkd_air::pair::{derive, PairStatement},
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
};
use zeroize::Zeroizing;

const CHAIN: &str = "qtn-acceptance-only-21";
type Check<T = ()> = Result<T, String>;

// The small Profile P2 reference group still produces full ML-DSA-65 keys
// and signatures. Nothing from this in-memory group is installed in a holder.
fn sign() -> Check {
    directed_delivery()?;
    let mut rng = ChaCha20Rng::seed_from_u64(0x2134_2026);
    let dkg = run_profile_p2_dkg(CHAIN, 2, 3, 4, &mut rng)?;
    let tr = &dkg.transcript;
    assert_eq!((tr.threshold, tr.num_parties), (3, 4));
    let pk = ml_dsa_65::PublicKey::try_from_bytes(tr.pk_bytes).map_err(|_| "bad public key")?;
    for (&i, rep) in &dkg.replicas {
        assert_eq!(
            dkg.share_commitments[&i],
            compute_mldsa_share_commitment(Slot::Ica, 1, i, &rep.s1_share, &dkg.share_salts[&i])?
        );
    }
    let msg = hash(
        "LightSelfTest",
        &(CHAIN, ByteBuf::from(tr.pk_bytes.to_vec())),
    )?;
    let pre = ProfileP2NoncePreprocessor::new(2);
    // Retire every rejected single-slot bundle before asking for another.
    for number in 1..=24 {
        let b = pre.generate_bundle_with_commitments(
            number,
            tr,
            1,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
            &mut rng,
        )?;
        let result = mpc_sign_bundle_private(
            tr,
            &dkg.replicas,
            &b.public_bundle,
            &b.replica_shares,
            &[1, 3, 4],
            &msg,
            SELF_TEST_CTX,
            &mut rng,
        );
        let (sig, report) = match result {
            Ok(output) => output,
            Err(ThresholdSignError::AllSlotsRejected { bundle_width: 1 }) => continue,
            Err(e) => return Err(format!("private signing failed {e:?}")),
        };
        assert_eq!(report.opened_z_slots, 1);
        assert_eq!(report.winning_slot, Some(0));
        assert!(pk.verify(&msg, &sig.signature, SELF_TEST_CTX));
        assert!(!pk.verify(&msg, &sig.signature, b""));
        assert!(!pk.verify(b"wrong message", &sig.signature, SELF_TEST_CTX));
        println!("Profile P2 3/4 DKG, four commitments, {number} single-use nonce bundle(s), private rejection and FIPS 204 release passed");
        return Ok(());
    }
    Err("no valid response within the acceptance budget".into())
}

// A single real protocol 21 receiver. Exercise both slots of the second
// batch without producing a 16-slot inventory or an expensive share proof.
fn directed_delivery() -> Check {
    use qtn_zk::{
        delivery::Delivery,
        threshold::{batch_slots, Block, Opening, Position},
    };
    let (ek, dk) = qtn_zk::ml_kem_768_keygen()?;
    let dk = Zeroizing::new(dk);
    let mut rng = os_seeded_rng();
    let pos = Position {
        slot: Slot::Ica.tag_byte(),
        epoch: 1,
        bundle: 3,
        sender: 2,
    };
    let slots = batch_slots(pos.slot, 2, 1)?;
    let inputs: Vec<_> = slots
        .iter()
        .map(|s| Opening {
            coeffs: vec![u64::from(*s); 1280],
            salt: rng.random(),
        })
        .collect();
    let commitments = slots
        .iter()
        .zip(&inputs)
        .map(|(&s, o)| pos.commit(Block::Delivery(s, 7), o))
        .collect::<Check<Vec<_>>>()?;
    let mut d = Delivery {
        header: rng.random(),
        pos,
        receiver: 7,
        slots: &slots,
        ek: &ek,
        commitments: &commitments,
    };
    let seed = Zeroizing::new(rng.random::<[u8; 32]>());
    let ct = d.encrypt(&seed, &inputs.iter().collect::<Vec<_>>())?;
    let received = d.decrypt(&dk[..], &ct)?;
    assert_eq!(received.len(), 2);
    for (a, b) in inputs.iter().zip(&received) {
        assert_eq!((&a.coeffs, a.salt), (&b.coeffs, b.salt));
    }
    assert!(d.replay(&seed, &ct)?);
    d.header[0] ^= 1;
    assert!(d.decrypt(&dk[..], &ct).is_err());
    assert!(!d.replay(&seed, &ct)?);
    println!(
        "Protocol 21 two-slot directed delivery, replay and substituted header refusal passed"
    );
    Ok(())
}

// The reference vetKD fixture does not invoke the large per-holder binding
// prover. Keep the ordinary ciphertext proof and client checks intact.
fn derive_key() -> Check {
    let mut rng = ChaCha20Rng::seed_from_u64(0x7E7D_4E54);
    let books = setup_pairwise_prf_network(3, &mut rng);
    // This fixture consumes slots 0 and 1. Do not retain two full operator
    // inventories alongside the three-party active SampleG multiplication tape.
    let (old, mut holders) = run_pq_vetkd_dkg_with_ids(1, 2, &[1, 2, 3], 2, &books, &mut rng)?;
    let wallet = MlDsa65PrivateKey::from_seed_bytes(os_seeded_rng().random());
    let scope = &qtn_core::chain_kernel::compute_kernel_vetkd_scope("dmsg-vault");
    let identity = &format!("{}:light", ledger::account(&wallet));
    let message = b"qtn-light-21";
    let ct = pq_vetkd_encrypt(&old, scope, identity, message, &mut rng);
    ct.validate_structure(scope, identity)?;
    assert!(ct.validate_structure(scope, "unrelated").is_err());
    assert!(reshare_pq_vetkd_committee(&old, &holders, &[1], 3, 4, &mut rng).is_err());
    holders.remove(&2);
    let next_books = setup_pairwise_prf_network(4, &mut rng);
    let (new, rotated) = reshare_pq_vetkd_committee_with_ids(
        &holders,
        2,
        3,
        &[1, 2, 3, 4],
        2,
        &next_books,
        &mut rng,
    )?;
    drop(holders);
    assert_eq!(old.master_key_id()?, new.master_key_id()?);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    // Verify the protocol 21 dispute derivation under the actual session
    // domain. Keep the reference aggregate and threshold unchanged.
    let set = [1, 2, 4];
    let anchor1 = rotated[&1].public_anchor.anchor_commitment(2, 1)?;
    let (delta_0, _) = qtn_core::pq_vetkd::run_quorum_distributed_sample_g(
        &rotated, &set, 42, 0, scope, identity, &mut rng,
    )?;
    let sh1 = qtn_core::pq_vetkd::replica_prove_standalone_vetkd_share_with_delta(
        &rotated[&1],
        &set,
        42,
        0,
        scope,
        identity,
        Some(&ct),
        &tpk,
        &delta_0,
        &mut rng,
    )?;
    qtn_core::pq_vetkd::verify_replica_vetkd_share_proof_with_delta(
        &new, 2, &anchor1, &set, 42, 0, scope, identity, &tpk, &delta_0, &sh1,
    )?;
    assert!(
        qtn_core::pq_vetkd::verify_replica_vetkd_share_proof_with_delta(
            &new, 2, &anchor1, &set, 42, 1, scope, identity, &tpk, &delta_0, &sh1,
        )
        .is_err()
    );
    println!("Protocol 21 vetKD dispute STARK share proof and wrong slot refusal passed");
    let (contributions, _) = qtn_core::pq_vetkd::derive_quorum_encrypted_vetkd_shares(
        &rotated,
        &set,
        43,
        1,
        scope,
        identity,
        Some(&ct),
        &tpk,
        &mut rng,
    )?;
    drop(rotated);
    assert!(aggregate_encrypted_vetkd_shares(&contributions[..2], 3).is_err());
    let aggregate = aggregate_encrypted_vetkd_shares(&contributions, 3)?;
    assert_eq!(
        client_decrypt_with_vetkd_share(&new, &tsk, &ct, &aggregate)?,
        message
    );
    println!("vetKD reference 2/3 to 3/4, optimistic 0-STARK derive, stable master, quorum checks and client decryption passed");
    // Reuse the public ciphertext in a separate ledger-expiry scenario.
    ledger::order(&wallet, old, ct, tpk)
}

fn pair() -> Check {
    let seed = Zeroizing::new(os_seeded_rng().random::<[u8; 32]>());
    let mut stmt = PairStatement {
        root_context: [12; 32],
        session_context: [24; 32],
        root: derive(&[12; 32], &seed),
        session_seed: derive(&[24; 32], &seed),
    };
    let proof = stmt.prove(&seed)?;
    stmt.verify(&proof)?;
    stmt.session_context[0] ^= 1;
    assert!(stmt.verify(&proof).is_err());
    println!(
        "PairSeedDeriveAir STARK ({} bytes) and wrong-session refusal passed",
        proof.len()
    );
    Ok(())
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn recovery() -> Check {
    let path = std::env::temp_dir().join(format!(
        "qtn-light-{:032x}",
        os_seeded_rng().random::<u128>()
    ));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&path).map_err(|e| e.to_string())?;
    let dir = Scratch(path);
    let pass = Zeroizing::new(os_seeded_rng().random::<[u8; 32]>());
    let frame = ConsumedNonceFrame {
        kind: Kind::VetKdSession,
        key_slot: Slot::VetKd,
        epoch: 1,
        primary_id: 25,
        sub_slot: 1,
        bitmap: 0,
        key_id: [1; 32],
        request_digest: [2; 32],
        binding_digest: [3; 32],
    };
    let runner =
        || runtime::Runner::new(runtime::Config::default().with_storage_directory(dir.0.clone()));
    let first = pass.clone();
    runner().start(|ctx| async move {
        let local =
            SignerVaultData::generate_fresh(1, Slot::VetKd, 1, vec![], vec![], BTreeMap::new());
        let mut vault =
            IsolatedSignerVault::create(ctx.child("holder"), "light", local, &*first).await?;
        vault.record_authorized(frame).await?;
        Ok::<_, String>(())
    })?;
    runner().start(|ctx| async move {
        let mut vault = IsolatedSignerVault::open(ctx.child("holder"), "light", &*pass).await?;
        assert_eq!(vault.consumed_vetkd_count(), 1);
        let fresh = ConsumedNonceFrame {
            primary_id: 26, // session
            sub_slot: 2,    // per-master use index
            bitmap: 1,      // physical perturbation slot in this epoch
            ..frame
        };
        // Exercise each replay guard independently after reopening the vault.
        for replay in [
            frame,
            ConsumedNonceFrame {
                primary_id: frame.primary_id,
                ..fresh
            },
            ConsumedNonceFrame {
                sub_slot: frame.sub_slot,
                ..fresh
            },
            ConsumedNonceFrame {
                bitmap: frame.bitmap,
                ..fresh
            },
        ] {
            assert!(vault.record_authorized(replay).await.is_err());
        }
        vault.record_authorized(fresh).await?;
        assert_eq!(vault.consumed_vetkd_count(), 2);
        Ok::<_, String>(())
    })?;
    println!(
        "Encrypted vault reopened, duplicate session, use index and epoch slot refused, fresh use accepted"
    );
    Ok(())
}

// Three isolated host processes. Each owns three throwaway identities.
// This is the minimum live ICA MPC group, with a single opening per
// field and no distributed STARK generation or online triple inventory.
const HOSTS: usize = 3;
const PER_HOST: usize = 3;
const N: u32 = (HOSTS * PER_HOST) as u32;
type Pins = BTreeMap<u32, Peer>;
type Receipts = BTreeMap<u32, (Id, ByteBuf, ByteBuf)>;

// One local compute lane per synthetic host. Release it before waiting for
// other identities on this host, otherwise a synchronous round would deadlock.
static LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Scheduled {
    mesh: Mesh,
    lane: Option<std::sync::MutexGuard<'static, ()>>,
}
impl MpcTransport for Scheduled {
    fn exchange(&mut self, out: Vec<Packet>) -> Check<Vec<Packet>> {
        drop(self.lane.take());
        let packets = self.mesh.exchange(out)?;
        self.lane = Some(LANE.lock().map_err(|_| "stopped host")?);
        Ok(packets)
    }
}

// Keep the MAC key shared. Only the linear combination below is opened.
// Check one real sacrificed triple and a blinded MAC in each field.
fn open_test_value<F: Scalar>(actor: &mut LocalMpcParticipant<Scheduled>) -> Check<(F, F)> {
    let row = actor.random_shares::<F>(5)?;
    let point = row[0]
        .mul(F::at(7))
        .add(row[1])
        .add(row[2].mul(F::at(29)))
        .add(row[3]);
    let triple = actor.triples::<F>(1)?.pop().ok_or("missing triple")?;
    let value = actor.authenticate(row[4], point, triple)?;
    let opened = actor.checked_open(row[4], &[value])?;
    Ok((point, opened[0]))
}

fn verify_opening<F: Scalar>(ids: &[u32], values: &mut [F], public: F) -> Check {
    // Independently reconstruct the signed linear evaluation, then tamper
    // with a single point to ensure inconsistent rows fail closed.
    assert!(consistent_open(ids, values, 4)? == public);
    values[0] = values[0].add(F::at(1));
    assert!(consistent_open(ids, values, 4).is_err());
    Ok(())
}

fn read<T: serde::de::DeserializeOwned + serde::Serialize>(pipe: &mut impl Read) -> Check<T> {
    decode(&read_frame(pipe)?.ok_or("missing child frame")?, 128 * 1024)
}
fn host(index: usize) -> Check {
    if index >= HOSTS {
        return Err("invalid test host".into());
    }
    let mut pending = vec![];
    let mut pins = Pins::new();
    let mut sockets = vec![];
    for offset in 1..=PER_HOST {
        let id = (index * PER_HOST + offset) as u32;
        let socket = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let addr = socket.local_addr().map_err(|e| e.to_string())?.to_string();
        sockets.push(socket);
        let v = SignerVaultData::generate_fresh(id, Slot::Ica, 1, vec![], vec![], BTreeMap::new());
        let key = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
        pins.insert(
            id,
            Peer {
                addr,
                auth: ByteArray::new(*key.raw_pk_bytes()),
                transport: v.kem_ek.clone(),
            },
        );
        pending.push((id, v, key));
    }
    write_frame(&mut io::stdout(), &pins)?;
    let net: Network = read(&mut io::stdin())?;
    if net.plan.chain != CHAIN
        || net.plan.slot != Slot::Ica
        || net.plan.width != 1
        || !net.peers.keys().copied().eq(1..=N)
        || pins.iter().any(|(id, p)| net.peers.get(id) != Some(p))
        || net.peers.values().any(|p| {
            p.addr
                .parse::<SocketAddr>()
                .map_or(true, |a| !a.ip().is_loopback())
        })
    {
        return Err("foreign test plan".into());
    }
    drop(sockets);
    let mut actors = vec![];
    for (id, v, key) in pending {
        let net = net.clone();
        actors.push(
            thread::Builder::new()
                .spawn(move || -> Check<_> {
                    let session = net.validate(&v)?;
                    let delivery = SealedDelivery::for_network(&net, &v)?;
                    let mesh = Mesh::connect(&net, &v, &delivery)?;
                    let keys = net.peers.iter().map(|(&i, p)| (i, *p.auth)).collect();
                    let mut actor = LocalMpcParticipant::new(
                        id,
                        4,
                        session,
                        keys,
                        Zeroizing::new(*key.raw_sk_bytes()),
                        Scheduled {
                            mesh,
                            lane: Some(LANE.lock().map_err(|_| "stopped host")?),
                        },
                    )?;
                    let initial = actor.transcript();
                    let (first, fq_public) = open_test_value::<Fq6>(&mut actor)?;
                    let mid = actor.transcript();
                    let (second, qc_public) = open_test_value::<Qc3>(&mut actor)?;
                    assert_ne!(initial, mid);
                    assert_ne!(mid, actor.transcript());
                    let digest = Id::new(hash(
                        "LightVss",
                        &(Id::new(session), Id::new(mid), Id::new(actor.transcript())),
                    )?);
                    let mut point = Vec::new();
                    first.write(&mut point);
                    second.write(&mut point);
                    fq_public.write(&mut point);
                    qc_public.write(&mut point);
                    let point = ByteBuf::from(point);
                    let commitment = hash("LightVssOutput", &(id, digest, &point))?;
                    let vote =
                        sign_threshold_vote(id, "LightVss", &commitment, key.raw_sk_bytes())?;
                    Ok((id, (digest, point, vote)))
                })
                .map_err(|e| e.to_string())?,
        );
    }
    let mut receipts = Receipts::new();
    for actor in actors {
        let (id, r) = actor.join().map_err(|_| "test actor stopped")??;
        receipts.insert(id, r);
    }
    write_frame(&mut io::stdout(), &receipts)
}

struct Group(Vec<Child>);
impl Drop for Group {
    fn drop(&mut self) {
        for p in &mut self.0 {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}
fn network() -> Check {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut group = Group(Vec::new());
    let mut peers = Pins::new();
    for i in 0..HOSTS {
        let child = Command::new(&exe)
            .arg("host")
            .arg(i.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        group.0.push(child);
        let pins: Pins = read(group.0[i].stdout.as_mut().ok_or("no host output")?)?;
        if pins.len() != PER_HOST {
            return Err("wrong group size".into());
        }
        peers.extend(pins);
    }
    assert!(peers.keys().copied().eq(1..=N));
    let plan = Plan {
        chain: CHAIN.into(),
        slot: Slot::Ica,
        key: Id::new(os_seeded_rng().random()),
        epoch: 1,
        number: 1,
        roster_root: Network::root(&peers)?,
        participants: (1..=N).collect(),
        width: 1,
        proving_parallelism: 1,
    };
    let mut too_small = plan.clone();
    too_small.participants.truncate(2);
    assert!(too_small.session().is_err());
    let net = Network { plan, peers };
    for child in &mut group.0 {
        write_frame(child.stdin.as_mut().ok_or("no host input")?, &net)?;
    }
    let mut common = None;
    let mut public = None;
    let (mut fq, mut qc) = (Vec::new(), Vec::new());
    for (i, child) in group.0.iter_mut().enumerate() {
        let rows: Receipts = read(child.stdout.as_mut().ok_or("missing transcript")?)?;
        let start = (i * PER_HOST + 1) as u32;
        if !rows.keys().copied().eq(start..start + PER_HOST as u32) {
            return Err("missing holder".into());
        }
        for (id, (digest, point, sig)) in rows {
            let pk = &net.peers[&id].auth;
            let commitment = hash("LightVssOutput", &(id, digest, &point))?;
            verify_threshold_vote(id, "LightVss", &commitment, &sig, pk)?;
            assert_eq!(*common.get_or_insert(digest), digest);
            let size = Fq6::SIZE + Qc3::SIZE;
            if point.len() != 2 * size {
                return Err("wrong test vector".into());
            }
            let (row, opened) = point.split_at(size);
            fq.push(Fq6::read(&row[..Fq6::SIZE])?);
            qc.push(Qc3::read(&row[Fq6::SIZE..])?);
            let pair = (
                Fq6::read(&opened[..Fq6::SIZE])?,
                Qc3::read(&opened[Fq6::SIZE..])?,
            );
            assert!(*public.get_or_insert(pair) == pair);
            let mut changed = commitment;
            changed[0] ^= 1;
            assert!(verify_threshold_vote(id, "LightVss", &changed, &sig, pk).is_err());
        }
        if !child.wait().map_err(|e| e.to_string())?.success() {
            return Err("test host failed".into());
        }
    }
    let (fq_public, qc_public) = public.ok_or("no verified openings")?;
    verify_opening(&net.plan.participants, &mut fq, fq_public)?;
    verify_opening(&net.plan.participants, &mut qc, qc_public)?;
    println!("3 loopback hosts, 9 holders, 36 authenticated links, VSS, triple sacrifice and checked MAC openings in both fields, 9 matching transcript signatures and tamper rejection passed");
    Ok(())
}

fn main() -> Check {
    let mut args = std::env::args().skip(1);
    let case = args
        .next()
        .ok_or("use python3 -B scripts/accept_threshold_light.py")?;
    match case.as_str() {
        "sign" => sign(),
        "vetkd" => derive_key(),
        "pair" => pair(),
        "recovery" => recovery(),
        "network" => network(),
        "host" => {
            return host(
                args.next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("missing host index")?,
            )
        }
        _ => return Err("unknown acceptance case".into()),
    }?;
    println!("QTN-LIGHT-PASS {case}");
    Ok(())
}
