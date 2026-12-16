//! Authenticated point-to-point MPC transport. The operator pins the whole
//! peer list locally. Prepared meshes ratchet once into the locked signing session.
use crate::{mldsa_scheme::MlDsa65PrivateKey, signer_vault::SignerVaultData};
use cbor2::Cbor;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305,
};
use fips203::{
    ml_kem_768 as kem,
    traits::{Decaps, Encaps, SerDes},
};
use qtn_core::{
    p2p_node::{sign_threshold_vote, verify_threshold_vote},
    ring::{os_seeded_rng, PK_BYTES},
    threshold::Id,
};
use qtn_mpc::active::{
    ceremony::{OfflineDelivery, Plan},
    MpcTransport, Packet,
};
use qtn_zk::threshold::{hash, Hash};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Peer {
    #[cbor(key = 1)]
    pub auth: ByteArray<PK_BYTES>,
    #[cbor(key = 2)]
    pub transport: ByteBuf,
    #[cbor(key = 3)]
    pub addr: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Network {
    #[cbor(key = 1)]
    pub plan: Plan,
    #[cbor(key = 2)]
    pub peers: BTreeMap<u32, Peer>,
}
impl Network {
    /// Provision the entire active roster by default. A caller with a shared
    /// non-loopback host can still pin a smaller prover wave in the signed plan.
    pub fn presign(
        chain: String,
        slot: Slot,
        key: Id,
        epoch: u64,
        number: u64,
        peers: BTreeMap<u32, Peer>,
    ) -> Result<Self, String> {
        let participants = peers.keys().copied().collect::<Vec<_>>();
        let hosts = peers
            .values()
            .map(|p| p.addr.parse::<SocketAddr>().map(|a| a.ip()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| "invalid ceremony address")?;
        let parallel = hosts.len() == peers.len() && hosts.iter().all(|ip| !ip.is_loopback());
        let plan = Plan {
            chain,
            slot,
            key,
            epoch,
            number,
            roster_root: Self::root(&peers)?,
            width: 4,
            proving_parallelism: if parallel {
                participants.len() as u8
            } else {
                1
            },
            participants,
        };
        plan.session()?;
        Ok(Self { plan, peers })
    }

    pub fn root(peers: &BTreeMap<u32, Peer>) -> Result<Id, String> {
        Ok(Id::new(hash("OfflineRoster", &peers)?))
    }
    pub fn validate(&self, local: &SignerVaultData) -> Result<Hash, String> {
        let p = &self.plan;
        let session = p.session()?;
        let me = self.peers.get(&local.node_id).ok_or("unlisted identity")?;
        let key = MlDsa65PrivateKey::from_seed_bytes(*local.auth_sk_seed);
        if local.epoch != p.epoch
            || local.key_slot != p.slot
            || key.raw_pk_bytes() != &*me.auth
            || local.kem_ek != me.transport
            || !self.peers.keys().eq(p.participants.iter())
            || p.roster_root != Self::root(&self.peers)?
        {
            return Err("wrong local ceremony or roster".into());
        }
        let (mut auth, mut kem, mut endpoints) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        for peer in self.peers.values() {
            qtn_zk::validate_ml_kem_768_ek(&peer.transport)?;
            let addr = peer
                .addr
                .parse::<SocketAddr>()
                .map_err(|_| "invalid peer address")?;
            if addr.ip().is_loopback() && p.proving_parallelism != 1 {
                return Err("loopback ceremonies require one prover at a time".into());
            }
            if addr.port() == 0
                || addr.ip().is_unspecified()
                || !endpoints.insert(addr)
                || !auth.insert(peer.auth)
                || !kem.insert(&peer.transport)
            {
                return Err("invalid or duplicate ceremony peer".into());
            }
        }
        if p.width != 0 {
            if let Some(stored) = &local.offline {
                let full_n = stored.roster.len();
                let required = stored.threshold();
                let f = required.checked_sub(1).ok_or("missing threshold")? / 2;
                if p.participants.len() < required || p.participants.len() > full_n {
                    return Err("ceremony participants below committee threshold".into());
                }
                qtn_mpc::active::check_roster(&p.participants, f)?;
                if p.slot != qtn_core::committee::ThresholdKeySlot::VetKd
                    && required > qtn_core::bitsliced_mpc::MAX_SIGNING_THRESHOLD
                {
                    return Err("signing threshold exceeds GF(2^4) MPC core limit (15)".into());
                }
            }
        }
        Ok(session)
    }
}

pub struct SealedDelivery {
    local: u32,
    pub keys: BTreeMap<u32, ByteBuf>,
    pub secret: Zeroizing<[u8; kem::DK_LEN]>,
}
fn aead(key: &Hash) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}
impl SealedDelivery {
    fn aad(&self, receiver: u32, context: Hash) -> Result<Hash, String> {
        let ek = self.keys.get(&receiver).ok_or("unregistered transport")?;
        let fingerprint = Id::new(hash("TransportKey", ek)?);
        hash(
            "OfflineEnvelope",
            &(21u8, Id::new(context), receiver, fingerprint),
        )
    }
    fn cipher(context: &Hash, ss: &Hash, kem_ct: &[u8]) -> ChaCha20Poly1305 {
        use sha3::{Digest, Sha3_256};
        let mut kdf = Sha3_256::new();
        kdf.update(b"QTN-OFFLINE-AEAD-KEY-21|");
        kdf.update(context);
        kdf.update(ss);
        kdf.update(kem_ct);
        let key = Zeroizing::new(Hash::from(kdf.finalize()));
        aead(&key)
    }
}
impl OfflineDelivery for SealedDelivery {
    fn seal(&self, receiver: u32, context: Hash, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let context = self.aad(receiver, context)?;
        let key = self.keys.get(&receiver).ok_or("unknown offline receiver")?;
        let ek = kem::EncapsKey::try_from_bytes(
            key.as_slice().try_into().map_err(|_| "wrong KEM size")?,
        )
        .map_err(|_| "invalid KEM key")?;
        let (ss, ct) = ek
            .try_encaps()
            .map_err(|_| "offline encapsulation failed")?;
        let ss = Zeroizing::new(ss.into_bytes());
        let mut out = ct.into_bytes().to_vec();
        let nonce = os_seeded_rng().random::<[u8; 12]>();
        out.extend(nonce);
        out.extend(
            Self::cipher(&context, &ss, &out[..kem::CT_LEN])
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: bytes,
                        aad: &context,
                    },
                )
                .map_err(|_| "offline encryption failed")?,
        );
        Ok(out)
    }
    fn open(&self, context: Hash, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        if !(kem::CT_LEN + 28..=512 * 1024).contains(&bytes.len()) {
            return Err("wrong offline envelope size".into());
        }
        let context = self.aad(self.local, context)?;
        let dk = kem::DecapsKey::try_from_bytes(*self.secret)
            .map_err(|_| "invalid local transport key")?;
        let ct = kem::CipherText::try_from_bytes(bytes[..kem::CT_LEN].try_into().unwrap())
            .map_err(|_| "invalid KEM ciphertext")?;
        let ss = Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|_| "decapsulation failed")?
                .into_bytes(),
        );
        let nonce: [u8; 12] = bytes[kem::CT_LEN..kem::CT_LEN + 12].try_into().unwrap();
        Self::cipher(&context, &ss, &bytes[..kem::CT_LEN])
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &bytes[kem::CT_LEN + 12..],
                    aad: &context,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| "invalid offline ciphertext".into())
    }
}
impl SealedDelivery {
    pub fn for_network(config: &Network, v: &SignerVaultData) -> Result<Self, String> {
        config.validate(v)?;
        Ok(Self {
            local: v.node_id,
            keys: config
                .peers
                .iter()
                .map(|(&i, p)| (i, p.transport.clone()))
                .collect(),
            secret: Zeroizing::new(
                v.kem_dk
                    .as_slice()
                    .try_into()
                    .map_err(|_| "incorrect DK size")?,
            ),
        })
    }
}

#[derive(Clone, Copy)]
struct MeshTimeouts {
    connect: Duration,
    handshake: Duration,
    io: Duration,
}

impl MeshTimeouts {
    const OFFLINE: Self = Self {
        connect: Duration::from_secs(90),
        handshake: Duration::from_secs(3),
        io: Duration::from_secs(180),
    };
    // Reserve time for the worker to unwind and reply within the 35s pipe budget.
    const ONLINE: Self = Self {
        connect: Duration::from_secs(10),
        handshake: Duration::from_secs(2),
        io: Duration::from_secs(15),
    };
}

fn write_frame(s: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    s.write_all(&(bytes.len() as u32).to_be_bytes())
        .and_then(|_| s.write_all(bytes))
        .map_err(|e| e.to_string())
}
fn read_frame(s: &mut impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > limit {
        return Err("invalid network frame".into());
    }
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}
// One bounded, persistent reader/writer pair per authenticated peer. Only
// ciphertext crosses the channels. Shutdown interrupts both halves on abort.
struct Link {
    stream: TcpStream,
    tx: Zeroizing<Hash>,
    rx: Zeroizing<Hash>,
    write: std::sync::mpsc::SyncSender<Vec<u8>>,
    written: std::sync::mpsc::Receiver<Result<(), String>>,
    read: std::sync::mpsc::SyncSender<()>,
    received: std::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

impl Link {
    fn new(
        stream: TcpStream,
        tx: Zeroizing<Hash>,
        rx: Zeroizing<Hash>,
        io: Duration,
    ) -> Result<Self, String> {
        use std::sync::mpsc::sync_channel;
        let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
        let mut reader = stream.try_clone().map_err(|e| e.to_string())?;
        let (write, requests) = sync_channel::<Vec<u8>>(1);
        let (done, written) = sync_channel(1);
        let (read, starts) = sync_channel(1);
        let (reply, received) = sync_channel(1);
        std::thread::Builder::new()
            .name("mpc-tx".into())
            .spawn(move || {
                while let Ok(data) = requests.recv() {
                    let result = write_frame(
                        &mut crate::deadline_io::Timed::for_duration(&mut writer, io),
                        &data,
                    );
                    if result.is_err() {
                        let _ = writer.shutdown(std::net::Shutdown::Both);
                    }
                    if done.send(result).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        std::thread::Builder::new()
            .name("mpc-rx".into())
            .spawn(move || {
                while let Ok(()) = starts.recv() {
                    let result = read_frame(
                        &mut crate::deadline_io::Timed::for_duration(&mut reader, io),
                        crate::worker_rpc::sample_g::MAX_PACKET + 4114,
                    );
                    if result.is_err() {
                        let _ = reader.shutdown(std::net::Shutdown::Both);
                    }
                    if reply.send(result).is_err() {
                        break;
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stream,
            tx,
            rx,
            write,
            written,
            read,
            received,
        })
    }
}

/// Independent handles let a supervisor interrupt both halves of a blocked
/// exchange while the worker still owns the Mesh and its session keys.
#[derive(Clone, Default)]
pub(crate) struct MeshAbort(std::sync::Arc<Vec<TcpStream>>);

impl MeshAbort {
    pub(crate) fn shutdown(&self) {
        for stream in self.0.iter() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

pub struct Mesh {
    id: u32,
    session: Hash,
    round: u64,
    links: BTreeMap<u32, Link>,
}
impl Mesh {
    pub(crate) fn abort_handle(&self) -> Result<MeshAbort, String> {
        let streams = self
            .links
            .values()
            .map(|link| link.stream.try_clone())
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|e| format!("clone MPC stream for cancellation: {e}"))?;
        Ok(MeshAbort(std::sync::Arc::new(streams)))
    }

    /// Directional link secrets are fresh on every handshake. Deriving
    /// separate sampling seeds here permits abandoning an unfinished preparation
    /// without consuming (or ever reusing) epoch PRG positions.
    pub(crate) fn preparation_seeds(&self) -> Result<BTreeMap<u32, Hash>, String> {
        if self.round != 0 {
            return Err("preparation needs fresh links".into());
        }
        self.links
            .iter()
            .map(|(&id, link)| {
                let (a, b) = if self.id < id {
                    (&link.tx, &link.rx)
                } else {
                    (&link.rx, &link.tx)
                };
                Ok((
                    id,
                    hash(
                        "VetKdPrepareSeed",
                        &(
                            Id::new(self.session),
                            self.id.min(id),
                            self.id.max(id),
                            Bytes::new(&**a),
                            Bytes::new(&**b),
                        ),
                    )?,
                ))
            })
            .collect()
    }

    /// Consume the prepared session. Keys are directional, tied to both
    /// transcript IDs and never used again with a restarted round counter.
    pub(crate) fn into_evaluation(
        mut self,
        material: Hash,
        decision: Hash,
    ) -> Result<Self, String> {
        if self.session != material
            || decision == material
            || decision == [0; 32]
            || self.round == 0
        {
            return Err("invalid mesh transition".into());
        }
        let derive = |key: &Hash, from: u32, to: u32| {
            hash(
                "MpcEvaluationKey",
                &(
                    Id::new(material),
                    Id::new(decision),
                    from,
                    to,
                    Bytes::new(key),
                ),
            )
            .map(Zeroizing::new)
        };
        for (&peer, link) in &mut self.links {
            link.tx = derive(&link.tx, self.id, peer)?;
            link.rx = derive(&link.rx, peer, self.id)?;
        }
        self.session = decision;
        self.round = 0;
        Ok(self)
    }

    pub fn connect(
        net: &Network,
        v: &SignerVaultData,
        io: &SealedDelivery,
    ) -> Result<Self, String> {
        let session = net.validate(v)?;
        Self::connect_for(net, v, io, session)
    }

    pub(crate) fn connect_for(
        net: &Network,
        v: &SignerVaultData,
        io: &SealedDelivery,
        session: Hash,
    ) -> Result<Self, String> {
        Self::connect_with(net, v, io, session, MeshTimeouts::OFFLINE)
    }

    pub(crate) fn connect_online(
        net: &Network,
        v: &SignerVaultData,
        io: &SealedDelivery,
        session: Hash,
    ) -> Result<Self, String> {
        Self::connect_with(net, v, io, session, MeshTimeouts::ONLINE)
    }

    fn connect_with(
        net: &Network,
        v: &SignerVaultData,
        io: &SealedDelivery,
        session: Hash,
        timeouts: MeshTimeouts,
    ) -> Result<Self, String> {
        net.validate(v)?;
        let id = v.node_id;
        let listener = TcpListener::bind(&net.peers[&id].addr).map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeouts.connect;
        let key = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
        let mut links = BTreeMap::new();
        // Bind both signed contributions to fresh nonces. An old authenticated
        // hello cannot occupy an incoming slot, even on a repeated connection.
        let handshake = |mut stream: TcpStream,
                         outbound: Option<u32>,
                         known: &BTreeSet<u32>|
         -> Result<(u32, Link), String> {
            stream.set_nonblocking(false).map_err(|e| e.to_string())?;
            stream.set_nodelay(true).map_err(|e| e.to_string())?;
            let mut timed = crate::deadline_io::Timed::until(
                &mut stream,
                deadline.min(Instant::now() + timeouts.handshake),
            );
            let i = if let Some(peer) = outbound {
                timed
                    .write_all(&id.to_be_bytes())
                    .map_err(|e| e.to_string())?;
                peer
            } else {
                let mut raw = [0; 4];
                timed.read_exact(&mut raw).map_err(|e| e.to_string())?;
                let peer = u32::from_be_bytes(raw);
                if peer <= id || !net.peers.contains_key(&peer) || known.contains(&peer) {
                    return Err("unexpected peer".into());
                }
                peer
            };
            let ours = Id::new(os_seeded_rng().random::<Hash>());
            timed.write_all(&ours[..]).map_err(|e| e.to_string())?;
            let mut theirs = [0; 32];
            timed.read_exact(&mut theirs).map_err(|e| e.to_string())?;
            let nonces = if id < i {
                (ours, Id::new(theirs))
            } else {
                (Id::new(theirs), ours)
            };
            let link_id = Id::new(hash(
                "MpcHandshake",
                &(Id::new(session), id.min(i), id.max(i), nonces),
            )?);
            let ctx = |a, b| hash("MpcLink", &(link_id, a, b));
            let random = Zeroizing::new(os_seeded_rng().random::<Hash>());
            let sealed = io.seal(i, ctx(id, i)?, &*random)?;
            let signed =
                |a, b, data: &[u8]| hash("MpcLinkProof", &(link_id, a, b, Bytes::new(data)));
            let sig = sign_threshold_vote(
                id,
                "MpcLinkProof",
                &signed(id, i, &sealed)?,
                key.raw_sk_bytes(),
            )?;
            write_frame(&mut timed, &sealed)?;
            write_frame(&mut timed, &sig)?;
            let other = read_frame(&mut timed, 2048)?;
            let signature = read_frame(&mut timed, 4096)?;
            verify_threshold_vote(
                i,
                "MpcLinkProof",
                &signed(i, id, &other)?,
                &signature,
                &net.peers[&i].auth,
            )?;
            let remote = io.open(ctx(i, id)?, &other)?;
            if remote.len() != 32 {
                return Err("invalid link secret".into());
            }
            let derive = |a, b, x: &[u8], y: &[u8]| {
                hash("MpcLinkKey", &(link_id, a, b, Bytes::new(x), Bytes::new(y)))
                    .map(Zeroizing::new)
            };
            let tx = derive(id, i, &*random, &remote)?;
            let rx = derive(i, id, &remote, &*random)?;
            Ok((i, Link::new(stream, tx, rx, timeouts.io)?))
        };
        // Ascending dial order forms an acyclic dependency. Do not admit
        // any socket until the complete peer handshake has succeeded.
        for (&i, peer) in net.peers.range(..id) {
            let addr = peer.addr.parse().map_err(|_| "bad endpoint")?;
            loop {
                let left = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| format!("mpc peer {i}: connection timeout"))?;
                if let Ok(stream) = TcpStream::connect_timeout(
                    &addr,
                    left.min(Duration::from_secs(2)).min(timeouts.handshake),
                ) {
                    if let Ok((peer, link)) = handshake(stream, Some(i), &BTreeSet::new()) {
                        links.insert(peer, link);
                        break;
                    }
                }
                std::thread::sleep(
                    Duration::from_millis(40)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        // Keep unauthenticated sockets out of the cryptographic workers
        // until the peer ID and nonce have arrived. Each bounded flight
        // authenticates independently. No peer slot is reserved on a hello.
        let mut waiting = std::collections::VecDeque::<(TcpStream, Instant)>::new();
        std::thread::scope(|scope| -> Result<(), String> {
            let (tx, rx) = std::sync::mpsc::channel();
            let mut busy = 0;
            while links.len() + 1 < net.peers.len() {
                while let Ok(result) = rx.try_recv() {
                    busy -= 1;
                    if let Ok((peer, link)) = result {
                        links.entry(peer).or_insert(link);
                    }
                }
                if links.len() + 1 == net.peers.len() {
                    break;
                }
                if Instant::now() >= deadline {
                    let missing: Vec<_> = net
                        .peers
                        .keys()
                        .copied()
                        .filter(|peer| *peer > id && !links.contains_key(peer))
                        .collect();
                    return Err(format!("mpc peer {missing:?}: inbound connection timeout"));
                }
                for _ in 0..16 {
                    match listener.accept() {
                        Ok((s, _)) => {
                            if waiting.len() >= 64 {
                                waiting.pop_front();
                            }
                            s.set_nonblocking(true).map_err(|e| e.to_string())?;
                            waiting
                                .push_back((s, deadline.min(Instant::now() + timeouts.handshake)));
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::Interrupted
                                    | std::io::ErrorKind::ConnectionAborted
                            ) =>
                        {
                            continue
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                for _ in 0..waiting.len() {
                    if busy >= 4 {
                        break;
                    }
                    let Some((stream, until)) = waiting.pop_front() else {
                        break;
                    };
                    if Instant::now() >= until {
                        continue;
                    }
                    let mut hello = [0; 36];
                    match stream.peek(&mut hello) {
                        Ok(0) => continue,
                        Ok(36) => {
                            let peer = u32::from_be_bytes(hello[..4].try_into().unwrap());
                            if peer <= id
                                || !net.peers.contains_key(&peer)
                                || links.contains_key(&peer)
                            {
                                continue;
                            }
                            let send = tx.clone();
                            let auth = &handshake;
                            let known = links.keys().copied().collect();
                            std::thread::Builder::new()
                                .spawn_scoped(scope, move || {
                                    let _ = send.send(auth(stream, None, &known));
                                })
                                .map_err(|e| e.to_string())?;
                            busy += 1;
                        }
                        Ok(_) => waiting.push_back((stream, until)),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            waiting.push_back((stream, until))
                        }
                        Err(_) => {}
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })?;
        Ok(Self {
            id,
            session,
            round: 0,
            links,
        })
    }
}
fn packet_limit(domain: u8) -> usize {
    if domain == crate::worker_rpc::sample_g::DOMAIN {
        crate::worker_rpc::sample_g::MAX_PACKET
    } else {
        256 * 1024
    }
}
impl MpcTransport for Mesh {
    fn exchange(&mut self, out: Vec<Packet>) -> Result<Vec<Packet>, String> {
        if out.len() != 1 + self.links.len() {
            return Err("wrong network roster".into());
        }
        self.round = self.round.checked_add(1).ok_or("network round overflow")?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.round.to_be_bytes());
        let mut replies = Vec::new();
        let mut pending = Vec::with_capacity(self.links.len());
        let mut last = 0;
        for p in out {
            let peer = p.receiver;
            if p.sender != self.id
                || peer <= last
                || p.round != self.round
                || p.session != self.session
                || p.payload.len() > packet_limit(p.domain)
                || p.signature.len() > 4096
            {
                return Err("invalid outbound MPC packet".into());
            }
            last = peer;
            if peer == self.id {
                replies.push(p);
                continue;
            }
            let link = self.links.get_mut(&peer).ok_or("unknown transport peer")?;
            let mut plain =
                Zeroizing::new(Vec::with_capacity(2 + p.signature.len() + p.payload.len()));
            plain.extend((p.signature.len() as u16).to_be_bytes());
            plain.extend(p.signature);
            plain.extend_from_slice(&p.payload);
            let context = |a, b| {
                hash(
                    "MpcFrame",
                    &(
                        Id::new(self.session),
                        a,
                        b,
                        self.round,
                        p.domain,
                        p.phase,
                        Id::new(p.previous),
                    ),
                )
            };
            let data = aead(&link.tx)
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &plain,
                        aad: &context(self.id, peer)?,
                    },
                )
                .map_err(|_| "MPC frame encryption")?;
            pending.push((
                peer,
                data,
                context(peer, self.id)?,
                p.previous,
                p.domain,
                p.phase,
            ));
        }
        let mut waiting = Vec::with_capacity(pending.len());
        for (peer, data, aad, previous, domain, phase) in pending {
            let link = &self.links[&peer];
            link.read
                .send(())
                .map_err(|_| format!("mpc peer {peer}: reader closed"))?;
            link.write
                .send(data)
                .map_err(|_| format!("mpc peer {peer}: writer closed"))?;
            waiting.push((peer, aad, previous, domain, phase));
        }
        for (peer, aad, previous, domain, phase) in waiting {
            let link = &self.links[&peer];
            let failed = |e: String| format!("mpc peer {peer}: {e}");
            link.written
                .recv()
                .map_err(|_| failed("writer stopped".into()))?
                .map_err(failed)?;
            let ct = link
                .received
                .recv()
                .map_err(|_| failed("reader stopped".into()))?
                .map_err(failed)?;
            let input = Zeroizing::new(
                aead(&link.rx)
                    .decrypt(
                        (&nonce).into(),
                        Payload {
                            msg: &ct,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| failed("bad MPC frame".into()))?,
            );
            let n = u16::from_be_bytes(
                input
                    .get(..2)
                    .ok_or_else(|| failed("empty frame".into()))?
                    .try_into()
                    .unwrap(),
            ) as usize;
            let signature = input
                .get(2..2 + n)
                .filter(|v| v.len() <= 4096)
                .ok_or_else(|| failed("bad packet signature size".into()))?
                .to_vec();
            if input.len() - 2 - n > packet_limit(domain) {
                return Err(failed("oversized MPC payload".into()));
            }
            replies.push(Packet {
                sender: peer,
                receiver: self.id,
                session: self.session,
                previous,
                round: self.round,
                domain,
                phase,
                signature,
                payload: Zeroizing::new(input[2 + n..].to_vec()),
            });
        }
        replies.sort_by_key(|p| p.sender);
        Ok(replies)
    }
}

use crate::signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, NonceTombstoneKind as Kind};
use commonware_storage::Context;
use qtn_core::{
    committee::ThresholdKeySlot as Slot,
    dkg::PqKeyTranscript,
    ring::{compute_tr, expand_a, pk_encode, power2round_vec, Poly, K},
    threshold::{Manifest, Votes},
};
use qtn_mpc::active::{ceremony::KeyOutput, LocalMpcParticipant};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct StoredKey {
    #[cbor(key = 1)]
    pub chain: String,
    #[cbor(key = 2)]
    pub key_id: Id,
    #[cbor(key = 3)]
    pub transcript_root: Id,
    #[cbor(key = 4)]
    pub roster: BTreeMap<u32, Id>,
    #[cbor(key = 5)]
    rho: Id,
    #[cbor(key = 6)]
    full: Vec<u32>,
    #[cbor(key = 7)]
    pub(crate) output: Id,
    // Legacy vaults used the default BFT threshold. Rotations persist
    // the threshold authenticated by the candidate committee proof.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) epoch_threshold: Option<usize>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) commitments: BTreeMap<u32, Id>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pairs: BTreeMap<(u32, u32), Id>,
}
impl Drop for StoredKey {
    fn drop(&mut self) {
        self.full.zeroize();
    }
}
impl StoredKey {
    /// Local testnet fixtures install the epoch-one openings directly. Use
    /// the already verified genesis roster and its actual transcript pin.
    pub(crate) fn dev_vetkd(
        genesis: &crate::consensus_node::QtnGenesisTemplate,
        transcript_root: Id,
    ) -> Result<Self, String> {
        let snapshot = &genesis.genesis_snapshot;
        let (_, state) = snapshot
            .committee_epochs
            .iter()
            .find(|(slot, _)| *slot == Slot::VetKd)
            .ok_or("missing genesis vetKD roster")?;
        let regs: BTreeMap<_, _> = snapshot.l2_signers.iter().map(|(id, r)| (*id, r)).collect();
        let mut roster = BTreeMap::new();
        for (&id, account) in &state.members {
            let reg = regs.get(account).ok_or("unregistered genesis vetKD peer")?;
            let transport = state.transport_keys.get(&id).unwrap_or(&reg.kem_ek);
            roster.insert(
                id,
                Id::new(hash("OfflinePeer", &(id, &reg.auth_pk, transport))?),
            );
        }
        Ok(Self {
            chain: genesis.chain_id.clone(),
            key_id: Id::new(genesis.vetkd_mpk.master_key_id()?),
            transcript_root,
            roster,
            rho: genesis.vetkd_mpk.rho_a,
            full: Vec::new(),
            output: Id::new(hash(
                "CommitteeKeys",
                &(
                    &state.public_key_bytes,
                    &state.share_commitments,
                    &state.pairwise_seed_commitments,
                ),
            )?),
            epoch_threshold: Some(state.threshold),
            commitments: state.share_commitments.clone(),
            pairs: state.pairwise_seed_commitments.clone(),
        })
    }

    #[cfg(test)]
    pub(crate) fn test_issuer(chain: &str) -> Self {
        let rho = Id::new([6; 32]);
        let key = pk_encode(&rho, &[Poly::ZERO; K]);
        Self {
            chain: chain.into(),
            key_id: Id::new(hash("IssuerKey", &Bytes::new(&key)).unwrap()),
            transcript_root: Id::new([1; 32]),
            roster: BTreeMap::from([(1, Id::new([4; 32]))]),
            output: Id::new([2; 32]),
            epoch_threshold: None,
            commitments: BTreeMap::new(),
            pairs: BTreeMap::new(),
            rho,
            full: vec![0; K * 256],
        }
    }
    pub(crate) fn threshold(&self) -> usize {
        self.epoch_threshold
            .unwrap_or_else(|| qtn_core::committee::bft_quorum(self.roster.len()))
    }

    pub(crate) fn verified_transcript(
        &self,
        state: &qtn_core::committee::CommitteeEpochState,
    ) -> Result<Box<PqKeyTranscript>, String> {
        let mut tr = self.signing_transcript(state.key_slot, state.epoch)?;
        if tr.threshold != state.threshold
            || !self.roster.keys().eq(state.share_commitments.keys())
            || state.public_key_bytes.as_slice() != tr.pk_bytes
            || hash(
                "CommitteeKeys",
                &(
                    &state.public_key_bytes,
                    &state.share_commitments,
                    &state.pairwise_seed_commitments,
                ),
            )? != *self.output
        {
            return Err("issuer commitment mismatch".into());
        }
        // Authenticated epoch state is authoritative after a rotation.
        tr.s1_poseidon_commitments = state
            .share_commitments
            .iter()
            .map(|(&i, d)| (i, **d))
            .collect();
        tr.pairwise_seed_commitments = state
            .pairwise_seed_commitments
            .iter()
            .map(|(&ij, d)| (ij, **d))
            .collect();
        Ok(tr)
    }
    pub fn signing_transcript(
        &self,
        slot: Slot,
        epoch: u64,
    ) -> Result<Box<PqKeyTranscript>, String> {
        if slot == Slot::VetKd
            || self.full.len() != K * 256
            || self.full.iter().any(|&x| x >= qtn_core::ring::Q as u32)
        {
            return Err("missing committee-internal signing transcript".into());
        }
        let t_full =
            std::array::from_fn(|i| Poly(std::array::from_fn(|j| self.full[i * 256 + j] as i32)));
        let (t1, t0) = power2round_vec(&t_full);
        let pk_bytes = pk_encode(&self.rho, &t1);
        if hash("IssuerKey", &Bytes::new(&pk_bytes))? != *self.key_id {
            return Err("wrong stored issuer".into());
        }
        let n = self.roster.len();
        if n < 3 || n > qtn_core::committee::MAX_COMMITTEE_MEMBERS {
            return Err("invalid stored offline roster size".into());
        }
        let threshold = self.threshold();
        if !(2..=n).contains(&threshold) {
            return Err("invalid stored signing threshold".into());
        }
        Ok(Box::new(PqKeyTranscript {
            key_id: hex::encode(*self.key_id),
            threshold,
            num_parties: n,
            generation: epoch,
            dealer_count: n,
            rho: *self.rho,
            a_hat: expand_a(&self.rho),
            t1,
            t_full,
            t0,
            pk_bytes,
            tr: compute_tr(&pk_bytes),
            key_slot_tag: slot.tag_byte(),
            s1_poseidon_commitments: self.commitments.iter().map(|(&i, d)| (i, **d)).collect(),
            pairwise_seed_commitments: self.pairs.iter().map(|(&ij, d)| (ij, **d)).collect(),
        }))
    }
}

#[derive(Cbor)]
pub enum PublicOutput {
    Dkg {
        #[cbor(key = 1)]
        plan: Plan,
        #[cbor(key = 2)]
        public_key: ByteBuf,
        #[cbor(key = 3)]
        commitments: BTreeMap<u32, Id>,
        #[cbor(key = 4)]
        pairs: BTreeMap<(u32, u32), Id>,
        #[cbor(key = 5)]
        transcript: Id,
        #[cbor(key = 6)]
        votes: Votes,
    },
    Bundle {
        #[cbor(key = 1)]
        plan: Plan,
        #[cbor(key = 7)]
        manifest: Manifest,
        #[cbor(key = 8)]
        leaves: Vec<qtn_core::signing_batch::SlotLeaf>,
        #[cbor(key = 9)]
        holder: u32,
        #[cbor(key = 10)]
        confirmation: ByteBuf,
    },
}
impl Network {
    pub async fn execute<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<PublicOutput, String> {
        let staged = self.plan.epoch != v.data.epoch;
        if staged {
            if self.plan.width == 0 || v.staged.as_ref().is_none_or(|n| n.epoch != self.plan.epoch)
            {
                return Err("invalid staged ceremony".into());
            }
            v.swap_staged()?;
        }
        let result = self.execute_selected(v, pass).await;
        if staged {
            v.swap_staged()?;
        }
        result
    }
    async fn execute_selected<E: Context>(
        &self,
        v: &mut IsolatedSignerVault<E>,
        pass: &[u8],
    ) -> Result<PublicOutput, String> {
        let session = self.validate(&v.data)?;
        let plan = &self.plan;
        let required = if plan.width == 0 {
            qtn_core::committee::bft_quorum(plan.participants.len())
        } else {
            v.data
                .offline
                .as_ref()
                .ok_or("unprovisioned signing key")?
                .threshold()
        };
        let f = required.checked_sub(1).ok_or("missing threshold")? / 2;
        let key = MlDsa65PrivateKey::from_seed_bytes(*v.data.auth_sk_seed);
        let node = v.data.node_id;
        let roster = self
            .peers
            .iter()
            .map(|(&i, peer)| {
                Ok((
                    i,
                    Id::new(hash("OfflinePeer", &(i, &peer.auth, &peer.transport))?),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let tr = if plan.width == 0 {
            if v.data.has_active_share() || v.data.offline.is_some() {
                return Err("DKG needs an unprovisioned vault".into());
            }
            None
        } else {
            let stored = v.data.offline.as_ref().ok_or("unprovisioned signing key")?;
            if stored.chain != plan.chain
                || stored.key_id != plan.key
                || roster.iter().any(|(i, k)| stored.roster.get(i) != Some(k))
            {
                return Err("untrusted offline peers".into());
            }
            Some(stored.signing_transcript(plan.slot, plan.epoch)?)
        };
        let io = SealedDelivery::for_network(self, &v.data)?;
        let start = ConsumedNonceFrame {
            kind: Kind::OfflineStart,
            key_slot: plan.slot,
            epoch: plan.epoch,
            primary_id: plan.number,
            sub_slot: 0,
            bitmap: 0,
            key_id: *plan.key,
            request_digest: session,
            binding_digest: *plan.roster_root,
        };
        let mesh = Mesh::connect(self, &v.data, &io)?;
        // No round, private input or plan vote precedes the durable start.
        v.record_authorized(start).await?;
        let keys = self.peers.iter().map(|(&i, p)| (i, *p.auth)).collect();
        let actor = LocalMpcParticipant::new(
            node,
            f,
            session,
            keys,
            Zeroizing::new(*key.raw_sk_bytes()),
            mesh,
        )?;
        let journal_vault = &mut *v;
        let journal = move |root| async move {
            journal_vault
                .record_authorized(ConsumedNonceFrame {
                    kind: Kind::OfflineFreeze,
                    binding_digest: root,
                    ..start
                })
                .await
                .map(|_| ())
        };
        if let Some(tr) = tr {
            let bundle = actor.distributed_nonces(plan, &io, &tr, journal).await?;
            let (manifest, leaves) = (bundle.manifest, bundle.leaves);
            v.stage_nonce_bundle(*plan.key, &manifest, &leaves, bundle.nonces)
                .await?;
            let digest = hash("BundleStored", &(plan, &manifest))?;
            let confirmation =
                sign_threshold_vote(node, "BundleStored", &digest, key.raw_sk_bytes())?;
            Ok(PublicOutput::Bundle {
                plan: plan.clone(),
                manifest,
                leaves,
                holder: node,
                confirmation,
            })
        } else {
            let mut result = actor.distributed_dkg(plan, &io, journal).await?;
            let (public_key, key_id, rho, full) = match result.public {
                KeyOutput::Signing(tr) => {
                    let public = ByteBuf::from(tr.pk_bytes.to_vec());
                    let full = tr
                        .t_full
                        .iter()
                        .flat_map(|p| p.0.map(|v| v as u32))
                        .collect::<Vec<_>>();
                    let id = Id::new(hash("IssuerKey", &public)?);
                    (public, id, Id::new(tr.rho), full)
                }
                KeyOutput::VetKd(m) => (
                    ByteBuf::from(cbor2::to_canonical_vec(&m).map_err(|e| e.to_string())?),
                    Id::new(m.master_key_id()?),
                    m.rho_a,
                    Vec::new(),
                ),
            };
            let mut data = v.data.clone();
            data.share_coeffs = std::mem::take(&mut result.share.coeffs);
            if !result.vetkd_vault_bytes.is_empty() {
                data.vetkd_mp12_payload =
                    Some(ByteBuf::from(std::mem::take(&mut *result.vetkd_vault_bytes)));
            }
            data.share_salt = Id::new(result.share.salt);
            data.pairwise_seeds = result
                .book
                .peer_seeds
                .iter()
                .map(|(&i, &x)| (i, Id::new(x)))
                .collect();
            let output = Id::new(hash(
                "CommitteeKeys",
                &(&public_key, &result.commitments, &result.pair_roots),
            )?);
            data.offline = Some(StoredKey {
                chain: plan.chain.clone(),
                key_id,
                transcript_root: result.commitment_root,
                epoch_threshold: Some(2 * f + 1),
                commitments: result.commitments.clone(),
                pairs: result.pair_roots.clone(),
                roster,
                rho,
                full,
                output,
            });
            v.install_dkg(data, pass).await?;
            Ok(PublicOutput::Dkg {
                plan: plan.clone(),
                public_key,
                commitments: result.commitments,
                pairs: result.pair_roots,
                transcript: result.commitment_root,
                votes: result.votes,
            })
        }
    }
}

/// Authorize exactly the operator-pinned genesis. Validator signatures,
/// unrelated roles and the complete snapshot are checked independently by
/// PublicGenesis::load before any online action.
impl<E: Context> IsolatedSignerVault<E> {
    pub async fn endorse_genesis(&mut self, bytes: &[u8], pinned: Hash) -> Result<ByteBuf, String> {
        use qtn_core::{
            chain_kernel::ChainLedgerSnapshot,
            stable_codec::{from_compact_slice, to_canonical_compact_vec},
        };
        let g: crate::genesis::PublicGenesis = qtn_zk::threshold::decode(bytes, 8 * 1024 * 1024)?;
        let slot = self.data.key_slot;
        let node = self.data.node_id;
        let local = self.data.offline.as_ref().ok_or("no completed DKG")?;
        if g.version != 21
            || g.schema != qtn_core::storage::STORAGE_SCHEMA_VERSION
            || g.digest()? != pinned
            || g.anchor.chain_id != local.chain
            || g.dkg_transcripts.get(&slot) != Some(&local.transcript_root)
            || self.data.epoch != 1
        {
            return Err("unrecognized genesis or DKG".into());
        }
        let snap: ChainLedgerSnapshot = from_compact_slice(&g.snapshot)?;
        if snap.height != 0
            || snap.chain_id != local.chain
            || !snap.threshold_accounting.signed_genesis
            || !snap.threshold_accounting.ceremonies.is_empty()
            || to_canonical_compact_vec(&snap)? != g.snapshot.as_slice()
        {
            return Err("invalid genesis snapshot".into());
        }
        let state = &snap
            .committee_epochs
            .iter()
            .find(|(s, _)| *s == slot)
            .ok_or("missing slot")?
            .1;
        let regs: BTreeMap<_, _> = snap.l2_signers.into_iter().collect();
        qtn_core::threshold::Roster {
            state,
            registrations: &regs,
        }
        .root()?;
        if slot == Slot::VetKd {
            qtn_core::threshold::Roster {
                state,
                registrations: &regs,
            }
            .pair_root()?;
        }
        let output = Id::new(hash(
            "CommitteeKeys",
            &(
                &state.public_key_bytes,
                &state.share_commitments,
                &state.pairwise_seed_commitments,
            ),
        )?);
        if output != local.output
            || state.threshold != local.threshold()
            || state.pending_reshare.is_some()
            || state.members.len() != local.roster.len()
            || slot == Slot::VetKd
                && (g.anchor.vetkd_mpk.master_key_id()? != *local.key_id
                    || state.pair_versions.len()
                        != state
                            .members
                            .len()
                            .saturating_mul(state.members.len().saturating_sub(1))
                            / 2
                    || state.pair_versions.values().any(|&x| x != 1))
        {
            return Err("genesis differs from the agreed DKG".into());
        }
        let mut identity = None;
        for (&i, account) in &state.members {
            let mut reg = regs.get(account).ok_or("missing member")?.clone();
            if let Some(ek) = state.transport_keys.get(&i) {
                reg.kem_ek = ek.clone();
            }
            let tag = Id::new(hash("OfflinePeer", &(i, &reg.auth_pk, &reg.kem_ek))?);
            if !reg.active || local.roster.get(&i) != Some(&tag) {
                return Err("genesis peer mismatch".into());
            }
            if i == node {
                identity = Some(
                    self.local_identity(&local.chain, local.key_id, state, &reg)?
                        .1,
                );
            }
        }
        let key = identity.ok_or("not a genesis member")?;
        let message = hash("GenesisMember", &(Id::new(pinned), slot.tag_byte(), node))?;
        self.pin_approval(ConsumedNonceFrame {
            kind: Kind::GenesisApproval,
            key_slot: slot,
            epoch: 1,
            primary_id: 1,
            sub_slot: 0,
            bitmap: 0,
            key_id: *local.key_id,
            request_digest: pinned,
            binding_digest: message,
        })
        .await?;
        sign_threshold_vote(node, "GenesisMember", &message, key.raw_sk_bytes())
    }
}

/// Stall a real Mesh exchange on both inbound sockets. Read one outbound
/// frame per peer before cancelling so the test needs no scheduling sleeps.
#[cfg(test)]
pub(crate) fn assert_mesh_released_on_drop<T>(launch: impl FnOnce(Mesh, Hash) -> T) {
    fn connected(listener: TcpListener) -> (Mesh, Vec<TcpStream>) {
        let addr = listener.local_addr().unwrap();
        let mut peers = Vec::new();
        let mut links = BTreeMap::new();
        for id in [2, 3] {
            let peer = TcpStream::connect(addr).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let (stream, _) = listener.accept().unwrap();
            links.insert(
                id,
                Link::new(
                    stream,
                    Zeroizing::new([id as u8; 32]),
                    Zeroizing::new([9; 32]),
                    MeshTimeouts::ONLINE.io,
                )
                .unwrap(),
            );
            peers.push(peer);
        }
        (
            Mesh {
                id: 1,
                session: [42; 32],
                round: 0,
                links,
            },
            peers,
        )
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (mesh, mut peers) = connected(listener);
    let session = mesh.session;
    let job = launch(mesh, session);
    for peer in &mut peers {
        read_frame(peer, crate::worker_rpc::sample_g::MAX_PACKET + 4114).unwrap();
    }
    let start = Instant::now();
    drop(job);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "cancellation waited for the I/O timeout"
    );
    let _next = connected(TcpListener::bind(addr).expect("old worker held the Mesh endpoint"));
    for mut peer in peers {
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        match peer.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("old MPC connection still active: {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_online_holder_returns_before_the_driver_deadline() {
        let mut sockets = Vec::new();
        let mut peers = BTreeMap::new();
        let mut vaults = Vec::new();
        for node in 1..=9 {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            let v = SignerVaultData::generate_fresh(
                node,
                Slot::Ica,
                1,
                vec![],
                vec![],
                BTreeMap::new(),
            );
            let key = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
            peers.insert(
                node,
                Peer {
                    addr: socket.local_addr().unwrap().to_string(),
                    auth: ByteArray::new(*key.raw_pk_bytes()),
                    transport: v.kem_ek.clone(),
                },
            );
            sockets.push(socket);
            if node != 5 {
                vaults.push(v);
            }
        }
        let net =
            Network::presign("online".into(), Slot::Ica, Id::new([1; 32]), 1, 1, peers).unwrap();
        let start = Instant::now();
        drop(sockets);
        std::thread::scope(|scope| {
            for vault in &vaults {
                let net = &net;
                scope.spawn(move || {
                    let delivery = SealedDelivery::for_network(net, vault).unwrap();
                    let reason = Mesh::connect_online(net, vault, &delivery, [2; 32])
                        .err()
                        .expect("holder 5 never listens");
                    assert!(start.elapsed() <= Duration::from_secs(12));
                    if vault.node_id < 5 {
                        assert_eq!(reason, "mpc peer [5]: inbound connection timeout");
                    } else {
                        assert_eq!(reason, "mpc peer 5: connection timeout");
                    }
                });
            }
        });
    }

    #[test]
    fn duplex_mesh_ratchets_before_reusing_round_one() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let left = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (right, _) = listener.accept().unwrap();
        let material = [3; 32];
        let decision = [4; 32];
        let run = |id: u32, stream| {
            let peer = 3 - id;
            let key = |i: u32| Zeroizing::new([i as u8; 32]);
            let link = Link::new(stream, key(id), key(peer), MeshTimeouts::ONLINE.io).unwrap();
            let mut mesh = Mesh {
                id,
                session: material,
                round: 0,
                links: BTreeMap::from([(peer, link)]),
            };
            for session in [material, decision] {
                if session == decision {
                    mesh = mesh.into_evaluation(material, decision).unwrap();
                    assert_ne!(*mesh.links[&peer].tx, *key(id));
                }
                let out = (1..=2)
                    .map(|receiver| Packet {
                        sender: id,
                        receiver,
                        session,
                        previous: [7; 32],
                        round: 1,
                        domain: 3,
                        phase: 0,
                        payload: Zeroizing::new(vec![id as u8; 256 * 1024]),
                        signature: vec![id as u8; 3309],
                    })
                    .collect();
                let inbound = mesh.exchange(out).unwrap();
                assert_eq!(inbound.len(), 2);
                for (i, packet) in inbound.iter().enumerate() {
                    assert_eq!(packet.sender, i as u32 + 1);
                    assert!(packet
                        .payload
                        .iter()
                        .chain(&packet.signature)
                        .all(|&b| b == packet.sender as u8));
                }
            }
            assert!(mesh.into_evaluation(material, decision).is_err());
        };
        std::thread::scope(|scope| {
            scope.spawn(|| run(1, left));
            run(2, right);
        });
    }

    #[test]
    fn delivery_is_scoped_to_the_exact_recipient_and_session() {
        let a = SignerVaultData::generate_fresh(1, Slot::Ica, 1, vec![], vec![], BTreeMap::new());
        let b = SignerVaultData::generate_fresh(2, Slot::Ica, 1, vec![], vec![], BTreeMap::new());
        let io = |v: &SignerVaultData| SealedDelivery {
            local: v.node_id,
            keys: BTreeMap::from([(1, a.kem_ek.clone()), (2, b.kem_ek.clone())]),
            secret: Zeroizing::new(v.kem_dk.as_slice().try_into().unwrap()),
        };
        let sender = io(&a);
        let receiver = io(&b);
        let ctx = [8; 32];
        let mut sealed = sender.seal(2, ctx, b"private point").unwrap();
        assert!(sender.open(ctx, &sealed).is_err());
        assert!(receiver.open([9; 32], &sealed).is_err());
        assert_eq!(
            receiver.open(ctx, &sealed).unwrap().as_slice(),
            b"private point"
        );
        *sealed.last_mut().unwrap() ^= 1;
        assert!(receiver.open(ctx, &sealed).is_err());
    }

    #[test]
    fn test_s01_default_ica_and_root_presig_plan_validation() {
        use qtn_core::threshold::Id;

        for (slot, full_n, min_q) in [(Slot::Ica, 13usize, 9usize), (Slot::Root, 16usize, 11usize)] {
            let mut all_vaults = BTreeMap::new();
            let mut all_peers = BTreeMap::new();
            let mut stored_roster = BTreeMap::new();
            for i in 1..=(full_n as u32) {
                let v = SignerVaultData::generate_fresh(i, slot, 1, vec![], vec![], BTreeMap::new());
                let sk = MlDsa65PrivateKey::from_seed_bytes(*v.auth_sk_seed);
                let peer = Peer {
                    auth: ByteArray::new(*sk.raw_pk_bytes()),
                    transport: v.kem_ek.clone(),
                    addr: format!("127.0.0.1:{}", 19000 + i),
                };
                let tag = Id::new(hash("OfflinePeer", &(i, &peer.auth, &peer.transport)).unwrap());
                stored_roster.insert(i, tag);
                all_peers.insert(i, peer);
                all_vaults.insert(i, v);
            }
            let key_id = Id::new([0x42; 32]);
            let local_plan =
                Network::presign("local".into(), slot, key_id, 1, 2, all_peers.clone()).unwrap();
            assert_eq!(local_plan.plan.width, 4);
            assert_eq!(local_plan.plan.participants.len(), full_n);
            assert_eq!(local_plan.plan.proving_parallelism, 1);
            let mut remote = all_peers.clone();
            for (&id, p) in &mut remote {
                p.addr = format!("192.0.2.{id}:19000");
            }
            let distributed = Network::presign("local".into(), slot, key_id, 1, 2, remote).unwrap();
            assert_eq!(distributed.plan.proving_parallelism as usize, full_n);
            let mut local = all_vaults.remove(&1).unwrap();
            local.offline = Some(StoredKey {
                chain: "qtn-testnet".into(),
                key_id,
                transcript_root: Id::new([0x22; 32]),
                roster: stored_roster,
                epoch_threshold: Some(min_q),
                commitments: BTreeMap::new(),
                pairs: BTreeMap::new(),
                rho: Id::new([0x11; 32]),
                full: vec![0; K * 256],
                output: Id::new([0x33; 32]),
            });

            let build_net = |count: usize| {
                let participants: Vec<u32> = (1..=(count as u32)).collect();
                let peers: BTreeMap<u32, Peer> = participants
                    .iter()
                    .map(|&id| (id, all_peers[&id].clone()))
                    .collect();
                let plan = Plan {
                    chain: "qtn-testnet".into(),
                    slot,
                    key: key_id,
                    epoch: 1,
                    number: 1,
                    roster_root: Network::root(&peers).unwrap(),
                    participants,
                    width: 16,
                    proving_parallelism: 1,
                };
                Network { plan, peers }
            };

            // 1. Minimum BFT quorum (9/13 ICA, 11/16 Root) MUST pass BOTH `Plan::session` & `Network::validate`:
            let min_net = build_net(min_q);
            let mut custom = local.clone();
            custom.offline.as_mut().unwrap().epoch_threshold = Some(min_q + 1);
            assert!(min_net.validate(&custom).is_err());
            assert!(build_net(min_q + 1).validate(&custom).is_ok());
            assert!(
                min_net.plan.session().is_ok(),
                "S01: {slot:?} min quorum {min_q}/{full_n} Plan::session must pass"
            );
            assert!(
                min_net.validate(&local).is_ok(),
                "S01: {slot:?} min quorum {min_q}/{full_n} Network::validate must pass"
            );

            // 2. Full committee roster (13/13 ICA, 16/16 Root) MUST pass BOTH:
            let full_net = build_net(full_n);
            assert!(
                full_net.plan.session().is_ok(),
                "S01: {slot:?} full roster {full_n}/{full_n} Plan::session must pass"
            );
            assert!(
                full_net.validate(&local).is_ok(),
                "S01: {slot:?} full roster {full_n}/{full_n} Network::validate must pass"
            );

            // 3. Below quorum (8/13 ICA, 10/16 Root) MUST be rejected by `Network::validate`:
            let low_net = build_net(min_q - 1);
            assert!(
                low_net.validate(&local).is_err(),
                "S01: {slot:?} below-quorum {}/{full_n} MUST be rejected",
                min_q - 1
            );
        }
    }
}
