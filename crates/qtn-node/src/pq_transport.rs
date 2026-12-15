//! Post-Quantum Hybrid (`X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65`) Authenticated
//! Transport & Multiplexed `commonware-p2p` Channel Layout (`RFC-001` §4.1).
//!
//! - [`PqHybridHandshake`] implements [`commonware_stream::Handshake`]:
//!   1. Stage 1 executes Commonware [`Sake`] v1 (`X25519` ephemeral DH + mutual `ML-DSA-65`
//!      identity authentication + bounded timestamp replay window), producing a base secret
//!      [`Transcript`].
//!   2. Stage 2 executes an ephemeral **FIPS 203 `ML-KEM-768`** encapsulation authenticated by the
//!      dialer's `ML-DSA-65` identity key over the Stage-1 transcript summary, commits
//!      `(ek_D, ct_L, ssk_pq)` into the shared BLAKE3 [`Transcript`], and verifies bidirectional
//!      key confirmation tags (`pq_conf_l2d` / `pq_conf_d2l`).
//!   3. All ephemeral `ML-KEM-768` seeds, decapsulation keys, and shared secrets are zeroized on
//!      drop (`zeroize`).
//! - Wrapping [`PqHybridHandshake`] in [`commonware_stream::cups::Cups`] with [`ChaCha20Poly1305`]
//!   yields [`PqHybridUpgrader`], which plugs directly into `commonware_p2p::authenticated::lookup`.

use crate::mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature};
use commonware_codec::Encode;
use commonware_cryptography::{
    transcript::Transcript, ChaCha20Poly1305, Signer as _, Verifier as _,
};
use commonware_runtime::{Clock, Sink, Stream};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Error as SakeError, Sake},
    utils::codec::{recv_frame, send_frame, Error as FrameError},
    Handshake,
};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use qtn_core::ring::{ct_eq_bytes, SIG_BYTES};
use rand_core::CryptoRng;
use std::future::Future;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

/// Dedicated multiplexed `commonware-p2p` channel IDs (`RFC-001` §4.1).
/// Separating bulk resharing / offline MPC traffic from consensus prevents head-of-line blocking.
pub const CH_CONSENSUS_VOTES: u64 = 0;
pub const CH_CONSENSUS_CERTS: u64 = 1;
pub const CH_CONSENSUS_RESOLVER: u64 = 2;
pub const CH_BACKFILL: u64 = 3;
pub const CH_DACME: u64 = 4;
pub const CH_RESHARE: u64 = 5;
pub const CH_SIGNING: u64 = 6;
pub const CH_MPC_OFFLINE: u64 = 7;
pub const CH_VETKD: u64 = 8;
/// Dedicated primary/backup deduplicated micro-batch dissemination channel (`RFC-004` §6.1).
pub const CH_MEMPOOL_BATCH: u64 = 9;
/// Dedicated piggybacked Landmark WOTS-C share & async STARK broadcast channel (`RFC-004` §4.1).
pub const CH_LANDMARK_WOTS: u64 = 10;

/// FIPS 203 `ML-KEM-768` encapsulation key size (`1,184 B`).
const ML_KEM_EK_BYTES: usize = ml_kem_768::EK_LEN;
/// FIPS 203 `ML-KEM-768` ciphertext size (`1,088 B`).
const ML_KEM_CT_BYTES: usize = ml_kem_768::CT_LEN;
/// BLAKE3 transcript confirmation summary size (`32 B`).
const SUMMARY_BYTES: usize = 32;

const PQ_EK_SIG_NAMESPACE: &[u8] = b"QTN-PQ-HYBRID-KEM-EK-V1";

/// Errors returned during [`PqHybridHandshake`].
#[derive(Error, Debug)]
pub enum PqHandshakeError {
    #[error("stage-1 SAKE (X25519 + ML-DSA-65) failed: {0}")]
    Sake(#[from] SakeError),
    #[error("stage-2 PQ frame I/O failed: {0}")]
    Frame(#[from] FrameError),
    #[error("malformed PQ-hybrid handshake frame: {0}")]
    Malformed(&'static str),
    #[error("dialer ML-KEM-768 encapsulation key signature rejected")]
    InvalidKemKeySignature,
    #[error("malformed FIPS 203 ML-KEM-768 encapsulation key or ciphertext")]
    InvalidMlKemMaterial,
    #[error("PQ-hybrid key confirmation mismatch")]
    KeyConfirmationFailed,
}

/// Hybrid post-quantum mutual-authentication handshake (`X25519 + ML-KEM-768 + ML-DSA-65`).
#[derive(Clone)]
pub struct PqHybridHandshake {
    pub signer: MlDsa65PrivateKey,
    pub synchrony_bound: Duration,
    pub max_handshake_age: Duration,
}

impl PqHybridHandshake {
    /// Creates a hybrid handshake with sensible multi-host clock-skew tolerances (`5 s` / `15 s`).
    pub fn new(signer: MlDsa65PrivateKey) -> Self {
        Self {
            signer,
            synchrony_bound: Duration::from_secs(5),
            max_handshake_age: Duration::from_secs(15),
        }
    }

    fn sake(&self) -> Sake<MlDsa65PrivateKey> {
        Sake {
            signer: self.signer.clone(),
            synchrony_bound: self.synchrony_bound,
            max_handshake_age: self.max_handshake_age,
            version: sake::Version::V1,
        }
    }
}

/// Ready-to-use `commonware_stream::Upgrader` combining [`PqHybridHandshake`] with
/// [`ChaCha20Poly1305`] AEAD record framing (`CUPS` v1).
pub type PqHybridUpgrader = Cups<PqHybridHandshake, ChaCha20Poly1305>;

/// Builds a [`PqHybridUpgrader`] for `commonware_p2p::authenticated::lookup::Network`.
pub fn pq_hybrid_upgrader(signer: MlDsa65PrivateKey) -> PqHybridUpgrader {
    Cups::new(PqHybridHandshake::new(signer), cups::Version::V1)
}

fn kem_binding_msg(sake_summary: &[u8], ek_bytes: &[u8; ML_KEM_EK_BYTES]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sake_summary.len() + ML_KEM_EK_BYTES);
    out.extend_from_slice(sake_summary);
    out.extend_from_slice(ek_bytes);
    out
}

impl Handshake for PqHybridHandshake {
    type PublicKey = MlDsa65PublicKey;
    type Error = PqHandshakeError;

    fn public_key(&self) -> Self::PublicKey {
        self.signer.public_key()
    }

    async fn dial<E, I, O>(
        self,
        mut context: E,
        namespace: &[u8],
        peer: MlDsa65PublicKey,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<Transcript, Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
    {
        // Pre-sample deterministic ephemeral ML-KEM-768 keygen seeds before moving `context` into SAKE.
        let mut kem_d = Zeroizing::new([0u8; 32]);
        let mut kem_z = Zeroizing::new([0u8; 32]);
        context.fill_bytes(&mut *kem_d);
        context.fill_bytes(&mut *kem_z);

        // Stage 1: SAKE v1 (ephemeral X25519 + mutual FIPS 204 ML-DSA-65 auth).
        let mut transcript = self
            .sake()
            .dial(context, namespace, peer, stream, sink)
            .await?;

        // Stage 2: Ephemeral FIPS 203 ML-KEM-768 exchange bound to the Stage-1 transcript.
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*kem_d, *kem_z);
        let ek_bytes = ek.into_bytes();
        let dk_bytes = Zeroizing::new(dk.into_bytes());
        let sake_summary = transcript.summarize().encode();
        let sig = self
            .signer
            .sign(PQ_EK_SIG_NAMESPACE, &kem_binding_msg(&sake_summary, &ek_bytes));

        let mut msg1 = Vec::with_capacity(ML_KEM_EK_BYTES + SIG_BYTES);
        msg1.extend_from_slice(&ek_bytes);
        msg1.extend_from_slice(sig.as_array());
        send_frame(sink, msg1, (ML_KEM_EK_BYTES + SIG_BYTES) as u32).await?;

        // Receive listener's ML-KEM-768 ciphertext + listener confirmation tag.
        let msg2 = recv_frame(stream, (ML_KEM_CT_BYTES + SUMMARY_BYTES) as u32)
            .await?
            .coalesce();
        let msg2_slice = msg2.as_ref();
        if msg2_slice.len() != ML_KEM_CT_BYTES + SUMMARY_BYTES {
            return Err(PqHandshakeError::Malformed(
                "unexpected ML-KEM ciphertext + confirmation frame length",
            ));
        }
        let ct_arr: [u8; ML_KEM_CT_BYTES] = msg2_slice[..ML_KEM_CT_BYTES]
            .try_into()
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let peer_conf_l2d = &msg2_slice[ML_KEM_CT_BYTES..];

        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let dk_obj = ml_kem_768::DecapsKey::try_from_bytes(*dk_bytes)
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let ssk_obj = dk_obj
            .try_decaps(&ct)
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let ssk = Zeroizing::new(ssk_obj.into_bytes());

        // Mix ephemeral ML-KEM-768 transcript & shared secret into the BLAKE3 SAKE transcript.
        transcript
            .commit(b"QTN-PQ-HYBRID-MLKEM768-V1".as_slice())
            .commit(ek_bytes.as_slice())
            .commit(ct_arr.as_slice())
            .commit(ssk.as_slice());

        let expected_l2d = transcript.fork(b"pq_conf_l2d").summarize().encode();
        if !ct_eq_bytes(peer_conf_l2d, expected_l2d.as_ref()) {
            return Err(PqHandshakeError::KeyConfirmationFailed);
        }

        let conf_d2l = transcript.fork(b"pq_conf_d2l").summarize().encode();
        send_frame(sink, conf_d2l, SUMMARY_BYTES as u32).await?;
        Ok(transcript)
    }

    async fn listen<E, I, O, B, F>(
        self,
        mut context: E,
        namespace: &[u8],
        bouncer: B,
        stream: &mut I,
        sink: &mut O,
    ) -> Result<(MlDsa65PublicKey, Transcript), Self::Error>
    where
        E: Clock + CryptoRng,
        I: Stream,
        O: Sink,
        B: FnOnce(MlDsa65PublicKey) -> F + Send,
        F: Future<Output = bool> + Send,
    {
        // Pre-sample deterministic ephemeral ML-KEM-768 encapsulation seed before moving `context`.
        let mut kem_m = Zeroizing::new([0u8; 32]);
        context.fill_bytes(&mut *kem_m);

        // Stage 1: SAKE v1 (ephemeral X25519 + mutual FIPS 204 ML-DSA-65 auth).
        let (peer, mut transcript) = self
            .sake()
            .listen(context, namespace, bouncer, stream, sink)
            .await?;

        // Stage 2: Receive and verify dialer's signed ephemeral ML-KEM-768 encapsulation key.
        let msg1 = recv_frame(stream, (ML_KEM_EK_BYTES + SIG_BYTES) as u32)
            .await?
            .coalesce();
        let msg1_slice = msg1.as_ref();
        if msg1_slice.len() != ML_KEM_EK_BYTES + SIG_BYTES {
            return Err(PqHandshakeError::Malformed(
                "unexpected ML-KEM ek + signature frame length",
            ));
        }
        let ek_bytes: [u8; ML_KEM_EK_BYTES] = msg1_slice[..ML_KEM_EK_BYTES]
            .try_into()
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let sig_bytes: [u8; SIG_BYTES] = msg1_slice[ML_KEM_EK_BYTES..]
            .try_into()
            .map_err(|_| PqHandshakeError::Malformed("bad ML-DSA-65 signature length"))?;
        let sig = MlDsa65Signature::from_bytes(sig_bytes);

        let sake_summary = transcript.summarize().encode();
        if !peer.verify(
            PQ_EK_SIG_NAMESPACE,
            &kem_binding_msg(&sake_summary, &ek_bytes),
            &sig,
        ) {
            return Err(PqHandshakeError::InvalidKemKeySignature);
        }

        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|_| PqHandshakeError::InvalidMlKemMaterial)?;
        let (ssk_obj, ct_obj) = ek.encaps_from_seed(&kem_m);
        let ssk = Zeroizing::new(ssk_obj.into_bytes());
        let ct_arr = ct_obj.into_bytes();

        transcript
            .commit(b"QTN-PQ-HYBRID-MLKEM768-V1".as_slice())
            .commit(ek_bytes.as_slice())
            .commit(ct_arr.as_slice())
            .commit(ssk.as_slice());

        let conf_l2d = transcript.fork(b"pq_conf_l2d").summarize().encode();
        let mut msg2 = Vec::with_capacity(ML_KEM_CT_BYTES + SUMMARY_BYTES);
        msg2.extend_from_slice(&ct_arr);
        msg2.extend_from_slice(conf_l2d.as_ref());
        send_frame(sink, msg2, (ML_KEM_CT_BYTES + SUMMARY_BYTES) as u32).await?;

        let peer_conf_d2l = recv_frame(stream, SUMMARY_BYTES as u32).await?.coalesce();
        let expected_d2l = transcript.fork(b"pq_conf_d2l").summarize().encode();
        if !ct_eq_bytes(peer_conf_d2l.as_ref(), expected_d2l.as_ref()) {
            return Err(PqHandshakeError::KeyConfirmationFailed);
        }

        Ok((peer, transcript))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_p2p::{
        authenticated::lookup::{Config as LookupConfig, Network as LookupNetwork},
        Address, AddressableManager as _, Receiver as P2pReceiver, Recipients, Sender as P2pSender,
    };
    use commonware_runtime::{
        deterministic, IoBuf, Quota, Runner as _, Spawner as _, Supervisor as _,
    };
    use commonware_stream::Upgrader as _;
    use commonware_utils::{ordered::Map, NZU32, NZUsize};
    use futures::join;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn pq_hybrid_upgrader_establishes_encrypted_channel_and_rejects_wrong_namespace() {
        let runner = deterministic::Runner::seeded(0x7051_C0DE);
        runner.start(|context| async move {
            let dialer_sk = MlDsa65PrivateKey::from_seed_bytes([0x11; 32]);
            let listener_sk = MlDsa65PrivateKey::from_seed_bytes([0x22; 32]);
            let dialer_pk = dialer_sk.public_key();
            let listener_pk = listener_sk.public_key();

            let (d_sink, l_stream) = commonware_runtime::mocks::Channel::init();
            let (l_sink, d_stream) = commonware_runtime::mocks::Channel::init();

            let d_up = pq_hybrid_upgrader(dialer_sk.clone());
            let l_up = pq_hybrid_upgrader(listener_sk.clone());
            let expected_dialer = dialer_pk.clone();

            let (d_res, l_res) = join!(
                d_up.dial(
                    context.child("dialer"),
                    b"QTN-P2P-TEST-V1",
                    1024 * 1024,
                    listener_pk.clone(),
                    d_stream,
                    d_sink,
                ),
                l_up.listen(
                    context.child("listener"),
                    b"QTN-P2P-TEST-V1",
                    1024 * 1024,
                    move |pk| async move { pk == expected_dialer },
                    l_stream,
                    l_sink,
                ),
            );
            let (mut d_tx, mut d_rx) = d_res.expect("dialer PQ-hybrid upgrade");
            let (authed_pk, mut l_tx, mut l_rx) = l_res.expect("listener PQ-hybrid upgrade");
            assert_eq!(authed_pk, dialer_pk);

            // Bidirectional encrypted message exchange.
            d_tx.send(b"hello-pq-mtls-from-dialer".as_slice())
                .await
                .unwrap();
            let got_l = l_rx.recv().await.unwrap().coalesce();
            assert_eq!(got_l.as_ref(), b"hello-pq-mtls-from-dialer");

            l_tx.send(b"ack-pq-mtls-from-listener".as_slice())
                .await
                .unwrap();
            let got_d = d_rx.recv().await.unwrap().coalesce();
            assert_eq!(got_d.as_ref(), b"ack-pq-mtls-from-listener");

            // Mismatched namespace must fail handshake cleanly.
            let (d_sink2, l_stream2) = commonware_runtime::mocks::Channel::init();
            let (l_sink2, d_stream2) = commonware_runtime::mocks::Channel::init();
            let (d_bad, l_bad) = join!(
                pq_hybrid_upgrader(dialer_sk).dial(
                    context.child("dialer_bad"),
                    b"NS-A",
                    1024 * 1024,
                    listener_pk,
                    d_stream2,
                    d_sink2,
                ),
                pq_hybrid_upgrader(listener_sk).listen(
                    context.child("listener_bad"),
                    b"NS-B",
                    1024 * 1024,
                    |_pk| async move { true },
                    l_stream2,
                    l_sink2,
                ),
            );
            assert!(d_bad.is_err() || l_bad.is_err());
        });
    }

    #[test]
    fn commonware_p2p_lookup_multiplexes_channels_over_pq_hybrid_upgrader() {
        let runner = deterministic::Runner::seeded(0x7052_C0DE);
        runner.start(|context| async move {
            let sk0 = MlDsa65PrivateKey::from_seed_bytes([0x31; 32]);
            let sk1 = MlDsa65PrivateKey::from_seed_bytes([0x32; 32]);
            let pk0 = sk0.public_key();
            let pk1 = sk1.public_key();
            let addr0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31001);
            let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 31002);

            let cfg0 = LookupConfig::local(
                pq_hybrid_upgrader(sk0),
                b"QTN-P2P-LOOKUP-V1",
                addr0,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let cfg1 = LookupConfig::local(
                pq_hybrid_upgrader(sk1),
                b"QTN-P2P-LOOKUP-V1",
                addr1,
                NZUsize!(2),
                1024 * 1024,
                NZUsize!(128),
            );
            let (mut net0, mut oracle0) = LookupNetwork::new(context.child("net0"), cfg0);
            let (mut net1, mut oracle1) = LookupNetwork::new(context.child("net1"), cfg1);

            let peers: Map<MlDsa65PublicKey, Address> =
                [(pk0.clone(), addr0.into()), (pk1.clone(), addr1.into())]
                    .try_into()
                    .unwrap();
            oracle0.track(0, peers.clone());
            oracle1.track(0, peers);

            let quota = Quota::per_second(NZU32!(100));
            let (mut s0_con, _r0_con) = net0.register(CH_CONSENSUS_VOTES, quota);
            let (_s1_con, mut r1_con) = net1.register(CH_CONSENSUS_VOTES, quota);
            let (mut s0_res, _r0_res) = net0.register(CH_RESHARE, quota);
            let (_s1_res, mut r1_res) = net1.register(CH_RESHARE, quota);

            net0.start();
            net1.start();

            let (done_tx, mut done_rx) = futures::channel::oneshot::channel::<()>();
            let pk1_cl = pk1.clone();
            let sender_task = context.child("sender").spawn(move |ctx| async move {
                loop {
                    if done_rx.try_recv().ok().flatten().is_some() {
                        break;
                    }
                    let _ = s0_con.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"vote-msg"),
                        true,
                    );
                    let _ = s0_res.send(
                        Recipients::One(pk1_cl.clone()),
                        IoBuf::from(b"reshare-payload"),
                        false,
                    );
                    ctx.sleep(Duration::from_millis(100)).await;
                }
            });

            let (from_con, msg_con) = r1_con.recv().await.unwrap();
            assert_eq!(from_con, pk0);
            assert_eq!(msg_con.as_ref(), b"vote-msg");

            let (from_res, msg_res) = r1_res.recv().await.unwrap();
            assert_eq!(from_res, pk0);
            assert_eq!(msg_res.as_ref(), b"reshare-payload");

            let _ = done_tx.send(());
            sender_task.await.unwrap();
            context.stop(0, None).await.unwrap();
        });
    }
}
