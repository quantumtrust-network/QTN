//! Session-level Post-Quantum Mutually Authenticated AEAD Channel (`ML-KEM-768` + `ML-DSA-65`
//! handshake -> direction-isolated `ChaCha20-Poly1305` streams), 1-RTT pipelined framing,
//! incremental `SHA3-256` Echo-Broadcast Transcript Hasher, and On-Demand Signed Dispute Replay
//! (`QTN-REFACTOR-TSS-V3` §4.3).
//!
//! Eliminates per-round 4-RTT commit-echo-reveal broadcasts and per-packet `ML-DSA-65` signing
//! during active MPC execution:
//! 1. **1-RTT Mutual Handshake**: Peers exchange `ML-KEM-768` ciphertexts encapsulated to each
//!    other's registered `kem_ek` and signed under each peer's `ML-DSA-65` `auth_sk`, deriving
//!    direction-isolated `ChaCha20-Poly1305` session keys (`Zeroize` on drop).
//! 2. **1-RTT AEAD Frames**: All intermediate MPC rounds travel over `ChaCha20-Poly1305` (16-byte
//!    Poly1305 tag, canonical header bound as AAD, monotonic 64-bit sequence counter).
//! 3. **Pre-`OpenWinner` Echo Transcript Gate**: Peers incrementally hash all sent/received frames
//!    into $T_i^{(r)}$ and verify unanimous 32-byte echo agreement + 1 aggregated `ML-DSA-65`
//!    session signature strictly BEFORE opening any winning signature share.
//! 4. **On-Demand Dispute Mode**: If echo hashes diverge or a MAC check fails, peers freeze the
//!    round without opening $z^{(i)}$ and sign raw round transcripts for deterministic L1 slashing
//!    (`Equivocation` vs `InvalidShare`), while silent/timeout peers trigger `ExcludeSilent`
//!    without false slashing.

use cbor2::Cbor;
use rand::RngExt;
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer, Verifier};
use qtn_core::ring::{PK_BYTES, SIG_BYTES};
use qtn_core::shamir::NodeId;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

pub const MLKEM768_EK_BYTES: usize = ml_kem_768::EK_LEN;
pub const MLKEM768_DK_BYTES: usize = ml_kem_768::DK_LEN;
pub const MLKEM768_CT_BYTES: usize = ml_kem_768::CT_LEN;
pub const MLDSA65_SK_BYTES: usize = ml_dsa_65::SK_LEN;

const HANDSHAKE_SIG_CTX: &[u8] = b"qtn-mpc-aead-hs-v3";
const ECHO_PERMIT_SIG_CTX: &[u8] = b"qtn-mpc-echo-permit-v3";
const DISPUTE_FRAME_SIG_CTX: &[u8] = b"qtn-mpc-dispute-frame-v3";

/// Public identity bundle registered on-chain for one L2 threshold signer.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MpcPeerPublicIdentity {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub auth_pk: ByteArray<PK_BYTES>,
    #[cbor(key = 3)]
    pub kem_ek: ByteArray<MLKEM768_EK_BYTES>,
}

/// Private identity keys held inside a signer's isolated vault (`Zeroize` on drop).
pub struct MpcPeerPrivateIdentity {
    pub node_id: NodeId,
    pub auth_pk: [u8; PK_BYTES],
    auth_sk: Zeroizing<[u8; MLDSA65_SK_BYTES]>,
    pub kem_ek: [u8; MLKEM768_EK_BYTES],
    kem_dk: Zeroizing<[u8; MLKEM768_DK_BYTES]>,
}

impl MpcPeerPrivateIdentity {
    /// Deterministically derives an L2 signer identity pair from two 32-byte seeds (test/genesis helper).
    pub fn from_seeds(node_id: NodeId, dsa_seed: &[u8; 32], kem_seed: &[u8; 64]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(dsa_seed);
        let d_z: [u8; 32] = kem_seed[0..32].try_into().unwrap();
        let z_z: [u8; 32] = kem_seed[32..64].try_into().unwrap();
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d_z, z_z);
        Self {
            node_id,
            auth_pk: pk.into_bytes(),
            auth_sk: Zeroizing::new(sk.into_bytes()),
            kem_ek: ek.into_bytes(),
            kem_dk: Zeroizing::new(dk.into_bytes()),
        }
    }

    /// Generates a fresh random L2 signer identity pair from `rng` (`T04`: independent OS entropy,
    /// zero derivation from public `node_id` / `epoch` / `bundle_id` parameters).
    pub fn generate_random<R: rand::Rng>(node_id: NodeId, rng: &mut R) -> Self {
        let mut dsa_seed = Zeroizing::new([0u8; 32]);
        let mut kem_seed = Zeroizing::new([0u8; 64]);
        rng.fill(&mut *dsa_seed);
        rng.fill(&mut *kem_seed);
        Self::from_seeds(node_id, &dsa_seed, &kem_seed)
    }

    pub fn public_identity(&self) -> MpcPeerPublicIdentity {
        MpcPeerPublicIdentity {
            node_id: self.node_id,
            auth_pk: ByteArray::new(self.auth_pk),
            kem_ek: ByteArray::new(self.kem_ek),
        }
    }

    pub fn sign_context(&self, ctx: &[u8], msg: &[u8]) -> Result<[u8; SIG_BYTES], String> {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(*self.auth_sk)
            .map_err(|e| format!("INVALID_AUTH_SK: {e}"))?;
        sk.try_sign(msg, ctx)
            .map_err(|e| format!("MLDSA65_SIGN_FAILED: {e}"))
    }

    pub fn decaps_kem(&self, kem_ct: &[u8; MLKEM768_CT_BYTES]) -> Result<Zeroizing<[u8; 32]>, String> {
        let dk = ml_kem_768::DecapsKey::try_from_bytes(*self.kem_dk)
            .map_err(|e| format!("INVALID_LOCAL_KEM_DK: {e}"))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(*kem_ct)
            .map_err(|e| format!("INVALID_INCOMING_KEM_CT: {e}"))?;
        Ok(Zeroizing::new(
            dk.try_decaps(&ct)
                .map_err(|e| format!("MLKEM768_DECAPS_FAILED: {e}"))?
                .into_bytes(),
        ))
    }

    /// Borrows this actor's isolated `ML-DSA-65` secret key inside its own actor thread for
    /// signing `COSE_Sign1` dispute responses (`WireSigShareBundle` / `WirePairwiseMaskOpening`).
    #[inline]
    pub fn auth_sk_bytes(&self) -> &[u8; MLDSA65_SK_BYTES] {
        &self.auth_sk
    }
}

/// Canonical CBOR 1-RTT handshake contribution sent from `sender` to `receiver`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MpcAeadHandshakeMsg {
    #[cbor(key = 1)]
    pub exec_epoch: u64,
    #[cbor(key = 2)]
    pub session_id: ByteArray<32>,
    #[cbor(key = 3)]
    pub sender: NodeId,
    #[cbor(key = 4)]
    pub receiver: NodeId,
    #[cbor(key = 5)]
    pub kem_ciphertext: ByteArray<MLKEM768_CT_BYTES>,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl MpcAeadHandshakeMsg {
    fn signing_transcript(
        chain_id: &str,
        exec_epoch: u64,
        session_id: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        kem_ct: &[u8; MLKEM768_CT_BYTES],
    ) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-MPC-AEAD-HS-V3|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(exec_epoch.to_be_bytes());
        h.update(session_id);
        h.update(sender.to_be_bytes());
        h.update(receiver.to_be_bytes());
        h.update(kem_ct);
        h.finalize().into()
    }
}

/// Pending local KEM shared secret awaiting the peer's reciprocal 1-RTT handshake message.
pub struct PendingHandshakeHalf {
    chain_id: String,
    exec_epoch: u64,
    session_id: [u8; 32],
    local_id: NodeId,
    peer_id: NodeId,
    ss_local_to_peer: Zeroizing<[u8; 32]>,
    ct_local_to_peer_hash: [u8; 32],
}

/// Direction-isolated authenticated `ChaCha20-Poly1305` channel between two L2 signers.
/// All key material and nonce prefixes are zeroized on drop.
pub struct MpcAeadLink {
    pub local_id: NodeId,
    pub peer_id: NodeId,
    pub exec_epoch: u64,
    pub session_id: [u8; 32],
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_iv_prefix: [u8; 4],
    rx_iv_prefix: [u8; 4],
    tx_seq: u64,
    rx_expected_seq: u64,
}

impl Drop for MpcAeadLink {
    fn drop(&mut self) {
        self.tx_iv_prefix.zeroize();
        self.rx_iv_prefix.zeroize();
        self.tx_seq.zeroize();
        self.rx_expected_seq.zeroize();
    }
}

/// Canonical CBOR 1-RTT encrypted MPC round packet (`16 B` Poly1305 tag, zero per-round PQ signature).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AeadRoundFrame {
    #[cbor(key = 1)]
    pub session_id: ByteArray<32>,
    #[cbor(key = 2)]
    pub sender: NodeId,
    #[cbor(key = 3)]
    pub receiver: NodeId,
    #[cbor(key = 4)]
    pub seq: u64,
    #[cbor(key = 5)]
    pub round: u64,
    #[cbor(key = 6)]
    pub domain: u8,
    #[cbor(key = 7)]
    pub phase: u8,
    #[cbor(key = 8)]
    pub ciphertext_and_tag: ByteBuf,
}

impl AeadRoundFrame {
    fn aad_bytes(
        exec_epoch: u64,
        session_id: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        seq: u64,
        round: u64,
        domain: u8,
        phase: u8,
    ) -> [u8; 66] {
        let mut aad = [0u8; 66];
        aad[0..8].copy_from_slice(&exec_epoch.to_be_bytes());
        aad[8..40].copy_from_slice(session_id);
        aad[40..44].copy_from_slice(&sender.to_be_bytes());
        aad[44..48].copy_from_slice(&receiver.to_be_bytes());
        aad[48..56].copy_from_slice(&seq.to_be_bytes());
        aad[56..64].copy_from_slice(&round.to_be_bytes());
        aad[64] = domain;
        aad[65] = phase;
        aad
    }
}

/// Initiates our half of a 1-RTT mutually authenticated `ML-KEM-768` + `ML-DSA-65` handshake.
pub fn initiate_handshake_half(
    chain_id: &str,
    exec_epoch: u64,
    session_id: [u8; 32],
    local: &MpcPeerPrivateIdentity,
    peer: &MpcPeerPublicIdentity,
) -> Result<(MpcAeadHandshakeMsg, PendingHandshakeHalf), String> {
    if local.node_id == peer.node_id || session_id == [0u8; 32] {
        return Err("INVALID_HANDSHAKE_ENDPOINTS_OR_SESSION".into());
    }
    let peer_ek = ml_kem_768::EncapsKey::try_from_bytes(*peer.kem_ek)
        .map_err(|e| format!("INVALID_PEER_KEM_EK: {e}"))?;
    let (ssk, ct) = peer_ek
        .try_encaps()
        .map_err(|e| format!("MLKEM768_ENCAPS_FAILED: {e}"))?;
    let ct_bytes = ct.into_bytes();
    let ss_bytes = Zeroizing::new(ssk.into_bytes());
    let ct_hash: [u8; 32] = Sha3_256::digest(ct_bytes).into();

    let digest = MpcAeadHandshakeMsg::signing_transcript(
        chain_id,
        exec_epoch,
        &session_id,
        local.node_id,
        peer.node_id,
        &ct_bytes,
    );
    let sig = local.sign_context(HANDSHAKE_SIG_CTX, &digest)?;
    let msg = MpcAeadHandshakeMsg {
        exec_epoch,
        session_id: ByteArray::new(session_id),
        sender: local.node_id,
        receiver: peer.node_id,
        kem_ciphertext: ByteArray::new(ct_bytes),
        signature: ByteBuf::from(sig.to_vec()),
    };
    let pending = PendingHandshakeHalf {
        chain_id: chain_id.to_string(),
        exec_epoch,
        session_id,
        local_id: local.node_id,
        peer_id: peer.node_id,
        ss_local_to_peer: ss_bytes,
        ct_local_to_peer_hash: ct_hash,
    };
    Ok((msg, pending))
}

/// Completes a 1-RTT mutually authenticated handshake upon receiving the peer's [`MpcAeadHandshakeMsg`],
/// deriving direction-isolated `ChaCha20-Poly1305` keys `(k_{a->b}, k_{b->a})`.
pub fn finalize_handshake_half(
    pending: PendingHandshakeHalf,
    local: &MpcPeerPrivateIdentity,
    peer: &MpcPeerPublicIdentity,
    incoming: &MpcAeadHandshakeMsg,
) -> Result<MpcAeadLink, String> {
    if incoming.exec_epoch != pending.exec_epoch
        || *incoming.session_id != pending.session_id
        || incoming.sender != pending.peer_id
        || incoming.receiver != pending.local_id
        || peer.node_id != pending.peer_id
    {
        return Err("HANDSHAKE_ENVELOPE_MISMATCH".into());
    }
    let raw_sig: [u8; SIG_BYTES] = incoming
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "HANDSHAKE_INVALID_SIG_LEN".to_string())?;
    let peer_pk = ml_dsa_65::PublicKey::try_from_bytes(*peer.auth_pk)
        .map_err(|e| format!("INVALID_PEER_AUTH_PK: {e}"))?;
    let digest = MpcAeadHandshakeMsg::signing_transcript(
        &pending.chain_id,
        pending.exec_epoch,
        &pending.session_id,
        incoming.sender,
        incoming.receiver,
        &incoming.kem_ciphertext,
    );
    if !peer_pk.verify(&digest, &raw_sig, HANDSHAKE_SIG_CTX) {
        return Err("HANDSHAKE_INVALID_MLDSA65_SIGNATURE".into());
    }

    let dk = ml_kem_768::DecapsKey::try_from_bytes(*local.kem_dk)
        .map_err(|e| format!("INVALID_LOCAL_KEM_DK: {e}"))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(*incoming.kem_ciphertext)
        .map_err(|e| format!("INVALID_INCOMING_KEM_CT: {e}"))?;
    let ss_peer_to_local = Zeroizing::new(
        dk.try_decaps(&ct)
            .map_err(|e| format!("MLKEM768_DECAPS_FAILED: {e}"))?
            .into_bytes(),
    );
    let ct_peer_hash: [u8; 32] = Sha3_256::digest(&*incoming.kem_ciphertext).into();

    // Canonical order `(low_id, high_id)` ensures both peers derive identical directional streams.
    let (low_id, high_id, ss_low_to_high, ss_high_to_low, h_low, h_high) =
        if pending.local_id < pending.peer_id {
            (
                pending.local_id,
                pending.peer_id,
                &*pending.ss_local_to_peer,
                &*ss_peer_to_local,
                &pending.ct_local_to_peer_hash,
                &ct_peer_hash,
            )
        } else {
            (
                pending.peer_id,
                pending.local_id,
                &*ss_peer_to_local,
                &*pending.ss_local_to_peer,
                &ct_peer_hash,
                &pending.ct_local_to_peer_hash,
            )
        };

    let derive_dir = |dir_label: &[u8]| -> (Zeroizing<[u8; 32]>, [u8; 4]) {
        let mut h = Sha3_256::new();
        h.update(b"QTN-MPC-AEAD-KDF-V3|");
        h.update(dir_label);
        h.update(pending.chain_id.as_bytes());
        h.update(pending.exec_epoch.to_be_bytes());
        h.update(pending.session_id);
        h.update(low_id.to_be_bytes());
        h.update(high_id.to_be_bytes());
        h.update(ss_low_to_high);
        h.update(ss_high_to_low);
        h.update(h_low);
        h.update(h_high);
        let key: [u8; 32] = h.finalize().into();

        let mut h_iv = Sha3_256::new();
        h_iv.update(b"QTN-MPC-AEAD-IV-V3|");
        h_iv.update(dir_label);
        h_iv.update(key);
        let iv_full: [u8; 32] = h_iv.finalize().into();
        let iv4: [u8; 4] = iv_full[0..4].try_into().unwrap();
        (Zeroizing::new(key), iv4)
    };

    let (k_low_to_high, iv_low_to_high) = derive_dir(b"LOW_TO_HIGH");
    let (k_high_to_low, iv_high_to_low) = derive_dir(b"HIGH_TO_LOW");

    let (tx_key, tx_iv_prefix, rx_key, rx_iv_prefix) = if pending.local_id == low_id {
        (k_low_to_high, iv_low_to_high, k_high_to_low, iv_high_to_low)
    } else {
        (k_high_to_low, iv_high_to_low, k_low_to_high, iv_low_to_high)
    };

    let tx_cipher = ChaCha20Poly1305::new((&*tx_key).into());
    let rx_cipher = ChaCha20Poly1305::new((&*rx_key).into());
    drop(tx_key);
    drop(rx_key);

    Ok(MpcAeadLink {
        local_id: pending.local_id,
        peer_id: pending.peer_id,
        exec_epoch: pending.exec_epoch,
        session_id: pending.session_id,
        tx_cipher,
        rx_cipher,
        tx_iv_prefix,
        rx_iv_prefix,
        tx_seq: 0,
        rx_expected_seq: 0,
    })
}

impl MpcAeadLink {
    /// Seals a 1-RTT MPC round payload under `ChaCha20-Poly1305` (16-byte tag, strictly monotonic seq).
    pub fn seal_round_frame(
        &mut self,
        round: u64,
        domain: u8,
        phase: u8,
        plaintext: &[u8],
    ) -> Result<AeadRoundFrame, String> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or("MPC_AEAD_SEQ_OVERFLOW")?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.tx_iv_prefix);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let aad = AeadRoundFrame::aad_bytes(
            self.exec_epoch,
            &self.session_id,
            self.local_id,
            self.peer_id,
            seq,
            round,
            domain,
            phase,
        );
        let ct = self
            .tx_cipher
            .encrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "MPC_AEAD_ENCRYPT_FAILED".to_string())?;
        nonce_bytes.zeroize();

        Ok(AeadRoundFrame {
            session_id: ByteArray::new(self.session_id),
            sender: self.local_id,
            receiver: self.peer_id,
            seq,
            round,
            domain,
            phase,
            ciphertext_and_tag: ByteBuf::from(ct),
        })
    }

    /// Seals an owned plaintext buffer in-place under `ChaCha20-Poly1305` without extra buffer copies.
    pub fn seal_round_frame_owned(
        &mut self,
        round: u64,
        domain: u8,
        phase: u8,
        mut buffer: Vec<u8>,
    ) -> Result<AeadRoundFrame, String> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or("MPC_AEAD_SEQ_OVERFLOW")?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.tx_iv_prefix);
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());

        let aad = AeadRoundFrame::aad_bytes(
            self.exec_epoch,
            &self.session_id,
            self.local_id,
            self.peer_id,
            seq,
            round,
            domain,
            phase,
        );
        buffer.reserve(16);
        self.tx_cipher
            .encrypt_in_place((&nonce_bytes).into(), &aad, &mut buffer)
            .map_err(|_| "MPC_AEAD_ENCRYPT_FAILED".to_string())?;
        nonce_bytes.zeroize();

        Ok(AeadRoundFrame {
            session_id: ByteArray::new(self.session_id),
            sender: self.local_id,
            receiver: self.peer_id,
            seq,
            round,
            domain,
            phase,
            ciphertext_and_tag: ByteBuf::from(buffer),
        })
    }

    /// Verifies sequence monotonicity, header AAD, and Poly1305 authentication tag, returning the
    /// zeroizing plaintext payload.
    pub fn open_round_frame(
        &mut self,
        expected_round: u64,
        expected_domain: u8,
        expected_phase: u8,
        frame: &AeadRoundFrame,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if *frame.session_id != self.session_id
            || frame.sender != self.peer_id
            || frame.receiver != self.local_id
            || frame.seq != self.rx_expected_seq
            || frame.round != expected_round
            || frame.domain != expected_domain
            || frame.phase != expected_phase
        {
            return Err("MPC_AEAD_FRAME_HEADER_OR_SEQ_MISMATCH".into());
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.rx_iv_prefix);
        nonce_bytes[4..12].copy_from_slice(&frame.seq.to_be_bytes());

        let aad = AeadRoundFrame::aad_bytes(
            self.exec_epoch,
            &self.session_id,
            frame.sender,
            frame.receiver,
            frame.seq,
            frame.round,
            frame.domain,
            frame.phase,
        );
        let pt = self
            .rx_cipher
            .decrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: &frame.ciphertext_and_tag,
                    aad: &aad,
                },
            )
            .map_err(|_| "MPC_AEAD_TAG_AUTHENTICATION_FAILED".to_string())?;
        nonce_bytes.zeroize();
        self.rx_expected_seq += 1;
        Ok(Zeroizing::new(pt))
    }

    /// Verifies and decrypts an owned [`AeadRoundFrame`] in-place without extra buffer copies.
    pub fn open_round_frame_owned(
        &mut self,
        expected_round: u64,
        expected_domain: u8,
        expected_phase: u8,
        frame: AeadRoundFrame,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if *frame.session_id != self.session_id
            || frame.sender != self.peer_id
            || frame.receiver != self.local_id
            || frame.seq != self.rx_expected_seq
            || frame.round != expected_round
            || frame.domain != expected_domain
            || frame.phase != expected_phase
        {
            return Err("MPC_AEAD_FRAME_HEADER_OR_SEQ_MISMATCH".into());
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.rx_iv_prefix);
        nonce_bytes[4..12].copy_from_slice(&frame.seq.to_be_bytes());

        let aad = AeadRoundFrame::aad_bytes(
            self.exec_epoch,
            &self.session_id,
            frame.sender,
            frame.receiver,
            frame.seq,
            frame.round,
            frame.domain,
            frame.phase,
        );
        let mut buf = frame.ciphertext_and_tag.into_vec();
        self.rx_cipher
            .decrypt_in_place((&nonce_bytes).into(), &aad, &mut buf)
            .map_err(|_| "MPC_AEAD_TAG_AUTHENTICATION_FAILED".to_string())?;
        nonce_bytes.zeroize();
        self.rx_expected_seq += 1;
        Ok(Zeroizing::new(buf))
    }
}

// ============================================================================
// Incremental Echo-Broadcast Transcript Hasher & Pre-`OpenWinner` Permit Gate
// ============================================================================

/// Incremental `SHA3-256` echo transcript accumulator updated on every 1-RTT broadcast round and
/// verified across all participants with a single `ML-DSA-65` permit right before `OpenWinner`.
#[derive(Clone, Debug)]
pub struct EchoTranscriptHasher {
    session_id: [u8; 32],
    participants: Vec<NodeId>,
    state_digest: [u8; 32],
    rounds_recorded: u64,
}

/// Single pre-`OpenWinner` signed echo permit (`1` `ML-DSA-65` signature per signer for the entire
/// online session, replacing hundreds of per-round broadcast signatures).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EchoPermitVote {
    #[cbor(key = 1)]
    pub session_id: ByteArray<32>,
    #[cbor(key = 2)]
    pub winning_slot: u8,
    #[cbor(key = 3)]
    pub transcript_digest: ByteArray<32>,
    #[cbor(key = 4)]
    pub signer: NodeId,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
}

impl EchoTranscriptHasher {
    pub fn new(chain_id: &str, session_id: [u8; 32], participants: &[NodeId]) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"QTN-MPC-ECHO-INIT-V3|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(session_id);
        h.update((participants.len() as u32).to_be_bytes());
        for &id in participants {
            h.update(id.to_be_bytes());
        }
        Self {
            session_id,
            participants: participants.to_vec(),
            state_digest: h.finalize().into(),
            rounds_recorded: 0,
        }
    }

    /// Absorbs a canonical ordered vector of broadcast payloads `(sender_id, payload_bytes)` for `round`.
    pub fn absorb_broadcast_round(&mut self, round: u64, domain: u8, ordered_msgs: &[(NodeId, &[u8])]) {
        let mut h = Sha3_256::new();
        h.update(b"QTN-MPC-ECHO-ROUND-V3|");
        h.update(self.state_digest);
        h.update(round.to_be_bytes());
        h.update([domain]);
        h.update((ordered_msgs.len() as u32).to_be_bytes());
        for &(sender, bytes) in ordered_msgs {
            h.update(sender.to_be_bytes());
            h.update((bytes.len() as u32).to_be_bytes());
            h.update(bytes);
        }
        self.state_digest = h.finalize().into();
        self.rounds_recorded += 1;
    }

    pub fn current_digest(&self) -> [u8; 32] {
        self.state_digest
    }

    pub fn rounds_recorded(&self) -> u64 {
        self.rounds_recorded
    }

    fn permit_message(session_id: &[u8; 32], winning_slot: u8, transcript_digest: &[u8; 32]) -> [u8; 65] {
        let mut m = [0u8; 65];
        m[0..32].copy_from_slice(session_id);
        m[32] = winning_slot;
        m[33..65].copy_from_slice(transcript_digest);
        m
    }

    /// Signs this participant's pre-`OpenWinner` echo transcript permit.
    pub fn sign_open_winner_permit(
        &self,
        winning_slot: u8,
        local: &MpcPeerPrivateIdentity,
    ) -> Result<EchoPermitVote, String> {
        let msg = Self::permit_message(&self.session_id, winning_slot, &self.state_digest);
        let sig = local.sign_context(ECHO_PERMIT_SIG_CTX, &msg)?;
        Ok(EchoPermitVote {
            session_id: ByteArray::new(self.session_id),
            winning_slot,
            transcript_digest: ByteArray::new(self.state_digest),
            signer: local.node_id,
            signature: ByteBuf::from(sig.to_vec()),
        })
    }

    /// Verifies that EVERY participant in the active signing set agrees on `(session_id, winning_slot,
    /// transcript_digest)` and provided a valid `ML-DSA-65` signature BEFORE `OpenWinner` may proceed.
    pub fn verify_echo_quorum_before_open(
        &self,
        winning_slot: u8,
        permits: &[EchoPermitVote],
        roster_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    ) -> Result<(), EchoDisputeTrigger> {
        if permits.len() != self.participants.len() {
            let got: Vec<NodeId> = permits.iter().map(|p| p.signer).collect();
            let silent: Vec<NodeId> = self
                .participants
                .iter()
                .copied()
                .filter(|id| !got.contains(id))
                .collect();
            return Err(EchoDisputeTrigger::SilentPeers { silent_nodes: silent });
        }
        let expected_msg = Self::permit_message(&self.session_id, winning_slot, &self.state_digest);
        for (&expected_id, vote) in self.participants.iter().zip(permits.iter()) {
            if vote.signer != expected_id || *vote.session_id != self.session_id {
                return Err(EchoDisputeTrigger::MalformedPermit { offender: vote.signer });
            }
            let Some(pk_bytes) = roster_pks.get(&expected_id) else {
                return Err(EchoDisputeTrigger::MalformedPermit { offender: expected_id });
            };
            let Ok(raw_sig) = <[u8; SIG_BYTES]>::try_from(vote.signature.as_slice()) else {
                return Err(EchoDisputeTrigger::InvalidSignature { offender: expected_id });
            };
            let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes) else {
                return Err(EchoDisputeTrigger::MalformedPermit { offender: expected_id });
            };
            let their_msg =
                Self::permit_message(&vote.session_id, vote.winning_slot, &vote.transcript_digest);
            if !pk.verify(&their_msg, &raw_sig, ECHO_PERMIT_SIG_CTX) {
                return Err(EchoDisputeTrigger::InvalidSignature { offender: expected_id });
            }
            if vote.winning_slot != winning_slot || *vote.transcript_digest != self.state_digest {
                return Err(EchoDisputeTrigger::TranscriptDivergence {
                    diverging_peer: expected_id,
                    local_digest: self.state_digest,
                    peer_digest: *vote.transcript_digest,
                });
            }
            let _ = expected_msg;
        }
        Ok(())
    }
}

/// Fault classification distinguishing non-slashable liveness timeouts from active Byzantine faults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EchoDisputeTrigger {
    /// Non-slashable liveness timeout -> retry with `ExcludeSilent` on `attempt + 1`.
    SilentPeers { silent_nodes: Vec<NodeId> },
    /// Active broadcast inconsistency -> escalate to On-Demand Signed Dispute Mode!
    TranscriptDivergence {
        diverging_peer: NodeId,
        local_digest: [u8; 32],
        peer_digest: [u8; 32],
    },
    /// Forged `ML-DSA-65` signature on permit.
    InvalidSignature { offender: NodeId },
    MalformedPermit { offender: NodeId },
}

// ============================================================================
// On-Demand Dispute Mode: Retroactive Signed Frame Equivocation Evidence
// ============================================================================

/// Retroactively `ML-DSA-65`-signed broadcast payload produced ONLY when a session enters Dispute Mode.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedDisputeBroadcastFrame {
    #[cbor(key = 1)]
    pub session_id: ByteArray<32>,
    #[cbor(key = 2)]
    pub round: u64,
    #[cbor(key = 3)]
    pub sender: NodeId,
    #[cbor(key = 4)]
    pub payload_sha3: ByteArray<32>,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
}

impl SignedDisputeBroadcastFrame {
    fn signing_bytes(session_id: &[u8; 32], round: u64, sender: NodeId, payload_sha3: &[u8; 32]) -> [u8; 76] {
        let mut out = [0u8; 76];
        out[0..32].copy_from_slice(session_id);
        out[32..40].copy_from_slice(&round.to_be_bytes());
        out[40..44].copy_from_slice(&sender.to_be_bytes());
        out[44..76].copy_from_slice(payload_sha3);
        out
    }

    pub fn sign(
        session_id: [u8; 32],
        round: u64,
        payload: &[u8],
        local: &MpcPeerPrivateIdentity,
    ) -> Result<Self, String> {
        let digest: [u8; 32] = Sha3_256::digest(payload).into();
        let msg = Self::signing_bytes(&session_id, round, local.node_id, &digest);
        let sig = local.sign_context(DISPUTE_FRAME_SIG_CTX, &msg)?;
        Ok(Self {
            session_id: ByteArray::new(session_id),
            round,
            sender: local.node_id,
            payload_sha3: ByteArray::new(digest),
            signature: ByteBuf::from(sig.to_vec()),
        })
    }

    pub fn verify(&self, sender_pk_bytes: &[u8; PK_BYTES]) -> bool {
        let Ok(raw_sig) = <[u8; SIG_BYTES]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*sender_pk_bytes) else {
            return false;
        };
        let msg = Self::signing_bytes(&self.session_id, self.round, self.sender, &self.payload_sha3);
        pk.verify(&msg, &raw_sig, DISPUTE_FRAME_SIG_CTX)
    }
}

/// Verifies on-chain equivocation evidence: returns `Some(offender_node_id)` iff `frame_a` and
/// `frame_b` are BOTH validly signed under `sender`'s `ML-DSA-65` public key for the exact same
/// `(session_id, round, sender)` yet commit to distinct `payload_sha3` digests.
pub fn verify_broadcast_equivocation_evidence(
    frame_a: &SignedDisputeBroadcastFrame,
    frame_b: &SignedDisputeBroadcastFrame,
    roster_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
) -> Option<NodeId> {
    if frame_a.sender != frame_b.sender
        || frame_a.session_id != frame_b.session_id
        || frame_a.round != frame_b.round
        || frame_a.payload_sha3 == frame_b.payload_sha3
    {
        return None;
    }
    let pk = roster_pks.get(&frame_a.sender)?;
    if frame_a.verify(pk) && frame_b.verify(pk) {
        Some(frame_a.sender)
    } else {
        None
    }
}

// ============================================================================
// `MpcTransport` Adapter Backed by Mutually Authenticated `MpcAeadLink` Streams
// ============================================================================

/// Multi-peer `MpcTransport` encrypting every inter-node packet with its pairwise
/// `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305` [`MpcAeadLink`] and incrementally recording
/// all broadcast rounds in an [`EchoTranscriptHasher`].
pub struct AeadChannelTransport {
    local_id: NodeId,
    roster: Vec<NodeId>,
    links: BTreeMap<NodeId, MpcAeadLink>,
    tx: BTreeMap<NodeId, std::sync::mpsc::Sender<AeadRoundFrame>>,
    rx: BTreeMap<NodeId, std::sync::mpsc::Receiver<AeadRoundFrame>>,
    self_loop: Option<crate::active::Packet>,
    echo_hasher: EchoTranscriptHasher,
    recv_timeout: std::time::Duration,
}

impl AeadChannelTransport {
    pub fn echo_hasher(&self) -> &EchoTranscriptHasher {
        &self.echo_hasher
    }
}

impl crate::active::MpcTransport for AeadChannelTransport {
    fn exchange(
        &mut self,
        out: Vec<crate::active::Packet>,
    ) -> Result<Vec<crate::active::Packet>, String> {
        if out.len() != self.roster.len() {
            return Err("AEAD_TRANSPORT_ROSTER_LEN_MISMATCH".into());
        }
        let mut expected_round = 0u64;
        let mut expected_domain = 0u8;
        let mut expected_phase = 0u8;
        let mut expected_prev = [0u8; 32];
        let mut expected_session = [0u8; 32];

        for pkt in out {
            expected_round = pkt.round;
            expected_domain = pkt.domain;
            expected_phase = pkt.phase;
            expected_prev = pkt.previous;
            expected_session = pkt.session;
            if pkt.receiver == self.local_id {
                self.self_loop = Some(pkt);
                continue;
            }
            let link = self
                .links
                .get_mut(&pkt.receiver)
                .ok_or("AEAD_TRANSPORT_UNKNOWN_PEER")?;
            let frame =
                link.seal_round_frame(pkt.round, pkt.domain, pkt.phase, &pkt.payload)?;
            self.tx
                .get(&pkt.receiver)
                .ok_or("AEAD_TRANSPORT_MISSING_TX")?
                .send(frame)
                .map_err(|_| format!("AEAD_PEER_DISCONNECTED:{}", pkt.receiver))?;
        }

        let mut incoming = Vec::with_capacity(self.roster.len());
        for &peer in &self.roster {
            if peer == self.local_id {
                if let Some(loopback) = self.self_loop.take() {
                    incoming.push(loopback);
                }
                continue;
            }
            let frame = self
                .rx
                .get(&peer)
                .ok_or("AEAD_TRANSPORT_MISSING_RX")?
                .recv_timeout(self.recv_timeout)
                .map_err(|_| format!("AEAD_PEER_SILENT_TIMEOUT:{peer}"))?;
            let link = self
                .links
                .get_mut(&peer)
                .ok_or("AEAD_TRANSPORT_UNEXPECTED_SENDER")?;
            let payload = link.open_round_frame(
                expected_round,
                expected_domain,
                expected_phase,
                &frame,
            )?;
            incoming.push(crate::active::Packet {
                sender: peer,
                receiver: self.local_id,
                session: expected_session,
                previous: expected_prev,
                round: expected_round,
                domain: expected_domain,
                phase: expected_phase,
                payload,
                signature: Vec::new(),
            });
        }
        if expected_phase == 0 {
            let refs: Vec<(NodeId, &[u8])> = incoming
                .iter()
                .map(|p| (p.sender, p.payload.as_slice()))
                .collect();
            self.echo_hasher
                .absorb_broadcast_round(expected_round, expected_domain, &refs);
        }
        Ok(incoming)
    }
}

/// Performs a full 1-RTT pairwise `ML-KEM-768` + `ML-DSA-65` handshake across `ids` and returns
/// ready-to-run [`AeadChannelTransport`] instances, public `ML-DSA-65` keys, and zeroizing secret
/// keys for local/multi-thread active MPC ceremonies and tests.
pub fn build_in_memory_aead_transports(
    chain_id: &str,
    exec_epoch: u64,
    session_id: [u8; 32],
    ids: &[NodeId],
) -> (
    Vec<AeadChannelTransport>,
    BTreeMap<NodeId, [u8; PK_BYTES]>,
    Vec<Zeroizing<[u8; MLDSA65_SK_BYTES]>>,
) {
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    let mut pks = BTreeMap::new();
    let mut sks = Vec::with_capacity(ids.len());

    for &id in ids {
        let mut dsa_seed = [0u8; 32];
        dsa_seed[0..4].copy_from_slice(&id.to_le_bytes());
        dsa_seed[4] = 0xA5;
        let mut kem_seed = [0u8; 64];
        kem_seed[0..4].copy_from_slice(&id.to_le_bytes());
        kem_seed[32..36].copy_from_slice(&id.to_be_bytes());
        kem_seed[5] = 0x5A;
        let ident = MpcPeerPrivateIdentity::from_seeds(id, &dsa_seed, &kem_seed);
        pks.insert(id, ident.auth_pk);
        sks.push(Zeroizing::new(*ident.auth_sk));
        pubs.insert(id, ident.public_identity());
        privs.insert(id, ident);
    }

    let mut hs_msgs: BTreeMap<(NodeId, NodeId), MpcAeadHandshakeMsg> = BTreeMap::new();
    let mut pendings: BTreeMap<(NodeId, NodeId), PendingHandshakeHalf> = BTreeMap::new();
    let mut pair_txs: BTreeMap<(NodeId, NodeId), std::sync::mpsc::Sender<AeadRoundFrame>> =
        BTreeMap::new();
    let mut pair_rxs: BTreeMap<(NodeId, NodeId), std::sync::mpsc::Receiver<AeadRoundFrame>> =
        BTreeMap::new();
    for &a in ids {
        for &b in ids {
            if a == b {
                continue;
            }
            let (msg, pend) =
                initiate_handshake_half(chain_id, exec_epoch, session_id, &privs[&a], &pubs[&b])
                    .expect("valid handshake init");
            hs_msgs.insert((a, b), msg);
            pendings.insert((a, b), pend);
            let (tx, rx) = std::sync::mpsc::channel();
            pair_txs.insert((a, b), tx);
            pair_rxs.insert((a, b), rx);
        }
    }

    let mut transports = Vec::with_capacity(ids.len());
    for &a in ids {
        let mut links = BTreeMap::new();
        let mut tx = BTreeMap::new();
        let mut rx = BTreeMap::new();
        for &b in ids {
            if a == b {
                continue;
            }
            let pend = pendings.remove(&(a, b)).unwrap();
            let incoming = &hs_msgs[&(b, a)];
            let link = finalize_handshake_half(pend, &privs[&a], &pubs[&b], incoming)
                .expect("valid handshake finalize");
            links.insert(b, link);
            tx.insert(b, pair_txs.remove(&(a, b)).unwrap());
            rx.insert(b, pair_rxs.remove(&(b, a)).unwrap());
        }
        transports.push(AeadChannelTransport {
            local_id: a,
            roster: ids.to_vec(),
            links,
            tx,
            rx,
            self_loop: None,
            echo_hasher: EchoTranscriptHasher::new(chain_id, session_id, ids),
            recv_timeout: std::time::Duration::from_secs(15),
        });
    }

    (transports, pks, sks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_mlkem768_mldsa65_aead_stream_echo_gate_and_equivocation_detection() {
        let id1 = MpcPeerPrivateIdentity::from_seeds(1, &[0x11; 32], &[0x21; 64]);
        let id2 = MpcPeerPrivateIdentity::from_seeds(2, &[0x12; 32], &[0x22; 64]);
        let pub1 = id1.public_identity();
        let pub2 = id2.public_identity();
        let session = [0x55; 32];

        // 1. 1-RTT mutual handshake.
        let (hs1, pend1) = initiate_handshake_half("qtn-dev", 3, session, &id1, &pub2).unwrap();
        let (hs2, pend2) = initiate_handshake_half("qtn-dev", 3, session, &id2, &pub1).unwrap();

        let mut link1 = finalize_handshake_half(pend1, &id1, &pub2, &hs2).unwrap();
        let mut link2 = finalize_handshake_half(pend2, &id2, &pub1, &hs1).unwrap();

        // 2. 1-RTT directional AEAD round frames + replay/tamper rejection.
        let f12 = link1.seal_round_frame(1, 3, 1, b"secret-share-1->2").unwrap();
        let f21 = link2.seal_round_frame(1, 3, 1, b"secret-share-2->1").unwrap();

        // Canonical CBOR roundtrip check (no `_hex` strings).
        let cbor_bytes = cbor2::to_canonical_vec(&f12).unwrap();
        let decoded: AeadRoundFrame = cbor2::from_slice(&cbor_bytes).unwrap();
        assert_eq!(decoded, f12);

        let pt12 = link2.open_round_frame(1, 3, 1, &decoded).unwrap();
        let pt21 = link1.open_round_frame(1, 3, 1, &f21).unwrap();
        assert_eq!(&pt12[..], b"secret-share-1->2");
        assert_eq!(&pt21[..], b"secret-share-2->1");

        // Replaying `f12` fails monotonic sequence check.
        assert!(link2.open_round_frame(1, 3, 1, &decoded).is_err());

        // 3. Echo-broadcast transcript agreement vs divergence vs silent peer isolation.
        let roster_pks = BTreeMap::from([(1, id1.auth_pk), (2, id2.auth_pk)]);
        let mut echo1 = EchoTranscriptHasher::new("qtn-dev", session, &[1, 2]);
        let mut echo2 = EchoTranscriptHasher::new("qtn-dev", session, &[1, 2]);
        echo1.absorb_broadcast_round(1, 3, &[(1, b"m1"), (2, b"m2")]);
        echo2.absorb_broadcast_round(1, 3, &[(1, b"m1"), (2, b"m2")]);

        let v1 = echo1.sign_open_winner_permit(0, &id1).unwrap();
        let v2 = echo2.sign_open_winner_permit(0, &id2).unwrap();
        echo1
            .verify_echo_quorum_before_open(0, &[v1.clone(), v2], &roster_pks)
            .unwrap();

        // Silent node 2 -> classified as `SilentPeers` (never slashed!).
        assert_eq!(
            echo1
                .verify_echo_quorum_before_open(0, &[v1.clone()], &roster_pks)
                .unwrap_err(),
            EchoDisputeTrigger::SilentPeers {
                silent_nodes: vec![2]
            }
        );

        // Byzantine equivocation by node 2 -> echo divergence + verifiable on-chain slash evidence!
        let mut echo2_bad = EchoTranscriptHasher::new("qtn-dev", session, &[1, 2]);
        echo2_bad.absorb_broadcast_round(1, 3, &[(1, b"m1"), (2, b"m2_EQUIVOCATED")]);
        let v2_bad = echo2_bad.sign_open_winner_permit(0, &id2).unwrap();
        assert!(matches!(
            echo1.verify_echo_quorum_before_open(0, &[v1, v2_bad], &roster_pks),
            Err(EchoDisputeTrigger::TranscriptDivergence {
                diverging_peer: 2,
                ..
            })
        ));

        let df_a = SignedDisputeBroadcastFrame::sign(session, 1, b"m2", &id2).unwrap();
        let df_b = SignedDisputeBroadcastFrame::sign(session, 1, b"m2_EQUIVOCATED", &id2).unwrap();
        assert_eq!(
            verify_broadcast_equivocation_evidence(&df_a, &df_b, &roster_pks),
            Some(2)
        );
        // Identical payloads are NOT equivocation.
        assert_eq!(
            verify_broadcast_equivocation_evidence(&df_a, &df_a, &roster_pks),
            None
        );
    }
}
