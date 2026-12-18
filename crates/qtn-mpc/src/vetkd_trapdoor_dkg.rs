//! Dealerless Module-MP12 Lattice Trapdoor DKG, `12 x 12` Schur-Complement Factor `[L_R]` MPC,
//! 1-Round Offline Perturbation Pool Generation, and Zero-Norm-Growth Cross-Epoch Resharing
//! (`QTN-REFACTOR-VETKD-V3` / Wave 3A `W3A.2`).
//!
//! ## Cryptographic & Architectural Guarantees
//! 1. **Zero Trusted Dealer & Zero Trapdoor Reconstruction**:
//!    - Samples `[R] ∈ U[-2, 2]^{12 x 30}` (`R_Q^{12 x 30}`, `Q = 2^30 - 2^18 + 1 = 1,073,479,681`)
//!      dealerlessly via random-square shared bits + 2-gate `U[-2, 2]` (`mod 5`) bit rejection.
//!    - Opens `MPK = (rho_A, B = G - A_0 [R] mod Q)` linearly from degree-`d` Shamir shares without
//!      ever reconstructing `R` on any participant.
//! 2. **Per-Epoch `12 x 12` Fixed-Point Schur-Complement Factor `[L_R]` MPC (Zero `f64`, Single Field `F_Q`)**:
//!    - Evaluates `[G_mat] = [R] * [R^*] mod Q` via dealerless degree-`d` Ring Beaver Triples,
//!      then computes the 4-term power-of-2 binomial square-root series
//!      `[S_q20] = 2^20 I_{12} - 64 [E_q13] - 16 [E_q13^2] - 8 [E_q13^3] - 5 [E_q13^4]`
//!      using information-theoretically uniform full-field masked truncation
//!      `C = (X_biased + R_full) mod Q` (`0` bits leaked!).
//! 3. **5-Exchange Offline Perturbation Syndrome Pool -> 1-Round Online Key Extraction (`V09`)**:
//!    - Offline ceremony (`run_offline_perturbation_pool_mpc`): samples quantized Irwin-Hall
//!      12-uniform-sum Gaussian approximations (`Q20` fixed-point), executes 1 private Shamir
//!      sub-share distribution + 1 degree-`d` Beaver multiplication exchange + 2 information-theoretically
//!      masked fixed-point truncations (`Q15` and `Q8`) + 1 public syndrome opening (`5` offline
//!      communication exchanges total; **online** identity-key extraction remains strictly `1` round!).
//!    - Opens only the public 6-polynomial syndrome `v_off = [A_0 | B] * (p_0, p_1) mod Q` (`5,760 B`),
//!      anchoring `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)}, P_vetkd_i^{(slot)}, v_off)` into each
//!      member's on-chain `Poseidon2KoalaBear` commitment.
//! 4. **Zero-Norm-Growth Dynamic `t-of-n -> t'-of-n'` Trapdoor Resharing (`NodeId > 20`)**:
//!    - Old quorum members transmit `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305` sealed
//!      degree-`(t_new - 1)` sub-shares of `R^{(i)}` to the incoming committee; incoming members
//!      combine `R_new^{(j)} = sum_{i in S_old} lam_i R_{i->j} mod Q`, verify `G - A_0 [R_new] == B`
//!      so `MPK = (rho_A, B)` is preserved 100% bit-for-bit with zero norm growth, and run a fresh
//!      `[L_R]` + offline perturbation pool ceremony for the new epoch.

use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, AeadRoundFrame, MpcAeadHandshakeMsg,
    MpcAeadLink, MpcPeerPrivateIdentity, MpcPeerPublicIdentity, MLKEM768_CT_BYTES,
};
use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768;
use fips203::traits::{Encaps, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Verifier};
use qtn_core::pq_vetkd::{
    add_mp12_fast, compute_mpk_digest, effective_sample_g_var_for_draws,
    expand_mp12_public_matrices, lagrange_mp12_at_zero, mul_fast_mp12, pack_poly_slice_mp12_30,
    sample_unit_gauss_cdt_q20_rng, signed_to_mp12, sub_mp12_fast, unpack_poly_vec_mp12_30,
    Mp12ReplicaPerturbationSlot, NttPolyMp12, PolyMp12, ReplicaSlotRuntime, ReplicaVetKdShare,
    VetKdIbeMasterPublicKeyV3, VetKdMemberPublicAnchorV3, MAX_VETKD_THRESHOLD, MP12_N, Q_MP12,
    VETKD_GADGET_DIGITS, VETKD_MPK_B_PACKED_BYTES, VETKD_SIGMA_PRE,
};
use qtn_core::ring::SIG_BYTES;
use qtn_core::shamir::{NodeId, PairwisePrfBook};
use qtn_zk::{
    compute_mp12_perturbation_commitment, compute_mp12_ternary_pad_commitment, inv_mp12,
    pack_pad_trit_polys_canonical, pow_mp12, VETKD_BIND_ROWS_MP12, VETKD_K_MP12, VETKD_K_TPK,
    VETKD_M0_MP12, VETKD_M1_MP12, VETKD_MP12_PERTURB_POLYS,
};
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, Sender};
use zeroize::{Zeroize, Zeroizing};

const DOMAIN_VETKD_DKG: u8 = 23;
const RESHARE_HANDOVER_SIG_CTX: &[u8] = b"qtn-vetkd-mp12-reshare-v3";
/// Maximum `u32` elements per MPC packet (`32,768 * 4 = 128 KiB < 256 KiB` `LocalMpcParticipant` cap).
const MAX_U32_PER_PACKET: usize = 32_768;

/// Abstract synchronous round-based MPC channel for Module-MP12 trapdoor ceremonies,
/// implemented for both mutually authenticated [`ScopedAeadChannelEndpoint`] links and Protocol 21
/// [`crate::active::LocalMpcParticipant`].
pub trait TrapdoorMpcChannel {
    fn local_id(&self) -> NodeId;
    fn member_ids(&self) -> &[NodeId];
    fn rng_mut(&mut self) -> &mut ChaCha20Rng;
    /// Point-to-point private round exchange (`out` ordered parallel to `member_ids()`),
    /// returning incoming payloads ordered parallel to `member_ids()`.
    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String>;
    /// Public echo-consistent broadcast round returning payloads ordered parallel to `member_ids()`.
    fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String>;
}

/// Isolated per-member AEAD channel endpoint executing over `ChaCha20-Poly1305` [`MpcAeadLink`]s
/// established via 1-RTT mutual `ML-KEM-768` + `ML-DSA-65` handshakes.
pub struct ScopedAeadChannelEndpoint {
    pub local_id: NodeId,
    pub member_ids: Vec<NodeId>,
    pub round: u64,
    pub transcript_hash: [u8; 32],
    links: BTreeMap<NodeId, MpcAeadLink>,
    txs: BTreeMap<NodeId, Sender<AeadRoundFrame>>,
    rxs: BTreeMap<NodeId, Receiver<AeadRoundFrame>>,
    rng: ChaCha20Rng,
}

impl Drop for ScopedAeadChannelEndpoint {
    fn drop(&mut self) {
        self.links.clear();
        self.transcript_hash.zeroize();
    }
}

impl TrapdoorMpcChannel for ScopedAeadChannelEndpoint {
    fn local_id(&self) -> NodeId {
        self.local_id
    }

    fn member_ids(&self) -> &[NodeId] {
        &self.member_ids
    }

    fn rng_mut(&mut self) -> &mut ChaCha20Rng {
        &mut self.rng
    }

    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        if out.len() != self.member_ids.len() {
            return Err("AEAD_EXCHANGE_OUT_LEN_MISMATCH".into());
        }
        self.round = self.round.checked_add(1).ok_or("AEAD_ROUND_OVERFLOW")?;
        let r = self.round;
        let mut self_msg = None;
        for (&peer, payload) in self.member_ids.iter().zip(out.into_iter()) {
            if peer == self.local_id {
                self_msg = Some(payload);
            } else {
                let link = self.links.get_mut(&peer).ok_or("MISSING_PEER_AEAD_LINK")?;
                let frame = link.seal_round_frame(r, DOMAIN_VETKD_DKG, phase, &payload)?;
                self.txs[&peer]
                    .send(frame)
                    .map_err(|_| format!("PEER_{peer}_CHANNEL_CLOSED"))?;
            }
        }
        let mut incoming = Vec::with_capacity(self.member_ids.len());
        for &peer in &self.member_ids {
            if peer == self.local_id {
                incoming.push(self_msg.take().unwrap());
            } else {
                let frame = self.rxs[&peer]
                    .recv()
                    .map_err(|_| format!("PEER_{peer}_RECV_CLOSED"))?;
                let link = self.links.get_mut(&peer).unwrap();
                let pt = link.open_round_frame(r, DOMAIN_VETKD_DKG, phase, &frame)?;
                incoming.push(pt);
            }
        }
        Ok(incoming)
    }

    fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let fanout = vec![Zeroizing::new(payload.to_vec()); self.member_ids.len()];
        let recv = self.exchange_private(phase, fanout)?;
        let rows: Vec<Vec<u8>> = recv.into_iter().map(|z| z.to_vec()).collect();

        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-MP12-ECHO-V3|");
        h.update(self.transcript_hash);
        h.update(self.round.to_be_bytes());
        h.update([phase]);
        for item in &rows {
            h.update((item.len() as u64).to_be_bytes());
            h.update(item);
        }
        let next_th: [u8; 32] = h.finalize().into();
        self.transcript_hash = next_th;
        Ok(rows)
    }
}

/// Establishes isolated [`ScopedAeadChannelEndpoint`] instances for all members via 1-RTT mutual
/// `ML-KEM-768` + `ML-DSA-65` handshakes (`aead_channel.rs`).
pub fn build_scoped_aead_endpoints<R: Rng>(
    chain_id: &str,
    exec_epoch: u64,
    session_id: [u8; 32],
    priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    rng: &mut R,
) -> Result<BTreeMap<NodeId, ScopedAeadChannelEndpoint>, String> {
    if priv_ids.len() < 3 {
        return Err("AEAD_TRAPDOOR_MESH_TOO_SMALL: need >= 3 members".into());
    }
    let member_ids: Vec<NodeId> = priv_ids.keys().copied().collect();
    if member_ids[0] == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    let pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = priv_ids
        .iter()
        .map(|(&id, p)| (id, p.public_identity()))
        .collect();

    let mut outgoing_hs: BTreeMap<(NodeId, NodeId), MpcAeadHandshakeMsg> = BTreeMap::new();
    let mut pendings: BTreeMap<(NodeId, NodeId), _> = BTreeMap::new();
    let mut txs_map: BTreeMap<NodeId, BTreeMap<NodeId, Sender<AeadRoundFrame>>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();
    let mut rxs_map: BTreeMap<NodeId, BTreeMap<NodeId, Receiver<AeadRoundFrame>>> =
        member_ids.iter().map(|&id| (id, BTreeMap::new())).collect();

    for &a in &member_ids {
        for &b in &member_ids {
            if a == b {
                continue;
            }
            let (msg, pending) = initiate_handshake_half(
                chain_id,
                exec_epoch,
                session_id,
                &priv_ids[&a],
                &pub_ids[&b],
            )?;
            outgoing_hs.insert((a, b), msg);
            pendings.insert((a, b), pending);
            let (tx, rx) = mpsc::channel();
            txs_map.get_mut(&a).unwrap().insert(b, tx);
            rxs_map.get_mut(&b).unwrap().insert(a, rx);
        }
    }

    let mut h0 = Sha3_256::new();
    h0.update(b"QTN-VETKD-MP12-DKG-START-V3|");
    h0.update((chain_id.len() as u32).to_be_bytes());
    h0.update(chain_id.as_bytes());
    h0.update(exec_epoch.to_be_bytes());
    h0.update(session_id);
    for &id in &member_ids {
        h0.update(id.to_be_bytes());
    }
    let init_transcript: [u8; 32] = h0.finalize().into();

    let mut out = BTreeMap::new();
    for &a in &member_ids {
        let mut links = BTreeMap::new();
        for &b in &member_ids {
            if a == b {
                continue;
            }
            let pending = pendings.remove(&(a, b)).unwrap();
            let incoming = &outgoing_hs[&(b, a)];
            let link = finalize_handshake_half(pending, &priv_ids[&a], &pub_ids[&b], incoming)?;
            links.insert(b, link);
        }
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        let endpoint = ScopedAeadChannelEndpoint {
            local_id: a,
            member_ids: member_ids.clone(),
            round: 0,
            transcript_hash: init_transcript,
            links,
            txs: txs_map.remove(&a).unwrap(),
            rxs: rxs_map.remove(&a).unwrap(),
            rng: ChaCha20Rng::from_seed(seed),
        };
        seed.zeroize();
        out.insert(a, endpoint);
    }
    Ok(out)
}

// ============================================================================
// `F_{Q_MP12}` Arithmetic, Tonelli-Shanks Square Root & Shamir Helpers
// ============================================================================

#[inline(always)]
fn eval_point_mp12(id: NodeId) -> Result<u32, String> {
    if id == 0 {
        return Err("INVALID_ZERO_NODE_ID".into());
    }
    let x = ((id as u64) % (Q_MP12 as u64)) as u32;
    if x == 0 {
        return Err(format!("NODE_ID_MOD_Q_ZERO: {id}"));
    }
    Ok(x)
}

fn lagrange_weights_at_mp12(basis: &[NodeId], target_x: u32) -> Result<Vec<u32>, String> {
    let xs: Vec<u32> = basis
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(xs.len());
    for i in 0..xs.len() {
        let mut num = 1u32;
        let mut den = 1u32;
        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            num = mul_fast_mp12(num, sub_mp12_fast(target_x, xs[j]));
            den = mul_fast_mp12(den, sub_mp12_fast(xs[i], xs[j]));
        }
        out.push(mul_fast_mp12(num, inv_mp12(den)));
    }
    Ok(out)
}

#[inline]
fn eval_poly_mp12(secret: u32, higher: &[u32], x: u32) -> u32 {
    let mut acc = 0u32;
    for &c in higher.iter().rev() {
        acc = add_mp12_fast(mul_fast_mp12(acc, x), c);
    }
    add_mp12_fast(mul_fast_mp12(acc, x), secret)
}

/// Tonelli-Shanks square root modulo `Q_MP12 = 2^30 - 2^18 + 1` (`Q - 1 = 2^18 * 4095`)
/// on public nonzero quadratic residues opened during random-square bit sampling.
fn sqrt_mod_mp12(a: u32) -> Option<u32> {
    if a == 0 || a >= Q_MP12 {
        return None;
    }
    if pow_mp12(a, ((Q_MP12 - 1) / 2) as u64) != 1 {
        return None;
    }
    let mut s = 18u32;
    let q_odd = 4095u64;
    let z_nonres = (2..Q_MP12).find(|&z| pow_mp12(z, ((Q_MP12 - 1) / 2) as u64) == Q_MP12 - 1)?;
    let mut c = pow_mp12(z_nonres, q_odd);
    let mut r = pow_mp12(a, (q_odd + 1) / 2);
    let mut t = pow_mp12(a, q_odd);
    while t != 1 {
        let mut tt = t;
        let mut i = 0u32;
        while tt != 1 && i < s {
            tt = mul_fast_mp12(tt, tt);
            i += 1;
        }
        if i == s {
            return None;
        }
        let b = pow_mp12(c, 1u64 << (s - i - 1));
        r = mul_fast_mp12(r, b);
        c = mul_fast_mp12(b, b);
        t = mul_fast_mp12(t, c);
        s = i;
    }
    Some(r.min(Q_MP12 - r))
}

fn encode_u32_slice(xs: &[u32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(xs.len() * 4));
    for &x in xs {
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

fn decode_u32_slice(bytes: &[u8], expected_len: usize) -> Result<Zeroizing<Vec<u32>>, String> {
    if bytes.len() != expected_len * 4 {
        return Err(format!(
            "INVALID_MP12_U32_FRAME_LEN: expected {} B, got {} B",
            expected_len * 4,
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(expected_len));
    for chunk in bytes.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap());
        if v >= Q_MP12 {
            return Err(format!("NON_CANONICAL_MP12_SHARE_SCALAR: {v} >= {Q_MP12}"));
        }
        out.push(v);
    }
    Ok(out)
}

// ============================================================================
// Single-Node Channel Engine (Drives Any `TrapdoorMpcChannel` Symmetrically!)
// ============================================================================

/// Opens degree-`deg` Shamir shares across all `n >= deg + 1` members with full Reed-Solomon
/// consistency verification on every redundant point `deg + 1 .. n`.
fn channel_open_degree_checked<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    my_shares: &[u32],
) -> Result<Vec<u32>, String> {
    let ids = ch.member_ids().to_vec();
    if ids.len() <= deg {
        return Err(format!(
            "INSUFFICIENT_MEMBERS_FOR_OPENING: n={} <= deg={deg}",
            ids.len()
        ));
    }
    let basis = &ids[..=deg];
    let w_zero = lagrange_weights_at_mp12(basis, 0)?;
    let mut w_checks = Vec::with_capacity(ids.len() - (deg + 1));
    for &chk_id in &ids[deg + 1..] {
        w_checks.push(lagrange_weights_at_mp12(basis, eval_point_mp12(chk_id)?)?);
    }

    let mut opened = Vec::with_capacity(my_shares.len());
    for chunk in my_shares.chunks(MAX_U32_PER_PACKET) {
        let enc = encode_u32_slice(chunk);
        let rows_raw = ch.broadcast_public(phase, &enc)?;
        let mut rows = Vec::with_capacity(ids.len());
        for raw in &rows_raw {
            rows.push(decode_u32_slice(raw, chunk.len())?);
        }
        for idx in 0..chunk.len() {
            for (chk_offset, w_chk) in w_checks.iter().enumerate() {
                let mut interp = 0u32;
                for b in 0..=deg {
                    interp = add_mp12_fast(interp, mul_fast_mp12(w_chk[b], rows[b][idx]));
                }
                let actual = rows[deg + 1 + chk_offset][idx];
                if interp != actual {
                    return Err(format!(
                        "INCONSISTENT_DEGREE_{deg}_SHAMIR_OPENING_AT_MEMBER_{}",
                        ids[deg + 1 + chk_offset]
                    ));
                }
            }
            let mut val0 = 0u32;
            for b in 0..=deg {
                val0 = add_mp12_fast(val0, mul_fast_mp12(w_zero[b], rows[b][idx]));
            }
            opened.push(val0);
        }
    }
    Ok(opened)
}

/// 2-round commit-and-reveal public coin toss over `TrapdoorMpcChannel`.
fn channel_coin_toss<C: TrapdoorMpcChannel>(ch: &mut C, label: &[u8]) -> Result<[u8; 32], String> {
    let ids = ch.member_ids().to_vec();
    let my_id = ch.local_id();
    let mut my_seed = Zeroizing::new([0u8; 32]);
    ch.rng_mut().fill(&mut *my_seed);

    let commit_of = |peer: NodeId, s: &[u8]| -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-MP12-COIN-COM-V3|");
        h.update(label);
        h.update(peer.to_be_bytes());
        h.update(s);
        h.finalize().into()
    };
    let my_com = commit_of(my_id, &*my_seed);
    let coms = ch.broadcast_public(1, &my_com)?;
    let revs = ch.broadcast_public(2, &*my_seed)?;
    my_seed.zeroize();
    if coms.len() != ids.len() || revs.len() != ids.len() {
        return Err("INCOMPLETE_VETKD_COIN_ROSTER".into());
    }

    let mut h_out = Sha3_256::new();
    h_out.update(b"QTN-VETKD-MP12-COIN-OUT-V3|");
    h_out.update(label);
    for ((&peer, com), rev) in ids.iter().zip(&coms).zip(&revs) {
        if com.len() != 32 || rev.len() != 32 {
            return Err("INVALID_COIN_COMMIT_OR_REVEAL_LEN".into());
        }
        if commit_of(peer, rev).as_slice() != com.as_slice() {
            return Err(format!("INVALID_COIN_OPENING_FROM_PEER_{peer}"));
        }
        h_out.update(peer.to_be_bytes());
        h_out.update(rev);
    }
    Ok(h_out.finalize().into())
}

/// Dealerless joint Shamir sharing of `count` uniformly random `F_{Q_MP12}` elements of degree `deg`
/// (sum of `f_priv + 1` independent dealers so no coalition of `<= f_priv` peers knows any secret).
fn channel_random_shares<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let ids = ch.member_ids().to_vec();
    let xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let mut acc = Zeroizing::new(vec![0u32; count]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);

    for chunk_start in (0..count).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for _ in 0..chunk_len {
                let s0 = ch.rng_mut().random_range(0..Q_MP12);
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(s0, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(phase, wire_out)?;
        for row_raw in incoming.iter().take(num_dealers) {
            let row = decode_u32_slice(row_raw, chunk_len)?;
            for j in 0..chunk_len {
                acc[chunk_start + j] = add_mp12_fast(acc[chunk_start + j], row[j]);
            }
        }
    }
    Ok(acc)
}

/// Dealerless joint Shamir sharing of `count` zero-at-0 random polynomials of degree `deg` (`P(0) == 0`)
/// used to mask active-security verification openings with zero secret leakage (`V08`).
fn channel_zero_shares<C: TrapdoorMpcChannel>(
    ch: &mut C,
    phase: u8,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let ids = ch.member_ids().to_vec();
    let xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == ch.local_id())
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let mut acc = Zeroizing::new(vec![0u32; count]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);

    for chunk_start in (0..count).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (count - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for _ in 0..chunk_len {
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(0, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(phase, wire_out)?;
        for row_raw in incoming.iter().take(num_dealers) {
            let row = decode_u32_slice(row_raw, chunk_len)?;
            for j in 0..chunk_len {
                acc[chunk_start + j] = add_mp12_fast(acc[chunk_start + j], row[j]);
            }
        }
    }
    Ok(acc)
}

/// Active-secure 6-lane Beaver triple verification (`V08`, `< 2^{-179}` soundness error, 0 leakage):
/// verifies `deg(a_low) <= f_low`, `deg(b_low) <= f_low`, `deg(c_deg) <= deg`, AND
/// `a_low[i](0) * b_low[i](0) == c_deg[i](0)` for all `i in 0..m`.
fn verify_beaver_triples_active<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_low: usize,
    a_low: &[u32],
    b_low: &[u32],
    c_deg: &[u32],
) -> Result<(), String> {
    const LANES: usize = 6;
    let m = a_low.len();
    let d_check = (2 * f_low).max(deg);
    if d_check >= ch.member_ids().len() {
        return Err("ROSTER_TOO_SMALL_FOR_ACTIVE_BEAVER_CHECK".into());
    }
    let m_ab = channel_random_shares(ch, 30, f_low, f_low, LANES)?;
    let m_c = channel_random_shares(ch, 31, deg, f_low, LANES)?;
    let z_zero = channel_zero_shares(ch, 32, d_check, f_low, LANES)?;

    let coin = channel_coin_toss(ch, b"BEAVER-ACTIVE-CHECK-V5")?;
    let mut ch_rng = ChaCha20Rng::from_seed(coin);

    let mut deg_ab = vec![0u32; LANES];
    let mut deg_c = vec![0u32; LANES];
    let mut w_zero = vec![0u32; LANES];
    for lane in 0..LANES {
        let mut ab_acc = m_ab[lane];
        let mut c_acc = m_c[lane];
        let mut w_acc = z_zero[lane];
        for i in 0..m {
            let r1 = ch_rng.random_range(1..Q_MP12);
            let r2 = ch_rng.random_range(1..Q_MP12);
            let r3 = ch_rng.random_range(1..Q_MP12);
            let rho = ch_rng.random_range(1..Q_MP12);
            ab_acc = add_mp12_fast(ab_acc, mul_fast_mp12(r1, a_low[i]));
            ab_acc = add_mp12_fast(ab_acc, mul_fast_mp12(r2, b_low[i]));
            c_acc = add_mp12_fast(c_acc, mul_fast_mp12(r3, c_deg[i]));
            let diff = sub_mp12_fast(mul_fast_mp12(a_low[i], b_low[i]), c_deg[i]);
            w_acc = add_mp12_fast(w_acc, mul_fast_mp12(rho, diff));
        }
        deg_ab[lane] = ab_acc;
        deg_c[lane] = c_acc;
        w_zero[lane] = w_acc;
    }

    let _ = channel_open_degree_checked(ch, 33, f_low, &deg_ab)?;
    let _ = channel_open_degree_checked(ch, 34, deg, &deg_c)?;
    let w_opened = channel_open_degree_checked(ch, 35, d_check, &w_zero)?;
    if w_opened.iter().any(|&v| v != 0) {
        return Err("ACTIVE_BEAVER_TRIPLE_PRODUCT_CHECK_FAILED".into());
    }
    Ok(())
}

/// Dealerless degree-`deg` scalar multiplication `[z]_deg = [x]_deg * [y]_deg mod Q_MP12`
/// via on-the-fly degree-`f_low` (`2 * f_low < n`) Damgård-Nielsen Beaver triples reshared to degree `deg`.
fn channel_mul_scalars_deg<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_share: &[u32],
    ys_share: &[u32],
) -> Result<Zeroizing<Vec<u32>>, String> {
    if xs_share.len() != ys_share.len() {
        return Err("MUL_SCALARS_LEN_MISMATCH".into());
    }
    let m = xs_share.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let ids = ch.member_ids().to_vec();
    let f_low = f_priv.min((ids.len() - 1) / 2);
    if 2 * f_low >= ids.len() {
        return Err("ROSTER_TOO_SMALL_FOR_BEAVER_TRIPLE_GENERATION".into());
    }

    let a_low = channel_random_shares(ch, 10, f_low, f_low, m)?;
    let b_low = channel_random_shares(ch, 11, f_low, f_low, m)?;

    let basis_len = 2 * f_low + 1;
    let basis_ids = &ids[..basis_len];
    let lam_basis = lagrange_weights_at_mp12(basis_ids, 0)?;
    let eval_xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids.iter().position(|&id| id == ch.local_id()).unwrap();

    let mut c_deg = Zeroizing::new(vec![0u32; m]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);
    for chunk_start in (0..m).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (m - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < basis_len {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for j in 0..chunk_len {
                let prod = mul_fast_mp12(a_low[chunk_start + j], b_low[chunk_start + j]);
                for c in higher.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in eval_xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(prod, &higher, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(13, wire_out)?;
        for (b_idx, &w) in lam_basis.iter().enumerate() {
            let row = decode_u32_slice(&incoming[b_idx], chunk_len)?;
            for j in 0..chunk_len {
                c_deg[chunk_start + j] =
                    add_mp12_fast(c_deg[chunk_start + j], mul_fast_mp12(w, row[j]));
            }
        }
    }

    // `V08`: Active-secure 6-lane Beaver triple verification BEFORE opening `(x - a, y - b)`!
    verify_beaver_triples_active(ch, deg, f_low, &a_low, &b_low, &c_deg)?;

    let mut de_shares = Zeroizing::new(Vec::with_capacity(2 * m));
    for i in 0..m {
        de_shares.push(sub_mp12_fast(xs_share[i], a_low[i]));
    }
    for i in 0..m {
        de_shares.push(sub_mp12_fast(ys_share[i], b_low[i]));
    }
    let de_open = channel_open_degree_checked(ch, 14, deg, &de_shares)?;
    let (d_pub, e_pub) = de_open.split_at(m);

    let mut out = Zeroizing::new(Vec::with_capacity(m));
    for i in 0..m {
        let t1 = add_mp12_fast(c_deg[i], mul_fast_mp12(d_pub[i], b_low[i]));
        let t2 = add_mp12_fast(
            mul_fast_mp12(e_pub[i], a_low[i]),
            mul_fast_mp12(d_pub[i], e_pub[i]),
        );
        out.push(add_mp12_fast(t1, t2));
    }
    Ok(out)
}

/// Dealerless random-square shared bit generator (`[b]_deg ∈ {0, 1}` in `F_{Q_MP12}`).
fn channel_random_bits<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let inv2 = (Q_MP12 + 1) / 2;
    let mut bits = Zeroizing::new(Vec::with_capacity(count));
    for _attempt in 0..8 {
        let need = count - bits.len();
        if need == 0 {
            break;
        }
        let batch = need + (need / 32) + 16;
        let r = channel_random_shares(ch, 15, deg, f_priv, batch)?;
        let sq = channel_mul_scalars_deg(ch, deg, f_priv, &r, &r)?;
        let opened_sq = channel_open_degree_checked(ch, 16, deg, &sq)?;
        for (&r_sh, &a_pub) in r.iter().zip(opened_sq.iter()) {
            if a_pub == 0 || bits.len() == count {
                continue;
            }
            let root = sqrt_mod_mp12(a_pub)
                .ok_or_else(|| "OPENED_SQUARE_NOT_QUADRATIC_RESIDUE".to_string())?;
            let inv_root = inv_mp12(root);
            let pm1 = mul_fast_mp12(r_sh, inv_root);
            bits.push(mul_fast_mp12(add_mp12_fast(pm1, 1), inv2));
        }
    }
    if bits.len() != count {
        return Err("RANDOM_SQUARE_BIT_BUDGET_EXHAUSTED".into());
    }
    Ok(bits)
}

/// Dealerless exact uniform `U[-2, 2]` (`mod 5`) sampler in `F_{Q_MP12}` (`2` Beaver gates per candidate,
/// `62.5%` acceptance rate, zero dealer knows any accepted sample!).
fn channel_sample_uniform_eta2<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    count: usize,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    for _round in 0..10 {
        let rem = count - out.len();
        if rem == 0 {
            break;
        }
        let cand = (rem * 7) / 4 + 64;
        let bits = channel_random_bits(ch, deg, f_priv, 3 * cand)?;
        let mut b0 = Zeroizing::new(Vec::with_capacity(cand));
        let mut b1 = Zeroizing::new(Vec::with_capacity(cand));
        let mut b2 = Zeroizing::new(Vec::with_capacity(cand));
        for tri in bits.chunks_exact(3) {
            b0.push(tri[0]);
            b1.push(tri[1]);
            b2.push(tri[2]);
        }
        let b0_and_b1 = channel_mul_scalars_deg(ch, deg, f_priv, &b0, &b1)?;
        let mut or_01 = Zeroizing::new(Vec::with_capacity(cand));
        for i in 0..cand {
            or_01.push(sub_mp12_fast(add_mp12_fast(b0[i], b1[i]), b0_and_b1[i]));
        }
        let invalid = channel_mul_scalars_deg(ch, deg, f_priv, &b2, &or_01)?;
        let flags = channel_open_degree_checked(ch, 17, deg, &invalid)?;
        for i in 0..cand {
            if flags[i] > 1 {
                return Err("INVALID_U_ETA2_REJECTION_FLAG".into());
            }
            if flags[i] == 0 && out.len() < count {
                let v = add_mp12_fast(
                    b0[i],
                    add_mp12_fast(mul_fast_mp12(2, b1[i]), mul_fast_mp12(4, b2[i])),
                );
                out.push(sub_mp12_fast(v, 2));
            }
        }
    }
    if out.len() != count {
        return Err("U_ETA2_SAMPLING_BUDGET_EXHAUSTED".into());
    }
    Ok(out)
}

/// Zero-leakage full-field masked fixed-point truncation `[round(x / 2^shift_k)]_deg` for signed
/// shared integers `|x| < 2^27` in `F_{Q_MP12}` (`C = (x + 2^27 + R_full) mod Q_MP12`).
fn channel_trunc_signed_zero_leakage<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    xs_signed_mod_q: &[u32],
    shift_k: u32,
) -> Result<Zeroizing<Vec<u32>>, String> {
    let m = xs_signed_mod_q.len();
    if m == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let mut accepted_bits: Vec<[u32; 30]> = Vec::with_capacity(m);
    for _attempt in 0..4 {
        let need = m - accepted_bits.len();
        if need == 0 {
            break;
        }
        let cand = need + (need / 256) + 16;
        let raw_bits = channel_random_bits(ch, deg, f_priv, 30 * cand)?;
        let mut cur: Vec<Vec<u32>> = (0..12)
            .map(|b| (0..cand).map(|i| raw_bits[30 * i + 18 + b]).collect())
            .collect();
        while cur.len() > 1 {
            let pairs = cur.len() / 2;
            let mut lhs = Vec::with_capacity(pairs * cand);
            let mut rhs = Vec::with_capacity(pairs * cand);
            for p in 0..pairs {
                lhs.extend_from_slice(&cur[2 * p]);
                rhs.extend_from_slice(&cur[2 * p + 1]);
            }
            let prod = channel_mul_scalars_deg(ch, deg, f_priv, &lhs, &rhs)?;
            let mut next: Vec<Vec<u32>> = prod.chunks_exact(cand).map(|s| s.to_vec()).collect();
            if cur.len() % 2 == 1 {
                next.push(cur.pop().unwrap());
            }
            cur = next;
        }
        let top12_flags = channel_open_degree_checked(ch, 18, deg, &cur[0])?;
        for (i, &flag) in top12_flags.iter().enumerate() {
            if flag > 1 {
                return Err("INVALID_TOP12_MASK_FLAG".into());
            }
            if flag == 0 && accepted_bits.len() < m {
                let arr: [u32; 30] = raw_bits[30 * i..30 * (i + 1)].try_into().unwrap();
                accepted_bits.push(arr);
            }
        }
    }
    if accepted_bits.len() != m {
        return Err("TRUNC_MASK_SAMPLING_EXHAUSTED".into());
    }

    let bias: u32 = 1u32 << 28;
    let bias_shifted: u32 = 1u32 << (28 - shift_k);
    let mut r_hi_vec = Zeroizing::new(Vec::with_capacity(m));
    let mut masked_vec = Zeroizing::new(Vec::with_capacity(m));
    for b in &accepted_bits {
        let mut r_full = 0u32;
        let mut r_hi = 0u32;
        for (bit_idx, &bit_sh) in b.iter().enumerate() {
            let p2 = 1u32 << bit_idx;
            r_full = add_mp12_fast(r_full, mul_fast_mp12(p2, bit_sh));
            if bit_idx >= shift_k as usize {
                let p2_hi = 1u32 << (bit_idx - shift_k as usize);
                r_hi = add_mp12_fast(r_hi, mul_fast_mp12(p2_hi, bit_sh));
            }
        }
        r_hi_vec.push(r_hi);
        masked_vec.push(r_full);
    }
    for i in 0..m {
        let xb = add_mp12_fast(xs_signed_mod_q[i], bias);
        masked_vec[i] = add_mp12_fast(xb, masked_vec[i]);
    }
    let c_pub = channel_open_degree_checked(ch, 19, deg, &masked_vec)?;

    // Log-depth suffix-equality product tree for `[w_i] = [C_i < R_full_i]`:
    let mut suf: Vec<Vec<u32>> = (0..30)
        .map(|j| {
            (0..m)
                .map(|i| {
                    if j == 29 {
                        1u32
                    } else {
                        let cj = (c_pub[i] >> (j + 1)) & 1;
                        let bj = accepted_bits[i][j + 1];
                        if cj == 1 {
                            bj
                        } else {
                            sub_mp12_fast(1, bj)
                        }
                    }
                })
                .collect()
        })
        .collect();

    let mut stride = 1usize;
    while stride < 30 {
        let mut lhs = Vec::new();
        let mut rhs = Vec::new();
        let mut targets = Vec::new();
        for j in 0..30 {
            if j + stride < 29 {
                targets.push(j);
                lhs.extend_from_slice(&suf[j]);
                rhs.extend_from_slice(&suf[j + stride]);
            }
        }
        if !targets.is_empty() {
            let prods = channel_mul_scalars_deg(ch, deg, f_priv, &lhs, &rhs)?;
            for (t_idx, &j) in targets.iter().enumerate() {
                suf[j].copy_from_slice(&prods[t_idx * m..(t_idx + 1) * m]);
            }
        }
        stride <<= 1;
    }

    let mut lt_lhs = Vec::new();
    let mut lt_rhs = Vec::new();
    let mut lt_owner = Vec::new();
    for i in 0..m {
        for (j, suf_j) in suf.iter().enumerate() {
            if ((c_pub[i] >> j) & 1) == 0 {
                lt_lhs.push(accepted_bits[i][j]);
                lt_rhs.push(suf_j[i]);
                lt_owner.push(i);
            }
        }
    }
    let lt_terms = channel_mul_scalars_deg(ch, deg, f_priv, &lt_lhs, &lt_rhs)?;
    let mut w_bits = Zeroizing::new(vec![0u32; m]);
    for (&owner, &term) in lt_owner.iter().zip(lt_terms.iter()) {
        w_bits[owner] = add_mp12_fast(w_bits[owner], term);
    }
    for arr in accepted_bits.iter_mut() {
        arr.zeroize();
    }

    let q_hi = Q_MP12 >> shift_k;
    let mut out = Zeroizing::new(Vec::with_capacity(m));
    for i in 0..m {
        let c_hi = c_pub[i] >> shift_k;
        let pos = add_mp12_fast(c_hi, mul_fast_mp12(w_bits[i], q_hi));
        let neg = add_mp12_fast(r_hi_vec[i], bias_shifted);
        out.push(sub_mp12_fast(pos, neg));
    }
    Ok(out)
}

/// Multiplies two `12 x 12` shared Hermitian `R_{Q_MP12}` polynomial matrices `[A] * [B]`
/// for the `78` upper-triangle entries (`i <= j`) in **1 batched NTT Beaver round**!
fn channel_mul_12x12_hermitian_upper<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    a_mat: &[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
    b_mat: &[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
) -> Result<Zeroizing<Vec<u32>>, String> {
    let mut a_ntt = vec![[0u32; MP12_N]; VETKD_M0_MP12 * VETKD_M0_MP12];
    let mut b_ntt = vec![[0u32; MP12_N]; VETKD_M0_MP12 * VETKD_M0_MP12];
    for i in 0..VETKD_M0_MP12 {
        for j in 0..VETKD_M0_MP12 {
            a_ntt[i * VETKD_M0_MP12 + j] = PolyMp12(a_mat[i][j]).ntt().0;
            b_ntt[i * VETKD_M0_MP12 + j] = PolyMp12(b_mat[i][j]).ntt().0;
        }
    }
    let upper_pairs = (VETKD_M0_MP12 * (VETKD_M0_MP12 + 1)) / 2; // 78
    let triples = upper_pairs * VETKD_M0_MP12;
    let mut lhs = Zeroizing::new(Vec::with_capacity(triples * MP12_N));
    let mut rhs = Zeroizing::new(Vec::with_capacity(triples * MP12_N));
    for i in 0..VETKD_M0_MP12 {
        for j in i..VETKD_M0_MP12 {
            for k in 0..VETKD_M0_MP12 {
                lhs.extend_from_slice(&a_ntt[i * VETKD_M0_MP12 + k]);
                rhs.extend_from_slice(&b_ntt[k * VETKD_M0_MP12 + j]);
            }
        }
    }
    let prods = channel_mul_scalars_deg(ch, deg, f_priv, &lhs, &rhs)?;
    a_ntt.zeroize();
    b_ntt.zeroize();

    let mut out = Zeroizing::new(Vec::with_capacity(upper_pairs * MP12_N));
    let mut idx = 0usize;
    for _pair in 0..upper_pairs {
        let mut sum_ntt = [0u32; MP12_N];
        for _k in 0..VETKD_M0_MP12 {
            let slice = &prods[idx * MP12_N..(idx + 1) * MP12_N];
            for s in 0..MP12_N {
                sum_ntt[s] = add_mp12_fast(sum_ntt[s], slice[s]);
            }
            idx += 1;
        }
        out.extend_from_slice(&NttPolyMp12(sum_ntt).inv_ntt().0);
    }
    Ok(out)
}

fn unflatten_12x12_hermitian_upper(
    upper_flat: &[u32],
) -> Box<[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> {
    let mut out: Box<[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]> =
        vec![[[0u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    let mut u_idx = 0usize;
    for i in 0..VETKD_M0_MP12 {
        for j in i..VETKD_M0_MP12 {
            let arr: [u32; MP12_N] = upper_flat[u_idx * MP12_N..(u_idx + 1) * MP12_N]
                .try_into()
                .unwrap();
            out[i][j] = arr;
            if i != j {
                out[j][i] = PolyMp12(arr).conjugate().0;
            }
            u_idx += 1;
        }
    }
    out
}

/// Computes the distributed Q2 fixed-point `12 x 12` Schur-complement factor `[L_{R, q2}]`
/// (`[L_R * 4]_deg`) over `F_{Q_MP12}` from degree-`deg` shares `[R]_deg` without ever opening `R` or `L_R`!
pub fn run_schur_factor_lr_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    deg: usize,
    f_priv: usize,
    r_share: &[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
) -> Result<Box<[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12]>, String> {
    let mut r_ntt: Vec<[[u32; MP12_N]; VETKD_M1_MP12]> =
        vec![[[0u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12];
    let mut r_conj_ntt: Vec<[[u32; MP12_N]; VETKD_M1_MP12]> =
        vec![[[0u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12];
    for i in 0..VETKD_M0_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let p = PolyMp12(r_share[i][col]);
            r_ntt[i][col] = p.ntt().0;
            r_conj_ntt[i][col] = p.conjugate().ntt().0;
        }
    }

    let upper_pairs = (VETKD_M0_MP12 * (VETKD_M0_MP12 + 1)) / 2; // 78
    let mut g_lhs = Zeroizing::new(Vec::with_capacity(upper_pairs * VETKD_M1_MP12 * MP12_N));
    let mut g_rhs = Zeroizing::new(Vec::with_capacity(upper_pairs * VETKD_M1_MP12 * MP12_N));
    for i in 0..VETKD_M0_MP12 {
        for j in i..VETKD_M0_MP12 {
            for col in 0..VETKD_M1_MP12 {
                g_lhs.extend_from_slice(&r_ntt[i][col]);
                g_rhs.extend_from_slice(&r_conj_ntt[j][col]);
            }
        }
    }
    let g_prods = channel_mul_scalars_deg(ch, deg, f_priv, &g_lhs, &g_rhs)?;
    r_ntt.zeroize();
    r_conj_ntt.zeroize();

    // `R2-VK-01`: Single oblivious `SampleG` draw (`sample_g_draws = 1`, `VETKD_SIGMA_G = 150`).
    let sg_sq = effective_sample_g_var_for_draws(1);
    let spre_sq: u128 = (VETKD_SIGMA_PRE as u128) * (VETKD_SIGMA_PRE as u128);
    let den = spre_sq - sg_sq;
    let gamma_q27 = (((sg_sq << 27) + den / 2) / den) as u32;

    let mut scaled_g_upper = Zeroizing::new(Vec::with_capacity(upper_pairs * MP12_N));
    let mut p_idx = 0usize;
    for _pair in 0..upper_pairs {
        let mut sum_ntt = [0u32; MP12_N];
        for _col in 0..VETKD_M1_MP12 {
            let sl = &g_prods[p_idx * MP12_N..(p_idx + 1) * MP12_N];
            for s in 0..MP12_N {
                sum_ntt[s] = add_mp12_fast(sum_ntt[s], sl[s]);
            }
            p_idx += 1;
        }
        let poly = NttPolyMp12(sum_ntt).inv_ntt();
        for &c in &poly.0 {
            scaled_g_upper.push(mul_fast_mp12(gamma_q27, c));
        }
    }
    let e_upper_q13 = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &scaled_g_upper, 14)?;
    let e1_q13 = unflatten_12x12_hermitian_upper(&e_upper_q13);

    // 8-term binomial series `(I - E)^{1/2} = I - \sum_{k=1}^8 c_k E^k` in Q21 (`VK-11`):
    const C_Q8: [u32; 8] = [128, 32, 16, 10, 7, 5, 4, 3];
    let mut cur_q13 = e1_q13.clone();
    let mut pow_terms = Vec::with_capacity(8);
    pow_terms.push(cur_q13.clone());
    for _deg_idx in 1..8 {
        let raw_upper = channel_mul_12x12_hermitian_upper(ch, deg, f_priv, &cur_q13, &e1_q13)?;
        let next_upper = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &raw_upper, 13)?;
        cur_q13 = unflatten_12x12_hermitian_upper(&next_upper);
        pow_terms.push(cur_q13.clone());
    }

    let mut s_q21_upper = Zeroizing::new(Vec::with_capacity(upper_pairs * MP12_N));
    for i in 0..VETKD_M0_MP12 {
        for j in i..VETKD_M0_MP12 {
            for m in 0..MP12_N {
                let id_term = if i == j && m == 0 { 1u32 << 21 } else { 0u32 };
                let mut sub_acc = 0u32;
                for (k_idx, &c_num) in C_Q8.iter().enumerate() {
                    sub_acc = add_mp12_fast(sub_acc, mul_fast_mp12(c_num, pow_terms[k_idx][i][j][m]));
                }
                s_q21_upper.push(sub_mp12_fast(id_term, sub_acc));
            }
        }
    }
    let s_q10_upper = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &s_q21_upper, 11)?;
    let mut lr_q10_upper = Zeroizing::new(Vec::with_capacity(s_q10_upper.len()));
    for &v in s_q10_upper.iter() {
        lr_q10_upper.push(mul_fast_mp12(VETKD_SIGMA_PRE as u32, v));
    }
    let lr_q2_upper = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &lr_q10_upper, 8)?;
    Ok(unflatten_12x12_hermitian_upper(&lr_q2_upper))
}

#[inline]
const fn isqrt_u128(x: u128) -> u128 {
    if x == 0 {
        return 0;
    }
    let mut r = 1u128 << ((128 - x.leading_zeros()).div_ceil(2));
    loop {
        let nr = (r + x / r) >> 1;
        if nr >= r {
            return r;
        }
        r = nr;
    }
}

/// Generates `pool_slots` offline perturbation syndrome slots starting at `slot_id = 0`
/// using `([R]_deg, [L_{R, q2}]_deg)` without opening `(p_0, p_1)` (`R2-VK-01`).
#[allow(clippy::too_many_arguments)]
pub fn run_offline_perturbation_pool_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    deg: usize,
    f_priv: usize,
    pool_slots: usize,
    a0_ntt: &[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12],
    b_ntt: &[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12],
    r_share: &[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q2_share: &[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
) -> Result<(BTreeMap<u64, Mp12ReplicaPerturbationSlot>, BTreeMap<u64, ByteBuf>), String> {
    run_offline_perturbation_pool_mpc_from_slot(
        ch,
        epoch,
        deg,
        f_priv,
        0,
        pool_slots,
        a0_ntt,
        b_ntt,
        r_share,
        lr_q2_share,
    )
}

/// Production (non-dev) online MPC replenishment for an active epoch's perturbation pool (`R2-VK-03`, `V04`):
/// appends `add_slots` fresh slots starting at `start_slot_id` without reconstructing `R` or `(p_0, p_1)`.
#[allow(clippy::too_many_arguments)]
pub fn run_offline_perturbation_pool_replenish_mpc<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    start_slot_id: u64,
    add_slots: usize,
    mpk: &VetKdIbeMasterPublicKeyV3,
    r_share: &[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q2_share: &qtn_core::pq_vetkd::SchurShare,
) -> Result<
    (
        BTreeMap<u64, Mp12ReplicaPerturbationSlot>,
        BTreeMap<u64, ByteBuf>,
    ),
    String,
> {
    let n = ch.member_ids().len();
    if threshold < 2 || threshold > n {
        return Err(format!(
            "INVALID_VETKD_REPLENISH_THRESHOLD: {threshold} of {n}"
        ));
    }
    if add_slots == 0
        || start_slot_id
            .checked_add(add_slots as u64)
            .is_none_or(|end| end > qtn_core::threshold::MASTER_LIMIT)
        || mpk.threshold != threshold
        || mpk.num_parties != n
    {
        return Err("invalid replenishment range or committee".into());
    }
    let deg = threshold - 1;
    let f_priv = (n - threshold).min((n - 1) / 2);
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let b_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let mut b_ntt = vec![[NttPolyMp12::ZERO; VETKD_M1_MP12]; VETKD_K_MP12];
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            b_ntt[r][c] = b_polys[r * VETKD_M1_MP12 + c].ntt();
        }
    }
    let b_ntt_arr: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12]> =
        b_ntt.into_boxed_slice().try_into().unwrap();
    run_offline_perturbation_pool_mpc_from_slot(
        ch,
        epoch,
        deg,
        f_priv,
        start_slot_id,
        add_slots,
        &pub_mats.a0_ntt,
        &b_ntt_arr,
        r_share,
        lr_q2_share,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_offline_perturbation_pool_mpc_from_slot<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    deg: usize,
    f_priv: usize,
    start_slot_id: u64,
    pool_slots: usize,
    a0_ntt: &[[NttPolyMp12; VETKD_M0_MP12]; VETKD_K_MP12],
    b_ntt: &[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12],
    r_share: &[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12],
    lr_q2_share: &[[[u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12],
) -> Result<(BTreeMap<u64, Mp12ReplicaPerturbationSlot>, BTreeMap<u64, ByteBuf>), String> {
    let my_id = ch.local_id();
    let ids = ch.member_ids().to_vec();
    let eval_xs: Vec<u32> = ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let my_pos = ids
        .iter()
        .position(|&id| id == my_id)
        .ok_or("LOCAL_ID_NOT_IN_ROSTER")?;
    let num_dealers = (f_priv + 1).min(ids.len());
    let num_slots = pool_slots.max(1);

    // `R2-VK-01`: Single oblivious `SampleG` draw (`sample_g_draws = 1`, `VETKD_SIGMA_G = 150`).
    // `b_slot` and `v_off_share_packed` use degree `f_sample_g = (threshold - 1) / 2` so any `t`-signer
    // quorum runs active-secure oblivious `SampleG` with full degree-`f_sample_g` RS verification!
    let threshold = deg + 1;
    let f_sample_g = (threshold - 1) / 2;
    let sg_sq: u128 = effective_sample_g_var_for_draws(1);
    let spre_sq: u128 = (VETKD_SIGMA_PRE as u128) * (VETKD_SIGMA_PRE as u128);
    let var_p1: u128 = spre_sq - sg_sq;
    let alpha_q21 = (((sg_sq << 21) + var_p1 / 2) / var_p1) as u32;
    let sigma_p1_q20_dealer = isqrt_u128((var_p1 << 40) / (num_dealers as u128)) as i128;
    // `xi_0` in Q4 (`sigma = 16`, `var = 256`) so `lr_q2 * xi_0` is Q6 (`sigma = 9.6M << 2^28`)!
    let sigma_xi0_q20_dealer = isqrt_u128((256u128 << 40) / (num_dealers as u128)) as i128;

    // Deal `(p_1, xi_0)` at degree `deg` and `b_slot` at degree `f_sample_g` across `num_dealers >= f + 1`:
    let gauss_polys_per_slot = VETKD_M1_MP12 + VETKD_M0_MP12;
    let per_slot_len = (gauss_polys_per_slot + VETKD_M1_MP12) * MP12_N;
    let total_scalars = num_slots * per_slot_len;
    let mut dealt_acc = Zeroizing::new(vec![0u32; total_scalars]);
    let mut higher = Zeroizing::new(vec![0u32; deg]);
    let mut higher_b = Zeroizing::new(vec![0u32; f_sample_g]);

    for chunk_start in (0..total_scalars).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (total_scalars - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos < num_dealers {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for off in 0..chunk_len {
                let global_idx = chunk_start + off;
                let in_slot = global_idx % per_slot_len;
                if in_slot < gauss_polys_per_slot * MP12_N {
                    let s0 = if in_slot < VETKD_M1_MP12 * MP12_N {
                        let xi_q20 = sample_unit_gauss_cdt_q20_rng(ch.rng_mut()) as i128;
                        signed_to_mp12(((xi_q20 * sigma_p1_q20_dealer + (1i128 << 39)) >> 40) as i64)
                    } else {
                        let xi_q20 = sample_unit_gauss_cdt_q20_rng(ch.rng_mut()) as i128;
                        signed_to_mp12(((xi_q20 * sigma_xi0_q20_dealer + (1i128 << 39)) >> 40) as i64)
                    };
                    for c in higher.iter_mut() {
                        *c = ch.rng_mut().random_range(0..Q_MP12);
                    }
                    for (r_idx, &x) in eval_xs.iter().enumerate() {
                        out_vecs[r_idx].push(eval_poly_mp12(s0, &higher, x));
                    }
                } else {
                    let s0 = ch.rng_mut().random_range(0..Q_MP12);
                    for c in higher_b.iter_mut() {
                        *c = ch.rng_mut().random_range(0..Q_MP12);
                    }
                    for (r_idx, &x) in eval_xs.iter().enumerate() {
                        out_vecs[r_idx].push(eval_poly_mp12(s0, &higher_b, x));
                    }
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(20, wire_out)?;
        for row_raw in incoming.iter().take(num_dealers) {
            let row = decode_u32_slice(row_raw, chunk_len)?;
            for j in 0..chunk_len {
                dealt_acc[chunk_start + j] = add_mp12_fast(dealt_acc[chunk_start + j], row[j]);
            }
        }
    }

    let mut r_ntt = vec![[[0u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12];
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_ntt[l][n] = PolyMp12(r_share[l][n]).ntt().0;
        }
    }
    let mut lr_ntt = vec![[[0u32; MP12_N]; VETKD_M0_MP12]; VETKD_M0_MP12];
    for l in 0..VETKD_M0_MP12 {
        for k in 0..VETKD_M0_MP12 {
            lr_ntt[l][k] = PolyMp12(lr_q2_share[l][k]).ntt().0;
        }
    }

    // Batch `[R * p_1]`, `[L_R * xi_0]`, AND `[R * b_slot]` in ONE single `channel_mul_scalars_deg` round (`VK-01`):
    let prods_per_slot = VETKD_M0_MP12 * (VETKD_M1_MP12 + VETKD_M0_MP12 + VETKD_M1_MP12);
    let mut mul_lhs = Zeroizing::new(Vec::with_capacity(num_slots * prods_per_slot * MP12_N));
    let mut mul_rhs = Zeroizing::new(Vec::with_capacity(num_slots * prods_per_slot * MP12_N));
    let mut p1_all: Vec<Vec<[u32; MP12_N]>> = Vec::with_capacity(num_slots);
    let mut b_mask_all: Vec<Box<[[u32; MP12_N]; VETKD_M1_MP12]>> = Vec::with_capacity(num_slots);

    for s_idx in 0..num_slots {
        let base = s_idx * per_slot_len;
        let mut p1_slot = Vec::with_capacity(VETKD_M1_MP12);
        let mut p1_ntt = Vec::with_capacity(VETKD_M1_MP12);
        for n in 0..VETKD_M1_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[base + n * MP12_N..base + (n + 1) * MP12_N]
                .try_into()
                .unwrap();
            p1_slot.push(arr);
            p1_ntt.push(PolyMp12(arr).ntt().0);
        }
        let xi_base = base + VETKD_M1_MP12 * MP12_N;
        let mut xi_ntt = Vec::with_capacity(VETKD_M0_MP12);
        for k in 0..VETKD_M0_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[xi_base + k * MP12_N..xi_base + (k + 1) * MP12_N]
                .try_into()
                .unwrap();
            xi_ntt.push(PolyMp12(arr).ntt().0);
        }
        let b_base = base + gauss_polys_per_slot * MP12_N;
        let mut b_slot_box: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
            vec![[0u32; MP12_N]; VETKD_M1_MP12]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut b_ntt_slot = Vec::with_capacity(VETKD_M1_MP12);
        for n in 0..VETKD_M1_MP12 {
            let arr: [u32; MP12_N] = dealt_acc[b_base + n * MP12_N..b_base + (n + 1) * MP12_N]
                .try_into()
                .unwrap();
            b_slot_box[n] = arr;
            b_ntt_slot.push(PolyMp12(arr).ntt().0);
        }

        for l in 0..VETKD_M0_MP12 {
            for n in 0..VETKD_M1_MP12 {
                mul_lhs.extend_from_slice(&r_ntt[l][n]);
                mul_rhs.extend_from_slice(&p1_ntt[n]);
            }
            for k in 0..VETKD_M0_MP12 {
                mul_lhs.extend_from_slice(&lr_ntt[l][k]);
                mul_rhs.extend_from_slice(&xi_ntt[k]);
            }
            for n in 0..VETKD_M1_MP12 {
                mul_lhs.extend_from_slice(&r_ntt[l][n]);
                mul_rhs.extend_from_slice(&b_ntt_slot[n]);
            }
        }
        p1_all.push(p1_slot);
        b_mask_all.push(b_slot_box);
    }
    r_ntt.zeroize();
    lr_ntt.zeroize();

    let mul_out = channel_mul_scalars_deg(ch, deg, f_priv, &mul_lhs, &mul_rhs)?;

    let mut rp1_flat = Zeroizing::new(Vec::with_capacity(num_slots * VETKD_M0_MP12 * MP12_N));
    let mut lrxi_flat = Zeroizing::new(Vec::with_capacity(num_slots * VETKD_M0_MP12 * MP12_N));
    let mut rb_flat = Zeroizing::new(Vec::with_capacity(num_slots * VETKD_M0_MP12 * MP12_N));
    let mut cursor = 0usize;
    for _s_idx in 0..num_slots {
        for _l in 0..VETKD_M0_MP12 {
            let mut rp1_ntt = [0u32; MP12_N];
            for _n in 0..VETKD_M1_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    rp1_ntt[m] = add_mp12_fast(rp1_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            rp1_flat.extend_from_slice(&NttPolyMp12(rp1_ntt).inv_ntt().0);

            let mut lrxi_ntt = [0u32; MP12_N];
            for _k in 0..VETKD_M0_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    lrxi_ntt[m] = add_mp12_fast(lrxi_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            lrxi_flat.extend_from_slice(&NttPolyMp12(lrxi_ntt).inv_ntt().0);

            let mut rb_ntt = [0u32; MP12_N];
            for _n in 0..VETKD_M1_MP12 {
                let sl = &mul_out[cursor * MP12_N..(cursor + 1) * MP12_N];
                for m in 0..MP12_N {
                    rb_ntt[m] = add_mp12_fast(rb_ntt[m], sl[m]);
                }
                cursor += 1;
            }
            rb_flat.extend_from_slice(&NttPolyMp12(rb_ntt).inv_ntt().0);
        }
    }

    let rp1_t15 = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &rp1_flat, 15)?;
    let mut p0_q6 = Zeroizing::new(Vec::with_capacity(rp1_t15.len()));
    for i in 0..rp1_t15.len() {
        p0_q6.push(sub_mp12_fast(lrxi_flat[i], mul_fast_mp12(alpha_q21, rp1_t15[i])));
    }
    let p0_flat = channel_trunc_signed_zero_leakage(ch, deg, f_priv, &p0_q6, 6)?;

    let mut v_tilde_shares_flat =
        Zeroizing::new(Vec::with_capacity(num_slots * VETKD_K_MP12 * MP12_N));
    let mut v_off_deg_flat =
        Zeroizing::new(Vec::with_capacity(num_slots * VETKD_K_MP12 * MP12_N));
    let mut local_p_tilde: Vec<Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]>> =
        Vec::with_capacity(num_slots);

    for s_idx in 0..num_slots {
        let mut p_unmasked: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
            vec![[0u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut p_tilde: Box<[[u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]> =
            vec![[0u32; MP12_N]; VETKD_MP12_PERTURB_POLYS]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let p0_base = s_idx * VETKD_M0_MP12 * MP12_N;
        for l in 0..VETKD_M0_MP12 {
            let p0_slice = &p0_flat[p0_base + l * MP12_N..p0_base + (l + 1) * MP12_N];
            let rb_slice = &rb_flat[p0_base + l * MP12_N..p0_base + (l + 1) * MP12_N];
            p_unmasked[l].copy_from_slice(p0_slice);
            for m in 0..MP12_N {
                p_tilde[l][m] = add_mp12_fast(p0_slice[m], rb_slice[m]);
            }
        }
        for n in 0..VETKD_M1_MP12 {
            p_unmasked[VETKD_M0_MP12 + n] = p1_all[s_idx][n];
            for m in 0..MP12_N {
                p_tilde[VETKD_M0_MP12 + n][m] =
                    add_mp12_fast(p1_all[s_idx][n][m], b_mask_all[s_idx][n][m]);
            }
        }

        // Private `v_off^{(i)} = [A_0 | B] * p_unmasked^{(i)} mod Q` (degree `deg`, NEVER opened!):
        let p_un_ntt: Vec<NttPolyMp12> =
            p_unmasked.iter().map(|arr| PolyMp12(*arr).ntt()).collect();
        for row in 0..VETKD_K_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&p_un_ntt[l]));
            }
            for n in 0..VETKD_M1_MP12 {
                acc.add_assign(&b_ntt[row][n].pointwise_mul(&p_un_ntt[VETKD_M0_MP12 + n]));
            }
            v_off_deg_flat.extend_from_slice(&acc.inv_ntt().0);
        }
        p_unmasked.zeroize();

        // Public `\tilde{v}_{off}^{(i)} = [A_0 | B] * \tilde{p}^{(i)} mod Q` (opened safely; `v_off + G b_slot` is uniform!):
        let p_tilde_ntt: Vec<NttPolyMp12> =
            p_tilde.iter().map(|arr| PolyMp12(*arr).ntt()).collect();
        for row in 0..VETKD_K_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a0_ntt[row][l].pointwise_mul(&p_tilde_ntt[l]));
            }
            for n in 0..VETKD_M1_MP12 {
                acc.add_assign(&b_ntt[row][n].pointwise_mul(&p_tilde_ntt[VETKD_M0_MP12 + n]));
            }
            v_tilde_shares_flat.extend_from_slice(&acc.inv_ntt().0);
        }
        local_p_tilde.push(p_tilde);
    }
    for slot_v in p1_all.iter_mut() {
        slot_v.zeroize();
    }

    // Re-share `[v_off]_deg` -> `[v_off]_{f_sample_g}` across `basis = ids[..=deg]` with 6-lane active
    // zero-difference check (`[v_off]_deg(0) == [v_off]_{f_sample_g}(0)`, `R2-VK-01` + `V08`)!
    let v_len = v_off_deg_flat.len();
    let basis_deg = &ids[..=deg];
    let w_zero_deg = lagrange_weights_at_mp12(basis_deg, 0)?;
    let mut v_off_low_flat = Zeroizing::new(vec![0u32; v_len]);
    let mut higher_v = Zeroizing::new(vec![0u32; f_sample_g]);
    for chunk_start in (0..v_len).step_by(MAX_U32_PER_PACKET) {
        let chunk_len = (v_len - chunk_start).min(MAX_U32_PER_PACKET);
        let mut out_vecs: Vec<Zeroizing<Vec<u32>>> =
            (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
        if my_pos <= deg {
            for v in &mut out_vecs {
                v.reserve(chunk_len);
            }
            for j in 0..chunk_len {
                let s0 = v_off_deg_flat[chunk_start + j];
                for c in higher_v.iter_mut() {
                    *c = ch.rng_mut().random_range(0..Q_MP12);
                }
                for (r_idx, &x) in eval_xs.iter().enumerate() {
                    out_vecs[r_idx].push(eval_poly_mp12(s0, &higher_v, x));
                }
            }
        }
        let wire_out: Vec<Zeroizing<Vec<u8>>> = out_vecs
            .iter()
            .map(|v| {
                if v.is_empty() {
                    Zeroizing::new(Vec::new())
                } else {
                    encode_u32_slice(v)
                }
            })
            .collect();
        let incoming = ch.exchange_private(36, wire_out)?;
        for (b_idx, &w) in w_zero_deg.iter().enumerate() {
            let row = decode_u32_slice(&incoming[b_idx], chunk_len)?;
            for j in 0..chunk_len {
                v_off_low_flat[chunk_start + j] =
                    add_mp12_fast(v_off_low_flat[chunk_start + j], mul_fast_mp12(w, row[j]));
            }
        }
    }
    {
        const LANES: usize = 6;
        let m_low = channel_random_shares(ch, 37, f_sample_g, f_priv, LANES)?;
        let z_diff = channel_zero_shares(ch, 38, deg, f_priv, LANES)?;
        let coin = channel_coin_toss(ch, b"VOFF-RESHARE-ACTIVE-CHECK-V5")?;
        let mut ch_rng = ChaCha20Rng::from_seed(coin);
        let mut deg_low_chk = vec![0u32; LANES];
        let mut diff_chk = vec![0u32; LANES];
        for lane in 0..LANES {
            let mut l_acc = m_low[lane];
            let mut d_acc = z_diff[lane];
            for i in 0..v_len {
                let r1 = ch_rng.random_range(1..Q_MP12);
                let r2 = ch_rng.random_range(1..Q_MP12);
                l_acc = add_mp12_fast(l_acc, mul_fast_mp12(r1, v_off_low_flat[i]));
                d_acc = add_mp12_fast(
                    d_acc,
                    mul_fast_mp12(r2, sub_mp12_fast(v_off_deg_flat[i], v_off_low_flat[i])),
                );
            }
            deg_low_chk[lane] = l_acc;
            diff_chk[lane] = d_acc;
        }
        let _ = channel_open_degree_checked(ch, 39, f_sample_g, &deg_low_chk)?;
        let diff_opened = channel_open_degree_checked(ch, 40, deg, &diff_chk)?;
        if diff_opened.iter().any(|&v| v != 0) {
            return Err("ACTIVE_VOFF_DEGREE_REDUCTION_CHECK_FAILED".into());
        }
    }
    let mut local_v_off_share_packed: Vec<Vec<u8>> = Vec::with_capacity(num_slots);
    for s_idx in 0..num_slots {
        let base = s_idx * VETKD_K_MP12 * MP12_N;
        let v_off_i_polys: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| {
            let arr: [u32; MP12_N] =
                v_off_low_flat[base + r * MP12_N..base + (r + 1) * MP12_N]
                    .try_into()
                    .unwrap();
            PolyMp12(arr)
        });
        local_v_off_share_packed.push(pack_poly_slice_mp12_30(&v_off_i_polys));
    }

    let v_tilde_opened = channel_open_degree_checked(ch, 21, deg, &v_tilde_shares_flat)?;

    let mut my_pool = BTreeMap::new();
    let mut v_off_map = BTreeMap::new();
    for (((s_idx, p_tilde), b_mask_polys), v_off_share_packed) in local_p_tilde
        .into_iter()
        .enumerate()
        .zip(b_mask_all)
        .zip(local_v_off_share_packed)
    {
        let slot_id = start_slot_id + (s_idx as u64);
        let base = s_idx * VETKD_K_MP12 * MP12_N;
        let v_polys: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| {
            let arr: [u32; MP12_N] =
                v_tilde_opened[base + r * MP12_N..base + (r + 1) * MP12_N]
                    .try_into()
                    .unwrap();
            PolyMp12(arr)
        });
        let v_off_packed = pack_poly_slice_mp12_30(&v_polys);
        v_off_map.insert(slot_id, ByteBuf::from(v_off_packed.clone()));

        let mut salt_perturb = [0u8; 32];
        ch.rng_mut().fill(&mut salt_perturb);
        let mut flat = Zeroizing::new(Vec::with_capacity(VETKD_MP12_PERTURB_POLYS * MP12_N));
        for poly in p_tilde.iter() {
            flat.extend_from_slice(poly);
        }
        let perturbation_commitment =
            compute_mp12_perturbation_commitment(epoch, slot_id, my_id, &flat, &salt_perturb)?;
        my_pool.insert(
            slot_id,
            Mp12ReplicaPerturbationSlot {
                slot_id,
                perturb_polys: p_tilde,
                b_mask_polys,
                v_off_share_packed,
                salt_perturb,
                perturbation_commitment,
                v_off_packed,
            },
        );
    }
    Ok((my_pool, v_off_map))
}

/// Output of one participant's dealerless Module-MP12 trapdoor DKG or resharing ceremony.
pub struct DistributedMp12EpochMemberOut {
    pub mpk: VetKdIbeMasterPublicKeyV3,
    pub replica_share: ReplicaVetKdShare,
    pub all_member_commitments: BTreeMap<NodeId, [u8; 32]>,
}

/// Finalizes a participant's zero-kernel pad `(s_pad, e_pad, salt_pad)`, public anchor
/// `(Y_R^{(i)}, Z_R^{(i)}, C_pad_i^{(e)})`, offline perturbation pool, and full committee
/// `Poseidon2KoalaBear` commitment map over `TrapdoorMpcChannel`.
#[allow(clippy::too_many_arguments)]
pub fn finalize_mp12_epoch_from_r_share<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    mpk: VetKdIbeMasterPublicKeyV3,
    b_ntt: &[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12],
    r_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
    prf_book: PairwisePrfBook,
) -> Result<DistributedMp12EpochMemberOut, String> {
    let my_id = ch.local_id();
    let ids = ch.member_ids().to_vec();
    let deg = threshold - 1;
    let f_priv = (ids.len() - threshold).min((ids.len() - 1) / 2);
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);

    // 1. Distributed `12 x 12` Schur-complement factor `[L_{R, q2}]` MPC + 1-round perturbation pool:
    let lr_q2 =
        qtn_core::pq_vetkd::SecretMatrix(run_schur_factor_lr_mpc(ch, deg, f_priv, &r_share)?);
    let (perturbation_pool, pool_v_off_packed) = run_offline_perturbation_pool_mpc(
        ch,
        epoch,
        deg,
        f_priv,
        pool_slots,
        &pub_mats.a0_ntt,
        b_ntt,
        &r_share,
        &lr_q2,
    )?;
    // 2. Sample private zero-kernel ternary pad `(s_pad, e_pad, salt_pad)` and compute `(Y_R^{(i)}, Z_R^{(i)})`
    //    matching `VetKdExtractShareAir` (`Y_R = A_0 R^{(i)}`, `Z_R = A_bind R^{(i)} + s_pad A_pad + e_pad`):
    let mut r_i_ntt: Vec<[NttPolyMp12; VETKD_M1_MP12]> =
        vec![[NttPolyMp12::ZERO; VETKD_M1_MP12]; VETKD_M0_MP12];
    for l in 0..VETKD_M0_MP12 {
        for n in 0..VETKD_M1_MP12 {
            r_i_ntt[l][n] = PolyMp12(r_share[l][n]).ntt();
        }
    }

    let mut yr_vec = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            yr_vec.push(acc.inv_ntt());
        }
    }

    let mut s_pad: Box<[[[i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]> =
        vec![[[0i8; MP12_N]; VETKD_K_TPK]; VETKD_BIND_ROWS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    let mut e_pad: Box<[[[i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]> =
        vec![[[0i8; MP12_N]; VETKD_M1_MP12]; VETKD_BIND_ROWS_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for k in 0..VETKD_K_TPK {
            s_pad[r][k] = core::array::from_fn(|_| (ch.rng_mut().random_range(0..3u8) as i8) - 1);
        }
        for c in 0..VETKD_M1_MP12 {
            e_pad[r][c] = core::array::from_fn(|_| (ch.rng_mut().random_range(0..3u8) as i8) - 1);
        }
    }
    let mut salt_pad = [0u8; 32];
    ch.rng_mut().fill(&mut salt_pad);

    let a_bind_ntt: Vec<[NttPolyMp12; VETKD_M0_MP12]> = (0..VETKD_BIND_ROWS_MP12)
        .map(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_bind[r][c]).ntt()))
        .collect();
    let a_pad_ntt: Vec<[NttPolyMp12; VETKD_M1_MP12]> = (0..VETKD_K_TPK)
        .map(|r| core::array::from_fn(|c| PolyMp12(pub_mats.a_pad[r][c]).ntt()))
        .collect();
    let mut s_pad_ntt: Vec<[NttPolyMp12; VETKD_K_TPK]> = (0..VETKD_BIND_ROWS_MP12)
        .map(|r| {
            core::array::from_fn(|p| {
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(s_pad[r][p][m] as i64))).ntt()
            })
        })
        .collect();

    let mut zr_vec = Vec::with_capacity(VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12);
    for row in 0..VETKD_BIND_ROWS_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut acc = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                acc.add_assign(&a_bind_ntt[row][l].pointwise_mul(&r_i_ntt[l][col]));
            }
            for p in 0..VETKD_K_TPK {
                acc.add_assign(&s_pad_ntt[row][p].pointwise_mul(&a_pad_ntt[p][col]));
            }
            let e_poly =
                PolyMp12(core::array::from_fn(|m| signed_to_mp12(e_pad[row][col][m] as i64)));
            zr_vec.push(acc.inv_ntt().add(&e_poly));
        }
    }
    r_i_ntt.zeroize();
    s_pad_ntt.zeroize();

    let mut pad_trits = pack_pad_trit_polys_canonical(&s_pad, &e_pad);
    let epoch_pad_com =
        compute_mp12_ternary_pad_commitment(epoch, my_id, &pad_trits, &salt_pad)?;
    for p in pad_trits.iter_mut() {
        p.zeroize();
    }

    let yr_packed = pack_poly_slice_mp12_30(&yr_vec);
    let zr_packed = pack_poly_slice_mp12_30(&zr_vec);

    // Publicly verify across all `n` members that `Y_R^{(i)}` is degree-`deg` consistent with `G - B`!
    let all_yr_raw = ch.broadcast_public(24, &yr_packed)?;
    let b_expected_polys = unpack_poly_vec_mp12_30(&mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let mut parsed_yr = Vec::with_capacity(ids.len());
    for raw in &all_yr_raw {
        parsed_yr.push(unpack_poly_vec_mp12_30(raw, VETKD_K_MP12 * VETKD_M1_MP12)?);
    }
    let basis = &ids[..=deg];
    let w_zero = lagrange_weights_at_mp12(basis, 0)?;
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let p_idx = row * VETKD_M1_MP12 + col;
            let mut ar0 = PolyMp12::ZERO;
            for (b_i, &w) in w_zero.iter().enumerate() {
                ar0 = ar0.add(&parsed_yr[b_i][p_idx].scale(w));
            }
            let mut g_minus_ar = PolyMp12::ZERO.sub(&ar0);
            if col / VETKD_GADGET_DIGITS == row {
                let d = col % VETKD_GADGET_DIGITS;
                g_minus_ar.0[0] = add_mp12_fast(g_minus_ar.0[0], 1u32 << (6 * d));
            }
            if g_minus_ar != b_expected_polys[p_idx] {
                return Err("VETKD_ANCHOR_YR_MPK_CONSISTENCY_FAILED".into());
            }
        }
    }
    for (chk_off, &chk_id) in ids[deg + 1..].iter().enumerate() {
        let w_chk = lagrange_weights_at_mp12(basis, eval_point_mp12(chk_id)?)?;
        for p_idx in 0..(VETKD_K_MP12 * VETKD_M1_MP12) {
            let mut exp_p = PolyMp12::ZERO;
            for (b_i, &w) in w_chk.iter().enumerate() {
                exp_p = exp_p.add(&parsed_yr[b_i][p_idx].scale(w));
            }
            if exp_p != parsed_yr[deg + 1 + chk_off][p_idx] {
                return Err(format!("VETKD_ANCHOR_YR_DEGREE_MISMATCH_AT_NODE_{chk_id}"));
            }
        }
    }

    let perturb_commitments: BTreeMap<u64, ByteArray<32>> = perturbation_pool
        .iter()
        .map(|(&sid, sl)| (sid, ByteArray::new(sl.perturbation_commitment)))
        .collect();
    let public_anchor = VetKdMemberPublicAnchorV3 {
        yr_packed: ByteBuf::from(yr_packed),
        zr_packed: ByteBuf::from(zr_packed),
        epoch_pad_commitment: ByteArray::new(epoch_pad_com),
        perturb_commitments,
        pool_v_off_packed,
    };
    let my_com = public_anchor.anchor_commitment(epoch, my_id)?;
    let all_coms_raw = ch.broadcast_public(22, &my_com)?;
    let mut all_member_commitments = BTreeMap::new();
    for (&peer_id, raw) in ids.iter().zip(&all_coms_raw) {
        let com: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "INVALID_ANCHOR_COMMITMENT_LEN".to_string())?;
        let _ = qtn_zk::poseidon::bytes_to_digest(&com)?;
        all_member_commitments.insert(peer_id, com);
    }

    // Negotiate pairwise PRF seeds over authenticated AEAD channel if not pre-supplied:
    let mut prf_book = prf_book;
    let mut prf_out: Vec<Zeroizing<Vec<u8>>> =
        (0..ids.len()).map(|_| Zeroizing::new(Vec::new())).collect();
    for (idx, &peer_id) in ids.iter().enumerate() {
        if peer_id != my_id && my_id < peer_id && !prf_book.peer_seeds.contains_key(&peer_id) {
            let mut s = [0u8; 32];
            ch.rng_mut().fill(&mut s);
            prf_book.peer_seeds.insert(peer_id, s);
            prf_out[idx] = Zeroizing::new(s.to_vec());
            s.zeroize();
        }
    }
    let prf_in = ch.exchange_private(25, prf_out)?;
    for (&peer_id, raw) in ids.iter().zip(&prf_in) {
        if peer_id != my_id && peer_id < my_id && !prf_book.peer_seeds.contains_key(&peer_id) {
            let s: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_PAIRWISE_PRF_SEED_LEN".to_string())?;
            prf_book.peer_seeds.insert(peer_id, s);
        }
    }

    let replica_share = ReplicaVetKdShare {
        node_id: my_id,
        epoch,
        mpk: mpk.clone(),
        r_trap_share: r_share,
        lr_q2_share: Some(lr_q2),
        r_trap_ntt: Default::default(),
        s_pad,
        e_pad,
        salt_pad,
        public_anchor,
        perturbation_pool,
        prf_book,
        runtime_slots: std::sync::Mutex::new(ReplicaSlotRuntime::default()),
    };
    Ok(DistributedMp12EpochMemberOut {
        mpk,
        replica_share,
        all_member_commitments,
    })
}

/// Runs the full single-participant dealerless Module-MP12 Genesis Trapdoor DKG over `TrapdoorMpcChannel`
/// (`R` is never reconstructed; `B = G - A_0 [R] mod Q_MP12` is opened linearly from degree-`d` shares).
pub fn run_participant_mp12_trapdoor_dkg<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
) -> Result<DistributedMp12EpochMemberOut, String> {
    participant_dkg(ch, epoch, threshold, pool_slots, prf_book, None)
}

/// Independent dealerless DKG under a genesis-pinned matrix. The caller must
/// authenticate the plan, use fresh private randomness and a fresh channel
/// instance. The broadcast fixes the complete plan before any private draw.
pub fn run_participant_mp12_trapdoor_dkg_for_plan<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
    plan_id: [u8; 32],
    genesis: &qtn_core::pq_vetkd::ValidatedVetKdMpk,
) -> Result<DistributedMp12EpochMemberOut, String> {
    if plan_id == [0; 32] || epoch == 0 {
        return Err("INVALID_VETKD_PLAN".into());
    }
    participant_dkg(
        ch,
        epoch,
        threshold,
        pool_slots,
        prf_book,
        Some((plan_id, *genesis.raw_mpk().rho_a)),
    )
}

fn participant_dkg<C: TrapdoorMpcChannel>(
    ch: &mut C,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    prf_book: PairwisePrfBook,
    plan: Option<([u8; 32], [u8; 32])>,
) -> Result<DistributedMp12EpochMemberOut, String> {
    let ids = ch.member_ids().to_vec();
    let n = ids.len();
    if threshold < 2 || threshold > n {
        return Err(format!("INVALID_VETKD_DKG_THRESHOLD: {threshold} of {n}"));
    }
    let deg = threshold - 1;
    let f_priv = (n - threshold).min((n - 1) / 2);

    let rho_a = if let Some((plan_id, rho)) = plan {
        if n > 31
            || threshold > MAX_VETKD_THRESHOLD
            || !ids.contains(&ch.local_id())
            || ids.windows(2).any(|w| w[0] >= w[1])
            || pool_slots == 0
            || pool_slots > qtn_core::threshold::MASTER_LIMIT as usize
        {
            return Err("INVALID_VETKD_PLAN".into());
        }
        lagrange_mp12_at_zero(&ids)?;
        let digest = qtn_zk::threshold::hash(
            "VetKdDkgPlan",
            &(
                ByteArray::new(plan_id),
                ByteArray::new(rho),
                epoch,
                threshold as u64,
                pool_slots as u64,
                &ids,
            ),
        )?;
        let peers = ch.broadcast_public(37, &digest)?;
        if peers.len() != n || peers.iter().any(|v| v.as_slice() != digest) {
            return Err("VETKD_DKG_PLAN_MISMATCH".into());
        }
        rho
    } else {
        channel_coin_toss(ch, b"rho_a")?
    };
    let pub_mats = expand_mp12_public_matrices(&rho_a);

    let r_total = VETKD_M0_MP12 * VETKD_M1_MP12 * MP12_N;
    let r_flat = channel_sample_uniform_eta2(ch, deg, f_priv, r_total)?;
    let mut r_share: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
        vec![[[0u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]
            .into_boxed_slice()
            .try_into()
            .unwrap();
    for l in 0..VETKD_M0_MP12 {
        for c in 0..VETKD_M1_MP12 {
            let base = (l * VETKD_M1_MP12 + c) * MP12_N;
            r_share[l][c].copy_from_slice(&r_flat[base..base + MP12_N]);
        }
    }

    let mut r_ntt = vec![[NttPolyMp12::ZERO; VETKD_M1_MP12]; VETKD_M0_MP12];
    for l in 0..VETKD_M0_MP12 {
        for c in 0..VETKD_M1_MP12 {
            r_ntt[l][c] = PolyMp12(r_share[l][c]).ntt();
        }
    }
    let mut b_share_flat =
        Zeroizing::new(Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12 * MP12_N));
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let mut ar_ntt = NttPolyMp12::ZERO;
            for l in 0..VETKD_M0_MP12 {
                ar_ntt.add_assign(&pub_mats.a0_ntt[row][l].pointwise_mul(&r_ntt[l][col]));
            }
            let mut poly = PolyMp12::ZERO.sub(&ar_ntt.inv_ntt());
            if col / VETKD_GADGET_DIGITS == row {
                let d = col % VETKD_GADGET_DIGITS;
                poly.0[0] = add_mp12_fast(poly.0[0], 1u32 << (6 * d));
            }
            b_share_flat.extend_from_slice(&poly.0);
        }
    }
    r_ntt.zeroize();

    let b_opened = channel_open_degree_checked(ch, 23, deg, &b_share_flat)?;
    let mut b_polys = Vec::with_capacity(VETKD_K_MP12 * VETKD_M1_MP12);
    let mut b_ntt = vec![[NttPolyMp12::ZERO; VETKD_M1_MP12]; VETKD_K_MP12];
    for row in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            let idx = (row * VETKD_M1_MP12 + col) * MP12_N;
            let p = PolyMp12(b_opened[idx..idx + MP12_N].try_into().unwrap());
            b_polys.push(p);
            b_ntt[row][col] = p.ntt();
        }
    }
    let b_packed = pack_poly_slice_mp12_30(&b_polys);
    assert_eq!(b_packed.len(), VETKD_MPK_B_PACKED_BYTES);
    let mpk_digest = compute_mpk_digest(&rho_a, &b_packed);
    let mpk = VetKdIbeMasterPublicKeyV3 {
        version: 3,
        rho_a: ByteArray::new(rho_a),
        b_packed: ByteBuf::from(b_packed),
        mpk_digest: ByteArray::new(mpk_digest),
        threshold,
        num_parties: n,
        dealer_count: f_priv + 1,
    };
    let b_ntt_arr: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12]> =
        b_ntt.into_boxed_slice().try_into().unwrap();

    finalize_mp12_epoch_from_r_share(
        ch,
        epoch,
        threshold,
        pool_slots,
        mpk,
        &b_ntt_arr,
        r_share,
        prf_book,
    )
}

// ============================================================================
// Multi-Party Lockstep AEAD DKG & Zero-Norm-Growth Cross-Epoch Resharing
// ============================================================================

/// Canonical CBOR envelope for one old-epoch signer's `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`
/// encrypted sub-share `R_{i -> j}` handed over during cross-epoch `t-of-n -> t'-of-n'` resharing.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EncryptedTrapdoorReshareEnvelope {
    #[cbor(key = 1)]
    pub target_epoch: u64,
    #[cbor(key = 2)]
    pub sender: NodeId,
    #[cbor(key = 3)]
    pub receiver: NodeId,
    #[cbor(key = 4)]
    pub kem_ciphertext: ByteArray<MLKEM768_CT_BYTES>,
    #[cbor(key = 5)]
    pub ciphertext_and_tag: ByteBuf,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl EncryptedTrapdoorReshareEnvelope {
    fn aad_bytes(
        chain_id: &str,
        target_epoch: u64,
        mpk_digest: &[u8; 32],
        sender: NodeId,
        receiver: NodeId,
        kem_ct: &[u8; MLKEM768_CT_BYTES],
    ) -> Vec<u8> {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-RESHARE-AAD-V3|");
        h.update((chain_id.len() as u32).to_be_bytes());
        h.update(chain_id.as_bytes());
        h.update(target_epoch.to_be_bytes());
        h.update(mpk_digest);
        h.update(sender.to_be_bytes());
        h.update(receiver.to_be_bytes());
        h.update(kem_ct);
        h.finalize().to_vec()
    }

    fn signing_digest(aad: &[u8], ct_and_tag: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-VETKD-RESHARE-SIG-V3|");
        h.update(aad);
        h.update((ct_and_tag.len() as u64).to_be_bytes());
        h.update(ct_and_tag);
        h.finalize().into()
    }
}

fn derive_reshare_aead_key_nonce(ss: &[u8; 32], aad: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut hk = Sha3_256::new();
    hk.update(b"QTN-VETKD-RESHARE-KEY-V3|");
    hk.update(ss);
    hk.update(aad);
    let key: [u8; 32] = hk.finalize().into();

    let mut hn = Sha3_256::new();
    hn.update(b"QTN-VETKD-RESHARE-IV-V3|");
    hn.update(ss);
    hn.update(aad);
    let full_n: [u8; 32] = hn.finalize().into();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&full_n[..12]);
    (Zeroizing::new(key), nonce)
}

/// Runs a full dealerless Module-MP12 Genesis Trapdoor DKG across isolated 2 MiB participant threads
/// communicating strictly over mutually authenticated `ML-KEM-768` + `ML-DSA-65` AEAD channels.
pub fn run_distributed_mp12_trapdoor_dkg_aead<R: Rng>(
    chain_id: &str,
    epoch: u64,
    threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    let endpoints = build_scoped_aead_endpoints(chain_id, epoch, session_id, priv_ids, rng)?;
    let results: BTreeMap<NodeId, Result<DistributedMp12EpochMemberOut, String>> =
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(endpoints.len());
            for (id, mut ep) in endpoints {
                let book = prf_books
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| PairwisePrfBook {
                        peer_seeds: BTreeMap::new(),
                    });
                let h = std::thread::Builder::new()
                    .name(format!("vetkd-dkg-{id}"))
                    .stack_size(2 * 1024 * 1024)
                    .spawn_scoped(s, move || {
                        run_participant_mp12_trapdoor_dkg(
                            &mut ep,
                            epoch,
                            threshold,
                            pool_slots,
                            book,
                        )
                    })
                    .expect("spawn vetkd-dkg thread");
                handles.push((id, h));
            }
            handles
                .into_iter()
                .map(|(id, h)| (id, h.join().expect("vetkd-dkg thread join")))
                .collect()
        });

    let mut mpk_common: Option<VetKdIbeMasterPublicKeyV3> = None;
    let mut coms_common: Option<BTreeMap<NodeId, [u8; 32]>> = None;
    let mut replicas = BTreeMap::new();
    for (id, res) in results {
        let out = res?;
        if let Some(ref exp) = mpk_common {
            if exp != &out.mpk {
                return Err("VETKD_DKG_MPK_DISAGREEMENT".into());
            }
        } else {
            mpk_common = Some(out.mpk);
        }
        if let Some(ref exp_c) = coms_common {
            if exp_c != &out.all_member_commitments {
                return Err("VETKD_DKG_COMMITMENTS_DISAGREEMENT".into());
            }
        } else {
            coms_common = Some(out.all_member_commitments);
        }
        replicas.insert(id, out.replica_share);
    }
    Ok((mpk_common.unwrap(), replicas))
}

/// Runs a zero-norm-growth cross-epoch Module-MP12 trapdoor resharing ceremony (`t-of-n -> t'-of-n'`,
/// supporting arbitrary `NodeId > 20`) over `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`,
/// preserving `MPK = (rho_a, b_packed, mpk_digest)` bit-for-bit!
#[allow(clippy::too_many_arguments)]
pub fn run_distributed_mp12_trapdoor_reshare_aead<R: Rng>(
    chain_id: &str,
    old_quorum_shares: &BTreeMap<NodeId, ReplicaVetKdShare>,
    old_priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    new_epoch: u64,
    new_threshold: usize,
    pool_slots: usize,
    session_id: [u8; 32],
    new_priv_ids: &BTreeMap<NodeId, MpcPeerPrivateIdentity>,
    new_prf_books: &BTreeMap<NodeId, PairwisePrfBook>,
    rng: &mut R,
) -> Result<(VetKdIbeMasterPublicKeyV3, BTreeMap<NodeId, ReplicaVetKdShare>), String> {
    if old_quorum_shares.is_empty() {
        return Err("EMPTY_OLD_VETKD_QUORUM".into());
    }
    let first_old = old_quorum_shares.values().next().unwrap();
    let preserved_mpk = first_old.mpk.clone();
    if old_quorum_shares.len() < preserved_mpk.threshold {
        return Err(format!(
            "INSUFFICIENT_OLD_QUORUM: got {}, need {}",
            old_quorum_shares.len(),
            preserved_mpk.threshold
        ));
    }
    if new_threshold < 2
        || new_threshold > MAX_VETKD_THRESHOLD
        || new_threshold > new_priv_ids.len()
        || new_priv_ids.len() > 31
    {
        return Err(format!(
            "INVALID_NEW_VETKD_THRESHOLD: {new_threshold} of {} (max threshold {MAX_VETKD_THRESHOLD})",
            new_priv_ids.len()
        ));
    }

    let old_quorum_ids: Vec<NodeId> = old_quorum_shares
        .keys()
        .copied()
        .take(preserved_mpk.threshold)
        .collect();
    let mut target_mpk = preserved_mpk.clone();
    target_mpk.threshold = new_threshold;
    target_mpk.num_parties = new_priv_ids.len();
    target_mpk.dealer_count = old_quorum_ids.len();
    let old_lams = lagrange_mp12_at_zero(&old_quorum_ids)?;
    let new_member_ids: Vec<NodeId> = new_priv_ids.keys().copied().collect();
    let new_eval_xs: Vec<u32> = new_member_ids
        .iter()
        .map(|&id| eval_point_mp12(id))
        .collect::<Result<_, _>>()?;
    let new_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = new_priv_ids
        .iter()
        .map(|(&id, p)| (id, p.public_identity()))
        .collect();
    let old_pub_ids: BTreeMap<NodeId, MpcPeerPublicIdentity> = old_quorum_ids
        .iter()
        .map(|&id| {
            old_priv_ids
                .get(&id)
                .map(|p| (id, p.public_identity()))
                .ok_or_else(|| format!("MISSING_OLD_SIGNER_IDENTITY_{id}"))
        })
        .collect::<Result<_, _>>()?;

    // 1. Old quorum members seal degree-`(new_threshold - 1)` sub-shares `R_{i -> j}` via ML-KEM-768 + ML-DSA-65:
    let deg_new = new_threshold - 1;
    let total_polys = VETKD_M0_MP12 * VETKD_M1_MP12;
    let mut higher = Zeroizing::new(vec![0u32; deg_new]);
    let mut envelopes: BTreeMap<(NodeId, NodeId), EncryptedTrapdoorReshareEnvelope> =
        BTreeMap::new();

    for &old_id in &old_quorum_ids {
        let old_rep = &old_quorum_shares[&old_id];
        if old_rep.mpk != preserved_mpk {
            return Err("OLD_QUORUM_MPK_MISMATCH".into());
        }
        let mut sub_polys_per_new: Vec<Vec<PolyMp12>> = (0..new_member_ids.len())
            .map(|_| Vec::with_capacity(total_polys))
            .collect();
        for l in 0..VETKD_M0_MP12 {
            for c in 0..VETKD_M1_MP12 {
                let mut per_new_coeffs = vec![[0u32; MP12_N]; new_member_ids.len()];
                for m in 0..MP12_N {
                    let s0 = old_rep.r_trap_share[l][c][m];
                    for coeff in higher.iter_mut() {
                        *coeff = rng.random_range(0..Q_MP12);
                    }
                    for (r_idx, &x_j) in new_eval_xs.iter().enumerate() {
                        per_new_coeffs[r_idx][m] = eval_poly_mp12(s0, &higher, x_j);
                    }
                }
                for (r_idx, coeffs) in per_new_coeffs.into_iter().enumerate() {
                    sub_polys_per_new[r_idx].push(PolyMp12(coeffs));
                }
            }
        }

        for (r_idx, &new_id) in new_member_ids.iter().enumerate() {
            let mut packed = Zeroizing::new(pack_poly_slice_mp12_30(&sub_polys_per_new[r_idx]));
            sub_polys_per_new[r_idx].zeroize();

            let ek = ml_kem_768::EncapsKey::try_from_bytes(*new_pub_ids[&new_id].kem_ek)
                .map_err(|e| format!("INVALID_NEW_KEM_EK: {e}"))?;
            let (ssk, kem_ct) = ek
                .try_encaps()
                .map_err(|e| format!("RESHARE_KEM_ENCAPS_FAILED: {e}"))?;
            let kem_ct_bytes = kem_ct.into_bytes();
            let ss_bytes = Zeroizing::new(ssk.into_bytes());
            let aad = EncryptedTrapdoorReshareEnvelope::aad_bytes(
                chain_id,
                new_epoch,
                &preserved_mpk.mpk_digest,
                old_id,
                new_id,
                &kem_ct_bytes,
            );
            let (aead_key, nonce) = derive_reshare_aead_key_nonce(&ss_bytes, &aad);
            let cipher = ChaCha20Poly1305::new((&*aead_key).into());
            let ct_and_tag = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &packed,
                        aad: &aad,
                    },
                )
                .map_err(|_| "RESHARE_AEAD_ENCRYPT_FAILED".to_string())?;
            packed.zeroize();

            let sig_digest = EncryptedTrapdoorReshareEnvelope::signing_digest(&aad, &ct_and_tag);
            let sig = old_priv_ids[&old_id].sign_context(RESHARE_HANDOVER_SIG_CTX, &sig_digest)?;
            envelopes.insert(
                (old_id, new_id),
                EncryptedTrapdoorReshareEnvelope {
                    target_epoch: new_epoch,
                    sender: old_id,
                    receiver: new_id,
                    kem_ciphertext: ByteArray::new(kem_ct_bytes),
                    ciphertext_and_tag: ByteBuf::from(ct_and_tag),
                    signature: ByteBuf::from(sig.to_vec()),
                },
            );
        }
    }

    // 2. New committee members decrypt, verify signatures, and linearly combine `[R_new^{(j)}]`:
    let mut new_r_shares: BTreeMap<
        NodeId,
        Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]>,
    > = BTreeMap::new();
    for &new_id in &new_member_ids {
        let mut r_j: Box<[[[u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]> =
            vec![[[0u32; MP12_N]; VETKD_M1_MP12]; VETKD_M0_MP12]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        for &old_id in &old_quorum_ids {
            let env = &envelopes[&(old_id, new_id)];
            let aad = EncryptedTrapdoorReshareEnvelope::aad_bytes(
                chain_id,
                new_epoch,
                &preserved_mpk.mpk_digest,
                old_id,
                new_id,
                &env.kem_ciphertext,
            );
            let sig_digest =
                EncryptedTrapdoorReshareEnvelope::signing_digest(&aad, &env.ciphertext_and_tag);
            let raw_sig: [u8; SIG_BYTES] = env
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_RESHARE_SIG_LEN".to_string())?;
            let old_pk = ml_dsa_65::PublicKey::try_from_bytes(*old_pub_ids[&old_id].auth_pk)
                .map_err(|e| format!("INVALID_OLD_AUTH_PK: {e}"))?;
            if !old_pk.verify(&sig_digest, &raw_sig, RESHARE_HANDOVER_SIG_CTX) {
                return Err(format!("INVALID_RESHARE_SIGNATURE_FROM_{old_id}"));
            }

            let ss_bytes = new_priv_ids[&new_id].decaps_kem(&env.kem_ciphertext)?;
            let (aead_key, nonce) = derive_reshare_aead_key_nonce(&ss_bytes, &aad);
            let cipher = ChaCha20Poly1305::new((&*aead_key).into());
            let pt = Zeroizing::new(
                cipher
                    .decrypt(
                        (&nonce).into(),
                        Payload {
                            msg: &env.ciphertext_and_tag,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| format!("RESHARE_AEAD_DECRYPT_FAILED_FROM_{old_id}"))?,
            );
            let mut sub_polys = unpack_poly_vec_mp12_30(&pt, total_polys)?;
            let lam = old_lams[&old_id];
            for l in 0..VETKD_M0_MP12 {
                for c in 0..VETKD_M1_MP12 {
                    let p = &sub_polys[l * VETKD_M1_MP12 + c];
                    for m in 0..MP12_N {
                        r_j[l][c][m] = add_mp12_fast(r_j[l][c][m], mul_fast_mp12(lam, p.0[m]));
                    }
                }
            }
            sub_polys.zeroize();
        }
        new_r_shares.insert(new_id, r_j);
    }

    // 3. New committee runs distributed `[L_R]` MPC + perturbation pool + `Y_R == G - B` check
    //    over mutually authenticated AEAD channels, returning `preserved_mpk` bit-for-bit untouched!
    let b_polys = unpack_poly_vec_mp12_30(&preserved_mpk.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
    let mut b_ntt_vec = vec![[NttPolyMp12::ZERO; VETKD_M1_MP12]; VETKD_K_MP12];
    for r in 0..VETKD_K_MP12 {
        for c in 0..VETKD_M1_MP12 {
            b_ntt_vec[r][c] = b_polys[r * VETKD_M1_MP12 + c].ntt();
        }
    }
    let b_ntt_shared: Box<[[NttPolyMp12; VETKD_M1_MP12]; VETKD_K_MP12]> =
        b_ntt_vec.into_boxed_slice().try_into().unwrap();

    let endpoints =
        build_scoped_aead_endpoints(chain_id, new_epoch, session_id, new_priv_ids, rng)?;
    let results: BTreeMap<NodeId, Result<DistributedMp12EpochMemberOut, String>> =
        std::thread::scope(|s| {
            let b_ntt_ref = &b_ntt_shared;
            let mut handles = Vec::with_capacity(endpoints.len());
            for (id, mut ep) in endpoints {
                let r_j = new_r_shares.remove(&id).unwrap();
                let mpk_clone = target_mpk.clone();
                let book = new_prf_books
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| PairwisePrfBook {
                        peer_seeds: BTreeMap::new(),
                    });
                let h = std::thread::Builder::new()
                    .name(format!("vetkd-reshare-{id}"))
                    .stack_size(2 * 1024 * 1024)
                    .spawn_scoped(s, move || {
                        finalize_mp12_epoch_from_r_share(
                            &mut ep,
                            new_epoch,
                            new_threshold,
                            pool_slots,
                            mpk_clone,
                            b_ntt_ref,
                            r_j,
                            book,
                        )
                    })
                    .expect("spawn vetkd-reshare thread");
                handles.push((id, h));
            }
            handles
                .into_iter()
                .map(|(id, h)| (id, h.join().expect("vetkd-reshare thread join")))
                .collect()
        });

    let mut replicas = BTreeMap::new();
    let mut coms_common: Option<BTreeMap<NodeId, [u8; 32]>> = None;
    for (id, res) in results {
        let out = res?;
        if out.mpk.rho_a != preserved_mpk.rho_a
            || out.mpk.b_packed != preserved_mpk.b_packed
            || out.mpk.mpk_digest != preserved_mpk.mpk_digest
            || out.mpk != target_mpk
        {
            return Err("RESHARE_MUTATED_MPK".into());
        }
        if let Some(ref exp_c) = coms_common {
            if exp_c != &out.all_member_commitments {
                return Err("VETKD_RESHARE_COMMITMENTS_DISAGREEMENT".into());
            }
        } else {
            coms_common = Some(out.all_member_commitments);
        }
        replicas.insert(id, out.replica_share);
    }
    Ok((target_mpk, replicas))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, center_mp12, client_decrypt_with_vetkd_share,
        derive_quorum_encrypted_vetkd_shares, generate_transport_keypair,
        replica_prove_standalone_vetkd_share_with_delta, verify_replica_vetkd_share_proof_with_delta,
        vetkd_ibe_encrypt,
    };

    fn make_peer_identities<R: Rng>(
        ids: &[NodeId],
        rng: &mut R,
    ) -> BTreeMap<NodeId, MpcPeerPrivateIdentity> {
        let mut out = BTreeMap::new();
        for &id in ids {
            let mut dsa_seed = [0u8; 32];
            let mut kem_seed = [0u8; 64];
            rng.fill(&mut dsa_seed);
            rng.fill(&mut kem_seed);
            out.insert(
                id,
                MpcPeerPrivateIdentity::from_seeds(id, &dsa_seed, &kem_seed),
            );
        }
        out
    }

    #[test]
    fn pinned_plan_three_of_five_agrees_and_recovers() {
        use qtn_core::pq_vetkd::{run_pq_vetkd_dkg_with_ids, ValidatedVetKdMpk};
        let mut rng = ChaCha20Rng::seed_from_u64(0x51544e);
        let ids = [1, 2, 3, 4, 5];
        let (original, _) =
            run_pq_vetkd_dkg_with_ids(1, 3, &ids, 1, &BTreeMap::new(), &mut rng).unwrap();
        let genesis = ValidatedVetKdMpk::try_new(original).unwrap();
        let nodes = make_peer_identities(&ids, &mut rng);
        for disagree in [true, false] {
            let endpoints =
                build_scoped_aead_endpoints("plan", 1, [20 + u8::from(disagree); 32], &nodes, &mut rng)
                    .unwrap();
            let results = std::thread::scope(|scope| {
                let handles: Vec<_> = endpoints
                    .into_iter()
                    .map(|(id, mut channel)| {
                        let plan = [11 + u8::from(disagree && id == 3); 32];
                        let master = &genesis;
                        scope.spawn(move || {
                            run_participant_mp12_trapdoor_dkg_for_plan(
                                &mut channel,
                                1,
                                3,
                                1,
                                PairwisePrfBook {
                                    peer_seeds: BTreeMap::new(),
                                },
                                plan,
                                master,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            if disagree {
                assert!(results
                    .iter()
                    .all(|r| matches!(r,Err(e) if e=="VETKD_DKG_PLAN_MISMATCH")));
                continue;
            }
            let outputs = results.into_iter().collect::<Result<Vec<_>, _>>().unwrap();
            let mpk = outputs[0].mpk.clone();
            assert_eq!(mpk.rho_a, genesis.raw_mpk().rho_a);
            assert_ne!(mpk.master_key_id().unwrap(), genesis.master_key_id());
            assert!(
                outputs
                    .iter()
                    .all(|v| v.mpk == mpk
                        && v.all_member_commitments == outputs[0].all_member_commitments)
            );
            let reps = outputs
                .into_iter()
                .map(|v| (v.replica_share.node_id, v.replica_share))
                .collect();
            let ct = vetkd_ibe_encrypt(&mpk, "test", "identity", b"new plan", &mut rng);
            let (tpk, tsk) = generate_transport_keypair(&mut rng);
            let (shares, _) = derive_quorum_encrypted_vetkd_shares(
                &reps,
                &[1, 3, 5],
                1,
                0,
                "test",
                "identity",
                None,
                &tpk,
                &mut rng,
            )
            .unwrap();
            let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
            assert_eq!(
                client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap(),
                b"new plan"
            );
        }
    }

    #[test]
    fn dealerless_aead_mp12_dkg_and_zero_norm_growth_reshare_with_node_id_gt_20_and_stark() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x2026_3A20);

        // 1. Epoch 1: Dealerless AEAD Trapdoor DKG (`3-of-5` with `NodeId > 20`: `[3, 9, 14, 23, 31]`)!
        let epoch1_ids = [3u32, 9, 14, 23, 31];
        let priv1 = make_peer_identities(&epoch1_ids, &mut rng);
        let (mpk1, reps1) = run_distributed_mp12_trapdoor_dkg_aead(
            "qtn-v3-vetkd-aead",
            1,
            3,
            2,
            [0xA1u8; 32],
            &priv1,
            &BTreeMap::new(),
            &mut rng,
        )
        .expect("dealerless AEAD Module-MP12 trapdoor DKG");

        // Verify underlying shared trapdoor `R` satisfies `||R||_∞ <= 2` (`U[-2, 2]`)!
        let basis1 = [3u32, 14, 31];
        let lam1 = lagrange_mp12_at_zero(&basis1).unwrap();
        let mut max_r_norm = 0i32;
        for l in 0..VETKD_M0_MP12 {
            for c in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    let mut sum = 0u32;
                    for &id in &basis1 {
                        sum = add_mp12_fast(sum, mul_fast_mp12(lam1[&id], reps1[&id].r_trap_share[l][c][m]));
                    }
                    max_r_norm = max_r_norm.max(center_mp12(sum).abs());
                }
            }
        }
        assert_eq!(max_r_norm, 2, "dealerless trapdoor R must lie strictly in [-2, 2]");

        // Encrypt ciphertext offline under `mpk1` BEFORE Epoch-2 rotation!
        let scope = "self:mp12_aead_dkg";
        let identity = "cross-epoch-sealed-doc";
        let ct_epoch1 = vetkd_ibe_encrypt(
            &mpk1,
            scope,
            identity,
            b"dealerless-mp12-reshare-payload",
            &mut rng,
        );

        // 2. Rotate `3-of-5` -> `4-of-6` (`[5, 14, 21, 27, 34, 42]`, multiple `NodeId > 20`!)
        //    from quorum `{3, 14, 31}` via `ML-KEM-768` + `ML-DSA-65` + `ChaCha20-Poly1305`:
        let old_quorum: BTreeMap<NodeId, ReplicaVetKdShare> = basis1
            .into_iter()
            .map(|id| (id, reps1[&id].clone()))
            .collect();
        let epoch2_ids = [5u32, 14, 21, 27, 34, 42];
        let priv2 = make_peer_identities(&epoch2_ids, &mut rng);
        let (mpk2, reps2) = run_distributed_mp12_trapdoor_reshare_aead(
            "qtn-v3-vetkd-aead",
            &old_quorum,
            &priv1,
            2,
            4,
            2,
            [0xB2u8; 32],
            &priv2,
            &BTreeMap::new(),
            &mut rng,
        )
        .expect("zero-norm-growth cross-epoch trapdoor reshare");

        // Cryptographic `MPK` (`rho_a, b_packed, mpk_digest, master_key_id`) MUST be 100% invariant,
        // while active committee metadata `(threshold, num_parties)` updates to `(4, 6)` (`V05`)!
        assert_eq!(mpk1.rho_a, mpk2.rho_a);
        assert_eq!(mpk1.b_packed, mpk2.b_packed);
        assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
        assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
        assert_eq!((mpk2.threshold, mpk2.num_parties, mpk2.dealer_count), (4, 6, 3));

        // Verify zero norm growth on `R` in Epoch 2 (`||R_epoch2||_∞ == 2`)!
        let quorum2 = [5u32, 21, 27, 42];
        let lam2 = lagrange_mp12_at_zero(&quorum2).unwrap();
        for l in 0..VETKD_M0_MP12 {
            for c in 0..VETKD_M1_MP12 {
                for m in 0..MP12_N {
                    let mut sum2 = 0u32;
                    for &id in &quorum2 {
                        sum2 = add_mp12_fast(
                            sum2,
                            mul_fast_mp12(lam2[&id], reps2[&id].r_trap_share[l][c][m]),
                        );
                    }
                    assert!(center_mp12(sum2).abs() <= 2);
                }
            }
        }

        // 3. Extract `sk_id` in Epoch 2 from `{5, 21, 27, 42}` via 3-step Distributed Secret `SampleG`,
        //    verify a full `VetKdExtractShareAir` dispute STARK proof on `NodeId = 42 > 20`, and decrypt!
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let (shares2, delta_z2) = derive_quorum_encrypted_vetkd_shares(
            &reps2,
            &quorum2,
            1,
            0,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let anchor_com42 = reps2[&42].public_anchor.anchor_commitment(2, 42).unwrap();
        let dispute_share42 = replica_prove_standalone_vetkd_share_with_delta(
            &reps2[&42],
            &quorum2,
            1,
            0,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &delta_z2,
            &mut rng,
        )
        .unwrap();
        verify_replica_vetkd_share_proof_with_delta(
            &mpk2,
            2,
            &anchor_com42,
            &quorum2,
            1,
            0,
            scope,
            identity,
            &tpk,
            &delta_z2,
            &dispute_share42,
        )
        .unwrap();
        let agg2 = aggregate_encrypted_vetkd_shares(&shares2, 4).unwrap();
        let pt = client_decrypt_with_vetkd_share(&mpk2, &tsk, &ct_epoch1, &agg2).unwrap();
        assert_eq!(pt, b"dealerless-mp12-reshare-payload");

        // 4. Epoch 3 (`4-of-6` -> `3-of-4` `[7, 19, 28, 45]`): verify under-quorum (3 < 4) is
        //    rejected (`V05`!) and full 4-dealer quorum succeeds and decrypts `ct_epoch1`!
        let under_quorum2: BTreeMap<NodeId, ReplicaVetKdShare> = [5u32, 21, 27]
            .into_iter()
            .map(|id| (id, reps2[&id].clone()))
            .collect();
        let epoch3_ids = [7u32, 19, 28, 45];
        let priv3 = make_peer_identities(&epoch3_ids, &mut rng);
        assert!(run_distributed_mp12_trapdoor_reshare_aead(
            "qtn-v3-vetkd-aead",
            &under_quorum2,
            &priv2,
            3,
            3,
            1,
            [0xC3u8; 32],
            &priv3,
            &BTreeMap::new(),
            &mut rng,
        )
        .is_err());

        let full_quorum2: BTreeMap<NodeId, ReplicaVetKdShare> = quorum2
            .into_iter()
            .map(|id| (id, reps2[&id].clone()))
            .collect();
        let (mpk3, reps3) = run_distributed_mp12_trapdoor_reshare_aead(
            "qtn-v3-vetkd-aead",
            &full_quorum2,
            &priv2,
            3,
            3,
            1,
            [0xC4u8; 32],
            &priv3,
            &BTreeMap::new(),
            &mut rng,
        )
        .expect("epoch-3 4/6 -> 3/4 reshare must use updated epoch-2 threshold = 4");
        assert_eq!(mpk1.master_key_id().unwrap(), mpk3.master_key_id().unwrap());
        assert_eq!((mpk3.threshold, mpk3.num_parties, mpk3.dealer_count), (3, 4, 4));
        let quorum3 = [7u32, 28, 45];
        let (shares3, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            &quorum3,
            1,
            0,
            scope,
            identity,
            Some(&ct_epoch1),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg3 = aggregate_encrypted_vetkd_shares(&shares3, 3).unwrap();
        assert_eq!(
            client_decrypt_with_vetkd_share(&mpk3, &tsk, &ct_epoch1, &agg3).unwrap(),
            b"dealerless-mp12-reshare-payload"
        );
    }

    #[test]
    fn cached_epoch_factor_refills_after_vault_reload() {
        use qtn_core::pq_vetkd::{
            replica_vetkd_share_from_vault_bytes, replica_vetkd_share_to_vault_bytes, SecretMatrix,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(876);
        let ids = [3, 9, 14, 23, 31];
        let keys = make_peer_identities(&ids, &mut rng);
        let (master, reps) = run_distributed_mp12_trapdoor_dkg_aead(
            "refill",
            1,
            3,
            1,
            [91; 32],
            &keys,
            &BTreeMap::new(),
            &mut rng,
        )
        .unwrap();
        let mut reloaded = BTreeMap::new();
        for (&id, rep) in &reps {
            let raw = replica_vetkd_share_to_vault_bytes(rep);
            let decoded =
                replica_vetkd_share_from_vault_bytes(id, 1, &master, &raw, rep.prf_book.clone())
                    .unwrap();
            assert!(rep.lr_q2_share.as_deref() == decoded.lr_q2_share.as_deref());
            reloaded.insert(id, decoded);
        }
        let mut timings = Vec::new();
        for cached in [false, true] {
            let eps = build_scoped_aead_endpoints(
                "refill",
                1,
                [92 + u8::from(cached); 32],
                &keys,
                &mut rng,
            )
            .unwrap();
            let start = std::time::Instant::now();
            let outputs = std::thread::scope(|scope| {
                let mut handles = vec![];
                for (id, mut ep) in eps {
                    let r = &reloaded[&id];
                    let mpk = &master;
                    handles.push(scope.spawn(move || {
                        let fresh;
                        let lr = if cached {
                            r.lr_q2_share.as_deref().unwrap()
                        } else {
                            fresh = SecretMatrix(
                                run_schur_factor_lr_mpc(&mut ep, 2, 2, &r.r_trap_share).unwrap(),
                            );
                            &*fresh
                        };
                        let (slots, public) = run_offline_perturbation_pool_replenish_mpc(
                            &mut ep,
                            1,
                            3,
                            1,
                            1,
                            mpk,
                            &r.r_trap_share,
                            lr,
                        )
                        .unwrap();
                        assert_eq!(slots[&1].v_off_packed, public[&1].as_slice());
                        public
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            timings.push(start.elapsed());
            assert!(outputs.windows(2).all(|w| w[0] == w[1]));
        }
        eprintln!(
            "3-of-5 one slot cold={:?} cached={:?} speedup={:.2}x",
            timings[0],
            timings[1],
            timings[0].as_secs_f64() / timings[1].as_secs_f64()
        );
    }

    #[test]
    fn three_epoch_9_of_13_to_11_of_16_to_8_of_12_reshare_updates_quorum_and_preserves_mpk() {
        use qtn_core::pq_vetkd::{reshare_pq_vetkd_committee_with_ids, run_pq_vetkd_dkg_with_ids};
        use qtn_core::shamir::setup_pairwise_prf_network_for_ids;
        use rand::SeedableRng;
        use rand_chacha::ChaCha20Rng;

        let mut rng = ChaCha20Rng::seed_from_u64(0x9131_1168);
        let ids1: Vec<NodeId> = (1..=13).collect();
        let prf1 = setup_pairwise_prf_network_for_ids(&ids1, &mut rng);
        let (mpk1, reps1) = run_pq_vetkd_dkg_with_ids(1, 9, &ids1, 1, &prf1, &mut rng).unwrap();
        let ct = vetkd_ibe_encrypt(&mpk1, "chain:qtn|s", "alice", b"three-epoch-9-11-8", &mut rng);

        // Epoch 1 -> Epoch 2 (`9/13 -> 11/16`, with NodeIds > 20):
        let q1: BTreeMap<NodeId, ReplicaVetKdShare> = (1..=9u32)
            .map(|id| (id, reps1[&id].clone()))
            .collect();
        let ids2: Vec<NodeId> = vec![1, 2, 3, 5, 7, 9, 11, 13, 15, 18, 21, 24, 27, 30, 33, 36];
        let prf2 = setup_pairwise_prf_network_for_ids(&ids2, &mut rng);
        let (mpk2, reps2) =
            reshare_pq_vetkd_committee_with_ids(&q1, 2, 11, &ids2, 1, &prf2, &mut rng).unwrap();
        assert_eq!(mpk1.master_key_id().unwrap(), mpk2.master_key_id().unwrap());
        assert_eq!((mpk2.threshold, mpk2.num_parties), (11, 16));

        // Epoch 2 -> Epoch 3 (`11/16 -> 8/12`): 9 dealers MUST fail (`9 < 11`), 11 dealers MUST succeed!
        let under_q2: BTreeMap<NodeId, ReplicaVetKdShare> = ids2[..9]
            .iter()
            .map(|&id| (id, reps2[&id].clone()))
            .collect();
        let ids3: Vec<NodeId> = vec![2, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44];
        let prf3 = setup_pairwise_prf_network_for_ids(&ids3, &mut rng);
        assert!(reshare_pq_vetkd_committee_with_ids(&under_q2, 3, 8, &ids3, 1, &prf3, &mut rng).is_err());

        let q2: BTreeMap<NodeId, ReplicaVetKdShare> = ids2[..11]
            .iter()
            .map(|&id| (id, reps2[&id].clone()))
            .collect();
        let (mpk3, reps3) =
            reshare_pq_vetkd_committee_with_ids(&q2, 3, 8, &ids3, 1, &prf3, &mut rng).unwrap();
        assert_eq!(mpk1.master_key_id().unwrap(), mpk3.master_key_id().unwrap());
        assert_eq!((mpk3.threshold, mpk3.num_parties), (8, 12));

        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let signers3 = &ids3[..8];
        let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            signers3,
            1,
            0,
            "chain:qtn|s",
            "alice",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 8).unwrap();
        assert_eq!(
            client_decrypt_with_vetkd_share(&mpk3, &tsk, &ct, &agg).unwrap(),
            b"three-epoch-9-11-8"
        );
    }
}
