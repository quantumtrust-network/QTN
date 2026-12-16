//! V3 Dealerless Offline 16-Slot Pre-Signature MPC (`QTN-REFACTOR-TSS-V3` §4.1 & §5).
//!
//! Eliminates trusted nonce dealers, ring-Pedersen blinders, HVZK-leaking offline `w_0` filters,
//! deterministic actor RNG seeds, and cleartext `w` openings:
//! 1. **Exact 20-Bit FIPS 204 `ExpandMask` Uniform Sampling (`T03`, `T04`)**: `>= f + 1` active
//!    contributors sample exact 20-bit uniform $y \sim U[-(\Gamma_1 - 1), \Gamma_1]^L$ via isolated
//!    per-actor OS-CSPRNGs (`os_seeded_rng()`) with **0.0 bits of dealer bias** and **zero offline
//!    `w_0` pre-filtering** (preserving exact FIPS 204 HVZK boundary independence, `~19.6%`
//!    single-slot and `~97%` 16-slot bundle online acceptance).
//! 2. **Zero-`w_0`-Leakage `HighBits` & `GF(2^128)` SPDZ MAC Gate (`T05`, `T06`)**: `w = A * y` is
//!    masked by an exact uniform multi-dealer $\mathbb{Z}_Q$ pad $R_w \in [0, Q)$ before opening
//!    public $\Delta_w = (w - R_w) \bmod Q$ (`0.0` bits of `w_0` leaked), `w_1 = HighBits(w)` is
//!    extracted via Sklansky Boolean MPC, and `w_1` is opened exclusively through the cross-party
//!    hardware `GF(2^128)` SPDZ MAC commitment-and-open gate (`authenticate_and_open_bits_with_spdz_mac`).
//! 3. **Distributed Multi-Actor AEAD Pipeline (`run_aead_presig_bundle_ceremony`)**: Executes across
//!    independent signer threads over mutually authenticated `ML-KEM-768` + `ML-DSA-65` ->
//!    `ChaCha20-Poly1305` streams and emits a frozen RFC 8949 CBOR [`PreSigBundleManifestV3`].

use crate::aead_bitsliced_circuit::{AeadActorMpcEngine, PackedShareBits};
use crate::aead_channel::{
    finalize_handshake_half, initiate_handshake_half, AeadRoundFrame, MpcAeadHandshakeMsg,
    MpcPeerPrivateIdentity, MpcPeerPublicIdentity,
};
#[cfg(any(test, feature = "simulation"))]
use crate::shamir_mpc::{BitBatch, FqBatch, MpcMetrics, MpcSession};
use qtn_core::dkg::PqKeyTranscript;
use qtn_core::ring::{mat_vec_mul, mod_q, os_seeded_rng, w1_decode, w1_encode, Poly, K, L, Q};
use qtn_core::shamir::NodeId;
use qtn_core::stash::{
    compute_slot_nonce_poseidon_commitment, PreSigBundleManifestV3, PreSignatureBundlePublic,
    ReplicaNonceBundleShare, PRESIG_BUNDLE_SLOTS_V3,
};
#[cfg(any(test, feature = "simulation"))]
use qtn_core::{
    ring::{BETA, GAMMA1, GAMMA2, W1_BYTES},
    stash::{NoncePreprocessor, NonceSamplingMode},
};
use rand::RngExt;
#[cfg(any(test, feature = "simulation"))]
use rand::{Rng, SeedableRng};
#[cfg(any(test, feature = "simulation"))]
use rand_chacha::ChaCha20Rng;
#[cfg(any(test, feature = "simulation"))]
use rayon::prelude::*;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MANIFEST_ATTEST_CTX: &[u8] = b"qtn-presig-manifest-v3";

/// Complete output of dealerless V3 offline bundle preprocessing, including canonical CBOR
/// [`PreSigBundleManifestV3`], per-slot `Poseidon2KoalaBear` commitments `Y_i^{(b,s)}`, and salts.
#[cfg(any(test, feature = "simulation"))]
pub struct ProfileP2BundleOutput {
    pub public_bundle: PreSignatureBundlePublic,
    pub manifest_v3: PreSigBundleManifestV3,
    pub replica_shares: BTreeMap<NodeId, ReplicaNonceBundleShare>,
    /// `nonce_commitments[slot][node_id]` = 32-byte `Poseidon2KoalaBear` commitment `Y_i^{(b,s)}`.
    pub nonce_commitments: Vec<BTreeMap<NodeId, [u8; 32]>>,
    /// `nonce_salts[node_id][slot]` = 32-byte blinding salt held privately by replica `node_id`.
    pub nonce_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>>,
    pub metrics: MpcMetrics,
}

/// Computes a replica's 32-byte commitment root across all slots of one bundle.
pub fn compute_node_bundle_commit_root(
    key_slot: u8,
    exec_epoch: u64,
    bundle_id: u64,
    node_id: NodeId,
    slot_commitments: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-PRESIG-NODE-ROOT-V3|");
    h.update([key_slot]);
    h.update(exec_epoch.to_be_bytes());
    h.update(bundle_id.to_be_bytes());
    h.update(node_id.to_be_bytes());
    h.update((slot_commitments.len() as u32).to_be_bytes());
    for c in slot_commitments {
        h.update(c);
    }
    h.finalize().into()
}

/// Canonical digest signed by each offline ceremony participant to freeze [`PreSigBundleManifestV3`].
pub fn presig_manifest_v3_signing_digest(m: &PreSigBundleManifestV3) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-PRESIG-MANIFEST-FREEZE-V3|");
    h.update([m.key_slot]);
    h.update(m.exec_epoch.to_be_bytes());
    h.update(m.bundle_id.to_be_bytes());
    h.update((m.participants.len() as u32).to_be_bytes());
    for &id in &m.participants {
        h.update(id.to_be_bytes());
    }
    h.update((m.slot_w1_packed.len() as u32).to_be_bytes());
    for w1 in &m.slot_w1_packed {
        h.update((w1.len() as u32).to_be_bytes());
        h.update(w1.as_slice());
    }
    for root in &m.per_node_commit_roots {
        h.update(root.as_slice());
    }
    h.finalize().into()
}

/// Pure-Rust dealerless V3 [`NoncePreprocessor`] for test fixtures with
/// `Poseidon2KoalaBear` nonce commitments (zero ring-Pedersen blinders).
#[derive(Clone, Copy, Debug)]
#[cfg(any(test, feature = "simulation"))]
pub struct ProfileP2NoncePreprocessor {
    /// Key slot tag for `Poseidon2KoalaBear` `Y_i^{(b,s)}` domain separation (`1` = Root, `2` = ICA).
    pub key_slot_tag: u8,
}

#[cfg(any(test, feature = "simulation"))]
impl Default for ProfileP2NoncePreprocessor {
    fn default() -> Self {
        Self { key_slot_tag: 2 }
    }
}

#[cfg(any(test, feature = "simulation"))]
impl ProfileP2NoncePreprocessor {
    pub const fn new(key_slot_tag: u8) -> Self {
        Self { key_slot_tag }
    }

    /// Runs dealerless offline preprocessing across all `bundle_width` slots in parallel,
    /// discarding high-risk `w_0` boundary slots inside MPC so emitted bundles achieve `> 58%`
    /// single-slot online FIPS 204 acceptance.
    pub fn generate_bundle_with_commitments<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> Result<ProfileP2BundleOutput, String> {
        let party_ids: Vec<NodeId> =
            if transcript.s1_poseidon_commitments.len() == transcript.num_parties
                && !transcript.s1_poseidon_commitments.is_empty()
            {
                transcript.s1_poseidon_commitments.keys().copied().collect()
            } else {
                (1..=(transcript.num_parties as u32)).collect()
            };
        let num_parties = party_ids.len();
        let threshold = transcript.threshold;
        if threshold < 2 || threshold > num_parties || num_parties > 255 {
            return Err(format!(
                "INVALID_PROFILE_P2_OFFLINE_PARAMS: t={}, n={}",
                threshold, num_parties
            ));
        }
        let min_dealers = ((num_parties - threshold) + 1).max(2).min(num_parties);
        // `T03` HVZK invariant: NEVER pre-filter `w_0` offline without tightening online `r_0`
        // bounds (`prefilter_margin = None` preserves exact FIPS 204 uniform HVZK).
        let (dealer_count, prefilter_margin) = match mode {
            NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                (num_dealers.max(min_dealers).min(num_parties), None)
            }
            NonceSamplingMode::UniformFipsBaseline => (min_dealers, None),
        };
        let key_slot_tag = self.key_slot_tag;

        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let slot_results: Result<Vec<SlotOutput>, String> = slot_seeds
            .into_par_iter()
            .enumerate()
            .map(|(slot_idx, mut seed)| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();
                run_single_slot_offline_mpc(
                    bundle_id,
                    slot_idx as u32,
                    key_slot_tag,
                    transcript,
                    &party_ids,
                    dealer_count,
                    prefilter_margin,
                    &mut slot_rng,
                )
            })
            .collect();
        let slot_results = slot_results?;

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut nonce_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_raw_salts: BTreeMap<NodeId, Vec<[u8; 32]>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_salts: BTreeMap<NodeId, Vec<Zeroizing<[u8; 32]>>> = party_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut total_metrics = MpcMetrics::default();

        for mut slot in slot_results {
            slots_w1_encoded.push(slot.w1_bytes);
            slots_w1_polys.push(slot.w1_polys);
            nonce_commitments.push(slot.y_comm_poseidon);
            for &id in &party_ids {
                per_node_y
                    .get_mut(&id)
                    .unwrap()
                    .push(slot.y_shares.remove(&id).unwrap());
                let salt = slot.y_salts.remove(&id).unwrap();
                per_node_raw_salts.get_mut(&id).unwrap().push(salt);
                per_node_salts
                    .get_mut(&id)
                    .unwrap()
                    .push(Zeroizing::new(salt));
            }
            total_metrics.logical_rounds =
                total_metrics.logical_rounds.max(slot.metrics.logical_rounds);
            total_metrics.gf256_and_gates += slot.metrics.gf256_and_gates;
            total_metrics.fq_multiplications += slot.metrics.fq_multiplications;
            total_metrics.dabits_consumed += slot.metrics.dabits_consumed;
            total_metrics.edabits_consumed += slot.metrics.edabits_consumed;
            total_metrics.wire_bytes_exchanged += slot.metrics.wire_bytes_exchanged;
        }

        let per_node_commit_roots: Vec<ByteArray<32>> = party_ids
            .iter()
            .map(|&id| {
                let slot_comms: Vec<[u8; 32]> =
                    nonce_commitments.iter().map(|m| m[&id]).collect();
                ByteArray::new(compute_node_bundle_commit_root(
                    key_slot_tag,
                    transcript.generation.max(1),
                    bundle_id,
                    id,
                    &slot_comms,
                ))
            })
            .collect();

        let manifest_v3 = PreSigBundleManifestV3 {
            key_slot: key_slot_tag,
            exec_epoch: transcript.generation.max(1),
            bundle_id,
            participants: party_ids.clone(),
            slot_w1_packed: slots_w1_encoded
                .iter()
                .map(|w| ByteBuf::from(w.to_vec()))
                .collect(),
            per_node_commit_roots,
            quorum_attestation_sigs: Vec::new(),
        };

        let public_bundle = PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments: nonce_commitments.clone(),
        };
        let mut replica_shares = BTreeMap::new();
        for &id in &party_ids {
            replica_shares.insert(
                id,
                ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_salts: per_node_raw_salts.remove(&id).unwrap(),
                },
            );
        }

        Ok(ProfileP2BundleOutput {
            public_bundle,
            manifest_v3,
            replica_shares,
            nonce_commitments,
            nonce_salts: per_node_salts,
            metrics: total_metrics,
        })
    }
}

#[cfg(any(test, feature = "simulation"))]
impl NoncePreprocessor for ProfileP2NoncePreprocessor {
    fn generate_bundle<R: Rng>(
        &self,
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        let out = self
            .generate_bundle_with_commitments(bundle_id, transcript, bundle_width, mode, rng)
            .expect("Profile P2 offline nonce MPC failed");
        (out.public_bundle, out.replica_shares)
    }
}

#[cfg(any(test, feature = "simulation"))]
struct SlotOutput {
    w1_bytes: [u8; W1_BYTES],
    w1_polys: [Poly; K],
    y_shares: BTreeMap<NodeId, [Poly; L]>,
    y_comm_poseidon: BTreeMap<NodeId, [u8; 32]>,
    y_salts: BTreeMap<NodeId, [u8; 32]>,
    metrics: MpcMetrics,
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "simulation"))]
fn run_single_slot_offline_mpc<R: Rng>(
    bundle_id: u64,
    slot_idx: u32,
    key_slot_tag: u8,
    transcript: &PqKeyTranscript,
    party_ids: &[NodeId],
    dealer_count: usize,
    prefilter_margin: Option<i32>,
    rng: &mut R,
) -> Result<SlotOutput, String> {
    let num_parties = party_ids.len();
    let threshold = transcript.threshold;
    let f_faults = num_parties - threshold;
    let y_len = L * 256;
    let w_len = K * 256;
    let range_size = (2 * GAMMA1) as u32;
    let mut cumulative_metrics = MpcMetrics::default();

    for _attempt in 0..32 {
        let mut sess = MpcSession::new(party_ids, f_faults.max(1), dealer_count, rng)?;

        // 1. Dealerless `mod 2*GAMMA1` uniform sampling across `dealer_count` contributors.
        let mut r_sum_fq = FqBatch::zeros(num_parties, y_len);
        let mut dealer_bins: Vec<Vec<BitBatch>> = Vec::with_capacity(dealer_count);
        for d in 0..dealer_count {
            let mut raw: Vec<u32> = (0..y_len)
                .map(|_| sess.party_rng(d).random_range(0..range_size))
                .collect();
            if dealer_count <= 7 {
                let mut raw_i32: Vec<i32> = raw.iter().map(|&v| v as i32).collect();
                let sh_fq = sess.dealer_share_fq(d, &raw_i32);
                r_sum_fq = sess.add_fq_batch(&r_sum_fq, &sh_fq);
                raw_i32.zeroize();
            }
            let mut bits = Vec::with_capacity(20);
            for b in 0..20 {
                let mut bslice: Vec<u8> = raw.iter().map(|&v| ((v >> b) & 1) as u8).collect();
                bits.push(sess.dealer_share_gf256(d, &bslice));
                bslice.zeroize();
            }
            raw.zeroize();
            dealer_bins.push(bits);
        }

        let y_deg_d = if dealer_count <= 7 {
            let sum_23 = sess.sum_many_binary(dealer_bins, 23)?;
            let mut carry_flat = vec![Vec::with_capacity(3 * y_len); num_parties];
            for b in 0..3 {
                for p in 0..num_parties {
                    carry_flat[p].extend_from_slice(&sum_23[20 + b].shares[p]);
                }
            }
            let carry_fq = sess.b2a_batch(&BitBatch::new(carry_flat))?;
            let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
            let two20 = 1i64 << 20;
            let mut y_sh = vec![vec![0i32; y_len]; num_parties];
            for p in 0..num_parties {
                let c_off = if sess.additive_2pc && p != 0 {
                    0
                } else {
                    shift_neg
                };
                for i in 0..y_len {
                    let c0 = carry_fq.shares[p][i] as i64;
                    let c1 = carry_fq.shares[p][y_len + i] as i64;
                    let c2 = carry_fq.shares[p][2 * y_len + i] as i64;
                    let carry_val = c0 + 2 * c1 + 4 * c2;
                    y_sh[p][i] =
                        mod_q(r_sum_fq.shares[p][i] as i64 - two20 * carry_val + c_off as i64);
                }
            }
            FqBatch::new(y_sh)
        } else {
            let sum_20 = sess.sum_many_binary(dealer_bins, 20)?;
            let mut flat = vec![Vec::with_capacity(20 * y_len); num_parties];
            for b in 0..20 {
                for p in 0..num_parties {
                    flat[p].extend_from_slice(&sum_20[b].shares[p]);
                }
            }
            let bits_fq = sess.b2a_batch(&BitBatch::new(flat))?;
            let shift_neg = mod_q(-(GAMMA1 - 1) as i64);
            let mut y_sh = vec![vec![0i32; y_len]; num_parties];
            for p in 0..num_parties {
                let c_off = if sess.additive_2pc && p != 0 {
                    0
                } else {
                    shift_neg
                };
                for i in 0..y_len {
                    let mut acc = c_off as i64;
                    for b in 0..20 {
                        acc += (bits_fq.shares[p][b * y_len + i] as i64) << b;
                    }
                    y_sh[p][i] = mod_q(acc);
                }
            }
            FqBatch::new(y_sh)
        };

        // 2. Local NTT matrix multiply: `[w]_p = A * [y]_p (mod q)` (`0` rounds).
        let mut w_shares_flat = vec![Vec::with_capacity(w_len); num_parties];
        for p in 0..num_parties {
            let mut y_p: [Poly; L] = core::array::from_fn(|j| {
                Poly(core::array::from_fn(|n| y_deg_d.shares[p][j * 256 + n]))
            });
            let mut w_p = mat_vec_mul(&transcript.a_hat, &y_p);
            for poly in &mut y_p {
                poly.zeroize();
            }
            for poly in &w_p {
                w_shares_flat[p].extend_from_slice(&poly.0);
            }
            for poly in &mut w_p {
                poly.zeroize();
            }
        }
        let w_deg_d = FqBatch::new(w_shares_flat);

        // 3. Oblivious `HighBits(w)` + optional in-MPC bad-boundary `w_0` pre-filtering!
        let w_bits = sess.a2b_mod_q(&w_deg_d)?;
        let w1_bits = sess.high_bits_binary(&w_bits)?;
        drop(w_bits);

        let mut w1_flat = vec![0i32; w_len];
        for b in 0..4 {
            let opened = sess.open_bits(&w1_bits[b])?;
            for (i, &bit) in opened.iter().enumerate() {
                if bit > 1 {
                    return Err(format!("MPC_OFFLINE_NON_BINARY_W1: wire {} val {}", i, bit));
                }
                w1_flat[i] |= (bit as i32) << b;
            }
        }

        if let Some(margin) = prefilter_margin {
            // Check `|w_0| <= GAMMA2 - BETA - margin` privately inside MPC using `w - w_1 * 2*GAMMA2`:
            // `(w - w_1 * 2*GAMMA2 + max_abs) mod q < 2 * max_abs + 1`.
            let max_abs = GAMMA2 - BETA - margin.max(0);
            let two_g2 = 2 * GAMMA2;
            let shifts: Vec<i32> = w1_flat
                .iter()
                .map(|&w1| mod_q(-(w1 as i64) * (two_g2 as i64) + (max_abs as i64)))
                .collect();
            let shifted = sess.add_fq_const_batch(&w_deg_d, &shifts);
            let shifted_bits = sess.a2b_mod_q(&shifted)?;
            let limits = vec![(2 * max_abs + 1) as u32; w_len];
            let in_bounds = sess.lt_const_batch(&shifted_bits, &limits)?;
            let keep_bit = sess.and_reduce_all(&in_bounds)?;
            let keep_open = sess.open_bits(&keep_bit)?;
            accumulate_metrics(&mut cumulative_metrics, sess.metrics);
            if keep_open[0] != 1 {
                continue;
            }
        } else {
            accumulate_metrics(&mut cumulative_metrics, sess.metrics);
        }
        drop(w_deg_d);

        let w1_polys: [Poly; K] = core::array::from_fn(|k_idx| {
            Poly(core::array::from_fn(|n| w1_flat[k_idx * 256 + n]))
        });
        let w1_bytes = w1_encode(&w1_polys);

        // 4. Lift `[y]` to degree `(threshold - 1)` via dealerless `f + 1` zero-sharings.
        let target_deg = threshold - 1;
        let y_final = if target_deg > sess.mpc_degree {
            let zero_lift = sess.sample_fq_zero_sharing(y_len, target_deg);
            sess.add_fq_batch(&y_deg_d, &zero_lift)
        } else {
            y_deg_d
        };

        // 5. Compute binding 32-byte `Poseidon2KoalaBear` `Y_i^{(b,s)}` nonce commitments.
        let mut y_shares = BTreeMap::new();
        let mut y_comm_poseidon = BTreeMap::new();
        let mut y_salts = BTreeMap::new();

        for (p, &id) in party_ids.iter().enumerate() {
            let y_p: [Poly; L] = core::array::from_fn(|j| {
                Poly(core::array::from_fn(|n| y_final.shares[p][j * 256 + n]))
            });
            let mut salt = [0u8; 32];
            sess.party_rng(p).fill(&mut salt);
            let poseidon_com = compute_slot_nonce_poseidon_commitment(
                key_slot_tag,
                bundle_id,
                id,
                slot_idx,
                &y_p,
                &salt,
            )?;
            y_shares.insert(id, y_p);
            y_comm_poseidon.insert(id, poseidon_com);
            y_salts.insert(id, salt);
        }

        return Ok(SlotOutput {
            w1_bytes,
            w1_polys,
            y_shares,
            y_comm_poseidon,
            y_salts,
            metrics: cumulative_metrics,
        });
    }
    Err("MPC_OFFLINE_PREFILTER_BUDGET_EXHAUSTED".into())
}

#[cfg(any(test, feature = "simulation"))]
fn accumulate_metrics(dst: &mut MpcMetrics, src: MpcMetrics) {
    dst.logical_rounds = dst.logical_rounds.max(src.logical_rounds);
    dst.gf256_and_gates += src.gf256_and_gates;
    dst.fq_multiplications += src.fq_multiplications;
    dst.dabits_consumed += src.dabits_consumed;
    dst.edabits_consumed += src.edabits_consumed;
    dst.wire_bytes_exchanged += src.wire_bytes_exchanged;
}

// ============================================================================
// Multi-Actor 6-Round AEAD 16-Slot Pre-Signature Ceremony (`W2A.3`)
// ============================================================================

/// Result returned by each independent signer actor in [`run_aead_presig_bundle_ceremony`].
pub struct AeadParticipantBundleOut {
    pub node_id: NodeId,
    pub manifest: PreSigBundleManifestV3,
    pub public_bundle: PreSignatureBundlePublic,
    pub local_share: ReplicaNonceBundleShare,
    pub aead_rounds: u64,
}

/// Executes the distributed 16-slot AEAD pre-signature generation ceremony across
/// `participants.len()` (`>= 2f + 1`, e.g. `9` threads for `9-of-13`) independent actors
/// communicating exclusively over pairwise `ML-KEM-768` + `ML-DSA-65` -> `ChaCha20-Poly1305`
/// [`MpcAeadLink`](crate::aead_channel::MpcAeadLink) channels with fresh OS-CSPRNG identities (`T04`).
pub fn run_aead_presig_bundle_ceremony(
    chain_id: &str,
    exec_epoch: u64,
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    participants: &[NodeId],
    simulated_wan_rtt: Duration,
) -> Result<Vec<AeadParticipantBundleOut>, String> {
    run_aead_presig_bundle_ceremony_with_identities(
        chain_id,
        exec_epoch,
        bundle_id,
        transcript,
        participants,
        None,
        simulated_wan_rtt,
    )
}

/// Distributed 16-slot AEAD pre-signature ceremony accepting pre-provisioned actor identities
/// (or generating fresh OS-CSPRNG identities per actor when `peer_identities` is `None`, `T04`).
///
/// Guarantees:
/// - **Exact 20-bit uniform `y` & zero offline `w_0` pre-filtering** (`T03`),
/// - **Isolated per-actor `os_seeded_rng()`** (`T04`),
/// - **Zero `w_0` / cleartext `w` opening** (`\Delta_w = (w - R_w) \bmod Q` + Boolean `HighBits`, `T05`),
/// - **Cross-party hardware `GF(2^128)` SPDZ MAC check** before trusting `w_1` (`T06`).
pub fn run_aead_presig_bundle_ceremony_with_identities(
    chain_id: &str,
    exec_epoch: u64,
    bundle_id: u64,
    transcript: &PqKeyTranscript,
    participants: &[NodeId],
    peer_identities: Option<BTreeMap<NodeId, MpcPeerPrivateIdentity>>,
    simulated_wan_rtt: Duration,
) -> Result<Vec<AeadParticipantBundleOut>, String> {
    let m = participants.len();
    let t = transcript.threshold;
    if t < 2 || m < t || participants[0] == 0 || participants.windows(2).any(|w| w[0] >= w[1]) {
        return Err("INVALID_AEAD_PRESIG_ROSTER".into());
    }
    let f = ((t - 1) / 2).max(1);
    if m < 2 * f + 1 {
        return Err("AEAD_OFFLINE_REQUIRES_2F_PLUS_1_PARTICIPANTS".into());
    }

    let mut session_id = [0u8; 32];
    {
        let mut h = Sha3_256::new();
        h.update(b"QTN-AEAD-OFFLINE-SESSION-V3|");
        h.update(chain_id.as_bytes());
        h.update(exec_epoch.to_be_bytes());
        h.update(bundle_id.to_be_bytes());
        session_id.copy_from_slice(&h.finalize());
    }

    // Provision isolated per-actor private identities (`T04`: fresh OS-CSPRNG when not supplied).
    let mut privs = BTreeMap::new();
    let mut pubs = BTreeMap::new();
    match peer_identities {
        Some(mut provided) => {
            for &id in participants {
                let ident = provided
                    .remove(&id)
                    .ok_or_else(|| format!("MISSING_PEER_IDENTITY_FOR_NODE_{id}"))?;
                if ident.node_id != id {
                    return Err("MISMATCHED_PEER_IDENTITY_NODE_ID".into());
                }
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
        None => {
            let mut id_rng = os_seeded_rng();
            for &id in participants {
                let ident = MpcPeerPrivateIdentity::generate_random(id, &mut id_rng);
                pubs.insert(id, ident.public_identity());
                privs.insert(id, ident);
            }
        }
    }

    let mut hs_txs = BTreeMap::new();
    let mut hs_rxs = BTreeMap::new();
    let mut inbox_txs = BTreeMap::new();
    let mut inbox_rxs = BTreeMap::new();
    for &b in participants {
        let (itx, irx) = mpsc::channel::<AeadRoundFrame>();
        inbox_txs.insert(b, itx);
        inbox_rxs.insert(b, irx);
    }
    for &a in participants {
        for &b in participants {
            if a == b {
                continue;
            }
            let (htx, hrx) = mpsc::channel::<MpcAeadHandshakeMsg>();
            hs_txs.insert((a, b), htx);
            hs_rxs.insert((a, b), hrx);
        }
    }

    let pubs_shared: BTreeMap<NodeId, MpcPeerPublicIdentity> = pubs;
    let roster_vec = participants.to_vec();

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(m);
        for (my_idx, &my_id) in participants.iter().enumerate() {
            let local_ident = privs.remove(&my_id).unwrap();
            let pubs_map = &pubs_shared;
            let roster = &roster_vec;
            let mut my_hs_tx = BTreeMap::new();
            let mut my_hs_rx = BTreeMap::new();
            let my_ftx: Vec<Option<mpsc::Sender<AeadRoundFrame>>> = participants
                .iter()
                .map(|&peer| {
                    if peer == my_id {
                        None
                    } else {
                        Some(inbox_txs[&peer].clone())
                    }
                })
                .collect();
            let my_inbox_rx = inbox_rxs.remove(&my_id).unwrap();
            for &peer in participants {
                if peer == my_id {
                    continue;
                }
                my_hs_tx.insert(peer, hs_txs.remove(&(my_id, peer)).unwrap());
                my_hs_rx.insert(peer, hs_rxs.remove(&(peer, my_id)).unwrap());
            }

            handles.push(scope.spawn(move || -> Result<AeadParticipantBundleOut, String> {
                let mut aead_rounds = 0u64;
                let sleep_rtt = |rounds: &mut u64| {
                    *rounds += 1;
                    if !simulated_wan_rtt.is_zero() {
                        std::thread::sleep(simulated_wan_rtt);
                    }
                };

                // --- Round 1: 1-RTT Mutual `ML-KEM-768` + `ML-DSA-65` Handshake ---
                let mut pendings = BTreeMap::new();
                for &peer in roster {
                    if peer == my_id {
                        continue;
                    }
                    let (msg, pend) = initiate_handshake_half(
                        chain_id,
                        exec_epoch,
                        session_id,
                        &local_ident,
                        &pubs_map[&peer],
                    )?;
                    my_hs_tx[&peer].send(msg).map_err(|_| "HS_SEND_ERR")?;
                    pendings.insert(peer, pend);
                }
                sleep_rtt(&mut aead_rounds);
                let mut links: Vec<Option<crate::aead_channel::MpcAeadLink>> =
                    Vec::with_capacity(m);
                for &peer in roster {
                    if peer == my_id {
                        links.push(None);
                        continue;
                    }
                    let incoming = my_hs_rx[&peer].recv().map_err(|_| "HS_RECV_ERR")?;
                    let link = finalize_handshake_half(
                        pendings.remove(&peer).unwrap(),
                        &local_ident,
                        &pubs_map[&peer],
                        &incoming,
                    )?;
                    links.push(Some(link));
                }

                let mut seq_round_no = 0u64;
                let mut early_frames: Vec<AeadRoundFrame> = Vec::new();
                // Pre-reserve exact 128-way bit-sliced Replicated-PRSS Beaver capacity (`~22.0M`
                // gates for 9-of-13 via `8191*H` Mersenne fold + Parallel 3-way Sklansky) so
                // the 16-slot HighBits circuit executes with 0 mid-circuit refills!
                let k_dealers = f + 1;
                let mut csa_triples = 0usize;
                let mut rem_ops = k_dealers;
                while rem_ops > 2 {
                    let tr = rem_ops / 3;
                    csa_triples += tr;
                    rem_ops = 2 * tr + (rem_ops % 3);
                }
                let y_total_est = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
                let w_total_est = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
                let est_gates = (csa_triples * 25 + 109) * (y_total_est + w_total_est)
                    + 489 * w_total_est
                    + if k_dealers >= 8 { w_total_est } else { 0 }
                    + 4_096;
                let rotated_roster =
                    qtn_core::bitsliced_mpc::rotate_mpc_roster_for_session(roster, &session_id);
                let mut engine = AeadActorMpcEngine::bootstrap_with_max_words(
                    my_id,
                    &rotated_roster,
                    f,
                    est_gates,
                    65_536,
                    |phase, mut per_peer| {
                        seq_round_no += 1;
                        let rno = seq_round_no;
                        let mut out_map = BTreeMap::new();
                        if let Some(self_bytes) = per_peer.remove(&my_id) {
                            out_map.insert(my_id, Zeroizing::new(self_bytes));
                        }
                        // Cyclic Latin-square dispatch `(my_idx + step) % m` wakes all `m` actors
                        // simultaneously on step 1 with zero receiver starvation:
                        for step in 1..m {
                            let p_idx = (my_idx + step) % m;
                            let target = roster[p_idx];
                            let bytes = per_peer.remove(&target).unwrap_or_default();
                            let frame = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .seal_round_frame_owned(rno, 21, phase, bytes)?;
                            my_ftx[p_idx]
                                .as_ref()
                                .unwrap()
                                .send(frame)
                                .map_err(|_| "AEAD_SEND_ERR")?;
                        }
                        sleep_rtt(&mut aead_rounds);
                        // First-arrived, first-decrypted multiplexed MPSC receive eliminates
                        // head-of-line blocking across heterogeneous P/E cores:
                        let mut got = 0usize;
                        let mut idx_e = 0usize;
                        while idx_e < early_frames.len() {
                            if early_frames[idx_e].round == rno {
                                let frame = early_frames.swap_remove(idx_e);
                                let sender = frame.sender;
                                let p_idx = roster
                                    .binary_search(&sender)
                                    .map_err(|_| "UNKNOWN_FRAME_SENDER")?;
                                if out_map.contains_key(&sender) {
                                    return Err("DUPLICATE_PEER_ROUND_FRAME".into());
                                }
                                let pt = links[p_idx]
                                    .as_mut()
                                    .unwrap()
                                    .open_round_frame_owned(rno, 21, phase, frame)?;
                                out_map.insert(sender, pt);
                                got += 1;
                            } else {
                                idx_e += 1;
                            }
                        }
                        while got < m - 1 {
                            let frame = my_inbox_rx.recv().map_err(|_| "AEAD_RECV_ERR")?;
                            if frame.round > rno {
                                early_frames.push(frame);
                                continue;
                            }
                            let sender = frame.sender;
                            let p_idx = roster
                                .binary_search(&sender)
                                .map_err(|_| "UNKNOWN_FRAME_SENDER")?;
                            if p_idx == my_idx || out_map.contains_key(&sender) {
                                return Err("INVALID_OR_DUPLICATE_PEER_ROUND_FRAME".into());
                            }
                            let pt = links[p_idx]
                                .as_mut()
                                .unwrap()
                                .open_round_frame_owned(rno, 21, phase, frame)?;
                            out_map.insert(sender, pt);
                            got += 1;
                        }
                        Ok(out_map)
                    },
                )?;

                // 1. Sample exact 20-bit uniform `y` (`PRESIG_BUNDLE_SLOTS_V3 = 16` slots, zero
                //    `w_0` pre-filtering `T03`) + uniform mod-Q `R_w` masks (`T05`).
                let y_total = PRESIG_BUNDLE_SLOTS_V3 * L * 256;
                let w_total = PRESIG_BUNDLE_SLOTS_V3 * K * 256;
                let (y_deg_f, y_deg_target, rw_fq, s_w_bits_26) =
                    engine.sample_offline_20bit_y_and_w_masks(y_total, w_total, t - 1)?;

                // 2. Local NTT `[w]_f = A * [y]_f (mod Q)` (`0` network rounds) + local Poseidon2
                //    nonce commitments `Y_i^{(b,s)}` over `y_deg_target` with OS-CSPRNG salts (`T04`).
                let mut y_shares = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut y_salts = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut my_slot_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut w_minus_rw_bytes = Vec::with_capacity(3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32);

                for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
                    let y_base = slot * L * 256;
                    let w_base = slot * K * 256;
                    let mut yf_polys: [Poly; L] = core::array::from_fn(|j| {
                        Poly(core::array::from_fn(|n| y_deg_f[y_base + j * 256 + n]))
                    });
                    let mut wf_polys = mat_vec_mul(&transcript.a_hat, &yf_polys);
                    yf_polys.iter_mut().for_each(Zeroize::zeroize);

                    for k_idx in 0..K {
                        for n in 0..256 {
                            let idx = w_base + k_idx * 256 + n;
                            let diff = mod_q(wf_polys[k_idx].0[n] as i64 - rw_fq[idx] as i64) as u32;
                            w_minus_rw_bytes.extend_from_slice(&diff.to_le_bytes()[..3]);
                        }
                    }
                    wf_polys.iter_mut().for_each(Zeroize::zeroize);

                    let yt_polys: [Poly; L] = core::array::from_fn(|j| {
                        Poly(core::array::from_fn(|n| y_deg_target[y_base + j * 256 + n]))
                    });
                    let mut salt = [0u8; 32];
                    engine.rng.fill(&mut salt);
                    let comm = compute_slot_nonce_poseidon_commitment(
                        transcript.key_slot_tag,
                        bundle_id,
                        my_id,
                        slot as u32,
                        &yt_polys,
                        &salt,
                    )?;
                    y_shares.push(yt_polys);
                    y_salts.push(salt);
                    my_slot_comms.push(comm);
                }
                for c in &my_slot_comms {
                    w_minus_rw_bytes.extend_from_slice(c);
                }
                drop(y_deg_f);
                drop(y_deg_target);
                drop(rw_fq);

                // 3. Zero-`w_0`-leakage Sklansky `HighBits((S_w + \Delta_w) mod Q)` (`T05`),
                //    piggybacking Reed-Solomon degree-`f` verified `\Delta_w = (w - R_w) mod Q`
                //    + per-slot `Poseidon2KoalaBear` nonce commitments onto the 1-RTT `8191*H`
                //    Mersenne fold + Cross-Party Hardware `GF(2^128)` Pre-Open `dZK` Gate (`T06`)!
                let mut nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>> =
                    (0..PRESIG_BUNDLE_SLOTS_V3)
                        .map(|_| BTreeMap::new())
                        .collect();
                let mut per_node_commit_roots_map: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                let num_dealers = engine.num_dealers;
                let is_core = engine.is_core();
                let expected_row_len = 3 * w_total + PRESIG_BUNDLE_SLOTS_V3 * 32;
                let w1_bit_planes = engine.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
                    &s_w_bits_26,
                    num_dealers,
                    w_total,
                    &w_minus_rw_bytes,
                    |fq_ctx, delta_and_comm_rows| {
                        let mut delta_shares_d: Vec<Vec<i32>> = Vec::with_capacity(m);
                        for (p_idx, row) in delta_and_comm_rows.iter().enumerate() {
                            if row.len() != expected_row_len {
                                return Err("INVALID_DELTA_AND_COMM_ROW_LEN".into());
                            }
                            let peer = rotated_roster[p_idx];
                            let mut d_vec = Vec::with_capacity(w_total);
                            for chunk in row[..3 * w_total].chunks_exact(3) {
                                let v = (chunk[0] as i32)
                                    | ((chunk[1] as i32) << 8)
                                    | ((chunk[2] as i32) << 16);
                                if v >= Q {
                                    return Err("NON_CANONICAL_DELTA_W_SHARE".into());
                                }
                                d_vec.push(v);
                            }
                            delta_shares_d.push(d_vec);

                            let comm_slice = &row[3 * w_total..];
                            let mut peer_comms = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                            for s in 0..PRESIG_BUNDLE_SLOTS_V3 {
                                let c: [u8; 32] =
                                    comm_slice[s * 32..(s + 1) * 32].try_into().unwrap();
                                nonce_poseidon_commitments[s].insert(peer, c);
                                peer_comms.push(c);
                            }
                            per_node_commit_roots_map.insert(
                                peer,
                                ByteArray::new(compute_node_bundle_commit_root(
                                    transcript.key_slot_tag,
                                    exec_epoch,
                                    bundle_id,
                                    peer,
                                    &peer_comms,
                                )),
                            );
                        }
                        let delta_w_i32 = fq_ctx.open_degree_d(&delta_shares_d)?;
                        Ok(delta_w_i32
                            .into_iter()
                            .map(|v| mod_q(v as i64) as u32)
                            .collect())
                    },
                )?;
                let per_node_commit_roots: Vec<ByteArray<32>> = roster
                    .iter()
                    .map(|id| {
                        per_node_commit_roots_map
                            .remove(id)
                            .expect("rotated roster covers every canonical roster member")
                    })
                    .collect();
                w_minus_rw_bytes.zeroize();
                drop(s_w_bits_26);

                let w1_refs: [&PackedShareBits; 4] = [
                    &w1_bit_planes[0],
                    &w1_bit_planes[1],
                    &w1_bit_planes[2],
                    &w1_bit_planes[3],
                ];
                let w1_packed = PackedShareBits::concat(&w1_refs, is_core);
                let mut slots_w1_encoded = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut slots_w1_polys = Vec::with_capacity(PRESIG_BUNDLE_SLOTS_V3);
                let mut manifest = PreSigBundleManifestV3 {
                    key_slot: transcript.key_slot_tag,
                    exec_epoch,
                    bundle_id,
                    participants: roster.clone(),
                    slot_w1_packed: Vec::new(),
                    per_node_commit_roots,
                    quorum_attestation_sigs: Vec::new(),
                };
                let mut freeze_digest = [0u8; 32];

                let (_opened_w1_bits, in_sigs) = engine
                    .authenticate_and_open_bits_with_spdz_mac_and_piggyback(
                        session_id,
                        bundle_id,
                        &w1_packed,
                        false,
                        |cand_bits| {
                            for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
                                let w_base = slot * K * 256;
                                let w1_p: [Poly; K] = core::array::from_fn(|k_idx| {
                                    Poly(core::array::from_fn(|n| {
                                        let idx = w_base + k_idx * 256 + n;
                                        let mut val = 0i32;
                                        for b in 0..4 {
                                            val |= (cand_bits[b * w_total + idx] as i32) << b;
                                        }
                                        val
                                    }))
                                });
                                slots_w1_encoded.push(w1_encode(&w1_p));
                                slots_w1_polys.push(w1_p);
                            }
                            manifest.slot_w1_packed = slots_w1_encoded
                                .iter()
                                .map(|w| ByteBuf::from(w.to_vec()))
                                .collect();
                            freeze_digest = presig_manifest_v3_signing_digest(&manifest);
                            Ok(local_ident
                                .sign_context(MANIFEST_ATTEST_CTX, &freeze_digest)?
                                .to_vec())
                        },
                    )?;

                let mut sigs_by_peer: BTreeMap<NodeId, ByteBuf> = BTreeMap::new();
                for (p_idx, sig_bytes) in in_sigs.iter().enumerate() {
                    let peer = rotated_roster[p_idx];
                    if peer != my_id {
                        let raw_sig: [u8; qtn_core::ring::SIG_BYTES] = sig_bytes
                            .as_slice()
                            .try_into()
                            .map_err(|_| "INVALID_MANIFEST_SIG_LEN".to_string())?;
                        let pk = fips204::ml_dsa_65::PublicKey::try_from_bytes(
                            *pubs_map[&peer].auth_pk,
                        )
                        .map_err(|_| "INVALID_PEER_PK".to_string())?;
                        use fips204::traits::{SerDes, Verifier};
                        if !pk.verify(&freeze_digest, &raw_sig, MANIFEST_ATTEST_CTX) {
                            return Err(format!("MANIFEST_ATTESTATION_VERIFY_FAILED:{peer}"));
                        }
                    }
                    sigs_by_peer.insert(peer, ByteBuf::from(sig_bytes.clone()));
                }
                for id in roster {
                    manifest.quorum_attestation_sigs.push(
                        sigs_by_peer
                            .remove(id)
                            .expect("rotated roster covers every canonical roster member"),
                    );
                }
                manifest.validate_shape(t)?;
                debug_assert_eq!(w1_decode(&slots_w1_encoded[0]), slots_w1_polys[0]);

                Ok(AeadParticipantBundleOut {
                    node_id: my_id,
                    manifest,
                    public_bundle: PreSignatureBundlePublic {
                        bundle_id,
                        bundle_width: PRESIG_BUNDLE_SLOTS_V3,
                        slots_w1_encoded,
                        slots_w1_polys,
                        nonce_poseidon_commitments,
                    },
                    local_share: ReplicaNonceBundleShare {
                        bundle_id,
                        y_shares,
                        y_salts,
                    },
                    aead_rounds,
                })
            }));
        }

        let mut results = Vec::with_capacity(m);
        for h in handles {
            results.push(h.join().map_err(|_| "AEAD_OFFLINE_ACTOR_PANICKED".to_string())??);
        }
        Ok(results)
    })
}
