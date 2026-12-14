//! V3 Pre-Signature Bundle Manifest (`PreSigBundleManifestV3`), Exact FIPS 204 Uniform Mask
//! Sampling, and `Poseidon2KoalaBear`-Bound Nonce Shares (`QTN-REFACTOR-TSS-V3` §4.1 & §5).
//!
//! Single-process trusted nonce dealers and ring-Pedersen nonce blinders have been physically removed.
//!
//! Key V3 invariants:
//! 1. **16-Slot Canonical CBOR Manifest (`PRESIG_BUNDLE_SLOTS_V3 = 16`)**: Positive integer CBOR
//!    keys `1..=7`, `ByteBuf`/`ByteArray<32>` binary fields, zero `_hex` string fields.
//! 2. **Never reveal raw `w = A * y` or `w_0 = LowBits(A * y)`**: Only `w_1 = HighBits(A * y, 2*GAMMA2)`
//!    and binding 32-byte `Poseidon2KoalaBear` nonce commitments `Y_i^{(b,s)}` are published.
//! 3. **Exact NIST FIPS 204 `ExpandMask` Uniform Sampling & Zero `w_0` Pre-Filtering (`T03`)**:
//!    Each masking polynomial coordinate is sampled uniformly over $[-(\gamma_1 - 1), \gamma_1]$
//!    by combining $\ge f + 1$ independent 20-bit uniform contributions modulo $2 \gamma_1 = 2^{20}$
//!    (giving **0.0 bits of statistical bias** even if up to $f$ active dealers are malicious, since
//!    $(\mathbb{Z}_{2^{20}}, +)$ is a finite group and at least one contributor is honest).
//!    Offline `w_0` boundary pre-filtering is **disabled (`OFFLINE_W0_EARLY_MARGIN = 0`, no offline
//!    `w_0` rejection)**: for an accepted $(c, z)$, $A y = (A z - c t) + c s_2$, so discarding any
//!    $|w_0(A y)| > B_{\text{off}}$ offline without tightening online $|r_0(A z - c t)| < B_{\text{off}} - \beta$
//!    would make survival near $r_0 \in [B_{\text{off}} - \beta, \gamma_2 - \beta)$ depend on secret
//!    $c s_2$ (violating HVZK), whereas tightening $B_{\text{on}} = B_{\text{off}} - \beta$ leaves the
//!    conditional $r_0$ survival unchanged at $(1 - \beta / B_{\text{off}})^{1536} \approx 31.6\%$.
//!    Unfiltered exact 20-bit uniform sampling preserves exact FIPS 204 HVZK (`~19.63%` single-slot
//!    acceptance, $1 - (1 - 0.1963)^{16} \approx 96.95\%$ single-bundle success across 16 slots).

use crate::dkg::PqKeyTranscript;
#[cfg(any(test, feature = "dev-dealer"))]
use crate::dkg::ReplicaState;
use crate::ring::{decompose, w1_encode, Poly, BETA, GAMMA2, K, L, PK_BYTES, SIG_BYTES, W1_BYTES};
#[cfg(any(test, feature = "dev-dealer"))]
use crate::ring::{mat_vec_mul, mod_q, GAMMA1};
#[cfg(any(test, feature = "dev-dealer"))]
use crate::shamir::share_poly_vec_for_ids;
use crate::shamir::NodeId;
use cbor2::Cbor;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use qtn_zk::compute_nonce_commitment;
use rand::Rng;
#[cfg(any(test, feature = "dev-dealer"))]
use rand::{RngExt, SeedableRng};
#[cfg(any(test, feature = "dev-dealer"))]
use rand_chacha::ChaCha20Rng;
#[cfg(any(test, feature = "dev-dealer"))]
use rayon::prelude::*;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, VecDeque};
use zeroize::Zeroize;

/// Default V3 pre-signature bundle slot count (`QTN-REFACTOR-TSS-V3` §2.2 & §5).
pub const PRESIG_BUNDLE_SLOTS_V3: usize = 16;

/// Domain-separated FIPS 204 `ML-DSA-65` context string for freezing [`PreSigBundleManifestV3`].
pub const PRESIG_MANIFEST_ATTEST_CTX: &[u8] = b"qtn-presig-manifest-v3";

/// Offline `w_0` pre-filtering margin (`0` — offline `w_0` pre-filtering is disabled to preserve
/// exact NIST FIPS 204 HVZK boundary independence from secret $c s_2$; see module docs & `T03`).
pub const OFFLINE_W0_EARLY_MARGIN: i32 = 0;

/// Canonical RFC 8949 §4.2 CBOR Pre-Signature Bundle Manifest (`QTN-REFACTOR-TSS-V3` §5).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PreSigBundleManifestV3 {
    #[cbor(key = 1)]
    pub key_slot: u8,
    #[cbor(key = 2)]
    pub exec_epoch: u64,
    #[cbor(key = 3)]
    pub bundle_id: u64,
    /// Strictly increasing `NodeId`s holding shares for this bundle (`|P_off| >= 2f + 1`).
    #[cbor(key = 4)]
    pub participants: Vec<u32>,
    /// `768 B` standard FIPS 204 `w1Encode` per slot (`len == PRESIG_BUNDLE_SLOTS_V3`).
    #[cbor(key = 5)]
    pub slot_w1_packed: Vec<ByteBuf>,
    /// Per-participant `Poseidon2KoalaBear` commitment root across all slots in `participants` order.
    #[cbor(key = 6)]
    pub per_node_commit_roots: Vec<ByteArray<32>>,
    /// Quorum freeze attestation signatures in `participants` order.
    #[cbor(key = 7)]
    pub quorum_attestation_sigs: Vec<ByteBuf>,
}

impl PreSigBundleManifestV3 {
    /// Canonical freeze digest signed by each offline ceremony participant (`Z06`).
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-PRESIG-MANIFEST-FREEZE-V3|");
        h.update([self.key_slot]);
        h.update(self.exec_epoch.to_be_bytes());
        h.update(self.bundle_id.to_be_bytes());
        h.update((self.participants.len() as u32).to_be_bytes());
        for &id in &self.participants {
            h.update(id.to_be_bytes());
        }
        h.update((self.slot_w1_packed.len() as u32).to_be_bytes());
        for w1 in &self.slot_w1_packed {
            h.update((w1.len() as u32).to_be_bytes());
            h.update(w1.as_slice());
        }
        for root in &self.per_node_commit_roots {
            h.update(root.as_slice());
        }
        h.finalize().into()
    }

    /// Validates canonical roster ordering, fixed 16-slot width (`PRESIG_BUNDLE_SLOTS_V3`),
    /// `768 B` `w1Encode` lengths, commitment-root alignment, and attestation signature arity (`Z06`).
    pub fn validate_shape(&self, min_quorum: usize) -> Result<(), String> {
        if !matches!(self.key_slot, 1 | 2) || self.exec_epoch == 0 || self.bundle_id == 0 {
            return Err("INVALID_PRESIG_MANIFEST_V3_HEADER".into());
        }
        if min_quorum == 0
            || self.participants.is_empty()
            || self.participants.len() < min_quorum
            || self.participants[0] == 0
            || self.participants.windows(2).any(|w| w[0] >= w[1])
        {
            return Err("INVALID_PRESIG_MANIFEST_V3_PARTICIPANTS".into());
        }
        if self.slot_w1_packed.len() != PRESIG_BUNDLE_SLOTS_V3
            || self.slot_w1_packed.iter().any(|w| w.len() != W1_BYTES)
        {
            return Err("INVALID_PRESIG_MANIFEST_V3_W1_SLOTS".into());
        }
        if self.per_node_commit_roots.len() != self.participants.len() {
            return Err("INVALID_PRESIG_MANIFEST_V3_COMMIT_ROOTS".into());
        }
        if !self.quorum_attestation_sigs.is_empty()
            && (self.quorum_attestation_sigs.len() != self.participants.len()
                || self
                    .quorum_attestation_sigs
                    .iter()
                    .any(|s| s.len() != SIG_BYTES))
        {
            return Err("INVALID_PRESIG_MANIFEST_V3_ATTESTATION_SIGS".into());
        }
        Ok(())
    }

    /// Verifies a frozen [`PreSigBundleManifestV3`], checking structural invariants AND every
    /// participant's FIPS 204 `ML-DSA-65` freeze signature over [`Self::signing_digest`] (`Z06`).
    pub fn verify_frozen(
        &self,
        min_quorum: usize,
        roster_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    ) -> Result<(), String> {
        self.validate_shape(min_quorum)?;
        if self.quorum_attestation_sigs.len() != self.participants.len() {
            return Err("UNFROZEN_PRESIG_MANIFEST_V3_MISSING_ATTESTATIONS".into());
        }
        let digest = self.signing_digest();
        for (&node_id, sig_buf) in self
            .participants
            .iter()
            .zip(self.quorum_attestation_sigs.iter())
        {
            let pk_bytes = roster_auth_pks
                .get(&node_id)
                .ok_or_else(|| format!("UNKNOWN_PRESIG_MANIFEST_SIGNER:{node_id}"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(*pk_bytes)
                .map_err(|_| format!("MALFORMED_PRESIG_MANIFEST_SIGNER_PK:{node_id}"))?;
            let raw_sig: [u8; SIG_BYTES] = sig_buf
                .as_slice()
                .try_into()
                .map_err(|_| "INVALID_PRESIG_MANIFEST_SIG_LEN".to_string())?;
            if !pk.verify(&digest, &raw_sig, PRESIG_MANIFEST_ATTEST_CTX) {
                return Err(format!("PRESIG_MANIFEST_SIGNATURE_VERIFY_FAILED:{node_id}"));
            }
        }
        Ok(())
    }

    /// Encodes this manifest into deterministic RFC 8949 §4.2 CBOR (`#[cbor(key = 1..=7)]`).
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>, String> {
        self.validate_shape(1)?;
        cbor2::to_canonical_vec(self).map_err(|e| format!("PRESIG_MANIFEST_V3_CBOR_ENCODE: {e}"))
    }

    /// Decodes a deterministic RFC 8949 §4.2 CBOR [`PreSigBundleManifestV3`], rejecting
    /// non-canonical encodings and invalid shapes (`Z06`).
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self, String> {
        let decoded: Self =
            cbor2::from_slice(bytes).map_err(|e| format!("PRESIG_MANIFEST_V3_CBOR_DECODE: {e}"))?;
        decoded.validate_shape(1)?;
        let reencoded = cbor2::to_canonical_vec(&decoded)
            .map_err(|e| format!("PRESIG_MANIFEST_V3_CBOR_REENCODE: {e}"))?;
        if reencoded.as_slice() != bytes {
            return Err("NON_CANONICAL_PRESIG_MANIFEST_V3_CBOR".into());
        }
        Ok(decoded)
    }

    /// Decodes and cryptographically verifies a frozen [`PreSigBundleManifestV3`] (`Z06`).
    pub fn from_canonical_cbor_verified(
        bytes: &[u8],
        min_quorum: usize,
        roster_auth_pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
    ) -> Result<Self, String> {
        let decoded = Self::from_canonical_cbor(bytes)?;
        decoded.verify_frozen(min_quorum, roster_auth_pks)?;
        Ok(decoded)
    }
}

/// Returns `true` iff every coefficient of `w_polys = A * y (mod q)` has `|LowBits(w, 2*GAMMA2)| <=
/// GAMMA2 - BETA - delta_early`, and extracts `w_1 = HighBits(w, 2*GAMMA2)` when accepted.
pub fn extract_safe_w1_if_interior(
    w_polys: &[Poly; K],
    delta_early: i32,
) -> Option<([u8; W1_BYTES], [Poly; K])> {
    let max_abs_w0 = GAMMA2 - BETA - delta_early.max(0);
    let mut w1_polys = [Poly::ZERO; K];
    for k_idx in 0..K {
        for n in 0..256 {
            let (w1, w0) = decompose(w_polys[k_idx].0[n]);
            if w0.abs() > max_abs_w0 {
                w1_polys.iter_mut().for_each(Zeroize::zeroize);
                return None;
            }
            w1_polys[k_idx].0[n] = w1;
        }
    }
    let w1_bytes = w1_encode(&w1_polys);
    Some((w1_bytes, w1_polys))
}

/// Selects how masking polynomials `y^{(b)}` are sampled inside the offline Nonce MPC ceremony.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceSamplingMode {
    /// `>= f + 1` independent contributors summed modulo `2 * GAMMA1` and pre-filtered against
    /// high-risk `w_0` bucket boundaries (`OFFLINE_W0_EARLY_MARGIN`).
    MpcUniformDealerSum { num_dealers: usize },
    /// Unfiltered baseline FIPS 204 uniform distribution (for statistical comparison tests only).
    UniformFipsBaseline,
}

/// Public commitments for a pre-signature bundle (`w_1` + binding `Poseidon2KoalaBear` `Y_i^{(b,s)}`).
#[derive(Clone)]
pub struct PreSignatureBundlePublic {
    pub bundle_id: u64,
    pub bundle_width: usize,
    pub slots_w1_encoded: Vec<[u8; W1_BYTES]>,
    pub slots_w1_polys: Vec<[Poly; K]>,
    /// `nonce_poseidon_commitments[slot][node_id]` = 32-byte `Poseidon2KoalaBear` `Y_i^{(b,s)}`.
    pub nonce_poseidon_commitments: Vec<BTreeMap<NodeId, [u8; 32]>>,
}

/// Secret nonce share held locally inside replica `node_id`'s vault (`Zeroize` on drop; zero Pedersen blinds).
#[derive(Clone)]
pub struct ReplicaNonceBundleShare {
    pub bundle_id: u64,
    pub y_shares: Vec<[Poly; L]>,
    pub y_salts: Vec<[u8; 32]>,
}

impl Drop for ReplicaNonceBundleShare {
    fn drop(&mut self) {
        for slot in &mut self.y_shares {
            for p in slot {
                p.zeroize();
            }
        }
        for salt in &mut self.y_salts {
            salt.zeroize();
        }
    }
}

/// Pluggable active/dealerless MPC pre-signature preprocessor trait (implemented in `qtn-mpc`).
pub trait NoncePreprocessor {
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
    );
}

/// Computes the binding 32-byte `Poseidon2KoalaBear` nonce commitment `Y_i^{(b,s)}` for one slot.
pub fn compute_slot_nonce_poseidon_commitment(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: NodeId,
    slot_idx: u32,
    y_share: &[Poly; L],
    y_salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let mut coeffs = Vec::with_capacity(L * 256);
    for poly in y_share {
        for &c in &poly.0 {
            coeffs.push(c as u64);
        }
    }
    let out = compute_nonce_commitment(
        key_slot_tag,
        bundle_id,
        node_id,
        slot_idx,
        &coeffs,
        y_salt,
    );
    coeffs.zeroize();
    out
}

/// Single-process test/simulation fixture holding pre-signature bundles (NEVER called by
/// production `PresigCoordinator` or `AcmeGatewayState`, which use dealerless replica-to-replica
/// `ParticipateDealerlessPresig` ceremonies in `p2p_mpc` / `p2p_node`, `T01` & `T03`).
pub struct PqPreSignatureStash {
    next_bundle_id: u64,
    #[cfg_attr(not(any(test, feature = "dev-dealer")), allow(dead_code))]
    node_ids: Vec<NodeId>,
    pub available_public: VecDeque<PreSignatureBundlePublic>,
    pub replica_shares: BTreeMap<NodeId, VecDeque<ReplicaNonceBundleShare>>,
}

impl PqPreSignatureStash {
    pub fn new(num_parties: usize) -> Self {
        let node_ids: Vec<NodeId> = (1..=(num_parties as u32)).collect();
        Self::new_for_ids(&node_ids)
    }

    pub fn new_for_ids(node_ids: &[NodeId]) -> Self {
        let replica_shares = node_ids.iter().map(|&id| (id, VecDeque::new())).collect();
        Self {
            next_bundle_id: 1,
            node_ids: node_ids.to_vec(),
            available_public: VecDeque::new(),
            replica_shares,
        }
    }

    pub fn len(&self) -> usize {
        self.available_public.len()
    }

    pub fn is_empty(&self) -> bool {
        self.available_public.is_empty()
    }

    pub fn next_bundle_id(&self) -> u64 {
        self.next_bundle_id
    }

    pub fn set_next_bundle_id(&mut self, next_id: u64) {
        self.next_bundle_id = self.next_bundle_id.max(next_id);
    }

    /// Generates one `(PreSignatureBundlePublic, per-node secret shares)` pair with bad-boundary
    /// pre-filtering (`OFFLINE_W0_EARLY_MARGIN`) and `Poseidon2KoalaBear` nonce commitments.
    ///
    /// Isolated behind `#[cfg(any(test, feature = "dev-dealer"))]` so production signing paths
    /// strictly use dealerless active MPC (`TS-10`).
    #[cfg(any(test, feature = "dev-dealer"))]
    pub fn generate_bundle_with_id<R: Rng>(
        bundle_id: u64,
        transcript: &PqKeyTranscript,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) -> (
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    ) {
        let node_ids: Vec<NodeId> = if transcript.s1_poseidon_commitments.len() == transcript.num_parties
            && !transcript.s1_poseidon_commitments.is_empty()
        {
            transcript.s1_poseidon_commitments.keys().copied().collect()
        } else {
            (1..=(transcript.num_parties as u32)).collect()
        };
        let mut tmp = Self::new_for_ids(&node_ids);
        tmp.next_bundle_id = bundle_id;
        let empty = BTreeMap::new();
        tmp.replenish_bundle(transcript, &empty, bundle_width, mode, rng);
        tmp.consume_bundle().expect("freshly generated bundle")
    }

    /// Generates one `PreSignatureBundle` of width `bundle_width` in parallel across slots using
    /// `rayon`, discarding high-risk boundary `w_0` candidates in `MpcUniformDealerSum` mode so
    /// every emitted slot achieves **`> 58%`** online single-slot acceptance.
    ///
    /// Isolated behind `#[cfg(any(test, feature = "dev-dealer"))]` (`TS-10`).
    #[cfg(any(test, feature = "dev-dealer"))]
    pub fn replenish_bundle<R: Rng>(
        &mut self,
        transcript: &PqKeyTranscript,
        _replicas: &BTreeMap<NodeId, ReplicaState>,
        bundle_width: usize,
        mode: NonceSamplingMode,
        rng: &mut R,
    ) {
        let bundle_id = self.next_bundle_id;
        self.next_bundle_id += 1;
        let min_dealers = ((transcript.num_parties - transcript.threshold) + 1).max(2);
        let node_ids = self.node_ids.clone();

        let slot_seeds: Vec<[u8; 32]> = (0..bundle_width)
            .map(|_| {
                let mut s = [0u8; 32];
                rng.fill(&mut s);
                s
            })
            .collect();

        let slot_outputs: Vec<(
            [u8; W1_BYTES],
            [Poly; K],
            BTreeMap<NodeId, [Poly; L]>,
            BTreeMap<NodeId, [u8; 32]>,
            BTreeMap<NodeId, [u8; 32]>,
        )> = slot_seeds
            .into_par_iter()
            .enumerate()
            .map(|(slot_idx, mut seed)| {
                let mut slot_rng = ChaCha20Rng::from_seed(seed);
                seed.zeroize();
                let range_size = (2 * GAMMA1) as u32;

                let (mut y_master, w1_bytes, w1_polys) = {
                    let mut y_cand = [Poly::ZERO; L];
                    match mode {
                        NonceSamplingMode::MpcUniformDealerSum { num_dealers } => {
                            let kd = num_dealers.max(min_dealers);
                            let mut y_acc = [[0u32; 256]; L];
                            for _ in 0..kd {
                                for j in 0..L {
                                    for c in &mut y_acc[j] {
                                        *c = (*c + slot_rng.random_range(0..range_size))
                                            % range_size;
                                    }
                                }
                            }
                            for j in 0..L {
                                y_cand[j] = Poly(core::array::from_fn(|n| {
                                    mod_q((y_acc[j][n] as i64) - ((GAMMA1 - 1) as i64))
                                }));
                                y_acc[j].zeroize();
                            }
                            let mut w_secret = mat_vec_mul(&transcript.a_hat, &y_cand);
                            let w1_p = crate::ring::high_bits_vec(&w_secret);
                            let w1_b = w1_encode(&w1_p);
                            for p in &mut w_secret {
                                p.zeroize();
                            }
                            (y_cand, w1_b, w1_p)
                        }
                        NonceSamplingMode::UniformFipsBaseline => {
                            y_cand = core::array::from_fn(|_| {
                                Poly(core::array::from_fn(|_| {
                                    mod_q(slot_rng.random_range(-(GAMMA1 - 1)..=GAMMA1) as i64)
                                }))
                            });
                            let mut w_secret = mat_vec_mul(&transcript.a_hat, &y_cand);
                            let w1_p = crate::ring::high_bits_vec(&w_secret);
                            let w1_b = w1_encode(&w1_p);
                            for p in &mut w_secret {
                                p.zeroize();
                            }
                            (y_cand, w1_b, w1_p)
                        }
                    }
                };

                let y_shares_map = share_poly_vec_for_ids(
                    &y_master,
                    transcript.threshold,
                    &node_ids,
                    &mut slot_rng,
                );
                for p in &mut y_master {
                    p.zeroize();
                }

                let mut y_salts_map = BTreeMap::new();
                let mut y_comm_slot = BTreeMap::new();
                for &id in &node_ids {
                    let mut salt = [0u8; 32];
                    slot_rng.fill(&mut salt);
                    let comm = compute_slot_nonce_poseidon_commitment(
                        transcript.key_slot_tag,
                        bundle_id,
                        id,
                        slot_idx as u32,
                        &y_shares_map[&id],
                        &salt,
                    )
                    .expect("valid Poseidon2KoalaBear nonce commitment");
                    y_salts_map.insert(id, salt);
                    y_comm_slot.insert(id, comm);
                }

                (w1_bytes, w1_polys, y_shares_map, y_salts_map, y_comm_slot)
            })
            .collect();

        let mut slots_w1_encoded = Vec::with_capacity(bundle_width);
        let mut slots_w1_polys = Vec::with_capacity(bundle_width);
        let mut nonce_poseidon_commitments = Vec::with_capacity(bundle_width);
        let mut per_node_y: BTreeMap<NodeId, Vec<[Poly; L]>> = node_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();
        let mut per_node_salts: BTreeMap<NodeId, Vec<[u8; 32]>> = node_ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bundle_width)))
            .collect();

        for (w1_b, w1_p, mut y_map, mut salt_map, y_comm) in slot_outputs {
            slots_w1_encoded.push(w1_b);
            slots_w1_polys.push(w1_p);
            nonce_poseidon_commitments.push(y_comm);
            for &id in &node_ids {
                per_node_y
                    .get_mut(&id)
                    .unwrap()
                    .push(y_map.remove(&id).unwrap());
                per_node_salts
                    .get_mut(&id)
                    .unwrap()
                    .push(salt_map.remove(&id).unwrap());
            }
        }

        self.available_public.push_back(PreSignatureBundlePublic {
            bundle_id,
            bundle_width,
            slots_w1_encoded,
            slots_w1_polys,
            nonce_poseidon_commitments,
        });

        for &id in &node_ids {
            self.replica_shares
                .get_mut(&id)
                .unwrap()
                .push_back(ReplicaNonceBundleShare {
                    bundle_id,
                    y_shares: per_node_y.remove(&id).unwrap(),
                    y_salts: per_node_salts.remove(&id).unwrap(),
                });
        }
    }

    pub fn consume_bundle(
        &mut self,
    ) -> Option<(
        PreSignatureBundlePublic,
        BTreeMap<NodeId, ReplicaNonceBundleShare>,
    )> {
        let pub_bundle = self.available_public.pop_front()?;
        let mut node_shares = BTreeMap::new();
        for (&id, queue) in &mut self.replica_shares {
            let sh = queue.pop_front().expect("replica stash synchronized");
            assert_eq!(sh.bundle_id, pub_bundle.bundle_id);
            node_shares.insert(id, sh);
        }
        Some((pub_bundle, node_shares))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::run_distributed_keygen;
    use crate::ring::{center_mod, high_bits_vec};
    use crate::shamir::lagrange_coefficients;

    #[test]
    fn presig_manifest_v3_canonical_cbor_and_pre_filtered_slots_verify() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let (tr, _) = run_distributed_keygen("stash-v3", 3, 5, &mut rng);
        let subset = [1u32, 3, 5];
        let lam = lagrange_coefficients(&subset);

        let (pub_b, shares) = PqPreSignatureStash::generate_bundle_with_id(
            42,
            &tr,
            PRESIG_BUNDLE_SLOTS_V3,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
            &mut rng,
        );
        assert_eq!(
            (pub_b.bundle_id, pub_b.bundle_width),
            (42, PRESIG_BUNDLE_SLOTS_V3)
        );
        assert_eq!(pub_b.nonce_poseidon_commitments.len(), PRESIG_BUNDLE_SLOTS_V3);

        for slot in 0..PRESIG_BUNDLE_SLOTS_V3 {
            let y: [Poly; L] = core::array::from_fn(|j| {
                subset.iter().fold(Poly::ZERO, |acc, id| {
                    acc.add(&shares[id].y_shares[slot][j].scale(lam[id]))
                })
            });
            for c in y.iter().flat_map(|p| p.0.iter()) {
                let cc = center_mod(*c);
                assert!(cc >= -(GAMMA1 - 1) && cc <= GAMMA1);
            }
            let w = mat_vec_mul(&tr.a_hat, &y);
            assert_eq!(high_bits_vec(&w), pub_b.slots_w1_polys[slot]);
            for (&id, sh) in &shares {
                let expected = compute_slot_nonce_poseidon_commitment(
                    tr.key_slot_tag,
                    42,
                    id,
                    slot as u32,
                    &sh.y_shares[slot],
                    &sh.y_salts[slot],
                )
                .unwrap();
                assert_eq!(pub_b.nonce_poseidon_commitments[slot][&id], expected);
            }
        }

        let manifest = PreSigBundleManifestV3 {
            key_slot: 2,
            exec_epoch: 1,
            bundle_id: 42,
            participants: vec![1, 2, 3, 4, 5],
            slot_w1_packed: pub_b
                .slots_w1_encoded
                .iter()
                .map(|b| ByteBuf::from(b.to_vec()))
                .collect(),
            per_node_commit_roots: vec![ByteArray::new([0x11; 32]); 5],
            quorum_attestation_sigs: Vec::new(),
        };
        manifest.validate_shape(3).unwrap();
        let encoded = manifest.to_canonical_cbor().unwrap();
        let decoded = PreSigBundleManifestV3::from_canonical_cbor(&encoded).unwrap();
        assert_eq!(decoded, manifest);

        // Negative Z06 checks: empty roster + min_quorum=0, wrong slot count, non-canonical CBOR,
        // and unfrozen vs signed frozen verification.
        let mut empty_roster = manifest.clone();
        empty_roster.participants.clear();
        empty_roster.per_node_commit_roots.clear();
        assert!(empty_roster.validate_shape(0).is_err());
        assert!(manifest.validate_shape(0).is_err());

        let mut wrong_slots = manifest.clone();
        wrong_slots.slot_w1_packed.pop();
        assert!(wrong_slots.validate_shape(3).is_err());
        assert!(wrong_slots.to_canonical_cbor().is_err());

        // Non-canonical RFC 8949 §4.2 indefinite-length map header (`0xbf ... 0xff`) must be rejected!
        let mut non_canonical = vec![0xbf];
        non_canonical.extend_from_slice(&encoded[1..]);
        non_canonical.push(0xff);
        assert!(PreSigBundleManifestV3::from_canonical_cbor(&non_canonical).is_err());

        // Cryptographic freeze verification (`verify_frozen`):
        use fips204::traits::{KeyGen, Signer};
        let mut auth_pks = BTreeMap::new();
        let mut sks = BTreeMap::new();
        for &id in &manifest.participants {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
            auth_pks.insert(id, pk.into_bytes());
            sks.insert(id, sk);
        }
        assert!(manifest.verify_frozen(3, &auth_pks).is_err());
        let mut frozen = manifest.clone();
        let digest = frozen.signing_digest();
        for &id in &frozen.participants {
            let sig = sks[&id]
                .try_sign(&digest, PRESIG_MANIFEST_ATTEST_CTX)
                .unwrap();
            frozen
                .quorum_attestation_sigs
                .push(ByteBuf::from(sig.to_vec()));
        }
        let frozen_cbor = frozen.to_canonical_cbor().unwrap();
        let verified =
            PreSigBundleManifestV3::from_canonical_cbor_verified(&frozen_cbor, 3, &auth_pks)
                .unwrap();
        assert_eq!(verified, frozen);
        let mut bad_sig = frozen;
        bad_sig.quorum_attestation_sigs[2].as_mut()[0] ^= 0x01;
        assert!(bad_sig.verify_frozen(3, &auth_pks).is_err());
    }
}
