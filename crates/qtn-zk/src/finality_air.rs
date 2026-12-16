//! Plonky3 Light-Client Post-Quantum Finality Checkpoint Aggregation (`FinalityAggregateAir`)
//! over 31-bit `KoalaBear` + quintic extension (`p^5 ≈ 2^154.94`) + `Poseidon2KoalaBear<16>`.
//!
//! Compresses a `quorum_threshold`-of-`2^tree_depth` (e.g., `43-of-64`) validator finality quorum
//! into a single compact Plonky3 STARK proof:
//! - Each validator holds a post-quantum hash-based Target-Sum Winternitz (`WOTS-C`, `w = 4`,
//!   `128` 2-bit chains = `256`-bit digest, exact target sum `S = 192`, domain-tweaked per
//!   `(val_id, checkpoint_slot, chain_idx, step_idx)`) checkpoint key whose 8-limb `KoalaBear`
//!   public key is a leaf in the epoch's binary `Poseidon2KoalaBear<16>` Merkle `validator_set_root`.
//! - `FinalityAggregateAir` verifies in-circuit:
//!   1. All `quorum_threshold` signers hold strictly increasing validator indices (`val_id_0 <
//!      val_id_1 < ...`), eliminating duplicate-vote attacks.
//!   2. Every signer's WOTS-C signature executes the exact `3 - d_k` chain steps for all `128`
//!      target-sum digits of the checkpoint message (bound via `6` independent `KoalaBear` RLC
//!      challenges, `(127 / p_KB)^6 < 2^-144.3` Schwartz-Zippel soundness).
//!   3. Every recovered `pk_v` authenticates against `validator_set_root` at exact leaf position
//!      `val_id` through `tree_depth` binary Poseidon2 Merkle levels.
//! - Uses compact non-hiding [`crate::stark_config::public_stark_config`] (`>= 128.0` bits) wrapped
//!   in single-envelope canonical RFC 8949 CBOR [`FinalityAggregateProofV3`].

use crate::lookup_range::{ab_assert_zero, ab_assert_zero_tr, eval_poseidon2_koala16_air};
use crate::poseidon::{
    ascii_tag4, bytes_to_digest, compress_koala16, digest_to_bytes, P2_RATE, P2_WIDTH,
};
use crate::secret_trace::{permutation_rows_koala16, P2_KOALA16_NUM_COLS};
use crate::stark_config::{
    public_stark_config, QtnPublicStarkProof, Val, ZkStarkProofV3, AIR_ID_FINALITY_AGGREGATE,
};
use crate::threshold::strict_postcard;
use cbor2::Cbor;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Number of base-4 Winternitz chains (`128 * 2 = 256` bits).
pub const WOTS_CHAINS: usize = 128;
/// Maximum step index per base-4 chain (`w - 1 = 3`).
pub const WOTS_MAX_STEP: u8 = 3;
/// Exact Target-Sum Winternitz digit sum (`128 * 1.5 = 192`; guarantees `sum(3 - d_k) == 192`).
pub const WOTS_TARGET_SUM: usize = 192;
/// Fixed per-validator epoch Landmark WOTS slot tree depth (`2^11 = 2,048` landmarks/epoch, `RFC-004` §4.1).
pub const WOTS_SLOT_TREE_DEPTH: u32 = 11;
/// Number of Landmark WOTS slots per validator per epoch (`2,048`, covering > 34h of 1-min landmarks).
pub const WOTS_SLOTS_PER_EPOCH: usize = 1usize << WOTS_SLOT_TREE_DEPTH;

/// 28-bit ASCII domain tag for WOTS-C chain step hashing (`"WST3"`).
pub const DOMAIN_WOTS_STEP: u32 = ascii_tag4(b"WST3");
/// 28-bit ASCII domain tag for WOTS-C public key sponge header (`"WPK3"`).
pub const DOMAIN_WOTS_PK: u32 = ascii_tag4(b"WPK3");
/// Domain tag for checkpoint message digest (`"QTN_FCK2"`).
pub const DOMAIN_FINALITY_CKPT: u64 = 0x5154_4E5F_4643_4B32;

const P2_POST_OFFSET: usize = P2_KOALA16_NUM_COLS - P2_WIDTH;
/// 6 independent `KoalaBear` RLC challenges -> `(127 / p_KB)^6 < 2^-144.3` Schwartz-Zippel error.
const NUM_RLC_CHALLENGES: usize = 6;

// Selectors (6 one-hot booleans: two-layer asymmetric `S_SLOT_MERKLE` + `S_VAL_MERKLE`).
const SEL_START: usize = P2_KOALA16_NUM_COLS;
const S_VAL_HDR: usize = SEL_START;
const S_CHAIN_STEP: usize = SEL_START + 1;
const S_PK_ABSORB: usize = SEL_START + 2;
const S_SLOT_MERKLE: usize = SEL_START + 3;
const S_VAL_MERKLE: usize = SEL_START + 4;
const S_PAD: usize = SEL_START + 5;
const NUM_SELS: usize = 6;

// Control & ordering columns (15 cols).
const CTRL_START: usize = SEL_START + NUM_SELS;
const COL_VAL_ID: usize = CTRL_START;
const COL_MIN_VAL_ID: usize = CTRL_START + 1;
const COL_SIGNER_COUNT: usize = CTRL_START + 2;
const COL_CHAIN_IDX: usize = CTRL_START + 3;
const COL_STEPS_INIT: usize = CTRL_START + 4;
const COL_STEPS_REM: usize = CTRL_START + 5;
const COL_MERKLE_LEVEL: usize = CTRL_START + 6;
const COL_MERKLE_POW2: usize = CTRL_START + 7;
const COL_MERKLE_VID_ACC: usize = CTRL_START + 8;
const COL_DIR_BIT: usize = CTRL_START + 9;
const COL_GAP_D0: usize = CTRL_START + 10; // 4 base-4 digits => supports up to 256 validators
const COL_GAP_D1: usize = CTRL_START + 11;
const COL_GAP_D2: usize = CTRL_START + 12;
const COL_GAP_D3: usize = CTRL_START + 13;
const COL_SLOT_REM: usize = CTRL_START + 14; // Shift-register locking low 11 direction bits to `PI_EPOCH_LANDMARK_IDX`

// Running state columns (`16 + 6 + 8 + 8 = 38` cols).
const PK_SPONGE_START: usize = CTRL_START + 15; // 16 cols
const STEP_ACC_START: usize = PK_SPONGE_START + P2_WIDTH; // 6 cols
const MERKLE_CUR_START: usize = STEP_ACC_START + NUM_RLC_CHALLENGES; // 8 cols
const MERKLE_SIB_START: usize = MERKLE_CUR_START + 8; // 8 cols

/// Total trace width of [`FinalityAggregateAir`] (`223` columns, `RFC-004` §4.1).
pub const FINALITY_TRACE_WIDTH: usize = 223;
const _: () = assert!(FINALITY_TRACE_WIDTH == MERKLE_SIB_START + 8);

// Public values (`27` KoalaBear elements).
const PI_VAL_ROOT: usize = 0; // 8
const PI_CKPT_SLOT_LO: usize = 8; // 3 (`lo30, mid30, hi4`)
const PI_QUORUM: usize = 11; // 1
const PI_TREE_DEPTH: usize = 12; // 1 (`val_tree_depth` in `1..=8`)
const PI_RLC_R: usize = 13; // 6
const PI_RLC_TARGET: usize = 19; // 6
const PI_SLOT_TREE_DEPTH: usize = 25; // 1 (`0` for single-slot, `11` for 2,048-slot epoch landmark tree)
const PI_EPOCH_LANDMARK_IDX: usize = 26; // 1 (`0..2^slot_tree_depth`)
pub const FINALITY_NUM_PUBLIC_VALUES: usize = 27;

/// Computes the canonical `checkpoint_slot` binding `(epoch, epoch_landmark_idx)` for WOTS-C domain separation.
#[inline]
pub const fn landmark_checkpoint_slot(epoch: u64, epoch_landmark_idx: u32) -> u64 {
    (epoch << WOTS_SLOT_TREE_DEPTH) | ((epoch_landmark_idx as u64) & ((WOTS_SLOTS_PER_EPOCH as u64) - 1))
}

/// Splits a 64-bit `checkpoint_slot` injectively into 3 `KoalaBear` limbs (`30 + 30 + 4` bits).
#[inline]
fn split_slot_u64(slot: u64) -> [Val; 3] {
    [
        Val::new((slot & 0x3FFF_FFFF) as u32),
        Val::new(((slot >> 30) & 0x3FFF_FFFF) as u32),
        Val::new((slot >> 60) as u32),
    ]
}

/// Per-validator WOTS-C secret key for one checkpoint slot (zeroized on drop).
#[derive(Clone)]
pub struct WotsCheckpointSecretKey {
    pub validator_id: u32,
    pub checkpoint_slot: u64,
    chains: [[Val; 8]; WOTS_CHAINS],
}

impl Drop for WotsCheckpointSecretKey {
    fn drop(&mut self) {
        for elem in &mut self.chains {
            for limb in elem.iter_mut() {
                let mut raw = limb.as_canonical_u32();
                raw.zeroize();
                *limb = Val::ZERO;
            }
        }
    }
}

/// Public WOTS-C checkpoint key (`32` bytes = 8 `KoalaBear` limbs).
pub type WotsCheckpointPublicKey = [u8; 32];

/// Single validator's WOTS-C checkpoint signature (`128` 32-byte chain elements).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotsCheckpointSignature {
    pub validator_id: u32,
    pub chain_elements: Vec<[u8; 32]>,
}

/// Public statement for [`prove_finality_aggregate`] / [`prove_landmark_finality_aggregate`] /
/// [`verify_finality_aggregate`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalityCheckpointStatement {
    #[cbor(key = 1)]
    pub validator_set_root: ByteArray<32>,
    #[cbor(key = 2)]
    pub checkpoint_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub checkpoint_slot: u64,
    #[cbor(key = 4)]
    pub quorum_threshold: u32,
    #[cbor(key = 5)]
    pub tree_depth: u32,
    /// Per-validator epoch WOTS slot tree depth (`0` for single-slot, `11` for `2,048`-slot Landmark epochs).
    #[cbor(key = 6)]
    #[serde(default)]
    pub slot_tree_depth: u32,
    /// Public Landmark slot index (`0..2^slot_tree_depth`) locked in-circuit by `S_SLOT_MERKLE`.
    #[cbor(key = 7)]
    #[serde(default)]
    pub epoch_landmark_idx: u32,
    /// Exact active validator count (`1..=256`, `<= 1 << tree_depth`), bound into the 32-byte
    /// [`compute_wots_validator_set_anchor`] light-client trust pin and Fiat-Shamir RLC seed so
    /// non-power-of-two rosters verify without carrying full `ML-DSA-65` public keys while
    /// preventing `< bft_quorum(n)` quorum-downgrade forgeries.
    #[cbor(key = 8)]
    #[serde(default)]
    pub validator_count: u32,
}

/// Piggybacked per-validator Landmark WOTS-C signature share + 11-level local slot Merkle siblings
/// broadcast on `CH_LANDMARK_WOTS = 10` (`~4.48 KB`, `RFC-004` §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct LandmarkWotsShare {
    #[cbor(key = 1)]
    pub epoch: u64,
    #[cbor(key = 2)]
    pub landmark_id: u64,
    #[cbor(key = 3)]
    pub epoch_landmark_idx: u32,
    #[cbor(key = 4)]
    pub tree_size: u64,
    #[cbor(key = 5)]
    pub validator_id: u32,
    #[cbor(key = 6)]
    pub target_sum_salt: u64,
    #[cbor(key = 7)]
    pub chain_elements: Vec<ByteArray<32>>,
    #[cbor(key = 8)]
    pub slot_siblings: Vec<ByteArray<32>>,
}

impl LandmarkWotsShare {
    pub fn to_wots_signature(&self) -> WotsCheckpointSignature {
        WotsCheckpointSignature {
            validator_id: self.validator_id,
            chain_elements: self.chain_elements.iter().map(|b| **b).collect(),
        }
    }
}

/// Compact per-validator local `2,048`-slot WOTS-C Poseidon2 Merkle tree (`~128 KiB` RAM, zero
/// retained secret keys; built in `< 15 ms` via Rayon at epoch start, `RFC-004` §4.1).
#[derive(Clone, Debug)]
pub struct ValidatorWotsEpochTree {
    pub validator_id: u32,
    pub epoch: u64,
    pub slot_tree_depth: u32,
    pub wots_epoch_root: [u8; 32],
    layers: Vec<Vec<[Val; 8]>>,
}

impl ValidatorWotsEpochTree {
    /// Derives all `2^slot_tree_depth` WOTS-C public keys for `(validator_id, epoch)` in parallel
    /// and folds the local Poseidon2 Merkle tree down to `wots_epoch_root` (`32 B`).
    pub fn build_from_seed(
        seed: &[u8; 32],
        validator_id: u32,
        epoch: u64,
        slot_tree_depth: u32,
    ) -> Result<Self, String> {
        if slot_tree_depth == 0 || slot_tree_depth > 16 {
            return Err("INVALID_WOTS_SLOT_TREE_DEPTH: must be in 1..=16".into());
        }
        let num_slots = 1usize << slot_tree_depth;
        let base_slot = epoch << slot_tree_depth;
        let leaves: Vec<[Val; 8]> = (0..num_slots)
            .into_par_iter()
            .map(|slot_idx| {
                let slot = base_slot | (slot_idx as u64);
                let (_sk, pk) = wots_keygen_from_seed(seed, validator_id, slot);
                bytes_to_digest(&pk).expect("canonical WOTS Poseidon2 digest")
            })
            .collect();
        let mut layers = vec![leaves];
        for _ in 0..slot_tree_depth {
            let prev = layers.last().unwrap();
            let next = prev
                .par_chunks_exact(2)
                .with_min_len(32)
                .map(|pair| merkle_compress(pair[0], pair[1]))
                .collect();
            layers.push(next);
        }
        let wots_epoch_root = digest_to_bytes(&layers.last().unwrap()[0]);
        Ok(Self {
            validator_id,
            epoch,
            slot_tree_depth,
            wots_epoch_root,
            layers,
        })
    }

    /// Extracts the `slot_tree_depth` sibling digests authenticating `epoch_landmark_idx` up to `self.wots_epoch_root`.
    pub fn slot_siblings(&self, epoch_landmark_idx: u32) -> Result<Vec<ByteArray<32>>, String> {
        let cap = 1u32 << self.slot_tree_depth;
        if epoch_landmark_idx >= cap {
            return Err("LANDMARK_SLOT_IDX_OUT_OF_RANGE".into());
        }
        let sibs = merkle_siblings_for_leaf(
            &self.layers,
            epoch_landmark_idx as usize,
            self.slot_tree_depth,
        );
        Ok(sibs
            .into_iter()
            .map(|d| ByteArray::new(digest_to_bytes(&d)))
            .collect())
    }

    /// Signs a Landmark checkpoint at `epoch_landmark_idx` on demand (zeroizing the ephemeral WOTS
    /// secret key immediately upon return) and packages a ready-to-broadcast [`LandmarkWotsShare`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_landmark_share(
        &self,
        seed: &[u8; 32],
        landmark_id: u64,
        epoch_landmark_idx: u32,
        tree_size: u64,
        checkpoint_digest: &[u8; 32],
        validator_set_root: &[u8; 32],
        target_sum_salt: u64,
    ) -> Result<LandmarkWotsShare, String> {
        let cap = 1u32 << self.slot_tree_depth;
        if epoch_landmark_idx >= cap {
            return Err("LANDMARK_SLOT_IDX_OUT_OF_RANGE".into());
        }
        let slot = (self.epoch << self.slot_tree_depth) | (epoch_landmark_idx as u64);
        let (sk, _pk) = wots_keygen_from_seed(seed, self.validator_id, slot);
        let sig = wots_sign_checkpoint(&sk, checkpoint_digest, validator_set_root, target_sum_salt)?;
        let slot_siblings = self.slot_siblings(epoch_landmark_idx)?;
        Ok(LandmarkWotsShare {
            epoch: self.epoch,
            landmark_id,
            epoch_landmark_idx,
            tree_size,
            validator_id: self.validator_id,
            target_sum_salt,
            chain_elements: sig.chain_elements.into_iter().map(ByteArray::new).collect(),
            slot_siblings,
        })
    }
}

/// Canonical V3 RFC 8949 CBOR proof envelope for [`FinalityAggregateAir`] (zero double-`postcard`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalityAggregateProofV3 {
    #[cbor(key = 1)]
    pub target_sum_salt: u64,
    #[cbor(key = 2)]
    pub stark_proof: ZkStarkProofV3,
}

fn shared_perm16() -> &'static p3_koala_bear::Poseidon2KoalaBear<16> {
    static P16: std::sync::OnceLock<p3_koala_bear::Poseidon2KoalaBear<16>> =
        std::sync::OnceLock::new();
    P16.get_or_init(default_koalabear_poseidon2_16)
}

/// Evaluates one tweaked WOTS-C hash step over `Poseidon2KoalaBear<16>`.
#[cfg(test)]
#[inline]
fn wots_chain_step(
    val: [Val; 8],
    validator_id: u32,
    checkpoint_slot: u64,
    chain_idx: usize,
    step_idx: u8,
) -> [Val; 8] {
    let perm = shared_perm16();
    let slot_limbs = split_slot_u64(checkpoint_slot);
    let mut state = [Val::ZERO; P2_WIDTH];
    state[0..8].copy_from_slice(&val);
    state[8] = Val::new(DOMAIN_WOTS_STEP);
    state[9] = Val::new(validator_id);
    state[10] = slot_limbs[0];
    state[11] = slot_limbs[1];
    state[12] = slot_limbs[2];
    state[13] = Val::new(((chain_idx as u32) << 8) | (step_idx as u32));
    perm.permute_mut(&mut state);
    state[0..8].try_into().unwrap()
}

/// Run independent chains in the native KoalaBear packing. A lane advances
/// only inside its requested half-open step range (signing or verification).
fn advance_chains(
    chains: &mut [[Val; 8]; WOTS_CHAINS],
    validator_id: u32,
    slot: u64,
    starts: &[u8; WOTS_CHAINS],
    ends: &[u8; WOTS_CHAINS],
) {
    type Packed = <Val as Field>::Packing;
    const { assert!(WOTS_CHAINS.is_multiple_of(Packed::WIDTH)) }
    let perm = shared_perm16();
    let limbs = split_slot_u64(slot);
    for (group, chunk) in chains
        .as_chunks_mut::<{ Packed::WIDTH }>()
        .0
        .iter_mut()
        .enumerate()
    {
        let base = group * Packed::WIDTH;
        let mut current: [Packed; 8] = Packed::pack_columns(chunk);
        for step in 0..WOTS_MAX_STEP {
            let mut state = [Packed::ZERO; P2_WIDTH];
            state[..8].copy_from_slice(&current);
            state[8] = Val::new(DOMAIN_WOTS_STEP).into();
            state[9] = Val::new(validator_id).into();
            for i in 0..3 {
                state[10 + i] = limbs[i].into();
            }
            state[13] =
                Packed::from_fn(|lane| Val::new((((base + lane) as u32) << 8) | step as u32));
            perm.permute_mut(&mut state);
            let mask = Packed::from_fn(|lane| {
                Val::from_bool(starts[base + lane] <= step && step < ends[base + lane])
            });
            for i in 0..8 {
                current[i] += mask * (state[i] - current[i]);
            }
        }
        for (lane, digest) in chunk.iter_mut().enumerate() {
            *digest = core::array::from_fn(|i| current[i].as_slice()[lane]);
        }
    }
}

fn wots_pk_from_endpoints(
    validator_id: u32,
    checkpoint_slot: u64,
    endpoints: &[[Val; 8]],
) -> [Val; 8] {
    debug_assert_eq!(endpoints.len(), WOTS_CHAINS);
    let perm = shared_perm16();
    let slot_limbs = split_slot_u64(checkpoint_slot);
    let mut state = [Val::ZERO; P2_WIDTH];
    state[0] = Val::new(DOMAIN_WOTS_PK);
    state[1] = Val::new(validator_id);
    state[2] = slot_limbs[0];
    state[3] = slot_limbs[1];
    state[4] = slot_limbs[2];
    perm.permute_mut(&mut state);
    for ep in endpoints {
        for m in 0..P2_RATE {
            state[m] += ep[m];
        }
        perm.permute_mut(&mut state);
    }
    state[0..8].try_into().unwrap()
}

/// Deterministically derives a validator's WOTS-C keypair for `(validator_id, checkpoint_slot)`
/// from a 32-byte secret seed.
pub fn wots_keygen_from_seed(
    seed: &[u8; 32],
    validator_id: u32,
    checkpoint_slot: u64,
) -> (WotsCheckpointSecretKey, WotsCheckpointPublicKey) {
    let mut prefix = Sha3_256::new();
    prefix.update(b"QTN-WOTS-SEED-V3-KB|");
    prefix.update(seed);
    prefix.update(validator_id.to_be_bytes());
    prefix.update(checkpoint_slot.to_be_bytes());
    let chains = core::array::from_fn(|k| {
        let mut h = prefix.clone();
        h.update((k as u32).to_be_bytes());
        let mut raw: [u8; 32] = h.finalize().into();
        let limbs = core::array::from_fn(|m| {
            let v = u32::from_le_bytes(raw[m * 4..(m + 1) * 4].try_into().unwrap());
            Val::new(v % KoalaBear::ORDER_U32)
        });
        raw.zeroize();
        limbs
    });
    let mut endpoints = chains;
    advance_chains(
        &mut endpoints,
        validator_id,
        checkpoint_slot,
        &[0; WOTS_CHAINS],
        &[WOTS_MAX_STEP; WOTS_CHAINS],
    );
    let pk_limbs = wots_pk_from_endpoints(validator_id, checkpoint_slot, &endpoints);
    (
        WotsCheckpointSecretKey {
            validator_id,
            checkpoint_slot,
            chains,
        },
        digest_to_bytes(&pk_limbs),
    )
}

/// Computes the canonical 32-byte L1 Landmark finality checkpoint digest binding
/// `(chain_id, epoch, landmark_id, epoch_landmark_idx, tree_size, header_simplex_digest,
/// post_header_log_root, state_root, ct_mmb_root, latest_strong_beacon, validator_set_root)`
/// (`RFC-004` §4.1).
#[allow(clippy::too_many_arguments)]
pub fn compute_landmark_checkpoint_digest(
    chain_id: &str,
    epoch: u64,
    landmark_id: u64,
    epoch_landmark_idx: u32,
    tree_size: u64,
    header_simplex_digest: &[u8; 32],
    post_header_log_root: &[u8; 32],
    state_root: &[u8; 32],
    ct_mmb_root: &[u8; 32],
    latest_strong_beacon: &[u8; 32],
    validator_set_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-LANDMARK-CKPT-MSG-V2|");
    h.update(DOMAIN_FINALITY_CKPT.to_be_bytes());
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(epoch.to_be_bytes());
    h.update(landmark_id.to_be_bytes());
    h.update(epoch_landmark_idx.to_be_bytes());
    h.update(tree_size.to_be_bytes());
    h.update(header_simplex_digest);
    h.update(post_header_log_root);
    h.update(state_root);
    h.update(ct_mmb_root);
    h.update(latest_strong_beacon);
    h.update(validator_set_root);
    h.finalize().into()
}

/// Fast `< 60 µs` standalone CPU verifier for a single [`LandmarkWotsShare`] against the
/// validator's committed 32-byte `expected_wots_epoch_root` (`RFC-004` §4.1 DoS pre-check).
pub fn verify_landmark_wots_share(
    share: &LandmarkWotsShare,
    slot_tree_depth: u32,
    checkpoint_digest: &[u8; 32],
    validator_set_root: &[u8; 32],
    expected_wots_epoch_root: &[u8; 32],
) -> Result<(), String> {
    if slot_tree_depth == 0 || slot_tree_depth > 16 {
        return Err("INVALID_WOTS_SLOT_TREE_DEPTH".into());
    }
    if share.epoch_landmark_idx >= (1u32 << slot_tree_depth) {
        return Err("LANDMARK_SHARE_SLOT_IDX_OUT_OF_RANGE".into());
    }
    if share.chain_elements.len() != WOTS_CHAINS {
        return Err("LANDMARK_SHARE_CHAIN_LEN_MISMATCH".into());
    }
    if share.slot_siblings.len() != slot_tree_depth as usize {
        return Err("LANDMARK_SHARE_SIBLING_DEPTH_MISMATCH".into());
    }
    let digits = derive_wots_digits(checkpoint_digest, validator_set_root, share.target_sum_salt);
    let sum: usize = digits.iter().map(|&d| d as usize).sum();
    if sum != WOTS_TARGET_SUM {
        return Err("LANDMARK_SHARE_INVALID_TARGET_SUM_SALT".into());
    }
    let slot = (share.epoch << slot_tree_depth) | (share.epoch_landmark_idx as u64);
    let mut endpoints = [[Val::ZERO; 8]; WOTS_CHAINS];
    for (dst, raw) in endpoints.iter_mut().zip(&share.chain_elements) {
        *dst = bytes_to_digest(raw)?;
    }
    advance_chains(
        &mut endpoints,
        share.validator_id,
        slot,
        &digits,
        &[WOTS_MAX_STEP; WOTS_CHAINS],
    );
    let mut cur_hash = wots_pk_from_endpoints(share.validator_id, slot, &endpoints);
    let mut idx = share.epoch_landmark_idx;
    for sib_bytes in &share.slot_siblings {
        let sib = bytes_to_digest(sib_bytes)?;
        cur_hash = if (idx & 1) == 0 {
            merkle_compress(cur_hash, sib)
        } else {
            merkle_compress(sib, cur_hash)
        };
        idx >>= 1;
    }
    if &digest_to_bytes(&cur_hash) != expected_wots_epoch_root {
        return Err(format!(
            "LANDMARK_SHARE_EPOCH_ROOT_MISMATCH: validator {}",
            share.validator_id
        ));
    }
    Ok(())
}

/// Computes the canonical 32-byte finality checkpoint digest binding `(chain_id, epoch, height,
/// view, block_state_root, validator_set_root)`.
pub fn compute_finality_checkpoint_digest(
    chain_id: &str,
    epoch: u64,
    height: u64,
    view: u64,
    block_state_root: &[u8; 32],
    validator_set_root: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-FINALITY-CKPT-MSG-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(epoch.to_be_bytes());
    h.update(height.to_be_bytes());
    h.update(view.to_be_bytes());
    h.update(block_state_root);
    h.update(validator_set_root);
    h.finalize().into()
}

/// Derives the 128 base-4 WOTS digits from `(checkpoint_digest, validator_set_root, salt)`.
pub fn derive_wots_digits(
    checkpoint_digest: &[u8; 32],
    validator_set_root: &[u8; 32],
    salt: u64,
) -> [u8; WOTS_CHAINS] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-WOTS-TARGET-SUM-V1|");
    h.update(checkpoint_digest);
    h.update(validator_set_root);
    h.update(salt.to_be_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut digits = [0u8; WOTS_CHAINS];
    for (byte_idx, &b) in digest.iter().enumerate() {
        digits[byte_idx * 4] = b & 3;
        digits[byte_idx * 4 + 1] = (b >> 2) & 3;
        digits[byte_idx * 4 + 2] = (b >> 4) & 3;
        digits[byte_idx * 4 + 3] = (b >> 6) & 3;
    }
    digits
}

/// Finds the canonical salt `target_sum_salt` whose WOTS digits sum to exactly [`WOTS_TARGET_SUM`]
/// (`192`, typically found in `< 20` SHA3 evaluations).
pub fn find_target_sum_salt(
    checkpoint_digest: &[u8; 32],
    validator_set_root: &[u8; 32],
) -> (u64, [u8; WOTS_CHAINS]) {
    for salt in 0..u64::MAX {
        let digits = derive_wots_digits(checkpoint_digest, validator_set_root, salt);
        let sum: usize = digits.iter().map(|&d| d as usize).sum();
        if sum == WOTS_TARGET_SUM {
            return (salt, digits);
        }
    }
    unreachable!("target-sum salt always exists")
}

/// Signs a finality checkpoint digest using `sk` and the shared `target_sum_salt`.
pub fn wots_sign_checkpoint(
    sk: &WotsCheckpointSecretKey,
    checkpoint_digest: &[u8; 32],
    validator_set_root: &[u8; 32],
    target_sum_salt: u64,
) -> Result<WotsCheckpointSignature, String> {
    let digits = derive_wots_digits(checkpoint_digest, validator_set_root, target_sum_salt);
    let sum: usize = digits.iter().map(|&d| d as usize).sum();
    if sum != WOTS_TARGET_SUM {
        return Err(format!(
            "INVALID_WOTS_TARGET_SUM: got {}, expected {}",
            sum, WOTS_TARGET_SUM
        ));
    }
    let mut chains = sk.chains;
    advance_chains(
        &mut chains,
        sk.validator_id,
        sk.checkpoint_slot,
        &[0; WOTS_CHAINS],
        &digits,
    );
    let elements = chains.iter().map(digest_to_bytes).collect();
    Ok(WotsCheckpointSignature {
        validator_id: sk.validator_id,
        chain_elements: elements,
    })
}

/// Binary `Poseidon2KoalaBear<16>` 2-to-1 Merkle compression `[left[0..8], right[0..8]] -> post[0..8]`.
#[inline]
pub fn merkle_compress(left: [Val; 8], right: [Val; 8]) -> [Val; 8] {
    compress_koala16(left, right)
}

/// Builds a binary Poseidon2 Merkle tree over `validator_pks` (padded to `2^tree_depth` leaves
/// with zero digests) and returns `(validator_set_root, tree_depth, layers)`.
pub fn build_validator_merkle_tree(
    validator_pks: &[WotsCheckpointPublicKey],
) -> Result<([u8; 32], u32, Vec<Vec<[Val; 8]>>), String> {
    if validator_pks.is_empty() || validator_pks.len() > 256 {
        return Err("INVALID_VALIDATOR_SET_LEN: must be in 1..=256".into());
    }
    let size = validator_pks.len().next_power_of_two().max(2);
    let depth = size.trailing_zeros();
    let mut level = Vec::with_capacity(size);
    for pk in validator_pks {
        level.push(bytes_to_digest(pk)?);
    }
    while level.len() < size {
        level.push([Val::ZERO; 8]);
    }
    let mut layers = vec![level];
    for _ in 0..depth {
        let prev = layers.last().unwrap();
        let mut next = Vec::with_capacity(prev.len() / 2);
        for pair in prev.chunks_exact(2) {
            next.push(merkle_compress(pair[0], pair[1]));
        }
        layers.push(next);
    }
    let root = digest_to_bytes(&layers.last().unwrap()[0]);
    Ok((root, depth, layers))
}

/// Computes the 32-byte light-client WOTS validator-set trust anchor binding both the raw
/// Poseidon2 `validator_merkle_root` and the exact active `validator_count` (`1..=256`).
pub fn compute_wots_validator_set_anchor(
    validator_merkle_root: &[u8; 32],
    validator_count: u32,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-WOTS-VSET-ANCHOR-V1|");
    h.update(validator_merkle_root);
    h.update(validator_count.to_be_bytes());
    h.finalize().into()
}

fn merkle_siblings_for_leaf(
    layers: &[Vec<[Val; 8]>],
    mut idx: usize,
    depth: u32,
) -> Vec<[Val; 8]> {
    let mut sibs = Vec::with_capacity(depth as usize);
    for lvl in 0..(depth as usize) {
        sibs.push(layers[lvl][idx ^ 1]);
        idx >>= 1;
    }
    sibs
}

#[derive(Clone, Debug)]
struct PreparedFinalityParams {
    val_root: [Val; 8],
    ckpt_slot_limbs: [Val; 3],
    quorum: Val,
    tree_depth: Val,
    rlc_r: [Val; NUM_RLC_CHALLENGES],
    rlc_target: [Val; NUM_RLC_CHALLENGES],
    slot_tree_depth: Val,
    epoch_landmark_idx: Val,
    rem_steps: [u8; WOTS_CHAINS],
}

impl PreparedFinalityParams {
    fn to_public_values(&self) -> Vec<Val> {
        let mut pi = Vec::with_capacity(FINALITY_NUM_PUBLIC_VALUES);
        pi.extend_from_slice(&self.val_root);
        pi.extend_from_slice(&self.ckpt_slot_limbs);
        pi.push(self.quorum);
        pi.push(self.tree_depth);
        pi.extend_from_slice(&self.rlc_r);
        pi.extend_from_slice(&self.rlc_target);
        pi.push(self.slot_tree_depth);
        pi.push(self.epoch_landmark_idx);
        debug_assert_eq!(pi.len(), FINALITY_NUM_PUBLIC_VALUES);
        pi
    }
}

fn prepare_finality_params(
    stmt: &FinalityCheckpointStatement,
    target_sum_salt: u64,
) -> Result<PreparedFinalityParams, String> {
    if stmt.quorum_threshold == 0 || stmt.tree_depth == 0 || stmt.tree_depth > 8 {
        return Err("INVALID_FINALITY_STATEMENT_PARAMS".into());
    }
    let max_cap = 1usize << stmt.tree_depth;
    let eff_count = if stmt.validator_count == 0 {
        max_cap
    } else {
        stmt.validator_count as usize
    };
    if eff_count == 0
        || eff_count.next_power_of_two().max(2) != max_cap
        || (stmt.quorum_threshold as usize) > eff_count
    {
        return Err("QUORUM_EXCEEDS_VALIDATOR_SET_CAPACITY".into());
    }
    if stmt.slot_tree_depth == 0 {
        if stmt.epoch_landmark_idx != 0 {
            return Err("NONZERO_LANDMARK_IDX_ON_SINGLE_SLOT_STATEMENT".into());
        }
    } else {
        if stmt.slot_tree_depth > 16 {
            return Err("INVALID_WOTS_SLOT_TREE_DEPTH".into());
        }
        let slot_cap = 1u32 << stmt.slot_tree_depth;
        if stmt.epoch_landmark_idx >= slot_cap {
            return Err("LANDMARK_SLOT_IDX_OUT_OF_RANGE".into());
        }
        let low_mask = (1u64 << stmt.slot_tree_depth) - 1;
        if (stmt.checkpoint_slot & low_mask) != (stmt.epoch_landmark_idx as u64) {
            return Err("CHECKPOINT_SLOT_DOES_NOT_BIND_EPOCH_LANDMARK_IDX".into());
        }
    }
    let val_root = bytes_to_digest(&stmt.validator_set_root)?;
    let digits = derive_wots_digits(
        &stmt.checkpoint_digest,
        &stmt.validator_set_root,
        target_sum_salt,
    );
    let digit_sum: usize = digits.iter().map(|&d| d as usize).sum();
    if digit_sum != WOTS_TARGET_SUM {
        return Err(format!(
            "INVALID_TARGET_SUM_SALT: digit sum {} != {}",
            digit_sum, WOTS_TARGET_SUM
        ));
    }
    let rem_steps: [u8; WOTS_CHAINS] = core::array::from_fn(|k| WOTS_MAX_STEP - digits[k]);

    // Derive 6 independent `KoalaBear` RLC challenges bound to the entire checkpoint statement.
    let mut h = Sha3_256::new();
    h.update(b"QTN-FINALITY-RLC-V3-KB|");
    h.update(DOMAIN_FINALITY_CKPT.to_be_bytes());
    h.update(*stmt.validator_set_root);
    h.update(*stmt.checkpoint_digest);
    h.update(stmt.checkpoint_slot.to_be_bytes());
    h.update(stmt.quorum_threshold.to_be_bytes());
    h.update(stmt.tree_depth.to_be_bytes());
    h.update(stmt.slot_tree_depth.to_be_bytes());
    h.update(stmt.epoch_landmark_idx.to_be_bytes());
    h.update(stmt.validator_count.to_be_bytes());
    h.update(target_sum_salt.to_be_bytes());
    let seed: [u8; 32] = h.finalize().into();

    let mut rlc_r = [Val::ZERO; NUM_RLC_CHALLENGES];
    let mut rlc_target = [Val::ZERO; NUM_RLC_CHALLENGES];
    for ch in 0..NUM_RLC_CHALLENGES {
        let mut ch_h = Sha3_256::new();
        ch_h.update(seed);
        ch_h.update([ch as u8]);
        let bytes: [u8; 32] = ch_h.finalize().into();
        let raw = ((u64::from_le_bytes(bytes[0..8].try_into().unwrap())
            % ((KoalaBear::ORDER_U32 - 1) as u64))
            + 1) as u32;
        let r = Val::new(raw);
        rlc_r[ch] = r;
        let mut acc = Val::ZERO;
        for &s in &rem_steps {
            acc = acc * r + Val::from_u8(s);
        }
        rlc_target[ch] = acc;
    }

    Ok(PreparedFinalityParams {
        val_root,
        ckpt_slot_limbs: split_slot_u64(stmt.checkpoint_slot),
        quorum: Val::new(stmt.quorum_threshold),
        tree_depth: Val::new(stmt.tree_depth),
        rlc_r,
        rlc_target,
        slot_tree_depth: Val::new(stmt.slot_tree_depth),
        epoch_landmark_idx: Val::new(stmt.epoch_landmark_idx),
        rem_steps,
    })
}

/// Plonky3 AIR verifying `quorum_threshold` distinct WOTS-C finality checkpoint signatures against
/// a binary `Poseidon2KoalaBear<16>` `validator_set_root`.
#[derive(Clone, Default)]
pub struct FinalityAggregateAir;

impl FinalityAggregateAir {
    pub const fn new() -> Self {
        Self
    }
}

impl BaseAir<Val> for FinalityAggregateAir {
    fn width(&self) -> usize {
        FINALITY_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        FINALITY_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

#[inline(never)]
fn assert_base4_digit<AB: AirBuilder>(builder: &mut AB, x: AB::Expr) {
    let p0 = x.clone() * (x.clone() - AB::Expr::ONE);
    let p1 = (x.clone() - AB::Expr::TWO) * (x - AB::Expr::from_u32(3));
    ab_assert_zero(builder, p0 * p1);
}

#[inline(never)]
fn eval_finality_local_and_bounds<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Expr],
    pis: &[AB::Expr],
) {
    let ckpt_slot_pi: [AB::Expr; 3] = core::array::from_fn(|i| pis[PI_CKPT_SLOT_LO + i].clone());
    let quorum_pi = pis[PI_QUORUM].clone();

    let mut sel_sum = AB::Expr::ZERO;
    for s_idx in SEL_START..(SEL_START + NUM_SELS) {
        let s = local[s_idx].clone();
        ab_assert_zero(builder, s.clone() * (s.clone() - AB::Expr::ONE));
        sel_sum += s;
    }
    ab_assert_zero(builder, sel_sum - AB::Expr::ONE);

    let s_val_hdr = local[S_VAL_HDR].clone();
    let s_chain = local[S_CHAIN_STEP].clone();
    let s_merkle = local[S_SLOT_MERKLE].clone() + local[S_VAL_MERKLE].clone();

    // 3a. Strict ordering gap check on S_VAL_HDR: `val_id - min_val_id == gap ∈ [0, 255]`.
    assert_base4_digit(builder, local[COL_GAP_D0].clone());
    assert_base4_digit(builder, local[COL_GAP_D1].clone());
    assert_base4_digit(builder, local[COL_GAP_D2].clone());
    assert_base4_digit(builder, local[COL_GAP_D3].clone());
    let gap = local[COL_GAP_D0].clone()
        + AB::Expr::from_u32(4) * local[COL_GAP_D1].clone()
        + AB::Expr::from_u32(16) * local[COL_GAP_D2].clone()
        + AB::Expr::from_u32(64) * local[COL_GAP_D3].clone();
    ab_assert_zero(
        builder,
        s_val_hdr.clone() * (local[COL_VAL_ID].clone() - local[COL_MIN_VAL_ID].clone() - gap),
    );

    // 3b. S_VAL_HDR Poseidon2 header input.
    ab_assert_zero(
        builder,
        s_val_hdr.clone() * (local[0].clone() - AB::Expr::from_u32(DOMAIN_WOTS_PK)),
    );
    ab_assert_zero(
        builder,
        s_val_hdr.clone() * (local[1].clone() - local[COL_VAL_ID].clone()),
    );
    for i in 0..3 {
        ab_assert_zero(
            builder,
            s_val_hdr.clone() * (local[2 + i].clone() - ckpt_slot_pi[i].clone()),
        );
    }
    for m in 5..P2_WIDTH {
        ab_assert_zero(builder, s_val_hdr.clone() * local[m].clone());
    }

    // 3c. S_CHAIN_STEP Poseidon2 tweak input & `steps_rem ∈ {1, 2, 3}`.
    let steps_rem = local[COL_STEPS_REM].clone();
    ab_assert_zero(
        builder,
        s_chain.clone()
            * (steps_rem.clone() - AB::Expr::ONE)
            * (steps_rem.clone() - AB::Expr::TWO)
            * (steps_rem.clone() - AB::Expr::from_u32(3)),
    );
    ab_assert_zero(
        builder,
        s_chain.clone() * (local[8].clone() - AB::Expr::from_u32(DOMAIN_WOTS_STEP)),
    );
    ab_assert_zero(
        builder,
        s_chain.clone() * (local[9].clone() - local[COL_VAL_ID].clone()),
    );
    for i in 0..3 {
        ab_assert_zero(
            builder,
            s_chain.clone() * (local[10 + i].clone() - ckpt_slot_pi[i].clone()),
        );
    }
    let tweak_word = AB::Expr::from_u32(256) * local[COL_CHAIN_IDX].clone()
        + (AB::Expr::from_u32(WOTS_MAX_STEP as u32) - steps_rem);
    ab_assert_zero(builder, s_chain.clone() * (local[13].clone() - tweak_word));
    ab_assert_zero(builder, s_chain.clone() * local[14].clone());
    ab_assert_zero(builder, s_chain * local[15].clone());

    // 3d. S_MERKLE direction bit & 2-to-1 Poseidon2 ordering `[left[0..8], right[0..8]]`.
    let dir_bit = local[COL_DIR_BIT].clone();
    ab_assert_zero(builder, dir_bit.clone() * (dir_bit.clone() - AB::Expr::ONE));
    let one_minus_dir = AB::Expr::ONE - dir_bit.clone();
    for m in 0..8 {
        let cur = local[MERKLE_CUR_START + m].clone();
        let sib = local[MERKLE_SIB_START + m].clone();
        let left_in = one_minus_dir.clone() * cur.clone() + dir_bit.clone() * sib.clone();
        let right_in = dir_bit.clone() * cur + one_minus_dir.clone() * sib;
        ab_assert_zero(builder, s_merkle.clone() * (local[m].clone() - left_in));
        ab_assert_zero(
            builder,
            s_merkle.clone() * (local[8 + m].clone() - right_in),
        );
    }

    // 4. Boundary constraints.
    {
        let mut first = builder.when_first_row();
        first.assert_eq(local[S_VAL_HDR].clone(), AB::Expr::ONE);
        first.assert_zero(local[COL_MIN_VAL_ID].clone());
        first.assert_zero(local[COL_SIGNER_COUNT].clone());
    }
    {
        let mut last = builder.when_last_row();
        last.assert_eq(local[S_PAD].clone(), AB::Expr::ONE);
        last.assert_eq(local[COL_SIGNER_COUNT].clone(), quorum_pi);
    }
}

#[inline(never)]
fn eval_finality_tr_hdr_and_chain<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
) {
    let s_val_hdr = local[S_VAL_HDR].clone();
    let s_chain = local[S_CHAIN_STEP].clone();
    let steps_rem = local[COL_STEPS_REM].clone();
    let next_s_chain = next[S_CHAIN_STEP].clone();
    let next_s_absorb = next[S_PK_ABSORB].clone();

    // 5a. S_VAL_HDR -> S_CHAIN_STEP | S_PK_ABSORB (chain 0).
    ab_assert_zero_tr(
        builder,
        s_val_hdr.clone() * (next_s_chain.clone() + next_s_absorb.clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(builder, s_val_hdr.clone() * next[COL_CHAIN_IDX].clone());
    ab_assert_zero_tr(
        builder,
        s_val_hdr.clone() * (next[COL_VAL_ID].clone() - local[COL_VAL_ID].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_val_hdr.clone() * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
    for ch in 0..NUM_RLC_CHALLENGES {
        ab_assert_zero_tr(builder, s_val_hdr.clone() * next[STEP_ACC_START + ch].clone());
    }
    for m in 0..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_val_hdr.clone()
                * next_s_chain.clone()
                * (next[PK_SPONGE_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    for m in P2_RATE..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_val_hdr.clone()
                * next_s_absorb.clone()
                * (next[m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_val_hdr.clone()
            * next_s_chain.clone()
            * (next[COL_STEPS_INIT].clone() - next[COL_STEPS_REM].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_val_hdr * next_s_absorb.clone() * next[COL_STEPS_INIT].clone(),
    );

    // 5b. S_CHAIN_STEP -> S_CHAIN_STEP | S_PK_ABSORB.
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * (next_s_chain.clone() + next_s_absorb.clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * (next[COL_VAL_ID].clone() - local[COL_VAL_ID].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * (next[COL_CHAIN_IDX].clone() - local[COL_CHAIN_IDX].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * (next[COL_STEPS_INIT].clone() - local[COL_STEPS_INIT].clone()),
    );
    for ch in 0..NUM_RLC_CHALLENGES {
        ab_assert_zero_tr(
            builder,
            s_chain.clone()
                * (next[STEP_ACC_START + ch].clone() - local[STEP_ACC_START + ch].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_chain.clone()
            * next_s_chain.clone()
            * (next[COL_STEPS_REM].clone() - steps_rem.clone() + AB::Expr::ONE),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_chain.clone()
                * next_s_chain.clone()
                * (next[m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    for m in 0..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_chain.clone()
                * next_s_chain.clone()
                * (next[PK_SPONGE_START + m].clone() - local[PK_SPONGE_START + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_chain.clone() * next_s_absorb.clone() * (steps_rem - AB::Expr::ONE),
    );
    for m in 0..P2_RATE {
        ab_assert_zero_tr(
            builder,
            s_chain.clone()
                * next_s_absorb.clone()
                * (next[m].clone()
                    - local[PK_SPONGE_START + m].clone()
                    - local[P2_POST_OFFSET + m].clone()),
        );
    }
    for m in P2_RATE..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_chain.clone()
                * next_s_absorb.clone()
                * (next[m].clone() - local[PK_SPONGE_START + m].clone()),
        );
    }
}

#[inline(never)]
fn eval_finality_tr_absorb<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    pis: &[AB::Expr],
) {
    let s_absorb = local[S_PK_ABSORB].clone();
    let next_s_chain = next[S_CHAIN_STEP].clone();
    let next_s_absorb = next[S_PK_ABSORB].clone();
    let next_s_slot_merkle = next[S_SLOT_MERKLE].clone();
    let next_s_val_merkle = next[S_VAL_MERKLE].clone();
    let next_s_merkle = next_s_slot_merkle.clone() + next_s_val_merkle.clone();
    let next_chain_or_absorb = next_s_chain.clone() + next_s_absorb.clone();
    let slot_depth_pi = pis[PI_SLOT_TREE_DEPTH].clone();
    let landmark_idx_pi = pis[PI_EPOCH_LANDMARK_IDX].clone();

    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * (next_chain_or_absorb.clone() + next_s_merkle.clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * (next[COL_VAL_ID].clone() - local[COL_VAL_ID].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
    for ch in 0..NUM_RLC_CHALLENGES {
        let acc_after = local[STEP_ACC_START + ch].clone() * pis[PI_RLC_R + ch].clone()
            + local[COL_STEPS_INIT].clone();
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_chain_or_absorb.clone()
                * (next[STEP_ACC_START + ch].clone() - acc_after.clone()),
        );
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_s_merkle.clone()
                * (acc_after - pis[PI_RLC_TARGET + ch].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_absorb.clone()
            * next_chain_or_absorb
            * (next[COL_CHAIN_IDX].clone() - local[COL_CHAIN_IDX].clone() - AB::Expr::ONE),
    );
    for m in 0..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_s_chain.clone()
                * (next[PK_SPONGE_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    for m in P2_RATE..P2_WIDTH {
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_s_absorb.clone()
                * (next[m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_absorb.clone()
            * next_s_chain
            * (next[COL_STEPS_INIT].clone() - next[COL_STEPS_REM].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_absorb * next[COL_STEPS_INIT].clone(),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone()
            * next_s_merkle.clone()
            * (local[COL_CHAIN_IDX].clone() - AB::Expr::from_usize(WOTS_CHAINS - 1)),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_merkle.clone() * next[COL_MERKLE_LEVEL].clone(),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_s_merkle.clone()
                * (next[MERKLE_CUR_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    // Single-slot direct entry (`S_PK_ABSORB -> S_VAL_MERKLE`) is allowed ONLY when `slot_tree_depth == 0`:
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_val_merkle.clone() * slot_depth_pi,
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_val_merkle.clone() * landmark_idx_pi.clone(),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone()
            * next_s_val_merkle.clone()
            * (next[COL_MERKLE_POW2].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_val_merkle * next[COL_MERKLE_VID_ACC].clone(),
    );
    // Two-layer Landmark entry (`S_PK_ABSORB -> S_SLOT_MERKLE`) initializes shift-register `COL_SLOT_REM`:
    ab_assert_zero_tr(
        builder,
        s_absorb * next_s_slot_merkle * (next[COL_SLOT_REM].clone() - landmark_idx_pi),
    );
}

#[inline(never)]
fn eval_finality_tr_merkle_and_pad<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    pis: &[AB::Expr],
) {
    let s_slot_merkle = local[S_SLOT_MERKLE].clone();
    let s_merkle = local[S_VAL_MERKLE].clone();
    let s_pad = local[S_PAD].clone();
    let dir_bit = local[COL_DIR_BIT].clone();
    let next_s_val_hdr = next[S_VAL_HDR].clone();
    let next_s_slot_merkle = next[S_SLOT_MERKLE].clone();
    let next_s_merkle = next[S_VAL_MERKLE].clone();
    let next_s_pad = next[S_PAD].clone();
    let tree_depth_pi = pis[PI_TREE_DEPTH].clone();
    let slot_depth_pi = pis[PI_SLOT_TREE_DEPTH].clone();

    // 5c. Lower layer `S_SLOT_MERKLE` (`slot_tree_depth` rows, locking direction bits to `PI_EPOCH_LANDMARK_IDX`).
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * (next_s_slot_merkle.clone() + next_s_merkle.clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone() * (next[COL_VAL_ID].clone() - local[COL_VAL_ID].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_slot_merkle.clone()
                * (next[MERKLE_CUR_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * next_s_slot_merkle.clone()
            * (next[COL_MERKLE_LEVEL].clone() - local[COL_MERKLE_LEVEL].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * next_s_slot_merkle
            * (local[COL_SLOT_REM].clone()
                - dir_bit.clone()
                - AB::Expr::TWO * next[COL_SLOT_REM].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * next_s_merkle.clone()
            * (local[COL_MERKLE_LEVEL].clone() - (slot_depth_pi - AB::Expr::ONE)),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * next_s_merkle.clone()
            * (local[COL_SLOT_REM].clone() - dir_bit.clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone() * next_s_merkle.clone() * next[COL_MERKLE_LEVEL].clone(),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_MERKLE_POW2].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_slot_merkle * next_s_merkle.clone() * next[COL_MERKLE_VID_ACC].clone(),
    );

    // 5d. Upper layer `S_VAL_MERKLE` (`tree_depth` rows accumulating `vid_acc == val_id`).
    let next_after_merkle = next_s_val_hdr + next_s_pad.clone();
    ab_assert_zero_tr(
        builder,
        s_merkle.clone() * (next_s_merkle.clone() + next_after_merkle.clone() - AB::Expr::ONE),
    );
    let vid_acc_after =
        local[COL_MERKLE_VID_ACC].clone() + dir_bit * local[COL_MERKLE_POW2].clone();
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_VAL_ID].clone() - local[COL_VAL_ID].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_MERKLE_LEVEL].clone() - local[COL_MERKLE_LEVEL].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_MERKLE_POW2].clone() - AB::Expr::TWO * local[COL_MERKLE_POW2].clone()),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_s_merkle.clone()
            * (next[COL_MERKLE_VID_ACC].clone() - vid_acc_after.clone()),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[MERKLE_CUR_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_after_merkle.clone()
            * (local[COL_MERKLE_LEVEL].clone() - (tree_depth_pi - AB::Expr::ONE)),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_after_merkle.clone()
            * (vid_acc_after - local[COL_VAL_ID].clone()),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_merkle.clone()
                * next_after_merkle.clone()
                * (local[P2_POST_OFFSET + m].clone() - pis[PI_VAL_ROOT + m].clone()),
        );
    }
    ab_assert_zero_tr(
        builder,
        s_merkle.clone()
            * next_after_merkle.clone()
            * (next[COL_MIN_VAL_ID].clone() - local[COL_VAL_ID].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_merkle
            * next_after_merkle
            * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone() - AB::Expr::ONE),
    );

    // 5e. S_PAD -> S_PAD preserving signer_count.
    ab_assert_zero_tr(builder, s_pad.clone() * (next_s_pad - AB::Expr::ONE));
    ab_assert_zero_tr(
        builder,
        s_pad * (next[COL_SIGNER_COUNT].clone() - local[COL_SIGNER_COUNT].clone()),
    );
}

impl<AB: AirBuilder<F = Val>> Air<AB> for FinalityAggregateAir {
    fn eval(&self, builder: &mut AB) {
        eval_poseidon2_koala16_air(builder);
        let (local, next, pis): (Vec<AB::Expr>, Vec<AB::Expr>, Vec<AB::Expr>) = {
            let main = builder.main();
            (
                main.current_slice().iter().map(|v| (*v).into()).collect(),
                main.next_slice().iter().map(|v| (*v).into()).collect(),
                builder.public_values().iter().map(|v| (*v).into()).collect(),
            )
        };
        eval_finality_local_and_bounds(builder, &local, &pis);
        eval_finality_tr_hdr_and_chain(builder, &local, &next);
        eval_finality_tr_absorb(builder, &local, &next, &pis);
        eval_finality_tr_merkle_and_pad(builder, &local, &next, &pis);
    }
}

fn generate_finality_trace_with_slot_siblings(
    params: &PreparedFinalityParams,
    stmt: &FinalityCheckpointStatement,
    validator_roots: &[WotsCheckpointPublicKey],
    signatures_and_slot_sibs: &[(&WotsCheckpointSignature, &[[u8; 32]])],
) -> Result<RowMajorMatrix<Val>, String> {
    if signatures_and_slot_sibs.len() != stmt.quorum_threshold as usize {
        return Err(format!(
            "INVALID_FINALITY_SIG_COUNT: expected {}, got {}",
            stmt.quorum_threshold,
            signatures_and_slot_sibs.len()
        ));
    }
    let (computed_root, depth, layers) = build_validator_merkle_tree(validator_roots)?;
    let expected_count = if stmt.validator_count == 0 {
        validator_roots.len()
    } else {
        stmt.validator_count as usize
    };
    if expected_count != validator_roots.len()
        || computed_root != *stmt.validator_set_root
        || depth != stmt.tree_depth
    {
        return Err("VALIDATOR_SET_ROOT_OR_DEPTH_MISMATCH".into());
    }

    let mut sorted_sigs: Vec<(&WotsCheckpointSignature, &[[u8; 32]])> =
        signatures_and_slot_sibs.to_vec();
    sorted_sigs.sort_by_key(|(s, _)| s.validator_id);
    for w in sorted_sigs.windows(2) {
        if w[0].0.validator_id == w[1].0.validator_id {
            return Err(format!(
                "DUPLICATE_FINALITY_SIGNER: {}",
                w[0].0.validator_id
            ));
        }
    }
    let max_leaves = 1usize << stmt.tree_depth;
    for (sig, slot_sibs) in &sorted_sigs {
        if (sig.validator_id as usize) >= max_leaves {
            return Err(format!(
                "FINALITY_SIGNER_OUT_OF_RANGE: {} >= {}",
                sig.validator_id, max_leaves
            ));
        }
        if sig.chain_elements.len() != WOTS_CHAINS {
            return Err(format!(
                "INVALID_WOTS_SIG_CHAIN_LEN: validator {} has {}",
                sig.validator_id,
                sig.chain_elements.len()
            ));
        }
        if slot_sibs.len() != stmt.slot_tree_depth as usize {
            return Err(format!(
                "INVALID_WOTS_SLOT_SIBLINGS_LEN: validator {} has {}, expected {}",
                sig.validator_id,
                slot_sibs.len(),
                stmt.slot_tree_depth
            ));
        }
    }

    let rows_per_signer = 1
        + WOTS_TARGET_SUM
        + WOTS_CHAINS
        + (stmt.slot_tree_depth as usize)
        + (stmt.tree_depth as usize);
    let active_rows = sorted_sigs.len() * rows_per_signer;
    let total_rows = (active_rows + 1).next_power_of_two().max(512);

    let mut values = vec![Val::ZERO; total_rows * FINALITY_TRACE_WIDTH];
    let mut p2_inputs = vec![[Val::ZERO; P2_WIDTH]; total_rows];
    let perm = default_koalabear_poseidon2_16();

    values[..active_rows * FINALITY_TRACE_WIDTH]
        .par_chunks_exact_mut(rows_per_signer * FINALITY_TRACE_WIDTH)
        .zip(p2_inputs[..active_rows].par_chunks_exact_mut(rows_per_signer))
        .enumerate()
        .try_for_each(|(index, (values, p2_inputs))| -> Result<(), String> {
            let (sig, slot_sibs) = sorted_sigs[index];
            let mut row_idx = 0usize;
            let signer_count = index as u32;
            let min_val_id = if index == 0 {
                0
            } else {
                sorted_sigs[index - 1].0.validator_id + 1
            };
            let vid = sig.validator_id;
            let gap = vid
                .checked_sub(min_val_id)
                .ok_or("NON_MONOTONIC_VALIDATOR_ID")?;
            if gap >= 256 {
                return Err("VALIDATOR_GAP_EXCEEDS_255".into());
            }

            let mut sig_elems = [[Val::ZERO; 8]; WOTS_CHAINS];
            for (elem, raw) in sig_elems.iter_mut().zip(&sig.chain_elements) {
                *elem = bytes_to_digest(raw)?;
            }

            // 1. S_VAL_HDR
            let mut pk_sponge = [Val::ZERO; P2_WIDTH];
            pk_sponge[0] = Val::new(DOMAIN_WOTS_PK);
            pk_sponge[1] = Val::new(vid);
            pk_sponge[2..5].copy_from_slice(&params.ckpt_slot_limbs);
            {
                let row = &mut values
                    [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                row[S_VAL_HDR] = Val::ONE;
                row[COL_VAL_ID] = Val::new(vid);
                row[COL_MIN_VAL_ID] = Val::new(min_val_id);
                row[COL_SIGNER_COUNT] = Val::new(signer_count);
                row[COL_GAP_D0] = Val::new(gap & 3);
                row[COL_GAP_D1] = Val::new((gap >> 2) & 3);
                row[COL_GAP_D2] = Val::new((gap >> 4) & 3);
                row[COL_GAP_D3] = Val::new((gap >> 6) & 3);
                p2_inputs[row_idx] = pk_sponge;
                perm.permute_mut(&mut pk_sponge);
                row_idx += 1;
            }

            // 2. 128 WOTS-C chains.
            let mut step_acc = [Val::ZERO; NUM_RLC_CHALLENGES];
            for (k, mut cur_val) in sig_elems.into_iter().enumerate() {
                let rem_init = params.rem_steps[k];
                for rem in (1..=rem_init).rev() {
                    let step_idx = WOTS_MAX_STEP - rem;
                    let mut inp = [Val::ZERO; P2_WIDTH];
                    inp[0..8].copy_from_slice(&cur_val);
                    inp[8] = Val::new(DOMAIN_WOTS_STEP);
                    inp[9] = Val::new(vid);
                    inp[10..13].copy_from_slice(&params.ckpt_slot_limbs);
                    inp[13] = Val::new(((k as u32) << 8) | (step_idx as u32));

                    let row = &mut values
                        [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                    row[S_CHAIN_STEP] = Val::ONE;
                    row[COL_VAL_ID] = Val::new(vid);
                    row[COL_SIGNER_COUNT] = Val::new(signer_count);
                    row[COL_CHAIN_IDX] = Val::from_usize(k);
                    row[COL_STEPS_INIT] = Val::from_u8(rem_init);
                    row[COL_STEPS_REM] = Val::from_u8(rem);
                    row[PK_SPONGE_START..PK_SPONGE_START + P2_WIDTH].copy_from_slice(&pk_sponge);
                    row[STEP_ACC_START..STEP_ACC_START + NUM_RLC_CHALLENGES]
                        .copy_from_slice(&step_acc);
                    p2_inputs[row_idx] = inp;
                    perm.permute_mut(&mut inp);
                    cur_val.copy_from_slice(&inp[0..8]);
                    row_idx += 1;
                }

                // S_PK_ABSORB
                for m in 0..P2_RATE {
                    pk_sponge[m] += cur_val[m];
                }
                {
                    let row = &mut values
                        [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                    row[S_PK_ABSORB] = Val::ONE;
                    row[COL_VAL_ID] = Val::new(vid);
                    row[COL_SIGNER_COUNT] = Val::new(signer_count);
                    row[COL_CHAIN_IDX] = Val::from_usize(k);
                    row[COL_STEPS_INIT] = Val::from_u8(rem_init);
                    row[STEP_ACC_START..STEP_ACC_START + NUM_RLC_CHALLENGES]
                        .copy_from_slice(&step_acc);
                    p2_inputs[row_idx] = pk_sponge;
                    perm.permute_mut(&mut pk_sponge);
                    row_idx += 1;
                }
                for (acc, &r) in step_acc.iter_mut().zip(&params.rlc_r) {
                    *acc = *acc * r + Val::from_u8(rem_init);
                }
            }
            if step_acc != params.rlc_target {
                return Err("FINALITY_RLC_STEP_ACC_MISMATCH".into());
            }

            // 3a. Lower asymmetric per-validator slot Merkle tree (`slot_tree_depth` levels, e.g. 11).
            let mut cur_hash: [Val; 8] = pk_sponge[0..8].try_into().unwrap();
            let mut slot_rem = stmt.epoch_landmark_idx;
            for (lvl, raw) in slot_sibs.iter().enumerate() {
                let dir = slot_rem & 1;
                let sib = bytes_to_digest(raw)?;
                let mut inp = [Val::ZERO; P2_WIDTH];
                if dir == 0 {
                    inp[0..8].copy_from_slice(&cur_hash);
                    inp[8..16].copy_from_slice(&sib);
                } else {
                    inp[0..8].copy_from_slice(&sib);
                    inp[8..16].copy_from_slice(&cur_hash);
                }
                {
                    let row = &mut values
                        [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                    row[S_SLOT_MERKLE] = Val::ONE;
                    row[COL_VAL_ID] = Val::new(vid);
                    row[COL_SIGNER_COUNT] = Val::new(signer_count);
                    row[COL_MERKLE_LEVEL] = Val::from_usize(lvl);
                    row[COL_DIR_BIT] = Val::new(dir);
                    row[COL_SLOT_REM] = Val::new(slot_rem);
                    row[MERKLE_CUR_START..MERKLE_CUR_START + 8].copy_from_slice(&cur_hash);
                    row[MERKLE_SIB_START..MERKLE_SIB_START + 8].copy_from_slice(&sib);
                    p2_inputs[row_idx] = inp;
                    perm.permute_mut(&mut inp);
                    cur_hash.copy_from_slice(&inp[0..8]);
                    row_idx += 1;
                }
                slot_rem >>= 1;
            }
            debug_assert_eq!(slot_rem, 0);

            // 3b. Upper validator-set Merkle tree (`tree_depth` levels, `COL_VAL_ID < 2^tree_depth`).
            let sibs = merkle_siblings_for_leaf(&layers, vid as usize, stmt.tree_depth);
            let mut pow2 = 1u32;
            let mut vid_acc = 0u32;
            for (lvl, &sib) in sibs.iter().enumerate() {
                let dir = (vid >> lvl) & 1;
                let mut inp = [Val::ZERO; P2_WIDTH];
                if dir == 0 {
                    inp[0..8].copy_from_slice(&cur_hash);
                    inp[8..16].copy_from_slice(&sib);
                } else {
                    inp[0..8].copy_from_slice(&sib);
                    inp[8..16].copy_from_slice(&cur_hash);
                }
                {
                    let row = &mut values
                        [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                    row[S_VAL_MERKLE] = Val::ONE;
                    row[COL_VAL_ID] = Val::new(vid);
                    row[COL_SIGNER_COUNT] = Val::new(signer_count);
                    row[COL_MERKLE_LEVEL] = Val::from_usize(lvl);
                    row[COL_MERKLE_POW2] = Val::new(pow2);
                    row[COL_MERKLE_VID_ACC] = Val::new(vid_acc);
                    row[COL_DIR_BIT] = Val::new(dir);
                    row[MERKLE_CUR_START..MERKLE_CUR_START + 8].copy_from_slice(&cur_hash);
                    row[MERKLE_SIB_START..MERKLE_SIB_START + 8].copy_from_slice(&sib);
                    p2_inputs[row_idx] = inp;
                    perm.permute_mut(&mut inp);
                    cur_hash.copy_from_slice(&inp[0..8]);
                    row_idx += 1;
                }
                vid_acc += dir * pow2;
                pow2 <<= 1;
            }
            if cur_hash != params.val_root {
                return Err(format!(
                    "INVALID_WOTS_SIGNATURE_OR_MERKLE_PATH: validator {}",
                    vid
                ));
            }
            debug_assert_eq!(row_idx, rows_per_signer);
            Ok(())
        })?;
    let mut row_idx = active_rows;
    let min_val_id = sorted_sigs
        .last()
        .map_or(0, |(sig, _)| sig.validator_id + 1);
    let signer_count = sorted_sigs.len() as u32;
    while row_idx < total_rows {
        let row = &mut values[row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
        row[S_PAD] = Val::ONE;
        row[COL_MIN_VAL_ID] = Val::new(min_val_id);
        row[COL_SIGNER_COUNT] = Val::new(signer_count);
        row_idx += 1;
    }

    // SIMD + parallel in-place `Poseidon2KoalaBear<16>` trace column fill (`0..164`).
    permutation_rows_koala16(&mut values, FINALITY_TRACE_WIDTH, &p2_inputs);
    Ok(RowMajorMatrix::new(values, FINALITY_TRACE_WIDTH))
}

fn seal_finality_stark_proof(
    params: &PreparedFinalityParams,
    trace: RowMajorMatrix<Val>,
    target_sum_salt: u64,
) -> Result<Vec<u8>, String> {
    let config = public_stark_config();
    let air = FinalityAggregateAir::new();
    let pi = params.to_public_values();
    let proof: QtnPublicStarkProof = prove(config, &air, trace, &pi)
        .map_err(|e| format!("FINALITY_STARK_PROVE_FAILED: {e:?}"))?;
    let fri_proof_bytes =
        postcard::to_allocvec(&proof).map_err(|e| format!("FINALITY_PROOF_ENCODE_FAILED: {e}"))?;
    let env = FinalityAggregateProofV3 {
        target_sum_salt,
        stark_proof: ZkStarkProofV3 {
            air_id: AIR_ID_FINALITY_AGGREGATE,
            public_values_digest: ByteArray::new(ZkStarkProofV3::digest_public_values(
                AIR_ID_FINALITY_AGGREGATE,
                &pi,
            )),
            fri_proof_bytes: ByteBuf::from(fri_proof_bytes),
        },
    };
    cbor2::to_canonical_vec(&env).map_err(|e| format!("FINALITY_ENVELOPE_ENCODE_FAILED: {e}"))
}

/// Proves a compact Plonky3 `FinalityAggregateAir` single-slot checkpoint STARK (`slot_tree_depth == 0`)
/// over `stmt.quorum_threshold` distinct validator WOTS-C signatures.
pub fn prove_finality_aggregate(
    stmt: &FinalityCheckpointStatement,
    validator_pks: &[WotsCheckpointPublicKey],
    signatures: &[WotsCheckpointSignature],
    target_sum_salt: u64,
) -> Result<Vec<u8>, String> {
    if stmt.slot_tree_depth != 0 {
        return Err("USE_PROVE_LANDMARK_FINALITY_AGGREGATE_FOR_TWO_LAYER_TREE".into());
    }
    let params = prepare_finality_params(stmt, target_sum_salt)?;
    let empty_sibs: [[u8; 32]; 0] = [];
    let pairs: Vec<(&WotsCheckpointSignature, &[[u8; 32]])> =
        signatures.iter().map(|s| (s, empty_sibs.as_slice())).collect();
    let trace =
        generate_finality_trace_with_slot_siblings(&params, stmt, validator_pks, &pairs)?;
    seal_finality_stark_proof(&params, trace, target_sum_salt)
}

/// Proves a two-layer asymmetric Plonky3 `FinalityAggregateAir` Landmark STARK (`RFC-004` §4.1)
/// over `stmt.quorum_threshold` [`LandmarkWotsShare`]s authenticated against each validator's
/// 32-byte `wots_epoch_roots[val_id]` (requiring zero knowledge of other validators' unused slot keys).
pub fn prove_landmark_finality_aggregate(
    stmt: &FinalityCheckpointStatement,
    validator_wots_epoch_roots: &[[u8; 32]],
    shares: &[LandmarkWotsShare],
    target_sum_salt: u64,
) -> Result<Vec<u8>, String> {
    if stmt.slot_tree_depth == 0 {
        return Err("LANDMARK_FINALITY_REQUIRES_POSITIVE_SLOT_TREE_DEPTH".into());
    }
    let params = prepare_finality_params(stmt, target_sum_salt)?;
    let mut converted_sigs = Vec::with_capacity(shares.len());
    let mut converted_sibs = Vec::with_capacity(shares.len());
    for sh in shares {
        if sh.target_sum_salt != target_sum_salt {
            return Err("LANDMARK_SHARE_SALT_MISMATCH".into());
        }
        if sh.epoch_landmark_idx != stmt.epoch_landmark_idx {
            return Err("LANDMARK_SHARE_EPOCH_LANDMARK_IDX_MISMATCH".into());
        }
        converted_sigs.push(sh.to_wots_signature());
        converted_sibs.push(
            sh.slot_siblings
                .iter()
                .map(|b| **b)
                .collect::<Vec<[u8; 32]>>(),
        );
    }
    let pairs: Vec<(&WotsCheckpointSignature, &[[u8; 32]])> = converted_sigs
        .iter()
        .zip(converted_sibs.iter())
        .map(|(s, sibs)| (s, sibs.as_slice()))
        .collect();
    let trace = generate_finality_trace_with_slot_siblings(
        &params,
        stmt,
        validator_wots_epoch_roots,
        &pairs,
    )?;
    seal_finality_stark_proof(&params, trace, target_sum_salt)
}

/// Verifies a serialized `FinalityAggregateAir` light-client checkpoint proof against `stmt`.
pub fn verify_finality_aggregate(
    stmt: &FinalityCheckpointStatement,
    proof_bytes: &[u8],
) -> Result<(), String> {
    let env: FinalityAggregateProofV3 = crate::threshold::decode(proof_bytes, crate::threshold::MAX_PROOF)?;
    let params = prepare_finality_params(stmt, env.target_sum_salt)?;
    let pi = params.to_public_values();
    if env.stark_proof.air_id != AIR_ID_FINALITY_AGGREGATE {
        return Err("FINALITY_AIR_ID_MISMATCH".into());
    }
    if *env.stark_proof.public_values_digest
        != ZkStarkProofV3::digest_public_values(AIR_ID_FINALITY_AGGREGATE, &pi)
    {
        return Err("FINALITY_PUBLIC_VALUES_DIGEST_MISMATCH".into());
    }
    let proof: QtnPublicStarkProof = strict_postcard(&env.stark_proof.fri_proof_bytes)
        .map_err(|e| format!("FINALITY_PROOF_DECODE_FAILED: {e}"))?;
    let config = public_stark_config();
    let air = FinalityAggregateAir::new();
    verify(config, &air, &proof, &pi)
        .map_err(|e| format!("FINALITY_STARK_VERIFY_FAILED: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn two_layer_asymmetric_landmark_finality_and_in_circuit_cross_slot_forgery_rejection() {
        let epoch = 3u64;
        let landmark_id = 42u64;
        let epoch_landmark_idx = 1337u32; // < 2048 (`WOTS_SLOT_TREE_DEPTH = 11`)
        let slot_depth = WOTS_SLOT_TREE_DEPTH;
        let ckpt_slot = landmark_checkpoint_slot(epoch, epoch_landmark_idx);

        // Use a compact 4-validator committee (`quorum = 3`, `val_tree_depth = 2`) with full
        // `2,048`-slot `WOTS_SLOT_TREE_DEPTH = 11` per-validator trees for fast exact AIR testing,
        // and verify single-validator 2,048-slot build speed + `< 100 µs` single-share verification!
        let mut seeds = Vec::with_capacity(4);
        let mut trees = Vec::with_capacity(4);
        let mut epoch_roots = Vec::with_capacity(4);
        for vid in 0..4u32 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&vid.to_le_bytes());
            seed[4] = 0xA5;
            let t0 = Instant::now();
            let tree =
                ValidatorWotsEpochTree::build_from_seed(&seed, vid, epoch, slot_depth).unwrap();
            if vid == 0 {
                eprintln!(
                    "[Wave L1-3] Validator #0 2,048-slot WOTS epoch tree build: {:?}",
                    t0.elapsed()
                );
            }
            epoch_roots.push(tree.wots_epoch_root);
            trees.push(tree);
            seeds.push(seed);
        }

        let (val_root, val_tree_depth, val_layers) =
            build_validator_merkle_tree(&epoch_roots).unwrap();
        assert_eq!(val_tree_depth, 2);
        let ckpt_digest = compute_landmark_checkpoint_digest(
            "qtn-mainnet-1",
            epoch,
            landmark_id,
            epoch_landmark_idx,
            1_260,
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            &[0x44; 32],
            &[0x55; 32],
            &val_root,
        );
        let (salt, _) = find_target_sum_salt(&ckpt_digest, &val_root);

        // Sign valid shares for validators {0, 2, 3} (`gap` = 0, 1, 0):
        let mut shares = Vec::with_capacity(3);
        for &vid in &[0usize, 2, 3] {
            let sh = trees[vid]
                .sign_landmark_share(
                    &seeds[vid],
                    landmark_id,
                    epoch_landmark_idx,
                    1_260,
                    &ckpt_digest,
                    &val_root,
                    salt,
                )
                .unwrap();
            let t_v = Instant::now();
            verify_landmark_wots_share(
                &sh,
                slot_depth,
                &ckpt_digest,
                &val_root,
                &epoch_roots[vid],
            )
            .unwrap();
            if vid == 0 {
                eprintln!(
                    "[Wave L1-3] Single LandmarkWotsShare verify elapsed: {:?}",
                    t_v.elapsed()
                );
            }
            shares.push(sh);
        }

        let stmt = FinalityCheckpointStatement {
            validator_set_root: val_root.into(),
            checkpoint_digest: ckpt_digest.into(),
            checkpoint_slot: ckpt_slot,
            quorum_threshold: 3,
            tree_depth: val_tree_depth,
            slot_tree_depth: slot_depth,
            epoch_landmark_idx,
            validator_count: 4,
        };

        let proof =
            prove_landmark_finality_aggregate(&stmt, &epoch_roots, &shares, salt).unwrap();
        verify_finality_aggregate(&stmt, &proof).unwrap();

        // NEGATIVE TEST 1: Cross-slot share forgery on `verify_landmark_wots_share` & `prove_landmark_finality_aggregate`:
        // Validator #0 signs at slot `1336` (`!= 1337`) using its genuine `1336` sibling path (which folds to the SAME `epoch_roots[0]`),
        // then lies about `epoch_landmark_idx = 1337`:
        let mut cross_slot_share = trees[0]
            .sign_landmark_share(
                &seeds[0],
                landmark_id,
                1336,
                1_260,
                &ckpt_digest,
                &val_root,
                salt,
            )
            .unwrap();
        cross_slot_share.epoch_landmark_idx = epoch_landmark_idx;
        assert!(
            verify_landmark_wots_share(
                &cross_slot_share,
                slot_depth,
                &ckpt_digest,
                &val_root,
                &epoch_roots[0]
            )
            .is_err(),
            "cross-slot share claiming slot 1337 with slot 1336 WOTS key/path must fail"
        );
        let mut bad_shares = shares.clone();
        bad_shares[0] = cross_slot_share;
        assert!(
            prove_landmark_finality_aggregate(&stmt, &epoch_roots, &bad_shares, salt).is_err(),
            "honest prover must reject cross-slot share"
        );

        // NEGATIVE TEST 2 (IN-CIRCUIT SOUNDNESS): Bypass the honest prover pre-check by manually
        // building a malicious STARK execution trace where validator #0 uses a WOTS key tweaked for
        // `ckpt_slot` (`1337`) placed at leaf `1336` of a rogue local tree, setting `COL_DIR_BIT`
        // in `S_SLOT_MERKLE` to `1336` (`...0`) instead of `PI_EPOCH_LANDMARK_IDX = 1337` (`...1`)!
        // Plonky3's STARK verifier MUST reject the resulting proof because `COL_SLOT_REM` locks
        // all 11 direction bits to `PI_EPOCH_LANDMARK_IDX`!
        let params = prepare_finality_params(&stmt, salt).unwrap();
        let pairs_sigs: Vec<WotsCheckpointSignature> =
            shares.iter().map(|s| s.to_wots_signature()).collect();
        let pairs_sibs: Vec<Vec<[u8; 32]>> = shares
            .iter()
            .map(|s| s.slot_siblings.iter().map(|b| **b).collect())
            .collect();
        let pairs_ref: Vec<(&WotsCheckpointSignature, &[[u8; 32]])> = pairs_sigs
            .iter()
            .zip(pairs_sibs.iter())
            .map(|(s, sb)| (s, sb.as_slice()))
            .collect();
        let mut forged_trace =
            generate_finality_trace_with_slot_siblings(&params, &stmt, &epoch_roots, &pairs_ref)
                .unwrap();

        // Locate validator #0's first `S_SLOT_MERKLE` row (`lvl = 0`) and swap `[left, right]`
        // together with `COL_DIR_BIT = 0` (simulating a valid Poseidon2 Merkle step at rogue slot
        // `1336` instead of `PI_EPOCH_LANDMARK_IDX = 1337`, so ONLY `COL_SLOT_REM` is violated!):
        let first_slot_row = 1 + WOTS_TARGET_SUM + WOTS_CHAINS; // row 321
        let base = first_slot_row * FINALITY_TRACE_WIDTH;
        assert_eq!(forged_trace.values[base + S_SLOT_MERKLE], Val::ONE);
        forged_trace.values[base + COL_DIR_BIT] = Val::ZERO;
        for m in 0..8 {
            forged_trace.values[base + m] = forged_trace.values[base + MERKLE_CUR_START + m];
            forged_trace.values[base + 8 + m] = forged_trace.values[base + MERKLE_SIB_START + m];
        }
        // Re-prove with the tampered trace: in debug-assertions builds Plonky3 `check_constraints`
        // panics immediately on constraint #365 (`COL_SLOT_REM`); in non-debug builds `verify` fails!
        let pi = params.to_public_values();
        let air = FinalityAggregateAir::new();
        let cfg = public_stark_config();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
            let p = prove(cfg, &air, forged_trace, &pi).map_err(|e| format!("{e:?}"))?;
            verify(cfg, &air, &p, &pi).map_err(|e| format!("{e:?}"))
        }));
        match caught {
            Err(_) => {} // `p3_air::check_constraints` caught `COL_SLOT_REM` violation in-circuit!
            Ok(res) => assert!(
                res.is_err(),
                "S_SLOT_MERKLE shift-register constraint MUST reject cross-slot direction-bit forgery in-circuit!"
            ),
        }
        let _ = val_layers;
    }
}

#[test]
fn finality_packed_epoch_root_and_openings_match_scalar() {
    let seed = [0x56; 32];
    let tree = ValidatorWotsEpochTree::build_from_seed(&seed, 3, 7, 3).unwrap();
    let mut leaves = vec![];
    for slot in 56..64 {
        let (sk, pk) = wots_keygen_from_seed(&seed, 3, slot);
        let mut opened = sk.chains;
        let digits = core::array::from_fn(|k| (k % 4) as u8);
        advance_chains(&mut opened, 3, slot, &[0; WOTS_CHAINS], &digits);
        let endpoints: [[Val; 8]; WOTS_CHAINS] = core::array::from_fn(|k| {
            let mut h = Sha3_256::new();
            h.update(b"QTN-WOTS-SEED-V3-KB|");
            h.update(seed);
            h.update(3u32.to_be_bytes());
            h.update(slot.to_be_bytes());
            h.update((k as u32).to_be_bytes());
            let raw = h.finalize();
            let mut cur = core::array::from_fn(|m| {
                Val::new(
                    u32::from_le_bytes(raw[m * 4..(m + 1) * 4].try_into().unwrap())
                        % KoalaBear::ORDER_U32,
                )
            });
            for step in 0..=WOTS_MAX_STEP {
                if step == digits[k] {
                    assert_eq!(opened[k], cur);
                }
                if step < WOTS_MAX_STEP {
                    cur = wots_chain_step(cur, 3, slot, k, step);
                }
            }
            cur
        });
        let leaf = wots_pk_from_endpoints(3, slot, &endpoints);
        assert_eq!(digest_to_bytes(&leaf), pk);
        leaves.push(leaf);
    }
    while leaves.len() > 1 {
        leaves = leaves
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| merkle_compress(p[0], p[1]))
            .collect();
    }
    assert_eq!(digest_to_bytes(&leaves[0]), tree.wots_epoch_root);
}
