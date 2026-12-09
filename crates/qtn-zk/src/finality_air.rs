//! Plonky3 Light-Client Post-Quantum Finality Checkpoint Aggregation (`FinalityAggregateAir`,
//! `RFC-001` M4).
//!
//! Compresses a `quorum_threshold`-of-`2^tree_depth` (e.g., `43-of-64`) validator finality quorum
//! into a single compact Plonky3 STARK proof over Goldilocks + Poseidon2:
//!
//! - Each validator holds a post-quantum hash-based Target-Sum Winternitz (`WOTS-C`, `w = 4`,
//!   `128` 2-bit chains = `256`-bit digest, exact target sum `S = 192`, domain-tweaked per
//!   `(val_id, checkpoint_slot, chain_idx, step_idx)`) checkpoint key whose public key is a leaf
//!   in the epoch's binary Poseidon2 Merkle `validator_set_root`.
//! - `FinalityAggregateAir` verifies in-circuit:
//!   1. All `quorum_threshold` signers hold strictly increasing validator indices (`val_id_0 <
//!      val_id_1 < ...`), eliminating duplicate-vote attacks.
//!   2. Every signer's WOTS-C signature executes the exact `3 - d_k` chain steps for all `128`
//!      target-sum digits of the checkpoint message (bound via 3 Goldilocks RLC challenges,
//!      `> 171`-bit Schwartz-Zippel soundness).
//!   3. Every recovered `pk_v` authenticates against `validator_set_root` at exact leaf position
//!      `val_id` through `tree_depth` binary Poseidon2 Merkle levels.
//! - Uses compact non-hiding [`crate::stark_config::public_stark_config`] (`130`-bit conjectured
//!   post-quantum FRI soundness) because finality votes and headers are public.

use crate::mldsa_air::{GoldilocksPoseidon2Air8, P2_NUM_COLS};
use crate::poseidon::{
    bytes_to_digest, digest_to_bytes, poseidon2_8_air_constants, P2_RATE, P2_WIDTH,
};
use crate::stark_config::{public_stark_config, QtnPublicStarkProof};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    default_goldilocks_poseidon2_8, GenericPoseidon2LinearLayersGoldilocks, Goldilocks,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify, SubAirBuilder};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Number of base-4 Winternitz chains (`128 * 2 = 256` bits).
pub const WOTS_CHAINS: usize = 128;
/// Maximum step index per base-4 chain (`w - 1 = 3`).
pub const WOTS_MAX_STEP: u8 = 3;
/// Exact Target-Sum Winternitz digit sum (`128 * 1.5 = 192`; guarantees `sum(3 - d_k) == 192`).
pub const WOTS_TARGET_SUM: usize = 192;

/// Domain tag for WOTS-C chain step hashing (`"QTN_WST1"`).
pub const DOMAIN_WOTS_STEP: u64 = 0x5154_4E5F_5753_5431;
/// Domain tag for WOTS-C public key sponge header (`"QTN_WPK1"`).
pub const DOMAIN_WOTS_PK: u64 = 0x5154_4E5F_5750_4B31;
/// Domain tag for checkpoint message digest (`"QTN_FCK1"`).
pub const DOMAIN_FINALITY_CKPT: u64 = 0x5154_4E5F_4643_4B31;

const P2_POST_OFFSET: usize = P2_NUM_COLS - P2_WIDTH;
const NUM_RLC_CHALLENGES: usize = 3;

// Selectors (5 one-hot booleans).
const SEL_START: usize = P2_NUM_COLS;
const S_VAL_HDR: usize = SEL_START;
const S_CHAIN_STEP: usize = SEL_START + 1;
const S_PK_ABSORB: usize = SEL_START + 2;
const S_MERKLE: usize = SEL_START + 3;
const S_PAD: usize = SEL_START + 4;
const NUM_SELS: usize = 5;

// Control & ordering columns (14 cols).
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

// Running state columns (19 cols).
const PK_SPONGE_START: usize = CTRL_START + 14; // 8 cols
const STEP_ACC_START: usize = PK_SPONGE_START + P2_WIDTH; // 3 cols
const MERKLE_CUR_START: usize = STEP_ACC_START + NUM_RLC_CHALLENGES; // 4 cols
const MERKLE_SIB_START: usize = MERKLE_CUR_START + 4; // 4 cols

/// Total trace width of [`FinalityAggregateAir`] (`132` columns).
pub const FINALITY_TRACE_WIDTH: usize = MERKLE_SIB_START + 4;

// Public values (`13` Goldilocks elements).
const PI_VAL_ROOT: usize = 0; // 4
const PI_CKPT_SLOT: usize = 4; // 1
const PI_QUORUM: usize = 5; // 1
const PI_TREE_DEPTH: usize = 6; // 1
const PI_RLC_R: usize = 7; // 3
const PI_RLC_TARGET: usize = 10; // 3
pub const FINALITY_NUM_PUBLIC_VALUES: usize = 13;

/// Per-validator WOTS-C secret key for one checkpoint slot (zeroized on drop).
#[derive(Clone)]
pub struct WotsCheckpointSecretKey {
    pub validator_id: u32,
    pub checkpoint_slot: u64,
    chains: Vec<[Goldilocks; 4]>,
}

impl Drop for WotsCheckpointSecretKey {
    fn drop(&mut self) {
        for elem in &mut self.chains {
            for limb in elem.iter_mut() {
                let mut raw = limb.as_canonical_u64();
                raw.zeroize();
                *limb = Goldilocks::ZERO;
            }
        }
        self.chains.clear();
    }
}

/// Public WOTS-C checkpoint key (`32` bytes = 4 Goldilocks limbs).
pub type WotsCheckpointPublicKey = [u8; 32];

/// Single validator's WOTS-C checkpoint signature (`128` 32-byte chain elements).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WotsCheckpointSignature {
    pub validator_id: u32,
    pub chain_elements: Vec<[u8; 32]>,
}

/// Public statement for [`prove_finality_aggregate`] / [`verify_finality_aggregate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCheckpointStatement {
    pub validator_set_root: [u8; 32],
    pub checkpoint_digest: [u8; 32],
    pub checkpoint_slot: u64,
    pub quorum_threshold: u32,
    pub tree_depth: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FinalityAggregateEnvelope {
    version: u8,
    target_sum_salt: u64,
    stark_proof: Vec<u8>,
}

/// Evaluates one tweaked WOTS-C hash step.
#[inline]
fn wots_chain_step(
    val: [Goldilocks; 4],
    validator_id: u32,
    checkpoint_slot: u64,
    chain_idx: usize,
    step_idx: u8,
) -> [Goldilocks; 4] {
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [
        val[0],
        val[1],
        val[2],
        val[3],
        Goldilocks::new(DOMAIN_WOTS_STEP),
        Goldilocks::from_u32(validator_id),
        Goldilocks::new(checkpoint_slot),
        Goldilocks::new(((chain_idx as u64) << 8) | (step_idx as u64)),
    ];
    perm.permute_mut(&mut state);
    [state[0], state[1], state[2], state[3]]
}

fn wots_pk_from_endpoints(
    validator_id: u32,
    checkpoint_slot: u64,
    endpoints: &[[Goldilocks; 4]],
) -> [Goldilocks; 4] {
    debug_assert_eq!(endpoints.len(), WOTS_CHAINS);
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [
        Goldilocks::new(DOMAIN_WOTS_PK),
        Goldilocks::from_u32(validator_id),
        Goldilocks::new(checkpoint_slot),
        Goldilocks::ZERO,
        Goldilocks::ZERO,
        Goldilocks::ZERO,
        Goldilocks::ZERO,
        Goldilocks::ZERO,
    ];
    perm.permute_mut(&mut state);
    for ep in endpoints {
        for m in 0..P2_RATE {
            state[m] += ep[m];
        }
        perm.permute_mut(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}

/// Deterministically derives a validator's WOTS-C keypair for `(validator_id, checkpoint_slot)`
/// from a 32-byte secret seed.
pub fn wots_keygen_from_seed(
    seed: &[u8; 32],
    validator_id: u32,
    checkpoint_slot: u64,
) -> (WotsCheckpointSecretKey, WotsCheckpointPublicKey) {
    let mut chains = Vec::with_capacity(WOTS_CHAINS);
    let mut endpoints = Vec::with_capacity(WOTS_CHAINS);
    for k in 0..WOTS_CHAINS {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WOTS-SEED-V1|");
        h.update(seed);
        h.update(validator_id.to_be_bytes());
        h.update(checkpoint_slot.to_be_bytes());
        h.update((k as u32).to_be_bytes());
        let raw: [u8; 32] = h.finalize().into();
        let sk_k: [Goldilocks; 4] = core::array::from_fn(|m| {
            let v = u64::from_le_bytes(raw[m * 8..(m + 1) * 8].try_into().unwrap())
                % Goldilocks::ORDER_U64;
            Goldilocks::new(v)
        });
        let mut cur = sk_k;
        for step in 0..WOTS_MAX_STEP {
            cur = wots_chain_step(cur, validator_id, checkpoint_slot, k, step);
        }
        chains.push(sk_k);
        endpoints.push(cur);
    }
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
    let mut elements = Vec::with_capacity(WOTS_CHAINS);
    for (k, &d) in digits.iter().enumerate() {
        let mut cur = sk.chains[k];
        for step in 0..d {
            cur = wots_chain_step(cur, sk.validator_id, sk.checkpoint_slot, k, step);
        }
        elements.push(digest_to_bytes(&cur));
    }
    Ok(WotsCheckpointSignature {
        validator_id: sk.validator_id,
        chain_elements: elements,
    })
}

/// Binary Poseidon2 2-to-1 Merkle compression `[left[0..4], right[0..4]] -> post[0..4]`.
#[inline]
pub fn merkle_compress(left: [Goldilocks; 4], right: [Goldilocks; 4]) -> [Goldilocks; 4] {
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [
        left[0], left[1], left[2], left[3], right[0], right[1], right[2], right[3],
    ];
    perm.permute_mut(&mut state);
    [state[0], state[1], state[2], state[3]]
}

/// Builds a binary Poseidon2 Merkle tree over `validator_pks` (padded to `2^tree_depth` leaves
/// with zero digests) and returns `(validator_set_root, tree_depth, layers)`.
pub fn build_validator_merkle_tree(
    validator_pks: &[WotsCheckpointPublicKey],
) -> Result<([u8; 32], u32, Vec<Vec<[Goldilocks; 4]>>), String> {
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
        level.push([Goldilocks::ZERO; 4]);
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

fn merkle_siblings_for_leaf(
    layers: &[Vec<[Goldilocks; 4]>],
    mut idx: usize,
    depth: u32,
) -> Vec<[Goldilocks; 4]> {
    let mut sibs = Vec::with_capacity(depth as usize);
    for lvl in 0..(depth as usize) {
        sibs.push(layers[lvl][idx ^ 1]);
        idx >>= 1;
    }
    sibs
}

#[derive(Clone, Debug)]
struct PreparedFinalityParams {
    val_root: [Goldilocks; 4],
    ckpt_slot: Goldilocks,
    quorum: Goldilocks,
    tree_depth: Goldilocks,
    rlc_r: [Goldilocks; NUM_RLC_CHALLENGES],
    rlc_target: [Goldilocks; NUM_RLC_CHALLENGES],
    rem_steps: [u8; WOTS_CHAINS],
}

impl PreparedFinalityParams {
    fn to_public_values(&self) -> Vec<Goldilocks> {
        let mut pi = Vec::with_capacity(FINALITY_NUM_PUBLIC_VALUES);
        pi.extend_from_slice(&self.val_root);
        pi.push(self.ckpt_slot);
        pi.push(self.quorum);
        pi.push(self.tree_depth);
        pi.extend_from_slice(&self.rlc_r);
        pi.extend_from_slice(&self.rlc_target);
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
    if (stmt.quorum_threshold as usize) > (1usize << stmt.tree_depth) {
        return Err("QUORUM_EXCEEDS_VALIDATOR_SET_CAPACITY".into());
    }
    if stmt.checkpoint_slot >= Goldilocks::ORDER_U64 {
        return Err("CHECKPOINT_SLOT_EXCEEDS_GOLDILOCKS".into());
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

    // Derive 3 independent Goldilocks RLC challenges bound to the entire checkpoint statement.
    let mut h = Sha3_256::new();
    h.update(b"QTN-FINALITY-RLC-V1|");
    h.update(DOMAIN_FINALITY_CKPT.to_be_bytes());
    h.update(stmt.validator_set_root);
    h.update(stmt.checkpoint_digest);
    h.update(stmt.checkpoint_slot.to_be_bytes());
    h.update(stmt.quorum_threshold.to_be_bytes());
    h.update(stmt.tree_depth.to_be_bytes());
    h.update(target_sum_salt.to_be_bytes());
    let seed: [u8; 32] = h.finalize().into();

    let mut rlc_r = [Goldilocks::ZERO; NUM_RLC_CHALLENGES];
    let mut rlc_target = [Goldilocks::ZERO; NUM_RLC_CHALLENGES];
    for ch in 0..NUM_RLC_CHALLENGES {
        let mut ch_h = Sha3_256::new();
        ch_h.update(seed);
        ch_h.update([ch as u8]);
        let bytes: [u8; 32] = ch_h.finalize().into();
        let raw = (u64::from_le_bytes(bytes[0..8].try_into().unwrap())
            % (Goldilocks::ORDER_U64 - 1))
            + 1;
        let r = Goldilocks::new(raw);
        rlc_r[ch] = r;
        let mut acc = Goldilocks::ZERO;
        for &s in &rem_steps {
            acc = acc * r + Goldilocks::from_u8(s);
        }
        rlc_target[ch] = acc;
    }

    Ok(PreparedFinalityParams {
        val_root,
        ckpt_slot: Goldilocks::new(stmt.checkpoint_slot),
        quorum: Goldilocks::from_u32(stmt.quorum_threshold),
        tree_depth: Goldilocks::from_u32(stmt.tree_depth),
        rlc_r,
        rlc_target,
        rem_steps,
    })
}

/// Plonky3 AIR verifying `quorum_threshold` distinct WOTS-C finality checkpoint signatures against
/// a binary Poseidon2 `validator_set_root`.
#[derive(Clone)]
pub struct FinalityAggregateAir {
    p2_air: GoldilocksPoseidon2Air8,
}

impl Default for FinalityAggregateAir {
    fn default() -> Self {
        Self::new()
    }
}

impl FinalityAggregateAir {
    pub fn new() -> Self {
        Self {
            p2_air: Poseidon2Air::new(poseidon2_8_air_constants()),
        }
    }
}

impl BaseAir<Goldilocks> for FinalityAggregateAir {
    fn width(&self) -> usize {
        FINALITY_TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        FINALITY_NUM_PUBLIC_VALUES
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(7)
    }
}

#[inline]
fn assert_base4_digit<AB: AirBuilder>(builder: &mut AB, d: AB::Var) {
    let x: AB::Expr = d.into();
    let p0 = x.clone() * (x.clone() - AB::Expr::ONE);
    let p1 = (x.clone() - AB::Expr::TWO) * (x - AB::Expr::from_u32(3));
    builder.assert_zero(p0 * p1);
}

impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for FinalityAggregateAir {
    fn eval(&self, builder: &mut AB) {
        // 1. Embedded width-8 Poseidon2 permutation (degree 7).
        {
            let mut p2_builder =
                SubAirBuilder::<_, GoldilocksPoseidon2Air8, AB::Var>::new(builder, 0..P2_NUM_COLS);
            self.p2_air.eval(&mut p2_builder);
        }

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();

        let val_root: [AB::Expr; 4] = core::array::from_fn(|i| pis[PI_VAL_ROOT + i].into());
        let ckpt_slot_pi: AB::Expr = pis[PI_CKPT_SLOT].into();
        let quorum_pi: AB::Expr = pis[PI_QUORUM].into();
        let tree_depth_pi: AB::Expr = pis[PI_TREE_DEPTH].into();
        let rlc_r: [AB::Expr; NUM_RLC_CHALLENGES] =
            core::array::from_fn(|i| pis[PI_RLC_R + i].into());
        let rlc_target: [AB::Expr; NUM_RLC_CHALLENGES] =
            core::array::from_fn(|i| pis[PI_RLC_TARGET + i].into());

        // 2. One-hot selectors.
        let mut sel_sum = AB::Expr::ZERO;
        for s_idx in SEL_START..(SEL_START + NUM_SELS) {
            let s: AB::Expr = local[s_idx].into();
            builder.assert_bool(s.clone());
            sel_sum += s;
        }
        builder.assert_eq(sel_sum, AB::Expr::ONE);

        let s_val_hdr: AB::Expr = local[S_VAL_HDR].into();
        let s_chain: AB::Expr = local[S_CHAIN_STEP].into();
        let s_absorb: AB::Expr = local[S_PK_ABSORB].into();
        let s_merkle: AB::Expr = local[S_MERKLE].into();
        let s_pad: AB::Expr = local[S_PAD].into();

        // 3. Per-row local invariants.
        // 3a. Strict ordering gap check on S_VAL_HDR: `val_id - min_val_id == gap ∈ [0, 255]`.
        assert_base4_digit(builder, local[COL_GAP_D0]);
        assert_base4_digit(builder, local[COL_GAP_D1]);
        assert_base4_digit(builder, local[COL_GAP_D2]);
        assert_base4_digit(builder, local[COL_GAP_D3]);
        let gap = AB::Expr::from(local[COL_GAP_D0])
            + AB::Expr::from_u32(4) * local[COL_GAP_D1]
            + AB::Expr::from_u32(16) * local[COL_GAP_D2]
            + AB::Expr::from_u32(64) * local[COL_GAP_D3];
        builder.assert_zero(
            s_val_hdr.clone()
                * (local[COL_VAL_ID].into() - local[COL_MIN_VAL_ID].into() - gap),
        );

        // 3b. S_VAL_HDR Poseidon2 header input: `[DOMAIN_WOTS_PK, val_id, ckpt_slot, 0, 0, 0, 0, 0]`.
        builder.assert_zero(
            s_val_hdr.clone() * (local[0].into() - AB::Expr::from_u64(DOMAIN_WOTS_PK)),
        );
        builder.assert_zero(s_val_hdr.clone() * (local[1].into() - local[COL_VAL_ID].into()));
        builder.assert_zero(s_val_hdr.clone() * (local[2].into() - ckpt_slot_pi.clone()));
        for m in 3..P2_WIDTH {
            builder.assert_zero(s_val_hdr.clone() * local[m].into());
        }

        // 3c. S_CHAIN_STEP Poseidon2 tweak input & `steps_rem ∈ {1, 2, 3}`.
        let steps_rem: AB::Expr = local[COL_STEPS_REM].into();
        builder.assert_zero(
            s_chain.clone()
                * (steps_rem.clone() - AB::Expr::ONE)
                * (steps_rem.clone() - AB::Expr::TWO)
                * (steps_rem.clone() - AB::Expr::from_u32(3)),
        );
        builder.assert_zero(
            s_chain.clone() * (local[4].into() - AB::Expr::from_u64(DOMAIN_WOTS_STEP)),
        );
        builder.assert_zero(s_chain.clone() * (local[5].into() - local[COL_VAL_ID].into()));
        builder.assert_zero(s_chain.clone() * (local[6].into() - ckpt_slot_pi));
        let tweak_word = AB::Expr::from_u64(256) * local[COL_CHAIN_IDX]
            + (AB::Expr::from_u32(WOTS_MAX_STEP as u32) - steps_rem.clone());
        builder.assert_zero(s_chain.clone() * (local[7].into() - tweak_word));

        // 3d. S_MERKLE direction bit & 2-to-1 Poseidon2 ordering.
        let dir_bit: AB::Expr = local[COL_DIR_BIT].into();
        builder.assert_bool(dir_bit.clone());
        let one_minus_dir = AB::Expr::ONE - dir_bit.clone();
        for m in 0..4 {
            let cur: AB::Expr = local[MERKLE_CUR_START + m].into();
            let sib: AB::Expr = local[MERKLE_SIB_START + m].into();
            let left_in = one_minus_dir.clone() * cur.clone() + dir_bit.clone() * sib.clone();
            let right_in = dir_bit.clone() * cur + one_minus_dir.clone() * sib;
            builder.assert_zero(s_merkle.clone() * (local[m].into() - left_in));
            builder.assert_zero(s_merkle.clone() * (local[4 + m].into() - right_in));
        }

        // 4. Boundary constraints.
        {
            let mut first = builder.when_first_row();
            first.assert_eq(local[S_VAL_HDR], AB::Expr::ONE);
            first.assert_zero(local[COL_MIN_VAL_ID]);
            first.assert_zero(local[COL_SIGNER_COUNT]);
        }
        {
            let mut last = builder.when_last_row();
            last.assert_eq(local[S_PAD], AB::Expr::ONE);
            last.assert_eq(local[COL_SIGNER_COUNT], quorum_pi);
        }

        // 5. Transitions.
        let mut tr = builder.when_transition();
        let next_s_val_hdr: AB::Expr = next[S_VAL_HDR].into();
        let next_s_chain: AB::Expr = next[S_CHAIN_STEP].into();
        let next_s_absorb: AB::Expr = next[S_PK_ABSORB].into();
        let next_s_merkle: AB::Expr = next[S_MERKLE].into();
        let next_s_pad: AB::Expr = next[S_PAD].into();

        // 5a. S_VAL_HDR -> S_CHAIN_STEP | S_PK_ABSORB (chain 0).
        tr.assert_zero(
            s_val_hdr.clone() * (next_s_chain.clone() + next_s_absorb.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(s_val_hdr.clone() * next[COL_CHAIN_IDX].into());
        tr.assert_zero(
            s_val_hdr.clone() * (next[COL_VAL_ID].into() - local[COL_VAL_ID].into()),
        );
        tr.assert_zero(
            s_val_hdr.clone() * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into()),
        );
        for ch in 0..NUM_RLC_CHALLENGES {
            tr.assert_zero(s_val_hdr.clone() * next[STEP_ACC_START + ch].into());
        }
        // Pass initialized pk_sponge to next row (for S_CHAIN_STEP into PK_SPONGE; for S_PK_ABSORB
        // into capacity cols `4..8`, while `0..4` absorbs `pk_0` unconstrained).
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_val_hdr.clone()
                    * next_s_chain.clone()
                    * (next[PK_SPONGE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_val_hdr.clone()
                    * next_s_absorb.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        tr.assert_zero(
            s_val_hdr.clone()
                * next_s_chain.clone()
                * (next[COL_STEPS_INIT].into() - next[COL_STEPS_REM].into()),
        );
        tr.assert_zero(
            s_val_hdr.clone() * next_s_absorb.clone() * next[COL_STEPS_INIT].into(),
        );

        // 5b. S_CHAIN_STEP -> S_CHAIN_STEP | S_PK_ABSORB.
        tr.assert_zero(
            s_chain.clone() * (next_s_chain.clone() + next_s_absorb.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(s_chain.clone() * (next[COL_VAL_ID].into() - local[COL_VAL_ID].into()));
        tr.assert_zero(
            s_chain.clone() * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into()),
        );
        tr.assert_zero(
            s_chain.clone() * (next[COL_CHAIN_IDX].into() - local[COL_CHAIN_IDX].into()),
        );
        tr.assert_zero(
            s_chain.clone() * (next[COL_STEPS_INIT].into() - local[COL_STEPS_INIT].into()),
        );
        for ch in 0..NUM_RLC_CHALLENGES {
            tr.assert_zero(
                s_chain.clone()
                    * (next[STEP_ACC_START + ch].into() - local[STEP_ACC_START + ch].into()),
            );
        }
        // Continuing same chain: `steps_rem` decrements by 1 and `post[0..4]` feeds `next[0..4]`.
        tr.assert_zero(
            s_chain.clone()
                * next_s_chain.clone()
                * (next[COL_STEPS_REM].into() - steps_rem.clone() + AB::Expr::ONE),
        );
        for m in 0..4 {
            tr.assert_zero(
                s_chain.clone()
                    * next_s_chain.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_chain.clone()
                    * next_s_chain.clone()
                    * (next[PK_SPONGE_START + m].into() - local[PK_SPONGE_START + m].into()),
            );
        }
        // Finishing chain: `steps_rem == 1` and `next` absorbs `post[0..4]` into `PK_SPONGE`.
        tr.assert_zero(s_chain.clone() * next_s_absorb.clone() * (steps_rem - AB::Expr::ONE));
        for m in 0..P2_RATE {
            tr.assert_zero(
                s_chain.clone()
                    * next_s_absorb.clone()
                    * (next[m].into()
                        - local[PK_SPONGE_START + m].into()
                        - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_chain.clone()
                    * next_s_absorb.clone()
                    * (next[m].into() - local[PK_SPONGE_START + m].into()),
            );
        }

        // 5c. S_PK_ABSORB -> S_CHAIN_STEP | S_PK_ABSORB (next chain) | S_MERKLE (after chain 127).
        let next_chain_or_absorb = next_s_chain.clone() + next_s_absorb.clone();
        tr.assert_zero(
            s_absorb.clone() * (next_chain_or_absorb.clone() + next_s_merkle.clone() - AB::Expr::ONE),
        );
        tr.assert_zero(s_absorb.clone() * (next[COL_VAL_ID].into() - local[COL_VAL_ID].into()));
        tr.assert_zero(
            s_absorb.clone() * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into()),
        );
        // Update RLC step accumulator `acc_after = acc * r + steps_init`.
        for ch in 0..NUM_RLC_CHALLENGES {
            let acc_after = local[STEP_ACC_START + ch].into() * rlc_r[ch].clone()
                + local[COL_STEPS_INIT].into();
            tr.assert_zero(
                s_absorb.clone()
                    * next_chain_or_absorb.clone()
                    * (next[STEP_ACC_START + ch].into() - acc_after.clone()),
            );
            tr.assert_zero(
                s_absorb.clone() * next_s_merkle.clone() * (acc_after - rlc_target[ch].clone()),
            );
        }
        // Moving to chain `k + 1`:
        tr.assert_zero(
            s_absorb.clone()
                * next_chain_or_absorb
                * (next[COL_CHAIN_IDX].into() - local[COL_CHAIN_IDX].into() - AB::Expr::ONE),
        );
        for m in 0..P2_WIDTH {
            tr.assert_zero(
                s_absorb.clone()
                    * next_s_chain.clone()
                    * (next[PK_SPONGE_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        for m in P2_RATE..P2_WIDTH {
            tr.assert_zero(
                s_absorb.clone()
                    * next_s_absorb.clone()
                    * (next[m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        tr.assert_zero(
            s_absorb.clone()
                * next_s_chain
                * (next[COL_STEPS_INIT].into() - next[COL_STEPS_REM].into()),
        );
        tr.assert_zero(
            s_absorb.clone() * next_s_absorb * next[COL_STEPS_INIT].into(),
        );
        // Moving to S_MERKLE after final chain `127`:
        tr.assert_zero(
            s_absorb.clone()
                * next_s_merkle.clone()
                * (local[COL_CHAIN_IDX].into() - AB::Expr::from_usize(WOTS_CHAINS - 1)),
        );
        tr.assert_zero(s_absorb.clone() * next_s_merkle.clone() * next[COL_MERKLE_LEVEL].into());
        tr.assert_zero(
            s_absorb.clone()
                * next_s_merkle.clone()
                * (next[COL_MERKLE_POW2].into() - AB::Expr::ONE),
        );
        tr.assert_zero(s_absorb.clone() * next_s_merkle.clone() * next[COL_MERKLE_VID_ACC].into());
        for m in 0..4 {
            tr.assert_zero(
                s_absorb.clone()
                    * next_s_merkle.clone()
                    * (next[MERKLE_CUR_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }

        // 5d. S_MERKLE -> S_MERKLE | S_VAL_HDR | S_PAD.
        let next_after_merkle = next_s_val_hdr + next_s_pad.clone();
        tr.assert_zero(
            s_merkle.clone() * (next_s_merkle.clone() + next_after_merkle.clone() - AB::Expr::ONE),
        );
        let vid_acc_after =
            local[COL_MERKLE_VID_ACC].into() + dir_bit * local[COL_MERKLE_POW2].into();
        // Next Merkle level:
        tr.assert_zero(
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[COL_VAL_ID].into() - local[COL_VAL_ID].into()),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into()),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[COL_MERKLE_LEVEL].into() - local[COL_MERKLE_LEVEL].into() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[COL_MERKLE_POW2].into() - AB::Expr::TWO * local[COL_MERKLE_POW2].into()),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_s_merkle.clone()
                * (next[COL_MERKLE_VID_ACC].into() - vid_acc_after.clone()),
        );
        for m in 0..4 {
            tr.assert_zero(
                s_merkle.clone()
                    * next_s_merkle.clone()
                    * (next[MERKLE_CUR_START + m].into() - local[P2_POST_OFFSET + m].into()),
            );
        }
        // Finished Merkle root: verify root, verify leaf index == val_id, advance min_val_id & count!
        tr.assert_zero(
            s_merkle.clone()
                * next_after_merkle.clone()
                * (local[COL_MERKLE_LEVEL].into() - (tree_depth_pi - AB::Expr::ONE)),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_after_merkle.clone()
                * (vid_acc_after - local[COL_VAL_ID].into()),
        );
        for m in 0..4 {
            tr.assert_zero(
                s_merkle.clone()
                    * next_after_merkle.clone()
                    * (local[P2_POST_OFFSET + m].into() - val_root[m].clone()),
            );
        }
        tr.assert_zero(
            s_merkle.clone()
                * next_after_merkle.clone()
                * (next[COL_MIN_VAL_ID].into() - local[COL_VAL_ID].into() - AB::Expr::ONE),
        );
        tr.assert_zero(
            s_merkle.clone()
                * next_after_merkle
                * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into() - AB::Expr::ONE),
        );

        // 5e. S_PAD -> S_PAD preserving signer_count.
        tr.assert_zero(s_pad.clone() * (next_s_pad - AB::Expr::ONE));
        tr.assert_zero(
            s_pad * (next[COL_SIGNER_COUNT].into() - local[COL_SIGNER_COUNT].into()),
        );
    }
}

fn generate_finality_trace(
    params: &PreparedFinalityParams,
    stmt: &FinalityCheckpointStatement,
    validator_pks: &[WotsCheckpointPublicKey],
    signatures: &[WotsCheckpointSignature],
) -> Result<RowMajorMatrix<Goldilocks>, String> {
    if signatures.len() != stmt.quorum_threshold as usize {
        return Err(format!(
            "INVALID_FINALITY_SIG_COUNT: expected {}, got {}",
            stmt.quorum_threshold,
            signatures.len()
        ));
    }
    let (computed_root, depth, layers) = build_validator_merkle_tree(validator_pks)?;
    if computed_root != stmt.validator_set_root || depth != stmt.tree_depth {
        return Err("VALIDATOR_SET_ROOT_OR_DEPTH_MISMATCH".into());
    }

    // Sort signatures by validator_id and enforce uniqueness + bounds.
    let mut sorted_sigs: Vec<&WotsCheckpointSignature> = signatures.iter().collect();
    sorted_sigs.sort_by_key(|s| s.validator_id);
    for w in sorted_sigs.windows(2) {
        if w[0].validator_id == w[1].validator_id {
            return Err(format!("DUPLICATE_FINALITY_SIGNER: {}", w[0].validator_id));
        }
    }
    let max_leaves = 1usize << stmt.tree_depth;
    for sig in &sorted_sigs {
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
    }

    // Exact active rows: per signer = 1 (hdr) + 192 (chain steps) + 128 (pk absorb) + depth (merkle).
    let rows_per_signer = 1 + WOTS_TARGET_SUM + WOTS_CHAINS + (stmt.tree_depth as usize);
    let active_rows = sorted_sigs.len() * rows_per_signer;
    let total_rows = (active_rows + 1).next_power_of_two().max(512);

    let mut values = Goldilocks::zero_vec(total_rows * FINALITY_TRACE_WIDTH);
    let mut p2_inputs = vec![[Goldilocks::ZERO; P2_WIDTH]; total_rows];
    let perm = default_goldilocks_poseidon2_8();

    let mut row_idx = 0usize;
    let mut min_val_id = 0u32;
    let mut signer_count = 0u32;

    for sig in sorted_sigs {
        let vid = sig.validator_id;
        let gap = vid
            .checked_sub(min_val_id)
            .ok_or("NON_MONOTONIC_VALIDATOR_ID")?;
        if gap >= 256 {
            return Err("VALIDATOR_GAP_EXCEEDS_255".into());
        }

        // Parse signature chain elements.
        let mut sig_elems = Vec::with_capacity(WOTS_CHAINS);
        for raw in &sig.chain_elements {
            sig_elems.push(bytes_to_digest(raw)?);
        }

        // 1. S_VAL_HDR
        let mut pk_sponge = [
            Goldilocks::new(DOMAIN_WOTS_PK),
            Goldilocks::from_u32(vid),
            params.ckpt_slot,
            Goldilocks::ZERO,
            Goldilocks::ZERO,
            Goldilocks::ZERO,
            Goldilocks::ZERO,
            Goldilocks::ZERO,
        ];
        {
            let row =
                &mut values[row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
            row[S_VAL_HDR] = Goldilocks::ONE;
            row[COL_VAL_ID] = Goldilocks::from_u32(vid);
            row[COL_MIN_VAL_ID] = Goldilocks::from_u32(min_val_id);
            row[COL_SIGNER_COUNT] = Goldilocks::from_u32(signer_count);
            row[COL_GAP_D0] = Goldilocks::from_u32(gap & 3);
            row[COL_GAP_D1] = Goldilocks::from_u32((gap >> 2) & 3);
            row[COL_GAP_D2] = Goldilocks::from_u32((gap >> 4) & 3);
            row[COL_GAP_D3] = Goldilocks::from_u32((gap >> 6) & 3);
            p2_inputs[row_idx] = pk_sponge;
            pk_sponge = perm.permute(pk_sponge);
            row_idx += 1;
        }

        // 2. 128 WOTS-C chains.
        let mut step_acc = [Goldilocks::ZERO; NUM_RLC_CHALLENGES];
        for k in 0..WOTS_CHAINS {
            let rem_init = params.rem_steps[k];
            let mut cur_val = sig_elems[k];
            for rem in (1..=rem_init).rev() {
                let step_idx = WOTS_MAX_STEP - rem;
                let inp = [
                    cur_val[0],
                    cur_val[1],
                    cur_val[2],
                    cur_val[3],
                    Goldilocks::new(DOMAIN_WOTS_STEP),
                    Goldilocks::from_u32(vid),
                    params.ckpt_slot,
                    Goldilocks::new(((k as u64) << 8) | (step_idx as u64)),
                ];
                let row = &mut values
                    [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                row[S_CHAIN_STEP] = Goldilocks::ONE;
                row[COL_VAL_ID] = Goldilocks::from_u32(vid);
                row[COL_SIGNER_COUNT] = Goldilocks::from_u32(signer_count);
                row[COL_CHAIN_IDX] = Goldilocks::from_usize(k);
                row[COL_STEPS_INIT] = Goldilocks::from_u8(rem_init);
                row[COL_STEPS_REM] = Goldilocks::from_u8(rem);
                row[PK_SPONGE_START..PK_SPONGE_START + P2_WIDTH].copy_from_slice(&pk_sponge);
                row[STEP_ACC_START..STEP_ACC_START + NUM_RLC_CHALLENGES]
                    .copy_from_slice(&step_acc);
                p2_inputs[row_idx] = inp;
                let post = perm.permute(inp);
                cur_val = [post[0], post[1], post[2], post[3]];
                row_idx += 1;
            }

            // S_PK_ABSORB
            for m in 0..P2_RATE {
                pk_sponge[m] += cur_val[m];
            }
            {
                let row = &mut values
                    [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                row[S_PK_ABSORB] = Goldilocks::ONE;
                row[COL_VAL_ID] = Goldilocks::from_u32(vid);
                row[COL_SIGNER_COUNT] = Goldilocks::from_u32(signer_count);
                row[COL_CHAIN_IDX] = Goldilocks::from_usize(k);
                row[COL_STEPS_INIT] = Goldilocks::from_u8(rem_init);
                row[STEP_ACC_START..STEP_ACC_START + NUM_RLC_CHALLENGES]
                    .copy_from_slice(&step_acc);
                p2_inputs[row_idx] = pk_sponge;
                pk_sponge = perm.permute(pk_sponge);
                row_idx += 1;
            }
            for ch in 0..NUM_RLC_CHALLENGES {
                step_acc[ch] = step_acc[ch] * params.rlc_r[ch] + Goldilocks::from_u8(rem_init);
            }
        }
        if step_acc != params.rlc_target {
            return Err("FINALITY_RLC_STEP_ACC_MISMATCH".into());
        }

        // 3. Merkle authentication path (`tree_depth` levels).
        let sibs = merkle_siblings_for_leaf(&layers, vid as usize, stmt.tree_depth);
        let mut cur_hash = [pk_sponge[0], pk_sponge[1], pk_sponge[2], pk_sponge[3]];
        let mut pow2 = 1u64;
        let mut vid_acc = 0u64;
        for lvl in 0..(stmt.tree_depth as usize) {
            let dir = ((vid >> lvl) & 1) as u64;
            let sib = sibs[lvl];
            let inp = if dir == 0 {
                [
                    cur_hash[0],
                    cur_hash[1],
                    cur_hash[2],
                    cur_hash[3],
                    sib[0],
                    sib[1],
                    sib[2],
                    sib[3],
                ]
            } else {
                [
                    sib[0],
                    sib[1],
                    sib[2],
                    sib[3],
                    cur_hash[0],
                    cur_hash[1],
                    cur_hash[2],
                    cur_hash[3],
                ]
            };
            {
                let row = &mut values
                    [row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
                row[S_MERKLE] = Goldilocks::ONE;
                row[COL_VAL_ID] = Goldilocks::from_u32(vid);
                row[COL_SIGNER_COUNT] = Goldilocks::from_u32(signer_count);
                row[COL_MERKLE_LEVEL] = Goldilocks::from_usize(lvl);
                row[COL_MERKLE_POW2] = Goldilocks::new(pow2);
                row[COL_MERKLE_VID_ACC] = Goldilocks::new(vid_acc);
                row[COL_DIR_BIT] = Goldilocks::new(dir);
                row[MERKLE_CUR_START..MERKLE_CUR_START + 4].copy_from_slice(&cur_hash);
                row[MERKLE_SIB_START..MERKLE_SIB_START + 4].copy_from_slice(&sib);
                p2_inputs[row_idx] = inp;
                let post = perm.permute(inp);
                cur_hash = [post[0], post[1], post[2], post[3]];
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
        min_val_id = vid + 1;
        signer_count += 1;
    }

    debug_assert_eq!(row_idx, active_rows);
    while row_idx < total_rows {
        let row = &mut values[row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
        row[S_PAD] = Goldilocks::ONE;
        row[COL_MIN_VAL_ID] = Goldilocks::from_u32(min_val_id);
        row[COL_SIGNER_COUNT] = Goldilocks::from_u32(signer_count);
        row_idx += 1;
    }

    let p2_trace = generate_trace_rows::<
        Goldilocks,
        GenericPoseidon2LinearLayersGoldilocks,
        P2_WIDTH,
        7,
        0,
        4,
        22,
    >(
        p2_inputs,
        &poseidon2_8_air_constants(),
        0,
    );
    for r in 0..total_rows {
        let dst = &mut values[r * FINALITY_TRACE_WIDTH..r * FINALITY_TRACE_WIDTH + P2_NUM_COLS];
        let src = &p2_trace.values[r * P2_NUM_COLS..(r + 1) * P2_NUM_COLS];
        dst.copy_from_slice(src);
    }
    Ok(RowMajorMatrix::new(values, FINALITY_TRACE_WIDTH))
}

/// Proves a compact Plonky3 `FinalityAggregateAir` light-client checkpoint STARK over
/// `stmt.quorum_threshold` distinct validator WOTS-C signatures.
pub fn prove_finality_aggregate(
    stmt: &FinalityCheckpointStatement,
    validator_pks: &[WotsCheckpointPublicKey],
    signatures: &[WotsCheckpointSignature],
    target_sum_salt: u64,
) -> Result<Vec<u8>, String> {
    let params = prepare_finality_params(stmt, target_sum_salt)?;
    let trace = generate_finality_trace(&params, stmt, validator_pks, signatures)?;
    let config = public_stark_config();
    let air = FinalityAggregateAir::new();
    let pi = params.to_public_values();
    let proof: QtnPublicStarkProof = prove(&config, &air, trace, &pi)
        .map_err(|e| format!("FINALITY_STARK_PROVE_FAILED: {e:?}"))?;
    let stark_proof =
        postcard::to_allocvec(&proof).map_err(|e| format!("FINALITY_PROOF_ENCODE_FAILED: {e}"))?;
    let env = FinalityAggregateEnvelope {
        version: 1,
        target_sum_salt,
        stark_proof,
    };
    postcard::to_allocvec(&env).map_err(|e| format!("FINALITY_ENVELOPE_ENCODE_FAILED: {e}"))
}

/// Verifies a serialized `FinalityAggregateAir` light-client checkpoint proof against `stmt`.
pub fn verify_finality_aggregate(
    stmt: &FinalityCheckpointStatement,
    proof_bytes: &[u8],
) -> Result<(), String> {
    let env: FinalityAggregateEnvelope = postcard::from_bytes(proof_bytes)
        .map_err(|e| format!("FINALITY_ENVELOPE_DECODE_FAILED: {e}"))?;
    if env.version != 1 {
        return Err(format!("UNSUPPORTED_FINALITY_PROOF_VERSION: {}", env.version));
    }
    let params = prepare_finality_params(stmt, env.target_sum_salt)?;
    let proof: QtnPublicStarkProof = postcard::from_bytes(&env.stark_proof)
        .map_err(|e| format!("FINALITY_PROOF_DECODE_FAILED: {e}"))?;
    let config = public_stark_config();
    let air = FinalityAggregateAir::new();
    let pi = params.to_public_values();
    verify(&config, &air, &proof, &pi)
        .map_err(|e| format!("FINALITY_STARK_VERIFY_FAILED: {e:?}"))
}
