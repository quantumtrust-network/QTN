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
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify};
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

/// 28-bit ASCII domain tag for WOTS-C chain step hashing (`"WST3"`).
pub const DOMAIN_WOTS_STEP: u32 = ascii_tag4(b"WST3");
/// 28-bit ASCII domain tag for WOTS-C public key sponge header (`"WPK3"`).
pub const DOMAIN_WOTS_PK: u32 = ascii_tag4(b"WPK3");
/// Domain tag for checkpoint message digest (`"QTN_FCK1"`).
pub const DOMAIN_FINALITY_CKPT: u64 = 0x5154_4E5F_4643_4B31;

const P2_POST_OFFSET: usize = P2_KOALA16_NUM_COLS - P2_WIDTH;
/// 6 independent `KoalaBear` RLC challenges -> `(127 / p_KB)^6 < 2^-144.3` Schwartz-Zippel error.
const NUM_RLC_CHALLENGES: usize = 6;

// Selectors (5 one-hot booleans).
const SEL_START: usize = P2_KOALA16_NUM_COLS;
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

// Running state columns (`16 + 6 + 8 + 8 = 38` cols).
const PK_SPONGE_START: usize = CTRL_START + 14; // 16 cols
const STEP_ACC_START: usize = PK_SPONGE_START + P2_WIDTH; // 6 cols
const MERKLE_CUR_START: usize = STEP_ACC_START + NUM_RLC_CHALLENGES; // 8 cols
const MERKLE_SIB_START: usize = MERKLE_CUR_START + 8; // 8 cols

/// Total trace width of [`FinalityAggregateAir`] (`221` columns).
pub const FINALITY_TRACE_WIDTH: usize = MERKLE_SIB_START + 8;

// Public values (`25` KoalaBear elements).
const PI_VAL_ROOT: usize = 0; // 8
const PI_CKPT_SLOT_LO: usize = 8; // 3 (`lo30, mid30, hi4`)
const PI_QUORUM: usize = 11; // 1
const PI_TREE_DEPTH: usize = 12; // 1
const PI_RLC_R: usize = 13; // 6
const PI_RLC_TARGET: usize = 19; // 6
pub const FINALITY_NUM_PUBLIC_VALUES: usize = 25;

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
    chains: Vec<[Val; 8]>,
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
        self.chains.clear();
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

/// Public statement for [`prove_finality_aggregate`] / [`verify_finality_aggregate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCheckpointStatement {
    pub validator_set_root: [u8; 32],
    pub checkpoint_digest: [u8; 32],
    pub checkpoint_slot: u64,
    pub quorum_threshold: u32,
    pub tree_depth: u32,
}

/// Canonical V3 RFC 8949 CBOR proof envelope for [`FinalityAggregateAir`] (zero double-`postcard`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalityAggregateProofV3 {
    #[cbor(key = 1)]
    pub target_sum_salt: u64,
    #[cbor(key = 2)]
    pub stark_proof: ZkStarkProofV3,
}

/// Evaluates one tweaked WOTS-C hash step over `Poseidon2KoalaBear<16>`.
#[inline]
fn wots_chain_step(
    val: [Val; 8],
    validator_id: u32,
    checkpoint_slot: u64,
    chain_idx: usize,
    step_idx: u8,
) -> [Val; 8] {
    let perm = default_koalabear_poseidon2_16();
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

fn wots_pk_from_endpoints(
    validator_id: u32,
    checkpoint_slot: u64,
    endpoints: &[[Val; 8]],
) -> [Val; 8] {
    debug_assert_eq!(endpoints.len(), WOTS_CHAINS);
    let perm = default_koalabear_poseidon2_16();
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
    let mut chains = Vec::with_capacity(WOTS_CHAINS);
    let mut endpoints = Vec::with_capacity(WOTS_CHAINS);
    for k in 0..WOTS_CHAINS {
        let mut h = Sha3_256::new();
        h.update(b"QTN-WOTS-SEED-V3-KB|");
        h.update(seed);
        h.update(validator_id.to_be_bytes());
        h.update(checkpoint_slot.to_be_bytes());
        h.update((k as u32).to_be_bytes());
        let raw: [u8; 32] = h.finalize().into();
        let sk_k: [Val; 8] = core::array::from_fn(|m| {
            let v = u32::from_le_bytes(raw[m * 4..(m + 1) * 4].try_into().unwrap())
                % KoalaBear::ORDER_U32;
            Val::new(v)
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
    h.update(stmt.validator_set_root);
    h.update(stmt.checkpoint_digest);
    h.update(stmt.checkpoint_slot.to_be_bytes());
    h.update(stmt.quorum_threshold.to_be_bytes());
    h.update(stmt.tree_depth.to_be_bytes());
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
    let s_merkle = local[S_MERKLE].clone();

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
    let next_s_merkle = next[S_MERKLE].clone();
    let next_chain_or_absorb = next_s_chain.clone() + next_s_absorb.clone();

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
    ab_assert_zero_tr(
        builder,
        s_absorb.clone()
            * next_s_merkle.clone()
            * (next[COL_MERKLE_POW2].clone() - AB::Expr::ONE),
    );
    ab_assert_zero_tr(
        builder,
        s_absorb.clone() * next_s_merkle.clone() * next[COL_MERKLE_VID_ACC].clone(),
    );
    for m in 0..8 {
        ab_assert_zero_tr(
            builder,
            s_absorb.clone()
                * next_s_merkle.clone()
                * (next[MERKLE_CUR_START + m].clone() - local[P2_POST_OFFSET + m].clone()),
        );
    }
}

#[inline(never)]
fn eval_finality_tr_merkle_and_pad<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Expr],
    next: &[AB::Expr],
    pis: &[AB::Expr],
) {
    let s_merkle = local[S_MERKLE].clone();
    let s_pad = local[S_PAD].clone();
    let dir_bit = local[COL_DIR_BIT].clone();
    let next_s_val_hdr = next[S_VAL_HDR].clone();
    let next_s_merkle = next[S_MERKLE].clone();
    let next_s_pad = next[S_PAD].clone();
    let tree_depth_pi = pis[PI_TREE_DEPTH].clone();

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

fn generate_finality_trace(
    params: &PreparedFinalityParams,
    stmt: &FinalityCheckpointStatement,
    validator_pks: &[WotsCheckpointPublicKey],
    signatures: &[WotsCheckpointSignature],
) -> Result<RowMajorMatrix<Val>, String> {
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

    let rows_per_signer = 1 + WOTS_TARGET_SUM + WOTS_CHAINS + (stmt.tree_depth as usize);
    let active_rows = sorted_sigs.len() * rows_per_signer;
    let total_rows = (active_rows + 1).next_power_of_two().max(512);

    let mut values = vec![Val::ZERO; total_rows * FINALITY_TRACE_WIDTH];
    let mut p2_inputs = vec![[Val::ZERO; P2_WIDTH]; total_rows];
    let perm = default_koalabear_poseidon2_16();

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

        let mut sig_elems = Vec::with_capacity(WOTS_CHAINS);
        for raw in &sig.chain_elements {
            sig_elems.push(bytes_to_digest(raw)?);
        }

        // 1. S_VAL_HDR
        let mut pk_sponge = [Val::ZERO; P2_WIDTH];
        pk_sponge[0] = Val::new(DOMAIN_WOTS_PK);
        pk_sponge[1] = Val::new(vid);
        pk_sponge[2..5].copy_from_slice(&params.ckpt_slot_limbs);
        {
            let row =
                &mut values[row_idx * FINALITY_TRACE_WIDTH..(row_idx + 1) * FINALITY_TRACE_WIDTH];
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
        for k in 0..WOTS_CHAINS {
            let rem_init = params.rem_steps[k];
            let mut cur_val = sig_elems[k];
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
            for ch in 0..NUM_RLC_CHALLENGES {
                step_acc[ch] = step_acc[ch] * params.rlc_r[ch] + Val::from_u8(rem_init);
            }
        }
        if step_acc != params.rlc_target {
            return Err("FINALITY_RLC_STEP_ACC_MISMATCH".into());
        }

        // 3. Merkle authentication path (`tree_depth` levels).
        let sibs = merkle_siblings_for_leaf(&layers, vid as usize, stmt.tree_depth);
        let mut cur_hash: [Val; 8] = pk_sponge[0..8].try_into().unwrap();
        let mut pow2 = 1u32;
        let mut vid_acc = 0u32;
        for lvl in 0..(stmt.tree_depth as usize) {
            let dir = (vid >> lvl) & 1;
            let sib = sibs[lvl];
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
                row[S_MERKLE] = Val::ONE;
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
        min_val_id = vid + 1;
        signer_count += 1;
    }

    debug_assert_eq!(row_idx, active_rows);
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
