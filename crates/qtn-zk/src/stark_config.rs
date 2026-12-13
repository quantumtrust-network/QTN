//! Plonky3 Zero-Knowledge STARK configuration over `Goldilocks` + `BinomialExtensionField<2>`
//! with official Grain-LFSR `Poseidon2Goldilocks<12>`, `MerkleTreeHidingMmcs` (256-bit leaf
//! blinding), and `HidingFriPcs` (128-bit legacy query estimate only).

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::Field;
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_goldilocks::{default_goldilocks_poseidon2_12, Goldilocks, Poseidon2Goldilocks};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::{StdRng, SysRng};
use rand::{SeedableRng, TryRng};
use zeroize::Zeroize;

/// Base field: 64-bit Goldilocks prime `p = 2^64 - 2^32 + 1`.
pub type Val = Goldilocks;
/// Quadratic extension challenge field (`p^2 ≈ 2^128`).
pub type Challenge = BinomialExtensionField<Val, 2>;
/// Official Grain-LFSR width-12 Poseidon2 permutation for MMCS & Fiat-Shamir challenger.
pub type Perm12 = Poseidon2Goldilocks<12>;
/// Rate-8, digest-4 (`256-bit`) sponge hash over width-12 Poseidon2.
pub type FieldHash = PaddingFreeSponge<Perm12, 12, 8, 4>;
/// 2-to-1 (`256-bit`) compression function over width-12 Poseidon2.
pub type FieldCompress = TruncatedPermutation<Perm12, 2, 4, 12>;
/// Hiding Merkle-tree MMCS with 4 random Goldilocks leaf salts (`256-bit` hiding).
pub type ValHidingMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    StdRng,
    2,
    4,
    4,
>;
pub type ChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
pub type Challenger = DuplexChallenger<Val, Perm12, 12, 8>;
/// Zero-knowledge hiding FRI PCS (`num_random_codewords = 4 >= Challenge::DIMENSION = 2`).
pub type ZkFriPcs = HidingFriPcs<Val, Dft, ValHidingMmcs, ChallengeHidingMmcs, StdRng>;
/// Full QTN Zero-Knowledge STARK configuration.
pub type QtnStarkConfig = StarkConfig<ZkFriPcs, Challenge, Challenger>;
/// Serialized Plonky3 proof type for [`QtnStarkConfig`].
pub type QtnStarkProof = p3_uni_stark::Proof<QtnStarkConfig>;

/// FRI blowup factor (`2^4 = 16`), supporting AIR constraint degree up to `8` with `is_zk = 1`
/// while keeping zero-knowledge proof sizes compact (`~140–210 KB`).
pub const FRI_LOG_BLOWUP: usize = 4;
/// Historical query term only (`4 * 28 + 16 = 128`). The quadratic extension
/// also limits DEEP-ALI and column batching. Neither term receives
/// query-phase grinding credit. See scripts/verify_lattice_security.py.
pub const FRI_NUM_QUERIES: usize = 28;
/// Query-phase grinding PoW bits (`16` bits).
pub const FRI_QUERY_POW_BITS: usize = 16;
/// Number of independent random codewords per hiding FRI commitment (`>= Challenge::DIMENSION`).
pub const HIDING_RANDOM_CODEWORDS: usize = 4;

fn os_seeded_std_rng() -> StdRng {
    let mut seed = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut seed)
        .expect("OS CSPRNG (SysRng) failure");
    let rng = StdRng::from_seed(seed);
    seed.zeroize();
    rng
}

fn build_config(mmcs_rng: StdRng, pcs_rng: StdRng) -> QtnStarkConfig {
    let perm = default_goldilocks_poseidon2_12();
    let hash = FieldHash::new(perm.clone());
    let compress = FieldCompress::new(perm.clone());
    let val_mmcs = ValHidingMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = ChallengeHidingMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: FRI_LOG_BLOWUP,
        log_final_poly_len: 2,
        max_log_arity: 1,
        num_queries: FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = ZkFriPcs::new(
        Dft::default(),
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        pcs_rng,
    );
    let challenger = Challenger::new(perm);
    QtnStarkConfig::new(pcs, challenger)
}

/// Builds a prover STARK config seeded from fresh OS kernel CSPRNG entropy so trace masks and
/// Merkle leaf salts are unpredictable and zero-knowledge across every proof.
pub fn prover_stark_config() -> QtnStarkConfig {
    build_config(os_seeded_std_rng(), os_seeded_std_rng())
}

/// Builds a deterministic verifier STARK config (verification never consumes hiding RNGs).
pub fn verifier_stark_config() -> QtnStarkConfig {
    build_config(StdRng::seed_from_u64(0), StdRng::seed_from_u64(0))
}

/// Non-hiding Merkle-tree MMCS for public-witness finality checkpoint STARKs (`FinalityAggregateAir`).
pub type ValPublicMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    2,
    4,
>;
pub type ChallengePublicMmcs = ExtensionMmcs<Val, Challenge, ValPublicMmcs>;
pub type PublicFriPcs = TwoAdicFriPcs<Val, Dft, ValPublicMmcs, ChallengePublicMmcs>;
/// Compact deterministic STARK configuration for public light-client finality proofs
/// (`log_blowup = 5`, `num_queries = 22`, `pow_bits = 18` give a legacy query estimate only).
pub type QtnPublicStarkConfig = StarkConfig<PublicFriPcs, Challenge, Challenger>;
pub type QtnPublicStarkProof = p3_uni_stark::Proof<QtnPublicStarkConfig>;

pub const PUBLIC_FRI_LOG_BLOWUP: usize = 5;
pub const PUBLIC_FRI_NUM_QUERIES: usize = 22;
pub const PUBLIC_FRI_QUERY_POW_BITS: usize = 18;

/// Builds the deterministic compact STARK config used by [`crate::finality_air::FinalityAggregateAir`].
pub fn public_stark_config() -> QtnPublicStarkConfig {
    let perm = default_goldilocks_poseidon2_12();
    let hash = FieldHash::new(perm.clone());
    let compress = FieldCompress::new(perm.clone());
    let val_mmcs = ValPublicMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengePublicMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup: PUBLIC_FRI_LOG_BLOWUP,
        log_final_poly_len: 3,
        max_log_arity: 2,
        num_queries: PUBLIC_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: PUBLIC_FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    };
    let pcs = PublicFriPcs::new(Dft::default(), val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    QtnPublicStarkConfig::new(pcs, challenger)
}
