//! Plonky3 Zero-Knowledge STARK configuration over 31-bit `KoalaBear` (`p = 2^31 - 2^24 + 1`)
//! + quintic extension (`QuinticTrinomialExtensionField<KoalaBear>`, `p^5 ≈ 2^154.94`),
//! `Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>`, `MerkleTreeHidingMmcs`, `HidingFriPcs`,
//! and the canonical single-envelope [`ZkStarkProofV3`] wire format.
//!
//! ### Dual FRI Soundness Regimes (`ZK-01`)
//! `qtn-zk` explicitly distinguishes and audits both FRI soundness models in
//! `scripts/verify_lattice_security.py`:
//! 1. **128-bit Proven Johnson-Bound Profile** ([`prover_johnson_stark_config`] /
//!    [`verifier_johnson_stark_config`]: `log_blowup = 4`, `num_queries = 58`, `16`-bit query PoW,
//!    `8`-bit batch PoW -> `58 * 2 + 16 = 132.0` bits FRI query soundness under the unconditional
//!    $\sqrt{\rho} = 2^{-2}$ Johnson bound, yielding `>= 131.8` bits composite single-proof
//!    soundness): mandatory for all slashing and epoch-resharing STARKs (`ZkSignDisputeProofV4`,
//!    `SignDisputeProofV3`, `ReshareDealAir`, `ReshareAccAir`).
//! 2. **Conjectured Proximity-Gap Profile** ([`prover_stark_config`] / [`verifier_stark_config`]:
//!    `log_blowup = 4`, `num_queries = 30`, `16`-bit query PoW -> `134.51` bits under Plonky3's
//!    conjectured random-words proximity gap, `76.0` bits under the unconditional Johnson bound):
//!    used for worker ceremony bindings (`Bind`, `SignAndShare`) and `VetKdExtractShareAir`.

use cbor2::Cbor;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{Field, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, default_koalabear_poseidon2_24, KoalaBear, Poseidon2KoalaBear,
};
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::{StdRng, SysRng};
use rand::{SeedableRng, TryRng};
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Base field: 31-bit KoalaBear prime `p = 2^31 - 2^24 + 1 = 2,130,706,433`.
pub type Val = KoalaBear;
/// Quintic extension challenge field (`p^5 ≈ 2^154.94`).
///
/// Note: Because `gcd(5, p - 1) = gcd(5, 2^24 * 127) = 1`, `X^5 - w` is never irreducible over
/// `KoalaBear`; Plonky3 therefore provides the canonical two-adic degree-5 extension via
/// [`QuinticTrinomialExtensionField<KoalaBear>`] (`X^5 + X^2 - 1`).
pub type Challenge = QuinticTrinomialExtensionField<Val>;
/// Official Grain-LFSR width-16 Poseidon2 permutation (Rate 8, Capacity 8 = 248-bit) for
/// Fiat-Shamir challenger and in-circuit commitments.
pub type Perm16 = Poseidon2KoalaBear<16>;
/// Official Grain-LFSR width-24 Poseidon2 permutation (Rate 12, Capacity 12 = 372-bit) for
/// high-throughput Merkle MMCS hashing with `> 139.4`-bit birthday collision resistance.
pub type Perm24 = Poseidon2KoalaBear<24>;

/// Number of `KoalaBear` elements in a Merkle tree digest (`9 * 30.99 = 278.9` bits -> `139.4`-bit
/// classical birthday collision resistance, strictly `>= 128.0` bits).
pub const MMCS_DIGEST_ELEMS: usize = 9;
/// Number of random `KoalaBear` leaf salts per hiding Merkle leaf (`8 * 30.99 = 247.9` bits).
pub const HIDING_LEAF_SALTS: usize = 8;

/// Rate-12, Capacity-12, Digest-9 sponge hash over width-24 Poseidon2.
pub type FieldHash = PaddingFreeSponge<Perm24, 24, 12, MMCS_DIGEST_ELEMS>;
/// 2-to-1 (`2 * 9 = 18 <= 24`) compression function over width-24 Poseidon2.
pub type FieldCompress = TruncatedPermutation<Perm24, 2, MMCS_DIGEST_ELEMS, 24>;

/// Hiding Merkle-tree MMCS with 8 random KoalaBear leaf salts (`~248-bit` leaf blinding).
pub type ValHidingMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    StdRng,
    2,
    MMCS_DIGEST_ELEMS,
    HIDING_LEAF_SALTS,
>;
pub type ChallengeHidingMmcs = ExtensionMmcs<Val, Challenge, ValHidingMmcs>;
pub type Dft = Radix2DitParallel<Val>;
/// Rate-12, Capacity-12 (`12 * 30.99 = 371.9`-bit capacity, `185.9`-bit sponge birthday bound)
/// Fiat-Shamir duplex challenger over `Poseidon2KoalaBear<24>`.
pub type Challenger = DuplexChallenger<Val, Perm24, 24, 12>;
/// Zero-knowledge hiding FRI PCS (`num_random_codewords = 5 == Challenge::DIMENSION`).
pub type ZkFriPcs = HidingFriPcs<Val, Dft, ValHidingMmcs, ChallengeHidingMmcs, StdRng>;
/// Full QTN V3 Zero-Knowledge STARK configuration.
pub type QtnStarkConfig = StarkConfig<ZkFriPcs, Challenge, Challenger>;
/// Serialized Plonky3 uni-stark proof type for [`QtnStarkConfig`].
pub type QtnStarkProof = p3_uni_stark::Proof<QtnStarkConfig>;

/// FRI blowup factor (`2^4 = 16`).
pub const FRI_LOG_BLOWUP: usize = 4;
/// Number of FRI query rounds (`30`, giving `134.51` bits under the random-words regime with 16b PoW).
pub const FRI_NUM_QUERIES: usize = 30;
/// Query-phase grinding PoW bits (`16` bits).
pub const FRI_QUERY_POW_BITS: usize = 16;
/// Batch-combination grinding PoW bits (`8` bits) eliminating multi-matrix folding loss.
pub const FRI_BATCH_POW_BITS: usize = 8;
/// Number of independent random codewords per hiding FRI commitment (`== Challenge::DIMENSION = 5`).
pub const HIDING_RANDOM_CODEWORDS: usize = 5;

/// Proven Johnson-Bound FRI blowup factor (`2^4 = 16`, unconditional $\sqrt{\rho} = 2^{-2}$ = 2 bits/query).
pub const JOHNSON_FRI_LOG_BLOWUP: usize = 4;
/// Number of FRI query rounds for slashing & resharing STARKs (`58 * 2 + 16 = 132.0` bits Proven Johnson Bound).
pub const JOHNSON_FRI_NUM_QUERIES: usize = 58;
/// Query-phase grinding PoW bits for Proven Johnson-Bound STARKs (`16` bits).
pub const JOHNSON_FRI_QUERY_POW_BITS: usize = 16;
/// Batch-combination grinding PoW bits for Proven Johnson-Bound STARKs (`8` bits).
pub const JOHNSON_FRI_BATCH_POW_BITS: usize = 8;

/// Canonical AIR identifiers for [`ZkStarkProofV3::air_id`].
pub const AIR_ID_DKG_BIND: u8 = 1;
pub const AIR_ID_NONCE_BIND: u8 = 2;
pub const AIR_ID_SIGN_AND_SHARE: u8 = 3;
pub const AIR_ID_VETKD_EXTRACT_SHARE: u8 = 4;
pub const AIR_ID_RESHARE_DEAL: u8 = 5;
pub const AIR_ID_RESHARE_ACC: u8 = 6;
pub const AIR_ID_SIGN_DISPUTE: u8 = 7;
pub const AIR_ID_PAIR_SEED_DERIVE: u8 = 8;
pub const AIR_ID_FINALITY_AGGREGATE: u8 = 9;

/// Unified V3 KoalaBear STARK proof envelope (RFC 8949 §4.2 deterministic CBOR, zero nested
/// double-`postcard` wrapping).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ZkStarkProofV3 {
    #[cbor(key = 1)]
    pub air_id: u8,
    #[cbor(key = 2)]
    pub public_values_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub fri_proof_bytes: ByteBuf,
}

impl ZkStarkProofV3 {
    /// Computes the domain-separated SHA3-256 digest over `(air_id, public_values)`.
    pub fn digest_public_values(air_id: u8, public_values: &[Val]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"QTN-ZK-STARK-V3-PV|");
        h.update([air_id]);
        h.update((public_values.len() as u64).to_le_bytes());
        for pv in public_values {
            h.update(pv.as_canonical_u32().to_le_bytes());
        }
        h.finalize().into()
    }

    /// Wraps `fri_proof_bytes` into a canonical RFC 8949 CBOR [`ZkStarkProofV3`] byte vector.
    pub fn seal(
        air_id: u8,
        public_values: &[Val],
        fri_proof_bytes: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let env = Self {
            air_id,
            public_values_digest: ByteArray::new(Self::digest_public_values(air_id, public_values)),
            fri_proof_bytes: ByteBuf::from(fri_proof_bytes),
        };
        cbor2::to_canonical_vec(&env).map_err(|e| format!("ZK_PROOF_V3_CBOR_ENCODE: {e}"))
    }

    /// Strictly decodes canonical RFC 8949 CBOR bytes and validates `(air_id, public_values_digest)`
    /// in `O(1)` header checks without duplicating the large `fri_proof_bytes` buffer.
    pub fn open_and_check(
        expected_air_id: u8,
        public_values: &[Val],
        bytes: &[u8],
    ) -> Result<Self, String> {
        let env: Self =
            cbor2::from_slice(bytes).map_err(|e| format!("ZK_PROOF_V3_CBOR_DECODE: {e}"))?;
        let mut hdr = Vec::with_capacity(44);
        hdr.push(0xa3); // 3-entry map
        hdr.push(0x01); // key 1
        if env.air_id < 24 {
            hdr.push(env.air_id);
        } else {
            hdr.extend_from_slice(&[0x18, env.air_id]);
        }
        hdr.extend_from_slice(&[0x02, 0x58, 0x20]); // key 2 + 32B bstr
        hdr.extend_from_slice(&*env.public_values_digest);
        hdr.push(0x03); // key 3
        let flen = env.fri_proof_bytes.len();
        if flen < 24 {
            hdr.push(0x40 + flen as u8);
        } else if flen <= u8::MAX as usize {
            hdr.extend_from_slice(&[0x58, flen as u8]);
        } else if flen <= u16::MAX as usize {
            hdr.push(0x59);
            hdr.extend_from_slice(&(flen as u16).to_be_bytes());
        } else {
            hdr.push(0x5a);
            hdr.extend_from_slice(&(flen as u32).to_be_bytes());
        }
        if bytes.len() != hdr.len() + flen || &bytes[..hdr.len()] != hdr.as_slice() {
            return Err("NON_CANONICAL_ZK_PROOF_V3_CBOR".into());
        }
        if env.air_id != expected_air_id {
            return Err(format!(
                "ZK_PROOF_V3_AIR_ID_MISMATCH: expected {}, got {}",
                expected_air_id, env.air_id
            ));
        }
        let expected_digest = Self::digest_public_values(expected_air_id, public_values);
        if *env.public_values_digest != expected_digest {
            return Err("ZK_PROOF_V3_PUBLIC_VALUES_DIGEST_MISMATCH".into());
        }
        Ok(env)
    }
}

fn shared_dft() -> &'static Dft {
    static DFT: OnceLock<Dft> = OnceLock::new();
    DFT.get_or_init(Dft::default)
}

fn shared_perms() -> &'static (Perm16, Perm24) {
    static PERMS: OnceLock<(Perm16, Perm24)> = OnceLock::new();
    PERMS.get_or_init(|| {
        (
            default_koalabear_poseidon2_16(),
            default_koalabear_poseidon2_24(),
        )
    })
}

pub(crate) fn os_seeded_std_rng() -> StdRng {
    let mut seed = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut seed)
        .expect("OS CSPRNG (SysRng) failure");
    let rng = StdRng::from_seed(seed);
    seed.zeroize();
    rng
}

fn build_config_with_params(
    log_blowup: usize,
    num_queries: usize,
    query_pow_bits: usize,
    batch_pow_bits: usize,
    mmcs_rng: StdRng,
    pcs_rng: StdRng,
) -> QtnStarkConfig {
    let (_perm16, perm24) = shared_perms();
    let hash = FieldHash::new(perm24.clone());
    let compress = FieldCompress::new(perm24.clone());
    let val_mmcs = ValHidingMmcs::new(hash, compress, 0, mmcs_rng);
    let challenge_mmcs = ChallengeHidingMmcs::new(val_mmcs.clone());
    let fri_params = FriParameters {
        log_blowup,
        log_final_poly_len: 3,
        max_log_arity: 2,
        num_queries,
        batch_proof_of_work_bits: batch_pow_bits,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: query_pow_bits,
        mmcs: challenge_mmcs,
    };
    let pcs = ZkFriPcs::new(
        shared_dft().clone(),
        val_mmcs,
        fri_params,
        HIDING_RANDOM_CODEWORDS,
        pcs_rng,
    );
    let challenger = Challenger::new(perm24.clone());
    QtnStarkConfig::new(pcs, challenger)
}

fn build_config(mmcs_rng: StdRng, pcs_rng: StdRng) -> QtnStarkConfig {
    build_config_with_params(
        FRI_LOG_BLOWUP,
        FRI_NUM_QUERIES,
        FRI_QUERY_POW_BITS,
        FRI_BATCH_POW_BITS,
        mmcs_rng,
        pcs_rng,
    )
}

fn build_johnson_config(mmcs_rng: StdRng, pcs_rng: StdRng) -> QtnStarkConfig {
    build_config_with_params(
        JOHNSON_FRI_LOG_BLOWUP,
        JOHNSON_FRI_NUM_QUERIES,
        JOHNSON_FRI_QUERY_POW_BITS,
        JOHNSON_FRI_BATCH_POW_BITS,
        mmcs_rng,
        pcs_rng,
    )
}

/// Builds a prover STARK config seeded from fresh OS kernel CSPRNG entropy while reusing the
/// process-wide [`Radix2DitParallel`] twiddle cache and Poseidon2 round constants.
pub fn prover_stark_config() -> QtnStarkConfig {
    build_config(os_seeded_std_rng(), os_seeded_std_rng())
}

/// Returns a deterministic verifier STARK config (cached globally; verification never consumes RNGs).
pub fn verifier_stark_config() -> &'static QtnStarkConfig {
    static CFG: OnceLock<QtnStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| build_config(StdRng::seed_from_u64(0), StdRng::seed_from_u64(0)))
}

/// Builds a 128-bit **Proven Johnson-Bound** prover STARK config (`58` FRI queries, `log_blowup = 4`,
/// `16`-bit query PoW -> `>= 131.8`-bit unconditional composite soundness, `ZK-01`) for slashing
/// and resharing STARKs (`ZkSignDisputeProofV4`, `SignDisputeProofV3`, `ReshareDeal/AccAir`).
pub fn prover_johnson_stark_config() -> QtnStarkConfig {
    build_johnson_config(os_seeded_std_rng(), os_seeded_std_rng())
}

/// Returns the deterministic 128-bit **Proven Johnson-Bound** verifier STARK config (`ZK-01`).
pub fn verifier_johnson_stark_config() -> &'static QtnStarkConfig {
    static CFG: OnceLock<QtnStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| build_johnson_config(StdRng::seed_from_u64(0), StdRng::seed_from_u64(0)))
}

/// Non-hiding Merkle-tree MMCS for public-witness finality checkpoint STARKs (`FinalityAggregateAir`).
pub type ValPublicMmcs = MerkleTreeMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    FieldHash,
    FieldCompress,
    2,
    MMCS_DIGEST_ELEMS,
>;
pub type ChallengePublicMmcs = ExtensionMmcs<Val, Challenge, ValPublicMmcs>;
pub type PublicFriPcs = TwoAdicFriPcs<Val, Dft, ValPublicMmcs, ChallengePublicMmcs>;
/// Proven Johnson-Bound compact deterministic STARK configuration for public light-client
/// finality & Landmark checkpoints (`B = 16, Q = 58, PoW = 16 -> >= 128.6` bits unconditional
/// Proven Johnson-Bound composite soundness, `RFC-004` §4.1).
pub type QtnPublicStarkConfig = StarkConfig<PublicFriPcs, Challenge, Challenger>;
pub type QtnPublicStarkProof = p3_uni_stark::Proof<QtnPublicStarkConfig>;

pub const PUBLIC_FRI_LOG_BLOWUP: usize = 4;
pub const PUBLIC_FRI_NUM_QUERIES: usize = 58;
pub const PUBLIC_FRI_QUERY_POW_BITS: usize = 16;
pub const PUBLIC_FRI_BATCH_POW_BITS: usize = 8;

/// Builds the deterministic compact STARK config used by [`crate::finality_air::FinalityAggregateAir`].
pub fn public_stark_config() -> &'static QtnPublicStarkConfig {
    static CFG: OnceLock<QtnPublicStarkConfig> = OnceLock::new();
    CFG.get_or_init(|| {
        let (_perm16, perm24) = shared_perms();
        let hash = FieldHash::new(perm24.clone());
        let compress = FieldCompress::new(perm24.clone());
        let val_mmcs = ValPublicMmcs::new(hash, compress, 0);
        let challenge_mmcs = ChallengePublicMmcs::new(val_mmcs.clone());
        let fri_params = FriParameters {
            log_blowup: PUBLIC_FRI_LOG_BLOWUP,
            log_final_poly_len: 3,
            max_log_arity: 2,
            num_queries: PUBLIC_FRI_NUM_QUERIES,
            batch_proof_of_work_bits: PUBLIC_FRI_BATCH_POW_BITS,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: PUBLIC_FRI_QUERY_POW_BITS,
            mmcs: challenge_mmcs,
        };
        let pcs = PublicFriPcs::new(shared_dft().clone(), val_mmcs, fri_params);
        let challenger = Challenger::new(perm24.clone());
        QtnPublicStarkConfig::new(pcs, challenger)
    })
}
