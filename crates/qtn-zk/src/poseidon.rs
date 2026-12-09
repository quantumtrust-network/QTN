//! Canonical Goldilocks Poseidon2 (width 8, rate 4, capacity 4) commitments and
//! statement transcript digests shared identically between off-circuit Rust code,
//! `ML-KEM-768` encrypted sub-share verification, and Plonky3 STARK AIRs.

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{
    default_goldilocks_poseidon2_8, Goldilocks, GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS,
    GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8, GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL,
    GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL, GOLDILOCKS_POSEIDON2_RC_8_INTERNAL,
};
use p3_poseidon2_air::RoundConstants;
use p3_symmetric::Permutation;

/// FIPS 204 `ML-DSA-65` prime modulus `q = 2^23 - 2^13 + 1 = 8,380,417`.
pub const Q_MLDSA: u64 = 8_380_417;
/// Number of polynomials (`L = 5`) in an `ML-DSA-65` secret share `s_{1,i} ∈ R_q^5`.
pub const MLDSA_NUM_POLYS: usize = 5;
/// Total canonical coefficients (`5 * 256 = 1,280`) in an `ML-DSA-65` share.
pub const MLDSA_COEFFS: usize = MLDSA_NUM_POLYS * 256;

/// `PQ-vetKD` 52-bit NTT prime modulus `Q_C = 2^52 - 4,095 = 4,503,599,627,366,401`.
pub const Q_VETKD: u64 = (1u64 << 52) - 4_095;
/// Number of polynomials (`2 * K_IBE = 20`) in a `PQ-vetKD` share `(s0_share, s1_share)`.
pub const VETKD_NUM_POLYS: usize = 20;
/// Total canonical coefficients (`20 * 256 = 5,120`) in a `PQ-vetKD` share.
pub const VETKD_COEFFS: usize = VETKD_NUM_POLYS * 256;

/// Poseidon2 permutation width (`rate = 4`, `capacity = 4` = 256-bit security).
pub const P2_WIDTH: usize = 8;
/// Poseidon2 sponge rate (Goldilocks elements absorbed per row).
pub const P2_RATE: usize = 4;
/// Poseidon2 S-box degree on Goldilocks (`x^7`).
pub const P2_SBOX_DEGREE: u64 = 7;
/// Zero intermediate S-box registers (`SBOX_REGISTERS = 0`, 94 columns, constraint degree 7).
pub const P2_SBOX_REGISTERS: usize = 0;
/// Beginning and ending full rounds (`RF / 2 = 4`, total `RF = 8`).
pub const P2_HALF_FULL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
/// Partial rounds for Goldilocks width-8 Poseidon2 (`RP = 22`).
pub const P2_PARTIAL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8;

/// Domain tag for active epoch share commitments `C_i^(e)` (`"QTN_SHR1"`).
pub const DOMAIN_SHARE_COM: u64 = 0x5154_4E5F_5348_5231;
/// Domain tag for Phase-1 dealt sub-share commitments `D_{i,j}` (`"QTN_SUB1"`).
pub const DOMAIN_SUBSHARE_COM: u64 = 0x5154_4E5F_5355_4231;
/// Domain tag for pre-signature nonce share commitments `Y_i^(b,s)` (`"QTN_NON1"`).
pub const DOMAIN_NONCE_COM: u64 = 0x5154_4E5F_4E4F_4E31;
/// Domain tag for `SignDisputeAir` negacyclic quotient commitments `C_Q` (`"QTN_SGQ1"`).
pub const DOMAIN_SIGN_QUOT_COM: u64 = 0x5154_4E5F_5347_5131;

/// Share profile determining coefficient modulus and polynomial count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareProfile {
    /// FIPS 204 `ML-DSA-65` (`Root` / `Ica`): `L = 5` polynomials (`1,280` coeffs) mod `q`.
    MlDsa65,
    /// `PQ-vetKD` (`VetKd`): `2 * K_IBE = 20` polynomials (`5,120` coeffs) mod `Q_C`.
    VetKd,
}

impl ShareProfile {
    pub const fn modulus(self) -> u64 {
        match self {
            Self::MlDsa65 => Q_MLDSA,
            Self::VetKd => Q_VETKD,
        }
    }

    pub const fn num_polys(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA_NUM_POLYS,
            Self::VetKd => VETKD_NUM_POLYS,
        }
    }

    pub const fn num_coeffs(self) -> usize {
        match self {
            Self::MlDsa65 => MLDSA_COEFFS,
            Self::VetKd => VETKD_COEFFS,
        }
    }

    pub const fn from_key_slot_tag(key_slot_tag: u8) -> Result<Self, &'static str> {
        match key_slot_tag {
            1 | 2 => Ok(Self::MlDsa65),
            3 => Ok(Self::VetKd),
            _ => Err("INVALID_KEY_SLOT_TAG"),
        }
    }
}

/// Official Grain-LFSR round constants for Goldilocks width-8 Poseidon2 AIR.
pub fn poseidon2_8_air_constants(
) -> RoundConstants<Goldilocks, P2_WIDTH, P2_HALF_FULL_ROUNDS, P2_PARTIAL_ROUNDS> {
    RoundConstants::new(
        GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_INITIAL,
        GOLDILOCKS_POSEIDON2_RC_8_INTERNAL,
        GOLDILOCKS_POSEIDON2_RC_8_EXTERNAL_FINAL,
    )
}

/// Serializes a 4-limb Goldilocks digest bijectively into 32 little-endian bytes.
pub fn digest_to_bytes(digest: &[Goldilocks; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in digest.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Deserializes a 32-byte commitment into 4 canonical Goldilocks limbs, rejecting any lane
/// `>= Goldilocks::ORDER_U64`.
pub fn bytes_to_digest(bytes: &[u8; 32]) -> Result<[Goldilocks; 4], String> {
    let mut out = [Goldilocks::ZERO; 4];
    for (i, dst) in out.iter_mut().enumerate() {
        let raw = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        if raw >= Goldilocks::ORDER_U64 {
            return Err(format!(
                "NON_CANONICAL_POSEIDON_DIGEST: limb {} value {} >= Goldilocks order",
                i, raw
            ));
        }
        *dst = Goldilocks::new(raw);
    }
    Ok(out)
}

/// Losslessly encodes an arbitrary 32-byte blinding salt as 8 `u32` Goldilocks limbs (`< 2^32`).
pub fn salt_bytes_to_limbs(salt: &[u8; 32]) -> [Goldilocks; 8] {
    core::array::from_fn(|i| {
        let word = u32::from_le_bytes(salt[i * 4..(i + 1) * 4].try_into().unwrap());
        Goldilocks::from_u32(word)
    })
}

/// Canonical 4-element header for active epoch share commitment `C_i^(e)`.
pub fn share_commitment_header(
    key_slot_tag: u8,
    profile: ShareProfile,
    epoch: u64,
    node_id: u32,
) -> Result<[Goldilocks; 4], String> {
    if epoch >= Goldilocks::ORDER_U64 {
        return Err("EPOCH_EXCEEDS_GOLDILOCKS_ORDER".into());
    }
    Ok([
        Goldilocks::new(DOMAIN_SHARE_COM),
        Goldilocks::new(((key_slot_tag as u64) << 32) | (profile.num_coeffs() as u64)),
        Goldilocks::new(epoch),
        Goldilocks::new((node_id as u64) << 32),
    ])
}

/// Canonical 4-element header for Phase-1 dealt sub-share commitment `D_{i,j}`.
pub fn subshare_commitment_header(
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
) -> Result<[Goldilocks; 4], String> {
    if target_epoch >= Goldilocks::ORDER_U64 {
        return Err("EPOCH_EXCEEDS_GOLDILOCKS_ORDER".into());
    }
    Ok([
        Goldilocks::new(DOMAIN_SUBSHARE_COM),
        Goldilocks::new(((key_slot_tag as u64) << 32) | (profile.num_coeffs() as u64)),
        Goldilocks::new(target_epoch),
        Goldilocks::new(((dealer_id as u64) << 32) | (receiver_id as u64)),
    ])
}

/// Canonical 4-element header for pre-signature nonce share commitment `Y_i^(b,s)`.
pub fn nonce_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[Goldilocks; 4], String> {
    if bundle_id >= Goldilocks::ORDER_U64 {
        return Err("BUNDLE_ID_EXCEEDS_GOLDILOCKS_ORDER".into());
    }
    Ok([
        Goldilocks::new(DOMAIN_NONCE_COM),
        Goldilocks::new(((key_slot_tag as u64) << 32) | (MLDSA_COEFFS as u64)),
        Goldilocks::new(bundle_id),
        Goldilocks::new(((node_id as u64) << 32) | (slot_idx as u64)),
    ])
}

/// Canonical 4-element header for `SignDisputeAir` negacyclic wraparound quotient commitment `C_Q`.
pub fn sign_quot_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[Goldilocks; 4], String> {
    if bundle_id >= Goldilocks::ORDER_U64 {
        return Err("BUNDLE_ID_EXCEEDS_GOLDILOCKS_ORDER".into());
    }
    Ok([
        Goldilocks::new(DOMAIN_SIGN_QUOT_COM),
        Goldilocks::new(((key_slot_tag as u64) << 32) | (MLDSA_COEFFS as u64)),
        Goldilocks::new(bundle_id),
        Goldilocks::new(((node_id as u64) << 32) | (slot_idx as u64)),
    ])
}

/// Evaluates the exact width-8 Poseidon2 add-mode sponge commitment over `(header, coeffs, salt)`.
///
/// Sponge schedule (matching the Plonky3 AIR row-for-row):
/// 1. `state = [header[0..4], 0, 0, 0, 0]`, permute.
/// 2. For each 4-element chunk of `coeffs`: `state[0..4] += chunk`, permute.
/// 3. `state[0..4] += salt_limbs[0..4]`, permute.
/// 4. `state[0..4] += salt_limbs[4..8]`, permute.
/// 5. Digest = `state[0..4]` serialized to 32 little-endian bytes.
pub fn compute_poseidon_commitment(
    header: [Goldilocks; 4],
    coeffs: &[u64],
    profile: ShareProfile,
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if coeffs.len() != profile.num_coeffs() {
        return Err(format!(
            "INVALID_SHARE_COEFF_LEN: expected {}, got {}",
            profile.num_coeffs(),
            coeffs.len()
        ));
    }
    let modulus = profile.modulus();
    for (idx, &c) in coeffs.iter().enumerate() {
        if c >= modulus {
            return Err(format!(
                "NON_CANONICAL_SHARE_COEFF: coeff[{}] = {} >= modulus {}",
                idx, c, modulus
            ));
        }
    }
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [Goldilocks::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&header);
    perm.permute_mut(&mut state);

    for chunk in coeffs.chunks_exact(P2_RATE) {
        for m in 0..P2_RATE {
            state[m] += Goldilocks::new(chunk[m]);
        }
        perm.permute_mut(&mut state);
    }

    let salt_limbs = salt_bytes_to_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);

    Ok(digest_to_bytes(&[state[0], state[1], state[2], state[3]]))
}

/// Convenience helper computing an active epoch share commitment `C_i^(e)`.
pub fn compute_share_commitment(
    key_slot_tag: u8,
    profile: ShareProfile,
    epoch: u64,
    node_id: u32,
    coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let header = share_commitment_header(key_slot_tag, profile, epoch, node_id)?;
    compute_poseidon_commitment(header, coeffs, profile, salt)
}

/// Convenience helper computing a Phase-1 dealt sub-share commitment `D_{i,j}`.
pub fn compute_subshare_commitment(
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let header =
        subshare_commitment_header(key_slot_tag, profile, target_epoch, dealer_id, receiver_id)?;
    compute_poseidon_commitment(header, coeffs, profile, salt)
}

/// Convenience helper computing a pre-signature nonce share commitment `Y_i^(b,s)`.
pub fn compute_nonce_commitment(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
    coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let header = nonce_commitment_header(key_slot_tag, bundle_id, node_id, slot_idx)?;
    compute_poseidon_commitment(header, coeffs, ShareProfile::MlDsa65, salt)
}

/// Public block descriptor bound into the STARK statement sponge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementBlockMeta {
    pub header: [Goldilocks; 4],
    pub commitment: [Goldilocks; 4],
    pub weight: [Goldilocks; 6],
}

/// Computes the exact width-8 Poseidon2 statement digest over an ordered list of public blocks.
///
/// For each block, absorbs 4 rate-4 chunks into a running add-mode sponge starting from `[0; 8]`:
/// 1. `header[0..4]`
/// 2. `commitment[0..4]`
/// 3. `weight[0..4]`
/// 4. `[weight[4], weight[5], 0, 0]`
pub fn compute_statement_digest(blocks: &[StatementBlockMeta]) -> [Goldilocks; 4] {
    let perm = default_goldilocks_poseidon2_8();
    let mut state = [Goldilocks::ZERO; P2_WIDTH];
    for blk in blocks {
        for m in 0..4 {
            state[m] += blk.header[m];
        }
        perm.permute_mut(&mut state);
        for m in 0..4 {
            state[m] += blk.commitment[m];
        }
        perm.permute_mut(&mut state);
        for m in 0..4 {
            state[m] += blk.weight[m];
        }
        perm.permute_mut(&mut state);
        state[0] += blk.weight[4];
        state[1] += blk.weight[5];
        perm.permute_mut(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_roundtrip_and_non_canonical_rejection() {
        let d = [
            Goldilocks::new(1),
            Goldilocks::new(42),
            Goldilocks::new(Goldilocks::ORDER_U64 - 1),
            Goldilocks::new(0x1234_5678_9ABC_DEF0),
        ];
        let b = digest_to_bytes(&d);
        assert_eq!(bytes_to_digest(&b).unwrap(), d);

        let mut bad = b;
        bad[0..8].copy_from_slice(&Goldilocks::ORDER_U64.to_le_bytes());
        assert!(bytes_to_digest(&bad).is_err());
    }

    #[test]
    fn share_commitments_are_domain_separated_and_binding() {
        let coeffs = vec![7u64; MLDSA_COEFFS];
        let salt = [0xABu8; 32];
        let c1 = compute_share_commitment(2, ShareProfile::MlDsa65, 1, 1, &coeffs, &salt).unwrap();
        let c2 = compute_share_commitment(2, ShareProfile::MlDsa65, 2, 1, &coeffs, &salt).unwrap();
        let d1 =
            compute_subshare_commitment(2, ShareProfile::MlDsa65, 1, 1, 1, &coeffs, &salt).unwrap();
        assert_ne!(c1, c2, "different epochs must produce distinct commitments");
        assert_ne!(c1, d1, "share and sub-share domains must be distinct");

        let mut bad_coeffs = coeffs;
        bad_coeffs[0] = Q_MLDSA;
        assert!(
            compute_share_commitment(2, ShareProfile::MlDsa65, 1, 1, &bad_coeffs, &salt).is_err()
        );
    }
}
