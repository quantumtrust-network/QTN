//! Canonical `KoalaBear` `Poseidon2KoalaBear<16>` (width 16, rate 8, capacity 8 = 248-bit)
//! commitments and statement transcript digests shared identically between off-circuit Rust code,
//! `ML-KEM-768` encrypted sub-share verification, and Plonky3 STARK AIRs.

use crate::field_ext::split_qc_26;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    default_koalabear_poseidon2_16, KoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
    KOALABEAR_S_BOX_DEGREE,
};
use p3_poseidon2_air::RoundConstants;
use p3_symmetric::Permutation;

/// FIPS 204 `ML-DSA-65` prime modulus `q = 2^23 - 2^13 + 1 = 8,380,417`.
pub const Q_MLDSA: u64 = 8_380_417;
/// Number of polynomials (`L = 5`) in an `ML-DSA-65` secret share `s_{1,i} ∈ R_q^5`.
pub const MLDSA_NUM_POLYS: usize = 5;
/// Total canonical coefficients (`5 * 256 = 1,280`) in an `ML-DSA-65` share.
pub const MLDSA_COEFFS: usize = MLDSA_NUM_POLYS * 256;

/// `PQ-vetKD` 52-bit NTT prime modulus `Q_C = 2^52 - 4,095 = 4,503,599,627,366,401` (legacy reshare bridge).
pub const Q_VETKD: u64 = (1u64 << 52) - 4_095;
/// Number of polynomials (`2 * K_IBE = 20`) in a legacy `PQ-vetKD` share.
pub const VETKD_NUM_POLYS: usize = 20;
/// Total canonical coefficients (`20 * 256 = 5,120`) in a legacy `PQ-vetKD` share.
pub const VETKD_COEFFS: usize = VETKD_NUM_POLYS * 256;

/// Module-MP12 `PQ-vetKD` V3 prime modulus `Q = 2^30 - 2^18 + 1 = 1,073,479,681` (`< p_KB`).
pub const Q_MP12: u64 = (1u64 << 30) - (1u64 << 18) + 1;
/// Number of blinding polynomials (`(M0 - K) * M1 = 6 * 30 = 180`) in a replica's Module-MP12 zero-kernel epoch commitment.
pub const VETKD_MP12_BLIND_POLYS: usize = 180;
/// Number of ternary polynomials (`6 * 8 + 6 * 30 = 228`) in a replica's Module-MP12 zero-kernel epoch pad `(S_pad, E_pad)`.
pub const VETKD_MP12_PAD_POLYS: usize = 228;
/// Number of ternary polynomials (`K_TPK + K_TPK + 2*42 = 8 + 8 + 84 = 100`) in transport LWE encryption `(r_i, e_U, e_V)`.
pub const VETKD_MP12_LWE_TRIT_POLYS: usize = 100;
/// Number of 15-bit limb polynomials (`2 * M0 = 24`) for `y_0^{(i)}` absorbed in `C_aux0`.
pub const VETKD_MP12_Y0_LIMB_POLYS: usize = 24;
/// Number of polynomials (`5`) in a combined `F_{Q^5}` wraparound quotient `Q_comb(X)`.
pub const VETKD_MP12_QUOT_POLYS: usize = 5;
/// Number of polynomials (`M0 + M1 = 12 + 30 = 42`) in a Module-MP12 offline perturbation / derived identity key.
pub const VETKD_MP12_PERTURB_POLYS: usize = 42;
/// Number of polynomials (`M0 * M1 = 12 * 30 = 360`) in a Module-MP12 trapdoor matrix share `R^{(i)}`.
pub const VETKD_MP12_TRAPDOOR_POLYS: usize = 360;

/// Poseidon2 permutation width on `KoalaBear` (`rate = 8`, `capacity = 8` = 248-bit sponge capacity).
pub const P2_WIDTH: usize = 16;
/// Poseidon2 sponge rate (`KoalaBear` elements absorbed per permutation).
pub const P2_RATE: usize = 8;
/// Poseidon2 S-box degree on `KoalaBear` (`x^3`).
pub const P2_SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
/// Zero intermediate S-box registers (`SBOX_REGISTERS = 0`, constraint degree 3).
pub const P2_SBOX_REGISTERS: usize = 0;
/// Beginning and ending full rounds (`RF / 2 = 4`, total `RF = 8`).
pub const P2_HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
/// Partial rounds for `KoalaBear` width-16 Poseidon2 (`RP = 20`).
pub const P2_PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16;

/// 28-bit ASCII domain tag helper (`4` 7-bit ASCII bytes -> `< 2^28 < p_KB`).
pub const fn ascii_tag4(tag: &[u8; 4]) -> u32 {
    ((tag[0] as u32 & 0x7F) << 21)
        | ((tag[1] as u32 & 0x7F) << 14)
        | ((tag[2] as u32 & 0x7F) << 7)
        | (tag[3] as u32 & 0x7F)
}

/// Domain tag for active epoch share commitments `C_i^(e)` (`"QSHR"`).
pub const DOMAIN_SHARE_COM: u32 = ascii_tag4(b"QSHR");
/// Domain tag for Phase-1 dealt sub-share commitments `D_{i,j}` (`"QSUB"`).
pub const DOMAIN_SUBSHARE_COM: u32 = ascii_tag4(b"QSUB");
/// Domain tag for pre-signature nonce share commitments `Y_i^(b,s)` (`"QNON"`).
pub const DOMAIN_NONCE_COM: u32 = ascii_tag4(b"QNON");
/// Domain tag for `SignDisputeAir` negacyclic quotient commitments `C_Q` (`"QSGQ"`).
pub const DOMAIN_SIGN_QUOT_COM: u32 = ascii_tag4(b"QSGQ");
/// Domain tag for zero-`z`-leakage `ZkSignDisputeProofV4` partial response commitments `V_i^(b,s)` (`"QSGV"`).
pub const DOMAIN_SIGN_V_COM: u32 = ascii_tag4(b"QSGV");
/// Domain tag for zero-`z`-leakage `ZkSignDisputeProofV4` uniform blinder commitments `B_i^(b,s)` (`"QSGB"`).
pub const DOMAIN_SIGN_BLIND_COM: u32 = ascii_tag4(b"QSGB");
pub const DOMAIN_MP12_TRAP_COM: u32 = ascii_tag4(b"QVTR");
pub const DOMAIN_MP12_PERTURB_COM: u32 = ascii_tag4(b"QVPT");
pub const DOMAIN_MP12_EXTRACT_AUX_COM: u32 = ascii_tag4(b"QVEX");

/// Share profile determining coefficient modulus and polynomial count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareProfile {
    /// FIPS 204 `ML-DSA-65` (`Root` / `Ica`): `L = 5` polynomials (`1,280` coeffs) mod `q`.
    MlDsa65,
    /// `PQ-vetKD` (`VetKd`): `5,120` coeffs mod `Q_C` (upgraded to Module-MP12 in Wave 3A).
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

/// Official Grain-LFSR round constants for `KoalaBear` width-16 Poseidon2 AIR.
pub fn poseidon2_16_air_constants(
) -> RoundConstants<KoalaBear, P2_WIDTH, P2_HALF_FULL_ROUNDS, P2_PARTIAL_ROUNDS> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

/// Serializes an 8-limb `KoalaBear` digest bijectively into 32 little-endian bytes (`8 x u32`).
pub fn digest_to_bytes(digest: &[KoalaBear; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in digest.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&limb.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Deserializes a 32-byte commitment into 8 canonical `KoalaBear` limbs, rejecting any lane
/// `>= KoalaBear::ORDER_U32` (`0x7f000001`).
pub fn bytes_to_digest(bytes: &[u8; 32]) -> Result<[KoalaBear; 8], String> {
    let mut out = [KoalaBear::ZERO; 8];
    for (i, dst) in out.iter_mut().enumerate() {
        let raw = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap());
        if raw >= KoalaBear::ORDER_U32 {
            return Err(format!(
                "NON_CANONICAL_POSEIDON_DIGEST: limb {} value {} >= KoalaBear order",
                i, raw
            ));
        }
        *dst = KoalaBear::new(raw);
    }
    Ok(out)
}

/// Losslessly encodes an arbitrary 32-byte blinding salt as 16 `u16` `KoalaBear` limbs (`< 65,536 < p_KB`).
pub fn salt_bytes_to_u16_limbs(salt: &[u8; 32]) -> [KoalaBear; 16] {
    core::array::from_fn(|i| {
        let word = u16::from_le_bytes(salt[i * 2..(i + 1) * 2].try_into().unwrap());
        KoalaBear::from_u16(word)
    })
}

/// Symmetric maximum `NodeId` / `slot_idx` encoded in `encode_header_8` (`1..=65,535`).
pub const MAX_HEADER_NODE_ID: u32 = u16::MAX as u32;

/// Encodes `(tag, key_slot, meta20, epoch, bundle, sender, sub_idx)` injectively into 8 canonical
/// `KoalaBear` elements (`< 2^30 < p_KB`), preserving all 64 bits of `epoch` and `bundle` and all
/// 16 bits of both `sender` and `sub_idx` (`0..=65,535`).
pub fn encode_header_8(
    tag28: u32,
    key_slot_tag: u8,
    meta20: u32,
    epoch: u64,
    bundle: u64,
    sender: u32,
    sub_idx: u32,
) -> [KoalaBear; 8] {
    debug_assert!(tag28 < (1 << 28));
    debug_assert!(meta20 < (1 << 20));
    debug_assert!(sender <= MAX_HEADER_NODE_ID);
    debug_assert!(sub_idx <= MAX_HEADER_NODE_ID);
    [
        KoalaBear::new(tag28),
        KoalaBear::new(((key_slot_tag as u32) << 20) | (meta20 & 0xF_FFFF)),
        KoalaBear::new((epoch & 0x3FFF_FFFF) as u32),
        KoalaBear::new(((epoch >> 30) & 0x3FFF_FFFF) as u32),
        KoalaBear::new((bundle & 0x3FFF_FFFF) as u32),
        KoalaBear::new(((bundle >> 30) & 0x3FFF_FFFF) as u32),
        KoalaBear::new(
            (((sender >> 14) & 0x3) << 8)
                | (((epoch >> 60) as u32) << 4)
                | ((bundle >> 60) as u32),
        ),
        KoalaBear::new(((sender & 0x3FFF) << 16) | (sub_idx & 0xFFFF)),
    ]
}

/// Canonical 8-element header for active epoch share commitment `C_i^(e)`.
pub fn share_commitment_header(
    key_slot_tag: u8,
    profile: ShareProfile,
    epoch: u64,
    node_id: u32,
) -> Result<[KoalaBear; 8], String> {
    if node_id == 0 || node_id > MAX_HEADER_NODE_ID {
        return Err("NODE_ID_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_SHARE_COM,
        key_slot_tag,
        profile.num_coeffs() as u32,
        epoch,
        0,
        node_id,
        0,
    ))
}

/// Canonical 8-element header for Phase-1 dealt sub-share commitment `D_{i,j}`.
pub fn subshare_commitment_header(
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
) -> Result<[KoalaBear; 8], String> {
    if dealer_id == 0
        || receiver_id == 0
        || dealer_id > MAX_HEADER_NODE_ID
        || receiver_id > MAX_HEADER_NODE_ID
    {
        return Err("NODE_ID_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_SUBSHARE_COM,
        key_slot_tag,
        profile.num_coeffs() as u32,
        target_epoch,
        0,
        dealer_id,
        receiver_id,
    ))
}

/// Canonical 8-element header for pre-signature nonce share commitment `Y_i^(b,s)`.
pub fn nonce_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[KoalaBear; 8], String> {
    if node_id == 0 || node_id > MAX_HEADER_NODE_ID || slot_idx > MAX_HEADER_NODE_ID {
        return Err("SLOT_IDX_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_NONCE_COM,
        key_slot_tag,
        MLDSA_COEFFS as u32,
        0,
        bundle_id,
        node_id,
        slot_idx,
    ))
}

/// Canonical 8-element header for `SignDisputeAir` negacyclic wraparound quotient commitment `C_Q`.
pub fn sign_quot_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[KoalaBear; 8], String> {
    if node_id == 0 || node_id > MAX_HEADER_NODE_ID || slot_idx > MAX_HEADER_NODE_ID {
        return Err("SLOT_IDX_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_SIGN_QUOT_COM,
        key_slot_tag,
        MLDSA_COEFFS as u32,
        0,
        bundle_id,
        node_id,
        slot_idx,
    ))
}

/// Canonical 8-element header for hiding partial-response commitment `V_i^(b,s)` (`TS-02`).
pub fn sign_v_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[KoalaBear; 8], String> {
    if node_id == 0 || node_id > MAX_HEADER_NODE_ID || slot_idx > MAX_HEADER_NODE_ID {
        return Err("SLOT_IDX_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_SIGN_V_COM,
        key_slot_tag,
        MLDSA_COEFFS as u32,
        0,
        bundle_id,
        node_id,
        slot_idx,
    ))
}

/// Canonical 8-element header for hiding dispute blinder commitment `B_i^(b,s)` (`TS-02`).
pub fn sign_blind_commitment_header(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
) -> Result<[KoalaBear; 8], String> {
    if node_id == 0 || node_id > MAX_HEADER_NODE_ID || slot_idx > MAX_HEADER_NODE_ID {
        return Err("SLOT_IDX_EXCEEDS_HEADER_BOUND".into());
    }
    Ok(encode_header_8(
        DOMAIN_SIGN_BLIND_COM,
        key_slot_tag,
        MLDSA_COEFFS as u32,
        0,
        bundle_id,
        node_id,
        slot_idx,
    ))
}

/// Evaluates the exact width-16 Rate-8 `Poseidon2KoalaBear<16>` add-mode sponge commitment over
/// `(header, coeffs, salt)`.
///
/// Sponge schedule (matching [`crate::mldsa_air::MlDsaKoalaAir`] row-for-row):
/// 1. `state = [header[0..8], 0..0]`, permute (`1` row).
/// 2. For `ShareProfile::MlDsa65`: absorb each 8-element chunk of `coeffs` (`160` rows).
///    For `ShareProfile::VetKd` (`52`-bit `Q_C`): split each coeff into `(lo_26, hi_26)` and absorb
///    4 coeffs (`8` 26-bit limbs) per permutation (`1,280` rows).
/// 3. Absorb `salt_u16[0..8]`, permute (`1` row).
/// 4. Absorb `salt_u16[8..16]`, permute (`1` row).
/// 5. Digest = `state[0..8]` serialized to 32 little-endian bytes (`8 x u32`).
pub fn compute_poseidon_commitment(
    header: [KoalaBear; 8],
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

    let perm = default_koalabear_poseidon2_16();
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&header);
    perm.permute_mut(&mut state);

    match profile {
        ShareProfile::MlDsa65 => {
            for chunk in coeffs.chunks_exact(P2_RATE) {
                for m in 0..P2_RATE {
                    state[m] += KoalaBear::new(chunk[m] as u32);
                }
                perm.permute_mut(&mut state);
            }
        }
        ShareProfile::VetKd => {
            for chunk in coeffs.chunks_exact(4) {
                for m in 0..4 {
                    let (lo, hi) = split_qc_26(chunk[m]);
                    state[2 * m] += KoalaBear::new(lo as u32);
                    state[2 * m + 1] += KoalaBear::new(hi as u32);
                }
                perm.permute_mut(&mut state);
            }
        }
    }

    let salt_limbs = salt_bytes_to_u16_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);

    let out: [KoalaBear; 8] = state[..8].try_into().unwrap();
    Ok(digest_to_bytes(&out))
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

/// Convenience helper computing hiding partial-response commitment `V_i^(b,s)` (`TS-02`).
pub fn compute_sign_v_commitment(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
    v_coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let header = sign_v_commitment_header(key_slot_tag, bundle_id, node_id, slot_idx)?;
    compute_poseidon_commitment(header, v_coeffs, ShareProfile::MlDsa65, salt)
}

/// Convenience helper computing hiding dispute blinder commitment `B_i^(b,s)` (`TS-02`).
pub fn compute_sign_blind_commitment(
    key_slot_tag: u8,
    bundle_id: u64,
    node_id: u32,
    slot_idx: u32,
    blind_coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    let header = sign_blind_commitment_header(key_slot_tag, bundle_id, node_id, slot_idx)?;
    compute_poseidon_commitment(header, blind_coeffs, ShareProfile::MlDsa65, salt)
}

/// Losslessly encodes `(tag28, num_coeffs20, epoch64, slot_id64, node_id32)` into an 8-element
/// `KoalaBear` sponge header (preserving all 64 bits of `epoch` and `slot_id`, and all 32 bits of
/// `node_id` `1..=u32::MAX`).
pub fn encode_mp12_header_8(
    tag28: u32,
    num_coeffs: u32,
    epoch: u64,
    slot_id: u64,
    node_id: u32,
) -> Result<[KoalaBear; 8], String> {
    if tag28 >= (1 << 28) || num_coeffs >= (1 << 20) || node_id == 0 {
        return Err("MP12_HEADER_PARAM_OUT_OF_RANGE".into());
    }
    let hi_nibbles = ((((epoch >> 60) as u32) & 0xF) << 20)
        | ((((slot_id >> 60) as u32) & 0xF) << 24);
    Ok([
        KoalaBear::new(tag28),
        KoalaBear::new((num_coeffs & 0xF_FFFF) | hi_nibbles),
        KoalaBear::new((epoch & 0x3FFF_FFFF) as u32),
        KoalaBear::new(((epoch >> 30) & 0x3FFF_FFFF) as u32),
        KoalaBear::new((slot_id & 0x3FFF_FFFF) as u32),
        KoalaBear::new(((slot_id >> 30) & 0x3FFF_FFFF) as u32),
        KoalaBear::new(node_id & 0xFFFF),
        KoalaBear::new(node_id >> 16),
    ])
}

/// Computes a direct 1-element-per-coeff Rate-8 `Poseidon2KoalaBear<16>` commitment over `coeffs`
/// where every `c in coeffs` satisfies `c < upper_exclusive <= KoalaBear::ORDER_U32`.
pub fn compute_mp12_direct_sponge_commitment(
    header: [KoalaBear; 8],
    coeffs: &[u32],
    upper_exclusive: u32,
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if coeffs.is_empty() || coeffs.len() % P2_RATE != 0 {
        return Err(format!(
            "INVALID_MP12_SPONGE_LEN: len {} must be positive multiple of 8",
            coeffs.len()
        ));
    }
    if upper_exclusive == 0 || upper_exclusive > KoalaBear::ORDER_U32 {
        return Err("INVALID_MP12_SPONGE_BOUND".into());
    }
    for (i, &c) in coeffs.iter().enumerate() {
        if c >= upper_exclusive {
            return Err(format!(
                "NON_CANONICAL_MP12_COEFF: coeff[{}] = {} >= {}",
                i, c, upper_exclusive
            ));
        }
    }
    let perm = default_koalabear_poseidon2_16();
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&header);
    perm.permute_mut(&mut state);
    for chunk in coeffs.chunks_exact(P2_RATE) {
        for m in 0..P2_RATE {
            state[m] += KoalaBear::new(chunk[m]);
        }
        perm.permute_mut(&mut state);
    }
    let salt_limbs = salt_bytes_to_u16_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);
    let out: [KoalaBear; 8] = state[..8].try_into().unwrap();
    Ok(digest_to_bytes(&out))
}

/// Computes a replica's Module-MP12 epoch blinding commitment `C_beta_i^(e)` (`24 * 256 = 6,144` coeffs).
pub fn compute_mp12_trapdoor_blind_commitment(
    epoch: u64,
    node_id: u32,
    blind_coeffs: &[u32],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 || blind_coeffs.len() != VETKD_MP12_BLIND_POLYS * 256 {
        return Err("INVALID_MP12_BLIND_COMMIT_INPUT".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_TRAP_COM,
        blind_coeffs.len() as u32,
        epoch,
        0,
        node_id,
    )?;
    compute_mp12_direct_sponge_commitment(hdr, blind_coeffs, Q_MP12 as u32, salt)
}

/// Computes a replica's full 120-polynomial trapdoor share commitment `C_trap_i^(e)` (`30,720` coeffs).
pub fn compute_mp12_full_trapdoor_commitment(
    epoch: u64,
    node_id: u32,
    trapdoor_coeffs: &[u32],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 || trapdoor_coeffs.len() != VETKD_MP12_TRAPDOOR_POLYS * 256 {
        return Err("INVALID_MP12_FULL_TRAPDOOR_COMMIT_INPUT".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_TRAP_COM,
        trapdoor_coeffs.len() as u32,
        epoch,
        1,
        node_id,
    )?;
    compute_mp12_direct_sponge_commitment(hdr, trapdoor_coeffs, Q_MP12 as u32, salt)
}

/// Computes a replica's Module-MP12 offline perturbation slot commitment `P_vetkd_i^(slot)` (`29 * 256 = 7,424` coeffs).
pub fn compute_mp12_perturbation_commitment(
    epoch: u64,
    slot_id: u64,
    node_id: u32,
    perturb_coeffs: &[u32],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 || perturb_coeffs.len() != VETKD_MP12_PERTURB_POLYS * 256 {
        return Err("INVALID_MP12_PERTURB_COMMIT_INPUT".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_PERTURB_COM,
        perturb_coeffs.len() as u32,
        epoch,
        slot_id,
        node_id,
    )?;
    compute_mp12_direct_sponge_commitment(hdr, perturb_coeffs, Q_MP12 as u32, salt)
}

/// Absorbs one 256-coeff ternary polynomial (`signed_trits[u] in {-1, 0, +1}`, shifted to `t = u + 1 in {0, 1, 2}`)
/// in `6` Rate-8 permutations (`5` rows of `48` trits + `1` row of `16` trits padded with `32` zeros,
/// `6` base-3 trits per lane), matching `VetKdExtractShareAir` row-for-row.
pub fn absorb_mp12_ternary_poly_6rows(
    perm: &p3_koala_bear::Poseidon2KoalaBear<16>,
    state: &mut [KoalaBear; P2_WIDTH],
    signed_trits: &[i8; 256],
) -> Result<(), String> {
    for &v in signed_trits.iter() {
        if !(-1..=1).contains(&v) {
            return Err(format!("NON_TERNARY_MP12_COEFF: {v}"));
        }
    }
    for s in 0..6usize {
        let mut row48 = [0u32; 48];
        let count = if s < 5 { 48 } else { 16 };
        let base = s * 48;
        for j in 0..count {
            row48[j] = (signed_trits[base + j] + 1) as u32;
        }
        for m in 0..P2_RATE {
            let packed = row48[6 * m]
                + 3 * row48[6 * m + 1]
                + 9 * row48[6 * m + 2]
                + 27 * row48[6 * m + 3]
                + 81 * row48[6 * m + 4]
                + 243 * row48[6 * m + 5];
            state[m] += KoalaBear::new(packed);
        }
        perm.permute_mut(state);
    }
    Ok(())
}

/// Computes a replica's Module-MP12 zero-kernel epoch MLWE pad commitment `C_pad_i^(e)`
/// over `31` ternary polynomials `(s_pad[0..7], e_pad[0..24])`.
pub fn compute_mp12_ternary_pad_commitment(
    epoch: u64,
    node_id: u32,
    pad_polys: &[[i8; 256]; VETKD_MP12_PAD_POLYS],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 {
        return Err("INVALID_MP12_PAD_NODE_ID".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_TRAP_COM,
        (VETKD_MP12_PAD_POLYS * 256) as u32,
        epoch,
        2,
        node_id,
    )?;
    let perm = default_koalabear_poseidon2_16();
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&hdr);
    perm.permute_mut(&mut state);
    for poly in pad_polys {
        absorb_mp12_ternary_poly_6rows(&perm, &mut state, poly)?;
    }
    let salt_limbs = salt_bytes_to_u16_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);
    let out: [KoalaBear; 8] = state[..8].try_into().unwrap();
    Ok(digest_to_bytes(&out))
}

/// Computes a replica's Module-MP12 extraction session commitment `C_aux0_i` over
/// `72` ternary polynomials `(r_i[0..7], e_U[0..7], e_V[0..58])` and `10` 15-bit polynomials `y_0_limbs[0..10]`.
pub fn compute_mp12_extract_aux0_commitment(
    epoch: u64,
    session_id: u64,
    node_id: u32,
    lwe_trit_polys: &[[i8; 256]; VETKD_MP12_LWE_TRIT_POLYS],
    y0_limb_polys: &[[u16; 256]; VETKD_MP12_Y0_LIMB_POLYS],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 {
        return Err("INVALID_MP12_AUX0_NODE_ID".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_EXTRACT_AUX_COM,
        ((VETKD_MP12_LWE_TRIT_POLYS + VETKD_MP12_Y0_LIMB_POLYS) * 256) as u32,
        epoch,
        session_id,
        node_id,
    )?;
    let perm = default_koalabear_poseidon2_16();
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    state[..P2_RATE].copy_from_slice(&hdr);
    perm.permute_mut(&mut state);
    for poly in lwe_trit_polys {
        absorb_mp12_ternary_poly_6rows(&perm, &mut state, poly)?;
    }
    for poly in y0_limb_polys {
        for &limb in poly.iter() {
            if limb >= 32_768 {
                return Err(format!("NON_15BIT_MP12_Y0_LIMB: {limb}"));
            }
        }
        for chunk16 in poly.chunks_exact(16) {
            for m in 0..P2_RATE {
                let packed = (chunk16[2 * m] as u32) + ((chunk16[2 * m + 1] as u32) << 15);
                state[m] += KoalaBear::new(packed);
            }
            perm.permute_mut(&mut state);
        }
    }
    let salt_limbs = salt_bytes_to_u16_limbs(salt);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[m];
    }
    perm.permute_mut(&mut state);
    for m in 0..P2_RATE {
        state[m] += salt_limbs[P2_RATE + m];
    }
    perm.permute_mut(&mut state);
    let out: [KoalaBear; 8] = state[..8].try_into().unwrap();
    Ok(digest_to_bytes(&out))
}

/// Computes a replica's Module-MP12 combined `F_{Q^5}` wraparound quotient commitment `C_quot_i` (`5 * 256 = 1,280` coeffs).
pub fn compute_mp12_quotient_commitment(
    epoch: u64,
    session_id: u64,
    node_id: u32,
    quot_coeffs: &[u32],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    if node_id == 0 || quot_coeffs.len() != VETKD_MP12_QUOT_POLYS * 256 {
        return Err("INVALID_MP12_QUOT_COMMIT_INPUT".into());
    }
    let hdr = encode_mp12_header_8(
        DOMAIN_MP12_EXTRACT_AUX_COM,
        quot_coeffs.len() as u32,
        epoch,
        session_id ^ 0x5155_4F54_5F56_3300,
        node_id,
    )?;
    compute_mp12_direct_sponge_commitment(hdr, quot_coeffs, Q_MP12 as u32, salt)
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

/// Public block descriptor bound into the STARK statement compression chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementBlockMeta {
    pub header: [KoalaBear; 8],
    pub commitment: [KoalaBear; 8],
    pub weight: [KoalaBear; 6],
}

/// Evaluates one 2-to-1 `Poseidon2KoalaBear<16>` compression `Perm16([chain[0..8], msg[0..8]])[0..8]`.
#[inline]
pub fn compress_koala16(chain: [KoalaBear; 8], msg: [KoalaBear; 8]) -> [KoalaBear; 8] {
    let perm = default_koalabear_poseidon2_16();
    let mut state = [KoalaBear::ZERO; 16];
    state[0..8].copy_from_slice(&chain);
    state[8..16].copy_from_slice(&msg);
    perm.permute_mut(&mut state);
    state[0..8].try_into().unwrap()
}

/// Computes the exact width-16 `Poseidon2KoalaBear<16>` statement digest over an ordered list of
/// public blocks, matching the 3 in-circuit compressions per block in `MlDsaKoalaAir`:
/// 1. `chain = Perm16([chain, header])[0..8]`
/// 2. `chain = Perm16([chain, commitment])[0..8]`
/// 3. `chain = Perm16([chain, [weight[0..6], 0, 0]])[0..8]`
pub fn compute_statement_digest(blocks: &[StatementBlockMeta]) -> [KoalaBear; 8] {
    let mut chain = [KoalaBear::ZERO; 8];
    for blk in blocks {
        chain = compress_koala16(chain, blk.header);
        chain = compress_koala16(chain, blk.commitment);
        let w_msg = [
            blk.weight[0],
            blk.weight[1],
            blk.weight[2],
            blk.weight[3],
            blk.weight[4],
            blk.weight[5],
            KoalaBear::ZERO,
            KoalaBear::ZERO,
        ];
        chain = compress_koala16(chain, w_msg);
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_roundtrip_and_non_canonical_rejection() {
        let d = [
            KoalaBear::new(1),
            KoalaBear::new(42),
            KoalaBear::new(KoalaBear::ORDER_U32 - 1),
            KoalaBear::new(0x1234_5678),
            KoalaBear::ZERO,
            KoalaBear::new(7),
            KoalaBear::new(999_999),
            KoalaBear::new(0x7e00_0000),
        ];
        let b = digest_to_bytes(&d);
        assert_eq!(bytes_to_digest(&b).unwrap(), d);

        let mut bad = b;
        bad[0..4].copy_from_slice(&KoalaBear::ORDER_U32.to_le_bytes());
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

    #[test]
    fn header_encodings_preserve_high_64bit_nibbles_and_symmetric_node_bounds() {
        let coeffs = vec![3u64; MLDSA_COEFFS];
        let salt = [0x42u8; 32];
        // Node IDs up to MAX_HEADER_NODE_ID (65_535, > 16_384) succeed symmetrically for sender & receiver:
        let s_hi =
            compute_share_commitment(2, ShareProfile::MlDsa65, 1, 50_000, &coeffs, &salt).unwrap();
        let s_hi2 =
            compute_share_commitment(2, ShareProfile::MlDsa65, 1, 50_000 ^ (1 << 14), &coeffs, &salt)
                .unwrap();
        assert_ne!(s_hi, s_hi2);
        let sub_hi = compute_subshare_commitment(
            2,
            ShareProfile::MlDsa65,
            1,
            50_000,
            60_000,
            &coeffs,
            &salt,
        )
        .unwrap();
        assert_ne!(s_hi, sub_hi);
        assert!(
            compute_share_commitment(2, ShareProfile::MlDsa65, 1, 0, &coeffs, &salt).is_err()
        );
        assert!(compute_share_commitment(
            2,
            ShareProfile::MlDsa65,
            1,
            MAX_HEADER_NODE_ID + 1,
            &coeffs,
            &salt
        )
        .is_err());

        // MP12 header preserves top 4 bits (bits 60..63) of both `epoch` and `slot_id` (`Z05`):
        let mp12_coeffs = vec![11u32; VETKD_MP12_QUOT_POLYS * 256];
        let e_lo = 0x0123_4567_89AB_CDEFu64;
        let e_hi = e_lo ^ (0x9u64 << 60);
        let q1 = compute_mp12_quotient_commitment(e_lo, 7, 100_000, &mp12_coeffs, &salt).unwrap();
        let q2 = compute_mp12_quotient_commitment(e_hi, 7, 100_000, &mp12_coeffs, &salt).unwrap();
        let q3 = compute_mp12_quotient_commitment(
            e_lo,
            7 ^ (0x3u64 << 60),
            100_000,
            &mp12_coeffs,
            &salt,
        )
        .unwrap();
        assert_ne!(q1, q2, "top 4 bits of epoch must affect MP12 commitment");
        assert_ne!(q1, q3, "top 4 bits of slot_id must affect MP12 commitment");
        assert!(encode_mp12_header_8(1 << 28, 8, 1, 1, 1).is_err());
        assert!(encode_mp12_header_8(1, 1 << 20, 1, 1, 1).is_err());
        assert!(encode_mp12_header_8(1, 8, 1, 1, 0).is_err());
    }
}
