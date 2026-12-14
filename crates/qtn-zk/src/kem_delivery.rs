//! FIPS 203 `ML-KEM-768` deterministic encrypted sub-share delivery and on-chain dispute
//! replay (`RFC-001` §2.2).
//!
//! Each dealer encrypts receiver `j`'s sub-share `(g_i(j), rho_{i,j})` deterministically from a
//! fresh 32-byte seed `m_{i,j}` using FIPS 203 Algorithm 17 (`ML-KEM-768.Encaps_internal`) and
//! `ChaCha20-Poly1305` AEAD with strict domain-bound AAD:
//!
//! ```text
//! (ssk, c_kem) = ML-KEM-768.Encaps_internal(ek_j, m_{i,j})
//! aead_key     = SHA3-256("QTN-RESHARE-AEAD-KEY-V1|" || ssk || c_kem)
//! aad          = "QTN-RESHARE-SUBSHARE-AAD-V2|" || rotation_id || key_slot || target_epoch || dealer_id || receiver_id || D_{i,j}
//! c_sym        = ChaCha20Poly1305(aead_key, nonce=0, aad, pack(g_i(j)) || rho_{i,j})
//! ct_{i->j}    = c_kem (1,088 B) || c_sym
//! ```
//!
//! On a Phase 2 complaint, dealer `i` reveals `(m_{i,j}, ct_{i->j})`; every L1 validator
//! deterministically replays encapsulation, ciphertext equality, AEAD decryption, canonical
//! coefficient bounds (`< Q`), and Poseidon2 commitment equality `== D_{i,j}` to slash either
//! the cheating dealer or the false complainant with zero ambiguity.

use crate::poseidon::{
    compute_subshare_commitment, ShareProfile, MLDSA_COEFFS, Q_MLDSA, Q_VETKD, VETKD_COEFFS,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

/// Exact byte length of a FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
pub const ML_KEM_768_EK_BYTES: usize = ml_kem_768::EK_LEN;
/// Exact byte length of a FIPS 203 `ML-KEM-768` decapsulation key (`2,400 B`).
pub const ML_KEM_768_DK_BYTES: usize = ml_kem_768::DK_LEN;
/// Exact byte length of a FIPS 203 `ML-KEM-768` ciphertext (`1,088 B`).
pub const ML_KEM_768_CT_BYTES: usize = ml_kem_768::CT_LEN;
/// `ChaCha20-Poly1305` authentication tag overhead (`16 B`).
pub const AEAD_TAG_BYTES: usize = 16;
/// Packed `ML-DSA-65` sub-share byte length (`1,280 * 23 / 8 = 3,680 B`).
pub const MLDSA_PACKED_SHARE_BYTES: usize = MLDSA_COEFFS * 23 / 8;
/// Packed `PQ-vetKD` sub-share byte length (`5,120 * 52 / 8 = 33,280 B`).
pub const VETKD_PACKED_SHARE_BYTES: usize = VETKD_COEFFS * 52 / 8;

/// Generates a deterministic FIPS 203 `ML-KEM-768` keypair `(ek_bytes, dk_bytes)` from `(d, z)`.
pub fn ml_kem_768_keygen_from_seed(
    d: [u8; 32],
    z: [u8; 32],
) -> ([u8; ML_KEM_768_EK_BYTES], [u8; ML_KEM_768_DK_BYTES]) {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
    (ek.into_bytes(), dk.into_bytes())
}

/// Generates a fresh OS-random FIPS 203 `ML-KEM-768` keypair `(ek_bytes, dk_bytes)`.
pub fn ml_kem_768_keygen() -> Result<([u8; ML_KEM_768_EK_BYTES], [u8; ML_KEM_768_DK_BYTES]), String>
{
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|e| format!("ML_KEM_KEYGEN_FAILED: {e}"))?;
    Ok((ek.into_bytes(), dk.into_bytes()))
}

/// Validates a serialized FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`, canonical mod 3329).
pub fn validate_ml_kem_768_ek(ek_bytes: &[u8]) -> Result<(), String> {
    let arr: [u8; ML_KEM_768_EK_BYTES] = ek_bytes.try_into().map_err(|_| {
        format!(
            "INVALID_ML_KEM_768_EK: expected {} bytes, got {}",
            ML_KEM_768_EK_BYTES,
            ek_bytes.len()
        )
    })?;
    ml_kem_768::EncapsKey::try_from_bytes(arr)
        .map(|_| ())
        .map_err(|e| format!("INVALID_ML_KEM_768_EK: {e}"))
}

/// Bit-packs `1,280` canonical 23-bit `ML-DSA-65` coefficients + 32-byte salt into `3,712 B`.
pub fn pack_mldsa_plaintext(coeffs: &[u64], salt: &[u8; 32]) -> Result<Vec<u8>, String> {
    if coeffs.len() != MLDSA_COEFFS {
        return Err(format!(
            "INVALID_MLDSA_COEFF_LEN: expected {}, got {}",
            MLDSA_COEFFS,
            coeffs.len()
        ));
    }
    let mut out = Vec::with_capacity(MLDSA_PACKED_SHARE_BYTES + 32);
    for chunk in coeffs.chunks_exact(8) {
        for &c in chunk {
            if c >= Q_MLDSA {
                return Err(format!("NON_CANONICAL_MLDSA_COEFF: {c} >= {Q_MLDSA}"));
            }
        }
        // Pack 8 x 23 bits = 184 bits = 23 bytes little-endian.
        let mut bit_buf = 0u128;
        let mut bits = 0u32;
        for &c in chunk {
            bit_buf |= (c as u128) << bits;
            bits += 23;
            while bits >= 8 {
                out.push((bit_buf & 0xFF) as u8);
                bit_buf >>= 8;
                bits -= 8;
            }
        }
        debug_assert_eq!(bits, 0);
    }
    out.extend_from_slice(salt);
    debug_assert_eq!(out.len(), MLDSA_PACKED_SHARE_BYTES + 32);
    Ok(out)
}

/// Unpacks `3,712 B` into `1,280` strictly canonical `< Q_MLDSA` coefficients and a 32-byte salt.
pub fn unpack_mldsa_plaintext(bytes: &[u8]) -> Result<(Vec<u64>, [u8; 32]), String> {
    if bytes.len() != MLDSA_PACKED_SHARE_BYTES + 32 {
        return Err(format!(
            "INVALID_MLDSA_PLAINTEXT_LEN: expected {}, got {}",
            MLDSA_PACKED_SHARE_BYTES + 32,
            bytes.len()
        ));
    }
    let mut coeffs = Vec::with_capacity(MLDSA_COEFFS);
    let mask = (1u128 << 23) - 1;
    for chunk in bytes[..MLDSA_PACKED_SHARE_BYTES].chunks_exact(23) {
        let mut bit_buf = 0u128;
        let mut bits = 0u32;
        let mut produced = 0usize;
        for &b in chunk {
            bit_buf |= (b as u128) << bits;
            bits += 8;
            while bits >= 23 && produced < 8 {
                let c = (bit_buf & mask) as u64;
                if c >= Q_MLDSA {
                    return Err(format!("NON_CANONICAL_MLDSA_COEFF: {c} >= {Q_MLDSA}"));
                }
                coeffs.push(c);
                bit_buf >>= 23;
                bits -= 23;
                produced += 1;
            }
        }
        debug_assert_eq!(produced, 8);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[MLDSA_PACKED_SHARE_BYTES..]);
    Ok((coeffs, salt))
}

/// Bit-packs `5,120` canonical 52-bit `PQ-vetKD` coefficients + 32-byte salt into `33,312 B`.
pub fn pack_vetkd_plaintext(coeffs: &[u64], salt: &[u8; 32]) -> Result<Vec<u8>, String> {
    if coeffs.len() != VETKD_COEFFS {
        return Err(format!(
            "INVALID_VETKD_COEFF_LEN: expected {}, got {}",
            VETKD_COEFFS,
            coeffs.len()
        ));
    }
    let mut out = Vec::with_capacity(VETKD_PACKED_SHARE_BYTES + 32);
    for pair in coeffs.chunks_exact(2) {
        let c0 = pair[0];
        let c1 = pair[1];
        if c0 >= Q_VETKD || c1 >= Q_VETKD {
            return Err("NON_CANONICAL_VETKD_COEFF".into());
        }
        // Pack 2 x 52 bits = 104 bits = 13 bytes little-endian.
        let v = (c0 as u128) | ((c1 as u128) << 52);
        let le = v.to_le_bytes();
        out.extend_from_slice(&le[..13]);
    }
    out.extend_from_slice(salt);
    debug_assert_eq!(out.len(), VETKD_PACKED_SHARE_BYTES + 32);
    Ok(out)
}

/// Unpacks `33,312 B` into `5,120` strictly canonical `< Q_VETKD` coefficients and a 32-byte salt.
pub fn unpack_vetkd_plaintext(bytes: &[u8]) -> Result<(Vec<u64>, [u8; 32]), String> {
    if bytes.len() != VETKD_PACKED_SHARE_BYTES + 32 {
        return Err(format!(
            "INVALID_VETKD_PLAINTEXT_LEN: expected {}, got {}",
            VETKD_PACKED_SHARE_BYTES + 32,
            bytes.len()
        ));
    }
    let mut coeffs = Vec::with_capacity(VETKD_COEFFS);
    let mask = (1u128 << 52) - 1;
    for chunk in bytes[..VETKD_PACKED_SHARE_BYTES].chunks_exact(13) {
        let mut le = [0u8; 16];
        le[..13].copy_from_slice(chunk);
        let v = u128::from_le_bytes(le);
        let c0 = (v & mask) as u64;
        let c1 = ((v >> 52) & mask) as u64;
        if c0 >= Q_VETKD || c1 >= Q_VETKD {
            return Err("NON_CANONICAL_VETKD_COEFF".into());
        }
        coeffs.push(c0);
        coeffs.push(c1);
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&bytes[VETKD_PACKED_SHARE_BYTES..]);
    Ok((coeffs, salt))
}

pub fn expected_ciphertext_len(profile: ShareProfile) -> usize {
    let pt_len = match profile {
        ShareProfile::MlDsa65 => MLDSA_PACKED_SHARE_BYTES + 32,
        ShareProfile::VetKd => VETKD_PACKED_SHARE_BYTES + 32,
    };
    ML_KEM_768_CT_BYTES + pt_len + AEAD_TAG_BYTES
}

fn derive_aead_key(ssk: &[u8; 32], kem_ct: &[u8; ML_KEM_768_CT_BYTES]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-RESHARE-AEAD-KEY-V1|");
    h.update(ssk);
    h.update(kem_ct);
    h.finalize().into()
}

fn build_subshare_aad(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    subshare_commitment: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(28 + 1 + 8 + 4 + 4 + 32);
    aad.extend_from_slice(b"QTN-RESHARE-SUBSHARE-AAD-V2|");
    aad.extend_from_slice(rotation_id);
    aad.push(key_slot_tag);
    aad.extend_from_slice(&target_epoch.to_be_bytes());
    aad.extend_from_slice(&dealer_id.to_be_bytes());
    aad.extend_from_slice(&receiver_id.to_be_bytes());
    aad.extend_from_slice(subshare_commitment);
    aad
}

/// Deterministically encrypts sub-share `(coeffs, salt)` to `receiver_kem_ek` using
/// FIPS 203 `ML-KEM-768.Encaps_internal(ek_j, kem_seed_m)` + `ChaCha20-Poly1305`.
///
/// Returns `(ciphertext_bytes, ciphertext_sha3_digest)`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_subshare_deterministic(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    subshare_commitment: &[u8; 32],
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    coeffs: &[u64],
    salt: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let ek_arr: [u8; ML_KEM_768_EK_BYTES] = receiver_kem_ek
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_EK: wrong byte length")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_EK: {e}"))?;

    let mut plaintext = match profile {
        ShareProfile::MlDsa65 => pack_mldsa_plaintext(coeffs, salt)?,
        ShareProfile::VetKd => pack_vetkd_plaintext(coeffs, salt)?,
    };

    let (ssk, kem_ct) = ek.encaps_from_seed(kem_seed_m);
    let mut ssk_bytes = ssk.into_bytes();
    let kem_ct_bytes = kem_ct.into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &kem_ct_bytes);
    ssk_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let c_sym = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| "AEAD_ENCRYPT_FAILED".to_string())?;
    plaintext.zeroize();

    let mut ct_bytes = Vec::with_capacity(ML_KEM_768_CT_BYTES + c_sym.len());
    ct_bytes.extend_from_slice(&kem_ct_bytes);
    ct_bytes.extend_from_slice(&c_sym);
    let digest: [u8; 32] = Sha3_256::digest(&ct_bytes).into();
    Ok((ct_bytes, digest))
}

/// Receiver-side decryption and commitment verification of `ct_{i->j}` using `receiver_kem_dk`.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_and_verify_subshare(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_dk: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<(Vec<u64>, [u8; 32]), String> {
    if ciphertext_bytes.len() != expected_ciphertext_len(profile) {
        return Err("SUBSHARE_CT_LENGTH_MISMATCH".into());
    }
    let actual_digest: [u8; 32] = Sha3_256::digest(ciphertext_bytes).into();
    if actual_digest != *committed_ciphertext_digest {
        return Err("SUBSHARE_CT_DIGEST_MISMATCH".into());
    }
    let mut dk_arr: [u8; ML_KEM_768_DK_BYTES] = receiver_kem_dk
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_DK: wrong byte length")?;
    let dk_res = ml_kem_768::DecapsKey::try_from_bytes(dk_arr);
    dk_arr.zeroize();
    let dk = dk_res.map_err(|e| format!("INVALID_ML_KEM_768_DK: {e}"))?;

    let kem_ct_arr: [u8; ML_KEM_768_CT_BYTES] = ciphertext_bytes[..ML_KEM_768_CT_BYTES]
        .try_into()
        .unwrap();
    let kem_ct = ml_kem_768::CipherText::try_from_bytes(kem_ct_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_CT: {e}"))?;
    let mut ssk_bytes = dk
        .try_decaps(&kem_ct)
        .map_err(|e| format!("ML_KEM_DECAPS_FAILED: {e}"))?
        .into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &kem_ct_arr);
    ssk_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext_bytes[ML_KEM_768_CT_BYTES..],
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| "SUBSHARE_AEAD_DECRYPT_FAILED".to_string())?;

    let unpacked = match profile {
        ShareProfile::MlDsa65 => unpack_mldsa_plaintext(&plaintext),
        ShareProfile::VetKd => unpack_vetkd_plaintext(&plaintext),
    };
    plaintext.zeroize();
    let (mut coeffs, mut salt) = unpacked?;

    let actual_d = compute_subshare_commitment(
        key_slot_tag,
        profile,
        target_epoch,
        dealer_id,
        receiver_id,
        &coeffs,
        &salt,
    )?;
    if actual_d != *committed_subshare_commitment {
        coeffs.zeroize();
        salt.zeroize();
        return Err("SUBSHARE_COMMITMENT_MISMATCH".into());
    }
    Ok((coeffs, salt))
}

/// Deterministic on-chain dispute replay for `RespondReshareComplaint`.
///
/// Replays `ML-KEM-768.Encaps_internal(receiver_kem_ek, kem_seed_m)`, checks:
/// 1. `ciphertext_bytes.len() == expected_ciphertext_len(profile)`
/// 2. `SHA3-256(ciphertext_bytes) == committed_ciphertext_digest`
/// 3. `ciphertext_bytes[..1088] == expected_kem_ct`
/// 4. `ChaCha20Poly1305` decryption under `derive_aead_key(ssk, expected_kem_ct)` succeeds
/// 5. Plaintext unpacks strictly canonical coefficients `< Q`
/// 6. `Poseidon2(subshare_header, coeffs, salt) == committed_subshare_commitment`
///
/// Returns `Ok(true)` iff ALL six checks pass (proving the dealer's ciphertext was valid ->
/// false complaint -> slash receiver), or `Ok(false)` if ANY check fails (proving dealer fraud
/// -> slash dealer). Returns `Err` only if on-chain `receiver_kem_ek` itself is malformed.
#[allow(clippy::too_many_arguments)]
pub fn replay_subshare_complaint(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    profile: ShareProfile,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    ciphertext_bytes: &[u8],
) -> Result<bool, String> {
    let ek_arr: [u8; ML_KEM_768_EK_BYTES] = receiver_kem_ek
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_EK: wrong byte length")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_EK: {e}"))?;

    if ciphertext_bytes.len() != expected_ciphertext_len(profile) {
        return Ok(false);
    }
    let actual_digest: [u8; 32] = Sha3_256::digest(ciphertext_bytes).into();
    if actual_digest != *committed_ciphertext_digest {
        return Ok(false);
    }

    let (ssk, expected_kem_ct) = ek.encaps_from_seed(kem_seed_m);
    let expected_kem_ct_bytes = expected_kem_ct.into_bytes();
    if ciphertext_bytes[..ML_KEM_768_CT_BYTES] != expected_kem_ct_bytes {
        return Ok(false);
    }

    let mut ssk_bytes = ssk.into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &expected_kem_ct_bytes);
    ssk_bytes.zeroize();
    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let Ok(mut plaintext) = cipher.decrypt(
        &nonce,
        Payload {
            msg: &ciphertext_bytes[ML_KEM_768_CT_BYTES..],
            aad: aad.as_slice(),
        },
    ) else {
        return Ok(false);
    };

    let unpacked = match profile {
        ShareProfile::MlDsa65 => unpack_mldsa_plaintext(&plaintext),
        ShareProfile::VetKd => unpack_vetkd_plaintext(&plaintext),
    };
    plaintext.zeroize();
    let Ok((mut coeffs, mut salt)) = unpacked else {
        return Ok(false);
    };

    let actual_d_res = compute_subshare_commitment(
        key_slot_tag,
        profile,
        target_epoch,
        dealer_id,
        receiver_id,
        &coeffs,
        &salt,
    );
    coeffs.zeroize();
    salt.zeroize();
    let Ok(actual_d) = actual_d_res else {
        return Ok(false);
    };

    Ok(actual_d == *committed_subshare_commitment)
}

/// Deterministically encrypts an arbitrary binary sub-share payload (such as a V3 Module-MP12
/// `512`-polynomial trapdoor sub-share + 32-byte salt) to `receiver_kem_ek` using FIPS 203
/// `ML-KEM-768.Encaps_internal(ek_j, kem_seed_m)` + `ChaCha20-Poly1305` bound to `subshare_commitment`.
///
/// Returns `(ciphertext_bytes, ciphertext_sha3_digest)`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_arbitrary_payload_deterministic(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    subshare_commitment: &[u8; 32],
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    plaintext_payload: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let ek_arr: [u8; ML_KEM_768_EK_BYTES] = receiver_kem_ek
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_EK: wrong byte length")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_EK: {e}"))?;

    let (ssk, kem_ct) = ek.encaps_from_seed(kem_seed_m);
    let mut ssk_bytes = ssk.into_bytes();
    let kem_ct_bytes = kem_ct.into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &kem_ct_bytes);
    ssk_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let c_sym = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_payload,
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| "AEAD_ENCRYPT_FAILED".to_string())?;

    let mut ct_bytes = Vec::with_capacity(ML_KEM_768_CT_BYTES + c_sym.len());
    ct_bytes.extend_from_slice(&kem_ct_bytes);
    ct_bytes.extend_from_slice(&c_sym);
    let digest: [u8; 32] = Sha3_256::digest(&ct_bytes).into();
    Ok((ct_bytes, digest))
}

/// Receiver-side decryption of an arbitrary-length sub-share payload encrypted with
/// [`encrypt_arbitrary_payload_deterministic`]. Caller verifies the opened commitment.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_arbitrary_payload(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    expected_plaintext_len: usize,
    receiver_kem_dk: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let expected_ct_len = ML_KEM_768_CT_BYTES + expected_plaintext_len + AEAD_TAG_BYTES;
    if ciphertext_bytes.len() != expected_ct_len {
        return Err("SUBSHARE_CT_LENGTH_MISMATCH".into());
    }
    let actual_digest: [u8; 32] = Sha3_256::digest(ciphertext_bytes).into();
    if actual_digest != *committed_ciphertext_digest {
        return Err("SUBSHARE_CT_DIGEST_MISMATCH".into());
    }
    let mut dk_arr: [u8; ML_KEM_768_DK_BYTES] = receiver_kem_dk
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_DK: wrong byte length")?;
    let dk_res = ml_kem_768::DecapsKey::try_from_bytes(dk_arr);
    dk_arr.zeroize();
    let dk = dk_res.map_err(|e| format!("INVALID_ML_KEM_768_DK: {e}"))?;

    let kem_ct_arr: [u8; ML_KEM_768_CT_BYTES] = ciphertext_bytes[..ML_KEM_768_CT_BYTES]
        .try_into()
        .unwrap();
    let kem_ct = ml_kem_768::CipherText::try_from_bytes(kem_ct_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_CT: {e}"))?;
    let mut ssk_bytes = dk
        .try_decaps(&kem_ct)
        .map_err(|e| format!("ML_KEM_DECAPS_FAILED: {e}"))?
        .into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &kem_ct_arr);
    ssk_bytes.zeroize();

    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext_bytes[ML_KEM_768_CT_BYTES..],
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| "SUBSHARE_AEAD_DECRYPT_FAILED".to_string())?;
    Ok(zeroize::Zeroizing::new(plaintext))
}

/// Deterministic on-chain complaint replay for arbitrary-payload sub-share ciphertexts:
/// verifies `receiver_kem_ek`, `ciphertext_bytes` length & SHA3-256 digest, re-encapsulated
/// `ML-KEM-768` header equality, and `ChaCha20-Poly1305` decryption, returning `Ok(Some(plaintext))`
/// if decryption succeeds or `Ok(None)` if the dealer's ciphertext/seed is fraudulent.
#[allow(clippy::too_many_arguments)]
pub fn replay_arbitrary_payload_complaint(
    rotation_id: &[u8; 32],
    key_slot_tag: u8,
    target_epoch: u64,
    dealer_id: u32,
    receiver_id: u32,
    committed_subshare_commitment: &[u8; 32],
    committed_ciphertext_digest: &[u8; 32],
    expected_plaintext_len: usize,
    receiver_kem_ek: &[u8],
    kem_seed_m: &[u8; 32],
    ciphertext_bytes: &[u8],
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let ek_arr: [u8; ML_KEM_768_EK_BYTES] = receiver_kem_ek
        .try_into()
        .map_err(|_| "INVALID_ML_KEM_768_EK: wrong byte length")?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| format!("INVALID_ML_KEM_768_EK: {e}"))?;

    let expected_ct_len = ML_KEM_768_CT_BYTES + expected_plaintext_len + AEAD_TAG_BYTES;
    if ciphertext_bytes.len() != expected_ct_len {
        return Ok(None);
    }
    let actual_digest: [u8; 32] = Sha3_256::digest(ciphertext_bytes).into();
    if actual_digest != *committed_ciphertext_digest {
        return Ok(None);
    }
    let (ssk, expected_kem_ct) = ek.encaps_from_seed(kem_seed_m);
    let expected_kem_ct_bytes = expected_kem_ct.into_bytes();
    if ciphertext_bytes[..ML_KEM_768_CT_BYTES] != expected_kem_ct_bytes {
        return Ok(None);
    }
    let mut ssk_bytes = ssk.into_bytes();
    let mut aead_key = derive_aead_key(&ssk_bytes, &expected_kem_ct_bytes);
    ssk_bytes.zeroize();
    let cipher = ChaCha20Poly1305::new(&Key::from(aead_key));
    aead_key.zeroize();

    let aad = build_subshare_aad(
        rotation_id,
        key_slot_tag,
        target_epoch,
        dealer_id,
        receiver_id,
        committed_subshare_commitment,
    );
    let nonce = Nonce::from([0u8; 12]);
    let Ok(plaintext) = cipher.decrypt(
        &nonce,
        Payload {
            msg: &ciphertext_bytes[ML_KEM_768_CT_BYTES..],
            aad: aad.as_slice(),
        },
    ) else {
        return Ok(None);
    };
    Ok(Some(zeroize::Zeroizing::new(plaintext)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_delivery_and_dispute_replay_mldsa_and_vetkd() {
        let (ek, dk) = ml_kem_768_keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
        assert!(validate_ml_kem_768_ek(&ek).is_ok());

        for (slot, profile, modulus) in [
            (2u8, ShareProfile::MlDsa65, Q_MLDSA),
            (3u8, ShareProfile::VetKd, Q_VETKD),
        ] {
            let coeffs: Vec<u64> = (0..profile.num_coeffs())
                .map(|i| ((i as u64).wrapping_mul(1_000_003).wrapping_add(17)) % modulus)
                .collect();
            let salt = [0x5Au8; 32];
            let d = compute_subshare_commitment(slot, profile, 2, 1, 3, &coeffs, &salt).unwrap();
            let m = [0x77u8; 32];

            let (ct, ct_digest) = encrypt_subshare_deterministic(
                &[4; 32], slot, profile, 2, 1, 3, &d, &ek, &m, &coeffs, &salt,
            )
            .unwrap();
            assert_eq!(ct.len(), expected_ciphertext_len(profile));

            assert!(decrypt_and_verify_subshare(
                &[5; 32], slot, profile, 2, 1, 3, &d, &ct_digest, &dk, &ct
            )
            .is_err());
            // Receiver decrypts and verifies exact commitment.
            let (dec_coeffs, dec_salt) = decrypt_and_verify_subshare(
                &[4; 32], slot, profile, 2, 1, 3, &d, &ct_digest, &dk, &ct,
            )
            .unwrap();
            assert_eq!(dec_coeffs, coeffs);
            assert_eq!(dec_salt, salt);

            // False complaint: on-chain replay returns Ok(true) -> slash receiver.
            assert!(replay_subshare_complaint(
                &[4; 32], slot, profile, 2, 1, 3, &d, &ct_digest, &ek, &m, &ct
            )
            .unwrap());

            // Dealer fraud 1: wrong seed m -> Ok(false) -> slash dealer.
            let mut bad_m = m;
            bad_m[0] ^= 1;
            assert!(!replay_subshare_complaint(
                &[4; 32], slot, profile, 2, 1, 3, &d, &ct_digest, &ek, &bad_m, &ct
            )
            .unwrap());

            // Dealer fraud 2: ciphertext encrypts wrong sub-share that does not open `d` -> Ok(false).
            let mut wrong_coeffs = coeffs.clone();
            wrong_coeffs[0] = (wrong_coeffs[0] + 1) % modulus;
            let (bad_ct, bad_ct_digest) = encrypt_subshare_deterministic(
                &[4; 32],
                slot,
                profile,
                2,
                1,
                3,
                &d,
                &ek,
                &m,
                &wrong_coeffs,
                &salt,
            )
            .unwrap();
            assert!(!replay_subshare_complaint(
                &[4; 32],
                slot,
                profile,
                2,
                1,
                3,
                &d,
                &bad_ct_digest,
                &ek,
                &m,
                &bad_ct,
            )
            .unwrap());

            // Dealer fraud 3: tampered ciphertext byte -> Ok(false).
            let mut tampered = ct.clone();
            tampered[ML_KEM_768_CT_BYTES] ^= 0xFF;
            let tampered_digest: [u8; 32] = Sha3_256::digest(&tampered).into();
            assert!(!replay_subshare_complaint(
                &[4; 32],
                slot,
                profile,
                2,
                1,
                3,
                &d,
                &tampered_digest,
                &ek,
                &m,
                &tampered,
            )
            .unwrap());
        }
    }
}
