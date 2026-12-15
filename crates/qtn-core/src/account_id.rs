//! Unified 16-byte `AccountId` specification (`v0.5.0`).
//!
//! Provides a single strongly-typed account identifier shared across L1 PoS-BFT state,
//! Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, `PQ-vetKD`, certificate ownership,
//! delegations, CLI keyfiles, and system pools.
//!
//! ## Three Canonical Bijective Representations
//! 1. Raw big-endian bytes: `[u8; 16]` (128-bit; CBOR wire encoding is `bstr(16)` = 17 bytes).
//! 2. Unsigned big-endian integer: `u128` (`u128::from_be_bytes` / `to_be_bytes`).
//! 3. Canonical RFC 4648 §5 Base64URL without padding: exactly `22` ASCII characters matching
//!    `^[A-Za-z0-9_-]{21}[AQgw]$` (the 4 trailing padding bits MUST be zero).
//!
//! ## System Reserved Range
//! Values `0..=u32::MAX` (`0x0000_0000..=0xFFFF_FFFF`) are permanently reserved for protocol
//! pools, built-in `sys::*` modules, governance, and testnet fixtures (`0x8000_0000..=u32::MAX`).
//! Because the high 96 bits (`12` bytes = `16 × 6` bits) are zero, every system reserved ID
//! starts with exactly `AAAAAAAAAAAAAAAA` (16 `'A'` characters) in Base64URL.
//!
//! ## Deterministic Derivation & Vanity Mining
//! `AccountId = SHA3-256("QTN-ACCOUNT-ID|" || alg_be32 || pk_len_be32 || canonical_pk || nonce_be128)[0..16]`.
//! Placing `nonce` at the tail ensures that `ES256` (33 B) and `ML-DSA-44/65/87` (1312/1952/2592 B)
//! all require **exactly 1 `Keccak-f[1600]` permutation per vanity attempt** via [`AccountIdDeriver`],
//! eliminating the 15× post-quantum penalty while supporting zero-private-key outsourced mining.

use crate::chain_kernel::CosePasskeyAlg;
use crate::ring::{os_seeded_rng, PK_BYTES};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use fips204::ml_dsa_65;
use fips204::traits::SerDes;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use rand::RngExt;
use rayon::prelude::*;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha3::{Digest, Sha3_256};
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

/// Raw width of a unified `AccountId` in bytes (128 bits).
pub const ACCOUNT_ID_BYTES: usize = 16;
/// Fixed ASCII length of the canonical unpadded Base64URL representation (`ceil(128 / 6)`).
pub const ACCOUNT_ID_B64URL_LEN: usize = 22;
/// Permanent domain separation tag for deterministic `AccountId` derivation.
pub const ACCOUNT_ID_DOMAIN: &[u8] = b"QTN-ACCOUNT-ID|";
/// Inclusive upper bound of the system reserved ID namespace (`0..=u32::MAX`).
pub const SYSTEM_RESERVED_MAX: u128 = u32::MAX as u128;
/// Start of the Devnet / local testnet / unit-test reserved sub-range (prohibited on mainnet).
pub const TESTNET_RESERVED_START: u32 = 0x8000_0000;
/// Base64URL 16-character prefix common to all system reserved IDs (high 96 bits = 0).
pub const SYSTEM_RESERVED_B64URL_PREFIX: &str = "AAAAAAAAAAAAAAAA";
/// Canonical compressed SEC1 length for NIST P-256 (`ES256`) public keys.
pub const ES256_COMPRESSED_SEC1_LEN: usize = 33;

/// Strongly-typed 16-byte unified QuantumTrust `AccountId`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(transparent)]
pub struct AccountId([u8; ACCOUNT_ID_BYTES]);

/// Explicit error type for `AccountId` decoding, derivation, and reservation checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountIdError {
    InvalidLength { expected: usize, got: usize },
    PaddingNotAllowed,
    InvalidCharacter,
    NonCanonicalTrailingBits { last_char: char },
    SystemReserved(u32),
    DerivationMismatch { expected: AccountId, actual: AccountId },
    InvalidPublicKey(String),
    NonCanonicalPublicKey(String),
}

impl fmt::Display for AccountIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, got } => {
                write!(f, "invalid AccountId length: expected {}, got {}", expected, got)
            }
            Self::PaddingNotAllowed => {
                write!(f, "AccountId base64url must not contain '=' padding")
            }
            Self::InvalidCharacter => {
                write!(f, "AccountId base64url contains invalid character (allowed: A-Z, a-z, 0-9, '-', '_')")
            }
            Self::NonCanonicalTrailingBits { last_char } => write!(
                f,
                "non-canonical trailing bits in AccountId: 22nd char '{}' must be one of A, Q, g, w",
                last_char
            ),
            Self::SystemReserved(id) => write!(
                f,
                "ACCOUNT_ID_SYSTEM_RESERVED: id {} ({:#010x}) is in reserved u32 range 0..=u32::MAX",
                id, id
            ),
            Self::DerivationMismatch { expected, actual } => write!(
                f,
                "ACCOUNT_ID_DERIVATION_MISMATCH: expected {}, derived {}",
                expected, actual
            ),
            Self::InvalidPublicKey(msg) => write!(f, "invalid public key: {}", msg),
            Self::NonCanonicalPublicKey(msg) => write!(f, "non-canonical public key: {}", msg),
        }
    }
}

impl std::error::Error for AccountIdError {}

impl AccountId {
    // -------------------------------------------------------------------------
    // System Reserved Constants (0 ..= u32::MAX)
    // -------------------------------------------------------------------------

    /// Zero / null / burn blackhole address (`AAAAAAAAAAAAAAAAAAAAAA`).
    pub const ZERO: Self = Self::from_system_u32(0);
    /// Minimum lexicographic `AccountId` (all zero bytes, useful for `BTreeMap` range bounds).
    pub const MIN: Self = Self([0x00; ACCOUNT_ID_BYTES]);
    /// 40% L2 threshold signer reward pool (`AAAAAAAAAAAAAAAAAAAAAQ`), distributed pro rata to
    /// L2 signers' bonds via `crate::rewards`.
    pub const SIGNER_POOL: Self = Self::from_system_u32(1);
    /// 15% MTC-CT archive & witness cosigner pool (`AAAAAAAAAAAAAAAAAAAAAg`).
    pub const ARCHIVE_POOL: Self = Self::from_system_u32(2);
    /// PKI misissuance insurance pool fed by 50% of slashing (`AAAAAAAAAAAAAAAAAAAAAw`).
    pub const INSURANCE_POOL: Self = Self::from_system_u32(3);
    /// Reserved protocol governance / foundation treasury (`AAAAAAAAAAAAAAAAAAAABA`).
    pub const TREASURY_POOL: Self = Self::from_system_u32(4);
    /// Default single-host devnet block proposer account (`AAAAAAAAAAAAAAAAAAAABQ`).
    pub const GATEWAY_PROPOSER: Self = Self::from_system_u32(5);
    /// 35% L1 validator / delegator reward pool (`AAAAAAAAAAAAAAAAAAAABg`), distributed pro rata to
    /// bonded + delegated stake via `crate::rewards`.
    pub const VALIDATOR_POOL: Self = Self::from_system_u32(6);

    /// Built-in system module pseudo-account identifiers (`0x0100..=0x0FFF`).
    pub const SYS_QTN: Self = Self::from_system_u32(0x0100);
    pub const SYS_PQ_VETKD: Self = Self::from_system_u32(0x0101);
    pub const SYS_MTC_CT: Self = Self::from_system_u32(0x0102);
    pub const SYS_DACME: Self = Self::from_system_u32(0x0103);
    pub const SYS_ICCSA: Self = Self::from_system_u32(0x0104);
    pub const SYS_GOVERNANCE: Self = Self::from_system_u32(0x0105);

    /// Inclusive maximum system reserved `AccountId` (`u32::MAX`, `AAAAAAAAAAAAAAAA_____w`).
    pub const SYSTEM_RESERVED_MAX_ID: Self = Self::from_system_u32(u32::MAX);
    /// First registrable user `AccountId` (`u32::MAX + 1`, `AAAAAAAAAAAAAAABAAAAAA`).
    pub const FIRST_USER_ID: Self = Self::from_u128(SYSTEM_RESERVED_MAX + 1);
    /// Maximum possible `AccountId` (`u128::MAX`, `_____________________w`).
    pub const MAX: Self = Self::from_u128(u128::MAX);

    // -------------------------------------------------------------------------
    // Representation 1: Raw big-endian bytes `[u8; 16]`
    // -------------------------------------------------------------------------

    #[inline]
    pub const fn from_bytes(bytes: [u8; ACCOUNT_ID_BYTES]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn try_from_slice(slice: &[u8]) -> Result<Self, AccountIdError> {
        let arr: [u8; ACCOUNT_ID_BYTES] =
            slice.try_into().map_err(|_| AccountIdError::InvalidLength {
                expected: ACCOUNT_ID_BYTES,
                got: slice.len(),
            })?;
        Ok(Self(arr))
    }

    #[inline]
    pub const fn to_bytes(self) -> [u8; ACCOUNT_ID_BYTES] {
        self.0
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; ACCOUNT_ID_BYTES] {
        &self.0
    }

    // -------------------------------------------------------------------------
    // Representation 2: Big-endian integer `u128` / system `u32`
    // -------------------------------------------------------------------------

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self(v.to_be_bytes())
    }

    #[inline]
    pub const fn to_u128(self) -> u128 {
        u128::from_be_bytes(self.0)
    }

    #[inline]
    pub const fn from_system_u32(v: u32) -> Self {
        Self::from_u128(v as u128)
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.to_u128() == 0
    }

    #[inline]
    pub const fn is_system_reserved(self) -> bool {
        self.to_u128() <= SYSTEM_RESERVED_MAX
    }

    #[inline]
    pub const fn as_system_u32(self) -> Option<u32> {
        let v = self.to_u128();
        if v <= SYSTEM_RESERVED_MAX {
            Some(v as u32)
        } else {
            None
        }
    }

    #[inline]
    pub const fn is_testnet_reserved(self) -> bool {
        match self.as_system_u32() {
            Some(v) => v >= TESTNET_RESERVED_START,
            None => false,
        }
    }

    #[inline]
    pub const fn ensure_registrable(self) -> Result<Self, AccountIdError> {
        if let Some(sys) = self.as_system_u32() {
            return Err(AccountIdError::SystemReserved(sys));
        }
        Ok(self)
    }

    // -------------------------------------------------------------------------
    // Representation 3: Canonical 22-char Base64URL No Padding
    // -------------------------------------------------------------------------

    /// Zero-allocation stack encoder into a 22-byte ASCII buffer.
    #[inline]
    pub fn encode_base64url<'a>(self, buf: &'a mut [u8; ACCOUNT_ID_B64URL_LEN]) -> &'a str {
        let written = URL_SAFE_NO_PAD
            .encode_slice(self.0, buf)
            .expect("16 bytes always encode to 22 base64url chars");
        debug_assert_eq!(written, ACCOUNT_ID_B64URL_LEN);
        std::str::from_utf8(buf).expect("base64url is valid ASCII")
    }

    #[inline]
    pub fn to_base64url(self) -> String {
        let mut buf = [0u8; ACCOUNT_ID_B64URL_LEN];
        self.encode_base64url(&mut buf).to_owned()
    }

    /// Strictly decodes a 22-character canonical RFC 4648 §5 unpadded Base64URL `AccountId`.
    /// Rejects padding (`=`), wrong lengths, whitespace, non-base64url chars, and non-zero
    /// trailing 4 bits (the 22nd character must be one of `A`, `Q`, `g`, `w`).
    pub fn from_base64url(s: &str) -> Result<Self, AccountIdError> {
        if s.contains('=') {
            return Err(AccountIdError::PaddingNotAllowed);
        }
        if s.len() != ACCOUNT_ID_B64URL_LEN {
            return Err(AccountIdError::InvalidLength {
                expected: ACCOUNT_ID_B64URL_LEN,
                got: s.len(),
            });
        }
        let bytes = s.as_bytes();
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(AccountIdError::InvalidCharacter);
        }
        let last = bytes[ACCOUNT_ID_B64URL_LEN - 1] as char;
        if !matches!(last, 'A' | 'Q' | 'g' | 'w') {
            return Err(AccountIdError::NonCanonicalTrailingBits { last_char: last });
        }
        let mut out = [0u8; ACCOUNT_ID_BYTES];
        let n = URL_SAFE_NO_PAD
            .decode_slice(bytes, &mut out)
            .map_err(|_| AccountIdError::InvalidCharacter)?;
        debug_assert_eq!(n, ACCOUNT_ID_BYTES);
        Ok(Self(out))
    }

    /// Returns a 4-character optional UX checksum (`SHA3-256("QTN-ADDR-CHK|" || raw)[0..3]`).
    pub fn ux_checksum(self) -> String {
        let mut h = Sha3_256::new();
        h.update(b"QTN-ADDR-CHK|");
        h.update(self.0);
        let d = h.finalize();
        URL_SAFE_NO_PAD.encode(&d[..3])
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; ACCOUNT_ID_B64URL_LEN];
        f.write_str(self.encode_base64url(&mut buf))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(sys) = self.as_system_u32() {
            write!(f, "AccountId({} [sys:{}])", self, sys)
        } else {
            write!(f, "AccountId({})", self)
        }
    }
}

impl FromStr for AccountId {
    type Err = AccountIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base64url(s)
    }
}

impl From<[u8; ACCOUNT_ID_BYTES]> for AccountId {
    #[inline]
    fn from(b: [u8; ACCOUNT_ID_BYTES]) -> Self {
        Self(b)
    }
}

impl From<AccountId> for [u8; ACCOUNT_ID_BYTES] {
    #[inline]
    fn from(id: AccountId) -> Self {
        id.0
    }
}

impl From<u128> for AccountId {
    #[inline]
    fn from(v: u128) -> Self {
        Self::from_u128(v)
    }
}

impl From<AccountId> for u128 {
    #[inline]
    fn from(id: AccountId) -> Self {
        id.to_u128()
    }
}

impl From<u32> for AccountId {
    #[inline]
    fn from(v: u32) -> Self {
        Self::from_system_u32(v)
    }
}

impl AsRef<[u8]> for AccountId {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// Dual-track Serde:
// - Human-readable (JSON/TOML): 22-char canonical Base64URL string
// - Binary (CBOR via cbor2): Major Type 2 16-byte `bstr(16)` (17 bytes total on wire)
impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            let mut buf = [0u8; ACCOUNT_ID_B64URL_LEN];
            s.serialize_str(self.encode_base64url(&mut buf))
        } else {
            s.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct AccountIdVisitor;
        impl<'de> de::Visitor<'de> for AccountIdVisitor {
            type Value = AccountId;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a 22-char canonical base64url AccountId or 16-byte bstr")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                AccountId::from_base64url(v).map_err(E::custom)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                AccountId::try_from_slice(v).map_err(E::custom)
            }
        }
        if d.is_human_readable() {
            d.deserialize_str(AccountIdVisitor)
        } else {
            d.deserialize_bytes(AccountIdVisitor)
        }
    }
}

// -----------------------------------------------------------------------------
// Canonical `u128` Derivation Nonce Codec (JSON decimal string / CBOR bstr(16))
// -----------------------------------------------------------------------------

/// Strictly parses a canonical unsigned decimal `u128` string (`"0"` or `[1-9][0-9]*`).
pub fn parse_u128_nonce_str(s: &str) -> Result<u128, String> {
    if s.is_empty() {
        return Err("derivation_nonce must not be empty".into());
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("derivation_nonce must be an unsigned base-10 integer string".into());
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err("derivation_nonce must not contain leading zeros".into());
    }
    s.parse::<u128>()
        .map_err(|_| "derivation_nonce overflows u128".into())
}

/// Serde adapter encoding `u128` as:
/// - Human-readable (JSON): canonical decimal string (avoids IEEE-754 53-bit truncation).
/// - Binary (CBOR): fixed 16-byte big-endian `bstr(16)` (avoids RFC 8949 uint64 ceiling).
pub mod serde_u128_nonce {
    use super::parse_u128_nonce_str;
    use serde::{de, Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(val: &u128, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&val.to_string())
        } else {
            s.serialize_bytes(&val.to_be_bytes())
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        struct NonceVisitor;
        impl<'de> de::Visitor<'de> for NonceVisitor {
            type Value = u128;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a canonical decimal u128 string (JSON) or 16-byte big-endian bstr (CBOR)")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<u128, E> {
                parse_u128_nonce_str(v).map_err(E::custom)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<u128, E> {
                let arr: [u8; 16] = v
                    .try_into()
                    .map_err(|_| E::custom("expected 16-byte big-endian bstr for derivation_nonce"))?;
                Ok(u128::from_be_bytes(arr))
            }
        }
        if d.is_human_readable() {
            d.deserialize_str(NonceVisitor)
        } else {
            d.deserialize_bytes(NonceVisitor)
        }
    }
}

// -----------------------------------------------------------------------------
// Public Key Canonicalization & Deterministic Derivation
// -----------------------------------------------------------------------------

/// Validates and canonicalizes public key bytes:
/// - `MlDsa65PostQuantum (-49)`: exact 1,952-byte FIPS 204 public key.
/// - `Es256Classical (-7)`: accepts 33 B compressed or 65 B uncompressed SEC1 and returns
///   canonical **33-byte compressed SEC1** (`0x02` or `0x03` prefix).
pub fn canonicalize_public_key_bytes(
    alg: CosePasskeyAlg,
    public_key_bytes: &[u8],
) -> Result<Vec<u8>, AccountIdError> {
    match alg {
        CosePasskeyAlg::MlDsa65PostQuantum => {
            let pk_arr: [u8; PK_BYTES] = public_key_bytes.try_into().map_err(|_| {
                AccountIdError::InvalidPublicKey(format!(
                    "bad ML-DSA-65 PK length (expected {} B, got {} B)",
                    PK_BYTES,
                    public_key_bytes.len()
                ))
            })?;
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| AccountIdError::InvalidPublicKey("malformed ML-DSA-65 public key".into()))?;
            Ok(pk_arr.to_vec())
        }
        CosePasskeyAlg::Es256Classical => {
            let vk = P256VerifyingKey::from_sec1_bytes(public_key_bytes).map_err(|_| {
                AccountIdError::InvalidPublicKey("malformed NIST P-256 SEC1 public key".into())
            })?;
            Ok(vk.to_sec1_point(true).as_bytes().to_vec())
        }
    }
}

/// Strictly verifies that `public_key_bytes` is already in canonical wire form:
/// - `MlDsa65PostQuantum (-49)`: exact 1,952-byte valid FIPS 204 key.
/// - `Es256Classical (-7)`: exact **33-byte compressed SEC1** (`0x02` or `0x03` prefix) valid P-256 point.
pub fn validate_canonical_public_key_bytes(
    alg: CosePasskeyAlg,
    public_key_bytes: &[u8],
) -> Result<(), AccountIdError> {
    match alg {
        CosePasskeyAlg::MlDsa65PostQuantum => {
            let _ = canonicalize_public_key_bytes(alg, public_key_bytes)?;
            Ok(())
        }
        CosePasskeyAlg::Es256Classical => {
            if public_key_bytes.len() != ES256_COMPRESSED_SEC1_LEN
                || !matches!(public_key_bytes.first(), Some(0x02 | 0x03))
            {
                return Err(AccountIdError::NonCanonicalPublicKey(format!(
                    "ES256 public key must be canonical 33-byte compressed SEC1 (got {} B)",
                    public_key_bytes.len()
                )));
            }
            P256VerifyingKey::from_sec1_bytes(public_key_bytes).map_err(|_| {
                AccountIdError::InvalidPublicKey("malformed NIST P-256 SEC1 public key".into())
            })?;
            Ok(())
        }
    }
}

/// Pre-hashed `AccountId` deriver caching the SHA3-256 sponge after absorbing
/// `("QTN-ACCOUNT-ID|" || alg_be32 || pk_len_be32 || canonical_pk)`.
///
/// Every call to [`Self::derive`] clones the ~224 B sponge state, absorbs the 16-byte `nonce`,
/// and performs **exactly 1 `Keccak-f[1600]` permutation** for `ES256` and `ML-DSA-44/65/87`.
#[derive(Clone)]
pub struct AccountIdDeriver {
    base_state: Sha3_256,
}

impl AccountIdDeriver {
    /// Creates a pre-hashed deriver from raw bytes without validating curve/FIPS-204 structure.
    /// Useful for exact formula test vectors; callers in registration paths should prefer [`Self::new`].
    pub fn new_unchecked(alg: CosePasskeyAlg, canonical_pk_bytes: &[u8]) -> Self {
        let mut h = Sha3_256::new();
        h.update(ACCOUNT_ID_DOMAIN);
        h.update((alg as i32).to_be_bytes());
        h.update((canonical_pk_bytes.len() as u32).to_be_bytes());
        h.update(canonical_pk_bytes);
        Self { base_state: h }
    }

    /// Validates and canonicalizes `public_key_bytes`, then prepares the pre-hashed deriver.
    pub fn new(alg: CosePasskeyAlg, public_key_bytes: &[u8]) -> Result<Self, AccountIdError> {
        let canonical = canonicalize_public_key_bytes(alg, public_key_bytes)?;
        Ok(Self::new_unchecked(alg, &canonical))
    }

    #[inline]
    pub fn derive(&self, nonce: u128) -> AccountId {
        let mut h = self.base_state.clone();
        h.update(nonce.to_be_bytes());
        let digest = h.finalize();
        let mut id = [0u8; ACCOUNT_ID_BYTES];
        id.copy_from_slice(&digest[..ACCOUNT_ID_BYTES]);
        AccountId(id)
    }
}

/// Deterministic 16-byte `AccountId` derivation function (`QTN-ACCOUNT-ID|`).
///
/// Callers MUST supply canonical public key bytes (1,952 B FIPS 204 for `ML-DSA-65`;
/// 33 B compressed SEC1 for `ES256`). For automatic canonicalization + reserved-range check,
/// use [`try_derive_user_account_id`].
pub fn derive_account_id(alg: CosePasskeyAlg, public_key_bytes: &[u8], nonce: u128) -> AccountId {
    AccountIdDeriver::new_unchecked(alg, public_key_bytes).derive(nonce)
}

/// Validates and canonicalizes `public_key_bytes`, derives the `AccountId`, and rejects
/// any output falling in the system reserved range `0..=u32::MAX`.
pub fn try_derive_user_account_id(
    alg: CosePasskeyAlg,
    public_key_bytes: &[u8],
    nonce: u128,
) -> Result<AccountId, AccountIdError> {
    let deriver = AccountIdDeriver::new(alg, public_key_bytes)?;
    deriver.derive(nonce).ensure_registrable()
}

/// Strict on-chain / gateway verifier ensuring `expected == derive_account_id(alg, pk, nonce)`,
/// that `canonical_pk_bytes` is already in canonical form, and that `expected` is not reserved.
pub fn verify_user_account_derivation(
    expected: AccountId,
    alg: CosePasskeyAlg,
    canonical_pk_bytes: &[u8],
    nonce: u128,
) -> Result<(), AccountIdError> {
    validate_canonical_public_key_bytes(alg, canonical_pk_bytes)?;
    let actual = derive_account_id(alg, canonical_pk_bytes, nonce);
    if actual != expected {
        return Err(AccountIdError::DerivationMismatch { expected, actual });
    }
    expected.ensure_registrable()?;
    Ok(())
}

// -----------------------------------------------------------------------------
// High-Speed Parallel Vanity AccountId Miner (Bitmask Fast-Path)
// -----------------------------------------------------------------------------

fn b64url_char_index(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn is_valid_last_b64url_char(ch: u8, ignore_case: bool) -> bool {
    if !ignore_case {
        matches!(ch, b'A' | b'Q' | b'g' | b'w')
    } else {
        matches!(ch.to_ascii_lowercase(), b'a' | b'q' | b'g' | b'w')
    }
}

/// Validated prefix/suffix pattern for zero-private-key vanity `AccountId` mining.
#[derive(Clone, Debug)]
pub struct VanityFilter {
    prefix: String,
    suffix: String,
    ignore_case: bool,
    /// Exact-case prefix bitmask fast-path: `(id.to_u128() & prefix_mask) == prefix_target`.
    prefix_mask: u128,
    prefix_target: u128,
}

impl VanityFilter {
    pub fn new(prefix: &str, suffix: &str, ignore_case: bool) -> Result<Self, String> {
        if prefix.is_empty() && suffix.is_empty() {
            return Err("vanity search requires at least --prefix or --suffix".into());
        }
        if prefix.len() > ACCOUNT_ID_B64URL_LEN {
            return Err(format!(
                "prefix length {} exceeds max AccountId length {}",
                prefix.len(),
                ACCOUNT_ID_B64URL_LEN
            ));
        }
        if suffix.len() > ACCOUNT_ID_B64URL_LEN {
            return Err(format!(
                "suffix length {} exceeds max AccountId length {}",
                suffix.len(),
                ACCOUNT_ID_B64URL_LEN
            ));
        }
        for (label, pat) in [("prefix", prefix), ("suffix", suffix)] {
            if !pat.bytes().all(|b| b64url_char_index(b).is_some()) {
                return Err(format!(
                    "{} '{}' contains invalid Base64URL characters (allowed: A-Z, a-z, 0-9, '-', '_')",
                    label, pat
                ));
            }
        }
        if let Some(&last) = suffix.as_bytes().last() {
            if !is_valid_last_b64url_char(last, ignore_case) {
                return Err(format!(
                    "impossible suffix '{}': 22nd AccountId character can only be one of A, Q, g, w",
                    suffix
                ));
            }
        }
        if prefix.len() == ACCOUNT_ID_B64URL_LEN {
            let last = prefix.as_bytes()[ACCOUNT_ID_B64URL_LEN - 1];
            if !is_valid_last_b64url_char(last, ignore_case) {
                return Err(format!(
                    "impossible 22-char prefix '{}': 22nd AccountId character can only be one of A, Q, g, w",
                    prefix
                ));
            }
        }
        if !ignore_case && prefix.starts_with(SYSTEM_RESERVED_B64URL_PREFIX) {
            return Err(format!(
                "prefix '{}' falls entirely within system reserved range (0..=u32::MAX)",
                prefix
            ));
        }
        if prefix.len() + suffix.len() > ACCOUNT_ID_B64URL_LEN {
            let suffix_start = ACCOUNT_ID_B64URL_LEN - suffix.len();
            let pb = prefix.as_bytes();
            let sb = suffix.as_bytes();
            for pos in suffix_start..prefix.len() {
                let pc = pb[pos];
                let sc = sb[pos - suffix_start];
                let eq = if ignore_case {
                    pc.eq_ignore_ascii_case(&sc)
                } else {
                    pc == sc
                };
                if !eq {
                    return Err(format!(
                        "overlapping prefix '{}' and suffix '{}' disagree at char index {}",
                        prefix, suffix, pos
                    ));
                }
            }
        }

        let (prefix_mask, prefix_target) = if !ignore_case && !prefix.is_empty() {
            let mut mask = 0u128;
            let mut target = 0u128;
            for (i, &b) in prefix.as_bytes().iter().enumerate() {
                let val = b64url_char_index(b).unwrap() as u128;
                let bit_end = (i + 1) * 6;
                if bit_end <= 128 {
                    let shift = 128 - bit_end;
                    mask |= 0x3Fu128 << shift;
                    target |= val << shift;
                } else {
                    // 22nd character carries top 2 bits of its 6-bit value into bits [1..=0]
                    mask |= 0x3u128;
                    target |= val >> 4;
                }
            }
            (mask, target)
        } else {
            (0, 0)
        };

        Ok(Self {
            prefix: if ignore_case {
                prefix.to_ascii_lowercase()
            } else {
                prefix.to_string()
            },
            suffix: if ignore_case {
                suffix.to_ascii_lowercase()
            } else {
                suffix.to_string()
            },
            ignore_case,
            prefix_mask,
            prefix_target,
        })
    }

    /// Returns the expected number of hash attempts to find one matching `AccountId`.
    pub fn expected_attempts(&self) -> f64 {
        let mut total_positions = [None::<u8>; ACCOUNT_ID_B64URL_LEN];
        for (i, &b) in self.prefix.as_bytes().iter().enumerate() {
            total_positions[i] = Some(b);
        }
        let s_start = ACCOUNT_ID_B64URL_LEN - self.suffix.len();
        for (i, &b) in self.suffix.as_bytes().iter().enumerate() {
            total_positions[s_start + i] = Some(b);
        }
        let mut factor = 1.0f64;
        for (idx, slot) in total_positions.iter().enumerate() {
            let Some(ch) = slot else { continue };
            if idx == ACCOUNT_ID_B64URL_LEN - 1 {
                // Only 4 valid last chars exist: A, Q, g, w (all distinct case-insensitively too!)
                factor *= 4.0;
            } else if self.ignore_case && ch.is_ascii_alphabetic() {
                factor *= 32.0;
            } else {
                factor *= 64.0;
            }
        }
        factor
    }

    #[inline]
    pub fn matches(&self, id: AccountId) -> bool {
        if self.prefix_mask != 0 && (id.to_u128() & self.prefix_mask) != self.prefix_target {
            return false;
        }
        if !self.ignore_case && self.suffix.is_empty() {
            return !id.is_system_reserved();
        }
        let mut buf = [0u8; ACCOUNT_ID_B64URL_LEN];
        let s = id.encode_base64url(&mut buf);
        let prefix_ok = if self.prefix.is_empty() {
            true
        } else if self.ignore_case {
            s.as_bytes()[..self.prefix.len()].eq_ignore_ascii_case(self.prefix.as_bytes())
        } else {
            true // already matched via bitmask fast-path
        };
        if !prefix_ok {
            return false;
        }
        let suffix_ok = if self.suffix.is_empty() {
            true
        } else {
            let start = ACCOUNT_ID_B64URL_LEN - self.suffix.len();
            if self.ignore_case {
                s.as_bytes()[start..].eq_ignore_ascii_case(self.suffix.as_bytes())
            } else {
                &s.as_bytes()[start..] == self.suffix.as_bytes()
            }
        };
        suffix_ok && !id.is_system_reserved()
    }
}

/// Searches in parallel using `rayon` for a `nonce: u128` whose derived `AccountId` matches `filter`.
/// Each worker thread takes an OS-CSPRNG random 64-bit upper half (`session_seed << 64 | counter`)
/// so repeated runs or multi-host workers never duplicate work.
///
/// Returns `(account_id, derivation_nonce, total_attempts)`.
pub fn mine_vanity_account_id(
    alg: CosePasskeyAlg,
    public_key_bytes: &[u8],
    filter: &VanityFilter,
    threads: usize,
) -> Result<(AccountId, u128, u64), String> {
    let deriver = AccountIdDeriver::new(alg, public_key_bytes).map_err(|e| e.to_string())?;
    let worker_count = if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        threads
    };

    let mut rng = os_seeded_rng();
    let seeds: Vec<u64> = (0..worker_count).map(|_| rng.random::<u64>()).collect();
    let found = AtomicBool::new(false);
    let attempts = AtomicU64::new(0);
    let winner: Mutex<Option<(AccountId, u128)>> = Mutex::new(None);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_count)
        .build()
        .map_err(|e| format!("failed to build rayon thread pool: {}", e))?;

    const BATCH: u64 = 4096;
    pool.install(|| {
        seeds.into_par_iter().for_each(|hi| {
            let local_deriver = deriver.clone();
            let hi_shifted = (hi as u128) << 64;
            let mut counter = 0u64;
            while !found.load(Ordering::Relaxed) {
                for _ in 0..BATCH {
                    let nonce = hi_shifted | (counter as u128);
                    let candidate = local_deriver.derive(nonce);
                    if filter.matches(candidate) {
                        if !found.swap(true, Ordering::SeqCst) {
                            *winner.lock().unwrap() = Some((candidate, nonce));
                        }
                        attempts.fetch_add((counter % BATCH) + 1, Ordering::Relaxed);
                        return;
                    }
                    counter = counter.wrapping_add(1);
                }
                attempts.fetch_add(BATCH, Ordering::Relaxed);
            }
        });
    });

    let (id, nonce) = winner
        .into_inner()
        .unwrap()
        .ok_or_else(|| "vanity search terminated without result".to_string())?;
    Ok((id, nonce, attempts.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_system_reserved_constants_and_vectors() {
        let cases: &[(AccountId, u128, &str, bool)] = &[
            (AccountId::ZERO, 0, "AAAAAAAAAAAAAAAAAAAAAA", true),
            (AccountId::SIGNER_POOL, 1, "AAAAAAAAAAAAAAAAAAAAAQ", true),
            (AccountId::ARCHIVE_POOL, 2, "AAAAAAAAAAAAAAAAAAAAAg", true),
            (AccountId::INSURANCE_POOL, 3, "AAAAAAAAAAAAAAAAAAAAAw", true),
            (AccountId::TREASURY_POOL, 4, "AAAAAAAAAAAAAAAAAAAABA", true),
            (AccountId::GATEWAY_PROPOSER, 5, "AAAAAAAAAAAAAAAAAAAABQ", true),
            (AccountId::SYS_QTN, 0x100, "AAAAAAAAAAAAAAAAAAABAA", true),
            (AccountId::SYS_PQ_VETKD, 0x101, "AAAAAAAAAAAAAAAAAAABAQ", true),
            (AccountId::SYS_MTC_CT, 0x102, "AAAAAAAAAAAAAAAAAAABAg", true),
            (AccountId::SYS_DACME, 0x103, "AAAAAAAAAAAAAAAAAAABAw", true),
            (AccountId::SYS_ICCSA, 0x104, "AAAAAAAAAAAAAAAAAAABBA", true),
            (AccountId::SYS_GOVERNANCE, 0x105, "AAAAAAAAAAAAAAAAAAABBQ", true),
            (
                AccountId::from_system_u32(TESTNET_RESERVED_START),
                0x8000_0000,
                "AAAAAAAAAAAAAAAAgAAAAA",
                true,
            ),
            (
                AccountId::SYSTEM_RESERVED_MAX_ID,
                u32::MAX as u128,
                "AAAAAAAAAAAAAAAA_____w",
                true,
            ),
            (
                AccountId::FIRST_USER_ID,
                (u32::MAX as u128) + 1,
                "AAAAAAAAAAAAAAABAAAAAA",
                false,
            ),
            (AccountId::MAX, u128::MAX, "_____________________w", false),
        ];

        for &(id, expected_u128, expected_str, expected_reserved) in cases {
            assert_eq!(id.to_u128(), expected_u128);
            assert_eq!(id.to_base64url(), expected_str);
            assert_eq!(id.to_string(), expected_str);
            assert_eq!(AccountId::from_base64url(expected_str).unwrap(), id);
            assert_eq!(expected_str.parse::<AccountId>().unwrap(), id);
            assert_eq!(id.is_system_reserved(), expected_reserved);
            if expected_reserved {
                assert!(expected_str.starts_with(SYSTEM_RESERVED_B64URL_PREFIX));
                assert!(id.ensure_registrable().is_err());
            } else {
                assert!(!expected_str.starts_with(SYSTEM_RESERVED_B64URL_PREFIX));
                assert_eq!(id.ensure_registrable().unwrap(), id);
            }
        }
    }

    #[test]
    fn test_deterministic_derivation_vectors_from_spec() {
        // NIST P-256 standard generator G (valid 33-byte compressed SEC1)
        let p256_g =
            hex::decode("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
                .unwrap();

        let id0 = try_derive_user_account_id(CosePasskeyAlg::Es256Classical, &p256_g, 0).unwrap();
        assert_eq!(hex::encode(id0.to_bytes()), "b53b233a14e8c90bef47c8606bab34ec");
        assert_eq!(id0.to_u128(), 240897327237764001863865502740890989804u128);
        assert_eq!(id0.to_base64url(), "tTsjOhToyQvvR8hga6s07A");

        // Uncompressed 65-byte SEC1 for the same P-256 generator G MUST canonicalize to the same ID!
        let vk = P256VerifyingKey::from_sec1_bytes(&p256_g).unwrap();
        let uncompressed = vk.to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(uncompressed.len(), 65);
        let id0_from_uncomp =
            try_derive_user_account_id(CosePasskeyAlg::Es256Classical, &uncompressed, 0).unwrap();
        assert_eq!(id0_from_uncomp, id0);
        // Strict validator MUST reject 65-byte uncompressed key on-chain!
        assert!(matches!(
            verify_user_account_derivation(id0, CosePasskeyAlg::Es256Classical, &uncompressed, 0),
            Err(AccountIdError::NonCanonicalPublicKey(_))
        ));

        let id1 = try_derive_user_account_id(CosePasskeyAlg::Es256Classical, &p256_g, 1).unwrap();
        assert_eq!(hex::encode(id1.to_bytes()), "f35135f0fe31a5e3e18fe438081a08c3");
        assert_eq!(id1.to_u128(), 323424073082413088369426380524348901571u128);
        assert_eq!(id1.to_base64url(), "81E18P4xpePhj-Q4CBoIww");

        let vanity =
            try_derive_user_account_id(CosePasskeyAlg::Es256Classical, &p256_g, 316877).unwrap();
        assert_eq!(vanity.to_base64url(), "QTNdzbf8aQzacORUZSJIsg");
        assert!(verify_user_account_derivation(
            vanity,
            CosePasskeyAlg::Es256Classical,
            &p256_g,
            316877
        )
        .is_ok());

        // Formula-only synthetic ML-DSA-65 all-zero 1952-byte input
        let zeros = vec![0u8; PK_BYTES];
        let mldsa_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &zeros, 0);
        assert_eq!(hex::encode(mldsa_id.to_bytes()), "7df6c35fb8cdacf7690fd4c172277db4");
        assert_eq!(mldsa_id.to_base64url(), "ffbDX7jNrPdpD9TBcid9tA");
    }

    #[test]
    fn test_negative_base64url_decoding() {
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvvR8hga6s07A=="),
            Err(AccountIdError::PaddingNotAllowed)
        );
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvvR8hga6s07"),
            Err(AccountIdError::InvalidLength { expected: 22, got: 21 })
        );
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvvR8hga6s07AA"),
            Err(AccountIdError::InvalidLength { expected: 22, got: 23 })
        );
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvv+8hga6s07A"),
            Err(AccountIdError::InvalidCharacter)
        );
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvv/8hga6s07A"),
            Err(AccountIdError::InvalidCharacter)
        );
        assert_eq!(
            AccountId::from_base64url(" tTsjOhToyQvvR8hga6s07A"),
            Err(AccountIdError::InvalidLength { expected: 22, got: 23 })
        );
        assert_eq!(
            AccountId::from_base64url("tTsjOhToyQvvR8hga6s07B"),
            Err(AccountIdError::NonCanonicalTrailingBits { last_char: 'B' })
        );
        assert_eq!(
            AccountId::from_base64url("AAAAAAAAAAAAAAAAAAAAAR"),
            Err(AccountIdError::NonCanonicalTrailingBits { last_char: 'R' })
        );
        assert_eq!(
            AccountId::from_base64url("_____________________x"),
            Err(AccountIdError::NonCanonicalTrailingBits { last_char: 'x' })
        );
    }

    #[test]
    fn test_big_endian_order_isomorphism_and_ascii_inversion() {
        let hi = AccountId::from_base64url("_AAAAAAAAAAAAAAAAAAAAA").unwrap();
        let lo = AccountId::from_base64url("aAAAAAAAAAAAAAAAAAAAAA").unwrap();
        assert!(hi > lo);
        assert!(hi.to_u128() > lo.to_u128());
        assert!(hi.to_bytes() > lo.to_bytes());
        // Demonstrates why consensus sorting MUST use AccountId/u128, never Base64URL ASCII order!
        assert!(hi.to_base64url() < lo.to_base64url());
    }

    #[test]
    fn test_dual_track_serde_json_and_cbor() {
        let id = AccountId::from_base64url("QTNdzbf8aQzacORUZSJIsg").unwrap();
        // JSON -> 22-char base64url string
        let j = serde_json::to_string(&id).unwrap();
        assert_eq!(j, "\"QTNdzbf8aQzacORUZSJIsg\"");
        let j_back: AccountId = serde_json::from_str(&j).unwrap();
        assert_eq!(j_back, id);

        // CBOR -> Major Type 2 bstr(16): 0x50 followed by 16 raw bytes = 17 bytes total!
        let c = cbor2::to_canonical_vec(&id).unwrap();
        assert_eq!(c.len(), 17);
        assert_eq!(c[0], 0x50);
        assert_eq!(&c[1..], id.as_bytes());
        let c_back: AccountId = cbor2::from_slice(&c).unwrap();
        assert_eq!(c_back, id);

        // u128 derivation_nonce dual-track serde
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct Wrap {
            #[serde(with = "serde_u128_nonce")]
            nonce: u128,
        }
        let w = Wrap {
            nonce: u128::MAX - 42,
        };
        let wj = serde_json::to_string(&w).unwrap();
        assert!(wj.contains(&format!("\"{}\"", u128::MAX - 42)));
        assert_eq!(serde_json::from_str::<Wrap>(&wj).unwrap(), w);
        assert!(serde_json::from_str::<Wrap>("{\"nonce\":\"01\"}").is_err());
        let wc = cbor2::to_canonical_vec(&w).unwrap();
        assert_eq!(cbor2::from_slice::<Wrap>(&wc).unwrap(), w);
    }

    #[test]
    fn test_vanity_filter_validation_and_fast_mining() {
        assert!(VanityFilter::new("", "QTN", false).is_err()); // 'N' not in {A,Q,g,w}
        assert!(VanityFilter::new("AAAAAAAAAAAAAAAA", "", false).is_err()); // reserved range
        assert!(VanityFilter::new("AB", "CA", false).is_ok());

        let f_panda = VanityFilter::new("PANDA", "", false).unwrap();
        assert_eq!((f_panda.prefix_target >> 96) as u32, 0x3C03_4300);
        assert_eq!((f_panda.prefix_mask >> 96) as u32, 0xFFFF_FFFC);

        let p256_g =
            hex::decode("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
                .unwrap();
        let filter = VanityFilter::new("QT", "A", false).unwrap();
        let (found_id, nonce, attempts) =
            mine_vanity_account_id(CosePasskeyAlg::Es256Classical, &p256_g, &filter, 2).unwrap();
        assert!(attempts > 0);
        let s = found_id.to_base64url();
        assert!(s.starts_with("QT") && s.ends_with('A'), "got {}", s);
        assert_eq!(
            try_derive_user_account_id(CosePasskeyAlg::Es256Classical, &p256_g, nonce).unwrap(),
            found_id
        );
    }
}
