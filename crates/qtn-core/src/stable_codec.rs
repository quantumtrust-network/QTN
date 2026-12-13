//! Compact integer-keyed CBOR representations (`cbor2::Cbor`) for persistent disk snapshots
//! (`state.cbor`, `devnet_keys.cbor`) and binary MTC wire artifacts (`SignedMtcTreeHead`,
//! `MtcTlsHandshakeBundle`).
//!
//! Modeled after `ic-panda`'s `StableCodec` + `ConfigRepr` pattern:
//! - Key `0` is reserved; fields use positive integer keys (prioritizing `1..=23` single-byte keys).
//! - All variable-length binary fields use `serde_bytes::ByteBuf` (CBOR Major Type 2 `bstr`),
//!   and fixed-length digests/keys use `serde_bytes::ByteArray<N>` — never `Vec<u8>` or bare `[u8; N]`.
//! - Hex-encoded hashes/signatures/serials are packed as raw `bstr` bytes on disk/wire while
//!   domain structs retain human-friendly JSON `*_hex` fields.
//! - Duplicate map keys (`account_id`, `cred_id`, `order_id`, `authz_id`) and zero/false/empty
//!   defaults are omitted via `skip_serializing_if`.
//! - `issued_certs_pem_chain` persists only leaf X.509 DER bytes (`ByteBuf`) and reconstructs
//!   the exact 3-cert PEM chain using `ica_cert_der` + `root_cert_der` on restore.
//! - `AggregatedEncryptedVetKdShare` uses tight 52-bit coefficient packing (`1,664 B` / poly,
//!   `18,304 B` per share) with an automatic raw fallback if a polynomial is non-canonical.

use crate::account_id::AccountId;
use crate::acme_server::{
    AcmeAccountMeta, AcmeAccountStatus, AcmeAuthz, AcmeOrder, CertAriMeta,
    GatewayPersistentSnapshot,
};
use crate::chain_kernel::{
    AccountState, ChainLedgerSnapshot, CosePasskeyAlg, EmissionEmaState, FinalizedBlockSummary,
    GasRateState, PasskeyCredential, QueuedThresholdSyscall, ThresholdSyscallReceipt,
};
use crate::fast_plane::Q_C;
use crate::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use crate::identity::IdentityRegistration;
use crate::rewards::StakingRewardLedger;
use crate::system_ops::SystemOp;
use crate::mtc_cqrp::{IndependentMirrorCosignature, MtcTlsHandshakeBundle, SignedMtcTreeHead};
use crate::p2p_node::SignedNodeAcmeAttestation;
use crate::pki_chain::PkiBlockHeader;
use crate::pq_vetkd::{
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqVetKdCiphertext, WirePoly64,
};
use crate::shamir::NodeId;
use crate::smt_ct::{CertLifecycleStatus, CtCertRecord, SmtTreeSnapshot};
use crate::storage::DevnetKeystoreFile;
use crate::x509::{from_pem, to_pem};
use cbor2::Cbor;
use serde::{de::DeserializeOwned, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeMap;
use zeroize::Zeroize;

pub type Bytes20 = ByteArray<20>;
pub type Bytes32 = ByteArray<32>;

const POLY52_COEFFS: usize = 256;
const POLY52_PACKED_BYTES: usize = POLY52_COEFFS * 52 / 8; // 1,664 bytes

/// Domain type with a dedicated, compact RFC 8949 CBOR storage/wire representation.
///
/// Conversions are fallible so corrupted snapshots or malformed wire inputs return
/// structured errors instead of panicking.
pub trait StableCodec: Sized {
    type Repr: Serialize + DeserializeOwned;

    fn to_repr(&self) -> Result<Self::Repr, String>;
    fn from_repr(repr: Self::Repr) -> Result<Self, String>;
}

/// Encodes `value` into deterministic RFC 8949 canonical CBOR via its compact `StableCodec::Repr`.
#[inline(never)]
pub fn to_canonical_compact_vec<T: StableCodec>(value: &T) -> Result<Vec<u8>, String> {
    let repr = value.to_repr()?;
    cbor2::to_canonical_vec(&repr).map_err(|e| format!("compact CBOR encode error: {}", e))
}

/// Decodes `value` from compact CBOR bytes via its `StableCodec::Repr`.
#[inline(never)]
pub fn from_compact_slice<T: StableCodec>(bytes: &[u8]) -> Result<T, String> {
    let repr: T::Repr =
        cbor2::from_slice(bytes).map_err(|e| format!("compact CBOR decode error: {}", e))?;
    T::from_repr(repr)
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_empty_bytes(value: &ByteBuf) -> bool {
    value.is_empty()
}

fn decode_hex_array<const N: usize>(s: &str, field: &str) -> Result<ByteArray<N>, String> {
    let raw = hex::decode(s).map_err(|e| format!("invalid hex in {}: {}", field, e))?;
    let arr: [u8; N] = raw.try_into().map_err(|v: Vec<u8>| {
        format!(
            "invalid {} length: expected {} bytes, got {}",
            field,
            N,
            v.len()
        )
    })?;
    Ok(ByteArray::new(arr))
}

fn decode_hex_buf(s: &str, field: &str) -> Result<ByteBuf, String> {
    let raw = hex::decode(s).map_err(|e| format!("invalid hex in {}: {}", field, e))?;
    Ok(ByteBuf::from(raw))
}

fn u64_to_usize(value: u64, field: &str) -> Result<usize, String> {
    usize::try_from(value).map_err(|_| format!("{} overflows usize: {}", field, value))
}

fn try_pack_poly52(poly: &WirePoly64) -> Option<ByteBuf> {
    if poly.0.len() != POLY52_COEFFS || !poly.0.iter().all(|&c| (0..Q_C).contains(&c)) {
        return None;
    }
    let mut out = Vec::with_capacity(POLY52_PACKED_BYTES);
    for pair in poly.0.chunks_exact(2) {
        let a = pair[0] as u64 as u128;
        let b = pair[1] as u64 as u128;
        let packed = a | (b << 52);
        out.extend_from_slice(&packed.to_le_bytes()[..13]);
    }
    Some(ByteBuf::from(out))
}

fn unpack_poly52(bytes: &[u8]) -> Result<WirePoly64, String> {
    if bytes.len() != POLY52_PACKED_BYTES {
        return Err(format!(
            "invalid packed 52-bit polynomial length: expected {}, got {}",
            POLY52_PACKED_BYTES,
            bytes.len()
        ));
    }
    let mask: u128 = (1u128 << 52) - 1;
    let mut coeffs = Vec::with_capacity(POLY52_COEFFS);
    for chunk in bytes.chunks_exact(13) {
        let mut buf = [0u8; 16];
        buf[..13].copy_from_slice(chunk);
        let packed = u128::from_le_bytes(buf);
        let c0 = (packed & mask) as i64;
        let c1 = ((packed >> 52) & mask) as i64;
        if !(0..Q_C).contains(&c0) || !(0..Q_C).contains(&c1) {
            return Err("unpacked 52-bit polynomial coefficient outside [0, Q_C)".into());
        }
        coeffs.push(c0);
        coeffs.push(c1);
    }
    Ok(WirePoly64(coeffs))
}

// =============================================================================
// 1. Devnet Keystore (`<data_dir>/devnet_keys.cbor`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DevnetKeystoreRepr {
    #[cbor(key = 1)]
    pub schema_version: u32,
    #[cbor(key = 2)]
    pub warning: String,
    #[cbor(key = 3)]
    pub genesis_seed: Bytes32,
    /// Genesis Root CA certificate DER (omitted until the one-time ceremony ran).
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_empty_bytes")]
    pub root_cert_der: ByteBuf,
    /// Genesis Issuing CA certificate DER (omitted until the one-time ceremony ran).
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_empty_bytes")]
    pub ica_cert_der: ByteBuf,
}

impl Drop for DevnetKeystoreRepr {
    fn drop(&mut self) {
        (*self.genesis_seed).zeroize();
    }
}

impl StableCodec for DevnetKeystoreFile {
    type Repr = DevnetKeystoreRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        Ok(DevnetKeystoreRepr {
            schema_version: self.schema_version,
            warning: self.warning.clone(),
            genesis_seed: self.genesis_seed,
            root_cert_der: self.root_cert_der.clone(),
            ica_cert_der: self.ica_cert_der.clone(),
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(Self {
            schema_version: repr.schema_version,
            warning: repr.warning.clone(),
            genesis_seed: repr.genesis_seed,
            root_cert_der: repr.root_cert_der.clone(),
            ica_cert_der: repr.ica_cert_der.clone(),
        })
    }
}

// =============================================================================
// 2. MTC Tree Head & TLS Handshake Bundle (persisted + public CBOR wire)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MirrorCosigRepr {
    #[cbor(key = 1)]
    pub witness_id: String,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedMtcTreeHeadRepr {
    #[cbor(key = 1)]
    pub origin: String,
    #[cbor(key = 2)]
    pub window_id: u64,
    #[cbor(key = 3)]
    pub finalized_block_height: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub active_cert_count: u64,
    #[cbor(key = 5)]
    pub smt_root: Bytes32,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub fips_140_3_l3_hsm_attested: bool,
    #[cbor(key = 7)]
    pub hsm_attestation_mode: String,
    #[cbor(key = 8)]
    pub threshold_mldsa65_sig: ByteBuf,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_cosignatures: Vec<MirrorCosigRepr>,
}

impl SignedMtcTreeHeadRepr {
    pub fn try_from_domain(value: &SignedMtcTreeHead) -> Result<Self, String> {
        let mut cosigs = Vec::with_capacity(value.mirror_cosignatures.len());
        for c in &value.mirror_cosignatures {
            cosigs.push(MirrorCosigRepr {
                witness_id: c.witness_id.clone(),
                signature: decode_hex_buf(&c.signature_hex, "mirror_cosignatures.signature_hex")?,
            });
        }
        Ok(Self {
            origin: value.origin.clone(),
            window_id: value.window_id,
            finalized_block_height: value.finalized_block_height,
            active_cert_count: value.active_cert_count as u64,
            smt_root: decode_hex_array::<32>(&value.smt_root_hex, "smt_root_hex")?,
            fips_140_3_l3_hsm_attested: value.fips_140_3_l3_hsm_attested,
            hsm_attestation_mode: value.hsm_attestation_mode.clone(),
            threshold_mldsa65_sig: decode_hex_buf(
                &value.threshold_mldsa65_sig_hex,
                "threshold_mldsa65_sig_hex",
            )?,
            mirror_cosignatures: cosigs,
        })
    }

    pub fn into_domain(self) -> SignedMtcTreeHead {
        SignedMtcTreeHead {
            origin: self.origin,
            window_id: self.window_id,
            finalized_block_height: self.finalized_block_height,
            active_cert_count: self.active_cert_count as usize,
            smt_root_hex: hex::encode(*self.smt_root),
            fips_140_3_l3_hsm_attested: self.fips_140_3_l3_hsm_attested,
            hsm_attestation_mode: self.hsm_attestation_mode,
            threshold_mldsa65_sig_hex: hex::encode(&self.threshold_mldsa65_sig),
            mirror_cosignatures: self
                .mirror_cosignatures
                .into_iter()
                .map(|c| IndependentMirrorCosignature {
                    witness_id: c.witness_id,
                    signature_hex: hex::encode(&c.signature),
                })
                .collect(),
        }
    }
}

impl StableCodec for SignedMtcTreeHead {
    type Repr = SignedMtcTreeHeadRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        SignedMtcTreeHeadRepr::try_from_domain(self)
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let active_cert_count = u64_to_usize(repr.active_cert_count, "active_cert_count")?;
        let mut head = repr.into_domain();
        head.active_cert_count = active_cert_count;
        Ok(head)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MtcTlsHandshakeBundleRepr {
    #[cbor(key = 1)]
    pub tree_head_window_id: u64,
    #[cbor(key = 2)]
    pub issuer_ski: Bytes20,
    #[cbor(key = 3)]
    pub serial: ByteBuf,
    #[cbor(key = 4)]
    pub subject_dn: String,
    #[cbor(key = 5)]
    pub spki_sha256: Bytes32,
    #[cbor(key = 6)]
    pub logged_at_height: u64,
    #[cbor(key = 7)]
    pub updated_at_height: u64,
    #[cbor(key = 8)]
    pub expires_at_height: u64,
    #[cbor(key = 9)]
    pub compact_smt_proof_bytes: ByteBuf,
}

impl MtcTlsHandshakeBundleRepr {
    pub fn try_from_domain(value: &MtcTlsHandshakeBundle) -> Result<Self, String> {
        Ok(Self {
            tree_head_window_id: value.tree_head_window_id,
            issuer_ski: decode_hex_array::<20>(&value.issuer_ski_hex, "issuer_ski_hex")?,
            serial: decode_hex_buf(&value.serial_hex, "serial_hex")?,
            subject_dn: value.subject_dn.clone(),
            spki_sha256: decode_hex_array::<32>(&value.spki_sha256_hex, "spki_sha256_hex")?,
            logged_at_height: value.logged_at_height,
            updated_at_height: value.updated_at_height,
            expires_at_height: value.expires_at_height,
            compact_smt_proof_bytes: value.compact_smt_proof_bytes.clone(),
        })
    }

    pub fn into_domain(self) -> MtcTlsHandshakeBundle {
        MtcTlsHandshakeBundle {
            tree_head_window_id: self.tree_head_window_id,
            issuer_ski_hex: hex::encode(*self.issuer_ski),
            serial_hex: hex::encode(&self.serial),
            subject_dn: self.subject_dn,
            spki_sha256_hex: hex::encode(*self.spki_sha256),
            logged_at_height: self.logged_at_height,
            updated_at_height: self.updated_at_height,
            expires_at_height: self.expires_at_height,
            compact_smt_proof_bytes: self.compact_smt_proof_bytes,
        }
    }
}

impl StableCodec for MtcTlsHandshakeBundle {
    type Repr = MtcTlsHandshakeBundleRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        MtcTlsHandshakeBundleRepr::try_from_domain(self)
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(repr.into_domain())
    }
}

// =============================================================================
// 3. Chain Ledger State (`AccountState`, `SmtTreeSnapshot`, Receipts, Syscalls)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PasskeyCredentialRepr {
    /// Omitted when stored inside `AccountStateRepr.credentials` (already the map key).
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred_id: Option<String>,
    /// COSE algorithm identifier: `-7` = ES256, `-49` = ML-DSA-65.
    #[cbor(key = 2)]
    pub alg: i8,
    #[cbor(key = 3)]
    pub public_key_bytes: ByteBuf,
}

impl PasskeyCredentialRepr {
    fn for_map(cred: &PasskeyCredential, map_key: &str) -> Self {
        Self {
            cred_id: (cred.cred_id != map_key).then(|| cred.cred_id.clone()),
            alg: cred.alg as i8,
            public_key_bytes: cred.public_key_bytes.clone(),
        }
    }

    fn into_credential(self, map_key: String) -> Result<PasskeyCredential, String> {
        let alg = match self.alg {
            -7 => CosePasskeyAlg::Es256Classical,
            -49 => CosePasskeyAlg::MlDsa65PostQuantum,
            other => return Err(format!("unknown COSE Passkey alg code {}", other)),
        };
        Ok(PasskeyCredential {
            cred_id: self.cred_id.unwrap_or(map_key),
            alg,
            public_key_bytes: self.public_key_bytes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountStateRepr {
    /// Omitted when stored inside `ChainLedgerSnapshotRepr.accounts` (already the map key).
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<AccountId>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, PasskeyCredentialRepr>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub pq_lock: bool,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub key_epoch: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub tx_nonce: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub locked_bond_uqtn: u64,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delegated_uqtn: u64,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unbonding_uqtn: u64,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unbond_unlock_height: u64,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub liquid_uqtn: u64,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub minted_gas: u64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub received_gas: u64,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<AccountId>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_l2_signer: bool,
}

impl AccountStateRepr {
    pub fn for_store(acct: &AccountState) -> Self {
        Self {
            account_id: None,
            credentials: acct
                .credentials
                .iter()
                .map(|(cid, cred)| (cid.clone(), PasskeyCredentialRepr::for_map(cred, cid)))
                .collect(),
            pq_lock: acct.pq_lock,
            key_epoch: acct.key_epoch,
            tx_nonce: acct.tx_nonce,
            locked_bond_uqtn: acct.locked_bond_uqtn,
            delegated_uqtn: acct.delegated_uqtn,
            unbonding_uqtn: acct.unbonding_uqtn,
            unbond_unlock_height: acct.unbond_unlock_height,
            liquid_uqtn: acct.liquid_uqtn,
            minted_gas: acct.minted_gas,
            received_gas: acct.received_gas,
            guardian_account: acct.guardian_account,
            is_l2_signer: acct.is_l2_signer,
        }
    }

    pub fn into_account(self, key_account_id: AccountId) -> Result<AccountState, String> {
        let mut credentials = BTreeMap::new();
        for (cid, repr) in self.credentials {
            let cred = repr.into_credential(cid.clone())?;
            credentials.insert(cid, cred);
        }
        Ok(AccountState {
            account_id: self.account_id.unwrap_or(key_account_id),
            credentials,
            pq_lock: self.pq_lock,
            key_epoch: self.key_epoch,
            tx_nonce: self.tx_nonce,
            locked_bond_uqtn: self.locked_bond_uqtn,
            delegated_uqtn: self.delegated_uqtn,
            unbonding_uqtn: self.unbonding_uqtn,
            unbond_unlock_height: self.unbond_unlock_height,
            liquid_uqtn: self.liquid_uqtn,
            minted_gas: self.minted_gas,
            received_gas: self.received_gas,
            guardian_account: self.guardian_account,
            is_l2_signer: self.is_l2_signer,
        })
    }
}

impl StableCodec for AccountState {
    type Repr = AccountStateRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let mut repr = AccountStateRepr::for_store(self);
        repr.account_id = Some(self.account_id);
        Ok(repr)
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let id = repr
            .account_id
            .ok_or_else(|| "AccountStateRepr missing account_id".to_string())?;
        repr.into_account(id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CtCertRecordRepr {
    #[cbor(key = 1)]
    pub serial_bytes: ByteBuf,
    #[cbor(key = 2)]
    pub subject_dn: String,
    #[cbor(key = 3)]
    pub spki_sha256: Bytes32,
    #[cbor(key = 4)]
    pub logged_at_height: u64,
    #[cbor(key = 5)]
    pub updated_at_height: u64,
    #[cbor(key = 6)]
    pub expires_at_height: u64,
    /// A reason paired with a call id marks a canceled registration.
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<u8>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_call: Option<u64>,
}

impl StableCodec for CtCertRecord {
    type Repr = CtCertRecordRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let revoked_reason = match self.status {
            CertLifecycleStatus::Active | CertLifecycleStatus::PendingIssuance { .. } => None,
            CertLifecycleStatus::Revoked { reason_code }
            | CertLifecycleStatus::CanceledIssuance { reason_code, .. } => Some(reason_code),
        };
        Ok(CtCertRecordRepr {
            serial_bytes: self.serial_bytes.clone(),
            subject_dn: self.subject_dn.clone(),
            spki_sha256: self.spki_sha256,
            logged_at_height: self.logged_at_height,
            updated_at_height: self.updated_at_height,
            expires_at_height: self.expires_at_height,
            revoked_reason,
            pending_call: match self.status {
                CertLifecycleStatus::PendingIssuance { call_id }
                | CertLifecycleStatus::CanceledIssuance { call_id, .. } => Some(call_id),
                _ => None,
            },
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let status = match (repr.revoked_reason, repr.pending_call) {
            (None, None) => CertLifecycleStatus::Active,
            (Some(reason_code), None) => CertLifecycleStatus::Revoked { reason_code },
            (None, Some(call_id)) if call_id > 0 && call_id < 1 << 56 => {
                CertLifecycleStatus::PendingIssuance { call_id }
            }
            (Some(reason_code), Some(call_id))
                if call_id > 0
                    && call_id < 1 << 56
                    && crate::x509::SUBSCRIBER_REVOCATION_REASONS.contains(&reason_code) =>
            {
                CertLifecycleStatus::CanceledIssuance {
                    call_id,
                    reason_code,
                }
            }
            _ => return Err("invalid pending CT status".into()),
        };
        Ok(Self {
            serial_bytes: repr.serial_bytes,
            subject_dn: repr.subject_dn,
            spki_sha256: repr.spki_sha256,
            logged_at_height: repr.logged_at_height,
            updated_at_height: repr.updated_at_height,
            expires_at_height: repr.expires_at_height,
            status,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SmtTreeSnapshotRepr {
    #[cbor(key = 1)]
    pub block_height: u64,
    #[cbor(key = 2)]
    pub expected_root: Bytes32,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub records: BTreeMap<Bytes32, CtCertRecordRepr>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revocation_dates: BTreeMap<Bytes32, String>,
}

impl StableCodec for SmtTreeSnapshot {
    type Repr = SmtTreeSnapshotRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let mut records = BTreeMap::new();
        for (k, v) in &self.records {
            records.insert(*k, v.to_repr()?);
        }
        Ok(SmtTreeSnapshotRepr {
            block_height: self.block_height,
            expected_root: self.expected_root,
            records,
            revocation_dates: self.revocation_dates.iter().cloned().collect(),
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let mut records = Vec::with_capacity(repr.records.len());
        for (k, v) in repr.records {
            records.push((k, CtCertRecord::from_repr(v)?));
        }
        Ok(Self {
            block_height: repr.block_height,
            expected_root: repr.expected_root,
            records,
            revocation_dates: repr.revocation_dates.into_iter().collect(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PkiBlockHeaderRepr {
    #[cbor(key = 1)]
    pub height: u64,
    #[cbor(key = 2)]
    pub smt_ct_state_root: Bytes32,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub active_certs: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub revoked_certs: u64,
}

impl StableCodec for PkiBlockHeader {
    type Repr = PkiBlockHeaderRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        Ok(PkiBlockHeaderRepr {
            height: self.height,
            smt_ct_state_root: self.smt_ct_state_root,
            active_certs: self.active_certs as u64,
            revoked_certs: self.revoked_certs as u64,
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(Self {
            height: repr.height,
            smt_ct_state_root: repr.smt_ct_state_root,
            active_certs: u64_to_usize(repr.active_certs, "active_certs")?,
            revoked_certs: u64_to_usize(repr.revoked_certs, "revoked_certs")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalizedBlockSummaryRepr {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub header_hash: Bytes32,
    #[cbor(key = 4)]
    pub prev_block_hash: Bytes32,
    #[cbor(key = 5)]
    pub state_root: Bytes32,
    #[cbor(key = 6)]
    pub block_mmb_root: Bytes32,
    #[cbor(key = 7)]
    pub block_state_root: Bytes32,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub tx_count: u64,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gas_minted: u64,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gas_consumed: u64,
    #[cbor(key = 11)]
    pub gas_mint_rate_uqtn: u64,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_gas_supply: u64,
    #[cbor(key = 13)]
    pub reserve_rate_uqtn: u64,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gas_mint_burned_uqtn: u64,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub insurance_overflow_burned_uqtn: u64,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub burned_uqtn: u64,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub burn_recycled_uqtn: u64,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub validator_pool_uqtn: u64,
    #[cbor(key = 19)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub signer_pool_uqtn: u64,
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub archive_pool_uqtn: u64,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub treasury_pool_uqtn: u64,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub insurance_pool_uqtn: u64,
    #[cbor(key = 23)]
    pub total_supply_uqtn: u64,
    #[cbor(key = 24)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 25)]
    pub finality_c_tilde: Bytes32,
    #[cbor(key = 26)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub receipt_count: u64,
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[cbor(key = 28)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub gas_refunded: u64,
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub emission_slots: u64,
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "is_empty_bytes")]
    pub ct_mmb_root: ByteBuf,
    #[cbor(key = 32)]
    #[serde(default, skip_serializing_if = "is_empty_bytes")]
    pub system_ops_root: ByteBuf,
    #[cbor(key = 33)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system_op_kinds: Vec<String>,
}

impl StableCodec for FinalizedBlockSummary {
    type Repr = FinalizedBlockSummaryRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        Ok(FinalizedBlockSummaryRepr {
            chain_id: self.chain_id.clone(),
            height: self.height,
            header_hash: decode_hex_array::<32>(&self.header_hash_hex, "header_hash_hex")?,
            prev_block_hash: decode_hex_array::<32>(
                &self.prev_block_hash_hex,
                "prev_block_hash_hex",
            )?,
            state_root: decode_hex_array::<32>(&self.state_root_hex, "state_root_hex")?,
            block_mmb_root: decode_hex_array::<32>(
                &self.block_mmb_root_hex,
                "block_mmb_root_hex",
            )?,
            block_state_root: decode_hex_array::<32>(
                &self.block_state_root_hex,
                "block_state_root_hex",
            )?,
            tx_count: self.tx_count as u64,
            gas_minted: self.gas_minted,
            gas_consumed: self.gas_consumed,
            gas_mint_rate_uqtn: self.gas_mint_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
            gas_mint_burned_uqtn: self.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: self.insurance_overflow_burned_uqtn,
            burned_uqtn: self.burned_uqtn,
            burn_recycled_uqtn: self.burn_recycled_uqtn,
            validator_pool_uqtn: self.validator_pool_uqtn,
            signer_pool_uqtn: self.signer_pool_uqtn,
            archive_pool_uqtn: self.archive_pool_uqtn,
            treasury_pool_uqtn: self.treasury_pool_uqtn,
            insurance_pool_uqtn: self.insurance_pool_uqtn,
            total_supply_uqtn: self.total_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            finality_c_tilde: decode_hex_array::<32>(
                &self.finality_c_tilde_hex,
                "finality_c_tilde_hex",
            )?,
            receipt_count: self.receipt_count as u64,
            note: self.note.clone(),
            timestamp_unix_ms: self.timestamp_unix_ms,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            ct_mmb_root: ByteBuf::from(
                hex::decode(&self.ct_mmb_root_hex)
                    .map_err(|_| "invalid ct_mmb_root_hex".to_string())?,
            ),
            system_ops_root: ByteBuf::from(
                hex::decode(&self.system_ops_root_hex)
                    .map_err(|_| "invalid system_ops_root_hex".to_string())?,
            ),
            system_op_kinds: self.system_op_kinds.clone(),
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(Self {
            chain_id: repr.chain_id,
            height: repr.height,
            header_hash_hex: hex::encode(*repr.header_hash),
            prev_block_hash_hex: hex::encode(*repr.prev_block_hash),
            state_root_hex: hex::encode(*repr.state_root),
            block_mmb_root_hex: hex::encode(*repr.block_mmb_root),
            block_state_root_hex: hex::encode(*repr.block_state_root),
            tx_count: u64_to_usize(repr.tx_count, "tx_count")?,
            gas_minted: repr.gas_minted,
            gas_consumed: repr.gas_consumed,
            gas_mint_rate_uqtn: repr.gas_mint_rate_uqtn,
            total_gas_supply: repr.total_gas_supply,
            reserve_rate_uqtn: repr.reserve_rate_uqtn,
            gas_mint_burned_uqtn: repr.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: repr.insurance_overflow_burned_uqtn,
            burned_uqtn: repr.burned_uqtn,
            burn_recycled_uqtn: repr.burn_recycled_uqtn,
            validator_pool_uqtn: repr.validator_pool_uqtn,
            signer_pool_uqtn: repr.signer_pool_uqtn,
            archive_pool_uqtn: repr.archive_pool_uqtn,
            treasury_pool_uqtn: repr.treasury_pool_uqtn,
            insurance_pool_uqtn: repr.insurance_pool_uqtn,
            total_supply_uqtn: repr.total_supply_uqtn,
            cumulative_burned_uqtn: repr.cumulative_burned_uqtn,
            finality_c_tilde_hex: hex::encode(*repr.finality_c_tilde),
            receipt_count: u64_to_usize(repr.receipt_count, "receipt_count")?,
            note: repr.note,
            timestamp_unix_ms: repr.timestamp_unix_ms,
            gas_refunded: repr.gas_refunded,
            emission_slots: repr.emission_slots,
            ct_mmb_root_hex: hex::encode(&repr.ct_mmb_root),
            system_ops_root_hex: hex::encode(&repr.system_ops_root),
            system_op_kinds: repr.system_op_kinds,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AggregatedVetKdShareRepr {
    /// Tight 52-bit/coeff packed `c1_sum` polynomials (`1,664 B` each).
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub c1_sum_packed: Vec<ByteBuf>,
    /// Tight 52-bit/coeff packed `c2_sum` polynomial (`1,664 B`).
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2_sum_packed: Option<ByteBuf>,
    /// Lossless fallback if any polynomial is non-canonical (`len != 256` or outside `[0, Q_C)`).
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub c1_sum_raw: Vec<WirePoly64>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c2_sum_raw: Option<WirePoly64>,
}

impl StableCodec for AggregatedEncryptedVetKdShare {
    type Repr = AggregatedVetKdShareRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let packed_c1: Option<Vec<ByteBuf>> = self.c1_sum.iter().map(try_pack_poly52).collect();
        let packed_c2 = try_pack_poly52(&self.c2_sum);
        match (packed_c1, packed_c2) {
            (Some(c1_sum_packed), Some(c2_sum_packed)) => Ok(AggregatedVetKdShareRepr {
                c1_sum_packed,
                c2_sum_packed: Some(c2_sum_packed),
                c1_sum_raw: Vec::new(),
                c2_sum_raw: None,
            }),
            _ => Ok(AggregatedVetKdShareRepr {
                c1_sum_packed: Vec::new(),
                c2_sum_packed: None,
                c1_sum_raw: self.c1_sum.clone(),
                c2_sum_raw: Some(self.c2_sum.clone()),
            }),
        }
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        if let Some(c2_packed) = repr.c2_sum_packed {
            let mut c1_sum = Vec::with_capacity(repr.c1_sum_packed.len());
            for b in &repr.c1_sum_packed {
                c1_sum.push(unpack_poly52(b)?);
            }
            let c2_sum = unpack_poly52(&c2_packed)?;
            Ok(Self { c1_sum, c2_sum })
        } else if let Some(c2_sum) = repr.c2_sum_raw {
            Ok(Self {
                c1_sum: repr.c1_sum_raw,
                c2_sum,
            })
        } else {
            Err("AggregatedVetKdShareRepr missing both packed and raw c2_sum".into())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct QueuedThresholdSyscallRepr {
    /// `1` = `VetKdDerive`, `2` = `ThresholdX509Sign`.
    #[cbor(key = 1)]
    pub kind: u8,
    #[cbor(key = 2)]
    pub call_id: u64,
    #[cbor(key = 3)]
    pub enqueued_height: u64,
    #[cbor(key = 4)]
    pub caller_account: AccountId,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_scope: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<PqVetKdCiphertext>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpk: Option<PqTransportPublicKey>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_quorum: Vec<NodeId>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_be: Option<ByteBuf>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tbs_der: Option<ByteBuf>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub paid_gas: u64,
    #[cbor(key = 13)]
    pub execution: Option<crate::threshold::PendingSyscallEntry>,
}

impl StableCodec for QueuedThresholdSyscall {
    type Repr = QueuedThresholdSyscallRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        match self {
            Self::VetKdDerive {
                call_id,
                enqueued_height,
                caller_account,
                enforced_scope,
                identity,
                ciphertext,
                tpk,
                paid_gas,
                execution,
            } => Ok(QueuedThresholdSyscallRepr {
                kind: 1,
                call_id: *call_id,
                enqueued_height: *enqueued_height,
                caller_account: *caller_account,
                enforced_scope: Some(enforced_scope.clone()),
                identity: Some(identity.clone()),
                ciphertext: Some(ciphertext.clone()),
                tpk: Some(tpk.clone()),
                signer_quorum: Vec::new(),
                serial_be: None,
                tbs_der: None,
                paid_gas: *paid_gas,
                execution: execution.clone(),
            }),
            Self::ThresholdX509Sign {
                call_id,
                enqueued_height,
                caller_account,
                signer_quorum,
                serial_be,
                tbs_der,
                paid_gas,
                execution,
            } => Ok(QueuedThresholdSyscallRepr {
                kind: 2,
                call_id: *call_id,
                enqueued_height: *enqueued_height,
                caller_account: *caller_account,
                enforced_scope: None,
                identity: None,
                ciphertext: None,
                tpk: None,
                signer_quorum: signer_quorum.clone(),
                serial_be: Some(serial_be.clone()),
                tbs_der: Some(tbs_der.clone()),
                paid_gas: *paid_gas,
                execution: execution.clone(),
            }),
        }
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        match repr.kind {
            1 => Ok(Self::VetKdDerive {
                call_id: repr.call_id,
                enqueued_height: repr.enqueued_height,
                caller_account: repr.caller_account,
                enforced_scope: repr
                    .enforced_scope
                    .ok_or("VetKdDerive missing enforced_scope")?,
                identity: repr.identity.ok_or("VetKdDerive missing identity")?,
                ciphertext: repr.ciphertext.ok_or("VetKdDerive missing ciphertext")?,
                tpk: repr.tpk.ok_or("VetKdDerive missing tpk")?,
                paid_gas: repr.paid_gas,
                execution: repr.execution,
            }),
            2 => Ok(Self::ThresholdX509Sign {
                call_id: repr.call_id,
                enqueued_height: repr.enqueued_height,
                caller_account: repr.caller_account,
                signer_quorum: repr.signer_quorum,
                serial_be: repr.serial_be.ok_or("ThresholdX509Sign missing serial_be")?,
                tbs_der: repr.tbs_der.ok_or("ThresholdX509Sign missing tbs_der")?,
                paid_gas: repr.paid_gas,
                execution: repr.execution,
            }),
            other => Err(format!("unknown QueuedThresholdSyscall kind {}", other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ThresholdSyscallReceiptRepr {
    /// `1` = `VetKdDerived`, `2` = `X509CertificateIssued`.
    #[cbor(key = 1)]
    pub kind: u8,
    #[cbor(key = 2)]
    pub call_id: u64,
    #[cbor(key = 3)]
    pub completed_height: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced_scope: Option<String>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregated_share: Option<AggregatedVetKdShareRepr>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_bytes: Option<ByteBuf>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_der: Option<ByteBuf>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_slot: Option<u64>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_account: Option<AccountId>,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub refunded_gas: u64,
    #[cbor(key = 13)]
    pub debited_account: Option<AccountId>,
}

impl StableCodec for ThresholdSyscallReceipt {
    type Repr = ThresholdSyscallReceiptRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        match self {
            Self::Expired {
                call_id,
                completed_height,
                caller_account,
                debited_account,
                refunded_gas,
            } => Ok(ThresholdSyscallReceiptRepr {
                kind: 5,
                call_id: *call_id,
                completed_height: *completed_height,
                enforced_scope: None,
                identity: None,
                aggregated_share: None,
                serial_bytes: None,
                cert_der: None,
                winning_slot: None,
                caller_account: Some(*caller_account),
                debited_account: Some(*debited_account),
                error: None,
                refunded_gas: *refunded_gas,
            }),
            Self::CommitteeTestPassed {
                call_id,
                completed_height,
                proof,
            } => Ok(ThresholdSyscallReceiptRepr {
                kind: 6,
                call_id: *call_id,
                completed_height: *completed_height,
                cert_der: Some(proof.to_vec().into()),
                enforced_scope: None,
                identity: None,
                aggregated_share: None,
                serial_bytes: None,
                winning_slot: None,
                caller_account: None,
                debited_account: None,
                error: None,
                refunded_gas: 0,
            }),
            Self::CrlPublished {
                call_id,
                completed_height,
                crl,
                signature,
            } => Ok(ThresholdSyscallReceiptRepr {
                debited_account: None,
                kind: 4,
                call_id: *call_id,
                completed_height: *completed_height,
                enforced_scope: None,
                identity: None,
                aggregated_share: None,
                serial_bytes: None,
                cert_der: Some(ByteBuf::from(
                    cbor2::to_canonical_vec(&(crl, signature)).map_err(|e| e.to_string())?,
                )),
                winning_slot: None,
                caller_account: None,
                error: None,
                refunded_gas: 0,
            }),
            Self::VetKdDerived {
                call_id,
                completed_height,
                enforced_scope,
                identity,
                aggregated_share,
            } => Ok(ThresholdSyscallReceiptRepr {
                debited_account: None,
                kind: 1,
                call_id: *call_id,
                completed_height: *completed_height,
                enforced_scope: Some(enforced_scope.clone()),
                identity: Some(identity.clone()),
                aggregated_share: Some(aggregated_share.to_repr()?),
                serial_bytes: None,
                cert_der: None,
                winning_slot: None,
                caller_account: None,
                error: None,
                refunded_gas: 0,
            }),
            Self::X509CertificateIssued {
                call_id,
                completed_height,
                serial_hex,
                cert_der,
                winning_slot,
            } => Ok(ThresholdSyscallReceiptRepr {
                debited_account: None,
                kind: 2,
                call_id: *call_id,
                completed_height: *completed_height,
                enforced_scope: None,
                identity: None,
                aggregated_share: None,
                serial_bytes: Some(decode_hex_buf(serial_hex, "receipt.serial_hex")?),
                cert_der: Some(cert_der.clone()),
                winning_slot: Some(*winning_slot as u64),
                caller_account: None,
                error: None,
                refunded_gas: 0,
            }),
            Self::SyscallFailed {
                call_id,
                completed_height,
                caller_account,
                debited_account,
                error,
                refunded_gas,
            } => Ok(ThresholdSyscallReceiptRepr {
                debited_account: Some(*debited_account),
                kind: 3,
                call_id: *call_id,
                completed_height: *completed_height,
                enforced_scope: None,
                identity: None,
                aggregated_share: None,
                serial_bytes: None,
                cert_der: None,
                winning_slot: None,
                caller_account: Some(*caller_account),
                error: Some(error.clone()),
                refunded_gas: *refunded_gas,
            }),
        }
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        match repr.kind {
            6 => Ok(Self::CommitteeTestPassed {
                call_id: repr.call_id,
                completed_height: repr.completed_height,
                proof: ByteArray::new(
                    repr.cert_der
                        .ok_or("missing test proof")?
                        .as_slice()
                        .try_into()
                        .map_err(|_| "wrong test digest length")?,
                ),
            }),
            5 => Ok(Self::Expired {
                call_id: repr.call_id,
                completed_height: repr.completed_height,
                caller_account: repr.caller_account.ok_or("missing caller")?,
                debited_account: repr.debited_account.ok_or("missing payer")?,
                refunded_gas: repr.refunded_gas,
            }),
            4 => {
                let (crl, signature): (crate::orders::CrlOrder, ByteBuf) =
                    qtn_zk::threshold::decode(&repr.cert_der.ok_or("no CRL receipt")?, 8192)?;
                if signature.len() != crate::ring::SIG_BYTES {
                    return Err("wrong CRL signature length".into());
                }
                Ok(Self::CrlPublished {
                    call_id: repr.call_id,
                    completed_height: repr.completed_height,
                    crl,
                    signature,
                })
            }
            1 => Ok(Self::VetKdDerived {
                call_id: repr.call_id,
                completed_height: repr.completed_height,
                enforced_scope: repr
                    .enforced_scope
                    .ok_or("VetKdDerived missing enforced_scope")?,
                identity: repr.identity.ok_or("VetKdDerived missing identity")?,
                aggregated_share: AggregatedEncryptedVetKdShare::from_repr(
                    repr.aggregated_share
                        .ok_or("VetKdDerived missing aggregated_share")?,
                )?,
            }),
            2 => Ok(Self::X509CertificateIssued {
                call_id: repr.call_id,
                completed_height: repr.completed_height,
                serial_hex: hex::encode(
                    repr.serial_bytes
                        .ok_or("X509CertificateIssued missing serial_bytes")?,
                ),
                cert_der: repr
                    .cert_der
                    .ok_or("X509CertificateIssued missing cert_der")?,
                winning_slot: u64_to_usize(
                    repr.winning_slot
                        .ok_or("X509CertificateIssued missing winning_slot")?,
                    "winning_slot",
                )?,
            }),
            3 => Ok(Self::SyscallFailed {
                debited_account: repr.debited_account.ok_or("missing payer")?,
                call_id: repr.call_id,
                completed_height: repr.completed_height,
                caller_account: repr
                    .caller_account
                    .ok_or("SyscallFailed missing caller_account")?,
                error: repr.error.ok_or("SyscallFailed missing error")?,
                refunded_gas: repr.refunded_gas,
            }),
            other => Err(format!("unknown ThresholdSyscallReceipt kind {}", other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GasRateStateRepr {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub window_index: u64,
    #[cbor(key = 2)]
    pub mint_rate_uqtn: u64,
    #[cbor(key = 3)]
    pub target_gas_per_window: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub window_gas_minted: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub window_gas_consumed: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub reserve_epoch: u64,
    #[cbor(key = 7)]
    pub reserve_rate_uqtn: u64,
}

impl StableCodec for GasRateState {
    type Repr = GasRateStateRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        Ok(GasRateStateRepr {
            window_index: self.window_index,
            mint_rate_uqtn: self.mint_rate_uqtn,
            target_gas_per_window: self.target_gas_per_window,
            window_gas_minted: self.window_gas_minted,
            window_gas_consumed: self.window_gas_consumed,
            reserve_epoch: self.reserve_epoch,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(Self {
            window_index: repr.window_index,
            mint_rate_uqtn: repr.mint_rate_uqtn,
            target_gas_per_window: repr.target_gas_per_window,
            window_gas_minted: repr.window_gas_minted,
            window_gas_consumed: repr.window_gas_consumed,
            reserve_epoch: repr.reserve_epoch,
            reserve_rate_uqtn: repr.reserve_rate_uqtn,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EmissionEmaStateRepr {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ema_epoch: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub epoch_burned_uqtn: u64,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ema_daily_burned_uqtn: u64,
}

impl StableCodec for EmissionEmaState {
    type Repr = EmissionEmaStateRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        Ok(EmissionEmaStateRepr {
            ema_epoch: self.ema_epoch,
            epoch_burned_uqtn: self.epoch_burned_uqtn,
            ema_daily_burned_uqtn: self.ema_daily_burned_uqtn,
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        Ok(Self {
            ema_epoch: repr.ema_epoch,
            epoch_burned_uqtn: repr.epoch_burned_uqtn,
            ema_daily_burned_uqtn: repr.ema_daily_burned_uqtn,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ChainLedgerSnapshotRepr {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub total_liquid_and_locked_supply_uqtn: u64,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_slashed_uqtn: u64,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<AccountId, AccountStateRepr>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<(AccountId, AccountId, u64)>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cert_owners: BTreeMap<ByteBuf, AccountId>,
    #[cbor(key = 9)]
    pub smt_snapshot: SmtTreeSnapshotRepr,
    #[cbor(key = 10)]
    pub next_call_id: u64,
    #[cbor(key = 32)]
    pub threshold_accounting: crate::threshold::Accounting,
    #[cbor(key = 33)]
    pub threshold_history: crate::threshold_history::History,
    #[cbor(key = 11)]
    pub next_bundle_id: u64,
    #[cbor(key = 12)]
    pub last_block_header_hash: Bytes32,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_summaries: Vec<FinalizedBlockSummaryRepr>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub completed_receipts: BTreeMap<u64, ThresholdSyscallReceiptRepr>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_syscalls: Vec<QueuedThresholdSyscallRepr>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub total_gas_supply: u64,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_gas_minted: u64,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_gas_consumed: u64,
    #[cbor(key = 19)]
    pub gas_rate: GasRateStateRepr,
    #[cbor(key = 20)]
    pub emission_ema: EmissionEmaStateRepr,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reserve_rate_votes: BTreeMap<AccountId, u64>,
    #[cbor(key = 22)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub cumulative_gas_refunded: u64,
    /// On-chain identity registry (`identity_uri -> {1 owner, 2 record_key, 3 registered_height,
    /// 4 updated_height}`).
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identity_registry: BTreeMap<String, IdentityRegistration>,
    /// Wall-clock slot genesis in UNIX ms (`0` = manual clock).
    #[cbor(key = 24)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub clock_genesis_unix_ms: u64,
    #[cbor(key = 25)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub last_block_timestamp_ms: u64,
    /// Staking reward ledger (`{1 pending, 2 validator_carry, 3 signer_carry}`).
    #[cbor(key = 26)]
    #[serde(default)]
    pub staking_rewards: StakingRewardLedger,
    /// Gateway system-operation journal awaiting the next block.
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_system_ops: Vec<SystemOp>,
    /// Consumed on-chain `dACME` attestation digests (`digest -> expires_at_height`, pruned on expiry).
    #[cbor(key = 28)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub used_dacme_attestations: BTreeMap<ByteArray<32>, u64>,
    /// On-chain registered L2 threshold signers (`AccountId -> L2SignerRegistration`).
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub l2_signers: BTreeMap<AccountId, L2SignerRegistration>,
    /// On-chain threshold committee epoch & resharing state per key slot.
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub committee_epochs: BTreeMap<ThresholdKeySlot, CommitteeEpochState>,
    /// Replay-protection set of already-slashed `(key_slot, bundle_id, slot_idx, culprit)` tuples.
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processed_fraud_proofs: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
}

impl StableCodec for ChainLedgerSnapshot {
    type Repr = ChainLedgerSnapshotRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let mut block_summaries = Vec::with_capacity(self.block_summaries.len());
        for s in &self.block_summaries {
            block_summaries.push(s.to_repr()?);
        }
        let mut completed_receipts = BTreeMap::new();
        for (id, r) in &self.completed_receipts {
            completed_receipts.insert(*id, r.to_repr()?);
        }
        let mut pending_syscalls = Vec::with_capacity(self.pending_syscalls.len());
        for c in &self.pending_syscalls {
            pending_syscalls.push(c.to_repr()?);
        }
        Ok(ChainLedgerSnapshotRepr {
            chain_id: self.chain_id.clone(),
            height: self.height,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            accounts: self
                .accounts
                .iter()
                .map(|a| (a.account_id, AccountStateRepr::for_store(a)))
                .collect(),
            delegations: self.delegations.clone(),
            cert_owners: self.cert_owners.iter().cloned().collect(),
            smt_snapshot: self.smt_snapshot.to_repr()?,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            threshold_history: self.threshold_history.clone(),
            next_bundle_id: self.next_bundle_id,
            last_block_header_hash: self.last_block_header_hash,
            block_summaries,
            completed_receipts,
            pending_syscalls,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            gas_rate: self.gas_rate.to_repr()?,
            emission_ema: self.emission_ema.to_repr()?,
            reserve_rate_votes: self.reserve_rate_votes.iter().cloned().collect(),
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            identity_registry: self.identity_registry.iter().cloned().collect(),
            clock_genesis_unix_ms: self.clock_genesis_unix_ms,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            staking_rewards: self.staking_rewards.clone(),
            pending_system_ops: self.pending_system_ops.clone(),
            used_dacme_attestations: self.used_dacme_attestations.iter().cloned().collect(),
            l2_signers: self.l2_signers.iter().cloned().collect(),
            committee_epochs: self.committee_epochs.iter().cloned().collect(),
            processed_fraud_proofs: self.processed_fraud_proofs.clone(),
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let mut accounts = Vec::with_capacity(repr.accounts.len());
        for (id, a) in repr.accounts {
            accounts.push(a.into_account(id)?);
        }
        let mut block_summaries = Vec::with_capacity(repr.block_summaries.len());
        for s in repr.block_summaries {
            block_summaries.push(FinalizedBlockSummary::from_repr(s)?);
        }
        let mut completed_receipts = Vec::with_capacity(repr.completed_receipts.len());
        for (id, r) in repr.completed_receipts {
            completed_receipts.push((id, ThresholdSyscallReceipt::from_repr(r)?));
        }
        let mut pending_syscalls = Vec::with_capacity(repr.pending_syscalls.len());
        for c in repr.pending_syscalls {
            pending_syscalls.push(QueuedThresholdSyscall::from_repr(c)?);
        }
        Ok(Self {
            chain_id: repr.chain_id,
            height: repr.height,
            total_liquid_and_locked_supply_uqtn: repr.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: repr.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: repr.cumulative_slashed_uqtn,
            accounts,
            delegations: repr.delegations,
            cert_owners: repr.cert_owners.into_iter().collect(),
            smt_snapshot: SmtTreeSnapshot::from_repr(repr.smt_snapshot)?,
            next_call_id: repr.next_call_id,
            threshold_accounting: repr.threshold_accounting,
            threshold_history: repr.threshold_history,
            next_bundle_id: repr.next_bundle_id,
            last_block_header_hash: repr.last_block_header_hash,
            block_summaries,
            completed_receipts,
            pending_syscalls,
            total_gas_supply: repr.total_gas_supply,
            cumulative_gas_minted: repr.cumulative_gas_minted,
            cumulative_gas_consumed: repr.cumulative_gas_consumed,
            gas_rate: GasRateState::from_repr(repr.gas_rate)?,
            emission_ema: EmissionEmaState::from_repr(repr.emission_ema)?,
            reserve_rate_votes: repr.reserve_rate_votes.into_iter().collect(),
            cumulative_gas_refunded: repr.cumulative_gas_refunded,
            identity_registry: repr.identity_registry.into_iter().collect(),
            clock_genesis_unix_ms: repr.clock_genesis_unix_ms,
            last_block_timestamp_ms: repr.last_block_timestamp_ms,
            staking_rewards: repr.staking_rewards,
            pending_system_ops: repr.pending_system_ops,
            used_dacme_attestations: repr.used_dacme_attestations.into_iter().collect(),
            l2_signers: repr.l2_signers.into_iter().collect(),
            committee_epochs: repr.committee_epochs.into_iter().collect(),
            processed_fraud_proofs: repr.processed_fraud_proofs,
        })
    }
}

// =============================================================================
// 4. ACME Metadata & Gateway Snapshot (`<data_dir>/state.cbor`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAccountMetaRepr {
    #[cbor(key = 1)]
    pub active_cred_id: String,
    #[cbor(key = 2)]
    pub thumbprint: String,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    /// `None` = `Valid`, `Some(1)` = `Deactivated`.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u8>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeOrderRepr {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub domains: Vec<String>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri_sans: Vec<String>,
    #[cbor(key = 4)]
    pub profile_name: String,
    #[cbor(key = 5)]
    pub status: String,
    #[cbor(key = 6)]
    pub expires_rfc3339: String,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authz_ids: Vec<String>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial: Option<ByteBuf>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_cert_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedNodeAcmeAttestationRepr {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub order_id: String,
    #[cbor(key = 3)]
    pub domain: String,
    #[cbor(key = 4)]
    pub verified_key_auth: String,
    #[cbor(key = 5)]
    pub node_sig: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AcmeAuthzRepr {
    #[cbor(key = 1)]
    pub order_id: String,
    #[cbor(key = 2)]
    pub account_id: AccountId,
    #[cbor(key = 3)]
    pub domain: String,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub wildcard: bool,
    #[cbor(key = 5)]
    pub status: String,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_chall_id: Option<String>,
    #[cbor(key = 7)]
    pub dns_chall_id: String,
    #[cbor(key = 8)]
    pub token: String,
    #[cbor(key = 9)]
    pub http_chall_status: String,
    #[cbor(key = 10)]
    pub dns_chall_status: String,
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<SignedNodeAcmeAttestationRepr>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub caa_checked_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CertAriMetaRepr {
    #[cbor(key = 1)]
    pub serial_be: ByteBuf,
    #[cbor(key = 2)]
    pub cert_id: String,
    #[cbor(key = 3)]
    pub ari_cert_id: String,
    #[cbor(key = 4)]
    pub profile_name: String,
    #[cbor(key = 5)]
    pub not_before_unix: u64,
    #[cbor(key = 6)]
    pub not_after_unix: u64,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "is_false")]
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewaySnapshotRepr {
    #[cbor(key = 1)]
    pub schema_version: u32,
    #[cbor(key = 2)]
    pub root_cert_der: ByteBuf,
    #[cbor(key = 3)]
    pub ica_cert_der: ByteBuf,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "is_empty_bytes")]
    pub latest_crl_der: ByteBuf,
    #[cbor(key = 5)]
    pub latest_mtc_tree_head: SignedMtcTreeHeadRepr,
    #[cbor(key = 6)]
    pub mtc_window_id: u64,
    #[cbor(key = 7)]
    pub next_vetkd_session: u64,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sponsor_accounts: BTreeMap<String, AccountId>,
// Keys 9/10 (gateway-local ICCSA index/owners) retired in schema 7: identities live in the
    // on-chain identity registry (`chain_snapshot`, ledger key 23).
    #[cbor(key = 11)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<PkiBlockHeaderRepr>,
    #[cbor(key = 12)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<AccountId, AcmeAccountMetaRepr>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub orders: BTreeMap<String, AcmeOrderRepr>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub authzs: BTreeMap<String, AcmeAuthzRepr>,
    /// `chall_id -> (authz_id, kind_code)` where `1 = "http-01"`, `2 = "dns-01"`.
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub chall_to_authz: BTreeMap<String, (String, u8)>,
    /// Stores only leaf X.509 DER bytes (`~6 KB`) instead of repeated 3-cert PEM chains (`~24 KB`).
    /// Reconstructed on load using `ica_cert_der` + `root_cert_der`.
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub issued_certs_leaf_der: BTreeMap<String, ByteBuf>,
    #[cbor(key = 17)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cert_id_to_account: BTreeMap<String, AccountId>,
    #[cbor(key = 18)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_ari_meta: Vec<CertAriMetaRepr>,
    #[cbor(key = 19)]
    pub chain_snapshot: ChainLedgerSnapshotRepr,
    /// Last issued CRL number (RFC 5280 §5.2.3 strict monotonicity across restarts/clock steps).
    #[cbor(key = 20)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub last_crl_number: u64,
    /// `thisUpdate` (UNIX s) of `latest_crl_der`, avoiding redundant re-signs across restarts.
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub crl_this_update_unix: u64,
}

fn encode_chall_kind(kind: &str) -> Result<u8, String> {
    match kind {
        "http-01" => Ok(1),
        "dns-01" => Ok(2),
        other => Err(format!("unknown ACME challenge kind '{}'", other)),
    }
}

fn decode_chall_kind(code: u8) -> Result<String, String> {
    match code {
        1 => Ok("http-01".to_string()),
        2 => Ok("dns-01".to_string()),
        other => Err(format!("unknown ACME challenge kind code {}", other)),
    }
}

impl StableCodec for GatewayPersistentSnapshot {
    type Repr = GatewaySnapshotRepr;

    fn to_repr(&self) -> Result<Self::Repr, String> {
        let mut blocks = Vec::with_capacity(self.blocks.len());
        for b in &self.blocks {
            blocks.push(b.to_repr()?);
        }

        let accounts = self
            .accounts
            .iter()
            .map(|a| {
                let status = match a.status {
                    AcmeAccountStatus::Valid => None,
                    AcmeAccountStatus::Deactivated => Some(1),
                };
                (
                    a.account_id,
                    AcmeAccountMetaRepr {
                        active_cred_id: a.active_cred_id.clone(),
                        thumbprint: a.thumbprint.clone(),
                        contacts: a.contacts.clone(),
                        status,
                        sponsor_id: a.sponsor_id.clone(),
                    },
                )
            })
            .collect();

        let mut orders = BTreeMap::new();
        for o in &self.orders {
            let cert_serial = match &o.cert_serial_hex {
                Some(h) => Some(decode_hex_buf(h, "order.cert_serial_hex")?),
                None => None,
            };
            orders.insert(
                o.order_id.clone(),
                AcmeOrderRepr {
                    account_id: o.account_id,
                    domains: o.domains.clone(),
                    uri_sans: o.uri_sans.clone(),
                    profile_name: o.profile_name.clone(),
                    status: o.status.clone(),
                    expires_rfc3339: o.expires_rfc3339.clone(),
                    authz_ids: o.authz_ids.clone(),
                    cert_id: o.cert_id.clone(),
                    cert_serial,
                    ari_cert_id: o.ari_cert_id.clone(),
                },
            );
        }

        let mut authzs = BTreeMap::new();
        for a in &self.authzs {
            let mut attestations = Vec::with_capacity(a.attestations.len());
            for att in &a.attestations {
                attestations.push(SignedNodeAcmeAttestationRepr {
                    node_id: att.node_id,
                    order_id: att.order_id.clone(),
                    domain: att.domain.clone(),
                    verified_key_auth: att.verified_key_auth.clone(),
                    node_sig: decode_hex_buf(&att.node_sig_hex, "attestation.node_sig_hex")?,
                });
            }
            authzs.insert(
                a.authz_id.clone(),
                AcmeAuthzRepr {
                    order_id: a.order_id.clone(),
                    account_id: a.account_id,
                    domain: a.domain.clone(),
                    wildcard: a.wildcard,
                    status: a.status.clone(),
                    http_chall_id: a.http_chall_id.clone(),
                    dns_chall_id: a.dns_chall_id.clone(),
                    token: a.token.clone(),
                    http_chall_status: a.http_chall_status.clone(),
                    dns_chall_status: a.dns_chall_status.clone(),
                    attestations,
                    caa_checked_unix: a.caa_checked_unix,
                },
            );
        }

        let mut chall_to_authz = BTreeMap::new();
        for (cid, (aid, kind)) in &self.chall_to_authz {
            chall_to_authz.insert(cid.clone(), (aid.clone(), encode_chall_kind(kind)?));
        }

        let mut issued_certs_leaf_der = BTreeMap::new();
        for (cert_id, pem_chain) in &self.issued_certs_pem_chain {
            let (label, leaf_der) = from_pem(pem_chain)
                .map_err(|e| format!("extract leaf DER for cert '{}': {}", cert_id, e))?;
            if label != "CERTIFICATE" {
                return Err(format!(
                    "unexpected PEM label '{}' for cert '{}' (expected CERTIFICATE)",
                    label, cert_id
                ));
            }
            issued_certs_leaf_der.insert(cert_id.clone(), ByteBuf::from(leaf_der));
        }

        let cert_ari_meta = self
            .cert_ari_meta
            .iter()
            .map(|m| CertAriMetaRepr {
                serial_be: m.serial_be.clone(),
                cert_id: m.cert_id.clone(),
                ari_cert_id: m.ari_cert_id.clone(),
                profile_name: m.profile_name.clone(),
                not_before_unix: m.not_before_unix,
                not_after_unix: m.not_after_unix,
                revoked: m.revoked,
            })
            .collect();

        Ok(GatewaySnapshotRepr {
            schema_version: self.schema_version,
            root_cert_der: self.root_cert_der.clone(),
            ica_cert_der: self.ica_cert_der.clone(),
            latest_crl_der: self.latest_crl_der.clone(),
            latest_mtc_tree_head: self.latest_mtc_tree_head.to_repr()?,
            mtc_window_id: self.mtc_window_id,
            next_vetkd_session: self.next_vetkd_session,
            sponsor_accounts: self.sponsor_accounts.iter().cloned().collect(),
            blocks,
            accounts,
            orders,
            authzs,
            chall_to_authz,
            issued_certs_leaf_der,
            cert_id_to_account: self.cert_id_to_account.iter().cloned().collect(),
            cert_ari_meta,
            chain_snapshot: self.chain_snapshot.to_repr()?,
            last_crl_number: self.last_crl_number,
            crl_this_update_unix: self.crl_this_update_unix,
        })
    }

    fn from_repr(repr: Self::Repr) -> Result<Self, String> {
        let mut blocks = Vec::with_capacity(repr.blocks.len());
        for b in repr.blocks {
            blocks.push(PkiBlockHeader::from_repr(b)?);
        }

        let mut accounts = Vec::with_capacity(repr.accounts.len());
        for (account_id, a) in repr.accounts {
            let status = match a.status {
                None => AcmeAccountStatus::Valid,
                Some(1) => AcmeAccountStatus::Deactivated,
                Some(other) => return Err(format!("unknown ACME account status code {}", other)),
            };
            accounts.push(AcmeAccountMeta {
                account_id,
                active_cred_id: a.active_cred_id,
                thumbprint: a.thumbprint,
                contacts: a.contacts,
                status,
                sponsor_id: a.sponsor_id,
            });
        }

        let orders = repr
            .orders
            .into_iter()
            .map(|(order_id, o)| AcmeOrder {
                order_id,
                account_id: o.account_id,
                domains: o.domains,
                uri_sans: o.uri_sans,
                profile_name: o.profile_name,
                status: o.status,
                expires_rfc3339: o.expires_rfc3339,
                authz_ids: o.authz_ids,
                cert_id: o.cert_id,
                cert_serial_hex: o.cert_serial.map(|s| hex::encode(&s)),
                ari_cert_id: o.ari_cert_id,
            })
            .collect();

        let authzs = repr
            .authzs
            .into_iter()
            .map(|(authz_id, a)| AcmeAuthz {
                authz_id,
                order_id: a.order_id,
                account_id: a.account_id,
                domain: a.domain,
                wildcard: a.wildcard,
                status: a.status,
                http_chall_id: a.http_chall_id,
                dns_chall_id: a.dns_chall_id,
                token: a.token,
                http_chall_status: a.http_chall_status,
                dns_chall_status: a.dns_chall_status,
                attestations: a
                    .attestations
                    .into_iter()
                    .map(|att| SignedNodeAcmeAttestation {
                        node_id: att.node_id,
                        order_id: att.order_id,
                        domain: att.domain,
                        verified_key_auth: att.verified_key_auth,
                        node_sig_hex: hex::encode(&att.node_sig),
                    })
                    .collect(),
                caa_checked_unix: a.caa_checked_unix,
            })
            .collect();

        let mut chall_to_authz = Vec::with_capacity(repr.chall_to_authz.len());
        for (cid, (aid, code)) in repr.chall_to_authz {
            chall_to_authz.push((cid, (aid, decode_chall_kind(code)?)));
        }

        let ica_pem = to_pem("CERTIFICATE", &repr.ica_cert_der);
        let root_pem = to_pem("CERTIFICATE", &repr.root_cert_der);
        let issued_certs_pem_chain = repr
            .issued_certs_leaf_der
            .into_iter()
            .map(|(cert_id, leaf_der)| {
                let full_chain = format!(
                    "{}{}{}",
                    to_pem("CERTIFICATE", &leaf_der),
                    ica_pem,
                    root_pem
                );
                (cert_id, full_chain)
            })
            .collect();

        let cert_ari_meta = repr
            .cert_ari_meta
            .into_iter()
            .map(|m| CertAriMeta {
                serial_be: m.serial_be,
                cert_id: m.cert_id,
                ari_cert_id: m.ari_cert_id,
                profile_name: m.profile_name,
                not_before_unix: m.not_before_unix,
                not_after_unix: m.not_after_unix,
                revoked: m.revoked,
            })
            .collect();

        Ok(Self {
            schema_version: repr.schema_version,
            root_cert_der: repr.root_cert_der,
            ica_cert_der: repr.ica_cert_der,
            latest_crl_der: repr.latest_crl_der,
            latest_mtc_tree_head: SignedMtcTreeHead::from_repr(repr.latest_mtc_tree_head)?,
            mtc_window_id: repr.mtc_window_id,
            next_vetkd_session: repr.next_vetkd_session,
            sponsor_accounts: repr.sponsor_accounts.into_iter().collect(),
            blocks,
            accounts,
            orders,
            authzs,
            chall_to_authz,
            issued_certs_pem_chain,
            cert_id_to_account: repr.cert_id_to_account.into_iter().collect(),
            cert_ari_meta,
            chain_snapshot: ChainLedgerSnapshot::from_repr(repr.chain_snapshot)?,
            last_crl_number: repr.last_crl_number,
            crl_this_update_unix: repr.crl_this_update_unix,
        })
    }
}
