//! Atomic RFC 8949 Canonical CBOR Disk Persistence (`cbor2`, `schema_version = 20`).
//!
//! Persists single-host Devnet state across restarts so Root/ICA certificates, Passkey accounts,
//! `QTN` balances, pure-BME `Gas` balances & rate controller state, delegations, SMT-CT transparency tree,
//! CRL, rolling MTC tree head, ACME accounts/orders/certificates, `PQ-ICCSA` registry, and
//! monotonically increasing `next_bundle_id` / `next_vetkd_session` survive process restarts.
//!
//! Per-replica consumed nonce tombstones live in separate `fsync`ed append-only WAL files at
//! `<data_dir>/wal/replica-{id}.wal` so no pre-signature nonce bundle can ever be reused even
//! after an abrupt crash.
//!
//! > **Devnet Keystore Notice**: `<data_dir>/devnet_keys.cbor` stores a single-host 32-byte
//! > deterministic genesis seed (created `0o600` on Unix) so the prototype reloads the same
//! > CA/committee keys across restarts, plus the Root/ICA certificates produced by the ONE-TIME
//! > genesis signing ceremony (restarts restore them instead of re-signing). Every key component
//! > is derived from its own domain-separated sub-seed and every signing nonce is hedged with
//! > fresh OS entropy (`ring::hedged_rng`), so replaying the seed can never reuse a nonce.
//! > Production mainnet deployments MUST isolate each validator's key share on separate
//! > machines / FIPS 140-3 Level 3 HSMs.

use crate::pki_chain::GenesisCertificates;
use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec, StableCodec};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

/// Clean-Slate V3.5 / RFC-004 (`L1HeaderTiledLog` RFC 9162 block header transparency log,
/// `SimplexHeader`, surgical PQ detached witnesses & `CanonicalTxEntry::tx_id() == signing_digest()`,
/// intra-block RFC 9162 subtrees, two-layer asymmetric `FinalityAggregateAir` landmarks, and
/// `Accept: application/cbor` 0-signature `"simplex-landmark"` proofs). Version 23 commits
/// `StrongBeacon` seeds by ciphertext digest (`BBUF` key 5, compact seed entries and signing
/// digests) and adds expiring dACME sampling checkpoints under `NS_BEACON`.
pub const STORAGE_SCHEMA_VERSION: u32 = 23;

/// `<data_dir>/devnet_keys.cbor` (encoded via `stable_codec::DevnetKeystoreRepr`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetKeystoreFile {
    pub schema_version: u32,
    pub warning: String,
    pub genesis_seed: ByteArray<32>,
    /// DER Root CA certificate from the one-time genesis ceremony (empty until signed).
    pub root_cert_der: ByteBuf,
    /// DER Issuing CA certificate from the one-time genesis ceremony (empty until signed).
    pub ica_cert_der: ByteBuf,
}

impl DevnetKeystoreFile {
    /// Returns the persisted genesis certificates if the ceremony already ran.
    pub fn genesis_certificates(&self) -> Option<GenesisCertificates> {
        if self.root_cert_der.is_empty() || self.ica_cert_der.is_empty() {
            return None;
        }
        Some(GenesisCertificates {
            root_cert_der: self.root_cert_der.to_vec(),
            ica_cert_der: self.ica_cert_der.to_vec(),
        })
    }
}

impl Drop for DevnetKeystoreFile {
    fn drop(&mut self) {
        (*self.genesis_seed).zeroize();
    }
}

/// Creates `path` for writing. With `restrictive_mode` on Unix the file is created with mode
/// `0o600` atomically at `open(2)` time (no world-readable window before a later `chmod`).
fn create_private_or_default(path: &Path, restrictive_mode: bool) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if restrictive_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = restrictive_mode;
    let f = opts.open(path)?;
    #[cfg(unix)]
    if restrictive_mode {
        // A pre-existing file keeps its old mode under `O_CREAT`; force-tighten it as well.
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(f)
}

/// Atomically writes `data` to `path` via a sibling `.tmp` file + `sync_all()` + `rename()`
/// (+ best-effort parent directory `fsync` on Unix so the rename itself is durable).
pub fn atomic_write_bytes(path: &Path, data: &[u8], restrictive_mode: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create directory {}: {}", parent.display(), e))?;
    }
    let tmp_path = path.with_extension("cbor.tmp");
    {
        let mut f = create_private_or_default(&tmp_path, restrictive_mode)
            .map_err(|e| format!("create temp file {}: {}", tmp_path.display(), e))?;
        f.write_all(data)
            .map_err(|e| format!("write temp file {}: {}", tmp_path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("fsync temp file {}: {}", tmp_path.display(), e))?;
    }
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("rename {} -> {}: {}", tmp_path.display(), path.display(), e))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Encodes `value` as RFC 8949 canonical CBOR (`cbor2`) and atomically persists it to `path`.
pub fn save_cbor_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    restrictive_mode: bool,
) -> Result<(), String> {
    let mut bytes = cbor2::to_canonical_vec(value)
        .map_err(|e| format!("CBOR encode {}: {}", path.display(), e))?;
    let result = atomic_write_bytes(path, &bytes, restrictive_mode);
    if restrictive_mode {
        bytes.zeroize();
    }
    result
}

/// Reads and decodes a CBOR file if it exists; returns `Ok(None)` if not found.
pub fn load_cbor_if_exists<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let val: T = cbor2::from_slice(&bytes)
        .map_err(|e| format!("CBOR decode {}: {}", path.display(), e))?;
    Ok(Some(val))
}

/// Encodes `value` via its compact [`StableCodec::Repr`] into canonical RFC 8949 CBOR
/// (`cbor2`) and atomically persists it to `path`.
#[inline(never)]
pub fn save_compact_cbor_atomic<T: StableCodec>(
    path: &Path,
    value: &T,
    restrictive_mode: bool,
) -> Result<(), String> {
    let bytes = to_canonical_compact_vec(value)
        .map_err(|e| format!("compact CBOR encode {}: {}", path.display(), e))?;
    atomic_write_bytes(path, &bytes, restrictive_mode)
}

/// Reads and decodes a compact [`StableCodec`] CBOR file if it exists; returns `Ok(None)` if not found.
#[inline(never)]
pub fn load_compact_cbor_if_exists<T: StableCodec>(path: &Path) -> Result<Option<T>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|e| format!("read {}: {}", path.display(), e))?;
    let val = from_compact_slice(&bytes)
        .map_err(|e| format!("compact CBOR decode {}: {}", path.display(), e))?;
    Ok(Some(val))
}

/// Loads or initializes `<data_dir>/devnet_keys.cbor` (`0o600` on Unix) and ensures
/// `<data_dir>/wal/` exists. Returns `(keystore, was_created_fresh)`.
pub fn load_or_create_devnet_keystore(
    data_dir: &Path,
    rng: &mut impl RngExt,
) -> Result<(DevnetKeystoreFile, bool), String> {
    let key_path = devnet_keystore_path(data_dir);
    if let Some(existing) = load_compact_cbor_if_exists::<DevnetKeystoreFile>(&key_path)? {
        if existing.schema_version != STORAGE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported devnet_keys.cbor schema_version {} (expected {}; start from a clean --data-dir)",
                existing.schema_version, STORAGE_SCHEMA_VERSION
            ));
        }
        if !data_dir.join("wal").is_dir() {
            return Err("missing WAL for existing signing keys".into());
        }
        return Ok((existing, false));
    }
    if data_dir.exists()
        && fs::read_dir(data_dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err("fresh genesis requires an empty data directory".into());
    }
    fs::create_dir_all(data_dir.join("wal"))
        .map_err(|e| format!("create wal dir in {}: {}", data_dir.display(), e))?;
    let mut seed = [0u8; 32];
    rng.fill(&mut seed);
    let file = DevnetKeystoreFile {
        schema_version: STORAGE_SCHEMA_VERSION,
        warning: "SINGLE-HOST DEVNET KEYSTORE ONLY — NOT FOR PRODUCTION OR REAL FUNDS".into(),
        genesis_seed: ByteArray::new(seed),
        root_cert_der: ByteBuf::new(),
        ica_cert_der: ByteBuf::new(),
    };
    seed.zeroize();
    save_compact_cbor_atomic(&key_path, &file, true)?;
    Ok((file, true))
}

/// Records the genesis Root/ICA certificates inside `devnet_keys.cbor` (atomic, `0o600`).
pub fn persist_genesis_certificates(
    data_dir: &Path,
    keystore: &mut DevnetKeystoreFile,
    certs: &GenesisCertificates,
) -> Result<(), String> {
    keystore.root_cert_der = ByteBuf::from(certs.root_cert_der.clone());
    keystore.ica_cert_der = ByteBuf::from(certs.ica_cert_der.clone());
    save_compact_cbor_atomic(&devnet_keystore_path(data_dir), keystore, true)
}

/// Backwards-compatible helper returning only `(genesis_seed, was_created_fresh)`.
pub fn load_or_create_devnet_seed(
    data_dir: &Path,
    rng: &mut impl RngExt,
) -> Result<([u8; 32], bool), String> {
    let (ks, fresh) = load_or_create_devnet_keystore(data_dir, rng)?;
    Ok((ks.genesis_seed.into_array(), fresh))
}

pub fn devnet_keystore_path(data_dir: &Path) -> PathBuf {
    data_dir.join("devnet_keys.cbor")
}

pub fn replica_wal_path(data_dir: &Path, node_id: u32) -> PathBuf {
    data_dir.join("wal").join(format!("replica-{}.wal", node_id))
}

pub fn root_replica_wal_path(data_dir: &Path, node_id: u32) -> PathBuf {
    data_dir
        .join("wal")
        .join(format!("root-replica-{}.wal", node_id))
}

pub fn replica_vault_path(data_dir: &Path, role: &str, node_id: u32) -> PathBuf {
    data_dir
        .join("replicas")
        .join(format!("{}-replica-{}.cbor", role, node_id))
}

pub fn committee_transcripts_path(data_dir: &Path) -> PathBuf {
    data_dir.join("replicas").join("committee_transcripts.cbor")
}

pub fn state_snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join("state.cbor")
}
