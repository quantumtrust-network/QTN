//! Isolated Encrypted Local Vault (`signer_vault.enc`) & `fsync`ed WAL Tombstones for Standalone
//! `qtn-signer` L2 Threshold & `PQ-vetKD` Replicas (`RFC-001` §4.2).
//!
//! - **Zero Master Seed**: Never reads or holds `devnet_keys.cbor` or any peer's secret share.
//! - Stores strictly THIS replica's own `ML-DSA-65` identity seed, FIPS 203 `ML-KEM-768`
//!   decapsulation key, current epoch threshold share + Pedersen blind + Poseidon2 blinding salt
//!   `rho_i^(e)`, and this replica's own pairwise PRF seeds.
//! - Encrypts the canonical CBOR vault payload with `ChaCha20-Poly1305` keyed via a hardened
//!   iterative SHA3-256 KDF (`100,000` rounds, unique 16-byte random salt, 12-byte random nonce,
//!   header bound as AEAD AAD) and persists atomically with Unix mode `0o600` (`.tmp + fsync +
//!   rename`).
//! - Zeroizes all secret material on drop and on epoch rotation (`rotate_epoch`).
//! - Maintains a per-replica `fsync`ed append-only WAL at `<vault_dir>/wal/signer-{node_id}.wal`
//!   preventing nonce bundle or `PQ-vetKD` session reuse across restarts or crashes.

use cbor2::Cbor;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use fips203::ml_kem_768;
use fips203::traits::{KeyGen as KemKeyGen, SerDes as KemSerDes};
use qtn_core::{
    committee::ThresholdKeySlot,
    ring::{os_seeded_rng, Poly, K, L, Q},
    shamir::{NodeId, PairwisePrfBook},
    storage::atomic_write_bytes,
};
use rand::RngExt;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const VAULT_MAGIC: &[u8; 8] = b"QTNVLT01";
const VAULT_FORMAT_VERSION: u16 = 1;
const VAULT_HEADER_LEN: usize = 8 + 2 + 16 + 12; // magic + version + salt + nonce = 38 B
const VAULT_KDF_ROUNDS: u32 = 100_000;

/// Plaintext payload stored inside `signer_vault.enc` (strictly zeroized on drop; `Debug` redacts
/// every secret field).
#[derive(Clone, PartialEq, Eq, Cbor)]
pub struct SignerVaultData {
    #[cbor(key = 1)]
    pub node_id: NodeId,
    #[cbor(key = 2)]
    pub key_slot: ThresholdKeySlot,
    #[cbor(key = 3)]
    pub epoch: u64,
    /// Persistent `ML-DSA-65` identity seed (`32 B`) for `COSE_Sign1` and P2P PQ-mTLS.
    #[cbor(key = 4)]
    pub auth_sk_seed: ByteArray<32>,
    /// Persistent FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
    #[cbor(key = 5)]
    pub kem_ek: ByteBuf,
    /// Persistent FIPS 203 `ML-KEM-768` decapsulation key (`2,400 B`).
    #[cbor(key = 6)]
    pub kem_dk: ByteBuf,
    /// Current epoch canonical share coefficients (`1,280` mod `q` for `Root`/`Ica`, or `5,120`
    /// mod `Q_C` for `VetKd`).
    #[cbor(key = 7)]
    pub share_coeffs: Vec<u64>,
    /// Optional Pedersen blinding vector coefficients (`1,536` mod `q` for `ML-DSA-65`).
    #[cbor(key = 8)]
    pub blind_coeffs: Vec<u64>,
    /// Private 32-byte blinding salt `rho_i^(e)` opening on-chain Poseidon2 commitment `C_i^(e)`.
    #[cbor(key = 9)]
    pub share_salt: ByteArray<32>,
    /// Only THIS replica's shared pairwise PRF seeds (`peer_id -> 32 B seed`).
    #[cbor(key = 10)]
    pub pairwise_seeds: BTreeMap<NodeId, ByteArray<32>>,
}

impl std::fmt::Debug for SignerVaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerVaultData")
            .field("node_id", &self.node_id)
            .field("key_slot", &self.key_slot)
            .field("epoch", &self.epoch)
            .field("share_coeffs_len", &self.share_coeffs.len())
            .field("pairwise_peers", &self.pairwise_seeds.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl Drop for SignerVaultData {
    fn drop(&mut self) {
        (*self.auth_sk_seed).zeroize();
        self.kem_dk.as_mut().zeroize();
        self.share_coeffs.zeroize();
        self.blind_coeffs.zeroize();
        (*self.share_salt).zeroize();
        for seed in self.pairwise_seeds.values_mut() {
            (**seed).zeroize();
        }
    }
}

impl SignerVaultData {
    /// Generates a fresh standalone `qtn-signer` vault identity (independent `ML-DSA-65` +
    /// `ML-KEM-768` keypairs) with zero reliance on any shared genesis seed.
    pub fn generate_fresh(
        node_id: NodeId,
        key_slot: ThresholdKeySlot,
        epoch: u64,
        share_coeffs: Vec<u64>,
        blind_coeffs: Vec<u64>,
        pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
    ) -> Self {
        let mut rng = os_seeded_rng();
        let mut auth_seed = Zeroizing::new([0u8; 32]);
        let mut kem_d = Zeroizing::new([0u8; 32]);
        let mut kem_z = Zeroizing::new([0u8; 32]);
        let mut share_salt = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *auth_seed);
        rng.fill(&mut *kem_d);
        rng.fill(&mut *kem_z);
        rng.fill(&mut *share_salt);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(*kem_d, *kem_z);
        Self {
            node_id,
            key_slot,
            epoch,
            auth_sk_seed: ByteArray::new(*auth_seed),
            kem_ek: ByteBuf::from(ek.into_bytes().to_vec()),
            kem_dk: ByteBuf::from(dk.into_bytes().to_vec()),
            share_coeffs,
            blind_coeffs,
            share_salt: ByteArray::new(*share_salt),
            pairwise_seeds: pairwise_seeds
                .into_iter()
                .map(|(k, v)| (k, ByteArray::new(v)))
                .collect(),
        }
    }

    /// Reconstructs this replica's `ML-DSA-65` `[Poly; L]` secret share from `share_coeffs`.
    pub fn mldsa_s1_share(&self) -> Result<[Poly; L], String> {
        qtn_core::committee::mldsa_share_from_u64(&self.share_coeffs)
    }

    /// Reconstructs this replica's `[Poly; K]` Pedersen blind vector from `blind_coeffs`.
    pub fn mldsa_s1_blind(&self) -> Result<[Poly; K], String> {
        if self.blind_coeffs.len() != K * 256 {
            return Err(format!(
                "invalid blind_coeffs length: expected {}, got {}",
                K * 256,
                self.blind_coeffs.len()
            ));
        }
        for &c in &self.blind_coeffs {
            if c >= Q as u64 {
                return Err("non-canonical blind coefficient >= Q".into());
            }
        }
        Ok(core::array::from_fn(|k| {
            Poly(core::array::from_fn(|n| self.blind_coeffs[k * 256 + n] as i32))
        }))
    }

    /// Reconstructs this replica's [`PairwisePrfBook`] from its local `pairwise_seeds`.
    pub fn pairwise_prf_book(&self) -> PairwisePrfBook {
        PairwisePrfBook {
            peer_seeds: self
                .pairwise_seeds
                .iter()
                .map(|(&id, s)| (id, **s))
                .collect(),
        }
    }
}

fn derive_vault_key(passphrase: &[u8], salt: &[u8; 16], rounds: u32) -> Zeroizing<[u8; 32]> {
    let mut state = Zeroizing::new([0u8; 32]);
    let mut h = Sha3_256::new();
    h.update(b"QTN-SIGNER-VAULT-KDF-V1|");
    h.update(salt);
    h.update((passphrase.len() as u64).to_be_bytes());
    h.update(passphrase);
    state.copy_from_slice(&h.finalize());

    for round in 0..rounds {
        let mut rh = Sha3_256::new();
        rh.update(b"QTN-SIGNER-VAULT-KDF-ROUND|");
        rh.update(round.to_be_bytes());
        rh.update(salt);
        rh.update(&*state);
        state.copy_from_slice(&rh.finalize());
    }
    state
}

/// Encrypts `data` into the canonical `signer_vault.enc` wire format with fresh random salt & nonce.
pub fn encrypt_vault_bytes(
    data: &SignerVaultData,
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    let mut rng = os_seeded_rng();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt);
    rng.fill(&mut nonce_bytes);

    let mut header = Vec::with_capacity(VAULT_HEADER_LEN);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&VAULT_FORMAT_VERSION.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let plaintext = Zeroizing::new(
        cbor2::to_canonical_vec(data).map_err(|e| format!("vault CBOR encode failed: {e}"))?,
    );
    let key = derive_vault_key(passphrase, &salt, kdf_rounds);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| "vault AEAD key init failed".to_string())?;
    let ciphertext = cipher
        .encrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: plaintext.as_slice(),
                aad: &header,
            },
        )
        .map_err(|_| "vault AEAD encryption failed".to_string())?;

    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts and authenticates `signer_vault.enc` bytes using `passphrase`.
pub fn decrypt_vault_bytes(
    raw: &[u8],
    passphrase: &[u8],
    kdf_rounds: u32,
) -> Result<SignerVaultData, String> {
    if raw.len() < VAULT_HEADER_LEN + 16 {
        return Err("VAULT_CORRUPT: file shorter than header + AEAD tag".into());
    }
    if &raw[..8] != VAULT_MAGIC {
        return Err("VAULT_CORRUPT: invalid magic header".into());
    }
    let ver = u16::from_be_bytes([raw[8], raw[9]]);
    if ver != VAULT_FORMAT_VERSION {
        return Err(format!("VAULT_UNSUPPORTED_VERSION: {ver}"));
    }
    let salt: [u8; 16] = raw[10..26].try_into().unwrap();
    let nonce_bytes: [u8; 12] = raw[26..38].try_into().unwrap();
    let header = &raw[..VAULT_HEADER_LEN];
    let ciphertext = &raw[VAULT_HEADER_LEN..];

    let key = derive_vault_key(passphrase, &salt, kdf_rounds);
    let cipher = ChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|_| "vault AEAD key init failed".to_string())?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce_bytes).into(),
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| "VAULT_AUTH_FAILED: wrong passphrase or tampered vault".to_string())?,
    );
    cbor2::from_slice(&plaintext).map_err(|e| format!("VAULT_CORRUPT: CBOR decode failed: {e}"))
}

/// Persistent isolated local store managing `<vault_dir>/signer_vault.enc` (`0o600`) and
/// `<vault_dir>/wal/signer-{node_id}.wal` (`fsync`ed append-only tombstones).
#[derive(Debug)]
pub struct IsolatedSignerVault {
    vault_dir: PathBuf,
    kdf_rounds: u32,
    pub data: SignerVaultData,
    consumed_bundles: BTreeSet<u64>,
    consumed_vetkd_sessions: BTreeSet<u64>,
}

impl IsolatedSignerVault {
    pub fn vault_file_path(vault_dir: &Path) -> PathBuf {
        vault_dir.join("signer_vault.enc")
    }

    pub fn wal_file_path(vault_dir: &Path, node_id: NodeId) -> PathBuf {
        vault_dir.join("wal").join(format!("signer-{node_id}.wal"))
    }

    /// Creates and atomically persists (`0o600`) a new encrypted vault on disk.
    pub fn create(
        vault_dir: &Path,
        data: SignerVaultData,
        passphrase: &[u8],
    ) -> Result<Self, String> {
        Self::create_with_rounds(vault_dir, data, passphrase, VAULT_KDF_ROUNDS)
    }

    pub fn create_with_rounds(
        vault_dir: &Path,
        data: SignerVaultData,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        fs::create_dir_all(vault_dir.join("wal"))
            .map_err(|e| format!("create vault wal dir: {e}"))?;
        let enc = encrypt_vault_bytes(&data, passphrase, kdf_rounds)?;
        atomic_write_bytes(&Self::vault_file_path(vault_dir), &enc, true)?;
        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            kdf_rounds,
            data,
            consumed_bundles: BTreeSet::new(),
            consumed_vetkd_sessions: BTreeSet::new(),
        })
    }

    /// Loads an existing encrypted vault and replays its `fsync`ed WAL tombstones.
    pub fn open(vault_dir: &Path, passphrase: &[u8]) -> Result<Self, String> {
        Self::open_with_rounds(vault_dir, passphrase, VAULT_KDF_ROUNDS)
    }

    pub fn open_with_rounds(
        vault_dir: &Path,
        passphrase: &[u8],
        kdf_rounds: u32,
    ) -> Result<Self, String> {
        let raw = fs::read(Self::vault_file_path(vault_dir))
            .map_err(|e| format!("read signer_vault.enc: {e}"))?;
        let data = decrypt_vault_bytes(&raw, passphrase, kdf_rounds)?;
        let wal_path = Self::wal_file_path(vault_dir, data.node_id);
        let (consumed_bundles, consumed_vetkd_sessions) = load_signer_wal(&wal_path)?;
        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            kdf_rounds,
            data,
            consumed_bundles,
            consumed_vetkd_sessions,
        })
    }

    /// Atomically marks `bundle_id` consumed (`fsync`ed WAL BEFORE releasing any signature share).
    /// Rejects duplicates with a hard security abort to guarantee zero nonce reuse.
    pub fn consume_bundle(&mut self, bundle_id: u64) -> Result<(), String> {
        if self.consumed_bundles.contains(&bundle_id) {
            return Err(format!(
                "NONCE_REUSE_ABORT: bundle_id {bundle_id} already tombstoned in WAL"
            ));
        }
        append_wal_record(
            &Self::wal_file_path(&self.vault_dir, self.data.node_id),
            &format!("B {bundle_id}\n"),
        )?;
        self.consumed_bundles.insert(bundle_id);
        Ok(())
    }

    /// Atomically marks a `PQ-vetKD` `session_id` consumed (`fsync`ed WAL).
    pub fn consume_vetkd_session(&mut self, session_id: u64) -> Result<(), String> {
        if self.consumed_vetkd_sessions.contains(&session_id) {
            return Err(format!(
                "VETKD_REPLAY_ABORT: session_id {session_id} already tombstoned in WAL"
            ));
        }
        append_wal_record(
            &Self::wal_file_path(&self.vault_dir, self.data.node_id),
            &format!("V {session_id}\n"),
        )?;
        self.consumed_vetkd_sessions.insert(session_id);
        Ok(())
    }

    pub fn is_bundle_consumed(&self, bundle_id: u64) -> bool {
        self.consumed_bundles.contains(&bundle_id)
    }

    pub fn is_vetkd_session_consumed(&self, session_id: u64) -> bool {
        self.consumed_vetkd_sessions.contains(&session_id)
    }

    pub fn consumed_bundle_count(&self) -> usize {
        self.consumed_bundles.len()
    }

    pub fn consumed_vetkd_count(&self) -> usize {
        self.consumed_vetkd_sessions.len()
    }

    /// Phase 4 Epoch Rotation & Old-Epoch Erasure (`RFC-001` §2.2):
    /// Atomically persists the new epoch's reshared secret & fresh pairwise seeds to
    /// `signer_vault.enc` (`0o600`), then zeroizes the retired epoch's in-memory share!
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        new_share_coeffs: Vec<u64>,
        new_blind_coeffs: Vec<u64>,
        new_share_salt: [u8; 32],
        new_pairwise_seeds: BTreeMap<NodeId, [u8; 32]>,
        passphrase: &[u8],
    ) -> Result<(), String> {
        if new_epoch <= self.data.epoch {
            return Err(format!(
                "INVALID_EPOCH_ROTATION: new_epoch {} <= current {}",
                new_epoch, self.data.epoch
            ));
        }
        let mut next = self.data.clone();
        next.epoch = new_epoch;
        next.share_coeffs = new_share_coeffs;
        next.blind_coeffs = new_blind_coeffs;
        next.share_salt = ByteArray::new(new_share_salt);
        next.pairwise_seeds = new_pairwise_seeds
            .into_iter()
            .map(|(k, v)| (k, ByteArray::new(v)))
            .collect();

        let enc = encrypt_vault_bytes(&next, passphrase, self.kdf_rounds)?;
        atomic_write_bytes(&Self::vault_file_path(&self.vault_dir), &enc, true)?;

        // Replace and drop old `SignerVaultData`, invoking `Drop::drop` zeroization on old shares.
        let old = std::mem::replace(&mut self.data, next);
        drop(old);
        Ok(())
    }
}

fn append_wal_record(wal_path: &Path, line: &str) -> Result<(), String> {
    if let Some(parent) = wal_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create wal dir: {e}"))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(wal_path)
        .map_err(|e| format!("open signer WAL {}: {e}", wal_path.display()))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write signer WAL: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("fsync signer WAL: {e}"))?;
    Ok(())
}

fn load_signer_wal(wal_path: &Path) -> Result<(BTreeSet<u64>, BTreeSet<u64>), String> {
    let mut bundles = BTreeSet::new();
    let mut vetkd = BTreeSet::new();
    if !wal_path.exists() {
        return Ok((bundles, vetkd));
    }
    let f = fs::File::open(wal_path).map_err(|e| format!("open signer WAL: {e}"))?;
    for line in BufReader::new(f).lines() {
        let line = line.map_err(|e| format!("read signer WAL: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        match (parts.next(), parts.next()) {
            (Some("B"), Some(n)) => {
                let id: u64 = n
                    .parse()
                    .map_err(|_| format!("corrupt signer WAL bundle id: '{n}'"))?;
                bundles.insert(id);
            }
            (Some("V"), Some(n)) => {
                let id: u64 = n
                    .parse()
                    .map_err(|_| format!("corrupt signer WAL vetkd id: '{n}'"))?;
                vetkd.insert(id);
            }
            _ => return Err(format!("corrupt signer WAL line: '{trimmed}'")),
        }
    }
    Ok((bundles, vetkd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_signer_vault_persists_enforces_wal_and_rotates_epoch() {
        let dir = std::env::temp_dir().join(format!(
            "qtn_signer_vault_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let share = vec![42u64; 1280];
        let blind = vec![7u64; 1536];
        let pairs: BTreeMap<NodeId, [u8; 32]> = [(2, [0x22; 32]), (3, [0x33; 32])].into();
        let data = SignerVaultData::generate_fresh(
            1,
            ThresholdKeySlot::Ica,
            1,
            share.clone(),
            blind.clone(),
            pairs,
        );
        let expected_ek = data.kem_ek.clone();

        // Use low KDF rounds in unit tests for fast execution while exercising the full AEAD path.
        let mut vault =
            IsolatedSignerVault::create_with_rounds(&dir, data, b"correct-horse-battery", 100)
                .unwrap();
        vault.consume_bundle(10).unwrap();
        vault.consume_vetkd_session(99).unwrap();
        assert!(vault.consume_bundle(10).is_err());
        assert!(vault.consume_vetkd_session(99).is_err());

        // Wrong passphrase must fail AEAD authentication.
        assert!(
            IsolatedSignerVault::open_with_rounds(&dir, b"wrong-passphrase", 100)
                .unwrap_err()
                .contains("VAULT_AUTH_FAILED")
        );

        // Cold restart reloads exact share & WAL tombstones.
        drop(vault);
        let mut reopened =
            IsolatedSignerVault::open_with_rounds(&dir, b"correct-horse-battery", 100).unwrap();
        assert_eq!(reopened.data.epoch, 1);
        assert_eq!(reopened.data.kem_ek, expected_ek);
        assert_eq!(reopened.data.share_coeffs, share);
        assert!(reopened.is_bundle_consumed(10));
        assert!(reopened.is_vetkd_session_consumed(99));
        assert!(reopened.consume_bundle(10).is_err());

        // Rotate epoch 1 -> 2 and verify persisted new epoch after another restart.
        reopened
            .rotate_epoch(
                2,
                vec![99u64; 1280],
                vec![11u64; 1536],
                [0xEF; 32],
                [(2, [0x44; 32])].into(),
                b"correct-horse-battery",
            )
            .unwrap();
        drop(reopened);
        let after_rot =
            IsolatedSignerVault::open_with_rounds(&dir, b"correct-horse-battery", 100).unwrap();
        assert_eq!(after_rot.data.epoch, 2);
        assert_eq!(after_rot.data.share_coeffs[0], 99);
        assert_eq!(*after_rot.data.share_salt, [0xEF; 32]);

        let _ = fs::remove_dir_all(&dir);
    }
}
