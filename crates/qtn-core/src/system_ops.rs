//! Gateway system operations: every ledger change that is not a user-signed transaction.
//!
//! Covered: the devnet faucet, ACME account opening and its welcome grant, EAB sponsor seeding,
//! certificate records written by ACME / ICCSA, identity-registry bindings, ACME revocations and
//! ACME `keyChange` credential rotation.
//!
//! The gateway never writes ledger state directly. It calls [`QuantumTrustChain::apply_system_op`]
//! (or passes operations to `settle_gateway_operation`, which applies them atomically with the
//! fee), which validates and applies the operation and appends it to the pending journal. The
//! next sealed block carries the journal verbatim (`FinalizedPublicBlock::system_ops`) and commits
//! it in the `V7` state root (`system_ops_root`). Together with the full transactions, the block
//! entropy and the recorded syscall receipts, a block can be re-executed from the previous state
//! (`QuantumTrustChain::replay_block`), so every committed state root is reproducible.
//!
//! Trust model: system operations are authorized by the GATEWAY OPERATOR, not by user signatures
//! (the faucet and the welcome grant mint devnet QTN). Replay proves that the published
//! operations and transactions deterministically produce the committed state; it does not prove
//! that the operator was entitled to perform them. A production network has to turn them into
//! signed transactions or drop them.

use crate::chain_kernel::{
    bind_identity, supersede_identity_record_key, AccountId, CosePasskeyAlg, DirtyStateTracker,
    FaucetAccountOpening, PasskeyCredential, QuantumTrustChain,
};
use crate::mtc_plants::{
    cert_smt_key, encode_mtc_serial, CtCertRecord, Hash256, MtcCaTrack, MtcLogEntry,
};
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest, Sha3_256};

/// Maximum number of journaled operations waiting for the next block.
pub const MAX_PENDING_SYSTEM_OPS: usize = 1_024;

/// One gateway system operation (canonical CBOR, integer keys; a key reused across variants
/// always names the same field).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SystemOp {
    /// Validated during the transaction block's second stage, after revocations.
    Threshold {
        #[cbor(key = 26)]
        command: crate::threshold::Command,
    },
    EnqueueGatewayOrder {
        #[cbor(key = 27)]
        order: crate::threshold::GatewayOrder,
    },
    /// Devnet faucet credit (opens the account when `opening` is given).
    FaucetCredit {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 2)]
        opening: Option<FaucetAccountOpening>,
        #[cbor(key = 3)]
        add_bond_uqtn: u64,
        #[cbor(key = 4)]
        add_liquid_uqtn: u64,
        #[cbor(key = 5)]
        add_gas: u64,
    },
    /// Account opening by the gateway (ACME `newAccount`): `derivation_nonce` is checked against
    /// the credential's public key.
    RegisterAccount {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 3)]
        add_bond_uqtn: u64,
        #[cbor(key = 4)]
        add_liquid_uqtn: u64,
        #[cbor(key = 6)]
        credential: PasskeyCredential,
        #[cbor(key = 7)]
        #[serde(with = "crate::account_id::serde_u128_nonce")]
        derivation_nonce: u128,
        #[cbor(key = 8)]
        pq_lock: bool,
    },
    /// Operator-configured EAB sponsor account (its id comes from the operator configuration and
    /// is not derived from the key).
    SeedSponsorAccount {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 3)]
        add_bond_uqtn: u64,
        #[cbor(key = 4)]
        add_liquid_uqtn: u64,
        #[cbor(key = 6)]
        credential: PasskeyCredential,
        #[cbor(key = 8)]
        pq_lock: bool,
    },
    /// 100%-burn `QTN -> Gas` conversion (ACME welcome grant).
    MintGasByBurn {
        #[cbor(key = 9)]
        payer: AccountId,
        #[cbor(key = 10)]
        recipient: AccountId,
        #[cbor(key = 11)]
        gas_amount: u64,
        #[cbor(key = 12)]
        max_burn_uqtn: u64,
    },
    /// Writes an SMT-CT record (`record_key` must be `cert_smt_key(ica_ski, serial)`).
    UpsertCertRecord {
        #[cbor(key = 13)]
        record_key: ByteArray<32>,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 14)]
        record: CtCertRecord,
    },
    /// Revokes an SMT-CT record (ACME `revokeCert`, ICCSA revoke).
    RevokeCertRecord {
        #[cbor(key = 13)]
        record_key: ByteArray<32>,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 16)]
        reason_code: u8,
        #[cbor(key = 17)]
        revocation_utc: String,
    },
    /// Records the account that may revoke a certificate.
    SetCertOwner {
        #[cbor(key = 18)]
        serial_be: ByteBuf,
        #[cbor(key = 19)]
        owner: AccountId,
    },
    /// Binds an identity URI to the record that currently backs it.
    BindIdentity {
        #[cbor(key = 13)]
        record_key: ByteArray<32>,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 19)]
        owner: AccountId,
        #[cbor(key = 20)]
        identity_uri: String,
    },
    /// Revokes (reason `superseded`) the record currently bound to an identity URI, if any.
    SupersedeIdentity {
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 17)]
        revocation_utc: String,
        #[cbor(key = 20)]
        identity_uri: String,
    },
    /// ACME `keyChange` credential rotation.
    RotateCredential {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 21)]
        alg: CosePasskeyAlg,
        #[cbor(key = 22)]
        public_key_bytes: ByteBuf,
        #[cbor(key = 23)]
        enable_pq_lock: bool,
        #[cbor(key = 24)]
        revoke_cred_id: Option<String>,
    },
    /// Appends a standard IETF PLANTS `MtcLogEntry` (`TBSCertificateLogEntry`) to Track A (`<PEN>.1`)
    /// or Track B (`<PEN>.2`), records its `(log_number << 48) | index` 64-bit serial in
    /// `CertRegistryLedger`, and assigns certificate ownership (`W4.2` + `W4.4`).
    AppendMtcLogEntry {
        #[cbor(key = 28)]
        track: MtcCaTrack,
        #[cbor(key = 29)]
        expected_log_number: u16,
        #[cbor(key = 30)]
        expected_index: u64,
        #[cbor(key = 31)]
        entry_tls: ByteBuf,
        #[cbor(key = 13)]
        record_key: ByteArray<32>,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 14)]
        record: CtCertRecord,
        #[cbor(key = 19)]
        owner: AccountId,
    },
    /// Slashes a misbehaving validator/signer account (50% burned, 50% to `INSURANCE_POOL`).
    /// Draws from `locked_bond_uqtn` first and spills into `unbonding_uqtn` so pending unbonds
    /// cannot evade slashing.
    SlashValidator {
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 25)]
        slash_uqtn: u64,
    },
    /// Pre-commits an L1 validator's 32-byte encrypted `StrongBeacon` seed under `BeaconRound { round }`.
    /// In Simplex BFT proposals, `account` MUST equal `block.proposer_account`.
    SubmitBeaconSeed {
        #[cbor(key = 32)]
        round: u64,
        #[cbor(key = 1)]
        account: AccountId,
        #[cbor(key = 33)]
        ciphertext: crate::pq_vetkd::PqVetKdCiphertext,
    },
    /// Anchors an immutable 32-byte document digest into `NS_BEACON` (`"TSA|" || digest`) for
    /// post-quantum trusted timestamping (`POST /pki/tsa/timestamp`).
    AnchorTimestampDigest {
        #[cbor(key = 34)]
        digest: ByteArray<32>,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 35)]
        timestamp_unix_ms: u64,
        #[cbor(key = 19)]
        owner: AccountId,
    },
    /// Archives a verified public `TimeLockUnixSec` identity private key (`PackedVetKdIdentityKeyV3`)
    /// into `NS_BEACON` (`"TL|" || unlock_unix_secs_be64`).
    ArchivePublicTimelockKey {
        #[cbor(key = 36)]
        unlock_unix_secs: u64,
        #[cbor(key = 15)]
        height: u64,
        #[cbor(key = 35)]
        timestamp_unix_ms: u64,
        #[cbor(key = 37)]
        packed_sk_cbor: ByteBuf,
    },
}

impl SystemOp {
    /// Short name for explorers and block summaries.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Threshold { .. } => "Threshold",
            Self::EnqueueGatewayOrder { .. } => "EnqueueGatewayOrder",
            Self::FaucetCredit { .. } => "FaucetCredit",
            Self::RegisterAccount { .. } => "RegisterAccount",
            Self::SeedSponsorAccount { .. } => "SeedSponsorAccount",
            Self::MintGasByBurn { .. } => "MintGasByBurn",
            Self::UpsertCertRecord { .. } => "UpsertCertRecord",
            Self::RevokeCertRecord { .. } => "RevokeCertRecord",
            Self::SetCertOwner { .. } => "SetCertOwner",
            Self::BindIdentity { .. } => "BindIdentity",
            Self::SupersedeIdentity { .. } => "SupersedeIdentity",
            Self::RotateCredential { .. } => "RotateCredential",
            Self::AppendMtcLogEntry { .. } => "AppendMtcLogEntry",
            Self::SlashValidator { .. } => "SlashValidator",
            Self::SubmitBeaconSeed { .. } => "SubmitBeaconSeed",
            Self::AnchorTimestampDigest { .. } => "AnchorTimestampDigest",
            Self::ArchivePublicTimelockKey { .. } => "ArchivePublicTimelockKey",
        }
    }

    /// Witness-invariant RFC 9162 leaf hash matching [`crate::block::CanonicalSysOpEntry::leaf_hash`].
    pub fn digest(&self) -> Hash256 {
        self.split_witness().0.leaf_hash()
    }

    /// Splits this operation into a compact [`crate::block::CanonicalSysOpEntry`] and detached
    /// [`crate::block::SysOpWitnessEntry`] (`RFC-004` §3.3).
    pub fn split_witness(
        &self,
    ) -> (
        crate::block::CanonicalSysOpEntry,
        crate::block::SysOpWitnessEntry,
    ) {
        match self {
            Self::SubmitBeaconSeed {
                round,
                account,
                ciphertext,
            } => (
                crate::block::CanonicalSysOpEntry::SubmitBeaconSeed {
                    round: *round,
                    account: *account,
                    ciphertext_digest: ciphertext.beacon_digest(),
                },
                crate::block::SysOpWitnessEntry::BeaconSeed {
                    ciphertext: ciphertext.clone(),
                },
            ),
            Self::ArchivePublicTimelockKey {
                unlock_unix_secs,
                height,
                timestamp_unix_ms,
                packed_sk_cbor,
            } => (
                crate::block::CanonicalSysOpEntry::ArchivePublicTimelockKey {
                    unlock_unix_secs: *unlock_unix_secs,
                    height: *height,
                    timestamp_unix_ms: *timestamp_unix_ms,
                    packed_sk_digest: ByteArray::new(Sha3_256::digest(packed_sk_cbor).into()),
                },
                crate::block::SysOpWitnessEntry::PublicTimelockKey {
                    packed_sk_cbor: packed_sk_cbor.clone(),
                },
            ),
            Self::Threshold { command } => {
                let (c, w) = command.split_witness();
                (
                    crate::block::CanonicalSysOpEntry::Threshold { command: c },
                    crate::block::SysOpWitnessEntry::Threshold { witness: w },
                )
            }
            Self::EnqueueGatewayOrder { order } => {
                let (req_c, req_w) = order.request.split_witness();
                let (fee_c, fee_w) = match &order.fee {
                    Some(f) => {
                        let (fc, fw) = f.split_witness();
                        (Some(fc), Some(fw))
                    }
                    None => (None, None),
                };
                (
                    crate::block::CanonicalSysOpEntry::EnqueueGatewayOrder {
                        request: req_c,
                        fee: fee_c,
                    },
                    crate::block::SysOpWitnessEntry::EnqueueGatewayOrder {
                        request_witness: req_w,
                        fee_witness: fee_w,
                    },
                )
            }
            other => (
                crate::block::CanonicalSysOpEntry::Standard { op: other.clone() },
                crate::block::SysOpWitnessEntry::None,
            ),
        }
    }
}

/// The fee settled by a gateway-operation block (carried in the block body for replay).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayFeeRecord {
    #[cbor(key = 1)]
    pub payer_account: AccountId,
    #[cbor(key = 2)]
    pub sponsor_account: Option<AccountId>,
    #[cbor(key = 3)]
    pub sponsor_id: Option<String>,
    #[cbor(key = 4)]
    pub gas_cost: u64,
    #[cbor(key = 5)]
    pub note: String,
}

impl GatewayFeeRecord {
    /// EAB sponsor `(account, id)`, if the fee is sponsored.
    pub fn sponsor(&self) -> Option<(AccountId, String)> {
        match (self.sponsor_account, &self.sponsor_id) {
            (Some(a), Some(id)) => Some((a, id.clone())),
            _ => None,
        }
    }

    /// Digest committed as the block's single "transaction" (`QTN-GATEWAY-OP-V7|`).
    pub fn digest(&self, height: u64) -> Hash256 {
        let mut h = Sha3_256::new();
        h.update(b"QTN-GATEWAY-OP-V7|");
        h.update(height.to_be_bytes());
        let encoded = cbor2::to_canonical_vec(self)
            .expect("GatewayFeeRecord canonical CBOR serialization must be infallible");
        h.update(encoded);
        h.finalize().into()
    }
}

/// Intra-block RFC 9162 `system_ops_subtree_root` (`system_ops_root`) over ordered `SystemOp`s (`RFC-004` §3.2).
pub fn compute_system_ops_root(ops: &[SystemOp]) -> Hash256 {
    let leaves: Vec<Hash256> = ops.iter().map(SystemOp::digest).collect();
    crate::mtc_plants::mth_from_leaf_hashes(&leaves)
}

/// Intra-block RFC 9162 `system_ops_subtree_root` computed directly from witness-pruned
/// [`crate::block::CanonicalSysOpEntry`]s (bit-for-bit identical to [`compute_system_ops_root`]).
pub fn compute_canonical_system_ops_root(
    ops: &[crate::block::CanonicalSysOpEntry],
) -> Hash256 {
    let leaves: Vec<Hash256> = ops.iter().map(crate::block::CanonicalSysOpEntry::leaf_hash).collect();
    crate::mtc_plants::mth_from_leaf_hashes(&leaves)
}

impl QuantumTrustChain {
    /// Validates and applies one system operation to the live ledger and journals it for the
    /// next block. Every variant is atomic: on error nothing changed and nothing is journaled.
    pub fn apply_system_op(&mut self, op: SystemOp) -> Result<(), String> {
        self.apply_system_op_tracked(op, None, false)
    }

    /// Same as [`Self::apply_system_op`], also recording exact touched keys and execution-ordered
    /// CT records into `dirty` for `O(|Mutations|)` write-through [`crate::state_delta::StateDelta`]
    /// collection (`RFC-002 §4`).
    pub(crate) fn apply_system_op_tracked(
        &mut self,
        op: SystemOp,
        mut dirty: Option<&mut DirtyStateTracker>,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        self.check_unjournaled_mutation_before_step();
        // Certificate revocations are NEVER blocked by the pending system-op backlog cap.
        if !matches!(op, SystemOp::RevokeCertRecord { .. })
            && self.pending_system_ops.len() >= MAX_PENDING_SYSTEM_OPS
        {
            return Err(format!(
                "SYSTEM_OP_BACKLOG: {} operations await the next block; retry shortly",
                MAX_PENDING_SYSTEM_OPS
            ));
        }
        let future_height = |h: u64| {
            if h > self.height {
                Ok(())
            } else {
                Err(format!(
                    "INVALID_SYSTEM_OP: height #{} is not after the current block #{}",
                    h, self.height
                ))
            }
        };
        match &op {
            SystemOp::EnqueueGatewayOrder { .. } => {
                if dirty.is_none() {
                    return Err("gateway orders require a Simplex block".into());
                }
            }
            SystemOp::Threshold { command } => {
                if dirty.is_none()
                    || (command.call_id == 0)
                        != matches!(
                            command.action,
                            crate::threshold::Action::AuthorizeCommitteeSelfTest { .. }
                        )
                {
                    return Err("threshold commands require a Simplex block".into());
                }
            }
            SystemOp::FaucetCredit {
                account,
                opening,
                add_bond_uqtn,
                add_liquid_uqtn,
                add_gas,
            } => {
                self.faucet_credit_devnet(
                    *account,
                    opening.clone(),
                    *add_bond_uqtn,
                    *add_liquid_uqtn,
                    *add_gas,
                )?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*account);
                }
            }
            SystemOp::RegisterAccount {
                account,
                add_bond_uqtn,
                add_liquid_uqtn,
                credential,
                derivation_nonce,
                pq_lock,
            } => {
                self.register_derived_account(
                    *account,
                    credential.clone(),
                    *derivation_nonce,
                    *pq_lock,
                    *add_bond_uqtn,
                    *add_liquid_uqtn,
                )?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*account);
                }
            }
            SystemOp::SeedSponsorAccount {
                account,
                add_bond_uqtn,
                add_liquid_uqtn,
                credential,
                pq_lock,
            } => {
                self.register_passkey_account(
                    *account,
                    credential.clone(),
                    *pq_lock,
                    *add_bond_uqtn,
                    *add_liquid_uqtn,
                )?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*account);
                }
            }
            SystemOp::MintGasByBurn {
                payer,
                recipient,
                gas_amount,
                max_burn_uqtn,
            } => {
                self.mint_gas_by_burning_qtn(*payer, *recipient, *gas_amount, *max_burn_uqtn)?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*payer);
                    d.accounts.insert(*recipient);
                }
            }
            SystemOp::UpsertCertRecord {
                record_key,
                height,
                record,
            } => {
                future_height(*height)?;
                if **record_key != cert_smt_key(&self.ica_ski, &record.serial_bytes) {
                    return Err("INVALID_SYSTEM_OP: record_key != cert_smt_key(ica_ski, serial)".into());
                }
                if self.cert_registry.records.contains_key(&**record_key)
                    || self
                        .cert_owners
                        .contains_key(record.serial_bytes.as_slice())
                {
                    return Err("SERIAL_ALREADY_REGISTERED".into());
                }
                self.cert_registry
                    .try_upsert_record(**record_key, record.clone(), *height)
                    .map_err(String::from)?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.certs.insert(**record_key);
                    d.ct_events.push(record.clone());
                }
            }
            SystemOp::AppendMtcLogEntry {
                track,
                expected_log_number,
                expected_index,
                entry_tls,
                record_key,
                height,
                record,
                owner,
            } => {
                future_height(*height)?;
                if owner.is_system_reserved() {
                    return Err("INVALID_SYSTEM_OP: certificate owner must be a user account".into());
                }
                let expected_serial_u64 = encode_mtc_serial(*expected_log_number, *expected_index)?;
                let expected_serial_be = expected_serial_u64.to_be_bytes();
                if record.serial_bytes.as_slice() != expected_serial_be {
                    return Err("INVALID_SYSTEM_OP: record.serial_bytes != (log_number << 48) | index".into());
                }
                let expected_mtc_ski =
                    crate::mtc_plants::mtc_issuer_ski_20(&track.ca_id(crate::mtc_plants::QTN_DEFAULT_PEN));
                if **record_key != cert_smt_key(&expected_mtc_ski, &expected_serial_be) {
                    return Err(
                        "INVALID_SYSTEM_OP: record_key != cert_smt_key(mtc_issuer_ski, serial)"
                            .into(),
                    );
                }
                if self.cert_registry.records.contains_key(&**record_key)
                    || self.cert_owners.contains_key(expected_serial_be.as_slice())
                {
                    return Err("SERIAL_ALREADY_REGISTERED".into());
                }
                if record.status != crate::mtc_plants::CertLifecycleStatus::Active
                    || record.logged_at_height != *height
                    || record.updated_at_height != *height
                    || record.expires_at_height <= *height
                    || record.subject_dn.trim().is_empty()
                {
                    return Err(
                        "INVALID_SYSTEM_OP: MTC CtCertRecord lifecycle/height metadata mismatch"
                            .into(),
                    );
                }
                let cur_log = self.cert_registry.mtc_logs.current_log(*track);
                if !track.allows_log_number(*expected_log_number)
                    || cur_log.log_number != *expected_log_number
                    || cur_log.tree_size() != *expected_index
                {
                    return Err(format!(
                        "MTC_LOG_POSITION_MISMATCH: expected ({}, {}), actual ({}, {})",
                        expected_log_number,
                        expected_index,
                        cur_log.log_number,
                        cur_log.tree_size()
                    ));
                }
                let entry = MtcLogEntry::decode(entry_tls)?;
                if !entry.extensions.is_empty() {
                    return Err("APPEND_MTC_LOG_ENTRY_NON_EMPTY_EXTENSIONS_FORBIDDEN".into());
                }
                let crate::mtc_plants::MtcLogEntryPayload::TbsCertEntry(ref tbs) = entry.payload
                else {
                    return Err(
                        "APPEND_MTC_LOG_ENTRY_REQUIRES_TBS_CERT_ENTRY: NullEntry forbidden in certificate issuance"
                            .into(),
                    );
                };
                if tbs.issuer_ca_id()? != track.ca_id(crate::mtc_plants::QTN_DEFAULT_PEN) {
                    return Err("APPEND_MTC_LOG_ENTRY_CA_ID_MISMATCH".into());
                }
                tbs.validate_for_track(*track)?;
                if *tbs.spki_sha256 != *record.spki_sha256 {
                    return Err(
                        "APPEND_MTC_LOG_ENTRY_SPKI_SHA256_MISMATCH: TBS spki_sha256 != CtCertRecord.spki_sha256"
                            .into(),
                    );
                }
                let (nb, na) = tbs.validity_unix()?;
                let lifetime_secs = na
                    .checked_sub(nb)
                    .and_then(|d| d.checked_add(1))
                    .ok_or("APPEND_MTC_LOG_ENTRY_INVALID_VALIDITY_SPAN")?;
                let expected_expires = height
                    .checked_add(lifetime_secs / 2)
                    .ok_or("APPEND_MTC_LOG_ENTRY_EXPIRY_OVERFLOW")?;
                if record.expires_at_height != expected_expires {
                    return Err(format!(
                        "APPEND_MTC_LOG_ENTRY_EXPIRY_MISMATCH: record expires_at_height={} != expected={}",
                        record.expires_at_height, expected_expires
                    ));
                }
                if record.expires_at_unix_secs > 0 && record.expires_at_unix_secs != na {
                    return Err(format!(
                        "APPEND_MTC_LOG_ENTRY_EXPIRY_UNIX_MISMATCH: record expires_at_unix_secs={} != tbs notAfter={}",
                        record.expires_at_unix_secs, na
                    ));
                }
                let (log_no, idx, serial_u64) =
                    self.cert_registry.append_mtc_entry(*track, &entry, *height)?;
                debug_assert_eq!(
                    (log_no, idx, serial_u64),
                    (*expected_log_number, *expected_index, expected_serial_u64)
                );
                self.cert_registry
                    .try_upsert_record(**record_key, record.clone(), *height)
                    .map_err(String::from)?;
                self.cert_owners
                    .insert(expected_serial_be.to_vec(), *owner);
                if let Some(d) = dirty.as_deref_mut() {
                    d.certs.insert(**record_key);
                    d.ct_events.push(record.clone());
                    d.mtc_entries.push((*track, entry));
                }
            }
            SystemOp::RevokeCertRecord {
                record_key,
                height,
                reason_code,
                revocation_utc,
            } => {
                future_height(*height)?;
                self.cert_registry
                    .revoke_certificate_at(record_key, *reason_code, revocation_utc, *height)
                    .map_err(String::from)?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.certs.insert(**record_key);
                    if let Some(rec) = self.cert_registry.records.get(&**record_key) {
                        d.ct_events.push(rec.clone());
                    }
                }
            }
            SystemOp::SetCertOwner { serial_be, owner } => {
                if owner.is_system_reserved() {
                    return Err("INVALID_SYSTEM_OP: certificate owner must be a user account".into());
                }
                self.cert_owners.insert(serial_be.to_vec(), *owner);
                if let Some(d) = dirty.as_deref_mut() {
                    d.certs.insert(crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &self.ica_ski,
                        crate::mtc_plants::QTN_DEFAULT_PEN,
                        serial_be,
                    ));
                }
            }
            SystemOp::BindIdentity {
                record_key,
                height,
                owner,
                identity_uri,
            } => {
                future_height(*height)?;
                if owner.is_system_reserved() {
                    return Err("INVALID_SYSTEM_OP: identity owner must be a user account".into());
                }
                if !self.cert_registry.records.contains_key(&**record_key) {
                    return Err("INVALID_SYSTEM_OP: identity points at a missing certificate record".into());
                }
                bind_identity(
                    &mut self.identity_registry,
                    identity_uri,
                    *owner,
                    **record_key,
                    *height,
                );
                if let Some(d) = dirty.as_deref_mut() {
                    d.identities.insert(identity_uri.clone());
                }
            }
            SystemOp::SupersedeIdentity {
                height,
                revocation_utc,
                identity_uri,
            } => {
                future_height(*height)?;
                let superseded_key = supersede_identity_record_key(
                    &mut self.cert_registry,
                    &self.identity_registry,
                    identity_uri,
                    revocation_utc,
                    *height,
                )?;
                if let (Some(d), Some(old_key)) = (dirty.as_deref_mut(), superseded_key) {
                    d.certs.insert(old_key);
                    if let Some(rec) = self.cert_registry.records.get(&old_key) {
                        d.ct_events.push(rec.clone());
                    }
                }
            }
            SystemOp::RotateCredential {
                account,
                alg,
                public_key_bytes,
                enable_pq_lock,
                revoke_cred_id,
            } => {
                self.rotate_credential_from_gateway(
                    *account,
                    *alg,
                    public_key_bytes.to_vec(),
                    *enable_pq_lock,
                    revoke_cred_id.as_deref(),
                )?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*account);
                }
            }
            SystemOp::SlashValidator {
                account,
                slash_uqtn,
            } => {
                self.slash_validator_inner(*account, *slash_uqtn)?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.accounts.insert(*account);
                    d.accounts.insert(self.insurance_pool_account);
                }
            }
            SystemOp::SubmitBeaconSeed {
                round,
                account,
                ciphertext,
            } => {
                self.record_beacon_seed_commitment(
                    *round,
                    *account,
                    self.height.saturating_add(1),
                    ciphertext.clone(),
                    witness_free_replay,
                )?;
                if let Some(d) = dirty.as_deref_mut() {
                    d.beacon_buffer.insert((*round, *account));
                }
            }
            SystemOp::AnchorTimestampDigest {
                digest,
                height,
                timestamp_unix_ms,
                owner,
            } => {
                future_height(*height)?;
                if owner.is_system_reserved() {
                    return Err(
                        "INVALID_SYSTEM_OP: timestamp submitter must be a user account".into(),
                    );
                }
                let tsa_key = crate::state_delta::tsa_digest_state_key(&**digest);
                if self.beacon_entries.contains_key(&tsa_key) {
                    return Err("TSA_DIGEST_ALREADY_ANCHORED".into());
                }
                let entry = crate::state_delta::BeaconNamespaceEntry::TimestampAnchor {
                    timestamp_anchor: crate::state_delta::TimestampAnchorRecord {
                        digest: *digest,
                        anchored_height: *height,
                        timestamp_unix_ms: *timestamp_unix_ms,
                        source: Some(crate::state_delta::TimestampSource::SysOp {
                            ordinal: u32::try_from(self.pending_system_ops.len())
                                .map_err(|_| "TSA_SYSOP_ORDINAL_OVERFLOW")?,
                        }),
                        submitter: *owner,
                        fast_beacon: ByteArray::new(self.fast_beacon),
                        latest_strong_beacon: ByteArray::new(self.latest_strong_beacon),
                    },
                };
                self.beacon_entries.insert(tsa_key, entry);
                if let Some(d) = dirty.as_deref_mut() {
                    d.beacon_entries.insert(tsa_key);
                }
            }
            SystemOp::ArchivePublicTimelockKey {
                unlock_unix_secs,
                height,
                timestamp_unix_ms,
                packed_sk_cbor,
            } => {
                future_height(*height)?;
                if timestamp_unix_ms / 1_000 < *unlock_unix_secs {
                    return Err("TIMELOCK_LOCKED: cannot archive public timelock key before unlock_unix_secs".into());
                }
                let expected_scope = crate::pq_vetkd::VetKdIdentityScope::TimeLockUnixSec {
                    unlock_unix_secs: *unlock_unix_secs,
                }
                .canonical_scope_for_chain(&self.chain_id);
                let sk = crate::pq_vetkd::VetKdDerivedIdentityKeyV3::from_cbor_bytes(
                    &self.vetkd_mpk,
                    packed_sk_cbor,
                )?;
                let id_str = core::str::from_utf8(&sk.sub_identity)
                    .map_err(|_| "INVALID_UTF8_IDENTITY".to_string())?;
                if sk.canister_scope != expected_scope
                    || !(id_str.is_empty()
                        || id_str == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                {
                    return Err(
                        "TIMELOCK_KEY_SCOPE_MISMATCH: archived key does not match canonical public timelock scope"
                            .into(),
                    );
                }
                let tl_key = crate::state_delta::timelock_utc_state_key(*unlock_unix_secs);
                if self.beacon_entries.contains_key(&tl_key) {
                    return Err("TIMELOCK_ALREADY_ARCHIVED: public UTC timelock key is write-once and cannot be overwritten".into());
                }
                let entry = crate::state_delta::BeaconNamespaceEntry::PublicTimelockKey {
                    timelock_key: crate::state_delta::PublicTimelockKeyRecord {
                        unlock_unix_secs: *unlock_unix_secs,
                        resolved_height: *height,
                        resolved_timestamp_unix_ms: *timestamp_unix_ms,
                        mpk_digest: ByteArray::new(sk.mpk_digest),
                        packed_sk_cbor: packed_sk_cbor.clone(),
                    },
                };
                self.beacon_entries.insert(tl_key, entry);
                if let Some(d) = dirty.as_deref_mut() {
                    d.beacon_entries.insert(tl_key);
                }
            }
        }
        self.pending_system_ops.push(op);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_ops_roundtrip_cbor_json_and_digests() {
        let cred = PasskeyCredential {
            cred_id: "c".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: vec![1, 2, 3].into(),
        };
        let ops = vec![
            SystemOp::RegisterAccount {
                account: AccountId::from_bytes([9; 16]),
                add_bond_uqtn: 1,
                add_liquid_uqtn: 2,
                credential: cred.clone(),
                derivation_nonce: u128::MAX,
                pq_lock: true,
            },
            SystemOp::FaucetCredit {
                account: AccountId::from_bytes([8; 16]),
                opening: Some(FaucetAccountOpening {
                    credential: cred,
                    derivation_nonce: u128::MAX - 1,
                    pq_lock: false,
                    pop_cose_sign1: vec![7; 4].into(),
                }),
                add_bond_uqtn: 0,
                add_liquid_uqtn: 5,
                add_gas: 0,
            },
            SystemOp::RevokeCertRecord {
                record_key: ByteArray::new([3; 32]),
                height: 9,
                reason_code: 1,
                revocation_utc: "270101000000Z".into(),
            },
        ];
        for op in &ops {
            let bytes = cbor2::to_canonical_vec(op).unwrap();
            assert_eq!(&cbor2::from_slice::<SystemOp>(&bytes).unwrap(), op);
            // JSON (explorer / block body route): u128 nonces become decimal strings.
            serde_json::to_value(op).unwrap();
        }
        let js = serde_json::to_value(&ops[0]).unwrap();
        assert_eq!(js["RegisterAccount"]["derivation_nonce"], u128::MAX.to_string());
        assert_ne!(ops[0].digest(), ops[1].digest());
        assert_ne!(compute_system_ops_root(&ops), compute_system_ops_root(&ops[..2]));
        let mut reordered = ops.clone();
        reordered.swap(0, 1);
        assert_ne!(compute_system_ops_root(&ops), compute_system_ops_root(&reordered));
    }
}
