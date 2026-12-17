//! Finalized blocks: header / body layout, Clean-Slate `V8` state commitments (`RFC-002`),
//! block summaries, and independent light-client verification (`verify_finalized_block`).
//!
//! Split out of `chain_kernel.rs`; every item is re-exported from `crate::chain_kernel`.

use crate::account_id::AccountId;
use crate::chain_kernel::{
    hash_str, PasskeyCredential, SignedPasskeyTx, SystemPrimitivePayload, ThresholdSyscallReceipt,
};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::{
    build_subtree_inclusion_proof_from_leaf_hashes, evaluate_subtree_inclusion_proof,
    l1_header_leaf_hash, mtc_leaf_hash, mth_from_leaf_hashes, Hash256, MtcSingleLogFrontier,
};
use crate::pki_chain::{RootTrack, StrippedDAcmeAttestation};
use crate::pq_vetkd::{PqTransportPublicKey, VetKdIdentityScope};
use crate::ring::PK_BYTES;
use crate::state_delta::StrongBeaconRecord;
use crate::system_ops::{
    compute_canonical_system_ops_root, compute_system_ops_root, GatewayFeeRecord, SystemOp,
};
use cbor2::Cbor;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::Sha3_256;

/// Service-Staked PoS-BFT Block Proposal Seal.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ServiceStakedPosSeal {
    #[cbor(key = 1)]
    pub proposer_account: AccountId,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub view_round: u64,
    #[cbor(key = 4)]
    pub total_active_stake_uqtn: u64,
    #[cbor(key = 5)]
    pub base_emission_uqtn: u64,
    /// Stateless-seed RANDAO preimage `r_k` matching `proposer_account.randao_commit` (`C_k`).
    #[cbor(key = 6)]
    #[serde(default)]
    pub randao_reveal: ByteArray<32>,
    /// Next stateless-seed RANDAO commitment `C_{k+1}` anchored on `proposer_account`.
    #[cbor(key = 7)]
    #[serde(default)]
    pub next_randao_commit: ByteArray<32>,
}

/// Compact serializable block header summary (`V8` Clean-Slate commitments: `state_root`,
/// `block_mmb_root`, `ct_mmb_root`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FinalizedBlockSummary {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub header_hash_hex: String,
    #[cbor(key = 4)]
    pub prev_block_hash_hex: String,
    /// Single authoritative `QtnStateDb::root()` committing all active chain state (`RFC-002 §2.2`).
    #[cbor(key = 5)]
    pub state_root_hex: String,
    /// Append-only `BlockMmb::root()` committing historical finalized block headers (`RFC-002 §2.2`).
    #[cbor(key = 6)]
    pub block_mmb_root_hex: String,
    #[cbor(key = 7)]
    pub block_state_root_hex: String,
    #[cbor(key = 8)]
    pub tx_count: usize,
    #[cbor(key = 9)]
    pub gas_minted: u64,
    #[cbor(key = 10)]
    pub gas_consumed: u64,
    #[cbor(key = 11)]
    pub gas_mint_rate_uqtn: u64,
    #[cbor(key = 12)]
    pub total_gas_supply: u64,
    #[cbor(key = 13)]
    pub reserve_rate_uqtn: u64,
    #[cbor(key = 14)]
    pub gas_mint_burned_uqtn: u64,
    #[cbor(key = 15)]
    pub insurance_overflow_burned_uqtn: u64,
    #[cbor(key = 16)]
    pub burned_uqtn: u64,
    #[cbor(key = 17)]
    pub burn_recycled_uqtn: u64,
    #[cbor(key = 18)]
    pub validator_pool_uqtn: u64,
    #[cbor(key = 19)]
    pub signer_pool_uqtn: u64,
    #[cbor(key = 20)]
    pub archive_pool_uqtn: u64,
    #[cbor(key = 21)]
    pub treasury_pool_uqtn: u64,
    #[cbor(key = 22)]
    pub insurance_pool_uqtn: u64,
    #[cbor(key = 23)]
    pub total_supply_uqtn: u64,
    #[cbor(key = 24)]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 25)]
    pub finality_c_tilde_hex: String,
    #[cbor(key = 26)]
    pub receipt_count: usize,
    #[cbor(key = 27)]
    pub note: String,
    #[cbor(key = 28)]
    #[serde(default)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 29)]
    #[serde(default)]
    pub gas_refunded: u64,
    #[cbor(key = 30)]
    #[serde(default)]
    pub emission_slots: u64,
    /// Append-only `CtMmb::root()` committing Certificate Transparency lifecycle logs (`RFC-002 §2.2`).
    #[cbor(key = 31)]
    #[serde(default)]
    pub ct_mmb_root_hex: String,
    #[cbor(key = 32)]
    #[serde(default)]
    pub system_ops_root_hex: String,
    /// Kinds of the gateway system operations carried by the block (in order).
    #[cbor(key = 33)]
    #[serde(default)]
    pub system_op_kinds: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FinalizedPublicBlock {
    pub chain_id: String,
    pub height: u64,
    pub prev_block_hash: Hash256,
    /// Authoritative `QtnStateDb::root()` committing all active ledger state (`RFC-002 §2.2`).
    pub state_root: Hash256,
    /// Append-only `BlockMmb::root()` over finalized block headers `1..height` (`RFC-002 §2.2`).
    pub block_mmb_root: Hash256,
    /// Append-only `CtMmb::root()` over all CT certificate lifecycle entries through `height`.
    pub ct_mmb_root: Hash256,
    pub tx_merkle_root: Hash256,
    pub pending_syscalls_root: Hash256,
    pub receipts_root: Hash256,
    pub block_state_root: Hash256,
    pub tx_count: usize,
    pub gas_minted: u64,
    pub gas_consumed: u64,
    pub gas_mint_rate_uqtn: u64,
    pub reserve_rate_uqtn: u64,
    pub total_gas_supply: u64,
    pub gas_mint_burned_uqtn: u64,
    pub insurance_overflow_burned_uqtn: u64,
    pub burned_uqtn: u64,
    pub burn_recycled_uqtn: u64,
    pub validator_pool_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub treasury_pool_uqtn: u64,
    pub insurance_pool_uqtn: u64,
    pub total_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub pos_seal: ServiceStakedPosSeal,
    pub fast_plane_finality_sig: ConsensusBlockSignature,
    pub delivered_receipts: Vec<ThresholdSyscallReceipt>,
    /// Block production time (UNIX ms, monotonic). Revocation dates are derived from it.
    pub timestamp_unix_ms: u64,
    /// Prepaid `Gas` refunded by `SyscallFailed` receipts in this block.
    pub gas_refunded: u64,
    /// Slots this block paid emission for (`1` per block in manual-clock mode).
    pub emission_slots: u64,
    /// Full user transactions (block body; `tx_merkle_root` commits their signing digests).
    pub txs: Vec<SignedPasskeyTx>,
    /// Gateway system operations applied since the previous block, in order (block body).
    pub system_ops: Vec<SystemOp>,
    /// Commitment to `system_ops`.
    pub system_ops_root: Hash256,
    /// Fee settled by a gateway-operation block (`None` for transaction blocks).
    pub gateway_fee: Option<GatewayFeeRecord>,
    /// Proposer CSPRNG seed; certificate serials of transactions are derived from it, so they
    /// are unpredictable before the block and reproducible after it.
    pub block_entropy: Hash256,
}

/// Per-block PoS seal and Gas / burn / five-pool accounting fields hashed into
/// [`FinalizedPublicBlock::compute_accounting_root`] so light clients reject tampered headers.
pub struct BlockAccountingInputs<'a> {
    pub pos_seal: &'a ServiceStakedPosSeal,
    pub tx_count: usize,
    pub gas_minted: u64,
    pub gas_consumed: u64,
    pub gas_mint_burned_uqtn: u64,
    pub insurance_overflow_burned_uqtn: u64,
    pub burned_uqtn: u64,
    pub burn_recycled_uqtn: u64,
    pub validator_pool_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub treasury_pool_uqtn: u64,
    pub insurance_pool_uqtn: u64,
}

/// Inputs of the Clean-Slate `V8` block state root (`RFC-002 §2.2`).
pub struct StateRootInputs<'a> {
    pub chain_id: &'a str,
    pub height: u64,
    pub timestamp_unix_ms: u64,
    pub prev_block_hash: &'a Hash256,
    pub state_root: &'a Hash256,
    pub block_mmb_root: &'a Hash256,
    pub ct_mmb_root: &'a Hash256,
    pub tx_merkle_root: &'a Hash256,
    pub pending_syscalls_root: &'a Hash256,
    pub receipts_root: &'a Hash256,
    pub total_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub total_gas_supply: u64,
    pub gas_mint_rate_uqtn: u64,
    pub reserve_rate_uqtn: u64,
    pub gas_refunded: u64,
    pub emission_slots: u64,
    pub system_ops_root: &'a Hash256,
    pub block_entropy: &'a Hash256,
    pub accounting_root: &'a Hash256,
}

impl FinalizedPublicBlock {
    /// Commitment over `pos_seal` and per-block accounting fields (`QTN-BLOCK-ACCOUNTING-V8|`).
    pub fn compute_accounting_root(a: &BlockAccountingInputs<'_>) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-BLOCK-ACCOUNTING-V8|");
        sha3::Digest::update(&mut h, a.pos_seal.proposer_account.as_bytes());
        sha3::Digest::update(&mut h, a.pos_seal.epoch.to_be_bytes());
        sha3::Digest::update(&mut h, a.pos_seal.view_round.to_be_bytes());
        sha3::Digest::update(&mut h, a.pos_seal.total_active_stake_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.pos_seal.base_emission_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.pos_seal.randao_reveal.as_slice());
        sha3::Digest::update(&mut h, a.pos_seal.next_randao_commit.as_slice());
        sha3::Digest::update(&mut h, (a.tx_count as u64).to_be_bytes());
        sha3::Digest::update(&mut h, a.gas_minted.to_be_bytes());
        sha3::Digest::update(&mut h, a.gas_consumed.to_be_bytes());
        sha3::Digest::update(&mut h, a.gas_mint_burned_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.insurance_overflow_burned_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.burned_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.burn_recycled_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.validator_pool_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.signer_pool_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.archive_pool_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.treasury_pool_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, a.insurance_pool_uqtn.to_be_bytes());
        sha3::Digest::finalize(h).into()
    }

    /// Recomputes this block's `accounting_root`.
    pub fn accounting_root(&self) -> Hash256 {
        Self::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &self.pos_seal,
            tx_count: self.tx_count,
            gas_minted: self.gas_minted,
            gas_consumed: self.gas_consumed,
            gas_mint_burned_uqtn: self.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: self.insurance_overflow_burned_uqtn,
            burned_uqtn: self.burned_uqtn,
            burn_recycled_uqtn: self.burn_recycled_uqtn,
            validator_pool_uqtn: self.validator_pool_uqtn,
            signer_pool_uqtn: self.signer_pool_uqtn,
            archive_pool_uqtn: self.archive_pool_uqtn,
            treasury_pool_uqtn: self.treasury_pool_uqtn,
            insurance_pool_uqtn: self.insurance_pool_uqtn,
        })
    }

    /// Clean-Slate `V8` block state root (domain `QTN-BLOCK-STATE-ROOT-V8|`).
    pub fn compute_state_root(i: &StateRootInputs<'_>) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-BLOCK-STATE-ROOT-V8|");
        hash_str(&mut h, i.chain_id);
        sha3::Digest::update(&mut h, i.height.to_be_bytes());
        sha3::Digest::update(&mut h, i.timestamp_unix_ms.to_be_bytes());
        sha3::Digest::update(&mut h, i.prev_block_hash);
        sha3::Digest::update(&mut h, i.state_root);
        sha3::Digest::update(&mut h, i.block_mmb_root);
        sha3::Digest::update(&mut h, i.ct_mmb_root);
        sha3::Digest::update(&mut h, i.tx_merkle_root);
        sha3::Digest::update(&mut h, i.pending_syscalls_root);
        sha3::Digest::update(&mut h, i.receipts_root);
        sha3::Digest::update(&mut h, i.total_supply_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, i.cumulative_burned_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, i.total_gas_supply.to_be_bytes());
        sha3::Digest::update(&mut h, i.gas_mint_rate_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, i.reserve_rate_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, i.gas_refunded.to_be_bytes());
        sha3::Digest::update(&mut h, i.emission_slots.to_be_bytes());
        sha3::Digest::update(&mut h, i.system_ops_root);
        sha3::Digest::update(&mut h, i.block_entropy);
        sha3::Digest::update(&mut h, i.accounting_root);
        sha3::Digest::finalize(h).into()
    }

    /// Recomputes this block's `block_state_root` from its own header fields.
    pub fn recompute_state_root(&self) -> Hash256 {
        let accounting_root = self.accounting_root();
        Self::compute_state_root(&StateRootInputs {
            chain_id: &self.chain_id,
            height: self.height,
            timestamp_unix_ms: self.timestamp_unix_ms,
            prev_block_hash: &self.prev_block_hash,
            state_root: &self.state_root,
            block_mmb_root: &self.block_mmb_root,
            ct_mmb_root: &self.ct_mmb_root,
            tx_merkle_root: &self.tx_merkle_root,
            pending_syscalls_root: &self.pending_syscalls_root,
            receipts_root: &self.receipts_root,
            total_supply_uqtn: self.total_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_uqtn: self.gas_mint_rate_uqtn,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            system_ops_root: &self.system_ops_root,
            block_entropy: &self.block_entropy,
            accounting_root: &accounting_root,
        })
    }

    pub fn header_hash(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-BLOCK-HEADER-V8|");
        sha3::Digest::update(&mut h, self.block_state_root);
        sha3::Digest::update(&mut h, *self.fast_plane_finality_sig.c_tilde);
        sha3::Digest::update(&mut h, self.pos_seal.proposer_account.as_bytes());
        sha3::Digest::update(&mut h, self.pos_seal.view_round.to_be_bytes());
        sha3::Digest::finalize(h).into()
    }

    pub fn to_summary(&self, note: impl Into<String>) -> FinalizedBlockSummary {
        FinalizedBlockSummary {
            chain_id: self.chain_id.clone(),
            height: self.height,
            header_hash_hex: hex::encode(self.header_hash()),
            prev_block_hash_hex: hex::encode(self.prev_block_hash),
            state_root_hex: hex::encode(self.state_root),
            block_mmb_root_hex: hex::encode(self.block_mmb_root),
            block_state_root_hex: hex::encode(self.block_state_root),
            tx_count: self.tx_count,
            gas_minted: self.gas_minted,
            gas_consumed: self.gas_consumed,
            gas_mint_rate_uqtn: self.gas_mint_rate_uqtn,
            reserve_rate_uqtn: self.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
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
            finality_c_tilde_hex: hex::encode(*self.fast_plane_finality_sig.c_tilde),
            receipt_count: self.delivered_receipts.len(),
            timestamp_unix_ms: self.timestamp_unix_ms,
            gas_refunded: self.gas_refunded,
            emission_slots: self.emission_slots,
            ct_mmb_root_hex: hex::encode(self.ct_mmb_root),
            system_ops_root_hex: hex::encode(self.system_ops_root),
            system_op_kinds: self
                .system_ops
                .iter()
                .map(|op| op.kind().to_string())
                .collect(),
            note: note.into(),
        }
    }
}

/// Verifies every deterministic header, Merkle root, receipt refund, BME Gas, and five-pool
/// conservation invariant of `block` without checking the legacy in-process `fast_plane`
/// signature (clockless / `genesis_unix_ms == 0` convenience wrapper).
pub fn verify_block_body_and_invariants(
    block: &FinalizedPublicBlock,
    prev_block: Option<&FinalizedPublicBlock>,
) -> Result<(), String> {
    verify_block_body_and_invariants_with_clock(block, prev_block, 0)
}

/// Verifies every deterministic header, Merkle root, receipt refund, BME Gas, and five-pool
/// conservation invariant of `block` with an explicit authenticated `genesis_unix_ms` clock anchor
/// (`R2-TB-10`, `B14`).
///
/// - When `genesis_unix_ms > 0`, validates `block.emission_slots == wall_slot_emission_slots(...)`
///   for **both** Simplex and standalone blocks (allowing `0`-slot same-slot bursts).
/// - When `genesis_unix_ms == 0`, preserves legacy height-gap `emission_slots(prev.height, height)`
///   validation on standalone manual-clock test blocks.
pub fn verify_block_body_and_invariants_with_clock(
    block: &FinalizedPublicBlock,
    prev_block: Option<&FinalizedPublicBlock>,
    genesis_unix_ms: u64,
) -> Result<(), String> {
    if let Some(prev) = prev_block {
        if block.height <= prev.height {
            return Err(format!(
                "non-increasing block height: prev {}, got {}",
                prev.height, block.height
            ));
        }
        if block.fast_plane_finality_sig.signer_count == 0 {
            if block.height != prev.height.saturating_add(1) {
                return Err(format!(
                    "non-contiguous Simplex block height: prev {}, got {}",
                    prev.height, block.height
                ));
            }
            if block.timestamp_unix_ms <= prev.timestamp_unix_ms {
                return Err("Simplex block timestamp must strictly exceed parent timestamp".into());
            }
            if genesis_unix_ms > 0 {
                let expected_slots = crate::clock::wall_slot_emission_slots(
                    genesis_unix_ms,
                    prev.timestamp_unix_ms,
                    block.timestamp_unix_ms,
                );
                if block.emission_slots != expected_slots {
                    return Err(format!(
                        "Simplex emission_slots mismatch: expected {}, got {}",
                        expected_slots, block.emission_slots
                    ));
                }
            }
        } else {
            if block.timestamp_unix_ms < prev.timestamp_unix_ms {
                return Err("block timestamp went backwards".into());
            }
            if genesis_unix_ms > 0 {
                let expected_slots = crate::clock::wall_slot_emission_slots(
                    genesis_unix_ms,
                    prev.timestamp_unix_ms,
                    block.timestamp_unix_ms,
                );
                if block.emission_slots != expected_slots {
                    return Err(format!(
                        "wall-clock emission_slots mismatch: expected {}, got {}",
                        expected_slots, block.emission_slots
                    ));
                }
            } else if block.emission_slots != crate::clock::emission_slots(prev.height, block.height)
            {
                return Err("emission_slots does not match the height gap".into());
            }
        }
        if block.prev_block_hash != prev.header_hash() {
            return Err("prev_block_hash mismatch".into());
        }
        if block.chain_id != prev.chain_id {
            return Err("chain_id mismatch across blocks".into());
        }
    }

    if compute_system_ops_root(&block.system_ops) != block.system_ops_root {
        return Err("system_ops_root does not match the block's system operations".into());
    }
    if block.gateway_fee.is_some() && !block.txs.is_empty() {
        return Err("a gateway-operation block carries no user transactions".into());
    }
    let tx_digests = block_tx_digests(block.height, &block.txs, block.gateway_fee.as_ref());
    if block.tx_count != tx_digests.len()
        || compute_tx_subtree_root(&tx_digests) != block.tx_merkle_root
    {
        return Err("tx_merkle_root does not match the block's transactions".into());
    }
    let expected_receipts_root = compute_receipts_subtree_root(&block.delivered_receipts);
    if expected_receipts_root != block.receipts_root {
        return Err("receipts_root mismatch".into());
    }

    let expected_refunds: u64 = block
        .delivered_receipts
        .iter()
        .map(|r| match r {
            ThresholdSyscallReceipt::Expired { refunded_gas, .. }
            | ThresholdSyscallReceipt::SyscallFailed { refunded_gas, .. } => *refunded_gas,
            _ => 0,
        })
        .try_fold(0u64, u64::checked_add)
        .ok_or("gas_refunded receipt sum overflow")?;
    if expected_refunds != block.gas_refunded {
        return Err("gas_refunded does not match the terminal receipts".into());
    }
    if block.emission_slots > crate::clock::MAX_EMISSION_SLOTS_PER_BLOCK {
        return Err("emission_slots out of range".into());
    }
    if block.emission_slots == 0 && block.pos_seal.base_emission_uqtn != 0 {
        return Err("zero emission_slots block cannot mint non-zero base_emission_uqtn".into());
    }
    let expected_state_root = block.recompute_state_root();
    if expected_state_root != block.block_state_root {
        return Err("block_state_root commitment mismatch".into());
    }
    if block.fast_plane_finality_sig.block_height != block.height
        || block.fast_plane_finality_sig.state_root != block.block_state_root
    {
        return Err("finality signature height/root mismatch".into());
    }
    let expected_mint_burn = block
        .gas_minted
        .checked_mul(block.gas_mint_rate_uqtn)
        .ok_or("BME gas mint burn overflow")?;
    if block.gas_mint_burned_uqtn != expected_mint_burn {
        return Err("BME gas mint burn invariant violated".into());
    }
    let expected_burned = block
        .gas_mint_burned_uqtn
        .checked_add(block.insurance_overflow_burned_uqtn)
        .ok_or("block burn breakdown overflow")?;
    if block.burned_uqtn != expected_burned {
        return Err("block burn breakdown invariant violated".into());
    }
    if block.gas_mint_rate_uqtn < block.reserve_rate_uqtn {
        return Err("gas_mint_rate_uqtn below reserve_rate_uqtn floor".into());
    }
    let gross_emission = block
        .pos_seal
        .base_emission_uqtn
        .checked_add(block.burn_recycled_uqtn)
        .ok_or("gross emission overflow")?;
    let distributed = block
        .validator_pool_uqtn
        .checked_add(block.signer_pool_uqtn)
        .and_then(|x| x.checked_add(block.archive_pool_uqtn))
        .and_then(|x| x.checked_add(block.treasury_pool_uqtn))
        .and_then(|x| x.checked_add(block.insurance_pool_uqtn))
        .and_then(|x| x.checked_add(block.insurance_overflow_burned_uqtn))
        .ok_or("five-pool emission sum overflow")?;
    if distributed != gross_emission {
        return Err("five-pool emission conservation invariant violated".into());
    }
    Ok(())
}

/// Independent light-client / full-node block finality and header commitment verifier (legacy
/// `genesis_unix_ms == 0` convenience wrapper; prefer [`verify_finalized_block_with_clock`] for
/// physical wall-clock chains).
pub fn verify_finalized_block(
    block: &FinalizedPublicBlock,
    prev_block: Option<&FinalizedPublicBlock>,
    consensus_pk: &ConsensusPublicKey,
) -> Result<(), String> {
    verify_finalized_block_with_clock(block, prev_block, consensus_pk, 0)
}

/// Independent light-client / full-node block finality and header commitment verifier enforcing
/// wall-slot emission invariants against the authenticated `genesis_unix_ms` clock anchor
/// (`R2-TB-10`, `B14`).
pub fn verify_finalized_block_with_clock(
    block: &FinalizedPublicBlock,
    prev_block: Option<&FinalizedPublicBlock>,
    consensus_pk: &ConsensusPublicKey,
    genesis_unix_ms: u64,
) -> Result<(), String> {
    verify_block_body_and_invariants_with_clock(block, prev_block, genesis_unix_ms)?;
    if !block
        .fast_plane_finality_sig
        .verify_for(consensus_pk, ConsensusPurpose::BlockFinality)
    {
        return Err("43-of-64 fast-plane BFT finality signature INVALID".into());
    }
    Ok(())
}

pub(crate) fn hash_digest_list(domain: &[u8], items: &[Hash256]) -> Hash256 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, domain);
    sha3::Digest::update(&mut h, (items.len() as u64).to_be_bytes());
    for d in items {
        sha3::Digest::update(&mut h, d);
    }
    sha3::Digest::finalize(h).into()
}

/// Digests committed by `tx_merkle_root`: the transactions' signing digests (`tx_id`s), or the
/// single gateway-fee digest of a gateway-operation block.
pub(crate) fn block_tx_digests(
    height: u64,
    txs: &[SignedPasskeyTx],
    gateway_fee: Option<&GatewayFeeRecord>,
) -> Vec<Hash256> {
    match gateway_fee {
        Some(fee) => vec![fee.digest(height)],
        None => txs.iter().map(SignedPasskeyTx::signing_digest).collect(),
    }
}

/// Computes the canonical RFC 9162 leaf hash for a transaction `tx_id` (`mtc_leaf_hash(b"QTN-L1-TX|" || tx_id)`).
#[inline]
pub fn tx_id_leaf_hash(tx_id: &Hash256) -> Hash256 {
    let mut pre = [0u8; 10 + 32];
    pre[..10].copy_from_slice(b"QTN-L1-TX|");
    pre[10..].copy_from_slice(tx_id);
    mtc_leaf_hash(&pre)
}

/// Computes the intra-block RFC 9162 `tx_subtree_root` (`tx_merkle_root`) over ordered `tx_id`s (`RFC-004` §3.2).
pub fn compute_tx_subtree_root(tx_digests: &[Hash256]) -> Hash256 {
    // Split at the RFC 9162 boundary, never by an arbitrary worker count.
    if tx_digests.len() >= 128 {
        let k = crate::mtc_plants::subtree::largest_pow2_lt(tx_digests.len());
        let (l, r) = rayon::join(
            || compute_tx_subtree_root(&tx_digests[..k]),
            || compute_tx_subtree_root(&tx_digests[k..]),
        );
        return crate::mtc_plants::mtc_node_hash(&l, &r);
    }
    let mut leaves = [[0u8; 32]; 128];
    for (leaf, id) in leaves.iter_mut().zip(tx_digests) {
        *leaf = tx_id_leaf_hash(id);
    }
    mth_from_leaf_hashes(&leaves[..tx_digests.len()])
}

/// Builds an `O(log N)` RFC 9162 transaction inclusion proof (`<= 384 B` for `1,024` txs) for
/// 0-based `ordinal` inside a block's `tx_digests`.
pub fn build_tx_inclusion_proof(
    tx_digests: &[Hash256],
    ordinal: usize,
) -> Result<Vec<u8>, String> {
    if ordinal >= tx_digests.len() {
        return Err(format!(
            "TX_ORDINAL_OUT_OF_RANGE: ordinal {ordinal} >= tx_count {}",
            tx_digests.len()
        ));
    }
    let leaves: Vec<Hash256> = tx_digests.iter().map(tx_id_leaf_hash).collect();
    build_subtree_inclusion_proof_from_leaf_hashes(&leaves, 0, leaves.len() as u64, ordinal as u64)
}

/// Verifies an RFC 9162 transaction inclusion proof for `(ordinal, tx_id)` against `tx_subtree_root`.
pub fn verify_tx_inclusion_proof(
    tx_subtree_root: &Hash256,
    tx_count: u64,
    ordinal: u64,
    tx_id: &Hash256,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if tx_count == 0 || ordinal >= tx_count {
        return Err("TX_INCLUSION_OUT_OF_BOUNDS".into());
    }
    let root = evaluate_subtree_inclusion_proof(
        0,
        tx_count,
        ordinal,
        &tx_id_leaf_hash(tx_id),
        proof_bytes,
    )
    .map_err(|e| format!("TX_INCLUSION_PROOF_INVALID: {e}"))?;
    if root != *tx_subtree_root {
        return Err("TX_INCLUSION_ROOT_MISMATCH".into());
    }
    Ok(())
}

/// Computes the canonical RFC 9162 leaf hash for a `ThresholdSyscallReceipt`.
#[inline]
pub fn receipt_leaf_hash(receipt: &ThresholdSyscallReceipt) -> Hash256 {
    let mut pre = [0u8; 12 + 32];
    pre[..12].copy_from_slice(b"QTN-L1-RCPT|");
    pre[12..].copy_from_slice(&receipt.digest());
    mtc_leaf_hash(&pre)
}

/// Computes the intra-block RFC 9162 `receipts_subtree_root` (`receipts_root`) over `delivered_receipts`.
pub fn compute_receipts_subtree_root(receipts: &[ThresholdSyscallReceipt]) -> Hash256 {
    let leaves: Vec<Hash256> = receipts.iter().map(receipt_leaf_hash).collect();
    mth_from_leaf_hashes(&leaves)
}

// =============================================================================
// RFC-004 (`QTN-L1-MTB`): Fixed-Size `SimplexHeader`, Surgical PQ SegWit & Canonical Block
// =============================================================================

/// Fixed-size (`~460 B`) L1 Simplex BFT consensus header (`RFC-004` §3.2).
///
/// Simplex `Notarize` and `Finalize` votes sign [`Self::simplex_digest`] directly (binding
/// `proposer_validator_idx: u16` instead of a redundant `1,952 B` proposer public key), while
/// committing [`Self::parent_header_log_root`] (`MTH(D[0:height-1])` of [`crate::mtc_plants::L1HeaderTiledLog`])
/// and all four intra-block RFC 9162 subtrees (`tx_subtree_root`, `system_ops_subtree_root`,
/// `receipts_subtree_root`, `witness_subtree_root`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexHeader {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub chain_id: String,
    #[cbor(key = 3)]
    pub epoch: u64,
    #[cbor(key = 4)]
    pub view: u64,
    #[cbor(key = 5)]
    pub parent_view: u64,
    #[cbor(key = 6)]
    pub parent_digest: ByteArray<32>,
    /// Index (`0..N`) into the sorted epoch validator set (`2 B` instead of `1,952 B` `ML-DSA-65` PK).
    #[cbor(key = 7)]
    pub proposer_validator_idx: u16,
    #[cbor(key = 8)]
    pub proposer_account: AccountId,
    #[cbor(key = 9)]
    pub height: u64,
    #[cbor(key = 10)]
    pub timestamp_unix_ms: u64,
    #[cbor(key = 11)]
    pub block_state_root: ByteArray<32>,
    #[cbor(key = 12)]
    pub header_hash: ByteArray<32>,
    #[cbor(key = 13)]
    pub state_root: ByteArray<32>,
    /// Unified RFC 9162 `L1HeaderTiledLog` root `MTH(D[0:height-1])` over ancestors `1..=height-1`.
    #[cbor(key = 14)]
    pub parent_header_log_root: ByteArray<32>,
    #[cbor(key = 15)]
    pub ct_mmb_root: ByteArray<32>,
    #[cbor(key = 16)]
    pub tx_subtree_root: ByteArray<32>,
    #[cbor(key = 17)]
    pub system_ops_subtree_root: ByteArray<32>,
    #[cbor(key = 18)]
    pub receipts_subtree_root: ByteArray<32>,
    #[cbor(key = 19)]
    pub witness_subtree_root: ByteArray<32>,
    #[cbor(key = 20)]
    pub tx_count: u32,
    #[cbor(key = 21)]
    pub system_op_count: u32,
    #[cbor(key = 22)]
    pub block_entropy: ByteArray<32>,
    #[cbor(key = 23)]
    pub randao_reveal: ByteArray<32>,
    #[cbor(key = 24)]
    pub next_randao_commit: ByteArray<32>,
    #[cbor(key = 25)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 26)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_strong_beacon: Option<StrongBeaconRecord>,
}

pub const SIMPLEX_HEADER_VERSION: u8 = 1;

impl SimplexHeader {
    /// Canonical SHA-256 digest signed by Simplex `Notarize` / `Finalize` votes (`"QTN-SIMPLEX-HEADER|" || cbor`).
    pub fn simplex_digest(&self) -> Hash256 {
        let bytes = cbor2::to_canonical_vec(self).expect("SimplexHeader canonical CBOR");
        Self::digest_of_raw_cbor(&bytes)
    }

    pub fn digest_of_raw_cbor(raw_cbor: &[u8]) -> Hash256 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"QTN-SIMPLEX-HEADER|");
        h.update(raw_cbor);
        h.finalize().into()
    }

    /// RFC 9162 leaf hash of this header in `L1HeaderTiledLog` at `leaf_idx = self.height - 1`.
    #[inline]
    pub fn header_leaf_hash(&self) -> Hash256 {
        l1_header_leaf_hash(&self.simplex_digest())
    }

    /// Computes `MTH(D[0:self.height])` (the next block's `parent_header_log_root` and Landmark root)
    /// in one `O(log N)` binary-carry step from `parent_frontier`.
    pub fn post_header_log_root(&self, parent_frontier: &MtcSingleLogFrontier) -> Result<Hash256, String> {
        let mut f = *parent_frontier;
        f.append_leaf_hash(self.header_leaf_hash())?;
        Ok(f.root_hash())
    }
}

/// `O(log N)` (`~1.1 KB`, zero intermediate blocks!) descendant-certified ancestry proof linking
/// a target `SimplexHeader(H)` into `certified_header.parent_header_log_root` (`MTH(D[0:H_cert-1])`)
/// (`RFC-004` §3.1).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SimplexAncestryProof {
    #[cbor(key = 1)]
    pub certified_header: SimplexHeader,
    /// Concatenated 32-byte RFC 9162 inclusion sibling hashes (`<= 48 * 32 B`, `< 640 B`).
    #[cbor(key = 2)]
    pub inclusion_proof: ByteBuf,
}

impl SimplexAncestryProof {
    /// Verifies that `target_header` (`height = H`) is cryptographically committed at
    /// `leaf_idx = H - 1` inside `self.certified_header.parent_header_log_root` (`tree_size = H_cert - 1`).
    pub fn verify_target(&self, target_header: &SimplexHeader) -> Result<(), String> {
        let h_target = target_header.height;
        let h_cert = self.certified_header.height;
        if target_header.version != SIMPLEX_HEADER_VERSION
            || self.certified_header.version != SIMPLEX_HEADER_VERSION
        {
            return Err("SIMPLEX_ANCESTRY_UNSUPPORTED_VERSION".into());
        }
        if target_header.chain_id != self.certified_header.chain_id {
            return Err("SIMPLEX_ANCESTRY_CHAIN_ID_MISMATCH".into());
        }
        if h_target == 0 || h_target >= h_cert {
            return Err(format!(
                "SIMPLEX_ANCESTRY_HEIGHT_ORDER: target #{h_target} must satisfy 1 <= target < certified #{h_cert}"
            ));
        }
        if self.certified_header.epoch < target_header.epoch {
            return Err("SIMPLEX_ANCESTRY_EPOCH_REGRESSION".into());
        }
        if (self.certified_header.epoch == target_header.epoch
            && self.certified_header.view <= target_header.view)
            || self.certified_header.timestamp_unix_ms <= target_header.timestamp_unix_ms
        {
            return Err("SIMPLEX_ANCESTRY_NON_MONOTONIC_VIEW_OR_TIME".into());
        }
        let snapshot_size = h_cert - 1;
        let leaf_idx = h_target - 1;
        let computed_root = evaluate_subtree_inclusion_proof(
            0,
            snapshot_size,
            leaf_idx,
            &target_header.header_leaf_hash(),
            &self.inclusion_proof,
        )
        .map_err(|e| format!("SIMPLEX_ANCESTRY_INCLUSION_INVALID: {e}"))?;
        if computed_root != *self.certified_header.parent_header_log_root {
            return Err("SIMPLEX_ANCESTRY_HEADER_LOG_ROOT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Cryptographic finality proof backing a permanent L1 Landmark boundary (`RFC-004` §4.1–§4.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum L1LandmarkAuthProof {
    /// 58-query Proven Johnson-Bound two-layer asymmetric `FinalityAggregateAir` STARK proof (`>= 128.6` bits).
    Stark {
        #[cbor(key = 1)]
        statement: qtn_zk::FinalityCheckpointStatement,
        #[cbor(key = 2)]
        stark_proof: ByteBuf,
    },
    /// Attributable 43-of-64 `ML-DSA-65` Simplex certificate over `certified_digest` (either
    /// `header.simplex_digest()` directly or a descendant `ancestry_proof.certified_header`).
    QuorumCert {
        #[cbor(key = 3)]
        certified_epoch: u64,
        #[cbor(key = 4)]
        certified_view: u64,
        #[cbor(key = 5)]
        certified_parent_view: u64,
        #[cbor(key = 6)]
        certified_digest: ByteArray<32>,
        #[cbor(key = 7)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ancestry_proof: Option<SimplexAncestryProof>,
        #[cbor(key = 8)]
        signatures: Vec<(u16, ByteBuf)>,
    },
}

/// Permanent L1 Landmark checkpoint record (`every 30 wall slots` / `StrongBeacon` settlement,
/// `RFC-004` §4.1–§4.3).
///
/// Commits `post_header_log_root = MTH(D[0:tree_size])` (`tree_size == header.height`) so any
/// block `1 <= H <= tree_size` verifies in `< 5 µs` with **0 signatures** (`"simplex-landmark"`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct L1LandmarkRecord {
    #[cbor(key = 1)]
    pub landmark_id: u64,
    #[cbor(key = 2)]
    pub epoch: u64,
    #[cbor(key = 3)]
    pub epoch_landmark_idx: u32,
    #[cbor(key = 4)]
    pub tree_size: u64,
    #[cbor(key = 5)]
    pub post_header_log_root: ByteArray<32>,
    #[cbor(key = 6)]
    pub header: SimplexHeader,
    /// `popcount(tree_size - 1)` active RFC 9162 peak hashes at `tree_size - 1`, proving in `< 2 µs`
    /// that `MTH(D[0:tree_size-1]) == header.parent_header_log_root` AND appending `header` yields
    /// `post_header_log_root` without waiting for block `tree_size + 1`!
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prev_frontier_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 8)]
    pub auth: L1LandmarkAuthProof,
}

impl L1LandmarkRecord {
    /// Verifies in `< 2 µs` that `header.height == tree_size`, `prev_frontier_peaks` folds to
    /// `header.parent_header_log_root`, and appending `header.header_leaf_hash()` produces
    /// `self.post_header_log_root`.
    pub fn verify_frontier_step(&self) -> Result<(), String> {
        if self.landmark_id == 0 || self.tree_size == 0 {
            return Err("L1_LANDMARK_ZERO_ID_OR_TREE_SIZE".into());
        }
        if self.header.version != SIMPLEX_HEADER_VERSION {
            return Err("L1_LANDMARK_UNSUPPORTED_HEADER_VERSION".into());
        }
        if self.header.height != self.tree_size || self.header.epoch != self.epoch {
            return Err("L1_LANDMARK_HEADER_HEIGHT_OR_EPOCH_MISMATCH".into());
        }
        let mut frontier = MtcSingleLogFrontier::from_active_peaks(
            1,
            self.tree_size - 1,
            &self.prev_frontier_peaks,
        )
        .map_err(|e| format!("L1_LANDMARK_INVALID_PREV_PEAKS: {e}"))?;
        if frontier.root_hash() != *self.header.parent_header_log_root {
            return Err("L1_LANDMARK_PARENT_HEADER_LOG_ROOT_MISMATCH".into());
        }
        frontier
            .append_leaf_hash(self.header.header_leaf_hash())
            .map_err(|e| format!("L1_LANDMARK_FRONTIER_APPEND_FAILED: {e}"))?;
        if frontier.root_hash() != *self.post_header_log_root {
            return Err("L1_LANDMARK_POST_HEADER_LOG_ROOT_MISMATCH".into());
        }
        Ok(())
    }

    /// Verifies that `target_header` (`1 <= height <= self.tree_size`) is included in
    /// `self.post_header_log_root` via `inclusion_proof` (`0` signatures, `< 5 µs`).
    pub fn verify_header_inclusion(
        &self,
        target_header: &SimplexHeader,
        inclusion_proof: &[u8],
    ) -> Result<(), String> {
        if target_header.version != SIMPLEX_HEADER_VERSION {
            return Err("SIMPLEX_LANDMARK_UNSUPPORTED_HEADER_VERSION".into());
        }
        if target_header.chain_id != self.header.chain_id {
            return Err("SIMPLEX_LANDMARK_CHAIN_ID_MISMATCH".into());
        }
        if target_header.height == 0 || target_header.height > self.tree_size {
            return Err("SIMPLEX_LANDMARK_TARGET_HEIGHT_OUT_OF_RANGE".into());
        }
        // A full record also permits the exact-header shortcut. The tiled log
        // supplies the normal rightmost-leaf path even at the landmark itself.
        if target_header.height == self.tree_size && inclusion_proof.is_empty() {
            if target_header.simplex_digest() != self.header.simplex_digest() {
                return Err("SIMPLEX_LANDMARK_EXACT_HEADER_MISMATCH".into());
            }
            return Ok(());
        }
        let root = evaluate_subtree_inclusion_proof(
            0,
            self.tree_size,
            target_header.height - 1,
            &target_header.header_leaf_hash(),
            inclusion_proof,
        )
        .map_err(|e| format!("SIMPLEX_LANDMARK_INCLUSION_INVALID: {e}"))?;
        if root != *self.post_header_log_root {
            return Err("SIMPLEX_LANDMARK_ROOT_MISMATCH".into());
        }
        Ok(())
    }
}

/// Surgical witness-stripped transaction payload (`RFC-004` §3.3).
///
/// Strips transient `initial_pop` (`3,309 B`) and `DAcmeReplicaAttestation.signature` (`3,309 B` each)
/// while keeping public keys and low-frequency reshare / two-branch dispute payloads intact so
/// witness-pruned [`crate::chain_kernel::QuantumTrustChain::replay_canonical_block`] has zero
/// state-branch ambiguity.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum CanonicalTxPayload {
    SubmitBeaconSeed {
        #[cbor(key = 83)]
        beacon_round: u64,
        #[cbor(key = 84)]
        ciphertext_digest: ByteArray<32>,
    },
    /// Any of the 28 `SystemPrimitivePayload` variants without internal transient witness bytes.
    Standard {
        #[cbor(key = 1)]
        payload: SystemPrimitivePayload,
    },
    RegisterAccount {
        #[cbor(key = 5)]
        new_account_id: AccountId,
        #[cbor(key = 6)]
        initial_cred: PasskeyCredential,
        #[cbor(key = 7)]
        #[serde(with = "crate::account_id::serde_u128_nonce")]
        derivation_nonce: u128,
        #[cbor(key = 9)]
        pq_lock: bool,
        #[cbor(key = 10)]
        initial_bond_uqtn: u64,
        #[cbor(key = 11)]
        initial_liquid_uqtn: u64,
    },
    DeriveVetKdIdentityKey {
        #[cbor(key = 80)]
        scope: VetKdIdentityScope,
        #[cbor(key = 81)]
        sub_identity: String,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<StrippedDAcmeAttestation>,
    },
    RegisterMtcCert {
        #[cbor(key = 20)]
        root_track: RootTrack,
        #[cbor(key = 21)]
        identity_uri: String,
        #[cbor(key = 22)]
        spki_sha256: ByteArray<32>,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<StrippedDAcmeAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
        #[cbor(key = 82)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spki_der: Option<ByteBuf>,
    },
    RequestThresholdX509Cert {
        #[cbor(key = 70)]
        profile: crate::x509::CertProfile,
        #[cbor(key = 71)]
        uri_sans: Vec<String>,
        #[cbor(key = 72)]
        email_sans: Vec<String>,
        #[cbor(key = 26)]
        common_name: String,
        #[cbor(key = 27)]
        dns_sans: Vec<String>,
        #[cbor(key = 28)]
        subject_pk: ByteArray<PK_BYTES>,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<StrippedDAcmeAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
    },
}

impl CanonicalTxPayload {
    pub fn validate_canonical(&self) -> Result<(), String> {
        if let Self::Standard { payload } = self {
            if matches!(
                payload,
                SystemPrimitivePayload::RegisterAccount { .. }
                    | SystemPrimitivePayload::SubmitBeaconSeed { .. }
                    | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                    | SystemPrimitivePayload::RegisterMtcCert { .. }
                    | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
            ) {
                return Err(
                    "NON_CANONICAL_TX_PAYLOAD: witness-bearing variant wrapped in Standard".into(),
                );
            }
        }
        Ok(())
    }
}

/// Witness-stripped canonical L1 transaction entry (`~85–220 B` instead of `3.4–34.1 KB`, `RFC-004` §3.3).
///
/// Satisfies `entry.tx_id() == full_tx.signing_digest()` bit-for-bit!
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalTxEntry {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub sender: AccountId,
    #[cbor(key = 3)]
    pub cred_id: String,
    #[cbor(key = 4)]
    pub nonce: u64,
    #[cbor(key = 5)]
    pub payload: CanonicalTxPayload,
}

/// Detached post-quantum witness entry for a single [`CanonicalTxEntry`] (`RFC-004` §3.3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct TxWitnessEntry {
    #[cbor(key = 1)]
    pub signature: ByteBuf,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_pop: Option<ByteBuf>,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dacme_signatures: Vec<ByteBuf>,
    /// Reserved for `RFC-003` (`QVSP`) multi-party Passkey `AuthWitnessBundle` signatures.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qvsp_auth_bundle: Option<ByteBuf>,
    #[cbor(key = 5)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_seed: Option<crate::pq_vetkd::PqVetKdCiphertext>,
}

impl TxWitnessEntry {
    pub fn leaf_hash(&self) -> Hash256 {
        let raw = cbor2::to_canonical_vec(self).expect("TxWitnessEntry canonical CBOR");
        let mut pre = Vec::with_capacity(14 + raw.len());
        pre.extend_from_slice(b"QTN-L1-TX-WIT|");
        pre.extend_from_slice(&raw);
        mtc_leaf_hash(&pre)
    }
}

impl SignedPasskeyTx {
    /// Splits this signed transaction into a compact [`CanonicalTxEntry`] and its detached [`TxWitnessEntry`].
    pub fn split_witness(&self) -> (CanonicalTxEntry, TxWitnessEntry) {
        let (payload, initial_pop, dacme_signatures) = match &self.payload {
            SystemPrimitivePayload::SubmitBeaconSeed {
                beacon_round,
                ciphertext,
            } => (
                CanonicalTxPayload::SubmitBeaconSeed {
                    beacon_round: *beacon_round,
                    ciphertext_digest: ciphertext.beacon_digest(),
                },
                None,
                Vec::new(),
            ),
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
            } => (
                CanonicalTxPayload::RegisterAccount {
                    new_account_id: *new_account_id,
                    initial_cred: initial_cred.clone(),
                    derivation_nonce: *derivation_nonce,
                    pq_lock: *pq_lock,
                    initial_bond_uqtn: *initial_bond_uqtn,
                    initial_liquid_uqtn: *initial_liquid_uqtn,
                },
                Some(initial_pop.clone()),
                Vec::new(),
            ),
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope,
                sub_identity,
                tpk,
                dacme_attestations,
            } => (
                CanonicalTxPayload::DeriveVetKdIdentityKey {
                    scope: scope.clone(),
                    sub_identity: sub_identity.clone(),
                    tpk: tpk.clone(),
                    dacme_attestations: dacme_attestations
                        .iter()
                        .map(|a| a.strip_signature())
                        .collect(),
                },
                None,
                dacme_attestations
                    .iter()
                    .map(|a| a.signature.clone())
                    .collect(),
            ),
            SystemPrimitivePayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
                dacme_attestations,
                shortlived,
                spki_der,
            } => (
                CanonicalTxPayload::RegisterMtcCert {
                    root_track: *root_track,
                    identity_uri: identity_uri.clone(),
                    spki_sha256: *spki_sha256,
                    dacme_attestations: dacme_attestations
                        .iter()
                        .map(|a| a.strip_signature())
                        .collect(),
                    shortlived: *shortlived,
                    spki_der: spki_der.clone(),
                },
                None,
                dacme_attestations
                    .iter()
                    .map(|a| a.signature.clone())
                    .collect(),
            ),
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile,
                uri_sans,
                email_sans,
                common_name,
                dns_sans,
                subject_pk,
                dacme_attestations,
                shortlived,
            } => (
                CanonicalTxPayload::RequestThresholdX509Cert {
                    profile: *profile,
                    uri_sans: uri_sans.clone(),
                    email_sans: email_sans.clone(),
                    common_name: common_name.clone(),
                    dns_sans: dns_sans.clone(),
                    subject_pk: *subject_pk,
                    dacme_attestations: dacme_attestations
                        .iter()
                        .map(|a| a.strip_signature())
                        .collect(),
                    shortlived: *shortlived,
                },
                None,
                dacme_attestations
                    .iter()
                    .map(|a| a.signature.clone())
                    .collect(),
            ),
            other => (
                CanonicalTxPayload::Standard {
                    payload: other.clone(),
                },
                None,
                Vec::new(),
            ),
        };
        (
            CanonicalTxEntry {
                chain_id: self.chain_id.clone(),
                sender: self.sender,
                cred_id: self.cred_id.clone(),
                nonce: self.nonce,
                payload,
            },
            TxWitnessEntry {
                signature: self.signature.clone(),
                initial_pop,
                dacme_signatures,
                qvsp_auth_bundle: None,
                beacon_seed: match &self.payload {
                    SystemPrimitivePayload::SubmitBeaconSeed { ciphertext, .. } => {
                        Some(ciphertext.clone())
                    }
                    _ => None,
                },
            },
        )
    }
}

fn reattach_dacme(
    stripped: &[StrippedDAcmeAttestation],
    sigs: &[ByteBuf],
) -> Result<Vec<crate::pki_chain::DAcmeReplicaAttestation>, String> {
    if stripped.len() != sigs.len() {
        return Err("TX_WITNESS_MISMATCH: dacme_signatures length differs from attestations".into());
    }
    Ok(stripped
        .iter()
        .cloned()
        .zip(sigs.iter().cloned())
        .map(|(s, sig)| s.with_signature(sig))
        .collect())
}

impl CanonicalTxEntry {
    /// Reconstructs a full [`SignedPasskeyTx`] by reattaching `w` (used during live block verification).
    pub fn reattach_witness(&self, w: &TxWitnessEntry) -> Result<SignedPasskeyTx, String> {
        self.payload.validate_canonical()?;
        if w.beacon_seed.is_some()
            != matches!(self.payload, CanonicalTxPayload::SubmitBeaconSeed { .. })
        {
            return Err("TX_WITNESS_MISMATCH: beacon seed presence".into());
        }
        if w.qvsp_auth_bundle.is_some() {
            return Err("TX_WITNESS_UNSUPPORTED: qvsp_auth_bundle not active in this epoch".into());
        }
        let payload = match &self.payload {
            CanonicalTxPayload::SubmitBeaconSeed {
                beacon_round,
                ciphertext_digest,
            } => {
                let ct = w.beacon_seed.as_ref().ok_or("TX_WITNESS_MISSING_SEED")?;
                if w.initial_pop.is_some()
                    || !w.dacme_signatures.is_empty()
                    || ct.is_pruned_seed()
                    || ct.beacon_digest() != *ciphertext_digest
                {
                    return Err("TX_WITNESS_MISMATCH: beacon seed".into());
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round: *beacon_round,
                    ciphertext: ct.clone(),
                }
            }
            CanonicalTxPayload::Standard { payload } => {
                if w.initial_pop.is_some() || !w.dacme_signatures.is_empty() {
                    return Err("TX_WITNESS_MISMATCH: unexpected auxiliary witness fields".into());
                }
                payload.clone()
            }
            CanonicalTxPayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
            } => {
                if !w.dacme_signatures.is_empty() {
                    return Err("TX_WITNESS_MISMATCH: RegisterAccount rejects dacme_signatures".into());
                }
                let pop = w
                    .initial_pop
                    .clone()
                    .ok_or("TX_WITNESS_MISMATCH: missing RegisterAccount initial_pop")?;
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id: *new_account_id,
                    initial_cred: initial_cred.clone(),
                    derivation_nonce: *derivation_nonce,
                    initial_pop: pop,
                    pq_lock: *pq_lock,
                    initial_bond_uqtn: *initial_bond_uqtn,
                    initial_liquid_uqtn: *initial_liquid_uqtn,
                }
            }
            CanonicalTxPayload::DeriveVetKdIdentityKey {
                scope,
                sub_identity,
                tpk,
                dacme_attestations,
            } => {
                if w.initial_pop.is_some() {
                    return Err("TX_WITNESS_MISMATCH: unexpected initial_pop".into());
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    scope: scope.clone(),
                    sub_identity: sub_identity.clone(),
                    tpk: tpk.clone(),
                    dacme_attestations: reattach_dacme(dacme_attestations, &w.dacme_signatures)?,
                }
            }
            CanonicalTxPayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
                dacme_attestations,
                shortlived,
                spki_der,
            } => {
                if w.initial_pop.is_some() {
                    return Err("TX_WITNESS_MISMATCH: unexpected initial_pop".into());
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track: *root_track,
                    identity_uri: identity_uri.clone(),
                    spki_sha256: *spki_sha256,
                    dacme_attestations: reattach_dacme(dacme_attestations, &w.dacme_signatures)?,
                    shortlived: *shortlived,
                    spki_der: spki_der.clone(),
                }
            }
            CanonicalTxPayload::RequestThresholdX509Cert {
                profile,
                uri_sans,
                email_sans,
                common_name,
                dns_sans,
                subject_pk,
                dacme_attestations,
                shortlived,
            } => {
                if w.initial_pop.is_some() {
                    return Err("TX_WITNESS_MISMATCH: unexpected initial_pop".into());
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile: *profile,
                    uri_sans: uri_sans.clone(),
                    email_sans: email_sans.clone(),
                    common_name: common_name.clone(),
                    dns_sans: dns_sans.clone(),
                    subject_pk: *subject_pk,
                    dacme_attestations: reattach_dacme(dacme_attestations, &w.dacme_signatures)?,
                    shortlived: *shortlived,
                }
            }
        };
        Ok(SignedPasskeyTx {
            chain_id: self.chain_id.clone(),
            sender: self.sender,
            cred_id: self.cred_id.clone(),
            nonce: self.nonce,
            payload,
            signature: w.signature.clone(),
        })
    }

    /// Converts into a witness-free [`SignedPasskeyTx`] for deterministic `replay_canonical_block`.
    pub fn into_witness_free_tx(&self) -> Result<SignedPasskeyTx, String> {
        self.payload.validate_canonical()?;
        let payload = match &self.payload {
            CanonicalTxPayload::SubmitBeaconSeed {
                beacon_round,
                ciphertext_digest,
            } => SystemPrimitivePayload::SubmitBeaconSeed {
                beacon_round: *beacon_round,
                ciphertext: crate::pq_vetkd::PqVetKdCiphertext::pruned_seed(*ciphertext_digest),
            },
            CanonicalTxPayload::Standard { payload } => payload.clone(),
            CanonicalTxPayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                pq_lock,
                initial_bond_uqtn,
                initial_liquid_uqtn,
            } => SystemPrimitivePayload::RegisterAccount {
                new_account_id: *new_account_id,
                initial_cred: initial_cred.clone(),
                derivation_nonce: *derivation_nonce,
                initial_pop: ByteBuf::new(),
                pq_lock: *pq_lock,
                initial_bond_uqtn: *initial_bond_uqtn,
                initial_liquid_uqtn: *initial_liquid_uqtn,
            },
            CanonicalTxPayload::DeriveVetKdIdentityKey {
                scope,
                sub_identity,
                tpk,
                dacme_attestations,
            } => SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope.clone(),
                sub_identity: sub_identity.clone(),
                tpk: tpk.clone(),
                dacme_attestations: dacme_attestations
                    .iter()
                    .cloned()
                    .map(|a| a.into_witness_free_attestation())
                    .collect(),
            },
            CanonicalTxPayload::RegisterMtcCert {
                root_track,
                identity_uri,
                spki_sha256,
                dacme_attestations,
                shortlived,
                spki_der,
            } => SystemPrimitivePayload::RegisterMtcCert {
                root_track: *root_track,
                identity_uri: identity_uri.clone(),
                spki_sha256: *spki_sha256,
                dacme_attestations: dacme_attestations
                    .iter()
                    .cloned()
                    .map(|a| a.into_witness_free_attestation())
                    .collect(),
                shortlived: *shortlived,
                spki_der: spki_der.clone(),
            },
            CanonicalTxPayload::RequestThresholdX509Cert {
                profile,
                uri_sans,
                email_sans,
                common_name,
                dns_sans,
                subject_pk,
                dacme_attestations,
                shortlived,
            } => SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: *profile,
                uri_sans: uri_sans.clone(),
                email_sans: email_sans.clone(),
                common_name: common_name.clone(),
                dns_sans: dns_sans.clone(),
                subject_pk: *subject_pk,
                dacme_attestations: dacme_attestations
                    .iter()
                    .cloned()
                    .map(|a| a.into_witness_free_attestation())
                    .collect(),
                shortlived: *shortlived,
            },
        };
        Ok(SignedPasskeyTx {
            chain_id: self.chain_id.clone(),
            sender: self.sender,
            cred_id: self.cred_id.clone(),
            nonce: self.nonce,
            payload,
            signature: ByteBuf::new(),
        })
    }

    /// Canonical transaction identifier (`tx_id == SignedPasskeyTx::signing_digest()`).
    pub fn tx_id(&self) -> Hash256 {
        crate::chain_kernel::canonical_tx_digest(self)
    }

    /// RFC 9162 leaf hash inside `tx_subtree_root`.
    #[inline]
    pub fn leaf_hash(&self) -> Hash256 {
        tx_id_leaf_hash(&self.tx_id())
    }
}

/// Witness-stripped canonical `SystemOp` entry (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum CanonicalSysOpEntry {
    Standard {
        #[cbor(key = 1)]
        op: SystemOp,
    },
    Threshold {
        #[cbor(key = 2)]
        command: crate::threshold::CanonicalThresholdCommand,
    },
    EnqueueGatewayOrder {
        #[cbor(key = 3)]
        request: CanonicalTxEntry,
        #[cbor(key = 4)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fee: Option<CanonicalTxEntry>,
    },
    SubmitBeaconSeed {
        #[cbor(key = 5)]
        round: u64,
        #[cbor(key = 6)]
        account: AccountId,
        #[cbor(key = 7)]
        ciphertext_digest: ByteArray<32>,
    },
    ArchivePublicTimelockKey {
        #[cbor(key = 8)]
        unlock_unix_secs: u64,
        #[cbor(key = 9)]
        height: u64,
        #[cbor(key = 10)]
        timestamp_unix_ms: u64,
        #[cbor(key = 11)]
        packed_sk_digest: ByteArray<32>,
    },
}

/// Detached witness entry for a single [`CanonicalSysOpEntry`] (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SysOpWitnessEntry {
    None,
    Threshold {
        #[cbor(key = 1)]
        witness: crate::threshold::ThresholdActionWitness,
    },
    EnqueueGatewayOrder {
        #[cbor(key = 2)]
        request_witness: TxWitnessEntry,
        #[cbor(key = 3)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fee_witness: Option<TxWitnessEntry>,
    },
    BeaconSeed {
        #[cbor(key = 4)]
        ciphertext: crate::pq_vetkd::PqVetKdCiphertext,
    },
    PublicTimelockKey {
        #[cbor(key = 5)]
        packed_sk_cbor: ByteBuf,
    },
}

impl SysOpWitnessEntry {
    pub fn leaf_hash(&self) -> Hash256 {
        let raw = cbor2::to_canonical_vec(self).expect("SysOpWitnessEntry canonical CBOR");
        let mut pre = Vec::with_capacity(17 + raw.len());
        pre.extend_from_slice(b"QTN-L1-SYSOP-WIT|");
        pre.extend_from_slice(&raw);
        mtc_leaf_hash(&pre)
    }
}

impl CanonicalSysOpEntry {
    pub fn validate_canonical(&self) -> Result<(), String> {
        match self {
            Self::Standard { op } => {
                if matches!(
                    op,
                    SystemOp::Threshold { .. }
                        | SystemOp::EnqueueGatewayOrder { .. }
                        | SystemOp::SubmitBeaconSeed { .. }
                        | SystemOp::ArchivePublicTimelockKey { .. }
                ) {
                    return Err(
                        "NON_CANONICAL_SYSOP: witness-bearing SystemOp wrapped in Standard".into(),
                    );
                }
                Ok(())
            }
            Self::Threshold { .. }
            | Self::SubmitBeaconSeed { .. }
            | Self::ArchivePublicTimelockKey { .. } => Ok(()),
            Self::EnqueueGatewayOrder { request, fee } => {
                request.payload.validate_canonical()?;
                if let Some(f) = fee {
                    f.payload.validate_canonical()?;
                }
                Ok(())
            }
        }
    }

    pub fn reattach_witness(&self, w: &SysOpWitnessEntry) -> Result<SystemOp, String> {
        self.validate_canonical()?;
        match (self, w) {
            (
                Self::SubmitBeaconSeed {
                    round,
                    account,
                    ciphertext_digest,
                },
                SysOpWitnessEntry::BeaconSeed { ciphertext },
            ) => {
                if ciphertext.is_pruned_seed() || ciphertext.beacon_digest() != *ciphertext_digest {
                    return Err("SYSOP_WITNESS_MISMATCH: beacon seed".into());
                }
                Ok(SystemOp::SubmitBeaconSeed {
                    round: *round,
                    account: *account,
                    ciphertext: ciphertext.clone(),
                })
            }
            (
                Self::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    height,
                    timestamp_unix_ms,
                    packed_sk_digest,
                },
                SysOpWitnessEntry::PublicTimelockKey { packed_sk_cbor },
            ) => {
                use sha3::Digest;
                if sha3::Sha3_256::digest(packed_sk_cbor).as_slice() != &**packed_sk_digest {
                    return Err("SYSOP_WITNESS_MISMATCH: public timelock key".into());
                }
                Ok(SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs: *unlock_unix_secs,
                    height: *height,
                    timestamp_unix_ms: *timestamp_unix_ms,
                    packed_sk_cbor: packed_sk_cbor.clone(),
                })
            }
            (Self::Standard { op }, SysOpWitnessEntry::None) => Ok(op.clone()),
            (Self::Threshold { command }, SysOpWitnessEntry::Threshold { witness }) => {
                Ok(SystemOp::Threshold {
                    command: command.reattach_witness(witness)?,
                })
            }
            (
                Self::EnqueueGatewayOrder { request, fee },
                SysOpWitnessEntry::EnqueueGatewayOrder {
                    request_witness,
                    fee_witness,
                },
            ) => {
                let req_tx = request.reattach_witness(request_witness)?;
                let fee_tx = match (fee, fee_witness) {
                    (None, None) => None,
                    (Some(f), Some(fw)) => Some(f.reattach_witness(fw)?),
                    _ => {
                        return Err(
                            "SYSOP_WITNESS_MISMATCH: gateway order fee witness presence mismatch"
                                .into(),
                        )
                    }
                };
                Ok(SystemOp::EnqueueGatewayOrder {
                    order: crate::threshold::GatewayOrder {
                        request: req_tx,
                        fee: fee_tx,
                    },
                })
            }
            _ => Err("SYSOP_WITNESS_MISMATCH: sysop/witness variant mismatch".into()),
        }
    }

    pub fn into_witness_free_sysop(&self) -> Result<SystemOp, String> {
        self.validate_canonical()?;
        match self {
            Self::SubmitBeaconSeed {
                round,
                account,
                ciphertext_digest,
            } => Ok(SystemOp::SubmitBeaconSeed {
                round: *round,
                account: *account,
                ciphertext: crate::pq_vetkd::PqVetKdCiphertext::pruned_seed(*ciphertext_digest),
            }),
            Self::ArchivePublicTimelockKey { .. } => Err("MISSING_PERMANENT_TIMELOCK_KEY".into()),
            Self::Standard { op } => Ok(op.clone()),
            Self::Threshold { command } => Ok(SystemOp::Threshold {
                command: command.into_witness_free_command(),
            }),
            Self::EnqueueGatewayOrder { request, fee } => Ok(SystemOp::EnqueueGatewayOrder {
                order: crate::threshold::GatewayOrder {
                    request: request.into_witness_free_tx()?,
                    fee: match fee {
                        Some(f) => Some(f.into_witness_free_tx()?),
                        None => None,
                    },
                },
            }),
        }
    }

    /// RFC 9162 leaf hash inside `system_ops_subtree_root`.
    pub fn leaf_hash(&self) -> Hash256 {
        let raw = cbor2::to_canonical_vec(self).expect("CanonicalSysOpEntry canonical CBOR");
        let mut pre = Vec::with_capacity(13 + raw.len());
        pre.extend_from_slice(b"QTN-L1-SYSOP|");
        pre.extend_from_slice(&raw);
        mtc_leaf_hash(&pre)
    }
}

/// Detached post-quantum witness bundle for an L1 block (`RFC-004` §3.3).
///
/// Committed in [`SimplexHeader::witness_subtree_root`] and verified by all live validators before
/// voting `Notarize`; prunable after the hot retention window once covered by a Landmark anchor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Cbor)]
pub struct DetachedWitnessBundle {
    #[cbor(key = 1)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sysop_witnesses: Vec<SysOpWitnessEntry>,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tx_witnesses: Vec<TxWitnessEntry>,
}

impl DetachedWitnessBundle {
    pub fn subtree_root(&self) -> Hash256 {
        let mut leaves = Vec::with_capacity(self.sysop_witnesses.len() + self.tx_witnesses.len());
        for w in &self.sysop_witnesses {
            leaves.push(w.leaf_hash());
        }
        for w in &self.tx_witnesses {
            leaves.push(w.leaf_hash());
        }
        mth_from_leaf_hashes(&leaves)
    }
}

/// Compact witness-pruned canonical block record persisted in `BlockArchive` (`~910 B` empty block,
/// `~96%` smaller than full PQ-witness blocks, `RFC-004` §4.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct StoredCanonicalBlock {
    #[cbor(key = 1)]
    pub header: SimplexHeader,
    #[cbor(key = 2)]
    pub summary: FinalizedBlockSummary,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_sys_ops: Vec<CanonicalSysOpEntry>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_txs: Vec<CanonicalTxEntry>,
    #[cbor(key = 5)]
    pub pos_seal: ServiceStakedPosSeal,
    #[cbor(key = 6)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered_receipts: Vec<ThresholdSyscallReceipt>,
    #[cbor(key = 7)]
    pub pending_syscalls_root: ByteArray<32>,
    /// Standalone archive operations publish permanent state. A digest alone
    /// cannot recreate the key. Simplex derives it from the threshold receipt.
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub public_timelock_keys: Vec<ByteBuf>,
}

impl StoredCanonicalBlock {
    pub fn from_finalized(header: SimplexHeader, blk: &FinalizedPublicBlock, note: &str) -> Self {
        let (canonical_sys_ops, canonical_txs, _) = blk.split_canonical_body();
        Self {
            header,
            summary: blk.to_summary(note),
            canonical_sys_ops,
            canonical_txs,
            pos_seal: blk.pos_seal.clone(),
            delivered_receipts: blk.delivered_receipts.clone(),
            pending_syscalls_root: ByteArray::new(blk.pending_syscalls_root),
            public_timelock_keys: blk
                .system_ops
                .iter()
                .filter_map(|op| match op {
                    SystemOp::ArchivePublicTimelockKey { packed_sk_cbor, .. } => {
                        Some(packed_sk_cbor.clone())
                    }
                    _ => None,
                })
                .collect(),
        }
    }

    /// Reconstructs the witness-free [`FinalizedPublicBlock`] (with empty transient signature bytes)
    /// and verifies all intra-block RFC 9162 subtree roots and accounting commitments against `self.header`.
    pub fn to_witness_free_ledger_block(&self) -> Result<FinalizedPublicBlock, String> {
        if self.header.version != SIMPLEX_HEADER_VERSION {
            return Err("CANONICAL_BLOCK_UNSUPPORTED_VERSION".into());
        }
        let s = &self.summary;
        if s.chain_id != self.header.chain_id
            || s.height != self.header.height
            || s.tx_count != self.canonical_txs.len()
            || self.header.tx_count as usize != self.canonical_txs.len()
            || self.header.system_op_count as usize != self.canonical_sys_ops.len()
            || s.receipt_count != self.delivered_receipts.len()
        {
            return Err("CANONICAL_BLOCK_HEADER_SUMMARY_MISMATCH".into());
        }
        let mut system_ops = Vec::with_capacity(self.canonical_sys_ops.len());
        let mut keys = self.public_timelock_keys.iter();
        for c in &self.canonical_sys_ops {
            system_ops.push(
                if matches!(c, CanonicalSysOpEntry::ArchivePublicTimelockKey { .. }) {
                    c.reattach_witness(&SysOpWitnessEntry::PublicTimelockKey {
                        packed_sk_cbor: keys
                            .next()
                            .ok_or("MISSING_PERMANENT_TIMELOCK_KEY")?
                            .clone(),
                    })?
                } else {
                    c.into_witness_free_sysop()?
                },
            );
        }
        if keys.next().is_some() {
            return Err("EXTRA_PERMANENT_TIMELOCK_KEY".into());
        }
        let mut txs = Vec::with_capacity(self.canonical_txs.len());
        for c in &self.canonical_txs {
            txs.push(c.into_witness_free_tx()?);
        }
        let parse_h = |hex_s: &str, label: &str| -> Result<Hash256, String> {
            let mut out = [0u8; 32];
            hex::decode_to_slice(hex_s, &mut out)
                .map_err(|e| format!("CANONICAL_BLOCK_BAD_HEX({label}): {e}"))?;
            Ok(out)
        };
        let c_tilde = parse_h(&s.finality_c_tilde_hex, "finality_c_tilde_hex")?;
        let prev_block_hash = parse_h(&s.prev_block_hash_hex, "prev_block_hash_hex")?;
        let fast_plane_finality_sig = ConsensusBlockSignature {
            block_height: self.header.height,
            view_round: self.pos_seal.view_round,
            state_root: self.header.block_state_root,
            signer_count: 0,
            round1_commit_digest: ByteArray::new([0u8; 32]),
            c_tilde: ByteArray::new(c_tilde),
            w_commit: Vec::new(),
            z_resp: Vec::new(),
            purpose: ConsensusPurpose::BlockFinality as u8,
        };
        let blk = FinalizedPublicBlock {
            chain_id: self.header.chain_id.clone(),
            height: self.header.height,
            prev_block_hash,
            state_root: *self.header.state_root,
            block_mmb_root: *self.header.parent_header_log_root,
            ct_mmb_root: *self.header.ct_mmb_root,
            tx_merkle_root: *self.header.tx_subtree_root,
            pending_syscalls_root: *self.pending_syscalls_root,
            receipts_root: *self.header.receipts_subtree_root,
            block_state_root: *self.header.block_state_root,
            tx_count: s.tx_count,
            gas_minted: s.gas_minted,
            gas_consumed: s.gas_consumed,
            gas_mint_rate_uqtn: s.gas_mint_rate_uqtn,
            reserve_rate_uqtn: s.reserve_rate_uqtn,
            total_gas_supply: s.total_gas_supply,
            gas_mint_burned_uqtn: s.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: s.insurance_overflow_burned_uqtn,
            burned_uqtn: s.burned_uqtn,
            burn_recycled_uqtn: s.burn_recycled_uqtn,
            validator_pool_uqtn: s.validator_pool_uqtn,
            signer_pool_uqtn: s.signer_pool_uqtn,
            archive_pool_uqtn: s.archive_pool_uqtn,
            treasury_pool_uqtn: s.treasury_pool_uqtn,
            insurance_pool_uqtn: s.insurance_pool_uqtn,
            total_supply_uqtn: s.total_supply_uqtn,
            cumulative_burned_uqtn: s.cumulative_burned_uqtn,
            pos_seal: self.pos_seal.clone(),
            fast_plane_finality_sig,
            delivered_receipts: self.delivered_receipts.clone(),
            timestamp_unix_ms: self.header.timestamp_unix_ms,
            gas_refunded: s.gas_refunded,
            emission_slots: s.emission_slots,
            txs,
            system_ops,
            system_ops_root: *self.header.system_ops_subtree_root,
            gateway_fee: None,
            block_entropy: *self.header.block_entropy,
        };
        if blk.header_hash() != *self.header.header_hash {
            return Err("CANONICAL_BLOCK_HEADER_HASH_MISMATCH".into());
        }
        Ok(blk)
    }
}

impl FinalizedPublicBlock {
    /// Splits this finalized block's `system_ops` and `txs` into canonical entries and a detached witness bundle.
    pub fn split_canonical_body(
        &self,
    ) -> (
        Vec<CanonicalSysOpEntry>,
        Vec<CanonicalTxEntry>,
        DetachedWitnessBundle,
    ) {
        let mut canonical_sys_ops = Vec::with_capacity(self.system_ops.len());
        let mut sysop_witnesses = Vec::with_capacity(self.system_ops.len());
        for op in &self.system_ops {
            let (c, w) = op.split_witness();
            canonical_sys_ops.push(c);
            sysop_witnesses.push(w);
        }
        let mut canonical_txs = Vec::with_capacity(self.txs.len());
        let mut tx_witnesses = Vec::with_capacity(self.txs.len());
        for tx in &self.txs {
            let (c, w) = tx.split_witness();
            canonical_txs.push(c);
            tx_witnesses.push(w);
        }
        (
            canonical_sys_ops,
            canonical_txs,
            DetachedWitnessBundle {
                sysop_witnesses,
                tx_witnesses,
            },
        )
    }

    /// Synthesizes the deterministic standalone [`SimplexHeader`] for single-host blocks so
    /// single-host `QuantumTrustChain` and multi-host `QtnStorageEngine` share the exact same
    /// [`crate::mtc_plants::L1HeaderTiledLog`] leaf format (`RFC-004` §3.1).
    pub fn to_standalone_simplex_header(
        &self,
        latest_strong_beacon: Hash256,
        latest_strong_beacon_round: u64,
        settled_strong_beacon: Option<StrongBeaconRecord>,
    ) -> SimplexHeader {
        let (_, _, witnesses) = self.split_canonical_body();
        SimplexHeader {
            version: SIMPLEX_HEADER_VERSION,
            chain_id: self.chain_id.clone(),
            epoch: self.pos_seal.epoch,
            view: self.height,
            parent_view: self.height.saturating_sub(1),
            parent_digest: ByteArray::new(self.prev_block_hash),
            proposer_validator_idx: 0,
            proposer_account: self.pos_seal.proposer_account,
            height: self.height,
            timestamp_unix_ms: self.timestamp_unix_ms,
            block_state_root: ByteArray::new(self.block_state_root),
            header_hash: ByteArray::new(self.header_hash()),
            state_root: ByteArray::new(self.state_root),
            parent_header_log_root: ByteArray::new(self.block_mmb_root),
            ct_mmb_root: ByteArray::new(self.ct_mmb_root),
            tx_subtree_root: ByteArray::new(self.tx_merkle_root),
            system_ops_subtree_root: ByteArray::new(self.system_ops_root),
            receipts_subtree_root: ByteArray::new(self.receipts_root),
            witness_subtree_root: ByteArray::new(witnesses.subtree_root()),
            tx_count: self.tx_count as u32,
            system_op_count: self.system_ops.len() as u32,
            block_entropy: ByteArray::new(self.block_entropy),
            randao_reveal: self.pos_seal.randao_reveal,
            next_randao_commit: self.pos_seal.next_randao_commit,
            latest_strong_beacon: ByteArray::new(latest_strong_beacon),
            latest_strong_beacon_round,
            settled_strong_beacon,
        }
    }
}

/// Helper verifying `canonical_sys_ops` against `system_ops_subtree_root` without reconstructing witnesses.
pub fn verify_canonical_sysops_root(
    canonical_sys_ops: &[CanonicalSysOpEntry],
    expected_root: &Hash256,
) -> bool {
    &compute_canonical_system_ops_root(canonical_sys_ops) == expected_root
}

/// First field (if any) in which a replayed block differs from the recorded one.
pub(crate) fn replay_mismatch(
    a: &FinalizedPublicBlock,
    b: &FinalizedPublicBlock,
) -> Option<&'static str> {
    let checks: [(&'static str, bool); 23] = [
        ("state_root", a.state_root == b.state_root),
        ("block_mmb_root", a.block_mmb_root == b.block_mmb_root),
        ("ct_mmb_root", a.ct_mmb_root == b.ct_mmb_root),
        ("block_state_root", a.block_state_root == b.block_state_root),
        ("header_hash", a.header_hash() == b.header_hash()),
        ("block_entropy", a.block_entropy == b.block_entropy),
        ("pos_seal.epoch", a.pos_seal.epoch == b.pos_seal.epoch),
        (
            "pos_seal.randao_reveal",
            a.pos_seal.randao_reveal == b.pos_seal.randao_reveal,
        ),
        (
            "pos_seal.next_randao_commit",
            a.pos_seal.next_randao_commit == b.pos_seal.next_randao_commit,
        ),
        ("tx_count", a.tx_count == b.tx_count),
        ("gas_minted", a.gas_minted == b.gas_minted),
        ("gas_consumed", a.gas_consumed == b.gas_consumed),
        (
            "gas_mint_burned_uqtn",
            a.gas_mint_burned_uqtn == b.gas_mint_burned_uqtn,
        ),
        ("burned_uqtn", a.burned_uqtn == b.burned_uqtn),
        (
            "burn_recycled_uqtn",
            a.burn_recycled_uqtn == b.burn_recycled_uqtn,
        ),
        (
            "insurance_overflow_burned_uqtn",
            a.insurance_overflow_burned_uqtn == b.insurance_overflow_burned_uqtn,
        ),
        (
            "validator_pool_uqtn",
            a.validator_pool_uqtn == b.validator_pool_uqtn,
        ),
        ("signer_pool_uqtn", a.signer_pool_uqtn == b.signer_pool_uqtn),
        (
            "archive_pool_uqtn",
            a.archive_pool_uqtn == b.archive_pool_uqtn,
        ),
        (
            "treasury_pool_uqtn",
            a.treasury_pool_uqtn == b.treasury_pool_uqtn,
        ),
        (
            "insurance_pool_uqtn",
            a.insurance_pool_uqtn == b.insurance_pool_uqtn,
        ),
        (
            "pos_seal.base_emission_uqtn",
            a.pos_seal.base_emission_uqtn == b.pos_seal.base_emission_uqtn,
        ),
        (
            "pos_seal.total_active_stake_uqtn",
            a.pos_seal.total_active_stake_uqtn == b.pos_seal.total_active_stake_uqtn,
        ),
    ];
    checks.iter().find(|(_, ok)| !ok).map(|(name, _)| *name)
}

#[test]
fn block_ancestry_crosses_epoch_and_rejects_regression() {
    let target = epoch_test_header();
    let mut log = crate::mtc_plants::L1HeaderTiledLog::new_in_memory();
    log.append_header_digests(&[[9; 32]; 998]).unwrap();
    log.append_header_digest(&target.simplex_digest()).unwrap();
    let mut proof = SimplexAncestryProof {
        certified_header: SimplexHeader {
            epoch: 2,
            height: 1000,
            view: 1,
            parent_view: 0,
            timestamp_unix_ms: 1000,
            parent_header_log_root: ByteArray::new(log.root_hash()),
            ..target.clone()
        },
        inclusion_proof: log.build_inclusion_proof_at_size(999, 998).unwrap().into(),
    };
    proof.verify_target(&target).unwrap();
    proof.certified_header.epoch = 0;
    assert_eq!(
        proof.verify_target(&target).unwrap_err(),
        "SIMPLEX_ANCESTRY_EPOCH_REGRESSION"
    );
    proof.certified_header.epoch = 2;
    proof.inclusion_proof[0] ^= 1;
    assert!(proof.verify_target(&target).is_err());
}

#[test]
fn block_parallel_tx_tree_matches_rfc9162() {
    let ids: Vec<_> = (0u64..1025)
        .map(|i| mtc_leaf_hash(&i.to_be_bytes()))
        .collect();
    for n in [0, 1, 127, 128, 129, 255, 257, 1024, 1025] {
        let leaves: Vec<_> = ids[..n].iter().map(tx_id_leaf_hash).collect();
        assert_eq!(
            compute_tx_subtree_root(&ids[..n]),
            mth_from_leaf_hashes(&leaves)
        );
    }
}

#[cfg(test)]
pub(crate) fn epoch_test_header() -> SimplexHeader {
    SimplexHeader {
        version: SIMPLEX_HEADER_VERSION,
        chain_id: "epoch-test".into(),
        epoch: 1,
        view: 999,
        parent_view: 998,
        parent_digest: ByteArray::new([0; 32]),
        proposer_validator_idx: 0,
        proposer_account: AccountId::from_u128(1 << 40),
        height: 999,
        timestamp_unix_ms: 999,
        block_state_root: ByteArray::new([0; 32]),
        header_hash: ByteArray::new([0; 32]),
        state_root: ByteArray::new([0; 32]),
        parent_header_log_root: ByteArray::new([0; 32]),
        ct_mmb_root: ByteArray::new([0; 32]),
        tx_subtree_root: ByteArray::new([0; 32]),
        system_ops_subtree_root: ByteArray::new([0; 32]),
        receipts_subtree_root: ByteArray::new([0; 32]),
        witness_subtree_root: ByteArray::new([0; 32]),
        tx_count: 0,
        system_op_count: 0,
        block_entropy: ByteArray::new([0; 32]),
        randao_reveal: ByteArray::new([0; 32]),
        next_randao_commit: ByteArray::new([0; 32]),
        latest_strong_beacon: ByteArray::new([0; 32]),
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
    }
}
