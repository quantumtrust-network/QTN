//! Finalized blocks: header / body layout, Clean-Slate `V8` state commitments (`RFC-002`),
//! block summaries, and independent light-client verification (`verify_finalized_block`).
//!
//! Split out of `chain_kernel.rs`; every item is re-exported from `crate::chain_kernel`.

use crate::account_id::AccountId;
use crate::chain_kernel::{hash_str, SignedPasskeyTx, ThresholdSyscallReceipt};
use crate::fast_plane::{ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose};
use crate::mtc_plants::Hash256;
use crate::system_ops::{compute_system_ops_root, GatewayFeeRecord, SystemOp};
use cbor2::Cbor;
use serde_bytes::ByteArray;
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
        || hash_digest_list(b"QTN-TX-ROOT-V3|", &tx_digests) != block.tx_merkle_root
    {
        return Err("tx_merkle_root does not match the block's transactions".into());
    }
    let expected_receipts_root = hash_digest_list(
        b"QTN-RECEIPTS-ROOT-V3|",
        &block
            .delivered_receipts
            .iter()
            .map(ThresholdSyscallReceipt::digest)
            .collect::<Vec<_>>(),
    );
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

/// Digests committed by `tx_merkle_root`: the transactions' signing digests, or the single
/// gateway-fee digest of a gateway-operation block.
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
