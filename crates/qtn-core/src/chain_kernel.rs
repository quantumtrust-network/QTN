//! QuantumTrust Network Sovereign Self-Sustaining PoS-BFT PKI Chain Kernel (E-RoT `v0.5.0`).
//!
//! ## Equilibrium Root-of-Trust (E-RoT) Tokenomics & Architecture
//! 1. **Service-Staked PoS-BFT (Five-Pool Proof-of-Service)**: Block production and finality are
//!    secured by `QTN`-staked L1 validators & L2 threshold-HSM signers performing useful PKI work.
//!    Block emission `R_base(h) + α · EMA_30d(burn)` splits **35% L1 Validators & dACME / 40% L2
//!    Threshold-HSM Signers & `PQ-vetKD` / 15% MTC-CT Archive & Independent Mirrors / 7% Compliance
//!    Audit Treasury (`TREASURY_POOL`, hard cap `<= 10%`) / 3% PKI Misissuance Insurance Pool
//!    (`INSURANCE_POOL`, capped at `5%` of total supply — overflow is auto-burned!)**, plus
//!    on-chain validator **slashing** (50% burned, 50% `INSURANCE_POOL`).
//! 2. **Dual-Layer Zero-Oracle One-Hop `Gas` Engine**:
//!    - **Symmetric Account Balances**: **`minted_gas`** (1-hop transferable, minted via 100%
//!      permanent `QTN` burn in `BurnQtnForGas`) and **`received_gas`** (0-hop consume-only,
//!      received via `TransferGas`; spent **before** `minted_gas`). Zero reverse `Gas -> QTN`
//!      redemption and zero privileged `Sponsor` role.
//!    - **Lower Layer (`r_reserve`)**: BFT validator stake-weighted 50% median reserve price
//!      (`SetReserveGasRateVote` — Passkey-signed on-chain tx usable directly from a mobile
//!      operator app with zero SSH / zero daemon restart!), clamped `±12.5%` per 24h epoch.
//!    - **Dynamic Layer (Stock-Flow Dual-Pressure)**: Every 1h window (`1,800` blocks), effective
//!      demand adds unspent `Gas` overhang pressure `max(0, total_gas - 24 × target) / 8` to
//!      `max(minted, consumed)`, eliminating exact-target silent hoarding attacks; `mint_rate_uqtn`
//!      is bounded by `[r_reserve, MAX_GAS_MINT_RATE_UQTN]`, `±12.5%` per window, and a `2×`
//!      per-window mint cap.
//!    - **Security-Aligned Pricing Matrix**: `1` light state, `2` short-lived (7d) MTC, `5` 90d
//!      MTC / `PQ-ICCSA`, **`0` revocation (prepaid at issuance!)**, `50` `PQ-vetKD`, `80` 7d
//!      threshold X.509, `120` 90d threshold X.509.
//! 3. **Smooth Exponential Emission + Elastic Burn Recycling + Tiered Staking**:
//!    - Smooth 30-day integer exponential decay (`1.50 -> 0.25 QTN/block`, `T_½ ≈ 2.5 years`, zero
//!      halving-day cliffs) plus `α = 25%` 30-day EMA burn recycling (75% net permanently burned;
//!      strictly anti-self-dealing). Long-run supply is dynamically bounded by burn vs low tail.
//!    - Tiered unbonding cooldowns: **14 days** for L1/delegated stake, **28 days** for L2
//!      threshold-HSM signer bonds (`is_l2_signer = true`). Fiat / USDC billing lives strictly off-chain.
//!
//! ## Security Fixes over v0.2.1
//! - **Real NIST P-256 ECDSA (`p256`)** for `COSE -7 (ES256)` Passkeys (no more SHA-256 secret tag).
//! - **Corrected `RFC 9964`** citation for `COSE -49 (ML-DSA-65)` (was mis-cited as `RFC 9864`).
//! - **Complete length-prefixed `signing_digest(chain_id)`** covering every byte of every payload
//!   variant (including `new_cred.alg`, `new_cred.public_key_bytes`, `subject_pk`, full `ciphertext`,
//!   and `tpk`).
//! - **Complete `pq_lock` quantum ratchet**: Once enabled, `COSE -7 (ES256)` is permanently barred
//!   from **ALL** state-mutating operations (transfers, unbonding, `vetKD`, X.509 issuance, rotation).
//! - **On-chain `dACME` quorum enforcement** inside `RequestThresholdX509Cert` for EVERY DNS SAN.
//! - **Atomic transactional block execution** (rollback on any failed transaction, zero partial
//!   mutation, checked `u64` arithmetic everywhere).
//! - **Comprehensive `block_state_root`** (SMT-CT + accounts + txs + pending syscalls + receipts +
//!   supply/burn) + standalone **`verify_finalized_block()`**.
//! - **90-day leaf validity** (`<= 100-day` Chrome 2027 cap), **126-bit random serials**, pure
//!   `serverAuth` EKU, and **OS CSPRNG** (`os_seeded_rng()`).

pub use crate::account_id::{
    canonicalize_public_key_bytes, derive_account_id, serde_u128_nonce, try_derive_user_account_id,
    validate_canonical_public_key_bytes, verify_user_account_derivation, AccountId,
    AccountIdDeriver, AccountIdError,
};
use crate::clock::{
    emission_slots, unix_now_ms, wall_slot, wall_slot_emission_slots, ChainClock, SLOT_MS,
};
use crate::committee::{
    compute_reshare_selftest_digest, compute_slash_amount_uqtn, fraud_proof_replay_key,
    validate_committee_membership_for_slot,
    validate_endpoint_hint, validate_ml_kem_768_ek, verify_sign_dispute_proof,
    verify_signing_fraud_evidence_full, CommitteeEpochPhase, CommitteeEpochState,
    L2SignerRegistration, Plonky3ReshareProofVerifier, ReshareComplaintRecord, ReshareDealingRecord,
    ReshareProofVerifier, ReshareSession, SigningDisputeSession, ThresholdKeySlot,
    HIGH_BITS_ADJACENT_MIN_COEFFS, RESHARE_ACCUMULATE_WINDOW_BLOCKS,
    RESHARE_COMPLAINT_RESPONSE_BLOCKS, RESHARE_COMPLAINT_WINDOW_BLOCKS,
    RESHARE_DEALING_WINDOW_BLOCKS, RESHARE_SELFTEST_WINDOW_BLOCKS, SIGNING_DISPUTE_WINDOW_BLOCKS,
    SLASH_BPS_COMPLAINT_FAULT, SLASH_BPS_SIGNING_FRAUD,
};
use crate::dkg::PqKeyTranscript;
use crate::fast_plane::{
    ConsensusBlockSignature, ConsensusPublicKey, ConsensusPurpose, ConsensusSession,
    FastConsensusPlane,
};
use crate::identity::{
    authorize_identity_claim, authorize_vetkd_verified_domain_extraction_at_time,
    IdentityRegistration, IdentityRegistry,
};
use crate::rewards::{StakingRewardBalance, StakingRewardLedger};
pub use crate::state_delta::{
    acct_state_key, beacon_buf_state_key, beacon_round_state_key, cert_state_key, comm_state_key,
    compute_standalone_v8_state_root, dacme_state_key, decode_state_db_entry, deleg_state_key,
    fold_standalone_append_root, global_state_key, ident_state_key, prove_standalone_v8_state_key,
    receipt_state_key, reward_state_key, rvote_state_key, signer_state_key, slash_state_key,
    state_db_key, syscall_state_key, sysop_state_key, timelock_utc_state_key, tsa_digest_state_key,
    verify_standalone_v8_state_proof, BeaconNamespaceEntry, BeaconSeedCommitmentRecord,
    DecodedStateEntry, ExternalBlockCommitments, GenesisStaticAnchor, GlobalEconomicsState,
    PersistedCertState, PublicTimelockKeyRecord, StateDelta, StrongBeaconRecord,
    TimestampAnchorRecord, V8StateProof, NS_BEACON, NS_BEACON_BUF,
};
use crate::system_ops::{compute_system_ops_root, GatewayFeeRecord, SystemOp};
pub use crate::block::{
    build_tx_inclusion_proof, compute_receipts_subtree_root, compute_tx_subtree_root,
    tx_id_leaf_hash, verify_block_body_and_invariants, verify_block_body_and_invariants_with_clock,
    verify_canonical_sysops_root, verify_finalized_block, verify_tx_inclusion_proof,
    BlockAccountingInputs, CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload,
    DetachedWitnessBundle, FinalizedBlockSummary, FinalizedPublicBlock, ServiceStakedPosSeal,
    SimplexAncestryProof, SimplexHeader, StateRootInputs, StoredCanonicalBlock, SysOpWitnessEntry,
    TxWitnessEntry, SIMPLEX_HEADER_VERSION,
};
use crate::block::{block_tx_digests, hash_digest_list, replay_mismatch};
use crate::csr::verify_and_extract_x509_cert_serial_and_pk;
use crate::mtc_plants::{
    cert_smt_key, l1_header_leaf_hash, CertLifecycleStatus, CertRegistryLedger,
    CertRegistryOverlay, CertRegistrySnapshot, CertRegistryWrite, CtCertRecord, Hash256, MapRead,
    MapWrite, MtcCaTrack, MtcLogEntry, MtcSingleLogFrontier, OverlayMap, OverlaySet,
    RewardLedgerOverlay, TbsCertLogEntryParams, CHROME_CQRP_SHORTLIVED_BLOCKS,
    DEFAULT_LEAF_VALIDITY_BLOCKS, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
};
use crate::p2p_node::{
    choose_live_signers, is_safe_acme_dns_identifier, slot_nonce_manifest_digest, slot_w1_digest,
    NetworkedP2pCluster, PrivateOnlineSignClusterOutcome, ReplicaFailure, WirePairwiseMaskOpening,
    WirePoly, WireSigShareBundle, VETKD_BASE_SESSION_LIMIT,
};
use crate::pki_chain::{
    DAcmeReplicaAttestation, RootTrack, DEFAULT_PUBLIC_CRL_URL, DEFAULT_PUBLIC_ICA_URL,
};
use crate::pq_vetkd::{
    AggregatedEncryptedVetKdShare, PqTransportPublicKey, PqVetKdCiphertext,
    PqVetKdMasterPublicKey, VetKdIdentityScope,
};
use crate::ring::{
    compute_c_tilde, compute_mu, compute_tr, expand_a, high_bits_adjacent_count, high_bits_vec,
    mat_vec_mul, mod_q, os_seeded_rng, pk_decode, poly_mul, sample_in_ball, w1_decode, Poly,
    CTILDE_BYTES, D as MLDSA_D, K, L, PK_BYTES, SIG_BYTES, W1_BYTES,
};
use crate::shamir::{inv_mod_q, lagrange_coefficients, validate_signer_set, NodeId};
use crate::stash::PreSignatureBundlePublic;
use crate::time_util::{
    format_x509_time_from_unix, parse_x509_time, DEFAULT_LEAF_VALIDITY_DAYS,
    SHORTLIVED_LEAF_VALIDITY_DAYS,
};
use crate::x509::{
    assemble_x509_certificate_der, encode_spki_ml_dsa_65, validate_subscriber_revocation_reason,
    DistinguishedName, REVOCATION_REASON_SUPERSEDED,
};
use cbor2::Cbor;
use cose2::{iana as cose_iana, Error as CoseError, Key as CoseKey, Label as CoseLabel, Sign1Message};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use p256::ecdsa::signature::{Signer as P256Signer, Verifier as P256Verifier};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use p256::Sec1Point;
use rand_chacha::ChaCha20Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_bytes::{ByteArray, ByteBuf};
use sha2::Sha256;
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

pub const DEFAULT_CHAIN_ID: &str = "qtn-sovereign-devnet-5";

/// Fixed-point token precision: `1 QTN = 1_000_000 micro-QTN (uQTN)`.
pub const MICRO_QTN: u64 = 1_000_000;
/// Recommended minimum L1 validator/account PoS stake bond reference: `10.0 QTN`.
pub const ACCOUNT_STAKE_BOND_UQTN: u64 = 10 * MICRO_QTN;
/// Recommended minimum L2 threshold-HSM signer bond reference: `100.0 QTN` (higher liability tier).
pub const MIN_L2_SIGNER_BOND_UQTN: u64 = 100 * MICRO_QTN;
/// Mainnet genesis reference supply (`100,000,000 QTN`, fully vested/locked on-chain per spec).
pub const MAINNET_GENESIS_SUPPLY_UQTN: u64 = 100_000_000 * MICRO_QTN;
/// Mainnet genesis allocation shares in basis points (sum == `10_000`).
pub const GENESIS_ALLOC_ECOSYSTEM_BPS: u64 = 3_500; // 35% community, dev grants, mirror cold-start
pub const GENESIS_ALLOC_FOUNDATION_BPS: u64 = 2_000; // 20% non-profit QuantumTrust Authority (Track A)
pub const GENESIS_ALLOC_TEAM_BPS: u64 = 1_800; // 18% core contributors (1y cliff + 4y linear)
pub const GENESIS_ALLOC_SUPPORTERS_BPS: u64 = 1_500; // 15% early infra/strategic supporters (1y + 3y)
pub const GENESIS_ALLOC_LIQUIDITY_BPS: u64 = 700; // 7% initial liquidity
pub const GENESIS_ALLOC_INSURANCE_SEED_BPS: u64 = 500; // 5% day-one INSURANCE_POOL seed (7% + 5% = 12%)

/// Canonical PoS epoch length (`24 hours` = `43,200` 2s blocks).
pub const EPOCH_BLOCKS: u64 = 43_200;
/// L1 / delegated unbonding cooldown period (`14 days` = `604,800` 2s blocks).
pub const UNBOND_COOLDOWN_BLOCKS: u64 = 14 * EPOCH_BLOCKS;
/// L2 threshold `ML-DSA-65` / HSM signer unbonding cooldown (`28 days` = `1,209,600` 2s blocks).
pub const L2_SIGNER_UNBOND_COOLDOWN_BLOCKS: u64 = 28 * EPOCH_BLOCKS;
/// Physical BFT wall-clock L1 / delegated unbonding cooldown (`14 days` = `1,209,600,000 ms`).
pub const UNBOND_COOLDOWN_MS: u64 = UNBOND_COOLDOWN_BLOCKS * SLOT_MS;
/// Physical BFT wall-clock L2 threshold signer unbonding cooldown (`28 days` = `2,419,200,000 ms`).
pub const L2_SIGNER_UNBOND_COOLDOWN_MS: u64 = L2_SIGNER_UNBOND_COOLDOWN_BLOCKS * SLOT_MS;
/// Default periodic `StrongBeacon` collection & threshold extraction window (`30` blocks ≈ `60 s`
/// on block-indexed test chains).
pub const DEFAULT_STRONG_BEACON_WINDOW_BLOCKS: u64 = 30;
/// Default wall-clock `StrongBeacon` collection & extraction cadence (`30` 2s wall slots = `60 s`),
/// preventing burst-block amplification (`R2-TB-08`).
pub const DEFAULT_STRONG_BEACON_WINDOW_SLOTS: u64 = 30;
/// Minimum self-bonded stake (`10.0 QTN`) required to submit a `StrongBeacon` seed pre-commitment
/// on top of certified L1 validator roster membership (`R2-TB-02`).
pub const MIN_BEACON_CONTRIBUTOR_BOND_UQTN: u64 = ACCOUNT_STAKE_BOND_UQTN;
/// Slashing rate (`1%` = `100 bps`) applied to a validator that pre-commits a structurally valid
/// `NS_BEACON_BUF` ciphertext whose FO-IBE payload fails decryption or 32-byte length check.
pub const SLASH_BPS_BEACON_GARBAGE: u64 = 100;

/// Computes the canonical `SHA3-256` root over the frozen `NS_BEACON_BUF` seed commitment set
/// for `StrongBeacon` round `round` (`R2-TB-01`, `V07`). Sorted by `AccountId`.
pub fn compute_beacon_seed_set_root(
    round: u64,
    commits: &[(&AccountId, &BeaconSeedCommitmentRecord)],
) -> Hash256 {
    use sha3::Digest;
    let mut sorted: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> = commits.to_vec();
    sorted.sort_by_key(|(acct, _)| **acct);
    let mut h = Sha3_256::new();
    h.update(b"QTN-BEACON-SEED-SET-ROOT-V1|");
    h.update(round.to_be_bytes());
    h.update((sorted.len() as u32).to_be_bytes());
    for (acct, rec) in sorted {
        h.update(acct.as_bytes());
        h.update(rec.committed_height.to_be_bytes());
        h.update(*rec.ciphertext_digest);
    }
    h.finalize().into()
}

/// Derives a validator's zeroized 32-byte static `randao_master_seed` from its secret key seed.
pub fn derive_validator_randao_master_seed(
    validator_sk_seed: &[u8; 32],
) -> zeroize::Zeroizing<[u8; 32]> {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-MASTER-SEED-V1|");
    h.update(validator_sk_seed);
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    out
}

/// Stateless-seed RANDAO secret preimage `r_k` for `validator` at on-chain sequence `nonce`:
/// `SHA3-256("QTN-RANDAO-SECRET-V1|" || randao_master_seed || len(chain_id) || chain_id || validator || nonce_be64)`.
pub fn derive_randao_reveal(
    randao_master_seed: &[u8; 32],
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-SECRET-V1|");
    h.update(randao_master_seed);
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(validator.as_bytes());
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

/// Stateless-seed RANDAO public commitment `C_k` binding `(chain_id, validator, nonce, randao_reveal)`:
/// `SHA3-256("QTN-RANDAO-COMMIT-V1|" || len(chain_id) || chain_id || validator || nonce_be64 || randao_reveal)`.
pub fn compute_randao_commit(
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
    randao_reveal: &Hash256,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDAO-COMMIT-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(validator.as_bytes());
    h.update(nonce.to_be_bytes());
    h.update(randao_reveal);
    h.finalize().into()
}

/// Computes `(randao_reveal_k, next_randao_commit_{k+1})` idempotently from on-chain `nonce = k`,
/// zeroizing the future preimage `r_{k+1}` before returning.
pub fn derive_randao_step(
    randao_master_seed: &[u8; 32],
    chain_id: &str,
    validator: AccountId,
    nonce: u64,
) -> (Hash256, Hash256) {
    use zeroize::Zeroize;
    let r_k = derive_randao_reveal(randao_master_seed, chain_id, validator, nonce);
    let next_nonce = nonce.saturating_add(1);
    let mut r_next = derive_randao_reveal(randao_master_seed, chain_id, validator, next_nonce);
    let c_next = compute_randao_commit(chain_id, validator, next_nonce, &r_next);
    r_next.zeroize();
    (r_k, c_next)
}

/// Updates the per-block `FastBeacon` mixing the previous `fast_beacon`, the latest finalized
/// zero-bias `StrongBeacon`, the block `height`, `proposer`, and verified `randao_reveal`.
pub fn compute_fast_beacon(
    prev_fast_beacon: &Hash256,
    latest_strong_beacon: &Hash256,
    height: u64,
    proposer: AccountId,
    randao_reveal: &Hash256,
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-FAST-BEACON-V1|");
    h.update(prev_fast_beacon);
    h.update(latest_strong_beacon);
    h.update(height.to_be_bytes());
    h.update(proposer.as_bytes());
    h.update(randao_reveal);
    h.finalize().into()
}

/// Context-separated deterministic `RandomTape` PRF (post-quantum `raw_rand` analogue):
/// `SHA3-256("QTN-RANDOM-TAPE-V1|" || chain_id || height || strong_beacon || fast_beacon || purpose_domain || context)`.
pub fn derive_onchain_randomness(
    chain_id: &str,
    height: u64,
    fast_beacon: &Hash256,
    strong_beacon: &Hash256,
    purpose_domain: &str,
    context: &[u8],
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-RANDOM-TAPE-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(height.to_be_bytes());
    h.update(strong_beacon);
    h.update(fast_beacon);
    h.update((purpose_domain.len() as u32).to_be_bytes());
    h.update(purpose_domain.as_bytes());
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.finalize().into()
}

/// Immutable per-round `StrongBeacon` application PRF independent of query tip `fast_beacon`
/// (`B03`, `R2-TB-04`):
/// `SHA3-256("QTN-STRONG-BEACON-DERIVE-V1|" || chain_id || round || resolved_height || strong_beacon || purpose_domain || context)`.
pub fn derive_strong_beacon_round_randomness(
    chain_id: &str,
    round: u64,
    resolved_height: u64,
    strong_beacon: &Hash256,
    purpose_domain: &str,
    context: &[u8],
) -> Hash256 {
    use sha3::Digest;
    let mut h = Sha3_256::new();
    h.update(b"QTN-STRONG-BEACON-DERIVE-V1|");
    h.update((chain_id.len() as u32).to_be_bytes());
    h.update(chain_id.as_bytes());
    h.update(round.to_be_bytes());
    h.update(resolved_height.to_be_bytes());
    h.update(strong_beacon);
    h.update((purpose_domain.len() as u32).to_be_bytes());
    h.update(purpose_domain.as_bytes());
    h.update((context.len() as u32).to_be_bytes());
    h.update(context);
    h.finalize().into()
}

/// Unbiased deterministic Fisher-Yates subset selection of `k` distinct `dACME` attestor `NodeId`s
/// driven by `derive_onchain_randomness` (`RFC §4.2`, zero modulo bias).
pub fn select_dacme_attestor_subset(
    candidates: &[NodeId],
    k: usize,
    chain_id: &str,
    height: u64,
    fast_beacon: &Hash256,
    strong_beacon: &Hash256,
    context: &[u8],
) -> Vec<NodeId> {
    if candidates.is_empty() || k == 0 {
        return Vec::new();
    }
    let mut pool = candidates.to_vec();
    pool.sort_unstable();
    pool.dedup();
    let take = k.min(pool.len());
    let mut seed = derive_onchain_randomness(
        chain_id,
        height,
        fast_beacon,
        strong_beacon,
        "dacme-attestor-select-v1",
        context,
    );
    let mut ctr: u64 = 0;
    let mut next_u64 = |seed_ref: &mut Hash256| -> u64 {
        use sha3::Digest;
        let mut h = Sha3_256::new();
        h.update(b"QTN-FISHER-YATES-PRF-V1|");
        h.update(*seed_ref);
        h.update(ctr.to_be_bytes());
        ctr = ctr.wrapping_add(1);
        let out: Hash256 = h.finalize().into();
        if ctr & 3 == 0 {
            *seed_ref = out;
        }
        u64::from_be_bytes(out[..8].try_into().unwrap())
    };
    for i in 0..take {
        let rem = (pool.len() - i) as u64;
        let zone = u64::MAX - (u64::MAX % rem);
        let draw = loop {
            let v = next_u64(&mut seed);
            if v < zone {
                break (v % rem) as usize;
            }
        };
        pool.swap(i, i + draw);
    }
    pool.truncate(take);
    pool
}

pub(crate) fn parse_chain_timelock_utc_scope(chain_id: &str, enforced_scope: &str) -> Option<u64> {
    let rest = enforced_scope.strip_prefix("chain:")?;
    let (embedded_chain, inner) = rest.split_once('|')?;
    if embedded_chain != chain_id {
        return None;
    }
    inner.strip_prefix("timelock-utc:")?.parse::<u64>().ok()
}

pub(crate) fn parse_chain_beacon_round_scope(chain_id: &str, enforced_scope: &str) -> Option<u64> {
    let rest = enforced_scope.strip_prefix("chain:")?;
    let (embedded_chain, inner) = rest.split_once('|')?;
    if embedded_chain != chain_id {
        return None;
    }
    inner.strip_prefix("beacon-round:")?.parse::<u64>().ok()
}
/// Soft per-operator reward weight cap (`15%`) preserving multi-cloud & jurisdictional diversity.
pub const OPERATOR_REWARD_CAP_BPS: u64 = 1_500;

// =============================================================================
// E-RoT Smooth Exponential Emission + 30-Day EMA Burn Recycling + Five Pools
// =============================================================================

/// Initial base block emission at height 0: `1.50 QTN/block` (~21.35M QTN in Year 1 after smooth decay).
pub const INITIAL_BLOCK_REWARD_UQTN: u64 = 1_500_000;
/// Compatibility alias for [`INITIAL_BLOCK_REWARD_UQTN`].
pub const BASE_BLOCK_REWARD_UQTN: u64 = INITIAL_BLOCK_REWARD_UQTN;
/// Perpetual tail base block emission floor: `0.25 QTN/block` (`3.942M QTN/year`).
pub const TAIL_BLOCK_REWARD_UQTN: u64 = 250_000;
/// Smooth decay step interval: `30 days` (`1,296,000` 2s blocks) — eliminates cliff halving shocks.
pub const EMISSION_DECAY_STEP_BLOCKS: u64 = 30 * EPOCH_BLOCKS;
/// Fixed-point scale (`10^9`) for integer-only exponential decay.
pub const EMISSION_DECAY_SCALE: u128 = 1_000_000_000;
/// Exact 30-day decay multiplier `round(10^9 * 2^(-30 / 912.5))` for half-life `T_half = 2.5 years`.
pub const EMISSION_DECAY_STEP_MUL: u128 = 977_469_294;

/// Demand-elastic burn recycling ratio `α = 25%` (`2,500 bps`) of the 30-day EMA daily `QTN` burn.
/// The remaining `75%` is always permanently net-burned; strictly anti-self-dealing (EIP-1559).
pub const BURN_RECYCLE_BPS: u64 = 2_500;
/// Rolling EMA horizon (`30` daily epochs ≈ 30 days) smoothing recycled security budgets.
pub const BURN_EMA_WINDOW_EPOCHS: u64 = 30;

/// Five-pool Proof-of-Service distribution shares in basis points (sum == `10_000`).
pub const POOL_SHARE_VALIDATOR_BPS: u64 = 3_500; // 35% L1 PoS validators & multi-vantage dACME
pub const POOL_SHARE_SIGNER_BPS: u64 = 4_000; // 40% L2 threshold ML-DSA-65 / HSM & PQ-vetKD
pub const POOL_SHARE_ARCHIVE_BPS: u64 = 1_500; // 15% MTC-CT archive & independent mirror cosigners
pub const POOL_SHARE_TREASURY_BPS: u64 = 700; // 7% compliance audit treasury (Track A WebTrust/HSM)
pub const POOL_SHARE_INSURANCE_BPS: u64 = 300; // 3% PKI misissuance insurance reserve
/// Hard protocol governance ceiling on the compliance audit treasury share (`10%`).
pub const TREASURY_POOL_MAX_BPS: u64 = 1_000;
/// Target reserve cap for `INSURANCE_POOL` (`5%` of total `QTN` supply); overflow is auto-burned!
pub const INSURANCE_POOL_CAP_BPS: u64 = 500;

// =============================================================================
// E-RoT Dual-Layer One-Hop `Gas` Constants (Zero External Fiat Oracle)
// =============================================================================

/// Security-aligned signing-capacity `Gas` matrix (`1 Gas` = 1 lightweight state capacity unit).
pub const GAS_COST_LIGHT_STATE: u64 = 1;
/// 7-day short-lived CQRP / AI Agent MTC entry (`104 Gas/year` — strongly favors dense MTC trees).
pub const GAS_COST_MTC_SHORTLIVED: u64 = 2;
/// 90-day standard MTC leaf entry / `PQ-ICCSA` registration & rotation.
pub const GAS_COST_MTC_ENTRY: u64 = 5;
/// Certificate / identity revocation is **prepaid at issuance (`0 Gas`)** for zero-friction WebPKI
/// emergency response upon key compromise.
pub const GAS_COST_REVOCATION: u64 = 0;
/// `9-of-13` ZK-bound `PQ-vetKD` threshold derivation (high-margin confidential compute primitive).
pub const GAS_COST_PQ_VETKD: u64 = 50;
/// Signed fallback submission carries a full FO-IBE ciphertext. Proposer system ops remain free.
pub const GAS_COST_BEACON_SEED: u64 = GAS_COST_PQ_VETKD;
/// 7-day short-lived `9-of-13` threshold `ML-DSA-65` X.509 issuance (includes prepaid revocation).
pub const GAS_COST_THRESHOLD_X509_SHORTLIVED: u64 = 80;
/// 90-day standard `9-of-13` threshold `ML-DSA-65` X.509 issuance (includes 90d CRL + prepaid revocation).
pub const GAS_COST_THRESHOLD_X509: u64 = 120;

/// Maximum `Gas` consumed across transactions inside a single 2-second finalized block.
pub const MAX_BLOCK_GAS: u64 = 10_000;

/// Dynamic `QTN -> Gas` rate-adjustment window (`1,800` 2s blocks ≈ `1 hour`).
pub const GAS_RATE_WINDOW_BLOCKS: u64 = 1_800;
/// Realistic genesis target signing capacity per 1-hour window (`10,000 Gas/h` ≈ `876k` X.509/yr
/// at 100-Gas equiv, or `17.52M` 90d MTC/yr); scales via governance as L2 HSM committees expand.
pub const DEFAULT_TARGET_GAS_PER_WINDOW: u64 = 10_000;
/// Hard per-window `Gas` mint cap multiplier (`2 × target_gas_per_window`), bounding hoard spikes.
pub const GAS_WINDOW_MINT_CAP_MULTIPLIER: u64 = 2;
/// Safe unspent `Gas` backlog buffer (`24` windows ≈ 24h of target signing capacity).
pub const GAS_OVERHANG_BUFFER_WINDOWS: u64 = 24;
/// Stock-Flow dual-pressure drain divisor (`K_drain = 8` windows): unspent `Gas` above the buffer
/// adds `max(0, total_gas_supply - buffer) / 8` to effective demand, defeating exact-target hoarding.
pub const GAS_OVERHANG_DRAIN_WINDOWS: u64 = 8;
/// Maximum step per window for `mint_rate_uqtn` and per 24h epoch for `reserve_rate_uqtn` (`±12.5%`).
pub const GAS_RATE_MAX_CHANGE_DENOM: u64 = 8;

/// Genesis `QTN -> Gas` burn rate & initial validator reserve floor (`0.01 QTN` per `1 Gas`).
pub const INITIAL_GAS_MINT_RATE_UQTN: u64 = 10_000;
/// Absolute protocol minimum `QTN -> Gas` burn rate floor (`0.0001 QTN` per `1 Gas`).
pub const MIN_GAS_MINT_RATE_UQTN: u64 = 100;
/// Absolute protocol maximum `QTN -> Gas` burn rate ceiling (`10.0 QTN` per `1 Gas`).
pub const MAX_GAS_MINT_RATE_UQTN: u64 = 10 * MICRO_QTN;

/// Computes the stake-weighted 50% lower median of validator `r_reserve` votes (`< 1/3` BFT safe
/// from both upward and downward Byzantine manipulation, zero floating point).
pub fn compute_stake_weighted_median_rate(votes: &[(u64, u64)]) -> Option<u64> {
    let mut entries: Vec<(u64, u128)> = votes
        .iter()
        .filter(|(_, w)| *w > 0)
        .map(|(r, w)| ((*r).clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN), *w as u128))
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort_by_key(|(r, _)| *r);
    let total_weight: u128 = entries.iter().map(|(_, w)| *w).sum();
    let mut acc: u128 = 0;
    for (rate, weight) in entries {
        acc += weight;
        if acc.saturating_mul(2) >= total_weight {
            return Some(rate);
        }
    }
    None
}

/// Deterministic 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct EmissionEmaState {
    /// Active 24h epoch index (`height / EPOCH_BLOCKS`).
    #[cbor(key = 1)]
    pub ema_epoch: u64,
    /// Cumulative `uQTN` burned by `Gas` minting during `ema_epoch` (fed into EMA on epoch close).
    #[cbor(key = 2)]
    pub epoch_burned_uqtn: u64,
    /// Smoothed 30-day EMA of daily burned `uQTN`.
    #[cbor(key = 3)]
    pub ema_daily_burned_uqtn: u64,
}

impl EmissionEmaState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            ema_epoch: start_height / EPOCH_BLOCKS,
            epoch_burned_uqtn: 0,
            ema_daily_burned_uqtn: 0,
        }
    }

    /// Additional per-block security reward recycled from `ema_daily_burned_uqtn` (`α = 25%`).
    pub fn per_block_recycle_uqtn(&self) -> u64 {
        let num = (self.ema_daily_burned_uqtn as u128).saturating_mul(BURN_RECYCLE_BPS as u128);
        let den = 10_000u128 * (EPOCH_BLOCKS as u128);
        (num / den) as u64
    }

    /// Rolls closed 24h epochs into the 30-day integer EMA (`new = (ema * 29 + daily) / 30`).
    pub fn advance_to_height(&mut self, height: u64) {
        let new_epoch = height / EPOCH_BLOCKS;
        if new_epoch <= self.ema_epoch {
            return;
        }
        let n = BURN_EMA_WINDOW_EPOCHS as u128;
        self.ema_daily_burned_uqtn = ((self.ema_daily_burned_uqtn as u128)
            .saturating_mul(n - 1)
            .saturating_add(self.epoch_burned_uqtn as u128)
            / n) as u64;
        self.epoch_burned_uqtn = 0;
        let remaining_empty = new_epoch - self.ema_epoch - 1;
        self.ema_epoch = new_epoch;
        for _ in 0..remaining_empty {
            if self.ema_daily_burned_uqtn == 0 {
                break;
            }
            self.ema_daily_burned_uqtn =
                ((self.ema_daily_burned_uqtn as u128).saturating_mul(n - 1) / n) as u64;
        }
    }
}

/// Deterministic, dual-layer zero-oracle on-chain `QTN -> Gas` BME exchange-rate controller:
/// 1. **Lower Floor (`reserve_rate_uqtn`)**: BFT stake-weighted 50% median validator reserve vote
///    (updated every 24h epoch, clamped `±12.5%`). Prevents cold-start collapse without a fiat oracle.
/// 2. **Stock-Flow Dual-Pressure (`mint_rate_uqtn`)**: Adjusts every 1h window (`1,800` blocks) from
///    `max(minted, consumed) + overhang_pressure`, eliminating silent exact-target hoarding attacks.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GasRateState {
    /// Active 1h rate-adjustment window index (`height / GAS_RATE_WINDOW_BLOCKS`).
    #[cbor(key = 1)]
    pub window_index: u64,
    /// Current burn price of `1 Gas` in `micro-QTN (uQTN)` (`100%` permanently burned on mint).
    #[cbor(key = 2)]
    pub mint_rate_uqtn: u64,
    /// Target signing capacity (`Gas` per `GAS_RATE_WINDOW_BLOCKS` window).
    #[cbor(key = 3)]
    pub target_gas_per_window: u64,
    /// Cumulative `Gas` minted by burning `QTN` in `window_index`.
    #[cbor(key = 4)]
    pub window_gas_minted: u64,
    /// Cumulative `Gas` consumed by state/signing operations in `window_index`.
    #[cbor(key = 5)]
    pub window_gas_consumed: u64,
    /// Active 24h epoch index (`height / EPOCH_BLOCKS`) for `reserve_rate_uqtn`.
    #[cbor(key = 6)]
    pub reserve_epoch: u64,
    /// Dynamic BFT validator stake-weighted median reserve price floor (`uQTN` per `1 Gas`).
    #[cbor(key = 7)]
    pub reserve_rate_uqtn: u64,
    /// Block height at which `window_index` opened (`0` at genesis); guarantees exact refund
    /// subtraction even when burst block heights decouple from 2-second wall-clock slots.
    #[cbor(key = 8)]
    #[serde(default)]
    pub window_open_height: u64,
}

impl GasRateState {
    pub fn genesis(start_height: u64) -> Self {
        Self {
            window_index: start_height / GAS_RATE_WINDOW_BLOCKS,
            mint_rate_uqtn: INITIAL_GAS_MINT_RATE_UQTN,
            target_gas_per_window: DEFAULT_TARGET_GAS_PER_WINDOW,
            window_gas_minted: 0,
            window_gas_consumed: 0,
            reserve_epoch: start_height / EPOCH_BLOCKS,
            reserve_rate_uqtn: INITIAL_GAS_MINT_RATE_UQTN,
            window_open_height: start_height,
        }
    }

    /// Maximum `Gas` that may be minted inside a single window (`2 × target_gas_per_window`).
    pub fn max_mint_per_window(&self) -> u64 {
        self.target_gas_per_window
            .saturating_mul(GAS_WINDOW_MINT_CAP_MULTIPLIER)
    }

    /// Remaining mintable `Gas` headroom in the active window.
    pub fn remaining_mint_capacity(&self) -> u64 {
        self.max_mint_per_window()
            .saturating_sub(self.window_gas_minted)
    }

    /// Safe unspent `Gas` backlog threshold (`24 × target_gas_per_window`).
    pub fn overhang_buffer_gas(&self) -> u64 {
        self.target_gas_per_window
            .saturating_mul(GAS_OVERHANG_BUFFER_WINDOWS)
    }

    /// Additional stock-pressure demand added when `total_gas_supply > overhang_buffer_gas()`.
    pub fn overhang_pressure_gas(&self, total_gas_supply: u64) -> u64 {
        let buffer = self.overhang_buffer_gas();
        if total_gas_supply <= buffer {
            0
        } else {
            ((total_gas_supply - buffer) / GAS_OVERHANG_DRAIN_WINDOWS).max(1)
        }
    }

    /// Active rate floor `max(MIN_GAS_MINT_RATE_UQTN, reserve_rate_uqtn)`.
    pub fn effective_floor_uqtn(&self) -> u64 {
        self.reserve_rate_uqtn
            .clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN)
    }

    /// Exact `uQTN` required to burn-and-mint `gas_amount` at the active window's `mint_rate_uqtn`.
    pub fn quote_burn_uqtn(&self, gas_amount: u64) -> Result<u64, String> {
        gas_amount
            .checked_mul(self.mint_rate_uqtn)
            .ok_or_else(|| "gas burn quote overflow".to_string())
    }

    /// Single-epoch clamped step (`±12.5%`) moving `current` toward `target_median`.
    pub fn step_reserve_rate(current: u64, target_median: Option<u64>) -> u64 {
        let cur = current.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        let Some(raw_tgt) = target_median else {
            return cur;
        };
        let tgt = raw_tgt.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        let max_step = (cur / GAS_RATE_MAX_CHANGE_DENOM).max(1);
        if tgt > cur {
            cur.saturating_add((tgt - cur).min(max_step))
                .min(MAX_GAS_MINT_RATE_UQTN)
        } else if tgt < cur {
            cur.saturating_sub((cur - tgt).min(max_step))
                .max(MIN_GAS_MINT_RATE_UQTN)
        } else {
            cur
        }
    }

    fn compute_step_rate(
        rate: u64,
        floor_rate: u64,
        target: u64,
        window_minted: u64,
        window_consumed: u64,
        total_gas_supply: u64,
    ) -> u64 {
        let floor = floor_rate.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
        if target == 0 {
            return rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
        }
        let denom = GAS_RATE_MAX_CHANGE_DENOM as u128;
        let max_step = ((rate / GAS_RATE_MAX_CHANGE_DENOM).max(1)) as u128;
        let buffer = target.saturating_mul(GAS_OVERHANG_BUFFER_WINDOWS);
        let overhang = if total_gas_supply > buffer {
            ((total_gas_supply - buffer) / GAS_OVERHANG_DRAIN_WINDOWS).max(1)
        } else {
            0
        };
        let flow = window_minted.max(window_consumed);
        let effective = flow.saturating_add(overhang);
        let target_u128 = target as u128;
        let rate_u128 = rate as u128;

        if effective > target {
            let excess = (effective - target) as u128;
            let raw_delta = rate_u128
                .saturating_mul(excess)
                / target_u128.saturating_mul(denom);
            let step = raw_delta.max(1).min(max_step);
            rate_u128
                .saturating_add(step)
                .clamp(floor as u128, MAX_GAS_MINT_RATE_UQTN as u128) as u64
        } else if effective < target {
            // Overhang brake: never decay downward while unspent Gas exceeds the 24h buffer.
            if total_gas_supply > buffer {
                return rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
            }
            let slack = (target - effective) as u128;
            let raw_delta = rate_u128
                .saturating_mul(slack)
                / target_u128.saturating_mul(denom);
            let step = raw_delta.max(1).min(max_step);
            rate_u128
                .saturating_sub(step)
                .clamp(floor as u128, MAX_GAS_MINT_RATE_UQTN as u128) as u64
        } else {
            rate.clamp(floor, MAX_GAS_MINT_RATE_UQTN)
        }
    }

    /// Projected `mint_rate_uqtn` once the current 1h window closes under current counters.
    pub fn next_window_rate(&self, total_gas_supply: u64) -> u64 {
        Self::compute_step_rate(
            self.mint_rate_uqtn,
            self.reserve_rate_uqtn,
            self.target_gas_per_window,
            self.window_gas_minted,
            self.window_gas_consumed,
            total_gas_supply,
        )
    }

    /// Projected `reserve_rate_uqtn` at the next 24h epoch rollover given validator vote median.
    pub fn next_epoch_reserve_rate(&self, median_vote: Option<u64>) -> u64 {
        Self::step_reserve_rate(self.reserve_rate_uqtn, median_vote)
    }

    /// Pure forecast of the active `mint_rate_uqtn` that will apply at `height`.
    pub fn rate_at_height(
        &self,
        height: u64,
        total_gas_supply: u64,
        median_vote: Option<u64>,
    ) -> u64 {
        let mut copy = self.clone();
        copy.advance_to_height_with_reserve(height, total_gas_supply, median_vote);
        copy.mint_rate_uqtn
    }

    /// Convenience wrapper advancing closed windows with no validator reserve-vote change.
    pub fn advance_to_height(&mut self, height: u64, total_gas_supply: u64) {
        self.advance_to_height_with_reserve(height, total_gas_supply, None);
    }

    /// Deterministically advances 24h `reserve_rate_uqtn` epochs and 1h `mint_rate_uqtn` windows
    /// up to `height`.
    pub fn advance_to_height_with_reserve(
        &mut self,
        height: u64,
        total_gas_supply: u64,
        median_vote: Option<u64>,
    ) {
        self.advance_to_slot_at_height_with_reserve(height, height, total_gas_supply, median_vote);
    }

    /// Deterministically advances 24h `reserve_rate_uqtn` epochs and 1h `mint_rate_uqtn` windows
    /// driven by 2-second wall-clock `slot_index`, recording `block_height` when a new window opens.
    pub fn advance_to_slot_at_height_with_reserve(
        &mut self,
        slot_index: u64,
        block_height: u64,
        total_gas_supply: u64,
        median_vote: Option<u64>,
    ) {
        let new_epoch = slot_index / EPOCH_BLOCKS;
        if new_epoch > self.reserve_epoch {
            let elapsed_epochs = new_epoch - self.reserve_epoch;
            self.reserve_epoch = new_epoch;
            if let Some(tgt) = median_vote {
                let clamped_tgt = tgt.clamp(MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN);
                for _ in 0..elapsed_epochs {
                    let next = Self::step_reserve_rate(self.reserve_rate_uqtn, Some(clamped_tgt));
                    self.reserve_rate_uqtn = next;
                    if next == clamped_tgt {
                        break;
                    }
                }
            }
        }
        let floor = self.effective_floor_uqtn();
        let new_window = slot_index / GAS_RATE_WINDOW_BLOCKS;
        if new_window <= self.window_index {
            self.mint_rate_uqtn = self.mint_rate_uqtn.clamp(floor, MAX_GAS_MINT_RATE_UQTN);
            return;
        }
        // Close the active 1h window using its recorded mint/consumption counters + stock overhang.
        self.mint_rate_uqtn = Self::compute_step_rate(
            self.mint_rate_uqtn,
            floor,
            self.target_gas_per_window,
            self.window_gas_minted,
            self.window_gas_consumed,
            total_gas_supply,
        );
        self.window_gas_minted = 0;
        self.window_gas_consumed = 0;
        self.window_open_height = block_height;
        let remaining_empty = new_window - self.window_index - 1;
        self.window_index = new_window;

        // Close any intervening empty 1h windows (short-circuiting at equilibrium/bounds).
        for _ in 0..remaining_empty {
            let next = Self::compute_step_rate(
                self.mint_rate_uqtn,
                floor,
                self.target_gas_per_window,
                0,
                0,
                total_gas_supply,
            );
            if next == self.mint_rate_uqtn {
                break;
            }
            self.mint_rate_uqtn = next;
        }
    }
}

// `AccountId` is re-exported from `crate::account_id` (16-byte strongly-typed newtype).

fn fixed_pow_1e9(mut base: u128, mut exp: u64) -> u128 {
    let mut res: u128 = EMISSION_DECAY_SCALE;
    while exp > 0 {
        if exp & 1 == 1 {
            res = res.saturating_mul(base) / EMISSION_DECAY_SCALE;
        }
        base = base.saturating_mul(base) / EMISSION_DECAY_SCALE;
        exp >>= 1;
    }
    res
}

/// Computes deterministic smooth 30-day exponential base block emission:
/// `R_tail + (R_init - R_tail) * 2^(-t / 2.5yr)` using pure integer fixed-point math (`zero f64`).
/// Decays smoothly from `1.50 QTN/block` (`~21.35M QTN` in Year 1) down to perpetual
/// `0.25 QTN/block` (`3.942M QTN/year`) tail security floor without cliff halving shocks.
pub fn block_base_emission_uqtn(height: u64) -> u64 {
    let steps = height / EMISSION_DECAY_STEP_BLOCKS;
    if steps >= 1_000 {
        return TAIL_BLOCK_REWARD_UQTN;
    }
    let factor = fixed_pow_1e9(EMISSION_DECAY_STEP_MUL, steps);
    let span = (INITIAL_BLOCK_REWARD_UQTN - TAIL_BLOCK_REWARD_UQTN) as u128;
    TAIL_BLOCK_REWARD_UQTN + ((span * factor) / EMISSION_DECAY_SCALE) as u64
}

/// COSE Algorithm Identifiers supporting WebAuthn transition to Post-Quantum (`RFC 9964`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CosePasskeyAlg {
    /// Classical WebAuthn `ES256` (NIST P-256 ECDSA, COSE alg `-7`) for legacy device onboarding.
    Es256Classical = -7,
    /// Post-Quantum WebAuthn / Hardware Passkey `ML-DSA-65` (COSE alg `-49`, IETF **RFC 9964**).
    MlDsa65PostQuantum = -49,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PasskeyCredential {
    #[cbor(key = 1)]
    pub cred_id: String,
    #[cbor(key = 2)]
    pub alg: CosePasskeyAlg,
    /// `MlDsa65PostQuantum`: exact 1,952 B FIPS 204 PK.
    /// `Es256Classical`: canonical 33 B compressed SEC1 encoded NIST P-256 verifying key (`0x02`/`0x03`).
    #[cbor(key = 3)]
    pub public_key_bytes: ByteBuf,
}

impl PasskeyCredential {
    /// Encodes this Passkey credential as a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR map:
    /// - `COSE -49 (ML-DSA-65)`: `kty = AKP (7)`, `alg = -49`, `pub (-1) = 1952 B` (RFC 9964)
    /// - `COSE -7 (ES256)`: `kty = EC2 (2)`, `alg = -7`, `crv (-1) = P-256 (1)`, `x (-2)`, `y (-3)`
    pub fn to_cose_key_cbor(&self) -> Result<Vec<u8>, String> {
        let mut key = CoseKey::new();
        key.set_kid(self.cred_id.as_bytes().to_vec());
        match self.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                if self.public_key_bytes.len() != PK_BYTES {
                    return Err("invalid ML-DSA-65 public key length for COSE_Key AKP".into());
                }
                key.set_kty(cose_iana::KeyTypeAKP);
                key.set_alg(cose_iana::AlgorithmML_DSA_65);
                key.0
                    .insert(cose_iana::AKPKeyParameterPub, self.public_key_bytes.to_vec());
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&self.public_key_bytes)
                    .map_err(|_| "invalid NIST P-256 SEC1 public key for COSE_Key EC2")?;
                let pt = vk.to_sec1_point(false);
                let x = pt.x().ok_or("missing P-256 x coordinate")?;
                let y = pt.y().ok_or("missing P-256 y coordinate")?;
                key.set_kty(cose_iana::KeyTypeEC2);
                key.set_alg(cose_iana::AlgorithmES256);
                key.0
                    .insert(cose_iana::EC2KeyParameterCrv, cose_iana::EllipticCurveP_256);
                key.0.insert(cose_iana::EC2KeyParameterX, x.to_vec());
                key.0.insert(cose_iana::EC2KeyParameterY, y.to_vec());
            }
        }
        key.to_vec().map_err(|e| format!("COSE_Key encode error: {}", e))
    }

    /// Decodes a canonical RFC 9052 / RFC 9964 `COSE_Key` CBOR byte slice back into `PasskeyCredential`.
    pub fn from_cose_key_cbor(cbor_bytes: &[u8]) -> Result<Self, String> {
        let key = CoseKey::from_slice(cbor_bytes)
            .map_err(|e| format!("COSE_Key decode error: {}", e))?;
        let kid_bytes = key
            .kid()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kid")?;
        let cred_id = String::from_utf8(kid_bytes.to_vec())
            .map_err(|_| "COSE_Key kid is not valid UTF-8")?;
        let kty = key
            .kty()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing kty")?;
        let alg = key
            .alg()
            .map_err(|e| e.to_string())?
            .ok_or("COSE_Key missing alg")?;

        if kty == CoseLabel::Int(cose_iana::KeyTypeAKP)
            && alg == CoseLabel::Int(cose_iana::AlgorithmML_DSA_65)
        {
            let pub_bytes = key
                .0
                .get_bytes(cose_iana::AKPKeyParameterPub)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key AKP missing pub (-1)")?;
            let pk_arr: [u8; PK_BYTES] = pub_bytes
                .try_into()
                .map_err(|_| "COSE_Key AKP pub must be 1952 bytes")?;
            ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| "malformed ML-DSA-65 public key in COSE_Key")?;
            Ok(Self {
                cred_id,
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_arr.to_vec()),
            })
        } else if kty == CoseLabel::Int(cose_iana::KeyTypeEC2)
            && alg == CoseLabel::Int(cose_iana::AlgorithmES256)
        {
            let crv = key
                .0
                .get_label(cose_iana::EC2KeyParameterCrv)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing crv (-1)")?;
            if crv != CoseLabel::Int(cose_iana::EllipticCurveP_256) {
                return Err("COSE_Key EC2 must use P-256 (crv = 1)".into());
            }
            let x = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterX)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing x (-2)")?;
            let y = key
                .0
                .get_bytes(cose_iana::EC2KeyParameterY)
                .map_err(|e| e.to_string())?
                .ok_or("COSE_Key EC2 missing y (-3)")?;
            let x_arr: [u8; 32] = x.try_into().map_err(|_| "P-256 x must be 32 bytes")?;
            let y_arr: [u8; 32] = y.try_into().map_err(|_| "P-256 y must be 32 bytes")?;
            let pt = Sec1Point::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
            let vk = P256VerifyingKey::from_sec1_point(&pt)
                .map_err(|_| "invalid P-256 point in COSE_Key")?;
            Ok(Self {
                cred_id,
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: ByteBuf::from(vk.to_sec1_point(true).as_bytes().to_vec()),
            })
        } else {
            Err("unsupported COSE_Key (kty, alg) combination".into())
        }
    }
}

/// Unified On-Chain Account Abstraction State with Irreversible Quantum Ratchet (`pq_lock`),
/// Pure-BME One-Hop `Gas` Balances (`minted_gas` + `received_gas`), and 14-Day PoS Unbonding Queue.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AccountState {
    #[cbor(key = 1)]
    pub account_id: AccountId,
    #[cbor(key = 2)]
    pub credentials: BTreeMap<String, PasskeyCredential>,
    /// Once `true`, classical `COSE -7 (ES256)` Passkeys are permanently barred from **ALL** txs
    /// and ACME v2 requests!
    #[cbor(key = 3)]
    pub pq_lock: bool,
    #[cbor(key = 4)]
    pub key_epoch: u64,
    #[cbor(key = 5)]
    pub tx_nonce: u64,
    /// Active self-bonded PoS stake securing consensus & slashing (14-day cooldown; does NOT mint free `Gas`).
    #[cbor(key = 6)]
    pub locked_bond_uqtn: u64,
    /// Active stake delegated to L1 PoS-BFT validators (earns staking yield, 14-day unbond cooldown).
    #[cbor(key = 7)]
    #[serde(default)]
    pub delegated_uqtn: u64,
    /// Stake currently cooling down for 14 days.
    #[cbor(key = 8)]
    pub unbonding_uqtn: u64,
    #[cbor(key = 9)]
    pub unbond_unlock_height: u64,
    /// Transferable, accumulable `QTN` balance.
    #[cbor(key = 10)]
    pub liquid_uqtn: u64,
    /// One-hop transferable, non-redeemable `Gas` minted directly into this account via
    /// `BurnQtnForGas` (self-mint or third-party top-up). May be consumed or transferred ONCE
    /// via `TransferGas` (landing in the recipient's `received_gas`).
    #[cbor(key = 11)]
    #[serde(default)]
    pub minted_gas: u64,
    /// Zero-hop (non-transferable, non-redeemable) `Gas` received via `TransferGas`.
    /// Consumed **before** `minted_gas` and cannot be re-transferred (blocks multi-hop DEX pools).
    #[cbor(key = 12)]
    #[serde(default)]
    pub received_gas: u64,
    /// Optional recovery guardian account (protects `pq_lock` users against sole-device loss).
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardian_account: Option<AccountId>,
    /// When `true`, this account serves in the L2 threshold `ML-DSA-65` / HSM signer tier and is
    /// subject to the longer **28-day** unbonding cooldown (`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS`).
    #[cbor(key = 14)]
    #[serde(default)]
    pub is_l2_signer: bool,
    /// Monotonic validator stateless-seed RANDAO reveal counter `k`.
    #[cbor(key = 24)]
    #[serde(default)]
    pub randao_nonce: u64,
    /// Active stateless-seed RANDAO commitment `C_k = SHA3-256("QTN-RANDAO-COMMIT-V1|" || ... || r_k)`.
    #[cbor(key = 25)]
    #[serde(default)]
    pub randao_commit: ByteArray<32>,
    /// BFT consensus wall-clock unbond unlock timestamp (UNIX ms; drift-immune across variable block pace).
    #[cbor(key = 26)]
    #[serde(default)]
    pub unbond_unlock_unix_ms: u64,
}

/// Compatibility alias for [`AccountState`].
pub type PasskeyAccountState = AccountState;

impl AccountState {
    /// Total spendable `Gas` balance (`received_gas + minted_gas`).
    pub fn total_gas(&self) -> u64 {
        self.received_gas.saturating_add(self.minted_gas)
    }

    /// Consumes `cost` units of `Gas`, spending non-transferable `received_gas` first so the
    /// account retains as much 1-hop transferable `minted_gas` as possible.
    pub(crate) fn consume_gas(&mut self, cost: u64) -> Result<(), String> {
        let total = self
            .received_gas
            .checked_add(self.minted_gas)
            .ok_or("gas balance overflow")?;
        if total < cost {
            return Err(format!(
                "INSUFFICIENT_GAS: need {} Gas, have {} Gas",
                cost, total
            ));
        }
        let from_received = self.received_gas.min(cost);
        self.received_gas -= from_received;
        self.minted_gas -= cost - from_received;
        Ok(())
    }

    /// Canonical account hash (leaf input of the `V7` accounts Merkle tree).
    pub fn canonical_hash(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"QTN-ACCT-V6|");
        sha3::Digest::update(&mut h, self.account_id.as_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.pq_lock)]);
        sha3::Digest::update(&mut h, self.key_epoch.to_be_bytes());
        sha3::Digest::update(&mut h, self.tx_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.locked_bond_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.delegated_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbonding_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.unbond_unlock_height.to_be_bytes());
        sha3::Digest::update(&mut h, self.liquid_uqtn.to_be_bytes());
        sha3::Digest::update(&mut h, self.minted_gas.to_be_bytes());
        sha3::Digest::update(&mut h, self.received_gas.to_be_bytes());
        sha3::Digest::update(&mut h, [u8::from(self.is_l2_signer)]);
        match self.guardian_account {
            Some(g) => {
                sha3::Digest::update(&mut h, [1u8]);
                sha3::Digest::update(&mut h, g);
            }
            None => sha3::Digest::update(&mut h, [0u8]),
        }
        sha3::Digest::update(&mut h, (self.credentials.len() as u32).to_be_bytes());
        for (cid, cred) in &self.credentials {
            sha3::Digest::update(&mut h, (cid.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, cid.as_bytes());
            sha3::Digest::update(&mut h, (cred.cred_id.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, cred.cred_id.as_bytes());
            sha3::Digest::update(&mut h, (cred.alg as i32).to_be_bytes());
            sha3::Digest::update(&mut h, (cred.public_key_bytes.len() as u32).to_be_bytes());
            sha3::Digest::update(&mut h, &cred.public_key_bytes);
        }
        sha3::Digest::update(&mut h, self.randao_nonce.to_be_bytes());
        sha3::Digest::update(&mut h, self.randao_commit.as_slice());
        sha3::Digest::update(&mut h, self.unbond_unlock_unix_ms.to_be_bytes());
        sha3::Digest::finalize(h).into()
    }
}

/// Optional algebraic fault proof for [`SystemPrimitivePayload::FinalizeVetKdChallenge`] (`V05`):
/// proves on-chain that a delivered `PQ-vetKD` aggregate fails key recovery under the order's
/// committed Ring-LWE transport public key `tpk`, entitling `debited_account` to a `received_gas`
/// refund when all signers stayed silent (while never penalizing silence on signer stake).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdInvalidDeliveryProof {
    #[cbor(key = 1)]
    pub share_input: crate::pq_vetkd::protocol::ShareInput,
    #[cbor(key = 2)]
    pub delivered_aggregate: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub tsk_cbor: ByteBuf,
}

/// First-class On-Chain System Primitives (`sys::qtn`).
/// Calling module scope (`caller_module_id`) is kernel-injected — never user-spoofable.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum SystemPrimitivePayload {
    /// Adds/rotates a Passkey credential or irreversibly enables `pq_lock`.
    RotateOrAddPasskey {
        #[cbor(key = 1)]
        new_cred: PasskeyCredential,
        #[cbor(key = 2)]
        enable_pq_lock: bool,
    },
    /// Revokes a lost/compromised Passkey credential (refuses to remove the last credential, or the
    /// last `COSE -49 ML-DSA-65` credential when `pq_lock == true`).
    RevokePasskey {
        #[cbor(key = 3)]
        cred_id: String,
    },
    /// Configures or clears an optional recovery guardian account.
    SetGuardianRecovery {
        #[cbor(key = 4)]
        guardian_account: Option<AccountId>,
    },
    /// Opens and funds a brand-new unified account directly from `sender`'s liquid balance
    /// (zero unbacked inflation; strict supply conservation).
    ///
    /// Enforces:
    /// 1. `initial_cred` uses canonical public key encoding (33 B compressed SEC1 for `ES256`).
    /// 2. `new_account_id == derive_account_id(initial_cred.alg, &initial_cred.public_key_bytes, derivation_nonce)`.
    /// 3. `!new_account_id.is_system_reserved()` (`> u32::MAX`) and not already occupied.
    /// 4. Mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`initial_pop`) signed by `initial_cred`.
    RegisterAccount {
        #[cbor(key = 5)]
        new_account_id: AccountId,
        #[cbor(key = 6)]
        initial_cred: PasskeyCredential,
        #[cbor(key = 7)]
        #[serde(with = "serde_u128_nonce")]
        derivation_nonce: u128,
        #[cbor(key = 8)]
        initial_pop: ByteBuf,
        #[cbor(key = 9)]
        pq_lock: bool,
        #[cbor(key = 10)]
        initial_bond_uqtn: u64,
        #[cbor(key = 11)]
        initial_liquid_uqtn: u64,
    },
    /// Transfers liquid `QTN` tokens.
    TransferQtn {
        #[cbor(key = 12)]
        to: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Moves liquid `QTN` into self-bonded PoS stake (`locked_bond_uqtn`), securing validator
    /// consensus and slashing collateral (14-day cooldown; does NOT mint free `Gas`).
    BondStake {
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Unidirectional pure-BME `QTN -> Gas` burn-and-mint primitive.
    /// Permanently burns `QTN` at the active capacity-anchored `mint_rate_uqtn` to credit
    /// 1-hop transferable `minted_gas` to `recipient` (self or third-party top-up).
    /// If `sender.total_gas() == 0`, automatically mints & consumes the `1 Gas` tx execution fee
    /// inline (included inside `max_burn_uqtn`) so funded `QTN` accounts can never soft-lock.
    BurnQtnForGas {
        #[cbor(key = 30)]
        recipient: AccountId,
        #[cbor(key = 31)]
        gas_amount: u64,
        #[cbor(key = 32)]
        max_burn_uqtn: u64,
    },
    /// One-hop `Gas` transfer (`sender.minted_gas -> to.received_gas`).
    /// Transferred `Gas` lands in `to.received_gas` (consume-only, cannot be re-transferred),
    /// supporting voluntary order refunds and account migration without enabling multi-hop DEX pools.
    TransferGas {
        #[cbor(key = 12)]
        to: AccountId,
        #[cbor(key = 33)]
        amount: u64,
    },
    /// Delegates liquid `QTN` to an L1 PoS-BFT validator account.
    DelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Undelegates stake from a validator into the 14-day unbonding cooldown queue.
    UndelegateStake {
        #[cbor(key = 14)]
        validator_account: AccountId,
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Submits or updates the validator's on-chain `r_reserve` minimum `Gas` rate vote (`uQTN/Gas`).
    /// Signed with the validator's Passkey (`COSE_Sign1`), enabling mobile operator apps to tune
    /// `r_reserve` live with zero SSH access and zero validator daemon restarts!
    SetReserveGasRateVote {
        #[cbor(key = 34)]
        reserve_rate_uqtn: u64,
    },
    /// Initiates refundable PoS bond withdrawal (14-day cooldown for L1, 28-day for L2 signers).
    InitiateUnbond {
        #[cbor(key = 13)]
        amount_uqtn: u64,
    },
    /// Claims cooled-down unbonded `QTN` once `height >= unbond_unlock_height`.
    ClaimUnbonded,
    /// Withdraws the caller's pending staking rewards (validator + L2 signer pools) to liquid `QTN`.
    ClaimStakingRewards,
    /// Invokes `sys::pq_vetkd_derive` scoped to `"sys:vetkd::dmsg-vault"` (requires valid ZK proof).
    CallAppVaultDerive {
        #[cbor(key = 16)]
        identity_suffix: String,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Invokes `sys::pq_vetkd_derive` scoped to `"sys:vetkd::timelock-seal"` if `height >= unlock_height`.
    CallTimelockDerive {
        #[cbor(key = 19)]
        unlock_height: u64,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
    },
    /// Ciphertext-free Module-MP12 offline `PQ-vetKD` V3 identity-key extraction across all three
    /// [`VetKdIdentityScope`] authorization models (`AccountPrivate`, `VerifiedDomain`, `TimeLock`).
    DeriveVetKdIdentityKey {
        #[cbor(key = 80)]
        scope: VetKdIdentityScope,
        #[cbor(key = 81)]
        sub_identity: String,
        #[cbor(key = 18)]
        tpk: PqTransportPublicKey,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
    },
    /// Registers a native or CQRP MTC leaf entry in the Sparse Merkle CT tree (`<= 100-day` expiry).
    /// Setting `shortlived = true` issues a 7-day CQRP entry (`2 Gas` vs `5 Gas` for 90-day).
    ///
    /// `identity_uri` is bound through the on-chain identity registry ([`crate::identity`]):
    /// DNS-authority URIs (`scheme://<dns-name>/...`, `did:web:`) require `>= threshold` signed
    /// `dACME` attestations for that name bound to `spki_sha256`; opaque URIs are owner-only and
    /// `qtn://<AccountId>/...` belongs to that account. Re-registering supersedes (revokes, reason
    /// 4) the identity's previous record.
    RegisterMtcCert {
        #[cbor(key = 20)]
        root_track: RootTrack,
        #[cbor(key = 21)]
        identity_uri: String,
        #[cbor(key = 22)]
        spki_sha256: ByteArray<32>,
        #[cbor(key = 29)]
        #[serde(default)]
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
        /// Optional full DER `SubjectPublicKeyInfo` (`M12`). When supplied, the kernel validates
        /// canonical DER SPKI structure, verifies `SHA-256(spki_der) == spki_sha256`, and derives
        /// `spki_alg_tlv` and 20-byte `subjectKeyIdentifier` directly from `spki_der`.
        #[cbor(key = 82)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spki_der: Option<ByteBuf>,
    },
    /// High-priority emergency certificate revocation (caller must own the certificate; **`0 Gas`**,
    /// prepaid at issuance for zero-friction WebPKI compromise response!).
    ///
    /// `reason_code` must be a subscriber reason (`0, 1, 3, 4, 5, 9`). The kernel ALWAYS stamps the
    /// block time as `revocationDate`; `revocation_utc` is kept for wire compatibility and must be
    /// empty or a well-formed RFC 5280 time (it is otherwise ignored).
    RevokeCert {
        #[cbor(key = 23)]
        serial_be: ByteBuf,
        #[cbor(key = 24)]
        reason_code: u8,
        #[cbor(key = 25)]
        revocation_utc: String,
    },
    /// Queues post-finality `9-of-13` `ML-DSA-65` X.509 signing (REQUIRES `>= threshold` verified
    /// `dACME` validator signatures for EVERY DNS SAN!).
    /// Setting `shortlived = true` issues a 7-day cert (`80 Gas` vs `120 Gas` for 90-day).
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
        dacme_attestations: Vec<DAcmeReplicaAttestation>,
        #[cbor(key = 35)]
        #[serde(default)]
        shortlived: bool,
    },
    /// Registers or updates an L2 threshold signer account with its persistent `ML-DSA-65`
    /// identity key and canonical FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`).
    /// Requires `locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN` and enables the 28-day cooldown.
    RegisterL2Signer {
        #[cbor(key = 36)]
        auth_pk: ByteArray<PK_BYTES>,
        #[cbor(key = 37)]
        kem_ek: ByteBuf,
        #[cbor(key = 38)]
        endpoint_hint: String,
    },
    /// Proposes a committee rotation (`t-of-n -> t'-of-n'`) for `key_slot` (`Root`, `Ica`, `VetKd`),
    /// entering Phase 1 (`Dealing`). Caller must be an active member of the current committee.
    ProposeCommitteeRotation {
        #[cbor(key = 69)]
        consent: Option<crate::threshold::RotationConsent>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 40)]
        target_members: BTreeMap<NodeId, AccountId>,
        #[cbor(key = 41)]
        new_threshold: usize,
    },
    /// Phase 1 resharing dealing submitted by an outgoing committee member `dealer_id`.
    SubmitReshareDealing {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 43)]
        dealer_id: NodeId,
        #[cbor(key = 44)]
        subshare_commitments: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 45)]
        ciphertext_digests: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 46)]
        deal_proof: ByteBuf,
    },
    /// Phase 2 resharing complaint filed by an incoming member `receiver_id` against `dealer_id`.
    FileReshareComplaint {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 43)]
        dealer_id: NodeId,
        #[cbor(key = 47)]
        receiver_id: NodeId,
    },
    /// Phase 2 dealer response revealing `kem_seed_m` and `ciphertext_bytes` for deterministic
    /// on-chain replay. An invalid opening penalizes the dealer. Either result retires the round.
    RespondReshareComplaint {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 47)]
        receiver_id: NodeId,
        #[cbor(key = 48)]
        kem_seed_m: ByteArray<32>,
        #[cbor(key = 49)]
        ciphertext_bytes: ByteBuf,
    },
    /// Permissionless deterministic phase transition / deadline timeout enforcer for `key_slot`
    /// (closes an uncontested `ComplaintWindow` into `Accumulating`, or aborts a timed-out attempt).
    AdvanceResharePhase {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
    },
    /// Phase 3 incoming member commitment `C_j^(e+1)` + accumulation proof.
    CommitResharedEpoch {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 47)]
        receiver_id: NodeId,
        #[cbor(key = 50)]
        new_share_commitment: ByteArray<32>,
        #[cbor(key = 51)]
        acc_proof: ByteBuf,
    },
    /// Phase 4 activation gate: verifies the new committee's `ML-DSA-65` self-test signature
    /// against the preserved public key and atomically promotes `target_epoch` to `Active`.
    ActivateResharedEpoch {
        #[cbor(key = 73)]
        rotation_id: ByteArray<32>,
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 42)]
        target_epoch: u64,
        #[cbor(key = 52)]
        test_msg_sig: ByteBuf,
    },
    /// Submits non-repudiable threshold signing or L1 consensus fraud evidence (`BundleEquivocation`,
    /// `PairwiseMaskForgery`, or `L1ConsensusEquivocation`) to slash 50% of `culprit_account`'s bond
    /// and eject it from committee eligibility.
    SubmitSigningFraudProof {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 55)]
        culprit_account: AccountId,
        #[cbor(key = 56)]
        evidence: ByteBuf,
    },
    /// Opens an on-chain `SignDisputeAir` challenge session for `(key_slot, bundle_id, slot_idx)`
    /// after verifying all `t` `COSE_Sign1`-signed [`WireSigShareBundle`]s and confirming on-chain
    /// that `HighBits(A * z - c * t1 * 2^D)` fails the deterministic honest carry envelope.
    OpenSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 57)]
        signer_set: Vec<NodeId>,
        #[cbor(key = 58)]
        tbs_der: ByteBuf,
        #[cbor(key = 59)]
        w1_encoded: ByteBuf,
        #[cbor(key = 60)]
        nonce_commitments: BTreeMap<NodeId, ByteArray<32>>,
        #[cbor(key = 61)]
        signed_bundles: Vec<WireSigShareBundle>,
    },
    /// Answers an open [`SigningDisputeSession`] with a `COSE_Sign1`-signed
    /// [`WirePairwiseMaskOpening`] and a Plonky3 `SignDisputeAir` STARK proof exonerating `node_id`.
    RespondSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
        #[cbor(key = 62)]
        node_id: NodeId,
        #[cbor(key = 63)]
        pairwise_opening: WirePairwiseMaskOpening,
        #[cbor(key = 64)]
        sign_dispute_proof: ByteBuf,
    },
    ReportThresholdFraud {
        #[cbor(key = 68)]
        header_evidence: ByteBuf,
    },
    /// Detached payer consent, only valid inside a gateway order.
    AuthorizeThresholdFee {
        #[cbor(key = 65)]
        order_digest: ByteArray<32>,
        #[cbor(key = 66)]
        max_gas: u64,
        #[cbor(key = 67)]
        valid_until: u64,
    },
    /// Close expired disputes without penalizing silence.
    FinalizeSigningDispute {
        #[cbor(key = 39)]
        key_slot: ThresholdKeySlot,
        #[cbor(key = 53)]
        bundle_id: u64,
        #[cbor(key = 54)]
        slot_idx: u32,
    },
    /// Submits a certified L1 validator's 32-byte encrypted `StrongBeacon` seed pre-commitment for
    /// `beacon_round` (`50 Gas` tx fee; at most one commitment per validator per round).
    SubmitBeaconSeed {
        #[cbor(key = 83)]
        beacon_round: u64,
        #[cbor(key = 17)]
        ciphertext: PqVetKdCiphertext,
    },
    /// Quorum-authorized online replenishment of the active `PQ-vetKD` epoch's offline perturbation
    /// pool capacity and refreshed member anchor commitments (`R2-VK-03`, `V04`).
    ReplenishVetKdPerturbationPool {
        #[cbor(key = 84)]
        epoch: u64,
        #[cbor(key = 85)]
        new_capacity: u64,
        #[cbor(key = 86)]
        new_share_commitments: crate::threshold::Headers,
        #[cbor(key = 87)]
        votes: crate::threshold::Votes,
    },
    /// Opens a post-delivery optimistic `PQ-vetKD` challenge without exposing private `tsk` (`V05`).
    ChallengeDeliveredVetKd {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
    },
    /// Submits a signer's deterministic `VetKdExtractShareAir` dispute STARK proof answering an
    /// open post-delivery challenge (`V05`): valid proof matching the delivered `output_digest`
    /// exonerates the signer; invalid or equivocated proof slashes the signer and refunds
    /// `paid_gas` into `debited_account.received_gas`.
    SubmitVetKdDisputeProof {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
        #[cbor(key = 89)]
        share_input: crate::pq_vetkd::protocol::ShareInput,
        #[cbor(key = 90)]
        contribution: crate::pq_vetkd::protocol::Contribution,
    },
    /// Closes an expired post-delivery `PQ-vetKD` challenge without penalizing silence (`V05`),
    /// optionally verifying an algebraic [`VetKdInvalidDeliveryProof`] to refund `paid_gas` into
    /// `debited_account.received_gas` when no signer answered.
    FinalizeVetKdChallenge {
        #[cbor(key = 88)]
        delivery_anchor: crate::threshold::Id,
        #[cbor(key = 92)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refund_proof: Option<VetKdInvalidDeliveryProof>,
    },
    /// Anchors a 32-byte digest into `NS_BEACON` bound to the executing finalized block's BFT
    /// height, millisecond timestamp, and beacons (`1 Gas`, multi-host PQ TSA — `R2-TB-06`, `B11`).
    AnchorTimestampDigest {
        #[cbor(key = 91)]
        digest: ByteArray<32>,
    },
    /// Compact, key-bound Protocol 21 input. No detached dACME witnesses:
    /// domains must already have a qualifying on-chain ownership record.
    DeriveVetKdByKey {
        #[cbor(key = 93)]
        master_key_id: ByteArray<32>,
        #[cbor(key = 80)]
        scope: VetKdIdentityScope,
        #[cbor(key = 81)]
        sub_identity: String,
        #[cbor(key = 94)]
        transport: crate::pq_vetkd::TransportKeyRef,
    },
}

pub(crate) fn hash_str(h: &mut Sha3_256, s: &str) {
    sha3::Digest::update(h, (s.len() as u32).to_be_bytes());
    sha3::Digest::update(h, s.as_bytes());
}

fn hash_bytes(h: &mut Sha3_256, b: &[u8]) {
    sha3::Digest::update(h, (b.len() as u64).to_be_bytes());
    sha3::Digest::update(h, b);
}

fn hash_tpk(h: &mut Sha3_256, tpk: &PqTransportPublicKey) {
    sha3::Digest::update(h, *tpk.rho_tpk);
    hash_bytes(h, &tpk.b_tpk_packed);
}

fn hash_vetkd_ct_and_tpk(h: &mut Sha3_256, ct: &PqVetKdCiphertext, tpk: &PqTransportPublicKey) {
    sha3::Digest::update(h, [ct.version]);
    hash_str(h, &ct.canister_scope);
    hash_str(h, &ct.identity);
    hash_bytes(h, &ct.kem_packed);
    hash_bytes(h, &ct.encrypted_payload);
    sha3::Digest::update(h, *ct.aead_tag);
    hash_tpk(h, tpk);
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignedPasskeyTx {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub sender: AccountId,
    #[cbor(key = 3)]
    pub cred_id: String,
    #[cbor(key = 4)]
    pub nonce: u64,
    #[cbor(key = 5)]
    pub payload: SystemPrimitivePayload,
    #[cbor(key = 6)]
    pub signature: ByteBuf,
}

impl SignedPasskeyTx {
    /// Complete, length-prefixed canonical transaction digest (`tx_id`) decoupled from transient
    /// authentication signatures (`signature`, `RegisterAccount.initial_pop`, `DAcmeReplicaAttestation.signature`)
    /// so `CanonicalTxEntry::tx_id() == SignedPasskeyTx::signing_digest()` (`RFC-004` §3.3).
    pub fn signing_digest(&self) -> [u8; 32] {
        let h = tx_digest_prefix(&self.chain_id, self.sender, &self.cred_id, self.nonce);
        signed_payload_digest(h, &self.payload)
    }
}

struct DigestWriter<'a>(&'a mut Sha3_256);
impl std::io::Write for DigestWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        sha3::Digest::update(self.0, buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Only for definite structs with ascending integer keys, arrays and
// BTreeMaps of unsigned IDs (or fixed pairs of IDs). Their regular encoding
// is already canonical. Never stream a general unordered map this way.
fn hash_ordered_cbor(h: &mut Sha3_256, value: &impl Serialize) {
    let len = cbor2::serialized_size(value).expect("serializable transaction field");
    sha3::Digest::update(h, len.to_be_bytes());
    cbor2::to_writer(value, DigestWriter(h)).expect("infallible hash sink");
}

fn hash_ordered_threshold_value(domain: &str, value: &impl Serialize) -> Hash256 {
    let mut h = qtn_zk::threshold::hash_prefix(domain).expect("static threshold domain");
    cbor2::to_writer(value, DigestWriter(&mut h)).expect("serializable threshold field");
    sha3::Digest::finalize(h).into()
}

fn tx_digest_prefix(chain_id: &str, sender: AccountId, cred_id: &str, nonce: u64) -> Sha3_256 {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-PASSKEY-TX|");
    hash_str(&mut h, chain_id);
    sha3::Digest::update(&mut h, sender.as_bytes());
    hash_str(&mut h, cred_id);
    sha3::Digest::update(&mut h, nonce.to_be_bytes());

    h
}

pub(crate) fn canonical_tx_digest(tx: &CanonicalTxEntry) -> Hash256 {
    let mut h = tx_digest_prefix(&tx.chain_id, tx.sender, &tx.cred_id, tx.nonce);
    match &tx.payload {
        CanonicalTxPayload::Standard { payload } => return signed_payload_digest(h, payload),
        CanonicalTxPayload::SubmitBeaconSeed {
            beacon_round,
            ciphertext_digest,
        } => {
            sha3::Digest::update(&mut h, [0x24]);
            sha3::Digest::update(&mut h, beacon_round.to_be_bytes());
            sha3::Digest::update(&mut h, **ciphertext_digest);
        }
        CanonicalTxPayload::RegisterAccount {
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_uqtn,
            initial_liquid_uqtn,
        } => hash_registration(
            &mut h,
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_uqtn,
            initial_liquid_uqtn,
        ),
        CanonicalTxPayload::DeriveVetKdIdentityKey {
            scope,
            sub_identity,
            tpk,
            dacme_attestations,
        } => hash_derivation(
            &mut h,
            scope,
            sub_identity,
            tpk,
            dacme_attestations.iter().map(|att| att.digest()),
        ),
        CanonicalTxPayload::RegisterMtcCert {
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations,
            shortlived,
            spki_der,
        } => hash_mtc_registration(
            &mut h,
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            spki_der,
        ),
        CanonicalTxPayload::RequestThresholdX509Cert {
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations,
            shortlived,
        } => hash_x509_request(
            &mut h,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
        ),
    }
    sha3::Digest::finalize(h).into()
}

#[allow(clippy::too_many_arguments)]
fn hash_registration(
    h: &mut Sha3_256,
    new_account_id: &AccountId,
    initial_cred: &PasskeyCredential,
    derivation_nonce: &u128,
    pq_lock: &bool,
    initial_bond_uqtn: &u64,
    initial_liquid_uqtn: &u64,
) {
    sha3::Digest::update(h, [0x0C]);
    sha3::Digest::update(h, new_account_id.as_bytes());
    hash_str(h, &initial_cred.cred_id);
    sha3::Digest::update(h, (initial_cred.alg as i32).to_be_bytes());
    hash_bytes(h, &initial_cred.public_key_bytes);
    sha3::Digest::update(h, derivation_nonce.to_be_bytes());
    sha3::Digest::update(h, [u8::from(*pq_lock)]);
    sha3::Digest::update(h, initial_bond_uqtn.to_be_bytes());
    sha3::Digest::update(h, initial_liquid_uqtn.to_be_bytes());
}

#[allow(clippy::too_many_arguments)]
fn hash_derivation(
    h: &mut Sha3_256,
    scope: &VetKdIdentityScope,
    sub_identity: &str,
    tpk: &PqTransportPublicKey,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
) {
    sha3::Digest::update(h, [0x23]);
    // Length-prefix the same display form without allocating a String.
    struct ScopeWriter<'a>(u32, Option<&'a mut Sha3_256>);
    impl std::fmt::Write for ScopeWriter<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.wrapping_add(s.len() as u32);
            if let Some(out) = &mut self.1 {
                sha3::Digest::update(*out, s.as_bytes());
            }
            Ok(())
        }
    }
    let mut writer = ScopeWriter(0, None);
    let tag = crate::pq_vetkd::ScopeTag(scope);
    let args = format_args!("chain:{DEFAULT_CHAIN_ID}|{tag}");
    std::fmt::write(&mut writer, args).unwrap();
    sha3::Digest::update(h, writer.0.to_be_bytes());
    writer.1 = Some(h);
    std::fmt::write(&mut writer, args).unwrap();
    hash_str(
        h,
        crate::pq_vetkd::normalize_vetkd_sub_identity(scope, sub_identity),
    );
    hash_tpk(h, tpk);
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_mtc_registration(
    h: &mut Sha3_256,
    root_track: &RootTrack,
    identity_uri: &str,
    spki_sha256: &ByteArray<32>,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
    shortlived: &bool,
    spki_der: &Option<ByteBuf>,
) {
    sha3::Digest::update(h, [0x07]);
    sha3::Digest::update(h, [*root_track as u8]);
    hash_str(h, identity_uri);
    sha3::Digest::update(h, spki_sha256.as_slice());
    sha3::Digest::update(h, [u8::from(*shortlived)]);
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
    if let Some(spki) = spki_der {
        sha3::Digest::update(h, [1u8]);
        hash_bytes(h, spki);
    }
}

#[allow(clippy::too_many_arguments)]
fn hash_x509_request(
    h: &mut Sha3_256,
    profile: &crate::x509::CertProfile,
    uri_sans: &[String],
    email_sans: &[String],
    common_name: &str,
    dns_sans: &[String],
    subject_pk: &ByteArray<PK_BYTES>,
    dacme_attestations: impl ExactSizeIterator<Item = Hash256>,
    shortlived: &bool,
) {
    sha3::Digest::update(h, [0x09]);
    // Definite arrays of strings and a profile (at most a single
    // integer-keyed field) are already in canonical CBOR order.
    let identifiers = (profile, uri_sans, email_sans);
    hash_ordered_cbor(h, &identifiers);
    hash_str(h, common_name);
    sha3::Digest::update(h, (dns_sans.len() as u32).to_be_bytes());
    for d in dns_sans {
        hash_str(h, d);
    }
    sha3::Digest::update(h, subject_pk.as_slice());
    sha3::Digest::update(h, (dacme_attestations.len() as u32).to_be_bytes());
    for att in dacme_attestations {
        sha3::Digest::update(h, att);
    }
    sha3::Digest::update(h, [u8::from(*shortlived)]);
}

fn signed_payload_digest(mut h: Sha3_256, payload: &SystemPrimitivePayload) -> Hash256 {
    match payload {
        SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
            sha3::Digest::update(&mut h, [0x22]);
            hash_bytes(&mut h, header_evidence);
        }
        SystemPrimitivePayload::AuthorizeThresholdFee {
            order_digest,
            max_gas,
            valid_until,
        } => {
            sha3::Digest::update(&mut h, [0x21]);
            sha3::Digest::update(&mut h, **order_digest);
            sha3::Digest::update(&mut h, max_gas.to_be_bytes());
            sha3::Digest::update(&mut h, valid_until.to_be_bytes());
        }
        SystemPrimitivePayload::RotateOrAddPasskey {
            new_cred,
            enable_pq_lock,
        } => {
            sha3::Digest::update(&mut h, [0x01]);
            hash_str(&mut h, &new_cred.cred_id);
            sha3::Digest::update(&mut h, (new_cred.alg as i32).to_be_bytes());
            hash_bytes(&mut h, &new_cred.public_key_bytes);
            sha3::Digest::update(&mut h, [u8::from(*enable_pq_lock)]);
        }
        SystemPrimitivePayload::RevokePasskey { cred_id } => {
            sha3::Digest::update(&mut h, [0x0A]);
            hash_str(&mut h, cred_id);
        }
        SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
            sha3::Digest::update(&mut h, [0x0B]);
            match guardian_account {
                Some(g) => {
                    sha3::Digest::update(&mut h, [1u8]);
                    sha3::Digest::update(&mut h, g);
                }
                None => sha3::Digest::update(&mut h, [0u8]),
            }
        }
        SystemPrimitivePayload::RegisterAccount {
            new_account_id,
            initial_cred,
            derivation_nonce,
            initial_pop: _,
            pq_lock,
            initial_bond_uqtn,
            initial_liquid_uqtn,
        } => hash_registration(
            &mut h,
            new_account_id,
            initial_cred,
            derivation_nonce,
            pq_lock,
            initial_bond_uqtn,
            initial_liquid_uqtn,
        ),
        SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
            sha3::Digest::update(&mut h, [0x02]);
            sha3::Digest::update(&mut h, to);
            sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::BondStake { amount_uqtn } => {
            sha3::Digest::update(&mut h, [0x0D]);
            sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::BurnQtnForGas {
            recipient,
            gas_amount,
            max_burn_uqtn,
        } => {
            sha3::Digest::update(&mut h, [0x11]);
            sha3::Digest::update(&mut h, recipient);
            sha3::Digest::update(&mut h, gas_amount.to_be_bytes());
            sha3::Digest::update(&mut h, max_burn_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::TransferGas { to, amount } => {
            sha3::Digest::update(&mut h, [0x12]);
            sha3::Digest::update(&mut h, to);
            sha3::Digest::update(&mut h, amount.to_be_bytes());
        }
        SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
            sha3::Digest::update(&mut h, [0x13]);
            sha3::Digest::update(&mut h, reserve_rate_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::DelegateStake {
            validator_account,
            amount_uqtn,
        } => {
            sha3::Digest::update(&mut h, [0x0E]);
            sha3::Digest::update(&mut h, validator_account);
            sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::UndelegateStake {
            validator_account,
            amount_uqtn,
        } => {
            sha3::Digest::update(&mut h, [0x0F]);
            sha3::Digest::update(&mut h, validator_account);
            sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
            sha3::Digest::update(&mut h, [0x03]);
            sha3::Digest::update(&mut h, amount_uqtn.to_be_bytes());
        }
        SystemPrimitivePayload::ClaimUnbonded => {
            sha3::Digest::update(&mut h, [0x04]);
        }
        SystemPrimitivePayload::ClaimStakingRewards => {
            sha3::Digest::update(&mut h, [0x14]);
        }
        SystemPrimitivePayload::CallAppVaultDerive {
            identity_suffix,
            ciphertext,
            tpk,
        } => {
            sha3::Digest::update(&mut h, [0x05]);
            hash_str(&mut h, identity_suffix);
            hash_vetkd_ct_and_tpk(&mut h, ciphertext, tpk);
        }
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height,
            ciphertext,
            tpk,
        } => {
            sha3::Digest::update(&mut h, [0x06]);
            sha3::Digest::update(&mut h, unlock_height.to_be_bytes());
            hash_vetkd_ct_and_tpk(&mut h, ciphertext, tpk);
        }
        SystemPrimitivePayload::DeriveVetKdIdentityKey {
            scope,
            sub_identity,
            tpk,
            dacme_attestations,
        } => hash_derivation(
            &mut h,
            scope,
            sub_identity,
            tpk,
            dacme_attestations.iter().map(|att| att.digest()),
        ),
        SystemPrimitivePayload::RegisterMtcCert {
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations,
            shortlived,
            spki_der,
        } => hash_mtc_registration(
            &mut h,
            root_track,
            identity_uri,
            spki_sha256,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
            spki_der,
        ),
        SystemPrimitivePayload::RevokeCert {
            serial_be,
            reason_code,
            revocation_utc,
        } => {
            sha3::Digest::update(&mut h, [0x08]);
            hash_bytes(&mut h, serial_be);
            sha3::Digest::update(&mut h, [*reason_code]);
            hash_str(&mut h, revocation_utc);
        }
        SystemPrimitivePayload::RequestThresholdX509Cert {
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations,
            shortlived,
        } => hash_x509_request(
            &mut h,
            profile,
            uri_sans,
            email_sans,
            common_name,
            dns_sans,
            subject_pk,
            dacme_attestations.iter().map(|att| att.digest()),
            shortlived,
        ),
        SystemPrimitivePayload::RegisterL2Signer {
            auth_pk,
            kem_ek,
            endpoint_hint,
        } => {
            sha3::Digest::update(&mut h, [0x15]);
            sha3::Digest::update(&mut h, &**auth_pk);
            hash_bytes(&mut h, kem_ek);
            hash_str(&mut h, endpoint_hint);
        }
        SystemPrimitivePayload::ProposeCommitteeRotation {
            consent,
            key_slot,
            target_members,
            new_threshold,
        } => {
            sha3::Digest::update(&mut h, [0x16]);
            if let Some(v) = consent {
                sha3::Digest::update(&mut h, hash_ordered_threshold_value("RotationConsent", v));
            }
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, (*new_threshold as u64).to_be_bytes());
            sha3::Digest::update(&mut h, (target_members.len() as u32).to_be_bytes());
            for (id, acct) in target_members {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, acct.as_bytes());
            }
        }
        SystemPrimitivePayload::SubmitReshareDealing {
            rotation_id,
            key_slot,
            target_epoch,
            dealer_id,
            subshare_commitments,
            ciphertext_digests,
            deal_proof,
        } => {
            sha3::Digest::update(&mut h, [0x17]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, dealer_id.to_be_bytes());
            sha3::Digest::update(&mut h, (subshare_commitments.len() as u32).to_be_bytes());
            for (id, d) in subshare_commitments {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**d);
            }
            sha3::Digest::update(&mut h, (ciphertext_digests.len() as u32).to_be_bytes());
            for (id, d) in ciphertext_digests {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**d);
            }
            hash_bytes(&mut h, deal_proof);
        }
        SystemPrimitivePayload::FileReshareComplaint {
            rotation_id,
            key_slot,
            target_epoch,
            dealer_id,
            receiver_id,
        } => {
            sha3::Digest::update(&mut h, [0x18]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, dealer_id.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
        }
        SystemPrimitivePayload::RespondReshareComplaint {
            rotation_id,
            key_slot,
            target_epoch,
            receiver_id,
            kem_seed_m,
            ciphertext_bytes,
        } => {
            sha3::Digest::update(&mut h, [0x19]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
            sha3::Digest::update(&mut h, &**kem_seed_m);
            hash_bytes(&mut h, ciphertext_bytes);
        }
        SystemPrimitivePayload::AdvanceResharePhase {
            rotation_id,
            key_slot,
        } => {
            sha3::Digest::update(&mut h, [0x1A]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
        }
        SystemPrimitivePayload::CommitResharedEpoch {
            rotation_id,
            key_slot,
            target_epoch,
            receiver_id,
            new_share_commitment,
            acc_proof,
        } => {
            sha3::Digest::update(&mut h, [0x1B]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            sha3::Digest::update(&mut h, receiver_id.to_be_bytes());
            sha3::Digest::update(&mut h, &**new_share_commitment);
            hash_bytes(&mut h, acc_proof);
        }
        SystemPrimitivePayload::ActivateResharedEpoch {
            rotation_id,
            key_slot,
            target_epoch,
            test_msg_sig,
        } => {
            sha3::Digest::update(&mut h, [0x1C]);
            sha3::Digest::update(&mut h, rotation_id.as_slice());
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, target_epoch.to_be_bytes());
            hash_bytes(&mut h, test_msg_sig);
        }
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot,
            bundle_id,
            slot_idx,
            culprit_account,
            evidence,
        } => {
            sha3::Digest::update(&mut h, [0x1D]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, culprit_account.as_bytes());
            hash_bytes(&mut h, evidence);
        }
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
            signer_set,
            tbs_der,
            w1_encoded,
            nonce_commitments,
            signed_bundles,
        } => {
            sha3::Digest::update(&mut h, [0x1E]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, (signer_set.len() as u64).to_be_bytes());
            for id in signer_set {
                sha3::Digest::update(&mut h, id.to_be_bytes());
            }
            hash_bytes(&mut h, tbs_der);
            hash_bytes(&mut h, w1_encoded);
            sha3::Digest::update(&mut h, (nonce_commitments.len() as u64).to_be_bytes());
            for (id, com) in nonce_commitments {
                sha3::Digest::update(&mut h, id.to_be_bytes());
                sha3::Digest::update(&mut h, &**com);
            }
            sha3::Digest::update(&mut h, (signed_bundles.len() as u64).to_be_bytes());
            for b in signed_bundles {
                sha3::Digest::update(&mut h, b.canonical_digest());
                hash_bytes(&mut h, &b.replica_cose_sign1);
            }
        }
        SystemPrimitivePayload::RespondSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
            node_id,
            pairwise_opening,
            sign_dispute_proof,
        } => {
            sha3::Digest::update(&mut h, [0x1F]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
            sha3::Digest::update(&mut h, node_id.to_be_bytes());
            sha3::Digest::update(&mut h, pairwise_opening.canonical_digest());
            hash_bytes(&mut h, &pairwise_opening.replica_cose_sign1);
            hash_bytes(&mut h, sign_dispute_proof);
        }
        SystemPrimitivePayload::FinalizeSigningDispute {
            key_slot,
            bundle_id,
            slot_idx,
        } => {
            sha3::Digest::update(&mut h, [0x20]);
            sha3::Digest::update(&mut h, [key_slot.tag_byte()]);
            sha3::Digest::update(&mut h, bundle_id.to_be_bytes());
            sha3::Digest::update(&mut h, slot_idx.to_be_bytes());
        }
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round,
            ciphertext,
        } => {
            sha3::Digest::update(&mut h, [0x24]);
            sha3::Digest::update(&mut h, beacon_round.to_be_bytes());
            sha3::Digest::update(&mut h, *ciphertext.beacon_digest());
        }
        SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
            epoch,
            new_capacity,
            new_share_commitments,
            votes,
        } => {
            sha3::Digest::update(&mut h, [0x25]);
            sha3::Digest::update(&mut h, epoch.to_be_bytes());
            sha3::Digest::update(&mut h, new_capacity.to_be_bytes());
            sha3::Digest::update(&mut h, (new_share_commitments.len() as u32).to_be_bytes());
            for (&nid, com) in new_share_commitments {
                sha3::Digest::update(&mut h, nid.to_be_bytes());
                sha3::Digest::update(&mut h, &**com);
            }
            sha3::Digest::update(&mut h, (votes.len() as u32).to_be_bytes());
            for (&nid, sig) in votes {
                sha3::Digest::update(&mut h, nid.to_be_bytes());
                hash_bytes(&mut h, sig);
            }
        }
        SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
            sha3::Digest::update(&mut h, [0x26]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
        }
        SystemPrimitivePayload::SubmitVetKdDisputeProof {
            delivery_anchor,
            share_input,
            contribution,
        } => {
            sha3::Digest::update(&mut h, [0x27]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
            sha3::Digest::update(
                &mut h,
                hash_ordered_threshold_value("VetKdShareInput", share_input),
            );
            hash_ordered_cbor(&mut h, contribution);
        }
        SystemPrimitivePayload::FinalizeVetKdChallenge {
            delivery_anchor,
            refund_proof,
        } => {
            sha3::Digest::update(&mut h, [0x28]);
            sha3::Digest::update(&mut h, &**delivery_anchor);
            if let Some(rp) = refund_proof {
                sha3::Digest::update(&mut h, [1u8]);
                hash_ordered_cbor(&mut h, rp);
            } else {
                sha3::Digest::update(&mut h, [0u8]);
            }
        }
        SystemPrimitivePayload::DeriveVetKdByKey {
            master_key_id,
            scope,
            sub_identity,
            transport,
        } => {
            sha3::Digest::update(&mut h, [0x2a]);
            hash_ordered_cbor(&mut h, &(master_key_id, scope, sub_identity, transport));
        }
        SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
            sha3::Digest::update(&mut h, [0x29]);
            sha3::Digest::update(&mut h, &**digest);
        }
    }
    sha3::Digest::finalize(h).into()
}

const PASSKEY_COSE49_CTX: &[u8] = b"webauthn-cose-49-mldsa65-rfc9964";

struct PasskeyMlDsaSigner<'a> {
    kid: &'a [u8],
    sk: &'a ml_dsa_65::PrivateKey,
}

impl cose2::Signer for PasskeyMlDsaSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sk
            .try_sign(data, PASSKEY_COSE49_CTX)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("COSE -49 ML-DSA-65 sign failed"))
    }
}

struct PasskeyMlDsaDeterministicSigner<'a> {
    kid: &'a [u8],
    sk: &'a ml_dsa_65::PrivateKey,
}

impl cose2::Signer for PasskeyMlDsaDeterministicSigner<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        self.sk
            .try_sign_with_seed(&[0u8; 32], data, PASSKEY_COSE49_CTX)
            .map(|s| s.to_vec())
            .map_err(|_| CoseError::custom("COSE -49 deterministic ML-DSA-65 sign failed"))
    }
}

struct PasskeyMlDsaVerifier<'a> {
    pk: &'a ml_dsa_65::PublicKey,
}

impl cose2::Verifier for PasskeyMlDsaVerifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmML_DSA_65.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig_arr: [u8; SIG_BYTES] = signature
            .try_into()
            .map_err(|_| CoseError::verify("bad ML-DSA-65 COSE sig length"))?;
        if self.pk.verify(data, &sig_arr, PASSKEY_COSE49_CTX) {
            Ok(())
        } else {
            Err(CoseError::verify("COSE -49 ML-DSA-65 Passkey signature invalid"))
        }
    }
}

struct PasskeyEs256Signer<'a> {
    kid: &'a [u8],
    sk: &'a P256SigningKey,
}

impl cose2::Signer for PasskeyEs256Signer<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn kid(&self) -> Option<&[u8]> {
        Some(self.kid)
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, CoseError> {
        let sig: P256Signature = self.sk.sign(data);
        // RFC 9053 §2.1: ES256 COSE signatures are 64-byte raw `(r || s)` fixed width
        Ok(sig.to_bytes().to_vec())
    }
}

struct PasskeyEs256Verifier<'a> {
    vk: &'a P256VerifyingKey,
}

impl cose2::Verifier for PasskeyEs256Verifier<'_> {
    fn alg(&self) -> Option<CoseLabel> {
        Some(cose_iana::AlgorithmES256.into())
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CoseError> {
        let sig = P256Signature::from_slice(signature)
            .map_err(|_| CoseError::verify("bad 64-byte RFC 9053 ES256 signature"))?;
        self.vk
            .verify(data, &sig)
            .map_err(|_| CoseError::verify("COSE -7 ES256 (NIST P-256) Passkey signature invalid"))
    }
}

fn tx_cose_aad(chain_id: &str, sender: &AccountId, nonce: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48 + chain_id.len());
    aad.extend_from_slice(b"QTN-COSE-TX-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad.extend_from_slice(&nonce.to_be_bytes());
    aad
}

/// Canonical digest signed by the newly registered account's initial private key as its
/// mandatory RFC 9052 `COSE_Sign1` Proof-of-Possession (`RegisterAccount::initial_pop`).
pub fn account_registration_pop_digest(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
) -> [u8; 32] {
    let mut h = <Sha3_256 as sha3::Digest>::new();
    sha3::Digest::update(&mut h, b"QTN-ACCOUNT-POP-V5|");
    hash_str(&mut h, chain_id);
    sha3::Digest::update(&mut h, new_account_id.as_bytes());
    sha3::Digest::update(&mut h, derivation_nonce.to_be_bytes());
    hash_str(&mut h, cred_id);
    sha3::Digest::update(&mut h, [u8::from(pq_lock)]);
    sha3::Digest::finalize(h).into()
}

fn account_pop_cose_aad(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + chain_id.len());
    aad.extend_from_slice(b"QTN-COSE-POP-V5|");
    aad.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(chain_id.as_bytes());
    aad.extend_from_slice(new_account_id.as_bytes());
    aad.extend_from_slice(&derivation_nonce.to_be_bytes());
    aad
}

/// Signs the mandatory `COSE_Sign1` Proof-of-Possession envelope required by `RegisterAccount`.
#[inline(never)]
pub fn sign_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred_id: &str,
    pq_lock: bool,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> Vec<u8> {
    let digest = account_registration_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        cred_id,
        pq_lock,
    );
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-49)")
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("encode COSE_Sign1 PoP (-7)")
    } else {
        panic!("sign_account_registration_pop requires mldsa_sk or p256_sk");
    }
}

/// Verifies the mandatory `COSE_Sign1` Proof-of-Possession envelope for `RegisterAccount`.
#[inline(never)]
pub fn verify_account_registration_pop(
    chain_id: &str,
    new_account_id: AccountId,
    derivation_nonce: u128,
    cred: &PasskeyCredential,
    pq_lock: bool,
    pop_sig: &[u8],
) -> Result<(), String> {
    if pop_sig.is_empty() {
        return Err("INVALID_ACCOUNT_POP: missing mandatory COSE_Sign1 Proof-of-Possession".into());
    }
    let digest = account_registration_pop_digest(
        chain_id,
        new_account_id,
        derivation_nonce,
        &cred.cred_id,
        pq_lock,
    );
    let aad = account_pop_cose_aad(chain_id, new_account_id, derivation_nonce);
    let verified_msg = match cred.alg {
        CosePasskeyAlg::MlDsa65PostQuantum => {
            let pk_arr: [u8; PK_BYTES] = cred
                .public_key_bytes
                .as_ref()
                .try_into()
                .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
            let verifier = PasskeyMlDsaVerifier { pk: &pk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-49 ML-DSA-65) failed: {}", e))?
        }
        CosePasskeyAlg::Es256Classical => {
            let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
            let verifier = PasskeyEs256Verifier { vk: &vk };
            Sign1Message::verify_and_decode(&verifier, pop_sig, Some(&aad))
                .map_err(|e| format!("INVALID_ACCOUNT_POP: COSE_Sign1 (-7 ES256) failed: {}", e))?
        }
    };
    if verified_msg.payload.as_deref() != Some(digest.as_slice()) {
        return Err("INVALID_ACCOUNT_POP: COSE_Sign1 payload digest mismatch".into());
    }
    Ok(())
}

/// Deterministic FIPS 204 (`rnd = 0^32`, `COSE -49 ML-DSA-65`) variant of [`sign_passkey_tx`]
/// for single-seed deterministic consensus simulations. Production callers should use hedged
/// [`sign_passkey_tx`].
#[inline(never)]
pub fn sign_passkey_tx_deterministic(
    chain_id: &str,
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: &ml_dsa_65::PrivateKey,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        chain_id: chain_id.to_string(),
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        signature: ByteBuf::new(),
    };
    let digest = tx.signing_digest();
    let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    let signer = PasskeyMlDsaDeterministicSigner {
        kid: cred_id.as_bytes(),
        sk: mldsa_sk,
    };
    tx.signature = ByteBuf::from(
        msg.sign_and_encode(&signer, Some(&aad))
            .expect("COSE_Sign1 deterministic ML-DSA-65 signing"),
    );
    tx
}

/// Signs a transaction into a standards-compliant **RFC 9052 `COSE_Sign1`** byte envelope
/// (`cose2::Sign1Message`) using either real **`COSE -49 (ML-DSA-65, RFC 9964)`** or real
/// **`COSE -7 (ES256 / NIST P-256 ECDSA, RFC 9053)`** bound to `DEFAULT_CHAIN_ID`.
pub fn sign_passkey_tx(
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    sign_passkey_tx_for_chain(
        DEFAULT_CHAIN_ID,
        sender,
        cred_id,
        nonce,
        payload,
        mldsa_sk,
        p256_sk,
    )
}

/// Signs a `COSE_Sign1` Passkey transaction explicitly bound to `chain_id`.
pub fn sign_passkey_tx_for_chain(
    chain_id: &str,
    sender: AccountId,
    cred_id: &str,
    nonce: u64,
    payload: SystemPrimitivePayload,
    mldsa_sk: Option<&ml_dsa_65::PrivateKey>,
    p256_sk: Option<&P256SigningKey>,
) -> SignedPasskeyTx {
    let mut tx = SignedPasskeyTx {
        chain_id: chain_id.to_string(),
        sender,
        cred_id: cred_id.to_string(),
        nonce,
        payload,
        signature: ByteBuf::new(),
    };
    let digest = tx.signing_digest();
    let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
    let mut msg = Sign1Message::new(Some(digest.to_vec()));
    if let Some(sk) = mldsa_sk {
        let signer = PasskeyMlDsaSigner {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-49)"),
        );
    } else if let Some(sk) = p256_sk {
        let signer = PasskeyEs256Signer {
            kid: cred_id.as_bytes(),
            sk,
        };
        tx.signature = ByteBuf::from(
            msg.sign_and_encode(&signer, Some(&aad))
                .expect("encode COSE_Sign1 (-7)"),
        );
    }
    tx
}

/// Canonical Kernel Scoped Namespace Function (`sys::vetkd_full_scope`).
pub fn compute_kernel_vetkd_scope(caller_module_id: &str) -> String {
    format!("sys:vetkd::{}", caller_module_id)
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum QueuedThresholdSyscall {
    VetKdDerive {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 4)]
        enforced_scope: String,
        #[cbor(key = 5)]
        identity: String,
        #[cbor(key = 6)]
        #[serde(default)]
        ciphertext: Option<PqVetKdCiphertext>,
        #[cbor(key = 7)]
        tpk: PqTransportPublicKey,
        /// Prepaid Gas. Failure returns the unspent portion to the payer.
        #[cbor(key = 11)]
        #[serde(default)]
        paid_gas: u64,
        #[cbor(key = 12)]
        execution: Option<crate::threshold::PendingSyscallEntry>,
    },
    ThresholdX509Sign {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        enqueued_height: u64,
        #[cbor(key = 3)]
        caller_account: AccountId,
        #[cbor(key = 8)]
        signer_quorum: Vec<NodeId>,
        #[cbor(key = 9)]
        serial_be: ByteBuf,
        #[cbor(key = 10)]
        tbs_der: ByteBuf,
        /// Prepaid Gas. Failure returns the unspent portion to the payer.
        #[cbor(key = 11)]
        #[serde(default)]
        paid_gas: u64,
        #[cbor(key = 12)]
        execution: Option<crate::threshold::PendingSyscallEntry>,
    },
}

impl QueuedThresholdSyscall {
    fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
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
                ..
            } => {
                sha3::Digest::update(&mut h, [0xA1]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                match ciphertext {
                    Some(ct) => {
                        sha3::Digest::update(&mut h, [1u8]);
                        hash_vetkd_ct_and_tpk(&mut h, ct, tpk);
                    }
                    None => {
                        sha3::Digest::update(&mut h, [0u8]);
                        hash_tpk(&mut h, tpk);
                    }
                }
                sha3::Digest::update(&mut h, paid_gas.to_be_bytes());
            }
            Self::ThresholdX509Sign {
                call_id,
                enqueued_height,
                caller_account,
                signer_quorum,
                serial_be,
                tbs_der,
                paid_gas,
                ..
            } => {
                sha3::Digest::update(&mut h, [0xA2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, enqueued_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                sha3::Digest::update(&mut h, (signer_quorum.len() as u32).to_be_bytes());
                for &id in signer_quorum {
                    sha3::Digest::update(&mut h, id.to_be_bytes());
                }
                hash_bytes(&mut h, serial_be);
                hash_bytes(&mut h, tbs_der);
                sha3::Digest::update(&mut h, paid_gas.to_be_bytes());
            }
        }
        if let Some(e) = self.execution() {
            sha3::Digest::update(
                &mut h,
                qtn_zk::threshold::hash("Pending", e).expect("fixed pending schema"),
            );
        }
        sha3::Digest::finalize(h).into()
    }

    pub fn call_id(&self) -> u64 {
        match self {
            Self::VetKdDerive { call_id, .. } | Self::ThresholdX509Sign { call_id, .. } => *call_id,
        }
    }

    pub fn enqueued_height(&self) -> u64 {
        match self {
            Self::VetKdDerive {
                enqueued_height, ..
            }
            | Self::ThresholdX509Sign {
                enqueued_height, ..
            } => *enqueued_height,
        }
    }

    pub fn caller_account(&self) -> AccountId {
        match self {
            Self::VetKdDerive { caller_account, .. }
            | Self::ThresholdX509Sign { caller_account, .. } => *caller_account,
        }
    }

    pub fn paid_gas(&self) -> u64 {
        match self {
            Self::VetKdDerive { paid_gas, .. } | Self::ThresholdX509Sign { paid_gas, .. } => {
                *paid_gas
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum ThresholdSyscallReceipt {
    CommitteeTestPassed {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 15)]
        proof: ByteArray<32>,
    },
    Expired {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 9)]
        caller_account: AccountId,
        #[cbor(key = 11)]
        refunded_gas: u64,
        #[cbor(key = 14)]
        debited_account: AccountId,
    },
    CrlPublished {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 12)]
        crl: crate::orders::CrlOrder,
        #[cbor(key = 13)]
        signature: ByteBuf,
    },
    VetKdDerived {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 3)]
        enforced_scope: String,
        #[cbor(key = 4)]
        identity: String,
        #[cbor(key = 5)]
        aggregated_share: AggregatedEncryptedVetKdShare,
    },
    X509CertificateIssued {
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 6)]
        serial_hex: String,
        #[cbor(key = 7)]
        cert_der: ByteBuf,
        #[cbor(key = 8)]
        winning_slot: usize,
    },
    /// A post-finality syscall that could not be executed (replica rejection, exhausted
    /// pre-signatures, malformed input, ...). The caller's prepaid `Gas` is refunded into its
    /// consume-only `received_gas` and block production continues (failure isolation).
    SyscallFailed {
        #[cbor(key = 14)]
        debited_account: AccountId,
        #[cbor(key = 1)]
        call_id: u64,
        #[cbor(key = 2)]
        completed_height: u64,
        #[cbor(key = 9)]
        caller_account: AccountId,
        #[cbor(key = 10)]
        error: String,
        #[cbor(key = 11)]
        refunded_gas: u64,
    },
}

/// Maximum stored length of a `SyscallFailed::error` message.
pub const MAX_SYSCALL_ERROR_BYTES: usize = 256;

fn truncate_error(e: &str) -> String {
    if e.len() <= MAX_SYSCALL_ERROR_BYTES {
        return e.to_string();
    }
    let mut cut = MAX_SYSCALL_ERROR_BYTES;
    while !e.is_char_boundary(cut) {
        cut -= 1;
    }
    e[..cut].to_string()
}

impl ThresholdSyscallReceipt {
    pub fn call_id(&self) -> u64 {
        match self {
            Self::Expired { call_id, .. }
            | Self::CommitteeTestPassed { call_id, .. }
            | Self::CrlPublished { call_id, .. }
            | Self::VetKdDerived { call_id, .. }
            | Self::X509CertificateIssued { call_id, .. }
            | Self::SyscallFailed { call_id, .. } => *call_id,
        }
    }

    pub fn completed_height(&self) -> u64 {
        match self {
            Self::Expired {
                completed_height, ..
            }
            | Self::CommitteeTestPassed {
                completed_height, ..
            }
            | Self::CrlPublished {
                completed_height, ..
            }
            | Self::VetKdDerived {
                completed_height, ..
            }
            | Self::X509CertificateIssued {
                completed_height, ..
            }
            | Self::SyscallFailed {
                completed_height, ..
            } => *completed_height,
        }
    }

    pub(crate) fn digest(&self) -> Hash256 {
        let mut h = <Sha3_256 as sha3::Digest>::new();
        match self {
            Self::Expired { .. } => {
                return qtn_zk::threshold::hash("OrderExpired", self).expect("fixed receipt")
            }
            Self::CommitteeTestPassed { .. } => {
                return qtn_zk::threshold::hash("CommitteeTestReceipt", self)
                    .expect("fixed receipt")
            }
            Self::CrlPublished { .. } => {
                return qtn_zk::threshold::hash("CrlPublished", self).expect("fixed receipt")
            }
            Self::VetKdDerived {
                call_id,
                completed_height,
                enforced_scope,
                identity,
                aggregated_share,
            } => {
                sha3::Digest::update(&mut h, [0xB1]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, enforced_scope);
                hash_str(&mut h, identity);
                sha3::Digest::update(&mut h, aggregated_share.share_count.to_be_bytes());
                hash_bytes(&mut h, &aggregated_share.u_sum_packed);
                hash_bytes(&mut h, &aggregated_share.v_sum_packed);
            }
            Self::X509CertificateIssued {
                call_id,
                completed_height,
                serial_hex,
                cert_der,
                winning_slot,
            } => {
                sha3::Digest::update(&mut h, [0xB2]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                hash_str(&mut h, serial_hex);
                hash_bytes(&mut h, cert_der);
                sha3::Digest::update(&mut h, (*winning_slot as u64).to_be_bytes());
            }
            Self::SyscallFailed {
                call_id,
                completed_height,
                caller_account,
                debited_account,
                error,
                refunded_gas,
            } => {
                sha3::Digest::update(&mut h, [0xB3]);
                sha3::Digest::update(&mut h, call_id.to_be_bytes());
                sha3::Digest::update(&mut h, completed_height.to_be_bytes());
                sha3::Digest::update(&mut h, caller_account);
                sha3::Digest::update(&mut h, debited_account);
                hash_str(&mut h, error);
                sha3::Digest::update(&mut h, refunded_gas.to_be_bytes());
            }
        }
        sha3::Digest::finalize(h).into()
    }
}


/// Credential + mandatory Proof-of-Possession required to OPEN a new account via the devnet faucet.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct FaucetAccountOpening {
    #[cbor(key = 1)]
    pub credential: PasskeyCredential,
    #[cbor(key = 2)]
    #[serde(with = "serde_u128_nonce")]
    pub derivation_nonce: u128,
    #[cbor(key = 3)]
    pub pq_lock: bool,
    /// `COSE_Sign1` PoP over `account_registration_pop_digest(...)` (same as `RegisterAccount`).
    #[cbor(key = 4)]
    pub pop_cose_sign1: ByteBuf,
}

/// Result returned when the unified HTTP ACME / PKI gateway settles a pure-BME `Gas` fee against `QuantumTrustChain`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayFeeReceipt {
    #[cbor(key = 1)]
    pub payer_account: AccountId,
    #[cbor(key = 2)]
    pub sponsored: bool,
    #[cbor(key = 3)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_id: Option<String>,
    /// Fixed signing-capacity `Gas` units consumed (`0` only on protocol-subsidized emergency revoke).
    #[cbor(key = 4)]
    pub gas_consumed: u64,
    /// `Gas` atomically minted on demand by an EAB sponsor (`0` when paid from prepaid `Gas`).
    #[cbor(key = 5)]
    pub gas_minted: u64,
    /// Active `QTN -> Gas` burn rate (`uQTN` per `1 Gas`) at `block_height`.
    #[cbor(key = 6)]
    pub gas_mint_rate_uqtn: u64,
    /// `uQTN` permanently burned during this settlement (`gas_minted * gas_mint_rate_uqtn`).
    #[cbor(key = 7)]
    pub total_burned_uqtn: u64,
    #[cbor(key = 8)]
    pub block_height: u64,
}

/// Canonical CBOR-serializable snapshot of `QuantumTrustChain` ledger state (`schema_version = 14`).
#[derive(Clone, Debug, Cbor)]
pub struct ChainLedgerSnapshot {
    #[cbor(key = 1)]
    pub chain_id: String,
    #[cbor(key = 2)]
    pub height: u64,
    #[cbor(key = 3)]
    pub total_liquid_and_locked_supply_uqtn: u64,
    #[cbor(key = 4)]
    pub cumulative_burned_uqtn: u64,
    #[cbor(key = 5)]
    pub cumulative_slashed_uqtn: u64,
    #[cbor(key = 6)]
    pub accounts: Vec<PasskeyAccountState>,
    #[cbor(key = 7)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegations: Vec<(AccountId, AccountId, u64)>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_owners: Vec<(ByteBuf, AccountId)>,
    #[cbor(key = 9)]
    pub smt_snapshot: CertRegistrySnapshot,
    #[cbor(key = 32)]
    pub threshold_accounting: crate::threshold::Accounting,
    #[cbor(key = 33)]
    pub threshold_history: crate::threshold_history::History,
    #[cbor(key = 10)]
    pub next_call_id: u64,
    #[cbor(key = 11)]
    pub next_bundle_id: u64,
    #[cbor(key = 12)]
    pub last_block_header_hash: ByteArray<32>,
    #[cbor(key = 13)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block_summaries: Vec<FinalizedBlockSummary>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub completed_receipts: Vec<(u64, ThresholdSyscallReceipt)>,
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    #[cbor(key = 16)]
    pub total_gas_supply: u64,
    #[cbor(key = 17)]
    pub cumulative_gas_minted: u64,
    #[cbor(key = 18)]
    pub cumulative_gas_consumed: u64,
    #[cbor(key = 19)]
    pub gas_rate: GasRateState,
    #[cbor(key = 20)]
    pub emission_ema: EmissionEmaState,
    #[cbor(key = 21)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reserve_rate_votes: Vec<(AccountId, u64)>,
    #[cbor(key = 22)]
    #[serde(default)]
    pub cumulative_gas_refunded: u64,
    #[cbor(key = 23)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_registry: Vec<(String, IdentityRegistration)>,
    /// Wall-clock genesis (UNIX ms; `0` = manual clock).
    #[cbor(key = 24)]
    #[serde(default)]
    pub clock_genesis_unix_ms: u64,
    #[cbor(key = 25)]
    #[serde(default)]
    pub last_block_timestamp_ms: u64,
    #[cbor(key = 26)]
    #[serde(default)]
    pub staking_rewards: StakingRewardLedger,
    /// Gateway system operations applied after the last block (sealed into the next one).
    #[cbor(key = 27)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_system_ops: Vec<SystemOp>,
    /// Consumed on-chain `dACME` attestation digests (`digest -> expires_at_height`).
    #[cbor(key = 28)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_dacme_attestations: Vec<(ByteArray<32>, u64)>,
    /// On-chain L2 threshold signer registrations (`AccountId -> L2SignerRegistration`).
    #[cbor(key = 29)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub l2_signers: Vec<(AccountId, L2SignerRegistration)>,
    /// On-chain threshold committee epoch & resharing states per key slot.
    #[cbor(key = 30)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub committee_epochs: Vec<(ThresholdKeySlot, CommitteeEpochState)>,
    /// Replay-protection set of already-processed signing fraud proofs.
    #[cbor(key = 31)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processed_fraud_proofs: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
    #[cbor(key = 34)]
    #[serde(default)]
    pub genesis_unix_ms: u64,
    #[cbor(key = 35)]
    #[serde(default)]
    pub fast_beacon: ByteArray<32>,
    #[cbor(key = 36)]
    #[serde(default)]
    pub latest_strong_beacon: ByteArray<32>,
    #[cbor(key = 37)]
    #[serde(default)]
    pub latest_strong_beacon_round: u64,
    #[cbor(key = 38)]
    #[serde(default)]
    pub beacon_window_blocks: u64,
    #[cbor(key = 39)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_buffer: Vec<BeaconSeedCommitmentRecord>,
    #[cbor(key = 40)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_entries: Vec<BeaconNamespaceEntry>,
    #[cbor(key = 41)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beacon_l1_validators: Vec<AccountId>,
    #[cbor(key = 42)]
    #[serde(default)]
    pub beacon_window_slots: u64,
    #[cbor(key = 43)]
    #[serde(default)]
    pub active_beacon_round_start_height: u64,
    #[cbor(key = 44)]
    #[serde(default)]
    pub active_beacon_round_start_slot: u64,
    #[cbor(key = 45)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_log_peaks: Vec<ByteArray<32>>,
    #[cbor(key = 46)]
    #[serde(default)]
    pub header_log_tree_size: u64,
}

/// Rebinding a non-DNS identity supersedes the active record in the registry,
/// including a Track B leaf. DNS-only ACME registrations are independent.
pub fn supersede_identity_record<T: CertRegistryWrite, R: MapRead<String, IdentityRegistration>>(
    smt: &mut T,
    registry: &R,
    identity_uri: &str,
    revocation_utc: &str,
    height: u64,
) -> Result<bool, String> {
    Ok(
        supersede_identity_record_key(smt, registry, identity_uri, revocation_utc, height)?
            .is_some(),
    )
}

pub(crate) fn supersede_identity_record_key<
    T: CertRegistryWrite,
    R: MapRead<String, IdentityRegistration>,
>(
    smt: &mut T,
    registry: &R,
    identity_uri: &str,
    revocation_utc: &str,
    height: u64,
) -> Result<Option<Hash256>, String> {
    let Some(prev) = registry.map_get(identity_uri) else {
        return Ok(None);
    };
    let key: Hash256 = *prev.record_key;
    let active_identity_record = smt.cert_get(&key).is_some_and(|r| {
        r.status == CertLifecycleStatus::Active && !identity_uri.starts_with("dns:")
    });
    if !active_identity_record {
        return Ok(None);
    }
    smt.cert_revoke_at(&key, REVOCATION_REASON_SUPERSEDED, revocation_utc, height)
        .map_err(|e| e.to_string())?;
    Ok(Some(key))
}

/// Inserts / updates the registry entry for `identity_uri` (keeps `registered_height` while the
/// owner is unchanged).
pub fn bind_identity<W: MapWrite<String, IdentityRegistration>>(
    registry: &mut W,
    identity_uri: &str,
    owner: AccountId,
    record_key: Hash256,
    height: u64,
) {
    let registered_height = registry
        .map_get(identity_uri)
        .filter(|r| r.owner == owner)
        .map(|r| r.registered_height)
        .unwrap_or(height);
    registry.map_insert(
        identity_uri.to_string(),
        IdentityRegistration {
            owner,
            record_key: ByteArray::new(record_key),
            registered_height,
            updated_height: height,
        },
    );
}

/// Full blocks (with their finality signatures) kept in memory.
pub const MAX_FULL_BLOCKS_IN_MEMORY: usize = 128;
/// Block summaries kept in memory and in `state.cbor` (oldest pruned first, in batches).
pub const MAX_BLOCK_SUMMARIES: usize = 65_536;
/// Completed syscall receipts kept (oldest `call_id` pruned first).
pub const MAX_COMPLETED_RECEIPTS: usize = 65_536;
/// Vec-backed histories are pruned in batches so pruning stays amortized O(1) per block.
pub const RETENTION_PRUNE_BATCH: usize = 4_096;

/// Maximum number of Passkey credentials bound to one account.
pub const MAX_PASSKEY_CREDENTIALS: usize = 16;
/// Maximum `dACME` attestations accepted in one transaction payload.
pub const MAX_DACME_ATTESTATIONS_PER_TX: usize = 64;

/// BFT quorum of an `n`-member committee: `n - f` with `f = floor((n - 1) / 3)`, i.e. `2f + 1`
/// when `n = 3f + 1` (`9` of `13`, `11` of `16`, `43` of `64`). Any two quorums share at least
/// `f + 1` members, so at least one honest one, and a quorum stays reachable with `f` members
/// offline. An empty committee yields `1`, so an unconfigured attestor set fails closed.
pub const fn bft_quorum(n: usize) -> usize {
    if n == 0 {
        1
    } else {
        n - (n - 1) / 3
    }
}

/// Structural credential validation: `cred_id` is `1..=128` visible ASCII bytes and the public
/// key is canonically encoded for its COSE algorithm.
pub fn validate_passkey_credential(cred: &PasskeyCredential) -> Result<(), String> {
    if cred.cred_id.is_empty() || cred.cred_id.len() > 128 {
        return Err("cred_id must be 1..=128 bytes".into());
    }
    if !cred.cred_id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("cred_id must consist of visible ASCII characters".into());
    }
    validate_canonical_public_key_bytes(cred.alg, &cred.public_key_bytes)
        .map_err(|e| e.to_string())
}

/// Validates ADDING `new_cred` to `acct` (optionally enabling `pq_lock` in the same step):
/// an existing credential is NEVER overwritten, the same public key is never bound twice, the
/// per-account credential cap holds, and classical `COSE -7` keys are refused whenever the account
/// is (or is about to become) `pq_lock`ed.
pub fn validate_credential_addition(
    acct: &AccountState,
    new_cred: &PasskeyCredential,
    enable_pq_lock: bool,
) -> Result<(), String> {
    validate_passkey_credential(new_cred)?;
    if acct.credentials.contains_key(&new_cred.cred_id) {
        return Err(format!(
            "CREDENTIAL_EXISTS: cred_id '{}' is already bound (credentials are never overwritten; revoke it first or pick a new cred_id)",
            new_cred.cred_id
        ));
    }
    if acct
        .credentials
        .values()
        .any(|c| c.public_key_bytes == new_cred.public_key_bytes)
    {
        return Err("CREDENTIAL_EXISTS: this public key is already bound to the account".into());
    }
    if acct.credentials.len() >= MAX_PASSKEY_CREDENTIALS {
        return Err(format!(
            "CREDENTIAL_LIMIT: at most {} credentials per account",
            MAX_PASSKEY_CREDENTIALS
        ));
    }
    if (acct.pq_lock || enable_pq_lock) && new_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
        return Err(
            "QUANTUM_RATCHET_REJECTED: classical COSE -7 credentials can not be added to a pq_lock account"
                .into(),
        );
    }
    Ok(())
}

/// Credential invariants that must hold after EVERY account mutation: at least one credential,
/// at most [`MAX_PASSKEY_CREDENTIALS`], map keys equal `cred_id`, and `pq_lock` implies at least
/// one `COSE -49` ML-DSA-65 credential (otherwise the account would be permanently bricked).
pub fn check_credential_invariants(acct: &AccountState) -> Result<(), String> {
    if acct.credentials.is_empty() {
        return Err("LOCKOUT_GUARD: account must retain at least one Passkey credential".into());
    }
    if acct.credentials.len() > MAX_PASSKEY_CREDENTIALS {
        return Err(format!(
            "CREDENTIAL_LIMIT: at most {} credentials per account",
            MAX_PASSKEY_CREDENTIALS
        ));
    }
    if acct.credentials.iter().any(|(k, c)| *k != c.cred_id) {
        return Err("corrupt credential map: key != cred_id".into());
    }
    if acct.pq_lock
        && !acct
            .credentials
            .values()
            .any(|c| c.alg == CosePasskeyAlg::MlDsa65PostQuantum)
    {
        return Err(
            "LOCKOUT_GUARD: pq_lock requires at least one COSE -49 ML-DSA-65 credential".into(),
        );
    }
    Ok(())
}

/// Result of the five-pool E-RoT emission settlement for one block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSettlement {
    pub base_emission: u64,
    pub burn_recycled_uqtn: u64,
    pub validator_pool_uqtn: u64,
    pub signer_pool_uqtn: u64,
    pub archive_pool_uqtn: u64,
    pub treasury_pool_uqtn: u64,
    pub insurance_pool_uqtn: u64,
    pub insurance_overflow_burned_uqtn: u64,
    pub burned_uqtn: u64,
    pub new_total_supply: u64,
    pub new_cum_burned: u64,
}

/// Everything a block producer hands to `seal_block` (ledger state already committed).
struct BlockSealInputs {
    /// The witness root cannot be reconstructed after pruning.
    canonical_header_digest: Option<Hash256>,
    proposer_account: AccountId,
    new_height: u64,
    economic_epoch: u64,
    timestamp_unix_ms: u64,
    prev_block_hash: Hash256,
    /// User transactions (transaction blocks) ...
    txs: Vec<SignedPasskeyTx>,
    /// ... or the settled gateway fee (gateway-operation blocks).
    gateway_fee: Option<GatewayFeeRecord>,
    block_entropy: Hash256,
    delivered_receipts: Vec<ThresholdSyscallReceipt>,
    gas_minted: u64,
    gas_consumed: u64,
    gas_refunded: u64,
    gas_mint_burned_uqtn: u64,
    gas_mint_rate_uqtn: u64,
    reserve_rate_uqtn: u64,
    emission_slots: u64,
    settlement: PoolSettlement,
    randao_reveal: Hash256,
    next_randao_commit: Hash256,
    note: String,
}

/// Maximum length of a `PQ-vetKD` identity suffix (`CallAppVaultDerive`, `/pki/vetkd/derive`).
pub const MAX_VETKD_IDENTITY_SUFFIX_BYTES: usize = 128;
/// Maximum `PQ-vetKD` encrypted payload carried inside a queued syscall / HTTP request.
pub const MAX_VETKD_PAYLOAD_BYTES: usize = 64 * 1024;

/// Validates a `PQ-vetKD` identity suffix (`1..=128` bytes of `[A-Za-z0-9._:/@+-]`).
pub fn validate_vetkd_identity_suffix(suffix: &str) -> Result<(), String> {
    if suffix.is_empty() || suffix.len() > MAX_VETKD_IDENTITY_SUFFIX_BYTES {
        return Err(format!(
            "INVALID_VETKD_IDENTITY: suffix must be 1..={} bytes",
            MAX_VETKD_IDENTITY_SUFFIX_BYTES
        ));
    }
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._:/@+-".contains(&b))
    {
        return Err("INVALID_VETKD_IDENTITY: suffix contains forbidden characters".into());
    }
    Ok(())
}

/// Complete STAGE-1 validation of a Module-MP12 `PQ-vetKD` key-extraction request: payload size,
/// canonical `82.5 KiB` Ring-LWE transport public key structure, and ciphertext scope/identity/KEM
/// header validation (zero client STARK proof!). Anything a replica would reject is rejected here
/// BEFORE `Gas` is charged and the call is queued for post-finality execution.
pub fn validate_vetkd_request(
    mpk: &PqVetKdMasterPublicKey,
    enforced_scope: &str,
    enforced_identity: &str,
    ciphertext: &PqVetKdCiphertext,
    tpk: &PqTransportPublicKey,
) -> Result<(), String> {
    let _ = mpk.master_key_id()?;
    if ciphertext.encrypted_payload.len() > MAX_VETKD_PAYLOAD_BYTES {
        return Err(format!(
            "VETKD_PAYLOAD_TOO_LARGE: {} B > {} B",
            ciphertext.encrypted_payload.len(),
            MAX_VETKD_PAYLOAD_BYTES
        ));
    }
    tpk.validate()
        .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {}", e))?;
    ciphertext.validate_structure(enforced_scope, enforced_identity)?;
    Ok(())
}

/// Allocates the next on-chain syscall `call_id`. On-chain call IDs share the replicas' vetKD
/// session tombstone space with gateway sessions (`GATEWAY_VETKD_SESSION_NAMESPACE`, bit 63) and
/// leave bits `56..=62` free for retry attempts (`VETKD_RETRY_SHIFT`), so the two origins and
/// their retries can never collide.
fn allocate_call_id(next: &mut u64) -> Result<u64, String> {
    let id = *next;
    if id == 0 || id >= VETKD_BASE_SESSION_LIMIT {
        return Err("CALL_ID_SPACE_EXHAUSTED: on-chain syscall id outside the chain namespace".into());
    }
    *next = id + 1;
    Ok(id)
}

/// Upper bound on pre-signature bundles consumed by one P2P threshold signing request
/// (leaves 8 full FIPS 204 rejection attempts even after `f = 4` sequential replica failures).
pub const MAX_P2P_SIGN_ATTEMPTS: usize = 12;

/// Soft cap on queued pre-signature bundles when provisioning an extra fresh bundle past stale
/// partial-holder bundles.
const MAX_CACHED_PRESIG_BUNDLES: usize = 12;

/// Derived reward index. Only the account map is serialized. Restrict mutable
/// access so direct genesis edits, speculative commits and undo all update it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexedAccounts {
    entries: BTreeMap<AccountId, AccountState>,
    active_stakers: BTreeSet<AccountId>,
}

type AccountDelta = crate::mtc_plants::OverlayMapDelta<AccountId, AccountState>;

impl IndexedAccounts {
    fn reindex(active: &mut BTreeSet<AccountId>, id: AccountId, account: Option<&AccountState>) {
        if account.is_some_and(|a| {
            crate::rewards::validator_weight(a) > 0 || crate::rewards::signer_weight(a) > 0
        }) {
            active.insert(id);
        } else {
            active.remove(&id);
        }
    }

    fn insert(&mut self, id: AccountId, value: AccountState) -> Option<AccountState> {
        Self::reindex(&mut self.active_stakers, id, Some(&value));
        self.entries.insert(id, value)
    }

    fn remove(&mut self, id: &AccountId) -> Option<AccountState> {
        self.active_stakers.remove(id);
        self.entries.remove(id)
    }

    pub fn get_mut(&mut self, id: &AccountId) -> Option<AccountEdit<'_>> {
        Some(AccountEdit {
            id: *id,
            account: self.entries.get_mut(id)?,
            active: &mut self.active_stakers,
        })
    }

    fn apply(&mut self, delta: AccountDelta) {
        for (&id, value) in delta.changes() {
            Self::reindex(&mut self.active_stakers, id, value);
        }
        delta.apply(&mut self.entries);
    }

    fn apply_reversible(&mut self, delta: AccountDelta) -> AccountDelta {
        for (&id, value) in delta.changes() {
            Self::reindex(&mut self.active_stakers, id, value);
        }
        delta.apply_reversible(&mut self.entries)
    }

    pub(crate) fn active_len(&self) -> usize {
        self.active_stakers.len()
    }
    pub(crate) fn stakers(&self) -> impl Iterator<Item = &AccountState> {
        self.active_stakers.iter().map(|id| &self.entries[id])
    }
}

impl FromIterator<(AccountId, AccountState)> for IndexedAccounts {
    fn from_iter<I: IntoIterator<Item = (AccountId, AccountState)>>(accounts: I) -> Self {
        let mut result = Self::default();
        for (id, value) in accounts {
            result.insert(id, value);
        }
        result
    }
}

impl std::ops::Deref for IndexedAccounts {
    type Target = BTreeMap<AccountId, AccountState>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl MapRead<AccountId, AccountState> for IndexedAccounts {
    fn map_get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<&AccountState>
    where
        AccountId: std::borrow::Borrow<Q>,
    {
        self.entries.get(key)
    }
}

pub struct AccountEdit<'a> {
    id: AccountId,
    account: &'a mut AccountState,
    active: &'a mut BTreeSet<AccountId>,
}

impl std::ops::Deref for AccountEdit<'_> {
    type Target = AccountState;
    fn deref(&self) -> &Self::Target {
        self.account
    }
}
impl std::ops::DerefMut for AccountEdit<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.account
    }
}
impl Drop for AccountEdit<'_> {
    fn drop(&mut self) {
        IndexedAccounts::reindex(self.active, self.id, Some(self.account));
    }
}

pub struct QuantumTrustChain {
    pub chain_id: String,
    pub height: u64,
    pub total_liquid_and_locked_supply_uqtn: u64,
    pub cumulative_burned_uqtn: u64,
    pub cumulative_slashed_uqtn: u64,
    /// Exact sum of all unspent `(minted_gas + received_gas)` across the chain.
    pub total_gas_supply: u64,
    /// Cumulative `Gas` minted since genesis (via permanent `QTN` burns or devnet faucet).
    pub cumulative_gas_minted: u64,
    /// Cumulative `Gas` consumed across finalized blocks & gateway operations since genesis.
    pub cumulative_gas_consumed: u64,
    /// Cumulative prepaid `Gas` refunded by `SyscallFailed` receipts since genesis.
    pub cumulative_gas_refunded: u64,
    /// Dual-layer zero-oracle dynamic `QTN -> Gas` burn-rate controller (`r_reserve` + Stock-Flow).
    pub gas_rate: GasRateState,
    /// Rolling 30-day EMA tracker for demand-elastic burn recycling (`α = 25%`).
    pub emission_ema: EmissionEmaState,
    /// On-chain Passkey-signed validator `r_reserve` votes (`validator_account -> uQTN/Gas`).
    pub reserve_rate_votes: BTreeMap<AccountId, u64>,
    pub accounts: IndexedAccounts,
    pub signer_pool_account: AccountId,
    pub archive_pool_account: AccountId,
    /// On-chain Compliance Audit Treasury funded by 7% of block emission (hard cap `<= 10%`).
    pub treasury_pool_account: AccountId,
    /// On-chain PKI Misissuance Insurance Pool funded by 3% emission (capped at 5% supply) + 50% slashing.
    pub insurance_pool_account: AccountId,
    /// Maps `(delegator_account, validator_account)` -> actively delegated `uQTN`.
    pub delegations: BTreeMap<(AccountId, AccountId), u64>,
    /// Maps certificate `serial_be` -> owning `AccountId` (authorizes on-chain `RevokeCert`).
    pub cert_owners: BTreeMap<Vec<u8>, AccountId>,
    /// How heights advance ([`ChainClock::WallClock`] on the gateway, manual in tests).
    pub clock: ChainClock,
    /// Timestamp (UNIX ms) of the last finalized block.
    pub last_block_timestamp_ms: u64,
    /// Pending staking rewards of the 35% validator pool and the 40% L2 signer pool.
    pub staking_rewards: StakingRewardLedger,
    /// 35% validator / delegator reward reserve (`AccountId::VALIDATOR_POOL`).
    pub validator_pool_account: AccountId,
    /// Journal of gateway system operations applied since the last block (see
    /// [`crate::system_ops`]); drained into the next sealed block.
    pub pending_system_ops: Vec<SystemOp>,
    /// On-chain identity registry (`identity_uri -> owner + current SMT-CT record`), shared by
    /// `RegisterMtcCert`, `/pki/iccsa/*`, ACME `dns:` bindings and Track B URI SANs.
    pub identity_registry: IdentityRegistry,
    /// Single-use replay-protection set of consumed on-chain `dACME` attestation digests
    /// (`digest -> expires_at_height`, pruned automatically once `expires_at_height < height`).
    pub used_dacme_attestations: BTreeMap<Hash256, u64>,
    /// On-chain registered L2 threshold signers (persistent `ML-DSA-65` auth PK + FIPS 203 `ML-KEM-768` EK).
    pub l2_signers: BTreeMap<AccountId, L2SignerRegistration>,
    /// On-chain threshold committee epoch & resharing state machines per managed key slot.
    pub committee_epochs: BTreeMap<ThresholdKeySlot, CommitteeEpochState>,
    /// Replay-protection set of already-slashed `(key_slot, bundle_id, slot_idx, culprit)` proofs.
    pub processed_fraud_proofs: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub cert_registry: CertRegistryLedger,
    pub fast_consensus: FastConsensusPlane,
    /// `dACME` attestor ML-DSA-65 identity keys. Attestors corroborate domain control under their
    /// own quorum ([`Self::dacme_quorum`]) and never choose the signers: a role separate from the
    /// ICA signing committee. Target: L1 validators corroborating from independent ASNs (MPIC).
    /// Devnet: the 13 replica daemons double as attestors with their P2P node-auth keys, all on
    /// one host behind one resolver.
    pub dacme_attestor_pks: BTreeMap<NodeId, [u8; PK_BYTES]>,
    /// Shared (`Arc`) so gateway handlers can run network-bound RPCs (challenge validation,
    /// vetKD) WITHOUT holding the global gateway lock. All methods take `&self`.
    pub p2p_cluster: Arc<NetworkedP2pCluster>,
    pub ica_transcript: PqKeyTranscript,
    pub ica_dn: DistinguishedName,
    pub ica_ski: [u8; 20],
    pub root_cert_der: Vec<u8>,
    pub ica_cert_der: Vec<u8>,
    pub vetkd_mpk: PqVetKdMasterPublicKey,
    pub public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    /// Replicas holding the nonce share of each queued bundle that did not reach every replica
    /// (no entry: all replicas hold it). Runtime-only, like the queue: not persisted, not hashed.
    pub presig_holders: BTreeMap<u64, BTreeSet<NodeId>>,
    /// Monotonic pre-signature bundle ID counter for automatic pool replenishment (never reuses WAL IDs).
    pub next_bundle_id: u64,
    /// Requests committed in finalized Block `h`, executed post-finality in Block `h + 1`!
    pub pending_syscalls: Vec<QueuedThresholdSyscall>,
    pub completed_receipts: BTreeMap<u64, ThresholdSyscallReceipt>,
    pub finalized_chain: Vec<FinalizedPublicBlock>,
    pub block_summaries: Vec<FinalizedBlockSummary>,
    pub last_block_header_hash: Hash256,
    /// Unified RFC 9162 `L1HeaderTiledLog` peak frontier (`MTH(D[0:height])`, `RFC-004` §3.1).
    pub header_log_frontier: MtcSingleLogFrontier,
    /// Total pre-signature bundles generated by this process (observability only).
    pub presig_bundles_generated: u64,
    pub threshold_accounting: crate::threshold::Accounting,
    pub threshold_history: crate::threshold_history::History,
    /// Authoritative Simplex / wall-clock genesis timestamp in UNIX ms (`0` = manual test clock).
    pub genesis_unix_ms: u64,
    /// Per-block rolling stateless-seed `RANDAO` `FastBeacon` (`block_entropy` on RANDAO blocks).
    pub fast_beacon: Hash256,
    /// Latest finalized zero-bias threshold `PQ-vetKD` `StrongBeacon` output.
    pub latest_strong_beacon: Hash256,
    /// Round index `r` of `latest_strong_beacon` (`0` before Round 1 resolves).
    pub latest_strong_beacon_round: u64,
    /// Block interval `W` between periodic `StrongBeacon` rounds (`0` = disabled when `beacon_window_slots == 0`).
    pub beacon_window_blocks: u64,
    /// Wall-clock 2s slot cadence `W_slots` between periodic `StrongBeacon` rounds (`R2-TB-08`;
    /// takes precedence over `beacon_window_blocks` whenever `genesis_unix_ms > 0 && beacon_window_slots > 0`).
    pub beacon_window_slots: u64,
    /// Certified L1 Simplex validator roster eligible for `StrongBeacon` seed pre-commitments (`R2-TB-02`, `B05`).
    pub beacon_l1_validators: BTreeSet<AccountId>,
    /// Block height at which the currently collecting `StrongBeacon` round opened (`B04`, `R2-TB-03`).
    pub active_beacon_round_start_height: u64,
    /// 2-second wall slot at which the currently collecting `StrongBeacon` round opened (`B04`, `R2-TB-08`).
    pub active_beacon_round_start_slot: u64,
    /// Active `NS_BEACON_BUF` encrypted validator seed pre-commitments (`(round, validator) -> record`).
    pub beacon_buffer: BTreeMap<(u64, AccountId), BeaconSeedCommitmentRecord>,
    /// Permanent beacon records and dACME checkpoints retained for the attestation TTL.
    pub beacon_entries: BTreeMap<Hash256, BeaconNamespaceEntry>,
    /// Optional local single-host proposer RANDAO master seed (zeroized on drop; runtime-only).
    local_randao_seed: zeroize::Zeroizing<[u8; 32]>,
    next_call_id: u64,
    rng: ChaCha20Rng,
    pub(crate) wal_baseline_state_root: std::sync::Mutex<Option<Hash256>>,
    pub(crate) wal_unjournaled_mutation: std::sync::atomic::AtomicBool,
    pub(crate) block_next_bundle_ids: BTreeMap<u64, u64>,
}

impl QuantumTrustChain {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cert_registry: CertRegistryLedger,
        fast_consensus: FastConsensusPlane,
        p2p_cluster: Arc<NetworkedP2pCluster>,
        ica_transcript: PqKeyTranscript,
        ica_dn: DistinguishedName,
        ica_ski: [u8; 20],
        root_cert_der: Vec<u8>,
        ica_cert_der: Vec<u8>,
        vetkd_mpk: PqVetKdMasterPublicKey,
        public_bundle_queue: VecDeque<PreSignatureBundlePublic>,
    ) -> Self {
        let validator_pool_account = AccountId::VALIDATOR_POOL;
        let signer_pool_account = AccountId::SIGNER_POOL;
        let archive_pool_account = AccountId::ARCHIVE_POOL;
        let treasury_pool_account = AccountId::TREASURY_POOL;
        let insurance_pool_account = AccountId::INSURANCE_POOL;
        let mut accounts = IndexedAccounts::default();
        for sys_acct in [
            validator_pool_account,
            signer_pool_account,
            archive_pool_account,
            insurance_pool_account,
            treasury_pool_account,
        ] {
            accounts.insert(
                sys_acct,
                PasskeyAccountState {
                    account_id: sys_acct,
                    credentials: BTreeMap::new(),
                    pq_lock: true,
                    key_epoch: 1,
                    tx_nonce: 0,
                    locked_bond_uqtn: 0,
                    delegated_uqtn: 0,
                    unbonding_uqtn: 0,
                    unbond_unlock_height: 0,
                    liquid_uqtn: 0,
                    minted_gas: 0,
                    received_gas: 0,
                    guardian_account: None,
                    is_l2_signer: false,
                    randao_nonce: 0,
                    randao_commit: ByteArray::new([0u8; 32]),
                    unbond_unlock_unix_ms: 0,
                },
            );
        }

        let start_height = cert_registry.block_height;
        let max_existing_bundle = public_bundle_queue
            .iter()
            .map(|b| b.bundle_id)
            .max()
            .unwrap_or(0);
        let threshold_accounting = crate::threshold::Accounting::genesis(
            vetkd_mpk.master_key_id().expect("canonical genesis MPK"),
        );
        let dacme_attestor_pks = p2p_cluster.node_auth_pks.clone();
        Self {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            height: start_height,
            total_liquid_and_locked_supply_uqtn: 0,
            cumulative_burned_uqtn: 0,
            cumulative_slashed_uqtn: 0,
            total_gas_supply: 0,
            cumulative_gas_minted: 0,
            cumulative_gas_consumed: 0,
            cumulative_gas_refunded: 0,
            gas_rate: GasRateState::genesis(start_height),
            emission_ema: EmissionEmaState::genesis(start_height),
            reserve_rate_votes: BTreeMap::new(),
            accounts,
            validator_pool_account,
            signer_pool_account,
            archive_pool_account,
            treasury_pool_account,
            insurance_pool_account,
            clock: ChainClock::Manual,
            last_block_timestamp_ms: 0,
            staking_rewards: StakingRewardLedger::default(),
            pending_system_ops: Vec::new(),
            delegations: BTreeMap::new(),
            cert_owners: BTreeMap::new(),
            identity_registry: BTreeMap::new(),
            used_dacme_attestations: BTreeMap::new(),
            l2_signers: BTreeMap::new(),
            committee_epochs: BTreeMap::new(),
            processed_fraud_proofs: BTreeSet::new(),
            cert_registry,
            fast_consensus,
            dacme_attestor_pks,
            p2p_cluster,
            ica_transcript,
            ica_dn,
            ica_ski,
            root_cert_der,
            ica_cert_der,
            vetkd_mpk,
            public_bundle_queue,
            presig_holders: BTreeMap::new(),
            next_bundle_id: max_existing_bundle.saturating_add(1).max(1),
            pending_syscalls: Vec::new(),
            completed_receipts: BTreeMap::new(),
            finalized_chain: Vec::new(),
            block_summaries: Vec::new(),
            last_block_header_hash: [0u8; 32],
            header_log_frontier: MtcSingleLogFrontier::new(1),
            presig_bundles_generated: 0,
            threshold_accounting,
            threshold_history: crate::threshold_history::History::default(),
            genesis_unix_ms: 0,
            fast_beacon: [0u8; 32],
            latest_strong_beacon: [0u8; 32],
            latest_strong_beacon_round: 0,
            beacon_window_blocks: 0,
            beacon_window_slots: 0,
            beacon_l1_validators: BTreeSet::new(),
            active_beacon_round_start_height: 0,
            active_beacon_round_start_slot: 0,
            beacon_buffer: BTreeMap::new(),
            beacon_entries: BTreeMap::new(),
            local_randao_seed: zeroize::Zeroizing::new([0u8; 32]),
            next_call_id: 1,
            rng: os_seeded_rng(),
            wal_baseline_state_root: std::sync::Mutex::new(None),
            wal_unjournaled_mutation: std::sync::atomic::AtomicBool::new(false),
            block_next_bundle_ids: BTreeMap::new(),
        }
    }

    /// Registers a genesis/user account, enforcing non-reserved ID, canonical public key encoding,
    /// `pq_lock` compatibility, and duplicate rejection (strict supply accounting).
    pub(crate) fn register_passkey_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        if self.accounts.contains_key(&account_id) {
            return Err("ACCOUNT_ID_ALREADY_EXISTS: account_id already registered".into());
        }
        validate_passkey_credential(&initial_cred)?;
        if pq_lock && initial_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
            return Err("cannot create pq_lock account with classical COSE -7 credential".into());
        }
        let added = locked_bond_uqtn
            .checked_add(initial_liquid_uqtn)
            .ok_or("supply overflow")?;
        self.total_liquid_and_locked_supply_uqtn = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(added)
            .ok_or("total supply overflow")?;

        let mut credentials = BTreeMap::new();
        credentials.insert(initial_cred.cred_id.clone(), initial_cred);
        self.accounts.insert(
            account_id,
            AccountState {
                account_id,
                credentials,
                pq_lock,
                key_epoch: 1,
                tx_nonce: 0,
                locked_bond_uqtn,
                delegated_uqtn: 0,
                unbonding_uqtn: 0,
                unbond_unlock_height: 0,
                liquid_uqtn: initial_liquid_uqtn,
                minted_gas: 0,
                received_gas: 0,
                guardian_account: None,
                is_l2_signer: false,
                randao_nonce: 0,
                randao_commit: ByteArray::new([0u8; 32]),
                unbond_unlock_unix_ms: 0,
            },
        );
        Ok(())
    }

    /// Configures a deterministic single-host proposer RANDAO master seed from a 32-byte genesis
    /// secret seed so single-host `qtn-core --serve` blocks carry verified RANDAO seals and advance
    /// `fast_beacon` across restarts.
    pub fn set_local_randao_seed_from_genesis(&mut self, genesis_seed: &[u8; 32]) {
        self.local_randao_seed = derive_validator_randao_master_seed(genesis_seed);
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_or_derive_randao_on_staged(
        &self,
        staged_accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
        mut dirty_accounts: Option<&mut BTreeSet<AccountId>>,
        proposer_account: AccountId,
        new_height: u64,
        block_entropy: &mut Hash256,
        latest_strong_beacon: Hash256,
        provided_randao: Option<(Hash256, Hash256)>,
        is_replay: bool,
        require_randao: bool,
        is_simplex: bool,
    ) -> Result<(Hash256, Hash256, Hash256), String> {
        let ensure_system_proposer =
            |accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
             dirty: &mut Option<&mut BTreeSet<AccountId>>| {
                if !accounts.contains_key(&proposer_account)
                    && proposer_account.is_system_reserved()
                    && !require_randao
                {
                    accounts.insert(
                        proposer_account,
                        PasskeyAccountState {
                            account_id: proposer_account,
                            credentials: BTreeMap::new(),
                            pq_lock: true,
                            key_epoch: 0,
                            tx_nonce: 0,
                            locked_bond_uqtn: 0,
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: 0,
                            minted_gas: 0,
                            received_gas: 0,
                            guardian_account: None,
                            is_l2_signer: false,
                            randao_nonce: 0,
                            randao_commit: ByteArray::new([0u8; 32]),
                            unbond_unlock_unix_ms: 0,
                        },
                    );
                    if let Some(d) = dirty.as_deref_mut() {
                        d.insert(proposer_account);
                    }
                }
            };

        if let Some((reveal, next_commit)) = provided_randao {
            if next_commit == [0u8; 32] {
                return Err("INVALID_RANDAO_REVEAL: next_randao_commit cannot be all-zero".into());
            }
            ensure_system_proposer(staged_accounts, &mut dirty_accounts);
            let acct = staged_accounts
                .get_mut(&proposer_account)
                .ok_or_else(|| "INVALID_RANDAO_REVEAL: unknown proposer account".to_string())?;
            let expected_commit = *acct.randao_commit;
            if require_randao && expected_commit == [0u8; 32] {
                return Err(
                    "INVALID_RANDAO_REVEAL: proposer has no genesis RANDAO commitment".into(),
                );
            }
            if expected_commit != [0u8; 32] {
                let actual = compute_randao_commit(
                    &self.chain_id,
                    proposer_account,
                    acct.randao_nonce,
                    &reveal,
                );
                if actual != expected_commit {
                    return Err(format!(
                        "INVALID_RANDAO_REVEAL: SHA3-256 commitment mismatch for proposer {} at randao_nonce={}",
                        proposer_account, acct.randao_nonce
                    ));
                }
            }
            acct.randao_nonce = acct
                .randao_nonce
                .checked_add(1)
                .ok_or("proposer randao_nonce overflow")?;
            acct.randao_commit = ByteArray::new(next_commit);
            if let Some(d) = dirty_accounts {
                d.insert(proposer_account);
            }
            let next_fast = compute_fast_beacon(
                &self.fast_beacon,
                &latest_strong_beacon,
                new_height,
                proposer_account,
                &reveal,
            );
            if is_replay {
                if *block_entropy != next_fast {
                    return Err(
                        "INVALID_FAST_BEACON: recorded block_entropy != recomputed fast_beacon"
                            .into(),
                    );
                }
            } else {
                *block_entropy = next_fast;
            }
            return Ok((reveal, next_commit, next_fast));
        }

        if require_randao {
            return Err(
                "INVALID_RANDAO_REVEAL: signed genesis requires non-zero RANDAO reveal and next commitment"
                    .into(),
            );
        }
        if !is_simplex && !is_replay && *self.local_randao_seed != [0u8; 32] {
            ensure_system_proposer(staged_accounts, &mut dirty_accounts);
            if let Some(acct) = staged_accounts.get_mut(&proposer_account) {
                let nonce = acct.randao_nonce;
                let (reveal, next_commit) = derive_randao_step(
                    &self.local_randao_seed,
                    &self.chain_id,
                    proposer_account,
                    nonce,
                );
                if *acct.randao_commit != [0u8; 32] {
                    let actual =
                        compute_randao_commit(&self.chain_id, proposer_account, nonce, &reveal);
                    if actual != *acct.randao_commit {
                        return Err(
                            "INVALID_RANDAO_REVEAL: local_randao_seed does not match on-chain randao_commit"
                                .into(),
                        );
                    }
                }
                acct.randao_nonce = nonce
                    .checked_add(1)
                    .ok_or("proposer randao_nonce overflow")?;
                acct.randao_commit = ByteArray::new(next_commit);
                if let Some(d) = dirty_accounts {
                    d.insert(proposer_account);
                }
                let next_fast = compute_fast_beacon(
                    &self.fast_beacon,
                    &latest_strong_beacon,
                    new_height,
                    proposer_account,
                    &reveal,
                );
                *block_entropy = next_fast;
                return Ok((reveal, next_commit, next_fast));
            }
        }
        if staged_accounts
            .get(&proposer_account)
            .is_some_and(|a| *a.randao_commit != [0u8; 32])
        {
            return Err(
                "INVALID_RANDAO_REVEAL: proposer has an active RANDAO commitment and cannot omit reveal"
                    .into(),
            );
        }

        // `R2-TB-10`: Non-RANDAO fallback deterministically mixes the zero reveal `[0u8; 32]`
        // and enforces `block_entropy == next_fast` on both live and replay so unsigned proposers
        // cannot inject arbitrary self-chosen `block_entropy` or break `block_entropy == fast_beacon`.
        let next_fast = compute_fast_beacon(
            &self.fast_beacon,
            &latest_strong_beacon,
            new_height,
            proposer_account,
            &[0u8; 32],
        );
        if is_replay {
            if *block_entropy != next_fast {
                // Accept legacy pre-existing test blocks whose non-RANDAO `block_entropy` was
                // explicitly injected before this rule only when `genesis_unix_ms == 0` and
                // `!is_simplex`; enforce strictly on all wall-clock / Simplex chains!
                if is_simplex || self.genesis_unix_ms > 0 {
                    return Err(
                        "INVALID_FAST_BEACON: recorded block_entropy != recomputed fast_beacon"
                            .into(),
                    );
                }
            }
        } else {
            *block_entropy = next_fast;
        }
        Ok(([0u8; 32], [0u8; 32], next_fast))
    }

    /// Configures the certified L1 validator roster eligible to submit `StrongBeacon` seeds (`R2-TB-02`, `B05`).
    pub fn set_beacon_l1_validators(&mut self, validators: impl IntoIterator<Item = AccountId>) {
        self.beacon_l1_validators = validators
            .into_iter()
            .filter(|id| !id.is_system_reserved())
            .collect();
    }

    fn beacon_settlement_at(&self, height: u64) -> Option<&StrongBeaconRecord> {
        if self.latest_strong_beacon_round == 0 {
            return None;
        }
        match self.beacon_entries.get(&beacon_round_state_key(self.latest_strong_beacon_round)) {
            Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon })
                if strong_beacon.resolved_height == height => Some(strong_beacon),
            _ => None,
        }
    }

    /// Returns whether periodic `StrongBeacon` collection/extraction is enabled.
    pub fn strong_beacon_enabled(&self) -> bool {
        (self.genesis_unix_ms > 0 && self.beacon_window_slots > 0) || self.beacon_window_blocks > 0
    }

    /// Returns `(uses_wall_slots, target_slot_or_height)` for triggering `StrongBeacon` round `round`.
    pub fn active_beacon_window_target_from(
        &self,
        round: u64,
        start_height: u64,
        start_slot: u64,
    ) -> (bool, u64) {
        if self.genesis_unix_ms > 0 && self.beacon_window_slots > 0 {
            let target = if start_slot > 0 {
                start_slot.saturating_add(self.beacon_window_slots)
            } else {
                round.saturating_mul(self.beacon_window_slots)
            };
            (true, target)
        } else {
            let target = if start_height > 0 {
                start_height.saturating_add(self.beacon_window_blocks)
            } else {
                round.saturating_mul(self.beacon_window_blocks)
            };
            (false, target)
        }
    }

    /// Returns `true` if `StrongBeacon` round `round` has already frozen its `NS_BEACON_BUF` seed
    /// collection window at `(next_height, next_slot)` or has a pending derivation queued (`R2-TB-01`).
    pub fn is_beacon_round_frozen_at(&self, round: u64, next_height: u64, next_slot: u64) -> bool {
        let already_queued = self.pending_syscalls.iter().any(|q| {
            q.execution().is_some_and(|e| e.beacon_round == Some(round))
                || matches!(
                    q,
                    QueuedThresholdSyscall::VetKdDerive {
                        enforced_scope,
                        identity,
                        ..
                    } if identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY
                        && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
                            == Some(round)
                )
        });
        if already_queued {
            return true;
        }
        if !self.strong_beacon_enabled() {
            return true;
        }
        let (use_slots, target) = self.active_beacon_window_target_from(
            round,
            self.active_beacon_round_start_height,
            self.active_beacon_round_start_slot,
        );
        if use_slots {
            next_slot >= target
        } else {
            next_height >= target
        }
    }

    /// O(1) certified L1 validator roster size when `beacon_l1_validators` is populated (`R2-TB-09`, `B16`).
    fn beacon_roster_size_on<A: MapRead<AccountId, PasskeyAccountState>>(&self, accounts: &A) -> usize {
        if !self.beacon_l1_validators.is_empty() {
            return self.beacon_l1_validators.len();
        }
        self.accounts
            .keys()
            .filter(|id| {
                !id.is_system_reserved()
                    && accounts.map_get(id).is_some_and(|a| {
                        !a.is_l2_signer && a.locked_bond_uqtn >= MIN_BEACON_CONTRIBUTOR_BOND_UQTN
                    })
            })
            .count()
    }

    /// Maximum number of pre-committed encrypted validator seeds accepted for one `StrongBeacon`
    /// round: `K = min(f_1 + 1, n)` clamped to `1..=64` (`R2-TB-02`, `R2-TB-09`, `B05`, `B16`).
    pub fn max_beacon_seed_contributors(&self) -> usize {
        self.max_beacon_seed_contributors_on(&self.accounts)
    }

    /// Minimum distinct certified L1 seed committers required for a non-weak `StrongBeacon` round
    /// (`f_1 + 1`, guaranteeing `>= 1` honest seed under `< 1/3` Byzantine faults — `R2-TB-03`).
    pub fn min_beacon_seed_contributors(&self) -> usize {
        self.max_beacon_seed_contributors()
    }

    fn max_beacon_seed_contributors_on<A: MapRead<AccountId, PasskeyAccountState>>(
        &self,
        accounts: &A,
    ) -> usize {
        let n = self.beacon_roster_size_on(accounts);
        if n == 0 {
            return 1;
        }
        let f = (n - 1) / 3;
        (f + 1).min(n).clamp(1, 64)
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_beacon_seed_commitment_on<
        A: MapRead<AccountId, PasskeyAccountState>,
        B: MapRead<(u64, AccountId), BeaconSeedCommitmentRecord>,
    >(
        &self,
        accounts: &A,
        buffer: &B,
        round_count: usize,
        latest_round: u64,
        round: u64,
        next_height: u64,
        next_slot: u64,
        contributor: AccountId,
        ciphertext: &PqVetKdCiphertext,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        if !self.strong_beacon_enabled() {
            return Err("STRONG_BEACON_DISABLED: beacon window is 0".into());
        }
        let expected_round = latest_round.saturating_add(1);
        if round != expected_round {
            return Err(format!(
                "BEACON_ROUND_MISMATCH: expected active round {}, got {}",
                expected_round, round
            ));
        }
        if self.is_beacon_round_frozen_at(round, next_height, next_slot) {
            return Err(format!(
                "BEACON_ROUND_COLLECTION_FROZEN: round {} seed collection window has closed before height {} / slot {}",
                round, next_height, next_slot
            ));
        }
        if contributor.is_system_reserved() {
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: system accounts cannot commit beacon seeds".into());
        }
        if !self.beacon_l1_validators.is_empty() && !self.beacon_l1_validators.contains(&contributor)
        {
            return Err(format!(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: account {} is not in the certified L1 validator roster",
                contributor
            ));
        }
        let acct = accounts
            .map_get(&contributor)
            .ok_or("UNKNOWN_BEACON_CONTRIBUTOR")?;
        if self.beacon_l1_validators.is_empty() && acct.is_l2_signer {
            return Err(
                "NOT_CERTIFIED_L1_BEACON_VALIDATOR: L2-only signer account cannot commit L1 StrongBeacon seeds"
                    .into(),
            );
        }
        if acct.locked_bond_uqtn < MIN_BEACON_CONTRIBUTOR_BOND_UQTN {
            return Err(format!(
                "INSUFFICIENT_VALIDATOR_BOND: beacon seed contributor needs >= {} uQTN bond, has {}",
                MIN_BEACON_CONTRIBUTOR_BOND_UQTN, acct.locked_bond_uqtn
            ));
        }
        if buffer.map_contains_key(&(round, contributor)) {
            return Err("DUPLICATE_BEACON_SEED_COMMITMENT: validator already committed for round".into());
        }
        let cap = self.max_beacon_seed_contributors_on(accounts);
        if round_count >= cap {
            return Err(format!(
                "BEACON_ROUND_BUFFER_FULL: round {} already has {}/{} seed commitments",
                round, round_count, cap
            ));
        }
        if witness_free_replay && ciphertext.is_pruned_seed() {
            return Ok(());
        }
        if ciphertext.encrypted_payload.len() != 32 {
            return Err(format!(
                "INVALID_BEACON_SEED_LEN: expected 32-byte encrypted seed, got {} B",
                ciphertext.encrypted_payload.len()
            ));
        }
        let enforced_scope = VetKdIdentityScope::BeaconRound { round }
            .canonical_scope_for_chain(&self.chain_id);
        ciphertext.validate_structure(
            &enforced_scope,
            crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY,
        )?;
        Ok(())
    }

    pub(crate) fn record_beacon_seed_commitment(
        &mut self,
        round: u64,
        contributor: AccountId,
        committed_height: u64,
        ciphertext: PqVetKdCiphertext,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        let round_count = self
            .beacon_buffer
            .range((round, AccountId::MIN)..=(round, AccountId::MAX))
            .count();
        let approx_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            committed_height
        };
        self.validate_beacon_seed_commitment_on(
            &self.accounts,
            &self.beacon_buffer,
            round_count,
            self.latest_strong_beacon_round,
            round,
            committed_height,
            approx_slot,
            contributor,
            &ciphertext,
            witness_free_replay,
        )?;
        self.beacon_buffer.insert(
            (round, contributor),
            BeaconSeedCommitmentRecord::new(round, contributor, committed_height, ciphertext),
        );
        Ok(())
    }

    /// Registers a new user account while strictly verifying `derive_account_id(alg, pk, derivation_nonce)`.
    pub(crate) fn register_derived_account(
        &mut self,
        account_id: AccountId,
        initial_cred: PasskeyCredential,
        derivation_nonce: u128,
        pq_lock: bool,
        locked_bond_uqtn: u64,
        initial_liquid_uqtn: u64,
    ) -> Result<(), String> {
        validate_passkey_credential(&initial_cred)?;
        verify_user_account_derivation(
            account_id,
            initial_cred.alg,
            &initial_cred.public_key_bytes,
            derivation_nonce,
        )
        .map_err(|e| e.to_string())?;
        self.register_passkey_account(
            account_id,
            initial_cred,
            pq_lock,
            locked_bond_uqtn,
            initial_liquid_uqtn,
        )
    }

    /// Marks or clears an account's L2 threshold-HSM signer tier (`28-day` unbond cooldown vs `14-day` L1).
    /// Test helper only: the prototype has no transaction for joining the L2 signer tier yet.
    #[cfg(test)]
    pub(crate) fn set_l2_signer_status(
        &mut self,
        account_id: AccountId,
        is_l2_signer: bool,
    ) -> Result<(), String> {
        let mut acct = self
            .accounts
            .get_mut(&account_id)
            .ok_or("unknown account")?;
        acct.is_l2_signer = is_l2_signer;
        Ok(())
    }

    /// Computes live voting stake (`self_bonded + delegated_in`) for `validator`.
    pub fn effective_validator_stake_uqtn(&self, validator: &AccountId) -> u64 {
        Self::effective_validator_stake_on(&self.accounts, self.delegations.iter(), validator)
    }

    /// Computes live voting stake (`self_bonded + delegated_in`) for `validator` on an account map.
    fn effective_validator_stake_on<'d, A: MapRead<AccountId, PasskeyAccountState>>(
        accounts: &A,
        delegations: impl Iterator<Item = (&'d (AccountId, AccountId), &'d u64)>,
        validator: &AccountId,
    ) -> u64 {
        let self_bond = accounts
            .map_get(validator)
            .map(|a| a.locked_bond_uqtn)
            .unwrap_or(0);
        let del_in = delegations
            .filter(|((_, v), _)| v == validator)
            .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt));
        self_bond.saturating_add(del_in)
    }

    /// Current live stake-weighted 50% median `r_reserve` vote across all active validators.
    pub fn current_reserve_vote_median_uqtn(&self) -> Option<u64> {
        let weighted: Vec<(u64, u64)> = self
            .reserve_rate_votes
            .iter()
            .map(|(acct, &rate)| {
                (
                    rate,
                    Self::effective_validator_stake_on(
                        &self.accounts,
                        self.delegations.iter(),
                        acct,
                    ),
                )
            })
            .filter(|(_, w)| *w > 0)
            .collect();
        compute_stake_weighted_median_rate(&weighted)
    }

    fn reserve_vote_median_overlay(
        accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
        delegations: &OverlayMap<'_, (AccountId, AccountId), u64>,
        votes: &OverlayMap<'_, AccountId, u64>,
    ) -> Option<u64> {
        let weighted: Vec<(u64, u64)> = votes
            .iter()
            .map(|(acct, &rate)| {
                (
                    rate,
                    Self::effective_validator_stake_on(accounts, delegations.iter(), acct),
                )
            })
            .filter(|(_, w)| *w > 0)
            .collect();
        compute_stake_weighted_median_rate(&weighted)
    }

    /// Target insurance reserve cap (`5%` of current total supply).
    pub fn insurance_pool_cap_uqtn(&self) -> u64 {
        ((self.total_liquid_and_locked_supply_uqtn as u128 * INSURANCE_POOL_CAP_BPS as u128)
            / 10_000u128) as u64
    }

    /// Forecast of the `QTN -> Gas` burn rate (`uQTN` per `1 Gas`) applicable at UNIX timestamp
    /// `ts_ms` (wall-slot driven when `genesis_unix_ms > 0`, height-driven otherwise — `B19`).
    pub fn gas_mint_rate_at_timestamp_ms(&self, ts_ms: u64) -> u64 {
        let med = self.current_reserve_vote_median_uqtn();
        let slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, ts_ms.max(self.last_block_timestamp_ms))
        } else {
            self.height.saturating_add(1)
        };
        self.gas_rate.rate_at_height(slot, self.total_gas_supply, med)
    }

    /// Forecast of the `QTN -> Gas` burn rate (`uQTN` per `1 Gas`) applicable to the next block.
    pub fn next_block_gas_mint_rate_uqtn(&self) -> u64 {
        if self.genesis_unix_ms > 0 {
            self.gas_mint_rate_at_timestamp_ms(unix_now_ms())
        } else {
            let med = self.current_reserve_vote_median_uqtn();
            self.gas_rate
                .rate_at_height(self.height.saturating_add(1), self.total_gas_supply, med)
        }
    }

    /// Bootstraps the initial genesis `CommitteeEpochState` for a key slot (used before the first
    /// rotation; validates membership contiguity, active L2 registrations, and matching commitments).
    pub fn bootstrap_committee_epoch(&mut self, state: CommitteeEpochState) -> Result<(), String> {
        if self.committee_epochs.contains_key(&state.key_slot) {
            return Err(format!(
                "committee slot {:?} is already initialized",
                state.key_slot
            ));
        }
        if state.epoch == 0 {
            return Err("initial committee epoch must be >= 1".into());
        }
        if state.pending_reshare.is_some() {
            return Err("bootstrap committee epoch must not start with a pending reshare".into());
        }
        validate_committee_membership_for_slot(state.key_slot, &state.members, state.threshold)?;
        if state.share_commitments.len() != state.members.len() {
            return Err("share_commitments length must equal committee member count".into());
        }
        for (node_id, acct) in &state.members {
            if !state.share_commitments.contains_key(node_id) {
                return Err(format!("missing share commitment for NodeId {}", node_id));
            }
            let reg = self
                .l2_signers
                .get(acct)
                .ok_or_else(|| format!("committee member {} is not a registered L2 signer", acct))?;
            if !reg.active {
                return Err(format!("committee member {} is not an active L2 signer", acct));
            }
        }
        match state.key_slot {
            ThresholdKeySlot::Root | ThresholdKeySlot::Ica => {
                let pk_arr: [u8; PK_BYTES] = state
                    .public_key_bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_| "Root/Ica committee slot requires a 1,952 B ML-DSA-65 public key")?;
                ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| "malformed ML-DSA-65 public key for committee slot")?;
            }
            ThresholdKeySlot::VetKd => {
                if state.public_key_bytes.is_empty() {
                    return Err("VetKd committee slot requires non-empty public key bytes".into());
                }
            }
        }
        self.committee_epochs.insert(state.key_slot, state);
        Ok(())
    }

    /// Shared E-RoT five-pool Proof-of-Service distribution (`35 / 40 / 15 / 7 / 3`) with
    /// 30-day EMA burn recycling (`α = 25%`) and `INSURANCE_POOL` `5%` supply cap auto-burn.
    /// E-RoT emission settlement for one block: base emission and EMA burn recycling for every
    /// elapsed slot (`emission_slots`), the 35/40/15/7/3 split, the 5% insurance cap auto-burn,
    /// and the pro-rata distribution of the validator and signer pools to stakers.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn settle_five_pools_on<A: MapWrite<AccountId, PasskeyAccountState>>(
        &self,
        staged_accounts: &mut A,
        staged_ema: &mut EmissionEmaState,
        staged_rewards: &mut RewardLedgerOverlay<'_>,
        dirty_rewards: Option<&mut BTreeSet<AccountId>>,
        effective_slot: u64,
        emission_slots: u64,
        gas_mint_burned_uqtn: u64,
        tx_slash_burned_uqtn: u64,
    ) -> Result<PoolSettlement, String> {
        // `B13`: Split elapsed `[first_paid_slot..=effective_slot]` across `EPOCH_BLOCKS` day
        // boundaries so cross-day catch-up applies each day's exact EMA burn-recycling rate
        // identically to per-block settlement (at most 2 segments since `emission_slots <= 1_800`).
        let mut base_emission = 0u64;
        let mut burn_recycled_uqtn = 0u64;
        if emission_slots > 0 {
            let first_paid_slot = effective_slot.saturating_sub(emission_slots - 1);
            let mut cur = first_paid_slot;
            while cur <= effective_slot {
                staged_ema.advance_to_height(cur);
                let day_end = (cur / EPOCH_BLOCKS)
                    .saturating_add(1)
                    .saturating_mul(EPOCH_BLOCKS)
                    .saturating_sub(1)
                    .min(effective_slot);
                let seg_len = day_end - cur + 1;
                for s in cur..=day_end {
                    base_emission = base_emission
                        .checked_add(block_base_emission_uqtn(s))
                        .ok_or("base emission overflow")?;
                }
                let seg_recycle = staged_ema
                    .per_block_recycle_uqtn()
                    .checked_mul(seg_len)
                    .ok_or("burn recycle overflow")?;
                burn_recycled_uqtn = burn_recycled_uqtn
                    .checked_add(seg_recycle)
                    .ok_or("burn recycle overflow")?;
                if day_end == u64::MAX {
                    break;
                }
                cur = day_end + 1;
            }
        }
        staged_ema.advance_to_height(effective_slot);
        let gross_emission = base_emission
            .checked_add(burn_recycled_uqtn)
            .ok_or("gross emission overflow")?;

        // Accumulate this block's Gas-mint burn for the NEXT 24h epoch EMA close (zero self-dealing).
        staged_ema.epoch_burned_uqtn = staged_ema
            .epoch_burned_uqtn
            .checked_add(gas_mint_burned_uqtn)
            .ok_or("epoch burn accumulator overflow")?;

        let validator_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_VALIDATOR_BPS as u128) / 10_000u128) as u64;
        let signer_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_SIGNER_BPS as u128) / 10_000u128) as u64;
        let archive_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_ARCHIVE_BPS as u128) / 10_000u128) as u64;
        let treasury_pool_uqtn =
            ((gross_emission as u128 * POOL_SHARE_TREASURY_BPS as u128) / 10_000u128) as u64;
        let raw_insurance_uqtn = gross_emission
            - validator_pool_uqtn
            - signer_pool_uqtn
            - archive_pool_uqtn
            - treasury_pool_uqtn;

        let pre_overflow_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_add(gross_emission)
            .and_then(|s| s.checked_sub(gas_mint_burned_uqtn))
            .and_then(|s| s.checked_sub(tx_slash_burned_uqtn))
            .ok_or("supply conservation error")?;
        let insurance_cap =
            ((pre_overflow_supply as u128 * INSURANCE_POOL_CAP_BPS as u128) / 10_000u128) as u64;
        let cur_ins = staged_accounts
            .map_get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn;
        let headroom = insurance_cap.saturating_sub(cur_ins);
        let insurance_pool_uqtn = raw_insurance_uqtn.min(headroom);
        let insurance_overflow_burned_uqtn = raw_insurance_uqtn - insurance_pool_uqtn;

        // 35% validator pool: reserved in VALIDATOR_POOL and distributed to stakers below (it used to
        // be credited to the system proposer account, where it was permanently locked).
        let validator_acct = staged_accounts
            .map_get_mut(&self.validator_pool_account)
            .ok_or("validator pool account missing")?;
        validator_acct.liquid_uqtn = validator_acct
            .liquid_uqtn
            .checked_add(validator_pool_uqtn)
            .ok_or("validator reward overflow")?;
        let signer_acct = staged_accounts
            .map_get_mut(&self.signer_pool_account)
            .ok_or("signer pool account missing")?;
        signer_acct.liquid_uqtn = signer_acct
            .liquid_uqtn
            .checked_add(signer_pool_uqtn)
            .ok_or("signer reward overflow")?;
        let archive_acct = staged_accounts
            .map_get_mut(&self.archive_pool_account)
            .ok_or("archive pool account missing")?;
        archive_acct.liquid_uqtn = archive_acct
            .liquid_uqtn
            .checked_add(archive_pool_uqtn)
            .ok_or("archive reward overflow")?;
        let treasury_acct = staged_accounts
            .map_get_mut(&self.treasury_pool_account)
            .ok_or("treasury pool account missing")?;
        treasury_acct.liquid_uqtn = treasury_acct
            .liquid_uqtn
            .checked_add(treasury_pool_uqtn)
            .ok_or("treasury reward overflow")?;
        let ins_acct = staged_accounts
            .map_get_mut(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?;
        ins_acct.liquid_uqtn = ins_acct
            .liquid_uqtn
            .checked_add(insurance_pool_uqtn)
            .ok_or("insurance reward overflow")?;

        let total_block_burned_uqtn = gas_mint_burned_uqtn
            .checked_add(insurance_overflow_burned_uqtn)
            .ok_or("block burn overflow")?;
        let new_total_supply = pre_overflow_supply
            .checked_sub(insurance_overflow_burned_uqtn)
            .ok_or("supply conservation overflow burn error")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(total_block_burned_uqtn)
            .and_then(|c| c.checked_add(tx_slash_burned_uqtn))
            .ok_or("cumulative burn overflow")?;
        // Distribute using pre-block stake weights (`&self.accounts`) so same-block `BondStake`
        // cannot snipe elapsed idle-slot emissions and same-block unbonders keep accrued share.
        let touched = staged_rewards.distribute_block_tracking(
            &self.accounts,
            validator_pool_uqtn,
            signer_pool_uqtn,
        )?;
        if let Some(dr) = dirty_rewards {
            dr.extend(touched);
        }
        Ok(PoolSettlement {
            base_emission,
            burn_recycled_uqtn,
            validator_pool_uqtn,
            signer_pool_uqtn,
            archive_pool_uqtn,
            treasury_pool_uqtn,
            insurance_pool_uqtn,
            insurance_overflow_burned_uqtn,
            burned_uqtn: total_block_burned_uqtn,
            new_total_supply,
            new_cum_burned,
        })
    }

    /// Direct kernel helper performing a strict 100%-burn pure-BME `QTN -> Gas` conversion
    /// (`payer` permanently burns `gas_amount * mint_rate_uqtn` `uQTN` to credit `recipient.minted_gas`).
    /// Enforces non-reserved recipient, per-window mint cap, slippage limit, and supply conservation.
    pub(crate) fn mint_gas_by_burning_qtn(
        &mut self,
        payer: AccountId,
        recipient: AccountId,
        gas_amount: u64,
        max_burn_uqtn: u64,
    ) -> Result<u64, String> {
        if gas_amount == 0 {
            return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
        }
        if payer.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot burn QTN from a system reserved pool account"
                    .into(),
            );
        }
        if recipient.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account".into(),
            );
        }
        if !self.accounts.contains_key(&recipient) {
            return Err("recipient account must be registered first".into());
        }
        let mut next_rate = self.gas_rate.clone();
        let effective_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, self.last_block_timestamp_ms)
        } else {
            self.height
        };
        next_rate.advance_to_slot_at_height_with_reserve(
            effective_slot,
            self.height,
            self.total_gas_supply,
            self.current_reserve_vote_median_uqtn(),
        );
        let new_window_minted = next_rate
            .window_gas_minted
            .checked_add(gas_amount)
            .ok_or("window gas mint overflow")?;
        if new_window_minted > next_rate.max_mint_per_window() {
            return Err(format!(
                "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas, remaining window capacity {} Gas",
                gas_amount,
                next_rate.remaining_mint_capacity()
            ));
        }
        let burn_uqtn = next_rate.quote_burn_uqtn(gas_amount)?;
        if burn_uqtn > max_burn_uqtn {
            return Err(format!(
                "GAS_SLIPPAGE_EXCEEDED: required {} uQTN > max_burn_uqtn {} uQTN",
                burn_uqtn, max_burn_uqtn
            ));
        }
        let payer_liquid = self
            .accounts
            .get(&payer)
            .ok_or("unknown payer account")?
            .liquid_uqtn;
        if payer_liquid < burn_uqtn {
            return Err(format!(
                "INSUFFICIENT_LIQUID_QTN: need {} uQTN to mint {} Gas (rate {} uQTN/Gas), have {}",
                burn_uqtn, gas_amount, next_rate.mint_rate_uqtn, payer_liquid
            ));
        }
        let new_recipient_minted = self.accounts[&recipient]
            .minted_gas
            .checked_add(gas_amount)
            .ok_or("recipient minted_gas overflow")?;
        new_recipient_minted
            .checked_add(self.accounts[&recipient].received_gas)
            .ok_or("recipient total gas overflow")?;
        let new_total_gas = self
            .total_gas_supply
            .checked_add(gas_amount)
            .ok_or("total gas supply overflow")?;
        check_refund_headroom(
            &self.pending_syscalls,
            new_total_gas,
            |id| self.accounts.get(&id).map(|a| a.total_gas()),
            Some((recipient, gas_amount)),
        )?;
        let new_cum_minted = self
            .cumulative_gas_minted
            .checked_add(gas_amount)
            .ok_or("cumulative gas minted overflow")?;
        let new_total_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_sub(burn_uqtn)
            .ok_or("supply conservation error")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(burn_uqtn)
            .ok_or("cumulative burn overflow")?;

        let mut next_ema = self.emission_ema.clone();
        next_ema.advance_to_height(effective_slot);
        next_ema.epoch_burned_uqtn = next_ema
            .epoch_burned_uqtn
            .checked_add(burn_uqtn)
            .ok_or("epoch burn accumulator overflow")?;

        self.accounts.get_mut(&payer).unwrap().liquid_uqtn -= burn_uqtn;
        self.accounts.get_mut(&recipient).unwrap().minted_gas = new_recipient_minted;
        next_rate.window_gas_minted = new_window_minted;
        self.gas_rate = next_rate;
        self.emission_ema = next_ema;
        self.total_gas_supply = new_total_gas;
        self.cumulative_gas_minted = new_cum_minted;
        self.total_liquid_and_locked_supply_uqtn = new_total_supply;
        self.cumulative_burned_uqtn = new_cum_burned;
        Ok(burn_uqtn)
    }

    /// **Devnet Faucet helper** (unauthenticated HTTP route, disabled by default):
    /// - An EXISTING account is only ever topped up (`liquid_uqtn`, `locked_bond_uqtn`, optional
    ///   devnet `minted_gas`). Its credentials, `pq_lock`, guardian and nonce are NEVER touched —
    ///   the faucet can not be used to inject keys into (i.e. take over) somebody else's account.
    /// - A NEW account requires `opening`: a canonical credential whose `derive_account_id(...)`
    ///   matches `account_id` AND a mandatory `COSE_Sign1` Proof-of-Possession signed by that key
    ///   (identical to `RegisterAccount::initial_pop`).
    ///
    /// Reserved `0..=u32::MAX` IDs are rejected and strict supply accounting is maintained.
    /// (Mainnet `Gas` is minted exclusively via permanent `QTN` burns.)
    ///
    /// Gateway code must not call this directly: use [`SystemOp::FaucetCredit`] (journaled and
    /// sealed into a block); direct calls are crate-internal (unit tests).
    pub(crate) fn faucet_credit_devnet(
        &mut self,
        account_id: AccountId,
        opening: Option<FaucetAccountOpening>,
        add_bond_uqtn: u64,
        add_liquid_uqtn: u64,
        add_gas: u64,
    ) -> Result<&AccountState, String> {
        account_id.ensure_registrable().map_err(|e| e.to_string())?;
        let added = add_bond_uqtn
            .checked_add(add_liquid_uqtn)
            .ok_or("faucet supply overflow")?;
        let new_total_gas = self
            .total_gas_supply
            .checked_add(add_gas)
            .ok_or("faucet gas supply overflow")?;
        check_refund_headroom(
            &self.pending_syscalls,
            new_total_gas,
            |id| self.accounts.get(&id).map(|a| a.total_gas()),
            Some((account_id, add_gas)),
        )?;
        let new_cum_gas_minted = self
            .cumulative_gas_minted
            .checked_add(add_gas)
            .ok_or("faucet cumulative gas overflow")?;
        if self.accounts.contains_key(&account_id) {
            let mut acct = self.accounts.get_mut(&account_id).unwrap();
            let new_bond = acct
                .locked_bond_uqtn
                .checked_add(add_bond_uqtn)
                .ok_or("bond overflow")?;
            let new_liquid = acct
                .liquid_uqtn
                .checked_add(add_liquid_uqtn)
                .ok_or("liquid overflow")?;
            let new_minted_gas = acct
                .minted_gas
                .checked_add(add_gas)
                .ok_or("minted_gas overflow")?;
            new_minted_gas
                .checked_add(acct.received_gas)
                .ok_or("total gas overflow")?;
            let new_supply = self
                .total_liquid_and_locked_supply_uqtn
                .checked_add(added)
                .ok_or("total supply overflow")?;
            // NOTE: `opening` (if any) is deliberately ignored for existing accounts.
            acct.locked_bond_uqtn = new_bond;
            acct.liquid_uqtn = new_liquid;
            acct.minted_gas = new_minted_gas;
            self.total_liquid_and_locked_supply_uqtn = new_supply;
            self.total_gas_supply = new_total_gas;
            self.cumulative_gas_minted = new_cum_gas_minted;
        } else {
            let opening = opening.ok_or(
                "FAUCET_POP_REQUIRED: opening a new account requires a credential plus a COSE_Sign1 Proof-of-Possession",
            )?;
            validate_passkey_credential(&opening.credential)?;
            verify_user_account_derivation(
                account_id,
                opening.credential.alg,
                &opening.credential.public_key_bytes,
                opening.derivation_nonce,
            )
            .map_err(|e| e.to_string())?;
            verify_account_registration_pop(
                &self.chain_id,
                account_id,
                opening.derivation_nonce,
                &opening.credential,
                opening.pq_lock,
                &opening.pop_cose_sign1,
            )?;
            self.register_derived_account(
                account_id,
                opening.credential,
                opening.derivation_nonce,
                opening.pq_lock,
                add_bond_uqtn,
                add_liquid_uqtn,
            )?;
            if add_gas > 0 {
                self.accounts.get_mut(&account_id).unwrap().minted_gas = add_gas;
                self.total_gas_supply = new_total_gas;
                self.cumulative_gas_minted = new_cum_gas_minted;
            }
        }
        Ok(&self.accounts[&account_id])
    }

    /// Automatically replenishes the `9-of-13` threshold `ML-DSA-65` pre-signature bundle queue
    /// over authenticated CBOR / `COSE_Sign1` TCP RPC whenever available bundles drop below
    /// `min_available`. Guarantees continuous issuance without ever stalling after 15 certs!
    ///
    /// Unreachable replicas do not block the refill: each bundle goes to every replica it can
    /// reach (suspected ones only if needed) and is queued once at least `threshold` hold it; its
    /// holders are recorded in [`Self::presig_holders`] so signer selection stays within them.
    /// Replenishes 16-slot pre-signature bundles via dealerless replica-to-replica peer-MPC
    /// (`ParticipateDealerlessPresig`: zero coordinator access to `y`, `y_share`, or `w_0`, `T01`).
    fn presig_coord(&mut self) -> PresigCoordinator<'_> {
        PresigCoordinator {
            p2p_cluster: &self.p2p_cluster,
            ica_transcript: &self.ica_transcript,
            public_bundle_queue: &mut self.public_bundle_queue,
            presig_holders: &mut self.presig_holders,
            next_bundle_id: &mut self.next_bundle_id,
            presig_bundles_generated: &mut self.presig_bundles_generated,
        }
    }

    fn provision_one_presig_bundle(
        &mut self,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<(), String> {
        self.presig_coord().provision_one(call_unreachable)
    }

    pub fn ensure_presig_bundles(
        &mut self,
        min_available: usize,
        refill_batch: usize,
    ) -> Result<usize, String> {
        let mut batch_unreachable = BTreeSet::new();
        self.presig_coord()
            .ensure_excluding(min_available, refill_batch, &mut batch_unreachable)
    }

    /// Seals the (already committed) staged state into a Clean-Slate `V8` block (`RFC-002`).
    fn seal_block(
        &mut self,
        i: BlockSealInputs,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<FinalizedPublicBlock, String> {
        let system_ops = std::mem::take(&mut self.pending_system_ops);
        self.height = i.new_height;
        self.last_block_timestamp_ms = i.timestamp_unix_ms;
        self.seal_block_with_commitments(i, system_ops, replay, None, None)
    }

    #[inline(never)]
    fn seal_block_with_commitments(
        &mut self,
        i: BlockSealInputs,
        system_ops: Vec<SystemOp>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_view_round: Option<u64>,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<FinalizedPublicBlock, String> {
        let system_ops_root = compute_system_ops_root(&system_ops);
        let tx_digests = block_tx_digests(i.new_height, &i.txs, i.gateway_fee.as_ref());
        let commitments = match external_commitments {
            Some(c) => c,
            None => self.standalone_v8_commitments(i.prev_block_hash, i.new_height)?,
        };
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let receipts_root = compute_receipts_subtree_root(&i.delivered_receipts);
        let st = &i.settlement;
        let pos_seal = ServiceStakedPosSeal {
            proposer_account: i.proposer_account,
            epoch: i.economic_epoch,
            view_round: simplex_view_round.unwrap_or_else(|| {
                replay.map(|r| r.pos_seal.view_round).unwrap_or(0)
            }),
            total_active_stake_uqtn: self.total_active_stake_uqtn(),
            base_emission_uqtn: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
        });
        let block_state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
            chain_id: &self.chain_id,
            height: i.new_height,
            timestamp_unix_ms: i.timestamp_unix_ms,
            prev_block_hash: &i.prev_block_hash,
            state_root: &commitments.state_root,
            block_mmb_root: &commitments.block_mmb_root,
            ct_mmb_root: &commitments.ct_mmb_root,
            tx_merkle_root: &tx_merkle_root,
            pending_syscalls_root: &pending_syscalls_root,
            receipts_root: &receipts_root,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            system_ops_root: &system_ops_root,
            block_entropy: &i.block_entropy,
            accounting_root: &accounting_root,
        });
        let fast_plane_finality_sig = match (replay, simplex_view_round) {
            (Some(recorded), _) => {
                if recorded.block_state_root != block_state_root {
                    return Err(format!(
                        "REPLAY_DIVERGED: block #{} recomputes state root {} but commits {}",
                        i.new_height,
                        hex::encode(block_state_root),
                        hex::encode(recorded.block_state_root)
                    ));
                }
                recorded.fast_plane_finality_sig.clone()
            }
            (None, Some(view_round)) => ConsensusBlockSignature {
                block_height: i.new_height,
                view_round,
                state_root: ByteArray::new(block_state_root),
                signer_count: 0,
                round1_commit_digest: ByteArray::new([0u8; 32]),
                c_tilde: ByteArray::new(block_state_root),
                w_commit: Vec::new(),
                z_resp: Vec::new(),
                purpose: ConsensusPurpose::BlockFinality as u8,
            },
            (None, None) => {
                let consensus_quorum: Vec<u32> =
                    (1..=self.fast_consensus.pk.threshold as u32).collect();
                let r1 = self.fast_consensus.preprocess_round1(
                    &consensus_quorum,
                    ConsensusSession {
                        purpose: ConsensusPurpose::BlockFinality,
                        height: i.new_height,
                        view_round: 0,
                        state_root: block_state_root,
                    },
                    &mut self.rng,
                );
                self.fast_consensus.certify(r1)
            }
        };
        let blk = FinalizedPublicBlock {
            chain_id: self.chain_id.clone(),
            height: i.new_height,
            prev_block_hash: i.prev_block_hash,
            state_root: commitments.state_root,
            block_mmb_root: commitments.block_mmb_root,
            ct_mmb_root: commitments.ct_mmb_root,
            tx_merkle_root,
            pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fee: i.gateway_fee,
            block_entropy: i.block_entropy,
        };
        if let Some(recorded) = replay {
            if let Some(field) = replay_mismatch(&blk, recorded) {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} field '{}' differs from the recorded block",
                    i.new_height, field
                ));
            }
        }
        self.last_block_header_hash = blk.header_hash();
        if let Some(digest) = i.canonical_header_digest {
            self.advance_header_log_with_simplex_digest(&digest)?;
        } else if external_commitments.is_none() {
            let standalone_hdr = blk.to_standalone_simplex_header(
                self.latest_strong_beacon,
                self.latest_strong_beacon_round,
                self.beacon_settlement_at(blk.height).cloned(),
            );
            self.advance_header_log_with_simplex_digest(&standalone_hdr.simplex_digest())?;
        }
        self.retain_finalized_block(&blk, i.note);
        Ok(blk)
    }

    /// Exports the immutable genesis static anchor persisted once in `HeadMeta` (`RFC-002 §3.1`).
    pub fn export_genesis_static_anchor(&self) -> GenesisStaticAnchor {
        let ica_pk_digest: Hash256 =
            <Sha256 as sha2::Digest>::digest(&self.ica_transcript.pk_bytes).into();
        GenesisStaticAnchor {
            chain_id: self.chain_id.clone(),
            validator_pool_account: self.validator_pool_account,
            signer_pool_account: self.signer_pool_account,
            archive_pool_account: self.archive_pool_account,
            treasury_pool_account: self.treasury_pool_account,
            insurance_pool_account: self.insurance_pool_account,
            ica_country: self.ica_dn.country.clone(),
            ica_organization: self.ica_dn.organization.clone(),
            ica_common_name: self.ica_dn.common_name.clone(),
            ica_ski: ByteArray::new(self.ica_ski),
            root_cert_der: ByteBuf::from(self.root_cert_der.clone()),
            ica_cert_der: ByteBuf::from(self.ica_cert_der.clone()),
            vetkd_mpk: self.vetkd_mpk.clone(),
            ica_transcript_pk_sha256: Some(ByteArray::new(ica_pk_digest)),
        }
    }

    /// Exports the strictly constant-size (`~200 B`) `GLOBAL | ""` economics header (`RFC-002 §3.2`).
    pub fn export_global_economics_state(&self) -> GlobalEconomicsState {
        GlobalEconomicsState {
            height: self.height,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            gas_rate: self.gas_rate.clone(),
            emission_ema: self.emission_ema.clone(),
            validator_reward_carry_uqtn: self.staking_rewards.validator_carry_uqtn,
            signer_reward_carry_uqtn: self.staking_rewards.signer_carry_uqtn,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            // Local single-host `PresigCoordinator` prefetch water-marks (`self.next_bundle_id`,
            // persisted in `state.cbor`, `gateway.wal`, and `wal/replica-*.wal`) must never
            // perturb consensus `NS_GLOBAL` / `v8_state_root`, so `replay_block` reproduces every
            // block from `FinalizedPublicBlock` + recorded receipts alone.
            next_bundle_id: 0,
            clock_genesis_unix_ms: self.clock.genesis_unix_ms(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: ByteArray::new(self.fast_beacon),
            latest_strong_beacon: ByteArray::new(self.latest_strong_beacon),
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
        }
    }

    /// Exports active `(QtnStateDb key -> encoded value)` state without sorting historical CT events
    /// or decoding historical `MtcLogEntry` leaves (`S01`).
    fn export_active_state_delta_without_history(&self) -> StateDelta {
        let mut cert_states = BTreeMap::new();
        for (smt_key, rec) in &self.cert_registry.records {
            cert_states.insert(
                *smt_key,
                PersistedCertState {
                    owner: self.cert_owners.get(rec.serial_bytes.as_slice()).copied(),
                    record: rec.clone(),
                    revocation_date: self.cert_registry.revocation_dates.get(smt_key).cloned(),
                },
            );
        }
        StateDelta {
            global_economics: self.export_global_economics_state(),
            accounts: self
                .accounts
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect(),
            delegations: self
                .delegations
                .iter()
                .filter(|(_, &amt)| amt > 0)
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            reserve_rate_votes: self
                .reserve_rate_votes
                .iter()
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            cert_states,
            identities: self
                .identity_registry
                .iter()
                .map(|(k, v)| (k.clone(), Some(v.clone())))
                .collect(),
            dacme_attestations: self
                .used_dacme_attestations
                .iter()
                .map(|(k, &v)| (*k, Some(v)))
                .collect(),
            l2_signers: self
                .l2_signers
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect(),
            committee_epochs: self.committee_epochs.clone(),
            threshold_history: self
                .threshold_history
                .iter()
                .map(|(k, v)| (*k, Some(v.clone())))
                .collect(),
            new_fraud_slashes: self.processed_fraud_proofs.clone(),
            staking_rewards: self
                .staking_rewards
                .pending
                .iter()
                .filter(|(_, b)| b.validator_uqtn > 0 || b.signer_uqtn > 0)
                .map(|(k, &b)| (*k, Some(b)))
                .collect(),
            pending_syscalls: self
                .pending_syscalls
                .iter()
                .map(|c| (c.call_id(), Some(c.clone())))
                .collect(),
            completed_receipts: self
                .completed_receipts
                .iter()
                .map(|(&id, r)| (id, Some(r.clone())))
                .collect(),
            pending_system_ops: self
                .pending_system_ops
                .iter()
                .enumerate()
                .map(|(idx, op)| (idx as u64, Some(op.clone())))
                .collect(),
            beacon_buffer: self
                .beacon_buffer
                .iter()
                .map(|(k, rec)| (*k, Some(rec.clone())))
                .collect(),
            beacon_entries: self
                .beacon_entries
                .iter()
                .map(|(k, entry)| (*k, Some(entry.clone())))
                .collect(),
            appended_ct_records: Vec::new(),
            appended_mtc_entries: Vec::new(),
        }
    }

    /// Exports the complete current chain state as a full `StateDelta` (used only to seed `QtnStateDb`
    /// and `MtcTiledLogStore` at genesis height `0`).
    pub fn export_full_state_delta(&self) -> StateDelta {
        let mut delta = self.export_active_state_delta_without_history();
        let mut ordered_ct: Vec<(u64, Hash256, CtCertRecord)> = self
            .cert_registry
            .records
            .iter()
            .map(|(smt_key, rec)| (rec.updated_at_height, *smt_key, rec.clone()))
            .collect();
        ordered_ct.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        delta.appended_ct_records = ordered_ct.into_iter().map(|(_, _, r)| r).collect();
        for track in [
            MtcCaTrack::TrackAPublicWebPki,
            MtcCaTrack::TrackBSovereignAgent,
        ] {
            let log = self.cert_registry.mtc_logs.current_log(track);
            for idx in 0..log.tree_size() {
                if let Ok(entry) = log.get_entry(idx) {
                    delta.appended_mtc_entries.push((track, entry));
                }
            }
        }
        delta
    }

    /// Builds the sorted active `(QtnStateDb key -> encoded value)` map for standalone `V8` roots & proofs
    /// without reconstructing historical CT or MTC append streams (`S01`).
    pub fn build_standalone_v8_kv_map(&self) -> Result<BTreeMap<Hash256, Vec<u8>>, String> {
        let writes = self.export_active_state_delta_without_history().to_kv_writes()?;
        let mut map = BTreeMap::new();
        for (k, opt) in writes {
            if let Some(v) = opt {
                map.insert(k, v);
            }
        }
        Ok(map)
    }

    pub fn standalone_v8_commitments(
        &self,
        _prev_block_hash: Hash256,
        _new_height: u64,
    ) -> Result<ExternalBlockCommitments, String> {
        let kv_map = self.build_standalone_v8_kv_map()?;
        let state_root = compute_standalone_v8_state_root(&kv_map);
        let block_mmb_root = self.header_log_frontier.root_hash();
        let ct_mmb_root = self.cert_registry.root();
        Ok(ExternalBlockCommitments {
            state_root,
            block_mmb_root,
            ct_mmb_root,
        })
    }

    /// Advances `header_log_frontier` with an external multi-host `SimplexHeader::simplex_digest()`.
    pub fn advance_header_log_with_simplex_digest(
        &mut self,
        simplex_digest: &Hash256,
    ) -> Result<(), String> {
        let _ = self
            .header_log_frontier
            .append_leaf_hash(l1_header_leaf_hash(simplex_digest))?;
        Ok(())
    }

    /// Unified Clean-Slate `V8` active state root committing all 10 `QTN-STATE-V8|<NS>|` namespaces.
    pub fn v8_state_root(&self) -> Hash256 {
        let kv_map = self
            .build_standalone_v8_kv_map()
            .expect("valid in-memory ledger state encodes to V8 KV map");
        compute_standalone_v8_state_root(&kv_map)
    }

    /// Compatibility helper returning `v8_state_root()` for cross-replica state equality assertions.
    pub fn aux_root(&self) -> Hash256 {
        self.v8_state_root()
    }

    /// Light-client inclusion proof of `account_id` in the unified `V8` `state_root`:
    /// `(canonical account hash, V8StateProof::Inclusion)`.
    pub fn account_proof(&self, account_id: &AccountId) -> Option<(Hash256, V8StateProof)> {
        let acct = self.accounts.get(account_id)?;
        let kv_map = self.build_standalone_v8_kv_map().ok()?;
        let key = acct_state_key(account_id);
        let proof = prove_standalone_v8_state_key(&kv_map, &key);
        Some((acct.canonical_hash(), proof))
    }

    /// Builds the unified `V8` active KV map once and returns `(v8_state_root, kv_map)` so HTTP
    /// proof endpoints can cache a single read-only index per finalized block (`B17`).
    pub fn export_v8_state_index(&self) -> Result<(Hash256, BTreeMap<Hash256, Vec<u8>>), String> {
        let kv_map = self.build_standalone_v8_kv_map()?;
        let root = compute_standalone_v8_state_root(&kv_map);
        Ok((root, kv_map))
    }

    /// Generates a unified `V8StateProof` (`Inclusion` or adjacent-key `Exclusion`) for any
    /// `QTN-STATE-V8|<NS>|` hashed key in single-host mode.
    pub fn v8_state_proof(&self, state_key: &Hash256) -> Result<V8StateProof, String> {
        let kv_map = self.build_standalone_v8_kv_map()?;
        Ok(prove_standalone_v8_state_key(&kv_map, state_key))
    }

    #[cfg(any(test, feature = "standalone-gateway"))]
    pub(crate) fn arm_wal_baseline_state_root(&self, root: Hash256) {
        *self.wal_baseline_state_root.lock().unwrap() = Some(root);
        self.wal_unjournaled_mutation
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn check_unjournaled_mutation_before_step(&self) {
        if self.pending_system_ops.is_empty()
            && !self
                .wal_unjournaled_mutation
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            let expected = *self.wal_baseline_state_root.lock().unwrap();
            if let Some(exp) = expected {
                if self.v8_state_root() != exp {
                    self.wal_unjournaled_mutation
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
    }

    /// Appends a finalized block, keeping at most [`MAX_FULL_BLOCKS_IN_MEMORY`] full blocks (they
    /// carry tens of KB of finality signatures) and [`MAX_BLOCK_SUMMARIES`] summaries. Older
    /// blocks stay committed through the `prev_block_hash` chain.
    fn retain_finalized_block(&mut self, blk: &FinalizedPublicBlock, note: impl Into<String>) {
        if !self
            .wal_unjournaled_mutation
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let mut guard = self.wal_baseline_state_root.lock().unwrap();
            if guard.is_some() {
                *guard = Some(blk.state_root);
            }
        }
        self.block_summaries.push(blk.to_summary(note));
        if self.block_summaries.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.block_summaries.len() - MAX_BLOCK_SUMMARIES;
            self.block_summaries.drain(..excess);
        }
        self.finalized_chain.push(blk.clone());
        self.block_next_bundle_ids
            .insert(blk.height, self.next_bundle_id);
        if self.finalized_chain.len() > MAX_FULL_BLOCKS_IN_MEMORY {
            let excess = self.finalized_chain.len() - MAX_FULL_BLOCKS_IN_MEMORY;
            for old in self.finalized_chain.drain(..excess) {
                self.block_next_bundle_ids.remove(&old.height);
            }
        }
    }

    /// ACME `keyChange` (RFC 8555 §7.3.5) credential rotation with the SAME guardrails as the
    /// `RotateOrAddPasskey` transaction: existing credentials are never overwritten (a fresh
    /// `acme-rot-<n>` id is chosen; an already-bound identical key is reused), the ratchet and the
    /// credential cap hold, and the post-state must satisfy [`check_credential_invariants`].
    /// Applied atomically; returns the credential id now backing the ACME account key.
    pub(crate) fn rotate_credential_from_gateway(
        &mut self,
        account: AccountId,
        alg: CosePasskeyAlg,
        public_key_bytes: Vec<u8>,
        enable_pq_lock: bool,
        revoke_cred_id: Option<&str>,
    ) -> Result<String, String> {
        if account.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: cannot attach or rotate credentials on a system account"
                    .into(),
            );
        }
        let mut next = self
            .accounts
            .get(&account)
            .cloned()
            .ok_or("unknown on-chain account")?;
        let reused = next
            .credentials
            .values()
            .find(|c| c.alg == alg && c.public_key_bytes.as_slice() == public_key_bytes.as_slice())
            .map(|c| c.cred_id.clone());
        let cid = match reused {
            Some(cid) => {
                if (next.pq_lock || enable_pq_lock) && alg != CosePasskeyAlg::MlDsa65PostQuantum {
                    return Err("QUANTUM_RATCHET_REJECTED: pq_lock requires an ML-DSA-65 key".into());
                }
                if let Some(old) = revoke_cred_id {
                    if old != cid {
                        next.credentials.remove(old);
                    }
                }
                cid
            }
            None => {
                let mut n = next.key_epoch.checked_add(1).ok_or("key_epoch overflow")?;
                let mut cid = format!("acme-rot-{}", n);
                while next.credentials.contains_key(&cid) {
                    n = n.checked_add(1).ok_or("key_epoch overflow")?;
                    cid = format!("acme-rot-{}", n);
                }
                let cred = PasskeyCredential {
                    cred_id: cid.clone(),
                    alg,
                    public_key_bytes: ByteBuf::from(public_key_bytes),
                };
                // Remove `revoke_cred_id` on the staged copy BEFORE checking `MAX_PASSKEY_CREDENTIALS`
                // so a 1-for-1 key rotation still succeeds when the account already holds 16 keys.
                if let Some(old) = revoke_cred_id {
                    if old != cid {
                        next.credentials.remove(old);
                    }
                }
                validate_credential_addition(&next, &cred, enable_pq_lock)?;
                next.credentials.insert(cid.clone(), cred);
                cid
            }
        };
        if enable_pq_lock {
            next.pq_lock = true;
        }
        next.key_epoch = next.key_epoch.checked_add(1).ok_or("key_epoch overflow")?;
        check_credential_invariants(&next)?;
        self.accounts.insert(account, next);
        Ok(cid)
    }

    /// Valid, fresh, account-bound, unused `dACME` attestations for `(domain, spki_sha256, requester)`
    /// at `at_height`: returns `(validator_ids, consumed (digest, expires_at_height) pairs)`.
    fn collect_valid_dacme_attestations<U: MapRead<Hash256, u64>>(
        &self,
        used: &U,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
    ) -> (BTreeSet<NodeId>, Vec<(Hash256, u64)>) {
        if self.enforce_dacme_subset(attestations).is_err() {
            return (BTreeSet::new(), Vec::new());
        }
        self.collect_valid_dacme_attestations_preverified(
            used,
            domain,
            spki_sha256,
            requester,
            at_height,
            attestations,
            None,
            false,
        )
    }

    /// Rejects the entire transaction if ANY `dACME` attestation attributed to an active attestor
    /// in `self.dacme_attestor_pks` carries an invalid `ML-DSA-65` signature (`RFC-004` §3.3),
    /// eliminating silent skip divergence between live execution and witness-pruned replay.
    fn validate_dacme_witnesses(
        pks: &BTreeMap<NodeId, [u8; PK_BYTES]>,
        attestations: &[DAcmeReplicaAttestation],
    ) -> Result<(), String> {
        if attestations.windows(2).any(|pair| {
            (&pair[0].domain, pair[0].validator_id) >= (&pair[1].domain, pair[1].validator_id)
        }) {
            return Err(
                "DACME_NON_CANONICAL: expected strictly increasing (domain, validator_id)".into(),
            );
        }
        if attestations
            .iter()
            .any(|a| !pks.contains_key(&a.validator_id))
        {
            return Err("DACME_UNKNOWN_ATTESTOR".into());
        }
        Ok(())
    }

    fn dacme_subset_cap(n: usize) -> usize {
        13usize.max(bft_quorum(n).saturating_add(4))
    }

    /// Keep the checkpoint containing the oldest still-valid issuance height.
    /// Deletions are bounded by the previous window even after a large height jump.
    fn stage_dacme_checkpoints(
        &self,
        entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        new_height: u64,
        fast: Hash256,
        strong: Hash256,
    ) {
        use crate::pki_chain::DACME_ATTESTATION_MAX_TTL_BLOCKS as TTL;
        use crate::state_delta::{
            dacme_anchor_state_key, DacmeAnchor, DACME_CHECKPOINT_BLOCKS as STEP,
        };

        let oldest = new_height.saturating_sub(TTL) / STEP;
        let previous = self.height.saturating_sub(TTL) / STEP;
        for bucket in previous..oldest.min(self.height / STEP + 1) {
            entries.remove(&dacme_anchor_state_key(bucket * STEP));
        }
        if self.dacme_attestor_pks.is_empty() {
            return;
        }
        // Genesis and a newly configured pool can start without a checkpoint.
        // Persist the same parent inputs used by dacme_subset_at on that tip.
        let save_parent = self.height / STEP >= oldest
            && !entries.contains_key(&dacme_anchor_state_key(self.height));
        let mut write = |height, fast, strong| {
            let key = dacme_anchor_state_key(height);
            let anchor = DacmeAnchor {
                height,
                fast_beacon: ByteArray::new(fast),
                strong_beacon: ByteArray::new(strong),
                attestors: self.dacme_attestor_pks.keys().copied().collect(),
            };
            entries.insert(key, BeaconNamespaceEntry::DacmeCheckpoint { anchor });
        };
        if save_parent {
            write(self.height, self.fast_beacon, self.latest_strong_beacon);
        }
        if new_height / STEP != self.height / STEP {
            write(new_height, fast, strong);
        }
    }

    /// A challenge and its redemption use the same checkpoint and candidate IDs
    /// across roster expansion. Retired keys never count towards today's quorum.
    pub fn dacme_subset_at(&self, height: u64, domain: &str) -> Result<Vec<NodeId>, String> {
        use crate::pki_chain::DACME_ATTESTATION_MAX_TTL_BLOCKS;
        use crate::state_delta::dacme_anchor_state_key;
        if height > self.height || self.height - height > DACME_ATTESTATION_MAX_TTL_BLOCKS {
            return Err("DACME_SAMPLING_ANCHOR_UNAVAILABLE".into());
        }
        let n = self.dacme_attestor_pks.len();
        if n <= Self::dacme_subset_cap(n) {
            return Ok(self.dacme_attestor_pks.keys().copied().collect());
        }
        let current;
        let (at, fast, strong, ids) = match self.beacon_entries.get(&dacme_anchor_state_key(height))
        {
            Some(BeaconNamespaceEntry::DacmeCheckpoint { anchor }) if anchor.height <= height => (
                anchor.height,
                &*anchor.fast_beacon,
                &*anchor.strong_beacon,
                anchor.attestors.as_slice(),
            ),
            None if height == self.height => {
                current = self.dacme_attestor_pks.keys().copied().collect::<Vec<_>>();
                (
                    height,
                    &self.fast_beacon,
                    &self.latest_strong_beacon,
                    current.as_slice(),
                )
            }
            _ => return Err("DACME_SAMPLING_ANCHOR_UNAVAILABLE".into()),
        };
        let cap = Self::dacme_subset_cap(ids.len());
        let mut selected = if ids.len() <= cap {
            ids.to_vec()
        } else {
            select_dacme_attestor_subset(
                ids,
                cap,
                &self.chain_id,
                at,
                fast,
                strong,
                domain.to_ascii_lowercase().as_bytes(),
            )
        };
        selected.retain(|id| self.dacme_attestor_pks.contains_key(id));
        Ok(selected)
    }

    fn enforce_dacme_subset(&self, attestations: &[DAcmeReplicaAttestation]) -> Result<(), String> {
        if self.dacme_attestor_pks.len() <= Self::dacme_subset_cap(self.dacme_attestor_pks.len()) {
            return Ok(());
        }
        // issued_at_height is signed. Mixing samples for one name would let a caller
        // assemble a quorum from the union of many different draws.
        let mut draws = BTreeMap::new();
        for att in attestations {
            let name = att.domain.to_ascii_lowercase();
            if !draws.contains_key(&name) {
                let ids = self.dacme_subset_at(att.issued_at_height, &name)?;
                draws.insert(name.clone(), (att.issued_at_height, ids));
            }
            let (height, ids) = &draws[&name];
            if *height != att.issued_at_height || !ids.contains(&att.validator_id) {
                return Err("DACME_ATTESTOR_OUTSIDE_SUBSET".into());
            }
        }
        Ok(())
    }

    fn enforce_active_dacme_signatures_valid(
        &self,
        attestations: &[DAcmeReplicaAttestation],
        pv: Option<&PreverifiedStage1Input>,
        witness_free_replay: bool,
    ) -> Result<(), String> {
        self.enforce_dacme_subset(attestations)?;
        if witness_free_replay || attestations.is_empty() {
            return Ok(());
        }
        if let Some(p) = pv {
            if p.valid_dacme_digests.is_some() {
                if p.has_invalid_active_dacme_sig {
                    return Err(
                        "DACME_INVALID_SIGNATURE: forged or corrupted signature from active dACME attestor"
                            .into(),
                    );
                }
                return Ok(());
            }
        }
        for att in attestations {
            if let Some(pk) = self.dacme_attestor_pks.get(&att.validator_id) {
                if !att.verify(pk) {
                    return Err(format!(
                        "DACME_INVALID_SIGNATURE: invalid ML-DSA-65 signature from active dACME attestor {}",
                        att.validator_id
                    ));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_valid_dacme_attestations_preverified<U: MapRead<Hash256, u64>>(
        &self,
        used: &U,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
        preverified_digests: Option<&BTreeSet<Hash256>>,
        witness_free_replay: bool,
    ) -> (BTreeSet<NodeId>, Vec<(Hash256, u64)>) {
        let mut ids = BTreeSet::new();
        let mut consumed = Vec::new();
        for att in attestations {
            if att.domain.to_lowercase() != domain
                || !att.caa_authorized
                || !att.challenge_verified
                || *att.spki_sha256 != *spki_sha256
                || att.requester_account != Some(requester)
                || !att.is_fresh_at(at_height)
            {
                continue;
            }
            let d = att.digest();
            if used.map_contains_key(&d) {
                continue;
            }
            let sig_ok = if witness_free_replay {
                self.dacme_attestor_pks.contains_key(&att.validator_id)
            } else {
                match preverified_digests {
                    Some(verified) => verified.contains(&d),
                    None => self
                        .dacme_attestor_pks
                        .get(&att.validator_id)
                        .is_some_and(|pk| att.verify(pk)),
                }
            };
            if sig_ok && ids.insert(att.validator_id) {
                consumed.push((d, att.expires_at_height));
            }
        }
        (ids, consumed)
    }

    /// Validator IDs holding a valid, fresh, account-bound, unused, CAA-authorized,
    /// challenge-verified `dACME` attestation for `domain` bound to `(spki_sha256, requester)`.
    pub fn dacme_attestors_for(
        &self,
        domain: &str,
        spki_sha256: &Hash256,
        requester: AccountId,
        at_height: u64,
        attestations: &[DAcmeReplicaAttestation],
    ) -> BTreeSet<NodeId> {
        self.collect_valid_dacme_attestations(
            &self.used_dacme_attestations,
            domain,
            spki_sha256,
            requester,
            at_height,
            attestations,
        )
        .0
    }

    /// Distinct `dACME` attestors that must corroborate each DNS name before it counts as
    /// validated: the [`bft_quorum`] of [`Self::dacme_attestor_pks`] (`9` of the `13` devnet
    /// attestors). Deliberately independent of the ICA signing threshold.
    pub fn dacme_quorum(&self) -> usize {
        bft_quorum(self.dacme_attestor_pks.len())
    }

    /// Read-only affordability check for a gateway operation (`payer` prepaid `Gas`, or an EAB
    /// sponsor's `Gas` + on-demand `QTN -> Gas` burn capacity). Run it BEFORE asking replicas to do
    /// expensive work so unfunded callers can not consume threshold resources for free.
    pub fn preflight_gateway_fee(
        &self,
        payer_account: AccountId,
        sponsor: Option<(AccountId, String)>,
        gas_cost: u64,
    ) -> Result<(), String> {
        if gas_cost == 0 {
            return Ok(());
        }
        match sponsor {
            Some((sponsor_acct, sid)) => {
                if sponsor_acct.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: sponsor account cannot be a system pool".into(),
                    );
                }
                let sa = self
                    .accounts
                    .get(&sponsor_acct)
                    .ok_or("unknown EAB sponsor account")?;
                let shortfall = gas_cost.saturating_sub(sa.total_gas());
                if shortfall == 0 {
                    return Ok(());
                }
                let rate = self.next_block_gas_mint_rate_uqtn();
                let need = shortfall
                    .checked_mul(rate)
                    .ok_or("sponsor burn quote overflow")?;
                if sa.liquid_uqtn < need {
                    return Err(format!(
                        "INSUFFICIENT_SPONSOR_QTN: sponsor '{}' needs {} uQTN to mint {} Gas, has {}",
                        sid, need, shortfall, sa.liquid_uqtn
                    ));
                }
                Ok(())
            }
            None => {
                if payer_account.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: payer account cannot be a system pool".into(),
                    );
                }
                let pa = self
                    .accounts
                    .get(&payer_account)
                    .ok_or("unknown payer account (fund via burn-gas, faucet, or attach an EAB sponsor)")?;
                if pa.total_gas() < gas_cost {
                    return Err(format!(
                        "INSUFFICIENT_GAS: need {} Gas, have {} Gas",
                        gas_cost,
                        pa.total_gas()
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn p2p_threshold_sign(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.check_unjournaled_mutation_before_step();
        let _ = Self::provision_one_presig_bundle; // keep method surfaced cleanly without dead_code warnings
        let res = self.presig_coord().threshold_sign(preferred, msg);
        if !self
            .wal_unjournaled_mutation
            .load(std::sync::atomic::Ordering::SeqCst)
            && self.pending_system_ops.is_empty()
        {
            let has_base = self.wal_baseline_state_root.lock().unwrap().is_some();
            if has_base {
                let refreshed = self.v8_state_root();
                *self.wal_baseline_state_root.lock().unwrap() = Some(refreshed);
            }
        }
        res
    }

    /// Settles a unified gateway service call (`ACME`, `PQ-ICCSA`, `PQ-vetKD`) under the E-RoT
    /// pure-BME `Gas` model, then seals a finalized PoS-BFT block with a `43-of-64` PQ consensus signature.
    ///
    /// - When `sponsor` is `Some((sponsor_id_acct, label))`, deducts `gas_cost` from the sponsor's
    ///   prepaid `Gas` (`received_gas` first, then `minted_gas`), atomically burning
    ///   `shortfall * mint_rate_uqtn` `uQTN` on demand if needed (100% permanently burned).
    /// - When `sponsor` is `None`, strictly requires `payer_account.total_gas() >= gas_cost`
    ///   (except `gas_cost == 0` for protocol-subsidized emergency WebPKI revocation).
    ///
    /// `op.ops` (gateway [`SystemOp`]s: certificate records, identity bindings, account opening,
    /// faucet credits, ...) are applied first and sealed into the SAME block as the fee; if any
    /// operation or the fee fails, the ledger is rolled back and nothing is journaled.
    pub fn settle_gateway_operation(
        &mut self,
        proposer_account: AccountId,
        op: GatewayOperation,
    ) -> Result<(FinalizedPublicBlock, GatewayFeeReceipt), String> {
        let (sponsor_account, sponsor_id) = match op.sponsor {
            Some((a, id)) => (Some(a), Some(id)),
            None => (None, None),
        };
        let fee = GatewayFeeRecord {
            payer_account: op.payer_account,
            sponsor_account,
            sponsor_id,
            gas_cost: op.gas_cost,
            note: op.note,
        };
        if op.ops.is_empty() {
            return self.execute_fee_block(proposer_account, fee, op.at_height, None);
        }
        // Cheap pre-checks before touching the ledger.
        self.check_next_block_slot(op.at_height)?;
        let undo = LedgerUndo::capture(self, &op.ops);
        let mut res = Ok(());
        for sys_op in op.ops {
            res = self.apply_system_op(sys_op);
            if res.is_err() {
                break;
            }
        }
        let out = res.and_then(|_| self.execute_fee_block(proposer_account, fee, op.at_height, None));
        if out.is_err() {
            undo.restore(self);
        }
        out
    }

    /// Applies a batch of gateway system operations atomically (rolling back ALL mutations and
    /// journal entries on any error) WITHOUT sealing a dedicated block. Used by zero-Gas account
    /// operations during same-slot bursts so unauthenticated traffic cannot advance `height` into
    /// `BLOCK_RATE_LIMITED`; the journaled operations are sealed verbatim into the next block.
    pub fn apply_system_ops_atomic(&mut self, ops: Vec<SystemOp>) -> Result<(), String> {
        if ops.is_empty() {
            return Ok(());
        }
        let undo = LedgerUndo::capture(self, &ops);
        for sys_op in ops {
            if let Err(e) = self.apply_system_op(sys_op) {
                undo.restore(self);
                return Err(e);
            }
        }
        Ok(())
    }

    /// Returns `true` when sealing a block now does not run ahead of the current wall-clock slot
    /// (always `true` in manual-clock mode; in wall-clock mode, `slot(now) > self.height`).
    pub fn can_seal_without_run_ahead(&self) -> bool {
        match self.clock.slot_at(unix_now_ms()) {
            None => true,
            Some(slot) => slot > self.height,
        }
    }

    /// Settles a gateway fee in its own block (live: `replay = None`; replay: inputs from the
    /// recorded block).
    fn execute_fee_block(
        &mut self,
        proposer_account: AccountId,
        fee: GatewayFeeRecord,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<(FinalizedPublicBlock, GatewayFeeReceipt), String> {
        let (inputs, receipt) =
            self.stage_fee_block(proposer_account, fee, at_height, replay, None)?;
        let blk = self.seal_block(inputs, replay)?;
        Ok((blk, receipt))
    }

    /// Shared by live standalone fee settlement and canonical replay. Replay
    /// needs the write set before sealing, including pool credits and expiry.
    fn stage_fee_block(
        &mut self,
        proposer_account: AccountId,
        fee: GatewayFeeRecord,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
        mut dirty: Option<&mut DirtyStateTracker>,
    ) -> Result<(BlockSealInputs, GatewayFeeReceipt), String> {
        if replay.is_none() {
            self.check_unjournaled_mutation_before_step();
        }
        let payer_account = fee.payer_account;
        let sponsor = fee.sponsor();
        let gas_cost = fee.gas_cost;
        let (new_height, timestamp_unix_ms, mut block_entropy) =
            self.next_block_slot(at_height, replay)?;
        let (effective_slot, emission_slots) = if self.genesis_unix_ms > 0 {
            let prev_ts = if self.last_block_timestamp_ms == 0 {
                self.genesis_unix_ms
            } else {
                self.last_block_timestamp_ms
            };
            (
                wall_slot(self.genesis_unix_ms, timestamp_unix_ms),
                wall_slot_emission_slots(self.genesis_unix_ms, prev_ts, timestamp_unix_ms),
            )
        } else {
            (new_height, emission_slots(self.height, new_height))
        };
        if gas_cost > MAX_BLOCK_GAS {
            return Err(format!(
                "BLOCK_GAS_LIMIT_EXCEEDED: operation costs {} Gas > block cap {} Gas",
                gas_cost, MAX_BLOCK_GAS
            ));
        }
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        let mut staged_accounts = OverlayMap::new(&self.accounts);
        let mut staged_gas_rate = self.gas_rate.clone();
        let mut staged_ema = self.emission_ema.clone();
        let mut staged_rewards = RewardLedgerOverlay::new(&self.staking_rewards);
        let mut staged_total_gas_supply = self.total_gas_supply;
        let vote_median = self.current_reserve_vote_median_uqtn();
        staged_gas_rate.advance_to_slot_at_height_with_reserve(
            effective_slot,
            new_height,
            staged_total_gas_supply,
            vote_median,
        );
        let active_rate = staged_gas_rate.mint_rate_uqtn;
        let active_reserve = staged_gas_rate.reserve_rate_uqtn;

        let (gas_minted, gas_mint_burned_uqtn, sponsored, sponsor_id, billed_acct) =
            if let Some((sponsor_acct_id, sid)) = sponsor {
                if sponsor_acct_id.is_system_reserved() {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: sponsor account cannot be a system pool".into(),
                    );
                }
                let sa = staged_accounts
                    .get_mut(&sponsor_acct_id)
                    .ok_or("unknown EAB sponsor account")?;
                let shortfall = gas_cost.saturating_sub(sa.total_gas());
                let burn_uqtn = if shortfall > 0 {
                    let new_win_minted = staged_gas_rate
                        .window_gas_minted
                        .checked_add(shortfall)
                        .ok_or("window gas mint overflow")?;
                    if new_win_minted > staged_gas_rate.max_mint_per_window() {
                        return Err(format!(
                            "GAS_WINDOW_MINT_CAP_EXCEEDED: sponsor '{}' needs {} Gas, remaining window capacity {} Gas",
                            sid,
                            shortfall,
                            staged_gas_rate.remaining_mint_capacity()
                        ));
                    }
                    let q = staged_gas_rate.quote_burn_uqtn(shortfall)?;
                    if sa.liquid_uqtn < q {
                        return Err(format!(
                            "INSUFFICIENT_SPONSOR_QTN: sponsor '{}' needs {} uQTN to mint {} Gas (rate {} uQTN/Gas), has {}",
                            sid, q, shortfall, active_rate, sa.liquid_uqtn
                        ));
                    }
                    sa.liquid_uqtn -= q;
                    let new_minted = sa
                        .minted_gas
                        .checked_add(shortfall)
                        .ok_or("sponsor minted_gas overflow")?;
                    new_minted
                        .checked_add(sa.received_gas)
                        .ok_or("sponsor total gas overflow")?;
                    sa.minted_gas = new_minted;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_add(shortfall)
                        .ok_or("total gas supply overflow")?;
                    staged_gas_rate.window_gas_minted = new_win_minted;
                    q
                } else {
                    0
                };
                if gas_cost > 0 {
                    sa.consume_gas(gas_cost)?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_sub(gas_cost)
                        .ok_or("total gas supply underflow")?;
                    staged_gas_rate.window_gas_consumed = staged_gas_rate
                        .window_gas_consumed
                        .checked_add(gas_cost)
                        .ok_or("window gas consumed overflow")?;
                }
                (shortfall, burn_uqtn, true, Some(sid), sponsor_acct_id)
            } else {
                if payer_account.is_system_reserved() && gas_cost > 0 {
                    return Err(
                        "ACCOUNT_ID_SYSTEM_RESERVED: payer account cannot be a system pool".into(),
                    );
                }
                let pa = staged_accounts
                    .get_mut(&payer_account)
                    .ok_or("unknown payer account (fund via faucet, burn QTN for Gas, or attach EAB sponsor)")?;
                if gas_cost > 0 {
                    if pa.total_gas() < gas_cost {
                        return Err(format!(
                            "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn QTN via BurnQtnForGas first; current rate {} uQTN/Gas)",
                            gas_cost, pa.total_gas(), active_rate
                        ));
                    }
                    pa.consume_gas(gas_cost)?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_sub(gas_cost)
                        .ok_or("total gas supply underflow")?;
                    staged_gas_rate.window_gas_consumed = staged_gas_rate
                        .window_gas_consumed
                        .checked_add(gas_cost)
                        .ok_or("window gas consumed overflow")?;
                }
                (0, 0, false, None, payer_account)
            };

        // E-RoT five-pool PoS split (35 / 40 / 15 / 7 / 3) + 30d EMA burn recycling + 5% insurance
        // cap auto-burn + staking reward distribution.
        check_refund_headroom(
            &self.pending_syscalls,
            staged_total_gas_supply,
            |id| staged_accounts.get(&id).map(|a| a.total_gas()),
            None,
        )?;
        let settlement = self.settle_five_pools_on(
            &mut staged_accounts,
            &mut staged_ema,
            &mut staged_rewards,
            dirty.as_deref_mut().map(|d| &mut d.staking_rewards),
            effective_slot,
            emission_slots,
            gas_mint_burned_uqtn,
            0,
        )?;
        let new_cum_gas_minted = self
            .cumulative_gas_minted
            .checked_add(gas_minted)
            .ok_or("cumulative gas minted overflow")?;
        let new_cum_gas_consumed = self
            .cumulative_gas_consumed
            .checked_add(gas_cost)
            .ok_or("cumulative gas consumed overflow")?;

        let (randao_reveal, next_randao_commit, next_fast_beacon) =
            self.verify_or_derive_randao_on_staged(
                &mut staged_accounts,
                None,
                proposer_account,
                new_height,
                &mut block_entropy,
                self.latest_strong_beacon,
                replay.and_then(|b| {
                    let r = *b.pos_seal.randao_reveal;
                    let c = *b.pos_seal.next_randao_commit;
                    (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
                }),
                replay.is_some(),
                false,
                false,
            )?;

        // `R2-TB-05`, `R2-TB-06`, `B09`: Bind any pending `AnchorTimestampDigest` and
        // `ArchivePublicTimelockKey` system ops to the executing block's exact `(new_height, timestamp_unix_ms)`
        // and `next_fast_beacon` (live stamps them; replay strictly verifies equality!).
        let mut staged_beacon_entries = OverlayMap::new(&self.beacon_entries);
        Self::reconcile_block_time_system_ops(
            &mut self.pending_system_ops,
            &mut staged_beacon_entries,
            None,
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            self.latest_strong_beacon,
            replay.is_some(),
        )?;

        self.stage_dacme_checkpoints(
            &mut staged_beacon_entries,
            new_height,
            next_fast_beacon,
            self.latest_strong_beacon,
        );
        let accounts_delta = staged_accounts.detach();
        let rewards_delta = staged_rewards.detach();
        let beacon_entries_delta = staged_beacon_entries.detach();
        if let Some(d) = dirty.as_deref_mut() {
            d.accounts
                .extend(accounts_delta.changes().map(|(id, _)| *id));
            d.beacon_entries
                .extend(beacon_entries_delta.changes().map(|(k, _)| *k));
        }
        self.accounts.apply(accounts_delta);
        beacon_entries_delta.apply(&mut self.beacon_entries);
        self.gas_rate = staged_gas_rate;
        self.emission_ema = staged_ema;
        self.total_gas_supply = staged_total_gas_supply;
        self.cumulative_gas_minted = new_cum_gas_minted;
        self.cumulative_gas_consumed = new_cum_gas_consumed;
        self.total_liquid_and_locked_supply_uqtn = settlement.new_total_supply;
        self.cumulative_burned_uqtn = settlement.new_cum_burned;
        self.fast_beacon = next_fast_beacon;
        rewards_delta.apply(&mut self.staking_rewards);
        self.used_dacme_attestations.retain(|key, exp| {
            if *exp >= new_height {
                return true;
            }
            if let Some(d) = dirty.as_deref_mut() {
                d.dacme_attestations.insert(*key);
            }
            false
        });

        let economic_epoch = effective_slot / EPOCH_BLOCKS;
        let note = fee.note.clone();
        let inputs = BlockSealInputs {
            canonical_header_digest: None,
            proposer_account,
            new_height,
            economic_epoch,
            timestamp_unix_ms,
            prev_block_hash,
            txs: Vec::new(),
            gateway_fee: Some(fee),
            block_entropy,
            delivered_receipts: Vec::new(),
            gas_minted,
            gas_consumed: gas_cost,
            gas_refunded: 0,
            gas_mint_burned_uqtn,
            gas_mint_rate_uqtn: active_rate,
            reserve_rate_uqtn: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        };
        let receipt = GatewayFeeReceipt {
            payer_account: billed_acct,
            sponsored,
            sponsor_id,
            gas_consumed: gas_cost,
            gas_minted,
            gas_mint_rate_uqtn: active_rate,
            total_burned_uqtn: gas_mint_burned_uqtn,
            block_height: new_height,
        };
        Ok((inputs, receipt))
    }

    /// Fallible canonical ledger snapshot export propagating `MtcDualTrackTiledStore` errors (`MT-01`).
    pub fn try_export_ledger_snapshot(&self) -> Result<ChainLedgerSnapshot, String> {
        let smt_snapshot = self.cert_registry.try_to_snapshot()?;
        Ok(ChainLedgerSnapshot {
            chain_id: self.chain_id.clone(),
            height: self.height,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            accounts: self.accounts.values().cloned().collect(),
            delegations: self
                .delegations
                .iter()
                .map(|((d, v), amt)| (*d, *v, *amt))
                .collect(),
            cert_owners: self
                .cert_owners
                .iter()
                .map(|(s, o)| (ByteBuf::from(s.clone()), *o))
                .collect(),
            smt_snapshot,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            next_bundle_id: self.next_bundle_id,
            last_block_header_hash: ByteArray::new(self.last_block_header_hash),
            block_summaries: self.block_summaries.clone(),
            completed_receipts: self
                .completed_receipts
                .iter()
                .map(|(id, r)| (*id, r.clone()))
                .collect(),
            pending_syscalls: self.pending_syscalls.clone(),
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            gas_rate: self.gas_rate.clone(),
            emission_ema: self.emission_ema.clone(),
            reserve_rate_votes: self
                .reserve_rate_votes
                .iter()
                .map(|(a, r)| (*a, *r))
                .collect(),
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            identity_registry: self
                .identity_registry
                .iter()
                .map(|(u, r)| (u.clone(), r.clone()))
                .collect(),
            clock_genesis_unix_ms: self.clock.genesis_unix_ms(),
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            staking_rewards: self.staking_rewards.clone(),
            pending_system_ops: self.pending_system_ops.clone(),
            used_dacme_attestations: self
                .used_dacme_attestations
                .iter()
                .map(|(d, exp)| (ByteArray::new(*d), *exp))
                .collect(),
            l2_signers: self
                .l2_signers
                .iter()
                .map(|(a, r)| (*a, r.clone()))
                .collect(),
            threshold_history: self.threshold_history.clone(),
            committee_epochs: self
                .committee_epochs
                .iter()
                .map(|(s, c)| (*s, c.clone()))
                .collect(),
            processed_fraud_proofs: self.processed_fraud_proofs.iter().copied().collect(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: ByteArray::new(self.fast_beacon),
            latest_strong_beacon: ByteArray::new(self.latest_strong_beacon),
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_buffer: self.beacon_buffer.values().cloned().collect(),
            beacon_entries: self.beacon_entries.values().cloned().collect(),
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
            header_log_peaks: if self.header_log_frontier.tree_size == 0 {
                Vec::new()
            } else {
                self.header_log_frontier.peaks.to_vec()
            },
            header_log_tree_size: self.header_log_frontier.tree_size,
        })
    }

    /// Exports a canonical CBOR-serializable snapshot of all persistent ledger state.
    pub fn export_ledger_snapshot(&self) -> ChainLedgerSnapshot {
        self.try_export_ledger_snapshot()
            .expect("QuantumTrustChain::try_export_ledger_snapshot failed")
    }

    /// Proposal and replay must share the same rollback boundary. Threshold
    /// commands and orders only append to the journal before stage 1.
    fn with_simplex_ops<T>(
        &mut self,
        ops: Vec<SystemOp>,
        dirty: &mut DirtyStateTracker,
        witness_free_replay: bool,
        execute: impl FnOnce(&mut Self, &mut DirtyStateTracker) -> Result<T, String>,
    ) -> Result<T, String> {
        if self.threshold_accounting.signed_genesis
            && self.pending_system_ops.iter().chain(&ops).any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. }
                        | SystemOp::EnqueueGatewayOrder { .. }
                        | SystemOp::SubmitBeaconSeed { .. }
                )
            })
        {
            return Err("privileged operation forbidden with signed genesis".into());
        }
        let len = self.pending_system_ops.len();
        let undo = ops
            .iter()
            .any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. } | SystemOp::EnqueueGatewayOrder { .. }
                )
            })
            .then(|| LedgerUndo::capture(self, &ops));
        let result = ops
            .into_iter()
            .try_for_each(|op| self.apply_system_op_tracked(op, Some(dirty), witness_free_replay))
            .and_then(|_| execute(self, dirty));
        if result.is_err() {
            if let Some(undo) = undo {
                undo.restore(self);
            } else {
                self.pending_system_ops.truncate(len);
            }
        }
        result
    }

    /// Restores ledger state from a persisted `ChainLedgerSnapshot` and verifies SMT-CT & Gas invariants.
    pub fn restore_ledger_snapshot(&mut self, snap: ChainLedgerSnapshot) -> Result<(), String> {
        self.restore_ledger_snapshot_inner(snap, None)
    }

    /// Restores ledger state from a persisted `ChainLedgerSnapshot`, attaching the on-disk
    /// `MtcDualTrackTiledStore` directory in `O(log N + Δ_wal)` when `mtc_dir` is provided (`MT-02`).
    pub fn restore_ledger_snapshot_with_mtc_dir(
        &mut self,
        mut snap: ChainLedgerSnapshot,
        mtc_dir: Option<std::path::PathBuf>,
    ) -> Result<(), String> {
        let smt_snap =
            core::mem::replace(&mut snap.smt_snapshot, CertRegistryLedger::new().to_snapshot());
        let smt = CertRegistryLedger::from_snapshot_with_mtc_dir(smt_snap, mtc_dir)?;
        self.restore_ledger_snapshot_inner(snap, Some(smt))
    }

    fn restore_ledger_snapshot_inner(
        &mut self,
        snap: ChainLedgerSnapshot,
        prebuilt_smt: Option<CertRegistryLedger>,
    ) -> Result<(), String> {
        snap.threshold_accounting
            .validate(self.vetkd_mpk.master_key_id()?)?;
        snap.threshold_accounting
            .verify_vetkd_queue(snap.height, &snap.pending_syscalls)?;
        let mut testing = BTreeSet::new();
        let committees: BTreeMap<_, _> =
            snap.committee_epochs.iter().map(|(k, v)| (*k, v)).collect();
        let regs: BTreeMap<_, _> = snap.l2_signers.iter().cloned().collect();
        if snap.threshold_accounting.signed_genesis {
            for (&slot, status) in &snap.threshold_accounting.ceremonies {
                let state = committees.get(&slot).ok_or("missing tested committee")?;
                if state.key_slot != slot || state.epoch != status.active_epoch.max(1) {
                    return Err("invalid active committee epoch".into());
                }
            }
        }
        if committees.len() != snap.committee_epochs.len()
            || regs.len() != snap.l2_signers.len()
            || snap.threshold_history.has_expired(snap.height)
        {
            return Err("duplicate committee, registration or expired history".into());
        }
        let balances: BTreeMap<_, _> = snap.accounts.iter().map(|a| (a.account_id, a)).collect();
        check_refund_headroom(
            &snap.pending_syscalls,
            snap.total_gas_supply,
            |id| balances.get(&id).map(|a| a.total_gas()),
            None,
        )?;
        for (&slot, state) in &committees {
            if !state.transport_keys.is_empty()
                && !state.transport_keys.keys().eq(state.members.keys())
            {
                return Err("incomplete epoch transport map".into());
            }
            for ek in state.transport_keys.values() {
                validate_ml_kem_768_ek(ek)?;
            }
            if slot == ThresholdKeySlot::VetKd
                && (snap.threshold_accounting.signed_genesis
                    || !state.pairwise_seed_commitments.is_empty()
                    || !state.pair_versions.is_empty())
            {
                crate::threshold::pair_version_root(state)?;
            }
            if let Some(session) = &state.pending_reshare {
                if session.rotation_id.is_none()
                    || session.target_epoch
                        != state
                            .epoch
                            .checked_add(1)
                            .ok_or("rotation epoch overflow")?
                    || u64::from(session.attempt)
                        != snap
                            .threshold_accounting
                            .rotation_seq
                            .get(&slot)
                            .copied()
                            .unwrap_or_default()
                    || (!session.transport_keys.is_empty()
                        && !session
                            .transport_keys
                            .keys()
                            .eq(session.target_members.keys()))
                {
                    return Err("bad rotation snapshot".into());
                }
                for ek in session.transport_keys.values() {
                    validate_ml_kem_768_ek(ek)?;
                }
                if snap.threshold_accounting.signed_genesis && slot == ThresholdKeySlot::VetKd {
                    let mut projected = (*state).clone();
                    projected.pairwise_seed_commitments = session.target_pairs.clone();
                    projected.pair_versions = session.target_pair_versions.clone();
                    crate::threshold::pair_version_root(&projected)?;
                }
            }
        }
        let mut pending_ids = BTreeSet::new();
        let mut deriving = BTreeSet::new();
        let mut beacon_pending = false;
        for call in &snap.pending_syscalls {
            if !pending_ids.insert(call.call_id())
                || snap
                    .completed_receipts
                    .iter()
                    .any(|(id, _)| *id == call.call_id())
            {
                return Err("duplicate or completed pending order".into());
            }
            if let Some(e) = call.execution() {
                call.validate_pending(
                    &snap.chain_id,
                    &snap.threshold_accounting,
                    &self.ica_transcript.pk_bytes,
                )?;
                if e.beacon_round.is_some()
                    && core::mem::replace(&mut beacon_pending, true)
                {
                    return Err("duplicate pending StrongBeacon order".into());
                }
                if let Some(test) = &e.self_test {
                    if !testing.insert(test.slot) {
                        return Err("duplicate self-test".into());
                    }
                    let current = committees
                        .get(&test.slot)
                        .ok_or("missing self-test committee")?;
                    test.resolve(
                        &snap.chain_id,
                        &snap.threshold_accounting,
                        current,
                        &regs,
                        snap.height,
                    )?;
                } else {
                    snap.threshold_accounting.require_active(
                        committees.get(&e.context.key_slot).copied(),
                        e.context.key_slot,
                    )?;
                }
                if e.context.key_slot == ThresholdKeySlot::VetKd
                    && e.self_test.is_none()
                    && e.beacon_round.is_none()
                    && !deriving.insert(call.caller_account())
                {
                    return Err("duplicate pending derivation".into());
                }
                call.refundable_gas()?;
                if let Some(d) = &e.derivation {
                    let (_, state) = snap
                        .committee_epochs
                        .iter()
                        .find(|(s, _)| *s == ThresholdKeySlot::VetKd)
                        .ok_or("missing derivation committee")?;
                    let target = e
                        .self_test
                        .as_ref()
                        .map(|test| crate::threshold::candidate(state, test.rotation, snap.height))
                        .transpose()?;
                    let state = target.as_ref().unwrap_or(state);
                    if state.epoch != d.attempt.exec_epoch
                        || d.pair_version_root != crate::threshold::pair_version_root(state)?
                    {
                        return Err("stale derivation pair versions".into());
                    }
                }
                if call.call_id() >= snap.next_call_id || e.context.expires_at_height <= snap.height
                {
                    return Err("invalid pending order height or id".into());
                }
            }
        }
        if snap.threshold_accounting.signed_genesis
            && snap
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_none())
        {
            return Err("missing authorization in signed-genesis snapshot".into());
        }
        if snap.gas_rate.target_gas_per_window == 0 {
            return Err("corrupt snapshot: gas_rate.target_gas_per_window must be > 0".into());
        }
        if snap.gas_rate.reserve_rate_uqtn < MIN_GAS_MINT_RATE_UQTN
            || snap.gas_rate.reserve_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
        {
            return Err("corrupt snapshot: gas_rate.reserve_rate_uqtn out of bounds".into());
        }
        if snap.gas_rate.mint_rate_uqtn < snap.gas_rate.reserve_rate_uqtn
            || snap.gas_rate.mint_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
        {
            return Err("corrupt snapshot: gas_rate.mint_rate_uqtn out of bounds".into());
        }
        for (_, r) in &snap.reserve_rate_votes {
            if *r < MIN_GAS_MINT_RATE_UQTN || *r > MAX_GAS_MINT_RATE_UQTN {
                return Err("corrupt snapshot: reserve_rate_vote out of bounds".into());
            }
        }
        let mut seen_accounts = BTreeSet::new();
        for a in &snap.accounts {
            if !seen_accounts.insert(a.account_id) {
                return Err(format!(
                    "corrupt snapshot: duplicate AccountId {}",
                    a.account_id
                ));
            }
            if a.credentials.iter().any(|(cid, cred)| cid != &cred.cred_id) {
                return Err(format!(
                    "corrupt snapshot: account {} has mismatched credential map key / cred_id",
                    a.account_id
                ));
            }
        }
        for pool_id in [
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        ] {
            if !seen_accounts.contains(&pool_id) {
                return Err(format!(
                    "corrupt snapshot: missing required system pool account {}",
                    pool_id
                ));
            }
        }
        let summed_gas = snap
            .accounts
            .iter()
            .try_fold(0u64, |acc, a| {
                a.minted_gas
                    .checked_add(a.received_gas)
                    .and_then(|t| acc.checked_add(t))
            })
            .ok_or("corrupt snapshot: gas balance sum overflow")?;
        if summed_gas != snap.total_gas_supply {
            return Err(format!(
                "corrupt snapshot: sum(minted_gas + received_gas)={} != total_gas_supply={}",
                summed_gas, snap.total_gas_supply
            ));
        }
        // System-reserved pool accounts hold no credentials by design.
        for a in snap.accounts.iter().filter(|a| !a.account_id.is_system_reserved()) {
            check_credential_invariants(a)
                .map_err(|e| format!("corrupt snapshot: account {}: {}", a.account_id, e))?;
        }
        // Reward pools must hold exactly the pending rewards plus the undistributed carry
        // (validated BEFORE any field is overwritten, so a corrupt snapshot leaves `self` intact).
        let (pending_v, pending_s) = snap
            .staking_rewards
            .checked_pending_totals()
            .ok_or("corrupt snapshot: pending staking reward sum overflow")?;
        let pool_balance = |id: AccountId| {
            snap.accounts
                .iter()
                .find(|a| a.account_id == id)
                .map(|a| a.liquid_uqtn)
                .unwrap_or(0)
        };
        if pending_v.checked_add(snap.staking_rewards.validator_carry_uqtn)
            != Some(pool_balance(self.validator_pool_account))
            || pending_s.checked_add(snap.staking_rewards.signer_carry_uqtn)
                != Some(pool_balance(self.signer_pool_account))
        {
            return Err("corrupt snapshot: reward pools do not equal pending rewards + carry".into());
        }
        let smt = match prebuilt_smt {
            Some(tree) => tree,
            None => CertRegistryLedger::from_snapshot(snap.smt_snapshot)?,
        };
        for (uri, reg) in &snap.identity_registry {
            if !smt.records.contains_key(&*reg.record_key) {
                return Err(format!(
                    "corrupt snapshot: identity '{}' points at a missing SMT-CT record",
                    uri
                ));
            }
        }
        for (acct, reg) in &snap.l2_signers {
            if *acct != reg.account || acct.is_system_reserved() {
                return Err("corrupt snapshot: invalid L2SignerRegistration account".into());
            }
            ml_dsa_65::PublicKey::try_from_bytes(*reg.auth_pk)
                .map_err(|_| "corrupt snapshot: invalid L2 signer ML-DSA-65 auth_pk")?;
            validate_ml_kem_768_ek(&reg.kem_ek)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
            validate_endpoint_hint(&reg.endpoint_hint)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
        }
        for (slot, state) in &snap.committee_epochs {
            if *slot != state.key_slot || state.epoch == 0 {
                return Err("corrupt snapshot: invalid CommitteeEpochState slot/epoch".into());
            }
            validate_committee_membership_for_slot(state.key_slot, &state.members, state.threshold)
                .map_err(|e| format!("corrupt snapshot: {}", e))?;
        }
        self.chain_id = snap.chain_id;
        self.height = snap.height;
        self.total_liquid_and_locked_supply_uqtn = snap.total_liquid_and_locked_supply_uqtn;
        self.cumulative_burned_uqtn = snap.cumulative_burned_uqtn;
        self.cumulative_slashed_uqtn = snap.cumulative_slashed_uqtn;
        self.total_gas_supply = snap.total_gas_supply;
        self.cumulative_gas_minted = snap.cumulative_gas_minted;
        self.cumulative_gas_consumed = snap.cumulative_gas_consumed;
        self.cumulative_gas_refunded = snap.cumulative_gas_refunded;
        self.gas_rate = snap.gas_rate;
        self.emission_ema = snap.emission_ema;
        self.reserve_rate_votes = snap.reserve_rate_votes.into_iter().collect();
        self.accounts = snap
            .accounts
            .into_iter()
            .map(|a| (a.account_id, a))
            .collect();
        self.delegations = snap
            .delegations
            .into_iter()
            .map(|(d, v, amt)| ((d, v), amt))
            .collect();
        self.cert_owners = snap
            .cert_owners
            .into_iter()
            .map(|(s, o)| (s.into_vec(), o))
            .collect();
        self.identity_registry = snap.identity_registry.into_iter().collect();
        self.used_dacme_attestations = snap
            .used_dacme_attestations
            .into_iter()
            .map(|(d, exp)| (d.into_array(), exp))
            .collect();
        self.l2_signers = snap.l2_signers.into_iter().collect();
        self.committee_epochs = snap.committee_epochs.into_iter().collect();
        self.processed_fraud_proofs = snap.processed_fraud_proofs.into_iter().collect();
        self.clock = ChainClock::from_genesis_ms(snap.clock_genesis_unix_ms);
        self.last_block_timestamp_ms = snap.last_block_timestamp_ms;
        self.staking_rewards = snap.staking_rewards;
        self.pending_system_ops = snap.pending_system_ops;
        self.cert_registry = smt;
        self.threshold_history = snap.threshold_history;
        self.threshold_accounting = snap.threshold_accounting;
        self.next_call_id = snap.next_call_id;
        self.next_bundle_id = self.next_bundle_id.max(snap.next_bundle_id);
        self.last_block_header_hash = snap.last_block_header_hash.into_array();
        // Drop any stale in-memory full blocks so subsequent `prev_block_hash` links cleanly to
        // `self.last_block_header_hash` rather than an unrelated pre-restore chain head.
        self.finalized_chain.clear();
        self.block_summaries = snap.block_summaries;
        self.completed_receipts = snap.completed_receipts.into_iter().collect();
        self.pending_syscalls = snap.pending_syscalls;
        if snap.genesis_unix_ms != 0 {
            self.genesis_unix_ms = snap.genesis_unix_ms;
        }
        self.fast_beacon = snap.fast_beacon.into_array();
        self.latest_strong_beacon = snap.latest_strong_beacon.into_array();
        self.latest_strong_beacon_round = snap.latest_strong_beacon_round;
        if snap.beacon_window_blocks != 0 {
            self.beacon_window_blocks = snap.beacon_window_blocks;
        }
        for seed in &snap.beacon_buffer {
            if seed.ciphertext.as_ref().is_some_and(|ct| {
                ct.is_pruned_seed() || ct.beacon_digest() != seed.ciphertext_digest
            }) {
                return Err("BEACON_SEED_WITNESS_MISMATCH".into());
            }
        }
        self.beacon_buffer = snap
            .beacon_buffer
            .into_iter()
            .map(|r| ((r.round, r.contributor), r))
            .collect();
        self.beacon_entries = snap
            .beacon_entries
            .into_iter()
            .map(|e| (e.state_key(), e))
            .collect();
        self.beacon_l1_validators = snap.beacon_l1_validators.into_iter().collect();
        if snap.beacon_window_slots != 0 {
            self.beacon_window_slots = snap.beacon_window_slots;
        }
        self.active_beacon_round_start_height = snap.active_beacon_round_start_height;
        self.active_beacon_round_start_slot = snap.active_beacon_round_start_slot;
        self.header_log_frontier = if snap.header_log_peaks.len() == 48 {
            let mut peaks = [ByteArray::new([0u8; 32]); 48];
            for (i, p) in snap.header_log_peaks.into_iter().enumerate() {
                peaks[i] = p;
            }
            let tree_size = if snap.header_log_tree_size > 0 {
                snap.header_log_tree_size
            } else {
                self.height
            };
            MtcSingleLogFrontier {
                log_number: 1,
                tree_size,
                peaks,
            }
        } else {
            MtcSingleLogFrontier::new(1)
        };
        Ok(())
    }

    /// Slashes a misbehaving validator/signer account (50% burned, 50% to the PKI Insurance Pool)
    /// and journals [`SystemOp::SlashValidator`] so the next block seals and replays it.
    /// Draws from `locked_bond_uqtn` first and spills into `unbonding_uqtn` so pending unbonds
    /// cannot evade slashing.
    pub fn slash_validator(
        &mut self,
        validator_account: AccountId,
        slash_uqtn: u64,
    ) -> Result<(u64, u64), String> {
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        self.apply_system_op(SystemOp::SlashValidator {
            account: validator_account,
            slash_uqtn,
        })?;
        Ok((burned, to_insurance))
    }

    pub(crate) fn slash_validator_inner(
        &mut self,
        validator_account: AccountId,
        slash_uqtn: u64,
    ) -> Result<(u64, u64), String> {
        if validator_account.is_system_reserved() {
            return Err("ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into());
        }
        // Compute every new value with checked arithmetic first, then apply atomically.
        let acct = self
            .accounts
            .get(&validator_account)
            .ok_or("unknown validator account")?;
        let slashable = acct
            .locked_bond_uqtn
            .checked_add(acct.unbonding_uqtn)
            .ok_or("slashable stake overflow")?;
        if slash_uqtn > slashable {
            return Err("slash amount exceeds validator bonded and unbonding stake".into());
        }
        let from_bond = acct.locked_bond_uqtn.min(slash_uqtn);
        let from_unbonding = slash_uqtn - from_bond;
        let new_bond = acct.locked_bond_uqtn - from_bond;
        let new_unbonding = acct.unbonding_uqtn - from_unbonding;
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        let new_insurance = self
            .accounts
            .get(&self.insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_supply = self
            .total_liquid_and_locked_supply_uqtn
            .checked_sub(burned)
            .ok_or("total supply underflow")?;
        let new_cum_burned = self
            .cumulative_burned_uqtn
            .checked_add(burned)
            .ok_or("cumulative burn overflow")?;
        let new_cum_slashed = self
            .cumulative_slashed_uqtn
            .checked_add(slash_uqtn)
            .ok_or("cumulative slash overflow")?;
        if let Some(mut a) = self.accounts.get_mut(&validator_account) {
            a.locked_bond_uqtn = new_bond;
            a.unbonding_uqtn = new_unbonding;
        }
        if let Some(mut a) = self.accounts.get_mut(&self.insurance_pool_account) {
            a.liquid_uqtn = new_insurance;
        }
        self.total_liquid_and_locked_supply_uqtn = new_supply;
        self.cumulative_burned_uqtn = new_cum_burned;
        self.cumulative_slashed_uqtn = new_cum_slashed;
        Ok((burned, to_insurance))
    }

    /// Total actively staked `QTN` (self-bonded + delegated) securing the PoS-BFT network.
    pub fn total_active_stake_uqtn(&self) -> u64 {
        self.accounts.stakers().fold(0u64, |acc, a| {
            acc.saturating_add(a.locked_bond_uqtn)
                .saturating_add(a.delegated_uqtn)
        })
    }

    /// Returns total stake delegated to `validator_account`.
    pub fn validator_delegated_stake_uqtn(&self, validator_account: &AccountId) -> u64 {
        self.delegations
            .iter()
            .filter(|((_, v), _)| v == validator_account)
            .fold(0u64, |acc, (_, &amt)| acc.saturating_add(amt))
    }

    /// Verifies tx `chain_id`, credential binding, **`pq_lock` quantum ratchet**, and
    /// `COSE_Sign1` cryptographic signature against `acct` without checking sequential `tx.nonce`
    /// (allowing parallel pre-verification of multi-tx sender pipelines).
    pub fn verify_passkey_sig_against_account(
        chain_id: &str,
        acct: &PasskeyAccountState,
        tx: &SignedPasskeyTx,
        precomputed_digest: &[u8; 32],
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let cred = acct
            .credentials
            .get(&tx.cred_id)
            .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;
        if acct.pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
            return Err(
                "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key is permanently barred from all transactions"
                    .into(),
            );
        }
        let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
        let verified_msg = match cred.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let pk_arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
                let verifier = PasskeyMlDsaVerifier { pk: &pk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-49 ML-DSA-65) verification failed: {}", e))?
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                    .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
                let verifier = PasskeyEs256Verifier { vk: &vk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-7 ES256) verification failed: {}", e))?
            }
        };
        if verified_msg.payload.as_deref() != Some(precomputed_digest.as_slice()) {
            return Err("COSE_Sign1 payload digest does not match transaction body".into());
        }
        Ok(cred.alg)
    }

    fn verify_passkey_auth_stage1<A: MapRead<AccountId, PasskeyAccountState>>(
        chain_id: &str,
        accounts: &A,
        mutated_cred_accounts: &BTreeSet<AccountId>,
        tx: &SignedPasskeyTx,
        preverified_sig: Option<(u64, CosePasskeyAlg)>,
        witness_free_replay: bool,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let acct = accounts
            .map_get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let expected_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        if tx.nonce != expected_nonce {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        if witness_free_replay {
            let cred = acct
                .credentials
                .get(&tx.cred_id)
                .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;
            if acct.pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
                return Err(
                    "PQ_LOCK_ENFORCED: classical ES256 credential permanently barred once pq_lock is enabled"
                        .into(),
                );
            }
            return Ok(cred.alg);
        }
        if let Some((pv_epoch, alg)) = preverified_sig {
            if !mutated_cred_accounts.contains(&tx.sender) && acct.key_epoch == pv_epoch {
                return Ok(alg);
            }
        }
        Self::verify_passkey_auth_on(chain_id, accounts, tx)
    }

    fn preverify_stage1_inputs_parallel(
        &self,
        inputs: &[(SignedPasskeyTx, Option<SignedPasskeyTx>)],
    ) -> Vec<PreverifiedStage1Input> {
        let chain_id = &self.chain_id;
        let base_accounts = &self.accounts;
        let dacme_pks = &self.dacme_attestor_pks;
        inputs
            .par_iter()
            .map(|(tx, fee)| {
                let tx_digest = tx.signing_digest();
                let tx_sig_ok = base_accounts.get(&tx.sender).and_then(|acct| {
                    Self::verify_passkey_sig_against_account(chain_id, acct, tx, &tx_digest)
                        .ok()
                        .map(|alg| (acct.key_epoch, alg))
                });
                let fee_preverified = fee.as_ref().map(|proof| {
                    let fd = proof.signing_digest();
                    let fsig = base_accounts.get(&proof.sender).and_then(|acct| {
                        Self::verify_passkey_sig_against_account(chain_id, acct, proof, &fd)
                            .ok()
                            .map(|alg| (acct.key_epoch, alg))
                    });
                    (fd, fsig)
                });
                let reg_pop_ok = match &tx.payload {
                    SystemPrimitivePayload::RegisterAccount {
                        new_account_id,
                        initial_cred,
                        derivation_nonce,
                        initial_pop,
                        pq_lock,
                        ..
                    } => verify_account_registration_pop(
                        chain_id,
                        *new_account_id,
                        *derivation_nonce,
                        initial_cred,
                        *pq_lock,
                        initial_pop,
                    )
                    .is_ok(),
                    _ => false,
                };
                let dacme_slice = match &tx.payload {
                    SystemPrimitivePayload::DeriveVetKdIdentityKey {
                        dacme_attestations, ..
                    }
                    | SystemPrimitivePayload::RequestThresholdX509Cert {
                        dacme_attestations,
                        ..
                    }
                    | SystemPrimitivePayload::RegisterMtcCert {
                        dacme_attestations, ..
                    } if !dacme_attestations.is_empty()
                        && dacme_attestations.len() <= MAX_DACME_ATTESTATIONS_PER_TX =>
                    {
                        Some(dacme_attestations.as_slice())
                    }
                    _ => None,
                };
                let mut has_invalid_active_dacme_sig = false;
                let valid_dacme_digests = dacme_slice.map(|atts| {
                    let mut out = BTreeSet::new();
                    for att in atts {
                        if let Some(pk) = dacme_pks.get(&att.validator_id) {
                            if att.verify(pk) {
                                out.insert(att.digest());
                            } else {
                                has_invalid_active_dacme_sig = true;
                            }
                        }
                    }
                    out
                });
                PreverifiedStage1Input {
                    tx_digest,
                    tx_sig_ok,
                    fee_preverified,
                    reg_pop_ok,
                    valid_dacme_digests,
                    has_invalid_active_dacme_sig,
                }
            })
            .collect()
    }

    /// Verifies tx `chain_id`, nonce, credential binding, **complete `pq_lock` quantum ratchet**,
    /// and real `COSE -49 (ML-DSA-65, RFC 9964)` or real `COSE -7 (ES256 / NIST P-256)` signature.
    pub fn verify_passkey_auth_on<A: MapRead<AccountId, PasskeyAccountState>>(
        chain_id: &str,
        accounts: &A,
        tx: &SignedPasskeyTx,
    ) -> Result<CosePasskeyAlg, String> {
        if tx.chain_id != chain_id {
            return Err(format!(
                "wrong chain_id: expected '{}', got '{}'",
                chain_id, tx.chain_id
            ));
        }
        if tx.sender.is_system_reserved() {
            return Err(
                "ACCOUNT_ID_SYSTEM_RESERVED: system reserved accounts cannot sign transactions"
                    .into(),
            );
        }
        let acct = accounts
            .map_get(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let expected_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        if tx.nonce != expected_nonce {
            return Err(format!(
                "invalid tx nonce: expected {}, got {}",
                expected_nonce, tx.nonce
            ));
        }
        let cred = acct
            .credentials
            .get(&tx.cred_id)
            .ok_or_else(|| format!("credential '{}' not bound to account", tx.cred_id))?;

        // Irreversible One-Way Quantum Ratchet (`pq_lock`):
        // Once active, classical `COSE -7 (ES256)` is blocked from **ALL** operations!
        if acct.pq_lock && cred.alg == CosePasskeyAlg::Es256Classical {
            return Err(
                "QUANTUM_RATCHET_REJECTED: pq_lock is active; classical COSE -7 key is permanently barred from all transactions"
                    .into(),
            );
        }

        let digest = tx.signing_digest();
        let aad = tx_cose_aad(&tx.chain_id, &tx.sender, tx.nonce);
        let verified_msg = match cred.alg {
            CosePasskeyAlg::MlDsa65PostQuantum => {
                let pk_arr: [u8; PK_BYTES] = cred
                    .public_key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "bad ML-DSA-65 Passkey PK length (expected 1952 B)")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| "bad PK")?;
                let verifier = PasskeyMlDsaVerifier { pk: &pk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-49 ML-DSA-65) verification failed: {}", e))?
            }
            CosePasskeyAlg::Es256Classical => {
                let vk = P256VerifyingKey::from_sec1_bytes(&cred.public_key_bytes)
                    .map_err(|_| "bad NIST P-256 SEC1 Passkey public key")?;
                let verifier = PasskeyEs256Verifier { vk: &vk };
                Sign1Message::verify_and_decode(&verifier, &tx.signature, Some(&aad))
                    .map_err(|e| format!("COSE_Sign1 (-7 ES256) verification failed: {}", e))?
            }
        };
        if verified_msg.payload.as_deref() != Some(digest.as_slice()) {
            return Err("COSE_Sign1 payload digest does not match transaction body".into());
        }
        Ok(cred.alg)
    }

    /// Atomically validates & executes Block `h` transactions under the E-RoT dual-layer pure-BME
    /// `Gas` model (100% permanent `QTN` burn on `BurnQtnForGas`, fixed `Gas` weights per signing
    /// primitive, 0-Gas prepaid revocation), dispatches post-finality `h - 1` P2P MPC syscalls,
    /// distributes **35% Validators / 40% Signers / 15% Archive / 7% Treasury / 3% Insurance**
    /// PoS-BFT rewards (`R_base(h) + 25% × 30d EMA burn recycle`, with `INSURANCE_POOL` 5% cap
    /// auto-burn), and seals Block `h` with a `43-of-64` (128-bit+ PQ) consensus signature.
    ///
    /// **Atomicity Guarantee**: If ANY transaction in `candidate_txs` fails validation, ZERO state
    /// mutations occur and ZERO pre-signature bundles are consumed.
    pub fn produce_and_finalize_block(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        self.execute_tx_block(proposer_account, candidate_txs, None)
    }

    /// Executes a deterministic Commonware `simplex` block proposal at an explicit
    /// `(height, timestamp_unix_ms, block_entropy, view_round)` without invoking the legacy
    /// single-host `fast_plane` lattice signer (finality is certified externally by Commonware
    /// `simplex`'s `43-of-64` attributable `ML-DSA-65` quorum certificate).
    ///
    /// Every honest validator executing this method on the same parent snapshot with identical
    /// inputs produces a byte-identical `block_state_root` and `header_hash`.
    /// Reconstructs and validates full `QuantumTrustChain` state from `GenesisStaticAnchor` plus
    /// streamed `QtnStateDb` entries (`RFC-002 §5.3`, zero `ChainLedgerSnapshot` full-blob dependency).
    #[inline(never)]
    pub fn restore_from_state_entries(
        &mut self,
        anchor: &GenesisStaticAnchor,
        head_header_hash: Hash256,
        entries: impl IntoIterator<Item = (Hash256, Vec<u8>)>,
    ) -> Result<(), String> {
        if let Some(expected_pk_sha) = anchor.ica_transcript_pk_sha256 {
            let actual_pk_sha: Hash256 =
                <Sha256 as sha2::Digest>::digest(&self.ica_transcript.pk_bytes).into();
            if actual_pk_sha != *expected_pk_sha {
                return Err(
                    "corrupt QtnStateDb: GenesisStaticAnchor ICA transcript public key mismatch"
                        .into(),
                );
            }
        }
        if anchor.vetkd_mpk != self.vetkd_mpk {
            return Err(
                "corrupt QtnStateDb: threshold accounting master key differs from genesis".into(),
            );
        }
        let mut global_opt: Option<GlobalEconomicsState> = None;
        let mut accounts: Vec<PasskeyAccountState> = Vec::new();
        let mut delegations: Vec<(AccountId, AccountId, u64)> = Vec::new();
        let mut reserve_rate_votes: Vec<(AccountId, u64)> = Vec::new();
        let mut cert_owners: Vec<(ByteBuf, AccountId)> = Vec::new();
        let mut smt_records: Vec<(ByteArray<32>, CtCertRecord)> = Vec::new();
        let mut revocation_dates: Vec<(ByteArray<32>, String)> = Vec::new();
        let mut identity_registry: Vec<(String, IdentityRegistration)> = Vec::new();
        let mut used_dacme: Vec<(ByteArray<32>, u64)> = Vec::new();
        let mut l2_signers: Vec<(AccountId, L2SignerRegistration)> = Vec::new();
        let mut threshold_history = crate::threshold_history::History::default();
        let mut committee_epochs: Vec<(ThresholdKeySlot, CommitteeEpochState)> = Vec::new();
        let mut processed_fraud_proofs: Vec<(ThresholdKeySlot, u64, u32, AccountId)> = Vec::new();
        let mut reward_pending: BTreeMap<AccountId, StakingRewardBalance> = BTreeMap::new();
        let mut pending_syscalls: Vec<QueuedThresholdSyscall> = Vec::new();
        let mut completed_receipts: Vec<(u64, ThresholdSyscallReceipt)> = Vec::new();
        let mut pending_sysops: Vec<(u64, SystemOp)> = Vec::new();
        let mut beacon_buffer: Vec<BeaconSeedCommitmentRecord> = Vec::new();
        let mut beacon_entries: Vec<BeaconNamespaceEntry> = Vec::new();

        let mut budget = None;
        for (key, raw) in entries {
            match decode_state_db_entry(&key, &raw)? {
                DecodedStateEntry::VetKdBudget(b) => {
                    if budget.replace(b).is_some() {
                        return Err("corrupt QtnStateDb: duplicate VK budget".into());
                    }
                }
                DecodedStateEntry::Global(g) => {
                    if global_opt.replace(g).is_some() {
                        return Err("corrupt QtnStateDb: duplicate GLOBAL record".into());
                    }
                }
                DecodedStateEntry::Account(acct) => accounts.push(acct),
                DecodedStateEntry::Delegation {
                    delegator,
                    validator,
                    amount_uqtn,
                } => delegations.push((delegator, validator, amount_uqtn)),
                DecodedStateEntry::ReserveVote {
                    validator,
                    rate_uqtn,
                } => reserve_rate_votes.push((validator, rate_uqtn)),
                DecodedStateEntry::Certificate { smt_key, state } => {
                    if let Some(owner) = state.owner {
                        cert_owners.push((state.record.serial_bytes.clone(), owner));
                    }
                    if let Some(dt) = state.revocation_date {
                        revocation_dates.push((ByteArray::new(smt_key), dt));
                    }
                    smt_records.push((ByteArray::new(smt_key), state.record));
                }
                DecodedStateEntry::Identity { uri, registration } => {
                    identity_registry.push((uri, registration));
                }
                DecodedStateEntry::DacmeAttestation {
                    digest,
                    expires_at_height,
                } => used_dacme.push((ByteArray::new(digest), expires_at_height)),
                DecodedStateEntry::L2Signer(reg) => l2_signers.push((reg.account, reg)),
                DecodedStateEntry::ThresholdHistory(r) => {
                    threshold_history.restore(r.id, r)?;
                }
                DecodedStateEntry::CommitteeEpoch(st) => committee_epochs.push((st.key_slot, st)),
                DecodedStateEntry::FraudSlash {
                    slot,
                    bundle_id,
                    slot_idx,
                    culprit,
                } => processed_fraud_proofs.push((slot, bundle_id, slot_idx, culprit)),
                DecodedStateEntry::StakingReward { account, balance } => {
                    reward_pending.insert(account, balance);
                }
                DecodedStateEntry::PendingSyscall(call) => pending_syscalls.push(call),
                DecodedStateEntry::CompletedReceipt(receipt) => {
                    completed_receipts.push((receipt.call_id(), receipt));
                }
                DecodedStateEntry::PendingSystemOp { seq_idx, op } => {
                    pending_sysops.push((seq_idx, op));
                }
                DecodedStateEntry::BeaconSeedCommitment(rec) => {
                    beacon_buffer.push(rec);
                }
                DecodedStateEntry::BeaconEntry(entry) => {
                    beacon_entries.push(entry);
                }
            }
        }

        let g = global_opt.ok_or("corrupt QtnStateDb: missing GLOBAL record")?;
        if g.threshold_accounting.vetkd_budget()? != budget {
            return Err("corrupt QtnStateDb: VK budget mismatch".into());
        }
        pending_syscalls.sort_by_key(QueuedThresholdSyscall::call_id);
        completed_receipts.sort_by_key(|(id, _)| *id);
        pending_sysops.sort_by_key(|(idx, _)| *idx);
        let pending_system_ops: Vec<SystemOp> = pending_sysops.into_iter().map(|(_, op)| op).collect();

        // Build `CertRegistryLedger` ONCE (moved directly into `restore_ledger_snapshot_inner`).
        let mut rebuilt_smt = CertRegistryLedger::new();
        for (k, rec) in smt_records {
            rebuilt_smt.upsert_record(k.into_array(), rec, g.height);
        }
        rebuilt_smt.block_height = g.height;
        for (k, dt) in revocation_dates {
            rebuilt_smt.revocation_dates.insert(k.into_array(), dt);
        }
        let expected_smt_root = rebuilt_smt.root();

        let prev_pools = (
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        );
        self.validator_pool_account = anchor.validator_pool_account;
        self.signer_pool_account = anchor.signer_pool_account;
        self.archive_pool_account = anchor.archive_pool_account;
        self.treasury_pool_account = anchor.treasury_pool_account;
        self.insurance_pool_account = anchor.insurance_pool_account;

        let staking_rewards = StakingRewardLedger {
            pending: reward_pending,
            validator_carry_uqtn: g.validator_reward_carry_uqtn,
            signer_carry_uqtn: g.signer_reward_carry_uqtn,
        };
        let synthetic = ChainLedgerSnapshot {
            chain_id: anchor.chain_id.clone(),
            height: g.height,
            total_liquid_and_locked_supply_uqtn: g.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: g.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: g.cumulative_slashed_uqtn,
            accounts,
            delegations,
            cert_owners,
            smt_snapshot: CertRegistrySnapshot {
                block_height: g.height,
                expected_root: ByteArray::new(expected_smt_root),
                records: Vec::new(),
                revocation_dates: Vec::new(),
                mtc_entries: Vec::new(),
                mtc_store_state: None,
            },
            next_call_id: g.next_call_id,
            threshold_accounting: g.threshold_accounting,
            threshold_history,
            next_bundle_id: g.next_bundle_id,
            last_block_header_hash: ByteArray::new(head_header_hash),
            block_summaries: Vec::new(),
            completed_receipts,
            pending_syscalls,
            total_gas_supply: g.total_gas_supply,
            cumulative_gas_minted: g.cumulative_gas_minted,
            cumulative_gas_consumed: g.cumulative_gas_consumed,
            gas_rate: g.gas_rate,
            emission_ema: g.emission_ema,
            reserve_rate_votes,
            cumulative_gas_refunded: g.cumulative_gas_refunded,
            identity_registry,
            clock_genesis_unix_ms: g.clock_genesis_unix_ms,
            last_block_timestamp_ms: g.last_block_timestamp_ms,
            staking_rewards,
            pending_system_ops,
            used_dacme_attestations: used_dacme,
            l2_signers,
            committee_epochs,
            processed_fraud_proofs,
            genesis_unix_ms: g.genesis_unix_ms,
            fast_beacon: g.fast_beacon,
            latest_strong_beacon: g.latest_strong_beacon,
            latest_strong_beacon_round: g.latest_strong_beacon_round,
            beacon_window_blocks: g.beacon_window_blocks,
            beacon_buffer,
            beacon_entries,
            beacon_l1_validators: g.beacon_l1_validators,
            beacon_window_slots: g.beacon_window_slots,
            active_beacon_round_start_height: g.active_beacon_round_start_height,
            active_beacon_round_start_slot: g.active_beacon_round_start_slot,
            header_log_peaks: Vec::new(),
            header_log_tree_size: 0,
        };
        if let Err(e) = self.restore_ledger_snapshot_inner(synthetic, Some(rebuilt_smt)) {
            (
                self.validator_pool_account,
                self.signer_pool_account,
                self.archive_pool_account,
                self.treasury_pool_account,
                self.insurance_pool_account,
            ) = prev_pools;
            return Err(e);
        }
        self.ica_dn = anchor.ica_dn();
        self.ica_ski = anchor.ica_ski.into_array();
        self.root_cert_der = anchor.root_cert_der.to_vec();
        self.ica_cert_der = anchor.ica_cert_der.to_vec();
        Ok(())
    }

    /// Replays persisted dual-track `MtcLogEntry` records into `cert_registry.mtc_logs` on cold
    /// restart of `QtnStorageEngine` so `cert_registry.root()` matches `QtnStorageEngine::ct_mmb_root()`.
    pub fn restore_mtc_log_entries(
        &mut self,
        entries: &[(MtcCaTrack, MtcLogEntry)],
    ) -> Result<(), String> {
        let h = self.height;
        self.cert_registry.mtc_logs =
            crate::mtc_plants::tiled_log::MtcDualTrackTiledStore::new_in_memory(QTN_DEFAULT_PEN);
        for (track, entry) in entries {
            self.cert_registry.append_mtc_entry(*track, entry, h)?;
        }
        self.cert_registry.block_height = h;
        Ok(())
    }

    /// Materializes a minimal [`StateDelta`] strictly from write-through [`DirtyStateTracker`]
    /// keys in `O(|BlockMutations|)` without scanning or cloning untouched state (`RFC-002 §4`).
    #[inline(never)]
    fn build_state_delta_from_dirty(&self, dirty: DirtyStateTracker) -> StateDelta {
        let accounts = dirty
            .accounts
            .into_iter()
            .map(|id| (id, self.accounts.get(&id).cloned()))
            .collect();
        let delegations = dirty
            .delegations
            .into_iter()
            .map(|pair| {
                let opt = self
                    .delegations
                    .get(&pair)
                    .copied()
                    .filter(|&amt| amt > 0);
                (pair, opt)
            })
            .collect();
        let reserve_rate_votes = dirty
            .reserve_rate_votes
            .into_iter()
            .map(|v| (v, self.reserve_rate_votes.get(&v).copied()))
            .collect();
        let mut cert_states = BTreeMap::new();
        for smt_key in dirty.certs {
            if let Some(rec) = self.cert_registry.records.get(&smt_key) {
                cert_states.insert(
                    smt_key,
                    PersistedCertState {
                        owner: self.cert_owners.get(rec.serial_bytes.as_slice()).copied(),
                        record: rec.clone(),
                        revocation_date: self.cert_registry.revocation_dates.get(&smt_key).cloned(),
                    },
                );
            }
        }
        let identities = dirty
            .identities
            .into_iter()
            .map(|uri| {
                let opt = self.identity_registry.get(&uri).cloned();
                (uri, opt)
            })
            .collect();
        let dacme_attestations = dirty
            .dacme_attestations
            .into_iter()
            .map(|d| (d, self.used_dacme_attestations.get(&d).copied()))
            .collect();
        let l2_signers = dirty
            .l2_signers
            .into_iter()
            .map(|id| (id, self.l2_signers.get(&id).cloned()))
            .collect();
        let mut committee_epochs = BTreeMap::new();
        for slot in dirty.committee_epochs {
            if let Some(st) = self.committee_epochs.get(&slot) {
                committee_epochs.insert(slot, st.clone());
            }
        }
        let staking_rewards = dirty
            .staking_rewards
            .into_iter()
            .map(|acct| {
                let opt = self
                    .staking_rewards
                    .pending
                    .get(&acct)
                    .copied()
                    .filter(|b| b.validator_uqtn > 0 || b.signer_uqtn > 0);
                (acct, opt)
            })
            .collect();
        let pending_by_id: BTreeMap<u64, &QueuedThresholdSyscall> = self
            .pending_syscalls
            .iter()
            .map(|c| (c.call_id(), c))
            .collect();
        let pending_syscalls = dirty
            .syscalls
            .into_iter()
            .map(|cid| (cid, pending_by_id.get(&cid).map(|c| (*c).clone())))
            .collect();
        let completed_receipts = dirty
            .receipts
            .into_iter()
            .map(|cid| (cid, self.completed_receipts.get(&cid).cloned()))
            .collect();
        let pending_system_ops = dirty
            .pending_sysop_indices
            .into_iter()
            .map(|idx| (idx, self.pending_system_ops.get(idx as usize).cloned()))
            .collect();
        let beacon_buffer = dirty
            .beacon_buffer
            .into_iter()
            .map(|k| (k, self.beacon_buffer.get(&k).cloned()))
            .collect();
        let beacon_entries = dirty
            .beacon_entries
            .into_iter()
            .map(|k| (k, self.beacon_entries.get(&k).cloned()))
            .collect();

        StateDelta {
            global_economics: self.export_global_economics_state(),
            accounts,
            delegations,
            reserve_rate_votes,
            cert_states,
            identities,
            dacme_attestations,
            l2_signers,
            committee_epochs,
            threshold_history: dirty
                .threshold_history
                .into_iter()
                .map(|k| (k, self.threshold_history.get(&k).cloned()))
                .collect(),
            new_fraud_slashes: dirty.new_fraud_slashes,
            staking_rewards,
            pending_syscalls,
            completed_receipts,
            pending_system_ops,
            beacon_buffer,
            beacon_entries,
            appended_ct_records: dirty.ct_events,
            appended_mtc_entries: dirty.mtc_entries,
        }
    }

    /// Phase 1 of Commonware `simplex` block production (`RFC-002 §4.1`):
    /// executes system operations, Stage 1–3 transactions/syscalls/five-pool settlement, advances
    /// `height` & `last_block_timestamp_ms`, drains `pending_system_ops`, and returns a
    /// [`PreparedSimplexBlock`] carrying the exact [`StateDelta`] ready for speculative
    /// `QtnStateDb` & `CtMmb` merkleization.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
        )
    }

    /// Binds (`!strict_verify`) or strictly verifies (`strict_verify`) that every
    /// `AnchorTimestampDigest` and `ArchivePublicTimelockKey` in `pending_ops` matches the
    /// executing block's `(new_height, timestamp_unix_ms)` and `next_fast_beacon` (`R2-TB-05`, `R2-TB-06`, `B09`).
    #[allow(clippy::too_many_arguments)]
    fn reconcile_block_time_system_ops(
        pending_ops: &mut [SystemOp],
        staged_beacon_entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        mut dirty_beacon_entries: Option<&mut BTreeSet<Hash256>>,
        new_height: u64,
        timestamp_unix_ms: u64,
        next_fast_beacon: Hash256,
        latest_strong_beacon: Hash256,
        strict_verify: bool,
    ) -> Result<(), String> {
        for op in pending_ops.iter_mut() {
            match op {
                SystemOp::AnchorTimestampDigest {
                    digest,
                    height,
                    timestamp_unix_ms: op_ts,
                    ..
                } => {
                    if strict_verify {
                        if *height != new_height || *op_ts != timestamp_unix_ms {
                            return Err(format!(
                                "INVALID_SYSTEM_OP_BLOCK_TIME: AnchorTimestampDigest ({}, {}) != executing block ({}, {})",
                                height, op_ts, new_height, timestamp_unix_ms
                            ));
                        }
                    } else {
                        *height = new_height;
                        *op_ts = timestamp_unix_ms;
                    }
                    let tsa_key = tsa_digest_state_key(&**digest);
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged_beacon_entries.get_mut(&tsa_key)
                    {
                        timestamp_anchor.anchored_height = new_height;
                        timestamp_anchor.timestamp_unix_ms = timestamp_unix_ms;
                        timestamp_anchor.fast_beacon = ByteArray::new(next_fast_beacon);
                        timestamp_anchor.latest_strong_beacon =
                            ByteArray::new(latest_strong_beacon);
                        if let Some(d) = dirty_beacon_entries.as_deref_mut() {
                            d.insert(tsa_key);
                        }
                    }
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs,
                    height,
                    timestamp_unix_ms: op_ts,
                    ..
                } => {
                    if timestamp_unix_ms / 1_000 < *unlock_unix_secs {
                        return Err(format!(
                            "TIMELOCK_LOCKED: executing block BFT UTC {} < unlock_unix_secs {}",
                            timestamp_unix_ms / 1_000,
                            unlock_unix_secs
                        ));
                    }
                    if strict_verify {
                        if *height != new_height || *op_ts != timestamp_unix_ms {
                            return Err(format!(
                                "INVALID_SYSTEM_OP_BLOCK_TIME: ArchivePublicTimelockKey ({}, {}) != executing block ({}, {})",
                                height, op_ts, new_height, timestamp_unix_ms
                            ));
                        }
                    } else {
                        *height = new_height;
                        *op_ts = timestamp_unix_ms;
                    }
                    let tl_key = timelock_utc_state_key(*unlock_unix_secs);
                    if let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
                        staged_beacon_entries.get_mut(&tl_key)
                    {
                        timelock_key.resolved_height = new_height;
                        timelock_key.resolved_timestamp_unix_ms = timestamp_unix_ms;
                        if let Some(d) = dirty_beacon_entries.as_deref_mut() {
                            d.insert(tl_key);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Unified Simplex deterministic parent-child linkage check (`B15`):
    /// strictly monotonic timestamp (`ts > parent_ts` when `parent_ts > 0`), and contiguous
    /// height (`height == parent + 1`) on all wall-clock or signed-genesis chains.
    fn check_simplex_parent_child_linkage(
        &self,
        height: u64,
        timestamp_unix_ms: u64,
    ) -> Result<(), String> {
        let bad_height = if self.genesis_unix_ms > 0 || self.threshold_accounting.signed_genesis {
            height != self.height.saturating_add(1)
        } else {
            height <= self.height
        };
        let bad_ts = if self.last_block_timestamp_ms > 0 {
            timestamp_unix_ms <= self.last_block_timestamp_ms
        } else {
            false
        };
        if bad_height || bad_ts {
            return Err(format!(
                "SIMPLEX_LINKAGE: block #{} (ts {}) does not strictly extend #{} (ts {})",
                height, timestamp_unix_ms, self.height, self.last_block_timestamp_ms
            ));
        }
        Ok(())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.len();
        let mut dirty = DirtyStateTracker::default();
        let seal_inputs =
            self.with_simplex_ops(system_ops, &mut dirty, false, |chain, dirty| {
                chain.execute_tx_block_stage123_inner(
                    proposer_account,
                    candidate_txs,
                    None,
                    Some((height, timestamp_unix_ms, block_entropy, view_round)),
                    randao_pair,
                    Some(dirty),
                    None,
                    None,
                    false,
                    None,
                )
            })?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_uqtn = self.total_active_stake_uqtn();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_uqtn,
            total_gas_supply,
            standalone_fallback_commitments: None,
        })
    }

    /// Executes `prepare_simplex_block` in `O(Δ log N)` and immediately rolls back `self` to its
    /// exact pre-block state (`MT-01`), returning a self-contained [`PreparedSimplexBlock`] that can
    /// be sealed without holding a cloned `QuantumTrustChain`.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
            precompute_standalone_v8,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<PreparedSimplexBlock, String> {
        self.prepare_simplex_block_speculative_with_randao_mode(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
            precompute_standalone_v8,
            false,
            None,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_speculative_with_randao_mode(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<PreparedSimplexBlock, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.clone();
        let pre_sysops_undo = system_ops
            .iter()
            .any(|op| {
                !matches!(
                    op,
                    SystemOp::Threshold { .. } | SystemOp::EnqueueGatewayOrder { .. }
                )
            })
            .then(|| LedgerUndo::capture(self, &system_ops));
        let prev_height = self.height;
        let prev_ts = self.last_block_timestamp_ms;
        let mut dirty = DirtyStateTracker::default();
        let mut stage4_undo: Option<Stage4OverlayUndo> = None;
        let seal_inputs = self.with_simplex_ops(
            system_ops,
            &mut dirty,
            witness_free_replay,
            |chain, dirty| {
                chain.execute_tx_block_stage123_inner(
                    proposer_account,
                    candidate_txs,
                    None,
                    Some((height, timestamp_unix_ms, block_entropy, view_round)),
                    randao_pair,
                    Some(dirty),
                    Some(&mut stage4_undo),
                    None,
                    witness_free_replay,
                    replay_settlement,
                )
            },
        )?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops.len() {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_uqtn = self.total_active_stake_uqtn();
        let total_gas_supply = self.total_gas_supply;
        let standalone_fallback_commitments = if precompute_standalone_v8 {
            Some(self.standalone_v8_commitments(
                seal_inputs.prev_block_hash,
                seal_inputs.new_height,
            )?)
        } else {
            None
        };
        let delta = self.build_state_delta_from_dirty(dirty);

        // Roll `self` right back to its exact pre-call state in `O(Δ)` (`R2-MT-01`):
        if let Some(u) = stage4_undo {
            u.rollback(self)?;
        }
        if let Some(u) = pre_sysops_undo {
            u.restore(self);
        }
        self.height = prev_height;
        self.last_block_timestamp_ms = prev_ts;
        self.pending_system_ops = pre_existing_sysops;

        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_uqtn,
            total_gas_supply,
            standalone_fallback_commitments,
        })
    }

    /// Single-pass `O(K)` speculative Simplex block proposal builder (`RFC-004` §5.2).
    ///
    /// Filters pre-Stage-1 `SystemOp`s (`SubmitBeaconSeed`), Stage-1 `candidate_txs` +
    /// `candidate_gateway_orders` (via 3-state `MapSavepoint`s + multi-core `Rayon` signature
    /// pre-verification), and Stage-2 `candidate_threshold_cmds` in one pass, then immediately
    /// rolls `self` back to its pre-block state (`MT-01`).
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_simplex_block_filtered_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        pre_stage1_sys_ops: Vec<SystemOp>,
        candidate_threshold_cmds: Vec<crate::threshold::Command>,
        candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
        candidate_txs: Vec<SignedPasskeyTx>,
        precompute_standalone_v8: bool,
    ) -> Result<SimplexProposalFilterOutcome, String> {
        self.check_simplex_parent_child_linkage(height, timestamp_unix_ms)?;
        self.clock
            .check_height(self.height, height, timestamp_unix_ms)
            .map_err(|e| format!("SIMPLEX_CLOCK: {e}"))?;
        let pre_existing_sysops = self.pending_system_ops.clone();
        let pre_sysops_undo = (!pre_stage1_sys_ops.is_empty())
            .then(|| LedgerUndo::capture(self, &pre_stage1_sys_ops));
        let prev_height = self.height;
        let prev_ts = self.last_block_timestamp_ms;
        let effective_slot = if self.genesis_unix_ms > 0 {
            wall_slot(self.genesis_unix_ms, timestamp_unix_ms)
        } else {
            height
        };

        let mut dirty = DirtyStateTracker::default();
        let mut rejected_pre_sys_ops = Vec::new();
        for op in pre_stage1_sys_ops {
            if matches!(
                op,
                SystemOp::Threshold { .. } | SystemOp::EnqueueGatewayOrder { .. }
            ) {
                rejected_pre_sys_ops.push(op);
                continue;
            }
            if self.threshold_accounting.signed_genesis
                && !matches!(op, SystemOp::SubmitBeaconSeed { .. })
            {
                rejected_pre_sys_ops.push(op);
                continue;
            }
            if let SystemOp::SubmitBeaconSeed { round, account, .. } = &op {
                if *account != proposer_account
                    || self.is_beacon_round_frozen_at(*round, height, effective_slot)
                {
                    rejected_pre_sys_ops.push(op);
                    continue;
                }
            }
            let single_undo = LedgerUndo::capture(self, std::slice::from_ref(&op));
            let mut one_dirty = DirtyStateTracker::default();
            match self.apply_system_op_tracked(op.clone(), Some(&mut one_dirty), false) {
                Ok(()) => dirty.extend(one_dirty),
                Err(_) => {
                    single_undo.restore(self);
                    rejected_pre_sys_ops.push(op);
                }
            }
        }

        let mut filter_ctx = Stage12FilterContext {
            candidate_gateway_orders,
            candidate_threshold_cmds,
            rejected_txs: Vec::new(),
            rejected_order_digests: Vec::new(),
            stale_threshold_keys: Vec::new(),
            deferred_threshold_keys: Vec::new(),
        };
        let mut stage4_undo: Option<Stage4OverlayUndo> = None;
        let exec_res = self.execute_tx_block_stage123_inner(
            proposer_account,
            candidate_txs,
            None,
            Some((height, timestamp_unix_ms, block_entropy, view_round)),
            randao_pair,
            Some(&mut dirty),
            Some(&mut stage4_undo),
            Some(&mut filter_ctx),
            false,
            None,
        );
        let seal_inputs = match exec_res {
            Ok(s) => s,
            Err(e) => {
                if let Some(u) = stage4_undo {
                    let _ = u.rollback(self);
                }
                if let Some(u) = pre_sysops_undo {
                    u.restore(self);
                }
                self.height = prev_height;
                self.last_block_timestamp_ms = prev_ts;
                self.pending_system_ops = pre_existing_sysops;
                return Err(e);
            }
        };

        let accepted_txs = seal_inputs.txs.clone();
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..pre_existing_sysops.len() {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_uqtn = self.total_active_stake_uqtn();
        let total_gas_supply = self.total_gas_supply;
        let standalone_fallback_commitments = if precompute_standalone_v8 {
            Some(self.standalone_v8_commitments(
                seal_inputs.prev_block_hash,
                seal_inputs.new_height,
            )?)
        } else {
            None
        };
        let delta = self.build_state_delta_from_dirty(dirty);

        if let Some(u) = stage4_undo {
            u.rollback(self)?;
        }
        if let Some(u) = pre_sysops_undo {
            u.restore(self);
        }
        self.height = prev_height;
        self.last_block_timestamp_ms = prev_ts;
        self.pending_system_ops = pre_existing_sysops;

        Ok(SimplexProposalFilterOutcome {
            prepared: PreparedSimplexBlock {
                seal_inputs,
                system_ops: drained_ops,
                simplex_view_round: Some(view_round),
                delta,
                pending_syscalls_root,
                total_active_stake_uqtn,
                total_gas_supply,
                standalone_fallback_commitments,
            },
            accepted_txs,
            rejected_txs: filter_ctx.rejected_txs,
            rejected_order_digests: filter_ctx.rejected_order_digests,
            stale_threshold_keys: filter_ctx.stale_threshold_keys,
            deferred_threshold_keys: filter_ctx.deferred_threshold_keys,
            rejected_pre_sys_ops,
        })
    }

    /// Applies an incremental [`StateDelta`] onto `self` in `O(Δ log N)` and returns a reversible
    /// [`SimplexStateUndo`] handle (`MT-01`).
    pub fn apply_state_delta_reversible(
        &mut self,
        delta: &StateDelta,
        new_header_hash: Hash256,
        summary: Option<FinalizedBlockSummary>,
    ) -> Result<SimplexStateUndo, String> {
        let g = &delta.global_economics;
        let mut track_a_batch = Vec::new();
        let mut track_b_batch = Vec::new();
        for (track, entry) in &delta.appended_mtc_entries {
            match track {
                MtcCaTrack::TrackAPublicWebPki => track_a_batch.push(entry.clone()),
                MtcCaTrack::TrackBSovereignAgent => track_b_batch.push(entry.clone()),
            }
        }
        let (_, _, mtc_undo) = self
            .cert_registry
            .mtc_logs
            .append_dual_track_atomic_reversible(&track_a_batch, &track_b_batch)?;

        let prev_scalars = SimplexScalarUndo {
            height: self.height,
            last_block_timestamp_ms: self.last_block_timestamp_ms,
            last_block_header_hash: self.last_block_header_hash,
            header_log_frontier: self.header_log_frontier,
            total_liquid_and_locked_supply_uqtn: self.total_liquid_and_locked_supply_uqtn,
            cumulative_burned_uqtn: self.cumulative_burned_uqtn,
            cumulative_slashed_uqtn: self.cumulative_slashed_uqtn,
            total_gas_supply: self.total_gas_supply,
            cumulative_gas_minted: self.cumulative_gas_minted,
            cumulative_gas_consumed: self.cumulative_gas_consumed,
            cumulative_gas_refunded: self.cumulative_gas_refunded,
            gas_rate: self.gas_rate.clone(),
            emission_ema: self.emission_ema.clone(),
            validator_carry_uqtn: self.staking_rewards.validator_carry_uqtn,
            signer_carry_uqtn: self.staking_rewards.signer_carry_uqtn,
            next_call_id: self.next_call_id,
            threshold_accounting: self.threshold_accounting.clone(),
            next_bundle_id: self.next_bundle_id,
            cert_block_height: self.cert_registry.block_height,
            cert_active_count: self.cert_registry.active_count(),
            cert_revoked_count: self.cert_registry.revoked_count(),
            genesis_unix_ms: self.genesis_unix_ms,
            fast_beacon: self.fast_beacon,
            latest_strong_beacon: self.latest_strong_beacon,
            latest_strong_beacon_round: self.latest_strong_beacon_round,
            beacon_window_blocks: self.beacon_window_blocks,
            beacon_l1_validators: self.beacon_l1_validators.iter().copied().collect(),
            beacon_window_slots: self.beacon_window_slots,
            active_beacon_round_start_height: self.active_beacon_round_start_height,
            active_beacon_round_start_slot: self.active_beacon_round_start_slot,
        };

        let mut prev_accounts = BTreeMap::new();
        for (id, opt) in &delta.accounts {
            let old = match opt {
                Some(v) => self.accounts.insert(*id, v.clone()),
                None => self.accounts.remove(id),
            };
            prev_accounts.insert(*id, old);
        }
        let mut prev_delegations = BTreeMap::new();
        for (pair, opt) in &delta.delegations {
            let old = match opt {
                Some(v) => self.delegations.insert(*pair, *v),
                None => self.delegations.remove(pair),
            };
            prev_delegations.insert(*pair, old);
        }
        let mut prev_reserve_votes = BTreeMap::new();
        for (v, opt) in &delta.reserve_rate_votes {
            let old = match opt {
                Some(rate) => self.reserve_rate_votes.insert(*v, *rate),
                None => self.reserve_rate_votes.remove(v),
            };
            prev_reserve_votes.insert(*v, old);
        }
        let mut prev_certs = BTreeMap::new();
        let mut prev_cert_owners = BTreeMap::new();
        for (smt_key, pcs) in &delta.cert_states {
            let old_rec = self.cert_registry.records.get(smt_key).cloned();
            let old_rev = self.cert_registry.revocation_dates.get(smt_key).cloned();
            prev_certs.insert(*smt_key, (old_rec, old_rev));
            self.cert_registry
                .upsert_record(*smt_key, pcs.record.clone(), g.height);
            match &pcs.revocation_date {
                Some(dt) => {
                    self.cert_registry
                        .revocation_dates
                        .insert(*smt_key, dt.clone());
                }
                None => {
                    self.cert_registry.revocation_dates.remove(smt_key);
                }
            }
            let serial_vec = pcs.record.serial_bytes.to_vec();
            prev_cert_owners
                .entry(serial_vec.clone())
                .or_insert_with(|| self.cert_owners.get(&serial_vec).copied());
            if let Some(owner) = pcs.owner {
                self.cert_owners.insert(serial_vec, owner);
            }
        }
        self.cert_registry.block_height = g.height;

        let mut prev_identities = BTreeMap::new();
        for (uri, opt) in &delta.identities {
            let old = match opt {
                Some(reg) => self.identity_registry.insert(uri.clone(), reg.clone()),
                None => self.identity_registry.remove(uri),
            };
            prev_identities.insert(uri.clone(), old);
        }
        let mut prev_dacme = BTreeMap::new();
        for (d, opt) in &delta.dacme_attestations {
            let old = match opt {
                Some(exp) => self.used_dacme_attestations.insert(*d, *exp),
                None => self.used_dacme_attestations.remove(d),
            };
            prev_dacme.insert(*d, old);
        }
        let mut prev_l2_signers = BTreeMap::new();
        for (id, opt) in &delta.l2_signers {
            let old = match opt {
                Some(reg) => self.l2_signers.insert(*id, reg.clone()),
                None => self.l2_signers.remove(id),
            };
            prev_l2_signers.insert(*id, old);
        }
        let mut prev_committee_epochs = BTreeMap::new();
        for (slot, st) in &delta.committee_epochs {
            let old = self.committee_epochs.insert(*slot, st.clone());
            prev_committee_epochs.insert(*slot, old);
        }
        let prev_threshold_history = self.threshold_history.clone();
        for (id, opt) in &delta.threshold_history {
            match opt {
                Some(rec) => self.threshold_history.put(rec.clone()),
                None => self.threshold_history.remove(id),
            }
        }
        let mut added_fraud_slashes = Vec::new();
        for item in &delta.new_fraud_slashes {
            if self.processed_fraud_proofs.insert(*item) {
                added_fraud_slashes.push(*item);
            }
        }
        let mut prev_staking_rewards = BTreeMap::new();
        for (acct, opt) in &delta.staking_rewards {
            let old = match opt {
                Some(bal) => self.staking_rewards.pending.insert(*acct, *bal),
                None => self.staking_rewards.pending.remove(acct),
            };
            prev_staking_rewards.insert(*acct, old);
        }
        let prev_pending_syscalls = self.pending_syscalls.clone();
        if !delta.pending_syscalls.is_empty() {
            let mut by_id: BTreeMap<u64, QueuedThresholdSyscall> = self
                .pending_syscalls
                .drain(..)
                .map(|c| (c.call_id(), c))
                .collect();
            for (cid, opt) in &delta.pending_syscalls {
                match opt {
                    Some(c) => {
                        by_id.insert(*cid, c.clone());
                    }
                    None => {
                        by_id.remove(cid);
                    }
                }
            }
            self.pending_syscalls = by_id.into_values().collect();
        }
        let mut prev_completed_receipts = BTreeMap::new();
        for (cid, opt) in &delta.completed_receipts {
            let old = match opt {
                Some(rec) => self.completed_receipts.insert(*cid, rec.clone()),
                None => self.completed_receipts.remove(cid),
            };
            prev_completed_receipts.insert(*cid, old);
        }
        let prev_pending_system_ops = std::mem::take(&mut self.pending_system_ops);
        if !delta.pending_system_ops.is_empty() {
            let mut ops_map: BTreeMap<u64, SystemOp> = BTreeMap::new();
            for (idx, opt) in &delta.pending_system_ops {
                if let Some(op) = opt {
                    ops_map.insert(*idx, op.clone());
                }
            }
            self.pending_system_ops = ops_map.into_values().collect();
        }

        let mut prev_beacon_buffer = BTreeMap::new();
        for (k, opt) in &delta.beacon_buffer {
            let old = match opt {
                Some(rec) => self.beacon_buffer.insert(*k, rec.clone()),
                None => self.beacon_buffer.remove(k),
            };
            prev_beacon_buffer.insert(*k, old);
        }
        let mut prev_beacon_entries = BTreeMap::new();
        for (k, opt) in &delta.beacon_entries {
            let old = match opt {
                Some(entry) => self.beacon_entries.insert(*k, entry.clone()),
                None => self.beacon_entries.remove(k),
            };
            prev_beacon_entries.insert(*k, old);
        }

        self.height = g.height;
        self.last_block_timestamp_ms = g.last_block_timestamp_ms;
        self.last_block_header_hash = new_header_hash;
        self.total_liquid_and_locked_supply_uqtn = g.total_liquid_and_locked_supply_uqtn;
        self.cumulative_burned_uqtn = g.cumulative_burned_uqtn;
        self.cumulative_slashed_uqtn = g.cumulative_slashed_uqtn;
        self.total_gas_supply = g.total_gas_supply;
        self.cumulative_gas_minted = g.cumulative_gas_minted;
        self.cumulative_gas_consumed = g.cumulative_gas_consumed;
        self.cumulative_gas_refunded = g.cumulative_gas_refunded;
        self.gas_rate = g.gas_rate.clone();
        self.emission_ema = g.emission_ema.clone();
        self.staking_rewards.validator_carry_uqtn = g.validator_reward_carry_uqtn;
        self.staking_rewards.signer_carry_uqtn = g.signer_reward_carry_uqtn;
        self.next_call_id = g.next_call_id;
        self.threshold_accounting = g.threshold_accounting.clone();
        self.next_bundle_id = self.next_bundle_id.max(g.next_bundle_id);
        if g.genesis_unix_ms != 0 {
            self.genesis_unix_ms = g.genesis_unix_ms;
        }
        self.fast_beacon = *g.fast_beacon;
        self.latest_strong_beacon = *g.latest_strong_beacon;
        self.latest_strong_beacon_round = g.latest_strong_beacon_round;
        if g.beacon_window_blocks != 0 {
            self.beacon_window_blocks = g.beacon_window_blocks;
        }
        if !g.beacon_l1_validators.is_empty() {
            self.beacon_l1_validators = g.beacon_l1_validators.iter().copied().collect();
        }
        if g.beacon_window_slots != 0 {
            self.beacon_window_slots = g.beacon_window_slots;
        }
        self.active_beacon_round_start_height = g.active_beacon_round_start_height;
        self.active_beacon_round_start_slot = g.active_beacon_round_start_slot;

        let pushed_summary = if let Some(s) = summary {
            self.block_summaries.push(s);
            true
        } else {
            false
        };

        Ok(SimplexStateUndo {
            prev_scalars,
            mtc_undo,
            prev_accounts,
            prev_delegations,
            prev_reserve_votes,
            prev_certs,
            prev_cert_owners,
            prev_identities,
            prev_dacme,
            prev_l2_signers,
            prev_committee_epochs,
            prev_threshold_history,
            added_fraud_slashes,
            prev_staking_rewards,
            prev_pending_syscalls,
            prev_completed_receipts,
            prev_pending_system_ops,
            prev_beacon_buffer,
            prev_beacon_entries,
            pushed_summary,
        })
    }

    /// Permanently commits a finalized block's [`StateDelta`] onto `self` in `O(Δ log N)` and bounds
    /// in-memory `block_summaries` (`MT-01`).
    pub fn commit_finalized_state_delta(
        &mut self,
        delta: &StateDelta,
        new_header_hash: Hash256,
        summary: FinalizedBlockSummary,
    ) -> Result<(), String> {
        let _ = self.apply_state_delta_reversible(delta, new_header_hash, Some(summary))?;
        if self.block_summaries.len() > MAX_BLOCK_SUMMARIES + RETENTION_PRUNE_BATCH {
            let excess = self.block_summaries.len() - MAX_BLOCK_SUMMARIES;
            self.block_summaries.drain(..excess);
        }
        Ok(())
    }

    /// Phase 2 of Commonware `simplex` block production (`RFC-002 §4.1`):
    /// seals `prepared` with the authoritative external `(state_root, block_mmb_root, ct_mmb_root)`
    /// roots from `QtnStorageEngine` (or standalone V8 roots when `None`).
    pub fn finalize_prepared_simplex_block(
        &mut self,
        prepared: PreparedSimplexBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let blk = self.seal_block_with_commitments(
            prepared.seal_inputs,
            prepared.system_ops,
            None,
            prepared.simplex_view_round,
            external_commitments,
        )?;
        Ok((blk, prepared.delta))
    }

    /// Phase 1 of Commonware `simplex` block verification / replay (`RFC-002 §4.1`):
    /// verifies body invariants and linkage, executes transactions against current parent state,
    /// and returns [`PreparedSimplexBlock`] with [`StateDelta`] so `QtnStorageEngine` can verify
    /// `QtnStateDb::root() == blk.state_root` and cache the speculative `MerkleizedBatch`.
    #[inline(never)]
    pub fn prepare_replay_simplex_block(
        &mut self,
        blk: &FinalizedPublicBlock,
    ) -> Result<PreparedSimplexBlock, String> {
        verify_block_body_and_invariants(blk, None)?;
        if blk.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if blk.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: block #{} does not link to the current head",
                blk.height
            ));
        }
        self.check_simplex_parent_child_linkage(blk.height, blk.timestamp_unix_ms)?;
        let done = self.pending_system_ops.len();
        if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
            return Err(
                "REPLAY_DIVERGED: pending system operations are not a prefix of the block's".into(),
            );
        }
        if blk.gateway_fee.is_some() {
            return Err(
                "SIMPLEX_REPLAY: Simplex consensus blocks do not carry standalone gateway_fee"
                    .into(),
            );
        }
        let mut dirty = DirtyStateTracker::default();
        let seal_inputs = self.with_simplex_ops(
            blk.system_ops[done..].to_vec(),
            &mut dirty,
            false,
            |chain, dirty| {
                chain.execute_tx_block_stage123(
                    blk.pos_seal.proposer_account,
                    blk.txs.clone(),
                    Some(blk),
                    None,
                    Some(dirty),
                )
            },
        )?;
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..done {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_uqtn = self.total_active_stake_uqtn();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        Ok(PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: None,
            delta,
            pending_syscalls_root,
            total_active_stake_uqtn,
            total_gas_supply,
            standalone_fallback_commitments: None,
        })
    }

    /// Phase 2 of Commonware `simplex` block verification / replay (`RFC-002 §4.1`):
    /// checks all recomputed V8 commitments against `recorded` and finalizes chain head.
    pub fn finalize_replayed_simplex_block(
        &mut self,
        prepared: PreparedSimplexBlock,
        recorded: &FinalizedPublicBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<StateDelta, String> {
        self.seal_block_with_commitments(
            prepared.seal_inputs,
            prepared.system_ops,
            Some(recorded),
            prepared.simplex_view_round,
            external_commitments,
        )?;
        Ok(prepared.delta)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_simplex_block(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        self.execute_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            None,
            system_ops,
            candidate_txs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_simplex_block_with_randao(
        &mut self,
        proposer_account: AccountId,
        height: u64,
        timestamp_unix_ms: u64,
        view_round: u64,
        block_entropy: Hash256,
        randao_pair: Option<(Hash256, Hash256)>,
        system_ops: Vec<SystemOp>,
        candidate_txs: Vec<SignedPasskeyTx>,
    ) -> Result<FinalizedPublicBlock, String> {
        let prepared = self.prepare_simplex_block_with_randao(
            proposer_account,
            height,
            timestamp_unix_ms,
            view_round,
            block_entropy,
            randao_pair,
            system_ops,
            candidate_txs,
        )?;
        let (blk, _) = self.finalize_prepared_simplex_block(prepared, None)?;
        Ok(blk)
    }

    /// Deterministically replays a witness-pruned [`StoredCanonicalBlock`] (`RFC-004` §3.3),
    /// reproducing `state_root`, `pending_syscalls_root`, `ct_mmb_root`, `block_state_root`, and
    /// `header_hash` bit-for-bit without `DetachedWitnessBundle`.
    pub fn prepare_replay_canonical_block(
        &mut self,
        canonical: &StoredCanonicalBlock,
    ) -> Result<(FinalizedPublicBlock, PreparedSimplexBlock), String> {
        let recorded = canonical.to_witness_free_ledger_block()?;
        verify_block_body_and_invariants_with_clock(&recorded, None, self.genesis_unix_ms)?;
        if recorded.block_mmb_root != self.header_log_frontier.root_hash() {
            return Err("REPLAY_LINKAGE: parent header log root mismatch".into());
        }
        if recorded.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if recorded.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: canonical block #{} does not link to current head",
                recorded.height
            ));
        }
        if recorded.gateway_fee.is_some() {
            if self.threshold_accounting.signed_genesis {
                return Err("signed genesis forbids standalone fee blocks".into());
            }
            // Standalone gateway heights may skip idle slots. stage_fee_block
            // verifies the recorded height and time via next_block_slot.
        } else {
            self.check_simplex_parent_child_linkage(recorded.height, recorded.timestamp_unix_ms)?;
        }
        let done = self.pending_system_ops.len();
        if recorded.system_ops.len() < done
            || recorded.system_ops[..done] != self.pending_system_ops[..]
        {
            return Err(
                "REPLAY_DIVERGED: pending system operations are not a prefix of canonical block's"
                    .into(),
            );
        }
        let mut dirty = DirtyStateTracker::default();
        let mut seal_inputs = self.with_simplex_ops(
            recorded.system_ops[done..].to_vec(),
            &mut dirty,
            true,
            |chain, dirty| {
                if let Some(fee) = &recorded.gateway_fee {
                    return chain
                        .stage_fee_block(
                            recorded.pos_seal.proposer_account,
                            fee.clone(),
                            None,
                            Some(&recorded),
                            Some(dirty),
                        )
                        .map(|(inputs, _)| inputs);
                }
                chain.execute_tx_block_stage123_inner(
                    recorded.pos_seal.proposer_account,
                    recorded.txs.clone(),
                    Some(&recorded),
                    None,
                    None,
                    Some(dirty),
                    None,
                    None,
                    true,
                    canonical.header.settled_strong_beacon.as_ref(),
                )
            },
        )?;
        if *canonical.header.latest_strong_beacon != self.latest_strong_beacon
            || canonical.header.latest_strong_beacon_round != self.latest_strong_beacon_round
            || canonical.header.settled_strong_beacon.as_ref() != self.beacon_settlement_at(recorded.height)
        {
            return Err("REPLAY_DIVERGED: canonical beacon header mismatch".into());
        }
        seal_inputs.canonical_header_digest = Some(canonical.header.simplex_digest());
        let drained_ops = std::mem::take(&mut self.pending_system_ops);
        for idx in 0..done {
            dirty.pending_sysop_indices.insert(idx as u64);
        }
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        let pending_syscalls_root = hash_digest_list(
            b"QTN-PENDING-SYSCALLS-V3|",
            &self
                .pending_syscalls
                .iter()
                .map(QueuedThresholdSyscall::digest)
                .collect::<Vec<_>>(),
        );
        let total_active_stake_uqtn = self.total_active_stake_uqtn();
        let total_gas_supply = self.total_gas_supply;
        let delta = self.build_state_delta_from_dirty(dirty);
        let prepared = PreparedSimplexBlock {
            seal_inputs,
            system_ops: drained_ops,
            simplex_view_round: Some(canonical.pos_seal.view_round),
            delta,
            pending_syscalls_root,
            total_active_stake_uqtn,
            total_gas_supply,
            standalone_fallback_commitments: None,
        };
        Ok((recorded, prepared))
    }

    /// Two-phase wrapper executing witness-free [`Self::prepare_replay_canonical_block`] followed by
    /// [`Self::finalize_replayed_simplex_block`].
    pub fn replay_canonical_block(
        &mut self,
        canonical: &StoredCanonicalBlock,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let (recorded, prepared) = self.prepare_replay_canonical_block(canonical)?;
        let delta =
            self.finalize_replayed_simplex_block(prepared, &recorded, external_commitments)?;
        Ok((recorded, delta))
    }

    /// Deterministically verifies and applies a Simplex-finalized block in standalone single-host mode.
    pub fn replay_simplex_block(&mut self, blk: &FinalizedPublicBlock) -> Result<(), String> {
        if blk.gateway_fee.is_some() {
            if self.threshold_accounting.signed_genesis {
                return Err("signed genesis forbids standalone fee blocks".into());
            }
            verify_block_body_and_invariants(blk, None)?;
            if blk.chain_id != self.chain_id {
                return Err("REPLAY_LINKAGE: chain_id mismatch".into());
            }
            if blk.prev_block_hash != self.last_block_header_hash {
                return Err(format!(
                    "REPLAY_LINKAGE: block #{} does not link to the current head",
                    blk.height
                ));
            }
            let done = self.pending_system_ops.len();
            if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
                return Err(
                    "REPLAY_DIVERGED: pending system operations are not a prefix of the block's"
                        .into(),
                );
            }
            for op in &blk.system_ops[done..] {
                self.apply_system_op(op.clone())?;
            }
            let fee = blk.gateway_fee.clone().unwrap();
            self.execute_fee_block(blk.pos_seal.proposer_account, fee, None, Some(blk))?;
            return Ok(());
        }
        let prepared = self.prepare_replay_simplex_block(blk)?;
        self.finalize_replayed_simplex_block(prepared, blk, None)?;
        Ok(())
    }

    /// Transaction-block state transition shared by live production (`replay = None`) and
    /// replay (height, timestamp, entropy and syscall receipts taken from the recorded block).
    fn execute_tx_block(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<FinalizedPublicBlock, String> {
        let seal_inputs =
            self.execute_tx_block_stage123(proposer_account, candidate_txs, replay, None, None)?;
        let system_ops = std::mem::take(&mut self.pending_system_ops);
        self.height = seal_inputs.new_height;
        self.last_block_timestamp_ms = seal_inputs.timestamp_unix_ms;
        self.seal_block_with_commitments(seal_inputs, system_ops, replay, None, None)
    }

    #[inline(never)]
    fn execute_tx_block_stage123(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        dirty_out: Option<&mut DirtyStateTracker>,
    ) -> Result<BlockSealInputs, String> {
        self.execute_tx_block_stage123_inner(
            proposer_account,
            candidate_txs,
            replay,
            simplex_slot,
            None,
            dirty_out,
            None,
            None,
            false,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn retire_failed_strong_beacon_round(
        &self,
        master_key_id: Option<crate::threshold::Id>,
        round: u64,
        enqueued_height: u64,
        frozen_seed_set_root: Option<crate::threshold::Id>,
        new_height: u64,
        timestamp_unix_ms: u64,
        effective_slot: u64,
        staged_accounts: &OverlayMap<'_, AccountId, PasskeyAccountState>,
        staged_beacon_buffer: &mut OverlayMap<'_, (u64, AccountId), BeaconSeedCommitmentRecord>,
        staged_beacon_entries: &mut OverlayMap<'_, Hash256, BeaconNamespaceEntry>,
        tx_dirty: &mut DirtyStateTracker,
        staged_latest_strong_beacon: Hash256,
        staged_latest_strong_beacon_round: &mut u64,
        staged_active_round_start_height: &mut u64,
        staged_active_round_start_slot: &mut u64,
    ) {
        let round_commits: Vec<BeaconSeedCommitmentRecord> = staged_beacon_buffer
            .iter()
            .filter(|((r, _), _)| *r == round)
            .map(|(_, rec)| rec.clone())
            .collect();
        let seed_set_root = frozen_seed_set_root
            .map(|id| *id)
            .unwrap_or_else(|| {
                let refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                    round_commits.iter().map(|r| (&r.contributor, r)).collect();
                compute_beacon_seed_set_root(round, &refs)
            });
        for rec in &round_commits {
            let key = (round, rec.contributor);
            staged_beacon_buffer.remove(&key);
            tx_dirty.beacon_buffer.insert(key);
        }
        let min_contributors = self.max_beacon_seed_contributors_on(staged_accounts) as u32;
        let bkey = beacon_round_state_key(round);
        if !staged_beacon_entries.contains_key(&bkey) {
            staged_beacon_entries.insert(
                bkey,
                BeaconNamespaceEntry::StrongBeacon {
                    strong_beacon: StrongBeaconRecord {
                        round,
                        target_height: enqueued_height,
                        resolved_height: new_height,
                        resolved_timestamp_unix_ms: timestamp_unix_ms,
                        contributor_count: 0,
                        beacon_output: ByteArray::new(staged_latest_strong_beacon),
                        sk_digest: ByteArray::new([0u8; 32]),
                        slashed_contributors: Vec::new(),
                        weak: true,
                        min_contributors,
                        seed_set_root: ByteArray::new(seed_set_root),
                        master_key_id,
                    },
                },
            );
            tx_dirty.beacon_entries.insert(bkey);
        }
        if round > *staged_latest_strong_beacon_round {
            *staged_latest_strong_beacon_round = round;
        }
        *staged_active_round_start_height = new_height;
        *staged_active_round_start_slot = effective_slot;
    }

    #[allow(clippy::too_many_arguments)]
    fn credit_vetkd_challenge_refund_received_gas(
        genesis_unix_ms: u64,
        new_height: u64,
        call_id: u64,
        caller_account: AccountId,
        error: &'static str,
        staged_accounts: &mut OverlayMap<'_, AccountId, PasskeyAccountState>,
        staged_gas_rate: &mut GasRateState,
        staged_total_gas_supply: &mut u64,
        block_gas_refunded: &mut u64,
        delivered_receipts: &mut Vec<ThresholdSyscallReceipt>,
        dirty_accounts: &mut BTreeSet<AccountId>,
        payer: AccountId,
        refunded: u64,
        enqueued_height: u64,
    ) -> Result<(), String> {
        let acct = staged_accounts
            .get_mut(&payer)
            .ok_or("refund payer missing")?;
        acct.received_gas = acct
            .received_gas
            .checked_add(refunded)
            .ok_or("refund overflow")?;
        acct.received_gas
            .checked_add(acct.minted_gas)
            .ok_or("payer gas overflow")?;
        *staged_total_gas_supply = staged_total_gas_supply
            .checked_add(refunded)
            .ok_or("gas supply overflow")?;
        *block_gas_refunded = block_gas_refunded
            .checked_add(refunded)
            .ok_or("block refund overflow")?;
        delivered_receipts.push(ThresholdSyscallReceipt::SyscallFailed {
            call_id,
            completed_height: new_height,
            caller_account,
            debited_account: payer,
            error: error.to_string(),
            refunded_gas: refunded,
        });
        dirty_accounts.insert(payer);
        let open_h = staged_gas_rate.window_open_height.max(if genesis_unix_ms == 0 {
            staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
        } else {
            0
        });
        if enqueued_height > 0 && enqueued_height >= open_h {
            staged_gas_rate.window_gas_consumed = staged_gas_rate
                .window_gas_consumed
                .checked_sub(refunded)
                .ok_or("refund exceeds window consumption")?;
        }
        Ok(())
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn execute_tx_block_stage123_inner(
        &mut self,
        proposer_account: AccountId,
        candidate_txs: Vec<SignedPasskeyTx>,
        replay: Option<&FinalizedPublicBlock>,
        simplex_slot: Option<(u64, u64, Hash256, u64)>,
        simplex_randao: Option<(Hash256, Hash256)>,
        mut dirty_out: Option<&mut DirtyStateTracker>,
        mut stage4_undo_out: Option<&mut Option<Stage4OverlayUndo>>,
        mut filter_ctx: Option<&mut Stage12FilterContext>,
        witness_free_replay: bool,
        replay_settlement: Option<&StrongBeaconRecord>,
    ) -> Result<BlockSealInputs, String> {
        if replay.is_none() && simplex_slot.is_none() {
            self.check_unjournaled_mutation_before_step();
        }
        let (new_height, timestamp_unix_ms, mut block_entropy) = match simplex_slot {
            Some((h, ts, ent, _)) => (h, ts, ent),
            None => self.next_block_slot(None, replay)?,
        };
        let (effective_slot, emission_slots) = if self.genesis_unix_ms > 0 {
            let prev_ts = if self.last_block_timestamp_ms == 0 {
                self.genesis_unix_ms
            } else {
                self.last_block_timestamp_ms
            };
            (
                wall_slot(self.genesis_unix_ms, timestamp_unix_ms),
                wall_slot_emission_slots(self.genesis_unix_ms, prev_ts, timestamp_unix_ms),
            )
        } else {
            (new_height, emission_slots(self.height, new_height))
        };
        let prev_block_hash = self
            .finalized_chain
            .last()
            .map(FinalizedPublicBlock::header_hash)
            .unwrap_or(self.last_block_header_hash);

        // =========================================================================
        // STAGE 1: Execute ALL candidate_txs against zero-clone Copy-on-Write Overlays!
        // =========================================================================
        let mut staged_accounts = OverlayMap::new(&self.accounts);
        let mut staged_delegations = OverlayMap::new(&self.delegations);
        let mut staged_smt = CertRegistryOverlay::new(&self.cert_registry);
        let mut staged_cert_owners = OverlayMap::new(&self.cert_owners);
        let mut staged_identities = OverlayMap::new(&self.identity_registry);
        let mut staged_beacon_buffer = OverlayMap::new(&self.beacon_buffer);
        let mut staged_beacon_entries = OverlayMap::new(&self.beacon_entries);
        let mut staged_latest_strong_beacon = self.latest_strong_beacon;
        let mut staged_latest_strong_beacon_round = self.latest_strong_beacon_round;
        let mut staged_active_round_start_height = self.active_beacon_round_start_height;
        let mut staged_active_round_start_slot = self.active_beacon_round_start_slot;
        let mut tx_dirty = DirtyStateTracker::default();
        let mut staged_used_dacme = OverlayMap::new(&self.used_dacme_attestations);
        let expired_dacme: Vec<Hash256> = staged_used_dacme
            .iter()
            .filter(|(_, &exp)| exp < new_height)
            .map(|(&d, _)| d)
            .collect();
        for d in expired_dacme {
            staged_used_dacme.remove(&d);
            tx_dirty.dacme_attestations.insert(d);
        }
        let mut staged_l2_signers = OverlayMap::new(&self.l2_signers);
        use crate::threshold_history::{EvidenceRecord, Record};
        // `History` uses persistent `rpds::RedBlackTreeMapSync` (`O(1)` Arc root clone).
        let mut staged_history = self.threshold_history.clone();
        staged_history.expire(new_height, &mut tx_dirty.threshold_history);
        let mut staged_committee_epochs = OverlayMap::new(&self.committee_epochs);
        let mut staged_processed_fraud_proofs = OverlaySet::new(&self.processed_fraud_proofs);
        let mut staged_next_call_id = self.next_call_id;
        let simplex = dirty_out.is_some();
        if self.threshold_accounting.signed_genesis && !simplex {
            return Err("signed genesis requires Simplex".into());
        }
        let mut accounting = self.threshold_accounting.clone();
        if !simplex && accounting.vetkd_policy.is_some() {
            return Err("vetKD reservation policy requires Simplex".into());
        }
        let provided_randao = simplex_randao.or_else(|| {
            replay.and_then(|b| {
                let r = *b.pos_seal.randao_reveal;
                let c = *b.pos_seal.next_randao_commit;
                (r != [0u8; 32] || c != [0u8; 32]).then_some((r, c))
            })
        });
        let (randao_reveal, next_randao_commit, next_fast_beacon) =
            self.verify_or_derive_randao_on_staged(
                &mut staged_accounts,
                Some(&mut tx_dirty.accounts),
                proposer_account,
                new_height,
                &mut block_entropy,
                staged_latest_strong_beacon,
                provided_randao,
                replay.is_some(),
                accounting.signed_genesis,
                simplex,
            )?;
        // `R2-TB-05`, `R2-TB-06`, `B09`: Stamp (live) or strictly verify (replay/Simplex) block
        // height and timestamp on any pending `AnchorTimestampDigest` / `ArchivePublicTimelockKey`.
        Self::reconcile_block_time_system_ops(
            &mut self.pending_system_ops,
            &mut staged_beacon_entries,
            Some(&mut tx_dirty.beacon_entries),
            new_height,
            timestamp_unix_ms,
            next_fast_beacon,
            staged_latest_strong_beacon,
            replay.is_some() || simplex,
        )?;
        let mut specs = BTreeMap::new();
        let mut staged_rewards = RewardLedgerOverlay::new(&self.staking_rewards);
        // Block time: stamped into revocation dates (never taken from transaction payloads).
        let block_time_utc = format_x509_time_from_unix(timestamp_unix_ms / 1_000);
        let mut staged_gas_rate = self.gas_rate.clone();
        let mut staged_ema = self.emission_ema.clone();
        let mut staged_reserve_votes = OverlayMap::new(&self.reserve_rate_votes);
        let mut staged_total_gas_supply = self.total_gas_supply;
        let mut delivered_receipts = Vec::new();
        let mut block_gas_refunded = 0u64;
        // A skipped terminal slot settles before rate rollover and before
        // any candidate transaction can observe the payer or the serial.
        if simplex {
            let mut expired_beacons = Vec::new();
            for call in &self.pending_syscalls {
                let e = call.execution().ok_or("missing execution")?;
                if new_height <= e.context.expires_at_height {
                    continue;
                }
                if let Some(round) = e.beacon_round {
                    expired_beacons.push((round, call.enqueued_height(), e.beacon_seed_set_root));
                }
                call.validate_pending(&self.chain_id, &accounting, &self.ica_transcript.pk_bytes)?;
                accounting.settle_vetkd(e)?;
                let payer = e.debited_account;
                let refund = call.refundable_gas()?;
                if refund != 0 {
                    let account = staged_accounts
                        .get_mut(&payer)
                        .ok_or("missing refund payer")?;
                    account.received_gas = account
                        .received_gas
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    account
                        .received_gas
                        .checked_add(account.minted_gas)
                        .ok_or("payer gas overflow")?;
                    staged_total_gas_supply = staged_total_gas_supply
                        .checked_add(refund)
                        .ok_or("gas supply overflow")?;
                    block_gas_refunded = block_gas_refunded
                        .checked_add(refund)
                        .ok_or("refund overflow")?;
                    let open_h = staged_gas_rate.window_open_height.max(
                        if self.genesis_unix_ms == 0 {
                            staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                        } else {
                            0
                        },
                    );
                    if e.context.enqueued_height >= open_h {
                        staged_gas_rate.window_gas_consumed = staged_gas_rate
                            .window_gas_consumed
                            .checked_sub(refund)
                            .ok_or("refund exceeds window consumption")?;
                    }
                    tx_dirty.accounts.insert(payer);
                }
                if let QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } = call {
                    if !serial_be.is_empty() {
                        let key = cert_smt_key(&self.ica_ski, serial_be);
                        staged_cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(key);
                        if staged_smt.records.get(&key).is_some_and(|r| {
                            r.status
                                == (CertLifecycleStatus::PendingIssuance {
                                    call_id: call.call_id(),
                                })
                        }) {
                            staged_smt.revoke_certificate_at(
                                &key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty.ct_events.push(staged_smt.records[&key].clone());
                        }
                    }
                }
                tx_dirty.syscalls.insert(call.call_id());
                delivered_receipts.push(ThresholdSyscallReceipt::Expired {
                    call_id: call.call_id(),
                    completed_height: new_height,
                    caller_account: call.caller_account(),
                    debited_account: payer,
                    refunded_gas: refund,
                });
            }
            // Decide once, after all overdue holds and refunds have settled.
            // Even the records for expired rounds use this block's policy.
            accounting.begin_vetkd_block(new_height, &self.pending_syscalls)?;
            for (round, enqueued_height, seed_set_root) in expired_beacons {
                self.retire_failed_strong_beacon_round(
                    accounting.active_vetkd_master(),
                    round,
                    enqueued_height,
                    seed_set_root,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            }
        }
        let vote_median = Self::reserve_vote_median_overlay(
            &staged_accounts,
            &staged_delegations,
            &staged_reserve_votes,
        );
        staged_gas_rate.advance_to_slot_at_height_with_reserve(
            effective_slot,
            new_height,
            staged_total_gas_supply,
            vote_median,
        );
        let active_rate = staged_gas_rate.mint_rate_uqtn;
        let active_reserve = staged_gas_rate.reserve_rate_uqtn;

        let mut newly_queued_syscalls: Vec<QueuedThresholdSyscall> = Vec::new();
        let mut applied_txs: Vec<SignedPasskeyTx> = Vec::with_capacity(candidate_txs.len());

        let mut block_gas_minted = 0u64;
        let mut block_gas_consumed = 0u64;
        let mut block_gas_mint_burned_uqtn = 0u64;
        let mut block_slashed_uqtn = 0u64;
        let mut block_slash_burned_uqtn = 0u64;
        let verifier = Plonky3ReshareProofVerifier;

        let mut payers = BTreeMap::new();
        let mut block_submitted_beacon_rounds: BTreeSet<u64> = BTreeSet::new();
        let user_count = candidate_txs.len();
        let mut inputs: Vec<_> = candidate_txs.into_iter().map(|tx| (tx, None)).collect();
        for op in &self.pending_system_ops {
            match op {
                SystemOp::EnqueueGatewayOrder { order } => {
                    if !simplex
                        || !matches!(
                            order.request.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        )
                    {
                        return Err("invalid gateway order".into());
                    }
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                SystemOp::SubmitBeaconSeed { round, account, .. } => {
                    if simplex && *account != proposer_account {
                        return Err(format!(
                            "BEACON_SEED_ACCOUNT_MUST_MATCH_PROPOSER: seed contributor {} != block proposer {}",
                            account, proposer_account
                        ));
                    }
                    // `R2-TB-01`: Enforce frozen collection window against the EXACT executing
                    // `(new_height, effective_slot)` on proposer system ops as well!
                    if self.is_beacon_round_frozen_at(*round, new_height, effective_slot) {
                        return Err(format!(
                            "BEACON_ROUND_COLLECTION_FROZEN: proposer beacon seed for round {} submitted at/after trigger height {} / slot {}",
                            round, new_height, effective_slot
                        ));
                    }
                    block_submitted_beacon_rounds.insert(*round);
                }
                _ => {}
            }
        }
        let candidate_orders_for_filter: Vec<crate::threshold::GatewayOrder> =
            if let Some(ref mut fc) = filter_ctx {
                let orders = std::mem::take(&mut fc.candidate_gateway_orders);
                for order in &orders {
                    inputs.push((order.request.clone(), order.fee.clone()));
                }
                orders
            } else {
                Vec::new()
            };

        let preverified_inputs = (!witness_free_replay && inputs.len() >= 4)
            .then(|| self.preverify_stage1_inputs_parallel(&inputs));
        let mut mutated_cred_accounts: BTreeSet<AccountId> = BTreeSet::new();
        let mut accepted_ordinal: usize = 0;
        let mut stage1_new_vetkd_count: u64 = 0;
        let (mut filter_active_user_syscalls, mut filter_active_vetkd_callers) =
            if filter_ctx.is_some() {
                let mut cnt = 0usize;
                let mut callers = BTreeSet::new();
                for q in &self.pending_syscalls {
                    let Some(e) = q.execution() else { continue };
                    if new_height > e.context.expires_at_height {
                        continue;
                    }
                    if e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none() {
                        cnt += 1;
                        if matches!(q, QueuedThresholdSyscall::VetKdDerive { .. }) {
                            callers.insert(q.caller_account());
                        }
                    }
                }
                (cnt, callers)
            } else {
                (0, BTreeSet::new())
            };
        let mut filter_pending_refunds_by_payer: BTreeMap<AccountId, u64> = BTreeMap::new();
        let mut filter_pending_refund_total: u64 = 0;
        if filter_ctx.is_some() {
            for q in &self.pending_syscalls {
                let Some(e) = q.execution() else { continue };
                if new_height > e.context.expires_at_height || q.paid_gas() == 0 {
                    continue;
                }
                if let Ok(r) = q.refundable_gas() {
                    if r > 0 {
                        let entry = filter_pending_refunds_by_payer
                            .entry(e.debited_account)
                            .or_insert(0);
                        *entry = entry.saturating_add(r);
                        filter_pending_refund_total = filter_pending_refund_total.saturating_add(r);
                    }
                }
            }
        }

        let mut block_dirty = tx_dirty;
        for (input_idx, (mut tx, fee)) in inputs.into_iter().enumerate() {
            let pv = preverified_inputs.as_ref().map(|v| &v[input_idx]);
            let is_filtering = filter_ctx.is_some();
            let is_user_tx = input_idx < user_count;
            let expected_nonce_at_attempt = staged_accounts
                .get(&tx.sender)
                .map_or(0, |a| a.tx_nonce)
                .saturating_add(1);
            let tx_digest_cached = pv
                .map(|p| p.tx_digest)
                .unwrap_or_else(|| tx.signing_digest());

            let may_mutate_accounting = matches!(
                tx.payload,
                SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                    | SystemPrimitivePayload::RespondReshareComplaint { .. }
                    | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                    | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
            );
            if is_filtering {
                staged_accounts.begin_savepoint();
                staged_delegations.begin_savepoint();
                staged_smt.begin_savepoint();
                staged_cert_owners.begin_savepoint();
                staged_identities.begin_savepoint();
                staged_beacon_buffer.begin_savepoint();
                staged_beacon_entries.begin_savepoint();
                staged_used_dacme.begin_savepoint();
                staged_l2_signers.begin_savepoint();
                staged_committee_epochs.begin_savepoint();
                staged_processed_fraud_proofs.begin_savepoint();
                staged_rewards.begin_savepoint();
                staged_reserve_votes.begin_savepoint();
            }
            let prev_history = is_filtering.then(|| staged_history.clone());
            let prev_next_call_id = staged_next_call_id;
            let prev_accounting = (is_filtering && may_mutate_accounting).then(|| accounting.clone());
            let prev_gas_rate = is_filtering.then(|| staged_gas_rate.clone());
            let prev_total_gas_supply = staged_total_gas_supply;
            let prev_block_gas = (
                block_gas_minted,
                block_gas_consumed,
                block_gas_mint_burned_uqtn,
                block_gas_refunded,
                block_slashed_uqtn,
                block_slash_burned_uqtn,
            );
            let prev_newly_queued_len = newly_queued_syscalls.len();
            let prev_delivered_len = delivered_receipts.len();
            let prev_beacon_round_present = match &tx.payload {
                SystemPrimitivePayload::SubmitBeaconSeed { beacon_round, .. } => {
                    Some((*beacon_round, block_submitted_beacon_rounds.contains(beacon_round)))
                }
                _ => None,
            };

            let tx_for_record = is_user_tx.then(|| tx.clone());
            let cred_mutated_accounts: Option<[Option<AccountId>; 2]> = match &tx.payload {
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RevokePasskey { .. } => Some([Some(tx.sender), None]),
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    Some([Some(tx.sender), Some(*new_account_id)])
                }
                _ => None,
            };
            let syscall_kind = match &tx.payload {
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                | SystemPrimitivePayload::DeriveVetKdByKey { .. } => Some(true),
                SystemPrimitivePayload::RequestThresholdX509Cert { .. } => Some(false),
                _ => None,
            };
            let tx_sender = tx.sender;
            let tx_nonce = tx.nonce;
            let tx_index = accepted_ordinal;

            let step_res: Result<(DirtyStateTracker, AccountId, u64), String> = (|| {
                let mut tx_dirty = DirtyStateTracker::default();
                if !is_user_tx
                    && (!simplex
                        || !matches!(
                            tx.payload,
                            SystemPrimitivePayload::CallAppVaultDerive { .. }
                                | SystemPrimitivePayload::CallTimelockDerive { .. }
                                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                                | SystemPrimitivePayload::DeriveVetKdByKey { .. }
                                | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                        ))
                {
                    return Err("invalid gateway order".into());
                }
                if is_filtering && simplex {
                    if let Some(is_vetkd) = syscall_kind {
                        new_height
                            .checked_add(crate::threshold::TTL)
                            .ok_or("threshold deadline overflow")?;
                        if filter_active_user_syscalls + 1 > crate::threshold::MAX_PENDING {
                            return Err("threshold backlog full".into());
                        }
                        if is_vetkd {
                            if accounting.master.retired
                                || accounting
                                    .master
                                    .used
                                    .saturating_add(stage1_new_vetkd_count)
                                    >= accounting.master.limit
                            {
                                return Err("MASTER_EXHAUSTED".into());
                            }
                            if filter_active_vetkd_callers.contains(&tx.sender) {
                                return Err("vetKD order already pending for caller".into());
                            }
                        }
                    }
                }
                Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged_accounts,
                    &mutated_cred_accounts,
                    &tx,
                    pv.and_then(|p| p.tx_sig_ok),
                    witness_free_replay,
                )?;

            // Preserve the compact signed payload in tx_for_record and the
            // fee receipt. Expand only the local, authenticated execution copy.
            if let SystemPrimitivePayload::DeriveVetKdByKey {
                master_key_id, scope, sub_identity, transport,
            } = &tx.payload {
                if !simplex || !accounting.vetkd_active() {
                    return Err("MASTER_NOT_READY".into());
                }
                if *master_key_id != accounting.master.master_key_id {
                    return Err("UNKNOWN_MASTER".into());
                }
                let tpk = transport.resolve_legacy(&self.chain_id, scope, sub_identity)?;
                tx.payload = SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    scope: scope.clone(), sub_identity: sub_identity.clone(), tpk,
                    dacme_attestations: Vec::new(),
                };
            }
            let gas_cost = match &tx.payload {
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::RotateOrAddPasskey { .. }
                | SystemPrimitivePayload::RevokePasskey { .. }
                | SystemPrimitivePayload::SetGuardianRecovery { .. }
                | SystemPrimitivePayload::RegisterAccount { .. }
                | SystemPrimitivePayload::TransferQtn { .. }
                | SystemPrimitivePayload::BondStake { .. }
                | SystemPrimitivePayload::BurnQtnForGas { .. }
                | SystemPrimitivePayload::TransferGas { .. }
                | SystemPrimitivePayload::SetReserveGasRateVote { .. }
                | SystemPrimitivePayload::DelegateStake { .. }
                | SystemPrimitivePayload::UndelegateStake { .. }
                | SystemPrimitivePayload::InitiateUnbond { .. }
                | SystemPrimitivePayload::ClaimUnbonded
                | SystemPrimitivePayload::ClaimStakingRewards
                | SystemPrimitivePayload::RegisterL2Signer { .. }
                | SystemPrimitivePayload::ProposeCommitteeRotation { .. }
                | SystemPrimitivePayload::SubmitReshareDealing { .. }
                | SystemPrimitivePayload::FileReshareComplaint { .. }
                | SystemPrimitivePayload::RespondReshareComplaint { .. }
                | SystemPrimitivePayload::AdvanceResharePhase { .. }
                | SystemPrimitivePayload::CommitResharedEpoch { .. }
                | SystemPrimitivePayload::ActivateResharedEpoch { .. }
                | SystemPrimitivePayload::SubmitSigningFraudProof { .. }
                | SystemPrimitivePayload::OpenSigningDispute { .. }
                | SystemPrimitivePayload::RespondSigningDispute { .. }
                | SystemPrimitivePayload::FinalizeSigningDispute { .. }
                | SystemPrimitivePayload::ReplenishVetKdPerturbationPool { .. }
                | SystemPrimitivePayload::ChallengeDeliveredVetKd { .. }
                | SystemPrimitivePayload::SubmitVetKdDisputeProof { .. }
                | SystemPrimitivePayload::FinalizeVetKdChallenge { .. }
                | SystemPrimitivePayload::AnchorTimestampDigest { .. } => GAS_COST_LIGHT_STATE,
                SystemPrimitivePayload::SubmitBeaconSeed { .. } => GAS_COST_BEACON_SEED,
                SystemPrimitivePayload::RegisterMtcCert { shortlived, .. } => {
                    if *shortlived {
                        GAS_COST_MTC_SHORTLIVED
                    } else {
                        GAS_COST_MTC_ENTRY
                    }
                }
                SystemPrimitivePayload::RevokeCert { .. } => GAS_COST_REVOCATION,
                SystemPrimitivePayload::CallAppVaultDerive { .. }
                | SystemPrimitivePayload::CallTimelockDerive { .. }
                | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => GAS_COST_PQ_VETKD,
                SystemPrimitivePayload::RequestThresholdX509Cert { shortlived, .. } => {
                    if *shortlived {
                        GAS_COST_THRESHOLD_X509_SHORTLIVED
                    } else {
                        GAS_COST_THRESHOLD_X509
                    }
                }
            };
            let next_block_gas = block_gas_consumed
                .checked_add(gas_cost)
                .ok_or("block gas overflow")?;
            if next_block_gas > MAX_BLOCK_GAS {
                return Err(format!(
                    "BLOCK_GAS_LIMIT_EXCEEDED: block gas {} exceeds max {}",
                    next_block_gas, MAX_BLOCK_GAS
                ));
            }

            if accounting.signed_genesis {
                match &tx.payload {
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                    | SystemPrimitivePayload::CallTimelockDerive { .. }
                    | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. } => {
                        accounting.require_active(
                            staged_committee_epochs.get(&ThresholdKeySlot::VetKd),
                            ThresholdKeySlot::VetKd,
                        )?;
                    }
                    SystemPrimitivePayload::RequestThresholdX509Cert { .. } => {
                        accounting.require_active(
                            staged_committee_epochs.get(&ThresholdKeySlot::Ica),
                            ThresholdKeySlot::Ica,
                        )?;
                    }
                    SystemPrimitivePayload::OpenSigningDispute { .. }
                    | SystemPrimitivePayload::RespondSigningDispute { .. }
                    | SystemPrimitivePayload::FinalizeSigningDispute { .. } => {
                        return Err("legacy dispute disabled".into())
                    }
                    SystemPrimitivePayload::SubmitSigningFraudProof { evidence, .. } => {
                        let proof: crate::committee::SigningFraudEvidence =
                            qtn_zk::threshold::decode(
                                evidence,
                                crate::committee::MAX_SIGNING_FRAUD_EVIDENCE_BYTES,
                            )?;
                        if !matches!(
                            proof,
                            crate::committee::SigningFraudEvidence::L1ConsensusEquivocation { .. }
                        ) {
                            return Err("use epoch-bound threshold evidence".into());
                        }
                    }
                    _ => {}
                }
            }
            let payer = if let Some(proof) = &fee {
                Self::verify_passkey_auth_stage1(
                    &self.chain_id,
                    &staged_accounts,
                    &mutated_cred_accounts,
                    proof,
                    pv.and_then(|p| p.fee_preverified.and_then(|(_, s)| s)),
                    witness_free_replay,
                )?;
                let SystemPrimitivePayload::AuthorizeThresholdFee {
                    order_digest,
                    max_gas,
                    valid_until,
                } = &proof.payload
                else {
                    return Err("invalid threshold payer authorization".into());
                };
                if proof.sender == tx.sender
                    || **order_digest != tx_digest_cached
                    || *max_gas < gas_cost
                    || *valid_until < new_height
                {
                    return Err("invalid or expired fee consent".into());
                }
                proof.sender
            } else {
                tx.sender
            };
            if simplex
                && matches!(
                    tx.payload,
                    SystemPrimitivePayload::CallAppVaultDerive { .. }
                        | SystemPrimitivePayload::CallTimelockDerive { .. }
                        | SystemPrimitivePayload::DeriveVetKdIdentityKey { .. }
                        | SystemPrimitivePayload::RequestThresholdX509Cert { .. }
                )
            {
                let fee_digest_opt = match (&fee, pv.and_then(|p| p.fee_preverified)) {
                    (_, Some((fd, _))) => Some(ByteArray::new(fd)),
                    (Some(f), None) => Some(ByteArray::new(f.signing_digest())),
                    (None, None) => None,
                };
                let receipt = qtn_zk::threshold::hash(
                    "FeeReceipt",
                    &(
                        payer,
                        gas_cost,
                        new_height,
                        new_height / GAS_RATE_WINDOW_BLOCKS,
                        ByteArray::new(tx_digest_cached),
                        fee_digest_opt,
                    ),
                )?;
                payers.insert(staged_next_call_id, (payer, ByteArray::new(receipt)));
            }
            // Pre-validate contract / business invariants before debiting energy/QTN
            let mut x509_valid_through = u64::MAX;
            let mut caa_valid_through_secs = u64::MAX;
            let mut x509_signer_quorum: Vec<NodeId> = Vec::new();
            let mut verified_verdict = None;
            let mut verified_vetkd_challenge_verdict: Option<crate::threshold_history::Verdict> =
                None;
            let mut verified_vetkd_refund_due = false;
            let mut rotation_id = None;
            let mut verified_deal_proof_digest: Option<[u8; 32]> = None;
            let mut verified_complaint_replay: Option<bool> = None;
            let mut verified_open_dispute: Option<SigningDisputeSession> = None;
            let mut verified_fraud_proof_key: Option<(ThresholdKeySlot, u64, u32, AccountId)> =
                None;
            match &tx.payload {
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { header_evidence } => {
                    verified_verdict = Some(crate::threshold_history::FraudEvidence::verify(
                        &self.chain_id,
                        new_height,
                        &staged_history,
                        header_evidence,
                    )?);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    validate_vetkd_identity_suffix(identity_suffix)?;
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    if new_height < *unlock_height {
                        return Err(format!(
                            "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                            new_height, unlock_height
                        ));
                    }
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    validate_vetkd_request(&self.vetkd_mpk, &enforced_scope, &bound_id, ciphertext, tpk)?;
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    scope,
                    sub_identity,
                    tpk,
                    dacme_attestations,
                } => {
                    let norm_sub =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(scope, sub_identity);
                    validate_vetkd_identity_suffix(norm_sub)?;
                    let _ = self.vetkd_mpk.master_key_id()?;
                    tpk.validate()
                        .map_err(|e| format!("INVALID_TRANSPORT_PUBLIC_KEY: {e}"))?;
                    match scope {
                        VetKdIdentityScope::AccountPrivate { owner } => {
                            if owner.is_system_reserved() || *owner != tx.sender {
                                return Err(format!(
                                    "VETKD_UNAUTHORIZED_ACCOUNT_SCOPE: sender {} != AccountPrivate owner {}",
                                    tx.sender, owner
                                ));
                            }
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: AccountPrivate scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                        }
                        VetKdIdentityScope::VerifiedDomain { identity_uri } => {
                            if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                                return Err(format!(
                                    "DACME_REJECTED: at most {} attestations per transaction",
                                    MAX_DACME_ATTESTATIONS_PER_TX
                                ));
                            }
                            self.enforce_active_dacme_signatures_valid(
                                dacme_attestations,
                                pv,
                                witness_free_replay,
                            )?;
                            let quorum = self.dacme_quorum();
                            let tpk_bytes = cbor2::to_canonical_vec(tpk)
                                .map_err(|e| format!("ENCODE_TPK_FAILED: {e}"))?;
                            let tpk_sha256: Hash256 =
                                <Sha256 as sha2::Digest>::digest(&tpk_bytes).into();
                            let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                            let fresh: Vec<_> = dacme_attestations
                                .iter()
                                .filter(|a| {
                                    !accounting.signed_genesis
                                        || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                                })
                                .cloned()
                                .collect();
                            authorize_vetkd_verified_domain_extraction_at_time(
                                &staged_identities,
                                &staged_smt.records,
                                identity_uri,
                                tx.sender,
                                new_height,
                                timestamp_unix_ms / 1_000,
                                !dacme_attestations.is_empty(),
                                |host| {
                                    let (ids, used_pairs) = self
                                        .collect_valid_dacme_attestations_preverified(
                                            &staged_used_dacme,
                                            host,
                                            &tpk_sha256,
                                            tx.sender,
                                            new_height,
                                            &fresh,
                                            pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                            witness_free_replay,
                                        );
                                    if ids.len() >= quorum {
                                        consumed_for_tx.extend(used_pairs);
                                        Ok(())
                                    } else {
                                        Err(format!(
                                            "DACME_QUORUM_REQUIRED: {}/{} fresh tpk-bound attestations from distinct dACME attestors",
                                            ids.len(),
                                            quorum
                                        ))
                                    }
                                },
                            )?;
                            for (d, exp) in consumed_for_tx {
                                staged_used_dacme.insert(d, exp);
                                tx_dirty.dacme_attestations.insert(d);
                            }
                        }
                        VetKdIdentityScope::TimeLock { unlock_height } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLock scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            if new_height < *unlock_height {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current block #{} < required unlock_height #{}",
                                    new_height, unlock_height
                                ));
                            }
                        }
                        VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                            if !dacme_attestations.is_empty() {
                                return Err(
                                    "VETKD_UNEXPECTED_DACME_EVIDENCE: TimeLockUnixSec scope does not accept dACME attestations"
                                        .into(),
                                );
                            }
                            let now_secs = timestamp_unix_ms / 1_000;
                            if now_secs < *unlock_unix_secs {
                                return Err(format!(
                                    "TIMELOCK_LOCKED: current BFT UTC {} < required unlock_unix_secs {}",
                                    now_secs, unlock_unix_secs
                                ));
                            }
                            // `R2-TB-05`, `B18`: Deduplicate public UTC timelock derivations
                            // on-chain so an attacker cannot repeatedly extract the same public
                            // key or drain the epoch perturbation pool.
                            if norm_sub.is_empty()
                                || norm_sub == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let enforced_scope =
                                    scope.canonical_scope_for_chain(&self.chain_id);
                                let (pub_tpk, _) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        &enforced_scope,
                                        norm_sub,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = timelock_utc_state_key(*unlock_unix_secs);
                                    if staged_beacon_entries.contains_key(&tl_key) {
                                        return Err(format!(
                                            "TIMELOCK_ALREADY_ARCHIVED: public UTC timelock {} is already permanently archived in NS_BEACON",
                                            unlock_unix_secs
                                        ));
                                    }
                                    let dup_pending = self
                                        .pending_syscalls
                                        .iter()
                                        .chain(newly_queued_syscalls.iter())
                                        .any(|q| {
                                            matches!(
                                                q,
                                                QueuedThresholdSyscall::VetKdDerive {
                                                    enforced_scope: q_scope,
                                                    identity: q_id,
                                                    tpk: q_tpk,
                                                    ..
                                                } if q_scope == &enforced_scope
                                                    && q_id == norm_sub
                                                    && q_tpk == &pub_tpk
                                            )
                                        });
                                    if dup_pending {
                                        return Err(format!(
                                            "TIMELOCK_DERIVATION_ALREADY_PENDING: public UTC timelock {} derivation is already in flight",
                                            unlock_unix_secs
                                        ));
                                    }
                                }
                            }
                        }
                        VetKdIdentityScope::BeaconRound { .. } => {
                            return Err(
                                "VETKD_RESERVED_BEACON_SCOPE: BeaconRound keys are extracted exclusively by L1 StrongBeacon consensus"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    validate_credential_addition(
                        &staged_accounts[&tx.sender],
                        new_cred,
                        *enable_pq_lock,
                    )?;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = &staged_accounts[&tx.sender];
                    if !acct.credentials.contains_key(cred_id) {
                        return Err(format!("credential '{}' does not exist on account", cred_id));
                    }
                    if acct.credentials.len() <= 1 {
                        return Err(
                            "LOCKOUT_GUARD: cannot revoke the last remaining Passkey credential"
                                .into(),
                        );
                    }
                    if acct.pq_lock {
                        let remaining_pq = acct
                            .credentials
                            .iter()
                            .filter(|(k, c)| {
                                k.as_str() != cred_id.as_str()
                                    && c.alg == CosePasskeyAlg::MlDsa65PostQuantum
                            })
                            .count();
                        if remaining_pq == 0 {
                            return Err(
                                "LOCKOUT_GUARD: cannot revoke the last COSE -49 ML-DSA-65 credential while pq_lock is enabled"
                                    .into(),
                            );
                        }
                    }
                }
                SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
                    if let Some(g) = guardian_account {
                        if *g == tx.sender {
                            return Err("guardian_account cannot be self".into());
                        }
                        if g.is_system_reserved() {
                            return Err(
                                "ACCOUNT_ID_SYSTEM_RESERVED: guardian_account cannot be a system reserved account"
                                    .into(),
                            );
                        }
                        if !staged_accounts.contains_key(g) {
                            return Err("guardian_account must be an existing registered account".into());
                        }
                    }
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    derivation_nonce,
                    initial_pop,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                } => {
                    validate_passkey_credential(initial_cred)?;
                    verify_user_account_derivation(
                        *new_account_id,
                        initial_cred.alg,
                        &initial_cred.public_key_bytes,
                        *derivation_nonce,
                    )
                    .map_err(|e| e.to_string())?;
                    if staged_accounts.contains_key(new_account_id) {
                        return Err("ACCOUNT_ID_ALREADY_EXISTS: new_account_id is already registered".into());
                    }
                    if *pq_lock && initial_cred.alg != CosePasskeyAlg::MlDsa65PostQuantum {
                        return Err(
                            "cannot enable pq_lock on new account without COSE -49 ML-DSA-65 credential"
                                .into(),
                        );
                    }
                    if !witness_free_replay && !pv.is_some_and(|p| p.reg_pop_ok) {
                        verify_account_registration_pop(
                            &self.chain_id,
                            *new_account_id,
                            *derivation_nonce,
                            initial_cred,
                            *pq_lock,
                            initial_pop,
                        )?;
                    }
                    initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("initial account funding overflow")?;
                }
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    if *amount_uqtn == 0 {
                        return Err("bond amount must be > 0".into());
                    }
                }
                SystemPrimitivePayload::BurnQtnForGas {
                    recipient,
                    gas_amount,
                    ..
                } => {
                    if *gas_amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: gas_amount must be > 0".into());
                    }
                    if recipient.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot mint Gas into a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(recipient) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    if *amount == 0 {
                        return Err("INVALID_GAS_AMOUNT: transfer amount must be > 0".into());
                    }
                    if *to == tx.sender {
                        return Err("INVALID_GAS_TRANSFER: cannot transfer Gas to self".into());
                    }
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer Gas to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    if *reserve_rate_uqtn < MIN_GAS_MINT_RATE_UQTN
                        || *reserve_rate_uqtn > MAX_GAS_MINT_RATE_UQTN
                    {
                        return Err(format!(
                            "INVALID_RESERVE_RATE_VOTE: reserve_rate_uqtn {} outside [{}, {}]",
                            reserve_rate_uqtn, MIN_GAS_MINT_RATE_UQTN, MAX_GAS_MINT_RATE_UQTN
                        ));
                    }
                    let eff_stake = Self::effective_validator_stake_on(
                        &staged_accounts,
                        staged_delegations.iter(),
                        &tx.sender,
                    );
                    if eff_stake == 0 {
                        return Err(
                            "INSUFFICIENT_VALIDATOR_STAKE: sender must have self-bonded or delegated stake > 0 to vote on reserve gas rate"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    if *amount_uqtn == 0 {
                        return Err("delegation amount must be > 0".into());
                    }
                    if validator_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot delegate stake to a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(validator_account) {
                        return Err("validator_account must be a registered account".into());
                    }
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    let cur = staged_delegations
                        .get(&(tx.sender, *validator_account))
                        .copied()
                        .unwrap_or(0);
                    if *amount_uqtn == 0 || cur < *amount_uqtn {
                        return Err(format!(
                            "invalid undelegate amount: requested {}, delegated {}",
                            amount_uqtn, cur
                        ));
                    }
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = &staged_accounts[&tx.sender];
                    if *amount_uqtn == 0 || acct.locked_bond_uqtn < *amount_uqtn {
                        return Err("invalid unbond amount".into());
                    }
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    let pending = staged_rewards
                        .pending
                        .get(&tx.sender)
                        .and_then(StakingRewardBalance::total)
                        .unwrap_or(0);
                    if pending == 0 {
                        return Err("NO_STAKING_REWARDS: nothing to claim".into());
                    }
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = &staged_accounts[&tx.sender];
                    if acct.unbonding_uqtn == 0 {
                        return Err("no unbonding balance to claim".into());
                    }
                    // `B05`: Keep unbonding stake locked while the account has an unsettled
                    // `StrongBeacon` seed commitment in `NS_BEACON_BUF` so garbage commitments
                    // cannot evade 1% slashing by withdrawing stake before settlement.
                    if [
                        staged_latest_strong_beacon_round,
                        staged_latest_strong_beacon_round.saturating_add(1),
                    ]
                    .into_iter()
                    .any(|r| staged_beacon_buffer.contains_key(&(r, tx.sender)))
                    {
                        return Err(
                            "BEACON_SEED_UNSETTLED_BOND_LOCKED: cannot claim unbonded stake while a StrongBeacon seed commitment is pending settlement"
                                .into(),
                        );
                    }
                    if self.genesis_unix_ms > 0 {
                        if timestamp_unix_ms < acct.unbond_unlock_unix_ms {
                            return Err(format!(
                                "UNBOND_COOLDOWN_ACTIVE: unlocks at BFT UTC {} ms (current {} ms)",
                                acct.unbond_unlock_unix_ms, timestamp_unix_ms
                            ));
                        }
                    } else if new_height < acct.unbond_unlock_height {
                        return Err(format!(
                            "UNBOND_COOLDOWN_ACTIVE: unlocks at block #{} (current #{})",
                            acct.unbond_unlock_height, new_height
                        ));
                    }
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let owner = staged_cert_owners
                        .get(serial_be.as_ref())
                        .ok_or("certificate serial not found")?;
                    if *owner != tx.sender {
                        return Err("UNAUTHORIZED_REVOCATION: caller does not own certificate".into());
                    }
                    validate_subscriber_revocation_reason(*reason_code)?;
                    if !revocation_utc.is_empty() && parse_x509_time(revocation_utc).is_none() {
                        return Err(
                            "INVALID_REVOCATION_TIME: revocation_utc must be empty or an RFC 5280 UTCTime/GeneralizedTime (the kernel stamps the block time)"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    dacme_attestations,
                    ..
                } => {
                    if !simplex && *profile != crate::x509::CertProfile::EndEntityTlsServer {
                        return Err("identity profiles require Simplex".into());
                    }
                    let (mut dns, mut mail, mut uris) =
                        (dns_sans.clone(), email_sans.clone(), uri_sans.clone());
                    crate::orders::canonical_sans(&mut dns, &mut mail, &mut uris)?;
                    let required = crate::orders::required_domains(*profile, &dns, &mail, &uris)?;
                    if required.is_empty() && !dacme_attestations.is_empty() {
                        return Err("unexpected domain evidence".into());
                    }
                    for uri in &uris {
                        authorize_identity_claim(&staged_identities, uri, tx.sender, |host| {
                            if required.iter().any(|d| d == host) {
                                Ok(())
                            } else {
                                Err("unproven DNS identity".into())
                            }
                        })?;
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme_attestations,
                        pv,
                        witness_free_replay,
                    )?;
                    ml_dsa_65::PublicKey::try_from_bytes(**subject_pk)
                        .map_err(|_| "malformed subject ML-DSA-65 PK")?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(subject_pk)).into();
                    // Each SAN needs its own attestor quorum. Attestors only corroborate domain
                    // control; they do not become the signers.
                    // Select the same witnesses for the height and wall-clock cutoffs.
                    // An otherwise valid but stale attestation must not extend either one.
                    let caa_evidence: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|att| {
                            !accounting.signed_genesis
                                || att.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let quorum = self.dacme_quorum();
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    for raw_dom in &required {
                        let dom = raw_dom.to_lowercase();
                        if !is_safe_acme_dns_identifier(&dom) {
                            return Err(format!("invalid DNS SAN '{}'", raw_dom));
                        }
                        let (valid_ids, used_pairs) = self
                            .collect_valid_dacme_attestations_preverified(
                                &staged_used_dacme,
                                &dom,
                                &spki_sha256,
                                tx.sender,
                                new_height,
                                &caa_evidence,
                                pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                witness_free_replay,
                            );
                        if valid_ids.len() < quorum {
                            return Err(format!(
                                "DACME_QUORUM_REQUIRED: domain '{}' has only {}/{} fresh account-bound attestations from distinct dACME attestors",
                                dom,
                                valid_ids.len(),
                                quorum
                            ));
                        }
                        let mut selected = used_pairs.clone();
                        selected.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                        x509_valid_through = x509_valid_through.min(
                            selected
                                .get(quorum.saturating_sub(1))
                                .ok_or("DACME_QUORUM_REQUIRED")?
                                .1,
                        );
                        if accounting.signed_genesis {
                            let cutoffs: BTreeMap<_, _> = caa_evidence
                                .iter()
                                .map(|a| {
                                    (a.digest(), a.caa_valid_through(timestamp_unix_ms / 1000))
                                })
                                .collect();
                            for (digest, _) in selected.iter().take(quorum) {
                                caa_valid_through_secs = caa_valid_through_secs.min(
                                    cutoffs
                                        .get(digest)
                                        .copied()
                                        .flatten()
                                        .ok_or("CAA_EXPIRED")?,
                                );
                            }
                        }
                        consumed_for_tx.extend(used_pairs);
                    }
                    crate::orders::subject_common_name(common_name, &dns, &uris)?;
                    for (d, exp) in consumed_for_tx {
                        staged_used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                    // The ICA committee signs, chosen independently of which attestors answered
                    // (as for CRLs and MTC certificates). This is the PREFERRED quorum: at
                    // execution `p2p_threshold_sign` swaps unreachable members for live replicas.
                    x509_signer_quorum = (1..=self.ica_transcript.threshold as u32).collect();
                }
                SystemPrimitivePayload::TransferQtn { to, .. } => {
                    if to.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot transfer QTN to ZERO or a system reserved account"
                                .into(),
                        );
                    }
                    if !staged_accounts.contains_key(to) {
                        return Err(
                            "recipient account must be registered with a Passkey credential first"
                                .into(),
                        );
                    }
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    dacme_attestations,
                    spki_der,
                    ..
                } => {
                    if let Some(ref raw_spki) = spki_der {
                        let (_alg_tlv, actual_sha256, _ski) =
                            crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                        if actual_sha256 != **spki_sha256 {
                            return Err(
                                "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256".into(),
                            );
                        }
                    }
                    if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                        return Err(format!(
                            "DACME_REJECTED: at most {} attestations per transaction",
                            MAX_DACME_ATTESTATIONS_PER_TX
                        ));
                    }
                    self.enforce_active_dacme_signatures_valid(
                        dacme_attestations,
                        pv,
                        witness_free_replay,
                    )?;
                    let quorum = self.dacme_quorum();
                    let mut consumed_for_tx: Vec<(Hash256, u64)> = Vec::new();
                    let fresh: Vec<_> = dacme_attestations
                        .iter()
                        .filter(|a| {
                            !accounting.signed_genesis
                                || a.caa_valid_through(timestamp_unix_ms / 1000).is_some()
                        })
                        .cloned()
                        .collect();
                    let authority = authorize_identity_claim(
                        &staged_identities,
                        identity_uri,
                        tx.sender,
                        |host| {
                            let (ids, used_pairs) = self
                                .collect_valid_dacme_attestations_preverified(
                                    &staged_used_dacme,
                                    host,
                                    spki_sha256,
                                    tx.sender,
                                    new_height,
                                    &fresh,
                                    pv.and_then(|p| p.valid_dacme_digests.as_ref()),
                                    witness_free_replay,
                                );
                            if ids.len() >= quorum {
                                consumed_for_tx.extend(used_pairs);
                                Ok(())
                            } else {
                                Err(format!(
                                    "DACME_QUORUM_REQUIRED: {}/{} fresh account-bound attestations from distinct dACME attestors",
                                    ids.len(),
                                    quorum
                                ))
                            }
                        },
                    )?;
                    if *root_track == RootTrack::PublicCqrpCompliant
                        && !matches!(authority, crate::identity::IdentityAuthority::Dns(_))
                    {
                        return Err(
                            "MTC_TRACK_A_DNS_REQUIRED: Track A Public WebPKI log accepts only DNS-authority identities"
                                .into(),
                        );
                    }
                    for (d, exp) in consumed_for_tx {
                        staged_used_dacme.insert(d, exp);
                        tx_dirty.dacme_attestations.insert(d);
                    }
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    let acct = &staged_accounts[&tx.sender];
                    if acct.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN {
                        return Err(format!(
                            "L2_SIGNER_BOND_REQUIRED: need >= {} uQTN locked_bond_uqtn, have {}",
                            MIN_L2_SIGNER_BOND_UQTN, acct.locked_bond_uqtn
                        ));
                    }
                    if let Some(existing) = staged_l2_signers.get(&tx.sender) {
                        if !existing.active {
                            return Err(
                                "L2_SIGNER_JAILED_AFTER_SLASH: slashed L2 signer cannot self-reactivate"
                                    .into(),
                            );
                        }
                        // Complaint replay re-encapsulates to the registered `kem_ek`, and signed
                        // shares / disputes / delayed fraud proofs verify under `auth_pk`: both
                        // stay fixed while serving, joining a reshare, participating in an open
                        // signing dispute, or within the 28-day post-departure / unbonding window.
                        let keys_changed =
                            existing.auth_pk != *auth_pk || existing.kem_ek != *kem_ek;
                        let serving_or_disputed = staged_committee_epochs.values().any(|st| {
                            st.members.values().any(|a| *a == tx.sender)
                                || st.pending_reshare.as_ref().is_some_and(|s| {
                                    s.target_members.values().any(|a| *a == tx.sender)
                                })
                                || st.active_signing_disputes.values().any(|d| {
                                    d.signer_accounts.values().any(|a| *a == tx.sender)
                                })
                        });
                        let unbond_still_locked = if self.genesis_unix_ms > 0 {
                            timestamp_unix_ms < acct.unbond_unlock_unix_ms
                        } else {
                            new_height < acct.unbond_unlock_height
                        };
                        let cooldown_locked = new_height < existing.key_lock_until_height
                            || (acct.unbonding_uqtn > 0 && unbond_still_locked);
                        if keys_changed && (serving_or_disputed || cooldown_locked) {
                            return Err(
                                "L2_SIGNER_KEYS_LOCKED: auth_pk / kem_ek cannot change while serving, in an active dispute, or during the post-exit cooldown"
                                    .into(),
                            );
                        }
                    }
                    ml_dsa_65::PublicKey::try_from_bytes(**auth_pk)
                        .map_err(|_| "INVALID_L2_AUTH_PK: malformed ML-DSA-65 public key")?;
                    validate_ml_kem_768_ek(kem_ek)?;
                    validate_endpoint_hint(endpoint_hint)?;
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    accounting.require_active(Some(state), *key_slot)?;
                    if state.pending_reshare.is_some() {
                        return Err("RESHARE_ALREADY_IN_PROGRESS".into());
                    }
                    if !state.members.values().any(|&a| a == tx.sender)
                        || !staged_l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged_accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err(
                            "UNAUTHORIZED_ROTATION: caller is not an active member of this committee"
                                .into(),
                        );
                    }
                    state
                        .epoch
                        .checked_add(1)
                        .ok_or("committee epoch overflow")?;
                    validate_committee_membership_for_slot(*key_slot, target_members, *new_threshold)?;
                    if let Some(c) = consent {
                        let seq = accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        let eligible = stake_checked_members(
                            state.members.values().chain(target_members.values()),
                            &staged_l2_signers,
                            &staged_accounts,
                        );
                        let r = crate::threshold::Roster {
                            state,
                            registrations: &eligible,
                        };
                        rotation_id = Some(c.verify(
                            &self.chain_id,
                            seq,
                            &r,
                            target_members,
                            *new_threshold,
                        )?);
                    } else if accounting.signed_genesis
                        || (*key_slot == ThresholdKeySlot::VetKd
                            && (simplex || !state.pairwise_seed_commitments.is_empty()))
                    {
                        return Err("rotation quorum and joining votes required".into());
                    } else {
                        let seq = accounting
                            .rotation_seq
                            .get(key_slot)
                            .copied()
                            .unwrap_or(0)
                            .checked_add(1)
                            .ok_or("rotation sequence overflow")?;
                        rotation_id = Some(state.simulation_rotation_id(
                            &self.chain_id,
                            seq,
                            target_members,
                            *new_threshold,
                        )?);
                    }
                    for &member_acct in target_members.values() {
                        let reg = staged_l2_signers.get(&member_acct).ok_or_else(|| {
                            format!("TARGET_NOT_L2_SIGNER: {} is not registered", member_acct)
                        })?;
                        if !reg.active {
                            return Err(format!(
                                "TARGET_L2_SIGNER_INACTIVE: {} was ejected/slashed",
                                member_acct
                            ));
                        }
                        let acct = staged_accounts
                            .get(&member_acct)
                            .ok_or("target L2 signer account missing")?;
                        if acct.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN {
                            return Err(format!(
                                "TARGET_L2_BOND_TOO_LOW: {} has {} < {} uQTN",
                                member_acct, acct.locked_bond_uqtn, MIN_L2_SIGNER_BOND_UQTN
                            ));
                        }
                    }
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    deal_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Dealing { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected Dealing".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_DEALING_DEADLINE_EXPIRED".into());
                    }
                    let expected_acct = state
                        .members
                        .get(dealer_id)
                        .ok_or("UNKNOWN_RESHARE_DEALER")?;
                    if *expected_acct != tx.sender
                        || !staged_l2_signers.get(&tx.sender).is_some_and(|r| r.active)
                        || staged_accounts
                            .get(&tx.sender)
                            .is_none_or(|a| a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN)
                    {
                        return Err("UNAUTHORIZED_DEALER: sender does not own dealer_id".into());
                    }
                    if session.dealings.contains_key(dealer_id) {
                        return Err("DUPLICATE_RESHARE_DEALING".into());
                    }
                    let old_comm = state
                        .share_commitments
                        .get(dealer_id)
                        .ok_or("MISSING_OLD_SHARE_COMMITMENT")?;
                    let digest = verifier.verify_deal_proof(
                        rid,
                        *key_slot,
                        state.epoch,
                        session.target_epoch,
                        *dealer_id,
                        old_comm,
                        session.target_threshold,
                        &session.target_members,
                        subshare_commitments,
                        ciphertext_digests,
                        deal_proof,
                    )?;
                    verified_deal_proof_digest = Some(digest);
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    dealer_id,
                    receiver_id,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::ComplaintWindow { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_COMPLAINT_WINDOW_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged_l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged_accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_COMPLAINANT: sender does not own receiver_id".into());
                    }
                    if !session.qualified_dealers.contains(dealer_id) {
                        return Err("DEALER_NOT_QUALIFIED".into());
                    }
                    if session
                        .complaints
                        .iter()
                        .any(|c| c.dealer_id == *dealer_id && c.receiver_id == *receiver_id)
                    {
                        return Err("DUPLICATE_RESHARE_COMPLAINT".into());
                    }
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    kem_seed_m,
                    ciphertext_bytes,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    if !matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. }) {
                        return Err("RESHARE_WRONG_PHASE: expected ComplaintWindow".into());
                    }
                    let dealer_id = state
                        .members
                        .iter()
                        .find_map(|(&id, &acct)| (acct == tx.sender).then_some(id))
                        .ok_or("UNAUTHORIZED_DEALER_RESPONSE: sender not in old committee")?;
                    let complaint = session
                        .complaints
                        .iter()
                        .find(|c| {
                            c.dealer_id == dealer_id
                                && c.receiver_id == *receiver_id
                                && !c.resolved
                        })
                        .ok_or("NO_OPEN_COMPLAINT_FOR_DEALER_AND_RECEIVER")?;
                    if new_height > complaint.response_deadline_height {
                        return Err("COMPLAINT_RESPONSE_DEADLINE_EXPIRED".into());
                    }
                    let dealing = session
                        .dealings
                        .get(&dealer_id)
                        .ok_or("DEALING_MISSING_FOR_COMPLAINT")?;
                    let committed_d = dealing
                        .subshare_commitments
                        .get(receiver_id)
                        .ok_or("MISSING_SUBSHARE_COMMITMENT")?;
                    let committed_ct = dealing
                        .ciphertext_digests
                        .get(receiver_id)
                        .ok_or("MISSING_CIPHERTEXT_DIGEST")?;
                    let receiver_acct = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("MISSING_RECEIVER_ACCOUNT")?;
                    let receiver_reg = staged_l2_signers
                        .get(receiver_acct)
                        .ok_or("RECEIVER_L2_REGISTRATION_MISSING")?;
                    // Deterministically replay FIPS 203 ML-KEM-768.Encaps_internal + AEAD + Poseidon2.
                    let replay_valid = verifier.replay_kem_complaint(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        dealer_id,
                        *receiver_id,
                        committed_d,
                        committed_ct,
                        session
                            .transport_keys
                            .get(receiver_id)
                            .unwrap_or(&receiver_reg.kem_ek),
                        kem_seed_m,
                        ciphertext_bytes,
                    )?;
                    verified_complaint_replay = Some(replay_valid);
                }
                SystemPrimitivePayload::AdvanceResharePhase {
                    rotation_id: rid,
                    key_slot,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    let transition_due = match session.phase {
                        CommitteeEpochPhase::Dealing { deadline_height }
                        | CommitteeEpochPhase::Accumulating { deadline_height }
                        | CommitteeEpochPhase::SelfTest { deadline_height } => {
                            new_height > deadline_height
                        }
                        CommitteeEpochPhase::ComplaintWindow { deadline_height } => {
                            let overdue_complaint = session.complaints.iter().any(|c| {
                                !c.resolved && new_height > c.response_deadline_height
                            });
                            let window_closed_clean = new_height > deadline_height
                                && session.complaints.iter().all(|c| c.resolved);
                            overdue_complaint || window_closed_clean
                        }
                    };
                    if !transition_due {
                        return Err("RESHARE_PHASE_NOT_DUE: deadline has not elapsed yet".into());
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    receiver_id,
                    new_share_commitment,
                    acc_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::Accumulating { deadline_height } = session.phase
                    else {
                        return Err("RESHARE_WRONG_PHASE: expected Accumulating".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_ACCUMULATE_DEADLINE_EXPIRED".into());
                    }
                    let expected_receiver = session
                        .target_members
                        .get(receiver_id)
                        .ok_or("UNKNOWN_RESHARE_RECEIVER")?;
                    if staged_l2_signers.get(&tx.sender).is_none_or(|r| !r.active)
                        || staged_accounts.get(&tx.sender).is_none_or(|a| {
                            !a.is_l2_signer || a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN
                        })
                    {
                        return Err("ineligible reshare receiver".into());
                    }
                    if *expected_receiver != tx.sender {
                        return Err("UNAUTHORIZED_ACCUMULATOR: sender does not own receiver_id".into());
                    }
                    if session.new_share_commitments.contains_key(receiver_id) {
                        return Err("DUPLICATE_RESHARE_COMMITMENT".into());
                    }
                    let mut qualified_d = BTreeMap::new();
                    for &d_id in &session.qualified_dealers {
                        let d_rec = session
                            .dealings
                            .get(&d_id)
                            .ok_or("MISSING_QUALIFIED_DEALING")?;
                        let d_val = d_rec
                            .subshare_commitments
                            .get(receiver_id)
                            .ok_or("MISSING_QUALIFIED_SUBSHARE")?;
                        qualified_d.insert(d_id, **d_val);
                    }
                    verifier.verify_accumulate_proof(
                        rid,
                        *key_slot,
                        session.target_epoch,
                        *receiver_id,
                        &qualified_d,
                        new_share_commitment,
                        acc_proof,
                    )?;
                }
                SystemPrimitivePayload::ActivateResharedEpoch {
                    rotation_id: rid,
                    key_slot,
                    target_epoch,
                    test_msg_sig,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_SLOT_NOT_INITIALIZED")?;
                    let session = state
                        .pending_reshare
                        .as_ref()
                        .ok_or("NO_ACTIVE_RESHARE_SESSION")?;
                    if session.rotation_id != Some(*rid) {
                        return Err("RESHARE_ROTATION_MISMATCH".into());
                    }
                    if session.target_epoch != *target_epoch {
                        return Err("RESHARE_EPOCH_MISMATCH".into());
                    }
                    let CommitteeEpochPhase::SelfTest { deadline_height } = session.phase else {
                        return Err("RESHARE_WRONG_PHASE: expected SelfTest".into());
                    };
                    if new_height > deadline_height {
                        return Err("RESHARE_SELFTEST_DEADLINE_EXPIRED".into());
                    }
                    for account in session.target_members.values() {
                        if staged_l2_signers.get(account).is_none_or(|r| !r.active)
                            || staged_accounts
                                .get(account)
                                .is_none_or(|a| a.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN)
                        {
                            return Err("candidate ineligible at activation".into());
                        }
                    }
                    if *key_slot == ThresholdKeySlot::VetKd
                        && (simplex || !state.pairwise_seed_commitments.is_empty())
                    {
                        let next =
                            crate::threshold::candidate(state, session.rotation_id, new_height)?;
                        crate::threshold::pair_version_root(&next)?;
                    }
                    let committee_regs = member_registrations_raw(
                        state.members.values().chain(session.target_members.values()),
                        &staged_l2_signers,
                    );
                    if accounting.signed_genesis {
                        crate::threshold::TestTarget::check_pass(
                            &self.chain_id,
                            &accounting,
                            state,
                            &committee_regs,
                            new_height,
                            test_msg_sig,
                        )?;
                    } else {
                        verifier.verify_selftest_signature(
                            *key_slot,
                            session.target_epoch,
                            session.target_threshold,
                            &session.target_members,
                            &committee_regs,
                            &state.public_key_bytes,
                            &session.test_message_digest,
                            test_msg_sig,
                        )?;
                    }
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    culprit_account,
                    evidence,
                } => {
                    if culprit_account.is_system_reserved() {
                        return Err(
                            "ACCOUNT_ID_SYSTEM_RESERVED: cannot slash a system pool account".into(),
                        );
                    }
                    let key = fraud_proof_replay_key(
                        *key_slot,
                        *bundle_id,
                        *slot_idx,
                        *culprit_account,
                        evidence,
                    )?;
                    if staged_processed_fraud_proofs.contains(&key) {
                        return Err("DUPLICATE_FRAUD_PROOF: already processed".into());
                    }
                    verified_fraud_proof_key = Some(key);
                    let acct = staged_accounts
                        .get(culprit_account)
                        .ok_or("culprit account missing")?;
                    let slashable = acct
                        .locked_bond_uqtn
                        .checked_add(acct.unbonding_uqtn)
                        .ok_or("slashable stake overflow")?;
                    if slashable == 0 {
                        return Err("NO_SLASHABLE_STAKE: culprit has zero bonded/unbonding stake".into());
                    }
                    let committee_state = staged_committee_epochs.get(key_slot);
                    let lookup_fn = |a: &AccountId| staged_l2_signers.get(a);
                    if let Some(reg) = staged_l2_signers.get(culprit_account) {
                        verify_signing_fraud_evidence_full(
                            *key_slot,
                            *bundle_id,
                            *slot_idx,
                            Some(*culprit_account),
                            &reg.auth_pk,
                            committee_state,
                            Some(&lookup_fn),
                            evidence,
                        )?;
                    } else {
                        // L1-only validators without an L2 signer registration can still be
                        // slashed for attributable ML-DSA-65 evidence under any active ML-DSA-65
                        // credential bound to `culprit_account`.
                        let mut verified_any = false;
                        let mut last_err = "UNKNOWN_L2_SIGNER: culprit is not registered".to_string();
                        for cred in acct.credentials.values() {
                            if cred.alg == CosePasskeyAlg::MlDsa65PostQuantum {
                                if let Ok(pk_arr) =
                                    <[u8; PK_BYTES]>::try_from(cred.public_key_bytes.as_ref())
                                {
                                    match verify_signing_fraud_evidence_full(
                                        *key_slot,
                                        *bundle_id,
                                        *slot_idx,
                                        Some(*culprit_account),
                                        &pk_arr,
                                        committee_state,
                                        Some(&lookup_fn),
                                        evidence,
                                    ) {
                                        Ok(()) => {
                                            verified_any = true;
                                            break;
                                        }
                                        Err(e) => last_err = e,
                                    }
                                }
                            }
                        }
                        if !verified_any {
                            return Err(last_err);
                        }
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    signer_set,
                    tbs_der,
                    w1_encoded,
                    nonce_commitments,
                    signed_bundles,
                } => {
                    if matches!(key_slot, ThresholdKeySlot::VetKd) {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: SignDisputeAir applies only to ML-DSA-65 slots"
                                .into(),
                        );
                    }
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    if state
                        .active_signing_disputes
                        .contains_key(&(*bundle_id, *slot_idx))
                    {
                        return Err("SIGNING_DISPUTE_EXISTS: dispute already open for slot".into());
                    }
                    validate_signer_set(signer_set, state.threshold)?;
                    if nonce_commitments.len() != signer_set.len()
                        || signed_bundles.len() != signer_set.len()
                    {
                        return Err(
                            "SIGNING_DISPUTE_REJECTED: nonce_commitments/signed_bundles size mismatch"
                                .into(),
                        );
                    }
                    let pk_arr: [u8; PK_BYTES] = state
                        .public_key_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| "INVALID_COMMITTEE_PK: expected 1,952 B ML-DSA-65 PK")?;
                    let w1_arr: [u8; W1_BYTES] = w1_encoded
                        .as_ref()
                        .try_into()
                        .map_err(|_| "SIGNING_DISPUTE_REJECTED: w1_encoded must be 768 bytes")?;
                    let signed_w1_digest = slot_w1_digest(&w1_arr);
                    let expected_manifest_digest = slot_nonce_manifest_digest(
                        *bundle_id,
                        *slot_idx,
                        &w1_arr,
                        nonce_commitments,
                    );
                    let expected_signers: BTreeSet<NodeId> = signer_set.iter().copied().collect();
                    let mut seen = BTreeSet::new();
                    let mut z_sum = [Poly::ZERO; L];
                    let mut submitted_masked_z: BTreeMap<NodeId, [WirePoly; L]> = BTreeMap::new();
                    let mut snap_share_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
                    let mut snap_signer_accounts: BTreeMap<NodeId, AccountId> = BTreeMap::new();
                    let mut snap_signer_auth_pks: BTreeMap<NodeId, ByteArray<PK_BYTES>> =
                        BTreeMap::new();
                    for &id in signer_set {
                        let Some(acct) = state.members.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} not in active committee",
                                id
                            ));
                        };
                        let Some(reg) = staged_l2_signers.get(acct) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} missing L2 registration",
                                id
                            ));
                        };
                        if !reg.active {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: NodeId {} is already inactive/slashed",
                                id
                            ));
                        }
                        let Some(&sh_com) = state.share_commitments.get(&id) else {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing share commitment for NodeId {}",
                                id
                            ));
                        };
                        if !nonce_commitments.contains_key(&id) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: missing nonce commitment for NodeId {}",
                                id
                            ));
                        }
                        snap_share_comms.insert(id, sh_com);
                        snap_signer_accounts.insert(id, *acct);
                        snap_signer_auth_pks.insert(id, reg.auth_pk);
                    }
                    for wb in signed_bundles {
                        if !expected_signers.contains(&wb.node_id) || !seen.insert(wb.node_id) {
                            return Err(
                                "SIGNING_DISPUTE_REJECTED: unexpected or duplicate signed bundle"
                                    .into(),
                            );
                        }
                        let acct = state.members[&wb.node_id];
                        let reg = &staged_l2_signers[&acct];
                        wb.verify_signature(
                            wb.node_id,
                            *bundle_id,
                            signer_set,
                            tbs_der,
                            &reg.auth_pk,
                        )?;
                        let sidx = *slot_idx as usize;
                        if sidx >= wb.masked_z_shares.len() {
                            return Err("SIGNING_DISPUTE_REJECTED: slot_idx out of bounds".into());
                        }
                        // Every signer in the quorum must agree on `w1`, its own `Y_i^(b,s)`, AND
                        // the full offline nonce-commitment manifest digest (locking every peer's
                        // `Y_j^(b,s)` to the offline preprocessing transcript so neither an accuser
                        // can frame an honest signer nor a malicious signer can forge `Y_i*` online).
                        if wb.slots_w1_digest.get(sidx).map(|d| **d) != Some(signed_w1_digest) {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: w1_encoded is not the commitment signed by NodeId {}",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_commitment.get(sidx) != nonce_commitments.get(&wb.node_id)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: nonce commitment for NodeId {} is not the one it signed",
                                wb.node_id
                            ));
                        }
                        if wb.slots_nonce_manifest_digest.get(sidx).map(|d| **d)
                            != Some(expected_manifest_digest)
                        {
                            return Err(format!(
                                "SIGNING_DISPUTE_REJECTED: offline nonce manifest for NodeId {} does not match quorum commitments",
                                wb.node_id
                            ));
                        }
                        let slot_wire = &wb.masked_z_shares[sidx];
                        for j in 0..L {
                            let p = slot_wire[j].try_to_poly()?;
                            z_sum[j] = z_sum[j].add(&p);
                        }
                        submitted_masked_z.insert(wb.node_id, slot_wire.clone());
                    }
                    // The reference protocol uses public-key agreement as a dispute
                    // filter. It provides no evidence against an individual signer.
                    let (rho, t1) = pk_decode(&pk_arr);
                    let a_hat = expand_a(&rho);
                    let tr = compute_tr(&pk_arr);
                    let mu = compute_mu(&tr, tbs_der, b"");
                    let c_tilde = compute_c_tilde(&mu, &w1_arr);
                    let c_poly = sample_in_ball(&c_tilde);
                    let az = mat_vec_mul(&a_hat, &z_sum);
                    let t1_shifted: [Poly; K] = core::array::from_fn(|k| {
                        Poly(core::array::from_fn(|n| {
                            mod_q((t1[k].0[n] as i64) << MLDSA_D)
                        }))
                    });
                    let w_prime: [Poly; K] = core::array::from_fn(|k| {
                        let ct = poly_mul(&c_poly, &t1_shifted[k]);
                        az[k].sub(&ct)
                    });
                    let r1 = high_bits_vec(&w_prime);
                    let expected_w1 = w1_decode(&w1_arr);
                    let adjacent = high_bits_adjacent_count(&r1, &expected_w1);
                    if adjacent >= HIGH_BITS_ADJACENT_MIN_COEFFS {
                        return Err(format!(
                            "SIGNING_DISPUTE_REJECTED: HighBits adjacent matches {}/1536 within honest envelope",
                            adjacent
                        ));
                    }
                    let c_tilde_arr: [u8; CTILDE_BYTES] = c_tilde;
                    verified_open_dispute = Some(SigningDisputeSession {
                        bundle_id: *bundle_id,
                        slot_idx: *slot_idx,
                        epoch: state.epoch,
                        signer_set: signer_set.clone(),
                        opened_height: new_height,
                        deadline_height: new_height.saturating_add(SIGNING_DISPUTE_WINDOW_BLOCKS),
                        challenge_c_tilde: ByteArray::new(c_tilde_arr),
                        share_commitments: snap_share_comms,
                        nonce_commitments: nonce_commitments.clone(),
                        submitted_masked_z,
                        exonerated: BTreeSet::new(),
                        submitted_openings: BTreeMap::new(),
                        signer_accounts: snap_signer_accounts,
                        signer_auth_pks: snap_signer_auth_pks,
                    });
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    sign_dispute_proof,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    if new_height > dispute.deadline_height {
                        return Err("SIGNING_DISPUTE_DEADLINE_PASSED".into());
                    }
                    if !dispute.signer_set.contains(node_id) {
                        return Err("NOT_A_DISPUTE_SIGNER".into());
                    }
                    if dispute.exonerated.contains(node_id) {
                        return Err("ALREADY_EXONERATED".into());
                    }
                    // The account that held `node_id` when the dispute opened (the committee may
                    // have rotated since).
                    let expected_acct = dispute
                        .signer_account(*node_id, &state.members)
                        .ok_or("SIGNER_NOT_IN_COMMITTEE")?;
                    if expected_acct != tx.sender {
                        return Err("SENDER_NOT_SIGNER_ACCOUNT".into());
                    }
                    let auth_pk = dispute
                        .signer_auth_pk(*node_id, staged_l2_signers.get(&expected_acct))
                        .ok_or("UNKNOWN_L2_SIGNER")?;
                    pairwise_opening.verify_signature(
                        *node_id,
                        *bundle_id,
                        *slot_idx,
                        &dispute.signer_set,
                        &auth_pk,
                    )?;
                    let mask_z = pairwise_opening.sum_mask_z()?;
                    let wire_mz = dispute
                        .submitted_masked_z
                        .get(node_id)
                        .ok_or("MISSING_SUBMITTED_MASKED_Z")?;
                    let mut masked_z = [Poly::ZERO; L];
                    for j in 0..L {
                        masked_z[j] = wire_mz[j].try_to_poly()?;
                    }
                    let lambdas = lagrange_coefficients(&dispute.signer_set);
                    let inv_lam = inv_mod_q(lambdas[node_id]);
                    let v_pub: [Poly; L] = core::array::from_fn(|j| {
                        masked_z[j].sub(&mask_z[j]).scale(inv_lam)
                    });
                    let c_poly = sample_in_ball(&dispute.challenge_c_tilde);
                    let share_com = dispute
                        .share_commitments
                        .get(node_id)
                        .ok_or("MISSING_SHARE_COMMITMENT")?;
                    let nonce_com = dispute
                        .nonce_commitments
                        .get(node_id)
                        .ok_or("MISSING_NONCE_COMMITMENT")?;
                    verify_sign_dispute_proof(
                        *key_slot,
                        dispute.epoch,
                        *bundle_id,
                        *node_id,
                        *slot_idx,
                        &c_poly,
                        &v_pub,
                        share_com,
                        nonce_com,
                        sign_dispute_proof,
                    )?;
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    let state = staged_committee_epochs
                        .get(key_slot)
                        .ok_or("COMMITTEE_NOT_INITIALIZED: unknown key_slot")?;
                    let dispute = state
                        .active_signing_disputes
                        .get(&(*bundle_id, *slot_idx))
                        .ok_or("NO_ACTIVE_SIGNING_DISPUTE")?;
                    // Responses are accepted up to and including `deadline_height`, so the
                    // dispute can only be finalized strictly after it (or once all are exonerated).
                    if new_height <= dispute.deadline_height
                        && dispute.exonerated.len() < dispute.signer_set.len()
                    {
                        return Err("SIGNING_DISPUTE_STILL_OPEN".into());
                    }
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let round_count = staged_beacon_buffer
                        .iter()
                        .filter(|((r, _), _)| *r == *beacon_round)
                        .count();
                    self.validate_beacon_seed_commitment_on(
                        &staged_accounts,
                        &staged_beacon_buffer,
                        round_count,
                        staged_latest_strong_beacon_round,
                        *beacon_round,
                        new_height,
                        effective_slot,
                        tx.sender,
                        ciphertext,
                        witness_free_replay,
                    )?;
                    block_submitted_beacon_rounds.insert(*beacon_round);
                }
                SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                    let tsa_key = tsa_digest_state_key(&**digest);
                    if staged_beacon_entries.contains_key(&tsa_key) {
                        return Err("TSA_DIGEST_ALREADY_ANCHORED".into());
                    }
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    votes,
                } => {
                    let state = staged_committee_epochs
                        .get(&ThresholdKeySlot::VetKd)
                        .ok_or("VETKD_COMMITTEE_NOT_INITIALIZED")?;
                    if *epoch == 0 || *epoch != state.epoch {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_EPOCH_MISMATCH: got {}, active {}",
                            epoch, state.epoch
                        ));
                    }
                    let cur_cap = accounting.vetkd_epoch_pool_capacity(*epoch);
                    if *new_capacity <= cur_cap || *new_capacity > crate::threshold::MASTER_LIMIT {
                        return Err(format!(
                            "VETKD_POOL_REPLENISH_INVALID_CAPACITY: new={} current={}",
                            new_capacity, cur_cap
                        ));
                    }
                    if !new_share_commitments.keys().eq(state.members.keys())
                        || new_share_commitments
                            .values()
                            .any(|c| qtn_zk::poseidon::bytes_to_digest(c).is_err())
                    {
                        return Err("VETKD_POOL_REPLENISH_INVALID_COMMITMENTS".into());
                    }
                    let eligible = stake_checked_members(
                        state.members.values(),
                        &staged_l2_signers,
                        &staged_accounts,
                    );
                    let r = crate::threshold::Roster {
                        state,
                        registrations: &eligible,
                    };
                    let msg = qtn_zk::threshold::hash(
                        "ReplenishVetKdPool",
                        &(&self.chain_id, *epoch, *new_capacity, new_share_commitments),
                    )?;
                    r.check("ReplenishVetKdPool", msg, votes, None, false)?;
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        requester,
                        debited_account,
                        public_tpk_verified,
                        challenge_until_height,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *public_tpk_verified {
                        return Err("VETKD_DELIVERY_ALREADY_VERIFIED_ON_CHAIN".into());
                    }
                    if *resolved || *response_deadline_height > 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_ALREADY_OPEN_OR_RESOLVED".into());
                    }
                    if new_height > *challenge_until_height {
                        return Err("VETKD_DELIVERY_CHALLENGE_WINDOW_CLOSED".into());
                    }
                    let payer_acct = debited_account.unwrap_or(*requester);
                    if tx.sender != *requester && tx.sender != payer_acct {
                        return Err("VETKD_DELIVERY_CHALLENGE_ONLY_REQUESTER".into());
                    }
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    share_input,
                    contribution,
                } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        output_digests,
                        response_deadline_height,
                        proven_signers,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height > *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_EXPIRED".into());
                    }
                    if proven_signers.contains(&contribution.node) {
                        return Err("VETKD_SIGNER_ALREADY_PROVEN".into());
                    }
                    verified_vetkd_challenge_verdict =
                        crate::threshold_history::evaluate_vetkd_challenge_proof(
                            &self.chain_id,
                            new_height,
                            &staged_history,
                            *derivation_anchor,
                            output_digests.get(&contribution.node),
                            share_input,
                            contribution,
                        )?;
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor,
                    refund_proof,
                } => {
                    let rec = staged_history
                        .get(delivery_anchor)
                        .filter(|r| new_height <= r.until)
                        .ok_or("UNKNOWN_OR_EXPIRED_VETKD_DELIVERY_ANCHOR")?;
                    let EvidenceRecord::VetKdDelivery {
                        derivation_anchor,
                        aggregate_digest,
                        response_deadline_height,
                        resolved,
                        ..
                    } = &rec.body
                    else {
                        return Err("INVALID_VETKD_DELIVERY_ANCHOR_TYPE".into());
                    };
                    if *resolved || *response_deadline_height == 0 {
                        return Err("VETKD_DELIVERY_CHALLENGE_NOT_OPEN".into());
                    }
                    if new_height <= *response_deadline_height {
                        return Err("VETKD_DELIVERY_RESPONSE_WINDOW_STILL_OPEN".into());
                    }
                    if let Some(rp) = refund_proof {
                        crate::threshold_history::verify_vetkd_invalid_delivery_refund_proof(
                            &self.chain_id,
                            new_height,
                            &staged_history,
                            *derivation_anchor,
                            *aggregate_digest,
                            &self.vetkd_mpk,
                            &rp.share_input,
                            &rp.delivered_aggregate,
                            &rp.tsk_cbor,
                        )?;
                        verified_vetkd_refund_due = true;
                    }
                }
            }

            // Preserve the per-domain quorum errors above, then check the entire list,
            // including any surplus attestations, before committing the transaction.
            if let SystemPrimitivePayload::DeriveVetKdIdentityKey { dacme_attestations, .. }
            | SystemPrimitivePayload::RequestThresholdX509Cert { dacme_attestations, .. }
            | SystemPrimitivePayload::RegisterMtcCert { dacme_attestations, .. } = &tx.payload
            {
                Self::validate_dacme_witnesses(&self.dacme_attestor_pks, dacme_attestations)?;
            }

            // Pure BME one-hop `Gas` debit (`received_gas` is always spent before `minted_gas`;
            // `BurnQtnForGas` auto-mints its 1 Gas tx fee inline if `sender.total_gas() == 0`
            // so funded `QTN` accounts can never soft-lock).
            if let SystemPrimitivePayload::BurnQtnForGas {
                recipient,
                gas_amount,
                max_burn_uqtn,
            } = &tx.payload
            {
                let sender_total_gas = staged_accounts[&tx.sender].total_gas();
                let sender_liquid = staged_accounts[&tx.sender].liquid_uqtn;
                let fee_auto_mint = if sender_total_gas >= gas_cost { 0 } else { gas_cost };
                let total_minted = gas_amount
                    .checked_add(fee_auto_mint)
                    .ok_or("gas mint amount overflow")?;
                let new_win_minted = staged_gas_rate
                    .window_gas_minted
                    .checked_add(total_minted)
                    .ok_or("window gas mint overflow")?;
                if new_win_minted > staged_gas_rate.max_mint_per_window() {
                    return Err(format!(
                        "GAS_WINDOW_MINT_CAP_EXCEEDED: requested {} Gas (incl. {} auto-fee), remaining window capacity {} Gas",
                        total_minted,
                        fee_auto_mint,
                        staged_gas_rate.remaining_mint_capacity()
                    ));
                }
                let burn_uqtn = staged_gas_rate.quote_burn_uqtn(total_minted)?;
                if burn_uqtn > *max_burn_uqtn {
                    return Err(format!(
                        "GAS_SLIPPAGE_EXCEEDED: required {} uQTN > max_burn_uqtn {} uQTN (rate {} uQTN/Gas)",
                        burn_uqtn, max_burn_uqtn, active_rate
                    ));
                }
                if sender_liquid < burn_uqtn {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN to mint {} Gas (rate {} uQTN/Gas), have {}",
                        burn_uqtn, total_minted, active_rate, sender_liquid
                    ));
                }
                let new_win_consumed = staged_gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                let new_total_gas = staged_total_gas_supply
                    .checked_add(total_minted)
                    .and_then(|s| s.checked_sub(gas_cost))
                    .ok_or("total gas supply arithmetic error")?;
                let new_block_minted = block_gas_minted
                    .checked_add(total_minted)
                    .ok_or("block gas minted overflow")?;
                let new_block_burn = block_gas_mint_burned_uqtn
                    .checked_add(burn_uqtn)
                    .ok_or("block gas burn overflow")?;

                let sender_acct = staged_accounts.get_mut(&tx.sender).unwrap();
                sender_acct.liquid_uqtn -= burn_uqtn;
                if fee_auto_mint == 0 {
                    sender_acct.consume_gas(gas_cost)?;
                }
                sender_acct.tx_nonce += 1;
                let recip_acct = staged_accounts.get_mut(recipient).unwrap();
                let new_recip_minted = recip_acct
                    .minted_gas
                    .checked_add(*gas_amount)
                    .ok_or("recipient minted_gas overflow")?;
                new_recip_minted
                    .checked_add(recip_acct.received_gas)
                    .ok_or("recipient total gas overflow")?;
                recip_acct.minted_gas = new_recip_minted;

                staged_gas_rate.window_gas_minted = new_win_minted;
                staged_gas_rate.window_gas_consumed = new_win_consumed;
                staged_total_gas_supply = new_total_gas;
                block_gas_minted = new_block_minted;
                block_gas_consumed = next_block_gas;
                block_gas_mint_burned_uqtn = new_block_burn;
            } else {
                let acct = staged_accounts.get_mut(&payer).unwrap();
                let extra_qtn_debit = match &tx.payload {
                    SystemPrimitivePayload::TransferQtn { amount_uqtn, .. }
                    | SystemPrimitivePayload::BondStake { amount_uqtn }
                    | SystemPrimitivePayload::DelegateStake { amount_uqtn, .. } => *amount_uqtn,
                    SystemPrimitivePayload::RegisterAccount {
                        initial_bond_uqtn,
                        initial_liquid_uqtn,
                        ..
                    } => initial_bond_uqtn
                        .checked_add(*initial_liquid_uqtn)
                        .ok_or("funding overflow")?,
                    _ => 0,
                };
                if acct.total_gas() < gas_cost {
                    return Err(format!(
                        "INSUFFICIENT_GAS: need {} Gas, have {} Gas (burn QTN via BurnQtnForGas first; current rate {} uQTN/Gas)",
                        gas_cost, acct.total_gas(), active_rate
                    ));
                }
                if acct.liquid_uqtn < extra_qtn_debit {
                    return Err(format!(
                        "INSUFFICIENT_LIQUID_QTN: need {} uQTN, have {}",
                        extra_qtn_debit, acct.liquid_uqtn
                    ));
                }
                staged_gas_rate.window_gas_consumed = staged_gas_rate
                    .window_gas_consumed
                    .checked_add(gas_cost)
                    .ok_or("window gas consumed overflow")?;
                staged_total_gas_supply = staged_total_gas_supply
                    .checked_sub(gas_cost)
                    .ok_or("total gas supply underflow")?;
                acct.consume_gas(gas_cost)?;
                block_gas_consumed = next_block_gas;
                acct.tx_nonce += 1;
                if payer != tx.sender {
                    tx_dirty.accounts.insert(payer);
                    staged_accounts.get_mut(&tx.sender).unwrap().tx_nonce += 1;
                }
            }

            // Accounts whose credentials must satisfy the invariants after this transaction.
            let touched_accounts = match &tx.payload {
                SystemPrimitivePayload::RegisterAccount { new_account_id, .. } => {
                    vec![tx.sender, *new_account_id]
                }
                _ => vec![tx.sender],
            };

            tx_dirty.accounts.insert(tx.sender);
            // Apply state transition onto staged snapshot
            match tx.payload {
                SystemPrimitivePayload::DeriveVetKdByKey { .. } => return Err("unresolved vetKD input".into()),
                SystemPrimitivePayload::ReportThresholdFraud { .. } => {
                    let v = verified_verdict.ok_or("unverified evidence")?;
                    let event = Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                    Self::slash_account_on_staged(
                        &mut staged_accounts,
                        &mut staged_l2_signers,
                        self.insurance_pool_account,
                        v.culprit,
                        v.bps,
                        &mut block_slashed_uqtn,
                        &mut block_slash_burned_uqtn,
                    )?;
                    tx_dirty
                        .accounts
                        .extend([v.culprit, self.insurance_pool_account]);
                    tx_dirty.l2_signers.insert(v.culprit);
                    tx_dirty.threshold_history.insert(event.id);
                    staged_history.put(event);
                }
                SystemPrimitivePayload::AuthorizeThresholdFee { .. } => {
                    return Err("detached payer authorization".into())
                }
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred,
                    enable_pq_lock,
                } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    // Pre-validated by `validate_credential_addition`: never an overwrite.
                    acct.credentials.insert(new_cred.cred_id.clone(), new_cred);
                    if enable_pq_lock {
                        acct.pq_lock = true;
                    }
                    acct.key_epoch += 1;
                }
                SystemPrimitivePayload::RevokePasskey { cred_id } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.credentials.remove(&cred_id);
                    acct.key_epoch += 1;
                }
                SystemPrimitivePayload::SetGuardianRecovery { guardian_account } => {
                    staged_accounts.get_mut(&tx.sender).unwrap().guardian_account =
                        guardian_account;
                }
                SystemPrimitivePayload::RegisterAccount {
                    new_account_id,
                    initial_cred,
                    pq_lock,
                    initial_bond_uqtn,
                    initial_liquid_uqtn,
                    ..
                } => {
                    tx_dirty.accounts.insert(new_account_id);
                    let total_fund = initial_bond_uqtn + initial_liquid_uqtn;
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= total_fund;
                    let mut credentials = BTreeMap::new();
                    credentials.insert(initial_cred.cred_id.clone(), initial_cred);
                    staged_accounts.insert(
                        new_account_id,
                        PasskeyAccountState {
                            account_id: new_account_id,
                            credentials,
                            pq_lock,
                            key_epoch: 1,
                            tx_nonce: 0,
                            locked_bond_uqtn: initial_bond_uqtn,
                            delegated_uqtn: 0,
                            unbonding_uqtn: 0,
                            unbond_unlock_height: 0,
                            liquid_uqtn: initial_liquid_uqtn,
                            minted_gas: 0,
                            received_gas: 0,
                            guardian_account: None,
                            is_l2_signer: false,
                            randao_nonce: 0,
                            randao_commit: ByteArray::new([0u8; 32]),
                            unbond_unlock_unix_ms: 0,
                        },
                    );
                }
                SystemPrimitivePayload::TransferQtn { to, amount_uqtn } => {
                    tx_dirty.accounts.insert(to);
                    staged_accounts.get_mut(&tx.sender).unwrap().liquid_uqtn -= amount_uqtn;
                    let dst = staged_accounts.get_mut(&to).unwrap();
                    dst.liquid_uqtn = dst
                        .liquid_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("recipient balance overflow")?;
                }
                SystemPrimitivePayload::BondStake { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.locked_bond_uqtn = acct
                        .locked_bond_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("bond overflow")?;
                }
                SystemPrimitivePayload::BurnQtnForGas { recipient, .. } => {
                    // Already applied atomically in the pure-BME Gas accounting phase above.
                    tx_dirty.accounts.insert(recipient);
                }
                SystemPrimitivePayload::TransferGas { to, amount } => {
                    tx_dirty.accounts.insert(to);
                    // Tx fee (1 Gas) was already consumed above (`received_gas` first).
                    // Strictly debit transferable `minted_gas` and credit non-transferable `received_gas`!
                    let sender_acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    if sender_acct.minted_gas < amount {
                        return Err(format!(
                            "INSUFFICIENT_MINTED_GAS: need {} transferable minted_gas (after {} Gas tx fee), have {} (received_gas={} cannot be re-transferred)",
                            amount, gas_cost, sender_acct.minted_gas, sender_acct.received_gas
                        ));
                    }
                    sender_acct.minted_gas -= amount;
                    let dst = staged_accounts.get_mut(&to).unwrap();
                    let new_recv = dst
                        .received_gas
                        .checked_add(amount)
                        .ok_or("recipient received_gas overflow")?;
                    new_recv
                        .checked_add(dst.minted_gas)
                        .ok_or("recipient total gas overflow")?;
                    dst.received_gas = new_recv;
                }
                SystemPrimitivePayload::SetReserveGasRateVote { reserve_rate_uqtn } => {
                    staged_reserve_votes.insert(tx.sender, reserve_rate_uqtn);
                    tx_dirty.reserve_rate_votes.insert(tx.sender);
                }
                SystemPrimitivePayload::DelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn -= amount_uqtn;
                    acct.delegated_uqtn = acct
                        .delegated_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("delegated overflow")?;
                    let entry = staged_delegations.entry_or_default((tx.sender, validator_account));
                    *entry = entry
                        .checked_add(amount_uqtn)
                        .ok_or("validator delegation overflow")?;
                }
                SystemPrimitivePayload::UndelegateStake {
                    validator_account,
                    amount_uqtn,
                } => {
                    tx_dirty.delegations.insert((tx.sender, validator_account));
                    let entry = staged_delegations
                        .get_mut(&(tx.sender, validator_account))
                        .unwrap();
                    *entry -= amount_uqtn;
                    if *entry == 0 {
                        staged_delegations.remove(&(tx.sender, validator_account));
                    }
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.delegated_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let unlock = new_height
                        .checked_add(UNBOND_COOLDOWN_BLOCKS)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(UNBOND_COOLDOWN_MS)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::InitiateUnbond { amount_uqtn } => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.locked_bond_uqtn -= amount_uqtn;
                    acct.unbonding_uqtn = acct
                        .unbonding_uqtn
                        .checked_add(amount_uqtn)
                        .ok_or("unbonding overflow")?;
                    let (cooldown, cooldown_ms) = if acct.is_l2_signer {
                        (L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, L2_SIGNER_UNBOND_COOLDOWN_MS)
                    } else {
                        (UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_MS)
                    };
                    let unlock = new_height
                        .checked_add(cooldown)
                        .ok_or("cooldown overflow")?;
                    let unlock_ms = timestamp_unix_ms
                        .checked_add(cooldown_ms)
                        .ok_or("cooldown ms overflow")?;
                    acct.unbond_unlock_height = acct.unbond_unlock_height.max(unlock);
                    acct.unbond_unlock_unix_ms = acct.unbond_unlock_unix_ms.max(unlock_ms);
                }
                SystemPrimitivePayload::ClaimStakingRewards => {
                    tx_dirty.staking_rewards.insert(tx.sender);
                    tx_dirty.accounts.insert(self.validator_pool_account);
                    tx_dirty.accounts.insert(self.signer_pool_account);
                    let bal = staged_rewards.pending.remove(&tx.sender).unwrap_or_default();
                    let total = bal.total().ok_or("reward total overflow")?;
                    for (pool, amt) in [
                        (self.validator_pool_account, bal.validator_uqtn),
                        (self.signer_pool_account, bal.signer_uqtn),
                    ] {
                        let p = staged_accounts.get_mut(&pool).ok_or("reward pool missing")?;
                        p.liquid_uqtn = p
                            .liquid_uqtn
                            .checked_sub(amt)
                            .ok_or("REWARD_POOL_INSOLVENT: pool balance below pending rewards")?;
                    }
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(total)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::ClaimUnbonded => {
                    let acct = staged_accounts.get_mut(&tx.sender).unwrap();
                    let amt = acct.unbonding_uqtn;
                    acct.unbonding_uqtn = 0;
                    acct.unbond_unlock_height = 0;
                    acct.unbond_unlock_unix_ms = 0;
                    acct.liquid_uqtn = acct
                        .liquid_uqtn
                        .checked_add(amt)
                        .ok_or("liquid overflow")?;
                }
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("dmsg-vault");
                    let bound_id = format!("{}:{}", tx.sender, identity_suffix);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::CallTimelockDerive {
                    unlock_height,
                    ciphertext,
                    tpk,
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = compute_kernel_vetkd_scope("timelock-seal");
                    let bound_id = format!("unlock_height:{}", unlock_height);
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: bound_id,
                        ciphertext: Some(ciphertext),
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::DeriveVetKdIdentityKey {
                    scope,
                    sub_identity,
                    tpk,
                    ..
                } => {
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let enforced_scope = scope.canonical_scope_for_chain(&self.chain_id);
                    let normalized_identity =
                        crate::pq_vetkd::normalize_vetkd_sub_identity(&scope, &sub_identity)
                            .to_string();
                    newly_queued_syscalls.push(QueuedThresholdSyscall::VetKdDerive {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        enforced_scope,
                        identity: normalized_identity,
                        ciphertext: None,
                        tpk,
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track,
                    identity_uri,
                    spki_sha256,
                    shortlived,
                    spki_der,
                    ..
                } => {
                    let mtc_track = match root_track {
                        RootTrack::PublicCqrpCompliant => MtcCaTrack::TrackAPublicWebPki,
                        RootTrack::SovereignNative => MtcCaTrack::TrackBSovereignAgent,
                    };
                    let validity_days: u64 = if shortlived {
                        7
                    } else if mtc_track == MtcCaTrack::TrackAPublicWebPki {
                        45
                    } else {
                        90
                    };
                    let validity_blocks = (validity_days * 86_400) / 2;
                    let nb_unix = (timestamp_unix_ms / 1_000).max(1);
                    let na_unix = nb_unix
                        .checked_add(validity_days * 86_400 - 1)
                        .ok_or("MTC certificate validity overflow")?;
                    let (common_name, dns_sans, uri_sans) = match mtc_track {
                        MtcCaTrack::TrackAPublicWebPki => {
                            let crate::identity::IdentityAuthority::Dns(host) =
                                crate::identity::classify_identity_uri(&identity_uri)?
                            else {
                                return Err(
                                    "MTC_TRACK_A_DNS_REQUIRED: Track A accepts only DNS identities"
                                        .into(),
                                );
                            };
                            (host.clone(), vec![host], Vec::new())
                        }
                        MtcCaTrack::TrackBSovereignAgent => {
                            (String::new(), Vec::new(), vec![identity_uri.clone()])
                        }
                    };
                    let (spki_alg_tlv, subject_key_id) = match spki_der {
                        Some(ref raw_spki) => {
                            let (alg_tlv, actual_sha256, ski) =
                                crate::mtc_plants::validate_and_extract_leaf_spki_der(raw_spki)?;
                            if actual_sha256 != *spki_sha256 {
                                return Err(
                                    "MTC_SPKI_SHA256_MISMATCH: SHA-256(spki_der) != spki_sha256"
                                        .into(),
                                );
                            }
                            (alg_tlv, Some(ski))
                        }
                        None => (DER_ALG_ID_ML_DSA_65.to_vec(), None),
                    };
                    let issuer_ca_id = mtc_track.ca_id(QTN_DEFAULT_PEN);
                    let tbs_entry = TbsCertLogEntryParams {
                        issuer_ca_id: issuer_ca_id.clone(),
                        track: mtc_track,
                        not_before_unix: nb_unix,
                        not_after_unix: na_unix,
                        common_name,
                        dns_sans,
                        ip_sans: Vec::new(),
                        uri_sans,
                        email_sans: Vec::new(),
                        spki_alg_tlv,
                        spki_sha256: *spki_sha256,
                        subject_key_id,
                        authority_key_id: None,
                        aia_ca_issuers_url: None,
                    }
                    .encode_entry()?;
                    let mtc_entry = MtcLogEntry::new_tbs_cert(tbs_entry);
                    let (_log_no, _idx, serial_u64) =
                        staged_smt.append_mtc_entry(mtc_track, mtc_entry, new_height)?;
                    let serial_be = serial_u64.to_be_bytes().to_vec();
                    let smt_key = cert_smt_key(
                        &crate::mtc_plants::mtc_issuer_ski_20(&issuer_ca_id),
                        &serial_be,
                    );
                    if staged_smt.records.contains_key(&smt_key)
                        || staged_cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    // Re-binding an identity (owner rotation or DNS-proven transfer) supersedes
                    // its previous record so stale proofs stop verifying.
                    if let Some(old_key) = supersede_identity_record_key(
                        &mut staged_smt,
                        &staged_identities,
                        &identity_uri,
                        &block_time_utc,
                        new_height,
                    )? {
                        tx_dirty.certs.insert(old_key);
                        if let Some(old_rec) = staged_smt.records.get(&old_key) {
                            tx_dirty.ct_events.push(old_rec.clone());
                        }
                    }
                    bind_identity(
                        &mut staged_identities,
                        &identity_uri,
                        tx.sender,
                        smt_key,
                        new_height,
                    );
                    tx_dirty.identities.insert(identity_uri.clone());
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: identity_uri,
                        spki_sha256,
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: na_unix,
                    };
                    staged_smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged_cert_owners.insert(serial_be, tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec);
                }
                SystemPrimitivePayload::RevokeCert {
                    serial_be,
                    reason_code,
                    revocation_utc,
                } => {
                    let _ = revocation_utc; // informational only (validated above)
                    let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &self.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_be,
                    );
                    staged_smt
                        .revoke_certificate_at(&smt_key, reason_code, &block_time_utc, new_height)
                        .map_err(|e| e.to_string())?;
                    tx_dirty.certs.insert(smt_key);
                    if let Some(rec) = staged_smt.records.get(&smt_key) {
                        tx_dirty.ct_events.push(rec.clone());
                    }
                }
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile,
                    uri_sans,
                    email_sans,
                    common_name,
                    dns_sans,
                    subject_pk,
                    shortlived,
                    dacme_attestations,
                } => {
                    let validity_blocks = if shortlived {
                        CHROME_CQRP_SHORTLIVED_BLOCKS
                    } else {
                        DEFAULT_LEAF_VALIDITY_BLOCKS
                    };
                    let validity_days = if shortlived {
                        SHORTLIVED_LEAF_VALIDITY_DAYS
                    } else {
                        DEFAULT_LEAF_VALIDITY_DAYS
                    };
                    let call_id = allocate_call_id(&mut staged_next_call_id)?;
                    tx_dirty.syscalls.insert(call_id);
                    let issuer = qtn_zk::threshold::hash(
                        "IssuerKey",
                        &serde_bytes::Bytes::new(&self.ica_transcript.pk_bytes),
                    )?;
                    let serial_be = crate::orders::derive_x509_serial(
                        &self.chain_id,
                        &issuer,
                        &block_entropy,
                        call_id,
                    )?;
                    let spki_sha256: Hash256 =
                        <Sha256 as sha2::Digest>::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
                    let smt_key = cert_smt_key(&self.ica_ski, &serial_be);
                    if staged_smt.records.contains_key(&smt_key)
                        || staged_cert_owners.contains_key(&serial_be)
                    {
                        return Err("SERIAL_ALREADY_REGISTERED".into());
                    }
                    let mut norm_sans = dns_sans;
                    let mut uri_sans = uri_sans;
                    let mut email_sans = email_sans;
                    crate::orders::canonical_sans(&mut norm_sans, &mut email_sans, &mut uri_sans)?;
                    let subj_dn = DistinguishedName {
                        country: String::new(),
                        organization: String::new(),
                        common_name: crate::orders::subject_common_name(
                            &common_name,
                            &norm_sans,
                            &uri_sans,
                        )?,
                    };
                    let expires_at_height = new_height
                        .checked_add(validity_blocks)
                        .ok_or("certificate expiry height overflow")?;
                    let expires_at_unix_secs = (timestamp_unix_ms / 1_000)
                        .saturating_add((validity_days as u64) * 86_400 - 1);
                    let new_rec = CtCertRecord {
                        serial_bytes: ByteBuf::from(serial_be.clone()),
                        subject_dn: subj_dn.display_dn(),
                        spki_sha256: ByteArray::new(spki_sha256),
                        logged_at_height: new_height,
                        updated_at_height: new_height,
                        expires_at_height,
                        status: CertLifecycleStatus::PendingIssuance { call_id },
                        expires_at_unix_secs,
                    };
                    staged_smt
                        .try_upsert_record(smt_key, new_rec.clone(), new_height)
                        .map_err(String::from)?;
                    staged_cert_owners.insert(serial_be.clone(), tx.sender);
                    tx_dirty.certs.insert(smt_key);
                    tx_dirty.ct_events.push(new_rec.clone());
                    let mut spec = crate::orders::AuthorizedOrderSpec {
                        issuer_country: self.ica_dn.country.clone(),
                        issuer_org: self.ica_dn.organization.clone(),
                        issuer_cn: self.ica_dn.common_name.clone(),
                        issuer_ski: ByteArray::new(self.ica_ski),
                        entropy: ByteArray::new(block_entropy),
                        issued_secs: timestamp_unix_ms / 1000,
                        validity_days: validity_days as u64,
                        subject_pk,
                        common_name: subj_dn.common_name,
                        dns_sans: norm_sans,
                        previous_identities: uri_sans
                            .iter()
                            .map(|u| staged_identities.get(u).cloned())
                            .collect(),
                        profile,
                        uri_sans,
                        email_sans,
                        registration: new_rec,
                        tx_index: tx_index as u64,
                        cdp: DEFAULT_PUBLIC_CRL_URL.into(),
                        aia: DEFAULT_PUBLIC_ICA_URL.into(),
                        authorization_digest: ByteArray::new(
                            crate::pki_chain::compute_dacme_evidence_digest(&dacme_attestations)?,
                        ),
                        tbs_sha256: ByteArray::new([0; 32]),
                        caa_valid_through_secs,
                    };
                    let tbs_der = spec.render(&self.chain_id, &issuer, call_id, new_height)?;
                    spec.tbs_sha256 =
                        ByteArray::new(<Sha256 as sha2::Digest>::digest(&tbs_der).into());
                    specs.insert(call_id, (spec, x509_valid_through));
                    newly_queued_syscalls.push(QueuedThresholdSyscall::ThresholdX509Sign {
                        call_id,
                        enqueued_height: new_height,
                        caller_account: tx.sender,
                        signer_quorum: x509_signer_quorum,
                        serial_be: ByteBuf::from(serial_be),
                        tbs_der: ByteBuf::from(tbs_der),
                        paid_gas: gas_cost,
                        execution: None,
                    });
                }
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk,
                    kem_ek,
                    endpoint_hint,
                } => {
                    tx_dirty.l2_signers.insert(tx.sender);
                    let (registered_height, key_lock_until_height) = staged_l2_signers
                        .get(&tx.sender)
                        .map(|r| (r.registered_height, r.key_lock_until_height))
                        .unwrap_or((new_height, 0));
                    staged_l2_signers.insert(
                        tx.sender,
                        L2SignerRegistration {
                            account: tx.sender,
                            auth_pk,
                            kem_ek,
                            endpoint_hint,
                            registered_height,
                            active: true,
                            key_lock_until_height,
                        },
                    );
                    if let Some(acct) = staged_accounts.get_mut(&tx.sender) {
                        acct.is_l2_signer = true;
                    }
                }
                SystemPrimitivePayload::ProposeCommitteeRotation {
                    consent,
                    key_slot,
                    target_members,
                    new_threshold,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let target_epoch = state.epoch + 1;
                    let deadline_height = new_height
                        .checked_add(RESHARE_DEALING_WINDOW_BLOCKS)
                        .ok_or("reshare deadline overflow")?;
                    let seq = accounting.rotation_seq.entry(key_slot).or_default();
                    *seq = seq.checked_add(1).ok_or("rotation sequence overflow")?;
                    state.pending_reshare = Some(ReshareSession {
                        rotation_id,
                        transport_keys: consent
                            .as_ref()
                            .map(|c| c.transport.clone())
                            .unwrap_or_default(),
                        target_pair_versions: consent
                            .as_ref()
                            .map(|c| c.pair_versions.clone())
                            .unwrap_or_default(),
                        target_pairs: consent.map(|c| c.pairs).unwrap_or_default(),
                        target_epoch,
                        attempt: u32::try_from(*seq).map_err(|_| "rotation sequence exhausted")?,
                        target_threshold: new_threshold,
                        target_members,
                        phase: CommitteeEpochPhase::Dealing { deadline_height },
                        dealings: BTreeMap::new(),
                        qualified_dealers: Vec::new(),
                        complaints: Vec::new(),
                        new_share_commitments: BTreeMap::new(),
                        test_message_digest: ByteArray::new([0u8; 32]),
                    });
                }
                SystemPrimitivePayload::SubmitReshareDealing {
                    key_slot,
                    dealer_id,
                    subshare_commitments,
                    ciphertext_digests,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let old_threshold = state.threshold;
                    let session = state.pending_reshare.as_mut().unwrap();
                    let deal_proof_digest = verified_deal_proof_digest
                        .expect("SubmitReshareDealing proof verified in pre-validation pass");
                    session.dealings.insert(
                        dealer_id,
                        ReshareDealingRecord {
                            dealer_id,
                            dealer_account: tx.sender,
                            subshare_commitments,
                            ciphertext_digests,
                            deal_proof_digest: ByteArray::new(deal_proof_digest),
                            submitted_height: new_height,
                        },
                    );
                    if session.dealings.len() >= old_threshold {
                        session.qualified_dealers = session.dealings.keys().copied().collect();
                        let deadline_height = new_height
                            .checked_add(RESHARE_COMPLAINT_WINDOW_BLOCKS)
                            .ok_or("complaint window overflow")?;
                        session.phase = CommitteeEpochPhase::ComplaintWindow { deadline_height };
                    }
                }
                SystemPrimitivePayload::FileReshareComplaint {
                    key_slot,
                    dealer_id,
                    receiver_id,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    let response_deadline_height = new_height
                        .checked_add(RESHARE_COMPLAINT_RESPONSE_BLOCKS)
                        .ok_or("complaint response deadline overflow")?;
                    session.complaints.push(ReshareComplaintRecord {
                        dealer_id,
                        receiver_id,
                        complainant_account: tx.sender,
                        filed_height: new_height,
                        response_deadline_height,
                        resolved: false,
                    });
                }
                SystemPrimitivePayload::RespondReshareComplaint {
                    key_slot,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    // A valid later opening cannot establish earlier delivery.
                    // Retire the exposed polynomial in either case, without
                    // penalizing a receiver for a missing delivery.
                    if !verified_complaint_replay.ok_or("missing complaint verdict")? {
                        let culprit_acct = tx.sender;
                        Self::slash_account_on_staged(
                            &mut staged_accounts,
                            &mut staged_l2_signers,
                            self.insurance_pool_account,
                            culprit_acct,
                            SLASH_BPS_COMPLAINT_FAULT,
                            &mut block_slashed_uqtn,
                            &mut block_slash_burned_uqtn,
                        )?;
                        tx_dirty.accounts.insert(culprit_acct);
                        tx_dirty.accounts.insert(self.insurance_pool_account);
                        if staged_l2_signers.contains_key(&culprit_acct) {
                            tx_dirty.l2_signers.insert(culprit_acct);
                        }
                    }
                    // Abort the compromised resharing attempt so fresh polynomials are used after
                    // ejecting the slashed party (preserving zero-leakage mobile-adversary secrecy).
                    if let Some(c) = accounting.ceremonies.get_mut(&key_slot) {
                        c.passed_rotation = None;
                    }
                    state.pending_reshare = None;
                }
                SystemPrimitivePayload::AdvanceResharePhase { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    // A deadline proves neither delivery nor intent. Only a cleanly
                    // completed complaint window advances to accumulation.
                    if matches!(session.phase, CommitteeEpochPhase::ComplaintWindow { .. })
                        && session.complaints.iter().all(|c| c.resolved)
                    {
                        session.phase = CommitteeEpochPhase::Accumulating {
                            deadline_height: new_height
                                .checked_add(RESHARE_ACCUMULATE_WINDOW_BLOCKS)
                                .ok_or("accumulate window overflow")?,
                        };
                    } else {
                        if let Some(c) = accounting.ceremonies.get_mut(&key_slot) {
                            c.passed_rotation = None;
                        }
                        state.pending_reshare = None;
                    }
                }
                SystemPrimitivePayload::CommitResharedEpoch {
                    key_slot,
                    receiver_id,
                    new_share_commitment,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = state.pending_reshare.as_mut().unwrap();
                    session
                        .new_share_commitments
                        .insert(receiver_id, new_share_commitment);
                    if session.new_share_commitments.len() == session.target_members.len() {
                        session.test_message_digest = ByteArray::new(
                            compute_reshare_selftest_digest(
                                &self.chain_id,
                                key_slot,
                                session.target_epoch,
                                session.attempt,
                                &block_entropy,
                                &staged_latest_strong_beacon,
                            ),
                        );
                        if let Some(rotation) = session.rotation_id {
                            session.test_message_digest = ByteArray::new(qtn_zk::threshold::hash(
                                "RotationSelfTest",
                                &(
                                    rotation,
                                    session.test_message_digest,
                                    &session.new_share_commitments,
                                    &session.target_pairs,
                                ),
                            )?);
                        }
                        let deadline_height = new_height
                            .checked_add(RESHARE_SELFTEST_WINDOW_BLOCKS)
                            .ok_or("selftest window overflow")?;
                        session.phase = CommitteeEpochPhase::SelfTest { deadline_height };
                    }
                }
                SystemPrimitivePayload::ActivateResharedEpoch { key_slot, .. } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let archived = Record::committee(new_height, state, &staged_l2_signers)?;
                    tx_dirty.threshold_history.insert(archived.id);
                    staged_history.put(archived);
                    let session = state.pending_reshare.take().unwrap();
                    let next_members: BTreeSet<AccountId> =
                        session.target_members.values().copied().collect();
                    let lock_until = new_height.saturating_add(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS);
                    for old_acct in state.members.values() {
                        if !next_members.contains(old_acct) {
                            if let Some(reg) = staged_l2_signers.get_mut(old_acct) {
                                reg.key_lock_until_height =
                                    reg.key_lock_until_height.max(lock_until);
                                tx_dirty.l2_signers.insert(*old_acct);
                            }
                        }
                    }
                    state.transport_keys = session.transport_keys;
                    state.pairwise_seed_commitments = session.target_pairs;
                    state.pair_versions = session.target_pair_versions;
                    if accounting.signed_genesis {
                        let test = accounting
                            .ceremonies
                            .get_mut(&key_slot)
                            .ok_or("missing rotation test")?;
                        test.active_epoch = session.target_epoch;
                        test.passed_rotation = None;
                    }
                    state.epoch = session.target_epoch;
                    state.threshold = session.target_threshold;
                    state.members = session.target_members;
                    state.share_commitments = session.new_share_commitments;
                }
                SystemPrimitivePayload::SubmitSigningFraudProof {
                    culprit_account, ..
                } => {
                    let fkey = verified_fraud_proof_key
                        .expect("SubmitSigningFraudProof key derived in pre-validation pass");
                    if staged_processed_fraud_proofs.insert(fkey) {
                        tx_dirty.new_fraud_slashes.insert(fkey);
                    }
                    Self::slash_account_on_staged(
                        &mut staged_accounts,
                        &mut staged_l2_signers,
                        self.insurance_pool_account,
                        culprit_account,
                        SLASH_BPS_SIGNING_FRAUD,
                        &mut block_slashed_uqtn,
                        &mut block_slash_burned_uqtn,
                    )?;
                    tx_dirty.accounts.insert(culprit_account);
                    tx_dirty.accounts.insert(self.insurance_pool_account);
                    if staged_l2_signers.contains_key(&culprit_account) {
                        tx_dirty.l2_signers.insert(culprit_account);
                    }
                }
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let session = verified_open_dispute
                        .take()
                        .expect("verified signing dispute session");
                    state
                        .active_signing_disputes
                        .insert((bundle_id, slot_idx), session);
                }
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                    node_id,
                    pairwise_opening,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    let dispute = state
                        .active_signing_disputes
                        .get_mut(&(bundle_id, slot_idx))
                        .unwrap();
                    dispute.exonerated.insert(node_id);
                    dispute.submitted_openings.insert(node_id, pairwise_opening);
                }
                SystemPrimitivePayload::FinalizeSigningDispute {
                    key_slot,
                    bundle_id,
                    slot_idx,
                } => {
                    tx_dirty.committee_epochs.insert(key_slot);
                    let state = staged_committee_epochs.get_mut(&key_slot).unwrap();
                    // No authenticated contradiction can be inferred from silence.
                    state.active_signing_disputes.remove(&(bundle_id, slot_idx));
                }
                SystemPrimitivePayload::SubmitBeaconSeed {
                    beacon_round,
                    ciphertext,
                } => {
                    let key = (beacon_round, tx.sender);
                    staged_beacon_buffer.insert(
                        key,
                        BeaconSeedCommitmentRecord::new(beacon_round, tx.sender, new_height, ciphertext),
                    );
                    tx_dirty.beacon_buffer.insert(key);
                }
                SystemPrimitivePayload::AnchorTimestampDigest { digest } => {
                    let tsa_key = tsa_digest_state_key(&*digest);
                    staged_beacon_entries.insert(
                        tsa_key,
                        BeaconNamespaceEntry::TimestampAnchor {
                            timestamp_anchor: TimestampAnchorRecord {
                                digest,
                                anchored_height: new_height,
                                timestamp_unix_ms,
                                source: Some(crate::state_delta::TimestampSource::Tx {
                                    ordinal: u32::try_from(applied_txs.len()).map_err(|_| "TSA_TX_ORDINAL_OVERFLOW")?,
                                }),
                                submitter: tx.sender,
                                fast_beacon: ByteArray::new(next_fast_beacon),
                                latest_strong_beacon: ByteArray::new(staged_latest_strong_beacon),
                            },
                        },
                    );
                    tx_dirty.beacon_entries.insert(tsa_key);
                }
                SystemPrimitivePayload::ReplenishVetKdPerturbationPool {
                    epoch,
                    new_capacity,
                    new_share_commitments,
                    ..
                } => {
                    tx_dirty.committee_epochs.insert(ThresholdKeySlot::VetKd);
                    let state = staged_committee_epochs
                        .get_mut(&ThresholdKeySlot::VetKd)
                        .unwrap();
                    state.share_commitments = new_share_commitments;
                    accounting.vetkd_epoch_capacity.insert(epoch, new_capacity);
                }
                SystemPrimitivePayload::ChallengeDeliveredVetKd { delivery_anchor } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    if let EvidenceRecord::VetKdDelivery {
                        response_deadline_height,
                        ..
                    } = &mut rec.body
                    {
                        *response_deadline_height = new_height.saturating_add(
                            crate::threshold_history::VETKD_DISPUTE_RESPONSE_WINDOW_BLOCKS,
                        );
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
                SystemPrimitivePayload::SubmitVetKdDisputeProof {
                    delivery_anchor,
                    contribution,
                    ..
                } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    let (derivation_anchor_id, call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                derivation_anchor,
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *derivation_anchor,
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    if let Some(v) = verified_vetkd_challenge_verdict.take() {
                        let event =
                            Record::new(new_height, EvidenceRecord::Slash { event: v.id })?;
                        Self::slash_account_on_staged(
                            &mut staged_accounts,
                            &mut staged_l2_signers,
                            self.insurance_pool_account,
                            v.culprit,
                            v.bps,
                            &mut block_slashed_uqtn,
                            &mut block_slash_burned_uqtn,
                        )?;
                        tx_dirty
                            .accounts
                            .extend([v.culprit, self.insurance_pool_account]);
                        tx_dirty.l2_signers.insert(v.culprit);
                        tx_dirty.threshold_history.insert(event.id);
                        staged_history.put(event);
                        if paid_gas_amt > 0 {
                            Self::credit_vetkd_challenge_refund_received_gas(
                                self.genesis_unix_ms,
                                new_height,
                                call_id,
                                requester_acct,
                                "VETKD_CHALLENGE_SLASHED",
                                &mut staged_accounts,
                                &mut staged_gas_rate,
                                &mut staged_total_gas_supply,
                                &mut block_gas_refunded,
                                &mut delivered_receipts,
                                &mut tx_dirty.accounts,
                                refund_acct,
                                paid_gas_amt,
                                enqueued_h,
                            )?;
                        }
                        if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                            *resolved = true;
                        }
                    } else {
                        let total_signers = staged_history
                            .get(&derivation_anchor_id)
                            .and_then(|r| match &r.body {
                                EvidenceRecord::Derivation { derivation, .. } => {
                                    Some(derivation.signers.len())
                                }
                                _ => None,
                            })
                            .unwrap_or(0);
                        if let EvidenceRecord::VetKdDelivery {
                            proven_signers,
                            resolved,
                            ..
                        } = &mut rec.body
                        {
                            proven_signers.push(contribution.node);
                            proven_signers.sort_unstable();
                            proven_signers.dedup();
                            if total_signers > 0 && proven_signers.len() >= total_signers {
                                *resolved = true;
                            }
                        }
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
                SystemPrimitivePayload::FinalizeVetKdChallenge {
                    delivery_anchor, ..
                } => {
                    let mut rec = staged_history.get(&delivery_anchor).unwrap().clone();
                    let (call_id, requester_acct, refund_acct, paid_gas_amt, enqueued_h) =
                        match &rec.body {
                            EvidenceRecord::VetKdDelivery {
                                call_id,
                                requester,
                                debited_account,
                                paid_gas,
                                enqueued_height,
                                ..
                            } => (
                                *call_id,
                                *requester,
                                debited_account.unwrap_or(*requester),
                                *paid_gas,
                                *enqueued_height,
                            ),
                            _ => unreachable!(),
                        };
                    // Protocol 21 silence rule (`FinalizeSigningDispute`): no authenticated
                    // contradiction can be inferred from silence, so signer bonds are never
                    // slashed on timeout; `paid_gas` is refunded as 0-hop `received_gas` iff
                    // `verified_vetkd_refund_due` proved the delivered aggregate invalid.
                    if verified_vetkd_refund_due && paid_gas_amt > 0 {
                        Self::credit_vetkd_challenge_refund_received_gas(
                            self.genesis_unix_ms,
                            new_height,
                            call_id,
                            requester_acct,
                            "VETKD_CHALLENGE_INVALID_DELIVERY",
                            &mut staged_accounts,
                            &mut staged_gas_rate,
                            &mut staged_total_gas_supply,
                            &mut block_gas_refunded,
                            &mut delivered_receipts,
                            &mut tx_dirty.accounts,
                            refund_acct,
                            paid_gas_amt,
                            enqueued_h,
                        )?;
                    }
                    if let EvidenceRecord::VetKdDelivery { resolved, .. } = &mut rec.body {
                        *resolved = true;
                    }
                    tx_dirty.threshold_history.insert(rec.id);
                    staged_history.put(rec);
                }
            }
            for id in &touched_accounts {
                let acct = staged_accounts
                    .get(id)
                    .ok_or("internal: touched account missing")?;
                check_credential_invariants(acct)?;
            }
            if is_filtering {
                let mut added_refund = 0u64;
                if let Some(last_call) = newly_queued_syscalls.get(prev_newly_queued_len..) {
                    for c in last_call {
                        if c.paid_gas() > 0 {
                            let r = c.refundable_gas()?;
                            added_refund = added_refund
                                .checked_add(r)
                                .ok_or("insufficient refund headroom")?;
                        }
                    }
                }
                let next_refund_total = filter_pending_refund_total
                    .checked_add(added_refund)
                    .ok_or("insufficient refund headroom")?;
                staged_total_gas_supply
                    .checked_add(next_refund_total)
                    .ok_or("gas supply overflow")?;
                if added_refund > 0 {
                    let cur_payer_bal = staged_accounts
                        .get(&payer)
                        .map(|a| a.total_gas())
                        .ok_or("missing refund payer")?;
                    let cur_reserved = filter_pending_refunds_by_payer
                        .get(&payer)
                        .copied()
                        .unwrap_or(0)
                        .checked_add(added_refund)
                        .ok_or("insufficient refund headroom")?;
                    cur_payer_bal
                        .checked_add(cur_reserved)
                        .ok_or("insufficient refund headroom")?;
                }
                for (reserved_payer, &reserved_amt) in &filter_pending_refunds_by_payer {
                    if reserved_amt > 0 {
                        let bal = staged_accounts
                            .get(reserved_payer)
                            .map(|a| a.total_gas())
                            .ok_or("missing refund payer")?;
                        let extra = if *reserved_payer == payer {
                            added_refund
                        } else {
                            0
                        };
                        bal.checked_add(reserved_amt)
                            .and_then(|v| v.checked_add(extra))
                            .ok_or("insufficient refund headroom")?;
                    }
                }
            }
            // Last fallible step. No quota mutation survives a rejected savepoint.
            if simplex && syscall_kind == Some(true) {
                accounting.hold_vetkd(new_height, false)?;
            }
            Ok((tx_dirty, payer, gas_cost))
            })();

            match step_res {
                Ok((item_dirty, payer_id, paid_gas_cost)) => {
                    if is_filtering {
                        staged_accounts.commit_savepoint();
                        staged_delegations.commit_savepoint();
                        staged_smt.commit_savepoint();
                        staged_cert_owners.commit_savepoint();
                        staged_identities.commit_savepoint();
                        staged_beacon_buffer.commit_savepoint();
                        staged_beacon_entries.commit_savepoint();
                        staged_used_dacme.commit_savepoint();
                        staged_l2_signers.commit_savepoint();
                        staged_committee_epochs.commit_savepoint();
                        staged_processed_fraud_proofs.commit_savepoint();
                        staged_rewards.commit_savepoint();
                        staged_reserve_votes.commit_savepoint();
                    }
                    block_dirty.extend(item_dirty);
                    if let Some(ids) = cred_mutated_accounts {
                        for id in ids.into_iter().flatten() {
                            mutated_cred_accounts.insert(id);
                        }
                    }
                    if let Some(is_vetkd) = syscall_kind {
                        if is_filtering && simplex {
                            filter_active_user_syscalls += 1;
                            if is_vetkd {
                                stage1_new_vetkd_count += 1;
                                filter_active_vetkd_callers.insert(tx_sender);
                            }
                            if paid_gas_cost > 0 {
                                if let Some(last_call) = newly_queued_syscalls.last() {
                                    if let Ok(r) = last_call.refundable_gas() {
                                        if r > 0 {
                                            *filter_pending_refunds_by_payer
                                                .entry(payer_id)
                                                .or_insert(0) += r;
                                            filter_pending_refund_total += r;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    accepted_ordinal += 1;
                    if let Some(accepted_user_tx) = tx_for_record {
                        applied_txs.push(accepted_user_tx);
                    } else if is_filtering {
                        let order_idx = input_idx - user_count;
                        self.pending_system_ops.push(SystemOp::EnqueueGatewayOrder {
                            order: candidate_orders_for_filter[order_idx].clone(),
                        });
                    }
                }
                Err(err) => {
                    if !is_filtering {
                        return Err(err);
                    }
                    staged_accounts.rollback_savepoint();
                    staged_delegations.rollback_savepoint();
                    staged_smt.rollback_savepoint();
                    staged_cert_owners.rollback_savepoint();
                    staged_identities.rollback_savepoint();
                    staged_beacon_buffer.rollback_savepoint();
                    staged_beacon_entries.rollback_savepoint();
                    staged_used_dacme.rollback_savepoint();
                    staged_l2_signers.rollback_savepoint();
                    staged_committee_epochs.rollback_savepoint();
                    staged_processed_fraud_proofs.rollback_savepoint();
                    staged_rewards.rollback_savepoint();
                    staged_reserve_votes.rollback_savepoint();
                    if let Some(h) = prev_history {
                        staged_history = h;
                    }
                    staged_next_call_id = prev_next_call_id;
                    if let Some(acc) = prev_accounting {
                        accounting = acc;
                    }
                    if let Some(gr) = prev_gas_rate {
                        staged_gas_rate = gr;
                    }
                    staged_total_gas_supply = prev_total_gas_supply;
                    (
                        block_gas_minted,
                        block_gas_consumed,
                        block_gas_mint_burned_uqtn,
                        block_gas_refunded,
                        block_slashed_uqtn,
                        block_slash_burned_uqtn,
                    ) = prev_block_gas;
                    newly_queued_syscalls.truncate(prev_newly_queued_len);
                    delivered_receipts.truncate(prev_delivered_len);
                    let _ = payers.split_off(&prev_next_call_id);
                    let _ = specs.split_off(&prev_next_call_id);
                    if let Some((round, existed_before)) = prev_beacon_round_present {
                        if !existed_before {
                            block_submitted_beacon_rounds.remove(&round);
                        }
                    }
                    if let Some(ref mut fc) = filter_ctx {
                        if is_user_tx {
                            fc.rejected_txs.push((
                                tx_digest_cached,
                                tx_sender,
                                tx_nonce,
                                expected_nonce_at_attempt,
                                err,
                            ));
                        } else {
                            fc.rejected_order_digests.push((tx_digest_cached, err));
                        }
                    }
                }
            }
        }
        let mut tx_dirty = block_dirty;

        // =========================================================================
        // STAGE 2. Simplex executes only proposal-supplied commands. The isolated
        // single-host simulator may use its own local threshold cluster.
        let mut outcomes = BTreeMap::new();
        let mut ready_syscalls = Vec::new();
        if simplex {
            use crate::threshold::*;
            let mut commands: BTreeMap<(u64, u8), crate::threshold::Command> = BTreeMap::new();
            let mut accepted_threshold_cmds: Vec<crate::threshold::Command> = Vec::new();
            if let Some(ref mut fc) = filter_ctx {
                for cmd in std::mem::take(&mut fc.candidate_threshold_cmds) {
                    let key = cmd.pool_key();
                    if (cmd.call_id == 0)
                        != matches!(cmd.action, Action::AuthorizeCommitteeSelfTest { .. })
                    {
                        fc.stale_threshold_keys.push(key);
                        continue;
                    }
                    match commands.get(&key) {
                        Some(existing) if existing.priority() >= cmd.priority() => {}
                        _ => {
                            commands.insert(key, cmd);
                        }
                    }
                }
            } else {
                for op in &self.pending_system_ops {
                    if let SystemOp::Threshold { command } = op {
                        if commands
                            .insert(command.pool_key(), command.clone())
                            .is_some()
                        {
                            return Err("duplicate threshold command".into());
                        }
                    }
                }
            }
            let mut pending = self.pending_syscalls.clone();
            pending.sort_by_key(QueuedThresholdSyscall::call_id);
            for mut call in pending {
                if call
                    .execution()
                    .is_some_and(|e| new_height > e.context.expires_at_height)
                {
                    continue;
                }
                let id = call.call_id();
                call.validate_pending(&self.chain_id, &accounting, &self.ica_transcript.pk_bytes)?;
                let mut e = call.execution().unwrap().clone();
                let mut cmd_obj = commands.remove(&(id, 0));
                let until = e.context.expires_at_height;
                let slot = e.context.key_slot;
                let current = staged_committee_epochs.get(&slot);
                let candidate = e.self_test.as_ref().and_then(|test| {
                    current.and_then(|state| {
                        let proposed =
                            crate::threshold::candidate(state, test.rotation, new_height).ok()?;
                        let regs = stake_checked_members(
                            proposed.members.values(),
                            &staged_l2_signers,
                            &staged_accounts,
                        );
                        test.resolve(&self.chain_id, &accounting, state, &regs, new_height)
                            .ok()
                    })
                });
                let committee = if e.self_test.is_some() {
                    candidate.as_ref()
                } else {
                    current
                };
                let mut crl_tbs = None;
                let invalid = new_height > e.valid_through
                    || e.spec.as_ref().is_some_and(|s| {
                        timestamp_unix_ms / 1000 > s.caa_valid_through_secs
                            || !s.identities_valid(call.caller_account(), &staged_identities)
                    })
                    || if e.self_test.is_some() {
                        committee.is_none()
                            || (slot == ThresholdKeySlot::VetKd && accounting.master.retired)
                    } else if let Some(crl) = &e.crl {
                        crl_tbs = staged_smt.frozen_crl_tbs(crl, e.context.enqueued_height)?;
                        crl_tbs.is_none()
                            || committee.is_none_or(|c| {
                                qtn_zk::threshold::hash("IssuerKey", &c.public_key_bytes).ok()
                                    != Some(*e.context.key_id)
                            })
                            || timestamp_unix_ms / 1000
                                >= crl
                                    .this_update
                                    .saturating_add(crate::orders::CRL_LIFETIME / 2)
                    } else {
                        match &call {
                            QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. } => {
                                let key = cert_smt_key(&self.ica_ski, serial_be);
                                staged_smt.records.get(&key).is_none_or(|r| {
                                    r.status
                                        != (CertLifecycleStatus::PendingIssuance { call_id: id })
                                })
                            }
                            QueuedThresholdSyscall::VetKdDerive { .. } => accounting.master.retired,
                        }
                    };
                if let Some(ref mut fc) = filter_ctx {
                    if (new_height > until || invalid) && cmd_obj.is_some() {
                        if let Some(dropped) = cmd_obj.take() {
                            fc.stale_threshold_keys.push(dropped.pool_key());
                        }
                    }
                }
                let mut result = None;
                if new_height > until {
                    result = Some(Err("ORDER_EXPIRED".to_string()));
                } else if invalid {
                    result = Some(Err("ORDER_AUTHORIZATION_LOST".to_string()));
                } else {
                    if e.current().is_some_and(|a| {
                        committee.is_none_or(|s| s.epoch != a.exec_epoch)
                            || new_height > e.attempt_deadline
                    }) {
                        if cmd_obj.is_some() {
                            if let Some(ref mut fc) = filter_ctx {
                                if let Some(dropped) = cmd_obj.take() {
                                    fc.stale_threshold_keys.push(dropped.pool_key());
                                }
                            } else {
                                return Err("stale attempt must close before reassignment".into());
                            }
                        }
                        e.close()?;
                    }
                    if let Some(full_cmd) = cmd_obj.as_ref() {
                        let action = &full_cmd.action;
                        let is_filtering_cmd = filter_ctx.is_some();
                        let saved_cmd_state = is_filtering_cmd.then(|| {
                            staged_smt.begin_savepoint();
                            staged_identities.begin_savepoint();
                            (e.clone(), accounting.clone(), staged_history.clone())
                        });
                        let mut cmd_dirty = DirtyStateTracker::default();
                        let cmd_res: Result<Option<Result<ThresholdSyscallReceipt, String>>, String> = (|| {
                            let state = committee.ok_or("committee not active")?;
                            let eligible = stake_checked_members(
                                state.members.values(),
                                &staged_l2_signers,
                                &staged_accounts,
                            );
                            let roster = Roster {
                                state,
                                registrations: &eligible,
                            };
                            if eligible.values().filter(|r| r.active).count() < state.threshold {
                                return Err("insufficient eligible signers".into());
                            }
                            let mut cmd_result = None;
                            if let Some(rec) = e.advance_with_mode(
                                new_height,
                                &call,
                                &roster,
                                &mut accounting,
                                action,
                                crl_tbs.as_deref(),
                                witness_free_replay,
                            )? {
                                if is_filtering_cmd
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                if let Some(spec) = &e.spec {
                                    let key =
                                        cert_smt_key(&self.ica_ski, &spec.registration.serial_bytes);
                                    for uri in &spec.uri_sans {
                                        if let Some(old) = supersede_identity_record_key(
                                            &mut staged_smt,
                                            &staged_identities,
                                            uri,
                                            &block_time_utc,
                                            new_height,
                                        )? {
                                            cmd_dirty.certs.insert(old);
                                            cmd_dirty.ct_events.push(staged_smt.records[&old].clone());
                                        }
                                        bind_identity(
                                            &mut staged_identities,
                                            uri,
                                            call.caller_account(),
                                            key,
                                            new_height,
                                        );
                                        cmd_dirty.identities.insert(uri.clone());
                                    }
                                }
                                if let (
                                    Action::DeliverVetKdReceipt { derivation: x },
                                    Some(d),
                                    None,
                                ) = (action, e.derivation.as_ref(), &e.self_test)
                                {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged_l2_signers,
                                    )?;
                                    let input =
                                        crate::pq_vetkd::protocol::ShareInput::from_call(&call, d)?;
                                    let input_digest = input.digest()?;
                                    let deriv_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::Derivation {
                                            derivation: d.clone(),
                                            input_digest,
                                            roster: members.id,
                                        },
                                    )?;
                                    let is_public_tpk = e.beacon_round.is_some()
                                        || parse_chain_timelock_utc_scope(&self.chain_id, &input.scope)
                                            .is_some_and(|_| {
                                                (input.identity.is_empty()
                                                    || input.identity
                                                        == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                                    && input.tpk
                                                        == crate::pq_vetkd::derive_public_transport_keypair(
                                                            &self.chain_id,
                                                            &input.scope,
                                                            &input.identity,
                                                        )
                                                        .0
                                            });
                                    let aggregate_digest = crate::threshold::Id::new(
                                        qtn_zk::threshold::hash("VetKdAggregate", &x.aggregate)?,
                                    );
                                    let delivery_rec = Record::new(
                                        new_height,
                                        EvidenceRecord::VetKdDelivery {
                                            derivation_anchor: deriv_rec.id,
                                            call_id: id,
                                            contributions_root: x.contributions_root,
                                            requester: call.caller_account(),
                                            paid_gas: call.paid_gas(),
                                            delivered_height: new_height,
                                            challenge_until_height: new_height.saturating_add(
                                                crate::threshold_history::VETKD_DISPUTE_CHALLENGE_WINDOW_BLOCKS,
                                            ),
                                            response_deadline_height: 0,
                                            proven_signers: Vec::new(),
                                            resolved: false,
                                            debited_account: Some(e.debited_account),
                                            output_digests: x.output_digests.clone(),
                                            aggregate_digest,
                                            public_tpk_verified: is_public_tpk,
                                            enqueued_height: call.enqueued_height(),
                                        },
                                    )?;
                                    for entry in [members, deriv_rec, delivery_rec] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged_history.put(entry);
                                    }
                                }
                                let rec = if let Some(t) = &e.self_test {
                                    let master = if slot == ThresholdKeySlot::VetKd {
                                        self.vetkd_mpk.for_epoch(state)?
                                    } else {
                                        std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                                    };
                                    call.finish_test(t, &mut accounting, &master, new_height, action)?
                                } else {
                                    rec
                                };
                                if is_filtering_cmd {
                                    if let (
                                        QueuedThresholdSyscall::VetKdDerive {
                                            enforced_scope,
                                            identity,
                                            tpk,
                                            ..
                                        },
                                        ThresholdSyscallReceipt::VetKdDerived {
                                            aggregated_share, ..
                                        },
                                    ) = (&call, &rec)
                                    {
                                        let master = self.vetkd_mpk.for_epoch(
                                            staged_committee_epochs
                                                .get(&ThresholdKeySlot::VetKd)
                                                .ok_or("missing vetKD epoch")?,
                                        )?;
                                        let b_round = e.beacon_round.or_else(|| {
                                            (identity
                                                == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                                .then(|| {
                                                    parse_chain_beacon_round_scope(
                                                        &self.chain_id,
                                                        enforced_scope,
                                                    )
                                                })
                                                .flatten()
                                        });
                                        if let Some(round) = b_round {
                                            if block_submitted_beacon_rounds.contains(&round) {
                                                return Err("DEFER:BEACON_SEED_IN_DELIVERY_BLOCK".into());
                                            }
                                            let (expected_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk != expected_tpk {
                                                return Err("STRONG_BEACON_TPK_MISMATCH".into());
                                            }
                                            crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                &master,
                                                &pub_tsk,
                                                enforced_scope,
                                                identity,
                                                aggregated_share,
                                            )?;
                                        } else if parse_chain_timelock_utc_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                        .is_some()
                                            && (identity.is_empty()
                                                || identity
                                                    == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY)
                                        {
                                            let (pub_tpk, pub_tsk) =
                                                crate::pq_vetkd::derive_public_transport_keypair(
                                                    &self.chain_id,
                                                    enforced_scope,
                                                    identity,
                                                );
                                            if *tpk == pub_tpk {
                                                let sk_tl = crate::pq_vetkd::client_recover_and_verify_identity_key(
                                                    &master,
                                                    &pub_tsk,
                                                    enforced_scope,
                                                    identity,
                                                    aggregated_share,
                                                )?;
                                                sk_tl.to_compact_cbor_bytes()?;
                                            }
                                        }
                                    }
                                }
                                cmd_result = Some(Ok(rec));
                            } else {
                                if is_filtering_cmd
                                    && stage1_new_vetkd_count > 0
                                    && (accounting.master.retired
                                        || accounting
                                            .master
                                            .used
                                            .saturating_add(stage1_new_vetkd_count)
                                            > accounting.master.limit)
                                {
                                    return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                                }
                                // Retain the finalized participant lock as the only valid
                                // anchor for signed MPC broadcast conflicts.
                                if e.current().is_some() {
                                    let members = Record::committee(
                                        new_height,
                                        roster.state,
                                        &staged_l2_signers,
                                    )?;
                                    let roster = members.id;
                                    let body = if let Some(s) = &e.signing {
                                        let QueuedThresholdSyscall::ThresholdX509Sign {
                                            tbs_der, ..
                                        } = &call
                                        else {
                                            return Err("wrong batch type".into());
                                        };
                                        let tbs = crl_tbs.as_deref().unwrap_or(tbs_der.as_slice());
                                        let pk: &[u8; PK_BYTES] = committee
                                            .ok_or("missing committee")?
                                            .public_key_bytes
                                            .as_slice()
                                            .try_into()
                                            .map_err(|_| "bad signing key")?;
                                        let mu = ByteArray::new(compute_mu(
                                            &compute_tr(pk),
                                            tbs,
                                            call.signing_context(),
                                        ));
                                        EvidenceRecord::Batch {
                                            signing: s.clone(),
                                            roster,
                                            mu,
                                        }
                                    } else {
                                        let derivation =
                                            e.derivation.clone().ok_or("missing decision")?;
                                        let input_digest =
                                            crate::pq_vetkd::protocol::ShareInput::from_call(
                                                &call,
                                                &derivation,
                                            )?
                                            .digest()?;
                                        EvidenceRecord::Derivation {
                                            derivation,
                                            input_digest,
                                            roster,
                                        }
                                    };
                                    for entry in [members, Record::new(new_height, body)?] {
                                        cmd_dirty.threshold_history.insert(entry.id);
                                        staged_history.put(entry);
                                    }
                                }
                            }
                            Ok(cmd_result)
                        })();
                        match cmd_res {
                            Ok(r_opt) => {
                                if is_filtering_cmd {
                                    staged_smt.commit_savepoint();
                                    staged_identities.commit_savepoint();
                                    accepted_threshold_cmds.push(cmd_obj.take().unwrap());
                                }
                                tx_dirty.extend(cmd_dirty);
                                result = r_opt;
                            }
                            Err(err) => {
                                if let Some((prev_e, prev_acc, prev_hist)) = saved_cmd_state {
                                    staged_smt.rollback_savepoint();
                                    staged_identities.rollback_savepoint();
                                    e = prev_e;
                                    accounting = prev_acc;
                                    staged_history = prev_hist;
                                    let dropped = cmd_obj.take().unwrap();
                                    if let Some(ref mut fc) = filter_ctx {
                                        if err.starts_with("DEFER:") {
                                            fc.deferred_threshold_keys.push(dropped.pool_key());
                                        } else {
                                            fc.stale_threshold_keys.push(dropped.pool_key());
                                        }
                                    }
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    }
                    if e.current().is_some() && new_height >= e.attempt_deadline && result.is_none()
                    {
                        e.close()?;
                    }
                    if result.is_none() && new_height == until {
                        result = Some(Err("ORDER_EXPIRED".to_string()));
                    } else if result.is_none()
                        && slot == ThresholdKeySlot::VetKd
                        && e.derivation.is_none()
                        && accounting.master.used >= accounting.master.limit
                    {
                        result = Some(Err("MASTER_EXHAUSTED".to_string()));
                    }
                }
                if invalid && cmd_obj.is_some() || new_height > until && cmd_obj.is_some() {
                    return Err("command for stale or revoked order".into());
                }
                if let Some(rec) = result {
                    accounting.settle_vetkd(&e)?;
                    tx_dirty.syscalls.insert(id);
                    outcomes.insert(id, rec);
                    *call.execution_mut() = Some(e);
                    ready_syscalls.push(call);
                } else {
                    if call.execution() != Some(&e) {
                        tx_dirty.syscalls.insert(id);
                    }
                    *call.execution_mut() = Some(e);
                    newly_queued_syscalls.push(call);
                }
            }
            for tag in 1..=3 {
                let Some(full_cmd) = commands.remove(&(0, tag)) else {
                    continue;
                };
                let is_filtering_cmd = filter_ctx.is_some();
                let prev_grant_state = is_filtering_cmd.then(|| {
                    (
                        staged_next_call_id,
                        accounting.clone(),
                        newly_queued_syscalls.len(),
                    )
                });
                let grant_res: Result<u64, String> = (|| {
                    let Action::AuthorizeCommitteeSelfTest { grant } = &full_cmd.action else {
                        return Err("invalid self-test command".into());
                    };
                    let slot = grant.target.slot;
                    if self.pending_syscalls.iter().any(|q| {
                        q.execution()
                            .filter(|e| new_height <= e.context.expires_at_height)
                            .and_then(|e| e.self_test.as_ref())
                            .is_some_and(|t| t.slot == slot)
                    }) {
                        return Err("test already pending".into());
                    }
                    let state = staged_committee_epochs
                        .get(&slot)
                        .ok_or("missing self-test slot")?;
                    if self.committee_epochs.get(&slot) != Some(state) {
                        return Err("test target must be finalized".into());
                    }
                    let target =
                        crate::threshold::candidate(state, grant.target.rotation, new_height)?;
                    if target.members.values().any(|a| {
                        staged_accounts
                            .get(a)
                            .is_none_or(|x| x.locked_bond_uqtn < MIN_L2_SIGNER_BOND_UQTN)
                    }) {
                        return Err("ineligible self-test committee".into());
                    }
                    let test_regs = member_registrations_raw(
                        state.members.values().chain(target.members.values()),
                        &staged_l2_signers,
                    );
                    grant.verify_with_mode(
                        &self.chain_id,
                        new_height,
                        &accounting,
                        state,
                        &test_regs,
                        &self.vetkd_mpk,
                        witness_free_replay,
                    )?;
                    let id = allocate_call_id(&mut staged_next_call_id)?;
                    newly_queued_syscalls.push(grant.enqueue(
                        &self.chain_id,
                        new_height,
                        id,
                        &mut accounting,
                    )?);
                    if is_filtering_cmd
                        && stage1_new_vetkd_count > 0
                        && (accounting.master.retired
                            || accounting
                                .master
                                .used
                                .saturating_add(stage1_new_vetkd_count)
                                > accounting.master.limit)
                    {
                        return Err("DEFER:MASTER_HEADROOM_RESERVED".into());
                    }
                    Ok(id)
                })();
                match grant_res {
                    Ok(id) => {
                        tx_dirty.syscalls.insert(id);
                        if is_filtering_cmd {
                            accepted_threshold_cmds.push(full_cmd);
                        }
                    }
                    Err(err) => {
                        if let Some((prev_id, prev_acc, prev_len)) = prev_grant_state {
                            staged_next_call_id = prev_id;
                            accounting = prev_acc;
                            newly_queued_syscalls.truncate(prev_len);
                            if let Some(ref mut fc) = filter_ctx {
                                if err.starts_with("DEFER:") {
                                    fc.deferred_threshold_keys.push(full_cmd.pool_key());
                                } else {
                                    fc.stale_threshold_keys.push(full_cmd.pool_key());
                                }
                            }
                        } else {
                            return Err(err);
                        }
                    }
                }
            }
            accounting.spent_bundles.retain(|(tag, _, epoch), _| {
                staged_committee_epochs
                    .values()
                    .any(|s| s.key_slot.tag_byte() == *tag && *epoch >= s.epoch)
            });
            if !commands.is_empty() {
                if let Some(ref mut fc) = filter_ctx {
                    for (k, _) in commands {
                        fc.stale_threshold_keys.push(k);
                    }
                } else {
                    return Err("unknown, terminal or unfinalized order".into());
                }
            }
            if filter_ctx.is_some() {
                for command in accepted_threshold_cmds {
                    self.pending_system_ops.push(SystemOp::Threshold { command });
                }
            }
            if newly_queued_syscalls
                .iter()
                .filter(|q| {
                    q.execution().is_none_or(|e| {
                        e.crl.is_none() && e.self_test.is_none() && e.beacon_round.is_none()
                    })
                })
                .count()
                > MAX_PENDING
            {
                return Err("threshold backlog full".into());
            }
            for call in &mut newly_queued_syscalls {
                if call.enqueued_height() != new_height || call.execution().is_some() {
                    continue;
                }
                let (spec, valid) = match specs.remove(&call.call_id()) {
                    Some((spec, valid)) => (Some(spec), valid),
                    None => (None, u64::MAX),
                };
                let fee = payers.remove(&call.call_id()).ok_or("missing order fee")?;
                call.enqueue(
                    &self.chain_id,
                    &accounting,
                    &self.ica_transcript.pk_bytes,
                    spec,
                    valid,
                    fee,
                )?;
            }
            // A caller can keep only one derivation order in flight, including
            // paid-by-another-account requests and the gaps between attempts.
            let mut callers = BTreeSet::new();
            for call in &newly_queued_syscalls {
                if matches!(call, QueuedThresholdSyscall::VetKdDerive { .. })
                    && call
                        .execution()
                        .is_none_or(|e| e.self_test.is_none() && e.beacon_round.is_none())
                    && !callers.insert(call.caller_account())
                {
                    return Err("vetKD order already pending for caller".into());
                }
            }
        } else {
            if self
                .pending_syscalls
                .iter()
                .any(|c| c.execution().is_some())
            {
                return Err("Simplex orders cannot use direct signing".into());
            }
            ready_syscalls.clone_from(&self.pending_syscalls);
            tx_dirty
                .syscalls
                .extend(ready_syscalls.iter().map(QueuedThresholdSyscall::call_id));
        }

        // Replay: the threshold network is not re-queried; the recorded receipts (committed in
        // `receipts_root`) must match any deterministic Stage-1 challenge refund receipts plus
        // exactly the queued Stage-2 calls, in order.
        let stage1_receipts_len = delivered_receipts.len();
        let recorded_receipts = replay.filter(|_| !simplex).map(|b| &b.delivered_receipts);
        if let Some(rec) = recorded_receipts {
            let expected_len = stage1_receipts_len + ready_syscalls.len();
            if rec.len() != expected_len || rec[..stage1_receipts_len] != delivered_receipts[..] {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt count {} != expected {}",
                    new_height,
                    rec.len(),
                    expected_len
                ));
            }
            let mut bad_call_id = None;
            for (r, c) in rec[stage1_receipts_len..].iter().zip(&ready_syscalls) {
                let valid_match = r.call_id() == c.call_id()
                    && r.completed_height() == new_height
                    && match (r, c) {
                        (
                            ThresholdSyscallReceipt::SyscallFailed { caller_account, .. },
                            call,
                        ) => *caller_account == call.caller_account(),
                        (
                            ThresholdSyscallReceipt::VetKdDerived {
                                enforced_scope: rs,
                                identity: ri,
                                aggregated_share,
                                ..
                            },
                            QueuedThresholdSyscall::VetKdDerive {
                                enforced_scope: cs,
                                identity: ci,
                                ..
                            },
                        ) => {
                            let expected_t = staged_committee_epochs
                                .get(&ThresholdKeySlot::VetKd)
                                .map(|s| s.threshold)
                                .unwrap_or(self.vetkd_mpk.threshold);
                            rs == cs
                                && ri == ci
                                && aggregated_share.validate_for_threshold(expected_t).is_ok()
                        }
                        (
                            ThresholdSyscallReceipt::X509CertificateIssued {
                                serial_hex,
                                cert_der,
                                ..
                            },
                            QueuedThresholdSyscall::ThresholdX509Sign {
                                serial_be, tbs_der, ..
                            },
                        ) => {
                            *serial_hex == hex::encode(serial_be)
                                && cert_der.len() > SIG_BYTES
                                && cert_der.as_slice()
                                    == assemble_x509_certificate_der(
                                        tbs_der,
                                        cert_der[cert_der.len() - SIG_BYTES..].try_into().unwrap(),
                                    )
                                && verify_and_extract_x509_cert_serial_and_pk(
                                    cert_der,
                                    &self.ica_transcript.pk_bytes,
                                )
                                .is_ok_and(|(extracted_serial, _)| {
                                    extracted_serial == serial_be.as_slice()
                                })
                        }
                        _ => false,
                    };
                if !valid_match {
                    bad_call_id = Some(c.call_id());
                    break;
                }
            }
            if let Some(cid) = bad_call_id {
                return Err(format!(
                    "REPLAY_DIVERGED: block #{} receipt for call_id={} does not match queued syscall or fails signature verification",
                    new_height, cid
                ));
            }
        }

        for (call_index, call) in ready_syscalls.iter().enumerate() {
            let pending_key = match call {
                QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. }
                    if !serial_be.is_empty() =>
                {
                    Some(cert_smt_key(&self.ica_ski, serial_be))
                }
                _ => None,
            };
            let revoked = pending_key.is_some_and(|key| {
                staged_smt.records.get(&key).is_none_or(|r| {
                    r.status
                        != (CertLifecycleStatus::PendingIssuance {
                            call_id: call.call_id(),
                        })
                })
            });
            let res: Result<ThresholdSyscallReceipt, String> = if simplex {
                outcomes
                    .remove(&call.call_id())
                    .ok_or("missing order result")?
            } else if revoked {
                Err("ORDER_REVOKED".into())
            } else {
                match recorded_receipts {
                    Some(rec) => match &rec[stage1_receipts_len + call_index] {
                        ThresholdSyscallReceipt::SyscallFailed { error, .. } => Err(error.clone()),
                        ok => Ok(ok.clone()),
                    },
                    None => match call {
                        QueuedThresholdSyscall::VetKdDerive {
                            call_id,
                            enforced_scope,
                            identity,
                            ciphertext,
                            tpk,
                            ..
                        } => {
                            let (pub_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            let verify_tsk = if *tpk == pub_tpk {
                                Some(&pub_tsk)
                            } else {
                                None
                            };
                            self.p2p_cluster
                                .derive_vetkd_with_live_quorum_optional_ct_verified(
                                    *call_id,
                                    enforced_scope,
                                    identity,
                                    staged_committee_epochs
                                        .get(&ThresholdKeySlot::VetKd)
                                        .map(|s| s.threshold)
                                        .unwrap_or(self.vetkd_mpk.threshold),
                                    ciphertext.as_ref(),
                                    tpk,
                                    verify_tsk,
                                )
                                .map(|agg| ThresholdSyscallReceipt::VetKdDerived {
                                    call_id: *call_id,
                                    completed_height: new_height,
                                    enforced_scope: enforced_scope.clone(),
                                    identity: identity.clone(),
                                    aggregated_share: agg,
                                })
                        }
                        QueuedThresholdSyscall::ThresholdX509Sign {
                            call_id,
                            signer_quorum,
                            serial_be,
                            tbs_der,
                            ..
                        } => (PresigCoordinator {
                            p2p_cluster: &self.p2p_cluster,
                            ica_transcript: &self.ica_transcript,
                            public_bundle_queue: &mut self.public_bundle_queue,
                            presig_holders: &mut self.presig_holders,
                            next_bundle_id: &mut self.next_bundle_id,
                            presig_bundles_generated: &mut self.presig_bundles_generated,
                        })
                        .threshold_sign(signer_quorum, tbs_der)
                        .map(|(sig, win_slot)| ThresholdSyscallReceipt::X509CertificateIssued {
                            call_id: *call_id,
                            completed_height: new_height,
                            serial_hex: hex::encode(serial_be),
                            cert_der: ByteBuf::from(assemble_x509_certificate_der(tbs_der, &sig)),
                            winning_slot: win_slot,
                        }),
                    },
                }
            };

            match res {
                Ok(rec) => {
                    if let Some(key) = pending_key {
                        if revoked {
                            return Err("order already revoked".into());
                        }
                        let mut record = staged_smt.records[&key].clone();
                        record.status = CertLifecycleStatus::Active;
                        record.updated_at_height = new_height;
                        staged_smt.try_upsert_record(key, record.clone(), new_height)?;
                        tx_dirty.certs.insert(key);
                        tx_dirty.ct_events.push(record);
                    }
                    if let (
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            tpk,
                            execution,
                            ..
                        },
                        ThresholdSyscallReceipt::VetKdDerived {
                            aggregated_share, ..
                        },
                    ) = (call, &rec)
                    {
                        let master = if simplex {
                            self.vetkd_mpk.for_epoch(
                                staged_committee_epochs
                                    .get(&ThresholdKeySlot::VetKd)
                                    .ok_or("missing vetKD epoch")?,
                            )?
                        } else {
                            std::borrow::Cow::Borrowed(&self.vetkd_mpk)
                        };
                        let beacon_round = execution
                            .as_ref()
                            .and_then(|e| e.beacon_round)
                            .or_else(|| {
                                (identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY)
                                    .then(|| {
                                        parse_chain_beacon_round_scope(
                                            &self.chain_id,
                                            enforced_scope,
                                        )
                                    })
                                    .flatten()
                            });
                        if let Some(round) = beacon_round {
                            // `R2-TB-01`: Forbid any `SubmitBeaconSeed` for `round` in the same
                            // block that delivers `round`'s threshold key (prevents Byzantine
                            // delivery-block proposer from decrypting `sk_r` and grinding a seed).
                            if block_submitted_beacon_rounds.contains(&round) {
                                return Err(format!(
                                    "BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN: block #{} cannot both submit a seed for round {} and settle it",
                                    new_height, round
                                ));
                            }
                            let (expected_tpk, pub_tsk) =
                                crate::pq_vetkd::derive_public_transport_keypair(
                                    &self.chain_id,
                                    enforced_scope,
                                    identity,
                                );
                            if *tpk != expected_tpk {
                                return Err(
                                    "STRONG_BEACON_TPK_MISMATCH: beacon call did not use canonical tpk_pub"
                                        .into(),
                                );
                            }
                            let sk_beacon =
                                match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                    &master,
                                    &pub_tsk,
                                    enforced_scope,
                                    identity,
                                    aggregated_share,
                                ) {
                                    Ok(sk) => sk,
                                    Err(e) if !simplex => {
                                        // `R2-VK-02` & `R2-TB-01`: Single-host fallback degrades cleanly
                                        // to `SyscallFailed` while retiring `round` (`weak = true`) and
                                        // purging `NS_BEACON_BUF` so seed collection never re-opens on `round`.
                                        self.retire_failed_strong_beacon_round(
                                            accounting.active_vetkd_master(),
                                            round,
                                            call.enqueued_height(),
                                            execution.as_ref().and_then(|ex| ex.beacon_seed_set_root),
                                            new_height,
                                            timestamp_unix_ms,
                                            effective_slot,
                                            &staged_accounts,
                                            &mut staged_beacon_buffer,
                                            &mut staged_beacon_entries,
                                            &mut tx_dirty,
                                            staged_latest_strong_beacon,
                                            &mut staged_latest_strong_beacon_round,
                                            &mut staged_active_round_start_height,
                                            &mut staged_active_round_start_slot,
                                        );
                                        delivered_receipts.push(
                                            ThresholdSyscallReceipt::SyscallFailed {
                                                debited_account: call.caller_account(),
                                                call_id: call.call_id(),
                                                completed_height: new_height,
                                                caller_account: call.caller_account(),
                                                error: truncate_error(&format!(
                                                    "STRONG_BEACON_KEY_RECOVERY_FAILED: {e}"
                                                )),
                                                refunded_gas: 0,
                                            },
                                        );
                                        continue;
                                    }
                                    Err(e) => return Err(e),
                                };
                            let sk_digest = sk_beacon.canonical_sk_digest()?;
                            let enqueued_h = call.enqueued_height();
                            let round_commits: Vec<BeaconSeedCommitmentRecord> =
                                staged_beacon_buffer
                                    .iter()
                                    .filter(|((r, _), _)| *r == round)
                                    .map(|(_, rec)| rec.clone())
                                    .collect();
                            // `R2-TB-01` & `V07`: Defense-in-depth verification that every settled
                            // seed was committed strictly BEFORE derivation enqueue AND matches
                            // the frozen `seed_set_root` committed at enqueue!
                            if round_commits.iter().any(|rec| rec.committed_height >= enqueued_h) {
                                return Err(format!(
                                    "BEACON_SEED_AFTER_TRIGGER_FORBIDDEN: round {} buffer contains seed with committed_height >= enqueued_height {}",
                                    round, enqueued_h
                                ));
                            }
                            let commit_refs: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                                round_commits.iter().map(|r| (&r.contributor, r)).collect();
                            let actual_seed_set_root =
                                compute_beacon_seed_set_root(round, &commit_refs);
                            if let Some(expected_root) =
                                execution.as_ref().and_then(|e| e.beacon_seed_set_root)
                            {
                                if *expected_root != actual_seed_set_root {
                                    return Err(format!(
                                        "BEACON_SEED_SET_ROOT_MISMATCH: round {} frozen root {} != settled root {}",
                                        round,
                                        hex::encode(*expected_root),
                                        hex::encode(actual_seed_set_root)
                                    ));
                                }
                            }
                            let total_distinct_committers = round_commits.len() as u32;
                            // Only a landmark-authenticated historical header can substitute for
                            // pruned ciphertexts. Live validators always run the full FO check.
                            let pruned = round_commits.iter().any(|r| r.ciphertext.is_none());
                            let archived = if pruned {
                                let a = replay_settlement
                                    .filter(|_| witness_free_replay)
                                    .ok_or("BEACON_SEED_WITNESS_MISSING")?;
                                if a.round != round
                                    || a.target_height != enqueued_h
                                    || a.resolved_height != new_height
                                    || a.resolved_timestamp_unix_ms != timestamp_unix_ms
                                    || *a.sk_digest != sk_digest
                                    || *a.seed_set_root != actual_seed_set_root
                                    || !a.slashed_contributors.windows(2).all(|w| w[0] < w[1])
                                    || a.slashed_contributors
                                        .iter()
                                        .any(|id| !staged_beacon_buffer.contains_key(&(round, *id)))
                                {
                                    return Err("BEACON_REPLAY_SETTLEMENT_MISMATCH".into());
                                }
                                Some(a)
                            } else {
                                None
                            };
                            let decrypt = |rec: &BeaconSeedCommitmentRecord| {
                                let pt = zeroize::Zeroizing::new(
                                    crate::pq_vetkd::vetkd_ibe_decrypt(
                                        &master,
                                        &sk_beacon,
                                        rec.ciphertext.as_deref()?,
                                    )
                                    .ok()?,
                                );
                                <[u8; 32]>::try_from(pt.as_slice())
                                    .ok()
                                    .map(zeroize::Zeroizing::new)
                            };
                            // Indexed parallel iteration preserves the overlay's AccountId order.
                            let decoded: Vec<_> = if pruned {
                                Vec::new()
                            } else if round_commits.len() >= 4 {
                                round_commits.par_iter().map(decrypt).collect()
                            } else {
                                round_commits.iter().map(decrypt).collect()
                            };
                            let mut slashed_contributors = Vec::new();
                            for (i, rec) in round_commits.iter().enumerate() {
                                let key = (round, rec.contributor);
                                staged_beacon_buffer.remove(&key);
                                tx_dirty.beacon_buffer.insert(key);
                                let invalid = match archived {
                                    Some(a) => a
                                        .slashed_contributors
                                        .binary_search(&rec.contributor)
                                        .is_ok(),
                                    None => decoded[i].is_none(),
                                };
                                if invalid {
                                    Self::slash_validator_stake_on_staged(
                                        &mut staged_accounts,
                                        self.insurance_pool_account,
                                        rec.contributor,
                                        SLASH_BPS_BEACON_GARBAGE,
                                        &mut block_slashed_uqtn,
                                        &mut block_slash_burned_uqtn,
                                    )?;
                                    tx_dirty.accounts.insert(rec.contributor);
                                    tx_dirty.accounts.insert(self.insurance_pool_account);
                                    slashed_contributors.push(rec.contributor);
                                }
                            }
                            let contributor_count =
                                total_distinct_committers - slashed_contributors.len() as u32;
                            let min_contributors =
                                self.max_beacon_seed_contributors_on(&staged_accounts) as u32;
                            let weak = contributor_count == 0
                                || total_distinct_committers < min_contributors;
                            let beacon_output: Hash256 = if let Some(a) = archived {
                                if a.weak != weak
                                    || a.min_contributors != min_contributors
                                    || a.contributor_count != contributor_count
                                {
                                    return Err("BEACON_REPLAY_CONTRIBUTOR_MISMATCH".into());
                                }
                                *a.beacon_output
                            } else {
                                use sha3::Digest;
                                let mut bh = Sha3_256::new();
                                bh.update(b"QTN-STRONG-BEACON-V1|");
                                bh.update((self.chain_id.len() as u32).to_be_bytes());
                                bh.update(self.chain_id.as_bytes());
                                bh.update(round.to_be_bytes());
                                bh.update(staged_latest_strong_beacon);
                                bh.update(contributor_count.to_be_bytes());
                                for (rec, seed) in round_commits.iter().zip(decoded) {
                                    if let Some(seed) = seed {
                                        bh.update(rec.contributor.as_bytes());
                                        bh.update(seed.as_slice());
                                    }
                                }
                                bh.finalize().into()
                            };
                            let target_height = enqueued_h;
                            let bkey = beacon_round_state_key(round);
                            staged_beacon_entries.insert(
                                bkey,
                                BeaconNamespaceEntry::StrongBeacon {
                                    strong_beacon: StrongBeaconRecord {
                                        round,
                                        target_height,
                                        resolved_height: new_height,
                                        resolved_timestamp_unix_ms: timestamp_unix_ms,
                                        contributor_count,
                                        beacon_output: ByteArray::new(beacon_output),
                                        sk_digest: ByteArray::new(sk_digest),
                                        slashed_contributors,
                                        weak,
                                        min_contributors,
                                        seed_set_root: ByteArray::new(actual_seed_set_root),
                                        master_key_id: accounting.active_vetkd_master(),
                                    },
                                },
                            );
                            tx_dirty.beacon_entries.insert(bkey);
                            if round > staged_latest_strong_beacon_round {
                                staged_latest_strong_beacon_round = round;
                                if !weak {
                                    staged_latest_strong_beacon = beacon_output;
                                }
                                // `B04` & `R2-TB-03`: Always start the next round's collection
                                // window fresh from this settlement height/slot so downtime never
                                // produces zero-seed backlog catch-up rounds!
                                staged_active_round_start_height = new_height;
                                staged_active_round_start_slot = effective_slot;
                            }
                        } else if let Some(unlock_unix_secs) =
                            parse_chain_timelock_utc_scope(&self.chain_id, enforced_scope)
                        {
                            if identity.is_empty()
                                || identity == crate::pq_vetkd::DEFAULT_PUBLIC_TIMELOCK_IDENTITY
                            {
                                let (pub_tpk, pub_tsk) =
                                    crate::pq_vetkd::derive_public_transport_keypair(
                                        &self.chain_id,
                                        enforced_scope,
                                        identity,
                                    );
                                if *tpk == pub_tpk {
                                    let tl_key = timelock_utc_state_key(unlock_unix_secs);
                                    if !staged_beacon_entries.contains_key(&tl_key) {
                                        let sk_tl = match crate::pq_vetkd::client_recover_and_verify_identity_key(
                                            &master,
                                            &pub_tsk,
                                            enforced_scope,
                                            identity,
                                            aggregated_share,
                                        ) {
                                            Ok(sk) => sk,
                                            Err(e) if !simplex => {
                                                delivered_receipts.push(
                                                    ThresholdSyscallReceipt::SyscallFailed {
                                                        debited_account: call.caller_account(),
                                                        call_id: call.call_id(),
                                                        completed_height: new_height,
                                                        caller_account: call.caller_account(),
                                                        error: truncate_error(&format!(
                                                            "TIMELOCK_KEY_RECOVERY_FAILED: {e}"
                                                        )),
                                                        refunded_gas: 0,
                                                    },
                                                );
                                                continue;
                                            }
                                            Err(e) => return Err(e),
                                        };
                                        let packed_cbor = sk_tl.to_compact_cbor_bytes()?;
                                        staged_beacon_entries.insert(
                                            tl_key,
                                            BeaconNamespaceEntry::PublicTimelockKey {
                                                timelock_key: PublicTimelockKeyRecord {
                                                    unlock_unix_secs,
                                                    resolved_height: new_height,
                                                    resolved_timestamp_unix_ms: timestamp_unix_ms,
                                                    mpk_digest: ByteArray::new(sk_tl.mpk_digest),
                                                    packed_sk_cbor: ByteBuf::from(packed_cbor),
                                                },
                                            },
                                        );
                                        tx_dirty.beacon_entries.insert(tl_key);
                                    }
                                }
                            }
                        }
                    }
                    delivered_receipts.push(rec)
                }
                Err(e) => {
                    let caller = call.caller_account();
                    let payer = call.execution().map_or(caller, |e| e.debited_account);
                    let refunded = call.refundable_gas()?;
                    if refunded > 0 {
                        let acct = staged_accounts
                            .get_mut(&payer)
                            .ok_or("refund payer missing")?;
                        acct.received_gas = acct
                            .received_gas
                            .checked_add(refunded)
                            .ok_or("refund overflow")?;
                        acct.received_gas
                            .checked_add(acct.minted_gas)
                            .ok_or("payer gas overflow")?;
                        staged_total_gas_supply = staged_total_gas_supply
                            .checked_add(refunded)
                            .ok_or("gas supply overflow")?;
                        block_gas_refunded = block_gas_refunded
                            .checked_add(refunded)
                            .ok_or("block refund overflow")?;
                        tx_dirty.accounts.insert(payer);
                        let open_h = staged_gas_rate.window_open_height.max(
                            if self.genesis_unix_ms == 0 {
                                staged_gas_rate.window_index * GAS_RATE_WINDOW_BLOCKS
                            } else {
                                0
                            },
                        );
                        if call.enqueued_height() >= open_h {
                            staged_gas_rate.window_gas_consumed = staged_gas_rate
                                .window_gas_consumed
                                .checked_sub(refunded)
                                .ok_or("refund exceeds window consumption")?;
                        }
                    }
                    // Keep the serial reserved. Never publish unissued serials
                    // on the CRL or replace an explicit cancellation reason.
                    if let (
                        Some(smt_key),
                        QueuedThresholdSyscall::ThresholdX509Sign { serial_be, .. },
                    ) = (pending_key, call)
                    {
                        staged_cert_owners.remove(serial_be.as_slice());
                        tx_dirty.certs.insert(smt_key);
                        if !revoked {
                            staged_smt.revoke_certificate_at(
                                &smt_key,
                                5,
                                &block_time_utc,
                                new_height,
                            )?;
                            tx_dirty
                                .ct_events
                                .push(staged_smt.records[&smt_key].clone());
                        }
                    }
                    if let Some((round, frozen_root)) = call
                        .execution()
                        .and_then(|ex| ex.beacon_round.map(|r| (r, ex.beacon_seed_set_root)))
                    {
                        self.retire_failed_strong_beacon_round(
                            accounting.active_vetkd_master(),
                            round,
                            call.enqueued_height(),
                            frozen_root,
                            new_height,
                            timestamp_unix_ms,
                            effective_slot,
                            &staged_accounts,
                            &mut staged_beacon_buffer,
                            &mut staged_beacon_entries,
                            &mut tx_dirty,
                            staged_latest_strong_beacon,
                            &mut staged_latest_strong_beacon_round,
                            &mut staged_active_round_start_height,
                            &mut staged_active_round_start_slot,
                        );
                    }
                    if simplex && e == "ORDER_EXPIRED" {
                        delivered_receipts.push(ThresholdSyscallReceipt::Expired {
                            call_id: call.call_id(),
                            completed_height: new_height,
                            caller_account: caller,
                            debited_account: payer,
                            refunded_gas: refunded,
                        });
                        continue;
                    }
                    delivered_receipts.push(ThresholdSyscallReceipt::SyscallFailed {
                        call_id: call.call_id(),
                        completed_height: new_height,
                        caller_account: caller,
                        debited_account: payer,
                        error: truncate_error(&e),
                        refunded_gas: refunded,
                    });
                }
            }
        }

        // =========================================================================

        if simplex {
            use crate::threshold::*;
            // CRL refresh is independent of the user queue and never consumes
            // user Gas. Queue at most one current version per issuer.
            if accounting.signed_genesis {
                for slot in [ThresholdKeySlot::Ica, ThresholdKeySlot::Root] {
                    let Some(issuer) = staged_committee_epochs.get(&slot) else {
                        continue;
                    };
                    if !accounting.active(slot, issuer.epoch) {
                        continue;
                    }
                    if newly_queued_syscalls.iter().any(|q| {
                        q.execution()
                            .is_some_and(|e| e.crl.is_some() && e.context.key_slot == slot)
                    }) {
                        continue;
                    }
                    let Ok(pk) = issuer.public_key_bytes.as_slice().try_into() else {
                        continue;
                    };
                    let ski = crate::x509::compute_ski_20(pk);
                    let now = timestamp_unix_ms / 1000;
                    let old = accounting.crls.get(&slot);
                    let recent = old
                        .filter(|v| now.saturating_sub(v.issued) < crate::orders::CRL_LIFETIME / 2);
                    let Some(entries) =
                        staged_smt.crl_entries_if_changed(&ski, recent.map(|v| v.revocations))?
                    else {
                        continue;
                    };
                    let Some(number) = old.map_or(0, |v| v.number).checked_add(1) else {
                        continue;
                    };
                    if staged_next_call_id >= VETKD_BASE_SESSION_LIMIT
                        || new_height.checked_add(TTL).is_none()
                    {
                        continue;
                    }
                    let dn = if slot == ThresholdKeySlot::Root {
                        crate::csr::root_crl_issuer(&self.root_cert_der, pk)?
                    } else {
                        self.ica_dn.clone()
                    };
                    let order = crate::orders::CrlOrder::prepare(&dn, ski, now, number, &entries)?;
                    let id = allocate_call_id(&mut staged_next_call_id)?;
                    newly_queued_syscalls.push(QueuedThresholdSyscall::enqueue_crl(
                        &self.chain_id,
                        id,
                        new_height,
                        slot,
                        &issuer.public_key_bytes,
                        order,
                    )?);
                    tx_dirty.syscalls.insert(id);
                }
            }
        }
        if self.strong_beacon_enabled() {
            if staged_latest_strong_beacon != self.latest_strong_beacon {
                for k in &tx_dirty.beacon_entries {
                    if let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
                        staged_beacon_entries.get_mut(k)
                    {
                        timestamp_anchor.latest_strong_beacon = ByteArray::new(staged_latest_strong_beacon);
                    }
                }
            }
            let next_round = staged_latest_strong_beacon_round.saturating_add(1);
            let budget_ready = if accounting.vetkd_due(new_height) {
                accounting
                    .vetkd_budget()?
                    .map(|b| b.free())
                    .transpose()?
                    .is_some_and(|f| f >= crate::pq_vetkd::lifecycle::ATTEMPTS)
            } else {
                true
            };
            let vetkd_ready = budget_ready
                && staged_committee_epochs
                    .get(&ThresholdKeySlot::VetKd)
                    .is_some_and(|st| {
                        (!accounting.signed_genesis
                            || accounting.active(ThresholdKeySlot::VetKd, st.epoch))
                            && !accounting.master.retired
                            && accounting.master.used < accounting.master.limit
                            && accounting.vetkd_epoch_remaining_slots(st.epoch) > 0
                    });
            let already_pending = newly_queued_syscalls.iter().any(|q| {
                q.execution().is_some_and(|e| e.beacon_round.is_some())
                    || matches!(
                        q,
                        QueuedThresholdSyscall::VetKdDerive {
                            enforced_scope,
                            identity,
                            ..
                        } if identity == crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY
                            && parse_chain_beacon_round_scope(&self.chain_id, enforced_scope)
                                .is_some()
                    )
            });
            // `B04` & `R2-TB-03`: While `vetkd_ready` is false (e.g. L2 offline or perturbation
            // pool exhausted) and no seeds are buffered yet, keep sliding the collection window
            // origin forward so the moment L2 recovers, `next_round` gets a full fresh window.
            let buffered_for_next: Vec<(&AccountId, &BeaconSeedCommitmentRecord)> =
                staged_beacon_buffer
                    .iter()
                    .filter(|((r, _), _)| *r == next_round)
                    .map(|((_, acct), rec)| (acct, rec))
                    .collect();
            let empty_fast_path = accounting.vetkd_active() && buffered_for_next.is_empty();
            if !empty_fast_path && !vetkd_ready && !already_pending && buffered_for_next.is_empty()
            {
                staged_active_round_start_height = new_height;
                staged_active_round_start_slot = effective_slot;
            }
            let (use_slots, target) = self.active_beacon_window_target_from(
                next_round,
                staged_active_round_start_height,
                staged_active_round_start_slot,
            );
            let window_reached = if use_slots {
                effective_slot >= target
            } else {
                new_height >= target
            };
            let (elapsed, window) = if use_slots {
                (
                    effective_slot.saturating_sub(staged_active_round_start_slot),
                    self.beacon_window_slots,
                )
            } else {
                (
                    new_height.saturating_sub(staged_active_round_start_height),
                    self.beacon_window_blocks,
                )
            };
            // A round which never entered the queue has no syscall TTL to release its bonds.
            if empty_fast_path && !already_pending && window_reached {
                // Only an actually empty frozen set may bypass extraction.
                // The legacy weak-round path also commits its canonical empty root.
                self.retire_failed_strong_beacon_round(
                    accounting.active_vetkd_master(),
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if !vetkd_ready
                && !already_pending
                && !buffered_for_next.is_empty()
                && elapsed >= window.saturating_mul(4).max(crate::threshold::TTL)
            {
                self.retire_failed_strong_beacon_round(
                    accounting.active_vetkd_master(),
                    next_round,
                    new_height,
                    None,
                    new_height,
                    timestamp_unix_ms,
                    effective_slot,
                    &staged_accounts,
                    &mut staged_beacon_buffer,
                    &mut staged_beacon_entries,
                    &mut tx_dirty,
                    staged_latest_strong_beacon,
                    &mut staged_latest_strong_beacon_round,
                    &mut staged_active_round_start_height,
                    &mut staged_active_round_start_slot,
                );
            } else if vetkd_ready
                && !already_pending
                && window_reached
                && staged_next_call_id < VETKD_BASE_SESSION_LIMIT
                && new_height.checked_add(crate::threshold::TTL).is_some()
            {
                let seed_set_root = compute_beacon_seed_set_root(next_round, &buffered_for_next);
                let id = allocate_call_id(&mut staged_next_call_id)?;
                let queued = if simplex {
                    accounting.hold_vetkd(new_height, false)?;
                    QueuedThresholdSyscall::enqueue_strong_beacon(
                        &self.chain_id,
                        id,
                        new_height,
                        next_round,
                        seed_set_root,
                        &accounting,
                    )?
                } else {
                    let enforced_scope = VetKdIdentityScope::BeaconRound { round: next_round }
                        .canonical_scope_for_chain(&self.chain_id);
                    let identity = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY.to_string();
                    let (tpk, _) = crate::pq_vetkd::derive_public_transport_keypair(
                        &self.chain_id,
                        &enforced_scope,
                        &identity,
                    );
                    QueuedThresholdSyscall::VetKdDerive {
                        call_id: id,
                        enqueued_height: new_height,
                        caller_account: AccountId::GATEWAY_PROPOSER,
                        paid_gas: 0,
                        enforced_scope,
                        identity,
                        ciphertext: None,
                        tpk,
                        execution: None,
                    }
                };
                newly_queued_syscalls.push(queued);
                tx_dirty.syscalls.insert(id);
            }
        }
        if simplex {
            accounting.verify_vetkd_queue(new_height, &newly_queued_syscalls)?;
            newly_queued_syscalls.sort_by_key(QueuedThresholdSyscall::call_id);
            delivered_receipts.sort_by_key(ThresholdSyscallReceipt::call_id);
        }
        if replay.is_some_and(|b| b.delivered_receipts != delivered_receipts) {
            return Err("REPLAY_DIVERGED: inconsistent threshold receipts".into());
        }
        check_refund_headroom(
            &newly_queued_syscalls,
            staged_total_gas_supply,
            |id| staged_accounts.get(&id).map(|a| a.total_gas()),
            None,
        )?;

        // =========================================================================
        // STAGE 3: E-RoT 5-Pool PoS Split (35/40/15/7/3) + 30d EMA Burn Recycling + staking rewards
        // =========================================================================
        let settlement = match self.settle_five_pools_on(
            &mut staged_accounts,
            &mut staged_ema,
            &mut staged_rewards,
            Some(&mut tx_dirty.staking_rewards),
            effective_slot,
            emission_slots,
            block_gas_mint_burned_uqtn,
            block_slash_burned_uqtn,
        ) {
            Ok(v) => v,
            Err(e) => {
                return Err(e);
            }
        };
        let new_cum_slashed = match self.cumulative_slashed_uqtn.checked_add(block_slashed_uqtn) {
            Some(v) => v,
            None => {
                return Err("cumulative slash overflow".into());
            }
        };
        let cum = (
            self.cumulative_gas_minted.checked_add(block_gas_minted),
            self.cumulative_gas_consumed.checked_add(block_gas_consumed),
            self.cumulative_gas_refunded.checked_add(block_gas_refunded),
        );
        let (Some(new_cum_gas_minted), Some(new_cum_gas_consumed), Some(new_cum_gas_refunded)) = cum
        else {
            return Err("cumulative gas accounting overflow".into());
        };

        self.stage_dacme_checkpoints(
            &mut staged_beacon_entries,
            new_height,
            next_fast_beacon,
            staged_latest_strong_beacon,
        );

        // Detach all staged overlays BEFORE taking `&mut self.*` to satisfy disjoint field borrows
        let smt_delta = staged_smt.detach();
        let accounts_delta = staged_accounts.detach();
        let delegations_delta = staged_delegations.detach();
        let cert_owners_delta = staged_cert_owners.detach();
        let identities_delta = staged_identities.detach();
        let used_dacme_delta = staged_used_dacme.detach();
        let l2_signers_delta = staged_l2_signers.detach();
        let committee_epochs_delta = staged_committee_epochs.detach();
        let processed_fraud_delta = staged_processed_fraud_proofs.detach();
        let reserve_votes_delta = staged_reserve_votes.detach();
        let rewards_delta = staged_rewards.detach();
        let beacon_buffer_delta = staged_beacon_buffer.detach();
        let beacon_entries_delta = staged_beacon_entries.detach();
        tx_dirty
            .beacon_entries
            .extend(beacon_entries_delta.changes().map(|(k, _)| *k));

        // Commit staged overlays atomically in O(|BlockMutations| log N)
        if let Some(undo_slot) = stage4_undo_out.as_deref_mut() {
            let (pending_mtc, smt_undo) = smt_delta.apply_reversible(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            let accounts_undo = self.accounts.apply_reversible(accounts_delta);
            let delegations_undo = delegations_delta.apply_reversible(&mut self.delegations);
            let cert_owners_undo = cert_owners_delta.apply_reversible(&mut self.cert_owners);
            let identities_undo = identities_delta.apply_reversible(&mut self.identity_registry);
            let used_dacme_undo = used_dacme_delta.apply_reversible(&mut self.used_dacme_attestations);
            let l2_signers_undo = l2_signers_delta.apply_reversible(&mut self.l2_signers);
            let prev_history = std::mem::replace(&mut self.threshold_history, staged_history);
            let committee_epochs_undo =
                committee_epochs_delta.apply_reversible(&mut self.committee_epochs);
            let processed_fraud_undo =
                processed_fraud_delta.apply_reversible(&mut self.processed_fraud_proofs);
            let prev_next_call_id = std::mem::replace(&mut self.next_call_id, staged_next_call_id);
            let prev_accounting = std::mem::replace(&mut self.threshold_accounting, accounting);
            let prev_gas_rate = std::mem::replace(&mut self.gas_rate, staged_gas_rate);
            let prev_ema = std::mem::replace(&mut self.emission_ema, staged_ema);
            let reserve_votes_undo =
                reserve_votes_delta.apply_reversible(&mut self.reserve_rate_votes);
            let prev_total_gas = std::mem::replace(&mut self.total_gas_supply, staged_total_gas_supply);
            let prev_cum_minted = std::mem::replace(&mut self.cumulative_gas_minted, new_cum_gas_minted);
            let prev_cum_consumed =
                std::mem::replace(&mut self.cumulative_gas_consumed, new_cum_gas_consumed);
            let prev_cum_refunded =
                std::mem::replace(&mut self.cumulative_gas_refunded, new_cum_gas_refunded);
            let prev_cum_slashed = std::mem::replace(&mut self.cumulative_slashed_uqtn, new_cum_slashed);
            let prev_syscalls = std::mem::replace(&mut self.pending_syscalls, newly_queued_syscalls);
            let prev_supply = std::mem::replace(
                &mut self.total_liquid_and_locked_supply_uqtn,
                settlement.new_total_supply,
            );
            let prev_cum_burned =
                std::mem::replace(&mut self.cumulative_burned_uqtn, settlement.new_cum_burned);
            let rewards_undo = rewards_delta.apply_reversible(&mut self.staking_rewards);
            let beacon_buffer_undo = beacon_buffer_delta.apply_reversible(&mut self.beacon_buffer);
            let beacon_entries_undo =
                beacon_entries_delta.apply_reversible(&mut self.beacon_entries);
            let prev_fast_beacon = std::mem::replace(&mut self.fast_beacon, next_fast_beacon);
            let prev_latest_strong_beacon = std::mem::replace(
                &mut self.latest_strong_beacon,
                staged_latest_strong_beacon,
            );
            let prev_latest_strong_beacon_round = std::mem::replace(
                &mut self.latest_strong_beacon_round,
                staged_latest_strong_beacon_round,
            );
            let prev_active_round_start_height = std::mem::replace(
                &mut self.active_beacon_round_start_height,
                staged_active_round_start_height,
            );
            let prev_active_round_start_slot = std::mem::replace(
                &mut self.active_beacon_round_start_slot,
                staged_active_round_start_slot,
            );
            let mut prev_receipts = BTreeMap::new();
            for rec in &delivered_receipts {
                tx_dirty.receipts.insert(rec.call_id());
                let old = self.completed_receipts.insert(rec.call_id(), rec.clone());
                prev_receipts.entry(rec.call_id()).or_insert(old);
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                let old = self.completed_receipts.remove(&evicted_id);
                prev_receipts.entry(evicted_id).or_insert(old);
                tx_dirty.receipts.insert(evicted_id);
            }
            *undo_slot = Some(Stage4OverlayUndo {
                smt_undo,
                accounts_undo,
                delegations_undo,
                cert_owners_undo,
                identities_undo,
                used_dacme_undo,
                l2_signers_undo,
                prev_history,
                committee_epochs_undo,
                processed_fraud_undo,
                prev_next_call_id,
                prev_accounting,
                prev_gas_rate,
                prev_ema,
                reserve_votes_undo,
                prev_total_gas,
                prev_cum_minted,
                prev_cum_consumed,
                prev_cum_refunded,
                prev_cum_slashed,
                prev_syscalls,
                prev_supply,
                prev_cum_burned,
                rewards_undo,
                beacon_buffer_undo,
                beacon_entries_undo,
                prev_fast_beacon,
                prev_latest_strong_beacon,
                prev_latest_strong_beacon_round,
                prev_active_round_start_height,
                prev_active_round_start_slot,
                prev_receipts,
            });
        } else {
            let pending_mtc = smt_delta.apply(&mut self.cert_registry)?;
            tx_dirty.mtc_entries.extend(pending_mtc);
            self.accounts.apply(accounts_delta);
            delegations_delta.apply(&mut self.delegations);
            cert_owners_delta.apply(&mut self.cert_owners);
            identities_delta.apply(&mut self.identity_registry);
            used_dacme_delta.apply(&mut self.used_dacme_attestations);
            l2_signers_delta.apply(&mut self.l2_signers);
            self.threshold_history = staged_history;
            committee_epochs_delta.apply(&mut self.committee_epochs);
            processed_fraud_delta.apply(&mut self.processed_fraud_proofs);
            self.next_call_id = staged_next_call_id;
            self.threshold_accounting = accounting;
            self.gas_rate = staged_gas_rate;
            self.emission_ema = staged_ema;
            reserve_votes_delta.apply(&mut self.reserve_rate_votes);
            self.total_gas_supply = staged_total_gas_supply;
            self.cumulative_gas_minted = new_cum_gas_minted;
            self.cumulative_gas_consumed = new_cum_gas_consumed;
            self.cumulative_gas_refunded = new_cum_gas_refunded;
            self.cumulative_slashed_uqtn = new_cum_slashed;
            self.pending_syscalls = newly_queued_syscalls;
            self.total_liquid_and_locked_supply_uqtn = settlement.new_total_supply;
            self.cumulative_burned_uqtn = settlement.new_cum_burned;
            rewards_delta.apply(&mut self.staking_rewards);
            beacon_buffer_delta.apply(&mut self.beacon_buffer);
            beacon_entries_delta.apply(&mut self.beacon_entries);
            self.fast_beacon = next_fast_beacon;
            self.latest_strong_beacon = staged_latest_strong_beacon;
            self.latest_strong_beacon_round = staged_latest_strong_beacon_round;
            self.active_beacon_round_start_height = staged_active_round_start_height;
            self.active_beacon_round_start_slot = staged_active_round_start_slot;
            for rec in &delivered_receipts {
                tx_dirty.receipts.insert(rec.call_id());
                self.completed_receipts.insert(rec.call_id(), rec.clone());
            }
            while self.completed_receipts.len() > MAX_COMPLETED_RECEIPTS {
                let Some(evicted_id) = self.completed_receipts.keys().copied().find(|id| {
                    !self
                        .threshold_accounting
                        .crls
                        .values()
                        .any(|v| v.call_id == *id)
                }) else {
                    break;
                };
                self.completed_receipts.remove(&evicted_id);
                tx_dirty.receipts.insert(evicted_id);
            }
        }
        for pool in [
            self.validator_pool_account,
            self.signer_pool_account,
            self.archive_pool_account,
            self.treasury_pool_account,
            self.insurance_pool_account,
        ] {
            tx_dirty.accounts.insert(pool);
        }
        if let Some(out) = dirty_out.as_deref_mut() {
            out.extend(tx_dirty);
        }

        let _ = simplex_slot;
        let _ = replay;
        let economic_epoch = effective_slot / EPOCH_BLOCKS;
        let note = format!("passkey-txs:{}", applied_txs.len());
        Ok(BlockSealInputs {
            canonical_header_digest: None,
            proposer_account,
            new_height,
            economic_epoch,
            timestamp_unix_ms,
            prev_block_hash,
            txs: applied_txs,
            gateway_fee: None,
            block_entropy,
            delivered_receipts,
            gas_minted: block_gas_minted,
            gas_consumed: block_gas_consumed,
            gas_refunded: block_gas_refunded,
            gas_mint_burned_uqtn: block_gas_mint_burned_uqtn,
            gas_mint_rate_uqtn: active_rate,
            reserve_rate_uqtn: active_reserve,
            emission_slots,
            settlement,
            randao_reveal,
            next_randao_commit,
            note,
        })
    }

    fn slash_validator_stake_on_staged<A: MapWrite<AccountId, PasskeyAccountState>>(
        staged_accounts: &mut A,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_uqtn: &mut u64,
        block_slash_burned_uqtn: &mut u64,
    ) -> Result<u64, String> {
        let Some(acct) = staged_accounts.map_get(&culprit) else {
            return Ok(0);
        };
        let slashable = acct
            .locked_bond_uqtn
            .checked_add(acct.unbonding_uqtn)
            .ok_or("slashable stake overflow")?;
        let slash_uqtn = compute_slash_amount_uqtn(slashable, bps);
        if slash_uqtn == 0 {
            return Ok(0);
        }
        let from_bond = acct.locked_bond_uqtn.min(slash_uqtn);
        let from_unbonding = slash_uqtn - from_bond;
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;
        let new_ins = staged_accounts
            .map_get(&insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_block_slashed = block_slashed_uqtn
            .checked_add(slash_uqtn)
            .ok_or("block slash sum overflow")?;
        let new_block_burn = block_slash_burned_uqtn
            .checked_add(burned)
            .ok_or("block slash burn overflow")?;
        if let Some(a) = staged_accounts.map_get_mut(&culprit) {
            a.locked_bond_uqtn -= from_bond;
            a.unbonding_uqtn -= from_unbonding;
        }
        staged_accounts
            .map_get_mut(&insurance_pool_account)
            .unwrap()
            .liquid_uqtn = new_ins;
        *block_slashed_uqtn = new_block_slashed;
        *block_slash_burned_uqtn = new_block_burn;
        Ok(slash_uqtn)
    }

    /// Slashes `bps` basis points of `culprit`'s slashable stake (`locked_bond + unbonding`) on
    /// staged block state (50% permanently burned, 50% credited to `INSURANCE_POOL`) and marks its
    /// `L2SignerRegistration` inactive while keeping `is_l2_signer = true` (preserving the 28-day
    /// unbonding cooldown).
    fn slash_account_on_staged<
        A: MapWrite<AccountId, PasskeyAccountState>,
        S: MapWrite<AccountId, L2SignerRegistration>,
    >(
        staged_accounts: &mut A,
        staged_l2_signers: &mut S,
        insurance_pool_account: AccountId,
        culprit: AccountId,
        bps: u64,
        block_slashed_uqtn: &mut u64,
        block_slash_burned_uqtn: &mut u64,
    ) -> Result<u64, String> {
        if let Some(reg) = staged_l2_signers.map_get_mut(&culprit) {
            reg.active = false;
        }
        let Some(acct) = staged_accounts.map_get(&culprit) else {
            return Ok(0);
        };
        let slashable = acct
            .locked_bond_uqtn
            .checked_add(acct.unbonding_uqtn)
            .ok_or("slashable stake overflow")?;
        let slash_uqtn = compute_slash_amount_uqtn(slashable, bps);
        if slash_uqtn == 0 {
            return Ok(0);
        }
        let from_bond = acct.locked_bond_uqtn.min(slash_uqtn);
        let from_unbonding = slash_uqtn - from_bond;
        let burned = slash_uqtn / 2;
        let to_insurance = slash_uqtn - burned;

        let new_ins = staged_accounts
            .map_get(&insurance_pool_account)
            .ok_or("insurance pool account missing")?
            .liquid_uqtn
            .checked_add(to_insurance)
            .ok_or("insurance pool overflow")?;
        let new_block_slashed = block_slashed_uqtn
            .checked_add(slash_uqtn)
            .ok_or("block slash sum overflow")?;
        let new_block_burn = block_slash_burned_uqtn
            .checked_add(burned)
            .ok_or("block slash burn overflow")?;

        if let Some(a) = staged_accounts.map_get_mut(&culprit) {
            a.locked_bond_uqtn -= from_bond;
            a.unbonding_uqtn -= from_unbonding;
        }
        staged_accounts
            .map_get_mut(&insurance_pool_account)
            .unwrap()
            .liquid_uqtn = new_ins;
        *block_slashed_uqtn = new_block_slashed;
        *block_slash_burned_uqtn = new_block_burn;
        Ok(slash_uqtn)
    }

    /// Height, timestamp and proposer entropy of the next block. Live: wall clock / manual clock
    /// (optionally a height pinned in advance) and fresh CSPRNG entropy; replay: the recorded
    /// block's values, which must extend the current chain.
    fn next_block_slot(
        &mut self,
        at_height: Option<u64>,
        replay: Option<&FinalizedPublicBlock>,
    ) -> Result<(u64, u64, Hash256), String> {
        if let Some(blk) = replay {
            if blk.height <= self.height || blk.timestamp_unix_ms < self.last_block_timestamp_ms {
                return Err(format!(
                    "REPLAY_LINKAGE: block #{} does not extend block #{}",
                    blk.height, self.height
                ));
            }
            self.clock
                .check_height(self.height, blk.height, blk.timestamp_unix_ms)
                .map_err(|e| format!("REPLAY_LINKAGE: {}", e))?;
            return Ok((blk.height, blk.timestamp_unix_ms, blk.block_entropy));
        }
        let now_ms = unix_now_ms();
        let height = match at_height {
            Some(h) => {
                self.clock.check_height(self.height, h, now_ms)?;
                h
            }
            None => self.clock.next_height(self.height, now_ms)?,
        };
        let mut entropy = [0u8; 32];
        rand::Rng::fill_bytes(&mut self.rng, &mut entropy);
        Ok((height, now_ms.max(self.last_block_timestamp_ms), entropy))
    }

    /// Fails fast if the next block (optionally pinned to `at_height`) can not be produced now.
    fn check_next_block_slot(&self, at_height: Option<u64>) -> Result<(), String> {
        let now_ms = unix_now_ms();
        match at_height {
            Some(h) => self.clock.check_height(self.height, h, now_ms),
            None => self.clock.next_height(self.height, now_ms).map(|_| ()),
        }
    }

    /// Height the next block would get if produced now (pin it with
    /// [`GatewayOperation::at_height`] when data embedded in a certificate depends on it).
    pub fn next_block_height(&self) -> Result<u64, String> {
        self.clock.next_height(self.height, unix_now_ms())
    }

    /// Re-executes a finalized block on top of the current state: verifies its body commitments
    /// and finality signature under `consensus_pk`, applies its journaled system operations,
    /// replays its transactions (or gateway fee) with the recorded height / timestamp / entropy /
    /// syscall receipts, and requires the recomputed block to match the recorded one.
    ///
    /// The replaying chain must be booted from the SAME genesis configuration as the producer
    /// (chain id, ICA identity — it keys SMT-CT records and appears in every TBS —, dACME attestor
    /// keys, threshold parameters) and restored from a ledger snapshot of the block's parent; the
    /// snapshot carries ledger state only. Threshold syscall results are taken from the recorded
    /// receipts, not recomputed. On error the replaying ledger may be partially updated and must
    /// be discarded.
    pub fn replay_block(
        &mut self,
        blk: &FinalizedPublicBlock,
        consensus_pk: &ConsensusPublicKey,
    ) -> Result<(), String> {
        if self.threshold_accounting.signed_genesis {
            return Err("signed genesis requires Simplex replay".into());
        }
        verify_finalized_block(blk, None, consensus_pk)?;
        if blk.chain_id != self.chain_id {
            return Err("REPLAY_LINKAGE: chain_id mismatch".into());
        }
        if blk.prev_block_hash != self.last_block_header_hash {
            return Err(format!(
                "REPLAY_LINKAGE: block #{} does not link to the current head",
                blk.height
            ));
        }
        // Operations already applied (journaled) when the starting snapshot was taken must be a
        // prefix of the block's operations; the rest are applied now.
        let done = self.pending_system_ops.len();
        if blk.system_ops.len() < done || blk.system_ops[..done] != self.pending_system_ops[..] {
            return Err("REPLAY_DIVERGED: pending system operations are not a prefix of the block's".into());
        }
        for op in &blk.system_ops[done..] {
            self.apply_system_op(op.clone())?;
        }
        match &blk.gateway_fee {
            Some(fee) => {
                self.execute_fee_block(blk.pos_seal.proposer_account, fee.clone(), None, Some(blk))?;
            }
            None => {
                self.execute_tx_block(blk.pos_seal.proposer_account, blk.txs.clone(), Some(blk))?;
            }
        }
        Ok(())
    }
}

/// A gateway service call settled in its own block (see
/// [`QuantumTrustChain::settle_gateway_operation`]).
#[derive(Clone, Debug, Default)]
pub struct GatewayOperation {
    pub payer_account: AccountId,
    pub sponsor: Option<(AccountId, String)>,
    pub gas_cost: u64,
    pub note: String,
    /// System operations applied atomically with the fee (sealed into the same block).
    pub ops: Vec<SystemOp>,
    /// Seal at exactly this height (certificates embed SMT proofs built for it).
    pub at_height: Option<u64>,
}

/// Keep the complete public roster for hashing and replay. Only current
/// authority is reduced when a member starts unbonding or loses stake.
fn check_refund_headroom(
    calls: &[QueuedThresholdSyscall],
    mut supply: u64,
    balance: impl Fn(AccountId) -> Option<u64>,
    credit: Option<(AccountId, u64)>,
) -> Result<(), String> {
    let mut reserved = BTreeMap::<AccountId, u64>::new();
    for call in calls {
        if call.paid_gas() == 0 {
            continue;
        }
        let payer = call
            .execution()
            .map_or(call.caller_account(), |e| e.debited_account);
        let total = reserved.entry(payer);
        let total = match total {
            std::collections::btree_map::Entry::Vacant(v) => {
                let value = balance(payer).ok_or("missing refund payer")?;
                v.insert(
                    value
                        .checked_add(
                            credit
                                .filter(|(who, _)| *who == payer)
                                .map_or(0, |(_, n)| n),
                        )
                        .ok_or("payer gas overflow")?,
                )
            }
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        };
        let refund = call.refundable_gas()?;
        *total = total
            .checked_add(refund)
            .ok_or("insufficient refund headroom")?;
        supply = supply
            .checked_add(refund)
            .ok_or("insufficient supply headroom")?;
    }
    Ok(())
}

fn member_registrations_raw<'a, R: MapRead<AccountId, L2SignerRegistration>>(
    members: impl Iterator<Item = &'a AccountId>,
    regs: &R,
) -> BTreeMap<AccountId, L2SignerRegistration> {
    members
        .filter_map(|id| Some((*id, regs.map_get(id)?.clone())))
        .collect()
}

fn stake_checked_members<
    'a,
    R: MapRead<AccountId, L2SignerRegistration>,
    A: MapRead<AccountId, PasskeyAccountState>,
>(
    members: impl Iterator<Item = &'a AccountId>,
    regs: &R,
    accounts: &A,
) -> BTreeMap<AccountId, L2SignerRegistration> {
    members
        .filter_map(|id| {
            let mut r = regs.map_get(id)?.clone();
            r.active &= accounts
                .map_get(id)
                .is_some_and(|a| a.locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN);
            Some((*id, r))
        })
        .collect()
}

/// Zero-clone key-level undo log for [`QuantumTrustChain::settle_gateway_operation`] and
/// [`QuantumTrustChain::apply_system_ops_atomic`]: captures ONLY the pre-images of keys referenced
/// by `ops`, plus dual-track MTC log sizes (`O(|ops|)` instead of full-table `.clone()`).
struct LedgerUndo {
    accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    cert_records: BTreeMap<Hash256, Option<CtCertRecord>>,
    revocation_dates: BTreeMap<Hash256, Option<String>>,
    cert_owners: BTreeMap<Vec<u8>, Option<AccountId>>,
    identities: BTreeMap<String, Option<IdentityRegistration>>,
    beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    cert_counts: (u64, u64, u64),
    mtc_undo: Option<crate::mtc_plants::tiled_log::MtcDualTrackUndo>,
    gas_rate: GasRateState,
    emission_ema: EmissionEmaState,
    totals: [u64; 7],
    pending_system_ops: Vec<SystemOp>,
}

impl LedgerUndo {
    fn capture(c: &QuantumTrustChain, ops: &[SystemOp]) -> Self {
        let mut accounts = BTreeMap::new();
        let mut cert_records = BTreeMap::new();
        let mut revocation_dates = BTreeMap::new();
        let mut cert_owners = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut beacon_buffer = BTreeMap::new();
        let mut beacon_entries = BTreeMap::new();
        let mut save_acct = |id: AccountId| {
            accounts
                .entry(id)
                .or_insert_with(|| c.accounts.get(&id).cloned());
        };
        fn save_cert_key_into(
            c: &QuantumTrustChain,
            cert_records: &mut BTreeMap<Hash256, Option<CtCertRecord>>,
            revocation_dates: &mut BTreeMap<Hash256, Option<String>>,
            k: Hash256,
        ) {
            cert_records
                .entry(k)
                .or_insert_with(|| c.cert_registry.records.get(&k).cloned());
            revocation_dates
                .entry(k)
                .or_insert_with(|| c.cert_registry.revocation_dates.get(&k).cloned());
        }
        let mut save_owner = |s: &[u8]| {
            cert_owners
                .entry(s.to_vec())
                .or_insert_with(|| c.cert_owners.get(s).copied());
        };

        let mut touch_mtc_a = false;
        let mut touch_mtc_b = false;
        for op in ops {
            match op {
                SystemOp::Threshold { .. } | SystemOp::EnqueueGatewayOrder { .. } => {}
                SystemOp::FaucetCredit { account, .. }
                | SystemOp::RegisterAccount { account, .. }
                | SystemOp::SeedSponsorAccount { account, .. }
                | SystemOp::RotateCredential { account, .. } => {
                    save_acct(*account);
                }
                SystemOp::MintGasByBurn {
                    payer, recipient, ..
                } => {
                    save_acct(*payer);
                    save_acct(*recipient);
                }
                SystemOp::UpsertCertRecord {
                    record_key, record, ..
                } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    save_owner(&record.serial_bytes);
                }
                SystemOp::AppendMtcLogEntry {
                    track,
                    record_key,
                    record,
                    expected_log_number,
                    expected_index,
                    ..
                } => {
                    match track {
                        MtcCaTrack::TrackAPublicWebPki => touch_mtc_a = true,
                        MtcCaTrack::TrackBSovereignAgent => touch_mtc_b = true,
                    }
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    save_owner(&record.serial_bytes);
                    if let Ok(su) =
                        crate::mtc_plants::encode_mtc_serial(*expected_log_number, *expected_index)
                    {
                        let sb = su.to_be_bytes();
                        save_owner(&sb);
                        save_cert_key_into(
                            c,
                            &mut cert_records,
                            &mut revocation_dates,
                            crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                                &c.ica_ski,
                                QTN_DEFAULT_PEN,
                                &sb,
                            ),
                        );
                    }
                }
                SystemOp::RevokeCertRecord { record_key, .. } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                }
                SystemOp::SetCertOwner { serial_be, .. } => {
                    save_owner(serial_be);
                }
                SystemOp::BindIdentity {
                    record_key,
                    identity_uri,
                    ..
                } => {
                    save_cert_key_into(c, &mut cert_records, &mut revocation_dates, **record_key);
                    if !identities.contains_key(identity_uri.as_str()) {
                        let prev = c.identity_registry.get(identity_uri).cloned();
                        if let Some(ref reg) = prev {
                            save_cert_key_into(
                                c,
                                &mut cert_records,
                                &mut revocation_dates,
                                *reg.record_key,
                            );
                        }
                        identities.insert(identity_uri.clone(), prev);
                    }
                }
                SystemOp::SupersedeIdentity { identity_uri, .. } => {
                    if !identities.contains_key(identity_uri.as_str()) {
                        let prev = c.identity_registry.get(identity_uri).cloned();
                        if let Some(ref reg) = prev {
                            save_cert_key_into(
                                c,
                                &mut cert_records,
                                &mut revocation_dates,
                                *reg.record_key,
                            );
                        }
                        identities.insert(identity_uri.clone(), prev);
                    }
                }
                SystemOp::SlashValidator { account, .. } => {
                    save_acct(*account);
                    save_acct(c.insurance_pool_account);
                }
                SystemOp::SubmitBeaconSeed { round, account, .. } => {
                    let k = (*round, *account);
                    beacon_buffer
                        .entry(k)
                        .or_insert_with(|| c.beacon_buffer.get(&k).cloned());
                }
                SystemOp::AnchorTimestampDigest { digest, .. } => {
                    let k = tsa_digest_state_key(&**digest);
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                }
                SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs, ..
                } => {
                    let k = timelock_utc_state_key(*unlock_unix_secs);
                    beacon_entries
                        .entry(k)
                        .or_insert_with(|| c.beacon_entries.get(&k).cloned());
                }
            }
        }

        let mtc_undo = (touch_mtc_a || touch_mtc_b).then(|| {
            c.cert_registry
                .mtc_logs
                .capture_dual_track_undo(touch_mtc_a, touch_mtc_b)
        });
        Self {
            accounts,
            cert_records,
            revocation_dates,
            cert_owners,
            identities,
            beacon_buffer,
            beacon_entries,
            cert_counts: (
                c.cert_registry.block_height,
                c.cert_registry.active_count(),
                c.cert_registry.revoked_count(),
            ),
            mtc_undo,
            gas_rate: c.gas_rate.clone(),
            emission_ema: c.emission_ema.clone(),
            totals: [
                c.total_liquid_and_locked_supply_uqtn,
                c.cumulative_burned_uqtn,
                c.cumulative_slashed_uqtn,
                c.total_gas_supply,
                c.cumulative_gas_minted,
                c.cumulative_gas_consumed,
                c.cumulative_gas_refunded,
            ],
            pending_system_ops: c.pending_system_ops.clone(),
        }
    }

    fn restore(self, c: &mut QuantumTrustChain) {
        for (id, opt) in self.accounts {
            match opt {
                Some(v) => {
                    c.accounts.insert(id, v);
                }
                None => {
                    c.accounts.remove(&id);
                }
            }
        }
        if let Some(mtc_undo) = self.mtc_undo {
            c.cert_registry
                .mtc_logs
                .rollback_dual_track_undo(mtc_undo)
                .expect("in-memory/frontier-only MTC log rollback must succeed");
        }
        for (k, opt) in self.cert_records {
            match opt {
                Some(rec) => {
                    let h = self.cert_counts.0;
                    c.cert_registry.upsert_record(k, rec, h);
                }
                None => {
                    if let Some(removed) = c.cert_registry.records.remove(&k) {
                        // Re-sync exact O(1) active/revoked counters by re-upserting or restoring below:
                        let _ = removed;
                    }
                }
            }
        }
        // Recompute exact active/revoked counters only if any record was rolled back from insertion:
        c.cert_registry.block_height = self.cert_counts.0;
        for (k, opt) in self.revocation_dates {
            match opt {
                Some(dt) => {
                    c.cert_registry.revocation_dates.insert(k, dt);
                }
                None => {
                    c.cert_registry.revocation_dates.remove(&k);
                }
            }
        }
        c.cert_registry.sync_counts_to(self.cert_counts.1, self.cert_counts.2);
        for (s, opt) in self.cert_owners {
            match opt {
                Some(o) => {
                    c.cert_owners.insert(s, o);
                }
                None => {
                    c.cert_owners.remove(&s);
                }
            }
        }
        for (u, opt) in self.identities {
            match opt {
                Some(reg) => {
                    c.identity_registry.insert(u, reg);
                }
                None => {
                    c.identity_registry.remove(&u);
                }
            }
        }
        for (k, opt) in self.beacon_buffer {
            match opt {
                Some(rec) => {
                    c.beacon_buffer.insert(k, rec);
                }
                None => {
                    c.beacon_buffer.remove(&k);
                }
            }
        }
        for (k, opt) in self.beacon_entries {
            match opt {
                Some(entry) => {
                    c.beacon_entries.insert(k, entry);
                }
                None => {
                    c.beacon_entries.remove(&k);
                }
            }
        }
        c.gas_rate = self.gas_rate;
        c.emission_ema = self.emission_ema;
        [
            c.total_liquid_and_locked_supply_uqtn,
            c.cumulative_burned_uqtn,
            c.cumulative_slashed_uqtn,
            c.total_gas_supply,
            c.cumulative_gas_minted,
            c.cumulative_gas_consumed,
            c.cumulative_gas_refunded,
        ] = self.totals;
        c.pending_system_ops = self.pending_system_ops;
    }
}

/// Lightweight write-through dirty key & execution-ordered CT/MTC event tracker (`RFC-002 §4`).
///
/// Replaces full-state pre-block snapshot cloning: collects only touched keys during
/// `apply_system_op_tracked` and `execute_tx_block_stage123`, plus every `CtCertRecord`
/// transition and dual-track `MtcLogEntry` append in exact execution order.
#[derive(Default)]
pub(crate) struct DirtyStateTracker {
    pub accounts: BTreeSet<AccountId>,
    pub delegations: BTreeSet<(AccountId, AccountId)>,
    pub reserve_rate_votes: BTreeSet<AccountId>,
    pub certs: BTreeSet<Hash256>,
    pub identities: BTreeSet<String>,
    pub dacme_attestations: BTreeSet<Hash256>,
    pub l2_signers: BTreeSet<AccountId>,
    pub committee_epochs: BTreeSet<ThresholdKeySlot>,
    pub threshold_history: BTreeSet<ByteArray<32>>,
    pub new_fraud_slashes: BTreeSet<(ThresholdKeySlot, u64, u32, AccountId)>,
    pub staking_rewards: BTreeSet<AccountId>,
    pub syscalls: BTreeSet<u64>,
    pub receipts: BTreeSet<u64>,
    pub pending_sysop_indices: BTreeSet<u64>,
    pub beacon_buffer: BTreeSet<(u64, AccountId)>,
    pub beacon_entries: BTreeSet<Hash256>,
    pub ct_events: Vec<CtCertRecord>,
    pub mtc_entries: Vec<(MtcCaTrack, MtcLogEntry)>,
}

impl DirtyStateTracker {
    fn extend(&mut self, other: Self) {
        self.accounts.extend(other.accounts);
        self.delegations.extend(other.delegations);
        self.reserve_rate_votes.extend(other.reserve_rate_votes);
        self.certs.extend(other.certs);
        self.identities.extend(other.identities);
        self.dacme_attestations.extend(other.dacme_attestations);
        self.l2_signers.extend(other.l2_signers);
        self.committee_epochs.extend(other.committee_epochs);
        self.threshold_history.extend(other.threshold_history);
        self.new_fraud_slashes.extend(other.new_fraud_slashes);
        self.staking_rewards.extend(other.staking_rewards);
        self.syscalls.extend(other.syscalls);
        self.receipts.extend(other.receipts);
        self.pending_sysop_indices.extend(other.pending_sysop_indices);
        self.beacon_buffer.extend(other.beacon_buffer);
        self.beacon_entries.extend(other.beacon_entries);
        self.ct_events.extend(other.ct_events);
        self.mtc_entries.extend(other.mtc_entries);
    }
}

/// Maximum in-flight sequential transactions per sender accepted at lock-free mempool admission.
pub const MAX_MEMPOOL_NONCE_AHEAD: u64 = 64;

/// Lock-free immutable account-credential & `dACME` snapshot backed by persistent
/// [`rpds::RedBlackTreeMapSync`] (`RFC-004` §5.3).
///
/// Updated incrementally in `O(|StateDelta.accounts| log A)` on block finalization so RPC worker
/// threads and `MicroBatchActor` verify `ML-DSA-65`, `ES256`, `RegisterAccount` PoP, and `dACME`
/// replica attestations completely outside `Mutex<QtnConsensusState>`.
#[derive(Clone, Debug)]
pub struct ChainAuthSnapshot {
    pub chain_id: String,
    pub height: u64,
    accounts: rpds::RedBlackTreeMapSync<AccountId, Arc<PasskeyAccountState>>,
    dacme_attestor_pks: Arc<BTreeMap<NodeId, [u8; PK_BYTES]>>,
}

impl ChainAuthSnapshot {
    pub fn from_chain(chain: &QuantumTrustChain) -> Self {
        let mut accounts = rpds::RedBlackTreeMapSync::new_sync();
        for (id, acct) in chain.accounts.iter() {
            accounts.insert_mut(*id, Arc::new(acct.clone()));
        }
        Self {
            chain_id: chain.chain_id.clone(),
            height: chain.height,
            accounts,
            dacme_attestor_pks: Arc::new(chain.dacme_attestor_pks.clone()),
        }
    }

    /// Incrementally produces a new immutable `ChainAuthSnapshot` in `O(|delta.accounts| log A)`
    /// without touching or locking any concurrent reader.
    pub fn updated_with_delta(&self, delta: &StateDelta) -> Self {
        let mut next = self.accounts.clone();
        for (id, opt) in &delta.accounts {
            match opt {
                Some(acct) => next.insert_mut(*id, Arc::new(acct.clone())),
                None => {
                    next.remove_mut(id);
                }
            }
        }
        Self {
            chain_id: self.chain_id.clone(),
            height: delta.global_economics.height,
            accounts: next,
            dacme_attestor_pks: Arc::clone(&self.dacme_attestor_pks),
        }
    }

    #[inline]
    pub fn get_account(&self, id: &AccountId) -> Option<&PasskeyAccountState> {
        self.accounts.get(id).map(Arc::as_ref)
    }

    /// Verifies Passkey `COSE_Sign1` auth, `pq_lock`, bounded pipelined nonce
    /// (`acct.tx_nonce + 1 ..= acct.tx_nonce + MAX_MEMPOOL_NONCE_AHEAD`), `RegisterAccount` PoP,
    /// and any attached `dACME` replica attestation signatures outside the consensus lock.
    pub fn verify_mempool_tx_admission(&self, tx: &SignedPasskeyTx) -> Result<CosePasskeyAlg, String> {
        let acct = self
            .get_account(&tx.sender)
            .ok_or_else(|| "unknown sender PasskeyAccount".to_string())?;
        let min_nonce = acct
            .tx_nonce
            .checked_add(1)
            .ok_or("account nonce overflow")?;
        let max_nonce = acct.tx_nonce.saturating_add(MAX_MEMPOOL_NONCE_AHEAD);
        if tx.nonce < min_nonce || tx.nonce > max_nonce {
            return Err(format!(
                "invalid tx nonce: expected in {}..={}, got {}",
                min_nonce, max_nonce, tx.nonce
            ));
        }
        let digest = tx.signing_digest();
        let alg = QuantumTrustChain::verify_passkey_sig_against_account(
            &self.chain_id,
            acct,
            tx,
            &digest,
        )?;
        match &tx.payload {
            SystemPrimitivePayload::RegisterAccount {
                new_account_id,
                initial_cred,
                derivation_nonce,
                initial_pop,
                pq_lock,
                ..
            } => {
                validate_passkey_credential(initial_cred)?;
                verify_user_account_derivation(
                    *new_account_id,
                    initial_cred.alg,
                    &initial_cred.public_key_bytes,
                    *derivation_nonce,
                )
                .map_err(|e| e.to_string())?;
                verify_account_registration_pop(
                    &self.chain_id,
                    *new_account_id,
                    *derivation_nonce,
                    initial_cred,
                    *pq_lock,
                    initial_pop,
                )?;
            }
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                dacme_attestations, ..
            }
            | SystemPrimitivePayload::RequestThresholdX509Cert {
                dacme_attestations, ..
            }
            | SystemPrimitivePayload::RegisterMtcCert {
                dacme_attestations, ..
            } if !dacme_attestations.is_empty() => {
                if dacme_attestations.len() > MAX_DACME_ATTESTATIONS_PER_TX {
                    return Err(format!(
                        "DACME_REJECTED: at most {} attestations per transaction",
                        MAX_DACME_ATTESTATIONS_PER_TX
                    ));
                }
                QuantumTrustChain::validate_dacme_witnesses(
                    &self.dacme_attestor_pks,
                    dacme_attestations,
                )?;
                for att in dacme_attestations {
                    if !att.verify(&self.dacme_attestor_pks[&att.validator_id]) {
                        return Err(format!(
                            "DACME_REJECTED: invalid ML-DSA-65 signature on attestation from validator {}",
                            att.validator_id
                        ));
                    }
                }
            }
            _ => {}
        }
        Ok(alg)
    }

    /// Multi-core `Rayon` parallel pre-verification for transaction batches (`RFC-004` §5.3).
    pub fn preverify_tx_batch_parallel(
        &self,
        txs: &[SignedPasskeyTx],
    ) -> Vec<Result<CosePasskeyAlg, String>> {
        if txs.len() < 4 {
            return txs
                .iter()
                .map(|tx| self.verify_mempool_tx_admission(tx))
                .collect();
        }
        txs.par_iter()
            .map(|tx| self.verify_mempool_tx_admission(tx))
            .collect()
    }
}

struct PreverifiedStage1Input {
    tx_digest: Hash256,
    tx_sig_ok: Option<(u64, CosePasskeyAlg)>,
    fee_preverified: Option<(Hash256, Option<(u64, CosePasskeyAlg)>)>,
    reg_pop_ok: bool,
    valid_dacme_digests: Option<BTreeSet<Hash256>>,
    has_invalid_active_dacme_sig: bool,
}

struct Stage12FilterContext {
    candidate_gateway_orders: Vec<crate::threshold::GatewayOrder>,
    candidate_threshold_cmds: Vec<crate::threshold::Command>,
    rejected_txs: Vec<(Hash256, AccountId, u64, u64, String)>,
    rejected_order_digests: Vec<(Hash256, String)>,
    stale_threshold_keys: Vec<(u64, u8)>,
    deferred_threshold_keys: Vec<(u64, u8)>,
}

/// Result of single-pass speculative Simplex proposal filtering (`RFC-004` §5.2).
pub struct SimplexProposalFilterOutcome {
    pub prepared: PreparedSimplexBlock,
    pub accepted_txs: Vec<SignedPasskeyTx>,
    /// `(tx_digest, sender, tx_nonce, expected_nonce_at_attempt, error)`.
    pub rejected_txs: Vec<(Hash256, AccountId, u64, u64, String)>,
    pub rejected_order_digests: Vec<(Hash256, String)>,
    pub stale_threshold_keys: Vec<(u64, u8)>,
    pub deferred_threshold_keys: Vec<(u64, u8)>,
    pub rejected_pre_sys_ops: Vec<SystemOp>,
}

/// Output of Phase-1 Simplex block execution (`prepare_simplex_block` / `prepare_replay_simplex_block`)
/// carrying the unsealed block inputs and exact [`StateDelta`] ready for speculative `QtnStateDb`
/// and `CtMmb` merkleization (`RFC-002 §4.1`).
pub struct PreparedSimplexBlock {
    seal_inputs: BlockSealInputs,
    system_ops: Vec<SystemOp>,
    simplex_view_round: Option<u64>,
    delta: StateDelta,
    pending_syscalls_root: Hash256,
    total_active_stake_uqtn: u64,
    total_gas_supply: u64,
    standalone_fallback_commitments: Option<ExternalBlockCommitments>,
}

impl PreparedSimplexBlock {
    pub fn state_delta(&self) -> &StateDelta {
        &self.delta
    }

    pub fn system_ops(&self) -> &[SystemOp] {
        &self.system_ops
    }

    pub fn height(&self) -> u64 {
        self.seal_inputs.new_height
    }

    pub fn prev_block_hash(&self) -> Hash256 {
        self.seal_inputs.prev_block_hash
    }

    /// Seals a speculatively prepared Simplex block without needing a cloned `QuantumTrustChain` (`MT-01`).
    pub fn seal_standalone(
        self,
        chain_id: &str,
        external_commitments: Option<ExternalBlockCommitments>,
    ) -> Result<(FinalizedPublicBlock, StateDelta), String> {
        let i = self.seal_inputs;
        let system_ops = self.system_ops;
        let commitments = match external_commitments.or(self.standalone_fallback_commitments) {
            Some(c) => c,
            None => return Err("MISSING_SIMPLEX_BLOCK_COMMITMENTS".into()),
        };
        let system_ops_root = compute_system_ops_root(&system_ops);
        let tx_digests = block_tx_digests(i.new_height, &i.txs, i.gateway_fee.as_ref());
        let tx_merkle_root = compute_tx_subtree_root(&tx_digests);
        let receipts_root = compute_receipts_subtree_root(&i.delivered_receipts);
        let view_round = self.simplex_view_round.unwrap_or(0);
        let st = &i.settlement;
        let pos_seal = ServiceStakedPosSeal {
            proposer_account: i.proposer_account,
            epoch: i.economic_epoch,
            view_round,
            total_active_stake_uqtn: self.total_active_stake_uqtn,
            base_emission_uqtn: st.base_emission,
            randao_reveal: ByteArray::new(i.randao_reveal),
            next_randao_commit: ByteArray::new(i.next_randao_commit),
        };
        let accounting_root = FinalizedPublicBlock::compute_accounting_root(&BlockAccountingInputs {
            pos_seal: &pos_seal,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
        });
        let block_state_root = FinalizedPublicBlock::compute_state_root(&StateRootInputs {
            chain_id,
            height: i.new_height,
            timestamp_unix_ms: i.timestamp_unix_ms,
            prev_block_hash: &i.prev_block_hash,
            state_root: &commitments.state_root,
            block_mmb_root: &commitments.block_mmb_root,
            ct_mmb_root: &commitments.ct_mmb_root,
            tx_merkle_root: &tx_merkle_root,
            pending_syscalls_root: &self.pending_syscalls_root,
            receipts_root: &receipts_root,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            total_gas_supply: self.total_gas_supply,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            system_ops_root: &system_ops_root,
            block_entropy: &i.block_entropy,
            accounting_root: &accounting_root,
        });
        let fast_plane_finality_sig = ConsensusBlockSignature {
            block_height: i.new_height,
            view_round,
            state_root: ByteArray::new(block_state_root),
            signer_count: 0,
            round1_commit_digest: ByteArray::new([0u8; 32]),
            c_tilde: ByteArray::new(block_state_root),
            w_commit: Vec::new(),
            z_resp: Vec::new(),
            purpose: ConsensusPurpose::BlockFinality as u8,
        };
        let blk = FinalizedPublicBlock {
            chain_id: chain_id.to_string(),
            height: i.new_height,
            prev_block_hash: i.prev_block_hash,
            state_root: commitments.state_root,
            block_mmb_root: commitments.block_mmb_root,
            ct_mmb_root: commitments.ct_mmb_root,
            tx_merkle_root,
            pending_syscalls_root: self.pending_syscalls_root,
            receipts_root,
            block_state_root,
            tx_count: tx_digests.len(),
            gas_minted: i.gas_minted,
            gas_consumed: i.gas_consumed,
            gas_mint_rate_uqtn: i.gas_mint_rate_uqtn,
            reserve_rate_uqtn: i.reserve_rate_uqtn,
            total_gas_supply: self.total_gas_supply,
            gas_mint_burned_uqtn: i.gas_mint_burned_uqtn,
            insurance_overflow_burned_uqtn: st.insurance_overflow_burned_uqtn,
            burned_uqtn: st.burned_uqtn,
            burn_recycled_uqtn: st.burn_recycled_uqtn,
            validator_pool_uqtn: st.validator_pool_uqtn,
            signer_pool_uqtn: st.signer_pool_uqtn,
            archive_pool_uqtn: st.archive_pool_uqtn,
            treasury_pool_uqtn: st.treasury_pool_uqtn,
            insurance_pool_uqtn: st.insurance_pool_uqtn,
            total_supply_uqtn: st.new_total_supply,
            cumulative_burned_uqtn: st.new_cum_burned,
            pos_seal,
            fast_plane_finality_sig,
            delivered_receipts: i.delivered_receipts,
            timestamp_unix_ms: i.timestamp_unix_ms,
            gas_refunded: i.gas_refunded,
            emission_slots: i.emission_slots,
            txs: i.txs,
            system_ops,
            system_ops_root,
            gateway_fee: i.gateway_fee,
            block_entropy: i.block_entropy,
        };
        Ok((blk, self.delta))
    }
}

struct Stage4OverlayUndo {
    smt_undo: crate::mtc_plants::CertRegistryUndo,
    accounts_undo: crate::mtc_plants::OverlayMapDelta<AccountId, PasskeyAccountState>,
    delegations_undo: crate::mtc_plants::OverlayMapDelta<(AccountId, AccountId), u64>,
    cert_owners_undo: crate::mtc_plants::OverlayMapDelta<Vec<u8>, AccountId>,
    identities_undo: crate::mtc_plants::OverlayMapDelta<String, IdentityRegistration>,
    used_dacme_undo: crate::mtc_plants::OverlayMapDelta<Hash256, u64>,
    l2_signers_undo: crate::mtc_plants::OverlayMapDelta<AccountId, L2SignerRegistration>,
    prev_history: crate::threshold_history::History,
    committee_epochs_undo:
        crate::mtc_plants::OverlayMapDelta<ThresholdKeySlot, CommitteeEpochState>,
    processed_fraud_undo:
        crate::mtc_plants::OverlaySetDelta<(ThresholdKeySlot, u64, u32, AccountId)>,
    prev_next_call_id: u64,
    prev_accounting: crate::threshold::Accounting,
    prev_gas_rate: GasRateState,
    prev_ema: EmissionEmaState,
    reserve_votes_undo: crate::mtc_plants::OverlayMapDelta<AccountId, u64>,
    prev_total_gas: u64,
    prev_cum_minted: u64,
    prev_cum_consumed: u64,
    prev_cum_refunded: u64,
    prev_cum_slashed: u64,
    prev_syscalls: Vec<QueuedThresholdSyscall>,
    prev_supply: u64,
    prev_cum_burned: u64,
    rewards_undo: crate::mtc_plants::RewardLedgerUndo,
    beacon_buffer_undo:
        crate::mtc_plants::OverlayMapDelta<(u64, AccountId), BeaconSeedCommitmentRecord>,
    beacon_entries_undo: crate::mtc_plants::OverlayMapDelta<Hash256, BeaconNamespaceEntry>,
    prev_fast_beacon: Hash256,
    prev_latest_strong_beacon: Hash256,
    prev_latest_strong_beacon_round: u64,
    prev_active_round_start_height: u64,
    prev_active_round_start_slot: u64,
    prev_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
}

impl Stage4OverlayUndo {
    fn rollback(self, c: &mut QuantumTrustChain) -> Result<(), String> {
        let smt_res = self.smt_undo.rollback(&mut c.cert_registry);
        c.accounts.apply(self.accounts_undo);
        self.delegations_undo.apply(&mut c.delegations);
        self.cert_owners_undo.apply(&mut c.cert_owners);
        self.identities_undo.apply(&mut c.identity_registry);
        self.used_dacme_undo.apply(&mut c.used_dacme_attestations);
        self.l2_signers_undo.apply(&mut c.l2_signers);
        c.threshold_history = self.prev_history;
        self.committee_epochs_undo.apply(&mut c.committee_epochs);
        self.processed_fraud_undo
            .apply(&mut c.processed_fraud_proofs);
        c.next_call_id = self.prev_next_call_id;
        c.threshold_accounting = self.prev_accounting;
        c.gas_rate = self.prev_gas_rate;
        c.emission_ema = self.prev_ema;
        self.reserve_votes_undo.apply(&mut c.reserve_rate_votes);
        c.total_gas_supply = self.prev_total_gas;
        c.cumulative_gas_minted = self.prev_cum_minted;
        c.cumulative_gas_consumed = self.prev_cum_consumed;
        c.cumulative_gas_refunded = self.prev_cum_refunded;
        c.cumulative_slashed_uqtn = self.prev_cum_slashed;
        c.pending_syscalls = self.prev_syscalls;
        c.total_liquid_and_locked_supply_uqtn = self.prev_supply;
        c.cumulative_burned_uqtn = self.prev_cum_burned;
        self.rewards_undo.rollback(&mut c.staking_rewards);
        self.beacon_buffer_undo.apply(&mut c.beacon_buffer);
        self.beacon_entries_undo.apply(&mut c.beacon_entries);
        c.fast_beacon = self.prev_fast_beacon;
        c.latest_strong_beacon = self.prev_latest_strong_beacon;
        c.latest_strong_beacon_round = self.prev_latest_strong_beacon_round;
        c.active_beacon_round_start_height = self.prev_active_round_start_height;
        c.active_beacon_round_start_slot = self.prev_active_round_start_slot;
        for (cid, opt) in self.prev_receipts {
            match opt {
                Some(rec) => {
                    c.completed_receipts.insert(cid, rec);
                }
                None => {
                    c.completed_receipts.remove(&cid);
                }
            }
        }
        smt_res
    }
}

struct SimplexScalarUndo {
    height: u64,
    last_block_timestamp_ms: u64,
    last_block_header_hash: Hash256,
    header_log_frontier: MtcSingleLogFrontier,
    total_liquid_and_locked_supply_uqtn: u64,
    cumulative_burned_uqtn: u64,
    cumulative_slashed_uqtn: u64,
    total_gas_supply: u64,
    cumulative_gas_minted: u64,
    cumulative_gas_consumed: u64,
    cumulative_gas_refunded: u64,
    gas_rate: GasRateState,
    emission_ema: EmissionEmaState,
    validator_carry_uqtn: u64,
    signer_carry_uqtn: u64,
    next_call_id: u64,
    threshold_accounting: crate::threshold::Accounting,
    next_bundle_id: u64,
    cert_block_height: u64,
    cert_active_count: u64,
    cert_revoked_count: u64,
    genesis_unix_ms: u64,
    fast_beacon: Hash256,
    latest_strong_beacon: Hash256,
    latest_strong_beacon_round: u64,
    beacon_window_blocks: u64,
    beacon_l1_validators: Vec<AccountId>,
    beacon_window_slots: u64,
    active_beacon_round_start_height: u64,
    active_beacon_round_start_slot: u64,
}

/// Reversible `O(Δ)` undo token returned by [`QuantumTrustChain::apply_state_delta_reversible`] (`MT-01`, `R2-MT-01`).
pub struct SimplexStateUndo {
    prev_scalars: SimplexScalarUndo,
    mtc_undo: crate::mtc_plants::tiled_log::MtcDualTrackUndo,
    prev_accounts: BTreeMap<AccountId, Option<PasskeyAccountState>>,
    prev_delegations: BTreeMap<(AccountId, AccountId), Option<u64>>,
    prev_reserve_votes: BTreeMap<AccountId, Option<u64>>,
    prev_certs: BTreeMap<Hash256, (Option<CtCertRecord>, Option<String>)>,
    prev_cert_owners: BTreeMap<Vec<u8>, Option<AccountId>>,
    prev_identities: BTreeMap<String, Option<IdentityRegistration>>,
    prev_dacme: BTreeMap<Hash256, Option<u64>>,
    prev_l2_signers: BTreeMap<AccountId, Option<L2SignerRegistration>>,
    prev_committee_epochs: BTreeMap<ThresholdKeySlot, Option<CommitteeEpochState>>,
    prev_threshold_history: crate::threshold_history::History,
    added_fraud_slashes: Vec<(ThresholdKeySlot, u64, u32, AccountId)>,
    prev_staking_rewards: BTreeMap<AccountId, Option<StakingRewardBalance>>,
    prev_pending_syscalls: Vec<QueuedThresholdSyscall>,
    prev_completed_receipts: BTreeMap<u64, Option<ThresholdSyscallReceipt>>,
    prev_pending_system_ops: Vec<SystemOp>,
    prev_beacon_buffer: BTreeMap<(u64, AccountId), Option<BeaconSeedCommitmentRecord>>,
    prev_beacon_entries: BTreeMap<Hash256, Option<BeaconNamespaceEntry>>,
    pushed_summary: bool,
}

impl SimplexStateUndo {
    pub fn rollback(self, c: &mut QuantumTrustChain) -> Result<(), String> {
        if self.pushed_summary {
            c.block_summaries.pop();
        }
        let mtc_res = c
            .cert_registry
            .mtc_logs
            .rollback_dual_track_undo(self.mtc_undo);
        for (id, opt) in self.prev_accounts {
            match opt {
                Some(v) => {
                    c.accounts.insert(id, v);
                }
                None => {
                    c.accounts.remove(&id);
                }
            }
        }
        for (pair, opt) in self.prev_delegations {
            match opt {
                Some(v) => {
                    c.delegations.insert(pair, v);
                }
                None => {
                    c.delegations.remove(&pair);
                }
            }
        }
        for (v, opt) in self.prev_reserve_votes {
            match opt {
                Some(r) => {
                    c.reserve_rate_votes.insert(v, r);
                }
                None => {
                    c.reserve_rate_votes.remove(&v);
                }
            }
        }
        for (k, (old_rec, old_rev)) in self.prev_certs {
            match old_rec {
                Some(rec) => {
                    c.cert_registry.records.insert(k, rec);
                }
                None => {
                    c.cert_registry.records.remove(&k);
                }
            }
            match old_rev {
                Some(dt) => {
                    c.cert_registry.revocation_dates.insert(k, dt);
                }
                None => {
                    c.cert_registry.revocation_dates.remove(&k);
                }
            }
        }
        for (s, opt) in self.prev_cert_owners {
            match opt {
                Some(o) => {
                    c.cert_owners.insert(s, o);
                }
                None => {
                    c.cert_owners.remove(&s);
                }
            }
        }
        for (uri, opt) in self.prev_identities {
            match opt {
                Some(reg) => {
                    c.identity_registry.insert(uri, reg);
                }
                None => {
                    c.identity_registry.remove(&uri);
                }
            }
        }
        for (d, opt) in self.prev_dacme {
            match opt {
                Some(exp) => {
                    c.used_dacme_attestations.insert(d, exp);
                }
                None => {
                    c.used_dacme_attestations.remove(&d);
                }
            }
        }
        for (id, opt) in self.prev_l2_signers {
            match opt {
                Some(reg) => {
                    c.l2_signers.insert(id, reg);
                }
                None => {
                    c.l2_signers.remove(&id);
                }
            }
        }
        for (slot, opt) in self.prev_committee_epochs {
            match opt {
                Some(st) => {
                    c.committee_epochs.insert(slot, st);
                }
                None => {
                    c.committee_epochs.remove(&slot);
                }
            }
        }
        c.threshold_history = self.prev_threshold_history;
        for item in self.added_fraud_slashes {
            c.processed_fraud_proofs.remove(&item);
        }
        for (acct, opt) in self.prev_staking_rewards {
            match opt {
                Some(bal) => {
                    c.staking_rewards.pending.insert(acct, bal);
                }
                None => {
                    c.staking_rewards.pending.remove(&acct);
                }
            }
        }
        c.pending_syscalls = self.prev_pending_syscalls;
        for (cid, opt) in self.prev_completed_receipts {
            match opt {
                Some(rec) => {
                    c.completed_receipts.insert(cid, rec);
                }
                None => {
                    c.completed_receipts.remove(&cid);
                }
            }
        }
        c.pending_system_ops = self.prev_pending_system_ops;
        for (k, opt) in self.prev_beacon_buffer {
            match opt {
                Some(rec) => {
                    c.beacon_buffer.insert(k, rec);
                }
                None => {
                    c.beacon_buffer.remove(&k);
                }
            }
        }
        for (k, opt) in self.prev_beacon_entries {
            match opt {
                Some(entry) => {
                    c.beacon_entries.insert(k, entry);
                }
                None => {
                    c.beacon_entries.remove(&k);
                }
            }
        }

        let s = self.prev_scalars;
        c.height = s.height;
        c.last_block_timestamp_ms = s.last_block_timestamp_ms;
        c.last_block_header_hash = s.last_block_header_hash;
        c.header_log_frontier = s.header_log_frontier;
        c.total_liquid_and_locked_supply_uqtn = s.total_liquid_and_locked_supply_uqtn;
        c.cumulative_burned_uqtn = s.cumulative_burned_uqtn;
        c.cumulative_slashed_uqtn = s.cumulative_slashed_uqtn;
        c.total_gas_supply = s.total_gas_supply;
        c.cumulative_gas_minted = s.cumulative_gas_minted;
        c.cumulative_gas_consumed = s.cumulative_gas_consumed;
        c.cumulative_gas_refunded = s.cumulative_gas_refunded;
        c.gas_rate = s.gas_rate;
        c.emission_ema = s.emission_ema;
        c.staking_rewards.validator_carry_uqtn = s.validator_carry_uqtn;
        c.staking_rewards.signer_carry_uqtn = s.signer_carry_uqtn;
        c.next_call_id = s.next_call_id;
        c.threshold_accounting = s.threshold_accounting;
        c.next_bundle_id = s.next_bundle_id;
        c.cert_registry.block_height = s.cert_block_height;
        c.cert_registry
            .sync_counts_to(s.cert_active_count, s.cert_revoked_count);
        c.genesis_unix_ms = s.genesis_unix_ms;
        c.fast_beacon = s.fast_beacon;
        c.latest_strong_beacon = s.latest_strong_beacon;
        c.latest_strong_beacon_round = s.latest_strong_beacon_round;
        c.beacon_window_blocks = s.beacon_window_blocks;
        c.beacon_l1_validators = s.beacon_l1_validators.into_iter().collect();
        c.beacon_window_slots = s.beacon_window_slots;
        c.active_beacon_round_start_height = s.active_beacon_round_start_height;
        c.active_beacon_round_start_slot = s.active_beacon_round_start_slot;
        mtc_res
    }
}

/// Disjoint field view over a threshold CA's dealerless P2P pre-signature & zero-rejected-`z`
/// online signing coordinator (`T01`, `T02`, `T07`).
///
/// The coordinator NEVER holds `ReplicaState`, NEVER calls `PqPreSignatureStash`, NEVER sees
/// `y_shares` or `w_0`, and NEVER receives `masked_z` on rejected slots.
pub(crate) struct PresigCoordinator<'a> {
    pub(crate) p2p_cluster: &'a NetworkedP2pCluster,
    pub(crate) ica_transcript: &'a PqKeyTranscript,
    pub(crate) public_bundle_queue: &'a mut VecDeque<PreSignatureBundlePublic>,
    pub(crate) presig_holders: &'a mut BTreeMap<u64, BTreeSet<NodeId>>,
    pub(crate) next_bundle_id: &'a mut u64,
    pub(crate) presig_bundles_generated: &'a mut u64,
}

impl PresigCoordinator<'_> {
    pub(crate) fn provision_one(
        &mut self,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<(), String> {
        let bid = *self.next_bundle_id;
        *self.next_bundle_id = self
            .next_bundle_id
            .checked_add(1)
            .ok_or("bundle_id overflow")?;
        let threshold = self.ica_transcript.threshold;
        let ttl_suspects = self.p2p_cluster.suspected_replicas();
        let mut primary = Vec::with_capacity(self.ica_transcript.num_parties);
        let mut deferred = Vec::new();
        for &id in self.p2p_cluster.node_addrs.keys() {
            if call_unreachable.contains(&id) {
                continue;
            } else if ttl_suspects.contains(&id) {
                deferred.push(id);
            } else {
                primary.push(id);
            }
        }
        let (pub_b, holders, unreach) = self.p2p_cluster.provision_dealerless_presig_bundle(
            bid,
            &primary,
            &deferred,
            threshold,
        )?;
        call_unreachable.extend(unreach);
        if holders.len() < self.ica_transcript.num_parties {
            self.presig_holders.insert(bid, holders);
        }
        self.public_bundle_queue.push_back(pub_b);
        *self.presig_bundles_generated = self.presig_bundles_generated.saturating_add(1);
        Ok(())
    }

    pub(crate) fn ensure_excluding(
        &mut self,
        min_available: usize,
        refill_batch: usize,
        call_unreachable: &mut BTreeSet<NodeId>,
    ) -> Result<usize, String> {
        if self.public_bundle_queue.len() >= min_available {
            return Ok(0);
        }
        let to_generate = refill_batch.max(min_available - self.public_bundle_queue.len());
        let mut generated = 0usize;
        for _ in 0..to_generate {
            self.provision_one(call_unreachable)?;
            generated += 1;
        }
        Ok(generated)
    }

    fn pop_matching(
        &mut self,
        members: &BTreeSet<NodeId>,
        excluded: &BTreeSet<NodeId>,
        threshold: usize,
    ) -> Option<(PreSignatureBundlePublic, BTreeSet<NodeId>)> {
        let idx = self.public_bundle_queue.iter().position(|b| {
            let h = self.presig_holders.get(&b.bundle_id).unwrap_or(members);
            h.iter().filter(|id| !excluded.contains(id)).count() >= threshold
        })?;
        let pub_b = self.public_bundle_queue.remove(idx)?;
        let holders = self
            .presig_holders
            .remove(&pub_b.bundle_id)
            .unwrap_or_else(|| members.clone());
        Some((pub_b, holders))
    }

    fn trim_stale_if_full(
        &mut self,
        members: &BTreeSet<NodeId>,
        all_suspects: &BTreeSet<NodeId>,
        threshold: usize,
    ) {
        if self.public_bundle_queue.len() < MAX_CACHED_PRESIG_BUNDLES {
            return;
        }
        if let Some(idx) = self.public_bundle_queue.iter().position(|b| {
            let h = self.presig_holders.get(&b.bundle_id).unwrap_or(members);
            h.iter().filter(|id| !all_suspects.contains(id)).count() < threshold
        }) {
            if let Some(dropped) = self.public_bundle_queue.remove(idx) {
                self.presig_holders.remove(&dropped.bundle_id);
            }
        }
    }

    pub(crate) fn threshold_sign(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        self.threshold_sign_with_ctx(preferred, msg, b"")
    }

    pub(crate) fn threshold_sign_with_ctx(
        &mut self,
        preferred: &[NodeId],
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<([u8; SIG_BYTES], usize), String> {
        if ctx.len() > 255 {
            return Err("invalid threshold signing inputs".into());
        }
        let threshold = self.ica_transcript.threshold;
        let members: BTreeSet<NodeId> = self.p2p_cluster.node_addrs.keys().copied().collect();
        validate_signer_set(preferred, threshold)?;
        if let Some(id) = preferred.iter().find(|id| !members.contains(id)) {
            return Err(format!("missing node_id {} in cluster", id));
        }
        let call_start_next_bundle_id = *self.next_bundle_id;
        let mut call_suspects: BTreeSet<NodeId> = self.p2p_cluster.quarantined_replicas();
        let mut last_unreachable: Vec<NodeId> = Vec::new();
        let mut last_missing: Vec<NodeId> = Vec::new();
        let mut last_detail: Option<String> = None;
        let mut tried = 0usize;
        for _ in 0..MAX_P2P_SIGN_ATTEMPTS {
            if members.difference(&call_suspects).count() < threshold {
                break;
            }
            self.ensure_excluding(1, 2, &mut call_suspects)?;
            let ttl_suspects = self.p2p_cluster.suspected_replicas();
            let mut all_suspects = ttl_suspects.clone();
            all_suspects.extend(&call_suspects);

            let picked = if let Some(b) = self.pop_matching(&members, &all_suspects, threshold) {
                Some(b)
            } else if members.difference(&all_suspects).count() >= threshold {
                self.trim_stale_if_full(&members, &all_suspects, threshold);
                self.provision_one(&mut call_suspects)?;
                self.pop_matching(&members, &call_suspects, threshold)
            } else if let Some(b) = self.pop_matching(&members, &call_suspects, threshold) {
                Some(b)
            } else if members.difference(&call_suspects).count() >= threshold {
                self.trim_stale_if_full(&members, &all_suspects, threshold);
                self.provision_one(&mut call_suspects)?;
                self.pop_matching(&members, &call_suspects, threshold)
            } else {
                None
            };
            let Some((pub_b, holders)) = picked else {
                break;
            };
            let eligible: BTreeSet<NodeId> = holders.difference(&call_suspects).copied().collect();
            let Some(signer_set) =
                choose_live_signers(preferred, &eligible, &ttl_suspects, threshold)
            else {
                continue;
            };
            tried += 1;
            match self.p2p_cluster.sign_threshold_tbs_private_mpc_with_ctx(
                self.ica_transcript,
                &pub_b,
                &signer_set,
                msg,
                ctx,
            ) {
                Ok(PrivateOnlineSignClusterOutcome::Signed {
                    signature,
                    winning_slot,
                    ..
                }) => return Ok((signature, winning_slot)),
                Ok(PrivateOnlineSignClusterOutcome::AllSlotsRejected { .. }) => continue,
                Ok(PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                    disputed_slot,
                    culprits,
                }) => {
                    if !culprits.is_empty() {
                        self.p2p_cluster.record_byzantine_signing_culprits(
                            pub_b.bundle_id,
                            disputed_slot,
                            &culprits,
                        );
                        call_suspects.extend(culprits.iter().copied());
                        last_detail = Some(format!(
                            "quarantined Byzantine signer(s) {culprits:?} on bundle {} slot {disputed_slot}",
                            pub_b.bundle_id
                        ));
                        continue;
                    }
                    self.p2p_cluster
                        .note_unattributed_signing_dispute_for(&signer_set);
                    last_detail = Some(format!(
                        "unattributed signing dispute on bundle {} slot {disputed_slot}",
                        pub_b.bundle_id
                    ));
                    if members.difference(&call_suspects).count() > threshold {
                        // Rotate out the highest-suspicion signer in this set (`R2-TS-03`),
                        // breaking ties round-robin across attempts.
                        let rotate_out = signer_set
                            .iter()
                            .copied()
                            .max_by_key(|&id| {
                                (
                                    self.p2p_cluster.unattributed_suspicion_score(id),
                                    (id as usize + tried) % signer_set.len().max(1),
                                )
                            })
                            .unwrap_or(signer_set[(tried - 1) % signer_set.len()]);
                        call_suspects.insert(rotate_out);
                    }
                    continue;
                }
                Err(failure) => {
                    if let Some(e) = failure.local {
                        return Err(e);
                    }
                    if failure.detail.is_some() {
                        last_detail = failure.detail;
                    }
                    last_missing.clear();
                    last_unreachable.clear();
                    for (id, fault) in failure.endpoints {
                        if fault == ReplicaFailure::MissingBundle {
                            last_missing.push(id);
                            if pub_b.bundle_id < call_start_next_bundle_id {
                                for queued in &*self.public_bundle_queue {
                                    self.presig_holders
                                        .entry(queued.bundle_id)
                                        .or_insert_with(|| members.clone())
                                        .remove(&id);
                                }
                                continue;
                            }
                        } else {
                            last_unreachable.push(id);
                        }
                        call_suspects.insert(id);
                    }
                }
            }
        }
        let mut notes = Vec::new();
        if !last_unreachable.is_empty() {
            notes.push(format!("last unreachable replicas: {:?}", last_unreachable));
        }
        if !last_missing.is_empty() {
            notes.push(format!("last missing-bundle replicas: {:?}", last_missing));
        }
        if let Some(d) = last_detail {
            notes.push(format!("detail: {d}"));
        }
        let detail = if notes.is_empty() {
            String::new()
        } else {
            format!(" ({})", notes.join("; "))
        };
        Err(format!(
            "THRESHOLD_SIGN_EXHAUSTED: no accepted slot after {} pre-signature bundles{}",
            tried, detail
        ))
    }
}

#[test]
fn block_rewards_index_tracks_edits_and_undo_with_100k_accounts() {
    use std::{hint::black_box, time::Instant};
    let template = PasskeyAccountState {
        account_id: AccountId::from_u128(1 << 40),
        credentials: BTreeMap::new(),
        pq_lock: true,
        key_epoch: 1,
        tx_nonce: 0,
        locked_bond_uqtn: 0,
        delegated_uqtn: 0,
        unbonding_uqtn: 0,
        unbond_unlock_height: 0,
        liquid_uqtn: 0,
        minted_gas: 0,
        received_gas: 0,
        guardian_account: None,
        is_l2_signer: false,
        randao_nonce: 0,
        randao_commit: ByteArray::new([0u8; 32]),
        unbond_unlock_unix_ms: 0,
    };
    let mut accounts: IndexedAccounts = (0..100_000u128)
        .map(|i| {
            let id = AccountId::from_u128((1 << 40) + i);
            (
                id,
                AccountState {
                    account_id: id,
                    ..template.clone()
                },
            )
        })
        .collect();
    let id = template.account_id;
    accounts.get_mut(&id).unwrap().locked_bond_uqtn = 42;
    accounts.get_mut(&id).unwrap().is_l2_signer = true;
    assert_eq!(accounts.active_len(), 1);
    let mut overlay = OverlayMap::new(&accounts);
    overlay.get_mut(&id).unwrap().locked_bond_uqtn = 0;
    let undo = accounts.apply_reversible(overlay.detach());
    assert_eq!(accounts.active_len(), 0);
    accounts.apply(undo);
    assert_eq!(accounts.active_len(), 1);
    let t = Instant::now();
    for _ in 0..10 {
        assert_eq!(
            black_box(
                accounts
                    .values()
                    .map(crate::rewards::validator_weight)
                    .sum::<u64>()
            ),
            42
        );
        assert_eq!(
            black_box(
                accounts
                    .values()
                    .map(crate::rewards::signer_weight)
                    .sum::<u64>()
            ),
            42
        );
    }
    let scan = t.elapsed() / 10;
    let base = crate::rewards::StakingRewardLedger::default();
    let t = Instant::now();
    for _ in 0..1000 {
        let mut rewards = crate::mtc_plants::RewardLedgerOverlay::new(&base);
        let touched = rewards
            .distribute_block_tracking(&accounts, 35, 40)
            .unwrap();
        assert!(touched.contains(&id));
    }
    eprintln!(
        "100k accounts / 1 staker: two scans {scan:?}, indexed distribution {:?}",
        t.elapsed() / 1000
    );
}

#[test]
fn block_canonical_transaction_ids_cover_all_payloads() {
    use SystemPrimitivePayload as P;
    let id = AccountId::from_u128(1 << 40);
    let hash = ByteArray::new([3; 32]);
    let cred = PasskeyCredential {
        cred_id: "fixture".into(),
        alg: CosePasskeyAlg::MlDsa65PostQuantum,
        public_key_bytes: vec![5; PK_BYTES].into(),
    };
    let tpk = PqTransportPublicKey {
        rho_tpk: hash,
        b_tpk_packed: ByteBuf::from(vec![7; 128]).into(),
    };
    let ct = PqVetKdCiphertext {
        version: 1,
        canister_scope: "scope".into(),
        identity: "id".into(),
        kem_packed: vec![1].into(),
        encrypted_payload: vec![2].into(),
        aead_tag: ByteArray::new([3; 16]),
    };
    let att = DAcmeReplicaAttestation {
        validator_id: 1,
        domain: "example.test".into(),
        caa_authorized: true,
        challenge_verified: true,
        spki_sha256: hash,
        signature: vec![5; 3309].into(),
        issued_at_height: 2,
        expires_at_height: 8,
        requester_account: Some(id),
        nonce: 4,
        caa_checked_unix_secs: 1000,
    };
    let fixtures = vec![
        P::RotateOrAddPasskey {
            new_cred: cred.clone(),
            enable_pq_lock: true,
        },
        P::RevokePasskey {
            cred_id: "example.test".into(),
        },
        P::SetGuardianRecovery {
            guardian_account: Some(id),
        },
        P::RegisterAccount {
            new_account_id: id,
            initial_cred: cred.clone(),
            derivation_nonce: 42,
            initial_pop: vec![1, 2, 3].into(),
            pq_lock: true,
            initial_bond_uqtn: 42,
            initial_liquid_uqtn: 42,
        },
        P::TransferQtn {
            to: id,
            amount_uqtn: 42,
        },
        P::BondStake { amount_uqtn: 42 },
        P::BurnQtnForGas {
            recipient: id,
            gas_amount: 42,
            max_burn_uqtn: 42,
        },
        P::TransferGas { to: id, amount: 42 },
        P::DelegateStake {
            validator_account: id,
            amount_uqtn: 42,
        },
        P::UndelegateStake {
            validator_account: id,
            amount_uqtn: 42,
        },
        P::SetReserveGasRateVote {
            reserve_rate_uqtn: 42,
        },
        P::InitiateUnbond { amount_uqtn: 42 },
        P::ClaimUnbonded,
        P::ClaimStakingRewards,
        P::CallAppVaultDerive {
            identity_suffix: "example.test".into(),
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        P::CallTimelockDerive {
            unlock_height: 42,
            ciphertext: ct.clone(),
            tpk: tpk.clone(),
        },
        P::DeriveVetKdIdentityKey {
            scope: VetKdIdentityScope::AccountPrivate { owner: id },
            sub_identity: "example.test".into(),
            tpk: tpk.clone(),
            dacme_attestations: vec![att.clone()],
        },
        P::RegisterMtcCert {
            root_track: RootTrack::PublicCqrpCompliant,
            identity_uri: "example.test".into(),
            spki_sha256: hash,
            dacme_attestations: vec![att.clone()],
            shortlived: true,
            spki_der: Some(vec![1, 2, 3].into()),
        },
        P::RevokeCert {
            serial_be: vec![1, 2, 3].into(),
            reason_code: 42,
            revocation_utc: "example.test".into(),
        },
        P::RequestThresholdX509Cert {
            profile: crate::x509::CertProfile::EndEntityTlsServer,
            uri_sans: vec!["test".into()],
            email_sans: vec!["test".into()],
            common_name: "example.test".into(),
            dns_sans: vec!["test".into()],
            subject_pk: ByteArray::new([2; PK_BYTES]),
            dacme_attestations: vec![att.clone()],
            shortlived: true,
        },
        P::RegisterL2Signer {
            auth_pk: ByteArray::new([2; PK_BYTES]),
            kem_ek: vec![1, 2, 3].into(),
            endpoint_hint: "example.test".into(),
        },
        P::ProposeCommitteeRotation {
            consent: Default::default(),
            key_slot: ThresholdKeySlot::Ica,
            target_members: Default::default(),
            new_threshold: 42,
        },
        P::SubmitReshareDealing {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            dealer_id: 42,
            subshare_commitments: Default::default(),
            ciphertext_digests: Default::default(),
            deal_proof: vec![1, 2, 3].into(),
        },
        P::FileReshareComplaint {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            dealer_id: 42,
            receiver_id: 42,
        },
        P::RespondReshareComplaint {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            receiver_id: 42,
            kem_seed_m: hash,
            ciphertext_bytes: vec![1, 2, 3].into(),
        },
        P::AdvanceResharePhase {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
        },
        P::CommitResharedEpoch {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            receiver_id: 42,
            new_share_commitment: hash,
            acc_proof: vec![1, 2, 3].into(),
        },
        P::ActivateResharedEpoch {
            rotation_id: hash,
            key_slot: ThresholdKeySlot::Ica,
            target_epoch: 42,
            test_msg_sig: vec![1, 2, 3].into(),
        },
        P::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            culprit_account: id,
            evidence: vec![1, 2, 3].into(),
        },
        P::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            signer_set: Default::default(),
            tbs_der: vec![1, 2, 3].into(),
            w1_encoded: vec![1, 2, 3].into(),
            nonce_commitments: Default::default(),
            signed_bundles: Default::default(),
        },
        P::RespondSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
            node_id: 42,
            pairwise_opening: WirePairwiseMaskOpening {
                node_id: 1,
                bundle_id: 2,
                slot_idx: 3,
                pairwise_z: Default::default(),
                replica_cose_sign1: vec![4].into(),
            },
            sign_dispute_proof: vec![1, 2, 3].into(),
        },
        P::ReportThresholdFraud {
            header_evidence: vec![1, 2, 3].into(),
        },
        P::AuthorizeThresholdFee {
            order_digest: hash,
            max_gas: 42,
            valid_until: 42,
        },
        P::FinalizeSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 42,
            slot_idx: 42,
        },
        P::SubmitBeaconSeed {
            beacon_round: 42,
            ciphertext: ct.clone(),
        },
        P::ReplenishVetKdPerturbationPool {
            epoch: 42,
            new_capacity: 42,
            new_share_commitments: Default::default(),
            votes: Default::default(),
        },
        P::ChallengeDeliveredVetKd {
            delivery_anchor: hash,
        },
        P::SubmitVetKdDisputeProof {
            delivery_anchor: hash,
            share_input: crate::pq_vetkd::protocol::ShareInput {
                context: hash,
                scope: "scope".into(),
                identity: "id".into(),
                tpk: tpk.clone(),
            },
            contribution: crate::pq_vetkd::protocol::Contribution {
                node: 1,
                output: crate::pq_vetkd::AggregatedEncryptedVetKdShare {
                    u_sum_packed: ByteBuf::new(),
                    v_sum_packed: ByteBuf::new(),
                    share_count: 1,
                },
                commitments: vec![hash],
                proof: vec![2].into(),
                signature: vec![3].into(),
                anchor_opening: crate::pq_vetkd::VetKdAnchorSlotOpeningV3 {
                    yr_packed: ByteBuf::new(),
                    zr_packed: ByteBuf::new(),
                    epoch_pad_commitment: hash,
                    slot_id: 1,
                    perturb_commitment: hash,
                    v_off_packed: ByteBuf::new(),
                    slot_merkle_siblings: vec![],
                    slot_index: 1,
                    total_slots: 2,
                    slots_root: hash,
                },
                delta_z_packed: ByteBuf::new(),
            },
        },
        P::FinalizeVetKdChallenge {
            delivery_anchor: hash,
            refund_proof: Default::default(),
        },
        P::AnchorTimestampDigest { digest: hash },
    ];
    for payload in fixtures {
        if let P::SubmitVetKdDisputeProof {
            share_input,
            contribution,
            ..
        } = &payload
        {
            assert_eq!(
                hash_ordered_threshold_value("VetKdShareInput", share_input),
                *share_input.digest().unwrap()
            );
            assert_eq!(
                cbor2::to_vec(contribution).unwrap(),
                cbor2::to_canonical_vec(contribution).unwrap()
            );
            let refund = VetKdInvalidDeliveryProof {
                share_input: share_input.clone(),
                delivered_aggregate: contribution.output.clone(),
                tsk_cbor: vec![9].into(),
            };
            assert_eq!(
                cbor2::to_vec(&refund).unwrap(),
                cbor2::to_canonical_vec(&refund).unwrap()
            );
        }
        let tx = SignedPasskeyTx {
            chain_id: "test".into(),
            sender: id,
            cred_id: "cred".into(),
            nonce: 9,
            payload,
            signature: vec![6; 3309].into(),
        };
        let (entry, _) = tx.split_witness();
        assert_eq!(entry.tx_id(), tx.signing_digest());
        assert_eq!(
            entry.tx_id(),
            entry.into_witness_free_tx().unwrap().signing_digest()
        );
    }
    let consent = crate::threshold::RotationConsent {
        transport: BTreeMap::from([(256, vec![7].into()), (24, vec![8].into())]),
        pairs: BTreeMap::from([((1, 256), hash), ((24, 1), hash)]),
        reserve_digest: hash,
        old_votes: Default::default(),
        joining_votes: Default::default(),
        pair_versions: BTreeMap::from([((1, 256), 10), ((24, 1), 12)]),
    };
    assert_eq!(
        hash_ordered_threshold_value("RotationConsent", &consent),
        qtn_zk::threshold::hash("RotationConsent", &consent).unwrap()
    );
    for profile in [
        crate::x509::CertProfile::RootCa { path_len: 2 },
        crate::x509::CertProfile::IntermediateCa { path_len: 3 },
        crate::x509::CertProfile::EndEntityTlsServer,
        crate::x509::CertProfile::EndEntityTlsClient,
        crate::x509::CertProfile::EndEntityMtlsDual,
        crate::x509::CertProfile::EndEntitySmime,
    ] {
        let tuple = (profile, vec!["urn:test"], vec!["test@example.org"]);
        assert_eq!(
            cbor2::to_vec(&tuple).unwrap(),
            cbor2::to_canonical_vec(&tuple).unwrap()
        );
    }
}
