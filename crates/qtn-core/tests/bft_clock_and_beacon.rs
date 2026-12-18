//! Integration tests for `QTN-BFT-CLOCK-BEACON-V1`:
//! 1. Simplex BFT bounded monotonic wall-clock (`wall_slot_emission_slots`, `0`-emission burst blocks)
//!    & physical wall-clock unbonding cooldown (`unbond_unlock_unix_ms`).
//! 2. Stateless-seed `RANDAO` (`FastBeacon`, `INVALID_RANDAO_REVEAL`, `replay_simplex_block`).
//! 3. `PQ-vetKD` public transport keypair (`tpk_pub`), compact 22-bit `PackedVetKdIdentityKeyV3`,
//!    subset-invariant `StrongBeacon` resolution, garbage-ciphertext slashing (`100 bps`),
//!    immediate `NS_BEACON_BUF` deletion + `V8StateProof` exclusion, `TimeLockUnixSec`, and PQ TSA.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use qtn_core::account_id::AccountId;
use qtn_core::block::verify_finalized_block_with_clock;
use qtn_core::chain_kernel::{
    compute_randao_commit, derive_account_id, derive_onchain_randomness, derive_randao_step,
    derive_strong_beacon_round_randomness, derive_validator_randao_master_seed,
    select_dacme_attestor_subset, sign_passkey_tx, CosePasskeyAlg, PasskeyCredential,
    QuantumTrustChain, SystemPrimitivePayload, DEFAULT_STRONG_BEACON_WINDOW_SLOTS, EPOCH_BLOCKS,
    MICRO_QTN, UNBOND_COOLDOWN_MS,
};
use qtn_core::clock::{ChainClock, MonotonicWallClock};
use qtn_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use qtn_core::dkg::run_distributed_keygen;
use qtn_core::fast_plane::FastConsensusPlane;
use qtn_core::light_client::{
    compute_simplex_validator_set_digest, verify_randomness_beacon_proof_json,
    verify_timestamp_token_json, PortableSimplexBlock,
};
use qtn_core::mtc_plants::CertRegistryLedger;
use qtn_core::p2p_node::NetworkedP2pCluster;
use qtn_core::pq_vetkd::{
    aggregate_encrypted_vetkd_shares, client_recover_and_verify_identity_key,
    derive_public_transport_keypair, derive_quorum_encrypted_vetkd_shares, pq_vetkd_encrypt,
    run_pq_vetkd_dkg, vetkd_ibe_decrypt, VetKdDerivedIdentityKeyV3, VetKdIdentityScope,
    DEFAULT_PUBLIC_TIMELOCK_IDENTITY, DEFAULT_STRONG_BEACON_IDENTITY,
    VETKD_PACKED_SK_22BIT_BYTES,
};
use qtn_core::shamir::setup_pairwise_prf_network;
use qtn_core::state_delta::{
    beacon_buf_state_key, beacon_round_state_key, global_state_key, timelock_utc_state_key,
    tsa_digest_state_key, verify_standalone_v8_state_proof, BeaconNamespaceEntry, V8StateProof,
};
use qtn_core::system_ops::SystemOp;
use qtn_core::x509::DistinguishedName;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

fn build_headless_test_chain(seed: u64) -> (Box<QuantumTrustChain>, ChaCha20Rng) {
    let (chain, rng, _) = headless_chain_with_shares(seed);
    (chain, rng)
}

fn headless_chain_with_shares(
    seed: u64,
) -> (
    Box<QuantumTrustChain>,
    ChaCha20Rng,
    BTreeMap<u32, qtn_core::pq_vetkd::ReplicaVetKdShare>,
) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let (ica_tr, _) = run_distributed_keygen("qtn-test-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(3, &mut rng);
    let (vetkd_mpk, shares) = run_pq_vetkd_dkg(2, 3, &prf, &mut rng);
    let empty_cluster = Arc::new(NetworkedP2pCluster::new(
        BTreeMap::new(),
        BTreeMap::new(),
        [0u8; ml_dsa_65::SK_LEN],
    ));
    let mut chain = Box::new(QuantumTrustChain::new(
        CertRegistryLedger::new(),
        fast,
        empty_cluster,
        ica_tr,
        DistinguishedName {
            country: "US".into(),
            organization: "QuantumTrust Test".into(),
            common_name: "QuantumTrust Test ICA".into(),
        },
        [0x42; 20],
        Vec::new(),
        Vec::new(),
        vetkd_mpk,
        VecDeque::new(),
    ));
    chain.clock = ChainClock::Manual;
    (chain, rng, shares)
}

fn register_pq_account(
    chain: &mut QuantumTrustChain,
    rng: &mut ChaCha20Rng,
    cred_id: &str,
    bond_uqtn: u64,
    liquid_uqtn: u64,
) -> (AccountId, [u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    let pk_bytes = pk.into_bytes();
    let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: acct,
            add_bond_uqtn: bond_uqtn,
            add_liquid_uqtn: liquid_uqtn,
            credential: PasskeyCredential {
                cred_id: cred_id.into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ByteBuf::from(pk_bytes.to_vec()),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();
    (acct, pk_bytes, sk)
}

fn build_standalone_proof_bundle(chain: &QuantumTrustChain, state_key: &[u8; 32]) -> Value {
    let blk = chain.finalized_chain.last().expect("finalized block");
    let proof = chain.v8_state_proof(state_key).unwrap();
    let kind = match &proof {
        V8StateProof::Inclusion(_) => "inclusion",
        V8StateProof::Exclusion { .. } => "exclusion",
    };
    let proof_cbor = cbor2::to_canonical_vec(&proof).unwrap();
    let sig_cbor = cbor2::to_canonical_vec(&blk.fast_plane_finality_sig).unwrap();
    let pk_cbor = cbor2::to_canonical_vec(&chain.fast_consensus.pk).unwrap();
    json!({
        "proofFormat": "standalone-v8",
        "kind": kind,
        "stateKeyHex": hex::encode(state_key),
        "stateProofCborHex": hex::encode(proof_cbor),
        "block": {
            "chainId": blk.chain_id,
            "height": blk.height,
            "timestampUnixMs": blk.timestamp_unix_ms,
            "prevBlockHashHex": hex::encode(blk.prev_block_hash),
            "stateRootHex": hex::encode(blk.state_root),
            "blockMmbRootHex": hex::encode(blk.block_mmb_root),
            "ctMmbRootHex": hex::encode(blk.ct_mmb_root),
            "txMerkleRootHex": hex::encode(blk.tx_merkle_root),
            "pendingSyscallsRootHex": hex::encode(blk.pending_syscalls_root),
            "receiptsRootHex": hex::encode(blk.receipts_root),
            "systemOpsRootHex": hex::encode(blk.system_ops_root),
            "blockEntropyHex": hex::encode(blk.block_entropy),
            "accountingRootHex": hex::encode(blk.accounting_root()),
            "blockStateRootHex": hex::encode(blk.block_state_root),
            "totalSupplyUqtn": blk.total_supply_uqtn,
            "cumulativeBurnedUqtn": blk.cumulative_burned_uqtn,
            "totalGasSupply": blk.total_gas_supply,
            "gasMintRateUqtn": blk.gas_mint_rate_uqtn,
            "reserveRateUqtn": blk.reserve_rate_uqtn,
            "gasRefunded": blk.gas_refunded,
            "emissionSlots": blk.emission_slots,
        },
        "finalitySignatureCborHex": hex::encode(sig_cbor),
        "consensusPublicKeyCborHex": hex::encode(pk_cbor),
        "consensusPkDigestHex": hex::encode(chain.fast_consensus.pk.digest()),
    })
}

#[test]
fn bft_wall_clock_same_slot_burst_emission_unbond_cooldown_and_randao_enforcement() {
    let (mut chain, mut rng) = build_headless_test_chain(0xBF7C_10C4);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;

    let (val1, _, val1_sk) =
        register_pq_account(&mut chain, &mut rng, "val1", 500 * MICRO_QTN, 20 * MICRO_QTN);
    chain.pending_system_ops.clear();

    let val1_seed = derive_validator_randao_master_seed(&[0xA1; 32]);
    let (r0, _) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    let c0 = compute_randao_commit(&chain.chain_id, val1, 0, &r0);
    chain.accounts.get_mut(&val1).unwrap().randao_commit = ByteArray::new(c0);

    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let burn_tx = sign_passkey_tx(
        val1,
        "val1",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: val1,
            gas_amount: 40,
            max_burn_uqtn: 50 * mint_rate,
        },
        Some(&val1_sk),
        None,
    );

    let genesis_snap = chain.export_ledger_snapshot();

    // 1. Omitting RANDAO reveal or flipping 1 bit MUST fail with `INVALID_RANDAO_REVEAL`!
    let omit_err = chain
        .execute_simplex_block(val1, 1, genesis_ms + 2_000, 1, [0x11; 32], vec![], vec![])
        .unwrap_err();
    assert!(
        omit_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on omitted reveal, got: {omit_err}"
    );
    let (mut bad_r0, c1_bad) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 0);
    bad_r0[7] ^= 0x01;
    let flip_err = chain
        .execute_simplex_block_with_randao(
            val1,
            1,
            genesis_ms + 2_000,
            1,
            [0x11; 32],
            Some((bad_r0, c1_bad)),
            vec![],
            vec![],
        )
        .unwrap_err();
    assert!(
        flip_err.contains("INVALID_RANDAO_REVEAL"),
        "expected INVALID_RANDAO_REVEAL on bit flip, got: {flip_err}"
    );

    // 2. Five burst blocks inside slot 1 (`+2000, +2100, +2200, +2300, +2400 ms`):
    //    total emission across all 5 blocks equals ONE single 2-second slot!
    let mut burst_blocks = Vec::new();
    for i in 0..5u64 {
        let nonce = chain.accounts[&val1].randao_nonce;
        let (rk, ck_next) = derive_randao_step(&val1_seed, &chain.chain_id, val1, nonce);
        let txs = if i == 0 {
            vec![burn_tx.clone()]
        } else {
            vec![]
        };
        let blk = chain
            .execute_simplex_block_with_randao(
                val1,
                i + 1,
                genesis_ms + 2_000 + i * 100,
                i + 1,
                [0u8; 32],
                Some((rk, ck_next)),
                vec![],
                txs,
            )
            .unwrap();
        if i == 0 {
            assert_eq!(blk.emission_slots, 1);
            assert!(blk.pos_seal.base_emission_uqtn > 0);
        } else {
            assert_eq!(
                blk.emission_slots, 0,
                "same-slot burst block #{} must emit 0 slots",
                blk.height
            );
            assert_eq!(blk.pos_seal.base_emission_uqtn, 0);
        }
        assert_eq!(blk.block_entropy, chain.fast_beacon);
        burst_blocks.push(blk);
    }
    assert_eq!(burst_blocks.iter().map(|b| b.emission_slots).sum::<u64>(), 1);

    let post_burst_snap = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(genesis_snap).unwrap();
    for blk in &burst_blocks {
        chain.replay_simplex_block(blk).unwrap();
        assert_eq!(chain.v8_state_root(), blk.state_root);
    }
    assert_eq!(
        chain.export_ledger_snapshot().last_block_header_hash,
        post_burst_snap.last_block_header_hash
    );

    let mut tampered = burst_blocks.last().unwrap().clone();
    tampered.pos_seal.randao_reveal[0] ^= 0x80;
    assert_ne!(tampered.recompute_state_root(), tampered.block_state_root);

    // 3. Physical wall-clock unbonding cooldown (`unbond_unlock_unix_ms`):
    let unbond_ts = genesis_ms + 4_000;
    let (rk5, ck6) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 5);
    let unbond_tx = sign_passkey_tx(
        val1,
        "val1",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_uqtn: 100 * MICRO_QTN,
        },
        Some(&val1_sk),
        None,
    );
    chain
        .execute_simplex_block_with_randao(
            val1,
            6,
            unbond_ts,
            6,
            [0; 32],
            Some((rk5, ck6)),
            vec![],
            vec![unbond_tx],
        )
        .unwrap();
    assert_eq!(
        chain.accounts[&val1].unbond_unlock_unix_ms,
        unbond_ts + UNBOND_COOLDOWN_MS
    );

    let claim_unbonded = sign_passkey_tx(
        val1,
        "val1",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(&val1_sk),
        None,
    );
    let (rk6, ck7) = derive_randao_step(&val1_seed, &chain.chain_id, val1, 6);
    let early_err = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS - 1,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded.clone()],
        )
        .unwrap_err();
    assert!(
        early_err.contains("UNBOND_COOLDOWN_ACTIVE"),
        "got: {early_err}"
    );

    let liq_before = chain.accounts[&val1].liquid_uqtn;
    let blk_unlocked = chain
        .execute_simplex_block_with_randao(
            val1,
            7,
            unbond_ts + UNBOND_COOLDOWN_MS,
            7,
            [0; 32],
            Some((rk6, ck7)),
            vec![],
            vec![claim_unbonded],
        )
        .unwrap();
    assert_eq!(blk_unlocked.height, 7);
    assert_eq!(
        chain.accounts[&val1].liquid_uqtn,
        liq_before + 100 * MICRO_QTN
    );

    // 4. Unbiased Fisher-Yates dACME attestor subset selection determinism & uniqueness:
    let candidates: Vec<u32> = (1..=32).collect();
    let sub1 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"example.com",
    );
    let sub2 = select_dacme_attestor_subset(
        &candidates,
        13,
        &chain.chain_id,
        7,
        &chain.fast_beacon,
        &chain.latest_strong_beacon,
        b"other.example.com",
    );
    assert_eq!(sub1.len(), 13);
    assert_ne!(sub1, sub2);
}

#[test]
fn pq_vetkd_public_tpk_subset_invariant_strong_beacon_slashing_timelock_and_tsa() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0021);
    let (_addr, shared_st) = qtn_core::acme_server::start_networked_qtn_acme_cluster("127.0.0.1:0", 19998);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0;
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x77; 32]);

    // Register 13 L2 signers in `chain.l2_signers` + bootstrap `CommitteeEpochState(VetKd)`.
    let mpk_cbor = cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2-{i}"), 5_000 * MICRO_QTN, 0);
        chain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    let (val1, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v1", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let (val2, _, _) =
        register_pq_account(&mut chain, &mut rng, "honest-v2", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let (bad_val, _, _) =
        register_pq_account(&mut chain, &mut rng, "garbage-v3", 400 * MICRO_QTN, 5 * MICRO_QTN);
    let mut l1_roster = std::collections::BTreeSet::from([val1, val2, bad_val]);
    // Lightweight local roster only. K = floor((67 - 1) / 3) + 1 = 23.
    let mut extra_accounts = Vec::new();
    for extra in 4..=23u32 {
        let (v, _, _) = register_pq_account(
            &mut chain,
            &mut rng,
            &format!("honest-v{extra}"),
            400 * MICRO_QTN,
            5 * MICRO_QTN,
        );
        l1_roster.insert(v);
        extra_accounts.push(v);
    }
    for id in 24..=67 {
        l1_roster.insert(AccountId::from_u128((1u128 << 64) + id));
    }
    chain.beacon_l1_validators = l1_roster;
    assert_eq!(chain.max_beacon_seed_contributors(), 23);
    chain.pending_system_ops.clear();

    let r1_scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);

    // 1. Prove subset-invariance of FO-IBE decrypted seeds across distinct t-of-n subsets `[1, 2]` vs `[2, 3]`!
    let (tpk_pub, tsk_pub) = derive_public_transport_keypair(
        &chain.chain_id,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
    );
    {
        let prf3 = setup_pairwise_prf_network(3, &mut rng);
        let (mpk3, reps3) = run_pq_vetkd_dkg(2, 3, &prf3, &mut rng);
        let sub_ct = pq_vetkd_encrypt(
            &mpk3,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[0xA5; 32],
            &mut rng,
        );
        let (sh12, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            &[1, 2],
            101,
            1,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let (sh23, _) = derive_quorum_encrypted_vetkd_shares(
            &reps3,
            &[2, 3],
            102,
            2,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            None,
            &tpk_pub,
            &mut rng,
        )
        .unwrap();
        let agg12 = aggregate_encrypted_vetkd_shares(&sh12, 2).unwrap();
        let agg23 = aggregate_encrypted_vetkd_shares(&sh23, 2).unwrap();
        let sk12 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg12,
        )
        .unwrap();
        let sk23 = client_recover_and_verify_identity_key(
            &mpk3,
            &tsk_pub,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &agg23,
        )
        .unwrap();
        assert_ne!(sk12.canonical_sk_digest(), sk23.canonical_sk_digest());
        assert_eq!(
            vetkd_ibe_decrypt(&mpk3, &sk12, &sub_ct).unwrap(),
            vetkd_ibe_decrypt(&mpk3, &sk23, &sub_ct).unwrap()
        );

        // Verify 22-bit compact packing (`29,568 B` payload) roundtrips losslessly!
        let compact = sk12.to_compact_cbor_bytes().unwrap();
        assert!(compact.len() >= VETKD_PACKED_SK_22BIT_BYTES && compact.len() < 30_000);
        let unpacked = VetKdDerivedIdentityKeyV3::from_cbor_bytes(&mpk3, &compact).unwrap();
        assert_eq!(
            unpacked.canonical_sk_digest().unwrap(),
            sk12.canonical_sk_digest().unwrap()
        );
    }

    // 2. Submit 22 honest validator encrypted seeds and one malformed ciphertext.
    for (i, account) in extra_accounts.into_iter().enumerate() {
        let ciphertext = pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &r1_scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[i as u8 + 64; 32],
            &mut rng,
        );
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account,
                ciphertext,
            })
            .unwrap();
    }
    let ct1 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x11; 32],
        &mut rng,
    );
    let ct2 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x22; 32],
        &mut rng,
    );
    let mut bad_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x33; 32],
        &mut rng,
    );
    bad_ct.encrypted_payload[0] ^= 0xFF;

    for (acct, ct) in [(val1, ct1), (val2, ct2), (bad_val, bad_ct)] {
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: acct,
                ciphertext: ct,
            })
            .unwrap();
    }

    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.height, trigger_height);
    assert_eq!(chain.beacon_buffer.len(), 23);
    assert_eq!(chain.pending_syscalls.len(), 1);

    let bad_bond_before = chain.accounts[&bad_val].locked_bond_uqtn;
    let frozen = chain.export_ledger_snapshot();
    let started = std::time::Instant::now();
    let blk4 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    eprintln!(
        "23-seed settlement including local L2 extraction: {:?}",
        started.elapsed()
    );
    let after = chain.export_ledger_snapshot();
    let pk = chain.fast_consensus.pk.clone();
    chain.restore_ledger_snapshot(frozen).unwrap();
    let started = std::time::Instant::now();
    chain.replay_block(&blk4, &pk).unwrap();
    let elapsed = started.elapsed();
    eprintln!("23-seed settlement replay with recorded receipt: {elapsed:?}");
    assert!(!elapsed.is_zero());
    assert_eq!(chain.v8_state_root(), blk4.state_root);
    assert_eq!(chain.latest_strong_beacon, *after.latest_strong_beacon);
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_ne!(chain.latest_strong_beacon, [0u8; 32]);
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(
        chain.accounts[&bad_val].locked_bond_uqtn,
        bad_bond_before - bad_bond_before / 100,
        "garbage ciphertext contributor must be slashed 1% (100 bps)"
    );
    assert_eq!(chain.accounts[&val1].locked_bond_uqtn, 400 * MICRO_QTN);
    assert_eq!(chain.accounts[&val2].locked_bond_uqtn, 400 * MICRO_QTN);

    let deleted_buf_key = beacon_buf_state_key(1, &val1);
    let excl = chain.v8_state_proof(&deleted_buf_key).unwrap();
    assert!(verify_standalone_v8_state_proof(&excl, &deleted_buf_key, &blk4.state_root)
        .unwrap()
        .is_none());

    // 3. Test `TimeLockUnixSec` archival + `AnchorTimestampDigest` + offline light-client verifiers!
    let unlock_secs = chain.last_block_timestamp_ms / 1_000;
    let tl_scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: unlock_secs,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let tl_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        b"sealed-until-utc",
        &mut rng,
    );
    let (tl_tpk, tl_tsk) =
        derive_public_transport_keypair(&chain.chain_id, &tl_scope, DEFAULT_PUBLIC_TIMELOCK_IDENTITY);
    let tl_agg = chain
        .p2p_cluster
        .derive_vetkd_with_live_quorum_optional_ct(
            9001,
            &tl_scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            9,
            None,
            &tl_tpk,
        )
        .unwrap();
    let tl_sk = client_recover_and_verify_identity_key(
        &chain.vetkd_mpk,
        &tl_tsk,
        &tl_scope,
        DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
        &tl_agg,
    )
    .unwrap();
    let tl_compact = tl_sk.to_compact_cbor_bytes().unwrap();

    let next_h = chain.height + 1;
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs + 100,
            height: next_h,
            timestamp_unix_ms: unlock_secs * 1_000,
            packed_sk_cbor: tl_compact.clone().into(),
        })
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));

    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            packed_sk_cbor: tl_compact.into(),
        })
        .unwrap();
    let doc_digest = [0xD0; 32];
    chain
        .apply_system_op(SystemOp::AnchorTimestampDigest {
            digest: ByteArray::new(doc_digest),
            height: next_h,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            owner: val1,
        })
        .unwrap();
    let blk5 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk5.height, next_h);

    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs))
    else {
        panic!("missing archived PublicTimelockKeyRecord");
    };
    let timelock_key = timelock_key.clone();
    let loaded_tl_sk =
        VetKdDerivedIdentityKeyV3::from_cbor_bytes(&chain.vetkd_mpk, &timelock_key.packed_sk_cbor)
            .unwrap();
    assert_eq!(
        vetkd_ibe_decrypt(&chain.vetkd_mpk, &loaded_tl_sk, &tl_ct).unwrap(),
        b"sealed-until-utc"
    );

    let pk_pin = chain.fast_consensus.pk.digest();
    let mut latest_bundle = build_standalone_proof_bundle(&chain, &global_state_key());
    latest_bundle["beaconKind"] = json!("latest");
    latest_bundle["chainId"] = json!(chain.chain_id);
    latest_bundle["height"] = json!(chain.height);
    latest_bundle["timestampUnixMs"] = json!(chain.last_block_timestamp_ms);
    latest_bundle["fastBeaconHex"] = json!(hex::encode(chain.fast_beacon));
    latest_bundle["latestStrongBeaconHex"] = json!(hex::encode(chain.latest_strong_beacon));
    latest_bundle["strongBeaconRound"] = json!(chain.latest_strong_beacon_round);
    let v_latest = verify_randomness_beacon_proof_json(
        &latest_bundle,
        Some(&pk_pin),
        Some(("raffle-v1", b"ctx")),
    )
    .unwrap();
    assert!(v_latest.consensus_pk_pinned);
    assert_eq!(
        v_latest.derived_randomness.unwrap(),
        derive_onchain_randomness(
            &chain.chain_id,
            chain.height,
            &chain.fast_beacon,
            &chain.latest_strong_beacon,
            "raffle-v1",
            b"ctx",
        )
    );

    let round_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&round_key)
    else {
        unreachable!()
    };
    let sb1 = sb1.clone();
    assert_eq!(sb1.contributor_count, 22);
    assert_eq!(sb1.slashed_contributors, vec![bad_val]);
    let mut round_bundle = build_standalone_proof_bundle(&chain, &round_key);
    round_bundle["beaconKind"] = json!("round");
    round_bundle["strongBeaconRound"] = json!(1);
    round_bundle["resolvedHeight"] = json!(sb1.resolved_height);
    round_bundle["resolvedTimestampUnixMs"] = json!(sb1.resolved_timestamp_unix_ms);
    round_bundle["strongBeaconHex"] = json!(hex::encode(*sb1.beacon_output));
    let v_round = verify_randomness_beacon_proof_json(&round_bundle, Some(&pk_pin), None).unwrap();
    assert_eq!(v_round.latest_strong_beacon, chain.latest_strong_beacon);

    let tsa_key = tsa_digest_state_key(&doc_digest);
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_key)
    else {
        panic!("missing TimestampAnchorRecord");
    };
    let mut tsa_bundle = build_standalone_proof_bundle(&chain, &tsa_key);
    tsa_bundle["digestHex"] = json!(hex::encode(doc_digest));
    tsa_bundle["submitter"] = json!(val1.to_string());
    tsa_bundle["anchoredHeight"] = json!(timestamp_anchor.anchored_height);
    tsa_bundle["anchoredTimestampUnixMs"] = json!(timestamp_anchor.timestamp_unix_ms);
    tsa_bundle["fastBeaconHex"] = json!(hex::encode(*timestamp_anchor.fast_beacon));
    tsa_bundle["latestStrongBeaconHex"] =
        json!(hex::encode(*timestamp_anchor.latest_strong_beacon));
    let v_tsa =
        verify_timestamp_token_json(&tsa_bundle, Some(&doc_digest), Some(&pk_pin)).unwrap();
    assert_eq!(v_tsa.anchored_height, blk5.height);
    assert_eq!(v_tsa.anchored_timestamp_unix_ms, blk5.timestamp_unix_ms);

    // Write-once archive guard (`R2-TB-05`, `B18`): re-archiving the same UTC second MUST fail.
    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: blk5.height + 1,
            timestamp_unix_ms: blk5.timestamp_unix_ms + 2_000,
            packed_sk_cbor: timelock_key.packed_sk_cbor.clone(),
        })
        .unwrap_err()
        .contains("TIMELOCK_ALREADY_ARCHIVED"));

    // Historical `"height"` proof MUST NOT accept an unverified strong beacon claim (`B02`).
    let blk1 = &chain.finalized_chain[0];
    let mut hist_bundle = json!({
        "beaconKind": "height",
        "proofFormat": "standalone-v8",
        "chainId": blk1.chain_id,
        "height": blk1.height,
        "timestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0xAAu8; 32]),
        "strongBeaconRound": 99,
        "block": {
            "chainId": blk1.chain_id,
            "height": blk1.height,
            "timestampUnixMs": blk1.timestamp_unix_ms,
            "prevBlockHashHex": hex::encode(blk1.prev_block_hash),
            "stateRootHex": hex::encode(blk1.state_root),
            "blockMmbRootHex": hex::encode(blk1.block_mmb_root),
            "ctMmbRootHex": hex::encode(blk1.ct_mmb_root),
            "txMerkleRootHex": hex::encode(blk1.tx_merkle_root),
            "pendingSyscallsRootHex": hex::encode(blk1.pending_syscalls_root),
            "receiptsRootHex": hex::encode(blk1.receipts_root),
            "systemOpsRootHex": hex::encode(blk1.system_ops_root),
            "blockEntropyHex": hex::encode(blk1.block_entropy),
            "accountingRootHex": hex::encode(blk1.accounting_root()),
            "blockStateRootHex": hex::encode(blk1.block_state_root),
            "totalSupplyUqtn": blk1.total_supply_uqtn,
            "cumulativeBurnedUqtn": blk1.cumulative_burned_uqtn,
            "totalGasSupply": blk1.total_gas_supply,
            "gasMintRateUqtn": blk1.gas_mint_rate_uqtn,
            "reserveRateUqtn": blk1.reserve_rate_uqtn,
            "gasRefunded": blk1.gas_refunded,
            "emissionSlots": blk1.emission_slots,
        },
        "finalitySignatureCborHex": hex::encode(cbor2::to_canonical_vec(&blk1.fast_plane_finality_sig).unwrap()),
        "consensusPublicKeyCborHex": hex::encode(cbor2::to_canonical_vec(&chain.fast_consensus.pk).unwrap()),
        "consensusPkDigestHex": hex::encode(pk_pin),
    });
    assert!(
        verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None)
            .unwrap_err()
            .contains("BEACON_PROOF_MISSING_STRONG_BEACON_PROOF")
    );
    hist_bundle.as_object_mut().unwrap().remove("latestStrongBeaconHex");
    hist_bundle.as_object_mut().unwrap().remove("strongBeaconRound");
    let v_hist = verify_randomness_beacon_proof_json(&hist_bundle, Some(&pk_pin), None).unwrap();
    assert!(!v_hist.strong_beacon_verified);
    assert_eq!(v_hist.fast_beacon, blk1.block_entropy);

    // `"round"` proof derives immutable randomness independent of proof height (`B03`).
    let v_round_derived = verify_randomness_beacon_proof_json(
        &round_bundle,
        Some(&pk_pin),
        Some(("lottery-v1", b"draw-1")),
    )
    .unwrap();
    assert!(!v_round_derived.weak);
    assert_eq!(v_round_derived.min_contributors, Some(23));
    assert_eq!(v_round_derived.contributor_count, Some(22));
    assert_eq!(
        v_round_derived.derived_randomness.unwrap(),
        derive_strong_beacon_round_randomness(
            &chain.chain_id,
            1,
            sb1.resolved_height,
            &*sb1.beacon_output,
            "lottery-v1",
            b"draw-1",
        )
    );
}

#[test]
fn r2_tb_strong_beacon_sybil_frozen_window_weak_round_and_unbond_lock() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x57B0_0099);
    let (_addr, shared_st) = qtn_core::acme_server::start_networked_qtn_acme_cluster("127.0.0.1:0", 21050);
    let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
    chain.clock = ChainClock::Manual;
    chain.genesis_unix_ms = 1_750_000_000_000;
    chain.last_block_timestamp_ms = 1_750_000_000_000;
    chain.beacon_window_blocks = 3;
    chain.beacon_window_slots = 0; // block-cadence test first
    chain.active_beacon_round_start_height = chain.height;
    let trigger_height = chain.height + 3;
    chain.set_local_randao_seed_from_genesis(&[0x55; 32]);

    // Bootstrap VetKd committee epoch (9-of-13).
    let mpk_cbor = cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut chain, &mut rng, &format!("l2w-{i}"), 5_000 * MICRO_QTN, 0);
        chain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        chain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 29100 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    chain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();

    // Certified 4-validator L1 roster (`n = 4 -> f = 1 -> K = min_contributors = 2`).
    let mut l1_roster = std::collections::BTreeSet::new();
    let mut l1_accounts = Vec::new();
    for i in 0..4u32 {
        let (acct, _, sk) =
            register_pq_account(&mut chain, &mut rng, &format!("l1-{i}"), 500 * MICRO_QTN, 50 * MICRO_QTN);
        l1_roster.insert(acct);
        l1_accounts.push((acct, sk));
    }
    // Non-L1 1-µQTN Sybil account (`R2-TB-02`, `B05`).
    let (sybil, _, sybil_sk) = register_pq_account(&mut chain, &mut rng, "sybil", 1, 50 * MICRO_QTN);
    chain.beacon_l1_validators = l1_roster;
    chain.pending_system_ops.clear();

    let r1_scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let sybil_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x99; 32],
        &mut rng,
    );
    let sybil_err = chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: sybil,
            ciphertext: sybil_ct.clone(),
        })
        .unwrap_err();
    assert!(
        sybil_err.contains("NOT_CERTIFIED_L1_BEACON_VALIDATOR"),
        "expected non-L1 Sybil rejection, got: {sybil_err}"
    );
    let _ = sybil_sk;

    // Only 1 L1 validator commits before round 1 closes (`1 < min_contributors = 2`) ->
    // 1) ClaimUnbonded MUST be blocked while seed sits in `NS_BEACON_BUF` (`B05`),
    // 2) Frozen collection window at height 3 rejects late seeds (`R2-TB-01`, `V07`),
    // 3) Settlement marks `weak = true`, preserves `latest_strong_beacon == [0; 32]`, and
    //    `verify_randomness_beacon_proof_json` refuses `--domain` derivation on `weak = true` (`R2-TB-03`)!
    let (v0, ref v0_sk) = l1_accounts[0];
    let (v1, _) = l1_accounts[1];
    let ct0 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x12; 32],
        &mut rng,
    );
    let ct1 = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &r1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x34; 32],
        &mut rng,
    );
    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let gas_tx = sign_passkey_tx(
        v0,
        "l1-0",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: v0,
            gas_amount: 10,
            max_burn_uqtn: 20 * mint_rate,
        },
        Some(v0_sk),
        None,
    );
    let unbond_tx = sign_passkey_tx(
        v0,
        "l1-0",
        2,
        SystemPrimitivePayload::InitiateUnbond {
            amount_uqtn: 100 * MICRO_QTN,
        },
        Some(v0_sk),
        None,
    );
    chain
        .apply_system_op(SystemOp::SubmitBeaconSeed {
            round: 1,
            account: v0,
            ciphertext: ct0,
        })
        .unwrap();
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![gas_tx, unbond_tx])
        .unwrap();
    // Force unlock timestamp into the past to verify the `NS_BEACON_BUF` unbond guard triggers independently!
    chain.accounts.get_mut(&v0).unwrap().unbond_unlock_unix_ms = 1;
    chain.accounts.get_mut(&v0).unwrap().unbond_unlock_height = 0;
    let claim_tx = sign_passkey_tx(
        v0,
        "l1-0",
        3,
        SystemPrimitivePayload::ClaimUnbonded,
        Some(v0_sk),
        None,
    );
    let unbond_lock_err = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![claim_tx])
        .unwrap_err();
    assert!(
        unbond_lock_err.contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"),
        "expected BEACON_SEED_UNSETTLED_BOND_LOCKED while unsettled seed exists, got: {unbond_lock_err}"
    );

    // Advance to `trigger_height` so round 1 freezes and enqueues its threshold derivation.
    while chain.height < trigger_height {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.pending_syscalls.len(), 1);
    assert!(
        chain
            .apply_system_op(SystemOp::SubmitBeaconSeed {
                round: 1,
                account: v1,
                ciphertext: ct1,
            })
            .unwrap_err()
            .contains("BEACON_ROUND_COLLECTION_FROZEN"),
        "post-freeze seed must be rejected"
    );

    // Settle round 1 at height 4: only 1 committer < min_contributors=2 => `weak = true`!
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(chain.latest_strong_beacon_round, 1);
    assert_eq!(
        chain.latest_strong_beacon, [0u8; 32],
        "weak round must NOT advance latest_strong_beacon"
    );
    let r1_key = beacon_round_state_key(1);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: sb1 }) =
        chain.beacon_entries.get(&r1_key)
    else {
        panic!("missing round 1 record");
    };
    assert!(sb1.weak, "round 1 with 1/2 contributors must be marked weak");
    assert_eq!(sb1.min_contributors, 2);

    let pk_pin = chain.fast_consensus.pk.digest();
    let mut weak_bundle = build_standalone_proof_bundle(&chain, &r1_key);
    weak_bundle["beaconKind"] = json!("round");
    weak_bundle["strongBeaconRound"] = json!(1);
    weak_bundle["resolvedHeight"] = json!(sb1.resolved_height);
    weak_bundle["resolvedTimestampUnixMs"] = json!(sb1.resolved_timestamp_unix_ms);
    weak_bundle["strongBeaconHex"] = json!(hex::encode(*sb1.beacon_output));
    let weak_derive_err = verify_randomness_beacon_proof_json(
        &weak_bundle,
        Some(&pk_pin),
        Some(("raffle", b"1")),
    )
    .unwrap_err();
    assert!(
        weak_derive_err.contains("BEACON_ROUND_WEAK"),
        "expected BEACON_ROUND_WEAK, got: {weak_derive_err}"
    );
    let v_weak = verify_randomness_beacon_proof_json(&weak_bundle, Some(&pk_pin), None).unwrap();
    assert!(v_weak.weak);

    // Wall-slot cadence & downtime recovery check (`R2-TB-08`): switch to `DEFAULT_STRONG_BEACON_WINDOW_SLOTS` (30),
    // simulate a 30-slot downtime gap (60 s), and confirm the very next block triggers round 2 cleanly!
    chain.beacon_window_slots = DEFAULT_STRONG_BEACON_WINDOW_SLOTS;
    chain.last_block_timestamp_ms += DEFAULT_STRONG_BEACON_WINDOW_SLOTS * 2_000;
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert!(
        chain.latest_strong_beacon_round >= 2 || !chain.pending_syscalls.is_empty(),
        "wall-slot StrongBeacon cadence must trigger round 2 immediately after 30-slot gap"
    );
}

#[test]
fn r2_tb_clock_jump_recovery_wall_block_verify_cross_day_burn_and_portable_simplex_proofs() {
    // 1. `MonotonicWallClock` forward-jump recovery (`R2-TB-07`, `B22`).
    let mut clk = MonotonicWallClock::new(1_750_000_000_000, 0);
    // Anomalous +20 s forward UTC jump detected:
    let (spiked, jumped1) = clk.sample(1_750_000_020_000, 1_000);
    assert!(jumped1 && spiked == 1_750_000_020_000);
    // NTP corrects host clock back down to true time (`+2_000 ms` steady): MUST NOT stay pinned at `+20_000 ms`!
    let (recovered, jumped2) = clk.sample(1_750_000_002_000, 2_000);
    assert!(jumped2 && recovered == 1_750_000_002_000);
    assert_eq!(clk.jump_events(), 2);

    // 2. Wall-clock `verify_finalized_block_with_clock` + cross-day burn recycling (`B01`, `B13`, `B14`, `R2-TB-10`).
    let (mut chain, mut rng) = build_headless_test_chain(0xB13B_1401);
    let genesis_ms = 1_750_000_000_000u64;
    chain.genesis_unix_ms = genesis_ms;
    chain.last_block_timestamp_ms = genesis_ms;
    let (alice, _, alice_sk) =
        register_pq_account(&mut chain, &mut rng, "alice", 500 * MICRO_QTN, 200 * MICRO_QTN);
    chain.pending_system_ops.clear();
    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let burn_tx = sign_passkey_tx(
        alice,
        "alice",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: alice,
            gas_amount: 50,
            max_burn_uqtn: 60 * mint_rate,
        },
        Some(&alice_sk),
        None,
    );
    let anchor_digest = [0xAB; 32];
    let tsa_tx = sign_passkey_tx(
        alice,
        "alice",
        2,
        SystemPrimitivePayload::AnchorTimestampDigest {
            digest: ByteArray::new(anchor_digest),
        },
        Some(&alice_sk),
        None,
    );
    let blk1 = chain
        .execute_simplex_block(
            alice,
            1,
            genesis_ms + 2_000,
            1,
            [0; 32],
            vec![],
            vec![burn_tx, tsa_tx.clone()],
        )
        .unwrap();
    // Verify `AnchorTimestampDigest` tx anchored at exact block timestamp & charged 1 Gas (`R2-TB-06`, `B11`).
    let Some(BeaconNamespaceEntry::TimestampAnchor { timestamp_anchor }) =
        chain.beacon_entries.get(&tsa_digest_state_key(&anchor_digest))
    else {
        panic!("AnchorTimestampDigest tx did not write NS_BEACON");
    };
    assert_eq!(timestamp_anchor.anchored_height, 1);
    assert_eq!(timestamp_anchor.timestamp_unix_ms, blk1.timestamp_unix_ms);
    assert_eq!(timestamp_anchor.submitter, alice);

    // Cross-day jump across `EPOCH_BLOCKS` boundary (`B13`) verifies clean integer emission & EMA roll!
    // Step 1: move right before the day boundary (capped at `MAX_EMISSION_SLOTS_PER_BLOCK = 1_800`).
    let pre_day = chain
        .execute_simplex_block(
            alice,
            2,
            genesis_ms + (EPOCH_BLOCKS - 5) * 2_000,
            2,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(pre_day.pos_seal.epoch, 0);
    assert_eq!(pre_day.emission_slots, qtn_core::clock::MAX_EMISSION_SLOTS_PER_BLOCK);
    // Step 2: cross `EPOCH_BLOCKS` by 10 slots (`5` in day 0 + `5` in day 1) so `B13` splits cleanly!
    let blk2 = chain
        .execute_simplex_block(
            alice,
            3,
            genesis_ms + (EPOCH_BLOCKS + 5) * 2_000,
            3,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(blk2.pos_seal.epoch, 1, "economic epoch must reflect wall-slot day 1 (B01)");
    assert_eq!(
        blk2.emission_slots,
        10,
        "cross-day block must emit exact 10 wall slots (5 in day 0 + 5 in day 1)"
    );

    // Wall-clock standalone verifier (`R2-TB-10`, `B14`): valid block passes, forged emission fails!
    let blk_standalone = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    verify_finalized_block_with_clock(
        &blk_standalone,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .unwrap();
    let mut forged = blk_standalone.clone();
    forged.pos_seal.base_emission_uqtn += 1;
    assert!(verify_finalized_block_with_clock(
        &forged,
        Some(&blk2),
        &chain.fast_consensus.pk,
        genesis_ms,
    )
    .is_err());

    // 3. Portable `"simplex-mldsa65-v1"` multi-host offline verifier for Randomness Beacon & TSA (`B10`, `B11`, `R2-TB-04`)!
    use fips204::traits::Signer as FipsSigner;
    let mut vals: Vec<([u8; ml_dsa_65::PK_LEN], ml_dsa_65::PrivateKey)> = (0..4u8)
        .map(|i| {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0xC0 + i; 32]);
            (pk.into_bytes(), sk)
        })
        .collect();
    vals.sort_by_key(|(pk, _)| *pk);
    let sorted_pks: Vec<[u8; ml_dsa_65::PK_LEN]> = vals.iter().map(|(pk, _)| *pk).collect();
    let val_set_digest = compute_simplex_validator_set_digest(&sorted_pks);

    let pblock = PortableSimplexBlock {
        epoch: 0,
        view: 1,
        parent_view: 0,
        parent_digest: ByteArray::new([0u8; 32]),
        proposer_pk: ByteArray::new(sorted_pks[0]),
        proposer_account: alice,
        height: 1,
        timestamp_unix_ms: blk1.timestamp_unix_ms,
        block_entropy: ByteArray::new(blk1.block_entropy),
        system_ops: vec![],
        txs: vec![tsa_tx],
        expected_block_state_root: ByteArray::new(blk1.block_state_root),
        expected_header_hash: ByteArray::new(blk1.header_hash()),
        randao_reveal: ByteArray::new(*blk1.pos_seal.randao_reveal),
        next_randao_commit: ByteArray::new(*blk1.pos_seal.next_randao_commit),
        latest_strong_beacon: ByteArray::new([0x77; 32]),
        latest_strong_beacon_round: 2,
        settled_strong_beacon: None,
        chain_id: chain.chain_id.clone(),
    };
    let pblock_cbor = cbor2::to_canonical_vec(&pblock).unwrap();
    let pblock_digest = PortableSimplexBlock::digest_of_raw_cbor(&pblock_cbor);
    // Construct Commonware Simplex FINALIZE certificate (`base_ns || b"_FINALIZE"`, `leb128(epoch) || leb128(view) || leb128(parent_view) || digest`).
    let base_ns = b"QTN-SIMPLEX-TEST";
    let mut fin_ns = base_ns.to_vec();
    fin_ns.extend_from_slice(b"_FINALIZE");
    let mut fin_msg = Vec::new();
    fin_msg.push(0u8); // epoch = 0
    fin_msg.push(1u8); // view = 1
    fin_msg.push(0u8); // parent_view = 0
    fin_msg.extend_from_slice(&pblock_digest);
    let fin_payload = qtn_core::committee::qtn_mldsa65_namespaced_payload(&fin_ns, &fin_msg);
    // Sign by 3 of 4 validators (`quorum = 3 >= 2f+1`).
    let mut sigs_json = Vec::new();
    for (idx, (_, sk)) in vals.iter().take(3).enumerate() {
        let sig = sk
            .try_sign(&fin_payload, qtn_core::committee::QTN_COMMONWARE_MLDSA65_CTX)
            .unwrap();
        sigs_json.push(json!({
            "signerIndex": idx,
            "signatureHex": hex::encode(sig),
        }));
    }
    let validator_pks_hex: Vec<String> = sorted_pks.iter().map(hex::encode).collect();

    let simplex_beacon_bundle = json!({
        "proofFormat": "simplex-mldsa65-v1",
        "beaconKind": "latest",
        "chainId": chain.chain_id,
        "height": 1,
        "timestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0x77u8; 32]),
        "strongBeaconRound": 2,
        "simplexBlockCborHex": hex::encode(&pblock_cbor),
        "simplexNamespaceHex": hex::encode(base_ns),
        "certificateSignatures": sigs_json,
        "validatorPublicKeysHex": validator_pks_hex,
        "validatorSetDigestHex": hex::encode(val_set_digest),
    });
    let sv_beacon = verify_randomness_beacon_proof_json(
        &simplex_beacon_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .unwrap();
    assert!(sv_beacon.consensus_pk_pinned);
    assert!(sv_beacon.strong_beacon_verified);
    assert_eq!(sv_beacon.latest_strong_beacon, [0x77; 32]);
    assert_eq!(sv_beacon.strong_beacon_round, 2);
    let mut spoofed_chain_bundle = simplex_beacon_bundle.clone();
    spoofed_chain_bundle["chainId"] = json!("spoofed-chain-id");
    assert!(verify_randomness_beacon_proof_json(
        &spoofed_chain_bundle,
        Some(&val_set_digest),
        Some(("multi-host-raffle", b"r1")),
    )
    .is_err());

    let simplex_tsa_bundle = json!({
        "proofFormat": "simplex-mldsa65-v1",
        "chainId": chain.chain_id,
        "digestHex": hex::encode(anchor_digest),
        "submitter": alice.to_string(),
        "anchoredHeight": 1,
        "anchoredTimestampUnixMs": blk1.timestamp_unix_ms,
        "fastBeaconHex": hex::encode(blk1.block_entropy),
        "latestStrongBeaconHex": hex::encode([0x77u8; 32]),
        "simplexBlockCborHex": hex::encode(&pblock_cbor),
        "simplexNamespaceHex": hex::encode(base_ns),
        "certificateSignatures": sigs_json,
        "validatorPublicKeysHex": validator_pks_hex,
        "validatorSetDigestHex": hex::encode(val_set_digest),
    });
    let sv_tsa = verify_timestamp_token_json(
        &simplex_tsa_bundle,
        Some(&anchor_digest),
        Some(&val_set_digest),
    )
    .unwrap();
    assert!(sv_tsa.consensus_pk_pinned);
    assert_eq!(sv_tsa.anchored_height, 1);
    assert_eq!(sv_tsa.submitter, alice);
}

#[test]
fn test_frontier_only_mtc_ledger_undo_and_expired_strong_beacon_retirement() {
    use qtn_core::mtc_plants::{
        encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus, CtCertRecord, MtcCaTrack,
        MtcLogEntry, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
    };

    let (mut full_chain, mut rng) = build_headless_test_chain(0x862D_BE21);
    let (mut frontier_chain, _) = build_headless_test_chain(0x862D_BE21);
    let genesis_ms = 1_780_000_000_000u64;
    full_chain.genesis_unix_ms = genesis_ms;
    full_chain.last_block_timestamp_ms = genesis_ms;
    frontier_chain.genesis_unix_ms = genesis_ms;
    frontier_chain.last_block_timestamp_ms = genesis_ms;

    let (alice_pk, _alice_sk) = ml_dsa_65::KG::keygen_from_seed(&rng.random());
    let alice = derive_account_id(
        CosePasskeyAlg::MlDsa65PostQuantum,
        &alice_pk.into_bytes(),
        0,
    );

    frontier_chain.cert_registry.mtc_logs = frontier_chain
        .cert_registry
        .mtc_logs
        .to_frontier_only_clone();
    assert!(frontier_chain.cert_registry.mtc_logs.is_frontier_only());

    // Build 2 Track A MTC entries and apply across 2 consecutive Simplex blocks (`prev_size == 1`
    // on block #2 exercises `LedgerUndo::capture` on a non-empty `frontier_only` MTC log, plus an
    // explicit failed block rollback at `prev_size == 1` to exercise `LedgerUndo::restore`!).
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    for idx in 0..2u64 {
        let h = idx + 1;
        let nb = 1_780_000_000u64;
        let na = nb + 2_000 - 1; // lifetime_secs = 2_000 -> expected_expires = h + 1_000
        let spki_hash = [0x40 + idx as u8; 32];
        let cn = format!("undo-{idx}.example.com");
        let tbs_entry = (TbsCertLogEntryParams {
            issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
            track: track_a,
            not_before_unix: nb,
            not_after_unix: na,
            common_name: cn.clone(),
            dns_sans: vec![cn.clone()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256: spki_hash,
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();
        let entry_tls = MtcLogEntry::new_tbs_cert(tbs_entry).encode().unwrap();
        let serial_be = encode_mtc_serial(1, idx).unwrap().to_be_bytes();
        let smt_key = leaf_or_mtc_cert_smt_key(&full_chain.ica_ski, QTN_DEFAULT_PEN, &serial_be);
        let op = SystemOp::AppendMtcLogEntry {
            track: track_a,
            expected_log_number: 1,
            expected_index: idx,
            entry_tls: ByteBuf::from(entry_tls),
            record_key: ByteArray::new(smt_key),
            height: h,
            record: CtCertRecord {
                serial_bytes: ByteBuf::from(serial_be.to_vec()),
                subject_dn: format!("CN={cn}"),
                spki_sha256: ByteArray::new(spki_hash),
                logged_at_height: h,
                updated_at_height: h,
                expires_at_height: h + 1_000,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: na,
            },
            owner: alice,
        };
        let ts = genesis_ms + h * 2_000;
        if idx == 1 {
            // Exercise `LedgerUndo::restore` when `frontier_only` Track A already has `prev_size == 1`:
            let bad_follow_op = SystemOp::RevokeCertRecord {
                record_key: ByteArray::new([0xFF; 32]),
                height: h,
                reason_code: 1,
                revocation_utc: "20260601000000Z".into(),
            };
            assert!(frontier_chain
                .prepare_simplex_block(
                    AccountId::GATEWAY_PROPOSER,
                    h,
                    ts,
                    h,
                    [0x99; 32],
                    vec![op.clone(), bad_follow_op],
                    vec![],
                )
                .is_err());
            assert_eq!(
                frontier_chain.cert_registry.mtc_logs.current_log(track_a).tree_size(),
                1
            );
        }
        let prep_full = full_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op.clone()],
                vec![],
            )
            .unwrap();
        let (blk_full, _) = full_chain
            .finalize_prepared_simplex_block(prep_full, None)
            .unwrap();

        let prep_fo = frontier_chain
            .prepare_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                h,
                [0x20 + idx as u8; 32],
                vec![op],
                vec![],
            )
            .unwrap();
        let (blk_fo, _) = frontier_chain
            .finalize_prepared_simplex_block(prep_fo, None)
            .unwrap();
        assert_eq!(blk_fo.ct_mmb_root, blk_full.ct_mmb_root);
        assert_eq!(blk_fo.block_state_root, blk_full.block_state_root);
    }

    // Verify `StrongBeacon` syscall expiry retires `round = 1` as `weak = true`, purges
    // `beacon_buffer`, leaves `latest_strong_beacon` unchanged, and advances to `round = 2`!
    let (mut bchain, mut brng) = build_headless_test_chain(0x862D_BE22);
    bchain.genesis_unix_ms = genesis_ms;
    bchain.last_block_timestamp_ms = genesis_ms;
    bchain.beacon_window_slots = 2;
    let mpk_cbor = cbor2::to_canonical_vec(&bchain.vetkd_mpk).unwrap();
    let mut members = BTreeMap::new();
    let mut share_coms = BTreeMap::new();
    for i in 1..=13u32 {
        let (s_acct, s_pk, _) =
            register_pq_account(&mut bchain, &mut brng, &format!("bl2-{i}"), 5_000 * MICRO_QTN, 0);
        bchain.accounts.get_mut(&s_acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([i as u8; 32], [i as u8; 32]).0;
        bchain.l2_signers.insert(
            s_acct,
            L2SignerRegistration {
                account: s_acct,
                auth_pk: ByteArray::new(s_pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("127.0.0.1:{}", 31000 + i),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(i, s_acct);
        share_coms.insert(i, ByteArray::new([i as u8; 32]));
    }
    bchain
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: ThresholdKeySlot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: mpk_cbor.into(),
            members,
            share_commitments: share_coms,
            pending_reshare: None,
            transport_keys: BTreeMap::new(),
            pair_versions: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
            active_signing_disputes: BTreeMap::new(),
        })
        .unwrap();
    let (val, _, vsk) =
        register_pq_account(&mut bchain, &mut brng, "val-1", 20 * MICRO_QTN, 50 * MICRO_QTN);
    bchain.beacon_l1_validators = vec![val].into_iter().collect();
    let round1_scope = VetKdIdentityScope::BeaconRound { round: 1 }
        .canonical_scope_for_chain(&bchain.chain_id);
    let ct1 = pq_vetkd_encrypt(
        &bchain.vetkd_mpk,
        &round1_scope,
        DEFAULT_STRONG_BEACON_IDENTITY,
        &[0x55u8; 32],
        &mut brng,
    );
    let burn_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        1,
        SystemPrimitivePayload::BurnQtnForGas {
            recipient: val,
            gas_amount: 60,
            max_burn_uqtn: 5 * MICRO_QTN,
        },
        Some(&vsk),
        None,
    );
    let seed_tx = qtn_core::chain_kernel::sign_passkey_tx_for_chain(
        &bchain.chain_id,
        val,
        "val-1",
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: ct1,
        },
        Some(&vsk),
        None,
    );
    // Block #1 at +2s seals pending genesis accounts + commits seed for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            genesis_ms + 2_000,
            1,
            [1; 32],
            vec![],
            vec![burn_tx, seed_tx],
        )
        .unwrap();
    assert_eq!(bchain.beacon_buffer.len(), 1);
    let orig_strong = bchain.latest_strong_beacon;
    // Block #2 at +6s (`effective_slot = 3 >= 2`) enqueues StrongBeacon syscall for round 1:
    let _ = bchain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            2,
            genesis_ms + 6_000,
            2,
            [2; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(bchain.pending_syscalls.len(), 1);
    let round1_call_id = bchain.pending_syscalls[0].call_id();
    let exp_h = bchain.pending_syscalls[0]
        .execution()
        .unwrap()
        .context
        .expires_at_height;
    // Advance strictly past `exp_h` (`exp_h + 1`) without delivering threshold receipt -> round 1 expires cleanly!
    for h in 3..=(exp_h + 1) {
        let _ = bchain
            .execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                genesis_ms + (h + 4) * 2_000,
                h,
                [3; 32],
                vec![],
                vec![],
            )
            .unwrap();
    }
    assert!(
        bchain.pending_syscalls.iter().all(|c| c.call_id() != round1_call_id),
        "expired round 1 StrongBeacon syscall must be retired"
    );
    assert!(
        bchain.beacon_buffer.is_empty(),
        "expired StrongBeacon round must purge NS_BEACON_BUF"
    );
    assert_eq!(bchain.latest_strong_beacon_round, 1);
    assert_eq!(bchain.latest_strong_beacon, orig_strong);
    let Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon }) =
        bchain.beacon_entries.get(&beacon_round_state_key(1))
    else {
        panic!("expected retired weak StrongBeaconRecord for round 1");
    };
    assert!(strong_beacon.weak);
    assert_eq!(strong_beacon.contributor_count, 0);
}

#[test]
fn gateway_burn_tracks_wall_slots_across_bursts_and_idle_days() {
    use qtn_core::chain_kernel::{EPOCH_BLOCKS, GAS_RATE_WINDOW_BLOCKS};
    let (mut chain, mut rng) = build_headless_test_chain(0xDEC7);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "burn", 50 * MICRO_QTN, 10 * MICRO_QTN);
    chain.genesis_unix_ms = 1_750_000_000_000;
    let burn = SystemOp::MintGasByBurn {
        payer,
        recipient: payer,
        gas_amount: 2,
        max_burn_uqtn: MICRO_QTN,
    };
    chain.height = EPOCH_BLOCKS;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 250;
    chain.apply_system_op(burn.clone()).unwrap();
    assert_eq!(
        (chain.gas_rate.window_index, chain.emission_ema.ema_epoch),
        (0, 0)
    );
    chain.height += 1;
    chain.last_block_timestamp_ms = chain.genesis_unix_ms + 2 * EPOCH_BLOCKS * 2_000;
    chain.apply_system_op(burn).unwrap();
    assert_eq!(
        chain.gas_rate.window_index,
        2 * EPOCH_BLOCKS / GAS_RATE_WINDOW_BLOCKS
    );
    assert_eq!(chain.gas_rate.window_open_height, chain.height);
    assert_eq!(chain.gas_rate.window_gas_minted, 2);
    assert_eq!(chain.emission_ema.ema_epoch, 2);
}

#[test]
fn public_transport_cold_and_cached_derivation() {
    use std::time::Instant;
    let scope = "chain:bench|beacon-round:7";
    let derive = || derive_public_transport_keypair("bench", scope, "seed");
    let start = Instant::now();
    let (pk, sk) = derive();
    let cold = start.elapsed();
    let start = Instant::now();
    for _ in 0..10_000 {
        std::hint::black_box(derive());
    }
    let hit = start.elapsed() / 10_000;
    eprintln!("public transport cold {cold:?}, average cache hit {hit:?}");
    // Relative to the cold RLWE keygen, so scheduler noise on shared CI hosts cannot flip it.
    assert!(hit * 100 < cold, "cache hit {hit:?} vs cold {cold:?}");
    let (again, _) = derive();
    assert!(Arc::ptr_eq(&pk.b_tpk_packed, &again.b_tpk_packed));
    qtn_core::pq_vetkd::verify_transport_keypair(&pk, &sk).unwrap();
}

#[test]
fn pruned_beacon_seeds_replay_and_stalled_window_releases_bonds() {
    use qtn_core::block::{StoredCanonicalBlock, SysOpWitnessEntry};
    let (mut chain, mut rng) = build_headless_test_chain(0xBEC0);
    let genesis = 1_750_000_000_000;
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    chain.beacon_window_slots = 2;
    let (val, _, sk) =
        register_pq_account(&mut chain, &mut rng, "val", 50 * MICRO_QTN, 10 * MICRO_QTN);
    let (leader, _, _) = register_pq_account(&mut chain, &mut rng, "leader", 50 * MICRO_QTN, 0);
    chain.set_beacon_l1_validators([
        val,
        leader,
        AccountId::from_u128(1 << 64),
        AccountId::from_u128(2 << 64),
    ]);
    chain.pending_system_ops.clear();
    let snapshot = chain.export_ledger_snapshot();
    let scope =
        VetKdIdentityScope::BeaconRound { round: 1 }.canonical_scope_for_chain(&chain.chain_id);
    let mut seed = |byte| {
        pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &scope,
            DEFAULT_STRONG_BEACON_IDENTITY,
            &[byte; 32],
            &mut rng,
        )
    };
    let op = SystemOp::SubmitBeaconSeed {
        round: 1,
        account: leader,
        ciphertext: seed(9),
    };
    let sign = |nonce, payload| sign_passkey_tx(val, "val", nonce, payload, Some(&sk), None);
    let fallback = sign(
        2,
        SystemPrimitivePayload::SubmitBeaconSeed {
            beacon_round: 1,
            ciphertext: seed(8),
        },
    );
    let (canon, mut w) = fallback.split_witness();
    assert_eq!(canon.tx_id(), fallback.signing_digest());
    assert_eq!(canon.reattach_witness(&w).unwrap(), fallback);
    w.beacon_seed.as_mut().unwrap().encrypted_payload[0] ^= 1;
    assert!(canon.reattach_witness(&w).is_err());
    let (sys, mut sw) = op.split_witness();
    assert_eq!(sys.reattach_witness(&sw).unwrap(), op);
    let SysOpWitnessEntry::BeaconSeed { ciphertext } = &mut sw else {
        panic!()
    };
    ciphertext.kem_packed[0] ^= 1;
    assert!(sys.reattach_witness(&sw).is_err());
    assert!(chain
        .apply_system_op(sys.into_witness_free_sysop().unwrap())
        .is_err());
    let txs = vec![
        sign(
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: val,
                gas_amount: 60,
                max_burn_uqtn: 5 * MICRO_QTN,
            },
        ),
        fallback,
        sign(
            3,
            SystemPrimitivePayload::InitiateUnbond {
                amount_uqtn: MICRO_QTN,
            },
        ),
    ];
    let first = chain
        .execute_simplex_block(leader, 1, genesis + 2_000, 1, [1; 32], vec![op], txs)
        .unwrap();
    assert_eq!(first.gas_consumed, 52);
    assert_eq!(chain.beacon_buffer.len(), 2);
    let first_header = first.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let cold = StoredCanonicalBlock::from_finalized(first_header, &first, "cold");
    assert!(cbor2::serialized_size(&cold).unwrap() < 4096);
    let mut replay = build_headless_test_chain(0xBEC0).0;
    replay.restore_ledger_snapshot(snapshot).unwrap();
    replay.replay_canonical_block(&cold, None).unwrap();
    assert_eq!(replay.v8_state_root(), chain.v8_state_root());
    assert!(replay
        .beacon_buffer
        .values()
        .all(|r| r.ciphertext.is_none()));
    let bond = chain.accounts[&val].locked_bond_uqtn;
    let ts = genesis + UNBOND_COOLDOWN_MS + 4_000;
    let claim = sign(4, SystemPrimitivePayload::ClaimUnbonded);
    assert!(chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![claim.clone()])
        .unwrap_err()
        .contains("BEACON_SEED_UNSETTLED_BOND_LOCKED"));
    let retired = chain
        .execute_simplex_block(leader, 2, ts, 2, [2; 32], vec![], vec![])
        .unwrap();
    assert!(chain.beacon_buffer.is_empty());
    assert_eq!(chain.accounts[&val].locked_bond_uqtn, bond);
    let BeaconNamespaceEntry::StrongBeacon {
        strong_beacon: result,
    } = &chain.beacon_entries[&beacon_round_state_key(1)]
    else {
        panic!()
    };
    assert!(result.weak && result.slashed_contributors.is_empty());
    assert_eq!(chain.latest_strong_beacon, [0; 32]);
    let header =
        retired.to_standalone_simplex_header(chain.latest_strong_beacon, 1, Some(result.clone()));
    replay
        .replay_canonical_block(
            &StoredCanonicalBlock::from_finalized(header, &retired, "cold"),
            None,
        )
        .unwrap();
    assert_eq!(chain.v8_state_root(), replay.v8_state_root());
    assert_eq!(chain.header_log_frontier.root_hash(), replay.header_log_frontier.root_hash());
    chain
        .execute_simplex_block(leader, 3, ts + 1, 3, [3; 32], vec![], vec![claim])
        .unwrap();
    assert_eq!(chain.accounts[&val].unbonding_uqtn, 0);
}

#[test]
fn dacme_large_roster_uses_one_signed_sampling_height_per_name() {
    use qtn_core::pki_chain::DAcmeReplicaAttestation;
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC0);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let mut keys = BTreeMap::new();
    for id in 1..=22 {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        chain.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    }
    let domain = "sample.example";
    let drawn = chain.dacme_subset_at(0, domain).unwrap();
    let outsider = *keys.keys().find(|id| !drawn.contains(id)).unwrap();
    let sign = |id, h| {
        DAcmeReplicaAttestation::sign_bound(
            id,
            domain.into(),
            true,
            true,
            [3; 32],
            who,
            h,
            20,
            4,
            &keys[&id],
        )
    };
    let mut quorum: Vec<_> = drawn
        .iter()
        .take(chain.dacme_quorum())
        .map(|&id| sign(id, 0))
        .collect();
    quorum.sort_by_key(|a| a.validator_id);
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            1,
            2_000,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    assert_eq!(drawn, chain.dacme_subset_at(0, domain).unwrap());
    let count = |atts: &[DAcmeReplicaAttestation]| {
        chain
            .dacme_attestors_for(domain, &[3; 32], who, 2, atts)
            .len()
    };
    assert_eq!(count(&quorum), chain.dacme_quorum());
    quorum.push(sign(outsider, 0));
    assert_eq!(count(&quorum), 0);
    quorum.pop();
    quorum[0] = sign(quorum[0].validator_id, 1);
    assert_eq!(count(&quorum), 0);
    assert!(chain.dacme_subset_at(2, domain).is_err());
}

#[test]
fn permanent_timelock_replays_from_canonical_gateway_block() {
    use qtn_core::block::{CanonicalSysOpEntry, StoredCanonicalBlock, SysOpWitnessEntry};
    use qtn_core::chain_kernel::GatewayOperation;
    let (mut chain, mut rng, shares) = headless_chain_with_shares(501);
    let (payer, _, _) =
        register_pq_account(&mut chain, &mut rng, "payer", 20 * MICRO_QTN, 5 * MICRO_QTN);
    chain.pending_system_ops.clear();
    let scope = VetKdIdentityScope::TimeLockUnixSec {
        unlock_unix_secs: 1,
    }
    .canonical_scope_for_chain(&chain.chain_id);
    let id = DEFAULT_PUBLIC_TIMELOCK_IDENTITY;
    let (pk, sk) = derive_public_transport_keypair(&chain.chain_id, &scope, id);
    let (parts, _) = derive_quorum_encrypted_vetkd_shares(
        &shares,
        &[1, 2],
        101,
        1,
        &scope,
        id,
        None,
        &pk,
        &mut rng,
    )
    .unwrap();
    let agg = aggregate_encrypted_vetkd_shares(&parts, 2).unwrap();
    let packed = client_recover_and_verify_identity_key(&chain.vetkd_mpk, &sk, &scope, id, &agg)
        .unwrap()
        .to_compact_cbor_bytes()
        .unwrap();
    let parent = chain.export_ledger_snapshot();
    let (block, _) = chain
        .settle_gateway_operation(
            AccountId::GATEWAY_PROPOSER,
            GatewayOperation {
                payer_account: payer,
                sponsor: Some((payer, "test".into())),
                gas_cost: 50,
                note: "archive".into(),
                ops: vec![SystemOp::ArchivePublicTimelockKey {
                    unlock_unix_secs: 1,
                    height: 1,
                    timestamp_unix_ms: 1_000,
                    packed_sk_cbor: packed.clone().into(),
                }],
                at_height: Some(1),
            },
        )
        .unwrap();
    let (entry, witness) = block.system_ops[0].split_witness();
    assert!(matches!(entry, CanonicalSysOpEntry::Standard { .. }));
    assert_eq!(witness, SysOpWitnessEntry::None);
    assert_eq!(
        entry.into_witness_free_sysop().unwrap(),
        block.system_ops[0]
    );
    let header = block.to_standalone_simplex_header(chain.latest_strong_beacon, 0, None);
    let stored = StoredCanonicalBlock::from_finalized(header, &block, "archive");
    let bytes = cbor2::to_canonical_vec(&stored).unwrap();
    assert!(
        bytes.len() < packed.len() + 4096,
        "key must be stored only once"
    );
    let stored: StoredCanonicalBlock = cbor2::from_slice(&bytes).unwrap();
    let expected_log = chain.header_log_frontier.root_hash();
    let expected_balance = chain.accounts[&payer].liquid_uqtn;
    chain.restore_ledger_snapshot(parent).unwrap();
    let mut tampered = stored.clone();
    tampered.gateway_fee.as_mut().unwrap().gas_cost = 0;
    assert!(chain.replay_canonical_block(&tampered, None).is_err());
    let (replayed, delta) = chain.replay_canonical_block(&stored, None).unwrap();
    assert_eq!(replayed.gateway_fee, block.gateway_fee);
    assert_eq!(chain.v8_state_root(), block.state_root);
    assert_eq!(chain.header_log_frontier.root_hash(), expected_log);
    assert_eq!(chain.accounts[&payer].liquid_uqtn, expected_balance);
    assert_eq!(
        delta.accounts[&payer].as_ref().unwrap().liquid_uqtn,
        expected_balance
    );
    let key = timelock_utc_state_key(1);
    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        &delta.beacon_entries[&key]
    else {
        panic!("missing public key delta")
    };
    assert_eq!(timelock_key.packed_sk_cbor.as_slice(), packed);
}

#[test]
fn dacme_checkpoints_cover_ttl_expansion_restore_and_expiry() {
    use qtn_core::chain_kernel::GatewayOperation;
    use qtn_core::pki_chain::{DAcmeReplicaAttestation, DACME_ATTESTATION_MAX_TTL_BLOCKS as TTL};
    use qtn_core::state_delta::{dacme_anchor_state_key, DACME_CHECKPOINT_BLOCKS as STEP};
    let (mut chain, mut rng) = build_headless_test_chain(0xDAC1);
    let (who, _, _) = register_pq_account(&mut chain, &mut rng, "dacme", MICRO_QTN, 0);
    chain.pending_system_ops.clear();
    let genesis = qtn_core::clock::unix_now_ms() - (TTL + 512) * 2_000;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: genesis,
    };
    chain.genesis_unix_ms = genesis;
    chain.last_block_timestamp_ms = genesis;
    let advance = |chain: &mut QuantumTrustChain, h| {
        chain
            .settle_gateway_operation(
                AccountId::GATEWAY_PROPOSER,
                GatewayOperation {
                    payer_account: who,
                    at_height: Some(h),
                    ..Default::default()
                },
            )
            .unwrap();
    };
    let mut keys = BTreeMap::new();
    let mut add = |c: &mut QuantumTrustChain, id| {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        c.dacme_attestor_pks.insert(id, pk.into_bytes());
        keys.insert(id, sk);
    };
    for id in 1..=13 {
        add(&mut chain, id);
    }
    let name = "ttl.example";
    advance(&mut chain, 1);
    let first = chain.dacme_subset_at(1, name).unwrap();
    assert_eq!(first.len(), 13);
    add(&mut chain, 14);
    assert_eq!(chain.dacme_quorum(), 10);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap().len(), 14);
    advance(&mut chain, STEP - 1);
    add(&mut chain, 15);
    add(&mut chain, 16);
    assert_eq!(chain.dacme_subset_at(1, name).unwrap(), first);
    let ts = chain.last_block_timestamp_ms + 1;
    let staged = chain
        .prepare_simplex_block_speculative(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
            false,
        )
        .unwrap();
    let k = dacme_anchor_state_key(STEP);
    assert!(staged.state_delta().beacon_entries[&k].is_some());
    assert!(!chain.beacon_entries.contains_key(&k));
    chain
        .execute_simplex_block(
            AccountId::GATEWAY_PROPOSER,
            STEP,
            ts,
            1,
            [0; 32],
            vec![],
            vec![],
        )
        .unwrap();
    let drawn = chain.dacme_subset_at(STEP, name).unwrap();
    assert_eq!(drawn.len(), 15);
    let sign = |ids: &[u32], h| {
        ids.iter()
            .map(|&id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    name.into(),
                    true,
                    true,
                    [3; 32],
                    who,
                    h,
                    h + TTL,
                    3,
                    &keys[&id],
                )
            })
            .collect::<Vec<_>>()
    };
    let prior = sign(&first, 1);
    let atts = sign(&drawn, STEP);
    advance(&mut chain, 10 * STEP);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, chain.height + 1, &prior)
            .len(),
        13
    );
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let snapshot = chain.export_ledger_snapshot();
    chain.restore_ledger_snapshot(snapshot).unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    let entries = chain
        .export_full_state_delta()
        .to_kv_writes()
        .unwrap()
        .into_iter()
        .filter_map(|(k, val)| Some((k, val?)));
    let static_anchor = chain.export_genesis_static_anchor();
    chain
        .restore_from_state_entries(&static_anchor, chain.last_block_header_hash, entries)
        .unwrap();
    assert_eq!(chain.dacme_subset_at(STEP, name).unwrap(), drawn);
    assert!(
        chain
            .export_global_economics_state()
            .to_canonical_bytes()
            .unwrap()
            .len()
            < 512
    );
    advance(&mut chain, STEP + TTL - 1);
    assert_eq!(
        chain
            .dacme_attestors_for(name, &[3; 32], who, STEP + TTL, &atts)
            .len(),
        15
    );
    assert!(chain
        .dacme_attestors_for(name, &[3; 32], who, STEP + TTL + 1, &atts)
        .is_empty());
    advance(&mut chain, 2 * STEP + TTL);
    assert!(!chain.beacon_entries.contains_key(&k));
    assert!(chain.dacme_subset_at(STEP, name).is_err());
}
#[test]
fn vetkd_directory_requires_a_pinned_finalized_key_and_fresh_height() {
    use qtn_core::acme_server::{KeyedVetKdDeriveHttpRequest, VetKdDeriveHttpRequest};
    use qtn_core::light_client::verify_vetkd_legacy_key_json;
    use qtn_core::pq_vetkd::TransportKeyRef;
    let (mut chain, _) = build_headless_test_chain(5314);
    chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    let mut bundle = build_standalone_proof_bundle(&chain, &global_state_key());
    let key = chain.vetkd_mpk.master_key_id().unwrap();
    let pin = chain.fast_consensus.pk.digest();
    bundle["legacyMasterKeyId"] = json!(hex::encode(key));
    bundle["mpkCborHex"] = json!(hex::encode(
        cbor2::to_canonical_vec(&chain.vetkd_mpk).unwrap()
    ));
    let check = |body: &Value, height, digest| {
        verify_vetkd_legacy_key_json(body, &chain.chain_id, height, &digest, &key)
    };
    assert_eq!(
        check(&bundle, chain.height, pin).unwrap().1.master_key_id(),
        key
    );
    assert!(check(&bundle, chain.height + 1, pin).is_err());
    assert!(check(&bundle, chain.height, [0; 32]).is_err());
    bundle["legacyMasterKeyId"] = json!(hex::encode([1; 32]));
    assert!(check(&bundle, chain.height, pin).is_err());
    let request = KeyedVetKdDeriveHttpRequest {
        master_key_id: hex::encode(key),
        scope: VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: 600,
        },
        identity_suffix: String::new(),
        transport: TransportKeyRef::PublicDeterministic,
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    assert!(bytes.len() < 300);
    let decoded: KeyedVetKdDeriveHttpRequest = serde_json::from_slice(&bytes).unwrap();
    assert!(decoded.clone().resolve(&chain.chain_id, &[2; 32]).is_err());
    let legacy = decoded.resolve(&chain.chain_id, &key).unwrap();
    assert_eq!(
        legacy.transport_public_key,
        derive_public_transport_keypair(
            &chain.chain_id,
            &request.scope.canonical_scope_for_chain(&chain.chain_id),
            "public"
        )
        .0
    );
    let mut mixed = serde_json::to_value(legacy).unwrap();
    mixed["master_key_id"] = json!(hex::encode(key));
    assert!(serde_json::from_value::<VetKdDeriveHttpRequest>(mixed.clone()).is_err());
    assert!(serde_json::from_value::<KeyedVetKdDeriveHttpRequest>(mixed).is_err());
    let mut private = request;
    private.scope = VetKdIdentityScope::AccountPrivate {
        owner: AccountId::from_bytes([4; 16]),
    };
    private.identity_suffix = "private".to_string();
    assert!(private.resolve(&chain.chain_id, &key).is_err());
}
