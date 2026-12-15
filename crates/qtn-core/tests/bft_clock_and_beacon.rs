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
use qtn_core::chain_kernel::{
    compute_randao_commit, derive_account_id, derive_onchain_randomness, derive_randao_step,
    derive_validator_randao_master_seed, select_dacme_attestor_subset, sign_passkey_tx,
    CosePasskeyAlg, PasskeyCredential, QuantumTrustChain, SystemPrimitivePayload, MICRO_QTN,
    UNBOND_COOLDOWN_MS,
};
use qtn_core::clock::ChainClock;
use qtn_core::committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot};
use qtn_core::dkg::run_distributed_keygen;
use qtn_core::fast_plane::FastConsensusPlane;
use qtn_core::light_client::{
    verify_randomness_beacon_proof_json, verify_timestamp_token_json,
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
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
    let (ica_tr, _) = run_distributed_keygen("qtn-test-ica", 2, 3, &mut rng);
    let prf = setup_pairwise_prf_network(3, &mut rng);
    let (vetkd_mpk, _) = run_pq_vetkd_dkg(2, 3, &prf, &mut rng);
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
    (chain, rng)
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

    // 2. Submit 2 honest validator encrypted seeds + 1 garbage ciphertext for StrongBeacon Round 1:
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

    while chain.height < 3 {
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
    }
    assert_eq!(chain.height, 3);
    assert_eq!(chain.beacon_buffer.len(), 3);
    assert_eq!(chain.pending_syscalls.len(), 1);

    let bad_bond_before = chain.accounts[&bad_val].locked_bond_uqtn;
    let blk4 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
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

    assert!(chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs + 100,
            height: 5,
            timestamp_unix_ms: unlock_secs * 1_000,
            packed_sk_cbor: tl_compact.clone().into(),
        })
        .unwrap_err()
        .contains("TIMELOCK_LOCKED"));

    chain
        .apply_system_op(SystemOp::ArchivePublicTimelockKey {
            unlock_unix_secs: unlock_secs,
            height: 5,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            packed_sk_cbor: tl_compact.into(),
        })
        .unwrap();
    let doc_digest = [0xD0; 32];
    chain
        .apply_system_op(SystemOp::AnchorTimestampDigest {
            digest: ByteArray::new(doc_digest),
            height: 5,
            timestamp_unix_ms: chain.last_block_timestamp_ms + 1_000,
            owner: val1,
        })
        .unwrap();
    let blk5 = chain
        .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
        .unwrap();
    assert_eq!(blk5.height, 5);

    let Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key }) =
        chain.beacon_entries.get(&timelock_utc_state_key(unlock_secs))
    else {
        panic!("missing archived PublicTimelockKeyRecord");
    };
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
    assert_eq!(v_tsa.anchored_height, 5);
}
