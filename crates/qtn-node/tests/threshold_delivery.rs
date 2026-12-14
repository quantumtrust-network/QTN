//! A valid vetKD order through the actual block executor. Only the committee
//! side has shares. The follower replays with the public genesis and block body.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use qtn_core::{
    chain_kernel::{
        compute_kernel_vetkd_scope, derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg,
        PasskeyCredential, SystemPrimitivePayload as Tx, ThresholdSyscallReceipt as Receipt,
        MIN_L2_SIGNER_BOND_UQTN,
    },
    committee::{
        compute_vetkd_share_commitment, CommitteeEpochState, L2SignerRegistration,
        ThresholdKeySlot as Slot,
    },
    p2p_node::sign_threshold_vote,
    pq_vetkd::{
        client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
        protocol::Session, run_pq_vetkd_dkg,
    },
    shamir::setup_pairwise_prf_network,
    system_ops::SystemOp,
    threshold::{Accounting, Action, Command, Id, Roster, VetKdAggregatedReceipt, Votes},
};
use qtn_node::consensus_node::QtnGenesisTemplate;
use qtn_zk::{threshold::hash, vetkd_air::pair};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

#[test]
fn authorized_derivation_is_delivered_once_and_replays_without_l2() {
    let mut rng = ChaCha20Rng::seed_from_u64(777);
    let chain_id = "qtn-derivation-roundtrip";
    let ts = 1_780_000_000_000;
    let mut genesis = QtnGenesisTemplate::deterministic(chain_id, 31, ts, BTreeMap::new());
    let books = setup_pairwise_prf_network(13, &mut rng);
    let (master, replicas) = run_pq_vetkd_dkg(9, 13, &books, &mut rng);
    let master_id = Id::new(master.master_key_id().unwrap());
    let mut leader = genesis
        .instantiate_chain(&genesis.genesis_snapshot)
        .unwrap();
    genesis.vetkd_mpk = Arc::new(master.clone());
    leader.vetkd_mpk = master.clone();
    leader.threshold_accounting = Accounting::genesis(*master_id);
    let mut auth = BTreeMap::new();
    let mut secrets = BTreeMap::new();
    let mut members = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut versions = BTreeMap::new();
    let mut pairs = BTreeMap::new();
    for id in 1u32..=13 {
        let seed = id as u8;
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let pk = pk.into_bytes();
        let alg = CosePasskeyAlg::MlDsa65PostQuantum;
        let acct = derive_account_id(alg, &pk, 0);
        leader
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: MIN_L2_SIGNER_BOND_UQTN,
                add_liquid_uqtn: 5_000_000,
                credential: PasskeyCredential {
                    cred_id: "pass".into(),
                    alg,
                    public_key_bytes: pk.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        leader.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
        let ek = qtn_zk::kem_delivery::ml_kem_768_keygen_from_seed([seed; 32], [seed; 32]).0;
        leader.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(pk),
                kem_ek: ByteBuf::from(ek.to_vec()),
                endpoint_hint: format!("node-{id}"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        members.insert(id, acct);
        auth.insert(id, pk);
        secrets.insert(id, Zeroizing::new(sk.into_bytes()));
        let rep = &replicas[&id];
        roots.insert(
            id,
            Id::new(compute_vetkd_share_commitment(1, id, rep).unwrap()),
        );
        for j in 1..id {
            versions.insert((j, id), 1);
            let ctx = hash(
                "PairRoot",
                &(21u8, chain_id, 3u8, master_id, 1u64, j, id, 1u64),
            )
            .unwrap();
            pairs.insert(
                (j, id),
                Id::new(pair::derive(&ctx, books[&id].peer_seed(j).unwrap())),
            );
        }
    }
    let caller = members[&1];
    leader
        .bootstrap_committee_epoch(CommitteeEpochState {
            key_slot: Slot::VetKd,
            epoch: 1,
            threshold: 9,
            public_key_bytes: cbor2::to_canonical_vec(&master).unwrap().into(),
            members,
            share_commitments: roots.clone(),
            pending_reshare: None,
            pair_versions: versions.clone(),
            pairwise_seed_commitments: pairs.clone(),
            active_signing_disputes: BTreeMap::new(),
            transport_keys: BTreeMap::new(),
        })
        .unwrap();
    genesis.set_genesis_state_from_chain(&mut leader);
    let mut follower = genesis
        .instantiate_chain(&genesis.genesis_snapshot)
        .unwrap();
    let scope = compute_kernel_vetkd_scope("dmsg-vault");
    let identity = format!("{caller}:receipt");
    let ct = pq_vetkd_encrypt(&master, &scope, &identity, b"verified", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let key = ml_dsa_65::PrivateKey::try_from_bytes(*secrets[&1]).unwrap();
    let sign = |nonce, payload| {
        sign_passkey_tx_for_chain(chain_id, caller, "pass", nonce, payload, Some(&key), None)
    };
    let txs = vec![
        sign(
            1,
            Tx::BurnQtnForGas {
                recipient: caller,
                gas_amount: 100,
                max_burn_uqtn: 5_000_000,
            },
        ),
        sign(
            2,
            Tx::CallAppVaultDerive {
                identity_suffix: "receipt".into(),
                ciphertext: ct.clone(),
                tpk: tpk.clone(),
            },
        ),
    ];
    let order = leader
        .execute_simplex_block(caller, 1, ts + 2000, 1, [8; 32], vec![], txs)
        .unwrap();
    follower.replay_simplex_block(&order).unwrap();
    let ids = vec![1, 2, 4, 6, 8, 9, 10, 11, 13];
    let roster = Roster {
        state: &leader.committee_epochs[&Slot::VetKd],
        registrations: &leader.l2_signers,
    };
    let entry = leader.pending_syscalls[0].execution().unwrap();
    let authorization = entry
        .authorization(&roster, &(&ids, roster.pair_root().unwrap()))
        .unwrap();
    let votes = |purpose: &str, digest: &[u8; 32]| -> Votes {
        (1..=9)
            .map(|id| {
                (
                    id,
                    sign_threshold_vote(id, purpose, digest, &secrets[&id]).unwrap(),
                )
            })
            .collect()
    };
    let command = |action| {
        vec![SystemOp::Threshold {
            command: Command { call_id: 1, action },
        }]
    };
    let reserve = command(Action::AuthorizeVetKdAttempt {
        signers: ids.clone(),
        votes: votes("AuthorizeVetKdAttempt", &authorization.authorization_id),
    });
    let decision = leader
        .execute_simplex_block(caller, 2, ts + 4000, 2, [9; 32], reserve, vec![])
        .unwrap();
    follower.replay_simplex_block(&decision).unwrap();
    assert_eq!(follower.threshold_accounting.master.used, 1);
    let snapshot = leader.export_ledger_snapshot();
    let mut expiring = genesis.instantiate_chain(&snapshot).unwrap();
    let before = expiring.accounts[&caller].total_gas();
    let mut replay = genesis.instantiate_chain(&snapshot).unwrap();
    for height in 3..151 {
        let b = expiring
            .execute_simplex_block(
                caller,
                height,
                ts + height * 2000,
                height,
                [10; 32],
                vec![],
                vec![],
            )
            .unwrap();
        assert_eq!(b.gas_refunded, 0);
        replay.replay_simplex_block(&b).unwrap();
    }
    let expired = expiring
        .execute_simplex_block(caller, 151, ts + 302000, 151, [10; 32], vec![], vec![])
        .unwrap();
    assert_eq!(expired.gas_refunded, 40);
    assert_eq!(expiring.accounts[&caller].total_gas(), before + 40);
    assert_eq!(expiring.threshold_accounting.master.used, 1);
    replay.replay_simplex_block(&expired).unwrap();
    assert_eq!(replay.v8_state_root(), expiring.v8_state_root());
    let entry = leader.pending_syscalls[0].execution().unwrap();
    let d = entry.derivation.as_ref().unwrap();
    let session = Session {
        chain: chain_id,
        epoch: 1,
        sid: d.session_id,
        use_index: d.use_index,
        slot_id: d.slot_id,
        decision: hash("VetKdDecision", d).unwrap(),
        request: *entry.context.request_digest,
        signers: &d.signers,
        master: &master,
        scope: &scope,
        identity: &identity,
        ct: Some(&ct),
        tpk: &tpk,
        versions: &versions,
    };
    let (delta_z_packed, _) = qtn_core::pq_vetkd::run_quorum_distributed_sample_g(
        &replicas,
        &ids,
        d.session_id,
        d.slot_id,
        &scope,
        &identity,
        &mut rng,
    )
    .unwrap();
    let mut contributions = Vec::new();
    for &id in &ids {
        session.check_local_roots(&replicas[&id], &pairs).unwrap();
        contributions.push(
            session
                .contribute(&replicas[&id], &delta_z_packed, &secrets[&id])
                .unwrap(),
        );
    }
    use qtn_core::{
        pq_vetkd::protocol::{Contribution, ShareInput},
        threshold_history::{EvidenceRecord, FraudEvidence},
    };
    let input = ShareInput::from_call(&leader.pending_syscalls[0], d).unwrap();
    let anchor = *leader
        .threshold_history
        .iter()
        .find(|(_, entry)| matches!(entry.body, EvidenceRecord::Derivation { .. }))
        .unwrap()
        .0;
    let judge = |input, contribution| {
        let wire = cbor2::to_canonical_vec(&FraudEvidence::InvalidVetKdShareProof {
            anchor,
            input,
            contribution,
        })
        .unwrap();
        FraudEvidence::verify(chain_id, 3, &leader.threshold_history, &wire)
    };
    let resign = |c: &mut Contribution| {
        let msg = c
            .claim()
            .unwrap()
            .message(session.decision, d.session_id, d.use_index)
            .unwrap();
        c.signature = sign_threshold_vote(c.node, "VetKdShare", &msg, &secrets[&c.node]).unwrap();
    };
    // Optimistic (`0`-STARK) shares are domain-separated under `"VetKdOptimisticShare"` and cannot
    // be falsely slashed by `InvalidVetKdShareProof`.
    assert!(judge(input.clone(), contributions[0].clone()).is_err());
    let mut bad = session
        .prove_dispute_contribution(
            &replicas[&ids[0]],
            &delta_z_packed,
            &secrets[&ids[0]],
            &mut rng,
        )
        .unwrap();
    assert!(judge(input.clone(), bad.clone()).is_err());
    bad.output.v_sum_packed.as_mut()[0] ^= 1;
    assert!(judge(input.clone(), bad.clone()).is_err());
    resign(&mut bad);
    let verdict = judge(input.clone(), bad.clone()).unwrap();
    assert_eq!(verdict.culprit, caller);
    assert_eq!(verdict.bps, 5000);
    let mut wrong_input = input.clone();
    wrong_input.identity.push('x');
    assert!(judge(wrong_input, bad.clone()).is_err());
    bad.proof = ByteBuf::from(vec![0; 64]);
    resign(&mut bad);
    assert_eq!(judge(input, bad).unwrap().id, verdict.id);
    let aggregate = session.aggregate(&contributions, &auth, &roots).unwrap();
    let contributions_root = Id::new(hash("VetKdContributions", &contributions).unwrap());
    let ack = hash(
        "VetKdAggregatedReceipt",
        &(d, contributions_root, &aggregate),
    )
    .unwrap();
    let receipt = VetKdAggregatedReceipt {
        contributions_root,
        aggregate,
        witnesses: votes("VetKdAggregatedReceipt", &ack),
    };
    let mut invalid = receipt.clone();
    invalid.witnesses.remove(&1);
    assert!(leader
        .execute_simplex_block(
            caller,
            3,
            ts + 6000,
            3,
            [10; 32],
            command(Action::DeliverVetKdReceipt {
                derivation: invalid
            }),
            vec![]
        )
        .is_err());
    let ops = command(Action::DeliverVetKdReceipt {
        derivation: receipt,
    });
    let result = leader
        .execute_simplex_block(caller, 3, ts + 6000, 3, [10; 32], ops.clone(), vec![])
        .unwrap();
    follower.replay_simplex_block(&result).unwrap();
    assert!(follower.pending_syscalls.is_empty());
    assert_eq!(follower.v8_state_root(), leader.v8_state_root());
    assert_eq!(follower.threshold_accounting.master.used, 1);
    let Receipt::VetKdDerived {
        aggregated_share, ..
    } = &follower.completed_receipts[&1]
    else {
        panic!("unexpected receipt")
    };
    assert_eq!(
        client_decrypt_with_vetkd_share(&master, &tsk, &ct, aggregated_share).unwrap(),
        b"verified"
    );
    assert!(leader
        .execute_simplex_block(caller, 4, ts + 8000, 4, [11; 32], ops, vec![])
        .is_err());
}
