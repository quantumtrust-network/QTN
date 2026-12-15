//! Exercise the Simplex payload/certificate boundary and standalone V8 proofs.
//! This does not start a consensus engine or access an operator database.
use super::*;
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::types::{Proposal, Subject},
    types::{Epoch, Round, View},
};
use commonware_cryptography::{certificate::Scheme as _, sha256::Digest, Signer as _};
use commonware_parallel::Sequential;
use commonware_utils::{iter::NonEmpty, ordered::Set, TryCollect};
use qtn_core::{
    account_id::AccountId,
    block::FinalizedPublicBlock,
    chain_kernel::{
        derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg, PasskeyCredential,
        SystemPrimitivePayload as Tx, ThresholdSyscallReceipt,
    },
    clock::{ChainClock, SLOT_MS},
    state_delta::{
        decode_state_db_entry, receipt_state_key, syscall_state_key,
        verify_standalone_v8_state_proof, DecodedStateEntry,
    },
    system_ops::SystemOp,
    threshold::{Accounting, GatewayOrder},
};
use qtn_node::{
    consensus_node::{FinalizedSimplexEntry, QtnGenesisTemplate, QtnSimplexBlock},
    finality_wire::FinalityPacket,
    mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme as Scheme},
};

const START: u64 = 1_780_000_000_000;
const ALG: CosePasskeyAlg = CosePasskeyAlg::MlDsa65PostQuantum;

pub(super) fn account(k: &MlDsa65PrivateKey) -> AccountId {
    derive_account_id(ALG, k.raw_pk_bytes(), 0)
}

fn certify(
    schemes: &[Scheme],
    leader: &MlDsa65PublicKey,
    parent: Digest,
    view: u64,
    ledger: FinalizedPublicBlock,
) -> Check<FinalizedSimplexEntry> {
    let payload = QtnSimplexBlock {
        epoch: 0,
        view,
        parent_view: view - 1,
        parent_digest: Id::new(parent.as_ref().try_into().unwrap()),
        proposer_pk: ByteArray::new(*leader.as_array()),
        proposer_account: ledger.pos_seal.proposer_account,
        height: ledger.height,
        timestamp_unix_ms: ledger.timestamp_unix_ms,
        block_entropy: Id::new(ledger.block_entropy),
        system_ops: ledger.system_ops.clone(),
        txs: ledger.txs.clone(),
        expected_block_state_root: Id::new(ledger.block_state_root),
        expected_header_hash: Id::new(ledger.header_hash()),
        randao_reveal: ledger.pos_seal.randao_reveal,
        next_randao_commit: ledger.pos_seal.next_randao_commit,
        latest_strong_beacon: Id::new([0u8; 32]),
        latest_strong_beacon_round: 0,
        settled_strong_beacon: None,
        chain_id: CHAIN.to_string(),
        header: None,
        canonical_sys_ops: Vec::new(),
        canonical_txs: Vec::new(),
        detached_witnesses: None,
    };
    let digest = payload.digest();
    let proposal = Proposal::new(
        Round::new(Epoch::new(0), View::new(view)),
        View::new(view - 1),
        digest,
    );
    let votes: Vec<_> = schemes[..3]
        .iter()
        .map(|s| {
            s.sign::<Digest>(Subject::Finalize {
                proposal: &proposal,
            })
            .unwrap()
        })
        .collect();
    let assemble = |count| {
        schemes[0].assemble(
            NonEmpty::new(votes[0].clone(), votes[1..count].iter().cloned()),
            &Sequential,
        )
    };
    let certificate = assemble(3).map_err(|e| format!("failed to assemble certificate: {e:?}"))?;
    let mut entry = FinalizedSimplexEntry {
        epoch: 0,
        view,
        height: ledger.height,
        digest,
        certified_digest: digest,
        simplex_block: payload,
        ledger_block: ledger,
        encoded_certificate: certificate.encode().to_vec(),
        certificate,
    };
    let packet = FinalityPacket::encode(&entry)?;
    let verify = |raw: &[u8]| FinalityPacket::verify(raw, &schemes[3], CHAIN, entry.height, &[]);
    let certified = verify(&packet)?;
    assert!(assemble(2).is_err());
    entry.simplex_block.block_entropy[0] ^= 1;
    assert!(verify(&FinalityPacket::encode(&entry)?).is_err());
    Ok(certified)
}

pub(super) fn order(
    wallet: &MlDsa65PrivateKey,
    master: PqVetKdMasterPublicKey,
    ct: PqVetKdCiphertext,
    tpk: PqTransportPublicKey,
) -> Check {
    let keys: Vec<_> = (0..4)
        .map(|_| MlDsa65PrivateKey::from_seed_bytes(os_seeded_rng().random()))
        .collect();
    let participants: Set<_> = keys
        .iter()
        .map(|k| k.public_key())
        .try_collect()
        .map_err(|_| "duplicate validator")?;
    let leader = keys[0].public_key();
    let proposer = account(&keys[0]);
    let accounts = keys.iter().map(|k| (k.public_key(), account(k))).collect();
    let mut genesis = QtnGenesisTemplate::deterministic(CHAIN, 31, START, accounts);
    let mut chain = genesis.instantiate_chain(&genesis.genesis_snapshot)?;
    genesis.vetkd_mpk = std::sync::Arc::new(master.clone());
    chain.threshold_accounting = Accounting::genesis(master.master_key_id()?);
    chain.vetkd_mpk = master;
    chain.clock = ChainClock::WallClock {
        genesis_unix_ms: START,
    };
    for key in keys.iter().chain([wallet]) {
        chain.apply_system_op(SystemOp::RegisterAccount {
            account: account(key),
            add_bond_uqtn: 100_000_000,
            add_liquid_uqtn: 10_000_000,
            credential: PasskeyCredential {
                cred_id: "light".into(),
                alg: ALG,
                public_key_bytes: key.raw_pk_bytes().to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })?;
    }
    genesis.set_genesis_state_from_chain(&mut chain);
    let mut follower = genesis.instantiate_chain(&genesis.genesis_snapshot)?;
    let schemes: Vec<_> = keys
        .into_iter()
        .map(|key| Scheme::signer(default_simplex_namespace(), participants.clone(), key).unwrap())
        .collect();
    let caller = account(wallet);
    let sk =
        ml_dsa_65::PrivateKey::try_from_bytes(*wallet.raw_sk_bytes()).map_err(|_| "wallet key")?;
    let sign =
        |nonce, tx| sign_passkey_tx_for_chain(CHAIN, caller, "light", nonce, tx, Some(&sk), None);
    let mint = sign(
        1,
        Tx::BurnQtnForGas {
            recipient: caller,
            gas_amount: 100,
            max_burn_uqtn: 5_000_000,
        },
    );
    let request = sign(
        2,
        Tx::CallAppVaultDerive {
            identity_suffix: "light".into(),
            ciphertext: ct,
            tpk,
        },
    );
    let order = SystemOp::EnqueueGatewayOrder {
        order: GatewayOrder { request, fee: None },
    };
    let mut parent = genesis.genesis_digest();
    // Simplex heights are contiguous (`SIMPLEX_LINKAGE`), and the order deadline is height-based
    // (`expires_at_height = enqueued + TTL`), so seal one empty filler block per height until the
    // pending order expires. Fillers are certified and replayed like any other block.
    let expiry = 2 + qtn_core::threshold::TTL;
    let mut paid = 0;
    for height in 1..=expiry + 1 {
        let view = height;
        let (ops, txs) = match height {
            1 => (vec![], vec![mint.clone()]),
            2 => (vec![order.clone()], vec![]),
            _ => (vec![], vec![]),
        };
        let block = chain.execute_simplex_block(
            proposer,
            height,
            START + height * SLOT_MS,
            view,
            os_seeded_rng().random(),
            ops,
            txs,
        )?;
        let certified = certify(&schemes, &leader, parent, view, block)?;
        parent = certified.digest;
        let block = &certified.ledger_block;
        follower.replay_simplex_block(block)?;
        assert_eq!(follower.v8_state_root(), block.state_root);
        assert_eq!(chain.v8_state_root(), block.state_root);
        if (3..expiry).contains(&height) {
            continue;
        }
        let pending = syscall_state_key(1);
        let receipt = receipt_state_key(1);
        let read = |key| -> Check<_> {
            let proof = follower.v8_state_proof(&key)?;
            assert!(verify_standalone_v8_state_proof(&proof, &key, &[0; 32]).is_err());
            verify_standalone_v8_state_proof(&proof, &key, &block.state_root)?
                .map(|bytes| decode_state_db_entry(&key, bytes))
                .transpose()
        };
        match height {
            1 => paid = chain.accounts[&caller].total_gas(),
            2 => {
                assert!(matches!(
                    read(pending)?,
                    Some(DecodedStateEntry::PendingSyscall(_))
                ));
                assert!(read(receipt)?.is_none());
                assert_eq!(chain.accounts[&caller].total_gas() + 50, paid);
                assert!(chain
                    .execute_simplex_block(
                        proposer,
                        3,
                        START + 3 * SLOT_MS,
                        3,
                        [7; 32],
                        vec![order.clone()],
                        vec![]
                    )
                    .is_err());
                assert_eq!(chain.v8_state_root(), block.state_root);
            }
            _ => {
                assert!(read(pending)?.is_none());
                assert!(matches!(
                    read(receipt)?,
                    Some(DecodedStateEntry::CompletedReceipt(
                        ThresholdSyscallReceipt::Expired {
                            refunded_gas: 50,
                            ..
                        }
                    ))
                ));
                assert_eq!(block.gas_refunded, if height == expiry { 50 } else { 0 });
                assert_eq!(chain.accounts[&caller].total_gas(), paid);
            }
        }
    }
    println!(
        "Simplex 3/4 certificates, independent replay of {} contiguous blocks, standalone V8 proofs, duplicate refusal, single 50 Gas refund and tamper rejection passed",
        expiry + 1
    );
    Ok(())
}
