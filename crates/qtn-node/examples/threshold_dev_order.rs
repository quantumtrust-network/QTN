//! Local process fixture for scripts/e2e_threshold_nodes.py. Only accepts an
//! ephemeral test identity and the fixed development chain used by that test.
use fips204::{
    ml_dsa_65,
    traits::{KeyGen, SerDes},
};
use qtn_core::{
    chain_kernel::{
        compute_kernel_vetkd_scope, derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg,
        SystemPrimitivePayload as Tx,
    },
    pq_vetkd::{generate_transport_keypair, pq_vetkd_encrypt},
    ring::os_seeded_rng,
    threshold::GatewayOrder,
};
use qtn_node::consensus_node::QtnGenesisTemplate;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("verify") {
        verify_proof();
        return;
    }
    let seed = Zeroizing::new(std::env::var("QTN_E2E_EPHEMERAL_SEED").expect("e2e seed"));
    let mut raw = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(seed.as_bytes(), raw.as_mut_slice()).unwrap();
    let index: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    assert!(index < 4);
    let id = "qtn-e2e-21";
    let genesis =
        QtnGenesisTemplate::deterministic(id, 0x51AB_0050, 1_750_000_000_000, BTreeMap::new());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&raw);
    let account = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk.into_bytes(), 0);
    let sign = |nonce, payload| {
        sign_passkey_tx_for_chain(
            id,
            account,
            &format!("val-{index}"),
            nonce,
            payload,
            Some(&sk),
            None,
        )
    };
    let mint = sign(
        1,
        Tx::BurnQtnForGas {
            recipient: account,
            gas_amount: 100,
            max_burn_uqtn: 5_000_000,
        },
    );
    let mut rng = os_seeded_rng();
    let ciphertext = pq_vetkd_encrypt(
        &genesis.vetkd_mpk,
        &compute_kernel_vetkd_scope("dmsg-vault"),
        &format!("{account}:e2e"),
        b"test",
        &mut rng,
    );
    let (tpk, _) = generate_transport_keypair(&mut rng);
    let request = sign(
        2,
        Tx::CallAppVaultDerive {
            identity_suffix: "e2e".into(),
            ciphertext,
            tpk,
        },
    );
    let order = GatewayOrder { request, fee: None };
    println!(
        "{}",
        serde_json::json!({
            "account":account.to_string(),
            "mint":hex::encode(cbor2::to_canonical_vec(&mint).unwrap()),
            "order":hex::encode(cbor2::to_canonical_vec(&order).unwrap())
        })
    );
}

/// The local runner pins all four keys independently and supplies the proof
/// returned by the gateway. No process seed is needed for verification.
fn verify_proof() {
    use commonware_cryptography::sha256::Digest;
    use commonware_utils::{ordered::Set, TryCollect};
    use qtn_core::{
        chain_kernel::ThresholdSyscallReceipt,
        state_delta::{
            decode_state_db_entry, receipt_state_key, syscall_state_key, DecodedStateEntry,
        },
    };
    use qtn_node::{
        consensus_node::QtnSimplexBlock,
        finality_wire::FinalityPacket,
        mldsa_scheme::{default_simplex_namespace, MlDsa65PublicKey, MlDsa65SimplexScheme},
        storage_engine::QtnVerifiableStateProof,
    };
    let j: serde_json::Value = serde_json::from_reader(std::io::stdin().lock()).unwrap();
    let raw = |v: &serde_json::Value| hex::decode(v.as_str().unwrap()).unwrap();
    let keys: Set<_> = j["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| MlDsa65PublicKey::from_bytes(raw(k).try_into().unwrap()).unwrap())
        .try_collect()
        .unwrap();
    assert_eq!(keys.len(), 4);
    let scheme = MlDsa65SimplexScheme::verifier(default_simplex_namespace(), keys);
    let suffix: Vec<QtnSimplexBlock> = j["suffix"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| qtn_zk::threshold::decode(&raw(s), 4 * 1024 * 1024).unwrap())
        .collect();
    let entry = FinalityPacket::verify(
        &raw(&j["packet"]),
        &scheme,
        "qtn-e2e-21",
        j["height"].as_u64().unwrap(),
        &suffix,
    )
    .unwrap();
    let proof: QtnVerifiableStateProof =
        qtn_zk::threshold::decode(&raw(&j["proof"]), 2 * 1024 * 1024).unwrap();
    let pending = j["kind"] == "pending";
    let key = if pending {
        syscall_state_key(1)
    } else {
        receipt_state_key(1)
    };
    let value = proof
        .verify(&key, &Digest::from(entry.ledger_block.state_root))
        .unwrap()
        .unwrap();
    assert_eq!(hex::encode(value), j["value"].as_str().unwrap());
    match decode_state_db_entry(&key, value).unwrap() {
        DecodedStateEntry::PendingSyscall(c) if pending => {
            assert_eq!(c.call_id(), 1);
            assert_eq!(c.paid_gas(), 50);
            assert!(c.execution().unwrap().context.expires_at_height > entry.height);
        }
        DecodedStateEntry::CompletedReceipt(ThresholdSyscallReceipt::Expired {
            call_id: 1,
            refunded_gas: 50,
            completed_height,
            ..
        }) if !pending => {
            assert!(completed_height <= entry.height);
        }
        _ => panic!("unexpected proven state"),
    }
}
