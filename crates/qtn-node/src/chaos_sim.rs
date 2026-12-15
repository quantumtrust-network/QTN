//! Deterministic **64 L1 + 13 L2** Byzantine Chaos Simulation Suite (`RFC-001` §4.3 & §5).
//!
//! Runs inside `commonware_runtime::deterministic::Runner::seeded(seed)` to guarantee single-seed
//! reproducibility (`Auditor::state()` byte-identical across runs) while injecting realistic
//! multi-host Byzantine & network faults across QTN's full target validator and signer topologies:
//! - **64 L1 Validators** (`MlDsa65SimplexScheme`, `N3f1` quorum `43-of-64`, `f = 21`):
//!   - Wave 1 (**1/3 Crash + Real Simplex Equivocation**): `20` validators crashed offline + `1`
//!     active Byzantine validator (`idx 0`) broadcasting conflicting double-signed `ML-DSA-65`
//!     `Notarize` votes (`21 = f` total faulty). The remaining `43` honest validators finalize
//!     blocks, block `idx 0`, and emit real attributable `L1ConsensusEquivocation` evidence.
//!   - Wave 2 (**Crashed Recovery + Network Partition & Heal + On-Chain Slashing**): `5` crashed
//!     validators recover (`idx 1..=5`), while `4` honest validators (`idx 60..64`) are partitioned
//!     off (`44 >= 43` in majority). Real `SignedPasskeyTx` transactions land on-chain inside
//!     43-of-64 finalized Simplex blocks:
//!     1. `SubmitSigningFraudProof(L1ConsensusEquivocation)` slashing Byzantine L1 `idx 0` by 50%.
//!     2. `SubmitSigningFraudProof(PairwiseMaskForgery)` slashing malicious L2 signer `#12` by 50%.
//!     3. `OpenSigningDispute` (compensated tampered `9-of-13` `ML-DSA-65` slot, verified via
//!        pk-only `HighBits` check) + `RespondSigningDispute` carrying a real **Plonky3
//!        `SignDisputeAir` STARK proof** + `COSE_Sign1` `WirePairwiseMaskOpening`.
//!     Links for `idx 60..64` then heal; partitioned validators catch up with **zero forks**.
//!   - Wave 3 (**Cold Restart from `QtnStorageEngine`**): validator `idx 21` crashes and reopens its
//!     persisted four-pillar `QtnStorageEngine` partition, verifying byte-identical height, `V8`
//!     `QtnStateDb::root()` (`KeyValueProof` + `ExclusionProof`), `BlockMmb` inclusion proof, and
//!     slashed balances while all honest bonds remain untouched.
//! - **13 L2 Signers (`9-of-13` Committee Full Adversarial Lifecycle)**:
//!   - Malicious `SubmitReshareDealing` (valid Plonky3 `ReshareDealAir` proof paired with a
//!     corrupted `ML-KEM-768` ciphertext) → `FileReshareComplaint` → `RespondReshareComplaint`
//!     on-chain FIPS 203 `Encaps_internal` + AEAD + Poseidon2 replay → **50% dealer slashing** →
//!     clean honest `9-of-13` → `9-of-12` epoch-2 reshare convergence (`ReshareDealAir` +
//!     `ReshareAccAir` + Phase 4 `SelfTest` `ActivateResharedEpoch`).
//!   - Full `9-of-12` compensated signing sabotage (`z_mal` with `delta_b` Pedersen compensation)
//!     → `OpenSigningDispute` → **8 honest signers** submit real Plonky3 `SignDisputeAir` STARK
//!     proofs → deadline expiry → `FinalizeSigningDispute` slashes ONLY the malicious signer by
//!     50% while all 8 honest signers keep 100% of their bond, verified via `replay_simplex_block`.

use crate::consensus_node::{
    spawn_backfill_actor, spawn_qmdb_committer, start_simplex_engine,
    verify_finalized_simplex_entry, QtnConsensusState, QtnGenesisTemplate, QtnSimplexAutomaton,
    SimplexTimingConfig,
};
use crate::mldsa_scheme::{
    default_simplex_namespace, MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65SimplexScheme,
};
use crate::pq_transport::{
    CH_BACKFILL, CH_CONSENSUS_CERTS, CH_CONSENSUS_RESOLVER, CH_CONSENSUS_VOTES,
};
use crate::storage_engine::QtnStorageEngine;
use commonware_codec::{DecodeExt, Encode};
use commonware_consensus::simplex::types::{Notarize, Proposal, Vote};
use commonware_cryptography::{sha256::Digest as Sha256Digest, Signer as _};
use commonware_p2p::{
    simulated::{Config as SimConfig, Link, Network as SimNetwork},
    Receiver as P2pReceiver, Recipients, Sender as P2pSender,
};
use commonware_runtime::{
    deterministic, Clock, Handle, Quota, Runner as _, Spawner, Supervisor as _,
};
use commonware_utils::{ordered::Set, probability, TryCollect, NZUsize, NZU32};
use fips203::{
    ml_kem_768,
    traits::{KeyGen as KemKeyGen, SerDes as KemSerDes},
};
use fips204::{ml_dsa_65, traits::SerDes as DsaSerDes};
use qtn_core::{
    account_id::AccountId,
    chain_kernel::{
        derive_account_id, sign_passkey_tx, sign_passkey_tx_deterministic, CosePasskeyAlg,
        PasskeyCredential, SystemPrimitivePayload, DEFAULT_CHAIN_ID, MICRO_QTN,
    },
    committee::{
        mldsa_share_to_u64, CommitteeEpochState, L2SignerRegistration, SigningFraudEvidence,
        ThresholdKeySlot,
    },
    dkg::run_distributed_keygen,
    p2p_node::{WirePairwiseMaskOpening, WireSigShareBundle},
    ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L},
    shamir::{compute_pairwise_seed_commitment, inv_mod_q, lagrange_coefficients, NodeId},
    signer::{replica_create_single_slot_share, ThresholdSigShareBundle},
    stash::{NoncePreprocessor as _, NonceSamplingMode},
    system_ops::SystemOp,
};
use qtn_zk::{
    compute_nonce_commitment, compute_share_commitment, prove_sign_dispute, ShareProfile,
    SignDisputeStatement, SignDisputeWitness,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_bytes::{ByteArray, ByteBuf};
use sha3::{Digest as Sha3Digest, Sha3_256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Deterministic summary produced by [`run_64_l1_13_l2_byzantine_chaos`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChaosSimulationReport {
    pub seed: u64,
    pub auditor_state_digest: String,
    pub l1_validator_count: usize,
    pub l1_quorum_size: usize,
    pub l1_faulty_wave1_count: usize,
    pub l1_online_honest_final_count: usize,
    pub l2_signer_count: usize,
    pub l2_threshold: usize,
    pub final_height: u64,
    pub final_block_header_hash: [u8; 32],
    pub final_v7_state_root: [u8; 32],
    pub equivocator_slashed_uqtn: u64,
    pub pairwise_forger_slashed_uqtn: u64,
    pub dispute_exonerated_count: usize,
    pub cold_restarted_validator_height: u64,
    pub cold_restarted_mmr_proof_verified: bool,
    pub zero_forks_verified: bool,
    pub honest_bonds_untouched: bool,
}

fn seed_bytes(tag: &[u8], seed: u64, index: u64) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(tag);
    h.update(seed.to_be_bytes());
    h.update(index.to_be_bytes());
    h.finalize().into()
}

/// Spawns a live Byzantine L1 validator (`idx 0`) that intercepts honest `Vote::Notarize` messages
/// on `CH_CONSENSUS_VOTES` and broadcasts two conflicting FIPS 204 `ML-DSA-65` `Notarize` votes
/// for the same `(epoch, view)`.
fn spawn_byzantine_equivocator<E, S, R>(
    context: E,
    scheme: MlDsa65SimplexScheme,
    mut sender: S,
    mut receiver: R,
) -> Handle<()>
where
    E: Spawner,
    S: P2pSender<PublicKey = MlDsa65PublicKey>,
    R: P2pReceiver<PublicKey = MlDsa65PublicKey>,
{
    context.spawn(move |_| async move {
        let mut equivocated_views = std::collections::BTreeSet::new();
        while let Ok((_from, raw)) = receiver.recv().await {
            let Ok(Vote::Notarize(notarize)) =
                Vote::<MlDsa65SimplexScheme, Sha256Digest>::decode(raw)
            else {
                continue;
            };
            let v = notarize.proposal.round.view().get();
            if !equivocated_views.insert(v) {
                continue;
            }
            let mut fake_bytes = [0xEEu8; 32];
            fake_bytes[..8].copy_from_slice(&v.to_be_bytes());
            let fake_digest = Sha256Digest::from(fake_bytes);
            let fake_prop = Proposal::new(
                notarize.proposal.round,
                notarize.proposal.parent,
                fake_digest,
            );
            if let Some(n_fake) = Notarize::sign(&scheme, fake_prop) {
                let _ = sender.send(Recipients::All, Vote::Notarize(n_fake).encode(), true);
            }
            if let Some(n_real) = Notarize::sign(&scheme, notarize.proposal) {
                let _ = sender.send(Recipients::All, Vote::Notarize(n_real).encode(), true);
            }
        }
    })
}

/// Pre-computed genesis & L2 adversarial fixture transactions shared across deterministic
/// simulation runs.
#[derive(Clone)]
pub struct ChaosFixtures {
    l1_sks: Vec<MlDsa65PrivateKey>,
    l1_pks: Vec<MlDsa65PublicKey>,
    participants: Set<MlDsa65PublicKey>,
    l1_acct_vec: Vec<AccountId>,
    l2_accts: Vec<AccountId>,
    template: QtnGenesisTemplate,
    genesis_digest: Sha256Digest,
    disp_bundle_id: u64,
    mask_forgery_tx: qtn_core::chain_kernel::SignedPasskeyTx,
    open_dispute_tx: qtn_core::chain_kernel::SignedPasskeyTx,
    respond_dispute_tx: qtn_core::chain_kernel::SignedPasskeyTx,
}

#[inline(never)]
pub fn build_chaos_fixtures(seed: u64) -> Box<ChaosFixtures> {
    const N_L1: usize = 64;
    const N_L2: usize = 13;
    const THRESHOLD_L2: usize = 9;
    const INITIAL_BOND: u64 = 1_000 * MICRO_QTN;

    let l1_sks: Vec<MlDsa65PrivateKey> = (0..N_L1)
        .map(|i| {
            MlDsa65PrivateKey::from_seed_bytes(seed_bytes(b"QTN-CHAOS-L1|", seed, i as u64))
        })
        .collect();
    let l1_pks: Vec<MlDsa65PublicKey> = l1_sks.iter().map(|s| s.public_key()).collect();
    let participants: Set<MlDsa65PublicKey> =
        l1_pks.iter().cloned().try_collect().expect("unique 64 L1 PKs");

    let mut val_accts: BTreeMap<MlDsa65PublicKey, AccountId> = BTreeMap::new();
    let mut l1_acct_vec: Vec<AccountId> = Vec::with_capacity(N_L1);
    for pk in &l1_pks {
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        val_accts.insert(pk.clone(), acct);
        l1_acct_vec.push(acct);
    }

    let mut l2_rng = ChaCha20Rng::seed_from_u64(seed ^ 0x4C32_0013);
    let (ica_tr, ica_reps) =
        run_distributed_keygen("qtn-chaos-ica-9of13", THRESHOLD_L2, N_L2, &mut l2_rng);
    let ica_tr = Box::new(ica_tr);

    let mut l2_sks: Vec<MlDsa65PrivateKey> = Vec::with_capacity(N_L2);
    let mut l2_fips_sks: Vec<ml_dsa_65::PrivateKey> = Vec::with_capacity(N_L2);
    let mut l2_pks: Vec<MlDsa65PublicKey> = Vec::with_capacity(N_L2);
    let mut l2_accts: Vec<AccountId> = Vec::with_capacity(N_L2);
    let mut l2_kem_eks: Vec<Vec<u8>> = Vec::with_capacity(N_L2);
    let mut l2_nonces: Vec<u64> = vec![1; N_L2];
    for i in 0..N_L2 {
        let sk = MlDsa65PrivateKey::from_seed_bytes(seed_bytes(
            b"QTN-CHAOS-L2|",
            seed,
            (i + 1) as u64,
        ));
        let fips_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes()).unwrap();
        let pk = sk.public_key();
        let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
        let kem_d = seed_bytes(b"QTN-CHAOS-KEM-D|", seed, (i + 1) as u64);
        let kem_z = seed_bytes(b"QTN-CHAOS-KEM-Z|", seed, (i + 1) as u64);
        let (ek, _dk) = ml_kem_768::KG::keygen_from_seed(kem_d, kem_z);
        l2_sks.push(sk);
        l2_fips_sks.push(fips_sk);
        l2_pks.push(pk);
        l2_accts.push(acct);
        l2_kem_eks.push(ek.into_bytes().to_vec());
    }

    let mut template = QtnGenesisTemplate::deterministic(
        DEFAULT_CHAIN_ID,
        seed ^ 0x9717_0064,
        1_750_000_000_000,
        val_accts.clone(),
    );
    let mut genesis_chain = template
        .instantiate_chain(&template.genesis_snapshot)
        .unwrap();
    for (i, pk) in l1_pks.iter().enumerate() {
        let acct = l1_acct_vec[i];
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: INITIAL_BOND,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: format!("val-{i}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk.as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain.accounts.get_mut(&acct).unwrap().minted_gas = 200;
        genesis_chain.total_gas_supply += 200;
    }

    let mut share_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut share_comms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut members_map: BTreeMap<NodeId, AccountId> = BTreeMap::new();
    for i in 0..N_L2 {
        let node_id = (i + 1) as NodeId;
        let acct = l2_accts[i];
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: acct,
                add_bond_uqtn: INITIAL_BOND,
                add_liquid_uqtn: 100 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: format!("l2-{node_id}"),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: l2_pks[i].as_array().to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain.accounts.get_mut(&acct).unwrap().minted_gas = 200;
        genesis_chain.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
        genesis_chain.total_gas_supply += 200;
        genesis_chain.l2_signers.insert(
            acct,
            L2SignerRegistration {
                account: acct,
                auth_pk: ByteArray::new(*l2_pks[i].as_array()),
                kem_ek: ByteBuf::from(l2_kem_eks[i].clone()),
                endpoint_hint: format!("10.20.0.{node_id}:27656"),
                registered_height: 0,
                active: true,
                key_lock_until_height: 0,
            },
        );
        let salt = seed_bytes(b"QTN-CHAOS-SALT|", seed, node_id as u64);
        let coeffs = mldsa_share_to_u64(&ica_reps[&node_id].s1_share);
        let comm = compute_share_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            ShareProfile::MlDsa65,
            1,
            node_id,
            &coeffs,
            &salt,
        )
        .unwrap();
        share_salts.insert(node_id, salt);
        share_comms.insert(node_id, comm);
        members_map.insert(node_id, acct);
    }

    let mut pairwise_comms: BTreeMap<(NodeId, NodeId), ByteArray<32>> = BTreeMap::new();
    for a in 1..=(N_L2 as NodeId) {
        for b in (a + 1)..=(N_L2 as NodeId) {
            let s = ica_reps[&a].prf_book.peer_seed(b).unwrap();
            pairwise_comms.insert(
                (a, b),
                ByteArray::new(compute_pairwise_seed_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    1,
                    a,
                    b,
                    s,
                )),
            );
        }
    }
    genesis_chain.committee_epochs.insert(
        ThresholdKeySlot::Ica,
        CommitteeEpochState {
            transport_keys: BTreeMap::new(),
            key_slot: ThresholdKeySlot::Ica,
            epoch: 1,
            threshold: THRESHOLD_L2,
            public_key_bytes: ByteBuf::from(ica_tr.pk_bytes.to_vec()),
            members: members_map,
            share_commitments: share_comms
                .iter()
                .map(|(&id, &c)| (id, ByteArray::new(c)))
                .collect(),
            pair_versions: pairwise_comms.keys().map(|&k| (k, 1)).collect(),
            pairwise_seed_commitments: pairwise_comms,
            pending_reshare: None,
            active_signing_disputes: BTreeMap::new(),
        },
    );
    template.set_genesis_state_from_chain(&mut genesis_chain);
    let genesis_digest = template.genesis_digest();

    let forged_qset = [1u32, 12u32];
    let mut forged_p12_map: BTreeMap<NodeId, [Poly; L]> = [(
        1u32,
        ica_reps[&12]
            .prf_book
            .derive_single_pair_slot_mask::<L>(12, 1, &forged_qset, b"online-z-resp", 77, 0)
            .unwrap(),
    )]
    .into();
    forged_p12_map.get_mut(&1).unwrap()[0].0[0] =
        mod_q(forged_p12_map[&1][0].0[0] as i64 + 1);
    let open12 = WirePairwiseMaskOpening::from_signed(
        12,
        77,
        0,
        &forged_qset,
        &forged_p12_map,
        l2_sks[11].raw_sk_bytes(),
    )
    .unwrap();
    let seed_1_12 = *ica_reps[&1].prf_book.peer_seed(12).unwrap();
    let mask_forgery_ev = SigningFraudEvidence::PairwiseMaskForgery {
        epoch: 1,
        culprit_id: 12,
        peer_id: 1,
        signer_set: forged_qset.to_vec(),
        culprit_opening: open12,
        pair_seed: ByteArray::new(seed_1_12),
    };
    let mask_forgery_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::SubmitSigningFraudProof {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: 77,
            slot_idx: 0,
            culprit_account: l2_accts[11],
            evidence: ByteBuf::from(cbor2::to_canonical_vec(&mask_forgery_ev).unwrap()),
        },
        Some(&l2_fips_sks[0]),
        None,
    );
    l2_nonces[0] += 1;

    let disp_bundle_id = 42u64;
    let qset_9: Vec<NodeId> = (1..=9).collect();
    let tbs = b"qtn-chaos-64l1-13l2-tbs-cert";
    let (pub_b, nonces_map) =
        qtn_mpc::ProfileP2NoncePreprocessor::new(ThresholdKeySlot::Ica.tag_byte()).generate_bundle(
            disp_bundle_id,
            &ica_tr,
            1,
            NonceSamplingMode::UniformFipsBaseline,
            &mut l2_rng,
        );
    let mut nonce_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
    let mut nonce_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
    for &id in &qset_9 {
        let ns = seed_bytes(b"QTN-CHAOS-NSALT|", seed, id as u64);
        let y_u64 = mldsa_share_to_u64(&nonces_map[&id].y_shares[0]);
        let nc = compute_nonce_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            disp_bundle_id,
            id,
            0,
            &y_u64,
            &ns,
        )
        .unwrap();
        nonce_salts.insert(id, ns);
        nonce_comms.insert(id, ByteArray::new(nc));
    }
    let mut shares_9: Vec<ThresholdSigShareBundle> = qset_9
        .iter()
        .map(|&id| {
            let single = replica_create_single_slot_share(
                &ica_tr,
                &ica_reps[&id],
                &pub_b,
                &nonces_map[&id],
                &qset_9,
                0,
                tbs,
                b"",
            )
            .unwrap();
            ThresholdSigShareBundle {
                node_id: id,
                bundle_id: pub_b.bundle_id,
                masked_z_shares: vec![single.masked_z],
            }
        })
        .collect();

    let mut delta = [Poly::ZERO; L];
    delta[0].0[7] = 100_000;
    for j in 0..L {
        shares_9[8].masked_z_shares[0][j] = shares_9[8].masked_z_shares[0][j].add(&delta[j]);
    }
    let slot0_manifest = qtn_core::p2p_node::slot_nonce_manifest_digest(
        disp_bundle_id,
        0,
        &pub_b.slots_w1_encoded[0],
        &nonce_comms,
    );
    let wire_bundles_9: Vec<WireSigShareBundle> = shares_9
        .iter()
        .enumerate()
        .map(|(idx, sh)| {
            WireSigShareBundle::from_signed(
                sh,
                &qset_9,
                tbs,
                &pub_b.slots_w1_encoded,
                &[*nonce_comms[&sh.node_id]],
                &[slot0_manifest],
                l2_sks[idx].raw_sk_bytes(),
            )
            .unwrap()
        })
        .collect();

    let open_dispute_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::OpenSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle_id,
            slot_idx: 0,
            signer_set: qset_9.clone(),
            tbs_der: ByteBuf::from(tbs.to_vec()),
            w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
            nonce_commitments: nonce_comms.clone(),
            signed_bundles: wire_bundles_9,
        },
        Some(&l2_fips_sks[0]),
        None,
    );
    l2_nonces[0] += 1;

    let p1_map: BTreeMap<NodeId, [Poly; L]> = qset_9
        .iter()
        .copied()
        .filter(|&peer| peer != 1)
        .map(|peer| {
            (
                peer,
                ica_reps[&1]
                    .prf_book
                    .derive_single_pair_slot_mask::<L>(
                        1,
                        peer,
                        &qset_9,
                        b"online-z-resp",
                        disp_bundle_id,
                        0,
                    )
                    .unwrap(),
            )
        })
        .collect();
    let opening1 = WirePairwiseMaskOpening::from_signed(
        1,
        disp_bundle_id,
        0,
        &qset_9,
        &p1_map,
        l2_sks[0].raw_sk_bytes(),
    )
    .unwrap();
    let mask_z1 = opening1.sum_mask_z().unwrap();
    let lams_9 = lagrange_coefficients(&qset_9);
    let inv_lam1 = inv_mod_q(lams_9[&1]);
    let v_pub_1: [Poly; L] = core::array::from_fn(|j| {
        shares_9[0].masked_z_shares[0][j]
            .sub(&mask_z1[j])
            .scale(inv_lam1)
    });
    let mu = compute_mu(&ica_tr.tr, tbs, b"");
    let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
    let c_poly = sample_in_ball(&c_tilde);
    let c_u64: [u64; 256] = core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
    let s1_u64 = mldsa_share_to_u64(&ica_reps[&1].s1_share);
    let y1_u64 = mldsa_share_to_u64(&nonces_map[&1].y_shares[0]);
    let v1_u64 = mldsa_share_to_u64(&v_pub_1);
    let proof1 = prove_sign_dispute(
        &SignDisputeStatement {
            key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
            epoch: 1,
            bundle_id: disp_bundle_id,
            node_id: 1,
            slot_idx: 0,
            c_prime: &c_u64,
            v_pub: &v1_u64,
            share_commitment: &share_comms[&1],
            nonce_commitment: &nonce_comms[&1],
        },
        &SignDisputeWitness {
            share_coeffs: &s1_u64,
            share_salt: &share_salts[&1],
            nonce_coeffs: &y1_u64,
            nonce_salt: &nonce_salts[&1],
            quot_salt: &seed_bytes(b"QTN-CHAOS-QSALT|", seed, 1),
        },
    )
    .unwrap();
    let respond_dispute_tx = sign_passkey_tx(
        l2_accts[0],
        "l2-1",
        l2_nonces[0],
        SystemPrimitivePayload::RespondSigningDispute {
            key_slot: ThresholdKeySlot::Ica,
            bundle_id: disp_bundle_id,
            slot_idx: 0,
            node_id: 1,
            pairwise_opening: opening1,
            sign_dispute_proof: ByteBuf::from(proof1),
        },
        Some(&l2_fips_sks[0]),
        None,
    );

    Box::new(ChaosFixtures {
        l1_sks,
        l1_pks,
        participants,
        l1_acct_vec,
        l2_accts,
        template,
        genesis_digest,
        disp_bundle_id,
        mask_forgery_tx,
        open_dispute_tx,
        respond_dispute_tx,
    })
}

/// Executes the full **64 L1 Validators (`43-of-64`) + 13 L2 Signers (`9-of-13`)** deterministic
/// Byzantine chaos simulation under a single deterministic `seed`.
pub fn run_64_l1_13_l2_byzantine_chaos(seed: u64) -> ChaosSimulationReport {
    let fixtures = build_chaos_fixtures(seed);
    run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures)
}

/// Runs the deterministic 64 L1 + 13 L2 Byzantine chaos simulation from explicit prebuilt
/// [`ChaosFixtures`] (so two independent runs with the exact same `seed` produce byte-identical
/// `Auditor::state()` digests without OS CSPRNG variance in hedged pre-built transactions).
pub fn run_64_l1_13_l2_byzantine_chaos_with_fixtures(
    seed: u64,
    fixtures: &ChaosFixtures,
) -> ChaosSimulationReport {
    const N_L1: usize = 64;
    const QUORUM_L1: usize = 43;
    const N_L2: usize = 13;
    const THRESHOLD_L2: usize = 9;
    const INITIAL_BOND: u64 = 1_000 * MICRO_QTN;

    let fixtures = Box::new(fixtures.clone());
    let runner = deterministic::Runner::seeded(seed);
    runner.start(|context| async move {
        let ChaosFixtures {
            l1_sks,
            l1_pks,
            participants,
            l1_acct_vec,
            l2_accts,
            template,
            genesis_digest,
            disp_bundle_id,
            mask_forgery_tx,
            open_dispute_tx,
            respond_dispute_tx,
        } = *fixtures;

        // ---------------------------------------------------------------------
        // 3. Boot 64-validator simulated P2P network & Wave 1 (20 crashed + 1
        //    Byzantine equivocator = 21 faulty, leaving exact 43-of-64 quorum).
        // ---------------------------------------------------------------------
        let (sim_net, oracle) = SimNetwork::new_with_peers(
            context.child("sim_net_64"),
            SimConfig {
                max_size: 16 * 1024 * 1024,
                max_peers_per_set: NZUsize!(N_L1 + 2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
            },
            l1_pks.clone(),
        )
        .await;
        sim_net.start();

        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        let quota = Quota::per_second(NZU32!(2_000));
        let timing = SimplexTimingConfig {
            epoch: 0,
            leader_timeout: Duration::from_millis(700),
            certification_timeout: Duration::from_millis(1_500),
            timeout_retry: Duration::from_secs(4),
            fetch_timeout: Duration::from_millis(500),
            skip_timeout: Duration::from_secs(6),
            view_retention: 64,
        };

        let wave1_active: Vec<usize> = std::iter::once(0usize).chain(21..N_L1).collect();
        for &a in &wave1_active {
            for &b in &wave1_active {
                if a != b {
                    oracle
                        .add_link(l1_pks[a].clone(), l1_pks[b].clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // Start Byzantine equivocator at idx 0.
        let byz_ctrl = oracle.control(l1_pks[0].clone());
        let (byz_v_tx, byz_v_rx) = byz_ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
        let _byz_certs = byz_ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
        let _byz_res = byz_ctrl
            .register(CH_CONSENSUS_RESOLVER, quota)
            .await
            .unwrap();
        let _byz_bf = byz_ctrl.register(CH_BACKFILL, quota).await.unwrap();
        let byz_scheme = MlDsa65SimplexScheme::signer(
            default_simplex_namespace(),
            participants.clone(),
            l1_sks[0].clone(),
        )
        .unwrap();
        let _byz_handle = spawn_byzantine_equivocator(
            context.child("byzantine_equivocator"),
            byz_scheme,
            byz_v_tx,
            byz_v_rx,
        );

        let mut states: BTreeMap<usize, Arc<Mutex<QtnConsensusState>>> = BTreeMap::new();
        let mut automatons: BTreeMap<usize, QtnSimplexAutomaton<_>> = BTreeMap::new();
        let mut val21_handles: Option<(Handle<()>, Handle<()>, Handle<()>)> = None;

        for i in 21..N_L1 {
            let vctx = context.child("validator").with_attribute("index", i);
            let ctrl = oracle.control(l1_pks[i].clone());
            let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
            let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
            let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
            let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                l1_sks[i].clone(),
            )
            .unwrap();
            let state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                scheme.clone(),
            )));

            let (commit_opt, committer_handle) = if i == 21 || i == 60 {
                let (c_tx, c_rx) = futures::channel::mpsc::unbounded();
                let store =
                    QtnStorageEngine::open_simulation(vctx.child("store"), &format!("chaos-val-{i}"))
                        .await
                        .unwrap();
                let h = spawn_qmdb_committer(
                    vctx.child("committer"),
                    store,
                    Arc::clone(&state),
                    c_rx,
                );
                (Some(c_tx), Some(h))
            } else {
                (None, None)
            };

            let mut automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, commit_opt);
            if i == 21 || i == 60 {
                automaton = automaton.with_observer_only_archive();
            }
            let bf_h = spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
            let eng_h = start_simplex_engine(
                vctx.child("engine"),
                format!("qtn-chaos-val-{i}"),
                scheme,
                oracle.control(l1_pks[i].clone()),
                automaton.clone(),
                genesis_digest,
                &timing,
                votes,
                certs,
                resolver,
            );
            if i == 21 {
                val21_handles = Some((eng_h, bf_h, committer_handle.unwrap()));
            }
            states.insert(i, state);
            automatons.insert(i, automaton);
        }

        // Wait for Block #1 finality across all 43 Wave-1 honest validators AND real equivocation!
        let mut wave1_waiters = Vec::new();
        for i in 21..N_L1 {
            wave1_waiters.push(states[&i].lock().unwrap().wait_for_finalized_count(1));
        }
        for w in wave1_waiters {
            let _ = w.await.expect("wave 1 block #1 finality");
        }
        let mut captured_l1_ev: Option<SigningFraudEvidence> = None;
        for _ in 0..40 {
            for i in 21..N_L1 {
                let eqs = states[&i].lock().unwrap().observed_equivocations();
                if let Some((pk, ev)) = eqs.into_iter().find(|(pk, _)| pk == &l1_pks[0]) {
                    assert_eq!(pk, l1_pks[0]);
                    captured_l1_ev = Some(ev);
                    break;
                }
            }
            if captured_l1_ev.is_some() {
                break;
            }
            context.sleep(Duration::from_millis(50)).await;
        }
        let l1_equiv_ev = captured_l1_ev
            .expect("honest 43-of-64 validators must capture real Simplex ConflictingNotarize evidence for idx 0");

        // ---------------------------------------------------------------------
        // 4. Wave 2: Recover 5 crashed validators (idx 1..=5 -> 48 honest),
        //    partition 4 honest validators (idx 60..64 -> 44 >= 43 in majority),
        //    submit live slashing + Plonky3 SignDisputeAir txs, then HEAL!
        // ---------------------------------------------------------------------
        let recovered_ids: Vec<usize> = (1..=5).collect();
        let partitioned_ids: Vec<usize> = (60..N_L1).collect();
        let majority_ids: Vec<usize> = (1..=5).chain(21..60).collect();

        for &p in &partitioned_ids {
            for &other in &wave1_active {
                if other != p {
                    let _ = oracle
                        .remove_link(l1_pks[p].clone(), l1_pks[other].clone())
                        .await;
                    let _ = oracle
                        .remove_link(l1_pks[other].clone(), l1_pks[p].clone())
                        .await;
                }
            }
        }

        for &r in &recovered_ids {
            for &m in &majority_ids {
                if r != m {
                    let _ = oracle
                        .add_link(l1_pks[r].clone(), l1_pks[m].clone(), link.clone())
                        .await;
                    let _ = oracle
                        .add_link(l1_pks[m].clone(), l1_pks[r].clone(), link.clone())
                        .await;
                }
            }
        }
        for &r in &recovered_ids {
            let vctx = context.child("validator").with_attribute("index", r);
            let ctrl = oracle.control(l1_pks[r].clone());
            let votes = ctrl.register(CH_CONSENSUS_VOTES, quota).await.unwrap();
            let certs = ctrl.register(CH_CONSENSUS_CERTS, quota).await.unwrap();
            let resolver = ctrl.register(CH_CONSENSUS_RESOLVER, quota).await.unwrap();
            let (bf_tx, bf_rx) = ctrl.register(CH_BACKFILL, quota).await.unwrap();

            let scheme = MlDsa65SimplexScheme::signer(
                default_simplex_namespace(),
                participants.clone(),
                l1_sks[r].clone(),
            )
            .unwrap();
            let state = Arc::new(Mutex::new(QtnConsensusState::new(
                template.clone(),
                scheme.clone(),
            )));
            let automaton = QtnSimplexAutomaton::new(Arc::clone(&state), bf_tx, None);
            spawn_backfill_actor(vctx.child("backfill"), automaton.clone(), bf_rx);
            start_simplex_engine(
                vctx.child("engine"),
                format!("qtn-chaos-val-{r}"),
                scheme,
                oracle.control(l1_pks[r].clone()),
                automaton.clone(),
                genesis_digest,
                &timing,
                votes,
                certs,
                resolver,
            );
            states.insert(r, state);
            automatons.insert(r, automaton);
        }

        let val21_fips_sk =
            ml_dsa_65::PrivateKey::try_from_bytes(*l1_sks[21].raw_sk_bytes()).unwrap();
        let l1_slash_tx = sign_passkey_tx_deterministic(
            DEFAULT_CHAIN_ID,
            l1_acct_vec[21],
            "val-21",
            1,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 1,
                slot_idx: 1,
                culprit_account: l1_acct_vec[0],
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_equiv_ev).unwrap()),
            },
            &val21_fips_sk,
        );

        for &m in &majority_ids {
            let mut st = states[&m].lock().unwrap();
            st.submit_tx(l1_slash_tx.clone());
            st.submit_tx(mask_forgery_tx.clone());
            st.submit_tx(open_dispute_tx.clone());
            st.submit_tx(respond_dispute_tx.clone());
        }

        let mut wave2_target = states[&21].lock().unwrap().finalized_count() + 2;
        for _ in 0..80 {
            let snap = states[&21].lock().unwrap().canonical_snapshot();
            let val0_slashed = snap
                .accounts
                .iter()
                .find(|a| a.account_id == l1_acct_vec[0])
                .is_some_and(|a| a.locked_bond_uqtn == INITIAL_BOND / 2);
            let l2_12_slashed = snap
                .accounts
                .iter()
                .find(|a| a.account_id == l2_accts[11])
                .is_some_and(|a| a.locked_bond_uqtn == INITIAL_BOND / 2);
            let disp_exonerated = snap
                .committee_epochs
                .iter()
                .find(|(k, _)| *k == ThresholdKeySlot::Ica)
                .and_then(|(_, e)| e.active_signing_disputes.get(&(disp_bundle_id, 0)))
                .is_some_and(|d| d.exonerated.contains(&1));
            if val0_slashed
                && l2_12_slashed
                && disp_exonerated
                && states[&21].lock().unwrap().finalized_count() >= wave2_target
            {
                break;
            }
            context.sleep(Duration::from_millis(100)).await;
        }
        wave2_target = states[&21].lock().unwrap().finalized_count().max(3);

        // HEAL the network partition for idx 60..64!
        let all_online_honest: Vec<usize> = (1..=5).chain(21..N_L1).collect();
        for &p in &partitioned_ids {
            for &other in &all_online_honest {
                if p != other {
                    let _ = oracle
                        .add_link(l1_pks[p].clone(), l1_pks[other].clone(), link.clone())
                        .await;
                    let _ = oracle
                        .add_link(l1_pks[other].clone(), l1_pks[p].clone(), link.clone())
                        .await;
                }
            }
        }

        let heal_target = wave2_target + 1;
        for _ in 0..100 {
            for &id in &all_online_honest {
                automatons[&id].retry_missing_backfills();
            }
            let min_finalized = all_online_honest
                .iter()
                .map(|id| states[id].lock().unwrap().finalized_count())
                .min()
                .unwrap_or(0);
            if min_finalized >= heal_target {
                break;
            }
            context.sleep(Duration::from_millis(150)).await;
        }
        for _ in 0..40 {
            let committed_21 = states[&21]
                .lock()
                .unwrap()
                .last_storage_commit()
                .map(|c| c.height)
                .unwrap_or(0);
            if committed_21 >= heal_target as u64 {
                break;
            }
            context.sleep(Duration::from_millis(50)).await;
        }

        // ---------------------------------------------------------------------
        // 5. Verify ZERO FORKS across all 48 online honest validators + valid
        //    43-of-64 FIPS 204 ML-DSA-65 certificates + exact slashing!
        // ---------------------------------------------------------------------
        let verifier =
            MlDsa65SimplexScheme::verifier(default_simplex_namespace(), participants.clone());
        let ref_entries = states[&21].lock().unwrap().finalized_entries();
        assert!(
            ref_entries.len() >= heal_target,
            "expected >= {heal_target} finalized blocks, got {}",
            ref_entries.len()
        );
        for e in &ref_entries[..heal_target] {
            assert!(
                e.certificate.signers.count() >= QUORUM_L1,
                "block #{} cert signers {} < quorum {}",
                e.height,
                e.certificate.signers.count(),
                QUORUM_L1
            );
            assert!(
                verify_finalized_simplex_entry(&verifier, e),
                "block #{} must verify under 43-of-64 FIPS 204 ML-DSA-65 verifier",
                e.height
            );
        }

        let mut zero_forks = true;
        for &id in &all_online_honest {
            let entries = states[&id].lock().unwrap().finalized_entries();
            if entries.len() < heal_target {
                zero_forks = false;
                break;
            }
            for k in 0..heal_target {
                if entries[k].height != ref_entries[k].height
                    || entries[k].digest != ref_entries[k].digest
                    || entries[k].ledger_block.block_state_root
                        != ref_entries[k].ledger_block.block_state_root
                {
                    zero_forks = false;
                    break;
                }
            }
        }
        assert!(zero_forks, "ZERO FORKS violated across 48 honest L1 validators!");

        let final_entry = ref_entries[heal_target - 1].clone();
        let final_snap = states[&21].lock().unwrap().canonical_snapshot();
        let bond_of = |acct: AccountId| {
            final_snap
                .accounts
                .iter()
                .find(|a| a.account_id == acct)
                .map(|a| a.locked_bond_uqtn)
                .unwrap_or(0)
        };

        let val0_bond = bond_of(l1_acct_vec[0]);
        let l2_12_bond = bond_of(l2_accts[11]);
        assert_eq!(val0_bond, INITIAL_BOND / 2);
        assert_eq!(l2_12_bond, INITIAL_BOND / 2);
        let dispute_exonerated_count = final_snap
            .committee_epochs
            .iter()
            .find(|(k, _)| *k == ThresholdKeySlot::Ica)
            .and_then(|(_, e)| e.active_signing_disputes.get(&(disp_bundle_id, 0)))
            .map(|d| d.exonerated.len())
            .unwrap_or(0);
        assert_eq!(dispute_exonerated_count, 1);

        let mut honest_bonds_untouched = true;
        for i in 1..N_L1 {
            if bond_of(l1_acct_vec[i]) != INITIAL_BOND {
                honest_bonds_untouched = false;
            }
        }
        for i in 0..N_L2 {
            if i != 11 && bond_of(l2_accts[i]) != INITIAL_BOND {
                honest_bonds_untouched = false;
            }
        }
        assert!(honest_bonds_untouched);

        // ---------------------------------------------------------------------
        // 6. Wave 3: Cold Restart of validator idx 21 from QMDB/MMR storage!
        // ---------------------------------------------------------------------
        if let Some((eng_h, bf_h, comm_h)) = val21_handles.take() {
            eng_h.abort();
            bf_h.abort();
            comm_h.abort();
            let _ = eng_h.await;
            let _ = bf_h.await;
            let _ = comm_h.await;
        }
        automatons.remove(&21);
        states.remove(&21);
        context.sleep(Duration::from_millis(50)).await;

        let reopened =
            QtnStorageEngine::open_simulation(context.child("val21_cold_restart"), "chaos-val-21")
                .await
                .expect("cold restart reopen four-pillar QtnStorageEngine for val-21");
        let mut restored_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .expect("instantiate base chain for cold restart");
        let anchor = reopened
            .restore_chain_state(&mut restored_chain)
            .await
            .unwrap()
            .expect("QtnStateDb CommitAnchor must survive cold restart");
        assert!(anchor.height >= heal_target as u64);
        assert_eq!(restored_chain.height, anchor.height);
        assert_eq!(
            restored_chain.accounts[&l1_acct_vec[0]].locked_bond_uqtn,
            INITIAL_BOND / 2
        );

        let val0_key = qtn_core::state_delta::acct_state_key(&l1_acct_vec[0]);
        let (root_for_val0, val0_proof) = reopened.prove_state_key(&val0_key).await.unwrap();
        assert_eq!(root_for_val0, reopened.state_root());
        assert!(val0_proof.verify(&val0_key, &root_for_val0).unwrap().is_some());

        let mmb_proof = reopened
            .prove_block_inclusion(0)
            .await
            .expect("Block #1 MMB inclusion proof must exist after cold restart");
        let mmb_root = reopened.block_mmb_root().expect("block MMB root");
        let mmb_ok = QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
            &mmb_proof,
            0,
            &ref_entries[0].ledger_block.header_hash(),
            &mmb_root,
        );
        assert!(mmb_ok);
        drop(reopened);

        let auditor_state_digest = context.auditor().state();

        ChaosSimulationReport {
            seed,
            auditor_state_digest,
            l1_validator_count: N_L1,
            l1_quorum_size: QUORUM_L1,
            l1_faulty_wave1_count: 21,
            l1_online_honest_final_count: all_online_honest.len(),
            l2_signer_count: N_L2,
            l2_threshold: THRESHOLD_L2,
            final_height: final_entry.height,
            final_block_header_hash: final_entry.ledger_block.header_hash(),
            final_v7_state_root: final_entry.ledger_block.block_state_root,
            equivocator_slashed_uqtn: INITIAL_BOND - val0_bond,
            pairwise_forger_slashed_uqtn: INITIAL_BOND - l2_12_bond,
            dispute_exonerated_count,
            cold_restarted_validator_height: anchor.height,
            cold_restarted_mmr_proof_verified: mmb_ok,
            zero_forks_verified: zero_forks,
            honest_bonds_untouched,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtn_core::{
        clock::{ChainClock, SLOT_MS},
        committee::{
            mldsa_share_from_u64, RESHARE_COMPLAINT_WINDOW_BLOCKS, RESHARE_SELFTEST_SIG_CTX,
            SIGNING_DISPUTE_WINDOW_BLOCKS,
        },
        dkg::ReplicaState,
        ring::Q,
        shamir::{setup_pairwise_prf_network, share_poly_vec},
        signer::evaluate_single_slot_shares,
    };
    use qtn_zk::{
        compute_subshare_commitment, decrypt_and_verify_subshare, encrypt_subshare_deterministic,
        prove_reshare_accumulate, prove_reshare_deal, ReshareAccStatement, ReshareAccWitness,
        ReshareDealStatement, ReshareDealWitness,
    };

    #[test]
    fn chaos_64_l1_13_l2_byzantine_faults_and_single_seed_determinism() {
        let seed = 0xC4A0_5064u64;
        let fixtures = build_chaos_fixtures(seed);
        let run_a = run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures);
        assert_eq!(run_a.l1_validator_count, 64);
        assert_eq!(run_a.l1_quorum_size, 43);
        assert_eq!(run_a.l1_faulty_wave1_count, 21);
        assert_eq!(run_a.l1_online_honest_final_count, 48);
        assert_eq!(run_a.l2_signer_count, 13);
        assert_eq!(run_a.l2_threshold, 9);
        assert!(run_a.final_height >= 4);
        assert_eq!(run_a.equivocator_slashed_uqtn, 500 * MICRO_QTN);
        assert_eq!(run_a.pairwise_forger_slashed_uqtn, 500 * MICRO_QTN);
        assert_eq!(run_a.dispute_exonerated_count, 1);
        assert!(run_a.cold_restarted_validator_height >= run_a.final_height);
        assert!(run_a.cold_restarted_mmr_proof_verified);
        assert!(run_a.zero_forks_verified);
        assert!(run_a.honest_bonds_untouched);

        // Single-seed reproducibility: running a second independent deterministic simulation
        // with the exact same seed MUST reproduce byte-identical Auditor state, finalized header
        // hash, V7 state root, and slashing balances!
        let run_b = run_64_l1_13_l2_byzantine_chaos_with_fixtures(seed, &fixtures);
        assert_eq!(
            run_a.auditor_state_digest, run_b.auditor_state_digest,
            "single-seed deterministic Auditor digest must match byte-for-byte"
        );
        assert_eq!(run_a, run_b);
    }

    #[test]
    fn chaos_13_l2_signers_malicious_reshare_dealing_and_compensated_sign_dispute_timeout_abort() {
        const N_L2: usize = 13;
        const T_L2: usize = 9;
        const BOND: u64 = 1_000 * MICRO_QTN;

        let seed = 0x1313_B220u64;
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (ica_tr, reps) =
            run_distributed_keygen("qtn-chaos-l2-lifecycle", T_L2, N_L2, &mut rng);
        let ica_tr = Box::new(ica_tr);

        let mut template = QtnGenesisTemplate::deterministic(
            DEFAULT_CHAIN_ID,
            seed ^ 0x55AA,
            1_750_000_000_000,
            BTreeMap::new(),
        );
        let mut chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: 1_750_000_000_000,
        };

        struct L2Node {
            id: NodeId,
            acct: AccountId,
            cid: String,
            sk: MlDsa65PrivateKey,
            fips_sk: ml_dsa_65::PrivateKey,
            kem_ek: Vec<u8>,
            kem_dk: Vec<u8>,
            nonce: u64,
        }
        let mut nodes: Vec<L2Node> = Vec::with_capacity(N_L2);
        let mut share_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut share_comms: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut members: BTreeMap<NodeId, AccountId> = BTreeMap::new();
        for i in 0..N_L2 {
            let id = (i + 1) as NodeId;
            let sk = MlDsa65PrivateKey::from_seed_bytes(seed_bytes(b"L2-LC-SK|", seed, id as u64));
            let fips_sk = ml_dsa_65::PrivateKey::try_from_bytes(*sk.raw_sk_bytes()).unwrap();
            let pk = sk.public_key();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, pk.as_array(), 0);
            let (ek, dk) = ml_kem_768::KG::keygen_from_seed(
                seed_bytes(b"L2-LC-KD|", seed, id as u64),
                seed_bytes(b"L2-LC-KZ|", seed, id as u64),
            );
            let ek_bytes = ek.into_bytes().to_vec();
            let dk_bytes = dk.into_bytes().to_vec();
            let cid = format!("l2-{id}");
            chain
                .apply_system_op(SystemOp::RegisterAccount {
                    account: acct,
                    add_bond_uqtn: BOND,
                    add_liquid_uqtn: 100 * MICRO_QTN,
                    credential: PasskeyCredential {
                        cred_id: cid.clone(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.as_array().to_vec().into(),
                    },
                    derivation_nonce: 0,
                    pq_lock: true,
                })
                .unwrap();
            chain.accounts.get_mut(&acct).unwrap().minted_gas = 500;
            chain.accounts.get_mut(&acct).unwrap().is_l2_signer = true;
            chain.total_gas_supply += 500;
            chain.l2_signers.insert(
                acct,
                L2SignerRegistration {
                    account: acct,
                    auth_pk: ByteArray::new(*pk.as_array()),
                    kem_ek: ByteBuf::from(ek_bytes.clone()),
                    endpoint_hint: format!("10.30.0.{id}:27656"),
                    registered_height: 0,
                    active: true,
                    key_lock_until_height: 0,
                },
            );
            let salt = seed_bytes(b"L2-LC-SALT|", seed, id as u64);
            let c_u64 = mldsa_share_to_u64(&reps[&id].s1_share);
            let comm = compute_share_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                1,
                id,
                &c_u64,
                &salt,
            )
            .unwrap();
            share_salts.insert(id, salt);
            share_comms.insert(id, comm);
            members.insert(id, acct);
            nodes.push(L2Node {
                id,
                acct,
                cid,
                sk,
                fips_sk,
                kem_ek: ek_bytes,
                kem_dk: dk_bytes,
                nonce: 1,
            });
        }

        let mut pairwise_comms: BTreeMap<(NodeId, NodeId), ByteArray<32>> = BTreeMap::new();
        for a in 1..=(N_L2 as NodeId) {
            for b in (a + 1)..=(N_L2 as NodeId) {
                let s = reps[&a].prf_book.peer_seed(b).unwrap();
                pairwise_comms.insert(
                    (a, b),
                    ByteArray::new(compute_pairwise_seed_commitment(
                        ThresholdKeySlot::Ica.tag_byte(),
                        1,
                        a,
                        b,
                        s,
                    )),
                );
            }
        }
        chain.committee_epochs.insert(
            ThresholdKeySlot::Ica,
            CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                threshold: T_L2,
                public_key_bytes: ByteBuf::from(ica_tr.pk_bytes.to_vec()),
                members,
                share_commitments: share_comms
                    .iter()
                    .map(|(&id, &c)| (id, ByteArray::new(c)))
                    .collect(),
                pair_versions: pairwise_comms.keys().map(|&k| (k, 1)).collect(),
                pairwise_seed_commitments: pairwise_comms,
                pending_reshare: None,
                active_signing_disputes: BTreeMap::new(),
            },
        );
        template.set_genesis_state_from_chain(&mut chain);
        let mut replay_follower = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        let mut recorded_blocks = Vec::new();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let mut cur_height = 0u64;
        let base_ts = 1_750_000_000_000u64;

        // Simplex heights are strictly contiguous (`SIMPLEX_LINKAGE`), so jumping over a
        // complaint / dispute window seals one empty block per skipped height first.
        let mut exec_block = |chain: &mut qtn_core::chain_kernel::QuantumTrustChain,
                              h: u64,
                              txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
            let mut seal = |chain: &mut qtn_core::chain_kernel::QuantumTrustChain,
                            bh: u64,
                            txs: Vec<qtn_core::chain_kernel::SignedPasskeyTx>| {
                let ts = base_ts + bh * SLOT_MS;
                let ent = seed_bytes(b"L2-LC-ENT|", seed, bh);
                let blk = chain
                    .execute_simplex_block(proposer, bh, ts, bh, ent, Vec::new(), txs)
                    .unwrap();
                recorded_blocks.push(blk);
            };
            for gap_h in chain.height.saturating_add(1)..h {
                seal(chain, gap_h, Vec::new());
            }
            seal(chain, h, txs);
        };

        // ---------------------------------------------------------------------
        // PHASE A: Malicious ReshareDealing (dealer #13 corrupts ML-KEM-768
        //          ciphertext for victim #1) -> FileReshareComplaint ->
        //          RespondReshareComplaint replay slashes #13 by 50%!
        // ---------------------------------------------------------------------
        let target_ids_12: Vec<NodeId> = (1..=12).collect();
        let target_members_12: BTreeMap<NodeId, AccountId> = target_ids_12
            .iter()
            .map(|&id| (id, nodes[(id - 1) as usize].acct))
            .collect();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .simulation_rotation_id(&chain.chain_id, 1, &target_members_12, T_L2)
            .unwrap();
        let propose_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Ica,
                target_members: target_members_12.clone(),
                new_threshold: T_L2,
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;

        let active_dealers_a: Vec<NodeId> = (1..=8).chain(std::iter::once(13)).collect();
        let mut bad_m_13 = [0u8; 32];
        let mut bad_ct_13 = Vec::new();
        let mut bad_sub_comm_13_1 = [0u8; 32];
        let mut bad_ct_dig_13_1 = [0u8; 32];
        let mut dealing_txs = vec![propose_tx];
        for &d_id in &active_dealers_a {
            let poly_s1 = share_poly_vec(&reps[&d_id].s1_share, T_L2, target_ids_12.len(), &mut rng);
            let mut sub_wit = BTreeMap::new();
            let mut sub_raw = BTreeMap::new();
            let mut sub_ba = BTreeMap::new();
            let mut ct_digs = BTreeMap::new();
            for &r_id in &target_ids_12 {
                let u = mldsa_share_to_u64(&poly_s1[&r_id]);
                let salt = seed_bytes(b"SUB-SALT-A|", seed ^ (d_id as u64), r_id as u64);
                let d_comm = compute_subshare_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    r_id,
                    &u,
                    &salt,
                )
                .unwrap();
                let m = seed_bytes(b"KEM-M-A|", seed ^ (d_id as u64), r_id as u64);
                let mut enc_u = u.clone();
                if d_id == 13 && r_id == 1 {
                    enc_u[0] = (enc_u[0] + 1) % Q as u64;
                }
                let (ct, dig) = encrypt_subshare_deterministic(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    r_id,
                    &d_comm,
                    &nodes[(r_id - 1) as usize].kem_ek,
                    &m,
                    &enc_u,
                    &salt,
                )
                .unwrap();
                if d_id == 13 && r_id == 1 {
                    bad_m_13 = m;
                    bad_ct_13 = ct;
                    bad_sub_comm_13_1 = d_comm;
                    bad_ct_dig_13_1 = dig;
                }
                sub_wit.insert(r_id, (u, salt));
                sub_raw.insert(r_id, d_comm);
                sub_ba.insert(r_id, ByteArray::new(d_comm));
                ct_digs.insert(r_id, ByteArray::new(dig));
            }
            let old_u64 = mldsa_share_to_u64(&reps[&d_id].s1_share);
            let proof = prove_reshare_deal(
                &ReshareDealStatement {
                    rotation_id: *rotation_id,
                    key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                    profile: ShareProfile::MlDsa65,
                    old_epoch: 1,
                    target_epoch: 2,
                    dealer_id: d_id,
                    target_threshold: T_L2,
                    old_commitment: &share_comms[&d_id],
                    subshare_commitments: &sub_raw,
                },
                &ReshareDealWitness {
                    old_share: &old_u64,
                    old_salt: &share_salts[&d_id],
                    subshares: &sub_wit,
                },
            )
            .unwrap();
            let n = &mut nodes[(d_id - 1) as usize];
            dealing_txs.push(sign_passkey_tx(
                n.acct,
                &n.cid,
                n.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub_ba,
                    ciphertext_digests: ct_digs,
                    deal_proof: ByteBuf::from(proof),
                },
                Some(&n.fips_sk),
                None,
            ));
            n.nonce += 1;
        }
        // Victim #1 locally decapsulates dealer #13's ciphertext and sees commitment verification fail!
        assert!(decrypt_and_verify_subshare(
            &rotation_id,
            ThresholdKeySlot::Ica.tag_byte(),
            ShareProfile::MlDsa65,
            2,
            13,
            1,
            &bad_sub_comm_13_1,
            &bad_ct_dig_13_1,
            &nodes[0].kem_dk,
            &bad_ct_13,
        )
        .is_err());

        dealing_txs.push(sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::FileReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: 13,
                receiver_id: 1,
            },
            Some(&nodes[0].fips_sk),
            None,
        ));
        nodes[0].nonce += 1;
        dealing_txs.push(sign_passkey_tx(
            nodes[12].acct,
            &nodes[12].cid,
            nodes[12].nonce,
            SystemPrimitivePayload::RespondReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                receiver_id: 1,
                kem_seed_m: ByteArray::new(bad_m_13),
                ciphertext_bytes: ByteBuf::from(bad_ct_13),
            },
            Some(&nodes[12].fips_sk),
            None,
        ));
        nodes[12].nonce += 1;

        cur_height += 1;
        exec_block(&mut chain, cur_height, dealing_txs);
        // SLASH_BPS_COMPLAINT_FAULT = 25% (2,500 bps) -> 750 QTN remaining.
        let expected_after_complaint = BOND - (BOND * 2_500 / 10_000);
        assert_eq!(
            chain.accounts[&nodes[12].acct].locked_bond_uqtn,
            expected_after_complaint
        );
        assert!(!chain.l2_signers[&nodes[12].acct].active);

        // ---------------------------------------------------------------------
        // PHASE B: Honest 9-of-13 -> 9-of-12 Resharing Convergence (Phases 1-4)
        //          with real Plonky3 ReshareDealAir + ReshareAccAir + SelfTest!
        // ---------------------------------------------------------------------
        let honest_dealers: Vec<NodeId> = (1..=9).collect();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .simulation_rotation_id(&chain.chain_id, 2, &target_members_12, T_L2)
            .unwrap();
        let propose2_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Ica,
                target_members: target_members_12.clone(),
                new_threshold: T_L2,
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;

        let mut deal2_txs = vec![propose2_tx];
        let mut received_subwits: BTreeMap<NodeId, BTreeMap<NodeId, (Vec<u64>, [u8; 32])>> =
            BTreeMap::new();
        let mut received_subcomms: BTreeMap<NodeId, BTreeMap<NodeId, [u8; 32]>> = BTreeMap::new();
        for &d_id in &honest_dealers {
            let poly_s1 = share_poly_vec(&reps[&d_id].s1_share, T_L2, target_ids_12.len(), &mut rng);
            let mut sub_wit = BTreeMap::new();
            let mut sub_raw = BTreeMap::new();
            let mut sub_ba = BTreeMap::new();
            let mut ct_digs = BTreeMap::new();
            for &r_id in &target_ids_12 {
                let u = mldsa_share_to_u64(&poly_s1[&r_id]);
                let salt = seed_bytes(b"SUB-SALT-B|", seed ^ (d_id as u64), r_id as u64);
                let d_comm = compute_subshare_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    r_id,
                    &u,
                    &salt,
                )
                .unwrap();
                let m = seed_bytes(b"KEM-M-B|", seed ^ (d_id as u64), r_id as u64);
                let (ct, dig) = encrypt_subshare_deterministic(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    r_id,
                    &d_comm,
                    &nodes[(r_id - 1) as usize].kem_ek,
                    &m,
                    &u,
                    &salt,
                )
                .unwrap();
                let (dec_u, dec_salt) = decrypt_and_verify_subshare(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    r_id,
                    &d_comm,
                    &dig,
                    &nodes[(r_id - 1) as usize].kem_dk,
                    &ct,
                )
                .unwrap();
                received_subwits
                    .entry(r_id)
                    .or_default()
                    .insert(d_id, (dec_u, dec_salt));
                received_subcomms
                    .entry(r_id)
                    .or_default()
                    .insert(d_id, d_comm);
                sub_wit.insert(r_id, (u, salt));
                sub_raw.insert(r_id, d_comm);
                sub_ba.insert(r_id, ByteArray::new(d_comm));
                ct_digs.insert(r_id, ByteArray::new(dig));
            }
            let old_u64 = mldsa_share_to_u64(&reps[&d_id].s1_share);
            let proof = prove_reshare_deal(
                &ReshareDealStatement {
                    rotation_id: *rotation_id,
                    key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                    profile: ShareProfile::MlDsa65,
                    old_epoch: 1,
                    target_epoch: 2,
                    dealer_id: d_id,
                    target_threshold: T_L2,
                    old_commitment: &share_comms[&d_id],
                    subshare_commitments: &sub_raw,
                },
                &ReshareDealWitness {
                    old_share: &old_u64,
                    old_salt: &share_salts[&d_id],
                    subshares: &sub_wit,
                },
            )
            .unwrap();
            let n = &mut nodes[(d_id - 1) as usize];
            deal2_txs.push(sign_passkey_tx(
                n.acct,
                &n.cid,
                n.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub_ba,
                    ciphertext_digests: ct_digs,
                    deal_proof: ByteBuf::from(proof),
                },
                Some(&n.fips_sk),
                None,
            ));
            n.nonce += 1;
        }
        cur_height += 1;
        exec_block(&mut chain, cur_height, deal2_txs);

        cur_height += RESHARE_COMPLAINT_WINDOW_BLOCKS + 1;
        let adv_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;
        exec_block(&mut chain, cur_height, vec![adv_tx]);

        let dealer_lams = lagrange_coefficients(&honest_dealers);
        let mut new_shares_e2: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
        let mut new_salts_e2: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut new_comms_e2: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut commit_txs = Vec::with_capacity(target_ids_12.len());
        for &r_id in &target_ids_12 {
            let mut acc_coeffs = vec![0u64; qtn_zk::MLDSA_COEFFS];
            for &d_id in &honest_dealers {
                let lam = dealer_lams[&d_id] as i64;
                let (sc, _) = &received_subwits[&r_id][&d_id];
                for c in 0..qtn_zk::MLDSA_COEFFS {
                    acc_coeffs[c] = mod_q(acc_coeffs[c] as i64 + lam * sc[c] as i64) as u64;
                }
            }
            let new_salt = seed_bytes(b"L2-E2-SALT|", seed, r_id as u64);
            let new_comm = compute_share_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                ShareProfile::MlDsa65,
                2,
                r_id,
                &acc_coeffs,
                &new_salt,
            )
            .unwrap();
            let acc_proof = prove_reshare_accumulate(
                &ReshareAccStatement {
                    rotation_id: *rotation_id,
                    key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                    profile: ShareProfile::MlDsa65,
                    target_epoch: 2,
                    receiver_id: r_id,
                    qualified_subshare_commitments: &received_subcomms[&r_id],
                    new_share_commitment: &new_comm,
                },
                &ReshareAccWitness {
                    qualified_subshares: &received_subwits[&r_id],
                    new_share: &acc_coeffs,
                    new_salt: &new_salt,
                },
            )
            .unwrap();
            new_shares_e2.insert(r_id, mldsa_share_from_u64(&acc_coeffs).unwrap());
            new_salts_e2.insert(r_id, new_salt);
            new_comms_e2.insert(r_id, new_comm);
            let n = &mut nodes[(r_id - 1) as usize];
            commit_txs.push(sign_passkey_tx(
                n.acct,
                &n.cid,
                n.nonce,
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    receiver_id: r_id,
                    new_share_commitment: ByteArray::new(new_comm),
                    acc_proof: ByteBuf::from(acc_proof),
                },
                Some(&n.fips_sk),
                None,
            ));
            n.nonce += 1;
        }
        cur_height += 1;
        exec_block(&mut chain, cur_height, commit_txs);

        // Phase 4 Self-Test: sign on-chain test_message_digest with NEW epoch-2 shares!
        let test_msg = *chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .test_message_digest;
        let mut new_prf_books = setup_pairwise_prf_network(target_ids_12.len(), &mut rng);
        let mut e2_reps: BTreeMap<NodeId, ReplicaState> = BTreeMap::new();
        for &r_id in &target_ids_12 {
            let s1_share = new_shares_e2[&r_id];
            e2_reps.insert(
                r_id,
                ReplicaState {
                    node_id: r_id,
                    s1_share,
                    s1_salt: new_salts_e2[&r_id],
                    prf_book: new_prf_books.remove(&r_id).unwrap(),
                },
            );
        }
        let mut tr2 = Box::new((*ica_tr).clone());
        tr2.threshold = T_L2;
        tr2.num_parties = target_ids_12.len();
        tr2.generation = 2;
        tr2.s1_poseidon_commitments = new_comms_e2.clone();

        let e2_qset: Vec<NodeId> = (1..=9).collect();
        let pre_e2 = qtn_mpc::ProfileP2NoncePreprocessor::new(ThresholdKeySlot::Ica.tag_byte());
        let mut selftest_sig = None;
        for try_bid in 1..=8u64 {
            let (st_pub, st_nonces) = pre_e2.generate_bundle(
                1900 + try_bid,
                &tr2,
                16,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
                &mut rng,
            );
            for slot in 0..st_pub.bundle_width {
                let shares: Vec<_> = e2_qset
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &tr2,
                            &e2_reps[&id],
                            &st_pub,
                            &st_nonces[&id],
                            &e2_qset,
                            slot,
                            &test_msg,
                            RESHARE_SELFTEST_SIG_CTX,
                        )
                        .unwrap()
                    })
                    .collect();
                if let Ok(Some(done)) = evaluate_single_slot_shares(
                    &tr2,
                    &st_pub,
                    &e2_qset,
                    slot,
                    &shares,
                    None,
                    None,
                    None,
                    &test_msg,
                    RESHARE_SELFTEST_SIG_CTX,
                ) {
                    selftest_sig = Some(done.signature);
                    break;
                }
            }
            if selftest_sig.is_some() {
                break;
            }
        }
        let valid_sig = selftest_sig.expect("epoch-2 9-of-12 committee must sign self-test");
        let act_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(valid_sig.to_vec()),
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;
        cur_height += 1;
        exec_block(&mut chain, cur_height, vec![act_tx]);
        assert_eq!(chain.committee_epochs[&ThresholdKeySlot::Ica].epoch, 2);

        // ---------------------------------------------------------------------
        // PHASE C: Full 9-of-12 Epoch-2 Compensated Signing Sabotage by #9 ->
        //          OpenSigningDispute -> ALL 8 Honest Signers (#1..=#8) prove
        //          Plonky3 SignDisputeAir -> Timeout FinalizeSigningDispute
        //          closes the dispute without a penalty.
        // ---------------------------------------------------------------------
        let disp_bundle = 2002u64;
        let tbs2 = b"qtn-chaos-epoch2-9of12-dispute";
        let (pub2, nonces2) = pre_e2.generate_bundle(
            disp_bundle,
            &tr2,
            1,
            NonceSamplingMode::UniformFipsBaseline,
            &mut rng,
        );
        let mut n2_salts: BTreeMap<NodeId, [u8; 32]> = BTreeMap::new();
        let mut n2_comms: BTreeMap<NodeId, ByteArray<32>> = BTreeMap::new();
        for &id in &e2_qset {
            let ns = seed_bytes(b"E2-NSALT|", seed, id as u64);
            let y_u64 = mldsa_share_to_u64(&nonces2[&id].y_shares[0]);
            let nc = compute_nonce_commitment(
                ThresholdKeySlot::Ica.tag_byte(),
                disp_bundle,
                id,
                0,
                &y_u64,
                &ns,
            )
            .unwrap();
            n2_salts.insert(id, ns);
            n2_comms.insert(id, ByteArray::new(nc));
        }
        let mut p2_shares: Vec<ThresholdSigShareBundle> = e2_qset
            .iter()
            .map(|&id| {
                let single = replica_create_single_slot_share(
                    &tr2,
                    &e2_reps[&id],
                    &pub2,
                    &nonces2[&id],
                    &e2_qset,
                    0,
                    tbs2,
                    b"",
                )
                .unwrap();
                ThresholdSigShareBundle {
                    node_id: id,
                    bundle_id: pub2.bundle_id,
                    masked_z_shares: vec![single.masked_z],
                }
            })
            .collect();

        let mut delta = [Poly::ZERO; L];
        delta[0].0[5] = 100_000;
        for j in 0..L {
            p2_shares[8].masked_z_shares[0][j] = p2_shares[8].masked_z_shares[0][j].add(&delta[j]);
        }
        let slot0_manifest2 = qtn_core::p2p_node::slot_nonce_manifest_digest(
            disp_bundle,
            0,
            &pub2.slots_w1_encoded[0],
            &n2_comms,
        );
        let wire2: Vec<WireSigShareBundle> = p2_shares
            .iter()
            .enumerate()
            .map(|(i, sh)| {
                WireSigShareBundle::from_signed(
                    sh,
                    &e2_qset,
                    tbs2,
                    &pub2.slots_w1_encoded,
                    &[*n2_comms[&sh.node_id]],
                    &[slot0_manifest2],
                    nodes[i].sk.raw_sk_bytes(),
                )
                .unwrap()
            })
            .collect();

        let open2_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id: disp_bundle,
                slot_idx: 0,
                signer_set: e2_qset.clone(),
                tbs_der: ByteBuf::from(tbs2.to_vec()),
                w1_encoded: ByteBuf::from(pub2.slots_w1_encoded[0].to_vec()),
                nonce_commitments: n2_comms.clone(),
                signed_bundles: wire2,
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;

        let mu2 = compute_mu(&tr2.tr, tbs2, b"");
        let ct2 = compute_c_tilde(&mu2, &pub2.slots_w1_encoded[0]);
        let cp2 = sample_in_ball(&ct2);
        let c2_u64: [u64; 256] = core::array::from_fn(|k| mod_q(cp2.0[k] as i64) as u64);
        let lams2 = lagrange_coefficients(&e2_qset);

        let mut disp_txs = vec![open2_tx];
        for idx in 0..8usize {
            let nid = (idx + 1) as NodeId;
            let pmap: BTreeMap<NodeId, [Poly; L]> = e2_qset
                .iter()
                .copied()
                .filter(|&peer| peer != nid)
                .map(|peer| {
                    (
                        peer,
                        e2_reps[&nid]
                            .prf_book
                            .derive_single_pair_slot_mask::<L>(
                                nid,
                                peer,
                                &e2_qset,
                                b"online-z-resp",
                                disp_bundle,
                                0,
                            )
                            .unwrap(),
                    )
                })
                .collect();
            let opening = WirePairwiseMaskOpening::from_signed(
                nid,
                disp_bundle,
                0,
                &e2_qset,
                &pmap,
                nodes[idx].sk.raw_sk_bytes(),
            )
            .unwrap();
            let mz = opening.sum_mask_z().unwrap();
            let inv_l = inv_mod_q(lams2[&nid]);
            let v_pub: [Poly; L] = core::array::from_fn(|j| {
                p2_shares[idx].masked_z_shares[0][j]
                    .sub(&mz[j])
                    .scale(inv_l)
            });
            let s_u64 = mldsa_share_to_u64(&new_shares_e2[&nid]);
            let y_u64 = mldsa_share_to_u64(&nonces2[&nid].y_shares[0]);
            let v_u64 = mldsa_share_to_u64(&v_pub);
            let prf = prove_sign_dispute(
                &SignDisputeStatement {
                    key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                    epoch: 2,
                    bundle_id: disp_bundle,
                    node_id: nid,
                    slot_idx: 0,
                    c_prime: &c2_u64,
                    v_pub: &v_u64,
                    share_commitment: &new_comms_e2[&nid],
                    nonce_commitment: &n2_comms[&nid],
                },
                &SignDisputeWitness {
                    share_coeffs: &s_u64,
                    share_salt: &new_salts_e2[&nid],
                    nonce_coeffs: &y_u64,
                    nonce_salt: &n2_salts[&nid],
                    quot_salt: &seed_bytes(b"E2-QSALT|", seed, nid as u64),
                },
            )
            .unwrap();
            let n = &mut nodes[idx];
            disp_txs.push(sign_passkey_tx(
                n.acct,
                &n.cid,
                n.nonce,
                SystemPrimitivePayload::RespondSigningDispute {
                    key_slot: ThresholdKeySlot::Ica,
                    bundle_id: disp_bundle,
                    slot_idx: 0,
                    node_id: nid,
                    pairwise_opening: opening,
                    sign_dispute_proof: ByteBuf::from(prf),
                },
                Some(&n.fips_sk),
                None,
            ));
            n.nonce += 1;
        }
        cur_height += 1;
        exec_block(&mut chain, cur_height, disp_txs);

        cur_height += SIGNING_DISPUTE_WINDOW_BLOCKS + 1;
        let fin_tx = sign_passkey_tx(
            nodes[0].acct,
            &nodes[0].cid,
            nodes[0].nonce,
            SystemPrimitivePayload::FinalizeSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id: disp_bundle,
                slot_idx: 0,
            },
            Some(&nodes[0].fips_sk),
            None,
        );
        nodes[0].nonce += 1;
        exec_block(&mut chain, cur_height, vec![fin_tx]);

        // No slashing for #9 on timeout alone,
        // #13 (malicious reshare dealer) = 25% (SLASH_BPS_COMPLAINT_FAULT);
        // ALL 11 honest L2 signers keep 100% of their bond!
        assert_eq!(chain.accounts[&nodes[8].acct].locked_bond_uqtn, BOND);
        assert!(chain.l2_signers[&nodes[8].acct].active);
        assert_eq!(
            chain.accounts[&nodes[12].acct].locked_bond_uqtn,
            expected_after_complaint
        );
        assert!(!chain.l2_signers[&nodes[12].acct].active);
        for (i, n) in nodes.iter().enumerate() {
            if i != 8 && i != 12 {
                assert_eq!(
                    chain.accounts[&n.acct].locked_bond_uqtn, BOND,
                    "honest L2 signer #{} bond must be untouched",
                    n.id
                );
            }
        }

        // Full deterministic replay_simplex_block reproduces every V7 state root & final header!
        for blk in &recorded_blocks {
            replay_follower.replay_simplex_block(blk).unwrap();
        }
        assert_eq!(replay_follower.height, chain.height);
        assert_eq!(
            replay_follower.last_block_header_hash,
            chain.last_block_header_hash
        );
        assert_eq!(replay_follower.aux_root(), chain.aux_root());
        assert_eq!(
            replay_follower.committee_epochs[&ThresholdKeySlot::Ica].epoch,
            2
        );
    }

    #[test]
    fn four_pillar_storage_survives_faulty_torn_writes_across_window_a_b_c_and_pruning() {
        use crate::signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, SignerVaultData};
        use crate::storage_engine::{ArchiveMode, FinalizedBlockArchive, StorageProfile};
        use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
        use commonware_utils::probability;
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes};
        use qtn_core::{
            chain_kernel::{PasskeyCredential, MICRO_QTN},
            mtc_plants::{
                encode_mtc_serial, leaf_or_mtc_cert_smt_key, CertLifecycleStatus, CtCertRecord,
                MtcCaTrack,
                MtcLogEntry, TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
            },
            state_delta::{acct_state_key, cert_state_key},
            system_ops::SystemOp,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let faults = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(0.5),
            mode: PartialWriteMode::Prefix,
        });
        let cfg = deterministic::Config::default()
            .with_seed(0xFA01_7002)
            .with_storage_fault_config(faults);

        // Aggressive pruning profile (`prune_interval_blocks = 2`, `retention_blocks = 2`) so
        // Window C `db.prune(db.sync_boundary())` + `BlockArchive::prune` execute repeatedly!
        let profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: 2,
            },
            prune_interval_blocks: 2,
        };

        let (alice_pk, alice_sk) = ml_dsa_65::KG::keygen_from_seed(&[0xA1; 32]);
        let alice_pk_bytes = alice_pk.into_bytes();
        let alice = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &alice_pk_bytes,
            0,
        );
        let (prop_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xB2; 32]);
        let prop_pk_bytes = prop_pk.into_bytes();
        let proposer = derive_account_id(
            CosePasskeyAlg::MlDsa65PostQuantum,
            &prop_pk_bytes,
            0,
        );

        let mut template = QtnGenesisTemplate::deterministic(
            qtn_core::chain_kernel::DEFAULT_CHAIN_ID,
            0x7700,
            1_750_000_000_000,
            BTreeMap::new(),
        );
        let mut genesis_chain = template
            .instantiate_chain(&template.genesis_snapshot)
            .unwrap();
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: alice,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 5_000 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "alice-0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pk_bytes.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        genesis_chain
            .apply_system_op(SystemOp::RegisterAccount {
                account: proposer,
                add_bond_uqtn: 1_000 * MICRO_QTN,
                add_liquid_uqtn: 50 * MICRO_QTN,
                credential: PasskeyCredential {
                    cred_id: "prop-0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: prop_pk_bytes.to_vec().into(),
                },
                derivation_nonce: 0,
                pq_lock: true,
            })
            .unwrap();
        template.set_genesis_state_from_chain(&mut genesis_chain);
        let genesis_digest: [u8; 32] = template
            .genesis_digest()
            .as_ref()
            .try_into()
            .expect("32-byte genesis digest");
        let ica_ski = genesis_chain.ica_ski;
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let mtc_entry = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_600_000,
                common_name: "window-b.qtn.network".into(),
                dns_sans: vec!["window-b.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x55; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let mtc_entry_tls = mtc_entry.encode().unwrap();
        let cert_serial = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
        let smt_key = leaf_or_mtc_cert_smt_key(&ica_ski, QTN_DEFAULT_PEN, &cert_serial);

        // =========================================================================
        // Crash 1 (Window A): Commit Block #1 cleanly, then write Block #2 into
        // BlockMmb + CtMmb + BlockArchive and cut power BEFORE QtnStateDb::commit!
        // Also run L2 SignerVault alongside with an unsynced tail frame on crash.
        // =========================================================================
        let ((b1_hdr, b1_state_root), ckpt1) =
            deterministic::Runner::new(cfg).start_and_recover(|context| {
                let template = template.clone();
                let alice_sk = alice_sk.clone();
                let cert_serial = cert_serial.clone();
                let mtc_entry_tls = mtc_entry_tls.clone();
                async move {
                    let seeded_genesis_chain = template
                        .instantiate_chain(&template.genesis_snapshot)
                        .unwrap();
                    let mut store = QtnStorageEngine::open(
                        context.child("store_r1"),
                        "faulty-val",
                        commonware_parallel::Sequential,
                        profile,
                    )
                    .await
                    .unwrap();
                    store
                        .seed_genesis_if_empty(&seeded_genesis_chain, genesis_digest)
                        .await
                        .unwrap();

                    let signer_data = SignerVaultData::generate_fresh(
                        1,
                        ThresholdKeySlot::Ica,
                        1,
                        vec![31u64; 1280],
                        vec![13u64; 1536],
                        BTreeMap::new(),
                    );
                    let mut vault = IsolatedSignerVault::create_with_rounds(
                        context.child("signer_r1"),
                        "faulty-l2-signer",
                        signer_data,
                        b"faulty-pass",
                        40,
                    )
                    .await
                    .unwrap();
                    vault.consume_bundle(1001).await.unwrap();

                    let mut chain = template
                        .instantiate_chain(&template.genesis_snapshot)
                        .unwrap();
                    let tx1 = sign_passkey_tx(
                        alice,
                        "alice-0",
                        1,
                        SystemPrimitivePayload::BurnQtnForGas {
                            recipient: alice,
                            gas_amount: 20,
                            max_burn_uqtn: 5 * MICRO_QTN,
                        },
                        Some(&alice_sk),
                        None,
                    );
                    let prep1 = chain
                        .prepare_simplex_block(
                            proposer,
                            1,
                            1_750_000_002_000,
                            1,
                            [0x11; 32],
                            vec![],
                            vec![tx1],
                        )
                        .unwrap();
                    let (tok1, comm1) = store
                        .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                        .await
                        .unwrap();
                    let (blk1, delta1) = chain
                        .finalize_prepared_simplex_block(prep1, Some(comm1))
                        .unwrap();
                    let d1 = [0xD1; 32];
                    store
                        .register_speculative_block(tok1, d1, blk1.header_hash())
                        .unwrap();
                    let sum1 = store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk1,
                                simplex_digest: d1,
                                simplex_block: b"cbor-blk-1",
                                certificate: b"cert-1",
                                certified_digest: d1,
                            },
                            &delta1,
                        )
                        .await
                        .unwrap();

                    // Now build the real finalized Block #2 (with a CT cert record) and crash in
                    // Window A (after BlockMmb + CtMmb + BlockArchive synced, BEFORE QtnStateDb::commit)!
                    let ct_rec = CtCertRecord {
                        serial_bytes: cert_serial.clone().into(),
                        subject_dn: "CN=window-b.qtn.network".into(),
                        spki_sha256: ByteArray::new([0x55; 32]),
                        logged_at_height: 2,
                        updated_at_height: 2,
                        expires_at_height: 300_002,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: 0,
                    };
                    let prep2 = chain
                        .prepare_simplex_block(
                            proposer,
                            2,
                            1_750_000_004_000,
                            2,
                            [0x23; 32],
                            vec![SystemOp::AppendMtcLogEntry {
                                track: track_a,
                                expected_log_number: 1,
                                expected_index: 0,
                                entry_tls: ByteBuf::from(mtc_entry_tls),
                                record_key: ByteArray::new(smt_key),
                                height: 2,
                                record: ct_rec,
                                owner: alice,
                            }],
                            vec![],
                        )
                        .unwrap();
                    let (_tok2, comm2) = store
                        .prepare_speculative_block(d1, 2, prep2.state_delta())
                        .await
                        .unwrap();
                    let (blk2_uncommitted, delta2) = chain
                        .finalize_prepared_simplex_block(prep2, Some(comm2))
                        .unwrap();
                    store
                        .simulate_window_a_partial_commit(
                            FinalizedBlockArchive {
                                ledger_block: &blk2_uncommitted,
                                simplex_digest: [0xD2; 32],
                                simplex_block: b"cbor-blk-2",
                                certificate: b"cert-2",
                                certified_digest: [0xD2; 32],
                            },
                            &delta2,
                        )
                        .await
                        .unwrap();
                    assert_eq!(store.block_mmb_leaves(), 2);
                    assert_eq!(store.ct_mmb_leaves(), 1);
                    // Window-A visibility wall: uncommitted height #2 must remain invisible!
                    assert!(store.get_block_record(2).await.unwrap().is_none());
                    assert!(store
                        .get_block_record_by_simplex_digest(&[0xD2; 32])
                        .await
                        .unwrap()
                        .is_none());

                    // Unsynced L2 WAL frame right before power loss:
                    let _ = vault
                        .append_unsynced_frame_for_fault_test(
                            ConsumedNonceFrame::mldsa_bundle_slot(
                                ThresholdKeySlot::Ica,
                                1,
                                2002,
                                0,
                                [0xAA; 7],
                            ),
                        )
                        .await;

                    (blk1.header_hash(), sum1.state_root)
                }
            });

        // =========================================================================
        // Crash 2 (Window B + Window C Pruning): Reopen after Window A crash!
        // `QtnStorageEngine::open` must truncate `BlockMmb` (2 -> 1) and `CtMmb` (1 -> 0)
        // back to Block #1, then cleanly commit real Blocks #2, #3 (triggers pruning!),
        // and execute Block #4 into Window B (`QtnStateDb::commit` durable, `HeadMeta` unsynced).
        // =========================================================================
        let (b4_expected_root, ckpt2) =
            deterministic::Runner::from(ckpt1).start_and_recover(|context| {
                context.storage_fault_config().write().write_rate = Some(WriteConfig {
                    failure_rate: probability!(0.0),
                    retention_rate: probability!(0.4),
                    mode: PartialWriteMode::Subset,
                });
                let template = template.clone();
                let cert_serial = cert_serial.clone();
                let mtc_entry_tls = mtc_entry_tls.clone();
                async move {
                    let mut store = QtnStorageEngine::open(
                        context.child("store_r2"),
                        "faulty-val",
                        commonware_parallel::Sequential,
                        profile,
                    )
                    .await
                    .unwrap();

                    // Window A verification: uncommitted MMB leaves were truncated back to Block #1
                    // and uncommitted Block #2 stays hidden behind the visibility wall!
                    assert_eq!(store.committed_height(), 1);
                    assert_eq!(store.block_mmb_leaves(), 1);
                    assert_eq!(store.ct_mmb_leaves(), 0);
                    assert_eq!(store.state_root(), b1_state_root);
                    assert!(store.get_block_record(2).await.unwrap().is_none());
                    assert!(store
                        .get_block_record_by_simplex_digest(&[0xD2; 32])
                        .await
                        .unwrap()
                        .is_none());

                    // L2 SignerVault verification: durable bundle 1001 is still tombstoned!
                    let mut vault = IsolatedSignerVault::open_with_rounds(
                        context.child("signer_r2"),
                        "faulty-l2-signer",
                        b"faulty-pass",
                        40,
                    )
                    .await
                    .unwrap();
                    assert!(vault.is_bundle_consumed(1001));
                    assert!(vault.consume_bundle(1001).await.is_err());
                    vault.consume_bundle(1002).await.unwrap();

                    let mut chain = template
                        .instantiate_chain(&template.genesis_snapshot)
                        .unwrap();
                    let anchor1 = store.restore_chain_state(&mut chain).await.unwrap().unwrap();
                    assert_eq!(anchor1.height, 1);
                    assert_eq!(*anchor1.header_hash, b1_hdr);

                    // Commit Block #2 (with CT cert record; triggers prune_interval_blocks = 2!)
                    let ct_rec = CtCertRecord {
                        serial_bytes: cert_serial.clone().into(),
                        subject_dn: "CN=window-b.qtn.network".into(),
                        spki_sha256: ByteArray::new([0x55; 32]),
                        logged_at_height: 2,
                        updated_at_height: 2,
                        expires_at_height: 300_002,
                        status: CertLifecycleStatus::Active,
                        expires_at_unix_secs: 0,
                    };
                    let prep2 = chain
                        .prepare_simplex_block(
                            proposer,
                            2,
                            1_750_000_004_000,
                            2,
                            [0x23; 32],
                            vec![SystemOp::AppendMtcLogEntry {
                                track: track_a,
                                expected_log_number: 1,
                                expected_index: 0,
                                entry_tls: ByteBuf::from(mtc_entry_tls),
                                record_key: ByteArray::new(smt_key),
                                height: 2,
                                record: ct_rec,
                                owner: alice,
                            }],
                            vec![],
                        )
                        .unwrap();
                    let (tok2, comm2) = store
                        .prepare_speculative_block([0xD1; 32], 2, prep2.state_delta())
                        .await
                        .unwrap();
                    let (blk2, delta2) = chain
                        .finalize_prepared_simplex_block(prep2, Some(comm2))
                        .unwrap();
                    let d2 = [0xD2; 32];
                    store
                        .register_speculative_block(tok2, d2, blk2.header_hash())
                        .unwrap();
                    // Conflicting digest at height #2 must be rejected loudly without poisoning!
                    let mismatch = store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk2,
                                simplex_digest: [0xEE; 32],
                                simplex_block: b"conflicting-blk-2",
                                certificate: b"cert-bad",
                                certified_digest: [0xEE; 32],
                            },
                            &delta2,
                        )
                        .await
                        .unwrap_err();
                    assert!(mismatch.contains("WINDOW_A_ARCHIVE_MISMATCH"), "{mismatch}");
                    assert!(!store.is_poisoned());
                    // Replaying the matching finalized Block #2 succeeds cleanly and exposes #2!
                    store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk2,
                                simplex_digest: d2,
                                simplex_block: b"cbor-blk-2",
                                certificate: b"cert-2",
                                certified_digest: d2,
                            },
                            &delta2,
                        )
                        .await
                        .unwrap();
                    let rec2 = store.get_block_record(2).await.unwrap().unwrap();
                    assert_eq!(*rec2.simplex_digest, d2);
                    assert_eq!(rec2.simplex_block.as_slice(), b"cbor-blk-2");
                    let rec2_by_d = store
                        .get_block_record_by_simplex_digest(&d2)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(rec2_by_d, rec2);

                    // Commit Block #3 (revokes cert!)
                    let prep3 = chain
                        .prepare_simplex_block(
                            proposer,
                            3,
                            1_750_000_006_000,
                            3,
                            [0x33; 32],
                            vec![SystemOp::RevokeCertRecord {
                                record_key: ByteArray::new(smt_key),
                                height: 3,
                                reason_code: 1,
                                revocation_utc: "261210000000Z".into(),
                            }],
                            vec![],
                        )
                        .unwrap();
                    let (tok3, comm3) = store
                        .prepare_speculative_block(d2, 3, prep3.state_delta())
                        .await
                        .unwrap();
                    let (blk3, delta3) = chain
                        .finalize_prepared_simplex_block(prep3, Some(comm3))
                        .unwrap();
                    let d3 = [0xD3; 32];
                    store
                        .register_speculative_block(tok3, d3, blk3.header_hash())
                        .unwrap();
                    store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk3,
                                simplex_digest: d3,
                                simplex_block: b"cbor-blk-3",
                                certificate: b"cert-3",
                                certified_digest: d3,
                            },
                            &delta3,
                        )
                        .await
                        .unwrap();

                    // Commit Block #4 into Window B (`QtnStateDb::commit` durable, `HeadMeta` still at #3)!
                    let prep4 = chain
                        .prepare_simplex_block(
                            proposer,
                            4,
                            1_750_000_008_000,
                            4,
                            [0x44; 32],
                            vec![],
                            vec![],
                        )
                        .unwrap();
                    let (_, comm4) = store
                        .prepare_speculative_block(d3, 4, prep4.state_delta())
                        .await
                        .unwrap();
                    let (blk4, delta4) = chain
                        .finalize_prepared_simplex_block(prep4, Some(comm4))
                        .unwrap();
                    store
                        .simulate_window_b_commit_without_head_meta_sync(
                            FinalizedBlockArchive {
                                ledger_block: &blk4,
                                simplex_digest: [0xD4; 32],
                                simplex_block: b"cbor-blk-4",
                                certificate: b"cert-4",
                                certified_digest: [0xD4; 32],
                            },
                            &delta4,
                        )
                        .await
                        .unwrap()
                }
            });

        // =========================================================================
        // Final Recovery: Reopen after Window B torn-write crash and verify 100%
        // alignment across all 4 pillars at Height #4 + KeyValueProof & ExclusionProof!
        // =========================================================================
        deterministic::Runner::from(ckpt2).start(|context| {
            *context.storage_fault_config().write() = FaultConfig::default();
            let template = template.clone();
            async move {
                let store = QtnStorageEngine::open(
                    context.child("store_r3"),
                    "faulty-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();

                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                let anchor = store.restore_chain_state(&mut chain).await.unwrap().unwrap();

                // Window B roll-forward: zero data loss, all 4 pillars aligned at Height #4!
                assert_eq!(anchor.height, 4);
                assert_eq!(chain.height, 4);
                assert_eq!(*anchor.simplex_digest, [0xD4; 32]);
                assert_eq!(store.state_root(), b4_expected_root);
                assert_eq!(store.block_mmb_leaves(), 4);
                assert_eq!(store.ct_mmb_leaves(), 1); // 1 MTC issuance log entry; revocation lives in QtnStateDb CERT!
                assert_eq!(
                    chain.cert_registry.root(),
                    <[u8; 32]>::from(store.ct_mmb_root().unwrap())
                );
                let mtc_proof = store.prove_mtc_inclusion_anchored(track_a, 0).await.unwrap();
                assert_eq!(
                    mtc_proof
                        .verify_against_ct_root(&anchor.ct_mmb_root)
                        .unwrap(),
                    mtc_entry
                );

                // KeyValueProof for Alice's account & revoked certificate:
                let alice_key = acct_state_key(&alice);
                let (root, alice_proof) = store.prove_state_key(&alice_key).await.unwrap();
                assert_eq!(root, b4_expected_root);
                assert!(alice_proof.verify(&alice_key, &root).unwrap().is_some());

                let c_key = cert_state_key(&smt_key);
                let (_, cert_proof) = store.prove_state_key(&c_key).await.unwrap();
                assert!(cert_proof.verify(&c_key, &root).unwrap().is_some());
                let cert_state = store.get_cert_state(&smt_key).await.unwrap().unwrap();
                assert!(matches!(
                    cert_state.record.status,
                    CertLifecycleStatus::Revoked { reason_code: 1 }
                ));

                // ExclusionProof for a never-issued certificate serial:
                let missing_cert_key = cert_state_key(&[0x99; 32]);
                let (_, excl_proof) = store.prove_state_key(&missing_cert_key).await.unwrap();
                assert!(excl_proof.verify(&missing_cert_key, &root).unwrap().is_none());

                // BlockMmb inclusion proof for Block #4 (`leaf_idx = 3`):
                let b4_rec = store.get_block_record(4).await.unwrap().unwrap();
                let b4_hdr = hex::decode(&b4_rec.summary.header_hash_hex).unwrap();
                let b4_mmb_proof = store.prove_block_inclusion(3).await.unwrap();
                let b4_mmb_root = store.block_mmb_root().unwrap();
                assert!(
                    QtnStorageEngine::<deterministic::Context>::verify_mmb_inclusion(
                        &b4_mmb_proof,
                        3,
                        &b4_hdr,
                        &b4_mmb_root,
                    )
                );

                // L2 SignerVault zero nonce reuse across both crashes:
                let mut vault = IsolatedSignerVault::open_with_rounds(
                    context.child("signer_r3"),
                    "faulty-l2-signer",
                    b"faulty-pass",
                    40,
                )
                .await
                .unwrap();
                assert!(vault.is_bundle_consumed(1001));
                assert!(vault.is_bundle_consumed(1002));
                assert!(vault.consume_bundle(1001).await.is_err());
                assert!(vault.consume_bundle(1002).await.is_err());
            }
        });
    }

    #[test]
    fn four_pillar_storage_survives_nonzero_write_failure_rate_without_panicking() {
        use crate::storage_engine::{
            ArchiveMode, FinalizedBlockArchive, QtnStorageEngine, StorageProfile,
        };
        use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};

        let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x61; 32]).public_key();
        let proposer = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0);
        let template = QtnGenesisTemplate::deterministic(
            "qtn-io-fault-sim",
            0xF00D_7777,
            1_750_000_000_000,
            BTreeMap::from([(val_pk, proposer)]),
        );
        let genesis_digest: [u8; 32] = template.genesis_digest().as_ref().try_into().unwrap();
        let profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: 16,
            },
            prune_interval_blocks: 2,
        };

        let cfg = deterministic::Config::default()
            .with_seed(0xF00D_8888)
            .with_storage_fault_config(FaultConfig::default());
        let (b1_root, ckpt) = deterministic::Runner::new(cfg).start_and_recover(|context| {
            let template = template.clone();
            async move {
                let mut store = QtnStorageEngine::open(
                    context.child("io_run1"),
                    "io-fault-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();
                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                store
                    .seed_genesis_if_empty(&chain, genesis_digest)
                    .await
                    .unwrap();

                // Commit Block #1 cleanly before injecting I/O faults.
                let prep1 = chain
                    .prepare_simplex_block(
                        proposer,
                        1,
                        1_750_000_002_000,
                        1,
                        [0x11; 32],
                        vec![],
                        vec![],
                    )
                    .unwrap();
                let (tok1, c1) = store
                    .prepare_speculative_block(genesis_digest, 1, prep1.state_delta())
                    .await
                    .unwrap();
                let (blk1, delta1) = chain
                    .finalize_prepared_simplex_block(prep1, Some(c1))
                    .unwrap();
                let d1 = [0xA1; 32];
                store
                    .register_speculative_block(tok1, d1, blk1.header_hash())
                    .unwrap();
                let sum1 = store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk1,
                            simplex_digest: d1,
                            simplex_block: b"blk-1",
                            certificate: b"cert-1",
                            certified_digest: d1,
                        },
                        &delta1,
                    )
                    .await
                    .unwrap();

                // Inject 100% write failure_rate and attempt Block #2 commit.
                let prep2 = chain
                    .prepare_simplex_block(
                        proposer,
                        2,
                        1_750_000_004_000,
                        2,
                        [0x22; 32],
                        vec![],
                        vec![],
                    )
                    .unwrap();
                let (blk2, delta2) = chain.finalize_prepared_simplex_block(prep2, None).unwrap();
                *context.storage_fault_config().write() =
                    FaultConfig::default().write(WriteConfig {
                        failure_rate: probability!(1.0),
                        retention_rate: probability!(0.0),
                        mode: PartialWriteMode::Subset,
                    });
                let err = store
                    .commit_block(
                        FinalizedBlockArchive {
                            ledger_block: &blk2,
                            simplex_digest: [0xA2; 32],
                            simplex_block: b"blk-2",
                            certificate: b"cert-2",
                            certified_digest: [0xA2; 32],
                        },
                        &delta2,
                    )
                    .await
                    .unwrap_err();
                assert!(
                    store.is_poisoned(),
                    "write fault during commit_block must poison store cleanly (err={err})"
                );
                // Follow-up calls on the poisoned store MUST return Err instead of panicking!
                let follow_err = store.sync().await.unwrap_err();
                assert!(
                    follow_err.contains("STORAGE_ENGINE_POISONED"),
                    "expected STORAGE_ENGINE_POISONED, got: {follow_err}"
                );
                assert!(store.prove_state_key(&[0u8; 32]).await.is_err());
                sum1.state_root
            }
        });

        // Clear faults and reopen cleanly: durable Block #1 survived intact!
        deterministic::Runner::from(ckpt).start(|context| {
            *context.storage_fault_config().write() = FaultConfig::default();
            let template = template.clone();
            async move {
                let reopened = QtnStorageEngine::open(
                    context.child("io_run2"),
                    "io-fault-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();
                assert!(!reopened.is_poisoned());
                assert_eq!(reopened.committed_height(), 1);
                assert_eq!(reopened.state_root(), b1_root);
                let mut chain = template
                    .instantiate_chain(&template.genesis_snapshot)
                    .unwrap();
                let anchor = reopened
                    .restore_chain_state(&mut chain)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(anchor.height, 1);
                assert_eq!(chain.height, 1);
            }
        });
    }

    /// Lightweight 16 GB-safe V3 end-to-end Byzantine chaos suite (`W5.1`):
    /// - **Scenario 1 (`f` Silent / Crashed L2 Signers -> 1-Retry Automatic Exclusion & `0` False Slashing)**:
    ///   `f = 2` silent signers in a `3-of-5` committee (`ML-DSA-65` + Module-MP12 `PQ-vetKD`) trigger
    ///   `ExcludeSilent` on attempt 0, automatically switch to the live `3-of-5` quorum on retry #1,
    ///   emit valid `ML-DSA-65` signatures & offline-decryptable `PQ-vetKD` identity keys, and inflict
    ///   **`0` false slashing** on any signer.
    /// - **Scenario 2 (`f` Active Byzantine Signers -> `0` Secret Leakage & 100% Accurate On-Chain Slashing)**:
    ///   (a) Active AEAD broadcast equivocation (`EchoTranscriptHasher` divergence) freezes BEFORE
    ///       `OpenWinner` (`0` `z` opened) and attributes `ThresholdDisputeEvidence::Equivocation`;
    ///   (b) Active MPC share poisoning is caught privately inside the in-MPC carry-envelope / SPDZ
    ///       MAC gate (`0` `z` opened) and attributes `ThresholdDisputeEvidence::InvalidShare`;
    ///   (c) Poisoned Module-MP12 `PQ-vetKD` encrypted share is rejected by `VetKdExtractShareAir`
    ///       and slashed 50% on-chain via `ReportThresholdFraud(InvalidVetKdShareProof)` while all
    ///       honest bonds stay 100% untouched;
    ///   (d) Track A Standalone MTC missing a 2nd independent Mirror Cosigner is deterministically
    ///       rejected by the clock-anchored 12-step `verify_mtc_certificate` verifier.
    /// - **Scenario 3 (`commonware_storage::faulty` Torn-Write & Power-Loss Restart)**:
    ///   Dual-track (`Track A log=1` + `Track B log=0x8001`) `QtnStorageEngine` + 128-byte
    ///   `IsolatedSignerVault` `fixed::Journal` WAL survive partial writes (`PartialWriteMode::Subset`)
    ///   and Window-A crash recovery with 100% state/MMB/`C2SP mtc-tlog` tile consistency and zero
    ///   `ML-DSA-65` bundle or `PQ-vetKD` session reuse.
    #[test]
    fn v3_lightweight_byzantine_chaos_silent_exclusion_active_slashing_and_faulty_mtc_wal_recovery()
    {
        use crate::mtc_tiled_store::{MtcMirrorCosignerNode, MtcPendingLogBatch, MtcTiledLogStore};
        use crate::signer_vault::{ConsumedNonceFrame, IsolatedSignerVault, SignerVaultData};
        use crate::storage_engine::{
            ArchiveMode, FinalizedBlockArchive, QtnStorageEngine, StorageProfile,
        };
        use commonware_runtime::deterministic::{FaultConfig, PartialWriteMode, WriteConfig};
        use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Verifier as DsaVerifier};
        use qtn_core::{
            chain_kernel::{
                compute_kernel_vetkd_scope, sign_passkey_tx_for_chain, MIN_L2_SIGNER_BOND_UQTN,
            },
            committee::compute_vetkd_share_commitment,
            mtc_plants::{
                build_tbs_certificate_log_entry, build_unsigned_mtc_ca_certificate_der,
                encode_mtc_serial, sign_cosigned_subtree_mldsa44,
                verify_mtc_certificate, CertLifecycleStatus, CosignedSubtree, CtCertRecord,
                MtcCaCertificateParams, MtcCaTrack, MtcCosignature, MtcCosignerPolicy,
                MtcCosignerSigAlg, MtcLeafCertParams, MtcLogEntry, MtcVerifierContext,
                MtcVerifyError, TbsCertLogEntryParams, TrustAnchorId, DER_ALG_ID_ML_DSA_65,
                MTC_MIN_SERIAL, QTN_DEFAULT_PEN, TRACK_A_MAX_CERT_LIFETIME_SECS,
                TRACK_A_MAX_SERIAL, TRACK_A_SHORTLIVED_LIFETIME_SECS, TRACK_B_INITIAL_LOG_NUMBER,
            },
            p2p_node::sign_threshold_vote,
            pq_vetkd::{
                client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
                protocol::{Contribution, Session, ShareInput},
                run_pq_vetkd_dkg_with_ids,
            },
            shamir::PairwisePrfBook,
            stash::PRESIG_BUNDLE_SLOTS_V3,
            threshold::{Accounting, Action, Command, Id, Roster, Votes},
            threshold_history::{EvidenceRecord, FraudEvidence},
            x509::DistinguishedName,
        };
        use qtn_mpc::{
            aead_channel::verify_broadcast_equivocation_evidence, run_aead_online_sign_attempt,
            run_aead_online_sign_with_fault_isolation, run_profile_p2_dkg_for_ids,
            OnlineFaultInjection, ProfileP2NoncePreprocessor, SignAttemptOutcome,
            ThresholdDisputeEvidence,
        };
        use qtn_zk::{threshold::hash, vetkd_air::pair};
        use rand::RngExt;
        use std::collections::BTreeSet;
        use zeroize::Zeroizing;

        let mut rng = ChaCha20Rng::seed_from_u64(0x5150_2026);
        let committee_ids = [1u32, 2, 3, 4, 5]; // 3-of-5 (`f = 2`, lightweight `< 200 MB` RAM)
        let dkg =
            run_profile_p2_dkg_for_ids("qtn-v3-chaos-3of5", 2, 3, &committee_ids, &mut rng)
                .unwrap();
        let pre = ProfileP2NoncePreprocessor::new(2);
        let mut bundles = Vec::with_capacity(8);
        for b_id in 501..=508u64 {
            let out = pre
                .generate_bundle_with_commitments(
                    b_id,
                    &dkg.transcript,
                    PRESIG_BUNDLE_SLOTS_V3,
                    NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
                    &mut rng,
                )
                .unwrap();
            bundles.push((out.public_bundle, out.replica_shares));
        }

        // =====================================================================
        // Scenario 1A: `f = 2` Silent L2 Signers (`{1, 2}`) during Threshold
        // Signing -> Automatic 1-Retry `ExcludeSilent` + `0` False Slashing!
        // =====================================================================
        let msg = b"v3-chaos-threshold-x509-tbs";
        let ctx = b"qtn-v3-chaos";
        let silent_faults = OnlineFaultInjection {
            silent_nodes: BTreeSet::from([1u32, 2u32]),
            ..Default::default()
        };
        let (sign_outcome, excluded_silent) = run_aead_online_sign_with_fault_isolation(
            "qtn-v3-chaos",
            1,
            &dkg.transcript,
            &dkg.replicas,
            &bundles[0..3],
            &committee_ids,
            msg,
            ctx,
            &silent_faults,
            Duration::from_millis(80),
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(
            excluded_silent,
            BTreeSet::from([1u32, 2u32]),
            "both silent nodes {{1, 2}} must be excluded within 1 retry without slashing"
        );
        let SignAttemptOutcome::Signed(comb_sig, rep) = sign_outcome else {
            panic!("expected Signed after 1 retry excluding silent peers, got {sign_outcome:?}");
        };
        assert_eq!(rep.opened_z_slots, 1);
        let group_pk = ml_dsa_65::PublicKey::try_from_bytes(dkg.transcript.pk_bytes).unwrap();
        assert!(group_pk.verify(msg, &comb_sig.signature, ctx));

        // =====================================================================
        // Scenario 2A & 2B: Active Broadcast Equivocation & Active Share
        // Poisoning -> `0` Secret / Rejected-`z` Leakage & Exact Attribution!
        // =====================================================================
        let active_quorum = [3u32, 4, 5];
        let mut ident_seeds = BTreeMap::new();
        let mut pks_for_verify = BTreeMap::new();
        for &id in &active_quorum {
            let s_auth = [id as u8 + 0x40; 32];
            let s_kem = [id as u8 + 0x50; 64];
            let ident =
                qtn_mpc::aead_channel::MpcPeerPrivateIdentity::from_seeds(id, &s_auth, &s_kem);
            pks_for_verify.insert(id, ident.auth_pk);
            ident_seeds.insert(id, (s_auth, s_kem));
        }
        let equiv_fault = OnlineFaultInjection {
            equivocating_nodes: BTreeSet::from([4u32]),
            ..Default::default()
        };
        let mut equiv_evidence = None;
        for (attempt_idx, (pub_b, sh_b)) in bundles[3..7].iter().enumerate() {
            let equiv_idents: BTreeMap<_, _> = active_quorum
                .iter()
                .map(|&id| {
                    let (sa, sk) = ident_seeds[&id];
                    (
                        id,
                        qtn_mpc::aead_channel::MpcPeerPrivateIdentity::from_seeds(id, &sa, &sk),
                    )
                })
                .collect();
            let (equiv_out, equiv_wal) =
                qtn_mpc::online::run_aead_online_sign_attempt_with_identities(
                    "qtn-v3-chaos",
                    1,
                    attempt_idx as u8,
                    &dkg.transcript,
                    &dkg.replicas,
                    pub_b,
                    sh_b,
                    &active_quorum,
                    Some(equiv_idents),
                    msg,
                    ctx,
                    &equiv_fault,
                    Duration::from_millis(200),
                    Duration::ZERO,
                )
                .unwrap();
            // Zero `OpenWinnerSlot` WAL event -> `0` winning or rejected `z` shares ever opened!
            assert!(equiv_wal.values().all(|events| !events
                .iter()
                .any(|ev| matches!(ev, qtn_mpc::OnlineWalEvent::OpenWinnerSlot { .. }))));
            match equiv_out {
                SignAttemptOutcome::AllSlotsRejected { .. } => continue,
                SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::Equivocation {
                    culprit,
                    frame_a,
                    frame_b,
                }) => {
                    equiv_evidence = Some((culprit, frame_a, frame_b));
                    break;
                }
                other => panic!("expected Equivocation dispute evidence, got {other:?}"),
            }
        }
        let (eq_culprit, frame_a, frame_b) =
            equiv_evidence.expect("expected Equivocation across 4 independent 16-slot bundles");
        assert_eq!(eq_culprit, 4);
        assert_ne!(frame_a.payload_sha3, frame_b.payload_sha3);
        assert_eq!(
            verify_broadcast_equivocation_evidence(&frame_a, &frame_b, &pks_for_verify),
            Some(4)
        );

        let poison_fault = OnlineFaultInjection {
            share_poisoning_nodes: BTreeSet::from([5u32]),
            ..Default::default()
        };
        let (poison_out, poison_wal) = run_aead_online_sign_attempt(
            "qtn-v3-chaos",
            1,
            0,
            &dkg.transcript,
            &dkg.replicas,
            &bundles[7].0,
            &bundles[7].1,
            &active_quorum,
            msg,
            ctx,
            &poison_fault,
            Duration::from_millis(200),
            Duration::ZERO,
        )
        .unwrap();
        assert!(poison_wal.values().all(|events| !events
            .iter()
            .any(|ev| matches!(ev, qtn_mpc::OnlineWalEvent::OpenWinnerSlot { .. }))));
        let SignAttemptOutcome::Dispute(ThresholdDisputeEvidence::InvalidShare {
            culprit: poison_culprit,
            ..
        }) = poison_out
        else {
            panic!("expected InvalidShare dispute evidence, got {poison_out:?}");
        };
        assert_eq!(poison_culprit, 5);

        // =====================================================================
        // Scenario 1B & 2C: Module-MP12 `PQ-vetKD` `3-of-5` Silent-Peer Retry
        // (`0` False Slashing) + Poisoned Share On-Chain `ReportThresholdFraud`
        // (`50%` Culprit Slashing, `100%` Honest Bond Preservation)!
        // =====================================================================
        let chain_id = "qtn-v3-vetkd-chaos";
        let ts = 1_785_000_000_000u64;
        let mut books: BTreeMap<NodeId, PairwisePrfBook> = committee_ids
            .iter()
            .map(|&id| {
                (
                    id,
                    PairwisePrfBook {
                        peer_seeds: BTreeMap::new(),
                    },
                )
            })
            .collect();
        for (idx, &a) in committee_ids.iter().enumerate() {
            for &b in &committee_ids[idx + 1..] {
                let seed: [u8; 32] = rng.random();
                books.get_mut(&a).unwrap().peer_seeds.insert(b, seed);
                books.get_mut(&b).unwrap().peer_seeds.insert(a, seed);
            }
        }
        let (master, vetkd_reps) =
            run_pq_vetkd_dkg_with_ids(1, 3, &committee_ids, 4, &books, &mut rng).unwrap();
        let master_id = Id::new(master.master_key_id().unwrap());
        let mut genesis = QtnGenesisTemplate::deterministic(chain_id, 91, ts, BTreeMap::new());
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
        for &id in &committee_ids {
            let seed = (0xA0 + id) as u8;
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
            let pk_b = pk.into_bytes();
            let acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
            leader
                .apply_system_op(SystemOp::RegisterAccount {
                    account: acct,
                    add_bond_uqtn: MIN_L2_SIGNER_BOND_UQTN,
                    add_liquid_uqtn: 5_000_000,
                    credential: PasskeyCredential {
                        cred_id: "pass".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_b.to_vec().into(),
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
                    auth_pk: ByteArray::new(pk_b),
                    kem_ek: ByteBuf::from(ek.to_vec()),
                    endpoint_hint: format!("node-{id}"),
                    registered_height: 0,
                    active: true,
                    key_lock_until_height: 0,
                },
            );
            members.insert(id, acct);
            auth.insert(id, pk_b);
            secrets.insert(id, Zeroizing::new(sk.into_bytes()));
            roots.insert(
                id,
                Id::new(compute_vetkd_share_commitment(1, id, &vetkd_reps[&id]).unwrap()),
            );
            for &j in &committee_ids {
                if j < id {
                    versions.insert((j, id), 1);
                    let p_ctx = hash(
                        "PairRoot",
                        &(21u8, chain_id, 3u8, master_id, 1u64, j, id, 1u64),
                    )
                    .unwrap();
                    pairs.insert(
                        (j, id),
                        Id::new(pair::derive(&p_ctx, books[&id].peer_seed(j).unwrap())),
                    );
                }
            }
        }
        leader
            .bootstrap_committee_epoch(CommitteeEpochState {
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                threshold: 3,
                public_key_bytes: cbor2::to_canonical_vec(&master).unwrap().into(),
                members: members.clone(),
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

        let caller_id = 3u32;
        let caller = members[&caller_id];
        let caller_sk = ml_dsa_65::PrivateKey::try_from_bytes(*secrets[&caller_id]).unwrap();
        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let identity = format!("{caller}:chaos-secret");
        let ct = pq_vetkd_encrypt(&master, &scope, &identity, b"v3-offline-ibe-ok", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let sign_tx = |nonce, payload| {
            sign_passkey_tx_for_chain(
                chain_id,
                caller,
                "pass",
                nonce,
                payload,
                Some(&caller_sk),
                None,
            )
        };
        let b1 = leader
            .execute_simplex_block(
                caller,
                1,
                ts + 2_000,
                1,
                [1; 32],
                vec![],
                vec![
                    sign_tx(
                        1,
                        SystemPrimitivePayload::BurnQtnForGas {
                            recipient: caller,
                            gas_amount: 120,
                            max_burn_uqtn: 5_000_000,
                        },
                    ),
                    sign_tx(
                        2,
                        SystemPrimitivePayload::CallAppVaultDerive {
                            identity_suffix: "chaos-secret".into(),
                            ciphertext: ct.clone(),
                            tpk: tpk.clone(),
                        },
                    ),
                ],
            )
            .unwrap();
        follower.replay_simplex_block(&b1).unwrap();

        // Attempt 0 authorizes `{1, 2, 3}` (`session_id == 1`, `use_index == 1`), then `{1, 2}` go
        // offline/silent and deliver 0 shares -> honest live quorum `{3, 4, 5}` closes Attempt 0 via
        // `CloseThresholdAttempt` with 0 slashing on `{1, 2}`, and re-authorizes Attempt 1 on live
        // quorum `{3, 4, 5}` under fresh `retry_sid = 1 | (1 << 56)` (`A06`)!
        let silent_vetkd: BTreeSet<u32> = BTreeSet::from([1, 2]);
        let initial_try = vec![1u32, 2, 3];
        assert!(
            initial_try.iter().any(|id| silent_vetkd.contains(id)),
            "initial attempt encounters silent L2 signers"
        );
        let live_vetkd_quorum: Vec<u32> = committee_ids
            .iter()
            .copied()
            .filter(|id| !silent_vetkd.contains(id))
            .take(3)
            .collect();
        assert_eq!(live_vetkd_quorum, vec![3, 4, 5]);
        let retry_sid = 1u64 | (1u64 << 56);

        let vote_for_group = |group: &[u32], purpose: &str, digest: &[u8; 32]| -> Votes {
            group
                .iter()
                .map(|&id| {
                    (
                        id,
                        sign_threshold_vote(id, purpose, digest, &secrets[&id]).unwrap(),
                    )
                })
                .collect()
        };

        // Block #2: Finalize Attempt 0 on `{1, 2, 3}` (`session_id = 1`, `use_index = 1`).
        let auth_attempt_0 = {
            let roster = Roster {
                state: &leader.committee_epochs[&ThresholdKeySlot::VetKd],
                registrations: &leader.l2_signers,
            };
            leader.pending_syscalls[0]
                .execution()
                .unwrap()
                .authorization(&roster, &(&initial_try, roster.pair_root().unwrap()))
                .unwrap()
        };
        let b2_attempt0 = leader
            .execute_simplex_block(
                caller,
                2,
                ts + 4_000,
                2,
                [2; 32],
                vec![SystemOp::Threshold {
                    command: Command {
                        call_id: 1,
                        action: Action::AuthorizeVetKdAttempt {
                            signers: initial_try.clone(),
                            votes: vote_for_group(
                                &initial_try,
                                "AuthorizeVetKdAttempt",
                                &auth_attempt_0.authorization_id,
                            ),
                        },
                    },
                }],
                vec![],
            )
            .unwrap();
        follower.replay_simplex_block(&b2_attempt0).unwrap();
        let d_attempt0 = leader.pending_syscalls[0]
            .execution()
            .unwrap()
            .derivation
            .as_ref()
            .unwrap();
        assert_eq!(d_attempt0.session_id, 1);
        assert_eq!(d_attempt0.use_index, 1);

        // Nodes `{1, 2}` go silent (deliver no shares); live quorum `{3, 4, 5}` closes Attempt 0
        // on-chain via `CloseThresholdAttempt` without falsely slashing `{1, 2}`!
        let close_digest = hash(
            "CloseThresholdAttempt",
            leader.pending_syscalls[0].execution().unwrap(),
        )
        .unwrap();
        let b3_close = leader
            .execute_simplex_block(
                caller,
                3,
                ts + 6_000,
                3,
                [3; 32],
                vec![SystemOp::Threshold {
                    command: Command {
                        call_id: 1,
                        action: Action::CloseThresholdAttempt {
                            votes: vote_for_group(
                                &live_vetkd_quorum,
                                "CloseThresholdAttempt",
                                &close_digest,
                            ),
                        },
                    },
                }],
                vec![],
            )
            .unwrap();
        follower.replay_simplex_block(&b3_close).unwrap();

        // Block #4: Re-authorize Attempt 1 on live quorum `{3, 4, 5}` -> active `retry_sid`!
        let auth_entry = {
            let roster = Roster {
                state: &leader.committee_epochs[&ThresholdKeySlot::VetKd],
                registrations: &leader.l2_signers,
            };
            leader.pending_syscalls[0]
                .execution()
                .unwrap()
                .authorization(&roster, &(&live_vetkd_quorum, roster.pair_root().unwrap()))
                .unwrap()
        };
        let b4 = leader
            .execute_simplex_block(
                caller,
                4,
                ts + 8_000,
                4,
                [4; 32],
                vec![SystemOp::Threshold {
                    command: Command {
                        call_id: 1,
                        action: Action::AuthorizeVetKdAttempt {
                            signers: live_vetkd_quorum.clone(),
                            votes: vote_for_group(
                                &live_vetkd_quorum,
                                "AuthorizeVetKdAttempt",
                                &auth_entry.authorization_id,
                            ),
                        },
                    },
                }],
                vec![],
            )
            .unwrap();
        follower.replay_simplex_block(&b4).unwrap();
        // Verify silent nodes `{1, 2}` suffered 0 false slashing across Attempt 0 close + Attempt 1 retry!
        for silent_id in [1u32, 2u32] {
            assert_eq!(
                leader.accounts[&members[&silent_id]].locked_bond_uqtn,
                MIN_L2_SIGNER_BOND_UQTN
            );
        }

        let exec = leader.pending_syscalls[0].execution().unwrap();
        let d = exec.derivation.as_ref().unwrap().clone();
        assert_eq!(
            d.session_id, retry_sid,
            "Attempt 1 must actively derive under shifted retry session_id (1 | 1<<56)"
        );
        assert_eq!(d.use_index, 2);
        let session = Session {
            chain: chain_id,
            epoch: 1,
            sid: d.session_id,
            use_index: d.use_index,
            slot_id: d.slot_id,
            decision: hash("VetKdDecision", &d).unwrap(),
            request: *exec.context.request_digest,
            signers: &d.signers,
            master: &master,
            scope: &scope,
            identity: &identity,
            ct: Some(&ct),
            tpk: &tpk,
            versions: &versions,
        };
        let (delta_z_packed, _) = qtn_core::pq_vetkd::run_quorum_distributed_sample_g(
            &vetkd_reps,
            &live_vetkd_quorum,
            d.session_id,
            d.slot_id,
            &scope,
            &identity,
            &mut rng,
        )
        .unwrap();
        let mut contributions = Vec::with_capacity(3);
        for &id in &live_vetkd_quorum {
            contributions.push(
                session
                    .contribute(&vetkd_reps[&id], &delta_z_packed, &secrets[&id])
                    .unwrap(),
            );
        }
        let roots_ba: BTreeMap<u32, ByteArray<32>> =
            roots.iter().map(|(&k, v)| (k, ByteArray::new(**v))).collect();
        let agg_honest = session
            .aggregate(&contributions, &auth, &roots_ba)
            .unwrap();
        assert_eq!(
            client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg_honest).unwrap(),
            b"v3-offline-ibe-ok"
        );

        // Faulty signer `#4` alters its dispute-proved `PQ-vetKD` share & signs the modified header:
        let mut poisoned_c: Contribution = session
            .prove_dispute_contribution(&vetkd_reps[&4], &delta_z_packed, &secrets[&4], &mut rng)
            .unwrap();
        assert_eq!(poisoned_c.node, 4);
        poisoned_c.output.v_sum_packed.as_mut()[0] ^= 0x01;
        let forged_msg = poisoned_c
            .claim()
            .unwrap()
            .message(session.decision, d.session_id, d.use_index)
            .unwrap();
        poisoned_c.signature =
            sign_threshold_vote(4, "VetKdShare", &forged_msg, &secrets[&4]).unwrap();
        let mut bad_batch = contributions.clone();
        bad_batch[1] = poisoned_c.clone();
        assert!(
            session.aggregate(&bad_batch, &auth, &roots_ba).is_err(),
            "aggregator must reject altered PQ-vetKD encrypted share"
        );

        // Submit `ReportThresholdFraud(InvalidVetKdShareProof)` on-chain -> 50% slash on `#4` ONLY!
        let share_input = ShareInput::from_call(&leader.pending_syscalls[0], &d).unwrap();
        let anchor = *leader
            .threshold_history
            .iter()
            .find(|(_, e)| matches!(&e.body, EvidenceRecord::Derivation { derivation, .. } if derivation == &d))
            .unwrap()
            .0;
        let fraud_wire = cbor2::to_canonical_vec(&FraudEvidence::InvalidVetKdShareProof {
            anchor,
            input: share_input,
            contribution: poisoned_c,
        })
        .unwrap();
        let culprit_acct = members[&4];
        let b5 = leader
            .execute_simplex_block(
                caller,
                5,
                ts + 10_000,
                5,
                [5; 32],
                vec![],
                vec![sign_tx(
                    3,
                    SystemPrimitivePayload::ReportThresholdFraud {
                        header_evidence: ByteBuf::from(fraud_wire),
                    },
                )],
            )
            .unwrap();
        follower.replay_simplex_block(&b5).unwrap();
        assert_eq!(
            leader.accounts[&culprit_acct].locked_bond_uqtn,
            MIN_L2_SIGNER_BOND_UQTN / 2,
            "poisoned PQ-vetKD signer #4 must be slashed by exactly 50% on-chain"
        );
        for honest_id in [1u32, 2, 3, 5] {
            assert_eq!(
                leader.accounts[&members[&honest_id]].locked_bond_uqtn,
                MIN_L2_SIGNER_BOND_UQTN,
                "honest / silent L2 signer #{honest_id} bond must stay 100% untouched"
            );
        }

        // =====================================================================
        // Scenario 2D: Track A Standalone MTC Missing 2nd Independent Mirror
        // Cosigner -> Rejected by Clock-Anchored 12-Step `verify_mtc_certificate`!
        // =====================================================================
        let base_t = 1_785_000_000u64;
        let ca_a_id = MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN);
        let (ca_pk, ca_sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&[0xC1; 32]);
        let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca_a_id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: ca_pk.into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: base_t - 86_400,
            not_after_unix: base_t + 365 * 86_400,
            min_serial: MTC_MIN_SERIAL,
            max_serial: TRACK_A_MAX_SERIAL,
        })
        .unwrap();
        let mut mirror_1 = MtcMirrorCosignerNode::from_seed(
            TrustAnchorId::from_arcs(&[56_556, 1]).unwrap(),
            "eu-mirror-org",
            [0xD1; 32],
        );
        let mirror_2 = MtcMirrorCosignerNode::from_seed(
            TrustAnchorId::from_arcs(&[56_557, 1]).unwrap(),
            "us-mirror-org",
            [0xD2; 32],
        );
        let (leaf_pk, _) = ml_dsa_65::KG::keygen_from_seed(&[0xE1; 32]);
        let dn = DistinguishedName {
            country: String::new(),
            organization: String::new(),
            common_name: "chaos.mtc.example".into(),
        }
        .to_der();
        let (tbs_e, spki_der) = build_tbs_certificate_log_entry(
            &MtcLeafCertParams::track_a_tls_server_mldsa65(
                ca_a_id.clone(),
                dn,
                &leaf_pk.into_bytes(),
                vec!["chaos.mtc.example".into()],
                Vec::new(),
                base_t,
                base_t + TRACK_A_SHORTLIVED_LIFETIME_SECS - 1,
            ),
        )
        .unwrap();
        let mut mtc_store = MtcTiledLogStore::default_in_memory();
        let mut batch = MtcPendingLogBatch::new();
        batch.push(MtcCaTrack::TrackAPublicWebPki, MtcLogEntry::tbs_cert(tbs_e));
        mtc_store.commit_pending_batch(&batch).unwrap();
        let log_snap = mtc_store
            .current_log(MtcCaTrack::TrackAPublicWebPki)
            .clone();
        // Mint checkpoint with ONLY 1 Mirror Cosigner (Byzantine/missing 2nd Mirror Cosigner):
        mtc_store
            .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
            .mint_checkpoint(base_t + 5, |target| {
                let ca_sig = MtcCosignature {
                    cosigner_id: ca_a_id.clone(),
                    signature: ByteBuf::from(
                        sign_cosigned_subtree_mldsa44(
                            &ca_sk,
                            &CosignedSubtree {
                                cosigner_id: ca_a_id.clone(),
                                ..target.clone()
                            },
                        )
                        .unwrap(),
                    ),
                };
                let m1_sig = mirror_1.sync_audit_and_cosign(&log_snap, target)?;
                Ok(vec![ca_sig, m1_sig])
            })
            .unwrap();
        // Publishing / promoting a Track A Landmark MUST also fail closed when missing the 2nd
        // independent Mirror Cosigner (`M06`, `A06`)!
        let lm_err = mtc_store
            .current_log_mut(MtcCaTrack::TrackAPublicWebPki)
            .allocate_landmark(base_t + 10, TRACK_A_MAX_CERT_LIFETIME_SECS)
            .unwrap_err();
        assert!(
            lm_err.contains("LANDMARK_CHECKPOINT_MISSING_REQUIRED_COSIGNER_QUORUM"),
            "got: {lm_err}"
        );
        let under_cosigned_der = mtc_store
            .build_standalone_cert_der(MtcCaTrack::TrackAPublicWebPki, 1, 0, &spki_der)
            .unwrap();
        let mtc_ctx = MtcVerifierContext::from_ca_certificate_der(
            &ca_der,
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
            TRACK_A_MAX_CERT_LIFETIME_SECS,
            vec![mirror_1.trusted_key(), mirror_2.trusted_key()],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(matches!(
            verify_mtc_certificate(&under_cosigned_der, &mtc_ctx, base_t + 10),
            Err(MtcVerifyError::InsufficientCosignerQuorum {
                ca_cosigner_ok: true,
                verified_mirror_orgs: 1,
                required_mirror_orgs: 2
            })
        ));

        // =====================================================================
        // Scenario 3: `commonware_storage::faulty` Torn-Write & Power-Loss
        // Restart across Dual-Track `MtcTiledLogStore` + `QtnStorageEngine` +
        // 128 B `IsolatedSignerVault` (`ML-DSA-65` + `VetKdSession` WAL)!
        // =====================================================================
        let val_pk = MlDsa65PrivateKey::from_seed_bytes([0x73; 32]).public_key();
        let proposer = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, val_pk.as_array(), 0);
        let sim_template = QtnGenesisTemplate::deterministic(
            "qtn-v3-faulty-dual-mtc",
            0x5353_2026,
            1_785_000_000_000,
            BTreeMap::from([(val_pk, proposer)]),
        );
        let sim_genesis_digest: [u8; 32] =
            sim_template.genesis_digest().as_ref().try_into().unwrap();
        let profile = StorageProfile::Simulation {
            archive_mode: ArchiveMode::ValidatorPrunable {
                retention_blocks: 8,
            },
            prune_interval_blocks: 2,
        };
        let entry_a = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
                track: MtcCaTrack::TrackAPublicWebPki,
                not_before_unix: base_t,
                not_after_unix: base_t + 7 * 86_400 - 1,
                common_name: "faulty-a.qtn.network".into(),
                dns_sans: vec!["faulty-a.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0xA1; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let entry_b = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: MtcCaTrack::TrackBSovereignAgent.ca_id(QTN_DEFAULT_PEN),
                track: MtcCaTrack::TrackBSovereignAgent,
                not_before_unix: base_t,
                not_after_unix: base_t + 30 * 86_400 - 1,
                common_name: String::new(),
                dns_sans: vec![],
                ip_sans: vec![],
                uri_sans: vec![format!("qtn://{proposer}/vault")],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0xB2; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        let entry_uncommitted = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN),
                track: MtcCaTrack::TrackAPublicWebPki,
                not_before_unix: base_t,
                not_after_unix: base_t + 7 * 86_400 - 1,
                common_name: "torn-a2.qtn.network".into(),
                dns_sans: vec!["torn-a2.qtn.network".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0xC3; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );

        let fault_cfg = FaultConfig::default().write(WriteConfig {
            failure_rate: probability!(0.0),
            retention_rate: probability!(0.35),
            mode: PartialWriteMode::Subset,
        });
        let det_cfg = deterministic::Config::default()
            .with_seed(0x5153_2026)
            .with_storage_fault_config(fault_cfg);
        let ((b1_state_root, b1_ct_root), ckpt) =
            deterministic::Runner::new(det_cfg).start_and_recover(|context| {
                let sim_template = sim_template.clone();
                let entry_a = entry_a.clone();
                let entry_b = entry_b.clone();
                let entry_uncommitted = entry_uncommitted.clone();
                async move {
                    let mut store = QtnStorageEngine::open(
                        context.child("v3_store_1"),
                        "v3-chaos-val",
                        commonware_parallel::Sequential,
                        profile,
                    )
                    .await
                    .unwrap();
                    let mut chain = sim_template
                        .instantiate_chain(&sim_template.genesis_snapshot)
                        .unwrap();
                    store
                        .seed_genesis_if_empty(&chain, sim_genesis_digest)
                        .await
                        .unwrap();

                    let vault_data = SignerVaultData::generate_fresh(
                        3,
                        ThresholdKeySlot::Ica,
                        1,
                        vec![7; L * 256],
                        vec![],
                        BTreeMap::new(),
                    );
                    let mut vault = IsolatedSignerVault::create_with_rounds(
                        context.child("v3_vault_1"),
                        "v3-chaos-signer",
                        vault_data,
                        b"v3-pass",
                        40,
                    )
                    .await
                    .unwrap();
                    vault.consume_bundle(9001).await.unwrap();
                    vault.consume_vetkd_session(77_001).await.unwrap();

                    let serial_a = encode_mtc_serial(1, 0).unwrap().to_be_bytes().to_vec();
                    let serial_b = encode_mtc_serial(TRACK_B_INITIAL_LOG_NUMBER, 0)
                        .unwrap()
                        .to_be_bytes()
                        .to_vec();
                    let key_a = qtn_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &chain.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_a,
                    );
                    let key_b = qtn_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &chain.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_b,
                    );
                    let prep1 = chain
                        .prepare_simplex_block(
                            proposer,
                            1,
                            1_785_000_002_000,
                            1,
                            [0x11; 32],
                            vec![
                                SystemOp::AppendMtcLogEntry {
                                    track: MtcCaTrack::TrackAPublicWebPki,
                                    expected_log_number: 1,
                                    expected_index: 0,
                                    entry_tls: ByteBuf::from(entry_a.encode().unwrap()),
                                    record_key: ByteArray::new(key_a),
                                    height: 1,
                                    record: CtCertRecord {
                                        serial_bytes: serial_a.into(),
                                        subject_dn: "CN=faulty-a.qtn.network".into(),
                                        spki_sha256: ByteArray::new([0xA1; 32]),
                                        logged_at_height: 1,
                                        updated_at_height: 1,
                                        expires_at_height: 1 + (7 * 86_400) / 2,
                                        status: CertLifecycleStatus::Active,
                                        expires_at_unix_secs: 0,
                                    },
                                    owner: proposer,
                                },
                                SystemOp::AppendMtcLogEntry {
                                    track: MtcCaTrack::TrackBSovereignAgent,
                                    expected_log_number: TRACK_B_INITIAL_LOG_NUMBER,
                                    expected_index: 0,
                                    entry_tls: ByteBuf::from(entry_b.encode().unwrap()),
                                    record_key: ByteArray::new(key_b),
                                    height: 1,
                                    record: CtCertRecord {
                                        serial_bytes: serial_b.into(),
                                        subject_dn: "CN=vault-agent".into(),
                                        spki_sha256: ByteArray::new([0xB2; 32]),
                                        logged_at_height: 1,
                                        updated_at_height: 1,
                                        expires_at_height: 1 + (30 * 86_400) / 2,
                                        status: CertLifecycleStatus::Active,
                                        expires_at_unix_secs: 0,
                                    },
                                    owner: proposer,
                                },
                            ],
                            vec![],
                        )
                        .unwrap();
                    let (tok1, c1) = store
                        .prepare_speculative_block(sim_genesis_digest, 1, prep1.state_delta())
                        .await
                        .unwrap();
                    let (blk1, delta1) = chain
                        .finalize_prepared_simplex_block(prep1, Some(c1))
                        .unwrap();
                    store
                        .register_speculative_block(tok1, [0xE1; 32], blk1.header_hash())
                        .unwrap();
                    let sum1 = store
                        .commit_block(
                            FinalizedBlockArchive {
                                ledger_block: &blk1,
                                simplex_digest: [0xE1; 32],
                                simplex_block: b"v3-blk-1",
                                certificate: b"v3-cert-1",
                                certified_digest: [0xE1; 32],
                            },
                            &delta1,
                        )
                        .await
                        .unwrap();

                    // Inject Window-A crash on Block #2 + unsynced WAL frame right before power loss:
                    let serial_a2 = encode_mtc_serial(1, 1).unwrap().to_be_bytes().to_vec();
                    let key_a2 = qtn_core::mtc_plants::leaf_or_mtc_cert_smt_key(
                        &chain.ica_ski,
                        QTN_DEFAULT_PEN,
                        &serial_a2,
                    );
                    let prep2 = chain
                        .prepare_simplex_block(
                            proposer,
                            2,
                            1_785_000_004_000,
                            2,
                            [0x22; 32],
                            vec![SystemOp::AppendMtcLogEntry {
                                track: MtcCaTrack::TrackAPublicWebPki,
                                expected_log_number: 1,
                                expected_index: 1,
                                entry_tls: ByteBuf::from(entry_uncommitted.encode().unwrap()),
                                record_key: ByteArray::new(key_a2),
                                height: 2,
                                record: CtCertRecord {
                                    serial_bytes: serial_a2.into(),
                                    subject_dn: "CN=torn-a2.qtn.network".into(),
                                    spki_sha256: ByteArray::new([0xC3; 32]),
                                    logged_at_height: 2,
                                    updated_at_height: 2,
                                    expires_at_height: 2 + (7 * 86_400) / 2,
                                    status: CertLifecycleStatus::Active,
                                    expires_at_unix_secs: 0,
                                },
                                owner: proposer,
                            }],
                            vec![],
                        )
                        .unwrap();
                    let (_, c2) = store
                        .prepare_speculative_block([0xE1; 32], 2, prep2.state_delta())
                        .await
                        .unwrap();
                    let (blk2, delta2) = chain
                        .finalize_prepared_simplex_block(prep2, Some(c2))
                        .unwrap();
                    store
                        .simulate_window_a_partial_commit(
                            FinalizedBlockArchive {
                                ledger_block: &blk2,
                                simplex_digest: [0xE2; 32],
                                simplex_block: b"v3-blk-2",
                                certificate: b"v3-cert-2",
                                certified_digest: [0xE2; 32],
                            },
                            &delta2,
                        )
                        .await
                        .unwrap();
                    vault
                        .append_unsynced_frame_for_fault_test(
                            ConsumedNonceFrame::mldsa_bundle_slot(
                                ThresholdKeySlot::Ica,
                                1,
                                9999,
                                0,
                                [0x55; 7],
                            ),
                        )
                        .await
                        .expect("unsynced WAL frame append before simulated power loss");
                    (sum1.state_root, blk1.ct_mmb_root)
                }
            });

        deterministic::Runner::from(ckpt).start(|context| {
            *context.storage_fault_config().write() = FaultConfig::default();
            let sim_template = sim_template.clone();
            async move {
                let reopened = QtnStorageEngine::open(
                    context.child("v3_store_2"),
                    "v3-chaos-val",
                    commonware_parallel::Sequential,
                    profile,
                )
                .await
                .unwrap();
                assert_eq!(reopened.committed_height(), 1);
                assert_eq!(reopened.ct_mmb_leaves(), 2);
                assert_eq!(reopened.state_root(), b1_state_root);
                assert_eq!(
                    <[u8; 32]>::from(reopened.ct_mmb_root().unwrap()),
                    b1_ct_root
                );

                // Both Track A (`log=1`) and Track B (`log=0x8001`) MTC proofs & C2SP tiles survived!
                let pa = reopened
                    .prove_mtc_inclusion_anchored(MtcCaTrack::TrackAPublicWebPki, 0)
                    .await
                    .unwrap();
                let pb = reopened
                    .prove_mtc_inclusion_anchored(MtcCaTrack::TrackBSovereignAgent, 0)
                    .await
                    .unwrap();
                assert_eq!(pa.verify_against_ct_root(&b1_ct_root).unwrap(), entry_a);
                assert_eq!(pb.verify_against_ct_root(&b1_ct_root).unwrap(), entry_b);
                let (_, _, tile_a) = reopened
                    .serve_mtc_http_resource(
                        MtcCaTrack::TrackAPublicWebPki,
                        1,
                        "tile/entries/000.p/1",
                        base_t + 10,
                    )
                    .unwrap();
                let (_, _, tile_b) = reopened
                    .serve_mtc_http_resource(
                        MtcCaTrack::TrackBSovereignAgent,
                        TRACK_B_INITIAL_LOG_NUMBER,
                        "tile/entries/000.p/1",
                        base_t + 10,
                    )
                    .unwrap();
                assert_eq!(&tile_a[2..], entry_a.encode().unwrap().as_slice());
                assert_eq!(&tile_b[2..], entry_b.encode().unwrap().as_slice());

                let mut chain = sim_template
                    .instantiate_chain(&sim_template.genesis_snapshot)
                    .unwrap();
                let anchor = reopened.restore_chain_state(&mut chain).await.unwrap().unwrap();
                assert_eq!(anchor.height, 1);
                assert_eq!(chain.cert_registry.root(), b1_ct_root);

                let mut vault = IsolatedSignerVault::open_with_rounds(
                    context.child("v3_vault_2"),
                    "v3-chaos-signer",
                    b"v3-pass",
                    40,
                )
                .await
                .unwrap();
                assert!(vault.is_bundle_consumed(9001));
                assert!(vault.is_vetkd_session_consumed(77_001));
                assert!(vault.consume_bundle(9001).await.is_err());
                assert!(vault.consume_vetkd_session(77_001).await.is_err());
            }
        });
    }
}
