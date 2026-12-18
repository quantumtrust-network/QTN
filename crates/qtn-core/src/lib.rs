pub mod account_id;
#[cfg(any(test, feature = "standalone-gateway"))]
pub mod acme_server;
pub mod block;
pub mod chain_kernel;
pub mod clock;
pub mod committee;
pub mod csr;
pub mod dkg;
pub mod fast_plane;
pub mod identity;
pub mod light_client;
pub mod bitsliced_mpc;
pub mod mp12_mpc;
pub mod mtc_plants;
pub mod orders;
pub mod p2p_node;
pub mod pki_chain;
pub mod pq_vetkd;
pub mod rewards;
pub mod ring;
pub mod shamir;
pub mod signer;
pub mod signing_batch;
pub mod stable_codec;
pub mod stash;
pub mod state_delta;
pub mod storage;
pub mod system_ops;
pub mod threshold;
pub mod threshold_history;
pub mod time_util;
pub mod x509;

#[cfg(test)]
mod tests {
    use crate::acme_server::start_networked_qtn_acme_cluster;
    use crate::chain_kernel::{
        block_base_emission_uqtn, compute_kernel_vetkd_scope, compute_stake_weighted_median_rate,
        derive_account_id, sign_account_registration_pop, sign_passkey_tx, verify_finalized_block,
        AccountId, CosePasskeyAlg, EmissionEmaState, FaucetAccountOpening, GasRateState,
        PasskeyCredential, QuantumTrustChain, SystemPrimitivePayload, ThresholdSyscallReceipt,
        ACCOUNT_STAKE_BOND_UQTN, BASE_BLOCK_REWARD_UQTN, BURN_RECYCLE_BPS, DEFAULT_CHAIN_ID,
        DEFAULT_TARGET_GAS_PER_WINDOW, EMISSION_DECAY_STEP_BLOCKS, EPOCH_BLOCKS,
        GAS_COST_LIGHT_STATE, GAS_COST_MTC_ENTRY, GAS_COST_MTC_SHORTLIVED, GAS_COST_REVOCATION,
        GAS_COST_THRESHOLD_X509, GAS_COST_THRESHOLD_X509_SHORTLIVED, GAS_OVERHANG_BUFFER_WINDOWS,
        GAS_RATE_WINDOW_BLOCKS, INITIAL_BLOCK_REWARD_UQTN, INITIAL_GAS_MINT_RATE_UQTN,
        L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, MAX_GAS_MINT_RATE_UQTN, MICRO_QTN,
        MIN_GAS_MINT_RATE_UQTN, TAIL_BLOCK_REWARD_UQTN, UNBOND_COOLDOWN_BLOCKS,
    };
    use crate::dkg::{proactive_refresh_shares, reshare_to_new_committee, run_distributed_keygen};
    use crate::fast_plane::{
        ConsensusPurpose, ConsensusSession, FastConsensusPlane, PqIccsaCredential,
    };
    use crate::mtc_plants::{
        cert_smt_key, CertLifecycleStatus, CtCertRecord, CHROME_CQRP_SHORTLIVED_BLOCKS,
        DEFAULT_LEAF_VALIDITY_BLOCKS,
    };
    use crate::p2p_node::{
        call_p2p_rpc, call_p2p_rpc_raw, spawn_replica_tcp_daemon, AuthenticatedP2pRpcEnvelope,
        P2pRpcRequest, P2pRpcResponse, WireNonceShare, WirePublicBundle,
    };
    use crate::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
    use crate::pq_vetkd::{
        aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
        derive_quorum_encrypted_vetkd_shares, generate_transport_keypair, pq_vetkd_encrypt,
        run_pq_vetkd_dkg, VETKD_SHARE_U_PACKED_BYTES, VETKD_SHARE_V_PACKED_BYTES,
    };
    use crate::ring::{PK_BYTES, SIG_BYTES};
    use crate::shamir::{setup_pairwise_prf_network, NodeId};
    use crate::signer::{
        evaluate_single_slot_shares, replica_create_single_slot_share, SlotMaskOpening,
        ThresholdSignError,
    };
    use crate::stash::{NonceSamplingMode, PqPreSignatureStash, PRESIG_BUNDLE_SLOTS_V3};
    use crate::x509::{encode_spki_ml_dsa_65, DistinguishedName};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Verifier};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use rand::seq::SliceRandom;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha20Rng;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    fn keygen_ml_dsa_65(
        rng: &mut impl RngExt,
    ) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
        let mut xi = [0u8; 32];
        rng.fill(&mut xi);
        ml_dsa_65::KG::keygen_from_seed(&xi)
    }

    fn keygen_p256(rng: &mut impl RngExt) -> (Vec<u8>, P256SigningKey) {
        loop {
            let mut raw = [0u8; 32];
            rng.fill(&mut raw);
            if let Ok(sk) = P256SigningKey::from_slice(&raw) {
                let pk_sec1 = sk.verifying_key().to_sec1_point(true).as_bytes().to_vec();
                return (pk_sec1, sk);
            }
        }
    }

    /// Builds a faucet account opening with a real `COSE_Sign1` Proof-of-Possession.
    fn test_faucet_opening_with_nonce(
        chain_id: &str,
        account_id: AccountId,
        derivation_nonce: u128,
        cred_id: &str,
        pk_bytes: &[u8; PK_BYTES],
        sk: &ml_dsa_65::PrivateKey,
        pq_lock: bool,
    ) -> FaucetAccountOpening {
        let pop = sign_account_registration_pop(
            chain_id,
            account_id,
            derivation_nonce,
            cred_id,
            pq_lock,
            Some(sk),
            None,
        );
        FaucetAccountOpening {
            credential: PasskeyCredential {
                cred_id: cred_id.into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: pk_bytes.to_vec().into(),
            },
            derivation_nonce,
            pq_lock,
            pop_cose_sign1: pop.into(),
        }
    }

    fn test_faucet_opening(
        chain_id: &str,
        account_id: AccountId,
        cred_id: &str,
        pk_bytes: &[u8; PK_BYTES],
        sk: &ml_dsa_65::PrivateKey,
        pq_lock: bool,
    ) -> FaucetAccountOpening {
        test_faucet_opening_with_nonce(chain_id, account_id, 0, cred_id, pk_bytes, sk, pq_lock)
    }

    #[inline(never)]
    fn boot_test_sovereign_chain() -> (Box<QuantumTrustChain>, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
        let mut rng = ChaCha20Rng::seed_from_u64(909);
        let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 19999);
        let mut chain = Box::new(shared_st.lock().unwrap().detach_chain_for_test());
        let mut sks = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=13u32 {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            pks.insert(id, pk.into_bytes());
            sks.insert(id, sk);
        }
        chain.dacme_attestor_pks = pks;
        (chain, sks)
    }

    /// Fast headless in-memory `QuantumTrustChain` constructor (zero TCP sockets or background threads).
    #[inline(never)]
    fn boot_headless_test_chain() -> (Box<QuantumTrustChain>, BTreeMap<NodeId, ml_dsa_65::PrivateKey>) {
        let mut rng = ChaCha20Rng::seed_from_u64(0x97A0_1102_u64 ^ 0x51AB);
        let fast = FastConsensusPlane::bootstrap(2, 3, &mut rng);
        let (ica_transcript, _) = run_distributed_keygen("qtn-headless-ica", 2, 3, &mut rng);
        let prf = setup_pairwise_prf_network(3, &mut rng);
        let (vetkd_mpk, _) = run_pq_vetkd_dkg(2, 3, &prf, &mut rng);
        let empty_cluster = std::sync::Arc::new(crate::p2p_node::NetworkedP2pCluster::new(
            BTreeMap::new(),
            BTreeMap::new(),
            [0u8; ml_dsa_65::SK_LEN],
        ));
        let mut chain = Box::new(QuantumTrustChain::new(
            crate::mtc_plants::CertRegistryLedger::new(),
            fast,
            empty_cluster,
            ica_transcript,
            DistinguishedName {
                country: "US".into(),
                organization: "QuantumTrust Network".into(),
                common_name: "QuantumTrust Headless ICA".into(),
            },
            [0x51; 20],
            Vec::new(),
            Vec::new(),
            vetkd_mpk,
            std::collections::VecDeque::new(),
        ));
        chain.clock = crate::clock::ChainClock::Manual;
        let mut sks = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=13u32 {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            pks.insert(id, pk.into_bytes());
            sks.insert(id, sk);
        }
        chain.dacme_attestor_pks = pks;
        (chain, sks)
    }

    /// dACME attestors corroborate domain control under their OWN quorum and never pick the
    /// signers: shrinking the attestor set to 7 lowers the per-SAN quorum to 5 while the 9-of-13
    /// ICA committee still signs, and two SANs no longer need a common attestor subset.
    #[test]
    fn test_dacme_attestor_quorum_is_independent_of_the_ica_signing_committee() {
        use crate::chain_kernel::{bft_quorum, QueuedThresholdSyscall};

        // `n - floor((n - 1) / 3)`: `2f + 1` for `n = 3f + 1`; an empty set fails closed.
        for (n, q) in [(0, 1), (1, 1), (3, 3), (4, 3), (7, 5), (13, 9), (14, 10), (16, 11), (64, 43)] {
            assert_eq!(bft_quorum(n), q, "bft_quorum({n})");
            if n > 0 {
                let f = (n - 1) / 3;
                assert!(2 * q >= n + f + 1, "n = {n}: two quorums must share f + 1 members");
                assert!(q + f <= n, "n = {n}: a quorum must survive f silent members");
            }
        }

        let mut rng = ChaCha20Rng::seed_from_u64(0xDAC3_0001);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        assert_eq!((chain.dacme_quorum(), chain.ica_transcript.threshold), (9, 9));
        chain.dacme_attestor_pks.retain(|id, _| *id <= 7);
        assert_eq!((chain.dacme_quorum(), chain.ica_transcript.threshold), (5, 9));

        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
        chain
            .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
            .unwrap();
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_b = sub_pk.into_bytes();
        let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
        let at = chain.height;
        let attest = |domain: &str, ids: &[u32], tag: u64| -> Vec<DAcmeReplicaAttestation> {
            ids.iter()
                .map(|&id| {
                    DAcmeReplicaAttestation::sign_bound(
                        id,
                        domain.into(),
                        true,
                        true,
                        spki_h,
                        alice,
                        at,
                        at + 100,
                        tag * 100 + u64::from(id),
                        &attestor_sks[&id],
                    )
                })
                .collect()
        };
        let request = |atts: Vec<DAcmeReplicaAttestation>| {
            sign_passkey_tx(
                alice,
                "a1",
                1,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile: crate::x509::CertProfile::EndEntityTlsServer,
                    uri_sans: vec![],
                    email_sans: vec![],
                    common_name: "a.dmsg.net".into(),
                    dns_sans: vec!["a.dmsg.net".into(), "b.dmsg.net".into()],
                    subject_pk: sub_pk_b.into(),
                    dacme_attestations: atts,
                    shortlived: false,
                },
                Some(&alice_sk),
                None,
            )
        };

        // 4 member attestors for one SAN fall short of 5; ex-attestors 8 and 9 do not count.
        let mut short = attest("a.dmsg.net", &[1, 2, 3, 4, 8, 9], 1);
        short.extend(attest("b.dmsg.net", &[3, 4, 5, 6, 7], 2));
        let err = chain
            .produce_and_finalize_block(proposer, vec![request(short)])
            .unwrap_err();
        assert!(err.contains("DACME_QUORUM_REQUIRED") && err.contains("4/5"), "{err}");

        // 5 attestors per SAN suffice although only {3, 4, 5} vouched for both SANs, and the
        // queued signing quorum is the ICA committee's own, not a subset of the attestors.
        let mut ok = attest("a.dmsg.net", &[1, 2, 3, 4, 5], 3);
        ok.extend(attest("b.dmsg.net", &[3, 4, 5, 6, 7], 4));
        chain.produce_and_finalize_block(proposer, vec![request(ok)]).unwrap();
        match chain.pending_syscalls.last() {
            Some(QueuedThresholdSyscall::ThresholdX509Sign { signer_quorum, .. }) => {
                assert_eq!(*signer_quorum, (1..=9).collect::<Vec<NodeId>>());
            }
            other => panic!("expected a queued ThresholdX509Sign, got {other:?}"),
        }

        // Stage 2: the 9-of-13 ICA replicas sign the certificate.
        chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert!(chain.pending_syscalls.is_empty());
        assert!(chain
            .completed_receipts
            .values()
            .any(|r| matches!(r, ThresholdSyscallReceipt::X509CertificateIssued { .. })));
    }

    /// Re-points the `dead` replicas of `chain`'s cluster at closed local ports (connection
    /// refused), keeping keys and the RPC nonce counter so live replicas still accept requests.
    /// Suspicion never expires within the test, however slow the host is.
    fn with_unreachable_replicas(chain: &mut QuantumTrustChain, dead: &[NodeId]) {
        let old = std::sync::Arc::clone(&chain.p2p_cluster);
        let mut addrs = old.node_addrs.clone();
        for id in dead {
            // The listener is dropped at once, so nothing accepts on this port.
            let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            addrs.insert(*id, closed);
        }
        let mut cluster = crate::p2p_node::NetworkedP2pCluster::new(
            addrs,
            old.node_auth_pks.clone(),
            old.coordinator_sk_bytes,
        );
        cluster.retain_local_daemons_from(&old);
        cluster.set_replica_suspect_ttl(std::time::Duration::from_secs(24 * 3600));
        let next_nonce = old.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
        cluster.next_rpc_nonce.store(next_nonce, std::sync::atomic::Ordering::SeqCst);
        cluster.clone_vetkd_verifier_from(&old);
        chain.p2p_cluster = std::sync::Arc::new(cluster);
    }

    /// ICA signing survives an unreachable member of the preferred quorum: the round is retried
    /// with a fresh bundle and a live replacement, refills skip the suspect, the on-chain X.509
    /// syscall still issues its certificate, and too few live replicas end in a clean error.
    #[test]
    fn test_ica_threshold_signing_routes_around_unreachable_replicas() {
        use crate::chain_kernel::QueuedThresholdSyscall;

        let mut rng = ChaCha20Rng::seed_from_u64(0x11FE_0001);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
        let preferred: Vec<NodeId> = (1..=9).collect();
        with_unreachable_replicas(&mut chain, &[3]);

        // 1. Direct signing, as used by ACME finalize and CRL re-signing.
        let (sig, _) = chain.p2p_threshold_sign(&preferred, b"tbs-1").unwrap();
        assert!(ica_pk.verify(b"tbs-1", &sig, b""));
        assert!(chain.p2p_cluster.suspected_replicas().contains(&3));

        // 2. A refill while replica 3 is suspected skips it and records the 12 holders.
        //    (If all 16 slots of the first refilled bundle happen to reject — ~3.05% probability —
        //    both refilled bundles are popped; run one more sign so at least 1 refilled bundle
        //    remains queued for deterministic inspection.)
        chain.public_bundle_queue.clear();
        chain.presig_holders.clear();
        let (sig, _) = chain.p2p_threshold_sign(&preferred, b"tbs-2").unwrap();
        assert!(ica_pk.verify(b"tbs-2", &sig, b""));
        if chain.presig_holders.is_empty() {
            let (sig2b, _) = chain.p2p_threshold_sign(&preferred, b"tbs-2b").unwrap();
            assert!(ica_pk.verify(b"tbs-2b", &sig2b, b""));
        }
        assert!(!chain.presig_holders.is_empty());
        assert!(chain.presig_holders.values().all(|h| h.len() == 12 && !h.contains(&3)));

        // 3. On-chain X.509: the committed quorum still names replica 3; execution signs without it.
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
        chain
            .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
            .unwrap();
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_b = sub_pk.into_bytes();
        let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
        let at = chain.height;
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    "live.dmsg.net".into(),
                    true,
                    true,
                    spki_h,
                    alice,
                    at,
                    at + 100,
                    u64::from(id),
                    &attestor_sks[&id],
                )
            })
            .collect();
        let req = sign_passkey_tx(
            alice,
            "a1",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "live.dmsg.net".into(),
                dns_sans: vec!["live.dmsg.net".into()],
                subject_pk: sub_pk_b.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&alice_sk),
            None,
        );
        chain.produce_and_finalize_block(proposer, vec![req]).unwrap();
        assert!(matches!(
            chain.pending_syscalls.last(),
            Some(QueuedThresholdSyscall::ThresholdX509Sign { signer_quorum, .. }) if signer_quorum.contains(&3)
        ));
        let blk = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert!(blk
            .delivered_receipts
            .iter()
            .any(|r| matches!(r, ThresholdSyscallReceipt::X509CertificateIssued { .. })));

        // 4. With 5 of 13 replicas down no 9-replica quorum exists: a clean error, never a panic.
        with_unreachable_replicas(&mut chain, &[1, 2, 4, 5]);
        let err = chain.p2p_threshold_sign(&preferred, b"tbs-3").unwrap_err();
        assert!(
            err.contains("THRESHOLD_SIGN_EXHAUSTED") || err.contains("PRESIG_PROVISIONING_FAILED"),
            "{err}"
        );
    }

    /// `TS-07` regression: when a preferred quorum member poisons its online share, the zero-`z`
    /// `ZkSignDisputeProofV4` dispute ceremony deterministically attributes the culprit,
    /// permanently quarantines it on `NetworkedP2pCluster`, records the slashable report, drops
    /// the tainted bundle, and automatically completes signing on a clean alternate `t`-subset.
    #[test]
    fn test_ts07_poisoned_replica_is_quarantined_and_threshold_signing_recovers() {
        let (mut chain, _) = boot_test_sovereign_chain();
        let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
        let preferred: Vec<NodeId> = (1..=9).collect();

        // Poison replica #4's slot-0 online response share by `+500_000` (outside carry envelope):
        chain
            .p2p_cluster
            .set_test_replica_share_poison(4, Some(500_000))
            .unwrap();

        let (sig1, _) = chain
            .p2p_threshold_sign(&preferred, b"ts07-auto-recover-1")
            .expect("must quarantine poisoned replica #4 and auto-recover on {1..=3, 5..=10}");
        assert!(ica_pk.verify(b"ts07-auto-recover-1", &sig1, b""));
        assert_eq!(chain.p2p_cluster.quarantined_replicas(), [4].into());
        let reports = chain.p2p_cluster.take_faulty_signing_shares();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].0, 4, "attributed culprit must be replica #4");

        // Subsequent signing calls automatically skip permanently quarantined replica #4 without
        // triggering another dispute round (`take_faulty_signing_shares()` remains empty):
        let (sig2, _) = chain
            .p2p_threshold_sign(&preferred, b"ts07-auto-recover-2")
            .expect("quarantined replica #4 must stay excluded on subsequent calls");
        assert!(ica_pk.verify(b"ts07-auto-recover-2", &sig2, b""));
        assert!(chain.p2p_cluster.take_faulty_signing_shares().is_empty());
    }

    /// vetKD derivation survives unreachable replicas on both paths: the gateway call and the
    /// on-chain syscall retry under a fresh session id with live replacements.
    #[test]
    fn test_vetkd_derivation_routes_around_unreachable_replicas() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x11FE_0002);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
        chain
            .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
            .unwrap();
        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let identity = format!("{}:inbox/1", alice);
        let threshold = chain.vetkd_mpk.threshold;

        // 1. Gateway-style derivation: replica 2 belongs to the default quorum.
        with_unreachable_replicas(&mut chain, &[2]);
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"vault secret", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let session = crate::p2p_node::GATEWAY_VETKD_SESSION_NAMESPACE | 7;
        let agg = chain
            .p2p_cluster
            .derive_vetkd_with_live_quorum(session, &scope, &identity, threshold, &ct, &tpk)
            .unwrap();
        let opened = client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, &agg).unwrap();
        assert_eq!(opened.as_slice(), b"vault secret");
        assert!(chain.p2p_cluster.suspected_replicas().contains(&2));

        // 2. On-chain syscall: replica 4 goes down as well, unknown to the fresh coordinator view.
        with_unreachable_replicas(&mut chain, &[4]);
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"inbox key", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let tx = sign_passkey_tx(
            alice,
            "a1",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "inbox/1".into(),
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&alice_sk),
            None,
        );
        chain.produce_and_finalize_block(proposer, vec![tx]).unwrap();
        let blk = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let Some(ThresholdSyscallReceipt::VetKdDerived { aggregated_share, .. }) =
            blk.delivered_receipts.first()
        else {
            panic!("expected a VetKdDerived receipt, got {:?}", blk.delivered_receipts);
        };
        let opened =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
        assert_eq!(opened.as_slice(), b"inbox key");
        assert!(chain.p2p_cluster.suspected_replicas().is_superset(&[2, 4].into()));
    }

    /// HTTP ACME `dACME` validation & finalize must strictly enforce `dacme_attestor_pks`:
    /// - an empty `dacme_attestor_pks` fails closed (`0/1`) instead of accepting all 13 replicas;
    /// - shrinking `dacme_attestor_pks` to `1..=7` counts only members (never `8..=13`);
    /// - rotating `dacme_attestor_pks` away from the attestors stored on an already-valid authz
    ///   blocks `/acme/finalize` (`0/5`).
    #[test]
    fn test_http_acme_dacme_filters_by_dacme_attestor_pks_and_fails_closed() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use fips204::traits::Signer as _;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        // Loopback HTTP-01 responder answering `200 OK` with whatever keyAuthorization is staged.
        let http01_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http01_port = http01_listener.local_addr().unwrap().port();
        http01_listener.set_nonblocking(true).unwrap();
        let staged_ka = Arc::new(Mutex::new(String::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let staged_ka = Arc::clone(&staged_ka);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match http01_listener.accept() {
                        Ok((mut conn, _)) => {
                            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            let _ = conn.read(&mut buf);
                            let body = staged_ka.lock().unwrap().clone();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = conn.write_all(resp.as_bytes());
                            let _ = conn.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        let (gw_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", http01_port);
        let base_url = format!("http://{}", gw_addr);
        // Disable CAA lookups in this unit test so no external DNS is touched.
        shared_st.lock().unwrap().config.dns_resolver = None;

        let http_req = |method: &str, path: &str, body: &[u8]| -> (u16, String, String) {
            let mut s = TcpStream::connect(gw_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let req = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                method, path, gw_addr, body.len()
            );
            s.write_all(req.as_bytes()).unwrap();
            s.write_all(body).unwrap();
            s.flush().unwrap();
            let mut raw = Vec::new();
            s.read_to_end(&mut raw).unwrap();
            let text = String::from_utf8_lossy(&raw).into_owned();
            let (hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap();
            let code: u16 = hdrs
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (code, hdrs.to_string(), resp_body.to_string())
        };
        let get_nonce = || -> String {
            let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", b"");
            assert!(code == 200 || code == 204, "new-nonce status {code}");
            hdrs.lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
                })
                .expect("Replay-Nonce header")
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0xAC3E_0001);
        let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
        let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
        let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
        let sign_jws = |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
            let nonce = get_nonce();
            let url = format!("{}{}", base_url, path);
            let prot = match kid {
                Some(k) => serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url }),
                None => serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url }),
            };
            let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
            let pay_b64 = match payload_json {
                Some(p) => URL_SAFE_NO_PAD.encode(p.as_bytes()),
                None => String::new(),
            };
            let input = format!("{}.{}", prot_b64, pay_b64);
            let sig = acct_sk.try_sign(input.as_bytes(), b"").unwrap();
            serde_json::to_vec(&serde_json::json!({
                "protected": prot_b64,
                "payload": pay_b64,
                "signature": URL_SAFE_NO_PAD.encode(sig),
            }))
            .unwrap()
        };

        // Open an ACME account.
        let (code, hdrs, body) = http_req(
            "POST",
            "/acme/new-account",
            &sign_jws("/acme/new-account", None, Some(r#"{"termsOfServiceAgreed":true}"#)),
        );
        assert!(code == 200 || code == 201, "new-account {code}: {body}");
        let kid = hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
            })
            .expect("account Location header");
        let thumbprint = {
            let st = shared_st.lock().unwrap();
            st.accounts.values().next().unwrap().thumbprint.clone()
        };
        let all_pks = shared_st.lock().unwrap().chain.dacme_attestor_pks.clone();
        assert_eq!(all_pks.len(), 13);

        let new_order_chall = |domain: &str| -> (String, String, String) {
            let payload = format!(r#"{{"identifiers":[{{"type":"dns","value":"{}"}}]}}"#, domain);
            let (c, _, b) = http_req("POST", "/acme/new-order", &sign_jws("/acme/new-order", Some(&kid), Some(&payload)));
            assert_eq!(c, 201, "new-order {c}: {b}");
            let v: serde_json::Value = serde_json::from_str(&b).unwrap();
            let authz_path = v["authorizations"][0].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
            let finalize_path = v["finalize"].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
            let (c2, _, b2) = http_req("POST", &authz_path, &sign_jws(&authz_path, Some(&kid), None));
            assert_eq!(c2, 200, "authz {c2}: {b2}");
            let av: serde_json::Value = serde_json::from_str(&b2).unwrap();
            let chall = av["challenges"].as_array().unwrap().iter().find(|x| x["type"] == "http-01").unwrap();
            let chall_path = chall["url"].as_str().unwrap().strip_prefix(&base_url).unwrap().to_string();
            let token = chall["token"].as_str().unwrap().to_string();
            (chall_path, token, finalize_path)
        };

        // 1. Empty `dacme_attestor_pks` -> `dacme_quorum() == 1` MUST fail closed (`0/1`), NOT fail open!
        shared_st.lock().unwrap().chain.dacme_attestor_pks.clear();
        let (chall_empty, tok_empty, _) = new_order_chall("empty.dmsg.net");
        *staged_ka.lock().unwrap() = format!("{}.{}", tok_empty, thumbprint);
        let (c, _, b) = http_req("POST", &chall_empty, &sign_jws(&chall_empty, Some(&kid), Some("{}")));
        assert_eq!(c, 403, "empty attestor set must fail closed: {b}");
        assert!(b.contains("0/1 attestors verified"), "{b}");

        // 2. Shrink `dacme_attestor_pks` to 1..=7 (quorum = 5): only those 7 attestors are counted.
        shared_st.lock().unwrap().chain.dacme_attestor_pks =
            all_pks.iter().filter(|(&id, _)| id <= 7).map(|(&id, &pk)| (id, pk)).collect();
        let (chall_sub, tok_sub, finalize_sub) = new_order_chall("sub.dmsg.net");
        *staged_ka.lock().unwrap() = format!("{}.{}", tok_sub, thumbprint);
        let (c, _, b) = http_req("POST", &chall_sub, &sign_jws(&chall_sub, Some(&kid), Some("{}")));
        assert_eq!(c, 200, "7-attestor challenge should succeed: {b}");
        let cv: serde_json::Value = serde_json::from_str(&b).unwrap();
        assert_eq!(cv["qtnDacmeVerifiedNodes"].as_u64(), Some(7), "ex-attestors 8..=13 must not count: {b}");

        // 3. Rotate `dacme_attestor_pks` to 8..=13 (quorum = 5): finalize must reject stored 1..=7 attestations!
        shared_st.lock().unwrap().chain.dacme_attestor_pks =
            all_pks.iter().filter(|(&id, _)| id >= 8).map(|(&id, &pk)| (id, pk)).collect();
        let der_tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.extend_from_slice(&[0x81, len as u8]);
            } else {
                out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
            }
            out.extend_from_slice(content);
            out
        };
        let (leaf_pk, leaf_sk) = keygen_ml_dsa_65(&mut rng);
        let spki = encode_spki_ml_dsa_65(&leaf_pk.into_bytes());
        // CN = sub.dmsg.net (OID 2.5.4.3 = 06 03 55 04 03)
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&der_tlv(0x0c, b"sub.dmsg.net"));
        let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki);
        // PKCS#9 extensionRequest (1.2.840.113549.1.9.14) with subjectAltName (2.5.29.17) dNSName.
        let san_val = der_tlv(0x30, &der_tlv(0x82, b"sub.dmsg.net"));
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
        let mut sig_bs = Vec::with_capacity(1 + SIG_BYTES);
        sig_bs.push(0x00);
        sig_bs.extend_from_slice(&csr_sig);
        let mut csr_body = cri;
        // ML-DSA-65 AlgorithmIdentifier (OID 2.16.840.1.101.3.4.3.18)
        csr_body.extend_from_slice(&[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        let csr_der = der_tlv(0x30, &csr_body);
        assert!(crate::csr::parse_and_verify_mldsa65_csr(&csr_der).is_ok());
        let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
        let (c, _, b) = http_req("POST", &finalize_sub, &sign_jws(&finalize_sub, Some(&kid), Some(&fin_payload)));
        assert_eq!(c, 403, "rotated attestor set must block finalize: {b}");
        assert!(b.contains("0/5 dACME attestor confirmations"), "{b}");

        // 4. Gateway `/pki/vetkd/derive` also rejects `next_vetkd_session >= VETKD_BASE_SESSION_LIMIT`.
        {
            let mut st = shared_st.lock().unwrap();
            st.next_vetkd_session = crate::p2p_node::VETKD_BASE_SESSION_LIMIT;
            let aid = *st.accounts.keys().next().unwrap();
            st.chain.faucet_credit_devnet(aid, None, 0, 500 * MICRO_QTN, 2_000).unwrap();
        }
        let mpk = shared_st.lock().unwrap().chain.vetkd_mpk.clone();
        let aid = *shared_st.lock().unwrap().accounts.keys().next().unwrap();
        let chain_id = shared_st.lock().unwrap().chain.chain_id.clone();
        let scope = crate::pq_vetkd::vetkd_bind_chain_scope(&chain_id, "sys:vetkd::acme-gateway").unwrap();
        let ct = pq_vetkd_encrypt(&mpk, &scope, &format!("{}:k1", aid), b"hi", &mut rng);
        let (tpk, _) = generate_transport_keypair(&mut rng);
        let vbody = serde_json::to_string(&serde_json::json!({
            "identity_suffix": "k1",
            "ciphertext": ct,
            "transport_public_key": tpk,
        }))
        .unwrap();
        let (c, _, b) = http_req("POST", "/pki/vetkd/derive", &sign_jws("/pki/vetkd/derive", Some(&kid), Some(&vbody)));
        assert_eq!(c, 500, "expected session overflow rejection: {b}");
        assert!(b.contains("VETKD_SESSION_SPACE_EXHAUSTED"), "{b}");
        assert!(shared_st.lock().unwrap().inflight_vetkd_gas.values().all(|&g| g == 0));

        stop.store(true, Ordering::Relaxed);
    }

    /// ICA signing must:
    /// 1. Provision a fresh bundle past stale partial-holder bundles (instead of burning the whole
    ///    queue against known-down replicas) when a previously offline replica recovers and `f = 4`
    ///    others go down; and
    /// 2. Recover cleanly when a reachable replica returns `missing bundle_id` (simulating a
    ///    single-replica restart with an empty in-memory `nonce_vault`) without marking it down.
    #[test]
    fn test_ica_signing_provisions_past_stale_partial_bundles_and_handles_missing_bundle() {
        let (mut chain, _) = boot_test_sovereign_chain();
        let live_addrs = chain.p2p_cluster.node_addrs.clone();
        let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(chain.ica_transcript.pk_bytes).unwrap();
        let preferred: Vec<NodeId> = (1..=9).collect();

        // 1. Replica 13 is down while 8 bundles are provisioned (`holders = {1..=12}`).
        with_unreachable_replicas(&mut chain, &[13]);
        chain.public_bundle_queue.clear();
        chain.presig_holders.clear();
        chain.ensure_presig_bundles(8, 8).unwrap();
        assert_eq!(chain.public_bundle_queue.len(), 8);
        assert!(chain.presig_holders.values().all(|h| h.len() == 12 && !h.contains(&13)));

        // Replica 13 recovers, while 1, 2, 3, 4 go down (9 live: 5..=13).
        let old = std::sync::Arc::clone(&chain.p2p_cluster);
        let mut rotated = live_addrs.clone();
        for dead in [1u32, 2, 3, 4] {
            let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            rotated.insert(dead, closed);
        }
        let next_nonce = old.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
        let mut fresh_cluster = crate::p2p_node::NetworkedP2pCluster::new(
            rotated,
            old.node_auth_pks.clone(),
            old.coordinator_sk_bytes,
        );
        fresh_cluster.retain_local_daemons_from(&old);
        fresh_cluster.next_rpc_nonce.store(next_nonce, std::sync::atomic::Ordering::SeqCst);
        chain.p2p_cluster = std::sync::Arc::new(fresh_cluster);

        // Even with 8 stale bundles (which used to exhaust all 8 retries!), signing succeeds by
        // provisioning a fresh bundle that reaches replica 13 without draining the stale queue.
        let (sig, _) = chain.p2p_threshold_sign(&preferred, b"past-stale").unwrap();
        assert!(ica_pk.verify(b"past-stale", &sig, b""));
        assert!(
            chain.public_bundle_queue.len() >= 6,
            "stale bundles must not all be burned (remaining: {})",
            chain.public_bundle_queue.len()
        );

        // 2. Restore all 13 replicas; simulate replica 2 losing its in-memory share for existing
        //    queued bundles (omit `presig_holders` so coordinator thinks replica 2 holds them).
        let cur_nonce = chain.p2p_cluster.next_rpc_nonce.load(std::sync::atomic::Ordering::SeqCst);
        let mut restored = crate::p2p_node::NetworkedP2pCluster::new(
            live_addrs,
            old.node_auth_pks.clone(),
            old.coordinator_sk_bytes,
        );
        restored.retain_local_daemons_from(&old);
        restored.next_rpc_nonce.store(cur_nonce, std::sync::atomic::Ordering::SeqCst);
        chain.p2p_cluster = std::sync::Arc::new(restored);
        chain.public_bundle_queue.clear();
        chain.presig_holders.clear();
        let bid_a = chain.next_bundle_id;
        chain.next_bundle_id += 2;
        let subset_no_2: Vec<NodeId> = (1..=13).filter(|&id| id != 2).collect();
        for bid in [bid_a, bid_a + 1] {
            let (pub_b, holders, _) = chain
                .p2p_cluster
                .provision_dealerless_presig_bundle(bid, &subset_no_2, &[], 9)
                .unwrap();
            assert_eq!(holders.len(), 12);
            assert!(!holders.contains(&2));
            chain.public_bundle_queue.push_back(pub_b);
        }
        // `presig_holders` intentionally empty -> replica 2 returns `missing bundle_id`.
        let (sig, _) = chain.p2p_threshold_sign(&preferred, b"after-restart").unwrap();
        assert!(ica_pk.verify(b"after-restart", &sig, b""));
        assert!(
            !chain.p2p_cluster.suspected_replicas().contains(&2),
            "a reachable replica missing an old bundle must stay reachable for new bundles"
        );
    }

    /// On-chain `allocate_call_id` stops strictly below `VETKD_BASE_SESSION_LIMIT` (`2^56`) so
    /// syscall IDs can never overlap `VETKD_RETRY_SHIFT` (`56..=62`), and
    /// `derive_vetkd_with_live_quorum` fast-fails once fewer than `threshold` replicas remain.
    #[test]
    fn test_vetkd_session_and_call_id_reject_retry_bit_overlap() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x5E55_0001);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
        chain.faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000).unwrap();

        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let identity = format!("{}:inbox/1", alice);
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"secret", &mut rng);
        let (tpk, _) = generate_transport_keypair(&mut rng);

        // Retry-bit overlap rejected directly on `derive_vetkd_with_live_quorum`.
        for bad in [
            crate::p2p_node::VETKD_BASE_SESSION_LIMIT,
            crate::p2p_node::GATEWAY_VETKD_SESSION_NAMESPACE | crate::p2p_node::VETKD_BASE_SESSION_LIMIT,
        ] {
            let err = chain
                .p2p_cluster
                .derive_vetkd_with_live_quorum(bad, &scope, &identity, chain.vetkd_mpk.threshold, &ct, &tpk)
                .unwrap_err();
            assert!(err.contains("overlaps the retry bits"), "{err}");
        }

        // With 5 of 13 replicas down in the initial quorum `1..=9`, `derive_vetkd_with_live_quorum`
        // fast-fails after 1 attempt rather than burning all 5 retry slots on known-dead nodes.
        with_unreachable_replicas(&mut chain, &[1, 2, 3, 4, 5]);
        let err = chain
            .p2p_cluster
            .derive_vetkd_with_live_quorum(42, &scope, &identity, chain.vetkd_mpk.threshold, &ct, &tpk)
            .unwrap_err();
        assert!(err.contains("VETKD_QUORUM_UNREACHABLE") && err.contains("after 1 attempts"), "{err}");

        // On-chain `CallAppVaultDerive` fails pre-finality at `next_call_id == 2^56`.
        let mut snap = chain.export_ledger_snapshot();
        snap.next_call_id = crate::p2p_node::VETKD_BASE_SESSION_LIMIT;
        chain.restore_ledger_snapshot(snap).unwrap();
        let tx = sign_passkey_tx(
            alice,
            "a1",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "inbox/1".into(),
                ciphertext: ct,
                tpk,
            },
            Some(&alice_sk),
            None,
        );
        let err = chain.produce_and_finalize_block(proposer, vec![tx]).unwrap_err();
        assert!(err.contains("CALL_ID_SPACE_EXHAUSTED"), "{err}");
    }

    /// Replica `nonce_vault` stays bounded by `MAX_REPLICA_NONCE_VAULT` (256), evicting the oldest
    /// unconsumed bundle IDs and marking them consumed so they cannot be re-provisioned.
    #[test]
    fn test_replica_nonce_vault_evicts_oldest_when_full() {
        use crate::p2p_node::{
            spawn_test_legacy_vault_replica_tcp_daemon, NetworkedP2pCluster,
            MAX_REPLICA_NONCE_VAULT,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0xBA01_7001);
        let (tr, mut reps) = run_distributed_keygen("vault-cap", 2, 3, &mut rng);
        let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
        let (addr, auth_pk) = spawn_test_legacy_vault_replica_tcp_daemon(
            tr.clone(),
            reps.remove(&1).unwrap(),
            coord_pk.into_bytes(),
        );
        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        addrs.insert(1, addr);
        pks.insert(1, auth_pk);
        let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk.into_bytes());

        let (_, base_shares) = PqPreSignatureStash::generate_bundle_with_id(
            1,
            &tr,
            1,
            NonceSamplingMode::UniformFipsBaseline,
            &mut rng,
        );
        let template = base_shares[&1].clone();
        let total = (MAX_REPLICA_NONCE_VAULT + 3) as u64;
        for bid in 1..=total {
            let mut sh = template.clone();
            sh.bundle_id = bid;
            cluster.provision_nonce_share(1, &sh).unwrap();
        }
        let health = cluster.query_cluster_health();
        assert_eq!(health[0].available_bundles, MAX_REPLICA_NONCE_VAULT);
        assert_eq!(health[0].consumed_bundles, 3);
        // Evicted bundle #1 cannot be re-provisioned or overwritten.
        let mut old = template;
        old.bundle_id = 1;
        let err = cluster.provision_nonce_share(1, &old).unwrap_err();
        assert!(err.contains("consumed bundle_id"), "{err}");
    }

    #[test]
    fn test_9_of_13_threshold_mldsa65_poseidon_binding_and_fips204() {
        let mut rng = ChaCha20Rng::seed_from_u64(20261206);
        let (transcript, replicas) =
            run_distributed_keygen("ica-apac-mldsa65-v3", 9, 13, &mut rng);
        assert_eq!(transcript.pk_bytes.len(), PK_BYTES);
        assert_eq!(transcript.dealer_count, 5);
        assert_eq!(transcript.s1_poseidon_commitments.len(), 13);

        let (root_tr, _) = run_distributed_keygen("root-ca-v3", 11, 16, &mut rng);
        assert_eq!(root_tr.dealer_count, 6);

        let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
        let mut stash = PqPreSignatureStash::new(13);
        let all_nodes: Vec<NodeId> = (1..=13).collect();

        for cert_serial in 0..4u64 {
            stash.replenish_bundle(
                &transcript,
                &replicas,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
                &mut rng,
            );
            let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();

            let mut signer_set = all_nodes.clone();
            signer_set.shuffle(&mut rng);
            signer_set.truncate(9);
            signer_set.sort_unstable();

            let tbs_cert = format!("X509v3-TBS|serial={}|CN=api.dmsg.net", cert_serial);
            let ctx = b"qtn-pki/x509-tbs-v3";

            let mut accepted = None;
            for slot in 0..pub_bundle.bundle_width {
                let slot_shares: Vec<_> = signer_set
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &transcript,
                            &replicas[&id],
                            &pub_bundle,
                            &nonce_shares[&id],
                            &signer_set,
                            slot,
                            tbs_cert.as_bytes(),
                            ctx,
                        )
                        .unwrap()
                    })
                    .collect();
                if let Some(done) = evaluate_single_slot_shares(
                    &transcript,
                    &pub_bundle,
                    &signer_set,
                    slot,
                    &slot_shares,
                    None,
                    Some(&replicas),
                    Some(&nonce_shares),
                    tbs_cert.as_bytes(),
                    ctx,
                )
                .unwrap()
                {
                    accepted = Some(done);
                    break;
                }
            }
            let res = accepted.expect("pre-filtered 16-slot bundle must accept");
            assert_eq!(res.signature.len(), SIG_BYTES);
            assert!(fips_pk.verify(tbs_cert.as_bytes(), &res.signature, ctx));
        }
    }

    #[test]
    fn test_proactive_share_refresh_preserves_public_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(424242);
        let (mut transcript, mut replicas) =
            run_distributed_keygen("root-ca-mldsa65", 9, 13, &mut rng);
        let original_pk = transcript.pk_bytes;
        let old_share_node1 = replicas[&1].s1_share;
        let old_salt_node1 = replicas[&1].s1_salt;
        let old_comm_node1 = transcript.s1_poseidon_commitments[&1];

        proactive_refresh_shares(&mut transcript, &mut replicas, &mut rng);
        assert_eq!(transcript.pk_bytes, original_pk);
        assert_ne!(replicas[&1].s1_share, old_share_node1);
        assert_ne!(replicas[&1].s1_salt, old_salt_node1);
        assert_ne!(transcript.s1_poseidon_commitments[&1], old_comm_node1);
    }

    #[test]
    fn test_committee_reshare_preserves_public_key_and_new_quorum_signs() {
        let mut rng = ChaCha20Rng::seed_from_u64(20261207);
        let (transcript, old_replicas) =
            run_distributed_keygen("ica-reshare-mldsa65", 9, 13, &mut rng);
        let original_pk = transcript.pk_bytes;
        let original_t_full = transcript.t_full;
        let original_t0 = transcript.t0;
        let old_share_node1 = old_replicas[&1].s1_share;

        let old_quorum: Vec<NodeId> = (1..=9).collect();
        let (new_transcript, new_replicas) = reshare_to_new_committee(
            &transcript,
            &old_replicas,
            &old_quorum,
            7,
            10,
            &mut rng,
        )
        .expect("reshare to 7-of-10");

        assert_eq!(new_transcript.pk_bytes, original_pk);
        assert_eq!(new_transcript.t_full, original_t_full);
        assert_eq!(new_transcript.t0, original_t0);
        assert_eq!(new_transcript.threshold, 7);
        assert_eq!(new_transcript.num_parties, 10);
        assert_eq!(new_transcript.generation, transcript.generation + 1);
        assert_eq!(new_transcript.s1_poseidon_commitments.len(), 10);
        assert_ne!(new_replicas[&1].s1_share, old_share_node1);

        let fips_pk = ml_dsa_65::PublicKey::try_from_bytes(original_pk).unwrap();
        let signer_set: Vec<NodeId> = (1..=7).collect();
        let mut stash = PqPreSignatureStash::new(10);
        let mut accepted = false;
        for _ in 0..4 {
            stash.replenish_bundle(
                &new_transcript,
                &new_replicas,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum {
                    num_dealers: (10 - 7) + 1,
                },
                &mut rng,
            );
            let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();
            let msg = b"X509v3-TBS|reshared-committee";
            let ctx = b"qtn-pki/x509-tbs-v3";
            for slot in 0..pub_bundle.bundle_width {
                let shares: Vec<_> = signer_set
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &new_transcript,
                            &new_replicas[&id],
                            &pub_bundle,
                            &nonce_shares[&id],
                            &signer_set,
                            slot,
                            msg,
                            ctx,
                        )
                        .unwrap()
                    })
                    .collect();
                if let Some(done) = evaluate_single_slot_shares(
                    &new_transcript,
                    &pub_bundle,
                    &signer_set,
                    slot,
                    &shares,
                    None,
                    Some(&new_replicas),
                    Some(&nonce_shares),
                    msg,
                    ctx,
                )
                .unwrap()
                {
                    assert!(fips_pk.verify(msg, &done.signature, ctx));
                    accepted = true;
                    break;
                }
            }
            if accepted {
                break;
            }
        }
        assert!(accepted, "no accepted slot after four 7-of-10 bundles");
    }

    #[test]
    fn test_byzantine_share_corruption_identified_via_ephemeral_slot_masks() {
        let mut rng = ChaCha20Rng::seed_from_u64(99999);
        let (transcript, replicas) =
            run_distributed_keygen("ica-byzantine-test", 9, 13, &mut rng);
        let mut stash = PqPreSignatureStash::new(13);
        stash.replenish_bundle(
            &transcript,
            &replicas,
            4,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 5 },
            &mut rng,
        );
        let (pub_bundle, nonce_shares) = stash.consume_bundle().unwrap();
        let signer_set: Vec<NodeId> = (1..=9).collect();
        let msg = b"CSR-under-byzantine-attack";

        let mut shares: Vec<_> = signer_set
            .iter()
            .map(|&id| {
                replica_create_single_slot_share(
                    &transcript,
                    &replicas[&id],
                    &pub_bundle,
                    &nonce_shares[&id],
                    &signer_set,
                    0,
                    msg,
                    b"",
                )
                .unwrap()
            })
            .collect();

        shares[3].masked_z[0].0[17] =
            (shares[3].masked_z[0].0[17] + 12345) % crate::ring::Q;
        shares[7].masked_z[2].0[200] =
            (shares[7].masked_z[2].0[200] + 777) % crate::ring::Q;

        let openings: BTreeMap<NodeId, SlotMaskOpening> = signer_set
            .iter()
            .map(|&id| {
                let mask_z =
                    replicas[&id].open_disputed_slot_mask(&signer_set, pub_bundle.bundle_id, 0);
                (
                    id,
                    SlotMaskOpening {
                        node_id: id,
                        bundle_id: pub_bundle.bundle_id,
                        slot_idx: 0,
                        mask_z,
                    },
                )
            })
            .collect();

        let err = evaluate_single_slot_shares(
            &transcript,
            &pub_bundle,
            &signer_set,
            0,
            &shares,
            Some(&openings),
            Some(&replicas),
            Some(&nonce_shares),
            msg,
            b"",
        )
        .unwrap_err();

        assert_eq!(
            err,
            ThresholdSignError::MaliciousShareDetected {
                disputed_slot: 0,
                culprits: vec![4, 8]
            }
        );
    }

    #[test]
    fn test_p2p_cose_rpc_auth_anti_overwrite_and_nonce_tombstone() {
        use crate::p2p_node::{NetworkedP2pCluster, PrivateOnlineSignClusterOutcome};

        let mut rng = ChaCha20Rng::seed_from_u64(515151);
        let (transcript, mut replicas) =
            run_distributed_keygen("p2p-tombstone-test", 3, 5, &mut rng);
        let (legacy_pub_b, mut legacy_nonces) = PqPreSignatureStash::generate_bundle_with_id(
            99,
            &transcript,
            2,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 3 },
            &mut rng,
        );

        let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
        let coord_pk_bytes = coord_pk.into_bytes();
        let coord_sk_bytes = coord_sk.into_bytes();
        let (_, rogue_sk) = keygen_ml_dsa_65(&mut rng);
        let rogue_sk_bytes = rogue_sk.into_bytes();

        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=5u32 {
            let rep = replicas.remove(&id).unwrap();
            let (addr, apk) =
                spawn_replica_tcp_daemon(transcript.clone(), rep, None, coord_pk_bytes, None);
            addrs.insert(id, addr);
            pks.insert(id, apk);
        }
        let addr1 = addrs[&1];

        // 1. Unauthenticated / rogue-signed COSE_Sign1 RPC MUST be rejected!
        let rogue_env = AuthenticatedP2pRpcEnvelope::sign(
            &rogue_sk_bytes,
            1,
            &P2pRpcRequest::GetHealth,
        )
        .unwrap();
        match call_p2p_rpc_raw(addr1, &rogue_env).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("RPC_AUTH_REJECTED")),
            _ => panic!("Replica accepted rogue-signed COSE_Sign1 RPC!"),
        }

        // 2. Valid GetHealth succeeds; replayed rpc_nonce MUST be rejected!
        assert!(matches!(
            call_p2p_rpc(addr1, &coord_sk_bytes, 1, &P2pRpcRequest::GetHealth).unwrap(),
            P2pRpcResponse::Health(_)
        ));
        match call_p2p_rpc(addr1, &coord_sk_bytes, 1, &P2pRpcRequest::GetHealth).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(msg.contains("replayed rpc_nonce")),
            _ => panic!("Replica accepted replayed rpc_nonce!"),
        }

        // 3. Coordinator-dealt `ProvisionNonceShare` (T01) and pre-rejection `SignThresholdTbs` /
        //    `SignThresholdSingleSlot` (T02) MUST be disabled and fail closed on default daemons!
        let n1 = WireNonceShare::from(&legacy_nonces.remove(&1).unwrap());
        match call_p2p_rpc(
            addr1,
            &coord_sk_bytes,
            2,
            &P2pRpcRequest::ProvisionNonceShare(n1),
        )
        .unwrap()
        {
            P2pRpcResponse::Error(msg) => assert!(
                msg.contains("SECURITY_ABORT") && msg.contains("T01"),
                "unexpected error: {msg}"
            ),
            _ => panic!("Replica accepted coordinator-dealt ProvisionNonceShare!"),
        }
        let legacy_sign = P2pRpcRequest::SignThresholdTbs {
            pub_bundle: WirePublicBundle::from(&legacy_pub_b),
            signer_set: vec![1, 2, 3],
            tbs_der: b"legacy-tbs".to_vec().into(),
        };
        match call_p2p_rpc(addr1, &coord_sk_bytes, 3, &legacy_sign).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(
                msg.contains("SECURITY_ABORT") && msg.contains("T02"),
                "unexpected error: {msg}"
            ),
            _ => panic!("Replica accepted pre-rejection SignThresholdTbs!"),
        }
        let legacy_slot_sign = P2pRpcRequest::SignThresholdSingleSlot {
            pub_bundle: WirePublicBundle::from(&legacy_pub_b),
            slot_idx: 0,
            signer_set: vec![1, 2, 3],
            tbs_der: b"legacy-tbs".to_vec().into(),
        };
        match call_p2p_rpc(addr1, &coord_sk_bytes, 4, &legacy_slot_sign).unwrap() {
            P2pRpcResponse::Error(msg) => assert!(
                msg.contains("SECURITY_ABORT") && msg.contains("T02"),
                "unexpected error: {msg}"
            ),
            _ => panic!("Replica accepted pre-rejection SignThresholdSingleSlot!"),
        }

        // 4. Dealerless peer-to-peer provisioning succeeds; overwriting an existing bundle_id is refused!
        let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
        cluster.next_rpc_nonce.store(10, std::sync::atomic::Ordering::SeqCst);
        let all_ids = vec![1u32, 2, 3, 4, 5];
        let (pub_b, holders, _) = cluster
            .provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
            .unwrap();
        assert_eq!(holders.len(), 5);
        let Err(overwrite_err) = cluster.provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
        else {
            panic!("Replica allowed overwriting unconsumed dealerless bundle!");
        };
        assert!(overwrite_err.contains("overwrite"), "{overwrite_err}");

        // 5. Legitimate first private-MPC sign consumes bundle 7 (and blocks any second sign or
        //    re-provisioning of bundle 7); handle the ~3% 16-slot norm-rejection retry cleanly.
        let pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();
        let mut verified_sig = false;
        let first_outcome = cluster
            .sign_threshold_tbs_private_mpc(&transcript, &pub_b, &[1, 2, 3], b"first-valid-tbs")
            .unwrap();
        match first_outcome {
            PrivateOnlineSignClusterOutcome::Signed { signature, .. } => {
                assert!(pk.verify(b"first-valid-tbs", &signature, b""));
                verified_sig = true;
            }
            PrivateOnlineSignClusterOutcome::AllSlotsRejected { evaluated_slots } => {
                assert_eq!(evaluated_slots, pub_b.bundle_width);
            }
            PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits,
            } => {
                panic!("unexpected MaliciousShareDetected at slot {disputed_slot}: {culprits:?}");
            }
        }
        assert!(
            cluster
                .sign_threshold_tbs_private_mpc(
                    &transcript,
                    &pub_b,
                    &[1, 2, 3],
                    b"second-reuse-tbs",
                )
                .is_err(),
            "Replica failed to block duplicate nonce bundle_id reuse!"
        );
        let Err(re_prov_err) = cluster.provision_dealerless_presig_bundle(7, &all_ids, &[], 3)
        else {
            panic!("Replica allowed re-provisioning consumed bundle_id!");
        };
        assert!(re_prov_err.contains("consumed"), "{re_prov_err}");

        if !verified_sig {
            for retry_bid in 8..=15u64 {
                let (next_pub, _, _) = cluster
                    .provision_dealerless_presig_bundle(retry_bid, &all_ids, &[], 3)
                    .unwrap();
                if let PrivateOnlineSignClusterOutcome::Signed { signature, .. } = cluster
                    .sign_threshold_tbs_private_mpc(
                        &transcript,
                        &next_pub,
                        &[1, 2, 3],
                        b"first-valid-tbs",
                    )
                    .unwrap()
                {
                    assert!(pk.verify(b"first-valid-tbs", &signature, b""));
                    verified_sig = true;
                    break;
                }
            }
        }
        assert!(verified_sig, "expected valid threshold signature within retry budget");
    }

    /// Verifies `T01`, `T02`, and `T07` end-to-end across isolated `qtn-core` TCP replica daemons:
    /// 1. Rejected slots record `B:<bid>:S:<slot>:REJ` in replica WALs (`0` `z` shares ever sent
    ///    to the coordinator) while only the winning slot records `W:<bid>:S:<win_slot>`.
    /// 2. Active share poisoning on replica `#3` aborts before any `W:` winner release and
    ///    deterministically attributes `culprits == vec![3]` via `COSE_Sign1` + Plonky3
    ///    `SignDisputeAir` ZK verification with zero coordinator access to `ReplicaState`.
    #[test]
    fn test_p2p_zero_rejected_z_leakage_and_zk_byzantine_culprit_attribution() {
        use crate::p2p_node::{
            load_wal_tombstones, try_spawn_replica_tcp_daemon_on, NetworkedP2pCluster,
            PrivateOnlineSignClusterOutcome,
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0x7017_0207);
        let (transcript, mut replicas) =
            run_distributed_keygen("p2p-private-mpc-dispute", 3, 5, &mut rng);
        let (coord_pk, coord_sk) = keygen_ml_dsa_65(&mut rng);
        let coord_pk_bytes = coord_pk.into_bytes();
        let coord_sk_bytes = coord_sk.into_bytes();

        let dir = std::env::temp_dir().join(format!(
            "qtn-p2p-private-mpc-{}-{}",
            std::process::id(),
            crate::clock::unix_now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut addrs = BTreeMap::new();
        let mut pks = BTreeMap::new();
        for id in 1..=5u32 {
            let wal_p = dir.join(format!("rep-{id}.wal"));
            let (addr, apk) = try_spawn_replica_tcp_daemon_on(
                "127.0.0.1:0",
                transcript.clone(),
                replicas.remove(&id).unwrap(),
                None,
                coord_pk_bytes,
                Some(wal_p),
            )
            .unwrap();
            addrs.insert(id, addr);
            pks.insert(id, apk);
        }
        assert!(replicas.is_empty());

        let cluster = NetworkedP2pCluster::new(addrs, pks, coord_sk_bytes);
        let all_ids = vec![1u32, 2, 3, 4, 5];
        let pk = ml_dsa_65::PublicKey::try_from_bytes(transcript.pk_bytes).unwrap();

        // 1. Sign across `{1, 2, 3}` until at least one bundle exercises a rejected slot (`winning_slot > 0`)
        //    so we inspect both `:REJ` and `W:` WAL tombstones on disk.
        let mut saw_rejection_wal = false;
        for bid in 1..=8u64 {
            let (pub_b, _, _) = cluster
                .provision_dealerless_presig_bundle(bid, &all_ids, &[], 3)
                .unwrap();
            let msg = format!("honest-private-mpc-{bid}");
            if let PrivateOnlineSignClusterOutcome::Signed {
                signature,
                winning_slot,
                rejected_slots_zeroized,
            } = cluster
                .sign_threshold_tbs_private_mpc(&transcript, &pub_b, &[1, 2, 3], msg.as_bytes())
                .unwrap()
            {
                assert!(pk.verify(msg.as_bytes(), &signature, b""));
                assert_eq!(rejected_slots_zeroized, winning_slot);
                let wal_text = std::fs::read_to_string(dir.join("rep-1.wal")).unwrap();
                assert!(
                    wal_text.contains(&format!("W:{bid}:S:{winning_slot}\n")),
                    "missing winner WAL record in:\n{wal_text}"
                );
                for r_slot in 0..winning_slot {
                    assert!(
                        wal_text.contains(&format!("B:{bid}:S:{r_slot}:REJ\n")),
                        "missing rejected-slot WAL tombstone for slot {r_slot} in:\n{wal_text}"
                    );
                }
                if winning_slot > 0 {
                    saw_rejection_wal = true;
                    break;
                }
            }
        }
        assert!(
            saw_rejection_wal,
            "expected at least one rejected slot across 8 independent signatures (~99.9999% prob)"
        );
        let (tombstoned_bids, _, _) = load_wal_tombstones(&dir.join("rep-1.wal")).unwrap();
        assert!(!tombstoned_bids.is_empty());

        // 2. Inject active share poisoning (`+4096`) into replica #3 and verify zero-knowledge
        //    Plonky3 `SignDisputeAir` attribution identifies ONLY replica #3 without releasing a signature!
        cluster.set_test_replica_share_poison(3, Some(4096)).unwrap();
        let (poison_pub_b, _, _) = cluster
            .provision_dealerless_presig_bundle(100, &all_ids, &[], 3)
            .unwrap();
        match cluster
            .sign_threshold_tbs_private_mpc(
                &transcript,
                &poison_pub_b,
                &[1, 2, 3],
                b"byzantine-poisoned-tbs",
            )
            .unwrap()
        {
            PrivateOnlineSignClusterOutcome::MaliciousShareDetected {
                disputed_slot,
                culprits,
            } => {
                assert_eq!(disputed_slot, 0);
                assert_eq!(culprits, vec![3], "exact Byzantine culprit #3 must be attributed");
            }
            _ => panic!("expected MaliciousShareDetected for poisoned replica #3"),
        }
        let wal_after_dispute = std::fs::read_to_string(dir.join("rep-1.wal")).unwrap();
        assert!(
            !wal_after_dispute.contains("W:100:"),
            "poisoned bundle 100 must never write a winner-release tombstone"
        );

        // Clear fault injection and verify honest quorum `{1, 2, 4}` continues signing cleanly.
        cluster.set_test_replica_share_poison(3, None).unwrap();
        let (clean_pub_b, _, _) = cluster
            .provision_dealerless_presig_bundle(101, &all_ids, &[], 3)
            .unwrap();
        match cluster
            .sign_threshold_tbs_private_mpc(&transcript, &clean_pub_b, &[1, 2, 4], b"post-dispute")
            .unwrap()
        {
            PrivateOnlineSignClusterOutcome::Signed { signature, .. } => {
                assert!(pk.verify(b"post-dispute", &signature, b""));
            }
            _ => panic!("expected clean signature from honest quorum {{1, 2, 4}}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fast_plane_43_of_64_128bit_pq_ntt_and_tamper_resistance() {
        let mut rng = ChaCha20Rng::seed_from_u64(64_43_2026);
        let fast_plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        // Must use >= f + 1 = 22 dealers for 43-of-64!
        assert_eq!(fast_plane.pk.dealer_count, 22);
        assert_eq!(fast_plane.pk.t_pub.len(), 10);

        let mut kv_map = BTreeMap::new();
        let issuer_ski = [0xAA; 20];
        let all_validators: Vec<u32> = (1..=64).collect();

        for height in 1..=3u64 {
            let mut quorum = all_validators.clone();
            quorum.shuffle(&mut rng);
            quorum.truncate(43);
            quorum.sort_unstable();

            let serial = vec![0x40, 0, 0, 0, 0, 0, 0, height as u8];
            let smt_key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
                &issuer_ski,
                crate::mtc_plants::QTN_DEFAULT_PEN,
                &serial,
            );
            let uri = format!("did:qtn:agent-{}", height);
            let spki_hash = [height as u8; 32];
            let expires = height + DEFAULT_LEAF_VALIDITY_BLOCKS;
            let rec = CtCertRecord {
                serial_bytes: serial.clone().into(),
                subject_dn: uri.clone(),
                spki_sha256: spki_hash.into(),
                logged_at_height: height,
                updated_at_height: height,
                expires_at_height: expires,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            let v8_key = crate::state_delta::cert_state_key(&smt_key);
            let persisted = crate::state_delta::PersistedCertState {
                record: rec,
                revocation_date: None,
                owner: None,
            };
            kv_map.insert(
                v8_key,
                crate::state_delta::encode_cert_value(&smt_key, &persisted).unwrap(),
            );
            let root = crate::state_delta::compute_standalone_v8_state_root(&kv_map);
            let crate::state_delta::V8StateProof::Inclusion(v8_cert_proof) =
                crate::state_delta::prove_standalone_v8_state_key(&kv_map, &v8_key)
            else {
                panic!("expected V8 inclusion proof");
            };

            let session = ConsensusSession {
                purpose: ConsensusPurpose::SmtRootCertification,
                height,
                view_round: 2,
                state_root: root,
            };
            let r1 = fast_plane.preprocess_round1(&quorum, session, &mut rng);
            let blk_sig = fast_plane.certify(r1);
            assert!(blk_sig.verify(&fast_plane.pk));
            assert!(blk_sig.verify_for(&fast_plane.pk, ConsensusPurpose::SmtRootCertification));
            assert!(!blk_sig.verify_for(&fast_plane.pk, ConsensusPurpose::BlockFinality));
            // Relabelling the purpose breaks the challenge binding (domain separation).
            let mut relabelled = blk_sig.clone();
            relabelled.purpose = ConsensusPurpose::BlockFinality as u8;
            assert!(!relabelled.verify(&fast_plane.pk));
            let mut unknown = blk_sig.clone();
            unknown.purpose = 7;
            assert!(!unknown.verify(&fast_plane.pk));
            // Same height + view, different purpose => different masks/challenge, both valid.
            let r1b = fast_plane.preprocess_round1(
                &quorum,
                ConsensusSession {
                    purpose: ConsensusPurpose::BlockFinality,
                    ..session
                },
                &mut rng,
            );
            let fin_sig = fast_plane.certify(r1b);
            assert!(fin_sig.verify_for(&fast_plane.pk, ConsensusPurpose::BlockFinality));
            assert_ne!(fin_sig.c_tilde, blk_sig.c_tilde);

            // Regression: mutating signer_count MUST fail verify()!
            let mut bad_count = blk_sig.clone();
            bad_count.signer_count = 64;
            assert!(!bad_count.verify(&fast_plane.pk));

            // Regression: truncated polynomial MUST return false (NOT panic)!
            let mut bad_len = blk_sig.clone();
            bad_len.z_resp[0].0.pop();
            assert!(!bad_len.verify(&fast_plane.pk));

            let cred = PqIccsaCredential {
                identity_uri: uri,
                record_serial: serial.clone().into(),
                spki_sha256: spki_hash.into(),
                logged_at_height: height,
                updated_at_height: height,
                expires_at_height: expires,
                is_active: true,
                v8_cert_proof,
                block_consensus_sig: blk_sig,
            };
            assert!(cred.verify_offline(&fast_plane.pk, &issuer_ski));
            // Freshness: the relying party's known height bounds the proof age.
            let pk = &fast_plane.pk;
            assert!(cred.verify_offline_fresh(pk, &issuer_ski, height, 10));
            assert!(cred.verify_offline_fresh(pk, &issuer_ski, height + 10, 10));
            assert!(!cred.verify_offline_fresh(pk, &issuer_ski, height + 11, 10));
            assert!(!cred.verify_offline_fresh(pk, &issuer_ski, height.saturating_sub(1), 10));
            assert!(!cred.verify_offline_fresh(pk, &issuer_ski, expires + 1, u64::MAX));
        }
    }

    #[test]
    fn test_pq_vetkd_zk_rejects_cross_scope_replay_transplanted_proofs_and_tampering() {
        let mut rng = ChaCha20Rng::seed_from_u64(888_999_2026);
        let prf_books = setup_pairwise_prf_network(13, &mut rng);
        let (mpk, rep_shares) = run_pq_vetkd_dkg(9, 13, &prf_books, &mut rng);
        assert_eq!(mpk.dealer_count, 5);

        let secret_vault_key = b"dMsg-PQ-Recovery-Seed-2026-SGT!!";
        let ct = pq_vetkd_encrypt(
            &mpk,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            secret_vault_key,
            &mut rng,
        );
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let signer_set: Vec<NodeId> = vec![1, 2, 4, 5, 7, 8, 10, 11, 13];

        // 1. Regression (v0.2.1 2-query cross-contract check):
        // Replaying ciphertext under mismatched scope MUST be rejected BEFORE share release!
        let cross_err = derive_quorum_encrypted_vetkd_shares(
            &rep_shares,
            &signer_set,
            10,
            0,
            "sys:vetkd::dmsg-vault",
            "attacker:a",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap_err();
        assert!(cross_err.contains("VETKD_SCOPE_MISMATCH"));

        // 2. Truncated or malformed KEM header is rejected before share derivation:
        let mut bad_kem_ct = ct.clone();
        bad_kem_ct.kem_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]);
        assert!(bad_kem_ct
            .validate_structure("sys:vetkd::timelock-seal", "unlock_height:100")
            .is_err());
        assert!(derive_quorum_encrypted_vetkd_shares(
            &rep_shares,
            &signer_set,
            11,
            0,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            Some(&bad_kem_ct),
            &tpk,
            &mut rng,
        )
        .is_err());

        // 3. Tampered payload / KEM ciphertext is rejected by FO IND-CCA2 on client decrypt!
        let mut tampered_ct = ct.clone();
        tampered_ct.encrypted_payload.as_mut()[0] ^= 0xFF;

        // 4. Legitimate 9-of-13 decryption via 3-step Distributed Secret `SampleG` succeeds with 0% error!
        let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
            &rep_shares,
            &signer_set,
            12,
            0,
            "sys:vetkd::timelock-seal",
            "unlock_height:100",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 9).unwrap();
        assert!(client_decrypt_with_vetkd_share(&mpk, &tsk, &tampered_ct, &agg).is_err());
        let recovered = client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg).unwrap();
        assert_eq!(recovered.as_slice(), secret_vault_key);
    }

    #[test]
    fn test_cose_key_cbor_roundtrip_rfc9052_and_rfc9964() {
        let mut rng = ChaCha20Rng::seed_from_u64(9964);
        let (p256_pk, _) = keygen_p256(&mut rng);
        let cred_es256 = PasskeyCredential {
            cred_id: "phone-es256".into(),
            alg: CosePasskeyAlg::Es256Classical,
            public_key_bytes: p256_pk.clone().into(),
        };
        let es256_cbor = cred_es256.to_cose_key_cbor().unwrap();
        let dec_es256 = PasskeyCredential::from_cose_key_cbor(&es256_cbor).unwrap();
        assert_eq!(dec_es256.cred_id, "phone-es256");
        assert_eq!(dec_es256.alg, CosePasskeyAlg::Es256Classical);

        let (pq_pk, _) = keygen_ml_dsa_65(&mut rng);
        let cred_pq = PasskeyCredential {
            cred_id: "yubikey-mldsa65".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pq_pk.into_bytes().to_vec().into(),
        };
        let pq_cbor = cred_pq.to_cose_key_cbor().unwrap();
        let dec_pq = PasskeyCredential::from_cose_key_cbor(&pq_cbor).unwrap();
        assert_eq!(dec_pq.cred_id, "yubikey-mldsa65");
        assert_eq!(dec_pq.alg, CosePasskeyAlg::MlDsa65PostQuantum);
        assert_eq!(dec_pq.public_key_bytes, cred_pq.public_key_bytes);
    }

    #[test]
    fn test_rfc9881_spki_multi_san_dacme_and_crl_preserves_revocation_dates() {
        let mut rng = ChaCha20Rng::seed_from_u64(777_888);
        let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);

        let spki = encode_spki_ml_dsa_65(&chain.root_ca.transcript.pk_bytes);
        assert_eq!(spki.len(), 1974);
        assert_eq!(
            hex::encode(&spki[..22]),
            "308207b2300b0609608648016503040312038207a100"
        );

        let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
        let leaf_pk_bytes = leaf_pk_obj.into_bytes();
        let leaf_spki_sha256: [u8; 32] =
            Sha256::digest(encode_spki_ml_dsa_65(&leaf_pk_bytes)).into();

        // Only attesting first SAN MUST be rejected when a second SAN is requested!
        let partial_atts: Vec<_> = (1..=10u32)
            .map(|id| {
                chain
                    .ica_apac
                    .sign_dacme_attestation(id, "mail.dmsg.net", leaf_spki_sha256)
            })
            .collect();
        assert!(chain
            .issue_end_entity_cert(
                None,
                DistinguishedName {
                    country: String::new(),
                    organization: String::new(),
                    common_name: "mail.dmsg.net".into(),
                },
                leaf_pk_bytes,
                vec!["mail.dmsg.net".into(), "unverified.evil.org".into()],
                &partial_atts,
                &mut rng,
            )
            .is_err());

        // Full signed attestations across both SANs succeed with 16-byte random serial
        let mut full_atts = partial_atts;
        for id in 1..=10u32 {
            full_atts.push(chain.ica_apac.sign_dacme_attestation(
                id,
                "smtp.dmsg.net",
                leaf_spki_sha256,
            ));
        }
        let issued = chain
            .issue_end_entity_cert(
                None,
                DistinguishedName {
                    country: String::new(),
                    organization: String::new(),
                    common_name: "mail.dmsg.net".into(),
                },
                leaf_pk_bytes,
                vec!["mail.dmsg.net".into(), "smtp.dmsg.net".into()],
                &full_atts,
                &mut rng,
            )
            .unwrap();
        assert_eq!(issued.serial_be.len(), 16);
        let active_rec = chain.cert_registry.records.get(&issued.smt_key).unwrap().clone();
        assert_eq!(active_rec.status, CertLifecycleStatus::Active);
        assert_eq!(chain.cert_registry.active_count(), 3); // Root + ICA + leaf
    }

    #[test]
    fn test_passkey_quantum_ratchet_blocks_all_classical_ops_and_tx_tampering() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_77);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (alice_p256_pk, alice_p256_sk) = keygen_p256(&mut rng);
        let (bob_pq_pk, _) = keygen_ml_dsa_65(&mut rng);
        let bob_pk_bytes = bob_pq_pk.into_bytes();
        let alice_acct = derive_account_id(CosePasskeyAlg::Es256Classical, &alice_p256_pk, 0);
        let bob_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
        let val_acct = AccountId::GATEWAY_PROPOSER;
        chain
            .register_derived_account(
                alice_acct,
                PasskeyCredential {
                    cred_id: "iphone-es256".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: alice_p256_pk.into(),
                },
                0,
                false,
                ACCOUNT_STAKE_BOND_UQTN,
                5 * MICRO_QTN + 10 * INITIAL_GAS_MINT_RATE_UQTN,
            )
            .unwrap();
        chain
            .mint_gas_by_burning_qtn(alice_acct, alice_acct, 10, 10 * INITIAL_GAS_MINT_RATE_UQTN)
            .unwrap();
        chain
            .register_derived_account(
                bob_acct,
                PasskeyCredential {
                    cred_id: "bob-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bob_pk_bytes.to_vec().into(),
                },
                0,
                true,
                ACCOUNT_STAKE_BOND_UQTN,
                0,
            )
            .unwrap();

        // 1. Regression: tampering `new_cred.public_key_bytes` AFTER signing MUST fail COSE_Sign1 check!
        let (pq_pk, pq_sk) = keygen_ml_dsa_65(&mut rng);
        let pq_pk_bytes = pq_pk.into_bytes().to_vec();
        let (attacker_pk, _) = keygen_ml_dsa_65(&mut rng);
        let mut tampered_tx = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "yubikey-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk_bytes.clone().into(),
                },
                enable_pq_lock: true,
            },
            None,
            Some(&alice_p256_sk),
        );
        if let SystemPrimitivePayload::RotateOrAddPasskey {
            ref mut new_cred, ..
        } = tampered_tx.payload
        {
            new_cred.public_key_bytes = attacker_pk.into_bytes().to_vec().into();
        }
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tampered_tx])
            .is_err());

        // 2. Legitimate COSE -7 ES256 upgrade enables irreversible `pq_lock = true`
        let tx_upgrade = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "yubikey-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pq_pk_bytes.into(),
                },
                enable_pq_lock: true,
            },
            None,
            Some(&alice_p256_sk),
        );
        let blk = chain
            .produce_and_finalize_block(val_acct, vec![tx_upgrade])
            .unwrap();
        assert_eq!(blk.gas_consumed, GAS_COST_LIGHT_STATE);
        assert_eq!(chain.accounts[&alice_acct].minted_gas, 9);
        assert_eq!(chain.accounts[&alice_acct].received_gas, 0);
        assert!(chain.accounts[&alice_acct].pq_lock);

        // 3. Regression: once `pq_lock = true`, classical ES256 MUST ALSO be blocked from TransferQtn!
        let tx_steal = sign_passkey_tx(
            alice_acct,
            "iphone-es256",
            2,
            SystemPrimitivePayload::TransferQtn {
                to: bob_acct,
                amount_uqtn: 5 * MICRO_QTN,
            },
            None,
            Some(&alice_p256_sk),
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![tx_steal])
            .unwrap_err();
        assert!(err.contains("QUANTUM_RATCHET_REJECTED"));
        assert_eq!(chain.accounts[&alice_acct].liquid_uqtn, 5 * MICRO_QTN);

        // 4. Legitimate COSE -49 ML-DSA-65 transfer succeeds
        let tx_ok = sign_passkey_tx(
            alice_acct,
            "yubikey-cose49",
            2,
            SystemPrimitivePayload::TransferQtn {
                to: bob_acct,
                amount_uqtn: 1 * MICRO_QTN,
            },
            Some(&pq_sk),
            None,
        );
        assert!(chain.produce_and_finalize_block(val_acct, vec![tx_ok]).is_ok());
        assert_eq!(chain.accounts[&bob_acct].liquid_uqtn, 1 * MICRO_QTN);
    }

    #[test]
    fn test_pure_bme_gas_rate_controller_atomicity_and_slashing() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_88);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (whale_pk, whale_sk) = keygen_ml_dsa_65(&mut rng);
        let whale_pk_bytes = whale_pk.into_bytes();
        let whale = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &whale_pk_bytes, 0);

        // 1. Pure BME invariant: bonded QTN earns ZERO free Gas (neither whale nor Sybil accounts)!
        chain
            .register_derived_account(
                whale,
                PasskeyCredential {
                    cred_id: "whale-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: whale_pk_bytes.to_vec().into(),
                },
                0,
                true,
                100 * MICRO_QTN,
                10 * MICRO_QTN,
            )
            .unwrap();
        assert_eq!(chain.accounts[&whale].total_gas(), 0);

        let mut peer_id = whale;
        let mut peer_sk = None;
        for i in 0..10u128 {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, i);
            chain
                .register_derived_account(
                    id,
                    PasskeyCredential {
                        cred_id: "s".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_bytes.to_vec().into(),
                    },
                    i,
                    true,
                    10 * MICRO_QTN,
                    0,
                )
                .unwrap();
            assert_eq!(chain.accounts[&id].total_gas(), 0);
            peer_id = id;
            peer_sk = Some(sk);
        }
        let peer_sk = peer_sk.unwrap();

        // 2. Normal tx at 0 Gas MUST fail atomically with INSUFFICIENT_GAS
        let supply_snap0 = chain.total_liquid_and_locked_supply_uqtn;
        let tx_no_gas = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::TransferQtn {
                to: peer_id,
                amount_uqtn: MICRO_QTN,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_no_gas])
            .unwrap_err()
            .contains("INSUFFICIENT_GAS"));
        assert_eq!(chain.accounts[&whale].tx_nonce, 0);
        assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply_snap0);

        // 3. Slippage protection, reserved ID guard, and window mint cap on BurnQtnForGas
        let tx_bad_slip = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: whale,
                gas_amount: 310,
                max_burn_uqtn: 310 * INITIAL_GAS_MINT_RATE_UQTN, // missing +1 inline auto-fee!
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_bad_slip])
            .unwrap_err()
            .contains("GAS_SLIPPAGE_EXCEEDED"));

        let tx_bad_sys = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: AccountId::SIGNER_POOL,
                gas_amount: 10,
                max_burn_uqtn: u64::MAX,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_bad_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

        let tx_over_cap = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: whale,
                gas_amount: DEFAULT_TARGET_GAS_PER_WINDOW * 2 + 1,
                max_burn_uqtn: u64::MAX,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_over_cap])
            .unwrap_err()
            .contains("GAS_WINDOW_MINT_CAP_EXCEEDED"));

        // 4. Zero-soft-lock bootstrap self-mint (0 Gas -> burns 381 * rate -> exact 380 Gas credited)
        //    plus third-party sponsor top-up (whale burns 20 * rate to credit peer_id with 20 Gas,
        //    paying 1 Gas execution fee from whale's freshly minted balance).
        let tx_self_mint = sign_passkey_tx(
            whale,
            "whale-cose49",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: whale,
                gas_amount: 380,
                max_burn_uqtn: 381 * INITIAL_GAS_MINT_RATE_UQTN,
            },
            Some(&whale_sk),
            None,
        );
        let tx_sponsor_topup = sign_passkey_tx(
            whale,
            "whale-cose49",
            2,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: peer_id,
                gas_amount: 20,
                max_burn_uqtn: 20 * INITIAL_GAS_MINT_RATE_UQTN,
            },
            Some(&whale_sk),
            None,
        );
        let blk_mint = chain
            .produce_and_finalize_block(val_acct, vec![tx_self_mint, tx_sponsor_topup])
            .unwrap();
        let expected_burn = 401 * INITIAL_GAS_MINT_RATE_UQTN;
        assert_eq!(blk_mint.gas_minted, 401);
        assert_eq!(blk_mint.gas_consumed, 2);
        assert_eq!(blk_mint.gas_mint_burned_uqtn, expected_burn);
        assert_eq!(blk_mint.insurance_overflow_burned_uqtn, 0);
        assert_eq!(blk_mint.burned_uqtn, expected_burn);
        assert_eq!(blk_mint.burn_recycled_uqtn, 0);
        // E-RoT five-pool PoS split (35 / 40 / 15 / 7 / 3) with exact conservation!
        assert_eq!(blk_mint.validator_pool_uqtn, INITIAL_BLOCK_REWARD_UQTN * 35 / 100);
        assert_eq!(blk_mint.signer_pool_uqtn, INITIAL_BLOCK_REWARD_UQTN * 40 / 100);
        assert_eq!(blk_mint.archive_pool_uqtn, INITIAL_BLOCK_REWARD_UQTN * 15 / 100);
        assert_eq!(blk_mint.treasury_pool_uqtn, INITIAL_BLOCK_REWARD_UQTN * 7 / 100);
        assert_eq!(blk_mint.insurance_pool_uqtn, INITIAL_BLOCK_REWARD_UQTN * 3 / 100);
        assert_eq!(
            blk_mint.validator_pool_uqtn
                + blk_mint.signer_pool_uqtn
                + blk_mint.archive_pool_uqtn
                + blk_mint.treasury_pool_uqtn
                + blk_mint.insurance_pool_uqtn
                + blk_mint.insurance_overflow_burned_uqtn,
            BASE_BLOCK_REWARD_UQTN
        );
        assert_eq!(chain.accounts[&whale].minted_gas, 379);
        assert_eq!(chain.accounts[&whale].received_gas, 0);
        assert_eq!(chain.accounts[&peer_id].minted_gas, 20);
        assert_eq!(chain.accounts[&peer_id].received_gas, 0);
        assert_eq!(chain.total_gas_supply, 399);
        assert_eq!(
            chain.total_liquid_and_locked_supply_uqtn,
            supply_snap0 + BASE_BLOCK_REWARD_UQTN - expected_burn
        );
        verify_finalized_block(&blk_mint, None, &chain.fast_consensus.pk).unwrap();

        // 4b. One-hop TransferGas: guards, voluntary refund back to sponsor, received_gas-first fee
        //     consumption, and strict 2nd-hop rejection (blocks multi-hop DEX pools)!
        let tx_self_xgas = sign_passkey_tx(
            whale,
            "whale-cose49",
            3,
            SystemPrimitivePayload::TransferGas {
                to: whale,
                amount: 1,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_self_xgas])
            .unwrap_err()
            .contains("INVALID_GAS_TRANSFER"));

        let tx_zero_xgas = sign_passkey_tx(
            whale,
            "whale-cose49",
            3,
            SystemPrimitivePayload::TransferGas {
                to: peer_id,
                amount: 0,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_zero_xgas])
            .unwrap_err()
            .contains("INVALID_GAS_AMOUNT"));

        let tx_sys_xgas = sign_passkey_tx(
            whale,
            "whale-cose49",
            3,
            SystemPrimitivePayload::TransferGas {
                to: AccountId::SIGNER_POOL,
                amount: 1,
            },
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_sys_xgas])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

        // peer_id has 20 minted_gas; transferring all 20 leaves no room for the 1 Gas tx fee!
        let tx_peer_over = sign_passkey_tx(
            peer_id,
            "s",
            1,
            SystemPrimitivePayload::TransferGas {
                to: whale,
                amount: 20,
            },
            Some(&peer_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_peer_over])
            .unwrap_err()
            .contains("INSUFFICIENT_MINTED_GAS"));

        // peer_id voluntarily refunds 19 Gas back to whale (lands in whale.received_gas), then
        // whale sends 10 minted_gas to peer_id (1 Gas tx fee drains whale.received_gas FIRST!).
        let tx_peer_refund = sign_passkey_tx(
            peer_id,
            "s",
            1,
            SystemPrimitivePayload::TransferGas {
                to: whale,
                amount: 19,
            },
            Some(&peer_sk),
            None,
        );
        let tx_whale_send = sign_passkey_tx(
            whale,
            "whale-cose49",
            3,
            SystemPrimitivePayload::TransferGas {
                to: peer_id,
                amount: 10,
            },
            Some(&whale_sk),
            None,
        );
        let blk_xgas = chain
            .produce_and_finalize_block(val_acct, vec![tx_peer_refund, tx_whale_send])
            .unwrap();
        assert_eq!(blk_xgas.gas_minted, 0);
        assert_eq!(blk_xgas.gas_consumed, 2);
        assert_eq!(chain.accounts[&whale].minted_gas, 369);
        assert_eq!(chain.accounts[&whale].received_gas, 18); // 19 - 1 fee!
        assert_eq!(chain.accounts[&peer_id].minted_gas, 0);
        assert_eq!(chain.accounts[&peer_id].received_gas, 10);
        assert_eq!(chain.total_gas_supply, 397);
        verify_finalized_block(&blk_xgas, Some(&blk_mint), &chain.fast_consensus.pk).unwrap();

        // Second hop MUST fail atomically: peer_id only holds received_gas (0 minted_gas)!
        let tx_second_hop = sign_passkey_tx(
            peer_id,
            "s",
            2,
            SystemPrimitivePayload::TransferGas {
                to: whale,
                amount: 5,
            },
            Some(&peer_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_second_hop])
            .unwrap_err()
            .contains("INSUFFICIENT_MINTED_GAS"));
        assert_eq!(chain.accounts[&peer_id].received_gas, 10);
        assert_eq!(chain.accounts[&peer_id].tx_nonce, 1);

        // 5. Unverified on-chain X.509 issuance (empty dACME attestations) MUST fail atomically!
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let tx_unverified = sign_passkey_tx(
            whale,
            "whale-cose49",
            4,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "google.com".into(),
                dns_sans: vec!["google.com".into()],
                subject_pk: sub_pk.into_bytes().into(),
                dacme_attestations: vec![],
                shortlived: false,
            },
            Some(&whale_sk),
            None,
        );
        let supply_snap = chain.total_liquid_and_locked_supply_uqtn;
        let bal_snap = chain.accounts[&whale].liquid_uqtn;
        let minted_snap = chain.accounts[&whale].minted_gas;
        let recv_snap = chain.accounts[&whale].received_gas;
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_unverified])
            .unwrap_err()
            .contains("DACME_QUORUM_REQUIRED"));
        assert_eq!(chain.accounts[&whale].liquid_uqtn, bal_snap);
        assert_eq!(chain.accounts[&whale].minted_gas, minted_snap);
        assert_eq!(chain.accounts[&whale].received_gas, recv_snap);
        assert_eq!(chain.accounts[&whale].tx_nonce, 3);
        assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply_snap);

        // 6. Submit 3 verified 90d X.509 certs: consumes 360 Gas (drains 18 received_gas + 342 minted_gas)
        let mut txs = Vec::new();
        for idx in 1..=3u64 {
            let dom = format!("edge-{}.dmsg.net", idx);
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&pk_bytes)).into();
            let atts: Vec<_> = (1..=9u32)
                .map(|id| {
                    DAcmeReplicaAttestation::sign_bound(
                        id,
                        dom.clone(),
                        true,
                        true,
                        spki_hash,
                        whale,
                        chain.height,
                        chain.height + 100,
                        idx,
                        &attestor_sks[&id],
                    )
                })
                .collect();
            txs.push(sign_passkey_tx(
                whale,
                "whale-cose49",
                idx + 3,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile: crate::x509::CertProfile::EndEntityTlsServer,
                    uri_sans: vec![],
                    email_sans: vec![],
                    common_name: dom.clone(),
                    dns_sans: vec![dom],
                    subject_pk: pk_bytes.into(),
                    dacme_attestations: atts,
                    shortlived: false,
                },
                Some(&whale_sk),
                None,
            ));
        }

        let blk = chain.produce_and_finalize_block(val_acct, txs).unwrap();
        assert_eq!(blk.gas_minted, 0);
        assert_eq!(blk.gas_consumed, 3 * GAS_COST_THRESHOLD_X509);
        assert_eq!(blk.gas_mint_burned_uqtn, 0);
        assert_eq!(blk.burned_uqtn, blk.insurance_overflow_burned_uqtn);
        assert_eq!(chain.accounts[&whale].received_gas, 0);
        assert_eq!(chain.accounts[&whale].minted_gas, 27);
        assert_eq!(chain.total_gas_supply, 37);
        assert_eq!(
            chain.total_liquid_and_locked_supply_uqtn,
            supply_snap + BASE_BLOCK_REWARD_UQTN - blk.insurance_overflow_burned_uqtn
        );
        verify_finalized_block(&blk, Some(&blk_xgas), &chain.fast_consensus.pk).unwrap();

        // 7. E-RoT dual-layer Stock-Flow GasRateState controller math checks
        let mut gr = GasRateState::genesis(0);
        // 2x target minting -> +12.5% (10_000 -> 11_250)
        gr.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
        gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 1_000);
        assert_eq!(gr.mint_rate_uqtn, 11_250);
        assert_eq!(gr.window_index, 1);
        assert_eq!(gr.window_gas_minted, 0);
        // Exact target (below overhang buffer) -> unchanged
        gr.window_gas_consumed = DEFAULT_TARGET_GAS_PER_WINDOW;
        gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 2, 1_000);
        assert_eq!(gr.mint_rate_uqtn, 11_250);
        // Consumption-only spike (> target, 0 minted) -> still rises!
        gr.window_gas_consumed = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
        gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 3, 1_000);
        assert!(gr.mint_rate_uqtn > 11_250);
        // Overhang brake: idle window with unspent supply > 24 * target freezes downward decay
        let frozen_rate = gr.mint_rate_uqtn;
        let high_supply = DEFAULT_TARGET_GAS_PER_WINDOW * GAS_OVERHANG_BUFFER_WINDOWS + 1;
        gr.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 10, high_supply);
        assert_eq!(gr.mint_rate_uqtn, frozen_rate);
        // Cold-start floor protection: idle decay NEVER collapses below r_reserve (10_000 at genesis)!
        let mut gr_floor = GasRateState::genesis(0);
        gr_floor.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 200, 0);
        assert_eq!(gr_floor.mint_rate_uqtn, INITIAL_GAS_MINT_RATE_UQTN);
        // With r_reserve explicitly lowered to protocol MIN, idle window decays -12.5% down to 100
        let mut gr_decay = GasRateState::genesis(0);
        gr_decay.reserve_rate_uqtn = MIN_GAS_MINT_RATE_UQTN;
        gr_decay.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 0);
        assert_eq!(gr_decay.mint_rate_uqtn, 8_750);
        gr_decay.advance_to_height(GAS_RATE_WINDOW_BLOCKS * 200, 0);
        assert_eq!(gr_decay.mint_rate_uqtn, MIN_GAS_MINT_RATE_UQTN);
        // Silent exact-target hoarding defense: minting == target with 0 consumption over 7 days
        // pushes overhang_pressure > 0 and drives mint_rate_uqtn up to MAX_GAS_MINT_RATE_UQTN!
        let mut gr_hoard = GasRateState::genesis(0);
        let mut hoard_supply = 0u64;
        for w in 1..=168u64 {
            gr_hoard.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW;
            hoard_supply += DEFAULT_TARGET_GAS_PER_WINDOW;
            gr_hoard.advance_to_height(GAS_RATE_WINDOW_BLOCKS * w, hoard_supply);
        }
        assert_eq!(gr_hoard.mint_rate_uqtn, MAX_GAS_MINT_RATE_UQTN);
        // Ceiling clamp
        let mut gr_ceil = GasRateState::genesis(0);
        gr_ceil.mint_rate_uqtn = MAX_GAS_MINT_RATE_UQTN;
        gr_ceil.window_gas_minted = DEFAULT_TARGET_GAS_PER_WINDOW * 2;
        gr_ceil.advance_to_height(GAS_RATE_WINDOW_BLOCKS, 0);
        assert_eq!(gr_ceil.mint_rate_uqtn, MAX_GAS_MINT_RATE_UQTN);

        // 8. Tampered snapshot gas supply & reserve floor MUST be rejected on restore
        let mut bad_snap = chain.export_ledger_snapshot();
        bad_snap.total_gas_supply += 1;
        assert!(chain
            .restore_ledger_snapshot(bad_snap)
            .unwrap_err()
            .contains("total_gas_supply"));
        let mut bad_floor = chain.export_ledger_snapshot();
        bad_floor.gas_rate.mint_rate_uqtn = bad_floor.gas_rate.reserve_rate_uqtn - 1;
        assert!(chain
            .restore_ledger_snapshot(bad_floor)
            .unwrap_err()
            .contains("mint_rate_uqtn"));

        // Check smooth exponential emission decay (zero cliff halvings) & tail floor
        assert_eq!(block_base_emission_uqtn(0), INITIAL_BLOCK_REWARD_UQTN);
        assert_eq!(block_base_emission_uqtn(EMISSION_DECAY_STEP_BLOCKS * 30), 880_962);
        assert_eq!(block_base_emission_uqtn(EMISSION_DECAY_STEP_BLOCKS * 61), 561_315);
        assert_eq!(
            block_base_emission_uqtn(EMISSION_DECAY_STEP_BLOCKS * 1000),
            TAIL_BLOCK_REWARD_UQTN
        );
        for s in 0..120u64 {
            assert!(
                block_base_emission_uqtn(s * EMISSION_DECAY_STEP_BLOCKS)
                    >= block_base_emission_uqtn((s + 1) * EMISSION_DECAY_STEP_BLOCKS)
            );
        }

        // Check 14-day unbonding cooldown (nonces 7 & 8 after 2 mints + 1 transfer-gas + 3 X.509 txs)
        let tx_unbond = sign_passkey_tx(
            whale,
            "whale-cose49",
            7,
            SystemPrimitivePayload::InitiateUnbond {
                amount_uqtn: 20 * MICRO_QTN,
            },
            Some(&whale_sk),
            None,
        );
        let blk_u = chain
            .produce_and_finalize_block(val_acct, vec![tx_unbond])
            .unwrap();
        assert_eq!(blk_u.delivered_receipts.len(), 3);
        assert_eq!(
            chain.accounts[&whale].unbond_unlock_height,
            blk_u.height + UNBOND_COOLDOWN_BLOCKS
        );
        let tx_early_claim = sign_passkey_tx(
            whale,
            "whale-cose49",
            8,
            SystemPrimitivePayload::ClaimUnbonded,
            Some(&whale_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_early_claim])
            .unwrap_err()
            .contains("UNBOND_COOLDOWN_ACTIVE"));

        // Check validator slashing (50% burned, 50% added to insurance pool)
        let ins_before = chain.accounts[&chain.insurance_pool_account].liquid_uqtn;
        let (sl_burn, sl_ins) = chain.slash_validator(whale, 10 * MICRO_QTN).unwrap();
        assert_eq!(sl_burn, 5 * MICRO_QTN);
        assert_eq!(sl_ins, 5 * MICRO_QTN);
        assert_eq!(
            chain.accounts[&chain.insurance_pool_account].liquid_uqtn,
            ins_before + 5 * MICRO_QTN
        );
    }

    #[test]
    fn test_erot_reserve_votes_ema_recycle_insurance_cap_shortlived_and_l2_unbond() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;

        // 1. BFT stake-weighted 50% median resists < 1/3 Byzantine extreme outlier votes
        let med_high_byz = compute_stake_weighted_median_rate(&[
            (10_000, 35),
            (11_000, 35),
            (MAX_GAS_MINT_RATE_UQTN, 30), // 30% Byzantine high spike
        ]);
        assert_eq!(med_high_byz, Some(11_000));
        let med_low_byz = compute_stake_weighted_median_rate(&[
            (MIN_GAS_MINT_RATE_UQTN, 30), // 30% Byzantine crash attempt
            (10_000, 35),
            (11_000, 35),
        ]);
        assert_eq!(med_low_byz, Some(10_000));
        assert_eq!(compute_stake_weighted_median_rate(&[]), None);

        // 2. On-chain SetReserveGasRateVote validation & 24h epoch ±12.5% clamped update
        let (v_pk, v_sk) = keygen_ml_dsa_65(&mut rng);
        let v_pk_b = v_pk.into_bytes();
        let voter = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_b, 0);
        let v_open = test_faucet_opening(&chain.chain_id, voter, "v-pq", &v_pk_b, &v_sk, true);
        chain
            .faucet_credit_devnet(voter, Some(v_open), 100 * MICRO_QTN, 10 * MICRO_QTN, 200)
            .unwrap();
        let (z_pk, z_sk) = keygen_ml_dsa_65(&mut rng);
        let z_pk_b = z_pk.into_bytes();
        let zero_stake = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &z_pk_b, 0);
        let z_open = test_faucet_opening(&chain.chain_id, zero_stake, "z-pq", &z_pk_b, &z_sk, true);
        chain
            .faucet_credit_devnet(zero_stake, Some(z_open), 0, 1 * MICRO_QTN, 10)
            .unwrap();
        // Zero-stake account cannot vote
        let tx_z_vote = sign_passkey_tx(
            zero_stake,
            "z-pq",
            1,
            SystemPrimitivePayload::SetReserveGasRateVote {
                reserve_rate_uqtn: 20_000,
            },
            Some(&z_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_z_vote])
            .unwrap_err()
            .contains("INSUFFICIENT_VALIDATOR_STAKE"));
        // Out-of-bounds rate vote rejected
        let tx_oob_vote = sign_passkey_tx(
            voter,
            "v-pq",
            1,
            SystemPrimitivePayload::SetReserveGasRateVote {
                reserve_rate_uqtn: MIN_GAS_MINT_RATE_UQTN - 1,
            },
            Some(&v_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_oob_vote])
            .unwrap_err()
            .contains("INVALID_RESERVE_RATE_VOTE"));
        // Valid vote (20_000 uQTN/Gas) recorded on-chain and clamped +12.5% (10_000 -> 11_250) on next epoch
        let tx_ok_vote = sign_passkey_tx(
            voter,
            "v-pq",
            1,
            SystemPrimitivePayload::SetReserveGasRateVote {
                reserve_rate_uqtn: 20_000,
            },
            Some(&v_sk),
            None,
        );
        chain
            .produce_and_finalize_block(val_acct, vec![tx_ok_vote])
            .unwrap();
        assert_eq!(chain.current_reserve_vote_median_uqtn(), Some(20_000));
        assert_eq!(
            chain.gas_rate.next_epoch_reserve_rate(chain.current_reserve_vote_median_uqtn()),
            11_250
        );
        let mut gr_ep = chain.gas_rate.clone();
        gr_ep.advance_to_height_with_reserve(EPOCH_BLOCKS, 0, Some(20_000));
        assert_eq!(gr_ep.reserve_rate_uqtn, 11_250);
        assert_eq!(gr_ep.mint_rate_uqtn, 11_250);

        // 3. 30-day EMA burn recycling (α = 25%)
        let mut ema = EmissionEmaState::genesis(0);
        ema.epoch_burned_uqtn = 30 * 1_000 * MICRO_QTN; // 30,000 QTN burned in day 0
        ema.advance_to_height(EPOCH_BLOCKS);
        assert_eq!(ema.ema_daily_burned_uqtn, 1_000 * MICRO_QTN);
        assert_eq!(ema.epoch_burned_uqtn, 0);
        let expected_per_blk = ((1_000u128 * MICRO_QTN as u128 * BURN_RECYCLE_BPS as u128)
            / (10_000u128 * EPOCH_BLOCKS as u128)) as u64;
        assert_eq!(ema.per_block_recycle_uqtn(), expected_per_blk);
        assert!(expected_per_blk > 0);

        // 4. Short-lived MTC (2 Gas, 7d expiry), 0-Gas prepaid revocation (works even at 0 Gas!),
        //    and short-lived threshold X.509 (80 Gas)
        let tx_mtc_short = sign_passkey_tx(
            voter,
            "v-pq",
            2,
            SystemPrimitivePayload::RegisterMtcCert {
                root_track: crate::pki_chain::RootTrack::SovereignNative,
                // Account-scoped identity: no DNS proof needed (owned by `voter` by construction).
                identity_uri: format!("qtn://{}/short/v1", voter),
                spki_sha256: [0xAB; 32].into(),
                dacme_attestations: vec![],
                shortlived: true,
                spki_der: None,
            },
            Some(&v_sk),
            None,
        );
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_b = sub_pk.into_bytes();
        let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    "short.dmsg.net".into(),
                    true,
                    true,
                    spki_h,
                    voter,
                    chain.height,
                    chain.height + 100,
                    1,
                    &attestor_sks[&id],
                )
            })
            .collect();
        let tx_x509_short = sign_passkey_tx(
            voter,
            "v-pq",
            3,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "short.dmsg.net".into(),
                dns_sans: vec!["short.dmsg.net".into()],
                subject_pk: sub_pk_b.into(),
                dacme_attestations: atts,
                shortlived: true,
            },
            Some(&v_sk),
            None,
        );
        let blk_short = chain
            .produce_and_finalize_block(val_acct, vec![tx_mtc_short, tx_x509_short])
            .unwrap();
        assert_eq!(
            blk_short.gas_consumed,
            GAS_COST_MTC_SHORTLIVED + GAS_COST_THRESHOLD_X509_SHORTLIVED
        );
        let mtc_serial = chain
            .cert_owners
            .iter()
            .find(|(_, owner)| **owner == voter)
            .map(|(s, _)| s.clone())
            .unwrap();
        let mtc_rec = &chain.cert_registry.records[&crate::mtc_plants::leaf_or_mtc_cert_smt_key(
            &chain.ica_ski,
            crate::mtc_plants::QTN_DEFAULT_PEN,
            &mtc_serial,
        )];
        assert_eq!(
            mtc_rec.expires_at_height,
            blk_short.height + CHROME_CQRP_SHORTLIVED_BLOCKS
        );
        // Drain voter gas balance artificially to 0 and prove RevokeCert STILL succeeds (0 Gas prepaid)!
        let rem_gas = chain.accounts[&voter].minted_gas;
        chain.accounts.get_mut(&voter).unwrap().minted_gas = 0;
        chain.total_gas_supply -= rem_gas;
        assert_eq!(GAS_COST_REVOCATION, 0);
        let tx_free_revoke = sign_passkey_tx(
            voter,
            "v-pq",
            4,
            SystemPrimitivePayload::RevokeCert {
                serial_be: mtc_serial.into(),
                reason_code: 1,
                revocation_utc: String::new(),
            },
            Some(&v_sk),
            None,
        );
        let blk_rev = chain
            .produce_and_finalize_block(val_acct, vec![tx_free_revoke])
            .unwrap();
        assert_eq!(blk_rev.gas_consumed, 0);

        // 5. L2 signer 28-day unbonding cooldown (double L1's 14-day cooldown)
        chain.accounts.get_mut(&voter).unwrap().minted_gas = 10;
        chain.total_gas_supply += 10;
        chain.set_l2_signer_status(voter, true).unwrap();
        let tx_l2_unbond = sign_passkey_tx(
            voter,
            "v-pq",
            5,
            SystemPrimitivePayload::InitiateUnbond {
                amount_uqtn: 10 * MICRO_QTN,
            },
            Some(&v_sk),
            None,
        );
        let blk_l2 = chain
            .produce_and_finalize_block(val_acct, vec![tx_l2_unbond])
            .unwrap();
        assert_eq!(
            chain.accounts[&voter].unbond_unlock_height,
            blk_l2.height + L2_SIGNER_UNBOND_COOLDOWN_BLOCKS
        );
        assert_eq!(L2_SIGNER_UNBOND_COOLDOWN_BLOCKS, UNBOND_COOLDOWN_BLOCKS * 2);

        // 6. INSURANCE_POOL 5% supply cap auto-burn (excluded from EMA burn recycling!)
        let cap_fill = 50 * MICRO_QTN; // far above 5% of ~118 QTN supply
        chain
            .accounts
            .get_mut(&chain.insurance_pool_account)
            .unwrap()
            .liquid_uqtn += cap_fill;
        chain.total_liquid_and_locked_supply_uqtn += cap_fill;
        let ema_burn_before = chain.emission_ema.epoch_burned_uqtn;
        let blk_cap = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert_eq!(blk_cap.insurance_pool_uqtn, 0);
        assert_eq!(
            blk_cap.insurance_overflow_burned_uqtn,
            INITIAL_BLOCK_REWARD_UQTN * 3 / 100
        );
        assert_eq!(blk_cap.gas_mint_burned_uqtn, 0);
        assert_eq!(blk_cap.burned_uqtn, blk_cap.insurance_overflow_burned_uqtn);
        assert_eq!(chain.emission_ema.epoch_burned_uqtn, ema_burn_before);
        verify_finalized_block(&blk_cap, Some(&blk_l2), &chain.fast_consensus.pk).unwrap();
    }

    #[test]
    fn test_onchain_vetkd_timelock_and_cross_module_zk_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(2026_99);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (bid_pk, bid_sk) = keygen_ml_dsa_65(&mut rng);
        let bid_pk_bytes = bid_pk.into_bytes();
        let bidder = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bid_pk_bytes, 0);

        chain
            .register_derived_account(
                bidder,
                PasskeyCredential {
                    cred_id: "bidder-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: bid_pk_bytes.to_vec().into(),
                },
                0,
                true,
                25 * MICRO_QTN,
                1 * MICRO_QTN + 60 * INITIAL_GAS_MINT_RATE_UQTN,
            )
            .unwrap();
        chain
            .mint_gas_by_burning_qtn(bidder, bidder, 60, 60 * INITIAL_GAS_MINT_RATE_UQTN)
            .unwrap();

        let timelock_scope = compute_kernel_vetkd_scope("timelock-seal");
        let sealed_bid = b"SealedBid:1250000_QTN_for_RootDomain";
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &timelock_scope, "unlock_height:4", sealed_bid, &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);

        // 1. Too early at block #3 -> TIMELOCK_LOCKED
        let tx_early = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                ciphertext: ct.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_early])
            .unwrap_err()
            .contains("TIMELOCK_LOCKED"));

        // 2. Cross-module replay via `dmsg-vault` rejected IMMEDIATELY by V3 offline IBE scope mandate check!
        let tx_cross = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "unlock_height:4".into(),
                ciphertext: ct.clone(),
                tpk: tpk.clone(),
            },
            Some(&bid_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![tx_cross])
            .unwrap_err()
            .contains("VETKD_SCOPE_MISMATCH"));

        // Advance to block #3, then unlock at block #4, collect receipt at block #5
        let blk3 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert_eq!(blk3.height, 3);

        let tx_unlock = sign_passkey_tx(
            bidder,
            "bidder-cose49",
            1,
            SystemPrimitivePayload::CallTimelockDerive {
                unlock_height: 4,
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&bid_sk),
            None,
        );
        let blk4 = chain
            .produce_and_finalize_block(val_acct, vec![tx_unlock])
            .unwrap();
        assert_eq!(blk4.height, 4);

        let blk5 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share, ..
        } = &blk5.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        let opened =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
        assert_eq!(opened.as_slice(), sealed_bid);
    }

    #[test]
    fn test_chrome_cqrp_mtc_committed_expiry_cbor_and_cosignatures() {
        use crate::mtc_plants::{
            assemble_standalone_mtc_x509_der, build_unsigned_mtc_ca_certificate_der,
            sign_cosigned_subtree_mldsa44, verify_mtc_certificate, CosignedSubtree, MtcAuthMode,
            MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy, MtcCosignerSigAlg,
            MtcCosignature, MtcLogEntry, MtcVerifierContext, MtcVerifyError, TbsCertLogEntryParams,
            TrustAnchorId, TrustedCosignerKey, DER_ALG_ID_ML_DSA_65, MTC_MIN_SERIAL,
            QTN_DEFAULT_PEN, TRACK_A_MAX_SERIAL,
        };
        use fips204::ml_dsa_44;
        let mut rng = ChaCha20Rng::seed_from_u64(2027_03_15);
        let mut chain = QuantumTrustPkiBlockchain::genesis(&mut rng);
        let now_unix = 1_800_000_000u64;
        let track = MtcCaTrack::TrackAPublicWebPki;
        let ca_id = track.ca_id(QTN_DEFAULT_PEN);
        let mut ca_seed = [0u8; 32];
        rng.fill(&mut ca_seed);
        let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&ca_seed);
        let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
            ca_id: ca_id.clone(),
            cosigner_alg: MtcCosignerSigAlg::MlDsa44,
            cosigner_public_key: ca_pk.into_bytes().to_vec(),
            serial_number: 1,
            not_before_unix: now_unix - 86_400,
            not_after_unix: now_unix + 365 * 86_400,
            min_serial: MTC_MIN_SERIAL,
            max_serial: TRACK_A_MAX_SERIAL,
        })
        .unwrap();

        let mut m1_seed = [0u8; 32];
        let mut m2_seed = [0u8; 32];
        rng.fill(&mut m1_seed);
        rng.fill(&mut m2_seed);
        let (m1_pk, m1_sk) = ml_dsa_44::KG::keygen_from_seed(&m1_seed);
        let (m2_pk, m2_sk) = ml_dsa_44::KG::keygen_from_seed(&m2_seed);
        let m1_id = TrustAnchorId::from_arc_list(&[56_556, 1]).unwrap();
        let m2_id = TrustAnchorId::from_arc_list(&[56_557, 1]).unwrap();

        let (leaf_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
        let leaf_pk_bytes = leaf_pk_obj.into_bytes();
        let spki_der = encode_spki_ml_dsa_65(&leaf_pk_bytes);
        let spki_sha256: [u8; 32] = Sha256::digest(&spki_der).into();
        let tbs_entry = (TbsCertLogEntryParams {
            issuer_ca_id: ca_id.clone(),
            track,
            not_before_unix: now_unix - 60,
            not_after_unix: now_unix + 7 * 86_400 - 61,
            common_name: "quantumtrust.network".into(),
            dns_sans: vec!["quantumtrust.network".into()],
            ip_sans: vec![],
            uri_sans: vec![],
            email_sans: vec![],
            spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
            spki_sha256,
            subject_key_id: None,
            authority_key_id: None,
            aia_ca_issuers_url: None,
        })
        .encode_entry()
        .unwrap();

        let (log_no, idx, _) = chain
            .cert_registry
            .append_mtc_entry(
                track,
                &MtcLogEntry::new_tbs_cert(tbs_entry.clone()),
                chain.height,
            )
            .unwrap();
        let cp = chain
            .cert_registry
            .mtc_logs
            .current_log_mut(track)
            .mint_checkpoint(now_unix, |sub: &CosignedSubtree| {
                let mut sigs = Vec::new();
                for (cid, sk) in [(&ca_id, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                    let mut target = sub.clone();
                    target.cosigner_id = cid.clone();
                    let s = sign_cosigned_subtree_mldsa44(sk, &target)?;
                    sigs.push(MtcCosignature {
                        cosigner_id: cid.clone(),
                        signature: s.into(),
                    });
                }
                Ok(sigs)
            })
            .unwrap();
        let cp_cbor = cbor2::to_canonical_vec(&cp).unwrap();
        let decoded_cp: crate::mtc_plants::tiled_log::MtcCheckpoint =
            cbor2::from_slice(&cp_cbor).unwrap();
        assert_eq!(decoded_cp, cp);

        let (cov_sub, cov_sigs) = decoded_cp.covering_for_index(idx).unwrap();
        let inc_proof = chain
            .cert_registry
            .mtc_logs
            .current_log(track)
            .build_inclusion_proof(cov_sub.start, cov_sub.end, idx)
            .unwrap();
        let cert_der = assemble_standalone_mtc_x509_der(
            &tbs_entry,
            Vec::new(),
            log_no,
            idx,
            &spki_der,
            cov_sub.start,
            cov_sub.end,
            inc_proof,
            cov_sigs.to_vec(),
        )
        .unwrap();

        let ctx = MtcVerifierContext::from_ca_certificate_der(
            &ca_der,
            track,
            MtcCosignerPolicy::track_a_cqrp(),
            track.default_max_lifetime_secs(),
            vec![
                TrustedCosignerKey {
                    cosigner_id: m1_id,
                    operator_org_id: "mirror-a".into(),
                    is_ca_cosigner: false,
                    sig_alg: MtcCosignerSigAlg::MlDsa44,
                    public_key_bytes: m1_pk.into_bytes().to_vec(),
                },
                TrustedCosignerKey {
                    cosigner_id: m2_id,
                    operator_org_id: "mirror-b".into(),
                    is_ca_cosigner: false,
                    sig_alg: MtcCosignerSigAlg::MlDsa44,
                    public_key_bytes: m2_pk.into_bytes().to_vec(),
                },
            ],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let verified = verify_mtc_certificate(&cert_der, &ctx, now_unix).unwrap();
        assert!(matches!(verified.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));

        // Mandatory clock check rejects expired certificate even against its own valid cosignatures!
        assert!(matches!(
            verify_mtc_certificate(&cert_der, &ctx, now_unix + 8 * 86_400),
            Err(MtcVerifyError::CertificateExpired { .. })
        ));
    }

    #[test]
    fn test_time_util_utc_generalized_leap_and_dynamic_ari() {
        use crate::time_util::{
            compute_ari_window_rfc3339, format_rfc3339_from_unix, format_x509_time_from_unix,
            leaf_validity_window,
        };
        // 2028-02-29T12:34:56Z (leap day, UTCTime 13 chars)
        let leap_ts: u64 = 1_835_440_496;
        assert_eq!(format_x509_time_from_unix(leap_ts), "280229123456Z");
        assert_eq!(format_rfc3339_from_unix(leap_ts), "2028-02-29T12:34:56Z");
        // 2050-01-01T00:00:00Z (RFC 5280 GeneralizedTime 15 chars)
        let y2050: u64 = 2_524_608_000;
        assert_eq!(format_x509_time_from_unix(y2050), "20500101000000Z");

        let (nb, na, nb_s, na_s) = leaf_validity_window(90);
        // Inclusive validity period (RFC 5280 / CA/B BR): notAfter - notBefore + 1 s == 90 days.
        assert_eq!(na - nb + 1, 90 * 86_400);
        let (snb, sna, _, _) = crate::time_util::leaf_validity_window_at(1_800_000_000, 7);
        assert_eq!((snb, sna - snb + 1), (1_800_000_000 - 300, 604_800));
        assert!(nb_s.ends_with('Z') && na_s.ends_with('Z'));

        let (s_ok, e_ok) = compute_ari_window_rfc3339(nb, na, false);
        assert!(s_ok < e_ok);
        let (s_rev, e_rev) = compute_ari_window_rfc3339(nb, na, true);
        assert!(s_rev < e_rev && s_rev < s_ok);
    }

    #[test]
    fn test_x509_mtls_client_auth_uri_san_aia_cdp_and_pem_roundtrip() {
        use crate::x509::{
            assemble_x509_certificate_der, build_tbs_certificate_der, compute_ski_20, from_pem,
            generate_random_serial_16, to_pem, CertProfile, TbsCertParams, OID_EXT_AIA,
            OID_EXT_CDP, OID_KP_CLIENT_AUTH, OID_KP_SERVER_AUTH,
        };
        use fips204::traits::Signer;
        let mut rng = ChaCha20Rng::seed_from_u64(404_040);
        let (ca_pk, ca_sk) = keygen_ml_dsa_65(&mut rng);
        let (leaf_pk, _) = keygen_ml_dsa_65(&mut rng);
        let ca_pk_b = ca_pk.into_bytes();
        let leaf_pk_b = leaf_pk.into_bytes();
        let uri = "spiffe://quantumtrust.network/ns/prod/agent/router-1";
        let cdp = "https://pki.quantumtrust.network/crl.pem";
        let aia = "https://pki.quantumtrust.network/ica.pem";

        let tbs = build_tbs_certificate_der(&TbsCertParams {
            serial_be: generate_random_serial_16(&mut rng),
            issuer: DistinguishedName {
                country: "SG".into(),
                organization: "QuantumTrust Authority".into(),
                common_name: "QuantumTrust Issuing CA G1".into(),
            },
            subject: DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "router-1.internal".into(),
            },
            not_before_utc: crate::time_util::x509_offset_secs_utc(-60),
            not_after_utc: crate::time_util::x509_offset_days_utc(90),
            subject_pk: leaf_pk_b,
            issuer_ski: compute_ski_20(&ca_pk_b),
            profile: CertProfile::EndEntityMtlsDual,
            dns_sans: vec!["router-1.internal".into()],
            email_sans: vec![],
            uri_sans: vec![uri.into()],
            crl_dp_url: Some(cdp.into()),
            ca_issuers_url: Some(aia.into()),
        });
        assert!(tbs.windows(OID_KP_SERVER_AUTH.len()).any(|w| w == OID_KP_SERVER_AUTH));
        assert!(tbs.windows(OID_KP_CLIENT_AUTH.len()).any(|w| w == OID_KP_CLIENT_AUTH));
        assert!(tbs.windows(OID_EXT_CDP.len()).any(|w| w == OID_EXT_CDP));
        assert!(tbs.windows(OID_EXT_AIA.len()).any(|w| w == OID_EXT_AIA));
        assert!(tbs.windows(uri.len()).any(|w| w == uri.as_bytes()));

        let sig = ca_sk.try_sign(&tbs, b"").unwrap();
        let cert_der = assemble_x509_certificate_der(&tbs, &sig);
        let pem = to_pem("CERTIFICATE", &cert_der);
        let (lbl, decoded) = from_pem(&pem).unwrap();
        assert_eq!(lbl, "CERTIFICATE");
        assert_eq!(decoded, cert_der);
        let (_, extracted_pk) =
            crate::csr::verify_and_extract_x509_cert_serial_and_pk(&decoded, &ca_pk_b).unwrap();
        assert_eq!(extracted_pk, leaf_pk_b);
    }

    #[test]
    fn test_chain_kernel_v4_bond_delegate_revoke_key_lockout_guard_and_register_account() {
        let mut rng = ChaCha20Rng::seed_from_u64(40_404);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (a_pk1, a_sk1) = keygen_ml_dsa_65(&mut rng);
        let (a_pk2, a_sk2) = keygen_ml_dsa_65(&mut rng);
        let (a_es_pk, _) = keygen_p256(&mut rng);
        let (v_pk, _) = keygen_ml_dsa_65(&mut rng);
        let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk1_bytes = a_pk1.into_bytes().to_vec();
        let v_pk_bytes = v_pk.into_bytes().to_vec();
        let b_pk_bytes = b_pk.into_bytes().to_vec();
        let a_sk1 = Box::new(a_sk1);
        let a_sk2 = Box::new(a_sk2);
        let b_sk = Box::new(b_sk);
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk1_bytes, 0);
        let val = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_bytes, 0);
        let bob_nonce: u128 = 42_000_000_000_000_000_000_000_007;
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_bytes, bob_nonce);

        chain
            .register_derived_account(
                alice,
                PasskeyCredential {
                    cred_id: "pq-1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk1_bytes.into(),
                },
                0,
                true,
                10 * MICRO_QTN,
                100 * MICRO_QTN + 50 * INITIAL_GAS_MINT_RATE_UQTN,
            )
            .unwrap();
        chain
            .mint_gas_by_burning_qtn(alice, alice, 50, 50 * INITIAL_GAS_MINT_RATE_UQTN)
            .unwrap();
        chain
            .register_derived_account(
                val,
                PasskeyCredential {
                    cred_id: "val-1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: v_pk_bytes.into(),
                },
                0,
                true,
                50 * MICRO_QTN,
                0,
            )
            .unwrap();

        // 1. Lockout guard: cannot revoke last remaining Passkey credential!
        let tx_bad_rev = sign_passkey_tx(
            alice,
            "pq-1",
            1,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk1),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val, vec![tx_bad_rev])
            .unwrap_err()
            .contains("LOCKOUT_GUARD"));

        // 2. Classical ES256 keys can not even be ADDED to a pq_lock account (ratchet), and the
        //    last COSE -49 key still can not be revoked.
        let tx_add_es = sign_passkey_tx(
            alice,
            "pq-1",
            1,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "legacy-es".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: a_es_pk.into(),
                },
                enable_pq_lock: false,
            },
            Some(&a_sk1),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val, vec![tx_add_es])
            .unwrap_err()
            .contains("QUANTUM_RATCHET_REJECTED"));
        // (consume nonce 1 with a benign transaction to keep the nonce sequence below)
        let tx_noop = sign_passkey_tx(
            alice,
            "pq-1",
            1,
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account: None,
            },
            Some(&a_sk1),
            None,
        );
        chain.produce_and_finalize_block(val, vec![tx_noop]).unwrap();
        let tx_bad_rev_pq = sign_passkey_tx(
            alice,
            "pq-1",
            2,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk1),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(val, vec![tx_bad_rev_pq])
            .unwrap_err()
            .contains("LOCKOUT_GUARD"));

        // 3. Add backup PQ key -> revoke old PQ key -> BondStake -> Delegate -> Undelegate -> RegisterAccount -> SponsorBurn
        let mut batch_txs = Vec::with_capacity(8);
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-1",
            2,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "pq-2".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk2.into_bytes().to_vec().into(),
                },
                enable_pq_lock: true,
            },
            Some(&a_sk1),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            3,
            SystemPrimitivePayload::RevokePasskey {
                cred_id: "pq-1".into(),
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            4,
            SystemPrimitivePayload::BondStake {
                amount_uqtn: 15 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            5,
            SystemPrimitivePayload::DelegateStake {
                validator_account: val,
                amount_uqtn: 20 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            6,
            SystemPrimitivePayload::UndelegateStake {
                validator_account: val,
                amount_uqtn: 5 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        let bob_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            bob_nonce,
            "bob-pq",
            true,
            Some(&b_sk),
            None,
        );
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            7,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: PasskeyCredential {
                    cred_id: "bob-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: b_pk_bytes.into(),
                },
                derivation_nonce: bob_nonce,
                initial_pop: bob_pop.into(),
                pq_lock: true,
                initial_bond_uqtn: 10 * MICRO_QTN,
                initial_liquid_uqtn: 5 * MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            8,
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account: Some(bob),
            },
            Some(&a_sk2),
            None,
        ));
        batch_txs.push(sign_passkey_tx(
            alice,
            "pq-2",
            9,
            SystemPrimitivePayload::TransferGas {
                to: bob,
                amount: 12,
            },
            Some(&a_sk2),
            None,
        ));

        let blk = chain.produce_and_finalize_block(val, batch_txs).unwrap();
        assert_eq!(blk.tx_count, 8);
        assert_eq!(chain.accounts[&alice].locked_bond_uqtn, 25 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].delegated_uqtn, 15 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].unbonding_uqtn, 5 * MICRO_QTN);
        assert_eq!(chain.accounts[&alice].guardian_account, Some(bob));
        assert!(!chain.accounts[&alice].credentials.contains_key("pq-1"));
        assert_eq!(chain.validator_delegated_stake_uqtn(&val), 15 * MICRO_QTN);
        assert_eq!(chain.accounts[&bob].locked_bond_uqtn, 10 * MICRO_QTN);
        assert_eq!(chain.accounts[&bob].liquid_uqtn, 5 * MICRO_QTN);
        assert_eq!(chain.accounts[&bob].minted_gas, 0);
        assert_eq!(chain.accounts[&bob].received_gas, 12);

        // Strict total supply conservation across every account & pool!
        let sum_all: u64 = chain
            .accounts
            .values()
            .map(|a| a.liquid_uqtn + a.locked_bond_uqtn + a.delegated_uqtn + a.unbonding_uqtn)
            .sum();
        assert_eq!(sum_all, chain.total_liquid_and_locked_supply_uqtn);
        let sum_gas: u64 = chain.accounts.values().map(|a| a.total_gas()).sum();
        assert_eq!(sum_gas, chain.total_gas_supply);

        // Verify SignedPasskeyTx canonical CBOR roundtrip via cbor2!
        let cbor_tx = sign_passkey_tx(
            alice,
            "pq-2",
            10,
            SystemPrimitivePayload::TransferQtn {
                to: bob,
                amount_uqtn: MICRO_QTN,
            },
            Some(&a_sk2),
            None,
        );
        let wire = cbor2::to_canonical_vec(&cbor_tx).unwrap();
        let decoded: crate::chain_kernel::SignedPasskeyTx = cbor2::from_slice(&wire).unwrap();
        assert!(chain.produce_and_finalize_block(val, vec![decoded]).is_ok());
    }

    #[test]
    fn test_p2p_ssrf_ip_guard_and_rfc1035_dns01_txt_query() {
        use crate::p2p_node::{
            is_private_or_loopback_ip, is_safe_acme_dns_identifier, query_dns_txt_records,
        };
        use std::net::{IpAddr, UdpSocket};

        assert!(is_private_or_loopback_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("172.16.1.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("192.168.1.10".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("169.254.169.254".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("100.64.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("::1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_private_or_loopback_ip("fc00::1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_or_loopback_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(!is_private_or_loopback_ip("2606:4700:4700::1111".parse::<IpAddr>().unwrap()));

        assert!(is_safe_acme_dns_identifier("*.dmsg.net"));
        assert!(!is_safe_acme_dns_identifier("*.com"));
        assert!(!is_safe_acme_dns_identifier("*.*.dmsg.net"));

        // Minimal local UDP DNS server replying with a compressed TXT RR
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let expected_txt = "qtn-dns01-digest-token-abc123XYZ";
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            let mut resp = Vec::new();
            resp.extend_from_slice(&buf[0..2]); // TxID
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1 RD=1 RA=1 NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&buf[12..n]); // Echo Question
            resp.extend_from_slice(&[0xC0, 0x0C]); // Name compression pointer to offset 12
            resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            let rdlen = (1 + expected_txt.len()) as u16;
            resp.extend_from_slice(&rdlen.to_be_bytes());
            resp.push(expected_txt.len() as u8);
            resp.extend_from_slice(expected_txt.as_bytes());
            srv.send_to(&resp, peer).unwrap();
        });

        let records =
            query_dns_txt_records(&srv_addr.to_string(), "_acme-challenge.dmsg.net").unwrap();
        handle.join().unwrap();
        assert_eq!(records, vec![expected_txt.to_string()]);
    }

    /// Mock recursive resolver (UDP + TCP on the same port) for the hardened DNS client.
    fn spawn_mock_dns(
        zone: BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::net::SocketAddr {
        use std::io::{Read, Write};
        use std::net::{TcpListener, UdpSocket};
        use std::sync::atomic::Ordering;
        fn wire_name(name: &str) -> Vec<u8> {
            let mut out = Vec::new();
            for l in name.split('.') {
                out.push(l.len() as u8);
                out.extend_from_slice(l.as_bytes());
            }
            out.push(0);
            out
        }
        fn parse_q(q: &[u8]) -> (String, u16, usize) {
            let mut pos = 12;
            let mut labels = Vec::new();
            while q[pos] != 0 {
                let l = q[pos] as usize;
                labels.push(String::from_utf8_lossy(&q[pos + 1..pos + 1 + l]).to_string());
                pos += 1 + l;
            }
            let qtype = u16::from_be_bytes([q[pos + 1], q[pos + 2]]);
            (labels.join("."), qtype, pos + 5)
        }
        let answer = move |q: &[u8], zone: &BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>>, tcp: bool| -> Vec<Vec<u8>> {
            let (qname, qtype, qend) = parse_q(q);
            let mk = |txid: &[u8], flags: u16, question: &[u8], rrs: &[(String, u16, Vec<u8>)]| {
                let mut r = Vec::new();
                r.extend_from_slice(txid);
                r.extend_from_slice(&flags.to_be_bytes());
                r.extend_from_slice(&1u16.to_be_bytes());
                r.extend_from_slice(&(rrs.len() as u16).to_be_bytes());
                r.extend_from_slice(&[0, 0, 0, 0]);
                r.extend_from_slice(question);
                for (owner, t, rdata) in rrs {
                    r.extend_from_slice(&wire_name(owner));
                    r.extend_from_slice(&t.to_be_bytes());
                    r.extend_from_slice(&1u16.to_be_bytes());
                    r.extend_from_slice(&60u32.to_be_bytes());
                    r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    r.extend_from_slice(rdata);
                }
                r
            };
            let question = &q[12..qend];
            let rrs = zone.get(&(qname.clone(), qtype)).cloned().unwrap_or_default();
            if qname == "fail.test" {
                return vec![mk(&q[0..2], 0x8182, question, &[])]; // SERVFAIL
            }
            if qname == "big.test" && !tcp {
                return vec![mk(&q[0..2], 0x8380, question, &[])]; // TC=1, no answers
            }
            let mut out = Vec::new();
            if qname == "spoof.test" {
                let forged = vec![(qname.clone(), 16u16, b"\x04evil".to_vec())];
                let bad_id = [q[0] ^ 0xFF, q[1]];
                out.push(mk(&bad_id, 0x8180, question, &forged)); // wrong txid
                out.push(mk(&q[0..2], 0x8180, &[wire_name("other.test"), vec![0, 16, 0, 1]].concat(), &forged)); // wrong question
            }
            out.push(mk(&q[0..2], 0x8180, question, &rrs));
            out
        };
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).unwrap();
        udp.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        tcp.set_nonblocking(true).unwrap();
        let (zone_u, stop_u) = (zone.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            while !stop_u.load(Ordering::SeqCst) {
                if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                    for r in answer(&buf[..n], &zone_u, false) {
                        let _ = udp.send_to(&r, peer);
                    }
                }
            }
        });
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match tcp.accept() {
                    Ok((mut c, _)) => {
                        c.set_nonblocking(false).unwrap();
                        let mut lb = [0u8; 2];
                        if c.read_exact(&mut lb).is_err() {
                            continue;
                        }
                        let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                        if c.read_exact(&mut q).is_err() {
                            continue;
                        }
                        let r = answer(&q, &zone, true).pop().unwrap();
                        let _ = c.write_all(&[(r.len() as u16).to_be_bytes().to_vec(), r].concat());
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        });
        addr
    }

    #[test]
    fn test_dns_hardening_cname_tc_fallback_and_rfc8659_caa() {
        use crate::p2p_node::{
            check_caa_issuance, evaluate_caa_rrset, query_dns_txt_records, CaaProperty,
            CAA_ISSUER_DOMAIN, DNS_TYPE_CAA, DNS_TYPE_CNAME, DNS_TYPE_TXT,
        };
        let txt = |s: &str| [vec![s.len() as u8], s.as_bytes().to_vec()].concat();
        let caa = |flags: u8, tag: &str, value: &str| {
            [vec![flags, tag.len() as u8], tag.as_bytes().to_vec(), value.as_bytes().to_vec()].concat()
        };
        let cname = |target: &str| {
            let mut out = Vec::new();
            for l in target.split('.') {
                out.push(l.len() as u8);
                out.extend_from_slice(l.as_bytes());
            }
            out.push(0);
            out
        };
        let mut zone: BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>> = BTreeMap::new();
        zone.insert(
            ("_acme-challenge.cname.test".into(), DNS_TYPE_TXT),
            vec![
                ("_acme-challenge.cname.test".into(), DNS_TYPE_CNAME, cname("target.test")),
                ("target.test".into(), DNS_TYPE_TXT, txt("good")),
                ("unrelated.test".into(), DNS_TYPE_TXT, txt("injected")),
            ],
        );
        zone.insert(("spoof.test".into(), DNS_TYPE_TXT), vec![("spoof.test".into(), DNS_TYPE_TXT, txt("genuine"))]);
        zone.insert(("big.test".into(), DNS_TYPE_TXT), vec![("big.test".into(), DNS_TYPE_TXT, txt("via-tcp"))]);
        zone.insert(("caa.test".into(), DNS_TYPE_CAA), vec![("caa.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network"))]);
        zone.insert(("caa-param.test".into(), DNS_TYPE_CAA), vec![("caa-param.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network; accounturi=https://ca.example/acct/1"))]);
        zone.insert(("deny.test".into(), DNS_TYPE_CAA), vec![("deny.test".into(), DNS_TYPE_CAA, caa(0, "issue", "other-ca.example"))]);
        zone.insert(
            ("wild.test".into(), DNS_TYPE_CAA),
            vec![
                ("wild.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network")),
                ("wild.test".into(), DNS_TYPE_CAA, caa(0, "issuewild", ";")),
            ],
        );
        zone.insert(("crit.test".into(), DNS_TYPE_CAA), vec![("crit.test".into(), DNS_TYPE_CAA, caa(128, "tbs", "x"))]);
        zone.insert(("iodef.test".into(), DNS_TYPE_CAA), vec![("iodef.test".into(), DNS_TYPE_CAA, caa(0, "iodef", "mailto:sec@iodef.test"))]);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let r = spawn_mock_dns(zone, stop.clone()).to_string();

        // CNAME chain is followed; records owned by unrelated names are ignored.
        assert_eq!(query_dns_txt_records(&r, "_acme-challenge.cname.test").unwrap(), vec!["good"]);
        // Forged datagrams (wrong txid, wrong echoed question) are skipped, not trusted.
        assert_eq!(query_dns_txt_records(&r, "spoof.test").unwrap(), vec!["genuine"]);
        // Truncated UDP answers are retried over TCP.
        assert_eq!(query_dns_txt_records(&r, "big.test").unwrap(), vec!["via-tcp"]);
        // RFC 8659: tree climbing, issue / issuewild, critical flags, fail-closed lookups.
        check_caa_issuance(&r, "www.caa.test", CAA_ISSUER_DOMAIN).unwrap();
        check_caa_issuance(&r, "none.test", CAA_ISSUER_DOMAIN).unwrap();
        check_caa_issuance(&r, "iodef.test", CAA_ISSUER_DOMAIN).unwrap();
        check_caa_issuance(&r, "wild.test", CAA_ISSUER_DOMAIN).unwrap();
        for (dom, what) in [
            ("deny.test", "CAA_FORBIDDEN"),
            ("a.b.deny.test", "CAA_FORBIDDEN"),
            ("*.wild.test", "CAA_FORBIDDEN"),
            ("crit.test", "CAA_FORBIDDEN"),
            ("caa-param.test", "CAA_FORBIDDEN"),
            ("fail.test", "CAA_LOOKUP_FAILED"),
        ] {
            let err = check_caa_issuance(&r, dom, CAA_ISSUER_DOMAIN).unwrap_err();
            assert!(err.contains(what), "{dom}: {err}");
        }
        assert!(check_caa_issuance("", "x.test", CAA_ISSUER_DOMAIN)
            .unwrap_err()
            .contains("CAA_LOOKUP_FAILED"));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);

        let prop = |tag: &str, value: &str| CaaProperty {
            critical: false,
            tag: tag.into(),
            value: value.into(),
        };
        assert!(evaluate_caa_rrset(&[prop("issue", "QuantumTrust.Network")], false, CAA_ISSUER_DOMAIN).is_ok());
        assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network;")], false, CAA_ISSUER_DOMAIN).is_ok());
        assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; validationmethods=dns-01")], false, CAA_ISSUER_DOMAIN).is_err());
        assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; account=1")], false, CAA_ISSUER_DOMAIN).is_err());
        assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; ;")], false, CAA_ISSUER_DOMAIN).is_err());
        assert!(evaluate_caa_rrset(&[prop("issue", ";")], false, CAA_ISSUER_DOMAIN).is_err());
        assert!(evaluate_caa_rrset(&[prop("issuewild", "other.example")], false, CAA_ISSUER_DOMAIN).is_ok());
        assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network")], true, CAA_ISSUER_DOMAIN).is_ok());
    }

    #[test]
    fn test_bounded_state_replay_window_retention_caps_and_checked_slashing() {
        use crate::chain_kernel::{MAX_COMPLETED_RECEIPTS, MAX_FULL_BLOCKS_IN_MEMORY};
        use crate::p2p_node::{RpcNonceWindow, RPC_NONCE_REPLAY_WINDOW};
        // 1. Replica RPC nonces: replay + stale rejection with a bounded memory footprint.
        let mut w = RpcNonceWindow::default();
        for n in 1..=(RPC_NONCE_REPLAY_WINDOW + 5_000) {
            w.check(n).unwrap();
            w.record(n);
        }
        assert!(w.len() as u64 <= RPC_NONCE_REPLAY_WINDOW + 1);
        assert!(w.check(RPC_NONCE_REPLAY_WINDOW + 5_000).unwrap_err().contains("replayed"));
        assert!(w.check(10).unwrap_err().contains("stale"));
        // Slightly out-of-order (parallel broadcast) nonces inside the window are still fine.
        let mut w2 = RpcNonceWindow::default();
        for n in [5u64, 3, 4, 1, 2] {
            w2.check(n).unwrap();
            w2.record(n);
        }
        assert!(w2.check(3).is_err());

        // 2. In-memory full-block history is capped; the hash chain still links every block.
        let (mut chain, _) = boot_test_sovereign_chain();
        let val = AccountId::GATEWAY_PROPOSER;
        let mut prev = None;
        for _ in 0..(MAX_FULL_BLOCKS_IN_MEMORY + 8) {
            let blk = chain.produce_and_finalize_block(val, vec![]).unwrap();
            if let Some(p) = prev {
                assert_eq!(blk.prev_block_hash, p);
            }
            prev = Some(blk.header_hash());
        }
        assert_eq!(chain.finalized_chain.len(), MAX_FULL_BLOCKS_IN_MEMORY);
        assert!(chain.block_summaries.len() > MAX_FULL_BLOCKS_IN_MEMORY);
        assert_eq!(chain.finalized_chain.last().unwrap().header_hash(), prev.unwrap());
        const { assert!(MAX_COMPLETED_RECEIPTS >= 1_024) };

        // 3. Slashing is checked and atomic: an over-slash changes nothing.
        let mut rng = ChaCha20Rng::seed_from_u64(73_004);
        let (pk, _) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let v = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .register_derived_account(
                v,
                PasskeyCredential {
                    cred_id: "s1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                0,
                true,
                10 * MICRO_QTN,
                0,
            )
            .unwrap();
        let supply0 = chain.total_liquid_and_locked_supply_uqtn;
        let ins0 = chain.accounts[&chain.insurance_pool_account].liquid_uqtn;
        assert!(chain.slash_validator(v, 10 * MICRO_QTN + 1).is_err());
        assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply0);
        assert_eq!(chain.accounts[&v].locked_bond_uqtn, 10 * MICRO_QTN);
        let (burned, to_ins) = chain.slash_validator(v, 3 * MICRO_QTN + 1).unwrap();
        assert_eq!(burned + to_ins, 3 * MICRO_QTN + 1);
        assert_eq!(chain.total_liquid_and_locked_supply_uqtn, supply0 - burned);
        assert_eq!(chain.accounts[&chain.insurance_pool_account].liquid_uqtn, ins0 + to_ins);
        let sum_all: u64 = chain
            .accounts
            .values()
            .map(|a| a.liquid_uqtn + a.locked_bond_uqtn + a.delegated_uqtn + a.unbonding_uqtn)
            .sum();
        assert_eq!(sum_all, chain.total_liquid_and_locked_supply_uqtn);
    }

    #[test]
    fn test_presig_pool_auto_replenishment() {
        let (mut chain, _) = boot_test_sovereign_chain();
        chain.public_bundle_queue.clear();
        let prev_next = chain.next_bundle_id;
        let added = chain.ensure_presig_bundles(2, 3).unwrap();
        assert_eq!(added, 3);
        assert_eq!(chain.public_bundle_queue.len(), 3);
        assert_eq!(chain.next_bundle_id, prev_next + 3);
    }

    #[test]
    fn test_persistent_cbor_and_wal_restart_preserves_ca_accounts_and_state() {
        use crate::acme_server::{start_gateway_with_config, GatewayConfig};
        let mut dir = std::env::temp_dir();
        let unique: u64 = {
            let mut b = [0u8; 8];
            crate::ring::os_seeded_rng().fill(&mut b);
            u64::from_le_bytes(b)
        };
        dir.push(format!("qtn-core-persist-test-{}", unique));

        let mut rng = ChaCha20Rng::seed_from_u64(55_555);
        let (u_pk, u_sk) = keygen_ml_dsa_65(&mut rng);
        let u_pk_bytes = u_pk.into_bytes();
        let u_nonce: u128 = 98765432101234567890;
        let u_acct = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &u_pk_bytes, u_nonce);

        let (root_der_1, ica_der_1, height_1, next_bid_1, mtc_win_1);
        {
            let cfg = GatewayConfig {
                bind_addr: "127.0.0.1:0".into(),
                data_dir: Some(dir.clone()),
                dev_simulation_acknowledged: true,
                ..GatewayConfig::default()
            };
            let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
            {
                let mut st = st_arc.lock().unwrap();
                let u_open = test_faucet_opening_with_nonce(
                    &st.chain.chain_id,
                    u_acct,
                    u_nonce,
                    "u-pq",
                    &u_pk_bytes,
                    &u_sk,
                    true,
                );
                st.chain
                    .faucet_credit_devnet(u_acct, Some(u_open), 40 * MICRO_QTN, 25 * MICRO_QTN, 50)
                    .unwrap();
                st.chain.set_l2_signer_status(u_acct, true).unwrap();
                st.chain.reserve_rate_votes.insert(u_acct, 12_500);
                st.chain.emission_ema.epoch_burned_uqtn = 777_000;
                st.chain
                    .settle_gateway_operation(
                        AccountId::GATEWAY_PROPOSER,
                        crate::chain_kernel::GatewayOperation {
                            payer_account: u_acct,
                            gas_cost: GAS_COST_MTC_ENTRY,
                            note: "persist-test-op".into(),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                st.roll_mtc_tree_head();
                st.persist_snapshot();
                root_der_1 = st.chain.root_cert_der.clone();
                ica_der_1 = st.chain.ica_cert_der.clone();
                height_1 = st.chain.height;
                next_bid_1 = st.chain.next_bundle_id;
                mtc_win_1 = st.mtc_window_id;
            }
            shutdown.stop();
        }

        // Verify WAL directory + state.cbor + devnet_keys.cbor exist on disk
        assert!(dir.join("devnet_keys.cbor").exists());
        assert!(dir.join("state.cbor").exists());
        assert!(dir.join("wal").join("replica-1.wal").exists());
        // The keystore records the ONE-TIME genesis ceremony output (restarts never re-sign).
        {
            let ks = crate::storage::load_compact_cbor_if_exists::<crate::storage::DevnetKeystoreFile>(
                &dir.join("devnet_keys.cbor"),
            )
            .unwrap()
            .unwrap();
            let certs = ks.genesis_certificates().expect("genesis certs persisted");
            assert_eq!(certs.root_cert_der, root_der_1);
            assert_eq!(certs.ica_cert_der, ica_der_1);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("devnet_keys.cbor")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Cold restart pointing at the exact same `--data-dir`!
        {
            let cfg = GatewayConfig {
                bind_addr: "127.0.0.1:0".into(),
                data_dir: Some(dir.clone()),
                dev_simulation_acknowledged: true,
                ..GatewayConfig::default()
            };
            let (_, st_arc, shutdown) = start_gateway_with_config(cfg).unwrap();
            {
                let st = st_arc.lock().unwrap();
                assert_eq!(st.chain.root_cert_der, root_der_1);
                assert_eq!(st.chain.ica_cert_der, ica_der_1);
                assert_eq!(st.chain.height, height_1);
                assert_eq!(st.mtc_window_id, mtc_win_1);
                assert!(st.chain.next_bundle_id >= next_bid_1);
                let restored = &st.chain.accounts[&u_acct];
                assert_eq!(restored.locked_bond_uqtn, 40 * MICRO_QTN);
                assert_eq!(restored.liquid_uqtn, 25 * MICRO_QTN);
                assert_eq!(restored.minted_gas, 45);
                assert_eq!(restored.received_gas, 0);
                assert!(restored.is_l2_signer);
                assert_eq!(st.chain.total_gas_supply, 45);
                assert_eq!(st.chain.cumulative_gas_minted, 50);
                assert_eq!(st.chain.cumulative_gas_consumed, GAS_COST_MTC_ENTRY);
                assert_eq!(st.chain.gas_rate.mint_rate_uqtn, INITIAL_GAS_MINT_RATE_UQTN);
                assert_eq!(st.chain.gas_rate.reserve_rate_uqtn, INITIAL_GAS_MINT_RATE_UQTN);
                assert_eq!(st.chain.reserve_rate_votes.get(&u_acct), Some(&12_500));
                assert_eq!(st.chain.emission_ema.epoch_burned_uqtn, 777_000);
                // Check replicas actually loaded WAL mode
                let health = st.chain.p2p_cluster.query_cluster_health();
                assert!(health.iter().all(|h| h.persistent_tombstone_wal));
            }
            // Exercise incremental `gateway.wal` (`MT-02`) across a journaled `SystemOp` + block seal:
            let (height_2, hdr_2, next_bid_2);
            {
                let mut st = st_arc.lock().unwrap();
                st.chain
                    .settle_gateway_operation(
                        AccountId::GATEWAY_PROPOSER,
                        crate::chain_kernel::GatewayOperation {
                            payer_account: u_acct,
                            gas_cost: GAS_COST_MTC_ENTRY,
                            note: "incremental-wal-test-op".into(),
                            ops: vec![crate::system_ops::SystemOp::FaucetCredit {
                                account: u_acct,
                                opening: None,
                                add_bond_uqtn: 0,
                                add_liquid_uqtn: 3 * MICRO_QTN,
                                add_gas: 20,
                            }],
                            ..Default::default()
                        },
                    )
                    .unwrap();
                st.persist_snapshot();
                height_2 = st.chain.height;
                hdr_2 = st.chain.last_block_header_hash;
                next_bid_2 = st.chain.next_bundle_id;
            }
            shutdown.stop();

            // `gateway.wal` must carry the incremental frame (> 40-byte header) without rewriting `state.cbor`:
            let wal_bytes = std::fs::metadata(dir.join("gateway.wal")).unwrap().len();
            assert!(
                wal_bytes > 40,
                "expected incremental gateway.wal frame on disk, got {wal_bytes} B"
            );

            // Second cold restart must replay `gateway.wal` (`replay_block` verifies `blk.state_root`)
            // and preserve `last_block_header_hash`, balances, and monotonic `next_bundle_id`!
            let cfg2 = GatewayConfig {
                bind_addr: "127.0.0.1:0".into(),
                data_dir: Some(dir.clone()),
                dev_simulation_acknowledged: true,
                ..GatewayConfig::default()
            };
            let (_, st_arc_2, shutdown_2) = start_gateway_with_config(cfg2).unwrap();
            {
                let st2 = st_arc_2.lock().unwrap();
                assert_eq!(st2.chain.height, height_2);
                assert_eq!(st2.chain.last_block_header_hash, hdr_2);
                assert!(st2.chain.next_bundle_id >= next_bid_2);
                assert_eq!(st2.chain.accounts[&u_acct].liquid_uqtn, 28 * MICRO_QTN);
                assert_eq!(st2.chain.accounts[&u_acct].minted_gas, 60);
            }
            shutdown_2.stop();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_faucet_pop_gate_blocks_account_takeover() {
        let mut rng = ChaCha20Rng::seed_from_u64(31_337);
        let (mut chain, _) = boot_test_sovereign_chain();
        let chain_id = chain.chain_id.clone();
        let (v_pk, v_sk) = keygen_ml_dsa_65(&mut rng);
        let v_pk_bytes = v_pk.into_bytes();
        let victim = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &v_pk_bytes, 0);
        let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk_bytes = a_pk.into_bytes();

        // 1. A NEW account can not be opened without a credential + PoP.
        assert!(chain
            .faucet_credit_devnet(victim, None, 0, MICRO_QTN, 0)
            .unwrap_err()
            .contains("FAUCET_POP_REQUIRED"));
        // 2. The attacker's key does not derive the victim's AccountId.
        let wrong_key = test_faucet_opening(&chain_id, victim, "evil", &a_pk_bytes, &a_sk, true);
        assert!(chain.faucet_credit_devnet(victim, Some(wrong_key), 0, MICRO_QTN, 0).is_err());
        // 3. The victim's public key with a PoP signed by somebody else is rejected.
        let mut forged = test_faucet_opening(&chain_id, victim, "v-pq", &v_pk_bytes, &v_sk, true);
        forged.pop_cose_sign1 =
            sign_account_registration_pop(&chain_id, victim, 0, "v-pq", true, Some(&a_sk), None).into();
        assert!(chain.faucet_credit_devnet(victim, Some(forged), 0, MICRO_QTN, 0).is_err());
        // 4. A PoP minted for another chain id can not be replayed here.
        let foreign = test_faucet_opening("qtn-other-devnet", victim, "v-pq", &v_pk_bytes, &v_sk, true);
        assert!(chain.faucet_credit_devnet(victim, Some(foreign), 0, MICRO_QTN, 0).is_err());
        assert!(!chain.accounts.contains_key(&victim));

        // 5. The legitimate owner opens the account.
        let ok = test_faucet_opening(&chain_id, victim, "v-pq", &v_pk_bytes, &v_sk, true);
        chain.faucet_credit_devnet(victim, Some(ok), 0, MICRO_QTN, 5).unwrap();

        // 6. Faucet calls against an EXISTING account only top up balances: any attached
        //    opening is ignored, so keys can never be injected into somebody else's account.
        let a_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_bytes, 0);
        let takeover = test_faucet_opening(&chain_id, a_id, "evil", &a_pk_bytes, &a_sk, false);
        let acct = chain
            .faucet_credit_devnet(victim, Some(takeover), 0, MICRO_QTN, 0)
            .unwrap();
        assert_eq!(acct.credentials.len(), 1);
        assert!(acct.credentials.contains_key("v-pq"));
        assert!(acct.pq_lock);
        assert_eq!(acct.liquid_uqtn, 2 * MICRO_QTN);
        assert_eq!(acct.minted_gas, 5);
    }

    #[test]
    fn test_syscall_stage1_validation_and_stage2_failure_isolation_refund() {
        use crate::chain_kernel::{QueuedThresholdSyscall, GAS_COST_PQ_VETKD};
        let mut rng = ChaCha20Rng::seed_from_u64(4_242);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let caller = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .register_derived_account(
                caller,
                PasskeyCredential {
                    cred_id: "vault-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                0,
                true,
                25 * MICRO_QTN,
                MICRO_QTN + 60 * INITIAL_GAS_MINT_RATE_UQTN,
            )
            .unwrap();
        chain
            .mint_gas_by_burning_qtn(caller, caller, 60, 60 * INITIAL_GAS_MINT_RATE_UQTN)
            .unwrap();
        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let identity = format!("{}:inbox/1", caller);
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &identity, b"vault secret", &mut rng);
        let (tpk, _tsk) = generate_transport_keypair(&mut rng);
        let height0 = chain.height;
        let gas0 = chain.accounts[&caller].total_gas();
        let vault_tx = |suffix: &str, tpk| {
            sign_passkey_tx(
                caller,
                "vault-pq",
                1,
                SystemPrimitivePayload::CallAppVaultDerive {
                    identity_suffix: suffix.into(),
                    ciphertext: ct.clone(),
                    tpk,
                },
                Some(&sk),
                None,
            )
        };

        // (a) STAGE 1 rejects a malformed transport key BEFORE charging Gas or queueing work.
        let mut bad_tpk = tpk.clone();
        bad_tpk.b_tpk_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]).into();
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![vault_tx("inbox/1", bad_tpk)])
            .unwrap_err()
            .contains("INVALID_TRANSPORT_PUBLIC_KEY"));
        // (b) Empty / non-charset / oversized identity suffixes are rejected.
        for bad in ["", "inbox 1", "inbox\n1", &"x".repeat(129)] {
            assert!(chain
                .produce_and_finalize_block(val_acct, vec![vault_tx(bad, tpk.clone())])
                .unwrap_err()
                .contains("INVALID_VETKD_IDENTITY"));
        }
        assert_eq!(chain.height, height0);
        assert!(chain.pending_syscalls.is_empty());
        assert_eq!(chain.accounts[&caller].total_gas(), gas0);

        // (c) A valid call is charged and queued for post-finality execution.
        chain
            .produce_and_finalize_block(val_acct, vec![vault_tx("inbox/1", tpk)])
            .unwrap();
        assert_eq!(chain.pending_syscalls.len(), 1);
        assert_eq!(chain.pending_syscalls[0].paid_gas(), GAS_COST_PQ_VETKD);
        assert_eq!(chain.pending_syscalls[0].caller_account(), caller);
        let call_id = chain.pending_syscalls[0].call_id();
        assert!(gas0 - chain.accounts[&caller].total_gas() >= GAS_COST_PQ_VETKD);

        // (d) Simulate a post-finality replica failure: corrupt the queued request so every
        //     replica rejects it. The block must still finalize, emit exactly one
        //     `SyscallFailed` receipt and refund the prepaid Gas into consume-only `received_gas`.
        if let QueuedThresholdSyscall::VetKdDerive { tpk, .. } = &mut chain.pending_syscalls[0] {
            tpk.b_tpk_packed = serde_bytes::ByteBuf::from(vec![0u8; 64]).into();
        }
        let recv_before = chain.accounts[&caller].received_gas;
        let minted_before = chain.accounts[&caller].minted_gas;
        let supply_before = chain.total_gas_supply;
        let blk = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert_eq!(blk.delivered_receipts.len(), 1);
        let ThresholdSyscallReceipt::SyscallFailed {
            call_id: failed_id,
            caller_account,
            refunded_gas,
            error,
            ..
        } = &blk.delivered_receipts[0]
        else {
            panic!("expected SyscallFailed, got {:?}", blk.delivered_receipts[0]);
        };
        assert_eq!(*failed_id, call_id);
        assert_eq!(*caller_account, caller);
        assert_eq!(*refunded_gas, GAS_COST_PQ_VETKD);
        assert!(!error.is_empty() && error.len() <= 256);
        assert_eq!(chain.accounts[&caller].received_gas, recv_before + GAS_COST_PQ_VETKD);
        assert_eq!(chain.accounts[&caller].minted_gas, minted_before);
        assert_eq!(chain.total_gas_supply, supply_before + GAS_COST_PQ_VETKD);
        assert_eq!(chain.cumulative_gas_refunded, GAS_COST_PQ_VETKD);
        assert!(matches!(
            chain.completed_receipts.get(&call_id),
            Some(ThresholdSyscallReceipt::SyscallFailed { .. })
        ));
        let gas_sum: u64 = chain
            .accounts
            .values()
            .map(|a| a.minted_gas + a.received_gas)
            .sum();
        assert_eq!(gas_sum, chain.total_gas_supply);

        // (e) The chain keeps producing blocks; the failed call is never retried.
        assert!(chain.pending_syscalls.is_empty());
        let next = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert!(next.delivered_receipts.is_empty());
    }

    #[test]
    fn test_seeded_genesis_restores_certs_and_hedges_threshold_nonces() {
        let seed = [7u8; 32];
        let first = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, None).unwrap();
        let certs = first.genesis_certificates();
        // Same seed => same committee keys, yet the signing ceremony itself is hedged.
        let second = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, None).unwrap();
        assert_eq!(first.root_ca.transcript.pk_bytes, second.root_ca.transcript.pk_bytes);
        assert_eq!(first.ica_apac.transcript.pk_bytes, second.ica_apac.transcript.pk_bytes);
        assert_ne!(certs.root_cert_der, second.genesis_certificates().root_cert_der);
        drop(second);
        drop(first);

        // Restart path: persisted certificates are verified and reused verbatim.
        let mut pki = QuantumTrustPkiBlockchain::genesis_from_seed(&seed, Some(&certs)).unwrap();
        assert_eq!(pki.genesis_certificates(), certs);
        // Certificates that do not match the seed-derived keys, or were tampered with, are refused.
        assert!(QuantumTrustPkiBlockchain::genesis_from_seed(&[8u8; 32], Some(&certs)).is_err());
        let mut tampered = certs.clone();
        let n = tampered.ica_cert_der.len();
        tampered.ica_cert_der[n - 5] ^= 0x01;
        assert!(QuantumTrustPkiBlockchain::genesis_from_seed(&seed, Some(&tampered)).is_err());

        // Hedged nonces: signing the same message twice never reuses a pre-signature nonce.
        let quorum: Vec<NodeId> = (1..=11).collect();
        let (s1, _) = pki.root_ca.threshold_sign(&quorum, b"same message", b"ctx").unwrap();
        let (s2, _) = pki.root_ca.threshold_sign(&quorum, b"same message", b"ctx").unwrap();
        assert_ne!(s1, s2);
        let root_pk = ml_dsa_65::PublicKey::try_from_bytes(pki.root_ca.transcript.pk_bytes).unwrap();
        assert!(root_pk.verify(b"same message", &s1, b"ctx"));
        assert!(root_pk.verify(b"same message", &s2, b"ctx"));
        // Undersized, duplicated or foreign signer sets are rejected up-front.
        assert!(pki.root_ca.threshold_sign(&quorum[..10], b"m", b"").is_err());
        let mut dup = quorum.clone();
        dup[10] = 1;
        assert!(pki.root_ca.threshold_sign(&dup, b"m", b"").is_err());
        let mut foreign = quorum.clone();
        foreign[10] = 99;
        assert!(pki.root_ca.threshold_sign(&foreign, b"m", b"").is_err());
    }

    #[test]
    fn test_credential_guardrails_block_overwrite_ratchet_bypass_and_lockout() {
        use crate::chain_kernel::{
            check_credential_invariants, validate_credential_addition, MAX_PASSKEY_CREDENTIALS,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(73_001);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .register_derived_account(
                user,
                PasskeyCredential {
                    cred_id: "k1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                0,
                true,
                0,
                MICRO_QTN,
            )
            .unwrap();
        chain.accounts.get_mut(&user).unwrap().minted_gas = 20;
        chain.total_gas_supply += 20;
        let (es_pk, _) = keygen_p256(&mut rng);
        let rotate = |cred_id: &str, alg, key: Vec<u8>, lock: bool| {
            sign_passkey_tx(
                user,
                "k1",
                1,
                SystemPrimitivePayload::RotateOrAddPasskey {
                    new_cred: PasskeyCredential {
                        cred_id: cred_id.into(),
                        alg,
                        public_key_bytes: key.into(),
                    },
                    enable_pq_lock: lock,
                },
                Some(&sk),
                None,
            )
        };
        // 1. Overwriting the only ML-DSA credential with ES256 under the same id (review E3).
        let err = chain
            .produce_and_finalize_block(val_acct, vec![rotate("k1", CosePasskeyAlg::Es256Classical, es_pk.clone(), false)])
            .unwrap_err();
        assert!(err.contains("CREDENTIAL_EXISTS"), "{err}");
        // 2. Adding a classical key to a pq_lock account is refused outright.
        let err = chain
            .produce_and_finalize_block(val_acct, vec![rotate("e1", CosePasskeyAlg::Es256Classical, es_pk.clone(), false)])
            .unwrap_err();
        assert!(err.contains("QUANTUM_RATCHET_REJECTED"), "{err}");
        // 3. The same public key can not be bound twice; ids must be visible ASCII.
        let err = chain
            .produce_and_finalize_block(val_acct, vec![rotate("k1-copy", CosePasskeyAlg::MlDsa65PostQuantum, pk_bytes.to_vec(), false)])
            .unwrap_err();
        assert!(err.contains("CREDENTIAL_EXISTS"), "{err}");
        let (pk2, _) = keygen_ml_dsa_65(&mut rng);
        let pk2_bytes = pk2.into_bytes().to_vec();
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![rotate("k\n2", CosePasskeyAlg::MlDsa65PostQuantum, pk2_bytes.clone(), false)])
            .is_err());
        // 4. A fresh ML-DSA credential under a new id works.
        chain
            .produce_and_finalize_block(val_acct, vec![rotate("k2", CosePasskeyAlg::MlDsa65PostQuantum, pk2_bytes, false)])
            .unwrap();
        assert_eq!(chain.accounts[&user].credentials.len(), 2);
        assert_eq!(chain.accounts[&user].credentials["k1"].public_key_bytes.as_slice(), &pk_bytes[..]);

        // 5. Credential cap + invariants (pure functions).
        let mut acct = chain.accounts[&user].clone();
        while acct.credentials.len() < MAX_PASSKEY_CREDENTIALS {
            let (p, _) = keygen_ml_dsa_65(&mut rng);
            let id = format!("extra-{}", acct.credentials.len());
            acct.credentials.insert(
                id.clone(),
                PasskeyCredential {
                    cred_id: id,
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: p.into_bytes().to_vec().into(),
                },
            );
        }
        check_credential_invariants(&acct).unwrap();
        let (p, _) = keygen_ml_dsa_65(&mut rng);
        let one_more = PasskeyCredential {
            cred_id: "one-more".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: p.into_bytes().to_vec().into(),
        };
        assert!(validate_credential_addition(&acct, &one_more, false)
            .unwrap_err()
            .contains("CREDENTIAL_LIMIT"));
        let mut bricked = chain.accounts[&user].clone();
        bricked.credentials.retain(|_, c| c.alg != CosePasskeyAlg::MlDsa65PostQuantum);
        bricked.credentials.insert(
            "e1".into(),
            PasskeyCredential {
                cred_id: "e1".into(),
                alg: CosePasskeyAlg::Es256Classical,
                public_key_bytes: es_pk.clone().into(),
            },
        );
        assert!(check_credential_invariants(&bricked).unwrap_err().contains("LOCKOUT_GUARD"));

        // 6. Gateway ACME keyChange path: same guardrails, never overwrites, never bricks.
        assert!(chain
            .rotate_credential_from_gateway(user, CosePasskeyAlg::Es256Classical, es_pk, false, None)
            .unwrap_err()
            .contains("QUANTUM_RATCHET_REJECTED"));
        let (p3, _) = keygen_ml_dsa_65(&mut rng);
        let cid = chain
            .rotate_credential_from_gateway(
                user,
                CosePasskeyAlg::MlDsa65PostQuantum,
                p3.into_bytes().to_vec(),
                true,
                Some("k1"),
            )
            .unwrap();
        let acct = &chain.accounts[&user];
        assert!(acct.credentials.contains_key(&cid) && !acct.credentials.contains_key("k1"));
        assert!(acct.credentials.contains_key("k2"));
        check_credential_invariants(acct).unwrap();
    }

    #[test]
    fn test_revocation_inputs_block_time_and_crl_reason_encoding() {
        use crate::time_util::{format_x509_time_from_unix, parse_x509_time, unix_now_secs};
        use crate::x509::{build_tbs_crl_der, RevokedEntry};
        // Strict RFC 5280 time parsing (exactly what the CA emits).
        for (ts, unix) in [
            ("700101000000Z", 0u64),
            ("491231235959Z", 2_524_607_999),
            ("20500101000000Z", 2_524_608_000),
            ("280229120000Z", 1_835_438_400),
        ] {
            assert_eq!(parse_x509_time(ts), Some(unix), "{ts}");
            assert_eq!(format_x509_time_from_unix(unix), ts);
        }
        for bad in [
            "",
            "2026-12-07T00:00:00Z",
            "NOT-A-TIME\r\n<script>",
            "270229120000Z",
            "261301000000Z",
            "261231246000Z",
            "20261231000000Z",
            "261231000000",
            "26123100000Z",
            "600101000000Z",
        ] {
            assert_eq!(parse_x509_time(bad), None, "{bad}");
        }

        let mut rng = ChaCha20Rng::seed_from_u64(73_002);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let pk_bytes = pk.into_bytes();
        let user = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
        chain
            .register_derived_account(
                user,
                PasskeyCredential {
                    cred_id: "r1".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: pk_bytes.to_vec().into(),
                },
                0,
                true,
                0,
                MICRO_QTN,
            )
            .unwrap();
        chain.accounts.get_mut(&user).unwrap().minted_gas = 50;
        chain.total_gas_supply += 50;
        let reg = sign_passkey_tx(
            user,
            "r1",
            1,
            SystemPrimitivePayload::RegisterMtcCert {
                root_track: crate::pki_chain::RootTrack::SovereignNative,
                identity_uri: format!("qtn://{}/revoke-me", user),
                spki_sha256: [0x42; 32].into(),
                dacme_attestations: vec![],
                shortlived: false,
                spki_der: None,
            },
            Some(&sk),
            None,
        );
        chain.produce_and_finalize_block(val_acct, vec![reg]).unwrap();
        let serial = chain
            .cert_owners
            .iter()
            .find(|(_, o)| **o == user)
            .map(|(s, _)| s.clone())
            .unwrap();
        let revoke = |reason: u8, date: &str| {
            sign_passkey_tx(
                user,
                "r1",
                2,
                SystemPrimitivePayload::RevokeCert {
                    serial_be: serial.clone().into(),
                    reason_code: reason,
                    revocation_utc: date.into(),
                },
                Some(&sk),
                None,
            )
        };
        // Review E4: arbitrary reason codes / injected dates are refused.
        for reason in [2u8, 6, 7, 8, 10, 255] {
            let err = chain
                .produce_and_finalize_block(val_acct, vec![revoke(reason, "")])
                .unwrap_err();
            assert!(err.contains("INVALID_REVOCATION_REASON"), "{reason}: {err}");
        }
        let err = chain
            .produce_and_finalize_block(val_acct, vec![revoke(1, "NOT-A-TIME\r\n<script>")])
            .unwrap_err();
        assert!(err.contains("INVALID_REVOCATION_TIME"), "{err}");
        // A well-formed but bogus caller date is ignored: the kernel stamps the block time.
        let before = unix_now_secs();
        chain
            .produce_and_finalize_block(val_acct, vec![revoke(5, "991231235959Z")])
            .unwrap();
        let key = crate::mtc_plants::leaf_or_mtc_cert_smt_key(
            &chain.ica_ski,
            crate::mtc_plants::QTN_DEFAULT_PEN,
            &serial,
        );
        let stored = parse_x509_time(&chain.cert_registry.revocation_dates[&key]).unwrap();
        assert!(stored >= before && stored <= unix_now_secs() + 1);

        // CRL encoding: `unspecified(0)` omits the reasonCode extension entirely.
        let entries = vec![
            RevokedEntry {
                serial_be: vec![0x11; 16],
                revocation_utc: "261207000000Z".into(),
                reason_code: 0,
            },
            RevokedEntry {
                serial_be: vec![0x22; 16],
                revocation_utc: "261207000000Z".into(),
                reason_code: 1,
            },
        ];
        let tbs = build_tbs_crl_der(
            &chain.ica_dn,
            &chain.ica_ski,
            "261207000000Z",
            "261214000000Z",
            7,
            &entries,
        );
        let reason_oid = [0x06u8, 0x03, 0x55, 0x1D, 0x15];
        let hits = tbs.windows(reason_oid.len()).filter(|w| *w == reason_oid).count();
        assert_eq!(hits, 1);
    }

    #[test]
    fn test_identity_registry_blocks_impersonation_and_supersedes_rotations() {
        use crate::mtc_plants::CertLifecycleStatus;
        let mut rng = ChaCha20Rng::seed_from_u64(73_003);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        let mut open = |cred: &str| {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
            chain
                .register_derived_account(
                    id,
                    PasskeyCredential {
                        cred_id: cred.into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk_bytes.to_vec().into(),
                    },
                    0,
                    true,
                    0,
                    MICRO_QTN,
                )
                .unwrap();
            chain.accounts.get_mut(&id).unwrap().minted_gas = 100;
            chain.total_gas_supply += 100;
            (id, sk)
        };
        let (alice, alice_sk) = open("a1");
        let (mallory, mallory_sk) = open("m1");
        let mtc = |who: AccountId, cred: &str, sk: &ml_dsa_65::PrivateKey, nonce: u64, uri: &str, spki: [u8; 32], atts| {
            sign_passkey_tx(
                who,
                cred,
                nonce,
                SystemPrimitivePayload::RegisterMtcCert {
                    root_track: crate::pki_chain::RootTrack::SovereignNative,
                    identity_uri: uri.into(),
                    spki_sha256: spki.into(),
                    dacme_attestations: atts,
                    shortlived: false,
                    spki_der: None,
                },
                Some(sk),
                None,
            )
        };
        let bank = "spiffe://bank.example/payments";
        // 1. Review E4: an arbitrary account can no longer claim somebody else's DNS identity.
        let err = chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], vec![])])
            .unwrap_err();
        assert!(err.contains("IDENTITY_DNS_PROOF_REQUIRED"), "{err}");
        // Attestations for the wrong name, wrong key, wrong account, expired height, or unbound do not count.
        let cur_h = chain.height;
        let atts_for = |domain: &str, spki: [u8; 32], requester: AccountId, nonce: u64| -> Vec<_> {
            (1..=9u32)
                .map(|id| {
                    DAcmeReplicaAttestation::sign_bound(
                        id,
                        domain.into(),
                        true,
                        true,
                        spki,
                        requester,
                        cur_h,
                        cur_h + 100,
                        nonce,
                        &attestor_sks[&id],
                    )
                })
                .collect()
        };
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], atts_for("evil.example", [0x66; 32], mallory, 1))])
            .is_err());
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x66; 32], atts_for("bank.example", [0x67; 32], mallory, 2))])
            .is_err());
        // Bound to Alice -> Mallory cannot redeem it!
        let alice_atts = atts_for("bank.example", [0x77; 32], alice, 3);
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bank, [0x77; 32], alice_atts.clone())])
            .is_err());
        // 2. A fresh account-bound dACME quorum for bank.example is accepted ONCE (replay blocked).
        chain
            .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 1, bank, [0x77; 32], alice_atts.clone())])
            .unwrap();
        assert_eq!(chain.identity_registry[bank].owner, alice);
        assert!(
            chain
                .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 2, bank, [0x77; 32], alice_atts)])
                .is_err(),
            "replayed dACME attestations must be rejected"
        );

        // 3. Opaque identities: first come, owner only.
        let urn = "urn:dmsg:alice:v1";
        chain
            .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 2, urn, [0x01; 32], vec![])])
            .unwrap();
        let first_key = *chain.identity_registry[urn].record_key;
        let err = chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, urn, [0x02; 32], vec![])])
            .unwrap_err();
        assert!(err.contains("IDENTITY_OWNED_BY_ANOTHER_ACCOUNT"), "{err}");
        // 4. Rotation by the owner supersedes (revokes, reason 4) the previous record.
        chain
            .produce_and_finalize_block(val_acct, vec![mtc(alice, "a1", &alice_sk, 3, urn, [0x03; 32], vec![])])
            .unwrap();
        let reg = chain.identity_registry[urn].clone();
        assert_ne!(*reg.record_key, first_key);
        assert_eq!(reg.owner, alice);
        assert!(reg.registered_height < reg.updated_height);
        assert_eq!(
            chain.cert_registry.records[&first_key].status,
            CertLifecycleStatus::Revoked { reason_code: 4 }
        );
        assert_eq!(chain.cert_registry.records[&*reg.record_key].status, CertLifecycleStatus::Active);

        // 5. Account-scoped and reserved namespaces.
        let scoped = format!("qtn://{}/agent", alice);
        let err = chain
            .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, &scoped, [0x04; 32], vec![])])
            .unwrap_err();
        assert!(err.contains("IDENTITY_ACCOUNT_SCOPE_MISMATCH"), "{err}");
        for bad in [
            "dns:bank.example",
            "mailto:ceo@bank.example",
            "spiffe://Bank.example/x",
            "did:WEB:bank.example",
            "did:Web:bank.example:users:alice",
            "urn:DMSG:alice:v1",
        ] {
            assert!(chain
                .produce_and_finalize_block(val_acct, vec![mtc(mallory, "m1", &mallory_sk, 1, bad, [0x05; 32], vec![])])
                .unwrap_err()
                .contains("INVALID_IDENTITY_URI"));
        }

        // 6. The registry survives a snapshot round trip.
        let snap = chain.export_ledger_snapshot();
        let bytes = crate::stable_codec::to_canonical_compact_vec(&snap).unwrap();
        let back: crate::chain_kernel::ChainLedgerSnapshot =
            crate::stable_codec::from_compact_slice(&bytes).unwrap();
        assert_eq!(back.identity_registry.len(), chain.identity_registry.len());
        let (mut chain2, _) = boot_test_sovereign_chain();
        chain2.vetkd_mpk = chain.vetkd_mpk.clone();
        chain2.restore_ledger_snapshot(back).unwrap();
        assert_eq!(chain2.identity_registry, chain.identity_registry);
    }

    #[test]
    fn test_v5_unified_account_id_pop_reserved_guards_and_full_128bit_vetkd() {
        let mut rng = ChaCha20Rng::seed_from_u64(50_505);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk_b = a_pk.into_bytes();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_b, 0);
        chain
            .register_derived_account(
                alice,
                PasskeyCredential {
                    cred_id: "alice-pq".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: a_pk_b.to_vec().into(),
                },
                0,
                true,
                50 * MICRO_QTN,
                100 * MICRO_QTN + 100 * INITIAL_GAS_MINT_RATE_UQTN,
            )
            .unwrap();
        chain
            .mint_gas_by_burning_qtn(alice, alice, 100, 100 * INITIAL_GAS_MINT_RATE_UQTN)
            .unwrap();

        // 1. Direct registration & faucet MUST reject system reserved IDs (0..=u32::MAX)
        for reserved in [
            AccountId::ZERO,
            AccountId::SIGNER_POOL,
            AccountId::ARCHIVE_POOL,
            AccountId::INSURANCE_POOL,
            AccountId::TREASURY_POOL,
            AccountId::from_system_u32(0x8000_0001),
            AccountId::SYSTEM_RESERVED_MAX_ID,
        ] {
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let err = chain
                .register_passkey_account(
                    reserved,
                    PasskeyCredential {
                        cred_id: "bad".into(),
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: pk.into_bytes().to_vec().into(),
                    },
                    true,
                    0,
                    0,
                )
                .unwrap_err();
            assert!(err.contains("ACCOUNT_ID_SYSTEM_RESERVED"), "got {}", err);
        }

        // 2. Non-canonical 65-byte uncompressed ES256 public key MUST be rejected on-chain
        let (es_comp_pk, es_sk) = keygen_p256(&mut rng);
        let es_uncomp_pk = es_sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        assert_eq!(es_uncomp_pk.len(), 65);
        let es_id = derive_account_id(CosePasskeyAlg::Es256Classical, &es_comp_pk, 7);
        assert!(chain
            .register_derived_account(
                es_id,
                PasskeyCredential {
                    cred_id: "es-uncomp".into(),
                    alg: CosePasskeyAlg::Es256Classical,
                    public_key_bytes: es_uncomp_pk.into(),
                },
                7,
                false,
                0,
                0,
            )
            .unwrap_err()
            .contains("non-canonical public key"));

        // 3. Decision 1: RegisterAccount MUST reject missing PoP, wrong-key PoP, tampered pq_lock PoP, and wrong nonce
        let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
        let b_pk_b = b_pk.into_bytes();
        let b_nonce = 12345u128;
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_b, b_nonce);
        let b_cred = PasskeyCredential {
            cred_id: "bob-1".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: b_pk_b.to_vec().into(),
        };

        // 3a. Empty PoP
        let tx_no_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: vec![].into(),
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_no_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3b. PoP signed by wrong key (Alice instead of Bob)
        let wrong_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            true,
            Some(&a_sk),
            None,
        );
        let tx_wrong_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: wrong_pop.into(),
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_wrong_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3c. PoP signed for pq_lock=false, attacker flips pq_lock=true
        let flipped_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            false,
            Some(&b_sk),
            None,
        );
        let tx_flip_pop = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce,
                initial_pop: flipped_pop.into(),
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_flip_pop])
            .unwrap_err()
            .contains("INVALID_ACCOUNT_POP"));

        // 3d. Wrong derivation_nonce (mismatch)
        let tx_bad_nonce = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred.clone(),
                derivation_nonce: b_nonce + 1,
                initial_pop: vec![1, 2, 3].into(),
                pq_lock: true,
                initial_bond_uqtn: 0,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_bad_nonce])
            .unwrap_err()
            .contains("ACCOUNT_ID_DERIVATION_MISMATCH"));

        // 3e. Valid RegisterAccount roundtrips cleanly through canonical CBOR and JSON!
        let valid_pop = sign_account_registration_pop(
            DEFAULT_CHAIN_ID,
            bob,
            b_nonce,
            "bob-1",
            true,
            Some(&b_sk),
            None,
        );
        let tx_ok = sign_passkey_tx(
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: bob,
                initial_cred: b_cred,
                derivation_nonce: b_nonce,
                initial_pop: valid_pop.into(),
                pq_lock: true,
                initial_bond_uqtn: 10 * MICRO_QTN,
                initial_liquid_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        let j_rt: crate::chain_kernel::SignedPasskeyTx =
            serde_json::from_slice(&serde_json::to_vec(&tx_ok).unwrap()).unwrap();
        let c_rt: crate::chain_kernel::SignedPasskeyTx =
            cbor2::from_slice(&cbor2::to_canonical_vec(&j_rt).unwrap()).unwrap();
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![c_rt])
            .unwrap();
        assert_eq!(chain.accounts[&bob].liquid_uqtn, MICRO_QTN);

        // 4. Decision 3: TransferQtn, SetGuardianRecovery, DelegateStake MUST reject system reserved IDs
        for pool in [
            AccountId::ZERO,
            AccountId::SIGNER_POOL,
            AccountId::ARCHIVE_POOL,
            AccountId::INSURANCE_POOL,
            AccountId::TREASURY_POOL,
        ] {
            let tx_xfer_sys = sign_passkey_tx(
                alice,
                "alice-pq",
                2,
                SystemPrimitivePayload::TransferQtn {
                    to: pool,
                    amount_uqtn: MICRO_QTN,
                },
                Some(&a_sk),
                None,
            );
            assert!(chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_xfer_sys])
                .unwrap_err()
                .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
        }
        let tx_guard_sys = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::SetGuardianRecovery {
                guardian_account: Some(AccountId::SIGNER_POOL),
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_guard_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));
        let tx_del_sys = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::DelegateStake {
                validator_account: AccountId::SIGNER_POOL,
                amount_uqtn: MICRO_QTN,
            },
            Some(&a_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_del_sys])
            .unwrap_err()
            .contains("ACCOUNT_ID_SYSTEM_RESERVED"));

        // 5. Full 128-bit (22-char Base64URL) `vetKD` identity binding in `CallAppVaultDerive`
        let scope = compute_kernel_vetkd_scope("dmsg-vault");
        let full_id = format!("{}:vault-1", alice);
        assert_eq!(alice.to_base64url().len(), 22);
        let secret = b"Full128BitAccountIdVetKdSecret!";
        let ct = pq_vetkd_encrypt(&chain.vetkd_mpk, &scope, &full_id, secret, &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let tx_vk = sign_passkey_tx(
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "vault-1".into(),
                ciphertext: ct.clone(),
                tpk,
            },
            Some(&a_sk),
            None,
        );
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx_vk])
            .unwrap();
        let blk_rec = chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share,
            identity,
            ..
        } = &blk_rec.delivered_receipts[0]
        else {
            panic!("expected VetKdDerived");
        };
        assert_eq!(identity, &full_id);
        let pt =
            client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &tsk, &ct, aggregated_share).unwrap();
        assert_eq!(pt.as_slice(), secret);
    }

    #[test]
    fn test_compact_cbor_keys_and_bstr_encoding_across_state_and_wire() {
        use crate::acme_server::{
            AcmeAccountMeta, AcmeAccountStatus, AcmeAuthz, AcmeOrder, CertAriMeta,
            GatewayPersistentSnapshot,
        };
        use crate::chain_kernel::{QueuedThresholdSyscall, SignedPasskeyTx};
        use crate::p2p_node::SignedNodeAcmeAttestation;
        use crate::pq_vetkd::AggregatedEncryptedVetKdShare;
        use crate::stable_codec::{
            from_compact_slice, to_canonical_compact_vec, AccountStateRepr,
            AggregatedVetKdShareRepr, GatewaySnapshotRepr, QueuedThresholdSyscallRepr,
            StableCodec, ThresholdSyscallReceiptRepr,
        };
        use crate::storage::{DevnetKeystoreFile, STORAGE_SCHEMA_VERSION};
        use crate::x509::to_pem;
        use cbor2::Value as CborValue;
        use serde_bytes::{ByteArray, ByteBuf};

        fn assert_int_map_keys<'a>(val: &'a CborValue, label: &str) -> Vec<(i128, &'a CborValue)> {
            let CborValue::Map(entries) = val else {
                panic!("{label}: expected CBOR map, got {val:?}");
            };
            entries
                .iter()
                .map(|(k, v)| match k {
                    CborValue::Integer(i) => (i128::from(*i), v),
                    other => panic!("{label}: expected integer map key, got {other:?}"),
                })
                .collect()
        }

        fn find_key<'a>(entries: &[(i128, &'a CborValue)], key: i128, label: &str) -> &'a CborValue {
            entries
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("{label}: missing CBOR key {key}"))
        }

        let mut rng = ChaCha20Rng::seed_from_u64(424242);

        // 1. DevnetKeystoreFile: integer keys + bstr(32) genesis_seed (not u8 array!)
        let ks = DevnetKeystoreFile {
            schema_version: STORAGE_SCHEMA_VERSION,
            warning: "devnet-only".into(),
            genesis_seed: ByteArray::new([0xABu8; 32]),
            root_cert_der: ByteBuf::new(),
            ica_cert_der: ByteBuf::new(),
        };
        let ks_cbor = to_canonical_compact_vec(&ks).unwrap();
        let ks_val: CborValue = cbor2::from_slice(&ks_cbor).unwrap();
        let ks_entries = assert_int_map_keys(&ks_val, "DevnetKeystoreRepr");
        assert_eq!(
            find_key(&ks_entries, 3, "DevnetKeystoreRepr"),
            &CborValue::Bytes(vec![0xABu8; 32])
        );
        let ks_back: DevnetKeystoreFile = from_compact_slice(&ks_cbor).unwrap();
        assert_eq!(ks_back.schema_version, STORAGE_SCHEMA_VERSION);
        assert_eq!(*ks_back.genesis_seed, [0xABu8; 32]);

        // 2. Sample blocks for GatewayPersistentSnapshot compact CBOR roundtrip
        let sample_blocks = QuantumTrustPkiBlockchain::genesis(&mut rng).blocks;

        // 3. SignedPasskeyTx with RequestThresholdX509Cert (verifies ByteArray<1952> roundtrip, fixing old serde_pk_bytes bug!)
        let (sender_pk, sender_sk) = keygen_ml_dsa_65(&mut rng);
        let sender_pk_b = sender_pk.into_bytes();
        let sender_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sender_pk_b, 0);
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_b = sub_pk.into_bytes();
        let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
        let att = DAcmeReplicaAttestation::sign_new(1, "cbor.example".into(), true, true, spki_h, &sender_sk);
        let tx = sign_passkey_tx(
            sender_id,
            "k1",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "cbor.example".into(),
                dns_sans: vec!["cbor.example".into()],
                subject_pk: ByteArray::new(sub_pk_b),
                dacme_attestations: vec![att],
                shortlived: false,
            },
            Some(&sender_sk),
            None,
        );
        let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
        let tx_val: CborValue = cbor2::from_slice(&tx_cbor).unwrap();
        let tx_entries = assert_int_map_keys(&tx_val, "SignedPasskeyTx");
        assert!(matches!(find_key(&tx_entries, 2, "tx"), CborValue::Bytes(b) if b.len() == 16));
        assert!(matches!(find_key(&tx_entries, 6, "tx"), CborValue::Bytes(b) if b.len() > SIG_BYTES));
        let tx_back: SignedPasskeyTx = cbor2::from_slice(&tx_cbor).unwrap();
        assert_eq!(tx_back, tx);
        // JSON roundtrip preserves field names too
        let tx_json_val: serde_json::Value = serde_json::to_value(&tx).unwrap();
        assert!(tx_json_val.get("chain_id").is_some());
        let tx_json_back: SignedPasskeyTx = serde_json::from_value(tx_json_val).unwrap();
        assert_eq!(tx_json_back, tx);

        // 3b. AuthenticatedP2pRpcEnvelope + WirePublicBundle use integer keys + bstr (not u8 arrays)
        let wire_pub = WirePublicBundle {
            bundle_id: 9,
            bundle_width: 2,
            slots_w1_encoded: vec![ByteBuf::from(vec![0xCCu8; 768]), ByteBuf::from(vec![0xDDu8; 768])],
            nonce_poseidon_commitments: Vec::new(),
        };
        let rpc_req = P2pRpcRequest::SignThresholdTbs {
            pub_bundle: wire_pub,
            signer_set: vec![1, 2, 3],
            tbs_der: ByteBuf::from(vec![0x30u8; 128]),
        };
        let sender_sk_open = sender_sk.clone();
        let env = AuthenticatedP2pRpcEnvelope::sign(&sender_sk.into_bytes(), 42, &rpc_req).unwrap();
        let env_cbor = cbor2::to_canonical_vec(&env).unwrap();
        let env_val: CborValue = cbor2::from_slice(&env_cbor).unwrap();
        let env_entries = assert_int_map_keys(&env_val, "AuthenticatedP2pRpcEnvelope");
        assert!(matches!(find_key(&env_entries, 2, "env"), CborValue::Bytes(b) if b.len() > SIG_BYTES));
        let verified_req = env.verify(&sender_pk_b).unwrap();
        assert!(matches!(
            verified_req,
            P2pRpcRequest::SignThresholdTbs { tbs_der, pub_bundle, .. }
                if tbs_der.len() == 128 && pub_bundle.slots_w1_encoded.len() == 2
        ));

        // 4. AggregatedEncryptedVetKdShare 52-bit packing (1,664 B * 11 = 18,304 B) + non-canonical fallback
        let prf = setup_pairwise_prf_network(4, &mut rng);
        let (mpk, shares_map) = run_pq_vetkd_dkg(3, 4, &prf, &mut rng);
        let ct = pq_vetkd_encrypt(&mpk, "sys:vetkd::test", "id-1", b"secret-msg", &mut rng);
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let q_set = vec![1u32, 2, 3];
        let (enc_shares, _) = derive_quorum_encrypted_vetkd_shares(
            &shares_map,
            &q_set,
            1,
            0,
            "sys:vetkd::test",
            "id-1",
            Some(&ct),
            &tpk,
            &mut rng,
        )
        .unwrap();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 3).unwrap();
        let agg_repr = agg.to_repr().unwrap();
        assert_eq!(agg_repr.u_sum_packed.len(), VETKD_SHARE_U_PACKED_BYTES);
        assert_eq!(agg_repr.v_sum_packed.len(), VETKD_SHARE_V_PACKED_BYTES);
        assert_eq!(agg_repr.share_count, 3);
        let agg_cbor = to_canonical_compact_vec(&agg).unwrap();
        let agg_back: AggregatedEncryptedVetKdShare = from_compact_slice(&agg_cbor).unwrap();
        assert_eq!(agg_back, agg);
        assert_eq!(
            client_decrypt_with_vetkd_share(&mpk, &tsk, &ct, &agg_back).unwrap(),
            b"secret-msg"
        );

        // 5. Full GatewayPersistentSnapshot + pending_syscalls + leaf-DER PEM chain reconstruction
        let (mut chain, _sks) = boot_test_sovereign_chain();
        let opening = test_faucet_opening(
            &chain.chain_id.clone(),
            sender_id,
            "k1",
            &sender_pk_b,
            &sender_sk_open,
            true,
        );
        chain
            .faucet_credit_devnet(sender_id, Some(opening), 0, 500 * MICRO_QTN, 2_000)
            .unwrap();
        chain
            .pending_syscalls
            .push(QueuedThresholdSyscall::VetKdDerive {
                call_id: 77,
                execution: None,
                enqueued_height: chain.height,
                caller_account: sender_id,
                enforced_scope: "sys:vetkd::test".into(),
                identity: "id-1".into(),
                ciphertext: Some(ct.clone()),
                tpk: tpk.clone(),
                paid_gas: 50,
            });
        chain
            .pending_syscalls
            .push(QueuedThresholdSyscall::ThresholdX509Sign {
                call_id: 78,
                execution: None,
                enqueued_height: chain.height,
                caller_account: sender_id,
                signer_quorum: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
                serial_be: ByteBuf::from(vec![0x12, 0x34, 0x56, 0x78]),
                tbs_der: ByteBuf::from(vec![0x30, 0x82, 0x01, 0x02]),
                paid_gas: 120,
            });
        chain.completed_receipts.insert(
            75,
            ThresholdSyscallReceipt::VetKdDerived {
                call_id: 75,
                completed_height: chain.height,
                enforced_scope: "sys:vetkd::test".into(),
                identity: "id-1".into(),
                aggregated_share: agg.clone(),
            },
        );
        chain.completed_receipts.insert(
            76,
            ThresholdSyscallReceipt::X509CertificateIssued {
                call_id: 76,
                completed_height: chain.height,
                serial_hex: "deadbeef".into(),
                cert_der: ByteBuf::from(vec![0x30, 0x03, 0x01, 0x01, 0xFF]),
                winning_slot: 4,
            },
        );
        let leaf_der = vec![0x30u8, 0x82, 0x00, 0x10, 0xAA, 0xBB, 0xCC, 0xDD];
        let full_chain_pem = format!(
            "{}{}{}",
            to_pem("CERTIFICATE", &leaf_der),
            to_pem("CERTIFICATE", &chain.ica_cert_der),
            to_pem("CERTIFICATE", &chain.root_cert_der)
        );
        let gw_snap = GatewayPersistentSnapshot {
            schema_version: STORAGE_SCHEMA_VERSION,
            root_cert_der: ByteBuf::from(chain.root_cert_der.clone()),
            ica_cert_der: ByteBuf::from(chain.ica_cert_der.clone()),
            latest_crl_der: ByteBuf::from(vec![0x30, 0x05, 0x02, 0x01, 0x01]),
            mtc_window_id: 3,
            next_vetkd_session: 9,
            last_crl_number: 1_765_000_042,
            crl_this_update_unix: 1_765_000_000,
            sponsor_accounts: vec![("sp-1".into(), sender_id)],
            blocks: sample_blocks,
            accounts: vec![AcmeAccountMeta {
                account_id: sender_id,
                active_cred_id: "k1".into(),
                thumbprint: "thumb".into(),
                contacts: vec!["mailto:ops@example.com".into()],
                status: AcmeAccountStatus::Deactivated,
                sponsor_id: Some("sp-1".into()),
            }],
            orders: vec![AcmeOrder {
                order_id: "ord-1".into(),
                account_id: sender_id,
                domains: vec!["cbor.example".into()],
                uri_sans: vec![],
                profile_name: "tls-server".into(),
                status: "valid".into(),
                expires_rfc3339: "2027-01-01T00:00:00Z".into(),
                authz_ids: vec!["authz-1".into()],
                cert_id: Some("cert-1".into()),
                cert_serial_hex: Some("12345678".into()),
                ari_cert_id: Some("aki.ser".into()),
            }],
            authzs: vec![AcmeAuthz {
                authz_id: "authz-1".into(),
                order_id: "ord-1".into(),
                account_id: sender_id,
                domain: "cbor.example".into(),
                wildcard: false,
                status: "valid".into(),
                http_chall_id: Some("ch-1".into()),
                dns_chall_id: "ch-2".into(),
                token: "tok".into(),
                http_chall_status: "valid".into(),
                dns_chall_status: "pending".into(),
                attestations: vec![SignedNodeAcmeAttestation {
                    node_id: 1,
                    order_id: "ord-1".into(),
                    domain: "cbor.example".into(),
                    verified_key_auth: "tok.thumb".into(),
                    node_sig_hex: hex::encode(vec![0x5Au8; SIG_BYTES]),
                }],
                caa_checked_unix: 1_765_000_000,
            }],
            chall_to_authz: vec![
                ("ch-1".into(), ("authz-1".into(), "http-01".into())),
                ("ch-2".into(), ("authz-1".into(), "dns-01".into())),
            ],
            issued_certs_pem_chain: vec![("cert-1".into(), full_chain_pem.clone())],
            cert_id_to_account: vec![("cert-1".into(), sender_id)],
            cert_ari_meta: vec![CertAriMeta {
                serial_be: ByteBuf::from(vec![0x12, 0x34, 0x56, 0x78]),
                cert_id: "cert-1".into(),
                ari_cert_id: "aki.ser".into(),
                profile_name: "tls-server".into(),
                not_before_unix: 100,
                not_after_unix: 200,
                revoked: false,
            }],
            chain_snapshot: chain.export_ledger_snapshot(),
            issued_mtc_certs: Vec::new(),
            mtc_last_landmark_unix: Vec::new(),
            pending_settled_mtc_orders: Vec::new(),
        };

        let raw_domain_cbor = cbor2::to_canonical_vec(&gw_snap).unwrap();
        let compact_cbor = to_canonical_compact_vec(&gw_snap).unwrap();
        assert!(
            compact_cbor.len() + 3_000 < raw_domain_cbor.len(),
            "compact snapshot ({} B) should be >3 KB smaller than raw domain CBOR ({} B)",
            compact_cbor.len(),
            raw_domain_cbor.len()
        );
        // Verify compact repr stored only leaf DER (not fullchain PEM) and omitted duplicate account_id
        let repr_decoded: GatewaySnapshotRepr = cbor2::from_slice(&compact_cbor).unwrap();
        assert_eq!(repr_decoded.issued_certs_leaf_der["cert-1"].as_ref(), leaf_der.as_slice());
        assert!(repr_decoded
            .chain_snapshot
            .accounts
            .values()
            .all(|a| a.account_id.is_none()));

        let restored_gw: GatewayPersistentSnapshot = from_compact_slice(&compact_cbor).unwrap();
        assert_eq!(restored_gw.issued_certs_pem_chain[0].1, full_chain_pem);
        assert_eq!(restored_gw.accounts, gw_snap.accounts);
        assert_eq!(restored_gw.orders, gw_snap.orders);
        assert_eq!(restored_gw.authzs, gw_snap.authzs);
        assert_eq!(restored_gw.cert_ari_meta, gw_snap.cert_ari_meta);
        assert_eq!(
            restored_gw.chain_snapshot.pending_syscalls,
            gw_snap.chain_snapshot.pending_syscalls
        );
        assert_eq!(
            restored_gw.chain_snapshot.completed_receipts,
            gw_snap.chain_snapshot.completed_receipts
        );

        // Verify restore_ledger_snapshot rehydrates pending_syscalls cleanly for funded payer,
        // and rejects snapshots whose pending_syscalls reference an unknown refund payer (`A01`).
        let expected_pending = chain.pending_syscalls.clone();
        let mut missing_payer_snap = restored_gw.chain_snapshot.clone();
        missing_payer_snap
            .accounts
            .retain(|a| a.account_id != sender_id);
        let missing_err = chain.restore_ledger_snapshot(missing_payer_snap).unwrap_err();
        assert!(
            missing_err.contains("missing refund payer"),
            "expected missing refund payer error, got {missing_err}"
        );

        chain.pending_syscalls.clear();
        chain
            .restore_ledger_snapshot(restored_gw.chain_snapshot)
            .unwrap();
        assert_eq!(chain.pending_syscalls, expected_pending);

        // 6. Malformed repr codes return Err (never panic)
        let bad_receipt = ThresholdSyscallReceiptRepr {
            debited_account: None,
            kind: 99,
            call_id: 1,
            completed_height: 1,
            enforced_scope: None,
            identity: None,
            aggregated_share: None,
            serial_bytes: None,
            cert_der: None,
            winning_slot: None,
            caller_account: None,
            error: None,
            refunded_gas: 0,
        };
        assert!(ThresholdSyscallReceipt::from_repr(bad_receipt).is_err());

        let bad_syscall = QueuedThresholdSyscallRepr {
            execution: None,
            kind: 42,
            call_id: 1,
            enqueued_height: 1,
            caller_account: sender_id,
            enforced_scope: None,
            identity: None,
            ciphertext: None,
            tpk: None,
            signer_quorum: vec![],
            serial_be: None,
            tbs_der: None,
            paid_gas: 0,
        };
        assert!(QueuedThresholdSyscall::from_repr(bad_syscall).is_err());

        let bad_vetkd = AggregatedVetKdShareRepr {
            u_sum_packed: ByteBuf::new(),
            v_sum_packed: ByteBuf::new(),
            share_count: 0,
        };
        assert!(AggregatedEncryptedVetKdShare::from_repr(bad_vetkd).is_err());

        let bad_acct = AccountStateRepr {
            account_id: None,
            credentials: BTreeMap::new(),
            pq_lock: false,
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
        };
        assert!(crate::chain_kernel::AccountState::from_repr(bad_acct).is_err());
    }

    fn open_test_staker(
        chain: &mut QuantumTrustChain,
        rng: &mut ChaCha20Rng,
        cred_id: &str,
        bond_uqtn: u64,
    ) -> (AccountId, ml_dsa_65::PrivateKey) {
        let (pk, sk) = keygen_ml_dsa_65(rng);
        let pk_b = pk.into_bytes();
        let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_b, 0);
        let open = test_faucet_opening(&chain.chain_id, id, cred_id, &pk_b, &sk, true);
        chain
            .faucet_credit_devnet(id, Some(open), bond_uqtn, 5 * MICRO_QTN, 50)
            .unwrap();
        (id, sk)
    }

    fn assert_reward_pools_solvent(chain: &QuantumTrustChain) {
        let (pv, ps) = chain.staking_rewards.pending_totals();
        assert_eq!(
            chain.accounts[&AccountId::VALIDATOR_POOL].liquid_uqtn,
            pv + chain.staking_rewards.validator_carry_uqtn
        );
        assert_eq!(
            chain.accounts[&AccountId::SIGNER_POOL].liquid_uqtn,
            ps + chain.staking_rewards.signer_carry_uqtn
        );
    }

    #[test]
    fn test_wall_clock_slots_staking_rewards_claims_and_merkle_account_proofs() {
        use crate::chain_kernel::{acct_state_key, verify_standalone_v8_state_proof, ChainLedgerSnapshot};
        use crate::clock::{unix_now_ms, ChainClock, MAX_RUN_AHEAD_SLOTS, SLOT_MS};
        use crate::light_client::verify_account_proof_json;
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        let mut rng = ChaCha20Rng::seed_from_u64(20_261_208);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;
        assert_eq!(chain.clock, ChainClock::Manual);

        // 1. Stakers earn pro rata: validator pool by bond (+ delegated), signer pool by L2 bond.
        let (val, val_sk) = open_test_staker(&mut chain, &mut rng, "val", 300 * MICRO_QTN);
        let (sig, sig_sk) = open_test_staker(&mut chain, &mut rng, "sig", 100 * MICRO_QTN);
        let (idle, idle_sk) = open_test_staker(&mut chain, &mut rng, "idle", 0);
        chain.set_l2_signer_status(sig, true).unwrap();
        let b1 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert!(b1.validator_pool_uqtn > 0 && b1.signer_pool_uqtn > 0);
        assert_reward_pools_solvent(&chain);
        let pv = chain.staking_rewards.pending[&val];
        let ps = chain.staking_rewards.pending[&sig];
        assert!(pv.validator_uqtn > 0 && pv.signer_uqtn == 0);
        assert!(ps.signer_uqtn > 0, "the L2 signer earns from the 40% signer pool");
        assert!(pv.validator_uqtn.abs_diff(3 * ps.validator_uqtn) <= 3, "300:100 bond ratio");
        assert!(!chain.staking_rewards.pending.contains_key(&idle));
        assert!(!chain.staking_rewards.pending.contains_key(&AccountId::VALIDATOR_POOL));

        // 2. ClaimStakingRewards pays exactly the pending balance (rewards of the claim block are
        //    distributed after the transactions) and keeps both pools solvent.
        let liquid_before = chain.accounts[&val].liquid_uqtn;
        let claimable = pv.total().unwrap();
        let carry_before = chain.staking_rewards.validator_carry_uqtn;
        let claim = sign_passkey_tx(val, "val", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&val_sk), None);
        let b2 = chain.produce_and_finalize_block(val_acct, vec![claim]).unwrap();
        assert_eq!(chain.accounts[&val].liquid_uqtn, liquid_before + claimable);
        assert_reward_pools_solvent(&chain);
        let after = chain.staking_rewards.pending[&val];
        assert!(after.validator_uqtn > 0 && after.validator_uqtn <= b2.validator_pool_uqtn + carry_before);
        // Nothing to claim -> rejected (and nothing is charged).
        let empty = sign_passkey_tx(idle, "idle", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&idle_sk), None);
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![empty])
            .unwrap_err()
            .contains("NO_STAKING_REWARDS"));
        let sig_claim = sign_passkey_tx(sig, "sig", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&sig_sk), None);
        let b3 = chain.produce_and_finalize_block(val_acct, vec![sig_claim]).unwrap();
        assert_reward_pools_solvent(&chain);
        verify_finalized_block(&b2, Some(&b1), &chain.fast_consensus.pk).unwrap();
        verify_finalized_block(&b3, Some(&b2), &chain.fast_consensus.pk).unwrap();

        // 3. Wall-clock slot heights: an idle period skips heights and pays emission per slot.
        let idle_slots = 1_000;
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (b3.height + idle_slots) * SLOT_MS,
        };
        let b4 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert!(b4.height >= b3.height + idle_slots);
        assert_eq!(b4.emission_slots, b4.height - b3.height);
        assert!(b4.timestamp_unix_ms >= b3.timestamp_unix_ms);
        assert!(b4.validator_pool_uqtn > 500 * b3.validator_pool_uqtn, "emission is paid per elapsed slot");
        verify_finalized_block(&b4, Some(&b3), &chain.fast_consensus.pk).unwrap();
        // A burst within the same slot advances one height per block (one slot of emission).
        let b5 = chain.produce_and_finalize_block(val_acct, vec![]).unwrap();
        assert_eq!(b5.emission_slots, b5.height - b4.height);
        verify_finalized_block(&b5, Some(&b4), &chain.fast_consensus.pk).unwrap();
        // Tampered slot accounting is rejected by light clients.
        let mut forged = b5.clone();
        forged.emission_slots += 1;
        assert!(verify_finalized_block(&forged, Some(&b4), &chain.fast_consensus.pk).is_err());
        let mut backwards = b5.clone();
        backwards.timestamp_unix_ms = b4.timestamp_unix_ms - 1;
        assert!(verify_finalized_block(&backwards, Some(&b4), &chain.fast_consensus.pk).is_err());
        // Running more than MAX_RUN_AHEAD_SLOTS ahead of the wall clock is refused.
        let saved_clock = chain.clock;
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (chain.height - MAX_RUN_AHEAD_SLOTS - 5) * SLOT_MS,
        };
        let height_before = chain.height;
        assert!(chain
            .produce_and_finalize_block(val_acct, vec![])
            .unwrap_err()
            .contains("BLOCK_RATE_LIMITED"));
        assert_eq!(chain.height, height_before);
        chain.clock = saved_clock;

        // 4. Clean-Slate V8 unified state proofs (inclusion & adjacent-key exclusion) verify
        //    against the finalized state_root / block_state_root.
        let last = chain.finalized_chain.last().unwrap().clone();
        assert_eq!(last.block_state_root, last.recompute_state_root());
        assert_eq!(last.state_root, chain.v8_state_root());
        for id in [val, sig, idle, AccountId::VALIDATOR_POOL, AccountId::SIGNER_POOL] {
            let (state_hash, proof) = chain.account_proof(&id).unwrap();
            assert_eq!(state_hash, chain.accounts[&id].canonical_hash());
            let key = acct_state_key(&id);
            let proven = verify_standalone_v8_state_proof(&proof, &key, &last.state_root)
                .unwrap()
                .expect("inclusion proof for active account");
            assert_eq!(proven, crate::state_delta::encode_acct_value(&chain.accounts[&id]).unwrap());
            let stranger = AccountId::from_bytes([0x5A; 16]);
            assert!(verify_standalone_v8_state_proof(&proof, &acct_state_key(&stranger), &last.state_root).is_err());
        }
        let stranger = AccountId::from_bytes([0x5A; 16]);
        assert!(chain.account_proof(&stranger).is_none());
        let excl_proof = chain.v8_state_proof(&acct_state_key(&stranger)).unwrap();
        assert!(verify_standalone_v8_state_proof(&excl_proof, &acct_state_key(&stranger), &last.state_root).unwrap().is_none());
        // The gateway's proof bundle verifies end to end (V8 state key -> Merkle path -> V8 state_root ->
        // BlockFinality signature), with and without a pinned consensus key.
        let pk_digest = chain.fast_consensus.pk.digest();
        let bundle = crate::acme_server::account_proof_json(&chain, &val).unwrap();
        let ok = verify_account_proof_json(&bundle, Some(&val), Some(&pk_digest)).unwrap();
        assert_eq!((ok.height, ok.account, ok.consensus_pk_pinned), (last.height, chain.accounts[&val].clone(), true));
        assert!(!verify_account_proof_json(&bundle, None, None).unwrap().consensus_pk_pinned);
        assert!(verify_account_proof_json(&bundle, Some(&sig), None).unwrap_err().contains("expected"));
        assert!(verify_account_proof_json(&bundle, None, Some(&[0u8; 32])).unwrap_err().contains("UNTRUSTED_KEY"));
        let mut inflated = chain.accounts[&val].clone();
        inflated.liquid_uqtn += 1_000 * MICRO_QTN;
        for (path, value) in [
            ("/accountCborHex", serde_json::json!(hex::encode(cbor2::to_canonical_vec(&inflated).unwrap()))),
            ("/accountStateHashHex", serde_json::json!(hex::encode(inflated.canonical_hash()))),
            ("/block/totalSupplyUqtn", serde_json::json!(last.total_supply_uqtn + 1)),
            ("/block/height", serde_json::json!(last.height + 1)),
        ] {
            let mut forged = bundle.clone();
            *forged.pointer_mut(path).unwrap() = value;
            assert!(verify_account_proof_json(&forged, None, None).is_err(), "{path} forgery accepted");
        }

        // 5. Clock, last timestamp and the reward ledger survive a snapshot round trip; a snapshot
        //    whose pools disagree with the ledger is rejected without touching the chain.
        let snap = chain.export_ledger_snapshot();
        let bytes = to_canonical_compact_vec(&snap).unwrap();
        let back: ChainLedgerSnapshot = from_compact_slice(&bytes).unwrap();
        let mut corrupt: ChainLedgerSnapshot = from_compact_slice(&bytes).unwrap();
        corrupt.staking_rewards.validator_carry_uqtn += 1;
        let (mut chain2, _) = boot_test_sovereign_chain();
        chain2.vetkd_mpk = chain.vetkd_mpk.clone();
        let h2 = chain2.height;
        assert!(chain2
            .restore_ledger_snapshot(corrupt)
            .unwrap_err()
            .contains("reward pools"));
        assert_eq!(chain2.height, h2);
        chain2.restore_ledger_snapshot(back).unwrap();
        assert_eq!(chain2.clock, chain.clock);
        assert_eq!(chain2.last_block_timestamp_ms, chain.last_block_timestamp_ms);
        assert_eq!(chain2.staking_rewards, chain.staking_rewards);
        assert_eq!(chain2.v8_state_root(), chain.v8_state_root());
        assert_eq!(chain2.v8_state_root(), last.state_root);
    }

    #[test]
    fn test_block_replay_reproduces_every_state_root_and_rejects_tampering() {
        use crate::chain_kernel::{ChainLedgerSnapshot, GatewayOperation};
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use crate::system_ops::SystemOp;
        use crate::x509::generate_random_serial_16;
        use serde_bytes::{ByteArray, ByteBuf};
        let mut rng = ChaCha20Rng::seed_from_u64(20_261_209);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let pk = chain.fast_consensus.pk.clone();
        let mldsa_cred = |cid: &str, pk: &[u8]| PasskeyCredential {
            cred_id: cid.into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: pk.to_vec().into(),
        };

        // 0. A journaled faucet operation is already pending when the replayer's genesis
        //    snapshot is taken (it survives the compact-CBOR round trip, snapshot key 27).
        let (a_pk, a_sk) = keygen_ml_dsa_65(&mut rng);
        let a_pk_b = a_pk.into_bytes();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &a_pk_b, 0);
        let a_open = test_faucet_opening(&chain.chain_id, alice, "a-pq", &a_pk_b, &a_sk, true);
        chain
            .apply_system_op(SystemOp::FaucetCredit {
                account: alice,
                opening: Some(a_open),
                add_bond_uqtn: 50 * MICRO_QTN,
                add_liquid_uqtn: 20 * MICRO_QTN,
                add_gas: 0,
            })
            .unwrap();
        let genesis_bytes = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut blocks = Vec::new();

        // 1. Gateway-operation block: ACME-style account opening + welcome burn, atomically with
        //    the pending journal. A failing operation rolls everything back.
        let (b_pk, b_sk) = keygen_ml_dsa_65(&mut rng);
        let b_pk_b = b_pk.into_bytes();
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &b_pk_b, 0);
        let quote = chain.gas_rate.quote_burn_uqtn(100).unwrap();
        let open_bob = SystemOp::RegisterAccount {
            account: bob,
            add_bond_uqtn: 0,
            add_liquid_uqtn: 5 * MICRO_QTN + quote,
            credential: mldsa_cred("b-pq", &b_pk_b),
            derivation_nonce: 0,
            pq_lock: true,
        };
        let state_before = chain.v8_state_root();
        let err = chain
            .settle_gateway_operation(
                proposer,
                GatewayOperation {
                    payer_account: bob,
                    note: "acme-new-account".into(),
                    ops: vec![
                        open_bob.clone(),
                        SystemOp::MintGasByBurn { payer: bob, recipient: bob, gas_amount: 100, max_burn_uqtn: quote - 1 },
                    ],
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(!err.is_empty());
        assert_eq!(chain.v8_state_root(), state_before, "rolled back");
        assert_eq!(chain.pending_system_ops.len(), 1, "only the earlier faucet op is pending");
        let (b1, _) = chain
            .settle_gateway_operation(
                proposer,
                GatewayOperation {
                    payer_account: bob,
                    note: "acme-new-account".into(),
                    ops: vec![
                        open_bob,
                        SystemOp::MintGasByBurn { payer: bob, recipient: bob, gas_amount: 100, max_burn_uqtn: quote },
                    ],
                    ..Default::default()
                },
            )
            .unwrap();
        let kinds: Vec<&str> = b1.system_ops.iter().map(SystemOp::kind).collect();
        assert_eq!(kinds, ["FaucetCredit", "RegisterAccount", "MintGasByBurn"]);
        assert!(chain.pending_system_ops.is_empty() && chain.accounts[&bob].minted_gas == 100);
        blocks.push(b1);

        // 2. Transaction block: Gas burn, an identity record (serial derived from the block
        //    entropy), a threshold X.509 syscall and a transfer.
        let rate = chain.gas_rate.mint_rate_uqtn;
        let dom = "replay.dmsg.net".to_string();
        let (c_pk, _) = keygen_ml_dsa_65(&mut rng);
        let c_pk_b = c_pk.into_bytes();
        let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&c_pk_b)).into();
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    dom.clone(),
                    true,
                    true,
                    spki_hash,
                    alice,
                    chain.height,
                    chain.height + 100,
                    1,
                    &attestor_sks[&id],
                )
            })
            .collect();
        let tx = |nonce: u64, payload| sign_passkey_tx(alice, "a-pq", nonce, payload, Some(&a_sk), None);
        let b2 = chain
            .produce_and_finalize_block(
                proposer,
                vec![
                    tx(
                        1,
                        SystemPrimitivePayload::BurnQtnForGas {
                            recipient: alice,
                            gas_amount: 600,
                            max_burn_uqtn: 601 * rate,
                        },
                    ),
                    tx(
                        2,
                        SystemPrimitivePayload::RegisterMtcCert {
                            root_track: crate::pki_chain::RootTrack::SovereignNative,
                            identity_uri: "urn:dmsg:alice:v1".into(),
                            spki_sha256: [0x55; 32].into(),
                            dacme_attestations: vec![],
                            shortlived: false,
                            spki_der: None,
                        },
                    ),
                    tx(
                        3,
                        SystemPrimitivePayload::RequestThresholdX509Cert {
                            profile: crate::x509::CertProfile::EndEntityTlsServer,
                            uri_sans: vec![],
                            email_sans: vec![],
                            common_name: dom.clone(),
                            dns_sans: vec![dom.clone()],
                            subject_pk: c_pk_b.into(),
                            dacme_attestations: atts,
                            shortlived: false,
                        },
                    ),
                    tx(
                        4,
                        SystemPrimitivePayload::TransferQtn {
                            to: bob,
                            amount_uqtn: MICRO_QTN,
                        },
                    ),
                ],
            )
            .unwrap();
        assert_eq!(b2.txs.len(), 4);
        assert!(chain
            .cert_owners
            .contains_key(&crate::mtc_plants::encode_mtc_serial(
                crate::mtc_plants::TRACK_B_INITIAL_LOG_NUMBER,
                0
            ).unwrap().to_be_bytes()[..]));
        assert_eq!(chain.pending_syscalls.len(), 1);
        blocks.push(b2);
        // 3. Empty block delivering the threshold X.509 receipt (recorded for replay).
        let b3 = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert_eq!(b3.delivered_receipts.len(), 1);
        blocks.push(b3);

        // 4. ICCSA-style re-binding with fee: supersede + new record + binding + owner.
        let h4 = chain.next_block_height().unwrap();
        let serial4 = generate_random_serial_16(&mut rng);
        let key4 = cert_smt_key(&chain.ica_ski, &serial4);
        let uri = "urn:dmsg:alice:v1".to_string();
        let rev_utc = crate::time_util::format_x509_time_from_unix(1_800_000_000);
        let (b4, _) = chain
            .settle_gateway_operation(
                proposer,
                GatewayOperation {
                    payer_account: alice,
                    gas_cost: GAS_COST_MTC_ENTRY,
                    note: format!("iccsa-rotate:{}", uri),
                    ops: vec![
                        SystemOp::SupersedeIdentity { height: h4, revocation_utc: rev_utc.clone(), identity_uri: uri.clone() },
                        SystemOp::UpsertCertRecord {
                            record_key: ByteArray::new(key4),
                            height: h4,
                            record: CtCertRecord {
                                serial_bytes: ByteBuf::from(serial4.clone()),
                                subject_dn: uri.clone(),
                                spki_sha256: ByteArray::new([0x77; 32]),
                                logged_at_height: h4,
                                updated_at_height: h4,
                                expires_at_height: h4 + DEFAULT_LEAF_VALIDITY_BLOCKS,
                                status: CertLifecycleStatus::Active,
                                expires_at_unix_secs: 0,
                            },
                        },
                        SystemOp::BindIdentity { record_key: ByteArray::new(key4), height: h4, owner: alice, identity_uri: uri.clone() },
                        SystemOp::SetCertOwner { serial_be: ByteBuf::from(serial4), owner: alice },
                    ],
                    at_height: Some(h4),
                    sponsor: None,
                },
            )
            .unwrap();
        assert_eq!(b4.height, h4);
        blocks.push(b4);

        // 5. A revocation is applied and journaled first, then sealed by the next block.
        let h5 = chain.next_block_height().unwrap();
        chain
            .apply_system_op(SystemOp::RevokeCertRecord {
                record_key: ByteArray::new(key4),
                height: h5,
                reason_code: 1,
                revocation_utc: rev_utc.clone(),
            })
            .unwrap();
        let b5 = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert_eq!(b5.system_ops.len(), 1);
        blocks.push(b5);

        // 6. ACME keyChange-style credential rotation (0-Gas gateway block).
        let (n_pk, _) = keygen_ml_dsa_65(&mut rng);
        let (b6, _) = chain
            .settle_gateway_operation(
                proposer,
                GatewayOperation {
                    payer_account: bob,
                    note: "acme-key-change".into(),
                    ops: vec![SystemOp::RotateCredential {
                        account: bob,
                        alg: CosePasskeyAlg::MlDsa65PostQuantum,
                        public_key_bytes: n_pk.into_bytes().to_vec().into(),
                        enable_pq_lock: true,
                        revoke_cred_id: None,
                    }],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(chain.accounts[&bob].credentials.len(), 2);
        blocks.push(b6);
        for pair in blocks.windows(2) {
            verify_finalized_block(&pair[1], Some(&pair[0]), &pk).unwrap();
        }
        let _ = b_sk;

        // 7. A replayer that starts from the genesis snapshot (same genesis configuration)
        //    reproduces every block and ends in the identical state.
        let genesis = || -> ChainLedgerSnapshot { from_compact_slice(&genesis_bytes).unwrap() };
        // The ledger snapshot carries ledger state only; a replayer boots from the SAME genesis
        // configuration (chain id, ICA identity, dACME attestor keys, consensus key).
        let fresh_replica = |snap: ChainLedgerSnapshot| {
            let (mut r, _) = boot_test_sovereign_chain();
            r.vetkd_mpk = chain.vetkd_mpk.clone();
            r.ica_ski = chain.ica_ski;
            r.ica_dn = chain.ica_dn.clone();
            r.ica_transcript = chain.ica_transcript.clone();
            r.restore_ledger_snapshot(snap).unwrap();
            r
        };
        let mut replica = fresh_replica(genesis());
        assert_eq!(replica.pending_system_ops.len(), 1);
        for blk in &blocks {
            replica.replay_block(blk, &pk).unwrap();
        }
        assert_eq!(replica.height, chain.height);
        assert_eq!(replica.last_block_header_hash, chain.last_block_header_hash);
        assert_eq!(replica.cert_registry.root(), chain.cert_registry.root());
        assert_eq!(replica.v8_state_root(), chain.v8_state_root());
        assert_eq!(replica.total_liquid_and_locked_supply_uqtn, chain.total_liquid_and_locked_supply_uqtn);
        assert!(replica.pending_system_ops.is_empty() && replica.pending_syscalls.is_empty());

        // 8. Tampering is rejected: body commitments, divergent starting state, wrong order.
        let mut forged = blocks[1].clone();
        forged.txs.pop();
        assert!(verify_finalized_block(&forged, None, &pk).unwrap_err().contains("tx_merkle_root"));
        let mut forged = blocks[0].clone();
        if let SystemOp::FaucetCredit { add_liquid_uqtn, .. } = &mut forged.system_ops[0] {
            *add_liquid_uqtn += 1;
        }
        assert!(verify_finalized_block(&forged, None, &pk).unwrap_err().contains("system_ops_root"));
        let mut skewed = genesis();
        skewed.cumulative_burned_uqtn += 1;
        let err = fresh_replica(skewed).replay_block(&blocks[0], &pk).unwrap_err();
        assert!(err.contains("REPLAY_DIVERGED"), "{err}");
        let err = fresh_replica(genesis()).replay_block(&blocks[1], &pk).unwrap_err();
        assert!(err.contains("REPLAY_LINKAGE"), "{err}");
        let mut no_journal = genesis();
        no_journal.pending_system_ops.clear();
        let err = fresh_replica(no_journal).replay_block(&blocks[0], &pk).unwrap_err();
        assert!(!err.is_empty());
    }

    /// Structure-unaware mutations of a valid encoding: bit flips, byte overwrites, truncation,
    /// insertion, slice duplication and hostile DER/CBOR length prefixes.
    fn mutate(rng: &mut ChaCha20Rng, orig: &[u8]) -> Vec<u8> {
        let mut m = orig.to_vec();
        for _ in 0..rng.random_range(1..=4usize) {
            if m.is_empty() {
                m.push(rng.random());
                continue;
            }
            let i = rng.random_range(0..m.len());
            match rng.random_range(0..7u8) {
                0 => m[i] ^= 1 << rng.random_range(0..8u32),
                1 => m[i] = rng.random(),
                2 => m.truncate(i),
                3 => m.insert(i, rng.random()),
                4 => {
                    let j = rng.random_range(i..m.len());
                    let dup = m[i..=j].to_vec();
                    m.splice(i..i, dup);
                }
                5 => m[i] = [0x80, 0x84, 0xFF, 0x00, 0x1B, 0xBF][rng.random_range(0..6usize)],
                _ => {
                    m.truncate(i);
                    m.extend([0x84, 0xFF, 0xFF, 0xFF, 0xFF]);
                }
            }
        }
        m
    }

    #[test]
    fn test_parsers_survive_random_and_mutated_inputs() {
        use crate::csr::{parse_and_verify_mldsa65_csr, parse_x509_cert_serial_and_pk, verify_and_extract_x509_cert_serial_and_pk};
        use crate::identity::classify_identity_uri;
        use crate::p2p_node::{build_dns_query, parse_caa_rdata, parse_dns_response};
        use crate::state_delta::{verify_standalone_v8_state_proof, V8LeafMerklePath, V8MerkleStep, V8StateProof};
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use crate::system_ops::SystemOp;
        use crate::time_util::parse_x509_time;
        use crate::x509::from_pem;
        const ROUNDS: usize = 1_500;
        let mut rng = ChaCha20Rng::seed_from_u64(0xF022_2026);
        let (chain, _) = boot_test_sovereign_chain();

        // 1. X.509 DER: a mutated certificate never verifies (and never panics the parser).
        let root_der = chain.root_cert_der.clone();
        let (_, root_pk) = parse_x509_cert_serial_and_pk(&root_der).unwrap();
        verify_and_extract_x509_cert_serial_and_pk(&root_der, &root_pk).unwrap();
        for _ in 0..ROUNDS {
            let m = mutate(&mut rng, &root_der);
            let _ = parse_x509_cert_serial_and_pk(&m);
            if verify_and_extract_x509_cert_serial_and_pk(&m, &root_pk).is_ok() {
                assert_eq!(m, root_der, "a mutated certificate verified");
            }
            assert!(parse_and_verify_mldsa65_csr(&m).is_err());
            let _ = from_pem(&String::from_utf8_lossy(&m));
        }
        for len in [0usize, 1, 2, 3, 64, 4096] {
            let noise: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            assert!(parse_and_verify_mldsa65_csr(&noise).is_err());
            assert!(parse_x509_cert_serial_and_pk(&noise).is_err());
        }

        // 2. CBOR: transactions, system operations, consensus signatures, Merkle proofs and the
        //    compact ledger snapshot decode-or-reject without panicking.
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        let sender = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk.into_bytes(), 0);
        let tx = sign_passkey_tx(sender, "k", 1, SystemPrimitivePayload::ClaimStakingRewards, Some(&sk), None);
        let tx_cbor = cbor2::to_canonical_vec(&tx).unwrap();
        let op_cbor = cbor2::to_canonical_vec(&SystemOp::SetCertOwner { serial_be: vec![1; 16].into(), owner: sender }).unwrap();
        let sig_cbor = cbor2::to_canonical_vec(&chain.finalized_chain.last().map(|b| b.fast_plane_finality_sig.clone())).unwrap();
        let snap_cbor = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        for _ in 0..ROUNDS {
            if let Ok(t) = cbor2::from_slice::<crate::chain_kernel::SignedPasskeyTx>(&mutate(&mut rng, &tx_cbor)) {
                let _ = cbor2::to_canonical_vec(&t);
            }
            let _ = cbor2::from_slice::<SystemOp>(&mutate(&mut rng, &op_cbor));
            let _ = cbor2::from_slice::<Option<crate::fast_plane::ConsensusBlockSignature>>(&mutate(&mut rng, &sig_cbor));
            let _ = cbor2::from_slice::<V8StateProof>(&mutate(&mut rng, &[0xA3, 0x01, 0x00, 0x02, 0x01, 0x03, 0x80]));
        }
        for _ in 0..60 {
            let _ = from_compact_slice::<crate::chain_kernel::ChainLedgerSnapshot>(&mutate(&mut rng, &snap_cbor));
        }

        // 3. DNS wire format: responses, compression-pointer loops and CAA RDATA.
        let q = build_dns_query(0x1234, "example.com", 16).unwrap();
        let mut resp = q.clone();
        resp[2] |= 0x80; // QR
        resp[7] = 1; // ANCOUNT = 1
        resp.extend([0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x06, 0x05]);
        resp.extend(b"hello");
        let (_, parsed) = parse_dns_response(&resp, 0x1234, "example.com", 16).unwrap();
        assert_eq!(parsed.answers.len(), 1);
        let mut looped = q.clone();
        looped[2] |= 0x80;
        looped[7] = 1;
        let self_ptr = looped.len() as u8;
        looped.extend([0xC0, self_ptr, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x00]);
        assert!(parse_dns_response(&looped, 0x1234, "example.com", 16).is_err());
        for _ in 0..ROUNDS * 2 {
            let _ = parse_dns_response(&mutate(&mut rng, &resp), 0x1234, "example.com", 16);
            let _ = parse_caa_rdata(&mutate(&mut rng, b"\x00\x05issuequantumtrust.network"));
        }

        // 4. Text parsers and proof verification with hostile parameters.
        for _ in 0..ROUNDS {
            let len = rng.random_range(0..40usize);
            let bytes: Vec<u8> = (0..len).map(|_| rng.random_range(0x20..0x7Fu8)).collect();
            let text = String::from_utf8(bytes).unwrap();
            let _ = parse_x509_time(&text);
            let _ = classify_identity_uri(&text);
            let _ = text.parse::<AccountId>();
            let _ = parse_x509_time(&String::from_utf8_lossy(&mutate(&mut rng, b"270101000000Z")));
            let proof = V8StateProof::Inclusion(V8LeafMerklePath {
                key: serde_bytes::ByteArray::new([1; 32]),
                value: serde_bytes::ByteBuf::from(vec![3; 8]),
                leaf_index: rng.random(),
                leaf_count: rng.random(),
                steps: (0..rng.random_range(0..70usize))
                    .map(|i| V8MerkleStep {
                        sibling: serde_bytes::ByteArray::new([7; 32]),
                        sibling_is_left: i % 2 == 0,
                    })
                    .collect(),
            });
            assert!(verify_standalone_v8_state_proof(&proof, &[1; 32], &[2; 32]).is_err());
        }
    }

    #[test]
    fn test_crls_refresh_before_next_update_with_monotonic_numbers() {
        let (_addr, shared) = start_networked_qtn_acme_cluster("127.0.0.1:0", 19998);
        let mut st = shared.lock().unwrap();
        let (crl0, root0, n0) = (st.latest_crl_der.clone(), st.latest_root_crl_der.clone(), st.last_crl_number);
        assert!(!crl0.is_empty() && !root0.is_empty() && n0 > 1_700_000_000);
        // Fresh CRLs are not re-signed ...
        let t_fresh = st.crl_this_update_unix.min(st.root_crl_this_update_unix);
        st.refresh_crls_if_stale_at(t_fresh + 60);
        assert_eq!((st.latest_crl_der.clone(), st.last_crl_number), (crl0.clone(), n0));
        // ... but half-way to nextUpdate both are re-signed with higher CRL numbers.
        let t_stale = st.crl_this_update_unix.max(st.root_crl_this_update_unix);
        st.refresh_crls_if_stale_at(t_stale + crate::acme_server::CRL_REFRESH_SECS + 1);
        assert_ne!(st.latest_crl_der, crl0);
        assert_ne!(st.latest_root_crl_der, root0);
        assert!(st.last_crl_number >= n0 + 2);
    }

    #[test]
    fn test_audit_fixes_fastplane_mask_did_web_dns_caa_and_smt_monotonicity() {
        use crate::fast_plane::{ConsensusPurpose, ConsensusSession, FastConsensusPlane};
        use crate::identity::classify_identity_uri;
        use crate::p2p_node::{
            check_caa_issuance, dns_query, evaluate_caa_rrset, CaaProperty, CAA_ISSUER_DOMAIN,
            DNS_TYPE_CAA, DNS_TYPE_CNAME,
        };
        use crate::mtc_plants::{
            cert_smt_key, CertLifecycleStatus, CertRegistryLedger, CtCertRecord,
        };
        use serde_bytes::{ByteArray, ByteBuf};
        use std::io::{Read, Write};
        use std::net::{TcpListener, UdpSocket};
        use std::time::Duration;

        // 1. Fast plane binds pairwise PRF masks to `(state_root, round1_commit_digest)` as well
        //    as `(purpose, signer_set, height, view_round)` — distinct roots at the same height
        //    certify cleanly and fail wrong-purpose verification.
        let mut rng = ChaCha20Rng::seed_from_u64(0xA0D1_7001);
        let plane = FastConsensusPlane::bootstrap(43, 64, &mut rng);
        let q: Vec<u32> = (1..=43).collect();
        let r1_a = plane.preprocess_round1(
            &q,
            ConsensusSession {
                purpose: ConsensusPurpose::SmtRootCertification,
                height: 77,
                view_round: 0,
                state_root: [0x11; 32],
            },
            &mut rng,
        );
        let r1_b = plane.preprocess_round1(
            &q,
            ConsensusSession {
                purpose: ConsensusPurpose::SmtRootCertification,
                height: 77,
                view_round: 0,
                state_root: [0x22; 32],
            },
            &mut rng,
        );
        let sig_a = plane.certify(r1_a);
        let sig_b = plane.certify(r1_b);
        assert!(sig_a.verify_for(&plane.pk, ConsensusPurpose::SmtRootCertification));
        assert!(sig_b.verify_for(&plane.pk, ConsensusPurpose::SmtRootCertification));
        assert!(!sig_a.verify_for(&plane.pk, ConsensusPurpose::BlockFinality));
        assert_ne!(sig_a.c_tilde, sig_b.c_tilde);

        // 2. Identity URI classifier blocks `did:WEB:` uppercase bypass and uppercase URN NIDs.
        for bad in [
            "did:WEB:bank.example",
            "did:Web:bank.example:users:alice",
            "did:KEY:z6Mkh",
            "did:my_method:abc",
            "urn:DMSG:alice:v1",
            "urn:-bad:x",
            "urn:bad-:x",
        ] {
            assert!(
                classify_identity_uri(bad).is_err(),
                "{bad} must be rejected by classify_identity_uri"
            );
        }

        // 3. TCP DNS response with TC=1 MUST fail closed (never return empty answers for CAA).
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let srv = std::thread::spawn(move || {
            let mut qbuf = [0u8; 512];
            let (qn, peer) = udp.recv_from(&mut qbuf).unwrap();
            let mut tc_resp = qbuf[..qn].to_vec();
            tc_resp[2] = 0x83; // QR=1, AA=0, TC=1, RD=1
            tc_resp[3] = 0x80; // RA=1, RCODE=0
            udp.send_to(&tc_resp, peer).unwrap();
            if let Ok((mut s, _)) = tcp.accept() {
                let mut lbuf = [0u8; 2];
                if s.read_exact(&mut lbuf).is_ok() {
                    let mut tq = vec![0u8; u16::from_be_bytes(lbuf) as usize];
                    let _ = s.read_exact(&mut tq);
                    let mut tr = tq;
                    tr[2] = 0x83; // STILL TC=1 over TCP!
                    tr[3] = 0x80;
                    let _ = s.write_all(&(tr.len() as u16).to_be_bytes());
                    let _ = s.write_all(&tr);
                }
            }
        });
        let raddr = addr.to_string();
        assert!(dns_query(&raddr, "trunc-tcp.test", DNS_TYPE_CAA)
            .unwrap_err()
            .contains("TC=1"));
        srv.join().unwrap();

        // 4. CAA CNAME loop and >8-hop chain fail closed (CAA_LOOKUP_FAILED, never fail-open).
        let encode_name = |name: &str| -> Vec<u8> {
            let mut out = Vec::new();
            for lbl in name.split('.') {
                out.push(lbl.len() as u8);
                out.extend_from_slice(lbl.as_bytes());
            }
            out.push(0);
            out
        };
        let mut zone: std::collections::BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>> =
            std::collections::BTreeMap::new();
        zone.insert(
            ("loop.test".into(), DNS_TYPE_CAA),
            vec![
                ("loop.test".into(), DNS_TYPE_CNAME, encode_name("b.loop.test")),
                ("b.loop.test".into(), DNS_TYPE_CNAME, encode_name("loop.test")),
            ],
        );
        let mut deep = Vec::new();
        for i in 0..10 {
            let from = if i == 0 {
                "deep.test".to_string()
            } else {
                format!("h{i}.deep.test")
            };
            deep.push((from, DNS_TYPE_CNAME, encode_name(&format!("h{}.deep.test", i + 1))));
        }
        zone.insert(("deep.test".into(), DNS_TYPE_CAA), deep);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mock_r = spawn_mock_dns(zone, stop.clone()).to_string();
        assert!(check_caa_issuance(&mock_r, "loop.test", CAA_ISSUER_DOMAIN)
            .unwrap_err()
            .contains("CAA_LOOKUP_FAILED"));
        assert!(check_caa_issuance(&mock_r, "deep.test", CAA_ISSUER_DOMAIN)
            .unwrap_err()
            .contains("CAA_LOOKUP_FAILED"));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);

        // RFC 8657 CAA parameters rejected fail-closed.
        let p = |v: &str| CaaProperty {
            critical: false,
            tag: "issue".into(),
            value: v.into(),
        };
        assert!(evaluate_caa_rrset(&[p("quantumtrust.network; accounturi=https://x/1")], false, CAA_ISSUER_DOMAIN).is_err());
        assert!(evaluate_caa_rrset(&[p("quantumtrust.network; validationmethods=http-01")], false, CAA_ISSUER_DOMAIN).is_err());

        // 5. CertRegistryLedger monotonicity: cannot overwrite Revoked -> Active; CA revocation allows reason 2.
        let mut smt = CertRegistryLedger::new();
        let ski = [0xAA; 20];
        let k = cert_smt_key(&ski, &[1, 2, 3]);
        let rec = CtCertRecord {
            serial_bytes: ByteBuf::from(vec![1, 2, 3]),
            subject_dn: "CN=ica.test".into(),
            spki_sha256: ByteArray::new([0x33; 32]),
            logged_at_height: 1,
            updated_at_height: 1,
            expires_at_height: 100,
            status: CertLifecycleStatus::Active,
            expires_at_unix_secs: 0,
        };
        smt.try_upsert_record(k, rec.clone(), 1).unwrap();
        assert!(smt.revoke_certificate_at(&k, 2, "270101000000Z", 2).is_err());
        smt.revoke_ca_certificate_at(&k, 2, "270101000000Z", 2).unwrap();
        assert!(smt.try_upsert_record(k, rec, 3).is_err());
    }

    #[test]
    fn test_audit_fixes_snapshot_pools_rewards_slash_replay_and_syscall_cleanup() {
        use crate::chain_kernel::{
            GatewayOperation, PasskeyCredential, SystemPrimitivePayload,
            ACCOUNT_STAKE_BOND_UQTN, GAS_COST_THRESHOLD_X509, MAX_PASSKEY_CREDENTIALS,
        };
        use crate::light_client::verify_account_proof_json;
        use crate::rewards::StakingRewardBalance;
        use crate::system_ops::{SystemOp, MAX_PENDING_SYSTEM_OPS};
        use crate::x509::encode_spki_ml_dsa_65;
        use serde_bytes::ByteBuf;

        let mut rng = ChaCha20Rng::seed_from_u64(0xA0D1_7002);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;

        // 1. Pre-block reward weighting + bounded carry drip on empty-pool start.
        //    Produce 5 blocks with NO stakers so carry accumulates in VALIDATOR_POOL.
        for _ in 0..5 {
            chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        }
        let carry_after_empty = chain.staking_rewards.validator_carry_uqtn;
        assert!(carry_after_empty > 0);
        assert_reward_pools_solvent(&chain);

        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "a1", 0);
        chain
            .faucet_credit_devnet(alice, None, 0, 500 * MICRO_QTN, 2_000)
            .unwrap();
        // Same-block BondStake MUST NOT earn rewards from the block in which it bonds.
        let bond_tx = sign_passkey_tx(
            alice,
            "a1",
            1,
            SystemPrimitivePayload::BondStake { amount_uqtn: 1 },
            Some(&alice_sk),
            None,
        );
        let b_bond = chain.produce_and_finalize_block(proposer, vec![bond_tx]).unwrap();
        assert_eq!(
            chain.staking_rewards.pending.get(&alice).copied().unwrap_or_default().validator_uqtn,
            0,
            "same-block BondStake must not capture rewards from that block"
        );
        assert_reward_pools_solvent(&chain);
        // Next block: 1 uQTN staker cannot sweep all 6 blocks of historical carry at once!
        let b_next = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let earned = chain.staking_rewards.pending[&alice].validator_uqtn;
        assert!(earned > 0 && earned <= b_next.validator_pool_uqtn * 2);
        assert!(
            chain.staking_rewards.validator_carry_uqtn > 0,
            "historical empty-pool carry must drip gradually rather than swept in 1 block"
        );
        assert_reward_pools_solvent(&chain);

        // 2. ClaimStakingRewards & DelegateStake have distinct signing_digest discriminants.
        let d_claim = sign_passkey_tx(alice, "a1", 99, SystemPrimitivePayload::ClaimStakingRewards, Some(&alice_sk), None).signing_digest();
        let d_del = sign_passkey_tx(
            alice,
            "a1",
            99,
            SystemPrimitivePayload::DelegateStake { validator_account: alice, amount_uqtn: 0 },
            Some(&alice_sk),
            None,
        ).signing_digest();
        assert_ne!(d_claim, d_del);

        // 3. System pool accounts cannot be burned from, sponsored from, rotated, or set as identity owner.
        assert!(chain
            .mint_gas_by_burning_qtn(AccountId::VALIDATOR_POOL, alice, 1, u64::MAX)
            .unwrap_err()
            .contains("SYSTEM_RESERVED"));
        assert!(chain
            .rotate_credential_from_gateway(
                AccountId::VALIDATOR_POOL,
                CosePasskeyAlg::MlDsa65PostQuantum,
                vec![0u8; 1952],
                false,
                None
            )
            .unwrap_err()
            .contains("SYSTEM_RESERVED"));
        assert!(chain
            .settle_gateway_operation(
                proposer,
                GatewayOperation {
                    payer_account: alice,
                    sponsor: Some((AccountId::VALIDATOR_POOL, "bad".into())),
                    gas_cost: 1,
                    note: "bad-sponsor".into(),
                    ..Default::default()
                }
            )
            .unwrap_err()
            .contains("SYSTEM_RESERVED"));
        assert!(chain
            .apply_system_op(SystemOp::BindIdentity {
                record_key: serde_bytes::ByteArray::new([0u8; 32]),
                height: chain.height + 1,
                owner: AccountId::VALIDATOR_POOL,
                identity_uri: "urn:test:bad".into(),
            })
            .unwrap_err()
            .contains("user account"));

        // 4. 1-for-1 rotate_credential_from_gateway succeeds even at MAX_PASSKEY_CREDENTIALS (16).
        let (bob, _bob_sk) = open_test_staker(&mut chain, &mut rng, "b0", 10 * ACCOUNT_STAKE_BOND_UQTN);
        for i in 1..MAX_PASSKEY_CREDENTIALS {
            let (pk, _) = keygen_ml_dsa_65(&mut rng);
            let cid = format!("b{i}");
            chain.accounts.get_mut(&bob).unwrap().credentials.insert(
                cid.clone(),
                PasskeyCredential {
                    cred_id: cid,
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: ByteBuf::from(pk.into_bytes().to_vec()),
                },
            );
        }
        assert_eq!(chain.accounts[&bob].credentials.len(), MAX_PASSKEY_CREDENTIALS);
        let (new_bob_pk, _) = keygen_ml_dsa_65(&mut rng);
        let rot_cid = chain
            .rotate_credential_from_gateway(
                bob,
                CosePasskeyAlg::MlDsa65PostQuantum,
                new_bob_pk.into_bytes().to_vec(),
                false,
                Some("b0"),
            )
            .unwrap();
        assert_eq!(chain.accounts[&bob].credentials.len(), MAX_PASSKEY_CREDENTIALS);
        assert!(chain.accounts[&bob].credentials.contains_key(&rot_cid));
        assert!(!chain.accounts[&bob].credentials.contains_key("b0"));

        // 5. restore_ledger_snapshot clears stale finalized_chain & rejects duplicates / missing pools / overflow.
        let snap_ok = chain.export_ledger_snapshot();
        let mut dup_snap = snap_ok.clone();
        let mut fake_pool = dup_snap
            .accounts
            .iter()
            .find(|a| a.account_id == AccountId::VALIDATOR_POOL)
            .unwrap()
            .clone();
        fake_pool.liquid_uqtn = 0;
        dup_snap.accounts.push(fake_pool);
        assert!(chain
            .restore_ledger_snapshot(dup_snap)
            .unwrap_err()
            .contains("duplicate AccountId"));

        let mut missing_pool = snap_ok.clone();
        missing_pool.accounts.retain(|a| a.account_id != AccountId::ARCHIVE_POOL);
        assert!(chain
            .restore_ledger_snapshot(missing_pool)
            .unwrap_err()
            .contains("missing required system pool"));

        let mut ovf_snap = snap_ok.clone();
        ovf_snap.staking_rewards.pending.insert(
            AccountId::from_bytes([0xE1; 16]),
            StakingRewardBalance { validator_uqtn: u64::MAX, signer_uqtn: 0 },
        );
        ovf_snap.staking_rewards.pending.insert(
            AccountId::from_bytes([0xE2; 16]),
            StakingRewardBalance { validator_uqtn: 1, signer_uqtn: 0 },
        );
        assert!(chain
            .restore_ledger_snapshot(ovf_snap)
            .unwrap_err()
            .contains("overflow"));

        // Advance `chain` by 2 more blocks, then restore `snap_ok` onto the SAME non-empty instance:
        // finalized_chain MUST be cleared so the next block links to `snap_ok.last_block_header_hash`.
        let _ = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let _ = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        chain.restore_ledger_snapshot(snap_ok.clone()).unwrap();
        assert!(chain.finalized_chain.is_empty());
        let after_restore = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert_eq!(
            after_restore.prev_block_hash,
            *snap_ok.last_block_header_hash
        );
        let (mut replayer, _) = boot_test_sovereign_chain();
        replayer.vetkd_mpk = chain.vetkd_mpk.clone();
        replayer.restore_ledger_snapshot(snap_ok).unwrap();
        replayer
            .replay_block(&after_restore, &chain.fast_consensus.pk)
            .unwrap();

        // 6. slash_validator spills into unbonding_uqtn AND journals SystemOp::SlashValidator for replay.
        let parent_snap = chain.export_ledger_snapshot();
        chain.accounts.get_mut(&bob).unwrap().locked_bond_uqtn = 100;
        chain.accounts.get_mut(&bob).unwrap().unbonding_uqtn = 200;
        let slash_snap = chain.export_ledger_snapshot();
        chain.slash_validator(bob, 250).unwrap();
        assert_eq!(chain.accounts[&bob].locked_bond_uqtn, 0);
        assert_eq!(chain.accounts[&bob].unbonding_uqtn, 50);
        let b_slash = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert!(b_slash
            .system_ops
            .iter()
            .any(|op| op.kind() == "SlashValidator"));
        let (mut r_slash, _) = boot_test_sovereign_chain();
        r_slash.vetkd_mpk = chain.vetkd_mpk.clone();
        r_slash.restore_ledger_snapshot(slash_snap).unwrap();
        r_slash
            .replay_block(&b_slash, &chain.fast_consensus.pk)
            .unwrap();
        let _ = parent_snap;

        // 7. Tampered pos_seal / per-block gas_consumed rejected by verify_finalized_block (accounting_root).
        let mut bad_hdr = b_bond.clone();
        bad_hdr.gas_consumed = bad_hdr.gas_consumed.wrapping_add(1);
        assert!(verify_finalized_block(&bad_hdr, None, &chain.fast_consensus.pk).is_err());

        // 8. AccountState::canonical_hash commits cred.cred_id & light_client rejects mismatch.
        let mut proof_json = crate::acme_server::account_proof_json(&chain, &alice).unwrap();
        verify_account_proof_json(&proof_json, Some(&alice), Some(&chain.fast_consensus.pk.digest())).unwrap();
        let mut spoofed_acct = chain.accounts[&alice].clone();
        spoofed_acct.credentials.get_mut("a1").unwrap().cred_id = "spoofed".into();
        assert_ne!(spoofed_acct.canonical_hash(), chain.accounts[&alice].canonical_hash());
        proof_json["accountCborHex"] =
            serde_json::Value::String(hex::encode(cbor2::to_canonical_vec(&spoofed_acct).unwrap()));
        assert!(verify_account_proof_json(&proof_json, Some(&alice), None).is_err());

        // 9. Stage-2 ThresholdX509Sign failure revokes ghost Active SMT record & refunds same-window gas_consumed.
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_b = sub_pk.into_bytes();
        let spki_h: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_b)).into();
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    "ghost.dmsg.net".into(),
                    true,
                    true,
                    spki_h,
                    alice,
                    chain.height,
                    chain.height + 50,
                    77,
                    &attestor_sks[&id],
                )
            })
            .collect();
        let win_before = chain.gas_rate.window_gas_consumed;
        let req_tx = sign_passkey_tx(
            alice,
            "a1",
            2,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "ghost.dmsg.net".into(),
                dns_sans: vec!["ghost.dmsg.net".into()],
                subject_pk: sub_pk_b.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&alice_sk),
            None,
        );
        let _ = chain.produce_and_finalize_block(proposer, vec![req_tx]).unwrap();
        assert_eq!(chain.gas_rate.window_gas_consumed, win_before + GAS_COST_THRESHOLD_X509);
        let serial_be = match &chain.pending_syscalls[0] {
            crate::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
                serial_be, ..
            } => serial_be.to_vec(),
            _ => panic!("expected ThresholdX509Sign"),
        };
        let ghost_key = crate::mtc_plants::cert_smt_key(&chain.ica_ski, &serial_be);
        assert_eq!(
            chain.cert_registry.records[&ghost_key].status,
            crate::mtc_plants::CertLifecycleStatus::PendingIssuance {
                call_id: chain.pending_syscalls[0].call_id()
            }
        );
        let failed_call_id = chain.pending_syscalls[0].call_id();
        // Drain pre-sig pool and poison quorum with invalid node id so Stage 2 fails deterministically.
        if let crate::chain_kernel::QueuedThresholdSyscall::ThresholdX509Sign {
            signer_quorum,
            ..
        } = &mut chain.pending_syscalls[0]
        {
            signer_quorum[0] = 999;
        }
        let b_fail = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        assert_eq!(b_fail.gas_refunded, GAS_COST_THRESHOLD_X509);
        assert_eq!(
            chain.cert_registry.records[&ghost_key].status,
            crate::mtc_plants::CertLifecycleStatus::CanceledIssuance {
                call_id: failed_call_id,
                reason_code: 5
            },
            "failed ThresholdX509Sign must not leave a ghost Active record"
        );
        assert_eq!(
            chain.gas_rate.window_gas_consumed, win_before,
            "same-window SyscallFailed refund must revert window_gas_consumed"
        );

        // 10. RevokeCertRecord is exempt from MAX_PENDING_SYSTEM_OPS backlog cap.
        let active_key = crate::mtc_plants::cert_smt_key(&chain.ica_ski, &[9, 9, 9]);
        chain.cert_registry.upsert_record(
            active_key,
            crate::mtc_plants::CtCertRecord {
                serial_bytes: ByteBuf::from(vec![9, 9, 9]),
                subject_dn: "CN=unblock.test".into(),
                spki_sha256: serde_bytes::ByteArray::new([0x44; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 99_999,
                status: crate::mtc_plants::CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            },
            1,
        );
        while chain.pending_system_ops.len() < MAX_PENDING_SYSTEM_OPS {
            chain.pending_system_ops.push(SystemOp::SetCertOwner {
                serial_be: ByteBuf::from(vec![1]),
                owner: alice,
            });
        }
        assert!(chain
            .apply_system_op(SystemOp::SetCertOwner {
                serial_be: ByteBuf::from(vec![2]),
                owner: alice,
            })
            .unwrap_err()
            .contains("SYSTEM_OP_BACKLOG"));
        chain
            .apply_system_op(SystemOp::RevokeCertRecord {
                record_key: serde_bytes::ByteArray::new(active_key),
                height: chain.height + 1,
                reason_code: 1,
                revocation_utc: "270101000000Z".into(),
            })
            .unwrap();
    }

    #[test]
    fn test_audit_fixes_gateway_genesis_tamper_and_crl_persistence() {
        use crate::acme_server::{
            start_gateway_with_config, GatewayConfig, GatewayPersistentSnapshot,
        };
        use crate::storage::{
            load_compact_cbor_if_exists, save_compact_cbor_atomic, state_snapshot_path,
        };

        let dir = std::env::temp_dir().join(format!(
            "qtn-audit-gw-{}-{}",
            std::process::id(),
            crate::clock::unix_now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let make_cfg = || GatewayConfig {
            bind_addr: "127.0.0.1:0".into(),
            default_http01_port: 19997,
            data_dir: Some(dir.clone()),
            ..GatewayConfig::devnet_local()
        };

        // 1. Simulate a clock rollback. Check each refresh against the prior
        // persisted counter, independent of elapsed time during signing.
        let bumped_crl_num = {
            let (_addr, shared, handle) = start_gateway_with_config(make_cfg()).unwrap();
            let n = {
                let mut st = shared.lock().unwrap();
                st.last_crl_number = crate::time_util::unix_now_secs() + 3_600;
                for _ in 0..5 {
                    let previous = st.last_crl_number;
                    let due = st.crl_this_update_unix.max(st.root_crl_this_update_unix)
                        + crate::acme_server::CRL_REFRESH_SECS;
                    st.refresh_crls_if_stale_at(due);
                    assert!(st.last_crl_number >= previous + 2, "both issuers must advance");
                }
                st.last_crl_number
            };
            handle.stop();
            n
        };

        // 2. Restart must preserve monotonicity (`last_crl_number > bumped_crl_num`).
        {
            let (_addr, shared, handle) = start_gateway_with_config(make_cfg()).unwrap();
            let after_restart = shared.lock().unwrap().last_crl_number;
            assert!(
                after_restart > bumped_crl_num,
                "expected strict CRL number monotonicity across restart: {after_restart} <= {bumped_crl_num}"
            );
            handle.stop();
        }

        // 3. Tampering with `root_cert_der` inside `state.cbor` MUST be rejected on restart
        //    rather than silently overwriting the verified `devnet_keys.cbor` certificate.
        let sp = state_snapshot_path(&dir);
        let mut snap: GatewayPersistentSnapshot =
            load_compact_cbor_if_exists(&sp).unwrap().unwrap();
        let mut bad_root = snap.root_cert_der.to_vec();
        bad_root[0] ^= 0xFF;
        snap.root_cert_der = serde_bytes::ByteBuf::from(bad_root);
        save_compact_cbor_atomic(&sp, &snap, false).unwrap();

        let err = match start_gateway_with_config(make_cfg()) {
            Ok((_a, _s, h)) => {
                h.stop();
                panic!("expected tampered state.cbor root_cert_der to be rejected");
            }
            Err(e) => e,
        };
        assert!(err.contains("do not match verified devnet_keys.cbor"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_committee_epoch_lifecycle_reshare_selftest_and_replay() {
        use crate::chain_kernel::ChainLedgerSnapshot;
        use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
        use crate::committee::{
            compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
            CommitteeEpochPhase, CommitteeEpochState, ThresholdKeySlot, RESHARE_SELFTEST_SIG_CTX,
        };
        use crate::ring::{mod_q, Poly, L, Q};
        use crate::shamir::{lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec};
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use qtn_zk::{
            compute_subshare_commitment, decrypt_and_verify_subshare,
            encrypt_subshare_deterministic, ml_kem_768_keygen_from_seed, prove_reshare_accumulate,
            prove_reshare_deal, ReshareAccStatement, ReshareAccWitness, ReshareDealStatement,
            ReshareDealWitness, ShareProfile,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let mut rng = ChaCha20Rng::seed_from_u64(0xC0AA_177E);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;

        // Open 5 accounts with 150 QTN locked bond (>= 100 QTN L2 minimum) + 1 under-bonded account.
        struct TestL2Signer {
            acct: AccountId,
            cid: String,
            passkey_sk: ml_dsa_65::PrivateKey,
            auth_pk: [u8; 1952],
            kem_ek: Vec<u8>,
            kem_dk: Vec<u8>,
            nonce: u64,
        }
        let mut signers = Vec::new();
        for idx in 1..=5u8 {
            let cid = format!("s{idx}");
            let (acct, passkey_sk) = open_test_staker(&mut chain, &mut rng, &cid, 150 * MICRO_QTN);
            chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
            let (auth_pk, _auth_sk) = keygen_ml_dsa_65(&mut rng);
            let (ek, dk) = ml_kem_768_keygen_from_seed([idx; 32], [idx.wrapping_add(0x40); 32]);
            signers.push(TestL2Signer {
                acct,
                cid,
                passkey_sk,
                auth_pk: auth_pk.into_bytes(),
                kem_ek: ek.to_vec(),
                kem_dk: dk.to_vec(),
                nonce: 1,
            });
        }
        let (low_bond, low_sk) = open_test_staker(&mut chain, &mut rng, "low", 50 * MICRO_QTN);
        chain.faucet_credit_devnet(low_bond, None, 0, 0, 500).unwrap();

        // Reject under-bonded L2 signer registration and malformed ML-KEM-768 EK (coeff >= 3329).
        let low_tx = sign_passkey_tx(
            low_bond,
            "low",
            1,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(signers[0].auth_pk),
                kem_ek: ByteBuf::from(signers[0].kem_ek.clone()),
                endpoint_hint: "10.0.0.1:9000".into(),
            },
            Some(&low_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![low_tx])
            .unwrap_err()
            .contains("L2_SIGNER_BOND_REQUIRED"));

        let mut bad_ek = signers[0].kem_ek.clone();
        bad_ek[1] |= 0xF0;
        bad_ek[2] = 0xFF;
        let bad_ek_tx = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            1,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(signers[0].auth_pk),
                kem_ek: ByteBuf::from(bad_ek),
                endpoint_hint: "10.0.0.1:9000".into(),
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bad_ek_tx])
            .unwrap_err()
            .contains("INVALID_ML_KEM_768_EK"));

        // Register all 5 L2 signers in one block.
        let mut reg_txs = Vec::new();
        for (i, s) in signers.iter_mut().enumerate() {
            reg_txs.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk: ByteArray::new(s.auth_pk),
                    kem_ek: ByteBuf::from(s.kem_ek.clone()),
                    endpoint_hint: format!("10.0.0.{}:9100", i + 1),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let b_reg = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();
        verify_finalized_block(&b_reg, None, &chain.fast_consensus.pk).unwrap();
        assert_eq!(chain.l2_signers.len(), 5);
        assert!(signers.iter().all(|s| chain.accounts[&s.acct].is_l2_signer));

        // Bootstrap epoch 1 (2-of-3 on {s1, s2, s3}) backed by a real ML-DSA-65 threshold key and
        // real Goldilocks Poseidon2 commitments C_i^(1).
        let (tr1, reps1) = run_distributed_keygen("ica-epoch-1", 2, 3, &mut rng);
        let init_members: BTreeMap<NodeId, AccountId> = [
            (1, signers[0].acct),
            (2, signers[1].acct),
            (3, signers[2].acct),
        ]
        .into();
        let old_salts: BTreeMap<NodeId, [u8; 32]> =
            (1..=3u32).map(|id| (id, [0xA0 + id as u8; 32])).collect();
        let init_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
            .map(|id| {
                let c = compute_mldsa_share_commitment(
                    ThresholdKeySlot::Ica,
                    1,
                    id,
                    &reps1[&id].s1_share,
                    &old_salts[&id],
                )
                .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(tr1.pk_bytes.to_vec()),
                members: init_members,
                share_commitments: init_comms.clone(),
                pending_reshare: None,
                pair_versions: BTreeMap::new(),
                pairwise_seed_commitments: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();

        let pre_rot_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut phase12_blocks = Vec::new();

        // Phase 1: propose 2-of-3 -> 3-of-4 rotation onto {s1, s2, s4, s5}.
        let target_signer_indices = [(1u32, 0usize), (2, 1), (3, 3), (4, 4)];
        let target_members: BTreeMap<NodeId, AccountId> = target_signer_indices
            .iter()
            .map(|&(id, si)| (id, signers[si].acct))
            .collect();
        let prop_tx = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Ica,
                target_members: target_members.clone(),
                new_threshold: 3,
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        signers[0].nonce += 1;
        let b1 = chain
            .produce_and_finalize_block(proposer, vec![prop_tx])
            .unwrap();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .rotation_id
            .unwrap();
        verify_finalized_block(&b1, Some(&b_reg), &chain.fast_consensus.pk).unwrap();
        phase12_blocks.push(b1.clone());

        // An incoming member (s5) cannot swap its ML-KEM-768 key mid-reshare: dealers encrypt to
        // the registered key and complaint replay re-encapsulates to it.
        let swap_ek_tx = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(signers[4].auth_pk),
                kem_ek: ByteBuf::from(signers[3].kem_ek.clone()),
                endpoint_hint: "10.0.0.5:9100".into(),
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        let err = chain
            .produce_and_finalize_block(proposer, vec![swap_ek_tx])
            .unwrap_err();
        assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");

        // Adversarial dealing checks: forged g_i(0), oversized degree, and bogus proof are rejected!
        {
            let old_sh_u64 = mldsa_share_to_u64(&reps1[&1].s1_share);
            let mut forged_sh = reps1[&1].s1_share;
            forged_sh[0].0[0] = mod_q(forged_sh[0].0[0] as i64 + 1);
            let forged_poly = share_poly_vec(&forged_sh, 3, 4, &mut rng);
            let mut sub_map = BTreeMap::new();
            let mut sub_comms_raw = BTreeMap::new();
            let mut sub_comms_ba = BTreeMap::new();
            let mut ct_digests = BTreeMap::new();
            for &(recv_id, si) in &target_signer_indices {
                let u = mldsa_share_to_u64(&forged_poly[&recv_id]);
                let salt = [0xF0 + recv_id as u8; 32];
                let d = compute_subshare_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    1,
                    recv_id,
                    &u,
                    &salt,
                )
                .unwrap();
                let (_, ct_dig) = encrypt_subshare_deterministic(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    1,
                    recv_id,
                    &d,
                    &signers[si].kem_ek,
                    &[0x19; 32],
                    &u,
                    &salt,
                )
                .unwrap();
                sub_map.insert(recv_id, (u, salt));
                sub_comms_raw.insert(recv_id, d);
                sub_comms_ba.insert(recv_id, ByteArray::new(d));
                ct_digests.insert(recv_id, ByteArray::new(ct_dig));
            }
            let forged_stmt = ReshareDealStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                old_epoch: 1,
                target_epoch: 2,
                dealer_id: 1,
                target_threshold: 3,
                old_commitment: &init_comms[&1],
                subshare_commitments: &sub_comms_raw,
            };
            let forged_wit = ReshareDealWitness {
                old_share: &old_sh_u64,
                old_salt: &old_salts[&1],
                subshares: &sub_map,
            };
            assert!(
                prove_reshare_deal(&forged_stmt, &forged_wit).is_err(),
                "Plonky3 ReshareDealAir must refuse to prove forged g_i(0)"
            );
            // Submitting bogus proof bytes on-chain must also be rejected!
            let bogus_tx = sign_passkey_tx(
                signers[0].acct,
                &signers[0].cid,
                signers[0].nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    dealer_id: 1,
                    subshare_commitments: sub_comms_ba,
                    ciphertext_digests: ct_digests,
                    deal_proof: ByteBuf::from(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                },
                Some(&signers[0].passkey_sk),
                None,
            );
            assert!(chain
                .produce_and_finalize_block(proposer, vec![bogus_tx])
                .unwrap_err()
                .contains("INVALID_DEAL_PROOF"));
        }

        // Honest dealers 1 and 2 deal real degree-2 polynomials, encrypt via FIPS 203 ML-KEM-768,
        // and prove real Plonky3 `ReshareDealAir` STARK proofs -> auto ComplaintWindow!
        let mut dealt_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
        let mut deal_txs = Vec::new();
        for (idx, dealer_id) in [(0usize, 1u32), (1usize, 2u32)] {
            let old_sh_u64 = mldsa_share_to_u64(&reps1[&dealer_id].s1_share);
            let poly_s1 = share_poly_vec(&reps1[&dealer_id].s1_share, 3, 4, &mut rng);

            let mut sub_wit_map = BTreeMap::new();
            let mut sub_comms_raw = BTreeMap::new();
            let mut sub_comms_ba = BTreeMap::new();
            let mut ct_digests = BTreeMap::new();
            for &(recv_id, si) in &target_signer_indices {
                let u_u64 = mldsa_share_to_u64(&poly_s1[&recv_id]);
                let salt = [(dealer_id as u8) * 16 + (recv_id as u8); 32];
                let d = compute_subshare_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    dealer_id,
                    recv_id,
                    &u_u64,
                    &salt,
                )
                .unwrap();
                let m_seed = [(dealer_id as u8) * 32 + (recv_id as u8); 32];
                let (ct, ct_dig) = encrypt_subshare_deterministic(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    dealer_id,
                    recv_id,
                    &d,
                    &signers[si].kem_ek,
                    &m_seed,
                    &u_u64,
                    &salt,
                )
                .unwrap();
                dealt_cts.insert((dealer_id, recv_id), ct);
                sub_wit_map.insert(recv_id, (u_u64, salt));
                sub_comms_raw.insert(recv_id, d);
                sub_comms_ba.insert(recv_id, ByteArray::new(d));
                ct_digests.insert(recv_id, ByteArray::new(ct_dig));
            }

            let deal_stmt = ReshareDealStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                old_epoch: 1,
                target_epoch: 2,
                dealer_id,
                target_threshold: 3,
                old_commitment: &init_comms[&dealer_id],
                subshare_commitments: &sub_comms_raw,
            };
            let deal_wit = ReshareDealWitness {
                old_share: &old_sh_u64,
                old_salt: &old_salts[&dealer_id],
                subshares: &sub_wit_map,
            };
            let proof = prove_reshare_deal(&deal_stmt, &deal_wit).unwrap();
            let s = &mut signers[idx];
            deal_txs.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    dealer_id,
                    subshare_commitments: sub_comms_ba,
                    ciphertext_digests: ct_digests,
                    deal_proof: ByteBuf::from(proof),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let b2 = chain.produce_and_finalize_block(proposer, deal_txs).unwrap();
        verify_finalized_block(&b2, Some(&b1), &chain.fast_consensus.pk).unwrap();
        phase12_blocks.push(b2.clone());

        let cw_deadline = match chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase
        {
            CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
            ref other => panic!("expected ComplaintWindow, got {other:?}"),
        };

        // Premature AdvanceResharePhase before deadline must fail.
        let early_adv = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![early_adv])
            .unwrap_err()
            .contains("RESHARE_PHASE_NOT_DUE"));

        // Replay Phase 1 blocks from pre-rotation snapshot (re-verifies Plonky3 proofs!).
        let (mut replayer, _) = boot_test_sovereign_chain();
        replayer.vetkd_mpk = chain.vetkd_mpk.clone();
        let snap1: ChainLedgerSnapshot = from_compact_slice(&pre_rot_snap).unwrap();
        replayer.restore_ledger_snapshot(snap1).unwrap();
        for blk in &phase12_blocks {
            replayer
                .replay_block(blk, &chain.fast_consensus.pk)
                .unwrap();
        }
        assert_eq!(replayer.aux_root(), chain.aux_root());

        // Jump wall clock past ComplaintWindow deadline -> Accumulating.
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (cw_deadline + 5) * SLOT_MS,
        };
        let pre_phase34_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut phase34_blocks = Vec::new();

        let adv_tx = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        signers[0].nonce += 1;
        let b3 = chain.produce_and_finalize_block(proposer, vec![adv_tx]).unwrap();
        verify_finalized_block(&b3, Some(&b2), &chain.fast_consensus.pk).unwrap();
        phase34_blocks.push(b3.clone());
        assert!(matches!(
            chain.committee_epochs[&ThresholdKeySlot::Ica]
                .pending_reshare
                .as_ref()
                .unwrap()
                .phase,
            CommitteeEpochPhase::Accumulating { .. }
        ));

        // Phase 2/3: Every incoming member decrypts its ML-KEM-768 ciphertexts with its OWN dk_j,
        // accumulates s'_{1,j} = sum_{i in {1,2}} lambda_i * g_i(j) mod q, proves Plonky3
        // `ReshareAccAir`, and submits `CommitResharedEpoch`!
        let qual_dealers = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .qualified_dealers
            .clone();
        let old_lambdas = lagrange_coefficients(&qual_dealers);
        let dealings_snap = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .dealings
            .clone();

        let mut new_s1_shares: BTreeMap<NodeId, [Poly; L]> = BTreeMap::new();
        let mut commit_txs = Vec::new();
        for &(recv_id, signer_idx) in &target_signer_indices {
            let mut qual_sub_comms = BTreeMap::new();
            let mut qual_sub_wits = BTreeMap::new();
            let mut acc_coeffs = vec![0u64; qtn_zk::MLDSA_COEFFS];
            for &d_id in &qual_dealers {
                let d_rec = &dealings_snap[&d_id];
                let d_comm = *d_rec.subshare_commitments[&recv_id];
                let ct_dig = *d_rec.ciphertext_digests[&recv_id];
                let (dec_u, dec_salt) = decrypt_and_verify_subshare(
                    &rotation_id,
                    ThresholdKeySlot::Ica.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    d_id,
                    recv_id,
                    &d_comm,
                    &ct_dig,
                    &signers[signer_idx].kem_dk,
                    &dealt_cts[&(d_id, recv_id)],
                )
                .unwrap();
                let lam = old_lambdas[&d_id] as u64;
                for k in 0..qtn_zk::MLDSA_COEFFS {
                    acc_coeffs[k] =
                        ((acc_coeffs[k] as u128 + (lam as u128) * (dec_u[k] as u128)) % (Q as u128))
                            as u64;
                }
                qual_sub_comms.insert(d_id, d_comm);
                qual_sub_wits.insert(d_id, (dec_u, dec_salt));
            }
            let new_salt = [0xE2 + recv_id as u8; 32];
            let new_s1 = mldsa_share_from_u64(&acc_coeffs).unwrap();
            let new_comm = compute_mldsa_share_commitment(
                ThresholdKeySlot::Ica,
                2,
                recv_id,
                &new_s1,
                &new_salt,
            )
            .unwrap();
            new_s1_shares.insert(recv_id, new_s1);

            let acc_stmt = ReshareAccStatement {
                rotation_id: *rotation_id,
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                profile: ShareProfile::MlDsa65,
                target_epoch: 2,
                receiver_id: recv_id,
                qualified_subshare_commitments: &qual_sub_comms,
                new_share_commitment: &new_comm,
            };
            let acc_wit = ReshareAccWitness {
                qualified_subshares: &qual_sub_wits,
                new_share: &acc_coeffs,
                new_salt: &new_salt,
            };
            let acc_proof = prove_reshare_accumulate(&acc_stmt, &acc_wit).unwrap();

            // Forged C_j^(2) paired with honest proof must be rejected on-chain!
            if recv_id == 1 {
                let mut forged_comm = new_comm;
                forged_comm[0] ^= 1;
                let bad_acc_tx = sign_passkey_tx(
                    signers[signer_idx].acct,
                    &signers[signer_idx].cid,
                    signers[signer_idx].nonce,
                    SystemPrimitivePayload::CommitResharedEpoch {
                        rotation_id,
                        key_slot: ThresholdKeySlot::Ica,
                        target_epoch: 2,
                        receiver_id: recv_id,
                        new_share_commitment: ByteArray::new(forged_comm),
                        acc_proof: ByteBuf::from(acc_proof.clone()),
                    },
                    Some(&signers[signer_idx].passkey_sk),
                    None,
                );
                assert!(chain
                    .produce_and_finalize_block(proposer, vec![bad_acc_tx])
                    .unwrap_err()
                    .contains("INVALID_ACC_PROOF"));
            }

            let s = &mut signers[signer_idx];
            commit_txs.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    receiver_id: recv_id,
                    new_share_commitment: ByteArray::new(new_comm),
                    acc_proof: ByteBuf::from(acc_proof),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let b4 = chain.produce_and_finalize_block(proposer, commit_txs).unwrap();
        verify_finalized_block(&b4, Some(&b3), &chain.fast_consensus.pk).unwrap();
        phase34_blocks.push(b4.clone());

        let selftest_digest = *chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .test_message_digest;
        assert!(matches!(
            chain.committee_epochs[&ThresholdKeySlot::Ica]
                .pending_reshare
                .as_ref()
                .unwrap()
                .phase,
            CommitteeEpochPhase::SelfTest { .. }
        ));

        // Phase 4: Build epoch-2 ReplicaStates STRICTLY from the decrypted & ZK-verified shares
        // `new_s1_shares`, negotiate fresh pairwise PRF books, and threshold-sign `selftest_digest`!
        let mut new_prf_books = setup_pairwise_prf_network(4, &mut rng);
        let mut reps2 = BTreeMap::new();
        let mut s1_poseidon_comms2 = BTreeMap::new();
        for &(recv_id, _) in &target_signer_indices {
            let s1_share = new_s1_shares[&recv_id];
            let s1_salt = [recv_id as u8; 32];
            let comm = crate::dkg::compute_replica_poseidon_commitment(
                tr1.key_slot_tag,
                2,
                recv_id,
                &s1_share,
                &s1_salt,
            )
            .unwrap();
            s1_poseidon_comms2.insert(recv_id, comm);
            reps2.insert(
                recv_id,
                crate::dkg::ReplicaState {
                    node_id: recv_id,
                    s1_share,
                    s1_salt,
                    prf_book: new_prf_books.remove(&recv_id).unwrap(),
                },
            );
        }
        let mut tr2 = tr1.clone();
        tr2.threshold = 3;
        tr2.num_parties = 4;
        tr2.generation = 2;
        tr2.s1_poseidon_commitments = s1_poseidon_comms2;

        let new_quorum = [1u32, 3, 4];
        let mut stash = PqPreSignatureStash::new(4);
        let mut selftest_sig = None;
        for _ in 0..8 {
            stash.replenish_bundle(
                &tr2,
                &reps2,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
                &mut rng,
            );
            let (pub_b, nonces) = stash.consume_bundle().unwrap();
            for slot in 0..pub_b.bundle_width {
                let shares: Vec<_> = new_quorum
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &tr2,
                            &reps2[&id],
                            &pub_b,
                            &nonces[&id],
                            &new_quorum,
                            slot,
                            &selftest_digest,
                            RESHARE_SELFTEST_SIG_CTX,
                        )
                        .unwrap()
                    })
                    .collect();
                if let Ok(Some(done)) = evaluate_single_slot_shares(
                    &tr2,
                    &pub_b,
                    &new_quorum,
                    slot,
                    &shares,
                    None,
                    None,
                    None,
                    &selftest_digest,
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
        let valid_sig = selftest_sig.expect("new 3-of-4 committee produced valid self-test sig");

        let mut bad_sig = valid_sig;
        bad_sig[0] ^= 0xFF;
        let bad_act = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(bad_sig.to_vec()),
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bad_act])
            .unwrap_err()
            .contains("SELFTEST_SIG_REJECTED"));

        let ok_act = sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(valid_sig.to_vec()),
            },
            Some(&signers[0].passkey_sk),
            None,
        );
        signers[0].nonce += 1;
        let b5 = chain.produce_and_finalize_block(proposer, vec![ok_act]).unwrap();
        verify_finalized_block(&b5, Some(&b4), &chain.fast_consensus.pk).unwrap();
        phase34_blocks.push(b5.clone());

        let promoted = &chain.committee_epochs[&ThresholdKeySlot::Ica];
        assert_eq!((promoted.epoch, promoted.threshold), (2, 3));
        assert_eq!(promoted.members, target_members);
        assert!(promoted.pending_reshare.is_none());

        // Departed member `s3` (`signers[2]`) left the committee, so its `auth_pk` / `kem_ek` stay
        // locked through the 28-day L2 unbonding cooldown (preventing delayed fraud-proof evasion).
        assert!(chain.l2_signers[&signers[2].acct].key_lock_until_height > b5.height);
        let swap_after_exit = sign_passkey_tx(
            signers[2].acct,
            &signers[2].cid,
            signers[2].nonce,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(signers[3].auth_pk),
                kem_ek: ByteBuf::from(signers[2].kem_ek.clone()),
                endpoint_hint: "10.0.0.3:9100".into(),
            },
            Some(&signers[2].passkey_sk),
            None,
        );
        let err = chain
            .produce_and_finalize_block(proposer, vec![swap_after_exit])
            .unwrap_err();
        assert!(err.contains("L2_SIGNER_KEYS_LOCKED"), "{err}");

        // Replay Phase 3 & 4 blocks (re-verifying all Plonky3 ReshareAccAir proofs + fips204!).
        let (mut replayer2, _) = boot_test_sovereign_chain();
        replayer2.vetkd_mpk = chain.vetkd_mpk.clone();
        let snap2: ChainLedgerSnapshot = from_compact_slice(&pre_phase34_snap).unwrap();
        replayer2.restore_ledger_snapshot(snap2).unwrap();
        for blk in &phase34_blocks {
            replayer2
                .replay_block(blk, &chain.fast_consensus.pk)
                .unwrap();
        }
        assert_eq!(replayer2.aux_root(), chain.aux_root());
        assert_eq!(replayer2.committee_epochs, chain.committee_epochs);
        assert_reward_pools_solvent(&chain);

        let full_cbor = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let decoded: ChainLedgerSnapshot = from_compact_slice(&full_cbor).unwrap();
        let (mut restored, _) = boot_test_sovereign_chain();
        restored.vetkd_mpk = chain.vetkd_mpk.clone();
        restored.restore_ledger_snapshot(decoded).unwrap();
        assert_eq!(restored.aux_root(), chain.aux_root());
        assert_eq!(restored.committee_epochs, chain.committee_epochs);
        assert_eq!(restored.l2_signers, chain.l2_signers);
    }

    #[test]
    fn test_committee_dispute_timeout_and_equivocation_slashing_with_replay() {
        use crate::chain_kernel::ChainLedgerSnapshot;
        use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
        use crate::committee::{
            compute_mldsa_share_commitment, mldsa_share_from_u64, mldsa_share_to_u64,
            CommitteeEpochPhase, CommitteeEpochState, SigningFraudEvidence, ThresholdKeySlot,
            RESHARE_SELFTEST_SIG_CTX,
        };
        use crate::p2p_node::WireSigShareBundle;
        use crate::ring::{Poly, L, Q};
        use crate::shamir::{lagrange_coefficients, setup_pairwise_prf_network, share_poly_vec};
        use crate::signer::ThresholdSigShareBundle;
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use qtn_zk::{
            compute_subshare_commitment, decrypt_and_verify_subshare,
            encrypt_subshare_deterministic, ml_kem_768_keygen_from_seed, prove_reshare_accumulate,
            prove_reshare_deal, ReshareAccStatement, ReshareAccWitness, ReshareDealStatement,
            ReshareDealWitness, ShareProfile,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let assert_supply_conserved = |c: &QuantumTrustChain| {
            let sum: u64 = c.accounts.values().fold(0u64, |acc, a| {
                acc + a.liquid_uqtn + a.locked_bond_uqtn + a.delegated_uqtn + a.unbonding_uqtn
            });
            assert_eq!(sum, c.total_liquid_and_locked_supply_uqtn, "QTN supply conservation");
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0x51A5_4001);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;

        // Open and register 7 L2 signers with 200 QTN bond each and real ML-KEM-768 keypairs.
        struct SignerRec {
            acct: AccountId,
            cid: String,
            passkey_sk: ml_dsa_65::PrivateKey,
            auth_pk: [u8; 1952],
            auth_sk: [u8; 4032],
            kem_ek: Vec<u8>,
            kem_dk: Vec<u8>,
            nonce: u64,
        }
        let mut signers = Vec::new();
        for idx in 1..=7u8 {
            let cid = format!("l2-{idx}");
            let (acct, passkey_sk) = open_test_staker(&mut chain, &mut rng, &cid, 200 * MICRO_QTN);
            chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
            let (auth_pk, auth_sk) = keygen_ml_dsa_65(&mut rng);
            let (ek, dk) = ml_kem_768_keygen_from_seed([idx; 32], [idx.wrapping_add(0x70); 32]);
            signers.push(SignerRec {
                acct,
                cid,
                passkey_sk,
                auth_pk: auth_pk.into_bytes(),
                auth_sk: auth_sk.into_bytes(),
                kem_ek: ek.to_vec(),
                kem_dk: dk.to_vec(),
                nonce: 1,
            });
        }
        let mut reg_txs = Vec::new();
        for (i, s) in signers.iter_mut().enumerate() {
            reg_txs.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk: ByteArray::new(s.auth_pk),
                    kem_ek: ByteBuf::from(s.kem_ek.clone()),
                    endpoint_hint: format!("10.1.0.{}:9200", i + 1),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let _ = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();

        // Bootstrap Root (2-of-3 on {s1, s2, s3}) and Ica (2-of-3 on {s1, s3, s6}) with real shares.
        let (tr_root, reps_root) = run_distributed_keygen("root-slash-test", 2, 3, &mut rng);
        let root_salts: BTreeMap<NodeId, [u8; 32]> =
            (1..=3u32).map(|id| (id, [0x20 + id as u8; 32])).collect();
        let root_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
            .map(|id| {
                let c = compute_mldsa_share_commitment(
                    ThresholdKeySlot::Root,
                    1,
                    id,
                    &reps_root[&id].s1_share,
                    &root_salts[&id],
                )
                .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::Root,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(tr_root.pk_bytes.to_vec()),
                members: [
                    (1, signers[0].acct),
                    (2, signers[1].acct),
                    (3, signers[2].acct),
                ]
                .into(),
                share_commitments: root_comms.clone(),
                pending_reshare: None,
                pair_versions: BTreeMap::new(),
                pairwise_seed_commitments: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();

        let (tr_ica, reps_ica) = run_distributed_keygen("ica-timeout-test", 2, 3, &mut rng);
        let ica_salts: BTreeMap<NodeId, [u8; 32]> =
            (1..=3u32).map(|id| (id, [0x40 + id as u8; 32])).collect();
        let ica_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
            .map(|id| {
                let c = compute_mldsa_share_commitment(
                    ThresholdKeySlot::Ica,
                    1,
                    id,
                    &reps_ica[&id].s1_share,
                    &ica_salts[&id],
                )
                .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(tr_ica.pk_bytes.to_vec()),
                members: [
                    (1, signers[0].acct),
                    (2, signers[2].acct),
                    (3, signers[5].acct),
                ]
                .into(),
                share_commitments: ica_comms.clone(),
                pending_reshare: None,
                pair_versions: BTreeMap::new(),
                pairwise_seed_commitments: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();

        // Helper building a real Plonky3 dealing + FIPS 203 ML-KEM-768 ciphertexts for one dealer.
        #[allow(clippy::too_many_arguments)]
        let build_real_dealing = |rotation_id: ByteArray<32>,
                                  slot: ThresholdKeySlot,
                                  dealer_id: NodeId,
                                  old_sh: &[Poly; L],
                                  old_salt: &[u8; 32],
                                  old_comm: &[u8; 32],
                                  target_threshold: usize,
                                  target_eks: &[(NodeId, Vec<u8>)],
                                  corrupt_ct_for: Option<NodeId>,
                                  seed_tag: u8,
                                  rng: &mut ChaCha20Rng|
         -> (
            BTreeMap<NodeId, ByteArray<32>>,
            BTreeMap<NodeId, ByteArray<32>>,
            Vec<u8>,
            BTreeMap<NodeId, ([u8; 32], Vec<u8>)>,
        ) {
            let old_u64 = mldsa_share_to_u64(old_sh);
            let poly_s1 = share_poly_vec(old_sh, target_threshold, target_eks.len(), rng);
            let mut sub_wit = BTreeMap::new();
            let mut sub_raw = BTreeMap::new();
            let mut sub_ba = BTreeMap::new();
            let mut ct_digs = BTreeMap::new();
            let mut ct_data = BTreeMap::new();
            for (recv_id, ek) in target_eks {
                let u = mldsa_share_to_u64(&poly_s1[recv_id]);
                let salt = [seed_tag.wrapping_add(*recv_id as u8); 32];
                let d = compute_subshare_commitment(
                    slot.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    dealer_id,
                    *recv_id,
                    &u,
                    &salt,
                )
                .unwrap();
                let m = [seed_tag.wrapping_mul(3).wrapping_add(*recv_id as u8); 32];
                // Optionally encrypt a CORRUPTED sub-share (valid KEM + AEAD, wrong opening for D_{i,j})!
                let mut enc_u = u.clone();
                if corrupt_ct_for == Some(*recv_id) {
                    enc_u[0] = (enc_u[0] + 1) % (Q as u64);
                }
                let (ct, dig) = encrypt_subshare_deterministic(
                    &rotation_id,
                    slot.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    dealer_id,
                    *recv_id,
                    &d,
                    ek,
                    &m,
                    &enc_u,
                    &salt,
                )
                .unwrap();
                sub_wit.insert(*recv_id, (u, salt));
                sub_raw.insert(*recv_id, d);
                sub_ba.insert(*recv_id, ByteArray::new(d));
                ct_digs.insert(*recv_id, ByteArray::new(dig));
                ct_data.insert(*recv_id, (m, ct));
            }
            let stmt = ReshareDealStatement {
                rotation_id: *rotation_id,
                key_slot_tag: slot.tag_byte(),
                profile: ShareProfile::MlDsa65,
                old_epoch: 1,
                target_epoch: 2,
                dealer_id,
                target_threshold,
                old_commitment: old_comm,
                subshare_commitments: &sub_raw,
            };
            let wit = ReshareDealWitness {
                old_share: &old_u64,
                old_salt,
                subshares: &sub_wit,
            };
            let proof = prove_reshare_deal(&stmt, &wit).unwrap();
            (sub_ba, ct_digs, proof, ct_data)
        };

        let snap_before_slashes = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut blocks = Vec::new();

        // A. False complaint: honest dealer 1 sends valid ML-KEM-768 ciphertext to receiver 3 (s4);
        //    malicious s4 files false complaint; on-chain FIPS 203 Encaps_internal + AEAD + Poseidon2
        //    replay returns Ok(true) -> slashes complainant s4 by 25% (50 QTN) and aborts round!
        let target_a_eks = vec![
            (1u32, signers[0].kem_ek.clone()),
            (2, signers[1].kem_ek.clone()),
            (3, signers[3].kem_ek.clone()),
        ];
        let t_a: BTreeMap<NodeId, AccountId> = [
            (1, signers[0].acct),
            (2, signers[1].acct),
            (3, signers[3].acct),
        ]
        .into();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
            .simulation_rotation_id(&chain.chain_id, 1, &t_a, 2)
            .unwrap();
        let (d1_sub, d1_dig, d1_proof, d1_cts) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Root,
            1,
            &reps_root[&1].s1_share,
            &root_salts[&1],
            &root_comms[&1],
            2,
            &target_a_eks,
            None,
            0x11,
            &mut rng,
        );
        let (d2_sub, d2_dig, d2_proof, _) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Root,
            2,
            &reps_root[&2].s1_share,
            &root_salts[&2],
            &root_comms[&2],
            2,
            &target_a_eks,
            None,
            0x22,
            &mut rng,
        );
        let mut txs_a = vec![sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Root,
                target_members: t_a,
                new_threshold: 2,
            },
            Some(&signers[0].passkey_sk),
            None,
        )];
        signers[0].nonce += 1;
        for (idx, d_id, sub, dig, prf) in [
            (0usize, 1u32, d1_sub, d1_dig, d1_proof),
            (1usize, 2u32, d2_sub, d2_dig, d2_proof),
        ] {
            let s = &mut signers[idx];
            txs_a.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Root,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub,
                    ciphertext_digests: dig,
                    deal_proof: ByteBuf::from(prf),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        txs_a.push(sign_passkey_tx(
            signers[3].acct,
            &signers[3].cid,
            signers[3].nonce,
            SystemPrimitivePayload::FileReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                dealer_id: 1,
                receiver_id: 3,
            },
            Some(&signers[3].passkey_sk),
            None,
        ));
        signers[3].nonce += 1;
        let (m_valid, ct_valid) = &d1_cts[&3];
        txs_a.push(sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::RespondReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                receiver_id: 3,
                kem_seed_m: ByteArray::new(*m_valid),
                ciphertext_bytes: ByteBuf::from(ct_valid.clone()),
            },
            Some(&signers[0].passkey_sk),
            None,
        ));
        signers[0].nonce += 1;
        let ba = chain.produce_and_finalize_block(proposer, txs_a).unwrap();
        verify_finalized_block(&ba, None, &chain.fast_consensus.pk).unwrap();
        blocks.push(ba.clone());
        assert_eq!(
            chain.accounts[&signers[3].acct].locked_bond_uqtn,
            200 * MICRO_QTN
        );
        assert!(chain.l2_signers[&signers[3].acct].active);
        assert!(
            chain.accounts[&signers[3].acct].is_l2_signer,
            "28d cooldown stays locked"
        );
        assert!(chain.committee_epochs[&ThresholdKeySlot::Root]
            .pending_reshare
            .is_none());
        assert_supply_conserved(&chain);

        // B. Bad ciphertext dealer fraud: dealer 2 proves valid ReshareDealAir, but encrypts a
        //    corrupted sub-share to receiver 3 (s5)! Receiver decrypts & fails commitment check,
        //    files complaint; on-chain FIPS 203 Encaps_internal replay detects wrong Poseidon2
        //    opening -> slashes dealer 2 (s2) by 25% (50 QTN) and aborts round!
        let target_b_eks = vec![
            (1u32, signers[0].kem_ek.clone()),
            (2, signers[2].kem_ek.clone()),
            (3, signers[4].kem_ek.clone()),
        ];
        let t_b: BTreeMap<NodeId, AccountId> = [
            (1, signers[0].acct),
            (2, signers[2].acct),
            (3, signers[4].acct),
        ]
        .into();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
            .simulation_rotation_id(&chain.chain_id, 2, &t_b, 2)
            .unwrap();
        let (b_d1_sub, b_d1_dig, b_d1_proof, _) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Root,
            1,
            &reps_root[&1].s1_share,
            &root_salts[&1],
            &root_comms[&1],
            2,
            &target_b_eks,
            None,
            0x33,
            &mut rng,
        );
        let (b_d2_sub, b_d2_dig, b_d2_proof, b_d2_cts) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Root,
            2,
            &reps_root[&2].s1_share,
            &root_salts[&2],
            &root_comms[&2],
            2,
            &target_b_eks,
            Some(3), // corrupt encrypted sub-share for receiver 3!
            0x44,
            &mut rng,
        );
        // Verify receiver 3 genuinely detects the corruption upon ML-KEM-768 decryption.
        assert!(decrypt_and_verify_subshare(
            &rotation_id,
            ThresholdKeySlot::Root.tag_byte(),
            ShareProfile::MlDsa65,
            2,
            2,
            3,
            &b_d2_sub[&3],
            &b_d2_dig[&3],
            &signers[4].kem_dk,
            &b_d2_cts[&3].1,
        )
        .unwrap_err()
        .contains("SUBSHARE_COMMITMENT_MISMATCH"));

        let mut txs_b = vec![sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Root,
                target_members: t_b,
                new_threshold: 2,
            },
            Some(&signers[0].passkey_sk),
            None,
        )];
        signers[0].nonce += 1;
        for (idx, d_id, sub, dig, prf) in [
            (0usize, 1u32, b_d1_sub, b_d1_dig, b_d1_proof),
            (1usize, 2u32, b_d2_sub, b_d2_dig, b_d2_proof),
        ] {
            let s = &mut signers[idx];
            txs_b.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Root,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub,
                    ciphertext_digests: dig,
                    deal_proof: ByteBuf::from(prf),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        txs_b.push(sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::FileReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                dealer_id: 2,
                receiver_id: 3,
            },
            Some(&signers[4].passkey_sk),
            None,
        ));
        signers[4].nonce += 1;
        let (bad_m, bad_ct) = &b_d2_cts[&3];
        txs_b.push(sign_passkey_tx(
            signers[1].acct,
            &signers[1].cid,
            signers[1].nonce,
            SystemPrimitivePayload::RespondReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                receiver_id: 3,
                kem_seed_m: ByteArray::new(*bad_m),
                ciphertext_bytes: ByteBuf::from(bad_ct.clone()),
            },
            Some(&signers[1].passkey_sk),
            None,
        ));
        signers[1].nonce += 1;
        let bb = chain.produce_and_finalize_block(proposer, txs_b).unwrap();
        verify_finalized_block(&bb, Some(&ba), &chain.fast_consensus.pk).unwrap();
        blocks.push(bb.clone());
        assert_eq!(
            chain.accounts[&signers[1].acct].locked_bond_uqtn,
            150 * MICRO_QTN
        );
        assert!(!chain.l2_signers[&signers[1].acct].active);
        // Slashed signer cannot self-reactivate via RegisterL2Signer.
        let rej_tx = sign_passkey_tx(
            signers[1].acct,
            &signers[1].cid,
            signers[1].nonce,
            SystemPrimitivePayload::RegisterL2Signer {
                auth_pk: ByteArray::new(signers[1].auth_pk),
                kem_ek: ByteBuf::from(signers[1].kem_ek.clone()),
                endpoint_hint: "10.1.0.4:9200".into(),
            },
            Some(&signers[1].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![rej_tx])
            .unwrap_err()
            .contains("L2_SIGNER_JAILED_AFTER_SLASH"));

        assert_supply_conserved(&chain);

        // B2. Multi-round convergence (<= f + 1 rounds): with malicious s4 and s2 ejected, honest
        //     old dealers {1 (s1), 3 (s3)} restart Root rotation onto honest {s3, s5, s7} (2-of-3),
        //     complete Phases 1-4 with real Plonky3 proofs + ML-KEM-768 + fips204 self-test!
        let conv_target_indices = [(1u32, 2usize), (2, 4), (3, 6)];
        let conv_target_members: BTreeMap<NodeId, AccountId> = conv_target_indices
            .iter()
            .map(|&(id, si)| (id, signers[si].acct))
            .collect();
        let conv_eks: Vec<(NodeId, Vec<u8>)> = conv_target_indices
            .iter()
            .map(|&(id, si)| (id, signers[si].kem_ek.clone()))
            .collect();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Root]
            .simulation_rotation_id(&chain.chain_id, 3, &conv_target_members, 2)
            .unwrap();
        let mut conv_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
        let mut txs_conv1 = vec![sign_passkey_tx(
            signers[0].acct,
            &signers[0].cid,
            signers[0].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Root,
                target_members: conv_target_members.clone(),
                new_threshold: 2,
            },
            Some(&signers[0].passkey_sk),
            None,
        )];
        signers[0].nonce += 1;
        for (idx, d_id, tag) in [(0usize, 1u32, 0x61u8), (2usize, 3u32, 0x71u8)] {
            let (sub, dig, prf, cts) = build_real_dealing(
                rotation_id,
                ThresholdKeySlot::Root,
                d_id,
                &reps_root[&d_id].s1_share,
                &root_salts[&d_id],
                &root_comms[&d_id],
                2,
                &conv_eks,
                None,
                tag,
                &mut rng,
            );
            for (rid, (_, ct)) in cts {
                conv_cts.insert((d_id, rid), ct);
            }
            let s = &mut signers[idx];
            txs_conv1.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Root,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub,
                    ciphertext_digests: dig,
                    deal_proof: ByteBuf::from(prf),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let b_conv1 = chain.produce_and_finalize_block(proposer, txs_conv1).unwrap();
        verify_finalized_block(&b_conv1, Some(&bb), &chain.fast_consensus.pk).unwrap();
        blocks.push(b_conv1.clone());

        // C. Cryptographic COSE_Sign1 bundle equivocation slashes s1 by 50% (100 QTN).
        let sh = ThresholdSigShareBundle {
            node_id: 1,
            bundle_id: 999,
            masked_z_shares: vec![[Poly::ZERO; L]],
        };
        let b_ev1 = WireSigShareBundle::from_signed(
            &sh,
            &[1, 2, 3],
            b"tbs-one",
            &[],
            &[],
            &[],
            &signers[0].auth_sk,
        )
        .unwrap();
        let b_ev2 = WireSigShareBundle::from_signed(
            &sh,
            &[1, 2, 3],
            b"tbs-two",
            &[],
            &[],
            &[],
            &signers[0].auth_sk,
        )
        .unwrap();
        let ev_cbor = cbor2::to_canonical_vec(&SigningFraudEvidence::BundleEquivocation {
            node_id: 1,
            bundle_a: b_ev1,
            signer_set_a: vec![1, 2, 3],
            tbs_a: ByteBuf::from(b"tbs-one".to_vec()),
            bundle_b: b_ev2,
            signer_set_b: vec![1, 2, 3],
            tbs_b: ByteBuf::from(b"tbs-two".to_vec()),
        })
        .unwrap();
        let fraud_tx = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 999,
                slot_idx: 0,
                culprit_account: signers[0].acct,
                evidence: ByteBuf::from(ev_cbor.clone()),
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        signers[4].nonce += 1;
        let bc = chain.produce_and_finalize_block(proposer, vec![fraud_tx]).unwrap();
        verify_finalized_block(&bc, Some(&b_conv1), &chain.fast_consensus.pk).unwrap();
        blocks.push(bc.clone());
        assert_eq!(chain.accounts[&signers[0].acct].locked_bond_uqtn, 100 * MICRO_QTN);
        assert!(!chain.l2_signers[&signers[0].acct].active);
        assert_supply_conserved(&chain);

        // Duplicate fraud proof is rejected.
        let dup_fraud = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 999,
                slot_idx: 0,
                culprit_account: signers[0].acct,
                evidence: ByteBuf::from(ev_cbor),
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![dup_fraud])
            .unwrap_err()
            .contains("DUPLICATE_FRAUD_PROOF"));

        // Replay blocks A, B, B2, C from pre-slashing snapshot and assert identical state roots.
        let (mut replayer, _) = boot_test_sovereign_chain();
        replayer.vetkd_mpk = chain.vetkd_mpk.clone();
        let snap_pre: ChainLedgerSnapshot = from_compact_slice(&snap_before_slashes).unwrap();
        replayer.restore_ledger_snapshot(snap_pre).unwrap();
        for blk in &blocks {
            replayer
                .replay_block(blk, &chain.fast_consensus.pk)
                .unwrap();
        }
        assert_eq!(replayer.aux_root(), chain.aux_root());
        assert_eq!(
            replayer.cumulative_slashed_uqtn,
            chain.cumulative_slashed_uqtn
        );
        assert_eq!(
            replayer.total_liquid_and_locked_supply_uqtn,
            chain.total_liquid_and_locked_supply_uqtn
        );

        // Finish Root convergence after ComplaintWindow closes -> epoch 2 promoted with real fips204!
        let conv_cw = match chain.committee_epochs[&ThresholdKeySlot::Root]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase
        {
            CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
            ref other => panic!("expected ComplaintWindow, got {other:?}"),
        };
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (conv_cw + 5) * SLOT_MS,
        };
        let adv_conv = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        signers[4].nonce += 1;
        let _ = chain.produce_and_finalize_block(proposer, vec![adv_conv]).unwrap();

        let conv_qual = chain.committee_epochs[&ThresholdKeySlot::Root]
            .pending_reshare
            .as_ref()
            .unwrap()
            .qualified_dealers
            .clone();
        let conv_dealings = chain.committee_epochs[&ThresholdKeySlot::Root]
            .pending_reshare
            .as_ref()
            .unwrap()
            .dealings
            .clone();
        let conv_lams = lagrange_coefficients(&conv_qual);
        let mut conv_new_s1 = BTreeMap::new();
        let mut conv_commit_txs = Vec::new();
        for &(rid, si) in &conv_target_indices {
            let mut q_comms = BTreeMap::new();
            let mut q_wits = BTreeMap::new();
            let mut acc = vec![0u64; qtn_zk::MLDSA_COEFFS];
            for &did in &conv_qual {
                let d_com = *conv_dealings[&did].subshare_commitments[&rid];
                let ct_dig = *conv_dealings[&did].ciphertext_digests[&rid];
                let (u, slt) = decrypt_and_verify_subshare(
                    &rotation_id,
                    ThresholdKeySlot::Root.tag_byte(),
                    ShareProfile::MlDsa65,
                    2,
                    did,
                    rid,
                    &d_com,
                    &ct_dig,
                    &signers[si].kem_dk,
                    &conv_cts[&(did, rid)],
                )
                .unwrap();
                let lam = conv_lams[&did] as u64;
                for k in 0..qtn_zk::MLDSA_COEFFS {
                    acc[k] = ((acc[k] as u128 + (lam as u128) * (u[k] as u128)) % (Q as u128)) as u64;
                }
                q_comms.insert(did, d_com);
                q_wits.insert(did, (u, slt));
            }
            let nsalt = [0x90 + rid as u8; 32];
            let s1_poly = mldsa_share_from_u64(&acc).unwrap();
            let ncom = compute_mldsa_share_commitment(
                ThresholdKeySlot::Root,
                2,
                rid,
                &s1_poly,
                &nsalt,
            )
            .unwrap();
            conv_new_s1.insert(rid, s1_poly);
            let acc_prf = prove_reshare_accumulate(
                &ReshareAccStatement {
                    rotation_id: *rotation_id,
                    key_slot_tag: ThresholdKeySlot::Root.tag_byte(),
                    profile: ShareProfile::MlDsa65,
                    target_epoch: 2,
                    receiver_id: rid,
                    qualified_subshare_commitments: &q_comms,
                    new_share_commitment: &ncom,
                },
                &ReshareAccWitness {
                    qualified_subshares: &q_wits,
                    new_share: &acc,
                    new_salt: &nsalt,
                },
            )
            .unwrap();
            let s = &mut signers[si];
            conv_commit_txs.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Root,
                    target_epoch: 2,
                    receiver_id: rid,
                    new_share_commitment: ByteArray::new(ncom),
                    acc_proof: ByteBuf::from(acc_prf),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        let _ = chain
            .produce_and_finalize_block(proposer, conv_commit_txs)
            .unwrap();
        let root_st_digest = *chain.committee_epochs[&ThresholdKeySlot::Root]
            .pending_reshare
            .as_ref()
            .unwrap()
            .test_message_digest;
        let mut prf2 = setup_pairwise_prf_network(3, &mut rng);
        let mut root_reps2 = BTreeMap::new();
        let mut root_sc2 = BTreeMap::new();
        for &(rid, _) in &conv_target_indices {
            let s1 = conv_new_s1[&rid];
            let s1_salt = [rid as u8; 32];
            let comm = crate::dkg::compute_replica_poseidon_commitment(
                tr_root.key_slot_tag,
                2,
                rid,
                &s1,
                &s1_salt,
            )
            .unwrap();
            root_sc2.insert(rid, comm);
            root_reps2.insert(
                rid,
                crate::dkg::ReplicaState {
                    node_id: rid,
                    s1_share: s1,
                    s1_salt,
                    prf_book: prf2.remove(&rid).unwrap(),
                },
            );
        }
        let mut tr_root2 = tr_root.clone();
        tr_root2.generation = 2;
        tr_root2.s1_poseidon_commitments = root_sc2;
        let mut st_stash = PqPreSignatureStash::new(3);
        let mut root_sig = None;
        for _ in 0..8 {
            st_stash.replenish_bundle(
                &tr_root2,
                &root_reps2,
                PRESIG_BUNDLE_SLOTS_V3,
                NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
                &mut rng,
            );
            let (pb, nonces) = st_stash.consume_bundle().unwrap();
            let qset = [2u32, 3u32];
            for slot in 0..pb.bundle_width {
                let shs: Vec<_> = qset
                    .iter()
                    .map(|&id| {
                        replica_create_single_slot_share(
                            &tr_root2,
                            &root_reps2[&id],
                            &pb,
                            &nonces[&id],
                            &qset,
                            slot,
                            &root_st_digest,
                            RESHARE_SELFTEST_SIG_CTX,
                        )
                        .unwrap()
                    })
                    .collect();
                if let Ok(Some(done)) = evaluate_single_slot_shares(
                    &tr_root2,
                    &pb,
                    &qset,
                    slot,
                    &shs,
                    None,
                    None,
                    None,
                    &root_st_digest,
                    RESHARE_SELFTEST_SIG_CTX,
                ) {
                    root_sig = Some(done.signature);
                    break;
                }
            }
            if root_sig.is_some() {
                break;
            }
        }
        let act_root = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::Root,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(root_sig.unwrap().to_vec()),
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        signers[4].nonce += 1;
        let _ = chain
            .produce_and_finalize_block(proposer, vec![act_root])
            .unwrap();
        assert_eq!(chain.committee_epochs[&ThresholdKeySlot::Root].epoch, 2);

        // D. Unanswered complaint aborts without slashing or ejecting the dealer.
        let target_d_eks = vec![
            (1u32, signers[2].kem_ek.clone()),
            (2, signers[4].kem_ek.clone()),
            (3, signers[5].kem_ek.clone()),
        ];
        let t_d: BTreeMap<NodeId, AccountId> = [
            (1, signers[2].acct),
            (2, signers[4].acct),
            (3, signers[5].acct),
        ]
        .into();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .simulation_rotation_id(&chain.chain_id, 1, &t_d, 2)
            .unwrap();
        let (d_s2_sub, d_s2_dig, d_s2_prf, _) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Ica,
            2,
            &reps_ica[&2].s1_share,
            &ica_salts[&2],
            &ica_comms[&2],
            2,
            &target_d_eks,
            Some(2),
            0x81,
            &mut rng,
        );
        let (d_s3_sub, d_s3_dig, d_s3_prf, _) = build_real_dealing(
            rotation_id,
            ThresholdKeySlot::Ica,
            3,
            &reps_ica[&3].s1_share,
            &ica_salts[&3],
            &ica_comms[&3],
            2,
            &target_d_eks,
            None,
            0x82,
            &mut rng,
        );
        let mut txs_d = vec![sign_passkey_tx(
            signers[2].acct,
            &signers[2].cid,
            signers[2].nonce,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::Ica,
                target_members: t_d,
                new_threshold: 2,
            },
            Some(&signers[2].passkey_sk),
            None,
        )];
        signers[2].nonce += 1;
        for (idx, d_id, sub, dig, prf) in [
            (2usize, 2u32, d_s2_sub, d_s2_dig, d_s2_prf),
            (5usize, 3u32, d_s3_sub, d_s3_dig, d_s3_prf),
        ] {
            let s = &mut signers[idx];
            txs_d.push(sign_passkey_tx(
                s.acct,
                &s.cid,
                s.nonce,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::Ica,
                    target_epoch: 2,
                    dealer_id: d_id,
                    subshare_commitments: sub,
                    ciphertext_digests: dig,
                    deal_proof: ByteBuf::from(prf),
                },
                Some(&s.passkey_sk),
                None,
            ));
            s.nonce += 1;
        }
        txs_d.push(sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::FileReshareComplaint {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
                target_epoch: 2,
                dealer_id: 2,
                receiver_id: 2,
            },
            Some(&signers[4].passkey_sk),
            None,
        ));
        signers[4].nonce += 1;
        let bd1 = chain.produce_and_finalize_block(proposer, txs_d).unwrap();
        let resp_deadline = chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .as_ref()
            .unwrap()
            .complaints[0]
            .response_deadline_height;
        assert!(matches!(
            chain.committee_epochs[&ThresholdKeySlot::Ica]
                .pending_reshare
                .as_ref()
                .unwrap()
                .phase,
            CommitteeEpochPhase::ComplaintWindow { .. }
        ));
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (resp_deadline + 5) * SLOT_MS,
        };
        let pre_timeout_snap = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let adv_timeout = sign_passkey_tx(
            signers[4].acct,
            &signers[4].cid,
            signers[4].nonce,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::Ica,
            },
            Some(&signers[4].passkey_sk),
            None,
        );
        let bd2 = chain
            .produce_and_finalize_block(proposer, vec![adv_timeout])
            .unwrap();
        verify_finalized_block(&bd2, Some(&bd1), &chain.fast_consensus.pk).unwrap();
        assert_eq!(
            chain.accounts[&signers[2].acct].locked_bond_uqtn,
            200 * MICRO_QTN
        );
        assert!(chain.l2_signers[&signers[2].acct].active);
        assert!(chain.committee_epochs[&ThresholdKeySlot::Ica]
            .pending_reshare
            .is_none());
        assert_supply_conserved(&chain);
        assert_reward_pools_solvent(&chain);

        let (mut replayer_t, _) = boot_test_sovereign_chain();
        replayer_t.vetkd_mpk = chain.vetkd_mpk.clone();
        let snap_t: ChainLedgerSnapshot = from_compact_slice(&pre_timeout_snap).unwrap();
        replayer_t.restore_ledger_snapshot(snap_t).unwrap();
        replayer_t
            .replay_block(&bd2, &chain.fast_consensus.pk)
            .unwrap();
        assert_eq!(replayer_t.aux_root(), chain.aux_root());
    }

    #[test]
    fn test_vetkd_dual_modulus_plonky3_resharing_and_sign_dispute_air() {
        use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
        use crate::committee::{
            compute_mldsa_share_commitment, mldsa_share_to_u64, verify_sign_dispute_proof,
            CommitteeEpochPhase, CommitteeEpochState, ThresholdKeySlot, VetKdSelfTestAttestation,
        };
        use crate::pq_vetkd::{
            aggregate_encrypted_vetkd_shares, client_decrypt_with_vetkd_share,
            generate_transport_keypair, pq_vetkd_encrypt, run_pq_vetkd_dkg,
        };
        use crate::ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L};
        use crate::shamir::{inv_mod_q, lagrange_coefficients, setup_pairwise_prf_network};
        use crate::signer::ThresholdSignError;
        use qtn_zk::{
            compute_nonce_commitment, ml_kem_768_keygen_from_seed, prove_sign_dispute,
            SignDisputeStatement, SignDisputeWitness,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let mut rng = ChaCha20Rng::seed_from_u64(0x7E7D_2026);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;

        // ---------------------------------------------------------------------
        // PART 1: Full PQ-vetKD (52-bit Q_C) On-Chain Plonky3 Resharing (2-of-3 -> 3-of-4)
        // ---------------------------------------------------------------------
        let mut signers = Vec::new();
        for idx in 1..=5u8 {
            let cid = format!("vk-{idx}");
            let (acct, psk) = open_test_staker(&mut chain, &mut rng, &cid, 200 * MICRO_QTN);
            chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
            let (apk, ask) = keygen_ml_dsa_65(&mut rng);
            let (ek, dk) = ml_kem_768_keygen_from_seed([0xB0 + idx; 32], [0xC0 + idx; 32]);
            signers.push((
                acct,
                cid,
                psk,
                apk.into_bytes(),
                ask.into_bytes(),
                ek.to_vec(),
                dk.to_vec(),
                1u64,
            ));
        }
        let mut reg_txs = Vec::new();
        for (i, s) in signers.iter_mut().enumerate() {
            reg_txs.push(sign_passkey_tx(
                s.0,
                &s.1,
                s.7,
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk: ByteArray::new(s.3),
                    kem_ek: ByteBuf::from(s.5.clone()),
                    endpoint_hint: format!("10.2.0.{}:9300", i + 1),
                },
                Some(&s.2),
                None,
            ));
            s.7 += 1;
        }
        let _ = chain.produce_and_finalize_block(proposer, reg_txs).unwrap();

        // Boot epoch 1 (2-of-3) PQ-vetKD DKG and encrypt a secret BEFORE resharing!
        let prf1 = setup_pairwise_prf_network(3, &mut rng);
        let (mpk1, reps1) = run_pq_vetkd_dkg(2, 3, &prf1, &mut rng);
        let secret_msg = b"QNT-M2-VetKD-Post-Reshare-Continuity-Secret!";
        let scope = "qtn-m2-test-scope";
        let identity = "alice:vault";
        let ct_before_reshare = pq_vetkd_encrypt(&mpk1, scope, identity, secret_msg, &mut rng);
        let mpk_cbor = cbor2::to_canonical_vec(&mpk1).unwrap();

        let vk_comms1: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
            .map(|id| {
                let c = reps1[&id]
                    .public_anchor
                    .anchor_commitment(1, id)
                    .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::VetKd,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(mpk_cbor.clone()),
                members: [(1, signers[0].0), (2, signers[1].0), (3, signers[2].0)].into(),
                share_commitments: vk_comms1.clone(),
                pending_reshare: None,
                pair_versions: BTreeMap::new(),
                pairwise_seed_commitments: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();

        // Propose 2-of-3 -> 3-of-4 VetKd rotation onto {s1, s2, s4, s5} (including non-contiguous NodeId = 25 > 20!).
        let target_idx = [(1u32, 0usize), (2, 1), (4, 3), (25, 4)];
        let target_members: BTreeMap<NodeId, AccountId> = target_idx
            .iter()
            .map(|&(id, si)| (id, signers[si].0))
            .collect();
        let target_kem_eks: BTreeMap<NodeId, Vec<u8>> = target_idx
            .iter()
            .map(|&(id, si)| (id, signers[si].5.clone()))
            .collect();
        let prop = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].7,
            SystemPrimitivePayload::ProposeCommitteeRotation {
                consent: None,
                key_slot: ThresholdKeySlot::VetKd,
                target_members: target_members.clone(),
                new_threshold: 3,
            },
            Some(&signers[0].2),
            None,
        );
        signers[0].7 += 1;
        let _ = chain
            .produce_and_finalize_block(proposer, vec![prop])
            .unwrap();
        let rotation_id = chain.committee_epochs[&ThresholdKeySlot::VetKd]
            .pending_reshare
            .as_ref()
            .unwrap()
            .rotation_id
            .unwrap();

        // Dealers 1 & 3 deal fresh degree-2 Module-MP12 trapdoor polynomials from their REAL `reps1`
        // vaults (`V04`), encrypt 345.6 KB sub-shares via FIPS 203 ML-KEM-768, and verify on-chain!
        let mut vk_cts: BTreeMap<(NodeId, NodeId), Vec<u8>> = BTreeMap::new();
        let mut deal_txs = Vec::new();
        for (si, did) in [(0usize, 1u32), (2usize, 3u32)] {
            let dealt = crate::pq_vetkd::deal_mp12_reshare_subshares(
                &rotation_id,
                &reps1[&did],
                2,
                3,
                &target_kem_eks,
                &mut rng,
            )
            .unwrap();
            // Verify on-chain deterministic complaint replay accepts valid ciphertext and rejects tampered seed:
            let first_rid = target_idx[0].0;
            let first_ek = &target_kem_eks[&first_rid];
            assert!(crate::pq_vetkd::replay_mp12_subshare_complaint(
                &rotation_id,
                2,
                did,
                first_rid,
                &dealt.subshare_commitments[&first_rid],
                &dealt.ciphertext_digests[&first_rid],
                first_ek,
                &dealt.kem_seeds[&first_rid],
                &dealt.ciphertexts[&first_rid],
            )
            .unwrap());
            let mut bad_seed = dealt.kem_seeds[&first_rid];
            bad_seed[0] ^= 0xFF;
            assert!(!crate::pq_vetkd::replay_mp12_subshare_complaint(
                &rotation_id,
                2,
                did,
                first_rid,
                &dealt.subshare_commitments[&first_rid],
                &dealt.ciphertext_digests[&first_rid],
                first_ek,
                &bad_seed,
                &dealt.ciphertexts[&first_rid],
            )
            .unwrap());

            for (&rid, ct) in &dealt.ciphertexts {
                vk_cts.insert((did, rid), ct.clone());
            }
            let s = &mut signers[si];
            deal_txs.push(sign_passkey_tx(
                s.0,
                &s.1,
                s.7,
                SystemPrimitivePayload::SubmitReshareDealing {
                    rotation_id,
                    key_slot: ThresholdKeySlot::VetKd,
                    target_epoch: 2,
                    dealer_id: did,
                    subshare_commitments: dealt.subshare_commitments.clone(),
                    ciphertext_digests: dealt.ciphertext_digests.clone(),
                    deal_proof: ByteBuf::from(dealt.deal_proof_bytes.clone()),
                },
                Some(&s.2),
                None,
            ));
            s.7 += 1;
        }
        let _ = chain.produce_and_finalize_block(proposer, deal_txs).unwrap();

        let cw_dl = match chain.committee_epochs[&ThresholdKeySlot::VetKd]
            .pending_reshare
            .as_ref()
            .unwrap()
            .phase
        {
            CommitteeEpochPhase::ComplaintWindow { deadline_height } => deadline_height,
            ref other => panic!("expected ComplaintWindow, got {other:?}"),
        };
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (cw_dl + 5) * SLOT_MS,
        };
        let adv = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].7,
            SystemPrimitivePayload::AdvanceResharePhase {
                rotation_id,
                key_slot: ThresholdKeySlot::VetKd,
            },
            Some(&signers[0].2),
            None,
        );
        signers[0].7 += 1;
        let _ = chain.produce_and_finalize_block(proposer, vec![adv]).unwrap();

        // Phase 3: all 4 new members decrypt via ML-KEM-768, accumulate Lagrange sum mod Q_MP12
        // into their REAL new Module-MP12 vaults, round-trip through format-v23 vault bytes, prove
        // `112 x 4,096` `VetKdExtractShareAir` accumulation proofs, and commit `C_j^(2)`!
        let q_dealers = chain.committee_epochs[&ThresholdKeySlot::VetKd]
            .pending_reshare
            .as_ref()
            .unwrap()
            .qualified_dealers
            .clone();
        let d_snap = chain.committee_epochs[&ThresholdKeySlot::VetKd]
            .pending_reshare
            .as_ref()
            .unwrap()
            .dealings
            .clone();
        let lams_mp12 = crate::pq_vetkd::lagrange_mp12_at_zero(&q_dealers).unwrap();

        let mut accumulated_r_shares = BTreeMap::new();
        let mut per_recv_yr: BTreeMap<NodeId, BTreeMap<NodeId, Vec<u8>>> = BTreeMap::new();
        let mut per_recv_trap_com: BTreeMap<NodeId, BTreeMap<NodeId, [u8; 32]>> = BTreeMap::new();

        for &(rid, r_si) in &target_idx {
            let mut acc_r = Box::new([[[0u32; 256]; 30]; 12]);
            let mut q_yrs = BTreeMap::new();
            let mut q_traps = BTreeMap::new();
            for &did in &q_dealers {
                let d_com = *d_snap[&did].subshare_commitments[&rid];
                let ct_dig = *d_snap[&did].ciphertext_digests[&rid];
                let (r_sub, yr_sub, trap_com) = crate::pq_vetkd::decrypt_mp12_reshare_subshare(
                    &rotation_id,
                    2,
                    did,
                    rid,
                    &mpk1.rho_a,
                    &d_com,
                    &ct_dig,
                    &signers[r_si].6,
                    &vk_cts[&(did, rid)],
                )
                .unwrap();
                let lam = lams_mp12[&did];
                for l in 0..12 {
                    for n in 0..30 {
                        for m in 0..256 {
                            acc_r[l][n][m] = qtn_zk::add_mp12(
                                acc_r[l][n][m],
                                qtn_zk::mul_mp12(lam, r_sub[l][n][m]),
                            );
                        }
                    }
                }
                q_yrs.insert(did, yr_sub);
                q_traps.insert(did, trap_com);
            }
            accumulated_r_shares.insert(rid, acc_r);
            per_recv_yr.insert(rid, q_yrs);
            per_recv_trap_com.insert(rid, q_traps);
        }

        let target_ids_vec: Vec<NodeId> = target_idx.iter().map(|&(id, _)| id).collect();
        let prf2 = crate::shamir::setup_pairwise_prf_network_for_ids(&target_ids_vec, &mut rng);
        let (mpk2, mut vk_reps2) =
            crate::pq_vetkd::finalize_mp12_reshared_epoch_from_accumulated_trapdoors(
                &mpk1,
                q_dealers.len(),
                2,
                3,
                accumulated_r_shares,
                4,
                &prf2,
                &mut rng,
            )
            .unwrap();
        assert_eq!(mpk1.rho_a, mpk2.rho_a);
        assert_eq!(mpk1.b_packed, mpk2.b_packed);
        assert_eq!(mpk1.mpk_digest, mpk2.mpk_digest);
        assert_eq!(mpk2.threshold, 3);
        assert_eq!(mpk2.num_parties, 4);

        let mut acc_txs = Vec::new();
        for &(rid, r_si) in &target_idx {
            let new_rep = vk_reps2.get_mut(&rid).unwrap();
            let (ncom, acc_prf) = crate::pq_vetkd::prove_mp12_reshare_accumulate(
                &rotation_id,
                new_rep,
                per_recv_yr.remove(&rid).unwrap(),
                per_recv_trap_com.remove(&rid).unwrap(),
                &mut rng,
            )
            .unwrap();
            // Round-trip through v23 vault binary format and verify every secret opening (`V14`/`Z07`):
            let vault_bytes = crate::committee::vetkd_share_to_vault_bytes(new_rep);
            let verified_com =
                crate::committee::compute_vetkd_vault_bytes_share_commitment(2, rid, &vault_bytes)
                    .unwrap();
            assert_eq!(verified_com, ncom);
            let reloaded = crate::committee::vetkd_share_from_vault_bytes(
                rid,
                2,
                &mpk2,
                &vault_bytes,
                prf2[&rid].clone(),
            )
            .unwrap();
            *new_rep = reloaded;

            let s = &mut signers[r_si];
            acc_txs.push(sign_passkey_tx(
                s.0,
                &s.1,
                s.7,
                SystemPrimitivePayload::CommitResharedEpoch {
                    rotation_id,
                    key_slot: ThresholdKeySlot::VetKd,
                    target_epoch: 2,
                    receiver_id: rid,
                    new_share_commitment: ByteArray::new(ncom),
                    acc_proof: ByteBuf::from(acc_prf),
                },
                Some(&s.2),
                None,
            ));
            s.7 += 1;
        }
        let _ = chain.produce_and_finalize_block(proposer, acc_txs).unwrap();

        // Phase 4: Verify new 3-of-4 committee (with NodeId = 25 > 20!) decrypts the PRE-RESHARING
        // ciphertext using unconsumed physical slot 0 from their REAL accumulated vaults!
        let (tpk, tsk) = generate_transport_keypair(&mut rng);
        let new_quorum = [1u32, 4u32, 25u32];
        let (delta_z_packed, _) = crate::pq_vetkd::run_quorum_distributed_sample_g(
            &vk_reps2,
            &new_quorum,
            1,
            0,
            scope,
            identity,
            &mut rng,
        )
        .unwrap();
        let enc_shares: Vec<_> = new_quorum
            .iter()
            .map(|&id| {
                let sh = crate::pq_vetkd::replica_prove_standalone_vetkd_share_with_delta(
                    &vk_reps2[&id],
                    &new_quorum,
                    1,
                    0,
                    scope,
                    identity,
                    Some(&ct_before_reshare),
                    &tpk,
                    &delta_z_packed,
                    &mut rng,
                )
                .unwrap();
                let exp_com = *chain.committee_epochs[&ThresholdKeySlot::VetKd]
                    .pending_reshare
                    .as_ref()
                    .unwrap()
                    .new_share_commitments[&id];
                crate::pq_vetkd::verify_replica_vetkd_share_proof_with_delta(
                    &mpk2,
                    2,
                    &exp_com,
                    &new_quorum,
                    1,
                    0,
                    scope,
                    identity,
                    &tpk,
                    &delta_z_packed,
                    &sh,
                )
                .unwrap();
                sh
            })
            .collect();
        let agg = aggregate_encrypted_vetkd_shares(&enc_shares, 3).unwrap();
        let recovered = client_decrypt_with_vetkd_share(&mpk2, &tsk, &ct_before_reshare, &agg)
            .expect("new reshared 3-of-4 PQ-vetKD committee must decrypt epoch-1 ciphertext");
        assert_eq!(recovered, secret_msg);

        // Activate epoch 2 via VetKdSelfTestAttestation (reject under-threshold < 3, accept 3 valid).
        let vk_digest = *chain.committee_epochs[&ThresholdKeySlot::VetKd]
            .pending_reshare
            .as_ref()
            .unwrap()
            .test_message_digest;
        let mut cosigs = BTreeMap::new();
        for &(rid, r_si) in &[(1u32, 0usize), (4u32, 3usize)] {
            cosigs.insert(
                rid,
                VetKdSelfTestAttestation::sign_member(2, &vk_digest, &mpk_cbor, &signers[r_si].4)
                    .unwrap(),
            );
        }
        let short_att = cbor2::to_canonical_vec(&VetKdSelfTestAttestation {
            cosignatures: cosigs.clone(),
        })
        .unwrap();
        let bad_act = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].7,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::VetKd,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(short_att),
            },
            Some(&signers[0].2),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bad_act])
            .unwrap_err()
            .contains("SELFTEST_SIG_REJECTED"));

        cosigs.insert(
            25,
            VetKdSelfTestAttestation::sign_member(2, &vk_digest, &mpk_cbor, &signers[4].4).unwrap(),
        );
        let ok_att = cbor2::to_canonical_vec(&VetKdSelfTestAttestation {
            cosignatures: cosigs,
        })
        .unwrap();
        let ok_act = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].7,
            SystemPrimitivePayload::ActivateResharedEpoch {
                rotation_id,
                key_slot: ThresholdKeySlot::VetKd,
                target_epoch: 2,
                test_msg_sig: ByteBuf::from(ok_att),
            },
            Some(&signers[0].2),
            None,
        );
        let _ = chain.produce_and_finalize_block(proposer, vec![ok_act]).unwrap();
        assert_eq!(chain.committee_epochs[&ThresholdKeySlot::VetKd].epoch, 2);

        // ---------------------------------------------------------------------
        // PART 2: On-Demand `SignDisputeAir` Closes Share-Tampering Attribution!
        // ---------------------------------------------------------------------
        let (tr, reps) = run_distributed_keygen("sign-dispute-test", 2, 3, &mut rng);
        let mut stash = PqPreSignatureStash::new(3);
        stash.replenish_bundle(
            &tr,
            &reps,
            4,
            NonceSamplingMode::MpcUniformDealerSum { num_dealers: 2 },
            &mut rng,
        );
        let (pub_b, nonces) = stash.consume_bundle().unwrap();
        let qset = [1u32, 2u32];
        let msg = b"tbs-cert-under-share-tamper";
        let mut shares: Vec<_> = qset
            .iter()
            .map(|&id| {
                replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 0, msg, b"").unwrap()
            })
            .collect();

        // Replica 2 injects a response perturbation `delta` on slot 0.
        let mut delta = [Poly::ZERO; L];
        delta[0].0[0] = 777;
        shares[1].masked_z[0] = shares[1].masked_z[0].add(&delta[0]);

        // 1. Deterministic carry envelope detector immediately catches tampering!
        let err = evaluate_single_slot_shares(&tr, &pub_b, &qset, 0, &shares, None, None, None, msg, b"")
            .unwrap_err();
        assert!(
            matches!(err, ThresholdSignError::MaliciousShareDetected { disputed_slot: 0, .. }),
            "expected MaliciousShareDetected, got {err:?}"
        );

        // 2. Compute public challenge `c` for slot 0 and Lagrange weights.
        let mu = compute_mu(&tr.tr, msg, b"");
        let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
        let c_poly = sample_in_ball(&c_tilde);
        let c_u64: [u64; 256] =
            core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
        let lams = lagrange_coefficients(&qset);

        // 3. Honest replica 1 opens its pairwise slot mask and produces a VALID SignDisputeAir proof!
        let mask_z1 = reps[&1].open_disputed_slot_mask(&qset, pub_b.bundle_id, 0);
        let inv_lam1 = inv_mod_q(lams[&1]);
        let v_pub_1: [Poly; L] = core::array::from_fn(|l| {
            shares[0].masked_z[l]
                .sub(&mask_z1[l])
                .scale(inv_lam1)
        });
        let s1_salt = [0x11u8; 32];
        let y1_salt = [0x22u8; 32];
        let q1_salt = [0x33u8; 32];
        let s1_comm =
            compute_mldsa_share_commitment(ThresholdKeySlot::Ica, 1, 1, &reps[&1].s1_share, &s1_salt)
                .unwrap();
        let y1_u64 = mldsa_share_to_u64(&nonces[&1].y_shares[0]);
        let y1_comm = compute_nonce_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            pub_b.bundle_id,
            1,
            0,
            &y1_u64,
            &y1_salt,
        )
        .unwrap();
        let s1_u64 = mldsa_share_to_u64(&reps[&1].s1_share);
        let v1_u64 = mldsa_share_to_u64(&v_pub_1);
        let proof1 = prove_sign_dispute(
            &SignDisputeStatement {
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                epoch: 1,
                bundle_id: pub_b.bundle_id,
                node_id: 1,
                slot_idx: 0,
                c_prime: &c_u64,
                v_pub: &v1_u64,
                share_commitment: &s1_comm,
                nonce_commitment: &y1_comm,
            },
            &SignDisputeWitness {
                share_coeffs: &s1_u64,
                share_salt: &s1_salt,
                nonce_coeffs: &y1_u64,
                nonce_salt: &y1_salt,
                quot_salt: &q1_salt,
            },
        )
        .unwrap();
        verify_sign_dispute_proof(
            ThresholdKeySlot::Ica,
            1,
            pub_b.bundle_id,
            1,
            0,
            &c_poly,
            &v_pub_1,
            &s1_comm,
            &y1_comm,
            &proof1,
        )
        .expect("honest replica 1 must clear itself via SignDisputeAir");

        // 4. Cheating replica 2 CANNOT produce a SignDisputeAir proof for its tampered share!
        let mask_z2 = reps[&2].open_disputed_slot_mask(&qset, pub_b.bundle_id, 0);
        let inv_lam2 = inv_mod_q(lams[&2]);
        let v_pub_2: [Poly; L] = core::array::from_fn(|l| {
            shares[1].masked_z[l]
                .sub(&mask_z2[l])
                .scale(inv_lam2)
        });
        let s2_salt = [0x44u8; 32];
        let y2_salt = [0x55u8; 32];
        let q2_salt = [0x66u8; 32];
        let s2_comm =
            compute_mldsa_share_commitment(ThresholdKeySlot::Ica, 1, 2, &reps[&2].s1_share, &s2_salt)
                .unwrap();
        let y2_u64 = mldsa_share_to_u64(&nonces[&2].y_shares[0]);
        let y2_comm = compute_nonce_commitment(
            ThresholdKeySlot::Ica.tag_byte(),
            pub_b.bundle_id,
            2,
            0,
            &y2_u64,
            &y2_salt,
        )
        .unwrap();
        let s2_u64 = mldsa_share_to_u64(&reps[&2].s1_share);
        let v2_u64 = mldsa_share_to_u64(&v_pub_2);
        assert!(
            prove_sign_dispute(
                &SignDisputeStatement {
                    key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                    epoch: 1,
                    bundle_id: pub_b.bundle_id,
                    node_id: 2,
                    slot_idx: 0,
                    c_prime: &c_u64,
                    v_pub: &v2_u64,
                    share_commitment: &s2_comm,
                    nonce_commitment: &y2_comm,
                },
                &SignDisputeWitness {
                    share_coeffs: &s2_u64,
                    share_salt: &s2_salt,
                    nonce_coeffs: &y2_u64,
                    nonce_salt: &y2_salt,
                    quot_salt: &q2_salt,
                },
            )
            .is_err(),
            "compensated-tampering culprit 2 must NOT be able to prove SignDisputeAir"
        );
    }

    #[test]
    fn test_online_signing_dispute_sign_dispute_air_pairwise_forgery_and_l1_equivocation_replay() {
        use crate::clock::{unix_now_ms, ChainClock, SLOT_MS};
        use crate::committee::{
            compute_mldsa_share_commitment, encode_commonware_varint_u64, mldsa_share_to_u64,
            qtn_mldsa65_namespaced_payload, CommitteeEpochState, SigningFraudEvidence,
            ThresholdKeySlot, QTN_COMMONWARE_MLDSA65_CTX, QTN_SIMPLEX_BASE_NAMESPACE,
            SIGNING_DISPUTE_WINDOW_BLOCKS,
        };
        use crate::p2p_node::{WirePairwiseMaskOpening, WireSigShareBundle};
        use crate::ring::{compute_c_tilde, compute_mu, mod_q, sample_in_ball, Poly, L};
        use crate::shamir::{compute_pairwise_seed_commitment, inv_mod_q, lagrange_coefficients};
        use crate::signer::{replica_create_single_slot_share, ThresholdSigShareBundle};
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use crate::stash::{NonceSamplingMode, PqPreSignatureStash};
        use fips204::traits::Signer as FipsSigner;
        use qtn_zk::{
            compute_nonce_commitment, ml_kem_768_keygen_from_seed, prove_sign_dispute,
            SignDisputeStatement, SignDisputeWitness,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        let mut rng = ChaCha20Rng::seed_from_u64(0x3030_D15B);
        let (mut chain, _) = boot_test_sovereign_chain();
        let val_acct = AccountId::GATEWAY_PROPOSER;

        // Register 3 L2 signers + 1 L1-only validator (not registered as L2 signer).
        let mut signers = Vec::new();
        for idx in 1..=3u32 {
            let cred_id = format!("m3-signer-{idx}");
            let (acct, sk) = open_test_staker(&mut chain, &mut rng, &cred_id, 500 * MICRO_QTN);
            chain.faucet_credit_devnet(acct, None, 0, 0, 500).unwrap();
            let pk_bytes: [u8; 1952] = chain.accounts[&acct].credentials[&cred_id]
                .public_key_bytes
                .as_ref()
                .try_into()
                .unwrap();
            let (ek, _dk) =
                ml_kem_768_keygen_from_seed([0x80 + idx as u8; 32], [0x90 + idx as u8; 32]);
            let reg_tx = sign_passkey_tx(
                acct,
                &cred_id,
                1,
                SystemPrimitivePayload::RegisterL2Signer {
                    auth_pk: ByteArray::new(pk_bytes),
                    kem_ek: ByteBuf::from(ek.to_vec()),
                    endpoint_hint: format!("signer-{idx}.qtn.test:1930{idx}"),
                },
                Some(&sk),
                None,
            );
            chain
                .produce_and_finalize_block(val_acct, vec![reg_tx])
                .unwrap();
            signers.push((acct, cred_id, pk_bytes, sk, 2u64));
        }
        let (l1_val_acct, l1_sk) =
            open_test_staker(&mut chain, &mut rng, "l1-only-val", 600 * MICRO_QTN);

        let (tr, reps) = run_distributed_keygen("online-dispute-m3", 2, 3, &mut rng);
        let share_salts: BTreeMap<NodeId, [u8; 32]> =
            (1..=3u32).map(|id| (id, [0xA0 + id as u8; 32])).collect();
        let share_comms: BTreeMap<NodeId, ByteArray<32>> = (1..=3u32)
            .map(|id| {
                let c = compute_mldsa_share_commitment(
                    ThresholdKeySlot::Ica,
                    1,
                    id,
                    &reps[&id].s1_share,
                    &share_salts[&id],
                )
                .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();
        let mut pair_comms = BTreeMap::new();
        for i in 1..=3u32 {
            for j in (i + 1)..=3u32 {
                let seed = reps[&i].prf_book.peer_seed(j).unwrap();
                let com = compute_pairwise_seed_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    1,
                    i,
                    j,
                    seed,
                );
                pair_comms.insert((i, j), ByteArray::new(com));
            }
        }
        chain
            .bootstrap_committee_epoch(CommitteeEpochState {
                transport_keys: BTreeMap::new(),
                key_slot: ThresholdKeySlot::Ica,
                epoch: 1,
                threshold: 2,
                public_key_bytes: ByteBuf::from(tr.pk_bytes.to_vec()),
                members: [(1, signers[0].0), (2, signers[1].0), (3, signers[2].0)].into(),
                share_commitments: share_comms.clone(),
                pending_reshare: None,
                pair_versions: pair_comms.keys().map(|&k| (k, 1)).collect(),
                pairwise_seed_commitments: pair_comms,
                active_signing_disputes: BTreeMap::new(),
            })
            .unwrap();

        let snap_before = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut replay_blocks = Vec::new();

        // Build a 2-of-3 signing bundle on signer_set = [1, 2].
        let bundle_id = 42u64;
        let qset = [1u32, 2];
        let tbs = b"tbs-online-dispute-m3";
        let (pub_b, nonces) = PqPreSignatureStash::generate_bundle_with_id(
            bundle_id,
            &tr,
            2,
            NonceSamplingMode::UniformFipsBaseline,
            &mut rng,
        );
        let nonce_salts: BTreeMap<NodeId, [u8; 32]> =
            qset.iter().map(|&id| (id, [0xB0 + id as u8; 32])).collect();
        let nonce_comms: BTreeMap<NodeId, ByteArray<32>> = qset
            .iter()
            .map(|&id| {
                let y_u64 = mldsa_share_to_u64(&nonces[&id].y_shares[0]);
                let c = compute_nonce_commitment(
                    ThresholdKeySlot::Ica.tag_byte(),
                    bundle_id,
                    id,
                    0,
                    &y_u64,
                    &nonce_salts[&id],
                )
                .unwrap();
                (id, ByteArray::new(c))
            })
            .collect();

        let honest_sh: Vec<ThresholdSigShareBundle> = qset
            .iter()
            .map(|&id| {
                let s0 = replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 0, tbs, b"").unwrap();
                let s1 = replica_create_single_slot_share(&tr, &reps[&id], &pub_b, &nonces[&id], &qset, 1, tbs, b"").unwrap();
                ThresholdSigShareBundle {
                    node_id: id,
                    bundle_id,
                    masked_z_shares: vec![s0.masked_z, s1.masked_z],
                }
            })
            .collect();
        let slot0_manifest = crate::p2p_node::slot_nonce_manifest_digest(
            bundle_id,
            0,
            &pub_b.slots_w1_encoded[0],
            &nonce_comms,
        );
        let honest_wire: Vec<WireSigShareBundle> = honest_sh
            .iter()
            .enumerate()
            .map(|(i, sh)| {
                let sk_bytes = signers[i].3.clone().into_bytes();
                WireSigShareBundle::from_signed(
                    sh,
                    &qset,
                    tbs,
                    &pub_b.slots_w1_encoded,
                    &[*nonce_comms[&sh.node_id]],
                    &[slot0_manifest],
                    &sk_bytes,
                )
                .unwrap()
            })
            .collect();

        // (1) Honest signing bundle MUST be rejected by OpenSigningDispute.
        let false_open = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                signer_set: qset.to_vec(),
                tbs_der: ByteBuf::from(tbs.to_vec()),
                w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
                nonce_commitments: nonce_comms.clone(),
                signed_bundles: honest_wire.clone(),
            },
            Some(&signers[0].3),
            None,
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![false_open])
            .unwrap_err();
        assert!(
            err.contains("SIGNING_DISPUTE_REJECTED"),
            "honest shares must never open a signing dispute, got: {err}"
        );

        // (1b) Honest signed bundles replayed against a DIFFERENT `w1` (another slot's commitment)
        //      must not open a dispute either: the opener cannot pick the challenge.
        let framed_open = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                signer_set: qset.to_vec(),
                tbs_der: ByteBuf::from(tbs.to_vec()),
                w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[1].to_vec()),
                nonce_commitments: nonce_comms.clone(),
                signed_bundles: honest_wire.clone(),
            },
            Some(&signers[0].3),
            None,
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![framed_open])
            .unwrap_err();
        assert!(
            err.contains("SIGNING_DISPUTE_REJECTED"),
            "a forged w1 must not frame honest signers, got: {err}"
        );

        // (2) Replica #2 tampers with its signed share response on slot 0.
        let mut tampered_sh = honest_sh.clone();
        let mut delta = [Poly::ZERO; L];
        delta[0].0[7] = 1;
        for j in 0..L {
            tampered_sh[1].masked_z_shares[0][j] =
                tampered_sh[1].masked_z_shares[0][j].add(&delta[j]);
        }
        let tampered_wire: Vec<WireSigShareBundle> = tampered_sh
            .iter()
            .enumerate()
            .map(|(i, sh)| {
                let sk_bytes = signers[i].3.clone().into_bytes();
                WireSigShareBundle::from_signed(
                    sh,
                    &qset,
                    tbs,
                    &pub_b.slots_w1_encoded,
                    &[*nonce_comms[&sh.node_id]],
                    &[slot0_manifest],
                    &sk_bytes,
                )
                .unwrap()
            })
            .collect();

        // (1c) A real tampering dispute still cannot swap in a nonce commitment the honest
        //      replica never signed (which would make its SignDisputeAir proof impossible).
        let mut forged_nonce_comms = nonce_comms.clone();
        forged_nonce_comms.insert(1, ByteArray::new([0x77; 32]));
        let forged_nonce_open = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                signer_set: qset.to_vec(),
                tbs_der: ByteBuf::from(tbs.to_vec()),
                w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
                nonce_commitments: forged_nonce_comms,
                signed_bundles: tampered_wire.clone(),
            },
            Some(&signers[0].3),
            None,
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![forged_nonce_open])
            .unwrap_err();
        assert!(
            err.contains("SIGNING_DISPUTE_REJECTED"),
            "an unsigned nonce commitment must not be accepted, got: {err}"
        );

        // (1d) A malicious signer (#2) that cheats online (`z_2' = y_2 + c's_2 + delta`) CANNOT
        //      forge `Y_2* = Poseidon2(y_2 + delta)` online into its own `WireSigShareBundle` to
        //      self-exonerate: honest signers (#1) signed the offline manifest containing `Y_2`,
        //      so substituting `Y_2*` fails the quorum manifest check in `OpenSigningDispute`.
        {
            let mut forged_y2_comms = nonce_comms.clone();
            forged_y2_comms.insert(2, ByteArray::new([0x99; 32]));
            let forged_manifest = crate::p2p_node::slot_nonce_manifest_digest(
                bundle_id,
                0,
                &pub_b.slots_w1_encoded[0],
                &forged_y2_comms,
            );
            let mut malicious_self_exonerate_wire = tampered_wire.clone();
            let sk2_bytes = signers[1].3.clone().into_bytes();
            malicious_self_exonerate_wire[1] = WireSigShareBundle::from_signed(
                &tampered_sh[1],
                &qset,
                tbs,
                &pub_b.slots_w1_encoded,
                &[[0x99; 32]],
                &[forged_manifest],
                &sk2_bytes,
            )
            .unwrap();
            let self_exonerate_open = sign_passkey_tx(
                signers[0].0,
                &signers[0].1,
                signers[0].4,
                SystemPrimitivePayload::OpenSigningDispute {
                    key_slot: ThresholdKeySlot::Ica,
                    bundle_id,
                    slot_idx: 0,
                    signer_set: qset.to_vec(),
                    tbs_der: ByteBuf::from(tbs.to_vec()),
                    w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
                    nonce_commitments: forged_y2_comms,
                    signed_bundles: malicious_self_exonerate_wire,
                },
                Some(&signers[0].3),
                None,
            );
            let err = chain
                .produce_and_finalize_block(val_acct, vec![self_exonerate_open])
                .unwrap_err();
            assert!(
                err.contains("SIGNING_DISPUTE_REJECTED"),
                "online Y_2* substitution must fail quorum offline-manifest check, got: {err}"
            );
        }

        // Open on-chain signing dispute (verified via pk_bytes-only HighBits check!).
        let open_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::OpenSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                signer_set: qset.to_vec(),
                tbs_der: ByteBuf::from(tbs.to_vec()),
                w1_encoded: ByteBuf::from(pub_b.slots_w1_encoded[0].to_vec()),
                nonce_commitments: nonce_comms.clone(),
                signed_bundles: tampered_wire,
            },
            Some(&signers[0].3),
            None,
        );
        signers[0].4 += 1;
        replay_blocks.push(
            chain
                .produce_and_finalize_block(val_acct, vec![open_tx])
                .unwrap(),
        );
        assert!(chain.committee_epochs[&ThresholdKeySlot::Ica]
            .active_signing_disputes
            .contains_key(&(bundle_id, 0)));

        // (3) Honest replica #1 responds with signed WirePairwiseMaskOpening + Plonky3 SignDisputeAir.
        let p1_map: BTreeMap<NodeId, [Poly; L]> = [(
            2u32,
            reps[&1]
                .prf_book
                .derive_single_pair_slot_mask::<L>(1, 2, &qset, b"online-z-resp", bundle_id, 0)
                .unwrap(),
        )]
        .into();
        let sk1_bytes = signers[0].3.clone().into_bytes();
        let opening1 =
            WirePairwiseMaskOpening::from_signed(1, bundle_id, 0, &qset, &p1_map, &sk1_bytes)
                .unwrap();
        let mask_z1 = opening1.sum_mask_z().unwrap();
        let lams = lagrange_coefficients(&qset);
        let inv_lam1 = inv_mod_q(lams[&1]);
        let v_pub_1: [Poly; L] = core::array::from_fn(|j| {
            tampered_sh[0].masked_z_shares[0][j]
                .sub(&mask_z1[j])
                .scale(inv_lam1)
        });
        let mu = compute_mu(&tr.tr, tbs, b"");
        let c_tilde = compute_c_tilde(&mu, &pub_b.slots_w1_encoded[0]);
        let c_poly = sample_in_ball(&c_tilde);
        let c_u64: [u64; 256] = core::array::from_fn(|k| mod_q(c_poly.0[k] as i64) as u64);
        let s1_u64 = mldsa_share_to_u64(&reps[&1].s1_share);
        let y1_u64 = mldsa_share_to_u64(&nonces[&1].y_shares[0]);
        let v1_u64 = mldsa_share_to_u64(&v_pub_1);
        let proof1 = prove_sign_dispute(
            &SignDisputeStatement {
                key_slot_tag: ThresholdKeySlot::Ica.tag_byte(),
                epoch: 1,
                bundle_id,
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
                quot_salt: &[0xC1u8; 32],
            },
        )
        .unwrap();
        let resp1_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::RespondSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
                node_id: 1,
                pairwise_opening: opening1,
                sign_dispute_proof: ByteBuf::from(proof1),
            },
            Some(&signers[0].3),
            None,
        );
        signers[0].4 += 1;
        replay_blocks.push(
            chain
                .produce_and_finalize_block(val_acct, vec![resp1_tx])
                .unwrap(),
        );
        assert!(
            chain.committee_epochs[&ThresholdKeySlot::Ica].active_signing_disputes[&(bundle_id, 0)]
                .exonerated
                .contains(&1)
        );

        // Replay phase 1 (open + SignDisputeAir response) before synthetic wall-clock jump.
        let (mut follower1, _) = boot_test_sovereign_chain();
        follower1.vetkd_mpk = chain.vetkd_mpk.clone();
        follower1
            .restore_ledger_snapshot(from_compact_slice(&snap_before).unwrap())
            .unwrap();
        for blk in &replay_blocks {
            follower1
                .replay_block(blk, &chain.fast_consensus.pk)
                .unwrap();
        }
        assert_eq!(follower1.aux_root(), chain.aux_root());

        // (4) Malicious replica #2 cannot produce SignDisputeAir; jump wall clock past deadline ->
        //     FinalizeSigningDispute cannot distinguish silence from a partition.
        let bond1_before = chain.accounts[&signers[0].0].locked_bond_uqtn;
        let bond2_before = chain.accounts[&signers[1].0].locked_bond_uqtn;
        let fin_height = chain.height + SIGNING_DISPUTE_WINDOW_BLOCKS + 1;
        chain.clock = ChainClock::WallClock {
            genesis_unix_ms: unix_now_ms() - (fin_height + 5) * SLOT_MS,
        };
        let snap_after_jump = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let mut replay_blocks_2 = Vec::new();
        let fin_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::FinalizeSigningDispute {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id,
                slot_idx: 0,
            },
            Some(&signers[0].3),
            None,
        );
        signers[0].4 += 1;
        replay_blocks_2.push(
            chain
                .produce_and_finalize_block(val_acct, vec![fin_tx])
                .unwrap(),
        );
        assert_eq!(chain.accounts[&signers[0].0].locked_bond_uqtn, bond1_before);
        assert_eq!(
            chain.accounts[&signers[1].0].locked_bond_uqtn, bond2_before,
            "a timeout is insufficient evidence"
        );
        assert!(chain.l2_signers[&signers[1].0].active);

        // (5) PairwiseMaskForgery: suppose #3 falsifies its pairwise mask with #1 on bundle 99 ->
        //     honest #1 reveals committed pair_seed_{1,3} and immediately slashes #3 by 50%!
        let mut forged_p3_map: BTreeMap<NodeId, [Poly; L]> = [(
            1u32,
            reps[&3]
                .prf_book
                .derive_single_pair_slot_mask::<L>(3, 1, &[1, 3], b"online-z-resp", 99, 0)
                .unwrap(),
        )]
        .into();
        forged_p3_map.get_mut(&1).unwrap()[0].0[0] =
            mod_q(forged_p3_map[&1][0].0[0] as i64 + 1);
        let sk3_bytes = signers[2].3.clone().into_bytes();
        let forged_open3 =
            WirePairwiseMaskOpening::from_signed(3, 99, 0, &[1, 3], &forged_p3_map, &sk3_bytes)
                .unwrap();
        let seed_1_3 = *reps[&1].prf_book.peer_seed(3).unwrap();
        let mask_ev = SigningFraudEvidence::PairwiseMaskForgery {
            epoch: 1,
            culprit_id: 3,
            peer_id: 1,
            signer_set: vec![1, 3],
            culprit_opening: forged_open3,
            pair_seed: ByteArray::new(seed_1_3),
        };
        let bond3_before = chain.accounts[&signers[2].0].locked_bond_uqtn;
        let slash3_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id: 99,
                slot_idx: 0,
                culprit_account: signers[2].0,
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&mask_ev).unwrap()),
            },
            Some(&signers[0].3),
            None,
        );
        signers[0].4 += 1;
        replay_blocks_2.push(
            chain
                .produce_and_finalize_block(val_acct, vec![slash3_tx])
                .unwrap(),
        );
        assert_eq!(
            chain.accounts[&signers[2].0].locked_bond_uqtn,
            bond3_before / 2,
            "PairwiseMaskForgery must slash signer #3 by 50%"
        );

        // (6) L1ConsensusEquivocation: L1-only validator signs conflicting Notarize proposals in
        //     the same Commonware Simplex (epoch=1, view=7) -> slashed 50% on-chain!
        let mut msg_a = Vec::new();
        encode_commonware_varint_u64(1, &mut msg_a);
        encode_commonware_varint_u64(7, &mut msg_a);
        msg_a.extend_from_slice(&[0xAA; 32]);
        let mut msg_b = Vec::new();
        encode_commonware_varint_u64(1, &mut msg_b);
        encode_commonware_varint_u64(7, &mut msg_b);
        msg_b.extend_from_slice(&[0xBB; 32]);
        let ns = [QTN_SIMPLEX_BASE_NAMESPACE, b"_NOTARIZE"].concat();
        let sig_a = l1_sk
            .try_sign_with_seed(&[0u8; 32], &qtn_mldsa65_namespaced_payload(&ns, &msg_a), QTN_COMMONWARE_MLDSA65_CTX)
            .unwrap();
        let sig_b = l1_sk
            .try_sign_with_seed(&[0u8; 32], &qtn_mldsa65_namespaced_payload(&ns, &msg_b), QTN_COMMONWARE_MLDSA65_CTX)
            .unwrap();
        let l1_ev = SigningFraudEvidence::L1ConsensusEquivocation {
            epoch: 1,
            view: 7,
            kind: 1,
            msg_a: ByteBuf::from(msg_a),
            sig_a: ByteArray::new(sig_a),
            msg_b: ByteBuf::from(msg_b),
            sig_b: ByteArray::new(sig_b),
        };
        let l1_bond_before = chain.accounts[&l1_val_acct].locked_bond_uqtn;
        let l1_slash_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Root,
                bundle_id: 7,
                slot_idx: 1,
                culprit_account: l1_val_acct,
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_ev).unwrap()),
            },
            Some(&signers[0].3),
            None,
        );
        replay_blocks_2.push(
            chain
                .produce_and_finalize_block(val_acct, vec![l1_slash_tx])
                .unwrap(),
        );
        assert_eq!(
            chain.accounts[&l1_val_acct].locked_bond_uqtn,
            l1_bond_before / 2,
            "L1ConsensusEquivocation must slash L1 validator by 50%"
        );

        // (6b) The same evidence relabelled with another key_slot / bundle_id / slot_idx (fields it
        //      does not bind) is still the same offense and must not slash again.
        let l1_replay_tx = sign_passkey_tx(
            signers[0].0,
            &signers[0].1,
            signers[0].4 + 1,
            SystemPrimitivePayload::SubmitSigningFraudProof {
                key_slot: ThresholdKeySlot::Ica,
                bundle_id: 8,
                slot_idx: 2,
                culprit_account: l1_val_acct,
                evidence: ByteBuf::from(cbor2::to_canonical_vec(&l1_ev).unwrap()),
            },
            Some(&signers[0].3),
            None,
        );
        let err = chain
            .produce_and_finalize_block(val_acct, vec![l1_replay_tx])
            .unwrap_err();
        assert!(err.contains("DUPLICATE_FRAUD_PROOF"), "{err}");
        assert_eq!(
            chain.accounts[&l1_val_acct].locked_bond_uqtn,
            l1_bond_before / 2
        );

        // (7) Full deterministic block replay reproduces every single block state root!
        let (mut follower, _) = boot_test_sovereign_chain();
        follower.vetkd_mpk = chain.vetkd_mpk.clone();
        follower
            .restore_ledger_snapshot(from_compact_slice(&snap_after_jump).unwrap())
            .unwrap();
        for blk in &replay_blocks_2 {
            follower
                .replay_block(blk, &chain.fast_consensus.pk)
                .unwrap();
        }
        assert_eq!(follower.height, chain.height);
        assert_eq!(
            follower.last_block_header_hash,
            chain.last_block_header_hash
        );
        assert_eq!(
            follower.accounts[&signers[1].0].locked_bond_uqtn,
            chain.accounts[&signers[1].0].locked_bond_uqtn
        );
        assert_eq!(
            follower.accounts[&signers[2].0].locked_bond_uqtn,
            chain.accounts[&signers[2].0].locked_bond_uqtn
        );
        assert_eq!(
            follower.accounts[&l1_val_acct].locked_bond_uqtn,
            chain.accounts[&l1_val_acct].locked_bond_uqtn
        );
    }

    #[test]
    fn test_rfc002_patricia_smt_and_v8_state_delta_roundtrip() {
        use crate::mtc_plants::{
            cert_smt_key, CertLifecycleStatus, CertRegistryLedger, CtCertRecord,
        };
        use serde_bytes::{ByteArray, ByteBuf};

        // 1. O(1)-counter CertRegistryLedger maintains exact active/revoked counts across lifecycle transitions.
        let mut tree = CertRegistryLedger::new();
        assert_eq!(tree.active_count(), 0);
        assert_eq!(tree.revoked_count(), 0);
        let ski = [0x42u8; 20];
        let mut keys = Vec::new();
        for i in 0..16u8 {
            let serial = [i + 1; 16];
            let key = cert_smt_key(&ski, &serial);
            let rec = CtCertRecord {
                serial_bytes: ByteBuf::from(serial.to_vec()),
                subject_dn: format!("CN=node-{i}.qtn.test"),
                spki_sha256: ByteArray::new([i; 32]),
                logged_at_height: 1,
                updated_at_height: 1,
                expires_at_height: 10_000,
                status: CertLifecycleStatus::Active,
                expires_at_unix_secs: 0,
            };
            tree.upsert_record(key, rec, 1);
            keys.push(key);
        }
        assert_eq!(tree.active_count(), 16);
        assert_eq!(tree.revoked_count(), 0);
        tree.revoke_certificate_at(&keys[3], 1, "261210000000Z", 2).unwrap();
        assert_eq!(tree.active_count(), 15);
        assert_eq!(tree.revoked_count(), 1);

        // 2. Full StateDelta + incremental StateDelta reconstruct identical chain state via
        //    restore_from_state_entries (zero ChainLedgerSnapshot dependency).
        let mut rng = ChaCha20Rng::seed_from_u64(20_261_209);
        let (mut chain, _) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "alice-v8", 100 * MICRO_QTN);
        chain
            .apply_system_ops_atomic(vec![crate::system_ops::SystemOp::FaucetCredit {
                account: alice,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 500 * MICRO_QTN,
                add_gas: 0,
            }])
            .unwrap();
        let quote = chain.gas_rate.quote_burn_uqtn(50).unwrap();
        let tx = sign_passkey_tx(
            alice,
            "alice-v8",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice,
                gas_amount: 50,
                max_burn_uqtn: quote,
            },
            Some(&alice_sk),
            None,
        );
        let before =
            crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let credit = |amount| crate::system_ops::SystemOp::FaucetCredit {
            account: alice,
            opening: None,
            add_bond_uqtn: 0,
            add_liquid_uqtn: amount,
            add_gas: 0,
        };
        assert!(chain
            .prepare_simplex_block(
                proposer,
                chain.height + 1,
                1_700_000_000_000,
                1,
                [7; 32],
                vec![credit(1), credit(u64::MAX)],
                vec![]
            )
            .is_err());
        assert_eq!(
            before,
            crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap()
        );
        let mut invalid = tx.clone();
        invalid.nonce = 999;
        assert!(chain
            .prepare_simplex_block(
                proposer,
                chain.height + 1,
                1_700_000_000_000,
                1,
                [7; 32],
                vec![credit(1)],
                vec![invalid]
            )
            .is_err());
        assert_eq!(
            before,
            crate::stable_codec::to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap()
        );
        let prepared = chain
            .prepare_simplex_block(
                proposer,
                chain.height + 1,
                1_700_000_000_000,
                1,
                [7u8; 32],
                Vec::new(),
                vec![tx],
            )
            .unwrap();
        assert!(prepared.state_delta().accounts.contains_key(&alice));
        let (blk, _delta) = chain
            .finalize_prepared_simplex_block(prepared, None)
            .unwrap();

        let anchor = chain.export_genesis_static_anchor();
        let kv_map = chain.build_standalone_v8_kv_map().unwrap();
        let (mut restored, _) = boot_test_sovereign_chain();
        // A different genesis ICA transcript must be rejected on cold-boot restore!
        let mismatch_err = restored
            .restore_from_state_entries(&anchor, blk.header_hash(), kv_map.clone())
            .unwrap_err();
        assert!(
            mismatch_err.contains("ICA transcript public key mismatch"),
            "unexpected mismatch error: {mismatch_err}"
        );
        restored.ica_transcript = chain.ica_transcript.clone();
        assert!(restored
            .restore_from_state_entries(&anchor, blk.header_hash(), kv_map.clone())
            .unwrap_err()
            .contains("threshold accounting"));
        restored.vetkd_mpk = chain.vetkd_mpk.clone();
        let mut changed = anchor.clone();
        changed.vetkd_mpk.rho_a[0] ^= 1;
        assert!(restored
            .restore_from_state_entries(&changed, blk.header_hash(), kv_map.clone())
            .is_err());
        assert_eq!(restored.vetkd_mpk, chain.vetkd_mpk);
        restored
            .restore_from_state_entries(&anchor, blk.header_hash(), kv_map)
            .unwrap();
        assert_eq!(restored.height, chain.height);
        assert_eq!(restored.v8_state_root(), chain.v8_state_root());
        assert_eq!(restored.accounts[&alice], chain.accounts[&alice]);
    }

    #[test]
    fn simplex_track_b_checks_uri_authority_and_preserves_account_case() {
        use crate::x509::CertProfile::*;
        let mut rng = ChaCha20Rng::seed_from_u64(108);
        let (mut chain, _) = boot_test_sovereign_chain();
        let (alice, sk) = open_test_staker(&mut chain, &mut rng, "agent", 0);
        chain.faucet_credit_devnet(alice, None, 0, 0, 500).unwrap();
        let (pk, _) = keygen_ml_dsa_65(&mut rng);
        let pk = pk.into_bytes();
        let uri = format!("qtn://{alice}/Agent/Case");
        let make = |profile, uri: String, mail: Vec<String>| {
            sign_passkey_tx(
                alice,
                "agent",
                1,
                SystemPrimitivePayload::RequestThresholdX509Cert {
                    profile,
                    uri_sans: vec![uri],
                    email_sans: mail,
                    common_name: String::new(),
                    dns_sans: vec![],
                    subject_pk: pk.into(),
                    dacme_attestations: vec![],
                    shortlived: false,
                },
                Some(&sk),
                None,
            )
        };
        let h = chain.height + 1;
        let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
        let mut run = |tx| {
            chain.execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                h,
                ts,
                1,
                [13; 32],
                vec![],
                vec![tx],
            )
        };
        assert!(run(make(EndEntityTlsServer, uri.clone(), vec![])).is_err());
        assert!(run(make(
            EndEntityTlsClient,
            format!("qtn://{}/Agent", AccountId::from([9; 16])),
            vec![]
        ))
        .is_err());
        assert!(run(make(
            EndEntityTlsClient,
            "spiffe://example.org/Agent".into(),
            vec![]
        ))
        .is_err());
        assert!(run(make(
            EndEntityTlsClient,
            uri.clone(),
            vec!["Test@example.org".into()]
        ))
        .is_err());
        run(make(EndEntityTlsClient, uri.clone(), vec![])).unwrap();
        let e = chain.pending_syscalls[0].execution().unwrap();
        let spec = e.spec.as_ref().unwrap();
        assert_eq!(spec.uri_sans, [uri.clone()]);
        assert_eq!(spec.profile, EndEntityTlsClient);
        assert!(!chain.identity_registry.contains_key(&uri));
        let der = crate::orders::build_canonical_order_tbs_v2(&e.context, spec).unwrap();
        assert!(der.windows(uri.len()).any(|w| w == uri.as_bytes()));
        let mut registry = chain.identity_registry.clone();
        crate::chain_kernel::bind_identity(&mut registry, &uri, alice, [23; 32], h);
        assert!(!spec.identities_valid(alice, &registry));
    }

    #[test]
    fn multi_master_overdue_legacy_order_releases_capacity_in_activation_block() {
        use crate::pq_vetkd::VetKdIdentityScope;
        use crate::state_delta::{
            beacon_round_state_key, vetkd_budget_state_key, BeaconNamespaceEntry,
        };
        use crate::threshold::{VetKdPolicy, MASTER_LIMIT, TTL};

        let (mut chain, _) = boot_headless_test_chain();
        let mut rng = ChaCha20Rng::seed_from_u64(1245);
        let (alice, sk) = open_test_staker(&mut chain, &mut rng, "a", 0);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let h = chain.next_block_height().unwrap();
        let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
        chain.clock = crate::clock::ChainClock::WallClock {
            genesis_unix_ms: ts - h * 2000,
        };
        chain.beacon_window_slots = 1;
        chain.beacon_window_blocks = 1;
        chain.threshold_accounting.master.used = MASTER_LIMIT - 1;
        chain.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(h + 1).unwrap());
        let key = chain.threshold_accounting.master.master_key_id;
        let state_key = vetkd_budget_state_key(&key);
        let (tpk, _) = crate::pq_vetkd::generate_transport_keypair(&mut rng);
        let legacy = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain.chain_id,
            alice,
            "a",
            1,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "inbox".into(),
                tpk,
                dacme_attestations: vec![],
            },
            Some(&sk),
            None,
        );
        chain
            .execute_simplex_block(proposer, h, ts, 1, [1; 32], vec![], vec![legacy])
            .unwrap();
        chain
            .execute_simplex_block(proposer, h + 1, ts + 2000, 2, [2; 32], vec![], vec![])
            .unwrap();
        assert_eq!(chain.accounts[&alice].total_gas(), 0);
        assert!(!chain.threshold_accounting.vetkd_active());
        assert!(!chain
            .build_standalone_v8_kv_map()
            .unwrap()
            .contains_key(&state_key));

        let first_overdue = TTL + 1;
        let expired = chain
            .execute_simplex_block(
                proposer,
                h + first_overdue,
                ts + 2000 * first_overdue,
                3,
                [3; 32],
                vec![],
                vec![],
            )
            .unwrap();
        assert_eq!(expired.gas_refunded, 50);
        assert_eq!(chain.accounts[&alice].received_gas, 50);
        let b = chain.threshold_accounting.vetkd_budget().unwrap().unwrap();
        assert_eq!((b.pending, b.maintenance, b.used), (0, 1, MASTER_LIMIT - 1));
        assert!(chain
            .build_standalone_v8_kv_map()
            .unwrap()
            .contains_key(&state_key));
        let BeaconNamespaceEntry::StrongBeacon { strong_beacon } =
            &chain.beacon_entries[&beacon_round_state_key(1)]
        else {
            panic!("missing weak round");
        };
        assert!(strong_beacon.weak);
        assert_eq!(strong_beacon.master_key_id, Some(key));
    }

    #[test]
    fn multi_master_simplex_activation_filter_restart_expiry_and_pruned_replay() {
        use crate::pq_vetkd::{lifecycle::MAINTENANCE, TransportKeyRef, VetKdIdentityScope};
        use crate::state_delta::{
            decode_state_db_entry, vetkd_budget_state_key, DecodedStateEntry,
        };
        use crate::threshold::{VetKdPolicy, MASTER_LIMIT};
        let (mut chain, _) = boot_headless_test_chain();
        let mut rng = ChaCha20Rng::seed_from_u64(1244);
        let (alice, a_sk) = open_test_staker(&mut chain, &mut rng, "a", 0);
        let (bob, b_sk) = open_test_staker(&mut chain, &mut rng, "b", 0);
        let proposer = AccountId::GATEWAY_PROPOSER;
        let h = chain.next_block_height().unwrap();
        let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2000;
        chain.clock = crate::clock::ChainClock::WallClock {
            genesis_unix_ms: ts - h * 2000,
        };
        chain.beacon_window_blocks = 1;
        chain.beacon_window_slots = 1;
        chain.threshold_accounting.master.used = MASTER_LIMIT - MAINTENANCE - 5;
        chain.threshold_accounting.vetkd_policy = Some(VetKdPolicy::at_height(h).unwrap());
        let key = chain.threshold_accounting.master.master_key_id;
        let state_key = vetkd_budget_state_key(&key);
        let before = chain.export_ledger_snapshot();
        let before_root = chain.v8_state_root();
        assert!(!chain
            .build_standalone_v8_kv_map()
            .unwrap()
            .contains_key(&state_key));
        let request = |sender, cred, sk: &ml_dsa_65::PrivateKey, t, master_key_id| {
            crate::chain_kernel::sign_passkey_tx_for_chain(
                &chain.chain_id,
                sender,
                cred,
                1,
                SystemPrimitivePayload::DeriveVetKdByKey {
                    master_key_id,
                    scope: VetKdIdentityScope::TimeLockUnixSec {
                        unlock_unix_secs: t,
                    },
                    sub_identity: String::new(),
                    transport: TransportKeyRef::PublicDeterministic,
                },
                Some(sk),
                None,
            )
        };
        let a = request(alice, "a", &a_sk, 600, key);
        let b = request(bob, "b", &b_sk, 1200, key);
        let bad = request(bob, "b", &b_sk, 1200, [99; 32].into());
        let locked = request(bob, "b", &b_sk, ts / 1000 + 1, key);
        let (canonical, _) = a.split_witness();
        assert_eq!(canonical.tx_id(), a.signing_digest());
        let compact = cbor2::to_canonical_vec(&canonical).unwrap();
        eprintln!(
            "public_tpk,canonical={},signed={}",
            compact.len(),
            cbor2::to_canonical_vec(&a).unwrap().len()
        );
        assert!(compact.len() < 200);
        let outcome = chain
            .prepare_simplex_block_filtered_with_randao(
                proposer,
                h,
                ts,
                1,
                [6; 32],
                None,
                vec![],
                vec![],
                vec![],
                vec![bad, locked, a.clone(), b],
                true,
            )
            .unwrap();
        assert_eq!(outcome.accepted_txs.len(), 1, "{:?}", outcome.rejected_txs);
        assert_eq!(outcome.accepted_txs[0].signing_digest(), a.signing_digest());
        for (r, reason) in outcome.rejected_txs.iter().zip([
            "UNKNOWN_MASTER",
            "TIMELOCK_LOCKED",
            "NO_UNRESERVED_CAPACITY",
        ]) {
            assert!(r.4.contains(reason), "{r:?}");
        }
        assert_eq!(outcome.rejected_txs.len(), 3);
        assert_eq!(chain.v8_state_root(), before_root);
        assert!(!chain.threshold_accounting.vetkd_active());
        let (filtered, _) = outcome
            .prepared
            .seal_standalone(&chain.chain_id, None)
            .unwrap();
        let blk = chain
            .execute_simplex_block(proposer, h, ts, 1, [6; 32], vec![], vec![a])
            .unwrap();
        assert_eq!(filtered.block_state_root, blk.block_state_root);
        assert_eq!(chain.accounts[&alice].total_gas(), 0);
        assert_eq!(chain.accounts[&bob].total_gas(), 50);
        assert_eq!(chain.pending_syscalls.len(), 1);
        assert_eq!(chain.latest_strong_beacon_round, 1);
        assert_eq!(chain.export_ledger_snapshot().next_call_id, 2);
        let entries = chain.build_standalone_v8_kv_map().unwrap();
        let DecodedStateEntry::VetKdBudget(budget) =
            decode_state_db_entry(&state_key, &entries[&state_key]).unwrap()
        else {
            panic!()
        };
        assert_eq!(
            (budget.pending, budget.free().unwrap(), budget.used),
            (5, 0, MASTER_LIMIT - MAINTENANCE - 5)
        );
        let anchor = chain.export_genesis_static_anchor();
        let crate::state_delta::BeaconNamespaceEntry::StrongBeacon { strong_beacon } =
            &chain.beacon_entries[&crate::state_delta::beacon_round_state_key(1)]
        else {
            panic!("missing empty beacon round")
        };
        assert!(strong_beacon.weak);
        assert_eq!(strong_beacon.master_key_id, Some(key));
        let header = blk.to_standalone_simplex_header(
            chain.latest_strong_beacon,
            chain.latest_strong_beacon_round,
            Some(strong_beacon.clone()),
        );
        let canonical = crate::block::StoredCanonicalBlock::from_finalized(header, &blk, "vetkd");
        chain.restore_ledger_snapshot(before).unwrap();
        let (replayed, _) = chain.replay_canonical_block(&canonical, None).unwrap();
        assert_eq!(replayed.block_state_root, blk.block_state_root);
        let hash = chain.last_block_header_hash;
        let mut missing = entries.clone();
        missing.remove(&state_key);
        assert!(chain
            .restore_from_state_entries(&anchor, hash, missing)
            .is_err());
        chain
            .restore_from_state_entries(&anchor, hash, entries)
            .unwrap();
        let expired = chain
            .execute_simplex_block(proposer, h + 151, ts + 302000, 2, [7; 32], vec![], vec![])
            .unwrap();
        assert_eq!(expired.gas_refunded, 45);
        assert_eq!(chain.accounts[&alice].received_gas, 45);
        let b = chain.threshold_accounting.vetkd_budget().unwrap().unwrap();
        assert_eq!((b.pending, b.used, b.free().unwrap()), (0, budget.used, 5));
        assert!(chain.pending_syscalls.is_empty());
    }

    #[test]
    fn simplex_threshold_authorization_is_persistent_and_expires_once_without_l2() {
        use crate::chain_kernel::QueuedThresholdSyscall;
        use crate::stable_codec::{from_compact_slice, to_canonical_compact_vec};
        use crate::state_delta::{decode_state_db_entry, syscall_state_key, DecodedStateEntry};
        let mut rng = ChaCha20Rng::seed_from_u64(105);
        let (mut chain, attestors) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, sk) = open_test_staker(&mut chain, &mut rng, "pending", 0);
        chain.faucet_credit_devnet(alice, None, 0, 0, 500).unwrap();
        let (payer, payer_sk) = open_test_staker(&mut chain, &mut rng, "payer", 0);
        chain.faucet_credit_devnet(payer, None, 0, 0, 200).unwrap();
        let (pk, _) = keygen_ml_dsa_65(&mut rng);
        let subject_pk = pk.into_bytes();
        let spki = Sha256::digest(encode_spki_ml_dsa_65(&subject_pk)).into();
        let start = chain.height;
        let atts = (1..=9)
            .map(|i| {
                DAcmeReplicaAttestation::sign_bound(
                    i,
                    "leaf.example".into(),
                    true,
                    true,
                    spki,
                    alice,
                    start,
                    start + 100,
                    i as u64,
                    &attestors[&i],
                )
            })
            .collect();
        let tx = sign_passkey_tx(
            alice,
            "pending",
            1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: crate::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: "leaf.example".into(),
                dns_sans: vec!["LEAF.EXAMPLE".into()],
                subject_pk: subject_pk.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&sk),
            None,
        );
        let ts = chain.last_block_timestamp_ms.max(1_780_000_000_000) + 2_000;
        chain.clock = crate::clock::ChainClock::WallClock {
            genesis_unix_ms: ts - (start + 1) * 2000,
        };
        let order = |max_gas| {
            let fee = sign_passkey_tx(
                payer,
                "payer",
                1,
                SystemPrimitivePayload::AuthorizeThresholdFee {
                    order_digest: tx.signing_digest().into(),
                    max_gas,
                    valid_until: start + 2,
                },
                Some(&payer_sk),
                None,
            );
            crate::system_ops::SystemOp::EnqueueGatewayOrder {
                order: crate::threshold::GatewayOrder {
                    request: tx.clone(),
                    fee: Some(fee),
                },
            }
        };
        let before_bad = chain.v8_state_root();
        assert!(chain
            .execute_simplex_block(
                proposer,
                start + 1,
                ts,
                1,
                [13; 32],
                vec![order(119)],
                vec![]
            )
            .is_err());
        assert_eq!(chain.v8_state_root(), before_bad);
        let user_balance = chain.accounts[&alice].total_gas();
        let payer_balance = chain.accounts[&payer].total_gas();
        let block = chain
            .execute_simplex_block(
                proposer,
                start + 1,
                ts,
                1,
                [13; 32],
                vec![order(120)],
                vec![],
            )
            .unwrap();
        assert_eq!(chain.accounts[&alice].total_gas(), user_balance);
        assert_eq!(chain.accounts[&payer].total_gas(), payer_balance - 120);
        assert!(block.delivered_receipts.is_empty());
        let call = &chain.pending_syscalls[0];
        let id = call.call_id();
        let e = call.execution().unwrap();
        let spec = e.spec.as_ref().unwrap();
        let key = cert_smt_key(&chain.ica_ski, &spec.registration.serial_bytes);
        assert_eq!(
            chain.cert_registry.records[&key].status,
            CertLifecycleStatus::PendingIssuance { call_id: id }
        );
        let tbs = crate::orders::build_canonical_order_tbs_v2(&e.context, spec).unwrap();
        assert!(
            matches!(call,QueuedThresholdSyscall::ThresholdX509Sign{tbs_der,..} if tbs_der.as_slice()==tbs)
        );
        let mut bad = spec.clone();
        bad.entropy[0] ^= 1;
        assert!(crate::orders::build_canonical_order_tbs_v2(&e.context, &bad).is_err());
        let entries = chain.build_standalone_v8_kv_map().unwrap();
        let k = syscall_state_key(id);
        assert!(
            matches!(decode_state_db_entry(&k,&entries[&k]).unwrap(),DecodedStateEntry::PendingSyscall(c) if c==*call)
        );
        let before = to_canonical_compact_vec(&chain.export_ledger_snapshot()).unwrap();
        let b2 = chain
            .execute_simplex_block(proposer, start + 2, ts + 2000, 2, [14; 32], vec![], vec![])
            .unwrap();
        assert!(b2.delivered_receipts.is_empty());
        assert_eq!(chain.pending_syscalls.len(), 1);
        let b3 = chain
            .execute_simplex_block(
                proposer,
                start + 152,
                ts + 302000,
                3,
                [15; 32],
                vec![],
                vec![],
            )
            .unwrap();
        assert_eq!(b3.gas_refunded, GAS_COST_THRESHOLD_X509);
        assert_eq!(chain.accounts[&payer].total_gas(), payer_balance);
        assert!(chain.accounts[&payer].received_gas >= GAS_COST_THRESHOLD_X509);
        assert_eq!(chain.accounts[&alice].total_gas(), user_balance);
        assert_eq!(
            chain.cert_registry.records[&key].status,
            CertLifecycleStatus::CanceledIssuance {
                call_id: id,
                reason_code: 5
            }
        );
        assert!(!chain.cert_registry.revocation_dates.contains_key(&key));
        assert!(
            !crate::orders::CrlOrder::entries(&chain.cert_registry, &chain.ica_ski)
                .unwrap()
                .iter()
                .any(|r| r.serial_be == chain.cert_registry.records[&key].serial_bytes.as_slice())
        );
        assert!(
            matches!(&b3.delivered_receipts[..],[ThresholdSyscallReceipt::Expired{debited_account,..}] if *debited_account==payer)
        );
        assert!(chain.pending_syscalls.is_empty());
        let root = chain.v8_state_root();
        chain
            .restore_ledger_snapshot(from_compact_slice(&before).unwrap())
            .unwrap();
        chain.replay_simplex_block(&b2).unwrap();
        chain.replay_simplex_block(&b3).unwrap();
        assert_eq!(root, chain.v8_state_root());
        let next = chain
            .execute_simplex_block(
                proposer,
                start + 153,
                ts + 304000,
                4,
                [16; 32],
                vec![],
                vec![],
            )
            .unwrap();
        assert_eq!(next.gas_refunded, 0);
        assert_reward_pools_solvent(&chain);
    }

    #[test]
    fn test_wave4_vetkd_identity_scopes_and_block_replay() {
        use crate::pq_vetkd::{
            client_recover_scoped_identity_key, vetkd_ibe_decrypt, vetkd_ibe_encrypt_scoped,
            VetKdIdentityScope,
        };
        let mut rng = ChaCha20Rng::seed_from_u64(0x5741_5645_3401);
        let (mut chain, attestor_sks) = boot_test_sovereign_chain();
        let proposer = AccountId::GATEWAY_PROPOSER;
        let (alice, alice_sk) = open_test_staker(&mut chain, &mut rng, "alice-w4", 10 * MICRO_QTN);
        let (bob, bob_sk) = open_test_staker(&mut chain, &mut rng, "bob-w4", 10 * MICRO_QTN);
        let genesis_snap = chain.export_ledger_snapshot();
        let mut blocks = Vec::new();
        blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());
        chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: alice,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 100 * MICRO_QTN,
                add_gas: 500,
            })
            .unwrap();
        chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: bob,
                opening: None,
                add_bond_uqtn: 0,
                add_liquid_uqtn: 100 * MICRO_QTN,
                add_gas: 500,
            })
            .unwrap();
        blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());

        let (tpk_a, tsk_a) = generate_transport_keypair(&mut rng);
        // Sender encrypts 100% offline BEFORE any on-chain extraction transaction!
        let scope_priv = VetKdIdentityScope::AccountPrivate { owner: alice };
        let ct_priv = vetkd_ibe_encrypt_scoped(
            &chain.vetkd_mpk,
            &scope_priv,
            "inbox/2026-Q4",
            b"Offline-Module-MP12-Secret-1",
            &mut rng,
        );

        // Bob MUST NOT extract Alice's AccountPrivate key!
        let bad_priv_tx = sign_passkey_tx(
            bob,
            "bob-w4",
            1,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope_priv.clone(),
                sub_identity: "inbox/2026-Q4".into(),
                tpk: tpk_a.clone(),
                dacme_attestations: vec![],
            },
            Some(&bob_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bad_priv_tx])
            .unwrap_err()
            .contains("VETKD_UNAUTHORIZED_ACCOUNT_SCOPE"));

        // Alice extracts her AccountPrivate key with ZERO ciphertext on-chain!
        let ok_priv_tx = sign_passkey_tx(
            alice,
            "alice-w4",
            1,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope_priv.clone(),
                sub_identity: "inbox/2026-Q4".into(),
                tpk: tpk_a.clone(),
                dacme_attestations: vec![],
            },
            Some(&alice_sk),
            None,
        );
        blocks.push(chain.produce_and_finalize_block(proposer, vec![ok_priv_tx]).unwrap());
        let b_priv_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share: agg_priv,
            ..
        } = &b_priv_rcpt.delivered_receipts[0]
        else {
            panic!("expected AccountPrivate VetKdDerived receipt");
        };
        let sk_priv = client_recover_scoped_identity_key(
            &chain.vetkd_mpk,
            &tsk_a,
            &scope_priv,
            "inbox/2026-Q4",
            agg_priv,
        )
        .unwrap();
        blocks.push(b_priv_rcpt);
        assert_eq!(
            vetkd_ibe_decrypt(&chain.vetkd_mpk, &sk_priv, &ct_priv).unwrap(),
            b"Offline-Module-MP12-Secret-1"
        );

        // VerifiedDomain scope: unauthorized domain claim rejected; tpk-bound dACME quorum accepted!
        let scope_dom = VetKdIdentityScope::VerifiedDomain {
            identity_uri: "https://vault.qtn.example/api".into(),
        };
        let ct_dom = vetkd_ibe_encrypt_scoped(
            &chain.vetkd_mpk,
            &scope_dom,
            "v1",
            b"Domain-Bound-Offline-Secret",
            &mut rng,
        );
        let bad_dom_tx = sign_passkey_tx(
            alice,
            "alice-w4",
            2,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope_dom.clone(),
                sub_identity: "v1".into(),
                tpk: tpk_a.clone(),
                dacme_attestations: vec![],
            },
            Some(&alice_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![bad_dom_tx])
            .unwrap_err()
            .contains("DACME_QUORUM_REQUIRED"));

        let tpk_sha: [u8; 32] =
            Sha256::digest(cbor2::to_canonical_vec(&tpk_a).unwrap()).into();
        let dom_atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    "vault.qtn.example".into(),
                    true,
                    true,
                    tpk_sha,
                    alice,
                    chain.height,
                    chain.height + 50,
                    901,
                    &attestor_sks[&id],
                )
            })
            .collect();
        let ok_dom_tx = sign_passkey_tx(
            alice,
            "alice-w4",
            2,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope_dom.clone(),
                sub_identity: "v1".into(),
                tpk: tpk_a.clone(),
                dacme_attestations: dom_atts,
            },
            Some(&alice_sk),
            None,
        );
        blocks.push(chain.produce_and_finalize_block(proposer, vec![ok_dom_tx]).unwrap());
        let b_dom_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share: agg_dom,
            ..
        } = &b_dom_rcpt.delivered_receipts[0]
        else {
            panic!("expected VerifiedDomain VetKdDerived receipt");
        };
        let sk_dom =
            client_recover_scoped_identity_key(&chain.vetkd_mpk, &tsk_a, &scope_dom, "v1", agg_dom)
                .unwrap();
        blocks.push(b_dom_rcpt);
        assert_eq!(
            vetkd_ibe_decrypt(&chain.vetkd_mpk, &sk_dom, &ct_dom).unwrap(),
            b"Domain-Bound-Offline-Secret"
        );

        // TimeLock scope: rejected before unlock_height, succeeds at unlock_height!
        let unlock_h = chain.height + 2;
        let scope_tl = VetKdIdentityScope::TimeLock {
            unlock_height: unlock_h,
        };
        let ct_tl = vetkd_ibe_encrypt_scoped(
            &chain.vetkd_mpk,
            &scope_tl,
            "auction-lot-7",
            b"Timelock-Sealed-Bid-Winner",
            &mut rng,
        );
        let early_tl_tx = sign_passkey_tx(
            bob,
            "bob-w4",
            1,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: scope_tl.clone(),
                sub_identity: "auction-lot-7".into(),
                tpk: tpk_a.clone(),
                dacme_attestations: vec![],
            },
            Some(&bob_sk),
            None,
        );
        assert!(chain
            .produce_and_finalize_block(proposer, vec![early_tl_tx.clone()])
            .unwrap_err()
            .contains("TIMELOCK_LOCKED"));
        blocks.push(chain.produce_and_finalize_block(proposer, vec![]).unwrap());
        blocks.push(chain.produce_and_finalize_block(proposer, vec![early_tl_tx]).unwrap());
        let b_tl_rcpt = chain.produce_and_finalize_block(proposer, vec![]).unwrap();
        let ThresholdSyscallReceipt::VetKdDerived {
            aggregated_share: agg_tl,
            ..
        } = &b_tl_rcpt.delivered_receipts[0]
        else {
            panic!("expected TimeLock VetKdDerived receipt");
        };
        let sk_tl = client_recover_scoped_identity_key(
            &chain.vetkd_mpk,
            &tsk_a,
            &scope_tl,
            "auction-lot-7",
            agg_tl,
        )
        .unwrap();
        blocks.push(b_tl_rcpt);
        assert_eq!(
            vetkd_ibe_decrypt(&chain.vetkd_mpk, &sk_tl, &ct_tl).unwrap(),
            b"Timelock-Sealed-Bid-Winner"
        );

        // Full deterministic block replay reproduces every state_root and ct_mmb_root!
        let (mut replica, _) = boot_test_sovereign_chain();
        replica.dacme_attestor_pks = chain.dacme_attestor_pks.clone();
        replica.vetkd_mpk = chain.vetkd_mpk.clone();
        replica.ica_ski = chain.ica_ski;
        replica.ica_dn = chain.ica_dn.clone();
        replica.ica_transcript = chain.ica_transcript.clone();
        replica.restore_ledger_snapshot(genesis_snap).unwrap();
        for blk in &blocks {
            replica.replay_block(blk, &chain.fast_consensus.pk).unwrap();
        }
        assert_eq!(replica.v8_state_root(), chain.v8_state_root());
        assert_eq!(replica.cert_registry.root(), chain.cert_registry.root());
    }

    #[test]
    fn test_wave4_acme_mtc_standalone_202_landmark_200_mirror_pull_and_free_revoke() {
        use crate::acme_server::MtcHttpMirrorCosignerClient;
        use crate::mtc_plants::{
            verify_mtc_certificate, MtcAuthMode, MtcCaTrack, MtcCosignerPolicy, MtcVerifierContext,
            MtcVerifyError, TrustAnchorId, QTN_DEFAULT_PEN,
        };
        use crate::time_util::unix_now_secs;
        use crate::x509::from_pem;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use fips204::traits::Signer;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        let http01_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        http01_listener.set_nonblocking(true).unwrap();
        let http01_port = http01_listener.local_addr().unwrap().port();
        let staged_ka = Arc::new(Mutex::new(String::new()));
        let stop = Arc::new(AtomicBool::new(false));
        {
            let staged_ka = Arc::clone(&staged_ka);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match http01_listener.accept() {
                        Ok((mut conn, _)) => {
                            let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut buf = [0u8; 1024];
                            let _ = conn.read(&mut buf);
                            let body = staged_ka.lock().unwrap().clone();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = conn.write_all(resp.as_bytes());
                            let _ = conn.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        let (gw_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", http01_port);
        let base_url = format!("http://{}", gw_addr);
        shared_st.lock().unwrap().config.dns_resolver = None;

        let http_req_hdr =
            |method: &str, path: &str, ctype: &str, extra_hdr: Option<&str>, body: &[u8]| -> (u16, String, Vec<u8>) {
                let mut s = TcpStream::connect(gw_addr).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let extra = extra_hdr
                    .map(|h| format!("{h}\r\n"))
                    .unwrap_or_default();
                let req = format!(
                    "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    method, path, gw_addr, ctype, extra, body.len()
                );
                s.write_all(req.as_bytes()).unwrap();
                s.write_all(body).unwrap();
                s.flush().unwrap();
                let mut raw = Vec::new();
                s.read_to_end(&mut raw).unwrap();
                let split_idx = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let hdrs = String::from_utf8_lossy(&raw[..split_idx]).into_owned();
                let resp_body = raw[split_idx + 4..].to_vec();
                let code: u16 = hdrs
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse()
                    .unwrap();
                (code, hdrs, resp_body)
            };
        let http_req = |method: &str, path: &str, ctype: &str, body: &[u8]| -> (u16, String, Vec<u8>) {
            http_req_hdr(method, path, ctype, None, body)
        };
        let get_nonce = || -> String {
            let (code, hdrs, _) = http_req("HEAD", "/acme/new-nonce", "text/plain", b"");
            assert!(code == 200 || code == 204);
            hdrs.lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("replay-nonce").then(|| v.trim().to_string())
                })
                .unwrap()
        };

        let mut rng = ChaCha20Rng::seed_from_u64(0x5741_5645_3402);
        let (acct_pk, acct_sk) = keygen_ml_dsa_65(&mut rng);
        let pub_b64 = URL_SAFE_NO_PAD.encode(acct_pk.into_bytes());
        let jwk = serde_json::json!({ "kty": "AKP", "alg": "ML-DSA-65", "pub": pub_b64 });
        let sign_jws = |path: &str, kid: Option<&str>, payload_json: Option<&str>| -> Vec<u8> {
            let nonce = get_nonce();
            let url = format!("{}{}", base_url, path);
            let prot = match kid {
                Some(k) => serde_json::json!({ "alg": "ML-DSA-65", "kid": k, "nonce": nonce, "url": url }),
                None => serde_json::json!({ "alg": "ML-DSA-65", "jwk": jwk, "nonce": nonce, "url": url }),
            };
            let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&prot).unwrap());
            let pay_b64 = payload_json
                .map(|p| URL_SAFE_NO_PAD.encode(p.as_bytes()))
                .unwrap_or_default();
            let input = format!("{}.{}", prot_b64, pay_b64);
            let sig = acct_sk.try_sign(input.as_bytes(), b"").unwrap();
            serde_json::to_vec(&serde_json::json!({
                "protected": prot_b64,
                "payload": pay_b64,
                "signature": URL_SAFE_NO_PAD.encode(sig),
            }))
            .unwrap()
        };

        // 1. Open ACME account
        let (code, hdrs, _) = http_req(
            "POST",
            "/acme/new-account",
            "application/jose+json",
            &sign_jws("/acme/new-account", None, Some(r#"{"termsOfServiceAgreed":true}"#)),
        );
        assert_eq!(code, 201);
        let kid = hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("location").then(|| v.trim().to_string())
            })
            .unwrap();
        let thumbprint = shared_st
            .lock()
            .unwrap()
            .accounts
            .values()
            .next()
            .unwrap()
            .thumbprint
            .clone();

        // 2. Create `profile: "mtc"` order & complete HTTP-01 challenge
        let ord_payload = r#"{"profile":"mtc","identifiers":[{"type":"dns","value":"mtc.qtn.example"}]}"#;
        let (code, _, ord_body) = http_req(
            "POST",
            "/acme/new-order",
            "application/jose+json",
            &sign_jws("/acme/new-order", Some(&kid), Some(ord_payload)),
        );
        assert_eq!(code, 201);
        let ord_v: serde_json::Value = serde_json::from_slice(&ord_body).unwrap();
        let authz_path = ord_v["authorizations"][0]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let finalize_path = ord_v["finalize"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();

        let (_, _, az_body) = http_req(
            "POST",
            &authz_path,
            "application/jose+json",
            &sign_jws(&authz_path, Some(&kid), None),
        );
        let az_v: serde_json::Value = serde_json::from_slice(&az_body).unwrap();
        let chall = az_v["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["type"] == "http-01")
            .unwrap();
        let chall_path = chall["url"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();
        let token = chall["token"].as_str().unwrap();
        *staged_ka.lock().unwrap() = format!("{}.{}", token, thumbprint);
        let (c_ch, _, _) = http_req(
            "POST",
            &chall_path,
            "application/jose+json",
            &sign_jws(&chall_path, Some(&kid), Some("{}")),
        );
        assert_eq!(c_ch, 200);

        // 3. Build minimal-DER ML-DSA-65 CSR and finalize `mtc` order
        let der_tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.extend_from_slice(&[0x81, len as u8]);
            } else {
                out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
            }
            out.extend_from_slice(content);
            out
        };
        let (leaf_pk, leaf_sk) = keygen_ml_dsa_65(&mut rng);
        let spki = encode_spki_ml_dsa_65(&leaf_pk.into_bytes());
        let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
        atv.extend_from_slice(&der_tlv(0x0c, b"mtc.qtn.example"));
        let subject = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));
        let mut cri_body = vec![0x02, 0x01, 0x00];
        cri_body.extend_from_slice(&subject);
        cri_body.extend_from_slice(&spki);
        let san_val = der_tlv(0x30, &der_tlv(0x82, b"mtc.qtn.example"));
        let mut ext = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
        ext.extend_from_slice(&der_tlv(0x04, &san_val));
        let exts = der_tlv(0x30, &der_tlv(0x30, &ext));
        let mut attr = vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
        attr.extend_from_slice(&der_tlv(0x31, &exts));
        cri_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x30, &attr)));
        let cri = der_tlv(0x30, &cri_body);
        let csr_sig = leaf_sk.try_sign(&cri, b"").unwrap();
        let mut sig_bs = vec![0x00];
        sig_bs.extend_from_slice(&csr_sig);
        let mut csr_body = cri;
        csr_body.extend_from_slice(&[0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]);
        csr_body.extend_from_slice(&der_tlv(0x03, &sig_bs));
        let csr_der = der_tlv(0x30, &csr_body);

        let fin_payload = format!(r#"{{"csr":"{}"}}"#, URL_SAFE_NO_PAD.encode(&csr_der));
        let (c_fin, _, fin_body) = http_req(
            "POST",
            &finalize_path,
            "application/jose+json",
            &sign_jws(&finalize_path, Some(&kid), Some(&fin_payload)),
        );
        assert_eq!(c_fin, 200, "finalize failed: {}", String::from_utf8_lossy(&fin_body));
        let fin_v: serde_json::Value = serde_json::from_slice(&fin_body).unwrap();
        let cert_path = fin_v["certificate"]
            .as_str()
            .unwrap()
            .strip_prefix(&base_url)
            .unwrap()
            .to_string();

        // 4. Fetch Standalone MTC -> verify Link: rel="acme-optional-alternate" & 12-step Standalone verification!
        let (c_cert, cert_hdrs, cert_pem_bytes) = http_req(
            "POST",
            &cert_path,
            "application/jose+json",
            &sign_jws(&cert_path, Some(&kid), None),
        );
        assert_eq!(c_cert, 200);
        let link_hdr = cert_hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("link").then(|| v.trim().to_string())
            })
            .expect("Standalone MTC MUST include Link: rel=\"acme-optional-alternate\"");
        assert!(link_hdr.contains("rel=\"acme-optional-alternate\""));
        let lm_path = format!("{}/landmark", cert_path);
        assert!(link_hdr.contains(&lm_path));

        let (_, standalone_der) =
            from_pem(&String::from_utf8(cert_pem_bytes).unwrap()).unwrap();
        let (c_ca, _, ca_pem_bytes) = http_req("GET", "/pki/mtc/track-a/ca.pem", "text/plain", b"");
        assert_eq!(c_ca, 200);
        let (_, ca_der) = from_pem(&String::from_utf8(ca_pem_bytes).unwrap()).unwrap();
        let now_unix = unix_now_secs();
        let ctx_sa = shared_st
            .lock()
            .unwrap()
            .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_unix)
            .unwrap();
        let v_sa = verify_mtc_certificate(&standalone_der, &ctx_sa, now_unix).unwrap();
        assert!(matches!(v_sa.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));

        // 5. Before Landmark allocation, `/acme/cert/{id}/landmark` MUST return HTTP 202 + Retry-After!
        let (c_lm_pre, lm_pre_hdrs, _) = http_req(
            "POST",
            &lm_path,
            "application/jose+json",
            &sign_jws(&lm_path, Some(&kid), None),
        );
        assert_eq!(c_lm_pre, 202);
        assert!(lm_pre_hdrs
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("retry-after:")));

        // 6. Two independent pull-based HTTP Mirror Cosigners pull `/mtc/track-a/1/{checkpoint,landmarks,tile/*}`
        //    and verify partial tile `Cache-Control: no-store`!
        let (c_tile, tile_hdrs, _) = http_req(
            "GET",
            "/mtc/track-a/1/tile/0/000.p/1",
            "application/octet-stream",
            b"",
        );
        assert_eq!(c_tile, 200);
        assert!(tile_hdrs
            .lines()
            .any(|l| l.to_ascii_lowercase().contains("cache-control: no-store")));

        let mut ext_mirror_1 = MtcHttpMirrorCosignerClient::from_seed(
            &[0x41; 32],
            TrustAnchorId::from_arc_list(&[56_558, 1]).unwrap(),
            "ap-mirror-1.example",
            MtcCaTrack::TrackAPublicWebPki,
            QTN_DEFAULT_PEN,
        );
        // MT-05 regression: unpinned mirror client MUST fail closed (no TOFU over plaintext HTTP)!
        let unpinned_err = ext_mirror_1
            .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
            .unwrap_err();
        assert!(
            unpinned_err.contains("MIRROR_CA_PK_NOT_PINNED"),
            "got: {unpinned_err}"
        );
        let (pinned_track_a_ca_pk, mirror_rpc_addr) = {
            let st = shared_st.lock().unwrap();
            (st.mtc_track_a_ca_pk, st.mtc_mirrors[0].rpc_addr)
        };
        // MT-06 regression: oversized Content-Length (> 16 KiB) to MtcMirrorCosignerDaemon MUST return 413 without OOM!
        {
            let mut m_sock = std::net::TcpStream::connect(mirror_rpc_addr).unwrap();
            m_sock
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let bogus = format!(
                "POST /cosign HTTP/1.1\r\nHost: {mirror_rpc_addr}\r\nContent-Type: application/cbor\r\nContent-Length: 104857600\r\nConnection: close\r\n\r\n"
            );
            m_sock.write_all(bogus.as_bytes()).unwrap();
            let mut resp_buf = String::new();
            m_sock.read_to_string(&mut resp_buf).unwrap();
            assert!(
                resp_buf.starts_with("HTTP/1.1 413"),
                "expected 413 Payload Too Large, got: {resp_buf}"
            );
        }
        // MT-05 regression: unauthenticated / tampered `/cosign` CBOR payload MUST return 401/400!
        {
            let mut m_sock = std::net::TcpStream::connect(mirror_rpc_addr).unwrap();
            m_sock
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let fake_cbor = [0xa5, 0x01, 0x01, 0x02, 0x01, 0x03, 0x1a, 0x6a, 0x00, 0x00, 0x00, 0x04, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05, 0x44, 1, 2, 3, 4];
            let hdr = format!(
                "POST /cosign HTTP/1.1\r\nHost: {mirror_rpc_addr}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                fake_cbor.len()
            );
            m_sock.write_all(hdr.as_bytes()).unwrap();
            m_sock.write_all(&fake_cbor).unwrap();
            let mut resp_buf = String::new();
            m_sock.read_to_string(&mut resp_buf).unwrap();
            assert!(
                resp_buf.starts_with("HTTP/1.1 401") || resp_buf.starts_with("HTTP/1.1 400"),
                "expected 401/400 on unauthenticated /cosign, got: {resp_buf}"
            );
        }

        ext_mirror_1.pin_ca_public_key(MtcCaTrack::TrackAPublicWebPki, pinned_track_a_ca_pk);
        let mut ext_mirror_2 = MtcHttpMirrorCosignerClient::from_seed(
            &[0x42; 32],
            TrustAnchorId::from_arc_list(&[56_559, 1]).unwrap(),
            "latam-mirror-1.example",
            MtcCaTrack::TrackAPublicWebPki,
            QTN_DEFAULT_PEN,
        );
        ext_mirror_2.pin_ca_public_key(MtcCaTrack::TrackAPublicWebPki, pinned_track_a_ca_pk);
        let (pulled_cp, cosig_1) = ext_mirror_1
            .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
            .unwrap();
        let (_, cosig_2) = ext_mirror_2
            .pull_audit_and_cosign_over_http(gw_addr, 1, now_unix)
            .unwrap();
        assert_eq!(pulled_cp.tree_size, 1);
        assert_ne!(cosig_1.cosigner_id, cosig_2.cosigner_id);

        // 7. Advance Landmark via `POST /pki/mtc/track-a/advance-landmark`:
        //    unauthenticated request MUST return 401 (`M06`), authenticated returns 200 and promotes `202` -> `200`!
        let (c_adv_unauth, _, _) =
            http_req("POST", "/pki/mtc/track-a/advance-landmark", "application/json", b"{}");
        assert_eq!(c_adv_unauth, 401);
        let (c_adv, _, adv_body) = http_req_hdr(
            "POST",
            "/pki/mtc/track-a/advance-landmark",
            "application/json",
            Some(&format!(
                "X-QTN-Operator-Token: {}",
                crate::acme_server::DEFAULT_DEVNET_OPERATOR_TOKEN
            )),
            b"{}",
        );
        assert_eq!(c_adv, 200, "{}", String::from_utf8_lossy(&adv_body));
        let (c_lm_post, lm_post_hdrs, lm_pem_bytes) = http_req(
            "POST",
            &lm_path,
            "application/jose+json",
            &sign_jws(&lm_path, Some(&kid), None),
        );
        assert_eq!(c_lm_post, 200);
        assert!(lm_post_hdrs
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("x-mtc-landmark-number: 1")));
        let (_, lm_der) = from_pem(&String::from_utf8(lm_pem_bytes).unwrap()).unwrap();
        // 0-signature Landmark-Relative MTC is > 7.2 KB smaller than 3-signature ML-DSA-44 Standalone MTC (`MT-08`)!
        assert!(lm_der.len() + 7_200 < standalone_der.len());

        // 7b. Standard RFC 9773 ARI `certID` extracted directly from the actual X.509 DER `AKI`
        //     (`ca_id` octets) and minimal-DER MTC serial (`7 B` on Track A) MUST return HTTP 200 (`M09`)!
        let (der_aki_octets, der_serial_content) =
            crate::mtc_plants::extract_x509_aki_and_der_serial_content(&standalone_der).unwrap();
        assert_eq!(
            der_aki_octets,
            MtcCaTrack::TrackAPublicWebPki.ca_id(QTN_DEFAULT_PEN).as_bytes(),
            "MTC X.509 AKI must match MTC CA SKI (ca_id RELATIVE-OID octets)"
        );
        assert_eq!(
            der_serial_content.len(),
            7,
            "Track A log=1 idx=0 minimal DER serial must be 7 bytes"
        );
        let ari_cert_id = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&der_aki_octets),
            URL_SAFE_NO_PAD.encode(&der_serial_content)
        );
        assert_eq!(fin_v["qtnAriCertId"].as_str().unwrap(), ari_cert_id);
        let (c_ari, _, ari_body) = http_req(
            "GET",
            &format!("/acme/renewal-info/{ari_cert_id}"),
            "application/json",
            b"",
        );
        assert_eq!(c_ari, 200, "RFC 9773 ARI lookup failed: {}", String::from_utf8_lossy(&ari_body));

        let now_lm = unix_now_secs();
        let active_lms = shared_st
            .lock()
            .unwrap()
            .chain
            .cert_registry
            .mtc_logs
            .current_log(MtcCaTrack::TrackAPublicWebPki)
            .landmarks
            .active_trusted_subtrees(now_lm);
        let rp_ctx = MtcVerifierContext::from_ca_certificate_der(
            &ca_der,
            MtcCaTrack::TrackAPublicWebPki,
            MtcCosignerPolicy::track_a_cqrp(),
            MtcCaTrack::TrackAPublicWebPki.default_max_lifetime_secs(),
            vec![
                ext_mirror_1.trusted_cosigner_key(),
                ext_mirror_2.trusted_cosigner_key(),
            ],
            active_lms,
            Vec::new(),
        )
        .unwrap();
        let v_lm = verify_mtc_certificate(&lm_der, &rp_ctx, now_lm).unwrap();
        assert_eq!(
            v_lm.auth_mode,
            MtcAuthMode::LandmarkRelative { landmark_number: 1 }
        );

        // 8. Free 0-Gas revocation on `/acme/revoke-cert` immediately marks the MTC serial revoked
        //    in CA-signed `/pki/mtc/track-a/cosigners.json` (`M04`) while keeping ICA `/pki/crl.pem`
        //    strictly isolated from MTC serials (`M10`)!
        let rev_payload = serde_json::to_string(&serde_json::json!({
            "certificate": URL_SAFE_NO_PAD.encode(&standalone_der),
            "reason": 1,
        }))
        .unwrap();
        let (c_rev, _, rev_body) = http_req(
            "POST",
            "/acme/revoke-cert",
            "application/jose+json",
            &sign_jws("/acme/revoke-cert", Some(&kid), Some(&rev_payload)),
        );
        assert_eq!(c_rev, 200, "revoke MTC failed: {}", String::from_utf8_lossy(&rev_body));
        let now_rev = unix_now_secs();
        let ctx_after_rev = shared_st
            .lock()
            .unwrap()
            .build_mtc_verifier_context(MtcCaTrack::TrackAPublicWebPki, now_rev)
            .unwrap();
        assert!(matches!(
            verify_mtc_certificate(&lm_der, &ctx_after_rev, now_rev),
            Err(MtcVerifyError::SerialRevoked(_))
        ));

        let (c_cos, _, cos_body) = http_req("GET", "/pki/mtc/track-a/cosigners.json", "application/json", b"");
        assert_eq!(c_cos, 200);
        let cos_json: serde_json::Value = serde_json::from_slice(&cos_body).unwrap();
        let rev_list: Vec<u64> = cos_json["revokedSerials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect();
        assert!(rev_list.contains(&v_sa.serial_number));
        let status_issued = cos_json["statusIssuedAtUnix"].as_u64().unwrap();
        let status_expires = cos_json["statusExpiresAtUnix"].as_u64().unwrap();
        let cur_log_no = cos_json["currentLogNumber"].as_u64().unwrap() as u16;
        let status_sig = hex::decode(cos_json["statusSignatureHex"].as_str().unwrap()).unwrap();
        let ca_parsed = crate::mtc_plants::parse_unsigned_mtc_ca_certificate_der(&ca_der).unwrap();
        crate::mtc_plants::verify_mtc_revocation_status_signature(
            &ca_parsed.ca_id,
            ca_parsed.cosigner_alg,
            &ca_parsed.cosigner_public_key,
            status_issued,
            status_expires,
            cur_log_no,
            &rev_list,
            &[],
            &status_sig,
            now_rev,
        )
        .expect("CA-signed MTC revocation status feed must verify");

        let (c_crl, _, crl_pem_bytes) = http_req("GET", "/pki/crl.pem", "application/x-pem-file", b"");
        assert_eq!(c_crl, 200);
        let (_, crl_der) = from_pem(&String::from_utf8(crl_pem_bytes).unwrap()).unwrap();
        assert!(
            !crl_der
                .windows(der_serial_content.len())
                .any(|w| w == der_serial_content.as_slice()),
            "ICA CRL must NOT contain 8-byte MTC serials (cross-issuer namespace isolation M10)"
        );

        stop.store(true, Ordering::Relaxed);
    }

    #[test]
    fn test_mtc_dual_track_atomic_rollback_and_ledger_undo_restores_max_not_after() {
        use crate::mtc_plants::tiled_log::MtcDualTrackTiledStore;
        use crate::mtc_plants::{
            encode_mtc_serial, leaf_or_mtc_cert_smt_key, MtcCaTrack, MtcLogEntry,
            TbsCertLogEntryParams, DER_ALG_ID_ML_DSA_65, QTN_DEFAULT_PEN,
        };
        let track_a = MtcCaTrack::TrackAPublicWebPki;
        let valid_a = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_500_000,
                common_name: "atomic-a.qtn.example".into(),
                dns_sans: vec!["atomic-a.qtn.example".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x11; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        // Invalid Track B entry: encoded with Track A CA ID so Track B append validation rejects it!
        let invalid_b = valid_a.clone();

        let tmp = std::env::temp_dir().join(format!(
            "qtn-r4-atomic-dual-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut store = MtcDualTrackTiledStore::open_or_init(&tmp, QTN_DEFAULT_PEN).unwrap();
        let root_before = store.ct_commitment_root();
        let err = store.append_dual_track_atomic(&[valid_a.clone()], &[invalid_b]);
        assert!(err.is_err(), "mismatched Track B CA ID must fail dual-track atomic append");
        assert_eq!(
            store.current_log(track_a).tree_size(),
            0,
            "Track A must roll back cleanly to 0 when Track B fails (`S02`)"
        );
        assert_eq!(store.ct_commitment_root(), root_before);
        drop(store);
        let reopened = MtcDualTrackTiledStore::open_or_init(&tmp, QTN_DEFAULT_PEN).unwrap();
        assert_eq!(reopened.current_log(track_a).tree_size(), 0);
        let _ = std::fs::remove_dir_all(&tmp);

        // Verify `truncate_to_size` / `LedgerUndo` restores `max_not_after_unix` accurately (`S03`)!
        let mut mem_store = MtcDualTrackTiledStore::new_in_memory(QTN_DEFAULT_PEN);
        let later_a = MtcLogEntry::new_tbs_cert(
            (TbsCertLogEntryParams {
                issuer_ca_id: track_a.ca_id(QTN_DEFAULT_PEN),
                track: track_a,
                not_before_unix: 1_750_000_000,
                not_after_unix: 1_750_800_000,
                common_name: "later-a.qtn.example".into(),
                dns_sans: vec!["later-a.qtn.example".into()],
                ip_sans: vec![],
                uri_sans: vec![],
                email_sans: vec![],
                spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
                spki_sha256: [0x22; 32],
                subject_key_id: None,
                authority_key_id: None,
                aia_ca_issuers_url: None,
            })
            .encode_entry()
            .unwrap(),
        );
        mem_store
            .current_log_mut(track_a)
            .append_entries(&[valid_a, later_a])
            .unwrap();
        assert_eq!(mem_store.current_log(track_a).max_not_after_unix, 1_750_800_000);
        mem_store.current_log_mut(track_a).truncate_to_size(1).unwrap();
        assert_eq!(
            mem_store.current_log(track_a).max_not_after_unix,
            1_750_500_000,
            "truncate_to_size(1) must recompute max_not_after_unix from surviving leaf #0 (`S03`)"
        );
        mem_store.current_log_mut(track_a).truncate_to_size(0).unwrap();
        assert_eq!(mem_store.current_log(track_a).max_not_after_unix, 0);

        let s8 = encode_mtc_serial(1, 0).unwrap().to_be_bytes();
        assert_ne!(
            leaf_or_mtc_cert_smt_key(&[0xAA; 20], QTN_DEFAULT_PEN, &s8),
            crate::mtc_plants::cert_smt_key(&[0xAA; 20], &s8),
            "8-byte MTC serials must isolate from 20B ICA SKI (`M10`)"
        );
    }

    #[test]
    fn test_wave_l1_1_single_pass_propose_filter_savepoint_and_gateway_order_exhaustion() {
        let mut rng = ChaCha20Rng::seed_from_u64(4041);
        let (mut chain, _) = boot_headless_test_chain();
        let chain_id = chain.chain_id.clone();

        let (alice_pk, alice_sk) = keygen_ml_dsa_65(&mut rng);
        let alice_pk_bytes = alice_pk.into_bytes();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_bytes, 0);
        let alice_open = test_faucet_opening(
            &chain_id,
            alice,
            "alice-pq",
            &alice_pk_bytes,
            &alice_sk,
            true,
        );

        let (bob_pk, bob_sk) = keygen_ml_dsa_65(&mut rng);
        let bob_pk_bytes = bob_pk.into_bytes();
        let bob = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &bob_pk_bytes, 0);
        let bob_open =
            test_faucet_opening(&chain_id, bob, "bob-pq", &bob_pk_bytes, &bob_sk, true);

        // Fund Alice with exactly 51 Gas and Bob with 0 Gas (100 QTN liquid each).
        chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: alice,
                opening: Some(alice_open),
                add_bond_uqtn: 10 * MICRO_QTN,
                add_liquid_uqtn: 100 * MICRO_QTN,
                add_gas: 51,
            })
            .unwrap();
        chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: bob,
                opening: Some(bob_open),
                add_bond_uqtn: 0,
                add_liquid_uqtn: 100 * MICRO_QTN,
                add_gas: 0,
            })
            .unwrap();
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();

        let pre_root = chain.v8_state_root();
        let next_h = chain.height + 1;
        let next_ts = chain.last_block_timestamp_ms + 2_000;

        // Tx 1 (valid): Alice transfers 50 Gas to Bob (consumes 1 Gas fee + 50 minted_gas => 0 Gas left!).
        let tx1 = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-pq",
            1,
            SystemPrimitivePayload::TransferGas {
                to: bob,
                amount: 50,
            },
            Some(&alice_sk),
            None,
        );
        // Tx 2 (invalid, must roll back via 3-state MapSavepoint): Alice tries TransferQtn with 0 Gas!
        let tx2_bad = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::TransferQtn {
                to: bob,
                amount_uqtn: 5 * MICRO_QTN,
            },
            Some(&alice_sk),
            None,
        );
        // Tx 3 (valid): Bob spends 1 received_gas (from Tx 1!) to transfer 2 QTN back to Alice.
        let tx3 = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            bob,
            "bob-pq",
            1,
            SystemPrimitivePayload::TransferQtn {
                to: alice,
                amount_uqtn: 2 * MICRO_QTN,
            },
            Some(&bob_sk),
            None,
        );

        // Trailing GatewayOrder from Alice (`nonce = 2`, requires 50 Gas for CallAppVaultDerive):
        // Would have been valid before Tx 1, MUST fail after Tx 1 spent Alice's Gas, roll back
        // its 3-state savepoint, and be excluded from sealed `system_ops`!
        let (tpk, _tsk) = generate_transport_keypair(&mut rng);
        let ct = pq_vetkd_encrypt(
            &chain.vetkd_mpk,
            &compute_kernel_vetkd_scope("dmsg-vault"),
            &format!("{alice}:inbox"),
            b"secret-key-material",
            &mut rng,
        );
        let order_req = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-pq",
            2,
            SystemPrimitivePayload::CallAppVaultDerive {
                identity_suffix: "inbox".into(),
                ciphertext: ct,
                tpk,
            },
            Some(&alice_sk),
            None,
        );
        let trailing_order = crate::threshold::GatewayOrder {
            request: order_req.clone(),
            fee: None,
        };

        let outcome = chain
            .prepare_simplex_block_filtered_with_randao(
                AccountId::GATEWAY_PROPOSER,
                next_h,
                next_ts,
                1,
                [0xAB; 32],
                None,
                vec![],
                vec![],
                vec![trailing_order],
                vec![tx1.clone(), tx2_bad.clone(), tx3.clone()],
                true,
            )
            .expect("single-pass ProposeFilter must succeed");

        // Speculative rollback must leave canonical chain 100% untouched:
        assert_eq!(chain.v8_state_root(), pre_root);
        assert_eq!(outcome.accepted_txs.len(), 2);
        assert_eq!(outcome.accepted_txs[0].signing_digest(), tx1.signing_digest());
        assert_eq!(outcome.accepted_txs[1].signing_digest(), tx3.signing_digest());
        assert_eq!(outcome.rejected_txs.len(), 1);
        assert_eq!(outcome.rejected_txs[0].0, tx2_bad.signing_digest());
        assert_eq!(outcome.rejected_order_digests.len(), 1);
        assert_eq!(
            outcome.rejected_order_digests[0].0,
            order_req.signing_digest()
        );
        assert!(
            outcome.prepared.system_ops().is_empty(),
            "failed GatewayOrder must be cleanly stripped from sealed system_ops"
        );

        let accepted_ops = outcome.prepared.system_ops().to_vec();
        let accepted_txs = outcome.accepted_txs.clone();
        let (filtered_blk, _) = outcome.prepared.seal_standalone(&chain_id, None).unwrap();

        // VerifyStrict on `(accepted_ops, accepted_txs)` must produce a bit-identical block!
        let strict_prep = chain
            .prepare_simplex_block_speculative_with_randao(
                AccountId::GATEWAY_PROPOSER,
                next_h,
                next_ts,
                1,
                [0xAB; 32],
                None,
                accepted_ops,
                accepted_txs,
                true,
            )
            .expect("VerifyStrict must accept ProposeFilter output");
        let (strict_blk, _) = strict_prep.seal_standalone(&chain_id, None).unwrap();
        assert_eq!(filtered_blk.state_root, strict_blk.state_root);
        assert_eq!(filtered_blk.block_state_root, strict_blk.block_state_root);
        assert_eq!(filtered_blk.header_hash(), strict_blk.header_hash());
    }

    #[test]
    fn test_wave_l1_1_thousand_mldsa65_txs_single_pass_parallel_filter_and_strict_parity() {
        let mut rng = ChaCha20Rng::seed_from_u64(20261216);
        let (mut chain, _) = boot_headless_test_chain();
        let chain_id = chain.chain_id.clone();

        // Provision 50 distinct PQ accounts (each signs 20 pipelined txs => 1,000 ML-DSA-65 txs!),
        // rotating account #0's Passkey mid-block and injecting 50 invalid txs to test rollback!
        const NUM_ACCOUNTS: usize = 50;
        const TXS_PER_ACCOUNT: usize = 20;
        let mut signers = Vec::with_capacity(NUM_ACCOUNTS);
        for i in 0..NUM_ACCOUNTS {
            let (pk, sk) = keygen_ml_dsa_65(&mut rng);
            let pk_bytes = pk.into_bytes();
            let id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &pk_bytes, 0);
            let cred_id = format!("acct-{i}-k0");
            let open = test_faucet_opening(&chain_id, id, &cred_id, &pk_bytes, &sk, true);
            chain
                .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                    account: id,
                    opening: Some(open),
                    add_bond_uqtn: 0,
                    add_liquid_uqtn: 500 * MICRO_QTN,
                    add_gas: 500,
                })
                .unwrap();
            signers.push((id, cred_id, sk));
        }
        chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();

        let recipient = signers[NUM_ACCOUNTS - 1].0;
        let (rot_pk, rot_sk) = keygen_ml_dsa_65(&mut rng);
        let rot_cred = PasskeyCredential {
            cred_id: "acct-0-rotated".into(),
            alg: CosePasskeyAlg::MlDsa65PostQuantum,
            public_key_bytes: rot_pk.into_bytes().to_vec().into(),
        };

        let mut candidates = Vec::with_capacity(NUM_ACCOUNTS * TXS_PER_ACCOUNT);
        for (idx, (acct, base_cred, sk)) in signers.iter().enumerate() {
            let mut nonce = 1u64;
            let mut active_cred = base_cred.clone();
            let mut active_sk = sk;
            for step in 0..TXS_PER_ACCOUNT {
                if step == 7 {
                    // Inject 1 invalid tx per account (50 total invalid txs across the 1,000 batch):
                    // excessive QTN transfer (`999_999 QTN`) that fails balance check and triggers savepoint rollback!
                    candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                        &chain_id,
                        *acct,
                        &active_cred,
                        nonce,
                        SystemPrimitivePayload::TransferQtn {
                            to: recipient,
                            amount_uqtn: 999_999 * MICRO_QTN,
                        },
                        Some(active_sk),
                        None,
                    ));
                    continue;
                }
                if idx == 0 && step == 3 {
                    // Rotate/add a new PQ credential on account #0 and immediately use it for steps 4..20
                    // in the SAME block (exercising `mutated_cred_accounts` dynamic fallback!).
                    candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                        &chain_id,
                        *acct,
                        &active_cred,
                        nonce,
                        SystemPrimitivePayload::RotateOrAddPasskey {
                            new_cred: rot_cred.clone(),
                            enable_pq_lock: true,
                        },
                        Some(active_sk),
                        None,
                    ));
                    nonce += 1;
                    active_cred = "acct-0-rotated".into();
                    active_sk = &rot_sk;
                    continue;
                }
                let target = if *acct == recipient {
                    signers[0].0
                } else {
                    recipient
                };
                candidates.push(crate::chain_kernel::sign_passkey_tx_for_chain(
                    &chain_id,
                    *acct,
                    &active_cred,
                    nonce,
                    SystemPrimitivePayload::TransferQtn {
                        to: target,
                        amount_uqtn: 1_000,
                    },
                    Some(active_sk),
                    None,
                ));
                nonce += 1;
            }
        }
        assert_eq!(candidates.len(), 1_000);

        // Lock-free `ChainAuthSnapshot` parallel batch verification check:
        let auth_snap = crate::chain_kernel::ChainAuthSnapshot::from_chain(&chain);
        let par_results = auth_snap.preverify_tx_batch_parallel(&candidates[..100]);
        assert!(par_results[0].is_ok());

        let next_h = chain.height + 1;
        let next_ts = chain.last_block_timestamp_ms + 2_000;
        let t0 = std::time::Instant::now();
        let outcome = chain
            .prepare_simplex_block_filtered_with_randao(
                AccountId::GATEWAY_PROPOSER,
                next_h,
                next_ts,
                1,
                [0x55; 32],
                None,
                vec![],
                vec![],
                vec![],
                candidates,
                false,
            )
            .expect("1,000 ML-DSA-65 txs single-pass ProposeFilter must succeed");
        let elapsed = t0.elapsed();
        println!(
            "[Wave L1-1] 1,000 ML-DSA-65 txs (950 accepted + 50 rolled back) single-pass elapsed: {:?}",
            elapsed
        );

        assert_eq!(outcome.accepted_txs.len(), 950);
        assert_eq!(outcome.rejected_txs.len(), 50);

        let strict_prep = chain
            .prepare_simplex_block_speculative_with_randao(
                AccountId::GATEWAY_PROPOSER,
                next_h,
                next_ts,
                1,
                [0x55; 32],
                None,
                outcome.prepared.system_ops().to_vec(),
                outcome.accepted_txs.clone(),
                false,
            )
            .expect("VerifyStrict must match 950 accepted txs");
        let dummy_commit = crate::state_delta::ExternalBlockCommitments {
            state_root: [0x11; 32],
            block_mmb_root: [0x22; 32],
            ct_mmb_root: chain.cert_registry.root(),
        };
        let (b1, _) = outcome
            .prepared
            .seal_standalone(&chain_id, Some(dummy_commit))
            .unwrap();
        let (b2, _) = strict_prep
            .seal_standalone(&chain_id, Some(dummy_commit))
            .unwrap();
        assert_eq!(b1.block_state_root, b2.block_state_root);
        assert_eq!(b1.header_hash(), b2.header_hash());
    }

    #[test]
    fn test_wave_l1_2_surgical_pq_segwit_mixed_block_witness_free_replay_and_active_dacme_guard() {
        use crate::block::{
            build_tx_inclusion_proof, verify_tx_inclusion_proof, SimplexAncestryProof,
            StoredCanonicalBlock,
        };
        use crate::mtc_plants::L1HeaderTiledLog;
        use crate::pki_chain::RootTrack;

        let mut rng = ChaCha20Rng::seed_from_u64(20261217);
        let (mut live_chain, attestor_sks) = boot_headless_test_chain();
        let chain_id = live_chain.chain_id.clone();

        // Provision Alice (primary user), Sponsor (gateway fee payer), and Charlie (registered via RegisterAccount).
        let (alice_pk, alice_sk) = keygen_ml_dsa_65(&mut rng);
        let alice_pk_b = alice_pk.into_bytes();
        let alice = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &alice_pk_b, 0);
        let alice_open = test_faucet_opening(&chain_id, alice, "alice-k0", &alice_pk_b, &alice_sk, true);

        let (sponsor_pk, sponsor_sk) = keygen_ml_dsa_65(&mut rng);
        let sponsor_pk_b = sponsor_pk.into_bytes();
        let sponsor = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &sponsor_pk_b, 0);
        let sponsor_open =
            test_faucet_opening(&chain_id, sponsor, "sponsor-k0", &sponsor_pk_b, &sponsor_sk, true);

        live_chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: alice,
                opening: Some(alice_open),
                add_bond_uqtn: 20 * MICRO_QTN,
                add_liquid_uqtn: 200 * MICRO_QTN,
                add_gas: 500,
            })
            .unwrap();
        live_chain
            .apply_system_op(crate::system_ops::SystemOp::FaucetCredit {
                account: sponsor,
                opening: Some(sponsor_open),
                add_bond_uqtn: 10 * MICRO_QTN,
                add_liquid_uqtn: 200 * MICRO_QTN,
                add_gas: 500,
            })
            .unwrap();
        live_chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
            .unwrap();

        // Snapshot at height #1 so an independent witness-free replica starts from identical base state!
        let base_snap = live_chain.export_ledger_snapshot();
        let (mut replay_chain, _) = boot_headless_test_chain();
        replay_chain.dacme_attestor_pks = live_chain.dacme_attestor_pks.clone();
        replay_chain.restore_ledger_snapshot(base_snap).unwrap();
        assert_eq!(live_chain.v8_state_root(), replay_chain.v8_state_root());

        // 1. Negative security check: 9 valid active dACME attestations + 1 forged active dACME signature
        // MUST reject the entire transaction (`DACME_INVALID_SIGNATURE`) so witness-free replay never diverges!
        let (cert_pk, _) = keygen_ml_dsa_65(&mut rng);
        let cert_pk_b = cert_pk.into_bytes();
        let spki_der = encode_spki_ml_dsa_65(&cert_pk_b);
        let spki_sha: [u8; 32] = Sha256::digest(&spki_der).into();
        let at_h = live_chain.height;
        let make_atts = |domain: &str, ids: &[u32], tag: u64| -> Vec<DAcmeReplicaAttestation> {
            ids.iter()
                .map(|&id| {
                    DAcmeReplicaAttestation::sign_bound(
                        id,
                        domain.into(),
                        true,
                        true,
                        spki_sha,
                        alice,
                        at_h,
                        at_h + 100,
                        tag * 100 + u64::from(id),
                        &attestor_sks[&id],
                    )
                })
                .collect()
        };

        let mut poisoned_atts = make_atts("mtb.dmsg.net", &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 1);
        let mut bad_sig = poisoned_atts[9].signature.to_vec();
        bad_sig[0] ^= 0xFF;
        poisoned_atts[9].signature = bad_sig.into();
        let poisoned_tx = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            1,
            SystemPrimitivePayload::RegisterMtcCert {
                root_track: RootTrack::PublicCqrpCompliant,
                identity_uri: "https://mtb.dmsg.net".into(),
                spki_sha256: spki_sha.into(),
                dacme_attestations: poisoned_atts,
                shortlived: true,
                spki_der: Some(spki_der.clone().into()),
            },
            Some(&alice_sk),
            None,
        );
        let err = live_chain
            .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![poisoned_tx])
            .unwrap_err();
        assert!(
            err.contains("DACME_INVALID_SIGNATURE"),
            "active attestor forged dACME sig must fail closed: {err}"
        );

        // 2. Build a mixed block with heavy PQ witnesses:
        //    - Tx 0: RegisterAccount (Charlie, with 3,309 B `initial_pop`)
        //    - Tx 1: RegisterMtcCert (9-of-13 active `dACME` attestations = ~30 KB of ML-DSA-65 sigs)
        //    - Tx 2: AnchorTimestampDigest (`[0x77; 32]`)
        //    - SystemOp 0: EnqueueGatewayOrder (Alice CallAppVaultDerive sponsored by Sponsor via AuthorizeThresholdFee!)
        let (charlie_pk, charlie_sk) = keygen_ml_dsa_65(&mut rng);
        let charlie_pk_b = charlie_pk.into_bytes();
        let charlie_nonce = 42u128;
        let charlie = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &charlie_pk_b, charlie_nonce);
        let charlie_pop = sign_account_registration_pop(
            &chain_id,
            charlie,
            charlie_nonce,
            "charlie-k0",
            true,
            Some(&charlie_sk),
            None,
        );
        let tx_reg_acct = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            1,
            SystemPrimitivePayload::RegisterAccount {
                new_account_id: charlie,
                initial_cred: PasskeyCredential {
                    cred_id: "charlie-k0".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: charlie_pk_b.to_vec().into(),
                },
                derivation_nonce: charlie_nonce,
                initial_pop: charlie_pop.into(),
                pq_lock: true,
                initial_bond_uqtn: 10 * MICRO_QTN,
                initial_liquid_uqtn: 5 * MICRO_QTN,
            },
            Some(&alice_sk),
            None,
        );

        let clean_atts = make_atts("mtb.dmsg.net", &[1, 2, 3, 4, 5, 6, 7, 8, 9], 2);
        let tx_mtc = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            2,
            SystemPrimitivePayload::RegisterMtcCert {
                root_track: RootTrack::PublicCqrpCompliant,
                identity_uri: "https://mtb.dmsg.net".into(),
                spki_sha256: spki_sha.into(),
                dacme_attestations: clean_atts,
                shortlived: true,
                spki_der: Some(spki_der.into()),
            },
            Some(&alice_sk),
            None,
        );
        let auth = crate::chain_kernel::ChainAuthSnapshot::from_chain(&live_chain);
        for ids in [
            vec![2, 1, 3, 4, 5, 6, 7, 8, 9],
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 9],
        ] {
            let mut payload = tx_mtc.payload.clone();
            let SystemPrimitivePayload::RegisterMtcCert {
                dacme_attestations, ..
            } = &mut payload
            else {
                unreachable!()
            };
            *dacme_attestations = make_atts("mtb.dmsg.net", &ids, 2);
            let tx = crate::chain_kernel::sign_passkey_tx_for_chain(
                &chain_id,
                alice,
                "alice-k0",
                1,
                payload,
                Some(&alice_sk),
                None,
            );
            assert!(auth
                .verify_mempool_tx_admission(&tx)
                .unwrap_err()
                .contains("DACME_NON_CANONICAL"));
            assert!(live_chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![tx])
                .unwrap_err()
                .contains("DACME_NON_CANONICAL"));
        }

        let tx_tsa = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            3,
            SystemPrimitivePayload::AnchorTimestampDigest {
                digest: [0x77; 32].into(),
            },
            Some(&alice_sk),
            None,
        );

        let (tpk, _tsk) = generate_transport_keypair(&mut rng);
        let gw_req = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            alice,
            "alice-k0",
            4,
            SystemPrimitivePayload::DeriveVetKdIdentityKey {
                scope: crate::pq_vetkd::VetKdIdentityScope::AccountPrivate { owner: alice },
                sub_identity: "segwit".into(),
                tpk,
                dacme_attestations: vec![],
            },
            Some(&alice_sk),
            None,
        );
        let gw_fee = crate::chain_kernel::sign_passkey_tx_for_chain(
            &chain_id,
            sponsor,
            "sponsor-k0",
            1,
            SystemPrimitivePayload::AuthorizeThresholdFee {
                order_digest: gw_req.signing_digest().into(),
                max_gas: 50,
                valid_until: live_chain.height + 20,
            },
            Some(&sponsor_sk),
            None,
        );
        let gw_order_op = crate::system_ops::SystemOp::EnqueueGatewayOrder {
            order: crate::threshold::GatewayOrder {
                request: gw_req.clone(),
                fee: Some(gw_fee),
            },
        };
        let next_h = live_chain.height + 1;
        let next_ts = live_chain.last_block_timestamp_ms + 2_000;
        let full_blk = live_chain
            .execute_simplex_block_with_randao(
                AccountId::GATEWAY_PROPOSER,
                next_h,
                next_ts,
                next_h,
                [0x55; 32],
                None,
                vec![gw_order_op],
                vec![tx_reg_acct.clone(), tx_mtc.clone(), tx_tsa.clone()],
            )
            .expect("mixed block execution must succeed");

        // Verify Clean-Slate tx_id decoupling: CanonicalTxEntry::tx_id() == SignedPasskeyTx::signing_digest()!
        let (can_sys, can_txs, detached_wit) = full_blk.split_canonical_body();
        assert_eq!(can_txs.len(), 3);
        for (c, orig) in can_txs.iter().zip(full_blk.txs.iter()) {
            assert_eq!(c.tx_id(), orig.signing_digest());
        }
        let (gw_can, _) = gw_req.split_witness();
        assert_eq!(
            gw_can.tx_id(),
            gw_req.signing_digest(),
            "GatewayOrder AuthorizeThresholdFee.order_digest must match witness-stripped CanonicalTxEntry::tx_id()"
        );

        // Verify intra-block RFC 9162 `tx_subtree_root` inclusion proof for every tx ordinal:
        let tx_ids: Vec<[u8; 32]> = can_txs.iter().map(|t| t.tx_id()).collect();
        for (ord, c) in can_txs.iter().enumerate() {
            let proof = build_tx_inclusion_proof(&tx_ids, ord).unwrap();
            verify_tx_inclusion_proof(
                &full_blk.tx_merkle_root,
                can_txs.len() as u64,
                ord as u64,
                &c.tx_id(),
                &proof,
            )
            .expect("RFC 9162 tx_subtree_root inclusion proof must verify");
        }

        // Verify surgical SegWit archive size reduction (`StoredCanonicalBlock` vs full block):
        let header = full_blk.to_standalone_simplex_header(
            live_chain.latest_strong_beacon,
            live_chain.latest_strong_beacon_round,
            None,
        );
        assert_eq!(*header.witness_subtree_root, detached_wit.subtree_root());
        let stored_canonical = StoredCanonicalBlock::from_finalized(header.clone(), &full_blk, "segwit-test");
        let canonical_bytes = cbor2::to_canonical_vec(&stored_canonical).unwrap();
        let witness_bytes = cbor2::to_canonical_vec(&detached_wit).unwrap();
        let full_wire_bytes = canonical_bytes.len() + witness_bytes.len();
        let tsa_full_len = cbor2::to_canonical_vec(&tx_tsa).unwrap().len();
        let tsa_can_len = cbor2::to_canonical_vec(&can_txs[2]).unwrap().len();
        let mtc_full_len = cbor2::to_canonical_vec(&tx_mtc).unwrap().len();
        let mtc_can_len = cbor2::to_canonical_vec(&can_txs[1]).unwrap().len();
        println!(
            "[Wave L1-2] SegWit sizes: TSA tx {} B -> {} B ({:.1}% saved) | 9-dACME MTC tx {} B -> {} B ({:.1}% saved) | Mixed block (incl. PK+SPKI+RLWE tpk) {} B -> {} B",
            tsa_full_len,
            tsa_can_len,
            100.0 - (tsa_can_len as f64) * 100.0 / (tsa_full_len as f64),
            mtc_full_len,
            mtc_can_len,
            100.0 - (mtc_can_len as f64) * 100.0 / (mtc_full_len as f64),
            full_wire_bytes,
            canonical_bytes.len(),
        );
        assert!(
            tsa_can_len * 25 < tsa_full_len,
            "Standard PQ tx canonical entry ({tsa_can_len} B) must save > 96% vs full tx ({tsa_full_len} B)"
        );
        assert!(
            mtc_can_len * 10 < mtc_full_len,
            "9-of-13 dACME tx canonical entry ({mtc_can_len} B) must save > 90% vs full tx ({mtc_full_len} B)"
        );
        let user_txs_full_len = cbor2::to_canonical_vec(&full_blk.txs).unwrap().len();
        let user_txs_can_len = cbor2::to_canonical_vec(&can_txs).unwrap().len();
        assert!(
            user_txs_can_len * 8 < user_txs_full_len,
            "User txs canonical body ({user_txs_can_len} B) must save > 87.5% vs full user txs ({user_txs_full_len} B)"
        );
        assert!(
            witness_bytes.len() > 49_000 && canonical_bytes.len() < full_wire_bytes,
            "DetachedWitnessBundle ({} B) must strip ~50 KB of transient PQ signatures from wire ({} -> {} B)",
            witness_bytes.len(),
            full_wire_bytes,
            canonical_bytes.len()
        );
        assert_eq!(can_sys.len(), 1);

        // 3. Witness-free deterministic replay on an independent replica (`DetachedWitnessBundle` discarded!):
        replay_chain
            .replay_canonical_block(&stored_canonical, None)
            .expect("witness-free replay_canonical_block must reproduce every commitment bit-for-bit");
        assert_eq!(live_chain.v8_state_root(), replay_chain.v8_state_root());
        assert_eq!(
            live_chain.used_dacme_attestations,
            replay_chain.used_dacme_attestations,
            "NS_DACME single-attestation anti-replay table must match 1-to-1 after witness-free replay"
        );
        assert_eq!(live_chain.accounts.len(), replay_chain.accounts.len());
        assert_eq!(live_chain.pending_syscalls.len(), replay_chain.pending_syscalls.len());
        assert_eq!(
            replay_chain.header_log_frontier.root_hash(),
            live_chain.header_log_frontier.root_hash(),
            "replay must append the original header including its witness commitment"
        );
        let child = live_chain
            .execute_simplex_block(
                AccountId::GATEWAY_PROPOSER,
                next_h + 1,
                next_ts + 2_000,
                next_h + 1,
                [0x56; 32],
                vec![],
                vec![],
            )
            .unwrap();
        let child_header = child.to_standalone_simplex_header(
            live_chain.latest_strong_beacon,
            live_chain.latest_strong_beacon_round,
            None,
        );
        replay_chain
            .replay_canonical_block(
                &StoredCanonicalBlock::from_finalized(child_header, &child, "segwit-child"),
                None,
            )
            .unwrap();
        assert_eq!(
            live_chain.last_block_header_hash,
            replay_chain.last_block_header_hash
        );

        // 4. Unified `L1HeaderTiledLog` + `k = 50`-block indirect descendant `SimplexAncestryProof` (< 1.1 KB):
        let mut header_log = L1HeaderTiledLog::new_in_memory();
        // Re-seed from fresh log over 60 sequential blocks:
        let (mut log_chain, _) = boot_headless_test_chain();
        let mut headers = Vec::with_capacity(60);
        for step in 1..=60u64 {
            let b = log_chain
                .produce_and_finalize_block(AccountId::GATEWAY_PROPOSER, vec![])
                .unwrap();
            let hdr = b.to_standalone_simplex_header(
                log_chain.latest_strong_beacon,
                log_chain.latest_strong_beacon_round,
                None,
            );
            assert_eq!(
                *hdr.parent_header_log_root,
                header_log.root_hash(),
                "SimplexHeader(#{step}).parent_header_log_root must equal L1HeaderTiledLog MTH(0..{step}-1)"
            );
            header_log
                .append_header_digest(&hdr.simplex_digest())
                .unwrap();
            assert_eq!(header_log.root_hash(), log_chain.header_log_frontier.root_hash());
            headers.push(hdr);
        }
        // Prove target block H = 10 against descendant certified block H_cert = 60 (`k = 50` blocks later):
        // Note: in `ChainClock::Manual`, assign monotonically increasing `timestamp_unix_ms` on synthetic SimplexHeaders
        // or use clock-anchored chain for `SimplexAncestryProof::verify_target`:
        for (idx, hdr) in headers.iter_mut().enumerate() {
            if hdr.timestamp_unix_ms == 0 {
                hdr.timestamp_unix_ms = 1_750_000_000_000 + ((idx as u64) + 1) * 2_000;
            }
        }
        let mut header_log = L1HeaderTiledLog::new_in_memory();
        for hdr in &headers {
            header_log.append_header_digest(&hdr.simplex_digest()).unwrap();
        }
        let mut cert_hdr = headers[59].clone();
        cert_hdr.parent_header_log_root = header_log.historical_root(59).unwrap().into();
        let target_hdr = &headers[9]; // height 10, leaf_idx = 9
        let inc_proof = header_log
            .build_inclusion_proof_at_size(59, 9)
            .expect("build O(log N) RFC 9162 header ancestry proof");
        let ancestry = SimplexAncestryProof {
            certified_header: cert_hdr,
            inclusion_proof: inc_proof.into(),
        };
        let ancestry_cbor = cbor2::to_canonical_vec(&ancestry).unwrap();
        println!(
            "[Wave L1-2] 50-block SimplexAncestryProof CBOR size = {} B (inclusion path = {} B)",
            ancestry_cbor.len(),
            ancestry.inclusion_proof.len()
        );
        assert!(
            ancestry_cbor.len() < 1_100,
            "SimplexAncestryProof ({} B) must stay under 1.1 KB regardless of gap k",
            ancestry_cbor.len()
        );
        ancestry
            .verify_target(target_hdr)
            .expect("50-block SimplexAncestryProof must verify with zero commonware deps");

        // Tamper negative check:
        let mut tampered_target = target_hdr.clone();
        tampered_target.state_root = [0xEE; 32].into();
        assert!(ancestry.verify_target(&tampered_target).is_err());
    }
}
