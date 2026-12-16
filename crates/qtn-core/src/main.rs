use fips204::{ml_dsa_44, ml_dsa_65};
use fips204::traits::{KeyGen, SerDes};
use p256::ecdsa::SigningKey as P256SigningKey;
use qtn_core::acme_server::{
    start_gateway_with_config, start_networked_qtn_acme_cluster, GatewayConfig,
};
use qtn_core::chain_kernel::{
    compute_kernel_vetkd_scope, derive_account_id, sign_passkey_tx, verify_finalized_block,
    CosePasskeyAlg, PasskeyCredential, SystemPrimitivePayload, ThresholdSyscallReceipt,
    ACCOUNT_STAKE_BOND_UQTN, MICRO_QTN,
};
use qtn_core::mtc_plants::{
    assemble_landmark_relative_mtc_x509_der, assemble_standalone_mtc_x509_der,
    build_unsigned_mtc_ca_certificate_der, sign_cosigned_subtree_mldsa44, verify_mtc_certificate,
    CosignedSubtree, MtcAuthMode, MtcCaCertificateParams, MtcCaTrack, MtcCosignerPolicy,
    MtcCosignerSigAlg, MtcCosignature, MtcLogEntry, MtcVerifierContext, TbsCertLogEntryParams,
    TrustAnchorId, TrustedCosignerKey, DER_ALG_ID_ML_DSA_65, MTC_MIN_SERIAL, QTN_DEFAULT_PEN,
    TRACK_A_MAX_SERIAL,
};
use qtn_core::pki_chain::{DAcmeReplicaAttestation, QuantumTrustPkiBlockchain};
use qtn_core::pq_vetkd::{
    client_decrypt_with_vetkd_share, generate_transport_keypair, pq_vetkd_encrypt,
};
use qtn_core::ring::os_seeded_rng;
use qtn_core::system_ops::SystemOp;
use qtn_core::time_util::{unix_now_secs, x509_now_utc};
use qtn_core::x509::{encode_spki_ml_dsa_65, to_pem, DistinguishedName};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

fn keygen_ml_dsa_65(rng: &mut impl RngExt) -> (ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey) {
    let mut xi = [0u8; 32];
    rng.fill(&mut xi);
    ml_dsa_65::KG::keygen_from_seed(&xi)
}

fn export_quantumtrust_webpki_and_mtc_artifacts() {
    let mut rng = os_seeded_rng();
    let mut pki = QuantumTrustPkiBlockchain::genesis(&mut rng);

    let (active_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let active_pk = active_pk_obj.into_bytes();
    let active_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&active_pk)).into();

    // Sign cryptographic ML-DSA-65 dACME attestations for EVERY requested DNS SAN!
    let mut active_atts = Vec::new();
    for dom in ["mail.dmsg.net", "pki.quantumtrust.network"] {
        for id in 1..=11u32 {
            active_atts.push(pki.ica_apac.sign_dacme_attestation(id, dom, active_spki_hash));
        }
    }

    let leaf_active = pki
        .issue_end_entity_cert(
            None, // CA/B BR §7.1 126-bit random serial
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "mail.dmsg.net".into(),
            },
            active_pk,
            vec!["mail.dmsg.net".into(), "pki.quantumtrust.network".into()],
            &active_atts,
            &mut rng,
        )
        .unwrap();

    let (rev_pk_obj, _) = keygen_ml_dsa_65(&mut rng);
    let rev_pk = rev_pk_obj.into_bytes();
    let rev_spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&rev_pk)).into();
    let rev_atts: Vec<_> = (1..=10u32)
        .map(|id| {
            pki.ica_apac
                .sign_dacme_attestation(id, "edge-old.dmsg.net", rev_spki_hash)
        })
        .collect();

    let leaf_revoked = pki
        .issue_end_entity_cert(
            None,
            DistinguishedName {
                country: String::new(),
                organization: String::new(),
                common_name: "edge-old.dmsg.net".into(),
            },
            rev_pk,
            vec!["edge-old.dmsg.net".into()],
            &rev_atts,
            &mut rng,
        )
        .unwrap();

    let rev_utc = x509_now_utc();
    let crl_der = pki
        .revoke_and_issue_crl(&leaf_revoked.serial_be, 1, &rev_utc)
        .unwrap();

    // Issue standard IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`) Track A (`<PEN>.1`)
    // unsigned RFC 9925 CA Trust Anchor + Standalone MTC + 0-signature Landmark-Relative MTC:
    let now_unix = unix_now_secs();
    let track_a = MtcCaTrack::TrackAPublicWebPki;
    let ca_id = track_a.ca_id(QTN_DEFAULT_PEN);
    let mut ca_seed = [0u8; 32];
    rng.fill(&mut ca_seed);
    let (ca_pk, ca_sk) = ml_dsa_44::KG::keygen_from_seed(&ca_seed);
    let ca_der = build_unsigned_mtc_ca_certificate_der(&MtcCaCertificateParams {
        ca_id: ca_id.clone(),
        cosigner_alg: MtcCosignerSigAlg::MlDsa44,
        cosigner_public_key: ca_pk.into_bytes().to_vec(),
        serial_number: 1,
        not_before_unix: now_unix.saturating_sub(86_400),
        not_after_unix: now_unix + 365 * 86_400,
        min_serial: MTC_MIN_SERIAL,
        max_serial: TRACK_A_MAX_SERIAL,
    })
    .expect("build unsigned MTC CA cert");
    let mut m1_seed = [0u8; 32];
    let mut m2_seed = [0u8; 32];
    rng.fill(&mut m1_seed);
    rng.fill(&mut m2_seed);
    let (m1_pk, m1_sk) = ml_dsa_44::KG::keygen_from_seed(&m1_seed);
    let (m2_pk, m2_sk) = ml_dsa_44::KG::keygen_from_seed(&m2_seed);
    let m1_id = TrustAnchorId::from_arc_list(&[56_556, 1]).unwrap();
    let m2_id = TrustAnchorId::from_arc_list(&[56_557, 1]).unwrap();
    let active_spki_der = encode_spki_ml_dsa_65(&active_pk);
    let tbs_entry = (TbsCertLogEntryParams {
        issuer_ca_id: ca_id.clone(),
        track: track_a,
        not_before_unix: now_unix.saturating_sub(60),
        not_after_unix: now_unix + 7 * 86_400 - 61,
        common_name: "mail.dmsg.net".into(),
        dns_sans: vec!["mail.dmsg.net".into(), "pki.quantumtrust.network".into()],
        ip_sans: vec![],
        uri_sans: vec![],
        email_sans: vec![],
        spki_alg_tlv: DER_ALG_ID_ML_DSA_65.to_vec(),
        spki_sha256: active_spki_hash,
        subject_key_id: None,
        authority_key_id: None,
        aia_ca_issuers_url: None,
    })
    .encode_entry()
    .expect("encode MTC log entry");
    let (log_no, idx, _serial_u64) = pki
        .cert_registry
        .append_mtc_entry(track_a, &MtcLogEntry::new_tbs_cert(tbs_entry.clone()), pki.height)
        .expect("append MTC entry");
    let mtc_cp = pki
        .cert_registry
        .mtc_logs
        .current_log_mut(track_a)
        .mint_checkpoint(now_unix, |sub: &CosignedSubtree| {
            let mut out = Vec::with_capacity(3);
            for (cid, sk) in [(&ca_id, &ca_sk), (&m1_id, &m1_sk), (&m2_id, &m2_sk)] {
                let mut target = sub.clone();
                target.cosigner_id = cid.clone();
                let sig = sign_cosigned_subtree_mldsa44(sk, &target)?;
                out.push(MtcCosignature {
                    cosigner_id: cid.clone(),
                    signature: sig.into(),
                });
            }
            Ok(out)
        })
        .expect("mint MTC checkpoint");
    let (cov_sub, cov_sigs) = mtc_cp.covering_for_index(idx).unwrap();
    let inc_proof = pki
        .cert_registry
        .mtc_logs
        .current_log(track_a)
        .build_inclusion_proof(cov_sub.start, cov_sub.end, idx)
        .unwrap();
    let standalone_mtc_der = assemble_standalone_mtc_x509_der(
        &tbs_entry,
        Vec::new(),
        log_no,
        idx,
        &active_spki_der,
        cov_sub.start,
        cov_sub.end,
        inc_proof,
        cov_sigs.to_vec(),
    )
    .expect("assemble Standalone MTC");
    let mirrors = vec![
        TrustedCosignerKey {
            cosigner_id: m1_id,
            operator_org_id: "mirror-eu-1.example".into(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: m1_pk.into_bytes().to_vec(),
        },
        TrustedCosignerKey {
            cosigner_id: m2_id,
            operator_org_id: "mirror-us-1.example".into(),
            is_ca_cosigner: false,
            sig_alg: MtcCosignerSigAlg::MlDsa44,
            public_key_bytes: m2_pk.into_bytes().to_vec(),
        },
    ];
    let ctx_standalone = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track_a,
        MtcCosignerPolicy::track_a_cqrp(),
        track_a.default_max_lifetime_secs(),
        mirrors.clone(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let _lm_rec = pki
        .cert_registry
        .mtc_logs
        .current_log_mut(track_a)
        .allocate_landmark(now_unix, 47 * 86_400, &ctx_standalone)
        .unwrap()
        .unwrap();
    let (_, lm_sub) = pki
        .cert_registry
        .mtc_logs
        .current_log(track_a)
        .landmarks
        .select_landmark_subtree_for_index(idx)
        .unwrap();
    let lm_inc = pki
        .cert_registry
        .mtc_logs
        .current_log(track_a)
        .build_inclusion_proof(lm_sub.start, lm_sub.end, idx)
        .unwrap();
    let landmark_mtc_der = assemble_landmark_relative_mtc_x509_der(
        &tbs_entry,
        Vec::new(),
        log_no,
        idx,
        &active_spki_der,
        lm_sub.start,
        lm_sub.end,
        lm_inc,
    )
    .expect("assemble 0-signature Landmark-Relative MTC");

    let v_sa = verify_mtc_certificate(&standalone_mtc_der, &ctx_standalone, now_unix).unwrap();
    assert!(matches!(v_sa.auth_mode, MtcAuthMode::StandaloneCosigned { .. }));

    let active_lms = pki
        .cert_registry
        .mtc_logs
        .current_log(track_a)
        .landmarks
        .active_trusted_subtrees(now_unix);
    let ctx_lm = MtcVerifierContext::from_ca_certificate_der(
        &ca_der,
        track_a,
        MtcCosignerPolicy::track_a_cqrp(),
        track_a.default_max_lifetime_secs(),
        mirrors,
        active_lms,
        Vec::new(),
    )
    .unwrap();
    let v_lm = verify_mtc_certificate(&landmark_mtc_der, &ctx_lm, now_unix).unwrap();
    assert!(matches!(v_lm.auth_mode, MtcAuthMode::LandmarkRelative { .. }));
    let mtc_cbor = cbor2::to_canonical_vec(&mtc_cp).unwrap();

    fs::create_dir_all("certs_out").unwrap();
    fs::write("certs_out/root_ca.der", &pki.root_cert_der).unwrap();
    fs::write(
        "certs_out/root_ca.pem",
        to_pem("CERTIFICATE", &pki.root_cert_der),
    )
    .unwrap();
    fs::write("certs_out/ica_apac.der", &pki.ica_cert_der).unwrap();
    fs::write(
        "certs_out/ica_apac.pem",
        to_pem("CERTIFICATE", &pki.ica_cert_der),
    )
    .unwrap();
    fs::write("certs_out/leaf_dmsg.der", &leaf_active.cert_der).unwrap();
    fs::write(
        "certs_out/leaf_dmsg.pem",
        to_pem("CERTIFICATE", &leaf_active.cert_der),
    )
    .unwrap();
    fs::write("certs_out/leaf_revoked.der", &leaf_revoked.cert_der).unwrap();
    fs::write(
        "certs_out/leaf_revoked.pem",
        to_pem("CERTIFICATE", &leaf_revoked.cert_der),
    )
    .unwrap();
    fs::write("certs_out/ica_apac.crl.der", &crl_der).unwrap();
    fs::write("certs_out/ica_apac.crl.pem", to_pem("X509 CRL", &crl_der)).unwrap();
    fs::write("certs_out/mtc_track_a_ca.der", &ca_der).unwrap();
    fs::write("certs_out/mtc_track_a_ca.pem", to_pem("CERTIFICATE", &ca_der)).unwrap();
    fs::write("certs_out/mtc_standalone.der", &standalone_mtc_der).unwrap();
    fs::write(
        "certs_out/mtc_standalone.pem",
        to_pem("CERTIFICATE", &standalone_mtc_der),
    )
    .unwrap();
    fs::write("certs_out/mtc_landmark.der", &landmark_mtc_der).unwrap();
    fs::write(
        "certs_out/mtc_landmark.pem",
        to_pem("CERTIFICATE", &landmark_mtc_der),
    )
    .unwrap();
    fs::write("certs_out/mtc_checkpoint.cbor", &mtc_cbor).unwrap();

    println!(
        "[IETF PLANTS MTC Track A Certified] Log={} | Standalone={} B | LandmarkRelative={} B (0 sigs) | CheckpointCBOR={} B",
        log_no,
        standalone_mtc_der.len(),
        landmark_mtc_der.len(),
        mtc_cbor.len(),
    );
}

fn run_quantumtrust_v4_simulation() {
    println!("==========================================================================================");
    println!(" QuantumTrust Network (qtn-core v0.5.0 — Devnet Prototype, NOT for production)");
    println!(" Domain: quantumtrust.network · GitHub: github.com/quantumtrust-network/qtn");
    println!(" Features: PoS-BFT · CBOR/COSE (RFC 8949/9052/9964) · >=128b PQ · ZK-vetKD · Dynamic UTC");
    println!("==========================================================================================\n");

    export_quantumtrust_webpki_and_mtc_artifacts();

    let mut rng = os_seeded_rng();
    let (_addr, shared_st) = start_networked_qtn_acme_cluster("127.0.0.1:0", 18881);
    let mut chain = shared_st.lock().unwrap().detach_chain_for_test();

    // Provision 13 L1 PoS multi-vantage dACME validator ML-DSA-65 signing keys
    let mut attestor_sks = BTreeMap::new();
    let mut attestor_pks = BTreeMap::new();
    for id in 1..=13u32 {
        let (pk, sk) = keygen_ml_dsa_65(&mut rng);
        attestor_pks.insert(id, pk.into_bytes());
        attestor_sks.insert(id, sk);
    }
    chain.dacme_attestor_pks = attestor_pks;

    // Real NIST P-256 (COSE -7 / ES256) legacy Passkey for Alice (canonical 33 B compressed SEC1)
    let mut p256_bytes = [0u8; 32];
    rng.fill(&mut p256_bytes);
    let alice_p256_sk = P256SigningKey::from_slice(&p256_bytes).unwrap();
    let alice_p256_vk_sec1 = alice_p256_sk
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .to_vec();
    let alice_id = derive_account_id(CosePasskeyAlg::Es256Classical, &alice_p256_vk_sec1, 0);
    let (alice_pq_pk, alice_pq_sk) = keygen_ml_dsa_65(&mut rng);

    let alice_init_cred = PasskeyCredential {
        cred_id: "alice-iphone-es256".into(),
        alg: CosePasskeyAlg::Es256Classical,
        public_key_bytes: alice_p256_vk_sec1.into(),
    };
    let alice_cose_key_len = alice_init_cred.to_cose_key_cbor().unwrap().len();
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: alice_id,
            add_bond_uqtn: 25 * MICRO_QTN, // Self-bonded PoS stake (does not mint free Gas under pure BME)
            add_liquid_uqtn: 5 * MICRO_QTN, // Liquid QTN to burn into prepaid Gas
            credential: alice_init_cred,
            derivation_nonce: 0,
            pq_lock: false,
        })
        .unwrap();

    let (ent_pk, ent_sk) = keygen_ml_dsa_65(&mut rng);
    let ent_pk_bytes = ent_pk.into_bytes();
    let enterprise_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &ent_pk_bytes, 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: enterprise_id,
            add_bond_uqtn: 50 * MICRO_QTN, // Self-bonded PoS stake
            add_liquid_uqtn: 10 * MICRO_QTN, // Liquid QTN to burn into prepaid Gas & transfers
            credential: PasskeyCredential {
                cred_id: "cdn-hsm-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: ent_pk_bytes.to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();

    let (val_pk, _) = keygen_ml_dsa_65(&mut rng);
    let val_pk_bytes = val_pk.into_bytes();
    let validator_id = derive_account_id(CosePasskeyAlg::MlDsa65PostQuantum, &val_pk_bytes, 0);
    chain
        .apply_system_op(SystemOp::RegisterAccount {
            account: validator_id,
            add_bond_uqtn: 1_000 * MICRO_QTN, // Active PoS validator bond
            add_liquid_uqtn: 0,
            credential: PasskeyCredential {
                cred_id: "val-pos-cose49".into(),
                alg: CosePasskeyAlg::MlDsa65PostQuantum,
                public_key_bytes: val_pk_bytes.to_vec().into(),
            },
            derivation_nonce: 0,
            pq_lock: true,
        })
        .unwrap();

    let sealed_ct = pq_vetkd_encrypt(
        &chain.vetkd_mpk,
        &compute_kernel_vetkd_scope("timelock-seal"),
        "unlock_height:5",
        b"WinningSealedBid:88800_QTN_for_quantumtrust.network",
        &mut rng,
    );
    let (alice_tpk, alice_tsk) = generate_transport_keypair(&mut rng);

    let mint_rate = chain.next_block_gas_mint_rate_uqtn();
    let mut b3_txs = vec![
        // Zero-soft-lock bootstrap: Alice has 0 Gas and auto-mints the 1 Gas tx fee inline!
        sign_passkey_tx(
            alice_id,
            "alice-iphone-es256",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: alice_id,
                gas_amount: 60,
                max_burn_uqtn: 61 * mint_rate,
            },
            None,
            Some(&alice_p256_sk),
        ),
        sign_passkey_tx(
            alice_id,
            "alice-iphone-es256",
            2,
            SystemPrimitivePayload::RotateOrAddPasskey {
                new_cred: PasskeyCredential {
                    cred_id: "alice-passkey-cose49".into(),
                    alg: CosePasskeyAlg::MlDsa65PostQuantum,
                    public_key_bytes: alice_pq_pk.into_bytes().to_vec().into(),
                },
                enable_pq_lock: true,
            },
            None,
            Some(&alice_p256_sk),
        ),
        sign_passkey_tx(
            enterprise_id,
            "cdn-hsm-cose49",
            1,
            SystemPrimitivePayload::BurnQtnForGas {
                recipient: enterprise_id,
                gas_amount: 370,
                max_burn_uqtn: 371 * mint_rate,
            },
            Some(&ent_sk),
            None,
        ),
    ];
    for k in 1..=3u64 {
        let dom = format!("node-{}.dmsg.net", k);
        let (sub_pk, _) = keygen_ml_dsa_65(&mut rng);
        let sub_pk_bytes = sub_pk.into_bytes();
        let spki_hash: [u8; 32] = Sha256::digest(encode_spki_ml_dsa_65(&sub_pk_bytes)).into();
        let atts: Vec<_> = (1..=9u32)
            .map(|id| {
                DAcmeReplicaAttestation::sign_bound(
                    id,
                    dom.clone(),
                    true,
                    true,
                    spki_hash,
                    enterprise_id,
                    chain.height,
                    chain.height + 100,
                    k,
                    &attestor_sks[&id],
                )
            })
            .collect();
        b3_txs.push(sign_passkey_tx(
            enterprise_id,
            "cdn-hsm-cose49",
            k + 1,
            SystemPrimitivePayload::RequestThresholdX509Cert {
                profile: qtn_core::x509::CertProfile::EndEntityTlsServer,
                uri_sans: vec![],
                email_sans: vec![],
                common_name: dom.clone(),
                dns_sans: vec![dom],
                subject_pk: sub_pk_bytes.into(),
                dacme_attestations: atts,
                shortlived: false,
            },
            Some(&ent_sk),
            None,
        ));
    }

    let t_b3 = Instant::now();
    let blk3 = chain
        .produce_and_finalize_block(validator_id, b3_txs)
        .unwrap();
    let b3_ms = t_b3.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk3, None, &chain.fast_consensus.pk).unwrap();

    let t_b4 = Instant::now();
    let blk4 = chain
        .produce_and_finalize_block(validator_id, vec![])
        .unwrap();
    let b4_ms = t_b4.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk4, Some(&blk3), &chain.fast_consensus.pk).unwrap();

    let tx_unlock = sign_passkey_tx(
        alice_id,
        "alice-passkey-cose49",
        3,
        SystemPrimitivePayload::CallTimelockDerive {
            unlock_height: 5,
            ciphertext: sealed_ct.clone(),
            tpk: alice_tpk,
        },
        Some(&alice_pq_sk),
        None,
    );
    let t_b5 = Instant::now();
    let blk5 = chain
        .produce_and_finalize_block(validator_id, vec![tx_unlock])
        .unwrap();
    let b5_ms = t_b5.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk5, Some(&blk4), &chain.fast_consensus.pk).unwrap();

    let tx_xfer = sign_passkey_tx(
        enterprise_id,
        "cdn-hsm-cose49",
        5,
        SystemPrimitivePayload::TransferQtn {
            to: alice_id,
            amount_uqtn: 2 * MICRO_QTN,
        },
        Some(&ent_sk),
        None,
    );
    let t_b6 = Instant::now();
    let blk6 = chain
        .produce_and_finalize_block(validator_id, vec![tx_xfer])
        .unwrap();
    let b6_ms = t_b6.elapsed().as_secs_f64() * 1000.0;
    verify_finalized_block(&blk6, Some(&blk5), &chain.fast_consensus.pk).unwrap();

    for (blk, ms) in [
        (&blk3, b3_ms),
        (&blk4, b4_ms),
        (&blk5, b5_ms),
        (&blk6, b6_ms),
    ] {
        println!(
            "[Block #{}] PoS-BFT (stake={:.0} QTN, root={}..) + 43-of-64 (>=128b PQ) Finality in {:>6.1} ms",
            blk.height,
            blk.pos_seal.total_active_stake_uqtn as f64 / 1e6,
            &hex::encode(blk.block_state_root)[..10],
            ms
        );
        println!(
            "  Txs: {} | Gas: +{} minted / -{} used (rate={:.4}, floor={:.4} QTN/Gas) | Burned: {:.2} QTN | Val: +{:.2} | Signers: +{:.2} | Treas: +{:.2} | Ins: +{:.2} | Receipts: {}",
            blk.tx_count,
            blk.gas_minted,
            blk.gas_consumed,
            blk.gas_mint_rate_uqtn as f64 / 1e6,
            blk.reserve_rate_uqtn as f64 / 1e6,
            blk.burned_uqtn as f64 / 1e6,
            blk.validator_pool_uqtn as f64 / 1e6,
            blk.signer_pool_uqtn as f64 / 1e6,
            blk.treasury_pool_uqtn as f64 / 1e6,
            blk.insurance_pool_uqtn as f64 / 1e6,
            blk.delivered_receipts.len()
        );
    }

    let ThresholdSyscallReceipt::VetKdDerived {
        enforced_scope,
        aggregated_share,
        ..
    } = &blk6.delivered_receipts[0]
    else {
        panic!("expected timelock receipt in Block #6");
    };
    let decrypted_bid =
        client_decrypt_with_vetkd_share(&chain.vetkd_mpk, &alice_tsk, &sealed_ct, aggregated_share)
            .unwrap();

    println!("\n------------------------------------------------------------------------------------------");
    println!(" QuantumTrust v0.5.0 Sovereign PoS-BFT Ledger Audit (After Block #6 — Pure BME Gas)");
    println!("------------------------------------------------------------------------------------------");
    println!("  Alice ES256 COSE_Key CBOR     : {} B (RFC 9052 EC2 P-256)", alice_cose_key_len);
    println!("  Enforced System Syscall Scope : `{}` (ZK-proof verified)", enforced_scope);
    println!(
        "  Opened Block-#5 Sealed Bid    : \"{}\"",
        String::from_utf8_lossy(&decrypted_bid)
    );
    println!(
        "  Alice (`pq_lock=true`)        : Bond = {:.2} QTN | Liquid = {:.2} QTN | Gas = {} (minted={}, received={})",
        chain.accounts[&alice_id].locked_bond_uqtn as f64 / 1e6,
        chain.accounts[&alice_id].liquid_uqtn as f64 / 1e6,
        chain.accounts[&alice_id].total_gas(),
        chain.accounts[&alice_id].minted_gas,
        chain.accounts[&alice_id].received_gas,
    );
    println!(
        "  PoS L1 Validator Reward Pool  : {:.2} QTN (0% PoW electricity bleed)",
        chain.accounts[&validator_id].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  L2 9-of-13 Signer Pool        : {:.2} QTN",
        chain.accounts[&chain.signer_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  MTC-CT Archive & Cosign Pool  : {:.2} QTN",
        chain.accounts[&chain.archive_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  WebTrust / Audit Treasury     : {:.2} QTN (7% pool, 10% hard cap)",
        chain.accounts[&chain.treasury_pool_account].liquid_uqtn as f64 / 1e6
    );
    println!(
        "  PKI Insurance Pool (5% cap)   : {:.2} QTN (cap {:.2} QTN)",
        chain.accounts[&chain.insurance_pool_account].liquid_uqtn as f64 / 1e6,
        chain.insurance_pool_cap_uqtn() as f64 / 1e6
    );
    println!(
        "  Cumulative QTN Burned         : {:.2} QTN (100% pure-BME Gas mint burn + insurance overflow)",
        chain.cumulative_burned_uqtn as f64 / 1e6
    );
    println!(
        "  Gas Supply / Mint Rate        : {} unspent Gas | {:.4} QTN/Gas (r_reserve={:.4}, target={} Gas/window)",
        chain.total_gas_supply,
        chain.gas_rate.mint_rate_uqtn as f64 / 1e6,
        chain.gas_rate.reserve_rate_uqtn as f64 / 1e6,
        chain.gas_rate.target_gas_per_window,
    );
    println!("  ZK-vetKD Ciphertext (packed)  : {} B | AggShare (packed): {} B", sealed_ct.compact_wire_bytes(), aggregated_share.compact_wire_bytes());
    println!("  Min PoS Bond Reference        : {:.0} QTN (14-day cooldown; earns R_base, zero free Gas)", ACCOUNT_STAKE_BOND_UQTN as f64 / 1e6);
    println!("==========================================================================================");
}

fn print_usage() {
    println!(
        r#"QuantumTrust Network Node (`qtn-core` v0.5.0 — Devnet Prototype)

USAGE:
  qtn-core                              Run local PoS-BFT simulation & export certs_out/*
  qtn-core --serve --dev-single-host-direct-sign --dev [OPTIONS]   Start the isolated ACME and Chain RPC simulator
  qtn-core --serve <PORT> <HTTP01_PORT> --dev-single-host-direct-sign --dev [OPTIONS]
  qtn-core --help | -h                  Show this help message

SERVE OPTIONS (secure defaults: public-DNS HTTP-01 + SSRF guard, no faucet, no grants, no EAB keys):
  --bind <IP:PORT>              HTTP listen address (default: 127.0.0.1:18880)
  --public-url <URL>            External base URL behind TLS reverse proxy (e.g. https://acme.example)
  --dns-resolver <IP:PORT>      dns-01 TXT challenges + RFC 8659 CAA checks via this resolver
                                (CAA default in public mode: first nameserver in /etc/resolv.conf)
  --data-dir <PATH>             Enable atomic CBOR persistence (state.cbor, devnet_keys.cbor, wal/*.wal)
  --sponsor-eab <KID:SECRET>    Register an RFC 8555 EAB HMAC-SHA256 sponsor (repeatable)

LOCAL DEVELOPMENT ONLY (never on a network-reachable node; all single-host Root/ICA & vetKD keys derive from genesis_seed):
  --dev-single-host-direct-sign  Explicitly enable the isolated single-host development signer (requires --dev)
  --dev                         Acknowledge single-host dev simulation + enable --loopback-http01 --enable-faucet --auto-fund --devnet-sponsor
  --loopback-http01             Validate HTTP-01 against 127.0.0.1:<http01-port> for ANY domain
  --http01-port <PORT>          Loopback HTTP-01 challenge port (default: 18881)
  --enable-faucet               Enable the unauthenticated POST /chain/faucet endpoint
  --auto-fund                   ACME welcome grant (50 QTN + 1,000 Gas per new non-EAB account)
  --devnet-sponsor              Register the publicly known `devnet-sponsor-1` EAB secret
  (legacy no-ops kept for compatibility: --public-http01, --strict-billing, --no-faucet)

TIP: Use `qtn-cli --help` to manage Passkey keys, stake, submit CBOR/COSE txs, verify MTC & run vetKD."#
    );
}

fn parse_serve_config(args: &[String]) -> Result<GatewayConfig, String> {
    let mut cfg = GatewayConfig::default();
    let mut direct_sign = false;
    let mut dev_mode = false;
    let mut i = 0usize;
    // Support legacy positional shorthand: `--serve 18880 18881`
    if let Some(first) = args.first() {
        if !first.starts_with('-') {
            let acme_port: u16 = first
                .parse()
                .map_err(|_| format!("invalid positional acme_port '{}'", first))?;
            cfg.bind_addr = format!("127.0.0.1:{}", acme_port);
            i += 1;
            if let Some(second) = args.get(1) {
                if !second.starts_with('-') {
                    cfg.default_http01_port = second
                        .parse()
                        .map_err(|_| format!("invalid positional http01_port '{}'", second))?;
                    i += 1;
                }
            }
        }
    }
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                cfg.bind_addr = args.get(i).ok_or("--bind requires <IP:PORT>")?.clone();
            }
            "--public-url" => {
                i += 1;
                cfg.public_base_url = Some(args.get(i).ok_or("--public-url requires <URL>")?.clone());
            }
            "--http01-port" => {
                i += 1;
                let s = args.get(i).ok_or("--http01-port requires <PORT>")?;
                cfg.default_http01_port = s.parse().map_err(|_| format!("bad port '{}'", s))?;
            }
            "--public-http01" => cfg.allow_loopback_http01 = false,
            "--dev-single-host-direct-sign" => direct_sign = true,
            "--dev" => {
                dev_mode = true;
                cfg.enable_devnet_conveniences();
            }
            "--loopback-http01" => cfg.allow_loopback_http01 = true,
            "--enable-faucet" => cfg.devnet_faucet_enabled = true,
            "--auto-fund" => cfg.auto_fund_devnet_acme = true,
            "--devnet-sponsor" => cfg.enable_devnet_sponsor(),
            "--dns-resolver" => {
                i += 1;
                cfg.dns_resolver =
                    Some(args.get(i).ok_or("--dns-resolver requires <IP:PORT>")?.clone());
            }
            "--data-dir" => {
                i += 1;
                cfg.data_dir =
                    Some(PathBuf::from(args.get(i).ok_or("--data-dir requires <PATH>")?));
            }
            "--strict-billing" => cfg.auto_fund_devnet_acme = false,
            "--no-faucet" => cfg.devnet_faucet_enabled = false,
            "--sponsor-eab" => {
                i += 1;
                let pair = args.get(i).ok_or("--sponsor-eab requires <KID:SECRET>")?;
                let (kid, secret) = pair
                    .split_once(':')
                    .ok_or("--sponsor-eab format must be <KID:SECRET>")?;
                cfg.sponsor_eab_keys
                    .insert(kid.to_string(), secret.as_bytes().to_vec());
            }
            "--operator-token" => {
                i += 1;
                let tok = args
                    .get(i)
                    .ok_or("--operator-token requires <BEARER_TOKEN>")?
                    .clone();
                if tok.trim().is_empty() {
                    return Err("--operator-token must not be empty".into());
                }
                cfg.operator_bearer_token = Some(tok);
            }
            "--mtc-landmark-interval-secs" => {
                i += 1;
                let s = args
                    .get(i)
                    .ok_or("--mtc-landmark-interval-secs requires <SECS>")?;
                cfg.mtc_landmark_interval_secs = s
                    .parse()
                    .map_err(|_| format!("invalid --mtc-landmark-interval-secs '{}'", s))?;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown option '{}'", other)),
        }
        i += 1;
    }
    if !direct_sign || !dev_mode {
        return Err(
            "the single-host simulator requires BOTH --dev-single-host-direct-sign AND --dev \
             (all single-host Root/ICA ML-DSA-65 and PQ-vetKD keys derive from genesis_seed)"
                .into(),
        );
    }
    Ok(cfg)
}

#[test]
fn direct_sign_requires_a_standalone_option() {
    let flag = "--dev-single-host-direct-sign".to_owned();
    let dev = "--dev".to_owned();
    assert!(parse_serve_config(&[]).is_err());
    assert!(parse_serve_config(&[dev.clone()]).is_err());
    // X-02: --dev-single-host-direct-sign alone MUST fail closed without --dev!
    assert!(parse_serve_config(&[flag.clone()]).is_err());
    assert!(parse_serve_config(&["--data-dir".to_owned(), flag.clone()]).is_err());
    let dev_cfg = parse_serve_config(&[flag.clone(), dev.clone()]).unwrap();
    assert!(
        dev_cfg.dev_simulation_acknowledged
            && dev_cfg.devnet_faucet_enabled
            && dev_cfg.allow_loopback_http01
    );
    let strict_cfg = parse_serve_config(&[
        flag,
        dev,
        "--public-http01".to_owned(),
        "--no-faucet".to_owned(),
        "--strict-billing".to_owned(),
    ])
    .unwrap();
    assert!(
        strict_cfg.dev_simulation_acknowledged
            && !strict_cfg.devnet_faucet_enabled
            && !strict_cfg.allow_loopback_http01
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 && (args[1] == "--help" || args[1] == "-h") {
        print_usage();
        return;
    }
    if args.len() >= 2 && (args[1] == "--version" || args[1] == "-V") {
        println!("qtn-core {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.len() >= 2 && args[1] == "--serve" {
        let cfg = match parse_serve_config(&args[2..]) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error: {}\nRun `qtn-core --help` for usage.", e);
                std::process::exit(2);
            }
        };
        let persisted = cfg
            .data_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "in-memory (ephemeral)".to_string());
        let dns_info = cfg
            .dns_resolver
            .clone()
            .unwrap_or_else(|| "disabled".to_string());
        let http01_mode = if cfg.allow_loopback_http01 {
            format!("loopback 127.0.0.1:{}", cfg.default_http01_port)
        } else {
            "public DNS port 80 (private-IP SSRF blocked)".to_string()
        };
        let billing_mode = if cfg.auto_fund_devnet_acme {
            "devnet-welcome-grant (real Gas/QTN burn active)"
        } else {
            "strict (requires funded account or EAB sponsor)"
        };
        let insecure = cfg.insecure_dev_features();
        if !insecure.is_empty() {
            eprintln!("[qtn-core] WARNING: insecure local-development features enabled:");
            for f in &insecure {
                eprintln!("[qtn-core]   - {}", f);
            }
            if cfg.is_network_exposed() {
                eprintln!(
                    "[qtn-core] WARNING: this node is network-exposed (bind {} / public URL {:?}); \
                     anyone who can reach it can abuse the features above!",
                    cfg.bind_addr, cfg.public_base_url
                );
            }
        }
        let (bound_addr, shared_state, _shutdown) = match start_gateway_with_config(cfg) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Failed to start qtn-core cluster: {}", e);
                std::process::exit(1);
            }
        };
        let (base_url, height, mtc_win) = {
            let st = shared_state.lock().unwrap();
            (st.base_url.clone(), st.chain.height, st.mtc_window_id)
        };
        println!("==========================================================================================");
        println!(" QuantumTrust Network Cluster v0.5.0 (Devnet Prototype — NOT for production)");
        println!(" Listen URL    : http://{} (external base: {})", bound_addr, base_url);
        println!(" Chain State   : height=#{} | MTC window=#{} | storage={}", height, mtc_win, persisted);
        println!(" Challenges    : http-01 ({}) | dns-01 ({})", http01_mode, dns_info);
        println!(" Billing Mode  : {}", billing_mode);
        println!(" Endpoints     : /acme/directory · /chain/status · /pki/status · /metrics");
        println!("==========================================================================================");
        loop {
            thread::sleep(Duration::from_secs(3600));
        }
    }

    run_quantumtrust_v4_simulation();
}
