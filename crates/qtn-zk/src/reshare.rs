//! High-level Plonky3 KoalaBear + LogUp prover and verifier entry points for:
//! 1. **Phase 1 Dealing (`ReshareDealAir`)** — dual-modulus (`ML-DSA-65` mod `q` and `PQ-vetKD` mod `Q_C`).
//! 2. **Phase 3 Accumulation (`ReshareAccAir`)** — dual-modulus Lagrange accumulation verification.
//! 3. **On-Demand Signing Dispute (`SignDisputeAir`)** — `ML-DSA-65` negacyclic share-opening proof.

use crate::field_ext::{
    build_deal_weights_fq6, build_deal_weights_qc, compute_negacyclic_quotient, lagrange_weights_at,
    Fq6, FsChallengeStream, VETKD_NUM_CHALLENGES,
};
use crate::mldsa_air::{
    prove_mldsa_linear_relation_v3_johnson, prove_mldsa_linear_relation_with_id_johnson,
    verify_mldsa_linear_relation_v3_johnson, verify_mldsa_linear_relation_with_id_johnson,
    MlDsaBlockWitness, MlDsaPublicStatement,
};
use crate::poseidon::{
    bytes_to_digest, compute_poseidon_commitment, compute_statement_digest,
    nonce_commitment_header, share_commitment_header, sign_blind_commitment_header,
    sign_quot_commitment_header, sign_v_commitment_header, subshare_commitment_header,
    ShareProfile, StatementBlockMeta, MLDSA_COEFFS, MLDSA_NUM_POLYS, Q_MLDSA, Q_VETKD,
};
use crate::stark_config::{
    ZkStarkProofV3, AIR_ID_RESHARE_ACC, AIR_ID_RESHARE_DEAL, AIR_ID_SIGN_DISPUTE,
};
use crate::vetkd_air::{
    prove_vetkd_linear_relation_with_id_johnson, qc_triple_to_limbs,
    verify_vetkd_linear_relation_with_id_johnson, VetKdBlockWitness, VetKdPublicStatement,
};
use cbor2::Cbor;
use serde_bytes::ByteArray;
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Canonical V3 RFC 8949 CBOR wire envelope for `SignDisputeAir` proofs (zero double-`postcard`).
///
/// The prover commits to the negacyclic wraparound quotient `Q_wrap` in `quot_commitment` BEFORE
/// Fiat-Shamir challenges `(alpha, gamma)` are derived, ensuring zero adaptive-witness malleability
/// and zero secret-share leakage.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SignDisputeProofV3 {
    #[cbor(key = 1)]
    pub quot_commitment: ByteArray<32>,
    #[cbor(key = 2)]
    pub stark_proof: ZkStarkProofV3,
}

/// Public inputs for verifying a Phase 1 dealing proof (`ReshareDealAir`).
#[derive(Clone, Debug)]
pub struct ReshareDealStatement<'a> {
    pub rotation_id: [u8; 32],
    pub key_slot_tag: u8,
    pub profile: ShareProfile,
    pub old_epoch: u64,
    pub target_epoch: u64,
    pub dealer_id: u32,
    pub target_threshold: usize,
    pub old_commitment: &'a [u8; 32],
    pub subshare_commitments: &'a BTreeMap<u32, [u8; 32]>,
}

/// Private witness for generating a Phase 1 dealing proof (`ReshareDealAir`).
pub struct ReshareDealWitness<'a> {
    pub old_share: &'a [u64],
    pub old_salt: &'a [u8; 32],
    pub subshares: &'a BTreeMap<u32, (Vec<u64>, [u8; 32])>,
}

/// Public inputs for verifying a Phase 3 accumulation proof (`ReshareAccAir`).
#[derive(Clone, Debug)]
pub struct ReshareAccStatement<'a> {
    pub rotation_id: [u8; 32],
    pub key_slot_tag: u8,
    pub profile: ShareProfile,
    pub target_epoch: u64,
    pub receiver_id: u32,
    pub qualified_subshare_commitments: &'a BTreeMap<u32, [u8; 32]>,
    pub new_share_commitment: &'a [u8; 32],
}

/// Private witness for generating a Phase 3 accumulation proof (`ReshareAccAir`).
pub struct ReshareAccWitness<'a> {
    pub qualified_subshares: &'a BTreeMap<u32, (Vec<u64>, [u8; 32])>,
    pub new_share: &'a [u64],
    pub new_salt: &'a [u8; 32],
}

/// Public inputs for verifying an on-demand `SignDisputeAir` proof for one disputed `(bundle_id, slot_idx)`.
#[derive(Clone, Debug)]
pub struct SignDisputeStatement<'a> {
    pub key_slot_tag: u8,
    pub epoch: u64,
    pub bundle_id: u64,
    pub node_id: u32,
    pub slot_idx: u32,
    pub c_prime: &'a [u64; 256],
    pub v_pub: &'a [u64],
    pub share_commitment: &'a [u8; 32],
    pub nonce_commitment: &'a [u8; 32],
}

/// Private witness for generating a `SignDisputeAir` proof.
pub struct SignDisputeWitness<'a> {
    pub share_coeffs: &'a [u64],
    pub share_salt: &'a [u8; 32],
    pub nonce_coeffs: &'a [u64],
    pub nonce_salt: &'a [u8; 32],
    pub quot_salt: &'a [u8; 32],
}

fn deal_fs_seed(stmt: &ReshareDealStatement<'_>) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-ZK-RESHARE-DEAL-FS-V3-KB|");
    h.update(stmt.rotation_id);
    h.update([stmt.key_slot_tag]);
    h.update(stmt.old_epoch.to_be_bytes());
    h.update(stmt.target_epoch.to_be_bytes());
    h.update(stmt.dealer_id.to_be_bytes());
    h.update((stmt.target_threshold as u32).to_be_bytes());
    h.update((stmt.subshare_commitments.len() as u32).to_be_bytes());
    h.update(stmt.old_commitment);
    for (&recv_id, comm) in stmt.subshare_commitments {
        h.update(recv_id.to_be_bytes());
        h.update(comm);
    }
    h.finalize().into()
}

fn acc_fs_seed(stmt: &ReshareAccStatement<'_>) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-ZK-RESHARE-ACC-FS-V3-KB|");
    h.update(stmt.rotation_id);
    h.update([stmt.key_slot_tag]);
    h.update(stmt.target_epoch.to_be_bytes());
    h.update(stmt.receiver_id.to_be_bytes());
    h.update((stmt.qualified_subshare_commitments.len() as u32).to_be_bytes());
    for (&dealer_id, comm) in stmt.qualified_subshare_commitments {
        h.update(dealer_id.to_be_bytes());
        h.update(comm);
    }
    h.update(stmt.new_share_commitment);
    h.finalize().into()
}

fn sign_dispute_fs_seed(stmt: &SignDisputeStatement<'_>, quot_commitment: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-ZK-SIGN-DISPUTE-FS-V3-KB|");
    h.update([stmt.key_slot_tag]);
    h.update(stmt.epoch.to_be_bytes());
    h.update(stmt.bundle_id.to_be_bytes());
    h.update(stmt.node_id.to_be_bytes());
    h.update(stmt.slot_idx.to_be_bytes());
    h.update(stmt.share_commitment);
    h.update(stmt.nonce_commitment);
    h.update(quot_commitment);
    for &c in stmt.c_prime {
        h.update(c.to_le_bytes());
    }
    for &v in stmt.v_pub {
        h.update(v.to_le_bytes());
    }
    h.finalize().into()
}

fn validate_sorted_target_ids(ids: &[u32], threshold: usize) -> Result<(), String> {
    if threshold < 2 || threshold > ids.len() {
        return Err("INVALID_DEAL_THRESHOLD".into());
    }
    for (idx, &id) in ids.iter().enumerate() {
        if id == 0 || id > crate::poseidon::MAX_HEADER_NODE_ID {
            return Err("TARGET_ID_OUT_OF_HEADER_RANGE".into());
        }
        if idx > 0 && ids[idx - 1] >= id {
            return Err("UNSORTED_OR_DUPLICATE_TARGET_IDS".into());
        }
    }
    Ok(())
}

fn prepare_deal_mldsa(
    stmt: &ReshareDealStatement<'_>,
) -> Result<(Vec<StatementBlockMeta>, MlDsaPublicStatement, Vec<u32>), String> {
    let target_ids: Vec<u32> = stmt.subshare_commitments.keys().copied().collect();
    validate_sorted_target_ids(&target_ids, stmt.target_threshold)?;

    let mut fs = FsChallengeStream::from_seed(deal_fs_seed(stmt));
    let alpha = fs.sample_fq6();
    let gamma = fs.sample_fq6();
    let weights = build_deal_weights_fq6(stmt.target_threshold, &target_ids, &mut fs)?;

    let mut metas = Vec::with_capacity(target_ids.len() + 1);
    metas.push(StatementBlockMeta {
        header: share_commitment_header(
            stmt.key_slot_tag,
            ShareProfile::MlDsa65,
            stmt.old_epoch,
            stmt.dealer_id,
        )?,
        commitment: bytes_to_digest(stmt.old_commitment)?,
        weight: weights[0].to_koalabear(),
    });
    for (idx, &recv_id) in target_ids.iter().enumerate() {
        metas.push(StatementBlockMeta {
            header: subshare_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::MlDsa65,
                stmt.target_epoch,
                stmt.dealer_id,
                recv_id,
            )?,
            commitment: bytes_to_digest(&stmt.subshare_commitments[&recv_id])?,
            weight: weights[1 + idx].to_koalabear(),
        });
    }
    let stmt_digest = compute_statement_digest(&metas);
    let pub_stmt = MlDsaPublicStatement {
        num_blocks: metas.len(),
        stmt_digest,
        target_grand_sum: Fq6::ZERO,
        alpha,
        gamma,
    };
    Ok((metas, pub_stmt, target_ids))
}

fn prepare_deal_vetkd(
    stmt: &ReshareDealStatement<'_>,
) -> Result<(Vec<StatementBlockMeta>, VetKdPublicStatement, Vec<u32>), String> {
    let target_ids: Vec<u32> = stmt.subshare_commitments.keys().copied().collect();
    validate_sorted_target_ids(&target_ids, stmt.target_threshold)?;

    let mut fs = FsChallengeStream::from_seed(deal_fs_seed(stmt));
    let alphas = [
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
    ];
    let gammas = [
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
    ];
    let weights = build_deal_weights_qc(stmt.target_threshold, &target_ids, &mut fs)?;

    let mut metas = Vec::with_capacity(target_ids.len() + 1);
    metas.push(StatementBlockMeta {
        header: share_commitment_header(
            stmt.key_slot_tag,
            ShareProfile::VetKd,
            stmt.old_epoch,
            stmt.dealer_id,
        )?,
        commitment: bytes_to_digest(stmt.old_commitment)?,
        weight: qc_triple_to_limbs(weights[0]),
    });
    for (idx, &recv_id) in target_ids.iter().enumerate() {
        metas.push(StatementBlockMeta {
            header: subshare_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::VetKd,
                stmt.target_epoch,
                stmt.dealer_id,
                recv_id,
            )?,
            commitment: bytes_to_digest(&stmt.subshare_commitments[&recv_id])?,
            weight: qc_triple_to_limbs(weights[1 + idx]),
        });
    }
    let stmt_digest = compute_statement_digest(&metas);
    let pub_stmt = VetKdPublicStatement {
        num_blocks: metas.len(),
        stmt_digest,
        target_grand_sum: [0; VETKD_NUM_CHALLENGES],
        alphas,
        gammas,
    };
    Ok((metas, pub_stmt, target_ids))
}

/// Generates a zero-knowledge Plonky3 `ReshareDealAir` proof (for `ML-DSA-65` or `PQ-vetKD`).
pub fn prove_reshare_deal(
    stmt: &ReshareDealStatement<'_>,
    witness: &ReshareDealWitness<'_>,
) -> Result<Vec<u8>, String> {
    match stmt.profile {
        ShareProfile::MlDsa65 => {
            let (metas, pub_stmt, target_ids) = prepare_deal_mldsa(stmt)?;
            let mut blocks = Vec::with_capacity(metas.len());
            blocks.push(MlDsaBlockWitness {
                meta: metas[0],
                coeffs: witness.old_share.to_vec(),
                salt: *witness.old_salt,
            });
            for (idx, &recv_id) in target_ids.iter().enumerate() {
                let (coeffs, salt) = witness
                    .subshares
                    .get(&recv_id)
                    .ok_or_else(|| format!("MISSING_SUBSHARE_WITNESS: receiver {}", recv_id))?;
                blocks.push(MlDsaBlockWitness {
                    meta: metas[1 + idx],
                    coeffs: coeffs.clone(),
                    salt: *salt,
                });
            }
            prove_mldsa_linear_relation_with_id_johnson(AIR_ID_RESHARE_DEAL, &blocks, &pub_stmt)
        }
        ShareProfile::VetKd => {
            let (metas, pub_stmt, target_ids) = prepare_deal_vetkd(stmt)?;
            let mut blocks = Vec::with_capacity(metas.len());
            blocks.push(VetKdBlockWitness {
                meta: metas[0],
                coeffs: witness.old_share.to_vec(),
                salt: *witness.old_salt,
            });
            for (idx, &recv_id) in target_ids.iter().enumerate() {
                let (coeffs, salt) = witness
                    .subshares
                    .get(&recv_id)
                    .ok_or_else(|| format!("MISSING_SUBSHARE_WITNESS: receiver {}", recv_id))?;
                blocks.push(VetKdBlockWitness {
                    meta: metas[1 + idx],
                    coeffs: coeffs.clone(),
                    salt: *salt,
                });
            }
            prove_vetkd_linear_relation_with_id_johnson(AIR_ID_RESHARE_DEAL, &blocks, &pub_stmt)
        }
    }
}

/// Verifies a serialized Plonky3 `ReshareDealAir` proof (for `ML-DSA-65` or `PQ-vetKD`).
pub fn verify_reshare_deal(
    stmt: &ReshareDealStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    match stmt.profile {
        ShareProfile::MlDsa65 => {
            let (_, pub_stmt, _) = prepare_deal_mldsa(stmt)?;
            verify_mldsa_linear_relation_with_id_johnson(AIR_ID_RESHARE_DEAL, proof_bytes, &pub_stmt)
        }
        ShareProfile::VetKd => {
            let (_, pub_stmt, _) = prepare_deal_vetkd(stmt)?;
            verify_vetkd_linear_relation_with_id_johnson(AIR_ID_RESHARE_DEAL, proof_bytes, &pub_stmt)
        }
    }
}

fn prepare_acc_mldsa(
    stmt: &ReshareAccStatement<'_>,
) -> Result<(Vec<StatementBlockMeta>, MlDsaPublicStatement, Vec<u32>), String> {
    let dealer_ids: Vec<u32> = stmt.qualified_subshare_commitments.keys().copied().collect();
    if dealer_ids.len() < 2 {
        return Err("INVALID_QUALIFIED_DEALER_SET".into());
    }
    let lambdas = lagrange_weights_at(&dealer_ids, 0, Q_MLDSA)?;
    let mut fs = FsChallengeStream::from_seed(acc_fs_seed(stmt));
    let alpha = fs.sample_fq6();
    let gamma = fs.sample_fq6();

    let mut metas = Vec::with_capacity(dealer_ids.len() + 1);
    for (idx, &dealer_id) in dealer_ids.iter().enumerate() {
        metas.push(StatementBlockMeta {
            header: subshare_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::MlDsa65,
                stmt.target_epoch,
                dealer_id,
                stmt.receiver_id,
            )?,
            commitment: bytes_to_digest(&stmt.qualified_subshare_commitments[&dealer_id])?,
            weight: Fq6::from_base(lambdas[idx]).to_koalabear(),
        });
    }
    metas.push(StatementBlockMeta {
        header: share_commitment_header(
            stmt.key_slot_tag,
            ShareProfile::MlDsa65,
            stmt.target_epoch,
            stmt.receiver_id,
        )?,
        commitment: bytes_to_digest(stmt.new_share_commitment)?,
        weight: Fq6::from_base(Q_MLDSA - 1).to_koalabear(),
    });

    let stmt_digest = compute_statement_digest(&metas);
    let pub_stmt = MlDsaPublicStatement {
        num_blocks: metas.len(),
        stmt_digest,
        target_grand_sum: Fq6::ZERO,
        alpha,
        gamma,
    };
    Ok((metas, pub_stmt, dealer_ids))
}

fn prepare_acc_vetkd(
    stmt: &ReshareAccStatement<'_>,
) -> Result<(Vec<StatementBlockMeta>, VetKdPublicStatement, Vec<u32>), String> {
    let dealer_ids: Vec<u32> = stmt.qualified_subshare_commitments.keys().copied().collect();
    if dealer_ids.len() < 2 {
        return Err("INVALID_QUALIFIED_DEALER_SET".into());
    }
    let lambdas = lagrange_weights_at(&dealer_ids, 0, Q_VETKD)?;
    let mut fs = FsChallengeStream::from_seed(acc_fs_seed(stmt));
    let alphas = [
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
    ];
    let gammas = [
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
        fs.sample_qc_nonzero(),
    ];

    let mut metas = Vec::with_capacity(dealer_ids.len() + 1);
    for (idx, &dealer_id) in dealer_ids.iter().enumerate() {
        metas.push(StatementBlockMeta {
            header: subshare_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::VetKd,
                stmt.target_epoch,
                dealer_id,
                stmt.receiver_id,
            )?,
            commitment: bytes_to_digest(&stmt.qualified_subshare_commitments[&dealer_id])?,
            weight: qc_triple_to_limbs([lambdas[idx]; VETKD_NUM_CHALLENGES]),
        });
    }
    metas.push(StatementBlockMeta {
        header: share_commitment_header(
            stmt.key_slot_tag,
            ShareProfile::VetKd,
            stmt.target_epoch,
            stmt.receiver_id,
        )?,
        commitment: bytes_to_digest(stmt.new_share_commitment)?,
        weight: qc_triple_to_limbs([Q_VETKD - 1; VETKD_NUM_CHALLENGES]),
    });

    let stmt_digest = compute_statement_digest(&metas);
    let pub_stmt = VetKdPublicStatement {
        num_blocks: metas.len(),
        stmt_digest,
        target_grand_sum: [0; VETKD_NUM_CHALLENGES],
        alphas,
        gammas,
    };
    Ok((metas, pub_stmt, dealer_ids))
}

/// Generates a zero-knowledge Plonky3 `ReshareAccAir` proof (for `ML-DSA-65` or `PQ-vetKD`).
pub fn prove_reshare_accumulate(
    stmt: &ReshareAccStatement<'_>,
    witness: &ReshareAccWitness<'_>,
) -> Result<Vec<u8>, String> {
    match stmt.profile {
        ShareProfile::MlDsa65 => {
            let (metas, pub_stmt, dealer_ids) = prepare_acc_mldsa(stmt)?;
            let mut blocks = Vec::with_capacity(metas.len());
            for (idx, &dealer_id) in dealer_ids.iter().enumerate() {
                let (coeffs, salt) = witness
                    .qualified_subshares
                    .get(&dealer_id)
                    .ok_or_else(|| format!("MISSING_QUALIFIED_SUBSHARE: dealer {}", dealer_id))?;
                blocks.push(MlDsaBlockWitness {
                    meta: metas[idx],
                    coeffs: coeffs.clone(),
                    salt: *salt,
                });
            }
            blocks.push(MlDsaBlockWitness {
                meta: *metas.last().unwrap(),
                coeffs: witness.new_share.to_vec(),
                salt: *witness.new_salt,
            });
            prove_mldsa_linear_relation_with_id_johnson(AIR_ID_RESHARE_ACC, &blocks, &pub_stmt)
        }
        ShareProfile::VetKd => {
            let (metas, pub_stmt, dealer_ids) = prepare_acc_vetkd(stmt)?;
            let mut blocks = Vec::with_capacity(metas.len());
            for (idx, &dealer_id) in dealer_ids.iter().enumerate() {
                let (coeffs, salt) = witness
                    .qualified_subshares
                    .get(&dealer_id)
                    .ok_or_else(|| format!("MISSING_QUALIFIED_SUBSHARE: dealer {}", dealer_id))?;
                blocks.push(VetKdBlockWitness {
                    meta: metas[idx],
                    coeffs: coeffs.clone(),
                    salt: *salt,
                });
            }
            blocks.push(VetKdBlockWitness {
                meta: *metas.last().unwrap(),
                coeffs: witness.new_share.to_vec(),
                salt: *witness.new_salt,
            });
            prove_vetkd_linear_relation_with_id_johnson(AIR_ID_RESHARE_ACC, &blocks, &pub_stmt)
        }
    }
}

/// Verifies a serialized Plonky3 `ReshareAccAir` proof (for `ML-DSA-65` or `PQ-vetKD`).
pub fn verify_reshare_accumulate(
    stmt: &ReshareAccStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    match stmt.profile {
        ShareProfile::MlDsa65 => {
            let (_, pub_stmt, _) = prepare_acc_mldsa(stmt)?;
            verify_mldsa_linear_relation_with_id_johnson(AIR_ID_RESHARE_ACC, proof_bytes, &pub_stmt)
        }
        ShareProfile::VetKd => {
            let (_, pub_stmt, _) = prepare_acc_vetkd(stmt)?;
            verify_vetkd_linear_relation_with_id_johnson(AIR_ID_RESHARE_ACC, proof_bytes, &pub_stmt)
        }
    }
}

fn prepare_sign_dispute(
    stmt: &SignDisputeStatement<'_>,
    quot_commitment: &[u8; 32],
) -> Result<(Vec<StatementBlockMeta>, MlDsaPublicStatement), String> {
    if stmt.v_pub.len() != MLDSA_COEFFS {
        return Err("INVALID_SIGN_DISPUTE_V_PUB_LEN".into());
    }
    if stmt.c_prime.iter().any(|&c| c >= Q_MLDSA) || stmt.v_pub.iter().any(|&v| v >= Q_MLDSA) {
        return Err("NON_CANONICAL_SIGN_DISPUTE_PUBLIC_INPUT".into());
    }
    let mut fs = FsChallengeStream::from_seed(sign_dispute_fs_seed(stmt, quot_commitment));
    let alpha = fs.sample_fq6();
    let gamma = fs.sample_fq6();

    let (w_s, w_y, w_q) = Fq6::eval_sign_dispute_weights(stmt.c_prime, alpha);
    let target_grand_sum = w_y.mul(Fq6::eval_mldsa_share(stmt.v_pub, alpha, gamma));

    let metas = vec![
        StatementBlockMeta {
            header: share_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::MlDsa65,
                stmt.epoch,
                stmt.node_id,
            )?,
            commitment: bytes_to_digest(stmt.share_commitment)?,
            weight: w_s.to_koalabear(),
        },
        StatementBlockMeta {
            header: nonce_commitment_header(
                stmt.key_slot_tag,
                stmt.bundle_id,
                stmt.node_id,
                stmt.slot_idx,
            )?,
            commitment: bytes_to_digest(stmt.nonce_commitment)?,
            weight: w_y.to_koalabear(),
        },
        StatementBlockMeta {
            header: sign_quot_commitment_header(
                stmt.key_slot_tag,
                stmt.bundle_id,
                stmt.node_id,
                stmt.slot_idx,
            )?,
            commitment: bytes_to_digest(quot_commitment)?,
            weight: w_q.to_koalabear(),
        },
    ];
    let stmt_digest = compute_statement_digest(&metas);
    let pub_stmt = MlDsaPublicStatement {
        num_blocks: 3,
        stmt_digest,
        target_grand_sum,
        alpha,
        gamma,
    };
    Ok((metas, pub_stmt))
}

/// Generates an on-demand zero-knowledge Plonky3 `SignDisputeAir` proof proving that a replica's
/// opened partial response `v_pub = z_i - mask_{z,i}` equals `y_i + lambda_i * (c * s_{1,i})
/// mod (X^256 + 1, q)` for its committed share `C_i^(e)` and committed nonce `Y_i^(b,s)`.
pub fn prove_sign_dispute(
    stmt: &SignDisputeStatement<'_>,
    witness: &SignDisputeWitness<'_>,
) -> Result<Vec<u8>, String> {
    if witness.share_coeffs.len() != MLDSA_COEFFS || witness.nonce_coeffs.len() != MLDSA_COEFFS {
        return Err("INVALID_SIGN_DISPUTE_WITNESS_LEN".into());
    }
    if stmt.v_pub.len() != MLDSA_COEFFS {
        return Err("INVALID_SIGN_DISPUTE_V_PUB_LEN".into());
    }
    let mut quot_coeffs = Vec::with_capacity(MLDSA_COEFFS);
    for l in 0..MLDSA_NUM_POLYS {
        let s_poly: [u64; 256] = witness.share_coeffs[l * 256..(l + 1) * 256]
            .try_into()
            .unwrap();
        let y_poly: [u64; 256] = witness.nonce_coeffs[l * 256..(l + 1) * 256]
            .try_into()
            .unwrap();
        let v_poly: [u64; 256] = stmt.v_pub[l * 256..(l + 1) * 256].try_into().unwrap();
        let q_poly = compute_negacyclic_quotient(stmt.c_prime, &s_poly, &y_poly, &v_poly)?;
        quot_coeffs.extend_from_slice(&q_poly);
    }
    let quot_hdr = sign_quot_commitment_header(
        stmt.key_slot_tag,
        stmt.bundle_id,
        stmt.node_id,
        stmt.slot_idx,
    )?;
    let quot_commitment = compute_poseidon_commitment(
        quot_hdr,
        &quot_coeffs,
        ShareProfile::MlDsa65,
        witness.quot_salt,
    )?;
    let (metas, pub_stmt) = prepare_sign_dispute(stmt, &quot_commitment)?;
    let blocks = vec![
        MlDsaBlockWitness {
            meta: metas[0],
            coeffs: witness.share_coeffs.to_vec(),
            salt: *witness.share_salt,
        },
        MlDsaBlockWitness {
            meta: metas[1],
            coeffs: witness.nonce_coeffs.to_vec(),
            salt: *witness.nonce_salt,
        },
        MlDsaBlockWitness {
            meta: metas[2],
            coeffs: quot_coeffs.clone(),
            salt: *witness.quot_salt,
        },
    ];
    quot_coeffs.zeroize();
    let stark_proof =
        prove_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &blocks, &pub_stmt)?;
    let env = SignDisputeProofV3 {
        quot_commitment: ByteArray::new(quot_commitment),
        stark_proof,
    };
    cbor2::to_canonical_vec(&env).map_err(|e| format!("SIGN_DISPUTE_ENCODE_FAILED: {e}"))
}

/// Verifies a serialized `SignDisputeAir` proof envelope.
pub fn verify_sign_dispute(
    stmt: &SignDisputeStatement<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let env: SignDisputeProofV3 =
        crate::threshold::decode(proof_bytes, crate::threshold::MAX_PROOF)
            .map_err(|e| format!("SIGN_DISPUTE_DECODE_FAILED: {e}"))?;
    let (_, pub_stmt) = prepare_sign_dispute(stmt, &env.quot_commitment)?;
    verify_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &env.stark_proof, &pub_stmt)
}

/// Zero-`z`-leakage V4 `SignDisputeAir` proof envelope (`TS-02`).
///
/// Unlike `SignDisputeProofV3` (which accepted plaintext `v_pub` in the public statement),
/// `ZkSignDisputeProofV4` keeps `v_i = y_i + c' * s_{1,i} mod (X^256 + 1, q)` inside hiding
/// Poseidon2 commitment `V_i^(b,s)` (`0` coefficients of `v_i`, `y_i`, or `z` revealed):
/// 1. `relation_proof` (`4` committed blocks: `C_i^(e)`, `Y_i^(b,s)`, `V_i^(b,s)`, `Q_i^(b,s)`):
///    proves `w_s * E(s_{1,i}) + w_y * E(y_i) - w_y * E(v_i) + w_q * E(q_wrap) == 0` in `F_{q^6}`.
/// 2. `eval_proof` (`2` committed blocks: `V_i^(b,s)`, `B_i^(b,s)` at post-commitment committee
///    coin `(alpha_d, gamma_d, rho_d)`): proves `E_{alpha_d, gamma_d}(v_i) + rho_d * E_{alpha_d, gamma_d}(b_i) == blinded_eval`,
///    where `b_i` is a fresh one-time uniform mask in `F_q^1280` so `blinded_eval` is exact uniform over `F_{q^6}`.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ZkSignDisputeProofV4 {
    #[cbor(key = 1)]
    pub quot_commitment: ByteArray<32>,
    #[cbor(key = 2)]
    pub relation_proof: ZkStarkProofV3,
    #[cbor(key = 3)]
    pub eval_proof: ZkStarkProofV3,
}

/// Zero-`z`-leakage public inputs for `ZkSignDisputeProofV4` (`TS-02`: zero `v_pub` / `z` polynomials).
#[derive(Clone, Debug)]
pub struct ZkSignDisputeStatementV4<'a> {
    pub key_slot_tag: u8,
    pub epoch: u64,
    pub bundle_id: u64,
    pub node_id: u32,
    pub slot_idx: u32,
    pub c_prime: &'a [u64; 256],
    pub share_commitment: &'a [u8; 32],
    pub nonce_commitment: &'a [u8; 32],
    pub v_commitment: &'a [u8; 32],
    pub blind_commitment: &'a [u8; 32],
    pub alpha_d: Fq6,
    pub gamma_d: Fq6,
    pub rho_d: Fq6,
    pub blinded_eval: Fq6,
}

/// Private witness for generating a zero-`z`-leakage `ZkSignDisputeProofV4` (`TS-02`).
pub struct ZkSignDisputeWitnessV4<'a> {
    pub share_coeffs: &'a [u64],
    pub share_salt: &'a [u8; 32],
    pub nonce_coeffs: &'a [u64],
    pub nonce_salt: &'a [u8; 32],
    pub v_coeffs: &'a [u64],
    pub v_salt: &'a [u8; 32],
    pub blind_coeffs: &'a [u64],
    pub blind_salt: &'a [u8; 32],
    pub quot_salt: &'a [u8; 32],
}

fn validate_canonical_fq6(val: Fq6, require_nonzero: bool) -> Result<(), String> {
    if val.0.iter().any(|&c| c >= Q_MLDSA) {
        return Err("NON_CANONICAL_FQ6_PUBLIC_INPUT".into());
    }
    if require_nonzero && val == Fq6::ZERO {
        return Err("ZERO_FQ6_CHALLENGE_REJECTED".into());
    }
    Ok(())
}

fn zk_sign_dispute_v4_fs_seed(
    stmt: &ZkSignDisputeStatementV4<'_>,
    quot_commitment: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"QTN-ZK-SIGN-DISPUTE-FS-V4-ZERO-Z|");
    h.update([stmt.key_slot_tag]);
    h.update(stmt.epoch.to_be_bytes());
    h.update(stmt.bundle_id.to_be_bytes());
    h.update(stmt.node_id.to_be_bytes());
    h.update(stmt.slot_idx.to_be_bytes());
    h.update(stmt.share_commitment);
    h.update(stmt.nonce_commitment);
    h.update(stmt.v_commitment);
    h.update(stmt.blind_commitment);
    h.update(quot_commitment);
    for &c in stmt.c_prime {
        h.update(c.to_le_bytes());
    }
    h.finalize().into()
}

#[allow(clippy::type_complexity)]
fn prepare_zk_sign_dispute_v4(
    stmt: &ZkSignDisputeStatementV4<'_>,
    quot_commitment: &[u8; 32],
) -> Result<
    (
        Vec<StatementBlockMeta>,
        MlDsaPublicStatement,
        Vec<StatementBlockMeta>,
        MlDsaPublicStatement,
    ),
    String,
> {
    if stmt.c_prime.iter().any(|&c| c >= Q_MLDSA) {
        return Err("NON_CANONICAL_SIGN_DISPUTE_V4_CPRIME".into());
    }
    validate_canonical_fq6(stmt.alpha_d, true)?;
    validate_canonical_fq6(stmt.gamma_d, true)?;
    validate_canonical_fq6(stmt.rho_d, true)?;
    validate_canonical_fq6(stmt.blinded_eval, false)?;

    let mut fs = FsChallengeStream::from_seed(zk_sign_dispute_v4_fs_seed(stmt, quot_commitment));
    let alpha_fs = fs.sample_fq6();
    let gamma_fs = fs.sample_fq6();
    let (w_s, w_y, w_q) = Fq6::eval_sign_dispute_weights(stmt.c_prime, alpha_fs);
    let neg_w_y = w_y.neg();

    let v_hdr = sign_v_commitment_header(
        stmt.key_slot_tag,
        stmt.bundle_id,
        stmt.node_id,
        stmt.slot_idx,
    )?;
    let v_com_digest = bytes_to_digest(stmt.v_commitment)?;

    let rel_metas = vec![
        StatementBlockMeta {
            header: share_commitment_header(
                stmt.key_slot_tag,
                ShareProfile::MlDsa65,
                stmt.epoch,
                stmt.node_id,
            )?,
            commitment: bytes_to_digest(stmt.share_commitment)?,
            weight: w_s.to_koalabear(),
        },
        StatementBlockMeta {
            header: nonce_commitment_header(
                stmt.key_slot_tag,
                stmt.bundle_id,
                stmt.node_id,
                stmt.slot_idx,
            )?,
            commitment: bytes_to_digest(stmt.nonce_commitment)?,
            weight: w_y.to_koalabear(),
        },
        StatementBlockMeta {
            header: v_hdr,
            commitment: v_com_digest,
            weight: neg_w_y.to_koalabear(),
        },
        StatementBlockMeta {
            header: sign_quot_commitment_header(
                stmt.key_slot_tag,
                stmt.bundle_id,
                stmt.node_id,
                stmt.slot_idx,
            )?,
            commitment: bytes_to_digest(quot_commitment)?,
            weight: w_q.to_koalabear(),
        },
    ];
    let rel_stmt = MlDsaPublicStatement {
        num_blocks: 4,
        stmt_digest: compute_statement_digest(&rel_metas),
        target_grand_sum: Fq6::ZERO,
        alpha: alpha_fs,
        gamma: gamma_fs,
    };

    let eval_metas = vec![
        StatementBlockMeta {
            header: v_hdr,
            commitment: v_com_digest,
            weight: Fq6::ONE.to_koalabear(),
        },
        StatementBlockMeta {
            header: sign_blind_commitment_header(
                stmt.key_slot_tag,
                stmt.bundle_id,
                stmt.node_id,
                stmt.slot_idx,
            )?,
            commitment: bytes_to_digest(stmt.blind_commitment)?,
            weight: stmt.rho_d.to_koalabear(),
        },
    ];
    let eval_stmt = MlDsaPublicStatement {
        num_blocks: 2,
        stmt_digest: compute_statement_digest(&eval_metas),
        target_grand_sum: stmt.blinded_eval,
        alpha: stmt.alpha_d,
        gamma: stmt.gamma_d,
    };
    Ok((rel_metas, rel_stmt, eval_metas, eval_stmt))
}

/// Generates a zero-`z`-leakage `ZkSignDisputeProofV4` proof (`TS-02`) without revealing `v_i` or `z`.
pub fn prove_zk_sign_dispute_v4(
    stmt: &ZkSignDisputeStatementV4<'_>,
    witness: &ZkSignDisputeWitnessV4<'_>,
) -> Result<Vec<u8>, String> {
    if witness.share_coeffs.len() != MLDSA_COEFFS
        || witness.nonce_coeffs.len() != MLDSA_COEFFS
        || witness.v_coeffs.len() != MLDSA_COEFFS
        || witness.blind_coeffs.len() != MLDSA_COEFFS
    {
        return Err("INVALID_SIGN_DISPUTE_V4_WITNESS_LEN".into());
    }
    let mut quot_coeffs = Vec::with_capacity(MLDSA_COEFFS);
    for l in 0..MLDSA_NUM_POLYS {
        let s_poly: [u64; 256] = witness.share_coeffs[l * 256..(l + 1) * 256]
            .try_into()
            .unwrap();
        let y_poly: [u64; 256] = witness.nonce_coeffs[l * 256..(l + 1) * 256]
            .try_into()
            .unwrap();
        let v_poly: [u64; 256] = witness.v_coeffs[l * 256..(l + 1) * 256]
            .try_into()
            .unwrap();
        let q_poly = compute_negacyclic_quotient(stmt.c_prime, &s_poly, &y_poly, &v_poly)?;
        quot_coeffs.extend_from_slice(&q_poly);
    }
    let quot_hdr = sign_quot_commitment_header(
        stmt.key_slot_tag,
        stmt.bundle_id,
        stmt.node_id,
        stmt.slot_idx,
    )?;
    let quot_commitment = compute_poseidon_commitment(
        quot_hdr,
        &quot_coeffs,
        ShareProfile::MlDsa65,
        witness.quot_salt,
    )?;
    let (rel_metas, rel_stmt, eval_metas, eval_stmt) =
        prepare_zk_sign_dispute_v4(stmt, &quot_commitment)?;

    let rel_blocks = vec![
        MlDsaBlockWitness {
            meta: rel_metas[0],
            coeffs: witness.share_coeffs.to_vec(),
            salt: *witness.share_salt,
        },
        MlDsaBlockWitness {
            meta: rel_metas[1],
            coeffs: witness.nonce_coeffs.to_vec(),
            salt: *witness.nonce_salt,
        },
        MlDsaBlockWitness {
            meta: rel_metas[2],
            coeffs: witness.v_coeffs.to_vec(),
            salt: *witness.v_salt,
        },
        MlDsaBlockWitness {
            meta: rel_metas[3],
            coeffs: quot_coeffs.clone(),
            salt: *witness.quot_salt,
        },
    ];
    quot_coeffs.zeroize();
    let relation_proof =
        prove_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &rel_blocks, &rel_stmt)?;

    let eval_blocks = vec![
        MlDsaBlockWitness {
            meta: eval_metas[0],
            coeffs: witness.v_coeffs.to_vec(),
            salt: *witness.v_salt,
        },
        MlDsaBlockWitness {
            meta: eval_metas[1],
            coeffs: witness.blind_coeffs.to_vec(),
            salt: *witness.blind_salt,
        },
    ];
    let eval_proof =
        prove_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &eval_blocks, &eval_stmt)?;

    let env = ZkSignDisputeProofV4 {
        quot_commitment: ByteArray::new(quot_commitment),
        relation_proof,
        eval_proof,
    };
    cbor2::to_canonical_vec(&env).map_err(|e| format!("SIGN_DISPUTE_V4_ENCODE_FAILED: {e}"))
}

/// Verifies a serialized zero-`z`-leakage `ZkSignDisputeProofV4` envelope (`TS-02`, `ZK-01`).
pub fn verify_zk_sign_dispute_v4(
    stmt: &ZkSignDisputeStatementV4<'_>,
    proof_bytes: &[u8],
) -> Result<(), String> {
    if proof_bytes.is_empty() || proof_bytes.len() > crate::threshold::MAX_PROOF {
        return Err("invalid proof length".into());
    }
    let env: ZkSignDisputeProofV4 =
        crate::threshold::decode(proof_bytes, crate::threshold::MAX_PROOF)
            .map_err(|e| format!("SIGN_DISPUTE_V4_DECODE_FAILED: {e}"))?;
    let (_, rel_stmt, _, eval_stmt) = prepare_zk_sign_dispute_v4(stmt, &env.quot_commitment)?;
    verify_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &env.relation_proof, &rel_stmt)?;
    verify_mldsa_linear_relation_v3_johnson(AIR_ID_SIGN_DISPUTE, &env.eval_proof, &eval_stmt)
}
