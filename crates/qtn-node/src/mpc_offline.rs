//! Profile P2 Dealerless MPC Integration over Commonware `CH_MPC_OFFLINE` & Plonky3
//! `FinalityAggregateAir` Light-Client Checkpoints (`RFC-001` Milestone 4).
//!
//! Bridges [`qtn_mpc`] and [`qtn_zk::finality_air`] cleanly into the multi-host Commonware node
//! stack:
//! - [`SignedMpcOfflineEnvelope`]: `ML-DSA-65`-authenticated [`MpcOfflineWireMessage`] packets
//!   transmitted over [`crate::pq_transport::CH_MPC_OFFLINE`], bound to `(chain_id, channel = 7)`.
//! - `ProfileP2CommitteeRuntime`: In-process single-RNG simulation harness (`--mpc-self-test`,
//!   `TS-11`) exercising Profile P2 DKG, width-16 nonce preprocessing, private rejection signing,
//!   and `CH_MPC_OFFLINE` envelope framing. Distributed multi-host ceremonies execute via
//!   `qtn-signer --ceremony` (`ceremony_net`) and `qtn-signer --worker` (`signer_worker`).
//! - [`LightClientFinalityCheckpoint`]: Asynchronous light-client finality checkpoint compressing
//!   `43-of-64` validator WOTS-C signatures over a finalized Simplex block header into a compact
//!   `~88 KB` Plonky3 STARK (`~3 ms` verify).

use crate::consensus_node::FinalizedSimplexEntry;
use crate::mldsa_scheme::{MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature};
use crate::pq_transport::CH_MPC_OFFLINE;
use commonware_cryptography::{Signer as _, Verifier as _};
use qtn_core::ring::SIG_BYTES;
use qtn_core::shamir::NodeId;
#[cfg(any(test, feature = "simulation"))]
use qtn_core::signer::{CombinedThresholdSignature, ThresholdSignError};
#[cfg(any(test, feature = "simulation"))]
use qtn_core::stash::NonceSamplingMode;
use qtn_mpc::MpcOfflineWireMessage;
#[cfg(any(test, feature = "simulation"))]
use qtn_mpc::{
    mpc_sign_bundle_private, run_profile_p2_dkg, MpcPrivateRejectionReport, ProfileP2BundleOutput,
    ProfileP2DkgOutput, ProfileP2NoncePreprocessor,
};
use qtn_zk::{
    build_validator_merkle_tree, compute_finality_checkpoint_digest, find_target_sum_salt,
    prove_finality_aggregate, verify_finality_aggregate, wots_sign_checkpoint,
    FinalityCheckpointStatement, WotsCheckpointPublicKey, WotsCheckpointSecretKey,
    WotsCheckpointSignature,
};
#[cfg(any(test, feature = "simulation"))]
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
#[cfg(any(test, feature = "simulation"))]
use std::collections::BTreeMap;

/// Domain-separation namespace authenticating every `CH_MPC_OFFLINE` wire envelope.
pub const MPC_OFFLINE_SIG_NAMESPACE: &[u8] = b"QTN-CH-MPC-OFFLINE-V1";

/// Authenticated wire envelope sent across Commonware's `CH_MPC_OFFLINE` channel (`channel = 7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMpcOfflineEnvelope {
    pub chain_id: String,
    pub channel_id: u64,
    pub sender_node: NodeId,
    pub payload_bytes: ByteBuf,
    pub signature_bytes: ByteBuf,
}

impl SignedMpcOfflineEnvelope {
    fn signing_payload(chain_id: &str, channel_id: u64, sender_node: NodeId, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(chain_id.len() + payload.len() + 24);
        out.extend_from_slice(&(chain_id.len() as u32).to_be_bytes());
        out.extend_from_slice(chain_id.as_bytes());
        out.extend_from_slice(&channel_id.to_be_bytes());
        out.extend_from_slice(&sender_node.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    /// Encodes `msg` and signs it with the sender's persistent FIPS 204 `ML-DSA-65` identity key.
    pub fn seal(
        chain_id: &str,
        sender_node: NodeId,
        signer_key: &MlDsa65PrivateKey,
        msg: &MpcOfflineWireMessage,
    ) -> Result<Self, String> {
        let payload = msg.encode_wire()?;
        let to_sign = Self::signing_payload(chain_id, CH_MPC_OFFLINE, sender_node, &payload);
        let sig = signer_key.sign(MPC_OFFLINE_SIG_NAMESPACE, &to_sign);
        Ok(Self {
            chain_id: chain_id.to_string(),
            channel_id: CH_MPC_OFFLINE,
            sender_node,
            payload_bytes: ByteBuf::from(payload),
            signature_bytes: ByteBuf::from(sig.as_array().to_vec()),
        })
    }

    /// Verifies channel ID, chain ID, `ML-DSA-65` sender signature, and decodes the inner message.
    pub fn verify_and_decode(
        &self,
        expected_chain_id: &str,
        sender_pk: &MlDsa65PublicKey,
    ) -> Result<MpcOfflineWireMessage, String> {
        if self.channel_id != CH_MPC_OFFLINE {
            return Err(format!(
                "MPC_ENVELOPE_WRONG_CHANNEL: expected {}, got {}",
                CH_MPC_OFFLINE, self.channel_id
            ));
        }
        if self.chain_id != expected_chain_id {
            return Err(format!(
                "MPC_ENVELOPE_WRONG_CHAIN_ID: expected {}, got {}",
                expected_chain_id, self.chain_id
            ));
        }
        let raw_sig: [u8; SIG_BYTES] = self
            .signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "MPC_ENVELOPE_INVALID_SIG_LEN".to_string())?;
        let sig = MlDsa65Signature::from_bytes(raw_sig);
        let to_sign = Self::signing_payload(
            &self.chain_id,
            self.channel_id,
            self.sender_node,
            &self.payload_bytes,
        );
        if !sender_pk.verify(MPC_OFFLINE_SIG_NAMESPACE, &to_sign, &sig) {
            return Err("MPC_ENVELOPE_INVALID_MLDSA65_SIGNATURE".into());
        }
        MpcOfflineWireMessage::decode_wire(&self.payload_bytes)
    }
}

/// In-process single-RNG simulation harness for `--mpc-self-test` and `CH_MPC_OFFLINE` wire
/// envelope verification (`TS-11`; not used for multi-host production signing).
#[cfg(any(test, feature = "simulation"))]
pub struct ProfileP2CommitteeRuntime {
    pub chain_id: String,
    pub key_slot_tag: u8,
    pub dkg: ProfileP2DkgOutput,
    pub signer_keys: BTreeMap<NodeId, MlDsa65PrivateKey>,
    pub next_bundle_id: u64,
    pub next_session_id: u64,
}

#[cfg(any(test, feature = "simulation"))]
impl ProfileP2CommitteeRuntime {
    /// Bootstraps a fresh committee via dealerless Profile P2 DKG (`run_profile_p2_dkg`).
    pub fn bootstrap_dealerless<R: Rng>(
        chain_id: &str,
        key_id: &str,
        key_slot_tag: u8,
        threshold: usize,
        num_parties: usize,
        signer_keys: BTreeMap<NodeId, MlDsa65PrivateKey>,
        rng: &mut R,
    ) -> Result<Self, String> {
        if signer_keys.len() != num_parties {
            return Err(format!(
                "SIGNER_KEY_COUNT_MISMATCH: expected {}, got {}",
                num_parties,
                signer_keys.len()
            ));
        }
        let dkg = run_profile_p2_dkg(key_id, key_slot_tag, threshold, num_parties, rng)?;
        Ok(Self {
            chain_id: chain_id.to_string(),
            key_slot_tag,
            dkg,
            signer_keys,
            next_bundle_id: 1,
            next_session_id: 1,
        })
    }

    /// Generates one dealerless width-`bundle_width` pre-signature bundle and produces signed
    /// `CH_MPC_OFFLINE` `NonceSlotFinalized` envelopes for every slot & replica.
    pub fn preprocess_offline_bundle<R: Rng>(
        &mut self,
        bundle_width: usize,
        rng: &mut R,
    ) -> Result<(ProfileP2BundleOutput, Vec<SignedMpcOfflineEnvelope>), String> {
        let bundle_id = self.next_bundle_id;
        self.next_bundle_id = self
            .next_bundle_id
            .checked_add(1)
            .ok_or("MPC_BUNDLE_ID_OVERFLOW")?;
        let pre = ProfileP2NoncePreprocessor::new(self.key_slot_tag);
        let min_dealers =
            ((self.dkg.transcript.num_parties - self.dkg.transcript.threshold) + 1).max(2);
        let bundle = pre.generate_bundle_with_commitments(
            bundle_id,
            &self.dkg.transcript,
            bundle_width,
            NonceSamplingMode::MpcUniformDealerSum {
                num_dealers: min_dealers,
            },
            rng,
        )?;

        // Emit signed `NonceSlotFinalized` envelopes (publishing ONLY `w_1` and Poseidon2 `Y_i`).
        let mut envelopes = Vec::with_capacity(bundle_width);
        let lead_node = 1u32;
        for slot in 0..bundle_width {
            let msg = MpcOfflineWireMessage::NonceSlotFinalized {
                bundle_id,
                slot_idx: slot as u16,
                from_node: lead_node,
                w1_encoded: ByteBuf::from(bundle.public_bundle.slots_w1_encoded[slot].to_vec()),
                nonce_poseidon_commitment: bundle.nonce_commitments[slot][&lead_node],
            };
            envelopes.push(SignedMpcOfflineEnvelope::seal(
                &self.chain_id,
                lead_node,
                &self.signer_keys[&lead_node],
                &msg,
            )?);
        }
        Ok((bundle, envelopes))
    }

    /// Executes zero-gateway private MPC rejection signing on `tbs_bytes` and returns the
    /// verified FIPS 204 signature, rejection privacy report, and signed `PrivateSignFinalized`
    /// `CH_MPC_OFFLINE` envelope.
    pub fn sign_private<R: Rng>(
        &mut self,
        bundle: &ProfileP2BundleOutput,
        signer_set: &[NodeId],
        tbs_bytes: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<
        (
            CombinedThresholdSignature,
            MpcPrivateRejectionReport,
            SignedMpcOfflineEnvelope,
        ),
        ThresholdSignError,
    > {
        let session_id = self.next_session_id;
        self.next_session_id += 1;
        let (sig, report) = mpc_sign_bundle_private(
            &self.dkg.transcript,
            &self.dkg.replicas,
            &bundle.public_bundle,
            &bundle.replica_shares,
            signer_set,
            tbs_bytes,
            ctx,
            rng,
        )?;
        let leader = signer_set[0];
        let wire_msg = MpcOfflineWireMessage::PrivateSignFinalized {
            signing_session_id: session_id,
            bundle_id: bundle.public_bundle.bundle_id,
            winning_slot: sig.winning_slot as u16,
            rejected_slots_zeroized: report.rejected_slots_zeroized as u16,
            signature: ByteBuf::from(sig.signature.to_vec()),
        };
        let env = SignedMpcOfflineEnvelope::seal(
            &self.chain_id,
            leader,
            &self.signer_keys[&leader],
            &wire_msg,
        )
        .map_err(ThresholdSignError::InvalidInput)?;
        Ok((sig, report, env))
    }
}

/// Compact Plonky3 `FinalityAggregateAir` light-client checkpoint bound to a finalized Simplex
/// block header (`RFC-001` §2.3 & M4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightClientFinalityCheckpoint {
    pub chain_id: String,
    pub epoch: u64,
    pub height: u64,
    pub view: u64,
    pub block_state_root: [u8; 32],
    pub statement: FinalityCheckpointStatement,
    pub stark_proof: ByteBuf,
}

impl LightClientFinalityCheckpoint {
    /// Produces an aggregated Plonky3 `FinalityAggregateAir` checkpoint over a finalized
    /// [`FinalizedSimplexEntry`] signed by `quorum_threshold` distinct validators.
    pub fn prove_for_simplex_entry(
        chain_id: &str,
        epoch: u64,
        checkpoint_slot: u64,
        entry: &FinalizedSimplexEntry,
        validator_pks: &[WotsCheckpointPublicKey],
        validator_sks: &[&WotsCheckpointSecretKey],
    ) -> Result<Self, String> {
        let (val_root, tree_depth, _) = build_validator_merkle_tree(validator_pks)?;
        let ckpt_digest = compute_finality_checkpoint_digest(
            chain_id,
            epoch,
            entry.height,
            entry.view,
            &entry.ledger_block.block_state_root,
            &val_root,
        );
        let (salt, _) = find_target_sum_salt(&ckpt_digest, &val_root);
        let sigs: Vec<WotsCheckpointSignature> = validator_sks
            .iter()
            .map(|sk| wots_sign_checkpoint(sk, &ckpt_digest, &val_root, salt))
            .collect::<Result<_, _>>()?;
        let statement = FinalityCheckpointStatement {
            validator_set_root: val_root.into(),
            checkpoint_digest: ckpt_digest.into(),
            checkpoint_slot,
            quorum_threshold: sigs.len() as u32,
            tree_depth,
            slot_tree_depth: 0,
            epoch_landmark_idx: 0,
            validator_count: validator_pks.len() as u32,
        };
        let proof = prove_finality_aggregate(&statement, validator_pks, &sigs, salt)?;
        Ok(Self {
            chain_id: chain_id.to_string(),
            epoch,
            height: entry.height,
            view: entry.view,
            block_state_root: entry.ledger_block.block_state_root,
            statement,
            stark_proof: ByteBuf::from(proof),
        })
    }

    /// Independently verifies the checkpoint digest binding and Plonky3 `FinalityAggregateAir`
    /// proof against a light client's pinned `expected_validator_set_root`.
    pub fn verify(&self, expected_validator_set_root: &[u8; 32]) -> Result<(), String> {
        if &*self.statement.validator_set_root != expected_validator_set_root {
            return Err("FINALITY_CHECKPOINT_UNTRUSTED_VALIDATOR_SET_ROOT".into());
        }
        let expected_digest = compute_finality_checkpoint_digest(
            &self.chain_id,
            self.epoch,
            self.height,
            self.view,
            &self.block_state_root,
            expected_validator_set_root,
        );
        if expected_digest != *self.statement.checkpoint_digest {
            return Err("FINALITY_CHECKPOINT_HEADER_DIGEST_MISMATCH".into());
        }
        verify_finality_aggregate(&self.statement, &self.stark_proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Verifier as FipsVerifier};
    use qtn_zk::wots_keygen_from_seed;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn profile_p2_committee_runtime_and_signed_ch_mpc_offline_envelopes() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4D50_4304);
        let mut signer_keys = BTreeMap::new();
        for id in 1..=5u32 {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&id.to_be_bytes());
            seed[4] = 0x55;
            signer_keys.insert(id, MlDsa65PrivateKey::from_seed_bytes(seed));
        }

        let mut rt = ProfileP2CommitteeRuntime::bootstrap_dealerless(
            "qtn-testnet-1",
            "ica-p2-test",
            2,
            3,
            5,
            signer_keys,
            &mut rng,
        )
        .unwrap();

        let (bundle, envelopes) = rt.preprocess_offline_bundle(16, &mut rng).unwrap();
        assert_eq!(envelopes.len(), 16);
        let pk1 = rt.signer_keys[&1].public_key();
        let decoded = envelopes[0]
            .verify_and_decode("qtn-testnet-1", &pk1)
            .unwrap();
        assert!(matches!(
            decoded,
            MpcOfflineWireMessage::NonceSlotFinalized {
                bundle_id: 1,
                slot_idx: 0,
                ..
            }
        ));
        // Wrong chain ID or tampered payload must fail ML-DSA-65 verification.
        assert!(envelopes[0].verify_and_decode("wrong-chain", &pk1).is_err());
        let mut tampered = envelopes[0].clone();
        tampered.payload_bytes[0] ^= 0xFF;
        assert!(tampered.verify_and_decode("qtn-testnet-1", &pk1).is_err());

        let tbs = b"DER-TBSCertificate|serial=99|san=example.qtn";
        let (sig, report, fin_env) = rt
            .sign_private(&bundle, &[1, 3, 5], tbs, b"", &mut rng)
            .unwrap();
        assert_eq!(report.opened_z_slots, 1);
        let fin_msg = fin_env.verify_and_decode("qtn-testnet-1", &pk1).unwrap();
        assert!(matches!(
            fin_msg,
            MpcOfflineWireMessage::PrivateSignFinalized {
                bundle_id: 1,
                ..
            }
        ));
        let ica_pk = ml_dsa_65::PublicKey::try_from_bytes(rt.dkg.transcript.pk_bytes).unwrap();
        assert!(ica_pk.verify(tbs, &sig.signature, b""));
    }

    #[test]
    fn light_client_finality_checkpoint_verifies_and_rejects_tampering() {
        let num_vals = 16usize;
        let quorum = 11usize;
        let slot = 3u64;
        let mut sks = Vec::with_capacity(num_vals);
        let mut pks = Vec::with_capacity(num_vals);
        for vid in 0..(num_vals as u32) {
            let mut seed = [0u8; 32];
            seed[0..4].copy_from_slice(&vid.to_be_bytes());
            seed[5] = 0xCC;
            let (sk, pk) = wots_keygen_from_seed(&seed, vid, slot);
            sks.push(sk);
            pks.push(pk);
        }
        let (val_root, tree_depth, _) = build_validator_merkle_tree(&pks).unwrap();
        let block_state_root = [0x7Eu8; 32];
        let ckpt_digest = compute_finality_checkpoint_digest(
            "qtn-testnet-1",
            1,
            42,
            43,
            &block_state_root,
            &val_root,
        );
        let (salt, _) = find_target_sum_salt(&ckpt_digest, &val_root);
        let sigs: Vec<_> = (0..quorum)
            .map(|vid| wots_sign_checkpoint(&sks[vid], &ckpt_digest, &val_root, salt).unwrap())
            .collect();
        let stmt = FinalityCheckpointStatement {
            validator_set_root: val_root.into(),
            checkpoint_digest: ckpt_digest.into(),
            checkpoint_slot: slot,
            quorum_threshold: quorum as u32,
            tree_depth,
            slot_tree_depth: 0,
            epoch_landmark_idx: 0,
            validator_count: pks.len() as u32,
        };
        let proof = prove_finality_aggregate(&stmt, &pks, &sigs, salt).unwrap();
        let ckpt = LightClientFinalityCheckpoint {
            chain_id: "qtn-testnet-1".to_string(),
            epoch: 1,
            height: 42,
            view: 43,
            block_state_root,
            statement: stmt,
            stark_proof: ByteBuf::from(proof),
        };
        ckpt.verify(&val_root).unwrap();

        let mut wrong_root = val_root;
        wrong_root[0] ^= 1;
        assert!(ckpt.verify(&wrong_root).is_err());

        let mut forged = ckpt;
        forged.block_state_root[0] ^= 1;
        assert!(forged.verify(&val_root).is_err());
    }
}
