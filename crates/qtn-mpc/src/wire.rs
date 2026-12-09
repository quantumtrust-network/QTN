//! Postcard wire framing for `crates/qtn-mpc` Profile P2 multi-host ceremonies transmitted over
//! Commonware's dedicated [`CH_MPC_OFFLINE`] multiplexed P2P channel (`RFC-001` §3.3 & §4.1).

use qtn_core::ring::{SIG_BYTES, W1_BYTES};
use qtn_core::shamir::NodeId;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;

/// Maximum wire frame size for a single `CH_MPC_OFFLINE` message (`1 MiB`).
pub const MAX_MPC_WIRE_FRAME_BYTES: usize = 1024 * 1024;

/// Typed protocol message carried over Commonware's `CH_MPC_OFFLINE` channel between `qtn-signer`
/// replicas during dealerless DKG, offline nonce preprocessing, and private MPC rejection signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MpcOfflineWireMessage {
    /// Dealerless DKG round message carrying a dealer's Shamir share payload for one peer.
    DkgShareContribution {
        ceremony_id: u64,
        key_slot_tag: u8,
        epoch: u64,
        from_node: NodeId,
        to_node: NodeId,
        round: u16,
        payload: ByteBuf,
    },
    /// Dealerless DKG opening of public `t_full = A * s_1 + s_2 (mod q)` share.
    DkgPublicTShare {
        ceremony_id: u64,
        key_slot_tag: u8,
        epoch: u64,
        from_node: NodeId,
        t_share_bytes: ByteBuf,
        share_poseidon_commitment: [u8; 32],
    },
    /// Offline Nonce MPC round message (`mod 2*gamma1` / `edaBit` / oblivious `HighBits`).
    NoncePreprocessingRound {
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        to_node: NodeId,
        round: u16,
        payload: ByteBuf,
    },
    /// Public publication of ONLY the truncated 4-bit `w_1 = HighBits(A * y)` and Poseidon2 `Y_i`.
    NonceSlotFinalized {
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        w1_encoded: ByteBuf,
        nonce_poseidon_commitment: [u8; 32],
    },
    /// Online Private MPC Rejection: single-slot degree-`d` re-sharing between the `t` signers.
    PrivateSignSlotReshare {
        signing_session_id: u64,
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        to_node: NodeId,
        z_reshare_bytes: ByteBuf,
        blind_reshare_bytes: ByteBuf,
    },
    /// Online Private MPC Rejection: opening of the SINGLE 1-bit `accept` gate for `(bundle, slot)`.
    PrivateSignAcceptBitShare {
        signing_session_id: u64,
        bundle_id: u64,
        slot_idx: u16,
        from_node: NodeId,
        accept_bit_share: u8,
    },
    /// Online Private MPC Rejection: finalized winning FIPS 204 signature (`3,309` bytes).
    PrivateSignFinalized {
        signing_session_id: u64,
        bundle_id: u64,
        winning_slot: u16,
        rejected_slots_zeroized: u16,
        signature: ByteBuf,
    },
}

impl MpcOfflineWireMessage {
    pub fn encode_wire(&self) -> Result<Vec<u8>, String> {
        let bytes =
            postcard::to_allocvec(self).map_err(|e| format!("MPC_WIRE_ENCODE_FAILED: {e}"))?;
        if bytes.len() > MAX_MPC_WIRE_FRAME_BYTES {
            return Err(format!(
                "MPC_WIRE_FRAME_TOO_LARGE: {} B > {} B",
                bytes.len(),
                MAX_MPC_WIRE_FRAME_BYTES
            ));
        }
        Ok(bytes)
    }

    pub fn decode_wire(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_MPC_WIRE_FRAME_BYTES {
            return Err(format!(
                "MPC_WIRE_FRAME_INVALID_LEN: {} B (max {})",
                bytes.len(),
                MAX_MPC_WIRE_FRAME_BYTES
            ));
        }
        let msg: Self =
            postcard::from_bytes(bytes).map_err(|e| format!("MPC_WIRE_DECODE_FAILED: {e}"))?;
        match &msg {
            Self::NonceSlotFinalized { w1_encoded, .. } if w1_encoded.len() != W1_BYTES => {
                return Err(format!(
                    "MPC_WIRE_INVALID_W1_LEN: expected {}, got {}",
                    W1_BYTES,
                    w1_encoded.len()
                ));
            }
            Self::PrivateSignFinalized { signature, .. } if signature.len() != SIG_BYTES => {
                return Err(format!(
                    "MPC_WIRE_INVALID_SIG_LEN: expected {}, got {}",
                    SIG_BYTES,
                    signature.len()
                ));
            }
            _ => {}
        }
        Ok(msg)
    }
}
