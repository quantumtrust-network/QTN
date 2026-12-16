//! Protocol 21 server-side verifiable Module-MP12 `PQ-vetKD` key-share derivation.
//!
//! Each selected holder derives its encrypted linear key-extraction share `(U_i, V_i)` in 1 round,
//! proves zero-kernel trapdoor consistency + 15-bit `Range15` transport Ring-LWE well-formedness via
//! `112 x 4,096` `VetKdExtractShareAir` over 31-bit `KoalaBear`, and signs its [`Contribution`].
//! Supports arbitrary dynamic `t-of-n` committees and arbitrary `NodeId` (`1..=u32::MAX`).

use super::*;
use crate::p2p_node::{sign_threshold_vote, verify_threshold_vote};
use crate::ring::PK_BYTES;
use qtn_zk::{
    classify_vetkd_extract_share_mismatch,
    threshold::{hash, Hash, VERSION},
    verify_vetkd_extract_share,
    vetkd_air::pair,
};
use serde_bytes::Bytes;

impl VetKdIbeMasterPublicKeyV3 {
    pub fn master_key_id(&self) -> Result<Hash, String> {
        if self.version != 3 {
            return Err(format!("UNSUPPORTED_VETKD_MPK_VERSION: {}", self.version));
        }
        unpack_poly_vec_mp12_30(&self.b_packed, VETKD_K_MP12 * VETKD_M1_MP12)?;
        let expected = compute_mpk_digest(&self.rho_a, &self.b_packed);
        if !ct_eq_bytes(&expected, &*self.mpk_digest) {
            return Err("INVALID_VETKD_MPK_DIGEST".into());
        }
        hash(
            "VetKdMaster",
            &("MP12-6x12-V3", self.rho_a, &self.b_packed, self.mpk_digest),
        )
    }
}

/// Immutable input to a single authorized derivation. Derive this from the L1 decision.
pub struct Session<'a> {
    pub chain: &'a str,
    pub epoch: u64,
    pub sid: u64,
    pub use_index: u64,
    pub slot_id: u64,
    pub decision: Hash,
    pub request: Hash,
    pub signers: &'a [u32],
    pub master: &'a PqVetKdMasterPublicKey,
    pub scope: &'a str,
    pub identity: &'a str,
    pub ct: Option<&'a PqVetKdCiphertext>,
    pub tpk: &'a PqTransportPublicKey,
    pub versions: &'a BTreeMap<(u32, u32), u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Contribution {
    #[cbor(key = 1)]
    pub node: u32,
    #[cbor(key = 2)]
    pub output: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub commitments: Vec<ByteArray<32>>,
    #[cbor(key = 4)]
    pub proof: ByteBuf,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
    #[cbor(key = 6)]
    pub anchor_opening: VetKdAnchorSlotOpeningV3,
    #[cbor(key = 7)]
    #[serde(default)]
    pub delta_z_packed: ByteBuf,
}

/// Signed digest header enabling equivocation and dispute attribution without resubmitting
/// the 88 KB encrypted share or 259 KB STARK proof (`VK-06`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MaskClaim {
    #[cbor(key = 1)]
    pub node: u32,
    #[cbor(key = 2)]
    pub output_digest: ByteArray<32>,
    #[cbor(key = 3)]
    pub commitments: Vec<ByteArray<32>>,
    #[cbor(key = 4)]
    pub proof_digest: ByteArray<32>,
    #[cbor(key = 5)]
    pub signature: ByteBuf,
    #[cbor(key = 6)]
    #[serde(default)]
    pub delta_z_digest: ByteArray<32>,
    #[cbor(key = 7)]
    #[serde(default)]
    pub is_dispute_proof: bool,
}

/// Keep just the Merkle path from the original delivery. Epoch material
/// and slot data already contain the remainder of the opening.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DeliveryPath {
    #[cbor(key = 1)]
    siblings: Vec<ByteArray<32>>,
    #[cbor(key = 2)]
    index: u32,
    #[cbor(key = 3)]
    count: u32,
    #[cbor(key = 4)]
    root: ByteArray<32>,
    #[cbor(key = 5)]
    commitment: ByteArray<32>,
}

impl Contribution {
    pub fn delivery_path(&self) -> Result<DeliveryPath, String> {
        let opening = &self.anchor_opening;
        Ok(DeliveryPath {
            siblings: opening.slot_merkle_siblings.clone(),
            index: opening.slot_index,
            count: opening.total_slots,
            root: opening.slots_root,
            commitment: *self
                .commitments
                .first()
                .ok_or("missing anchor commitment")?,
        })
    }

    pub fn claim(&self) -> Result<MaskClaim, String> {
        Ok(MaskClaim {
            node: self.node,
            output_digest: ByteArray::new(hash(
                "VetKdOutput",
                &(&self.output, &self.anchor_opening),
            )?),
            commitments: self.commitments.clone(),
            proof_digest: ByteArray::new(hash("VetKdProof", &self.proof)?),
            signature: self.signature.clone(),
            delta_z_digest: ByteArray::new(compute_vetkd_delta_z_digest(&self.delta_z_packed)),
            is_dispute_proof: !self.proof.is_empty(),
        })
    }
}

impl MaskClaim {
    pub fn vote_tag(&self) -> &'static str {
        if self.is_dispute_proof {
            "VetKdShare"
        } else {
            "VetKdOptimisticShare"
        }
    }

    pub fn message(&self, decision: Hash, sid: u64, use_index: u64) -> Result<Hash, String> {
        hash(
            "VetKdShareHeader",
            &(
                Bytes::new(&decision),
                sid,
                use_index,
                self.node,
                self.output_digest,
                &self.commitments,
                self.proof_digest,
                self.delta_z_digest,
                self.is_dispute_proof,
            ),
        )
    }
}

/// Compact reproducible projection of a finalized `VetKdDerive` order needed for on-chain
/// `InvalidVetKdShareProof` verification (zero ciphertext payload or legacy `WirePoly64`).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ShareInput {
    #[cbor(key = 1)]
    pub context: ByteArray<32>,
    #[cbor(key = 2)]
    pub scope: String,
    #[cbor(key = 3)]
    pub identity: String,
    #[cbor(key = 4)]
    pub tpk: PqTransportPublicKey,
}

#[allow(clippy::too_many_arguments)]
fn verify_contribution_stark(
    mpk: &VetKdIbeMasterPublicKeyV3,
    tpk: &PqTransportPublicKey,
    base_context_digest: [u8; 32],
    epoch: u64,
    sid: u64,
    slot_id: u64,
    signers: &[u32],
    scope: &str,
    identity: &str,
    expected_root: &[u8; 32],
    c: &Contribution,
    classify_only: bool,
) -> Result<bool, String> {
    let expected_comms = 3;
    if c.proof.is_empty()
        || c.proof.len() > MAX_VETKD_STARK_PROOF_BYTES
        || c.delta_z_packed.len() != VETKD_DELTA_Z_PACKED_BYTES
        || c.commitments.len() != expected_comms
        || &*c.commitments[0] != expected_root
        || c.output.share_count != 1
        || c.output.validate().is_err()
        || c.commitments
            .iter()
            .any(|v| qtn_zk::poseidon::bytes_to_digest(v).is_err())
    {
        return if classify_only {
            Ok(true)
        } else {
            Err("invalid share header".into())
        };
    }
    if c.anchor_opening.total_slots == 0 {
        return if classify_only {
            Ok(true)
        } else {
            Err("empty perturbation pool in anchor opening".into())
        };
    }
    if let Err(e) =
        c.anchor_opening
            .verify_against_commitment(epoch, c.node, expected_root, slot_id)
    {
        return if classify_only {
            Ok(true)
        } else {
            Err(e)
        };
    }

    let lams = lagrange_mp12_at_zero(signers)?;
    let Some(&lam) = lams.get(&c.node) else {
        return Err("contributor not in signer set".into());
    };
    let pub_mats = expand_mp12_public_matrices(&mpk.rho_a);
    let (a_tpk_polys, b_tpk_polys) = expand_transport_public_key_matrices(tpk)?;

    let Ok(yr_vec) =
        unpack_poly_vec_mp12_30(&c.anchor_opening.yr_packed, VETKD_K_MP12 * VETKD_M1_MP12)
    else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical yr_packed".into())
        };
    };
    let Ok(zr_vec) = unpack_poly_vec_mp12_30(
        &c.anchor_opening.zr_packed,
        VETKD_BIND_ROWS_MP12 * VETKD_M1_MP12,
    ) else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical zr_packed".into())
        };
    };
    let Ok(v_tilde_vec) = unpack_poly_vec_mp12_30(&c.anchor_opening.v_off_packed, VETKD_K_MP12)
    else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical v_off_packed".into())
        };
    };
    let Ok(delta_vec) = unpack_poly_vec_mp12_30(&c.delta_z_packed, VETKD_M1_MP12) else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical delta_z_packed".into())
        };
    };
    let delta_z_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
        box_array_from_fn(|n| delta_vec[n].0);

    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, scope, identity);
    let g_delta = gadget_mul_modq(&delta_z_modq);
    for row in 0..VETKD_K_MP12 {
        if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
            return if classify_only {
                Ok(true)
            } else {
                Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into())
            };
        }
    }

    let mut yr_polys = box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_K_MP12 {
        for col in 0..VETKD_M1_MP12 {
            yr_polys[r][col] = yr_vec[r * VETKD_M1_MP12 + col].0;
        }
    }
    let mut zr_polys = box_array([[0u32; MP12_N]; VETKD_M1_MP12]);
    for r in 0..VETKD_BIND_ROWS_MP12 {
        for col in 0..VETKD_M1_MP12 {
            zr_polys[r][col] = zr_vec[r * VETKD_M1_MP12 + col].0;
        }
    }

    let Ok(u_ct_v) = unpack_poly_vec_mp12_30(&c.output.u_sum_packed, VETKD_K_TPK) else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical u_sum_packed".into())
        };
    };
    let Ok(v_ct_v) = unpack_poly_vec_mp12_30(&c.output.v_sum_packed, VETKD_TPK_COLS) else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical v_sum_packed".into())
        };
    };
    let u_ct_polys: [[u32; MP12_N]; VETKD_K_TPK] = core::array::from_fn(|k| u_ct_v[k].0);
    let v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|j| v_ct_v[j].0);

    let delta_digest = compute_vetkd_delta_z_digest(&c.delta_z_packed);
    let context_digest = hash("VetKdStmtCtx", &(base_context_digest, delta_digest))?;

    let stmt = VetKdExtractStatementV3 {
        context_digest,
        epoch,
        session_id: sid,
        perturb_slot_id: slot_id,
        node_id: c.node,
        mu_lagrange: lam,
        lambda_lagrange: lam,
        a0_polys: &pub_mats.a0,
        a_bind_polys: &pub_mats.a_bind,
        a_pad_polys: &pub_mats.a_pad,
        yr_polys: &yr_polys,
        zr_polys: &zr_polys,
        z_polys: &delta_z_modq,
        a_tpk_polys: &a_tpk_polys,
        b_tpk_polys: &b_tpk_polys,
        u_ct_polys: &u_ct_polys,
        v_ct_polys: &v_ct_polys,
        epoch_pad_commitment: *c.anchor_opening.epoch_pad_commitment,
        perturbation_commitment: *c.anchor_opening.perturb_commitment,
        session_aux_commitment: *c.commitments[1],
        quotient_commitment: *c.commitments[2],
    };

    if classify_only {
        classify_vetkd_extract_share_mismatch(&stmt, &c.proof)
    } else {
        verify_vetkd_extract_share(&stmt, &c.proof)?;
        Ok(false)
    }
}

impl ShareInput {
    #[allow(clippy::too_many_arguments)]
    fn new(
        chain: &str,
        epoch: u64,
        sid: u64,
        use_index: u64,
        decision: &Hash,
        request: &Hash,
        signers: &[u32],
        scope: &str,
        identity: &str,
        ct: Option<&PqVetKdCiphertext>,
        tpk: &PqTransportPublicKey,
    ) -> Result<Self, String> {
        let ctx = hash(
            "VetKdInput",
            &(
                chain,
                epoch,
                sid,
                use_index,
                Bytes::new(decision),
                Bytes::new(request),
                signers,
                scope,
                identity,
                ct,
                tpk,
            ),
        )?;
        Ok(Self {
            context: ByteArray::new(ctx),
            scope: scope.to_owned(),
            identity: identity.to_owned(),
            tpk: tpk.clone(),
        })
    }

    pub fn from_call(
        call: &crate::chain_kernel::QueuedThresholdSyscall,
        d: &crate::threshold::VetKdDecision,
    ) -> Result<Self, String> {
        let crate::chain_kernel::QueuedThresholdSyscall::VetKdDerive {
            enforced_scope,
            identity,
            ciphertext,
            tpk,
            call_id,
            ..
        } = call
        else {
            return Err("wrong derivation type".into());
        };
        let c = &d.attempt.order;
        if *call_id != c.call_id {
            return Err("wrong derivation call".into());
        }
        Self::new(
            &c.chain_id,
            d.attempt.exec_epoch,
            d.session_id,
            d.use_index,
            &hash("VetKdDecision", d)?,
            &c.request_digest,
            &d.signers,
            enforced_scope,
            identity,
            ciphertext.as_ref(),
            tpk,
        )
    }

    pub fn digest(&self) -> Result<ByteArray<32>, String> {
        Ok(ByteArray::new(hash("VetKdShareInput", self)?))
    }

    pub(crate) fn mismatch(
        &self,
        d: &crate::threshold::VetKdDecision,
        state: &crate::committee::CommitteeEpochState,
        c: &Contribution,
    ) -> Result<bool, String> {
        let root = state
            .share_commitments
            .get(&c.node)
            .ok_or("missing share commitment")?;
        let mpk: VetKdIbeMasterPublicKeyV3 = cbor2::from_slice(&state.public_key_bytes)
            .map_err(|e| format!("invalid VetKd committee public_key_bytes: {e}"))?;
        mpk.master_key_id()?;
        self.tpk.validate()?;
        verify_contribution_stark(
            &mpk,
            &self.tpk,
            *self.context,
            state.epoch,
            d.session_id,
            d.slot_id,
            &d.signers,
            &self.scope,
            &self.identity,
            root,
            c,
            true,
        )
    }
}

pub(crate) struct Pair {
    root: Hash,
}

impl Pair {
    #[allow(clippy::too_many_arguments)]
    fn from_context(
        chain: &str,
        master: Hash,
        epoch: u64,
        ab: (u32, u32),
        version: u64,
        _request: Hash,
        _sid: u64,
        _use_index: u64,
        _signers: &[u32],
        _decision: Hash,
    ) -> Result<Self, String> {
        let p = (
            VERSION,
            chain,
            3u8,
            Bytes::new(&master),
            epoch,
            ab.0,
            ab.1,
            version,
        );
        Ok(Self {
            root: hash("PairRoot", &p)?,
        })
    }
}

impl Session<'_> {
    fn pair(&self, i: u32, j: u32) -> Result<Pair, String> {
        let ab = (i.min(j), i.max(j));
        let version = *self.versions.get(&ab).ok_or("missing pair version")?;
        Pair::from_context(
            self.chain,
            self.master.master_key_id()?,
            self.epoch,
            ab,
            version,
            self.request,
            self.sid,
            self.use_index,
            self.signers,
            self.decision,
        )
    }

    pub fn check_local_roots(
        &self,
        rep: &ReplicaVetKdShare,
        roots: &BTreeMap<(u32, u32), ByteArray<32>>,
    ) -> Result<(), String> {
        for j in self.peers(rep.node_id) {
            let pair = self.pair(rep.node_id, j)?;
            let ab = (j.min(rep.node_id), j.max(rep.node_id));
            let seed = rep.prf_book.peer_seed(j).ok_or("missing peer seed")?;
            if roots.get(&ab).map(|v| **v) != Some(pair::derive(&pair.root, seed)) {
                return Err("wrong local pair root".into());
            }
        }
        Ok(())
    }

    fn share_input(&self) -> Result<ShareInput, String> {
        if !(2..=MAX_VETKD_THRESHOLD).contains(&self.signers.len())
            || self.signers.len() != self.master.threshold
            || self.signers.windows(2).any(|w| w[0] >= w[1])
            || self.signers[0] == 0
            || self.sid >> 56 >= 5
            || self.sid & ((1 << 56) - 1) == 0
            || !(1..=1 << 20).contains(&self.use_index)
        {
            return Err("invalid derivation decision".into());
        }
        let _ = self.master.master_key_id()?;
        let _ = lagrange_mp12_at_zero(self.signers)?;
        if self.scope.is_empty() || self.identity.is_empty() {
            return Err("empty vetKD scope or identity".into());
        }
        vetkd_verify_scope_chain(self.chain, self.scope)?;
        if let Some(ct) = self.ct {
            ct.validate_structure(self.scope, self.identity)?;
        }
        self.tpk.validate()?;
        ShareInput::new(
            self.chain,
            self.epoch,
            self.sid,
            self.use_index,
            &self.decision,
            &self.request,
            self.signers,
            self.scope,
            self.identity,
            self.ct,
            self.tpk,
        )
    }

    fn peers(&self, id: u32) -> impl Iterator<Item = u32> + '_ {
        self.signers.iter().copied().filter(move |&j| j != id)
    }

    fn message(&self, c: &Contribution) -> Result<Hash, String> {
        c.claim()?.message(self.decision, self.sid, self.use_index)
    }

    /// Optimistic (`0`-STARK, `< 1.5 ms`) encrypted key-share derivation (`VK-06`), signed under
    /// `"VetKdOptimisticShare"` after Distributed Secret `SampleG` opens `delta_z_packed` (`VK-01`).
    /// Invoke only after the session WAL barrier.
    pub fn contribute(
        &self,
        rep: &ReplicaVetKdShare,
        delta_z_packed: &[u8],
        sk: &[u8; 4032],
    ) -> Result<Contribution, String> {
        let _input = self.share_input()?;
        let id = rep.node_id;
        if !self.signers.contains(&id)
            || rep.mpk.mpk_digest != self.master.mpk_digest
            || rep.epoch != self.epoch
        {
            return Err("unselected or mismatched-epoch replica".into());
        }
        let root_com = rep.public_anchor.anchor_commitment(self.epoch, id)?;
        let anchor_opening = rep.open_anchor_slot(self.slot_id)?;
        let enc_sh = replica_derive_encrypted_vetkd_share_with_delta(
            rep,
            self.signers,
            self.sid,
            self.slot_id,
            self.scope,
            self.identity,
            self.ct,
            self.tpk,
            delta_z_packed,
        )?;
        let commitments = vec![
            ByteArray::new(root_com),
            ByteArray::new([0u8; 32]),
            ByteArray::new([0u8; 32]),
        ];
        let mut c = Contribution {
            node: id,
            output: AggregatedEncryptedVetKdShare {
                u_sum_packed: enc_sh.u_packed,
                v_sum_packed: enc_sh.v_packed,
                share_count: 1,
            },
            commitments,
            proof: ByteBuf::new(),
            signature: ByteBuf::new(),
            anchor_opening,
            delta_z_packed: ByteBuf::from(delta_z_packed.to_vec()),
        };
        c.signature =
            sign_threshold_vote(id, "VetKdOptimisticShare", &self.message(&c)?, sk)?;
        Ok(c)
    }

    /// Dispute-only Plonky3 `112 x 4,096` `VetKdExtractShareAir` prover (`VK-06`), reproducing the
    /// exact optimistic `(U_i, V_i)` for `delta_z_packed` and signing under `"VetKdShare"`.
    pub fn prove_dispute_contribution<R: Rng>(
        &self,
        rep: &ReplicaVetKdShare,
        delta_z_packed: &[u8],
        sk: &[u8; 4032],
        rng: &mut R,
    ) -> Result<Contribution, String> {
        self.prove_bound_dispute(rep, delta_z_packed, sk, rng, None)
    }

    /// Reproduce the original output even after new slots changed the root.
    pub fn prove_bound_dispute<R: Rng>(
        &self,
        rep: &ReplicaVetKdShare,
        delta_z_packed: &[u8],
        sk: &[u8; 4032],
        rng: &mut R,
        delivery: Option<(&DeliveryPath, &[u8; 32])>,
    ) -> Result<Contribution, String> {
        let input = self.share_input()?;
        let id = rep.node_id;
        if !self.signers.contains(&id)
            || rep.mpk.mpk_digest != self.master.mpk_digest
            || rep.epoch != self.epoch
        {
            return Err("unselected or mismatched-epoch replica".into());
        }

        let delta_digest = compute_vetkd_delta_z_digest(delta_z_packed);
        let stmt_ctx = hash("VetKdStmtCtx", &(*input.context, delta_digest))?;

        let (enc_sh, mut anchor_opening, aux0_com, quot_com, proof) =
            replica_prove_dispute_vetkd_share_with_delta(
                rep,
                stmt_ctx,
                self.signers,
                self.sid,
                self.slot_id,
                self.scope,
                self.identity,
                self.ct,
                self.tpk,
                delta_z_packed,
                rng,
            )?;

        let root_com = if let Some((path, _)) = delivery {
            anchor_opening.slot_merkle_siblings = path.siblings.clone();
            anchor_opening.slot_index = path.index;
            anchor_opening.total_slots = path.count;
            anchor_opening.slots_root = path.root;
            anchor_opening.verify_against_commitment(
                self.epoch,
                id,
                &path.commitment,
                self.slot_id,
            )?;
            *path.commitment
        } else {
            rep.public_anchor.anchor_commitment(self.epoch, id)?
        };
        let commitments = vec![
            ByteArray::new(root_com),
            ByteArray::new(aux0_com),
            ByteArray::new(quot_com),
        ];

        let mut c = Contribution {
            node: id,
            output: AggregatedEncryptedVetKdShare {
                u_sum_packed: enc_sh.u_packed,
                v_sum_packed: enc_sh.v_packed,
                share_count: 1,
            },
            commitments,
            proof: ByteBuf::from(proof),
            signature: ByteBuf::new(),
            anchor_opening,
            delta_z_packed: ByteBuf::from(delta_z_packed.to_vec()),
        };
        if let Some((_, expected)) = delivery {
            if *c.claim()?.output_digest != *expected {
                return Err("VETKD_DISPUTE_OUTPUT_DIGEST_DRIFT".into());
            }
        }
        c.signature = sign_threshold_vote(id, "VetKdShare", &self.message(&c)?, sk)?;
        Ok(c)
    }

    pub fn aggregate(
        &self,
        shares: &[Contribution],
        auth: &BTreeMap<u32, [u8; PK_BYTES]>,
        roots: &BTreeMap<u32, ByteArray<32>>,
    ) -> Result<AggregatedEncryptedVetKdShare, String> {
        let input = self.share_input()?;
        if !shares
            .iter()
            .map(|c| c.node)
            .eq(self.signers.iter().copied())
        {
            return Err("wrong contribution set".into());
        }
        let first_delta = &shares[0].delta_z_packed;
        if first_delta.len() != VETKD_DELTA_Z_PACKED_BYTES {
            return Err("invalid delta_z_packed length".into());
        }
        let delta_vec = unpack_poly_vec_mp12_30(first_delta, VETKD_M1_MP12)?;
        let delta_modq: Box<[[u32; MP12_N]; VETKD_M1_MP12]> =
            box_array_from_fn(|n| delta_vec[n].0);
        let g_delta = gadget_mul_modq(&delta_modq);
        let u_id = hash_identity_to_syndrome_mp12(&self.master.mpk_digest, self.scope, self.identity);

        let expected_comms = 3;
        let mut u_sum = vec![PolyMp12::ZERO; VETKD_K_TPK];
        let mut v_sum = vec![PolyMp12::ZERO; VETKD_TPK_COLS];

        for c in shares {
            if c.proof.len() > MAX_VETKD_STARK_PROOF_BYTES
                || c.commitments.len() != expected_comms
                || roots.get(&c.node) != c.commitments.first()
                || c.delta_z_packed.as_slice() != first_delta.as_slice()
                || c.output.share_count != 1
                || c.output.validate().is_err()
            {
                return Err("invalid share header".into());
            }
            let claim = c.claim()?;
            verify_threshold_vote(
                c.node,
                claim.vote_tag(),
                &self.message(c)?,
                &c.signature,
                auth.get(&c.node).ok_or("unknown contributor")?,
            )?;
            let expected_root = roots.get(&c.node).ok_or("missing share root")?;
            c.anchor_opening.verify_against_commitment(
                self.epoch,
                c.node,
                expected_root,
                self.slot_id,
            )?;
            let v_tilde_vec =
                unpack_poly_vec_mp12_30(&c.anchor_opening.v_off_packed, VETKD_K_MP12)?;
            for row in 0..VETKD_K_MP12 {
                if g_delta[row].add(&v_tilde_vec[row]) != u_id[row] {
                    return Err("VETKD_DELTA_Z_SYNDROME_MISMATCH".into());
                }
            }
            if !c.proof.is_empty() {
                verify_contribution_stark(
                    self.master,
                    self.tpk,
                    *input.context,
                    self.epoch,
                    self.sid,
                    self.slot_id,
                    self.signers,
                    self.scope,
                    self.identity,
                    expected_root,
                    c,
                    false,
                )?;
            }

            let u_i = unpack_poly_vec_mp12_30(&c.output.u_sum_packed, VETKD_K_TPK)?;
            let v_i = unpack_poly_vec_mp12_30(&c.output.v_sum_packed, VETKD_TPK_COLS)?;
            for k in 0..VETKD_K_TPK {
                u_sum[k] = u_sum[k].add(&u_i[k]);
            }
            for j in 0..VETKD_TPK_COLS {
                v_sum[j] = v_sum[j].add(&v_i[j]);
            }
        }

        Ok(AggregatedEncryptedVetKdShare {
            u_sum_packed: ByteBuf::from(pack_poly_slice_mp12_30(&u_sum)),
            v_sum_packed: ByteBuf::from(pack_poly_slice_mp12_30(&v_sum)),
            share_count: shares.len() as u32,
        })
    }
}

#[cfg(test)]
#[test]
fn proved_contributions_recover_client_payload_for_dynamic_committee() {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use rand::SeedableRng;

    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(21);
    // Keep unit test fast & lightweight on 16 GB host (`3-of-4` with `NodeId = 25 > 20`),
    // while `master_key_id()` invariance under `11-of-16` rotation is also checked!
    let member_ids = [2u32, 7, 14, 25];
    let mut books: BTreeMap<NodeId, PairwisePrfBook> = member_ids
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
    for (idx, &a) in member_ids.iter().enumerate() {
        for &b in &member_ids[idx + 1..] {
            let seed: [u8; 32] = rng.random();
            books.get_mut(&a).unwrap().peer_seeds.insert(b, seed);
            books.get_mut(&b).unwrap().peer_seeds.insert(a, seed);
        }
    }

    let (master, reps) =
        run_pq_vetkd_dkg_with_ids(3, 3, &member_ids, 4, &books, &mut rng).unwrap();
    let mut changed = master.clone();
    changed.num_parties = 16;
    changed.dealer_count = 6;
    changed.threshold = 11;
    assert_eq!(
        changed.master_key_id().unwrap(),
        master.master_key_id().unwrap()
    );

    let ct = pq_vetkd_encrypt(&master, "test", "acct", b"sealed", &mut rng);
    let (tpk, tsk) = generate_transport_keypair(&mut rng);
    let ids = [2u32, 14, 25];
    let mut versions = BTreeMap::new();
    for &i in &ids {
        for &j in &ids {
            if i < j {
                versions.insert((i, j), 1);
            }
        }
    }
    let sess = Session {
        chain: "v21",
        epoch: 3,
        sid: 11,
        use_index: 2,
        slot_id: 1,
        decision: [4; 32],
        request: [5; 32],
        signers: &ids,
        master: &master,
        scope: "test",
        identity: "acct",
        ct: Some(&ct),
        tpk: &tpk,
        versions: &versions,
    };
    let (delta_z_packed, _) =
        run_quorum_distributed_sample_g(&reps, &ids, 11, 1, "test", "acct", &mut rng).unwrap();
    let mut auth = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut contributions = Vec::new();
    for &id in &ids {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        auth.insert(id, pk.into_bytes());
        let rep = &reps[&id];
        roots.insert(
            id,
            ByteArray::new(
                crate::committee::compute_vetkd_share_commitment(3, id, rep).unwrap(),
            ),
        );
        let sk = Zeroizing::new(sk.into_bytes());
        contributions.push(sess.contribute(rep, &delta_z_packed, &sk).unwrap());
    }
    // Optimistic aggregation (`0` STARKs) recovers exact client payload!
    let agg = sess.aggregate(&contributions, &auth, &roots).unwrap();
    assert_eq!(
        client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg).unwrap(),
        b"sealed"
    );
    // Dispute-proved contribution for `NodeId = 25 > 20` reproduces exact `(U_25, V_25)` and verifies STARK!
    let (_, sk25) = ml_dsa_65::KG::keygen_from_seed(&[25u8; 32]);
    let sk25 = Zeroizing::new(sk25.into_bytes());
    // A pool rotation can change all paths while a delivery is challengeable.
    let mut changed = reps[&25].clone();
    changed.public_anchor.perturb_commitments.remove(&0);
    changed.public_anchor.pool_v_off_packed.remove(&0);
    assert_ne!(
        changed.public_anchor.anchor_commitment(3, 25).unwrap(),
        *roots[&25]
    );
    let path = contributions[2].delivery_path().unwrap();
    let original = contributions[2].claim().unwrap();
    let proved25 = sess
        .prove_bound_dispute(
            &changed,
            &delta_z_packed,
            &sk25,
            &mut rng,
            Some((&path, &original.output_digest)),
        )
        .unwrap();
    assert_eq!(
        proved25.claim().unwrap().output_digest,
        original.output_digest
    );
    assert_eq!(proved25.output, contributions[2].output);
    contributions[2] = proved25;
    let agg_mixed = sess.aggregate(&contributions, &auth, &roots).unwrap();
    assert_eq!(agg_mixed, agg);

    // Tampered dispute ciphertext fails STARK check in `aggregate`:
    contributions[2].output.u_sum_packed.as_mut()[0] ^= 1;
    assert!(sess.aggregate(&contributions, &auth, &roots).is_err());
}
