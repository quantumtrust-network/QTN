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
    threshold::{hash, Hash, Opening, VERSION},
    verify_vetkd_extract_share,
    vetkd_air::pair,
};
use serde_bytes::Bytes;
use zeroize::Zeroizing;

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
}

/// Signed digest header enabling equivocation and pairwise-mask disputes without resubmitting
/// the 88 KB encrypted share or 259 KB STARK proof.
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
}

impl Contribution {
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
        })
    }
}

impl MaskClaim {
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
    context_digest: [u8; 32],
    epoch: u64,
    sid: u64,
    use_index: u64,
    signers: &[u32],
    scope: &str,
    identity: &str,
    expected_root: &[u8; 32],
    c: &Contribution,
    classify_only: bool,
) -> Result<bool, String> {
    let expected_comms = 2 + signers.len();
    if c.commitments.len() != expected_comms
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
    let slot_id = (use_index - 1) % (c.anchor_opening.total_slots as u64);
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
    let Ok(v_off_vec) = unpack_poly_vec_mp12_30(&c.anchor_opening.v_off_packed, VETKD_K_MP12)
    else {
        return if classify_only {
            Ok(true)
        } else {
            Err("non-canonical v_off_packed".into())
        };
    };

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

    let u_id = hash_identity_to_syndrome_mp12(&mpk.mpk_digest, scope, identity);
    let w_syn: [PolyMp12; VETKD_K_MP12] = core::array::from_fn(|r| u_id[r].sub(&v_off_vec[r]));
    let seed_g =
        derive_vetkd_sample_g_seed(&mpk.mpk_digest, epoch, sid, slot_id, scope, identity);
    let (_, z_modq) = sample_g_syndrome(&w_syn, &seed_g);

    let u_ct_v = unpack_poly_vec_mp12_30(&c.output.u_sum_packed, VETKD_K_TPK)?;
    let v_ct_v = unpack_poly_vec_mp12_30(&c.output.v_sum_packed, VETKD_TPK_COLS)?;
    let u_ct_polys: [[u32; MP12_N]; VETKD_K_TPK] = core::array::from_fn(|k| u_ct_v[k].0);
    let v_ct_polys: Box<[[u32; MP12_N]; VETKD_TPK_COLS]> =
        box_array_from_fn(|j| v_ct_v[j].0);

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
        z_polys: &z_modq,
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
            d.use_index,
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
    session: Hash,
    mask: Hash,
    stream: Hash,
    salt: Hash,
}

impl Pair {
    #[allow(clippy::too_many_arguments)]
    fn from_context(
        chain: &str,
        master: Hash,
        epoch: u64,
        ab: (u32, u32),
        version: u64,
        request: Hash,
        sid: u64,
        use_index: u64,
        signers: &[u32],
        decision: Hash,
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
        let s = hash("VetKdSigners", &signers)?;
        let ctx = (
            p,
            Bytes::new(&request),
            sid,
            use_index,
            Bytes::new(&s),
            Bytes::new(&decision),
        );
        Ok(Self {
            root: hash("PairRoot", &p)?,
            session: hash("PairSession", &ctx)?,
            mask: hash("PairMaskCommit", &ctx)?,
            stream: hash("PairMask", &ctx)?,
            salt: hash("PairSalt", &ctx)?,
        })
    }

    pub(crate) fn at(
        d: &crate::threshold::VetKdDecision,
        ab: (u32, u32),
        version: u64,
    ) -> Result<Self, String> {
        let c = &d.attempt.order;
        let epoch = d.attempt.exec_epoch;
        Self::from_context(
            &c.chain_id,
            *c.key_id,
            epoch,
            ab,
            version,
            *c.request_digest,
            d.session_id,
            d.use_index,
            &d.signers,
            hash("VetKdDecision", d)?,
        )
    }

    pub(crate) fn resolve(
        &self,
        root: Hash,
        session_seed: Hash,
        proof: &[u8],
    ) -> Result<Hash, String> {
        pair::PairStatement {
            root_context: self.root,
            session_context: self.session,
            root,
            session_seed,
        }
        .verify(proof)?;
        let o = self.opening(&session_seed);
        pair::mask_commitment(&self.mask, &o.coeffs, &o.salt)
    }

    #[cfg(test)]
    pub(crate) fn example(&self, k: Hash) -> (Hash, Hash, Vec<u8>) {
        let root = pair::derive(&self.root, &k);
        let session_seed = pair::derive(&self.session, &k);
        let proof = pair::PairStatement {
            root_context: self.root,
            session_context: self.session,
            root,
            session_seed,
        }
        .prove(&k)
        .unwrap();
        (root, session_seed, proof)
    }

    fn opening(&self, k: &Hash) -> Opening {
        let stream = |d: &Hash| {
            let mut shake = Shake256::default();
            shake.update(d);
            shake.update(k);
            shake.finalize_xof()
        };
        let mut salt = [0; 32];
        stream(&self.salt).read(&mut salt);
        let mut xof = stream(&self.stream);
        let mut coeffs = Vec::with_capacity(MP12_N);
        while coeffs.len() < MP12_N {
            let mut w = [0u8; 4];
            xof.read(&mut w);
            let v = u32::from_le_bytes(w) & 0x3FFF_FFFF;
            if v < Q_MP12 {
                coeffs.push(v as u64);
            }
        }
        Opening { coeffs, salt }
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

    pub fn verify_disputed_mask(
        &self,
        a: u32,
        b: u32,
        root: Hash,
        seed: Hash,
        proof: &[u8],
    ) -> Result<Hash, String> {
        self.dispute_statement(a, b, root, seed)?.verify(proof)?;
        let pair = self.pair(a, b)?;
        let opening = pair.opening(&seed);
        pair::mask_commitment(&pair.mask, &opening.coeffs, &opening.salt)
    }

    fn share_input(&self) -> Result<ShareInput, String> {
        if !(2..=31).contains(&self.signers.len())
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

    /// Invoke only after the session WAL barrier.
    pub fn contribute<R: Rng>(
        &self,
        rep: &ReplicaVetKdShare,
        _salt: Hash,
        sk: &[u8; 4032],
        rng: &mut R,
    ) -> Result<Contribution, String> {
        let input = self.share_input()?;
        let id = rep.node_id;
        if !self.signers.contains(&id)
            || rep.mpk.mpk_digest != self.master.mpk_digest
            || rep.epoch != self.epoch
        {
            return Err("unselected or mismatched-epoch replica".into());
        }
        if rep.perturbation_pool.is_empty() {
            return Err("empty perturbation pool".into());
        }
        let slot_id = (self.use_index - 1) % (rep.perturbation_pool.len() as u64);
        let root_com = rep.public_anchor.anchor_commitment(self.epoch, id)?;

        let (enc_sh, anchor_opening, aux0_com, quot_com, proof) =
            replica_derive_and_prove_vetkd_share_optional_ct(
                rep,
                *input.context,
                self.signers,
                self.sid,
                slot_id,
                self.scope,
                self.identity,
                self.ct,
                self.tpk,
                rng,
            )?;

        let mut commitments = Vec::with_capacity(2 + self.signers.len());
        commitments.push(ByteArray::new(root_com));
        commitments.push(ByteArray::new(aux0_com));
        commitments.push(ByteArray::new(quot_com));
        for j in self.peers(id) {
            let pair = self.pair(id, j)?;
            let k = Zeroizing::new(pair::derive(
                &pair.session,
                rep.prf_book.peer_seed(j).ok_or("missing pair seed")?,
            ));
            let o = pair.opening(&k);
            let m_com = pair::mask_commitment(&pair.mask, &o.coeffs, &o.salt)?;
            commitments.push(ByteArray::new(m_com));
        }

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
        };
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
        let expected_comms = 2 + self.signers.len();
        let mut h = BTreeMap::new();
        let mut u_sum = vec![PolyMp12::ZERO; VETKD_K_TPK];
        let mut v_sum = vec![PolyMp12::ZERO; VETKD_TPK_COLS];

        for c in shares {
            if c.proof.len() > MAX_VETKD_STARK_PROOF_BYTES
                || c.commitments.len() != expected_comms
                || roots.get(&c.node) != c.commitments.first()
            {
                return Err("invalid share header".into());
            }
            verify_threshold_vote(
                c.node,
                "VetKdShare",
                &self.message(c)?,
                &c.signature,
                auth.get(&c.node).ok_or("unknown contributor")?,
            )?;
            for (m, j) in self.peers(c.node).enumerate() {
                let _ = self.pair(c.node, j)?;
                let mask = c.commitments[3 + m];
                if c.node < j {
                    h.insert((c.node, j), mask);
                } else if h.remove(&(j, c.node)) != Some(mask) {
                    return Err("pair commitment mismatch".into());
                }
            }
            let expected_root = roots.get(&c.node).ok_or("missing share root")?;
            verify_contribution_stark(
                self.master,
                self.tpk,
                *input.context,
                self.epoch,
                self.sid,
                self.use_index,
                self.signers,
                self.scope,
                self.identity,
                expected_root,
                c,
                false,
            )?;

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

    pub fn dispute_statement(
        &self,
        a: u32,
        b: u32,
        root: Hash,
        session_seed: Hash,
    ) -> Result<pair::PairStatement, String> {
        if a >= b || !self.signers.contains(&a) || !self.signers.contains(&b) {
            return Err("invalid dispute pair".into());
        }
        let pair = self.pair(a, b)?;
        Ok(pair::PairStatement {
            root_context: pair.root,
            session_context: pair.session,
            root,
            session_seed,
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
        contributions.push(sess.contribute(rep, [0u8; 32], &sk, &mut rng).unwrap());
    }
    let agg = sess.aggregate(&contributions, &auth, &roots).unwrap();
    assert_eq!(
        client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg).unwrap(),
        b"sealed"
    );
    contributions[0].output.u_sum_packed.as_mut()[0] ^= 1;
    assert!(sess.aggregate(&contributions, &auth, &roots).is_err());
}
