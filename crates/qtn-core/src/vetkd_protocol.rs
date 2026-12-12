//! Protocol 21 server-side derivation. The coordinator needs only the public
//! inputs, the locked roster and authenticated ciphertexts. It never sees K.
use super::*;
use crate::p2p_node::{sign_threshold_vote, verify_threshold_vote};
use crate::ring::PK_BYTES;
use qtn_zk::{
    field_ext::mul_qc,
    threshold::{hash, Hash, Opening, VERSION},
    vetkd_air::{pair, share::VetKdShare},
};
use serde_bytes::Bytes;
use zeroize::Zeroizing;

impl PqVetKdMasterPublicKey {
    pub fn master_key_id(&self) -> Result<Hash, String> {
        wire_vec_to_array(&self.p0_master, "p0")?;
        wire_vec_to_array(&self.p1_master, "p1")?;
        hash(
            "VetKdMaster",
            &("MLWE-QC-10", self.rho_ibe, &self.p0_master, &self.p1_master),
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
    pub ct: &'a PqVetKdCiphertext,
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
}
/// The two signed digests let a dispute omit the ciphertext and STARK.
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
            output_digest: ByteArray::new(hash("VetKdOutput", &self.output)?),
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
struct Public {
    a: Vec<Vec<u64>>,
    b: Vec<Vec<u64>>,
    u: Vec<Vec<u64>>,
    context: Hash,
}
/// Small, reproducible part of the finalized order needed for a share dispute.
/// The ledger commits to this projection so reporters need not resubmit the
/// original client STARK or the application payload.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct ShareInput {
    #[cbor(key = 1)]
    pub context: ByteArray<32>,
    #[cbor(key = 2)]
    pub scope: String,
    #[cbor(key = 3)]
    pub identity: String,
    #[cbor(key = 4)]
    pub u: Vec<WirePoly64>,
    #[cbor(key = 5)]
    pub tpk: PqTransportPublicKey,
}
impl ShareInput {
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
        ct: &PqVetKdCiphertext,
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
            u: ct.u_vec.clone(),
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
            ciphertext,
            tpk,
        )
    }
    pub fn digest(&self) -> Result<ByteArray<32>, String> {
        Ok(ByteArray::new(hash("VetKdShareInput", self)?))
    }
    fn expand(&self) -> Result<Public, String> {
        let u = wire_vec_to_array(&self.u, "ct.u_vec")?;
        let h = hash_identity_to_sparse_poly(&self.scope, &self.identity).ntt();
        let mut scoped: Vec<_> = u.iter().map(poly).collect();
        scoped.extend(u.iter().map(|p| poly(&h.pointwise_mul(&p.ntt()).inv_ntt())));
        let a = expand_matrix_ntt_qc::<10, 10>(&self.tpk.rho_tpk, b"QTN-TPK-A-V3/");
        Ok(Public {
            context: *self.context,
            a: (0..100)
                .map(|i| poly(&a.get(i / 10, i % 10).inv_ntt()))
                .collect(),
            b: wire_vec_to_array(&self.tpk.b_tpk, "b")?
                .iter()
                .map(poly)
                .collect(),
            u: scoped,
        })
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
        if c.commitments.len() != 12
            || c.commitments[0] != *root
            || c.output.validate().is_err()
            || c.commitments
                .iter()
                .any(|v| qtn_zk::poseidon::bytes_to_digest(v).is_err())
        {
            return Ok(true);
        }
        let public = self.expand()?;
        let mut pairs = Vec::new();
        for &j in &d.signers {
            if c.node == j {
                continue;
            }
            let ab = (j.min(c.node), j.max(c.node));
            let v = *state.pair_versions.get(&ab).ok_or("missing pair version")?;
            pairs.push(Pair::at(d, ab, v)?.mask);
        }
        let out = output_polys(&c.output);
        VetKdShare {
            context: public.context,
            epoch: state.epoch,
            sender: c.node,
            signers: &d.signers,
            pair_contexts: &pairs,
            a: &public.a,
            b: &public.b,
            u: &public.u,
            output: &out,
        }
        .proves_mismatch(
            &c.commitments.iter().map(|x| **x).collect::<Vec<_>>(),
            &c.proof,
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
        let mut coeffs = Vec::with_capacity(256);
        while coeffs.len() < 256 {
            let mut w = [0u8; 8];
            xof.read(&mut w[1..]);
            let v = u64::from_be_bytes(w) & ((1 << 52) - 1);
            if v < Q_C as u64 {
                coeffs.push(v);
            }
        }
        Opening { coeffs, salt }
    }
}

fn poly(v: &Poly64) -> Vec<u64> {
    v.0.iter().map(|&x| x as u64).collect()
}
fn output_polys(out: &AggregatedEncryptedVetKdShare) -> Vec<Vec<u64>> {
    out.c1_sum
        .iter()
        .chain([&out.c2_sum])
        .map(|p| p.0.iter().map(|&c| c as u64).collect())
        .collect()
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
    fn public(&self) -> Result<Public, String> {
        if self.master.threshold != 9
            || self.master.num_parties != 13
            || self.signers.len() != 9
            || self.signers.windows(2).any(|w| w[0] >= w[1])
            || self.signers[0] == 0
            || self.signers[8] > 13
            || self.sid >> 56 >= 5
            || self.sid & ((1 << 56) - 1) == 0
            || !(1..=1 << 20).contains(&self.use_index)
        {
            return Err("invalid derivation decision".into());
        }
        verify_ciphertext_zk_proof(self.master, self.scope, self.identity, self.ct)?;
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
        )?
        .expand()
    }
    fn peers(&self, id: u32) -> impl Iterator<Item = u32> + '_ {
        self.signers.iter().copied().filter(move |&j| j != id)
    }
    fn message(&self, c: &Contribution) -> Result<Hash, String> {
        c.claim()?.message(self.decision, self.sid, self.use_index)
    }
    /// Invoke only after the session WAL barrier. Share salts and pair roots must
    /// match the activated key material.
    pub fn contribute<R: Rng>(
        &self,
        rep: &ReplicaVetKdShare,
        salt: Hash,
        sk: &[u8; 4032],
        rng: &mut R,
    ) -> Result<Contribution, String> {
        let public = self.public()?;
        let id = rep.node_id;
        if !self.signers.contains(&id) || &rep.mpk != self.master {
            return Err("unselected replica".into());
        }
        let mut w = vec![Opening {
            coeffs: crate::committee::vetkd_share_to_u64(&rep.s0_share, &rep.s1_share),
            salt,
        }];
        for (count, bound) in [(21, 7), (1, 1 << 46)] {
            w.push(Opening {
                coeffs: (0..count * 256)
                    .map(|_| rng.random_range(0..bound))
                    .collect(),
                salt: rng.random(),
            });
        }
        let mut pairs = Vec::new();
        for j in self.peers(id) {
            let pair = self.pair(id, j)?;
            let k = Zeroizing::new(pair::derive(
                &pair.session,
                rep.prf_book.peer_seed(j).ok_or("missing pair seed")?,
            ));
            w.push(pair.opening(&k));
            pairs.push(pair.mask);
        }
        let lambda = lagrange_qc(self.signers)[&id] as u64;
        let mut quotient = Opening {
            coeffs: Vec::with_capacity(2816),
            salt: rng.random(),
        };
        let mut out = Vec::new();
        for k in 0..11 {
            let mut acc = Zeroizing::new([0i128; 512]);
            for m in 0..10 {
                let col = if k < 10 {
                    &public.a[m * 10 + k]
                } else {
                    &public.b[m]
                };
                for x in 0..256 {
                    let r = w[1].coeffs[256 * m + x] as i128 - 3;
                    for y in 0..256 {
                        acc[x + y] += r * col[y] as i128;
                    }
                }
            }
            for x in 0..256 {
                acc[x] += w[1].coeffs[(10 + k) * 256 + x] as i128 - 3;
            }
            if k == 10 {
                for m in 0..20 {
                    for x in 0..256 {
                        let s = mul_qc(lambda, w[0].coeffs[256 * m + x]) as i128;
                        for y in 0..256 {
                            acc[x + y] += s * public.u[m][y] as i128;
                        }
                    }
                }
                for x in 0..256 {
                    acc[x] += w[2].coeffs[x] as i128 - (1 << 45);
                    for (m, j) in self.peers(id).enumerate() {
                        acc[x] += if id < j { 1 } else { -1 } * (w[3 + m].coeffs[x] as i128);
                    }
                }
            }
            quotient
                .coeffs
                .extend(acc[256..].iter().map(|&x| mod_qc(x) as u64));
            out.push(
                (0..256)
                    .map(|x| mod_qc(acc[x] - acc[x + 256]) as u64)
                    .collect::<Vec<_>>(),
            );
        }
        w.push(quotient);
        let stmt = VetKdShare {
            context: public.context,
            epoch: self.epoch,
            sender: id,
            signers: self.signers,
            pair_contexts: &pairs,
            a: &public.a,
            b: &public.b,
            u: &public.u,
            output: &out,
        };
        let (commitments, proof) = stmt.prove(&w)?;
        let wire = |p: &Vec<u64>| WirePoly64(p.iter().map(|&x| x as i64).collect());
        let mut c = Contribution {
            node: id,
            output: AggregatedEncryptedVetKdShare {
                c1_sum: out[..10].iter().map(wire).collect(),
                c2_sum: wire(&out[10]),
            },
            commitments: commitments.into_iter().map(ByteArray::new).collect(),
            proof: ByteBuf::from(proof),
            signature: ByteBuf::new(),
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
        let public = self.public()?;
        if !shares
            .iter()
            .map(|c| c.node)
            .eq(self.signers.iter().copied())
        {
            return Err("wrong contribution set".into());
        }
        let mut h = BTreeMap::new();
        let mut sums = vec![vec![0i64; 256]; 11];
        for c in shares {
            c.output.validate()?;
            if c.proof.len() > MAX_VETKD_STARK_PROOF_BYTES
                || c.commitments.len() != 12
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
            let out = output_polys(&c.output);
            let mut pairs = Vec::new();
            for (m, j) in self.peers(c.node).enumerate() {
                pairs.push(self.pair(c.node, j)?.mask);
                let mask = c.commitments[3 + m];
                if c.node < j {
                    h.insert((c.node, j), mask);
                } else if h.remove(&(j, c.node)) != Some(mask) {
                    return Err("pair commitment mismatch".into());
                }
            }
            let stmt = VetKdShare {
                context: public.context,
                epoch: self.epoch,
                sender: c.node,
                signers: self.signers,
                pair_contexts: &pairs,
                a: &public.a,
                b: &public.b,
                u: &public.u,
                output: &out,
            };
            stmt.verify(
                &c.commitments.iter().map(|b| **b).collect::<Vec<_>>(),
                &c.proof,
            )?;
            for (sum, p) in sums.iter_mut().zip(out) {
                for (a, x) in sum.iter_mut().zip(p) {
                    *a = (*a + x as i64) % Q_C;
                }
            }
        }
        let last = sums.pop().unwrap();
        Ok(AggregatedEncryptedVetKdShare {
            c1_sum: sums.into_iter().map(WirePoly64).collect(),
            c2_sum: WirePoly64(last),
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

#[test]
fn nine_proved_contributions_recover_the_client_payload() {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(21);
    let books = crate::shamir::setup_pairwise_prf_network(13, &mut rng);
    let (master, reps) = run_pq_vetkd_dkg(9, 13, &books, &mut rng);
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
    let ids = [1, 2, 4, 6, 8, 9, 10, 11, 13];
    let mut versions = BTreeMap::new();
    for i in ids {
        for j in ids {
            if i < j {
                versions.insert((i, j), 1);
            }
        }
    }
    let sess = Session {
        chain: "v21",
        epoch: 3,
        sid: 11,
        use_index: 999,
        decision: [4; 32],
        request: [5; 32],
        signers: &ids,
        master: &master,
        scope: "test",
        identity: "acct",
        ct: &ct,
        tpk: &tpk,
        versions: &versions,
    };
    let mut auth = BTreeMap::new();
    let mut roots = BTreeMap::new();
    let mut contributions = Vec::new();
    for id in ids {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
        auth.insert(id, pk.into_bytes());
        let rep = &reps[&id];
        let salt = rng.random();
        roots.insert(
            id,
            ByteArray::new(
                crate::committee::compute_vetkd_share_commitment(
                    3,
                    id,
                    &rep.s0_share,
                    &rep.s1_share,
                    &salt,
                )
                .unwrap(),
            ),
        );
        let sk = Zeroizing::new(sk.into_bytes());
        contributions.push(sess.contribute(rep, salt, &sk, &mut rng).unwrap());
    }
    let agg = sess.aggregate(&contributions, &auth, &roots).unwrap();
    assert_eq!(
        client_decrypt_with_vetkd_share(&master, &tsk, &ct, &agg).unwrap(),
        b"sealed"
    );
    contributions[0].output.c1_sum[0].0[0] ^= 1;
    assert!(sess.aggregate(&contributions, &auth, &roots).is_err());
}
