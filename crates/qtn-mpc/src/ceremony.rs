//! Per-holder DKG and nonce preparation for protocol 21.
//! DKG short-secret sampling uses the random-square method (Damgård et al.,
//! Multiparty Computation, an Introduction, Algorithm 5). Only squares and
//! acceptance flags open. The secret signs and short candidates stay shared.
use super::*;
use crate::binding::{Checks, Freeze};
use qtn_core::{
    bitsliced_mpc::{MaliciousBitslicedMpcEngine, PackedShareBits},
    committee::ThresholdKeySlot as Slot,
    dkg::PqKeyTranscript,
    pq_vetkd::PqVetKdMasterPublicKey,
    ring::{
        compute_tr, expand_a, mat_vec_mul, mod_q, pk_encode, power2round_vec, w1_encode, Poly, K,
        L, W1_BYTES,
    },
    signing_batch::SlotLeaf,
    threshold::{Id, Manifest, Votes},
};
use qtn_zk::{
    delivery::Tree,
    threshold::{Block, Opening, Position, MASKS, SLOTS},
};
use serde_bytes::{ByteArray, ByteBuf};

#[derive(Clone, Debug, PartialEq, Eq, cbor2::Cbor)]
pub struct Plan {
    #[cbor(key = 1)]
    pub chain: String,
    #[cbor(key = 2)]
    pub slot: Slot,
    /// DKG ceremony identifier or the activated issuer key ID.
    #[cbor(key = 3)]
    pub key: Id,
    #[cbor(key = 4)]
    pub epoch: u64,
    #[cbor(key = 5)]
    pub number: u64,
    #[cbor(key = 6)]
    pub roster_root: Id,
    #[cbor(key = 7)]
    pub participants: Vec<u32>,
    /// Zero denotes DKG. A vetKD width of one selects an online SampleG quorum.
    /// For issuer keys this is the signing batch width.
    #[cbor(key = 8)]
    pub width: u8,
    /// Maximum simultaneous STARK provers. Use one on a shared host.
    #[cbor(key = 9)]
    pub proving_parallelism: u8,
}
impl Plan {
    pub fn session(&self) -> Result<Hash, String> {
        let m = self.participants.len();
        if m < 3 || m > qtn_core::committee::MAX_COMMITTEE_MEMBERS {
            return Err("invalid ceremony plan".into());
        }
        let max_f = if self.slot == Slot::VetKd {
            (qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD - 1) / 2
        } else {
            qtn_core::bitsliced_mpc::MAX_SIGNING_MPC_DEGREE
        };
        let min_f = if self.width == 0 {
            if m < 4 {
                return Err("DKG plan requires at least 4 BFT committee members".into());
            }
            let t = qtn_core::committee::bft_quorum(m);
            let f = (t - 1) / 2;
            if f > max_f {
                return Err(format!(
                    "committee threshold {t} exceeds slot {:?} active MPC capability",
                    self.slot
                ));
            }
            f
        } else {
            // `S01`: Non-zero `width` is a pre-signature or online-check session spanning
            // `2f + 1 <= m <= 3f + 1` members of the epoch committee (e.g. `9..=13` for ICA,
            // `11..=16` for Root, `3..=4` for 4-node devnet). Derive a compatible session fault
            // budget `f <= max_f` so `Plan::session()` accepts every valid quorum; `Network::validate`
            // and `start_plan` additionally verify exact consistency with the stored epoch committee.
            ((m - 1) / 2).min(max_f)
        };
        check_roster(&self.participants, min_f)?;
        if self.proving_parallelism == 0
            || self.proving_parallelism as usize > self.participants.len()
            || self.chain.is_empty()
            || self.epoch == 0
            || self.number == 0
            || self.key == Id::new([0; 32])
            || self.roster_root == Id::new([0; 32])
        {
            return Err("invalid ceremony plan".into());
        }
        if self.slot == Slot::VetKd && self.width != 0 {
            if self.width != 1 || m > qtn_core::pq_vetkd::MAX_VETKD_THRESHOLD {
                return Err("invalid SampleG quorum plan".into());
            }
        } else if self.width != 0 {
            qtn_zk::threshold::batch_slots(self.slot.tag_byte(), self.width, 0)?;
        }
        for &id in &self.participants {
            self.pos(id).profile()?;
        }
        hash("OfflinePlan", &(21u8, self))
    }
    fn pos(&self, sender: u32) -> Position {
        Position {
            slot: self.slot.tag_byte(),
            epoch: self.epoch,
            bundle: self.number,
            sender,
        }
    }
}

/// Common material contains no participant's opening. The full ML-DSA
/// transcript remains committee-internal, including t0.
pub enum KeyOutput {
    Signing(Box<PqKeyTranscript>),
    VetKd(PqVetKdMasterPublicKey),
}
pub struct LocalKey {
    pub public: KeyOutput,
    pub commitment_root: Id,
    pub commitments: BTreeMap<u32, Id>,
    pub share: Opening,
    /// Compact Module-MP12 `PQ-vetKD` vault bytes (empty for `ML-DSA-65`).
    pub vetkd_vault_bytes: Zeroizing<Vec<u8>>,
    pub pair_roots: BTreeMap<(u32, u32), Id>,
    pub book: qtn_core::shamir::PairwisePrfBook,
    pub votes: Votes,
}
pub struct LocalBundle {
    pub manifest: Manifest,
    pub leaves: Vec<SlotLeaf>,
    pub nonces: Vec<Opening>,
}

/// Shamir interpolation points are in the base field. Projecting a limb is
/// linear at those points. Full extension fields still protect sacrifice/MACs.
trait Prime: Scalar {
    const P: u64;
    fn base(v: u64) -> Self;
    fn limb(self) -> u64;
    fn only_base(self) -> Result<u64, String> {
        if self != Self::base(self.limb()) {
            Err("opened value outside base field".into())
        } else {
            Ok(self.limb())
        }
    }
}
impl Prime for Fq6 {
    const P: u64 = Q_MLDSA;
    fn base(x: u64) -> Self {
        Self::from_base(x)
    }
    fn limb(self) -> u64 {
        self.0[0]
    }
}
impl Prime for Qc3 {
    const P: u64 = Q_VETKD;
    fn base(x: u64) -> Self {
        Self([x % Q_VETKD, 0, 0])
    }
    fn limb(self) -> u64 {
        self.0[0]
    }
}

fn mul(x: u64, y: u64, p: u64) -> u64 {
    (x as u128 * y as u128 % p as u128) as u64
}
/// Tonelli-Shanks on public, nonzero squares only.
fn sqrt(x: u64, p: u64) -> Result<u64, String> {
    if x == 0 || x >= p || pow_mod(x, (p - 1) / 2, p) != 1 {
        return Err("not a nonzero square".into());
    }
    let mut s = (p - 1).trailing_zeros();
    let q = (p - 1) >> s;
    let z = match p {
        Q_MLDSA => 5,
        Q_VETKD => 19,
        _ => return Err("unsupported square-root field".into()),
    };
    let mut c = pow_mod(z, q, p);
    let mut r = pow_mod(x, (q + 1) / 2, p);
    let mut t = pow_mod(x, q, p);
    while t != 1 {
        let mut y = t;
        let mut i = 0;
        while y != 1 && i < s {
            y = mul(y, y, p);
            i += 1;
        }
        if i >= s {
            return Err("invalid square order".into());
        }
        let b = pow_mod(c, 1u64 << (s - i - 1), p);
        r = mul(r, b, p);
        c = mul(b, b, p);
        t = mul(t, c, p);
        s = i;
    }
    if mul(r, r, p) != x {
        return Err("incorrect field root".into());
    }
    Ok(r.min(p - r))
}

impl<T: MpcTransport> LocalMpcParticipant<T> {
    fn random_base<F: Prime>(&mut self, n: usize) -> Result<Zeroizing<Vec<F>>, String> {
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        while out.len() < n {
            let row = self.random_shares::<F>((n - out.len()).min(2 * self.vss_width::<F>()))?;
            out.extend(row.iter().map(|x| F::base(x.limb())));
        }
        Ok(out)
    }
    fn authenticate_row<F: Prime>(
        &mut self,
        alpha: F,
        values: &[F],
    ) -> Result<Vec<Auth<F>>, String> {
        let pairs = Zeroizing::new(values.iter().map(|&x| (alpha, x)).collect::<Vec<_>>());
        let macs = self.raw_products(&pairs)?;
        Ok(values
            .iter()
            .zip(macs.iter())
            .map(|(&x, &mac)| Auth { x, mac })
            .collect())
    }
    fn open_row<F: Prime>(&mut self, alpha: F, row: &[Auth<F>]) -> Result<Vec<u64>, String> {
        let mut out = Vec::with_capacity(row.len());
        for chunk in row.chunks((256 * 1024 - 32) / F::SIZE) {
            for v in self.checked_open(alpha, chunk)? {
                out.push(v.only_base()?);
            }
        }
        Ok(out)
    }
    fn random_bits<F: Prime>(&mut self, n: usize) -> Result<Zeroizing<Vec<F>>, String> {
        let mut bits = Zeroizing::new(Vec::with_capacity(n));
        let half = F::base((F::P + 1) / 2);
        for _ in 0..8 {
            let random = self.random_base::<F>(n - bits.len())?;
            let squares = self.raw_products(&Zeroizing::new(
                random.iter().map(|&x| (x, x)).collect::<Vec<_>>(),
            ))?;
            for (xs, ss) in random.chunks(4096).zip(squares.chunks(4096)) {
                for (&x, square) in xs.iter().zip(self.open(ss)?) {
                    let a = square.only_base()?;
                    if a == 0 {
                        continue;
                    }
                    let inv = F::base(pow_mod(sqrt(a, F::P)?, F::P - 2, F::P));
                    bits.push(x.mul(inv).add(F::at(1)).mul(half));
                }
            }
            if bits.len() == n {
                return Ok(bits);
            }
        }
        Err("square rejection budget exhausted".into())
    }
    // Public DKG samples/outputs are opened with the same signed, full
    // degree-f RS consistency checks as random squares. Do not authenticate
    // a value from scratch immediately before testing its own opening.
    fn open_public<F: Prime>(&mut self, values: &[F]) -> Result<Vec<u64>, String> {
        let mut out = Vec::with_capacity(values.len());
        for row in values.chunks((256 * 1024 - 32) / F::SIZE) {
            for v in self.open(row)? {
                out.push(v.only_base()?);
            }
        }
        Ok(out)
    }
    fn short<F: Prime>(&mut self, n: usize) -> Result<Zeroizing<Vec<F>>, String> {
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        let one = F::at(1);
        let mut remaining = 4 * n + 64;
        while out.len() < n {
            let count = ((n - out.len()) * 2 + 16).min(4096).min(remaining);
            if count == 0 {
                return Err("short sampling budget exhausted".into());
            }
            remaining -= count;
            let bits = self.random_bits::<F>(4 * count)?;
            // x<9 iff the top bit is zero or all three low bits are zero.
            let pairs = Zeroizing::new(
                bits.chunks_exact(4)
                    .map(|b| (one.sub(b[0]), one.sub(b[1])))
                    .collect::<Vec<_>>(),
            );
            let xy = self.raw_products(&pairs)?;
            let pairs = Zeroizing::new(
                xy.iter()
                    .zip(bits.chunks_exact(4))
                    .map(|(&x, b)| (x, one.sub(b[2])))
                    .collect::<Vec<_>>(),
            );
            let xyz = self.raw_products(&pairs)?;
            let pairs = Zeroizing::new(
                xyz.iter()
                    .zip(bits.chunks_exact(4))
                    .map(|(&x, b)| (one.sub(x), b[3]))
                    .collect::<Vec<_>>(),
            );
            let invalid = self.raw_products(&pairs)?;
            let flags = self.open_public(&invalid)?;
            for (b, flag) in bits.chunks_exact(4).zip(flags) {
                if flag > 1 {
                    return Err("invalid sampling flag".into());
                }
                if flag == 0 && out.len() < n {
                    let v = b
                        .iter()
                        .enumerate()
                        .fold(F::default(), |a, (i, &x)| a.add(x.mul(F::at(1 << i))));
                    out.push(F::base(v.sub(F::at(4)).limb()));
                }
            }
        }
        Ok(out)
    }

    fn signing_key(
        &mut self,
        plan: &Plan,
        rho: Hash,
    ) -> Result<(KeyOutput, Zeroizing<Vec<u64>>, Hash), String> {
        let low = self.short::<Fq6>((K + L) * 256)?;
        let s1 = Zeroizing::new(std::array::from_fn::<_, L, _>(|i| {
            Poly(std::array::from_fn(|j| low[i * 256 + j].limb() as i32))
        }));
        let a_hat = expand_a(&rho);
        let applied = Zeroizing::new(mat_vec_mul(&a_hat, &s1));
        let t = Zeroizing::new(
            (0..K * 256)
                .map(|i| Fq6::base(applied[i / 256].0[i % 256] as u64).add(low[L * 256 + i]))
                .collect::<Vec<_>>(),
        );
        let raw = self.open_public(&t)?;
        let t_full =
            std::array::from_fn(|i| Poly(std::array::from_fn(|j| raw[256 * i + j] as i32)));
        let (t1, t0) = power2round_vec(&t_full);
        let pk_bytes = pk_encode(&rho, &t1);
        let digest = hash(
            "DkgSigningOutput",
            &(Bytes::new(&rho), &raw, Bytes::new(&pk_bytes)),
        )?;
        let tr = Box::new(PqKeyTranscript {
            key_id: hex::encode(hash("IssuerKey", &Bytes::new(&pk_bytes))?),
            key_slot_tag: plan.slot.tag_byte(),
            threshold: 2 * self.f + 1,
            num_parties: self.ids.len(),
            dealer_count: self.ids.len(),
            generation: plan.epoch,
            rho,
            a_hat,
            t_full,
            t1,
            t0,
            pk_bytes,
            tr: compute_tr(&pk_bytes),
            s1_poseidon_commitments: BTreeMap::new(),
            pairwise_seed_commitments: BTreeMap::new(),
        });
        Ok((
            KeyOutput::Signing(tr),
            Zeroizing::new(low[..L * 256].iter().map(|x| x.limb()).collect()),
            digest,
        ))
    }
}

/// The concrete holder seals to the pinned recipient ML-KEM public key.
/// Only the addressed recipient may recover the plaintext.
pub trait OfflineDelivery {
    fn seal(&self, receiver: u32, context: Hash, bytes: &[u8]) -> Result<Vec<u8>, String>;
    fn open(&self, context: Hash, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, String>;
}
fn pack(xs: &[u64]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(8 * xs.len()));
    for x in xs {
        out.extend(x.to_be_bytes());
    }
    out
}
fn unpack(b: &[u8], len: usize, p: u64) -> Result<Zeroizing<Vec<u64>>, String> {
    if b.len() != len * 8 {
        return Err("invalid offline row length".into());
    }
    let v = Zeroizing::new(
        b.chunks_exact(8)
            .map(|x| u64::from_be_bytes(x.try_into().unwrap()))
            .collect::<Vec<_>>(),
    );
    if v.iter().any(|&x| x >= p) {
        return Err("noncanonical offline row".into());
    }
    Ok(v)
}
fn evaluate_zero(coeff: &[u64], width: usize, id: u32, p: u64) -> Zeroizing<Vec<u64>> {
    let mut result = Zeroizing::new(vec![0; width]);
    for row in coeff.chunks_exact(width).rev() {
        for (x, &a) in result.iter_mut().zip(row) {
            *x = mul((*x + a) % p, id as u64, p);
        }
    }
    result
}
fn fold(xs: &[u64], width: usize, theta: &[Vec<u64>], p: u64) -> Zeroizing<Vec<u64>> {
    let n = theta[0].len();
    let mut out = Zeroizing::new(xs[n * width..].to_vec());
    for (row, weights) in out.chunks_exact_mut(width).zip(theta) {
        for (input, &a) in xs.chunks_exact(width).zip(weights) {
            for (x, &y) in row.iter_mut().zip(input) {
                *x = (*x + mul(y, a, p)) % p;
            }
        }
    }
    out
}
struct Bound {
    transcript: Id,
    commitments: BTreeMap<u32, Vec<Id>>,
    openings: Vec<Opening>,
}
impl<T: MpcTransport> LocalMpcParticipant<T> {
    // Chunked broadcasts remain committing and transcript-ordered. Only the
    // final proof can vary in length; every other shape follows the plan.
    fn gather_folds(
        &mut self,
        kind: crate::wire::FoldedDeal,
        values: &[u64],
    ) -> Result<BTreeMap<u32, crate::wire::Assembly>, String> {
        use crate::wire::{Assembly, Fragment, FRAGMENT_BYTES};
        // At most one sender/recipient object per roster entry. Both
        // outbound and inbound buffers have independent fixed bounds.
        if self.ids.len() * kind.bytes() > 32 * 1024 * 1024 {
            return Err("fold buffer budget".into());
        }
        let bytes = kind.pack(values)?;
        let root = Tree::new(
            "OfflineFragments",
            &bytes
                .chunks(FRAGMENT_BYTES)
                .map(|c| c.to_vec())
                .collect::<Vec<_>>(),
        )?
        .root();
        let roots = self.gather(&root[..])?;
        let mut incoming = BTreeMap::new();
        let mut outgoing = Vec::new();
        for &id in &self.ids {
            incoming.insert(
                id,
                Assembly::new(
                    self.session,
                    id,
                    self.id,
                    kind,
                    roots[&id]
                        .as_slice()
                        .try_into()
                        .map_err(|_| "bad fold root")?,
                    std::time::Duration::from_secs(180),
                )?,
            );
            outgoing.push(
                Fragment::split(self.session, self.id, id, kind, &bytes, &self.sk)?.into_iter(),
            );
        }
        for _ in 0..kind.bytes().div_ceil(FRAGMENT_BYTES) {
            let send = outgoing
                .iter_mut()
                .map(|row| {
                    postcard::to_allocvec(&row.next().ok_or("missing fold fragment")?)
                        .map(Zeroizing::new)
                        .map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let rows = self.exchange(21, 9, send)?;
            for (&id, body) in self.ids.iter().zip(rows) {
                incoming
                    .get_mut(&id)
                    .ok_or("bad dealer")?
                    .accept(&body, &self.keys[&id])?;
            }
        }
        Ok(incoming)
    }
    fn gather(&mut self, bytes: &[u8]) -> Result<BTreeMap<u32, Vec<u8>>, String> {
        let mut out: BTreeMap<_, _> = self
            .ids
            .iter()
            .map(|&id| (id, Vec::with_capacity(bytes.len())))
            .collect();
        for chunk in bytes.chunks(240 * 1024) {
            let all = self.broadcast(21, chunk)?;
            for (dst, row) in out.values_mut().zip(all) {
                dst.extend_from_slice(&row);
            }
        }
        Ok(out)
    }
    fn approvals(&mut self, label: &str, digest: &Hash) -> Result<Votes, String> {
        let vote = sign_threshold_vote(self.id, label, digest, &self.sk)?;
        // COSE encodings can differ in length at integer boundaries.
        let mut padded = vec![0; 4096];
        if vote.len() > padded.len() - 2 {
            return Err("oversized ceremony vote".into());
        }
        padded[..2].copy_from_slice(&(vote.len() as u16).to_be_bytes());
        padded[2..2 + vote.len()].copy_from_slice(&vote);
        self.gather(&padded)?
            .into_iter()
            .map(|(id, row)| {
                let n = u16::from_be_bytes(row[..2].try_into().unwrap()) as usize;
                let sig = row.get(2..2 + n).ok_or("truncated approval")?;
                if row[2 + n..].iter().any(|&x| x != 0) {
                    return Err("noncanonical vote".into());
                }
                verify_threshold_vote(id, label, digest, sig, &self.keys[&id])?;
                Ok((id, ByteBuf::from(sig.to_vec())))
            })
            .collect()
    }

    fn start_plan(&mut self, plan: &Plan) -> Result<(), String> {
        check_roster(&plan.participants, self.f)?;
        if self.round != 0
            || plan.participants != self.ids
            || plan.session()? != self.session
            || (plan.width == 0
                && self.f != (qtn_core::committee::bft_quorum(self.ids.len()) - 1) / 2)
        {
            return Err("incorrect offline roster or session".into());
        }
        self.approvals("OfflinePlan", &plan.session()?)?;
        Ok(())
    }

    fn lift_deliveries(
        &mut self,
        io: &impl OfflineDelivery,
        width: usize,
        p: u64,
        coeff: &[u64],
    ) -> Result<(BTreeMap<u32, Id>, BTreeMap<u32, Zeroizing<Vec<u64>>>), String> {
        let ctx = |session: Hash, i, j| hash("OfflineDelivery", &(Id::new(session), i, j));
        let mut cts = Vec::new();
        for &j in &self.ids {
            let point = evaluate_zero(coeff, width, j, p);
            cts.push(io.seal(j, ctx(self.session, self.id, j)?, &pack(&point))?);
        }
        let tree = Tree::new("OfflineCiphertexts", &cts)?;
        let roots = self
            .gather(tree.root().as_slice())?
            .into_iter()
            .map(|(i, r)| Ok((i, Id::new(r.try_into().map_err(|_| "wrong root size")?))))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let mut wire: Vec<_> = cts
            .into_iter()
            .enumerate()
            .map(|(idx, mut ct)| {
                for h in tree.path(idx)? {
                    ct.extend(*h);
                }
                Ok(Zeroizing::new(ct))
            })
            .collect::<Result<_, String>>()?;
        let total = wire[0].len();
        if total > 512 * 1024 || wire.iter().any(|v| v.len() != total) {
            return Err("invalid encrypted lift dimensions".into());
        }
        let mut collected: Vec<_> = self
            .ids
            .iter()
            .map(|_| Zeroizing::new(Vec::with_capacity(total)))
            .collect();
        for start in (0..total).step_by(240 * 1024) {
            let end = (start + 240 * 1024).min(total);
            let parts = self.exchange(
                21,
                8,
                wire.iter_mut()
                    .map(|v| Zeroizing::new(v[start..end].to_vec()))
                    .collect(),
            )?;
            for (buf, chunk) in collected.iter_mut().zip(parts) {
                if chunk.len() != end - start {
                    return Err("truncated lift delivery".into());
                }
                buf.extend_from_slice(&chunk);
            }
        }
        let idx = self
            .ids
            .iter()
            .position(|&i| i == self.id)
            .ok_or("absent receiver")?;
        let cut = total
            .checked_sub(32 * tree.path(idx)?.len())
            .ok_or("missing delivery path")?;
        let mut points = BTreeMap::new();
        for (&i, value) in self.ids.iter().zip(collected) {
            let (ct, path) = value.split_at(cut);
            let siblings = path
                .chunks_exact(32)
                .map(|x| Id::new(x.try_into().unwrap()))
                .collect::<Vec<_>>();
            Tree::verify(
                "OfflineCiphertexts",
                roots[&i],
                idx,
                self.ids.len(),
                ct,
                &siblings,
            )?;
            let plain = io.open(ctx(self.session, i, self.id)?, ct)?;
            points.insert(i, unpack(&plain, width, p)?);
        }
        Ok((roots, points))
    }

    async fn bind<F: Prime, Fut: std::future::Future<Output = Result<(), String>>>(
        &mut self,
        plan: &Plan,
        io: &impl OfflineDelivery,
        alpha: F,
        mut low: Zeroizing<Vec<u64>>,
        output_root: Id,
        journal: impl FnOnce(Hash) -> Fut,
    ) -> Result<Bound, String> {
        let pos = plan.pos(self.id);
        let profile = pos.profile()?;
        let width = profile.num_coeffs();
        let dkg = plan.width == 0;
        let n = if dkg { 1 } else { SLOTS };
        if low.len() != n * width || profile.modulus() != F::P || low.iter().any(|&x| x >= F::P) {
            return Err("wrong low output".into());
        }
        let p = F::P;
        let masks = self.random_base::<F>(MASKS * width)?;
        let mut all = Zeroizing::new(Vec::with_capacity(low.len() + masks.len()));
        all.extend_from_slice(&low);
        all.extend(masks.iter().map(|x| x.limb()));
        low = all;
        // Authenticate independently of any openings or challenge weights.
        let auth = self.authenticate_row(
            alpha,
            &Zeroizing::new(low.iter().map(|&x| F::base(x)).collect::<Vec<_>>()),
        )?;
        let low_root = Id::new(self.transcript());
        let degree = 2 * self.f;
        let mut coeff = Zeroizing::new(
            (0..low.len() * degree)
                .map(|_| self.rng.random_range(0..p))
                .collect::<Vec<_>>(),
        );
        let (roots, points) = self.lift_deliveries(io, low.len(), p, &coeff)?;
        let mut lifted = low.clone();
        for point in points.values() {
            for (x, &v) in lifted.iter_mut().zip(point.iter()) {
                *x = (*x + v) % p;
            }
        }
        let mut openings = Vec::new();
        let mut local = Vec::new();
        for (i, values) in lifted.chunks_exact(width).enumerate() {
            let o = Opening {
                coeffs: values.to_vec(),
                salt: self.rng.random(),
            };
            let block = match (dkg, i < n) {
                (true, true) => Block::Secret,
                (true, false) => Block::DkgMask((i - n) as u8),
                (false, true) => Block::Nonce(i as u8),
                (false, false) => Block::Mask((i - n) as u8),
            };
            local.extend(pos.commit(block, &o)?);
            openings.push(o);
        }
        let commitments: BTreeMap<_, Vec<_>> = self
            .gather(&local)?
            .into_iter()
            .map(|(i, bytes)| {
                (
                    i,
                    bytes
                        .chunks_exact(32)
                        .map(|x| Id::new(x.try_into().unwrap()))
                        .collect(),
                )
            })
            .collect();
        let mut freeze = Freeze {
            chain: plan.chain.clone(),
            slot: pos.slot,
            key: plan.key,
            epoch: pos.epoch,
            number: pos.bundle,
            dkg,
            participants: self.ids.clone(),
            dealers: self.ids.clone(),
            low_root,
            output_root,
            delivery_roots: roots,
            commitments: commitments.clone(),
            coins: BTreeMap::new(),
        };
        let seed = Zeroizing::new(self.rng.random::<Hash>());
        let commitment = freeze.commitment(self.id, &Id::new(*seed))?;
        freeze.coins = self
            .gather(&commitment[..])?
            .into_iter()
            .map(|(i, c)| (i, Id::new(c.try_into().unwrap())))
            .collect();
        let root = freeze.digest()?;
        journal(root).await?;
        let votes = self.approvals("BindFreeze", &root)?;
        let reveals = self
            .gather(seed.as_slice())?
            .into_iter()
            .map(|(i, c)| (i, Id::new(c.try_into().unwrap())))
            .collect();
        let frozen = freeze.reveal(&self.keys, &votes, &reveals)?;
        let theta = frozen.scalars()?;
        let mut g = Zeroizing::new(vec![0u64; MASKS * degree * width]);
        for (power, raw) in coeff.chunks_exact(low.len()).enumerate() {
            let row = fold(raw, width, &theta, p);
            for c in 0..MASKS {
                let start = (c * degree + power) * width;
                g[start..start + width].copy_from_slice(&row[c * width..(c + 1) * width]);
            }
        }
        coeff.zeroize();
        let mut dealers = BTreeMap::new();
        let kind = crate::wire::FoldedDeal::for_slot_degree(plan.slot, degree)?;
        for (i, assembly) in self.gather_folds(kind, &g)? {
            let mut poly = Zeroizing::new(kind.unpack(&assembly.finish()?)?);
            let fold_recv = fold(&points[&i], width, &theta, p);
            for (chunk, want) in poly
                .chunks_exact(degree * width)
                .zip(fold_recv.chunks_exact(width))
            {
                if evaluate_zero(chunk, width, self.id, p).as_slice() != want {
                    return Err("dealer fold differs from private evaluation".into());
                }
            }
            dealers.insert(i, std::mem::take(&mut *poly));
        }
        drop(points);
        let mut masked = Vec::with_capacity(MASKS * width);
        for (c, row) in theta.iter().enumerate() {
            for j in 0..width {
                let mut v = auth[(n + c) * width + j].scale(F::at(1));
                for (k, &a) in row.iter().enumerate() {
                    v = v.add(&auth[k * width + j].scale(F::base(a)));
                }
                masked.push(v);
            }
        }
        let constants = self.open_row(alpha, &masked)?;
        let mac_root = Id::new(self.transcript());
        let disclose = |this: &mut Self, row: &[u64]| -> Result<BTreeMap<u32, Vec<u64>>, String> {
            this.gather(&pack(row))?
                .into_iter()
                .map(|(i, b)| {
                    let mut x = unpack(&b, row.len(), p)?;
                    Ok((i, std::mem::take(&mut *x)))
                })
                .collect()
        };
        let low = disclose(self, &fold(&low, width, &theta, p))?;
        let basis = &self.ids[..=self.f];
        let weights = qtn_zk::field_ext::lagrange_weights_at(basis, 0, p)?;
        for (j, &expected) in constants.iter().enumerate() {
            let actual = basis
                .iter()
                .zip(&weights)
                .fold(0u64, |a, (i, &w)| (a + mul(low[i][j], w, p)) % p);
            if actual != expected {
                return Err("unchecked low opening".into());
            }
        }
        let final_points = disclose(self, &fold(&lifted, width, &theta, p))?;
        let checks = Checks {
            dealers,
            low,
            final_points,
            mac_root,
        };
        let keys = self.keys.clone();
        let checked = frozen.confirm_with(checks, &keys, |d| self.approvals("BindChecks", d))?;
        // The schedule is part of the signed plan. Wait for every participant
        // to finish its wave before starting the next memory-heavy proof.
        let mut proof = None;
        for wave in plan
            .participants
            .chunks(usize::from(plan.proving_parallelism))
        {
            if wave.contains(&self.id) {
                proof = Some(checked.prove(self.id, &openings)?);
            }
            let last = wave.last().ok_or("empty prover wave")?.to_be_bytes();
            if self
                .broadcast(21, &last)?
                .iter()
                .any(|x| x.as_slice() != last)
            {
                return Err("inconsistent proving schedule".into());
            }
        }
        let proof = proof.ok_or("unassigned prover")?;
        let limit = qtn_zk::threshold::MAX_PROOF;
        if proof.len() > limit {
            return Err("oversized offline proof".into());
        }
        let lengths = self.gather(&(proof.len() as u32).to_be_bytes())?;
        let lengths = lengths
            .into_iter()
            .map(|(id, raw)| {
                let len =
                    u32::from_be_bytes(raw.try_into().map_err(|_| "bad proof length")?) as usize;
                if !(1..=limit).contains(&len) {
                    return Err("invalid offline proof length");
                }
                Ok((id, len))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let max = *lengths.values().max().ok_or("no provers")?;
        let mut proofs = BTreeMap::new();
        const CHUNK: usize = 240 * 1024;
        // Same number of transcript rounds for everyone, no padding on the wire.
        for start in (0..max).step_by(CHUNK) {
            let end = (start + CHUNK).min(proof.len());
            let rows = self.broadcast(21, &proof[start.min(end)..end])?;
            for (&id, row) in self.ids.iter().zip(rows) {
                if row.len() != lengths[&id].saturating_sub(start).min(CHUNK) {
                    return Err("wrong offline proof framing".into());
                }
                proofs
                    .entry(id)
                    .or_insert_with(Vec::new)
                    .extend_from_slice(&row);
            }
        }
        let transcript = Id::new(checked.verify_all(&proofs)?);
        self.approvals("BindComplete", &transcript)?;
        openings.truncate(n);
        Ok(Bound {
            transcript,
            commitments,
            openings,
        })
    }

    pub async fn distributed_dkg<Fut: std::future::Future<Output = Result<(), String>>>(
        mut self,
        plan: &Plan,
        io: &impl OfflineDelivery,
        journal: impl FnOnce(Hash) -> Fut,
    ) -> Result<LocalKey, String> {
        if plan.width != 0 {
            return Err("not a DKG plan".into());
        }
        self.start_plan(plan)?;
        let mut book = qtn_core::shamir::PairwisePrfBook {
            peer_seeds: BTreeMap::new(),
        };
        let mut pair_roots = BTreeMap::new();

        if plan.slot == Slot::VetKd {
            let threshold = 2 * self.f + 1;
            let dkg_out = crate::vetkd_trapdoor_dkg::run_participant_mp12_trapdoor_dkg(
                &mut self,
                plan.epoch,
                threshold,
                qtn_core::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS,
                book.clone(),
            )?;
            let key_id = Id::new(dkg_out.mpk.master_key_id()?);
            let mine = Zeroizing::new(
                self.ids
                    .iter()
                    .map(|_| self.rng.random::<Hash>())
                    .collect::<Vec<_>>(),
            );
            let session = Id::new(self.session);
            let commit =
                |a: u32, b: u32, x: &[u8]| hash("PairCommit", &(session, a, b, Bytes::new(x)));
            let pair_coms = self
                .ids
                .iter()
                .zip(mine.iter())
                .map(|(&j, x)| commit(self.id, j, x).map(|d| Zeroizing::new(d.to_vec())))
                .collect::<Result<Vec<_>, _>>()?;
            let fixed = self.exchange(21, 10, pair_coms)?;
            if fixed.iter().any(|d| d.len() != 32) {
                return Err("bad pair commitment".into());
            }
            let incoming = self.exchange(
                21,
                9,
                mine.iter().map(|s| Zeroizing::new(s.to_vec())).collect(),
            )?;
            let mut roots = Vec::new();
            for (((&j, own), remote), expected) in
                self.ids.iter().zip(mine.iter()).zip(incoming).zip(fixed)
            {
                if remote.len() != 32 || commit(j, self.id, &remote)? != expected.as_slice() {
                    return Err("invalid pair contribution".into());
                }
                if j == self.id {
                    continue;
                }
                let (a, b, x, y) = if self.id < j {
                    (self.id, j, own.as_slice(), remote.as_slice())
                } else {
                    (j, self.id, remote.as_slice(), own.as_slice())
                };
                let seed = Zeroizing::new(hash(
                    "PairAgreement",
                    &(Id::new(self.session), a, b, Bytes::new(x), Bytes::new(y)),
                )?);
                let domain = hash(
                    "PairRoot",
                    &(21u8, &plan.chain, 3u8, key_id, plan.epoch, a, b, 1u64),
                )?;
                roots.extend(qtn_zk::vetkd_air::pair::derive(&domain, &seed));
                book.peer_seeds.insert(j, *seed);
            }
            for (i, bytes) in self.gather(&roots)? {
                if bytes.len() != 32 * (self.ids.len() - 1) {
                    return Err("invalid pair root row".into());
                }
                for (&j, digest) in self
                    .ids
                    .iter()
                    .filter(|&&j| j != i)
                    .zip(bytes.chunks_exact(32))
                {
                    let index = (i.min(j), i.max(j));
                    let root = Id::new(digest.try_into().unwrap());
                    let _ = qtn_zk::poseidon::bytes_to_digest(&root)?;
                    if pair_roots.insert(index, root).is_some_and(|v| v != root) {
                        return Err("pair root disagreement".into());
                    }
                }
            }
            let expected_pairs = (self.ids.len() * (self.ids.len() - 1)) / 2;
            if pair_roots.len() != expected_pairs {
                return Err("incomplete pair roots".into());
            }

            let commitments: BTreeMap<u32, Id> = dkg_out
                .all_member_commitments
                .into_iter()
                .map(|(i, c)| (i, Id::new(c)))
                .collect();
            let commitment_root = Id::new(hash(
                "VetKdTrapdoorBind",
                &(
                    plan,
                    key_id,
                    Bytes::new(&self.transcript()),
                    &commitments,
                    &pair_roots,
                ),
            )?);
            journal(*commitment_root).await?;
            let _ = self.approvals("BindComplete", &commitment_root)?;
            let completed = hash(
                "CommitteeOutput",
                &(plan, key_id, commitment_root, &commitments, &pair_roots),
            )?;
            let votes = self.approvals("CommitteeOutput", &completed)?;
            let vetkd_vault_bytes =
                qtn_core::committee::vetkd_share_to_vault_bytes(&dkg_out.replica_share);
            let share = Opening {
                coeffs: Vec::new(),
                salt: dkg_out.replica_share.salt_pad,
            };
            return Ok(LocalKey {
                public: KeyOutput::VetKd(dkg_out.mpk),
                commitment_root,
                commitments,
                share,
                vetkd_vault_bytes,
                pair_roots,
                book,
                votes,
            });
        }

        let rho = self.coin(21)?.random();
        let alpha = self.random_shares::<Fq6>(1)?[0];
        let (mut public, low, digest) = self.signing_key(plan, rho)?;
        let mut bound = self
            .bind(plan, io, alpha, low, Id::new(digest), journal)
            .await?;
        let key_id = match &public {
            KeyOutput::Signing(tr) => Id::new(hash("IssuerKey", &Bytes::new(&tr.pk_bytes))?),
            KeyOutput::VetKd(_) => unreachable!("VetKd handled above"),
        };
        let commitments: BTreeMap<_, _> = bound
            .commitments
            .into_iter()
            .map(|(i, c)| (i, c[0]))
            .collect();
        if let KeyOutput::Signing(tr) = &mut public {
            tr.s1_poseidon_commitments = commitments.iter().map(|(&i, c)| (i, **c)).collect();
            tr.pairwise_seed_commitments = pair_roots.iter().map(|(&ij, c)| (ij, **c)).collect();
        }
        let completed = hash(
            "CommitteeOutput",
            &(plan, key_id, bound.transcript, &commitments, &pair_roots),
        )?;
        let votes = self.approvals("CommitteeOutput", &completed)?;
        Ok(LocalKey {
            public,
            commitment_root: bound.transcript,
            share: bound.openings.pop().ok_or("missing key")?,
            vetkd_vault_bytes: Zeroizing::new(Vec::new()),
            commitments,
            book,
            pair_roots,
            votes,
        })
    }
}

impl<T: MpcTransport> LocalMpcParticipant<T> {
    /// The packed sampler can piggyback several dealer rows on a single round.
    /// Fragment only the over-limit rows, keeping every physical packet <= 256 KiB.
    fn packed_exchange(
        &mut self,
        phase: u8,
        mut peers: BTreeMap<u32, Vec<u8>>,
    ) -> Result<BTreeMap<u32, Zeroizing<Vec<u8>>>, String> {
        const CHUNK: usize = 256 * 1024 - 8;
        const LIMIT: usize = 8 * 1024 * 1024;
        let rows: Vec<_> = self
            .ids
            .iter()
            .map(|i| Zeroizing::new(peers.remove(i).unwrap_or_default()))
            .collect();
        let max = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        if max > LIMIT || !peers.is_empty() {
            return Err("bad packed MPC row".into());
        }
        let packets = rows
            .iter()
            .map(|row| {
                let mut pkt = Zeroizing::new(Vec::with_capacity(8 + CHUNK.min(row.len())));
                pkt.extend((max as u32).to_be_bytes());
                pkt.extend((row.len() as u32).to_be_bytes());
                pkt.extend_from_slice(&row[..CHUNK.min(row.len())]);
                pkt
            })
            .collect();
        let first = self.exchange(Binary::DOMAIN, phase, packets)?;
        let mut longest = max;
        let mut lengths = Vec::with_capacity(rows.len());
        let mut incoming = Vec::with_capacity(rows.len());
        for row in first {
            let prefix = row.get(..8).ok_or("missing packed MPC length")?;
            let advertised = u32::from_be_bytes(prefix[..4].try_into().unwrap()) as usize;
            let len = u32::from_be_bytes(prefix[4..].try_into().unwrap()) as usize;
            if advertised > LIMIT || len > advertised || row.len() != 8 + len.min(CHUNK) {
                return Err("incorrect packed MPC length".into());
            }
            longest = longest.max(advertised);
            lengths.push(len);
            incoming.push(Zeroizing::new(row[8..].to_vec()));
        }
        for start in (CHUNK..longest).step_by(CHUNK) {
            let packets = rows
                .iter()
                .map(|row| {
                    let end = (start + CHUNK).min(row.len());
                    Zeroizing::new(row[start.min(end)..end].to_vec())
                })
                .collect();
            for ((buf, len), part) in incoming.iter_mut().zip(&lengths).zip(self.exchange(
                Binary::DOMAIN,
                phase,
                packets,
            )?) {
                if part.len() != len.saturating_sub(start).min(CHUNK) {
                    return Err("wrong packed MPC fragment".into());
                }
                buf.extend_from_slice(&part);
            }
        }
        Ok(self.ids.iter().copied().zip(incoming).collect())
    }

    /// Generate all degree-f nonce shares and open only authenticated HighBits.
    /// The binding ceremony performs the independent lift to degree 2f.
    fn sample_nonces(
        &mut self,
        tr: &PqKeyTranscript,
        bundle: u64,
        slots: usize,
    ) -> Result<(Zeroizing<Vec<u64>>, Vec<ByteArray<W1_BYTES>>), String> {
        let ids = self.ids.clone();
        let (session, f) = (self.session, self.f);
        let mut engine =
            MaliciousBitslicedMpcEngine::bootstrap(self.id, &ids, f, 0, |phase, rows| {
                self.packed_exchange(phase, rows)
            })?;
        let ny = slots * L * 256;
        let nw = slots * K * 256;
        let (y, duplicate, mask, sum) = engine.sample_offline_20bit_y_and_w_masks(ny, nw, f)?;
        drop(duplicate);
        let mut delta = Zeroizing::new(Vec::with_capacity(3 * nw));
        for (slot, row) in y.chunks_exact(L * 256).enumerate() {
            let input = Zeroizing::new(std::array::from_fn(|j| {
                Poly(std::array::from_fn(|k| row[256 * j + k]))
            }));
            let w = Zeroizing::new(mat_vec_mul(&tr.a_hat, &input));
            for (j, x) in w.iter().flat_map(|p| p.0.iter()).enumerate() {
                let v = mod_q(*x as i64 - mask[slot * K * 256 + j] as i64);
                delta.extend_from_slice(&v.to_le_bytes()[..3]);
            }
        }
        let dealers = engine.num_dealers;
        let planes = engine.reconstruct_sum_high_bits_mod_q_with_delta_bcast(
            &sum,
            dealers,
            nw,
            &delta,
            |ctx, rows| {
                let shares = rows
                    .iter()
                    .map(|row| {
                        if row.len() != 3 * nw {
                            return Err("wrong masked HighBits length");
                        }
                        row.chunks_exact(3)
                            .map(|x| {
                                let v = i32::from_le_bytes([x[0], x[1], x[2], 0]);
                                if v as u64 >= Q_MLDSA {
                                    return Err("noncanonical masked HighBits");
                                }
                                Ok(v)
                            })
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(ctx
                    .open_degree_d(&shares)?
                    .into_iter()
                    .map(|v| mod_q(v as i64) as u32)
                    .collect())
            },
        )?;
        let packed = PackedShareBits::concat(
            &[&planes[0], &planes[1], &planes[2], &planes[3]],
            engine.is_core(),
        );
        let bits =
            engine.authenticate_and_open_bits_with_spdz_mac(session, bundle, &packed, false)?;
        if bits.len() != 4 * nw {
            return Err("wrong HighBits count".into());
        }
        let outputs = (0..slots)
            .map(|slot| {
                let high = std::array::from_fn(|k| {
                    Poly(std::array::from_fn(|j| {
                        let offset = (slot * K + k) * 256 + j;
                        (0..4).fold(0i32, |v, b| v | (i32::from(bits[b * nw + offset]) << b))
                    }))
                });
                ByteArray::new(w1_encode(&high))
            })
            .collect();
        Ok((
            Zeroizing::new(y.iter().map(|&v| v as u64).collect()),
            outputs,
        ))
    }

    pub async fn distributed_nonces<Fut: std::future::Future<Output = Result<(), String>>>(
        mut self,
        plan: &Plan,
        io: &impl OfflineDelivery,
        tr: &PqKeyTranscript,
        journal: impl FnOnce(Hash) -> Fut,
    ) -> Result<LocalBundle, String> {
        if plan.width == 0
            || plan.slot == Slot::VetKd
            || tr.threshold < 2 * self.f + 1
            || tr.threshold > tr.num_parties
            || self.ids.len() < tr.threshold
            || self.ids.len() > tr.num_parties
            || tr.generation != plan.epoch
            || hash("IssuerKey", &Bytes::new(&tr.pk_bytes))? != *plan.key
            || pk_encode(&tr.rho, &tr.t1) != tr.pk_bytes
            || power2round_vec(&tr.t_full) != (tr.t1, tr.t0)
            || compute_tr(&tr.pk_bytes) != tr.tr
            || expand_a(&tr.rho) != tr.a_hat
        {
            return Err("issuer transcript does not match the offline plan".into());
        }
        self.start_plan(plan)?;
        let alpha = self.random_shares::<Fq6>(1)?[0];
        // Joint 20-bit sum modulo 2^20, shifted to [1-gamma1, gamma1].
        // No rejection or filtering on the low bits of A*y.
        let (low, outputs) = self.sample_nonces(tr, plan.number, SLOTS)?;
        let public = Id::new(hash("NoncePublic", &(plan, &outputs))?);
        let bound = self.bind(plan, io, alpha, low, public, journal).await?;
        let leaves: Vec<_> = outputs
            .into_iter()
            .enumerate()
            .map(|(j, w1)| SlotLeaf {
                slot: j as u8,
                w1,
                nonces: bound
                    .commitments
                    .iter()
                    .map(|(&id, v)| (id, v[j]))
                    .collect(),
            })
            .collect();
        let raw = leaves
            .iter()
            .map(|v| cbor2::to_canonical_vec(v).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let manifest = Manifest {
            bundle_id: plan.number,
            holders: self.ids.clone(),
            width: plan.width,
            slots_root: Tree::new("SigningSlots", &raw)?.root(),
            bind_transcript_root: bound.transcript,
            prep_id: Id::new(hash("Preprocessing", &(plan, bound.transcript))?),
        };
        Ok(LocalBundle {
            manifest,
            leaves,
            nonces: bound.openings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packed_nonce_matches_direct_high_bits_and_fragmented_rows() {
        use qtn_core::ring::{high_bits_vec, GAMMA1, Q};
        let session = [11; 32];
        let ids = [1u32, 2, 3];
        let mut rng = ChaCha20Rng::seed_from_u64(73);
        let (tr, _) = qtn_core::dkg::run_distributed_keygen("packed", 3, 4, &mut rng);
        let (links, keys, secrets) =
            crate::aead_channel::build_in_memory_aead_transports("packed", 1, session, &ids);
        let rows = std::thread::scope(|scope| {
            let handles = ids
                .into_iter()
                .zip(links)
                .zip(secrets)
                .map(|((id, link), sk)| {
                    let (keys, tr) = (keys.clone(), &tr);
                    scope.spawn(move || {
                        let mut mpc =
                            LocalMpcParticipant::new(id, 1, session, keys, sk, link).unwrap();
                        let out = ids
                            .into_iter()
                            .map(|peer| (peer, vec![id as u8; if peer == 2 { 300_000 } else { 0 }]))
                            .collect();
                        let received = mpc.packed_exchange(64, out).unwrap();
                        for (from, row) in received {
                            assert_eq!(row.len(), if id == 2 { 300_000 } else { 0 });
                            assert!(row.iter().all(|b| *b == from as u8));
                        }
                        mpc.sample_nonces(tr, 7, 1).unwrap()
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let y = Zeroizing::new(std::array::from_fn(|l| {
            Poly(std::array::from_fn(|j| {
                let k = 256 * l + j;
                let v = mod_q(2 * rows[0].0[k] as i64 - rows[1].0[k] as i64);
                let centered = if v > Q / 2 { v - Q } else { v };
                assert!((1 - GAMMA1..=GAMMA1).contains(&centered));
                v
            }))
        }));
        let high = w1_encode(&high_bits_vec(&mat_vec_mul(&tr.a_hat, &y)));
        for (_, outputs) in rows {
            assert_eq!(*outputs[0], high);
        }
    }

    #[test]
    fn signed_plan_bounds_prover_concurrency() {
        let mut plan = Plan {
            chain: "local".into(),
            slot: Slot::VetKd,
            key: Id::new([7; 32]),
            epoch: 1,
            number: 1,
            roster_root: Id::new([9; 32]),
            participants: (1..=13).collect(),
            width: 0,
            proving_parallelism: 1,
        };
        let serial = plan.session().unwrap();
        for n in [0, 14, u8::MAX] {
            plan.proving_parallelism = n;
            assert!(plan.session().is_err());
        }
        plan.proving_parallelism = 2;
        assert_ne!(serial, plan.session().unwrap());
    }

    #[test]
    fn random_square_and_lift_folds_cover_both_fields() {
        let mut rng = ChaCha20Rng::seed_from_u64(21);
        for p in [Q_MLDSA, Q_VETKD] {
            assert!(sqrt(0, p).is_err());
            for _ in 0..100 {
                let x = rng.random_range(1..p);
                let r = sqrt(mul(x, x, p), p).unwrap();
                assert!(x == r || x == p - r);
            }
            let width = 8;
            let mut rows = vec![0; 8 * width * (MASKS + 1)];
            for x in &mut rows {
                *x = rng.random_range(0..p);
            }
            let theta: Vec<_> = (0..MASKS).map(|_| vec![rng.random_range(0..p)]).collect();
            let local = fold(
                &evaluate_zero(&rows, width * (MASKS + 1), 13, p),
                width,
                &theta,
                p,
            );
            let mut g = Vec::new();
            for v in rows.chunks_exact(width * (MASKS + 1)) {
                g.extend_from_slice(&fold(v, width, &theta, p));
            }
            assert_eq!(local, evaluate_zero(&g, width * MASKS, 13, p));
        }
    }
}
