//! Slow reference backend for protocol 21. Each participant owns one evaluation,
//! one authenticator share and one RNG. All openings require the entire frozen
//! set. No decoding or attribution is attempted on inconsistent points.
use qtn_core::p2p_node::{sign_threshold_vote, verify_threshold_vote};
use qtn_core::ring::{os_seeded_rng, PK_BYTES};
use qtn_core::{threshold::Id, threshold_history::BroadcastFrame};
use qtn_zk::{
    field_ext::{add_qc, mul_qc, pow_mod, sub_qc, Fq6},
    threshold::{hash, Hash},
    Q_MLDSA, Q_VETKD,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde_bytes::Bytes;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

#[path = "ceremony.rs"]
pub mod ceremony;
#[path = "active_fast_fq.rs"]
mod fast_fq;
#[path = "active_signing.rs"]
pub mod signing;

pub trait Scalar: Copy + Default + Eq + Zeroize + Send + 'static {
    const DOMAIN: u8;
    const SIZE: usize;
    fn at(n: u32) -> Self;
    fn add(self, b: Self) -> Self;
    fn sub(self, b: Self) -> Self;
    fn mul(self, b: Self) -> Self;
    /// Horner step at a public node ID. Extension fields can avoid an
    /// extension-by-extension product without inspecting secret coefficients.
    fn mul_point(self, id: u32) -> Self {
        self.mul(Self::at(id))
    }
    /// Multiply by a public base-field element (e.g. a Lagrange interpolation weight).
    fn mul_base(self, b: Self) -> Self {
        self.mul(b)
    }
    fn sample(rng: &mut ChaCha20Rng) -> Self;
    fn write(self, out: &mut Vec<u8>);
    fn read(bytes: &[u8]) -> Result<Self, String>;
    fn inv_public(self) -> Self;
    fn bit(self) -> Result<bool, String> {
        if self == Self::at(0) {
            Ok(false)
        } else if self == Self::at(1) {
            Ok(true)
        } else {
            Err("not a bit".into())
        }
    }
}
fn read_limbs<const N: usize>(bytes: &[u8], p: u64) -> Result<[u64; N], String> {
    if bytes.len() != 8 * N {
        return Err("bad scalar length".into());
    }
    let limbs =
        std::array::from_fn(|i| u64::from_be_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()));
    if limbs.iter().any(|&l| l >= p) {
        return Err("noncanonical scalar".into());
    }
    Ok(limbs)
}
/// x^(p^n - 2). Writing the exponent in base p avoids truncating it
/// to a machine integer. Lagrange denominators take the base-field fast path.
fn extension_inverse<F: Scalar>(x: F, p: u64, n: usize) -> F {
    assert!(x != F::default(), "inverse of zero");
    let pow = |mut base: F, mut exponent: u64| {
        let mut r = F::at(1);
        while exponent != 0 {
            if exponent & 1 != 0 {
                r = r.mul(base);
            }
            base = base.mul(base);
            exponent >>= 1;
        }
        r
    };
    let low = pow(x, p - 2);
    let digit = low.mul(x);
    let mut acc = digit;
    for _ in 2..n {
        acc = pow(acc, p).mul(digit);
    }
    pow(acc, p).mul(low)
}

/// The authenticated packet domain is the codec/protocol discriminator.
/// Domains 1 (48-byte Fq6), 4 (legacy VSS-only Prepare) and 5 (stand-alone coin
/// commitments and KOS19 blind round), and 6 (CPU-specific shared streams) are retired.
/// Never infer the codec from a row length.
pub const FQ6_WIRE_DOMAIN: u8 = 7;
const _: () = assert!(Q_MLDSA < (1 << 23));

impl Scalar for Fq6 {
    const DOMAIN: u8 = FQ6_WIRE_DOMAIN;
    const SIZE: usize = 6 * 3;
    fn at(x: u32) -> Self {
        Self::from_base(x as u64)
    }
    fn add(self, b: Self) -> Self {
        self.add(b)
    }
    fn sub(self, b: Self) -> Self {
        self.sub(b)
    }
    fn mul(self, b: Self) -> Self {
        self.mul(b)
    }
    #[inline]
    fn mul_point(self, id: u32) -> Self {
        // Canonical limb times u32 fits in 55 bits, including sparse IDs.
        Self(self.0.map(|x| (x * u64::from(id)) % Q_MLDSA))
    }
    #[inline]
    fn mul_base(self, b: Self) -> Self {
        debug_assert!(b.0[1..] == [0; 5]);
        Self(self.0.map(|x| (x * b.0[0]) % Q_MLDSA))
    }
    fn sample(r: &mut ChaCha20Rng) -> Self {
        Self(std::array::from_fn(|_| r.random_range(0..Q_MLDSA)))
    }
    fn write(self, out: &mut Vec<u8>) {
        for x in self.0 {
            // Even a noncanonical in-memory value must not truncate to a
            // valid field element. The reserved encoding q fails decoding.
            out.extend_from_slice(&x.min(Q_MLDSA).to_be_bytes()[5..]);
        }
    }
    fn read(b: &[u8]) -> Result<Self, String> {
        if b.len() != Self::SIZE {
            return Err("bad Fq6 length".into());
        }
        let limbs = std::array::from_fn(|i| {
            let j = 3 * i;
            u64::from(u32::from_be_bytes([0, b[j], b[j + 1], b[j + 2]]))
        });
        if limbs.iter().any(|&x| x >= Q_MLDSA) {
            return Err("noncanonical Fq6 scalar".into());
        }
        Ok(Self(limbs))
    }
    fn inv_public(self) -> Self {
        if self.0[1..] == [0; 5] {
            assert_ne!(self.0[0], 0, "inverse of zero");
            self.pow(Q_MLDSA - 2)
        } else {
            extension_inverse(self, Q_MLDSA, 6)
        }
    }
}

/// `F_{Q_C}[u]/(u^3-2)`. Products are reduced individually.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Qc3(pub [u64; 3]);
impl Zeroize for Qc3 {
    fn zeroize(&mut self) {
        self.0.zeroize()
    }
}
impl Scalar for Qc3 {
    const DOMAIN: u8 = 2;
    const SIZE: usize = 24;
    fn at(x: u32) -> Self {
        Self([x as u64, 0, 0])
    }
    fn add(self, b: Self) -> Self {
        Self(std::array::from_fn(|i| add_qc(self.0[i], b.0[i])))
    }
    fn sub(self, b: Self) -> Self {
        Self(std::array::from_fn(|i| sub_qc(self.0[i], b.0[i])))
    }
    fn mul(self, b: Self) -> Self {
        let mut out = [0; 3];
        for i in 0..3 {
            for j in 0..3 {
                let mut v = mul_qc(self.0[i], b.0[j]);
                if i + j >= 3 {
                    v = add_qc(v, v)
                }
                out[(i + j) % 3] = add_qc(out[(i + j) % 3], v);
            }
        }
        Self(out)
    }
    #[inline]
    fn mul_point(self, id: u32) -> Self {
        Self(self.0.map(|x| mul_qc(x, u64::from(id))))
    }
    #[inline]
    fn mul_base(self, b: Self) -> Self {
        debug_assert!(b.0[1..] == [0; 2]);
        Self(self.0.map(|x| mul_qc(x, b.0[0])))
    }
    fn sample(r: &mut ChaCha20Rng) -> Self {
        Self(std::array::from_fn(|_| r.random_range(0..Q_VETKD)))
    }
    fn write(self, out: &mut Vec<u8>) {
        for x in self.0 {
            out.extend(x.to_be_bytes())
        }
    }
    fn read(b: &[u8]) -> Result<Self, String> {
        Ok(Self(read_limbs(b, Q_VETKD)?))
    }
    fn inv_public(self) -> Self {
        if self.0[1..] == [0; 2] {
            assert_ne!(self.0[0], 0, "inverse of zero");
            Self([pow_mod(self.0[0], Q_VETKD - 2, Q_VETKD), 0, 0])
        } else {
            extension_inverse(self, Q_VETKD, 3)
        }
    }
}

/// Polynomial basis, bit i is the coefficient of u^i. No GF(256) casts.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Binary(pub u128);
impl Zeroize for Binary {
    fn zeroize(&mut self) {
        self.0.zeroize()
    }
}
impl Scalar for Binary {
    const DOMAIN: u8 = 3;
    const SIZE: usize = 16;
    fn at(x: u32) -> Self {
        Self(x as u128)
    }
    fn add(self, b: Self) -> Self {
        Self(self.0 ^ b.0)
    }
    fn sub(self, b: Self) -> Self {
        self.add(b)
    }
    fn mul(self, b: Self) -> Self {
        Self(crate::gf2_128_hw::gf2_128_mul(self.0, b.0))
    }
    fn sample(r: &mut ChaCha20Rng) -> Self {
        Self(r.random())
    }
    fn write(self, out: &mut Vec<u8>) {
        out.extend(self.0.to_be_bytes())
    }
    fn read(b: &[u8]) -> Result<Self, String> {
        Ok(Self(u128::from_be_bytes(
            b.try_into().map_err(|_| "bad binary scalar")?,
        )))
    }
    fn inv_public(self) -> Self {
        assert_ne!(self.0, 0, "inverse of zero");
        Self(crate::gf2_128_hw::gf2_128_inv(self.0))
    }
}

fn evaluate<F: Scalar>(coeff: &[F], id: u32) -> F {
    let Some((&top, rest)) = coeff.split_last() else {
        return F::default();
    };
    rest.iter().rev().fold(top, |v, &c| v.mul_point(id).add(c))
}
fn weight<F: Scalar>(ids: &[u32], id: u32, x: u32) -> F {
    let mut num = F::at(1);
    let mut den = F::at(1);
    for &j in ids {
        if j != id {
            num = num.mul(F::at(x).sub(F::at(j)));
            den = den.mul(F::at(id).sub(F::at(j)));
        }
    }
    num.mul(den.inv_public())
}
pub fn check_roster(ids: &[u32], f: usize) -> Result<(), String> {
    if !(1..=10).contains(&f)
        || ids.len() < 2 * f + 1
        || ids.len() > 3 * f + 1
        || ids[0] == 0
        || ids.windows(2).any(|w| w[0] >= w[1])
    {
        return Err("invalid active MPC roster".into());
    }
    Ok(())
}
pub fn consistent_open<F: Scalar>(ids: &[u32], values: &[F], f: usize) -> Result<F, String> {
    check_roster(ids, f)?;
    if values.len() != ids.len() {
        return Err("missing point".into());
    }
    let basis = &ids[..=f];
    let eval = |x| {
        basis.iter().zip(values).fold(F::default(), |a, (&i, &v)| {
            a.add(v.mul(weight(basis, i, x)))
        })
    };
    let mut consistent = true;
    for j in f + 1..ids.len() {
        consistent &= eval(ids[j]) == values[j];
    }
    if !consistent {
        return Err("inconsistent degree-d opening".into());
    }
    Ok(eval(0))
}

pub struct Packet {
    pub sender: u32,
    pub receiver: u32,
    pub session: Hash,
    pub previous: Hash,
    pub round: u64,
    pub domain: u8,
    pub phase: u8,
    pub payload: Zeroizing<Vec<u8>>,
    pub signature: Vec<u8>,
}
impl Packet {
    pub fn digest(&self) -> Result<Hash, String> {
        hash(
            "MpcRound",
            &(
                21u8,
                7u8,
                self.sender,
                self.receiver,
                Bytes::new(&self.session),
                Bytes::new(&self.previous),
                self.round,
                self.domain,
                self.phase,
                Bytes::new(&self.payload),
            ),
        )
    }
}
/// One private packet per ordered participant pair. A transport error consumes
/// the session. Implementations must use confidential authenticated links.
pub trait MpcTransport {
    fn exchange(&mut self, out: Vec<Packet>) -> Result<Vec<Packet>, String>;
}

impl<T: MpcTransport> crate::vetkd_trapdoor_dkg::TrapdoorMpcChannel for LocalMpcParticipant<T> {
    fn local_id(&self) -> u32 {
        self.id
    }

    fn member_ids(&self) -> &[u32] {
        &self.ids
    }

    fn rng_mut(&mut self) -> &mut ChaCha20Rng {
        &mut self.rng
    }

    fn exchange_private(
        &mut self,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        self.exchange(23, phase, out)
    }

    fn broadcast_public(&mut self, phase: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.broadcast_phased(23, phase, payload)
    }
}

/// Only the signed digests survive a failed online check. No directed
/// evaluations or private wires are copied into the dispute log.
#[derive(Clone, Default)]
pub struct BroadcastLog(std::sync::Arc<std::sync::Mutex<Vec<BroadcastFrame>>>);
impl BroadcastLog {
    pub fn take(&self) -> Vec<BroadcastFrame> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}
/// A committed coin seed awaiting `coin_reveal`, bound to the transcript root at commit time.
struct PendingCoin {
    seed: Hash,
    anchor: Hash,
}

pub struct LocalMpcParticipant<T> {
    broadcast_log: Option<BroadcastLog>,
    id: u32,
    ids: Vec<u32>,
    f: usize,
    session: Hash,
    root: Hash,
    pub(crate) round: u64,
    failed: bool,
    keys: BTreeMap<u32, [u8; PK_BYTES]>,
    sk: Zeroizing<[u8; 4032]>,
    rng: ChaCha20Rng,
    transport: T,
}
impl<T: MpcTransport> LocalMpcParticipant<T> {
    pub fn new(
        id: u32,
        f: usize,
        session: Hash,
        keys: BTreeMap<u32, [u8; PK_BYTES]>,
        sk: Zeroizing<[u8; 4032]>,
        transport: T,
    ) -> Result<Self, String> {
        let ids: Vec<_> = keys.keys().copied().collect();
        check_roster(&ids, f)?;
        if !ids.contains(&id) || session == [0; 32] {
            return Err("missing participant or session".into());
        }
        let root = hash("MpcStart", &(Bytes::new(&session), f, &ids))?;
        Ok(Self {
            broadcast_log: None,
            id,
            ids,
            f,
            session,
            root,
            round: 0,
            failed: false,
            keys,
            sk,
            rng: os_seeded_rng(),
            transport,
        })
    }
    pub fn record_broadcasts(&mut self) -> BroadcastLog {
        let log = BroadcastLog::default();
        self.broadcast_log = Some(log.clone());
        log
    }
    pub fn transcript(&self) -> Hash {
        self.root
    }
    pub fn node_id(&self) -> u32 {
        self.id
    }
    fn exchange(
        &mut self,
        domain: u8,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        self.exchange_round(domain, phase, out, false)
    }

    fn exchange_round(
        &mut self,
        domain: u8,
        phase: u8,
        out: Vec<Zeroizing<Vec<u8>>>,
        broadcast: bool,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        if self.failed || out.len() != self.ids.len() {
            return Err("aborted MPC session".into());
        }
        self.failed = true;
        self.round = self.round.checked_add(1).ok_or("round overflow")?;
        let signed = broadcast && self.broadcast_log.is_some();
        let frame = |sender, payload: &[u8], signature| -> Result<BroadcastFrame, String> {
            Ok(BroadcastFrame {
                decision: Id::new(self.session),
                sender,
                round: self.round,
                payload_digest: Id::new(hash(
                    "SigningBroadcastPayload",
                    &(domain, phase, Bytes::new(payload)),
                )?),
                signature,
            })
        };
        let signature = if signed {
            let public = frame(self.id, &out[0], Default::default())?;
            sign_threshold_vote(self.id, "SigningBroadcast", &public.digest()?, &self.sk)?
                .into_vec()
        } else {
            Vec::new()
        };
        let mut send = Vec::with_capacity(self.ids.len());
        for (&receiver, payload) in self.ids.iter().zip(out) {
            if payload.len() > 256 * 1024 {
                return Err("MPC message too large".into());
            }
            send.push(Packet {
                sender: self.id,
                receiver,
                session: self.session,
                previous: self.root,
                round: self.round,
                domain,
                phase,
                payload,
                signature: signature.clone(),
            });
        }
        let mut incoming = self.transport.exchange(send)?;
        incoming.sort_by_key(|p| p.sender);
        if incoming.len() != self.ids.len() {
            return Err("incomplete round".into());
        }
        for (&id, p) in self.ids.iter().zip(&incoming) {
            if (
                p.sender, p.receiver, p.session, p.previous, p.round, p.domain, p.phase,
            ) != (
                id,
                self.id,
                self.session,
                self.root,
                self.round,
                domain,
                phase,
            ) || p.payload.len() > 256 * 1024
            {
                return Err("wrong MPC round".into());
            }
            if let Some(log) = self.broadcast_log.as_ref().filter(|_| signed) {
                let received = frame(id, &p.payload, p.signature.clone().into())?;
                received.verify(&self.keys[&id])?;
                let mut rows = log.0.lock().map_err(|_| "MPC broadcast log poisoned")?;
                if rows.len() >= 4096 {
                    return Err("MPC broadcast log full".into());
                }
                rows.push(received);
            }
        }
        self.failed = false;
        Ok(incoming.into_iter().map(|p| p.payload).collect())
    }
    fn all(
        &mut self,
        domain: u8,
        phase: u8,
        payload: &[u8],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        self.exchange_round(
            domain,
            phase,
            vec![Zeroizing::new(payload.to_vec()); self.ids.len()],
            true,
        )
    }
    /// 1-RTT pipelined AEAD broadcast with incremental Echo-Broadcast Transcript Hashing (`QTN-REFACTOR-TSS-V3` §4.3).
    /// Unanimous transcript agreement is cryptographically enforced by Pre-Open MAC Sacrifice checks
    /// and the signed `OpenWinner` / `BindFreeze` / `CommitteeOutput` quorum vote over `self.root`.
    fn broadcast(&mut self, domain: u8, payload: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        let values = match self.all(domain, 0, payload) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        let refs: Vec<_> = values.iter().map(|v| Bytes::new(v)).collect();
        match hash(
            "MpcEcho",
            &(Bytes::new(&self.root), self.round, domain, 0u8, refs),
        ) {
            Ok(next_root) => {
                self.root = next_root;
                Ok(values)
            }
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }

    pub(crate) fn broadcast_phased(
        &mut self,
        domain: u8,
        phase: u8,
        payload: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let values = match self.all(domain, phase, payload) {
            Ok(v) => v,
            Err(e) => {
                self.failed = true;
                return Err(e);
            }
        };
        let refs: Vec<_> = values.iter().map(|v| Bytes::new(v)).collect();
        match hash(
            "MpcEcho",
            &(Bytes::new(&self.root), self.round, domain, phase, refs),
        ) {
            Ok(next_root) => {
                self.root = next_root;
                Ok(values.into_iter().map(|z| z.to_vec()).collect())
            }
            Err(e) => {
                self.failed = true;
                Err(e)
            }
        }
    }
    /// 2-RTT commit-and-reveal coin toss over AEAD links so rushing adversaries cannot bias random
    /// Schwartz-Zippel / KOS19 challenges.
    fn coin(&mut self, domain: u8) -> Result<ChaCha20Rng, String> {
        let (pending, my_commit) = self.coin_commit()?;
        let commits = self.all(domain, 1, &my_commit)?;
        self.coin_reveal(domain, pending, &commits)
    }

    /// First half of [`Self::coin`]. The 32-byte commitment may ride on any earlier message
    /// that reaches every peer, provided [`Self::coin_reveal`] runs only after every value the
    /// challenge must not depend on has been sent.
    fn coin_commit(&mut self) -> Result<(PendingCoin, Hash), String> {
        let seed: Hash = self.rng.random();
        let anchor = self.root;
        let commit = hash(
            "MpcCoinCommit",
            &(Bytes::new(&anchor), self.id, Bytes::new(&seed)),
        )?;
        Ok((PendingCoin { seed, anchor }, commit))
    }

    /// Reveals the committed seeds in one exchange. `commits[i]` is what `self.ids[i]` sent.
    /// A commitment that does not match its reveal aborts the session.
    fn coin_reveal<C: AsRef<[u8]>>(
        &mut self,
        domain: u8,
        pending: PendingCoin,
        commits: &[C],
    ) -> Result<ChaCha20Rng, String> {
        if commits.len() != self.ids.len() {
            self.failed = true;
            return Err("missing coin commitment".into());
        }
        let reveals = self.all(domain, 2, &pending.seed)?;
        for ((&peer_id, com), rev) in self.ids.iter().zip(commits).zip(&reveals) {
            let com = com.as_ref();
            if com.len() != 32 || rev.len() != 32 {
                self.failed = true;
                return Err("invalid coin commitment or reveal length".into());
            }
            let expected = hash(
                "MpcCoinCommit",
                &(Bytes::new(&pending.anchor), peer_id, Bytes::new(rev)),
            )?;
            if com != expected.as_slice() {
                self.failed = true;
                return Err(format!("bad coin opening from peer {}", peer_id));
            }
        }
        let inputs: Vec<_> = reveals.iter().map(|v| Bytes::new(v)).collect();
        let coin_root = hash(
            "MpcCoin",
            &(Bytes::new(&self.root), self.round, domain, inputs),
        )?;
        self.root = coin_root;
        Ok(ChaCha20Rng::from_seed(coin_root))
    }
    fn open<F: Scalar>(&mut self, shares: &[F]) -> Result<Vec<F>, String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(shares.len() * F::SIZE));
        for &v in shares {
            v.write(&mut bytes)
        }
        let points = self.broadcast(F::DOMAIN, &bytes)?;
        self.failed = true;
        if points.iter().any(|p| p.len() != bytes.len()) {
            return Err("wrong opening length".into());
        }
        // The evaluation points are fixed for the whole vector. Do not
        // recompute extension-field inverses for every coefficient.
        let basis = &self.ids[..=self.f];
        let rows: Vec<_> = self.ids[self.f + 1..]
            .iter()
            .copied()
            .chain([0])
            .map(|x| {
                basis
                    .iter()
                    .map(|&id| weight::<F>(basis, id, x))
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut result = Vec::with_capacity(shares.len());
        let mut line = Zeroizing::new(vec![F::default(); self.ids.len()]);
        let mut valid = true;
        for i in 0..shares.len() {
            for (dst, p) in line.iter_mut().zip(&points) {
                *dst = F::read(&p[i * F::SIZE..(i + 1) * F::SIZE])?;
            }
            let eval = |row: &Vec<F>| {
                row.iter()
                    .zip(line.iter())
                    .fold(F::default(), |a, (&w, &x)| a.add(x.mul_base(w)))
            };
            for (row, &expected) in rows.iter().zip(&line[self.f + 1..]) {
                valid &= eval(row) == expected;
            }
            result.push(eval(rows.last().unwrap()));
        }
        if !valid {
            result.zeroize();
            return Err("inconsistent degree-d opening".into());
        }
        self.failed = false;
        Ok(result)
    }

    /// Symmetric bivariate VSS for simultaneous private inputs. Each recipient
    /// receives only its row and the intersection checks addressed to it.
    fn vss<F: Scalar>(&mut self, input: &[F]) -> Result<Zeroizing<Vec<Vec<F>>>, String> {
        let n = self.ids.len();
        let d = self.f + 1;
        if input.is_empty() || input.len() > self.vss_width::<F>() {
            return Err("invalid VSS input length".into());
        }
        let buffers = |columns: usize| {
            (0..n)
                .map(|_| Zeroizing::new(Vec::with_capacity(columns * input.len() * F::SIZE)))
                .collect::<Vec<_>>()
        };
        let mut out = buffers(d);
        let mut mat = Zeroizing::new(vec![F::default(); d * d]);
        for &secret in input {
            for i in 0..d {
                for j in i..d {
                    let x = if i + j == 0 {
                        secret
                    } else {
                        F::sample(&mut self.rng)
                    };
                    mat[i * d + j] = x;
                    mat[j * d + i] = x;
                }
            }
            for (&id, dst) in self.ids.iter().zip(&mut out) {
                for row in mat.chunks_exact(d) {
                    evaluate(row, id).write(dst);
                }
            }
        }
        drop(mat);
        let rows = self.exchange(F::DOMAIN, 5, out)?;
        let mut checks = buffers(n);
        let mut shares = Zeroizing::new(
            (0..n)
                .map(|_| Vec::with_capacity(input.len()))
                .collect::<Vec<_>>(),
        );
        let mut coeff = Zeroizing::new(vec![F::default(); d]);
        self.failed = true;
        for (dealer, row) in rows.iter().enumerate() {
            if row.len() != d * input.len() * F::SIZE {
                return Err("invalid VSS row".into());
            }
            for chunk in row.chunks_exact(d * F::SIZE) {
                for (dst, c) in coeff.iter_mut().zip(chunk.chunks_exact(F::SIZE)) {
                    *dst = F::read(c)?;
                }
                shares[dealer].push(coeff[0]);
                for (idx, &id) in self.ids.iter().enumerate() {
                    evaluate(&coeff, id).write(&mut checks[idx]);
                }
            }
        }
        drop(coeff);
        let expected = checks.clone();
        self.failed = false;
        let incoming = self.exchange(F::DOMAIN, 6, checks)?;
        if incoming != expected {
            self.failed = true;
            // Either the dealer or the checking peer can be responsible.
            // Expose only the conflicting positions, never the private rows.
            for (peer, (actual, want)) in incoming.iter().zip(&expected).enumerate() {
                if actual.len() != want.len() {
                    return Err(format!(
                        "invalid VSS check length from peer {}",
                        self.ids[peer]
                    ));
                }
                for (dealer, (a, b)) in actual
                    .chunks_exact(input.len() * F::SIZE)
                    .zip(want.chunks_exact(input.len() * F::SIZE))
                    .enumerate()
                {
                    if a != b {
                        return Err(format!(
                            "VSS conflict dealer={} peer={}",
                            self.ids[dealer], self.ids[peer]
                        ));
                    }
                }
            }
            return Err("VSS intersection mismatch".into());
        }
        let mut nonce = Zeroizing::new(vec![0u8; 32]);
        self.rng.fill(&mut nonce[..]);
        let digests: Vec<_> = rows.iter().map(|r| Bytes::new(r)).collect();
        let receipt = hash("VssRows", &(Bytes::new(&nonce), digests))?;
        self.broadcast(F::DOMAIN, &receipt)?;
        Ok(shares)
    }

    fn vss_width<F: Scalar>(&self) -> usize {
        (256 * 1024) / (F::SIZE * self.ids.len())
    }
    pub fn random_shares<F: Scalar>(&mut self, len: usize) -> Result<Zeroizing<Vec<F>>, String> {
        if len == 0 || len > 2 * self.vss_width::<F>() {
            return Err("invalid VSS width".into());
        }
        let input = Zeroizing::new(
            (0..len)
                .map(|_| F::sample(&mut self.rng))
                .collect::<Vec<_>>(),
        );
        let mut sum = Zeroizing::new(vec![F::default(); len]);
        for (chunk, dst) in input
            .chunks(self.vss_width::<F>())
            .zip(sum.chunks_mut(self.vss_width::<F>()))
        {
            let rows = self.vss(chunk)?;
            for row in rows.iter() {
                for (v, &x) in dst.iter_mut().zip(row) {
                    *v = v.add(x);
                }
            }
        }
        Ok(sum)
    }
    /// Deal two independent triples for every output and discard the second.
    /// No degree-2d value is opened.
    pub fn triples<F: Scalar>(&mut self, count: usize) -> Result<Vec<Triple<F>>, String> {
        if count == 0 || count > self.vss_width::<F>() / 2 {
            return Err("invalid triple batch".into());
        }
        let random = self.random_shares::<F>(4 * count)?;
        let candidates: Vec<_> = random.chunks_exact(2).map(|p| p[0].mul(p[1])).collect();
        let rows = self.vss(&Zeroizing::new(candidates))?;
        let mut products = Zeroizing::new(vec![F::default(); count * 2]);
        for (&id, row) in self.ids.iter().zip(rows.iter()) {
            let w = weight::<F>(&self.ids, id, 0);
            for (x, &y) in products.iter_mut().zip(row) {
                *x = x.add(y.mul_base(w));
            }
        }
        let mut coin = self.coin(F::DOMAIN)?;
        let mut diffs = Zeroizing::new(Vec::new());
        let mut challenges = Vec::new();
        for chunk in random.chunks_exact(4) {
            let mut r = F::sample(&mut coin);
            while r == F::default() {
                r = F::sample(&mut coin);
            }
            challenges.push(r);
            diffs.extend([r.mul(chunk[0]).sub(chunk[2]), chunk[1].sub(chunk[3])]);
        }
        let opened = self.open(&diffs)?;
        let mut residuals = Zeroizing::new(Vec::new());
        for i in 0..count {
            residuals.push(residual(
                challenges[i],
                products[2 * i],
                products[2 * i + 1],
                random[4 * i + 2],
                random[4 * i + 3],
                opened[2 * i],
                opened[2 * i + 1],
            ));
        }
        if self.open(&residuals)?.iter().any(|&x| x != F::default()) {
            self.failed = true;
            return Err("invalid multiplication triple".into());
        }
        Ok((0..count)
            .map(|i| Triple {
                a: random[4 * i],
                b: random[4 * i + 1],
                c: products[2 * i],
                session: self.session,
            })
            .collect())
    }
    pub fn authenticate<F: Scalar>(
        &mut self,
        alpha: F,
        x: F,
        t: Triple<F>,
    ) -> Result<Auth<F>, String> {
        if t.session != self.session {
            return Err("wrong triple session".into());
        }
        let diff = self.open(&[alpha.sub(t.a), x.sub(t.b)])?;
        Ok(Auth {
            x,
            mac: t
                .c
                .add(diff[0].mul(t.b))
                .add(diff[1].mul(t.a))
                .add(diff[0].mul(diff[1])),
        })
    }
    pub fn bind_input<F: Scalar>(
        &mut self,
        alpha: F,
        x: F,
        mask: Auth<F>,
    ) -> Result<Auth<F>, String> {
        let delta = self.open(&[x.sub(mask.x)])?[0];
        Ok(Auth {
            x: mask.x.add(delta),
            mac: mask.mac.add(delta.mul(alpha)),
        })
    }
    pub fn checked_open<F: Scalar>(
        &mut self,
        alpha: F,
        values: &[Auth<F>],
    ) -> Result<Vec<F>, String> {
        if values.is_empty() {
            return Err("empty opening".into());
        }
        let points = Zeroizing::new(values.iter().map(|v| v.x).collect::<Vec<_>>());
        let public = self.open(&points)?;
        let residuals = Zeroizing::new(
            values
                .iter()
                .zip(&public)
                .map(|(v, &x)| v.mac.sub(alpha.mul(x)))
                .collect::<Vec<_>>(),
        );
        self.check_residuals(&residuals)?;
        Ok(public)
    }

    /// Freeze the opened values before deriving weights. Multiply the sum
    /// by a fresh, secret field element with an independent sacrificed triple.
    /// Even a failing check never broadcasts the unblinded MAC residual.
    fn check_residuals<F: Scalar>(&mut self, residuals: &[F]) -> Result<(), String> {
        if residuals.is_empty() {
            return Err("empty MAC batch".into());
        }
        let result = (|| {
            let mut coins = self.coin(F::DOMAIN)?;
            let mut sum = Zeroizing::new(F::default());
            for &x in residuals {
                *sum = sum.add(F::sample(&mut coins).mul(x));
            }
            let blind = self.random_shares::<F>(1)?;
            let masked = self.raw_products(&Zeroizing::new([(*sum, blind[0])])[..])?;
            if self.open(&masked)?[0] != F::default() {
                return Err("MAC check failed".into());
            }
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub fn multiply<F: Scalar>(
        &mut self,
        alpha: F,
        x: &Auth<F>,
        y: &Auth<F>,
        triple: AuthenticatedTriple<F>,
    ) -> Result<Auth<F>, String> {
        let [a, b, c] = triple.0;
        let diff = self.checked_open(alpha, &[x.sub(&a), y.sub(&b)])?;
        Ok(c.add(&b.scale(diff[0]))
            .add(&a.scale(diff[1]))
            .add(&Auth::public(alpha, diff[0].mul(diff[1]))))
    }
    pub fn authenticate_triple<F: Scalar>(
        &mut self,
        alpha: F,
        t: Triple<F>,
        bootstrap: [Triple<F>; 3],
    ) -> Result<AuthenticatedTriple<F>, String> {
        if t.session != self.session {
            return Err("wrong triple session".into());
        }
        if self.failed {
            return Err("aborted MPC session".into());
        }
        let [u, v, w] = bootstrap;
        let result = (|| {
            Ok(AuthenticatedTriple([
                self.authenticate(alpha, t.a, u)?,
                self.authenticate(alpha, t.b, v)?,
                self.authenticate(alpha, t.c, w)?,
            ]))
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}
fn residual<F: Scalar>(r: F, c: F, w: F, u: F, v: F, d: F, e: F) -> F {
    r.mul(c).sub(w).sub(d.mul(v)).sub(e.mul(u)).sub(d.mul(e))
}
/// Non-cloneable checked material. Allocation must be durably recorded by the signer.
pub struct Triple<F: Scalar> {
    a: F,
    b: F,
    c: F,
    session: Hash,
}
impl<F: Scalar> Drop for Triple<F> {
    fn drop(&mut self) {
        self.a.zeroize();
        self.b.zeroize();
        self.c.zeroize();
    }
}
pub struct AuthenticatedTriple<F: Scalar>([Auth<F>; 3]);
pub struct Auth<F: Scalar> {
    x: F,
    mac: F,
}
impl<F: Scalar> Drop for Auth<F> {
    fn drop(&mut self) {
        self.x.zeroize();
        self.mac.zeroize();
    }
}
impl<F: Scalar> Auth<F> {
    pub fn from_parts(x: F, mac: F) -> Self {
        Self { x, mac }
    }
    pub fn public(alpha: F, x: F) -> Self {
        Self {
            x,
            mac: alpha.mul(x),
        }
    }
    pub fn add(&self, b: &Self) -> Self {
        Self {
            x: self.x.add(b.x),
            mac: self.mac.add(b.mac),
        }
    }
    pub fn sub(&self, b: &Self) -> Self {
        Self {
            x: self.x.sub(b.x),
            mac: self.mac.sub(b.mac),
        }
    }
    pub fn scale(&self, b: F) -> Self {
        Self {
            x: self.x.mul(b),
            mac: self.mac.mul(b),
        }
    }
}

/// One party's paired bit. Its value is never opened by the preprocessing API.
pub struct DaBit<F: Scalar> {
    arithmetic: Auth<F>,
    binary: Auth<Binary>,
}
impl<F: Scalar> DaBit<F> {
    pub fn from_parts(arithmetic: Auth<F>, binary: Auth<Binary>) -> Self {
        Self { arithmetic, binary }
    }
    pub fn into_parts(self) -> (Auth<F>, Auth<Binary>) {
        (self.arithmetic, self.binary)
    }
}
impl<T: MpcTransport> LocalMpcParticipant<T> {
    #[cfg(test)]
    pub(crate) fn degree_f(&self) -> usize {
        self.f
    }
    pub(crate) fn participant_index(&self) -> Result<usize, String> {
        self.ids
            .iter()
            .position(|&x| x == self.id)
            .ok_or_else(|| "participant missing from roster".into())
    }
    #[cfg(test)]
    pub(crate) fn sample_u32_bit(&mut self) -> u32 {
        self.rng.random_range(0u32..=1)
    }
    #[cfg(test)]
    pub(crate) fn mark_failed(&mut self) {
        self.failed = true;
    }
    #[cfg(test)]
    pub(crate) fn vss_checked<F: Scalar>(
        &mut self,
        input: &[F],
    ) -> Result<Zeroizing<Vec<Vec<F>>>, String> {
        let width = self.vss_width::<F>().max(1);
        let mut combined = Zeroizing::new(vec![Vec::with_capacity(input.len()); self.ids.len()]);
        for chunk in input.chunks(width) {
            let part = self.vss(chunk)?;
            for (dst, row) in combined.iter_mut().zip(part.iter()) {
                dst.extend_from_slice(row);
            }
        }
        Ok(combined)
    }
    #[cfg(test)]
    pub(crate) fn coin_checked(&mut self, domain: u8) -> Result<ChaCha20Rng, String> {
        self.coin(domain)
    }
    #[cfg(test)]
    pub(crate) fn open_checked<F: Scalar>(&mut self, shares: &[F]) -> Result<Vec<F>, String> {
        let max_elems = ((256 * 1024) / F::SIZE).max(1);
        let mut out = Vec::with_capacity(shares.len());
        for chunk in shares.chunks(max_elems) {
            out.extend(self.open(chunk)?);
        }
        Ok(out)
    }
    #[cfg(test)]
    pub(crate) fn xor_checked<F: Scalar>(
        &mut self,
        pairs: &[(F, F)],
    ) -> Result<Zeroizing<Vec<F>>, String> {
        self.xor(pairs)
    }
    #[cfg(test)]
    pub(crate) fn raw_products_checked<F: Scalar>(
        &mut self,
        pairs: &[(F, F)],
    ) -> Result<Zeroizing<Vec<F>>, String> {
        self.raw_products(pairs)
    }
    /// Deals a degree-$2f$ random polynomial with `Z(0) = 0` over `Fq6` across `f + 1` contributors
    /// (`1` AEAD RTT, `0` triples).
    #[cfg(test)]
    pub(crate) fn deal_degree_2d_zero_share_fq6(&mut self) -> Result<Fq6, String> {
        let num_dealers = self.f + 1;
        let my_idx = self.participant_index()?;
        let mut out = Vec::with_capacity(self.ids.len());
        if my_idx < num_dealers {
            let mut coeffs = Zeroizing::new(vec![Fq6::ZERO; 2 * self.f + 1]);
            for c in &mut coeffs[1..] {
                *c = Fq6::sample(&mut self.rng);
            }
            for &peer_id in &self.ids {
                let val = evaluate(&coeffs, peer_id);
                let mut buf = Zeroizing::new(Vec::with_capacity(Fq6::SIZE));
                val.write(&mut buf);
                out.push(buf);
            }
        } else {
            for _ in &self.ids {
                let mut buf = Zeroizing::new(Vec::with_capacity(Fq6::SIZE));
                Fq6::ZERO.write(&mut buf);
                out.push(buf);
            }
        }
        let incoming = self.exchange(Fq6::DOMAIN, 12, out)?;
        let mut sum = Fq6::ZERO;
        for (idx, payload) in incoming.iter().enumerate() {
            let v = Fq6::read(payload)?;
            if idx < num_dealers {
                sum = sum.add(v);
            } else if v != Fq6::ZERO {
                self.failed = true;
                return Err("non-zero share from inactive zero-polynomial dealer".into());
            }
        }
        Ok(sum)
    }
    /// Opens a single degree-$2f$ `Fq6` polynomial at `x = 0` using all `>= 2f + 1` roster points.
    #[cfg(test)]
    pub(crate) fn open_degree_2d_fq6(&mut self, share: Fq6) -> Result<Fq6, String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Fq6::SIZE));
        share.write(&mut bytes);
        let points = self.broadcast(Fq6::DOMAIN, &bytes)?;
        let vals: Vec<Fq6> = points
            .iter()
            .map(|p| Fq6::read(p))
            .collect::<Result<_, _>>()?;
        let basis_len = 2 * self.f + 1;
        let basis = &self.ids[..basis_len];
        let eval_at = |x: u32| -> Fq6 {
            basis
                .iter()
                .zip(&vals[..basis_len])
                .fold(Fq6::ZERO, |acc, (&id, &v)| {
                    acc.add(v.mul_base(weight::<Fq6>(basis, id, x)))
                })
        };
        for (&extra_id, &extra_v) in self.ids[basis_len..].iter().zip(&vals[basis_len..]) {
            if eval_at(extra_id) != extra_v {
                self.failed = true;
                return Err("inconsistent degree-2d Fq6 opening".into());
            }
        }
        Ok(eval_at(0))
    }
    fn raw_products<F: Scalar>(&mut self, pairs: &[(F, F)]) -> Result<Zeroizing<Vec<F>>, String> {
        let mut products = Zeroizing::new(Vec::with_capacity(pairs.len()));
        for batch in pairs.chunks(self.vss_width::<F>() / 2) {
            let triples = self.triples::<F>(batch.len())?;
            let mut diffs = Zeroizing::new(Vec::with_capacity(2 * batch.len()));
            for (&(x, y), t) in batch.iter().zip(&triples) {
                diffs.extend([x.sub(t.a), y.sub(t.b)]);
            }
            let opened = self.open(&diffs)?;
            for (t, d) in triples.into_iter().zip(opened.chunks_exact(2)) {
                products.push(
                    t.c.add(t.b.mul(d[0]))
                        .add(t.a.mul(d[1]))
                        .add(d[0].mul(d[1])),
                );
            }
        }
        Ok(products)
    }
    fn bitness<F: Scalar>(&mut self, values: &[F]) -> Result<(), String> {
        let checks: Vec<_> = values.iter().map(|&x| (x, x.sub(F::at(1)))).collect();
        let products = self.raw_products(&Zeroizing::new(checks))?;
        if self.open(&products)?.iter().any(|&v| v != F::default()) {
            self.failed = true;
            return Err("input was not a bit".into());
        }
        Ok(())
    }
    fn xor<F: Scalar>(&mut self, pairs: &[(F, F)]) -> Result<Zeroizing<Vec<F>>, String> {
        let prod = self.raw_products(pairs)?;
        Ok(Zeroizing::new(
            pairs
                .iter()
                .zip(prod.iter())
                .map(|(&(x, y), &z)| x.add(y).sub(z.add(z)))
                .collect(),
        ))
    }

    /// Baseline cross-field sacrifice, with independent sacrifice bits for all
    /// 128 rows and for every dealer. No small-bucket heuristic.
    pub fn dabits<F: Scalar>(
        &mut self,
        len: usize,
        alpha: F,
        beta: Binary,
    ) -> Result<Vec<DaBit<F>>, String> {
        if len == 0 || len > 128 || F::DOMAIN == Binary::DOMAIN {
            return Err("invalid daBit profile".into());
        }
        let bits = Zeroizing::new(
            (0..len + 128)
                .map(|_| self.rng.random_range(0u32..=1))
                .collect::<Vec<_>>(),
        );
        let a = self.vss(&Zeroizing::new(
            bits.iter().map(|&x| F::at(x)).collect::<Vec<_>>(),
        ))?;
        let b = self.vss(&Zeroizing::new(
            bits.iter().map(|&x| Binary::at(x)).collect::<Vec<_>>(),
        ))?;
        let mut coin = self.coin(F::DOMAIN)?;
        let mut left = Zeroizing::new(vec![F::default(); len]);
        let mut right = Zeroizing::new(vec![Binary::default(); len]);
        for (x, y) in a.iter().zip(b.iter()) {
            self.bitness(x)?;
            self.bitness(y)?;
            // Coin choices are public. Batch all independent XORs per tree
            // level and carry odd terms without spending a triple.
            let mut rows = Zeroizing::new(
                (0..128)
                    .map(|i| {
                        let mut r = Vec::with_capacity(len + 1);
                        r.push(x[len + i]);
                        r
                    })
                    .collect::<Vec<_>>(),
            );
            let mut xor = Zeroizing::new(y[len..].to_vec());
            for k in 0..len {
                for i in 0..128 {
                    if coin.random::<bool>() {
                        rows[i].push(x[k]);
                        xor[i] = xor[i].add(y[k]);
                    }
                }
            }
            while rows.iter().any(|r| r.len() > 1) {
                let mut pairs =
                    Zeroizing::new(Vec::with_capacity(rows.iter().map(|r| r.len() / 2).sum()));
                pairs.extend(
                    rows.iter()
                        .flat_map(|r| r.chunks_exact(2).map(|p| (p[0], p[1]))),
                );
                let merged = self.xor(&pairs)?;
                let mut off = 0;
                for r in rows.iter_mut() {
                    let n = r.len() / 2;
                    let odd = (r.len() % 2 == 1).then(|| r[r.len() - 1]);
                    r.zeroize();
                    r.extend_from_slice(&merged[off..off + n]);
                    r.extend(odd);
                    off += n;
                }
            }
            let parity = Zeroizing::new(rows.iter().map(|r| r[0]).collect::<Vec<_>>());
            let px = self.open(&parity)?;
            let py = self.open(&xor)?;
            if !paired_openings_match(&px, &py) {
                self.failed = true;
                return Err("cross-domain bit mismatch".into());
            }
            let pairs = Zeroizing::new(
                left.iter()
                    .copied()
                    .zip(x.iter().copied())
                    .collect::<Vec<_>>(),
            );
            left = self.xor(&pairs)?;
            for i in 0..len {
                right[i] = right[i].add(y[i]);
            }
        }
        let ax = self.raw_products(&Zeroizing::new(
            left.iter().map(|&v| (alpha, v)).collect::<Vec<_>>(),
        ))?;
        let by = self.raw_products(&Zeroizing::new(
            right.iter().map(|&v| (beta, v)).collect::<Vec<_>>(),
        ))?;
        Ok((0..len)
            .map(|i| DaBit {
                arithmetic: Auth {
                    x: left[i],
                    mac: ax[i],
                },
                binary: Auth {
                    x: right[i],
                    mac: by[i],
                },
            })
            .collect())
    }
}
fn paired_openings_match<F: Scalar>(x: &[F], y: &[Binary]) -> bool {
    x.len() == 128
        && y.len() == 128
        && x.iter()
            .zip(y)
            .all(|(&a, &b)| matches!((a.bit(),b.bit()),(Ok(u),Ok(v)) if u==v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use std::sync::mpsc::{channel, Receiver, Sender};

    #[test]
    fn fq6_wire_is_canonical_and_sparse_points_use_base_field() {
        let edge = Fq6([0, 1, 255, 256, 65_536, Q_MLDSA - 1]);
        let mut raw = Vec::new();
        edge.write(&mut raw);
        assert_eq!(raw.len(), 18);
        assert_eq!(&raw[3..12], &[0, 0, 1, 0, 0, 255, 0, 1, 0]);
        assert_eq!(Fq6::read(&raw).unwrap(), edge);
        for n in [0, 1, 17, 19, 48] {
            assert!(Fq6::read(&vec![0; n]).is_err());
        }
        for i in 0..6 {
            for encoded in [Q_MLDSA, 1 << 23, 0xff_ffff] {
                let mut invalid = raw.clone();
                invalid[3 * i..3 * i + 3].copy_from_slice(&encoded.to_be_bytes()[5..]);
                assert!(Fq6::read(&invalid).is_err());
            }
            for x in [Q_MLDSA, 1 << 23, 1 << 24, u64::MAX] {
                let mut bad = edge;
                bad.0[i] = x;
                let mut invalid = Vec::new();
                bad.write(&mut invalid);
                assert!(Fq6::read(&invalid).is_err());
            }
        }
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        for id in [0, 1, 101, 65_535, u32::MAX] {
            let coefficients: [Fq6; 8] = std::array::from_fn(|_| Fq6::sample(&mut rng));
            let reference = coefficients
                .iter()
                .rev()
                .fold(Fq6::ZERO, |v, &c| v.mul(Fq6::at(id)).add(c));
            assert_eq!(evaluate(&coefficients, id), reference);
        }
    }

    #[test]
    fn inverse_handles_extension_elements_and_zero_constant_term() {
        fn check<F: Scalar>(x: F) {
            assert!(x.mul(x.inv_public()) == F::at(1));
        }
        check(Fq6([0, 1, 0, 0, 0, 0]));
        check(Qc3([0, 1, 0]));
        let mut rng = ChaCha20Rng::seed_from_u64(91);
        for _ in 0..12 {
            check(Fq6::sample(&mut rng));
            check(Qc3::sample(&mut rng));
            check(Binary::sample(&mut rng));
        }
    }

    #[test]
    #[should_panic(expected = "inverse of zero")]
    fn zero_has_no_inverse() {
        Qc3::default().inv_public();
    }

    fn consistency<F: Scalar>() {
        for f in [4, 5] {
            for m in 2 * f..=3 * f + 1 {
                let ids: Vec<_> = (1..=m as u32).collect();
                let coeff: Vec<_> = (1..=f as u32 + 1).map(F::at).collect();
                let mut values: Vec<_> = ids.iter().map(|&x| evaluate(&coeff, x)).collect();
                if m == 2 * f {
                    assert!(consistent_open(&ids, &values, f).is_err());
                    continue;
                }
                assert!(consistent_open(&ids, &values, f).unwrap() == F::at(1));
                for j in 0..f {
                    values[j] = values[j].add(F::at(1));
                    assert!(consistent_open(&ids, &values, f).is_err());
                }
            }
        }
        let mut rng = ChaCha20Rng::seed_from_u64(33);
        let [a, b, u, v, r] = std::array::from_fn(|_| F::sample(&mut rng));
        let c = a.mul(b);
        let w = u.mul(v);
        let d = r.mul(a).sub(u);
        let e = b.sub(v);
        assert!(residual(r, c, w, u, v, d, e) == F::default());
        assert!(residual(r, c.add(F::at(1)), w, u, v, d, e) != F::default());
    }
    #[test]
    fn no_nearest_codeword_or_authenticated_bad_product() {
        consistency::<Fq6>();
        consistency::<Qc3>();
        consistency::<Binary>();
        // At 9 points the genuine zero polynomial has 3 errors. Another degree
        // four polynomial differs from the observed word in just two positions.
        let ids: Vec<_> = (1..=9).collect();
        let data: Vec<_> = ids
            .iter()
            .map(|&i| {
                if i > 6 {
                    (1..=4).fold(Fq6::ONE, |a, j| a.mul(Fq6::at(i - j)))
                } else {
                    Fq6::ZERO
                }
            })
            .collect();
        assert!(consistent_open(&ids, &data, 4).is_err());
        let a = [Fq6::ONE; 128];
        let mut b = [Binary(1); 128];
        assert!(paired_openings_match(&a, &b));
        b[127] = Binary(0);
        assert!(!paired_openings_match(&a, &b));
        b[127] = Binary(2);
        assert!(!paired_openings_match(&a, &b));
    }

    pub(super) struct Link {
        pub(super) channels: Vec<Sender<Packet>>,
        pub(super) rx: Receiver<Packet>,
        pub(super) barrier: std::sync::Arc<std::sync::Barrier>,
    }
    impl MpcTransport for Link {
        fn exchange(&mut self, out: Vec<Packet>) -> Result<Vec<Packet>, String> {
            self.barrier.wait();
            for p in out {
                self.channels[p.receiver as usize - 1]
                    .send(p)
                    .map_err(|_| "disconnected")?;
            }
            (0..self.channels.len())
                .map(|_| {
                    self.rx
                        .recv_timeout(std::time::Duration::from_secs(15))
                        .map_err(|e| e.to_string())
                })
                .collect()
        }
    }
    #[test]
    fn isolated_actors_vss_sacrifice_and_mac_abort() {
        let (channels, receivers): (Vec<_>, Vec<_>) = (1..=9).map(|_| channel()).unzip();
        let mut pks = BTreeMap::new();
        let mut sks = Vec::new();
        for i in 1..=9 {
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32]);
            pks.insert(i, pk.into_bytes());
            sks.push(Zeroizing::new(sk.into_bytes()));
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
        let mut threads = Vec::new();
        for (idx, (rx, sk)) in receivers.into_iter().zip(sks).enumerate() {
            let mut p = LocalMpcParticipant::new(
                idx as u32 + 1,
                4,
                [12; 32],
                pks.clone(),
                sk,
                Link {
                    channels: channels.clone(),
                    rx,
                    barrier: barrier.clone(),
                },
            )
            .unwrap();
            threads.push(std::thread::spawn(move || {
                let alpha = p.random_shares::<Fq6>(1).unwrap()[0];
                let mut ts = p.triples::<Fq6>(4).unwrap();
                let t = ts.pop().unwrap();
                let triple = p
                    .authenticate_triple(alpha, t, ts.try_into().ok().unwrap())
                    .unwrap();
                let x = Auth::public(alpha, Fq6::at(7));
                let y = Auth::public(alpha, Fq6::at(9));
                let mut z = p.multiply(alpha, &x, &y, triple).unwrap();
                assert_eq!(
                    p.checked_open(alpha, std::slice::from_ref(&z)).unwrap(),
                    vec![Fq6::at(63)]
                );
                z.mac = z.mac.add(Fq6::ONE);
                assert!(p.checked_open(alpha, &[z]).is_err());
                assert!(p.random_shares::<Fq6>(1).is_err());
                p.transcript()
            }));
        }
        let roots: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(roots.windows(2).all(|r| r[0] == r[1]));
    }

    #[test]
    fn fast_fq_prepare_and_four_round_release_detect_active_attacks() {
        // 1. Canonical 3-byte F_q edge cases.
        for edge in [0u64, 1, 255, 256, 65_536, Q_MLDSA - 1] {
            let mut raw = Vec::new();
            fast_fq::write_fq(edge, &mut raw);
            assert_eq!(raw.len(), 3);
            assert_eq!(fast_fq::read_fq(&raw).unwrap(), edge);
        }
        for bad in [Q_MLDSA, 1 << 23, 1 << 24, u64::MAX] {
            let mut raw = Vec::new();
            fast_fq::write_fq(bad, &mut raw);
            assert!(fast_fq::read_fq(&raw).is_err());
        }

        // 2. Honest 9-party 6-round prepare + 4-round checked base-field release, plus active
        // Byzantine fault injection (non-degree-f PRSS, bad king product, king equivocation, a
        // coin commitment that does not match its reveal in prepare and in release, bad MAC in
        // the 4-round release, and bad degree-2d commitment reveal).
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Attack {
            None,
            BadPrssDegree,
            BadKingProduct,
            KingEquivocate,
            BadCoinCommit,
            BadReleaseCoinCommit,
            BadReleaseMac,
            BadOpen2dReveal,
        }
        struct FaultLink {
            inner: Link,
            node: u32,
            attack: Attack,
        }
        impl MpcTransport for FaultLink {
            fn exchange(&mut self, mut out: Vec<Packet>) -> Result<Vec<Packet>, String> {
                if self.node == 1 {
                    for p in &mut out {
                        match (self.attack, p.phase) {
                            (Attack::BadPrssDegree, 17) if p.receiver == 9 && p.payload.len() >= 3 => {
                                // Corrupt one non-basis base-field share so x[0] has degree > f.
                                let v = fast_fq::read_fq(&p.payload[..3]).unwrap();
                                let mut fixed = Vec::with_capacity(3);
                                fast_fq::write_fq((v + 1) % Q_MLDSA, &mut fixed);
                                p.payload[..3].copy_from_slice(&fixed);
                            }
                            (Attack::BadKingProduct, 19) if p.receiver != 1 && p.payload.len() >= 18 => {
                                let mut v = Fq6::read(&p.payload[..18]).unwrap();
                                v = v.add(Fq6::ONE);
                                let mut enc = Vec::with_capacity(18);
                                v.write(&mut enc);
                                p.payload[..18].copy_from_slice(&enc);
                            }
                            (Attack::KingEquivocate, 19) if p.receiver == 2 && p.payload.len() >= 18 => {
                                let mut v = Fq6::read(&p.payload[..18]).unwrap();
                                v = v.add(Fq6::ONE);
                                let mut enc = Vec::with_capacity(18);
                                v.write(&mut enc);
                                p.payload[..18].copy_from_slice(&enc);
                            }
                            (Attack::BadOpen2dReveal, 16) if p.receiver != 1 && p.payload.len() == 18 => {
                                let mut v = Fq6::read(&p.payload).unwrap();
                                v = v.add(Fq6::ONE);
                                let mut enc = Vec::with_capacity(18);
                                v.write(&mut enc);
                                p.payload.copy_from_slice(&enc);
                            }
                            // The coin commitment is the 32-byte trailer of the first PRSS
                            // dealing (phase 17) and of the release opening (phase 14). Flip it
                            // for every receiver, including node 1, so all parties abort together.
                            (Attack::BadCoinCommit, 17) | (Attack::BadReleaseCoinCommit, 14) => {
                                if let Some(last) = p.payload.last_mut() {
                                    *last ^= 1;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                self.inner.exchange(out)
            }
        }

        for attack in [
            Attack::None,
            Attack::BadPrssDegree,
            Attack::BadKingProduct,
            Attack::KingEquivocate,
            Attack::BadCoinCommit,
            Attack::BadReleaseCoinCommit,
            Attack::BadReleaseMac,
            Attack::BadOpen2dReveal,
        ] {
            let (channels, receivers): (Vec<_>, Vec<_>) = (1..=9).map(|_| channel()).unzip();
            let mut pks = BTreeMap::new();
            let mut sks = Vec::new();
            for i in 1..=9 {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8 + 30; 32]);
                pks.insert(i, pk.into_bytes());
                sks.push(Zeroizing::new(sk.into_bytes()));
            }
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(9));
            let mut threads = Vec::new();
            for (idx, (rx, sk)) in receivers.into_iter().zip(sks).enumerate() {
                let node = idx as u32 + 1;
                let mut p = LocalMpcParticipant::new(
                    node,
                    4,
                    [44; 32],
                    pks.clone(),
                    sk,
                    FaultLink {
                        inner: Link {
                            channels: channels.clone(),
                            rx,
                            barrier: barrier.clone(),
                        },
                        node,
                        attack,
                    },
                )
                .unwrap();
                threads.push(std::thread::spawn(move || {
                    let prep = p.prepare_base_fq_masks(None, 32);
                    match attack {
                        Attack::BadPrssDegree
                        | Attack::BadKingProduct
                        | Attack::KingEquivocate
                        | Attack::BadCoinCommit => {
                            assert!(prep.is_err(), "expected prepare abort for attack");
                            assert!(p.failed);
                            return;
                        }
                        _ => {}
                    }
                    let (alpha, blind, z0_2d, mut masks) = prep.unwrap();
                    assert_eq!(p.round, 6);
                    assert_eq!(masks.len(), 32);
                    if attack == Attack::BadReleaseMac && node == 1 {
                        masks[0].mac = masks[0].mac.add(Fq6::ONE);
                    }
                    let before = p.round;
                    let opened = p.checked_open_base_fq_with_blind(alpha, blind, z0_2d, &masks);
                    match attack {
                        Attack::None => {
                            let vals = opened.unwrap();
                            assert_eq!(p.round - before, 4);
                            assert_eq!(vals.len(), 32);
                            assert!(vals.iter().all(|&v| v < Q_MLDSA));
                        }
                        Attack::BadReleaseMac | Attack::BadReleaseCoinCommit => {
                            assert!(opened.is_err(), "node {node} must reject the release");
                            assert!(p.failed);
                        }
                        Attack::BadOpen2dReveal => {
                            // Node 1 only tampers outbound reveal packets on the final round while
                            // keeping its local self-delivery honest; every honest party must abort.
                            if node != 1 {
                                assert!(
                                    opened.is_err(),
                                    "honest node {node} must reject BadOpen2dReveal"
                                );
                                assert!(p.failed);
                            }
                        }
                        _ => unreachable!(),
                    }
                }));
            }
            for t in threads {
                t.join().unwrap();
            }
        }
    }

    /// Even signing thresholds give `t = 2f + 2`. Only then does `Prepare` send explicit
    /// degree-`2f` PRSS shares and does every DN07 king and degree-`2f` opening check a
    /// redundant point, so cover those paths together with `replenish` and release.
    #[test]
    fn fast_fq_prepare_and_release_cover_rosters_above_two_f_plus_one() {
        for (t, f, masks, extra) in [(4u32, 1usize, 5usize, 3usize), (10, 4, 33, 7)] {
            let (channels, receivers): (Vec<_>, Vec<_>) = (1..=t).map(|_| channel()).unzip();
            let mut pks = BTreeMap::new();
            let mut sks = Vec::new();
            for i in 1..=t {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8 + 60; 32]);
                pks.insert(i, pk.into_bytes());
                sks.push(Zeroizing::new(sk.into_bytes()));
            }
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(t as usize));
            let threads: Vec<_> = receivers
                .into_iter()
                .zip(sks)
                .enumerate()
                .map(|(idx, (rx, sk))| {
                    let link = Link {
                        channels: channels.clone(),
                        rx,
                        barrier: barrier.clone(),
                    };
                    let mut p =
                        LocalMpcParticipant::new(idx as u32 + 1, f, [46; 32], pks.clone(), sk, link)
                            .unwrap();
                    std::thread::spawn(move || {
                        let (alpha, blind, z0_2d, mut prepared) =
                            p.prepare_base_fq_masks(None, masks).unwrap();
                        let (_, _, _, more) = p.prepare_base_fq_masks(Some(alpha), extra).unwrap();
                        prepared.extend(more);
                        let opened = p
                            .checked_open_base_fq_with_blind(alpha, blind, z0_2d, &prepared)
                            .unwrap();
                        (opened.to_vec(), p.transcript())
                    })
                })
                .collect();
            let results: Vec<_> = threads.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(results.windows(2).all(|r| r[0] == r[1]));
            assert_eq!(results[0].0.len(), masks + extra);
            assert!(results[0].0.iter().all(|&v| v < Q_MLDSA));
        }
    }
}
