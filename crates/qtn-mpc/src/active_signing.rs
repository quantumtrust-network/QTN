//! Reference circuit using authenticated, one-use preprocessing. Deliberately
//! serialized. This is a baseline for protocol review, not a throughput target.
use super::*;
use qtn_core::{
    dkg::PqKeyTranscript,
    ring::*,
    signer::{release_gate_accepts, CombinedThresholdSignature},
    threshold::{Id, SigningDecision, Votes},
};
use std::collections::VecDeque;
type Bit = Auth<Binary>;
type Word = Auth<Fq6>;

/// Exact gate inventory of this serialized circuit. One extra A2B
/// candidate costs 23 daBits and 23 AND gates. Sampling may exhaust any
/// finite inventory, in which case the attempt must abort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePlan {
    pub input_masks: usize,
    pub binary_triples: usize,
    pub dabits: usize,
}

impl ResourcePlan {
    pub fn for_batch(slots: usize, extra_candidates: usize) -> Result<Self, String> {
        if !(1..=6).contains(&slots) {
            return Err("invalid batch length".into());
        }
        let z = slots * L * 256;
        let v = slots * K * 256;
        let conversions = z + 2 * v;
        let dabits = conversions
            .checked_add(extra_candidates)
            .and_then(|n| n.checked_mul(23))
            .ok_or("daBit count overflow")?;
        // Compare the candidate, add the public difference, reduce mod q,
        // select, compare with the norm bound, and accumulate hint weight.
        let binary_triples = dabits
            .checked_add((23 + 24 + 23 + 23) * conversions + z + v + 11 * v + 12 * slots)
            .ok_or("triple count overflow")?;
        Ok(Self {
            input_masks: z,
            binary_triples,
            dabits,
        })
    }
}

/// Secret masks for one party. A rejection consumes every item it has touched.
pub struct Inventory {
    session: Hash,
    alpha: Zeroizing<Fq6>,
    beta: Zeroizing<Binary>,
    triples: VecDeque<AuthenticatedTriple<Binary>>,
    bits: VecDeque<DaBit<Fq6>>,
    masks: VecDeque<Word>,
}
impl Inventory {
    pub fn initialize<T: MpcTransport>(p: &mut LocalMpcParticipant<T>) -> Result<Self, String> {
        Ok(Self {
            session: p.session,
            alpha: Zeroizing::new(p.random_shares::<Fq6>(1)?[0]),
            beta: Zeroizing::new(p.random_shares::<Binary>(1)?[0]),
            triples: VecDeque::new(),
            bits: VecDeque::new(),
            masks: VecDeque::new(),
        })
    }
    pub fn replenish<T: MpcTransport>(
        &mut self,
        p: &mut LocalMpcParticipant<T>,
        triples: usize,
        bits: usize,
        masks: usize,
    ) -> Result<(), String> {
        if p.session != self.session {
            return Err("incompatible preprocessing".into());
        }
        // The VSS and daBit calls each have a wire-size limit. A signing
        // batch needs many such calls. Keep each sacrifice independent.
        for start in (0..triples).step_by(32) {
            let count = (triples - start).min(32);
            let mut material = p.triples::<Binary>(4 * count)?.into_iter();
            for _ in 0..count {
                let item = material.next().ok_or("missing triple")?;
                let [a, b, c] = std::array::from_fn(|_| material.next());
                self.triples.push_back(p.authenticate_triple(
                    *self.beta,
                    item,
                    [
                        a.ok_or("missing bootstrap")?,
                        b.ok_or("missing bootstrap")?,
                        c.ok_or("missing bootstrap")?,
                    ],
                )?);
            }
        }
        for start in (0..bits).step_by(128) {
            self.bits
                .extend(p.dabits((bits - start).min(128), *self.alpha, *self.beta)?);
        }
        for start in (0..masks).step_by(256) {
            let values = p.random_shares::<Fq6>((masks - start).min(256))?;
            let products = p.raw_products(&Zeroizing::new(
                values.iter().map(|&v| (*self.alpha, v)).collect::<Vec<_>>(),
            ))?;
            for (&x, &mac) in values.iter().zip(products.iter()) {
                self.masks.push_back(Auth { x, mac });
            }
        }
        Ok(())
    }
}
struct Circuit<'a, T> {
    p: &'a mut LocalMpcParticipant<T>,
    inv: &'a mut Inventory,
}
impl<T: MpcTransport> Circuit<'_, T> {
    fn constant(&self, b: bool) -> Bit {
        Auth::public(*self.inv.beta, Binary(b as u128))
    }
    fn not(&self, x: &Bit) -> Bit {
        x.add(&self.constant(true))
    }
    fn and(&mut self, x: &Bit, y: &Bit) -> Result<Bit, String> {
        let t = self
            .inv
            .triples
            .pop_front()
            .ok_or("exhausted binary triples")?;
        self.p.multiply(*self.inv.beta, x, y, t)
    }
    fn or(&mut self, x: &Bit, y: &Bit) -> Result<Bit, String> {
        Ok(x.add(y).add(&self.and(x, y)?))
    }
    fn lt(&mut self, bits: &[Bit], bound: u32) -> Result<Bit, String> {
        let mut borrow = self.constant(false);
        for (i, x) in bits.iter().enumerate() {
            let nx = self.not(x);
            borrow = if (bound >> i) & 1 == 0 {
                self.and(&nx, &borrow)?
            } else {
                self.or(&nx, &borrow)?
            };
        }
        Ok(borrow)
    }
    fn plus(&mut self, bits: &[Bit], value: u32) -> Result<Vec<Bit>, String> {
        let mut carry = self.constant(false);
        let mut result = Vec::new();
        for (i, x) in bits.iter().enumerate() {
            let set = (value >> i) & 1 != 0;
            result.push(x.add(&carry).add(&self.constant(set)));
            carry = if set {
                self.or(x, &carry)?
            } else {
                self.and(x, &carry)?
            };
        }
        result.push(carry);
        Ok(result)
    }
    fn a2b(&mut self, x: &Word) -> Result<Vec<Bit>, String> {
        loop {
            let mut r = Auth::public(*self.inv.alpha, Fq6::ZERO);
            let mut bits = Vec::with_capacity(23);
            for i in 0..23 {
                let (a, b) = self
                    .inv
                    .bits
                    .pop_front()
                    .ok_or("exhausted daBits")?
                    .into_parts();
                r = r.add(&a.scale(Fq6::from_base(1 << i)));
                bits.push(b);
            }
            let ok = self.lt(&bits, Q as u32)?;
            if !self.p.checked_open(*self.inv.beta, &[ok])?[0].bit()? {
                continue;
            }
            let opened = self.p.checked_open(*self.inv.alpha, &[x.sub(&r)])?[0];
            if opened.0[1..] != [0; 5] {
                return Err("outside prime field".into());
            }
            let sum = self.plus(&bits, opened.0[0] as u32)?;
            let reduced = self.plus(&sum, (1 << 24) - Q as u32)?;
            let mut result = Vec::new();
            for i in 0..23 {
                let flag = self.and(&reduced[24], &sum[i].add(&reduced[i]))?;
                result.push(sum[i].add(&flag));
            }
            return Ok(result);
        }
    }
    fn within(&mut self, x: &Word, shift: i64, limit: i32) -> Result<Bit, String> {
        let offset = Word::public(*self.inv.alpha, Fq6::at(mod_q(shift) as u32));
        let bits = self.a2b(&x.add(&offset))?;
        self.lt(&bits, limit as u32)
    }
    fn accept(
        &mut self,
        z: &[Word],
        v: &[Word],
        w1: &[Poly; K],
        ct0: &[Poly; K],
    ) -> Result<bool, String> {
        let mut ok = self.constant(vec_inf_norm(ct0) < GAMMA2);
        for x in z {
            let good = self.within(x, (GAMMA1 - BETA - 1) as i64, 2 * (GAMMA1 - BETA) - 1)?;
            ok = self.and(&ok, &good)?;
        }
        let mut count: Vec<_> = (0..11).map(|_| self.constant(false)).collect();
        for (i, x) in v.iter().enumerate() {
            let high = w1[i / 256].0[i % 256];
            let center = -(high as i64) * (2 * GAMMA2) as i64;
            let good = self.within(
                x,
                center + (GAMMA2 - BETA - 1) as i64,
                2 * (GAMMA2 - BETA) - 1,
            )?;
            ok = self.and(&ok, &good)?;
            let extra = i32::from(high == 0);
            let shift = center + (GAMMA2 - 1 + extra) as i64 + ct0[i / 256].0[i % 256] as i64;
            let same = self.within(x, shift, 2 * GAMMA2 + extra)?;
            let mut carry = self.not(&same);
            for bit in &mut count {
                let next = self.and(bit, &carry)?;
                *bit = bit.add(&carry);
                carry = next;
            }
        }
        let hints = self.lt(&count, OMEGA as u32 + 1)?;
        let valid = self.and(&ok, &hints)?;
        self.p.checked_open(*self.inv.beta, &[valid])?[0].bit()
    }
}

fn apply_matrix(tr: &PqKeyTranscript, z: &[Word], alpha: Fq6, ct: &[Poly; K]) -> Vec<Word> {
    let mut out: Vec<_> = (0..K * 256)
        .map(|_| Auth::public(alpha, Fq6::ZERO))
        .collect();
    for limb in 0..6 {
        for mac in [false, true] {
            let mut input = Zeroizing::new([Poly::ZERO; L]);
            for i in 0..L * 256 {
                let x = if mac { z[i].mac } else { z[i].x };
                input[i / 256].0[i % 256] = x.0[limb] as i32;
            }
            let applied = Zeroizing::new(mat_vec_mul(&tr.a_hat, &input));
            for (i, word) in out.iter_mut().enumerate() {
                let y = if mac { &mut word.mac } else { &mut word.x };
                y.0[limb] = mod_q(applied[i / 256].0[i % 256] as i64) as u64;
            }
        }
    }
    for (i, y) in out.iter_mut().enumerate() {
        *y = y.sub(&Word::public(
            alpha,
            Fq6::at(mod_q(ct[i / 256].0[i % 256] as i64) as u32),
        ));
    }
    out
}

pub struct Winner {
    pub slot: u8,
    pub checks_root: Id,
    decision: Id,
    z: Vec<Word>,
    challenge: [u8; CTILDE_BYTES],
    ct: [Poly; K],
    ct0: [Poly; K],
}
impl Winner {
    pub fn digest(&self) -> Result<Hash, String> {
        hash("OpenWinner", &(self.decision, self.slot, self.checks_root))
    }
}

/// Input is just this recipient's output from signing_batch::combine. A MAC
/// failure poisons the session and cannot be interpreted as honest rejection.
pub fn check_batch<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    inv: &mut Inventory,
    d: &SigningDecision,
    tr: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    w1: &[[u8; W1_BYTES]],
    inputs: Zeroizing<Vec<Vec<u64>>>,
) -> Result<Option<Winner>, String> {
    let decision = hash("SigningDecision", d)?;
    if inv.session != decision
        || p.session != decision
        || p.ids != d.participants
        || inputs.len() != w1.len()
        || inputs.len() != d.batch.slot_indices.len()
        || ctx.len() > 255
        || inputs
            .iter()
            .any(|r| r.len() != L * 256 || r.iter().any(|&x| x >= Q_MLDSA))
    {
        return Err("incompatible signing material".into());
    }
    let mu = compute_mu(&tr.tr, msg, ctx);
    for ((&slot, bytes), input) in d.batch.slot_indices.iter().zip(w1).zip(inputs.iter()) {
        let challenge = compute_c_tilde(&mu, bytes);
        let c = sample_in_ball(&challenge);
        let ct = std::array::from_fn(|i| poly_mul(&c, &tr.t_full[i]));
        let ct0 = std::array::from_fn(|i| poly_mul(&c, &tr.t0[i]));
        let mut z = Vec::with_capacity(L * 256);
        for &v in input {
            let mask = inv.masks.pop_front().ok_or("exhausted input masks")?;
            z.push(p.bind_input(*inv.alpha, Fq6::from_base(v), mask)?);
        }
        let v = apply_matrix(tr, &z, *inv.alpha, &ct);
        if (Circuit { p, inv }).accept(&z, &v, &w1_decode(bytes), &ct0)? {
            return Ok(Some(Winner {
                slot,
                decision: Id::new(decision),
                checks_root: Id::new(p.transcript()),
                z,
                challenge,
                ct,
                ct0,
            }));
        }
    }
    Ok(None)
}

/// The durable barrier must re-check current authorization and sync the
/// OpenWinner record after verifying the complete vote set.
pub fn release_winner<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    inv: &Inventory,
    w: Winner,
    votes: &Votes,
    tr: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    barrier: impl FnOnce(Hash) -> Result<(), String>,
) -> Result<CombinedThresholdSignature, String> {
    if inv.session != p.session
        || *w.decision != p.session
        || *w.checks_root != p.transcript()
        || !votes.keys().eq(p.ids.iter())
    {
        return Err("missing unanimous winner permit".into());
    }
    let digest = w.digest()?;
    for (&id, vote) in votes {
        verify_threshold_vote(id, "OpenWinner", &digest, vote, &p.keys[&id])?;
    }
    barrier(digest)?;
    let revealed = Zeroizing::new(p.checked_open(*inv.alpha, &w.z)?);
    p.failed = true; // Single release, including failed independent verification.
    if revealed.iter().any(|x| x.0[1..] != [0; 5]) {
        return Err("non-prime-field response".into());
    }
    let z = Zeroizing::new(std::array::from_fn(|j| {
        Poly(std::array::from_fn(|i| revealed[256 * j + i].0[0] as i32))
    }));
    let lhs = mat_vec_mul(&tr.a_hat, &z);
    let neg = std::array::from_fn(|i| Poly::ZERO.sub(&w.ct0[i]));
    let v = std::array::from_fn(|i| lhs[i].sub(&w.ct[i]).add(&w.ct0[i]));
    let (hint, weight) = make_hint_vec(&neg, &v);
    if weight > OMEGA {
        return Err("invalid hint weight".into());
    }
    let signature = Zeroizing::new(sig_encode(&w.challenge, &z, &hint));
    if !release_gate_accepts(tr, msg, ctx, &signature) {
        return Err("FIPS 204 verification failed".into());
    }
    Ok(CombinedThresholdSignature {
        signature: *signature,
        winning_slot: w.slot as usize,
        evaluated_slots: w.slot as usize + 1,
    })
}

#[test]
fn accounting_covers_all_three_comparisons_and_rejected_candidates() {
    let base = ResourcePlan::for_batch(1, 0).unwrap();
    assert_eq!(base.input_masks, 1280);
    assert_eq!(base.dabits, 100096);
    assert_eq!(base.binary_triples, 4352 * 116 + 2816 + 1536 * 11 + 12);
    let full = ResourcePlan::for_batch(6, 17).unwrap();
    assert_eq!(full.binary_triples, base.binary_triples * 6 + 17 * 23);
    assert_eq!(full.dabits, base.dabits * 6 + 17 * 23);
    assert!(ResourcePlan::for_batch(1, usize::MAX).is_err());
    assert!(ResourcePlan::for_batch(7, 0).is_err());
}
