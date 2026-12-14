//! Reference circuit with authenticated, one-use preprocessing and
//! layer-batched openings. Offline production remains a separate cost.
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

/// Gate inventory of this circuit. One extra A2B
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
        if !(1..=qtn_zk::threshold::SLOTS).contains(&slots) {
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
        let mut rows = K * 256;
        let mut hint_gates = 0;
        let mut width = 1;
        while rows > 1 {
            rows = rows.div_ceil(2);
            hint_gates += rows * width;
            width += 1;
        }
        let binary_triples = dabits
            .checked_add(
                (23 + 24 + 23 + 23) * conversions + z + v + (hint_gates + width + 1) * slots,
            )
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
    started: bool,
    alpha: Zeroizing<Fq6>,
    beta: Zeroizing<Binary>,
    triples: VecDeque<AuthenticatedTriple<Binary>>,
    bits: VecDeque<DaBit<Fq6>>,
    masks: VecDeque<Word>,
}
// Extract each field while the queue element is still live. Volatile
// zeroization happens before moving the head, including on early abort.
impl<F: Scalar> Auth<F> {
    fn extract(&mut self) -> Self {
        let out = Self {
            x: self.x,
            mac: self.mac,
        };
        self.x.zeroize();
        self.mac.zeroize();
        out
    }
}

fn consume<T, U>(queue: &mut VecDeque<T>, extract: impl FnOnce(&mut T) -> U) -> Option<U> {
    let out = extract(queue.front_mut()?);
    drop(queue.pop_front());
    Some(out)
}

fn guarded<T: MpcTransport, R>(
    p: &mut LocalMpcParticipant<T>,
    f: impl FnOnce(&mut LocalMpcParticipant<T>) -> Result<R, String>,
) -> Result<R, String> {
    if p.failed {
        return Err("aborted MPC session".into());
    }
    let result = f(p);
    if result.is_err() {
        p.failed = true;
    }
    result
}
impl Inventory {
    pub fn initialize<T: MpcTransport>(p: &mut LocalMpcParticipant<T>) -> Result<Self, String> {
        let alpha = p.random_shares::<Fq6>(1)?[0];
        Self::with_alpha(p, alpha)
    }
    fn with_alpha<T: MpcTransport>(
        p: &mut LocalMpcParticipant<T>,
        alpha: Fq6,
    ) -> Result<Self, String> {
        Ok(Self {
            session: p.session,
            started: false,
            alpha: Zeroizing::new(alpha),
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
        guarded(p, |p| {
            if p.session != self.session || self.started || p.failed {
                return Err("incompatible preprocessing".into());
            }
            // The VSS and daBit calls each have a wire-size limit. A signing
            // batch needs many such calls. Keep each sacrifice independent.
            // Authenticate the entire layer with independent sacrificed
            // bootstrap triples. Never recycle an online item as bootstrap.
            self.triples
                .try_reserve_exact(triples)
                .map_err(|_| "triple capacity")?;
            self.bits
                .try_reserve_exact(bits)
                .map_err(|_| "bit capacity")?;
            self.masks
                .try_reserve_exact(masks)
                .map_err(|_| "mask capacity")?;
            let batch = p.vss_width::<Binary>() / 2;
            for start in (0..triples).step_by(batch) {
                let material = p.triples::<Binary>((triples - start).min(batch))?;
                let pairs = Zeroizing::new(
                    material
                        .iter()
                        .flat_map(|item| [item.a, item.b, item.c])
                        .map(|x| (*self.beta, x))
                        .collect::<Vec<_>>(),
                );
                let tags = p.raw_products(&pairs)?;
                for (item, g) in material.into_iter().zip(tags.chunks_exact(3)) {
                    let [x, y, z] = [item.a, item.b, item.c];
                    self.triples.push_back(AuthenticatedTriple([
                        Auth { x, mac: g[0] },
                        Auth { x: y, mac: g[1] },
                        Auth { x: z, mac: g[2] },
                    ]));
                }
            }
            for start in (0..bits).step_by(2048) {
                self.bits.extend(
                    p.dabits_esc((bits - start).min(2048), *self.alpha, *self.beta)?
                        .0,
                );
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
        })
    }
}
/// Material made before the ledger assigns an order. This type has no
/// serialization, cloning or reset operation. Only the original group can
/// bind it to one finalized decision, in a distinct online session.
pub struct Prepared {
    owner: u32,
    group: Vec<u32>,
    f: usize,
    material: Hash,
    root: Hash,
    inventory: Inventory,
}
impl Prepared {
    pub fn make<T: MpcTransport>(
        mut p: LocalMpcParticipant<T>,
        slots: usize,
    ) -> Result<Self, String> {
        let budget = ResourcePlan::for_batch(slots, 32 * slots)?;
        let mut inventory = Inventory::initialize(&mut p)?;
        inventory.replenish(
            &mut p,
            budget.binary_triples,
            budget.dabits,
            budget.input_masks,
        )?;
        let root = p.transcript();
        Ok(Self {
            owner: p.id,
            group: p.ids,
            f: p.f,
            material: p.session,
            root,
            inventory,
        })
    }
    pub fn root(&self) -> Hash {
        self.root
    }
    pub fn bind<T: MpcTransport>(
        self,
        p: &mut LocalMpcParticipant<T>,
        material: Hash,
        d: &SigningDecision,
    ) -> Result<Inventory, String> {
        guarded(p, |p| {
            if self.owner != p.id
                || self.group != p.ids
                || self.f != p.f
                || self.material != material
                || self.inventory.session != material
                || p.failed
                || p.round != 0
                || p.session == material
                || hash("SigningDecision", d)? != p.session
                || d.participants != p.ids
                || self.inventory.masks.len() != d.batch.slot_indices.len() * L * 256
            {
                return Err("incompatible offline inventory".into());
            }
            let context = hash(
                "InventoryDecision",
                &(Id::new(material), Id::new(self.root), Id::new(p.session)),
            )?;
            let confirmed = p.broadcast(21, &context)?;
            if confirmed.iter().any(|r| r.as_slice() != context) {
                p.failed = true;
                return Err("preprocessing transcript disagreement".into());
            }
            let mut inventory = self.inventory;
            inventory.session = p.session;
            Ok(inventory)
        })
    }
}

/// Accumulate opening checks in transcript order. Every public branch is
/// preceded by a flush. A failed check poisons the participant.
struct Circuit<'a, T> {
    p: &'a mut LocalMpcParticipant<T>,
    inv: &'a mut Inventory,
    pending: Zeroizing<Vec<Binary>>,
}
impl<T: MpcTransport> Circuit<'_, T> {
    fn constant(&self, b: bool) -> Bit {
        Auth::public(*self.inv.beta, Binary(b as u128))
    }
    fn not(&self, x: &Bit) -> Bit {
        x.add(&self.constant(true))
    }
    fn flush(&mut self) -> Result<(), String> {
        if !self.pending.is_empty() {
            self.p.check_residuals(&self.pending)?;
            self.pending.zeroize();
        }
        Ok(())
    }

    // One common opening per bounded layer fragment, with both Beaver
    // differences ordered by coefficient. 8,191 pairs leave room for salt.
    fn and_layer(&mut self, operands: &[(&Bit, &Bit)]) -> Result<Vec<Bit>, String> {
        let mut results = Vec::with_capacity(operands.len());
        for chunk in operands.chunks(8191) {
            let mut gates = Vec::with_capacity(chunk.len());
            let mut diffs = Vec::with_capacity(2 * chunk.len());
            for &(x, y) in chunk {
                let [a, b, c] =
                    consume(&mut self.inv.triples, |t| t.0.each_mut().map(Auth::extract))
                        .ok_or("exhausted binary triples")?;
                diffs.extend([x.sub(&a), y.sub(&b)]);
                gates.push((a, b, c));
            }
            let points = Zeroizing::new(diffs.iter().map(|x| x.x).collect::<Vec<_>>());
            let opened = Zeroizing::new(self.p.open(&points)?);
            let beta = *self.inv.beta;
            if self.pending.len() + diffs.len() > self.pending.capacity() {
                // Allocation capacity is local and must never schedule a
                // protocol round. Move into a larger guarded buffer and
                // wipe the old allocation before releasing it.
                let n = (self.pending.capacity() * 2).max(self.pending.len() + diffs.len());
                let mut larger = Zeroizing::new(Vec::with_capacity(n));
                larger.extend_from_slice(&self.pending);
                self.pending = larger;
            }
            self.pending.extend(
                diffs
                    .iter()
                    .zip(opened.iter())
                    .map(|(x, &v)| x.mac.sub(beta.mul(v))),
            );
            for ((a, b, c), de) in gates.into_iter().zip(opened.chunks_exact(2)) {
                results.push(
                    c.add(&b.scale(de[0]))
                        .add(&a.scale(de[1]))
                        .add(&Auth::public(beta, de[0].mul(de[1]))),
                );
            }
        }
        Ok(results)
    }

    // Ripple across bits, never across coefficients. Each lane may have
    // a different public constant (e.g. the offset after unmasking).
    fn lt(&mut self, bits: &[Vec<Bit>], bounds: &[u32]) -> Result<Vec<Bit>, String> {
        let mut borrow: Vec<_> = bits.iter().map(|_| self.constant(false)).collect();
        for i in 0..bits[0].len() {
            let nx: Vec<_> = bits.iter().map(|v| self.not(&v[i])).collect();
            let mut next = self.and_layer(&nx.iter().zip(&borrow).collect::<Vec<_>>())?;
            for (j, x) in next.iter_mut().enumerate() {
                if (bounds[j] >> i) & 1 != 0 {
                    *x = x.add(&nx[j]).add(&borrow[j]);
                }
            }
            borrow = next;
        }
        Ok(borrow)
    }
    fn plus(&mut self, bits: &[Vec<Bit>], values: &[u32]) -> Result<Vec<Vec<Bit>>, String> {
        let mut carry: Vec<_> = bits.iter().map(|_| self.constant(false)).collect();
        let mut out: Vec<_> = bits
            .iter()
            .map(|v| Vec::with_capacity(v.len() + 1))
            .collect();
        for i in 0..bits[0].len() {
            let mut next =
                self.and_layer(&bits.iter().map(|v| &v[i]).zip(&carry).collect::<Vec<_>>())?;
            for (j, x) in next.iter_mut().enumerate() {
                let set = (values[j] >> i) & 1 != 0;
                let sum = bits[j][i].add(&carry[j]);
                out[j].push(sum.add(&self.constant(set)));
                if set {
                    *x = x.add(&sum);
                }
            }
            carry = next;
        }
        for (v, c) in out.iter_mut().zip(carry) {
            v.push(c);
        }
        Ok(out)
    }

    fn a2b(&mut self, words: &[Word]) -> Result<Vec<Vec<Bit>>, String> {
        let mut masks = Vec::with_capacity(words.len());
        let mut bits = Vec::with_capacity(words.len());
        while bits.len() < words.len() {
            let n = words.len() - bits.len();
            let mut candidates = Vec::with_capacity(n);
            let mut random = Vec::with_capacity(n);
            for _ in 0..n {
                let mut r = Auth::public(*self.inv.alpha, Fq6::ZERO);
                let mut lane = Vec::with_capacity(23);
                for i in 0..23 {
                    let (a, b) = consume(&mut self.inv.bits, |d| {
                        (d.arithmetic.extract(), d.binary.extract())
                    })
                    .ok_or("exhausted daBits")?;
                    r = r.add(&a.scale(Fq6::from_base(1 << i)));
                    lane.push(b);
                }
                random.push(r);
                candidates.push(lane);
            }
            let valid = self.lt(&candidates, &vec![Q as u32; n])?;
            self.flush()?;
            let flags = self.p.checked_open(*self.inv.beta, &valid)?;
            for ((r, b), ok) in random.into_iter().zip(candidates).zip(flags) {
                if ok.bit()? {
                    masks.push(r);
                    bits.push(b);
                }
            }
        }
        let masked: Vec<_> = words.iter().zip(masks).map(|(x, r)| x.sub(&r)).collect();
        let offsets = Zeroizing::new(self.p.checked_open(*self.inv.alpha, &masked)?);
        if offsets.iter().any(|x| x.0[1..] != [0; 5]) {
            return Err("outside prime field".into());
        }
        let offsets = Zeroizing::new(offsets.iter().map(|x| x.0[0] as u32).collect::<Vec<_>>());
        let mut sum = self.plus(&bits, &offsets)?;
        let reduced = self.plus(&sum, &vec![(1 << 24) - Q as u32; words.len()])?;
        let mut differences = Vec::with_capacity(words.len() * 23);
        for (s, r) in sum.iter_mut().zip(&reduced) {
            s.truncate(23);
            differences.extend(s.iter().zip(r).map(|(x, y)| x.add(y)));
        }
        let pairs: Vec<_> = differences
            .iter()
            .enumerate()
            .map(|(i, x)| (&reduced[i / 23][24], x))
            .collect();
        let deltas = self.and_layer(&pairs)?;
        for (x, d) in sum.iter_mut().flatten().zip(deltas) {
            *x = x.add(&d);
        }
        Ok(sum)
    }
    // Balanced reductions keep a single hint or a rejected coefficient
    // from inducing a linear chain of dependent network operations.
    fn all_bits(&mut self, mut bits: Vec<Bit>) -> Result<Bit, String> {
        while bits.len() > 1 {
            let mut next = self.and_layer(
                &bits
                    .chunks_exact(2)
                    .map(|p| (&p[0], &p[1]))
                    .collect::<Vec<_>>(),
            )?;
            if bits.len() % 2 != 0 {
                next.push(bits.pop().unwrap());
            }
            bits = next;
        }
        bits.pop().ok_or_else(|| "empty bit reduction".into())
    }
    fn hint_count(&mut self, hints: Vec<Bit>) -> Result<Vec<Bit>, String> {
        let mut rows: Vec<_> = hints.into_iter().map(|x| vec![x]).collect();
        while rows.len() > 1 {
            let width = rows[0].len();
            if rows.len() % 2 != 0 {
                rows.push((0..width).map(|_| self.constant(false)).collect());
            }
            let mut next: Vec<_> = rows
                .chunks_exact(2)
                .map(|_| Vec::with_capacity(width + 1))
                .collect();
            let mut carry: Vec<_> = next.iter().map(|_| self.constant(false)).collect();
            for bit in 0..width {
                // maj(a,b,c) = c XOR ((a XOR c) AND (b XOR c))
                let mut x = Vec::new();
                let mut y = Vec::new();
                for ((p, c), out) in rows.chunks_exact(2).zip(&carry).zip(&mut next) {
                    out.push(p[0][bit].add(&p[1][bit]).add(c));
                    x.push(p[0][bit].add(c));
                    y.push(p[1][bit].add(c));
                }
                let delta = self.and_layer(&x.iter().zip(&y).collect::<Vec<_>>())?;
                for (c, d) in carry.iter_mut().zip(delta) {
                    *c = c.add(&d);
                }
            }
            for (v, c) in next.iter_mut().zip(carry) {
                v.push(c);
            }
            rows = next;
        }
        rows.pop().ok_or_else(|| "empty hint reduction".into())
    }
    fn accept(
        &mut self,
        z: &[Word],
        v: &[Word],
        w1: &[Poly; K],
        ct0: &[Poly; K],
    ) -> Result<bool, String> {
        let mut words = Vec::new();
        let mut bounds = Vec::new();
        let mut test = |x: &Word, shift: i64, limit: i32| {
            let offset = Word::public(*self.inv.alpha, Fq6::at(mod_q(shift) as u32));
            words.push(x.add(&offset));
            bounds.push(limit as u32);
        };
        for x in z {
            test(x, (GAMMA1 - BETA - 1) as i64, 2 * (GAMMA1 - BETA) - 1);
        }
        for (i, x) in v.iter().enumerate() {
            let center = -(w1[i / 256].0[i % 256] as i64) * (2 * GAMMA2) as i64;
            test(
                x,
                center + (GAMMA2 - BETA - 1) as i64,
                2 * (GAMMA2 - BETA) - 1,
            );
        }
        for (i, x) in v.iter().enumerate() {
            let high = w1[i / 256].0[i % 256];
            let center = -(high as i64) * (2 * GAMMA2) as i64;
            let extra = i32::from(high == 0);
            test(
                x,
                center + (GAMMA2 - 1 + extra) as i64 + ct0[i / 256].0[i % 256] as i64,
                2 * GAMMA2 + extra,
            );
        }
        let bits = self.a2b(&words)?;
        let mut tests = self.lt(&bits, &bounds)?;
        let differences = tests
            .split_off(z.len() + v.len())
            .iter()
            .map(|x| self.not(x))
            .collect();
        let count = self.hint_count(differences)?;
        let hints = self.lt(&[count], &[OMEGA as u32 + 1])?;
        tests.extend(hints);
        tests.push(self.constant(vec_inf_norm(ct0) < GAMMA2));
        let valid = self.all_bits(tests)?;
        self.flush()?;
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
    high: [u8; W1_BYTES],
    z: Vec<Word>,
    challenge: [u8; CTILDE_BYTES],
    ct: [Poly; K],
    ct0: [Poly; K],
}
fn valid_transcript(tr: &PqKeyTranscript) -> bool {
    tr.t_full
        .iter()
        .all(|p| p.0.iter().all(|x| (0..Q).contains(x)))
        && power2round_vec(&tr.t_full) == (tr.t1, tr.t0)
        && pk_encode(&tr.rho, &tr.t1) == tr.pk_bytes
        && compute_tr(&tr.pk_bytes) == tr.tr
        && expand_a(&tr.rho) == tr.a_hat
}

fn validate_signing_input(d: &SigningDecision, tr: &PqKeyTranscript) -> Result<(), String> {
    let slot = d.batch.attempt.order.key_slot;
    if !matches!(
        slot,
        qtn_core::committee::ThresholdKeySlot::Root | qtn_core::committee::ThresholdKeySlot::Ica
    ) {
        return Err("not a signing key".into());
    }
    if ![1u8, 2, 4, 8, 16].into_iter().any(|w| {
        qtn_zk::threshold::batch_slots(slot.tag_byte(), w, d.batch.batch_idx)
            .is_ok_and(|s| s == d.batch.slot_indices)
    }) || tr.threshold < 2
        || tr.threshold > tr.num_parties
        || tr.num_parties > qtn_core::committee::MAX_COMMITTEE_MEMBERS
        || d.senders.len() != tr.threshold
        || d.participants.len() < tr.threshold
        || *d.batch.attempt.order.key_id
            != hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes))?
        || !valid_transcript(tr)
    {
        return Err("inconsistent signing transcript, issuer or slots".into());
    }
    Ok(())
}

impl Winner {
    /// Check the public key, internal transcript, context and exact message
    /// before recording a permit or opening any response.
    pub fn check_context(
        &self,
        tr: &PqKeyTranscript,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<(), String> {
        if ctx.len() > 255
            || !valid_transcript(tr)
            || compute_c_tilde(&compute_mu(&tr.tr, msg, ctx), &self.high) != self.challenge
        {
            return Err("winner transcript or message mismatch".into());
        }
        let c = sample_in_ball(&self.challenge);
        if (0..K).any(|i| {
            poly_mul(&c, &tr.t_full[i]) != self.ct[i] || poly_mul(&c, &tr.t0[i]) != self.ct0[i]
        }) {
            return Err("winner key mismatch".into());
        }
        Ok(())
    }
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
    guarded(p, |p| {
        validate_signing_input(d, tr)?;
        let decision = hash("SigningDecision", d)?;
        if inv.started
            || p.failed
            || inv.session != decision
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
        inv.started = true;
        let mu = compute_mu(&tr.tr, msg, ctx);
        for ((&slot, bytes), input) in d.batch.slot_indices.iter().zip(w1).zip(inputs.iter()) {
            let challenge = compute_c_tilde(&mu, bytes);
            let c = sample_in_ball(&challenge);
            let ct = std::array::from_fn(|i| poly_mul(&c, &tr.t_full[i]));
            let ct0 = std::array::from_fn(|i| poly_mul(&c, &tr.t0[i]));
            let mut masks = Vec::with_capacity(input.len());
            let mut delta = Zeroizing::new(Vec::with_capacity(input.len()));
            for &v in input {
                let mask = consume(&mut inv.masks, Auth::extract).ok_or("exhausted input masks")?;
                delta.push(Fq6::from_base(v).sub(mask.x));
                masks.push(mask);
            }
            let opened = Zeroizing::new(p.open(&delta)?);
            let z: Vec<_> = masks
                .into_iter()
                .zip(opened.iter())
                .map(|(mask, &d)| mask.add(&Word::public(*inv.alpha, d)))
                .collect();
            let v = apply_matrix(tr, &z, *inv.alpha, &ct);
            if (Circuit {
                p,
                inv,
                pending: Zeroizing::new(Vec::new()),
            })
            .accept(&z, &v, &w1_decode(bytes), &ct0)?
            {
                return Ok(Some(Winner {
                    slot,
                    decision: Id::new(decision),
                    high: *bytes,
                    checks_root: Id::new(p.transcript()),
                    z,
                    challenge,
                    ct,
                    ct0,
                }));
            }
        }
        Ok(None)
    })
}

/// The durable barrier must re-check current authorization and sync the
/// OpenWinner record after verifying the complete vote set.
pub fn release_winner<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    inv: Inventory,
    w: Winner,
    votes: &Votes,
    tr: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    barrier: impl FnOnce(Hash) -> Result<(), String>,
) -> Result<CombinedThresholdSignature, String> {
    guarded(p, |p| {
        w.check_context(tr, msg, ctx)?;
        if !inv.started
            || inv.session != p.session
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
    })
}

#[test]
fn accounting_covers_all_three_comparisons_and_rejected_candidates() {
    let base = ResourcePlan::for_batch(1, 0).unwrap();
    assert_eq!(base.input_masks, 1280);
    assert_eq!(base.dabits, 100096);
    assert_eq!(base.binary_triples, 4352 * 116 + 2816 + 3070 + 13);
    let full = ResourcePlan::for_batch(4, 15).unwrap();
    assert_eq!(full.binary_triples, base.binary_triples * 4 + 15 * 23);
    assert_eq!(full.dabits, base.dabits * 4 + 15 * 23);
    assert!(ResourcePlan::for_batch(1, usize::MAX).is_err());
    assert!(ResourcePlan::for_batch(17, 0).is_err());
}

/// End-to-end online circuit test. Fixed public preprocessing is a test vector
/// only. No protocol secrets, key material or pools from a live network.
#[test]
fn full_slot_over_nine_signed_links_checks_and_releases_one_winner() {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use qtn_core::{
        committee::ThresholdKeySlot,
        dkg::run_distributed_keygen,
        shamir::{lagrange_coefficients, share_poly_vec},
        threshold::{AttemptContext, BatchContext, OrderContext},
    };
    use std::sync::{mpsc::channel, Arc, Barrier};
    let mut rng = ChaCha20Rng::seed_from_u64(21);
    let (tr, replicas) = run_distributed_keygen("online-test", 9, 13, &mut rng);
    let msg = b"protocol 21 circuit vector";
    let ids: Vec<u32> = (1..=9).collect();
    let lambdas = lagrange_coefficients(&ids);
    // Zero nonce is used solely to obtain a deterministic accepting vector
    // with known high bits under a throwaway test key.
    let w1 = [0u8; W1_BYTES];
    let challenge = sample_in_ball(&compute_c_tilde(&compute_mu(&tr.tr, msg, b""), &w1));
    let z = Zeroizing::new(std::array::from_fn::<_, L, _>(|k| {
        ids.iter().fold(Poly::ZERO, |a, id| {
            a.add(&poly_mul(&challenge, &replicas[id].s1_share[k]).scale(lambdas[id]))
        })
    }));
    let inputs = share_poly_vec(&z, 5, 9, &mut rng);
    let tr = Arc::new(tr);
    let id = Id::new([7; 32]);
    let decision = SigningDecision {
        batch: BatchContext {
            attempt: AttemptContext {
                order: OrderContext {
                    version: 21,
                    chain_id: "online-test".into(),
                    key_slot: ThresholdKeySlot::Ica,
                    key_id: Id::new(
                        hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes)).unwrap(),
                    ),
                    call_id: 1,
                    enqueued_height: 1,
                    expires_at_height: 151,
                    request_digest: id,
                },
                exec_epoch: 1,
                roster_root: id,
                attempt: 0,
                authorization_id: id,
                policy_version: 21,
            },
            bundle_id: 1,
            manifest_root: id,
            batch_idx: 0,
            slot_indices: vec![0],
            mpc_material_root: id,
        },
        senders: ids.clone(),
        participants: ids.clone(),
        headers: BTreeMap::new(),
        ready_root: id,
        previous_result_digest: id,
    };
    validate_signing_input(&decision, &tr).unwrap();
    for slots in [vec![], vec![0, 0], vec![1, 0], vec![16], (0..5).collect()] {
        let mut corrupt = decision.clone();
        corrupt.batch.slot_indices = slots;
        assert!(validate_signing_input(&corrupt, &tr).is_err());
    }
    let mut bad_key = decision.clone();
    bad_key.batch.attempt.order.key_id = id;
    assert!(validate_signing_input(&bad_key, &tr).is_err());
    let mut inconsistent = (*tr).clone();
    inconsistent.tr[0] ^= 1;
    assert!(validate_signing_input(&decision, &inconsistent).is_err());
    let session = hash("SigningDecision", &decision).unwrap();
    let (channels, receivers): (Vec<_>, Vec<_>) = (0..9).map(|_| channel()).unzip();
    let barrier = Arc::new(Barrier::new(9));
    let mut pks = BTreeMap::new();
    let mut sks = Vec::new();
    for &i in &ids {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32]);
        pks.insert(i, pk.into_bytes());
        sks.push(Zeroizing::new(sk.into_bytes()));
    }
    let mut threads = Vec::new();
    for ((i, rx), sk) in ids.into_iter().zip(receivers).zip(sks) {
        let link = super::tests::Link {
            channels: channels.clone(),
            rx,
            barrier: barrier.clone(),
        };
        let mut p = LocalMpcParticipant::new(i, 4, session, pks.clone(), sk, link).unwrap();
        let input = Zeroizing::new(vec![inputs[&i]
            .iter()
            .flat_map(|x| x.0.map(|v| v as u64))
            .collect()]);
        let tr = Arc::clone(&tr);
        let decision = decision.clone();
        threads.push(std::thread::spawn(move || {
            let mut inv = Inventory::initialize(&mut p).unwrap();
            let plan = ResourcePlan::for_batch(1, 32).unwrap();
            let mut shared_rng = ChaCha20Rng::seed_from_u64(71);
            let alpha = *inv.alpha;
            let beta = *inv.beta;
            for _ in 0..plan.input_masks {
                inv.masks
                    .push_back(Auth::public(alpha, Fq6::sample(&mut shared_rng)));
            }
            let boundary = [
                0,
                1,
                GAMMA2 - 1,
                GAMMA2,
                GAMMA2 + 1,
                3 * GAMMA2,
                3 * GAMMA2 + 1,
                Q - 1 - GAMMA2,
                Q - GAMMA2,
                Q - 1,
            ];
            for _ in 0..plan.dabits + boundary.len() * 23 {
                let bit = u32::from(shared_rng.random::<bool>());
                inv.bits.push_back(DaBit {
                    arithmetic: Auth::public(alpha, Fq6::at(bit)),
                    binary: Auth::public(beta, Binary::at(bit)),
                });
            }
            for _ in 0..plan.binary_triples + boundary.len() * 129 {
                let a = Binary::sample(&mut shared_rng);
                let b = Binary::sample(&mut shared_rng);
                inv.triples.push_back(AuthenticatedTriple(
                    [a, b, a.mul(b)].map(|v| Auth::public(beta, v)),
                ));
            }
            let inputs = boundary.map(|x| Auth::public(alpha, Fq6::at(x as u32)));
            let observed = Circuit {
                p: &mut p,
                inv: &mut inv,
                pending: Zeroizing::new(Vec::new()),
            }
            .high_bits(&inputs)
            .unwrap();
            assert_eq!(observed, boundary.map(|x| decompose(x).0 as u8));
            let start = std::time::Instant::now();
            let before = p.round;
            let winner = check_batch(&mut p, &mut inv, &decision, &tr, msg, b"", &[w1], input)
                .unwrap()
                .expect("accepting test vector");
            assert_eq!(winner.slot, 0);
            assert!(winner.check_context(&tr, b"changed", b"").is_err());
            assert!(winner.check_context(&tr, msg, b"x").is_err());
            assert!(winner.check_context(&tr, msg, &[0; 256]).is_err());
            assert_eq!(inv.bits.len(), inv.triples.len());
            let vote =
                sign_threshold_vote(i, "OpenWinner", &winner.digest().unwrap(), &p.sk).unwrap();
            // Approval signatures are a separate exchange over the frozen root.
            let permits = p.all(Binary::DOMAIN, 7, &vote).unwrap();
            let votes = p
                .ids
                .iter()
                .copied()
                .zip(
                    permits
                        .iter()
                        .map(|v| serde_bytes::ByteBuf::from(v.to_vec())),
                )
                .collect();
            let out =
                release_winner(&mut p, inv, winner, &votes, &tr, msg, b"", |_| Ok(())).unwrap();
            assert!(p.failed);
            assert!(p.round - before < 2048);
            if i == 1 {
                eprintln!(
                    "nine-party online vector: {} exchanges, {:?}",
                    p.round - before,
                    start.elapsed()
                );
            }
            assert!(release_gate_accepts(&tr, msg, b"", &out.signature));
            out.signature
        }));
    }
    let signatures: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(signatures.windows(2).all(|p| p[0] == p[1]));
}

/// Open the four HighBits of each coefficient after authenticated A2B.
/// With D=2^19-512, u=x+GAMMA2-1 and h=u>>19, floor(u/D) is h
/// plus the carry from ((u>>9) mod 1024) + h + 1. Keep its low four
/// bits, including the FIPS wrap from 16 back to 0.
impl<T: MpcTransport> Circuit<'_, T> {
    fn high_bits(&mut self, words: &[Word]) -> Result<Vec<u8>, String> {
        if words.is_empty() || words.len() > K * 256 {
            return Err("invalid high-bit batch".into());
        }
        let bits = self.a2b(words)?;
        let u = self.plus(&bits, &vec![(GAMMA2 - 1) as u32; words.len()])?;
        let mut carry: Vec<_> = u.iter().map(|_| self.constant(true)).collect();
        for i in 0..10 {
            let mut left = Vec::new();
            let mut right = Vec::new();
            for (row, c) in u.iter().zip(&carry) {
                left.push(row[9 + i].add(c));
                right.push(if i < 5 {
                    row[19 + i].add(c)
                } else {
                    self.constant(false).add(c)
                });
            }
            let delta = self.and_layer(&left.iter().zip(&right).collect::<Vec<_>>())?;
            for (c, d) in carry.iter_mut().zip(delta) {
                *c = c.add(&d);
            }
        }
        let mut high = Vec::new();
        for i in 0..4 {
            high.extend(u.iter().zip(&carry).map(|(row, c)| row[19 + i].add(c)));
            if i < 3 {
                carry = self.and_layer(
                    &u.iter()
                        .map(|row| &row[19 + i])
                        .zip(&carry)
                        .collect::<Vec<_>>(),
                )?;
            }
        }
        self.flush()?;
        let opened = self.p.checked_open(*self.inv.beta, &high)?;
        let mut result = vec![0; words.len()];
        for (i, plane) in opened.chunks_exact(words.len()).enumerate() {
            for (dst, x) in result.iter_mut().zip(plane) {
                *dst |= u8::from(x.bit()?) << i;
            }
        }
        Ok(result)
    }
}

pub(super) fn offline_high_bits<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    tr: &PqKeyTranscript,
    nonce: &[Word],
    alpha: Fq6,
) -> Result<[u8; W1_BYTES], String> {
    guarded(p, |p| {
        if nonce.len() != L * 256 {
            return Err("wrong nonce width".into());
        }
        let y = apply_matrix(tr, nonce, alpha, &[Poly::ZERO; K]);
        let mut inv = Inventory::with_alpha(p, alpha)?;
        const EXTRA: usize = 32;
        inv.replenish(p, 129 * K * 256 + 23 * EXTRA, 23 * (K * 256 + EXTRA), 0)?;
        let mut c = Circuit {
            p,
            inv: &mut inv,
            pending: Zeroizing::new(Vec::new()),
        };
        let raw = c.high_bits(&y)?;
        let high =
            std::array::from_fn(|i| Poly(std::array::from_fn(|j| i32::from(raw[i * 256 + j]))));
        Ok(w1_encode(&high))
    })
}

#[test]
fn high_bits_correction_matches_every_fips_residue() {
    for x in 0..Q {
        let u = x + GAMMA2 - 1;
        let h = u >> 19;
        let carry = (((u >> 9) & 1023) + h + 1) >> 10;
        assert_eq!((h + carry) & 15, decompose(x).0);
    }
}

#[test]
fn extraction_clears_live_inventory_storage() {
    let mut a = Auth {
        x: Binary(12),
        mac: Binary(99),
    };
    let value = a.extract();
    assert!(value.x == Binary(12) && value.mac == Binary(99));
    assert!(a.x == Binary(0) && a.mac == Binary(0));
}

#[test]
fn release_mismatch_poisons_before_permit_or_io() {
    struct NoIo;
    impl MpcTransport for NoIo {
        fn exchange(&mut self, _: Vec<Packet>) -> Result<Vec<Packet>, String> {
            panic!("unexpected wire output")
        }
    }
    let mut rng = ChaCha20Rng::seed_from_u64(54);
    let (tr, _) = qtn_core::dkg::run_distributed_keygen("context-test", 9, 13, &mut rng);
    let session = [1; 32];
    let mut p = LocalMpcParticipant::new(
        1,
        4,
        session,
        (1..=9).map(|i| (i, [1; PK_BYTES])).collect(),
        Zeroizing::new([0; 4032]),
        NoIo,
    )
    .unwrap();
    let inventory = || Inventory {
        session,
        started: true,
        alpha: Zeroizing::new(Fq6::ZERO),
        beta: Zeroizing::new(Binary(0)),
        triples: VecDeque::new(),
        bits: VecDeque::new(),
        masks: VecDeque::new(),
    };
    let high = [0; W1_BYTES];
    let challenge = compute_c_tilde(&compute_mu(&tr.tr, b"authorized", b""), &high);
    let c = sample_in_ball(&challenge);
    let root = Id::new(p.transcript());
    let winner = || Winner {
        slot: 0,
        decision: Id::new(session),
        checks_root: root,
        high,
        z: Vec::new(),
        challenge,
        ct: std::array::from_fn(|i| poly_mul(&c, &tr.t_full[i])),
        ct0: std::array::from_fn(|i| poly_mul(&c, &tr.t0[i])),
    };
    let err = release_winner(
        &mut p,
        inventory(),
        winner(),
        &Votes::new(),
        &tr,
        b"changed",
        b"",
        |_| panic!("unexpected barrier"),
    )
    .err()
    .unwrap();
    assert!(err.contains("mismatch"));
    assert!(p.failed);
    assert_eq!(p.round, 0);
    let err = release_winner(
        &mut p,
        inventory(),
        winner(),
        &Votes::new(),
        &tr,
        b"authorized",
        b"",
        |_| panic!("unexpected barrier"),
    )
    .err()
    .unwrap();
    assert!(err.contains("aborted"));
}
