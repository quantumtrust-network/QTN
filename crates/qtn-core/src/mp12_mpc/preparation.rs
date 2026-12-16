//! Identity-independent preprocessing. A table is a Shamir sharing of a
//! one-hot vector, never an unmasked digit. Its only indices at runtime
//! are public digits of the masked openings.
use super::*;

pub(super) type Words = Zeroizing<Vec<u32>>;
pub(super) type Blind = (Words, Words, Words, Words);
pub(super) struct Masks {
    pub m_bits: Words,
    pub s_bits: Words,
    pub m_arith: Words,
    pub s_arith: Words,
    pub s_hi: Words,
    pub rg_q12_share: Words,
}

/// Single-use volatile material. The consumer moves the entire object into
/// one sampler. Dropping an interrupted operation wipes the unused entries.
pub struct PreparedSampleG {
    pub(super) epoch: u64,
    pub(super) node: NodeId,
    pub(super) roster: Vec<NodeId>,
    pub(super) masks: Masks,
    pub(super) tables: Words,
    pub(super) double: (Words, Words),
    pub(super) blind: Blind,
    pub(super) digest: [u8; 32],
}
impl PreparedSampleG {
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

const DIGITS: usize = 5 * NUM_W + 2 * NUM_Y;
const BLINDS: usize = (3 * FOLD_FAN_IN + 1) * MP12_ACTIVE_CHECK_LANES;
const ONLINE_GATES: usize = (12 + 6 + 1 + 5) * NUM_W + 3 * NUM_Y;

fn indicator(table: &[u32], row: usize, public: u32) -> (u32, u32) {
    let i = (public & 63) as usize;
    let values = &table[row * 64..(row + 1) * 64];
    (values[i], values[i + 1..].iter().copied().fold(0, add_mp12))
}

impl<F> Mp12ActiveMpcContext<F>
where
    F: FnMut(
        u16,
        Vec<u8>,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<(Vec<(NodeId, Vec<u8>)>, BTreeMap<NodeId, Vec<u8>>, [u8; 32]), String>,
{
    /// The caller supplies fresh, connection-specific pair seeds. Preparation
    /// never reads an epoch trapdoor, a perturbation slot or an identity.
    pub fn prepare_sample_g(mut self) -> Result<PreparedSampleG, String> {
        if self.session_id != 0
            || self.round != 0
            || self.signers.len() != self.basis_len
            || self.f == 0
        {
            return Err("invalid SampleG preparation context".into());
        }
        self.direct = true;
        self.scalar_limit = MAX_VETKD_MPC_PACKET_SCALARS;
        let masks = self.generate_masks(62 * DIGITS)?;
        // Starting with [1-b,b], split each prefix p into p-p*b and p*b.
        // All six-bit digits of all masks use the same five multiplication layers.
        let bit = |row: usize, k: usize| {
            if row < 5 * NUM_W {
                masks.m_bits[(row / NUM_W * 6 + k) * NUM_W + row % NUM_W]
            } else {
                let i = row - 5 * NUM_W;
                masks.s_bits[(i / NUM_Y * 6 + k) * NUM_Y + i % NUM_Y]
            }
        };
        let mut tables = Words::new(Vec::with_capacity(2 * DIGITS));
        for i in 0..DIGITS {
            let b = bit(i, 0);
            tables.extend([sub_mp12(1, b), b]);
        }
        for k in 1..6 {
            let width = 1 << k;
            let mut rhs = Words::new(Vec::with_capacity(tables.len()));
            for i in 0..DIGITS {
                rhs.extend(std::iter::repeat_n(bit(i, k), width));
            }
            let prod = self.mul_batch(&tables, &rhs, true)?;
            let mut next = Words::new(Vec::with_capacity(2 * tables.len()));
            for (row, ones) in tables.chunks_exact(width).zip(prod.chunks_exact(width)) {
                next.extend(row.iter().zip(ones).map(|(&a, &b)| sub_mp12(a, b)));
                next.extend_from_slice(ones);
            }
            tables = next;
        }
        self.verify_mul_tape_active()?;
        self.preallocated_double_random = self.gen_double_random(ONLINE_GATES + BLINDS)?;
        let blind = self.blinding_triples()?;
        Ok(PreparedSampleG {
            epoch: self.epoch,
            node: self.my_id,
            roster: self.signers.clone(),
            masks,
            tables,
            double: std::mem::take(&mut self.preallocated_double_random),
            blind,
            digest: self.last_transcript,
        })
    }

    pub(super) fn blinding_triples(&mut self) -> Result<Blind, String> {
        let n = MP12_ACTIVE_CHECK_LANES * FOLD_FAN_IN;
        let x = self.gen_random_f(n)?;
        let y = self.gen_random_f(n)?;
        let z = self.mul_batch(&x, &y, false)?;
        let degrees = self.gen_random_f(MP12_ACTIVE_CHECK_LANES)?;
        Ok((x, y, z, degrees))
    }

    /// Parallel prefix comparison of c with m and of c+Q with m. Each
    /// six-bit leaf is linear in precomputed secret indicators.
    pub(super) fn digit_borrows(
        &mut self,
        c: &[u32],
        tables: &[u32],
    ) -> Result<Vec<Words>, String> {
        let n = c.len();
        let mut lt = Vec::new();
        let mut eq = Vec::new();
        for (offset, len) in [(0, 5), (Q_MP12, 4)] {
            for j in 0..len {
                let mut e = Words::new(Vec::with_capacity(n));
                let mut l = Words::new(Vec::with_capacity(n));
                for (i, &a) in c.iter().enumerate() {
                    let (flag, greater) = indicator(tables, j * n + i, (a + offset) >> (6 * j));
                    e.push(flag);
                    l.push(greater);
                }
                eq.push(e);
                lt.push(l);
            }
        }
        for stride in [1, 2, 4] {
            let mut ops = vec![];
            for (base, len) in [(0, 5), (5, 4)] {
                for j in stride..len {
                    ops.push((base + j, false));
                    if j >= 2 * stride {
                        ops.push((base + j, true));
                    }
                }
            }
            let mut x = Words::new(Vec::with_capacity(n * ops.len()));
            let mut y = Words::new(Vec::with_capacity(n * ops.len()));
            for &(j, propagate) in &ops {
                x.extend_from_slice(&eq[j]);
                y.extend_from_slice(if propagate {
                    &eq[j - stride]
                } else {
                    &lt[j - stride]
                });
            }
            let prod = self.mul_batch(&x, &y, true)?;
            for ((j, propagate), row) in ops.into_iter().zip(prod.chunks_exact(n)) {
                if propagate {
                    eq[j].copy_from_slice(row);
                } else {
                    for (dst, &v) in lt[j].iter_mut().zip(row) {
                        *dst = add_mp12(*dst, v);
                    }
                }
            }
        }
        let wrap = lt.remove(4);
        lt.push(wrap);
        Ok(lt)
    }

    pub(super) fn rounding_flags(
        &mut self,
        d: &[u32],
        tables: &[u32],
    ) -> Result<Vec<Words>, String> {
        let n = d.len();
        let mut x = Words::new(vec![0; 2 * n]);
        let mut y = Words::new(vec![0; 2 * n]);
        let mut hi = Words::new(vec![0; n]);
        let table = &tables[5 * NUM_W * 64..];
        for (i, &v) in d.iter().enumerate() {
            (x[i], hi[i]) = indicator(table, n + i, v >> 6);
            y[i] = indicator(table, i, v).1;
            x[n + i] = indicator(table, n + i, (v + 1) >> 6).0;
            y[n + i] = indicator(table, i, v + 1).0;
        }
        let mut prod = self.mul_batch(&x, &y, true)?;
        let equal = Words::new(prod.split_off(n));
        for i in 0..n {
            prod[i] = add_mp12(prod[i], hi[i]);
        }
        Ok(vec![prod, equal])
    }
}

/// Prepare one volatile set over authenticated, confidential ordered links.
/// The exchange binds the round number and prior broadcast transcript as AAD.
/// Pair seeds must be fresh for every setup, including after a failed setup.
pub fn prepare_on_links(
    node: NodeId,
    epoch: u64,
    ids: &[NodeId],
    pair_seeds: BTreeMap<NodeId, [u8; 32]>,
    mut previous: [u8; 32],
    mut exchange: impl FnMut(
        u16,
        [u8; 32],
        Vec<(NodeId, Zeroizing<Vec<u8>>)>,
    ) -> Result<Vec<(NodeId, Zeroizing<Vec<u8>>)>, String>,
) -> Result<PreparedSampleG, String> {
    if canonicalize_sample_g_signers(ids)? != ids || ids.len() % 2 != 1 {
        return Err("invalid preparation roster".into());
    }
    let initial = previous;
    let mut ctx = Mp12ActiveMpcContext::new(
        node,
        epoch,
        0,
        0,
        ids.to_vec(),
        ids.len() / 2,
        pair_seeds,
        os_seeded_rng(),
        |round, public, mut private| {
            let mut packets = Vec::with_capacity(ids.len());
            for &id in ids {
                let mut part = Zeroizing::new(private.remove(&id).unwrap_or_default());
                let mut body = Zeroizing::new(Vec::with_capacity(4 + public.len() + part.len()));
                body.extend_from_slice(&(public.len() as u32).to_be_bytes());
                body.extend_from_slice(&public);
                body.extend_from_slice(&part);
                part.zeroize();
                packets.push((id, body));
            }
            let replies = exchange(round, previous, packets)?;
            if !replies.iter().map(|r| r.0).eq(ids.iter().copied()) {
                return Err("wrong SampleG preparation participants".into());
            }
            let mut h = Sha3_256::new();
            h.update(b"QTN-MP12-PREPARE-BROADCAST|");
            h.update(previous);
            h.update(round.to_be_bytes());
            let mut rows = Vec::with_capacity(ids.len());
            let mut sealed = BTreeMap::new();
            for (sender, body) in replies {
                let len = u32::from_be_bytes(
                    body.get(..4)
                        .ok_or("short preprocessing frame")?
                        .try_into()
                        .unwrap(),
                ) as usize;
                let row = body
                    .get(4..)
                    .and_then(|b| b.get(..len))
                    .ok_or("invalid preprocessing length")?;
                h.update(sender.to_be_bytes());
                h.update((len as u32).to_be_bytes());
                h.update(row);
                rows.push((sender, row.to_vec()));
                if body.len() > len + 4 {
                    sealed.insert(sender, body[4 + len..].to_vec());
                }
            }
            previous = h.finalize().into();
            Ok((rows, sealed, previous))
        },
    )?;
    // The first broadcast chained by the closure seeds the subsequent coins.
    ctx.last_transcript = initial;
    ctx.prepare_sample_g()
}
