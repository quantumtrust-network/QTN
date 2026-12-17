//! Fixed-shape private comparisons for the signing circuit. The low nine
//! bits cover 2*BETA+1. Keep the other fifteen bits secret and compare them
//! too: this path makes no assumption about the size of a supplied response.
use super::*;

struct Segment {
    less: PackedShareBits,
    equal: PackedShareBits,
}

// Least significant digit first. Two independent reductions (9 and 15
// bits) each take three merge layers. The last layer joins both results.
const PAIRS: [usize; 11] = [0, 2, 4, 6, 9, 11, 13, 15, 17, 19, 21];

fn public_bits(bounds: &[u32], bit: usize) -> Vec<u128> {
    let mut words = vec![0; bounds.len().div_ceil(128)];
    for (i, b) in bounds.iter().enumerate() {
        words[i / 128] |= u128::from((b >> bit) & 1) << (i % 128);
    }
    words
}

impl<'a, E> MaliciousBitslicedMpcEngine<'a, E>
where
    E: FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    /// Test (x + delta) mod q < bound on canonical residues. For an interval
    /// [s,e), membership is (x<s) XOR (x<e) XOR wrap. Endpoint order is
    /// public. This removes the final secret AND of the generic circuit.
    pub fn signing_interval_lt(
        &mut self,
        x: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let n = deltas.len();
        if n == 0 || n != bounds.len() || x.len() != 24 || x.iter().any(|p| p.bit_len != n) {
            return Err("invalid signing interval shape".into());
        }
        let q = Q as u32;
        let mut endpoints = vec![0; 2 * n];
        let mut wraps = vec![0; n.div_ceil(128)];
        for (i, (&d, &b)) in deltas.iter().zip(bounds).enumerate() {
            if d >= q || b > q {
                return Err("invalid signing interval".into());
            }
            let start = if d == 0 { 0 } else { q - d };
            let end = start + b;
            endpoints[i] = start;
            endpoints[n + i] = if end > q {
                wraps[i / 128] |= 1 << (i % 128);
                end - q
            } else {
                end
            };
        }
        let core = self.is_core();
        let pack = |parts: &[&PackedShareBits]| PackedShareBits::concat(parts, core);
        // A single product a*b determines all four indicators of a two-bit
        // digit (b,a). Reuse that very same wire for both public endpoints.
        let products = self.and_batch_packed(
            &pack(&PAIRS.map(|i| &x[i])),
            &pack(&PAIRS.map(|i| &x[i + 1])),
        )?;
        let mut digits = Vec::with_capacity(13);
        for (j, i) in PAIRS.into_iter().enumerate() {
            let a = pack(&[&x[i], &x[i]]);
            let b = pack(&[&x[i + 1], &x[i + 1]]);
            let product = products.slice(j * n, n);
            let ab = pack(&[&product, &product]);
            let u = public_bits(&endpoints, i);
            let v = public_bits(&endpoints, i + 1);
            let not_u: Vec<_> = u.iter().map(|w| !w).collect();
            let not_v: Vec<_> = v.iter().map(|w| !w).collect();
            let zero: Vec<_> = not_u.iter().zip(&not_v).map(|(l, r)| l & r).collect();
            // eq = (a XOR !u) * (b XOR !v)
            let equal = self.xor_public_packed(
                &Self::xor_packed(
                    &Self::xor_packed(&ab, &self.and_public_packed(&a, &not_v)),
                    &self.and_public_packed(&b, &not_u),
                ),
                &zero,
            );
            // lt = (!b AND v) XOR (u AND high_equal AND !a).
            // When u=1 the last two factors equal high_equal XOR eq.
            let high_equal = self.xor_public_packed(&b, &not_v);
            let less = Self::xor_packed(
                &self.and_public_packed(&self.not_packed(&b), &v),
                &self.and_public_packed(&Self::xor_packed(&high_equal, &equal), &u),
            );
            digits.push(Segment { less, equal });
            if i == 6 || i == 21 {
                let last = pack(&[&x[i + 2], &x[i + 2]]);
                let bit = public_bits(&endpoints, i + 2);
                digits.push(Segment {
                    less: self.and_public_packed(&self.not_packed(&last), &bit),
                    equal: self.not_packed(&self.xor_public_packed(&last, &bit)),
                });
            }
        }
        // Do not combine bit 8 with bit 9 until the low and high
        // comparisons are complete. No intermediate bit leaves the MPC.
        let mut low_len: usize = 5;
        while digits.len() > 1 {
            let mut pairs = Vec::new();
            let split = if digits.len() == 2 { 2 } else { low_len };
            for range in [0..split, split..digits.len()] {
                for lo in range.clone().step_by(2) {
                    pairs.push((lo, (lo + 1 < range.end).then_some(lo + 1)));
                }
            }
            let mut left = Vec::new();
            let mut right = Vec::new();
            for &(lo, hi) in &pairs {
                if let Some(hi) = hi {
                    left.push(&digits[hi].equal);
                    right.push(&digits[lo].less);
                    if lo != 0 {
                        left.push(&digits[hi].equal);
                        right.push(&digits[lo].equal);
                    }
                }
            }
            let gates = self.and_batch_packed(&pack(&left), &pack(&right))?;
            let mut offset = 0;
            let mut take = || {
                let wire = gates.slice(offset, 2 * n);
                offset += 2 * n;
                wire
            };
            let mut next = Vec::with_capacity(pairs.len());
            for (lo, hi) in pairs {
                if let Some(hi) = hi {
                    next.push(Segment {
                        less: Self::xor_packed(&digits[hi].less, &take()),
                        // Equality of the least significant prefix is never consumed.
                        equal: if lo == 0 {
                            PackedShareBits::default()
                        } else {
                            take()
                        },
                    });
                } else {
                    next.push(Segment {
                        less: std::mem::take(&mut digits[lo].less),
                        equal: std::mem::take(&mut digits[lo].equal),
                    });
                }
            }
            debug_assert_eq!(offset, gates.bit_len);
            digits = next;
            low_len = low_len.div_ceil(2);
        }
        let less = &digits[0].less;
        Ok(self.xor_public_packed(
            &Self::xor_packed(&less.slice(0, n), &less.slice(n, n)),
            &wraps,
        ))
    }
}
