//! Fixed-shape private comparisons for the signing circuit.
//! Canonical residues in `[0, Q)` and public interval endpoints in `[0, Q]`
//! strictly satisfy `< 2^23` (`Q = 8,380,417 < 8,388,608`), so bit 23 is zero.
//! All 23 bits stay secret and are compared in full without assuming response size.
use super::*;

struct Segment {
    less: PackedShareBits,
    equal: PackedShareBits,
}

// 23-bit decomposition for single-interval (`z`, 2 endpoints):
// 11 pairs + bit 8 = 12 digits (low 5 digits = bits 0..9, high 7 digits = bits 9..23).
// 1 product round + 4 merge rounds = 5 rounds, 47 AND gates per element.
const Z_PAIRS: [usize; 11] = [0, 2, 4, 6, 9, 11, 13, 15, 17, 19, 21];

// 23-bit decomposition for multi-interval (`v`, 6 public endpoints across env/r0/hint):
// 7 triples (bits 0..21) + 1 pair (bits 21..23) = 8 digits.
// 2 shared monomial rounds (29 gates) + 3 merge rounds (66 gates across 6 endpoints) = 5 rounds,
// 95 AND gates per `v` element instead of 3 * 51 = 153.
const V_TRIPLES: [usize; 7] = [0, 3, 6, 9, 12, 15, 18];
const V_LAST_PAIR: usize = 21;

fn public_bits(bounds: &[u32], bit: usize) -> Vec<u128> {
    let mut words = vec![0; bounds.len().div_ceil(128)];
    for (i, b) in bounds.iter().enumerate() {
        words[i / 128] |= u128::from((b >> bit) & 1) << (i % 128);
    }
    words
}

fn fill_endpoints(
    deltas: &[u32],
    bounds: &[u32],
    endpoints: &mut [u32],
    start_offset: usize,
) -> Result<Vec<u128>, String> {
    let n = deltas.len();
    if n == 0 || n != bounds.len() {
        return Err("invalid signing interval shape".into());
    }
    let q = Q as u32;
    let mut wraps = vec![0u128; n.div_ceil(128)];
    for (i, (&d, &b)) in deltas.iter().zip(bounds).enumerate() {
        if d >= q || b > q {
            return Err("invalid signing interval".into());
        }
        let start = if d == 0 { 0 } else { q - d };
        let end = start + b;
        endpoints[start_offset + i] = start;
        endpoints[start_offset + n + i] = if end > q {
            wraps[i / 128] |= 1u128 << (i % 128);
            end - q
        } else {
            end
        };
    }
    Ok(wraps)
}

fn repeat_packed(wire: &PackedShareBits, copies: usize, core: bool) -> PackedShareBits {
    let refs = vec![wire; copies];
    PackedShareBits::concat(&refs, core)
}

fn collect_merge_pairs(digits_len: usize, low_len: Option<usize>) -> Vec<(usize, Option<usize>)> {
    let mut pairs = Vec::new();
    // Merge the low and high digit runs separately. Without a split, the high run is empty.
    let split = match low_len {
        Some(low) if digits_len > 2 => low,
        _ => digits_len,
    };
    for range in [0..split, split..digits_len] {
        for lo in range.clone().step_by(2) {
            pairs.push((lo, (lo + 1 < range.end).then_some(lo + 1)));
        }
    }
    pairs
}

fn append_merge_inputs<'b>(
    digits: &'b [Segment],
    pairs: &[(usize, Option<usize>)],
    left: &mut Vec<&'b PackedShareBits>,
    right: &mut Vec<&'b PackedShareBits>,
) {
    for &(lo, hi) in pairs {
        if let Some(hi) = hi {
            left.push(&digits[hi].equal);
            right.push(&digits[lo].less);
            if lo != 0 {
                left.push(&digits[hi].equal);
                right.push(&digits[lo].equal);
            }
        }
    }
}

fn apply_merge_outputs(
    digits: &mut Vec<Segment>,
    pairs: &[(usize, Option<usize>)],
    gates: &PackedShareBits,
    offset: &mut usize,
    width: usize,
) {
    let mut next = Vec::with_capacity(pairs.len());
    for &(lo, hi) in pairs {
        if let Some(hi) = hi {
            let hi_eq_lo_lt = gates.slice(*offset, width);
            *offset += width;
            let equal = if lo == 0 {
                PackedShareBits::default()
            } else {
                let eq = gates.slice(*offset, width);
                *offset += width;
                eq
            };
            next.push(Segment {
                less: MaliciousBitslicedMpcEngine::<
                    fn(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
                >::xor_packed(&digits[hi].less, &hi_eq_lo_lt),
                equal,
            });
        } else {
            next.push(Segment {
                less: std::mem::take(&mut digits[lo].less),
                equal: std::mem::take(&mut digits[lo].equal),
            });
        }
    }
    *digits = next;
}

impl<'a, E> MaliciousBitslicedMpcEngine<'a, E>
where
    E: FnMut(u8, BTreeMap<NodeId, Vec<u8>>) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    fn build_2bit_segment(
        &self,
        a: &PackedShareBits,
        b: &PackedShareBits,
        ab: &PackedShareBits,
        endpoints: &[u32],
        bit_idx: usize,
    ) -> Segment {
        let u = public_bits(endpoints, bit_idx);
        let v = public_bits(endpoints, bit_idx + 1);
        let not_u: Vec<_> = u.iter().map(|w| !w).collect();
        let not_v: Vec<_> = v.iter().map(|w| !w).collect();
        let zero: Vec<_> = not_u.iter().zip(&not_v).map(|(l, r)| l & r).collect();
        // eq = (a XOR !u) * (b XOR !v)
        let equal = self.xor_public_packed(
            &Self::xor_packed(
                &Self::xor_packed(ab, &self.and_public_packed(a, &not_v)),
                &self.and_public_packed(b, &not_u),
            ),
            &zero,
        );
        // lt = (!b AND v) XOR (u AND high_equal AND !a).
        // When u=1 the last two factors equal high_equal XOR eq.
        let high_equal = self.xor_public_packed(b, &not_v);
        let less = Self::xor_packed(
            &self.and_public_packed(&self.not_packed(b), &v),
            &self.and_public_packed(&Self::xor_packed(&high_equal, &equal), &u),
        );
        Segment { less, equal }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_3bit_segment(
        &self,
        a: &PackedShareBits,
        b: &PackedShareBits,
        c: &PackedShareBits,
        ab: &PackedShareBits,
        ac: &PackedShareBits,
        bc: &PackedShareBits,
        abc: &PackedShareBits,
        endpoints: &[u32],
        bit_idx: usize,
    ) -> Segment {
        let u = public_bits(endpoints, bit_idx);
        let v = public_bits(endpoints, bit_idx + 1);
        let w = public_bits(endpoints, bit_idx + 2);
        let u0: Vec<_> = u.iter().map(|x| !x).collect();
        let v0: Vec<_> = v.iter().map(|x| !x).collect();
        let w0: Vec<_> = w.iter().map(|x| !x).collect();
        let u0_v0: Vec<_> = u0.iter().zip(&v0).map(|(x, y)| x & y).collect();
        let u0_w0: Vec<_> = u0.iter().zip(&w0).map(|(x, y)| x & y).collect();
        let v0_w0: Vec<_> = v0.iter().zip(&w0).map(|(x, y)| x & y).collect();
        let u0_v0_w0: Vec<_> = u0_v0.iter().zip(&w0).map(|(x, y)| x & y).collect();
        let v_w0: Vec<_> = v.iter().zip(&w0).map(|(x, y)| x & y).collect();

        // eq = (a ^ u0)(b ^ v0)(c ^ w0)
        //    = abc ^ (ab & w0) ^ (ac & v0) ^ (bc & u0)
        //      ^ (a & v0_w0) ^ (b & u0_w0) ^ (c & u0_v0) ^ u0_v0_w0
        let eq_hi = Self::xor_packed(
            &Self::xor_packed(abc, &self.and_public_packed(ab, &w0)),
            &Self::xor_packed(
                &self.and_public_packed(ac, &v0),
                &self.and_public_packed(bc, &u0),
            ),
        );
        let eq_lo = Self::xor_packed(
            &Self::xor_packed(
                &self.and_public_packed(a, &v0_w0),
                &self.and_public_packed(b, &u0_w0),
            ),
            &self.xor_public_packed(&self.and_public_packed(c, &u0_v0), &u0_v0_w0),
        );
        let equal = Self::xor_packed(&eq_hi, &eq_lo);

        // top2_eq = (b ^ v0)(c ^ w0) = bc ^ (b & w0) ^ (c & v0) ^ v0_w0
        let top2_eq = Self::xor_packed(
            &Self::xor_packed(bc, &self.and_public_packed(b, &w0)),
            &self.xor_public_packed(&self.and_public_packed(c, &v0), &v0_w0),
        );
        // Term 1: (c < w) = (!c) & w
        let term1 = self.and_public_packed(&self.not_packed(c), &w);
        // Term 2: (c == w) & (!b) & v = (c & v) ^ (bc & v) ^ (b & v_w0) ^ v_w0
        let term2 = Self::xor_packed(
            &Self::xor_packed(
                &self.and_public_packed(c, &v),
                &self.and_public_packed(bc, &v),
            ),
            &self.xor_public_packed(&self.and_public_packed(b, &v_w0), &v_w0),
        );
        // Term 3: (c == w) & (b == v) & (!a) & u = (top2_eq ^ equal) & u
        let term3 = self.and_public_packed(&Self::xor_packed(&top2_eq, &equal), &u);
        let less = Self::xor_packed(&Self::xor_packed(&term1, &term2), &term3);
        Segment { less, equal }
    }

    /// Test `(x + delta) mod q < bound` on canonical residues `< q < 2^23`.
    /// For an interval `[s, e)`, membership is `(x < s) XOR (x < e) XOR wrap`.
    pub fn signing_interval_lt(
        &mut self,
        x: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let n = deltas.len();
        if n == 0 || n != bounds.len() || x.len() < 23 || x.iter().any(|p| p.bit_len != n) {
            return Err("invalid signing interval shape".into());
        }
        let mut endpoints = vec![0u32; 2 * n];
        let wraps = fill_endpoints(deltas, bounds, &mut endpoints, 0)?;
        let core = self.is_core();
        let pack = |parts: &[&PackedShareBits]| PackedShareBits::concat(parts, core);

        let products = self.and_batch_packed(
            &pack(&Z_PAIRS.map(|i| &x[i])),
            &pack(&Z_PAIRS.map(|i| &x[i + 1])),
        )?;
        let mut digits = Vec::with_capacity(12);
        for (j, i) in Z_PAIRS.into_iter().enumerate() {
            let a = repeat_packed(&x[i], 2, core);
            let b = repeat_packed(&x[i + 1], 2, core);
            let ab = repeat_packed(&products.slice(j * n, n), 2, core);
            digits.push(self.build_2bit_segment(&a, &b, &ab, &endpoints, i));
            if i == 6 {
                let last = repeat_packed(&x[8], 2, core);
                let bit = public_bits(&endpoints, 8);
                digits.push(Segment {
                    less: self.and_public_packed(&self.not_packed(&last), &bit),
                    equal: self.not_packed(&self.xor_public_packed(&last, &bit)),
                });
            }
        }
        let mut low_len: usize = 5;
        while digits.len() > 1 {
            let pairs = collect_merge_pairs(digits.len(), Some(low_len));
            let mut left = Vec::new();
            let mut right = Vec::new();
            append_merge_inputs(&digits, &pairs, &mut left, &mut right);
            let gates = self.and_batch_packed(&pack(&left), &pack(&right))?;
            let mut offset = 0;
            apply_merge_outputs(&mut digits, &pairs, &gates, &mut offset, 2 * n);
            debug_assert_eq!(offset, gates.bit_len);
            low_len = low_len.div_ceil(2);
        }
        let less = &digits[0].less;
        Ok(self.xor_public_packed(
            &Self::xor_packed(&less.slice(0, n), &less.slice(n, n)),
            &wraps,
        ))
    }

    /// Joint 5-round private interval evaluation for threshold ML-DSA-65 signing:
    /// - `z` (`n_z` words): 1 interval (2 public endpoints), 2-bit shared products (47 ANDs/word).
    /// - `v` (`n_v` words): 3 intervals (envelope, `r0`, hint -> 6 public endpoints), 3-bit shared
    ///   monomials across all 6 endpoints (95 ANDs/word instead of `3 * 51 = 153`).
    #[allow(clippy::too_many_arguments)]
    pub fn signing_intervals_for_batch(
        &mut self,
        z_bits: &[PackedShareBits],
        z_deltas: &[u32],
        z_bounds: &[u32],
        v_bits: &[PackedShareBits],
        env_deltas: &[u32],
        env_bounds: &[u32],
        r0_deltas: &[u32],
        r0_bounds: &[u32],
        hint_deltas: &[u32],
        hint_bounds: &[u32],
    ) -> Result<
        (
            PackedShareBits,
            PackedShareBits,
            PackedShareBits,
            PackedShareBits,
        ),
        String,
    > {
        let n_z = z_deltas.len();
        let n_v = env_deltas.len();
        if n_z == 0
            || n_v == 0
            || z_bits.len() < 23
            || v_bits.len() < 23
            || z_bits.iter().any(|p| p.bit_len != n_z)
            || v_bits.iter().any(|p| p.bit_len != n_v)
            || z_bounds.len() != n_z
            || env_bounds.len() != n_v
            || r0_deltas.len() != n_v
            || r0_bounds.len() != n_v
            || hint_deltas.len() != n_v
            || hint_bounds.len() != n_v
        {
            return Err("invalid signing batch interval shape".into());
        }
        let mut z_endpoints = vec![0u32; 2 * n_z];
        let wraps_z = fill_endpoints(z_deltas, z_bounds, &mut z_endpoints, 0)?;

        let mut v_endpoints = vec![0u32; 6 * n_v];
        let wraps_env = fill_endpoints(env_deltas, env_bounds, &mut v_endpoints, 0)?;
        let wraps_r0 = fill_endpoints(r0_deltas, r0_bounds, &mut v_endpoints, 2 * n_v)?;
        let wraps_hint = fill_endpoints(hint_deltas, hint_bounds, &mut v_endpoints, 4 * n_v)?;

        let core = self.is_core();
        let pack = |parts: &[&PackedShareBits]| PackedShareBits::concat(parts, core);

        // Round 1: `z` 11 pairs + `v` 7*(ab, ac, bc) + `v` last pair (21, 22).
        let mut r1_lhs = Vec::with_capacity(Z_PAIRS.len() + 3 * V_TRIPLES.len() + 1);
        let mut r1_rhs = Vec::with_capacity(Z_PAIRS.len() + 3 * V_TRIPLES.len() + 1);
        for i in Z_PAIRS {
            r1_lhs.push(&z_bits[i]);
            r1_rhs.push(&z_bits[i + 1]);
        }
        for i in V_TRIPLES {
            r1_lhs.push(&v_bits[i]);
            r1_rhs.push(&v_bits[i + 1]);
            r1_lhs.push(&v_bits[i]);
            r1_rhs.push(&v_bits[i + 2]);
            r1_lhs.push(&v_bits[i + 1]);
            r1_rhs.push(&v_bits[i + 2]);
        }
        r1_lhs.push(&v_bits[V_LAST_PAIR]);
        r1_rhs.push(&v_bits[V_LAST_PAIR + 1]);
        let r1 = self.and_batch_packed(&pack(&r1_lhs), &pack(&r1_rhs))?;

        // Build `z` initial 12 digits locally.
        let mut z_digits = Vec::with_capacity(12);
        for (j, i) in Z_PAIRS.into_iter().enumerate() {
            let a = repeat_packed(&z_bits[i], 2, core);
            let b = repeat_packed(&z_bits[i + 1], 2, core);
            let ab = repeat_packed(&r1.slice(j * n_z, n_z), 2, core);
            z_digits.push(self.build_2bit_segment(&a, &b, &ab, &z_endpoints, i));
            if i == 6 {
                let last = repeat_packed(&z_bits[8], 2, core);
                let bit = public_bits(&z_endpoints, 8);
                z_digits.push(Segment {
                    less: self.and_public_packed(&self.not_packed(&last), &bit),
                    equal: self.not_packed(&self.xor_public_packed(&last, &bit)),
                });
            }
        }
        let v_r1_base = Z_PAIRS.len() * n_z;
        let mut v_ab = Vec::with_capacity(V_TRIPLES.len());
        let mut v_ac = Vec::with_capacity(V_TRIPLES.len());
        let mut v_bc = Vec::with_capacity(V_TRIPLES.len());
        for j in 0..V_TRIPLES.len() {
            let off = v_r1_base + (3 * j) * n_v;
            v_ab.push(r1.slice(off, n_v));
            v_ac.push(r1.slice(off + n_v, n_v));
            v_bc.push(r1.slice(off + 2 * n_v, n_v));
        }
        let v_last_ab = r1.slice(v_r1_base + 3 * V_TRIPLES.len() * n_v, n_v);
        drop(r1);

        // Round 2: `z` merge layer 1 (12 -> 7) + `v` cubic monomials `abc = ab * c` (7 triples).
        let mut z_low_len: usize = 5;
        let z_pairs_2 = collect_merge_pairs(z_digits.len(), Some(z_low_len));
        let mut r2_lhs = Vec::new();
        let mut r2_rhs = Vec::new();
        append_merge_inputs(&z_digits, &z_pairs_2, &mut r2_lhs, &mut r2_rhs);
        for (j, &i) in V_TRIPLES.iter().enumerate() {
            r2_lhs.push(&v_ab[j]);
            r2_rhs.push(&v_bits[i + 2]);
        }
        let r2 = self.and_batch_packed(&pack(&r2_lhs), &pack(&r2_rhs))?;
        let mut r2_off = 0usize;
        apply_merge_outputs(&mut z_digits, &z_pairs_2, &r2, &mut r2_off, 2 * n_z);
        z_low_len = z_low_len.div_ceil(2);

        // Build `v` initial 8 digits locally (width `6 * n_v` each).
        let mut v_digits = Vec::with_capacity(8);
        for (j, &i) in V_TRIPLES.iter().enumerate() {
            let abc = r2.slice(r2_off + j * n_v, n_v);
            let a = repeat_packed(&v_bits[i], 6, core);
            let b = repeat_packed(&v_bits[i + 1], 6, core);
            let c = repeat_packed(&v_bits[i + 2], 6, core);
            let ab = repeat_packed(&v_ab[j], 6, core);
            let ac = repeat_packed(&v_ac[j], 6, core);
            let bc = repeat_packed(&v_bc[j], 6, core);
            let abc6 = repeat_packed(&abc, 6, core);
            v_digits.push(self.build_3bit_segment(
                &a,
                &b,
                &c,
                &ab,
                &ac,
                &bc,
                &abc6,
                &v_endpoints,
                i,
            ));
        }
        debug_assert_eq!(r2_off + V_TRIPLES.len() * n_v, r2.bit_len);
        drop(r2);
        drop(v_ab);
        drop(v_ac);
        drop(v_bc);
        {
            let a = repeat_packed(&v_bits[V_LAST_PAIR], 6, core);
            let b = repeat_packed(&v_bits[V_LAST_PAIR + 1], 6, core);
            let ab = repeat_packed(&v_last_ab, 6, core);
            v_digits.push(self.build_2bit_segment(&a, &b, &ab, &v_endpoints, V_LAST_PAIR));
        }

        // Rounds 3, 4, 5: lock-step merge of `z` (7 -> 4 -> 2 -> 1) and `v` (8 -> 4 -> 2 -> 1).
        while z_digits.len() > 1 || v_digits.len() > 1 {
            let z_pairs = collect_merge_pairs(z_digits.len(), Some(z_low_len));
            let v_pairs = collect_merge_pairs(v_digits.len(), None);
            let mut lhs = Vec::new();
            let mut rhs = Vec::new();
            if z_digits.len() > 1 {
                append_merge_inputs(&z_digits, &z_pairs, &mut lhs, &mut rhs);
            }
            if v_digits.len() > 1 {
                append_merge_inputs(&v_digits, &v_pairs, &mut lhs, &mut rhs);
            }
            let gates = self.and_batch_packed(&pack(&lhs), &pack(&rhs))?;
            let mut off = 0usize;
            if z_digits.len() > 1 {
                apply_merge_outputs(&mut z_digits, &z_pairs, &gates, &mut off, 2 * n_z);
                z_low_len = z_low_len.div_ceil(2);
            }
            if v_digits.len() > 1 {
                apply_merge_outputs(&mut v_digits, &v_pairs, &gates, &mut off, 6 * n_v);
            }
            debug_assert_eq!(off, gates.bit_len);
        }

        let z_less = &z_digits[0].less;
        let z_lt = self.xor_public_packed(
            &Self::xor_packed(&z_less.slice(0, n_z), &z_less.slice(n_z, n_z)),
            &wraps_z,
        );
        let v_less = &v_digits[0].less;
        let env_lt = self.xor_public_packed(
            &Self::xor_packed(&v_less.slice(0, n_v), &v_less.slice(n_v, n_v)),
            &wraps_env,
        );
        let r0_lt = self.xor_public_packed(
            &Self::xor_packed(&v_less.slice(2 * n_v, n_v), &v_less.slice(3 * n_v, n_v)),
            &wraps_r0,
        );
        let hint_lt = self.xor_public_packed(
            &Self::xor_packed(&v_less.slice(4 * n_v, n_v), &v_less.slice(5 * n_v, n_v)),
            &wraps_hint,
        );
        Ok((z_lt, env_lt, r0_lt, hint_lt))
    }
}
