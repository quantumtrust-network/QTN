//! Distributed Per-Actor 128-Way Bit-Sliced Replicated-PRSS Boolean MPC & Cross-Party `GF(2^128)`
//! Hardware SPDZ MAC Sacrifice Engine over Mutually Authenticated `MpcAeadLink` Streams
//! (`QTN-REFACTOR-TSS-V3`, `T04`, `T05`, `T06`).
//!
//! Every actor runs inside its own isolated execution context with:
//! - Its own OS-CSPRNG (`os_seeded_rng()`) — **zero shared RNG streams across actors** (`T04`, `T05`).
//! - Cramer-Damgård-Ishai (TCC 2005) Replicated-PRSS 128-way bit-sliced `u128` Boolean Beaver
//!   triples across the `2f + 1` honest-majority core (`0.0` bits leaked to any coalition of `<= f`
//!   actors, `< 10 KiB` seed setup, `128` parallel gates per `u128` register op).
//! - Multi-dealer (`k = f + 1` contributors) integer masking $R = \sum_{d=0}^{k-1} r_d \bmod Q$
//!   ($r_d \leftarrow U[0, Q)$) so public offsets $\Delta = (x - R) \bmod Q$ are **exact uniform
//!   elements of $\mathbb{Z}_Q$** leaking **0.0 bits** about `w_0`, `z`, or `v = A z - c t` (`T05`).
//! - Genuine cross-party hardware `GF(2^128)` SPDZ MAC commitment-and-open verification
//!   ($\bigoplus_{j \in S} \sigma_j == 0$) over global secret key $\alpha = \bigoplus_j \alpha_j \in \text{GF}(2^{128})^*$
//!   strictly BEFORE trusting any opened decision bit or entering `OpenWinner` (`T06`).

use crate::gf2_128_hw::{gf2_128_inv, gf2_128_mul};
use crate::shamir_mpc::{barrett_mod_q_u64, FqShamirContext};
use qtn_core::ring::{mod_q, os_seeded_rng, GAMMA1, GAMMA2, Q};
use qtn_core::shamir::NodeId;
use rand::{Rng, RngExt, SeedableRng};
use rand_chacha::{ChaCha12Rng, ChaCha20Rng};
use sha3::{Digest, Sha3_256};
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

/// Default on-demand Beaver triple refill chunk (`32,768` `u128` words = `4,194,304` gates).
const BEAVER_REFILL_WORDS: usize = 32_768;

/// L1-cache-resident PRSS expansion tile (`64` `u128` words = `1 KiB`; `70 * 2 KiB = 140 KiB` fits in L1D!).
const PRSS_TILE_WORDS: usize = 64;

#[inline(always)]
fn tail_mask(bit_len: usize) -> u128 {
    let rem = bit_len & 127;
    if rem == 0 {
        u128::MAX
    } else {
        (1u128 << rem) - 1
    }
}

/// 128-way bit-sliced vector of `bit_len` Boolean wires additively shared across core shareholders
/// `0..=f` (`words` is empty on non-core helpers `my_idx > f`). Zeroized on drop.
#[derive(Clone, Debug, Default)]
pub struct PackedShareBits {
    pub words: Vec<u128>,
    pub bit_len: usize,
}

impl Drop for PackedShareBits {
    fn drop(&mut self) {
        self.words.zeroize();
    }
}

impl PackedShareBits {
    #[inline]
    pub fn zeros(bit_len: usize, is_core: bool) -> Self {
        let word_len = if is_core { bit_len.div_ceil(128) } else { 0 };
        Self {
            words: vec![0u128; word_len],
            bit_len,
        }
    }

    #[inline]
    pub fn mask_tail(&mut self) {
        if self.bit_len > 0 && !self.words.is_empty() {
            let m = tail_mask(self.bit_len);
            if let Some(last) = self.words.last_mut() {
                *last &= m;
            }
        }
    }

    #[inline]
    pub fn from_local_bits<F>(bit_len: usize, active: bool, mut getter: F) -> Self
    where
        F: FnMut(usize) -> bool,
    {
        if !active || bit_len == 0 {
            return Self {
                words: Vec::new(),
                bit_len,
            };
        }
        let wlen = bit_len.div_ceil(128);
        let mut words = vec![0u128; wlen];
        for i in 0..bit_len {
            if getter(i) {
                words[i >> 7] |= 1u128 << (i & 127);
            }
        }
        Self { words, bit_len }
    }

    #[inline]
    pub fn get_local_bit(&self, idx: usize) -> u8 {
        if self.words.is_empty() {
            0
        } else {
            ((self.words[idx >> 7] >> (idx & 127)) & 1) as u8
        }
    }

    /// Extracts a contiguous sub-slice `start..start + len` across arbitrary 128-bit boundaries.
    pub fn slice(&self, start: usize, len: usize) -> Self {
        assert!(start + len <= self.bit_len);
        if len == 0 || self.words.is_empty() {
            return Self {
                words: Vec::new(),
                bit_len: len,
            };
        }
        let out_words = len.div_ceil(128);
        let word_off = start >> 7;
        let bit_off = start & 127;
        let mut words = Vec::with_capacity(out_words);
        if bit_off == 0 {
            words.extend_from_slice(&self.words[word_off..word_off + out_words]);
        } else {
            for w in 0..out_words {
                let lo = self.words[word_off + w] >> bit_off;
                let hi = if word_off + w + 1 < self.words.len() {
                    self.words[word_off + w + 1] << (128 - bit_off)
                } else {
                    0
                };
                words.push(lo | hi);
            }
        }
        let mut out = Self {
            words,
            bit_len: len,
        };
        out.mask_tail();
        out
    }

    /// Concatenates `parts` into a single packed bit vector.
    pub fn concat(parts: &[&Self], is_core: bool) -> Self {
        let total_bits: usize = parts.iter().map(|p| p.bit_len).sum();
        if !is_core || total_bits == 0 {
            return Self {
                words: Vec::new(),
                bit_len: total_bits,
            };
        }
        let mut words = vec![0u128; total_bits.div_ceil(128)];
        let mut cursor = 0usize;
        for part in parts {
            if part.bit_len == 0 {
                continue;
            }
            let dst_word = cursor >> 7;
            let dst_shift = cursor & 127;
            let p_words = part.bit_len.div_ceil(128);
            if dst_shift == 0 {
                if words[dst_word] == 0 {
                    words[dst_word..dst_word + p_words].copy_from_slice(&part.words[..p_words]);
                } else {
                    for w in 0..p_words {
                        words[dst_word + w] |= part.words[w];
                    }
                }
            } else {
                for w in 0..p_words {
                    let v = part.words[w];
                    words[dst_word + w] |= v << dst_shift;
                    if dst_word + w + 1 < words.len() {
                        words[dst_word + w + 1] |= v >> (128 - dst_shift);
                    }
                }
            }
            cursor += part.bit_len;
        }
        let mut out = Self {
            words,
            bit_len: total_bits,
        };
        out.mask_tail();
        out
    }
}

/// Enumerates all $\binom{n}{k}$ subsets of `{0..n}` (`n <= 15`) as `u16` bitmasks.
fn enumerate_k_subsets(n: usize, k: usize) -> Vec<u16> {
    let mut out = Vec::new();
    for mask in 0u16..(1u16 << n) {
        if (mask.count_ones() as usize) == k {
            out.push(mask);
        }
    }
    out
}

/// Hardware-accelerated cryptographic PRSS stream generator (`10`-round AES-128-CTR via ARMv8
/// `AESE`/`AESMC` on `aarch64`, `ChaCha12Rng` CSPRNG on other targets). Zeroized on drop.
struct FastPrssStreamRng {
    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    round_keys: [[u8; 16]; 11],
    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    counter: u128,
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
    chacha: ChaCha12Rng,
}

impl Drop for FastPrssStreamRng {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        {
            self.round_keys.zeroize();
            self.counter.zeroize();
        }
    }
}

impl FastPrssStreamRng {
    #[inline]
    fn from_seed(seed: [u8; 32]) -> Self {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        {
            let mut kdf = ChaCha12Rng::from_seed(seed);
            let mut round_keys = [[0u8; 16]; 11];
            for rk in &mut round_keys {
                kdf.fill_bytes(rk);
            }
            let mut ctr_bytes = [0u8; 16];
            kdf.fill_bytes(&mut ctr_bytes);
            Self {
                round_keys,
                counter: u128::from_le_bytes(ctr_bytes),
            }
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
        {
            Self {
                chacha: ChaCha12Rng::from_seed(seed),
            }
        }
    }

    #[inline]
    fn fill_u128(&mut self, dst: &mut [u128]) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
        unsafe {
            self.fill_u128_aes_neon(dst);
        }
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
        {
            fill_u128_from_rng(&mut self.chacha, dst);
        }
    }

    #[cfg(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes"))]
    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn fill_u128_aes_neon(&mut self, dst: &mut [u128]) {
        use core::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let rk = [
            vld1q_u8(self.round_keys[0].as_ptr()),
            vld1q_u8(self.round_keys[1].as_ptr()),
            vld1q_u8(self.round_keys[2].as_ptr()),
            vld1q_u8(self.round_keys[3].as_ptr()),
            vld1q_u8(self.round_keys[4].as_ptr()),
            vld1q_u8(self.round_keys[5].as_ptr()),
            vld1q_u8(self.round_keys[6].as_ptr()),
            vld1q_u8(self.round_keys[7].as_ptr()),
            vld1q_u8(self.round_keys[8].as_ptr()),
            vld1q_u8(self.round_keys[9].as_ptr()),
            vld1q_u8(self.round_keys[10].as_ptr()),
        ];
        let mut ctr = self.counter;
        let chunks = dst.len() / 4;
        let ptr = dst.as_mut_ptr() as *mut u8;
        for idx in 0..chunks {
            let b0 = ctr.to_le_bytes();
            let b1 = ctr.wrapping_add(1).to_le_bytes();
            let b2 = ctr.wrapping_add(2).to_le_bytes();
            let b3 = ctr.wrapping_add(3).to_le_bytes();
            ctr = ctr.wrapping_add(4);

            let mut s0 = vld1q_u8(b0.as_ptr());
            let mut s1 = vld1q_u8(b1.as_ptr());
            let mut s2 = vld1q_u8(b2.as_ptr());
            let mut s3 = vld1q_u8(b3.as_ptr());
            for r in 0..9 {
                let k = rk[r];
                s0 = vaesmcq_u8(vaeseq_u8(s0, k));
                s1 = vaesmcq_u8(vaeseq_u8(s1, k));
                s2 = vaesmcq_u8(vaeseq_u8(s2, k));
                s3 = vaesmcq_u8(vaeseq_u8(s3, k));
            }
            let k9 = rk[9];
            let k10 = rk[10];
            s0 = veorq_u8(vaeseq_u8(s0, k9), k10);
            s1 = veorq_u8(vaeseq_u8(s1, k9), k10);
            s2 = veorq_u8(vaeseq_u8(s2, k9), k10);
            s3 = veorq_u8(vaeseq_u8(s3, k9), k10);

            let off = idx * 64;
            vst1q_u8(ptr.add(off), s0);
            vst1q_u8(ptr.add(off + 16), s1);
            vst1q_u8(ptr.add(off + 32), s2);
            vst1q_u8(ptr.add(off + 48), s3);
        }
        for rem_idx in (chunks * 4)..dst.len() {
            let b0 = ctr.to_le_bytes();
            ctr = ctr.wrapping_add(1);
            let mut s0 = vld1q_u8(b0.as_ptr());
            for r in 0..9 {
                s0 = vaesmcq_u8(vaeseq_u8(s0, rk[r]));
            }
            s0 = veorq_u8(vaeseq_u8(s0, rk[9]), rk[10]);
            vst1q_u8(ptr.add(rem_idx * 16), s0);
        }
        self.counter = ctr;
    }
}

#[cfg(not(all(target_arch = "aarch64", target_endian = "little", target_feature = "aes")))]
#[inline]
fn fill_u128_from_rng<R: Rng>(rng: &mut R, dst: &mut [u128]) {
    let byte_slice =
        unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut u8, dst.len() * 16) };
    rng.fill_bytes(byte_slice);
    #[cfg(target_endian = "big")]
    for v in dst.iter_mut() {
        *v = u128::from_le(*v);
    }
}

#[inline]
fn pow_mod_q(mut base: u64, mut exp: usize) -> u64 {
    let mut acc = 1u64;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = barrett_mod_q_u64(acc * base) as u64;
        }
        base = barrett_mod_q_u64(base * base) as u64;
        exp >>= 1;
    }
    acc
}

/// Evaluates a polynomial over `GF(2^128)` (`coeffs[0]` = constant term) at `x` via Horner's rule.
#[inline]
pub fn gf128_eval_poly(coeffs: &[u128], x: u128) -> u128 {
    let mut acc = 0u128;
    for &c in coeffs.iter().rev() {
        acc = gf2_128_mul(acc, x) ^ c;
    }
    acc
}

/// Computes Lagrange interpolation weights $L_i(0) \in \text{GF}(2^{128})$ at $X = 0$ for distinct
/// positive `NodeId` evaluation points `xs` (`1..=65,535`).
pub fn gf128_lagrange_weights_at_zero(xs: &[NodeId]) -> Result<Vec<u128>, String> {
    if xs.is_empty() {
        return Err("GF128_EMPTY_POINTS".into());
    }
    let pts: Vec<u128> = xs
        .iter()
        .map(|&id| {
            if id == 0 {
                Err("GF128_ZERO_NODE_ID".to_string())
            } else {
                Ok(id as u128)
            }
        })
        .collect::<Result<_, _>>()?;
    let mut out = Vec::with_capacity(pts.len());
    for (i, &xi) in pts.iter().enumerate() {
        let mut num = 1u128;
        let mut den = 1u128;
        for (j, &xj) in pts.iter().enumerate() {
            if i == j {
                continue;
            }
            if xi == xj {
                return Err("GF128_DUPLICATE_POINT".into());
            }
            num = gf2_128_mul(num, xj);
            den = gf2_128_mul(den, xi ^ xj);
        }
        out.push(gf2_128_mul(num, gf2_128_inv(den)));
    }
    Ok(out)
}

struct LocalPrssSubset {
    leader: usize,
    rng_a: FastPrssStreamRng,
    rng_b: FastPrssStreamRng,
}

/// Per-actor distributed 128-way bit-sliced Boolean + `GF(2^128)` SPDZ MAC engine.
pub struct AeadActorMpcEngine<'a, FExchange> {
    pub my_id: NodeId,
    pub my_idx: usize,
    pub roster: &'a [NodeId],
    pub f: usize,
    pub num_dealers: usize,
    pub fq_ctx: FqShamirContext,
    pub rng: ChaCha20Rng,
    alpha_f_share: Zeroizing<u128>,
    alpha_additive_share: Zeroizing<u128>,
    lambda_2f_zero_gf128: u128,
    prss_subsets: Vec<LocalPrssSubset>,
    /// Factored rank-1 bilinear PRSS groups `(a_subset_indices, b_subset_indices)` (`~27x` fewer inner loops!).
    prss_bilinear_groups: Vec<(Vec<usize>, Vec<usize>)>,
    c_fold_mask_rngs: Vec<FastPrssStreamRng>,
    beaver_a: Zeroizing<Vec<u128>>,
    beaver_b: Zeroizing<Vec<u128>>,
    beaver_c: Zeroizing<Vec<u128>>,
    beaver_cap_words: usize,
    beaver_cursor: usize,
    phase_seq: u8,
    pub exchange_fn: FExchange,
}

impl<'a, FExchange> AeadActorMpcEngine<'a, FExchange>
where
    FExchange: FnMut(
        u8,
        BTreeMap<NodeId, Vec<u8>>,
    ) -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String>,
{
    #[inline]
    pub fn is_core(&self) -> bool {
        self.my_idx <= self.f
    }

    /// Initializes an isolated actor engine with fresh OS entropy (`os_seeded_rng()`), establishes
    /// the global `GF(2^128)` SPDZ MAC key + Cramer-Damgård-Ishai PRSS seeds (`< 10 KiB`), and
    /// expands `initial_gates` 128-way bit-sliced Beaver triples.
    pub fn bootstrap(
        my_id: NodeId,
        roster: &'a [NodeId],
        mpc_degree: usize,
        initial_gates: usize,
        exchange_fn: FExchange,
    ) -> Result<Self, String> {
        let m = roster.len();
        let f = mpc_degree.max(1);
        if m < 2 * f + 1 {
            return Err("AEAD_ACTIVE_MPC_REQUIRES_HONEST_MAJORITY_2F_PLUS_1".into());
        }
        let my_idx = roster
            .binary_search(&my_id)
            .map_err(|_| "ACTOR_NOT_IN_ROSTER".to_string())?;
        let num_dealers = f + 1;
        let fq_ctx = FqShamirContext::new(roster, f)?;
        let deg2_len = 2 * f + 1;
        let lam_2f_vec = gf128_lagrange_weights_at_zero(&roster[..deg2_len])?;
        let lambda_2f_zero_gf128 = if my_idx < deg2_len {
            lam_2f_vec[my_idx]
        } else {
            0u128
        };

        let mut engine = Self {
            my_id,
            my_idx,
            roster,
            f,
            num_dealers,
            fq_ctx,
            rng: os_seeded_rng(),
            alpha_f_share: Zeroizing::new(0),
            alpha_additive_share: Zeroizing::new(0),
            lambda_2f_zero_gf128,
            prss_subsets: Vec::new(),
            prss_bilinear_groups: Vec::new(),
            c_fold_mask_rngs: Vec::new(),
            beaver_a: Zeroizing::new(Vec::new()),
            beaver_b: Zeroizing::new(Vec::new()),
            beaver_c: Zeroizing::new(Vec::new()),
            beaver_cap_words: 0,
            beaver_cursor: 0,
            phase_seq: 0x30,
            exchange_fn,
        };
        engine.init_spdz_and_prss_seeds()?;
        let init_words = initial_gates.div_ceil(128).max(32);
        engine.expand_beaver_words(init_words)?;
        Ok(engine)
    }

    #[inline]
    fn next_phase(&mut self) -> u8 {
        let p = self.phase_seq;
        self.phase_seq = self.phase_seq.wrapping_add(1);
        p
    }

    /// 1-RTT dealerless setup of global `GF(2^128)` SPDZ MAC key $\alpha$ + Replicated-PRSS seeds
    /// across all $\binom{2f + 1}{f + 1}$ honest-majority subsets (`< 10 KiB` total wire payload!).
    fn init_spdz_and_prss_seeds(&mut self) -> Result<(), String> {
        let m = self.roster.len();
        let m_core = 2 * self.f + 1;
        let all_subsets = enumerate_k_subsets(m_core, self.f + 1);
        let mut outbound: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();

        if self.my_idx < self.num_dealers {
            let alpha_d: u128 = self.rng.random::<u128>() | 1;
            let mut poly_f = Zeroizing::new(vec![0u128; self.f + 1]);
            poly_f[0] = alpha_d;
            for c in poly_f.iter_mut().skip(1) {
                *c = self.rng.random::<u128>();
            }
            let mut z_add = Zeroizing::new(vec![0u128; m]);
            let mut z_xor = 0u128;
            for val in z_add.iter_mut().take(m - 1) {
                let r: u128 = self.rng.random();
                *val = r;
                z_xor ^= r;
            }
            z_add[m - 1] = z_xor;
            let lam_f_zero = gf128_lagrange_weights_at_zero(&self.roster[..=self.f])?;
            for (p_idx, &target_id) in self.roster.iter().enumerate() {
                let eval_f = gf128_eval_poly(&poly_f, target_id as u128);
                let base_add = if p_idx <= self.f {
                    gf2_128_mul(lam_f_zero[p_idx], eval_f)
                } else {
                    0u128
                };
                let add_share = base_add ^ z_add[p_idx];
                let buf = outbound.get_mut(&target_id).unwrap();
                buf.extend_from_slice(&eval_f.to_le_bytes());
                buf.extend_from_slice(&add_share.to_le_bytes());
            }

            // Persistent pairwise `c_fold` one-time-pad stream seeds (`(my_idx, p)` for `p in (f+1)..m_core`,
            // plus `(0, 1)` core re-randomization): 64 bytes per subset + 32 bytes per helper!
            for p_idx in (self.f + 1)..m_core {
                let fseed: [u8; 32] = self.rng.random();
                outbound
                    .get_mut(&self.roster[p_idx])
                    .unwrap()
                    .extend_from_slice(&fseed);
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(fseed));
            }
            if self.my_idx == 0 {
                let cseed: [u8; 32] = self.rng.random();
                outbound
                    .get_mut(&self.roster[1])
                    .unwrap()
                    .extend_from_slice(&cseed);
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(cseed));
            }

            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                let leader = mask.trailing_zeros() as usize;
                if leader != self.my_idx {
                    continue;
                }
                let seed_a: [u8; 32] = self.rng.random();
                let seed_b: [u8; 32] = self.rng.random();
                for p_idx in 0..m_core {
                    if (mask & (1u16 << p_idx)) != 0 {
                        let buf = outbound.get_mut(&self.roster[p_idx]).unwrap();
                        buf.extend_from_slice(&(s_idx as u16).to_le_bytes());
                        buf.extend_from_slice(&seed_a);
                        buf.extend_from_slice(&seed_b);
                    }
                }
            }
        }

        let phase = self.next_phase();
        let inbound = (self.exchange_fn)(phase, outbound)?;
        let mut alpha_f = 0u128;
        let mut alpha_add = 0u128;
        let mut seed_map: BTreeMap<usize, ([u8; 32], [u8; 32])> = BTreeMap::new();

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let pkt = &inbound[&peer_id];
            if p_idx >= self.num_dealers {
                if !pkt.is_empty() {
                    return Err("UNEXPECTED_NON_DEALER_PRSS_BOOTSTRAP_BYTES".into());
                }
                continue;
            }
            let extra_fseed = usize::from(self.my_idx > self.f && self.my_idx < m_core) * 32
                + usize::from(p_idx == 0 && self.my_idx == 1) * 32;
            let hdr_len = 32 + extra_fseed;
            if pkt.len() < hdr_len || (pkt.len() - hdr_len) % 66 != 0 {
                return Err("INVALID_PRSS_BOOTSTRAP_PACKET_LEN".into());
            }
            let ef = u128::from_le_bytes(pkt[0..16].try_into().unwrap());
            let ea = u128::from_le_bytes(pkt[16..32].try_into().unwrap());
            alpha_f ^= ef;
            alpha_add ^= ea;
            if extra_fseed == 32 {
                let fseed: [u8; 32] = pkt[32..64].try_into().unwrap();
                self.c_fold_mask_rngs.push(FastPrssStreamRng::from_seed(fseed));
            }
            for rec in pkt[hdr_len..].chunks_exact(66) {
                let s_idx = u16::from_le_bytes(rec[0..2].try_into().unwrap()) as usize;
                if s_idx >= all_subsets.len() {
                    return Err("PRSS_SUBSET_INDEX_OUT_OF_RANGE".into());
                }
                let mask = all_subsets[s_idx];
                if (mask.trailing_zeros() as usize) != p_idx
                    || self.my_idx >= m_core
                    || (mask & (1u16 << self.my_idx)) == 0
                {
                    return Err("PRSS_SUBSET_AUTHORITY_VIOLATION".into());
                }
                let sa: [u8; 32] = rec[2..34].try_into().unwrap();
                let sb: [u8; 32] = rec[34..66].try_into().unwrap();
                seed_map.insert(s_idx, (sa, sb));
            }
        }
        *self.alpha_f_share = alpha_f;
        *self.alpha_additive_share = alpha_add;

        if self.my_idx < m_core {
            let mut global_to_local = vec![usize::MAX; all_subsets.len()];
            for (s_idx, &mask) in all_subsets.iter().enumerate() {
                if (mask & (1u16 << self.my_idx)) != 0 {
                    let (sa, sb) = seed_map
                        .remove(&s_idx)
                        .ok_or("MISSING_EXPECTED_PRSS_SUBSET_SEED")?;
                    global_to_local[s_idx] = self.prss_subsets.len();
                    self.prss_subsets.push(LocalPrssSubset {
                        leader: mask.trailing_zeros() as usize,
                        rng_a: FastPrssStreamRng::from_seed(sa),
                        rng_b: FastPrssStreamRng::from_seed(sb),
                    });
                }
            }
            let mut b_to_as: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (s1, &m1) in all_subsets.iter().enumerate() {
                for (s2, &m2) in all_subsets.iter().enumerate() {
                    let inter = m1 & m2;
                    let mut owner = 0usize;
                    for off in 0..m_core {
                        let cand = (s2 + off) % m_core;
                        if (inter & (1u16 << cand)) != 0 {
                            owner = cand;
                            break;
                        }
                    }
                    if owner == self.my_idx {
                        b_to_as
                            .entry(global_to_local[s2])
                            .or_default()
                            .push(global_to_local[s1]);
                    }
                }
            }
            let mut grouped: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
            for (l2, mut a_list) in b_to_as {
                a_list.sort_unstable();
                grouped.entry(a_list).or_default().push(l2);
            }
            self.prss_bilinear_groups = grouped.into_iter().collect();
        }
        Ok(())
    }

    /// Expands `words` fresh 128-way bit-sliced Beaver triples `(A, B, C = A & B)` from the
    /// Replicated-PRSS streams and folds helper `C_raw` shares into `0..=f` in 1 tiny RTT.
    fn expand_beaver_words(&mut self, words: usize) -> Result<(), String> {
        let m_core = 2 * self.f + 1;
        let is_core = self.is_core();
        let in_prss = self.my_idx < m_core;

        let mut new_a = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut new_b = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut new_c = Zeroizing::new(vec![0u128; if is_core { words } else { 0 }]);
        let mut c_fold = Zeroizing::new(vec![0u128; if in_prss && !is_core { words } else { 0 }]);

        if in_prss {
            let local_cnt = self.prss_subsets.len();
            let mut tile_a = vec![[0u128; PRSS_TILE_WORDS]; local_cnt];
            let mut tile_b = vec![[0u128; PRSS_TILE_WORDS]; local_cnt];
            let mut z_tmp = Zeroizing::new(vec![0u128; words]);

            let dst_all = if is_core {
                &mut new_c[..]
            } else {
                &mut c_fold[..]
            };
            for zrng in &mut self.c_fold_mask_rngs {
                zrng.fill_u128(&mut z_tmp);
                for w in 0..words {
                    dst_all[w] ^= z_tmp[w];
                }
            }

            let mut sum_a = [0u128; PRSS_TILE_WORDS];
            let mut sum_b = [0u128; PRSS_TILE_WORDS];
            let mut base = 0usize;
            while base < words {
                let tlen = (words - base).min(PRSS_TILE_WORDS);
                for (loc, sub) in self.prss_subsets.iter_mut().enumerate() {
                    sub.rng_a.fill_u128(&mut tile_a[loc][..tlen]);
                    sub.rng_b.fill_u128(&mut tile_b[loc][..tlen]);
                    if is_core && sub.leader == self.my_idx {
                        for w in 0..tlen {
                            new_a[base + w] ^= tile_a[loc][w];
                            new_b[base + w] ^= tile_b[loc][w];
                        }
                    }
                }

                let dst_c = if is_core {
                    &mut new_c[base..base + tlen]
                } else {
                    &mut c_fold[base..base + tlen]
                };
                for (a_idxs, b_idxs) in &self.prss_bilinear_groups {
                    sum_a[..tlen].copy_from_slice(&tile_a[a_idxs[0]][..tlen]);
                    for &l1 in &a_idxs[1..] {
                        let s = &tile_a[l1][..tlen];
                        for w in 0..tlen {
                            sum_a[w] ^= s[w];
                        }
                    }
                    sum_b[..tlen].copy_from_slice(&tile_b[b_idxs[0]][..tlen]);
                    for &l2 in &b_idxs[1..] {
                        let s = &tile_b[l2][..tlen];
                        for w in 0..tlen {
                            sum_b[w] ^= s[w];
                        }
                    }
                    for w in 0..tlen {
                        dst_c[w] ^= sum_a[w] & sum_b[w];
                    }
                }
                base += tlen;
            }
            sum_a.zeroize();
            sum_b.zeroize();
            tile_a.iter_mut().for_each(|t| t.zeroize());
            tile_b.iter_mut().for_each(|t| t.zeroize());
        }

        let mut out_fold: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        if in_prss && !is_core {
            let dst = out_fold.get_mut(&self.roster[0]).unwrap();
            dst.reserve(words * 16);
            for &v in c_fold.iter() {
                dst.extend_from_slice(&v.to_le_bytes());
            }
        }
        let phase = self.next_phase();
        let in_fold = (self.exchange_fn)(phase, out_fold)?;
        if self.my_idx == 0 {
            for p in (self.f + 1)..m_core {
                let pkt = &in_fold[&self.roster[p]];
                if pkt.len() != words * 16 {
                    return Err("INVALID_PRSS_CFOLD_PACKET_LEN".into());
                }
                for (w, chunk) in pkt.chunks_exact(16).enumerate() {
                    new_c[w] ^= u128::from_le_bytes(chunk.try_into().unwrap());
                }
            }
        }

        let rem = self.beaver_cap_words.saturating_sub(self.beaver_cursor);
        if is_core {
            if rem == 0 {
                self.beaver_a = new_a;
                self.beaver_b = new_b;
                self.beaver_c = new_c;
            } else {
                let mut ca = Zeroizing::new(Vec::with_capacity(rem + words));
                let mut cb = Zeroizing::new(Vec::with_capacity(rem + words));
                let mut cc = Zeroizing::new(Vec::with_capacity(rem + words));
                ca.extend_from_slice(&self.beaver_a[self.beaver_cursor..]);
                cb.extend_from_slice(&self.beaver_b[self.beaver_cursor..]);
                cc.extend_from_slice(&self.beaver_c[self.beaver_cursor..]);
                ca.extend_from_slice(&new_a);
                cb.extend_from_slice(&new_b);
                cc.extend_from_slice(&new_c);
                self.beaver_a.zeroize();
                self.beaver_b.zeroize();
                self.beaver_c.zeroize();
                self.beaver_a = ca;
                self.beaver_b = cb;
                self.beaver_c = cc;
            }
        }
        self.beaver_cap_words = rem + words;
        self.beaver_cursor = 0;
        Ok(())
    }

    #[inline]
    fn ensure_beaver_words(&mut self, needed_words: usize) -> Result<(), String> {
        let avail = self.beaver_cap_words.saturating_sub(self.beaver_cursor);
        if avail >= needed_words {
            return Ok(());
        }
        let target = (needed_words - avail).max(BEAVER_REFILL_WORDS);
        self.expand_beaver_words(target)
    }

    /// Broadcasts `my_bytes` to all peers over `MpcAeadLink` and returns shares in `roster` order.
    pub fn broadcast_vec(&mut self, my_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        let out: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_bytes.to_vec()))
            .collect();
        let phase = self.next_phase();
        let in_map = (self.exchange_fn)(phase, out)?;
        let mut ordered = Vec::with_capacity(self.roster.len());
        for &id in self.roster {
            let b = in_map.get(&id).ok_or("MISSING_PEER_BROADCAST")?;
            if b.len() != my_bytes.len() {
                return Err("MISMATCHED_BROADCAST_WIRE_LEN".into());
            }
            ordered.push(b.to_vec());
        }
        Ok(ordered)
    }

    /// 1-RTT 128-way bit-sliced Beaver `AND` gate batch (`32 bytes` per `128` gates exchanged only
    /// among the `f + 1` core additive shareholders!).
    pub fn and_batch_packed(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
    ) -> Result<PackedShareBits, String> {
        Ok(self.and_batch_packed_with_bcast(lhs, rhs, &[])?.0)
    }

    /// 1-RTT 128-way bit-sliced Beaver `AND` gate batch with an optional piggybacked all-to-all
    /// broadcast payload (`0` extra network rounds).
    pub fn and_batch_packed_with_bcast(
        &mut self,
        lhs: &PackedShareBits,
        rhs: &PackedShareBits,
        extra_bcast: &[u8],
    ) -> Result<(PackedShareBits, Vec<Vec<u8>>), String> {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let bit_len = lhs.bit_len;
        if bit_len == 0 {
            let b = if extra_bcast.is_empty() {
                Vec::new()
            } else {
                self.broadcast_vec(extra_bcast)?
            };
            return Ok((PackedShareBits::default(), b));
        }
        let words = bit_len.div_ceil(128);
        self.ensure_beaver_words(words)?;

        let is_core = self.is_core();
        let s = self.beaver_cursor;
        let e = s + words;
        let mut my_de = Vec::with_capacity(if is_core { 32 * words } else { 0 });
        if is_core {
            for w in 0..words {
                let d = lhs.words[w] ^ self.beaver_a[s + w];
                let ev = rhs.words[w] ^ self.beaver_b[s + w];
                my_de.extend_from_slice(&d.to_le_bytes());
                my_de.extend_from_slice(&ev.to_le_bytes());
            }
        }

        let mut out_map: BTreeMap<NodeId, Vec<u8>> = BTreeMap::new();
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            if is_core && p_idx <= self.f {
                let mut pkt = Vec::with_capacity(my_de.len() + extra_bcast.len());
                pkt.extend_from_slice(&my_de);
                pkt.extend_from_slice(extra_bcast);
                out_map.insert(tid, pkt);
            } else {
                out_map.insert(tid, extra_bcast.to_vec());
            }
        }
        my_de.zeroize();

        let phase = self.next_phase();
        let in_map = (self.exchange_fn)(phase, out_map)?;
        self.beaver_cursor = e;

        let mut extra_rows = Vec::with_capacity(if extra_bcast.is_empty() {
            0
        } else {
            self.roster.len()
        });
        if !extra_bcast.is_empty() {
            for (p_idx, &pid) in self.roster.iter().enumerate() {
                let pkt = &in_map[&pid];
                let de_len = if is_core && p_idx <= self.f {
                    32 * words
                } else {
                    0
                };
                if pkt.len() != de_len + extra_bcast.len() {
                    return Err("INVALID_FUSED_BEAVER_BCAST_PACKET_LEN".into());
                }
                extra_rows.push(pkt[de_len..].to_vec());
            }
        }

        if !is_core {
            return Ok((
                PackedShareBits {
                    words: Vec::new(),
                    bit_len,
                },
                extra_rows,
            ));
        }

        let mut d_open = Zeroizing::new(vec![0u128; words]);
        let mut e_open = Zeroizing::new(vec![0u128; words]);
        for &cid in self.roster.iter().take(self.f + 1) {
            let pkt = &in_map[&cid];
            if pkt.len() != 32 * words + extra_bcast.len() {
                return Err("INVALID_BEAVER_OPEN_PACKET_LEN".into());
            }
            for (w, rec) in pkt[..32 * words].chunks_exact(32).enumerate() {
                d_open[w] ^= u128::from_le_bytes(rec[0..16].try_into().unwrap());
                e_open[w] ^= u128::from_le_bytes(rec[16..32].try_into().unwrap());
            }
        }

        let mut out_words = Vec::with_capacity(words);
        let is_zero = self.my_idx == 0;
        for w in 0..words {
            let mut z = self.beaver_c[s + w]
                ^ (d_open[w] & self.beaver_b[s + w])
                ^ (e_open[w] & self.beaver_a[s + w]);
            if is_zero {
                z ^= d_open[w] & e_open[w];
            }
            out_words.push(z);
        }
        self.beaver_a[s..e].zeroize();
        self.beaver_b[s..e].zeroize();
        self.beaver_c[s..e].zeroize();

        let mut res = PackedShareBits {
            words: out_words,
            bit_len,
        };
        res.mask_tail();
        Ok((res, extra_rows))
    }

    #[inline]
    pub fn xor_packed(lhs: &PackedShareBits, rhs: &PackedShareBits) -> PackedShareBits {
        assert_eq!(lhs.bit_len, rhs.bit_len);
        let words = lhs
            .words
            .iter()
            .zip(rhs.words.iter())
            .map(|(&a, &b)| a ^ b)
            .collect();
        PackedShareBits {
            words,
            bit_len: lhs.bit_len,
        }
    }

    #[inline]
    pub fn not_packed(&self, bits: &PackedShareBits) -> PackedShareBits {
        if self.my_idx != 0 || bits.words.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for w in &mut out.words {
            *w = !*w;
        }
        out.mask_tail();
        out
    }

    #[inline]
    pub fn xor_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if self.my_idx != 0 || bits.words.is_empty() {
            return bits.clone();
        }
        let mut out = bits.clone();
        for (d, &p) in out.words.iter_mut().zip(pub_words.iter()) {
            *d ^= p;
        }
        out.mask_tail();
        out
    }

    #[inline]
    pub fn and_public_packed(&self, bits: &PackedShareBits, pub_words: &[u128]) -> PackedShareBits {
        if !self.is_core() || bits.words.is_empty() {
            return PackedShareBits::zeros(bits.bit_len, false);
        }
        let words = bits
            .words
            .iter()
            .zip(pub_words.iter())
            .map(|(&x, &p)| x & p)
            .collect();
        PackedShareBits {
            words,
            bit_len: bits.bit_len,
        }
    }

    /// Secret-shares `num_planes` bit-planes from each of the `num_dealers = f + 1` core contributors
    /// using 32-byte pairwise CSPRNG seeds (`128 bytes` per dealer instead of megabytes!).
    pub fn deal_core_bit_planes(
        &mut self,
        my_planes: Option<&[PackedShareBits]>,
        num_planes: usize,
        bit_len: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        let k = self.num_dealers;
        let is_core = self.is_core();
        let mut out_seeds: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();
        let mut sent_seeds: Vec<Zeroizing<[u8; 32]>> = Vec::with_capacity(if is_core { k } else { 0 });

        if is_core {
            for j in 0..k {
                if j == self.my_idx {
                    sent_seeds.push(Zeroizing::new([0u8; 32]));
                } else {
                    let s: [u8; 32] = self.rng.random();
                    out_seeds
                        .get_mut(&self.roster[j])
                        .unwrap()
                        .extend_from_slice(&s);
                    sent_seeds.push(Zeroizing::new(s));
                }
            }
        }
        let phase = self.next_phase();
        let in_seeds = (self.exchange_fn)(phase, out_seeds)?;
        self.expand_dealt_core_planes(my_planes, &sent_seeds, &in_seeds, num_planes, bit_len, 0)
    }

    fn expand_dealt_core_planes(
        &self,
        my_planes: Option<&[PackedShareBits]>,
        sent_seeds: &[Zeroizing<[u8; 32]>],
        in_seeds: &BTreeMap<NodeId, Zeroizing<Vec<u8>>>,
        num_planes: usize,
        bit_len: usize,
        seed_offset_in_pkt: usize,
    ) -> Result<Vec<Vec<PackedShareBits>>, String> {
        let k = self.num_dealers;
        let is_core = self.is_core();
        let words = bit_len.div_ceil(128);
        let mut out_dealers = Vec::with_capacity(k);

        for d in 0..k {
            if !is_core {
                out_dealers.push(
                    (0..num_planes)
                        .map(|_| PackedShareBits::zeros(bit_len, false))
                        .collect(),
                );
                continue;
            }
            if d == self.my_idx {
                let src = my_planes.ok_or("CORE_DEALER_MISSING_OWN_PLANES")?;
                assert_eq!(src.len(), num_planes);
                let mut planes: Vec<PackedShareBits> = src.to_vec();
                let mut mask_buf = Zeroizing::new(vec![0u128; words]);
                for j in 0..k {
                    if j == d {
                        continue;
                    }
                    let mut prng = FastPrssStreamRng::from_seed(*sent_seeds[j]);
                    for plane in &mut planes {
                        prng.fill_u128(&mut mask_buf);
                        for w in 0..words {
                            plane.words[w] ^= mask_buf[w];
                        }
                        plane.mask_tail();
                    }
                }
                out_dealers.push(planes);
            } else {
                let pkt = &in_seeds[&self.roster[d]];
                if pkt.len() < seed_offset_in_pkt + 32 {
                    return Err("TRUNCATED_CORE_BIT_DEAL_SEED".into());
                }
                let seed: [u8; 32] = pkt[seed_offset_in_pkt..seed_offset_in_pkt + 32]
                    .try_into()
                    .unwrap();
                let mut prng = FastPrssStreamRng::from_seed(seed);
                let mut planes = Vec::with_capacity(num_planes);
                for _ in 0..num_planes {
                    let mut wvec = vec![0u128; words];
                    prng.fill_u128(&mut wvec);
                    let mut pb = PackedShareBits {
                        words: wvec,
                        bit_len,
                    };
                    pb.mask_tail();
                    planes.push(pb);
                }
                out_dealers.push(planes);
            }
        }
        Ok(out_dealers)
    }

    /// Deals `num_dealers = f + 1` independent 23-bit mod-`Q` masks for online signing (`128 bytes`
    /// wire payload per core signer, `T04` & `T05`).
    pub fn deal_online_23bit_masks(
        &mut self,
        mask_wires: usize,
    ) -> Result<(Zeroizing<Vec<u32>>, Vec<Vec<PackedShareBits>>), String> {
        let is_core = self.is_core();
        let mut my_m_u32 = Zeroizing::new(vec![0u32; mask_wires]);
        let my_planes = if is_core {
            for v in my_m_u32.iter_mut() {
                *v = self.rng.random_range(0..(Q as u32));
            }
            let planes: Vec<PackedShareBits> = (0..23)
                .map(|b| {
                    PackedShareBits::from_local_bits(mask_wires, true, |i| {
                        ((my_m_u32[i] >> b) & 1) != 0
                    })
                })
                .collect();
            Some(planes)
        } else {
            None
        };
        let dealt = self.deal_core_bit_planes(my_planes.as_deref(), 23, mask_wires)?;
        Ok((my_m_u32, dealt))
    }

    /// Sklansky parallel-prefix adder of two `W`-bit bit-sliced vectors -> `W + 1` bit-planes.
    pub fn kogge_stone_add(
        &mut self,
        a_bits: &[PackedShareBits],
        b_bits: &[PackedShareBits],
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = a_bits.len();
        assert_eq!(w, b_bits.len());
        let n = a_bits[0].bit_len;
        let is_core = self.is_core();
        let mut p_init = Vec::with_capacity(w);
        let mut a_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        let mut b_refs: Vec<&PackedShareBits> = Vec::with_capacity(w);
        for i in 0..w {
            p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
            a_refs.push(&a_bits[i]);
            b_refs.push(&b_bits[i]);
        }
        let flat_a = PackedShareBits::concat(&a_refs, is_core);
        let flat_b = PackedShareBits::concat(&b_refs, is_core);
        let flat_g = self.and_batch_packed(&flat_a, &flat_b)?;
        let g: Vec<PackedShareBits> = (0..w).map(|i| flat_g.slice(i * n, n)).collect();
        self.sklansky_finish_prefix_sum(&p_init, g)
    }

    /// Sklansky parallel-prefix adder of `W`-bit secret-shared `x_bits` + public `addends` -> `W + 1`
    /// bit-planes (`0` initial ANDs!).
    pub fn kogge_stone_add_public(
        &mut self,
        x_bits: &[PackedShareBits],
        addends: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = x_bits.len();
        let n = x_bits[0].bit_len;
        assert_eq!(n, addends.len());
        let wlen = n.div_ceil(128);
        let mut p_init = Vec::with_capacity(w);
        let mut g = Vec::with_capacity(w);
        for i in 0..w {
            let mut pub_words = vec![0u128; wlen];
            for (j, &add) in addends.iter().enumerate() {
                if ((add >> i) & 1) != 0 {
                    pub_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            p_init.push(self.xor_public_packed(&x_bits[i], &pub_words));
            g.push(self.and_public_packed(&x_bits[i], &pub_words));
        }
        self.sklansky_finish_prefix_sum(&p_init, g)
    }

    fn sklansky_finish_prefix_sum(
        &mut self,
        p_init: &[PackedShareBits],
        mut g: Vec<PackedShareBits>,
    ) -> Result<Vec<PackedShareBits>, String> {
        let w = p_init.len();
        let n = p_init[0].bit_len;
        let is_core = self.is_core();
        let mut p = p_init.to_vec();
        let mut step = 1usize;
        while step < w {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..w {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let total_ops = g_ops.len() + p_ops.len();
            let mut lhs_refs = Vec::with_capacity(total_ops);
            let mut rhs_refs = Vec::with_capacity(total_ops);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
            }
            let flat_lhs = PackedShareBits::concat(&lhs_refs, is_core);
            let flat_rhs = PackedShareBits::concat(&rhs_refs, is_core);
            let prod = self.and_batch_packed(&flat_lhs, &flat_rhs)?;
            let mut off = 0usize;
            for &(i, _) in &g_ops {
                let pg = prod.slice(off, n);
                g[i] = Self::xor_packed(&g[i], &pg);
                off += n;
            }
            for &(i, _) in &p_ops {
                p[i] = prod.slice(off, n);
                off += n;
            }
            step <<= 1;
        }
        let mut sum = Vec::with_capacity(w + 1);
        sum.push(p_init[0].clone());
        for i in 1..w {
            sum.push(Self::xor_packed(&p_init[i], &g[i - 1]));
        }
        sum.push(g[w - 1].clone());
        Ok(sum)
    }

    /// Evaluates unsigned `x < bounds[j]` across `n` `W`-bit (`W <= 26`) bit-sliced wires in
    /// `ceil(log2(W))` rounds using a pairwise carry-only tree (`41` ANDs for `W = 24`).
    pub fn kogge_stone_lt_public(
        &mut self,
        x_bits: &[PackedShareBits],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let w = x_bits.len();
        assert!((1..=26).contains(&w));
        let n = x_bits[0].bit_len;
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let limit_2w = 1u32 << w;

        let mut segs: Vec<(PackedShareBits, PackedShareBits)> = Vec::with_capacity(w);
        for i in 0..w {
            let mut pub_words = vec![0u128; wlen];
            for (j, &b) in bounds.iter().enumerate() {
                let addend = if b == 0 || b >= limit_2w {
                    0
                } else {
                    limit_2w - b
                };
                if ((addend >> i) & 1) != 0 {
                    pub_words[j >> 7] |= 1u128 << (j & 127);
                }
            }
            let p_col = self.xor_public_packed(&x_bits[i], &pub_words);
            let g_col = self.and_public_packed(&x_bits[i], &pub_words);
            segs.push((g_col, p_col));
        }

        while segs.len() > 1 {
            let pairs = segs.len() / 2;
            let p_needed = pairs.saturating_sub(1);
            let mut lhs_refs = Vec::with_capacity(pairs + p_needed);
            let mut rhs_refs = Vec::with_capacity(pairs + p_needed);
            for k in 0..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].0);
            }
            for k in 1..pairs {
                lhs_refs.push(&segs[2 * k + 1].1);
                rhs_refs.push(&segs[2 * k].1);
            }
            let flat_lhs = PackedShareBits::concat(&lhs_refs, is_core);
            let flat_rhs = PackedShareBits::concat(&rhs_refs, is_core);
            let prod = self.and_batch_packed(&flat_lhs, &flat_rhs)?;

            let mut next_segs = Vec::with_capacity(pairs + (segs.len() % 2));
            for k in 0..pairs {
                let pg = prod.slice(k * n, n);
                let new_g = Self::xor_packed(&segs[2 * k + 1].0, &pg);
                let new_p = if k == 0 {
                    PackedShareBits::default()
                } else {
                    prod.slice((pairs + k - 1) * n, n)
                };
                next_segs.push((new_g, new_p));
            }
            if segs.len() % 2 == 1 {
                next_segs.push(segs.pop().unwrap());
            }
            segs = next_segs;
        }

        // `lt = 0` when `b == 0`, `1` when `b >= limit_2w`, else `carry ^ 1`!
        let carry = &segs[0].0;
        let mut keep_mask = vec![0u128; wlen];
        let mut flip_or_one_mask = vec![0u128; wlen];
        for (j, &b) in bounds.iter().enumerate() {
            let bit = 1u128 << (j & 127);
            if b == 0 {
                // `0`: `keep = 0`, `xor = 0`
            } else if b >= limit_2w {
                // `1`: `keep = 0`, `xor = 1`
                flip_or_one_mask[j >> 7] |= bit;
            } else {
                // `carry ^ 1`: `keep = 1`, `xor = 1`
                keep_mask[j >> 7] |= bit;
                flip_or_one_mask[j >> 7] |= bit;
            }
        }
        let kept = self.and_public_packed(carry, &keep_mask);
        Ok(self.xor_public_packed(&kept, &flip_or_one_mask))
    }

    /// Sums `k >= 2` multi-dealer bit-sliced vectors into a single `out_width`-bit vector via
    /// 3-to-2 Carry-Save Adders + one final Sklansky adder.
    pub fn csa_sum_dealer_bits(
        &mut self,
        mut operands: Vec<Vec<PackedShareBits>>,
        out_width: usize,
    ) -> Result<Vec<PackedShareBits>, String> {
        assert!(!operands.is_empty());
        let n = operands[0][0].bit_len;
        let is_core = self.is_core();
        for op in &mut operands {
            while op.len() < out_width {
                op.push(PackedShareBits::zeros(n, is_core));
            }
            op.truncate(out_width);
        }
        if operands.len() == 1 {
            return Ok(operands.pop().unwrap());
        }
        while operands.len() > 2 {
            let triples = operands.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * out_width);
            let mut bc_vec = Vec::with_capacity(triples * out_width);
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                for bit in 0..out_width {
                    ac_vec.push(Self::xor_packed(&a[bit], &c[bit]));
                    bc_vec.push(Self::xor_packed(&b[bit], &c[bit]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let flat_prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;

            let mut next_ops = Vec::new();
            for t in 0..triples {
                let a = &operands[3 * t];
                let b = &operands[3 * t + 1];
                let c = &operands[3 * t + 2];
                let mut sum_vec = Vec::with_capacity(out_width);
                let mut carry_vec = vec![PackedShareBits::zeros(n, is_core); out_width];
                for bit in 0..out_width {
                    let ab = Self::xor_packed(&a[bit], &b[bit]);
                    sum_vec.push(Self::xor_packed(&ab, &c[bit]));
                    if bit + 1 < out_width {
                        let prod = flat_prod.slice((t * out_width + bit) * n, n);
                        carry_vec[bit + 1] = Self::xor_packed(&c[bit], &prod);
                    }
                }
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            for rem in (3 * triples)..operands.len() {
                next_ops.push(operands[rem].clone());
            }
            operands = next_ops;
        }
        let mut res = self.kogge_stone_add(&operands[0], &operands[1])?;
        res.truncate(out_width);
        Ok(res)
    }

    /// Reconstructs exact 24-bit secret-shared bits of $x \in [0, Q)$ from `num_dealers` ($\le 7$)
    /// 23-bit shares of $R = \sum_{d=0}^{k-1} r_d \pmod Q$ and public $\Delta = (x - R) \bmod Q$
    /// using our `8191 * H` Mersenne fold + Zero-Gate One-Hot Selection (`T05`).
    pub fn reconstruct_masked_mod_q_bits(
        &mut self,
        dealer_23bit_shares: Vec<Vec<PackedShareBits>>,
        delta_mod_q: &[u32],
    ) -> Result<Vec<PackedShareBits>, String> {
        let k = dealer_23bit_shares.len();
        assert!((2..=7).contains(&k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);

        let mut s_26 = self.csa_sum_dealer_bits(dealer_23bit_shares, 26)?;
        s_26.truncate(26);

        let h0 = &s_26[23];
        let h1 = &s_26[24];
        let h2 = &s_26[25];
        let nh0 = self.not_packed(h0);
        let nh1 = self.not_packed(h1);
        let nh2 = self.not_packed(h2);

        let r1_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&nh1, &nh2], is_core),
            &PackedShareBits::concat(&[&nh0, &nh1], is_core),
        )?;
        let not_or10 = r1_prod.slice(0, n);
        let not_or21 = r1_prod.slice(n, n);
        let or10 = self.not_packed(&not_or10);
        let or21 = self.not_packed(&not_or21);
        let h1_x_nh0 = Self::xor_packed(h1, &nh0);

        let r2_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&not_or10, &nh0, &h1_x_nh0, h2], is_core),
            &PackedShareBits::concat(&[&nh2, &or21, &or21, &or10], is_core),
        )?;
        let nonzero = self.not_packed(&r2_prod.slice(0, n));
        let m13 = r2_prod.slice(n, n);
        let m14 = r2_prod.slice(2 * n, n);
        let m15 = r2_prod.slice(3 * n, n);

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            Self::xor_packed(h1, h0),
            Self::xor_packed(h2, &or10),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero,
            m13,
            m14,
            m15,
        ];

        // Public-assisted 3-to-2 CSA folding `(s_26[0..23], 8191*H [16b], delta_mod_q [23b pub])`.
        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }
        let mut csa_ac = Vec::with_capacity(16);
        let mut csa_bc = Vec::with_capacity(16);
        for bit in 0..16 {
            csa_ac.push(self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]));
            csa_bc.push(self.xor_public_packed(&m_bits_16[bit], &pub_delta_planes[bit]));
        }
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_ac.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_bc.iter().collect();
        let csa_prod = self.and_batch_packed(
            &PackedShareBits::concat(&csa_lhs_refs, is_core),
            &PackedShareBits::concat(&csa_rhs_refs, is_core),
        )?;

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab = Self::xor_packed(&s_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab, &pub_delta_planes[bit]);
                let prod = csa_prod.slice(bit * n, n);
                carry_b[bit + 1] = self.xor_public_packed(&prod, &pub_delta_planes[bit]);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add(&sum_a, &carry_b)?;

        let par_z: Vec<PackedShareBits> = (0..25)
            .map(|b| PackedShareBits::concat(&[&z_25[b], &z_25[b]], is_core))
            .collect();
        let mut bounds_2q = Vec::with_capacity(2 * n);
        bounds_2q.resize(n, Q as u32);
        bounds_2q.resize(2 * n, 2 * (Q as u32));
        let lt_2q = self.kogge_stone_lt_public(&par_z, &bounds_2q)?;
        let ge_1 = self.not_packed(&lt_2q.slice(0, n));
        let ge_2 = self.not_packed(&lt_2q.slice(n, n));
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;
        let e1_x_e2 = Self::xor_packed(&e1, &e2);

        let mask_24 = (1u64 << 24) - 1;
        let c1_u32 = (((1u64 << 25) - (Q as u64)) & mask_24) as u32;
        let c2_u32 = (((1u64 << 25) - 2 * (Q as u64)) & mask_24) as u32;
        let zero_plane = PackedShareBits::zeros(n, is_core);
        let mut c_planes = Vec::with_capacity(24);
        for b in 0..24 {
            let b1 = ((c1_u32 >> b) & 1) != 0;
            let b2 = ((c2_u32 >> b) & 1) != 0;
            c_planes.push(match (b1, b2) {
                (false, false) => zero_plane.clone(),
                (true, false) => e1.clone(),
                (false, true) => e2.clone(),
                (true, true) => e1_x_e2.clone(),
            });
        }
        let mut out_24 = self.kogge_stone_add(&z_25[..24], &c_planes)?;
        out_24.truncate(24);
        Ok(out_24)
    }

    /// Evaluates `((R + deltas[i]) mod Q) < bounds[i]` across secret-shared 24-bit `R in [0, Q)`
    /// in **6 rounds** (`0` binary adders!).
    pub fn secret_shared_modular_interval_lt(
        &mut self,
        r_bits_24: &[PackedShareBits],
        deltas: &[u32],
        bounds: &[u32],
    ) -> Result<PackedShareBits, String> {
        let n = deltas.len();
        assert_eq!(n, bounds.len());
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u32 = Q as u32;

        let mut lo_bounds = Vec::with_capacity(n);
        let mut hi_bounds = Vec::with_capacity(n);
        let mut reg0_mask = vec![0u128; wlen];
        let mut reg1_mask = vec![0u128; wlen];
        let mut reg2_mask = vec![0u128; wlen];

        for (i, (&d, &b)) in deltas.iter().zip(bounds.iter()).enumerate() {
            let bit = 1u128 << (i & 127);
            if d == 0 {
                reg0_mask[i >> 7] |= bit;
                lo_bounds.push(0);
                hi_bounds.push(b);
            } else if d < b {
                reg1_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(b - d);
            } else {
                reg2_mask[i >> 7] |= bit;
                lo_bounds.push(q_u32 - d);
                hi_bounds.push(q_u32 + b - d);
            }
        }

        let par_r: Vec<PackedShareBits> = (0..24)
            .map(|b| PackedShareBits::concat(&[&r_bits_24[b], &r_bits_24[b]], is_core))
            .collect();
        let mut par_bounds = Vec::with_capacity(2 * n);
        par_bounds.extend_from_slice(&lo_bounds);
        par_bounds.extend_from_slice(&hi_bounds);
        let lt_both = self.kogge_stone_lt_public(&par_r, &par_bounds)?;
        let lt_lo = lt_both.slice(0, n);
        let lt_hi = lt_both.slice(n, n);

        // - `reg0`: `lt_hi`
        // - `reg1`: `1 ^ ((lt_hi ^ 1) & lt_lo)`
        // - `reg2`: `(lt_lo ^ 1) & lt_hi`
        let n_lt_hi = self.not_packed(&lt_hi);
        let n_lt_lo = self.not_packed(&lt_lo);
        let lhs = Self::xor_packed(
            &self.and_public_packed(&n_lt_hi, &reg1_mask),
            &self.and_public_packed(&n_lt_lo, &reg2_mask),
        );
        let rhs = Self::xor_packed(
            &self.and_public_packed(&lt_lo, &reg1_mask),
            &self.and_public_packed(&lt_hi, &reg2_mask),
        );
        let prod = self.and_batch_packed(&lhs, &rhs)?;
        let r12 = self.xor_public_packed(&prod, &reg1_mask);
        let r0 = self.and_public_packed(&lt_hi, &reg0_mask);
        Ok(Self::xor_packed(&r0, &r12))
    }

    /// Vectorized multi-tree AND reduction across `trees.len()` packed bit vectors in parallel.
    pub fn and_reduce_tree_multi(
        &mut self,
        trees: &[PackedShareBits],
    ) -> Result<PackedShareBits, String> {
        let is_core = self.is_core();
        let mut cur: Vec<PackedShareBits> = trees.to_vec();
        while cur.iter().any(|t| t.bit_len > 1) {
            let mut lhs_parts = Vec::new();
            let mut rhs_parts = Vec::new();
            for t in &cur {
                let half = t.bit_len / 2;
                if half > 0 {
                    lhs_parts.push(t.slice(0, half));
                    rhs_parts.push(t.slice(half, half));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = lhs_parts.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = rhs_parts.iter().collect();
            let prods = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut off = 0usize;
            for t in &mut cur {
                let half = t.bit_len / 2;
                if half == 0 {
                    continue;
                }
                let reduced = prods.slice(off, half);
                off += half;
                if t.bit_len % 2 == 1 {
                    let rem = t.slice(2 * half, 1);
                    *t = PackedShareBits::concat(&[&reduced, &rem], is_core);
                } else {
                    *t = reduced;
                }
            }
        }
        let refs: Vec<&PackedShareBits> = cur.iter().collect();
        Ok(PackedShareBits::concat(&refs, is_core))
    }

    /// Vectorized multi-slot `popcount(slots[s]) <= max_weight` in 1 Dadda/Wallace + Sklansky pass.
    pub fn popcount_le_public_multi(
        &mut self,
        slots: &[PackedShareBits],
        max_weight: u32,
    ) -> Result<PackedShareBits, String> {
        let num_slots = slots.len();
        if num_slots == 0 {
            return Ok(PackedShareBits::default());
        }
        let is_core = self.is_core();
        const WIDTH: usize = 12;
        let len0 = slots[0].bit_len;
        for s in slots {
            assert_eq!(s.bit_len, len0);
        }
        // Transpose across `num_slots`: each item in `cols[b]` is a `num_slots`-wide `PackedShareBits`!
        let mut cols: Vec<Vec<PackedShareBits>> = (0..WIDTH).map(|_| Vec::new()).collect();
        for bit_idx in 0..len0 {
            let wire = PackedShareBits::from_local_bits(num_slots, is_core, |s| {
                slots[s].get_local_bit(bit_idx) != 0
            });
            cols[0].push(wire);
        }

        while cols.iter().any(|c| c.len() > 2) {
            let mut ac = Vec::new();
            let mut bc = Vec::new();
            for col in cols.iter().take(WIDTH - 1) {
                let triples = col.len() / 3;
                for t in 0..triples {
                    ac.push(Self::xor_packed(&col[3 * t], &col[3 * t + 2]));
                    bc.push(Self::xor_packed(&col[3 * t + 1], &col[3 * t + 2]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc.iter().collect();
            let prods = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut next_cols: Vec<Vec<PackedShareBits>> = (0..WIDTH).map(|_| Vec::new()).collect();
            let mut off = 0usize;
            for b_idx in 0..WIDTH {
                let col = &cols[b_idx];
                let triples = if b_idx + 1 < WIDTH { col.len() / 3 } else { 0 };
                for t in 0..triples {
                    let a = &col[3 * t];
                    let b = &col[3 * t + 1];
                    let c = &col[3 * t + 2];
                    let ab = Self::xor_packed(a, b);
                    next_cols[b_idx].push(Self::xor_packed(&ab, c));
                    let p = prods.slice(off, num_slots);
                    off += num_slots;
                    next_cols[b_idx + 1].push(Self::xor_packed(c, &p));
                }
                for rem in &col[3 * triples..] {
                    next_cols[b_idx].push(rem.clone());
                }
            }
            cols = next_cols;
        }

        let zero_s = PackedShareBits::zeros(num_slots, is_core);
        let mut op_a = Vec::with_capacity(WIDTH);
        let mut op_b = Vec::with_capacity(WIDTH);
        for col in &cols {
            op_a.push(col.first().cloned().unwrap_or_else(|| zero_s.clone()));
            op_b.push(col.get(1).cloned().unwrap_or_else(|| zero_s.clone()));
        }
        let mut weight_bits = self.kogge_stone_add(&op_a, &op_b)?;
        weight_bits.truncate(WIDTH);
        self.kogge_stone_lt_public(&weight_bits, &vec![max_weight + 1; num_slots])
    }

    /// Joint dealerless offline sampling of exact 20-bit uniform FIPS 204 `ExpandMask` nonces `y`
    /// (`T03`, `T04`) + uniform $\mathbb{Z}_Q$ masks `[R_w]_f` paired with 26-bit `s_w_bits_26` (`T05`),
    /// using 32-byte Boolean PRSS input seeds + Vandermonde-batched $\mathbb{F}_Q$ DN triples (`11` RTTs).
    pub fn sample_offline_20bit_y_and_w_masks(
        &mut self,
        y_count: usize,
        w_count: usize,
        target_y_degree: usize,
    ) -> Result<
        (
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Zeroizing<Vec<i32>>,
            Vec<PackedShareBits>,
        ),
        String,
    > {
        let k = self.num_dealers;
        assert!((2..=7).contains(&k));
        let m = self.roster.len();
        let is_core = self.is_core();
        let carry_bits = 3 * y_count;
        let fq_dn_triples = (k - 1) * carry_bits;
        let fq_batch_out = (m - self.f).max(1);
        let fq_deal_chunk = fq_dn_triples.div_ceil(fq_batch_out);
        let fq_produced = fq_deal_chunk * fq_batch_out;
        let need_lift = target_y_degree > self.f;
        let range_20 = (2 * GAMMA1) as u32;
        let total_wires = y_count + w_count;

        let push_u24_slice = |dst: &mut Vec<u8>, vals: &[i32]| {
            for &v in vals {
                let c = mod_q(v as i64) as u32;
                dst.extend_from_slice(&c.to_le_bytes()[..3]);
            }
        };

        let mut out_deal: BTreeMap<NodeId, Vec<u8>> =
            self.roster.iter().map(|&id| (id, Vec::new())).collect();

        // Every actor deals `fq_deal_chunk` Vandermonde-batched `Fq` DN double-sharings!
        let dn_raw: Zeroizing<Vec<i32>> =
            Zeroizing::new((0..fq_deal_chunk).map(|_| self.rng.random_range(0..Q)).collect());
        let dn_f_sh = self.fq_ctx.share_vec(&dn_raw, self.f, &mut self.rng);
        let dn_2f_sh = self.fq_ctx.share_vec(&dn_raw, 2 * self.f, &mut self.rng);
        drop(dn_raw);
        for (p_idx, &tid) in self.roster.iter().enumerate() {
            let buf = out_deal.get_mut(&tid).unwrap();
            push_u24_slice(buf, &dn_f_sh[p_idx]);
            push_u24_slice(buf, &dn_2f_sh[p_idx]);
        }

        let mut sent_seeds: Vec<Zeroizing<[u8; 32]>> = Vec::with_capacity(if is_core { k } else { 0 });
        let mut my_joint_planes: Option<Vec<PackedShareBits>> = None;
        let mut my_uc_packed = PackedShareBits::zeros(carry_bits, is_core);

        if is_core {
            let mut ry_u32 = Zeroizing::new(Vec::with_capacity(y_count));
            let mut ry_i32 = Zeroizing::new(Vec::with_capacity(y_count));
            for _ in 0..y_count {
                let v = self.rng.random_range(0..range_20);
                ry_u32.push(v);
                ry_i32.push(v as i32);
            }
            let ry_fq_sh = self.fq_ctx.share_vec(&ry_i32, self.f, &mut self.rng);
            drop(ry_i32);

            let mut mw_u32 = Zeroizing::new(Vec::with_capacity(w_count));
            let mut mw_i32 = Zeroizing::new(Vec::with_capacity(w_count));
            for _ in 0..w_count {
                let v = self.rng.random_range(0..(Q as u32));
                mw_u32.push(v);
                mw_i32.push(v as i32);
            }
            let mw_fq_sh = self.fq_ctx.share_vec(&mw_i32, self.f, &mut self.rng);
            drop(mw_i32);

            let mut uc_i32 = Zeroizing::new(vec![0i32; carry_bits]);
            let uc_wlen = carry_bits.div_ceil(128);
            let mut uc_words = vec![0u128; uc_wlen];
            for i in 0..carry_bits {
                if self.rng.random::<bool>() {
                    uc_i32[i] = 1;
                    uc_words[i >> 7] |= 1u128 << (i & 127);
                }
            }
            my_uc_packed = PackedShareBits {
                words: uc_words,
                bit_len: carry_bits,
            };
            let uc_fq_sh = self.fq_ctx.share_vec(&uc_i32, self.f, &mut self.rng);
            drop(uc_i32);

            let lift_sh = if need_lift {
                let zeros = vec![0i32; y_count];
                Some(self.fq_ctx.share_vec(&zeros, target_y_degree, &mut self.rng))
            } else {
                None
            };

            let mut planes = Vec::with_capacity(26);
            for b in 0..26 {
                planes.push(PackedShareBits::from_local_bits(total_wires, true, |idx| {
                    if idx < y_count {
                        b < 20 && ((ry_u32[idx] >> b) & 1) != 0
                    } else {
                        b < 23 && ((mw_u32[idx - y_count] >> b) & 1) != 0
                    }
                }));
            }
            my_joint_planes = Some(planes);

            for (p_idx, &tid) in self.roster.iter().enumerate() {
                let buf = out_deal.get_mut(&tid).unwrap();
                push_u24_slice(buf, &ry_fq_sh[p_idx]);
                push_u24_slice(buf, &mw_fq_sh[p_idx]);
                push_u24_slice(buf, &uc_fq_sh[p_idx]);
                if let Some(ref ls) = lift_sh {
                    push_u24_slice(buf, &ls[p_idx]);
                }
                if p_idx < k {
                    if p_idx == self.my_idx {
                        sent_seeds.push(Zeroizing::new([0u8; 32]));
                    } else {
                        let s: [u8; 32] = self.rng.random();
                        buf.extend_from_slice(&s);
                        sent_seeds.push(Zeroizing::new(s));
                    }
                }
            }
        }

        let phase_d = self.next_phase();
        let in_deal = (self.exchange_fn)(phase_d, out_deal)?;

        let read_u24_vec = |src: &[u8], off: &mut usize, len: usize| -> Result<Vec<i32>, String> {
            let end = *off + 3 * len;
            if end > src.len() {
                return Err("TRUNCATED_U24_FQ_DEAL_SLICE".into());
            }
            let mut out = Vec::with_capacity(len);
            for chunk in src[*off..end].chunks_exact(3) {
                let v = (chunk[0] as i32) | ((chunk[1] as i32) << 8) | ((chunk[2] as i32) << 16);
                if v >= Q {
                    return Err("NON_CANONICAL_U24_FQ_SHARE".into());
                }
                out.push(v);
            }
            *off = end;
            Ok(out)
        };

        let mut dn_fq_f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut dn_fq_2f = Zeroizing::new(vec![0i32; fq_produced]);
        let mut ry_fq_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut rw_fq_sum = Zeroizing::new(vec![0i32; w_count]);
        let mut z_lift_sum = Zeroizing::new(vec![0i32; y_count]);
        let mut uc_fq_streams: Vec<Zeroizing<Vec<i32>>> = Vec::with_capacity(k);

        let seed_offset = 6 * fq_deal_chunk
            + 3 * y_count
            + 3 * w_count
            + 3 * carry_bits
            + if need_lift { 3 * y_count } else { 0 };

        for (p_idx, &pid) in self.roster.iter().enumerate() {
            let pkt = &in_deal[&pid];
            let mut off = 0usize;
            let df = read_u24_vec(pkt, &mut off, fq_deal_chunk)?;
            let d2f = read_u24_vec(pkt, &mut off, fq_deal_chunk)?;
            let x_pt = (p_idx + 1) as u64;
            for col in 0..fq_batch_out {
                let coeff = pow_mod_q(x_pt, col);
                let base = col * fq_deal_chunk;
                for i in 0..fq_deal_chunk {
                    dn_fq_f[base + i] = barrett_mod_q_u64(
                        (dn_fq_f[base + i] as u64) + coeff * (df[i] as u64),
                    );
                    dn_fq_2f[base + i] = barrett_mod_q_u64(
                        (dn_fq_2f[base + i] as u64) + coeff * (d2f[i] as u64),
                    );
                }
            }
            if p_idx < k {
                let ry_fq = read_u24_vec(pkt, &mut off, y_count)?;
                for (d, &s) in ry_fq_sum.iter_mut().zip(ry_fq.iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                let mw_fq = read_u24_vec(pkt, &mut off, w_count)?;
                for (d, &s) in rw_fq_sum.iter_mut().zip(mw_fq.iter()) {
                    *d = barrett_mod_q_u64(*d as u64 + s as u64);
                }
                let uc_fq = Zeroizing::new(read_u24_vec(pkt, &mut off, carry_bits)?);
                uc_fq_streams.push(uc_fq);
                if need_lift {
                    let lf = read_u24_vec(pkt, &mut off, y_count)?;
                    for (d, &s) in z_lift_sum.iter_mut().zip(lf.iter()) {
                        *d = barrett_mod_q_u64(*d as u64 + s as u64);
                    }
                }
            }
        }
        let mut joint_ops = self.expand_dealt_core_planes(
            my_joint_planes.as_deref(),
            &sent_seeds,
            &in_deal,
            26,
            total_wires,
            seed_offset,
        )?;
        drop(in_deal);

        // Execute CSA reduction AND the 3-layer `uc_fq_streams` arithmetic-XOR fold IN THE EXACT
        // SAME NETWORK ROUNDS (`0` extra RTTs for `uc_fq_streams`!)!
        let mut dn_fq_cursor = 0usize;
        let prep_fq_bcast = |streams: &[Zeroizing<Vec<i32>>], cursor: usize| -> (usize, Vec<u8>) {
            if streams.len() <= 1 {
                return (0, Vec::new());
            }
            let fq_pairs = streams.len() / 2;
            let fq_muls = fq_pairs * carry_bits;
            let mut bcast = Vec::with_capacity(3 * fq_muls);
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let r2f = &dn_fq_2f[cursor + p * carry_bits..cursor + (p + 1) * carry_bits];
                for i in 0..carry_bits {
                    let prod =
                        barrett_mod_q_u64((a[i] as u64) * (b[i] as u64) + (r2f[i] as u64)) as u32;
                    bcast.extend_from_slice(&prod.to_le_bytes()[..3]);
                }
            }
            (fq_muls, bcast)
        };
        let finish_fq_bcast = |fq_ctx: &FqShamirContext,
                               streams: &mut Vec<Zeroizing<Vec<i32>>>,
                               cursor: &mut usize,
                               fq_muls: usize,
                               rows: &[Vec<u8>]|
         -> Result<(), String> {
            if fq_muls == 0 {
                return Ok(());
            }
            let fq_pairs = fq_muls / carry_bits;
            let fq_rows: Vec<Vec<i32>> = rows
                .iter()
                .map(|r| {
                    let mut off = 0usize;
                    read_u24_vec(r, &mut off, fq_muls)
                })
                .collect::<Result<_, _>>()?;
            let opened_fq = fq_ctx.open_degree_2d(&fq_rows)?;
            let mut next_streams = Vec::with_capacity(fq_pairs + (streams.len() % 2));
            for p in 0..fq_pairs {
                let a = &streams[2 * p];
                let b = &streams[2 * p + 1];
                let rf = &dn_fq_f[*cursor + p * carry_bits..*cursor + (p + 1) * carry_bits];
                let om = &opened_fq[p * carry_bits..(p + 1) * carry_bits];
                let mut folded = Zeroizing::new(Vec::with_capacity(carry_bits));
                for i in 0..carry_bits {
                    let ab = mod_q(om[i] as i64 - rf[i] as i64);
                    folded.push(mod_q((a[i] as i64) + (b[i] as i64) - 2 * (ab as i64)));
                }
                next_streams.push(folded);
            }
            if streams.len() % 2 == 1 {
                next_streams.push(streams.pop().unwrap());
            }
            *streams = next_streams;
            *cursor += fq_muls;
            Ok(())
        };

        while joint_ops.len() > 2 {
            let triples = joint_ops.len() / 3;
            let mut ac_vec = Vec::with_capacity(triples * 26);
            let mut bc_vec = Vec::with_capacity(triples * 26);
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                for bit in 0..26 {
                    ac_vec.push(Self::xor_packed(&a[bit], &c[bit]));
                    bc_vec.push(Self::xor_packed(&b[bit], &c[bit]));
                }
            }
            let lhs_refs: Vec<&PackedShareBits> = ac_vec.iter().collect();
            let rhs_refs: Vec<&PackedShareBits> = bc_vec.iter().collect();
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_prod, fq_rows_raw) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
                &fq_bcast,
            )?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;

            let mut next_ops = Vec::new();
            for t in 0..triples {
                let a = &joint_ops[3 * t];
                let b = &joint_ops[3 * t + 1];
                let c = &joint_ops[3 * t + 2];
                let mut sum_vec = Vec::with_capacity(26);
                let mut carry_vec = vec![PackedShareBits::zeros(total_wires, is_core); 26];
                for bit in 0..26 {
                    let ab = Self::xor_packed(&a[bit], &b[bit]);
                    sum_vec.push(Self::xor_packed(&ab, &c[bit]));
                    if bit + 1 < 26 {
                        let prod = flat_prod.slice((t * 26 + bit) * total_wires, total_wires);
                        carry_vec[bit + 1] = Self::xor_packed(&c[bit], &prod);
                    }
                }
                next_ops.push(sum_vec);
                next_ops.push(carry_vec);
            }
            for rem in (3 * triples)..joint_ops.len() {
                next_ops.push(joint_ops[rem].clone());
            }
            joint_ops = next_ops;
        }

        // Final 26-bit Sklansky sum of `(joint_ops[0], joint_ops[1])`, piggybacking any remaining
        // `uc_fq_streams` fold onto the initial `g = a & b` round!
        let joint_sum_26 = if joint_ops.len() == 2 {
            let a_bits = &joint_ops[0];
            let b_bits = &joint_ops[1];
            let mut p_init = Vec::with_capacity(26);
            let mut a_refs = Vec::with_capacity(26);
            let mut b_refs = Vec::with_capacity(26);
            for i in 0..26 {
                p_init.push(Self::xor_packed(&a_bits[i], &b_bits[i]));
                a_refs.push(&a_bits[i]);
                b_refs.push(&b_bits[i]);
            }
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let (flat_g, fq_rows_raw) = self.and_batch_packed_with_bcast(
                &PackedShareBits::concat(&a_refs, is_core),
                &PackedShareBits::concat(&b_refs, is_core),
                &fq_bcast,
            )?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &fq_rows_raw,
            )?;
            let g: Vec<PackedShareBits> = (0..26)
                .map(|i| flat_g.slice(i * total_wires, total_wires))
                .collect();
            self.sklansky_finish_prefix_sum(&p_init, g)?
        } else {
            joint_ops.pop().unwrap()
        };

        while uc_fq_streams.len() > 1 {
            let (fq_muls, fq_bcast) = prep_fq_bcast(&uc_fq_streams, dn_fq_cursor);
            let rows = self.broadcast_vec(&fq_bcast)?;
            finish_fq_bcast(
                &self.fq_ctx,
                &mut uc_fq_streams,
                &mut dn_fq_cursor,
                fq_muls,
                &rows,
            )?;
        }
        let uc_fq_final = uc_fq_streams.pop().unwrap();

        // Open `e_carry = y_carry ^ U_c` (`7.5 KiB` bit-packed across `0..=f`)!
        let c0 = joint_sum_26[20].slice(0, y_count);
        let c1 = joint_sum_26[21].slice(0, y_count);
        let c2 = joint_sum_26[22].slice(0, y_count);
        let y_carry_packed = PackedShareBits::concat(&[&c0, &c1, &c2], is_core);
        let e_share_packed = Self::xor_packed(&y_carry_packed, &my_uc_packed);
        let e_words = carry_bits.div_ceil(128);
        let mut my_e_bytes = Vec::with_capacity(if is_core { 16 * e_words } else { 0 });
        if is_core {
            for &w in &e_share_packed.words {
                my_e_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_e: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, my_e_bytes.clone()))
            .collect();
        let phase_e = self.next_phase();
        let in_e = (self.exchange_fn)(phase_e, out_e)?;
        let mut e_open_words = vec![0u128; e_words];
        for &cid in self.roster.iter().take(k) {
            let pkt = &in_e[&cid];
            if pkt.len() != 16 * e_words {
                return Err("INVALID_PACKED_CARRY_B2A_OPEN_LEN".into());
            }
            for (w, chunk) in pkt.chunks_exact(16).enumerate() {
                e_open_words[w] ^= u128::from_le_bytes(chunk.try_into().unwrap());
            }
        }

        let shift_neg = mod_q(-(GAMMA1 - 1) as i64) as i64;
        let two20 = 1i64 << 20;
        let mut y_deg_f = Zeroizing::new(Vec::with_capacity(y_count));
        let mut y_deg_target = Zeroizing::new(Vec::with_capacity(y_count));
        for i in 0..y_count {
            let mut c_acc = 0i64;
            for b in 0..3 {
                let idx = b * y_count + i;
                let e = ((e_open_words[idx >> 7] >> (idx & 127)) & 1) as i64;
                let u = uc_fq_final[idx] as i64;
                let cb = mod_q(e + u - 2 * e * u) as i64;
                c_acc += cb << b;
            }
            let yf = mod_q((ry_fq_sum[i] as i64) - two20 * c_acc + shift_neg);
            let yt = if need_lift {
                mod_q(yf as i64 + z_lift_sum[i] as i64)
            } else {
                yf
            };
            y_deg_f.push(yf);
            y_deg_target.push(yt);
        }

        let s_w_bits_26: Vec<PackedShareBits> = (0..26)
            .map(|b| joint_sum_26[b].slice(y_count, w_count))
            .collect();
        Ok((y_deg_f, y_deg_target, rw_fq_sum, s_w_bits_26))
    }

    /// Reconstructs ONLY the 4 secret-shared `w_1` bit-planes `HighBits((S_w + \Delta_w) \bmod Q, 2*\Gamma_2)`
    /// via `8191 * H` Mersenne fold + Zero-Gate One-Hot `K_m` selection + 10-bit Sklansky carry fold
    /// (`435` bit-sliced ANDs/wire, leaking **0.0 bits** of `w_0`, `T05`).
    pub fn reconstruct_sum_high_bits_mod_q(
        &mut self,
        s_w_bits_26: &[PackedShareBits],
        max_wrap_k: usize,
        delta_mod_q: &[u32],
    ) -> Result<[PackedShareBits; 4], String> {
        assert_eq!(s_w_bits_26.len(), 26);
        assert!((2..=7).contains(&max_wrap_k));
        let n = delta_mod_q.len();
        let is_core = self.is_core();
        let wlen = n.div_ceil(128);
        let q_u64 = Q as u64;
        let g2_m1 = (GAMMA2 - 1) as u64;

        // 1. `2^{23} \equiv 8191 \pmod Q`: fold `S_w = L + 2^{23} H` (`H \in [0, 6]`) into
        //    16-bit `8191 * H` (`6` bit-sliced ANDs/wire).
        let h0 = &s_w_bits_26[23];
        let h1 = &s_w_bits_26[24];
        let h2 = &s_w_bits_26[25];
        let nh0 = self.not_packed(h0);
        let nh1 = self.not_packed(h1);
        let nh2 = self.not_packed(h2);

        let r1_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&nh1, &nh2], is_core),
            &PackedShareBits::concat(&[&nh0, &nh1], is_core),
        )?;
        let not_or10 = r1_prod.slice(0, n);
        let not_or21 = r1_prod.slice(n, n);
        let or10 = self.not_packed(&not_or10);
        let or21 = self.not_packed(&not_or21);
        let h1_x_nh0 = Self::xor_packed(h1, &nh0);

        let r2_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&not_or10, &nh0, &h1_x_nh0, h2], is_core),
            &PackedShareBits::concat(&[&nh2, &or21, &or21, &or10], is_core),
        )?;
        let nonzero = self.not_packed(&r2_prod.slice(0, n));
        let m13 = r2_prod.slice(n, n);
        let m14 = r2_prod.slice(2 * n, n);
        let m15 = r2_prod.slice(3 * n, n);

        let m_bits_16: [PackedShareBits; 16] = [
            h0.clone(),
            Self::xor_packed(h1, h0),
            Self::xor_packed(h2, &or10),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero.clone(),
            nonzero,
            m13,
            m14,
            m15,
        ];

        // 2. Public-assisted 3-to-2 CSA + 24-bit Sklansky adder -> `Z = L + 8191*H + \Delta_w`
        //    (`Z \in [0, 16_826_360] \subset [0, 3Q)`).
        let mut pub_delta_planes = vec![vec![0u128; wlen]; 23];
        for (i, &d) in delta_mod_q.iter().enumerate() {
            let bit = 1u128 << (i & 127);
            for b in 0..23 {
                if ((d >> b) & 1) != 0 {
                    pub_delta_planes[b][i >> 7] |= bit;
                }
            }
        }
        let mut csa_ac = Vec::with_capacity(16);
        let mut csa_bc = Vec::with_capacity(16);
        for bit in 0..16 {
            csa_ac.push(self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]));
            csa_bc.push(self.xor_public_packed(&m_bits_16[bit], &pub_delta_planes[bit]));
        }
        let csa_lhs_refs: Vec<&PackedShareBits> = csa_ac.iter().collect();
        let csa_rhs_refs: Vec<&PackedShareBits> = csa_bc.iter().collect();
        let csa_prod = self.and_batch_packed(
            &PackedShareBits::concat(&csa_lhs_refs, is_core),
            &PackedShareBits::concat(&csa_rhs_refs, is_core),
        )?;

        let mut sum_a = vec![PackedShareBits::zeros(n, is_core); 24];
        let mut carry_b = vec![PackedShareBits::zeros(n, is_core); 24];
        for bit in 0..23 {
            if bit < 16 {
                let ab = Self::xor_packed(&s_w_bits_26[bit], &m_bits_16[bit]);
                sum_a[bit] = self.xor_public_packed(&ab, &pub_delta_planes[bit]);
                let prod = csa_prod.slice(bit * n, n);
                carry_b[bit + 1] = self.xor_public_packed(&prod, &pub_delta_planes[bit]);
            } else {
                sum_a[bit] = self.xor_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
                carry_b[bit + 1] = self.and_public_packed(&s_w_bits_26[bit], &pub_delta_planes[bit]);
            }
        }
        let z_25 = self.kogge_stone_add(&sum_a, &carry_b)?;

        // 3. Two parallel 25-bit comparators (`Z < Q`, `Z < 2Q`) + Zero-Gate One-Hot `K_m` planes
        //    yielding `u = ((Z - m*Q) + (\Gamma_2 - 1)) \in [261_887, 8_642_303] \subset [0, 2^{24})`.
        let par_z: Vec<PackedShareBits> = (0..25)
            .map(|b| PackedShareBits::concat(&[&z_25[b], &z_25[b]], is_core))
            .collect();
        let mut bounds_2q = Vec::with_capacity(2 * n);
        bounds_2q.resize(n, Q as u32);
        bounds_2q.resize(2 * n, 2 * (Q as u32));
        let lt_2q = self.kogge_stone_lt_public(&par_z, &bounds_2q)?;
        let ge_1 = self.not_packed(&lt_2q.slice(0, n));
        let ge_2 = self.not_packed(&lt_2q.slice(n, n));
        let e1 = Self::xor_packed(&ge_1, &ge_2);
        let e2 = ge_2;
        let e1_x_e2 = Self::xor_packed(&e1, &e2);

        let mask_24 = (1u64 << 24) - 1;
        let k0_u32 = (g2_m1 & mask_24) as u32;
        let k1_u32 = (((1u64 << 25) + g2_m1 - q_u64) & mask_24) as u32;
        let k2_u32 = (((1u64 << 25) + g2_m1 - 2 * q_u64) & mask_24) as u32;
        let zero_plane = PackedShareBits::zeros(n, is_core);
        let mut km_planes = Vec::with_capacity(24);
        for b in 0..24 {
            let k0_b = ((k0_u32 >> b) & 1) != 0;
            let d1_b = (((k0_u32 ^ k1_u32) >> b) & 1) != 0;
            let d2_b = (((k0_u32 ^ k2_u32) >> b) & 1) != 0;
            let base = match (d1_b, d2_b) {
                (false, false) => zero_plane.clone(),
                (true, false) => e1.clone(),
                (false, true) => e2.clone(),
                (true, true) => e1_x_e2.clone(),
            };
            km_planes.push(if k0_b { self.not_packed(&base) } else { base });
        }
        let u_25 = self.kogge_stone_add(&z_25[..24], &km_planes)?;
        let u_hi = &u_25[9..24];

        let zero_p = PackedShareBits::zeros(n, is_core);
        let mut p_init = Vec::with_capacity(10);
        let mut a_parts = Vec::with_capacity(11);
        let mut b_parts = Vec::with_capacity(11);
        for bit in 0..10 {
            let hb = if bit < 5 { &u_hi[10 + bit] } else { &zero_p };
            if bit == 0 {
                let xh = Self::xor_packed(&u_hi[0], hb);
                p_init.push(self.not_packed(&xh));
                a_parts.push(self.not_packed(&u_hi[0]));
                b_parts.push(self.not_packed(hb));
            } else {
                p_init.push(Self::xor_packed(&u_hi[bit], hb));
                a_parts.push(u_hi[bit].clone());
                b_parts.push(hb.clone());
            }
        }
        a_parts.push(u_hi[10].clone());
        b_parts.push(u_hi[11].clone());
        let a_refs: Vec<&PackedShareBits> = a_parts.iter().collect();
        let b_refs: Vec<&PackedShareBits> = b_parts.iter().collect();
        let flat_g0 = self.and_batch_packed(
            &PackedShareBits::concat(&a_refs, is_core),
            &PackedShareBits::concat(&b_refs, is_core),
        )?;
        let mut g: Vec<PackedShareBits> = (0..10)
            .map(|bit| {
                let s = flat_g0.slice(bit * n, n);
                if bit == 0 {
                    self.not_packed(&s)
                } else {
                    s
                }
            })
            .collect();
        let h01 = flat_g0.slice(10 * n, n);
        let mut p = p_init;
        let mut h012 = PackedShareBits::zeros(n, is_core);

        let mut step = 1usize;
        while step < 10 {
            let mut g_ops = Vec::new();
            let mut p_ops = Vec::new();
            for i in 0..10 {
                if (i & step) != 0 {
                    let src = (i & !(step - 1)) - 1;
                    let reaches_zero = (i & !(2 * step - 1)) == 0;
                    g_ops.push((i, src));
                    if !reaches_zero {
                        p_ops.push((i, src));
                    }
                }
            }
            let extra = usize::from(step == 1);
            let mut lhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            let mut rhs_refs = Vec::with_capacity(g_ops.len() + p_ops.len() + extra);
            for &(i, src) in &g_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&g[src]);
            }
            for &(i, src) in &p_ops {
                lhs_refs.push(&p[i]);
                rhs_refs.push(&p[src]);
            }
            if step == 1 {
                lhs_refs.push(&h01);
                rhs_refs.push(&u_hi[12]);
            }
            let prod = self.and_batch_packed(
                &PackedShareBits::concat(&lhs_refs, is_core),
                &PackedShareBits::concat(&rhs_refs, is_core),
            )?;
            let mut off = 0usize;
            for &(i, _) in &g_ops {
                let pg = prod.slice(off, n);
                g[i] = Self::xor_packed(&g[i], &pg);
                off += n;
            }
            for &(i, _) in &p_ops {
                p[i] = prod.slice(off, n);
                off += n;
            }
            if step == 1 {
                h012 = prod.slice(off, n);
            }
            step <<= 1;
        }
        let carry = &g[9];

        let c_prod = self.and_batch_packed(
            &PackedShareBits::concat(&[&u_hi[10], &h01, &h012], is_core),
            &PackedShareBits::concat(&[carry, carry, carry], is_core),
        )?;

        Ok([
            Self::xor_packed(&u_hi[10], carry),
            Self::xor_packed(&u_hi[11], &c_prod.slice(0, n)),
            Self::xor_packed(&u_hi[12], &c_prod.slice(n, n)),
            Self::xor_packed(&u_hi[13], &c_prod.slice(2 * n, n)),
        ])
    }

    /// Cross-Party Hardware `GF(2^128)` SPDZ MAC Authentication + Commit-and-Open Sacrifice Gate (`T06`).
    ///
    /// Authenticates `128`-bit packed additive shares directly in `GF(2^128)` under global secret
    /// key $\alpha = \bigoplus_{j=0}^{m-1} \alpha_j$, commits and opens every party's MAC residual
    /// $\sigma_i$, and verifies $\bigoplus_{j=0}^{m-1} \sigma_j == 0$ BEFORE returning `opened_bits`!
    pub fn authenticate_and_open_bits_with_spdz_mac(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        bits_packed: &PackedShareBits,
        corrupt_local_mac_tag: bool,
    ) -> Result<Vec<u8>, String> {
        Ok(self
            .authenticate_and_open_bits_with_spdz_mac_and_piggyback(
                session_id,
                context_tag,
                bits_packed,
                corrupt_local_mac_tag,
                |_| Ok(Vec::new()),
            )?
            .0)
    }

    /// Same Cross-Party Hardware `GF(2^128)` SPDZ MAC Commitment-and-Open Gate as
    /// [`Self::authenticate_and_open_bits_with_spdz_mac`], piggybacking a final-round payload
    /// (such as a quorum manifest freeze signature) onto the `sigma_i` reveal round and returning
    /// `(opened_bits, peer_payloads)` ONLY after verifying $\bigoplus_{j=0}^{m-1} \sigma_j == 0$!
    pub fn authenticate_and_open_bits_with_spdz_mac_and_piggyback<FPiggy>(
        &mut self,
        session_id: [u8; 32],
        context_tag: u64,
        bits_packed: &PackedShareBits,
        corrupt_local_mac_tag: bool,
        piggyback_fn: FPiggy,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), String>
    where
        FPiggy: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
    {
        let k_len = bits_packed.bit_len;
        if k_len == 0 {
            return Ok((Vec::new(), Vec::new()));
        }
        let m = self.roster.len();
        let is_core = self.is_core();
        let word_count = k_len.div_ceil(128);

        let my_coin: [u8; 32] = self.rng.random();
        let my_coin_commit: [u8; 32] = {
            let mut h = Sha3_256::new();
            h.update(b"QTN-SPDZ-COIN-COMMIT-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.my_id.to_be_bytes());
            h.update(my_coin);
            h.finalize().into()
        };

        let poly_s_len = self.f + 1;
        let poly_z_len = 2 * self.f + 1;
        let mut flat_s_f =
            Zeroizing::new(vec![0u128; if is_core { word_count * poly_s_len } else { 0 }]);
        if is_core {
            for (w, &sw) in bits_packed.words.iter().enumerate() {
                let base = w * poly_s_len;
                flat_s_f[base] = sw;
                for c in 1..poly_s_len {
                    flat_s_f[base + c] = self.rng.random();
                }
            }
        }
        let mut flat_z_2f = Zeroizing::new(vec![
            0u128;
            if self.my_idx < self.num_dealers {
                word_count * poly_z_len
            } else {
                0
            }
        ]);
        if self.my_idx < self.num_dealers {
            for w in 0..word_count {
                let base = w * poly_z_len;
                for c in 1..poly_z_len {
                    flat_z_2f[base + c] = self.rng.random();
                }
            }
        }

        let pkt_cap = 32
            + (if is_core { 32 * word_count } else { 0 })
            + (if self.my_idx < self.num_dealers {
                16 * word_count
            } else {
                0
            });
        let mut outbound_auth: BTreeMap<NodeId, Vec<u8>> = self
            .roster
            .iter()
            .map(|&id| (id, Vec::with_capacity(pkt_cap)))
            .collect();

        for &target_id in self.roster {
            let x = target_id as u128;
            let buf = outbound_auth.get_mut(&target_id).unwrap();
            buf.extend_from_slice(&my_coin_commit);
            if is_core {
                for &sw in &bits_packed.words {
                    buf.extend_from_slice(&sw.to_le_bytes());
                }
                for w in 0..word_count {
                    let pf = &flat_s_f[w * poly_s_len..(w + 1) * poly_s_len];
                    buf.extend_from_slice(&gf128_eval_poly(pf, x).to_le_bytes());
                }
            }
            if self.my_idx < self.num_dealers {
                for w in 0..word_count {
                    let pz = &flat_z_2f[w * poly_z_len..(w + 1) * poly_z_len];
                    buf.extend_from_slice(&gf128_eval_poly(pz, x).to_le_bytes());
                }
            }
        }
        drop(flat_s_f);
        drop(flat_z_2f);

        let phase_a = self.next_phase();
        let inbound_a = (self.exchange_fn)(phase_a, outbound_auth)?;
        let mut peer_coin_commits = vec![[0u8; 32]; m];
        let mut opened_words = vec![0u128; word_count];
        let mut b_f_gf128 = Zeroizing::new(vec![0u128; word_count]);
        let mut z_2f_gf128 = Zeroizing::new(vec![0u128; word_count]);

        for (p_idx, &peer_id) in self.roster.iter().enumerate() {
            let pkt = &inbound_a[&peer_id];
            let p_core = p_idx <= self.f;
            let expected = 32
                + (if p_core { 32 * word_count } else { 0 })
                + (if p_idx < self.num_dealers {
                    16 * word_count
                } else {
                    0
                });
            if pkt.len() != expected {
                return Err("INVALID_SPDZ_AUTH_PACKET_LEN".into());
            }
            peer_coin_commits[p_idx].copy_from_slice(&pkt[0..32]);
            let mut off = 32usize;
            if p_core {
                for dst in opened_words.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
                for dst in b_f_gf128.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
            }
            if p_idx < self.num_dealers {
                for dst in z_2f_gf128.iter_mut() {
                    let v = u128::from_le_bytes(pkt[off..off + 16].try_into().unwrap());
                    *dst ^= v;
                    off += 16;
                }
            }
        }
        if let Some(last) = opened_words.last() {
            if (*last & !tail_mask(k_len)) != 0 {
                return Err("SPDZ_OPENED_NON_ZERO_TAIL_BITS".into());
            }
        }

        let mut gamma_i = Zeroizing::new(vec![0u128; word_count]);
        for w in 0..word_count {
            let prod_2f = gf2_128_mul(b_f_gf128[w], *self.alpha_f_share) ^ z_2f_gf128[w];
            gamma_i[w] = gf2_128_mul(self.lambda_2f_zero_gf128, prod_2f);
        }
        if corrupt_local_mac_tag {
            gamma_i[0] ^= 1u128;
        }

        let coin_rows = self.broadcast_vec(&my_coin)?;
        let mut joint_seed_hasher = Sha3_256::new();
        joint_seed_hasher.update(b"QTN-SPDZ-CHALLENGE-V3|");
        joint_seed_hasher.update(session_id);
        joint_seed_hasher.update(context_tag.to_be_bytes());
        for (p_idx, coin_p) in coin_rows.iter().enumerate() {
            let mut h = Sha3_256::new();
            h.update(b"QTN-SPDZ-COIN-COMMIT-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.roster[p_idx].to_be_bytes());
            h.update(coin_p);
            let actual_com: [u8; 32] = h.finalize().into();
            if actual_com != peer_coin_commits[p_idx] {
                return Err("SPDZ_COIN_COMMITMENT_MISMATCH".into());
            }
            joint_seed_hasher.update(coin_p);
        }

        let mut chi_rng = ChaCha20Rng::from_seed(joint_seed_hasher.finalize().into());
        let mut v_comb = 0u128;
        let mut gamma_comb = 0u128;
        for w in 0..word_count {
            let chi: u128 = chi_rng.random::<u128>() | 1;
            v_comb ^= gf2_128_mul(opened_words[w], chi);
            gamma_comb ^= gf2_128_mul(gamma_i[w], chi);
        }
        let sigma_i = gamma_comb ^ gf2_128_mul(*self.alpha_additive_share, v_comb);
        let sigma_commit_i: [u8; 32] = {
            let mut h = Sha3_256::new();
            h.update(b"QTN-SPDZ-MAC-SIGMA-COMMIT-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.my_id.to_be_bytes());
            h.update(sigma_i.to_le_bytes());
            h.finalize().into()
        };
        let peer_sigma_commits = self.broadcast_vec(&sigma_commit_i)?;

        let mut candidate_opened_bits = Vec::with_capacity(k_len);
        for idx in 0..k_len {
            candidate_opened_bits.push(((opened_words[idx >> 7] >> (idx & 127)) & 1) as u8);
        }
        let extra_out = piggyback_fn(&candidate_opened_bits)?;
        let mut final_pkt = Vec::with_capacity(16 + extra_out.len());
        final_pkt.extend_from_slice(&sigma_i.to_le_bytes());
        final_pkt.extend_from_slice(&extra_out);

        let peer_sigmas = self.broadcast_vec(&final_pkt)?;
        let mut total_sigma = 0u128;
        let mut peer_extras = Vec::with_capacity(m);
        for (p_idx, raw_pkt) in peer_sigmas.iter().enumerate() {
            let sj = u128::from_le_bytes(raw_pkt[0..16].try_into().unwrap());
            let mut h = Sha3_256::new();
            h.update(b"QTN-SPDZ-MAC-SIGMA-COMMIT-V3|");
            h.update(session_id);
            h.update(context_tag.to_be_bytes());
            h.update(self.roster[p_idx].to_be_bytes());
            h.update(sj.to_le_bytes());
            let expected_com: [u8; 32] = h.finalize().into();
            if expected_com.as_slice() != peer_sigma_commits[p_idx].as_slice() {
                return Err("PRE_OPEN_GF128_MAC_COMMITMENT_MISMATCH".into());
            }
            total_sigma ^= sj;
            peer_extras.push(raw_pkt[16..].to_vec());
        }
        if total_sigma != 0 {
            candidate_opened_bits.zeroize();
            return Err("PRE_OPEN_GF128_MAC_SACRIFICE_FAILED".into());
        }

        Ok((candidate_opened_bits, peer_extras))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead_channel::{
        finalize_handshake_half, initiate_handshake_half, AeadRoundFrame, MpcAeadHandshakeMsg,
        MpcPeerPrivateIdentity,
    };
    use qtn_core::ring::decompose;
    use std::sync::mpsc;

    #[test]
    fn aead_bitsliced_engine_reconstructs_mod_q_highbits_and_rejects_mac_corruption() {
        let roster = [3u32, 8, 15, 24, 39];
        let m = roster.len();
        let session_id = [0x5Au8; 32];
        let mut rng = os_seeded_rng();
        let mut privs = BTreeMap::new();
        let mut pubs = BTreeMap::new();
        for &id in &roster {
            let ident = MpcPeerPrivateIdentity::generate_random(id, &mut rng);
            pubs.insert(id, ident.public_identity());
            privs.insert(id, ident);
        }

        let run_case = |corrupt_mac_node: Option<NodeId>| -> Result<Vec<Vec<u8>>, String> {
            let mut hs_txs = BTreeMap::new();
            let mut hs_rxs = BTreeMap::new();
            let mut ftxs = BTreeMap::new();
            let mut frxs = BTreeMap::new();
            for &a in &roster {
                for &b in &roster {
                    if a == b {
                        continue;
                    }
                    let (htx, hrx) = mpsc::channel::<MpcAeadHandshakeMsg>();
                    hs_txs.insert((a, b), htx);
                    hs_rxs.insert((a, b), hrx);
                    let (ftx, frx) = mpsc::channel::<AeadRoundFrame>();
                    ftxs.insert((a, b), ftx);
                    frxs.insert((a, b), frx);
                }
            }
            let test_vals: [u32; 10] = [
                0,
                1,
                (GAMMA2 - 1) as u32,
                GAMMA2 as u32,
                (GAMMA2 + 1) as u32,
                (3 * GAMMA2) as u32,
                (3 * GAMMA2 + 1) as u32,
                (Q - 1 - GAMMA2) as u32,
                (Q - GAMMA2) as u32,
                (Q - 1) as u32,
            ];
            let pubs_ref = &pubs;
            let privs_ref = &privs;
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(m);
                for &my_id in &roster {
                    let local = &privs_ref[&my_id];
                    let mut my_htx = BTreeMap::new();
                    let mut my_hrx = BTreeMap::new();
                    let mut my_ftx = BTreeMap::new();
                    let mut my_frx = BTreeMap::new();
                    for &peer in &roster {
                        if peer == my_id {
                            continue;
                        }
                        my_htx.insert(peer, hs_txs.remove(&(my_id, peer)).unwrap());
                        my_hrx.insert(peer, hs_rxs.remove(&(peer, my_id)).unwrap());
                        my_ftx.insert(peer, ftxs.remove(&(my_id, peer)).unwrap());
                        my_frx.insert(peer, frxs.remove(&(peer, my_id)).unwrap());
                    }
                    handles.push(scope.spawn(move || -> Result<Vec<u8>, String> {
                        let mut pend = BTreeMap::new();
                        for &peer in &roster {
                            if peer == my_id {
                                continue;
                            }
                            let (msg, p) = initiate_handshake_half(
                                "qtn-circuit-test",
                                1,
                                session_id,
                                local,
                                &pubs_ref[&peer],
                            )?;
                            my_htx[&peer].send(msg).unwrap();
                            pend.insert(peer, p);
                        }
                        let mut links = BTreeMap::new();
                        for &peer in &roster {
                            if peer == my_id {
                                continue;
                            }
                            let inc = my_hrx[&peer].recv().unwrap();
                            let l = finalize_handshake_half(
                                pend.remove(&peer).unwrap(),
                                local,
                                &pubs_ref[&peer],
                                &inc,
                            )?;
                            links.insert(peer, l);
                        }
                        let mut rno = 10u64;
                        let ex = |phase: u8,
                                  per_peer: BTreeMap<NodeId, Vec<u8>>|
                         -> Result<BTreeMap<NodeId, Zeroizing<Vec<u8>>>, String> {
                            rno += 1;
                            let mut out = BTreeMap::new();
                            for (target, bytes) in per_peer {
                                if target == my_id {
                                    out.insert(my_id, Zeroizing::new(bytes));
                                    continue;
                                }
                                let frame = links
                                    .get_mut(&target)
                                    .unwrap()
                                    .seal_round_frame(rno, 21, phase, &bytes)?;
                                my_ftx[&target].send(frame).map_err(|_| "SEND_ERR")?;
                            }
                            for &peer in &roster {
                                if peer == my_id {
                                    continue;
                                }
                                let frame = my_frx[&peer].recv().map_err(|_| "RECV_ERR")?;
                                let pt = links
                                    .get_mut(&peer)
                                    .unwrap()
                                    .open_round_frame(rno, 21, phase, &frame)?;
                                out.insert(peer, pt);
                            }
                            Ok(out)
                        };

                        let mut eng =
                            AeadActorMpcEngine::bootstrap(my_id, &roster, 2, 32_768, ex)?;
                        let n = test_vals.len();
                        let (my_m, dealer_23) = eng.deal_online_23bit_masks(n)?;
                        let mut my_delta_sh: Vec<u8> = Vec::with_capacity(4 * n);
                        for (i, &tv) in test_vals.iter().enumerate() {
                            let mut v = if eng.my_idx == 0 { tv as i64 } else { 0 };
                            if eng.is_core() {
                                v -= my_m[i] as i64;
                            }
                            my_delta_sh.extend_from_slice(&mod_q(v).to_le_bytes());
                        }
                        let delta_rows = eng.broadcast_vec(&my_delta_sh)?;
                        let mut delta_open = vec![0u32; n];
                        for row in &delta_rows {
                            for (i, c) in row.chunks_exact(4).enumerate() {
                                let v = i32::from_le_bytes(c.try_into().unwrap());
                                delta_open[i] = mod_q(delta_open[i] as i64 + v as i64) as u32;
                            }
                        }

                        // Verify BOTH `reconstruct_masked_mod_q_bits` AND `reconstruct_sum_high_bits_mod_q`!
                        let s_26 = eng.csa_sum_dealer_bits(dealer_23.clone(), 26)?;
                        let hb = eng.reconstruct_sum_high_bits_mod_q(
                            &s_26,
                            eng.num_dealers,
                            &delta_open,
                        )?;
                        let x_24 = eng.reconstruct_masked_mod_q_bits(dealer_23, &delta_open)?;
                        let is_core = eng.is_core();
                        let mut refs: Vec<&PackedShareBits> = vec![&hb[0], &hb[1], &hb[2], &hb[3]];
                        for p in &x_24 {
                            refs.push(p);
                        }
                        let all_packed = PackedShareBits::concat(&refs, is_core);
                        let opened = eng.authenticate_and_open_bits_with_spdz_mac(
                            session_id,
                            1,
                            &all_packed,
                            corrupt_mac_node == Some(my_id),
                        )?;
                        for j in 0..n {
                            let mut rec_x = 0u32;
                            for b in 0..24 {
                                rec_x |= (opened[(4 + b) * n + j] as u32) << b;
                            }
                            assert_eq!(rec_x, test_vals[j], "reconstruct_masked_mod_q_bits idx {j}");
                        }
                        let mut w1 = vec![0u8; n];
                        for b in 0..4 {
                            for j in 0..n {
                                w1[j] |= opened[b * n + j] << b;
                            }
                        }
                        Ok(w1)
                    }));
                }
                let mut outs = Vec::with_capacity(m);
                for h in handles {
                    outs.push(h.join().unwrap()?);
                }
                Ok(outs)
            })
        };

        let expected: Vec<u8> = [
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
        ]
        .into_iter()
        .map(|x| decompose(x).0 as u8)
        .collect();

        let honest_outs = run_case(None).expect("honest distributed HighBits + SPDZ MAC");
        for out in &honest_outs {
            assert_eq!(out, &expected);
        }

        let err = run_case(Some(24)).expect_err("corrupted SPDZ MAC tag MUST fail before open");
        assert!(
            err.contains("PRE_OPEN_GF128_MAC_SACRIFICE_FAILED"),
            "unexpected MAC failure error: {err}"
        );
    }
}
