//! Exact FIPS 204 `ML-DSA-65` polynomial ring `R_q = Z_q[X]/(X^256 + 1)`, NTT,
//! bit-packing, high/low bit decomposition, full-rank matrix expansion, and
//! constant-time / zeroize utility helpers.

use rand::rngs::SysRng;
use rand::{SeedableRng, TryRng};
use rand_chacha::ChaCha20Rng;
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::Zeroize;

pub const Q: i32 = 8_380_417;
pub const ZETA: i32 = 1753;
pub const D: usize = 13;
pub const K: usize = 6;
pub const L: usize = 5;
pub const ETA: i32 = 4;
pub const TAU: usize = 49;
pub const BETA: i32 = 196; // TAU * ETA = 49 * 4
pub const GAMMA1: i32 = 1 << 19; // 524,288
pub const GAMMA2: i32 = (Q - 1) / 32; // 261,888
pub const OMEGA: usize = 55;

pub const PK_BYTES: usize = 1952;
pub const SIG_BYTES: usize = 3309;
pub const W1_BYTES: usize = 768; // 6 * 128 bytes (4 bits per coeff)
pub const CTILDE_BYTES: usize = 48;

/// Reads 32 bytes directly from the OS kernel CSPRNG (`SysRng` / `getrandom`), bypassing
/// user-space `ThreadRng` buffers so fork / VM snapshot clones cannot reuse buffered entropy.
fn fill_os_entropy(dst: &mut [u8; 32]) {
    SysRng
        .try_fill_bytes(dst)
        .expect("OS CSPRNG (SysRng) failure");
}

/// Seeds a fresh `ChaCha20Rng` from the operating system CSPRNG (`getrandom`).
pub fn os_seeded_rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    fill_os_entropy(&mut seed);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

fn absorb_len_prefixed(h: &mut Shake256, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_be_bytes());
    h.update(bytes);
}

/// Derives an independent, domain-separated 32-byte sub-seed from a long-term master seed:
/// `SHAKE256("QTN-GENESIS-SUBSEED-V1|" || len(label) || label || master)`.
///
/// Every deterministic genesis key component (Root/ICA DKG, mirror witnesses, fast-plane BFT keys,
/// `PQ-vetKD` DKG, coordinator identity, sponsor keys, MAC keys) consumes its OWN sub-seed, so the
/// key material of one component never depends on how many RNG words another component consumed
/// (e.g. rejection-sampling retries inside a signing ceremony).
pub fn derive_subseed(master: &[u8; 32], label: &str) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(b"QTN-GENESIS-SUBSEED-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    h.update(master);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

/// Deterministic `ChaCha20Rng` seeded from [`derive_subseed`] (for key generation ONLY — never
/// use a deterministic stream for signing nonces; see [`hedged_rng`]).
pub fn subseed_rng(master: &[u8; 32], label: &str) -> ChaCha20Rng {
    let mut seed = derive_subseed(master, label);
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

static HEDGED_RNG_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Hedged nonce RNG for every signing / pre-signature ceremony:
/// `SHAKE256("QTN-HEDGED-NONCE-RNG-V1|" || label || secret || 32 B fresh OS entropy ||
/// process-wide counter || wall-clock nanos || pid)`.
///
/// Mixing fresh OS randomness guarantees that replaying a deterministic genesis seed (e.g. a
/// restart with `devnet_keys.cbor` but without `state.cbor`) can NEVER reproduce a previously used
/// nonce, while the long-term `secret` keeps nonces unpredictable even if the OS RNG is weak.
pub fn hedged_rng(label: &str, secret: &[u8]) -> ChaCha20Rng {
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut os_entropy = [0u8; 32];
    fill_os_entropy(&mut os_entropy);
    let counter = HEDGED_RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Shake256::default();
    h.update(b"QTN-HEDGED-NONCE-RNG-V1|");
    absorb_len_prefixed(&mut h, label.as_bytes());
    absorb_len_prefixed(&mut h, secret);
    h.update(&os_entropy);
    h.update(&counter.to_be_bytes());
    h.update(&nanos.to_be_bytes());
    h.update(&std::process::id().to_be_bytes());
    let mut seed = [0u8; 32];
    h.finalize_xof().read(&mut seed);
    os_entropy.zeroize();
    let rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    rng
}

/// Constant-time byte-slice equality comparison.
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poly(pub [i32; 256]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NttPoly(pub [i32; 256]);

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Zeroize for NttPoly {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Default for Poly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

impl Default for NttPoly {
    fn default() -> Self {
        Self([0i32; 256])
    }
}

/// Branchless reduction into `[0, Q - 1]`.
/// Note: still uses hardware `%` instruction; production HSM/TEE targets should
/// replace with constant-time Barrett reduction.
#[inline]
pub const fn mod_q(a: i64) -> i32 {
    let r = a % (Q as i64);
    let mask = r >> 63; // -1 if r < 0 else 0
    (r + (mask & (Q as i64))) as i32
}

/// Branchless centered reduction into `[-(Q - 1)/2, (Q - 1)/2]`.
#[inline]
pub const fn center_mod(a: i32) -> i32 {
    let r = mod_q(a as i64);
    let diff = (Q / 2) - r; // < 0 iff r > Q / 2
    let mask = diff >> 31; // -1 iff r > Q / 2 else 0
    r - (mask & Q)
}

#[inline]
pub const fn mont_reduce(a: i64) -> i32 {
    const QINV: i32 = 58_728_449;
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64).wrapping_mul(Q as i64)) >> 32) as i32
}

#[inline]
pub const fn to_mont_scalar(a: i32) -> i32 {
    mod_q((a as i64) << 32)
}

const fn gen_zeta_table_mont() -> [i32; 256] {
    let mut result = [0i32; 256];
    let mut x = 1i64;
    let mut i = 0u32;
    while i < 256 {
        result[(i as u8).reverse_bits() as usize] = ((x << 32) % (Q as i64)) as i32;
        x = (x * ZETA as i64) % (Q as i64);
        i += 1;
    }
    result
}

pub static ZETA_TABLE_MONT: [i32; 256] = gen_zeta_table_mont();

impl Poly {
    pub const ZERO: Self = Self([0i32; 256]);

    #[inline]
    pub fn add(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 + other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn sub(&self, other: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 - other.0[i] as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn scale(&self, scalar: i32) -> Self {
        let s = mod_q(scalar as i64) as i64;
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 * s);
        }
        Self(out)
    }

    #[inline]
    pub fn inf_norm(&self) -> i32 {
        let mut max_v = 0i32;
        for &c in &self.0 {
            let cc = center_mod(c);
            let sign = cc >> 31;
            let abs_c = (cc ^ sign) - sign;
            let gt = (max_v - abs_c) >> 31; // -1 if abs_c > max_v
            max_v = (abs_c & gt) | (max_v & !gt);
        }
        max_v
    }

    pub fn to_centered(&self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = center_mod(self.0[i]);
        }
        Self(out)
    }

    /// FIPS 204 Algorithm 41: Forward NTT.
    pub fn ntt(&self) -> NttPoly {
        let mut a = self.0;
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < 256 {
                m += 1;
                let zeta = ZETA_TABLE_MONT[m] as i64;
                for j in start..(start + len) {
                    let t = mont_reduce(zeta * a[j + len] as i64);
                    a[j + len] = a[j] - t;
                    a[j] += t;
                }
                start += 2 * len;
            }
            len >>= 1;
        }
        for c in &mut a {
            *c = mod_q(*c as i64);
        }
        NttPoly(a)
    }
}

impl NttPoly {
    pub const ZERO: Self = Self([0i32; 256]);

    /// FIPS 204 Algorithm 42: Inverse NTT.
    pub fn inv_ntt(&self) -> Poly {
        const F_MONT: i64 = ((8_347_681_i128 << 32) % (Q as i128)) as i64;
        let mut a = self.0;
        let mut m = 256usize;
        let mut len = 1usize;
        while len < 256 {
            let mut start = 0usize;
            while start < 256 {
                m -= 1;
                let zeta = -(ZETA_TABLE_MONT[m] as i64);
                for j in start..(start + len) {
                    let t = a[j];
                    a[j] = mod_q(t as i64 + a[j + len] as i64);
                    let diff = t as i64 - a[j + len] as i64;
                    a[j + len] = mont_reduce(zeta * diff);
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for c in &mut a {
            *c = mod_q(mont_reduce(F_MONT * (*c as i64)) as i64);
        }
        Poly(a)
    }

    #[inline]
    pub fn pointwise_mul(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            let rhs_mont = to_mont_scalar(rhs.0[i]) as i64;
            out[i] = mod_q(mont_reduce(self.0[i] as i64 * rhs_mont) as i64);
        }
        Self(out)
    }

    #[inline]
    pub fn add(&self, rhs: &Self) -> Self {
        let mut out = [0i32; 256];
        for i in 0..256 {
            out[i] = mod_q(self.0[i] as i64 + rhs.0[i] as i64);
        }
        Self(out)
    }
}

pub fn mat_vec_mul_ntt(a_hat: &[[NttPoly; L]; K], u_hat: &[NttPoly; L]) -> [NttPoly; K] {
    let mut out = [NttPoly::ZERO; K];
    for i in 0..K {
        let mut acc = NttPoly::ZERO;
        for j in 0..L {
            let prod = a_hat[i][j].pointwise_mul(&u_hat[j]);
            acc = acc.add(&prod);
        }
        out[i] = acc;
    }
    out
}

pub fn mat_vec_mul(a_hat: &[[NttPoly; L]; K], v: &[Poly; L]) -> [Poly; K] {
    let v_hat: [NttPoly; L] = core::array::from_fn(|j| v[j].ntt());
    let w_hat = mat_vec_mul_ntt(a_hat, &v_hat);
    core::array::from_fn(|i| w_hat[i].inv_ntt())
}

/// Square `K x K` (`6 x 6`) matrix-vector multiplication over `R_q` via NTT.
pub fn mat_vec_mul_k(b_hat: &[[NttPoly; K]; K], v: &[Poly; K]) -> [Poly; K] {
    let v_hat: [NttPoly; K] = core::array::from_fn(|j| v[j].ntt());
    core::array::from_fn(|i| {
        let mut acc = NttPoly::ZERO;
        for j in 0..K {
            let prod = b_hat[i][j].pointwise_mul(&v_hat[j]);
            acc = acc.add(&prod);
        }
        acc.inv_ntt()
    })
}

pub fn poly_mul(c: &Poly, v: &Poly) -> Poly {
    c.ntt().pointwise_mul(&v.ntt()).inv_ntt()
}

pub fn vec_inf_norm<const N: usize>(v: &[Poly; N]) -> i32 {
    v.iter().map(Poly::inf_norm).max().unwrap_or(0)
}

/// FIPS 204 Algorithm 30 & 32: ExpandA(rho) -> K x L matrix in NTT domain.
pub fn expand_a(rho: &[u8; 32]) -> [[NttPoly; L]; K] {
    let mut mat = [[NttPoly::ZERO; L]; K];
    for r in 0..K {
        for s in 0..L {
            let mut hasher = Shake128::default();
            hasher.update(rho);
            hasher.update(&[s as u8, r as u8]);
            let mut xof = hasher.finalize_xof();
            let mut idx = 0usize;
            let mut coeffs = [0i32; 256];
            while idx < 256 {
                let mut b = [0u8; 3];
                xof.read(&mut b);
                let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
                if z < Q {
                    coeffs[idx] = z;
                    idx += 1;
                }
            }
            mat[r][s] = NttPoly(coeffs);
        }
    }
    mat
}

fn pow_mod_q_internal(mut base: i64, mut exp: u32) -> i64 {
    base = mod_q(base) as i64;
    let mut acc = 1i64;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % (Q as i64);
        }
        base = (base * base) % (Q as i64);
        exp >>= 1;
    }
    acc
}

/// Checks whether a `K x K` matrix in NTT domain has full rank `K` (invertible, `ker(B^T) = {0}`)
/// across ALL 256 NTT evaluation slots.
pub fn is_full_rank_k_ntt(mat: &[[NttPoly; K]; K]) -> bool {
    for slot in 0..256 {
        let mut m = [[0i64; K]; K];
        for r in 0..K {
            for c in 0..K {
                m[r][c] = mod_q(mat[r][c].0[slot] as i64) as i64;
            }
        }
        for col in 0..K {
            let Some(pivot) = (col..K).find(|&r| m[r][col] != 0) else {
                return false;
            };
            if pivot != col {
                m.swap(pivot, col);
            }
            let inv_p = pow_mod_q_internal(m[col][col], (Q - 2) as u32);
            for r in (col + 1)..K {
                if m[r][col] == 0 {
                    continue;
                }
                let factor = (m[r][col] * inv_p) % (Q as i64);
                for c in col..K {
                    m[r][c] = mod_q(m[r][c] - factor * m[col][c]) as i64;
                }
            }
        }
    }
    true
}

/// Expands a provably invertible `K x K` (`6 x 6`) blinding matrix `B` over `R_q` in NTT domain.
/// Guarantees `ker(B^T) = {0}` across all 256 NTT slots so `C_i = A * s_i + B * blind_i`
/// has ZERO left-kernel leakage (unlike a tall `6 x 5` matrix).
pub fn expand_invertible_k_ntt(rho: &[u8; 32], domain: &[u8]) -> [[NttPoly; K]; K] {
    let mut counter = 0u32;
    loop {
        let mut mat = [[NttPoly::ZERO; K]; K];
        for r in 0..K {
            for s in 0..K {
                let mut hasher = Shake128::default();
                hasher.update(domain);
                hasher.update(rho);
                hasher.update(&counter.to_le_bytes());
                hasher.update(&[s as u8, r as u8]);
                let mut xof = hasher.finalize_xof();
                let mut idx = 0usize;
                let mut coeffs = [0i32; 256];
                while idx < 256 {
                    let mut b = [0u8; 3];
                    xof.read(&mut b);
                    let z = ((b[2] as i32 & 0x7F) << 16) | ((b[1] as i32) << 8) | (b[0] as i32);
                    if z < Q {
                        coeffs[idx] = z;
                        idx += 1;
                    }
                }
                mat[r][s] = NttPoly(coeffs);
            }
        }
        if is_full_rank_k_ntt(&mat) {
            return mat;
        }
        counter = counter.wrapping_add(1);
    }
}

/// FIPS 204 Algorithm 29: SampleInBall(c_tilde) with weight TAU = 49.
pub fn sample_in_ball(c_tilde: &[u8; CTILDE_BYTES]) -> Poly {
    let mut c = [0i32; 256];
    let mut hasher = Shake256::default();
    hasher.update(c_tilde);
    let mut xof = hasher.finalize_xof();
    let mut signs = [0u8; 8];
    xof.read(&mut signs);

    for i in (256 - TAU)..256 {
        let mut j = [0u8; 1];
        loop {
            xof.read(&mut j);
            if (j[0] as usize) <= i {
                break;
            }
        }
        let j_idx = j[0] as usize;
        c[i] = c[j_idx];
        let bit_idx = i + TAU - 256;
        let sign_bit = (signs[bit_idx / 8] >> (bit_idx & 7)) & 1;
        c[j_idx] = mod_q(1 - 2 * (sign_bit as i64));
    }
    Poly(c)
}

/// FIPS 204 Algorithm 35: Power2Round(t) -> (t1, t0) where t = t1 * 2^13 + t0 (mod q).
pub fn power2round_vec(t: &[Poly; K]) -> ([Poly; K], [Poly; K]) {
    let mut t1 = [Poly::ZERO; K];
    let mut t0 = [Poly::ZERO; K];
    let half = 1i32 << (D - 1);
    for i in 0..K {
        for n in 0..256 {
            let r = mod_q(t[i].0[n] as i64);
            let r1 = (r + half - 1) >> D;
            let r0 = r - (r1 << D); // centered in (-2^{d-1}, 2^{d-1}]
            t1[i].0[n] = r1;
            t0[i].0[n] = mod_q(r0 as i64);
        }
    }
    (t1, t0)
}

/// FIPS 204 Algorithm 36: Decompose(r) for GAMMA2 = (Q - 1) / 32 = 261,888.
/// Returns (r1 in 0..16, centered r0 in [-GAMMA2, GAMMA2]).
#[inline]
pub fn decompose(r: i32) -> (i32, i32) {
    let rp = mod_q(r as i64);
    let mut r1 = (rp + 127) >> 7;
    r1 = (r1 * 1025 + (1 << 21)) >> 22;
    r1 &= 15;
    let r0 = rp - r1 * 2 * GAMMA2;
    let gt = ((Q - 1) / 2 - r0) >> 31;
    let r0_adj = r0 - (gt & Q);
    (r1, r0_adj)
}

pub fn high_bits_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).0)))
}

pub fn low_bits_centered_vec(w: &[Poly; K]) -> [Poly; K] {
    core::array::from_fn(|i| Poly(core::array::from_fn(|n| decompose(w[i].0[n]).1)))
}

/// FIPS 204 Algorithm 39: MakeHint(z, r) -> (hint_vec, weight).
pub fn make_hint_vec(z: &[Poly; K], r: &[Poly; K]) -> ([Poly; K], usize) {
    let mut h = [Poly::ZERO; K];
    let mut count = 0usize;
    for i in 0..K {
        for n in 0..256 {
            let r1 = decompose(r[i].0[n]).0;
            let v1 = decompose(mod_q(r[i].0[n] as i64 + z[i].0[n] as i64)).0;
            if r1 != v1 {
                h[i].0[n] = 1;
                count += 1;
            }
        }
    }
    (h, count)
}

fn bit_length(x: i32) -> usize {
    x.ilog2() as usize + 1
}

/// FIPS 204 Algorithm 17: BitPack(w, a, b) where w has centered coefficients in [-a, b].
pub fn bit_pack(w: &Poly, a: i32, b: i32, out: &mut [u8]) {
    let bitlen = bit_length(a + b);
    let mut acc: u64 = 0;
    let mut bits = 0usize;
    let mut byte_idx = 0usize;
    for &raw_c in &w.0 {
        let val = if a > 0 {
            let c = center_mod(raw_c);
            debug_assert!(c >= -a && c <= b, "coeff {} outside [-{}, {}]", c, a, b);
            (b - c) as u64
        } else {
            debug_assert!(raw_c >= 0 && raw_c <= b);
            raw_c as u64
        };
        acc |= val << bits;
        bits += bitlen;
        while bits >= 8 {
            out[byte_idx] = (acc & 0xFF) as u8;
            acc >>= 8;
            bits -= 8;
            byte_idx += 1;
        }
    }
}

/// FIPS 204 Algorithm 22: pkEncode(rho, t1) -> 1,952 bytes.
pub fn pk_encode(rho: &[u8; 32], t1: &[Poly; K]) -> [u8; PK_BYTES] {
    let mut pk = [0u8; PK_BYTES];
    pk[0..32].copy_from_slice(rho);
    for i in 0..K {
        bit_pack(&t1[i], 0, (1 << 10) - 1, &mut pk[32 + i * 320..32 + (i + 1) * 320]);
    }
    pk
}

/// FIPS 204 Algorithm 23: pkDecode(pk) -> (rho, t1) unpacking `K = 6` 10-bit polynomials.
pub fn pk_decode(pk: &[u8; PK_BYTES]) -> ([u8; 32], [Poly; K]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let mut t1 = [Poly::ZERO; K];
    for i in 0..K {
        let bytes = &pk[32 + i * 320..32 + (i + 1) * 320];
        let mut acc: u64 = 0;
        let mut bits = 0usize;
        let mut byte_idx = 0usize;
        for coeff in &mut t1[i].0 {
            while bits < 10 {
                acc |= (bytes[byte_idx] as u64) << bits;
                bits += 8;
                byte_idx += 1;
            }
            *coeff = (acc & 0x3FF) as i32;
            acc >>= 10;
            bits -= 10;
        }
    }
    (rho, t1)
}

/// FIPS 204 Algorithm 28: w1Encode(w1) -> 768 bytes.
pub fn w1_encode(w1: &[Poly; K]) -> [u8; W1_BYTES] {
    let mut out = [0u8; W1_BYTES];
    for i in 0..K {
        bit_pack(&w1[i], 0, 15, &mut out[i * 128..(i + 1) * 128]);
    }
    out
}

/// Inverse of [`w1_encode`]: unpacks `768` bytes into `K = 6` 4-bit polynomials (`0..=15`).
pub fn w1_decode(w1_bytes: &[u8; W1_BYTES]) -> [Poly; K] {
    let mut out = [Poly::ZERO; K];
    for i in 0..K {
        let bytes = &w1_bytes[i * 128..(i + 1) * 128];
        for j in 0..128 {
            out[i].0[2 * j] = (bytes[j] & 0x0F) as i32;
            out[i].0[2 * j + 1] = ((bytes[j] >> 4) & 0x0F) as i32;
        }
    }
    out
}

/// Counts coefficients where `r1` and `expected_w1` agree within `±1 (mod 16)` (the exact
/// deterministic worst-case carry envelope for `HighBits(A * z - c * t1 * 2^D)` on ANY honest
/// `ML-DSA-65` slot — accepted OR rejected — since `|c * t0 - c * s2| <= 200,900 < GAMMA2`).
/// Honest shares achieve `1,536 / 1,536` (`100%`), whereas any tampered `delta != 0` drops to
/// `~3/16` (`~288 / 1,536`).
pub fn high_bits_adjacent_count(r1: &[Poly; K], expected_w1: &[Poly; K]) -> usize {
    let mut matches = 0usize;
    for k_idx in 0..K {
        for n in 0..256 {
            let diff = (r1[k_idx].0[n] - expected_w1[k_idx].0[n]).rem_euclid(16);
            if diff == 0 || diff == 1 || diff == 15 {
                matches += 1;
            }
        }
    }
    matches
}

/// FIPS 204 Algorithm 26: sigEncode(c_tilde, z, h) -> 3,309 bytes.
pub fn sig_encode(c_tilde: &[u8; CTILDE_BYTES], z: &[Poly; L], h: &[Poly; K]) -> [u8; SIG_BYTES] {
    let mut sig = [0u8; SIG_BYTES];
    sig[0..CTILDE_BYTES].copy_from_slice(c_tilde);
    let step = 32 * 20; // 640 bytes per z[i]
    for i in 0..L {
        let start = CTILDE_BYTES + i * step;
        bit_pack(&z[i], GAMMA1 - 1, GAMMA1, &mut sig[start..start + step]);
    }
    let hint_slice = &mut sig[CTILDE_BYTES + L * step..];
    hint_slice.fill(0);
    let mut idx = 0usize;
    for i in 0..K {
        for j in 0..256 {
            if h[i].0[j] != 0 {
                hint_slice[idx] = j as u8;
                idx += 1;
            }
        }
        hint_slice[OMEGA + i] = idx as u8;
    }
    sig
}

/// Computes `tr = SHAKE256(pk_bytes, 64)` and `mu = SHAKE256(tr || 0x00 || |ctx| || ctx || msg, 64)`.
pub fn compute_tr(pk_bytes: &[u8; PK_BYTES]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(pk_bytes);
    let mut xof = h.finalize_xof();
    let mut tr = [0u8; 64];
    xof.read(&mut tr);
    tr
}

pub fn compute_mu(tr: &[u8; 64], msg: &[u8], ctx: &[u8]) -> [u8; 64] {
    assert!(ctx.len() <= 255, "FIPS 204 context must be <= 255 bytes");
    let mut h = Shake256::default();
    h.update(tr);
    h.update(&[0u8, ctx.len() as u8]);
    h.update(ctx);
    h.update(msg);
    let mut xof = h.finalize_xof();
    let mut mu = [0u8; 64];
    xof.read(&mut mu);
    mu
}

pub fn compute_c_tilde(mu: &[u8; 64], w1_bytes: &[u8; W1_BYTES]) -> [u8; CTILDE_BYTES] {
    let mut h = Shake256::default();
    h.update(mu);
    h.update(w1_bytes);
    let mut xof = h.finalize_xof();
    let mut c_tilde = [0u8; CTILDE_BYTES];
    xof.read(&mut c_tilde);
    c_tilde
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngExt;

    fn random_poly(rng: &mut ChaCha20Rng) -> Poly {
        Poly(core::array::from_fn(|_| rng.random_range(0..Q)))
    }

    /// Schoolbook negacyclic product in `Z_q[X]/(X^256 + 1)` (reference for the NTT path).
    fn schoolbook_mul(a: &Poly, b: &Poly) -> Poly {
        let q = Q as i64;
        let mut acc = [0i64; 256];
        for i in 0..256 {
            for j in 0..256 {
                let prod = a.0[i] as i64 * b.0[j] as i64 % q;
                if i + j < 256 {
                    acc[i + j] = (acc[i + j] + prod) % q;
                } else {
                    acc[i + j - 256] = (acc[i + j - 256] - prod) % q;
                }
            }
        }
        Poly(core::array::from_fn(|k| mod_q(acc[k])))
    }

    /// FIPS 204 `BitUnpack` helper (little-endian bit order, `width` bits per value).
    fn unpack(bytes: &[u8], width: u32, count: usize) -> Vec<u32> {
        let (mut acc, mut bits, mut idx) = (0u64, 0u32, 0usize);
        (0..count)
            .map(|_| {
                while bits < width {
                    acc |= (bytes[idx] as u64) << bits;
                    idx += 1;
                    bits += 8;
                }
                let v = (acc & ((1u64 << width) - 1)) as u32;
                acc >>= width;
                bits -= width;
                v
            })
            .collect()
    }

    /// FIPS 204 Algorithm 40 `UseHint` for `GAMMA2 = (q - 1) / 32` (`m = 16`).
    fn use_hint(h: i32, r: i32) -> i32 {
        let (r1, r0) = decompose(r);
        match (h, r0 > 0) {
            (1, true) => (r1 + 1) & 15,
            (1, false) => (r1 - 1) & 15,
            _ => r1,
        }
    }

    #[test]
    fn modular_reductions_are_canonical_and_congruent() {
        let q = Q as i64;
        for a in [i64::from(i32::MIN), -3 * q - 5, -q, -1, 0, 1, q - 1, q, 7 * q + 3, i64::from(i32::MAX)] {
            let r = mod_q(a);
            assert!((0..Q).contains(&r), "mod_q({a}) = {r}");
            assert_eq!((a - r as i64).rem_euclid(q), 0);
            let c = center_mod(r);
            assert!(c.abs() <= (Q - 1) / 2);
            assert_eq!((c as i64 - a).rem_euclid(q), 0);
        }
        for a in [0, 1, 2, 12_345, Q - 1] {
            assert_eq!(mod_q(mont_reduce(to_mont_scalar(a) as i64) as i64), a);
        }
    }

    #[test]
    fn ntt_roundtrips_and_matches_schoolbook_negacyclic_product() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for _ in 0..3 {
            let (a, b) = (random_poly(&mut rng), random_poly(&mut rng));
            assert_eq!(a.ntt().inv_ntt(), a);
            assert_eq!(poly_mul(&a, &b), schoolbook_mul(&a, &b));
        }
        // X * X^255 = X^256 = -1 in R_q.
        let (mut x, mut x255, mut minus_one) = (Poly::ZERO, Poly::ZERO, Poly::ZERO);
        x.0[1] = 1;
        x255.0[255] = 1;
        minus_one.0[0] = Q - 1;
        assert_eq!(poly_mul(&x, &x255), minus_one);
    }

    #[test]
    fn matrix_products_agree_with_their_ntt_domain_entries() {
        let a_hat = expand_a(&[3u8; 32]);
        let b_hat = expand_invertible_k_ntt(&[4u8; 32], b"unit/");
        for col in 0..L {
            let mut unit = [Poly::ZERO; L];
            unit[col].0[0] = 1;
            let out = mat_vec_mul(&a_hat, &unit);
            for row in 0..K {
                assert_eq!(out[row], a_hat[row][col].inv_ntt());
            }
        }
        for col in 0..K {
            let mut unit = [Poly::ZERO; K];
            unit[col].0[0] = 1;
            let out = mat_vec_mul_k(&b_hat, &unit);
            for row in 0..K {
                assert_eq!(out[row], b_hat[row][col].inv_ntt());
            }
        }
    }

    #[test]
    fn expand_a_is_deterministic_canonical_and_seed_bound() {
        let a = expand_a(&[1u8; 32]);
        assert_eq!(a, expand_a(&[1u8; 32]));
        assert_ne!(a, expand_a(&[2u8; 32]));
        assert!(a.iter().flatten().all(|p| p.0.iter().all(|&c| (0..Q).contains(&c))));
        assert_ne!(a[0][1], a[1][0], "row and column indices must both be absorbed");
    }

    #[test]
    fn blinding_matrix_is_invertible_and_rank_check_catches_singular_slots() {
        let b = expand_invertible_k_ntt(&[7u8; 32], b"unit-domain/");
        assert!(is_full_rank_k_ntt(&b));
        assert_eq!(b, expand_invertible_k_ntt(&[7u8; 32], b"unit-domain/"));
        assert_ne!(b, expand_invertible_k_ntt(&[7u8; 32], b"other-domain/"));
        let mut duplicate_row = b;
        duplicate_row[5] = duplicate_row[0];
        assert!(!is_full_rank_k_ntt(&duplicate_row));
        let mut one_bad_slot = b;
        for col in 0..K {
            one_bad_slot[2][col].0[100] = 0;
        }
        assert!(!is_full_rank_k_ntt(&one_bad_slot));
    }

    #[test]
    fn decompose_matches_fips204_definition_for_every_residue() {
        let alpha = 2 * GAMMA2;
        for r in 0..Q {
            let mut r0 = r % alpha;
            if r0 > alpha / 2 {
                r0 -= alpha;
            }
            let expected = if r - r0 == Q - 1 { (0, r0 - 1) } else { ((r - r0) / alpha, r0) };
            assert_eq!(decompose(r), expected, "r = {r}");
        }
        assert_eq!(decompose(-1), decompose(Q - 1));
    }

    #[test]
    fn power2round_matches_fips204_definition_for_every_residue() {
        let mut t = [Poly::ZERO; K];
        let mut next = 0i32;
        while next < Q {
            for p in &mut t {
                for c in &mut p.0 {
                    *c = next.min(Q - 1);
                    next += 1;
                }
            }
            let (t1, t0) = power2round_vec(&t);
            for i in 0..K {
                for n in 0..256 {
                    let r = t[i].0[n];
                    let mut r0 = r % (1 << D);
                    if r0 > 1 << (D - 1) {
                        r0 -= 1 << D;
                    }
                    assert_eq!(t1[i].0[n], (r - r0) >> D, "r = {r}");
                    assert_eq!(t0[i].0[n], mod_q(r0 as i64), "r = {r}");
                    assert!(t1[i].0[n] < 1 << 10);
                }
            }
        }
    }

    #[test]
    fn sample_in_ball_has_exact_weight_unit_coefficients_and_small_products() {
        let short = Poly(core::array::from_fn(|i| mod_q((i % 9) as i64 - 4)));
        for seed in 0..8u8 {
            let c_tilde = [seed; CTILDE_BYTES];
            let c = sample_in_ball(&c_tilde);
            let nonzero: Vec<i32> = c.0.iter().copied().filter(|&v| v != 0).collect();
            assert_eq!(nonzero.len(), TAU);
            assert!(nonzero.iter().all(|&v| v == 1 || v == Q - 1));
            assert_eq!(c, sample_in_ball(&c_tilde));
            // ||c * s||_inf <= TAU * ETA = BETA for any s with ||s||_inf <= ETA.
            assert!(poly_mul(&c, &short).inf_norm() <= BETA);
        }
        assert_ne!(sample_in_ball(&[1; CTILDE_BYTES]), sample_in_ball(&[2; CTILDE_BYTES]));
    }

    #[test]
    fn make_hint_lets_use_hint_recover_the_shifted_high_bits() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let r: [Poly; K] = core::array::from_fn(|_| random_poly(&mut rng));
        let z: [Poly; K] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| mod_q(rng.random_range(-GAMMA2..=GAMMA2) as i64)))
        });
        let (h, weight) = make_hint_vec(&z, &r);
        let mut ones = 0usize;
        for i in 0..K {
            for n in 0..256 {
                let target = decompose(mod_q(r[i].0[n] as i64 + z[i].0[n] as i64)).0;
                assert_eq!(use_hint(h[i].0[n], r[i].0[n]), target);
                ones += h[i].0[n] as usize;
            }
        }
        assert_eq!(weight, ones);
        assert_eq!(make_hint_vec(&[Poly::ZERO; K], &r).1, 0);
    }

    #[test]
    fn encodings_follow_fips204_byte_layouts() {
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        // pkEncode: rho || 6 x 320-byte polynomials of 10-bit t1 coefficients.
        let rho = [0xA7u8; 32];
        let t1: [Poly; K] = core::array::from_fn(|_| Poly(core::array::from_fn(|_| rng.random_range(0..1024))));
        let pk = pk_encode(&rho, &t1);
        assert_eq!(&pk[..32], &rho);
        for i in 0..K {
            let v = unpack(&pk[32 + i * 320..32 + (i + 1) * 320], 10, 256);
            assert!(v.iter().zip(t1[i].0.iter()).all(|(&a, &b)| a as i32 == b));
        }
        // w1Encode: 4-bit nibbles, low nibble first.
        let w1: [Poly; K] = core::array::from_fn(|_| Poly(core::array::from_fn(|_| rng.random_range(0..16))));
        let enc = w1_encode(&w1);
        for i in 0..K {
            for n in 0..256 {
                let byte = enc[i * 128 + n / 2];
                let nibble = if n % 2 == 0 { byte & 0x0F } else { byte >> 4 };
                assert_eq!(nibble as i32, w1[i].0[n]);
            }
        }
        // sigEncode: c_tilde || z (20-bit `gamma1 - z`) || hint positions + cumulative counts.
        let c_tilde = [0x3Cu8; CTILDE_BYTES];
        let z: [Poly; L] = core::array::from_fn(|_| {
            Poly(core::array::from_fn(|_| mod_q(rng.random_range(-(GAMMA1 - 1)..=GAMMA1) as i64)))
        });
        let mut h = [Poly::ZERO; K];
        for (i, n) in [(0usize, 3usize), (0, 200), (2, 0), (5, 255)] {
            h[i].0[n] = 1;
        }
        let sig = sig_encode(&c_tilde, &z, &h);
        assert_eq!(&sig[..CTILDE_BYTES], &c_tilde);
        for j in 0..L {
            let start = CTILDE_BYTES + j * 640;
            let v = unpack(&sig[start..start + 640], 20, 256);
            assert!(v.iter().zip(z[j].0.iter()).all(|(&p, &c)| GAMMA1 - p as i32 == center_mod(c)));
        }
        let hints = &sig[CTILDE_BYTES + L * 640..];
        assert_eq!(hints.len(), OMEGA + K);
        assert_eq!(&hints[..4], &[3, 200, 0, 255]);
        assert!(hints[4..OMEGA].iter().all(|&b| b == 0));
        assert_eq!(&hints[OMEGA..], &[2, 2, 3, 3, 3, 4]);
    }

    #[test]
    fn mu_and_challenge_are_bound_to_key_context_and_commitment() {
        let tr = compute_tr(&[5u8; PK_BYTES]);
        assert_eq!(tr, compute_tr(&[5u8; PK_BYTES]));
        assert_ne!(tr, compute_tr(&[6u8; PK_BYTES]));
        let mu = compute_mu(&tr, b"bc", b"a");
        assert_ne!(mu, compute_mu(&tr, b"c", b"ab"), "context must be length-prefixed");
        assert_ne!(mu, compute_mu(&tr, b"bc", b""));
        assert_ne!(mu, compute_mu(&compute_tr(&[6u8; PK_BYTES]), b"bc", b"a"));
        assert_ne!(compute_c_tilde(&mu, &[0u8; W1_BYTES]), compute_c_tilde(&mu, &[1u8; W1_BYTES]));
        let _max_ctx = compute_mu(&tr, b"m", &[0u8; 255]);
    }

    #[test]
    #[should_panic(expected = "FIPS 204 context must be <= 255 bytes")]
    fn mu_rejects_oversized_context() {
        let _ = compute_mu(&[0u8; 64], b"m", &[0u8; 256]);
    }

    #[test]
    fn seed_derivation_is_domain_separated_and_hedged_rng_is_fresh() {
        let master = [9u8; 32];
        assert_eq!(derive_subseed(&master, "a"), derive_subseed(&master, "a"));
        assert_ne!(derive_subseed(&master, "a"), derive_subseed(&master, "b"));
        assert_ne!(derive_subseed(&master, "a"), derive_subseed(&[8u8; 32], "a"));
        let draw = |mut r: ChaCha20Rng| {
            let mut b = [0u8; 32];
            r.fill(&mut b);
            b
        };
        assert_eq!(draw(subseed_rng(&master, "k")), draw(subseed_rng(&master, "k")));
        assert_ne!(draw(hedged_rng("nonce", b"secret")), draw(hedged_rng("nonce", b"secret")));
        assert!(ct_eq_bytes(b"abc", b"abc"));
        assert!(!ct_eq_bytes(b"abc", b"abd"));
        assert!(!ct_eq_bytes(b"abc", b"ab"));
    }
}
