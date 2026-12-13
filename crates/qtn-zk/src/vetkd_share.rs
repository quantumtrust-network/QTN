//! Server-side proof of all eleven equations. One polynomial selector also selects
//! the range, commitment sponge and three independent public multipliers.
use super::pair::absorb;
use super::*;
use crate::field_ext::{eval_poly_256_qc, lagrange_weights_at, pow_mod, sub_qc, FsChallengeStream};
use crate::poseidon::{bytes_to_digest, digest_to_bytes, share_commitment_header, ShareProfile};
use crate::secret_trace::{permutation_rows, wipe, SecretVec};
use crate::threshold::{hash, strict_postcard, Hash, Opening, MAX_PROOF};
use serde_bytes::{ByteArray, Bytes};

pub const ROWS: usize = 4096;
const START: [usize; 12] = [0, 20, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50];
const END: [usize; 12] = [19, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 60];
const POLYS: usize = 61;
// Keep just the short-range selector, two accumulators and the reduction lanes.
const S_COEFF: usize = P2_NUM_COLS;
const POLY_ACC_START: usize = S_COEFF + 1;
const GRAND_SUM_START: usize = POLY_ACC_START + 6;
const LANES_START: usize = GRAND_SUM_START + 6;
const CH_START: usize = LANES_START + 4 * LANE_STRIDE;
const POLY: usize = CH_START + 3 * CH_STRIDE;
const STEP: usize = POLY + POLYS;
const WIDTH: usize = STEP + 70;
const WEIGHT: usize = 24;
const HDR: usize = WEIGHT + 6 * POLYS;
const COM: usize = HDR + 12 * 8;
const TARGET: usize = COM + 12 * 4;
const PUBLIC: usize = TARGET + 6;
type G = Goldilocks;

/// Public polynomials in canonical coefficient order. The caller expands A, u and
/// h*u independently from the approved ciphertext and transport key.
pub struct VetKdShare<'a> {
    pub context: Hash,
    pub epoch: u64,
    pub sender: u32,
    pub signers: &'a [u32],
    pub pair_contexts: &'a [Hash],
    /// A in row-major order, b, (u, h*u), and (c1,c2).
    pub a: &'a [Vec<u64>],
    pub b: &'a [Vec<u64>],
    pub u: &'a [Vec<u64>],
    pub output: &'a [Vec<u64>],
}

struct Inputs {
    public: Vec<G>,
    powers: [[u64; 3]; 4],
    weights: [[u64; 3]; POLYS],
}
fn valid_poly(p: &[u64]) -> bool {
    p.len() == 256 && p.iter().all(|&x| x < Q_VETKD)
}
impl VetKdShare<'_> {
    fn headers(&self) -> Result<[[G; 8]; 12], String> {
        if self.signers.len() != 9
            || self.signers.windows(2).any(|w| w[0] >= w[1])
            || self.signers[0] == 0
            || self.signers[8] > 13
            || !self.signers.contains(&self.sender)
            || self.pair_contexts.len() != 8
        {
            return Err("invalid vetKD signers".into());
        }
        let mut hdr = [[G::ZERO; 8]; 12];
        hdr[0][..4].copy_from_slice(&share_commitment_header(
            3,
            ShareProfile::VetKd,
            self.epoch,
            self.sender,
        )?);
        for (i, tag) in [(1, b"QVRE"), (2, b"QVSM"), (11, b"QVQU")] {
            hdr[i][..4].copy_from_slice(&[
                G::new(u32::from_be_bytes(*tag) as u64),
                G::new(21),
                G::new(self.epoch),
                G::new(self.sender as u64),
            ]);
        }
        for (h, c) in hdr[3..11].iter_mut().zip(self.pair_contexts) {
            *h = salt_bytes_to_limbs(c);
        }
        Ok(hdr)
    }
    fn inputs(&self, commitments: &[Hash]) -> Result<Inputs, String> {
        let hdr = self.headers()?;
        if commitments.len() != 12
            || self.a.len() != 100
            || self.b.len() != 10
            || self.u.len() != 20
            || self.output.len() != 11
            || self
                .a
                .iter()
                .chain(self.b)
                .chain(self.u)
                .chain(self.output)
                .any(|p| !valid_poly(p))
        {
            return Err("invalid vetKD public data".into());
        }
        let index = self
            .signers
            .iter()
            .position(|&id| id == self.sender)
            .unwrap();
        let lambda = lagrange_weights_at(self.signers, 0, Q_VETKD)?[index];
        let as_bytes = |v: &[Hash]| v.iter().copied().map(ByteArray::new).collect::<Vec<_>>();
        let mut fs = FsChallengeStream::from_seed(hash(
            "VetKdShare",
            &(
                Bytes::new(&self.context),
                self.epoch,
                self.sender,
                self.signers,
                as_bytes(self.pair_contexts),
                self.a,
                self.b,
                self.u,
                self.output,
                as_bytes(commitments),
            ),
        )?);
        let mut powers = [[0; 3]; 4];
        let mut weights = [[0; 3]; POLYS];
        let mut target = [0; 3];
        for j in 0..3 {
            let alpha = fs.sample_qc_nonzero();
            let gamma = fs.sample_qc_nonzero();
            for (i, p) in powers.iter_mut().enumerate() {
                p[j] = pow_mod(alpha, (i + 1) as u64, Q_VETKD);
            }
            let a256 = pow_mod(alpha, 256, Q_VETKD);
            let g = |i: usize| pow_mod(gamma, i as u64, Q_VETKD);
            let product = |v: &[u64]| mul_qc(alpha, eval_poly_256_qc(v, alpha));
            let last = mul_qc(g(10), a256);
            for i in 0..20 {
                weights[i][j] = mul_qc(mul_qc(g(10), lambda), product(&self.u[i]));
            }
            for m in 0..10 {
                let mut w = mul_qc(g(10), product(&self.b[m]));
                for k in 0..10 {
                    w = add_qc(w, mul_qc(g(k), product(&self.a[10 * m + k])));
                }
                weights[20 + m][j] = w;
            }
            for k in 0..11 {
                let w = mul_qc(g(k), a256);
                weights[30 + k][j] = w;
                weights[50 + k][j] = sub_qc(0, mul_qc(g(k), add_qc(1, a256)));
                target[j] = add_qc(
                    target[j],
                    mul_qc(w, eval_poly_256_qc(&self.output[k], alpha)),
                );
            }
            weights[41][j] = last;
            for (i, &other) in self
                .signers
                .iter()
                .filter(|&&v| v != self.sender)
                .enumerate()
            {
                weights[42 + i][j] = if self.sender < other {
                    last
                } else {
                    sub_qc(0, last)
                };
            }
            // Shifted small inputs and 46-bit flooding have public affine offsets.
            let ones = eval_poly_256_qc(&[1; 256], alpha);
            for k in 20..=41 {
                let offset = if k == 41 { 1 << 45 } else { 3 };
                target[j] = add_qc(target[j], mul_qc(weights[k][j], mul_qc(offset, ones)));
            }
        }
        let mut public = Vec::with_capacity(PUBLIC);
        for v in powers.iter().chain(weights.iter()) {
            public.extend(qc_triple_to_limbs(*v));
        }
        public.extend(hdr.into_iter().flatten());
        for c in commitments {
            public.extend(bytes_to_digest(c)?);
        }
        public.extend(qc_triple_to_limbs(target));
        Ok(Inputs {
            public,
            powers,
            weights,
        })
    }
    /// Openings in order C, shifted r/e1/e2, shifted smudge, 8 unsigned pair masks, Q.
    pub fn commitments(&self, values: &[Opening]) -> Result<Vec<Hash>, String> {
        let hdr = self.headers()?;
        if values.len() != 12 {
            return Err("invalid witness count".into());
        }
        let mut out = Vec::new();
        for (i, o) in values.iter().enumerate() {
            let bound = match i {
                1 => 7,
                2 => 1 << 46,
                _ => Q_VETKD,
            };
            if o.coeffs.len() != 256 * (END[i] - START[i] + 1)
                || o.coeffs.iter().any(|&x| x >= bound)
            {
                return Err("invalid witness range or length".into());
            }
            let mut s = [G::ZERO; 8];
            let _ = absorb(&mut s, &hdr[i][..4]);
            if (3..11).contains(&i) {
                let _ = absorb(&mut s, &hdr[i][4..]);
            }
            for c in o.coeffs.chunks_exact(4) {
                let _ = absorb(
                    &mut s,
                    &[G::new(c[0]), G::new(c[1]), G::new(c[2]), G::new(c[3])],
                );
            }
            for c in salt_bytes_to_limbs(&o.salt).chunks_exact(4) {
                let _ = absorb(&mut s, c);
            }
            out.push(digest_to_bytes(s[..4].try_into().unwrap()));
            wipe(&mut s);
        }
        Ok(out)
    }
    pub fn prove(&self, values: &[Opening]) -> Result<(Vec<Hash>, Vec<u8>), String> {
        let commitments = self.commitments(values)?;
        let input = self.inputs(&commitments)?;
        let m = input.trace(values)?;
        let proof = prove(
            &prover_stark_config(),
            &VetKdShareAir::default(),
            m,
            &input.public,
        )
        .map_err(|e| format!("vetKD share prove {e:?}"))?;
        Ok((
            commitments,
            postcard::to_allocvec(&proof).map_err(|e| e.to_string())?,
        ))
    }
    /// Public inputs and the signed proof digest must be authenticated first.
    pub fn proves_mismatch(&self, commitments: &[Hash], bytes: &[u8]) -> Result<bool, String> {
        let input = self.inputs(commitments)?;
        crate::threshold::signed_mismatch(bytes, ROWS.ilog2() as usize + 1, |proof| {
            verify(
                &verifier_stark_config(),
                &VetKdShareAir::default(),
                proof,
                &input.public,
            )
        })
    }
    pub fn verify(&self, commitments: &[Hash], bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > MAX_PROOF {
            return Err("oversize share proof".into());
        }
        let input = self.inputs(commitments)?;
        let proof: QtnStarkProof = strict_postcard(bytes).map_err(|e| e.to_string())?;
        if proof.degree_bits != 13 {
            return Err("invalid share degree".into());
        }
        verify(
            &verifier_stark_config(),
            &VetKdShareAir::default(),
            &proof,
            &input.public,
        )
        .map_err(|e| format!("vetKD share verify {e:?}"))
    }
}

#[derive(Clone)]
pub struct VetKdShareAir(GoldilocksPoseidon2Air8);
impl Default for VetKdShareAir {
    fn default() -> Self {
        Self(Poseidon2Air::new(poseidon2_8_air_constants()))
    }
}
impl BaseAir<G> for VetKdShareAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        PUBLIC
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(8)
    }
}
impl<AB: AirBuilder<F = G>> Air<AB> for VetKdShareAir {
    fn eval(&self, b: &mut AB) {
        self.0.eval(
            &mut SubAirBuilder::<_, GoldilocksPoseidon2Air8, AB::Var>::new(b, 0..P2_NUM_COLS),
        );
        let main = b.main();
        let l = main.current_slice();
        let n = main.next_slice();
        let pi: Vec<AB::Expr> = b.public_values().iter().map(|x| (*x).into()).collect();
        let v = |i: usize| AB::Expr::from(l[i]);
        let t = |i: usize| v(STEP + i);
        let p = |i: usize| v(POLY + i);
        let one = AB::Expr::ONE;
        let zero = AB::Expr::ZERO;
        let sum = |a: usize, z: usize| (a..z).fold(zero.clone(), |x, i| x + v(i));
        for i in POLY..WIDTH {
            b.assert_bool(l[i]);
        }
        b.assert_one(sum(POLY, STEP));
        b.assert_one(sum(STEP, WIDTH));
        b.when_first_row().assert_one(p(0));
        b.when_first_row().assert_one(t(0));
        b.when_last_row().assert_one(t(69));
        let end = END.iter().fold(zero.clone(), |x, &i| x + p(i));
        let mask = sum(POLY + 42, POLY + 50);
        let small = v(S_COEFF);
        b.assert_eq(
            small.clone(),
            sum(POLY + 20, POLY + 41) * sum(STEP + 2, STEP + 66),
        );
        let coeff = sum(STEP + 2, STEP + 66);
        let fold = t(66);
        let salt = t(67) + t(68);
        let advance = fold.clone() * (one.clone() - end.clone()) + t(68) * (one.clone() - p(60));
        // Steps 0,1 are headers, 2..65 are coefficients, 66 folds a polynomial,
        // 67,68 are salt words, 69 is absorbing padding.
        for i in 0..70 {
            let expected = match i {
                0 => t(68) * (one.clone() - p(60)),
                1 => t(0) * mask.clone(),
                2 => {
                    t(0) * (one.clone() - mask.clone())
                        + t(1)
                        + fold.clone() * (one.clone() - end.clone())
                }
                67 => fold.clone() * end.clone(),
                69 => t(69) + t(68) * p(60),
                _ => t(i - 1),
            };
            b.when_transition().assert_eq(n[STEP + i], expected);
        }
        for i in 0..POLYS {
            let prior = if i == 0 { zero.clone() } else { p(i - 1) };
            b.when_transition()
                .assert_eq(n[POLY + i], p(i) + advance.clone() * (prior - p(i)));
        }
        let mut limbs = Vec::new();
        for lane in 0..4 {
            let base = LANES_START + lane * LANE_STRIDE;
            for k in 0..18 {
                if k == 8 || k == 17 {
                    assert_base4_digit(b, l[base + k]);
                } else {
                    assert_base8_digit(b, l[base + k]);
                }
            }
            let (lo, hi, x, y, _) = lane_vetkd_exprs::<AB, LANES_START>(l, lane);
            limbs.push([x, y]);
            let flag = v(base + 19);
            b.assert_bool(flag.clone());
            b.assert_zero(
                coeff.clone()
                    * ((hi - AB::Expr::from_u64(X_HI_MAX)) * v(base + 18) + flag.clone()
                        - one.clone()),
            );
            b.assert_zero(coeff.clone() * flag * lo);
            // d0 in 0..6; d9..d14 and the low two bits of d15 complete 46 bits.
            let mut not_seven = one.clone();
            for k in 0..7 {
                not_seven *= v(base) - AB::Expr::from_u64(k);
            }
            b.assert_zero(small.clone() * not_seven);
            for k in 1..18 {
                b.assert_zero(small.clone() * v(base + k));
            }
            for k in 16..18 {
                b.assert_zero(p(41) * coeff.clone() * v(base + k));
            }
            let x = v(base + 15);
            b.assert_zero(
                p(41)
                    * coeff.clone()
                    * x.clone()
                    * (x.clone() - one.clone())
                    * (x.clone() - AB::Expr::from_u64(2))
                    * (x - AB::Expr::from_u64(3)),
            );
            for k in 11..18 {
                b.assert_zero(salt.clone() * v(base + k));
            }
        }
        for j in 0..8 {
            let mut init = zero.clone();
            let mut block = zero.clone();
            if j < 4 {
                for i in 0..12 {
                    init += p(START[i]) * pi[HDR + 8 * i + j].clone();
                    block += p(START[i]) * pi[HDR + 8 * i + 4 + j].clone();
                    b.assert_zero(
                        t(68) * p(END[i]) * (v(P2_POST_OFFSET + j) - pi[COM + 4 * i + j].clone()),
                    );
                }
            }
            b.assert_zero(t(0) * (v(j) - init));
            let mut expected =
                v(P2_POST_OFFSET + j) * (one.clone() - fold.clone()) + fold.clone() * v(j);
            if j < 4 {
                let nc = (2..66).fold(zero.clone(), |x, i| x + n[STEP + i]);
                expected += block * AB::Expr::from(n[STEP + 1])
                    + nc * lane_vetkd_exprs::<AB, LANES_START>(n, j).4
                    + (AB::Expr::from(n[STEP + 67]) + n[STEP + 68])
                        * lane_salt_u32_expr::<AB, LANES_START>(n, j);
            }
            b.when_transition()
                .assert_zero((one.clone() - t(68) - t(69)) * (AB::Expr::from(n[j]) - expected));
        }
        for ch in 0..3 {
            let base = CH_START + ch * CH_STRIDE;
            let z = [eval_limb26(b, l, base), eval_limb26(b, l, base + 9)];
            let q0 = eval_limb26(b, l, base + 18);
            let q1 = eval_limb30(b, l, base + 27);
            let k0 = eval_limb30(b, l, base + 37);
            let k1 = eval_limb30(b, l, base + 47);
            let a = POLY_ACC_START + 2 * ch;
            let g = GRAND_SUM_START + 2 * ch;
            let mut products = [zero.clone(), zero.clone(), zero.clone()];
            for i in 0..5 {
                let x = if i == 4 {
                    [v(a), v(a + 1)]
                } else {
                    limbs[3 - i].clone()
                };
                let w = if i == 0 {
                    [one.clone(), zero.clone()]
                } else {
                    [
                        pi[(i - 1) * 6 + 2 * ch].clone(),
                        pi[(i - 1) * 6 + 2 * ch + 1].clone(),
                    ]
                };
                for j in 0..2 {
                    for k in 0..2 {
                        products[j + k] += coeff.clone() * x[j].clone() * w[k].clone();
                    }
                }
            }
            for j in 0..2 {
                let multiplier = (0..POLYS).fold(zero.clone(), |x, i| {
                    x + p(i) * pi[WEIGHT + 6 * i + 2 * ch + j].clone()
                });
                for k in 0..2 {
                    products[j + k] += fold.clone() * v(a + k) * multiplier.clone();
                }
                products[j] += fold.clone() * v(g + j);
                b.when_first_row().assert_zero(v(g + j));
                b.when_first_row().assert_zero(v(a + j));
                b.when_last_row()
                    .assert_eq(v(g + j), pi[TARGET + 2 * ch + j].clone());
                b.when_transition()
                    .assert_eq(n[a + j], coeff.clone() * z[j].clone());
                b.when_transition().assert_eq(
                    n[g + j],
                    fold.clone() * z[j].clone() + (one.clone() - fold.clone()) * v(g + j),
                );
            }
            let [x, y, w] = products;
            assert_qc_reduction(b, one.clone(), x, y, w, &z[0], &z[1], &q0, &q1, &k0, &k1);
        }
    }
}

fn product(acc: &mut [u128; 3], x: u64, y: u64) {
    let (a, b) = split_qc_26(x);
    let (c, d) = split_qc_26(y);
    acc[0] += (a * c) as u128;
    acc[1] += (a * d + b * c) as u128;
    acc[2] += (b * d) as u128;
}
impl Inputs {
    fn trace(&self, openings: &[Opening]) -> Result<RowMajorMatrix<G>, String> {
        let mut values = SecretVec(vec![G::ZERO; ROWS * WIDTH]);
        let mut p2 = SecretVec(vec![[G::ZERO; 8]; ROWS]);
        let mut grand = [0; 3];
        let mut poly = [0; 3];
        let mut idx = 0;
        for (i, o) in openings.iter().enumerate() {
            let mut state = [G::ZERO; 8];
            for k in START[i]..=END[i] {
                for step in 0..69 {
                    if (step < 2 && k != START[i])
                        || (step == 1 && !(3..11).contains(&i))
                        || (step >= 67 && k != END[i])
                    {
                        continue;
                    }
                    let row = &mut values[idx * WIDTH..(idx + 1) * WIDTH];
                    row[STEP + step] = G::ONE;
                    row[POLY + k] = G::ONE;
                    row[POLY_ACC_START..POLY_ACC_START + 6]
                        .copy_from_slice(&qc_triple_to_limbs(poly));
                    row[GRAND_SUM_START..GRAND_SUM_START + 6]
                        .copy_from_slice(&qc_triple_to_limbs(grand));
                    p2[idx] = match step {
                        0 | 1 => {
                            let h = HDR + 8 * i + step * 4;
                            absorb(&mut state, &self.public[h..h + 4])
                        }
                        2..=65 => {
                            if i == 1 {
                                row[S_COEFF] = G::ONE;
                            }
                            let start = (k - START[i]) * 256 + 4 * (step - 2);
                            let c = &o.coeffs[start..start + 4];
                            for j in 0..4 {
                                fill_vetkd_coeff_lane::<LANES_START>(row, j, c[j]);
                            }
                            for ch in 0..3 {
                                let mut z = [0; 3];
                                product(&mut z, poly[ch], self.powers[3][ch]);
                                for j in 0..3 {
                                    product(&mut z, c[j], self.powers[2 - j][ch]);
                                }
                                product(&mut z, c[3], 1);
                                poly[ch] = fill_qc_reduction_channel::<CH_START>(
                                    row, ch, z[0], z[1], z[2],
                                );
                            }
                            absorb(
                                &mut state,
                                &[G::new(c[0]), G::new(c[1]), G::new(c[2]), G::new(c[3])],
                            )
                        }
                        66 => {
                            for ch in 0..3 {
                                let mut z = [0; 3];
                                product(&mut z, poly[ch], self.weights[k][ch]);
                                product(&mut z, grand[ch], 1);
                                grand[ch] = fill_qc_reduction_channel::<CH_START>(
                                    row, ch, z[0], z[1], z[2],
                                );
                            }
                            poly = [0; 3];
                            state
                        }
                        _ => {
                            let offset = (step - 67) * 4;
                            let words = salt_bytes_to_limbs(&o.salt);
                            for j in 0..4 {
                                fill_vetkd_salt_lane::<LANES_START>(
                                    row,
                                    j,
                                    words[offset + j].as_canonical_u64() as u32,
                                );
                            }
                            absorb(&mut state, &words[offset..offset + 4])
                        }
                    };
                    idx += 1;
                }
            }
            wipe(&mut state);
        }
        debug_assert_eq!(idx, 4009);
        let result = qc_triple_to_limbs(grand);
        if result != self.public[TARGET..] {
            return Err("invalid share equation".into());
        }
        for row in values[idx * WIDTH..].chunks_exact_mut(WIDTH) {
            row[STEP + 69] = G::ONE;
            row[POLY + 60] = G::ONE;
            row[GRAND_SUM_START..GRAND_SUM_START + 6].copy_from_slice(&result);
        }
        permutation_rows(&mut values, WIDTH, &p2);
        Ok(RowMajorMatrix::new(values.take(), WIDTH))
    }
}

#[test]
fn vetkd_share_in_circuit_offsets_and_pair_order() {
    let mut a = vec![vec![0; 256]; 100];
    let b = vec![vec![0; 256]; 10];
    let mut u = vec![vec![0; 256]; 20];
    let mut output = vec![vec![0; 256]; 11];
    a[0][0] = 3;
    u[0][0] = 1;
    let ids: Vec<_> = (1..=9).collect();
    let lambda = lagrange_weights_at(&ids, 0, Q_VETKD).unwrap()[0];
    let mut w: Vec<_> = (0..12)
        .map(|i| Opening {
            coeffs: vec![
                match i {
                    1 => 3,
                    2 => 1 << 45,
                    _ => 0,
                };
                256 * (END[i] - START[i] + 1)
            ],
            salt: [0xdd; 32],
        })
        .collect();
    w[0].coeffs[1] = 11;
    w[1].coeffs[0] = 6;
    w[1].coeffs[2560] = 0;
    w[1].coeffs[5120] = 1;
    w[2].coeffs[0] = 0;
    w[2].coeffs[1] = (1 << 46) - 1;
    w[3].coeffs[2] = 7;
    output[0][0] = 6;
    output[10][0] = Q_VETKD - (1 << 45) - 2;
    output[10][1] = add_qc((1 << 45) - 1, mul_qc(11, lambda));
    output[10][2] = 7;
    let contexts: Vec<_> = (1..=8).map(|x| [x; 32]).collect();
    let mut s = VetKdShare {
        context: [0x33; 32],
        epoch: 1,
        sender: 1,
        signers: &ids,
        pair_contexts: &contexts,
        a: &a,
        b: &b,
        u: &u,
        output: &output,
    };
    let now = std::time::Instant::now();
    let (com, proof) = s.prove(&w).unwrap();
    let elapsed = now.elapsed();
    let now = std::time::Instant::now();
    s.verify(&com, &proof).unwrap();
    eprintln!(
        "VetKdShareAir rows={ROWS} prove={elapsed:?} verify={:?} bytes={}",
        now.elapsed(),
        proof.len()
    );
    s.context[0] ^= 1;
    assert!(s.verify(&com, &proof).is_err());
    w[2].coeffs[0] = 1 << 46;
    assert!(s.prove(&w).is_err());
    w[2].coeffs[0] = 0;
    w[3].coeffs[2] = 8;
    assert!(s.prove(&w).is_err());
}
