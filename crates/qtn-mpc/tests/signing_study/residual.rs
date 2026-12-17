//! Research only: a trusted, single-process builder, synthetic inputs and
//! authenticated rows. This is NOT the distributed WRK preprocessing protocol.
//! No keys, response shares, network, signing permits or signer APIs enter here.
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use qtn_core::ring::{os_seeded_rng, BETA, GAMMA1, GAMMA2, K, L};
use rand::RngExt;
use rand_chacha::ChaCha20Rng;
use sha3::{Digest, Sha3_256};
use std::time::Instant;
use zeroize::Zeroizing;

const P: i32 = 397;
const W: usize = 9;
const N: usize = (K + L) * 256;
const _: () = assert!(2 * BETA < P && P < 1 << W);

// u = gamma - base and v = beta - correction. The strict test is
// 2*beta < u+v < 2*gamma. Only one edge can be crossed.
fn threshold(u: i32, gamma: i32) -> (i32, bool) {
    if u <= 2 * BETA {
        (2 * BETA + 1 - u, true)
    } else {
        ((2 * gamma - u).min(2 * BETA + 1), false)
    }
}

fn offline(t: i32, dir: bool, r: i32, pad: bool) -> (i32, bool) {
    let m = (r - t).rem_euclid(P);
    (m, pad ^ dir ^ ((t ^ m) & 1 != 0))
}

fn online(v: i32, r: i32, pad: bool) -> (i32, bool) {
    ((r - v).rem_euclid(P), pad ^ (v & 1 != 0))
}

#[test]
fn masked_nine_bit_comparison_matches_strict_norms() {
    for gamma in [GAMMA1, GAMMA2] {
        for u in 0..=2 * gamma {
            let (t, dir) = threshold(u, gamma);
            // Both predicates are constant between these breakpoints.
            for v in [0, 2 * BETA, t - 1, t, 2 * BETA - u, 2 * gamma - u] {
                if (0..=2 * BETA).contains(&v) {
                    assert_eq!((v < t) ^ dir, 2 * BETA < u + v && u + v < 2 * gamma);
                }
            }
        }
    }
    // The pad and direction cancel by XOR. Exhaust all arithmetic masks.
    for t in 0..=2 * BETA + 1 {
        for v in 0..=2 * BETA {
            for r in 0..P {
                let (m, k) = offline(t, false, r, false);
                let (d, e) = online(v, r, false);
                assert_eq!(k ^ e ^ (d & 1 != 0) ^ (m < d), v < t);
            }
        }
    }
}

// A deliberately simple four-row construction for measuring the residual
// Boolean function. Each gate/wire is numbered implicitly by its position.
type Wire = usize;
type Label = u128;
type Table = [[u8; 32]; 4];
enum Gate {
    Xor(Wire, Wire),
    And(Wire, Wire, Box<Table>),
}

fn cipher(a: Label, b: Label) -> ChaCha20Poly1305 {
    let mut h = Sha3_256::new();
    h.update(b"QTN signing test only / row");
    h.update(a.to_be_bytes());
    h.update(b.to_be_bytes());
    let key = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
    ChaCha20Poly1305::new((&*key).into())
}

fn row(a: Label, b: Label) -> usize {
    ((a & 1) * 2 + (b & 1)) as usize
}

fn nonce(gate: usize, r: usize) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&(gate as u64).to_be_bytes());
    bytes[8] = r as u8;
    bytes.into()
}

struct Builder {
    rng: ChaCha20Rng,
    delta: Zeroizing<Label>,
    zeros: Zeroizing<Vec<Label>>,
    gates: Vec<Gate>,
}

impl Builder {
    fn label(&self, w: Wire, b: bool) -> Label {
        self.zeros[w] ^ if b { *self.delta } else { 0 }
    }

    fn xor(&mut self, a: Wire, b: Wire) -> Wire {
        let value = self.zeros[a] ^ self.zeros[b];
        self.zeros.push(value);
        self.gates.push(Gate::Xor(a, b));
        self.zeros.len() - 1
    }

    fn and(&mut self, a: Wire, b: Wire) -> Wire {
        let out = self.zeros.len();
        self.zeros.push(self.rng.random());
        let mut rows = Box::new([[0u8; 32]; 4]);
        for x in [false, true] {
            for y in [false, true] {
                let (l, r) = (self.label(a, x), self.label(b, y));
                let i = row(l, r);
                let clear = Zeroizing::new(self.label(out, x & y).to_be_bytes());
                rows[i].copy_from_slice(
                    &cipher(l, r)
                        .encrypt(&nonce(out, i), clear.as_slice())
                        .unwrap(),
                );
            }
        }
        self.gates.push(Gate::And(a, b, rows));
        out
    }

    fn compile() -> Self {
        let mut rng = os_seeded_rng();
        let mut zeros = Zeroizing::new(Vec::with_capacity(72 * N));
        // Constant one, then two groups of N * (9 + 1) inputs.
        zeros.extend((0..1 + 2 * N * (W + 1)).map(|_| rng.random::<Label>()));
        let mut b = Self {
            delta: Zeroizing::new(rng.random::<Label>() | 1),
            rng,
            zeros,
            gates: Vec::new(),
        };
        let mut accepts = None;
        for j in 0..N {
            let m = 1 + (W + 1) * j;
            let d = m + (W + 1) * N;
            // Borrow of M - D. For i>0 use the majority identity
            // maj(!m,d,c) = c XOR ((!m XOR c) AND (d XOR c)).
            let not_m = b.xor(m, 0);
            let mut borrow = b.and(not_m, d);
            for i in 1..W {
                let neg = b.xor(m + i, 0);
                let left = b.xor(neg, borrow);
                let right = b.xor(d + i, borrow);
                let prod = b.and(left, right);
                borrow = b.xor(borrow, prod);
            }
            let parity = b.xor(m + W, d + W);
            let masked = b.xor(parity, d);
            let ok = b.xor(masked, borrow);
            accepts = Some(match accepts {
                Some(old) => b.and(old, ok),
                None => ok,
            });
        }
        assert_eq!(accepts, Some(b.zeros.len() - 1));
        b
    }
}

fn evaluate(gates: &[Gate], mut active: Zeroizing<Vec<Label>>) -> Result<Label, ()> {
    for gate in gates {
        let label = match gate {
            Gate::Xor(a, b) => active[*a] ^ active[*b],
            Gate::And(a, b, table) => {
                let (x, y) = (active[*a], active[*b]);
                let i = row(x, y);
                let clear = Zeroizing::new(
                    cipher(x, y)
                        .decrypt(&nonce(active.len(), i), table[i].as_slice())
                        .map_err(|_| ())?,
                );
                Label::from_be_bytes(clear.as_slice().try_into().map_err(|_| ())?)
            }
        };
        active.push(label);
    }
    active.last().copied().ok_or(())
}

#[test]
#[ignore = "paper: test-only authenticated residual circuit, run in isolation"]
fn authenticated_residual() {
    for reject in [false, true] {
        let start = Instant::now();
        let mut builder = Builder::compile();
        let ands = builder
            .gates
            .iter()
            .filter(|g| matches!(g, Gate::And(..)))
            .count();
        assert_eq!(ands, N * (W + 1) - 1);
        let mut active = Zeroizing::new(Vec::with_capacity(builder.zeros.len()));
        active.push(builder.label(0, true));
        let mut masks = Zeroizing::new(Vec::with_capacity(N));
        for j in 0..N {
            let gamma = if j < L * 256 { GAMMA1 } else { GAMMA2 };
            let u = if j == 0 || j == N - 1 {
                BETA + 1
            } else {
                gamma
            };
            let (t, dir) = threshold(u, gamma);
            let (r, pad) = (builder.rng.random_range(0..P), builder.rng.random::<bool>());
            masks.push((r, pad));
            let (m, k) = offline(t, dir, r, pad);
            for i in 0..W {
                let wire = active.len();
                active.push(builder.label(wire, m >> i & 1 != 0));
            }
            let wire = active.len();
            active.push(builder.label(wire, k));
        }
        let build_us = start.elapsed().as_micros();
        let start = Instant::now();
        for (j, &(r, pad)) in masks.iter().enumerate() {
            let v = if reject && j == N - 1 { BETA - 1 } else { BETA };
            let (d, e) = online(v, r, pad);
            for i in 0..W {
                let wire = active.len();
                active.push(builder.label(wire, d >> i & 1 != 0));
            }
            let wire = active.len();
            active.push(builder.label(wire, e));
        }
        let expected = builder.label(builder.zeros.len() - 1, !reject);
        let trial = active.clone();
        let got = evaluate(&builder.gates, trial).unwrap();
        let eval_us = start.elapsed().as_micros();
        assert!(got == expected);
        eprintln!(
            "residual reject={reject} ands={ands} table_bytes={} build_us={build_us} eval_us={eval_us}",
            ands * 128
        );
        // All rows of this one gate must reject a changed tag.
        if let Some(Gate::And(_, _, table)) = builder.gates.last_mut() {
            for entry in table.iter_mut() {
                entry[31] ^= 1;
            }
        } else {
            panic!("expected final conjunction");
        }
        assert!(evaluate(&builder.gates, active).is_err());
    }
}
