//! PairRoot and PairSession use two separate four-permutation sponges.
//! The same private 256-bit input is constrained on all eight rows.
use super::*;
use crate::poseidon::{bytes_to_digest, digest_to_bytes};
use crate::threshold::{strict_postcard, Hash, MAX_PROOF};
use p3_goldilocks::default_goldilocks_poseidon2_8;
use p3_symmetric::Permutation;

const STEP: usize = P2_NUM_COLS;
const WORDS: usize = STEP + 8;
const BITS: usize = WORDS + 8;
const WIDTH: usize = BITS + 32;
// Repeat the fixed schedule for the PCS hiding budget without reducing FRI queries.
const ROWS: usize = 128;

pub(super) fn permutation_rows(
    values: &mut [Goldilocks],
    width: usize,
    inputs: Vec<[Goldilocks; 8]>,
) {
    let mut matrix = generate_trace_rows::<
        Goldilocks,
        GenericPoseidon2LinearLayersGoldilocks,
        P2_WIDTH,
        P2_SBOX_DEGREE,
        P2_SBOX_REGISTERS,
        P2_HALF_FULL_ROUNDS,
        P2_PARTIAL_ROUNDS,
    >(inputs, &poseidon2_8_air_constants(), 0);
    for (row, p2) in values
        .chunks_exact_mut(width)
        .zip(matrix.values.chunks_exact(P2_NUM_COLS))
    {
        row[..P2_NUM_COLS].copy_from_slice(p2);
    }
    matrix.values.fill(Goldilocks::ZERO);
}

pub(super) fn absorb(state: &mut [Goldilocks; 8], chunk: &[Goldilocks]) -> [Goldilocks; 8] {
    for (v, x) in state.iter_mut().zip(chunk) {
        *v += *x
    }
    let input = *state;
    default_goldilocks_poseidon2_8().permute_mut(state);
    input
}

/// Context is the full 32-byte H_D of the root or session descriptor.
pub fn derive(context: &Hash, key: &Hash) -> Hash {
    let mut state = [Goldilocks::ZERO; 8];
    for bound in [context, key] {
        for chunk in salt_bytes_to_limbs(bound).chunks_exact(4) {
            let _ = absorb(&mut state, chunk);
        }
    }
    let result = digest_to_bytes(state[..4].try_into().unwrap());
    state.fill(Goldilocks::ZERO);
    result
}

pub fn mask_commitment(context: &Hash, mask: &[u64], salt: &Hash) -> Result<Hash, String> {
    if mask.len() != 256 || mask.iter().any(|&x| x >= Q_VETKD) {
        return Err("invalid pair mask".into());
    }
    let mut state = [Goldilocks::ZERO; 8];
    for v in salt_bytes_to_limbs(context).chunks_exact(4) {
        let _ = absorb(&mut state, v);
    }
    for c in mask.chunks_exact(4) {
        let _ = absorb(
            &mut state,
            &[
                Goldilocks::new(c[0]),
                Goldilocks::new(c[1]),
                Goldilocks::new(c[2]),
                Goldilocks::new(c[3]),
            ],
        );
    }
    for v in salt_bytes_to_limbs(salt).chunks_exact(4) {
        let _ = absorb(&mut state, v);
    }
    Ok(digest_to_bytes(state[..4].try_into().unwrap()))
}

#[derive(Clone)]
pub struct PairSeedDeriveAir(GoldilocksPoseidon2Air8);
impl Default for PairSeedDeriveAir {
    fn default() -> Self {
        Self(Poseidon2Air::new(poseidon2_8_air_constants()))
    }
}
impl BaseAir<Goldilocks> for PairSeedDeriveAir {
    fn width(&self) -> usize {
        WIDTH
    }
    fn num_public_values(&self) -> usize {
        24
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(8)
    }
}
impl<AB: AirBuilder<F = Goldilocks>> Air<AB> for PairSeedDeriveAir {
    fn eval(&self, b: &mut AB) {
        self.0.eval(
            &mut SubAirBuilder::<_, GoldilocksPoseidon2Air8, AB::Var>::new(b, 0..P2_NUM_COLS),
        );
        let main = b.main();
        let l = main.current_slice();
        let n = main.next_slice();
        let pi: Vec<AB::Expr> = b.public_values().iter().map(|v| (*v).into()).collect();
        let sel = |i: usize| AB::Expr::from(l[STEP + i]);
        for i in 0..8 {
            b.when_first_row()
                .assert_eq(sel(i), AB::Expr::from_bool(i == 0));
            b.when_transition().assert_eq(n[STEP + i], sel((i + 7) % 8));
        }
        b.when_last_row().assert_one(sel(7));
        // The selector cycles once per eight rows. Keep the words fixed for
        // the entire trace and range-check one selected word on every row.
        let k = &l[WORDS..BITS];
        let mut selected = AB::Expr::ZERO;
        for word in 0..8 {
            b.when_transition().assert_eq(k[word], n[WORDS + word]);
            selected += sel(word) * k[word];
        }
        let mut value = AB::Expr::ZERO;
        for bit in 0..32 {
            b.assert_bool(l[BITS + bit]);
            value += AB::Expr::from_u64(1 << bit) * l[BITS + bit];
        }
        b.assert_eq(selected, value);
        for j in 0..8 {
            let first = if j < 4 { pi[j].clone() } else { AB::Expr::ZERO };
            b.when_first_row().assert_eq(l[j], first);
            let mut rhs = AB::Expr::from(l[P2_POST_OFFSET + j]) * (AB::Expr::ONE - sel(3) - sel(7));
            if j < 4 {
                rhs += sel(7) * pi[j].clone()
                    + sel(0) * pi[4 + j].clone()
                    + sel(3) * pi[8 + j].clone()
                    + sel(4) * pi[12 + j].clone()
                    + (sel(1) + sel(5)) * k[j].clone()
                    + (sel(2) + sel(6)) * k[4 + j].clone();
                for (row, offset) in [(3, 16), (7, 20)] {
                    b.when(sel(row))
                        .assert_eq(l[P2_POST_OFFSET + j], pi[offset + j].clone());
                }
            }
            b.when_transition().assert_eq(n[j], rhs);
        }
    }
}
pub struct PairStatement {
    pub root_context: Hash,
    pub session_context: Hash,
    pub root: Hash,
    pub session_seed: Hash,
}
impl PairStatement {
    fn inputs(&self) -> Result<Vec<Goldilocks>, String> {
        let mut v = salt_bytes_to_limbs(&self.root_context).to_vec();
        v.extend(salt_bytes_to_limbs(&self.session_context));
        v.extend(bytes_to_digest(&self.root)?);
        v.extend(bytes_to_digest(&self.session_seed)?);
        Ok(v)
    }
    pub fn prove(&self, key: &Hash) -> Result<Vec<u8>, String> {
        let mut values = vec![Goldilocks::ZERO; ROWS * WIDTH];
        let mut inputs = Vec::new();
        for (ctx, expected) in [
            (&self.root_context, self.root),
            (&self.session_context, self.session_seed),
        ] {
            let mut state = [Goldilocks::ZERO; 8];
            for data in [ctx, key] {
                for chunk in salt_bytes_to_limbs(data).chunks_exact(4) {
                    inputs.push(absorb(&mut state, chunk));
                }
            }
            if digest_to_bytes(state[..4].try_into().unwrap()) != expected {
                return Err("pair opening mismatch".into());
            }
        }
        for (i, row) in values.chunks_exact_mut(WIDTH).enumerate() {
            row[STEP + i % 8] = Goldilocks::ONE;
            row[WORDS..BITS].copy_from_slice(&salt_bytes_to_limbs(key));
            for j in 0..32 {
                row[BITS + j] = Goldilocks::new(((key[4 * (i % 8) + j / 8] >> (j % 8)) & 1) as u64);
            }
        }
        permutation_rows(&mut values, WIDTH, inputs.repeat(ROWS / 8));
        let proof = prove(
            &prover_stark_config(),
            &PairSeedDeriveAir::default(),
            RowMajorMatrix::new(values, WIDTH),
            &self.inputs()?,
        )
        .map_err(|e| format!("pair proving error {e:?}"))?;
        postcard::to_allocvec(&proof).map_err(|e| e.to_string())
    }
    pub fn verify(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > MAX_PROOF {
            return Err("oversized pair proof".into());
        }
        let proof: QtnStarkProof = strict_postcard(bytes).map_err(|e| e.to_string())?;
        if proof.degree_bits != ROWS.ilog2() as usize + 1 {
            return Err("unexpected pair proof degree".into());
        }
        verify(
            &verifier_stark_config(),
            &PairSeedDeriveAir::default(),
            &proof,
            &self.inputs()?,
        )
        .map_err(|e| format!("invalid pair proof {e:?}"))
    }
}
#[test]
fn pair_seed_only_opens_one_session() {
    let k = std::array::from_fn(|i| (i as u8).wrapping_mul(197));
    let mut s = PairStatement {
        root_context: [12; 32],
        session_context: [24; 32],
        root: derive(&[12; 32], &k),
        session_seed: derive(&[24; 32], &k),
    };
    let proof = s.prove(&k).unwrap();
    eprintln!("PairSeedDeriveAir bytes={}", proof.len());
    s.verify(&proof).unwrap();
    s.session_context[29] ^= 1;
    assert!(s.verify(&proof).is_err());
    assert!(s.prove(&k).is_err());
}
