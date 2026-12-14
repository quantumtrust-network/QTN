//! `PairRoot` and `PairSession` derivation over `Poseidon2KoalaBear<16>` (Rate 8, Capacity 8).
//! Both four-permutation sponges share the exact same private 256-bit pairwise key across all
//! 8 rows of the repeating cycle (`ROWS = 128` for the `HidingFriPcs` disclosure budget).

use crate::field_ext::split_qc_26;
use crate::lookup_range::{ab_assert_zero, ab_assert_zero_tr, eval_poseidon2_koala16_air};
use crate::poseidon::{
    bytes_to_digest, digest_to_bytes, salt_bytes_to_u16_limbs, P2_RATE, P2_WIDTH, Q_VETKD,
};
use crate::secret_trace::{
    permutation_rows_koala16, wipe, SecretVec, ZeroizingFlatMatrix, P2_KOALA16_NUM_COLS,
};
use crate::stark_config::{
    prover_stark_config, verifier_stark_config, QtnStarkProof, Val, ZkStarkProofV3,
    AIR_ID_PAIR_SEED_DERIVE,
};
use crate::threshold::{strict_postcard, Hash, MAX_PROOF};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear};
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify};

const P2_POST_OFFSET: usize = P2_KOALA16_NUM_COLS - P2_WIDTH;
const STEP: usize = P2_KOALA16_NUM_COLS;
const WORDS: usize = STEP + 8;
const BITS: usize = WORDS + 16;
const WIDTH: usize = BITS + 32;
// Repeat the fixed 8-row schedule 16 times (`128 >= 80`) for `HidingFriPcs` query disclosure budget.
const ROWS: usize = 128;

pub(super) fn absorb(state: &mut [KoalaBear; P2_WIDTH], chunk: &[KoalaBear]) -> [KoalaBear; P2_WIDTH] {
    debug_assert!(chunk.len() <= P2_RATE);
    for (v, x) in state.iter_mut().zip(chunk) {
        *v += *x;
    }
    let input = *state;
    default_koalabear_poseidon2_16().permute_mut(state);
    input
}

/// Deterministically derives a 32-byte pairwise root or session digest from `(context, key)`
/// using 4 `Poseidon2KoalaBear<16>` Rate-8 permutations over `16 x u16` limbs each.
pub fn derive(context: &Hash, key: &Hash) -> Hash {
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    for bound in [context, key] {
        let mut words = salt_bytes_to_u16_limbs(bound);
        for chunk in words.chunks_exact(P2_RATE) {
            let mut copy = absorb(&mut state, chunk);
            wipe(&mut copy);
        }
        wipe(&mut words);
    }
    let result = digest_to_bytes(state[..8].try_into().unwrap());
    wipe(&mut state);
    result
}

/// Computes the legacy pairwise 52-bit `Q_VETKD` polynomial mask commitment over `(context, mask, salt)`.
pub fn mask_commitment(context: &Hash, mask: &[u64], salt: &Hash) -> Result<Hash, String> {
    if mask.len() != 256 || mask.iter().any(|&x| x >= Q_VETKD) {
        return Err("invalid pair mask".into());
    }
    let mut state = [KoalaBear::ZERO; P2_WIDTH];
    let mut ctx_words = salt_bytes_to_u16_limbs(context);
    for v in ctx_words.chunks_exact(P2_RATE) {
        let mut copy = absorb(&mut state, v);
        wipe(&mut copy);
    }
    wipe(&mut ctx_words);

    for c in mask.chunks_exact(4) {
        let mut limbs = [KoalaBear::ZERO; 8];
        for m in 0..4 {
            let (lo, hi) = split_qc_26(c[m]);
            limbs[2 * m] = KoalaBear::new(lo as u32);
            limbs[2 * m + 1] = KoalaBear::new(hi as u32);
        }
        let mut copy = absorb(&mut state, &limbs);
        wipe(&mut copy);
        wipe(&mut limbs);
    }

    let mut salt_words = salt_bytes_to_u16_limbs(salt);
    for v in salt_words.chunks_exact(P2_RATE) {
        let mut copy = absorb(&mut state, v);
        wipe(&mut copy);
    }
    wipe(&mut salt_words);

    let result = digest_to_bytes(state[..8].try_into().unwrap());
    wipe(&mut state);
    Ok(result)
}

#[derive(Clone, Default)]
pub struct PairSeedDeriveAir;

impl PairSeedDeriveAir {
    #[inline(never)]
    fn eval_schedule<AB: AirBuilder<F = Val>>(b: &mut AB) {
        let (local_vec, next_vec, pi): (Vec<AB::Expr>, Vec<AB::Expr>, Vec<AB::Expr>) = {
            let main = b.main();
            let l = main.current_slice();
            let n = main.next_slice();
            (
                l.iter().map(|v| (*v).into()).collect(),
                n.iter().map(|v| (*v).into()).collect(),
                b.public_values().iter().map(|v| (*v).into()).collect(),
            )
        };
        let sel = |i: usize| local_vec[STEP + i].clone();

        for i in 0..8 {
            b.when_first_row()
                .assert_eq(sel(i), AB::Expr::from_bool(i == 0));
            ab_assert_zero_tr(b, next_vec[STEP + i].clone() - sel((i + 7) % 8));
        }
        b.when_last_row().assert_one(sel(7));

        for word in 0..16 {
            ab_assert_zero_tr(
                b,
                local_vec[WORDS + word].clone() - next_vec[WORDS + word].clone(),
            );
        }
        let mut selected_even = AB::Expr::ZERO;
        let mut selected_odd = AB::Expr::ZERO;
        for step in 0..8 {
            selected_even += sel(step) * local_vec[WORDS + 2 * step].clone();
            selected_odd += sel(step) * local_vec[WORDS + 2 * step + 1].clone();
        }
        let mut val_even = AB::Expr::ZERO;
        let mut val_odd = AB::Expr::ZERO;
        for bit in 0..16 {
            let be = local_vec[BITS + bit].clone();
            let bo = local_vec[BITS + 16 + bit].clone();
            ab_assert_zero(b, be.clone() * (be.clone() - AB::Expr::ONE));
            ab_assert_zero(b, bo.clone() * (bo.clone() - AB::Expr::ONE));
            let scale = AB::Expr::from_u32(1u32 << bit);
            val_even += scale.clone() * be;
            val_odd += scale * bo;
        }
        ab_assert_zero(b, selected_even - val_even);
        ab_assert_zero(b, selected_odd - val_odd);

        for j in 0..P2_WIDTH {
            let first = if j < 8 { pi[j].clone() } else { AB::Expr::ZERO };
            b.when_first_row().assert_eq(local_vec[j].clone(), first);
            let mut rhs = local_vec[P2_POST_OFFSET + j].clone() * (AB::Expr::ONE - sel(3) - sel(7));
            if j < 8 {
                rhs += sel(7) * pi[j].clone()
                    + sel(0) * pi[8 + j].clone()
                    + sel(3) * pi[16 + j].clone()
                    + sel(4) * pi[24 + j].clone()
                    + (sel(1) + sel(5)) * local_vec[WORDS + j].clone()
                    + (sel(2) + sel(6)) * local_vec[WORDS + 8 + j].clone();
                for (row, offset) in [(3, 32), (7, 40)] {
                    ab_assert_zero(
                        b,
                        sel(row) * (local_vec[P2_POST_OFFSET + j].clone() - pi[offset + j].clone()),
                    );
                }
            }
            ab_assert_zero_tr(b, next_vec[j].clone() - rhs);
        }
    }
}

impl BaseAir<Val> for PairSeedDeriveAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        48
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for PairSeedDeriveAir {
    fn eval(&self, b: &mut AB) {
        eval_poseidon2_koala16_air(b);
        Self::eval_schedule(b);
    }
}

pub struct PairStatement {
    pub root_context: Hash,
    pub session_context: Hash,
    pub root: Hash,
    pub session_seed: Hash,
}

impl PairStatement {
    fn inputs(&self) -> Result<Vec<Val>, String> {
        let mut v = Vec::with_capacity(48);
        v.extend_from_slice(&salt_bytes_to_u16_limbs(&self.root_context));
        v.extend_from_slice(&salt_bytes_to_u16_limbs(&self.session_context));
        v.extend_from_slice(&bytes_to_digest(&self.root)?);
        v.extend_from_slice(&bytes_to_digest(&self.session_seed)?);
        Ok(v)
    }

    pub fn prove(&self, key: &Hash) -> Result<Vec<u8>, String> {
        let public = self.inputs()?;
        let mut trace_mat = ZeroizingFlatMatrix::<Val>::new_zeroed(ROWS, WIDTH);
        let mut inputs = SecretVec(Vec::with_capacity(ROWS));

        for (ctx, expected) in [
            (&self.root_context, self.root),
            (&self.session_context, self.session_seed),
        ] {
            let mut state = [Val::ZERO; P2_WIDTH];
            for data in [ctx, key] {
                let mut words = salt_bytes_to_u16_limbs(data);
                for chunk in words.chunks_exact(P2_RATE) {
                    inputs.push(absorb(&mut state, chunk));
                }
                wipe(&mut words);
            }
            let got = digest_to_bytes(state[..8].try_into().unwrap());
            wipe(&mut state);
            if got != expected {
                return Err("pair opening mismatch".into());
            }
        }

        let mut key_words = salt_bytes_to_u16_limbs(key);
        for (i, row) in trace_mat
            .as_mut_slice()
            .chunks_exact_mut(WIDTH)
            .enumerate()
        {
            let step = i % 8;
            row[STEP + step] = Val::ONE;
            row[WORDS..BITS].copy_from_slice(&key_words);
            let w_even = u16::from_le_bytes([key[4 * step], key[4 * step + 1]]);
            let w_odd = u16::from_le_bytes([key[4 * step + 2], key[4 * step + 3]]);
            for bit in 0..16 {
                row[BITS + bit] = Val::from_u16((w_even >> bit) & 1);
                row[BITS + 16 + bit] = Val::from_u16((w_odd >> bit) & 1);
            }
        }
        wipe(&mut key_words);

        for i in 8..ROWS {
            let q = inputs[i % 8];
            inputs.push(q);
        }
        permutation_rows_koala16(trace_mat.as_mut_slice(), WIDTH, &inputs);
        drop(inputs); // Physically wipe `SecretVec` permutation inputs immediately before PCS handoff.

        let config = prover_stark_config();
        let proof = prove(
            &config,
            &PairSeedDeriveAir::default(),
            trace_mat.into_row_major(),
            &public,
        )
        .map_err(|e| format!("pair proving error {e:?}"))?;
        let fri_bytes = postcard::to_allocvec(&proof).map_err(|e| e.to_string())?;
        ZkStarkProofV3::seal(AIR_ID_PAIR_SEED_DERIVE, &public, fri_bytes)
    }

    pub fn verify(&self, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > MAX_PROOF {
            return Err("oversized pair proof".into());
        }
        let public = self.inputs()?;
        let env = ZkStarkProofV3::open_and_check(AIR_ID_PAIR_SEED_DERIVE, &public, bytes)?;
        let proof: QtnStarkProof =
            strict_postcard(&env.fri_proof_bytes).map_err(|e| e.to_string())?;
        if proof.degree_bits != ROWS.ilog2() as usize + 1 {
            return Err("unexpected pair proof degree".into());
        }
        verify(
            verifier_stark_config(),
            &PairSeedDeriveAir::default(),
            &proof,
            &public,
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
    eprintln!("PairSeedDeriveAir (KoalaBear V3) bytes={}", proof.len());
    s.verify(&proof).unwrap();
    s.session_context[29] ^= 1;
    assert!(s.verify(&proof).is_err());
    assert!(s.prove(&k).is_err());
}
