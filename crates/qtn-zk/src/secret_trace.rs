//! Zeroizing flat matrix storage (`ZeroizingFlatMatrix`) and SIMD-vectorized (`Packing` /
//! `ExtensionPacking` + `rayon` `par_chunks_exact_mut`) trace & permutation row generators.

use crate::poseidon::{
    P2_HALF_FULL_ROUNDS, P2_PARTIAL_ROUNDS, P2_SBOX_DEGREE, P2_SBOX_REGISTERS, P2_WIDTH,
};
use p3_field::{Field, PackedValue, PrimeCharacteristicRing};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::num_cols;
use rayon::prelude::*;
use std::ops::{Deref, DerefMut};

/// Exact column width of [`p3_poseidon2_air::Poseidon2Air`] for `KoalaBear` width 16 (`164`).
pub const P2_KOALA16_NUM_COLS: usize = num_cols::<
    P2_WIDTH,
    P2_SBOX_DEGREE,
    P2_SBOX_REGISTERS,
    P2_HALF_FULL_ROUNDS,
    P2_PARTIAL_ROUNDS,
>();

/// Volatile memory wipe ensuring secret field buffers are physically zeroed before deallocation.
#[inline]
pub fn wipe<T: Copy + Default>(values: &mut [T]) {
    for v in values {
        // SAFETY: each reference points to a live initialized `T`, and `T::default()` is zero.
        unsafe {
            std::ptr::write_volatile(v, T::default());
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Guarded flat vector that physically wipes its contents on `Drop` (including early `?` returns
/// and unwinding).
pub struct SecretVec<T: Copy + Default>(pub Vec<T>);

impl<T: Copy + Default> Drop for SecretVec<T> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl<T: Copy + Default> Deref for SecretVec<T> {
    type Target = Vec<T>;
    fn deref(&self) -> &Vec<T> {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for SecretVec<T> {
    fn deref_mut(&mut self) -> &mut Vec<T> {
        &mut self.0
    }
}

/// Flat row-major matrix storage that physically wipes all secret trace cells on `Drop`.
///
/// All STARK private main traces and permutation witness matrices in `qtn-zk` are built inside
/// `ZeroizingFlatMatrix` using `par_chunks_exact_mut` so no unzeroized scratch copies remain if
/// witness validation fails mid-flight.
pub struct ZeroizingFlatMatrix<T: Copy + Default + Send + Sync> {
    values: Vec<T>,
    width: usize,
}

impl<T: Copy + Default + Send + Sync> Drop for ZeroizingFlatMatrix<T> {
    fn drop(&mut self) {
        if !self.values.is_empty() {
            wipe(&mut self.values);
        }
    }
}

impl<T: Copy + Default + Send + Sync> ZeroizingFlatMatrix<T> {
    pub fn new_zeroed(height: usize, width: usize) -> Self {
        Self {
            values: vec![T::default(); height * width],
            width,
        }
    }

    #[inline]
    pub fn height(&self) -> usize {
        if self.width == 0 {
            0
        } else {
            self.values.len() / self.width
        }
    }

    #[inline]
    pub fn width(&self) -> usize {
        self.width
    }

    #[inline]
    pub fn as_slice(&self) -> &[T] {
        &self.values
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.values
    }

    /// Transfers ownership into a [`RowMajorMatrix<T>`] without allocating or copying.
    ///
    /// Erasure boundary note (`Z03`): callers MUST only invoke `into_row_major()` at the final
    /// infallible handoff into upstream Plonky3 (`Pcs::commit` / `p3_uni_stark::prove`) after all
    /// witness validation and LogUp bus-balance checks have succeeded, so every early `Err` path
    /// physically wipes all crate-owned buffers via `Drop`. Once moved into upstream Plonky3's
    /// `RowMajorMatrix`, internal LDE/Merkle scratch buffers are managed by upstream `p3_*` crates.
    #[inline]
    pub fn into_row_major(mut self) -> RowMajorMatrix<T> {
        let width = self.width;
        let vec = std::mem::take(&mut self.values);
        RowMajorMatrix::new(vec, width)
    }
}

/// Generates `Poseidon2KoalaBear<16>` (`S-box = x^3`, `RF = 8`, `RP = 20`) trace columns directly
/// into `values` (row stride `row_stride`, writing `0..P2_KOALA16_NUM_COLS` per row) using full
/// `<KoalaBear as Field>::Packing` SIMD vectorization (4-wide NEON / 8-wide AVX2 / 16-wide AVX-512)
/// across `rayon` `par_chunks_exact_mut`.
///
/// Every thread-local packed state array is physically wiped with `write_volatile` before exit.
pub fn permutation_rows_koala16(
    values: &mut [KoalaBear],
    row_stride: usize,
    inputs: &[[KoalaBear; P2_WIDTH]],
) {
    type Packed = <KoalaBear as Field>::Packing;
    let pack_w = Packed::WIDTH;
    assert!(row_stride >= P2_KOALA16_NUM_COLS);
    assert_eq!(values.len(), row_stride * inputs.len());
    assert_eq!(
        inputs.len() % pack_w,
        0,
        "trace height must be a multiple of Packing::WIDTH ({pack_w})"
    );

    values
        .par_chunks_exact_mut(row_stride * pack_w)
        .zip(inputs.par_chunks_exact(pack_w))
        .for_each(|(rows_chunk, input_chunk)| {
            // 1. Write initial inputs `0..16` for each lane.
            for (lane, inp) in input_chunk.iter().enumerate() {
                let row = &mut rows_chunk[lane * row_stride..(lane + 1) * row_stride];
                row[0..P2_WIDTH].copy_from_slice(inp);
            }

            // 2. Pack `pack_w` permutations into SIMD registers `[Packed; 16]`.
            let mut state: [Packed; P2_WIDTH] = Packed::pack_columns(input_chunk);
            GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);

            let mut col_cursor = P2_WIDTH;

            // 3. Beginning 4 full rounds (`x -> (x + rc)^3`, external MDS).
            for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL {
                for (s, &rc) in state.iter_mut().zip(rc_round.iter()) {
                    *s += rc;
                    *s = s.cube();
                }
                GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
                for lane in 0..pack_w {
                    let row = &mut rows_chunk[lane * row_stride..(lane + 1) * row_stride];
                    for i in 0..P2_WIDTH {
                        row[col_cursor + i] = state[i].as_slice()[lane];
                    }
                }
                col_cursor += P2_WIDTH;
            }

            // 4. 20 partial rounds (`state[0] -> (state[0] + rc)^3`, internal diffusion).
            for &rc in &KOALABEAR_POSEIDON2_RC_16_INTERNAL {
                state[0] += rc;
                state[0] = state[0].cube();
                let post_s0 = state[0];
                for lane in 0..pack_w {
                    rows_chunk[lane * row_stride + col_cursor] = post_s0.as_slice()[lane];
                }
                col_cursor += 1;
                GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
            }

            // 5. Ending 4 full rounds (`x -> (x + rc)^3`, external MDS).
            for rc_round in &KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL {
                for (s, &rc) in state.iter_mut().zip(rc_round.iter()) {
                    *s += rc;
                    *s = s.cube();
                }
                GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
                for lane in 0..pack_w {
                    let row = &mut rows_chunk[lane * row_stride..(lane + 1) * row_stride];
                    for i in 0..P2_WIDTH {
                        row[col_cursor + i] = state[i].as_slice()[lane];
                    }
                }
                col_cursor += P2_WIDTH;
            }
            debug_assert_eq!(col_cursor, P2_KOALA16_NUM_COLS);

            // Physically wipe packed SIMD state registers.
            wipe(&mut state);
        });
}
