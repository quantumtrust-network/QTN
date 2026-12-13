//! Wipe field buffers owned by this crate, including on early return. The
//! proving library takes ownership of the final trace and its own workspace.
use crate::{mldsa_air::P2_NUM_COLS, poseidon::poseidon2_8_air_constants};
use p3_goldilocks::{GenericPoseidon2LinearLayersGoldilocks, Goldilocks};
use std::{
    borrow::BorrowMut,
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
};

pub(crate) fn wipe<T: Copy + Default>(values: &mut [T]) {
    for v in values {
        // SAFETY: each pointer comes from a unique live element. Default
        // produces a valid zero element for the fields/arrays used here.
        unsafe {
            std::ptr::write_volatile(v, T::default());
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub(crate) struct SecretVec<T: Copy + Default>(pub Vec<T>);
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
impl<T: Copy + Default> SecretVec<T> {
    pub fn take(mut self) -> Vec<T> {
        std::mem::take(&mut self.0)
    }
}

/// Build the subtrace one row at a time. No second matrix or unguarded
/// copy of the entire input trace is handed to the permutation helper.
pub(crate) fn permutation_rows(
    values: &mut [Goldilocks],
    width: usize,
    inputs: &[[Goldilocks; 8]],
) {
    use rayon::prelude::*;
    let constants = poseidon2_8_air_constants();
    assert_eq!(values.len(), width * inputs.len());
    values
        .par_chunks_exact_mut(width)
        .zip(inputs.par_iter())
        .for_each(|(row, input)| {
            let mut scratch = [MaybeUninit::new(Goldilocks::default()); P2_NUM_COLS];
            p3_poseidon2_air::generate_trace_rows_for_perm::<
                Goldilocks,
                GenericPoseidon2LinearLayersGoldilocks,
                8,
                7,
                0,
                4,
                22,
            >(scratch.as_mut_slice().borrow_mut(), *input, &constants);
            for (dst, src) in row.iter_mut().zip(&mut scratch) {
                // SAFETY: the entire row starts initialized. Plonky3 writes
                // initialized field elements to each successive column.
                unsafe {
                    *dst = src.assume_init_read();
                    std::ptr::write_volatile(src, MaybeUninit::new(Goldilocks::default()));
                }
            }
        });
}
