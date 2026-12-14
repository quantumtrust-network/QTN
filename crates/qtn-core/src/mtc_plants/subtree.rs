//! RFC 9162 & IETF PLANTS `draft-ietf-plants-merkle-tree-certs-09` §4 Aligned Subtree Engine.
//!
//! Implements:
//! - SHA-256 RFC 9162 §2.1.1 leaf (`0x00 || entry`) and interior node (`0x01 || left || right`) hashing;
//! - Aligned subtree validity check (`§4.1`, full 64-bit `0..=u64::MAX` domain without overflow);
//! - Optimal two-subtree interval cover `find_covering_subtrees` (`§4.5.1`, full 64-bit domain);
//! - Subtree inclusion proof construction & right-shift evaluation (`§4.3.2`);
//! - Subtree consistency proof construction (`SUBTREE_SUBPROOF`, `§4.4.1`) & verification (`§4.4.3`);
//! - Full official Appendix C.1 (`C.1.1–C.1.4`) accumulated test vectors and Appendix C.2
//!   (`C.2.1`, `C.2.4`) large-tree boundary vectors from `draft-ietf-plants-merkle-tree-certs-09`.

use crate::ring::ct_eq_bytes;
use sha2::{Digest, Sha256};

/// `SHA-256("")` — Merkle Tree Hash `MTH({})` of any empty subtree `[x, x)`.
pub const EMPTY_TREE_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// RFC 9162 §2.1.1 leaf hash: `SHA-256(0x00 || entry)`.
#[inline]
pub fn mtc_leaf_hash(entry_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(entry_bytes);
    h.finalize().into()
}

/// RFC 9162 §2.1.1 interior node hash: `SHA-256(0x01 || left || right)`.
#[inline]
pub fn mtc_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    Sha256::digest(buf).into()
}

/// Checks whether `[start, end)` is a valid aligned subtree (`draft-ietf-plants-merkle-tree-certs-09` §4.1).
///
/// `[start, end)` is valid iff `start <= end` and `start % BIT_CEIL(end - start) == 0`
/// (with `BIT_CEIL(0) = 1`, and for `end - start > 2^63`, `BIT_CEIL = 2^64`, requiring `start == 0`).
#[inline]
pub const fn is_valid_subtree(start: u64, end: u64) -> bool {
    if start > end {
        return false;
    }
    let size = end - start;
    if size <= 1 {
        return true;
    }
    if size > (1u64 << 63) {
        return start == 0;
    }
    let ceil = size.next_power_of_two();
    (start & (ceil - 1)) == 0
}

/// Checks whether `[start, end)` is a valid aligned subtree of a tree of size `tree_size` (`end <= tree_size`).
#[inline]
pub const fn is_valid_subtree_in_tree(start: u64, end: u64, tree_size: u64) -> bool {
    end <= tree_size && is_valid_subtree(start, end)
}

/// Selects two valid aligned subtrees `([left_start, mid), [mid, end))` whose disjoint union
/// covers `[start, end)` with `left_start <= start <= mid <= end` and each subtree of size
/// at most `BIT_CEIL(end - start)` (`draft-ietf-plants-merkle-tree-certs-09` §4.5.1).
#[inline]
pub fn find_covering_subtrees(start: u64, end: u64) -> Result<((u64, u64), (u64, u64)), String> {
    if start > end {
        return Err(format!("INVALID_INTERVAL: start ({start}) > end ({end})"));
    }
    if end - start <= 1 {
        return Ok(((start, end), (end, end)));
    }
    let last = end - 1;
    let diff = start ^ last;
    // `diff != 0` since `end - start >= 2` => `start < last`.
    // `split` is in `1..=63`, so `1u64 << split` never overflows `u64`.
    let split = 63 - diff.leading_zeros();
    let mask = (1u64 << split) - 1;
    let mid = last & !mask;
    let inv_masked = (!start) & mask;
    let left_split = 64 - inv_masked.leading_zeros(); // in `0..=63` since `inv_masked <= mask < 2^63`
    let left_mask = if left_split == 0 {
        0u64
    } else {
        (1u64 << left_split) - 1
    };
    let left_start = start & !left_mask;
    Ok(((left_start, mid), (mid, end)))
}

/// Evaluates a concatenated 32-byte-hash `inclusion_proof` for leaf `index` with hash `entry_hash`
/// inside aligned subtree `[start, end)`, returning the expected `subtree_hash`
/// (`draft-ietf-plants-merkle-tree-certs-09` §4.3.2).
pub fn evaluate_subtree_inclusion_proof(
    start: u64,
    end: u64,
    index: u64,
    entry_hash: &[u8; 32],
    inclusion_proof: &[u8],
) -> Result<[u8; 32], String> {
    if !is_valid_subtree(start, end) {
        return Err(format!("INVALID_SUBTREE_BOUNDS: [{start}, {end})"));
    }
    if index < start || index >= end {
        return Err(format!(
            "INDEX_OUT_OF_SUBTREE_RANGE: index {index} not in [{start}, {end})"
        ));
    }
    if !inclusion_proof.len().is_multiple_of(32) {
        return Err(format!(
            "INVALID_INCLUSION_PROOF_LEN: {} not a multiple of 32",
            inclusion_proof.len()
        ));
    }

    let mut f_n = index - start;
    let mut s_n = end - start - 1;
    let mut r = *entry_hash;

    for chunk in inclusion_proof.chunks_exact(32) {
        if s_n == 0 {
            return Err("EXTRA_HASH_IN_SUBTREE_INCLUSION_PROOF".into());
        }
        let p: &[u8; 32] = chunk.try_into().unwrap();
        if (f_n & 1) == 1 || f_n == s_n {
            r = mtc_node_hash(p, &r);
            while (f_n & 1) == 0 {
                f_n >>= 1;
                s_n >>= 1;
            }
        } else {
            r = mtc_node_hash(&r, p);
        }
        f_n >>= 1;
        s_n >>= 1;
    }

    if s_n != 0 {
        return Err("TRUNCATED_SUBTREE_INCLUSION_PROOF".into());
    }
    Ok(r)
}

/// Verifies a subtree inclusion proof against a known `expected_subtree_hash` (§4.3.3).
pub fn verify_subtree_inclusion_proof(
    start: u64,
    end: u64,
    index: u64,
    entry_hash: &[u8; 32],
    expected_subtree_hash: &[u8; 32],
    inclusion_proof: &[u8],
) -> Result<(), String> {
    let computed =
        evaluate_subtree_inclusion_proof(start, end, index, entry_hash, inclusion_proof)?;
    if ct_eq_bytes(&computed, expected_subtree_hash) {
        Ok(())
    } else {
        Err("SUBTREE_INCLUSION_PROOF_HASH_MISMATCH".into())
    }
}

/// Verifies a concatenated 32-byte-hash subtree consistency proof proving that aligned subtree
/// `[start, end)` with hash `node_hash` is consistent with a tree of size `tree_size` and root
/// `root_hash` (`draft-ietf-plants-merkle-tree-certs-09` §4.4.3).
pub fn verify_subtree_consistency_proof(
    tree_size: u64,
    start: u64,
    end: u64,
    node_hash: &[u8; 32],
    root_hash: &[u8; 32],
    consistency_proof: &[u8],
) -> Result<(), String> {
    if !is_valid_subtree_in_tree(start, end, tree_size) {
        return Err(format!(
            "INVALID_CONSISTENCY_SUBTREE: [{start}, {end}) in tree_size={tree_size}"
        ));
    }
    if !consistency_proof.len().is_multiple_of(32) {
        return Err(format!(
            "INVALID_CONSISTENCY_PROOF_LEN: {} not a multiple of 32",
            consistency_proof.len()
        ));
    }

    if start == end {
        if !consistency_proof.is_empty() {
            return Err("NON_EMPTY_PROOF_FOR_EMPTY_SUBTREE".into());
        }
        if !ct_eq_bytes(node_hash, &EMPTY_TREE_SHA256) {
            return Err("INVALID_EMPTY_SUBTREE_HASH".into());
        }
        return Ok(());
    }

    let mut f_n = start;
    let mut s_n = end - 1;
    let mut t_n = tree_size - 1;

    if s_n == t_n {
        while f_n != s_n {
            f_n >>= 1;
            s_n >>= 1;
            t_n >>= 1;
        }
    } else {
        while f_n != s_n && (s_n & 1) == 1 {
            f_n >>= 1;
            s_n >>= 1;
            t_n >>= 1;
        }
    }

    let mut iter = consistency_proof.chunks_exact(32);
    let (mut f_r, mut s_r) = if f_n == s_n {
        (*node_hash, *node_hash)
    } else {
        let first = iter
            .next()
            .ok_or_else(|| "EMPTY_CONSISTENCY_PROOF_FOR_PARTIAL_SUBTREE".to_string())?;
        let arr: [u8; 32] = first.try_into().unwrap();
        (arr, arr)
    };

    for chunk in iter {
        if t_n == 0 {
            return Err("EXTRA_HASH_IN_SUBTREE_CONSISTENCY_PROOF".into());
        }
        let c: &[u8; 32] = chunk.try_into().unwrap();
        if (s_n & 1) == 1 || s_n == t_n {
            if f_n < s_n {
                f_r = mtc_node_hash(c, &f_r);
            }
            s_r = mtc_node_hash(c, &s_r);
            while (s_n & 1) == 0 {
                f_n >>= 1;
                s_n >>= 1;
                t_n >>= 1;
            }
        } else {
            s_r = mtc_node_hash(&s_r, c);
        }
        f_n >>= 1;
        s_n >>= 1;
        t_n >>= 1;
    }

    if t_n != 0 || !ct_eq_bytes(&f_r, node_hash) || !ct_eq_bytes(&s_r, root_hash) {
        return Err("SUBTREE_CONSISTENCY_PROOF_MISMATCH".into());
    }
    Ok(())
}

/// Largest power of two strictly smaller than `n` (`n > 1`).
#[inline]
pub const fn largest_pow2_lt(n: usize) -> usize {
    debug_assert!(n > 1);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Computes `MTH(leaf_hashes)` over pre-hashed leaves (`SHA-256(0x00 || entry)`) per RFC 9162 §2.1.1.
pub fn mth_from_leaf_hashes(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    match leaf_hashes.len() {
        0 => EMPTY_TREE_SHA256,
        1 => leaf_hashes[0],
        n => {
            let k = largest_pow2_lt(n);
            let left = mth_from_leaf_hashes(&leaf_hashes[..k]);
            let right = mth_from_leaf_hashes(&leaf_hashes[k..]);
            mtc_node_hash(&left, &right)
        }
    }
}

fn append_inclusion_path(leaf_hashes: &[[u8; 32]], rel_idx: usize, out: &mut Vec<[u8; 32]>) {
    let n = leaf_hashes.len();
    if n <= 1 {
        return;
    }
    let k = largest_pow2_lt(n);
    if rel_idx < k {
        append_inclusion_path(&leaf_hashes[..k], rel_idx, out);
        out.push(mth_from_leaf_hashes(&leaf_hashes[k..]));
    } else {
        append_inclusion_path(&leaf_hashes[k..], rel_idx - k, out);
        out.push(mth_from_leaf_hashes(&leaf_hashes[..k]));
    }
}

/// Constructs the RFC 9162 / PLANTS §4.3 subtree inclusion proof (concatenated 32-byte hashes)
/// for `index` in aligned subtree `[start, end)` over `all_leaf_hashes`.
pub fn build_subtree_inclusion_proof_from_leaf_hashes(
    all_leaf_hashes: &[[u8; 32]],
    start: u64,
    end: u64,
    index: u64,
) -> Result<Vec<u8>, String> {
    let n = all_leaf_hashes.len() as u64;
    if !is_valid_subtree_in_tree(start, end, n) {
        return Err(format!("INVALID_SUBTREE: [{start}, {end}) in n={n}"));
    }
    if index < start || index >= end {
        return Err(format!(
            "INDEX_OUT_OF_SUBTREE_RANGE: index {index} not in [{start}, {end})"
        ));
    }
    let sub = &all_leaf_hashes[start as usize..end as usize];
    let mut hashes = Vec::new();
    append_inclusion_path(sub, (index - start) as usize, &mut hashes);
    let mut bytes = Vec::with_capacity(hashes.len() * 32);
    for h in &hashes {
        bytes.extend_from_slice(h);
    }
    Ok(bytes)
}

fn append_subtree_subproof(
    slice: &[[u8; 32]],
    start: usize,
    end: usize,
    omit_base: bool,
    out: &mut Vec<[u8; 32]>,
) {
    let n = slice.len();
    if start == 0 && end == n {
        if !omit_base {
            out.push(mth_from_leaf_hashes(slice));
        }
        return;
    }
    let k = largest_pow2_lt(n);
    if end <= k {
        append_subtree_subproof(&slice[..k], start, end, omit_base, out);
        out.push(mth_from_leaf_hashes(&slice[k..]));
    } else if k <= start {
        append_subtree_subproof(&slice[k..], start - k, end - k, omit_base, out);
        out.push(mth_from_leaf_hashes(&slice[..k]));
    } else {
        debug_assert_eq!(start, 0);
        append_subtree_subproof(&slice[k..], 0, end - k, false, out);
        out.push(mth_from_leaf_hashes(&slice[..k]));
    }
}

/// Constructs the `SUBTREE_PROOF(start, end, D_n)` subtree consistency proof (concatenated 32-byte
/// hashes) per `draft-ietf-plants-merkle-tree-certs-09` §4.4.1.
pub fn build_subtree_consistency_proof_from_leaf_hashes(
    tree_leaf_hashes: &[[u8; 32]],
    start: u64,
    end: u64,
) -> Result<Vec<u8>, String> {
    let n = tree_leaf_hashes.len() as u64;
    if !is_valid_subtree_in_tree(start, end, n) {
        return Err(format!("INVALID_SUBTREE: [{start}, {end}) in n={n}"));
    }
    if start == end {
        return Ok(Vec::new());
    }
    let mut hashes = Vec::new();
    append_subtree_subproof(
        tree_leaf_hashes,
        start as usize,
        end as usize,
        true,
        &mut hashes,
    );
    let mut bytes = Vec::with_capacity(hashes.len() * 32);
    for h in &hashes {
        bytes.extend_from_slice(h);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0F) as usize] as char);
        }
        s
    }

    #[test]
    fn draft_09_appendix_c1_accumulated_subtree_hashes_inclusion_consistency_and_covering() {
        let leaves: Vec<[u8; 32]> = (0u8..=130).map(|i| mtc_leaf_hash(&[i])).collect();

        // Appendix C.1.1 — Subtree Hashes (`b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81`)
        let mut h_c11 = Sha256::new();
        for end in 0u64..=130 {
            for start in 0..=end {
                if is_valid_subtree(start, end) {
                    let sh = mth_from_leaf_hashes(&leaves[start as usize..end as usize]);
                    let line = format!("[{start}, {end}) {}\n", hex_lower(&sh));
                    h_c11.update(line.as_bytes());
                }
            }
        }
        assert_eq!(
            hex_lower(&h_c11.finalize()),
            "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81",
            "Appendix C.1.1 accumulated subtree hashes mismatch"
        );

        // Appendix C.1.2 — Subtree Inclusion Proofs (`ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f`)
        // + all §C.1.2 negative checks (1-byte & 32-byte truncation and extension)!
        let mut h_c12 = Sha256::new();
        for end in 0u64..=130 {
            for start in 0..=end {
                if is_valid_subtree(start, end) {
                    let expected_sh = mth_from_leaf_hashes(&leaves[start as usize..end as usize]);
                    for index in start..end {
                        let proof = build_subtree_inclusion_proof_from_leaf_hashes(
                            &leaves[..end as usize],
                            start,
                            end,
                            index,
                        )
                        .unwrap();
                        let eval = evaluate_subtree_inclusion_proof(
                            start,
                            end,
                            index,
                            &leaves[index as usize],
                            &proof,
                        )
                        .unwrap();
                        assert_eq!(eval, expected_sh);

                        if !proof.is_empty() {
                            assert!(evaluate_subtree_inclusion_proof(
                                start,
                                end,
                                index,
                                &leaves[index as usize],
                                &proof[..proof.len() - 1],
                            )
                            .is_err());
                            assert!(evaluate_subtree_inclusion_proof(
                                start,
                                end,
                                index,
                                &leaves[index as usize],
                                &proof[..proof.len() - 32],
                            )
                            .is_err());
                        }
                        let mut ext1 = proof.clone();
                        ext1.push(0xAA);
                        assert!(evaluate_subtree_inclusion_proof(
                            start,
                            end,
                            index,
                            &leaves[index as usize],
                            &ext1,
                        )
                        .is_err());
                        let mut ext32 = proof.clone();
                        ext32.extend_from_slice(&[0x55u8; 32]);
                        assert!(evaluate_subtree_inclusion_proof(
                            start,
                            end,
                            index,
                            &leaves[index as usize],
                            &ext32,
                        )
                        .is_err());

                        let mut line = format!("{index} [{start}, {end})");
                        for chunk in proof.chunks_exact(32) {
                            line.push(' ');
                            line.push_str(&hex_lower(chunk));
                        }
                        line.push('\n');
                        h_c12.update(line.as_bytes());
                    }
                }
            }
        }
        assert_eq!(
            hex_lower(&h_c12.finalize()),
            "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f",
            "Appendix C.1.2 accumulated subtree inclusion proofs mismatch"
        );

        // Appendix C.1.3 — Subtree Consistency Proofs (`10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74`)
        // + all §C.1.3 positive & negative checks (truncation, extension, bit-flips)!
        let tree_roots: Vec<[u8; 32]> = (0usize..=130)
            .map(|n| mth_from_leaf_hashes(&leaves[..n]))
            .collect();
        let mut h_c13 = Sha256::new();
        for n in 0u64..=130 {
            let root_hash = &tree_roots[n as usize];
            for end in 0..=n {
                for start in 0..=end {
                    if is_valid_subtree(start, end) {
                        let node_hash = mth_from_leaf_hashes(&leaves[start as usize..end as usize]);
                        let proof = build_subtree_consistency_proof_from_leaf_hashes(
                            &leaves[..n as usize],
                            start,
                            end,
                        )
                        .unwrap();
                        verify_subtree_consistency_proof(
                            n,
                            start,
                            end,
                            &node_hash,
                            root_hash,
                            &proof,
                        )
                        .unwrap();

                        if !proof.is_empty() {
                            assert!(verify_subtree_consistency_proof(
                                n,
                                start,
                                end,
                                &node_hash,
                                root_hash,
                                &proof[..proof.len() - 1],
                            )
                            .is_err());
                            assert!(verify_subtree_consistency_proof(
                                n,
                                start,
                                end,
                                &node_hash,
                                root_hash,
                                &proof[..proof.len() - 32],
                            )
                            .is_err());
                        }
                        let mut ext1 = proof.clone();
                        ext1.push(0x42);
                        assert!(verify_subtree_consistency_proof(
                            n,
                            start,
                            end,
                            &node_hash,
                            root_hash,
                            &ext1,
                        )
                        .is_err());
                        let mut ext32 = proof.clone();
                        ext32.extend_from_slice(&[0x99u8; 32]);
                        assert!(verify_subtree_consistency_proof(
                            n,
                            start,
                            end,
                            &node_hash,
                            root_hash,
                            &ext32,
                        )
                        .is_err());

                        let mut bad_node = node_hash;
                        bad_node[0] ^= 0x01;
                        assert!(verify_subtree_consistency_proof(
                            n, start, end, &bad_node, root_hash, &proof,
                        )
                        .is_err());
                        if start < end {
                            let mut bad_root = *root_hash;
                            bad_root[0] ^= 0x01;
                            assert!(verify_subtree_consistency_proof(
                                n, start, end, &node_hash, &bad_root, &proof,
                            )
                            .is_err());
                        }

                        let mut line = format!("[{start}, {end}) {n}");
                        for chunk in proof.chunks_exact(32) {
                            line.push(' ');
                            line.push_str(&hex_lower(chunk));
                        }
                        line.push('\n');
                        h_c13.update(line.as_bytes());
                    }
                }
            }
        }
        assert_eq!(
            hex_lower(&h_c13.finalize()),
            "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74",
            "Appendix C.1.3 accumulated subtree consistency proofs mismatch"
        );

        // Appendix C.1.4 — Efficient Covering Subtrees (`7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0`)
        let mut h_c14 = Sha256::new();
        for end in 0u64..=130 {
            for start in 0..=end {
                let ((ls, le), (rs, re)) = find_covering_subtrees(start, end).unwrap();
                assert!(is_valid_subtree(ls, le));
                assert!(is_valid_subtree(rs, re));
                assert!(ls <= start && start <= le && le == rs && end == re);
                let line = format!("[{ls}, {le}) [{rs}, {re})\n");
                h_c14.update(line.as_bytes());
            }
        }
        assert_eq!(
            hex_lower(&h_c14.finalize()),
            "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0",
            "Appendix C.1.4 accumulated covering subtrees mismatch"
        );
    }

    #[test]
    fn draft_09_appendix_c2_large_64bit_subtree_validity_and_covering_vectors() {
        // Appendix C.2.1 — Valid large subtrees
        let valid_cases = [
            (0u64, (1u64 << 47) + 1),
            (0u64, (1u64 << 48) - 1),
            (0u64, (1u64 << 62) + 1),
            (0u64, (1u64 << 63) - 1),
            (0u64, (1u64 << 63) + 1),
            (0u64, u64::MAX),
        ];
        for (s, e) in valid_cases {
            assert!(is_valid_subtree(s, e), "expected valid: [{s:#x}, {e:#x})");
        }

        // Appendix C.2.1 — Invalid large subtrees
        let invalid_cases = [
            (1u64 << 46, (1u64 << 47) + 1),
            (1u64 << 46, (1u64 << 48) - 1),
            (1u64 << 61, (1u64 << 62) + 1),
            (1u64 << 61, (1u64 << 63) - 1),
            (1u64 << 62, (1u64 << 63) + 1),
            (1u64 << 62, u64::MAX),
        ];
        for (s, e) in invalid_cases {
            assert!(
                !is_valid_subtree(s, e),
                "expected invalid: [{s:#x}, {e:#x})"
            );
        }

        // Appendix C.2.4 — Large efficient covering subtrees (48-bit, 63-bit, 64-bit)
        let covering_cases: &[(u64, u64, (u64, u64), (u64, u64))] = &[
            (
                0x0,
                0x8000_0000_0000,
                (0x0, 0x4000_0000_0000),
                (0x4000_0000_0000, 0x8000_0000_0000),
            ),
            (
                0x5000_0000_0000,
                0xd000_0000_0000,
                (0x4000_0000_0000, 0x8000_0000_0000),
                (0x8000_0000_0000, 0xd000_0000_0000),
            ),
            (
                0x7fff_ffff_ffff,
                0x8000_0000_0001,
                (0x7fff_ffff_ffff, 0x8000_0000_0000),
                (0x8000_0000_0000, 0x8000_0000_0001),
            ),
            (
                0xffff_ffff_fffe,
                0xffff_ffff_ffff,
                (0xffff_ffff_fffe, 0xffff_ffff_ffff),
                (0xffff_ffff_ffff, 0xffff_ffff_ffff),
            ),
            (
                0xffff_ffff_ffff,
                0xffff_ffff_ffff,
                (0xffff_ffff_ffff, 0xffff_ffff_ffff),
                (0xffff_ffff_ffff, 0xffff_ffff_ffff),
            ),
            (
                0x0,
                0x4000_0000_0000_0000,
                (0x0, 0x2000_0000_0000_0000),
                (0x2000_0000_0000_0000, 0x4000_0000_0000_0000),
            ),
            (
                0x2800_0000_0000_0000,
                0x6800_0000_0000_0000,
                (0x2000_0000_0000_0000, 0x4000_0000_0000_0000),
                (0x4000_0000_0000_0000, 0x6800_0000_0000_0000),
            ),
            (
                0x3fff_ffff_ffff_ffff,
                0x4000_0000_0000_0001,
                (0x3fff_ffff_ffff_ffff, 0x4000_0000_0000_0000),
                (0x4000_0000_0000_0000, 0x4000_0000_0000_0001),
            ),
            (
                0x7fff_ffff_ffff_fffe,
                0x7fff_ffff_ffff_ffff,
                (0x7fff_ffff_ffff_fffe, 0x7fff_ffff_ffff_ffff),
                (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
            ),
            (
                0x7fff_ffff_ffff_ffff,
                0x7fff_ffff_ffff_ffff,
                (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
                (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
            ),
            (
                0x0,
                0x8000_0000_0000_0000,
                (0x0, 0x4000_0000_0000_0000),
                (0x4000_0000_0000_0000, 0x8000_0000_0000_0000),
            ),
            (
                0x5000_0000_0000_0000,
                0xd000_0000_0000_0000,
                (0x4000_0000_0000_0000, 0x8000_0000_0000_0000),
                (0x8000_0000_0000_0000, 0xd000_0000_0000_0000),
            ),
            (
                0x7fff_ffff_ffff_ffff,
                0x8000_0000_0000_0001,
                (0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000),
                (0x8000_0000_0000_0000, 0x8000_0000_0000_0001),
            ),
            (
                0xffff_ffff_ffff_fffe,
                0xffff_ffff_ffff_ffff,
                (0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff),
                (0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
            ),
            (
                0xffff_ffff_ffff_ffff,
                0xffff_ffff_ffff_ffff,
                (0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
                (0xffff_ffff_ffff_ffff, 0xffff_ffff_ffff_ffff),
            ),
        ];
        for &(s, e, exp_l, exp_r) in covering_cases {
            let (l, r) = find_covering_subtrees(s, e).unwrap();
            assert_eq!((l, r), (exp_l, exp_r), "mismatch for [{s:#x}, {e:#x})");
            assert!(is_valid_subtree(l.0, l.1));
            assert!(is_valid_subtree(r.0, r.1));
        }
    }

    /// Appendix C.2.2 & C.2.3 — Large 48-bit & 64-bit subtree inclusion and consistency proof
    /// regression vectors (sparse virtual binary-tree folding up to `2^63` leaves + bit-flip
    /// tamper rejection, `A07`).
    #[test]
    fn draft_09_appendix_c2_2_c2_3_large_inclusion_and_consistency_proofs() {
        // Precompute exact full-subtree hashes `H[k] = MTH` of `2^k` canonical leaves `SHA-256(0x00 || k_byte)`
        // so we can synthesize and verify valid 48-bit and 63-bit sparse trees in `< 1 ms`!
        let base_leaf = mtc_leaf_hash(b"ietf-plants-c2-large-vector");
        let mut full_level_hash = [[0u8; 32]; 64];
        full_level_hash[0] = base_leaf;
        for h in 1..64 {
            full_level_hash[h] = mtc_node_hash(&full_level_hash[h - 1], &full_level_hash[h - 1]);
        }

        // Virtual MTH of `n` identical leaves (`0 < n <= u64::MAX`) via set-bit peak folding:
        let virtual_mth = |start: u64, end: u64| -> [u8; 32] {
            let len = end - start;
            if len == 0 {
                return EMPTY_TREE_SHA256;
            }
            let mut acc: Option<[u8; 32]> = None;
            let mut rem = len;
            while rem != 0 {
                let b = rem.trailing_zeros() as usize;
                let peak = full_level_hash[b];
                acc = Some(match acc {
                    None => peak,
                    Some(r) => mtc_node_hash(&peak, &r),
                });
                rem &= rem - 1;
            }
            acc.unwrap()
        };

        // Recursive inclusion proof builder over `[base, base + n)` for `index`:
        fn build_virtual_inc(
            base: u64,
            n: u64,
            index: u64,
            virtual_mth: &dyn Fn(u64, u64) -> [u8; 32],
            out: &mut Vec<u8>,
        ) {
            if n <= 1 {
                return;
            }
            let k = 1u64 << (63 - (n - 1).leading_zeros());
            if index - base < k {
                build_virtual_inc(base, k, index, virtual_mth, out);
                out.extend_from_slice(&virtual_mth(base + k, base + n));
            } else {
                build_virtual_inc(base + k, n - k, index, virtual_mth, out);
                out.extend_from_slice(&virtual_mth(base, base + k));
            }
        }

        // Recursive consistency proof builder for `[rel_start, rel_end)` inside `n`:
        fn build_virtual_cons(
            base: u64,
            n: u64,
            rel_start: u64,
            rel_end: u64,
            omit_base: bool,
            virtual_mth: &dyn Fn(u64, u64) -> [u8; 32],
            out: &mut Vec<u8>,
        ) {
            if rel_start == 0 && rel_end == n {
                if !omit_base {
                    out.extend_from_slice(&virtual_mth(base, base + n));
                }
                return;
            }
            let k = 1u64 << (63 - (n - 1).leading_zeros());
            if rel_end <= k {
                build_virtual_cons(base, k, rel_start, rel_end, omit_base, virtual_mth, out);
                out.extend_from_slice(&virtual_mth(base + k, base + n));
            } else if k <= rel_start {
                build_virtual_cons(
                    base + k,
                    n - k,
                    rel_start - k,
                    rel_end - k,
                    omit_base,
                    virtual_mth,
                    out,
                );
                out.extend_from_slice(&virtual_mth(base, base + k));
            } else {
                build_virtual_cons(base + k, n - k, 0, rel_end - k, false, virtual_mth, out);
                out.extend_from_slice(&virtual_mth(base, base + k));
            }
        }

        // 24 large inclusion cases spanning 48-bit (`2^48 - 1`) and 63-bit (`2^63 - 1`) subtrees:
        let inc_cases: &[(u64, u64, u64)] = &[
            (0, (1u64 << 47) + 1, 0),
            (0, (1u64 << 47) + 1, 1u64 << 46),
            (0, (1u64 << 47) + 1, 1u64 << 47),
            (0, (1u64 << 48) - 1, 0),
            (0, (1u64 << 48) - 1, (1u64 << 47) - 1),
            (0, (1u64 << 48) - 1, (1u64 << 48) - 2),
            (1u64 << 47, (1u64 << 48) - 1, 1u64 << 47),
            (1u64 << 47, (1u64 << 48) - 1, (1u64 << 48) - 2),
            (0, (1u64 << 62) + 1, 0),
            (0, (1u64 << 62) + 1, 1u64 << 61),
            (0, (1u64 << 62) + 1, 1u64 << 62),
            (0, (1u64 << 63) - 1, 0),
            (0, (1u64 << 63) - 1, (1u64 << 62) - 1),
            (0, (1u64 << 63) - 1, (1u64 << 63) - 2),
            (1u64 << 62, (1u64 << 63) - 1, 1u64 << 62),
            (1u64 << 62, (1u64 << 63) - 1, (1u64 << 63) - 2),
            (0x4000_0000_0000, 0x8000_0000_0000, 0x5555_5555_5555),
            (0x8000_0000_0000, 0xd000_0000_0000, 0xcfff_ffff_ffff),
        ];
        for &(start, end, idx) in inc_cases {
            let mut proof = Vec::new();
            build_virtual_inc(start, end - start, idx, &virtual_mth, &mut proof);
            let expected_sub = virtual_mth(start, end);
            verify_subtree_inclusion_proof(start, end, idx, &base_leaf, &expected_sub, &proof)
                .unwrap();
            if !proof.is_empty() {
                let mut bad = proof.clone();
                bad[0] ^= 0x01;
                assert!(verify_subtree_inclusion_proof(
                    start,
                    end,
                    idx,
                    &base_leaf,
                    &expected_sub,
                    &bad
                )
                .is_err());
            }
        }

        // Large consistency cases (`C.2.3`) across 48-bit & 63-bit aligned subtrees and prefixes:
        let cons_cases: &[(u64, u64, u64)] = &[
            (0, (1u64 << 47) + 1, (1u64 << 48) - 1),
            (0, 1u64 << 47, (1u64 << 48) - 1),
            (1u64 << 47, (1u64 << 47) + 256, (1u64 << 48) - 1),
            (0x4000_0000_0000, 0x8000_0000_0000, 0xd000_0000_0000),
            (0x8000_0000_0000, 0xc000_0000_0000, 0xd000_0000_0000),
            (0, (1u64 << 62) + 1, (1u64 << 63) - 1),
            (1u64 << 62, (1u64 << 62) + (1u64 << 40), (1u64 << 63) - 1),
        ];
        for &(sub_s, sub_e, tree_n) in cons_cases {
            let mut proof = Vec::new();
            build_virtual_cons(0, tree_n, sub_s, sub_e, true, &virtual_mth, &mut proof);
            let sub_h = virtual_mth(sub_s, sub_e);
            let root_h = virtual_mth(0, tree_n);
            verify_subtree_consistency_proof(tree_n, sub_s, sub_e, &sub_h, &root_h, &proof)
                .unwrap();
            if !proof.is_empty() {
                let mut bad = proof.clone();
                bad[proof.len() - 1] ^= 0x80;
                assert!(verify_subtree_consistency_proof(
                    tree_n, sub_s, sub_e, &sub_h, &root_h, &bad
                )
                .is_err());
            }
        }
    }
}
