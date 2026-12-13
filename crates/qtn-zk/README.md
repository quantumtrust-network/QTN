# `qtn-zk`

Plonky3 (`0.8.0`) Goldilocks + Poseidon2 Zero-Knowledge STARK circuits and deterministic FIPS 203 `ML-KEM-768` verifiable sub-share delivery for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

> **Audit Status Notice**: All five STARK AIRs and deterministic `ML-KEM-768` dispute-replay proofs are implemented and covered by adversarial regression tests, with reproducible parameter checks in [`scripts/verify_lattice_security.py`](../../scripts/verify_lattice_security.py). **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **Goldilocks Poseidon2 Commitments (`poseidon`)**: Canonical width-8 Poseidon2 commitments for committee secret shares (`C_i^(e)`), resharing sub-shares (`D_{i,j}`), and pre-signature nonces (`Y_i^(b,s)`) across both `ML-DSA-65` (`q = 8,380,417`, `1,280` coefficients) and `PQ-vetKD` (`Q_C = 2^52 - 4095`, `2,560` coefficients).
- **Extension-Field RLC Algebra (`field_ext`)**: `F_{q^6} = Z_q[u]/(u^6 - 7)` (`> 129.9`-bit Schwartz-Zippel soundness for `ML-DSA-65`) and 3× independent `Z_{Q_C}` challenges (`> 131.6`-bit soundness for `PQ-vetKD`).
- **Deterministic Verifiable Sub-Share Delivery (`kem_delivery`)**: FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` encrypted sub-share delivery (`1,088`-byte KEM ciphertext) with deterministic on-chain complaint replay (`replay_subshare_complaint`) that uniquely attributes faulty dealers or false accusers without revealing honest shares.
- **Zero-Knowledge STARK Backend (`stark_config`, `mldsa_air`, `vetkd_air`, `reshare`)**: Uses Plonky3 `HidingFriPcs` + `MerkleTreeHidingMmcs` (separately estimated FRI error, `2^16` grinding PoW) to prove:
  - `ReshareDealAir` (`prove_reshare_deal` / `verify_reshare_deal`): Proves an old signer's dealt sub-shares lie on a degree-`< t'` polynomial whose constant term matches its committed share `C_i^(e)`.
  - `ReshareAccAir` (`prove_reshare_accumulate` / `verify_reshare_accumulate`): Proves a new signer accumulated the exact Lagrange combination of qualified sub-shares into `C_j^(e+1)`.
  - `SignDisputeAir` (`prove_sign_dispute` / `verify_sign_dispute`): On-demand fault-only proof (`0 ms` happy-path overhead) proving `v_pub = y + c' * s_i mod (X^256 + 1, q)` against `C_i^(e)` and `Y_i^(b,s)` to defeat Pedersen-compensated tampering.
- **Tight `PQ-vetKD` Ciphertext Range Proof (`vetkd_ct_air`)**: `VetKdCiphertextAir` (`prove_vetkd_ciphertext` / `verify_vetkd_ciphertext`) enforces exact `||(r, e_1)||_∞ <= 3` via a degree-7 vanishing polynomial and exact `u = A^T r + e_1 mod (X^256 + 1, Q_C)` bound to `context_hash`, eliminating relaxed Fiat-Shamir slack on client ciphertexts.
- **Compressed Light-Client Finality Aggregation (`finality_air`)**: `FinalityAggregateAir` (`prove_finality_aggregate` / `verify_finality_aggregate`) aggregates `43-of-64` Poseidon2 WOTS-C Target-Sum (`S = 192`) checkpoint signatures + binary validator Merkle inclusion into a single compact STARK (`88,591 B` vs `142,287 B` for `43` raw `ML-DSA-65` votes — `37.7%` smaller).

## Measured `--release` Benchmarks (Single-Host Reference)

| Circuit | Soundness & ZK | Prove | Verify | Proof Size |
| :--- | :--- | :---: | :---: | :---: |
| `ReshareDealAir` / `ReshareAccAir` (`ML-DSA-65`) | `> 129.9`-bit SZ + ZK FRI | `0.37–0.71 s` | `6–7 ms` | `~193–205 KB` |
| `ReshareDealAir` / `ReshareAccAir` (`PQ-vetKD`) | `> 131.6`-bit SZ + ZK FRI | `1.66–4.10 s` | `8–9 ms` | `~240–257 KB` |
| `SignDisputeAir` (`ML-DSA-65`, fault-only) | `> 128.9`-bit SZ + ZK FRI | `~0.44 s` | `~8 ms` | `~193 KB` |
| `VetKdCiphertextAir` (`||(r, e_1)||_∞ <= 3`) | `> 128.9`-bit SZ + ZK FRI | `~0.90 s` | `~9 ms` | `~232 KB` |
| `FinalityAggregateAir` (`43-of-64` WOTS-C) | `> 171`-bit RLC + FRI | `~1.58 s` | `~3 ms` | `~88.6 KB` |

## Build & Test

Run from the workspace root (`--release` strongly recommended for Plonky3 FRI proving):

```bash
# Run all 12 ZK-STARK, ML-KEM-768 delivery & adversarial rejection tests
cargo test --release -p qtn-zk -- --nocapture

# Run reproducible lattice & STARK soundness audit script
python3 -B scripts/verify_lattice_security.py
```

## Related Crates & Documentation

- Sibling crates: [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Proof modules cover nonce and DKG binding, verifiable signing shares, pair seeds and encrypted vetKD shares. Independent witness blocks run in parallel before an ordered prefix pass. Pair proofs range-check one of eight fixed words per row. The proof system has no independent security review.

The SZ and RLC numbers describe the algebraic checks only. The [protocol 21 assessment](../../docs/threshold-protocol-21.md#proof-error-estimates) separates DEEP-ALI, batching, folding and query errors. Current parameters do not establish 128-bit security for a complete proof.
