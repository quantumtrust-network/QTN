# `qtn-mpc`

Pure-Rust `arXiv:2601.20917` **Profile P2** zero-hardware-trust Multiparty Computation (MPC) for threshold FIPS 204 `ML-DSA-65` in **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

`qtn-mpc` eliminates all trusted-dealer and plaintext-aggregator trust assumptions from `ML-DSA-65` key generation, offline nonce preprocessing, and online rejection sampling—with **zero TEE / SGX / Nitro / vendor hardware dependencies**. It implements the `qtn_core::stash::NoncePreprocessor` and `qtn_core::signer::RejectionEvaluator` seams directly so committees can swap from local Devnet simulation to zero-hardware-trust MPC without changing ledger or ACME verification semantics.

> **Audit Status Notice**: `qtn-mpc` implements dealerless `9-of-13` / `t-of-n` Profile P2 MPC in pure Rust and is wired into `qtn-node`'s `CH_MPC_OFFLINE` runtime (`qtn-signer --mpc-self-test`). **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001 §3.3 & §5](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **Constant-Time SWAR `GF(2^8)` Field & Active Shamir Checks (`gf256`)**:
  - Branchless 8-lane SWAR `GF(2^8)` arithmetic (AES polynomial `x^8 + x^4 + x^3 + x + 1`), Shamir sharing/reconstruction, and Reed-Solomon degree-`d` / degree-`2d` parity-check syndrome verification for malicious-majority/dishonest-minority tamper detection.
- **Dealerless Honest-Majority & 2-Party Fallback Primitives (`shamir_mpc`)**:
  - Damgård-Nielsen / 2PC Beaver triple multiplication, dealerless `f + 1` `daBit` and `edaBit` generation (`2^19`, `2^20`, `q`), Kogge-Stone / carry-save binary circuits, and exact FIPS 204 `HighBits` evaluation in secret-shared form.
- **Dealerless `ML-DSA-65` DKG (`dkg`)**:
  - `run_profile_p2_dkg`: Generates exact FIPS 204 `U[-4, 4]` secret vectors `(s_1, s_2)` via `f + 1` binary `mod 9` MPC, opens **only** `t_full = A * s_1 + s_2`, lifts `s_1` shares to degree `t - 1`, and binds every replica share to a Goldilocks Poseidon2 commitment `C_i^(1)` from `qtn-zk`.
- **Offline Nonce MPC (`offline`)**:
  - `ProfileP2NoncePreprocessor` (implements `qtn_core::stash::NoncePreprocessor`): Runs dealerless `f + 1` `mod 2γ₁` nonce sampling (`y ∈ [-(γ₁ - 1), γ₁]`) plus oblivious `edaBit` `HighBits(A * y)` truncation so **raw `w = A * y` and `y` never open in plaintext**, emitting binding Poseidon2 nonce commitments `Y_i^(b,s)`.
- **Private MPC Rejection Evaluation (`online`)**:
  - `ProfileP2RejectionEvaluator` (implements `qtn_core::signer::RejectionEvaluator`) and zero-gateway `mpc_sign_bundle_private`: Evaluates FIPS 204 `||z||_∞ < γ₁ - β`, `||r_0||_∞ < γ₂ - β`, `||ct_0||_∞ < γ₂`, and hint count `<= ω` privately inside MPC, opening **only a 1-bit `accept` gate per slot** (`opened_z_slots == 1`). Rejected slots are zeroized immediately without ever opening `z_sum`, while in-MPC Pedersen and Slot-0 `HighBits` checks catch both uncompensated and Pedersen-compensated (`-B^{-1} A δ`) Byzantine tampering.
- **Network Wire Framing (`wire`)**:
  - `MpcOfflineWireMessage`: Length-validated `postcard` framing carried inside signed `CH_MPC_OFFLINE` envelopes by `qtn-node`.

## Measured `--release` Performance (Single-Host Simulating Full `9-of-13` Committee)

| Phase (`9-of-13` `ML-DSA-65`) | Wall-Clock (All 13/9 Parties Simulated Locally) | Key Security Invariant |
| :--- | :---: | :--- |
| Dealerless DKG (`run_profile_p2_dkg`) | `~0.71 s` | Only `t_full = A s_1 + s_2` opens; `||s_1||_∞, ||s_2||_∞ <= 4` |
| Offline Nonce MPC (full width-18 bundle) | `~9.2 s` (`~512 ms/slot`) | Only `w_1 = HighBits(A y)` opens; raw `w` & `y` remain shared |
| Private Rejection Sign (`mpc_sign_bundle_private`) | `~15.2 s` (3 slots checked) | `opened_z_slots == 1`; all rejected `z_sum` zeroized unopened |

## Build & Test

Run from the workspace root (`--release` strongly recommended):

```bash
# Run all 7 Profile P2 MPC tests (GF(2^8) SWAR, Shamir/edaBits, 9-of-13 DKG/Nonce/Sign & Byzantine tamper tests)
cargo test --release -p qtn-mpc -- --nocapture

# Run the standalone qtn-signer 3-of-5 Profile P2 MPC self-test
cargo build --release -p qtn-node --bin qtn-signer
./target/release/qtn-signer --mpc-self-test
```

## Related Crates & Documentation

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-core`](../qtn-core/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

`active` runs one holder per participant. Signing batches Beaver openings by layer, masks MAC residual checks and aborts on disagreement. The nine-party online test uses public offline test vectors. `active::ceremony` produces per-holder DKG shares and bound 18-slot nonce bundles. `binding` checks frozen offline inputs. `Prepared` consumes independent inventory once for its original group. Full distributed preprocessing cost remains an acceptance gate. The Profile P2 example retains its single-process model.

Protocol 21 uses RS-consistent openings for random squares, short sampling flags and DKG public outputs. The offline folds and online signing retain separate authenticated checks. See [the protocol notes](../../docs/threshold-protocol-21.md#proof-error-estimates) for the assumptions and measurement limits.
