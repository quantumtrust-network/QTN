# `qtn-mpc`

Hardware-accelerated accountable Multiparty Computation (MPC) for single-stack threshold FIPS 204 `ML-DSA-65` and Module-MP12 `PQ-vetKD` trapdoor keygen/resharing in **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

`qtn-mpc` eliminates all trusted-dealer, plaintext-aggregator, `IdealFunctionality`, and ring-Pedersen assumptions from `ML-DSA-65` key generation, offline 16-slot nonce preprocessing, online private rejection sampling, and Module-MP12 trapdoor DKG/resharing—with **zero TEE / SGX / Nitro / vendor hardware dependencies**.

> **Audit Status Notice**: `qtn-mpc` implements dynamic `t-of-n` (`NodeId > 20`) accountable MPC in pure Rust (`vmull_p64` on `aarch64`, `_mm_clmulepi64_si128` on `x86_64`) and is wired into `qtn-node`'s ceremony & worker runtime (`qtn-signer --mpc-self-test`). **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001 §3.3 & §5](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **Hardware `GF(2^128)` SPDZ MACs & 128-Way Bit-Sliced Comparators (`gf2_128_hw`, `gf256`)**:
  - `aarch64` `vmull_p64` and `x86_64` `_mm_clmulepi64_si128` carryless `GF(2^128)` multiplication (with verified constant-time portable fallback), 128-way bit-sliced 24-bit modular interval comparators, and SWAR `GF(2^8)` Shamir + Reed-Solomon syndrome checks.
- **1-RTT Mutually Authenticated PQ AEAD Channels & Echo Transcript Gate (`aead_channel`)**:
  - Session-level 1-RTT `ML-KEM-768` + `ML-DSA-65` mutual handshake establishing direction-isolated `ChaCha20-Poly1305` streams, incremental `EchoTranscriptHasher` quorum permits (`1` signature per signer before `OpenWinner`), and `SignedDisputeBroadcastFrame` equivocation evidence.
- **ESC Cut-and-Choose `daBit` & 16-Slot Pre-Filtered Offline Nonces (`dabit_esc`, `offline`, `shamir_mpc`)**:
  - Extended Sacrificing & Cut-and-Choose `daBit` compiler (~`4.0` core `Fq6` triples per `daBit` at `f = 4`), 6-round AEAD 16-slot pre-signature pipeline (`PreSigBundleManifestV3`), and offline bad-boundary `w_0` pre-filtering raising online first-slot FIPS 204 acceptance above `55%` (`> 62%` measured).
- **Pre-Open MAC Gate & Fault-Isolated Online Signing (`online`, `active`)**:
  - Evaluates all four FIPS 204 rejection predicates privately inside MPC (`opened_z_slots == 1`; rejected slots NEVER open `z` and immediately `Zeroize`). Unresponsive peers trigger non-slashable `ExcludeSilent` liveness retry, while active broadcast equivocation or share poisoning freezes before `OpenWinner` and emits verifiable `Equivocation` / `InvalidShare` evidence.
- **Dynamic `ML-DSA-65` & Module-MP12 Trapdoor DKG / Resharing (`dkg`, `vetkd_trapdoor_dkg`)**:
  - `run_profile_p2_dkg_for_ids` (`Poseidon2KoalaBear` share commitments, arbitrary `NodeId > 20`) and Schur-complement `12 × 12` Module-MP12 trapdoor DKG + cross-epoch `MPK = (rho_A, B)` bit-invariant `t-of-n -> t'-of-n'` resharing (`run_distributed_mp12_trapdoor_dkg_aead` / `run_distributed_mp12_trapdoor_reshare_aead`).

## Build & Test

Run from the workspace root (`--release` strongly recommended):

```bash
# Run all hardware GF(2^128), AEAD channel, ESC daBit, MP12 trapdoor & Byzantine fault-isolation tests
cargo test --release -p qtn-mpc -- --test-threads=1

# Run the standalone qtn-signer 3-of-5 Profile P2 MPC self-test
cargo build --release -p qtn-node --bin qtn-signer
./target/release/qtn-signer --mpc-self-test
```

## Related Crates & Documentation

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-core`](../qtn-core/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Accountable MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
