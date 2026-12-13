# `qtn-zk`

Plonky3 (`0.8.0`) 31-bit **`KoalaBear`** quintic-extension (`BinomialExtensionField<KoalaBear, 5>`, `p^5 ≈ 2^154.94`) + `Poseidon2KoalaBear<16>` + SIMD LogUp Zero-Knowledge STARK circuits and deterministic FIPS 203 `ML-KEM-768` verifiable sub-share delivery for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

> **Audit Status Notice**: All STARK AIRs achieve **`>= 132.5`-bit provable single-proof composite soundness** (separating DEEP-ALI, batching, FRI folding, and query errors) as verified in [`scripts/verify_lattice_security.py`](../../scripts/verify_lattice_security.py). **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **`KoalaBear` Quintic-Extension & `Poseidon2` Commitments (`stark_config`, `poseidon`, `secret_trace`)**:
  - 31-bit `KoalaBear` (`p = 2^31 - 2^24 + 1`) + degree-5 extension field, 9-limb `Perm24` `MerkleTreeHidingMmcs` (`139.45`-bit digest collision resistance, `185.93`-bit sponge capacity), `HidingFriPcs` (`log_blowup = 4`, `30` queries, `16`-bit query PoW, `8`-bit batch PoW), flat single-envelope `ZkStarkProofV3`, and `ZeroizingFlatMatrix` secret-witness zeroization on drop.
- **SIMD Vectorized LogUp Range & Permutation Bus (`lookup_range`)**:
  - `8,192`-row `Range13` & `32,768`-row `Range15` preprocessed range tables + `Poseidon2KoalaSubAir` LogUp bus, parallelized via `<Val as Field>::Packing` / `ExtensionPacking` + `rayon`.
- **Rate-8 `MlDsaKoalaAir` (`mldsa_air`, `threshold`)**:
  - `118` columns × `168` rows per block covering `DkgBind`, `NonceBind`, and `SignAndShare` (`133.25`-bit composite soundness at `B=2`, `~11.8 ms` prove / `~0.92 ms` verify on 8+ cores).
- **Module-MP12 `VetKdExtractShareAir` (`vetkd_share`, `vetkd_air`)**:
  - Exact `112` columns × `4,096` rows (`133.62`-bit composite soundness) proving 1-round Ring-LWE (`Z_Q[Y]/(Y^2048 + 1)`) transport-blinded key-share extraction over `Q = 2^30 - 2^18 + 1` via a 512-point cyclic NTT quotient (`< 0.12 ms`) and `F_{Q^5}` Horner folding, supporting arbitrary dynamic `t-of-n` committees and `NodeId > 20` (replacing the deleted legacy `VetKdCiphertextAir`).
- **ZK-VSR Resharing, Dispute & Finality Circuits (`reshare`, `finality_air`, `kem_delivery`)**:
  - `ReshareDealAir`, `ReshareAccAir`, fault-only `SignDisputeAir`, FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` complaint replay (`replay_subshare_complaint`), and 43-of-64 WOTS-C `FinalityAggregateAir` (`133.46`-bit composite soundness).

## Build & Test

Run from the workspace root (`--release` strongly recommended for Plonky3 FRI proving):

```bash
# Run all KoalaBear + LogUp ZK-STARK, ML-KEM-768 delivery & negative forgery tests
cargo test --release -p qtn-zk -- --test-threads=1

# Run reproducible lattice & KoalaBear deg-5 STARK composite soundness audit
python3 -B scripts/verify_lattice_security.py
```

## Related Crates & Documentation

- Sibling crates: [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Accountable MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
