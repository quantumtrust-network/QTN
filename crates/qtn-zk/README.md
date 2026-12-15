# `qtn-zk`

Plonky3 (`0.8.0`) 31-bit **`KoalaBear`** quintic-extension (`QuinticTrinomialExtensionField<KoalaBear>`, `p^5 ≈ 2^154.94`) + `Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>` + SIMD LogUp Zero-Knowledge STARK circuits and deterministic FIPS 203 `ML-KEM-768` verifiable sub-share delivery for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`).

> **Audit & Soundness Regime Notice (`ZK-01`)**: `qtn-zk` explicitly reports both FRI soundness regimes in [`scripts/verify_lattice_security.py`](../../scripts/verify_lattice_security.py):
> 1. **128-bit Proven Johnson-Bound Profile** (`log_blowup = 4`, `58` FRI queries, `16`-bit query PoW -> `>= 131.8`-bit unconditional composite soundness): used by all on-chain slashing, epoch-resharing, and public L1 Landmark finality STARKs (`ZkSignDisputeProofV4`, `SignDisputeProofV3`, `ReshareDealAir`, `ReshareAccAir`, and two-layer asymmetric `FinalityAggregateAir`).
> 2. **Conjectured Proximity-Gap Profile** (`log_blowup = 4`, `30` FRI queries, `16`-bit query PoW -> `>= 133.2`-bit conjectured proximity-gap soundness): used by local private worker ceremony bindings (`Bind`, `SignAndShare`); dispute-only `VetKdExtractShareAir` also runs under the 58-query Proven Johnson-Bound profile when adjudicating on-chain slashing.
>
> **Independent third-party cryptographic audit sign-off remains a mainnet prerequisite** ([RFC-001](../../docs/multi-node-architecture-rfc.md)).

## What's Included

- **`KoalaBear` Quintic-Extension & `Poseidon2` Commitments (`stark_config`, `poseidon`, `secret_trace`)**:
  - 31-bit `KoalaBear` (`p = 2^31 - 2^24 + 1`) + degree-5 extension field, 9-limb `Perm24` `MerkleTreeHidingMmcs` (`139.45`-bit digest collision resistance, `185.93`-bit sponge capacity), `HidingFriPcs` (`prover_johnson_stark_config` at `58` queries & `prover_stark_config` at `30` queries), flat single-envelope `ZkStarkProofV3`, and `ZeroizingFlatMatrix` secret-witness zeroization on drop.
- **SIMD Vectorized LogUp Range & Permutation Bus (`lookup_range`)**:
  - `8,192`-row `Range13` & `32,768`-row `Range15` preprocessed range tables + `Poseidon2KoalaSubAir` LogUp bus, parallelized via `<Val as Field>::Packing` / `ExtensionPacking` + `rayon`.
- **Rate-8 `MlDsaKoalaAir` (`mldsa_air`, `reshare`, `threshold`)**:
  - `118` columns × `168` rows per block powering zero-`z`-leakage `ZkSignDisputeProofV4` / `SignDisputeAir`, `ReshareDealAir`, `ReshareAccAir`, and isolated worker bindings (`Bind`, `SignAndShare`).
- **Dispute-Only Module-MP12 `VetKdExtractShareAir` (`vetkd_share`, `vetkd_air`)**:
  - Exact `112` columns × `4,096` rows proving 1-round Ring-LWE (`Z_Q[Y]/(Y^2048 + 1)`) dense-ternary transport-blinded key-share extraction over `Q = 2^30 - 2^18 + 1` via a 512-point cyclic NTT quotient and `F_{Q^5}` Horner folding across arbitrary dynamic `t-of-n` committees (`0` STARKs on the normal optimistic `PQ-vetKD` extraction path; invoked strictly on dispute).
- **ZK-VSR Delivery & Two-Layer Asymmetric Landmark Finality (`finality_air`, `kem_delivery`)**:
  - FIPS 203 `ML-KEM-768.Encaps_internal` + `ChaCha20-Poly1305` complaint replay (`replay_subshare_complaint`) and 58-query Proven Johnson-Bound 43-of-64 WOTS-C `FinalityAggregateAir` (11-level `ValidatorWotsEpochTree` `2,048` slots/epoch locked in-circuit via degree-3 `COL_SLOT_REM` shift-register + upper 6-level validator tree, `16,384` trace rows, zero cross-slot forgery).

## Build & Test (16 GB RAM Host Guardrail)

Run targeted single-threaded `--release` tests from the workspace root (never run unfiltered full-workspace test suites concurrently on 16 GB hosts):

```bash
# Targeted single-threaded release test for reshare & Johnson-bound dispute STARKs
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo test --release -p qtn-zk --lib reshare -- --test-threads=1

# Reproducible lattice & dual-regime KoalaBear deg-5 STARK composite soundness audit
python3 -B scripts/verify_lattice_security.py
```

## Related Crates & Documentation

- Sibling crates: [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Accountable MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
