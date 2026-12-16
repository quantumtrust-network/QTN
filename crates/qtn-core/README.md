# `qtn-core`

Core protocol library and unified single-host Devnet node binary for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

> **Testnet Candidate Notice**: `qtn-core` provides the canonical ledger state machine (`STORAGE_SCHEMA_VERSION = 21`, zero-clone 3-state `MapSavepoint` `OverlayMap` / `CertRegistryOverlay`, lock-free `ChainAuthSnapshot`, surgical PQ SegWit + RFC 9162 `L1HeaderTiledLog` & `V8` state commitments) and unified single-host Devnet simulator (`--dev-single-host-direct-sign --dev`). For multi-host Commonware BFT consensus, PQ-hybrid P2P, four-pillar `QtnStorageEngine` (`QMDB Current` + height-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore` + `ColdCanonicalArchive` / `PrunableAuthArchive` / `LandmarkAnchorStore`), process-isolated daemons, and hardware-accelerated accountable MPC, see [`qtn-node`](../qtn-node/README.md) and [`qtn-mpc`](../qtn-mpc/README.md). **Do NOT use in production or custody real assets before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain mainnet prerequisites ([RFC-001](../../docs/multi-node-architecture-rfc.md), [RFC-002](../../docs/storage-architecture-rfc.md), [Blueprint §5](../../docs/blueprint.md)).

The default `standalone-gateway` feature builds the HTTP simulator and its snapshot codecs. The CLI enables it for the ACME wire types. A standalone build of `qtn-node` or `qtn-mpc` uses the protocol library without this feature.

## What's Included

- **Post-Quantum Threshold CA (`ring`, `shamir`, `dkg`, `stash`, `signer`, `bitsliced_mpc`, `pki_chain`)**: Dynamic `t-of-n` (`9-of-13` / `11-of-16`, `NodeId > 20`) threshold `ML-DSA-65` (FIPS 204 / RFC 9881) with unified active-secure `GF(2^4) \subset GF(2^128)` bit-sliced MPC, `w_1`-only 16-slot `PreSigBundleManifestV3` pre-signatures, zeroized unopened rejected slots, `Poseidon2KoalaBear` share/nonce commitments, and zero-`z`-leakage `ZkSignDisputeProofV4` dispute hooks implemented with [`qtn-mpc`](../qtn-mpc/README.md).
- **Committee Lifecycle, ZK-VSR Resharing & Slashing (`committee`, `threshold`, `threshold_history`)**: L2 signer registry, dynamic post-genesis DKG registration, `CommitteeEpochState`, Plonky3 `KoalaBear` `Plonky3ReshareProofVerifier` (58-query Proven Johnson-Bound `ZkSignDisputeProofV4` / `SignDisputeAir`, `ReshareDealAir`, `ReshareAccAir`, and dispute-only `VetKdExtractShareAir`), FIPS 203 `ML-KEM-768` dispute replay, and attributable slashing.
- **Fast Lattice BFT & `PQ-ICCSA` (`fast_plane`)**: `43-of-64` two-round flooding finality over `Q_C = 2^52 - 4095` (`N = 2,560`, `≥128-bit` PQ MLWE/MSIS).
- **Module-MP12 True Offline `PQ-vetKD` & Zero-Bias PQ Randomness Beacon (`pq_vetkd`, `vetkd_protocol`)**: `k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42` over `Q = 2^30 - 2^18 + 1` (`134.4`-bit quantum / `148.0`-bit classical Core-SVP) with `ValidatedMpk` `~30 µs` 0-STARK / 0-RPC offline FO-IBE encryption (`vetkd_ibe_encrypt`), `~34 µs` reusable 0-RPC offline decryption (`vetkd_ibe_decrypt`), private distributed `SampleG`, dense ternary `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport blinding (plus `derive_public_transport_keypair` `tpk_pub` & `29,568 B` 22-bit `PackedVetKdIdentityKeyV3`), optimistic 0-STARK algebraic extraction (dispute-only `112 × 4,096` `VetKdExtractShareAir`), and hybrid symmetric ratcheting across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec` UTC public timelocks, and `BeaconRound` zero-bias `StrongBeacon`.
- **IETF PLANTS MTC (`mtc_plants`) & WebPKI (`x509`, `csr`, `time_util`)**: Full `draft-ietf-plants-merkle-tree-certs-09` implementation: `draft-ietf-tls-trust-anchor-ids-08` `TrustAnchorId`, RFC 9925 unsigned MTC CA certificates (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`) physically isolating Track A (`<PEN>.1`, `log_number 1..=32768`) and Track B (`<PEN>.2`, `log_number 32769..=65535`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone (`ML-DSA-44` CA + external Mirror Cosigners) & 0-signature Landmark-Relative X.509 certificates, mandatory clock-anchored 12-step $O(\log R)$ verifier (`< 2 µs` Landmark path), height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` tiled log store, and zero-clone `OverlayMap` / `CertRegistryOverlay` + `3,104 B` `Copy` `MtcDualTrackFrontier`.
- **Sovereign E-RoT PoS-BFT Ledger (`account_id`, `chain_kernel`, `block`, `state_delta`, `system_ops`, `clock`, `rewards`, `light_client`, `identity`, `stable_codec`, `storage`)**:
  - Unified 16-byte canonical Base64URL `AccountId` with tail-nonce derivation, parallel vanity mining, reserved pool IDs (`0..=u32::MAX`), and mandatory `COSE_Sign1` PoP.
  - Real `COSE -49` (`ML-DSA-65`, RFC 9964) and `COSE -7` (`ES256`, NIST P-256) Passkey authentication with irreversible `pq_lock` quantum ratchet and lockout guards.
  - E-RoT pure-BME one-hop `Gas` (`minted_gas` + `received_gas`), dual-layer `GasRateState` (`r_reserve` validator median + hourly Stock-Flow dual-pressure), smooth 30-day integer exponential emission + `α = 25%` 30-day EMA burn recycling, five-pool split (`35 / 40 / 15 / 7 / 3`, `5%` insurance cap auto-burn), and tiered unbonding (`14d` L1 / `28d` L2 signer).
  - Clean-Slate `V8` block commitments `(state_root, parent_header_log_root / block_mmb_root, ct_mmb_root)`, height-8 RFC 9162 `L1HeaderTiledLog` (`SimplexHeader`, `< 1.1 KB` `SimplexAncestryProof`, `L1LandmarkRecord`), surgical PQ SegWit (`CanonicalTxEntry` + `DetachedWitnessBundle` & witness-free `replay_canonical_block`), bounded monotonic BFT wall clock + stateless-seed `RANDAO` (`FastBeacon`) + zero-bias `StrongBeacon`, zero-clone 3-state `MapSavepoint` block execution (`OverlayMap` / `CertRegistryOverlay` + `MtcDualTrackFrontier`), incremental 17-namespace `StateDelta` write-through collector (`QTN-STATE-V8|<NS>|`), 3-tier binary CBOR light-client proofs (`SimplexBeaconProofCbor`, `SimplexTsaProofCbor`, `SimplexTxProofCbor`), compact integer-keyed canonical CBOR (`cbor2`) persistence (`state.cbor`, incremental `gateway.wal`, `0600` `devnet_keys.cbor`), and `prepare_simplex_block_filtered_with_randao` / `restore_from_state_entries` hooks for Commonware BFT (`RFC-002`, `RFC-004`).
- **Unified HTTP Gateway (`acme_server`)**: RFC 8555 ACME v2 (`ML-DSA-65` + `ES256`, `HTTP-01` + RFC 1035 `DNS-01` wildcards, `EAB`, `keyChange`, `profile: "mtc"` / `"mtc-track-b"` returning Standalone MTC + `Link: rel="acme-optional-alternate"` `202 -> 200` 0-signature Landmark-Relative `/acme/cert/{id}/landmark`), static `C2SP mtc-tlog` `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` & `/pki/mtc/{track}/{ca.pem,cosigners.json,advance-landmark}`, Track B `mTLS` / `PQ-ICCSA` / offline `PQ-vetKD`, Chain Ledger RPC, and Prometheus `/metrics`.

## Build, Test & Run (16 GB RAM Host Guardrail)

Run targeted single-threaded `--release` tests from the workspace root:

```bash
# Run targeted single-threaded release unit tests (< 500 MB RAM)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo test --release -p qtn-core --lib mtc_plants -- --test-threads=1

# Build the single-host devnet simulator binary (./target/release/qtn-core)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo build --release -p qtn-core --bins

# Start a persistent single-host Devnet simulator (requires BOTH --dev-single-host-direct-sign
# and --dev; all single-host Root/ICA ML-DSA-65 & PQ-vetKD keys derive from genesis_seed)
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet \
  --dns-resolver 1.1.1.1:53

# Or run the local simulation and export certs_out/* artifacts
./target/release/qtn-core
```

See `./target/release/qtn-core --help` for all daemon flags (`--dev`, `--public-url`, `--sponsor-eab`).

## Related Crates, Documentation & License

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-node`](../qtn-node/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [Whitepaper](../../docs/whitepaper.md) ([中文](../../docs/whitepaper.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [RFC-002: Clean-Slate Four-Pillar Storage Architecture](../../docs/storage-architecture-rfc.md) ([中文](../../docs/storage-architecture-rfc.zh-CN.md))
- [Governance & Stakeholder Roles](../../docs/governance-and-roles.md) ([中文](../../docs/governance-and-roles.zh-CN.md))
- [Unified `AccountId` Specification](../../docs/account-id-design.md) ([中文](../../docs/account-id-design.zh-CN.md))
- [HTTP / CBOR / COSE API Reference (49 Routes)](../../docs/api-reference.md)
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Simplex processes asynchronous orders and typed decisions. Use a new schema 16 data directory for the local simulator.
