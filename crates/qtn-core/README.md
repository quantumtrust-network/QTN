# `qtn-core`

Core protocol library and unified single-host Devnet node binary for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

> **Devnet Prototype Notice**: `qtn-core` is currently a single-host Devnet prototype (`STORAGE_SCHEMA_VERSION = 8`). **Do NOT use in production or custody real assets.** Multi-host BFT consensus, interactive malicious-secure MPC DKG/truncation, encrypted P2P transport (`mTLS` / `X25519MLKEM768`), and FIPS 140-3 Level 3 HSM integration are tracked on the mainnet roadmap ([Blueprint §5](../../docs/blueprint.md)).

## What's Included

- **Post-Quantum Threshold CA (`ring`, `shamir`, `dkg`, `stash`, `signer`, `pki_chain`)**: `9-of-13` / `11-of-16` threshold `ML-DSA-65` (FIPS 204 / RFC 9881) with `f + 1` mod-9 uniform dealers, full-rank `6 × 6` Pedersen blinding, `w_1`-only nonce truncation, zeroized rejected slots, and ephemeral single-slot audit mask openings.
- **Fast Lattice BFT & `PQ-ICCSA` (`fast_plane`)**: `43-of-64` two-round flooding finality over `Q_C = 2^52 - 4095` (`N = 2,560`, `≥128-bit` PQ MLWE/MSIS).
- **ZK-Bound `PQ-vetKD` (`pq_vetkd`)**: `9-of-13` threshold MLWE-KEM with mandatory replica-side Fiat-Shamir short-MLWE ZK proof verification.
- **Transparency & WebPKI (`smt_ct`, `mtc_cqrp`, `x509`, `csr`, `time_util`)**: 256-level SHA3-256 Sparse Merkle CT tree, rolling `SignedMtcTreeHead` + `MtcTlsHandshakeBundle` (JSON & canonical CBOR), strict minimal-DER CSR validation, pure `serverAuth` EKU isolation, AIA/CDP, and dynamic RFC 9773 ARI.
- **Sovereign E-RoT PoS-BFT Ledger (`account_id`, `chain_kernel`, `block`, `system_ops`, `clock`, `rewards`, `merkle`, `light_client`, `identity`, `stable_codec`, `storage`)**:
  - Unified 16-byte canonical Base64URL `AccountId` with tail-nonce derivation, parallel vanity mining, reserved pool IDs (`0..=u32::MAX`), and mandatory `COSE_Sign1` PoP.
  - Real `COSE -49` (`ML-DSA-65`, RFC 9964) and `COSE -7` (`ES256`, NIST P-256) Passkey authentication with irreversible `pq_lock` quantum ratchet and lockout guards.
  - E-RoT pure-BME one-hop `Gas` (`minted_gas` + `received_gas`), dual-layer `GasRateState` (`r_reserve` validator median + hourly Stock-Flow dual-pressure), smooth 30-day integer exponential emission + `α = 25%` 30-day EMA burn recycling, five-pool split (`35 / 40 / 15 / 7 / 3`, `5%` insurance cap auto-burn), and tiered unbonding (`14d` L1 / `28d` L2 signer).
  - Compact integer-keyed canonical CBOR (`cbor2`) persistence (`state.cbor`, `0600` `devnet_keys.cbor`) and per-replica `fsync`ed WAL tombstones (`p2p_node`).
- **Unified HTTP Gateway (`acme_server`)**: 39 HTTP routes covering RFC 8555 ACME v2 (`ML-DSA-65` + `ES256`, `HTTP-01` + RFC 1035 `DNS-01` wildcards, `EAB`, `keyChange`), Track B `mTLS` / `PQ-ICCSA` / `PQ-vetKD`, Chain Ledger RPC (JSON & CBOR, incl. `GET /chain/reserve-votes` & light-client account proofs), and Prometheus `/metrics`.

## Build, Test & Run

Run from the workspace root:

```bash
# Run all unit, security regression, replay, DNS-01, tokenomics & persistence tests
cargo test --release -p qtn-core

# Build the unified node binary (./target/release/qtn-core)
cargo build --release -p qtn-core --bins

# Start a persistent single-host Devnet node
./target/release/qtn-core --serve \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet \
  --dns-resolver 1.1.1.1:53

# Or run the local simulation and export certs_out/* artifacts
./target/release/qtn-core
```

See `./target/release/qtn-core --help` for all daemon flags (`--dev`, `--public-url`, `--sponsor-eab`).

## Documentation & License

- [Whitepaper](../../docs/whitepaper.md) ([中文](../../docs/whitepaper.zh-CN.md))
- [Protocol, Crypto & Tokenomics Blueprint](../../docs/blueprint.md) ([中文](../../docs/blueprint.zh-CN.md))
- [Governance & Stakeholder Roles](../../docs/governance-and-roles.md) ([中文](../../docs/governance-and-roles.zh-CN.md))
- [Unified `AccountId` Specification](../../docs/account-id-design.md) ([中文](../../docs/account-id-design.zh-CN.md))
- [HTTP / CBOR / COSE API Reference (39 Routes)](../../docs/api-reference.md)
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
