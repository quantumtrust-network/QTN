# `qtn-node`

Multi-host BFT consensus, post-quantum hybrid P2P networking, `QMDB`/MMR storage, process-isolated daemon binaries (`qtn-validator`, `qtn-signer`, `qtn-gateway`), `CH_MPC_OFFLINE` Profile P2 runtime, and deterministic `64 L1 + 13 L2` Byzantine chaos simulator for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

Built on [Commonware](https://commonware.xyz) (`2026.11.0`, `simplex` BFT, `authenticated::lookup` P2P, `QMDB`, `MMR`), `qtn-core`, `qtn-zk`, and `qtn-mpc`.

> **Platform & Mainnet Notice**: `qtn-node` targets Unix hosts (**Linux** and **macOS**) because `commonware-runtime` uses Unix positioned I/O (`FileExt` / `preadv2` / `io_uring`). **Do not deploy `v0.5.0` on mainnet or to hold real funds before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain explicit mainnet gates ([RFC-001](../../docs/multi-node-architecture-rfc.md)).

## Isolated Binaries (Strict Privilege Separation)

| Binary | Role & Key Custody Boundary |
| :--- | :--- |
| **`qtn-validator`** | L1 Commonware `simplex` BFT validator. Holds **only** its own FIPS 204 `ML-DSA-65` consensus key (zero L2 CA signing shares, zero nonce pools, zero `devnet_keys.cbor`). Persists canonical ledger state, block archive MMR, and dense CT MMR to `QMDB`, and serves read-only RPC + Passkey `POST /rpc/tx`. |
| **`qtn-signer`** | Isolated L2 threshold CA & `PQ-vetKD` signer. Holds **only** its encrypted `0600` `signer_vault.enc` (`ChaCha20-Poly1305` + 100k-round SHA3-256 KDF) and `fsync`ed append-only WAL tombstones (`wal/signer-<id>.wal`). Refuses `devnet_keys.cbor`, never blind-signs gateway TBS bytes, and supports `--mpc-self-test`. |
| **`qtn-gateway`** | Stateless untrusted HTTP / ACME / Chain-RPC edge proxy. Holds **zero** private keys, **zero** signing shares, **zero** nonces, and **zero** mutable ledger state; horizontally scalable with automatic failover across `--validators`. |

## Modules

- **`mldsa_scheme`**: Attributable deterministic FIPS 204 `ML-DSA-65` implementation of Commonware's `simplex::Scheme` + `activity_to_l1_equivocation` bridge feeding equivocation evidence directly into `QuantumTrustChain` slashing.
- **`pq_transport`**: `pq_hybrid_upgrader` implementing `X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` mutual authentication and `ChaCha20-Poly1305` transport across 8 isolated multiplexed channels (`CH_CONSENSUS_VOTES = 0` .. `CH_MPC_OFFLINE = 7`).
- **`storage_engine`**: `QtnQmdbMmrStore` combining Commonware `QMDB` key-value state (including every finalized Simplex block and finality certificate, indexed by height and digest), Block Archive `MMR`, and Dense CT `MMR` with crash-safe cold-restart recovery.
- **`consensus_node`**: `QtnSimplexAutomaton`, `Relay`, `Reporter`, and backfill actors wired directly to `QuantumTrustChain::execute_simplex_block` (`block_state_root` V7). Keeps the latest `512` finalized blocks in memory and serves older ones from the `QMDB` archive; a validator more than `32` blocks behind catches up with certificate-checked `RequestFinalized` / `FinalizedBatch` batches.
- **`signer_vault`**: Encrypted `0600` `signer_vault.enc`, atomic writes, `fsync`ed WAL tombstones, and cryptographic zeroization/erasure of expired epoch shares.
- **`local_tbs`**: Zero-blind-signing local X.509 & CRL TBS reconstruction verifying finalized L1 Simplex `ML-DSA-65` certificates, per-SAN `dACME` quorums, and fresh RFC 8659 CAA timestamps (`<= 8h`).
- **`mpc_offline`**: Signed `SignedMpcOfflineEnvelope` transport on `CH_MPC_OFFLINE`, `ProfileP2CommitteeRuntime` (`qtn-mpc` integration), and `LightClientFinalityCheckpoint` (`FinalityAggregateAir` compressed checkpoints).
- **`validator_rpc` & `gateway_edge`**: HTTP RPC server for validators and stateless failover reverse proxy for edge gateways.
- **`chaos_sim`**: Single-seed deterministic `64 L1 + 13 L2` Byzantine chaos simulator (network partitions, crash-restarts, L1 equivocation slashing, malicious resharing dealers, false accusers, compensated signing tampering, and byte-identical `Auditor` state checks).

## Build, Test & Quick Start

Run from the workspace root (Linux or macOS):

```bash
# Run all 16 multi-host consensus, PQ-P2P, QMDB/MMR, MPC runtime & 64+13 chaos tests
cargo test --release -p qtn-node

# Build all 3 isolated binaries into ./target/release/
cargo build --release -p qtn-node --bins

# 1. Run the standalone 3-of-5 Profile P2 MPC self-test
./target/release/qtn-signer --mpc-self-test

# 2. Print a validator's ML-DSA-65 public key & AccountId
./target/release/qtn-validator --key-seed 0101010101010101010101010101010101010101010101010101010101010101 --print-pubkey

# 3. Initialize and inspect an isolated 0600 encrypted L2 signer vault
QTN_SIGNER_PASSPHRASE="replace-with-strong-passphrase" \
  ./target/release/qtn-signer --init-vault --vault-dir ./signer-1 --node-id 1 --slot ica --epoch 1
QTN_SIGNER_PASSPHRASE="replace-with-strong-passphrase" \
  ./target/release/qtn-signer --inspect-vault --vault-dir ./signer-1

# 4. Run a stateless edge gateway proxying one or more validators
./target/release/qtn-gateway --validators 127.0.0.1:26657 --bind 127.0.0.1:8443
```

Inspect full CLI options with `--help` on each binary.

## Related Crates & Documentation

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)
