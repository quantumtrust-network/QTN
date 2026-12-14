# `qtn-node`

Multi-host BFT consensus, post-quantum hybrid P2P networking, four-pillar Commonware `QMDB Current` / `MMB` / `Archive` storage (`RFC-002`), process-isolated daemon binaries (`qtn-validator`, `qtn-signer`, `qtn-gateway`), `CH_MPC_OFFLINE` Profile P2 runtime, and deterministic `64 L1 + 13 L2` + `storage::faulty` torn-write Byzantine chaos simulator for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

Built on [Commonware](https://commonware.xyz) (`2026.11.0`, `simplex` BFT, `authenticated::lookup` P2P, `qmdb::current`, `mmb::full`, `archive::prunable` / `immutable`, `journal::contiguous::fixed`, `metadata`), `qtn-core`, `qtn-zk`, and `qtn-mpc`.

> **Platform & Mainnet Notice**: `qtn-node` targets Unix hosts (**Linux** and **macOS**) because `commonware-runtime` uses Unix positioned I/O (`FileExt` / `preadv2` / `io_uring`). **Do not deploy `v0.5.0` on mainnet or to hold real funds before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain explicit mainnet gates ([RFC-001](../../docs/multi-node-architecture-rfc.md), [RFC-002](../../docs/storage-architecture-rfc.md)).

## Isolated Binaries (Strict Privilege Separation)

| Binary | Role & Key Custody Boundary |
| :--- | :--- |
| **`qtn-validator`** | L1 Commonware `simplex` BFT validator (`commonware_parallel::Rayon` multicore execution). Holds **only** its own FIPS 204 `ML-DSA-65` consensus key (zero L2 CA signing shares, zero nonce pools, zero `devnet_keys.cbor`). Persists canonical ledger state (`QtnStateDb` `p64k` + `EightCap`), `zstd`-compressed dual-indexed `BlockArchive` (28-day validator window or `--archive-mode` full history), `BackwardFold` `BlockMmb`, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track [`MtcTiledLogStore`] via [`QtnStorageEngine`], serving self-verifying `KeyValueProof` / `ExclusionProof` / `BlockMmb` / `AnchoredMtcInclusionProof` + `/rpc/mtc/{track}/{log_no}/*` RPCs + Passkey `POST /rpc/tx`. |
| **`qtn-signer`** | Isolated L2 threshold CA & `PQ-vetKD` signer. Holds **only** its encrypted Commonware ping-pong [`Metadata`] vault (`ChaCha20-Poly1305` + memory-hard RFC 9106 `Argon2id` `64 MiB` KDF + `CRC32`, unlocked via `0600` `--passphrase-file` or `--passphrase-stdin`) and 128-byte fixed-frame `CRC32`-verified append-only Nonce WAL (`journal::contiguous::fixed::Journal<E, ConsumedNonceFrame>`). Refuses `devnet_keys.cbor`, never blind-signs gateway TBS bytes, and supports `--mpc-self-test`. |
| **`qtn-gateway`** | Stateless untrusted HTTP / ACME / Chain-RPC edge proxy. Holds **zero** private keys, **zero** signing shares, **zero** nonces, and **zero** mutable ledger state; horizontally scalable with automatic failover across `--validators`. |

## Modules

- **`mldsa_scheme`**: Attributable deterministic FIPS 204 `ML-DSA-65` implementation of Commonware's `simplex::Scheme` (parallelized across `Strategy`) + `activity_to_l1_equivocation` bridge feeding equivocation evidence directly into `QuantumTrustChain` slashing.
- **`pq_transport`**: `pq_hybrid_upgrader` implementing `X25519 + FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65` mutual authentication and `ChaCha20-Poly1305` transport across 9 reserved channel IDs (`CH_CONSENSUS_VOTES = 0` .. `CH_VETKD = 8`).
- **`mtc_tiled_store`**: Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog@v0.2.0` + `tlog-tiles@v1.0.0` dual-track MTC issuance log engine (`Track A <PEN>.1` `log_number 1..=32768`, `Track B <PEN>.2` `log_number 32769..=65535`), `O(1)` retired-generation whole-directory pruning (`< 1 ms` per 1,000-entry batch append), and independent [`MtcMirrorCosignerNode`] consistency/policy auditor.
- **`storage_engine`**: Four-pillar `QtnStorageEngine<E, S>` (`RFC-002` + V3 PLANTS MTC): `QtnStateDb` (`qmdb::current::ordered::variable::partitioned::p64k::Db` over `mmb::Family`, `GRAFT_CHUNK_BYTES = 32`, `KeyValueProof` & `ExclusionProof`), `BlockArchive` (`prunable` / `immutable` + `zstd` level 3, dual-indexed behind a `committed_height` Window-A visibility wall), `BlockMmb` (`Bagging::BackwardFold`), dual-track `MtcTiledLogStore` + `journal::contiguous::variable::Journal` (`AnchoredMtcInclusionProof` & `3,104 B` speculative `MtcDualTrackFrontier` unifying standalone and Simplex `ct_mmb_root`), and `HeadMeta` (`Metadata` dual-blob ping-pong) with Window A/B/C crash alignment.
- **`consensus_node`**: `QtnSimplexAutomaton`, `Relay`, `Reporter`, and backfill actors wired to `QuantumTrustChain`'s zero-clone overlays, incremental `StateDelta`, and speculative `MerkleizedBatch` + `MtcDualTrackFrontier` pipeline (`V8` header commitments `(state_root, block_mmb_root, ct_mmb_root)`).
- **`signer_vault`**: Commonware `Metadata` dual-blob encrypted L2 vault + 128-byte `fixed::Journal<E, ConsumedNonceFrame>` Nonce/vetKD tombstone WAL + cryptographic `Zeroize` erasure of retired epoch shares.
- **`local_tbs`**: Zero-blind-signing local X.509 & CRL TBS reconstruction verifying finalized L1 Simplex `ML-DSA-65` certificates, per-SAN `dACME` quorums, and fresh RFC 8659 CAA timestamps (`<= 8h`).
- **`mpc_offline`**: Signed `SignedMpcOfflineEnvelope` transport on `CH_MPC_OFFLINE`, `ProfileP2CommitteeRuntime` (`qtn-mpc` integration), and `LightClientFinalityCheckpoint` (`FinalityAggregateAir` compressed checkpoints).
- **`validator_rpc` & `gateway_edge`**: HTTP RPC server for validators (including `/rpc/account/{id}/proof`, `/rpc/cert/{smt_key_hex}/proof`, `/rpc/state/proof/{state_key_hex}`, `/rpc/mmb/block/{leaf_idx}/proof`, `/rpc/mmb/ct/{leaf_idx}/proof`, and `/rpc/mtc/{track}/{log_no}/{checkpoint,landmarks,tile/*}`) and stateless failover reverse proxy (`/mtc/*`, `/chain/*`) for edge gateways.
- **`chaos_sim`**: Deterministic Byzantine chaos simulators covering `f` silent L2 signer 1-retry exclusion (`0` false slashing), active MPC equivocation / share poisoning & poisoned `PQ-vetKD` share on-chain slashing (`0` secret leakage), missing Mirror Cosigner rejection, and `commonware_runtime::storage::faulty` partial-page torn-write crash recovery across all 4 storage pillars and L2 Nonce/vetKD WAL.

## Build, Test & Quick Start

For [lightweight protocol 21 acceptance](../../docs/threshold-protocol-21.md#lightweight-acceptance) from the workspace root, run `python3 -B scripts/accept_threshold_light.py` alone on Linux or macOS. The launcher builds only the [disposable example](examples/threshold_light.rs) and its dependencies. Use a dedicated machine for the release suite below.

```bash
# Run targeted lightweight multi-host consensus, storage & chaos check (< 500 MB RAM)
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo test --release -p qtn-node --lib v3_lightweight_byzantine_chaos -- --test-threads=1

# Build all 3 isolated binaries into ./target/release/
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 \
  cargo build --release -p qtn-node --bins

# 1. Run the standalone 3-of-5 Profile P2 MPC self-test
./target/release/qtn-signer --mpc-self-test

# 2. Print a validator's ML-DSA-65 public key & AccountId
./target/release/qtn-validator --dev --key-seed 0101010101010101010101010101010101010101010101010101010101010101 --print-pubkey

# 3. Initialize and inspect an isolated Argon2id-encrypted Commonware L2 signer vault
(umask 077 && printf '%s\n' "replace-with-strong-passphrase" > ./signer-1.pass)
./target/release/qtn-signer --init-vault --vault-dir ./signer-1 --passphrase-file ./signer-1.pass --node-id 1 --slot ica --epoch 1
./target/release/qtn-signer --inspect-vault --vault-dir ./signer-1 --passphrase-file ./signer-1.pass

# 4. Run a stateless edge gateway proxying one or more validators
./target/release/qtn-gateway --validators 127.0.0.1:26657 --bind 127.0.0.1:8443
```

Inspect full CLI options (`--page-cache-mb`, `--archive-mode`, `--threads`, etc.) with `--help` on each binary.

## Related Crates & Documentation

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-cli`](../qtn-cli/README.md)
- [RFC-002: Clean-Slate Four-Pillar Storage Architecture](../../docs/storage-architecture-rfc.md) ([中文](../../docs/storage-architecture-rfc.zh-CN.md))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [User & Developer Guide](../../docs/user-guide.md) ([中文](../../docs/user-guide.zh-CN.md))
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Provide signed `--genesis` for the public 64-validator configuration. Loopback `--dev` selects deterministic genesis or, with `--genesis`, a signed 4–63 validator test network. The HTTP daemon serves health and vault status. Use `--ceremony` for a pinned one-shot mesh, `--endorse-genesis` to approve a checked genesis digest and `--worker` for private supervised jobs. The worker independently fetches validator reports and Current proofs. Production signing remains disabled.
