<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="440">
  </picture>
</p>

# QuantumTrust Network (`QTN`)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [Website (`quantumtrust.network`)](https://quantumtrust.network) · [Whitepaper](docs/whitepaper.md) · [User Guide](docs/user-guide.md) · [Blueprint](docs/blueprint.md) · [Governance](docs/governance-and-roles.md) · [API Reference](docs/api-reference.md)

**Trust a quorum, not a key vault.**
QuantumTrust Network is an open-source (Apache-2.0) post-quantum CA and confidential key-derivation blockchain prototype.

> [Threshold protocol 21](docs/threshold-protocol-21.md) uses storage schema 15 and requires new partitions. Each committee must pass a finalized self-test. Isolated holders support distributed ceremonies and supervised jobs. Production signing remains disabled.

---

## Why QuantumTrust?

Today's digital trust has two structural weak points:
1. **Quantum vulnerability**: Traditional RSA and elliptic-curve (`P-256`) certificates face quantum decryption threats—and Chrome has launched its MTC-only [Chrome Quantum-resistant Root Program (`CQRP`)](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) rather than admitting traditional post-quantum X.509 roots, alongside the **`2027-03-15`** Chrome Root Program automation and `serverAuth`-only milestones.
2. **Single-vault risk & handshake bloat**: Traditional CAs store root authority inside a single organization's HSM key vault (one breach or mis-issuance breaks trust everywhere), while naively switching classic X.509 chains to post-quantum signatures bloats every TLS handshake to `15–25 KB`.

**QuantumTrust Network (`QTN`)** solves both problems at the root:

- **Threshold Signing (`11-of-16` Quorum, Zero Single Key Vault)** — Splits NIST-standard post-quantum **`ML-DSA-65` (FIPS 204)** CA keys across independent signers. Certificates issue only when a threshold quorum concurs, and every issuance, rotation, and revocation is permanently auditable on a replayable PoS-BFT ledger.
- **Under `1 KB` Handshake Proofs & Free Emergency Revocation** — Compresses post-quantum certificate proofs from `15–25 KB` to **`< 1 KB` (`~960 B` even at 100 million active certificates)** via Merkle Tree Certificates (MTC). Emergency certificate revocations are prepaid at issuance (**always `0 Gas`**) so leaked keys can be revoked immediately, even with an empty balance.
- **Drop-In Standard Compatibility + One-Way Post-Quantum Lock (`pq_lock`)** — Works out of the box with unmodified **RFC 8555 ACME v2** tools (Certbot, Caddy, Traefik, Kubernetes `cert-manager`). Start with familiar `ES256` keys, upgrade to `ML-DSA-65`, and flip `pq_lock` to block classical downgrade attacks forever.
- **Usable Today, Engineered for Browsers (Dual-Root Architecture)** — **Track B (Sovereign Root)** works today for AI-agent identity (`PQ-ICCSA`), microservice `mTLS`, encrypted workspaces (`dMsg`), and escrow-free secret derivation (`PQ-vetKD`). **Track A (Public WebPKI Root)** enforces browser root-store rules (`<= 100-day` lifetimes, fresh `8h CAA`, dynamic ARI) from Block Zero.
- **Sustainable Usage Economics (`QTN` → `Gas`)** — Staking `QTN` secures consensus and threshold signing, while users (or Web2 fiat billing sponsors via ACME EAB) burn `QTN` into non-speculative one-hop **`Gas`** credits (`75%` permanently burned, `25%` recycled to node operators).

> **Current Status — Multi-Host Testnet Candidate (`v0.5.0`, RFC-001 M1–M4 Completed)**: This repository ships the persistent single-host Devnet prototype (`qtn-core` + `qtn-cli` + 39 HTTP routes), the **Commonware multi-host BFT stack** (`crates/qtn-node`: standalone `qtn-validator`, isolated `qtn-signer`, stateless `qtn-gateway`, and a 64 L1 + 13 L2 deterministic Byzantine chaos simulator), **Plonky3 STARK circuits** (`crates/qtn-zk`: `ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`, tight `VetKdCiphertextAir`, and 43-of-64 `FinalityAggregateAir`), and **zero-hardware-trust Profile P2 pure-Rust MPC** (`crates/qtn-mpc`: dealerless DKG, Shamir + edaBits offline Nonce MPC, and private MPC rejection evaluation). **Do not use `v0.5.0` on mainnet or to hold real funds before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain explicit mainnet gates in [RFC-001](docs/multi-node-architecture-rfc.md), [Whitepaper §10–11](docs/whitepaper.md), and [Blueprint §5](docs/blueprint.md).

---

## Quick Start (3 Minutes)

Requires a standard Rust toolchain (`cargo` / `rustc`).

For [lightweight protocol 21 acceptance](docs/threshold-protocol-21.md#lightweight-acceptance), run `python3 -B scripts/accept_threshold_light.py` on macOS or Linux. It runs separately from the release build below. Reserve the full suite, distributed DKG and multi-host tests for dedicated machines.

```bash
# 1. Build all 5 workspace binaries
cargo build --release --workspace --bins

# 2. Start a persistent local development node (in Terminal 1)
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir ./my-qtn-devnet

# 3. Create a post-quantum ML-DSA-65 account, mint Gas, and verify a light-client proof (in Terminal 2)
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor
./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli verify account-proof --id <ACCOUNT_ID>  # use accountId printed above
```

Optional Profile P2 MPC self-test, reproducible lattice/STARK security audit, and end-to-end ACME v2 & OpenSSL 4.1+ verification (`pip install "cryptography>=50.0"`):

```bash
./target/release/qtn-signer --mpc-self-test    # Dealerless 3-of-5 Profile P2 DKG + Nonce MPC + private rejection check
python3 -B scripts/verify_lattice_security.py  # Reproducible Core-SVP MLWE, PQ-vetKD flooding & Plonky3 STARK audit
./target/release/qtn-core                      # Export sample WebPKI & MTC artifacts to certs_out/
python3 -B scripts/verify_openssl.py           # Independent OpenSSL 4.1+ X.509v3 & CRL verification
python3 -B scripts/e2e_acme_client.py          # 16-stage live ACME v2 + cold-restart + CLI test suite
```

---

## Repository Layout & Workspace Crates

```text
qtn/
├── crates/
│   ├── qtn-zk/         # Plonky3 STARKs (ReshareDeal/Acc, SignDispute, VetKdCiphertext, FinalityAggregate) & ML-KEM-768 delivery
│   ├── qtn-core/       # Core PoS-BFT ledger, lattice threshold crypto, tight ZK PQ-vetKD & 40-route ACME/RPC node
│   ├── qtn-mpc/        # Pure-Rust arXiv:2601.20917 Profile P2 MPC (dealerless DKG, Shamir+edaBits Nonce MPC, private rejection)
│   ├── qtn-node/       # Commonware Simplex ML-DSA-65 BFT, PQ-hybrid P2P, 4-pillar QtnStorageEngine, 3 binaries & chaos sim
│   └── qtn-cli/        # Zero-runtime-dependency CLI for keys, Gas, staking, ICCSA, vetKD & offline proofs
├── apps/web/           # Bilingual static site for https://quantumtrust.network
├── sdks/               # Multi-language client & offline light-verifier SDKs (planned)
├── brand/              # Official SVG/PNG logos, favicons, OG social card & design tokens
├── scripts/            # Lattice/STARK audit, OpenSSL 4.1+ verifier, 16-stage ACME E2E & release version check
├── .github/workflows/  # CI, crates.io Trusted Publishing & cross-platform binary release workflows
└── docs/               # Bilingual whitepaper, protocol specs, RFC-001/RFC-002, governance & developer guides
```

| Crate | Binaries | Role & Highlights | Details |
| :--- | :--- | :--- | :--- |
| **`qtn-zk`** | — | Plonky3 (`0.8.0`) Goldilocks + Poseidon2 STARK circuits (`ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`, tight `VetKdCiphertextAir`, 43-of-64 `FinalityAggregateAir`) and deterministic FIPS 203 `ML-KEM-768` delivery | [README](crates/qtn-zk/README.md) |
| **`qtn-core`** | `qtn-core` | Sovereign E-RoT PoS-BFT ledger (`STORAGE_SCHEMA_VERSION = 15`, `V8` commitments & `StateDelta`), `AccountId`, Passkey `COSE_Sign1`, Pure-BME `Gas`, threshold `ML-DSA-65` CA, tight ZK-bound `PQ-vetKD`, Patricia SMT-CT/MTC & 40-route HTTP gateway | [README](crates/qtn-core/README.md) |
| **`qtn-mpc`** | — | Pure-Rust `arXiv:2601.20917` Profile P2 zero-hardware-trust MPC: constant-time SWAR `GF(2^8)` Shamir + RS syndrome checks, dealerless `mod 9` DKG, `edaBit` offline Nonce MPC (`mod 2γ₁` + oblivious `HighBits`), and private MPC rejection evaluation (`opened_z_slots == 1`) | [README](crates/qtn-mpc/README.md) |
| **`qtn-node`** | `qtn-validator`, `qtn-signer`, `qtn-gateway` | Multi-host Commonware `simplex` BFT (`ML-DSA-65`, `Rayon`), PQ-hybrid `X25519 + ML-KEM-768 + ML-DSA-65` P2P, four-pillar `QtnStorageEngine` (`QMDB Current` + `MMB` + `Archive`), 128 B `fixed::Journal` signer WAL, zero-blind-signing local TBS & 64+13 + `storage::faulty` chaos simulator | [README](crates/qtn-node/README.md) |
| **`qtn-cli`** | `qtn-cli` | Standalone zero-runtime-dependency CLI for `keygen`, parallel vanity `AccountId` mining, `COSE_Sign1` transactions, `PQ-ICCSA`, MTC, `PQ-vetKD` & offline light-client verification | [README](crates/qtn-cli/README.md) |

---

## Documentation

| Document | Audience | Links |
| :--- | :--- | :--- |
| **Whitepaper** | Architecture overview, design principles, tokenomics & roadmap | [English](docs/whitepaper.md) · [简体中文](docs/whitepaper.zh-CN.md) |
| **User & Developer Guide** | Running a node, ACME v2 setup, `qtn-cli`, `PQ-ICCSA` & `PQ-vetKD` | [English](docs/user-guide.md) · [简体中文](docs/user-guide.zh-CN.md) |
| **Protocol Blueprint** | Deep-dive lattice parameters, V8 state commitments, Pure-BME math & trust model | [English](docs/blueprint.md) · [简体中文](docs/blueprint.zh-CN.md) |
| **Multi-Node Architecture RFC (RFC-001)** | Byzantine-tolerant Commonware BFT, Plonky3 ZK-VSR resharing & Profile P2 MPC | [English](docs/multi-node-architecture-rfc.md) · [简体中文](docs/multi-node-architecture-rfc.zh-CN.md) |
| **Threshold protocol 21** | Orders, authorization, proof checks, recovery and release criteria | [English](docs/threshold-protocol-21.md) · [简体中文](docs/threshold-protocol-21.zh-CN.md) |
| **Storage Architecture RFC (RFC-002)** | Four-pillar `QMDB Current` (`p64k` + `mmb::Family`), `BlockArchive`, `BackwardFold` `MMB`, speculative `MerkleizedBatch` & 128 B `fixed::Journal` WAL | [English](docs/storage-architecture-rfc.md) · [简体中文](docs/storage-architecture-rfc.zh-CN.md) |
| **Governance & Roles** | Mainnet stakeholders, rights/obligations, slashing & WebPKI legal bridge | [English](docs/governance-and-roles.md) · [简体中文](docs/governance-and-roles.zh-CN.md) |
| **Unified `AccountId` Spec** | 16-byte / 22-char Base64URL bijection, PoP & 15× single-hash vanity mining | [English](docs/account-id-design.md) · [简体中文](docs/account-id-design.zh-CN.md) |
| **API & Wire Reference** | All 39 HTTP routes, JWS / `COSE_Sign1` auth & RFC 8610 CBOR CDDL schemas | [English](docs/api-reference.md) |

## License

Licensed under [Apache-2.0](LICENSE).
Authority DN: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` · DNS CAA: `0 issue "quantumtrust.network"`
