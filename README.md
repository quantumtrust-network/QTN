<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/wordmark-light.svg">
    <img alt="QuantumTrust Network" src="brand/wordmark-dark.svg" width="440">
  </picture>
</p>

# QuantumTrust Network (`QTN`)

**[English](README.md) | [简体中文](README.zh-CN.md)** · [Website (`quantumtrust.network`)](https://quantumtrust.network) · [Whitepaper](docs/whitepaper.md) · [Threshold ML-DSA-65](docs/threshold-mldsa65.md) · [PQ-vetKD](docs/pq-vetkd.md) · [MTC Certificates](docs/merkle-tree-certificates.md) · [L1 Merkle Tree Blocks (MTB)](docs/merkle-tree-blocks.md) · [Trusted Time & Beacon](docs/trusted-time-and-randomness-beacon.md) · [User Guide](docs/user-guide.md) · [Blueprint](docs/blueprint.md) · [Governance](docs/governance-and-roles.md) · [API Reference](docs/api-reference.md)

**Trust a quorum, not a key vault.**
QuantumTrust Network is an open-source (Apache-2.0) post-quantum CA and confidential key-derivation blockchain prototype.

> The [Simplex threshold protocol](docs/threshold-protocol-21.md) requires fresh storage partitions during active pre-testnet development (internal wire-protocol, storage-schema, and signer-vault version headers will reset to `1` when the public testnet launches). Each committee must pass a finalized self-test. Note three distinct maturity tiers: *(1)* single-host `--dev-single-host-direct-sign --dev` devnet simulation (where all simulator keys derive from `genesis_seed`), *(2)* isolated multi-process `qtn-signer` holders (`--ceremony` / `--worker` with `Argon2id` vaults & `--passphrase-file`) and externalized `ML-DSA-44` Mirror Cosigner daemons, and *(3)* mainnet production readiness (gated on external cryptographic audits, multi-ASN MPIC, and FIPS 140-3 Level 3 HSM / CCADB certification).

---

> Deploy a separate `qtn-signer --driver --issuer-jobs` process for each issuer alongside the vetKD and StrongBeacon driver. Configure `mpc_peers` for each holder to enable direct sampling. Reprovision older development vaults when upgrading. See [issuer inputs and pool replenishment](docs/threshold-protocol-21.md#issuer-driver) and [offline MTC export and verification](docs/merkle-tree-certificates.md) with `--save-evidence` and `--evidence`.

## Why QuantumTrust?

Today's digital trust has two structural weak points:
1. **Quantum vulnerability**: Traditional RSA and elliptic-curve (`P-256`) certificates face quantum decryption threats—and Chrome has launched its MTC-only [Chrome Quantum-resistant Root Program (`CQRP`)](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) rather than admitting traditional post-quantum X.509 roots, alongside the **`2027-03-15`** Chrome Root Program automation and `serverAuth`-only milestones.
2. **Single-vault root custody**: Even as the industry adopts IETF PLANTS Merkle Tree Certificates and TLS compression to keep post-quantum handshakes compact on the wire, incumbent CAs and cloud KMS providers still concentrate root signing authority and master decryption secrets inside single-operator HSM key vaults—magnifying the blast radius of a single breach or mis-issuance when millions of certificates condense under one signed tree head.

**QuantumTrust Network (`QTN`)** solves both problems at the root:

- **Threshold Signing (`11-of-16` Quorum, Zero Single Key Vault)** — Splits NIST-standard post-quantum **`ML-DSA-65` (FIPS 204)** CA keys across independent signers. Certificates issue only when a threshold quorum concurs, and every issuance, rotation, and revocation is permanently auditable on a replayable PoS-BFT ledger.
- **Under `1 KB` IETF PLANTS Handshake Proofs & Free Emergency Revocation** — Implements **`draft-ietf-plants-merkle-tree-certs`** Merkle Tree Certificates (RFC 9925 unsigned CA trust anchors `id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38` under QTN PEN `56555` with C2SP `1.3.6.1.4.1.64829.2.2` `SEQUENCE OF IA5String` log-prefix discovery, `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone & 0-signature Landmark-Relative certificates, and `0x06` `ML-DSA-44` `c2sp.org/signed-note` checkpoints + height-8 `8,192 B` `C2SP tlog-tiles` static tiles), keeping 0-signature Landmark-Relative certificate proofs **`< 1 KB`** with sub-`2 µs` verification and $O(\log R)$ binary-search revocation checks. Emergency revocations remain prepaid at issuance (**always `0 Gas`**).
- **Drop-In Standard Compatibility + One-Way Post-Quantum Lock (`pq_lock`)** — Works out of the box with unmodified **RFC 8555 ACME v2** tools (Certbot, Caddy, Traefik, Kubernetes `cert-manager`). Start with familiar `ES256` keys, upgrade to `ML-DSA-65`, and flip `pq_lock` to block classical downgrade attacks forever.
- **Usable Today, Engineered for Browsers (Dual-Root Architecture)** — **Track B (Sovereign Root)** works today for AI-agent identity (`PQ-ICCSA`), microservice `mTLS`, encrypted workspaces (`dMsg`), and escrow-free secret derivation (`PQ-vetKD`). **Track A (Public WebPKI Root)** enforces browser root-store rules (`<= 100-day` lifetimes, fresh `8h CAA`, dynamic ARI) from Block Zero.
- **Sustainable Usage Economics (`QTN` → `Gas`)** — Staking `QTN` secures consensus and threshold signing, while users (or Web2 fiat billing sponsors via ACME EAB) burn `QTN` into non-speculative one-hop **`Gas`** credits (`75%` permanently burned, `25%` recycled to node operators).

> **Current Status — Multi-Host Testnet Candidate (Core Subsystems, RFC-001/RFC-002, BFT Wall-Clock / PQ Randomness Beacon & RFC-004 L1 Merkle Tree Block Completed)**: This repository ships the persistent single-host Devnet simulator (`qtn-core --serve --dev-single-host-direct-sign --dev` + `qtn-cli`), the **Commonware multi-host BFT stack** (`crates/qtn-node`: standalone `qtn-validator`, isolated `Argon2id`-encrypted `qtn-signer`, stateless Keep-Alive batch `qtn-gateway`, **L1 Merkle Tree Block (`MTB`)** `1,024`-tx single-pass 3-state `MapSavepoint` + lock-free Rayon `ChainAuthSnapshot` verification, unified height-8 RFC 9162 `L1HeaderTiledLog`, surgical PQ SegWit + 24h `PrunableAuthArchive` & permanent `LandmarkAnchorStore`, sender-hashed `(primary 50 ms, backup 250 ms silent dedup)` `CH_MEMPOOL_BATCH` micro-batches + `CompactProposal` + `RoundRobin` vote-window `PrebuiltNextProposal`, bounded monotonic BFT wall-clock + stateless-seed `RANDAO`, height-8 `C2SP mtc-tlog` `MtcTiledLogStore`, and Byzantine + `storage::faulty` chaos simulators), **Plonky3 `KoalaBear` Quintic-Extension + SIMD LogUp STARK circuits** (`crates/qtn-zk`: 58-query **`>= 131.8`-bit unconditional Proven Johnson-Bound** `ZkSignDisputeProofV4` / `SignDisputeAir`, `ReshareDeal/AccAir`, and two-layer asymmetric 43-of-64 `FinalityAggregateAir` landmark STARKs, plus `MlDsaKoalaAir` and dispute-only `112 × 4,096` `VetKdExtractShareAir`), **Module-MP12 True Offline FO-IBE `PQ-vetKD` & Zero-Bias PQ Randomness Beacon** (`ValidatedMpk` `~30 µs` 0-STARK offline encryption, private distributed `SampleG` + dense ternary `RLWE-2048` transport blinding + optimistic 0-STARK algebraic extraction, `~34 µs` reusable offline decryption across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec` UTC public timelocks, zero-bias `StrongBeacon`, and `< 1 KB` 0-signature Landmark-anchored binary CBOR Beacon / PQ TSA `/pki/tsa/timestamp` proofs), and **unified active-secure bit-sliced MPC** (`crates/qtn-mpc` + `bitsliced_mpc.rs`: `vmull_p64`/`pclmulqdq` $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ DN07/BBCG+19/BGIN19 engine, 1-RTT mutual PQ AEAD streams, full 256-bit `EchoTranscriptHasher` permits, silent-peer `ExcludeSilent` liveness isolation, and zero-`z`-leakage disputes). **Do not use this pre-testnet prototype on mainnet or to hold real funds before external audits**—independent third-party cryptographic audits, multi-ASN domain validation, and certified FIPS 140-3 Level 3 HSM / CCADB compliance remain explicit mainnet gates in [RFC-001](docs/multi-node-architecture-rfc.md), [Whitepaper §10–11](docs/whitepaper.md), and [Blueprint §5](docs/blueprint.md).

---

## Quick Start (3 Minutes)

Requires a standard Rust toolchain (`cargo` / `rustc`).

For [lightweight threshold acceptance](docs/threshold-protocol-21.md#lightweight-acceptance), run `python3 -B scripts/accept_threshold_light.py` on macOS or Linux. It runs separately from the release build below. Reserve the full suite, distributed DKG and multi-host tests for dedicated machines.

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

The local example exits with `UNPINNED` until you supply a trust anchor. Multi-host account proofs support JSON and CBOR. See [the user guide](docs/user-guide.md#54-light-client-account-proofs) for validator rosters, WOTS roots and cached landmarks.

Optional Profile P2 MPC self-test, reproducible lattice/STARK security audit, and end-to-end ACME v2 & OpenSSL 4.1+ verification (`pip install "cryptography>=50.0"`):

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --profile ci -p qtn-node --features simulation --bin qtn-signer -- --mpc-self-test    # Dealerless 3-of-5 Profile P2 DKG + Nonce MPC + private rejection check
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
│   ├── qtn-zk/         # Plonky3 KoalaBear deg-5 + SIMD LogUp STARKs (MlDsaKoala, ReshareDeal/Acc, SignDispute, VetKdExtractShare, FinalityAggregate)
│   ├── qtn-core/       # Zero-clone overlay PoS-BFT ledger, Module-MP12 offline PQ-vetKD, IETF PLANTS MTC & ACME/C2SP gateway
│   ├── qtn-mpc/        # Hardware GF(2^128) + 1-RTT PQ AEAD + ESC daBit accountable threshold ML-DSA-65 & MP12 trapdoor DKG/reshare
│   ├── qtn-node/       # Commonware Simplex ML-DSA-65 BFT, PQ-hybrid P2P, 4-pillar QtnStorageEngine + MtcTiledLogStore & chaos sim
│   └── qtn-cli/        # Zero-runtime-dependency CLI (zero commonware-* deps) for keys, Gas, staking, PLANTS MTC & offline PQ-vetKD
├── apps/web/           # Bilingual static site for https://quantumtrust.network
├── sdks/               # Multi-language client & offline light-verifier SDKs (planned)
├── brand/              # Official SVG/PNG logos, favicons, OG social card & design tokens
├── scripts/            # Lattice/KoalaBear STARK audit, OpenSSL 4.1+ verifier, live ACME/MTC/vetKD & multi-node E2E suites
├── .github/workflows/  # CI, crates.io Trusted Publishing & cross-platform binary release workflows
└── docs/               # Bilingual whitepaper, protocol specs, RFC-001/RFC-002, governance & developer guides
```

| Crate | Binaries | Role & Highlights | Details |
| :--- | :--- | :--- | :--- |
| **`qtn-zk`** | — | Plonky3 31-bit `KoalaBear` quintic-extension + `Poseidon2KoalaBear<16>` + SIMD LogUp STARK circuits (`MlDsaKoalaAir`, `ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`, `112 × 4,096` `VetKdExtractShareAir`, 43-of-64 `FinalityAggregateAir`, flat STARK proof envelopes) & FIPS 203 `ML-KEM-768` delivery | [README](crates/qtn-zk/README.md) |
| **`qtn-core`** | `qtn-core` | Sovereign E-RoT PoS-BFT ledger (zero-clone `OverlayMap` / `CertRegistryOverlay`, three-root block commitments), `AccountId`, Passkey `COSE_Sign1`, Pure-BME `Gas`, threshold `ML-DSA-65` CA, Module-MP12 offline FO-IBE `PQ-vetKD`, IETF PLANTS dual-track MTC, externalized Mirror Cosigner daemons & ACME/C2SP HTTP gateway | [README](crates/qtn-core/README.md) |
| **`qtn-mpc`** | — | Hardware-accelerated accountable pure-Rust MPC: `vmull_p64` / `_mm_clmulepi64_si128` `GF(2^128)` SPDZ MACs & 128-way bit-sliced comparators, 1-RTT mutual `ML-KEM-768 + ML-DSA-65` `ChaCha20-Poly1305` channels + `EchoTranscriptHasher`, ESC `daBit`, unbiased 20-bit FIPS 204 16-slot nonces (`~97%` bundle hit rate), `ExcludeSilent` liveness retry, and Module-MP12 trapdoor DKG/reshare | [README](crates/qtn-mpc/README.md) |
| **`qtn-node`** | `qtn-validator`, `qtn-signer`, `qtn-gateway` | Multi-host Commonware `simplex` BFT (`ML-DSA-65`, `Rayon`, `1,024`-tx single-pass `MapSavepoint` + `CH_MEMPOOL_BATCH` micro-batches + `CompactProposal`), PQ-hybrid `X25519 + ML-KEM-768 + ML-DSA-65` P2P, four-pillar `QtnStorageEngine` (`QMDB Current` + unified height-8 RFC 9162 `L1HeaderTiledLog` + height-8 `C2SP mtc-tlog` `MtcTiledLogStore` + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore`), 128 B `fixed::Journal` signer WAL, independent `MtcMirrorCosignerNode` & Byzantine + `storage::faulty` chaos simulators | [README](crates/qtn-node/README.md) [WOTS configuration](docs/multi-node-architecture-rfc.md) is optional. |
| **`qtn-cli`** | `qtn-cli` | Standalone zero-runtime-dependency CLI (strictly zero `commonware-*` dependencies) for `keygen`, parallel vanity `AccountId` mining, `COSE_Sign1` transactions, `PQ-ICCSA`, clock-anchored 12-step PLANTS `mtc-verify`, PQ randomness `beacon` & TSA verification, offline Module-MP12 `PQ-vetKD` (`keygen-tpk`/`encrypt`/`extract-key`/`recover-key`/`decrypt`/`derive`/`timelock-encrypt`/`timelock-decrypt`), and light-client verification | [README](crates/qtn-cli/README.md) |

Validators pin per-track checkpoint keys with [`--mtc-trust`](docs/merkle-tree-certificates.md). The gateway serves account and state proofs with [three tiers of finality authentication](docs/merkle-tree-blocks.md).

---

## Documentation

| Document | Audience | Links |
| :--- | :--- | :--- |
| **Whitepaper** | Architecture overview, design principles, tokenomics & roadmap | [English](docs/whitepaper.md) · [简体中文](docs/whitepaper.zh-CN.md) |
| **Threshold `ML-DSA-65` Guide** | Reader-friendly guide to dealerless DKG, 16-slot preprocessing, private rejection checks & rotation | [English](docs/threshold-mldsa65.md) · [简体中文](docs/threshold-mldsa65.zh-CN.md) |
| **`PQ-vetKD` Guide** | Reader-friendly guide to `~30 µs` offline FO-IBE encryption, blinded extraction & time-locks | [English](docs/pq-vetkd.md) · [简体中文](docs/pq-vetkd.zh-CN.md) |
| **Merkle Tree Certificates (`MTC`) Guide** | Reader-friendly guide to `< 1 KB` IETF PLANTS proofs, Standalone vs. 0-sig Landmark certs & `C2SP` tiles | [English](docs/merkle-tree-certificates.md) · [简体中文](docs/merkle-tree-certificates.zh-CN.md) |
| **L1 Merkle Tree Blocks (`MTB`) Guide** | Reader-friendly guide to PQ SegWit, `1,024`-tx compact proposals, `< 1 KB` 0-sig Landmark proofs & height-8 `C2SP` header tiles | [English](docs/merkle-tree-blocks.md) · [简体中文](docs/merkle-tree-blocks.zh-CN.md) |
| **Trusted Time & PQ Randomness Beacon Guide** | Reader-friendly guide to BFT bounded wall clock, `FastBeacon` + zero-bias `StrongBeacon`, UTC `tlock`, idempotent TSA retries and clock monitoring | [English](docs/trusted-time-and-randomness-beacon.md) · [简体中文](docs/trusted-time-and-randomness-beacon.zh-CN.md) |
| **User & Developer Guide** | Running a node, ACME v2 setup, `qtn-cli`, `PQ-ICCSA` & `PQ-vetKD` | [English](docs/user-guide.md) · [简体中文](docs/user-guide.zh-CN.md) |
| **Protocol Blueprint** | Deep-dive lattice parameters, three-root state commitments, Pure-BME math & trust model | [English](docs/blueprint.md) · [简体中文](docs/blueprint.zh-CN.md) |
| **Multi-Node Architecture RFC (RFC-001)** | Byzantine-tolerant Commonware BFT, Plonky3 ZK-VSR resharing & Profile P2 MPC | [English](docs/multi-node-architecture-rfc.md) · [简体中文](docs/multi-node-architecture-rfc.zh-CN.md) |
| **Simplex Threshold Protocol** | Orders, authorization, proof checks, recovery and release criteria | [English](docs/threshold-protocol-21.md) · [简体中文](docs/threshold-protocol-21.zh-CN.md) |
| **Storage Architecture RFC (RFC-002)** | Four-pillar `QMDB Current` (`p64k` + `mmb::Family`), `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + `LandmarkAnchorStore`, height-8 RFC 9162 `L1HeaderTiledLog`, speculative `MerkleizedBatch` & 128 B `fixed::Journal` WAL | [English](docs/storage-architecture-rfc.md) · [简体中文](docs/storage-architecture-rfc.zh-CN.md) |
| **Governance & Roles** | Mainnet stakeholders, rights/obligations, slashing & WebPKI legal bridge | [English](docs/governance-and-roles.md) · [简体中文](docs/governance-and-roles.zh-CN.md) |
| **Unified `AccountId` Spec** | 16-byte / 22-char Base64URL bijection, PoP & 15× single-hash vanity mining | [English](docs/account-id-design.md) · [简体中文](docs/account-id-design.zh-CN.md) |
| **API & Wire Reference** | All 49 gateway HTTP routes (+ 7 Simplex threshold routes), JWS / `COSE_Sign1` auth & RFC 8610 CBOR CDDL schemas | [English](docs/api-reference.md) |

## License

Licensed under [Apache-2.0](LICENSE).
Authority DN: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` · DNS CAA: `0 issue "quantumtrust.network"`
