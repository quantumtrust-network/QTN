# QuantumTrust Network (QTN) Whitepaper

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [L1 Merkle Tree Blocks (MTB)](merkle-tree-blocks.md) · [Trusted Time & Beacon](trusted-time-and-randomness-beacon.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

**A Sovereign Post-Quantum Threshold PKI & Confidential Key-Derivation Public Blockchain**
*Trust a quorum, not a key vault.*

- **Architecture Scope**: Sovereign PoS-BFT Consensus, Multi-Node Threshold Architecture ([RFC-001](multi-node-architecture-rfc.md)), Four-Pillar Verifiable Storage ([RFC-002](storage-architecture-rfc.md)) & L1 Merkle Tree Blocks ([MTB Guide](merkle-tree-blocks.md))
- **Open-Source License**: Apache-2.0 (`github.com/quantumtrust-network/qtn`)
- **Canonical Domain & DNS `CAA` Identity**: `quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Authority Distinguished Names**: `O=QuantumTrust Authority` (`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`)

---

## Abstract

Digital trust across the modern internet rests on two fragile foundations. First, classical public-key cryptography built on elliptic-curve discrete logarithms (ECDSA `P-256`) and integer factorization (RSA) admits polynomial-time attacks on fault-tolerant quantum computers, while "Harvest Now, Decrypt Later" (HNDL) interception already threatens long-lived confidential data today. Second, although browser root programs and IETF standards working groups (such as IETF PLANTS Merkle Tree Certificates, TLS certificate compression, and trust-anchor negotiation) are actively eliminating wire-level post-quantum handshake bloat, incumbent Certificate Authorities (CAs) and cloud Key Management Services (KMS) still concentrate root signing authority and master decryption secrets inside single-operator Hardware Security Module (HSM) key vaults—magnifying the blast radius of single-point breaches or mis-issuance when millions of certificates condense under a single signed Merkle tree head.

**QuantumTrust Network (QTN)** is a self-sustaining, open-source (Apache-2.0) sovereign blockchain purpose-built for Post-Quantum Threshold Public Key Infrastructure (PKI) and decentralized confidential key derivation. QTN eliminates single-vault private-key custody by distributing root authority across independent lattice threshold committees: **`11-of-16` and `9-of-13` threshold `ML-DSA-65` (FIPS 204)** sign standard post-quantum X.509 certificates, CRLs, and rolling tree heads; a **`43-of-64` post-quantum Simplex BFT finality plane (`2.0 s` wall-clock slots) and L1 Merkle Tree Block (`MTB`) architecture** anchor **dual-track height-8 tiled IETF PLANTS Merkle Tree Certificates (`ct_mmb_root`) alongside a unified block-header history tree (`L1HeaderTiledLog`)**—keeping both 0-signature Landmark-Relative certificate proofs and historical block landmark proofs **strictly under `1 KB` (verified offline via pure hashing in microseconds)**; and a zero-knowledge-accountable **Module-MP12 true offline `PQ-vetKD`** committee (`~30 µs` 0-STARK sender encryption, optimistic 1-round blinded key extraction, dispute-only `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` accountability, `~34 µs` infinite offline decryption) delivers reusable post-quantum identity keys to on-chain applications, cross-network AI agents, and end-to-end encrypted workspaces.

Strategically, QTN introduces a **Dual-Root Parallel Architecture**: **Track B (Sovereign Native Trust Root)** launches first to secure cross-network AI agent credentials (`PQ-ICCSA`), zero-trust service meshes (SPIFFE / `mTLS`), encrypted workspaces (`dMsg`), IoT fleets, and offline light clients; **Track A (Public WebPKI Compliance Root)** enforces CA/Browser Forum Baseline Requirements and Chrome Quantum-resistant Root Program (`CQRP`) invariants directly inside consensus from Block Zero, creating a clean, auditable path to public browser trust stores under the non-profit **`QuantumTrust Authority`**. Economically, QTN operates an **Equilibrium Root-of-Trust (E-RoT) Service-Staked PoS-BFT Pure Burn-and-Mint Equilibrium (Pure-BME)** model: `QTN` provides slashable Sybil resistance and reserve-floor governance, while network operations settle strictly in one-hop transferable, non-redeemable capacity credits (**`Gas`**). Emergency certificate and identity revocations are prepaid at issuance (**`0 Gas` and rate-limit exempt**), `75%` of burned `QTN` is permanently removed from supply, and `25%` recycles smoothly via a 30-day integer exponential moving average (EMA) across five Proof-of-Service pools—mathematically ruling out wash-burn arbitrage while aligning token value directly with real cryptographic service demand.

---

## Table of Contents

1. [The Twin Crises of Digital Trust](#1-the-twin-crises-of-digital-trust)
2. [Design Philosophy & Five First Principles](#2-design-philosophy--five-first-principles)
3. [Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root](#3-dual-root-parallel-architecture-track-b-sovereign-root--track-a-webpki-root)
4. [Full-Stack Post-Quantum Lattice Cryptography](#4-full-stack-post-quantum-lattice-cryptography)
5. [Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine](#5-merkle-tree-certificates-mtc-l1-merkle-tree-blocks-mtb--the-replayable-state-machine)
6. [Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet](#6-unified-16-byte-accountid--the-irreversible-pq_lock-ratchet)
7. [Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)](#7-decentralized-domain-validation-dacme--mpic--sovereign-identity-pq-iccsa)
8. [E-RoT PoS-BFT Pure-BME Tokenomics](#8-e-rot-pos-bft-pure-bme-tokenomics)
9. [Multi-Party Governance Matrix & Off-Chain Legal Bridge](#9-multi-party-governance-matrix--off-chain-legal-bridge)
10. [Threat Analysis & Prototype Honesty Boundaries](#10-threat-analysis--prototype-honesty-boundaries)
11. [Four-Phase Gate-Driven Mainnet Roadmap](#11-four-phase-gate-driven-mainnet-roadmap)
12. [Conclusion & Normative References](#12-conclusion--normative-references)

---

## 1. The Twin Crises of Digital Trust

### 1.1 The Post-Quantum Cutoff & Industry Convergence on Merkle Tree Proofs

Public-key infrastructure faces the sharpest cryptographic transition in internet history:

1. **Classical Asymmetry Obsolescence & HNDL**: Shor's algorithm breaks ECDSA and RSA in polynomial time on a fault-tolerant quantum computer. For confidential communications, private workspaces, and sovereign identity assertions, adversaries are already executing Harvest Now, Decrypt Later (HNDL) collection against classical ciphertexts.
2. **Hard Browser Root Program Deadlines**: Chrome finalized the **MTC-only Chrome Quantum-resistant Root Program (`CQRP`)**—confirming it will not add traditional post-quantum X.509 roots to the Chrome Root Store—while the Chrome Root Program mandates full automation support and `id-kp-serverAuth`-only subscriber certificates effective **`2027-03-15`**. Concurrently, the CA/Browser Forum mandated a stepped compression of maximum TLS subscriber certificate lifetimes: **`200 days → 100 days (March 2027) → 47 days (March 2029)`**. Frictionless automated renewal and compact post-quantum proofs are mandatory operational prerequisites.
3. **The Root-Custody Blind Spot Behind Industry Handshake Optimization**: Standardized lattice signatures (such as NIST FIPS 204 `ML-DSA-65`, with `1,952 B` public keys and `3,309 B` signatures) are kilobyte-scale compared to `64 B` elliptic-curve signatures. To prevent TLS handshake overhead, the broader industry and IETF working groups (including IETF PLANTS, RFC 8879 certificate compression, and trust-anchor negotiation) are rapidly converging on **Merkle Tree Certificates (MTC)**—replacing per-leaf CA signatures with compact hash inclusion paths. Yet wire-format optimization leaves the root governance vulnerability untouched: **when millions of subscriber certificates derive authority from a single periodic Landmark Tree Head, signing power over that tree head becomes even more concentrated than in traditional PKI.**

### 1.2 Structural Fragility of Single-Vault Custody

Whether an incumbent CA issues post-quantum X.509 chains or Merkle Tree Certificates, retaining a **single-vault custodian** topology preserves three structural hazards:

- **Single-Point Compromise Equals Global Forgery**: Whether stored in an offline root vault, an online Issuing CA, or an MTC tree-head signing appliance, a monolithic private key—or a single corporate control plane authorized to invoke it—remains a catastrophic single point of failure. Insider coercion, supply-chain compromise, or validation logic bypasses allow arbitrary domain impersonation or unauthorized subtree signing.
- **Detection After the Fact, Not Prevention Before Issuance**: Certificate Transparency (CT) logs and external mirrors audit certificates *after* a single CA vault has unilaterally signed them; passive logging cannot cryptographically block an unauthorized signature prior to issuance.
- **The Centralized KMS Paradox**: Autonomous AI agents, zero-trust workloads, and end-to-end encrypted platforms require dynamic, identity-scoped secret derivation. Cloud KMS offerings force developers to trust a single cloud provider not to inspect, subpoena-expose, or unilaterally freeze tenant secrets, whereas purely local device keys fail across multi-device recovery and programmable delegation.

QTN addresses both layers by uniting **IETF PLANTS sub-kilobyte Merkle architectures** with **verifiable lattice quorums and a deterministic state machine**: **no single machine, operator, or jurisdiction holds complete root signing authority or master key-derivation secrets, and every certificate log append, revocation, and key derivation executes as a bit-exact replayable consensus transition.**

---

## 2. Design Philosophy & Five First Principles

Every subsystem in `QTN` is governed by five non-negotiable engineering principles:

1. **Quorum Over Key Vault**: Across the `11-of-16` Root CA, `9-of-13` Issuing CA, `43-of-64` BFT validator set, and `9-of-13` `PQ-vetKD` committee, the target mainnet architecture ensures full private keys never assemble inside any single-point key vault.
2. **Zero-Float Bit-Exact Determinism**: From polynomial Number Theoretic Transforms (NTT) and tiled Merkle Tree Certificate and block proof verification to token emission decay, 30-day EMA burn recycling, and dual-layer fee-rate control, the consensus kernel executes **zero floating-point operations**, relying exclusively on checked integer arithmetic and RFC 8949 canonical integer-keyed CBOR serialization.
3. **Revocation Never Blocks on Balance**: Security infrastructure must never demand that a compromised victim acquire tokens before revoking a leaked certificate. QTN pre-funds lifecycle revocation costs at issuance, granting `RevokeCert`, `/acme/revoke-cert`, and `/pki/iccsa/revoke` **`0 Gas` cost**; gateway revocations (`/acme/revoke-cert` and `/pki/iccsa/revoke`) additionally journal `SystemOp::RevokeCertRecord` immediately, **exempt from block rate limits and `MAX_PENDING_SYSTEM_OPS` backlog caps** (direct on-chain `POST /chain/tx` `RevokeCert` shares the single-host block rate limiter).
4. **One-Way Post-Quantum Security Ratchet**: QTN supports classical `ES256` (NIST P-256) keys and unmodified ACME clients for smooth onboarding, paired with an account-level irreversible boolean `pq_lock` that permanently disables classical elliptic-curve authentication across both the chain kernel and the ACME gateway once sealed in a block.
5. **Capacity-Anchored Proof-of-Service**: Protocol fuel (`Gas`) reflects real physical state, bandwidth, and threshold-round consumption. Staking `QTN` secures consensus and qualifies operators for work-based rewards—it never mints free `Gas` quotas, never relies on external fiat price oracles, and never exposes reward weights to `veToken` vote-escrow bribing.

---

## 3. Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root

Public browser root store inclusion (Chrome, Apple, Mozilla, Microsoft) typically requires 2–5 years of operational history, strict legal entity accountability, and recurring WebTrust / ETSI audits—yet AI agent networks, zero-trust service meshes, and encrypted communication suites need post-quantum, vault-free trust immediately. To break the cold-start deadlock, QTN runs **two strictly isolated parallel trust tracks over a single replayable PoS-BFT ledger**.

```mermaid
flowchart TB
    subgraph Kernel["QTN Deterministic Consensus & Threshold Crypto Kernel"]
        BFT["43-of-64 Simplex ML-DSA-65 BFT & Landmark STARKs (2.0s Wall-Clock Slots)"]
        SMT["Dual-Track IETF PLANTS Height-8 Tiled Log (ct_mmb_root)"]
        TDSA["Threshold ML-DSA-65 Committees (Root 11-of-16 / ICA 9-of-13)"]
        VETKD["Accountable 9-of-13 Module-MP12 Offline PQ-vetKD Committee"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> VETKD
    end

    subgraph TrackB["Track B: Sovereign Native Trust Root (PEN 56555.2 · Day-1 Production)"]
        ICCSA["PQ-ICCSA Cross-Network AI Agent Credentials"]
        DMSG["Encrypted Workspaces (dMsg) & Zero-Trust mTLS Meshes"]
        IOT["IoT Device Fleets & < 1 KB 0-Sig Landmark Light Clients"]
    end

    subgraph TrackA["Track A: Public WebPKI Compliance Root (PEN 56555.1 · QuantumTrust Authority)"]
        MTC["CQRP-Aligned Merkle Tree Certificates (< 1 KB Inline Proof)"]
        X509["Threshold ML-DSA-65 Compatible X.509 Certificates (<= 100d)"]
        CRL["Dynamic RFC 9773 ARI + Root/ICA Dual CRLs + Witness Mirrors"]
    end

    SMT --> TrackB
    VETKD --> TrackB
    SMT --> MTC
    TDSA --> MTC
    TDSA --> X509
    TDSA --> CRL
```

### 3.1 Track B: Sovereign Native Trust Root

Track B (`<56555>.2`) anchors trust directly in QTN's authenticated validator roster (or pinned WOTS landmark anchor) and `43-of-64` BFT finality without waiting on third-party browser gatekeepers:

- **Offline Sub-Kilobyte Verification**: Relying parties pin the validator-set digest or rolling MTC / L1 landmark anchor and verify `< 1 KB` IETF PLANTS Merkle Tree Certificate proofs, post-quantum timestamp tokens (PQ TSA), randomness beacons, and authenticated light-client state proofs completely offline in microseconds—with zero OCSP phone-home latency or browsing-history leakage.
- **Flagship Workloads**:
  - **Cross-Network AI Agent Credentials (`PQ-ICCSA`)**: Cryptographically binds autonomous agents to a unified `AccountId`, corroborated DNS domain ownership, and scoped identity URIs.
  - **Encrypted Workspaces (`dMsg`) & Confidential Collaboration**: Combines MTC identity proofs with `PQ-vetKD` identity-scoped key derivation for seedless encrypted vault recovery and end-to-end messaging without centralized key-escrow servers.
  - **Zero-Trust Microservices (SPIFFE / `mTLS`) & Edge Fleets**: Replaces single-instance internal key vaults with a Byzantine-fault-tolerant threshold authority.

### 3.2 Track A: Public WebPKI Compliance Root

Track A (`<56555>.1`) is legally stewarded by the non-profit **`QuantumTrust Authority`** (`O=QuantumTrust Authority`) and **hard-codes WebPKI Baseline Requirements and Chrome `CQRP` invariants directly into consensus state transitions from Block Zero**:

| Compliance Dimension | WebPKI / CQRP Mandate | QTN Consensus Enforcement |
| :--- | :--- | :--- |
| **Strict EKU Isolation** | Server TLS authentication and S/MIME email protection must never co-exist in one leaf cert | `EndEntityTlsServer` encodes pure `id-kp-serverAuth`; `EndEntitySmime` encodes pure `id-kp-emailProtection`; mixed EKUs are deterministically rejected |
| **Inclusive Validity Cap** | `<= 100 days` inclusive by March 2027 (`<= 47 days` by March 2029) | Inclusive bound `notAfter = notBefore + days * 86,400 - 1` capped strictly at `<= 100 days` (default `90 days = 3,888,000` 2s slots; `shortlived` profile exact `7 days = 604,800 s`) |
| **Serial Number Entropy** | CA/B Forum BR §7.1 requires $\ge 64$ bits of CSPRNG positive serial entropy | 16-byte positive **126-bit** CSPRNG serials for X.509 (ACME gateway draws from OS CSPRNG; on-chain tx requests derive deterministically from `block_entropy` and tx index), or `(log_number << 48) \| index` for PLANTS MTC |
| **8-Hour Fresh DNS CAA** | BR §3.2.2.8 requires CAA verification within 8 hours prior to issuance | Checked before challenge validation and enforced within `CAA_MAX_AGE_SECS = 8 h` at ACME `finalize` (`0 issue "quantumtrust.network"`) |
| **Dual-Tier CRLs & Monotonic `cRLNumber`** | Both leaf CRL and Root-signed ICA CRL required with strictly monotonic numbering | Publishes `/pki/crl.pem` (leaf) and `/pki/root-crl.pem` (Root-signed ICA) with 7-day `nextUpdate`, auto-resigning immediately on revocation or at 3.5 days; subscriber reason codes restricted to `{0, 1, 3, 4, 5, 9}` |
| **Dynamic RFC 9773 ARI** | Automated short-notice renewal orchestration | `/acme/renewal-info/{certID}` serves a window at `2/3` lifetime (`Retry-After: 21600`) and shifts immediately to `[now, now + 1h]` upon revocation |
| **Witness Cosigning & Certified HSM Path** | Split-view protection via external witnesses & FIPS 140-3 Level 3 custody | Implements IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) RFC 9925 unsigned MTC CA trust anchors (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone & 0-signature Landmark-Relative MTCs, `CA + >= 2` independent Mirror Cosigner quorum, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` serving; mainnet targets certified **FIPS 140-3 Level 3 HSM** cosigning & WebTrust/CCADB audits |

---

## 4. Full-Stack Post-Quantum Lattice Cryptography

QTN eliminates every dependency on integer factorization, elliptic curves, or bilinear pairings across its core trust planes, grounding all threshold primitives in **Module Learning With Errors (MLWE)**, **Module Short Integer Solution (MSIS)**, and **hash-based zero-knowledge STARKs (Plonky3 `KoalaBear`)**.

| Subsystem | Quorum & Ring Parameters | Hardness Assumption & Internal Security Estimate (Pending External Audit) | Protocol Role |
| :--- | :--- | :--- | :--- |
| **Threshold `ML-DSA-65` Signing** | Root `11-of-16` ( $f = 5$ ) / ICA `9-of-13` ( $f = 4$ ) <br> $q = 8,380,417$ (23-bit NTT), $(K, L) = (6, 5)$, $N = 1,280$ | Bit-exact FIPS 204 output (`1,952 B` PK, `3,309 B` sig); key shares carry `~182-bit` classical / `~165-bit` quantum MLWE strength | Signs standard X.509 Root, Issuing CA, compatible leaf certificates, and dual-tier CRLs via hardware-accelerated $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ accountable bit-sliced MPC |
| **Simplex BFT Finality & WOTS-C Landmark STARKs** | `43-of-64` ( $f = 21$ ) attributable `ML-DSA-65` voting <br> `KoalaBear` $p = 2^{31} - 2^{24} + 1$ quintic ext + 58-query FRI | FIPS 204 L3 header voting + two-layer asymmetric `FinalityAggregateAir` **`>= 131.8-bit` unconditional Proven Johnson-Bound** (single-host simulator retains $Q_C = 2^{52} - 4095$ fast lattice plane) | Certifies fixed `~460 B` `SimplexHeader` finality (`250 ms` burst / `2.0 s` wall-clock slots) and 30-slot `< 1 KB` 0-signature historical landmarks |
| **Module-MP12 True Offline `PQ-vetKD`** | Dynamic `t-of-n` (`9-of-13` / `11-of-16`) <br> $Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\mathrm{sk} = 42$ | `148.0-bit` classical / `134.4-bit` quantum Core-SVP trapdoor & FO-IBE; dense-ternary `188.3b / 170.9b` $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding; dispute-only `131.70b` Proven Johnson-Bound `VetKdExtractShareAir` | `~30 µs` 0-STARK offline sender encryption + optimistic 0-STARK 1-round blinded identity-key extraction (`~34 µs` infinite offline decryption) across `AccountPrivate`, `VerifiedDomain`, `TimeLock`, `TimeLockUnixSec`, and zero-bias `StrongBeacon` |
| **Wire Format & Account Auth** | `cbor2` (RFC 8949) + `cose2` (RFC 9052 / 9053 / 9964) | `ML-DSA-65` (`COSE -49`, `kty: AKP`) post-quantum; `ES256` (`COSE -7`, `33 B` compressed SEC1) transitional support | Canonical integer-keyed serialization, account registration PoP, signed Passkey transactions, and `X25519 + ML-KEM-768 + ML-DSA-65` hybrid P2P transport |

### 4.1 Threshold `ML-DSA-65` (Zero-Modification FIPS 204 Compatibility)

Operating over the polynomial ring $R_q = \mathbb{Z}_q[X] / (X^{256} + 1)$ (modulus $q = 8,380,417$), distributed `ML-DSA-65` must enforce rejection sampling on $z = y + c \cdot s_1$ and low-bit rounding hints without leaking key-share correlations across aborted attempts. QTN hardens its threshold signing pipeline with six defenses:

1. **Uniform Mod-9 Share Summation** ( $f + 1$ contributors): At least $f + 1$ contributors (`5` for `9-of-13`, `6` for `11-of-16`) sample uniform $\mathcal{U}[-4, 4]$ polynomials summed modulo 9, matching the exact FIPS 204 secret distribution.
2. **Share commitments.** Each worker binds its private openings to the committee and slot using salted Poseidon2 commitments. The offline ceremony checks the committed lift and its proof before staging a bundle.
3. **Strict High-Bits Truncation** ( $w_1 = \mathsf{HighBits}(Ay)$ ): Sixteen-slot pre-signature bundles assemble unbiased 20-bit nonces inside malicious-secure bit-sliced MPC (`~97%` per-bundle hit rate), exporting only $w_1$ while never opening $w_0$ or rejected $z$ candidates.
4. **Accountability.** The signed delivery header commits to the authorized message. Normal delivery carries no STARK. A dispute can use a signed `SignAndShareAir` proof, a recipient-specific ciphertext replay or two conflicting signed broadcasts bound to the same lock. Rejected responses stay private. Timeouts and uncorroborated alarms incur no penalty.
5. **Write-ahead journal.** A holder syncs its 128-byte journal frames before releasing shares. Recovery retires interrupted allocations. Checkpoints record the journal size. Rolling back all local storage together requires separate operational safeguards.
6. **Independent Release Gate & `ExcludeSilent` Live Quorum Selection**: Before an aggregated signature leaves the aggregator, an independent FIPS 204 implementation (the `fips204` crate) must accept it under the committee public key, withholding arithmetic or fault-injection errors. Unreachable or silent replicas are isolated automatically and retried with a fresh pre-signature bundle, never reusing a spent bundle across different signer sets.

### 4.2 `43-of-64` Simplex Post-Quantum BFT Finality & Two-Layer Asymmetric Landmark STARKs

To combine attributable double-sign slashing, high-throughput block execution, and sub-kilobyte historical light-client verification, the multi-host consensus stack (`crates/qtn-node`) pairs **Commonware `simplex` attributable `ML-DSA-65` header voting with 30-slot two-layer asymmetric WOTS-C Landmark STARK aggregation** (while retaining the 52-bit NTT prime $Q_C = 2^{52} - 4095$ noise-flooding plane with `FLOOD_BOUND = 2^40` in the single-host Devnet simulator):

- **Fixed `~460 B` `SimplexHeader` Voting & Wall-Slot Decoupling**: Validators sign compact header digests (referencing a 2-byte sorted validator index rather than an inline `1,952 B` public key), supporting `250 ms` burst blocks under active load and `2.0 s` physical wall-clock slots (`15,768,000` slots/year) with zero extra base emission on same-slot burst blocks.
- **Two-Layer Asymmetric 58-Query `FinalityAggregateAir` Landmarks**: Each validator locally derives its own `2,048` per-epoch landmark WOTS-C public keys in `< 15 ms`; every 30 wall-clock slots, background aggregation compresses $2f + 1$ validator endorsements into a single **`>= 131.8-bit` unconditional Proven Johnson-Bound** Plonky3 `KoalaBear` STARK, enabling `< 1 KB` 0-signature offline verification for all covered blocks, beacons, and timestamps.

### 4.3 Module-MP12 True Offline `PQ-vetKD` (FO IND-CCA2)

The [multi-master correctness study](research/pq-vetkd/README.md) rules out 17-bit rounding for these parameters. The conditional bound for exact 30-bit encoding covers honest decoding. Active security of the full construction remains an open proof obligation. Live consensus supports an optional K₀ reservation policy.

QTN re-architects verifiable encrypted threshold key derivation on **Module-MP12 lattice trapdoors** (parameters $k = 6, m_0 = 12, b = 64, \ell = 5, m_1 = 30, \mathrm{sk} = 42$ over $R_Q = \mathbb{Z}_Q[X] / (X^{256} + 1)$, modulus $Q = 2^{30} - 2^{18} + 1 = 1,073,479,681$, delivering `148.0-bit` classical / `134.4-bit` quantum Core-SVP security):

1. **Pure Offline Sender Encryption (`~30 µs`, `0` STARK, `0` Gas, `0` RPC)**: Senders encrypt directly against the static master public key $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ and chain-bound target scope (`AccountPrivate`, `VerifiedDomain`, `TimeLock`, or `TimeLockUnixSec`) using Fujisaki-Okamoto IND-CCA2 deterministic re-encryption, with zero per-ciphertext zero-knowledge proofs or blockchain calls.
2. **Optimistic 1-Round Blinded Reusable Key Extraction (Dispute-Only 58-Query Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir`)**: Authorized receivers extract their reusable identity secret key $\mathbf{sk} _ {\mathsf{id}}$ once. Using active-secure oblivious `SampleG` (`sample_g_draws = 1`, with $\sigma _ G = 150$, $\sigma _ {\mathrm{pre}} = 150,000$, and $\beta _ {\mathrm{sk}} = 1,125,000$, zero public `SampleG` seed) and dense-ternary $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE transport blinding, replicas release blinded shares after `fsync`ing a monotonic `128 B` WAL tombstone (`0` STARKs on the happy path; `58`-query `131.70-bit` Proven Johnson-Bound / `134.12-bit` conjectured `VetKdExtractShareAir` invoked strictly on dispute). One round refers to the receiver’s request and receipt. Holders exchange multiple authenticated Mesh messages. They persist the actual epoch slot before reading its secrets and sync the delivery path and dispute digests before returning a contribution.
3. **Algebraic Self-Verification, Infinite Offline Decryption (`~34 µs`) & MPK-Invariant Reshare**: Receivers unblind, verify $[A_0 \mid B] \mathbf{sk} _ {\mathsf{id}} \equiv \mathbf{u} _ {\mathsf{id}} \pmod Q$ and $\lVert \mathbf{sk} _ {\mathsf{id}} \rVert _ {\infty} \le \beta _ {\mathrm{sk}}$ locally, and decrypt unlimited past and future ciphertexts completely offline—while $\mathsf{MPK} = (\rho_A, B)$ remains bit-identical across dynamic committee reshares.

---

## 5. Merkle Tree Certificates (MTC), L1 Merkle Tree Blocks (MTB) & the Replayable State Machine

### 5.1 Sub-Kilobyte Dense IETF PLANTS Scaling

Under QTN's IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) Merkle Tree Certificate architecture, routine TLS handshakes omit multi-level CA post-quantum signature chains. Instead, canonical `MTCLogEntry` records append into physically partitioned dual-track height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` trees (`Track A 56555.1` `log_number 1..=32768`, `Track B 56555.2` `log_number 32769..=65535`) committed into every finalized block's `ct_mmb_root`. Under QTN PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`) and the `0x06` `ML-DSA-44` `c2sp.org/signed-note` profile, QTN serves two complementary certificate forms—self-contained **Standalone cosigned MTCs** (`CA + >= 2` independent external Mirror Cosigners for cold peers) and `< 2 µs` **0-signature Landmark-Relative MTCs** for landmark-synced clients:

| Entries in Landmark Window $W$ | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` | Standalone Cosigned MTC (`CA + 2 Mirrors`) | Ratio vs. Single `ML-DSA-65` Signature (`3,309 B`) |
| :--- | :---: | :---: | :--- | :--- |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` sigs) | `~10.3 KB` (self-contained 3-party cosigs + path) | **`9.1%` of one signature** |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` sigs) | `~10.6 KB` | **`16.8%` of one signature** |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` sigs) | `~10.7 KB` | **`20.7%` of one signature** |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~10.8 KB` | **`24.5%` of one signature** |

Even across multi-million-certificate landmark windows, a 0-signature Landmark-Relative `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`) fits strictly under `1 KB`—less than a quarter of a single bare `ML-DSA-65` signature and well within one Ethernet MTU and TCP initial congestion window—while the mandatory clock-anchored 12-step verifier (`verify_mtc_certificate`) enforces trust-anchor binding, serial-range isolation, landmark validity, and CA-signed `RevokedSerialRange` $O(\log R)$ binary-search exclusion completely offline.

A landmark-relative certificate relies on a checkpoint the client has authenticated. The publisher pins the CA and mirror keys per track and verifies signatures binding the log identity, prefix length, root and observation time. Track A requires the CA and two independent mirror organizations. Track B requires the CA and one independent witness organization. Rotated keys from one operator count once.

### 5.2 L1 Merkle Tree Blocks (`MTB`), Surgical Witness Separation & Deterministic Replay

QTN brings the same tiled Merkle tree and landmark design down into the L1 blockchain substrate itself (see the [L1 Merkle Tree Blocks Guide](merkle-tree-blocks.md) and [RFC-002](storage-architecture-rfc.md)), enforcing a strict **zero off-block state mutation** invariant across every finalized `SimplexHeader`:

- **`state_root`**: Unified 17-namespace active state root (`QtnStateDb::root()` supporting both `KeyValueProof` and `ExclusionProof` across `GLOBAL`, `ACCT`, `DELEG`, `RVOTE`, `CERT`, `IDENT`, `DACME`, `SIGNER`, `COMM`, `SLASH`, `REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`, `THIST`, `BBUF`, and `BEACON`);
- **`parent_header_log_root` & `ct_mmb_root`**: Unified height-8 RFC 9162 block-header tiled log root (`L1HeaderTiledLog`, allowing descendant certificates and 30-slot `L1LandmarkRecord` checkpoints to endorse all ancestor blocks, serving `< 1 KB` 0-signature `"simplex-landmark"` proofs and static `/chain/tlog/tile/*` CDN tiles) alongside the dual-track IETF PLANTS transparency log root;
- **Surgical Post-Quantum Witness Separation & Four Intra-Block RFC 9162 Subtrees (`tx_subtree_root`, `system_ops_subtree_root`, `receipts_subtree_root`, `witness_subtree_root`)**: Strips transient `3,309 B` authentication signatures into `DetachedWitnessBundle` (verified in full before live `Notarize` voting and prunable from `PrunableAuthArchive` 24 hours after landmark coverage, cutting archival footprint by `92%–96%`), paired with lock-free `ChainAuthSnapshot` parallel pre-verification, tri-state `MapSavepoint` single-pass filtering, `CH_MEMPOOL_BATCH` primary/backup deduplicated micro-batches, and `~1.35 KB` `CompactProposal` broadcasts supporting up to **`1,024` post-quantum transactions per block**;
- **[Simplex Threshold Protocol](threshold-protocol-21.md) & 17 Typed `SystemOp` Variants**: Commits payer, expiry, execution lock, master-key usage, and historical dispute evidence (each finalized vetKD attempt consumes `10` of the `50` prepaid Gas and refunds the remainder on failure or expiry; signed-genesis key slots activate only after verified on-chain committee self-tests), alongside ordered digests of `FaucetCredit`, `RegisterAccount`, `SeedSponsorAccount`, `MintGasByBurn`, `UpsertCertRecord`, `AppendMtcLogEntry`, `RevokeCertRecord`, `SetCertOwner`, `BindIdentity`, `SupersedeIdentity`, `RotateCredential`, `SlashValidator`, `SubmitBeaconSeed`, `AnchorTimestampDigest`, `ArchivePublicTimelockKey`, `Threshold`, and `EnqueueGatewayOrder`;
- **Per-Block Accounting, BFT Wall-Clock & Two-Layer PQ Randomness Fields**: Per-wall-slot base emission (`0` on same-slot burst blocks), 30-day EMA recycled burn, five-pool reward split, `insurance_overflow_burned_uqtn`, total circulating supply, cumulative permanent burns, unspent `Gas` supply, active mint and reserve rates, and `block_entropy` (`FastBeacon` mixing proposer stateless-seed `RANDAO` reveal with the zero-bias `PQ-vetKD` `StrongBeacon`).

Via `replay_block` and witness-pruned `replay_canonical_block`, any auditing node re-executes historical blocks from parent state—even after 24-hour transient witness bundles have been pruned—and reproduces bit-identical state roots, while the zero-`commonware-*`-dependency `qtn-cli` verifies account, certificate, beacon, and post-quantum timestamp proofs offline.

---

## 6. Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet

### 6.1 Three-Way Bijection & System-Reserved Namespace (`0 ..= u32::MAX`)

QTN unifies L1 PoS-BFT accounts, Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, and `PQ-vetKD` under a **single 16-byte (`128-bit`) big-endian `AccountId` (`u128`)**:

- **Strict 22-Character Base64URL Bijection**: Raw `[u8; 16]` bytes (encoded as `17 B` `bstr(16)` in CBOR), `u128`, and 22-character unpadded Base64URL strings form an exact $1 : 1$ bijection. Because $22 \times 6 = 132$ bits carry 4 trailing padding bits, those 4 bits MUST be zero—restricting the 22nd character to `{A, Q, g, w}` (`^[A-Za-z0-9_-]{21}[AQgw]$`) and eliminating string malleability.
- **System-Reserved Low 32-Bit Range (`0 ..= u32::MAX`)**: Every ID with zeroed high 96 bits starts with `AAAAAAAAAAAAAAAA` (16 `'A'`s) in Base64URL and is permanently reserved for keyless protocol accounts: `ZERO = 0`, `SIGNER_POOL = 1` (`40%`), `ARCHIVE_POOL = 2` (`15%`), `INSURANCE_POOL = 3` (`3%`), `TREASURY_POOL = 4` (`7%`), `GATEWAY_PROPOSER = 5`, `VALIDATOR_POOL = 6` (`35%`), built-in module IDs `SYS_QTN = 0x0100`..`SYS_GOVERNANCE = 0x0105`, and `TESTNET_RESERVED_START = 0x8000_0000` (prohibited on mainnet).

### 6.2 Tail-Nonce 15× Single-Permutation Vanity Speedup & Zero-Key Outsourcing

Registrable user accounts (`> u32::MAX`) derive deterministically from the canonical initial public key and a 128-bit `nonce`:

$$
\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"QTN-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]
$$

Placing `nonce` at the **tail** eliminates the post-quantum hashing penalty:

- An `ML-DSA-65` public key is `1,952 B` (`1,975 B` with header). SHA3-256 absorbs input in `136 B` sponge blocks.
- The first `14` full blocks (`1,904 B`) depend *only* on the static public key; the `71 B` remainder plus the `16 B` `nonce` totals **`87 B < 136 B`** (similarly `72 B` for `ES256`, `127 B` for `ML-DSA-44`, and `47 B` for `ML-DSA-87`).
- Miners pre-absorb the static public key once, clone the `~224 B` sponge state, and execute **exactly 1 `Keccak-f[1600]` permutation per candidate `nonce` instead of 15 (`15×` speedup)**—and because derivation requires only the public key, vanity searches can be outsourced to untrusted GPU clusters with **zero private-key exposure**.
- On-chain `RegisterAccount` enforces a mandatory domain-separated `COSE_Sign1` Proof-of-Possession (PoP) over `(AccountId, derivation_nonce, cred_id, pq_lock)`, preventing mempool front-running and parameter tampering.

### 6.3 Multi-Key Rotation & the Irreversible `pq_lock` Ratchet

Each `AccountState` binds up to 16 credentials (`COSE -7` `ES256` and `COSE -49` `ML-DSA-65`), and the ACME gateway reads `credentials` and `pq_lock` directly from `QuantumTrustChain.accounts` with zero state duplication.

Once an owner engages **`pq_lock = true`** (via on-chain `RotateOrAddPasskey` or ACME `POST /acme/key-change` with `"pqLock": true`):
1. `pq_lock` latches **monotonically and irreversibly** (`false → true`);
2. Classical `COSE -7` (`ES256`) signatures are **permanently rejected** across every state-mutating transaction and ACME endpoint;
3. Built-in **`LOCKOUT_GUARD` invariants** refuse any mutation that would remove an account's last remaining credential—or its last `ML-DSA-65` credential while `pq_lock` is active.

---

## 7. Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)

### 7.1 Drop-In RFC 8555 Post-Quantum ACME Gateway

QTN exposes a 15-route **RFC 8555 (ACME v2)** and **RFC 9773 (ARI)** gateway compatible with unmodified standard clients (Certbot, Caddy, Traefik, Lego, Kubernetes `cert-manager`):

- **Six Purpose-Scoped Profiles**: Track A offers pure-`serverAuth` `tls-server` (90 days), `shortlived` (7 days + dynamic ARI), and IETF PLANTS `mtc` (`mtc-track-a`, 7 days); Track B offers pure-`clientAuth` `tls-client`, URI-SAN-capable `mtls`, and sovereign IETF PLANTS `mtc-track-b`.
- **Quorum Challenge Validation & MPIC Path**: After CNAME-aware RFC 8659 `CAA` verification and private-IP SSRF blocking, dACME attestors validate `HTTP-01` or pure-Rust RFC 1035 `DNS-01` (`*.example.com` wildcards supported) in parallel. Every requested DNS SAN needs its own BFT quorum of distinct attestors (`dacme_quorum()` equals $n - \lfloor (n - 1) / 3 \rfloor$, `9` of the `13` devnet attestors; otherwise `DACME_QUORUM_REQUIRED`), independent of the `9-of-13` ICA signing committee, whose signing quorum is never drawn from the attestors. On the local devnet the replica daemons double as attestors; mainnet moves attestation to geographically distributed L1 validators performing multi-ASN Multi-Perspective Issuance Corroboration (MPIC).

### 7.2 On-Chain Identity Registry & `PQ-ICCSA` Agent Credentials

For cross-organization AI agents and zero-trust workloads, QTN maintains an on-chain **`IdentityRegistry`** enforcing four deterministic namespace rules—with re-binding atomically superseding (`reason = 4`) prior active records in the same block:

| Identity URI Form | Consensus Authorization & Ownership Rule |
| :--- | :--- |
| **`scheme://<dns-name>/...` & `did:web:<dns-name>`** | Caller account must hold a fresh corroborated dACME authorization for `<dns-name>` (a fresh DNS proof also transfers ownership cleanly upon domain sale) |
| **`qtn://<AccountId>/...`** | Account-scoped namespace; exclusively registrable, rotatable, and revocable by `<AccountId>` |
| **`urn:<nid>:<nss>` & non-web `did:<method>:<id>`** | First-come, owner-only thereafter; ownership persists across revocations to prevent name squatting |
| **`dns:...`** | Reserved for validated ACME domain bindings |

Remote peers verify an agent's organizational identity, domain authority, post-quantum `ML-DSA-65` signature, and non-revoked block freshness locally in microseconds via an attached `< 1 KB` Merkle inclusion proof—and pair `PQ-ICCSA` with `PQ-vetKD` to establish escrow-free post-quantum channels across encrypted workspaces (`dMsg`).

---

## 8. E-RoT PoS-BFT Pure-BME Tokenomics

Token inflation is a cold-start subsidy, not sustainable revenue. QTN eliminates Proof-of-Work energy bleed in favor of an **Equilibrium Root-of-Trust (E-RoT) Service-Staked PoS-BFT Pure Burn-and-Mint Equilibrium (Pure-BME)** economic engine.

### 8.1 Self-Sustainability & Cryptoeconomic Solvency

Long-term solvency requires external paid demand—driven by high-frequency machine identity (`PQ-ICCSA` / `mTLS`), confidential threshold derivation (`PQ-vetKD`), and third-party CQRP witness cosigning—to exceed validator, HSM, bandwidth, and compliance audit opex. Simultaneously, attacking `43-of-64` BFT finality requires corrupting $\ge 1/3$ of active stake, while attacking `11-of-16` / `9-of-13` threshold committees requires corrupting independent cross-jurisdictional operators bound by a **28-day slashable unbonding freeze**.

### 8.2 Genesis Allocation (`100,000,000 QTN`) & 30-Day Stepped Exponential Decay

Mainnet reference genesis supply equals **`100,000,000 QTN`** (`1 QTN = 1,000,000 uQTN`):

| Genesis Bucket | Share | Amount (`QTN`) | Protocol Constant & Vesting Schedule |
| :--- | :---: | :---: | :--- |
| **Ecosystem, Grants & Mirror Cold-Start** | `35%` | `35,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 3,500` |
| **Non-Profit Foundation (`QuantumTrust Authority`)** | `20%` | `20,000,000` | `GENESIS_ALLOC_FOUNDATION_BPS = 2,000` (Track A WebTrust/ETSI/CCADB compliance stewardship) |
| **Core Contributors** | `18%` | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1,800` (**1-year full cliff + 4-year linear vesting**) |
| **Early Infrastructure & Strategic Supporters** | `15%` | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1,500` (**1-year full cliff + 3-year linear vesting**) |
| **Initial Liquidity** | `7%` | `7,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 700` |
| **`INSURANCE_POOL` Day-One Seed** | `5%` | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500` (locked in `AccountId = 3` at genesis, hitting the `5%` cap on Day 1) |

Replacing disruptive cliff halvings, base slot emission follows a **pure-integer 30-day stepped exponential decay** (`2 s` wall-clock slots, `15,768,000` slots/year, `EMISSION_DECAY_STEP_BLOCKS = 1,296,000` slots, multiplier `977,469,294 / 10^9`, half-life $T _ {1/2} \approx 2.5\text{ years}$):

$$
R_{\mathrm{base}}(h) = R_{\mathrm{tail}} + \left\lfloor (R_{\mathrm{init}} - R_{\mathrm{tail}}) \cdot \left(\frac{977,469,294}{10^9}\right)^{\lfloor h / 1,296,000 \rfloor} \right\rfloor
$$

decaying smoothly from $R _ {\mathrm{init}} = 1.50\text{ QTN/slot}$ to a perpetual security floor $R _ {\mathrm{tail}} = 0.25\text{ QTN/slot}$ (**`3,942,000 QTN/year`**), paid per elapsed wall-clock slot (capped at `1,800` catch-up slots = 1 hour per block).

- **Zero-Burn Upper-Bound Supply Trajectory**: With zero burns, year-end supply reaches `121.35M` at Y1 (`21.35%`), `173.64M` at Y5 (`5.91%`), `206.83M` at Y10 (`2.67%`), and `250.46M` at Y20 (`1.64%`).
- **Dynamic "Burn vs. Low Tail" Net Deflation**: Without an artificial hard cap that could starve long-run security budgets, steady-state net deflation begins once annual burns exceed **`5,256,000 QTN/year`** ($3,942,000 / 0.75$). At `50,000,000 QTN/year` burned, net supply contracts by **`-33,558,000 QTN/year`** after paying `3.942M` tail emission plus `12.50M` (`25%`) recycled operator rewards.

### 8.3 Symmetric One-Hop `Gas`, Fiat Decoupling & `0-Gas` Prepaid Revocation

The chain kernel contains **zero fiat/USDC logic and zero privileged `Sponsor` roles**. Every `AccountId` holds two symmetric `u64` fuel balances:

1. **`minted_gas` (1-Hop Transferable, 100% Burn-Minted)**: `BurnQtnForGas` permanently destroys `100%` of the spent `QTN` (**reverse `Gas → QTN` redemption does not exist**) to credit `recipient.minted_gas`. When `sender.total_gas() == 0`, `BurnQtnForGas` inline-mints and consumes its own `1 Gas` tx fee so `QTN`-funded accounts never soft-lock.
2. **`received_gas` (0-Hop Consume-Only, Spent First)**: `TransferGas` moves `minted_gas` **exactly one hop** into `to.received_gas` (enabling account key migration and voluntary off-chain Web2 Sponsor refunds while blocking multi-hop DEX/AMM secondary markets). Every transaction and gateway settlement **spends `received_gas` strictly before `minted_gas`**.

Under a per-block ceiling of `MAX_BLOCK_GAS = 10,000 Gas`, fixed operation costs reflect cryptographic resource weight:

| Operation Class | Fixed Cost (`Gas`) | Reference Genesis Cost (`@ 0.01 QTN/Gas`) | Pricing & Security Rationale |
| :--- | :---: | :---: | :--- |
| **Light State Tx** (`TransferQtn`, `BurnQtnForGas`, `TransferGas`, `SetReserveGasRateVote`, bond/delegate/claim, Passkey rotate/revoke & on-chain `pq_lock`, `RegisterAccount`, `SetGuardianRecovery`, `AnchorTimestampDigest`) | **`1`** | `0.01 QTN` | Single `COSE_Sign1` check & state leaf update (note: ACME `keyChange` journals `SystemOp::RotateCredential` at `0` tx Gas) |
| **7-Day Short-Lived MTC Registration** (`shortlived: true`) | **`2`** | `0.02 QTN` | Incentivizes Chrome `CQRP` 7-day automated short-lived rotation |
| **90-Day MTC / `PQ-ICCSA` Registration & Rotation** | **`5`** | `0.05 QTN` | Height-8 tiled transparency log & active registry write with up to 100-day residency |
| **Certificate / ACME / `PQ-ICCSA` Revocation (`RevokeCert`)** | **`0` (Free)** | **`0.00 QTN` (Gateway Rate-Limit Exempt)** | **Prepaid at issuance; gateway `/acme/revoke-cert` & `/pki/iccsa/revoke` never block on `0` balance or rate limits** |
| **Signed `SubmitBeaconSeed` fallback** | **`50`** | `0.50 QTN` | Covers ciphertext transport and validation. Proposer system operations are free. |
| **Confidential `PQ-vetKD` Key Derivation** | **`50`** | `0.50 QTN` | `9-of-13` dense-ternary Ring-LWE blinded Module-MP12 identity-key extraction + dispute-only `VetKdExtractShareAir` accountability |
| **`9-of-13` Threshold `ML-DSA-65` X.509 Short-Lived (7d)** | **`80`** | `0.80 QTN` | Interactive threshold lattice signing + dual CRL maintenance (`33%` discount vs. 90d) |
| **`9-of-13` Threshold `ML-DSA-65` X.509 Standard (90d)** | **`120`** | `1.20 QTN` | Quorum dACME attestations + `9-of-13` `ML-DSA-65` signature + 90-day CRL state (nudges MTC adoption) |

### 8.4 `75%` Net Burn, `25%` 30-Day EMA Recycling & Wash-Burn Impossibility

Of every $B$ `QTN` burned via `BurnQtnForGas`, **`75%` is permanently removed from supply**, while **`25%`** ($\alpha = 0.25$, `BURN_RECYCLE_BPS = 2,500`) rolls into `EmissionEmaState` at each 24-hour epoch close ($\mathrm{EMA} _ t = \lfloor (29 \cdot \mathrm{EMA} _ {t-1} + B _ {\mathrm{epoch}}) / 30 \rfloor$, strictly excluding insurance overflow burns) and releases per elapsed slot across all five pools.

Because block proposers receive zero direct transaction fee tips, even a cartel controlling fraction $\sigma \in (0, 1]$ of total network stake and self-burning $B$ `QTN` recovers at most $\sigma \cdot \alpha \cdot B \le 0.25 B$, suffering a guaranteed net loss $\Delta = (\sigma \cdot \alpha - 1) B \le -0.75 B < 0$. Self-dealing wash burns are strictly unprofitable at every stake distribution.

### 8.5 Five-Pool Proof-of-Service Split (`35 / 40 / 15 / 7 / 3`), Tiered Unbonding & Slashing

Per-slot gross emission (`R_base + burn_recycled`) splits deterministically across five keyless system pools (with zero `veToken` bribing):

| System Pool (`AccountId`) | Share | Unbonding Cooldown & Cap Guardrails | Proof-of-Service Duty, Payouts & Overflow Mechanics |
| :--- | :---: | :--- | :--- |
| **`SIGNER_POOL` (`1`)**<br>L2 Threshold & HSM Signers | **`40%`** | **28-day cooldown** (`1,209,600` slots), reference min bond `100 QTN` | Custodies Root/ICA threshold shares & `PQ-vetKD`; accrues pro rata to `is_l2_signer` self-bonds and withdraws via `ClaimStakingRewards` |
| **`VALIDATOR_POOL` (`6`)**<br>L1 Validators & dACME | **`35%`** | **14-day cooldown** (`604,800` slots), **`15%` per-operator soft cap** *(constant reserved in prototype)* | Secures `43-of-64` post-quantum finality & domain corroboration; accrues pro rata to `locked_bond + delegated` with exact rounding carry (`pool == pending + carry`) |
| **`ARCHIVE_POOL` (`2`)**<br>MTC Archive & Witness Mirrors | **`15%`** | Service bond & availability SLAs | Funds full block and height-8 static tile archival, high-availability CRL/ARI serving, and independent third-party `C2SP mtc-tlog` `CosignedSubtree` mirror cosigning |
| **`TREASURY_POOL` (`4`)**<br>Compliance & Audit Treasury | **`7%`** | Hard protocol ceiling **`<= 10%`** (`TREASURY_POOL_MAX_BPS = 1,000`) | Funds Track A annual WebTrust / ETSI audits, certified FIPS 140-3 Level 3 HSM operations, and external cryptographic audits |
| **`INSURANCE_POOL` (`3`)**<br>PKI Mis-Issuance Insurance | **`3%`** | Dynamic cap at **`5%` of total supply** (`INSURANCE_POOL_CAP_BPS = 500`) | Seeded with `5M QTN` at genesis + `3%` emission + `50%` of slashed bonds; **any excess above `5%` of total supply is auto-burned (`insurance_overflow_burned_uqtn`) and excluded from EMA recycling** |

**Escape-Proof `50 / 50` Slashing**: Upon proven equivocation, domain-validation forgery, or malicious share injection, `slash_validator` debits `locked_bond_uqtn` first and spills directly into cooling-down `unbonding_uqtn` (so pending unbonds cannot evade penalties), splitting slashed funds **`50%` permanently burned + `50%` credited to `INSURANCE_POOL`**.

### 8.6 Zero-Oracle Dual-Layer Adaptive `Gas` Rate Controller (`GasRateState`)

To prevent cold-start price collapse and defeat silent `Gas` stockpiling without external price oracles, `GasRateState` runs two pure-integer control loops:

1. **Lower Floor `r_reserve` (`reserve_rate_uqtn`)**: Active validators (`effective_stake > 0`) submit `COSE_Sign1`-signed `SetReserveGasRateVote` transactions (zero SSH or daemon restart required; genesis `0.01 QTN/Gas = 10,000 uQTN`, bounds `[100, 10,000,000] uQTN`). Every 24-hour epoch (`43,200` slots) adopts the **stake-weighted 50% median** (BFT-resilient against `< 1/3` outlier manipulation), clamped to **`±12.5%`**.
2. **Upper Stock-Flow Dual-Pressure Layer**: Every `1,800`-slot (1-hour) window (target $C _ {\mathrm{target}} = 10,000\text{ Gas/h}$, per-window mint cap $2 \times C _ {\mathrm{target}} = 20,000\text{ Gas}$) combines peak window flow with unspent `Gas` stock pressure above a 24-hour buffer ($24 C _ {\mathrm{target}} = 240,000\text{ Gas}$):

$$
P_{\mathrm{stock}} = \begin{cases} 0 & \text{if } \mathsf{TotalGas} \le 24 C_{\mathrm{target}} \\ \max\left(1, \left\lfloor \dfrac{\mathsf{TotalGas} - 24 C_{\mathrm{target}}}{8} \right\rfloor\right) & \text{if } \mathsf{TotalGas} > 24 C_{\mathrm{target}} \end{cases}, \qquad D_{\mathrm{eff}} = \max(G_{\mathrm{mint}}, G_{\mathrm{used}}) + P_{\mathrm{stock}}
$$

When $D _ {\mathrm{eff}} > C _ {\mathrm{target}}$, `mint_rate_uqtn` steps upward by up to **`+12.5%`**; when $D _ {\mathrm{eff}} < C _ {\mathrm{target}}$, `mint_rate_uqtn` steps downward by up to **`-12.5%` only if** $\mathsf{TotalGas} \le 24 C _ {\mathrm{target}}$ **(the Overhang Brake)**, and **never below `reserve_rate_uqtn`**. Even silent hoarding at exactly $G _ {\mathrm{mint}} = C _ {\mathrm{target}}$ with zero consumption triggers $P _ {\mathrm{stock}}$ and ratchets the mint price up to `10.0 QTN/Gas`.

---

## 9. Multi-Party Governance Matrix & Off-Chain Legal Bridge

Bridging a decentralized PoS-BFT state machine with regulated public browser root programs requires explicit separation of powers across nine stakeholder groups (specified in full in [governance-and-roles.md](governance-and-roles.md)):

1. **Separation of Powers & Zero God-Keys**: L1 block finality and domain corroboration (validators), L2 threshold share and HSM custody (independent signers), and Track A legal/audit representation (non-profit `QuantumTrust Authority`) are structurally separated. The Foundation holds **zero backdoor recovery keys**, cannot mutate ledger state outside finalized blocks, and cannot unlock `pq_lock`; conversely, operators cannot bypass pure EKU, `<= 100-day` validity, or 8-hour fresh CAA rules enforced in consensus.
2. **Four Pre-Mainnet Legal Instruments**:
   - **RFC 3647 Certificate Policy & CPS (CP/CPS)**: Binds Dual-Track isolation, validity bounds, and CRL/ARI SLAs for CCADB audits;
   - **ACME Subscriber Agreement**: To be published via `/acme/directory` `meta.termsOfService` *(not yet emitted in the current prototype)* and JWS-accepted at account creation, binding rightful domain control and mandatory `0-Gas` compromise revocation;
   - **Relying Party Agreement**: Defines signature-chain, expiry, and CRL/MTC verification duties alongside `INSURANCE_POOL`-capped mis-issuance recourse;
   - **L2 HSM Custody & Signer SLA**: Pairs on-chain 28-day slashable bonds with off-chain FIPS 140-3 Level 3 physical dual-control and audit obligations.

---

## 10. Threat Analysis & Prototype Honesty Boundaries

Threshold delivery is established by a finalized receipt. Issuers provide pre-signature bundles and order evidence. The extraction committee replenishes single-use material jointly. MTC clients may [export verification evidence](merkle-tree-certificates.md) for a certificate. Offline verification still requires fresh revocation status.

Public trust infrastructure cannot afford vague claims. Below we separate architectural protocol defenses from the explicit engineering boundaries of the current development prototype.

### 10.1 Core Threat Mitigation Matrix

| Threat Vector | QTN Architectural Defense |
| :--- | :--- |
| **Fault-Tolerant Quantum Adversary (Shor / Grover)** | FIPS 204 `ML-DSA-65` certificates, consensus votes & transactions (RFC 9881 / RFC 9964), 58-query Proven Johnson-Bound `KoalaBear` STARK landmarks & dispute proofs, high-dimension MLWE/MSIS Module-MP12 `PQ-vetKD` (`~130–165b` internal quantum Core-SVP estimates), and 256-bit `SHA-256` / `SHA3-256` Merkle trees |
| **Classical Passkey Downgrade Attack** | Irreversible account-level `pq_lock` ratchet + `LOCKOUT_GUARD` invariants permanently barring `COSE -7` (`ES256`) across chain kernel and ACME gateway |
| **Crash / Rollback Threshold Nonce Reuse** | Hedged nonces + mandatory pre-share `fsync` monotonic WAL tombstones (`128 B` `fixed::Journal` frames in `qtn-signer`, `wal/replica-*.wal` in simulator) + immediate `zeroize` on rejected slots |
| **Mempool Front-Running & Encoding Malleability** | Strict `{A, Q, g, w}` 22nd Base64URL char, canonical `33 B` compressed SEC1 keys, transfers restricted to registered IDs, and mandatory `COSE_Sign1` registration PoP |
| **Wash-Burn Farming & Silent `Gas` Hoarding** | `75%` permanent net burn guarantees at least a `75%` net loss on wash burns; `24×` stock-pressure term + overhang brake defeat low-rate silent hoarding |

### 10.2 Three-Tier Maturity & Remaining Mainnet Gates (Do Not Use Unaudited Builds in Production)

The current codebase distinguishes **three deployment & trust tiers**: *(i)* the single-host ACME simulator (`qtn-core --serve --dev-single-host-direct-sign --dev`, failing closed unless `--dev` is explicitly passed) where all devnet keys derive deterministically from `genesis_seed` across isolated per-replica vaults (`vaults/{root,ica,mirrors}/`) and external HTTP `MtcMirrorCosignerDaemon` services; *(ii)* the multi-process BFT and threshold daemon stack (`qtn-validator`, RFC 9106 `Argon2id` `qtn-signer --passphrase-file`, `qtn-gateway` over Commonware `simplex` + `X25519 + ML-KEM-768 + ML-DSA-65` PQ-hybrid transport, L1 Merkle Tree Blocks `MTB`, four-pillar `QtnStorageEngine`, unified active-secure $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ bit-sliced MPC + 58-query Proven Johnson-Bound `SignDisputeAir` / `ReshareDealAir` / `ReshareAccAir` / `FinalityAggregateAir`, Module-MP12 true offline FO-IBE + optimistic `PQ-vetKD`, and dual-track height-8 tiled IETF PLANTS MTC logs — note that internal wire/schema/vault version headers will reset cleanly to `1` upon public testnet launch); and *(iii)* four mandatory mainnet certification gates:

1. **External Third-Party Cryptographic Audit**: Obtaining formal independent third-party audit sign-off across the unified $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ active-MPC engine (`bitsliced_mpc` / `qtn-mpc`), distributed `SampleG` `pq_vetkd`, and `KoalaBear` Plonky3 AIR constraints.
2. **Operator-Authorized `SystemOp`s → Fully Signed Consensus Transactions**: In the single-host ACME simulator, gateway `SystemOp`s are operator-authorized (devnet faucet and welcome grants are disabled by default unless `--dev`); mainnet requires user/validator-signed transactions across all entrypoints plus multi-operator archive mirrors.
3. **Single-Resolver Checks → Multi-ASN MPIC Corroboration**: `HTTP-01`, `DNS-01`, and `CAA` currently query from one network vantage point; mainnet requires multi-ASN Multi-Perspective Issuance Corroboration (MPIC) by L1 validators and `TLS-ALPN-01`.
4. **Certified HSMs, Browser Interop & WebTrust / ETSI Audits**: Track A runs in software (`fips_140_3_l3_hsm_attested = false`); public root inclusion requires certified **FIPS 140-3 Level 3 HSM** ceremonies, external browser MTC interoperability testing, WebTrust / ETSI / CCADB audits, native browser WebAuthn assertion verification, and time-locked guardian recovery transactions.

---

## 11. Four-Phase Gate-Driven Mainnet Roadmap

QTN advances strictly by **publicly verifiable security and compliance exit gates** rather than arbitrary marketing dates:

| Phase | Engineering Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Full-Stack Prototype, L1 Merkle Tree Blocks (`MTB`) & Multi-Node BFT Foundation**<br>*(Implemented in Repository)* | Open-source `qtn-zk` (`KoalaBear` quintic-extension + 58-query Proven Johnson-Bound STARKs), `qtn-core`, `qtn-mpc`, `qtn-node` (Commonware `simplex` BFT, L1 `MTB` witness separation & `1,024` txs/block compact proposals, height-8 RFC 9162 `L1HeaderTiledLog`, `< 1 KB` 0-signature landmark proofs, bounded monotonic wall clock + `RANDAO`, PQ-hybrid P2P, four-pillar `QtnStorageEngine`) & zero-dep `qtn-cli`; unified 16 B `AccountId`; Module-MP12 offline FO-IBE `PQ-vetKD`, zero-bias `StrongBeacon`, public UTC timelocks & PQ TSA; dual-track IETF PLANTS height-8 tiled MTCs; dynamic ARI, dual CRLs & pure-integer E-RoT economics | Reproducible lattice/STARK parameter audit, lightweight threshold acceptance, external OpenSSL 4.1+ X.509v3/CRL verifier, 16-stage live ACME E2E, and Byzantine + `storage::faulty` chaos suites passing |
| **Phase 1: Cryptographic Hardening, Verifiable App State & Public Multi-Host Testnet**<br>*(Version Reset to `1` at Testnet Genesis)* | Unified honest-majority malicious-secure bit-sliced MPC engine consolidation, verifiable app state & declarative policy primitives (native WebAuthn assertions & time-locked recovery), multi-ASN MPIC domain corroboration across distributed L1 validators, and independent third-party cryptographic audit | Sustained WAN fault-injected operation across independent validators and cross-jurisdictional signers with all critical/high audit findings resolved |
| **Phase 2: Track B Sovereign Mainnet Launch**<br>*(Sovereign Mainnet)* | QTN Mainnet Genesis (`100M QTN` + `5M INSURANCE_POOL` seed); Track B production launch for `PQ-ICCSA` AI agents, encrypted workspaces (`dMsg`), offline `PQ-vetKD`, and zero-trust `mTLS`; multi-language light-client SDKs | Publicly verifiable dealerless genesis ceremony transcript published; live dual-layer rate controller, on-chain L2 signer onboarding, and five-pool accounting verified |
| **Phase 3: Track A HSM Ceremony & Public Root Store Inclusion**<br>*(Public WebPKI & `CQRP` Inclusion)* | `QuantumTrust Authority` executes witnessed cross-jurisdictional FIPS 140-3 Level 3 HSM ceremonies, completes browser MTC interoperability & WebTrust / ETSI audits, and submits to Chrome `CQRP`, Mozilla, and Apple root programs | Unqualified WebTrust / ETSI audit reports issued and root inclusion accepted into public MTC-capable browser trust stores |

---

## 12. Conclusion & Normative References

As quantum computing erodes classical public-key assumptions and autonomous AI agents scale machine-to-machine authentication by orders of magnitude, the internet needs both the wire-level efficiency of IETF PLANTS sub-kilobyte Merkle proofs and a root-custody model that eliminates single-operator HSM vaults.

**QuantumTrust Network** delivers a cohesive, open-source synthesis: **lattice threshold quorums** replace single-point key vaults; **`< 1 KB` dual-track IETF PLANTS Merkle Tree Certificates and L1 Merkle Tree Blocks (`MTB`)** pair post-quantum security with microsecond offline verification; **optimistic zero-knowledge-accountable offline `PQ-vetKD`** brings escrow-free confidential key derivation to every account and cross-network agent; and a **zero-float, `0-Gas`-revocation, Pure-BME E-RoT economic engine** sustains global public trust infrastructure without inflationary decay or single-vendor capture.

**Trust a quorum, not a key vault.**

### Normative Standards & Academic References

1. **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*, National Institute of Standards and Technology, August 2024.
2. **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*, National Institute of Standards and Technology, August 2024.
3. **NIST FIPS 202** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, August 2015.
4. **IETF PLANTS / Chrome Root Program (`CRP` & `CQRP`)** — *Merkle Tree Certificates (MTC) for TLS* (`draft-ietf-plants-merkle-tree-certs`), [Chrome Quantum-resistant Root Program Policy](https://googlechrome.github.io/chromerootprogram/cqrp/policy/), and [Chrome Root Program Policy](https://googlechrome.github.io/chromerootprogram/crp/policy/) (`2027-03-15` automation & dedicated `serverAuth` milestones).
5. **CA/Browser Forum** — *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates* (`100-day` / `47-day` validity schedule, §3.2.2.8 8h `CAA`, & Multi-Perspective Issuance Corroboration).
6. **RFC 9881** — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (`ML-DSA`)*.
7. **RFC 9964** — *`ML-DSA` for JOSE and COSE (`COSE -49`, `kty: AKP`)*.
8. **RFC 8555 & RFC 9773** — *Automatic Certificate Management Environment (ACME)* & *ACME Renewal Information (ARI) Extension*.
9. **RFC 8659** — *DNS Certification Authority Authorization (CAA) Resource Record*.
10. **RFC 8949 & RFC 9052 / 9053** — *Concise Binary Object Representation (CBOR)* & *CBOR Object Signing and Encryption (COSE)*.
11. **RFC 3647** — *Internet X.509 Public Key Infrastructure Certificate Policy and Certification Practices Framework*.
12. **Micciancio, D., & Peikert, C. (MP12) / Amber (`BCHK+`)** — *Trapdoors for Lattices: Simpler, Tighter, Faster, Smaller* (EUROCRYPT 2012) & Lattice Threshold Identity-Based Key Derivation (`IACR ePrint 2026/021`).
