# QuantumTrust Network (QTN) Whitepaper

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

**A Sovereign Post-Quantum Threshold PKI & Confidential Key-Derivation Public Blockchain**
*Trust a quorum, not a key vault.*

- **Architecture Scope**: Sovereign PoS-BFT Consensus, Multi-Node Threshold Architecture ([RFC-001](multi-node-architecture-rfc.md)) & Four-Pillar Verifiable Storage ([RFC-002](storage-architecture-rfc.md))
- **Open-Source License**: Apache-2.0 (`github.com/quantumtrust-network/qtn`)
- **Canonical Domain & DNS `CAA` Identity**: `quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Authority Distinguished Names**: `O=QuantumTrust Authority` (`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`)

---

## Abstract

Digital trust across the modern internet rests on two fragile foundations. First, classical public-key cryptography built on elliptic-curve discrete logarithms (ECDSA `P-256`) and integer factorization (RSA) admits polynomial-time attacks on fault-tolerant quantum computers, while "Harvest Now, Decrypt Later" (HNDL) interception already threatens long-lived confidential data today. Second, incumbent Certificate Authorities (CAs) and cloud Key Management Services (KMS) concentrate root signing authority and master decryption secrets inside single-operator Hardware Security Module (HSM) key vaults—an architecture repeatedly compromised by single-point breaches and mis-issuance—while naively replacing classical X.509 certificate chains with post-quantum signatures bloats every TLS handshake to `15–25 KB`.

**QuantumTrust Network (QTN)** is a self-sustaining, open-source (Apache-2.0) sovereign blockchain purpose-built for Post-Quantum Threshold Public Key Infrastructure (PKI) and decentralized confidential key derivation. QTN eliminates single-vault private-key custody by distributing root authority across independent lattice threshold committees: **`11-of-16` and `9-of-13` threshold `ML-DSA-65` (FIPS 204)** sign standard post-quantum X.509 certificates, CRLs, and rolling tree heads; a **`43-of-64` post-quantum BFT finality plane (`2.0 s` wall-clock slots)** anchors **dual-track height-8 tiled IETF PLANTS Merkle Tree Certificates (`ct_mmb_root`)** whose 0-signature Landmark-Relative inclusion proofs remain **strictly under `1 KB` (`~300–812 B`, verified in `< 2 µs`)**; and a zero-knowledge-bound **Module-MP12 true offline `PQ-vetKD`** committee (`~30 µs` 0-STARK sender encryption, 1-round `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` blinded key extraction, `~34 µs` infinite offline decryption) delivers reusable post-quantum identity keys to on-chain applications, cross-network AI agents, and end-to-end encrypted workspaces.

Strategically, QTN introduces a **Dual-Root Parallel Architecture**: **Track B (Sovereign Native Trust Root)** launches first to secure cross-network AI agent credentials (`PQ-ICCSA`), zero-trust service meshes (SPIFFE / `mTLS`), encrypted workspaces (`dMsg`), IoT fleets, and offline light clients; **Track A (Public WebPKI Compliance Root)** enforces CA/Browser Forum Baseline Requirements and Chrome Quantum-resistant Root Program (`CQRP`) invariants directly inside consensus from Block Zero, creating a clean, auditable path to public browser trust stores under the non-profit **`QuantumTrust Authority`**. Economically, QTN operates an **Equilibrium Root-of-Trust (E-RoT) Service-Staked PoS-BFT Pure Burn-and-Mint Equilibrium (Pure-BME)** model: `QTN` provides slashable Sybil resistance and reserve-floor governance, while network operations settle strictly in one-hop transferable, non-redeemable capacity credits (**`Gas`**). Emergency certificate and identity revocations are prepaid at issuance (**`0 Gas` and rate-limit exempt**), `75%` of burned `QTN` is permanently removed from supply, and `25%` recycles smoothly via a 30-day integer exponential moving average (EMA) across five Proof-of-Service pools—mathematically ruling out wash-burn arbitrage while aligning token value directly with real cryptographic service demand.

---

## Table of Contents

1. [The Twin Crises of Digital Trust](#1-the-twin-crises-of-digital-trust)
2. [Design Philosophy & Five First Principles](#2-design-philosophy--five-first-principles)
3. [Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root](#3-dual-root-parallel-architecture-track-b-sovereign-root--track-a-webpki-root)
4. [Full-Stack Post-Quantum Lattice Cryptography](#4-full-stack-post-quantum-lattice-cryptography)
5. [Merkle Tree Certificates (MTC) & the Replayable State Machine](#5-merkle-tree-certificates-mtc--the-replayable-state-machine)
6. [Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet](#6-unified-16-byte-accountid--the-irreversible-pq_lock-ratchet)
7. [Decentralized Domain Validation (dACME / MPIC) & Sovereign Identity (`PQ-ICCSA`)](#7-decentralized-domain-validation-dacme--mpic--sovereign-identity-pq-iccsa)
8. [E-RoT PoS-BFT Pure-BME Tokenomics](#8-e-rot-pos-bft-pure-bme-tokenomics)
9. [Multi-Party Governance Matrix & Off-Chain Legal Bridge](#9-multi-party-governance-matrix--off-chain-legal-bridge)
10. [Threat Analysis & Prototype Honesty Boundaries](#10-threat-analysis--prototype-honesty-boundaries)
11. [Four-Phase Gate-Driven Mainnet Roadmap](#11-four-phase-gate-driven-mainnet-roadmap)
12. [Conclusion & Normative References](#12-conclusion--normative-references)

---

## 1. The Twin Crises of Digital Trust

### 1.1 The Post-Quantum Cutoff & WebPKI Handshake Bloat

Public-key infrastructure faces the sharpest cryptographic transition in internet history:

1. **Classical Asymmetry Obsolescence & HNDL**: Shor's algorithm breaks ECDSA and RSA in polynomial time on a fault-tolerant quantum computer. For confidential communications, private workspaces, and sovereign identity assertions, adversaries are already executing Harvest Now, Decrypt Later (HNDL) collection against classical ciphertexts.
2. **Hard Browser Root Program Deadlines**: Chrome finalized the **MTC-only Chrome Quantum-resistant Root Program (`CQRP`)**—confirming it will not add traditional post-quantum X.509 roots to the Chrome Root Store—while the Chrome Root Program mandates full automation support and `id-kp-serverAuth`-only subscriber certificates effective **`2027-03-15`**. Concurrently, the CA/Browser Forum mandated a stepped compression of maximum TLS subscriber certificate lifetimes: **`200 days → 100 days (March 2027) → 47 days (March 2029)`**. Frictionless automated renewal and compact post-quantum proofs are mandatory operational prerequisites.
3. **The `15–25 KB` Post-Quantum X.509 Wall**: Standardized lattice signatures (NIST FIPS 204 `ML-DSA-65`, with `1,952 B` public keys and `3,309 B` signatures) are over 50× larger than `64 B` `P-256` signatures. Carrying a full post-quantum leaf certificate, intermediate CA certificate, cross-sign, and Certificate Transparency Signed Certificate Timestamps (SCTs) inflates a single TLS handshake payload to **`15–25 KB`**, overflowing TCP's initial congestion window (IW10) and degrading connection setup across mobile, lossy intercontinental, and embedded IoT links.

### 1.2 Structural Fragility of Single-Vault Custody

Even if an incumbent CA swaps RSA/ECDSA for `ML-DSA`, its underlying trust topology remains a **single-vault custodian**:

- **Single-Point Compromise Equals Global Forgery**: Whether stored in an offline root vault or an online Issuing CA HSM key vault, a monolithic private key—or a single corporate control plane authorized to invoke it—creates a catastrophic single point of failure. Insider coercion, supply-chain compromise, or validation logic bypasses allow arbitrary domain impersonation.
- **Detection After the Fact, Not Prevention Before Issuance**: Certificate Transparency (CT) logs record mis-issued certificates *after* the CA's private key has already signed them; CT cannot cryptographically block an unauthorized signature prior to issuance.
- **The Centralized KMS Paradox**: Autonomous AI agents, zero-trust workloads, and end-to-end encrypted platforms require dynamic, identity-scoped secret derivation. Cloud KMS offerings force developers to trust a single cloud provider not to inspect, subpoena-expose, or unilaterally freeze tenant secrets, whereas purely local device keys fail across multi-device recovery and programmable delegation.

QTN resolves both crises simultaneously by replacing opaque key vaults with **verifiable lattice quorums and a deterministic state machine**: **no single machine, operator, or jurisdiction holds complete root signing authority or master key-derivation secrets, and every issuance, revocation, and key derivation executes as a bit-exact replayable consensus transition.**

---

## 2. Design Philosophy & Five First Principles

Every subsystem in `QTN` is governed by five non-negotiable engineering principles:

1. **Quorum Over Key Vault**: Across the `11-of-16` Root CA, `9-of-13` Issuing CA, `43-of-64` fast-finality BFT validator set, and `9-of-13` `PQ-vetKD` committee, the target mainnet architecture ensures full private keys never assemble inside any single-point key vault.
2. **Zero-Float Bit-Exact Determinism**: From polynomial Number Theoretic Transforms (NTT) and tiled Merkle Tree Certificate proof verification to token emission decay, 30-day EMA burn recycling, and dual-layer fee-rate control, the consensus kernel executes **zero floating-point operations**, relying exclusively on checked integer arithmetic and RFC 8949 canonical integer-keyed CBOR serialization.
3. **Revocation Never Blocks on Balance**: Security infrastructure must never demand that a compromised victim acquire tokens before revoking a leaked certificate. QTN pre-funds lifecycle revocation costs at issuance, granting `RevokeCert`, `/acme/revoke-cert`, and `/pki/iccsa/revoke` **`0 Gas` cost**; gateway revocations (`/acme/revoke-cert` and `/pki/iccsa/revoke`) additionally journal `SystemOp::RevokeCertRecord` immediately, **exempt from block rate limits and `MAX_PENDING_SYSTEM_OPS` backlog caps** (direct on-chain `POST /chain/tx` `RevokeCert` shares the single-host block rate limiter).
4. **One-Way Post-Quantum Security Ratchet**: QTN supports classical `ES256` (NIST P-256) keys and unmodified ACME clients for smooth onboarding, paired with an account-level irreversible boolean `pq_lock` that permanently disables classical elliptic-curve authentication across both the chain kernel and the ACME gateway once sealed in a block.
5. **Capacity-Anchored Proof-of-Service**: Protocol fuel (`Gas`) reflects real physical state, bandwidth, and threshold-round consumption. Staking `QTN` secures consensus and qualifies operators for work-based rewards—it never mints free `Gas` quotas, never relies on external fiat price oracles, and never exposes reward weights to `veToken` vote-escrow bribing.

---

## 3. Dual-Root Parallel Architecture: Track B Sovereign Root & Track A WebPKI Root

Public browser root store inclusion (Chrome, Apple, Mozilla, Microsoft) typically requires 2–5 years of operational history, strict legal entity accountability, and recurring WebTrust / ETSI audits—yet AI agent networks, zero-trust service meshes, and encrypted communication suites need post-quantum, vault-free trust immediately. To break the cold-start deadlock, QTN runs **two strictly isolated parallel trust tracks over a single replayable PoS-BFT ledger**.

```mermaid
flowchart TB
    subgraph Kernel["QTN Deterministic Consensus & Threshold Crypto Kernel"]
        BFT["43-of-64 Fast Lattice BFT Finality Plane (2.0s Wall-Clock Slots)"]
        SMT["Dual-Track IETF PLANTS Height-8 Tiled Log (ct_mmb_root)"]
        TDSA["Threshold ML-DSA-65 Committees (Root 11-of-16 / ICA 9-of-13)"]
        VETKD["ZK-Bound 9-of-13 PQ-vetKD Key-Derivation Committee"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> VETKD
    end

    subgraph TrackB["Track B: Sovereign Native Trust Root (Day-1 Production)"]
        ICCSA["PQ-ICCSA Cross-Network AI Agent Credentials"]
        DMSG["Encrypted Workspaces (dMsg) & Zero-Trust mTLS Meshes"]
        IOT["IoT Device Fleets & Offline Web3 Light Clients"]
    end

    subgraph TrackA["Track A: Public WebPKI Compliance Root (QuantumTrust Authority)"]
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

Track B anchors trust directly in QTN's pinned consensus public-key digest (`--consensus-pk-digest`) and `43-of-64` lattice BFT finality without waiting on third-party browser gatekeepers:

- **Offline Sub-Kilobyte Verification**: Relying parties pin the consensus key digest or rolling MTC trust anchor and verify `< 1 KB` IETF PLANTS Merkle Tree Certificate proofs and authenticated light-client state proofs completely offline—with zero OCSP phone-home latency or browsing-history leakage.
- **Flagship Workloads**:
  - **Cross-Network AI Agent Credentials (`PQ-ICCSA`)**: Cryptographically binds autonomous agents to a unified `AccountId`, corroborated DNS domain ownership, and scoped identity URIs.
  - **Encrypted Workspaces (`dMsg`) & Confidential Collaboration**: Combines MTC identity proofs with `PQ-vetKD` identity-scoped key derivation for seedless encrypted vault recovery and end-to-end messaging without centralized key-escrow servers.
  - **Zero-Trust Microservices (SPIFFE / `mTLS`) & Edge Fleets**: Replaces single-instance internal key vaults with a Byzantine-fault-tolerant threshold authority.

### 3.2 Track A: Public WebPKI Compliance Root

Track A is legally stewarded by the non-profit **`QuantumTrust Authority`** (`O=QuantumTrust Authority`) and **hard-codes WebPKI Baseline Requirements and Chrome `CQRP` invariants directly into consensus state transitions from Block Zero**:

| Compliance Dimension | WebPKI / CQRP Mandate | QTN Consensus Enforcement |
| :--- | :--- | :--- |
| **Strict EKU Isolation** | Server TLS authentication and S/MIME email protection must never co-exist in one leaf cert | `EndEntityTlsServer` encodes pure `id-kp-serverAuth`; `EndEntitySmime` encodes pure `id-kp-emailProtection`; mixed EKUs are deterministically rejected |
| **Inclusive Validity Cap** | `<= 100 days` inclusive by March 2027 (`<= 47 days` by March 2029) | Inclusive bound `notAfter = notBefore + days * 86,400 - 1` capped strictly at `<= 100 days` (default `90 days = 3,888,000` 2s blocks; `shortlived` profile exact `7 days = 604,800 s`) |
| **Serial Number Entropy** | CA/B Forum BR §7.1 requires $\ge 64$ bits of CSPRNG positive serial entropy | 16-byte positive **126-bit** CSPRNG serials for X.509 (ACME gateway draws from OS CSPRNG; on-chain tx requests derive deterministically from `block_entropy` and `tx_index`), or `(log_number << 48) \| index` for PLANTS MTC |
| **8-Hour Fresh DNS CAA** | BR §3.2.2.8 requires CAA verification within 8 hours prior to issuance | Checked before challenge validation and enforced within `CAA_MAX_AGE_SECS = 8 h` at ACME `finalize` (`0 issue "quantumtrust.network"`) |
| **Dual-Tier CRLs & Monotonic `cRLNumber`** | Both leaf CRL and Root-signed ICA CRL required with strictly monotonic numbering | Publishes `/pki/crl.pem` (leaf) and `/pki/root-crl.pem` (Root-signed ICA) with 7-day `nextUpdate`, auto-resigning immediately on revocation or at 3.5 days; subscriber reason codes restricted to `{0, 1, 3, 4, 5, 9}` |
| **Dynamic RFC 9773 ARI** | Automated short-notice renewal orchestration | `/acme/renewal-info/{certID}` serves a window at `2/3` lifetime (`Retry-After: 21600`) and shifts immediately to `[now, now + 1h]` upon revocation |
| **Witness Cosigning & Certified HSM Path** | Split-view protection via external witnesses & FIPS 140-3 Level 3 custody | Implements IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) RFC 9925 unsigned MTC CA trust anchors (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`), `id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone & 0-signature Landmark-Relative MTCs, `CA + >= 2` independent Mirror Cosigner quorum, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` serving; mainnet targets certified **FIPS 140-3 Level 3 HSM** cosigning & WebTrust/CCADB audits |

---

## 4. Full-Stack Post-Quantum Lattice Cryptography

QTN eliminates every dependency on integer factorization, elliptic curves, or bilinear pairings across its core trust planes, grounding all threshold primitives in **Module Learning With Errors (MLWE)** and **Module Short Integer Solution (MSIS)** lattices.

| Subsystem | Quorum & Ring Parameters | Hardness Assumption & Internal Core-SVP Estimate (Pending External Audit) | Protocol Role |
| :--- | :--- | :--- | :--- |
| **Threshold `ML-DSA-65` Signing** | Root `11-of-16` ($f=5$) / ICA `9-of-13` ($f=4$)<br>$q = 8{,}380{,}417$ (23-bit NTT), $(K,L)=(6,5)$, $N=1{,}280$ | Bit-exact FIPS 204 output (`1,952 B` PK, `3,309 B` sig); key shares carry `~182-bit` classical / `~165-bit` quantum MLWE strength | Signs standard X.509 Root, Issuing CA, compatible leaf certificates, and dual-tier CRLs via hardware-accelerated accountable MPC |
| **2-Round Fast Lattice BFT Plane** | `43-of-64` ($f=21$, $f+1=22$)<br>$Q_C = 2^{52} - 4095$ (52-bit NTT), $(K_C,L_C)=(10,10)$, $N=2{,}560$ | `FLOOD_BOUND = 2^40` noise flooding; `~146.6b` classical / `~133.0b` quantum MLWE; `~144.0b` classical / `~130.6b` quantum MSIS | Certifies `2.0 s` block state-root finality (Purpose 1) and `PQ-ICCSA` consensus assertions (Purpose 2) |
| **Module-MP12 True Offline `PQ-vetKD`** | Dynamic `t-of-n` (`9-of-13` / `11-of-16`)<br>$Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\text{sk} = 42$ | `148.0b` classical / `134.4b` quantum Core-SVP trapdoor & FO-IBE; dense-ternary `188.3b / 170.9b` `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE transport blinding; dispute-only `133.30b` `KoalaBear` `VetKdExtractShareAir` | `ValidatedMpk` `~30 µs` 0-STARK offline sender encryption + optimistic 0-STARK 1-round blinded identity-key extraction (`~34 µs` infinite offline decryption) across `AccountPrivate`, `VerifiedDomain`, and `TimeLock` scopes |
| **Wire Format & Account Auth** | `cbor2` (RFC 8949) + `cose2` (RFC 9052 / 9053 / 9964) | `ML-DSA-65` (`COSE -49`, `kty: AKP`) post-quantum; `ES256` (`COSE -7`, `33 B` compressed SEC1) transitional support | Canonical integer-keyed serialization, account registration PoP, signed Passkey transactions, and P2P RPC authentication |

### 4.1 Threshold `ML-DSA-65` (Zero-Modification FIPS 204 Compatibility)

Operating over the polynomial ring $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ ($q = 8{,}380{,}417$), distributed `ML-DSA-65` must enforce rejection sampling on $z = y + c \cdot s_1$ and low-bit rounding hints without leaking key-share correlations across aborted attempts. QTN hardens its threshold signing pipeline with six defenses:

1. **$f+1$ Uniform Mod-9 Share Summation**: At least $f+1$ contributors (`5` for `9-of-13`, `6` for `11-of-16`) sample uniform $\mathcal{U}[-4, 4]$ polynomials summed modulo 9, matching the exact FIPS 204 secret distribution.
2. **Full-Rank $6 \times 6$ Pedersen Commitment Blinding**: Preprocessing commitments apply full-rank invertible Pedersen blinding ($\ker(B^\top) = \{0\}$), eliminating left-kernel algebraic leakage.
3. **Strict High-Bits Truncation ($w_1 = \mathsf{HighBits}(Ay)$)**: Preprocessing exports only `w_1` and immediately wipes raw `w`, closing low-bit rounding side channels.
4. **Hedged Nonces, Immediate `zeroize` & Single-Slot Audit Openings**: Rejected slots are immediately erased in memory via `zeroize`; if a malformed share triggers dispute resolution, only that single slot's ephemeral mask is opened without exposing long-term PRF seeds.
5. **Per-Replica `fsync` Write-Ahead Tombstones (`wal/replica-*.wal`)**: Every replica persists and `fsync`s a monotonic `bundle_id` tombstone prior to releasing any partial signature share, preventing crash-restart or VM snapshot rollback from inducing catastrophic nonce reuse.
6. **Independent Release Gate & Live Quorum Selection**: Before an aggregated signature leaves the aggregator, an independent FIPS 204 implementation (the `fips204` crate) must accept it under the committee public key, so arithmetic, hint or encoding faults (and fault injection) are withheld instead of published. Signers are drawn from replicas that hold the pre-signature bundle and are currently reachable; a round that hits an unreachable replica is retried with a fresh bundle and a live replacement, never by re-sending a spent bundle to a different signer set.

### 4.2 `43-of-64` Two-Round Fast Lattice BFT Finality Plane

Because tight FIPS 204 rejection bounds would require multiple retry rounds across 64 concurrent consensus validators, QTN's consensus fast plane operates over a 52-bit NTT prime $Q_C = 2^{52} - 4095$ ($(K_C, L_C) = (10, 10)$, $N = 2{,}560$) using **noise flooding (`FLOOD_BOUND = 2^40`)**:

- The sum of at least $f+1 = 22$ honest flooding masks statistically drowns the secret-dependent term $c \cdot s_i$ in a **2-round exchange** without rejection retries, sustaining **`2.0 s` wall-clock block slots (`15,768,000` slots/year)**.
- Pairwise masks and challenges bind the domain-separated 6-tuple `(purpose, height, view_round, signer_set, state_root, round1_commit_digest)`, strictly isolating block finality (Purpose 1) from SMT-root / `PQ-ICCSA` certification (Purpose 2).

### 4.3 Module-MP12 True Offline `PQ-vetKD` (FO IND-CCA2)

QTN re-architects verifiable encrypted threshold key derivation on **Module-MP12 lattice trapdoors** (`k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42` over $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$, $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$, `148.0-bit` classical / `134.4-bit` quantum Core-SVP):

1. **Pure Offline Sender Encryption (`~30 µs`, `0` STARK, `0` Gas, `0` RPC)**: Senders encrypt directly against the static master public key $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ and target scope (`AccountPrivate`, `VerifiedDomain`, or `TimeLock`) using Fujisaki-Okamoto IND-CCA2 deterministic re-encryption, with zero per-ciphertext zero-knowledge proofs or blockchain calls.
2. **Optimistic 1-Round Blinded Reusable Key Extraction (Dispute-Only 58-Query Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir`)**: Authorized receivers extract their reusable identity secret key $\mathbf{sk}_{\mathsf{id}}$ once. Using active-secure oblivious `SampleG` (`mp12_mpc.rs`, `sample_g_draws = 1`, $\sigma_G = 150, \sigma_{\text{pre}} = 150{,}000, \beta_{\text{sk}} = 1{,}125{,}000$, zero public `SampleG` seed) and dense-ternary `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE transport blinding, replicas release blinded shares after `fsync`ing a monotonic `128 B` WAL tombstone (`0` STARKs on the happy path; `58`-query `131.70-bit` Proven Johnson-Bound / `134.12-bit` conjectured `VetKdExtractShareAir` invoked strictly on dispute).
3. **Algebraic Self-Verification, Infinite Offline Decryption (`~34 µs`) & MPK-Invariant Reshare**: Receivers unblind, verify $[A_0 \mid B]\,\mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$ and $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}}$ locally, and decrypt unlimited past and future ciphertexts completely offline—while $\mathsf{MPK} = (\rho_A, B)$ remains bit-identical across dynamic `t-of-n -> t'-of-n'` committee reshares.

---

## 5. Merkle Tree Certificates (MTC) & the Replayable State Machine

### 5.1 Sub-Kilobyte Dense IETF PLANTS Scaling

Under QTN's IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) Merkle Tree Certificate architecture, TLS handshakes omit multi-kilobyte `ML-DSA-65` CA signature chains. Instead, issuance log entries (`MTCLogEntry`) append into physically partitioned dual-track height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` trees (`Track A 56555.1` `log_number 1..=32768`, `Track B 56555.2` `log_number 32769..=65535`) committed into every finalized block's `ct_mmb_root`, serving both Standalone MTCs (`0x06` `ML-DSA-44` `CA + >= 2` independent external Mirror Cosigners with C2SP PK-bound `key_id` and per-mirror witness timestamps) and `< 1 KB` 0-signature Landmark-Relative MTCs verified in `< 2 µs` under QTN PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`) `c2sp.org/signed-note` profile:

| Entries in Landmark Window ($W$) | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` | Traditional PQC X.509 Chain | Handshake Proof Reduction |
| :--- | :---: | :---: | :--- | :--- |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` sigs) | `~15,000 – 25,000 B` | **~98% smaller** |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` sigs) | `~15,000 – 25,000 B` | **~96% smaller** |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` sigs) | `~15,000 – 25,000 B` | **~95% smaller** |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~15,000 – 25,000 B` | **>94% smaller** |

Even across multi-million-certificate landmark windows, a 0-signature Landmark-Relative `id-alg-mtcProof` (`1.3.6.1.5.5.7.6.67`) fits strictly under `1 KB`—within a single Ethernet MTU and TCP initial congestion window—while the mandatory clock-anchored 12-step verifier (`verify_mtc_certificate`) enforces trust-anchor binding, serial-range isolation, landmark validity, and CA-signed `RevokedSerialRange` exclusion completely offline.

### 5.2 Three-Root Block State Commitment, `SystemOp` Journal & Replay

QTN enforces a strict **zero off-block state mutation** rule. Every finalized block ([RFC-002](storage-architecture-rfc.md)) commits a unified state root covering:

- **`state_root`**: Unified 17-namespace active state root (`QtnStateDb::root()` supporting both `KeyValueProof` and `ExclusionProof` across `GLOBAL`, `ACCT`, `DELEG`, `RVOTE`, `CERT`, `IDENT`, `DACME`, `SIGNER`, `COMM`, `SLASH`, `REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`, `THIST`, `BBUF`, and `BEACON`);
- **`block_mmb_root` & `ct_mmb_root`**: Right-deep `BackwardFold` historical block-header MMB root and dual-track IETF PLANTS height-8 tiled transparency log commitment (`MtcDualTrackTiledStore` / `MtcDualTrackFrontier`);
- [Simplex Threshold Protocol](threshold-protocol-21.md) commits the payer, expiry, execution lock, master usage and historical evidence. Each finalized vetKD attempt consumes 10 of the 50 prepaid Gas. A failed or expired order returns the remainder to the payer. In a signed genesis network, each key slot starts inactive and activates only after a verified committee self-test.
- **`tx_merkle_root`, `pending_syscalls_root` & `receipts_root`**: User-signed `COSE_Sign1` transactions (or gateway fee records), queued post-finality threshold calls, and delivered/refunded syscall receipts;
- **`system_ops_root`**: Exact ordered digest of all **17 typed `SystemOp` variants** (`FaucetCredit`, `RegisterAccount`, `SeedSponsorAccount`, `MintGasByBurn`, `UpsertCertRecord`, `AppendMtcLogEntry`, `RevokeCertRecord`, `SetCertOwner`, `BindIdentity`, `SupersedeIdentity`, `RotateCredential`, `SlashValidator`, `SubmitBeaconSeed`, `AnchorTimestampDigest`, `ArchivePublicTimelockKey`, `Threshold`, and `EnqueueGatewayOrder`);
- **Per-Block Accounting, BFT Wall-Clock & Two-Layer PQ Randomness Fields**: Per-wall-slot base emission (`0` on same-slot burst blocks), 30-day EMA recycled burn, five-pool reward split, `insurance_overflow_burned_uqtn`, total circulating supply, cumulative permanent burns, unspent `Gas` supply, active mint and reserve rates, and `block_entropy` (`FastBeacon` mixing proposer stateless-seed `RANDAO` reveal with the zero-bias `PQ-vetKD` `StrongBeacon`).

`QuantumTrustChain::replay_block` re-executes every recorded block from its parent state and requires bit-identical state roots, while light clients verify individual account states offline via `GET /chain/account/{id}/proof` and `qtn-cli verify account-proof`.

---

## 6. Unified 16-Byte `AccountId` & the Irreversible `pq_lock` Ratchet

### 6.1 Three-Way Bijection & System-Reserved Namespace (`0 ..= u32::MAX`)

QTN unifies L1 PoS-BFT accounts, Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, and `PQ-vetKD` under a **single 16-byte (`128-bit`) big-endian `AccountId` (`u128`)**:

- **Strict 22-Character Base64URL Bijection**: Raw `[u8; 16]` bytes (encoded as `17 B` `bstr(16)` in CBOR), `u128`, and 22-character unpadded Base64URL strings form an exact 1-to-1 bijection. Because 22 Base64URL characters carry 132 bits, the 4 trailing padding bits MUST be zero—restricting the 22nd character to `{A, Q, g, w}` (`^[A-Za-z0-9_-]{21}[AQgw]$`) and eliminating string malleability.
- **System-Reserved Low 32-Bit Range (`0 ..= u32::MAX`)**: Every ID with zeroed high 96 bits starts with `AAAAAAAAAAAAAAAA` (16 `'A'`s) in Base64URL and is permanently reserved for keyless protocol accounts: `ZERO = 0`, `SIGNER_POOL = 1` (`40%`), `ARCHIVE_POOL = 2` (`15%`), `INSURANCE_POOL = 3` (`3%`), `TREASURY_POOL = 4` (`7%`), `GATEWAY_PROPOSER = 5`, `VALIDATOR_POOL = 6` (`35%`), built-in module IDs `SYS_QTN = 0x0100`..`SYS_GOVERNANCE = 0x0105`, and `TESTNET_RESERVED_START = 0x8000_0000` (prohibited on mainnet).

### 6.2 Tail-Nonce 15× Single-Permutation Vanity Speedup & Zero-Key Outsourcing

Registrable user accounts (`> u32::MAX`) derive deterministically from the canonical initial public key and a 128-bit `nonce`:

$$\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"QTN-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]$$

Placing `nonce` at the **tail** eliminates the post-quantum hashing penalty:

- An `ML-DSA-65` public key is `1,952 B` (`1,975 B` with header). SHA3-256 absorbs input in `136 B` sponge blocks.
- The first `14` full blocks (`1,904 B`) depend *only* on the static public key; the `71 B` remainder plus the `16 B` `nonce` totals **`87 B < 136 B`** (similarly `72 B` for `ES256`, `127 B` for `ML-DSA-44`, and `47 B` for `ML-DSA-87`).
- Miners pre-absorb the static public key once, clone the `~224 B` sponge state, and execute **exactly 1 `Keccak-f[1600]` permutation per candidate `nonce` instead of 15 (`15×` speedup)**—and because derivation requires only the public key, vanity searches can be outsourced to untrusted GPU clusters with **zero private-key exposure**.
- On-chain `RegisterAccount` enforces a mandatory `COSE_Sign1` Proof-of-Possession (PoP) over `(AccountId, derivation_nonce, cred_id, pq_lock)` under domain tag `QTN-ACCOUNT-POP-V5|`.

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
- **Quorum Challenge Validation & MPIC Path**: After CNAME-aware RFC 8659 `CAA` verification and private-IP SSRF blocking, dACME attestors validate `HTTP-01` or pure-Rust RFC 1035 `DNS-01` (`*.example.com` wildcards supported) in parallel. Every requested DNS SAN needs its own BFT quorum of distinct attestors (`dacme_quorum()` = `n − ⌊(n − 1)/3⌋`, `9` of the `13` devnet attestors; otherwise `DACME_QUORUM_REQUIRED`), independent of the `9-of-13` ICA signing committee, whose signing quorum is never drawn from the attestors. On the local devnet the replica daemons double as attestors from one host behind one resolver; mainnet moves attestation to geographically distributed L1 validators performing multi-ASN Multi-Perspective Issuance Corroboration (MPIC).

### 7.2 On-Chain Identity Registry & `PQ-ICCSA` Agent Credentials

For cross-organization AI agents and zero-trust workloads, QTN maintains an on-chain **`IdentityRegistry`** enforcing four deterministic namespace rules—with re-binding atomically superseding (`reason = 4`) prior active records in the same block:

| Identity URI Form | Consensus Authorization & Ownership Rule |
| :--- | :--- |
| **`scheme://<dns-name>/...` & `did:web:<dns-name>`** | Caller account must hold a fresh corroborated dACME authorization for `<dns-name>` (a fresh DNS proof also transfers ownership cleanly upon domain sale) |
| **`qtn://<AccountId>/...`** | Account-scoped namespace; exclusively registrable, rotatable, and revocable by `<AccountId>` |
| **`urn:<nid>:<nss>` & non-web `did:<method>:<id>`** | First-come, owner-only thereafter; ownership persists across revocations to prevent name squatting |
| **`dns:...`** | Reserved exclusively for internal ACME domain-validation bindings |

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

Replacing disruptive cliff halvings, base slot emission follows a **pure-integer 30-day stepped exponential decay** (`2 s` wall-clock slots, `15,768,000` slots/year, `EMISSION_DECAY_STEP_BLOCKS = 1,296,000` slots, multiplier `977,469,294 / 10^9`, half-life $T_{1/2} \approx 2.5\text{ years}$):

$$R_{\text{base}}(h) = R_{\text{tail}} + \left\lfloor (R_{\text{init}} - R_{\text{tail}}) \cdot \left(\frac{977{,}469{,}294}{10^9}\right)^{\lfloor h / 1{,}296{,}000 \rfloor} \right\rfloor$$

decaying smoothly from $R_{\text{init}} = 1.50\text{ QTN/slot}$ to a perpetual security floor $R_{\text{tail}} = 0.25\text{ QTN/slot}$ (**`3,942,000 QTN/year`**), paid per elapsed wall-clock slot (capped at `1,800` catch-up slots = 1 hour per block).

- **Zero-Burn Upper-Bound Supply Trajectory**: With zero burns, year-end supply reaches `121.35M` at Y1 (`21.35%`), `173.64M` at Y5 (`5.91%`), `206.83M` at Y10 (`2.67%`), and `250.46M` at Y20 (`1.64%`).
- **Dynamic "Burn vs. Low Tail" Net Deflation**: Without an artificial hard cap that could starve long-run security budgets, steady-state net deflation begins once annual burns exceed **`5,256,000 QTN/year`** ($3{,}942{,}000 / 0.75$). At `50,000,000 QTN/year` burned, net supply contracts by **`-33,558,000 QTN/year`** after paying `3.942M` tail emission plus `12.50M` (`25%`) recycled operator rewards.

### 8.3 Symmetric One-Hop `Gas`, Fiat Decoupling & `0-Gas` Prepaid Revocation

The chain kernel contains **zero fiat/USDC logic and zero privileged `Sponsor` roles**. Every `AccountId` holds two symmetric `u64` fuel balances:

1. **`minted_gas` (1-Hop Transferable, 100% Burn-Minted)**: `BurnQtnForGas` permanently destroys `100%` of the spent `QTN` (**reverse `Gas → QTN` redemption does not exist**) to credit `recipient.minted_gas`. When `sender.total_gas() == 0`, `BurnQtnForGas` inline-mints and consumes its own `1 Gas` tx fee so `QTN`-funded accounts never soft-lock.
2. **`received_gas` (0-Hop Consume-Only, Spent First)**: `TransferGas` moves `minted_gas` **exactly one hop** into `to.received_gas` (enabling account key migration and voluntary off-chain Web2 Sponsor refunds while blocking multi-hop DEX/AMM secondary markets). Every transaction and gateway settlement **spends `received_gas` strictly before `minted_gas`**.

Under a per-block ceiling of `MAX_BLOCK_GAS = 10,000 Gas`, fixed operation costs reflect cryptographic resource weight:

| Operation Class | Fixed Cost (`Gas`) | Reference Genesis Cost (`@ 0.01 QTN/Gas`) | Pricing & Security Rationale |
| :--- | :---: | :---: | :--- |
| **Light State Tx** (`TransferQtn`, `BurnQtnForGas`, `TransferGas`, `SetReserveGasRateVote`, bond/delegate/claim, Passkey rotate/revoke & on-chain `pq_lock`, `RegisterAccount`, `SetGuardianRecovery`) | **`1`** | `0.01 QTN` | Single `COSE_Sign1` check & `AccountState` leaf update (note: ACME `keyChange` journals `SystemOp::RotateCredential` at `0` tx Gas) |
| **7-Day Short-Lived MTC Registration** (`shortlived: true`) | **`2`** | `0.02 QTN` | Incentivizes Chrome `CQRP` 7-day automated short-lived rotation |
| **90-Day MTC / `PQ-ICCSA` Registration & Rotation** | **`5`** | `0.05 QTN` | Height-8 tiled transparency log & active registry write with up to 100-day residency |
| **Certificate / ACME / `PQ-ICCSA` Revocation (`RevokeCert`)** | **`0` (Free)** | **`0.00 QTN` (Gateway Rate-Limit Exempt)** | **Prepaid at issuance; gateway `/acme/revoke-cert` & `/pki/iccsa/revoke` never block on `0` balance or rate limits** |
| **Confidential `PQ-vetKD` Key Derivation** | **`50`** | `0.50 QTN` | `9-of-13` dense-ternary Ring-LWE blinded Module-MP12 identity-key extraction + dispute-only `VetKdExtractShareAir` accountability |
| **`9-of-13` Threshold `ML-DSA-65` X.509 Short-Lived (7d)** | **`80`** | `0.80 QTN` | Interactive threshold lattice signing + dual CRL maintenance (`33%` discount vs. 90d) |
| **`9-of-13` Threshold `ML-DSA-65` X.509 Standard (90d)** | **`120`** | `1.20 QTN` | Quorum dACME attestations + `9-of-13` `ML-DSA-65` signature + 90-day CRL state (nudges MTC adoption) |

### 8.4 `75%` Net Burn, `25%` 30-Day EMA Recycling & Wash-Burn Impossibility

Of every $B$ `QTN` burned via `BurnQtnForGas`, **`75%` is permanently removed from supply**, while **`25%` ($\alpha = 0.25$, `BURN_RECYCLE_BPS = 2,500`)** rolls into `EmissionEmaState` at each 24-hour epoch close ($\text{EMA}_t = \lfloor (29 \cdot \text{EMA}_{t-1} + B_{\text{epoch}}) / 30 \rfloor$, strictly excluding insurance overflow burns) and releases per elapsed slot across all five pools.

Because block proposers receive zero direct transaction fee tips, even a cartel controlling fraction $\sigma \in (0, 1]$ of total network stake and self-burning $B$ `QTN` recovers at most $\sigma \cdot \alpha \cdot B \le 0.25 B$, suffering a guaranteed net loss $\Delta = (\sigma \cdot \alpha - 1) B \le -0.75 B < 0$. Self-dealing wash burns are strictly unprofitable at every stake distribution.

### 8.5 Five-Pool Proof-of-Service Split (`35 / 40 / 15 / 7 / 3`), Tiered Unbonding & Slashing

Per-slot gross emission (`R_base + burn_recycled`) splits deterministically across five keyless system pools (with zero `veToken` bribing):

| System Pool (`AccountId`) | Share | Unbonding Cooldown & Cap Guardrails | Proof-of-Service Duty, Payouts & Overflow Mechanics |
| :--- | :---: | :--- | :--- |
| **`SIGNER_POOL` (`1`)**<br>L2 Threshold & HSM Signers | **`40%`** | **28-day cooldown** (`1,209,600` blocks), reference min bond `100 QTN` | Custodies Root/ICA threshold shares & `PQ-vetKD`; accrues pro rata to `is_l2_signer` self-bonds and withdraws via `ClaimStakingRewards` |
| **`VALIDATOR_POOL` (`6`)**<br>L1 Validators & dACME | **`35%`** | **14-day cooldown** (`604,800` blocks), **`15%` per-operator soft cap** *(constant reserved in prototype)* | Secures `43-of-64` lattice finality & domain corroboration; accrues pro rata to `locked_bond + delegated` with exact rounding carry (`pool == pending + carry`) |
| **`ARCHIVE_POOL` (`2`)**<br>MTC Archive & Witness Mirrors | **`15%`** | Service bond & availability SLAs | Funds full block/tile archival, high-availability CRL/ARI serving, and independent third-party `C2SP mtc-tlog` `CosignedSubtree` mirror cosigning |
| **`TREASURY_POOL` (`4`)**<br>Compliance & Audit Treasury | **`7%`** | Hard protocol ceiling **`<= 10%`** (`TREASURY_POOL_MAX_BPS = 1,000`) | Funds Track A annual WebTrust / ETSI audits, certified FIPS 140-3 Level 3 HSM operations, and external cryptographic audits |
| **`INSURANCE_POOL` (`3`)**<br>PKI Mis-Issuance Insurance | **`3%`** | Dynamic cap at **`5%` of total supply** (`INSURANCE_POOL_CAP_BPS = 500`) | Seeded with `5M QTN` at genesis + `3%` emission + `50%` of slashed bonds; **any excess above `5%` of total supply is auto-burned (`insurance_overflow_burned_uqtn`) and excluded from EMA recycling** |

**Escape-Proof `50 / 50` Slashing**: Upon proven equivocation, domain-validation forgery, or malicious share injection, `slash_validator` debits `locked_bond_uqtn` first and spills directly into cooling-down `unbonding_uqtn` (so pending unbonds cannot evade penalties), splitting slashed funds **`50%` permanently burned + `50%` credited to `INSURANCE_POOL`**.

### 8.6 Zero-Oracle Dual-Layer Adaptive `Gas` Rate Controller (`GasRateState`)

To prevent cold-start price collapse and defeat silent `Gas` stockpiling without external price oracles, `GasRateState` runs two pure-integer control loops:

1. **Lower Floor `r_reserve` (`reserve_rate_uqtn`)**: Active validators (`effective_stake > 0`) submit `COSE_Sign1`-signed `SetReserveGasRateVote` transactions (zero SSH or daemon restart required; genesis `0.01 QTN/Gas = 10,000 uQTN`, bounds `[100, 10,000,000] uQTN`). Every 24-hour epoch (`43,200` blocks) adopts the **stake-weighted 50% median** (BFT-resilient against `< 1/3` outlier manipulation), clamped to **`±12.5%`**.
2. **Upper Stock-Flow Dual-Pressure Layer**: Every `1,800`-block (~1-hour) window (target $C_{\text{target}} = 10{,}000\text{ Gas/h}$, per-window mint cap $2\times = 20{,}000\text{ Gas}$) combines peak window flow with unspent `Gas` stock pressure above a 24-hour buffer ($24 C_{\text{target}} = 240{,}000\text{ Gas}$):

$$P_{\text{stock}} = \begin{cases} 0 & \text{if } \mathsf{TotalGas} \le 24 C_{\text{target}} \\ \max\!\left(1,\; \left\lfloor \dfrac{\mathsf{TotalGas} - 24 C_{\text{target}}}{8} \right\rfloor\right) & \text{if } \mathsf{TotalGas} > 24 C_{\text{target}} \end{cases}, \qquad D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$$

   When $D_{\text{eff}} > C_{\text{target}}$, `mint_rate_uqtn` steps upward by up to **`+12.5%`**; when $D_{\text{eff}} < C_{\text{target}}$, `mint_rate_uqtn` steps downward by up to **`-12.5%` only if $\mathsf{TotalGas} \le 24 C_{\text{target}}$ (the Overhang Brake)**, and **never below `reserve_rate_uqtn`**. Even silent hoarding at exactly $G_{\text{mint}} = C_{\text{target}}$ with zero consumption triggers $P_{\text{stock}}$ and ratchets the mint price up to `10.0 QTN/Gas`.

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
| **Fault-Tolerant Quantum Adversary (Shor / Grover)** | FIPS 204 `ML-DSA-65` certificates & transactions (RFC 9881 / RFC 9964), high-dimension MLWE/MSIS finality & Module-MP12 `PQ-vetKD` (`~130–165b` internal quantum Core-SVP estimates), and 256-bit `SHA-256` / `SHA3-256` Merkle trees |
| **Classical Passkey Downgrade Attack** | Irreversible account-level `pq_lock` ratchet + `LOCKOUT_GUARD` invariants permanently barring `COSE -7` (`ES256`) across chain kernel and ACME gateway |
| **Crash / Rollback Threshold Nonce Reuse** | Hedged nonces + mandatory pre-share `fsync` monotonic WAL tombstones (`128 B` `fixed::Journal` frames in `qtn-signer`, `wal/replica-*.wal` in simulator) + immediate `zeroize` on rejected slots |
| **Mempool Front-Running & Encoding Malleability** | Strict `{A, Q, g, w}` 22nd Base64URL char, canonical `33 B` compressed SEC1 keys, transfers restricted to registered IDs, and mandatory `COSE_Sign1` registration PoP |
| **Wash-Burn Farming & Silent `Gas` Hoarding** | `75%` permanent net burn guarantees $\ge 75\%$ loss on wash burns; `24×` stock-pressure term + overhang brake defeat low-rate silent hoarding |

### 10.2 Three-Tier Maturity & Remaining Mainnet Gates (Do Not Use Unaudited Builds in Production)

The current codebase distinguishes **three deployment & trust tiers**: *(i)* the single-host ACME simulator (`qtn-core --serve --dev-single-host-direct-sign --dev`, failing closed unless `--dev` is explicitly passed) where all devnet keys derive deterministically from `genesis_seed` across isolated per-replica vaults (`vaults/{root,ica,mirrors}/`) and external HTTP `MtcMirrorCosignerDaemon` services; *(ii)* the multi-process BFT and threshold daemon stack (`qtn-validator`, RFC 9106 `Argon2id` `qtn-signer --passphrase-file`, `qtn-gateway` over Commonware `simplex` + `X25519 + ML-KEM-768 + ML-DSA-65` PQ-hybrid transport, four-pillar `QtnStorageEngine`, unified active-secure `GF(2^4) \subset GF(2^128)` bit-sliced MPC + 58-query Proven Johnson-Bound `ZkSignDisputeProofV4` / `ReshareDeal/AccAir`, Module-MP12 true offline FO-IBE + optimistic `PQ-vetKD`, and dual-track height-8 tiled IETF PLANTS MTC logs — note that internal wire/schema/vault version headers will reset cleanly to `1` upon public testnet launch); and *(iii)* four mandatory mainnet certification gates:

1. **External Third-Party Cryptographic Audit**: Obtaining formal independent third-party audit sign-off across the unified `GF(2^4) \subset GF(2^128)` active-MPC engine (`bitsliced_mpc` / `qtn-mpc`), distributed `SampleG` `pq_vetkd`, and `KoalaBear` Plonky3 AIR constraints.
2. **Operator-Authorized `SystemOp`s → Fully Signed Consensus Transactions**: In the single-host ACME simulator, gateway `SystemOp`s are operator-authorized (devnet faucet and welcome grants are disabled by default unless `--dev`); mainnet requires user/validator-signed transactions across all entrypoints plus multi-operator `BlockArchive` mirrors.
3. **Single-Resolver Checks → Multi-ASN MPIC Corroboration**: `HTTP-01`, `DNS-01`, and `CAA` currently query from one network vantage point; mainnet requires multi-ASN Multi-Perspective Issuance Corroboration (MPIC) by L1 validators and `TLS-ALPN-01`.
4. **Certified HSMs, Browser Interop & WebTrust / ETSI Audits**: Track A runs in software (`fips_140_3_l3_hsm_attested = false`); public root inclusion requires certified **FIPS 140-3 Level 3 HSM** ceremonies, external browser MTC interoperability testing, WebTrust / ETSI / CCADB audits, native browser WebAuthn assertion verification, and time-locked guardian recovery transactions.

---

## 11. Four-Phase Gate-Driven Mainnet Roadmap

QTN advances strictly by **publicly verifiable security and compliance exit gates** rather than arbitrary marketing dates:

| Phase | Engineering Scope | Mandatory Exit Gate |
| :--- | :--- | :--- |
| **Phase 0: Full-Stack Prototype & Multi-Node BFT Foundation**<br>*(Implemented in Repository)* | Open-source `qtn-zk` (`KoalaBear` quintic-extension + SIMD LogUp STARKs), `qtn-core`, `qtn-mpc`, `qtn-node` (Commonware `simplex` BFT, bounded monotonic wall clock + `RANDAO`, PQ-hybrid P2P, four-pillar `QtnStorageEngine`) & zero-dep `qtn-cli`; 49 gateway routes + 7 Simplex threshold routes; unified 16 B `AccountId`; Module-MP12 offline FO-IBE `PQ-vetKD`, zero-bias `StrongBeacon`, public UTC timelocks & PQ TSA; dual-track IETF PLANTS height-8 tiled MTCs; dynamic ARI, dual CRLs & pure-integer E-RoT economics | Reproducible lattice/STARK parameter audit, lightweight threshold acceptance, external OpenSSL 4.1+ X.509v3/CRL verifier, 16-stage live ACME E2E, and Byzantine + `storage::faulty` chaos suites passing |
| **Phase 1: Cryptographic Hardening & Public Multi-Host Testnet**<br>*(Version Reset to `1` at Testnet Genesis)* | Unified honest-majority malicious-secure bit-sliced MPC engine, private `SampleG` & dense `tpk` `PQ-vetKD` with optimistic STARKs, incremental $O(\Delta)$ consensus/tiled-log scaling & group-commit I/O, multi-ASN MPIC domain corroboration across distributed L1 validators, and independent third-party cryptographic audit | Sustained WAN fault-injected operation across independent validators and cross-jurisdictional signers with all critical/high audit findings resolved |
| **Phase 2: Track B Sovereign Mainnet Launch**<br>*(Sovereign Mainnet)* | QTN Mainnet Genesis (`100M QTN` + `5M INSURANCE_POOL` seed); Track B production launch for `PQ-ICCSA` AI agents, encrypted workspaces (`dMsg`), offline `PQ-vetKD`, and zero-trust `mTLS`; multi-language light-client SDKs | Publicly verifiable dealerless genesis ceremony transcript published; live dual-layer rate controller, on-chain L2 signer onboarding, and five-pool accounting verified |
| **Phase 3: Track A HSM Ceremony & Public Root Store Inclusion**<br>*(Public WebPKI & `CQRP` Inclusion)* | `QuantumTrust Authority` executes witnessed cross-jurisdictional FIPS 140-3 Level 3 HSM ceremonies, completes browser MTC interoperability & WebTrust / ETSI audits, and submits to Chrome `CQRP`, Mozilla, and Apple root programs | Unqualified WebTrust / ETSI audit reports issued and root inclusion accepted into public MTC-capable browser trust stores |

---

## 12. Conclusion & Normative References

As quantum computing erodes classical public-key assumptions and autonomous AI agents scale machine-to-machine authentication by orders of magnitude, the internet cannot settle for bolting 50× larger post-quantum signatures onto yesterday's single-vault HSM monoliths.

**QuantumTrust Network** delivers a cohesive, open-source alternative: **lattice threshold quorums** replace single-point key vaults; **`< 1 KB` Merkle inclusion proofs** solve post-quantum TLS handshake bloat; **replica-verified zero-knowledge-bound `PQ-vetKD`** brings escrow-free confidential key derivation to every account and cross-network agent; and a **zero-float, `0-Gas`-revocation, Pure-BME E-RoT economic engine** sustains global public trust infrastructure without inflationary decay or single-vendor capture.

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
