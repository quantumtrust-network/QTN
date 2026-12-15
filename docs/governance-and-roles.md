# QuantumTrust Network (QTN) · Ecosystem Stakeholders, Governance Boundaries & Rights-Obligations Specification

**[English](governance-and-roles.md) | [简体中文](governance-and-roles.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Status**: Active development baseline (grounded in the `qtn` repository implementation; internal protocol and schema version headers reset to `1` at public testnet launch)
> **Scope**: Multi-party governance topology upon `QuantumTrust Network` mainnet launch, on-chain cryptographic and economic rights/obligations, and off-chain legal contract mappings required for public browser root-store inclusion (CCADB / Chrome CQRP / Mozilla / Apple).
> **Compliance Notice**: This document specifies protocol architecture, incentive alignment, and industry-standard PKI governance mappings (RFC 3647 / CA/B Forum BR / WebTrust / ETSI). It does not constitute formal legal advice for any specific jurisdiction; binding mainnet legal instruments must be reviewed by qualified legal counsel retained by the Authority.

---

## 1. Architectural Context: Dual-Regime Governance & Parallel Trust Roots

QuantumTrust Network (`QTN`) involves a richer set of stakeholder relationships than either a standalone Layer-1 blockchain or a traditional corporate Certificate Authority because it bridges **two fundamentally different enforcement regimes**:

1. **On-Chain Cryptographic & Economic Regime (Code-Enforced)**: Governed deterministically by checked-integer PoS-BFT consensus, threshold lattice cryptography (`11-of-16` / `9-of-13` / `43-of-64`), slashable `QTN` stake bonds, Pure-BME one-hop `Gas`, and an on-chain mis-issuance `INSURANCE_POOL`—requiring zero discretionary human intervention.
2. **Off-Chain Public WebPKI Legal & Audit Regime (Law & Audit-Enforced)**: Public browser root programs (CCADB / Chrome CQRP) **only recognize an accountable legal entity (`O=QuantumTrust Authority`)** bound by an RFC 3647 Certificate Policy / Certification Practice Statement (**CP/CPS**), certified `FIPS 140-3 Level 3 HSM` custody, and annual WebTrust / ETSI audits—they do not enter legal trust relationships with an anonymous validator set.

Across **Track A (Public WebPKI Compliance Root)** and **Track B (Sovereign Native Root, launching first for machine-to-machine zero-trust identity and confidential key derivation)**, the mainnet ecosystem comprises **9 core stakeholder groups**:

```mermaid
flowchart TB
  subgraph OffChain["Off-Chain Legal, Audit & Commercial Fiat Layer"]
    Roots["Browser Root Programs & Auditors (CCADB / WebTrust / ETSI)"]
    Auth["Non-Profit Root Foundation (QuantumTrust Authority)"]
    Sponsor["Permissionless Web2 Billing Sponsors (EAB Sponsors)"]
  end

  subgraph OnChain["On-Chain PoS-BFT Consensus & Threshold Service Layer"]
    L1["L1 Validators & Multi-Vantage dACME Nodes (35% Pool)"]
    L2["L2 Threshold & FIPS HSM Signers (40% Pool)"]
    Arc["MTC Archive & Independent Mirror Cosigners (15% Pool)"]
    Del["QTN Token Holders & Delegators"]
  end

  subgraph Demand["Demand Consumption & Trust Reliance Layer"]
    Sub["Certificate Subscribers & App Callers (Domains / AI Agents / dMsg)"]
    RP["Relying Parties (Public Browsers / Offline Light-Client Services)"]
  end

  Roots <-->|"CP/CPS Compliance Audits & Root Inclusion"| Auth
  Auth <-->|"HSM Custody SLAs & Audit Funding (7% Treasury)"| L2
  Del -->|"Delegate QTN Stake (14d Unbond · Shared Slashing Risk)"| L1
  Sub -->|"Fiat Billing or Self-Burn QTN to Mint Gas"| Sponsor
  Sponsor -->|"BurnQtnForGas / EAB Settlement (Zero On-Chain Privilege)"| OnChain
  OnChain -->|"ACME v2 Issuance / PQ-vetKD Derivation / 0-Gas Revocation"| Sub
  Sub -->|"Present Certificates & <1 KB Merkle Proofs"| RP
  Arc -->|"Historical Tree Proofs & Independent Mirror Cosignatures"| RP
```

---

## 2. Executive Matrix of All Nine Stakeholder Groups

| Stakeholder Group | Ecosystem Role | Primary Rights / Revenue Source | Bonded Collateral / Legal Exposure | Consequence of Breach or Fault |
| :--- | :--- | :--- | :--- | :--- |
| **1. Root Foundation** (`QuantumTrust Authority`) | Track A legal CA entity & neutral protocol steward | `20%` genesis reserve + `7%` `TREASURY_POOL` (`10%` hard cap) | Legal reputation, CCADB root seat, CP/CPS undertakings | Browser root distrust; regulatory & audit liability |
| **2. L2 Threshold / HSM Signers** | Root/ICA threshold signing & `PQ-vetKD` share nodes | Highest pool share: **`40%`** (`SIGNER_POOL`) | Self-bonded `QTN` (**28-day** unbond) + certified HSMs | On-chain slashing (`50%` burn / `50%` insurance) + Track A SLA recourse |
| **3. L1 Validators & dACME Nodes** | Block finality & multi-ASN domain validation | **`35%`** (`VALIDATOR_POOL`) + reserve `Gas` rate vote | Self + delegated `QTN` (**14-day** unbond, `15%` soft cap) | Stake slashing upon equivocation or falsified domain checks |
| **4. MTC Archive & Mirror Cosigners** | Full transparency archiving & CQRP third-party cosigning | **`15%`** archive pool + external cosigning fees | Service bond & high-availability storage/bandwidth SLA | Reward forfeiture; removal from trusted witness mirror set |
| **5. Web2 Commercial Sponsors** (`EAB Sponsors`) | Off-chain fiat billing & zero-crypto enterprise onboarding | Off-chain fiat service margin (zero on-chain privilege) | Purchased `QTN` inventory, off-chain KYC & chargeback reserve | Absorbs off-chain fiat defaults; returned `received_gas` is non-resalable |
| **6. `QTN` Delegators & Guardians** | Economic security capital providers & recovery helpers | Pro-rata share of L1 `VALIDATOR_POOL` (zero free `Gas`) | Locked delegated `QTN` (**14-day** unbonding cooldown) | Pro-rata slashing loss alongside chosen validator *(mainnet target; current prototype slashes validator self-bond only)* |
| **7. Subscribers & Protocol Users** | Domain owners, AI-agent networks, encrypted workspaces | Permissionless issuance, `pq_lock`, **`0-Gas` emergency revocation** | Pre-minted `Gas` spend; Subscriber Agreement duties | Mandatory certificate revocation for key compromise or misuse |
| **8. Relying Parties & Root Stores** | Verifiers (browsers, service meshes, light clients) | Free CRL/MTC verification; capped `INSURANCE_POOL` claims | Relying Party Agreement chain, expiry & CRL check duties | Unverified or expired certificate reliance borne at own risk |
| **9. Core Contributors & Auditors** | Protocol R&D, formal proofs & WebTrust/ETSI audits | `18%` team (1y cliff + 4y vest) / `35%` ecosystem / audit fees | Multi-year token vesting schedules & professional accreditation | Ecosystem value erosion on bugs; loss of audit accreditation |

---

## 3. Detailed Rights and Binding Obligations by Stakeholder

### 3.1 Non-Profit Root Foundation (`QuantumTrust Authority`)

The Foundation serves as the legal bridge between the decentralized PoS-BFT ledger and public browser root programs. Its charter must enforce non-profit neutrality, financial transparency, and cryptographic non-interference.

- **Core Rights**:
  1. **Legal Authority Representation**: Acts as the sole legal entity behind `O=QuantumTrust Authority` (`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`) in applications and annual compliance renewals with Chrome (CQRP), Mozilla, Apple, and CCADB.
  2. **Compliance Treasury Stewardship**: Administers the `20%` (`20,000,000 QTN`) genesis foundation allocation and the ongoing **`7%` `TREASURY_POOL`** (hard-capped in protocol code at `TREASURY_POOL_MAX_BPS = 10%`) exclusively to fund annual WebTrust / ETSI audits, FIPS 140-3 Level 3 HSM certifications, external cryptographic audits, and bug bounties.
  3. **CP/CPS Governance & Track A Emergency Revocation**: Publishes and updates the RFC 3647 CP/CPS, accredits Track A hardware-cosigning legal operators, and—under documented CP/CPS emergency criteria—triggers Root-signed Issuing CA revocation via `/pki/root-crl.pem`.
- **Binding Obligations**:
  1. **Zero Backdoor & Non-Interference Duty**: Cannot mutate ledger state outside finalized blocks (all gateway and administrative actions must be recorded as signed transactions or typed `SystemOp` records inside replayable blocks), cannot reverse or unlock an account's `pq_lock`, and must never retain any master recovery key capable of reconstructing threshold root keys unilaterally.
  2. **Strict Dual-Track Risk Isolation**: Must keep Track B sovereign workloads and experimental primitives (such as `PQ-vetKD` with its `2^20` per-key query cap) cryptographically and policy-isolated from the Track A public WebPKI hierarchy (which enforces pure `id-kp-serverAuth` EKU and `<= 100-day` inclusive validity).
  3. **Public Audit & Incident Disclosure**: Must publish annual audit letters, timely CA/B Forum / Bugzilla incident root-cause reports, and transparent treasury disbursement records.

### 3.2 L2 Threshold & FIPS HSM Signer Operators (`40%` `SIGNER_POOL`)

Each issuer manages its pre-signature bundles, evidence and CRL schedule. Each vetKD holder persists new material and confirms the same commitment map before a transaction sender submits the signed proposal. Holders check finality before activating the additional capacity. See [pool replenishment](threshold-protocol-21.md#pool-replenish).

L2 Signers custody shares of the `11-of-16` Root, `9-of-13` Issuing CA (`ML-DSA-65`), and `9-of-13` `PQ-vetKD` master keys. Because CA mis-issuance or key share leakage carries existential trust impact, L2 Signers earn the largest reward share (**`40%`**) under the strictest lockup and hardware duties.

Under the [Simplex threshold protocol](threshold-protocol-21.md), each slot has one pending rotation and a monotone rotation sequence. Recheck signer eligibility at activation. A timeout permits an abort. Penalties require independently verifiable evidence attributed to the relevant epoch. A holder approves the exact MPC roster before locking. Verified signed violations include malformed share proofs and conflicting commitments. Silence alone never incurs a fine. Members of the frozen target authorize a test. The incoming roster gains business authority only when activation consumes the finalized test receipt. Recheck the bond of each actual voter and contributor. Locking a batch does not extend its evidence window.

- **Core Rights**:
  1. **Highest Proof-of-Service Allocation**: Accrues pro-rata rewards from the `40%` `SIGNER_POOL` (funded by base slot emission plus `25%` 30-day EMA burn recycling), claimable on-chain via `ClaimStakingRewards`.
  2. **Fail-Closed Refusal Right**: Has both the right and protocol mandate to refuse partial share release whenever a signing or `PQ-vetKD` request lacks finalized block settlement, same-root `QtnStateDb` state proofs, valid EKU / `<= 100-day` lifetime bounds, fresh 8-hour CAA evidence, or valid `VetKdIdentityScope` authorization.
- **Binding Obligations**:
  1. **28-Day Extended Unbonding Cooldown**: Subject to a **`28-day` (`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS = 1,209,600` blocks)** unbonding lockup—twice the L1 duration, and protected against reduction by shorter delegation cooldowns—ensuring delayed discovery of mis-issuance remains fully slashable during forensic investigation.
  2. **Certified Hardware Custody (Track A)**: Track A mainnet cosigners must generate and operate keys inside certified **FIPS 140-3 Level 3 HSMs** under dual-control physical security and audit access.
  3. **Mandatory `fsync` WAL Tombstones & Zeroization**: Must `fsync` monotonic per-replica WAL tombstones (`128 B` `fixed::Journal` frames in `qtn-signer`, `wal/replica-*.wal` in the single-host simulator) to persistent storage *before* releasing any lattice pre-signature slot or `PQ-vetKD` extraction share (preventing power-loss rollback nonce/perturbation reuse), and must immediately `zeroize` rejected signing slots and ephemeral masks in memory.
  4. **Liveness & Proactive Share Refresh**: Must maintain pre-signature & perturbation-pool inventory availability, respond to `PQ-vetKD` extraction disputes via `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` STARKs, and participate in scheduled dealerless MPC share-refresh ceremonies.

### 3.3 L1 PoS Validators & Multi-Vantage dACME Operators (`35%` `VALIDATOR_POOL`)

L1 Validators drive the `43-of-64` post-quantum BFT finality plane (`2.0 s` wall-clock slots, running Commonware `simplex` with attributable `ML-DSA-65` votes in `qtn-validator`) and execute Multi-Perspective Issuance Corroboration (MPIC) domain validation.

> **Prototype status**: Multi-host `qtn-validator` daemons run Commonware `simplex` consensus and verify signed dACME evidence against keys pinned in `PublicGenesis` independently of the L1 validator and L2 signer rosters; in the single-host `qtn-core` simulator, the 13 loopback devnet replicas stand in as dACME attestors behind one configured DNS resolver and earn nothing from `VALIDATOR_POOL` for attestation. Every DNS name requires its own BFT quorum of distinct attestors (`dacme_quorum()` = `n − ⌊(n − 1)/3⌋`, i.e. `9` of `13`), and the ICA signing quorum is never drawn from the attestors. Distributing live attestation across geographically independent ASNs (multi-ASN MPIC) remains a mandatory mainnet gate.

- **Core Rights**:
  1. **Consensus & Validation Rewards**: Receives pro-rata `35%` `VALIDATOR_POOL` rewards across `locked_bond + delegated` stake, with transparent validator commission rates.
  2. **On-Chain Reserve `Gas` Rate Voting**: Votes continuously via Passkey-signed `SetReserveGasRateVote { reserve_rate_uqtn }` transactions to set the network's stake-weighted **50% median** `Gas` reserve floor (`r_reserve`, updated every 24h epoch within `±12.5%` bounds), protecting infrastructure solvency without external fiat oracles.
- **Binding Obligations**:
  1. **Multi-ASN Domain Corroboration & SSRF Blocking**: Must verify `HTTP-01`, `DNS-01` (including wildcards and CNAME chains), and `RFC 8659 CAA` records (fresh within **`CAA_MAX_AGE_SECS = 8 h`** of finalize) from independent ASN vantage points while enforcing private-IP SSRF blocks—never colluding to attest unverified domains.
  2. **CSPRNG Entropy & Deterministic Integer Consensus**: Must supply genuine **126-bit CSPRNG `block_entropy`** (nearly 2× CA/B Forum's 64-bit floor) for unpredictable certificate serials and run strictly deterministic checked-integer consensus logic.
  3. **Unconditional `0-Gas` Revocation Inclusion**: Must prioritize and include **`0-Gas` certificate revocations** without censorship, artificial delay, or block-rate throttling.
  4. **Anti-Concentration Discipline**: Subject to the `15%` (`OPERATOR_REWARD_CAP_BPS = 1,500`) single-operator reward weight soft cap *(constant reserved in the current prototype; reward-cap enforcement pending mainnet)*, with zero `veToken` vote-bribery mechanics.

### 3.4 MTC-CT Archive Nodes & Independent Mirror Cosigners (`15%` Archive Pool)

- **Core Rights**: Earns the **`15%`** archive and mirror cosigning pool share, plus commercial fees when providing decentralized post-quantum transparency witnessing (Cosigning-as-a-Service) to external third-party CAs.
- **Binding Obligations**: Independently pulls `C2SP mtc-tlog` tiles/entry bundles, verifies RFC 9162 / IETF PLANTS (`draft-ietf-plants-merkle-tree-certs`) append-only subtree consistency proofs and Track A/B X.509 policy rules before signing `CosignedSubtree` (`"subtree/v1\n\0"`) mirror cosignatures (satisfying Chrome CQRP witness diversity rules), and serves historical blocks, static `8,192 B` tiles, and dual-layer CRLs at high availability.

### 3.5 Permissionless Web2 Billing Sponsors (`EAB Sponsors`)

Because the chain kernel intentionally decouples fiat/USDC from consensus and grants **zero privileged on-chain roles** (every `AccountId` obeys identical state rules), any Web2 provider can operate as a commercial billing bridge.

- **Core Rights**:
  1. **Permissionless Market Entry & Pricing**: Cloud providers, CDNs, domain registrars, and managed PKI vendors can bill enterprise customers off-chain in fiat currency (credit card, wire, SaaS invoice) without Foundation pre-approval.
  2. **Direct Minting & RFC 8555 EAB Settlement**: May acquire `QTN` on the open market and call `BurnQtnForGas` directly into a customer's `minted_gas` (locking exchange rates at purchase time), or bind zero-crypto ACME clients via standard `RFC 8555 §7.3.4 EAB (HS256)`.
  3. **One-Hop Refund Recovery**: Upon an agreed off-chain refund or cancellation, may receive unused `minted_gas` back from the customer via one-hop `TransferGas` into `sponsor.received_gas` (which is automatically spent *before* `minted_gas` on subsequent EAB orders, eliminating dead inventory loss).
- **Binding Obligations**:
  1. **Full Off-Chain Financial & Compliance Responsibility**: Bears sole legal responsibility for KYC / AML checks, tax invoicing, fiat refunds, and credit-card chargebacks; on-chain `QTN` burns are never reversed.
  2. **Non-Resale of Returned `Gas`**: Returned `received_gas` is `0-hop` consume-only and cannot be re-transferred or traded on secondary markets.
  3. **Zero Subscriber Key Custody**: Billing sponsorship never entitles the Sponsor to generate, escrow, or access a Subscriber's leaf private keys.

### 3.6 `QTN` Token Holders, Delegators & Recovery Guardians

- **Core Rights**: Holds, transfers, or burns `QTN` to self-mint `minted_gas` (with inline `1 Gas` fee auto-mint protection when `total_gas() == 0` so funded accounts never soft-lock); delegates `QTN` to L1 Validators via `DelegateStake` for pro-rata staking rewards; acts as a designated recovery helper when appointed via `SetGuardianRecovery`.
- **Binding Obligations**:
  1. **Shared Slashing Exposure & 14-Day Cooldown**: Delegated stake is subject to a **14-day** unbonding cooldown and shares pro-rata slashing losses on mainnet if the selected validator equivocates or misbehaves *(in the current prototype, `slash_validator` debits only the validator's own `locked_bond_uqtn` and `unbonding_uqtn`)*.
  2. **No Free `Gas` Entitlement**: Staking `QTN` secures consensus and earns Proof-of-Service rewards—it grants **zero free recurring `Gas` quota**.
  3. **Fiduciary Restraint as Guardian**: Designated Guardians may act strictly upon genuine owner-initiated recovery workflows within protocol constraints.

### 3.7 Certificate Subscribers & Confidential Primitive Callers (`Subscribers`)

Includes public HTTPS operators, AI-agent networks (`PQ-ICCSA`), multi-cloud SPIFFE/mTLS meshes, end-to-end encrypted private workspaces (such as `dMsg`), and IoT fleet operators.

- **Core Rights**:
  1. **Standard Permissionless Access**: Requests 7-day short-lived MTCs (`2 Gas`), 90-day MTC/`PQ-ICCSA` credentials (`5 Gas`), threshold X.509 certificates (`80 / 120 Gas`), and `PQ-vetKD` derivations (`50 Gas`) via unmodified RFC 8555 ACME v2 clients or `COSE_Sign1` Passkeys.
  2. **Irreversible Post-Quantum Upgrade (`pq_lock`)**: Onboards smoothly with `ES256`, rotates to `ML-DSA-65` via ACME `keyChange`, and engages `pq_lock = true` to permanently reject classical `COSE -7` (`ES256`) signatures across all state-mutating paths.
  3. **Unconditional `0-Gas` Emergency Revocation**: Because revocation cost is prepaid at issuance (`GAS_COST_REVOCATION = 0`) and exempt from block rate limits, Subscribers can revoke compromised certificates immediately even with a `0 Gas` / `0 QTN` balance, shifting dynamic `RFC 9773 ARI` renewal windows automatically.
  4. **One-Hop `Gas` Portability**: May transfer unspent `minted_gas` once via `TransferGas` to a rotated self-custody account or back to an off-chain Sponsor upon cancellation.
- **Binding Obligations (Enforced via ACME `termsOfServiceAgreed` Subscriber Agreement)**:
  1. **Rightful Control & Accurate Representation**: May request certificates strictly for DNS domains or identity URIs (`scheme://<dns>`, `did:web:`, `qtn://<AccountId>/`) lawfully owned or authorized by the Subscriber.
  2. **Private Key Protection & Mandatory Immediate Revocation**: Must generate and protect leaf private keys locally, and **must immediately invoke `0-Gas` revocation upon any suspected key compromise, host breach, or loss of domain control** (using permitted subscriber revocation reason codes `{0, 1, 3, 4, 5, 9}`).
  3. **Pre-Lock Backup Hygiene**: Because `pq_lock` is irreversible (and lockout guards forbid revoking the last valid post-quantum credential), Subscribers must back up `ML-DSA-65` credentials or configure multi-credential / guardian recovery prior to engaging `pq_lock`.
  4. **Acceptable Use**: Must never use `id-kp-serverAuth` leaf certificates for subordinate CA signing, malware distribution, phishing, or unauthorized TLS interception.

### 3.8 Relying Parties & Root Store Operators

Includes public web browsers (Track A) and services/SDKs verifying offline light-client proofs (Track B).

- **Core Rights**:
  1. **Open Cryptographic Verification**: Free access to Root/ICA chains, dual-track IETF PLANTS MTC tree heads and `8,192 B` immutable `C2SP tlog-tiles`, sub-`1 KB` 0-signature Landmark-Relative MTC proofs (`~300–812 B`, verified in `< 2 µs`) and Standalone cosigned MTCs, self-verifying `QtnStateDb` light-client proofs (`GET /chain/account/{id}/proof`, `GET /rpc/cert/{smt_key_hex}/proof`), and dual-layer CRLs (`/pki/crl.pem` and `/pki/root-crl.pem`).
  2. **Capped Mis-Issuance Insurance Recourse**: Eligible to submit verified direct-damage claims against the on-chain **`INSURANCE_POOL` (capped at `5%` of total supply)** under CP/CPS rules in the event of proven node-collusion mis-issuance.
- **Binding Obligations (Relying Party Agreement Prerequisites)**:
  1. **Full Path, Lifetime & EKU Validation**: Before trusting a certificate, must verify the `43-of-64` finality signature or Root signature chain, confirm `notBefore` / `notAfter` (`<= 100 days` and `finalized_block_height <= expires_at_height`), and enforce strict EKU isolation.
  2. **Revocation Check & Consensus Key Pinning**: Must check fresh CRL / ARI / MTC validity windows, and—for Track B light clients in production—must explicitly pin the trusted consensus public-key digest (`--consensus-pk-digest`) rather than relying on unverified Trust-On-First-Use (TOFU).

### 3.9 Core Contributors, Open-Source Developers & Independent Auditors

- **Core Rights**: Contributes under Apache-2.0, applies for grants from the `35%` genesis ecosystem pool, vests team (`18%`) and early-supporter (`15%`) allocations per schedule, and receives independent audit fees from `TREASURY_POOL`.
- **Binding Obligations**: Adheres to **1-year cliff + 3-to-4-year linear vesting**, upholds deterministic checked-integer consensus invariants and honest Devnet capability disclosures, and maintains strict auditor independence under WebTrust / ETSI standards.

---

## 4. Three Cross-Stakeholder Equilibrium & Risk-Backstop Loops

1. **Anti-Wash-Trading Burn Loop (`75%` Permanent Net Burn vs. `25%` 30-Day Shared Recycle)**:
   - Every `QTN → Gas` mint permanently removes **`75%`** of burned `QTN` from supply while recycling only `25%` over a 30-day EMA across all five service pools (`35 / 40 / 15 / 7 / 3`), with zero direct per-block fee tips to block proposers. Self-dealing wash burns by any node operator mathematically guarantee at least a `75%` net `QTN` loss.
   - Simultaneously, the hourly Stock-Flow Dual-Pressure controller penalizes unspent `Gas` overhang above `24 ×` hourly target capacity (`240,000 Gas`), defeating low-rate silent `Gas` hoarding.
2. **Slashing-to-Insurance Backstop Loop (`50%` Burn / `50%` `INSURANCE_POOL`)**:
   - Cryptographically proven equivocation, domain-validation forgery, or malformed share release slashes the offending operator's bond: **`50%` is permanently burned** (preventing an attacker from recapturing slashed funds via fraudulent insurance claims) and **`50%` flows into `INSURANCE_POOL`**.
   - Seeded with `5%` (`5,000,000 QTN`) at genesis and topped up by `3%` of ongoing Proof-of-Service emission, `INSURANCE_POOL` auto-burns any overflow above `5%` of total supply (`insurance_overflow_burned_uqtn`, excluded from EMA recycling).
3. **Four Mandatory Off-Chain Legal Instruments Before Mainnet Launch**:
   To bridge on-chain deterministic enforcement with CCADB root-store compliance, `QuantumTrust Authority` must ratify four legal instruments prior to mainnet genesis:

| Legal / Compliance Instrument | Counterparties Bound | Direct Binding to On-Chain Protocol Parameters |
| :--- | :--- | :--- |
| **1. Certificate Policy & CPS (RFC 3647)** | Authority, CCADB Root Programs, Auditors, All Operators & Users | Maps Dual-Track isolation, pure `serverAuth` EKU, `<= 100-day` lifetime, 8h `CAA`, dual CRLs, and incident SLAs |
| **2. ACME Subscriber Agreement** | Authority ↔ Subscribers (including EAB-sponsored enterprises) | To be linked via `GET /acme/directory` `meta.termsOfService` *(not yet emitted in the current prototype)*; JWS-signed at account creation to bind domain control & `0-Gas` revocation duty |
| **3. Relying Party Agreement** | Authority ↔ Browsers, Application Servers & Light Clients | Published alongside root certificates & `/pki/*`; defines mandatory verification duties and `INSURANCE_POOL` liability cap |
| **4. L2 HSM Custody & Signer SLA** | Authority ↔ Accredited Track A L2 Corporate Signers | Supplements on-chain 28-day unbonding/slashing with FIPS 140-3 L3 physical audit access and off-chain gross-negligence recourse |

---

## 5. Codebase & Specification Cross-References

- **[G0]** [whitepaper.md](whitepaper.md): System overview, five first principles, Dual-Root architecture, and four-phase mainnet exit gates.
- **[G1]** [blueprint.md](blueprint.md): §1 Dual-Root architecture & WebPKI rules, §2.1 Fiat/Sponsor decoupling, §2.2 Genesis allocation (`35/20/18/15/7/5`), Five-Pool split (`35/40/15/7/3`) & tiered slashing, §2.3 One-hop `Gas` & dual-layer rate controller.
- **[G2]** [crates/qtn-core/src/chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs): `MAINNET_GENESIS_SUPPLY_UQTN`, `UNBOND_COOLDOWN_BLOCKS` (14d), `L2_SIGNER_UNBOND_COOLDOWN_BLOCKS` (28d), `INSURANCE_POOL_CAP_BPS` (5%), `TREASURY_POOL_MAX_BPS` (10%), `GAS_COST_REVOCATION = 0`, `pq_lock`, and `SetReserveGasRateVote`.
- **[G3]** [user-guide.md](user-guide.md): `BurnQtnForGas`, one-hop `TransferGas`, `--sponsor-eab` zero-crypto billing workflow, and ACME v2 lifecycle.
- **[G4]** [account-id-design.md](account-id-design.md): System-reserved account isolation, `PasskeyCredential` lockout guards, and `SetGuardianRecovery` boundaries.
