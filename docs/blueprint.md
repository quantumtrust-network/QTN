# QuantumTrust Network Protocol, Cryptography & Tokenomics Specification

**[English](blueprint.md) | [简体中文](blueprint.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Maturity Status**: `qtn` is an active-development **multi-host testnet-ready prototype** (`qtn-node` Commonware BFT + unified active-secure `GF(2^4) \subset GF(2^128)` `qtn-mpc` + `qtn-zk` Plonky3 `KoalaBear` STARKs + single-host `qtn-core --serve --dev-single-host-direct-sign --dev` simulator; internal protocol, storage-schema, and vault-format version headers will reset to `1` at public testnet launch), NOT externally audited production mainnet software. Sections below explicitly distinguish between *(i) multi-process testnet capabilities currently implemented*, *(ii) single-host simulator boundaries*, and *(iii) external audit, FIPS 140-3 Level 3 HSM, and CCADB mainnet launch prerequisites*.

- **Canonical Domain & DNS `CAA` Identity**: `quantumtrust.network` (`0 issue "quantumtrust.network"`)
- **Official Repository**: `https://github.com/quantumtrust-network/qtn`
- **Authority Distinguished Names**: `O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **Core Standards**: NIST **FIPS 204** (`ML-DSA-65`), IETF **RFC 9881** (X.509 ML-DSA), IETF **RFC 9964** (ML-DSA for JOSE/COSE, `COSE -49`, `kty: AKP`), IETF **RFC 9052 / 9053** (`COSE_Sign1` / `COSE_Key`), IETF **RFC 8949** (CBOR), IETF **RFC 8555** (ACME v2), IETF **RFC 9773** (ARI)
- **Native Assets**: Sovereign Token **`QTN`** + **Pure-BME Capacity-Anchored One-Hop `Gas`** (`minted_gas` + `received_gas`, unidirectional `QTN` burn-and-mint, non-redeemable, symmetric across all accounts)

---

## 1. Positioning & Dual-Root Architecture

QuantumTrust Network is designed as a **self-sustaining, sovereign post-quantum PKI public blockchain (App-Chain)** — not a centralized CA or grant-dependent utility. Because public browser root store onboarding (CCADB / Chrome / Mozilla) takes 2–5 years and imposes strict legal/HSM rules, QuantumTrust decouples operations into **two parallel root tracks** secured by the same PoS-BFT chain:

| Dimension | Track A: Public WebPKI Compliance Root (CQRP / CCADB) | Track B: Sovereign Native Root (Immediate Revenue) |
| :--- | :--- | :--- |
| **Target Relying Parties** | Public browsers (Chrome's quantum-resistant root store CQRS, Mozilla, Safari) | AI Agent meshes (`PQ-ICCSA`), zero-trust multi-cloud mTLS, encrypted email/chat (`dMsg`), IoT, Web3 RPCs & bridges |
| **Time to Market** | Multi-year WebTrust / ETSI + CCADB audit cycle | **Immediate** via light-client SDK / sidecar verifying `43-of-64` BFT finality & MTC proofs |
| **Key Custody** | Non-profit `QuantumTrust Authority` + **off-the-shelf FIPS 140-3 Level 3 HSM `t-of-n` independent `ML-DSA-65` cosigning** (no dependency on uncertified custom threshold HSM firmware) | Decentralized `9-of-13` / `11-of-16` threshold `ML-DSA-65` + high-stake `QTN` slashing bonds |
| **Certificate Format** | IETF PLANTS **append-only dense Merkle Tree Certificates** (short-lived 7-day profile + ACME ARI + independent third-party mirror cosignatures) + RFC 9881 X.509 fallback | Compact Merkle inclusion proofs + pure `serverAuth` / pure `emailProtection` RFC 9881 X.509v3 profiles |

### 1.1 WebPKI Compliance Alignment (Chrome 2027 CQRP & CA/B BR)

Following Chrome's MTC-only [Chrome Quantum-resistant Root Program (`CQRP`) Policy](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) (`2026-12-04`), Chrome Root Program Policy's **`2027-03-15`** automation and dedicated `serverAuth` milestones, and CA/Browser Forum maximum TLS validity reductions (`200d → 100d in March 2027 → 47d in March 2029`), `qtn-core` enforces:
- **Pure EKU isolation**: Dedicated `CertProfile::EndEntityTlsServer` (`id-kp-serverAuth` only) and `CertProfile::EndEntitySmime` (`id-kp-emailProtection` only), rejecting mixed EKU leaf certs.
- **Unforgeable `<= 100-day` expiry**: X.509 leaf certificates default to **90 days** (`3,888,000` 2s blocks; CQRP short-lived profile = 7 days), while IETF PLANTS MTC profiles (`mtc` / `mtc-track-b`) enforce short-lived 7-day bounds committed inside `MTCLogEntry` and verified against the clock-anchored 12-step PLANTS verifier (`verify_mtc_certificate`).
- **CA/B BR §7.1 serial entropy**: 16-byte positive serial numbers carrying **126 bits** of CSPRNG output (floor: 64). Gateway-issued certificates use the gateway CSPRNG; certificates requested by on-chain transactions derive their serial from the block proposer's CSPRNG seed (`SHA3-256("QTN-TX-SERIAL-V7|" || block_entropy || tx_index)`), unpredictable before the block and reproducible when the block is replayed.
- **Inclusive validity periods**: `notAfter = notBefore + days × 86,400 − 1 s` (RFC 5280 / BR §1.6.1 count both bounds), so the 7-day profile is exactly 604,800 s — a BR short-lived certificate — and 90-day leaves stay under the 100-day cap.
- **Revocation infrastructure**: leaf CDP → Issuing-CA CRL (`/pki/crl.pem`); the ICA certificate's CDP → a **Root-signed CRL** (`/pki/root-crl.pem`), so the intermediate itself is revocable. Both CRLs are re-signed on every revocation and before half of their 7-day `nextUpdate` horizon, with monotonic `cRLNumber`s. Subscriber revocation reasons are limited to `{0, 1, 3, 4, 5, 9}`; `unspecified (0)` omits the `reasonCode` extension.
- **CAA (RFC 8659)**: checked through the configured resolver (CNAME/alias walk, `issue` / `issuewild`, critical flags) before challenge validation and required to be at most 8 h old at issuance (BR §3.2.2.8). Single vantage point in the current prototype.
- **Independent Mirror Cosignatures & C2SP Profile (`draft-ietf-plants-merkle-tree-certs`)**: `MtcCheckpoint` and Standalone MTCs enforce `CA Cosigner` + `>= 2` independent third-party `0x06` `ML-DSA-44` Mirror Cosigner services over `"subtree/v1\n\0"` (failing closed on Track A if mirror quorum is missing, with C2SP PK-bound `key_id` and per-mirror witness timestamps), alongside 0-signature Landmark-Relative MTCs (`< 2 µs` verification, $O(\log R)$ binary-search revocation) and height-8 (`8,192 B` immutable tile) `C2SP tlog-tiles` + `c2sp.org/signed-note` checkpoints under QTN PEN `56555` + C2SP log-prefix OID `1.3.6.1.4.1.64829.2.2` (`SEQUENCE OF IA5String`).
- **Dense IETF PLANTS MTC Scaling (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`)**: Replacing the retired 256-level Sparse Merkle `CompressedSmtProof`, dense append-only height-8 tiled MTC trees scale logarithmically as `32 B × ⌈log₂(landmark_span)⌉`:

| Entries in Landmark Window (`W`) | Inclusion Path Siblings | 0-Signature Landmark-Relative `mtcProof` Size | Standalone MTC (`CA + 2 Mirrors`) |
| :---: | :---: | :---: | :---: |
| `256` (`1` height-8 tile) | `8` | **`~300 B`** (`0` `ML-DSA-65` sigs) | `~10.3 KB` (`3 × 3,309 B` cosigs + path) |
| `65,536` (`256` tiles) | `16` | **`~556 B`** (`0` `ML-DSA-65` sigs) | `~10.6 KB` |
| `1,048,576` (`1M` window) | `20` | **`~684 B`** (`0` `ML-DSA-65` sigs) | `~10.7 KB` |
| `16,777,216` (`16.7M` window) | `24` | **`~812 B` (strictly `< 1 KB`)** | `~10.8 KB` |

---

## 2. E-RoT (Equilibrium Root-of-Trust) PoS-BFT Tokenomics (`QTN` + Pure-BME `Gas`)

### 2.1 Core Self-Sustainability Principle

Token inflation is **subsidy, not revenue**. Long-term self-sustainability requires:

$$\text{External Paid Demand (Fiat / USDC} \rightarrow \text{QTN Buyback \& Burn for Gas)} > \text{Validator / HSM / Bandwidth / Audit Opex}$$

Ordinary public DV TLS certificates are commoditized to zero price by Let's Encrypt. QuantumTrust's external revenue therefore comes from **three layered sources** plus a frictionless Web2 billing gateway:

1. **High-Frequency Machine Identity & Anti-Censorship PKI**: AI Agent credentials (`PQ-ICCSA`), multi-cloud mTLS, code signing, S/MIME, IoT, Web3 infrastructure.
2. **Universal On-Chain Post-Quantum Confidentiality (`sys::pq_vetkd`)**: Seedless Passkey vault recovery, timelock / MEV-resistant mempools, sealed-bid auctions, confidential AI weights & data marketplaces — workloads a centralized CA/KMS **cannot** credibly serve due to single-point decryption risk.
3. **CQRP Witness / Cosigning-as-a-Service**: Providing independent decentralized post-quantum MTC transparency mirroring and cosigning for external CAs.
4. **Protocol-Level Fiat / USDC Decoupling**: The on-chain protocol has **no fiat/USDC logic and no privileged `Sponsor` role**. External demand enters via two clean paths:
   - **Self-Serve (Crypto-Native)**: Users buy `QTN` with USDC on exchanges/DEXs and call `BurnQtnForGas` on-chain to mint `minted_gas`.
   - **Web2 Sponsor / Reseller (Off-Chain Billing)**: Any permissionless account may accept fiat/card/invoice off-chain, purchase `QTN`, and immediately call `BurnQtnForGas` for a customer (locking both `QTN` price and `mint_rate_uqtn` at order time) or sponsor ACME gateway calls via RFC 8555 EAB (`HS256`). Order cancellations, refunds, and chargeback controls live off-chain; for voluntary refunds, a user can send unused `minted_gas` back via one-hop `TransferGas` (landing in `sponsor.received_gas`, which the Sponsor consumes directly on its own transactions or EAB gateway orders).

### 2.2 Genesis Allocation, Smooth Exponential Emission & Five-Pool Split

In earlier PoW-hybrid designs, a PoW seal siphoned **40%** of block rewards to miners who neither ran HSMs, performed dACME domain validation, nor archived the MTC tree — creating pure structural sell pressure. QuantumTrust implements the **E-RoT (Equilibrium Root-of-Trust)** Service-Staked PoS-BFT model, removing direct fee splits so validators have zero incentive to self-spam or fabricate congestion:

- **Mainnet Reference Genesis Supply** (`MAINNET_GENESIS_SUPPLY_UQTN = 100,000,000 QTN`; devnet `QuantumTrustChain::new()` still starts at `0` for clean tests):

| Allocation | Share | Amount (`QTN`) | Constant & Vesting Notes |
| :--- | :---: | :---: | :--- |
| Ecosystem, dev grants & mirror cold-start | **35%** | `35,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 3_500` |
| Non-profit `QuantumTrust Authority` | **20%** | `20,000,000` | `GENESIS_ALLOC_FOUNDATION_BPS = 2_000` (Track A WebTrust/ETSI/CCADB governance) |
| Core contributors | **18%** | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1_800` (1y cliff + 4y linear) |
| Early infrastructure & strategic supporters | **15%** | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1_500` (1y cliff + 3y linear) |
| Initial liquidity | **7%** | `7,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 700` |
| `INSURANCE_POOL` day-one seed | **5%** | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500` (hits 5% reserve cap from day one) |

- **Smooth Exponential Emission (Zero Cliff Halvings, No Hard Cap — Dynamic "Burn vs Low Tail")**:
  - Replaces 2-year cliff halvings with deterministic pure-integer 30-day exponential decay (`2s/block`, `15,768,000` blocks/yr, `EMISSION_DECAY_STEP_BLOCKS = 1,296,000` blocks, `EMISSION_DECAY_STEP_MUL = 977_469_294 / 10^9`, half-life $T_{1/2} \approx 2.5$ years):
    $$R_{\text{base}}(h) = R_{\text{tail}} + \left\lfloor (R_{\text{init}} - R_{\text{tail}}) \cdot \left(\frac{977{,}469{,}294}{10^9}\right)^{\lfloor h / 1{,}296{,}000 \rfloor} \right\rfloor$$
  - `R_init = 1.50 QTN/block` (`1_500_000 uQTN`), perpetual tail floor **`R_tail = 0.25 QTN/block`** (`250_000 uQTN` = **`3.942M QTN/yr`**).
  - Exact block-level zero-burn baseline supply schedule (`S₀ = 100M QTN`):

| Year | Annual Base Emission | Year-End Total Supply (0 Burn) | Annual Inflation |
| :---: | :---: | :---: | :---: |
| Y1 | `+21.35M` | `121.35M` | `21.35%` |
| Y2 | `+17.14M` | `138.49M` | `14.12%` |
| Y3 | `+13.94M` | `152.43M` | `10.07%` |
| Y4 | `+11.52M` | `163.95M` | `7.56%` |
| Y5 | `+9.69M` | `173.64M` | `5.91%` |
| Y6 | `+8.30M` | `181.93M` | `4.78%` |
| Y8 | `+6.44M` | `195.61M` | `3.41%` |
| Y10 | `+5.38M` | `206.83M` | `2.67%` |
| Y15 | `+4.30M` | `229.91M` | `1.91%` |
| Y20 | `+4.03M` | `250.46M` | `1.64%` |

  - No artificial hard cap (preventing long-run security budget collapse); supply is dynamically bounded by **"burn vs low tail"**. Under high demand (`50M QTN/yr` burned, `α = 25%` recycling `12.50M` + `3.942M` tail = `16.442M` total operator payout), net supply change is **`-33.558M QTN/yr`** (strongly deflationary).

- **Demand-Elastic Burn Recycling (30-Day EMA, `α = 25%`)**:
  - `EmissionEmaState` updates once per 24h epoch (`EPOCH_BLOCKS = 43,200` blocks): $\text{EMA}_t = \lfloor (29 \cdot \text{EMA}_{t-1} + B_{\text{epoch}}) / 30 \rfloor$, where $B_{\text{epoch}}$ counts **only `gas_mint_burned_uqtn`** (excluding insurance overflow auto-burns).
  - Each block releases `burn_recycled_uqtn = floor(ema_daily_burned_uqtn × 2_500 / (10_000 × 43_200))` (`BURN_RECYCLE_BPS = 2_500`). Because **75% is permanently net-burned** and the remaining 25% is smoothed over 30 days across all five pools, self-dealing wash burns are strictly unprofitable.

- **Dual Conservation Invariants**:
  - `gas_mint_burned_uqtn = gas_minted × gas_mint_rate_uqtn` is **100% permanently burned**, with **zero reverse `Gas → QTN` redemption**.
  - `burned_uqtn = gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`.
  - `QTN` supply conservation: `Supply(h) = Supply(h - 1) + R_base(h) + burn_recycled_uqtn(h) - burned_uqtn(h)` (plus 50% of any slashing event).
  - `Gas` supply conservation: `TotalGas(h) = TotalGas(h - 1) + gas_minted(h) - gas_consumed(h) = Σ (a.minted_gas + a.received_gas)`.

- **Five-Pool Proof-of-Service Split (`35 / 40 / 15 / 7 / 3`)** (distributing `R_base(h) + burn_recycled_uqtn(h)`):
  - **35% — L1 PoS Validators & Multi-Vantage dACME Attestors** (block finality + global multi-ASN HTTP-01/DNS-01/CAA verification).
  - **40% — L2 Threshold / HSM Signer Pool** (Root/Issuing CA signing + `PQ-vetKD` share derivation).
  - **15% — MTC-CT Archive & Independent Mirror Cosigner Pool** (state availability, proofs, cosignatures).
  - **7% — Compliance & Audit Treasury (`TREASURY_POOL`)** (hard-capped at `TREASURY_POOL_MAX_BPS = 1_000` = `10%`; funds Track A WebTrust/ETSI audits and HSM operations).
  - **3% — PKI Misissuance Insurance Pool (`INSURANCE_POOL`)** (capped at `INSURANCE_POOL_CAP_BPS = 500` = **`5%` of total supply**; **excess is automatically permanently burned** as `insurance_overflow_burned_uqtn` and excluded from EMA recycling).

- **Slot-Based Emission & Reward Distribution**:
  - Block heights are **2 s wall-clock slots** (`height = max(prev + 1, slot(now))`; bursts may run at most 300 slots ahead, otherwise `BLOCK_RATE_LIMITED`). Each block pays `R_base` and burn recycling **for every elapsed slot** (capped at 1,800 slots = 1 h per block), so emission tracks time instead of request count and every block-denominated parameter (epochs, Gas windows, unbonding, MTC expiry) keeps its wall-clock meaning.
  - The 35% share is credited to `VALIDATOR_POOL` and distributed pro rata to `locked_bond + delegated` of every staker; the 40% share is credited to `SIGNER_POOL` and distributed pro rata to the bond of `is_l2_signer` accounts. Rounding remainders carry over, so `pool balance == Σ pending + carry` holds exactly; stakers withdraw with **`ClaimStakingRewards`** (`qtn-cli tx claim-rewards`).
  - Prototype limits: distribution is eager (`O(accounts)` per block; a large network needs lazy reward-index accumulators); L2 signers register on-chain via `RegisterL2Signer` (`MIN_L2_SIGNER_BOND_UQTN = 100 QTN`, 28-day cooldown), while hardware HSM attestation and automated pool disbursements remain mainnet tasks; dACME attestors are not rewarded separately; the archive / treasury / insurance pools accumulate without spending logic.

- **Risk-Symmetric Tiered Staking (No veToken Bribery)**:
  - Self-bonded (`locked_bond_uqtn`) and delegated (`delegated_uqtn`) stake secure consensus, Proof-of-Service payouts, and slashing collateral — **they do NOT mint free `Gas`**.
  - **L1 Validator / Delegation unbonding**: **14-day cooldown** (`UNBOND_COOLDOWN_BLOCKS = 604,800` blocks).
  - **L2 Threshold-HSM Signer unbonding**: accounts with `AccountState.is_l2_signer = true` (reference minimum bond `MIN_L2_SIGNER_BOND_UQTN = 100 QTN`) enforce a **28-day cooldown** (`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS = 1,209,600` blocks) to cover misissuance detection and forensic audits; subsequent undelegations use `max()` so an active 28-day lock can never be shortened.
  - **Operator Soft Cap & Anti-Bribery**: `OPERATOR_REWARD_CAP_BPS = 1_500` (`15%` soft per-operator cap); **veToken vote-escrow bribery is explicitly rejected** so public root-of-trust governance cannot be captured by mercenary liquidity.
  - **Slashing**: equivocation, unauthorized issuance, or malicious threshold shares slash bonded `QTN`: **50% permanently burned**, **50% credited to `INSURANCE_POOL`**.

### 2.3 Dual-Layer Zero-Oracle Pure-BME `Gas` & One-Hop Transfer

> **Semantic Definition**: QuantumTrust **`Gas`** is neither an Ethereum auctioned compute counter (`gas × gasPrice`) nor a fiat-pegged stablecoin. It is an **in-protocol prepaid, non-redeemable fuel balance** where **`1 Gas`** is strictly anchored to **1 unit of standard lightweight state / signing capacity**, avoiding both external fiat oracles and stablecoin regulatory exposure.

- **No Free Renewable Quotas**: Every on-chain transaction and gateway operation consumes prepaid `Gas`, giving strict Sybil neutrality automatically.
- **Unidirectional Burn + Symmetric One-Hop Transfer (`minted_gas` + `received_gas`)**:
  - `BurnQtnForGas { recipient, gas_amount, max_burn_uqtn }` permanently burns `QTN` into `recipient.minted_gas`; **reverse `Gas → QTN` conversion does not exist** (eliminating algorithmic-stablecoin death spirals).
  - Every `AccountId` shares identical rights (**zero privileged `Sponsor` role**) via two `u64` balances:
    - **`minted_gas`** (1-hop transferable): Credited directly by `BurnQtnForGas` (self or third-party). Spendable, or transferable **once** via `TransferGas { to, amount }`.
    - **`received_gas`** (0-hop, consume-only): Credited by `TransferGas`. **Cannot be re-transferred** (blocking AMM / DEX / CEX multi-hop secondary markets), while supporting voluntary **order refunds back to a Sponsor** and **account migrations**.
  - **Spend Priority**: All transactions and gateway settlements **consume `received_gas` first**, then `minted_gas`.
  - **Zero-Soft-Lock Bootstrap**: When `sender.total_gas() == 0`, `BurnQtnForGas` automatically mints and consumes the `1 Gas` execution fee inline (included in `max_burn_uqtn`), ensuring `QTN`-funded accounts can never get stuck at `0 Gas`.
- **Security-Aligned Signing-Capacity Cost Matrix** (per-block cap `MAX_BLOCK_GAS = 10,000 Gas`; incentivizes 7d short-lived certs and makes **revocation free**):

| Operation | `Gas` Cost | Notes |
| :--- | :---: | :--- |
| Light state (`TransferQtn`, `TransferGas`, `SetReserveGasRateVote`, Passkey rotate/revoke, register account, bond/delegate/unbond, `BurnQtnForGas`) | **`1`** | `BurnQtnForGas` inline-mints `1 Gas` fee when `sender.total_gas() == 0` |
| MTC 7-day short-lived registration (`RegisterMtcCert { shortlived: true }`) | **`2`** | Encourages Chrome CQRP short-lived automated rotation |
| MTC 90-day / `PQ-ICCSA` register or rotate (`RegisterMtcCert { shortlived: false }`) | **`5`** | Compact Merkle transparency log write |
| **Certificate / ACME / `PQ-ICCSA` revocation (`RevokeCert`)** | **`0`** | **Prepaid at issuance — never blocks emergency revocation even at `0 Gas`!** |
| `sys::pq_vetkd_derive` (`DeriveVetKdIdentityKey` / `CallAppVaultDerive` / `CallTimelockDerive`) | **`50`** | `9-of-13` `KoalaBear` STARK-bound Module-MP12 reusable identity-key extraction |
| `DeriveVetKdByKey` | **50** | Requires K₀ reservations. Failed orders cost 10 Gas per authorization with a 5 Gas minimum. |
| `9-of-13` Threshold X.509 7-day short-lived (`shortlived: true`) | **`80`** | `shortlived` ACME profile / on-chain issuance (`33%` discount vs 90d) |
| `9-of-13` Threshold X.509 90-day (`shortlived: false`) | **`120`** | Multi-vantage dACME quorum + `9-of-13` `ML-DSA-65` signature + prepaid revoke |

- **Dual-Layer Zero-Oracle Dynamic Rate Controller (`GasRateState`)** (100% deterministic integer arithmetic, zero floats, zero external fiat oracles):
  1. **Lower Floor `r_reserve` (`reserve_rate_uqtn`, prevents 35h cold-start floor collapse)**:
     - Genesis default `10,000 uQTN/Gas` (`0.01 QTN/Gas`), hard bounds `[100, 10_000_000] uQTN`.
     - Active validators (`effective_stake = locked_bond + delegated_in > 0`) submit **Passkey-signed `SetReserveGasRateVote { reserve_rate_uqtn }`** on-chain transactions. Votes aggregate via a **BFT stake-weighted 50% median** (resisting `< 1/3` Byzantine extreme outlier votes), applied once per 24h epoch (`43,200` blocks) clamped to **`±12.5%`**.
     - **Operator Workflow**: validators read `GET /chain/status` / `GET /chain/reserve-votes` and submit `SetReserveGasRateVote` (CLI: `qtn-cli tx set-reserve-rate --rate <QTN>`) — no SSH access or daemon restart. *Not yet supported:* platform passkeys (Face ID / Touch ID through WebAuthn). A WebAuthn authenticator signs `authenticatorData || SHA-256(clientDataJSON)`, not the `COSE_Sign1` transaction payload used here; a WebAuthn-assertion verification path is future work.
  2. **Upper Stock-Flow Dual-Pressure Layer (defeats exact-target silent hoarding)**:
     - Settles every `GAS_RATE_WINDOW_BLOCKS = 1,800` blocks (~1 hour); genesis `DEFAULT_TARGET_GAS_PER_WINDOW = 10,000 Gas/h` (`2×` per-window mint cap = `20,000 Gas`).
     - Adds an **unspent stock-pressure term** above overhang buffer `24 × C_target`:
       $$P_{\text{stock}} = \begin{cases} 0 & \text{if } \text{TotalGas} \le 24 \cdot C_{\text{target}} \\ \max\left(1, \left\lfloor \dfrac{\text{TotalGas} - 24 \cdot C_{\text{target}}}{8} \right\rfloor\right) & \text{if } \text{TotalGas} > 24 \cdot C_{\text{target}} \end{cases}$$
       $$D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$$
     - **$D_{\text{eff}} > C_{\text{target}}$**: raises `mint_rate_uqtn` by up to **`+12.5%`** per window. Even silent hoarding at exactly `G_mint == C_target` with zero consumption over 7 days drives `mint_rate_uqtn` up to `MAX_GAS_MINT_RATE_UQTN` (`10.0 QTN/Gas`, >30,000× cost amplification).
     - **$D_{\text{eff}} < C_{\text{target}}$**: lowers `mint_rate_uqtn` by up to **`-12.5%`** per window **only if** $\text{TotalGas} \le 24 \cdot C_{\text{target}}$, and **never below `reserve_rate_uqtn`**.
  3. **State-Root Commitment**: `block_state_root` (`QTN-BLOCK-STATE-ROOT-V8|`, see §4.1) commits to `total_gas_supply`, `gas_mint_rate_uqtn`, `reserve_rate_uqtn`, and the unified `state_root` (`QtnStateDb::root()`) alongside `block_mmb_root` and `ct_mmb_root`; `verify_finalized_block()` verifies `gas_mint_burned_uqtn == gas_minted × gas_mint_rate_uqtn`, `burned_uqtn == gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`, `gas_mint_rate_uqtn >= reserve_rate_uqtn`, and exact five-pool conservation.

---

## 3. Cryptographic Parameters & Security Estimates

Estimates below use the standard core-SVP BKZ primal uSVP / SIS methodology (`0.292b` classical, `0.265b` quantum):

| Subsystem | Ring / Modulus | Dimension `N` | Secret / Error | Dealers | Classical / Quantum Security | Status & Caveats |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **Threshold `ML-DSA-65`** (`dkg`/`stash`/`signer` + `crates/qtn-mpc`) | `q = 8,380,417` (`23-bit` NTT) | `K=6, L=5` (`1280`) | Exact `U[-4, 4]` (`σ = 2.58`) | `f + 1` (`5` or `6`) | **182.2b / 165.4b** MLWE (FIPS 204 L3) | `crates/qtn-mpc` provides both the `active` wire-authenticated reference worker engine (`signer_worker.rs`) and the hardware-accelerated 128-way bit-sliced `GF(2^128)` + 1-RTT PQ AEAD 16-slot engine (`~19.6%` single-slot / `~97%` bundle acceptance, `ExcludeSilent` retry; converging onto a single honest-majority malicious-secure bit-sliced engine before mainnet audit). |
| **Fast BFT Plane** (`fast_plane.rs`, Devnet only) | `Q_C = 2^52 - 4095` (`52-bit` NTT) | `K=L=10` (`2560`) | Exact `U[-4, 4]`, flood `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | Retained for single-host Devnet compat only; superseded in multi-host `crates/qtn-node` by Commonware `simplex` + independent attributable FIPS 204 `ML-DSA-65` votes over `~460 B` `SimplexHeader` + 58-query Proven Johnson-Bound (`131.85b`) two-layer asymmetric `43-of-64` Plonky3 `KoalaBear` `FinalityAggregateAir` landmark STARKs. |
| **Module-MP12 Offline `PQ-vetKD`** (`pq_vetkd.rs` + `mp12_mpc.rs` + `qtn-zk`) | `Q = 2^30 - 2^18 + 1` (`30-bit` NTT) | `k=6, m_0=12, m_1=30` (`sk=42` polys) | Trapdoor & IBE `U[-2, 2]`, active-secure oblivious `SampleG` (`sample_g_draws = 1`, `σ_G = 150`, `σ_pre = 150,000`, `β_sk = 1,125,000`), dense-ternary `tpk` `P(±1)=7/64` | Dynamic `t-of-n` (`NodeId > 20`) | **148.0b / 134.4b** MPK & FO-IBE · **188.3b / 170.9b** dense `RLWE-2048` `tpk` · **131.70b** Proven Johnson (`58` Q) / **134.12b** conj dispute STARK | **True Offline FO-IBE + Optimistic Extraction (Dispute-Only `58`-Q `112 × 4,096` `VetKdExtractShareAir`).** Senders encrypt offline in `~30 µs` (`ValidatedMpk`, `0` STARK, `0` RPC); receivers extract `sk_id` once (`0` happy-path STARKs, self-verified via `[A_0 | B] sk_id ≡ u_id (mod Q)` and norm bounds) and decrypt unlimited ciphertexts offline in `~34 µs`; `MPK = (rho_A, B)` stays bit-identical across reshares. |
| **Passkey Auth (`cose2`)** | `COSE -7` (`ES256` P-256) + `COSE -49` (`ML-DSA-65`, **RFC 9964**) | — | OS CSPRNG | — | Real NIST P-256 (classical) + FIPS 204 L3 (PQ) | Irreversible `pq_lock` disables `COSE -7` for **ALL** state-mutating transactions once enabled. ML-DSA signatures use context `webauthn-cose-49-mldsa65-rfc9964` (interoperability with generic COSE ML-DSA verifiers to be confirmed); WebAuthn assertions are not accepted yet (§2.3). |

### 3.1 Trust Model as Implemented

Read this before relying on the threshold claims above:

- **Threshold execution.** `qtn-core --serve --dev-single-host-direct-sign --dev` runs the development simulator (requiring `--dev`). Simplex processes typed orders, attempts and receipts. The [Simplex threshold protocol notes](threshold-protocol-21.md) distinguish the isolated MPC reference modules from the daemon capabilities. Each caller may have one pending vetKD derivation. Selected holders exchange masked data over an authenticated Mesh. The slot index resets per epoch while the master use index continues across rotations. Each finalized attempt consumes 10 of the prepaid 50 Gas. Unissued cancellations remain outside the CRL. Active revocations are included by snapshot height. Holders verify the same-root proof bundle from `/rpc/threshold/proofs/{slot}/{call_id}` independently. Only a dedicated grant can authorize self-testing under an inactive key. The signer rejects a proof source that cannot provide complete same-root paths and retries within a bounded challenge.
- **Estimates & external audits.** All Core-SVP MLWE estimates, `PQ-vetKD` flooding margins, and Plonky3 STARK soundness bounds are verified reproducibly via `python3 -B scripts/verify_lattice_security.py` (with `--emit-sage` export for upstream `malb/lattice-estimator`). Independent third-party cryptographic audits and FIPS 140-3 Level 3 HSM / CCADB compliance remain mandatory mainnet prerequisites.

---

## 4. Wire Formats: CBOR (`cbor2`) & COSE (`cose2`)

- **P2P Replica TCP RPC (`crates/qtn-core/src/p2p_node.rs`)**: Encoded as compact **RFC 8949 binary CBOR** (`cbor2::to_vec`) wrapped in **RFC 9052 / RFC 9964 `COSE_Sign1`** (`alg = -49` `ML-DSA-65`, `external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`). Replayed `rpc_nonce`s and unauthenticated callers are rejected.
- **Passkey Credentials & Transactions (`crates/qtn-core/src/chain_kernel.rs`)**: Credentials export/import canonical **`COSE_Key`** CBOR (`kty = 2 / EC2 / P-256` for `-7`; `kty = 7 / AKP` for `-49` per RFC 9964). Every transaction signature is a verified **`COSE_Sign1`** covering the complete, length-prefixed transaction digest and `external_aad = (chain_id, sender, nonce)`.
- **IETF PLANTS MTC Checkpoints & Tiles (`crates/qtn-core/src/mtc_plants/` & `crates/qtn-node/src/mtc_tiled_store.rs`)**: Canonical RFC 8949 CBOR `MtcCheckpoint`, `C2SP mtc-tlog` `checkpoint`/`landmarks`, and `8,192 B` immutable height-8 tiles.

### 4.1 Blocks, Light Clients & Deterministic Replay (`RFC-002`)

- **State root** (`QTN-BLOCK-STATE-ROOT-V8|`): chain id, height, block timestamp, parent hash, unified `state_root` (`QtnStateDb::root()` over 17 `QTN-STATE-V8|<NS>|` namespaces), `block_mmb_root`, `ct_mmb_root` (dual-track IETF PLANTS height-8 tiled logs), transaction / pending-syscall / receipt roots, total supply, cumulative burn, Gas supply, mint and reserve rates, refunded Gas, emission slots (`wall_slot_emission_slots`, `0..=1,800`), the system-operations root, `block_entropy` (`FastBeacon`), and the per-block accounting root (`QTN-BLOCK-ACCOUNTING-V8|`, committing `pos_seal.randao_reveal` & `next_randao_commit`). Light clients also check strictly increasing heights, monotonic timestamps, bounded `emission_slots <= 1,800` (1 h cap, `0` on same-slot burst blocks), refunds = `SyscallFailed` / `Expired` receipts, and that the transaction / system-operation roots match the block body.
- **Unified state tree & `QtnStateDb` ([RFC-002](storage-architecture-rfc.md))**: replaces the legacy `merkle.rs` `accounts_root` with a single 17-namespace keyspace (`GLOBAL`, `ACCT`, `DELEG`, `RVOTE`, `CERT`, `IDENT`, `DACME`, `SIGNER`, `COMM`, `SLASH`, `REWARD`, `SYSCALL`, `RECEIPT`, `SYSOP`, `THIST`, `BBUF`, `BEACON`) hashed as `Sha256("QTN-STATE-V8|<NS>|" || canonical_id)` over `partitioned::p64k`, supporting both active `KeyValueProof` (`Inclusion`) and non-existence `ExclusionProof`.
- **Light clients**: `GET /chain/account/{id}/proof` (and multi-host `GET /rpc/account/{id}/proof`, `GET /rpc/cert/{smt_key_hex}/proof`, `GET /rpc/randomness/*`) returns the account/cert/beacon state, its inclusion or exclusion proof, the latest block's header fields and its finality signature; `qtn-cli verify account-proof --consensus-pk-digest <hex>` (and `qtn-cli beacon verify` / `verify timestamp-token`) checks leaf → `state_root` → `QTN-BLOCK-STATE-ROOT-V8|` → signature.
- **No off-block state changes**: gateway and Simplex threshold actions that are not direct user-signed transactions — all **17 typed `SystemOp` variants** (`FaucetCredit`, `RegisterAccount`, `SeedSponsorAccount`, `MintGasByBurn`, `UpsertCertRecord`, `AppendMtcLogEntry`, `RevokeCertRecord`, `SetCertOwner`, `BindIdentity`, `SupersedeIdentity`, `RotateCredential`, `SlashValidator`, `SubmitBeaconSeed`, `AnchorTimestampDigest`, `ArchivePublicTimelockKey`, `Threshold`, and `EnqueueGatewayOrder`) — are journaled and sealed into blocks (`system_ops_root`); a gateway fee and its operations settle atomically in one block.
- A certified validator pays `50 Gas` for a signed `SubmitBeaconSeed` fallback. Proposer system operations are free. Any authenticated account can repeat a TSA POST to retrieve the first anchor at no extra cost.
- **Replay**: blocks carry their full transactions, system operations, gateway fee and proposer entropy; `QuantumTrustChain::replay_block` re-executes a block from its parent state with the recorded height, timestamp, entropy and syscall receipts and requires an identical block. Limits: the replayer needs the same genesis configuration (CA identities, attestor keys); full bodies are kept only for the last 128 blocks (summaries for 65,536) and there is no body export / archive format yet; system operations are authorized by the operator, not by user signatures.

---

## 5. Honest Prototype Boundaries & Mainnet Roadmap

Local workers use canonical CBOR. See the [holder interface](api-reference.md#63-local-holder-interface) for the five integer keys of `IssuerJob` and the order and decision fields of `CancelVetKd`. Optional stored transcript key 8 carries the rotation threshold. The 20-bit QSSU metadata combines the low version nibble with a 16-bit recipient.

| Component | Current Multi-Host Testnet & Simulator State | Mainnet Prerequisite |
| :--- | :--- | :--- |
| **BFT Consensus Engine** | Multi-host `qtn-validator` over Commonware `simplex` + attributable FIPS 204 `ML-DSA-65` votes (plus in-process `FastConsensusPlane` in `qtn-core --serve --dev-single-host-direct-sign --dev`) | Cross-region WAN incentivized testnet soak + external consensus audit |
| **DKG & Threshold Signing** | `crates/qtn-mpc` Profile P2 dealerless DKG, hardware `GF(2^128)` SPDZ MACs, unbiased 20-bit FIPS 204 16-slot nonces (`~97%` bundle acceptance) & isolated per-replica vaults (`0` rejected-`z` leakage) | Full distributed preprocessing soak & external third-party cryptographic audit |
| **Transport Confidentiality** | `X25519 + FIPS 203 ML-KEM-768 + ML-DSA-65` PQ-hybrid P2P transport in `qtn-node` & `1-RTT` mutual PQ AEAD in `qtn-mpc` | External protocol review & hardware key-store integration |
| **Persistence & Tombstones** | Four-pillar `QtnStorageEngine` (`p64k` QMDB + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore` + height-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore`) & `128 B` `fixed::Journal` WAL (schema and vault versions reset to `1` at public testnet launch) | Hardware HSM monotonic counters & exhaustive physical power-cut testing |
| **MTC Tree Structure** | `draft-ietf-plants-merkle-tree-certs` height-8 (`8,192 B` tile) `C2SP mtc-tlog` dual-track append-only logs (`Track A log 1..=32768`, `Track B log 32769..=65535`) + Standalone & 0-sig Landmark-Relative X.509 MTCs | External browser interoperability & CCADB / Chrome CQRP root-store audit |
| **dACME Domain Validation** | Public-DNS `HTTP-01` by default (private-IP SSRF blocked; loopback only with `--dev`) + hardened `dns-01` (wildcards, TC→TCP, CNAME) + RFC 8659 `CAA` via one resolver; the replica daemons double as attestors under their own per-name quorum (`9` of `13`), separate from the ICA signers | L1 validators attesting from independent ASNs: multi-vantage DNS / HTTP / CAA corroboration and `TLS-ALPN-01` |
| **Block Replay & Archival** | `replay_block` over retained full blocks (last 128 in `qtn-core`; persistent `zstd` `BlockArchive` in `qtn-node`) | Multi-operator archival mirrors & external audit tooling |
| **Gateway System Operations** | Operator-authorized `SystemOp`s sealed into blocks (faucet / welcome grant are devnet-only and off by default) | Every state change as a user- or validator-signed transaction; no operator-minted QTN |
| **L2 Signer Tier** | On-chain `RegisterL2Signer` & Plonky3 `KoalaBear` ZK-VSR resharing (`qtn-node` / `qtn-zk`) | Certified HSM attestation & mainnet operational governance |
| **WebAuthn Passkeys** | Raw `COSE_Sign1` over the transaction digest (CLI / SDK keys) | WebAuthn assertion verification (`authenticatorData` + `clientDataJSON`) for platform passkeys |
| **Reusable-Key Offline IBE** | Module-MP12 true offline FO-IBE (`ValidatedMpk` `~30 µs` encrypt / `~34 µs` decrypt) + private distributed `SampleG` + dense-ternary `RLWE-2048` `tpk` + optimistic 0-STARK derive (dispute-only `112 × 4,096` `VetKdExtractShareAir`) + Schur-complement trapdoor DKG/reshare | External third-party cryptographic audit sign-off & programmable access policies |
| **HSM Custody & Audit** | Software prototype (`fips_140_3_l3_hsm_attested = false`) | PKCS#11 / FIPS 140-3 Level 3 HSMs + independent cryptographic & WebTrust / ETSI audits |
