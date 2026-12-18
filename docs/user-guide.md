# QuantumTrust Network User & Developer Guide

**[English](user-guide.md) | [简体中文](user-guide.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

> **Development Prototype & Security Boundary**
> This repository ships both the **single-host persistent ACME simulator** (`qtn-core --serve --dev-single-host-direct-sign --dev`) and the **multi-process Commonware BFT & threshold stack** (`qtn-validator`, `qtn-signer`, `qtn-gateway`), alongside the zero-runtime-dependency `qtn-cli` tool covering unified 16-byte `AccountId`, ACME v2 (`ML-DSA-65` + `ES256`), dual-track IETF PLANTS Merkle Tree Certificates (`MTC`), Track B `PQ-ICCSA` / `mTLS`, Module-MP12 offline `PQ-vetKD`, and light-client state proofs.
> **It is an unaudited development prototype: never use it as a production TLS trust anchor or to hold real funds.** In single-host simulator mode, all devnet keys derive deterministically from `genesis_seed`; internal storage/wire/vault version headers evolve during development and will reset to `1` at public testnet launch. See [§7.3 Three-Tier Maturity Status & Mainnet Roadmap](#73-three-tier-maturity-status--mainnet-roadmap).

---

**PQ-vetKD options**  Use a pinned MPK file and chain ID. Pass `--envelope` on both `vetkd encrypt` and `vetkd decrypt` for explicit-key CBOR. Encryption requires a typed scope. Only `--public-pulse` opts in to rounding a UTC lock up to 600 seconds. For UTC files, use `timelock-encrypt` with `--envelope` or `--master-key-id <64hex>`. `timelock-decrypt` detects the format. Envelopes require a pinned local `--mpk`. See [availability](pq-vetkd.md).

## Contents

1. [5-Minute Quickstart](#1-5-minute-quickstart)
2. [Core Concepts & Economics](#2-core-concepts--economics)
3. [Running a Node & HTTPS Reverse Proxy](#3-running-a-node--https-reverse-proxy)
4. [ACME v2 Certificate Automation](#4-acme-v2-certificate-automation)
5. [Track B Developer Workflows (Agents, mTLS, MTC, PQ-vetKD, Light Clients)](#5-track-b-developer-workflows-agents-mtls-mtc-pq-vetkd-light-clients)
6. [`qtn-cli` & Passkey Account Reference](#6-qtn-cli--passkey-account-reference)
7. [Persistence, Monitoring & Prototype Boundaries](#7-persistence-monitoring--prototype-boundaries)

---

## 1. 5-Minute Quickstart

### 1.1 Prerequisites

- **Rust toolchain**: standard `rustc` / `cargo` (Rust 2021 edition)
- **External Python verification (optional)**: Python 3.10+ with `cryptography>=50.0` (bundling **OpenSSL 4.1+** with `ML-DSA-65` support)

### 1.2 Build & Verify (16 GB RAM Safe Workflow)

> **Workstation RAM Note**: Serialize `cargo` commands (`CARGO_BUILD_JOBS=1`) and avoid running unfiltered `cargo test --workspace` on 16 GB development laptops; reserve full multi-process stress suites for high-memory CI hosts and use `scripts/accept_threshold_light.py` or targeted `-- --test-threads=1` filters locally.

```bash
git clone https://github.com/quantumtrust-network/qtn.git
cd qtn

# 1. Fast workspace compile gate & build all 5 workspace binaries
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 cargo check --workspace --all-targets
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_BUILD_JOBS=1 cargo build --release --workspace --bins

# 2. (Optional) Run reproducible lattice/STARK security checks & lightweight threshold acceptance
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/accept_threshold_light.py

# 3. (Optional) Export sample certificates & MTC artifacts to certs_out/ and verify with OpenSSL 4.1+ & 16-stage ACME E2E
./target/release/qtn-core
pip install "cryptography>=50.0"
python3 -B scripts/verify_openssl.py
python3 -B scripts/e2e_acme_client.py
```

The build produces five standalone executables:
- `./target/release/qtn-core` — single-host PoS-BFT simulator, ACME v2 / C2SP MTC gateway, Chain RPC, and isolated local replica cluster
- `./target/release/qtn-validator` — multi-host Commonware `simplex` L1 BFT validator with four-pillar `QtnStorageEngine`
- `./target/release/qtn-signer` — isolated L2 threshold `ML-DSA-65` & `PQ-vetKD` signer (`--init-vault`, `--ceremony`, `--endorse-genesis`, `--worker`). Reprovision prior development vaults and state snapshots on upgrade. Never transplant an old WAL into a new vault.
- `./target/release/qtn-gateway` — stateless horizontal HTTP / RPC / C2SP tile edge proxy
- `./target/release/qtn-cli` — zero-runtime-dependency user & developer CLI (strictly zero `commonware-*` dependencies)

### 1.3 Run a Persistent Local Devnet

In a first terminal, start a persistent node in **local-only** development mode (`--dev` enables loopback HTTP-01, the faucet, the welcome grant and the publicly known devnet EAB key; never use it on a network-reachable node):

```bash
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev \
  --bind 127.0.0.1:18880 \
  --http01-port 18881 \
  --data-dir ./my-qtn-devnet
```

In a second terminal, use `qtn-cli` to create post-quantum keys, fund, stake and transfer (over compact binary CBOR):

```bash
# Generate two FIPS 204 ML-DSA-65 (COSE -49, RFC 9964) Passkey keys
./target/release/qtn-cli keygen --alg mldsa65 --out ./alice.json
./target/release/qtn-cli keygen --alg mldsa65 --out ./bob.json

# Register & fund through the Devnet faucet (a COSE_Sign1 proof of possession is attached; irreversible pq_lock enabled)
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli faucet --key ./bob.json   --liquid 1  --bond 10 --pq-lock

# Burn QTN one-way to mint 200 Gas (at a 0 Gas balance the 1 Gas tx fee is minted inline: no soft-lock)
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor

# Bond 10 more QTN (secures PoS consensus and earns a pro-rata share of the validator pool; no free Gas)
./target/release/qtn-cli tx bond --key ./alice.json --amount 10 --cbor

# Send Bob 5 QTN (RFC 8949 canonical CBOR + RFC 9052 COSE_Sign1)
BOB_ID=$(python3 -c 'import json; print(json.load(open("bob.json"))["account_id"])')
./target/release/qtn-cli tx transfer --key ./alice.json --to "$BOB_ID" --amount 5 --cbor

# Inspect balances (incl. pendingStakingRewards), nonce and network status, then claim staking rewards
./target/release/qtn-cli account --key ./alice.json
./target/release/qtn-cli status
./target/release/qtn-cli tx claim-rewards --key ./alice.json --cbor

# Verify Alice's balance as a light client: account leaf -> Merkle path -> state root -> 43-of-64 finality signature
ALICE_ID=$(python3 -c 'import json; print(json.load(open("alice.json"))["account_id"])')
./target/release/qtn-cli verify account-proof --id "$ALICE_ID"
```

Stop the node with `Ctrl+C` and **restart it with the same `--data-dir ./my-qtn-devnet`**: the Root CA, balances, staking reward ledger, wall-clock slot clock, issued certificates, CRLs, MTC window id, the pending system-op journal and the per-replica WAL anti-replay tombstones are all restored.

---

## 2. Core Concepts & Economics

### 2.1 Dual-Root Architecture

| Track                                    | Use cases                                                                                                                  | Typical profiles                                                                    |       Browser root store?       |
| :--------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------- | :-----------------------------: |
| **Track A (public WebPKI-compliant root)** | Public browser-facing HTTPS (aligned with Chrome 2027 CQRP and the CA/B BRs)                                               | `tls-server` (90 days, pure `serverAuth`), `shortlived` (7 days, pure `serverAuth`) |  Yes (mainnet needs CCADB approval)  |
| **Track B (native sovereign root)**       | **Usable today**: AI Agent identity (`PQ-ICCSA`), zero-trust microservice mTLS (SPIFFE), `dMsg` encrypted messaging, IoT, Web3 RPC | `tls-client` (pure `clientAuth`), `mtls` (dual EKU + `uri` SANs), `PQ-ICCSA`        | No (offline verification via MTC / SDK) |

### 2.2 E-RoT PoS-BFT & Dual-Layer Pure-BME `Gas`

QuantumTrust has no PoW mining. It uses **E-RoT (Equilibrium Root-of-Trust) service-staked PoS-BFT with pure BME (burn-and-mint equilibrium) `Gas`** (mainnet reference genesis supply `100M QTN`; see [Blueprint §2](blueprint.md)):
- **Wall-clock slot heights**: a block height is a 2-second wall-clock slot number (idle periods skip heights; bursts may run at most 300 slots ahead of the wall clock, otherwise `BLOCK_RATE_LIMITED`). The 24h epoch, the 1h Gas window, the 14/28-day unbonding periods and certificate expiry heights therefore have real time meaning.
- **Smooth exponential emission plus 30-day EMA burn recycling (no fixed hard cap)**: no halving cliffs. Emission decays from `1.50 QTN/block` in 30-day steps ($T_{1/2} \approx 2.5$ years) to a perpetual **`0.25 QTN/block`** tail (`3.942M QTN/year`), **paid per elapsed slot** (at most 1 hour of catch-up per block). In addition, **`α = 25%` × the 30-day EMA of daily burns** is recycled into the security budget (**75% is a permanent net burn**, so self-dealing wash traffic is never profitable). Long-run supply is bounded by burns against the low tail.
- **Five-pool Proof-of-Service split (`R_base(h) + burn_recycled(h)`, zero direct fee sharing)**:
  - `35%` → `VALIDATOR_POOL`, credited pro rata to each account's `self-bond + delegated-out stake`
  - `40%` → `SIGNER_POOL`, credited pro rata to the self-bond of L2 threshold / HSM signers (`is_l2_signer = true`)
  - `15%` → MTC-CT archive & independent mirror co-signing pool
  - `7%` → compliance & audit treasury (`TREASURY_POOL`, hard cap `10%`, for Track A WebTrust/ETSI audits and HSMs)
  - `3%` → PKI mis-issuance insurance pool (`INSURANCE_POOL`, capped at **`5%`** of total supply; **overflow is burned automatically** and excluded from the EMA)
  - Rewards are withdrawn with `tx claim-rewards` (`ClaimStakingRewards`); each reward pool balance always equals its total pending rewards plus a rounding carry. L2 signers register on-chain via `RegisterL2Signer`, while automated disbursements from the archive / treasury / insurance pools remain mainnet tasks.
- **Risk-symmetric tiered staking and slashing (no veToken vote buying)**: self-bond (`bond`) and delegation (`delegate`) only secure PoS consensus and earn rewards; **they never grant free `Gas`**. L1 validator / delegation unbonding takes **14 days** (`UNBOND_COOLDOWN_MS`, enforced against physical BFT wall-clock `unbond_unlock_unix_ms`, or `604,800` slots on clockless test snapshots); L2 threshold-HSM signers (`is_l2_signer = true`) take **28 days**. Slashed stake is split `50%` permanently burned + `50%` into the `INSURANCE_POOL`.

#### Signing-capacity-anchored single-hop `Gas` & dual-layer oracle-free rates

- **Equal accounts, one-way, single hop (`minted_gas` + `received_gas`)**:
  - The protocol **knows nothing about fiat / USDC and has no privileged on-chain sponsor role**. Users can buy `QTN` with USDC on an exchange and mint Gas themselves, or pay any third-party sponsor in fiat off-chain.
  - `tx burn-gas` (`BurnQtnForGas`) **permanently burns 100% of the `QTN`** and mints into the target account's **`minted_gas`** (`--to <22-b64url>` mints for someone else). Reverse `Gas → QTN` redemption is forbidden forever.
  - `tx transfer-gas` (`TransferGas`) moves **`minted_gas` exactly one hop** into the recipient's **`received_gas`** (consume-only, never transferable again, which rules out multi-hop DEX/CEX secondary markets). On a negotiated refund the user can transfer unused `minted_gas` back to the sponsor (landing in `sponsor.received_gas`, consumed first by the sponsor itself or its EAB gateway); a user changing accounts can migrate it the same way.
  - **Spending order**: every operation **consumes `received_gas` first**, then `minted_gas`.
- **Zero-balance soft-lock protection**: at `totalGas == 0`, `tx burn-gas` mints and consumes one extra `1 Gas` inline as its own tx fee.
- **Dual-layer dynamic rate (no fiat oracle)**:
  - **Lower layer, reserve rate `r_reserve`**: validators (effective stake `> 0`) vote with the Passkey-signed `SetReserveGasRateVote` transaction (`tx set-reserve-rate`). Each 24h epoch (`43,200` blocks) the **stake-weighted BFT 50% median** is applied, clamped to **`±12.5%`** (genesis `0.01 QTN/Gas`), which prevents a cold-start collapse. Operators read `/chain/status` and `/chain/reserve-votes` and submit the transaction directly; no SSH or node restart is needed (browser platform Passkeys / WebAuthn are not supported yet, see the note in [§6](#6-qtn-cli--passkey-account-reference)).
  - **Upper layer, stock-flow pressure**: every `1,800` blocks (≈ 1 hour) the mint rate tracks $D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$ against the genesis target capacity of `10,000 Gas/h` (at most **`±12.5%`** per window; mint cap **`2×` = `20,000 Gas`**; bounds `[0.0001, 10.0] QTN/Gas` and never below `r_reserve`). When unconsumed network `Gas` exceeds `24×` the target capacity, downward moves are frozen and stock pressure is added, so silent hoarding just under the threshold does not pay.

| Operation                                                                                                              | `Gas` cost | At the genesis rate (`0.01 QTN/Gas`) |
| :--------------------------------------------------------------------------------------------------------------------- | :--------: | :----------------------------------: |
| Light transactions (transfer, `burn-gas`, `transfer-gas`, `set-reserve-rate`, bond, delegate, claim rewards, rotate/revoke keys, open accounts, set guardian) |   **`1`**  |              `0.01 QTN`              |
| 7-day short-lived MTC registration (`shortlived: true`)                                                                 |   **`2`**  |              `0.02 QTN`              |
| 90-day MTC / `PQ-ICCSA` registration & rotation / PQ TSA timestamp (`POST /pki/tsa/timestamp`)                           |   **`5`**  |              `0.05 QTN`              |
| **Certificate / ACME / `PQ-ICCSA` revocation (prepaid at issuance; emergency revocation is never blocked)**              |   **`0`**  |              `0.00 QTN`              |
| `PQ-vetKD` threshold secret-key derivation                                                                              |  **`50`**  |              `0.50 QTN`              |
| `9-of-13` threshold X.509 7-day short-lived certificate (`shortlived` profile)                                          |  **`80`**  |              `0.80 QTN`              |
| `9-of-13` threshold X.509 90-day certificate (`tls-server` / `tls-client` / `mtls`)                                     | **`120`**  |              `1.20 QTN`              |

- **Web2 zero-holding mode (EAB sponsor)**: add `externalAccountBinding` (HS256) to `/acme/new-account` and all `Gas` is charged to the sponsor account, or minted on demand by burning its `QTN` (**100% permanent burn**); the end operator never needs to hold `QTN`.

### 2.3 Irreversible Quantum Ratchet (`pq_lock`) & Lockout Guards

- An account may first register a classical **`ES256` (NIST P-256, `COSE -7`)** key for compatibility with existing devices and ACME clients.
- After adding an **`ML-DSA-65` (`COSE -49`, RFC 9964)** key and enabling `pq_lock = true`, classical `ES256` is **permanently rejected** for **every** state-changing operation (transfers, unbonding, issuance, rotation, adding new classical keys).
- **Credential guards**:
  - An existing credential id is **never overwritten**, the same public key can not be bound twice, and an account holds at most 16 credentials; ACME `keyChange` goes through the same guards as on-chain transactions;
  - `RevokePasskey` refuses to remove an account's **last credential**, and under `pq_lock = true` its **last `ML-DSA-65` credential**;
  - the credential invariants are re-checked after every transaction;
  - before enabling `pq_lock`, add at least two post-quantum hardware keys and bind a guardian account with `tx set-guardian`.

### 2.4 Blocks, System Ops & Replayability

- Each live block carries reconstructible user transactions plus the **17 typed `SystemOp` variants** (faucet, ACME account opening and welcome burn, EAB sponsor seeding, `AppendMtcLogEntry` height-8 tiled MTC log appends, certificate registry records, certificate ownership, identity bindings and superseding, revocations, `keyChange`, validator slashing, `SubmitBeaconSeed` encrypted validator randomness seeds, `AnchorTimestampDigest` PQ TSA anchors, `ArchivePublicTimelockKey` public UTC timelock keys, plus Simplex `Threshold` commands and `EnqueueGatewayOrder` orders). All are committed under the block state root (`QTN-BLOCK-STATE-ROOT-V8|`); the gateway never mutates the ledger outside of blocks.
- A certified validator pays `50 Gas` for a signed `SubmitBeaconSeed` fallback. Proposer system operations are free. Any authenticated account can repeat a TSA POST to retrieve the first anchor at no extra cost.
- `GET /chain/blocks` lists each block's system-op kinds in `system_op_kinds`; `GET /chain/block/{h}` returns the full block body while the block is still retained in memory (the latest 128 blocks).
- `QuantumTrustChain::replay_block` re-executes blocks from the parent state and requires identical results. System ops are still authorized by the operator (they are not user-signed), and the replaying party needs the same genesis configuration.

---

## 3. Running a Node & HTTPS Reverse Proxy

### 3.1 `qtn-core --serve` Flags

The single-host simulator requires **both** `--dev-single-host-direct-sign` and `--dev` (`X-02`, acknowledging that all single-host Root/ICA & `PQ-vetKD` keys derive from `genesis_seed`). Start with an empty directory. The [multi-process guide](threshold-protocol-21.md) covers `--genesis`, signer status (`Argon2id` vault unlocked via `0600` `--passphrase-file`) and how to submit and query asynchronous orders. Use `--dev --genesis <file>` only for a signed loopback test network with 4–63 validators. Public genesis still requires 64. A failed vetKD order refunds 50 Gas minus 10 per finalized attempt. Use `--ceremony` with a locally checked plan. Verify the digest before `--endorse-genesis`. Reserve `--worker` for a trusted local supervisor. Wait for the relevant slot to pass its test before sending a business request. Use the local `Sweep` job on idle holders to reclaim expired allocations.

The defaults are the **secure configuration**: public-DNS HTTP-01 (with SSRF blocking), CAA checking, no faucet, no welcome grant and no EAB keys.

| Flag                         | Default                      | Description                                                                                                 |
| :--------------------------- | :--------------------------- | :---------------------------------------------------------------------------------------------------------- |
| `--bind <IP:PORT>`           | `127.0.0.1:18880`            | Node HTTP listen address                                                                                    |
| `--public-url <URL>`         | `http://<bind>`              | External base URL behind a reverse proxy (checked against the ACME JWS `url`; used for certificate AIA/CDP) |
| `--dns-resolver <IP:PORT>`   | In public mode, the first `/etc/resolv.conf` nameserver is used for CAA | Enables RFC 8555 `dns-01` TXT lookups and RFC 8659 CAA checks (e.g. `1.1.1.1:53`) and unlocks wildcard `*.example.com`; answers are checked for source address and question section, with TCP fallback on truncation |
| `--data-dir <PATH>`          | in-memory                    | Atomic CBOR persistence (`state.cbor`, `devnet_keys.cbor`, `vaults/{root,ica,mirrors}/`, `wal/replica-*.wal`) |
| `--sponsor-eab <KID:SECRET>` | none                         | Registers an HS256 sponsor EAB key (repeatable)                                                             |
| `--operator-token <TOKEN>`   | none (disabled unless `--dev`) | Operator bearer token (`Authorization: Bearer <TOKEN>`) gating administrative `POST /pki/mtc/advance-landmark` (`401`/`403` otherwise) |
| `--mtc-landmark-interval-secs <SECS>` | `0` (disabled)      | Optional background periodic landmark advancement interval in seconds                                       |
| `--dev`                      | off                          | **Local development only**: same as `--loopback-http01 --enable-faucet --auto-fund --devnet-sponsor`        |
| `--loopback-http01`          | off                          | Validates HTTP-01 for **any domain** against `127.0.0.1:<http01-port>` (local testing only)                 |
| `--http01-port <PORT>`       | `18881`                      | Loopback HTTP-01 test port                                                                                  |
| `--enable-faucet`            | off                          | Enables the unauthenticated `POST /chain/faucet`                                                            |
| `--auto-fund`                | off                          | Welcome grant for new non-EAB ACME accounts (50 QTN + 1,000 Gas)                                            |
| `--devnet-sponsor`           | off                          | Registers the publicly known `devnet-sponsor-1` EAB key (`qtn-devnet-sponsor-hmac-secret-v4`, prefunded with `10,000 QTN` at genesis) |

> `--public-http01`, `--strict-billing` and `--no-faucet` are still accepted for old scripts but are now the default behavior (no-ops). At startup the node prints a prominent warning listing every insecure development option that is enabled.

### 3.2 HTTPS Reverse Proxy (Caddy Example)

Use this HTTPS configuration for isolated integration tests. Restrict access to the reverse proxy and keep development signing keys away from public services.

```bash
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev \
  --public-http01 --no-faucet --strict-billing \
  --bind 127.0.0.1:18880 \
  --public-url https://acme.example.org \
  --dns-resolver 1.1.1.1:53 \
  --data-dir /var/lib/qtn-devnet \
  --sponsor-eab "partner-1:<strong random secret>"
```

The matching `Caddyfile`:

```caddyfile
acme.example.org {
    reverse_proxy 127.0.0.1:18880
}
```

---

## 4. ACME v2 Certificate Automation

### 4.1 Algorithms & Client Compatibility

| Item                    | Supported                                                                                                                                        | Notes                                                                                                                                        |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------- |
| **ACME account JWS**    | `ML-DSA-65` (RFC 9964 `kty: AKP`), **`ES256` (NIST P-256 `kty: EC`)**                                                                            | Works with standard `ES256` ACME clients (Certbot / Caddy / Lego, ...); an `ES256` account can upgrade to `ML-DSA-65` and enable `pqLock` with `POST /acme/key-change` |
| **CSR key algorithm**   | `ML-DSA-65` (RFC 9881 OID `2.16.840.1.101.3.4.3.18`, parameters absent)                                                                          | Generate `ML-DSA-65` PKCS#10 CSRs with OpenSSL 4.1+ / `cryptography>=50.0`                                                                   |
| **Challenge types**     | `http-01`, `dns-01` (incl. wildcard `*.example.com`)                                                                                             | Wildcards are `dns-01` only; `http-01` is validated by the replicas in parallel and needs an **overlapping quorum ≥ 9/13 across all SANs**   |
| **CAA (RFC 8659)**      | `issue` / `issuewild`, CNAME chains, the critical flag                                                                                           | The issuer domain is `quantumtrust.network`; checked before the challenge, and finalize requires a result no older than 8 hours (BR §3.2.2.8) |
| **External account binding (EAB)** | `HS256` (RFC 8555 §7.3.4)                                                                                                             | Once bound, the sponsor account pays and burns `QTN` automatically                                                                           |
| **X.509 & MTC extensions** | 126-bit random X.509 serials (or deterministic `(log_number << 48) \| index` MTC serials), strict EKU isolation, **CDP** (X.509 leaf → `/pki/crl.pem`, ICA → root-signed `/pki/root-crl.pem`; MTC revocations → CA-signed `/pki/mtc/{track}/cosigners.json`), **AIA `caIssuers`** (`/pki/ica.pem`), MTC CA log-prefix discovery (`1.3.6.1.4.1.64829.2.2`) | DV certificates strip unvalidated `O`/`C` fields and reject unvalidated email SANs; validity periods count both endpoints |

### 4.2 Certificate Profiles (`profile` field on `/acme/new-order`)

| `profile`              |        Validity        | EKU                         | `uri` SANs | Format & Use case                                    |
| :--------------------- | :--------------------: | :-------------------------- | :--------: | :--------------------------------------------------- |
| `tls-server` (default) | 90 days (≤ 100-day limit) | pure `serverAuth`        |     no     | Standard `ML-DSA-65` X.509v3 HTTPS servers           |
| `shortlived`           | 7 days (exactly 604,800 s) | pure `serverAuth`       |     no     | `ML-DSA-65` X.509v3 BR short-lived + ARI renewal     |
| `mtc` (`mtc-track-a`)  | 7 days (Track A `<PEN>.1`) | pure `serverAuth`       |     no     | IETF PLANTS Standalone + 0-sig Landmark MTC (`log 1..=32768`) |
| `mtc-track-b`          | 7/90 days (Track B `<PEN>.2`) | `serverAuth`/`clientAuth`|   **yes**  | Sovereign Track B IETF PLANTS MTC (`log 32769..=65535`) |
| `tls-client`           |        90 days         | pure `clientAuth`           |   **yes**  | Track B client / Agent X.509v3 authentication        |
| `mtls`                 |        90 days         | `serverAuth` + `clientAuth` |   **yes**  | Track B microservice / SPIFFE mutual TLS (not for public browsers) |

The host of a `uri` SAN must be a DNS name validated in the same order (e.g. `spiffe://gw-1.dmsg.net/agent` requires the order to include and validate `gw-1.dmsg.net`).

### 4.3 Typical ACME Flow & Dynamic ARI

1. **`GET /acme/directory`** returns the endpoints plus the supported `profiles` and `supportedChallenges`.
2. **`HEAD /acme/new-nonce`** returns a single-use `Replay-Nonce`.
3. **`POST /acme/new-account`** opens an account with an `ML-DSA-65` or `ES256` JWK (optionally with `externalAccountBinding`). The on-chain account is written to a block as a `RegisterAccount` system op.
4. **`POST /acme/new-order`** submits `identifiers` (`dns` and Track B `uri`) and the `profile`.
5. **`POST /acme/authz/{id}`** → deploy the `http-01` file (`/.well-known/acme-challenge/{token}` containing `{token}.{thumbprint}`) or the `dns-01` TXT record (`_acme-challenge.{base_domain}` containing `base64url(SHA256(keyAuth))`) → **`POST /acme/chall/{id}`**: CAA is checked first (`urn:ietf:params:acme:error:caa` if issuance is forbidden), then the 13 dACME replicas validate in parallel (no global lock is held during network I/O; only `pending` authorizations can be triggered).
6. **`POST /acme/finalize/{id}`** submits an `ML-DSA-65` DER CSR. The node checks that the CAA result is at most 8 hours old → runs a read-only check of the `Gas` balance or EAB sponsor (`2 Gas` for short-lived `mtc`/`mtc-track-b`, `80 Gas` for X.509 `shortlived`, `120 Gas` for 90-day X.509) → either appends `AppendMtcLogEntry` + gathers external Mirror Cosigner `CosignedSubtree` signatures (`mtc` / `mtc-track-b`, failing closed on Track A if mirror quorum `< 2`) or signs `9-of-13` threshold X.509 → settles the certificate record, ownership, identity bindings and fee atomically in **one block**. A failed signature or mirror quorum shortage charges nothing and leaves no "ghost" record. The response includes `certificate`, `qtnSerialHex`, `qtnAriCertId` (RFC 9773 DER `AKI` + minimal-DER serial) and `qtnFeeReceipt`.
7. **`GET /acme/renewal-info/{qtnAriCertId}`** (RFC 9773 ARI): an active certificate gets a suggested window at 2/3 of its lifetime (with `Retry-After: 21600`); **once revoked, the window immediately becomes `[now, now + 1h]`**.
8. **`POST /acme/revoke-cert`**: reason codes are limited to `0, 1, 3, 4, 5, 9` (`badRevocationReason` otherwise). The revocation is applied and journaled first, is **never blocked by billing or the block rate**, and the CRL is rebuilt afterwards.
9. **`POST /acme/key-change`** (RFC 8555 §7.3.5): a nested inner JWS upgrades an `ES256` account to `ML-DSA-65` without losing state (add `"pqLock": true` to the inner payload to enable the irreversible quantum ratchet at the same time).

A complete runnable Python example (with `ML-DSA-65`, `ES256`, `EAB`, wildcard `DNS-01`, CAA, `keyChange`, `mTLS`, revocation, staking rewards and account proofs) is in [`scripts/e2e_acme_client.py`](../scripts/e2e_acme_client.py).

### 4.4 Verifying Certificates with OpenSSL 4.1+ / `qtn-cli`

```bash
# Option A: verify the ML-DSA-65 issuer signature offline with qtn-cli
./target/release/qtn-cli verify cert \
  --cert certs_out/leaf_dmsg.pem \
  --issuer certs_out/ica_apac.pem

# Option B: full RFC 9881 + RFC 5280 path validation with Python cryptography (OpenSSL 4.1+)
python3 -B scripts/verify_openssl.py

# Download the live root, the intermediate CA, the issuing CA's CRL and the root-signed CRL
curl -s http://127.0.0.1:18880/pki/root.pem     -o root.pem
curl -s http://127.0.0.1:18880/pki/ica.pem      -o ica.pem
curl -s http://127.0.0.1:18880/pki/crl.pem      -o crl.pem
curl -s http://127.0.0.1:18880/pki/root-crl.pem -o root-crl.pem
```

Both CRLs carry a 7-day `nextUpdate`. They are re-signed on every revocation and whenever they are fetched more than 3.5 days after the last signature; `cRLNumber` increases monotonically.

---

## 5. Track B Developer Workflows (Agents, mTLS, MTC, PQ-vetKD, Light Clients)

### 5.1 AI Agent `PQ-ICCSA` Credential Lifecycle

`PQ-ICCSA` identities live in the on-chain **identity registry** and are certified immediately by the `43-of-64` post-quantum fast consensus plane. Who may bind which URI:

| URI form                                          | Rule                                                                                          |
| :------------------------------------------------ | :-------------------------------------------------------------------------------------------- |
| `scheme://<dns-name>/...`, `did:web:<dns-name>`   | The same ACME account must hold a valid authorization for that host (proof of DNS control); a fresh proof transfers ownership |
| `qtn://<AccountId>/...`                           | Only that `AccountId`                                                                         |
| `urn:<nid>:<nss>`, `did:<method>:<id>` (non-web)  | First come; afterwards only the owner can re-bind it. Ownership survives revocation so the name can not be squatted |
| `dns:...`                                         | Reserved for ACME validation results; can not be registered manually                         |

Re-binding (rotation or a domain transfer) revokes the old record as `superseded (4)` in the same block, so old offline credentials stop verifying.

```bash
# 1. Register an Agent credential (the linked ACME kid is created and cached automatically)
#    agent://planner.dmsg.net/core needs an ACME validation of planner.dmsg.net by this account;
#    without DNS validation use urn:dmsg:planner or qtn://<your AccountId>/planner instead
./target/release/qtn-cli iccsa register \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "1111111111111111111111111111111111111111111111111111111111111111"

# 2. Query the credential and its SMT inclusion proof (public)
./target/release/qtn-cli iccsa get --uri "agent://planner.dmsg.net/core"

# 3. Rotate the key (owner account only; the old record is superseded)
./target/release/qtn-cli iccsa rotate \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --spki-hash "2222222222222222222222222222222222222222222222222222222222222222"

# 4. Revoke the credential (rolls the MTC tree head)
./target/release/qtn-cli iccsa revoke \
  --key ./alice.json \
  --uri "agent://planner.dmsg.net/core" \
  --reason 1
```

When verifying `PQ-ICCSA` credentials offline, require a fresh consensus proof (by default at most 1,800 blocks, about 1 hour old) so stale historical state is not accepted.

### 5.2 IETF PLANTS Merkle Tree Certificates & `C2SP mtc-tlog` Verification

ACME orders with `profile: "mtc"` (Track A `<PEN>.1`, `log_number 1..=32768`) or `profile: "mtc-track-b"` (Track B `<PEN>.2`, `log_number 32769..=65535`) append a canonical `MTCLogEntry` into the height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` store, immediately return a **Standalone MTC** (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`, co-signed by the CA Cosigner + `>= 2` independent Mirror Cosigners) with `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"`, and serve a **0-signature Landmark-Relative MTC** (`HTTP 202 Accepted` + `Retry-After` -> `HTTP 200 OK`) once the next Landmark advances:

```bash
# Fetch dual-track MTC tree-head metadata, unsigned RFC 9925 MTC CA trust anchor, cosigner roster, checkpoint & C2SP landmarks
./target/release/qtn-cli mtc tree-head --out ./tree_head.json
./target/release/qtn-cli mtc ca --track track-a --out ./track_a_ca.pem
./target/release/qtn-cli mtc cosigners --track track-a --out ./track_a_cosigners.json
./target/release/qtn-cli mtc checkpoint --track track-a --out ./checkpoint.txt
./target/release/qtn-cli mtc landmarks --track track-a --out ./landmarks.txt

# Mandatory clock-anchored 12-step verifier (pinned --ca and --cosigners required; verifies Standalone CA + >=2 Mirror Cosigners OR 0-sig Landmark-Relative MTC)
./target/release/qtn-cli mtc-verify \
  --cert ./mtc_cert.pem \
  --ca ./track_a_ca.pem \
  --cosigners ./track_a_cosigners.json
```

Add `--save-evidence proof.json` to export verification inputs for this certificate. Offline, keep the same certificate and pinned CA and mirror keys and pass `--evidence proof.json`. Refresh expired revocation status. Track B defaults to log 32769. Specify `--chain-id` with an offline local MPK on custom chains. See the [operator instructions](threshold-protocol-21.md#issuer-driver) for `--issuer-jobs` and `tx replenish-vetkd`.

> **C2SP & Checkpoint Profile Note**: QTN serves standard `c2sp.org/signed-note` checkpoints (`<origin>\n<size>\n<base64_root>\n\n— <signer_name> <base64(key_id_4B || timestamp_u64_be || sig)>`) and height-8 (`8,192 B`) `C2SP tlog-tiles` under `/mtc/{track}/{log_no}/*` using **`0x06` `ML-DSA-44` (`2,420 B` signature)** for CA & external Mirror Cosigners (with C2SP `0x06` PK-bound 4-byte `key_id` and independent per-mirror witness timestamps, matching `c2sp.org/mtc-tlog` & Chrome CQRP, `MT-08`) under QTN PEN `56555` (`CA ID 56555.<track>`, log `56555.<track>.0.<log_no>`, and C2SP log-prefix discovery extension OID `1.3.6.1.4.1.64829.2.2` encoded as ASN.1 `SEQUENCE OF IA5String`), while classic X.509 CA keys and Passkey accounts remain on NIST Level 3 `ML-DSA-65`. `qtn-cli verify mtc` and `qtn-cli mtc-verify` require locally pinned `--ca` and `--cosigners` files by default (and also accept local `--checkpoint-file`, `--landmarks-file`, and `--revocation-status` for fully offline verification; `--allow-unpinned` must be passed explicitly for structural-only inspection). Beacon, timestamp and account proofs require the appropriate trust anchor by default. See section 5.4.

Multi-host validators can pin [checkpoint trust files](merkle-tree-certificates.md) per track with `--mtc-trust`. `mtc-verify` prefers discovered HTTPS prefixes. The built-in client lacks TLS, so use offline evidence or explicitly select an HTTP endpoint in a controlled environment. CBOR beacon and TSA verification rejects missing pins by default with `SIMPLEX_PROOF_UNPINNED`. Reserve `--allow-unpinned` for diagnostics.

### 5.3 Module-MP12 True Offline `PQ-vetKD` (FO IND-CCA2)

Senders encrypt **100% offline** in `~30 µs` (`ValidatedMpk`, **0 STARK proofs, 0 Gas, 0 RPC calls**) against the static `MPK = (rho_A, B = G - A_0 R mod Q)` (`k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42` over `Q = 2^30 - 2^18 + 1`, `134.4`-bit quantum / `148.0`-bit classical Core-SVP) under `AccountPrivate`, `VerifiedDomain`, or `TimeLock` scopes. Receivers extract their reusable identity secret key `sk_id` **once** (using private distributed `SampleG` draws and dense-ternary `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport blinding with `0` STARKs on the optimistic happy path — `112 × 4,096` `VetKdExtractShareAir` is dispute-only — and algebraically self-verified via `[A_0 | B] sk_id ≡ u_id (mod Q)` and norm bounds), and decrypt unlimited past and future ciphertexts **100% offline** in `~34 µs`:

```bash
# 1. Pure offline encryption (~30 µs, 0 STARK, 0 Gas; supports --scope-account / --scope-domain / --scope-timelock)
./target/release/qtn-cli vetkd encrypt \
  --key ./alice.json \
  --suffix "vault-2026" \
  --message "top-secret-api-token" \
  --out ./vault.ct.json

# 2a. Extract reusable identity secret key ONCE (saved with 0600 permissions), then decrypt unlimited ciphertexts offline (~34 µs, 0 RPC):
./target/release/qtn-cli vetkd extract-key \
  --key ./alice.json \
  --suffix "vault-2026" \
  --out ./alice_vault.sk.cbor
./target/release/qtn-cli vetkd decrypt \
  --sk-id ./alice_vault.sk.cbor \
  --ct ./vault.ct.json

# 2b. Or single-command convenience roundtrip:
./target/release/qtn-cli vetkd derive \
  --key ./alice.json \
  --ct ./vault.ct.json

# 3. Public UTC Timelock (encrypt offline to a Unix timestamp; archive once via --public-tpk; anyone decrypts via /chain/timelock/utc/{secs}):
UNLOCK_UTC=$(($(date +%s) + 2))
./target/release/qtn-cli vetkd timelock-encrypt \
  --unlock-utc "$UNLOCK_UTC" \
  --message "embargoed-release-secret" \
  --out ./timelock.ct.json
sleep 3
./target/release/qtn-cli vetkd extract-key \
  --key ./alice.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out ./timelock.sk.cbor
./target/release/qtn-cli vetkd timelock-decrypt --ct ./timelock.ct.json

# 4. PQ Randomness Beacon & Trusted Timestamp Authority (TSA):
./target/release/qtn-cli beacon get --out ./beacon_latest.json
./target/release/qtn-cli beacon verify --proof ./beacon_latest.json --domain "raffle-v1"
./target/release/qtn-cli beacon tsa --key ./alice.json --file ./vault.ct.json --out ./tsa_token.json
./target/release/qtn-cli verify timestamp-token --token ./tsa_token.json --file ./vault.ct.json
```

> Compact wire sizes & timings for reference: one offline Module-MP12 FO-IBE ciphertext is ~`40.7 KB` (`42 × 960 B = 40,320 B` for `m_0 + m_1 = 42` packed 30-bit polynomials plus FO-AEAD framing, **0 client STARK overhead**; full uncached `mpk.validate()` + `encrypt` + `decrypt` pair averages `~263 µs`, or `~30 µs` / `~34 µs` with pre-expanded `A_0`), and `MPK = (rho_A, B)` remains bit-for-bit invariant across `t-of-n -> t'-of-n'` committee reshares.

### 5.4 Light-Client Account Proofs

`qtn-cli verify account-proof` detects standalone JSON, multi-host JSON and binary CBOR. Use `--id` to fetch from a gateway or `--proof` to read a local file. Supply `--id` with a file to check the intended account. An exclusion requires `--id` and returns `exists: false` and `account: null`.

The standalone gateway returns a `V8StateProof`. The CLI checks the account record and Merkle path, recomputes the block state root and verifies finality. Obtain the consensus key digest independently, for example from a trusted genesis file. If the account changed after the last block, the gateway returns HTTP 409. Retry after the next block.

```bash
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --consensus-pk-digest "$PK_DIGEST"
```

Multi-host gateways return QMDB proofs. The CLI authenticates the Simplex header and checks the account key against its state root. It reads balances and credential counts from the verified record and ignores JSON display fields.

```bash
# Fetch CBOR and verify ML-DSA finality with an independently verified local roster
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --cbor --omit-pks --trusted-pk validators.json
# Request a proof covered by a cached landmark
./target/release/qtn-cli verify account-proof --id "$ALICE_ID" --known-landmark 7 --landmarks anchors.cbor --trusted-pk validators.json --wots-root "$WOTS_ROOT"
# Verify a proof with an inline STARK offline
./target/release/qtn-cli verify account-proof --proof account.cbor --id "$ALICE_ID" --wots-root "$WOTS_ROOT"
```

The gateway selects the finality proof according to landmark availability. `--landmarks` accepts independently trusted anchors or landmark records to verify. `--wots-root` supplies the 32-byte anchor bound to the validator count. Missing trust anchors cause a nonzero exit by default. Use `--allow-unpinned` only for diagnostics. Unpinned results are marked `UNPINNED` and an explicit pin mismatch still fails.

---

## 6. `qtn-cli` & Passkey Account Reference

Global flag: `--url <URL>` (default `http://127.0.0.1:18880`). On Unix, key files are written atomically with `0600` permissions and contain the standard RFC 9052 / RFC 9964 `COSE_Key` as CBOR hex.

| Command               | Purpose                                            | Key arguments                                                                                        |
| :-------------------- | :------------------------------------------------- | :--------------------------------------------------------------------------------------------------- |
| `threshold`           | Submit or inspect Simplex threshold orders (`order` / `status`) | `order --cbor-file <f>` or `status --call-id <id> [--validator-keys <json> --chain-id <id>]` |
| `keygen`              | Create an `ML-DSA-65` or `ES256` key file          | `--alg mldsa65\|es256 --out <file> [--cred-id <id>] [--prefix/--suffix <pat>]`                       |
| `status`              | Chain height, slot clock, E-RoT emission/burns, the five pools and reward balances, P2P liveness | `[--url <url>]`                                                    |
| `reserve-votes`       | Validators' `r_reserve` votes and the stake-weighted median | `[--url <url>]`                                                                             |
| `faucet`              | Devnet registration or top-up (node needs `--enable-faucet` / `--dev`; PoP attached automatically) | `--key <file> [--liquid 100] [--bond 20] [--gas 0] [--pq-lock]`      |
| `account`             | `QTN`/`Gas` balances, pending rewards, nonce, delegations and keys | `--key <file>` or `--id <22-b64url>` (`--id=-xxx` supported)                         |
| `vanity`              | Multi-threaded vanity `AccountId` mining with no private key | `--key <file>` or `--alg <alg> --pubkey <hex>`, with `--prefix/--suffix [--ignore-case] [--threads N]` |
| `blocks`              | Paginated finalized block summaries (incl. system-op kinds) | `[--from 0] [--limit 20]`                                                                   |
| `audit-smt`           | Export every certificate registry record and revocation date | `[--url <url>]`                                                                            |
| `tx burn-gas`         | Burn `QTN` one-way into `minted_gas` (can mint for others) | `--key <f> --gas <UNITS> [--to <22-b64url>] [--max-qtn <QTN>] [--slippage-bps 1250] [--cbor]` |
| `tx transfer-gas`     | Single-hop transfer `minted_gas → received_gas`    | `--key <f> --to <22-b64url> --gas <UNITS> [--cbor]`                                                  |
| `tx set-reserve-rate` | Validator Passkey vote on the next epoch's `r_reserve` | `--key <f> --rate <QTN> [--cbor]` (no SSH, no restart)                                           |
| `tx transfer`         | Transfer `QTN`                                     | `--key <f> --to <22-b64url> --amount <QTN> [--cbor]`                                                 |
| `tx bond`             | Add PoS self-bond (secures consensus; no free `Gas`) | `--key <f> --amount <QTN> [--cbor]`                                                                |
| `tx unbond`           | Start unbonding (L1 14-day / L2 signer 28-day cooldown) | `--key <f> --amount <QTN> [--cbor]`                                                             |
| `tx claim`            | Withdraw unbonded `QTN` after the cooldown         | `--key <f> [--cbor]`                                                                                 |
| `tx claim-rewards`    | Withdraw pending validator / L2 signer staking rewards | `--key <f> [--cbor]` (`NO_STAKING_REWARDS` when there is nothing to claim)                       |
| `tx delegate`         | Delegate stake to an L1 validator account          | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx undelegate`       | Undelegate (enters the 14-day cooldown)            | `--key <f> --validator <22-b64url> --amount <QTN> [--cbor]`                                          |
| `tx add-key`          | Add a backup Passkey (optionally enable `pq_lock`) | `--key <f> --new-key <f2> [--enable-pq-lock] [--cbor]`                                               |
| `tx revoke-key`       | Revoke a lost or leaked credential (with lockout checks) | `--key <f> --cred-id <id> [--cbor]`                                                            |
| `tx set-guardian`     | Set or clear the recovery guardian account         | `--key <f> --guardian <22-b64url\|none> [--cbor]`                                                    |
| `tx register-account` | Open a new on-chain account from your own balance (no new issuance; PoP attached) | `--key <f> --new-key <f2> [--bond <QTN>] [--liquid <QTN>] [--pq-lock] [--cbor]`         |
| `iccsa`               | `register` / `rotate` / `get` / `revoke`           | See [§5.1](#51-ai-agent-pq-iccsa-credential-lifecycle)                                               |
| `mtc`                 | `tree-head` / `ca` / `cosigners` / `checkpoint` / `landmarks` (`--cbor`) | See [§5.2](#52-ietf-plants-merkle-tree-certificates--c2sp-mtc-tlog-verification)            |
| `mtc-verify`          | Clock-anchored 12-step IETF PLANTS verifier        | `--cert <pem> --ca <pem> --cosigners <json>` (or explicit `--allow-unpinned`)                         |
| `vetkd`               | `keygen-tpk` / `encrypt` / `extract-key` / `recover-key` / `decrypt` / `derive` / `timelock-encrypt` / `timelock-decrypt` | See [§5.3](#53-module-mp12-true-offline-pq-vetkd-fo-ind-cca2) (`--mpk` offline, `--scope-timelock-utc <secs>`, `--public-tpk`) |
| `beacon`              | `landmarks` / `get` / `verify` / `tsa` / `tsa-get` / `verify-tsa` (PQ randomness beacon & TSA) | `landmarks --cbor --trusted-pk validators.json [--out <f>]`, `get [--round R\|--height H] [--cbor] [--known-landmark L]`, `verify --proof <f> [--landmarks <f>]`, `tsa --key <f> --file <f> --out <tok>`, `tsa-get --file <f> [--cbor] [--known-landmark L]` |
| `verify`              | Offline cryptographic checks: `cert` / `mtc` / `account-proof` / `timestamp-token` | `--cert`/`--issuer`, `--cert --ca --cosigners`, `--id`/`--proof`, or `--token <f> [--file <f>] [--landmarks <f>]` |

> **Browser WebAuthn / platform Passkeys are not supported yet**: `POST /chain/tx` verifies a standard RFC 9052 `COSE_Sign1` that directly wraps `SignedPasskeyTx::signing_digest()` (`external_aad = "QTN-COSE-TX-V5|" || chain_id || sender || nonce`). A real browser or phone Passkey (`navigator.credentials.get()`, Face ID / Touch ID) signs `authenticatorData || SHA256(clientDataJSON)` and can not produce this signature. Integration needs a future WebAuthn wrapper that places `signing_digest()` in the `challenge`, plus a chain-side verification branch for `authenticatorData || SHA256(clientDataJSON)`. ML-DSA signatures use the context `webauthn-cose-49-mldsa65-rfc9964`; interoperability with generic COSE implementations is still to be confirmed.

---

## 7. Persistence, Monitoring & Prototype Boundaries

### 7.1 `--data-dir` Layout

```text
<data-dir>/
├── devnet_keys.cbor      # 0600, atomic; 32-byte genesis seed + public CA/attestor metadata (NEVER for production!)
├── state.cbor            # atomic (.tmp + fsync + rename) RFC 8949 canonical CBOR full snapshot (version-guarded)
├── vaults/
│   ├── root/replica-*.cbor   # isolated 11-of-16 Root CA replica vaults (no private shares in gateway memory)
│   ├── ica/replica-*.cbor    # isolated 9-of-13 Issuing CA replica vaults + presignature slot shares
│   └── mirrors/mirror-*.cbor # isolated external MtcMirrorCosignerDaemon vaults + verified frontiers
└── wal/
    ├── replica-1.wal     # per-replica fsync'ed append-only tombstones (B:<bundle_id> / V:<vetkd_session>)
    ├── ...
    └── replica-13.wal
```

- On restart the node reads `state.cbor` (strictly rejecting incompatible schema headers cleanly), restores the dual-track IETF PLANTS height-8 tiled logs and checkpoints, and validates `ct_mmb_root`, credential invariants and reward-pool conservation. Each Root/ICA replica and external Mirror Cosigner loads its isolated vault + `wal/replica-*.wal` (or 128-byte `fixed::Journal` in `qtn-signer`) and **strictly rejects any replay or overwrite of a consumed `bundle_id` or `vetkd_session_id`**, then refills fresh presignature bundles from `next_bundle_id` with the OS CSPRNG.
- Memory and disk are bounded: the latest 128 full blocks, 65,536 block summaries, 65,536 syscall receipts and 256 consensus signatures are kept in the single-host simulator, and the RPC anti-replay nonce window is `2^16`.
- The built-in HTTP client of `qtn-cli` speaks plain `http://` only; behind a production `https://` reverse proxy use `curl` or a local TLS tunnel.

### 7.2 Prometheus Metrics (`GET /metrics`)

| Metric                                                                           | Type            | Meaning                                            |
| :------------------------------------------------------------------------------- | :-------------- | :------------------------------------------------- |
| `qtn_block_height`                                                               | gauge           | Current finalized PoS-BFT block height (wall-clock slot) |
| `qtn_mtc_window_id`                                                              | gauge           | Current rolling dual-track MTC checkpoint window id |
| `qtn_active_certificates` / `qtn_revoked_certificates`                           | gauge           | Active / revoked certificate registry records (`O(1)`) |
| `qtn_presig_bundles_available`                                                   | gauge           | Available `9-of-13` presignature bundles (refilled below 2) |
| `qtn_presig_refills_total`                                                       | counter         | Presignature bundles refilled so far               |
| `qtn_total_supply_uqtn` / `qtn_active_stake_uqtn`                                | gauge           | Total supply / active bonded + delegated stake (`uQTN`) |
| `qtn_cumulative_burned_uqtn`                                                     | counter         | Cumulative permanent burns (`uQTN`)                |
| `qtn_gas_mint_rate_uqtn` / `qtn_gas_reserve_rate_uqtn`                           | gauge           | Current `QTN→Gas` rate / BFT validator reserve floor `r_reserve` |
| `qtn_base_block_reward_uqtn` / `qtn_burn_recycled_per_block_uqtn`                | gauge           | Current smooth base block reward / 30d-EMA burn recycling per block |
| `qtn_ema_daily_burned_uqtn` / `qtn_gas_supply_total`                             | gauge           | 30-day EMA of daily burns (`uQTN`) / unconsumed network `Gas` |
| `qtn_gas_minted_total` / `qtn_gas_consumed_total`                                | counter         | Cumulative minted / consumed `Gas`                 |
| `qtn_accounts_total` / `qtn_http_requests_total`                                 | gauge / counter | On-chain accounts / HTTP requests                  |
| `qtn_certs_issued_total` / `qtn_certs_revoked_total` / `qtn_vetkd_derived_total` | counter         | Issuance / revocation / `vetKD` derivation counts  |

### 7.3 Three-Tier Maturity Status & Mainnet Roadmap

The current codebase cleanly distinguishes **three deployment & security tiers**:
1. **Single-host ACME simulator (`qtn-core --serve --dev-single-host-direct-sign --dev`)**: requires `--dev` and runs Root (`11-of-16`), ICA (`9-of-13`), `PQ-vetKD` (`9-of-13`) and external HTTP `MtcMirrorCosignerDaemon` services over isolated per-replica vaults (`vaults/{root,ica,mirrors}/`, zero private shares in gateway structs; all simulator keys derive from `genesis_seed`) on one machine for rapid local ACME / CLI integration testing.
2. **Multi-process BFT & Threshold stack (`crates/qtn-node` + `crates/qtn-mpc` + `crates/qtn-zk`)**: runs independent `qtn-validator` (Commonware `simplex` + attributable `ML-DSA-65` votes + four-pillar `QtnStorageEngine`), `qtn-signer` (`--ceremony` dealerless MPC DKG / `--worker` RFC 9106 `Argon2id` `64 MiB` encrypted vault unlocked via `0600` `--passphrase-file` + `128 B` `fixed::Journal` WAL + optimistic `PQ-vetKD` with dispute-only `VetKdExtractShareAir`) and stateless `qtn-gateway` daemons over `X25519 + ML-KEM-768 + ML-DSA-65` PQ-hybrid P2P transport.
3. **Remaining Mainnet Launch Gates (Not Yet Production-Certified)**:
   - **External third-party cryptographic audit**: formal external review of the accountable `qtn-mpc` Profile P2 circuit, Schur-complement Module-MP12 trapdoor DKG/reshare, and `KoalaBear` quintic-extension Plonky3 AIRs.
   - **HSMs, Multi-ASN MPIC & Public Root Stores (Track A)**: PKCS#11 / KMIP **FIPS 140-3 Level 3 HSM** ceremonies, multi-perspective (multi-ASN) DNS / HTTP / **CAA** corroboration (single resolver today), **`TLS-ALPN-01`**, and WebTrust / ETSI / CCADB audits.
   - **Operator-free `SystemOp` retirement, Guardian recovery & browser WebAuthn**: replacing operator-authorized gateway `SystemOp`s with signed validator/user transactions everywhere, adding time-locked guardian multisig recovery execution, native WebAuthn `authenticatorData || SHA256(clientDataJSON)` verification, and programmable Wasm/Move `PQ-vetKD` access policies.

### Verifying a threshold order

Run `qtn-cli threshold status --call-id 1 --url URL --chain-id CHAIN --validator-keys keys.json` with a trusted JSON array of hexadecimal validator public keys. Install a matching `qtn-validator` beside the CLI. Without pinned keys the CLI marks results unverified. The proof establishes inclusion at the returned height, with no guarantee of freshness. Use `QTN_VALIDATOR_SEED` for a deployed validator. The `--key-seed` option requires `--dev`.
