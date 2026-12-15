# QuantumTrust Network Unified `AccountId` Specification

**[English](account-id-design.md) | [简体中文](account-id-design.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [API Reference](api-reference.md)

This document is the canonical specification for **QuantumTrust `AccountId`** (`qtn-core`).

---

## 1. Overview & Core Invariants

QuantumTrust uses a **single, unified 16-byte `AccountId`** across the entire protocol stack — L1 PoS-BFT state, Passkey transactions, ACME v2 (`kid`), `PQ-ICCSA`, `PQ-vetKD`, certificate ownership, validator delegations, recovery guardians, reward pools, and CLI tooling.

The implementation enforces six protocol-level invariants:

- **I-1 (Single Namespace)**: There is only one account identifier format across chain state, HTTP/CBOR RPC, and ACME v2 gateways.
- **I-2 (Strict Three-Way Bijection)**: Raw bytes (`[u8; 16]`), unsigned integer (`u128`), and the canonical 22-character Base64URL string form an exact 1-to-1 bijection. No two distinct strings decode to the same `AccountId`.
- **I-3 (Big-Endian Order Isomorphism)**: `a.to_bytes() < b.to_bytes()` $\iff$ `a.to_u128() < b.to_u128()`. All deterministic in-memory ordering (`BTreeMap`, `OverlayMap`, range scans) uses this numeric/byte order, while unified active state keys hash as `Sha256("QTN-STATE-V8|ACCT|" || id_bytes)` inside `state_root`.
- **I-4 (Reserved System Range)**: All values in `0..=u32::MAX` are permanently reserved for the protocol and cannot be registered by users.
- **I-5 (Verifiable Derivation & Proof of Possession)**: Every user account MUST be derived from `derive_account_id(alg, canonical_pk, nonce: u128)`, be outside the reserved range, be unoccupied, and prove private key possession (`COSE_Sign1` PoP for on-chain `RegisterAccount`, or JWS signature for ACME `new-account`).
- **I-6 (Permanent Occupancy & Key Decoupling)**: Once registered, an `AccountId` never changes across key rotations or post-quantum upgrades, and is never deleted or recycled.

---

## 2. Canonical Representations & Wire Encoding

### 2.1 Three Representations

An `AccountId` is a fixed-width **128-bit (16-byte)** identifier with three equivalent representations:

| Representation | Type | Width / Length | Byte Order / Encoding | Primary Use Cases |
| :--- | :--- | :---: | :--- | :--- |
| **Raw Bytes** | `[u8; 16]` | 16 bytes (128 bits) | Network byte order (Big-Endian) | State keys, CBOR `bstr(16)`, SHA3-256 preimages, COSE `external_aad` |
| **Unsigned Integer** | `u128` | 128 bits | `u128::from_be_bytes` / `to_be_bytes` | Reserved-range checks (`<= u32::MAX`), system constants, vanity bitmasks |
| **Canonical String** | ASCII `str` | **22 characters** | **RFC 4648 §5 Base64URL, no `=` padding** | URLs & ACME `kid`, JSON fields, CLI flags, `vetKD` identity prefix, QR codes, logs |

**Why Big-Endian?**
1. Byte lexicographic order matches `u128` numeric order directly (`BTreeMap`, `OverlayMap`, and deterministic KV range scans).
2. The reserved range `0..=u32::MAX` zeroes the high **12 bytes (96 bits)**. Since $96 = 16 \times 6$ divides 6 evenly, **every system reserved ID begins with exactly `AAAAAAAAAAAAAAAA` (16 `'A'` characters)** in Base64URL.
3. Vanity prefixes such as `PANDA...` align left-to-right with the most significant bytes (`bytes[0..]`).

### 2.2 Strict Base64URL No-Padding Rules

> [!IMPORTANT]
> **Non-canonical trailing bits MUST be rejected.**
> 16 bytes = 128 bits, while 22 Base64URL characters encode $22 \times 6 = 132$ bits, leaving **4 trailing padding bits**. Allowing non-zero trailing bits would create **16 distinct strings for the same `AccountId`**, enabling routing ambiguity and `vetKD` identity malleability.

```text
Bytes (128 bits):  [ b0 ][ b1 ] ... [ b14 ][ b15: hh_xxxx_yy ]
Chars (132 bits):  [ c0 ][ c1 ] ... [  c20: 6b ][ c21: yy_0000 ]
                                                       ▲   ▲▲▲▲
                                          low 2 bits of b15  MUST be 0
```

A canonical `AccountId` string MUST satisfy all of the following:
1. Exact length of **22** ASCII bytes (no leading or trailing whitespace).
2. No `=` padding characters.
3. Alphabet restricted to RFC 4648 §5 Base64URL: `[A-Z]`, `[a-z]`, `[0-9]`, `-`, `_` (`+` and `/` are forbidden).
4. The 22nd character (index `21`) MUST have its low 4 bits equal to `0000`, restricting it to **`A`**, **`Q`**, **`g`**, or **`w`**.
5. Equivalent regex: `^[A-Za-z0-9_-]{21}[AQgw]$`.

> [!WARNING]
> **ASCII order ≠ Base64URL numeric order.**
> In ASCII, `'-' (45) < '0'-'9' (48..57) < 'A'-'Z' (65..90) < '_' (95) < 'a'-'z' (97..122)`, whereas Base64URL values follow `A-Z (0..25) < a-z (26..51) < 0-9 (52..61) < - (62) < _ (63)`.
> Example: `_AAAAAAAAAAAAAAAAAAAAA` has a larger `u128` value (`0xFC...`) than `aAAAAAAAAAAAAAAAAAAAAA` (`0x68...`), yet `'_' < 'a'` in ASCII. Consensus trees and indexes MUST sort by `[u8; 16]` / `u128`, never by Base64URL string order.

### 2.3 Encoding Trade-Offs

| Encoding | 16B Length | URL Path Safe | Vanity Expressiveness | Built-In Checksum | Notes |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **Base64URL (no pad)** | **22** | Yes (RFC 3986 unreserved) | **High** (case-sensitive words, e.g. `PANDA`) | No (see §2.4) | **Adopted** — shortest fixed-width URL-safe representation |
| Hex (lowercase) | 32 | Yes | Low (hex digits only) | No | 45% longer |
| UUID | 36 | Yes | Low | No | 64% longer |
| Base58 | 1..22 (variable) | Yes | High | +4B (27–28 chars) | Variable length; slow bigint division |
| Crockford Base32 | 26 | Yes | Medium (uppercase, omits `ILOU`) | Optional | 4 chars longer |
| Bech32m | 36 (with HRP + 6B) | Yes | Medium (lowercase, omits `bio`) | Strong (BCH) | 64% longer |

### 2.4 Typo Protection, Leading Hyphens & DNS Labels

- **Typo safety without bloating the canonical ID**: `TransferQtn` requires the recipient to already be registered on-chain. Even with $N = 10^9$ active accounts, a single-character typo collides with an existing account with probability $10^9 / 2^{128} \approx 2.9 \times 10^{-30}$. For offline UX/QR codes, clients may attach the optional 4-character checksum `URL_SAFE_NO_PAD(SHA3-256("QTN-ADDR-CHK|" || raw_16)[0..3])` (e.g., `qtn:<22-b64url>?chk=<4-b64url>`).
- **Full-length display**: At 22 characters, UIs and CLIs SHOULD always display the complete `AccountId` without truncation to eliminate address-poisoning attacks.
- **Leading `-` characters**: Approximately $1/64 \approx 1.56\%$ of random IDs start with `-`. CLI tools MUST support `--flag=<value>` syntax (and positional flag values starting with `-`).
- **DNS labels**: Because Base64URL is case-sensitive and contains `_`, an `AccountId` MUST NOT be embedded directly as an RFC 1035 DNS label; derive a lowercase hex (32 chars) or Base32Hex (26 chars) form when DNS compatibility is required.

### 2.5 Dual-Track Wire & Snapshot Serialization

| Value | Human-Readable (JSON / HTTP / TOML) | Binary CBOR (RFC 8949 / `cbor2`) | Rationale |
| :--- | :--- | :--- | :--- |
| **`AccountId`** | `string` (22-char canonical Base64URL) | **Major Type 2 `bstr(16)`** (17 bytes total) | Safe as JSON map key & immune to JS 53-bit float truncation; minimal binary footprint |
| **`derivation_nonce: u128`** | **`string`** (canonical unsigned base-10, no leading zeros: `"0"` or `[1-9][0-9]*`) | **Major Type 2 `bstr(16)`** (big-endian) | Avoids IEEE-754 53-bit loss in JSON and the RFC 8949 `u64` ceiling on CBOR uints |

---

## 3. System Reserved ID Space (`0 ..= u32::MAX`)

- **Reserved range**: `0u128 ..= 0xFFFF_FFFFu128` ($2^{32} = 4{,}294{,}967{,}296$ IDs).
- **Registrable user range**: `0x1_0000_0000u128 ..= u128::MAX` ($2^{128} - 2^{32}$ IDs; accidental collision probability $2^{-96} \approx 1.26 \times 10^{-29}$).
- **Predicate**: `id.to_u128() <= u32::MAX as u128` (equivalently `bytes[..12] == [0u8; 12]`, or Base64URL starts with `AAAAAAAAAAAAAAAA`).

### 3.1 Sub-Range Allocation

| `u32` Range (Hex) | Count | Allocation | Mainnet Status |
| :--- | :---: | :--- | :---: |
| `0x0000_0000` | 1 | Null / zero / blackhole (`ZERO`) | Reserved (inert) |
| `0x0000_0001 ..= 0x0000_00FF` | 255 | Core L1 protocol pools & treasuries | Active |
| `0x0000_0100 ..= 0x0000_0FFF` | 3,840 | Built-in `sys::*` module pseudo-accounts | Reserved |
| `0x0000_1000 ..= 0x0000_FFFF` | 61,440 | Protocol CA / root track / mirror witness IDs | Reserved |
| `0x0001_0000 ..= 0x000F_FFFF` | 983,040 | Genesis validator & committee pool | Genesis-assigned |
| `0x0010_0000 ..= 0x00FF_FFFF` | 15,728,640 | Governance-approved institutional accounts | Governance-gated |
| `0x0100_0000 ..= 0x7FFF_FFFF` | ~2.13B | Future protocol extensions (bridges, subnets) | Reserved |
| `0x8000_0000 ..= 0xFFFF_FFFF` | $2^{31}$ | Devnet / local testnet / unit-test fixtures | **Forbidden on mainnet** |

### 3.2 Named System Constants

| Constant | `u32` Value | 16-Byte Hex | 22-Char Base64URL | Purpose |
| :--- | :---: | :--- | :--- | :--- |
| `ZERO` | `0` | `00000000000000000000000000000000` | `AAAAAAAAAAAAAAAAAAAAAA` | Null / zero sentinel |
| `SIGNER_POOL` | `1` | `00000000000000000000000000000001` | `AAAAAAAAAAAAAAAAAAAAAQ` | 40% L2 threshold signer reward pool (credited pro rata to L2 signers' self-bond) |
| `ARCHIVE_POOL` | `2` | `00000000000000000000000000000002` | `AAAAAAAAAAAAAAAAAAAAAg` | 15% MTC-CT archive & witness pool |
| `INSURANCE_POOL` | `3` | `00000000000000000000000000000003` | `AAAAAAAAAAAAAAAAAAAAAw` | 3% PKI misissuance insurance pool (5% supply cap, excess auto-burned; +50% of slashing) |
| `TREASURY_POOL` | `4` | `00000000000000000000000000000004` | `AAAAAAAAAAAAAAAAAAAABA` | 7% compliance & audit treasury pool (10% hard cap) |
| `GATEWAY_PROPOSER` | `5` | `00000000000000000000000000000005` | `AAAAAAAAAAAAAAAAAAAABQ` | Default single-host devnet block proposer |
| `VALIDATOR_POOL` | `6` | `00000000000000000000000000000006` | `AAAAAAAAAAAAAAAAAAAABg` | 35% L1 validator / delegator reward pool (credited pro rata to bonded + delegated stake) |
| `SYS_QTN` | `256` (`0x100`) | `00000000000000000000000000000100` | `AAAAAAAAAAAAAAAAAAABAA` | `sys::qtn` module identifier |
| `SYS_PQ_VETKD` | `257` (`0x101`) | `00000000000000000000000000000101` | `AAAAAAAAAAAAAAAAAAABAQ` | `sys::pq_vetkd` module identifier |
| `SYS_MTC_CT` | `258` (`0x102`) | `00000000000000000000000000000102` | `AAAAAAAAAAAAAAAAAAABAg` | `sys::mtc_ct` module identifier |
| `SYS_DACME` | `259` (`0x103`) | `00000000000000000000000000000103` | `AAAAAAAAAAAAAAAAAAABAw` | `sys::dacme` module identifier |
| `SYS_ICCSA` | `260` (`0x104`) | `00000000000000000000000000000104` | `AAAAAAAAAAAAAAAAAAABBA` | `sys::iccsa` module identifier |
| `SYS_GOVERNANCE` | `261` (`0x105`) | `00000000000000000000000000000105` | `AAAAAAAAAAAAAAAAAAABBQ` | `sys::governance` module identifier |
| `TESTNET_RESERVED_START` | `0x8000_0000` | `00000000000000000000000080000000` | `AAAAAAAAAAAAAAAAgAAAAA` | Start of devnet/test fixture range |
| `SYSTEM_RESERVED_MAX_ID` | `0xFFFF_FFFF` | `000000000000000000000000ffffffff` | `AAAAAAAAAAAAAAAA_____w` | Highest reserved ID (inclusive) |
| `FIRST_USER_ID` | `u32::MAX + 1` | `00000000000000000000000100000000` | `AAAAAAAAAAAAAAABAAAAAA` | Lowest registrable user ID |

### 3.3 Access Control Rules

System accounts are initialized with empty `credentials` and `pq_lock = true`. Only the consensus kernel may credit or settle them.

| Operation | `ZERO (0)` | Other Reserved IDs (`1..=u32::MAX`) | Error Code |
| :--- | :---: | :---: | :--- |
| `RegisterAccount` / `/acme/new-account` / `/chain/faucet` | Rejected | Rejected | `ACCOUNT_ID_SYSTEM_RESERVED` |
| Transaction `sender` | Rejected | Rejected | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `TransferQtn` (`to`) / `BurnQtnForGas` (`recipient`) / `TransferGas` (`to`) | Rejected | Rejected | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `SetGuardianRecovery` (`guardian_account`) | Rejected | Rejected | `ACCOUNT_ID_SYSTEM_RESERVED` |
| `DelegateStake` (`validator_account`) | Rejected | Rejected | `ACCOUNT_ID_SYSTEM_RESERVED` |
| Block reward split / slashing credit (kernel-internal) | Rejected | Allowed | — |

---

## 4. Deterministic Derivation & Vanity IDs

### 4.1 Public Key Canonicalization

To prevent the same cryptographic key from deriving multiple IDs under alternate encodings, public keys MUST be encoded canonically prior to derivation and on-chain storage:

| Algorithm | COSE Alg (`i32`) | Canonical Encoding | Exact Length | Validation |
| :--- | :---: | :--- | :---: | :--- |
| `ML-DSA-65` | `-49` | NIST FIPS 204 raw public key | **1,952 B** | FIPS 204 public key decoding |
| `ES256` (NIST P-256) | `-7` | SEC1 **compressed** point (`0x02` or `0x03` prefix) | **33 B** | Valid P-256 curve point (reject point at infinity) |

External SDKs/gateways accepting JWK `(x, y)` or 65-byte uncompressed SEC1 points MUST convert them to 33-byte compressed SEC1. On-chain validation strictly rejects non-canonical 65-byte inputs.

### 4.2 Derivation Formula

```text
domain   = b"QTN-ACCOUNT-ID|"                       // 15 bytes ASCII (permanent)
alg_be   = (alg as i32).to_be_bytes()               //  4 bytes big-endian signed int32
pk_len   = (pk_bytes.len() as u32).to_be_bytes()    //  4 bytes big-endian uint32
nonce_be = nonce.to_be_bytes()                      // 16 bytes big-endian uint128

digest   = SHA3-256(domain || alg_be || pk_len || pk_bytes || nonce_be)
id_bytes = digest[0..16]                            // leading 128 bits (NIST SP 800-107)
```

- **Default nonce**: Standard account creation uses `nonce = 0`.
- **Single-key multi-account**: A single Passkey or HSM key pair can derive multiple isolated accounts using `nonce = 0, 1, 2, ...` without storing additional post-quantum secret keys.
- **Portability**: Uses standard `SHA3-256` (FIPS 202), natively available across Rust, Python (`hashlib.sha3_256`), Go (`crypto/sha3`), and TypeScript (`@noble/hashes/sha3`).

### 4.3 Tail-Placed `nonce` & Single-Permutation Vanity Mining

Placing `nonce` at the **end** of the hash preimage allows miners to pre-absorb `(domain || alg_be || pk_len || pk_bytes)` once and clone the ~224-byte SHA3-256 sponge state per attempt. Because the remainder plus the 16-byte `nonce` is strictly less than the 136-byte SHA3-256 block rate for every supported (and future FIPS 204) key size, **every attempt costs exactly 1 `Keccak-f[1600]` permutation**:

| Algorithm | Header + Canonical PK | Full 136B Blocks | Remainder `rem` | `rem + 16B nonce` | Permutations / Attempt | Speedup vs. Leading Nonce |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `ES256` (33 B) | 56 B | 0 | 56 B | **72 B** (`< 136`) | **1** | 1× |
| `ML-DSA-44` (1,312 B) | 1,335 B | 9 | 111 B | **127 B** (`< 136`) | **1** | 10× |
| `ML-DSA-65` (1,952 B) | 1,975 B | 14 | 71 B | **87 B** (`< 136`) | **1** | **15×** |
| `ML-DSA-87` (2,592 B) | 2,615 B | 19 | 31 B | **47 B** (`< 136`) | **1** | **20×** |

This eliminates any post-quantum performance penalty without lowering the cryptographic security bound.

### 4.4 Vanity Mining Engineering Properties

1. **Bitmask fast-path**: For exact-case prefixes of length $k$, miners compare `(id_u128 & mask) == target` directly on the high $6k$ bits without Base64URL-encoding rejected candidates (e.g., `PANDA` → `(top_u32 & 0xFFFF_FFFC) == 0x3C03_4300`).
2. **Collision-free parallel sharding**: Split `nonce: u128` as `(random_session_u64 << 64) | counter_u64`. Independent threads, machines, or restarts never duplicate work and do not reveal attempt counts.
3. **Suffix constraint**: Any non-empty suffix MUST end with one of `{A, Q, g, w}` (case-insensitively `{a, q, g, w}` when `--ignore-case` is set). Any prefix starting with `AAAAAAAAAAAAAAAA` (16 `'A'`s, exact case) is rejected because it lies entirely in the reserved range.
4. **Zero-private-key outsourced mining**: Derivation depends solely on the **public key**. Unlike additive split-key vanity mining on elliptic curves (which does not apply to lattice-based `ML-DSA-65`), users can safely send their public key to an untrusted GPU cluster, receive `nonce`, and verify locally with a single SHA3-256 call.

### 4.5 Expected Vanity Search Cost

Reference throughput: 16-core modern desktop CPU running parallel single-block `Keccak-f[1600]` at **~200 MH/s** (modern GPU: **~2–10 GH/s**).

| Prefix Length $k$ | Exact Case ($64^k$) | ~16-Core CPU Time | Alphabetic Case-Insensitive ($32^k$) | ~16-Core CPU Time |
| :---: | :---: | :---: | :---: | :---: |
| `2` (e.g. `QT`) | $4{,}096$ | `< 0.1 ms` | $1{,}024$ | `< 0.1 ms` |
| `3` (e.g. `QTN`) | $262{,}144$ | `~1.3 ms` | $32{,}768$ | `~0.2 ms` |
| `4` (e.g. `PAND`) | $16.8 \times 10^6$ | `~0.08 s` | $1.05 \times 10^6$ | `~5 ms` |
| `5` (e.g. `PANDA`) | $1.07 \times 10^9$ | `~5.4 s` | $33.6 \times 10^6$ | `~0.17 s` |
| `6` (e.g. `PANDA_`) | $68.7 \times 10^9$ | `~5.7 min` | $1.07 \times 10^9$ | `~5.4 s` |
| `7` (e.g. `QUANTUM`) | $4.40 \times 10^{12}$ | `~6.1 h` | $34.4 \times 10^9$ | `~2.9 min` |
| `8` | $2.81 \times 10^{14}$ | GPU cluster | $1.10 \times 10^{12}$ | `~1.5 h` |

*(Digits, `-`, and `_` are case-neutral and always contribute a factor of $64$.)*

---

## 5. Unified Account State Model & Protocol Integration

```mermaid
flowchart LR
    ID["AccountId\n16B / u128 / 22-char Base64URL"]
    L1["AccountState (On-Chain Source of Truth)\ncredentials + pq_lock + key_epoch + tx_nonce\nbalances / stake / unbonding / gas (minted+received) / guardian"]
    ACME["AcmeAccountMeta (Gateway Protocol View)\nactive_cred_id / thumbprint\ncontacts (off-chain PII) / status / sponsor_id"]
    OWN["Ownership Indexes (value = AccountId)\nchain.cert_owners · chain.identity_registry\ncert_id_to_account · orders · authzs"]

    ID --> L1
    ID --> ACME
    ACME -- "JWS verification & pq_lock read directly" --> L1
    OWN --> ID
```

### 5.1 On-Chain `AccountState` (Single Source of Truth)

Stored in `QuantumTrustChain.accounts: BTreeMap<AccountId, AccountState>` and committed under the `QTN-STATE-V8|ACCT|` namespace of the unified state root (`state_root`), so a light client can verify inclusion or exclusion of one account against a finalized block (`GET /chain/account/{id}/proof`, `qtn-cli verify account-proof`):

- **Identity & Auth**: `account_id` (`AccountId`), `credentials` (`BTreeMap<cred_id, PasskeyCredential>`), `pq_lock` (`bool`, irreversible quantum ratchet blocking `ES256` across **both** L1 transactions and ACME requests), `key_epoch` (`u64`), `tx_nonce` (`u64`), `guardian_account` (`Option<AccountId>`, non-self, non-reserved).
- **Four-State Balances, Tiered Staking & `RANDAO` State (`1 QTN = 1_000_000 uQTN`)**: `liquid_uqtn`, `locked_bond_uqtn`, `delegated_uqtn`, `unbonding_uqtn` + `unbond_unlock_unix_ms` (CBOR key `15`, physical BFT wall-clock unlock timestamp; `unbond_unlock_height` retained as clockless fallback), `is_l2_signer: bool` (CBOR key `14`: **14-day** cooldown for L1 validators/delegators, **28-day** cooldown for L2 threshold-HSM signers), and proposer stateless-seed `RANDAO` fields `randao_nonce: u64` (key `16`) + `randao_commit: [u8; 32]` (key `17`).
- **Pure-BME One-Hop `Gas`**: `minted_gas: u64` (1-hop transferable, minted via 100% permanent `QTN` burns in `BurnQtnForGas`) and `received_gas: u64` (0-hop consume-only, credited by `TransferGas`; spent **before** `minted_gas`). All accounts have identical rights; bonded stake does **not** mint free `Gas`.
- **Staking rewards** are not an `AccountState` field: they accrue in the separate `StakingRewardLedger` (committed under `QTN-STATE-V8|REWARD|` inside `state_root`) and are withdrawn with `ClaimStakingRewards`; `GET /chain/account/{id}` reports them as `pendingStakingRewards` (`validatorUqtn`, `signerUqtn`).
- `derivation_nonce` is verified once at account creation and is not stored in hot `AccountState`.

### 5.2 Gateway `AcmeAccountMeta` (Off-Chain Protocol View)

Keyed directly by `AccountId` without duplicating authoritative keys or `pq_lock`:

- `account_id`: Identical to on-chain `AccountState.account_id`.
- `active_cred_id`: References the currently active ACME credential inside on-chain `AccountState.credentials`.
- `thumbprint`: Cached RFC 7638 JWK thumbprint for reverse lookup (kept unique across active ACME accounts per RFC 8555).
- `contacts`: Off-chain contact URIs (e.g. `mailto:`), kept out of consensus state for privacy minimization.
- `status`: `valid` | `deactivated`. Deactivating ACME access **does not** freeze on-chain `QTN` balances or staking.
- `sponsor_id`: Optional Web2 EAB sponsor identifier referencing a standard registered on-chain `AccountId`.

Because ACME JWS verification reads `credentials[active_cred_id]` and `pq_lock` **directly from on-chain `AccountState`**, enabling `pq_lock` or revoking a key on-chain takes effect on the ACME gateway immediately with zero split-brain drift.

### 5.3 Unified Routes, Ownership & `vetKD` Binding

- **REST / ACME routes**:
  - `GET /chain/account/{22-b64url}`
  - `POST /acme/acct/{22-b64url}` and `POST /acme/acct/{22-b64url}/orders`
  - ACME `kid`: `{base_url}/acme/acct/{22-b64url}`
- **Certificate & URI ownership**: `chain.cert_owners` (`serial_be -> AccountId`), `chain.identity_registry` (`identity_uri -> IdentityRegistration`), `cert_id_to_account`, `AcmeOrder.account_id`, and `AcmeAuthz.account_id` all store `AccountId` directly.
- **`PQ-vetKD` identity binding**: `DeriveVetKdIdentityKey` and `POST /pki/vetkd/derive` bind scoped identities via `VetKdIdentityScope` — `AccountPrivate { owner }` (`"self:{22-char-b64url}"` + `sub_identity`, authorized exclusively by `owner`), `VerifiedDomain { identity_uri }` (`"dacme:{identity_uri}"`, authorized by corroborated DNS / `IdentityRegistry` ownership), `TimeLock { unlock_height }` (`"timelock:{unlock_height}"`, permissionless once `height >= unlock_height`), `TimeLockUnixSec { unlock_unix_secs }` (`"chain:{chain_id}|timelock-utc:{secs}"`, default sub-identity `"public"`, permissionless once BFT clock reaches `unlock_unix_secs * 1000` and archivable write-once into `NS_BEACON`), and consensus-only `BeaconRound { round }` (`"chain:{chain_id}|beacon-round:{round}"`, default sub-identity `"seed"`), while retaining legacy `CallAppVaultDerive` (`"{22-char-b64url}:{identity_suffix}"`) compatibility.
- **Web2 EAB Sponsors**: Sponsors are standard registered user accounts (`AccountId > u32::MAX`) mapped from EAB `kid -> AccountId` (configured explicitly or derived via `derive_account_id(ML-DSA-65, pk, 0)` on devnet genesis).

### 5.4 Registration & Mandatory Proof of Possession (PoP)

```mermaid
sequenceDiagram
    participant U as Client / qtn-cli / Certbot
    participant G as Unified HTTP Gateway
    participant K as QuantumTrustChain Kernel

    alt On-Chain RegisterAccount Tx
        U->>G: POST /chain/tx (new_account_id, initial_cred, derivation_nonce, initial_pop, pq_lock, ...)
        G->>K: produce_and_finalize_block
        K->>K: 1. Validate canonical initial_cred (ES256 = 33B compressed)
        K->>K: 2. Assert derive_account_id(alg, pk, derivation_nonce) == new_account_id
        K->>K: 3. Assert !new_account_id.is_system_reserved()
        K->>K: 4. Assert !accounts.contains_key(&new_account_id)
        K->>K: 5. Verify mandatory COSE_Sign1 initial_pop signed by initial_cred
        K->>K: 6. Verify pq_lock / funding & commit AccountState atomically
        K-->>U: 200 OK (Finalized)
    else ACME POST /acme/new-account
        U->>G: JWS(jwk) { contact, [accountNonce], [accountId], [externalAccountBinding] }
        G->>G: Verify outer JWS (intrinsic PoP) & canonicalize JWK public key
        G->>K: If accountNonce omitted -> lookup thumbprint else default nonce = "0"<br/>Derive & assert accountId + !is_system_reserved()<br/>Reuse existing on-chain account if pk matches (409 otherwise), or register new
        G-->>U: 201 Created / 200 OK (Location: {base}/acme/acct/{22-b64url})
    end
```

**On-chain `RegisterAccount` PoP envelope (`initial_pop`)**:
- Signed by `initial_cred` as an RFC 9052 `COSE_Sign1` message (`alg = -49` for `ML-DSA-65` with context `b"webauthn-cose-49-mldsa65-rfc9964"`, or `alg = -7` for `ES256`).
- **Payload**: `SHA3-256("QTN-ACCOUNT-POP-V5|" || len_str(chain_id) || new_account_id[16] || nonce_be128 || len_str(cred_id) || pq_lock_u8)`.
- **External AAD**: `"QTN-COSE-POP-V5|" || u32be(len(chain_id)) || chain_id || new_account_id[16] || nonce_be128`.
- **Properties**: Prevents mempool front-running of `cred_id`/`pq_lock` and prevents permanently locking initial funds behind an unowned public key.

**ACME `POST /acme/key-change` (RFC 8555 §7.3.5)**:
- Reads `pq_lock` from on-chain `AccountState` and rejects classical new keys whenever `pq_lock` is active or requested.
- Inserts the new credential on-chain (`acme-rot-{key_epoch + 1}`), increments `key_epoch`, switches `AcmeAccountMeta.active_cred_id` and `thumbprint` (immediately invalidating the old key for ACME), and keeps `AccountId` unchanged.
- **Old on-chain credential retention**: By default the previous credential remains in `AccountState.credentials` (preventing accidental lockout of shared Passkey logins). Passing `"revokeOldChainKey": true` in the inner JWS payload removes the previous active credential immediately after inserting the new one.

---

## 6. Cryptographic Security & Threat Model

| Attack Vector | Classical Cost | Quantum Cost | Protocol Defenses | Residual Risk |
| :--- | :---: | :---: | :--- | :---: |
| **Targeted preimage / 2nd-preimage** (forge `(pk', nonce')` for a specific `AccountId`) | $2^{128}$ | $2^{64}$ serial Grover depth | Already-registered accounts cannot be overwritten; tx authentication verifies the full stored on-chain public key (`ML-DSA-65` FIPS 204 L3) | **Negligible** |
| **Multi-target preimage** (hit any of $N = 2^{30}$ accounts) | $2^{98}$ | $2^{49}$ serial Grover depth | Registered accounts are immune to takeover; `TransferQtn` forbids sending to unregistered IDs | **Negligible** |
| **Offline birthday collision** (single actor creates `(pk1, n1)` & `(pk2, n2)` with same ID) | $2^{64}$ | $O(2^{42.7})$ BHT (QRAM) / $\sim 2^{51.2}$ CNS | Permanent occupancy (no account deletion/recycling) + no transfers to unregistered addresses block counterfactual bait-and-switch | **Low / Bounded** |
| **Mempool registration front-running** | $O(1)$ | $O(1)$ | `AccountId` binds `pk`; mandatory `COSE_Sign1` PoP (or ACME JWS) prevents tampering with `cred_id` or `pq_lock` | **Mitigated** |
| **Encoding malleability** (trailing bits, 65B P-256, JS floats) | $O(1)$ | $O(1)$ | Strict `{A, Q, g, w}` 22nd char, canonical 33B SEC1, JSON decimal string & CBOR `bstr(16)` for `u128` | **Eliminated** |
| **Vanity address poisoning** | $64^k$ | — | Fixed 22-char length enables full, untruncated display in all UIs and logs | **Low** |

> [!NOTE]
> If future protocol upgrades introduce counterfactual funding (transfers to unregistered addresses), those flows SHOULD commit to the full 256-bit `SHA3-256` digest rather than relying on 128-bit collision resistance alone.

---

## 7. Domain Separation Tags

| Domain Tag | Scope |
| :--- | :--- |
| `QTN-ACCOUNT-ID\|` | `derive_account_id(alg, canonical_pk, nonce)` |
| `QTN-ADDR-CHK\|` | Optional 4-char Base64URL UX checksum |
| `QTN-ACCOUNT-POP-V5\|` | `RegisterAccount` `COSE_Sign1` PoP payload digest |
| `QTN-COSE-POP-V5\|` | `RegisterAccount` `COSE_Sign1` PoP `external_aad` |
| `QTN-ACCT-V6\|` | `AccountState::canonical_hash()` |
| `QTN-STATE-V8\|<NS>\|` | Unified 17-namespace `QtnStateDb` hashed state keys ([RFC-002](storage-architecture-rfc.md)) |
| `QTN-RANDAO-SEED-V1\|` / `QTN-RANDAO-SECRET-V1\|` / `QTN-RANDAO-COMMIT-V1\|` | Validator stateless-seed `RANDAO` derivation & commitment verification |
| `QTN-FAST-BEACON-V1\|` / `QTN-STRONG-BEACON-V1\|` / `QTN-RANDOM-TAPE-V1\|` | Per-block `FastBeacon`, zero-bias `PQ-vetKD` `StrongBeacon`, and `derive_onchain_randomness` |
| `QTN-VETKD-PUBLIC-TPK-SEED-V1\|` | Deterministic public `RLWE-2048` transport keypair `derive_public_transport_keypair` |
| `QTN-STATE-ROOT-V8\|` | Standalone state root binding `(leaf_count, merkle_root)` |
| `QTN-STATE-LEAF-V8\|` / `QTN-STATE-NODE-V8\|` | Standalone binary Merkle leaf & internal node domain tags (`state_delta.rs`) |
| `QTN-PASSKEY-TX-V5\|` | `SignedPasskeyTx::signing_digest()` |
| `QTN-COSE-TX-V5\|` | `SignedPasskeyTx` `COSE_Sign1` `external_aad` |
| `QTN-SYSTEM-OP-V7\|` | `SystemOp::digest()` (gateway-executed system operation) |
| `QTN-SYSTEM-OPS-ROOT-V7\|` | `compute_system_ops_root()` (a block's system-op journal) |
| `QTN-GATEWAY-OP-V7\|` | Unified gateway fee settlement digest |
| `QTN-TX-SERIAL-V7\|` | `derive_serial_16(block_entropy, tx_index)` (threshold X.509 serials) |
| `QTN-BLOCK-ACCOUNTING-V8\|` | Per-block E-RoT emission, burn-recycling, and five-pool accounting root (`block.rs`) |
| `QTN-BLOCK-STATE-ROOT-V8\|` | `FinalizedPublicBlock::compute_state_root()` |
| `QTN-BLOCK-HEADER-V8\|` | `FinalizedPublicBlock::header_hash()` |
| `QTN-MTC-DUAL-TRACK-ROOT-V3\|` | Dual-track IETF PLANTS height-8 tiled transparency commitment (`ct_mmb_root`) |
| `QTN-THRESHOLD-21\|` | Length-prefixed SHA3-256 domain envelope for Simplex threshold protocol orders, votes, and evidence |
| `QTN-SIG-SHARE-V1\|` | `WireSigShareBundle` replica `COSE_Sign1` `external_aad` |
| `QTN-WIRE-SIG-SHARE-DIGEST-V1\|` | `WireSigShareBundle::canonical_digest()` (signed payload & equivocation proof) |
| `QTN-SLOT-MASK-V1\|` | `WireSlotMaskOpening` replica `COSE_Sign1` `external_aad` |
| `QTN-WIRE-SLOT-MASK-DIGEST-V1\|` | `WireSlotMaskOpening::canonical_digest()` (disputed-slot mask opening) |
| `QTN-RESHARE-SELFTEST-V1\|` | `compute_reshare_selftest_digest()` (epoch activation self-test message) |
| `QTN-VETKD-SELFTEST-ATTEST-V1\|` | `VetKdSelfTestAttestation` per-member `ML-DSA-65` cosignature payload (context `qtn-vetkd-selftest-v1`) |
| `QTN-RESHARE-AEAD-KEY-V1\|` | `ML-KEM-768` sub-share `ChaCha20-Poly1305` AEAD key derivation (`crates/qtn-zk`) |
| `QTN-OFFLINE-AEAD-KEY-21\|` | Offline delivery key bound to session, recipient key fingerprint, shared secret and KEM ciphertext |
| `QTN-RESHARE-SUBSHARE-AAD-V2\|` | `ML-KEM-768` sub-share AEAD associated data binding `(rotation_id, slot, epoch, dealer, receiver, D_{i,j})` |
| `QTN-ZK-RESHARE-DEAL-FS-V2\|` | Plonky3 `ReshareDealAir` Fiat-Shamir challenge seed (`crates/qtn-zk`) |
| `QTN-ZK-RESHARE-ACC-FS-V2\|` | Plonky3 `ReshareAccAir` Fiat-Shamir challenge seed (`crates/qtn-zk`) |
| `QTN-ZK-SIGN-DISPUTE-FS-V1\|` | Plonky3 `SignDisputeAir` Fiat-Shamir challenge seed (after committing `C_Q`) |
| `QTN-ZK-FS-XOF-V1\|` | `FsChallengeStream` SHA3-256 counter-mode XOF for 31-bit `KoalaBear` quintic-extension ($\mathbb{F}_{p^5}$) and lattice ring challenges |
| `QSHR` / `QSUB` / `QNON` / `QSGQ` / `QVTR` / `QVPT` / `QVEX` | 4-byte `ascii_tag4` `Poseidon2KoalaBear<16>` domain tags (`poseidon.rs`) for $C_i^{(e)}$, $D_{i,j}$, $Y_i^{(b,s)}$, $C_Q$, and Module-MP12 `PQ-vetKD` trapdoor, perturbation, and extraction commitments |

---

## 8. Deterministic Test Vectors

### 8.1 Derivation Vectors

**ES256 (`alg = -7`) — NIST P-256 Generator $G$ (canonical 33-byte compressed SEC1)**:
`pk_hex = 036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296`

| `nonce` (`u128`) | 16-Byte Hex | `u128` (Decimal) | 22-Char Base64URL | Notes |
| :---: | :--- | :--- | :--- | :--- |
| `0` | `b53b233a14e8c90bef47c8606bab34ec` | `240897327237764001863865502740890989804` | `tTsjOhToyQvvR8hga6s07A` | Default account |
| `1` | `f35135f0fe31a5e3e18fe438081a08c3` | `323424073082413088369426380524348901571` | `81E18P4xpePhj-Q4CBoIww` | Second sub-account |
| `316877` | `41335dcdb7fc690cda70e454652248b2` | `86666529428612165166772144076600002738` | `QTNdzbf8aQzacORUZSJIsg` | Vanity prefix `QTN` |

**ML-DSA-65 (`alg = -49`) — Formula Check Input `[0x00; 1952]`** *(hash layout check only; not a valid FIPS 204 key)*:
- `nonce = 0` → `hex = 7df6c35fb8cdacf7690fd4c172277db4` · `u128 = 167434767154056091051538960570059816372` · `b64u = ffbDX7jNrPdpD9TBcid9tA`

**Boundary Vectors**:
- `u128::MAX` → `hex = ffffffffffffffffffffffffffffffff` → `b64u = _____________________w`
- `u32::MAX` → `hex = 000000000000000000000000ffffffff` → `b64u = AAAAAAAAAAAAAAAA_____w` (reserved)
- `u32::MAX + 1` → `hex = 00000000000000000000000100000000` → `b64u = AAAAAAAAAAAAAAABAAAAAA` (registrable)

### 8.2 Invalid String Rejection Vectors

| Input | Reason Rejected |
| :--- | :--- |
| `tTsjOhToyQvvR8hga6s07A==` | Contains `=` padding |
| `tTsjOhToyQvvR8hga6s07` | Length 21 (expected 22) |
| `tTsjOhToyQvvR8hga6s07AA` | Length 23 (expected 22) |
| `tTsjOhToyQvv+8hga6s07A` | Non-URL-safe character `+` |
| `tTsjOhToyQvv/8hga6s07A` | Non-URL-safe character `/` |
| ` tTsjOhToyQvvR8hga6s07A` | Leading whitespace |
| `tTsjOhToyQvvR8hga6s07B` | Non-zero trailing 4 bits (`'B'` ∉ `{A, Q, g, w}`) |
| `AAAAAAAAAAAAAAAAAAAAAR` | Non-zero trailing 4 bits (aliases `SIGNER_POOL`) |
| `_____________________x` | Non-zero trailing 4 bits (`'x'` ∉ `{A, Q, g, w}`) |

---

## 9. CLI Quick Reference

```bash
# Generate a standard account key (derivation_nonce = "0")
qtn-cli keygen --alg mldsa65 --out ./alice.json

# Generate a key and mine a vanity AccountId in parallel
qtn-cli keygen --alg mldsa65 --prefix PANDA --out ./alice.json

# Re-mine a vanity AccountId for an existing keyfile (keeps private key)
qtn-cli vanity --key ./alice.json --prefix PANDA --ignore-case --threads 16

# Zero-private-key outsourced vanity mining (public key only)
qtn-cli vanity --alg mldsa65 --pubkey <hex> --prefix PANDA

# Inspect an account (supports leading '-' via --id=...)
qtn-cli account --id=PANDAx...w

# Sponsor and register a new account on-chain (automatically signs COSE_Sign1 PoP)
qtn-cli tx register-account --key ./sponsor.json --new-key ./alice.json --bond 10 --liquid 2 --pq-lock --cbor
```

`qtn-cli` keyfiles store `account_id` (22-char Base64URL) and `derivation_nonce` (canonical decimal `u128` string). ACME `kid` is derived deterministically as `{base_url}/acme/acct/{account_id}`.
