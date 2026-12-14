# `PQ-vetKD`: Post-Quantum Threshold Key Derivation & Offline Encryption

> **Language**: English | [简体中文](pq-vetkd.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Protocol Blueprint](blueprint.md) · [AccountId Spec](account-id-design.md) · [User Guide](user-guide.md)

This guide introduces **`PQ-vetKD`** (*Post-Quantum Verifiably Encrypted Threshold Key Derivation*), QuantumTrust Network's decentralized key-derivation and offline Identity-Based Encryption (`IBE`) subsystem. It is written for application developers and general technical readers who want to understand what `PQ-vetKD` unlocks, how it stays private even from the nodes running it, and how to use it in real applications.

---

## 1. The Developer's Key-Management Dilemma

Suppose you are building an encrypted cloud vault, an autonomous AI agent secret store, a cross-device password manager, or a sealed-bid auction. Today you face an uncomfortable trade-off:

- **Option A — Centralized Cloud KMS (AWS KMS, GCP KMS, hosted Vault)**: You get programmable access policies and account recovery, **but one cloud provider holds the master secret** and represents a single point of breach, outage, or compulsion.
- **Option B — Pure Local Seed Phrase**: You eliminate central custodians, **but**:
  1. You cannot encrypt data *to* a domain, service, or user before they generate and publish a public key;
  2. Losing a local device without backing up raw keys elsewhere means permanent data loss;
  3. You cannot build **trustless time-lock encryption** ("encrypt a payload today that becomes decryptable at block height `500,000` even if the sender disappears").

**`PQ-vetKD` provides a third path**:

- The network maintains a single, compact, post-quantum **Master Public Key (`MPK`)** whose underlying lattice trapdoor is split across an independent `t-of-n` threshold committee — **no single node ever holds the master secret**.
- **Senders encrypt 100% offline** in ~30 microseconds (`0 Gas`, `0 RPC`, `0` client zero-knowledge proofs) to *any policy-scoped identity string* — before the recipient has ever come online!
- **Authorized receivers extract their identity key once** in a single blinded round: each signer encrypts its partial share directly under the receiver's ephemeral post-quantum transport key and attaches a `KoalaBear` STARK proof of honesty, so **validators, gateways, and network observers learn zero bits of the derived key**.
- Once extracted and locally verified, that key decrypts **unlimited** past and future ciphertexts offline in ~34 microseconds each.

---

## 2. Three Built-In Policy Scopes (`VetKdIdentityScope`)

Every `PQ-vetKD` identity belongs to one of three strongly-typed on-chain authorization scopes (`crates/qtn-core/src/pq_vetkd.rs`):

| Scope Variant | Canonical Identity Prefix | Who Can Encrypt? | Who Can Extract the Decryption Key? | Everyday Use Cases |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`** | `"self:<AccountId>"` + `sub_identity` | Anyone offline with `MPK` (usually the account owner across devices) | **Only `owner`**, proven via a Passkey (`COSE_Sign1`) or account transaction (including after guardian social recovery) | Passkey-recoverable app vaults, cross-device E2EE database keys, deterministic agent sub-keys |
| **`VerifiedDomain`** | `"dacme:<identity_uri>"` | Anyone offline with `MPK` knowing the target domain or agent URI | **Only the account proving live `dACME` DNS / `IdentityRegistry` ownership** of that domain or URI | Bootstrapping secrets to a server or AI agent (`agent://...`, `https://...`) before its first boot |
| **`TimeLock`** | `"timelock:<unlock_height>"` + `sub_identity` | Anyone offline with `MPK` | **Nobody** before `height < unlock_height`; **anyone permissionlessly** once `height >= unlock_height` | Sealed-bid auctions, scheduled vulnerability disclosures, encrypted mempools, dead-man switches |

---

## 3. Intuition: How Lattice Trapdoor IBE & Blinded Extraction Work

You do not need deep lattice theory to grasp the four moving parts behind `PQ-vetKD`.

```mermaid
sequenceDiagram
    participant S as "Sender (100% Offline)"
    participant C as "QTN L1 Consensus"
    participant K as "t-of-n qtn-signer Committee"
    participant R as "Receiver (Client)"

    Note over S: Has public MPK = (rho_A, B)
    S->>S: "1. Hash (scope, identity) -> target u_id"
    S->>R: "Send FO-IBE Ciphertext (~30 us, 0 Gas, 0 RPC)"

    Note over R: Wants reusable key sk_id
    R->>R: "2. Generate ephemeral RLWE-2048 (tpk, tsk)"
    R->>C: "DeriveVetKdIdentityKey (scope, sub_id, tpk) [50 Gas]"
    C->>K: "Finalized authorization order"
    K->>K: "3. Sample blinded share under tpk + KoalaBear STARK"
    K->>R: "AggregatedEncryptedVetKdShare + verified receipt"
    R->>R: "4. Unblind with tsk & check [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. Decrypt unlimited ciphertexts offline (~34 us each)"
```

### 3.1 The Lattice Lock: Easy to Check, Hard to Invert Without the Trapdoor

Arithmetic runs over degree-256 polynomials modulo the 30-bit NTT-friendly prime $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ ($R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$).

1. **Master Public Key (`MPK = (rho_A, B)`)**: Defines a public lattice matrix $[A_0 \mid B]$ of dimensions $6 \times 42$ (`k = 6, m_0 = 12, m_1 = 30`).
2. **Identity Target ($\mathbf{u}_{\mathsf{id}}$)**: Any scoped identity string hashes deterministically via `SHAKE256` into a 6-polynomial target vector $\mathbf{u}_{\mathsf{id}} \in R_Q^6$.
3. **Identity Secret Key ($\mathbf{sk}_{\mathsf{id}}$)**: A *short* 42-polynomial vector (every coefficient bounded by $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 300{,}000$) satisfying:
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

Without the secret **Micciancio-Peikert (`Module-MP12`) Gadget Trapdoor $R$**, finding a short $\mathbf{sk}_{\mathsf{id}}$ for a chosen $\mathbf{u}_{\mathsf{id}}$ requires solving hard Module-SIS / Module-LWE lattice problems (`148.0 bits` classical / `134.4 bits` quantum Core-SVP). With secret shares of $R$, the committee can jointly sample a valid short $\mathbf{sk}_{\mathsf{id}}$ on demand.

### 3.2 Pure Offline Sender Encryption (`~30 µs`, `0` STARK, `0` RPC)

Because $\mathbf{u}_{\mathsf{id}}$ can be computed from the identity string alone, a sender never talks to the blockchain to encrypt:

- Using **Dual-Regev Fujisaki-Okamoto (`FO`) IND-CCA2** encryption (`crates/qtn-core/src/pq_vetkd.rs`), the sender encapsulates a `256-bit` symmetric key to `(MPK, u_id)` and encrypts the payload with authenticated symmetric encryption.
- **No client STARK proof is required**: FO re-encryption during decryption automatically rejects malformed ciphertexts with full IND-CCA2 security.
- Measured on Apple Silicon (`--release`), offline encryption takes **~30 µs** when `A_0` is cached (~131 µs cold) and produces a `40,656-byte` post-quantum ciphertext header.

### 3.3 Blinded 1-Round Extraction + `KoalaBear` STARK Proof

If signers simply returned their partial shares of $\mathbf{sk}_{\mathsf{id}}$ in plaintext over the network, any validator or gateway relaying the response could assemble $\mathbf{sk}_{\mathsf{id}}$ and read the user's messages!

QuantumTrust prevents this using **verifiably encrypted shares**:

1. **Ephemeral Ring-LWE Transport Key (`tpk`, `tsk`)**: Before requesting extraction, the client generates a fresh post-quantum transport keypair over the larger degree-2048 polynomial ring $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$. Eight degree-256 polynomials pack cleanly into a single degree-2048 polynomial.
2. **Blinded Partial Share + Zero-Knowledge Proof**: Each signer checks that the L1 block finalized the user's authorization (`50 Gas` prepaid; failed attempts consume only `10 Gas` per finalized attempt and refund the remainder), encrypts its partial lattice share directly under `tpk`, and proves in zero knowledge via **`VetKdExtractShareAir`** (`112 columns × 4,096 rows` over 31-bit `KoalaBear`, `133.30-bit` composite soundness, `<= 384 KiB` streamed proof envelope) that the ciphertext genuinely contains a well-formed share derived from its committed trapdoor share.
3. **Homomorphic Aggregation**: Because Ring-LWE ciphertexts are additively homomorphic modulo $Q$, the verified encrypted shares combine cleanly into one compact `AggregatedEncryptedVetKdShare` (`8` packed `u` polynomials + `84` packed `v` polynomials).

### 3.4 Zero-Trust Local Verification & Unlimited Offline Decryption

When the receiver downloads the aggregated ciphertext and decrypts it locally with `tsk` to obtain $\mathbf{sk}_{\mathsf{id}}$, **the client does not have to trust the gateway or aggregator at all**. It immediately checks two elementary equations in microseconds:

1. **Exact algebraic match**: $[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **Short norm bound**: $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 300{,}000$

If both pass, $\mathbf{sk}_{\mathsf{id}}$ is mathematically guaranteed to decrypt every FO-IBE ciphertext ever created for that identity — completely offline, in **~34 µs** per message, forever.

---

## 4. `MPK`-Invariant Committee Rotation (5-Year Time-Locks Actually Work)

Imagine encrypting a time-locked will or escrow archive today for a block height 3 years in the future. Over those 3 years, the L2 signer committee will rotate dozens of times as operators join and leave. If rotating the committee changed `MPK`, your old ciphertext would become permanently undecryptable!

In QuantumTrust:

- Committee resharing (`ReshareDealAir` and `ReshareAccAir`, supporting arbitrary dynamic `t-of-n` $\rightarrow$ `t'-of-n'` rosters and `NodeId > 20`) re-splits the secret trapdoor shares $R$ over $Q = 1{,}073{,}479{,}681$ while keeping **`MPK = (rho_A, B)` bit-for-bit identical**.
- Each master key epoch enforces a conservative **`2^20` (`1,048,576`) extraction query cap** (`VETKD_MAX_QUERIES_PER_MASTER_KEY`) so lattice preimage samples remain safely within statistical security bounds.

---

## 5. Key Parameters & Performance Summary

| Parameter / Metric | Value in `qtn` | Notes |
| :--- | :--- | :--- |
| **Lattice Construction** | Module-MP12 Gadget Trapdoor + Dual-Regev FO-IBE | Ring $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$, $Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **Dimensions & Bounds** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ polys · $\sigma_G = 150, \sigma_{\text{pre}} = 50{,}000, \beta_{\text{sk}} = 300{,}000$ |
| **Lattice Security (Core-SVP)** | `148.0 bits` classical / `134.4 bits` quantum | Master public key & offline FO-IBE ciphertext security |
| **Offline Sender Encryption** | **~30 µs** (cached `A_0`) / ~131 µs (cold) | `40,656 B` ciphertext · `0 Gas` · `0 RPC` · `0` client STARK |
| **Extraction Proof (`VetKdExtractShareAir`)** | `112 cols × 4,096 rows` (`KoalaBear` deg-5) | `133.30-bit` composite soundness · `<= 384 KiB` streamed proof |
| **Extraction Cost & Query Cap** | `50 Gas` (`10 Gas` per finalized failed attempt) | `2^20` extractions per master key; unlimited offline decrypts thereafter (**~34 µs**) |

---

## 6. Hands-On CLI Walkthrough

You can test the entire offline-encrypt $\rightarrow$ blinded-derive $\rightarrow$ local-decrypt loop against a local `qtn-core` simulator in under a minute:

```bash
# 1. Start a local development node in Terminal 1 (default HTTP port 18880)
cargo run --release -p qtn-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. Create a post-quantum ML-DSA-65 account, fund it, and mint Gas in Terminal 2
cargo run --release -p qtn-cli -- keygen --alg mldsa65 --out /tmp/alice.json
cargo run --release -p qtn-cli -- faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
cargo run --release -p qtn-cli -- tx burn-gas --key /tmp/alice.json --gas 200 --cbor

# 3. Save the network's Master Public Key (MPK) once, then encrypt 100% OFFLINE!
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

cargo run --release -p qtn-cli -- vetkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "Post-quantum offline secret!" \
  --out /tmp/cipher.json

# 4. Generate an ephemeral RLWE-2048 transport keypair & extract + self-verify sk_id once (50 Gas)
cargo run --release -p qtn-cli -- vetkd keygen-tpk --out-tpk /tmp/tpk.cbor --out-tsk /tmp/tsk.cbor
cargo run --release -p qtn-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.cbor \
  --tsk /tmp/tsk.cbor \
  --out /tmp/sk_id.cbor

# 5. Decrypt unlimited messages 100% offline (~34 us each, zero network calls)!
cargo run --release -p qtn-cli -- vetkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.cbor \
  --ct /tmp/cipher.json
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/qtn-core/src/pq_vetkd.rs`](../crates/qtn-core/src/pq_vetkd.rs) | Module-MP12 Gadget Trapdoor, `VetKdIdentityScope`, Dual-Regev FO-IBE offline `encrypt` / `decrypt`, `RLWE-2048` transport blinding, and algebraic key verification |
| [`crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs) | Distributed Schur-complement trapdoor generation and `MPK`-invariant dynamic `t-of-n` resharing |
| [`crates/qtn-core/src/vetkd_protocol.rs`](../crates/qtn-core/src/vetkd_protocol.rs) | Threshold extraction session state machine, `VetKdSelfTestAttestation`, and share aggregation |
| [`crates/qtn-zk/src/vetkd_air.rs`](../crates/qtn-zk/src/vetkd_air.rs) | `112 × 4,096` Plonky3 `KoalaBear` `VetKdExtractShareAir` zero-knowledge share-extraction proof |

---

## 7. Prototype Boundaries & Pre-Mainnet Security Gates

QuantumTrust maintains strict transparency about pre-mainnet cryptographic hardening items (note that internal wire-protocol, storage-schema, and vault-format version headers will reset to `1` when the public testnet launches):

1. **Private Distributed `SampleG` Perturbation (Pre-Mainnet Gate)**: In the current testnet prototype, multi-party `SampleG` perturbation uses a session-derived seed so replicas coordinate single-round sampling without an extra offline preprocessing sub-protocol. Before mainnet launch, `SampleG` perturbation randomness must be generated via secret distributed randomness so `u_eff` cannot be publicly recomputed across large numbers of extractions under the same master key.
2. **Dense `RLWE-2048` Transport Key (`tpk`) Distribution (Pre-Mainnet Gate)**: Ephemeral transport keys currently use sparse ternary secrets to fit comfortably inside the compact single-round `112 × 4,096` `VetKdExtractShareAir` trace budget; upgrading `tpk` to a dense secret/error distribution to match the `134+ bit` quantum target of `MPK` is scheduled before mainnet freeze.
3. **External Cryptographic Audit**: Full multi-query lattice trapdoor statistical analysis and Plonky3 `VetKdExtractShareAir` constraint verification by an independent third-party cryptography auditor are mandatory mainnet launch gates.
