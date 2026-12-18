# `PQ-vetKD`: Post-Quantum Threshold Key Derivation & Offline Encryption

> **Language**: English | [简体中文](pq-vetkd.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Trusted Time & Beacon Guide](trusted-time-and-randomness-beacon.md) · [Protocol Blueprint](blueprint.md) · [AccountId Spec](account-id-design.md) · [User Guide](user-guide.md)

This guide introduces **`PQ-vetKD`** (*Post-Quantum Verifiably Encrypted Threshold Key Derivation*), QuantumTrust Network's decentralized key-derivation and offline Identity-Based Encryption (`IBE`) subsystem. It is written for application developers and general technical readers who want to understand what `PQ-vetKD` unlocks, how it stays private even from the nodes running it, and how to use it in real applications.

---

## Multi-master study and availability

The [paper in Chinese](research/pq-vetkd/paper.zh-CN.md) and [reproduction package](research/pq-vetkd/README.md) document 1,024 failed seed decodings out of 1,024 paired trials with 17-bit rounding. The explicit-key envelope accepts only the exact 30-bit suite. Rust callers with independently authenticated publications can use `PinnedDirectory` for half-open intervals, historical keys and identity write-pointer changes. Within each purpose, generations increase and ranges may have gaps but cannot overlap. Uncovered coordinates return `MASTER_NOT_READY`. Use `verify_contiguous()` to check for internal gaps. The online directory presently certifies K₀ only. Issuance, automatic switching and cross-epoch batch resharing still need end-to-end validation.

Pass `--envelope --mpk <file> --chain-id <chain>` to both `vetkd encrypt` and `vetkd decrypt` for typed, canonical CBOR. Specify a typed scope for encryption. Legacy ciphertexts retain their format. Explicit `timelock-encrypt --public-pulse` rounds up to 600 seconds. By default exact seconds are preserved. Public UTC `extract-key` uses the explicit K₀ deterministic reference. Private identities require client-controlled transport keys.

For UTC files, `vetkd timelock-encrypt --envelope` writes canonical CBOR. The alternative `--master-key-id <64hex>` selects the same format and checks the ID against the local MPK. Pass an independently authenticated `--mpk` and the expected `--chain-id`. `timelock-decrypt` detects the envelope, checks the chain, master and UTC scope, then queries `/chain/timelock/utc/{secs}?key_id={K}` for the public identity. Supply `--key` for offline opening or a custom suffix. An explicit envelope flag or ID rejects legacy input. Without either flag, encryption still uses the legacy format and decryption also accepts legacy JSON and CBOR.

Verify a standalone K₀ entry using an independently obtained chain ID, expected K₀, minimum trusted height and consensus key digest. The output is suitable for explicit envelopes.

```sh
qtn-cli vetkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.cbor
```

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
- **Authorized receivers extract their identity key once** in an optimistic blinded round: each signer runs an active-secure **oblivious `SampleG`** protocol (`mp12_mpc.rs`) and encrypts its partial share directly under the receiver's ephemeral post-quantum transport key (`0` STARK proofs on the optimistic happy path; a `58`-query Proven Johnson-Bound `KoalaBear` STARK is invoked strictly on post-delivery challenge/dispute), so **validators, gateways, and network observers learn zero bits of the derived key**.
- Once extracted and locally verified, that key decrypts **unlimited** past and future ciphertexts offline in ~34 microseconds each.

---

## 2. Five Built-In Policy Scopes (`VetKdIdentityScope`)

Every `PQ-vetKD` identity belongs to one of five strongly-typed on-chain authorization scopes (`crates/qtn-core/src/pq_vetkd.rs`):

| Scope Variant | Canonical Identity Prefix | Who Can Encrypt? | Who Can Extract the Decryption Key? | Everyday Use Cases |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | Anyone offline with `MPK` (usually the account owner across devices) | **Only `owner`**, proven via a Passkey (`COSE_Sign1`) or account transaction (including after guardian social recovery) | Passkey-recoverable app vaults, cross-device E2EE database keys, deterministic agent sub-keys |
| **`VerifiedDomain`** | `"chain:<chain_id>\|dacme:<identity_uri>"` | Anyone offline with `MPK` knowing the target domain or agent URI | **Only the account proving live `dACME` DNS / `IdentityRegistry` ownership** of that domain or URI | Bootstrapping secrets to a server or AI agent (`agent://...`, `https://...`) before its first boot |
| **`TimeLock`** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | Anyone offline with `MPK` | **Nobody** before `height < unlock_height`; **anyone permissionlessly** once `height >= unlock_height` | Height-locked sealed-bid auctions, scheduled disclosures, dead-man switches |
| **`TimeLockUnixSec`** | `"chain:<chain_id>\|timelock-utc:<secs>"` (default sub-identity `"public"`) | Anyone offline with `MPK` for any future Unix UTC timestamp (`0 Gas`) | **Nobody** before BFT finalized clock reaches `unlock_unix_secs * 1000` (`HTTP 425 Too Early`); **anyone permissionlessly** thereafter (first `--public-tpk` extraction writes once into `NS_BEACON` as a `29,568 B` 22-bit packed lattice payload; `GET /chain/timelock/utc/{secs}` serves JSON with `Cache-Control: public, max-age=60` + `Vary: Accept`, and raw CBOR `?format=cbor` with `Cache-Control: public, max-age=31536000, immutable`) | Post-quantum `tlock`, embargoed CVE/press releases, sealed governance ballots, UTC-scheduled decryption |
| **`BeaconRound`** | `"chain:<chain_id>\|beacon-round:<round>"` (default sub-identity `"seed"`) | Certified L1 validators (`beacon_l1_validators`, `>= 10 QTN` bond) submitting encrypted 32 B entropy seeds to `NS_BEACON_BUF` | **Consensus-only (`0 Gas` automatic syscall)** using deterministic public transport keypair `tpk_pub` (`derive_public_transport_keypair`); direct user transactions are rejected (`VETKD_RESERVED_BEACON_SCOPE`) | Subset-invariant post-quantum randomness beacon (`StrongBeacon`) |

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
    K->>K: "3. Oblivious SampleG + blinded share under tpk (0 STARK happy path; 58-Q STARK on dispute)"
    K->>R: "AggregatedEncryptedVetKdShare + verified receipt"
    R->>R: "4. Unblind with tsk & check [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. Decrypt unlimited ciphertexts offline (~34 us each)"
```

### 3.1 The Lattice Lock: Easy to Check, Hard to Invert Without the Trapdoor

Arithmetic runs over degree-256 polynomials modulo the 30-bit NTT-friendly prime $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ ($R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$).

1. **Master Public Key (`MPK = (rho_A, B)`)**: Defines a public lattice matrix $[A_0 \mid B]$ of dimensions $6 \times 42$ (`k = 6, m_0 = 12, m_1 = 30`).
2. **Identity Target ($\mathbf{u}_{\mathsf{id}}$)**: Any scoped identity string hashes deterministically via `SHAKE256` into a 6-polynomial target vector $\mathbf{u}_{\mathsf{id}} \in R_Q^6$.
3. **Identity Secret Key ($\mathbf{sk}_{\mathsf{id}}$)**: A *short* 42-polynomial vector (calibrated to $\sigma_{\text{pre}} = 150{,}000$, with every coefficient bounded by $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 1{,}125{,}000$ ($7.5\sigma$) and $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 268{,}335{,}000{,}000{,}000$) satisfying:
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

Without the secret **Micciancio-Peikert (`Module-MP12`) Gadget Trapdoor $R$**, finding a short $\mathbf{sk}_{\mathsf{id}}$ for a chosen $\mathbf{u}_{\mathsf{id}}$ requires solving hard Module-SIS / Module-LWE lattice problems (`148.0 bits` classical / `134.4 bits` quantum Core-SVP). With secret shares of $R$, the committee can jointly sample a valid short $\mathbf{sk}_{\mathsf{id}}$ on demand.

### 3.2 Pure Offline Sender Encryption (`~30 µs`, `0` STARK, `0` RPC)

Because $\mathbf{u}_{\mathsf{id}}$ can be computed from the identity string alone, a sender never talks to the blockchain to encrypt:

- Using **Dual-Regev Fujisaki-Okamoto (`FO`) IND-CCA2** encryption (`crates/qtn-core/src/pq_vetkd.rs`), the sender encapsulates a `256-bit` symmetric key to `(MPK, u_id)` and encrypts the payload with authenticated symmetric encryption.
- **No client STARK proof is required**: FO re-encryption during decryption automatically rejects malformed ciphertexts with full IND-CCA2 security.
- Measured on Apple Silicon (`--release`), offline encryption takes **~30 µs** with pre-expanded `ValidatedMpk` (~131 µs cold) and produces 40,592 bytes of compact overhead (40,576-byte KEM plus a 16-byte tag), totaling 40,656 bytes for a 64-byte message (or `80 bytes` per subsequent message when paired with `vetkd_seal_session_key` + `VetKdSymmetricRatchet`).

### 3.3 Optimistic 1-Round Blinded Extraction & Dispute-Only `KoalaBear` STARK

If signers simply returned their partial shares of $\mathbf{sk}_{\mathsf{id}}$ in plaintext over the network, any validator or gateway relaying the response could assemble $\mathbf{sk}_{\mathsf{id}}$ and read the user's messages!

QuantumTrust prevents this using **dense-ternary Ring-LWE transport blinding + optimistic algebraic verification**:

1. **Ephemeral Dense-Ternary Ring-LWE Transport Key (`tpk`, `tsk`)**: Before requesting extraction, the client generates a fresh post-quantum transport keypair over the degree-2048 polynomial ring $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ with dense ternary secrets ($P(\pm 1) = 7/64$, `188.3-bit` classical / `170.9-bit` quantum Core-SVP, `> 539-bit` quantum ISD). Eight degree-256 polynomials pack cleanly into a single degree-2048 polynomial.
2. **Active-Secure Oblivious `SampleG` & Optimistic Blinded Share (`0` Happy-Path STARKs)**: Each signer verifies that L1 finalized the authorization (`50 Gas` prepaid; failure costs 10 Gas per finalized attempt with a 5 Gas minimum under the new reservation policy) and that `slot_id < capacity` in the on-chain perturbation pool (replenishable via `ReplenishVetKdPerturbationPool`). Signers then execute an active-secure **oblivious `SampleG`** protocol (`crates/qtn-core/src/mp12_mpc.rs`, `sample_g_draws = 1`, $\sigma_G = 150$, per-lane post-opening folding challenges, never revealing per-slot `SampleG` draws or trapdoor correlations), draw fresh per-slot random masking polynomials (so even public-`tpk` shares leak zero extra secret bits), and encrypt their partial lattice share directly under `tpk`. On the normal optimistic path, **zero STARK proofs are generated**; if a private-`tpk` delivery is challenged on-chain (`ChallengeDeliveredVetKd`), **`VetKdExtractShareAir`** (`crates/qtn-zk/src/vetkd_share.rs`, `112 columns × 4,096 rows` over 31-bit `KoalaBear`, **`58` FRI queries**, `131.70-bit` unconditional Proven Johnson-Bound / `134.12-bit` conjectured soundness, `<= 384 KiB` streamed envelope) verifies each signer's STARK against the witness-certified per-signer `output_digests` (slashing invalid or equivocated shares and refunding `paid_gas` to `received_gas`, while `FinalizeVetKdChallenge` upholds Protocol 21's non-slashing silence rule and requires an algebraic `VetKdInvalidDeliveryProof` before refunding unanswered challenges).
3. **Homomorphic Aggregation**: Because Ring-LWE ciphertexts are additively homomorphic modulo $Q$, the encrypted shares combine cleanly into one compact `AggregatedEncryptedVetKdShare` (`8` packed `u` polynomials + `84` packed `v` polynomials).

For public beacons and UTC timelocks, the chain ID, canonical scope and identity determine the transport keypair. Nodes cache up to 64 public pairs and reuse their transformed polynomials. Randomly generated client transport keys stay outside this cache. Every recovered identity key still undergoes the full algebraic check.

### 3.4 Zero-Trust Local Verification & Unlimited Offline Decryption

When the receiver downloads the aggregated ciphertext and decrypts it locally with `tsk` to obtain $\mathbf{sk}_{\mathsf{id}}$, **the client does not have to trust the gateway or aggregator at all**. It immediately checks exact algebraic and Euclidean/infinity norm bounds in microseconds:

1. **Exact algebraic match**: $[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **Calibrated norm bounds**: $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 1{,}125{,}000$ ($7.5\sigma$) and Euclidean norm $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 268{,}335{,}000{,}000{,}000$ (`VETKD_MAX_SK_L2_SQ`)

After verification the key is reusable offline for the same MPK, chain and identity. Each ciphertext still requires FO re-encryption and authentication checks. Section 7 discusses failure probabilities and parameter assumptions. For public broadcast scopes (`BeaconRound` and public `TimeLockUnixSec` archival), `derive_public_transport_keypair(chain_id, scope, identity)` deterministically derives `(tpk_pub, tsk_pub)` from public inputs so every L1 node can unblind and verify the exact same `AggregatedEncryptedVetKdShare` without modifying any L2 `qtn-signer` vault or `VetKdExtractShareAir` circuit, and `PackedVetKdIdentityKeyV3` packs the 42-polynomial key in 22-bit offset-binary (`29,568 B` raw lattice payload).

---

## 4. `MPK`-Invariant Committee Rotation (5-Year Time-Locks Actually Work)

Imagine encrypting a time-locked will or escrow archive today for a block height 3 years in the future. Over those 3 years, the L2 signer committee will rotate dozens of times as operators join and leave. If rotating the committee changed `MPK`, your old ciphertext would become permanently undecryptable!

In QuantumTrust:

- Committee resharing (`ReshareDealAir` and `ReshareAccAir`, supporting arbitrary dynamic `t-of-n` $\rightarrow$ `t'-of-n'` rosters and `NodeId > 20`) re-splits the secret trapdoor shares $R$ over $Q = 1{,}073{,}479{,}681$ while keeping **`MPK = (rho_A, B)` bit-for-bit identical**.
- Protocol 21 enforces **1,048,576 authorizations per master over its lifetime** (`threshold::MASTER_LIMIT`). Neither replenishment nor resharing resets usage. A policy cap alone does not establish the statistical security of repeated sampling.

---

The client submits one extraction request. With `mpc_peers` configured, the selected holders form an authenticated Mesh. The supervisor starts the job, collects encrypted contributions and streams them to witnesses. Each holder receives the same envelope commitments and only its own private ciphertext. Signatures, AEAD and PRG inputs use a checked, two-byte big-endian round number. Holders authorize approval, sampling and derivation. A witness may reuse a fresh derivation authorization once for the same decision and vault checkpoint. Nine successful holders need 27 authorization checks in this case. Each check can contact multiple validators.

With a threshold of at least three, including even thresholds, idle holders can prepare secret random bits, six-bit indicator vectors and multiplication masks for one future operation. This uses fresh link secrets, checks the multiplication tape and keeps the result only in RAM. All participants must agree on the preparation digest. If an order arrives before the next poll, the driver checks the same group once for a completed result. A change of holder or worker process invalidates the preparation. The worker closes unfinished sessions before reusing its Mesh port.

The online circuit indexes the shared indicators with public masked digits, computes borrows in parallel and checks the multiplication tape and masked syndrome before releasing the difference. The seven independent lanes fold 32 inputs at a time and retain commit then reveal challenges. With preparation, nine holders perform 25 online exchanges plus a final Mesh digest confirmation. On cold start, a roster change or a cache miss they can generate randomness online. Include preparation, validator requests, disk, transport and finality when measuring sustained throughput.

The public `rho_a`, `b_packed` and `mpk_digest` stay fixed. Extraction uses the proven epoch’s `threshold` and `num_parties`. Retain the corresponding epoch parameters for historical receipts. With offline `--mpk`, pass `--chain-id` for a custom chain. An empty UTC suffix becomes `public`. Other suffixes are 1–128 bytes from `[A-Za-z0-9._:/@+-]`. The chain-aware helpers are `try_vetkd_ibe_encrypt_scoped` and `client_recover_scoped_identity_key_for_chain`. [Pool replenishment](threshold-protocol-21.md#pool-replenish) stores individual encrypted slots and waits for finality on the new commitments.

## 5. Key Parameters & Performance Summary

| Parameter / Metric | Value in `qtn` | Notes |
| :--- | :--- | :--- |
| **Lattice Construction** | Module-MP12 Gadget Trapdoor + Dual-Regev FO-IBE | Ring $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$, $Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **Dimensions & Bounds** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ polys (`29,568 B` 22-bit packed `PackedVetKdIdentityKeyV3` payload) · $\sigma_G = 150, \sigma_{\text{pre}} = 150{,}000, \beta_{\text{sk}} = 1{,}125{,}000$ (`sample_g_draws = 1` oblivious `SampleG`) |
| **Lattice Security (Core-SVP)** | `148.0b` / `134.4b` MPK & FO-IBE · `188.3b` / `170.9b` dense `tpk` | Master public key, FO-IBE ciphertext & dense ternary `RLWE-2048` transport blinding |
| **Offline Sender Encryption** | **~30 µs** (`ValidatedMpk`) / ~131 µs (cold) | `40,592 B + plaintext length` (`80 B`/msg via `VetKdSymmetricRatchet`) · `0 Gas` · `0 RPC` · `0` client STARK (sender-side only; online extraction adds MPC + L1 finality latency) |
| **Dispute Proof (`VetKdExtractShareAir`)** | `112 cols × 4,096 rows` (`KoalaBear` deg-5, `58` FRI queries) | `0` STARKs on optimistic happy path; **`131.70-bit` Proven Johnson-Bound** (`134.12-bit` conjectured) on dispute |
| **Extraction and usage** | 50 Gas prepaid. Failed orders under the new policy cost at least 5 Gas. | Each master permits up to 2²⁰ authorizations. Local decryption consumes none. |

### 9-of-13 extraction benchmark

These are medians of three interleaved Release runs on one Apple Silicon host. One delay was injected per synchronized exchange. Timing covers sampling, nine signed contributions, one witness aggregation and client decryption. The baseline relayed signed full rounds. The new path routed only the intended ciphertext. In-process channels exclude finality, validator requests, disk, TCP setup, bandwidth limits and the final Mesh confirmation.

| Simulated RTT | Baseline, 155 rounds | Prepared, 25 rounds | Online speedup | Including preparation |
| --- | ---: | ---: | ---: | ---: |
| 2 ms | 6.761 s | 207 ms | 32.7× | 4.768 s |
| 10 ms | 8.538 s | 468 ms | 18.2× | 4.926 s |

Each preparation is consumed once. Sustained throughput depends on how quickly holders can replace it. In a separate 3-of-5 single-slot test using the optimized test profile, replenishment took 56.66 s with factor recomputation and 1.90 s with reuse. Run the current extraction and refill measurements separately.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-core --release --lib sample_g_order_latency -- --ignored --test-threads=1 --nocapture
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-mpc --lib cached_epoch_factor_refills -- --test-threads=1 --nocapture
```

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

# 6. Post-Quantum UTC Public Timelock (encrypt offline to a Unix timestamp; anyone decrypts once unlocked)
UNLOCK_UTC=$(($(date +%s) + 2))
cargo run --release -p qtn-cli -- vetkd timelock-encrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "Embargoed post-quantum advisory!" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
cargo run --release -p qtn-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
cargo run --release -p qtn-cli -- vetkd timelock-decrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/qtn-core/src/pq_vetkd.rs`](../crates/qtn-core/src/pq_vetkd.rs) | Module-MP12 Gadget Trapdoor, `VetKdIdentityScope`, Dual-Regev FO-IBE offline `encrypt` / `decrypt`, `RLWE-2048` transport blinding, and algebraic key verification |
| [`crates/qtn-core/src/mp12_mpc.rs`](../crates/qtn-core/src/mp12_mpc.rs) | Active-secure oblivious `SampleG` (`sample_g_draws = 1`) over `R_Q` with MAC-verified secret syndrome projection |
| [`crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs) | Distributed Schur-complement trapdoor generation, perturbation pool replenishment, and `MPK`-invariant dynamic `t-of-n` resharing |
| [`crates/qtn-core/src/vetkd_protocol.rs`](../crates/qtn-core/src/vetkd_protocol.rs) | Threshold extraction session state machine, `VetKdSelfTestAttestation`, and share aggregation |
| [`crates/qtn-zk/src/vetkd_share.rs`](../crates/qtn-zk/src/vetkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `VetKdExtractShareAir` (`58`-query Proven Johnson-Bound dispute proof) |

---

## 7. Prototype Boundaries & Pre-Mainnet Security Gates

QuantumTrust maintains strict transparency about pre-mainnet launch gates (internal wire-protocol, storage-schema, and vault-format version headers will reset to `1` when the public testnet launches):

1. **Single-Host Simulator vs. Multi-Host Signer Custody**: `qtn-core --serve --dev-single-host-direct-sign --dev` derives all test keys deterministically from a local `genesis_seed` for rapid development simulation; non-simulation deployments must run isolated multi-host `qtn-signer` nodes with `Argon2id`-encrypted vaults (`--passphrase-file`) and dealerless distributed trapdoor DKG (`qtn_mpc::vetkd_trapdoor_dkg`).
2. **Soundness Regimes**: Both resharing STARKs (`ReshareDealAir` / `ReshareAccAir`, `>= 129.1 bits`) and dispute-only `VetKdExtractShareAir` (`131.70 bits` Proven Johnson-Bound, `134.12 bits` conjectured) run at `58` FRI queries (`log_blowup = 4`, `16`-bit query PoW).
3. **External Cryptographic Audit & Peak Memory Profiling**: Independent third-party cryptanalysis of the active-adversary multi-query oblivious `SampleG` distribution, decryption failure rate (`DFR`) across all valid short preimages, and `VetKdExtractShareAir` constraints — plus high-memory profiling of multi-slot offline DKG/perturbation batches — remain mandatory mainnet launch gates.
