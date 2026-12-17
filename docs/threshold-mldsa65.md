# Threshold `ML-DSA-65` Signing: A Practical Guide

> **Language**: English | [简体中文](threshold-mldsa65.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [PQ-vetKD Guide](pq-vetkd.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Protocol Blueprint](blueprint.md) · [Simplex Threshold Protocol](threshold-protocol-21.md) · [RFC-001](multi-node-architecture-rfc.md)

This guide explains how QuantumTrust Network turns **NIST FIPS 204 `ML-DSA-65`** — the primary post-quantum digital signature standard — into a **decentralized threshold Certificate Authority** without single points of compromise, custom verifier plugins, or secret-key leakage. It is written for software engineers and general technical readers who want clear intuition before diving into lattice math or source code.

---

## 1. The Problem: Single-Vault CAs Meet the Quantum Era

Today's Internet trust rests on two fragile assumptions:

1. **Classical signatures (`RSA` and `ECDSA`)**: A cryptographically relevant quantum computer running Shor's algorithm can forge both, allowing an attacker to impersonate any website, software publisher, or cloud service.
2. **Single-vault private keys**: Traditional Certificate Authorities (CAs) keep their signing key inside a single organization's Hardware Security Module (HSM). If that operator suffers an insider breach, supply-chain compromise, or legal coercion in one jurisdiction, that single key can silently mint trusted certificates for any domain in the world.

**Threshold post-quantum signing** solves both problems at once:

- Instead of one vault holding a complete CA private key, the key is split across an independent committee of staked operators — **`11-of-16`** for the Root CA (tolerating up to 5 faulty or offline operators) and **`9-of-13`** for the Issuing CA (tolerating up to 4).
- No single server, gateway, or administrator ever sees or reconstructs the private key.
- Yet when a quorum agrees to sign, the output is a **100% standard `3,309-byte` NIST FIPS 204 `ML-DSA-65` signature** verified against a standard **`1,952-byte` public key**. Browsers, TLS libraries, and `fips204` verifiers need zero custom extensions — they cannot even tell that a distributed committee produced the signature.

---

## 2. Why Threshold Lattice Signing Is Harder Than ECDSA or BLS

If you have worked with elliptic-curve threshold signatures (such as threshold `BLS`), distributed signing looks almost effortless: each node multiplies the message hash by its secret key share, sends back a partial signature, and anyone adds the shares together in one shot.

**Lattice-based signatures (`ML-DSA-65`) break that simple pattern.** Understanding *why* is the key to understanding QuantumTrust's entire threshold architecture.

### 2.1 The Intuition: Hiding Secrets Inside a Bounded Noise Box

In `ML-DSA-65`, arithmetic happens over polynomials of degree 256 modulo $q = 8{,}380{,}417$ ($R_q = \mathbb{Z}_q[X]/(X^{256}+1)$). A signer holds a short secret key vector $s_1$ (whose coefficients are tiny integers in $[-4, 4]$). To sign a message challenge $c$:

1. The signer picks a fresh random masking vector ("blinding noise") $y$ uniformly from a medium-sized box $[-\gamma_1 + 1, \gamma_1]$ (where $\gamma_1 = 2^{19} = 524{,}288$).
2. The signer computes the candidate signature response:
   $$z = y + c \cdot s_1$$

Think of $y$ as a thick curtain hiding $s_1$. However, if $y$ happens to land near the edge of the box $[-\gamma_1 + 1, \gamma_1]$, adding $c \cdot s_1$ pushes $z$ slightly toward one side — revealing which direction $s_1$ pointed!

To prevent $z$ from leaking *any* statistical clue about $s_1$, FIPS 204 uses **rejection sampling**:

- Before outputting $z$, the signer checks whether every coordinate of $z$ (and its low-order rounding remainder $r_0$) sits safely inside a stricter inner margin ($||z||_\infty < \gamma_1 - \beta$ and $||r_0||_\infty < \gamma_2 - \beta$).
- If **even one** of the $1{,}280$ polynomial coefficients touches the danger zone near the boundary, the attempt is **rejected**: the signer discards $z$, picks a brand-new random $y$, and tries again.
- In standard `ML-DSA-65`, only **~19.6% of single attempts pass** (roughly 1 in 5); on average, signing takes ~4–5 internal tries.

### 2.2 Two Critical Traps When Splitting `ML-DSA-65` Across Nodes

When $s_1 = \sum s_{1,i}$ and $y = \sum y_i$ are split across 13 or 16 independent nodes over a network, naive distributed signing hits two severe security traps:

| Trap | What Happens in a Naive Design | Why It Destroys Security |
| :--- | :--- | :--- |
| **Trap 1: Opening Rejected Attempts** | Nodes broadcast their partial shares $z_i = y_i + c \cdot s_{1,i}$ in the clear so an aggregator can sum $z = \sum z_i$ and check if $z$ fits inside the safe box. | Every rejected $z$ failed *specifically because* $y + c \cdot s_1$ crossed the boundary. Collecting thousands of rejected $z$ vectors lets an observer measure the shifted edges of the box and **recover the CA private key $s_1$**. |
| **Trap 2: Nonce ($y$) Replay After Crash** | A node crashes or rolls back disk state and accidentally uses the same mask share $y_i$ to sign two different challenges $c \neq c'$. | Subtracting the two responses gives $z - z' = (c - c') \cdot s_1$, canceling $y$ completely and **exposing the private key in a single algebraic equation**. |

QuantumTrust's threshold engine (`crates/qtn-mpc`, `crates/qtn-zk`, and `crates/qtn-node`) is purpose-built to eliminate both traps without relying on trusted hardware enclaves for correctness.

---

## 3. How QuantumTrust Threshold `ML-DSA-65` Works Step by Step

```mermaid
flowchart LR
    subgraph Offline["1. Offline Pre-Baking (Before Requests Arrive)"]
        DKG["Dealerless DKG\n(No node ever sees full key)"] --> PRE["16-Slot Nonce Bundle\n(Unbiased 20-bit masks y_0..y_15)"]
    end

    subgraph Online["2. Batched Online Signing"]
        REQ["Finalized Order +\ndACME & CAA Proof"] --> WAL["128-Byte fsync WAL\n(Reserve once, consume by batch)"]
        WAL --> MPC["Private MPC Bound Check\n(1/2/4/8/16 slots per batch, up to 4 per check)"]
        MPC -->|"Rejected slots stay sealed"| OPEN["Open Lowest Passing Slot\n(~97% bundle hit rate)"]
        OPEN --> GATE["Independent FIPS 204\nVerification Release Gate"]
    end

    PRE --> WAL
    GATE --> SIG["Standard 3,309 B\nML-DSA-65 Signature"]
```

### Step 1: Dealerless Key Generation (`DKG`)

The committee jointly samples short secrets inside MPC. `ceremony::short` accepts four-bit draws from 0 through 8 and subtracts 4. With independent uniform bits and correct execution, each combined secret coefficient is uniform in $[-4,4]$. Individual field shares can be much larger.

The committee opens the public vector $T=As_1+s_2$ and encodes the 1,952-byte public key $(\rho,t_1)$. `DkgBind` binds share commitments to masked folded values. Each worker holds its own local material.

### Step 2: Offline 16-Slot Bundle Pre-Computation ("Pre-Baking the Masks")

Signers can jointly prepare bundles of 16 candidate nonces before an order arrives (`SLOTS = 16`, indices `0..15`).

- Workers combine nonce contributions modulo $2^{20}$, shift into $[1-\gamma_1,\gamma_1]$ and record the high bits of $w=Ay$ while keeping $y$ secret-shared.
- Under honest execution, one independent uniform summand suffices for uniformity. Preprocessing does not filter on $w_0$. The signature distribution under selective abort still needs separate analysis.
- Because each individual slot passes with ~19.6% probability, having 16 independent candidates boosts the **single-bundle rejection-sampling hit rate to ~97%** ($1 - (1 - 0.196)^{16} \approx 96.9\%$). Note that ~97% measures the mathematical acceptance rate of a 16-slot bundle — end-to-end WAN signing latency also includes the online active-MPC micro-batch conversion (`check_batch`) and finality settlement.

### Step 3: Crash-Safe WAL Tombstones (Defeating Trap 2)

When a finalized signing order arrives from the L1 BFT consensus chain:

1. Each isolated `qtn-signer` process independently verifies the consensus finality proof, `dACME` multi-perspective domain attestations, `CAA` policy, and the exact X.509 `To-Be-Signed` (`TBS`) certificate bytes.
2. Each worker reserves the full bundle for this attempt and syncs a 128-byte WAL frame before releasing shares. One WAL sync covers all new ready headers in a batch. The next metadata write also records journal size. Nonce stock and delivery seeds use separate encrypted partitions.
3. If `fsync` fails, the vault immediately disables itself (`SIGNER_VAULT_POISONED`) and refuses to sign rather than risk nonce reuse. On restart after a power loss, any reserved or partially used bundle is retired automatically.

### Step 4: Private MPC Bound Checking & Single-Winner Opening (Defeating Trap 1)

Once the WAL tombstone is durable on disk:

- Instead of broadcasting $z_{i,m}$ in the clear, the signers run a **private multi-party bound check** (`crates/qtn-mpc`, authenticated with hardware carryless-multiply `GF(2^128)` SPDZ MACs via ARM `vmull_p64` / x86 `pclmulqdq`).
- In groups of at most four slots, the circuit checks the four exact FIPS 204 acceptance rules **without revealing $z_m$ or $r_{0,m}$**:
  1. Response norm: $||z_m||_\infty < \gamma_1 - \beta$
  2. Low-bits rounding margin: $||r_{0,m}||_\infty < \gamma_2 - \beta$
  3. Hint norm bound: $||c \cdot t_0||_\infty < \gamma_2$
  4. Total hint weight: $\text{weight}(h_m) \le \omega = 55$
- **Honest-Majority Signing-Session Privacy Threshold & `t <= 15` Field Limit**: Inside each `t`-party online bit-sliced MPC session (`crates/qtn-core/src/bitsliced_mpc.rs`), the active-secure core comprises `2 f_s + 1` parties where $f_s = \lfloor (t - 1) / 2 \rfloor$. Consequently, **signing-session privacy holds against up to $f_s$ colluding core signers** (for example, up to `4` of `9` in the `9-of-13` ICA session or `5` of `11` in the `11-of-16` Root session — **not** `(t - 1)` dishonest-majority privacy). Because bit-sliced sharing operates over $\mathbb{F}_{2^4} \subset \mathbb{F}_{2^{128}}$, which has `15` non-zero evaluation points, active bit-sliced sessions support **`t <= 15`** (covering both `9-of-13` ICA and `11-of-16` Root; `t >= 16` requires an extension field).
- **CRL scheduling.** Root and ICA have separate inventories. Each issuer finishes its live bundle and gives CRLs priority at the next allocation. Revocation is effective immediately. Publishing the signed list still requires issuer capacity.
- **Rejected responses stay secret.** The circuit checks cross-domain parity and multiplications before opening decision bits. Failed slots expose neither `z` nor `r₀`. A carry-envelope alarm aborts the batch but cannot by itself identify a sender.
- Only the **lowest-index passing slot** $m^* \in \{0..15\}$ is opened to assemble the winning $(c, z_{m^*}, h_{m^*})$ signature. If all 16 slots happen to reject (~3% probability), the ledger cleanly closes the attempt and the coordinator must use a fresh bundle (up to a bounded renewal limit).
- **Mandatory Release Gate**: Before returning the signature, the node runs an independent `fips204::ml_dsa_65::PublicKey::verify` check against the CA's public key. A malformed signature can never escape to a client or transparency log.

---

A bundle may have more holders than the threshold. The driver rotates through live holders by order and attempt number, then fixes the sorted quorum until the attempt ends. A carry alarm can temporarily exclude members who did not provide a valid defense. Silence alone never incurs a penalty. A failed attempt needs a quorum to close early and a new bundle to retry. Batch widths are 1, 2, 4, 8 and 16. The default is four. Workers prepare masked responses and evaluate the base-field matrix product in waves of up to four, stopping at the first successful wave. See the [issuer driver](threshold-protocol-21.md#issuer-driver).

## 4. Accountable Committee Rotation & Slashing

Real-world infrastructure operators upgrade hardware, rotate keys, and occasionally go offline. A decentralized CA must survive operator churn **without ever changing its Root or Issuing CA public key** (since root public keys are pinned inside browsers, operating systems, and trust stores for years).

QuantumTrust pairs active MPC with **Plonky3 post-quantum STARK proofs** over the 31-bit `KoalaBear` prime field ($p = 2^{31} - 2^{24} + 1$, quintic extension $|\mathbb{F}_{p^5}| \approx 2^{154.94}$, `Poseidon2KoalaBear<16>` sponge, zero trusted setup):

- **Public-Key-Invariant Resharing (`ReshareDealAir` & `ReshareAccAir`)**: Outgoing committee members re-split their secret shares to the incoming `(t', n')` roster and attach a zero-knowledge STARK proof (`HidingFriPcs`) showing that the re-dealt shares interpolate to the exact same CA key and stay strictly bounded (zero norm growth across arbitrarily many rotations).
- **Deterministic Delivery Dispute Resolution**: Sub-shares are encrypted under each receiver's `FIPS 203 ML-KEM-768` transport key. If a dishonest dealer sends invalid ciphertext and blames the receiver, the on-chain judge deterministically replays `ML-KEM-768 Encaps_internal` against the committed ciphertext and slashes the dishonest party automatically.
- **Dispute evidence.** A normal signed header commits to the message digest and contains an empty proof. A ciphertext complaint or carry failure can trigger a separately signed `SignAndShareAir` proof while the witness is live. Two contradictory signed broadcast digests for a single locked round can establish equivocation. A missing proof or a timeout carries no penalty.
- **Mandatory Epoch Self-Test**: An incoming committee roster gains authority to sign live certificates *only* after passing an on-chain self-test (`QTN-RESHARE-SELFTEST-V1|`) verified against the unchanged CA public key.

---

## 5. Right-Sizing the Workload: MTC vs. Threshold `ML-DSA-65`

A natural engineering question is: *"Can a 13-node MPC committee sign millions of web TLS certificates per day?"*

It doesn't need to — because QuantumTrust stratifies workloads across two complementary post-quantum primitives:

| Workload | Mechanism Used | Why It Fits |
| :--- | :--- | :--- |
| **High-volume public web HTTPS (`Track A`)** | **[Merkle Tree Certificates (`MTC`)](merkle-tree-certificates.md)** | Millions of leaf domain certificates carry **zero CA signatures** of their own; instead, they carry a `< 1 KB` Merkle inclusion proof into periodic cosigned subtree checkpoints. |
| **Root / Issuing CA hierarchy, CRLs, `PQ-ICCSA` agent identities, & `Track B` enterprise X.509** | **Threshold `ML-DSA-65`** (`11-of-16` Root, `9-of-13` ICA) | Protects high-value CA lifecycle operations, revocation lists, mTLS/code-signing X.509 chains, and autonomous AI agent credentials where standard self-contained X.509v3 / FIPS 204 signatures are required. |

---

## 6. Key Parameters & Measured Performance

| Parameter / Metric | Value in `qtn` | Notes |
| :--- | :--- | :--- |
| **Signature Standard** | NIST FIPS 204 `ML-DSA-65` | `1,952 B` public key · `3,309 B` signature |
| **Lattice Security (Core-SVP)** | `182.2 bits` classical / `165.4 bits` quantum | NIST Security Category 3 ($q = 8{,}380{,}417$, $K=6, L=5, \eta=4, \gamma_1=2^{19}$) |
| **Committee Quorums & MPC Privacy** | Root `11-of-16` ($f_s=5$) · ICA `9-of-13` ($f_s=4$) | BFT committees (`MIN_L2_SIGNER_BOND_UQTN = 100 QTN`, 28-day cooldown); bit-sliced MPC session privacy tolerates $f_s = \lfloor(t-1)/2\rfloor$ colluding core signers (`t <= 15` over $\mathbb{F}_{2^4}$) |
| **Bundle capacity** | `16` slots (`SLOTS = 16`, indices `0..15`) | ~19.6% unbiased per-slot hit rate $\rightarrow$ **~97% single-bundle rejection-sampling hit rate** (distinct from WAN round-trip latency) |
| **WAL Replay Protection** | `128-byte` fixed-frame `fsync` journal | Appended & synced before share release; retires incomplete slots on crash recovery |
| **STARK field and hash** | Quintic `KoalaBear` and `Poseidon2` | [Measurements](threshold-protocol-21.md#measurements-and-limits) separate dispute proving from ordinary delivery |

**Local measurements.** Input masks are separate from the 16 candidate nonces. Once allocation votes are verified and submission is admitted, the driver can prepare first-batch masks while awaiting finality. Workers still verify finality before delivery. Active MPC uses authenticated domain `6` with canonical 18-byte `Fq6` and 3-byte base-field `F_q` openings, 6-exchange PRSS/DN07 mask preparation, and 4-exchange commit-and-reveal winner release. Upgrade all peers in a ceremony together as described in the [protocol guide](threshold-protocol-21.md).

On in-process channels, median four-slot input preparation (three trials each) fell from 3.517 s (and 0.785 s after the 18-byte `Fq6` compaction) to 10.7 ms (251,560 B/party, 6 exchanges) with nine participants and from 6.670 s (1.579 s) to 13.5 ms (259,430 B/party, 6 exchanges) with eleven. Binding, checking and releasing one successful candidate dropped from 119 to 92 exchanges (medians of five: 180.1 ms for nine participants and 236.8 ms for eleven). These measurements exclude the WAN, real vaults and ledger. The [study and reproduction package](research/threshold-mldsa65/README.md) archives the earlier baseline comparison with Triptych and discusses security assumptions.

---

## 7. Try It Locally & Explore the Code

You can run an isolated in-process active-MPC `ML-DSA-65` self-test (dealerless DKG $\rightarrow$ offline nonce preprocessing $\rightarrow$ private rejection check $\rightarrow$ independent `fips204` signature verification) on a normal laptop in seconds:

```bash
# 1. Run the standalone 3-of-5 active-MPC ML-DSA-65 ceremony self-test
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --locked --profile ci -p qtn-node --features simulation --bin qtn-signer -- --mpc-self-test

# 2. Run the bounded local threshold and ledger checks
python3 -B scripts/accept_threshold_light.py

# 3. Query a threshold order or receipt proof on a running multi-node gateway
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo run --locked --profile ci -p qtn-cli -- threshold status --call-id 1 --url http://127.0.0.1:18880
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/qtn-mpc/`](../crates/qtn-mpc/) | Pure-Rust threshold `ML-DSA-65` MPC engine: hardware `GF(2^128)` SPDZ MACs, `1-RTT` PQ AEAD transport, dealerless DKG, 16-slot offline preprocessing, and private FIPS 204 bound checking |
| [`crates/qtn-zk/`](../crates/qtn-zk/) | Plonky3 `KoalaBear` STARK circuits: `MlDsaKoalaAir` (`DkgBind`, `NonceBind`, `SignAndShare`), `ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`, and `PairSeedDeriveAir` |
| [`crates/qtn-node/src/signer_vault.rs`](../crates/qtn-node/src/signer_vault.rs) | Encrypted ping-pong `QTNVLT21` vault and `128-byte` `fixed::Journal` `fsync` WAL tombstones |
| [`crates/qtn-node/src/signer_worker.rs`](../crates/qtn-node/src/signer_worker.rs) | Isolated `qtn-signer` worker enforcing consensus finality, `dACME`, `CAA`, and full `TBS` verification before releasing shares |
| [`crates/qtn-core/src/threshold.rs`](../crates/qtn-core/src/threshold.rs) | On-chain `CommitteeEpochState`, rotation state machine, `ExcludeSilent` roster rules, and attributable slashing verifiers |

---

## 8. Current Prototype Boundaries & Mainnet Gates

QuantumTrust documents its engineering maturity transparently (internal wire-protocol, storage-schema, and vault-format version headers will reset cleanly to `1` when the public testnet launches):

1. **Two Execution Tiers Today**:
   - **Single-Host Devnet Simulator (`qtn-core --serve --dev-single-host-direct-sign --dev`)**: Requires explicit `--dev` acknowledgement and derives deterministic test keys from `genesis_seed` in one process for fast local ACME/CLI integration testing — *never for production custody*.
   - **Multi-Process Active-MPC Stack (`qtn-validator` + `qtn-signer`)**: Runs isolated RFC 9106 `Argon2id` (`64 MiB`) encrypted vaults (`--passphrase-file`), `128 B` WAL tombstones, and the unified honest-majority active-secure 128-way bit-sliced `GF(2^4) \subset GF(2^{128})` MPC engine (`bitsliced_mpc.rs` + `qtn-mpc`, with `BBCG+19`/`BGIN19` `dZK` multiplication checks before opening and on-demand `SignAndShareAir` defenses).
2. **Proof parameters.** Worker dispute proofs use 58 FRI queries. Offline `DkgBind` and `NonceBind` use 30 queries. The [parameter checker](../scripts/verify_lattice_security.py) lists the soundness assumptions for each circuit. The complete protocol still needs independent cryptographic review.
3. **Hardware & Audit Prerequisites**: Before mainnet root generation, the stack requires cross-region WAN distributed DKG ceremonies, physical power-cut soak testing, FIPS 140-3 Level 3 HSM / hardware monotonic counter integration for Track A trust anchors, and an independent third-party cryptographic audit.
