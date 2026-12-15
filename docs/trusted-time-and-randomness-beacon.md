# On-Chain Trusted Time & Post-Quantum Randomness Beacon

> **Language**: English | [简体中文](trusted-time-and-randomness-beacon.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [PQ-vetKD Guide](pq-vetkd.md) · [MTC Certificates Guide](merkle-tree-certificates.md) · [Protocol Blueprint](blueprint.md) · [Storage RFC-002](storage-architecture-rfc.md) · [User Guide](user-guide.md)

This guide explains how QuantumTrust Network provides **BFT-trusted physical wall-clock time**, a **two-layer post-quantum public randomness beacon** (`FastBeacon` + zero-bias `StrongBeacon`), **post-quantum UTC time-lock encryption (`tlock`)**, and a **post-quantum Trusted Timestamp Authority (`PQ TSA`)** — all without trusting any single server, NTP operator, or classical elliptic-curve assumption. It is written for application developers, security engineers, and general technical readers.

---

## 1. Why Trust Infrastructure Needs Unforgeable Time & Quantum-Safe Randomness

A public Certificate Authority and decentralized trust ledger relies on two invisible foundations every second: **what time it is**, and **unpredictable randomness**. If either foundation is weak, security breaks in subtle ways:

### 1.1 Three Traps of Naive Blockchain Clocks

1. **The Fast-Block Inflation Trap**: Many chains hardcode *"1 block = 2 seconds"* into token emission and cooldown math. As soon as consensus speeds up during traffic bursts (for example, finalizing 4 blocks inside a single second), token emission secretly **multiplies 8×** and a "14-day" unbonding lockup shrinks to less than two days!
2. **Leader Time-Warping**: If a single block proposer can freely stamp a block days into the future or rewind timestamps backward, it can prematurely expire domain `CAA` checks, unlock time-locked secrets early, or forge backdated timestamps.
3. **Sync-Time Forking**: Conversely, if nodes naively check historical blocks against their *current* local clock (`SystemTime::now()`) while syncing or recovering from a crash, honest nodes can disagree on historical validity and split the chain.

### 1.2 The Post-Quantum Randomness Gap (Why Classical `drand` / BLS VRF Cannot Simply Be Copied)

Today's best-known public randomness beacons (such as League of Entropy's `drand` or Ethereum's BLS randomness) rely on **unique threshold signatures over pairing-friendly elliptic curves (`BLS12-381`)** — where *any* quorum of `t` out of `n` signers produces the **exact same signature byte-for-byte**, leaving zero room for an attacker to shop among different subsets.

Unfortunately:
- **Quantum computers break `BLS12-381` completely** via Shor's algorithm.
- **Post-quantum lattice trapdoors are inherently randomized, not unique**: in Module-Lattice trapdoor sampling (`Module-MP12` GPV preimage sampling), there are exponentially many valid short secret keys $\mathbf{sk}_{\mathsf{id}}$ satisfying $[A_0 \mid B]\,\mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$. Two different `9-of-13` subsets produce **two different valid keys** ($\mathbf{sk}^{(A)} \ne \mathbf{sk}^{(B)}$). If a protocol naively hashed $\mathbf{sk}_{\mathsf{id}}$ as its beacon output, a malicious aggregator could try up to $\binom{13}{9} = 715$ signer subsets and pick whichever output favored them!

QuantumTrust solves **both** problems cleanly from first principles.

---

## 2. Part I: Bounded Monotonic BFT Trusted Wall-Clock Time

QuantumTrust cleanly separates **block ordering** (`height = 1, 2, 3, ...`) from **physical elapsed time** (`timestamp_unix_ms` and 2-second `wall_slot`s):

```mermaid
flowchart LR
    subgraph Consensus["Simplex BFT Live Voting (2f+1 = 43/64 Quorum)"]
        L["Leader Proposal\nts = max(parent_ts + 1 ms, now_ms)"] --> V["Honest Voters Check:\n1. ts >= parent_ts + 1 ms (Strict Monotonic)\n2. ts <= voter_now_ms + 5,000 ms (Live Upper Bound)"]
    end

    subgraph Economics["Wall-Slot Economic Engine (2,000 ms Slots)"]
        V --> S["wall_slot = floor((ts - genesis_ms) / 2,000)\nemission_slots = clamp(slot - prev_slot, 0, 1,800)"]
        S --> B0["Same-Slot Burst Block (250 ms):\nemission_slots = 0 (Zero Inflation!)"]
        S --> B1["Steady 2 s Heartbeat:\nemission_slots = 1"]
    end
```

### 2.1 How Live Voting vs. Historical Replay Stay 100% Fork-Free

- **Strict Monotonicity (`ts >= parent_ts + 1 ms`)**: Consensus time can **never** move backward — not even by 1 millisecond.
- **Live Voting Upper-Bound Gate (`+5,000 ms`)**: During live Simplex `Notarize` voting (`crates/qtn-node/src/consensus_node.rs`), honest validators refuse to vote for any proposal whose `timestamp_unix_ms` exceeds their local monotonic clock by more than `MAX_FUTURE_CLOCK_SKEW_MS = 5,000 ms`. Because a block needs $2f+1$ (`43-of-64`) votes to finalize, at least $f+1$ (`22`) **honest** validators must confirm the timestamp is within window.
- **Pure Deterministic Catch-Up & Replay**: Once a block carries a valid $2f+1$ finality certificate, historical sync and `replay_block` check **only** `ts >= parent_ts + 1 ms` — **never** local `SystemTime::now()`. A node syncing months later reproduces every state root deterministically with zero risk of clock-skew forks.

### 2.2 Sub-Second Burst Blocks Without Token Inflation (`emission_slots == 0`)

- **Adaptive Pacing**: Under load, Simplex proposes burst blocks every **`250 ms`** (`MIN_BURST_PACE_MS`); when idle, it maintains a steady **`2,000 ms`** (`TARGET_SIMPLEX_PACE_MS`) heartbeat so time-locks and timestamps advance smoothly even with zero user traffic.
- **Wall-Slot Decoupling**: Base `QTN` emission, 1-hour `GasRateState` capacity windows, 24-hour `EmissionEmaState` burn-recycling epochs, and 30-day exponential decay steps all advance by **elapsed 2-second wall slots** (`wall_slot_emission_slots`), *not* raw block height. Four `250 ms` burst blocks inside the same 2-second slot pay emission **once** (`1` slot on the first block, **`0` slots** on the remaining three).
- **Physical Unbonding Cooldowns (`unbond_unlock_unix_ms`)**: Staking unbonding enforces real physical milliseconds — **14 days** (`1,209,600,000 ms`) for L1 validators/delegators and **28 days** (`2,419,200,000 ms`) for L2 signers — impervious to block-rate bursts.

### 2.3 How Accurate Is On-Chain Trusted Time?

| Metric | Value in `qtn` | Practical Meaning |
| :--- | :--- | :--- |
| **Timestamp Resolution** | **`1 ms`** (`u64` Unix ms) | Every block header commits `timestamp_unix_ms` at millisecond granularity |
| **Honest-Leader Accuracy** *(with ms-synced NTP/PTP hosts)* | **`~1–10 ms`** | Honest leaders (`> 2/3` of blocks) stamp their local monotonic UTC directly at proposal time |
| **Byzantine-Leader Skew Bound** | **`-1 block interval` to `+5,000 ms`** | Default `+5 s` tolerates ordinary WAN NTP drift (tightenable to `50–100 ms` on PTP/NTS clusters) |
| **Event Anchoring & Timelock Cadence** | **`~250–500 ms` (burst) / `2 s` (idle)** | Discrete block sampling resolution for PQ TSA timestamps and UTC timelock unlocking |

---

## 3. Part II: Two-Layer Post-Quantum Randomness Beacon

Different applications need different trade-offs between **zero-wait speed** and **zero-bias unmanipulability**. QuantumTrust combines two interlocked post-quantum layers:

| Layer | Cadence | Latency | Cryptographic Mechanism | Bias Resistance | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FastBeacon`** | **Every block** | `0` extra blocks | Proposer stateless-seed `SHA3-256` `RANDAO` preimage reveal mixed with `latest_strong_beacon` | Unpredictable before proposal (`1-bit` withholding option if a malicious leader skips its own slot & reward) | X.509 serial entropy, high-frequency dApp / game randomness, per-block `dACME` sampling |
| **`StrongBeacon`** | **Every $W = 32$ blocks** *(~1 min steady)* | `1` threshold round | L1 validators commit `PQ-vetKD` FO-IBE encrypted 32 B seeds $\rightarrow$ L2 `9-of-13` threshold unblinds via public `tpk_pub` | **Strictly zero-bias** (`0` grinding bits, subset-invariant across all $\binom{13}{9}$ quorums; `1%` slash on garbage ciphertexts) | High-stakes lotteries, validator/committee sortition, epoch self-test challenges, external PQ-`drand` consumers |

```mermaid
sequenceDiagram
    participant V as "L1 Validators (Bonded)"
    participant C as "QTN L1 Consensus (NS_BEACON_BUF / NS_BEACON)"
    participant S as "L2 qtn-signer Committee (9-of-13)"

    Note over V,C: "Blocks (r-1)W+1 .. rW: Commit Phase"
    V->>C: "Encrypt 32 B random seed_i offline (~30 us) to sys:vetkd::beacon:<r>"
    C->>C: "Buffer ciphertexts in NS_BEACON_BUF (up to f_1 + 1 = 22 contributors)"

    Note over C,S: "Block H_r = r * W: Automatic 0-Gas Trigger"
    C->>S: "Enqueue StrongBeacon(r) with deterministic public tpk_pub"
    S->>C: "Deliver AggregatedEncryptedVetKdShare (optimistic 0-STARK)"

    Note over C: "Resolution Block: On-Chain Unblind & Prune"
    C->>C: "1. Unblind sk_beacon with public tsk_pub & verify [A_0|B] sk == u_id (mod Q)"
    C->>C: "2. Batch FO-IBE decrypt all buffered seeds (slash garbage ciphertexts 1%!)"
    C->>C: "3. Hash sorted valid seeds -> StrongBeacon_r & DELETE NS_BEACON_BUF"
```

### 3.1 Layer 1: Crash-Safe Stateless-Seed `RANDAO` (`FastBeacon`)

Traditional `RANDAO` implementations force validators to pre-compute a 1,000,000-step hash chain and store it on disk — if a disk crashes or fails over, the validator loses its place and bricks its node.

QuantumTrust uses **stateless-seed forward commitments**:
- At proposal `nonce = k`, the validator deterministically derives its current reveal $r_k = \text{SHA3-256}(\text{"QTN-RANDAO-REVEAL-V1|"} \parallel \text{seed} \parallel \text{chain\_id} \parallel \text{acct} \parallel k)$ and its *next* commitment $C_{k+1} = \text{SHA3-256}(\text{"QTN-RANDAO-COMMIT-V1|"} \parallel \dots \parallel r_{k+1})$ in microseconds with **zero mutable RANDAO disk files**.
- Consensus verifies $\text{SHA3-256}(\dots \parallel k \parallel r_k) == \text{AccountState.randao\_commit}$ (`INVALID_RANDAO_REVEAL` on mismatch or omission), advances `randao_nonce = k + 1`, and mixes $r_k$ with `latest_strong_beacon` to produce `fast_beacon` (`block.block_entropy`).

### 3.2 Layer 2: How `StrongBeacon` Achieves Zero Bias Over Randomized Lattices

Here is the core cryptographic insight that bridges randomized lattice trapdoors to a **100% deterministic, zero-bias beacon**:

> **Don't hash the non-unique lattice key $\mathbf{sk}_{\text{beacon}}$ — use $\mathbf{sk}_{\text{beacon}}$ to decrypt committed ciphertexts!**

1. **Sealed Validator Seeds**: During blocks $(r-1)W + 1 \dots rW$, bonded L1 validators encrypt fresh 32-byte random seeds offline (`~30 µs`) under `MPK` to the reserved round identity `"sys:vetkd::beacon:<r>"` (`beacon-v1`), stored temporarily in `NS_BEACON_BUF`. Because `r` has not yet reached $H_r = r \cdot W$, **nobody — not even the L1 proposer — can read another validator's seed before committing their own**.
2. **Public Transport Keypair (`tpk_pub`, `tsk_pub`)**: Normally in `PQ-vetKD`, a user generates a secret `RLWE-2048` transport keypair so only *they* can unblind their derived key. For `StrongBeacon`, `derive_public_transport_keypair` derives `(tpk_pub, tsk_pub)` deterministically from `SHAKE256("QTN-VETKD-PUBLIC-TPK-SEED-V1|" || chain_id || scope || identity)`.
   - **Zero L2 Signer Changes**: `qtn-signer` nodes run their exact existing blinded share extraction (`0` vault or STARK circuit changes!).
   - **Universal L1 Verification**: Every L1 validator knows `tsk_pub`, unblinds the delivered `AggregatedEncryptedVetKdShare`, and verifies $[A_0 \mid B]\,\mathbf{sk}_{\text{beacon}} \equiv \mathbf{u}_{\text{id}} \pmod Q$ plus $\|\mathbf{sk}\|_\infty$ and $\|\mathbf{sk}\|_2^2$ bounds right inside block execution.
3. **Subset-Invariant Decryption + Slashing**: Even though signer subset $A$ (`{1..9}`) and subset $B$ (`{5..13}`) yield different short lattice vectors $\mathbf{sk}^{(A)} \ne \mathbf{sk}^{(B)}$, **Dual-Regev Fujisaki-Okamoto (`FO-IBE`) decryption is mathematically invariant across all valid trapdoor preimages**:
   - Every honest ciphertext decrypts to the **exact same 32-byte seed** under *any* valid $\mathbf{sk}_{\text{beacon}}$;
   - Any tampered garbage ciphertext deterministically fails the FO re-encryption check under *every* valid $\mathbf{sk}_{\text{beacon}}$, triggering an immediate **`1%` (`100 bps`) stake slash** against the spammer;
   - All `NS_BEACON_BUF` entries for round `r` are **deleted in the exact same block**, keeping active state size flat forever (verifiable via light-client `ExclusionProof`).

As long as **even 1** validator out of up to $f_1 + 1 = 22$ contributors submitted an honest 32-byte random seed — and fewer than $t = 9$ L2 signers colluded before $H_r$ — `StrongBeacon` has **full 256-bit post-quantum min-entropy and zero last-revealer bias**.

---

## 4. Three Ready-to-Use Application Capabilities

### 4.1 Verifiable Public Randomness (`PQ-drand` HTTP & Domain-Separated Tape)

- Fetch the latest or historical beacon with light-client state proofs via `GET /chain/randomness/latest`, `GET /chain/randomness/{height}`, or `GET /chain/randomness/round/{round}`.
- Derive collision-free per-application randomness using `derive_onchain_randomness` (`"QTN-RANDOM-TAPE-V1|"`), binding `(chain_id, height, fast_beacon, latest_strong_beacon, app_domain, app_context)`.
- Internally, QTN already feeds this entropy into **126-bit X.509 certificate serials**, **unbiased Fisher-Yates `dACME` attestor sampling**, and **committee epoch self-test challenges**.

### 4.2 Post-Quantum Public UTC Time-Lock Encryption (`TimeLockUnixSec` / PQ `tlock`)

Need to publish an encrypted vulnerability advisory, sealed auction bid, governance ballot, or press release today that becomes readable by the public at **`2027-01-01 00:00:00 UTC`** — even if the author goes completely offline?

1. **Offline Zero-Gas Encryption (`~30 µs`)**: Anyone with `MPK` encrypts offline to `VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }` (`"pub:vetkd::timelock_utc:<secs>"`). No account, no `QTN`, and no network connection required!
2. **BFT Clock Enforcement (`HTTP 425 Too Early`)**: Before finalized BFT time reaches `unlock_unix_secs * 1000`, `GET /chain/timelock/utc/{secs}` and `POST /pki/vetkd/derive` strictly refuse extraction with `425 Too Early` and a `Retry-After` countdown header.
3. **Extract Once, Cache Forever on CDN (`29,568 Bytes`)**: Once unlocked, the first caller to extract with `--public-tpk` (`50 Gas`) triggers automatic on-chain archival of `PublicTimelockKeyRecord` (`29,568 B` 22-bit offset-binary `PackedVetKdIdentityKeyV3`) into `NS_BEACON`. Every subsequent reader worldwide fetches `GET /chain/timelock/utc/{secs}` (`200 OK`, `Cache-Control: public, max-age=31536000, immutable`) for **free (`0 Gas`)** and decrypts unlimited ciphertexts offline in **`~34 µs`**!

### 4.3 Post-Quantum Trusted Timestamp Authority (`POST /pki/tsa/timestamp`)

Traditional RFC 3161 Timestamp Authorities rely on a single company's RSA/ECDSA clock server. QuantumTrust's `POST /pki/tsa/timestamp` (`5 Gas`) anchors any 32-byte `SHA3-256` document, release binary, or git commit digest into `NS_BEACON` (`TimestampAnchorRecord`), proving **two directions of time simultaneously**:
- **"Existed no later than $T$"**: Certified by the $2f+1$ (`43-of-64`) post-quantum BFT quorum signature over `timestamp_unix_ms`.
- **"Could not have been backdated before height $H$"**: The anchor record binds `(fast_beacon, latest_strong_beacon)`, which did not exist anywhere in the universe prior to block $H$.

---

## 5. Hands-On CLI Quickstart (1 Minute)

Start a local development node and test all three primitives end-to-end with `qtn-cli` (which has **zero `commonware-*` or OpenSSL runtime dependencies**):

```bash
# 1. Start a local development node in Terminal 1
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-time-demo

# 2. Create & fund a post-quantum ML-DSA-65 account in Terminal 2
./target/release/qtn-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/release/qtn-cli faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key /tmp/alice.json --gas 200 --cbor
PK_PIN=$(curl -s http://127.0.0.1:18880/chain/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["consensusPkDigestHex"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

# 3. Fetch & verify the post-quantum randomness beacon offline (plus derive app-scoped randomness)
./target/release/qtn-cli beacon get --out /tmp/beacon.json
./target/release/qtn-cli beacon verify \
  --proof /tmp/beacon.json \
  --consensus-pk-digest "$PK_PIN" \
  --domain "lottery-draw-v1" \
  --context "round-42"

# 4. Post-quantum UTC time-lock encryption (encrypt 100% offline -> wait for UTC unlock -> archive & decrypt offline)
UNLOCK_UTC=$(($(date +%s) + 3))
./target/release/qtn-cli vetkd timelock-encrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "Embargoed until $UNLOCK_UTC UTC!" \
  --out /tmp/sealed.ct.json
sleep 4
./target/release/qtn-cli vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock.sk.cbor
./target/release/qtn-cli vetkd timelock-decrypt --mpk /tmp/mpk.json --ct /tmp/sealed.ct.json

# 5. Post-quantum Trusted Timestamp Authority (anchor a file's SHA3-256 digest & verify offline)
./target/release/qtn-cli beacon tsa \
  --key /tmp/alice.json \
  --file /tmp/sealed.ct.json \
  --out /tmp/tsa_token.json
./target/release/qtn-cli verify timestamp-token \
  --token /tmp/tsa_token.json \
  --file /tmp/sealed.ct.json \
  --consensus-pk-digest "$PK_PIN"
```

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/qtn-core/src/clock.rs`](../crates/qtn-core/src/clock.rs) | `SLOT_MS = 2,000`, `MIN_BURST_PACE_MS = 250`, `MAX_FUTURE_CLOCK_SKEW_MS = 5,000`, `monotonic_unix_now_ms`, and `wall_slot_emission_slots` |
| [`crates/qtn-node/src/consensus_node.rs`](../crates/qtn-node/src/consensus_node.rs) | Simplex BFT monotonic wall-clock proposal pacing, live `+5 s` voter skew gate, stateless-seed `RANDAO`, and automatic `StrongBeacon` seed submission |
| [`crates/qtn-core/src/pq_vetkd.rs`](../crates/qtn-core/src/pq_vetkd.rs) | `derive_public_transport_keypair` (`tpk_pub`), `VetKdIdentityScope::{TimeLockUnixSec, BeaconRound}`, and `29,568 B` 22-bit `PackedVetKdIdentityKeyV3` |
| [`crates/qtn-core/src/state_delta.rs`](../crates/qtn-core/src/state_delta.rs) | `NS_BEACON_BUF` (`0x10`, pruned on resolution) and `NS_BEACON` (`0x11`: `StrongBeaconRecord`, `PublicTimelockKeyRecord`, `TimestampAnchorRecord`) |
| [`crates/qtn-core/src/light_client.rs`](../crates/qtn-core/src/light_client.rs) | Standalone offline verifiers `verify_randomness_beacon_proof_json` and `verify_timestamp_token_json` |

---

## 6. Prototype Boundaries & Pre-Mainnet Security Gates

In keeping with QuantumTrust's engineering transparency (internal wire-protocol, storage-schema, and signer-vault version headers will reset to `1` at public testnet launch):

1. **Single-Host Simulator vs. Multi-Host Quorum**: `qtn-core --serve --dev-single-host-direct-sign --dev` derives simulator keys deterministically from `genesis_seed` on one machine; real clock skew bounds and threshold unpredictability require multi-host `qtn-validator` + isolated `qtn-signer` deployments across independent operators and NTP/NTS time sources.
2. **Liveness Under Full Committee Outage**: If the L2 `PQ-vetKD` committee is temporarily unreachable across multiple windows, `FastBeacon` (`RANDAO` mixed with the last resolved `StrongBeacon`) continues advancing every block with zero consensus stall, while `StrongBeacon` resumes automatically as soon as `9-of-13` signers respond.
3. **External Audit Gate**: Independent third-party cryptographic review of the `RANDAO` + `Module-MP12` `StrongBeacon` composition, WAN clock-skew soak testing, and FIPS 140-3 Level 3 HSM / CCADB compliance remain mandatory prerequisites before mainnet launch.
