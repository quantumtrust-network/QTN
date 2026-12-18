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
- **Live Voting Upper-Bound Gate (`+5,000 ms`) & Async Suspend**: During live Simplex `Notarize` voting (`crates/qtn-node/src/consensus_node.rs`), honest validators refuse proposals whose `timestamp_unix_ms` exceeds their `Instant`-anchored `MonotonicWallClock` by more than `MAX_FUTURE_CLOCK_SKEW_MS = 5,000 ms` (if ahead by `< 2 * MAX_FUTURE_CLOCK_SKEW_MS`, `Automaton::verify` asynchronously suspends until the timestamp enters the `<= +5,000 ms` window before voting, while `MonotonicWallClock` detects and recovers cleanly from forward host NTP jumps instead of pinning the process). Because a block needs $2f+1$ (`43-of-64`) votes to finalize, at least $f+1$ (`22`) **honest** validators confirm the timestamp is not ahead of live wall time.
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
| **Byzantine-Leader Skew Bound** | **Single leader: `-1 block interval` to `+5,000 ms`** | Default `+5 s` upper bound tolerates ordinary WAN NTP drift (tightenable on PTP/NTS clusters). Note: while a single Byzantine leader can only lag by one interval, **consecutive** Byzantine leaders can advance timestamps by `+1 ms`/block and lag chain time by multiple intervals until an honest leader catches up. |
| **Event Anchoring & Timelock Cadence** | **`~250–500 ms` (burst) / `2 s` (idle)** | Discrete block sampling resolution for PQ TSA timestamps and UTC timelock unlocking |

---

## 3. Part II: Two-Layer Post-Quantum Randomness Beacon

Different applications need different trade-offs between **zero-wait speed** and **zero-bias unmanipulability**. QuantumTrust combines two interlocked post-quantum layers:

| Layer | Cadence | Latency | Cryptographic Mechanism | Bias Resistance | Best For |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FastBeacon`** | **Every block** | `0` extra blocks | Proposer stateless-seed `SHA3-256` `RANDAO` preimage reveal mixed with `latest_strong_beacon` | Unpredictable before proposal (`1-bit` withholding option if a malicious leader skips its slot; note that a broadcast proposal before a Simplex view-change reveals its `randao_reveal` early) | X.509 serial entropy, high-frequency dApp / game randomness, per-block `dACME` sampling |
| **`StrongBeacon`** | **Every $W = 30$ wall slots** *(~60 s steady; `30` blocks when clockless)* | `1` threshold round | Certified L1 validators (`beacon_l1_validators`, `>= 10 QTN` bond) commit `PQ-vetKD` FO-IBE encrypted 32 B seeds before window freeze $\rightarrow$ `seed_set_root` bound into L2 `9-of-13` extraction via public `tpk_pub` | **No last-revealer grinding under honest L2 threshold**: frozen collection window before decryption trigger, `K = min(f_1 + 1, n)` certified L1 slots, `1%` slash on garbage ciphertexts, and `weak = true` flag (never advancing `latest_strong_beacon`) when `< min_contributors` commit | High-stakes lotteries, validator/committee sortition, epoch self-test challenges, external PQ-`drand` consumers |

```mermaid
sequenceDiagram
    participant V as "Certified L1 Validators (beacon_l1_validators, >= 10 QTN)"
    participant C as "QTN L1 Consensus (NS_BEACON_BUF / NS_BEACON)"
    participant S as "L2 qtn-signer Committee (9-of-13)"

    Note over V,C: "Window (W = 30 wall slots): Open Seed Collection"
    V->>C: "Encrypt 32 B random seed_i offline (~30 us) to chain:<id>|beacon-round:<r> / seed"
    C->>C: "Buffer ciphertexts in NS_BEACON_BUF (up to K = min(f_1 + 1, n) certified L1 validators)"

    Note over C,S: "Slot Boundary Reached: Freeze Window & Auto-Enqueue (0 Gas)"
    C->>S: "Freeze collection (reject late/delivery-block seeds), commit seed_set_root + public tpk_pub"
    S->>C: "Deliver AggregatedEncryptedVetKdShare (optimistic 0-STARK; 58-Q STARK on dispute)"

    Note over C: "Resolution Block: On-Chain Unblind, Verify seed_set_root & Prune"
    C->>C: "1. Unblind sk_beacon with public tsk_pub & verify [A_0|B] sk == u_id (mod Q)"
    C->>C: "2. Batch FO-IBE decrypt buffered seeds sorted by AccountId (slash garbage ciphertexts 1%!)"
    C->>C: "3. If distinct committers >= K & valid >= 1 -> update StrongBeacon_r (else mark weak=true) & DELETE NS_BEACON_BUF"
```

### 3.1 Layer 1: Crash-Safe Stateless-Seed `RANDAO` (`FastBeacon`)

Traditional `RANDAO` implementations force validators to pre-compute a 1,000,000-step hash chain and store it on disk — if a disk crashes or fails over, the validator loses its place and bricks its node.

QuantumTrust uses **stateless-seed forward commitments**:
- At proposal `nonce = k`, the validator deterministically derives its current reveal $r_k = \text{SHA3-256}(\text{"QTN-RANDAO-SECRET-V1|"} \parallel \text{seed} \parallel \text{chain\_id} \parallel \text{acct} \parallel k)$ and its *next* commitment $C_{k+1} = \text{SHA3-256}(\text{"QTN-RANDAO-COMMIT-V1|"} \parallel \dots \parallel r_{k+1})$ in microseconds with **zero mutable RANDAO disk files**.
- Consensus verifies $\text{SHA3-256}(\dots \parallel k \parallel r_k) == \text{AccountState.randao\_commit}$ (`INVALID_RANDAO_REVEAL` on mismatch or omission), advances `randao_nonce = k + 1`, and mixes $r_k$ with `latest_strong_beacon` from the parent state to produce `fast_beacon` (`block.block_entropy`). (If a new `StrongBeacon` settles in the same block, it enters `fast_beacon` starting on the next block.)

### 3.2 Layer 2: How `StrongBeacon` Eliminates Subset Grinding Over Randomized Lattices

Here is the core cryptographic insight that bridges randomized lattice trapdoors to a **subset-invariant public beacon**:

> **Don't hash the non-unique lattice key $\mathbf{sk}_{\text{beacon}}$ — use $\mathbf{sk}_{\text{beacon}}$ to decrypt a frozen set of committed ciphertexts!**

1. **Sealed Certified-L1 Seeds & Frozen Collection Window**: During the active 30-slot window (before the trigger wall-slot/height), certified L1 validators (`beacon_l1_validators`, each holding `>= 10 QTN` locked bond; `50 Gas` for a signed `SubmitBeaconSeed` fallback and zero for the proposer system op, and unbonding withdrawals are locked while a seed is unsettled in `NS_BEACON_BUF`) encrypt fresh 32-byte random seeds offline (`~30 µs`) under `MPK` to the canonical scope `"chain:<chain_id>|beacon-round:<r>"` with sub-identity `"seed"`. Once the 30-slot boundary is reached, consensus **freezes** collection (`BEACON_ROUND_COLLECTION_FROZEN`), computes `seed_set_root` over the contributors sorted by `AccountId`, commits `seed_set_root` into the threshold derivation request, and rejects any delivery-block seed (`BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN`).
2. **Public Transport Keypair (`tpk_pub`, `tsk_pub`)**: Normally in `PQ-vetKD`, a user generates a secret `RLWE-2048` transport keypair so only *they* can unblind their derived key. For `StrongBeacon`, `derive_public_transport_keypair` derives a 32-byte seed via `SHA3-256` over length-prefixed `("QTN-VETKD-PUBLIC-TPK-SEED-V1|", chain_id, scope, identity)` and expands `(tpk_pub, tsk_pub)` deterministically using `ChaCha20Rng`.
   - **Zero L2 Signer Changes**: `qtn-signer` nodes run their exact existing oblivious `SampleG` blinded share extraction (with fresh per-slot masking polynomials so public shares leak zero extra secret bits).
   - **Universal L1 Verification**: Every L1 validator knows `tsk_pub`, unblinds the delivered `AggregatedEncryptedVetKdShare`, verifies $[A_0 \mid B]\,\mathbf{sk}_{\text{beacon}} \equiv \mathbf{u}_{\text{id}} \pmod Q$ plus $\|\mathbf{sk}\|_\infty$ and $\|\mathbf{sk}\|_2^2$ bounds, and checks `seed_set_root` right inside block execution.
3. **Subset-Invariant Decryption, `weak` Guard, & Slashing**: Even though signer subset $A$ (`{1..9}`) and subset $B$ (`{5..13}`) yield different short lattice vectors $\mathbf{sk}^{(A)} \ne \mathbf{sk}^{(B)}$, **Dual-Regev Fujisaki-Okamoto (`FO-IBE`)** re-encryption checks ensure honest ciphertexts decrypt identically across valid short trapdoor preimages (within the negligible DFR model verified by `scripts/verify_lattice_security.py`; formal all-preimages cryptanalysis remains a pre-mainnet audit gate):
   - Valid seeds are hashed in deterministic contributor **`AccountId` ascending order** (`BTreeMap` / `OverlayMap` order);
   - Any tampered garbage ciphertext fails the FO re-encryption check and triggers an immediate **`1%` (`100 bps`) stake slash** against the spammer;
   - If fewer than `min_contributors = min(f_1 + 1, n)` distinct certified L1 validators committed (or `0` valid seeds decrypted), consensus records the round with **`weak = true`**, does **not** overwrite `latest_strong_beacon`, and light clients refuse `--domain` randomness derivation from weak rounds (`BEACON_ROUND_WEAK`);
   - All `NS_BEACON_BUF` entries for round `r` are **deleted in the exact same block**, keeping active state size flat forever (verifiable via light-client `ExclusionProof`).

When at least `K = min(f_1 + 1, n)` distinct certified L1 validators commit before window freeze (guaranteeing at least 1 honest L1 validator under $n = 3f_1 + 1$) and fewer than $t = 9$ L2 signers collude before the trigger slot, `StrongBeacon` delivers unbiasable 256-bit post-quantum randomness without last-revealer grinding.

---

## 4. Three Ready-to-Use Application Capabilities

### 4.1 Verifiable Public Randomness (`PQ-drand` HTTP & Domain-Separated Tape)

- Fetch the latest or historical beacon with light-client proofs via `GET /chain/randomness/latest`, `GET /chain/randomness/{height}`, or `GET /chain/randomness/round/{round}` (supporting both `"standalone-v8"` and multi-host `"simplex-mldsa65-v1"` portable proof bundles).
- Derive collision-free per-application randomness using:
  - `derive_onchain_randomness` (`"QTN-RANDOM-TAPE-V1|"`) on tip/height proofs (binding `(chain_id, height, fast_beacon, latest_strong_beacon, app_domain, app_context)`), or
  - `derive_strong_beacon_round_randomness` (`"QTN-STRONG-BEACON-DERIVE-V1|"`) on `round` queries (binding `(chain_id, round, resolved_height, strong_beacon, app_domain, app_context)` so the derived output never changes as later blocks finalize, and rejecting `weak == true` rounds).
- Internally, QTN already feeds this entropy into **126-bit X.509 certificate serials**, **unbiased Fisher-Yates `dACME` attestor sampling**, and **committee epoch self-test challenges**.

For a roster of `n` dACME attestors the sample size is `min(n, max(13, bft_quorum(n) + 4))`. If the sample is smaller than the roster, every attestation for a name must use the same signed `issued_at_height`. Validators reproduce the draw using the beacons and candidate IDs from the 32-height checkpoint interval containing the issuance height. Checkpoints cover the full 14,400-block lifetime. Current keys and the full current roster still determine the quorum. Both 13- and 14-member pools use the full roster, with quorums of 9 and 10 respectively.

If vetKD cannot enqueue a round with buffered seeds for `max(4 × window, TTL)` slots (heights on a clockless chain), the chain records a weak round, clears the buffer and releases the seed hold without slashing. Normal unbonding deadlines still apply. An enqueued order follows its own expiry.

### 4.2 Post-Quantum Public UTC Time-Lock Encryption (`TimeLockUnixSec` / PQ `tlock`)

With reservations enabled, a frozen empty round records a weak result and preserves the previous output without allocating an extraction. Even one commitment retains the normal delivery and settlement path. UTC encryption preserves exact seconds unless `--public-pulse` explicitly rounds up to 600 seconds. An elapsed but unarchived pulse returns 404 until the first successful public extraction. Explicit `?key_id=` reads currently accept K₀ only.

Need to publish an encrypted vulnerability advisory, sealed auction bid, governance ballot, or press release today that becomes readable by the public at **`2027-01-01 00:00:00 UTC`** — even if the author goes completely offline?

1. **Offline Zero-Gas Encryption (`~30 µs`)**: Anyone with `MPK` encrypts offline to `VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs }` (canonical scope `"chain:<chain_id>|timelock-utc:<secs>"`, default sub-identity `"public"`). No account, no `QTN`, and no network connection required!
2. **BFT Clock Enforcement (`HTTP 425 Too Early`)**: On both single-host and multi-host deployments, before finalized BFT time (`last_block_timestamp_ms`) reaches `unlock_unix_secs * 1000`, `GET /chain/timelock/utc/{secs}` and `POST /pki/vetkd/derive` strictly refuse extraction with `425 Too Early` and a `Retry-After` countdown header.
3. **Extract Once, Cache Forever on CDN (`29,568 B` Lattice Payload)**: Once unlocked, the first caller to extract with `--public-tpk` (`50 Gas`; concurrent/duplicate derivations are deduplicated) triggers write-once on-chain archival of `PublicTimelockKeyRecord` (`29,568 B` 22-bit offset-binary `PackedVetKdIdentityKeyV3` lattice payload + compact CBOR metadata) into `NS_BEACON`. Every subsequent reader worldwide fetches `GET /chain/timelock/utc/{secs}` (`200 OK`, `Cache-Control: public, max-age=60` + `Vary: Accept` for standalone JSON metadata/proofs, and `Cache-Control: public, max-age=31536000, immutable` on `?format=cbor` raw key bytes) for **free (`0 Gas`)** and decrypts unlimited ciphertexts offline in **`~34 µs`**!

### 4.3 Post-Quantum Trusted Timestamp Authority (`AnchorTimestampDigest` / `POST /pki/tsa/timestamp`)

Traditional RFC 3161 Timestamp Authorities rely on a single company's RSA/ECDSA clock server. QuantumTrust's PQ TSA (**`1 Gas`**, `GAS_COST_LIGHT_STATE`) anchors any 32-byte `SHA3-256` document, release binary, or git commit digest into `NS_BEACON` (`TimestampAnchorRecord`) — available via `POST /pki/tsa/timestamp` on single-host nodes and via the signed `AnchorTimestampDigest` passkey transaction (`qtn-cli beacon tsa --multi-host`) + `GET /pki/tsa/timestamp/{digestHex}` (`qtn-cli beacon tsa-get`) on multi-host clusters. A repeat POST from any authenticated account returns `200 OK`, `alreadyAnchored: true` and the first anchor with its original `submitter`, at no extra charge. A signed transaction still rejects duplicate anchors (for low-entropy documents, hash a salted commitment `SHA3-256(salt || document)` to prevent dictionary probing). Each token proves **two directions of time simultaneously**:
- **"Existed no later than block time $T$ (RFC 3161 upper-bound semantics)"**: `anchored_timestamp_unix_ms` equals the exact finalizing block's `timestamp_unix_ms`, certified by the consensus quorum (`43-of-64` on standalone or `>= 2f+1` `ML-DSA-65` Simplex certificate on multi-host).
- **"Could not have been backdated before height $H$"**: The anchor record binds `(fast_beacon, latest_strong_beacon)` from that exact finalizing block.

---

### 4.4 Proofs and clock monitoring

On multi-host nodes, a TSA proof authenticates the indexed transaction or system operation under the corresponding root in the finalized header. A system operation must also match the header height and time. Pin the validator set or an authenticated landmark before relying on a proof.

The gateway serves finalized heights, settled rounds, anchored digests and unlocked UTC keys with `Cache-Control: public, max-age=31536000, immutable` in JSON and CBOR. The proof records the state at issuance. Use `/chain/randomness/latest` for a fresh tip. That endpoint and locked `425` responses use `no-store`.

Monitor `clock_jump_events_total`, `last_clock_drift_ms` (absolute drift at the last jump) and `proposal_lag_warnings_total` on `/chain/status` or `/rpc/status`. Each jump over 2.5 seconds and each live proposal over 60 seconds late counts, even during the 30-second log cooldown.

## 5. Hands-On CLI Quickstart (1 Minute)

Start a local development node and test all three primitives end-to-end with `qtn-cli` (which has **zero `commonware-*` or OpenSSL runtime dependencies**):

For UTC files, `vetkd timelock-encrypt --envelope` writes canonical CBOR. The alternative `--master-key-id <64hex>` selects the same format and checks the ID against the local MPK. Pass an independently authenticated `--mpk` and the expected `--chain-id`. `timelock-decrypt` detects the envelope, checks the chain, master and UTC scope, then queries `/chain/timelock/utc/{secs}?key_id={K}` for the public identity. Supply `--key` for offline opening or a custom suffix. An explicit envelope flag or ID rejects legacy input. Without either flag, encryption still uses the legacy format and decryption also accepts legacy JSON and CBOR.

```bash
# 1. Start a local development node in Terminal 1
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-time-demo

# 2. Create & fund a post-quantum ML-DSA-65 account in Terminal 2
./target/release/qtn-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/release/qtn-cli faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key /tmp/alice.json --gas 200 --cbor
# Note: On remote/production clusters, obtain `PK_PIN` (or `--validator-set-digest` for multi-host
# Simplex clusters) from an independent out-of-band genesis source! `qtn-cli beacon verify` and
# `verify timestamp-token` fail with `status: "UNPINNED"` (non-zero exit) unless a pin is passed
# (or `--allow-unpinned` is explicitly given for local TOFU testing).
# CBOR beacon and timestamp verification reports SIMPLEX_PROOF_UNPINNED without a trust anchor.
# For cross-epoch ancestry, pin the validator set of the directly certified descendant.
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

# 5. Post-quantum Trusted Timestamp Authority (1 Gas; use `--multi-host` on Simplex clusters, `tsa-get` to fetch existing tokens)
./target/release/qtn-cli beacon tsa \
  --key /tmp/alice.json \
  --file /tmp/sealed.ct.json \
  --out /tmp/tsa_token.json
./target/release/qtn-cli beacon tsa-get --file /tmp/sealed.ct.json
./target/release/qtn-cli verify timestamp-token \
  --token /tmp/tsa_token.json \
  --file /tmp/sealed.ct.json \
  --consensus-pk-digest "$PK_PIN"

# 6. Multi-host < 1 KB 0-signature Landmark-anchored binary CBOR Beacon & TSA proofs (RFC-004 L1 MTB)
./target/release/qtn-cli beacon landmarks --cbor --trusted-pk ./validators.json --out /tmp/landmarks.cbor
./target/release/qtn-cli beacon get --height 12 --cbor --known-landmark 1 --out /tmp/beacon_lm.cbor
./target/release/qtn-cli beacon verify --proof /tmp/beacon_lm.cbor --landmarks /tmp/landmarks.cbor
./target/release/qtn-cli beacon tsa-get --file /tmp/sealed.ct.json --cbor --known-landmark 1 --out /tmp/tsa_lm.cbor
./target/release/qtn-cli verify timestamp-token --token /tmp/tsa_lm.cbor --file /tmp/sealed.ct.json --landmarks /tmp/landmarks.cbor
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

1. **Single-Host Simulator vs. Multi-Host Quorum & Autonomous L2 Driver**: `qtn-core --serve --dev-single-host-direct-sign --dev` derives simulator keys deterministically from `genesis_seed` on one machine; real clock skew bounds and threshold unpredictability require multi-host `qtn-validator` + isolated `qtn-signer` clusters across independent operators and NTP/NTS time sources, together with the restartable autonomous `qtn-signer --driver` daemon driving pending `StrongBeacon` and `PQ-vetKD` orders (`B12`). Beacon and user extractions share a pool. With direct links the distributed committee prepares a refill at 32 remaining slots. The operator still signs and submits it. See [replenishment procedures](threshold-protocol-21.md#pool-replenish).
2. **Liveness & Downtime Recovery**: If the L2 `PQ-vetKD` committee is temporarily unreachable or perturbation pool slots are exhausted, `FastBeacon` continues advancing every block with zero consensus stall. Under-threshold rounds (`< min_contributors`) settle cleanly with `weak = true` without overwriting `latest_strong_beacon`, and wall-slot cadence (`W = 30` slots) advances window origins cleanly without replaying backlogged empty rounds once `9-of-13` signers resume.
3. **External Audit Gate**: Independent third-party cryptographic review of the `RANDAO` + `Module-MP12` `StrongBeacon` composition (including universal all-preimages FO-IBE decryption equivalence and active-adversary multi-query bounds), WAN clock-skew soak testing, and FIPS 140-3 Level 3 HSM / CCADB compliance remain mandatory prerequisites before mainnet launch.
