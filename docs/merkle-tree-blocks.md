# L1 Merkle Tree Blocks (`MTB`) Guide: Breaking the Post-Quantum Signature Wall (Reader-Friendly Guide)

> **Language**: English | [简体中文](merkle-tree-blocks.zh-CN.md) · **Related Docs**: [Whitepaper](whitepaper.md) · [Merkle Tree Certificates (`MTC`) Guide](merkle-tree-certificates.md) · [Trusted Time & PQ Randomness Beacon Guide](trusted-time-and-randomness-beacon.md) · [Threshold `ML-DSA-65` Guide](threshold-mldsa65.md) · [Multi-Node Architecture RFC-001](multi-node-architecture-rfc.md) · [Storage Architecture RFC-002](storage-architecture-rfc.md) · [User & Developer Guide](user-guide.md)

This guide explains QuantumTrust Network's next-generation L1 block architecture — **Merkle Tree Blocks (`MTB`)** — in plain language for application engineers, infrastructure architects, and general technical readers: why classical linear blockchains hit severe bandwidth, verification, and disk bottlenecks once every user transaction and validator vote upgrades to post-quantum cryptography, and how bringing the core primitives of **IETF PLANTS Merkle Tree Certificates (`MTC`)** down into the L1 ledger enables **`~1.35 KB` 1,000-tx block proposals**, **`92%–96%` smaller witness-pruned canonical archives**, and **`< 1 KB`, `0`-signature microsecond light-client proofs**.

---

## 1. The Problem: What Happens When an Entire L1 Blockchain Goes Post-Quantum?

In the classical elliptic-curve era (`ECDSA` / `Ed25519`), a public key is `32 bytes` and a signature is `64 bytes`. Because signatures are tiny, most blockchains bundle everything into one monolithic linear block:

- Every transaction is broadcast with its signature, re-bundled and re-broadcast in full by the block proposer (Leader), and stored with its signature on disk forever;
- Every block carries a multi-signature validator certificate, and whenever a light client asks for a historical proof, the node ships back that block's validator signatures and public keys.

**Once every user Passkey (`COSE_Sign1`), `dACME` domain attestation, and 64-validator BFT finality vote upgrades to NIST FIPS 204 `ML-DSA-65`, those numbers jump ~50× overnight**:

| Cryptographic Primitive | Classical (`Ed25519` / `ES256`) | Post-Quantum (`FIPS 204 ML-DSA-65`) | Growth Factor |
| :--- | :---: | :---: | :---: |
| **Public Key** | `32–65 B` | **`1,952 B`** | **~30–61×** |
| **Single Signature** | `64 B` | **`3,309 B`** | **~52×** |
| **Signatures in a 1,000-Tx Block** | `~64 KB` | **`~3.31 MB`** | **~52×** |
| **43-of-64 Finality Cert + Validator PKs** | `~4.8 KB` | **`~268 KB`** *(`> 530 KB` hex-encoded in JSON)* | **~56×** |

Without redesigning the L1 block structure from first principles, a post-quantum chain immediately hits four walls:

1. **The Leader Fan-Out Bandwidth Wall**: If a 1,000-tx block weighs `~3.4 MB`, a Leader broadcasting that full block to 63 peers must push **`> 210 MB`** of burst outbound traffic in tens of milliseconds — saturating WAN links and triggering view-change timeouts.
2. **The Light-Client Proof Overhead Wall**: A client querying a `32-byte` randomness beacon output or verifying a document timestamp has to download **`142 KB–530 KB`** of validator signatures and public keys just to check that the block was finalized (plus a chain of intermediate blocks if the block was finalized indirectly by a descendant).
3. **The Historical Disk Bloat Wall**: A `3,309-byte` user transaction signature is only needed at block execution time to prove authorization; once finalized, transient witness signatures account for **`92%–96%`** of archive disk usage. Yet naively deleting them breaks historical catch-up and deterministic state-root replay.
4. **The Single-Lock CPU Contention Wall**: Verifying 1,000 `ML-DSA-65` signatures sequentially inside a single consensus mutex — and re-running the batch whenever one transaction fails — stalls block production and voting.

---

## 2. The Core Insight: Bringing IETF PLANTS Merkle Tree Certificates (`MTC`) into L1 Blocks

In the [Merkle Tree Certificates (`MTC`) Guide](merkle-tree-certificates.md), we saw how the IETF PLANTS standard solves signature bloat for post-quantum HTTPS: **instead of stamping an individual `3.3 KB` signature onto every leaf certificate, append compact signatureless entries into a height-8 tiled SHA-256 Merkle tree, periodically cosign "Landmark" tree roots, and serve `< 1 KB` pure-hash inclusion paths (`0` signatures) during TLS handshakes**.

**Merkle Tree Blocks (`MTB`)** apply those exact five primitives directly to L1 consensus, proof serving, and storage:

| IETF PLANTS `MTC` Primitive | QuantumTrust L1 Merkle Tree Block (`MTB`) Counterpart | Bottleneck Solved |
| :--- | :--- | :--- |
| **Signatureless `MTCLogEntry`** | **Surgical Post-Quantum SegWit**: `CanonicalTxEntry` (`~85–220 B`) separated from transient `DetachedWitnessBundle` | **`92%–96%` smaller** cold block archive with 100% bit-exact witness-free replay |
| **Append-Only RFC 9162 Transparency Log** | **Unified `L1HeaderTiledLog`**: every finalized `SimplexHeader` (`~460 B`) appends at `leaf_idx = H - 1` into a single RFC 9162 tree | Every child block natively endorses all ancestors; indirect finality proofs shrink to **`< 1.1 KB`** |
| **Periodic Cosigned `MTC Landmark`** | **30-Wall-Slot `L1LandmarkRecord` + Two-Layer Asymmetric WOTS-C STARK** | Once landmarks are synced, historical beacon, TSA & tx proofs verify in **`< 5 µs` with `0` signatures (`< 1 KB`)** |
| **Height-8 `C2SP tlog-tiles` Static Tiles** | **Immutable `8,192 B` `/chain/tlog/{checkpoint,landmarks,tile/*}` Tiles** | Block header Merkle history can be mirrored by any static CDN or object store |
| **Safe Retirement of Expired Log Generations** | **24-Hour `PrunableAuthArchive` + `LandmarkAnchored` Cold Catch-Up** | Safely prunes >24h per-block certificates and PQ witnesses with **zero catch-up deadlocks** |

```mermaid
flowchart TB
    subgraph Block["Single L1 Merkle Tree Block (Height H)"]
        HDR["Fixed-Size SimplexHeader (~460 B)\nSimplex BFT votes sign only this digest"]
        TX["tx_subtree_root\nCompact CanonicalTxEntry stream (~85-220 B/tx)"]
        SYS["system_ops_subtree_root\nCanonical SystemOp & threshold commands"]
        RCPT["receipts_subtree_root\nDelivered threshold receipts"]
        WIT["witness_subtree_root\nDetachedWitnessBundle (3.3 KB ML-DSA-65 sigs)"]
        HDR --- TX
        HDR --- SYS
        HDR --- RCPT
        HDR --- WIT
    end

    subgraph History["Unified Height-8 RFC 9162 Header History Tree (L1HeaderTiledLog)"]
        L0["Block #1 Header Leaf"]
        L1["..."]
        LH["Block #H Header Leaf\n(leaf_idx = H - 1)"]
        LM["Permanent L1LandmarkRecord (every 30 wall slots)\nCommits post_header_log_root = MTH(D[0:L])\nUpgraded asynchronously to 58-query STARK"]
        L0 --- LM
        L1 --- LM
        LH --- LM
    end

    HDR -->|"Appends 32 B leaf hash\nBlock H+1 parent_header_log_root commits MTH(D[0:H])"| LH
    WIT -.->|"Verified live before voting;\npruned safely after 24h once covered by a Landmark"| PRUNE["PrunableAuthArchive (24h sliding window)"]
    LM -->|"With known Landmark ID: 0 signatures!\nOnly < 640 B SHA-256 inclusion path"| CLI["qtn-cli / Light Client (< 1 KB, < 5 us offline verify)"]
```

---

## 3. Four Architectural Pillars of `MTB`

### 3.1 Fixed-Size `~460 B` `SimplexHeader` & Unified `L1HeaderTiledLog`

Under `MTB`, Simplex BFT `Notarize` and `Finalize` votes sign only a fixed-size **`~460-byte` `SimplexHeader`**, replacing the proposer's `1,952-byte` public key with a `2-byte` sorted-roster index (`proposer_validator_idx: u16`).

Each `SimplexHeader` commits four intra-block RFC 9162 subtrees (`tx_subtree_root`, `system_ops_subtree_root`, `receipts_subtree_root`, `witness_subtree_root`) alongside **`parent_header_log_root`** — the RFC 9162 Merkle Tree Head $\text{MTH}(D[0:H-1])$ of all ancestor headers `1 ..= H - 1` in `L1HeaderTiledLog`:

- Because Block `H + 1`'s `parent_header_log_root` equals $\text{MTH}(D[0:H])$, **any finality certificate or STARK on any descendant `H + k` cryptographically endorses every ancestor `1 ..= H + k - 1` without a single gap**;
- Indirectly finalized blocks never ship intermediate full blocks: a **`< 1.1 KB` `SimplexAncestryProof`** proves membership in `< 2 µs`;
- Ancestor proofs, `< 1 KB` 0-signature Landmark proofs, `/chain/tlog/tile/*` static tiles, and `qtn-cli` offline verification share **one ~50-line pure SHA-256 verifier** with strictly zero `commonware-*` dependencies in `qtn-core` and `qtn-cli`.

---

### 3.2 Surgical Post-Quantum SegWit: 96% Smaller Archives with Bit-Exact Witness-Free Replay

Simply stripping every large byte array out of transactions would break deterministic replay in three subtle places: transaction ID / fee-sponsorship digest binding, per-attestation `dACME` anti-replay state keys, and two-branch fraud/complaint transactions where an invalid proof still legally enters a block and triggers slashing.

`MTB` draws a surgical boundary:
- **Clean-Slate `tx_id` Decoupling**: `SignedPasskeyTx::signing_digest()` hashes the canonical payload and `dACME` `canonical_message()`s without hashing outer Passkey signatures or registration `initial_pop`s, guaranteeing `CanonicalTxEntry::tx_id() == SignedPasskeyTx::signing_digest()` bit-for-bit even after witness pruning;
- **Detached High-Frequency PQ Signatures**: `3,309 B` Passkey signatures, `RegisterAccount` `initial_pop`s, `3,309 B` `dACME` attestation signatures, and outer `SystemOp::Threshold` relay vote signatures move into `DetachedWitnessBundle`;
- **Intact Deterministic State Inputs**: `CanonicalTxEntry` keeps strictly `(domain, validator_id)`-sorted `~103 B` `StrippedDAcmeAttestation` metadata (live execution rejects any unknown attestor or invalid active-attestor signature so live and replay writes to the anti-replay table never diverge) and retains rare two-branch dispute payloads intact. As a result, **`replay_canonical_block` reproduces every `state_root` and `block_state_root` bit-for-bit without `DetachedWitnessBundle`**.
- **Beacon and timelock witnesses**. The canonical seed entry binds the round, contributor and SHA3-256 ciphertext commitment. Live nodes must fetch and verify the full witness. After pruning, replay checks the frozen commitments, contributor counts and state roots using the output and slashing list from the authenticated settlement header. Public UTC keys remain in permanent state. The canonical `ArchivePublicTimelockKey` operation carries the full key. Standalone gateway blocks retain the fee record so replay can reconstruct the transaction subtree and ledger state after pruning.

These pre-testnet changes affect seed signing digests and canonical encoding. Coordinate validator and client upgrades on a development network. Old seed signatures and archived blocks that used the inline encoding are incompatible with the new commitment format.

---

### 3.3 30-Slot Landmarks, Two-Layer Asymmetric WOTS-C STARKs & 3-Tier Binary CBOR Proofs

Whenever physical BFT time crosses a **30-wall-slot window** (~60 seconds at steady state), validators persist a permanent **`L1LandmarkRecord`** committing `post_header_log_root = MTH(D[0:tree_size])`.

When optional WOTS aggregation is enabled in signed genesis, validators broadcast piggybacked `~4.48 KB` `LandmarkWotsShare`s over `CH_LANDMARK_WOTS` and upgrade the landmark asynchronously to a 58-query Proven Johnson-Bound Plonky3 `FinalityAggregateAir` STARK (`>= 128-bit` proven mathematical soundness):

- **Two-Layer Asymmetric Circuit (`< 15 ms` / `< 128 KiB` per-validator setup)**: Each validator derives only its own `2,048` epoch WOTS-C leaves (`wots_epoch_root`, `32 B`). Inside `FinalityAggregateAir`, the lower 11 Merkle levels lock every direction bit to `epoch_landmark_idx` via an in-circuit shift register (preventing cross-slot multi-signature forgery), while the upper levels fold into the validator-set Merkle tree;
- **Exact Non-Power-of-Two Quorum Pinning**: The 32-byte WOTS trust anchor (`compute_simplex_wots_anchor`) binds both the Poseidon2 validator Merkle root and the exact `validator_count`, allowing light clients on any roster size (4, 5, 13, 64, ...) to verify STARK landmarks using **only a 32-byte `--wots-root` pin** with zero quorum-downgrade exposure;
- **3-Tier Binary CBOR Proof Envelopes (`Accept: application/cbor`)**:

| Proof Tier | When Used | What Travels Over the Wire | Typical Total Size | Offline Verify Time |
| :--- | :--- | :--- | :---: | :---: |
| **Tier 1: `"simplex-landmark"`** | Client already cached the covering Landmark (`?known_landmark=<id>`) | **`0` signatures, `0` STARKs!** Only `SimplexHeader` + SHA-256 inclusion path | **`~750–930 B` (`< 1 KB`!)** | **`< 5 µs`** |
| **Tier 2: `"simplex-stark"`** | Uncached client querying a block covered by a STARK Landmark | Single 58-query `FinalityAggregateAir` STARK Landmark + `< 640 B` path (`0` `ML-DSA-65` PKs) | **`~37–45 KB`** | **`~3–6 ms`** |
| **Tier 3: `"simplex-mldsa65"`** | Fresh tip block not yet covered by the next 30-slot Landmark | `43/64` `ML-DSA-65` finality sigs + optional `< 1.1 KB` ancestry proof (`?omit_pks=1` omits `125 KB` PKs) | **`~143 KB`** *(73%+ smaller than legacy JSON)* | **`~2–4 ms`** |

QMDB proofs for accounts, certificates and arbitrary state keys also support these three tiers with `Accept: application/cbor`, `known_landmark` and `omit_pks=1`. Authenticate the header, then verify the requested key’s inclusion or exclusion against its state root. Total size includes the QMDB path and value. Cross-epoch ancestry uses the validator set of the directly certified descendant. A new epoch can reset the view counter. Heights and timestamps must increase strictly.

`qtn-cli verify account-proof` checks all three tiers offline. The core function `verify_qmdb_verifiable_state_proof_cbor` handles both inclusion and exclusion. After an epoch transition, a node with no directly certified successor in the active epoch can serve a covering STARK landmark or a landmark certified by the active roster.

---

### 3.4 Cold/Hot Split Storage & Zero-Deadlock Cold Catch-Up

`QtnStorageEngine` splits block persistence across three coordinated stores:

1. **`ColdCanonicalArchive`**: zstd-compressed witness-stripped `StoredCanonicalBlock`s (`92%–96%` smaller);
2. **`PrunableAuthArchive`**: 24-hour sliding hot window (`43,200` blocks) of per-block `MlDsa65Certificate`s and `DetachedWitnessBundle`s, strictly clamped to `<= max_landmark_covered_height + 1` so unanchored tip blocks are never pruned prematurely;
3. **`LandmarkAnchorStore`**: dedicated append-only `VariableJournal` storing permanent `L1LandmarkRecord`s (and idempotent write-once STARK upgrades) without bloating per-block `HeadMeta` syncs.

Validators catching up from `> 24h` behind receive `BatchFinalityAuth::LandmarkAnchored` batches, verify the landmark and RFC 9162 header inclusion path, and replay witness-free canonical blocks straight up to the hot window — and can immediately relay `LandmarkAnchored` batches to downstream peers as well.

---

## 4. Consensus & Network Pipeline Acceleration

To match compact storage with high live throughput, `MTB` restructures the transaction pipeline end-to-end:

```mermaid
sequenceDiagram
    participant C as "Client / SDK"
    participant G as "qtn-gateway (Stateless Edge)"
    participant P as "Primary Validator"
    participant B as "Backup Validator"
    participant N as "Next Leader (RoundRobin)"

    C->>G: "POST /chain/tx or /chain/tx/batch (HTTP/1.1 Keep-Alive)"
    G->>P: "Concurrent sender-hashed delivery (2xx fast-return, immune to slow sibling)"
    G->>B: "Parallel copy arms 250 ms silent watch timer"
    P->>N: "50 ms flush -> 1 MicroBatch broadcast on CH_MEMPOOL_BATCH (lock-free Rayon sig verify)"
    Note over B: "Sees tx_id in Primary's MicroBatch within 250 ms -> drops silently (0 duplicate broadcasts!)\nBroadcasts failover MicroBatch only if Primary is offline or censoring"
    Note over N: "During 100-250 ms Notarize vote-aggregation RTT on parent block:\nBackground prebuild worker runs single-pass MapSavepoint filter + speculative QtnStateDb merkleization!"
    N->>P: "On propose(): ~0 ms emission of ~1.35 KB CompactProposal (54 B MicroBatchSliceRef bitmasks)"
```

1. **Sender-Hashed Primary/Backup Silent-Dedup Micro-Batches & `~1.35 KB` `CompactProposal`s**:
   - `qtn-gateway` maps Simplex participant indices in the background via `/rpc/validators` + `/rpc/status` and delivers each sender's transactions concurrently to `(primary, backup)` (`primary = hash(sender) % N`, `backup = (primary + 1) % N`), preferring `2xx` acceptances without stalling on a slow sibling;
   - `primary` flushes a `MicroBatch` every `50 ms` while `backup` watches silently for `250 ms` (**zero duplicate network broadcasts** in steady state; automatic censorship-resistant failover if `primary` stays silent);
   - Because peers already hold pre-verified micro-batches in `VerifiedBatchStore`, the Leader broadcasts a **`~1.35 KB` `CompactProposal`** referencing `54-byte` `MicroBatchSliceRef` bitmasks (with non-blocking background pulls if any slice is missing).
2. **Lock-Free `ChainAuthSnapshot` Parallel Verification & Single-Pass 3-State `MapSavepoint`**:
   - Each finalized block publishes an $O(|\Delta| \log A)$ persistent red-black-tree `ChainAuthSnapshot` (`rpds`) so RPC and micro-batch threads verify `ML-DSA-65`, `RegisterAccount` PoP, and `dACME` signatures on `Rayon` worker cores completely **outside** `Mutex<QtnConsensusState>`;
   - Inside the consensus lock, generic 3-state `MapSavepoint`s filter up to `1,024` user transactions and gateway orders in a **single $O(K)$ in-memory pass** (rolling back individual failing transactions in microseconds without re-running the batch).
3. **Zero-Latency Next-Leader Vote-Window Pre-Building (`PrebuiltNextProposal`)**:
   - Under Commonware `simplex` `RoundRobin` election, the scheduled `view + 1` Leader uses the `100–250 ms` parent vote-aggregation RTT window to pre-execute its `MapSavepoint` filter and speculative `QtnStorageEngine` merkleization on an off-vote background worker — emitting `CompactProposal` in **`~0 ms`** as soon as `propose()` fires.

---

## 5. Before-vs-After Summary & Hands-On CLI Walkthrough

### 5.1 Key Metrics Comparison

| Dimension | Legacy Linear PQ Block | L1 Merkle Tree Block (`MTB`) | Improvement |
| :--- | :---: | :---: | :--- |
| **1,000-Tx Leader Proposal Broadcast** | `~3.4 MB` full block | **`~1.35 KB` `CompactProposal`** | **`> 99.9%` smaller proposal** |
| **Archived Canonical Block Size** | `~3.4 MB / 1k txs` (`~4 KB` empty) | **`~100–220 KB / 1k txs` (`~910 B` empty)** | **`92%–96%` disk reduction** |
| **`k`-Block Indirect Finality Proof** | `k` full intermediate blocks | **`< 1.1 KB` `SimplexAncestryProof`** | **$O(k) \to O(\log N)$ (`< 2 µs`)** |
| **Light-Client Beacon / TSA Proof** | `~142–536 KB` (43 `ML-DSA-65` sigs) | **`~750–930 B` (`< 1 KB`, `0` signatures!)** | **`> 99%` smaller, `< 5 µs` verify** |
| **Block Capacity & Proposal Filtering** | Multi-pass retry on bad tx | **`1,024` txs/block · lock-free sigs + single-pass $O(K)$ `MapSavepoint`** | **`~0 ms` prebuilt proposal hit** |

### 5.2 Verify `< 1 KB` 0-Signature Landmark Proofs with `qtn-cli`

```bash
# 1. Fetch the active validator roster (or record its 32-byte wots_validator_set_root_hex)
curl -s http://127.0.0.1:18880/chain/validators > /tmp/validators.json

# 2. Page through and cryptographically verify permanent L1 Landmarks into a compact local cache
./target/release/qtn-cli beacon landmarks \
  --cbor \
  --trusted-pk /tmp/validators.json \
  --out /tmp/landmarks.cbor

# 3. Request a binary CBOR randomness beacon proof relative to Landmark #1 (~752 B, 0 signatures!)
./target/release/qtn-cli beacon get \
  --height 12 \
  --known-landmark 1 \
  --cbor \
  --out /tmp/beacon_h12.cbor

# 4. Verify offline in microseconds using only the compact local Landmark cache
./target/release/qtn-cli beacon verify \
  --proof /tmp/beacon_h12.cbor \
  --landmarks /tmp/landmarks.cbor

# 5. Fetch and verify a < 1 KB (~922 B, 0-signature) Post-Quantum Timestamp Token (PQ TSA) offline
./target/release/qtn-cli beacon tsa-get \
  --file ./contract.pdf \
  --known-landmark 1 \
  --cbor \
  --out /tmp/contract.tsa.cbor

./target/release/qtn-cli verify timestamp-token \
  --token /tmp/contract.tsa.cbor \
  --file ./contract.pdf \
  --landmarks /tmp/landmarks.cbor
```

---

## 6. Codebase Map & Security Caveats

| Module Path | Responsibility |
| :--- | :--- |
| `crates/qtn-core/src/block.rs` | `SimplexHeader`, `SimplexAncestryProof`, `L1LandmarkRecord`, surgical PQ SegWit (`CanonicalTxEntry`, `DetachedWitnessBundle`, `StoredCanonicalBlock`) & intra-block RFC 9162 subtrees |
| `crates/qtn-core/src/mtc_plants/tiled_log.rs` / `ledger.rs` | Height-8 RFC 9162 `L1HeaderTiledLog` (`8,192 B` immutable tiles) & generic 3-state `MapSavepoint` / `SetSavepoint` |
| `crates/qtn-core/src/chain_kernel.rs` | Lock-free `ChainAuthSnapshot` (`rpds`), `Rayon` parallel pre-verification, single-pass $O(K)$ proposal filter & witness-free `replay_canonical_block` |
| `crates/qtn-core/src/light_client.rs` | `verify_l1_landmark_record`, count-bound WOTS anchor `compute_simplex_wots_anchor` & 3-tier binary CBOR offline proof verifiers |
| `crates/qtn-zk/src/finality_air.rs` | 58-query Proven Johnson-Bound two-layer asymmetric `FinalityAggregateAir`, `ValidatorWotsEpochTree` (`2,048` slots/epoch) & `< 60 µs` share verifier |
| `crates/qtn-node/src/storage_engine.rs` | `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + append-only `LandmarkAnchorStore` journal & `/chain/tlog/*` tile endpoints |
| `crates/qtn-node/src/consensus_node.rs` / `gateway_edge.rs` | `CH_MEMPOOL_BATCH` primary/backup silent-dedup micro-batches, `CompactProposal` non-blocking pull assembly, `PrebuiltNextProposal`, `CH_LANDMARK_WOTS` aggregator & `UpstreamKeepAlivePool` dual delivery |

> [!NOTE]
> **Pre-Mainnet Security Caveat**: QuantumTrust Network is currently an active pre-testnet prototype (internal wire, storage, and signer-vault format versions reset to `1` at public testnet launch). While the 58-query Proven Johnson-Bound soundness parameters for `FinalityAggregateAir` are reproducibly checked by `python3 -B scripts/verify_lattice_security.py`, the circuits, storage engine, and validator key custody have not yet undergone external third-party cryptographic audit sign-off, nor do they claim production FIPS 140-3 Level 3 HSM custody or CCADB / WebTrust audit completion.
