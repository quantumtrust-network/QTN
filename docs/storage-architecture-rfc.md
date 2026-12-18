# RFC-002: Clean-Slate Four-Pillar Storage Architecture on Commonware `QMDB Current`, `MMB` & `Archive`

**[English](storage-architecture-rfc.md) | [简体中文](storage-architecture-rfc.zh-CN.md)** · [RFC-001 Multi-Node Architecture](multi-node-architecture-rfc.md) · [Whitepaper](whitepaper.md) · [Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [API Reference](api-reference.md)

- **Status**: Implemented (PR-1 through PR-4 + `RFC-004` L1 Merkle Tree Block `L1HeaderTiledLog` & split `ColdCanonicalArchive` / `PrunableAuthArchive` / `LandmarkAnchorStore` landed and verified under deterministic `storage::faulty` torn-write chaos tests)
- **Baseline**: `qtn-core` / `qtn-node` (built on `commonware-*`; internal storage and vault version headers reset to `1` at public testnet launch)
- **Modules**: `crates/qtn-core/src/state_delta.rs`, `crates/qtn-core/src/mtc_plants/`, `crates/qtn-node/src/mtc_tiled_store.rs`, `crates/qtn-node/src/storage_engine.rs`, `crates/qtn-node/src/consensus_node.rs`, `crates/qtn-node/src/validator_rpc.rs`, `crates/qtn-node/src/signer_vault.rs`

## 1. Motivation & Design Goals

In the initial multi-host prototype, `QtnQmdbMmrStore` validated Commonware persistence and cold restarts, but carried six transitional bottlenecks inherited from the single-node in-memory state machine:

1. **$O(|\text{State}|)$ Per-Block Write Amplification**: Every finalized block re-serialized the entire account, certificate, identity, committee, and slashing tables into `QMDB` without periodic `prune` compaction.
2. **Hard `4 MiB` Single-Value Halt Risk**: Monolithic keys (`snapshot_checkpoint_key` and `ct_leaf_index_key`) grew linearly with total accounts and issued certificates.
3. **No Current-Activity or Non-Existence Proofs & Redundant In-Memory Trees**: `qmdb::any` could prove historical operation inclusion but could not prove that a certificate is **currently `Active`** or that an identity URI is **currently unregistered (`ExclusionProof`)**; meanwhile `qtn-core` maintained a separate full-rebuild `merkle.rs` (`accounts_root`) and an uncompressed 256-level `SparseMerklePkiTree`.
4. **State-Tree Pollution from Large Block Archives**: Storing full `QtnSimplexBlock` bodies and `~142 KB` (`43-of-64 ML-DSA-65`) finality certificates inside the active state tree slowed merkleization and required a secondary `simplex_digest -> height` lookup hop.
5. **No `MMB` Right-Deep Folding or Multicore Parallelism**: All commitments used `mmr::Family` (`ForwardFold`) and single-threaded `Sequential`, leaving Commonware's `mmb::Family` (`BackwardFold`) and `Rayon` parallel strategy unused.
6. **Cross-Pillar Crash Skew & Raw Text Signer WAL**: Sequential flushes across `MMR` and `QMDB` lacked a single authoritative commit point, and `qtn-signer` used a raw `std::fs::OpenOptions` text WAL outside `deterministic::Runner`'s `storage::faulty` torn-write simulator.

`RFC-002` executes a **Clean-Slate refactor** with zero legacy disk-format baggage: decoupling storage into four purpose-built Commonware pillars, driving commits exclusively from incremental `StateDelta`s, upgrading block headers to commit `(state_root, block_mmb_root, ct_mmb_root)`, activating `Rayon` multicore parallelism, and enforcing strict crash-recovery alignment across every fault window.

## 2. Four-Pillar Storage Topology

`QtnStorageEngine<E, S>` is generic over both the Commonware storage runtime `E: commonware_storage::Context + Spawner + Supervisor` and parallelization strategy `S: commonware_parallel::Strategy` (`commonware_parallel::Rayon` in `qtn-validator`, `commonware_parallel::Sequential` in deterministic `chaos_sim` runs).

```mermaid
flowchart TB
    Exec["QuantumTrustChain::prepare_simplex_block"] -->|"Incremental StateDelta + Speculative Batch"| Engine["QtnStorageEngine<E, S>"]

    subgraph Pillars["Commonware Four-Pillar Persistence"]
        direction TB
        P1["Pillar 1: Height-8 RFC 9162 L1HeaderTiledLog + FixedJournal & Dual-Track MtcTiledLogStore + Journal (ct_mmb_root)"]
        P2["Pillar 2: ColdCanonicalArchive (StoredCanonicalBlock) + 24h PrunableAuthArchive + Permanent LandmarkAnchorStore"]
        P3["Pillar 3: QtnStateDb (qmdb::current::ordered::variable::partitioned::p64k over mmb::Family)"]
        P4["Pillar 4: HeadMeta (metadata::Metadata Dual-Blob Ping-Pong + CRC32)"]
    end

    Engine -->|"Step 1 & 2: Append header_hash & CT leaves + sync"| P1
    Engine -->|"Step 3: Dual-index (height + simplex_digest) zstd block & 142KB cert + sync"| P2
    Engine -->|"Step 4: Apply speculative MerkleizedBatch + WalCommitMeta + commit (★ Commit Point)"| P3
    Engine -->|"Step 5: Mirror CommitAnchor & periodic sync_boundary prune + db.sync()"| P4
```

### 2.1 Pillar Responsibilities

| Pillar | Concrete Commonware Type | Stored Data | Access & Proof Properties |
| :--- | :--- | :--- | :--- |
| **`QtnStateDb`** | `qmdb::current::ordered::variable::partitioned::p64k::Db<mmb::Family, E, FixedBytes<32>, Vec<u8>, Sha256, EightCap, 32, S>` | All active mutable ledger state across 17 `QTN-STATE-V8` namespaces | Append-only ops log + `32 B` (`256-bit`, grafting height `h = 8`) activity bitmap grafting; `65,536` partitions (`P = 2`, inline up to ~33M keys before spill); single `QtnStateDb::root()` (`state_root`) serves both `KeyValueProof` and `ExclusionProof`. |
| **`ColdCanonicalArchive` + `PrunableAuthArchive`** | `archive::prunable::Archive` / `archive::immutable::Archive` (`zstd` level 3) + permanent append-only `LandmarkAnchorStore` (`journal::contiguous::variable::Journal`; `HeadMeta` `META_PREFIX_LANDMARK = 4` keeps only the hot-auth pruning watermark) | `ColdCanonicalArchive` stores surgical PQ SegWit `StoredCanonicalBlock`s (`SimplexHeader` + `CanonicalTxEntry` + `CanonicalSysOpEntry`, ~92–96% smaller than raw PQ witnesses); `PrunableAuthArchive` retains `MlDsa65Certificate` + `DetachedWitnessBundle` for the hot 24h window (`AUTH_HOT_RETENTION_BLOCKS = 43,200`) while permanent `L1LandmarkRecord`s (`Stark` or `QuorumCert`) anchor cold catch-up and `< 1 KB` 0-signature Landmark proofs | Zero-compaction storage; dual-indexed by `height` and `simplex_digest` behind the `committed_height` Window-A visibility wall; cold nodes catch up across `> 24h` pruned ranges via `BatchFinalityAuth::LandmarkAnchored` + `replay_canonical_block`. |
| **`L1HeaderTiledLog` (`parent_header_log_root`)** | Height-8 (`8,192 B` immutable tile) RFC 9162 `L1HeaderTiledLog` + `journal::contiguous::fixed::Journal<E, FixedBytes<32>>` (retiring `BlockMmb`) | Monotonic 32-byte finalized `mtc_leaf_hash(b"QTN-L1-HDR|" \|\| SimplexHeader.simplex_digest())` stream (`leaf_idx = H - 1`) | Unifies cross-generation ancestry (`< 1.1 KB` `SimplexAncestryProof`), `< 1 KB` 0-signature Landmark proofs, `/chain/tlog/tile/*` static tiles, and `qtn-cli` offline verification (`evaluate_subtree_inclusion_proof`, `< 2 µs`, zero `commonware-*` deps). |
| **`MtcTiledLogStore` (`ct_mmb_root`)** | Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track store + `journal::contiguous::variable::Journal<E, Vec<u8>>` (`leaf_ordinal`-indexed) | Block-ordered `AppendedMtcEntry` (`MTCLogEntry` TLS stream across `Track A log 1..=32768` & `Track B log 32769..=65535`) | Speculative `3,104 B` `Copy` `MtcDualTrackFrontier` unifies standalone and Simplex `ct_mmb_root` bit-for-bit; serves `AnchoredMtcInclusionProof`, static `C2SP tlog-tiles`, and background retired-generation cleanup. |
| **`HeadMeta`** | `metadata::Metadata<E, U64, Vec<u8>>` | `U64(0, 0)` `GenesisStaticAnchor` (with `ica_transcript_pk_sha256`), `U64(1, 0)` `CommitAnchor` mirror, `U64(2, 0)` genesis Simplex digest, and `PersistedEngineMtcAux` (multi-generation MTC checkpoints, landmarks, rotations & pruned retired ranges) | Left/Right dual-blob ping-pong overwrite + `CRC32` integrity. |

`GET /chain/tlog/landmarks` returns the eight latest landmarks in ascending ID order. Start with `?after=0` for the full history. Pass the last ID of each page as `after` to read up to eight more entries. An empty page ends the scan. The CLI follows these pages automatically.

HeadMeta reads legacy single-value anchors at `U64(3,0)`. Above 1 MiB, new writes store `MAUX` and a big-endian 32-bit total length at that key, with chunks starting at `U64(3,1)`. Chunks are at most 1 MiB each, with a 64 MiB total limit. The same sync removes surplus chunks. Recovery truncates the MTC journal to the committed ordinal, replays the suffix from the anchor and updates the dual marker after checking leaf count and root. Each generation reads `append.wal` frame by frame. Vault metadata `U64(0,6)` holds the encrypted pending pool. Optional stored transcript key 8 records the epoch threshold.

### 2.2 Retired Legacy Structures & Three-Root Header Convergence

- Removed `crates/qtn-core/src/merkle.rs` (legacy `accounts_root`) along with `snapshot_checkpoint_key`, `ct_leaf_index_key`, `simplex_digest_key`, `block_body_key`, and `archived_ct_keys`.
- Physically deleted `crates/qtn-core/src/smt_ct.rs` and `crates/qtn-core/src/mtc_cqrp.rs`, replacing the 256-level Sparse Merkle Tree with `crates/qtn-core/src/mtc_plants/` (`draft-ietf-plants-merkle-tree-certs`), zero-clone `OverlayMap` / `CertRegistryOverlay`, and height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track `MtcTiledLogStore`.
- Upgraded block headers to `QTN-BLOCK-STATE-ROOT-V8|` committing `(state_root, block_mmb_root, ct_mmb_root)` while keeping `qtn-cli` completely free of `commonware-*` dependencies.

## 3. `QtnStateDb` 17-Namespace Keyspace & `p64k` Partition Balance

Because `partitioned::p64k` routes keys by their leading 2 bytes `key[0..2]` (`65,536` partitions, holding ~33M keys inline under Commonware's 512-key per-partition spill threshold) and `EightCap` packs `key[0..8]` as a big-endian `u64`, all state keys are uniformly hashed as **`Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`** (`FixedBytes<32>`). Each encoded value carries a namespace tag and canonical key preimage so `QtnStateDb::stream_range(..)` reconstructs in-memory hot state losslessly while rejecting key-preimage mismatches.

| Namespace (`<NS>`) | Canonical Key Preimage (`canonical_id`) | Value Type | Light-Client Proof Semantics |
| :--- | :--- | :--- | :--- |
| `GLOBAL` | Empty `b""` | Bounded `GlobalEconomicsState` (height, timestamp, supply, burn/slash totals, dual-layer `GasRateState`, `EmissionEmaState`, reward rounding carries) | Proves live network economics and `QTN -> Gas` rates with $O(1)$ per-block write cost |
| `ACCT` | `AccountId` (`16 B`) | `PasskeyAccountState` | `KeyValueProof` proves balances, bond, Gas & credentials; `ExclusionProof` proves unregistered account |
| `DELEG` | `delegator (16B) \|\| validator (16B)` | `u64` (`delete` when `0`) | Proves active delegation stake or absence of delegation |
| `RVOTE` | `validator_account (16B)` | `u64` (`delete` when cleared) | Proves a validator's active `r_reserve` floor vote |
| `CERT` | `cert_smt_key(issuer_ski, serial_be)` (`32 B`) | `PersistedCertState { owner, record, revocation_date }` | Unifies ownership & CT status: `KeyValueProof` proves currently `Active` or `Revoked`; `ExclusionProof` proves never issued |
| `IDENT` | `uri.as_bytes()` | `IdentityRegistration` | Proves current `dns:` / SPIFFE / `PQ-ICCSA` binding or non-existence |
| `DACME` | `attestation_digest` (`32 B`) | `u64` (`expires_at_height`; physically `delete`d upon expiry) | Prevents `dACME` challenge replay with automatic active-set reclamation |
| `SIGNER` | `AccountId` (`16 B`) | `L2SignerRegistration` | Proves L2 signer `ML-DSA-65` auth key & `ML-KEM-768` encapsulation key |
| `COMM` | `[slot_tag]` (`1 B`: `Root` / `Ica` / `VetKd`) | `CommitteeEpochState` | Proves active epoch members & Poseidon2 share commitments |
| `VK` | `0x01 ‖ K` | `MasterBudget` | Optional K₀ budget projection reconciled with GLOBAL and the pending queue. |
| `SLASH` | `tag (1B) \|\| bundle_id (8B) \|\| slot_idx (4B) \|\| culprit (16B)` | `[1u8]` | Prevents double-slashing of adjudicated fraud evidence |
| `REWARD` | `AccountId` (`16 B`) | `PendingAccountRewards { validator_uqtn, signer_uqtn }` (`delete` when both `0`) | Proves an account's exact pending validator / L2 signer staking rewards |
| `SYSCALL` | `call_id` (`8 B` BE) | `PendingThresholdSyscall` (`delete` on completion) | Proves an in-flight post-finality threshold signing / `PQ-vetKD` syscall |
| `RECEIPT` | `call_id` (`8 B` BE) | `SyscallReceipt` | Proves an emitted async threshold signing / `PQ-vetKD` receipt |
| `SYSOP` | `seq` (`8 B` BE) | `SystemOp` (`delete` once sealed into a block) | Tracks queued gateway system operations across restarts |
| `THIST` | Record ID (`32 B`) | `0x0f` + `Record` | Retained committee, decision and slashing evidence |
| `BBUF` | `round (8B BE) \|\| validator (16B)` | `0x10` + `BeaconSeedCommitmentRecord` (`delete`d immediately upon `StrongBeacon` round resolution) | Commits to the round, contributor, height and SHA3-256 digest of the canonical ciphertext (`ExclusionProof` proves zero state bloat post-resolution) |
| `BEACON` | `subtag` + `round (8B)` / `unlock_secs (8B)` / `digest (32B)` / `height ÷ 32 (8B)` | `0x11` + `BeaconNamespaceEntry` (`StrongBeaconRecord` / `PublicTimelockKeyRecord` with a `29,568 B` 22-bit packed key / `TimestampAnchorRecord` / `DacmeCheckpoint`) | Stores StrongBeacon outputs, archived public UTC timelock keys, PQ TSA timestamp anchors and expiring dACME sampling checkpoints |

A live validator checks detached seed witnesses and keeps the ciphertexts until settlement. On restart it restores outstanding payloads from the hot archive against their QMDB commitments. Pruning keeps a round together. During authenticated cold replay, the finalized settlement header supplies the output and ordered slash list. Replicas verify the frozen seed root, key digest, counts and resulting ledger roots. The permanent UTC key remains available in `BEACON`. Each 32-height interval has a separate dACME checkpoint in `BEACON` with the first finalized height, both beacons and candidate IDs. All pool sizes retain at most 451 checkpoints covering the 14,400-block lifetime. A `StateDelta` deletes a checkpoint after its last possible issuance height expires.

## 4. Incremental `StateDelta` & Speculative `MerkleizedBatch` Pipeline

1. **Proposal & Verification (`Automaton::propose` / `Automaton::verify` / `FinalizedBatch`)**:
   - `QuantumTrustChain::prepare_simplex_block` executes transactions and `SystemOp`s via an $O(|\text{BlockMutations}|)$ write-through `DirtyStateTracker` (zero pre-block state snapshot cloning), emitting an exact `StateDelta` and preserving execution-ordered CT leaves (including same-block issue + revoke).
   - `QtnStorageEngine::prepare_speculative_block` stages `StateDelta::to_kv_writes()` + deterministic `WalCommitMeta` atop either the committed `QtnStateDb` head or an uncommitted parent fork `MerkleizedBatch` (`parent_batch.new_batch()`), producing the exact `(state_root, block_mmb_root, ct_mmb_root)` committed in the block header. Rejected or abandoned proposals immediately discard their unsealed batch via `SpeculativeDiscard`.
   - `FinalizedBatch` catch-up pre-verifies both the incoming batch and any buffered descendant blocks via `preverify_ready_children_of` before cascading verify waiters, and storage-backed nodes forbid silent fallback to standalone `None` commitments.
2. **Zero-Rehash Finality Commit (`Reporter::report`)**:
   - Upon Simplex finalization, `commit_block` directly applies the cached `MerkleizedBatch` (zero re-execution, zero re-merkleization) and evicts losing sibling fork batches at or below the finalized height.

## 5. Five-Step Atomic Commit & Window A / B / C Crash Alignment

### 5.1 Ordered Flush Sequence & Authoritative WAL Commit Point

1. Check the CT root and both archive records at the incoming height before writing. The committer detaches witnesses from the verified block and encodes the cold block once.
2. Append the Simplex digest to the global header journal and the ordered MTC entries to `mtc_journal`. Managed logs recover tails from that journal and checkpoint both tracks on seals, rotations and publication. The standalone gateway continues syncing its own `append.wal`.
3. Write the cold block and hot authentication record. Sync the header journal, changed MTC journal and changed archives concurrently. Wait for all of them before proceeding.
4. Commit the `QtnStateDb` batch containing `WalCommitMeta`. This is the authoritative durability point.
5. Sync `HeadMeta` every 16 blocks and when the committer queue drains or closes. Prune and run `db.sync()` at `prune_interval_blocks`. Seals, checkpoints and maintenance can require additional syncs.

Every 256 headers the node atomically replaces each of `l1_headers/frontier.cbor` and `frontier.tails`. The latter preserves unfinished upper tiles for historical inclusion proofs. Recovery recomputes the peaks from these tails, checks the root at the exact height in `HeadMeta`, then replays any remaining suffix up to the QMDB leaf count. Missing, ahead or corrupt hints trigger full replay. A committed root mismatch after full replay stops startup.

### 5.2 Cold-Start Crash Alignment Matrix

| Crash Window | On-Disk State at Restart | Deterministic Recovery Action in `QtnStorageEngine::open` & `commit_block` |
| :--- | :--- | :--- |
| **Window A** | A crash before QMDB commit can leave either archive ahead | Truncate journals at the committed counts. Compare the cold block, certified digest, witnesses and certificate before retrying. Conflicts return `WINDOW_A_ARCHIVE_MISMATCH` or `WINDOW_A_HOT_AUTH_MISMATCH` without advancing height. |
| **Window B** | QMDB has committed and `HeadMeta` lags | Replay the MTC journal suffix to the committed ordinal and rebuild the anchor from `WalCommitMeta` and the archive record at that height. Sync the repaired mirror. |
| **Window C** (crash mid-`prune` in Step 5) | Journal frontier updated while old blob deletion was interrupted | Commonware `authenticated::Journal::init` automatically resumes and completes interrupted blob deletions on startup. |

## 6. L2 `qtn-signer` Fixed-Frame Nonce WAL & Ping-Pong Encrypted Vault

`crates/qtn-node/src/signer_vault.rs` (`IsolatedSignerVault<E>` / `SignerVault<E>`) runs natively on Commonware storage primitives:
- **128-byte WAL frames** use big-endian fields. Bytes 0–3 hold the frame version (resets to `1` at public testnet launch), kind, slot and flags. Bytes 4–31 hold the epoch, primary ID, sub-operation, cumulative 16-slot bitmap (`qtn_zk::threshold::SLOTS = 16`) and four reserved bytes. Bytes 32–127 hold the key ID, request digest and binding digest. Page CRCs are separate. Append and sync before release. A failed sync disables the vault. Recovery burns incomplete reservations and checks the durable watermark. See [Simplex threshold protocol](threshold-protocol-21.md). Threshold history uses structurally shared sorted maps in memory. Import rebuilds the expiry index from authenticated records. Separate encrypted envelopes in Metadata hold up to 32 nonce bundles and 1,024 batches of delivery seeds. The worker checks the signed complaint before opening a single receiver’s seed. A verified checkpoint clears expired envelopes. Epoch rotation atomically swaps the validated ML-KEM key pair and discards old envelopes. Backup erasure remains an operational responsibility. The Simplex threshold protocol keeps the DKG context in encrypted vault key 11. Journal kinds 11–16 record test, attempt, offline start, preprocessing, genesis and sender-only advance barriers. Online inventory stays in RAM and is discarded on restart. Vault keys (0,3–5) hold the encrypted predecessor, pending rotation ID and maximum journal epoch. Prefix 19 records the authenticated allocation deadline. Closing retires unused slots while keeping the separate complaint window.
- **Ping-Pong Encrypted Vault**: The `ChaCha20-Poly1305` + memory-hard RFC 9106 `Argon2id` (`64 MiB`, `t = 3`, `p = 1`) ciphertext (unlocked via `0600` `--passphrase-file` / `--passphrase-stdin`; vault format version resets to `1` at public testnet launch) is persisted inside `Metadata<E, U64, Vec<u8>>` inside a `0700`-permissioned `--vault-dir` (on Unix). `IsolatedSignerVault::create` refuses to overwrite an existing vault (`VAULT_ALREADY_EXISTS`), `rotate_epoch` provides power-loss atomic epoch rotation with immediate `Zeroize` erasure of retired shares, and storage write failures poison the vault cleanly (`SIGNER_VAULT_POISONED`) without panicking.
- Active and staged nonce banks use a separate `nonce_stock` partition. Consumption removes slots in memory after the WAL sync. Recovery replays the journal before using stock. A metadata sync advances the journal watermark, which detects truncation below the last persisted size. It cannot detect rollbacks entirely above that mark. The `dispute_seeds` partition uses a 17-byte key containing a batch tag, full epoch and bundle ID. Each envelope authenticates the full header digest and the delivery path. Unexpired seeds survive rotation. vetKD uses its full session ID and verifies the complete decision digest. Older development vault formats require reprovisioning.
- For `VetKdSession`, `sub_slot` records the global master use index and `bitmap` records the true epoch slot. Both have independent replay checks. The WAL sync precedes decryption of the selected `vetkd_slots` record. The legacy 49-byte key includes a prefix, epoch, slot and perturbation commitment. The public masked offset is authenticated as associated data. The static vault holds the Schur factor share and ordered leaf hashes. NTTs are cached in RAM. The worker durably binds the original delivery path, decision, delta, transcript and output digests before returning a share. Restart rebuilds reservations from the journal and bindings. Derived slots are retained through the attempt deadline plus 1,800 challenge blocks and 300 response blocks. Unused local shares of allocated slots expire based on certified allocation progress and the attempt lifetime. Resolve outstanding deliveries before retiring an epoch, which erases its key material.
- Scoped imports use a 49-byte key with a tag, two big-endian 64-bit coordinates and the full 32-byte K. Tags 43–47 denote a slot, share header, delivery binding, retirement marker and allocation observation. The 32 MiB metadata decode limit applies per value. One WAL covers all masters and counts each distinct `(K, session_id)`. Legacy sessions have their own namespace.
- Slots and headers use epoch keys. Bindings and observations use separate persistent keys. For each `(K, epoch)`, unbound slots expire strictly after the attempt lifetime from the first certified observation of their allocated prefix. A checkpoint removes each binding and slot together only after `retain_through`. After external retirement approval, check retention in every epoch, remove the master's records and write a marker in one sync. WAL consumption survives. Multi-key handover is disabled and retirement provides logical deletion only.

Before opening storage, validators check the directory marker. It binds the protocol version, schema, genesis digest and node public key. A nonempty directory with a missing or mismatched marker fails closed. Preserve that directory.

## 7. Verifiable RPC Endpoints & Production Tuning

`qtn-validator` exposes `--page-cache-mb <MB>` (default `256` = `16 KiB × 16,384` SLRU pages), `--archive-mode` (`ImmutableArchive`), and `--threads <N>` (`commonware_parallel::Rayon` worker threads + `QtnStateDb` `init_concurrency`), and serves **self-verifying** proof bundles (`proof_format: "qmdb-current-v8"`, carrying `anchor_height`, `block_summary`, `certified_digest_hex`, `certificate_hex`, and `simplex_block_cbor_hex`) over HTTP in `validator_rpc.rs` (proxied with automatic failover by stateless `qtn-gateway` under `/chain/*`):

- `GET /rpc/account/{id}/proof` (gateway: `/chain/account/{id}/proof`): Self-verifying `QtnStateDb` `KeyValueProof` (with decoded account state) or `ExclusionProof`.
- `GET /rpc/cert/{smt_key_hex}/proof` (gateway: `/chain/cert/{smt_key_hex}/proof`): Self-verifying `QtnStateDb` `KeyValueProof` (`"status": "active" | "revoked"`) or `ExclusionProof` (`"status": "never_issued"`).
- `GET /rpc/state/proof/{state_key_hex}` (gateway: `/chain/state/proof/{state_key_hex}`): Generic 32-byte `QTN-STATE-V8` `KeyValueProof` / `ExclusionProof`.
- `GET /rpc/randomness/{latest,{height},round/{round}}` (gateway: `/chain/randomness/*`): Self-verifying PQ-`drand` randomness beacon bundles (`FastBeacon` anchored via `NS_GLOBAL` and zero-bias `StrongBeaconRecord` anchored via `NS_BEACON`).
- `GET /rpc/timelock/utc/{unlock_unix_secs}` (gateway: `/chain/timelock/utc/{unlock_unix_secs}`): BFT wall-clock gated public UTC timelock key lookup (`425 Too Early` + `Retry-After` before `unlock_unix_secs`, `200 OK` + `Cache-Control: public, max-age=31536000, immutable` once `PublicTimelockKeyRecord` is archived in `NS_BEACON`).
- `GET /rpc/mmb/block/{leaf_idx}/proof` (gateway: `/chain/mmb/block/{leaf_idx}/proof`): Self-verifying `BlockMmb` (`BackwardFold`) inclusion proof (using `historical_proof` against the certified head block's `block_mmb_root` for every historical block `leaf_idx + 1 < anchor_height`).
- `GET /rpc/mmb/ct/{track}/{leaf_idx}/proof` (gateway: `/chain/mmb/ct/{track}/{leaf_idx}/proof`): Self-verifying `AnchoredMtcInclusionProof` (RFC 9162 / IETF PLANTS §4.4 subtree inclusion proof + sibling-track tree head + `historical_generations_digest`) verified directly against the certified block header's `ct_mmb_root`, alongside `GET /rpc/mtc/{track}/{log_no}/*` (gateway: `/mtc/{track}/{log_no}/*`) serving `c2sp.org/signed-note` checkpoints, landmarks, consistency proofs, and `8,192 B` immutable tiles (`Cache-Control: public, max-age=31536000, immutable` vs `no-store`).
