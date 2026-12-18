# PQ-vetKD correctness and resource isolation

[中文研究稿](paper.zh-CN.md) · [使用指南](../../pq-vetkd.zh-CN.md) · [Wire contract](../../api-reference.md#pq-vetkd-explicit-master-compatibility)

This is a reproducible engineering study of the pre-testnet QTN implementation. It includes a conditional honest-decryption bound and a counterexample to enabling the proposed 17-bit suite. It makes no claim of a complete adaptive security proof or external audit.

## Implementation boundary

| Layer | Available | Remaining work |
| --- | --- | --- |
| Offline IBE | Exact 30-bit CBOR envelope, keyed FO and AEAD, five-key isolation, validated MPK and common matrix caches | Suite 2 is rejected. Any future lossy scheme needs its own correctness and security analysis. |
| Directory | Pinned local publications, sparse nonoverlapping ranges, optional continuity check, historical resolution, explicit identity switching, certified standalone K₀ lookup | No remote multi-purpose publication service or certified rollover scheduler |
| Simplex | Optional K₀ activation, real pending holds, minimum fee, explicit-key compact input, VK budget proof, empty weak rounds | No live K₁ issuance or cross-purpose cutover. Separate scheduled, targeted, recovery and new-business counters are modeled in the library. |
| DKG and handover | Five isolated threads, one shared-seed plan, mismatch refusal, 3-of-5 extraction and client recovery. Existing single-key handover flows remain separate. | No end-to-end multi-host plan run or authenticated batch handover. The legacy committee test continues to charge its actual authorizations. |
| Signer | Five same-epoch imports on one node, per-key WAL lookup and counts, protected delivery bindings, prefix expiry, checkpoints and logical retirement | No automatic provisioner, cross-epoch custody transfer, remote tombstone subscriber or device sanitization guarantee |
| Transport | K₀ public deterministic references and inline keys | Registered handles fail closed. QVSP deposits, registration and reservation transactions are pending. |
| SampleG | Exact public interpolation tables and shared right-input evaluations, active checks retained | 25 online rounds observed. The proposed single-round replacement lacks a complete proof for the current tape and mask protocol. |

## Activation and compatibility

Existing snapshots without an activation policy remain on their original rules. To create a *new* test network with reservations, the signed genesis builder sets the following before producing the snapshot and its signatures.

```rust
chain.threshold_accounting.vetkd_policy =
    Some(qtn_core::threshold::VetKdPolicy::at_height(activation_height)?);
```

No local wall clock, CLI toggle or gateway mutation selects this fork. The optional configuration is part of a newly signed genesis. Retrofitting it into an existing historical snapshot would change that snapshot's commitment. A governance-approved upgrade mechanism for an already deployed chain remains open.

Starting at the configured height, each block settles overdue orders before testing activation. Calls at the inclusive deadline still count. Beacon records carry K only once the policy is live. Remaining attempts take priority over the maintenance reserve. If the old queue is already overcommitted, new admissions wait while existing calls settle or expire. A terminal authorized attempt may still deliver with U = L. The K₀ fee floor applies to newly admitted paid Protocol 21 orders only. Direct single-host simulation retains its prior settlement model. The signed-genesis committee self-test still runs the complete legacy protocol. The optional fields are additive and absent from legacy encodings. The opt-in fee floor applies to ordinary expiry and closure. Evidence-based compensation for an invalid delivered key remains separate.

The caller of `PinnedDirectory::publish` authenticates the publication, chain, generation and initial snapshot externally. The caller of `import_vetkd_master` authenticates the roster, shared seed, public key ID and new anchor. Use a dedicated empty vetKD identity vault for the scoped layout. It does not mix a legacy header with scoped custody. Vault retirement assumes external verification of finality, the retention deadline and the absence of outstanding obligations. The store can enforce local evidence retention only. Do not run a legacy single-key rotation on this layout.

## Reproduction

Use the repository root and the workspace CPU baseline. Execute Cargo commands separately, with two build jobs, two Rayon threads and one test at a time. No large distributed DKG, 64-validator mesh or batch STARK benchmark is required.

```sh
python3 -B docs/research/pq-vetkd/analyze.py
python3 -B scripts/verify_lattice_security.py
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-core --lib pq_vetkd::measurements -- --ignored --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p qtn-core --lib --test bft_clock_and_beacon --test-threads=1 -E 'test(/multi_master|threshold::budget|pq_vetkd::envelope|pq_vetkd::lifecycle|scoped_extraction|fold_basis_matches|active_checks_reject|prepared_three|vetkd_directory|master_budget_is_global|simplex_threshold_authorization_is_persistent|test_wave4_vetkd|pruned_beacon_seeds_replay|permanent_timelock_replays|offline_ibe_10k|test_block_replay_reproduces_every_state_root/)'
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-mpc --lib pinned_plan_three_of_five_agrees_and_recovers -- --nocapture --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-node --lib -- signer_vault:: tip_cache_single_flight_retries --test-threads=1
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
```

The loopback gateway test needs Python with PyCA cryptography 50 or later for ML-DSA CSRs. Build `qtn-core` and `qtn-cli` with the ci profile. This suite exercises an ephemeral local simulator, including CLI verification of the proof, keyed requests, offline envelope recovery, exact archive query paths, refusal of mismatched pins and explicit pulse rounding.

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo build --profile ci -p qtn-core -p qtn-cli --bins
QTN_PROFILE=ci RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2 python3 -B scripts/e2e_acme_client.py
```

The test-only [measurement harness](../../../crates/qtn-core/src/pq_vetkd/measurements.rs) uses ChaCha20Rng seeds 0x514D0000 through 0x514D0003. Its synthetic fixtures must never be used for real encryption. To repeat the original baseline, use a separate copy of revision `c78840a0292ac6c1d71428925ba4911655d1a623`, add only the harness at the same path and append `#[cfg(test)] mod measurements;` to `pq_vetkd.rs`. Run the same measurement command. Lines starting with or containing `rounding,` and `timing,` are CSV records after the marker. Compare deterministic counts exactly. Timing depends on host load and compilation.

| File | Contents |
| --- | --- |
| [rounding.csv](rounding.csv) | Four key-specific squared norms and six paired quantization settings. Seed and bit error counts agreed before and after the cache change. |
| [before.csv](before.csv), [after.csv](after.csv) | Fifteen post-warmup batches per operation on Apple M1 Pro, 16 GiB, rustc 1.99.1. The second run is the cache revision before final integration. |
| [validation.txt](validation.txt) | Selected test results, local end-to-end stages and SHA-256 checksums for the data and measurement harness |
| [analyze.py](analyze.py) | Standard-library checks for row counts, error totals, conditional bound, quantile ranks, speed ratios and storage sizes |
| [render.py](render.py) | Optional macOS PDF rendering using ReportLab, Songti, STHeiti, Arial and Times New Roman |

The timing run predates the change from 128 to 32 MPK cache entries. The three arrays per cached key occupy 615,168 bytes, giving 19,685,376 bytes at 32 entries. This excludes shared matrices, allocator overhead and evicted objects held by external handles. The benchmark reports the median of batch means. It excludes key generation, first MPK expansion, network, persistence and consensus. `raw_id` repeats public key validation and lookup. `raw_enc` uses the raw input interface. `enc` and `dec` use validated handles. `clone` measures only cloning that handle. The timings cover the legacy exact format. They cannot be used to estimate end-to-end throughput of the new envelope.

The broader nextest filter above includes the 18 distinct review cases recorded in `validation.txt`. The full-block regression enqueues a legacy order with one remaining lifetime use, verifies that activation waits, then checks the original 50 Gas refund, VK state and tagged weak beacon in the first block past expiry.

## RFC acceptance matrix

| Case | Evidence and limitations |
| --- | --- |
| MM-01, MM-02 | Simplex filter versus strict commit, rejected second hold, cold state restore, pruned replay, fee table for 0–5 authorizations |
| MM-03 | No multi-key transfer certificate. No claim of a zero-use epoch transition. |
| MM-04 | Five same-seed independent local DKGs, shared matrix allocation, cross-key replacement, typed envelope tampering |
| MM-05, MM-06 | Five imports, same positions, cold restart, per-key monotonic usage, retirement after local retention. The three-key fixture tests inclusive dispute deadlines, expiry of unused slots, WAL replay after cleanup and retirement with only a prior epoch header. The epoch change in that fixture is simulated. An interrupted second-key append was tested with partial retention. The suite does not enumerate every storage fault. |
| MM-07 | K₀ archive and rejection of unknown explicit IDs. Separate TLK archives are pending. |
| MM-08 | UTC leap-year and range tests, explicit pulse rounding, wrong-purpose rejection, locked request |
| MM-09 | Compact deterministic K₀ request and verified recovery. No registered TPK or storage bond. |
| MM-10 | The 17-bit target failed honest decoding. Exact suite retained. No constant-time certification or 50 μs claim. |
| MM-11 | Empty round bypass and existing nonempty replay tests. Independent beacon segments are modeled locally only. |
| MM-12 | Existing history plus scoped local bindings. The cross-epoch multi-key dispute drill remains open. |
