# Simplex Threshold Protocol

**[English](threshold-protocol-21.md) | [简体中文](threshold-protocol-21.zh-CN.md)** · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [API and wire formats](api-reference.md#6-simplex-threshold-protocol) · [Storage](storage-architecture-rfc.md)

This document describes the active development implementation of the Simplex threshold protocol. During pre-testnet development, older incompatible disk schemas are rejected cleanly on startup (use fresh chain/key material and empty storage partitions; keep keys and consumption journals paired together). When the public testnet launches, wire-protocol, storage-schema, and signer-vault version headers will reset to `1`.

## Execution and authorization

1. Submit a passkey transaction or a `GatewayOrder` containing a signed request. A different payer signs its own spend limit, request digest and expiration. ICA leaf issuance costs 120 Gas for 90 days or 80 for 7 days. Derivation costs 50. Revocation costs zero.
2. The block assigns a call ID and a 150-block deadline. X.509 serials bind chain, issuer key, proposer entropy and call ID. The DNS server profile requires a quorum for each SAN from the independent dACME registry. Signed-genesis attestations bind the observation time. CAA expires after 8 hours. `QTPR` proves the pending registration against the intermediate SMT root in the order. Current validity requires success and a separate status check.
3. Simplex applies ordinary transactions before threshold commands and processes at most one command per old order, ordered by call ID. Revocation takes precedence over delivery. A valid receipt can settle on the last slot. A later block expires a skipped order. Failure or expiry returns the refundable balance once to the payer as `received_gas`. Each caller can have one pending vetKD order. Each finalized authorization costs 10 of the 50 prepaid Gas. A failed order refunds 50 before authorization, 40 after one use and zero after five. Success costs 50 in total. No QTN is redeemed.
4. A holder checks 43 distinct fresh reports from the 64 pinned validators, verifies the finalized payload and its ancestry, and checks current state proofs under one root. A separate authorization is needed before opening a winner. Local deadlines stop new actions at the cutoff. The ledger validates delivery again.
5. Signed-genesis CRL orders bind issuer, sorted revocations, update time and number. The list covers revocations through the enqueue height. Later revocations apply immediately and trigger the next list in the block that publishes this one. Canceled registrations retain serial and reason outside the CRL. The ICA and root use separate keys. Publishing a CRL requires a current lock and signature.

## Share handling

| Stage | Enforcement |
| --- | --- |
| ICA and root | 9 of 13 and 11 of 16 respectively. A bundle has 16 slots (`qtn_zk::threshold::SLOTS = 16`, indices `0..15`). The ledger checks signed manifests, compatible delivery rows and one lock. The sender and MPC sets remain fixed across rejected batches. |
| Private rejection | Each recipient verifies a STARK, ciphertext path and decrypted commitment. The reference circuit uses authenticated openings, sacrificed triples and cross-domain bits. Unanimous `OpenWinner` permits precede opening. At least the threshold number of `ReleaseAck` votes bind the result after independent FIPS 204 verification. |
| vetKD | Each authorization consumes one master-key use, including aborted attempts. The limit is 2²⁰. Attempts 0–4 occupy the upper byte of the session ID. Signers verify `slot_id < capacity`, run active-secure oblivious `SampleG` (`mp12_mpc.rs`, `sample_g_draws = 1`), and release dense-ternary Ring-LWE transport-blinded shares (`0` STARKs on the optimistic happy path; `58`-query Proven Johnson-Bound `112 × 4,096` `VetKdExtractShareAir` invoked strictly on post-delivery challenge/dispute, `<= 384 KiB` streamed witness envelope), check 36 pair matches and produce the signed witness aggregate. L1 checks witness signatures and canonical coefficients. |
| Attribution | Missing messages, sampling rejection and timeouts carry no penalty. Historical records bind signed headers, delivery replay, proof mismatches and pair disputes to the committee that acted. A pair dispute reveals only one session seed and a proof of its derivation. |

The first attempt window is 30 blocks. A finalized unanimous rejection renews the next batch for up to 30 blocks within the existing order and authorization deadlines. The signer WAL uses 128-byte frames. A write or sync failure disables the vault. After recovery, incomplete reservations are spent. A successful activation invalidates older attempts. Reuse of a master public key preserves its usage counter.

## Rules after review

- Each MPC participant signs `LockSelection` over the senders, recipients and ready root. Delivery rows alone cannot change the roster. A committee quorum may close a stalled attempt early. A retry needs fresh authorization and material. Silence, conflicting VSS intersections and rotation timeouts alone establish no culprit.
- Signed malformed bytes, proof shapes or incorrect share or nonce commitments can establish fraud only with the exact original signature and historical input. `InvalidVetKdShareProof` also checks the derivation input and output. Reporter changes, unknown anchors and internal verifier errors cannot convict a member. Pair versions are independent of the epoch.
- Track A permits server-only DNS issuance. Track B client TLS accepts URI-only requests. Dual mTLS requires DNS. DNS SANs, SPIFFE and did:web hosts need proof for every distinct host. qtn:// is account-scoped and case-sensitive. Signers check same-root membership or exclusion for each URI. Delivery conditionally updates the registry and supersedes an old binding with reason 4. Unverified mailboxes are rejected.
- Validators verify submissions against an immutable snapshot outside the consensus lock and recheck the tip at insertion. Relay identity grants no authority. Verified receipts have priority over pending closes. Proposal trials batch up to 32 commands and eight orders under the byte limit, with bounded splitting on conflict. Each order still has one decision per block.
- History and its expiry index share immutable tree nodes. Cleanup visits due `(until, id)` entries. Vault envelopes separate slots and receivers. Consumption follows WAL sync. Restart burns reservations. Only a signed complaint matching a retained path can open a seed. Expiry at a finalized checkpoint and epoch changes clear these envelopes. Physical erasure of old media and backups remains unverified.

## Review decisions

| ID | Decision | Scope |
| --- | --- | --- |
| I-01 | Partial | Signed malformed bytes, commitment mismatches and invalid vetKD shares are actionable with full historical inputs. Silence alone carries no penalty. |
| I-02 | Partial | Members approve the exact roster. Unanimous opening, rejection and joining approvals remain. A VSS intersection conflict identifies a pair of participants, insufficient to convict the dealer. Aborts remain possible. |
| I-03 | Partial | Layer openings and masked MAC checks pass a nine-party online vector. The 45-round target and practical distributed preprocessing are outstanding. |
| I-04 | Addressed | Finalized usage is charged against prepaid Gas. Concurrency is bounded per caller. Pair versions are explicit. Replay tests cover a 40 Gas refund after one authorization. |
| I-05 | Addressed | Unissued registrations close with the original reason. Monotone CRLs cover the snapshot at enqueue height. |
| I-06 | Partial | Off-lock checks, receipt priority and bounded group trials. Signed operations can be relayed. Each batch still needs L1 finality. |
| I-07 | Partial | Client TLS and dual mTLS bind URI versions. S/MIME and nonempty mailbox lists are rejected pending mailbox verification. |
| I-08 | Addressed | Parallel blocks, bounded batch renewals and a rotating word range check. |
| I-09 | Addressed | Rotation swaps both transport keys. Nonce slots and per-recipient dispute seeds persist. The full MPC triple inventory remains in memory. |
| I-10 | Addressed | Explicit loopback policy allows 4–63 signed validators. Tests check 3/4 and 43/64 independently. |
| I-11 | Addressed | `rpds` persistent red-black trees share snapshots. Imports rebuild the expiry index. Other ledger objects may still be copied. |
| I-12 | Addressed | Base-p exponent decomposition handles extension elements with nonzero higher terms. Zero is rejected. |

For context see [MAC checking in MASCOT](https://eprint.iacr.org/2016/505.pdf#page=8) and [CRLs in RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-5). Gas allocations, snapshot cutoffs and timeout handling are local development policies.

## Implementation and acceptance scope

| RFC stage | Available checks | Boundary |
| --- | --- | --- |
| A0 Recovery | Per-endpoint errors survive mixed rounds. Switching after a refusal consumes fresh material. Timeouts do not incur penalties. | A local error stops the attempt. |
| A1 Proofs | Binding, share, pair derivation and directed-delivery replay checks | Individual component estimates do not establish lifetime security. |
| A2 Active MPC | Per-holder VSS, authenticated openings, sacrifice, daBits, distributed DKG and a 16-slot generation path (`qtn_mpc::active` reference worker backend alongside `qtn_mpc::{offline,online}` bit-sliced simulator) | Unifying a single honest-majority malicious-secure bit-sliced engine, full-bundle preprocessing cost, and live cross-host issuance still need validation. |
| A3 Protocol | Orders, locks, receipts, refunds, CRLs and historical evidence | Asynchronous TLS profiles cover servers, clients and dual mTLS. Mailbox proof is unavailable. |
| A4 Storage | Unified four-pillar storage, durable journal, dual-track PLANTS MTC tiled store + persisted checkpoints, finality checkpoint, per-entry history and restart | Encrypted materials survive restart. Exhaustive power-cut tests remain open. |
| A5 Processes | Signed genesis, isolated holders, same-root proofs, committee tests, derivation delivery and restart | Loopback coverage uses four validators and 13 vetKD holders. Cross-host acceptance is pending. |
| A6 Release | Independent signature verification, simulator isolation and test scripts | Retiring the original reference paths requires acceptance of their replacements. External review remains pending. |

### Reference circuit resources

In the `qtn_mpc::active` reference worker circuit (`signer_worker.rs`), each evaluated slot needs at least 1,280 input masks, 100,096 daBits and 510,731 binary triples. Each rejected conversion candidate consumes an extra 23 daBits and 23 triples. `ResourcePlan::for_batch` computes the total for a given batch width and resampling allowance. Exhaustion aborts the attempt without revealing rejected responses.

A nine-party online test of the reference `active` circuit used in-process links, public preprocessing vectors and throwaway keys. It ran signed exchanges, layer openings, blinded MAC checks, unanimous release and independent FIPS 204 verification. One release sample took 18.16 s and 1,237 transport exchanges. This excludes distributed preprocessing and actual network latency. Each residual sum is multiplied by a fresh secret field element before opening. A zero blinding factor adds a possible false acceptance term. Cumulative bounds and convergence onto a single honest-majority bit-sliced active engine remain open.

### Proof samples (`KoalaBear` Quintic-Extension Baseline)

Serial `--release` medians collected on an Apple M1 Pro (`aarch64-apple-darwin`, `+neon,+aes`, `RAYON_NUM_THREADS=8`, `-- --test-threads=1`) on 2026-12-14 after migrating `crates/qtn-zk` to the 31-bit `KoalaBear` quintic extension ($|\mathbb{F}_{p^5}| \approx 2^{154.94}$) with SIMD LogUp and `HidingFriPcs` (`log_blowup = 4, num_queries = 30, query_pow_bits = 16`). Trace generation (`trace_gen`) is reported separately from end-to-end ZK FRI proving (`full_prove`).

| Circuit / Configuration | Padded Rows | Proof Size | `trace_gen` (ms) | `full_prove` (s) | `verify` (ms) | Composite Soundness (Conjectured FRI) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SignAndShareAir (B=2)` · `n=5, t=3` | 4,096 | ~240 KB | 6.79 | 0.624 | 7.32 | 128.89 bits |
| `SignAndShareAir (B=2)` · ICA (`n=13, t=9`) | 8,192 | ~255 KB | 12.50 | 1.490 | 8.10 | 128.89 bits |
| `SignAndShareAir (B=2)` · Root (`n=16, t=11`) | 8,192 | ~255 KB | 13.59 | 1.347 | 8.35 | 128.89 bits |
| `VetKdExtractShareAir` (`112 cols`, Module-MP12, `58` Q) | 4,096 | <= 384 KiB env | — | ~0.6–1.5 (est.) | ~8–15 | 131.70b Johnson / 134.12b conj |
| `ReshareDealAir` / `ReshareAccAir` | 4,096–8,192 | <= 512 KiB cap | — | — | — | 129.35 bits |
| `SignDisputeAir` (fault-only) | 4,096 | <= 512 KiB cap | 0 (happy path) | — | — | 128.93 bits |
| `PairSeedDeriveAir` | 128 | ~122 KB | — | — | — | 134.45 bits |
| `FinalityAggregateAir` (`43-of-64`) | 4,096 | — | — | — | — | 133.46 bits |

## Review follow-up for holders

- The worker checks the issuer context, slot paths and transport keys before consuming a nonce. Signed reports are checked individually. The signer uses independent proof sources, with a nondecreasing certified height and one deadline per challenge. Each actual voter, sender and MPC participant must meet the live bond requirement.
- A signing batch has one fraud anchor. Locking cannot extend the report window. Each signed proof may use 512 KiB, with room for authenticated inputs in a 768 KiB envelope. A bad length in an authenticated delivery replay counts as an opening failure. Verifier errors remain inconclusive.
- After a rejection, `Prepare` checks the exact finalized successor, group and remaining sealed slots. `Close` retires only the specified bundle. `Sweep` advances the checkpoint for an idle holder. Assigned bundles expire even when the holder never sent a share. Restart discards interrupted assignments.
- Supply locally encrypted successor material with `StageRotation`. The authentication key identifies a member even after replacement or renumbering. A joining signing holder needs a sealed committee transcript. Pin successor endpoints with `--successor-peers`. Use `Candidate` for the staged self-test while ordinary jobs use the active epoch. Startup or `ReconcileRotation` checks finality for promotion or abort. Separate nonce and allocation banks survive staging. Sync retirement of abandoned assignments before deleting their bank. Unexpired dispute seeds persist independently.
- Bind the same rotation ID into operations, proofs and KEM associated data. A valid opening cannot prove delivery. Abort with fresh material and no receiver penalty. An invalid dealer opening can establish fault. vetKD activation requires canonical pair roots and versions.
- Only reports between the durable checkpoint and the certified target count. Of 64 validators, 43 must be in range and 22 must match the target height and digest exactly. Fetch proofs in waves of up to four, deprioritizing failed sources across challenges.
- Candidate test and derivation votes remain replaceable. Bind an issuer bundle exclusively to an authorization on disk before voting. A threshold of listed holders suffices for allocation. Track spent numbers in at most 4096 disjoint inclusive ranges per slot, key ID and epoch. Gaps remain usable. Rejection and opening still need unanimous MPC votes.
- Continuing participants run `Prepare` before consuming nonces. `DeliveryReady` may only add consistent senders. Missing opening votes leave the winner intact. Eligible members may vote to close a stalled attempt even if another member became inactive. Use `CloseVetKd` for derivations. An authenticated historical batch lets a sender answer a complaint after rejection, close or rotation, before the original deadline. Bad proofs, mask faults and conflicting claims for a sender and derivation share one slash event.
- Refund skipped expiries before pricing and ordinary transactions. The last slot permits delivery only for an existing attempt. Signed-genesis Simplex replay accepts only threshold commands and authorized gateway orders. Each slot permits one test grant per block. Failure receipts identify the debited account.

## Distributed ceremonies and holder processes

1. Each holder runs `qtn-signer --init-vault` in its own empty directory. Exchange node IDs, authentication and transport public keys and endpoints. Independently check the same canonical CBOR `Network`. In a full-roster DKG, `Plan.width = 0` and `key` identifies the fresh ceremony. For a nonce bundle, use a nonzero batch width, the installed issuer key ID and a monotone bundle number. See the [runnable example](../crates/qtn-node/examples/offline_ceremony.rs).
2. Run `--ceremony PLAN.cbor --vault-dir DIR` on each host. Mutual ML-KEM contributions and ML-DSA signatures bind each link to one session. Directional ChaCha20-Poly1305 keys protect sequenced frames with transcript context. Each lifting delivery has a second recipient-specific envelope. Mutual authentication precedes the start journal. Sync that journal before the first MPC round and the freeze journal before challenge disclosure. Each vetKD pair commits both contributions before exchanging private openings. Every participant checks the folds, polynomial relations and all binding proofs. Each vault stores only its local share and necessary committee-internal data.
3. Independently verify the genesis digest, then run `--endorse-genesis FILE --expect-digest HEX --vault-dir DIR`. Holders check the local DKG, peer keys, commitments and pair roots, journal one choice and return a `GenesisMember` vote. Validators and workers still verify the full `PublicGenesis` and signatures for every role.
4. Start `--worker --vault-dir DIR --chain-id ID --genesis FILE --validators PK@IP:PORT,...`. Signing MPC also needs a locally pinned `--mpc-peers PEERS.cbor`. Explicit `--dev` permits 4–63 loopback validators. A local supervisor sends jobs over [private pipes](api-reference.md#63-local-holder-interface). Each holder independently obtains signed reports and verifies finality and same-root proofs. A second check follows long proving operations. The supervisor receives signed results and directed ciphertexts.
5. Genesis and incoming committees request `AuthorizeCommitteeSelfTest` with `call_id = 0`. The ledger allocates a regular positive ID. The challenge binds the chain, slot, target epoch, roster, rotation and sequence. ML-DSA uses a separate signing context. The vetKD test uses disposable public test transport material and verifies decryption. Tests cost no user Gas. Each authorized vetKD attempt still spends a master use. Genesis success activates that slot. For rotation, the activation transaction rechecks the frozen target and consumes the finalized test receipt.
6. Use `Prepare` for each signing batch with the exact MPC group. `Allocate` checks all 16 local encrypted slots (`SLOTS = 16`). After `Send` and `Receive`, collect `ApproveLock` votes and wait for a finalized lock before `Evaluate`. `Release` requires unanimous opening votes. `Answer` checks a signed complaint and retained path for one recipient. Inventory, inbox and winner state are volatile. A restart discards them. `Discard` cannot undo durable barriers.

Arithmetic sampling uses the [random-square method](https://www.daimi.au.dk/~ivan/mpc.pdf#page=70). Short sampling opens random squares and rejection flags, discards zero squares and rejects four-bit candidates above eight. Each offline nonce slot needs 25,600 arithmetic bits, 35,328 daBits and 198,144 binary triples before resampling. The correction formula test covers all 8,380,417 residues. The nine-party circuit also checks boundary values. This arithmetic sampler differs from an all-cross-domain sampler baseline and needs independent analysis.

<a id="issuer-driver"></a>

### Operating the issuer and derivation drivers

Run one supervisor per role. Each specs file lists local workers with `node_id`, `vault_dir`, `passphrase_file`, `genesis`, `chain_id`, `validators` and, for signing, `mpc_peers`. Each worker needs exclusive use of its vault. Use distinct writable paths for the specs and their adjacent `.driver` outboxes. Keep the outboxes through restarts.

```sh
qtn-signer --driver --validator-rpc "$RPC" --worker-specs vetkd.json
qtn-signer --driver --validator-rpc "$RPC" --worker-specs ica.json --slot ica --issuer-jobs ica/
qtn-signer --driver --validator-rpc "$RPC" --worker-specs root.json --slot root --issuer-jobs root/
```

The offline scheduler supplies a canonical [`IssuerJob`](../crates/qtn-node/src/worker_rpc.rs) file named `<call_id>-<attempt>.cbor` before allocation, starting with attempt 0. Use the confirmed order’s `authorization(&roster, &manifest).authorization_id`, an exact-threshold sorted holder list, the 16 public slot leaves, dACME attestations and frozen CRL entries as applicable. Keep this file through all batches. The issuer completes its live inventory before allocating another, preferring a waiting CRL. A rejected final batch closes the attempt. Supply a fresh bundle and file for the next attempt. A restarted worker cannot recover volatile MPC state. The driver requests closure if continuation fails. Never reuse a reserved bundle. Coordinate candidate self-tests separately through `Candidate`.

The ledger uses block heights for the 150-block order bound and 30-block attempt bound. The driver checks finalized orders and resubmits the identical saved command after five seconds while its stage is unchanged. HTTP 202 only records admission. A durable empty marker before vetKD Begin prevents rerunning a partially consumed session. Worker failures trigger targeted cancellation. Closed decisions require fresh material. QSSU metadata encodes the low version nibble and a 16-bit recipient. This preserves existing release commitments.

<a id="pool-replenish"></a>

### Replenishing a vetKD epoch

1. Read `vetkd_epoch`, `vetkd_capacity` and `vetkd_epoch_remaining_slots` from `GET /rpc/threshold/pending`. Schedule a maintenance window without active extractions or rotation. Stop the driver using these vaults. The new capacity is an absolute total.
2. On each holder, run the same operation with its own local parameters. Every member of the active roster must participate. The example raises a 64-slot pool to 68.

```sh
qtn-signer --worker --vault-dir "$VAULT" --passphrase-file "$PASS" \
  --genesis "$GENESIS" --chain-id "$CHAIN" --validators "$PINS" \
  --mpc-peers peers.cbor --replenish-vetkd 68 > pool.cbor
```

3. Each holder checks its first added slot after decoding the snapshot, stages the encrypted candidate and exchanges readiness before signing the commitment map. If interrupted, rerun the same operation on all holders. A complete staged set can resume. Never submit competing proposals. After successful completion submit one output using `qtn-cli tx replenish-vetkd --key operator.json --cbor-file pool.cbor --url "$GATEWAY"`.
4. Wait for the new capacity in finalized state, restart the driver and check the first subsequent receipt. Workers promote a staged pool only after matching the local and committee commitments against authenticated state. The old vault remains active until then. Old openings remain available for disputes until retirement. Both the packed snapshot and encrypted envelope must fit 32 MiB. Rotate before exceeding that bound. The master use limit remains independent.

## Proof error estimates

`python3 -B scripts/verify_lattice_security.py` separates error terms across both FRI soundness regimes over the `KoalaBear` quintic-extension ($|\mathbb{F}_{p^5}| \approx 2^{154.94}$) Plonky3 parameters (`ZK-01`, `R2-ZK-01`): slashing, epoch-resharing, online share-binding, and dispute-only vetKD STARKs (`ZkSignDisputeProofV4`, `SignDisputeAir`, `SignAndShareAir`, `ReshareDealAir`, `ReshareAccAir`, `VetKdExtractShareAir`) run at `log_blowup = 4, num_queries = 58, query_pow_bits = 16`, achieving **`>= 128.6 bits` unconditional Proven Johnson-Bound** composite soundness (`131.70 bits` for `VetKdExtractShareAir`; `>= 128.9–134.12 bits` conjectured proximity gap); offline preprocessing worker bindings (`DkgBind`, `NonceBind`, `PairSeedDeriveAir`) and `FinalityAggregateAir` run at `30` / `24` queries, achieving `128.83–134.45 bits` under the standard FRI proximity-gap conjecture (`76.0 bits` unconditional Johnson bound). Cumulative lifetime multi-proof bounds, memory transferred internally to Plonky3, and compiler-generated temporary copies still require external cryptographic audit review.

Short sampling, squares, rejection flags and public outputs use Reed–Solomon consistency for openings. The folding and online paths also use pre-authenticated data. Fold coefficients use 23 or 52 bits each. Encrypted deliveries bind the recipient key and session. Cross-domain bits use a tree of XORs.

## Running and verifying

### Lightweight acceptance

Run this command alone from the repository root on macOS or Linux. It requires Rust, Python 3, `ps`, `nice` and loopback TCP. Avoid concurrent builds or stress tests.

```sh
python3 -B scripts/accept_threshold_light.py
```

The [launcher](../scripts/accept_threshold_light.py) builds only the [lightweight example](../crates/qtn-node/examples/threshold_light.rs) and its dependencies. It uses one Cargo job, low scheduling priority and isolated temporary directories. It removes inherited `QTN_*` variables from the child environment and locks out concurrent runs in this workspace. The build has a 20-minute timeout and each case has four minutes.

The launcher samples total process-group RSS about every 150 ms. The build stops above 1,050 MiB on development machines and self-hosted runners. Only [GitHub-hosted runners](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables) get 2,048 MiB for compilation (`GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`). Every test case keeps the same 768 MiB limit everywhere. Sampling can miss transient peaks and cannot cap system memory.

| Case | Passing criteria |
| --- | --- |
| Parameters | Repository lattice and STARK parameter checks pass |
| Signing | Two threshold signing slots pass directed delivery and replay. A substituted header fails. All four commitments match in an in-process Profile P2 3-of-4 dealerless DKG. Each rejection retires a single-slot bundle. The winner passes independent FIPS 204 verification. Wrong contexts and messages fail |
| Pair seed | A real `PairSeedDeriveAir` proof verifies only for the expected session |
| Network | Three loopback child processes simulate nine holders over 36 mutually authenticated links. Both fields exercise VSS, triple sacrifice and MAC-checked opening. All nine signatures, common transcripts and independent interpolation agree. Tampering fails |
| Restart | After reopening a temporary encrypted vault, the WAL rejects both an exact replay and a new session with a spent use index, then accepts a fresh pair |
| vetKD and ledger | A threshold mask dispute proof binds the use index. Reference resharing from 2-of-3 to 3-of-4 preserves the master key ID. Check ciphertext STARK, quorum and client decryption of a pre-rotation ciphertext. A separate [order test](../crates/qtn-node/examples/threshold_light/ledger.rs) reuses that public ciphertext to check 3-of-4 finality certificates, four-block replay, standalone state proofs, duplicate refusal and exactly one 50 Gas refund on expiry |

The launcher atomically updates `target/threshold-light/report.json` with the source digest, timings, sampled peaks and exclusions. Require exit code zero and `status = passed` for this run. Incomplete runs, missing process accounting, changed inputs or failed checks cannot pass. Run `python3 -B scripts/test_accept_threshold_light.py` separately to exercise the launcher safeguards.

On pull requests and pushes to `main`, the [CI workflow](../.github/workflows/ci.yml) runs the safeguard tests followed by light acceptance in a separate Ubuntu job. Download `report.json` from the `threshold-light` artifact on the workflow run page. The job also uploads the report when the acceptance command fails.

The cases use independent disposable fixtures. The nine holders process small vectors without generating production shares. Ledger time advances synthetically. Live Simplex engines, QMDB and worker-driven delivery are outside this test. The report always records `full_acceptance = false`. Production signing settings, committee thresholds and verification rules remain unchanged.

Historical baseline before these changes. All six cases passed on an arm64 development host on 2026-12-12. With cached dependencies, the run took 215 seconds. Sampled RSS peaked at 984 MiB during the build and 326 MiB during execution (vetKD and ledger). The nine-holder loopback case took 58 seconds and peaked at 59 MiB. Cold builds and other hosts can differ.

### Full verification on dedicated machines

Reserve the following builds, tests and end-to-end scenarios for a dedicated high-capacity host. Run one command at a time under an OS process-group memory limit. Physical multi-host testing separately requires the distributed ceremony procedure above.

```sh
cargo test --release -j 1 --workspace --all-targets -- --test-threads=1
cargo build --release -j 1 --workspace --bins
cargo build --release -j 1 -p qtn-node --example threshold_dev_order --example offline_ceremony
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/e2e_acme_client.py
python3 -B scripts/e2e_threshold_nodes.py
cargo test --release -j 1 --workspace --lib -- --test-threads=1 --nocapture threshold::tests::bind_proofs threshold::tests::sign_and_share vetkd_air::pair::pair_seed vetkd_air::share::vetkd_share
```

### Dedicated-host process acceptance

**Keep the following tests off a daily-use workstation.** A 16 GiB development host suffered a watchdog restart while the original 13 parallel vetKD provers overlapped a release build. The revised path hashes folded rows separately and enforces `proving_parallelism = 1` on loopback. Each proving wave waits for every peer. This limits concurrent provers, with no guarantee on total memory. Each `--dev` worker may hold at most two prepared slots across all batches for a bundle. Use a dedicated host with a process-group memory limit and run each scenario separately, without concurrent builds. Both worker tests are opt-in. Peak resource use after these changes still needs measurement.

```sh
cargo test --release -j 1 -p qtn-node --test threshold_workers -- --ignored --test-threads=1 signed_genesis_self_test_then_real_derivation_and_restart
```

The [two-batch ICA scenario](../crates/qtn-node/tests/threshold_workers/ica.rs) starts four validators and nine holders. It prepares two real MPC inventories and uses disposable shares and known test nonces to force rejection followed by acceptance. It checks that incomplete opening votes leave the winner available and that a previous complaint can be answered after finality. Preprocessing can be very expensive. All nine online provers may overlap, independent of offline ceremony limits. The test still awaits a dedicated-host run. Full DKG and multi-host acceptance remain separate.

```sh
cargo test --release -j 1 -p qtn-node --test threshold_workers -- --ignored --test-threads=1 two_batch_ica_workers_reject_then_release
```

Stop other tests before running the independent DKG example. Select one slot per run. The `vetkd` slot below and the `ica` alternative each start 13 processes. The `root` slot starts 16.

```sh
./target/release/examples/offline_ceremony --run-isolated vetkd
```

`qtn-core --serve --dev-single-host-direct-sign --dev` runs the isolated ACME simulator. `qtn-validator` accepts a canonical signed `PublicGenesis` via `--genesis <file>`. The `--dev` validator accepts loopback addresses only. Alone it selects deterministic genesis. With `--genesis` it permits 4–63 pinned validators with `bft_quorum(N)` votes for both genesis and freshness. Never reuse simulator keys on a shared network.

```sh
./target/release/qtn-cli threshold order --cbor-file order.cbor --url http://127.0.0.1:8443
./target/release/qtn-cli threshold status --call-id 1 --url http://127.0.0.1:8443
```

Use the address of `qtn-gateway`. The default marks the response as unverified. Add `--chain-id ID --validator-keys keys.json` with a locally pinned JSON array of hexadecimal keys. The sibling `qtn-validator` verifies finality and inclusion at that height. Historical inclusion provides no freshness guarantee. HTTP 202 records admission only. Obtain the assigned ID from the finalized order and verify the receipt proof before use.

## Measurements and release gates

The [process test](../crates/qtn-node/tests/threshold_workers.rs) starts four validators and 13 holders with throwaway fixture shares. It checks preactivation refusal, a signed-genesis test grant, nine contributions, nine witnesses, replay refusal after a holder restart, a user order, client decryption and two master uses. A separate gateway test covers expiry, validator restart and one-time refunds. The 64-validator fault test uses a simulator. The separate DKG example creates empty vaults and removes its temporary directory on completion.

The HTTP status endpoint continues to report `signing_ready: false`. Full ICA and root issuance using distributed inventory, cross-host rotation, power-loss recovery, realistic performance and backup erasure still need acceptance. The original reference paths remain. Adaptive-query privacy, cumulative error bounds and independent cryptographic audit are outstanding.
