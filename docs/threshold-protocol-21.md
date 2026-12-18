# Simplex Threshold Protocol

**[English](threshold-protocol-21.md) | [简体中文](threshold-protocol-21.zh-CN.md)** · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [API and wire formats](api-reference.md#6-simplex-threshold-protocol) · [Storage](storage-architecture-rfc.md)

This document describes the active development implementation of the Simplex threshold protocol. During pre-testnet development, older incompatible disk schemas are rejected cleanly on startup (use fresh chain/key material and empty storage partitions; keep keys and consumption journals paired together). When the public testnet launches, wire-protocol, storage-schema, and signer-vault version headers will reset to `1`.

## Execution and authorization

1. Submit a passkey transaction or a `GatewayOrder` containing a signed request. A different payer signs its own spend limit, request digest and expiration. ICA leaf issuance costs 120 Gas for 90 days or 80 for 7 days. Derivation costs 50. Revocation costs zero.
2. The block assigns a call ID and a 150-block deadline. X.509 serials bind chain, issuer key, proposer entropy and call ID. The DNS server profile requires a quorum for each SAN from the independent dACME registry. Signed-genesis attestations bind the observation time. CAA expires after 8 hours. `QTPR` proves the pending registration against the intermediate SMT root in the order. Current validity requires success and a separate status check.
3. Simplex applies ordinary transactions before threshold commands and processes at most one command per old order, ordered by call ID. Revocation takes precedence over delivery. A valid receipt can settle on the last slot. A later block expires a skipped order. Failure or expiry returns the refundable balance once to the payer as `received_gas`. Each caller can have one pending vetKD order. Each finalized authorization costs 10 of the 50 prepaid Gas. An order admitted under the reservation policy refunds 45 before authorization. Legacy orders refund 50. Both refund 40 after one use and zero after five. Success costs 50 in total. No QTN is redeemed.
4. A holder checks 43 distinct fresh reports from the 64 pinned validators, verifies the finalized payload and its ancestry, and checks current state proofs under one root. A separate authorization is needed before opening a winner. Local deadlines stop new actions at the cutoff. The ledger validates delivery again.
5. Signed-genesis CRL orders bind issuer, sorted revocations, update time and number. The list covers revocations through the enqueue height. Later revocations apply immediately and trigger the next list in the block that publishes this one. Canceled registrations retain serial and reason outside the CRL. The ICA and root use separate keys. Publishing a CRL requires a current lock and signature.

## Share handling

| Stage | Enforcement |
| --- | --- |
| ICA and root | 9 of 13 and 11 of 16 respectively. A bundle has 16 slots (`qtn_zk::threshold::SLOTS = 16`, indices `0..15`). The ledger checks signed manifests, compatible delivery rows and one lock. The sender and MPC sets remain fixed across rejected batches. |
| Private rejection | Receivers authenticate the sender, message digest, ciphertext path and decrypted commitments. Normal delivery carries zero STARK bytes. The bit-sliced circuit checks the carry envelope and FIPS 204 predicates. Opening requires unanimous `OpenWinner` votes. A quorum of `ReleaseAck` votes follows independent FIPS 204 verification. |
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
| I-09 | Addressed | Rotation swaps both transport keys. Nonce slots and per-recipient dispute seeds persist. The input-mask inventory remains in memory. |
| I-10 | Addressed | Explicit loopback policy allows 4–63 signed validators. Tests check 3/4 and 43/64 independently. |
| I-11 | Addressed | `rpds` persistent red-black trees share snapshots. Imports rebuild the expiry index. Other ledger objects may still be copied. |
| I-12 | Addressed | Base-p exponent decomposition handles extension elements with nonzero higher terms. Zero is rejected. |

For context see [MAC checking in MASCOT](https://eprint.iacr.org/2016/505.pdf#page=8) and [CRLs in RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-5). Gas allocations, snapshot cutoffs and timeout handling are local development policies.

## Implementation and acceptance scope

| RFC stage | Available checks | Boundary |
| --- | --- | --- |
| A0 Recovery | Per-endpoint errors survive mixed rounds. Switching after a refusal consumes fresh material. Timeouts do not incur penalties. | A local error stops the attempt. |
| A1 Proofs | Binding, share, pair derivation and directed-delivery replay checks | Individual component estimates do not establish lifetime security. |
| A2 Active MPC | Workers use `MaliciousBitslicedMpcEngine` for joint 16-slot sampling, HighBits and online checks. The in-memory reference signer requires tests or the `simulation` feature. | Distributed inventory cost and cross-host issuance still need measurement. |
| A3 Protocol | Orders, locks, receipts, refunds, CRLs and historical evidence | Asynchronous TLS profiles cover servers, clients and dual mTLS. Mailbox proof is unavailable. |
| A4 Storage | Unified four-pillar storage, durable journal, dual-track PLANTS MTC tiled store + persisted checkpoints, finality checkpoint, per-entry history and restart | Encrypted materials survive restart. Exhaustive power-cut tests remain open. |
| A5 Processes | Signed genesis, isolated holders, same-root proofs, committee tests, derivation delivery and restart | Loopback coverage uses four validators and 13 vetKD holders. Cross-host acceptance is pending. |
| A6 Release | Independent signature verification, simulator isolation and test scripts | Retiring the original reference paths requires acceptance of their replacements. External review remains pending. |

### Worker circuit and transport

Each slot uses 1,280 authenticated input masks. `ResourcePlan` queues zero daBits and zero binary triples. The engine generates Boolean material as needed and checks cross-domain parity, multiplication consistency and MACs before opening decision bits. Each wave evaluates up to four slots. Only the base limb enters the NTT for `Az − ct`. The winner keeps its full extension-field authentication until release.

Each peer has bounded, independent read and write queues. `Prepare` and `Evaluate` share one authenticated connection per peer. A directional key change binds the preparation and signing decisions before resetting the round counter. Validator requests use pooled connections and bounded readers. Within one signing RPC, a cached head must remain fresh and be less than 600 ms old. The durable checkpoint must match its value at fetch or the certified head just pinned by this RPC. A new action, including release, requires its own challenge.

**Interoperability.** Active MPC uses authenticated domain `7` for `Fq6` and base-field openings. `Inventory` binds that domain. Each 18-byte extension element has six canonical three-byte big-endian coordinates below 8,380,417. Base-field openings use one such coordinate. Explicit shares in the bit-sliced KOS directed dealing remain three-byte little-endian values. Close in-flight attempts, keep vaults and WALs, discard volatile inventory and upgrade all ceremony peers together. Public signatures, ledger and storage formats are unchanged.

**Shared stream.** Bit-sliced PRSS suite `2` uses each fresh 32-byte seed as the AES-256 key. Encrypt 128-bit big-endian counters starting at zero and interpret each output as a little-endian 128-bit word. The bootstrap header has a 32-byte commitment, a three-byte little-endian count and a one-byte suite identifier. The echo binds the suite. Old and unknown values fail closed. The independent ChaCha20 sampling inside `Prepare` is unchanged.

**Batching and checks.** For the default 9- and 11-party four-slot cases, `Prepare` uses six exchanges with Vandermonde extraction, striped DN07 multiplication, reconstruction echo and batched degree and MAC checks. Winner release takes four exchanges. Challenge commitments travel on existing packets and are revealed after the checked relations are fixed. The 23-bit comparisons share endpoint products. Hint counting overlaps conjunctions. KOS data and carry planes are dealt together and power sums use 256-element blocks. The `1/q⁶` bound concerns one fixed nonzero linear relation. Powers of a single challenge introduce a degree factor. See [study sections 14–19](research/threshold-mldsa65/paper.zh-CN.md).

**Parallel receipt.** `Receive` drains completed replies within one 35-second deadline and retires timed-out pipes. Complaints are considered in recipient order. Serial `Answer` jobs share a separate 35-second budget. Missing replies, refusals, complaints or mismatched headers prevent lock approval. Closing still needs quorum. Silence alone never establishes fault.

### Measurements and limits

The signing test uses throwaway keys and in-process links. The STARK samples below measure a separate, two-slot dispute proof with a warmed preprocessing table. They exclude distributed nonce generation, WAN latency, disk sync and chain finality. The Apple Silicon runs used two Rayon threads and serial tests. The dispute timings use the optimized `ci` profile. The worker and AEAD samples use the test profile. An earlier eight-thread release benchmark used a different configuration.

| Check | Result | Scope |
| --- | --- | --- |
| Ordinary signed header | 0 proof bytes | Directed delivery, with the original message digest bound to the signature |
| Single-slot binding, check and release | ICA 197.169 ms, Root 263.738 ms, both 92 exchanges | In-memory links, preselected success, medians of 20 |
| Four-slot authenticated input preparation | ICA 12.7175 ms, Root 14.2965 ms, both 6 exchanges | Medians of 12, sending up to 251,560 and 259,430 bytes per party |
| ICA dispute | 4.175 s / 18.04 ms / 436,173 B | 9 of 13, 8,192 rows, prove / verify / size |
| Root dispute | 4.049 s / 16.50 ms / 444,849 B | 11 of 16, 8,192 rows, prove / verify / size |
| AEAD actor simulation | 581 ms local (best of two), 2,388 ms at simulated 30 ms RTT | Nine nodes, 16 slots, 54 round trips, excludes worker binding proofs |
| AEAD online simulation | 284 ms local | Nine nodes, separate from the worker test |
| ML-DSA AIR | 130 main and 41 quintic permutation columns | 12 carry limbs use four triple lookups, saving 28 base-field columns overall |

[Data and reproduction](research/threshold-mldsa65/README.md) include the same-host baseline. The post-preparation measurement includes local vote generation and excludes driver forwarding. The four-slot case measures preparation alone. Savings from overlapping finality were not measured.

The hiding PCS consumes owned matrices. Optimized builds retain only the bus columns for the ML-DSA and Poseidon permutation traces. Debug builds keep full rows for constraint diagnostics. The 58-query dispute profile and quotient chunk count are unchanged.

Cross-host latency remains unmeasured. Duplex I/O overlaps peers within each exchange. Dependent exchanges still require separate network turns. Time and bytes per offline bundle, disk writes and validator requests need measurement on the target deployment.

## Review follow-up for holders

- The worker checks the issuer context, slot paths and transport keys before consuming a nonce. Signed reports are checked individually. The signer uses independent proof sources, with a nondecreasing certified height and one deadline per challenge. Each actual voter, sender and MPC participant must meet the live bond requirement.
- Allocation and lock have separate history anchors. Only the finalized lock authenticates an MPC broadcast conflict. `SignAndShareDefense` signs an on-demand proof against the original header. An empty optimistic proof, a carry alarm, verifier failure or silence cannot establish guilt. A restart discards the volatile proving witness. The retained per-recipient seed can still answer an authenticated complaint.
- After a rejection, `Prepare` checks the exact finalized successor, group and remaining sealed slots. `Close` retires only the specified bundle. `Sweep` advances the checkpoint for an idle holder and reclaims unused stock in the finalized spent ranges for the local issuer and epoch. It preserves local allocations, active reservations and gaps between spent ranges. Assigned bundles expire even when the holder never sent a share. Restart discards interrupted assignments.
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
6. `Allocate` validates all 16 sealed slots and persists the assignment. Once the driver verifies every selected allocation vote, an HTTP 2xx on submission may trigger one first-batch `Prepare` during the polling interval. It journals preparation and generates volatile masks only. After allocation finality, match the order, attempt, authorization, manifest and original worker processes. Use the cold path if preparation never started. Discard and seek close on mismatch, restart or preparation failure. Never repeat a spent preparation. Workers independently verify finality before `Send`, `Receive` and `ApproveLock`. Wait for lock finality before `Evaluate` and unanimity before `Release`. `Discard` preserves the WAL.

DKG still uses random-square sampling for short secrets. Nonce generation jointly samples 20,480 coefficients in the FIPS 204 interval and computes HighBits for 24,576 coefficients across the bundle. It never filters on the low bits. Proof broadcasts follow the actual signed-plan prover waves and authenticated lengths. `Network::presign` defaults to the full supplied roster, width four, a single prover on loopback or shared IPs, and parallel provers on distinct remote hosts.

<a id="issuer-driver"></a>

### Operating the issuer and derivation drivers

Run one supervisor per role. Each specs file lists local workers with `node_id`, `vault_dir`, `passphrase_file`, `genesis`, `chain_id`, `validators` and `mpc_peers` for signing and direct vetKD transport. Each worker needs exclusive use of its vault. Use distinct writable paths for the specs and their adjacent `.driver` outboxes. Keep the outboxes through restarts.

```sh
qtn-signer --driver --validator-rpc "$RPC" --worker-specs vetkd.json
qtn-signer --driver --validator-rpc "$RPC" --worker-specs ica.json --slot ica --issuer-jobs ica/
qtn-signer --driver --validator-rpc "$RPC" --worker-specs root.json --slot root --issuer-jobs root/
```

Supply a canonical [IssuerJob](../crates/qtn-node/src/worker_rpc.rs) in `<call_id>-<attempt>.cbor` for each attempt, starting at zero. Include the confirmed authorization ID, sorted holders, all 16 public leaves, dACME evidence and any frozen CRL entries. At least the threshold must hold the same bundle. The driver sorts live holders by ID and rotates the list by `(call_id + attempt) mod live_count`. It selects a threshold quorum and fixes the sorted participant IDs for this bundle. CRLs have priority at the next allocation.

Online connections have a 10-second setup deadline, 2 seconds per handshake and 15 seconds per frame in both directions. The worker pipe has a 35-second deadline. Offline ceremonies retain 90, 3 and 180 seconds respectively. A failed pipe or local refusal triggers a 20-second cooldown. During mesh operations, at least `f + 1` distinct participants must name a peer before reports alone can exclude it. Reporters remain eligible.

After an MPC abort, the driver requires `f + 1` matching public contexts and checks each defense against the locked header, manifest and local signer pin. One valid defense triggers a local cooldown for participants without a valid defense. A missing response or invalid signature carries no on-chain penalty. Proof generation failure preserves recorded broadcast frames. On a delivery complaint, the driver cross-checks the recipient’s commitments against the sender’s historical record.

The driver sends `Discard` on a best-effort basis and checks matching close votes from any eligible committee quorum against local pins. After finalized closure, a new job must have fresh material. The driver writes signed complaint replays, cryptographically authenticated contradictions and conflicting broadcast pairs to its private outbox. It discards valid defenses. A reporter must sign a `ReportThresholdFraud` transaction and the ledger independently verifies the evidence.

The ledger uses block heights for the 150-block order bound and 30-block attempt bound. The driver checks finalized orders and resubmits the identical saved command after five seconds while its stage is unchanged. HTTP 202 only records admission. A durable empty marker before vetKD Begin prevents rerunning a partially consumed session. Worker failures trigger targeted cancellation. Closed decisions require fresh material. QSSU metadata encodes the low version nibble and a 16-bit recipient. This preserves existing release commitments.

With pinned endpoints, the vetKD driver collects approvals from responsive holders with the next slot. It rotates by `max(1, candidates − threshold)` per attempt and locally cools down failed holders for 20 seconds. A missing reply or local refusal triggers this cooldown directly. For connection failures, the driver counts each selected reporter once per affected peer, including when several peers time out together. A peer enters cooldown after more than `floor((threshold − 1) / 2)` reports from other holders. If necessary it retries the earliest expiry first. A changed roster needs new approval votes. Silence only affects scheduling. Closing a failed attempt requires a new session and slot for the retry.

<a id="pool-replenish"></a>

### Replenishing a vetKD epoch

With all endpoints pinned through `mpc_peers`, the driver schedules background replenishment at 32 remaining slots. A refill uses the same Mesh port as preparation and yields to online extraction. Each holder uses its encrypted epoch Schur factor share to sample batches. If any holder lacks its cached share, all holders recompute the factor together once and save their shares in the new vault headers. In explicit `--dev` mode, an epoch-one vault provisioned without a DKG record can use the signed genesis roster after its local share commitment is checked.

All holders still participate. Failures log remaining stock and retry backoff. The driver writes the agreed payload to `<specs>.driver/pool-<epoch>-<new-capacity>.cbor`. The operator signs and submits that file as in step 3. The driver holds no spending key. The old pool serves requests until finality.

For manual replenishment, follow these steps.

1. Read `vetkd_epoch`, `vetkd_capacity` and `vetkd_epoch_remaining_slots` from `GET /rpc/threshold/pending`. Schedule a maintenance window without active extractions or rotation. Stop the driver using these vaults. The new capacity is an absolute total.
2. On each holder, run the same operation with its own local parameters. Every member of the active roster must participate. The example raises a 64-slot pool to 68.

```sh
qtn-signer --worker --vault-dir "$VAULT" --passphrase-file "$PASS" \
  --genesis "$GENESIS" --chain-id "$CHAIN" --validators "$PINS" \
  --mpc-peers peers.cbor --replenish-vetkd 68 > pool.cbor
```

3. Each holder checks its first added slot after decoding the snapshot, stages the encrypted candidate and exchanges readiness before signing the commitment map. If interrupted, rerun the same operation on all holders. A complete staged set can resume. Never submit competing proposals. After successful completion submit one output using `qtn-cli tx replenish-vetkd --key operator.json --cbor-file pool.cbor --url "$GATEWAY"`.
4. Wait for the new capacity in finalized state, restart the driver and check the first subsequent receipt. Workers promote a staged pool only after matching the local and committee commitments against authenticated state. The old vault remains active until then. Each slot is independently encrypted. The main vault holds static material and leaf digests. The active anchor window has 4,096 leaves, including slots retained for disputes. Checkpoints remove expired records and the next refill compacts the window. The master use limit remains independent.

## Proof error estimates

The [parameter check](../scripts/verify_lattice_security.py) estimates the single-proof Johnson bound for `SignAndShareAir` at 58 queries. The current model gives 128.71 bits at width four and 128.45 bits at width 16. Offline `DkgBind` and `NonceBind` use 30 queries and rely on the FRI proximity-gap conjecture for their higher estimate. The separate public finality circuit uses 58 queries. Lifetime composition, temporary memory copies and adaptive queries still require independent review.

Short sampling, squares, rejection flags and public outputs use Reed–Solomon consistency for openings. The folding and online paths also use pre-authenticated data. Fold coefficients use 23 or 52 bits each. Encrypted deliveries bind the recipient key and session. Cross-domain bits use a tree of XORs.

## Running and verifying

### Lightweight acceptance

A standalone signer build omits the single-host ACME gateway. The `qtn-core` package enables `standalone-gateway` by default and the CLI requests it explicitly. Build `qtn-signer` with `--features simulation` to run the in-process `--mpc-self-test`.

Run this command alone from the repository root on macOS or Linux. It requires Rust, Python 3, `ps`, `nice` and loopback TCP. Avoid concurrent builds or stress tests.

```sh
python3 -B scripts/accept_threshold_light.py
```

The [launcher](../scripts/accept_threshold_light.py) builds only the [lightweight example](../crates/qtn-node/examples/threshold_light.rs) and its dependencies. It uses one Cargo job, low scheduling priority and isolated temporary directories. It removes inherited `QTN_*` variables from the child environment and locks out concurrent runs in this workspace. The build has a 20-minute timeout. The vetKD and ledger case has 15 minutes and the other cases have four minutes each.

On macOS the launcher defaults to `--profile test` to reuse the incremental Rust regression builds and requests space-efficient allocation for the child processes. The Linux default `--profile dev` optimizes only selected dependencies. The vetKD fixture provisions the two perturbation slots used for the dispute and the subsequent derivation, with distinct sessions. Both profiles resolve the executable through Cargo, run the same six cases and enforce identical resource limits. The report records the profile. A warm build does not establish the peak RSS of a clean build.

The launcher samples total process-group RSS about every 150 ms. The build stops above 2,000 MiB on development machines and self-hosted runners. Only [GitHub-hosted runners](https://docs.github.com/en/actions/reference/workflows-and-actions/variables#default-environment-variables) get 2,048 MiB for compilation (`GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`). Every test case keeps the same 768 MiB limit everywhere. Sampling can miss transient peaks and cannot cap system memory.

| Case | Passing criteria |
| --- | --- |
| Parameters | Repository lattice and STARK parameter checks pass |
| Signing | Two threshold signing slots pass directed delivery and replay. A substituted header fails. All four commitments match in an in-process Profile P2 3-of-4 dealerless DKG. Each rejection retires a single-slot bundle. The winner passes independent FIPS 204 verification. Wrong contexts and messages fail |
| Pair seed | A real `PairSeedDeriveAir` proof verifies only for the expected session |
| Network | Three loopback child processes simulate nine holders over 36 mutually authenticated links. Both fields exercise VSS, triple sacrifice and MAC-checked opening. All nine signatures, common transcripts and independent interpolation agree. Tampering fails |
| Restart | After reopening a temporary encrypted vault, the WAL rejects an exact replay and any reuse under the same master of a session ID, a use index or a physical slot in the same epoch. It accepts a record when all three are fresh |
| vetKD and ledger | A threshold mask dispute proof binds the use index. Reference resharing from 2-of-3 to 3-of-4 preserves the master key ID. Check ciphertext STARK, quorum and client decryption of a pre-rotation ciphertext. A separate [order test](../crates/qtn-node/examples/threshold_light/ledger.rs) reuses that public ciphertext to check 3-of-4 finality certificates, independent replay of 153 contiguous blocks, standalone state proofs, duplicate refusal and exactly one 50 Gas refund on expiry |

The launcher atomically updates `target/threshold-light/report.json` with the source digest, timings, sampled peaks and exclusions. Require exit code zero and `status = passed` for this run. Incomplete runs, missing process accounting, changed inputs or failed checks cannot pass. Run `python3 -B scripts/test_accept_threshold_light.py` separately to exercise the launcher safeguards.

On pull requests and pushes to `main`, the [CI workflow](../.github/workflows/ci.yml) selects checks by repository visibility. Private repositories run the parameter checks, launcher safeguards and workspace Clippy in one Ubuntu job. Run `python3 -B scripts/accept_threshold_light.py` locally for the six acceptance cases.

Public repositories run the full CI matrix. A dedicated Ubuntu job runs the launcher safeguards and light acceptance. Download `report.json` from the `threshold-light` artifact on the workflow run page, including when the acceptance command fails.

The cases use independent disposable fixtures. The nine holders process small vectors without generating production shares. Ledger time advances synthetically. Live Simplex engines, QMDB and worker-driven delivery are outside this test. The report always records `full_acceptance = false`. Production signing settings, committee thresholds and verification rules remain unchanged.

All six checks passed on an arm64 macOS host on 2026-12-16. With cached test dependencies, rebuilding the example peaked at 911 MiB. A subsequent run using the cached executable peaked at 122 MiB during the build and 689 MiB during execution (vetKD and ledger). Compiling the kernel with the previous dev settings exceeded the workstation limit. A clean test-profile build remains unverified.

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

**Keep the following tests off a daily-use workstation.** A 16 GiB development host suffered a watchdog restart while the original 13 parallel vetKD provers overlapped a release build. The revised path hashes folded rows separately and enforces `proving_parallelism = 1` on loopback. Each proving wave waits for every peer. This limits concurrent provers, with no guarantee on total memory. Each `--dev` worker may hold at most four prepared slots across all batches for a bundle. Use a dedicated host with a process-group memory limit and run each scenario separately, without concurrent builds. Both worker tests are opt-in. Peak resource use after these changes still needs measurement.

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

The HTTP status endpoint continues to report `signing_ready: false`. Full ICA and root issuance using distributed inventory, cross-host rotation, power-loss recovery, realistic performance and backup erasure still need acceptance. The in-process reference signer is opt-in. Adaptive-query privacy, cumulative error bounds and independent cryptographic audit are outstanding.


### Activating per-master reservations

A signed genesis snapshot can set `Accounting.vetkd_policy` to `VetKdPolicy::at_height(h)`. Omission preserves legacy behavior. From h onward, settle orders strictly past expiry before counting the remaining attempts against actual usage. Orders at the deadline still own their holds. New admissions wait while the queue exceeds headroom. Activation occurs in the first block that can cover the holds. Only then do beacon records carry the master ID. Each new order holds five attempts and only authorization increments usage. Existing K₀ committee tests still require funded maintenance retries. A frozen empty set settles weakly without allocating a call. Nonempty sets retain the existing protocol.

The optional configuration and pending and maintenance counters live in GLOBAL. Restore reconciles the separate VK projection with accounting and the queue. Live consensus still routes to K₀. See [validation scope](research/pq-vetkd/README.md) for the offline multi-key studies and outstanding handover work.
