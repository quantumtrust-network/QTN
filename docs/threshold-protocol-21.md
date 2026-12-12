# Threshold protocol 21

[简体中文](threshold-protocol-21.zh-CN.md) · [API and wire formats](api-reference.md#6-simplex-threshold-protocol-21) · [Storage](storage-architecture-rfc.md)

This is a development implementation of the v2.1 design. The wire version is 21 and the storage schema is 13. Use new chain and key material and empty storage partitions. Keep the original keys and consumption journals together. There is no migration tool.

## Execution and authorization

1. Submit a passkey transaction or a `GatewayOrder` containing a signed request. A different payer signs its own spend limit, request digest and expiration. ICA leaf issuance costs 120 Gas for 90 days or 80 for 7 days. Derivation costs 50. Revocation costs zero.
2. The block assigns a call ID and a 150-slot deadline. X.509 serials bind chain, issuer key, proposer entropy and call ID. The DNS server profile requires a quorum for each SAN from the independent dACME registry. Signed-genesis attestations bind the observation time. CAA expires after 8 hours. `QTPR` proves the pending registration against the intermediate SMT root in the order. Current validity requires success and a separate status check.
3. Simplex applies ordinary transactions before threshold commands and processes at most one command per old order, ordered by call ID. Revocation takes precedence over delivery. A valid receipt can settle on the last slot. A later block expires a skipped order. Failure or expiry returns the refundable balance once to the payer as `received_gas`. Each caller can have one pending vetKD order. Each finalized authorization costs 10 of the 50 prepaid Gas. A failed order refunds 50 before authorization, 40 after one use and zero after five. Success costs 50 in total. No QTN is redeemed.
4. A holder checks 43 distinct fresh reports from the 64 pinned validators, verifies the finalized payload and its ancestry, and checks current state proofs under one root. A separate authorization is needed before opening a winner. Local deadlines stop new actions at the cutoff. The ledger validates delivery again.
5. Signed-genesis CRL orders bind issuer, sorted revocations, update time and number. The list covers revocations through the enqueue height. Later revocations apply immediately and trigger the next list in the block that publishes this one. Canceled registrations retain serial and reason outside the CRL. The ICA and root use separate keys. Publishing a CRL requires a current lock and signature.

## Share handling

| Stage | Enforcement |
| --- | --- |
| ICA and root | 9 of 13 and 11 of 16 respectively. A bundle has 18 slots. The ledger checks signed manifests, compatible delivery rows and one lock. The sender and MPC sets remain fixed across rejected batches. |
| Private rejection | Each recipient verifies a STARK, ciphertext path and decrypted commitment. The reference circuit uses authenticated openings, sacrificed triples and cross-domain bits. Unanimous `OpenWinner` permits precede opening. At least the threshold number of `ReleaseAck` votes bind the result after independent FIPS 204 verification. |
| vetKD | Each authorization consumes one master-key use, including aborted attempts. The limit is 2²⁰. Attempts 0–4 occupy the upper byte of the session ID. Witnesses verify nine encrypted shares, 36 pair matches and the aggregate. L1 checks witness signatures and canonical coefficients. |
| Attribution | Missing messages, sampling rejection and timeouts carry no penalty. Historical records bind signed headers, delivery replay, proof mismatches and pair disputes to the committee that acted. A pair dispute reveals only one session seed and a proof of its derivation. |

The first attempt window is 30 slots. A finalized unanimous rejection renews the next batch for up to 30 slots within the existing order and authorization deadlines. The signer WAL uses 128-byte frames. A write or sync failure disables the vault. After recovery, incomplete reservations are spent. A successful activation invalidates older attempts. Reuse of a master public key preserves its usage counter.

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
| A2 Active MPC | Single-holder VSS, unanimous consistent openings, sacrifice, authentication, cross-domain bits and a layer-batched signing circuit | Distributed key generation and offline inventory still need integration across isolated processes. |
| A3 Protocol | Orders, locks, receipts, refunds, CRLs and historical evidence | Asynchronous TLS profiles cover servers, clients and dual mTLS. Mailbox proof is unavailable. |
| A4 Storage | Schema 13, durable journal, finality checkpoint, per-entry history and restart | Encrypted materials survive restart. Exhaustive power-cut tests remain open. |
| A5 Processes | Signed genesis validation, proposals, proof RPCs, independent finality verification and CLI | The four-validator process test exercises the expiry path. The live L2 service remains disabled. |
| A6 Release | Independent signature verification, simulator isolation and test scripts | Retiring the original reference paths requires acceptance of their replacements. External review remains pending. |

### Reference circuit resources

Each evaluated slot needs at least 1,280 input masks, 100,096 daBits and 510,731 binary triples. Each rejected conversion candidate consumes an extra 23 daBits and 23 triples. `ResourcePlan::for_batch` computes the total for a given batch width and resampling allowance. Exhaustion aborts the attempt without revealing rejected responses.

A nine-party online test used in-process links, public preprocessing vectors and throwaway keys. It ran signed exchanges, layer openings, blinded MAC checks, unanimous release and independent FIPS 204 verification. One release sample took 18.16 s and 1,237 transport exchanges. This excludes distributed preprocessing and actual network latency. Each residual sum is multiplied by a fresh secret field element before opening. A zero blinding factor adds a possible false acceptance term. Cumulative bounds remain open.

### Proof samples

Single release-mode test vectors collected on an arm64 development host on 2026-12-12. Rows include trace padding. The signing examples use two slots. Sizes exclude transport and signatures. Other tests shared the host, so timings cannot predict isolated throughput or service latency. The pair derivation test reports size only.

| Proof | Rows | Bytes | Prove (s) | Verify (ms) |
| --- | ---: | ---: | ---: | ---: |
| DkgBind · ICA | 4,096 | 220,011 | 8.05 | 11.04 |
| DkgBind · vetKD | 16,384 | 269,965 | 26.89 | 17.89 |
| NonceBind · ICA | 8,192 | 233,804 | 10.88 | 11.51 |
| SignAndShare · ICA · 2 | 16,384 | 245,581 | 18.11 | 13.81 |
| SignAndShare · Root · 2 | 16,384 | 246,765 | 20.62 | 12.31 |
| PairSeedDerive | 128 | 122,438 | — | — |
| VetKdShare | 4,096 | 274,187 | 5.85 | 14.46 |

## Running and verifying

```sh
cargo test --release --workspace --all-targets
cargo build --release --workspace --bins
cargo build --release -p qtn-node --example threshold_dev_order
python3 -B scripts/verify_lattice_security.py
python3 -B scripts/e2e_acme_client.py
python3 -B scripts/e2e_threshold_nodes.py
cargo test --release --workspace --lib -- --test-threads=1 --nocapture threshold::tests::bind_proofs threshold::tests::sign_and_share vetkd_air::pair::pair_seed vetkd_air::share::vetkd_share
```

`qtn-core --serve --dev-single-host-direct-sign --dev` runs the isolated ACME simulator. `qtn-validator` accepts a canonical signed `PublicGenesis` via `--genesis <file>`. The `--dev` validator accepts loopback addresses only. Alone it selects deterministic genesis. With `--genesis` it permits 4–63 pinned validators with `bft_quorum(N)` votes for both genesis and freshness. Never reuse simulator keys on a shared network.

```sh
./target/release/qtn-cli threshold order --cbor-file order.cbor --url http://127.0.0.1:8443
./target/release/qtn-cli threshold status --call-id 1 --url http://127.0.0.1:8443
```

Use the address of `qtn-gateway`. The CLI prints unverified responses. HTTP 202 records admission only. Obtain the assigned ID from the finalized order and verify the receipt proof before use.

## Remaining gates

The process test submits a signed vetKD order through a gateway to four validators. A separate verifier checks the pending proof and expiry receipt against Simplex finality and QMDB. The test also covers replay rejection, a validator restart, a single 50 Gas refund and the signer status endpoint. The 64-validator chaos test is simulated. The [in-memory vetKD test](../crates/qtn-node/tests/threshold_delivery.rs) covers authorization, nine proved contributions, rejection of an insufficient quorum, successful delivery, client decryption, duplicate rejection and replay by a follower without secret shares. The signer daemon reports `signing_ready: false`. Its Profile P2 self-test runs in one process. The worker API and the authenticated MPC reference backend still need full distributed DKG, offline inventory generation, ceremony self-test authorization and live L2 orchestration. The original reference paths remain present. Full-size end-to-end issuance, rotation and recovery, operational performance, adaptive multi-query privacy, cumulative error bounds and independent cryptographic review are outstanding.
