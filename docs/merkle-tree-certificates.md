# Merkle Tree Certificates (`MTC`): Sub-Kilobyte Post-Quantum TLS

> **Language**: English | [简体中文](merkle-tree-certificates.zh-CN.md) · **Related**: [Whitepaper](whitepaper.md) · [Threshold ML-DSA-65 Guide](threshold-mldsa65.md) · [PQ-vetKD Guide](pq-vetkd.md) · [Protocol Blueprint](blueprint.md) · [Storage RFC-002](storage-architecture-rfc.md) · [User Guide](user-guide.md)

This guide explains **Merkle Tree Certificates (`MTC`)** — how QuantumTrust Network implements the **IETF PLANTS** architecture (`draft-ietf-plants-merkle-tree-certs`) and **`C2SP tlog-tiles`** to shrink post-quantum HTTPS certificates from bulky `15–25 KB` signature chains down to **under `1 KB` of proof bytes** verified in **under `2 microseconds`**. It is written for web engineers, SREs, and general technical readers.

---

## 1. The Post-Quantum Handshake Bloat Problem

Every time your browser opens an `https://` website today, the server sends a chain of digital signatures during the TLS handshake:

1. The website's **leaf public key** + the **Issuing CA's signature**;
2. The **Issuing CA's public key** + the **Root CA's signature**;
3. Typically **2 or more Signed Certificate Timestamps (`SCT`s)** from Certificate Transparency (`CT`) logs so the browser knows the certificate was audited publicly.

With classical `ECDSA` (`64-byte` signatures, `32–65-byte` keys), that entire bundle is only **`~3–4 KB`** — small enough to fit comfortably inside TCP/QUIC's initial packet window (`~14 KB`) without adding extra round-trip latency.

**Now swap in post-quantum `ML-DSA-65`**:

- Every `ML-DSA-65` public key is **`1,952 bytes`** (~30× larger than `ECDSA`).
- Every `ML-DSA-65` signature is **`3,309 bytes`** (~50× larger than `ECDSA`).
- A traditional X.509 chain + CT SCT bundle suddenly explodes to **`15–25 KB`** per TLS connection — overflowing TCP's initial congestion window, forcing extra network round-trips across mobile and lossy links, and risking middlebox packet drops across the global Internet.

That size cliff is why **Google Chrome's Quantum-resistant Root Program (`CQRP`)** exclusively admits **Merkle Tree Certificates (`MTC`)** rather than legacy multi-signature post-quantum X.509 chains.

---

## 2. The Core Idea: Replace Per-Site Signatures with One Shared Merkle Tree

Merkle Tree Certificates ask one liberating question:

> *"If browsers already sync public Certificate Transparency logs to check that certificates are honest, why make the CA put a separate `3,309-byte` signature on every single website certificate?"*

Instead of signing million of certificates individually:

1. **Append to a Tree**: When `example.com` passes automated domain validation (`dACME`), the CA appends a compact record (`MTCLogEntry`: domain SANs, public key, validity `[not_before, not_after]`, serial number) as the next leaf in an **append-only binary SHA-256 Merkle tree**.
2. **Co-Sign Periodic Landmarks**: Periodically, the CA Cosigner and **at least 2 independent external Mirror Cosigners** verify that the tree only grew by appending valid entries and co-sign the subtree root (**Checkpoint / Landmark**). Browsers and operating systems receive these compact Landmark roots out-of-band (via OS/browser background updates or cached checkpoints).
3. **Prove Membership in `< 1 KB`**: Inside the TLS handshake, `example.com`'s X.509 certificate carries **zero CA signatures**! Its `signatureValue` (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`) simply holds the **32-byte SHA-256 sibling hashes** connecting its leaf up to a Landmark root:
   - Across `1,000` certificates in a window: `10 × 32 B = 320 B`
   - Across `1,000,000` certificates: `20 × 32 B = 640 B`
   - Even across **one billion** certificates: `< 1 KB` (`~300–812 B` in practice)!
4. **Verify in `< 2 µs`**: Checking 15–20 SHA-256 hashes takes **`~1.69 microseconds`** on a modern CPU — orders of magnitude faster than verifying a chain of lattice signatures.

```mermaid
flowchart TB
    subgraph Tree["Append-Only Height-8 Tiled SHA-256 Merkle Tree"]
        R["Landmark / Checkpoint Root\n(Pre-synced or co-signed by CA + >=2 Independent Mirrors)"]
        N0["Internal Hash"] --- N1["Sibling Hash (32 B)"]
        L0["Cert 0"] --- L1["example.com\n(MTCLogEntry Leaf)"]
        R --- N0
        R --- N1
        N0 --- L0
        N0 --- L1
    end

    L1 -->|"Path = [Hash(Cert 0), Sibling Hash]\n(~300-812 Bytes, 0 Signatures!)"| TLS["TLS 1.3 Handshake\nVerified in ~1.69 us"]
```

---

## 3. Two Issuance Modes: Instant Standalone vs. 0-Signature Landmark-Relative

A practical question immediately pops up: *"If Landmarks are published periodically, does a brand-new server have to wait for the next Landmark before it can serve HTTPS traffic?"*

**No.** Following `draft-ietf-plants-merkle-tree-certs`, QuantumTrust supports **both** standard MTC delivery modes seamlessly through standard **RFC 8555 ACME v2**:

| Mode | How ACME Delivers It | What's Inside the Proof (`id-alg-mtcProof`) | Typical Size & Speed | When to Use |
| :--- | :--- | :--- | :--- | :--- |
| **1. Standalone MTC** *(Instant at Second 0)* | Returned immediately (`200 OK`) by `GET /acme/cert/{id}` as soon as the order finalizes, with `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` | Merkle inclusion path to the current tree head **plus** `CA + >= 2` independent Mirror Cosigner `ML-DSA` signatures over `"subtree/v1\n\0"` | `~10.3–12.3 KB` total DER (still smaller than a legacy PQ X.509 + SCT chain!) | **Zero-wait startup**: deploy your new pod or domain the instant `acme finalize` completes |
| **2. Landmark-Relative MTC** *(0-Signature Steady State)* | Poll `GET /acme/cert/{id}/landmark`: returns `202 Accepted` + `Retry-After` until a Landmark covers your leaf index, then `200 OK` PEM | **Zero signatures!** Only the left or right covering interval `[start, end)` + raw 32-byte SHA-256 Merkle sibling hashes | Proof **`~300–812 B` (`< 1 KB`)** · Full X.509 DER **`~2.4 KB`** · Verified in **`~1.69 µs`** | **High-speed steady state**: ACME client hot-swaps this in once the next Landmark lands |

---

## 4. Architecture Highlights in `qtn`

### 4.1 Strict Dual-Track Physical Isolation (`Track A` vs. `Track B`)

Public browser root programs enforce strict rules: a tree trusted for public websites (`serverAuth`) must never mix in enterprise client certificates, VPN identities, or custom URI SANs. QuantumTrust enforces **physical tree and Trust Anchor ID separation** under Private Enterprise Number (`PEN`) `56555` (`CA ID = <56555>.<track>`, `Log ID = <56555>.<track>.0.<log_number>`; note that `1.3.6.1.4.1.64829.2.2` is the separate C2SP `mtc-tlog` log-prefix X.509 extension OID):

| Track | Trust Anchor Prefix (`TrustAnchorId`) | `log_number` Range | Allowed Workloads & ACME Profiles | Mirror Cosigner Policy |
| :--- | :--- | :--- | :--- | :--- |
| **`Track A`** *(Public Web TLS)* | `56555.1` (log `56555.1.0.<log_number>`) | `1 ..= 32,768` (`0x0001..=0x8000`) | Pure `id-kp-serverAuth` DNS/IP web certificates (`mtcServer` 45d, `mtcShortlived` 7d; hard 47-day ceiling) | **Strict Fail-Closed**: requires `CA + >= 2` distinct external Mirror Cosigners |
| **`Track B`** *(Enterprise, mTLS & Agents)* | `56555.2` (log `56555.2.0.<log_number>`) | `32,769 ..= 65,535` (`0x8001..=0xFFFF`) | `clientAuth` / `mTLS`, microservice meshes, autonomous AI agent URI SANs | Governed Track B cosigner policy; completely isolated from public browser trust anchors |

Every certificate receives a **deterministic 64-bit serial number**:
$$\text{serial} = (\text{log\_number} \ll 48) \;\mid\; \text{leaf\_index} \quad (\ge 2^{48})$$
That means a verifier can read the exact generation (`log_number`) and leaf position (`leaf_index`) directly from the certificate serial with zero ambiguity.

### 4.2 CDN-Native `C2SP tlog-tiles` (`8,192-Byte` Immutable Static Files)

Instead of forcing billions of clients or mirrors to query a live SQL/RPC database, `MtcTiledLogStore` (`crates/qtn-node/src/mtc_tiled_store.rs`) organizes the Merkle tree into **height-8 static tiles** (`256` hashes $\times 32\text{ B} = 8{,}192\text{ B}$ per full tile):

- Served via standard `C2SP tlog-tiles` endpoints:
  - `/mtc/{track}/{log_no}/checkpoint` (`c2sp.org/signed-note` text note)
  - `/mtc/{track}/{log_no}/landmarks`
  - `/mtc/{track}/{log_no}/tile/{level}/{index...}` (`Cache-Control: public, max-age=31536000, immutable`)
  - `/mtc/{track}/{log_no}/tile/entries/{index...}`
- Any off-the-shelf CDN, S3/R2 bucket, or nginx cache can mirror the entire global PKI effortlessly.
- **Disk-Backed Multi-Host Validator Storage & `O(Δ)` Zero-Clone Rollback**: On multi-host `qtn-validator` nodes, the in-memory chain runs in `frontier_only` mode (keeping only `O(log N)` frontier hashes in RAM) while full entries and height-8 tiles persist directly in `QtnStorageEngine.mtc_tiles` (`MtcTiledLogStore`), with speculative `O(Δ)` batch rollback and explicit multi-host checkpoint publishing (`POST /rpc/mtc/{track}/publish-checkpoint`).

Before publishing checkpoints, configure `qtn-validator --mtc-trust FILE` once per track. Each local JSON file contains `track` (`track-a` or `track-b`), `caDerHex` (hexadecimal CA certificate DER) and the `mirrorCosigners` array in the format used by `cosigners.json`. Authenticate the keys and operator identities independently. Unconfigured tracks reject external publication. Landmark promotion verifies the CA and witness signatures over the same log, size and root. Trimmed, lowercased operator names count once. Track A requires two independent operators and Track B requires one.

At publication the validator derives the covering ranges from the previous and current tree sizes. The full tree and each nonempty covering subtree must independently meet the CA and mirror quorum. Each group lists signer IDs in strictly increasing order. Covering signatures use timestamp zero. Empty ranges carry no signatures. Full-tree witness times must be within 300 seconds of the CA timestamp.

- **Generation retirement.** The maximum lifetime is 47 days for Track A and 90 days for Track B. An older generation is eligible when `now_unix > max_not_after_unix`. Persist the retired ranges, rename the directory, then remove files in the background with retry on reopen. Work scales with the file count. Historical journals have separate retention. Normal speculative rollback uses the append delta. Disk truncation streams the surviving prefix one tile at a time.

### 4.3 RFC 9925 Unsigned MTC CA Anchor

Because cryptographic trust in MTC comes from cosigned checkpoints and TLS `trust_anchors` (`draft-ietf-tls-trust-anchor-ids`) rather than a traditional CA signature chain, `GET /pki/mtc/{track}/ca.pem` emits a standards-compliant **RFC 9925 unsigned MTC CA certificate** carrying:
- `id-pe-mtcCertificationAuthority-SHA256` (`1.3.6.1.5.5.7.1.38`), and
- Log-prefix discovery extension (`1.3.6.1.4.1.64829.2.2`, ASN.1 `SEQUENCE OF IA5String` per `c2sp.org/mtc-tlog`).

---

## 5. Clock-Anchored 12-Step Verification & Free (`0-Gas`) Revocation

A subtle pitfall in stateless proof verification is forgetting time and revocation: a structurally valid Merkle hash path proves a certificate was *once* appended, not that it is *currently* valid or unrevoked.

QuantumTrust's offline verifier (`verify_mtc_certificate` in `crates/qtn-core/src/mtc_plants/verify.rs`, exposed via `qtn-cli mtc-verify`) enforces a **mandatory wall-clock-anchored 12-step check**:

1. Validates X.509v3 outer/inner algorithm OID (`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`) and track-specific EKU/SAN rules;
2. Checks `not_before <= validation_unix_secs <= not_after` and enforces maximum validity caps;
3. Verifies the CA-signed revocation & retired-generation feed (`GET /pki/mtc/{track}/cosigners.json`, signed over `"QTN-MTC-REVOCATION-STATUS-V3\n\0"`), requiring `status_issued_at <= validation_unix_secs <= status_expires_at`;
4. Runs $O(\log R)$ binary search over `revokedSerials` (`RevokedSerialRange`) and `retiredSerialRanges`, immediately rejecting revoked or retired serials;
5. Reconstructs the exact `MTCLogEntry` leaf directly from the X.509 `TBS` fields (so a certificate cannot lie about any field);
6. Recomputes the RFC 9162 / PLANTS SHA-256 Merkle subtree root from the proof hashes and verifies either:
   - **Landmark-Relative (0-sig)**: exact match against a locally trusted Landmark `(start=0, end, root_hash)`, or
   - **Standalone**: valid `CA Cosigner` signature **plus** `>= 2` distinct trusted Mirror Cosigner `ML-DSA-44` signatures (`2,420 B` each, matching `c2sp.org/mtc-tlog` & Chrome CQRP, with C2SP `0x06` `signed-note` 4-byte key ID `SHA-256(name || "\n" || 0x06 || pk)[..4]` and independent mirror witness timestamps validated against revocation windows) over `"subtree/v1\n\0"`.

For air-gapped verification without any HTTP calls, `qtn-cli mtc-verify` also accepts local `--checkpoint-file`, `--landmarks-file`, and `--revocation-status` inputs while enforcing the identical trust-pinning and freshness rules.

**Emergency Revocation Is Permanently `0 Gas`**: Reporting a compromised TLS key is a public security good. `POST /acme/revoke-cert` costs **`0 Gas`**, immediately publishing the serial into the CA-signed MTC revocation feed and setting `replaced: true` on RFC 9773 ACME Renewal Info (`GET /acme/renewal-info/{certID}`) so automated clients rotate within minutes.

---

## 6. Try It Locally & Explore the Code

You can issue an IETF PLANTS Merkle Tree Certificate, inspect the tiled checkpoint, advance a Landmark to upgrade into a `< 1 KB` 0-signature certificate, and run the 12-step offline verifier locally:

```bash
# 1. Start a local development node in Terminal 1 (default HTTP port 18880)
cargo run --release -p qtn-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. Run the live ACME v2 + PLANTS MTC issuance & Landmark upgrade suite in Terminal 2
#    (or connect any RFC 8555 ACME v2 client to http://127.0.0.1:18880/acme/directory)
python3 -B scripts/e2e_acme_client.py

# 3. Fetch the Track A RFC 9925 unsigned MTC CA, cosigners/revocation feed, & C2SP checkpoint
cargo run --release -p qtn-cli -- mtc tree-head
cargo run --release -p qtn-cli -- mtc ca --track track-a --out /tmp/track_a_ca.pem
cargo run --release -p qtn-cli -- mtc cosigners --track track-a --out /tmp/track_a_cosigners.json
cargo run --release -p qtn-cli -- mtc checkpoint --track track-a --log 1
cargo run --release -p qtn-cli -- mtc landmarks --track track-a --log 1

# 4. Export evidence for a certificate issued by this gateway. Verify trust pins independently.
qtn-cli mtc-verify --cert issued.pem --ca /tmp/track_a_ca.pem \
  --cosigners /tmp/track_a_cosigners.json --save-evidence /tmp/issued.json
qtn-cli mtc-verify --cert issued.pem --ca /tmp/track_a_ca.pem \
  --cosigners /tmp/track_a_cosigners.json --evidence /tmp/issued.json \
  --url http://127.0.0.1:1
```

`--evidence` uses local inputs only. Verification still enforces signatures, time and fresh revocation status. Export again after expiry. Standalone needs signed status. Landmark evidence also carries the generation’s signed checkpoint and the target interval’s consistency proof. Raw `mtc landmarks --out` writes C2SP text. The separate `--landmarks-file` input expects JSON with proofs. The two default log numbers are 1 and 32769. Use `--log` after rotation.

In multi-host deployments the log operator collects mirror signatures and submits the checkpoint to the validator publication route. Add `?landmark=1` to allocate a Landmark. On `CHECKPOINT_COMMITTED_LANDMARK_PENDING`, retry the same request to complete allocation. Check that the ACME and tile services agree on track, generation, size and root.

### Codebase Map

| Module | Role |
| :--- | :--- |
| [`crates/qtn-core/src/mtc_plants/`](../crates/qtn-core/src/mtc_plants/) | Core IETF PLANTS implementation: `TrustAnchorId`, `MTCLogEntry`, RFC 9925 unsigned CA builder, Standalone & Landmark-Relative `id-alg-mtcProof` X.509 encoder, height-8 tiled math, and 12-step clock-anchored `verify.rs` |
| [`crates/qtn-node/src/mtc_tiled_store.rs`](../crates/qtn-node/src/mtc_tiled_store.rs) | Persistent dual-track `C2SP tlog-tiles` store (`8,192 B` immutable tiles), `MtcDualTrackFrontier`, multi-generation rotation, and background retired-generation pruning |
| [`crates/qtn-core/src/acme_server.rs`](../crates/qtn-core/src/acme_server.rs) | Standard RFC 8555 ACME v2 endpoints, `202 -> 200` `/acme/cert/{id}/landmark` polling, `/mtc/{track}/{log_no}/*` static tile routes, and CA-signed `cosigners.json` revocation feed |

---

## 7. Current Prototype Boundaries & Mainnet Gates

QuantumTrust clearly separates what runs in code today from external ecosystem gates required for public browser root inclusion (internal wire-protocol, storage-schema, and vault-format version headers will reset to `1` when the public testnet launches):

1. **Independent External Mirror Cosigner Operators**: In local devnet/simulator runs, mirror cosigner keys run locally for end-to-end testing. On public testnet and mainnet, Track A Mirror Cosigners must be operated by **legally and infrastructurally independent third-party organizations** verifying append-only consistency proofs before cosigning `"subtree/v1\n\0"`.
2. **Browser TLS `trust_anchors` Handshake Interop**: As browser implementations of `draft-ietf-plants-merkle-tree-certs` and `draft-ietf-tls-trust-anchor-ids` advance in Chromium and BoringSSL/Rustls, wire-level interop testing against upstream browser builds is a continuous pre-mainnet milestone.
3. **Hardware HSM & Root Program Audits**: Track A production root inclusion requires FIPS 140-3 Level 3 HSM key custody, WebTrust / ETSI CA compliance audits, and formal admission into the Chrome Quantum-resistant Root Program (`CQRP`) / CCADB.
