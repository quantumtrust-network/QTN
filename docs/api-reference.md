# QuantumTrust Network API & Wire Format Reference

[Whitepaper (EN)](whitepaper.md) · [白皮书 (中文)](whitepaper.zh-CN.md) · [Protocol Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Trusted Time & Beacon](trusted-time-and-randomness-beacon.md) · [Governance & Roles](governance-and-roles.md) · [User Guide (EN)](user-guide.md) · [用户指南 (中文)](user-guide.zh-CN.md) · [AccountId Spec](account-id-design.md)

Default base URL: `http://127.0.0.1:18880` (override externally with `--public-url`).
HTTP limits: max body **`4 MiB`** (`413 Payload Too Large` on `qtn-core` ACME gateway; `2 MiB` wire / `1 MiB` decoded CBOR on `qtn-validator` / `qtn-gateway` transaction routes), max **64** headers, max **8 KiB** header line, **10 s** I/O timeouts, **128** concurrent connections, **`10,000`** active FIFO `Replay-Nonce`s.

---

## 1. Endpoint Summary (49 Gateway Routes + 7 Simplex Threshold Protocol Routes)

### 1.1 RFC 8555 ACME v2 & RFC 9773 ARI (15 Routes)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/acme/directory` | Public | Directory discovery (`newNonce`, `newAccount`, `newOrder`, `revokeCert`, `keyChange`, `renewalInfo`, `meta.profiles`, `meta.supportedAccountJwsAlgs`) |
| `HEAD` / `GET` | `/acme/new-nonce` | Public | Returns fresh anti-replay `Replay-Nonce` header (`200` for HEAD, `204` for GET) |
| `GET` | `/acme/renewal-info/{certID}` | Public | Dynamic RFC 9773 ARI (`b64url(DER_AKI_keyIdentifier).b64url(minimal_DER_serial_content)` extracted directly from the issued X.509/MTC certificate DER, or serial hex); includes `Retry-After: 21600`. Shifts immediately to `[now, now+1h]` when revoked |
| `POST` | `/acme/new-account` | JWS (`jwk`) | Create or fetch unified account (`ML-DSA-65` or `ES256`). Optional `accountNonce` (base-10 `u128` string, default `"0"`) & `accountId` assertion for vanity IDs; optional `externalAccountBinding` (`HS256`) for Web2 Sponsor billing. `Location: .../acme/acct/{22-b64url}` |
| `POST` | `/acme/key-change` | JWS (`kid`) + inner JWS (`jwk`) | Rotate account key (`ES256 → ML-DSA-65` supported). Optional inner `"pqLock": true` enables irreversible quantum ratchet; optional `"revokeOldChainKey": true` also removes previous credential from on-chain `AccountState` |
| `POST` | `/acme/acct/{id}` | JWS (`kid`) | Fetch account state (`{id}` is the 22-char canonical Base64URL `AccountId`), update `contact`, or set `"status": "deactivated"` (ACME-only; does not freeze on-chain `QTN`) |
| `POST` | `/acme/acct/{id}/orders` | JWS (`kid`) | List order URLs owned by `{id}` |
| `POST` | `/acme/new-order` | JWS (`kid`) | Create order with `identifiers` (`dns`, plus `uri` on `tls-client`/`mtls`/`mtc-track-b`) and optional `profile` (`tls-server`, `shortlived`, `tls-client`, `mtls`, `mtc`, `mtc-track-a`, `mtc-track-b`) |
| `POST` | `/acme/authz/{id}` | JWS (`kid`, POST-as-GET) | Fetch authorization status and challenges (`http-01` + `dns-01`; wildcards `*.domain` expose `dns-01` only) |
| `POST` | `/acme/chall/{id}` | JWS (`kid`) | Trigger dACME validation (`http-01` or `dns-01`) of a **pending** authorization by the 13 devnet attestors; it turns `valid` once `dacme_quorum()` (`9`) of them confirm (the challenge moves to `processing`; network I/O runs outside the gateway lock). An RFC 8659 **CAA** check runs first (`issue` / `issuewild` must permit `quantumtrust.network`, else `403 caa`). In `--loopback-http01` dev mode an optional `{"http01Port": <configured_port>}` is accepted; arbitrary ports return `403` |
| `POST` | `/acme/finalize/{id}` | JWS (`kid`) | Submit `{"csr": "<b64url DER ML-DSA-65 CSR>"}`. Requires every CAA check to be at most **8 h** old (CA/B BR §3.2.2.8). Traditional X.509 profiles (`120 Gas`, `80 Gas` for 7-day `shortlived`) verify fee preflight → threshold `ML-DSA-65` signing → atomic block settlement; IETF PLANTS MTC profiles (`mtc` / `mtc-track-a` 7-day = **`2 Gas`**, `mtc-track-b` 90-day = **`5 Gas`**) settle `AppendMtcLogEntry` + ownership + identity bindings in ONE block, persist durable post-settlement progress (`pending_settled_mtc_orders`, idempotent across restarts without double-charging), and collect `CA + >= 2` external independent Mirror Cosigner signatures (Track A fails closed if mirror quorum is unreachable). Validity is inclusive (`notAfter - notBefore + 1 s = days × 86,400`) |
| `POST` | `/acme/order/{id}` | JWS (`kid`, POST-as-GET) | Fetch order status (owner-only; cross-account returns `403`) |
| `POST` | `/acme/cert/{id}` | JWS (`kid`, POST-as-GET) | Download 3-cert `application/pem-certificate-chain` (or Standalone `id-alg-mtcProof` X.509 PEM + `Link: <.../acme/cert/{id}/landmark>; rel="acme-optional-alternate"` for `profile: "mtc"` / `"mtc-track-b"`; owner-only) |
| `GET` / `POST` | `/acme/cert/{id}/landmark` | Public `GET` or JWS | Poll for the 0-signature Landmark-Relative MTC (`draft-ietf-plants-merkle-tree-certs` §6.4.4): returns `202 Accepted` + `Retry-After` until a Landmark covers the entry index, then `200 OK` PEM |
| `POST` | `/acme/revoke-cert` | JWS (`kid` or cert `jwk`) | Revoke traditional X.509 or IETF PLANTS MTC certificate `{"certificate": "<b64url DER>", "reason": r}` with `r ∈ {0, 1, 3, 4, 5, 9}` (**`0 Gas`**, prepaid at issuance) |

### 1.2 Public PKI, IETF PLANTS MTC / `C2SP mtc-tlog` & Track B Primitives (18 Routes)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/pki/mtc/tree-head` | Public | JSON or `application/cbor` (`?format=cbor` / `Accept`) | Dual-track IETF PLANTS MTC status (`trackA` `log=1..=32768`, `trackB` `log=32769..=65535`, `ctMmbRootHex`, `mirrorCosigners`), or canonical CBOR `MtcDualTrackTreeHeadCbor` (carrying both tracks' log numbers, sizes, roots, and optional `MtcCheckpoint`s) when `?format=cbor` |
| `GET` | `/pki/mtc/{track}/ca.pem` | Public | `application/x-pem-file` | RFC 9925 unsigned MTC CA trust-anchor certificate (`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`, plus non-critical C2SP log-prefix discovery extension `1.3.6.1.4.1.64829.2.2` encoded as ASN.1 `SEQUENCE OF IA5String` `{base_url}/mtc/{track}`) for `track-a` (`56555.1`) or `track-b` (`56555.2`) |
| `GET` | `/pki/mtc/{track}/cosigners.json` | Public | `application/json` | Trusted CA Cosigner, independent Mirror Cosigner public keys, active Landmark subtrees, and **CA-signed revocation & retired-generation feed** (`revokedSerials`, `retiredSerialRanges`, `statusIssuedAtUnix`, `statusExpiresAtUnix`, `statusSignatureHex` over `"QTN-MTC-REVOCATION-STATUS-V3\n\0"`) |
| `POST` | `/pki/mtc/{track}/advance-landmark` | Operator Bearer (`X-QTN-Operator-Token` / `Authorization: Bearer`) | `application/json` | Promotes the next Landmark strictly up to the latest policy-cosigned checkpoint (`403` when `--operator-token` is unset, `401` on invalid token; periodic background scheduler runs automatically every `--mtc-landmark-interval-secs`) |
| `GET` | `/mtc/{track}/{log_no}/{checkpoint,landmarks,consistency,tile/*}` | Public | `text/plain` / `application/octet-stream` / `application/cbor` | Static cacheable `c2sp.org/signed-note` checkpoint (`?format=cbor` returns `MtcCheckpoint` CBOR), `landmarks`, `consistency?old=&new=` / `?start=&end=&new=`, and `C2SP tlog-tiles` (`8,192 B` immutable full tiles `Cache-Control: public, max-age=31536000, immutable`; partial `.p/<W>` tiles & mutable checkpoints/landmarks `Cache-Control: no-store`). QTN MTC cosigner profile uses C2SP **`0x06` `ML-DSA-44` (`2,420 B` signature)** with `SHA-256(name || "\n" || 0x06 || pk)[..4]` 4-byte `key_id` + per-mirror witness timestamps + QTN PEN (`56555`) `oid/1.3.6.1.4.1.56555...` origin/signer lines |
| `GET` | `/pki/root.pem` | Public | `application/x-pem-file` | Root CA X.509v3 PEM (`ML-DSA-65`) |
| `GET` | `/pki/ica.pem` | Public | `application/x-pem-file` | Issuing CA X.509v3 PEM (AIA `caIssuers` target) |
| `GET` | `/pki/crl.pem` | Public | `application/pkix-crl` | Issuing-CA X.509v2 CRL (CDP of leaf certificates). `nextUpdate = thisUpdate + 7 d`; re-signed on every revocation and when fetched after 3.5 d; monotonic `cRLNumber` |
| `GET` | `/pki/root-crl.pem` | Public | `application/pkix-crl` | Root-signed X.509v2 CRL of revoked CA certificates (CDP of the ICA certificate, `https://pki.quantumtrust.network/root-crl.pem`); same refresh policy |
| `GET` | `/pki/consensus-pk` | Public | `application/json` | `43-of-64` 52-bit NTT consensus public key (`ConsensusPublicKey`) |
| `GET` | `/pki/vetkd/keys` | Public | `application/json` | Standalone finalized GLOBAL inclusion proof and `legacyMasterKeyId`. No inferred new-key routes. |
| `GET` | `/pki/vetkd/keys/{keyId}` | Public | `application/json` | Same proof with `mpkCborHex` for the specified lowercase hex K₀. Unknown keys return 404. Unsealed state returns 409. |
| `GET` | `/pki/vetkd/mpk` | Public | `application/json` | Module-MP12 true offline FO-IBE `PQ-vetKD` master public key (`VetKdIbeMasterPublicKeyV3`, `MPK = (rho_A, B)`) |
| `GET` | `/pki/iccsa/credential/{hex_uri}` | Public | `application/json` | Fetch `PqIccsaCredential` (`hex_uri = hex(utf8(identity_uri))`) |
| `GET` | `/pki/status` | Public | `application/json` | Cluster health, 13 P2P node states, WAL status, bundle queue depth, MTC window |
| `POST` | `/pki/iccsa/register` | JWS (`kid`) | `application/jose+json` | Register a Track B `identity_uri` in the on-chain identity registry (`5 Gas`). `scheme://<dns-name>/…` and `did:web:<dns-name>` need a current ACME authorization of the SAME account for that host (a fresh proof also transfers ownership); `qtn://<own AccountId>/…` is account-scoped; `urn:` / other `did:` methods are first-come, owner-only; `dns:` is reserved. Re-binding supersedes (revokes, reason 4) the previous record in the same block |
| `POST` | `/pki/iccsa/rotate` | JWS (`kid`) | `application/jose+json` | Rotate `spki_sha256_hex` for an owned `identity_uri` (`5 Gas`; same rules, old record superseded) |
| `POST` | `/pki/iccsa/revoke` | JWS (`kid`) | `application/jose+json` | Revoke an owned `identity_uri` (**`0 Gas`**, prepaid at registration; rolls MTC head) |
| `POST` | `/pki/vetkd/derive` | JWS (`kid`) | `application/jose+json` | One-round dense-ternary `Z_Q[Y]/(Y^2048 + 1)` Ring-LWE transport-blinded Module-MP12 identity-key extraction (`50 Gas`): each participating replica runs active-secure oblivious `SampleG` (`mp12_mpc.rs`, `sample_g_draws = 1`) and releases a blinded share (`0` STARKs on the optimistic happy path; `58`-query Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` invoked strictly on dispute; `0` client ciphertext STARK; `ciphertext` is optional when extracting reusable `sk_id` across `AccountPrivate` / `VerifiedDomain` / `TimeLock` / `TimeLockUnixSec` scopes). For `"scope": "timelock-utc"` (`chain:<chain_id>\|timelock-utc:<secs>`, default sub-identity `"public"`; strictly gated on finalized `last_block_timestamp_ms < unlock_unix_secs * 1000` returning `425 Too Early` `TIMELOCK_LOCKED`), `"public_tpk": true` deduplicates concurrent requests and write-once archives the `29,568 B` 22-bit packed `PublicTimelockKeyRecord` into `NS_BEACON` |
| `POST` | `/pki/tsa/timestamp` | JWS (`kid`) | `application/jose+json` | Post-Quantum Trusted Timestamp Authority (**`1 Gas`**, `GAS_COST_LIGHT_STATE`): anchors a 32-byte `digest_hex` into `NS_BEACON` (`TimestampAnchorRecord` binding `anchored_height`, exact finalizing block `timestamp_unix_ms`, `fast_beacon`, `latest_strong_beacon`, and submitter `AccountId`) via `SystemOp::AnchorTimestampDigest`, returning an offline-verifiable `V8StateProof` + `BlockFinality` timestamp token. Any authenticated retry returns `200 OK`, `alreadyAnchored: true`, `idempotentRetry: true` and the original `submitter` without a second debit. Snapshot persistence errors return `503` |
| `GET` | `/pki/tsa/timestamp/{digestHex}` | Public | `application/json` | Read-only lookup returning an offline-verifiable timestamp token (`standalone-v8` on `qtn-core`, portable `simplex-mldsa65-v1` via `/rpc/tsa/{digestHex}` on `qtn-gateway`/`qtn-validator`) for any anchored 32-byte `SHA3-256` digest (`404` if not yet anchored) |

### 1.3 Sovereign PoS-BFT Chain Ledger RPC, Randomness Beacon & Metrics (16 Routes)

| Method | Path | Auth | Content-Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/chain/status` | Public | `application/json` | `chainId`, `height`, `smtCtRootHex`, `totalSupplyUqtn`, `cumulativeBurnedUqtn`, `cumulativeSlashedUqtn`, `totalActiveStakeUqtn`, `gas` (`mintRateUqtn`, `nextBlockMintRateUqtn`, `projectedNextWindowRateUqtn`, `reserveRateUqtn`, `currentVoteMedianUqtn`, `projectedNextReserveRateUqtn`, `reserveEpoch`, `nextReserveEpochHeight`, `reserveVoteCount`, `overhangPressureGas`, window capacity metrics, `totalGasSupply`, fixed `costs`), `emission` (smooth exponential base reward, `burnRecycledPerBlockUqtn`, 30d EMA burns, `poolSharesBps`, `treasuryMaxBps`, `insuranceCapBps`), 5 reward `pools` (incl. `insurancePoolCapUqtn`, `validatorPoolUqtn`, `validatorRewardsPendingUqtn` / `validatorRewardsCarryUqtn`, `signerRewardsPendingUqtn` / `signerRewardsCarryUqtn`), `clock` (`mode`, `genesisUnixMs`, `slotMs = 2000`, `currentSlot`, `lastBlockTimestampMs`), `beacon` (`fastBeaconHex`, `latestStrongBeaconHex`, `latestStrongBeaconRound`, `beaconWindowBlocks`, `bufferedSeedsCount`), `consensusPkDigestHex` (pin it for light clients), config |
| `GET` | `/chain/reserve-votes` | Public | `application/json` | Mobile operator app endpoint: active `reserveRateUqtn`, `reserveEpoch`, `nextReserveEpochHeight`, `currentVoteMedianUqtn`, `projectedNextReserveRateUqtn`, `minMintRateUqtn`, `maxMintRateUqtn`, `voteCount`, and `votes: [{ validator, voteUqtn, effectiveStakeUqtn }]` |
| `GET` | `/chain/account/{22-b64url}` | Public | `application/json` | Account balances (`accountId`, `isSystemReserved`, `systemId`), `liquidUqtn`, `lockedBondUqtn`, `delegatedUqtn`, `unbondingUqtn`, `mintedGas`, `receivedGas`, `totalGas`, `txNonce`, `pqLock`, `isL2Signer`, `guardianAccount`, `reserveRateVoteUqtn`, `pendingStakingRewards` (`validatorUqtn`, `signerUqtn`), credentials (with `coseKeyCborHex`), delegations (`validator`, `amountUqtn`) |
| `GET` | `/chain/account/{22-b64url}/proof` | Public | `application/json` | Light-client bundle (`proofFormat: "standalone-v8"`): account CBOR, its `V8StateProof` (`QTN-STATE-V8|ACCT|`) inclusion proof, the latest block's header fields (`stateRootHex`, `blockMmbRootHex`, `ctMmbRootHex`), the `BlockFinality` signature and consensus key (`409` while the account changed after the latest block). Verify with `qtn-cli verify account-proof` |
| `GET` | `/chain/state/proof/{64-hex}` | Public | `application/json` | Generic 32-byte `QTN-STATE-V8|<NS>|` light-client `V8StateProof` (`Inclusion` or `Exclusion`, `proofFormat: "standalone-v8"`) paired with the latest finalized block header fields and `BlockFinality` signature |
| `GET` | `/chain/randomness/latest` | Public | `application/json` | Latest PQ-`drand` randomness beacon bundle (`beaconKind: "latest"`): `fastBeaconHex`, `latestStrongBeaconHex`, `strongBeaconRound`, `height`, `timestampUnixMs`, and offline-verifiable proof (`proofFormat: "standalone-v8"` on `qtn-core`, or portable `"simplex-mldsa65-v1"` with `>= 2f+1` `ML-DSA-65` finality signatures on `qtn-validator`/`qtn-gateway`; returns `503` on archive outage) |
| `GET` | `/chain/randomness/{height}` | Public | `application/json` | Historical per-block `FastBeacon` (`beaconKind: "height"`, `fastBeaconHex`, `timestampUnixMs`, `randaoRevealHex`, `nextRandaoCommitHex`, plus `strongBeaconIncluded: false` on standalone heights `< tip` where no archived GLOBAL state proof exists — never returns an unauthenticated tip strong beacon) |
| `GET` | `/chain/randomness/round/{round}` | Public | `application/json` | Resolved `StrongBeaconRecord` (`beaconKind: "round"`, `strongBeaconHex`, `resolvedHeight`, `resolvedTimestampUnixMs`, `contributorCount`, `minContributors`, `weak`, `thresholdEntropy`, `seedSetRootHex`, `slashedContributors`, `skDigestHex`) with offline-verifiable proof (`standalone-v8` or `simplex-mldsa65-v1`); per-round derivation uses immutable `derive_strong_beacon_round_randomness` and rejects `weak == true` |
| `GET` | `/chain/timelock/utc/{unlock_unix_secs}` | Public | `application/json` or `application/cbor` (`?format=cbor`) | Public UTC timelock decryption key lookup (`chain:<chain_id>\|timelock-utc:<secs>`, default sub-identity `"public"`): returns `425 Too Early` + `Retry-After` strictly while finalized `last_block_timestamp_ms < unlock_unix_secs * 1000`, `404` when unlocked and awaiting first `public_tpk` extraction, `503` on archive failure, and `200 OK` once write-once archived (`Cache-Control: public, max-age=60` + `Vary: Accept` on standalone JSON, `Cache-Control: public, max-age=31536000, immutable` + `Vary: Accept` on `?format=cbor` raw `29,568 B` lattice payload) |
| `GET` | `/chain/blocks?from=H&limit=N` | Public | `application/json` | Paginated `FinalizedBlockSummary` list (`limit <= 200`; includes `timestamp_unix_ms`, `emission_slots`, `gas_refunded`, `aux_root_hex`, `system_ops_root_hex`, `system_op_kinds`) |
| `GET` | `/chain/block/{height}` | Public | `application/json` | Single `FinalizedBlockSummary`, plus `body` (`systemOps`, `gatewayFee`, `txs`, `blockEntropyHex`) while the full block is retained in memory (last 128 blocks) |
| `GET` | `/chain/receipt/{call_id}` | Public | `application/json` | Async post-finality threshold syscall receipt (`VetKdDerived` / `X509CertificateIssued`) |
| `GET` | `/chain/audit/smt` | Public | `application/json` | Full SMT-CT leaf audit listing (status, expiry heights, historical `revocationDateUtc`) |
| `POST` | `/chain/faucet` | Devnet flag | `application/json` | **Disabled by default** (enable with `--enable-faucet` or `--dev`, local only). Creates (mandatory `COSE_Sign1` PoP `pop_hex`, same digest as `RegisterAccount`) or tops up a Passkey account with `add_bond_uqtn` / `add_liquid_uqtn` / optional `add_gas`; never touches credentials of an existing account. Recorded as a `FaucetCredit` system operation in its own block |
| `POST` | `/chain/tx` | `COSE_Sign1` | `application/cbor` **or** `application/json` | Atomically executes a `SignedPasskeyTx`, seals a PoS-BFT block (height = wall-clock slot; `BLOCK_RATE_LIMITED` when bursts run > 300 slots ahead), rolls MTC head on SMT change, persists `state.cbor`. Responds in CBOR if `?format=cbor` or `Accept: application/cbor` |
| `GET` | `/metrics` | Public | `text/plain; version=0.0.4` | Prometheus metrics exposition |

---

## 2. Authentication Formats

### 2.1 ACME JWS (`application/jose+json`)

Flattened JSON Serialization:
```json
{
  "protected": "<base64url JSON>",
  "payload": "<base64url JSON or empty string for POST-as-GET>",
  "signature": "<base64url raw signature>"
}
```
Supported `protected.alg` values:
- **`"ML-DSA-65"`** (IETF **RFC 9964**): `3,309`-byte raw FIPS 204 signature (`ctx = b""`); JWK: `{"kty":"AKP","alg":"ML-DSA-65","pub":"<b64url 1952 B>"}`.
- **`"ES256"`** (RFC 7518): `64`-byte raw IEEE P1363 `(r || s)` NIST P-256 ECDSA signature; JWK: `{"kty":"EC","crv":"P-256","x":"<b64url 32 B>","y":"<b64url 32 B>"}`.

### 2.2 RFC 8555 §7.3.4 External Account Binding (`HS256`)

Inside `POST /acme/new-account` payload:
```json
{
  "termsOfServiceAgreed": true,
  "externalAccountBinding": {
    "protected": "<b64url {\"alg\":\"HS256\",\"kid\":\"<sponsor_kid>\",\"url\":\"<base>/acme/new-account\"}>",
    "payload": "<b64url outer account JWK JSON>",
    "signature": "<b64url HMAC-SHA256(secret, protected + '.' + payload)>"
  }
}
```

### 2.3 On-Chain Passkey `COSE_Sign1` (`cose2`, RFC 9052 / RFC 9964)

`SignedPasskeyTx.signature` is a tagged/untagged RFC 9052 `COSE_Sign1` byte string:
- **Protected header**: `alg = -49` (`ML-DSA-65`, `ctx = b"webauthn-cose-49-mldsa65-rfc9964"`) or `alg = -7` (`ES256`, 64-byte raw `r || s`, RFC 9053).
- **Unprotected/header `kid`**: UTF-8 bytes of `tx.cred_id`.
- **Payload**: 32-byte `SHA3-256` length-prefixed `SignedPasskeyTx::signing_digest()`.
- **External AAD**: `"QTN-COSE-TX-V5|" || u32be(len(chain_id)) || chain_id || sender[16] || u64be(nonce)`.
- **`RegisterAccount` PoP**: Mandatory `COSE_Sign1` signed by `initial_cred` over `SHA3-256("QTN-ACCOUNT-POP-V5|" || hash_str(chain_id) || new_account_id[16] || u128be(derivation_nonce) || hash_str(cred_id) || pq_lock_u8)` with AAD `"QTN-COSE-POP-V5|" || u32be(len(chain_id)) || chain_id || new_account_id[16] || u128be(derivation_nonce)`.

---

## 3. Selected Payload Examples

### `POST /chain/faucet`
```json
{
  "account_id": "<22-char canonical Base64URL AccountId>",
  "derivation_nonce": "0",
  "cred_id": "pq-key-1",
  "alg": "ML-DSA-65",
  "public_key_hex": "<3904-hex 1952B ML-DSA-65 PK>",
  "pq_lock": true,
  "pop_hex": "<hex COSE_Sign1 PoP signed by the new key (mandatory for a new account)>",
  "add_bond_uqtn": 20000000,
  "add_liquid_uqtn": 50000000,
  "add_gas": 0
}
```

### `POST /acme/finalize/{order_id}` Response (excerpt)
```json
{
  "status": "valid",
  "profile": "tls-server",
  "certificate": "http://127.0.0.1:18880/acme/cert/cert-...",
  "qtnSerialHex": "0001000000000000",
  "qtnAriCertId": "<b64url AKI>.<b64url serial>",
  "qtnMtcWindowId": 2,
  "qtnFeeReceipt": {
    "payer_account": "<22-char canonical Base64URL AccountId>",
    "sponsored": false,
    "sponsor_id": null,
    "gas_consumed": 120,
    "gas_minted": 0,
    "gas_mint_rate_uqtn": 10000,
    "total_burned_uqtn": 0,
    "block_height": 3
  }
}
```

### `POST /pki/iccsa/register` / `rotate` & `revoke` (JWS inner payload)
```json
{ "identity_uri": "agent://planner.dmsg.net/core", "spki_sha256_hex": "<64-hex>" }
{ "identity_uri": "agent://planner.dmsg.net/core", "reason_code": 1 }
```
`agent://planner.dmsg.net/core` is a DNS-authority identity: the same ACME account must hold a valid
authorization for `planner.dmsg.net`. Opaque names such as `urn:dmsg:alice` need no DNS proof
but stay owned by their first registrant (revocation keeps ownership).

### Multi-host account, certificate and state proofs

On `qtn-validator`, `GET /rpc/account/{id}/proof`, `/rpc/cert/{smt_key_hex}/proof` and `/rpc/state/proof/{state_key_hex}` authenticate the current QMDB value or its absence. Use the same paths under `/chain` on `qtn-gateway`. The standalone gateway retains its V8 JSON contract.

Request `Accept: application/cbor` or `?format=cbor` for `SimplexStateProofCbor`. A covering `?known_landmark=<id>` selects a locally verified landmark. Otherwise the node prefers a covering STARK and falls back to a quorum certificate. With `omit_pks=1`, supply the sorted validator roster locally. The size of a complete response also depends on the QMDB path and value. If the finalized header cannot be matched to the committed state, the server returns HTTP 503.

| CBOR key | Value | JSON equivalent |
| --- | --- | --- |
| 1 | Requested 32-byte state key | `state_key_hex` |
| 2 | CBOR-encoded `QtnVerifiableStateProof` in a byte string | `verifiable_proof_cbor_hex` |
| 3 | `SimplexHeader` | `simplexHeaderCborHex` |
| 4 | `SimplexProofAuthCbor` | `simplexAuthCborHex` |

JSON retains `proof_format = qmdb-current-v8`. Its `proofFormat` selects `simplex-landmark`, `simplex-stark` or `simplex-mldsa65`. Decode it with `SimplexStateProofCbor::from_json`. For both encodings, pass the independently derived state key and locally pinned trust to `QtnVerifiableStateProof::verify_portable` in `qtn-node`. For clients without Commonware, call `env.verify(&key, &trust, verify_qmdb_verifiable_state_proof_cbor)` in `qtn_core::light_client`. The result contains the authenticated value (`None` for exclusion), the finality anchor digest and the pin status. The CLI command `verify account-proof` accepts either encoding and derives the account key from `--id`. Offline inclusion can also recover the ID from the authenticated account record.

For Simplex state proofs and for beacon and TSA CBOR verification, missing pins produce `SIMPLEX_PROOF_UNPINNED`. Diagnostics may explicitly set `allow_unpinned`. This never overrides a mismatched pin. Transaction verification requires pinned trust.

### Beacon, timestamp and UTC key proofs

Multi-host `/rpc/status` and its `/chain/status` proxy expose `clock_jump_events_total`, `last_clock_drift_ms` and `proposal_lag_warnings_total`. The first two describe host-wide clock jumps and the absolute size of the last one. The third counts live proposals more than 60 seconds late. The standalone `clock` object exposes `clockJumpEventsTotal` and `lastClockDriftMs`.

`/rpc/randomness/latest` and locked `425` replies use `Cache-Control: no-store`. Successful historical height, settled round, anchored digest and unlocked timelock replies use `Cache-Control: public, max-age=31536000, immutable` with `Vary: Accept`. The gateway preserves the policy for JSON and CBOR. A cached proof authenticates a finalized observation, so its proof height can precede the current tip.

`SimplexTsaProofCbor` uses keys 1 (version), 2 (digest), 3 (original submitter), 4 (finalized header), 5 (ordinal), 7 (inclusion path) and 8 (finality authentication). Exactly one of key 6 (`CanonicalTxEntry`) or 9 (`CanonicalSysOpEntry`) selects the transaction or system-operation subtree. JSON uses `tsaTxOrdinal`, `tsaTxEntryCborHex` and `tsaTxInclusionProofHex` or the corresponding `tsaSysOp` fields. `TimestampAnchorRecord` key 7 optionally records the source (`Tx` or `SysOp`, ordinal at key 1). The signed `AnchorTimestampDigest` transaction still rejects a second anchor.

A signed `SubmitBeaconSeed` costs 50 Gas. The signing digest feeds discriminator `0x24`, big-endian round and SHA3-256 of canonical ciphertext CBOR after the normal transaction prefix. The compact payload uses keys 83 and 84 for round and digest. The detached transaction witness carries the ciphertext at key 5. Proposer submissions are free. Their canonical system entry uses keys 5–7 for round, account and digest, and the `BeaconSeed` witness uses key 4. `ArchivePublicTimelockKey` stays in `CanonicalSysOpEntry::Standard`, including its packed key bytes. Its witness is `None`. `StoredCanonicalBlock` uses optional key 9 for `GatewayFeeRecord`. Its digest supplies the single transaction leaf for a standalone fee block with no user transactions.

`BBUF` records use keys 1–3 for round, contributor and committed height, key 5 for the ciphertext digest and optional key 4 for the live ciphertext in standalone snapshots. QMDB stores the commitment. `NS_BEACON` stores one `DacmeCheckpoint` per 32-height interval under `DACME|` followed by the big-endian 64-bit interval index `height / 32`. Variant field 4 holds the checkpoint with keys 1 (first finalized height), 2 (fast beacon), 3 (strong beacon) and 4 (sorted candidate IDs). Nodes retain the entire interval containing the oldest still-valid height, up to 451 intervals for a 14,400-block lifetime. A sampled name must use one signed `issued_at_height`. Sample at most `max(13, bft_quorum(n) + 4)` IDs from its checkpoint roster of size `n`. Current keys and the full current roster determine valid signatures and the required quorum.

### MTC checkpoint publication and discovery

`POST /rpc/mtc/{track}/publish-checkpoint?landmark=1` accepts a CBOR `MtcCheckpoint` with signed-note metadata. The operator pins each track independently using `qtn-validator --mtc-trust FILE`. The JSON file contains `track` (`track-a` or `track-b`), `caDerHex` and `mirrorCosigners`. Each mirror specifies `cosignerIdRelOidHex`, `operatorOrg`, `publicKeyHex` and `alg` (`ML-DSA-44` or `ML-DSA-65`). An unconfigured track returns `MTC_COSIGNERS_NOT_PINNED`. Publication and promotion require the CA and at least two distinct authenticated mirror organizations on Track A or one on Track B. The full checkpoint and each nonempty covering subtree meet this quorum independently, with strictly increasing signer IDs per group. Full-tree witness times must fall within 300 seconds of the CA timestamp. The coverage follows the previous and current tree sizes. Covering signatures use timestamp zero and empty ranges carry no signatures. Checkpoint reads negotiate signed-note text or CBOR through the edge. Only immutable sealed tiles receive long-lived caching.

### `GET /chain/account/{id}/proof` (excerpt)
```json
{
  "accountId": "<22-char AccountId>",
  "accountCborHex": "<canonical CBOR AccountState>",
  "accountStateKeyHex": "<64-hex Sha256(QTN-STATE-V8|ACCT| || id)>",
  "v8StateProofCborHex": "<CBOR V8StateProof>",
  "block": {
    "chainId": "qtn-sovereign-devnet-5", "height": 1234, "timestampUnixMs": 1796000000000,
    "prevBlockHashHex": "…", "smtCtRootHex": "…", "stateRootHex": "…",
    "blockMmbRootHex": "…", "ctMmbRootHex": "…", "auxRootHex": "…",
    "txMerkleRootHex": "…", "pendingSyscallsRootHex": "…", "receiptsRootHex": "…",
    "totalSupplyUqtn": 0, "cumulativeBurnedUqtn": 0, "totalGasSupply": 0,
    "gasMintRateUqtn": 10000, "reserveRateUqtn": 10000, "gasRefunded": 0, "emissionSlots": 1,
    "systemOpsRootHex": "…", "blockEntropyHex": "…", "blockStateRootHex": "…"
  },
  "finalitySignatureCborHex": "<CBOR ConsensusBlockSignature, purpose 1>",
  "consensusPublicKeyCborHex": "<CBOR ConsensusPublicKey>",
  "consensusPkDigestHex": "<64-hex>"
}
```
Verification: encode `encode_acct_value(account)` under `acct_state_key(&id)` → verify
`V8StateProof` against `stateRootHex` → recompute `QTN-BLOCK-STATE-ROOT-V8|` from the block
fields (committing `stateRootHex`, `blockMmbRootHex`, `ctMmbRootHex`) → verify `BlockFinality`
signature over `(height, blockStateRootHex)`. Without a pinned `consensusPkDigestHex` the key is
trusted on first use.

---

## 4. CBOR / COSE Wire Format Schema (CDDL, RFC 8610)

```cddl
; Passkey COSE_Key (RFC 9052 / RFC 9964, encoded via cose2::Key)
qtn-cose-key-mldsa65 = {
  1 => 7,               ; kty: AKP (Algorithm Key Pair, RFC 9964)
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -49,             ; alg: ML-DSA-65
  -1 => bstr .size 1952 ; pub: raw FIPS 204 public key
}

qtn-cose-key-es256 = {
  1 => 2,               ; kty: EC2
  2 => bstr,            ; kid: UTF-8 cred_id
  3 => -7,              ; alg: ES256 (NIST P-256)
  -1 => 1,              ; crv: P-256
  -2 => bstr .size 32,  ; x coordinate
  -3 => bstr .size 32   ; y coordinate
}

; P2P Replica TCP RPC Frame (4-byte big-endian length prefix + RFC 8949 integer-keyed CBOR)
; ThresholdSigShare (WireSigShareBundle) and DisputedSlotMask (WireSlotMaskOpening) responses carry mandatory
; ML-DSA-65 COSE_Sign1 replica signatures bound to "QTN-SIG-SHARE-V1|" and "QTN-SLOT-MASK-V1|" AADs.
; WireSigShareBundle's signed digest also covers keys 6 (slots_w1_digest), 7 (slots_nonce_commitment),
; and 8 (slots_nonce_manifest_digest — quorum-wide offline {node_id -> Y_i} + w1 commitment);
; OpenSigningDispute only accepts the w1, per-signer Y_i, and offline manifest digest agreed by every disputed signer.
p2p-rpc-envelope = {
  1 => uint,            ; rpc_nonce
  2 => bstr             ; cose_sign1_bytes: COSE_Sign1(alg = -49, aad = "QTN-P2P-COSE-V3|" || u64be(rpc_nonce), payload = CBOR(P2pRpcRequest))
}

; SignedPasskeyTx (POST /chain/tx, Content-Type: application/cbor)
signed-passkey-tx = {
  1 => tstr,            ; chain_id
  2 => bstr .size 16,   ; sender (AccountId)
  3 => tstr,            ; cred_id
  4 => uint,            ; nonce
  5 => any,             ; payload (SystemPrimitivePayload, struct-variant fields use integer keys 1..=94: BurnQtnForGas 30..=32, TransferGas 12 & 33, SetReserveGasRateVote 34, shortlived 35, dacme_attestations 29, committee/reshare/dispute/protocol-21 keys 36..=73; DeriveVetKdIdentityKey uses key 80 = VetKdIdentityScope, key 81 = sub_identity, key 18 = PqTransportPublicKey, and key 29 = optional dacme_attestations with signing-preimage discriminator 0x23; CallAppVaultDerive uses keys 16..=18; CallTimelockDerive uses keys 17..=19; RegisterMtcCert uses key 82 = optional DER SubjectPublicKeyInfo spki_der; SubmitBeaconSeed uses keys 83 and 17 (50 Gas); AnchorTimestampDigest uses key 91 = 32-byte digest (1 Gas, discriminator 0x29); ClaimUnbonded & ClaimStakingRewards are unit variants)
  6 => bstr             ; signature (COSE_Sign1 bytes)
}

; TrustAnchorId, MtcCheckpoint & Dual-Track Tree Head (GET /pki/mtc/tree-head?format=cbor & /mtc/{track}/{log_no}/checkpoint?format=cbor)
trust-anchor-id = {
  1 => bstr             ; DER RELATIVE-OID content octets (1..=32 B, e.g. <PEN>.1 / <PEN>.2)
}
mtc-aligned-subtree = {
  1 => uint,            ; start
  2 => uint,            ; end
  3 => bstr .size 32    ; subtree_hash (RFC 9162 SHA-256 MTH)
}
mtc-cosignature = {
  1 => trust-anchor-id, ; cosigner_id
  2 => bstr             ; signature (raw ML-DSA-65 3,309 B or ML-DSA-44 2,420 B over CosignedSubtree "subtree/v1\n\0")
}
mtc-checkpoint = {
  1 => trust-anchor-id, ; ca_id
  2 => uint,            ; log_number (Track A: 1..=32768, Track B: 32769..=65535)
  3 => uint,            ; timestamp_unix
  4 => uint,            ; prev_tree_size
  5 => uint,            ; tree_size
  6 => bstr .size 32,   ; root_hash
  7 => mtc-aligned-subtree, ; left_covering
  8 => mtc-aligned-subtree, ; right_covering
  9 => [ * mtc-cosignature ],  ; checkpoint_signatures
  10 => [ * mtc-cosignature ], ; left_subtree_signatures
  11 => [ * mtc-cosignature ]  ; right_subtree_signatures
}
mtc-dual-track-tree-head = {
  1 => uint,            ; mtc_window_id
  2 => bstr .size 32,   ; ct_mmb_root (QTN-MTC-DUAL-TRACK-ROOT-V3|)
  3 => uint,            ; track_a_log_number
  4 => uint,            ; track_a_tree_size
  5 => bstr .size 32,   ; track_a_root_hash
  ? 6 => mtc-checkpoint,; track_a_checkpoint (omitted when None)
  7 => uint,            ; track_b_log_number
  8 => uint,            ; track_b_tree_size
  9 => bstr .size 32,   ; track_b_root_hash
  ? 10 => mtc-checkpoint; track_b_checkpoint (omitted when None)
}

; Persistent Devnet Keystore (<data-dir>/devnet_keys.cbor, DevnetKeystoreRepr, 0600, atomic write)
devnet-keys-file = {
  1 => uint,            ; schema_version (resets to 1 at public testnet genesis)
  2 => tstr,            ; warning
  3 => bstr .size 32,   ; genesis_seed (all genesis keys are derived from domain-separated sub-seeds)
  ? 4 => bstr,          ; root_cert_der (genesis Root CA certificate, persisted after the ceremony)
  ? 5 => bstr           ; ica_cert_der (genesis Issuing CA certificate)
}

; Unified state proof (GET /chain/account/{id}/proof & GET /chain/state/proof/{key_hex},
; V8StateProof in crates/qtn-core/src/state_delta.rs; root commits leaf_count via QTN-STATE-ROOT-V8|)
state-merkle-step = {
  1 => bstr .size 32,   ; sibling
  2 => bool             ; sibling_is_left
}
state-leaf-merkle-path = {
  1 => bstr .size 32,   ; state_key = Sha256("QTN-STATE-V8|<NS>|" || canonical_id)
  2 => bstr,            ; encoded_value (tagged preimage-checked CBOR)
  3 => uint,            ; leaf_index
  4 => uint,            ; leaf_count
  ? 5 => [ * state-merkle-step ] ; steps
}

; Gateway system operation (FinalizedPublicBlock.system_ops, ChainLedgerSnapshot key 27).
; Externally tagged by variant name; a key reused across variants always names the same field.
system-op = { "FaucetCredit": { 1 => account, ? 2 => faucet-opening, 3 => uint, 4 => uint, 5 => uint } }
          / { "RegisterAccount": { 1 => account, 3 => uint, 4 => uint, 6 => credential, 7 => bstr .size 16, 8 => bool } }
          / { "SeedSponsorAccount": { 1 => account, 3 => uint, 4 => uint, 6 => credential, 8 => bool } }
          / { "MintGasByBurn": { 9 => account, 10 => account, 11 => uint, 12 => uint } }
          / { "UpsertCertRecord": { 13 => bstr .size 32, 15 => uint, 14 => ct-cert-record } }
          / { "RevokeCertRecord": { 13 => bstr .size 32, 15 => uint, 16 => uint, 17 => tstr } }
          / { "SetCertOwner": { 18 => bstr, 19 => account } }
          / { "BindIdentity": { 13 => bstr .size 32, 15 => uint, 19 => account, 20 => tstr } }
          / { "SupersedeIdentity": { 15 => uint, 17 => tstr, 20 => tstr } }
          / { "RotateCredential": { 1 => account, 21 => int, 22 => bstr, 23 => bool, ? 24 => tstr } }
          / { "AppendMtcLogEntry": { 28 => mtc-track, 29 => uint, 30 => uint, 31 => bstr, 13 => bstr .size 32, 15 => uint, 14 => ct-cert-record, 19 => account } }
          / { "SlashValidator": { 1 => account, 25 => uint } }
          / { "Threshold": { 26 => threshold-command } }
          / { "EnqueueGatewayOrder": { 27 => gateway-order } }
          / { "SubmitBeaconSeed": { 32 => uint, 1 => account, 33 => vetkd-ibe-ciphertext } }
          / { "AnchorTimestampDigest": { 34 => bstr .size 32, 15 => uint, 35 => uint, 19 => account } }
          / { "ArchivePublicTimelockKey": { 36 => uint, 15 => uint, 35 => uint, 37 => bstr } }
account = bstr .size 16
faucet-opening = { 1 => credential, 2 => bstr .size 16, 3 => bool, 4 => bstr }  ; 2 = u128 nonce, 4 = COSE_Sign1 PoP

; Persistent Devnet Snapshot (<data-dir>/state.cbor, GatewaySnapshotRepr in crates/qtn-core/src/stable_codec.rs)
; Uses integer CBOR map keys (1..=24; keys 9 and 10 are retired since the identity registry moved
; on-chain; key 20 = last_crl_number, key 21 = crl_this_update_unix, key 22 = issued_mtc_certs,
; key 23 = mtc_last_landmark_unix, key 24 = pending_settled_mtc_orders), raw bstr (ByteBuf / ByteArray<N>)
; for all binary/hash/sig fields, leaf-only X.509 DER for issued certificates (key 16; single-cert PEM preserved for MTCs),
; Module-MP12 / KoalaBear schemas (schema_version resets to 1 at public testnet genesis), omitted zero/empty defaults,
; AccountStateRepr keys 1..=17 (is_l2_signer = 14, unbond_unlock_unix_ms = 15, randao_nonce = 16, randao_commit = 17), AcmeAuthzRepr key 12 = caa_checked_unix,
; GasRateStateRepr keys 1..=8 (reserve_epoch = 6, reserve_rate_uqtn = 7, window_open_height = 8),
; ServiceStakedPosSeal keys 1..=7 (randao_reveal = 6, next_randao_commit = 7),
; QtnSimplexBlock keys 1..=23 (randao_reveal = 14, next_randao_commit = 15, latest_strong_beacon = 16, latest_strong_beacon_round = 17, settled_strong_beacon = 18, chain_id = 19, header = 20, canonical_sys_ops = 21, canonical_txs = 22, detached_witnesses = 23),
; VetKdIdentityScope variants: AccountPrivate { 1 => account }, VerifiedDomain { 2 => tstr }, TimeLock { 3 => uint }, TimeLockUnixSec { 4 => uint }, BeaconRound { 5 => uint } (reserved for consensus StrongBeacon),
; FinalizedBlockSummaryRepr keys 1..=35 (key 5 = state_root, key 6 = block_mmb_root,
; key 7 = block_state_root, 28 = timestamp_unix_ms, 29 = gas_refunded, 30 = emission_slots,
; 31 = ct_mmb_root, 32 = system_ops_root, 33 = system_op_kinds, 34 = randao_reveal, 35 = next_randao_commit), and ChainLedgerSnapshotRepr keys 1..=46
; (pending_syscalls = 15, total_gas_supply = 16, cumulative_gas_minted = 17,
; cumulative_gas_consumed = 18, gas_rate = 19, emission_ema = 20, reserve_rate_votes = 21,
; cumulative_gas_refunded = 22, identity_registry = 23, clock_genesis_unix_ms = 24,
; last_block_timestamp_ms = 25, staking_rewards = 26, pending_system_ops = 27,
; used_dacme_attestations = 28, l2_signers = 29 (L2SignerRegistration keys 1..=7, key_lock_until_height = 7),
; committee_epochs = 30
; (CommitteeEpochState keys 1..=10: pairwise_seed_commitments = 8, active_signing_disputes = 9, transport_keys = 10;
; SigningDisputeSession keys 1..=14, signer_accounts = 13, signer_auth_pks = 14),
; processed_fraud_proofs = 31, threshold_accounting = 32, threshold_history = 33,
; genesis_unix_ms = 34, fast_beacon = 35, latest_strong_beacon = 36, latest_strong_beacon_round = 37,
; beacon_window_blocks = 38, beacon_buffer = 39, beacon_entries = 40,
; beacon_l1_validators = 41, beacon_window_slots = 42, active_beacon_round_start_height = 43, active_beacon_round_start_slot = 44, header_log_peaks = 45, header_log_tree_size = 46).
; SystemPrimitivePayload keys 57..=64 cover online signing dispute transactions:
; OpenSigningDispute (57..=61), RespondSigningDispute (62..=64), FinalizeSigningDispute;
; SubmitBeaconSeed uses keys 83 (beacon_round) and 17 (ciphertext); ReplenishVetKdPerturbationPool uses 84..=87;
; ChallengeDeliveredVetKd (88), SubmitVetKdDisputeProof (88..=90), FinalizeVetKdChallenge (88, optional 92 refund_proof), AnchorTimestampDigest (91).
; Multi-host qtn-validator RPC exposes GET /health, GET /rpc/status, GET /rpc/finalized,
; GET /rpc/validators (/chain/validators), GET /rpc/tlog/{checkpoint,landmarks,tile/*} (/chain/tlog/*),
; GET /rpc/account/{id}, GET /rpc/account/{id}/proof, GET /rpc/cert/{smt_key_hex}/proof,
; GET /rpc/state/proof/{state_key_hex}, GET /rpc/randomness/{latest,{height},round/{round}},
; /chain/tlog/landmarks returns the most recent eight records by default, in ascending ID order.
; To page through history start with ?after=0 and repeat with the last ID until an empty page.
; Each page has at most eight records in either JSON or CBOR.
; GET /rpc/timelock/utc/{unlock_unix_secs}, GET /rpc/tsa/{digest_hex}, GET /rpc/tx/{height}/{ordinal}/proof,
; GET /rpc/threshold/pending, POST /rpc/mtc/{track}/publish-checkpoint, GET /rpc/mmb/block/{leaf_idx}/proof,
; GET /rpc/mmb/ct/{track}/{leaf_idx}/proof (AnchoredMtcInclusionProof), GET /rpc/mtc/{track}/{log_no}/*,
; GET /rpc/block/{height}, POST /rpc/tx, and POST /rpc/tx/batch (<= 64 txs, lock-free Rayon parallel auth)
; (account, certificate, state, randomness, TSA and transaction proofs support JSON
; and binary `Accept: application/cbor` (`?known_landmark=<id>`, `?omit_pks=1`), producing 3-tier offline proofs:
; 0-signature `< 1 KB` `SimplexProofAuthCbor::Landmark`, 58-query `SimplexProofAuthCbor::Stark`, or `SimplexProofAuthCbor::Mldsa65`,
; QMDB inclusion and exclusion verification uses qtn-node or an equivalent callback);
; stateless qtn-gateway proxies /chain/{status,finalized,validators,tlog/*,account/*,cert/*,state/proof/*,randomness/*,timelock/*,tsa/*,tx/*/proof,mmb/*,block/*,tx,tx/batch},
; /pki/tsa/timestamp/{digest_hex}, and /mtc/{track}/{log_no}/* over a persistent HTTP/1.1 Keep-Alive connection pool
; (`UpstreamKeepAlivePool`) with sender-hashed `(primary, backup)` dual-delivery on `POST /chain/tx` & `POST /chain/tx/batch`
; (validator participant indices resolved via `/rpc/validators` + each upstream's `/rpc/status` `validator_pk_hex`).
; GET /rpc/block/{height} serves any finalized height (the latest 512 from memory, older ones
; from the validator's zstd-compressed ColdCanonicalArchive + PrunableAuthArchive); certificate_hex finalizes certified_digest_hex.
; Validator-to-validator P2P channels: CH_BACKFILL (3) carries AnnounceBlock, RequestBlock, RequestFinalized, FinalizedBatch
; (hot certified or cold LandmarkAnchored), and AnnounceCompactProposal (~1.35 KB slice-referenced proposal);
; CH_MEMPOOL_BATCH (9) carries primary 50 ms / backup 250 ms silent-dedup MicroBatch dissemination;
; CH_LANDMARK_WOTS (10) carries LandmarkWotsShare and 58-query FinalityAggregateAir StarkReady broadcasts.
; Optional signed PublicGenesis key 10 is [epoch: uint, validator_roots: [1* bstr .size 32]] in validator PK order.
; With key 10 the Genesis hash covers [original_body, landmark_wots]. Omitting it preserves the original hash.
; A validator checks its local WOTS root before starting the actor. Quorum certificates cover other epochs.
; dACME attestations in a user transaction must be ordered strictly by (domain, validator_id) and all belong to the active roster.
```

---

## 5. Standard Error Codes (`application/problem+json`)

| HTTP | `type` | Common Cause |
| :---: | :--- | :--- |
| `400` | `urn:ietf:params:acme:error:badNonce` | Missing, expired, or replayed `Replay-Nonce` |
| `400` | `urn:ietf:params:acme:error:badSignatureAlgorithm` | Unsupported `alg` or `alg`/JWK mismatch |
| `400` | `urn:ietf:params:acme:error:invalidProfile` | Profile not in `{tls-server, shortlived, tls-client, mtls, mtc, mtc-track-a, mtc-track-b}` |
| `400` | `urn:ietf:params:acme:error:rejectedIdentifier` | Invalid DNS/URI SAN, or wildcard requested without `--dns-resolver` |
| `400` | `urn:ietf:params:acme:error:badRevocationReason` | Non-integer, negative, or non-subscriber revocation reason (allowed: `{0, 1, 3, 4, 5, 9}`) |
| `400` | `urn:ietf:params:acme:error:alreadyRevoked` | Certificate or `PQ-ICCSA` URI already revoked |
| `403` | `urn:ietf:params:acme:error:badCSR` | Invalid `ML-DSA-65` PoP, mismatched SANs/CN, or forbidden email/URI SAN |
| `403` | `urn:ietf:params:acme:error:unauthorized` | Invalid signature, cross-account access, SSRF port override, `pq_lock` rejection, forged cert revocation, invalid `PQ-vetKD` ZK proof, invalid EAB, `INSUFFICIENT_GAS`, `INSUFFICIENT_MINTED_GAS`, `GAS_WINDOW_MINT_CAP_EXCEEDED`, `INSUFFICIENT_LIQUID_QTN`, `INVALID_RESERVE_RATE_VOTE`, or `INSUFFICIENT_VALIDATOR_STAKE` |
| `403` | `urn:ietf:params:acme:error:caa` | RFC 8659 CAA forbids `quantumtrust.network`, or the CAA check is older than 8 h at finalize |
| `403` | `urn:ietf:params:acme:error:unauthorized` | Identity registry: `IDENTITY_DNS_PROOF_REQUIRED`, `IDENTITY_OWNED_BY_ANOTHER_ACCOUNT`, `IDENTITY_ACCOUNT_SCOPE_MISMATCH`, `INVALID_IDENTITY_URI` |
| `409` | `urn:ietf:params:acme:error:conflict` | `keyChange` target key already belongs to another account |
| `425` | `urn:ietf:params:acme:error:rejectedIdentifier` | `TIMELOCK_LOCKED` (`unlock_unix_secs` has not yet been reached by finalized BFT wall-clock `last_block_timestamp_ms`; includes `Retry-After`) |
| `429` | `urn:ietf:params:acme:error:rateLimited` | `BLOCK_RATE_LIMITED` (block production > 300 slots ahead of the wall clock) or `SYSTEM_OP_BACKLOG` |
| `413` | `urn:ietf:params:acme:error:malformed` | HTTP body exceeds `4 MiB` on `qtn-core` ACME gateway (`2 MiB` wire / `1 MiB` CBOR on `qtn-validator`) |
| `503` | *(empty body)* | Concurrency limit (`128` active connections) exceeded |

Chain transaction errors (`POST /chain/tx`, JSON `{"error": …}`) use stable prefixes, e.g.
`NO_STAKING_REWARDS`, `REWARD_POOL_INSOLVENT`, `QUANTUM_RATCHET_REJECTED`, `DACME_QUORUM_REQUIRED`,
`UNBOND_COOLDOWN_ACTIVE`, `INVALID_REVOCATION_REASON`, `INVALID_REVOCATION_TIME`,
`BLOCK_RATE_LIMITED`, `ACCOUNT_ID_SYSTEM_RESERVED`, `INVALID_ML_KEM_768_EK`,
`INVALID_DEAL_PROOF`, `INVALID_ACC_PROOF`, `SELFTEST_SIG_REJECTED`,
`SIGNING_DISPUTE_REJECTED`, `INVALID_SIGN_DISPUTE_PROOF`, `FRAUD_EVIDENCE_REJECTED`,
`DUPLICATE_FRAUD_PROOF`, `L2_SIGNER_KEYS_LOCKED`,
`INVALID_RANDAO_REVEAL`, `TIMELOCK_LOCKED`, `VETKD_RESERVED_BEACON_SCOPE`, `TSA_DIGEST_ALREADY_ANCHORED`,
`NO_BLIND_SIGN`, `VAULT_AUTH_FAILED`, `NONCE_REUSE_ABORT`.

## 6. Simplex Threshold Protocol

The routes below belong to `qtn-gateway` and `qtn-validator`. See [implementation status](threshold-protocol-21.md). The simulator has its own `/chain/receipt/{call_id}` endpoint.

| Method | Gateway | Validator | Result |
| --- | --- | --- | --- |
| POST | `/chain/threshold/order` | `/rpc/threshold/order` | Canonical CBOR `GatewayOrder` with signed request and optional payer transaction |
| POST | `/chain/threshold` | `/rpc/threshold` | Canonical CBOR `Command` with the current call ID and authenticated action |
| GET | `/chain/threshold/{call_id}` | `/rpc/threshold/{call_id}` | JSON `type` equal to `receipt` or `pending`, `call_id` and anchored Current inclusion proof |
| GET | `/chain/threshold/finality/{height}` | `/rpc/threshold/finality/{height}` | CBOR `FinalityPacket` for a retained finalized block. Returns 404 outside the local window |
| POST | Direct to validator | `/rpc/threshold/head` | Raw 32-byte challenge followed by a 32-byte action digest. Returns canonical CBOR `HeadReport` |
| GET | Direct to validator | `/rpc/threshold/proofs/{slot}/0/{anchor}` | Current proofs for the immutable batch and its historical roster. The anchor is a hex-encoded 32-byte history record ID |
| GET | Direct to validator | `/rpc/threshold/pending` | Finalized scheduler hints including height, `vetkd_epoch`, `vetkd_capacity`, `vetkd_threshold`, `vetkd_epoch_remaining_slots` and `pending_orders` |
| GET | Direct to validator | `/rpc/threshold/proofs/{slot}/{call_id}` | Canonical CBOR `ProofBundle` at a single Current root. Use ID 0 before a test grant. Missing material, excessive size or a path longer than 32 blocks returns 503 |

Admission returns HTTP 202 with `accepted` and `deduplicated`. It supplies no execution authority. A malformed or ineligible submission returns 400 and a JSON `error`. Raw threshold commands and orders are limited to 1 MiB. Transaction requests allow 2 MiB on the wire and 1 MiB of decoded CBOR. Oversized bodies return 413. Other validator requests default to 512 KiB. Status can return 404 for a call absent from Current, or 503 when a proof is unavailable. Absence gives no authority to retry with old signing material.

Verify `verifiable_proof_cbor_hex` at `state_root_hex` for the derived `SYSCALL` or `RECEIPT` key. Match the ledger header against the complete Simplex block and verify the certificate. If `certified_digest_hex` names a descendant, fetch each intervening block. An authenticated older result does not authorize a current signing step.

A caller may have one pending Simplex vetKD request. On expiry or failure the payer receives `50 − max(5, 10 × finalized_attempts)` as `received_gas` for orders admitted under the reservation policy. Earlier orders and chains without the policy retain the original zero-attempt refund of 50. Successful derivation consumes 50 Gas. Master usage is irreversible.

Relay identity confers no authority. Each action carries its own signatures. All selected participants sign `LockSelection` over the batch, selected headers, ordered participant IDs and ready root. An eligible receipt may replace a queued close. State changes during admission require revalidation. Newer revocations remain effective immediately while the next signed list is prepared.

`RequestThresholdX509Cert` signs a length-prefixed canonical CBOR tuple of profile, URI list and email list after the `0x09` payload discriminator and before the original fields. Server-only TLS requires DNS and forbids URI SANs. For URI-only client TLS the first URI is the case-sensitive CN. The request CN can be empty or equal to that URI. DNS SANs accept a single leftmost wildcard label. Signed-genesis MTC registration checks the same eight-hour CAA window. Dual mTLS requires DNS. Each distinct DNS name, including a URI authority, requires its own proof. Mailbox authorization is unavailable, so the email list must be empty. Signers require inclusion or exclusion proofs at each `IDENT` key.

Only `AuthorizeCommitteeSelfTest` may use command ID zero. The ledger assigns the test an ordinary positive call ID. Signed genesis blocks general use of each key slot until it has a successful receipt. The error is `COMMITTEE_SELF_TEST_REQUIRED`. A rotation test references the frozen target, and `ActivateResharedEpoch.test_msg_sig` carries the 32-byte receipt digest. A test consumes no user Gas. Each authorized vetKD attempt, including tests, consumes one master use.

### 6.1 CBOR fields

```cddl
id32 = bstr .size 32
votes = {* uint => bstr}
headers = {* uint => id32}
order-context = {1 => 21, 2 => tstr, 3 => 1..3, 4 => id32, 5 => uint,
                 6 => uint, 7 => uint, 8 => id32}
attempt-context = {1 => order-context, 2 => uint, 3 => id32,
                   4 => uint, 5 => id32, 6 => 21}
batch-context = {1 => attempt-context, 2 => uint, 3 => id32, 4 => uint,
                 5 => [1*6 uint], 6 => id32}
manifest = {1 => uint, 2 => [+ uint], 3 => uint, 4 => id32,
            5 => id32, 6 => id32}
delivery-ready = {1 => headers, 2 => bstr}
signing-decision = {1 => batch-context, 2 => [+ uint], 3 => [+ uint],
                    4 => headers, 5 => id32, 6 => id32}
vetkd-decision = {1 => attempt-context, 2 => uint, 3 => [9*9 uint],
                  4 => id32, 5 => uint}
signing-receipt = {1 => 0..15, 2 => id32, 3 => votes, 4 => bstr .size 3309,
                   5 => votes}
head-report = {1 => tstr, 2 => uint, 3 => id32, 4 => id32, 5 => id32,
               6 => bstr .size 1952, 7 => bstr .size 3309}
master-usage = {1 => id32, 2 => uint, 3 => 1048576, 4 => bool}
test-target = {1 => 1..3, 2 => uint, 3 => id32 / null, 4 => uint,
               5 => id32, 6 => id32, 7 => id32}
rotation-pass = {1 => test-target, 2 => id32}
ceremony-state = {1 => uint, 2 => uint, 3 => rotation-pass / null}
```

The integer keys below are local to the named type. Wire enums follow the Rust `cbor2::Cbor` representation in [threshold.rs](../crates/qtn-core/src/threshold.rs).

| Type | Fields in key order |
| --- | --- |
| `OrderContext` | 1 version, 2 chain, 3 slot (root 1, ICA 2, vetKD 3), 4 key ID, 5 call ID, 6 enqueue height, 7 deadline, 8 request digest |
| `AttemptContext` | 1 order, 2 execution epoch, 3 roster root, 4 zero-based attempt, 5 authorization ID, 6 policy version |
| `BatchContext` | 1 attempt, 2 bundle, 3 manifest root, 4 batch index, 5 slots, 6 material root |
| `GatewayOrder` and `Command` | Order keys 1 request and 2 optional fee. Command keys 1 call ID and 2 action |
| `SystemOp` | `Threshold` uses 26 command. `EnqueueGatewayOrder` uses 27 order |
| `Action` | `BeginSigningAttempt` 1 manifest and 2 votes. `LockSigningBatch` 2 unanimous `LockSelection` votes, 3 headers and 4 ready rows. `RecordBatchRejection` 5 checks root and 2 votes. `AuthorizeVetKdAttempt` 6 signers and 2 votes. `CloseThresholdAttempt` 2 votes. `DeliverSigningReceipt` 7 signing. `DeliverVetKdReceipt` 8 derivation. `AuthorizeCommitteeSelfTest` 9 grant |
| `SigningDecision` | 1 batch, 2 senders, 3 participants, 4 headers, 5 ready root, 6 previous result digest |
| `VetKdDecision` | 1 attempt, 2 session ID, 3 signers, 4 pair version root, 5 use index |
| `SigningReceipt` | 1 winner, 2 checks root, 3 unanimous opening votes, 4 signature, 5 release acknowledgments |
| `VetKdAggregatedReceipt` | 1 contributions root, 2 aggregate (`AggregatedEncryptedVetKdShare`: 1 `u_sum_packed` `8` MP12 30-bit polys, 2 `v_sum_packed` `84` MP12 30-bit polys, 3 `share_count`), 3 witness votes, 4 per-signer `output_digests` map (`u32 => id32`) |
| `FinalityPacket` | 1 version (resets to 1 at testnet genesis), 2 Simplex block, 3 state summary, 4 certified digest, 5 certificate, 6 proposer seal, 7 transaction root, 8 pending root, 9 receipt root, 10 compact receipts, 11 fast-plane fields. Capped at 8 MiB |
| `HeadReport` | 1 chain, 2 height, 3 digest, 4 challenge, 5 action, 6 validator public key, 7 signature |
| `DAcmeReplicaAttestation` | 11 CAA observation time in Unix seconds, included in the signed message. Signed-genesis issuance requires a positive, fresh time. The message and replay domains are `QTN-DACME-CHAIN-V21\|` and `QTN-DACME-DIGEST-V21\|` |
| `SystemPrimitivePayload` | `AuthorizeThresholdFee` uses 65 request signing digest, 66 maximum Gas and 67 valid-through height. `ReportThresholdFraud` uses 68 encoded `FraudEvidence`. `ProposeCommitteeRotation` uses 69 consent, required with signed genesis. `RequestThresholdX509Cert` also signs 70 leaf profile, 71 URI SANs and 72 email SANs. All six resharing actions after proposal require the exact 32-byte rotation ID at key 73 |
| `PendingSyscallEntry` | 1 context, 2 debited account, 3 paid Gas, 4 next attempt, 5 attempt deadline, 6 previous digest, 7 signing, 8 derivation, 9 valid-through height, 10 specification, 11 fee digest, 12 CRL metadata, 13 optional test target, 14 optional `StrongBeacon` round |
| `AuthorizedOrderSpec` | 1–4 issuer country, organization, CN and SKI, 5 entropy, 6 issue time, 7 days, 8 subject key, 9 CN, 10 DNS names, 11 registration, 12 SMT path, 13 transaction index, 14 CDP, 15 AIA, 16 evidence digest, 17 TBS SHA-256, 18 CAA deadline in seconds, 19 profile, 20 URI SANs, 21 email SANs, 22 previous identity records (nullable, in URI order) |
| `Accounting` | 1 master usage, 2 spent interval maps by [slot, key ID, epoch], 3 retired master usage by key ID, 4 rotation sequences, 5 signed genesis, 6 latest CRLs by issuer, 7 ceremony states by slot. Slot keys are integers 1, 2 and 3 for root, ICA and vetKD |
| `CeremonyState` | 1 active epoch (0 while inactive), 2 last test sequence, 3 optional rotation pass with target and receipt digest |
| `TestTarget` | 1 slot tag, 2 epoch, 3 optional rotation ID, 4 sequence, 5 roster root, 6 challenge, 7 key ID |
| `TestGrant` | 1 target, 2 optional test ciphertext for vetKD, 3 member votes |
| `ProofBundle` | 1 height, 2 encoded finality packet, 3 ordered suffix, 4 state proofs keyed by 32-byte state key. Capped at 16 MiB |
| `Network` and `Peer` | Network keys 1 plan and 2 map by node ID. Peer keys 1 ML-DSA-65 public key, 2 ML-KEM-768 public key, 3 literal socket address |
| `Plan` | 1 chain, 2 key-slot enum, 3 ceremony ID or issuer key ID, 4 epoch, 5 monotone number, 6 hash of pinned peers, 7 ordered participants, 8 batch width (0 for DKG), 9 maximum concurrent provers (1 on loopback) |

### 6.2 State, evidence and transcripts

- The order execution entry is key 12 in the domain call and 13 in `QueuedThresholdSyscallRepr`. The receipt kind is 1 for vetKD, 2 for leaf issuance, 3 for failure, 4 for CRL publication, 5 for expiry or 6 for a passed committee self-test. Kind 6 stores a 32-byte test digest at compact key 8 (domain key 15). Key 8 otherwise carries leaf DER or, for kind 4, canonical CBOR of the CRL metadata and signature. Keys 10–13 cover caller, error, refunded Gas and debited account in compact encoding. Both failure and expiry identify the account actually debited.
- The certificate record uses key 8 for the pending call. The SMT leaf discriminator is `0x03` followed by its big-endian u64 call ID. The `QTPR` registration extension, `QTCT` SMT proof and append-only CT MMB serve distinct purposes. Successful delivery activates the pending record. A cancellation keeps compact keys 7 (reason) and 8 (call ID), using SMT tag `0x04` followed by the big-endian call ID and one reason byte. Unissued serials stay reserved and never enter the public CRL. The CRL snapshot height is the signed request’s enqueue height.
- `GlobalEconomicsState` key 17 commits accounting. `THIST` uses a 32-byte record ID and value tag `0x0f`. `ReshareSession` keys 11–14 bind the rotation ID, transport keys, pair roots and versions. Pair versions use `CommitteeEpochState` key 11 and `RotationConsent` key 6. `PairVersions` commits the epoch and both maps. Evidence covers signed header conflicts, invalid share proofs, objectively disputed ciphertext openings and vetKD pair commitments. A timeout alone cannot establish fraud. Allocation and locking create distinct batch history records. An MPC broadcast proof requires the finalized lock. The proof limit is 2 MiB. The evidence decoder reserves a further 384 KiB for inputs and signatures. Transaction limits also apply. An authenticated oversized proof within this envelope is a protocol violation. Incorrect ciphertext length is evidence of a failed opening only after verifying the signed commitment, path, complaint and response.
- Protocol hashing uses SHA3-256 over `QTN-THRESHOLD-21|`, a two-byte big-endian ASCII domain length, the domain and canonical CBOR. Relevant domains include `Request`, `X509Serial`, `IssuerKey`, `Authorization`, `BatchContext`, `SigningDecision`, `LockSelection`, `OpenWinner`, `ReleaseAck`, `VetKdMaster`, `VetKdDecision`, `VetKdShareHeader`, `VetKdShareInput`, `PairRoot`, `PairSession`, `VetKdAggregatedReceipt` and `SlashEvent`. `COSE_Sign1` votes use context `qtn-threshold-21` and external AAD derived from `IdentityVote` over version, node ID and purpose. Signed reports use `QTN-THRESHOLD-21-HEAD`. Validator peers negotiate the `QTN-P2P-VALIDATOR-V21` namespace. The local directory marker uses `ValidatorDirectory` and binds version, schema, genesis digest and validator key.
- `SignedHeader` keys 1–5 are sender, commitments, ciphertext root, proof bytes and signature. An empty byte string selects optimistic delivery. `HeaderCore` binds the batch, sender, commitments, slot root and FIPS 204 digest `μ`. A separate `SignAndShareDefense` signature covers the original header digest and proof bytes. `InvalidSigningDefense` carries keys 2 anchor, 8 signed header, 9 leaves, 10 Merkle paths and 15 defense (1 proof bytes, 2 signature).
- `MpcEquivocation` carries keys 2 locked batch anchor and 13–14 conflicting frames. Each `BroadcastFrame` uses keys 1 decision, 2 round, 3 sender, 4 payload digest and 5 signature. `SigningBroadcastPayload` hashes domain, phase and common payload. `SigningBroadcast` signs the first four frame fields. `SigningBroadcastSlash` deduplicates by chain, decision, member and account. The `MpcEvaluationKey` derivation binds both sessions and directional peer IDs.
- `VetKdShareEquivocation` carries an anchor at key 2 and distinct signed claims at keys 3 and 4. Bad proofs, inconsistent masks and conflicting claims deduplicate against one `SlashEvent` for the same sender and decision.
- `InvalidVetKdShareProof` uses keys 2 anchor, 11 input and 12 contribution. The derivation history record commits the `VetKdShareInput` digest at key 8. Its preimage uses keys 1 session input hash, 2 scope, 3 identity, 4 ciphertext u and 5 transport key. Both invalid-share variants require an exact signed proof digest. Malformed bytes signed by the member can establish fraud. A reporter’s alteration, missing input or verifier fault cannot.
- Local vault domains `VaultNonce`, `VaultDelivery`, `RetireBundle` and `QTN-THRESHOLD-21-VAULT-MATERIAL|` separate encrypted nonce and complaint records. A response requires the recipient’s signed `CiphertextDoesNotOpen` claim and the retained ciphertext path.
- Validator channel IDs reserve 5 for resharing, 6 for signing, 7 for offline MPC and 8 for vetKD. See [the node library](../crates/qtn-node/src/signer_worker.rs) for the steps requiring a new authorization.

### 6.3 Local holder interface

For vetKD, `active_authorization_id_hex` identifies the voting proposal. `active_decision_hex` hashes the full finalized `VetKdDecision` and binds Begin, Step, Derive, Witness and Close. For `x509_sign`, `key_slot`, `issuer_threshold`, `signing_purpose` (leaf, crl or self_test) and `signing_batch` (bundle_id, batch, context_hex, lock_hex) select the next operation. Each worker independently verifies authorization.

The [issuer driver](threshold-protocol-21.md#issuer-driver) reads canonical CBOR `IssuerJob` files with keys 1 authorization ID, 2 manifest, 3 ordered slot leaves, 4 dACME evidence and 5 CRL tuples (serial bytes, UTC, reason). The encrypted stored key uses optional keys 8 for the confirmed threshold, 9 for share commitments and 10 for pair roots. The driver selects an ordered threshold subset from a sorted list of at least that many holders. The worker signs the exact directed-delivery relation. Issuer committees preserve the empty pair-root map required by signed genesis. The pair-seed dispute protocol belongs to vetKD and the separate replica protocol. The [pool ceremony](threshold-protocol-21.md#pool-replenish) returns an unframed canonical `ReplenishVetKdPerturbationPool` payload for `qtn-cli tx replenish-vetkd --cbor-file FILE --key KEY`. Its fields are epoch (84), new total capacity (85), member commitments (86) and votes (87).

`mtc-verify --save-evidence FILE` exports JSON with `serialNumber`, signed `revocationStatus`, `checkpoint` and `activeLandmarkSubtrees` for the target proof. Non-root subtrees include `consistencyProofHex`. Offline `--evidence FILE` requires local CA and cosigner pins and checks freshness. Standalone needs no checkpoint. The raw C2SP landmarks endpoint retains its text format.

Internal vetKD worker jobs use positive integer CBOR keys. `PrepareSampleG` takes signers (3). `RunVetKdSampleG` takes the call (2), decision (4) and optional preparation digest (25). `Refill` takes target capacity (23) and finish flag (24). Replies use 37 for the pool payload, 38 for readiness and 39 for the optional preparation digest. The sampled round field (2) is a checked u16, with big-endian cryptographic inputs. Recipient envelopes bind the ciphertext digest at key 5. The internal Mesh separates `vetkd-sample-g`, `VetKdPreparation`, `VetKdPrepareSeed` and `QTN-MP12-PREPARE-BROADCAST|`. Pairwise fold masks use `FOLD-PRZS` under the MPC PRG domain. Epoch headers use 8 for the packed Schur share and 9 for detached storage. Derived bindings use 8 for inclusive retention height and 9 for the original Merkle path.

Worker replies include `Answer` (12 replay, 27 optional defense, 36 historical share commitments), `MpcFault` (28 anchor, 29 signed frame digests, 30 optional header and defense, 34 context, 35 optional peer error) and `Complaint` (28 anchor, 31 sender, 32 original header digest, 33 signature, 34 context). `DefenseContext` keys 1–3 carry the signing attempt, 64-byte FIPS 204 message representative and share commitments by member ID. The driver verifies both signatures with its own pinned key. Peer errors inform local scheduling only. No rejected response or low-bit opening leaves the worker.

Within one signing RPC, a verified head and its proofs can be reused for less than 600 ms while the challenge remains fresh and the durable checkpoint matches either the value at fetch or the certified head. A new action gets a new validator challenge.

`qtn-signer --worker` reads a 4-byte unsigned big-endian length and a canonical CBOR `Job` from a private pipe. It replies with one framed `Reply`. Both frames have an 18 MiB payload limit. SampleG caps scalar payloads at 16 MiB across all participants per round. See [the typed messages](../crates/qtn-node/src/worker_rpc.rs) for the exact enum representation. Never publish the pipe on the network. `--mpc-peers` reads a local map of node IDs to `Peer` values. The worker rejects endpoints outside that map. Offline `--ceremony` returns a single unframed canonical `PublicOutput`. `--endorse-genesis` returns the raw member vote.

| Job | Required binding |
| --- | --- |
| `ApproveTest` | Target and optional test ciphertext, with an empty votes map |
| `ApproveDerivation` | Positive call ID and exactly the epoch threshold of ordered signers |
| `Derive` / `Witness` | Call ID and `VetKdDecision` digest. Witnesses also need all contributions from that exact signer set |
| `StageRotation` | Key 11 rotation ID, 12 encrypted successor vault payload. A zero ID is reserved for catching up to an already activated successor |
| `Candidate` | Key 11 staged ID, 13 canonical job bytes. Separate volatile session. Administrative jobs cannot nest |
| `ReconcileRotation` | Resolve promotion or abort from verified Current proofs |
| `CancelVetKd` | Key 2 call ID and key 4 decision digest. Discards volatile state for this pair and preserves durable consumption |
| `CloseVetKd` | Key 2 call ID, 4 exact `VetKdDecision` digest. Vote to close, without deriving another share |
| `Prepare` | Held manifest, zero-based batch and ordered prospective MPC group. After reservation, only the next batch following a locally checked, finalized rejection can be prepared. The worker binds `PrepareNextBatch` to the successor `BatchContext` |
| `Signing` | Call ID, digest, dACME evidence and typed step. Allocate uses the `Authorization` digest. Evaluate and Release use `SigningDecision`. Answer uses the historical Batch record ID and the original signed complaint. Other steps including Close use `BatchContext` |
| `Discard` | Erase the process-local inventory, inbox and winner. Durable barriers survive |
| `Sweep` | Refresh finality, reclaim expired allocations and remove unassigned spare stock in certified spent ranges for the same issuer and epoch. Returns the status reply |
| `Status` | Report node, verified height and used vetKD session count |

Use the signed `rotation_id` in `QTN-ZK-RESHARE-DEAL-FS-V2|`, `QTN-ZK-RESHARE-ACC-FS-V2|` and `QTN-RESHARE-SUBSHARE-AAD-V2|`. Disputed L2 `PQ-vetKD` partial shares carry an on-demand `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` STARK proof envelope (`AIR_ID_VETKD_EXTRACT_SHARE = 4`; `ReshareDealAir = 5`, `ReshareAccAir = 6`, `SignDisputeAir = 7`, `PairSeedDeriveAir = 8`, `FinalityAggregateAir = 9`; slashing and resharing STARKs use `58` FRI queries for `>= 128.6`-bit Proven Johnson-Bound composite soundness). Offline encrypted delivery binds the recipient transport key and derives a key under `QTN-OFFLINE-AEAD-KEY-21|`. Fold fragments are signed and limited to 240 KiB of payload each. Slots are zero-based within a bundle of 16 (`qtn_zk::threshold::SLOTS = 16`, indices `0..15`).

The bit-sliced PRSS bootstrap header retains its 36-byte length. Bytes 0–31 contain the coin commitment, 32–34 the little-endian commitment count and byte 35 the mandatory suite identifier `2`. The echo hash covers the suite. Each shared 32-byte seed keys AES-256 with counter blocks `BE128(0), BE128(1), ...`. Output lanes are little-endian. Each base-field sampling call draws 32 lanes at a time, takes five low-to-high 23-bit candidates per lane, discards values at least 8,380,417 and discards the unused tail of the last group. This internal KOS arithmetic dealing uses 32-byte seeds or explicit little-endian three-byte shares. The independent preparation streams retain ChaCha20. No suite negotiation or fallback is supported.

Active MPC encodes `Fq6` under authenticated packet domain `7`. Each `Fq6` element is exactly six big-endian three-byte coordinates in order, and canonical base-field `F_q` openings (`Prepare` PRSS shares, `deltas`, KOS sums, `delta_shares`, `mask.x`, and winning `z`) use one big-endian three-byte coordinate per value, each strictly less than 8,380,417. No other length or coordinate encoding is valid. `Prepare` uses honest-majority PRSS + Vandermonde extraction + multi-king DN07 with a batched RS degree-`<= f` check and a fixed-`alpha` MAC check (6 exchanges for the default committees and batch, also staging the release blind and degree-`2f` zero share). Winner release uses 4 exchanges with commit-and-reveal degree-`2f` verification. See the [security assumptions](research/threshold-mldsa65/paper.zh-CN.md) for the distinction between a binding commitment and faithful reconstruction. Each challenge coin's 32-byte commitment trails an earlier packet that every peer receives, and its reveal follows once the checked values are fixed: the first `Prepare` PRSS dealing packet, the last base-field opening packet of winner release, and the first KOS19 arithmetic dealing packet, where the first `f + 1` parties also put their 36-byte `(r_deg, z0_2d)` blind row ahead of it. The `Inventory` digest binds the codec domain, validated network digest, manifest and batch in that order. This change requires a coordinated peer upgrade. The format of `BindChecks` below remains independent of the MPC packet codec.

The issuer driver can request the first `Prepare` after verifying the selected allocation votes and receiving HTTP 2xx on submission. Only the masks may be prepared early. The worker still requires independent finality evidence before sending, consuming slots, locking, evaluating or opening. A failed preparation cannot be replayed against the same WAL position.

The committee domains include `CommitteeTestChallenge`, `TestTransport`, `AuthorizeCommitteeSelfTest`, `CommitteeSelfTest`, `TestPassed` and `CommitteeTestReceipt`. The signing context is `qtn-committee-self-test-21` and the test scope is `sys:vetkd::committee-self-test-21`. Each `BindChecks` map value is a `BindRow` digest over the node ID and a byte string of big-endian u64 coefficients in order. Offline domains include `OfflinePlan`, `OfflineRoster`, `OfflinePeer`, `OfflineDelivery`, `OfflineCiphertexts`, `PairCommit`, `PairAgreement`, `DkgSigningOutput`, `CommitteeKeys`, `CommitteeOutput`, `NoncePublic`, `Preprocessing`, `BundleStored`, `Inventory` and `InventoryDecision`. Peer traffic uses `MpcHandshake`, `MpcLink`, `MpcLinkProof`, `MpcLinkKey` and `MpcFrame`. These direct connections use the pinned roster independently of the validator channel numbers.

Current head reports are authenticated against the pinned validator, chain, challenge and action. The worker needs a distinct quorum between its durable checkpoint and a certified tip inclusive, including at least f + 1 exact tip matches. At 64 validators these counts are 43 and 22. Conflicting checkpoint digests, older reports and higher claims do not count. A verified higher certificate raises the floor even if its accompanying state proof is bad. Clients must check finality independently. Status queries read both namespaces in one archive turn.

`RotateEpoch` binds a frozen rotation ID to a proof of the replacement roster. A zero digest requests catch-up to the already active immediate successor only. `ResolveEpoch` verifies the current committee before retiring the encrypted backup or restoring it after an abort. The local resharing API accepts new private material from the holder, outside the public HTTP and supervisor message interfaces. `Allocation` is the vault AEAD associated data for per-bundle expiry records.

For an anchored status check, run `qtn-cli threshold status --url URL --call-id ID --chain-id CHAIN --validator-keys keys.json` with a trusted JSON array of 64 hexadecimal ML-DSA public keys and the matching `qtn-validator` binary beside the CLI. The verifier reads a bounded proof from stdin with the environment cleared. It checks a certificate, up to 32 descendant blocks, the QMDB proof and the decoded call ID. A historical proof cannot attest that this is the newest status. Test committees with 4–63 keys require explicit `--dev`. Without pins, the result is marked unverified. The validator accepts `--key-seed` only with `--dev`.

## PQ-vetKD explicit master compatibility

The standalone directory returns a GLOBAL inclusion proof against the finalized state root. Verify it with `verify_vetkd_legacy_key_json`, an independently pinned consensus key digest, the expected chain and K, and a minimum finalized height. Only immutable encryption material is bound by K. Resolve membership and thresholds through authenticated committee state. The direct simulator has no Protocol 21 budget. The validator summary at `/rpc/threshold/pending` includes per-order `key_id` and a nullable `vetkd_budget` with counters and a state key. Verify the latter through the existing state proof endpoint.

The optional `Accounting` key 10 contains the activation height (1) and live holds (2, pending and maintenance at 1 and 2). Pending order key 16 freezes the applicable enqueue floor. StrongBeacon record key 12 carries K after activation. Absence preserves the legacy encoding. The `VK` budget key uses `state_db_key("VK", 0x01 || K)`. Its value starts with byte `0x12` followed by canonical CBOR keys 1 through 9 for K, U, S, T, P, M, R, used-new and pending-new. Free capacity is derived.

`DeriveVetKdByKey` is an additional Simplex passkey transaction enabled only under the activated policy. Integer keys 93, 80, 81 and 94 carry K, typed scope, suffix and `TransportKeyRef`. The signing discriminator is `0x2a`, followed by the length-prefixed CBOR tuple in that order. It has no dACME witness vector. Domain callers needing fresh attestations use the legacy witness-bearing input. A public UTC or height lock with identity `public` may use `PublicDeterministic`. `Inline` carries a client TPK at key 1. `Registered` (handle at key 2) is reserved and fails closed with `UNKNOWN_TRANSPORT_KEY`. K₀ retains its original public transport seed and archive namespace.

The external variant names in signed `TransportKeyRef` values are fixed. These canonical CBOR vectors use hexadecimal octets. Concatenate each row from left to right, repeating the octet in parentheses the indicated number of times. They cover serialization only. The zero polynomial vector is a codec fixture.

| Input | Canonical CBOR |
| --- | --- |
| PublicDeterministic | `735075626c696344657465726d696e6973746963` |
| Registered, 32 bytes of ab | `a16a52656769737465726564a1025820` (ab) × 32 |
| Inline, 32 bytes of cd and 84,480 zero bytes | `a166496e6c696e65a101a2015820` (cd) × 32 `025a00014a00` (00) × 84,480 |

The JWS payload for `POST /pki/vetkd/derive` accepts the separate `KeyedVetKdDeriveHttpRequest` with `master_key_id` (64 lowercase hex digits), `scope`, `identity_suffix` and `transport`, using the Rust serde representation. It cannot be mixed with legacy `transport_public_key` or `ciphertext` fields. Missing or unknown key IDs in keyed requests never select another key. The optional `?key_id=` on UTC reads currently accepts only K₀. Unknown keys return 404, future instants return 425 and elapsed, unarchived instants return 404.

```cddl
vetkd-envelope = {
  1 => 81,                   ; format 0x51
  2 => 1,                    ; exact 30-bit c only
  3 => tstr,                 ; chain_id
  4 => bstr .size 32,        ; master_key_id
  5 => any,                  ; VetKdIdentityScope as in the signed request
  6 => tstr .size (1..128),  ; canonical identity
  7 => bstr .size 40576,
  8 => bstr,
  9 => bstr .size 16
}
```

Canonical CBOR starts with `a9 01 18 51`. Reject invalid scope and suffix pairs during parsing. Verified domain URIs follow the identity registry rules, including lowercase host names and case-sensitive paths. A UTC suffix may be custom. Normalize an empty UTC input to `public` before sealing and reject an empty encoded identity. Only `public` is eligible for automatic archive lookup. The time-lock CLI checks its pinned MPK, expected chain and UTC scope before reading `/chain/timelock/utc/{secs}?key_id={K}`. A failed envelope cannot be retried as a legacy ciphertext.

Hash the first six values as a canonical tuple under the Protocol 21 `VetKdEnvelope` domain. Use the result in place of the MPK digest for FO coins and AEAD binding only. The identity syndrome uses the original digest. The opt-in dealerless DKG binds the authenticated plan, genesis matrix seed, epoch, threshold, pool size and ordered roster via `VetKdDkgPlan`. The 17-bit suite remains disabled. See the [acceptance matrix](research/pq-vetkd/README.md).
