# QuantumTrust Network SDKs (`sdks/`)

This directory holds official multi-language client and light-verifier SDKs for **QuantumTrust Network** (`AccountId` derivation, canonical CBOR / `COSE_Sign1` Passkey transaction signing, offline `MTC` & X.509 `ML-DSA-65` verification, light-client account proofs (`crates/qtn-core/src/light_client.rs` is the reference verifier), `PQ-ICCSA`, `PQ-vetKD`, and Chain RPC clients).

Protocol 21 clients should follow the [current wire contract](../docs/api-reference.md#6-simplex-threshold-protocol-21). Include the profile and typed SAN lists when signing leaf requests. Treat pending and canceled registrations as unusable. A failed vetKD order may refund less than 50 Gas after a finalized attempt.

## Planned Layout

- `sdks/rust/` — Lightweight Rust client & offline verifier crate (re-exporting/wrapping core wire types)
- `sdks/ts/` — TypeScript / JavaScript SDK (Node.js / Deno / Bun; browser WebAuthn Passkeys once the chain accepts WebAuthn assertions — not implemented yet)
- `sdks/python/` — Python SDK & ACME/MTC helpers
- `sdks/go/` — Go SDK for backend services, ACME integrations & infrastructure tooling
- `sdks/swift/` — Swift / iOS / macOS SDK (Apple Passkey / Secure Enclave)
- `sdks/kotlin/` — Kotlin / Android / JVM SDK (Android Credential Manager)

Protocol and wire format specifications live in [`../docs/api-reference.md`](../docs/api-reference.md) and [`../docs/account-id-design.md`](../docs/account-id-design.md).

For [protocol 21](../docs/threshold-protocol-21.md), clients must distinguish HTTP admission, a pending order and a terminal receipt. Verify the current QMDB proof, call ID, certified Simplex payload and full intervening ancestry. Treat a pending CT registration as evidence of registration only. Call ID zero is reserved for committee grants. A kind-6 test receipt never delivers a user certificate or a derived key. See [wire formats](../docs/api-reference.md#6-simplex-threshold-protocol-21).
