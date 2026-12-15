# `qtn-cli`

Standalone, zero-runtime-dependency user, developer, and validator operator CLI for **QuantumTrust Network** (`github.com/quantumtrust-network/qtn`, `v0.5.0`).

Built strictly on top of `qtn-core`'s public Rust APIs with **zero `commonware-*` dependencies** and no external HTTP or OpenSSL runtime dependencies. Generated key and extracted identity secret files are saved atomically with Unix mode `0600` and embed canonical RFC 9052 / RFC 9964 `COSE_Key` or RFC 8949 CBOR.

## Capabilities

- **Keys & Vanity `AccountId` Mining**: `keygen` (`mldsa65` / `es256`, optional `--prefix` / `--suffix`), `vanity` (parallel zero-private-key miner, 1 `Keccak-f[1600]` per attempt).
- **Chain & Operator Inspection**: `status`, `reserve-votes`, `faucet` (devnet only: the node must run with `--enable-faucet` or `--dev`), `account` (incl. pending staking rewards), `blocks` (incl. system-op kinds), `audit-smt`.
- **Signed `COSE_Sign1` Transactions (`tx <subcmd> [--cbor]`)**:
  - `Gas` & E-RoT pricing: `burn-gas` (100% permanent `QTN` burn, works even at `0 Gas`), `transfer-gas` (1-hop `minted_gas → received_gas`), `set-reserve-rate` (validator Passkey vote on next 24h epoch `r_reserve` floor).
  - Transfers & staking: `transfer`, `bond`, `unbond` (`14d` L1 / `28d` L2 signer cooldown), `claim` (unbonded stake), `claim-rewards` (validator / L2 signer staking rewards), `delegate`, `undelegate`.
  - Passkey lifecycle & onboarding: `add-key` (with optional `--enable-pq-lock`), `revoke-key`, `set-guardian`, `register-account` (automatically attaches mandatory `COSE_Sign1` PoP).
- **IETF PLANTS MTC, PQ Randomness Beacon, PQ TSA & Offline Module-MP12 `PQ-vetKD`**:
  - `mtc` (`tree-head`, `ca`, `cosigners`, `checkpoint`, `landmarks` across `--track track-a|track-b`).
  - `vetkd` (`keygen-tpk`, pure offline `encrypt` with `--scope-account` / `--scope-domain` / `--scope-timelock` / `--scope-timelock-utc`, one-time `extract-key` (`--public-tpk`) / `recover-key`, infinite 0-RPC offline `decrypt`, single-step `derive`, and `timelock-encrypt` / `timelock-decrypt`).
  - `beacon` (`landmarks` Fetch & pin verified `L1LandmarkRecord`s; `get` latest / `--round` / `--height` with `--cbor` & `--known-landmark` `< 1 KB` 0-sig Landmark proofs; offline `verify`; PQ TSA `tsa`, `tsa-get` `--cbor` `--known-landmark`, and `verify-tsa`).
- **Offline Verification**: `verify cert` (RFC 9881 `ML-DSA-65`), `mtc-verify` / `verify mtc` (clock-anchored 12-step `draft-ietf-plants-merkle-tree-certs-09` verifier supporting both Standalone `CA + >= 2 Mirror Cosigners` and 0-signature Landmark-Relative certificates), `verify timestamp-token` (offline PQ TSA anchor verification), and `verify account-proof` (light client: account leaf → Merkle path → `V8` block state root → `43-of-64` `BlockFinality` signature; pin the consensus key with `--consensus-pk-digest`).

## Build & Quick Start

Run from the workspace root:

```bash
# Build ./target/release/{qtn-core,qtn-cli}
cargo build --release --workspace --bins

# Inspect all commands and flags
./target/release/qtn-cli --help

# Generate a post-quantum ML-DSA-65 key (with optional vanity prefix)
./target/release/qtn-cli keygen --alg mldsa65 --prefix QT --out ./alice.json

# In another terminal, start a local-only devnet node (faucet + loopback HTTP-01 + devnet EAB key)
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir ./my-qtn-devnet

# Fund on local devnet, mint 200 Gas (zero-soft-lock bootstrap), and inspect status
./target/release/qtn-cli faucet --key ./alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key ./alice.json --gas 200 --cbor
./target/release/qtn-cli status

# Claim staking rewards and verify the account as a light client
./target/release/qtn-cli tx claim-rewards --key ./alice.json --cbor
./target/release/qtn-cli verify account-proof --id "$(python3 -c 'import json; print(json.load(open("alice.json"))["account_id"])')"

# Validator operator: vote on r_reserve floor & inspect live stake-weighted median
./target/release/qtn-cli tx set-reserve-rate --key ./alice.json --rate 0.012 --cbor
./target/release/qtn-cli reserve-votes
```

Default node endpoint is `--url http://127.0.0.1:18880`.

> Note: The built-in zero-dependency HTTP client speaks plaintext `http://`. When targeting a node behind an `https://` reverse proxy, use a local TLS tunnel or `curl`.

## Related Crates, Documentation & License

- Sibling crates: [`qtn-zk`](../qtn-zk/README.md) · [`qtn-core`](../qtn-core/README.md) · [`qtn-mpc`](../qtn-mpc/README.md) · [`qtn-node`](../qtn-node/README.md)
- [User & Developer Guide — `qtn-cli` Reference](../../docs/user-guide.md#6-qtn-cli--passkey-account-reference) ([中文](../../docs/user-guide.zh-CN.md#6-qtn-cli-命令行与-passkey-账户手册))
- [RFC-001: Multi-Node Architecture, ZK-VSR Resharing & Profile P2 MPC](../../docs/multi-node-architecture-rfc.md) ([中文](../../docs/multi-node-architecture-rfc.zh-CN.md))
- [HTTP / CBOR / COSE API Reference](../../docs/api-reference.md)
- License: [Apache-2.0](../../LICENSE)

## [Threshold protocol 21](../../docs/threshold-protocol-21.md)

Use `threshold order --cbor-file order.cbor --url <gateway>` and `threshold status --call-id 1 --url <gateway>` for the asynchronous gateway. Without pinned keys, returned proof data is marked unverified. Add `--validator-keys keys.json --chain-id CHAIN` to the status command with a trusted array of hexadecimal public keys. Install the matching `qtn-validator` executable beside the CLI. It checks finality and inclusion for the returned height offline. This does not establish that the height is the latest available.
