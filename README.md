<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo-mark.svg">
  <img align="right" src="brand/logo-mark-light.svg" alt="" width="72">
</picture>

# QuantumTrust Network

[简体中文](README.zh-CN.md) · [Website](https://quantumtrust.network) · [Quickstart](#quickstart) · [Whitepaper](docs/whitepaper.md) · [User guide](docs/user-guide.md) · [API reference](docs/api-reference.md)

**QuantumTrust Network (QTN)** is an open-source blockchain prototype written in Rust. It provides a post-quantum certificate authority (CA) and a threshold key derivation service. Independent operators hold key shares, and clients can verify requests, authorizations and receipts against the ledger.

For example, a deployment tool can encrypt a bootstrap secret for a domain before the server comes online. Once the operator proves control of that domain, a committee delivers encrypted key shares. The recipient recovers the key locally and can decrypt offline.

> [!WARNING]
> QTN is in active development ahead of public testnet. Do not use it for production TLS, real funds or sensitive data. Independent cryptographic audits, certified HSM custody and public browser trust are still pending.

## What you can do

| Task | How it works |
| --- | --- |
| [Automate certificate issuance](docs/user-guide.md#4-acme-v2-certificate-automation) | Request X.509 certificates over ACME v2. Track A is restricted to TLS servers. Track B supports mutual TLS and agent identities. The issuance fee covers revocation, so revoking a certificate costs **0 Gas**. |
| [Verify a Merkle Tree Certificate (MTC)](docs/merkle-tree-certificates.md) | Check an inclusion proof against a cosigned checkpoint or a previously trusted landmark. Export the evidence for offline verification. |
| [Encrypt for an identity](docs/pq-vetkd.md) | Use the master public key to encrypt offline. PQ-vetKD controls who can obtain a decryption key for an account or verified identity. |
| [PQ-vetKD research](docs/research/pq-vetkd/README.md) | Reproduce the conditional correctness bound, the 17-bit rounding experiment, master isolation tests and cache measurements. |
| [Use consensus time and randomness](docs/trusted-time-and-randomness-beacon.md) | Timestamp a file digest, schedule public decryption at a UTC time or verify a randomness beacon. |
| [Verify ledger state](docs/merkle-tree-blocks.md) | A light client checks a record against a finalized block. Merkle Tree Blocks (MTB) let it verify historical headers against a cached landmark. |

## Quickstart

**Timestamp this README, then verify the timestamp offline.** You need stable Rust, Cargo and `curl` on macOS or Linux. Open two terminals in the repository root.

**1. Start the simulator in terminal 1.** This builds only the simulator and CLI. The simulator derives its keys from a single local seed and keeps state in memory. Use `--dev` only on loopback.

```bash
export CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2
cargo build --locked --profile ci -p qtn-core -p qtn-cli --bins
./target/ci/qtn-core --serve --dev-single-host-direct-sign --dev --bind 127.0.0.1:18880
```

**2. Wait for `Listen URL`, then switch to terminal 2.** Save the local consensus key digest before requesting the timestamp. The CLI registers a test account and spends 1 Gas from its devnet grant to record the SHA3-256 digest. The file stays on your machine.

```bash
demo=$(mktemp -d)
curl -fsS http://127.0.0.1:18880/chain/status -o "$demo/devnet.json"
./target/ci/qtn-cli keygen --alg mldsa65 --out "$demo/key.json"
./target/ci/qtn-cli beacon tsa --key "$demo/key.json" --file README.md > "$demo/token.json"
```

**3. Stop the node with Ctrl+C in terminal 1.** Back in terminal 2, verify the saved token against the file and the consensus key digest.

```bash
./target/ci/qtn-cli verify timestamp-token --file README.md \
  --token "$demo/token.json" --trusted-pk "$demo/devnet.json"
```

Look for `"status": "VALID"` and `"consensusKeyPinned": true`. The field `anchoredTimestampUnixMs` gives the time of the block that first recorded the digest. Try changing `--file` to `Cargo.toml` to see the verifier reject a different file.

This demo trusts the simulator you started. For a remote network, obtain the consensus key or validator roster independently. The [light client guide](docs/user-guide.md#54-light-client-account-proofs) explains how to pin it.

## How the multi-host network works

1. **Validators authorize an order.** A gateway forwards a signed request. In the reference configuration, 43 of 64 validators must agree to finalize a block under Simplex consensus.
2. **Key holders sign or derive.** Each holder checks the finalized authorization. The root CA requires 11 of 16 holders. The issuing CA and key derivation service each require 9 of 13. [Threshold signing](docs/threshold-mldsa65.md) produces a standard ML-DSA-65 signature. The [implementation study](docs/research/threshold-mldsa65/README.md) covers costs and protocol assumptions.
3. **Clients verify the result.** The ledger records the outcome. A client can check a receipt and its proof against a trusted network key. For certificates, the client also checks current revocation status.

Operators stake QTN to secure the network. Users burn QTN to mint Gas, which pays for services. Gas can be transferred once and cannot be redeemed for QTN.

For deployment, start with the [multi-node architecture](docs/multi-node-architecture-rfc.md) and [signer setup](docs/threshold-protocol-21.md#issuer-driver). Use fresh storage for incompatible development versions. Keep each vault with its own journal. Each committee must pass a self-test and have the result finalized on-chain before serving requests. Full cross-host acceptance is still pending.

## Repository guide

| Crate | Responsibility | Further reading |
| --- | --- | --- |
| [`qtn-core`](crates/qtn-core/README.md) | Ledger, account rules, certificate services and local simulator | [Protocol and Gas economics](docs/blueprint.md) · [Governance](docs/governance-and-roles.md) |
| [`qtn-cli`](crates/qtn-cli/README.md) | Keys, transactions and offline proof verification | [Account IDs](docs/account-id-design.md) · [CLI commands](docs/user-guide.md#6-qtn-cli--passkey-account-reference) |
| [`qtn-node`](crates/qtn-node/README.md) | `qtn-validator`, `qtn-signer` and `qtn-gateway` | [Storage and recovery](docs/storage-architecture-rfc.md) |
| [`qtn-mpc`](crates/qtn-mpc/README.md) | Distributed key generation, signing and resharing | [Threshold protocol](docs/threshold-protocol-21.md) |
| [`qtn-zk`](crates/qtn-zk/README.md) | STARK proofs for disputes, resharing and finality | [Proof design](docs/multi-node-architecture-rfc.md#23-unified-plonky3-subsystem-cratesqtn-zk) |

For a local check, run the commands below one at a time. The [lightweight acceptance suite](docs/threshold-protocol-21.md#lightweight-acceptance) needs Python 3 and includes signing, recovery and key derivation. Reserve full cluster tests for dedicated hosts.

```bash
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo check --workspace --all-targets
python3 -B scripts/accept_threshold_light.py
```

[Apache-2.0 license](LICENSE) · [Website source](apps/web/README.md) · [Brand assets](brand/README.md)
