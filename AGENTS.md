# AGENTS.md — QuantumTrust Network (`qtn`)

> This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it.
>
> **Status**: Active-development multi-host testnet-ready prototype (**Core Subsystems + RFC-001 M1–M4, RFC-002 PR-1–PR-4, BFT Wall-Clock / PQ Randomness Beacon RFC & RFC-004 L1 Merkle Tree Block (`MTB`) landed**; internal wire-protocol, storage-schema, and signer-vault version headers will reset to `1` at public testnet launch). Keep security caveats honest in docs and code comments — never claim production FIPS 140-3 Level 3 HSM custody, CCADB/WebTrust audit completion, or external third-party cryptographic audit sign-off until mainnet audits are completed.

---

## 1. Workspace Layout

```text
qtn/
├── Cargo.toml                 # Cargo virtual workspace (resolver = "2"), shared version & deps
├── Cargo.lock                 # Unified Rust lockfile (keep committed)
├── crates/
│   ├── qtn-zk/                # Plonky3 KoalaBear deg-5 + SIMD LogUp STARKs (58-query Proven Johnson-Bound ZkSignDisputeProofV4 / ReshareDeal/AccAir, MlDsaKoalaAir, dispute-only VetKdExtractShareAir, FinalityAggregateAir) & FIPS 203 ML-KEM-768 delivery
│   ├── qtn-core/              # Core protocol lib + unified node daemon binary (`qtn-core`)
│   │   └── src/
│   │       ├── account_id.rs  # 16B unified Base64URL AccountId, derivation, vanity miner
│   │       ├── chain_kernel.rs# Zero-clone OverlayMap/CertRegistryOverlay 3-state MapSavepoint E-RoT PoS-BFT state machine, lock-free ChainAuthSnapshot, VetKdIdentityScope, Passkey COSE_Sign1, Gas controller & witness-free replay
│   │       ├── block.rs       # FinalizedPublicBlock, SimplexHeader, SimplexAncestryProof, L1LandmarkRecord, surgical PQ SegWit (CanonicalTxEntry + DetachedWitnessBundle) & RFC 9162 intra-block subtrees
│   │       ├── state_delta.rs # 17-namespace QTN-STATE-V8 keyspace (incl. NS_BEACON_BUF & NS_BEACON), O(1) GlobalEconomicsState, PersistedCertState, StateDelta & V8StateProof
│   │       ├── system_ops.rs  # Typed gateway SystemOp journal (incl. AppendMtcLogEntry, SubmitBeaconSeed, AnchorTimestampDigest, ArchivePublicTimelockKey) sealed into blocks
│   │       ├── clock.rs       # Bounded monotonic BFT wall-clock milliseconds & 2 s wall-slot emission (ChainClock)
│   │       ├── committee.rs   # L2 signer registry, CommitteeEpochState, Plonky3ReshareProofVerifier, VetKdSelfTestAttestation & fraud proofs
│   │       ├── rewards.rs     # StakingRewardLedger (35% validator / 40% L2 signer pro-rata rewards)
│   │       ├── light_client.rs# Light-client inclusion & exclusion proof verification
│   │       ├── identity.rs    # Identity URI registry (DNS / account-scoped / opaque ownership rules)
│   │       ├── stable_codec.rs# Compact integer-keyed CBOR *Repr codecs (RFC 8949)
│   │       ├── storage.rs     # Atomic state.cbor + incremental gateway.wal + 0600 devnet_keys.cbor persistence
│   │       ├── acme_server.rs # Unified HTTP gateway (ACME v2 + PLANTS MTC Standalone & 202->200 Landmark routes, C2SP /mtc/* tiles, Chain RPC, state proofs, /metrics)
│   │       ├── bitsliced_mpc.rs# Unified active-secure GF(2^4) \subset GF(2^128) DN07/BBCG+19/BGIN19 bit-sliced MPC engine & zero-z-leakage dispute bridge
│   │       ├── p2p_node.rs    # Pinned-identity CBOR + COSE_Sign1 TCP daemons, WAL tombstones, bounded quarantine, DNS-01
│   │       ├── dkg.rs / stash.rs / signer.rs / ring.rs / shamir.rs
│   │       ├── fast_plane.rs  # 43-of-64 52-bit NTT lattice BFT finality & PQ-ICCSA
│   │       ├── pq_vetkd.rs / vetkd_protocol.rs / mp12_mpc.rs # Module-MP12 true offline FO-IBE (`ValidatedMpk` `~30 µs` enc / `~34 µs` dec), active-secure oblivious `SampleG` (`sample_g_draws = 1`), dense RLWE-2048 tpk, optimistic 0-STARK derive & dispute-only 58-query Johnson-bound 112x4096 VetKdExtractShareAir
│   │       ├── mtc_plants/    # IETF PLANTS (`draft-ietf-plants-merkle-tree-certs-09`) TrustAnchorId (PEN 56555), C2SP `0x06` ML-DSA-44 signed-note cosigners, `SEQUENCE OF IA5String` prefix, 12-step clock-anchored O(log R) verifier, height-8 tiled log & O(Δ) zero-clone ledger overlays
│   │       ├── x509.rs / csr.rs / pki_chain.rs / time_util.rs
│   │       ├── lib.rs         # Public module exports & integration test suite
│   │       └── main.rs        # Simulation exporter & `--serve` node entrypoint
│   ├── qtn-mpc/               # Hardware-accelerated accountable pure-Rust MPC (arXiv:2601.20917)
│   │   └── src/
│   │       ├── gf2_128_hw.rs / gf256.rs # Hardware `vmull_p64`/`pclmulqdq` GF(2^128) SPDZ MACs, 128-way bit-sliced comparators & SWAR GF(2^8) Shamir/RS checks
│   │       ├── aead_channel.rs# 1-RTT mutual ML-KEM-768 + ML-DSA-65 handshake -> ChaCha20-Poly1305 streams, EchoTranscriptHasher & dispute frames
│   │       ├── dabit_esc.rs / shamir_mpc.rs # ESC Cut-and-Choose daBits (~4.0 triples/daBit), Beaver triples & Kogge-Stone/CSA HighBits
│   │       ├── dkg.rs / vetkd_trapdoor_dkg.rs # Dynamic `t-of-n` ML-DSA-65 DKG (`NodeId > 20`) & Schur-complement Module-MP12 trapdoor DKG + MPK-invariant reshare
│   │       ├── offline.rs     # Dealerless AEAD 16-slot pre-signature pipeline (`PreSigBundleManifest`, unbiased 20-bit FIPS 204 nonces `~97%` bundle hit rate, zero `w_0` leakage)
│   │       ├── online.rs      # Pre-Open MAC/Echo gated online signing (`ExcludeSilent` liveness retry, zero rejected-`z` leakage, `Equivocation`/`InvalidShare`)
│   │       └── wire.rs        # Wire framing for Commonware `CH_MPC_OFFLINE`
│   ├── qtn-node/              # Commonware multi-host BFT stack (`qtn-validator`, `qtn-signer`, `qtn-gateway`) & Byzantine + faulty-storage chaos sim
│   │   └── src/
│   │       ├── mldsa_scheme.rs# Attributable deterministic FIPS 204 ML-DSA-65 Simplex Scheme & equivocation bridge
│   │       ├── pq_transport.rs# Multiplexed commonware-p2p over X25519 + FIPS 203 ML-KEM-768 + ML-DSA-65 PQ-hybrid Upgrader (channels 0..=10 incl. CH_MEMPOOL_BATCH=9 & CH_LANDMARK_WOTS=10)
│   │       ├── mtc_tiled_store.rs # Height-8 (`8,192 B` immutable tile) `C2SP mtc-tlog` dual-track store (`Track A log 1..=0x8000`, `Track B log 0x8001..=0xFFFF`) & `MtcMirrorCosignerNode`
│   │       ├── storage_engine.rs # Four-pillar QtnStorageEngine<E, S> (QtnStateDb p64k/mmb, ColdCanonicalArchive + 24h PrunableAuthArchive + permanent LandmarkAnchorStore, height-8 RFC 9162 L1HeaderTiledLog, dual-track MtcTiledLogStore + journal, HeadMeta)
│   │       ├── consensus_node.rs # Simplex Automaton/Relay/Reporter (1,024-tx single-pass MapSavepoint filter, sender-hashed primary/backup MicroBatch, CompactProposal, RoundRobin PrebuiltNextProposal & LandmarkAnchored cold catch-up)
│   │       ├── signer_vault.rs# Commonware ping-pong Metadata Argon2id (64 MiB) encrypted vault + 128B fixed::Journal<E, ConsumedNonceFrame> WAL + epoch erasure
│   │       ├── local_tbs.rs   # Independent local X.509/CRL TBS reconstruction (no blind signing)
│   │       ├── mpc_offline.rs # Signed `CH_MPC_OFFLINE` Profile P2 runtime & two-layer asymmetric 58-query `FinalityAggregateAir` landmark checkpoints
│   │       ├── validator_rpc.rs / gateway_edge.rs # Verifiable KeyValueProof/ExclusionProof/L1HeaderTiledLog/AnchoredMtcInclusionProof + 3-tier CBOR/JSON (`simplex-landmark` 0-sig < 1 KB / `simplex-stark` / `simplex-mldsa65`) proofs + `/chain/tlog/*` & Keep-Alive batch gateway proxy
│   │       ├── chaos_sim.rs   # Deterministic Byzantine + silent-exclusion + active-slashing + `storage::faulty` torn-write chaos simulation suites
│   │       └── bin/{qtn-validator,qtn-signer,qtn-gateway}.rs # incl. `qtn-signer --driver` autonomous L2 threshold / StrongBeacon order driver
│   └── qtn-cli/               # Standalone zero-runtime-dependency CLI binary (`qtn-cli`, strictly zero `commonware-*` deps)
│       └── src/main.rs        # Uses only `qtn_core::*` public APIs (incl. PLANTS `mtc-verify`, `beacon` / PQ TSA & offline Module-MP12 `vetkd`)
├── sdks/                      # Multi-language SDKs (rust, ts, python, go, swift, kotlin)
├── apps/                      # First-party clients (mobile/PWA operator app, explorer, wallet)
├── scripts/
│   ├── e2e_acme_client.py     # 16-stage live ACME v2 + Chain RPC + CLI + cold-restart E2E
│   ├── verify_lattice_security.py # Reproducible Core-SVP MLWE + PQ-vetKD flooding + Plonky3 STARK security audit (+ `--emit-sage` for malb/lattice-estimator)
│   └── verify_openssl.py      # External OpenSSL 4.1+ X.509v3 / AIA / CDP / CRL verifier
└── docs/                      # Bilingual specs, AccountId design, API reference & user guides
```

- Declare shared Rust versions and third-party crates in root `Cargo.toml` (`[workspace.package]` / `[workspace.dependencies]`), and inherit them via `.workspace = true` in member crates.
- Keep `crates/qtn-cli` strictly decoupled via `qtn_core` public APIs and minimal dependencies.

---

## 2. Build, Test & Verification Commands

> **CRITICAL — 16 GB RAM Host Guardrail (Bounded Parallelism, Fast Incremental Profiles):**
> - Local development hosts may have **only 16 GB physical RAM**. **Do NOT** run unfiltered `cargo test --release --workspace --all-targets`, multi-GB Plonky3 STARK batch benchmarks, large multi-party distributed DKG/MPC stress runs, or full `64 L1 + 13 L2` (`run_64_l1_13_l2_byzantine_chaos`) mesh simulations during development — they can exhaust RAM, thrash swap, and freeze the host.
> - **Use the fast incremental `[profile.test]` + `cargo-nextest` (`.config/nextest.toml`) instead of monolithic `--release` (`codegen-units = 1`)**:
>   - `[profile.test]` compiles with `opt-level = 2`, `incremental = true`, `codegen-units = 256`, `debug = "line-tables-only"`, delivering ~92–97% of `--release` lattice/STARK runtime speed while keeping incremental rebuilds to seconds and rustc RSS modest.
>   - `.config/nextest.toml` runs up to `3` lightweight tests concurrently in isolated processes (`test-threads = 3`) while automatically serializing heavy STARK / chaos / cluster tests inside the `heavy-mem` group (`max-threads = 1`) so 16 GB hosts never OOM.
>   - For E2E binaries, use `--profile ci` (`opt-level = 2`, `codegen-units = 16`, `lto = false`, `target/ci/*`) with `QTN_PROFILE=ci` instead of slow `--release` (`codegen-units = 1`).
> - **Serialize all Cargo invocations**: NEVER run two `cargo` commands concurrently. Use `CARGO_BUILD_JOBS=2` (or `3` on Apple Silicon with `[profile.test]`) and `RAYON_NUM_THREADS=2` (or `RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2` for multi-process E2E helpers).
> - **NEVER override `RUSTFLAGS`**: `.cargo/config.toml` sets the workspace CPU ISA baseline to `+avx2,+pclmulqdq` (`x86_64` Haswell+) and `+neon,+aes` (`aarch64` ARMv8-A+Crypto / Apple Silicon). Overriding `RUSTFLAGS` wipes out SIMD acceleration (making STARK/MPC tests 3–6× slower) and invalidates the compiled target cache.

Run fast, 16 GB-safe commands from the repository root (`qtn/`):

```bash
# 1. Fast workspace compile & lint gate (ALWAYS pass with 0 warnings before finishing Rust changes)
CARGO_BUILD_JOBS=2 cargo check --workspace --all-targets

# 2. Fast targeted tests with bounded parallelism (`[profile.test]` + `.config/nextest.toml`)
#    (Light tests run 3-way parallel; heavy STARK/chaos/cluster tests serialize automatically!)
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p <crate> <specific_test_filter>
# Example lightweight chaos check (use instead of the heavy 64+13 simulation):
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo nextest run -p qtn-node v3_lightweight_byzantine_chaos
# Fallback if cargo-nextest is not installed:
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p <crate> --lib <specific_test_filter> -- --test-threads=2

# 3. Fast E2E / CLI binary build (`--profile ci`: 3-5x faster than `--release` `codegen-units=1`)
CARGO_BUILD_JOBS=2 cargo build --profile ci --workspace --bins

# 4. Lightweight E2E & cryptographic parameter checks
python3 -B scripts/verify_lattice_security.py
QTN_PROFILE=ci python3 -B scripts/e2e_acme_client.py
QTN_PROFILE=ci RAYON_NUM_THREADS=1 TOKIO_WORKER_THREADS=2 python3 -B scripts/e2e_threshold_nodes.py

# 5. External X.509v3 + CRL check (only after exporting certs_out/* via `./target/ci/qtn-core`)
python3 -B scripts/verify_openssl.py
```

**Operational caveats:**
- Everyday tests no longer need `--release`: `[profile.test]` already runs at `opt-level = 2` with incremental compilation and 256 codegen units. Reserve `--release` (`codegen-units = 1`) for final distribution builds (`release.yml`) and formal benchmarks.
- Always run Python with **`python3 -B`** to avoid leaving `__pycache__/` in the working tree.
- Do **not** run `./target/{ci,release}/qtn-core` without `--serve` unless you specifically need to regenerate `certs_out/` artifacts.
- `scripts/e2e_acme_client.py` auto-resolves binaries relative to repo root (`CARGO_TARGET_DIR` and `QTN_PROFILE` respected if set) and asserts that `/acme/directory` reports the active workspace version from root `Cargo.toml`. Keep workspace version updates synchronized across root `Cargo.toml`, `acme_server.rs`, and `e2e_acme_client.py` (and omit hardcoded version numbers from `docs/` during active pre-testnet development; internal protocol/schema/vault versions reset to `1` at public testnet launch).

---

## 3. Protocol & Engineering Invariants

1. **Deterministic integer consensus math**: Never use floating-point (`f32`/`f64`) inside consensus state transitions, `block_base_emission_uqtn`, `EmissionEmaState`, `GasRateState`, or reward splits. Use checked `u64` / `u128` arithmetic only (`f64` is permitted exclusively for human-readable CLI/log display).
2. **E-RoT pure-BME `Gas` model** (do not break or reintroduce removed legacy concepts):
   - No renewable `Quota` energy pool, no `F_burst`/`F_floor`, no external fiat oracle, no reverse `Gas -> QTN` redemption, and no privileged on-chain `Sponsor` role (`SponsorEabFeeBurn` is intentionally removed; fiat billing stays off-chain).
   - Every `AccountId` holds symmetric `minted_gas` (1-hop transferable via `TransferGas`) and `received_gas` (0-hop consume-only, **always spent before `minted_gas`**).
   - `BurnQtnForGas` at `total_gas() == 0` must inline-mint and consume its `1 Gas` tx fee (checked against `max_burn_uqtn`) so funded accounts cannot soft-lock.
   - Revocation (`GAS_COST_REVOCATION`) is **`0 Gas`** (prepaid at issuance) and must never be blocked.
   - Five-pool Proof-of-Service split is **`35 / 40 / 15 / 7 / 3`** (`validator / signer / archive / treasury / insurance`). `INSURANCE_POOL` overflow above `5%` of total supply is auto-burned (`insurance_overflow_burned_uqtn`) and **excluded** from `EmissionEmaState` burn recycling.
   - Dual-layer `GasRateState`: `mint_rate_uqtn >= reserve_rate_uqtn` always; both are committed into `block_state_root` (`QTN-BLOCK-STATE-ROOT-V8|`).
   - Tiered unbonding: L1/delegation = `14 days`, L2 signer (`is_l2_signer = true`) = `28 days`; enforced against physical BFT wall-clock milliseconds (`unbond_unlock_unix_ms` when `genesis_unix_ms > 0`, falling back to `unbond_unlock_height` only on clockless test snapshots). Never allow a shorter cooldown tx to reduce an already-longer unlock timestamp/height.
   - Staking rewards (`rewards.rs`): the `35%` share accrues in `VALIDATOR_POOL` (pro rata to `locked_bond_uqtn + delegated_uqtn`) and the `40%` share in `SIGNER_POOL` (pro rata to L2 signers' bond); each pool balance must always equal its pending rewards + rounding carry (checked on restore and by `assert_reward_pools_solvent` in tests). Rewards leave the pools only through `ClaimStakingRewards`.
   - Bounded monotonic BFT wall clock & slot decoupling (`clock.rs`, `consensus_node.rs`): Simplex block `height` advances contiguously (`1, 2, 3, ...`), while `timestamp_unix_ms` is strictly monotonic (`ts > parent_ts`) and bounded by `MAX_FUTURE_CLOCK_SKEW_MS = 5_000` on live BFT voting (never against local `SystemTime::now()` during historical catch-up/replay). Emission (`wall_slot_emission_slots`), 1 h `GasRateState` windows, 24 h `EmissionEmaState` epochs, and 30 d decay steps advance by 2-second wall slots (`wall_slot(genesis_unix_ms, timestamp_unix_ms)`), so same-slot burst blocks emit `0` slots (`emission_slots == 0`) without inflating supply. Gateway code that embeds a height (SMT proofs, height-locked calls) must pin it with `next_block_height()` + `GatewayOperation.at_height`, never `height + 1`.
   - Two-layer PQ randomness beacon (`FastBeacon` + `StrongBeacon`) & UTC timelock: every block commits a proposer stateless-seed `RANDAO` preimage (`ServiceStakedPosSeal.{randao_reveal, next_randao_commit}`, `QtnSimplexBlock.{randao_reveal, next_randao_commit}`) mixed with `latest_strong_beacon` into `fast_beacon` (`block.block_entropy == fast_beacon`). Every `W = 30` wall slots (`DEFAULT_STRONG_BEACON_WINDOW_SLOTS = 30`, falling back to `DEFAULT_BEACON_WINDOW_BLOCKS = 30` in clockless tests), `StrongBeacon` freezes collection, commits `seed_set_root` into the threshold derivation request, and resolves via deterministic public transport keypair `tpk_pub` (`derive_public_transport_keypair` via `SHA3-256 -> ChaCha20Rng` over `chain:<chain_id>|beacon-round:<round>` / `seed`), accepting at most `K = (f+1).min(n)` seeds from the certified L1 `beacon_l1_validators` roster (`>= 10 QTN` bond; a signed `SubmitBeaconSeed` fallback tx costs `50 Gas` (`GAS_COST_BEACON_SEED`), the proposer `SystemOp` is free), slashing garbage ciphertexts (`SLASH_BPS_BEACON_GARBAGE = 100`), marking rounds with `< min_contributors` as `weak = true` (without advancing `latest_strong_beacon`), and deleting `NS_BEACON_BUF` in the same `StateDelta`. Public UTC timelocks (`VetKdIdentityScope::TimeLockUnixSec`, `chain:<chain_id>|timelock-utc:<secs>` / `public`) are write-once archived as compact `29,568 B` 22-bit packed payloads (`PackedVetKdIdentityKeyV3`) in `NS_BEACON` once `last_block_timestamp_ms >= unlock_unix_secs * 1_000`. Document timestamps (`AnchorTimestampDigest` tx / `POST /pki/tsa/timestamp`, `1 Gas`, read via `GET /pki/tsa/timestamp/{digestHex}`) bind strictly to the finalizing block's `timestamp_unix_ms` and verify offline under either `"standalone-v8"` or `"simplex-mldsa65-v1"` (CLI defaults to `UNPINNED` error unless consensus key / validator set is pinned or `--allow-unpinned` is passed).
3. **Single source of truth & `AccountId` safety**:
   - `AcmeGatewayState` reads authoritative `credentials` and `pq_lock` directly from `QuantumTrustChain.accounts` — never duplicate keys or ratchet state in off-chain maps.
   - System reserved IDs `0..=u32::MAX` (`AccountId::is_system_reserved()`) must remain rejected as tx senders, registration targets, transfer/mint recipients, guardians, and delegation targets.
   - Once `pq_lock = true`, classical `COSE -7` (`ES256`) must remain rejected across **all** state-mutating paths. Preserve lockout guards preventing revocation of the last credential (or last `ML-DSA-65` credential under `pq_lock`).
   - **Every ledger mutation goes through a block**: user actions are `SignedPasskeyTx` transactions (executed via zero-clone `OverlayMap` / `CertRegistryOverlay` + `MtcDualTrackFrontier`); gateway-side mutations (faucet, ACME account opening / welcome burn, EAB sponsor seeding, `AppendMtcLogEntry`, certificate records & ownership, identity bindings, revocations, `keyChange`) are typed `SystemOp`s applied with `apply_system_op` and sealed by `settle_gateway_operation` (ops + fee atomically, undo on failure). `acme_server.rs` must never write `chain.accounts`, `cert_registry`, `cert_owners` or `identity_registry` directly. Adding a mutation path means adding a `SystemOp` variant, and `replay_block` must still reproduce every state root (covered by `test_block_replay_reproduces_every_state_root_and_rejects_tampering`).
   - Identity URIs (`identity.rs`): `scheme://<dns-name>` / `did:web:` need fresh proof of DNS control, `qtn://<AccountId>/` belongs to that account, `urn:` / non-web `did:` are first come + owner only, and `dns:` is reserved for ACME. Re-binding supersedes (revokes, reason `4`) the previous record in the same block.
4. **Compact CBOR & `StableCodec` (`crates/qtn-core/src/stable_codec.rs`)**:
   - Key `0` is reserved; use positive integer CBOR keys (`cbor2::Cbor`) matching between domain structs and `*Repr`.
   - With `cbor2::Cbor` on enums (`SystemPrimitivePayload`), reusing an integer key across two variants requires the **exact same Rust field name** in both variants (e.g., `shortlived` uses key `35` in both `RegisterMtcCert` and `RequestThresholdX509Cert`).
   - Encode binary fields strictly with `serde_bytes::ByteBuf` / `serde_bytes::ByteArray<N>` (never raw `Vec<u8>` or `[u8; N]`).
   - Bump `STORAGE_SCHEMA_VERSION` in `crates/qtn-core/src/storage.rs` whenever making an incompatible change to persisted CBOR schemas.
   - When adding many fields to `serde_json::json!({ ... })` in `acme_server.rs`, split nested objects into local `let *_json = json!({ ... });` bindings instead of raising `#![recursion_limit]`.
5. **Security & zero-dependency discipline**:
   - Zeroize secret keys, nonces, rejected signing slots, and loaded genesis seeds on drop (`zeroize`).
   - Preserve per-replica `fsync`ed WAL tombstones (`fixed::Journal<E, ConsumedNonceFrame>` in `qtn-signer`, `wal/replica-*.wal` in single-host `qtn-core`), private-IP SSRF blocking for public HTTP-01 (the default; loopback only with `--loopback-http01` / `--dev`), minimal-DER CSR validation, and pure `serverAuth` EKU isolation on Track A profiles.
   - Threshold signing: every threshold `ML-DSA-65` signature passes the release gate (independent `fips204` verification under the committee key) inside `aggregate_bundle_and_finalize` before it is returned. Pre-signature bundles and vetKD session ids are single-use: after a failed round, retry with a fresh bundle or session (`VETKD_RETRY_SHIFT`, base IDs strictly `< VETKD_BASE_SESSION_LIMIT = 2^56`) and other replicas, never re-send one to a different signer set. Signer selection (`choose_live_signers`, per-call exclusion, suspected replicas) only affects liveness; replay checks the recorded receipts, not who signed.
   - Secure defaults: the faucet, ACME welcome grant, loopback HTTP-01 and the well-known devnet EAB key stay **off** unless `--dev` (or the individual flag) is passed.
   - WebPKI rules: RFC 8659 CAA is checked before the challenge and must be at most `CAA_MAX_AGE_SECS` (8 h) old at finalize; validity periods are inclusive (`notAfter = notBefore + days * 86_400 - 1`); serials derive from `block_entropy` (`fast_beacon`, binding `latest_strong_beacon` + `RANDAO` reveal, never from predictable public data alone); subscriber revocation reasons are limited to `0, 1, 3, 4, 5, 9` (`validate_subscriber_revocation_reason`) and revocation is never blocked by billing or the block rate; the ICA CRL is signed by the ICA and the ICA's own revocation status by the root (`/pki/root-crl.pem`); CRLs are re-signed on every revocation and, when served, once older than half of their 7-day validity, with strictly increasing `cRLNumber`s.
   - dACME attestors only corroborate domain control: every DNS name needs its own quorum of distinct attestors from `dacme_attestor_pks` (`dacme_quorum()` = `bft_quorum(dacme_attestor_pks.len())`, `9` of `13` on the devnet; empty set fails closed on both on-chain and HTTP ACME paths). Never derive that quorum from a signing threshold, and never draw a signing quorum from the attestors.
   - Avoid adding new external dependencies unless strictly justified.
   - Keep `stack` usage small in lattice code (heap-allocate large NTT matrices so unit tests pass under the default 2 MiB Rust thread stack).

---

## 4. Documentation

- **Keep bilingual docs synchronized** whenever modifying tokenomics, CLI subcommands, HTTP routes, CBOR keys, `SystemOp` variants or domain-separation tags:
  - `README.md` & `README.zh-CN.md` (overview, quickstart, docs table)
  - `docs/whitepaper.md` & `docs/whitepaper.zh-CN.md`
  - `docs/threshold-mldsa65.md` & `docs/threshold-mldsa65.zh-CN.md` (general-reader threshold `ML-DSA-65` guide)
  - `docs/pq-vetkd.md` & `docs/pq-vetkd.zh-CN.md` (general-reader `PQ-vetKD` guide)
  - `docs/merkle-tree-certificates.md` & `docs/merkle-tree-certificates.zh-CN.md` (general-reader IETF PLANTS `MTC` guide)
  - `docs/trusted-time-and-randomness-beacon.md` & `docs/trusted-time-and-randomness-beacon.zh-CN.md` (general-reader BFT trusted time, `FastBeacon` / `StrongBeacon`, UTC `tlock` & PQ TSA guide)
  - `docs/blueprint.md` & `docs/blueprint.zh-CN.md`
  - `docs/threshold-protocol-21.md` & `docs/threshold-protocol-21.zh-CN.md`
  - `docs/multi-node-architecture-rfc.md` & `docs/multi-node-architecture-rfc.zh-CN.md` (multi-host BFT, ZK-VSR resharing & Profile P2 MPC roadmap)
  - `docs/storage-architecture-rfc.md` & `docs/storage-architecture-rfc.zh-CN.md` (RFC-002 four-pillar QMDB Current / MMB / Archive storage engine & fixed-frame WAL)
  - `docs/governance-and-roles.md` & `docs/governance-and-roles.zh-CN.md`
  - `docs/user-guide.md` & `docs/user-guide.zh-CN.md`
  - `docs/api-reference.md` (endpoint table, payload examples, RFC 8610 CDDL, error codes)
  - `docs/account-id-design.md` & `docs/account-id-design.zh-CN.md` (if `AccountId` / `AccountState` changes)
- **Multi-language expansion**: Place new client libraries under `sdks/<lang>/` and end-user/operator applications under `apps/<app>/` with their own language-native manifests and READMEs, referencing `docs/api-reference.md` as the wire contract.
