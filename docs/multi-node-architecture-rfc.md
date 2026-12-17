# RFC-001: Multi-Node Byzantine-Tolerant Architecture & Accountable `ML-DSA-65` Committee Resharing

**[English](multi-node-architecture-rfc.md) | [简体中文](multi-node-architecture-rfc.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Blueprint](blueprint.md) · [Threshold ML-DSA-65](threshold-mldsa65.md) · [PQ-vetKD](pq-vetkd.md) · [MTC Certificates](merkle-tree-certificates.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

- **Status**: **Implemented (M1, M2, M3 & M4 Completed on `main`)** — Ready for First Public Multi-Host Testnet Launch (External Audit & Track A HSM/CCADB Certification Gate Mainnet)
- **Baseline**: `qtn-core` + `qtn-zk` + `qtn-mpc` + `qtn-node` (Clean-Slate core subsystems & [RFC-002](storage-architecture-rfc.md) Four-Pillar Storage; internal wire, storage, and vault version headers reset to `1` at public testnet launch)
- **Core Stack**:
  - **Zero-Knowledge Proofs**: **Plonky3** (pure-Rust native AIR STARKs over 31-bit `KoalaBear` quintic extension + `Poseidon2KoalaBear<16>` + SIMD LogUp; post-quantum, transparent, no trusted setup)
  - **Multi-Host BFT Consensus, P2P & Storage**: **Commonware** (`commonware-consensus::simplex`, `commonware-p2p`, `commonware-runtime` deterministic + `storage::faulty` simulator, `commonware-storage` four-pillar `qmdb::current` + `mmb::full` + `archive` + `fixed::Journal`)
  - **Threshold Nonce & Rejection Sampling**: Workload stratification + **`arXiv:2601.20917` Profile P2** zero-hardware-trust offline MPC (`crates/qtn-mpc`)
  - **Public Testnet Launch Gate**: Complete M1–M4 end-to-end (no TEE Profile P1 detour) and pass deterministic Byzantine simulation + live multi-host fault testing before launching the first public multi-host testnet; external cryptographic audit and Track A HSM/CCADB certification gate mainnet launch.

> This RFC describes the original M1–M4 prototype. The [Simplex threshold protocol implementation notes](threshold-protocol-21.md) describe the current execution and release boundaries. The production signing service remains disabled. `qtn-signer --ceremony` runs a one-session authenticated TCP mesh with pinned addresses. `--worker` uses private local pipes and obtains finality from pinned validators. Neither interface is a public HTTP signer. Authenticate the full peer mesh before reserving the ceremony number. Sync the reservation before the first MPC vote.
>
> Active MPC uses PRSS suite `2` (AES-256 counter mode) in the bit-sliced engine and authenticated domain `7` with canonical 18-byte `Fq6` and 3-byte base-field `F_q` encodings. PRSS/DN07 preparation takes six exchanges and winner release takes four. Earlier packets carry the challenge commitments. Coordinate upgrades across peers, preserve vaults and journals, and close in-flight attempts before preparing new inventory. First-batch masks may be prepared while waiting for finality. Delivery still requires independent finality verification.

---

## 1. Problem Statement: Why Pairing-Based Resharing (BLS12-381) Does Not Translate to `ML-DSA-65`

Changing committee membership (`t-of-n` → `t'-of-n'`) while preserving a long-lived public key requires the outgoing committee to redistribute its secret shares. **Detecting whether the resulting key still works is trivial** — the new quorum simply signs a test message and verifies it under the unchanged `pk_bytes` using an independent `fips204` verifier. **Identifying which malicious participant cheated so the chain can slash its bond — without leaking honest secret shares (Identifiable Abort) — is fundamentally harder over lattices.**

In pairing-based systems such as ICP's BLS12-381 Groth21 NiDKG, three algebraic properties make public verification and attribution straightforward. Every one of those three pillars breaks on NIST FIPS 204 `ML-DSA-65` over $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ ($q = 8{,}380{,}417$, $K = 6$, $L = 5$):

| Cryptographic Pillar | Pairing Group (BLS12-381 $\mathbb{G}_2$) | Lattice Ring (`ML-DSA-65`, $R_q^L$) | Root Failure Mode |
| :--- | :--- | :--- | :--- |
| **1. Binding Share Commitments** | $VK_i = g_2^{s_i}$ is simultaneously **hiding** (DL hardness) and **perfectly binding** (group bijection) for arbitrary uniform $s_i \in \mathbb{Z}_r$. | (a) Raw linear maps $A \cdot s_{1,i}$ are **not hiding**: Shamir shares $s_{1,i}$ are uniform mod $q$ (not short), and $A \in R_q^{6\times 5}$ has full column rank, so NTT Gaussian elimination recovers $s_{1,i}$ directly.<br>(b) Full-rank Pedersen $C_i = A s_{1,i} + B \cdot \text{blind}_i$ ([dkg.rs](../crates/qtn-core/src/dkg.rs)) is **perfectly hiding but not binding**: because $B \in R_q^{6\times 6}$ is publicly invertible, a malicious party can shift $s_{1,i} \mapsto s_{1,i} + \Delta$ and compensate $\text{blind}_i \mapsto \text{blind}_i - B^{-1} A \Delta \pmod q$ while keeping $C_i$ unchanged (pinned by `compensated_tampering_detected_but_still_needs_zk_attribution` in [signer.rs](../crates/qtn-core/src/signer.rs)). | No homomorphic lattice commitment is simultaneously hiding and binding for arbitrary uniform mod-$q$ shares without a short opening witness. |
| **2. Cross-Epoch Homomorphic Accumulation** | $VK'_j = \prod_{i \in S_{\text{old}}} \big(\prod_{k=0}^{t'-1} C_{i,k}^{j^k}\big)^{\lambda_i}$ operates in the exponent with **zero norm growth**, allowing unbounded resharing epochs. | Short-randomness lattice commitments (BDLOP / Ajtai) rely on MSIS binding, which requires opening randomness $r$ to stay **short** ($\|r\|_\infty \le \beta_{\text{SIS}}$). Evaluating $g_i(j) = \sum a_{i,k} j^k$ (e.g., $13^8 \approx 2^{30} \gg q$) and combining $s'_{1,j} = \sum \lambda_i g_i(j)$ with Lagrange scalars $\lambda_i \in [1, q-1]$ ($\sim 2^{22}$) immediately blows up the norm past $q$, destroying MSIS binding by the very next epoch. | Homomorphic multiplication destroys lattice shortness; clearing denominators via integer Shamir requires multiplying by $n!$ ($13! \approx 2^{33} \gg q = 2^{23}$), which does not fit inside FIPS 204's fixed modulus $q$. |
| **3. Verifiable Encrypted Delivery** | Chunked ElGamal encryption in the exponent + NIZK proves on-chain that every ciphertext decrypts to the committed share evaluation, eliminating complaint rounds. | Post-quantum KEMs (`ML-KEM`) are not exponent-homomorphic. Point-to-point ciphertext delivery alone creates unresolvable "he-said / she-said" disputes when a recipient claims a dealer sent garbage. | Requires deterministic on-chain dispute replay or in-circuit verifiable encryption. |

> **Architectural Principle**: Rather than forcing multi-epoch algebraic homomorphism onto lattice commitments, QTN replaces homomorphic share commitments with **32-byte collision-resistant Poseidon2 hash commitments**, proves polynomial dealing and Lagrange accumulation at each epoch boundary with **Plonky3 transparent STARKs**, and resolves encrypted delivery disputes deterministically via **FIPS 203 `ML-KEM.Encaps_internal`**.

---

## 2. Accountable Committee Resharing: Plonky3 Hash-Committed ZK-VSR + `ML-KEM` Dispute Resolution

### 2.1 Epoch-Invariant Hash Commitments (Zero Norm Blowup)

On-chain consensus state anchors each active committee member $i \in \{1, \dots, n\}$ in epoch $e$ via a single **32-byte Poseidon2 hash commitment** instead of relying on invertible-$B$ Pedersen commitments for accountability:

$$C_i^{(e)} = \mathsf{Poseidon2}\Big(\texttt{"QTN-SHARE-COM-V1|"} \parallel \mathsf{key\_id} \parallel e \parallel i \parallel s_{1,i}^{(e)} \parallel \rho_i^{(e)}\Big)$$

where $s_{1,i}^{(e)} \in R_q^L$ consists of $5 \times 256 = 1{,}280$ canonical 23-bit mod-$q$ coefficients (`3,680 B` packed) and $\rho_i^{(e)} \xleftarrow{\$} \{0,1\}^{256}$ is member $i$'s local blinding salt.

- **Hiding**: $\rho_i^{(e)}$ hides $s_{1,i}^{(e)}$ with zero information leakage in the random oracle model.
- **Post-Quantum Binding**: 128-bit collision resistance; no invertible matrix $B$ exists, so no adversary can open $C_i^{(e)}$ to any $\tilde{s}_{1,i} \neq s_{1,i}^{(e)}$.
- **Unbounded Epochs**: Re-committing each epoch avoids all norm growth across arbitrary sequences of $(t, n) \to (t', n')$ transitions.
- **Multi-Modulus Reuse**: Switching the circuit modulus between $q = 8{,}380{,}417$ (`ML-DSA-65`) and $Q = 2^{30} - 2^{18} + 1$ (Module-MP12 `PQ-vetKD`, alongside legacy $Q_C = 2^{52} - 4095$ support) covers both **`ML-DSA-65`** and **`PQ-vetKD`** committee resharing under one protocol.

Every L2 signer registers two long-term keys on-chain:
1. `node_auth_pk`: Persistent `ML-DSA-65` identity key (every protocol message is `COSE_Sign1`-signed and non-repudiable).
2. `node_kem_ek`: Validated **FIPS 203 `ML-KEM-768`** encapsulation key (canonical modulus checked on-chain at registration).

### 2.2 Four-Phase Verifiable Resharing Protocol (`t-of-n` → `t'-of-n'`)

All protocol broadcasts are ordered through L1 BFT consensus (Commonware `simplex`), eliminating dealer equivocation and selective message delivery.

```mermaid
sequenceDiagram
    autonumber
    participant Old as Old Committee Dealer i in [n]
    participant Chain as L1 BFT Chain (Commonware Simplex + chain_kernel)
    participant New as New Committee Member j in [n']

    Note over Old,New: Phase 1 — Dealing & Plonky3 Linear Binding (first t valid dealings form S_old)
    Old->>Old: Sample deg(g_i) <= t'-1 with g_i(0) = s_{1,i}
    Old->>Old: Compute D_{i,j} = Poseidon2(g_i(j) || rho_{i,j}) and ct_{i->j} via ML-KEM.Encaps_internal(ek_j, m_{i,j})
    Old->>Chain: SubmitReshareDealing(rotation_id, epoch, {D_{i,j}}, {ct_{i->j}}, pi_deal_i) [COSE_Sign1]
    Chain->>Chain: Verify pi_deal_i: (1) g_i(0) opens C_i^(e), (2) deg(g_i) <= t'-1, (3) D_{i,j} = Poseidon2(g_i(j) || rho_{i,j})
    Note over Chain: Lock S_old once t valid dealings land (tolerates up to f offline/malicious old dealers)

    Note over Old,New: Phase 2 — Optimistic Decryption & Deterministic ML-KEM Dispute (zero cost on happy path)
    Chain-->>New: Broadcast S_old with {D_{i,j}, ct_{i->j}}
    New->>New: Decrypt ct_{i->j} and verify Poseidon2(g_i(j) || rho_{i,j}) == D_{i,j}
    alt Happy path (all shares match)
        Note over New: Proceed directly to Phase 3
    else Mismatch detected (identifiable abort & slashing)
        New->>Chain: FileReshareComplaint(rotation_id, epoch, dealer=i, receiver=j) [COSE_Sign1]
        Old->>Chain: RespondReshareComplaint(rotation_id, epoch, j, m_{i,j})
        Chain->>Chain: Replay ML-KEM.Encaps_internal(ek_j, m_{i,j}), check ct_{i->j}, decrypt, check D_{i,j}
        alt Replay succeeds (ciphertext was valid)
            Chain->>Chain: Abort without penalizing j. Delivery cannot be proven.
        else Replay proves a malformed opening
            Chain->>Chain: Slash(i) — bad dealing ciphertext (50% burn / 50% INSURANCE_POOL)
        end
        Note over Chain: Timeout permits an abort without slashing. Retry with fresh material.
    end

    Note over Old,New: Phase 3 — New-Epoch Accumulation & Commitment
    New->>New: Compute s'_{1,j} = sum_{i in S_old} lambda_i * g_i(j) mod q
    New->>New: Compute C_j^(e+1) = Poseidon2(e+1 || j || s'_{1,j} || rho'_j)
    New->>Chain: CommitResharedEpoch(rotation_id, epoch+1, C_j^(e+1), pi_acc_j) [COSE_Sign1]
    Chain->>Chain: Verify pi_acc_j: Lagrange sum of openings of {D_{i,j}} opens C_j^(e+1)

    Note over Old,New: Phase 4 — Activation Gate & Old-Epoch Erasure
    New->>New: Negotiate fresh pairwise PRF seeds, drain old pre-signature stash, run 1 test signature (fips204 verify)
    New->>Chain: ActivateResharedEpoch(rotation_id, epoch+1, test_sig)
    Old->>Old: Zeroize epoch e shares and retired WAL state
```

#### Soundness & Privacy Guarantees

1. **Old-Dealer Cheating Prevented Upfront**:
   - L1 validators deterministically verify $\pi^{\text{deal}}_i$: the constant term $g_i(0)$ matches $C_i^{(e)}$, all 1,280 coefficient polynomials have degree $\le t'-1$, and every $D_{i,j}$ matches $g_i(j)$.
   - Invalid dealings are rejected before entering $S_{\text{old}}$; because any $t$ valid dealings out of $n$ suffice, up to $f$ Byzantine or offline old dealers can neither corrupt the key nor stall progress.
2. **Deterministic Attribution on Delivery Disputes (`ML-KEM.Encaps_internal`)**:
   - Dealers encrypt sub-shares deterministically from a 32-byte seed $m_{i,j}$:
     $$(K_{i,j},\; c_{\text{kem}}) = \mathsf{ML\text{-}KEM\text{-}768.Encaps\_internal}(ek_j,\; m_{i,j}), \quad c_{\text{sym}} = \mathsf{AEAD\_Enc}\big(K_{i,j},\; \text{nonce}=0,\; \text{aad}=(e,i,j,D_{i,j}),\; g_i(j)\|\rho_{i,j}\big)$$
   - Each encrypted sub-share is `~4.8 KB` (`1,088 B` KEM ciphertext + `3,680 B` share + `32 B` salt + `16 B` tag), totaling `~62 KB` per dealer for $n' = 13$. (On-chain bandwidth can be further trimmed by posting only `H(ct_{i->j})` in Phase 1, delivering `ct_{i->j}` over P2P, and forcing on-chain publication only on a data-availability challenge.)
   - For a signed complaint and answer, replay the one-time 32-byte encapsulation seed against the original ciphertext, recipient key and commitment. A valid opening cannot establish delivery. Abort and retry with fresh material. A proven invalid opening is attributable to its dealer.
   - A stalled ceremony can abort without penalties. Discard its secret material. A new attempt needs fresh consent and polynomials. Recovery requires enough eligible participants and eventual communication.
3. **Non-Interactive Evolution Path (PQ-NiDKG)**:
   - Adding 13 lightweight RLWE encryptions + Poseidon2 stream-cipher constraints directly inside $\pi^{\text{deal}}_i$ can later eliminate Phase 2 complaints completely without altering on-chain commitments or epoch state transitions.

### 2.3 Unified Plonky3 Subsystem (`crates/qtn-zk`)

Standardizing on **Plonky3** over the 31-bit **`KoalaBear`** prime field ($p = 2^{31} - 2^{24} + 1$) with its quintic extension (`QuinticTrinomialExtensionField<KoalaBear>`, $p^5 \approx 2^{154.94}$), `Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>`, and SIMD vectorized LogUp range tables (`Range13` / `Range15`) explicitly distinguishes two FRI soundness profiles (`ZK-01`):
- `SignAndShareAir`, signing dispute proofs, resharing proofs and `VetKdExtractShareAir` use 58 FRI queries with a Johnson-bound estimate. The [parameter check](../scripts/verify_lattice_security.py) gives per-circuit assumptions.
- Offline `DkgBind` and `NonceBind` proofs use 30 queries and rely on the FRI proximity-gap conjecture for the higher estimate.

| Circuit in `crates/qtn-zk` | Frequency | Purpose | Measured / Target Cost Envelope |
| :--- | :--- | :--- | :--- |
| **`MlDsaKoalaAir`** | DKG, nonce binding and dispute response | 130 main columns, 41 quintic permutation columns and 168 rows per block | [Worker measurements](threshold-protocol-21.md#measurements-and-limits) |
| **`ReshareDealAir` & `ReshareAccAir`** *(Shipped in M2, upgraded to `KoalaBear`)* | Infrequent (committee rotation) | Verifiable `ML-DSA-65` ($q$, $\mathbb{F}_{p^5}$) and `PQ-vetKD` committee resharing with full ZK hiding (`HidingFriPcs`, `129.35`-bit composite soundness) | `MAX_RESHARE_PAYLOAD_BYTES = 512 KiB` |
| **`SignDisputeAir` (On-Demand)** *(Circuit M2; online P2P & on-chain pipeline completed in M3)* | Fault-only | Fault-only proof (`128.93`-bit composite soundness) closing compensated-tampering attribution with **0 ms happy-path overhead** | **Measured (`--release`)**: `0 ms` normal path |
| **`VetKdExtractShareAir`** *(Module-MP12, dispute-only after `VK-06`)* | On-demand dispute resolution for `PQ-vetKD` identity-key extraction (`0` STARKs on optimistic happy path) | `112 cols × 4,096 rows` (`133.30`-bit conjectured composite soundness) proving 1-round dense-ternary `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE transport-blinded Module-MP12 key-share extraction over $Q = 2^{30} - 2^{18} + 1$ | Supports arbitrary dynamic `t-of-n` & `NodeId > 20`; `<= 384 KiB` streamed witness envelope |
| **`FinalityAggregateAir`** *(Shipped in M4, upgraded to `KoalaBear`)* | Optional (light-client checkpoints) | Compresses `43-of-64` post-quantum WOTS-C finality checkpoint signatures (`133.46`-bit composite soundness) below `43` raw `ML-DSA-65` votes (`142 KB`) into a single STARK verified in milliseconds | Compact light-client finality checkpoint |

#### Slot-0 diagnostics in the simulator

A full 16-slot bundle (`SLOTS = 16`) can occasionally be rejected by ordinary FIPS 204 sampling (~3% probability). The simulator compares `HighBits(Az − ct_full)` with `w1` to help investigate a failed round.

A low agreement rate can prompt a local retry with a fresh bundle. It supplies no evidence of an individual fault.


The Simplex threshold protocol binds a signed header to a batch, commitment list, proof and ciphertext root. Before private rejection checks the ledger requires matching `DeliveryReady` votes, unanimous `LockSelection` votes over the exact participant set and a unique finalized decision. A finalized rejection renews the next batch for at most 30 slots.

---

## 3. Eliminating the Trusted Nonce Dealer: Workload Stratification & Profile P2 Offline MPC

In the single-host simulator, [stash.rs](../crates/qtn-core/src/stash.rs) generates nonce vectors $y$ inside the gateway process, allowing a compromised gateway to solve $c s_1 = z - y$ from a single signature, while [signer.rs](../crates/qtn-core/src/signer.rs) evaluates rejected `z_sum` slots in the clear inside the gateway. The production endgame combines **strict workload stratification** with **`arXiv:2601.20917` Profile P2** pure-MPC preprocessing.

### 3.1 Workload Stratification (Avoid Threshold Nonce MPC Where Unnecessary)

| Subsystem | Requires Single Standard 3.3 KB FIPS 204 Signature? | Production Architecture | Threshold Nonce MPC / Reshare Needed? |
| :--- | :---: | :--- | :--- |
| **L1 BFT Consensus (`43-of-64`)** | No (validators verify individually; light clients use STARK checkpoints) | **Commonware `simplex` + attributable independent `ML-DSA-65` signatures** (+ optional Plonky3 `FinalityAggregateAir`) | **None.** Eliminates `fast_plane.rs` unproved ROS/Wagner surface; equivocation is directly attributable for slashing. |
| **Track A Public Root & PLANTS MTC Checkpoints** | No for MTC cosignatures; ultra-low frequency for Root CA cert/CRL signing | **Off-the-shelf FIPS 140-3 Level 3 HSMs executing `CA + >= 2` independent `ML-DSA-65` Mirror Cosignatures** ([mtc_plants](../crates/qtn-core/src/mtc_plants/mod.rs)) | **None.** Aligns directly with `draft-ietf-plants-merkle-tree-certs` & Chrome CQRP hardware compliance. |
| **Module-MP12 Offline `PQ-vetKD` (`t-of-n`)** | Fixed long-lived `MPK = (rho_A, B)`, **0 online rejection sampling** | 0-STARK offline FO-IBE + optimistic 0-STARK derive (dispute-only `VetKdExtractShareAir`) + Schur-complement trapdoor DKG & MPK-invariant resharing | **Linear trapdoor reshare** (no `ML-DSA-65` `HighBits` nonce MPC). |
| **Online X.509 ICA & Track B Threshold CA (`9-of-13` / `11-of-16`)** | **Yes** — RFC 9881 X.509v3 / CRL wire format permits exactly one 3,309 B FIPS 204 `signatureValue` | **`arXiv:2601.20917` Profile P2 offline MPC pre-signature pool** + 1-round online signing + short-lived rotating ICAs | **Required** (primary target of `crates/qtn-mpc`). |

### 3.2 Evaluation of Dealerless Threshold `ML-DSA-65` Designs

| Criterion | **Selected Endgame**: Offline MPC Pre-Signature Pool (`arXiv:2601.20917` Profile P2) | 3-Round MLWE-Masked Direct Signing ($w_i = A y_i + y'_i$) | Replicated Secret Sharing Local Rejection (e.g., *Mithril*) |
| :--- | :--- | :--- | :--- |
| **Exact FIPS 204 Distribution** | **100% exact** ($y \sim \mathcal{U}[-\gamma_1+1, \gamma_1]$; zero security-margin loss) | Adds masking noise $y'$ exposing extra $(cA)s_1 - y'$ samples per signature; narrows $\gamma_2$ margin and increases rejection rate | Compatible with standard verification via hyperball sampling |
| **Committee Scalability (`9-of-13` / `11-of-16`)** | **$O(n)$ share count** (Shamir shares scale cleanly to 13/16/31+ nodes) | **$O(n)$ share count** | **$\binom{n}{t-1}$ blowup**: `9-of-13` requires **1,287** sub-shares; `11-of-16` requires **8,008** sub-shares |
| **Online WAN Latency** | **1 online round** (milliseconds); all heavy `mod 2γ₁` and `HighBits(Ay)` work runs offline in the background | **>= 3 online rounds** per attempt; multiplied on rejection retries over WAN | 2–3 online rounds with combinatorial share bandwidth |
| **Rejected-Slot Privacy** | Rejection bounds checked inside MPC; rejected `z_sum` never opens in the clear | Complex leakage analysis across public $w_i$ and retries | Local rejection avoids global abort only at small committee sizes |
| **Alignment with QTN Codebase** | **Direct evolution** of QTN's existing Shamir + pairwise-mask + stash architecture ([shamir.rs](../crates/qtn-core/src/shamir.rs), [stash.rs](../crates/qtn-core/src/stash.rs)) | Requires replacing stash and 1-round signing pipeline | Incompatible with Shamir architecture at L2 committee sizes |

### 3.3 `crates/qtn-mpc`: Pure-Rust Profile P2 Design (Zero Hardware / External Dependencies)

Profile P2 requires **no TEE attestation, no third-party vendor hardware, and no unfinalized standards** (NIST FIPS 203/204, Plonky3, and Commonware are all open and finalized). `crates/qtn-mpc` exploits the exact structure of FIPS 204 `ML-DSA-65` parameters:

1. **Offline `mod 2γ₁` Uniform Sampling (Minimal Boolean Depth)**:
   - In `ML-DSA-65`, $\gamma_1 = 2^{19}$, so $2\gamma_1 = 2^{20}$ is an **exact power of two**. Summing $f+1 = 5$ dealer-supplied uniform 20-bit integers produces at most a 23-bit integer; reducing modulo $2\gamma_1$ is simply **dropping the top 3 carry bits** in binary-shared form (using Shamir arithmetic shares + precomputed edaBits for constant-round arithmetic↔boolean conversion across $1{,}280$ coefficients per slot).
2. **Offline `HighBits(Ay)` Truncation & Binding Commitments**:
   - Computing $w = A y \pmod q$ is a **0-round local linear operation** on Shamir shares. Only the $K \times 256 = 1{,}536$ 23-bit coefficients per slot (`24,576` coefficients per width-16 bundle, `SLOTS = 16`) enter parallelized binary MPC division by constant $2\gamma_2 = 523{,}776$ to publish $w_1^{(b)}$ and commit each replica's nonce share as $Y_i^{(b)} = \mathsf{Poseidon2}(y_i^{(b)} \| \nu_i^{(b)})$. Running offline in the background completely decouples preprocessing throughput from online certificate issuance latency.
3. **Private MPC Rejection Evaluation**:
   - Online, the signing quorum evaluates candidate slots inside a lightweight MPC norm gate (sequentially or in 6-slot micro-batches, achieving ~72% first-batch acceptance) checking $\|z\|_\infty < \gamma_1 - \beta$ and $\|\mathsf{LowBits}(w - c s_2)\|_\infty < \gamma_2 - \beta$. **Only the single winning slot's `z_sum` is opened** and passed through the independent `fips204` release gate; all rejected candidates remain secret-shared and are immediately zeroized.
4. **Short-Lived Rotating ICAs as Operational Relief**:
   - Routine online Issuing CA keys rotate on a **30–90 day cadence** (fresh distributed DKG by the incoming committee → Root signs a new ICA certificate → retired ICA stops issuing and signs only CRLs until existing leaf certificates expire). This reserves Plonky3 ZK-VSR resharing for **mid-cycle emergency evictions after slashing** and **non-rotatable long-lived keys** (Track B Sovereign Root CA and `PQ-vetKD` MPK).

---

## 4. Multi-Host Byzantine-Tolerant Architecture on Commonware

Integrating **Commonware** replaces the single-process consensus loop, localhost hub-and-spoke TCP RPC, and single-file snapshot store with modular, deterministically testable Rust primitives.

```mermaid
flowchart TB
    subgraph L1["L1 PoS-BFT Consensus Layer — Commonware Simplex (43-of-64 Independent ML-DSA-65)"]
        direction LR
        CW_NET["commonware-p2p\nMultiplexed Channels + PQ-mTLS"]
        CW_CON["commonware-consensus::simplex\nCustom Attributable ML-DSA-65 Scheme"]
        CW_STR["commonware-storage\nFour-Pillar QMDB Current + MMB + Archive"]
        KERN["qtn-core::chain_kernel\nAutomaton + Unified State Machine + Slashing"]
        CW_NET <--> CW_CON
        CW_CON <--> KERN
        KERN <--> CW_STR
    end

    subgraph L2["L2 Threshold & vetKD Committee — Standalone qtn-signer (9-of-13 / 11-of-16)"]
        direction LR
        S_SYNC["L1 Finality Subscriber\nDeterministic Local TBS Reconstruction"]
        S_VAULT["Isolated Encrypted Vault + fsync WAL\nLocal Epoch Share + ek/dk Only"]
        S_ZK["crates/qtn-zk (Plonky3)\nReshareDeal / ReshareAcc / SignDispute"]
        S_MPC["crates/qtn-mpc (Profile P2)\nOffline Pre-Sig Pool + Private Rejection"]
        S_SYNC --> S_MPC
        S_VAULT --> S_MPC
        S_VAULT --> S_ZK
    end

    subgraph Edge["Untrusted Stateless HTTP/ACME Edge — qtn-gateway"]
        GW["RFC 8555 ACME v2 / RFC 9773 ARI / Chain RPC / Metrics\nZero Private Shares · Zero Plaintext Nonces · Zero Off-Block Mutations"]
    end

    GW -->|"Signed User Txs / Read Finalized State & Certs"| L1
    L1 -->|"Finalized Block Events (Syscall / Reshare / Complaint / Slash)"| S_SYNC
    S_ZK -->|"COSE_Sign1 Txs (Dealing / Complaint / AccCommit / FraudProof)"| L1
    S_MPC -->|"Finalized X.509 / CRL / vetKD Receipts"| L1
```

### 4.1 Mapping Commonware Primitives onto `qtn-core`

| Commonware Primitive | Replaces in Single-Host Simulator | Integration Design |
| :--- | :--- | :--- |
| **`commonware-consensus::simplex`** | In-process [fast_plane.rs](../crates/qtn-core/src/fast_plane.rs) (`43-of-64`) & single-host block loop in [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) | Implement a custom post-quantum attributable **`Scheme`** wrapping FIPS 204 `ML-DSA-65` (enabling direct per-validator equivocation slashing), wire `QuantumTrustChain` as the `Automaton` (reusing `replay_block` for deterministic verification), and use `Marshal` for ordered finalized block delivery and backfill (2-hop notarization, 3-hop finalization within the `2.0 s` slot budget). |
| **`commonware-p2p`** | Hub-and-spoke localhost TCP in [p2p_node.rs](../crates/qtn-core/src/p2p_node.rs) | Separate dedicated multiplexed channels (`CH_CONSENSUS_*`, `CH_BACKFILL`, `CH_DACME`, `CH_RESHARE`, `CH_SIGNING`, `CH_MPC_OFFLINE`, `CH_VETKD`, `CH_MEMPOOL_BATCH = 9`, `CH_LANDMARK_WOTS = 10`) to decouple bulk micro-batch dissemination (`primary 50 ms` / `backup 250 ms` silent dedup), `CompactProposal` assembly, piggybacked WOTS landmark STARK aggregation, and offline MPC payloads from consensus votes; enforce PQ-hybrid transport encryption (`X25519MLKEM768` / `Noise_PQ`) and `COSE_Sign1` signatures on every replica response. |
| **`commonware-storage` (`QMDB` / `MMR`)** | Monolithic `state.cbor` snapshot in [storage.rs](../crates/qtn-core/src/storage.rs) & in-memory 128-block buffer | Persist accounts, certificate ownership, identity registry, committee epochs, and slashing ledgers in **QMDB**; store full historical block bodies and append-only certificate transparency history in **MMR**, directly preparing Track A for IETF PLANTS append-only dense MTC migration. |
| **`commonware-runtime`** | Ad-hoc local threads & fixed-seed unit tests | Run Tokio in production and switch zero-code-change to Commonware's **deterministic simulation runtime** in CI to fuzz 64 L1 validators + 13 L2 signers under packet loss, partitions, clock skew, malicious dealings, false complaints, compensated share tampering, and crash-restarts — with 100% single-seed reproducibility. |

The validator announces its encrypted seed once per round on `CH_MEMPOOL_BATCH`. A system-operation batch may carry only one `SubmitBeaconSeed` from its authenticated validator for its own account. Receivers check the round scope, identity, ciphertext structure and commitment. The 16 slots per origin prioritize its active seed within the shared 32 MiB cap. A compact proposal references a broadcast seed by digest and `sysop_accept_mask`. A missing seed batch goes inline, with full-block fallback above the inline budget. Receivers fetch missing batches and check the canonical and witness roots before voting. User transactions, threshold commands and gateway orders wake idle proposal pacing and invalidate stale prebuilds.

### 4.2 Process & Trust Boundary Separation

The monolithic `qtn-core` daemon splits into three independent binaries with strict least-privilege isolation:

1. **`qtn-validator` (L1 consensus)**
   - Runs Commonware `simplex` (voting over compact `~460 B` `SimplexHeader::simplex_digest()`, `1,024`-tx single-pass 3-state `MapSavepoint` filter, `RoundRobin` next-leader vote-window `PrebuiltNextProposal`) + `chain_kernel` + four-pillar `QtnStorageEngine`.
   - Keeps only the latest `512` finalized blocks (and bounded `finalized_digests` / `16,384`-tx mempool / `<= 32 MiB` `VerifiedBatchStore`) in memory; canonical SegWit blocks are stored in `ColdCanonicalArchive`, hot 24h certificates & detached witnesses in `PrunableAuthArchive`, and permanent 30-slot `L1LandmarkRecord`s (upgraded asynchronously to 58-query Proven Johnson-Bound `FinalityAggregateAir` STARKs on `CH_LANDMARK_WOTS`) in `LandmarkAnchorStore`. Lagging validators catch up across both hot certified ranges and `> 24h` pruned cold ranges (`BatchFinalityAuth::LandmarkAnchored` + witness-free `replay_canonical_block`) without deadlock.
   - For optional WOTS aggregation, each validator uses a separate 32-byte seed in `QTN_LANDMARK_WOTS_SEED` (hex). Before signing genesis, run `qtn-validator --print-pubkey --peers <full-roster> --epoch <epoch>` on each validator. Put the public `wots_epoch_root_hex` values in `validator_index` order in optional `PublicGenesis` CBOR key 10 as `[epoch, [root, ...]]`, with each root encoded as 32 bytes. All validator and committee votes cover this field. The node checks its own root at startup. Keep each seed private and unique to the network and epoch. With no roster, a different epoch or exhausted slots, the validator retains the ML-DSA quorum certificate. The backup prover can take over after five seconds.
   - Pin the CA certificate and mirror roster for each track with `--mtc-trust FILE`. Unconfigured tracks reject publication. The WOTS aggregator follows local landmark progress and retains up to 512 proven IDs and 32 sets of early shares.
   - Verifies signed dACME evidence using keys pinned independently of the validator and L2 rosters. The signed public genesis specifies the attestor keys.
2. **`qtn-signer` (L2 Threshold Signing & `PQ-vetKD` Replica)**:
   - Stores separate encrypted `QTNVLT21` active and candidate payloads (vault format version resets to `1` at public testnet launch) in Commonware metadata and a 128-byte fixed-frame journal. Initialization creates identity and transport keys. An initialized vault alone has no active share.
   - The daemon serves status. The worker library verifies current authorization, dACME, CAA and the exact TBS before releasing a share. Network scheduling and full distributed preprocessing remain open.
3. **`qtn-gateway` (stateless proxy)**
   - Forwards the implemented chain, `C2SP /mtc/*` & `/chain/tlog/*` tile, binary CBOR/JSON proof, and `POST /chain/tx` & `POST /chain/tx/batch` routes over a persistent `UpstreamKeepAlivePool` with sender-hashed `(primary, backup)` dual-delivery (participant indices are mapped to `--validators` entries via `/rpc/validators` and each upstream's `/rpc/status` `validator_pk_hex`, falling back to hashing over the configured upstreams). The complete local ACME and PKI surface runs in `qtn-core` (proxied via `--acme-upstream`).
   - Preserve `Accept` and `Cache-Control`. A 32 MiB edge cache reuses sealed tiles only with explicit public immutable caching directives. Account and state proofs use the same three finality tiers as transactions. Clients also verify the QMDB path against the authenticated state root.
   - Holds zero private key shares, generates zero plaintext nonces, and cannot execute privileged `SystemOp` mutations; any number of stateless gateways can be deployed horizontally.

### 4.3 On-Chain Committee Epoch & Slashing State Machine

`QuantumTrustChain` tracks a unified `CommitteeEpochState` for each managed threshold key slot (`Root`, `ICA`, `VetKD`), committed inside `aux_root` and fully deterministic under `replay_block` and `replay_simplex_block`:

- **State Transitions**:
  `Active(e)` → `Dealing(e→e+1, deadline_1)` → *(first `t` valid dealings)* → `ComplaintWindow(deadline_2)` → *(no unresolved disputes)* → `Accumulating(deadline_3)` → *(all `n'` valid commitments)* → `SelfTest(deadline_4)` → *(`fips204` verification for `Root`/`Ica`, or `>= t'` `VetKdSelfTestAttestation` `ML-DSA-65` cosignatures for `VetKd`)* → `Active(e+1)`.
- **New `SystemPrimitivePayload` Transactions** (all `COSE_Sign1`-signed by registered validator/signer accounts):
  1. `RegisterL2Signer { auth_pk, kem_ek, endpoint_hint }` (enforces `locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN` and 28-day unbonding cooldown);
  2. `ProposeCommitteeRotation { key_slot, target_members, new_threshold, consent }`
  3. `SubmitReshareDealing { key_slot, rotation_id, epoch, d_commitments, ct_digests_or_cts, deal_stark_proof }`;
  4. `FileReshareComplaint { key_slot, rotation_id, epoch, dealer_id, receiver_id }` and `RespondReshareComplaint { key_slot, rotation_id, epoch, receiver_id, kem_seed_m }`;
  5. `CommitResharedEpoch { key_slot, rotation_id, epoch_next, new_share_commitment, acc_stark_proof }`;
  6. `ActivateResharedEpoch { key_slot, rotation_id, epoch_next, test_msg_sig }`;
  7. `SubmitSigningFraudProof { bundle_id, slot_idx, culprit_account, evidence }` (`BundleEquivocation`, `PairwiseMaskForgery`, `L1ConsensusEquivocation`; replay protection keys each offense only by the fields its evidence binds, so relabelled evidence cannot slash twice);
  8. `OpenSigningDispute`, `RespondSigningDispute` and `FinalizeSigningDispute` remain available for the reference protocol. A timeout closes the dispute without penalizing absent signers. `ReportThresholdFraud` carries signed headers, anchored ML-DSA or vetKD proof violations, pair conflicts or verified delivery evidence for the Simplex threshold protocol.
- The ledger verifies evidence against the recorded committee and deduplicates proven offenses. A proven slash is split equally between burning and `INSURANCE_POOL`.

---

## 5. Implementation Roadmap (M1–M4 → First Public Multi-Host Testnet)

Deploy separate vaults and supervisors for Root, ICA and vetKD. The two issuers consume offline job files. The vetKD driver handles both user and StrongBeacon extractions. Retain the command outboxes across restarts. Workers verify proofs at approval, sampling start and derivation. With `mpc_peers`, selected holders exchange sampling data directly and the supervisor streams witness contributions. See [operating instructions](threshold-protocol-21.md#issuer-driver).

All four milestones are 100% self-contained pure-Rust engineering with **zero external hardware, vendor, or regulatory blockers**. The first public multi-host testnet launches only after M1–M4 are complete so the network debuts directly on its zero-hardware-trust endgame architecture.

```mermaid
flowchart LR
    M1["M1: Non-Repudiable Wire\n& Epoch State Machine"] --> M2["M2: Plonky3 ZK-VSR\n& ML-KEM Dispute Slashing"]
    M2 --> M3["M3: Commonware BFT,\nProcess Split & Det. Sim"]
    M3 --> M4["M4: Profile P2 Pure MPC\n& Public Multi-Host Testnet"]
```

| Milestone | Key Deliverables | Exit Gate |
| :--- | :--- | :--- |
| M1 | Signed responses, dispute state machine, nonce and rejection interfaces | Rejection and timeout never establish culpability. |
| M2 | `ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir` and ML-KEM delivery replay | Tests cover both moduli, altered witnesses and delayed messages. |
| M3 | Commonware Simplex, hybrid transport, verifiable storage, isolated processes | Deterministic fault simulations and local process tests cover different scenarios. |
| M4 | Profile P2 reference DKG, preprocessing and private rejection, ciphertext proofs and checkpoints | `qtn-signer --mpc-self-test` (`--features simulation`) runs a 3-of-5 example within one process. See the separate Simplex threshold protocol release gates. |

---

## 6. Architecture Summary

| Component | Target Specification | External Dependencies Before Testnet |
| :--- | :--- | :---: |
| **Zero-Knowledge Backend** | `Plonky3` (`KoalaBear` quintic-extension + `Poseidon2KoalaBear<16>` + SIMD LogUp AIRs in `crates/qtn-zk`) | None (open-source pure Rust) |
| **Consensus, P2P & Storage** | `Commonware` (`simplex` + attributable `ML-DSA-65` `Scheme`, `p2p` + PQ-mTLS, `runtime` deterministic sim, `QMDB/MMR`) | None (open-source pure Rust) |
| **Accountable Resharing** | Plonky3 Hash-Committed ZK-VSR + FIPS 203 `ML-KEM.Encaps_internal` deterministic dispute slashing | None (FIPS 203/204 finalized) |
| **Dealerless Nonce & Rejection** | `crates/qtn-mpc` (`arXiv:2601.20917` Profile P2 offline MPC + private rejection; no TEE dependency) | None (pure software; third-party audit gates mainnet) |
| **Public Testnet Launch Gate** | Complete M1–M4 and pass deterministic + live multi-host Byzantine fault suites | None |

The Simplex threshold protocol binds the rotation ID in signed resharing operations, dealing and accumulation transcripts and delivery AAD. Use fresh partitions. See [rotation and evidence rules](threshold-protocol-21.md).
