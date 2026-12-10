# RFC-001: Multi-Node Byzantine-Tolerant Architecture & Accountable `ML-DSA-65` Committee Resharing

**[English](multi-node-architecture-rfc.md) | [简体中文](multi-node-architecture-rfc.zh-CN.md)** · [Whitepaper](whitepaper.md) · [Blueprint](blueprint.md) · [Governance & Roles](governance-and-roles.md) · [User Guide](user-guide.md) · [AccountId Spec](account-id-design.md) · [API Reference](api-reference.md)

- **Status**: **Implemented (M1, M2, M3 & M4 Completed on `main`)** — Ready for First Public Multi-Host Testnet Launch (External Audit & Track A HSM/CCADB Certification Gate Mainnet)
- **Baseline**: `qtn-core v0.5.0` + `qtn-zk v0.5.0` + `qtn-mpc v0.5.0` + `qtn-node v0.5.0` (`STORAGE_SCHEMA_VERSION = 11`, [RFC-002](storage-architecture-rfc.md) Four-Pillar Storage)
- **Core Stack**:
  - **Zero-Knowledge Proofs**: **Plonky3** (pure-Rust native AIR STARKs over Goldilocks + Poseidon2; post-quantum, transparent, no trusted setup)
  - **Multi-Host BFT Consensus, P2P & Storage**: **Commonware `2026.11.0`** (`commonware-consensus::simplex`, `commonware-p2p`, `commonware-runtime` deterministic + `storage::faulty` simulator, `commonware-storage` four-pillar `qmdb::current` + `mmb::full` + `archive` + `fixed::Journal`)
  - **Threshold Nonce & Rejection Sampling**: Workload stratification + **`arXiv:2601.20917` Profile P2** zero-hardware-trust offline MPC (`crates/qtn-mpc`)
  - **Public Testnet Launch Gate**: Complete M1–M4 end-to-end (no TEE Profile P1 detour) and pass deterministic Byzantine simulation + live multi-host fault testing before launching the first public multi-host testnet; external cryptographic audit and Track A HSM/CCADB certification gate mainnet launch.

> **Scope Notice**: All four RFC-001 milestones (M1–M4) are now landed in pure Rust on `main` (`crates/qtn-zk`, `crates/qtn-mpc`, `crates/qtn-node`, `crates/qtn-core`, `crates/qtn-cli`, `scripts/verify_lattice_security.py`), while the single-host `qtn-core --serve` devnet mode remains available for fast local ACME/CLI workflows. Independent third-party cryptographic audits, multi-ASN vantage deployment, and FIPS 140-3 Level 3 HSM / CCADB certification remain explicit mainnet launch gates.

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
- **Multi-Modulus Reuse**: Switching the circuit modulus between $q = 8{,}380{,}417$ and $Q_C = 2^{52} - 4095$ covers both **`ML-DSA-65`** and **`PQ-vetKD`** committee resharing under one protocol.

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
    Old->>Chain: SubmitReshareDealing(epoch, {D_{i,j}}, {ct_{i->j}}, pi_deal_i) [COSE_Sign1]
    Chain->>Chain: Verify pi_deal_i: (1) g_i(0) opens C_i^(e), (2) deg(g_i) <= t'-1, (3) D_{i,j} = Poseidon2(g_i(j) || rho_{i,j})
    Note over Chain: Lock S_old once t valid dealings land (tolerates up to f offline/malicious old dealers)

    Note over Old,New: Phase 2 — Optimistic Decryption & Deterministic ML-KEM Dispute (zero cost on happy path)
    Chain-->>New: Broadcast S_old with {D_{i,j}, ct_{i->j}}
    New->>New: Decrypt ct_{i->j} and verify Poseidon2(g_i(j) || rho_{i,j}) == D_{i,j}
    alt Happy path (all shares match)
        Note over New: Proceed directly to Phase 3
    else Mismatch detected (identifiable abort & slashing)
        New->>Chain: FileReshareComplaint(epoch, dealer=i, receiver=j) [COSE_Sign1]
        Old->>Chain: RespondReshareComplaint(epoch, j, m_{i,j}) [timeout convicts i]
        Chain->>Chain: Replay ML-KEM.Encaps_internal(ek_j, m_{i,j}), check ct_{i->j}, decrypt, check D_{i,j}
        alt Replay succeeds (ciphertext was valid)
            Chain->>Chain: Slash(j) — false complaint or lost dk_j (50% burn / 50% INSURANCE_POOL)
        else Replay fails or dealer times out
            Chain->>Chain: Slash(i) — bad dealing ciphertext (50% burn / 50% INSURANCE_POOL)
        end
        Note over Chain: Eject slashed party, abort round, restart with fresh polynomials (converges in <= f+1 rounds)
    end

    Note over Old,New: Phase 3 — New-Epoch Accumulation & Commitment
    New->>New: Compute s'_{1,j} = sum_{i in S_old} lambda_i * g_i(j) mod q
    New->>New: Compute C_j^(e+1) = Poseidon2(e+1 || j || s'_{1,j} || rho'_j)
    New->>Chain: CommitResharedEpoch(epoch+1, C_j^(e+1), pi_acc_j) [COSE_Sign1]
    Chain->>Chain: Verify pi_acc_j: Lagrange sum of openings of {D_{i,j}} opens C_j^(e+1)

    Note over Old,New: Phase 4 — Activation Gate & Old-Epoch Erasure
    New->>New: Negotiate fresh pairwise PRF seeds, drain old pre-signature stash, run 1 test signature (fips204 verify)
    New->>Chain: ActivateResharedEpoch(epoch+1, test_sig)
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
   - On complaint, dealer $i$ reveals the 32-byte $m_{i,j}$; the chain deterministically replays `Encaps_internal(ek_j, m_{i,j})`, verifies ciphertext equality, decrypts $c_{\text{sym}}$, and checks $D_{i,j}$. A passing replay proves a false complaint (**slash $j$**); a failed replay or timeout proves dealer fraud (**slash $i$**).
   - **Zero Secrecy Loss**: Any slashed dispute immediately aborts the attempt, ejects the convicted node(s), and restarts with fresh random polynomials. In an aborted attempt, at most $f$ malicious receivers can trigger reveals (for shares they already hold via $dk_j$), exposing at most $f < t'$ points on a discarded polynomial of degree $t'-1$ — leaking **0 bits** of $g_i(0) = s_{1,i}$ even to passive chain observers. Each abort slashes at least one 28-day L2 bond, guaranteeing convergence in at most $f + 1$ attempts.
3. **Non-Interactive Evolution Path (PQ-NiDKG)**:
   - Adding 13 lightweight RLWE encryptions + Poseidon2 stream-cipher constraints directly inside $\pi^{\text{deal}}_i$ can later eliminate Phase 2 complaints completely without altering on-chain commitments or epoch state transitions.

### 2.3 Unified Plonky3 Subsystem (`crates/qtn-zk`)

Standardizing on **Plonky3** over the 64-bit **Goldilocks** field ($p = 2^{64} - 2^{32} + 1$, where 23-bit `ML-DSA-65` products `a * b < 2^46` fit without overflow and 52-bit `PQ-vetKD` arithmetic over $Q_C$ decomposes cleanly) consolidates four protocol verification needs into a single pure-Rust post-quantum ZK crate:

| Circuit in `crates/qtn-zk` | Frequency | Purpose | Measured / Target Cost Envelope |
| :--- | :--- | :--- | :--- |
| **`ReshareDealAir` & `ReshareAccAir`** *(Shipped in M2)* | Infrequent (committee rotation) | Verifiable `ML-DSA-65` ($q$, $\mathbb{F}_{q^6}$) and `PQ-vetKD` ($Q_C$, 3-challenge) committee resharing with full ZK hiding (`HidingFriPcs`, 128-bit conjectured FRI soundness) | **Measured (`--release`)**: `ML-DSA-65` `0.34–0.76 s` prove · `6–7 ms` verify · `~191–206 KB`; `PQ-vetKD` `1.3–2.6 s` prove · `8–9 ms` verify · `~242–255 KB` (`MAX_RESHARE_PAYLOAD_BYTES = 512 KiB`) |
| **`SignDisputeAir` (On-Demand)** *(Circuit M2; online P2P & on-chain pipeline completed in M3)* | Fault-only (triggered by Slot-0 `HighBits` check) | Closes the compensated-tampering attribution gap in [signer.rs](../crates/qtn-core/src/signer.rs) with **0 ms happy-path overhead** | **Measured (`--release`)**: `0 ms` normal path · `~0.3 s` prove · `~7 ms` verify · `~195 KB` only on fault |
| **`VetKdCiphertextAir`** *(Shipped in M4)* | Per `PQ-vetKD` derivation (client-side) | Replaces the legacy relaxed Fiat-Shamir proof in [pq_vetkd.rs](../crates/qtn-core/src/pq_vetkd.rs) with an exact `||(r, e₁)||∞ <= 3` tight range + `A^T r + e₁ ≡ u` STARK (`> 128.9`-bit SZ + `128`-bit ZK FRI), closing both zero-mask and cosine-eigenvector attacks | **Measured (`--release`)**: `~0.90 s` client prove · `~9 ms` replica verify · `~232 KB` |
| **`FinalityAggregateAir`** *(Shipped in M4)* | Optional (light-client checkpoints) | Compresses `43-of-64` post-quantum WOTS-C finality checkpoint signatures (`> 171`-bit RLC + `128`-bit compact FRI) below `43` raw `ML-DSA-65` votes (`142 KB`) into a single STARK verified in milliseconds | **Measured (`--release`)**: `~1.58 s` async prove · `~3 ms` verify · `~88.6 KB` (`37.7%` smaller than `43 × ML-DSA-65`) |

#### Zero-False-Positive Online Fault Detection (Slot-0 `HighBits` Agreement)

During normal signing, a width-18 bundle legitimately fails FIPS 204 rejection sampling ~2% of the time (`AllSlotsRejected`), so rejection alone cannot trigger a ZK dispute. However, in the equation $w - c s_2 = A z - c t_{\text{full}}$ already computed in [signer.rs](../crates/qtn-core/src/signer.rs):

- For **honest shares** (even on a rejected slot), $\|c s_2\|_\infty \le \beta = 196 \ll 2\gamma_2 = 523{,}776$. Across all $6 \times 256 = 1{,}536$ coefficients, $\mathsf{HighBits}(A z - c t_{\text{full}})$ agrees with the public $w_1$ on **$> 99.9\%$** of coefficients (~0.075% carry flip probability per coefficient).
- For **any nonzero tampering** $\Delta \neq 0$ (even a single-coefficient perturbation compensated via $-B^{-1} A \Delta$ to fool the Pedersen batch check), multiplying by the dense uniform matrix $A \in R_q^{6\times 5}$ randomizes all 1,536 coefficients mod $q$, dropping `HighBits` agreement immediately to **$\approx 1/16 \approx 6.25\%$**.

Checking whether Slot-0 `HighBits` agreement falls below `90%` separates honest rejection from Byzantine tampering with probability $> 1 - 2^{-100}$ and **0% false dispute triggers**. On detection, signers open their single-slot pairwise mask terms (`derive_single_pair_slot_mask` in [shamir.rs](../crates/qtn-core/src/shamir.rs)) to localize any pairwise mismatch and must submit `SignDisputeAir` proving consistency against $C_i^{(e)}$ and the bundle's nonce commitment $Y_i^{(b)}$; any signer failing to produce a valid proof before timeout is slashed on-chain.

---

## 3. Eliminating the Trusted Nonce Dealer: Workload Stratification & Profile P2 Offline MPC

In `v0.5.0`, [stash.rs](../crates/qtn-core/src/stash.rs) generates nonce vectors $y$ inside the gateway process, allowing a compromised gateway to solve $c s_1 = z - y$ from a single signature, while [signer.rs](../crates/qtn-core/src/signer.rs) evaluates rejected `z_sum` slots in the clear inside the gateway. The production endgame combines **strict workload stratification** with **`arXiv:2601.20917` Profile P2** pure-MPC preprocessing.

### 3.1 Workload Stratification (Avoid Threshold Nonce MPC Where Unnecessary)

| Subsystem | Requires Single Standard 3.3 KB FIPS 204 Signature? | Production Architecture | Threshold Nonce MPC / Reshare Needed? |
| :--- | :---: | :--- | :--- |
| **L1 BFT Consensus (`43-of-64`)** | No (validators verify individually; light clients use STARK checkpoints) | **Commonware `simplex` + attributable independent `ML-DSA-65` signatures** (+ optional Plonky3 `FinalityAggregateAir`) | **None.** Eliminates `fast_plane.rs` unproved ROS/Wagner surface; equivocation is directly attributable for slashing. |
| **Track A Public Root & MTC Tree Heads** | No for MTC cosignatures; ultra-low frequency for Root CA cert/CRL signing | **Off-the-shelf FIPS 140-3 Level 3 HSMs executing `t-of-n` independent `ML-DSA-65` cosignatures** ([mtc_cqrp.rs](../crates/qtn-core/src/mtc_cqrp.rs)) | **None.** Aligns directly with WebTrust / ETSI / Chrome CQRP hardware compliance. |
| **`PQ-vetKD` (`9-of-13`)** | Fixed long-lived MPK required, but **no rejection sampling or `HighBits`** | Linear threshold derivation + Plonky3 `VetKdCiphertextAir` + Plonky3 ZK-VSR resharing | **ZK-VSR only** (no nonce MPC). |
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
   - Computing $w = A y \pmod q$ is a **0-round local linear operation** on Shamir shares. Only the $K \times 256 = 1{,}536$ 23-bit coefficients per slot (`27,648` coefficients per width-18 bundle) enter parallelized binary MPC division by constant $2\gamma_2 = 523{,}776$ to publish $w_1^{(b)}$ and commit each replica's nonce share as $Y_i^{(b)} = \mathsf{Poseidon2}(y_i^{(b)} \| \nu_i^{(b)})$. Running offline in the background completely decouples preprocessing throughput from online certificate issuance latency.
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
        CW_STR["commonware-storage\nQMDB Authenticated KV + MMR Archive"]
        KERN["qtn-core::chain_kernel\nAutomaton + V7 State Machine + Slashing"]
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

| Commonware Primitive | Replaces in `v0.5.0` | Integration Design |
| :--- | :--- | :--- |
| **`commonware-consensus::simplex`** | In-process [fast_plane.rs](../crates/qtn-core/src/fast_plane.rs) (`43-of-64`) & single-host block loop in [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) | Implement a custom post-quantum attributable **`Scheme`** wrapping FIPS 204 `ML-DSA-65` (enabling direct per-validator equivocation slashing), wire `QuantumTrustChain` as the `Automaton` (reusing `replay_block` for deterministic verification), and use `Marshal` for ordered finalized block delivery and backfill (2-hop notarization, 3-hop finalization within the `2.0 s` slot budget). |
| **`commonware-p2p`** | Hub-and-spoke localhost TCP in [p2p_node.rs](../crates/qtn-core/src/p2p_node.rs) | Separate dedicated multiplexed channels (`CH_CONSENSUS`, `CH_BACKFILL`, `CH_DACME`, `CH_RESHARE`, `CH_SIGNING`, `CH_MPC_OFFLINE`) to prevent bulk resharing or offline MPC payloads from head-of-line blocking consensus; enforce PQ-hybrid transport encryption (`X25519MLKEM768` / `Noise_PQ`) and `COSE_Sign1` signatures on every replica response bound to `(chain_id, epoch, bundle_id, signer_set_digest)`. |
| **`commonware-storage` (`QMDB` / `MMR`)** | Monolithic `state.cbor` snapshot in [storage.rs](../crates/qtn-core/src/storage.rs) & in-memory 128-block buffer | Persist accounts, certificate ownership, identity registry, committee epochs, and slashing ledgers in **QMDB**; store full historical block bodies and append-only certificate transparency history in **MMR**, directly preparing Track A for IETF PLANTS append-only dense MTC migration. |
| **`commonware-runtime`** | Ad-hoc local threads & fixed-seed unit tests | Run Tokio in production and switch zero-code-change to Commonware's **deterministic simulation runtime** in CI to fuzz 64 L1 validators + 13 L2 signers under packet loss, partitions, clock skew, malicious dealings, false complaints, compensated share tampering, and crash-restarts — with 100% single-seed reproducibility. |

### 4.2 Process & Trust Boundary Separation

The monolithic `qtn-core` daemon splits into three independent binaries with strict least-privilege isolation:

1. **`qtn-validator` (L1 Consensus & Multi-ASN dACME Attestor)**:
   - Runs Commonware `simplex` + `chain_kernel` + `QMDB/MMR`.
   - Keeps only the latest `512` finalized blocks (and bounded `finalized_digests` / mempool) in memory; every finalized Simplex block and its finality certificate is archived in `QMDB` by height and digest, so `CH_BACKFILL` peers and `GET /rpc/block/{height}` can fetch any finalized block. A validator more than `32` blocks behind its peers catches up with rotating multi-peer `RequestFinalized` → `FinalizedBatch` batches (up to `64` soft / `256` hard blocks, ending at a block finalized by its own certificate), checking the certificate and the parent-digest chain from its own finalized tip and re-executing every block before committing, while archive read replies run concurrently with commit priority so read floods cannot starve finality persistence.
   - Independently executes multi-vantage HTTP-01 / DNS-01 / CAA validation and submits signed `DAcmeReplicaAttestation`s on-chain, physically decoupling dACME attestors from the L2 signing committee.
2. **`qtn-signer` (L2 Threshold Signing & `PQ-vetKD` Replica)**:
   - Stores only its own local epoch share, salt, `ML-KEM-768` keypair, and `fsync`ed tombstone WAL inside an encrypted local vault (`signer_vault.enc`), eliminating the shared `devnet_keys.cbor` master seed completely.
   - **No Blind Signing**: Subscribes to finalized L1 blocks, verifies Simplex finality certificates, per-SAN dACME quorums, and WebPKI invariants (EKU isolation, `<= 100-day` lifetime, fresh CAA), and **reconstructs TBS bytes locally** before participating in signing.
3. **`qtn-gateway` (Untrusted Stateless HTTP / ACME Edge)**:
   - Serves RFC 8555 ACME v2, RFC 9773 ARI, `/chain/*`, and `/pki/*` endpoints.
   - Holds zero private key shares, generates zero plaintext nonces, and cannot execute privileged `SystemOp` mutations; any number of stateless gateways can be deployed horizontally.

### 4.3 On-Chain Committee Epoch & Slashing State Machine (`STORAGE_SCHEMA_VERSION = 11`)

`QuantumTrustChain` tracks a unified `CommitteeEpochState` for each managed threshold key slot (`Root`, `ICA`, `VetKD`), committed inside `aux_root` and fully deterministic under `replay_block` and `replay_simplex_block`:

- **State Transitions**:
  `Active(e)` → `Dealing(e→e+1, deadline_1)` → *(first `t` valid dealings)* → `ComplaintWindow(deadline_2)` → *(no unresolved disputes)* → `Accumulating(deadline_3)` → *(all `n'` valid commitments)* → `SelfTest(deadline_4)` → *(`fips204` verification for `Root`/`Ica`, or `>= t'` `VetKdSelfTestAttestation` `ML-DSA-65` cosignatures for `VetKd`)* → `Active(e+1)`.
- **New `SystemPrimitivePayload` Transactions** (all `COSE_Sign1`-signed by registered validator/signer accounts):
  1. `RegisterL2Signer { auth_pk, kem_ek, endpoint_hint }` (enforces `locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN` and 28-day unbonding cooldown);
  2. `ProposeCommitteeRotation { key_slot, target_members, new_threshold }`;
  3. `SubmitReshareDealing { key_slot, epoch, d_commitments, ct_digests_or_cts, deal_stark_proof }`;
  4. `FileReshareComplaint { key_slot, epoch, dealer_id, receiver_id }` and `RespondReshareComplaint { key_slot, epoch, receiver_id, kem_seed_m }`;
  5. `CommitResharedEpoch { key_slot, epoch_next, new_share_commitment, acc_stark_proof }`;
  6. `ActivateResharedEpoch { key_slot, epoch_next, test_msg_sig }`;
  7. `SubmitSigningFraudProof { bundle_id, slot_idx, culprit_account, evidence }` (`BundleEquivocation`, `PairwiseMaskForgery`, `L1ConsensusEquivocation`; replay protection keys each offense only by the fields its evidence binds, so relabelled evidence cannot slash twice);
  8. `OpenSigningDispute` (accepted only for the `w1`, per-signer `Y_i^(b,s)`, and quorum-wide offline `slots_nonce_manifest_digest` every disputed signer signed into its `WireSigShareBundle`, preventing both framing honest signers and online `Y_i*` self-exoneration), `RespondSigningDispute` (with Plonky3 `SignDisputeAir` proof + `COSE_Sign1`-signed `WirePairwiseMaskOpening` verified against the snapshotted `auth_pk`), and `FinalizeSigningDispute` (50% slashing of non-exonerated culprits — the accounts snapshotted at dispute open — strictly after `SIGNING_DISPUTE_WINDOW_BLOCKS`). Registered `auth_pk` / `kem_ek` remain locked while serving, joining a reshare, participating in an open dispute, or within the 28-day post-departure / unbonding cooldown.
- **Deterministic Slashing Loop**: Every provable fault (failed `ML-KEM` dispute replay, complaint timeout, false complaint, missing/invalid `CommitResharedEpoch`, missing `SignDisputeAir` on online fault, or L1 Simplex equivocation) invokes `slash_validator` in [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) (**50% permanently burned / 50% routed to `INSURANCE_POOL`**) and removes the offending account from the active/candidate committee.

---

## 5. Implementation Roadmap (M1–M4 → First Public Multi-Host Testnet)

All four milestones are 100% self-contained pure-Rust engineering with **zero external hardware, vendor, or regulatory blockers**. The first public multi-host testnet launches only after M1–M4 are complete so the network debuts directly on its zero-hardware-trust endgame architecture.

```mermaid
flowchart LR
    M1["M1: Non-Repudiable Wire\n& Epoch State Machine"] --> M2["M2: Plonky3 ZK-VSR\n& ML-KEM Dispute Slashing"]
    M2 --> M3["M3: Commonware BFT,\nProcess Split & Det. Sim"]
    M3 --> M4["M4: Profile P2 Pure MPC\n& Public Multi-Host Testnet"]
```

| Milestone | Key Deliverables | Exit Gate |
| :--- | :--- | :--- |
| **M1: Non-Repudiable Foundation & State Machine** *(Completed)* | 1. Mandatory `COSE_Sign1` (`ML-DSA-65`) signatures on `ThresholdSigShareBundle` and `SlotMaskOpening` responses.<br>2. Slot-0 `HighBits` agreement detector in [signer.rs](../crates/qtn-core/src/signer.rs) distinguishing honest rejection from compensated tampering.<br>3. Clean `NoncePreprocessor` and `RejectionEvaluator` trait boundaries decoupling `stash.rs` / `signer.rs` from gateway ownership.<br>4. `RegisterL2Signer`, `CommitteeEpochState`, and slashing hooks in [committee.rs](../crates/qtn-core/src/committee.rs) & [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) (`STORAGE_SCHEMA_VERSION = 8`). | Full workspace release tests pass with zero warnings; unit tests verify 0% false positives on Slot-0 `HighBits` checks and full state-machine timeout/slashing replay. |
| **M2: Accountable Resharing (`crates/qtn-zk`)** *(Completed)* | 1. New `crates/qtn-zk` crate on Plonky3 `0.8.0` (Goldilocks + official Poseidon2 + full ZK `HidingFriPcs`).<br>2. `ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`, and FIPS 203 `ML-KEM-768` (`Encaps_internal` + `ChaCha20-Poly1305`) on-chain dispute replay.<br>3. Dual-modulus resharing wired into `CommitteeEpochState` via `Plonky3ReshareProofVerifier` for both `ML-DSA-65` ($q$) and `PQ-vetKD` ($Q_C$, with `VetKdSelfTestAttestation`). | Adversarial integration suite injects every attack class (forged $g_i(0)$, oversized degree, bad ciphertext, silent timeout, false complaint, forged $C_j^{(e+1)}$, and compensated signing tamper); every attack triggers deterministic rejection or `slash_validator` and converges to a verified new epoch in $\le f+1$ rounds (138 release tests + 16-stage E2E passing with 0 warnings). |
| **M3: Commonware Multi-Host Stack & Deterministic Sim** *(Completed)* | 1. New `crates/qtn-node` wiring `commonware-consensus::simplex` with custom attributable FIPS 204 `ML-DSA-65` `Scheme`, `commonware-p2p` multiplexed PQ-hybrid transport (`X25519 + ML-KEM-768 + ML-DSA-65`), and `commonware-storage` `QMDB` + dual `MMR` (Block Archive + Dense CT).<br>2. Split standalone `qtn-validator`, `qtn-signer` (isolated `0o600` encrypted `signer_vault.enc` + WAL + independent local TBS reconstruction / zero blind signing), and stateless untrusted `qtn-gateway` binaries.<br>3. Online P2P/on-chain `SignDisputeAir`, `PairwiseMaskForgery`, and `L1ConsensusEquivocation` slashing pipeline (`STORAGE_SCHEMA_VERSION = 9`).<br>4. `commonware-runtime::deterministic` **64 L1 + 13 L2** Byzantine chaos simulation suite (`chaos_sim.rs`). | Deterministic 64 L1 (`43-of-64`) + 13 L2 (`9-of-13`) chaos suite survives 1/3 crash faults (`20` crashed + `1` live Simplex equivocator), partitions/healing, malicious dealings, compensated signing sabotage, and QMDB/MMR cold restarts with zero forks, 100% accurate slashing, and byte-identical single-seed `Auditor` determinism. |
| **M4: Profile P2 Zero-Hardware-Trust MPC & Testnet Readiness** *(Completed)* | 1. New `crates/qtn-mpc` implementing `arXiv:2601.20917` Profile P2 with constant-time 8-lane SWAR `GF(2^8)` Shamir + Reed-Solomon syndrome checks, dealerless `mod 9` DKG (`run_profile_p2_dkg`), dealerless `f + 1` `mod 2γ₁` & oblivious `edaBit` `HighBits(Ay)` (`ProfileP2NoncePreprocessor`), and private MPC rejection evaluation (`ProfileP2RejectionEvaluator` & `mpc_sign_bundle_private`), wired into `qtn-node::mpc_offline` (`CH_MPC_OFFLINE`) and `qtn-signer --mpc-self-test`.<br>2. Tight Plonky3 `VetKdCiphertextAir` (`||(r, e₁)||∞ <= 3`) live in [pq_vetkd.rs](../crates/qtn-core/src/pq_vetkd.rs) (`STORAGE_SCHEMA_VERSION = 10`), plus `FinalityAggregateAir` (`43-of-64` WOTS-C light-client checkpoint STARK in `88.6 KB` / `3 ms` verify).<br>3. Reproducible Core-SVP + STARK soundness audit script (`scripts/verify_lattice_security.py`, including `--emit-sage` for upstream `malb/lattice-estimator`).<br>4. **Ready to launch first public multi-host incentivized testnet** (independent third-party cryptographic audit & Track A HSM/CCADB certification gate mainnet). | Verified in `--release` (`159` workspace tests, 5 release binaries, 16-stage live E2E, `qtn-signer --mpc-self-test`, and `verify_lattice_security.py` all passing with 0 warnings): no single node or gateway sees plaintext $s_1$, nonce $y$, or rejected `z_sum` (`opened_z_slots == 1`); zero-mask and cosine-eigenvector `PQ-vetKD` attacks rejected. |

---

## 6. Architecture Summary

| Component | Target Specification | External Dependencies Before Testnet |
| :--- | :--- | :---: |
| **Zero-Knowledge Backend** | `Plonky3` (Goldilocks + Poseidon2 native AIRs in `crates/qtn-zk`) | None (open-source pure Rust) |
| **Consensus, P2P & Storage** | `Commonware` (`simplex` + attributable `ML-DSA-65` `Scheme`, `p2p` + PQ-mTLS, `runtime` deterministic sim, `QMDB/MMR`) | None (open-source pure Rust) |
| **Accountable Resharing** | Plonky3 Hash-Committed ZK-VSR + FIPS 203 `ML-KEM.Encaps_internal` deterministic dispute slashing | None (FIPS 203/204 finalized) |
| **Dealerless Nonce & Rejection** | `crates/qtn-mpc` (`arXiv:2601.20917` Profile P2 offline MPC + private rejection; no TEE dependency) | None (pure software; third-party audit gates mainnet) |
| **Public Testnet Launch Gate** | Complete M1–M4 and pass deterministic + live multi-host Byzantine fault suites | None |
