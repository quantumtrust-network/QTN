# RFC-001：多节点拜占庭容错架构与可追责 `ML-DSA-65` 委员会轮换（Resharing）规范

**[English](multi-node-architecture-rfc.md) | [简体中文](multi-node-architecture-rfc.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

- **文档状态**：**全部实施完成（M1、M2、M3、M4 已全部落地 `main`）** — 已满足首个公开多主机测试网启动条件（外部独立审计与 Track A HSM / CCADB 认证作为主网上线门控）
- **协议基线**：`qtn-core v0.5.0` + `qtn-zk v0.5.0` + `qtn-mpc v0.5.0` + `qtn-node v0.5.0`（`STORAGE_SCHEMA_VERSION = 11`，[RFC-002](storage-architecture-rfc.zh-CN.md) 四支柱存储架构）
- **核心技术栈**：
  - **零知识证明后端**：**Plonky3**（纯 Rust 原生 Goldilocks + Poseidon2 AIR STARK；后量子、透明、无信任设置）
  - **多主机 BFT 共识、网络与存储**：**Commonware `2026.11.0`**（`commonware-consensus::simplex`、`commonware-p2p`、`commonware-runtime` 确定性与 `storage::faulty` 混沌仿真器、`commonware-storage` 四支柱 `qmdb::current` + `mmb::full` + `archive` + `fixed::Journal`）
  - **门限 Nonce 与拒绝采样**：业务分层降维 + **`arXiv:2601.20917` Profile P2** 零硬件信任离线 MPC（`crates/qtn-mpc`）
  - **公开测试网准出门控**：M1–M4 全量完工并通过确定性拜占庭仿真与多机故障注入验证后，直接上线首个零硬件信任公开多机测试网（跳过 TEE Profile P1 过渡）；外部第三方密码学审计与 Track A HSM / CCADB 认证仅作为主网上线门控。

> **范围说明**：RFC-001 全部四个里程碑（M1–M4）现已以纯 Rust 落地 `main`（`crates/qtn-zk`、`crates/qtn-mpc`、`crates/qtn-node`、`crates/qtn-core`、`crates/qtn-cli` 及 `scripts/verify_lattice_security.py`），单机 `qtn-core --serve` Devnet 模式继续保留用于本地快速 ACME / CLI 联调。独立第三方密码学审计、多 ASN 网络视角部署与 FIPS 140-3 Level 3 HSM / CCADB 认证仍作为明确的主网上线前置门控。

---

## 1. 问题定义：为什么配对群（BLS12-381）的 Resharing 方案无法直接照搬到 `ML-DSA-65`？

在保持长期公钥不变的前提下变更委员会成员（`t-of-n` → `t'-of-n'`），需要旧委员会对其私钥分片执行重分布（Resharing）。**检测轮换后的新密钥是否可用非常简单**——新委员会对测试消息生成一次门限签名，用独立 `fips204` 验证器对照原 `pk_bytes` 验签即可；**真正的难题在于：当存在恶意节点破坏轮换时，如何在不泄露诚实节点私钥分片的前提下，产出链上可公开验证、不可抵赖的“谁在作恶”证据（可识别中止，Identifiable Abort）以执行质押罚没。**

在基于双线性配对群的系统（如 ICP 的 BLS12-381 Groth21 NiDKG）中，三大代数特性使公开校验与作恶归因天然成立；而在 NIST FIPS 204 `ML-DSA-65` 的模格多项式环 $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$（$q = 8{,}380{,}417,\; K = 6,\; L = 5$）上，这三大支柱全部失效：

| 密码学支柱 | 配对群（BLS12-381 $\mathbb{G}_2$） | 模格环（`ML-DSA-65`, $R_q^L$） | 根本失效原因 |
| :--- | :--- | :--- | :--- |
| **1. 旧份额公开绑定承诺** | $VK_i = g_2^{s_i}$ 对任意均匀 $s_i \in \mathbb{Z}_r$ **同时满足隐藏性（DL 困难）与完美绑定性（群双射）**。 | ① 裸线性映射 $A \cdot s_{1,i}$ **不隐藏**：Shamir 份额 $s_{1,i}$ 在 $\mathbb{Z}_q$ 上均匀分布（非短向量），且 $A \in R_q^{6\times 5}$ 列满秩，直接 NTT 高斯消元即可反解 $s_{1,i}$。<br>② 满秩 Pedersen $C_i = A s_{1,i} + B \cdot \text{blind}_i$（[dkg.rs](../crates/qtn-core/src/dkg.rs)）**完美隐藏但不绑定**：$B \in R_q^{6\times 6}$ 公开可逆，恶意节点可任意偏移 $s_{1,i} \mapsto s_{1,i} + \Delta$ 并以 $\text{blind}_i \mapsto \text{blind}_i - B^{-1} A \Delta \pmod q$ 补偿，使 $C_i$ 保持不变（已由 [signer.rs](../crates/qtn-core/src/signer.rs) 中的 `compensated_tampering_detected_but_still_needs_zk_attribution` 单测钉死）。 | 格上不存在既对任意均匀模 $q$ 份额隐藏、又无需短开启随机数的同态绑定承诺。 |
| **2. 跨 Epoch 同态线性组合** | $VK'_j = \prod_{i \in S_{\text{old}}} \big(\prod_{k=0}^{t'-1} C_{i,k}^{j^k}\big)^{\lambda_i}$ 在指数上运算，**无范数膨胀**，支持无限次轮换。 | 短随机数格承诺（BDLOP / Ajtai）依赖 MSIS 绑定性，要求开启随机数 $r$ 必须保持**短向量**（$\|r\|_\infty \le \beta_{\text{SIS}}$）。但多项式求值 $g_i(j) = \sum a_{i,k} j^k$（如 $13^8 \approx 2^{30} \gg q$）与拉格朗日加权组合 $s'_{1,j} = \sum \lambda_i g_i(j)$（$\lambda_i \in [1, q-1]$ 量级达 $2^{22}$）会立刻令范数溢出 $q$，第一轮轮换即摧毁 MSIS 绑定性。 | 同态乘法破坏格短性假设；而“整数 Shamir 消分母”需乘以 $n!$（$13! \approx 2^{33} \gg q = 2^{23}$），根本装不进 FIPS 204 固定模数 $q$。 |
| **3. 密文分发可验证性** | 指数域分块 ElGamal + NIZK 可在链上直接证明密文解密值等于承诺值，无需投诉轮。 | 后量子 KEM（`ML-KEM`）不具备指数同态性；仅靠点对点发密文，当接收方声称收到垃圾数据时，链上无法裁决是发牌方作恶还是接收方诬告。 | 需要确定性链上争议重演机制，或电路内可验证加密。 |

> **核心设计原则**：不再试图在格上构造跨 epoch 同态代数承诺，而是用 **32 字节抗量子抗碰撞 Poseidon2 哈希承诺**取代同态承诺，在每个 epoch 轮换边界用 **Plonky3 透明 STARK** 证明多项式发牌与拉格朗日线性累加，并结合 **FIPS 203 `ML-KEM.Encaps_internal` 确定性封装**裁决密文分发争议。

---

## 2. 可追责委员会轮换：Plonky3 Hash-Committed ZK-VSR + `ML-KEM` 确定性争议裁决

### 2.1 跨 Epoch 唯一绑定不变量（零范数膨胀）

链上共识状态不再将可逆矩阵 $B$ 的 `s1_commitments` 作为追责锚点，而是为活跃 epoch $e$ 的每个委员会成员 $i \in \{1, \dots, n\}$ 维护一个 **32 字节 Poseidon2 哈希承诺**：

$$C_i^{(e)} = \mathsf{Poseidon2}\Big(\texttt{"QTN-SHARE-COM-V1|"} \parallel \mathsf{key\_id} \parallel e \parallel i \parallel s_{1,i}^{(e)} \parallel \rho_i^{(e)}\Big)$$

其中 $s_{1,i}^{(e)} \in R_q^L$ 包含 $5 \times 256 = 1{,}280$ 个规范 23-bit 模 $q$ 系数（压缩后 `3,680 B`），$\rho_i^{(e)} \xleftarrow{\$} \{0,1\}^{256}$ 为成员 $i$ 本地随机盐。

- **隐藏性**：随机盐 $\rho_i^{(e)}$ 在随机预言机模型下保证 $C_i^{(e)}$ 对 $s_{1,i}^{(e)}$ 零比特泄露；
- **后量子强绑定**：128-bit 抗碰撞安全，不存在可逆矩阵 $B$，任何恶意节点无法将 $C_i^{(e)}$ 打开为不同的 $\tilde{s}_{1,i} \neq s_{1,i}^{(e)}$；
- **无限次轮换零膨胀**：每个 epoch 重新生成哈希承诺，支持任意次、任意 $(t, n) \to (t', n')$ 成员与门限变更；
- **双模数统一复用**：仅需切换电路模数（$q = 8{,}380{,}417$ 或 $Q_C = 2^{52} - 4095$），同一协议同时覆盖 **`ML-DSA-65`** 与 **`PQ-vetKD`** 委员会轮换。

每个 L2 签名节点在链上注册两把长期公钥：
1. `node_auth_pk`：持久化 `ML-DSA-65` 身份公钥（所有协议消息均须 `COSE_Sign1` 签名，不可抵赖）；
2. `node_kem_ek`：经链上规范模数校验的 **FIPS 203 `ML-KEM-768`** 封装公钥。

### 2.2 四阶段可验证 Resharing 协议（`t-of-n` → `t'-of-n'`）

所有协议广播均经由 L1 BFT 共识通道（Commonware `simplex`）定序，从根源上杜绝发牌方双面发牌（Equivocation）与选择性投递。

```mermaid
sequenceDiagram
    autonumber
    participant Old as 旧委员会 Dealer i ∈ [n]
    participant Chain as L1 BFT 链 (Commonware Simplex + chain_kernel)
    participant New as 新委员会 Member j ∈ [n']

    Note over Old,New: Phase 1 — 发牌与 Plonky3 零知识线性绑定（前 t 个合法发牌锁定 S_old）
    Old->>Old: 采样 deg(g_i) <= t'-1 且 g_i(0) = s_{1,i}
    Old->>Old: 计算 D_{i,j} = Poseidon2(g_i(j) || rho_{i,j}) 并以 ML-KEM.Encaps_internal(ek_j, m_{i,j}) 加密
    Old->>Chain: SubmitReshareDealing(epoch, {D_{i,j}}, {ct_{i->j}}, pi_deal_i) [COSE_Sign1]
    Chain->>Chain: 验证 pi_deal_i: (1) g_i(0) 打开 C_i^(e)  (2) deg(g_i) <= t'-1  (3) D_{i,j} 匹配 g_i(j)
    Note over Chain: 收集前 t 个合法发牌即锁定 S_old（容忍至多 f 个旧节点离线或作恶）

    Note over Old,New: Phase 2 — 乐观密文校验与 ML-KEM 确定性争议裁决（正常路径零额外开销）
    Chain-->>New: 广播 S_old 及其 {D_{i,j}, ct_{i->j}}
    New->>New: 解密 ct_{i->j} 并校验 Poseidon2(g_i(j) || rho_{i,j}) == D_{i,j}
    alt 正常路径（全部匹配）
        Note over New: 直接进入 Phase 3
    else 发现不匹配（触发可识别中止与链上罚没）
        New->>Chain: FileReshareComplaint(epoch, dealer=i, receiver=j) [COSE_Sign1]
        Old->>Chain: RespondReshareComplaint(epoch, j, m_{i,j}) [超时即判 i 有罪]
        Chain->>Chain: 链上重演 ML-KEM.Encaps_internal(ek_j, m_{i,j})、校验密文、解密并核对 D_{i,j}
        alt 重演通过（原密文完全合法）
            Chain->>Chain: Slash(j) — 恶意诬告或丢失 dk_j（50% 销毁 / 50% 进保险池）
        else 重演失败或超时
            Chain->>Chain: Slash(i) — 发牌密文造假（50% 销毁 / 50% 进保险池）
        end
        Note over Chain: 剔除被罚没节点，本轮中止，换全新随机多项式重启（至多 f+1 轮收敛）
    end

    Note over Old,New: Phase 3 — 新份额累加与新 Epoch 承诺上链
    New->>New: 计算 s'_{1,j} = sum_{i in S_old} lambda_i * g_i(j) mod q
    New->>New: 计算 C_j^(e+1) = Poseidon2(e+1 || j || s'_{1,j} || rho'_j)
    New->>Chain: CommitResharedEpoch(epoch+1, C_j^(e+1), pi_acc_j) [COSE_Sign1]
    Chain->>Chain: 验证 pi_acc_j: {D_{i,j}} 原像经 lambda_i 线性组合后打开 C_j^(e+1)

    Note over Old,New: Phase 4 — 激活门控与旧时代擦除
    New->>New: 协商新成对 PRF 种子、清空旧预签名池、执行 1 次测试签名（fips204 验签通过）
    New->>Chain: ActivateResharedEpoch(epoch+1, test_sig)
    Old->>Old: zeroize 擦除 epoch e 份额与旧 WAL
```

#### 安全性与隐私保证

1. **旧发牌方作恶在入口即被拦截**：
   - L1 验证者确定性核验 $\pi^{\text{deal}}_i$：常数项 $g_i(0)$ 必须打开链上 $C_i^{(e)}$，1,280 条系数多项式度数 $\le t'-1$，且全部 $\{D_{i,j}\}$ 严格等于 $g_i(j)$ 的加盐哈希。
   - 非法发牌直接拒收；由于仅需 $n$ 个旧节点中任意 $t$ 个合法发牌即形成 $S_{\text{old}}$，最多 $f$ 个恶意或离线旧节点既无法破坏正确性，也无法阻断活性。
2. **密文争议的确定性裁决（`ML-KEM.Encaps_internal`）**：
   - 发牌方由 32 字节种子 $m_{i,j}$ 确定性加密子份额：
     $$(K_{i,j},\; c_{\text{kem}}) = \mathsf{ML\text{-}KEM\text{-}768.Encaps\_internal}(ek_j,\; m_{i,j}), \quad c_{\text{sym}} = \mathsf{AEAD\_Enc}\big(K_{i,j},\; \text{nonce}=0,\; \text{aad}=(e,i,j,D_{i,j}),\; g_i(j)\|\rho_{i,j}\big)$$
   - 单份密文约 `4.8 KB`（`1,088 B` KEM 密文 + `3,680 B` 份额 + `32 B` 盐 + `16 B` tag），$n' = 13$ 时每发牌方总计约 `62 KB`（进一步优化时，Phase 1 可仅上链 `H(ct_{i->j})`、密文经 P2P 分发，缺失时通过数据可用性挑战强制公开上链）。
   - 发生投诉后，发牌方 $i$ 公开 32 字节 $m_{i,j}$；链上确定性重演加密、比对密文、解密并核对 $D_{i,j}$。**核对通过实锤诬告（罚没 $j$）；核对失败或超时实锤发牌造假（罚没 $i$）。**
   - **零密钥泄露**：只要发生任何罚没，本轮尝试立即中止、剔除被罚节点，诚实方换全新随机系数重启。被中止轮次中至多 $f$ 个恶意接收者可触发公开（它们本就通过 $dk_j$ 知晓自己的 $g_i(j)$），即使对链上旁观者也仅暴露 $f < t'$ 个废弃多项式上的点，对 $g_i(0) = s_{1,i}$ 泄露恒为 **0 比特**；每次中止至少罚没 1 个 28 天 L2 质押，至多 $f+1$ 轮必然收敛。
3. **平滑演进至完全非交互（PQ-NiDKG）**：
   - 后续可在 $\pi^{\text{deal}}_i$ 电路内追加 13 次轻量 RLWE 封装 + Poseidon2 流加密约束以移除 Phase 2 投诉轮，且无需变更链上承诺格式或 Epoch 状态机。

### 2.3 统一 Plonky3 零知识子系统（`crates/qtn-zk`）

统一采用基于 64-bit **Goldilocks** 域（$p = 2^{64} - 2^{32} + 1$，使 `ML-DSA-65` 的 23-bit 乘法 `a * b < 2^46` 原生无溢出，且 `PQ-vetKD` 的 52-bit $Q_C$ 算术可高效拆解）的 **Plonky3**（Poseidon2 + FRI），在一个纯 Rust 后量子 ZK crate 内统筹解决全协议四大验证需求：

| `crates/qtn-zk` 电路 | 触发频率 | 协议职责 | 实测 / 目标性能预算 |
| :--- | :--- | :--- | :--- |
| **`ReshareDealAir` & `ReshareAccAir`** *（M2 已交付）* | 低频（委员会轮换） | `ML-DSA-65`（$q$, $\mathbb{F}_{q^6}$）与 `PQ-vetKD`（$Q_C$, 3 重独立挑战）零范数膨胀可追责轮换（全零知识 `HidingFriPcs`，128-bit FRI 安全性） | **实测（`--release`）**：`ML-DSA-65` 证明 `0.34–0.76 s` · 验签 `6–7 ms` · `~191–206 KB`；`PQ-vetKD` 证明 `1.3–2.6 s` · 验签 `8–9 ms` · `~242–255 KB`（`MAX_RESHARE_PAYLOAD_BYTES = 512 KiB`） |
| **`SignDisputeAir`（按需触发）** *（M2 交付电路；M3 已完成在线 P2P/链上管线接入）* | 仅故障路径（Slot-0 `HighBits` 异常时） | 彻底封堵 [signer.rs](../crates/qtn-core/src/signer.rs) 补偿盲化逃逸追责漏洞，实现在线签名 **0 日常开销 + 100% 精准罚没** | **实测（`--release`）**：正常路径 `0 ms` · 仅作恶时 `~0.3 s` 证明 · `~7 ms` 验签 · `~195 KB` |
| **`VetKdCiphertextAir`** *（M4 已交付）* | 每次 `PQ-vetKD` 派生（客户端生成） | 替换 [pq_vetkd.rs](../crates/qtn-core/src/pq_vetkd.rs) 历史松弛 Fiat-Shamir 证明，提供精确 `||(r, e₁)||∞ <= 3` 紧致范围 + `A^T r + e₁ ≡ u` STARK（`> 128.9`-bit SZ + `128`-bit ZK FRI），彻底封堵零掩码与余弦特征向量攻击 | **实测（`--release`）**：客户端证明 `~0.90 s` · 副本验证 `~9 ms` · `~232 KB` |
| **`FinalityAggregateAir`** *（M4 已交付）* | 可选（轻客户端检查点） | 将 `43-of-64` 后量子 WOTS-C 终局检查点签名（`> 171`-bit RLC + `128`-bit 紧凑 FRI）压缩至低于 43 个原始 `ML-DSA-65` 投票（`142 KB`）的单个 STARK 证明并毫秒级验签 | **实测（`--release`）**：异步证明 `~1.58 s` · 验签 `~3 ms` · `~88.6 KB`（较 `43 × ML-DSA-65` 压缩 `37.7%`） |

#### 在线签名零误报异常检测（Slot-0 `HighBits` 一致率）

正常 width-18 预签名包约有 2% 概率因 FIPS 204 拒绝采样返回 `AllSlotsRejected`，不能直接触发 ZK 争议。但在 [signer.rs](../crates/qtn-core/src/signer.rs) 已计算的 $w - c s_2 = A z - c t_{\text{full}}$ 中：

- **诚实份额（即便该槽位因正常拒绝采样被拒）**：由于 $\|c s_2\|_\infty \le \beta = 196 \ll 2\gamma_2 = 523{,}776$，全部 $6 \times 256 = 1{,}536$ 个系数上 $\mathsf{HighBits}(A z - c t_{\text{full}})$ 与公开 $w_1$ 的一致率 **$> 99.9\%$**（单系数边界翻转概率仅 ~0.075%）；
- **任何非零篡改 $\Delta \neq 0$（哪怕仅改动 1 个系数并完美补偿 Pedersen 盲化 $-B^{-1} A \Delta$）**：经均匀稠密矩阵 $A \in R_q^{6\times 5}$ 扩散后全部 1,536 个系数被模 $q$ 打散，`HighBits` 一致率瞬间暴跌至 **$\approx 1/16 \approx 6.25\%$**。

因此仅需检查 Slot-0 `HighBits` 一致率是否 `< 90%`，即可以 $> 1 - 2^{-100}$ 置信度、**0% 误报率**瞬间区分正常拒绝与拜占庭篡改。触发后，签名者先开启单槽成对掩码项（[shamir.rs](../crates/qtn-core/src/shamir.rs) 已有 `derive_single_pair_slot_mask`）定位对间冲突，并在窗口内提交 `SignDisputeAir` 证明其已签名响应与 $C_i^{(e)}$、$Y_i^{(b)}$ 一致；超时未交或证明非法者即在链上被自动罚没。

---

## 3. 消除可信 Nonce 发牌方：业务分层降维与 Profile P2 离线 MPC

在 `v0.5.0` 中，[stash.rs](../crates/qtn-core/src/stash.rs) 在网关进程内生成明文 nonce $y$（网关被攻破后凭单条签名即可由 $c s_1 = z - y$ 反解私钥），[signer.rs](../crates/qtn-core/src/signer.rs) 也在网关进程内明文评估被拒槽位 `z_sum`。生产终局架构由**按业务严格分层降维**与 **`arXiv:2601.20917` Profile P2 零硬件信任离线 MPC** 共同构成。

### 3.1 业务分层降维（先剔除不需要门限 Nonce MPC 的场景）

| 子系统 | 是否强制要求“单把 3.3 KB 标准 FIPS 204 签名”？ | 生产终局架构 | 是否需要门限 Nonce MPC / Reshare？ |
| :--- | :---: | :--- | :--- |
| **L1 BFT 共识（`43-of-64`）** | 否（链内逐票验签；轻客户端用 STARK 检查点） | **Commonware `simplex` + 独立可归因 `ML-DSA-65` 签名**（可选叠加 Plonky3 `FinalityAggregateAir`） | **不需要。** 彻底淘汰 `fast_plane.rs` 的未证明 ROS/Wagner 风险，双签天然可归因罚没。 |
| **Track A 公共根与 MTC 树头** | MTC 共签不需要；Root CA 签发 ICA / Root CRL 极低频 | **现成认证 FIPS 140-3 L3 HSM 执行 `t-of-n` 独立标准 `ML-DSA-65` 共签**（[mtc_cqrp.rs](../crates/qtn-core/src/mtc_cqrp.rs)） | **不需要。** 直接对齐 WebTrust / ETSI / Chrome CQRP 硬件合规要求。 |
| **`PQ-vetKD`（`9-of-13`）** | 需长期固定 MPK，但**无拒绝采样、无 `HighBits` 截断** | 线性门限派生 + Plonky3 `VetKdCiphertextAir` + Plonky3 ZK-VSR 轮换 | **仅需 ZK-VSR 轮换**（无需 Nonce MPC）。 |
| **在线 X.509 ICA 与 Track B 门限 CA（`9-of-13` / `11-of-16`）** | **是** — RFC 9881 X.509v3 与 CRL 严格仅允许 1 个 `3,309 B` FIPS 204 `signatureValue` | **`arXiv:2601.20917` Profile P2 离线 MPC 预签名池** + 1 轮在线签名 + 短周期 ICA 轮换 | **需要**（`crates/qtn-mpc` 的核心目标）。 |

### 3.2 无发牌方门限 `ML-DSA-65` 三大路线对比

| 评估维度 | **选定终局**：离线 MPC 预签名池（`arXiv:2601.20917` Profile P2） | 3 轮 MLWE 掩码直接签名（$w_i = A y_i + y'_i$） | RSS 短份额本地拒绝采样（如 *Mithril*） |
| :--- | :--- | :--- | :--- |
| **精确 FIPS 204 分布** | **100% 精确一致**（$y \sim \mathcal{U}[-\gamma_1+1, \gamma_1]$，零安全余量折损） | 引入掩码误差 $y'$，每签名额外暴露 $(cA)s_1 - y'$ 样本，挤压 $\gamma_2$ 并推高拒绝率 | 借助超球面采样兼容标准验签 |
| **委员会可扩展性（`9-of-13` / `11-of-16`）** | **$O(n)$ 线性份额数**（Shamir 份额轻松扩展至 13/16/31+ 节点） | **$O(n)$ 线性份额数** | **$\binom{n}{t-1}$ 组合爆炸**：`9-of-13` 需 **1,287** 份、`11-of-16` 需 **8,008** 份子份额 |
| **跨洲 WAN 在线延迟** | **仅 1 轮在线通信（毫秒级）**；繁重的 `mod 2γ₁` 与 `HighBits(Ay)` 均在后台离线预计算 | **≥ 3 轮在线通信**；拒绝重试时整轮重复，WAN 延迟显著放大 | 2–3 轮在线通信且带宽随组合数爆炸 |
| **被拒槽位隐私** | 拒绝边界在 MPC 内私有判定，被拒槽位 `z_sum` 永不以明文公开 | 公开 $w_i$ 与多次重试的泄漏分析复杂 | 仅限小门限委员会避免全局中止 |
| **与 QTN 现有代码契合度** | **平滑演进**，直接承接 [shamir.rs](../crates/qtn-core/src/shamir.rs) 与 [stash.rs](../crates/qtn-core/src/stash.rs) 架构 | 需推翻现有预签名池与单轮签名管线 | 与大委员会 Shamir 体系不兼容 |

### 3.3 `crates/qtn-mpc`：零硬件信任 Profile P2 纯 Rust 设计

Profile P2 **不依赖任何 TEE 证明硬件、芯片厂商或未冻结外部标准**（NIST FIPS 203/204、Plonky3 与 Commonware 均已就绪），可完全通过内部纯 Rust 研发交付，并充分利用 FIPS 204 参数特性：

1. **离线 `mod 2γ₁` 均匀采样（极浅布尔深度）**：
   - 在 `ML-DSA-65` 中 $\gamma_1 = 2^{19}$，故 $2\gamma_1 = 2^{20}$ **恰好是 2 的幂**。$f+1 = 5$ 个节点各自提供 20-bit 均匀随机数相加至多 23 bit，模 $2\gamma_1$ 等价于**在二进制分享域直接截断高 3 bit 进位**（利用 Shamir 算术分享 + 预计算 edaBits 完成常数轮算术↔布尔转换，每槽位仅 `1,280` 个系数）。
2. **离线 `HighBits(Ay)` 截断与承诺绑定**：
   - 计算 $w = A y \pmod q$ 在 Shamir 算术域是 **0 轮本地免费线性运算**；仅需对每槽位 $K \times 256 = 1{,}536$ 个 23-bit 系数（width-18 预签名包合计 `27,648` 个系数）执行并行二进制 MPC 除常数 $2\gamma_2 = 523{,}776$ 取高位，公开 $w_1^{(b)}$ 并锚定副本绑定哈希承诺 $Y_i^{(b)} = \mathsf{Poseidon2}(y_i^{(b)} \| \nu_i^{(b)})$。全部离线批量执行，对在线签发零阻塞。
3. **私有 MPC 拒绝采样判定**：
   - 在线签发时，签名委员会在轻量 MPC 边界内按顺序（或 6 槽小批，首次命中率约 72%）核验 $\|z\|_\infty < \gamma_1 - \beta$ 与 $\|\mathsf{LowBits}(w - c s_2)\|_\infty < \gamma_2 - \beta$；**仅唯一胜出槽位的 `z_sum` 允许明文还原**并经独立 `fips204` 验签放行，其余被拒槽位全程处于秘密分享态并即时 `zeroize`。
4. **短周期轮换 ICA 运维减压**：
   - 在线 Issuing CA 常态采用 **30–90 天短周期轮换**（新委员会离线完成新 DKG → Root 签发新 ICA 证书 → 旧 ICA 停止发新证、仅维护 CRL 至叶证书自然过期），将 Plonky3 ZK-VSR 轮换收敛到**周期内节点被罚没后的紧急驱逐/补位**以及**不可换公钥的长期密钥**（Track B 主权根与 `PQ-vetKD` MPK）。

---

## 4. 基于 Commonware 的多主机拜占庭容错组网改造

引入 **Commonware** 后，QTN 彻底告别单机仿真循环、本机星型 TCP 与单文件快照存储，构建模块化的生产级 Rust 节点架构。

```mermaid
flowchart TB
    subgraph L1["L1 PoS-BFT 共识层 — Commonware Simplex（43-of-64 独立 ML-DSA-65）"]
        direction LR
        CW_NET["commonware-p2p\n多路复用信道 + PQ-mTLS"]
        CW_CON["commonware-consensus::simplex\n自定义可归因 ML-DSA-65 Scheme"]
        CW_STR["commonware-storage\nQMDB 认证 KV + MMR 归档"]
        KERN["qtn-core::chain_kernel\nAutomaton + V7 状态机 + Slashing"]
        CW_NET <--> CW_CON
        CW_CON <--> KERN
        KERN <--> CW_STR
    end

    subgraph L2["L2 门限与 vetKD 委员会 — 独立进程 qtn-signer（9-of-13 / 11-of-16）"]
        direction LR
        S_SYNC["L1 终局订阅器\n本地确定性重建 TBS（绝不盲签）"]
        S_VAULT["独立加密 Vault + fsync WAL\n仅存本节点当前 Epoch 份额与 ek/dk"]
        S_ZK["crates/qtn-zk（Plonky3）\nReshareDeal / ReshareAcc / SignDispute"]
        S_MPC["crates/qtn-mpc（Profile P2）\n离线预签名池 + 私有拒绝判定"]
        S_SYNC --> S_MPC
        S_VAULT --> S_MPC
        S_VAULT --> S_ZK
    end

    subgraph Edge["完全不可信的无状态 HTTP/ACME 边缘 — qtn-gateway"]
        GW["RFC 8555 ACME v2 / RFC 9773 ARI / Chain RPC / Metrics\n零私钥份额 · 零明文 Nonce · 零块外改账"]
    end

    GW -->|"提交已签名用户交易 / 查询终局状态与证书"| L1
    L1 -->|"终局区块事件（Syscall / Reshare / Complaint / Slash）"| S_SYNC
    S_ZK -->|"COSE_Sign1 签名交易（Dealing / Complaint / AccCommit / FraudProof）"| L1
    S_MPC -->|"终局 X.509 / CRL / vetKD 回执"| L1
```

### 4.1 Commonware 核心原语与 `qtn-core` 的精确映射

| Commonware 原语 | 替换 `v0.5.0` 中的组件 | 具体集成设计 |
| :--- | :--- | :--- |
| **`commonware-consensus::simplex`** | 进程内 [fast_plane.rs](../crates/qtn-core/src/fast_plane.rs)（`43-of-64`）与 [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) 单机出块循环 | 实现封装 FIPS 204 `ML-DSA-65` 的自定义后量子可归因 **`Scheme`**（支持逐验证者双签罚没）；以 `QuantumTrustChain` 实现 `Automaton`（复用 `replay_block` 确定性核验）；通过 `Marshal` 实现终局区块有序交付与追块同步（2 跳公证、3 跳终局，稳定落入 `2.0 s` 墙钟槽位）。 |
| **`commonware-p2p`** | [p2p_node.rs](../crates/qtn-core/src/p2p_node.rs) 星型本机明文 TCP | 拆分独立多路复用 Channel（`CH_CONSENSUS`、`CH_BACKFILL`、`CH_DACME`、`CH_RESHARE`、`CH_SIGNING`、`CH_MPC_OFFLINE`）避免大载荷阻塞共识；传输层启用后量子混合加密（`X25519MLKEM768` / `Noise_PQ`），应用层全部副本回包强制携带绑定 `(chain_id, epoch, bundle_id, signer_set_digest)` 的 `COSE_Sign1` 签名。 |
| **`commonware-storage`（`QMDB` / `MMR`）** | [storage.rs](../crates/qtn-core/src/storage.rs) 单文件 `state.cbor` 与内存 128 块窗口 | 使用 **QMDB** 持久化账户、证书归属、身份注册表、委员会 Epoch 与罚没账本；使用 **MMR** 归档完整历史区块体与追加型透明日志，平滑衔接 Track A 向 IETF PLANTS 稠密追加型默克尔树证书演进。 |
| **`commonware-runtime`** | 本机临时多线程与静态单测 | 生产运行 Tokio，CI 零改代码切换至 Commonware **确定性仿真运行时**，可在单机上确定性模拟 64 个 L1 节点 + 13 个 L2 节点的丢包、分区、时钟偏移、恶意发牌、恶意诬告、补偿篡改与崩溃重启，凭单一 `u64` seed 100% 复现任意故障。 |

### 4.2 进程角色与最小权限隔离

将单体 `qtn-core` 按信任边界拆分为三个独立二进制进程：

1. **`qtn-validator`（L1 共识与跨 ASN dACME 证明者）**：
   - 运行 Commonware `simplex` + `chain_kernel` + `QMDB/MMR`；
   - 内存中只保留最近 `512` 个终局块（以及有界 `finalized_digests` 与交易池）；每个终局 Simplex 区块及其终局证书按高度和 digest 归档到 `QMDB`，`CH_BACKFILL` 对等节点与 `GET /rpc/block/{height}` 可以取到任意终局块。落后对等节点超过 `32` 块的验证者通过多节点轮询的 `RequestFinalized` → `FinalizedBatch` 分批追块（软上限 `64` 块 / 接收硬上限 `256` 块，止于由自身证书终局的区块），校验终局证书和从本地终局 tip 起的父 digest 链并逐块重算后再提交；归档读盘回复并发限流且写入持久化优先，防止读洪泛拖慢终局落盘；
   - 独立开展多视角 HTTP-01 / DNS-01 / CAA 域名核验并签署 `DAcmeReplicaAttestation` 上链，将 dACME 证明者与 L2 签名委员会物理分离。
2. **`qtn-signer`（L2 门限签名与 `PQ-vetKD` 副本）**：
   - 仅在本地加密密钥库（`signer_vault.enc`）中持久化本节点当前 epoch 份额、盐、`ML-KEM-768` 密钥对与 `fsync` 墓碑 WAL，彻底取消全局共享的 `devnet_keys.cbor` 主种子；
   - **禁止盲签**：订阅 L1 终局区块并独立核验 Simplex 终局证书、每 SAN 独立 dACME 法定人数与 WebPKI 合规红线（纯 EKU 隔离、`<= 100 天` 有效期、8 小时新鲜 CAA），**在本地确定性重建 TBS 字节串**后再释放份额。
3. **`qtn-gateway`（完全不可信的无状态 HTTP / ACME 边缘）**：
   - 仅暴露 RFC 8555 ACME v2、RFC 9773 ARI、`/chain/*` 与 `/pki/*` 接口；
   - 不持有任何私钥份额、不生成任何明文 nonce、不具备特权 `SystemOp` 改账权限，支持任意水平扩展。

### 4.3 链上委员会 Epoch 与自动罚没状态机（`STORAGE_SCHEMA_VERSION = 11`）

`QuantumTrustChain` 为每个受管门限密钥槽位（`Root`、`ICA`、`VetKD`）维护统一 `CommitteeEpochState`，纳入 `aux_root`、`replay_block` 与 `replay_simplex_block` 确定性重放：

- **状态流转**：
  `Active(e)` → `Dealing(e→e+1, deadline_1)` → *（前 `t` 个合法发牌）* → `ComplaintWindow(deadline_2)` → *（无未决争议）* → `Accumulating(deadline_3)` → *（全部 `n'` 个合法新承诺）* → `SelfTest(deadline_4)` → *（`Root`/`Ica` 通过 `fips204` 验签，`VetKd` 通过 `>= t'` 名新成员 `VetKdSelfTestAttestation` `ML-DSA-65` 共签）* → `Active(e+1)`。
- **新增 `SystemPrimitivePayload` 交易**（全部由已注册验证者/签名者账户 `COSE_Sign1` 签名）：
  1. `RegisterL2Signer { auth_pk, kem_ek, endpoint_hint }`（强制 `locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN` 并锁定 28 天解押冷却）；
  2. `ProposeCommitteeRotation { key_slot, target_members, new_threshold }`；
  3. `SubmitReshareDealing { key_slot, epoch, d_commitments, ct_digests_or_cts, deal_stark_proof }`；
  4. `FileReshareComplaint { key_slot, epoch, dealer_id, receiver_id }` 与 `RespondReshareComplaint { key_slot, epoch, receiver_id, kem_seed_m }`；
  5. `CommitResharedEpoch { key_slot, epoch_next, new_share_commitment, acc_stark_proof }`；
  6. `ActivateResharedEpoch { key_slot, epoch_next, test_msg_sig }`；
  7. `SubmitSigningFraudProof { bundle_id, slot_idx, culprit_account, evidence }`（支持 `BundleEquivocation`、`PairwiseMaskForgery` 与 `L1ConsensusEquivocation`；防重放只按证据实际绑定的字段识别同一违规，改换标签的证据不能重复罚没）；
  8. `OpenSigningDispute`（只接受全部被争议签名者在其 `WireSigShareBundle` 中共同签名绑定的 `w1`、自身 `Y_i^(b,s)` 与全法定人数离线 `slots_nonce_manifest_digest`，同时封死诬告诚实签名者与作恶者在线伪造 `Y_i*` 自证清白）、`RespondSigningDispute`（携带 Plonky3 `SignDisputeAir` 证明与基于争议快照 `auth_pk` 验签的 `WirePairwiseMaskOpening`）及 `FinalizeSigningDispute`（严格在 `SIGNING_DISPUTE_WINDOW_BLOCKS` 截止之后，对争议开启时快照的未自证清白账户精准罚没 50%）。签名者的 `auth_pk` / `kem_ek` 在任期、轮换加入、未决争议以及离任/解绑后的 28 天冷却期内均锁定不可变更。
- **确定性罚没闭环**：凡在链上被确定性判罪（`ML-KEM` 争议重演失败、投诉响应超时、恶意诬告、未提交合法 `CommitResharedEpoch`、在线异常未提交 `SignDisputeAir` 或 L1 Simplex 双签），自动调用 [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) 的 `slash_validator`（**50% 永久销毁 / 50% 注入 `INSURANCE_POOL`**）并将作恶账户立即移出活跃/候选委员会。

---

## 5. 分阶段实施路线图（M1–M4 → 首个公开多机测试网上线）

全部四个里程碑均为纯 Rust 自研工程，**无任何外部硬件、厂商或监管阻塞项**。首个公开多主机测试网在 M1–M4 全部完工后直接以零硬件信任终局架构上线。

```mermaid
flowchart LR
    M1["M1: 不可抵赖底座\n与 Epoch 状态机"] --> M2["M2: Plonky3 ZK-VSR\n与 ML-KEM 争议罚没"]
    M2 --> M3["M3: Commonware BFT、\n进程拆分与确定性仿真"]
    M3 --> M4["M4: Profile P2 纯 MPC\n与公开多机测试网上线"]
```

| 里程碑 | 核心交付物 | 验收门控（Exit Gate） |
| :--- | :--- | :--- |
| **M1：不可抵赖底座与状态机骨架** *（已完成）* | 1. 为 `ThresholdSigShareBundle` 与 `SlotMaskOpening` 强制增加 `COSE_Sign1`（`ML-DSA-65`）副本签名。<br>2. 在 [signer.rs](../crates/qtn-core/src/signer.rs) 实现 Slot-0 `HighBits` 一致率检测，精准区分正常拒绝与补偿篡改。<br>3. 抽离 `NoncePreprocessor` 与 `RejectionEvaluator` trait 边界，解除 `stash.rs` / `signer.rs` 对网关的耦合。<br>4. 在 [committee.rs](../crates/qtn-core/src/committee.rs) 与 [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) 落地 `RegisterL2Signer`、`CommitteeEpochState` 及超时/罚没钩子（`STORAGE_SCHEMA_VERSION = 8`）。 | 全量 release 工作区测试零警告通过；单测验证 Slot-0 检测 0% 误报及状态机流转/超时罚没完全可重放。 |
| **M2：可追责轮换（`crates/qtn-zk`）** *（已完成）* | 1. 新增基于 Plonky3 `0.8.0`（Goldilocks + 官方 Poseidon2 + 全零知识 `HidingFriPcs`）的 `crates/qtn-zk`。<br>2. 实现 `ReshareDealAir`、`ReshareAccAir`、`SignDisputeAir` 及 FIPS 203 `ML-KEM-768`（`Encaps_internal` + `ChaCha20-Poly1305`）链上争议重演。<br>3. 通过 `Plonky3ReshareProofVerifier` 将 `ML-DSA-65`（$q$）与 `PQ-vetKD`（$Q_C$，含 `VetKdSelfTestAttestation`）双模数轮换接入 `CommitteeEpochState`。 | 对抗集成测试覆盖全部攻击面（篡改 $g_i(0)$、超次多项式、假密文、超时装死、恶意诬告、伪造 $C_j^{(e+1)}$ 与补偿签名篡改），100% 精准拒绝或触发 `slash_validator` 并在 $\le f+1$ 轮内收敛到通过验签的新 epoch（138 项 release 测试与 16 阶段 E2E 零警告全绿）。 |
| **M3：Commonware 多机底座与确定性仿真** *（已完成）* | 1. 新增 `crates/qtn-node`，接入 `commonware-consensus::simplex`（自定义可归因 FIPS 204 `ML-DSA-65` `Scheme`）、`commonware-p2p`（多路复用 `X25519 + ML-KEM-768 + ML-DSA-65` 混合后量子传输）与 `commonware-storage`（`QMDB` + 区块归档/稠密 CT 双 `MMR`）。<br>2. 拆分为独立 `qtn-validator`、`qtn-signer`（隔离 `0o600` 加密 `signer_vault.enc` + WAL + 本地独立重建 TBS / 零盲签）与无状态不可信 `qtn-gateway` 三个二进制。<br>3. 接入在线 P2P/链上 `SignDisputeAir`、`PairwiseMaskForgery` 与 `L1ConsensusEquivocation` 罚没管线（`STORAGE_SCHEMA_VERSION = 9`）。<br>4. 建立基于 `commonware-runtime::deterministic` 的 **64 L1 + 13 L2** 拜占庭混沌仿真套件（`chaos_sim.rs`）。 | 64 L1（`43-of-64`）+ 13 L2（`9-of-13`）确定性混沌仿真在 1/3 节点故障（`20` 宕机 + `1` 实时 Simplex 双签）、网络分区与愈合、恶意发牌投诉、补偿签名破坏与 `QMDB`/`MMR` 冷重启场景下保持零分叉、100% 精准罚没，且单一种子两次独立运行输出逐字节一致的 `Auditor` 摘要。 |
| **M4：Profile P2 零硬件信任 MPC 与测试网就绪** *（已完成）* | 1. 新增 `crates/qtn-mpc` 实现 `arXiv:2601.20917` Profile P2：常量时间 8 路 SWAR `GF(2^8)` Shamir + Reed-Solomon 伴随式检测、无发牌方 `mod 9` DKG（`run_profile_p2_dkg`）、无发牌方 `f + 1` `mod 2γ₁` 与盲化 `edaBit` `HighBits(Ay)`（`ProfileP2NoncePreprocessor`）、私有 MPC 拒绝判定（`ProfileP2RejectionEvaluator` 与 `mpc_sign_bundle_private`），接入 `qtn-node::mpc_offline`（`CH_MPC_OFFLINE`）与 `qtn-signer --mpc-self-test`。<br>2. 将紧致 Plonky3 `VetKdCiphertextAir`（`||(r, e₁)||∞ <= 3`）正式接入 [pq_vetkd.rs](../crates/qtn-core/src/pq_vetkd.rs)（`STORAGE_SCHEMA_VERSION = 10`），并交付 `FinalityAggregateAir`（`43-of-64` WOTS-C 轻客户端检查点 STARK，`88.6 KB` / `3 ms` 验签）。<br>3. 交付可复现 Core-SVP 与 STARK 安全性审计脚本（`scripts/verify_lattice_security.py`，支持 `--emit-sage` 导出上游 `malb/lattice-estimator` 脚本）。<br>4. **具备上线首个公开多主机激励测试网条件**（主网上线前由外部独立密码学审计与 Track A HSM / CCADB 认证门控）。 | `--release` 全套验证通过（`159` 项工作区测试、5 个 release 二进制、16 阶段实时 E2E、`qtn-signer --mpc-self-test` 与 `verify_lattice_security.py` 全部零警告全绿）：任意单节点与网关均不可见明文 $s_1$、nonce $y$ 或被拒槽位 `z_sum`（`opened_z_slots == 1`）；零掩码与余弦特征向量 `PQ-vetKD` 攻击 100% 拦截。 |

---

## 6. 架构定稿总览

| 模块维度 | 目标技术规范 | 测试网上线前外部依赖 |
| :--- | :--- | :---: |
| **零知识证明后端** | `Plonky3`（`crates/qtn-zk`，Goldilocks + Poseidon2 原生 AIR） | 无（开源纯 Rust） |
| **共识、P2P 与存储** | `Commonware`（`simplex` + 可归因 `ML-DSA-65` `Scheme`、`p2p` + PQ-mTLS、`runtime` 确定性仿真、`QMDB/MMR`） | 无（开源纯 Rust） |
| **可追责委员会轮换** | Plonky3 Hash-Committed ZK-VSR + FIPS 203 `ML-KEM.Encaps_internal` 确定性争议罚没 | 无（FIPS 203/204 已冻结） |
| **无发牌方 Nonce 与拒绝采样** | `crates/qtn-mpc`（`arXiv:2601.20917` Profile P2 离线 MPC + 私有拒绝判定，无 TEE 依赖） | 无（纯软件自研；外部审计门控主网） |
| **公开测试网准出门控** | M1–M4 全量完工并通过确定性仿真与真实多机拜占庭测试 | 无 |
