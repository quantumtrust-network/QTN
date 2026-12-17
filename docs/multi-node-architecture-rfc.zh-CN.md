# RFC-001：多节点拜占庭容错架构与可追责 `ML-DSA-65` 委员会轮换（Resharing）规范

**[English](multi-node-architecture-rfc.md) | [简体中文](multi-node-architecture-rfc.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

- **文档状态**：**全部实施完成（M1、M2、M3、M4 已全部落地 `main`）** — 已满足首个公开多主机测试网启动条件（外部独立审计与 Track A HSM / CCADB 认证作为主网上线门控）
- **协议基线**：`qtn-core` + `qtn-zk` + `qtn-mpc` + `qtn-node`（Clean-Slate 核心子系统与 [RFC-002](storage-architecture-rfc.zh-CN.md) 四支柱存储架构；公开测试网启动时内部协议、存储与金库版本号将统一重置为 `1`）
- **核心技术栈**：
  - **零知识证明后端**：**Plonky3**（纯 Rust 原生 31-bit `KoalaBear` 5 次扩域 + `Poseidon2KoalaBear<16>` + SIMD LogUp AIR STARK；后量子、透明、无信任设置）
  - **多主机 BFT 共识、网络与存储**：**Commonware**（`commonware-consensus::simplex`、`commonware-p2p`、`commonware-runtime` 确定性与 `storage::faulty` 混沌仿真器、`commonware-storage` 四支柱 `qmdb::current` + `mmb::full` + `archive` + `fixed::Journal`）
  - **门限 Nonce 与拒绝采样**：业务分层降维 + **`arXiv:2601.20917` Profile P2** 零硬件信任离线 MPC（`crates/qtn-mpc`）
  - **公开测试网准出门控**：M1–M4 全量完工并通过确定性拜占庭仿真与多机故障注入验证后，直接上线首个零硬件信任公开多机测试网（跳过 TEE Profile P1 过渡）；外部第三方密码学审计与 Track A HSM / CCADB 认证仅作为主网上线门控。

> 本文记录 M1–M4 的原型设计。[Simplex 门限协议实现说明](threshold-protocol-21.zh-CN.md) 列出当前执行路径与发布条件。生产签名服务仍未启用。`qtn-signer --ceremony` 通过固定地址的认证 TCP 连接运行单次仪式。`--worker` 使用本地私有管道并独立向固定验证者查询终局。两个入口均不提供公网 HTTP 签名。先认证全部对端再预留仪式编号，首轮 MPC 投票前同步预留记录。
>
> 活跃 MPC 在认证域 `7` 下公开域元素，`Fq6` 和基域 `F_q` 的规范编码分别占 18 字节与 3 字节。位切片引擎使用 AES-256 计数器模式（套件 `2`）展开共享随机流。PRSS/DN07 掩码准备用 6 次交换，胜者释放用 4 次交换。挑战币承诺随先前的报文发送。同一仪式的节点须协调升级，保留金库和预写日志，先关闭在途尝试，再生成新库存。首批掩码可在等待终局期间准备，交付仍需独立核验终局。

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
- **多模数统一复用**：仅需切换电路模数（`ML-DSA-65` 使用 $q = 8{,}380{,}417$，Module-MP12 `PQ-vetKD` 使用 $Q = 2^{30} - 2^{18} + 1$，并向后兼容 $Q_C = 2^{52} - 4095$），同一协议同时覆盖 **`ML-DSA-65`** 与 **`PQ-vetKD`** 委员会轮换。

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
    Old->>Chain: SubmitReshareDealing(rotation_id, epoch, {D_{i,j}}, {ct_{i->j}}, pi_deal_i) [COSE_Sign1]
    Chain->>Chain: 验证 pi_deal_i: (1) g_i(0) 打开 C_i^(e)  (2) deg(g_i) <= t'-1  (3) D_{i,j} 匹配 g_i(j)
    Note over Chain: 收集前 t 个合法发牌即锁定 S_old（容忍至多 f 个旧节点离线或作恶）

    Note over Old,New: Phase 2 — 乐观密文校验与 ML-KEM 确定性争议裁决（正常路径零额外开销）
    Chain-->>New: 广播 S_old 及其 {D_{i,j}, ct_{i->j}}
    New->>New: 解密 ct_{i->j} 并校验 Poseidon2(g_i(j) || rho_{i,j}) == D_{i,j}
    alt 正常路径（全部匹配）
        Note over New: 直接进入 Phase 3
    else 发现不匹配（触发可识别中止与链上罚没）
        New->>Chain: FileReshareComplaint(rotation_id, epoch, dealer=i, receiver=j) [COSE_Sign1]
        Old->>Chain: RespondReshareComplaint(rotation_id, epoch, j, m_{i,j})
        Chain->>Chain: 链上重演 ML-KEM.Encaps_internal(ek_j, m_{i,j})、校验密文、解密并核对 D_{i,j}
        alt 重演通过（原密文完全合法）
            Chain->>Chain: 中止本轮。成功重演无法证明已投递，接收者免罚。
        else 重演证明揭示值错误
            Chain->>Chain: Slash(i) — 发牌密文造假（50% 销毁 / 50% 进保险池）
        end
        Note over Chain: 超时可中止，免罚。重试使用全新材料。
    end

    Note over Old,New: Phase 3 — 新份额累加与新 Epoch 承诺上链
    New->>New: 计算 s'_{1,j} = sum_{i in S_old} lambda_i * g_i(j) mod q
    New->>New: 计算 C_j^(e+1) = Poseidon2(e+1 || j || s'_{1,j} || rho'_j)
    New->>Chain: CommitResharedEpoch(rotation_id, epoch+1, C_j^(e+1), pi_acc_j) [COSE_Sign1]
    Chain->>Chain: 验证 pi_acc_j: {D_{i,j}} 原像经 lambda_i 线性组合后打开 C_j^(e+1)

    Note over Old,New: Phase 4 — 激活门控与旧时代擦除
    New->>New: 协商新成对 PRF 种子、清空旧预签名池、执行 1 次测试签名（fips204 验签通过）
    New->>Chain: ActivateResharedEpoch(rotation_id, epoch+1, test_sig)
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
   - 对已签名的投诉和答复，按原密文、收件公钥和承诺重演一次性 32 字节封装种子。成功重演无法证明已经投递。中止后用新材料重试。可证实的错误答复归责于发牌者。
   - 换届停滞可无罚中止，须丢弃本轮秘密材料。新一轮使用新联署和多项式。恢复取决于合格参与者数量及网络恢复。
3. **平滑演进至完全非交互（PQ-NiDKG）**：
   - 后续可在 $\pi^{\text{deal}}_i$ 电路内追加 13 次轻量 RLWE 封装 + Poseidon2 流加密约束以移除 Phase 2 投诉轮，且无需变更链上承诺格式或 Epoch 状态机。

### 2.3 统一 Plonky3 零知识子系统（`crates/qtn-zk`）

统一采用基于 31-bit **`KoalaBear`** 素域（$p = 2^{31} - 2^{24} + 1$）及其 5 次扩域（`QuinticTrinomialExtensionField<KoalaBear>`，$p^5 \approx 2^{154.94}$）、`Poseidon2KoalaBear<16>` / `Poseidon2KoalaBear<24>` 与 SIMD 向量化 LogUp 范围查表（`Range13` / `Range15`）的 **Plonky3**，并按职责显式区分两档经脚本审计的 FRI 可靠性配置（`ZK-01`）：
- `SignAndShareAir`、签名争议、重分享证明和 `VetKdExtractShareAir` 使用 58 次 FRI 查询，按 Johnson 界估算。各电路假设见[参数检查](../scripts/verify_lattice_security.py)。
- 离线 `DkgBind` 和 `NonceBind` 证明使用 30 次查询，较高的可靠性估计依赖 FRI 接近容量猜想。

| `crates/qtn-zk` 电路 | 触发频率 | 协议职责 | 实测 / 目标性能预算 |
| :--- | :--- | :--- | :--- |
| **`MlDsaKoalaAir`** | DKG、预签名包绑定与争议响应 | 130 个主列、41 个五次扩域置换列，每块 168 行 | [工作进程测量结果](threshold-protocol-21.zh-CN.md#测量结果与局限) |
| **`ReshareDealAir` & `ReshareAccAir`** *（M2 交付，已升级至 `KoalaBear`）* | 低频（委员会轮换） | `ML-DSA-65`（$q$, $\mathbb{F}_{p^5}$）与 `PQ-vetKD` 零范数膨胀可追责轮换（全零知识 `HidingFriPcs`，复合可靠性 `129.35 bits`） | `MAX_RESHARE_PAYLOAD_BYTES = 512 KiB` |
| **`SignDisputeAir`（按需触发）** *（M2/M3 交付）* | 仅故障路径 | 故障路径按需证明（复合可靠性 `128.93 bits`），实现在线签名 **0 日常开销 + 100% 精准罚没** | **实测（`--release`）**：正常路径 `0 ms` |
| **`VetKdExtractShareAir`** *（Module-MP12，`VK-06` 升级为争议按需触发）* | `PQ-vetKD` 身份密钥提取争议裁决（乐观正常路径 `0` STARK） | `112 列 × 4,096 行`（猜想口径复合可靠性 `133.30 bits`），证明 $Q = 2^{30} - 2^{18} + 1$ 上稠密三元 `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE 传输盲化 Module-MP12 提取份额良构性 | 支持任意动态 `t-of-n` 与 `NodeId > 20`；流式见证信封 `<= 384 KiB` |
| **`FinalityAggregateAir`** *（M4 交付，已升级至 `KoalaBear`）* | 可选（轻客户端检查点） | 将 `43-of-64` 后量子 WOTS-C 终局检查点签名（复合可靠性 `133.46 bits`）压缩至单个毫秒级验证 STARK 证明 | 紧凑轻客户端终局检查点 |

#### 模拟器中的首槽诊断

正常的 FIPS 204 拒绝采样也可能偶发用尽整包 16 个槽（`SLOTS = 16`，整包被拒概率约 `~3%`）。模拟器比较 `HighBits(Az − ct_full)` 与 `w1`，用于排查失败轮次。

低一致率可以触发使用新包的本地重试，不能据此认定某个成员有错。


Simplex 门限协议将签名头绑定到批次、承诺列表、证明和密文根。私有拒绝检查前必须取得一致的 `DeliveryReady` 回执、绑定确切名单的全员 `LockSelection` 许可及唯一的终局决定。正常拒绝终局后下一微批最多续期 30 槽。

---

## 3. 消除可信 Nonce 发牌方：业务分层降维与 Profile P2 离线 MPC

在单机模拟器中，[stash.rs](../crates/qtn-core/src/stash.rs) 在网关进程内生成明文 nonce $y$（网关被攻破后凭单条签名即可由 $c s_1 = z - y$ 反解私钥），[signer.rs](../crates/qtn-core/src/signer.rs) 也在网关进程内明文评估被拒槽位 `z_sum`。生产终局架构由**按业务严格分层降维**与 **`arXiv:2601.20917` Profile P2 零硬件信任离线 MPC** 共同构成。

### 3.1 业务分层降维（先剔除不需要门限 Nonce MPC 的场景）

| 子系统 | 是否强制要求“单把 3.3 KB 标准 FIPS 204 签名”？ | 生产终局架构 | 是否需要门限 Nonce MPC / Reshare？ |
| :--- | :---: | :--- | :--- |
| **L1 BFT 共识（`43-of-64`）** | 否（链内逐票验签；轻客户端用 STARK 检查点） | **Commonware `simplex` + 独立可归因 `ML-DSA-65` 签名**（可选叠加 Plonky3 `FinalityAggregateAir`） | **不需要。** 彻底淘汰 `fast_plane.rs` 的未证明 ROS/Wagner 风险，双签天然可归因罚没。 |
| **Track A 公共根与 PLANTS MTC 检查点** | MTC 共签不需要；Root CA 签发 ICA / Root CRL 极低频 | **现成认证 FIPS 140-3 L3 HSM 执行 `CA + >= 2` 独立标准 `ML-DSA-65` Mirror 共签**（[mtc_plants](../crates/qtn-core/src/mtc_plants/mod.rs)） | **不需要。** 直接对齐 `draft-ietf-plants-merkle-tree-certs` 与 Chrome CQRP 硬件合规要求。 |
| **Module-MP12 离线 `PQ-vetKD`（`t-of-n`）** | 长期固定 `MPK = (rho_A, B)`，**无在线拒绝采样** | 0-STARK 离线 FO-IBE + 乐观 0-STARK 提取（争议按需触发 `VetKdExtractShareAir`）+ Schur 补陷门 DKG 与 MPK 不变重分享 | **仅需线性陷门重分享**（无需 `ML-DSA-65` `HighBits` Nonce MPC）。 |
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
   - 计算 $w = A y \pmod q$ 在 Shamir 算术域是 **0 轮本地免费线性运算**；仅需对每槽位 $K \times 256 = 1{,}536$ 个 23-bit 系数（width-16 预签名包 `SLOTS = 16`，合计 `24,576` 个系数）执行并行二进制 MPC 除常数 $2\gamma_2 = 523{,}776$ 取高位，公开 $w_1^{(b)}$ 并锚定副本绑定哈希承诺 $Y_i^{(b)} = \mathsf{Poseidon2}(y_i^{(b)} \| \nu_i^{(b)})$。全部离线批量执行，对在线签发零阻塞。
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
        CW_STR["commonware-storage\n四支柱 QMDB Current + MMB + Archive"]
        KERN["qtn-core::chain_kernel\nAutomaton + 统一状态机 + Slashing"]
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

| Commonware 原语 | 替换单机模拟器中的组件 | 具体集成设计 |
| :--- | :--- | :--- |
| **`commonware-consensus::simplex`** | 进程内 [fast_plane.rs](../crates/qtn-core/src/fast_plane.rs)（`43-of-64`）与 [chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs) 单机出块循环 | 实现封装 FIPS 204 `ML-DSA-65` 的自定义后量子可归因 **`Scheme`**（支持逐验证者双签罚没）；以 `QuantumTrustChain` 实现 `Automaton`（复用 `replay_block` 确定性核验）；通过 `Marshal` 实现终局区块有序交付与追块同步（2 跳公证、3 跳终局，稳定落入 `2.0 s` 墙钟槽位）。 |
| **`commonware-p2p`** | [p2p_node.rs](../crates/qtn-core/src/p2p_node.rs) 星型本机明文 TCP | 拆分独立多路复用 Channel（`CH_CONSENSUS_*`、`CH_BACKFILL`、`CH_DACME`、`CH_RESHARE`、`CH_SIGNING`、`CH_MPC_OFFLINE`、`CH_VETKD`、`CH_MEMPOOL_BATCH = 9`、`CH_LANDMARK_WOTS = 10`），将主备静默去重微批分发（`primary 50 ms` / `backup 250 ms`）、`CompactProposal` 拼装、地标 WOTS 顺风车 STARK 聚合与离线 MPC 流量同共识投票物理隔离；传输层启用后量子混合加密（`X25519MLKEM768` / `Noise_PQ`），应用层回包强制携带 `COSE_Sign1` 签名。 |
| **`commonware-storage`（`QMDB` / `MMR`）** | [storage.rs](../crates/qtn-core/src/storage.rs) 单文件 `state.cbor` 与内存 128 块窗口 | 使用 **QMDB** 持久化账户、证书归属、身份注册表、委员会 Epoch 与罚没账本；使用 **MMR** 归档完整历史区块体与追加型透明日志，平滑衔接 Track A 向 IETF PLANTS 稠密追加型默克尔树证书演进。 |
| **`commonware-runtime`** | 本机临时多线程与静态单测 | 生产运行 Tokio，CI 零改代码切换至 Commonware **确定性仿真运行时**，可在单机上确定性模拟 64 个 L1 节点 + 13 个 L2 节点的丢包、分区、时钟偏移、恶意发牌、恶意诬告、补偿篡改与崩溃重启，凭单一 `u64` seed 100% 复现任意故障。 |

验证者每轮通过 `CH_MEMPOOL_BATCH` 预广播一次加密种子。接收方只允许已认证的来源验证者发布自己账户的一条 `SubmitBeaconSeed` 系统操作，并检查轮次作用域、身份、密文结构和承诺。每个来源的 16 个缓存位置优先保留当轮种子，所有批次共用 32 MiB 上限。紧凑提案用批次摘要和 `sysop_accept_mask` 引用已广播的种子。若本地缺批则直接内联，超过内联预算时发送完整块。接收方补齐缺失批次，在投票前校验规范条目根和见证根。新交易、门限命令和网关订单会唤醒空闲提议者，并使旧预构建提案失效。

### 4.2 进程角色与最小权限隔离

将单体 `qtn-core` 按信任边界拆分为三个独立二进制进程：

1. **`qtn-validator`（L1 共识）**
   - 运行 Commonware `simplex`（对 `~460 B` `SimplexHeader::simplex_digest()` 投票、`1,024` 笔/块单遍三态 `MapSavepoint` 过滤、`RoundRobin` 下一任 Leader 投票空窗期预构建 `PrebuiltNextProposal`）+ `chain_kernel` + 四支柱 `QtnStorageEngine`；
   - 内存仅保留最近 `512` 个终局块（及有界 `finalized_digests`、`16,384` 笔交易池与 `<= 32 MiB` `VerifiedBatchStore`）；分离见证后的紧凑规范块归档于 `ColdCanonicalArchive`，最近 24 小时热窗口终局证书与见证包存放于 `PrunableAuthArchive`，每 30 槽生成的永久地标锚点 `L1LandmarkRecord`（在 `CH_LANDMARK_WOTS` 后台异步升级为 58-query Proven Johnson-Bound `FinalityAggregateAir` STARK）存放于 `LandmarkAnchorStore`。落后验证者可跨越热证书区间与 `> 24h` 已裁剪冷区间（`BatchFinalityAuth::LandmarkAnchored` + 无见证 `replay_canonical_block`）平滑追块，零死锁；
   - 启用可选的 WOTS 聚合时，每个验证者通过 `QTN_LANDMARK_WOTS_SEED` 读取独立的 32 字节十六进制种子。签署创世文件前，各验证者运行 `qtn-validator --print-pubkey --peers <完整名单> --epoch <纪元>`，按 `validator_index` 升序将公开的 `wots_epoch_root_hex` 写入 `PublicGenesis` 的可选 CBOR 键 10，格式为 `[epoch, [root, ...]]`，每个根编码为 32 字节。验证者和委员会的创世投票均覆盖此字段，节点启动时核对本地根。种子仅在本机保存，每个网络和纪元独立使用。未配置根、纪元不匹配或槽位耗尽时，节点保留 ML-DSA 法定人数证书。备用证明者在 5 秒后可接手聚合。
   - 每条轨道通过 `--mtc-trust FILE` 独立固定 CA 证书和镜像机构公钥。未配置该轨道时拒绝发布。WOTS 聚合器按本地地标进度保留最近 512 个已证明编号和最多 32 组提前到达的份额。
   - 按签名创世文件指定的独立见证密钥核验 dACME 证据。见证者名单与 L1 验证者及 L2 委员会分离。
2. **`qtn-signer`（L2 门限签名与 `PQ-vetKD` 副本）**：
   - Commonware 元数据分别保存现役与候选届的 `QTNVLT21` 加密载荷（公开测试网启动时金库格式版本号将重置为 `1`），日志使用 128 字节帧。初始化只生成身份和传输密钥，此时没有现役份额。
   - 守护进程提供状态服务。工作模块在释放份额前核验当前授权、dACME、CAA 和完整 TBS。网络调度及完整分布式预处理仍待接入。
3. **`qtn-gateway`（无状态代理）**
   - 基于持久 `UpstreamKeepAlivePool` HTTP/1.1 长连接池转发链查询、`C2SP /mtc/*` 与 `/chain/tlog/*` 瓦片、二进制 CBOR/JSON 证明，以及按 `sender` 哈希确定的 `(primary, backup)` 双投递交易路由（`POST /chain/tx` 与 `POST /chain/tx/batch`；通过 `/rpc/validators` 与各上游 `/rpc/status` 的 `validator_pk_hex` 把共识参与者下标映射到 `--validators` 条目，无法解析时回退为按已配置上游取模）。完整本地 ACME 与 PKI 接口可通过 `--acme-upstream` 反代隔离进程。
   - 透传 `Accept` 和 `Cache-Control`。边缘节点仅在上游明确允许公开长期缓存时复用完整瓦片，缓存上限为 32 MiB。账户与状态证明使用与交易相同的三层终局认证，客户端还需针对已认证的状态根验证 QMDB 路径。
   - 不持有任何私钥份额、不生成任何明文 nonce、不具备特权 `SystemOp` 改账权限，支持任意水平扩展。

### 4.3 链上委员会 Epoch 与自动罚没状态机

`QuantumTrustChain` 为每个受管门限密钥槽位（`Root`、`ICA`、`VetKD`）维护统一 `CommitteeEpochState`，纳入 `aux_root`、`replay_block` 与 `replay_simplex_block` 确定性重放：

- **状态流转**：
  `Active(e)` → `Dealing(e→e+1, deadline_1)` → *（前 `t` 个合法发牌）* → `ComplaintWindow(deadline_2)` → *（无未决争议）* → `Accumulating(deadline_3)` → *（全部 `n'` 个合法新承诺）* → `SelfTest(deadline_4)` → *（`Root`/`Ica` 通过 `fips204` 验签，`VetKd` 通过 `>= t'` 名新成员 `VetKdSelfTestAttestation` `ML-DSA-65` 共签）* → `Active(e+1)`。
- **新增 `SystemPrimitivePayload` 交易**（全部由已注册验证者/签名者账户 `COSE_Sign1` 签名）：
  1. `RegisterL2Signer { auth_pk, kem_ek, endpoint_hint }`（强制 `locked_bond_uqtn >= MIN_L2_SIGNER_BOND_UQTN` 并锁定 28 天解押冷却）；
  2. `ProposeCommitteeRotation { key_slot, target_members, new_threshold, consent }`
  3. `SubmitReshareDealing { key_slot, rotation_id, epoch, d_commitments, ct_digests_or_cts, deal_stark_proof }`；
  4. `FileReshareComplaint { key_slot, rotation_id, epoch, dealer_id, receiver_id }` 与 `RespondReshareComplaint { key_slot, rotation_id, epoch, receiver_id, kem_seed_m }`；
  5. `CommitResharedEpoch { key_slot, rotation_id, epoch_next, new_share_commitment, acc_stark_proof }`；
  6. `ActivateResharedEpoch { key_slot, rotation_id, epoch_next, test_msg_sig }`；
  7. `SubmitSigningFraudProof { bundle_id, slot_idx, culprit_account, evidence }`（支持 `BundleEquivocation`、`PairwiseMaskForgery` 与 `L1ConsensusEquivocation`；防重放只按证据实际绑定的字段识别同一违规，改换标签的证据不能重复罚没）；
  8. 参考协议保留 `OpenSigningDispute`、`RespondSigningDispute` 和 `FinalizeSigningDispute`。超时关闭争议，缺席免罚。Simplex 门限协议的 `ReportThresholdFraud` 提交签名头、绑定历史记录的 ML-DSA 或 vetKD 错误证明、成对冲突或可验证的投递证据。
- 账本按事发届的记录核验证据，并对已证实的事件去重。罚没金额等分销毁和计入 `INSURANCE_POOL`。

---

## 5. 分阶段实施路线图（M1–M4 → 首个公开多机测试网上线）

部署时为 Root、ICA 和 vetKD 分配独立的金库与协调进程。前两者读取离线任务目录，后者处理用户提取和 StrongBeacon。待提交目录跨重启保留，worker 在审批、开始采样和派生时独立核验证明。配置 `mpc_peers` 后，入选成员直连交换采样分片，协调器按份转发见证材料。详见[运行步骤](threshold-protocol-21.zh-CN.md#issuer-driver)。

全部四个里程碑均为纯 Rust 自研工程，**无任何外部硬件、厂商或监管阻塞项**。首个公开多主机测试网在 M1–M4 全部完工后直接以零硬件信任终局架构上线。

```mermaid
flowchart LR
    M1["M1: 不可抵赖底座\n与 Epoch 状态机"] --> M2["M2: Plonky3 ZK-VSR\n与 ML-KEM 争议罚没"]
    M2 --> M3["M3: Commonware BFT、\n进程拆分与确定性仿真"]
    M3 --> M4["M4: Profile P2 纯 MPC\n与公开多机测试网上线"]
```

| 里程碑 | 核心交付物 | 验收门控（Exit Gate） |
| :--- | :--- | :--- |
| M1 | 响应签名、争议状态机、预签名与拒绝采样接口 | 拒绝采样和超时不能用于归责。 |
| M2 | `ReshareDealAir`、`ReshareAccAir`、`SignDisputeAir` 与 ML-KEM 投递重演 | 测试覆盖两种模数、见证篡改和迟到消息。 |
| M3 | Commonware Simplex、混合传输、可验证存储、进程隔离 | 确定性故障模拟与本地多进程测试覆盖不同场景。 |
| M4 | Profile P2 参考 DKG、预处理与私有拒绝、密文证明和检查点 | `qtn-signer --mpc-self-test` (`--features simulation`) 在单个进程内运行 3-of-5 案例。Simplex 门限协议有独立的发布条件。 |

---

## 6. 架构定稿总览

| 模块维度 | 目标技术规范 | 测试网上线前外部依赖 |
| :--- | :--- | :---: |
| **零知识证明后端** | `Plonky3`（`crates/qtn-zk`，`KoalaBear` 5 次扩域 + `Poseidon2KoalaBear<16>` + SIMD LogUp AIR） | 无（开源纯 Rust） |
| **共识、P2P 与存储** | `Commonware`（`simplex` + 可归因 `ML-DSA-65` `Scheme`、`p2p` + PQ-mTLS、`runtime` 确定性仿真、`QMDB/MMR`） | 无（开源纯 Rust） |
| **可追责委员会轮换** | Plonky3 Hash-Committed ZK-VSR + FIPS 203 `ML-KEM.Encaps_internal` 确定性争议罚没 | 无（FIPS 203/204 已冻结） |
| **无发牌方 Nonce 与拒绝采样** | `crates/qtn-mpc`（`arXiv:2601.20917` Profile P2 离线 MPC + 私有拒绝判定，无 TEE 依赖） | 无（纯软件自研；外部审计门控主网） |
| **公开测试网准出门控** | M1–M4 全量完工并通过确定性仿真与真实多机拜占庭测试 | 无 |

Simplex 门限协议将每次重分享的轮换标识写入签名交易、发牌和累加证明转录本以及投递附加认证数据。采用新分区，详见[换届与证据规则](threshold-protocol-21.zh-CN.md)。
