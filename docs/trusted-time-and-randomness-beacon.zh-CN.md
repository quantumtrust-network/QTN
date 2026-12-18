# 链上可信时间与后量子随机信标技术指南（通俗读本）

> **语言**: [English](trusted-time-and-randomness-beacon.md) | 简体中文 · **关联文档**: [技术白皮书](whitepaper.zh-CN.md) · [门限签名 ML-DSA-65 指南](threshold-mldsa65.zh-CN.md) · [PQ-vetKD 指南](pq-vetkd.zh-CN.md) · [MTC 证书指南](merkle-tree-certificates.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [存储架构 RFC-002](storage-architecture-rfc.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向应用开发者、安全工程师与普通技术读者，通俗讲解 QuantumTrust Network 如何在不信任任何单台服务器、单个授时中心或经典椭圆曲线密码的前提下，从底层构建**抗拜占庭篡改的链上可信物理时间**、**双层后量子公共随机信标**（逐块 `FastBeacon` + 零偏置 `StrongBeacon`）、**后量子公共 UTC 时间锁加密（`tlock`）**与**后量子可信时间戳服务（`PQ TSA`）**。

---

## 1. 为什么数字信任底座离不开“不可伪造的时间”与“抗量子真随机”？

在公网证书颁发（CA）与去中心化信任网络中，**“现在几点了”**和**“下一串随机数是什么”**是每秒都在运转的两块隐形基石。任何一块出现短板，上层安全都会被悄然击穿：

### 1.1 传统区块链时钟的三大常见陷阱

1. **“快块通胀”与冷却期缩水陷阱**：许多区块链在代币排放和质押解锁逻辑里写死了*“1 个区块 = 2 秒”*。一旦共识引擎在业务高峰期加速出块（例如 1 秒内连续敲定 4 个快块），代币增发速度就会在不知不觉中**暴涨 8 倍**，原本规定“14 天”的解押安全期也会缩水到不足两天！
2. **恶意提案者“拨快/拨慢时钟”**：如果单轮出块节点（Leader）可以随意把时间戳往未来拨快几小时或往过去回拨，就能提前绕过 8 小时域名 `CAA` 新鲜度窗口、提前偷开尚未到期的密封标书，甚至伪造“倒签日期”的电子合同存证。
3. **历史同步分叉陷阱**：反过来，如果节点在崩溃重启或追赶历史区块时，机械地拿本机*当前*时间（`SystemTime::now()`）去校验旧区块头，诚实节点之间就会因为网络延迟或重放时机不同而对历史账本产生分歧，直接引发共识分叉。

### 1.2 后量子时代的随机信标空白：为什么不能直接照搬 `drand` / BLS VRF？

在经典密码世界里，最著名的公共随机信标（如 League of Entropy 的 `drand` 或以太坊信标链）依赖**配对友好椭圆曲线（`BLS12-381`）上的唯一性门限签名**——`n` 个签名节点里*任意*凑齐 `t` 个节点，拼出来的签名在数学上**逐比特完全唯一**，攻击者没有任何挑拣余地。

然而进入后量子时代后，这条老路走不通了：
- **量子计算机可直接攻破 `BLS12-381`**：Shor 算法能在多项式时间内瓦解所有基于椭圆曲线离散对数与双线性配对的门限 VRF。
- **后量子格密码陷门天生是“随机化多解”而非“唯一解”**：在格密码陷门原像采样（如 `Module-MP12` GPV 高斯采样）中，满足线性同余方程 $[A_0 \mid B]\,\mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$ 的合法短私钥 $\mathbf{sk}_{\mathsf{id}}$ 有指数级多个！这意味着：`{1..9}` 号签名节点凑出的私钥 $\mathbf{sk}^{(A)}$ 与 `{5..13}` 号节点凑出的私钥 $\mathbf{sk}^{(B)}$ **虽然全都合法，但字节内容完全不同**。如果直接对 $\mathbf{sk}_{\mathsf{id}}$ 做哈希当随机数，作恶聚合者就能在 $\binom{13}{9} = 715$ 种节点组合里反复挑拣最有利于自己中奖的结果（子集磨矿偏置）！

QuantumTrust 从第一性原理出发，同时填平了这两道鸿沟。

---

## 2. 第一部分：有界单调 BFT 可信物理时钟（快块与经济槽位彻底解耦）

QuantumTrust 将**区块序号**（`height = 1, 2, 3, ...` 连续递增）与**物理流逝时间**（毫秒级 `timestamp_unix_ms` 与 2 秒物理墙钟槽 `wall_slot`）彻底解耦：

```mermaid
flowchart LR
    subgraph Consensus["Simplex BFT 实时投票门禁 (2f+1 = 43/64 法定人数)"]
        L["Leader 打包提案\nts = max(parent_ts + 1 ms, now_ms)"] --> V["诚实投票节点双重核验:\n1. ts >= parent_ts + 1 ms (严禁回拨)\n2. ts <= voter_now_ms + 5,000 ms (实时防快进上界)"]
    end

    subgraph Economics["2 秒物理墙钟槽经济引擎 (SLOT_MS = 2,000 ms)"]
        V --> S["wall_slot = floor((ts - genesis_ms) / 2,000)\nemission_slots = clamp(slot - prev_slot, 0, 1,800)"]
        S --> B0["同槽突发快块 (250 ms 极速确认):\nemission_slots = 0 (零通胀增发！)"]
        S --> B1["2 秒稳态心跳出块:\nemission_slots = 1"]
    end
```

### 2.1 实时投票严卡上界、历史重放纯确定性（永不分叉）

- **铁律一：严格单调递增（`ts >= parent_ts + 1 ms`）**：链上时间哪怕 1 毫秒也绝不允许倒流，恶意节点永远无法伪造“早于上一块”的倒签记录。
- **铁律二：实时投票 `+5 秒` 未来上界门禁与异步挂起**：在 Simplex 共识实时 `Notarize` 投票阶段（`crates/qtn-node/src/consensus_node.rs`），如果提案区块时间戳超过投票节点 `Instant` 锚定 `MonotonicWallClock` 的 `MAX_FUTURE_CLOCK_SKEW_MS = 5,000 ms`，诚实节点绝不立即投票（若超前量 `< 2 × MAX_FUTURE_CLOCK_SKEW_MS`，`Automaton::verify` 异步挂起等待其落入 `<= +5,000 ms` 窗口后再投票；同时 `MonotonicWallClock` 可检测并从宿主机 NTP 向前跳变中自动恢复，不会永久钉死进程）。区块必须收集 $2f+1$（`43/64`）选票才能终局，意味着**至少有 $f+1$（`22` 个）诚实节点背书该时间戳未超前**。
- **铁律三：历史追赶与审计重放零本地时钟依赖**：一旦区块附带了合法的 $2f+1$ 终局证书，落后节点追赶同步或执行 `replay_block` 审计时**只校验 `ts >= parent_ts + 1 ms`，绝不读取本机 `SystemTime::now()`**，从根源上消除了跨时区或慢节点同步时的分叉隐患。

### 2.2 亚秒级极速出块且“零额外增发”（`emission_slots == 0`）

- **自适应双节拍出块**：当交易池有业务请求排队时，Simplex 自动切入 **`250 ms` 突发节拍**（`MIN_BURST_PACE_MS`）实现亚秒级确认；网络空闲时维持 **`2,000 ms` 稳态心跳**（`TARGET_SIMPLEX_PACE_MS`），确保时间锁与链上时钟即使在零用户交易时也平稳前进。
- **物理墙钟槽结算**：基础代币排放、1 小时 `GasRateState` 产能调价窗口、24 小时 `EmissionEmaState` 销毁回流周期与 30 天指数衰减步长，全部绑定 **2 秒物理墙钟槽差值**（`wall_slot_emission_slots`）。同一 2 秒窗口内连续打出的 4 个 `250 ms` 快块，只有第 1 块结算 `1` 个槽位奖励，其余 3 块的 `emission_slots` 均为 **`0`**——既享受极速吞吐，又连 1 微枚 `uQTN` 都不会多发！
- **物理毫秒级解押冷却（`unbond_unlock_unix_ms`）**：L1 验证/委托的 **14 天**（`1,209,600,000 ms`）与 L2 门限签名者的 **28 天**（`2,419,200,000 ms`）解押锁定期严格按链上 BFT 物理毫秒时间戳执行，快块刷高度无法缩短一秒钟安全期。

### 2.3 链上可信时间能达到什么精度？

| 精度维度 | `qtn` 指标与表现 | 工程含义 |
| :--- | :--- | :--- |
| **时间戳表示分辨率** | **`1 ms`**（64 位整数毫秒） | 每个区块头以毫秒粒度记录并承诺 `timestamp_unix_ms` |
| **诚实出块时刻准确度** *（节点配置毫秒级 NTP/PTP 时）* | **`~1–10 ms`（毫秒级）** | 占比 $> 2/3$ 的诚实 Leader 在提案瞬间直取本地单调 UTC 时钟；网络传输延迟不会放大该误差 |
| **恶意 Leader 偏置边界** | **单个恶意 Leader：`-1 块间隔` 至 `+5,000 ms`** | 默认 `+5 s` 上界兼容公网 NTP 漂移（部署 NTS/PTP 集群可收紧）。需注意：虽然单个恶意 Leader 最多拖后 1 个块间隔，但**连续多任**恶意 Leader 可每块仅加 `+1 ms` 导致链上时间落后多个间隔，直到诚实 Leader 接棒拉齐。 |
| **外部事件存证与时间锁触发粒度** | **活跃期 `~250–500 ms` / 空闲期 `2 s`** | 对应区块离散采样周期：PQ TSA 文件存证与 UTC 时间锁在亚秒至秒级窗口内精准触发 |

---

## 3. 第二部分：双层后量子公共随机信标（`FastBeacon` + `StrongBeacon`）

不同业务对随机数的诉求截然不同：生成证书序列号需要**每块零等待立即可用**，而高价值抽签或委员会选拔则要求**哪怕损失 1 块手续费也绝不能被操纵半点概率**。QuantumTrust 采用高低搭配的双层信标架构：

| 信标层级 | 更新频率 | 确认延迟 | 底层后量子密码机制 | 抗操纵与抗偏置能力 | 典型用途 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FastBeacon`（快信标）** | **每个区块** | `0` 额外等待 | 提案者无状态种子 `SHA3-256` `RANDAO` 原像揭示 + 混合父状态最新 `StrongBeacon` | 出块前全网不可预测（恶意 Leader 弃块至多拥有 1-bit 偏置；另注：若提案在 Simplex 视图切换前已广播，其 `randao_reveal` 可能提前曝光） | X.509 证书 126-bit 随机序列号、高频应用随机源、每块 `dACME` 验证节点抽样 |
| **`StrongBeacon`（强信标）** | **每 $W = 30$ 个墙钟槽** *（稳态约 60 秒；无墙钟模式 30 块）* | `1` 轮门限解盲 | 已认证 L1 验证者（`beacon_l1_validators`，质押 `>= 10 QTN`）在冻结前提交 `PQ-vetKD` 加密种子 $\rightarrow$ 将 `seed_set_root` 绑定入 L2 `9-of-13` 公开 `tpk_pub` 提取 | **诚实 L2 门限下消除尾随磨矿**：触发前冻结收集窗口、`K = min(f_1 + 1, n)` 认证 L1 名额、垃圾密文罚没 `1%`、不足下限时标 `weak = true` 且不覆盖 `latest_strong_beacon` | 高价值公平抽奖、委员会换届自检挑战、节点抽签选拔、对外后量子 `drand` 服务 |

```mermaid
sequenceDiagram
    participant V as "已认证 L1 验证者 (beacon_l1_validators, >= 10 QTN)"
    participant C as "QTN L1 共识状态机 (NS_BEACON_BUF / NS_BEACON)"
    participant S as "L2 qtn-signer 门限委员会 (9-of-13)"

    Note over V,C: "窗口期 (W = 30 墙钟槽)：密封种子开放收集"
    V->>C: "本地离线加密 32 B 随机种子 (~30 us) 指向 chain:<id>|beacon-round:<r> / seed"
    C->>C: "暂存密文至 NS_BEACON_BUF (最多收录 K = min(f_1 + 1, n) 名认证 L1 验证者)"

    Note over C,S: "到达槽边界：冻结窗口并自动 0-Gas 入队"
    C->>S: "冻结收集 (拒绝迟到/交付块种子)，承诺 seed_set_root 与公开 tpk_pub"
    S->>C: "返回聚合密态份额 AggregatedEncryptedVetKdShare (乐观 0-STARK；争议 58 查询 STARK)"

    Note over C: "结算区块：链上解盲、核验 seed_set_root 与零膨胀清理"
    C->>C: "1. 用公开 tsk_pub 解盲 sk_beacon 并校验 [A_0|B] sk == u_id (mod Q)"
    C->>C: "2. 按 AccountId 升序批量 FO-IBE 解密种子 (畸形垃圾密文当场罚没 1% 质押！)"
    C->>C: "3. 若去重提交者 >= K 且有效种子 >= 1 则更新 StrongBeacon_r (否则标 weak=true) 并同块清空 NS_BEACON_BUF"
```

### 3.1 第一层：不怕宕机丢盘的“无状态种子 `RANDAO`”（`FastBeacon`）

传统 `RANDAO` 要求验证节点预先在硬盘上算好一百万层倒序哈希链——一旦服务器换盘或主备切换弄丢进度，节点就会因交不出上一层哈希而卡死。

QuantumTrust 改用**无状态种子前向单步承诺（Stateless-Seed Forward Commitment）**：
- 验证节点在本地无需维护任何易损哈希表，第 $k$ 次出块时直接由主种子微秒级即时算出当轮揭示值 $r_k = \text{SHA3-256}(\text{"QTN-RANDAO-SECRET-V1|"} \parallel \text{seed} \parallel \text{chain\_id} \parallel \text{acct} \parallel k)$ 与下一轮承诺 $C_{k+1} = \text{SHA3-256}(\text{"QTN-RANDAO-COMMIT-V1|"} \parallel \dots \parallel r_{k+1})$。
- 链上状态机核对 $\text{SHA3-256}(\dots \parallel k \parallel r_k) == \text{AccountState.randao\_commit}$（漏交或错交哪怕 1 比特均触发 `INVALID_RANDAO_REVEAL` 拒块），随后推进 `randao_nonce = k + 1`，并将 $r_k$ 与**父状态**中的 `latest_strong_beacon` 混合生成当块 `fast_beacon`（即 `block.block_entropy`；若本块结算了新轮次强信标，新强信标自下一块进入 `fast_beacon`）。

### 3.2 第二层：`StrongBeacon` 如何在“非唯一格密码陷门”上消除子集磨矿偏置？

这是整个方案最精妙的密码学巧思——**既然不同签名节点子集派生的格私钥 $\mathbf{sk}_{\text{beacon}}$ 本身不唯一，那就不要拿私钥当随机数，而是拿私钥去“开已冻结的密封盲盒”！**

1. **已认证 L1 种子提交与冻结窗口**：在 30 槽窗口期（触发墙钟槽/高度之前），已认证 L1 验证者（`beacon_l1_validators`，锁定质押 `>= 10 QTN`；签名交易补交 `SubmitBeaconSeed` 收 `50 Gas`，提议者系统操作免费，且有未结算种子在 `NS_BEACON_BUF` 时禁止提取解押质押金）离线将 32 字节随机种子加密（`~30 µs`）至规范作用域 `"chain:<chain_id>|beacon-round:<r>"` 与默认子身份 `"seed"`。到达窗口触发点后，共识**立即冻结**该轮收集（`BEACON_ROUND_COLLECTION_FROZEN`），按贡献者 `AccountId` 升序计算 `seed_set_root` 并绑定入 L2 门限提取订单，严禁在交付块夹带本轮种子（`BEACON_SEED_IN_DELIVERY_BLOCK_FORBIDDEN`）。
2. **确定性公开传输密钥对（`tpk_pub`, `tsk_pub`）—— L2 节点与零知识电路“零改动”**：
   - 针对公共信标，`derive_public_transport_keypair` 先对带长度前缀的 `("QTN-VETKD-PUBLIC-TPK-SEED-V1|", chain_id, scope, identity)` 做 `SHA3-256` 导出 32 字节种子，再交给 `ChaCha20Rng` 确定性生成 `(tpk_pub, tsk_pub)`。
   - L2 `qtn-signer` 运行与平时一致的不经意 `SampleG` 盲化提取流程（每槽高次掩码多项式独立重随机，确保公开传输密钥下各节点单份密文亦不额外泄密）；所有 L1 节点用公开 `tsk_pub` 一致解盲并校验 $[A_0 \mid B]\,\mathbf{sk}_{\text{beacon}} \equiv \mathbf{u}_{\text{id}} \pmod Q$、范数界及 `seed_set_root`。
3. **跨子集一致解密、`weak` 弱轮次保护与垃圾密文罚没**：
   - 虽然不同 L2 子集解出的短向量 $\mathbf{sk}^{(A)} \ne \mathbf{sk}^{(B)}$，但 Dual-Regev `FO-IBE` 重加密校验在 `scripts/verify_lattice_security.py` 核验的极低 DFR 模型下对诚实密文给出一致明文（全合法原像集合的通用形式化证明仍属主网前独立密码学审计门禁）：
   - 所有合法解密种子按**贡献者 `AccountId` 升序**（`BTreeMap` / `OverlayMap` 确定性顺序）哈希聚合；
   - 任何篡改的畸形垃圾密文触发 FO 重加密失败，当场罚没提交者 **`1%`（`100 bps`）锁定质押金**；
   - 若去重后的认证 L1 提交者不足 `min_contributors = min(f_1 + 1, n)`（或有效明文种子为 `0`），结算记录标记 **`weak = true`**、**不更新** `latest_strong_beacon`，轻客户端拒绝从弱轮次派生业务随机数（`BEACON_ROUND_WEAK`）；
   - 结算同块内物理删除该轮所有 `NS_BEACON_BUF` 条目（轻客户端可用 `ExclusionProof` 验明零状态膨胀）。

在 $n = 3f_1 + 1$ 认证 L1 集合下，当窗口冻结前至少有 `K = min(f_1 + 1, n)` 名不同 L1 验证者提交种子（保证至少包含 1 名诚实 L1 节点）且触发前少于 $t = 9$ 名 L2 签名者串谋时，`StrongBeacon` 输出无尾随磨矿偏置的 256-bit 后量子随机性。

---

## 4. 开箱即用的三大开发者应用能力

### 4.1 公共可验证随机源（后量子 `drand` 接口与域分离随机带）

- 任何外部程序可通过 `GET /chain/randomness/latest`、`GET /chain/randomness/{height}` 或 `GET /chain/randomness/round/{round}` 拉取附带轻客户端证明的随机信标载荷（同时支持单机 `"standalone-v8"` 与多机可移植 `"simplex-mldsa65-v1"` 证明格式）。
- 按业务场景选用独立随机派生函数：
  - 针对块头/最新查询调用 `derive_onchain_randomness`（域标签 `"QTN-RANDOM-TAPE-V1|"`，绑定 `(chain_id, height, fast_beacon, latest_strong_beacon, app_domain, app_context)`）；
  - 针对按轮次查询调用 `derive_strong_beacon_round_randomness`（域标签 `"QTN-STRONG-BEACON-DERIVE-V1|"`，绑定 `(chain_id, round, resolved_height, strong_beacon, app_domain, app_context)`，保证同一业务输入不随查询时刻变化，且拒绝从 `weak == true` 轮次派生）。
- 在 QTN 内部，**X.509 证书 126-bit 序列号**、**`dACME` 多视角域名核验节点无偏 Fisher-Yates 抽样**与**委员会换届自检挑战值**已全部接入该信标。

dACME 的见证池共有 `n` 个节点，抽样数量为 `min(n, max(13, bft_quorum(n) + 4))`。若只抽取部分节点，同一域名的所有见证必须签署相同的 `issued_at_height`。每 32 个高度保存一个检查点。验证者按签发高度所在区间的信标和候选节点编号重算抽样，覆盖完整的 14,400 块有效期。扩容后仍使用当前公钥和当前完整见证池的法定人数。13 人和 14 人池均使用全集，法定人数分别为 9 和 10。

已有种子但 vetKD 无法入队时，若本轮已持续 `max(4 × 窗口长度, TTL)` 个槽位（无挂钟时按高度计），链上会归档弱轮次、清空缓冲并解除种子占用，不罚没质押。正常解绑冷却期仍然有效。已入队订单使用自身的超时规则。

### 4.2 后量子公共 UTC 时间锁加密（`TimeLockUnixSec` / 抗量子 `tlock`）

启用预留策略后，冻结时没有任何承诺的轮次直接记录弱轮及原输出，不创建提取订单。只要有一份已承诺密文，仍走原有交付和结算流程。UTC 加密默认保持精确秒，只有显式 `--public-pulse` 才向上对齐到 600 秒。已到期且未归档时返回 404，首次公开提取完成后才有归档。带 `?key_id=` 的查询目前只接受 K₀。

如果你想在今天发布一份加密的安全漏洞详情、密封招标报价、治理选票或定时新闻稿，规定在 **`2027-01-01 00:00:00 UTC`** 准时向全社会自动解密公开（哪怕发布者届时早已断网失联）：

1. **发送方 100% 离线零成本加密（`~30 µs`，`0 Gas`）**：只需本地持有 `MPK`，指定未来 Unix UTC 秒级时间戳（规范作用域 `"chain:<chain_id>|timelock-utc:<secs>"`，默认子身份 `"public"`）即可离线生成抗量子密文，无需注册链上账户或联网。
2. **BFT 时钟严格看门（`HTTP 425 Too Early`）**：单机与多机路径统一以链上已终局 BFT 时钟（`last_block_timestamp_ms`）为准；在达到 `unlock_unix_secs * 1000` 之前，`GET /chain/timelock/utc/{secs}` 与 `POST /pki/vetkd/derive` 均严格拦截并返回 `425 Too Early` 及 `Retry-After` 倒计时响应头。
3. **一次写死归档，全网 CDN 免费离线解密（纯格载荷 `29,568 B`）**：到点解锁后，首个使用 `--public-tpk` 触发提取的调用者（`50 Gas`，并发/重复提取自动去重）触发一次写死（write-once）链上归档 `PublicTimelockKeyRecord`（22-bit 偏移二进制 `PackedVetKdIdentityKeyV3` 纯格载荷 `29,568 B` 加紧凑 CBOR 元数据）至 `NS_BEACON`。此后全球读者访问 `GET /chain/timelock/utc/{secs}`（单机 JSON 响应带 `Cache-Control: public, max-age=60` + `Vary: Accept`，原始 CBOR `?format=cbor` 带 `Cache-Control: public, max-age=31536000, immutable`）即可 **`0 Gas` 免费**拿回解锁密钥并在本地以 **`~34 µs`/条**的速度离线解密！

### 4.3 后量子可信时间戳服务（`AnchorTimestampDigest` / `POST /pki/tsa/timestamp`）

传统 RFC 3161 时间戳中心依赖单一商业机构保管一把 RSA/ECDSA 私钥。QuantumTrust 的原生后量子时间戳服务（**`1 Gas`**，`GAS_COST_LIGHT_STATE`）将任意合同、代码发布包或科研数据的 32 字节 `SHA3-256` 摘要写入 `NS_BEACON`（`TimestampAnchorRecord`）——单机通过 `POST /pki/tsa/timestamp`、多机通过签名 Passkey 交易 `AnchorTimestampDigest`（`qtn-cli beacon tsa --multi-host`）及只读查询 `GET /pki/tsa/timestamp/{digestHex}`（`qtn-cli beacon tsa-get`）提供。任何已认证账户重复 POST 同一摘要都会收到 `200 OK`、`alreadyAnchored: true` 和原提交人 `submitter` 的首份锚定证明，不再扣费。链上签名交易仍拒绝重复锚定（针对低熵文档建议使用加盐承诺 `SHA3-256(salt || document)` 防止暴力字典探测）。每张时间戳令牌**同时双向锁死时间窗口**：
- **“不晚于区块时刻 $T$ 已存在（RFC 3161 上界语义）”**：`anchored_timestamp_unix_ms` 严格等于终局区块的 `timestamp_unix_ms`，由后量子共识法定人数（单机 `43/64` 或多机 `>= 2f+1` `ML-DSA-65` Simplex 证书）背书；
- **“绝不可能在区块 $H$ 之前预先伪造”**：存证记录同时绑定该终局区块的 `(fast_beacon, latest_strong_beacon)`。

---

### 4.4 证明与时钟监控

多机 TSA 证明按序号定位交易或系统操作，核验其在最终化区块头对应子树中的包含路径。系统操作还必须与区块头的高度和时间一致。使用证明前请固定验证者集合或已认证的地标。

多机网关对历史高度、已结算轮次、已锚定摘要和已解锁 UTC 密钥的 JSON 与 CBOR 响应均发送 `Cache-Control: public, max-age=31536000, immutable`。证明反映签发时的状态。获取最新区块请使用 `/chain/randomness/latest`，该端点及未解锁的 `425` 响应均发送 `no-store`。

通过 `/chain/status` 或 `/rpc/status` 读取 `clock_jump_events_total`、`last_clock_drift_ms`（上次跳变的绝对偏差）和 `proposal_lag_warnings_total`。超过 2.5 秒的时钟跳变以及落后超过 60 秒的实时提案均逐次计数，日志按类别限为每 30 秒最多一次。

## 5. 一分钟命令行动手实操

启动本地 `qtn-core` 开发节点后，使用**零外部运行时依赖**（零 `commonware-*` 依赖、零 OpenSSL 依赖）的 `qtn-cli` 即可在 1 分钟内走完随机信标验真、UTC 时间锁加解密与后量子 TSA 存证闭环：

对 UTC 文件，`vetkd timelock-encrypt --envelope` 输出规范 CBOR。也可指定 `--master-key-id <64个十六进制字符>` 选择同一格式，并校验主钥标识与本地公钥一致。请提供独立认证过的 `--mpk` 和预期的 `--chain-id`。`timelock-decrypt` 自动识别信封，核对链、主钥及 UTC 作用域后，为公共身份查询 `/chain/timelock/utc/{secs}?key_id={K}`。离线解密或使用自定义后缀时须提供 `--key`。显式要求信封或主钥标识时拒绝旧密文。省略这两个选项时，加密沿用旧格式，解密也接受旧 JSON 和 CBOR。

```bash
# 1. 在终端 1 启动本地开发节点
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-time-demo

# 2. 在终端 2 创建后量子 ML-DSA-65 账户、领水并铸造 Gas
./target/release/qtn-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/release/qtn-cli faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key /tmp/alice.json --gas 200 --cbor
# 注意：远程或生产环境必须从独立带外创世材料获取 `PK_PIN`（多机 Simplex 集群用 `--validator-set-digest`）！
# `qtn-cli beacon verify` 与 `verify timestamp-token` 缺省未钉扎公钥时返回 `"status": "UNPINNED"` 及非零退出码
# （本地 TOFU 测试需显式传入 `--allow-unpinned`）。
# CBOR 信标和时间戳证明缺少受信任的锚点时返回 SIMPLEX_PROOF_UNPINNED。
# 间接终局跨越 Epoch 时，固定直签后继区块所属 Epoch 的验证者集合。
PK_PIN=$(curl -s http://127.0.0.1:18880/chain/status | python3 -c 'import json,sys; print(json.load(sys.stdin)["consensusPkDigestHex"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

# 3. 拉取最新后量子随机信标并离线校验状态证明（同时派生业务专属随机数）
./target/release/qtn-cli beacon get --out /tmp/beacon.json
./target/release/qtn-cli beacon verify \
  --proof /tmp/beacon.json \
  --consensus-pk-digest "$PK_PIN" \
  --domain "lottery-draw-v1" \
  --context "round-42"

# 4. 后量子公共 UTC 时间锁（100% 离线指向未来时间戳加密 -> 到点提取归档 -> 免私钥离线解密）
UNLOCK_UTC=$(($(date +%s) + 3))
./target/release/qtn-cli vetkd timelock-encrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "将在 UTC $UNLOCK_UTC 准时自动解禁的后量子机密！" \
  --out /tmp/sealed.ct.json
sleep 4
./target/release/qtn-cli vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock.sk.cbor
./target/release/qtn-cli vetkd timelock-decrypt --mpk /tmp/mpk.json --ct /tmp/sealed.ct.json

# 5. 后量子可信时间戳服务 PQ TSA（1 Gas；多机 Simplex 集群加 `--multi-host`，`tsa-get` 可重查已锚定令牌）
./target/release/qtn-cli beacon tsa \
  --key /tmp/alice.json \
  --file /tmp/sealed.ct.json \
  --out /tmp/tsa_token.json
./target/release/qtn-cli beacon tsa-get --file /tmp/sealed.ct.json
./target/release/qtn-cli verify timestamp-token \
  --token /tmp/tsa_token.json \
  --file /tmp/sealed.ct.json \
  --consensus-pk-digest "$PK_PIN"

# 6. 多机集群 < 1 KB 0 签名地标锚定原生二进制 CBOR 随机信标与 TSA 证明（RFC-004 L1 MTB）
./target/release/qtn-cli beacon landmarks --cbor --trusted-pk ./validators.json --out /tmp/landmarks.cbor
./target/release/qtn-cli beacon get --height 12 --cbor --known-landmark 1 --out /tmp/beacon_lm.cbor
./target/release/qtn-cli beacon verify --proof /tmp/beacon_lm.cbor --landmarks /tmp/landmarks.cbor
./target/release/qtn-cli beacon tsa-get --file /tmp/sealed.ct.json --cbor --known-landmark 1 --out /tmp/tsa_lm.cbor
./target/release/qtn-cli verify timestamp-token --token /tmp/tsa_lm.cbor --file /tmp/sealed.ct.json --landmarks /tmp/landmarks.cbor
```

### 核心代码模块地图

| 代码路径 | 职责说明 |
| :--- | :--- |
| [`crates/qtn-core/src/clock.rs`](../crates/qtn-core/src/clock.rs) | `SLOT_MS = 2,000`、`MIN_BURST_PACE_MS = 250`、`MAX_FUTURE_CLOCK_SKEW_MS = 5,000`、`monotonic_unix_now_ms` 与 `wall_slot_emission_slots` |
| [`crates/qtn-node/src/consensus_node.rs`](../crates/qtn-node/src/consensus_node.rs) | Simplex BFT 有界单调物理时钟出块节拍、实时 `+5 s` 投票上界门禁、无状态种子 `RANDAO` 与自动 `StrongBeacon` 种子提案 |
| [`crates/qtn-core/src/pq_vetkd.rs`](../crates/qtn-core/src/pq_vetkd.rs) | 确定性公开传输密钥对 `derive_public_transport_keypair`（`tpk_pub`）、`VetKdIdentityScope::{TimeLockUnixSec, BeaconRound}` 与 `29,568 B` 22-bit `PackedVetKdIdentityKeyV3` |
| [`crates/qtn-core/src/state_delta.rs`](../crates/qtn-core/src/state_delta.rs) | `NS_BEACON_BUF`（`0x10`，结算同块清理）与 `NS_BEACON`（`0x11`：`StrongBeaconRecord`、`PublicTimelockKeyRecord`、`TimestampAnchorRecord`） |
| [`crates/qtn-core/src/light_client.rs`](../crates/qtn-core/src/light_client.rs) | 零依赖离线验证函数 `verify_randomness_beacon_proof_json` 与 `verify_timestamp_token_json` |

---

## 6. 当前原型边界与主网上线安全门禁

遵循 QuantumTrust 如实披露安全边界的原则（公开测试网正式启动时，线上协议、存储 Schema 与签名密钥库等内部版本号将统一重置为 `1`）：

1. **单机开发模拟器与多机独立授时 + L2 自主驱动边界**：`qtn-core --serve --dev-single-host-direct-sign --dev` 在单台机器上从本地 `genesis_seed` 确定性派生测试密钥；真实抗时钟操纵与门限随机不可预测性依赖部署在独立运维方与多源 NTP/NTS 时钟上的多机 `qtn-validator` + `Argon2id` 隔离密钥库 `qtn-signer` 集群，并需运行可重启的自主订单驱动守护进程 `qtn-signer --driver` 推进待处理 `StrongBeacon` 与 `PQ-vetKD` 提取（`B12`）。 信标与普通提取共享同一份余量。配置直连后，分布式委员会在余量降至 32 槽时后台准备补池提案，仍需操作员签名提交，见[补池步骤](threshold-protocol-21.zh-CN.md#pool-replenish)。
2. **委员会离线与长宕机恢复**：若 L2 `PQ-vetKD` 委员会暂时不可达或扰动池槽位耗尽，`FastBeacon` 仍逐块推进、绝不卡停 L1 出块；贡献者不足下限的轮次会清晰记为 `weak = true` 且不覆盖 `latest_strong_beacon`，基于 30 墙钟槽的窗口起点推进机制在恢复后直接衔接当前窗口，不会积压空轮次重放。
3. **外部独立密码学审计门禁**：无状态种子 `RANDAO` 与 `Module-MP12` `StrongBeacon` 组合安全性证明（含全合法原像集合的 FO-IBE 解密等价性与主动敌手多查询界）、跨洲广域网时钟漂移混沌压测及认证 FIPS 140-3 Level 3 HSM / CCADB 合规仍是主网上线前必须完成的准入门槛。
