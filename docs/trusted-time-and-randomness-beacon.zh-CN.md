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
- **铁律二：实时投票 `+5 秒` 未来上界门禁**：在 Simplex 共识实时 `Notarize` 投票阶段（`crates/qtn-node/src/consensus_node.rs`），如果提案区块的时间戳比投票节点本地单调时钟超前超过 `MAX_FUTURE_CLOCK_SKEW_MS = 5,000 ms`，诚实节点直接拒绝投票。由于区块必须收集 $2f+1$（`43/64`）张选票才能终局，意味着**至少有 $f+1$（`22` 个）诚实节点背书该时间戳未超前**。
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
| **恶意 Leader 单块偏置边界** | **`-1 块间隔` 至 `+5,000 ms`** | 默认 `+5 s` 兼容普通公网 NTP 漂移（若全网部署 NTS/PTP 高精度授时，协议参数可收紧至 `50–100 ms`） |
| **外部事件存证与时间锁触发粒度** | **活跃期 `~250–500 ms` / 空闲期 `2 s`** | 对应区块离散采样周期：PQ TSA 文件存证与 UTC 时间锁在亚秒至秒级窗口内精准触发 |

---

## 3. 第二部分：双层后量子公共随机信标（`FastBeacon` + `StrongBeacon`）

不同业务对随机数的诉求截然不同：生成证书序列号需要**每块零等待立即可用**，而高价值抽签或委员会选拔则要求**哪怕损失 1 块手续费也绝不能被操纵半点概率**。QuantumTrust 采用高低搭配的双层信标架构：

| 信标层级 | 更新频率 | 确认延迟 | 底层后量子密码机制 | 抗操纵与抗偏置能力 | 典型用途 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`FastBeacon`（快信标）** | **每个区块** | `0` 额外等待 | 提案者无状态种子 `SHA3-256` `RANDAO` 原像揭示 + 混合最新 `StrongBeacon` | 出块前全网不可预测（恶意 Leader 若放弃整块奖励弃块，至多拥有 1-bit“出或不出”选择权） | X.509 证书 126-bit 随机序列号、高频应用随机源、每块 `dACME` 验证节点抽样 |
| **`StrongBeacon`（强信标）** | **每 $W = 32$ 块** *（稳态约 1 分钟）* | `1` 轮门限解盲 | L1 验证者提交 `PQ-vetKD` FO-IBE 加密种子 $\rightarrow$ L2 `9-of-13` 经公开 `tpk_pub` 门限解盲 | **严格零偏置（Zero-Bias）**：跨全部 $\binom{13}{9}$ 签名子集结果 100% 恒定一致；垃圾密文当场罚没 `1%` 质押 | 高价值公平抽奖、委员会换届自检挑战、节点抽签选拔、对外后量子 `drand` 服务 |

```mermaid
sequenceDiagram
    participant V as "L1 验证节点 (带质押)"
    participant C as "QTN L1 共识状态机 (NS_BEACON_BUF / NS_BEACON)"
    participant S as "L2 qtn-signer 门限委员会 (9-of-13)"

    Note over V,C: "区块 (r-1)W+1 .. rW：密封种子收集阶段"
    V->>C: "本地离线加密 32 B 随机种子 (~30 us) 指向 sys:vetkd::beacon:<r>"
    C->>C: "暂存密文至 NS_BEACON_BUF (最多收录 f_1 + 1 = 22 名贡献者)"

    Note over C,S: "区块 H_r = r * W：共识自动 0-Gas 触发"
    C->>S: "使用确定性公开传输公钥 tpk_pub 自动入队 StrongBeacon(r)"
    S->>C: "返回聚合密态份额 AggregatedEncryptedVetKdShare (乐观路径 0-STARK)"

    Note over C: "结算区块：链上一致解盲、罚没与零膨胀清理"
    C->>C: "1. 用公开 tsk_pub 解盲 sk_beacon 并校验 [A_0|B] sk == u_id (mod Q)"
    C->>C: "2. 批量 FO-IBE 解密全部缓冲种子 (畸形垃圾密文当场罚没 1% 质押！)"
    C->>C: "3. 排序聚合全部合法种子 -> StrongBeacon_r，同块彻底清空 NS_BEACON_BUF"
```

### 3.1 第一层：不怕宕机丢盘的“无状态种子 `RANDAO`”（`FastBeacon`）

传统 `RANDAO` 要求验证节点预先在硬盘上算好一百万层倒序哈希链——一旦服务器换盘或主备切换弄丢进度，节点就会因交不出上一层哈希而卡死。

QuantumTrust 改用**无状态种子前向单步承诺（Stateless-Seed Forward Commitment）**：
- 验证节点在本地无需维护任何易损哈希表，第 $k$ 次出块时直接由主种子微秒级即时算出当轮揭示值 $r_k$ 与下一轮承诺 $C_{k+1} = \text{SHA3-256}(\dots \parallel k+1 \parallel r_{k+1})$。
- 链上状态机核对 $\text{SHA3-256}(\dots \parallel k \parallel r_k) == \text{AccountState.randao\_commit}$（漏交或错交哪怕 1 比特均触发 `INVALID_RANDAO_REVEAL` 拒块），随后推进 `randao_nonce = k + 1`，并将 $r_k$ 与 `latest_strong_beacon` 混合生成当块 `fast_beacon`（即 `block.block_entropy`）。

### 3.2 第二层：`StrongBeacon` 如何在“非唯一格密码陷门”上实现 100% 零偏置？

这是整个方案最精妙的密码学巧思——**既然不同签名节点子集派生的格私钥 $\mathbf{sk}_{\text{beacon}}$ 本身不唯一，那就不要拿私钥当随机数，而是拿私钥去“开盲盒”！**

1. **验证者先交“密封盲盒”**：在轮次 $r$ 的窗口期内，L1 验证者利用全网主公钥 `MPK` 将各自生成的 32 字节真随机种子离线加密（仅需 `~30 µs`）到专属轮次身份 `"sys:vetkd::beacon:<r>"`（`beacon-v1`），写入链上缓冲表 `NS_BEACON_BUF`。由于此时尚未到达高度 $H_r = r \cdot W$，**没有任何人能提前偷看其他验证者的种子来针对性配数**。
2. **确定性公开传输密钥对（`tpk_pub`, `tsk_pub`）—— L2 节点与零知识电路“零改动”**：
   - 普通用户调用 `PQ-vetKD` 时会生成私密传输密钥对保护隐私；而针对公共信标，`derive_public_transport_keypair` 直接从公开参数 `SHAKE256("QTN-VETKD-PUBLIC-TPK-SEED-V1|" || chain_id || scope || identity)` 确定性导出 `(tpk_pub, tsk_pub)`。
   - L2 `qtn-signer` 签名节点运行与平时一模一样的盲化提取代码（**金库与 STARK 电路 0 改动**）；而所有 L1 验证节点都能用公开的 `tsk_pub` 在区块执行时一致解盲出 $\mathbf{sk}_{\text{beacon}}$，并当场校验 $[A_0 \mid B]\,\mathbf{sk}_{\text{beacon}} \equiv \mathbf{u}_{\text{id}} \pmod Q$ 与无穷范数 / 欧氏范数安全界。
3. **跨子集恒定一致解密（Subset-Invariant FO-IBE）+ 垃圾密文自动罚没**：
   - 虽然 `{1..9}` 子集解出的 $\mathbf{sk}^{(A)}$ 与 `{5..13}` 子集解出的 $\mathbf{sk}^{(B)}$ 长得不一样，但根据 **Dual-Regev Fujisaki-Okamoto（`FO-IBE`）** 数学定理，**任何一把满足代数与范数界的合法短原像，解密同一份诚实密文得到的 32 字节明文种子 100% 逐比特相同**！
   - 反之，任何故意塞入的畸形垃圾密文，在*所有*合法 $\mathbf{sk}_{\text{beacon}}$ 下都会确定性触发 FO 重加密校验失败——链上状态机不仅自动剔除该废票，还会当场罚没作恶提交者 **`1%`（`100 bps`）的锁定质押金**！
   - 结算完成的同一区块内，`NS_BEACON_BUF` 缓冲密文被全部物理删除（轻客户端可通过 `ExclusionProof` 验证**零历史状态膨胀**）。

只要最多 $f_1 + 1 = 22$ 名种子提交者里有 **哪怕 1 个** 诚实节点（且在 $H_r$ 到来前少于 $t = 9$ 个 L2 签名者串谋），`StrongBeacon` 输出就具备完整的 **256-bit 后量子最小熵与严格零偏置特性**。

---

## 4. 开箱即用的三大开发者应用能力

### 4.1 公共可验证随机源（后量子 `drand` 接口与域分离随机带）

- 任何外部程序可通过 `GET /chain/randomness/latest`、`GET /chain/randomness/{height}` 或 `GET /chain/randomness/round/{round}` 拉取附带轻客户端状态证明的随机信标载荷。
- 调用 `derive_onchain_randomness`（域标签 `"QTN-RANDOM-TAPE-V1|"`）即可按自定义业务名 `app_domain` 与上下文 `app_context` 派生互不碰撞的独立 256-bit 随机数。
- 在 QTN 内部，**X.509 证书 126-bit 序列号**、**`dACME` 多视角域名核验节点无偏 Fisher-Yates 抽样**与**委员会换届自检挑战值**已全部接入该信标。

### 4.2 后量子公共 UTC 时间锁加密（`TimeLockUnixSec` / 抗量子 `tlock`）

如果你想在今天发布一份加密的安全漏洞详情、密封招标报价、治理选票或定时新闻稿，规定在 **`2027-01-01 00:00:00 UTC`** 准时向全社会自动解密公开（哪怕发布者届时早已断网失联）：

1. **发送方 100% 离线零成本加密（`~30 µs`，`0 Gas`）**：只需本地持有 `MPK`，指定未来 Unix UTC 秒级时间戳（作用域 `"pub:vetkd::timelock_utc:<secs>"`）即可离线生成抗量子密文，无需注册链上账户或联网。
2. **BFT 时钟严格看门（`HTTP 425 Too Early`）**：在链上终局 BFT 时钟到达 `unlock_unix_secs * 1000` 之前，访问 `GET /chain/timelock/utc/{secs}` 或尝试提取密钥均会被严格拦截并返回 `425 Too Early` 及 `Retry-After` 倒计时响应头。
3. **一人提取归档，全网 CDN 永久免费离线解密（仅 `29,568 字节`）**：到点解锁后，首个使用 `--public-tpk` 触发提取的调用者（`50 Gas`）会使链上自动将这把身份私钥压缩为 **22-bit 紧凑格式 `PackedVetKdIdentityKeyV3`（仅 `29,568 B`）** 永久归档入 `NS_BEACON`。此后全球成千上万的读者只需访问 `GET /chain/timelock/utc/{secs}`（`200 OK`，`Cache-Control: public, max-age=31536000, immutable`，天然适配全球静态 CDN），即可 **`0 Gas` 免费**拿回解锁密钥并在本地以 **`~34 µs`/条**的速度离线解密该时刻名下的所有密文！

### 4.3 后量子可信时间戳服务（`POST /pki/tsa/timestamp` / `PQ TSA`）

传统 RFC 3161 时间戳中心依赖单一商业机构保管一把 RSA/ECDSA 私钥。QuantumTrust 提供原生链上后量子时间戳接口 `POST /pki/tsa/timestamp`（`5 Gas`），将任意合同、代码发布包或科研数据的 32 字节 `SHA3-256` 摘要写入 `NS_BEACON`（`TimestampAnchorRecord`），**同时双向锁死时间窗口**：
- **“不晚于时刻 $T$ 已存在”**：由 $2f+1$（`43/64`）后量子共识终局签名背书区块 `timestamp_unix_ms`；
- **“绝不可能在区块 $H$ 之前预先伪造”**：存证记录同时绑定了当块的 `(fast_beacon, latest_strong_beacon)`，而这组随机数在高度 $H$ 诞生前全宇宙无人能够预测。

---

## 5. 一分钟命令行动手实操

启动本地 `qtn-core` 开发节点后，使用**零外部运行时依赖**（零 `commonware-*` 依赖、零 OpenSSL 依赖）的 `qtn-cli` 即可在 1 分钟内走完随机信标验真、UTC 时间锁加解密与后量子 TSA 存证闭环：

```bash
# 1. 在终端 1 启动本地开发节点
./target/release/qtn-core --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-time-demo

# 2. 在终端 2 创建后量子 ML-DSA-65 账户、领水并铸造 Gas
./target/release/qtn-cli keygen --alg mldsa65 --out /tmp/alice.json
./target/release/qtn-cli faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
./target/release/qtn-cli tx burn-gas --key /tmp/alice.json --gas 200 --cbor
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

# 5. 后量子可信时间戳服务 PQ TSA（为任意文件锚定 SHA3-256 摘要并全离线验真）
./target/release/qtn-cli beacon tsa \
  --key /tmp/alice.json \
  --file /tmp/sealed.ct.json \
  --out /tmp/tsa_token.json
./target/release/qtn-cli verify timestamp-token \
  --token /tmp/tsa_token.json \
  --file /tmp/sealed.ct.json \
  --consensus-pk-digest "$PK_PIN"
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

遵循 QuantumTrust 如实披露安全边界的原则（公开测试网正式启动时，线上协议、存储 Schema 与签名金库等内部版本号将统一重置为 `1`）：

1. **单机开发模拟器与多机独立授时边界**：`qtn-core --serve --dev-single-host-direct-sign --dev` 在单台机器上从本地 `genesis_seed` 确定性派生测试密钥；真实抗时钟操纵与门限随机不可预测性依赖部署在独立运维方与多源 NTP/NTS 时钟上的多机 `qtn-validator` + `Argon2id` 隔离金库 `qtn-signer` 集群。
2. **门限委员会短暂离线时的活性兜底**：若 L2 `PQ-vetKD` 签名委员会在极端网络分区下暂时未能在单窗口内响应，`FastBeacon`（提案者 `RANDAO` 混合最近一轮已终局 `StrongBeacon`）仍会随每个区块连续推进、绝不卡停 L1 出块，待 `9-of-13` 签名节点恢复响应后自动续接新一轮 `StrongBeacon`。
3. **外部独立密码学审计门禁**：无状态种子 `RANDAO` 与 `Module-MP12` `StrongBeacon` 组合安全性证明、跨洲广域网时钟漂移混沌压测及认证 FIPS 140-3 Level 3 HSM / CCADB 合规仍是主网上线前必须完成的准入门槛。
