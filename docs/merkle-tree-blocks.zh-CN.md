# L1 默克尔树区块（`MTB`）技术指南：打破后量子区块链的“签名体积墙”（通俗读本）

> **语言**: [English](merkle-tree-blocks.md) | 简体中文 · **关联文档**: [技术白皮书](whitepaper.zh-CN.md) · [MTC 默克尔树证书指南](merkle-tree-certificates.zh-CN.md) · [可信时间与后量子随机信标指南](trusted-time-and-randomness-beacon.zh-CN.md) · [门限签名 ML-DSA-65 指南](threshold-mldsa65.zh-CN.md) · [多节点架构 RFC-001](multi-node-architecture-rfc.zh-CN.md) · [存储架构 RFC-002](storage-architecture-rfc.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向前后端开发者、基础架构工程师与普通技术读者，通俗讲解 QuantumTrust Network 的新一代 L1 区块架构——**默克尔树区块（Merkle Tree Block，简称 `MTB`）**：为什么传统区块链的线性区块结构一旦全面换上抗量子密码就会撞上带宽、验签与磁盘三重瓶颈，以及我们如何把 **IETF PLANTS 默克尔树证书（`MTC`）** 的核心思想下沉为 L1 账本底座，实现 **`~1.35 KB` 千笔交易提案广播**、**体积缩减 `92%–96%` 的无见证确定性归档**，以及**不到 `1 KB`、`0` 个签名的微秒级轻客户端证明**。

---

## 1. 问题的起点：当区块链 L1 全面换上抗量子签名，会发生什么？

在传统椭圆曲线（`ECDSA` / `Ed25519`）时代，一把公钥只有 `32 字节`、一枚数字签名只有 `64 字节`。因为签名轻如鸿毛，几乎所有主流公链在过去十年里都习以为常地把所有东西“一股脑塞进同一个区块”：

- 每笔交易带着签名一起全网广播、一起由出块者（Leader）二次打包再广播、一起永久写进历史归档；
- 每个区块附带一份几十名验证者的多签终局证书，轻客户端查任何一条历史状态，节点就把当年那个区块的多签证书和验证者公钥表原样打包发过去。

**然而，一旦整条 L1 从用户账户、域名多视角核验（`dACME`）到 64 节点 BFT 共识投票全部升级为 NIST 后量子签名标准 `ML-DSA-65`，原本不起眼的数字瞬间放大了 50 倍**：

| 基础密码学对象 | 经典椭圆曲线 (`Ed25519` / `ES256`) | 后量子标准 (`FIPS 204 ML-DSA-65`) | 膨胀倍数 |
| :--- | :---: | :---: | :---: |
| **公钥体积** | `32–65 B` | **`1,952 B`** | **~30–61×** |
| **单个签名体积** | `64 B` | **`3,309 B`** | **~52×** |
| **1,000 笔普通用户交易的签名总重** | `~64 KB` | **`~3.31 MB`** | **~52×** |
| **43/64 验证者终局证书 + 公钥表** | `~4.8 KB` | **`~268 KB`** *（JSON Hex 编码后超 `530 KB`）* | **~56×** |

如果不彻底重构 L1 区块骨架，整条链会立刻撞上四堵硬墙：

1. **Leader 出块瞬间的“扇出带宽墙”**：如果一个装满 1,000 笔后量子交易的区块重达 `3.4 MB`，当值 Leader 出块瞬间向全网 63 台验证者广播完整区块，单机网卡要在几十毫秒内吐出 **`> 210 MB`** 突发流量，极易撑爆跨地域 WAN 链路并引发共识超时换主。
2. **轻客户端证明的“头重脚轻墙”**：用户只是想用 `qtn-cli` 查一个 `32 字节` 的链上随机信标或给一份 PDF 文件盖个可信时间戳，结果为了证明“这个区块确实终局了”，每次响应竟要附带 **`142 KB–530 KB`** 的验证者签名与公钥！如果这个区块还是由后续子孙块“间接终局”的，甚至还要把中间几个区块连串搬回来。
3. **节点磁盘的“签名膨胀墙”**：`3,309 字节` 的交易鉴权签名只在入块那一刻用于核验“是不是本人发的”；一旦区块终局，这些一次性大签名会占掉区块历史 **`92%–96%`** 的物理磁盘空间。可如果粗暴删掉签名，新加入的节点在同步历史账本时又该如何确保没人篡改、且重放出来的状态根一字不差？
4. **单把共识互斥锁的“CPU 排队墙”**：在单线程锁内串行校验 1,000 枚 `ML-DSA-65` 签名再加上任何一笔坏交易触发整批重算，会把单块打包与验块耗时拖入百毫秒以上。

---

## 2. 核心破局思路：把“默克尔树证书（MTC）”的五大智慧下沉到 L1 区块

在 [《MTC 默克尔树证书指南》](merkle-tree-certificates.zh-CN.md) 中，我们介绍过 IETF PLANTS 工作组如何拯救抗量子 HTTPS 握手：**不再给每张网站证书单独盖一枚 `3.3 KB` 的大印章，而是把紧凑的身份条目追加进一棵高度-8 瓦片化的 SHA-256 默克尔树，周期性共签“地标树根（Landmark）”，日常握手只带不到 `1 KB` 的纯哈希路径（`0` 个签名）**。

一个自然的问题浮现出来：**既然这套结构能让抗量子 Web 证书瘦身 95% 以上，能不能把整个 L1 区块与区块历史也改造成同样的“默克尔树区块（`MTB`）”？**

答案是肯定的。两者的结构在数学上严丝合缝地一一对应：

| IETF PLANTS 默克尔树证书 (`MTC`) 原语 | QuantumTrust 新一代 L1 默克尔树区块 (`MTB`) 对应设计 | 解决的核心痛点 |
| :--- | :--- | :--- |
| **无签名的紧凑 `MTCLogEntry`** | **外科手术式后量子分离见证（Surgical PQ SegWit）**：`CanonicalTxEntry`（`~85–220 B`）与一次性大签名包 `DetachedWitnessBundle` 物理分离 | 历史区块体积缩减 **`92%–96%`**，且 100% 保持无见证确定性重放 |
| **只增不删的 RFC 9162 证书透明树** | **全链路唯一的区块头历史树 `L1HeaderTiledLog`**：每个终局块头 `SimplexHeader`（`~460 B`）按 `leaf_idx = H - 1` 追加进统一 RFC 9162 树 | 子块天然背书父辈全部历史；跨代终局证明压至 **`< 1.1 KB`**，彻底告别多块连串回溯 |
| **周期性共签的 `MTC Landmark`** | **30 墙钟槽永久地标 `L1LandmarkRecord` + 双层非对称 WOTS-C STARK 聚合** | 轻客户端预同步地标后，历史区块、信标与时间戳开启 **`0` 签名、`< 1 KB`、`< 5 µs` 极速离线验真** |
| **高度-8 `C2SP tlog-tiles` 静态瓦片** | **`/chain/tlog/{checkpoint,landmarks,tile/*}` 不可变 `8,192 B` 瓦片** | 区块头默克尔历史可直接托管于全球任意静态 CDN / 对象存储，无限水平分流查询流量 |
| **过期的旧代际树安全退役** | **24 小时热鉴权窗口裁剪（`PrunableAuthArchive`）+ 地标锚定冷追块** | 安全裁掉 24 小时前的一次性大签名与逐块多签证书，同时新节点同步历史**零死锁** |

```mermaid
flowchart TB
    subgraph Block["单个 L1 默克尔树区块 (高度 H)"]
        HDR["定长 SimplexHeader (~460 B)\nSimplex BFT 投票仅对此摘要盖章"]
        TX["tx_subtree_root\n紧凑规范交易流 (~85-220 B/笔)"]
        SYS["system_ops_subtree_root\n系统与门限回执指令流"]
        RCPT["receipts_subtree_root\n门限调用交付回执流"]
        WIT["witness_subtree_root\n分离后量子见证包 (3.3 KB ML-DSA-65 等)"]
        HDR --- TX
        HDR --- SYS
        HDR --- RCPT
        HDR --- WIT
    end

    subgraph History["全链路唯一高度-8 RFC 9162 区块头历史树 (L1HeaderTiledLog)"]
        L0["块 #1 头叶哈希"]
        L1["..."]
        LH["块 #H 头叶哈希\n(leaf_idx = H - 1)"]
        LM["地标锚点 L1LandmarkRecord (每 30 墙钟槽)\n承诺 post_header_log_root = MTH(D[0:L])\n后台异步升级为 58 查询 STARK"]
        L0 --- LM
        L1 --- LM
        LH --- LM
    end

    HDR -->|"追加 32 B 叶哈希\n块 H+1 的 parent_header_log_root 天然背书 MTH(D[0:H])"| LH
    WIT -.->|"实时出块全量验签；\n被地标覆盖满 24 小时后从热库安全物理裁剪"| PRUNE["PrunableAuthArchive (24h 滑动窗口)"]
    LM -->|"已知地标 ID 后：0 个签名！\n仅携带 < 640 B SHA-256 包含路径"| CLI["qtn-cli / 轻客户端 (< 1 KB, < 5 us 离线验真)"]
```

---

## 3. 拆解 `MTB` 的四大关键技术突破

### 3.1 定长 `~460 B` 区块头与“单树大一统”（`L1HeaderTiledLog`）

在 `MTB` 架构下，Simplex BFT 共识引擎在投票（`Notarize` / `Finalize`）时，不再对几 MB 的区块体做哈希，也不再在块头里重复塞入出块者 `1,952 字节` 的大公钥（改为排序验证者表中的 `2 字节` 下标 `proposer_validator_idx: u16`），而是只签署定长 **`~460 字节`** 的 `SimplexHeader`。

`SimplexHeader` 内部用 4 个 32 字节的 RFC 9162 子树根分别锁死块内数据（`tx_subtree_root`、`system_ops_subtree_root`、`receipts_subtree_root`、`witness_subtree_root`），并携带一个至关重要的跨块历史承诺字段——**`parent_header_log_root`**。

它的精妙之处在于形成了一个**零断链的自证闭环**：
- 高度 `1 ..= H` 的每一个终局区块头，都会计算叶哈希 $\mathsf{Leaf}_{h-1} = \text{SHA256}(\texttt{0x00} \parallel \texttt{"QTN-L1-HDR|"} \parallel \mathsf{simplex\_digest}_h)$，按顺序追加进高度为 8 的瓦片化 RFC 9162 树 `L1HeaderTiledLog`；
- 块 `H + 1` 头部的 `parent_header_log_root`，定义上**严格等于**截至父块 `1 ..= H` 的整棵历史树根 $\text{MTH}(D[0:H])$！
- 这意味着：**后续任意一个块 `H + k` 上的终局证书，天然直接对它之前所有祖先块 `1 ..= H + k - 1` 完成了密码学背书**！
  - 当块 `H` 是被后代块 `H + k` 顺带敲定（间接终局）时，再也不用把中间 `k` 个区块打包发给客户端，只需附带一个 **`< 1.1 KB`** 的 `SimplexAncestryProof`（后代块头 + 一串 32 字节 SHA-256 兄弟哈希），客户端做十几次哈希即可在 `< 2 µs` 内确认块 `H` 已终局；
  - 跨代终局证明、地标 0 签名证明、`/chain/tlog/tile/*` 静态 CDN 瓦片与零外部依赖的 `qtn-cli` 离线校验，**100% 共享同一套约 50 行纯 SHA-256 代码**（`qtn-core` 与 `qtn-cli` 保持严格零 `commonware-*` 依赖）。

---

### 3.2 外科手术式后量子分离见证（Surgical PQ SegWit）：砍掉 96% 体积，重放一字不差

比特币当年的隔离见证（SegWit）主要是为了修复交易延展性，而在后量子区块链里，**分离见证的核心使命是把几千字节的一次性大签名从永久账本骨架里“精准剥离”出去，同时绝对不破坏历史确定性重放**。

为什么这里必须做**“外科手术式剥离”**，而不能粗暴地把所有大字段一刀切掉？因为在真实状态机里有三个极其隐蔽的分叉陷阱：
1. **交易 ID 与代付订单绑定**：如果交易的 `signing_digest()` 把外层瞬态见证签名也哈希了进去，一旦将来裁掉见证，连这笔交易原本的 `tx_id` 和网关代付订单的 `order_digest` 都算不出来了；
2. **`dACME` 单条凭证防重放表**：链上防重放命名空间会逐条记录生效的 `dACME` 域名核验摘要。如果裁掉签名时连元数据也丢了，重放节点就写不出相同的防重放状态键，`state_root` 会当场分叉；
3. **双分支争议交易的“伪证反噬”语义**：在门限重分享投诉回应或 `PQ-vetKD` 争议裁决中，哪怕节点提交了错误的开封证明，交易本身依然合法入块并触发“伪证罚没”分支。如果把这类争议证明也裁掉，后世重放节点就无法判断当年究竟走了“自证清白”还是“伪证罚没”分支。

QuantumTrust 的外科手术式方案精准划定了边界：
- **解耦 `tx_id`**：`SignedPasskeyTx::signing_digest()` 只哈希业务载荷与 `dACME` 规范签名原文（`canonical_message`），不哈希外层签名体与开户 `initial_pop`。由此保证剥离后的 `CanonicalTxEntry::tx_id()` 与原始 `signing_digest()` **逐比特恒等**；
- **剥离高频一次性鉴权大签名（占日常流量 >99.9%）**：用户 Passkey 的 `3,309 B` `ML-DSA-65` 签名、开户持有证明 `initial_pop`、`dACME` 见证的 `3,309 B` 签名体，以及 `SystemOp::Threshold` 外层中继投票签名，全部移入 `DetachedWitnessBundle`（实时投票时全网严格验签，24 小时后可安全裁剪）；
- **在规范块体保留确定性状态线索**：`dACME` 按 `(domain, validator_id)` 严格单调递增保留每条仅 `~103 B` 的无签名元数据 `StrippedDAcmeAttestation`（实时入块拒绝任何未知见证者或坏签名，重放时零歧义还原防重放表）；极低频的双分支争议证据完整保留在 `CanonicalTxEntry` 中，日常磁盘成本几乎为零，却换来 **`replay_canonical_block` 在无任何见证包的情况下 100% 逐比特复现每一个历史 `state_root` 与 `block_state_root`**！
- **信标和时间锁见证**。种子交易与系统操作只在规范条目中保留轮次、贡献者及密文的 SHA3-256 承诺。在线节点必须取得并校验完整见证。冷回放依赖已认证的结算块头恢复输出和罚没名单，并核对冻结承诺、贡献者及状态根。公开 UTC 密钥永久保存在状态中。`ArchivePublicTimelockKey` 的规范系统操作直接携带完整密钥。单机网关块同时保留手续费记录，裁剪见证后仍能重建交易子树和账本状态。

本次公测网前变更涉及种子签名摘要和规范编码。开发网络需要协调验证者与客户端升级。旧种子签名以及使用内联编码的历史区块与新的承诺格式不兼容。

---

### 3.3 30 槽地标锚点、双层非对称 WOTS-C STARK 与三级按需证明

为了彻底打掉轻客户端每次查询都要搬运 `142 KB+` 验证者签名的负担，每当链上物理墙钟跨越 **`30` 个 2 秒槽位**（稳态约 60 秒，与 `StrongBeacon` 周期对齐），存储引擎会自动为该边界块固化一条永久地标记录 **`L1LandmarkRecord`**，锁死截至该高度的历史树根 `post_header_log_root`。

在此基础上，集群可选启用后台 **`CH_LANDMARK_WOTS` 顺风车聚合引擎**，把 `43/64` 份验证者背书进一步浓缩成单份抗量子零知识证明（Plonky3 `KoalaBear` 5 次扩域 **58 查询 Proven Johnson-Bound** `FinalityAggregateAir` STARK，具备 `>= 128-bit` 严格数学可证安全界）：

- **双层非对称 Merkle 电路（单机建树 `< 15 ms`，内存 `< 128 KiB`）**：
  - 每个验证者在纪元启动时只需在本地派生属于自己的 `2,048` 个地标槽位 WOTS-C 公钥（折叠成一个 32 字节 `wots_epoch_root` 写入签名创世/纪元名单），无需替全网其他验证者派生任何密钥；
  - STARK 电路内部将 Merkle 路径拆为非对称两层：**低 11 层**通过移位寄存器约束将路径方向比特死死钉在公开输入 `epoch_landmark_idx` 上（从数学上 100% 杜绝恶意验证者拿自己在不同槽位的子钥凑票），**高层**折叠至验证者集根并保留严格递增的验证者 ID 查重；
  - 32 字节轻客户端 WOTS 信任锚同时密码学绑定了 Poseidon2 验证者树根与精确验证者人数 `validator_count`，无论集群是 4、5、13 还是 64 个节点，轻客户端**只需固定这 32 字节锚点**即可精确强制 $2f+1$ 法定人数门槛，绝无降门槛伪造空间；
  - 主证明者收集齐 $2f+1$ 份顺风车份额后异步出证广播（若主证明者离线，5 秒后备份证明者自动接手；落盘严格写一次幂等）。

由此，所有证明接口（随机信标、PQ TSA 可信时间戳、账户/状态证明、交易包含证明）均原生支持 `Accept: application/cbor` **三级按需证明信封**：

| 证明层级 | 适用场景 | 证明里装了什么 | 典型总体积（含业务回执） | 离线验真耗时 |
| :--- | :--- | :--- | :---: | :---: |
| **Tier 1：`"simplex-landmark"`** | 客户端本地已缓存地标（传 `?known_landmark=<id>`） | **`0` 个签名、`0` 份 STARK！** 仅含 `SimplexHeader` + 通向已知地标的 SHA-256 路径 | **`~750–930 B`（`< 1 KB`！）** | **`< 5 µs`** |
| **Tier 2：`"simplex-stark"`** | 客户端无该地标缓存，但该历史块已被 STARK 地标覆盖 | 单份 58 查询 `FinalityAggregateAir` STARK 地标 + `< 640 B` 包含路径（无需 `125 KB` 公钥表） | **`~37–45 KB`** | **`~3–6 ms`** |
| **Tier 3：`"simplex-mldsa65"`** | 刚出炉、尚未跨过下一个 30 槽地标的最新尖端块 | `43/64` `ML-DSA-65` 终局签名 + 可选 `< 1.1 KB` 跨代祖先路径（传 `?omit_pks=1` 省去 `125 KB` 公钥表） | **`~143 KB`** *（比旧 JSON Hex 省 73%+）* | **`~2–4 ms`** |

账户、证书和任意状态键的 QMDB 证明也支持这三层终局认证。客户端可使用 `Accept: application/cbor`、`known_landmark` 和 `omit_pks=1`。先认证区块头，再针对其中的状态根验证目标键的存在或缺失。证明总长还包括 QMDB 路径和值。跨 Epoch 的祖先证明使用直签后继区块所属 Epoch 的验证者集合，允许视图号重置，要求高度和时间戳严格递增。

`qtn-cli verify account-proof` 可离线验证三类证明，核心库的 `verify_qmdb_verifiable_state_proof_cbor` 支持包含与排除证明。切换 Epoch 后，若尚无当前验证者集合直接认证的后继区块，节点可回退到覆盖目标高度的 STARK 地标或由当前集合签发的地标证书。

---

### 3.4 冷热分层存储与“永不死锁”的历史追块

有了永久地标与无见证重放，节点的存储引擎 `QtnStorageEngine` 得以将区块数据干净地一分为三：

1. **`ColdCanonicalArchive`（冷规范块归档）**：持久化剥离大签名后的紧凑 `StoredCanonicalBlock`（体积缩减 `92%–96%`）；
2. **`PrunableAuthArchive`（24 小时滑动热鉴权库）**：只保留最近 24 小时（`43,200` 块）内的 `MlDsa65Certificate` 与 `DetachedWitnessBundle`。**铁律水位保护**：裁剪水位永远被钳制在 `<= max_landmark_covered_height + 1`，任何尚未被永久地标覆盖的区块绝不允许提前裁掉证书；
3. **`LandmarkAnchorStore`（独立追加式地标日志）**：所有 `L1LandmarkRecord`（及后续 STARK 升级帧）写入独立的追加式 `VariableJournal`，避免每块同步的 `HeadMeta` 随时间膨胀。

当一台离线了几天甚至刚从零启动的新验证者请求追赶 24 小时以前的历史区块时，上游节点自动发送 **`BatchFinalityAuth::LandmarkAnchored`** 冷批次（紧凑规范块序列 + 覆盖该区间的永久地标 + 末尾块头通向地标根的 RFC 9162 包含路径）。新节点先核验地标与块头树根，再逐块执行无见证 `replay_canonical_block` 即可安全追平至热窗口，并在追平后同样具备继续为下一台新节点中继冷历史的能力。

---

## 4. 共识与网络流水线加速：千笔抗量子交易如何跑出亚秒级体验？

除了给区块“瘦身”，`MTB` 还对交易从进入网关到敲定落盘的全链路流水线做了三项并发重构：

```mermaid
sequenceDiagram
    participant C as "客户端 / SDK"
    participant G as "qtn-gateway (无状态边缘网关)"
    participant P as "Primary 主归属验证者"
    participant B as "Backup 备归属验证者"
    participant N as "下一任 Leader (RoundRobin 预知)"

    C->>G: "POST /chain/tx 或 /chain/tx/batch (HTTP/1.1 Keep-Alive)"
    G->>P: "按 hash(sender) % N 并发双投递 (2xx 优先返回，慢备不拖累主响应)"
    G->>B: "同步送达备节点 (启动 250 ms 静默观察定时器)"
    P->>N: "50 ms 窗口凑批 -> CH_MEMPOOL_BATCH 广播 1 次 MicroBatch (锁外 Rayon 并行验签)"
    Note over B: "250 ms 内已见 Primary 微批包含该 tx_id -> 静默丢弃 (0 重复广播！)\n仅当 Primary 宕机/审查沉默超 250 ms 时才自动兜底广播"
    Note over N: "对父块投出 Notarize 票后的 100-250 ms 网络等待空窗期：\n后台 prebuild worker 提前跑完单遍三态 MapSavepoint 过滤 + 投机状态树 Merkle 化！"
    N->>P: "轮到 propose() 瞬间：~0 ms 直接广播 ~1.35 KB CompactProposal (54 B 微批位图切片引用)"
```

1. **按 `sender` 确定性主备去重微批（砍掉 50% 冗余广播 + 99% 出块瞬时带宽）**：
   - 网关后台自动拉取 `/rpc/validators` 与各节点 `/rpc/status` 对齐共识参与者下标，按 `primary = hash(tx.sender) % N`、`backup = (primary + 1) % N` 并发双路投递（兼顾抗单点审查与低延迟，任一侧落后 1 块或慢响应均自动择优）；
   - `primary` 每 `50 ms` 将新交易打包进 `MicroBatch` 全网广播一次；`backup` 放入 `250 ms` 观察队列——只要看到 `primary` 已经广播过该 `tx_id`，立即静默丢弃（**稳态零重复全网广播**），仅在 `primary` 掉线或蓄意扣留时自动兜底广播；
   - 轮到 Leader 出块时，由于全网节点的 `VerifiedBatchStore` 里早已收齐并验完这些微批，Leader 只需广播 **`~1.35 KB`** 的 **`CompactProposal`**（每个微批仅占 `54 字节` 的摘要与 64 位接收位图掩码 `tx_accept_mask`）！即便个别节点偶发漏收某个微批，也会在后台独立异步并发向 Leader 与源节点补拉，绝不阻塞主接收循环。
2. **锁外无锁快照并行验签 + 锁内单遍三态回滚点（`MapSavepoint`）**：
   - 每块终局时以 $O(|\Delta| \log A)$ 增量发布一份基于持久化红黑树（`rpds`）的只读无锁快照 **`ChainAuthSnapshot`**；RPC 线程与微批通道**完全在共识互斥锁之外**利用 `Rayon` 多核并行跑完繁重的 `ML-DSA-65`、`RegisterAccount` PoP 与 `dACME` 验签；
   - 主共识锁内使用泛型三态回滚点 **`MapSavepoint`**（精确恢复 `OverlayMap` 的“未修改 / 已写入 / 已删除墓碑”三态与 `len`），在**单遍 $O(K)$ 内存扫描（仅数毫秒）**内统一完成高达 `1,024` 笔用户交易与网关订单的试跑过滤——某笔交易余额不足瞬间精确回滚该笔，其余合法交易零重算直通打包。
3. **RoundRobin 下一任 Leader 投票空窗期预构建（`PrebuiltNextProposal`）**：
   - Commonware `simplex` 的轮询选举让每个节点都能提前知道下一视图 `view + 1` 是否轮到自己主政。当下一任 Leader 验证完父块、投出选票后，在等待全网选票聚合成公证证书的 `100–250 ms` 网络 RTT 空窗期里，独立后台预构建协程已经提前把下一块的交易过滤和 `QtnStateDb` 投机 Merkle 化全部算完——真正触发 `propose()` 的那一刻，**接近 `0 ms` 零延迟直接吐出 `CompactProposal`**。

---

## 5. 一表看懂升级前后核心指标对比 & 命令行快速体验

### 5.1 核心指标对比

| 维度 | 传统线性全量后量子区块 | 新一代 L1 默克尔树区块 (`MTB`) | 提升幅度 |
| :--- | :---: | :---: | :--- |
| **Leader 出块提案广播包（1,000 笔交易）** | `~3.4 MB` 完整区块 | **`~1.35 KB` `CompactProposal`** | **提案体积缩小 `> 99.9%`** |
| **持久化区块体体积（分离见证归档后）** | `~3.4 MB / 千笔`（空块 `~4 KB`） | **`~100–220 KB / 千笔`（空块 `~910 B`）** | **归档体积缩减 `92%–96%`** |
| **跨 `k` 代间接终局证明** | 需连串携带 `k` 个中间完整块 | **`< 1.1 KB` `SimplexAncestryProof`** | **$O(k)$ 降为 $O(\log N)$（`< 2 µs`）** |
| **轻客户端随机信标 / 时间戳证明** | `~142–536 KB`（每次必验 43 枚格签名） | **已知地标 `~750–930 B`（`< 1 KB`，`0` 签名！）** | **体积缩小 `> 99%`，验签 `< 5 µs`** |
| **单块交易容量上限与打包过滤复杂度** | 最坏反复重跑 | **`1,024` 笔/块 · 锁外多核验签 + 单遍 $O(K)$ 回滚点** | **投票空窗期预构建后 `~0 ms` 吐块** |

### 5.2 用 `qtn-cli` 亲手体验 `< 1 KB` 零签名地标证明

在启动多节点集群（或运行 `python3 -B scripts/e2e_threshold_nodes.py`）并产生首个 30 槽地标后，你可以直接用零外部依赖的 `qtn-cli` 体验先同步一次地标锚点、随后以 **不到 `1 KB`、`0` 个公钥签名** 离线核验随机信标与文件可信时间戳：

```bash
# 1. 拉取当前验证者名单（或记录 32 字节 WOTS 锚点 wots_validator_set_root_hex）
curl -s http://127.0.0.1:18880/chain/validators > /tmp/validators.json

# 2. 分页同步并密码学核验链上永久地标，保存为极简本地可信地标锚点缓存
./target/release/qtn-cli beacon landmarks \
  --cbor \
  --trusted-pk /tmp/validators.json \
  --out /tmp/landmarks.cbor

# 3. 携带 --known-landmark 1 获取原生二进制 CBOR 随机信标证明（实测仅 ~752 字节，0 个签名！）
./target/release/qtn-cli beacon get \
  --height 12 \
  --known-landmark 1 \
  --cbor \
  --out /tmp/beacon_h12.cbor

# 4. 纯离线微秒级校验（无需联网、无需重复传入 125 KB 验证者公钥表！）
./target/release/qtn-cli beacon verify \
  --proof /tmp/beacon_h12.cbor \
  --landmarks /tmp/landmarks.cbor

# 5. 同理：获取并纯离线校验 < 1 KB（实测 ~922 字节）的后量子可信时间戳令牌（PQ TSA）
./target/release/qtn-cli beacon tsa-get \
  --file ./contract.pdf \
  --known-landmark 1 \
  --cbor \
  --out /tmp/contract.tsa.cbor

./target/release/qtn-cli verify timestamp-token \
  --token /tmp/contract.tsa.cbor \
  --file ./contract.pdf \
  --landmarks /tmp/landmarks.cbor
```

---

## 6. 核心代码模块索引与安全边界说明

| 模块路径 | 职责说明 |
| :--- | :--- |
| `crates/qtn-core/src/block.rs` | `SimplexHeader`、`SimplexAncestryProof`、`L1LandmarkRecord`、外科手术式分离见证（`CanonicalTxEntry` + `DetachedWitnessBundle` + `StoredCanonicalBlock`）与块内 RFC 9162 子树 |
| `crates/qtn-core/src/mtc_plants/tiled_log.rs` / `ledger.rs` | 高度-8 RFC 9162 `L1HeaderTiledLog`（`8,192 B` 不可变静态瓦片）与泛型三态 `MapSavepoint` / `SetSavepoint` |
| `crates/qtn-core/src/chain_kernel.rs` | 无锁持久化红黑树 `ChainAuthSnapshot`、`Rayon` 并行预验签、单遍 $O(K)$ 提案过滤与无见证确定性重放 `replay_canonical_block` |
| `crates/qtn-core/src/light_client.rs` | `verify_l1_landmark_record`、WOTS 人数绑定信任锚 `compute_simplex_wots_anchor` 与三级二进制 CBOR 离线证明校验器 |
| `crates/qtn-zk/src/finality_air.rs` | 58 查询 Proven Johnson-Bound 双层非对称 `FinalityAggregateAir`、`ValidatorWotsEpochTree`（2,048 槽/纪元）与 `< 60 µs` 单份额校验 |
| `crates/qtn-node/src/storage_engine.rs` | `ColdCanonicalArchive` + 24h `PrunableAuthArchive` + 独立追加式 `LandmarkAnchorStore` 日志及 `/chain/tlog/*` 瓦片服务 |
| `crates/qtn-node/src/consensus_node.rs` / `gateway_edge.rs` | `CH_MEMPOOL_BATCH` 主备静默去重微批、`CompactProposal` 异步补拉组装、后台 `PrebuiltNextProposal` 预构建、`CH_LANDMARK_WOTS` STARK 聚合与网关 `UpstreamKeepAlivePool` 双路投递 |

> [!NOTE]
> **主网前诚实安全声明**：当前仓库处于活跃公开测试网前原型阶段（公开测试网启动时内部线协议、存储与密钥库格式版本号将统一重置为 `1`）。双层非对称 `FinalityAggregateAir` 的 58 查询 Proven Johnson-Bound 参数可通过 `python3 -B scripts/verify_lattice_security.py` 独立复现核验，但整套协议电路、存储引擎与验证者密钥托管尚未完成外部独立第三方密码学审计，亦未声明生产级 FIPS 140-3 Level 3 HSM 托管或 WebTrust / CCADB 根计划审计签字。
