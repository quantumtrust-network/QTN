# `PQ-vetKD`：后量子门限密钥派生与离线身份加密指南（通俗读本）

> **语言**: [English](pq-vetkd.md) | 简体中文 · **关联文档**: [技术白皮书](whitepaper.zh-CN.md) · [门限签名 ML-DSA-65 指南](threshold-mldsa65.zh-CN.md) · [MTC 证书指南](merkle-tree-certificates.zh-CN.md) · [可信时间与随机信标指南](trusted-time-and-randomness-beacon.zh-CN.md) · [协议蓝图](blueprint.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md)

本文面向应用开发者与普通技术读者，通俗讲解 QuantumTrust Network 的 **`PQ-vetKD`**（*Post-Quantum Verifiably Encrypted Threshold Key Derivation*，后量子可验证加密门限密钥派生）子系统：它解决了什么真实痛点、为什么连参与计算的节点都偷看不到你的密钥，以及如何在应用里直接使用它。

---

## 多主钥研究与可用范围

[中文研究稿](research/pq-vetkd/paper.zh-CN.md) 和 [复算材料](research/pq-vetkd/README.md) 记录了正确性边界。17 位时域压缩在 1,024 组配对输入上全部恢复失败。显式主钥信封只接受精确 30 位套件。Rust 的 `PinnedDirectory` 供已经独立验证发行材料的调用方使用，支持半开区间、历史主钥及身份写入指针。同一用途可稀疏固定按代际递增、互不重叠的区间。缺口返回 `MASTER_NOT_READY`。`verify_contiguous()` 可检查各用途首尾之间是否有缺口。线上目录目前只提供 K₀ 的证明。独立主钥 DKG、自动切流和跨届批量重分享仍需端到端验证。

CLI 的 `vetkd encrypt` 和 `vetkd decrypt` 可同时选用 `--envelope --mpk <文件> --chain-id <链>`。新信封使用规范 CBOR，加密时必须给出结构化作用域。旧格式不变。`timelock-encrypt --public-pulse` 显式向上对齐至 600 秒，未传参数时保留精确秒。公共 UTC 的 `extract-key` 默认通过 K₀ 和确定性引用提交，无需上传传输公钥。私密身份必须使用自有传输密钥。

对 UTC 文件，`vetkd timelock-encrypt --envelope` 输出规范 CBOR。也可指定 `--master-key-id <64个十六进制字符>` 选择同一格式，并校验主钥标识与本地公钥一致。请提供独立认证过的 `--mpk` 和预期的 `--chain-id`。`timelock-decrypt` 自动识别信封，核对链、主钥及 UTC 作用域后，为公共身份查询 `/chain/timelock/utc/{secs}?key_id={K}`。离线解密或使用自定义后缀时须提供 `--key`。显式要求信封或主钥标识时拒绝旧密文。省略这两个选项时，加密沿用旧格式，解密也接受旧 JSON 和 CBOR。

单机节点的目录可通过下面的命令校验。链标识、预期 K₀、最低可信高度及共识公钥摘要应由独立渠道获得。输出文件用于显式信封。

```sh
qtn-cli vetkd verify-key --chain-id "$CHAIN" --key-id "$K0" --min-height "$HEIGHT" --consensus-pk-digest "$PIN" --out mpk.cbor
```

## 1. 现实痛点：开发者在“中心化托管”与“助记词裸奔”之间的两难

假设你正在开发一款端到端加密云笔记、AI 智能体机密保险箱、跨设备密码同步工具，或者一套密封竞价拍卖系统，今天通常会陷入两难：

- **方案 A —— 中心化云 KMS（如 AWS KMS / 托管 Vault）**：虽然支持权限策略与账号找回，**但主密钥捏在单一云厂商手里**，存在单点泄密、宕机或合规强制调取风险。
- **方案 B —— 纯本地助记词 / 本地私钥**：虽然去除了中心化托管，**但带来了三大死结**：
  1. 在对方上线生成并公布公钥之前，你没法提前给某个域名、服务或新设备加密发消息；
  2. 一旦本地设备遗失且未备份原始私钥，加密数据就永久报废；
  3. 根本无法实现**去信任的时间锁加密**（例如：“今天加密一份文件，规定在区块高度达到 `500,000` 时自动允许任何人解密，哪怕发送者早已离线”）。

**`PQ-vetKD` 提供了第三条路——抗量子门限身份加密（IBE）与盲化密钥派生**：

- 全网只公布一把极紧凑的**主公钥（`MPK`）**，其背后的格密码主陷门（Master Trapdoor）被拆成碎片分散在独立的 `t-of-n` 质押节点委员会手中，**没有任何单台机器拥有主私钥**。
- **发送方 100% 本地离线加密**：只需知道 `MPK` 和目标身份字符串（账户路径、域名/智能体 URI 或未来区块高度），在断网设备上花 **约 30 微秒** 就能完成加密（**`0 Gas`、`0 RPC`、`0` 客户端零知识证明**），哪怕接收方此时还没注册密钥！
- **接收方一次乐观盲化提取、终身离线解密**：当链上授权条件满足时，接收方只需发起 **1 次**提取请求；委员会执行主动安全**不经意 `SampleG`（Oblivious `SampleG`，`mp12_mpc.rs`）**并用接收方的临时抗量子传输公钥加密各自分片（乐观正常路径 **`0` STARK**；仅在交付后触发链上挑战/争议时按需生成 `58` 次 FRI 查询的 Proven Johnson-Bound `KoalaBear` STARK），**验证节点、网关和网络窃听者连 1 比特的密钥内容都看不到**。
- 提取并本地校验通过后，接收方即可在本地离线解密该身份名下的**无限条**历史与未来密文（每条仅需 **约 34 微秒**）。

---

## 2. 五大原生授权作用域（`VetKdIdentityScope`）

在 `qtn-core` 中，所有 `PQ-vetKD` 身份都归属于五类强类型链上策略作用域之一（`crates/qtn-core/src/pq_vetkd.rs`）：

| 作用域类型 | 规范身份前缀 | 谁可以加密？ | 谁有权提取解密密钥？ | 典型应用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`AccountPrivate`（账户私有域）** | `"chain:<chain_id>\|self:<AccountId>"` + `sub_identity` | 任何持有 `MPK` 的离线客户端（通常是用户自己的多台设备） | **仅限账户主人 `owner`**（凭 Passkey `COSE_Sign1` 签名授权；支持守护人社交恢复后找回） | Passkey 可恢复的加密云盘、跨设备端到端加密数据库密钥、确定性应用子密钥 |
| **`VerifiedDomain`（已核验域名 / 智能体域）** | `"chain:<chain_id>\|dacme:<identity_uri>"` | 任何持有 `MPK`、知道目标域名或智能体 URI 的发送方 | **仅限通过 `dACME` 多视角 DNS / `IdentityRegistry` 证明拥有该域名或 URI 控制权的账户** | 在服务器或 AI 智能体（`agent://...`、`https://...`）首次启动前向其安全投递启动机密 |
| **`TimeLock`（区块高度时间锁域）** | `"chain:<chain_id>\|timelock:<unlock_height>"` + `sub_identity` | 任何持有 `MPK` 的离线发送方 | 在 `height < unlock_height` 前**全宇宙无人可提取**；到达高度后**任何人均可免许可提取** | 按区块高度解锁的密封竞价、定时披露、失联开关 |
| **`TimeLockUnixSec`（UTC 物理时间锁域）** | `"chain:<chain_id>\|timelock-utc:<secs>"`（默认子身份 `"public"`） | 任何持有 `MPK` 的离线发送方（指向任意未来 Unix UTC 秒级时间戳，`0 Gas`） | 在 BFT 终局时钟达到 `unlock_unix_secs * 1000` 前返回 `HTTP 425 Too Early`；到点后**任何人可免许可提取**（首次 `--public-tpk` 提取一次写死归档入 `NS_BEACON`，纯格载荷 `29,568 B`；`GET /chain/timelock/utc/{secs}` 返回 JSON 带 `Cache-Control: public, max-age=60` + `Vary: Accept`，原始 CBOR `?format=cbor` 带 `Cache-Control: public, max-age=31536000, immutable`） | 后量子 `tlock`、定时安全漏洞/新闻解禁、密封治理投票、UTC 定时揭盲 |
| **`BeaconRound`（共识强信标保留域）** | `"chain:<chain_id>\|beacon-round:<round>"`（默认子身份 `"seed"`） | 已认证 L1 验证者（`beacon_l1_validators`，质押 `>= 10 QTN`）向 `NS_BEACON_BUF` 提交加密 32 B 随机熵种子 | **仅限共识内核自动触发（`0 Gas`）**，采用确定性公开传输密钥对 `tpk_pub`（`derive_public_transport_keypair`）；外部用户交易直接拒绝（`VETKD_RESERVED_BEACON_SCOPE`） | 跨签名子集结果恒定一致的后量子强随机信标（`StrongBeacon`） |

---

## 3. 核心原理图解：为什么离线能加密、节点也偷看不到密钥？

无需啃读晦涩的格密码论文，只需顺着下面这张时序图看懂四个关键环节：

```mermaid
sequenceDiagram
    participant S as "发送方 (100% 离线)"
    participant C as "QTN L1 共识链"
    participant K as "t-of-n qtn-signer 委员会"
    participant R as "接收方 (客户端)"

    Note over S: 本地缓存公开主公钥 MPK = (rho_A, B)
    S->>S: "1. 哈希 (作用域, 身份名) -> 目标格向量 u_id"
    S->>R: "直接发送 FO-IBE 密文 (~30 us, 0 Gas, 0 RPC)"

    Note over R: 需要提取可复用的身份私钥 sk_id
    R->>R: "2. 本地生成一次性 RLWE-2048 传输密钥对 (tpk, tsk)"
    R->>C: "提交 DeriveVetKdIdentityKey (scope, sub_id, tpk) [预付 50 Gas]"
    C->>K: "敲定链上授权订单"
    K->>K: "3. 不经意 SampleG + 用 tpk 盲化分片 (乐观 0-STARK；争议 58 查询 STARK)"
    K->>R: "返回聚合密态份额 AggregatedEncryptedVetKdShare"
    R->>R: "4. 用 tsk 本地解盲，并检验 [A_0 | B] sk_id == u_id (mod Q)"
    R->>R: "5. 本地无限次离线极速解密 (~34 us/条)"
```

### 3.1 格陷门“单向锁”：验证只需一次乘法，反解必须凑齐委员会

`PQ-vetKD` 工作在模 30-bit NTT 友好素数 $Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$ 的 256 次多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$ 上：

1. **公开主公钥 `MPK = (rho_A, B)`**：定义了一个维度为 $6 \times 42$ 的公开格矩阵 $[A_0 \mid B]$（参数 $k = 6, m_0 = 12, m_1 = 30$）。
2. **身份目标向量 $\mathbf{u}_{\mathsf{id}}$**：任意带作用域的身份字符串通过 `SHAKE256` 确定性映射为 6 个多项式组成的目标向量 $\mathbf{u}_{\mathsf{id}} \in R_Q^6$。
3. **身份私钥 $\mathbf{sk}_{\mathsf{id}}$**：是由 42 个**短系数**多项式组成的向量（校准参数 $\sigma_{\text{pre}} = 150{,}000$，每个系数满足 $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}} = 1{,}125{,}000$（$7.5\sigma$）且 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 268{,}335{,}000{,}000{,}000$），且恰好满足线性同余方程：
   $$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$$

在没有 **Micciancio-Peikert（`Module-MP12`）格陷门矩阵 $R$** 的情况下，哪怕动用量子计算机也无法算出这个短向量 $\mathbf{sk}_{\mathsf{id}}$（具备经典 `148.0 bits` / 量子 `134.4 bits` Core-SVP 安全强度）；而持有陷门 $R$ 碎片的门限委员会则可以按需协同采样出合法的短原像。

### 3.2 发送方纯离线极速加密（`~30 µs`，`0` STARK，`0` RPC）

因为目标向量 $\mathbf{u}_{\mathsf{id}}$ 完全由身份字符串哈希得到，发送方加密时**根本不需要联网查链**：

- 客户端使用 **Dual-Regev Fujisaki-Okamoto（`FO`）IND-CCA2** 抗选择密文攻击方案（`crates/qtn-core/src/pq_vetkd.rs`），针对 `(MPK, u_id)` 封装一把 `256-bit` 对称会话密钥并完成认证加密。
- **完全不需要客户端生成零知识证明**：FO 变换在接收方解密重加密校验时会自动拒绝一切畸形密文。
- 在 Apple M1 Pro（`--release`）实测中，使用预展开 `ValidatedMpk` 时单次离线加密仅需 **约 30 微秒**（冷启动约 131 微秒），紧凑二进制开销为 `40,592 字节`，含 40,576 字节 KEM 和 16 字节标签，64 字节明文的总长度为 40,656 字节（若配合混合会话密钥棘轮 `vetkd_seal_session_key` + `VetKdSymmetricRatchet`，首包之后每条消息仅增加 `80 字节` 对称 AEAD 开销）。

### 3.3 乐观路径 0-STARK 单轮盲化提取 + 争议按需 `KoalaBear` STARK 追责

如果签名委员会直接把 $\mathbf{sk}_{\mathsf{id}}$ 的明文碎片发到网上，任何帮忙转发消息的网关或验证节点都能把碎片拼起来偷看用户数据！

QuantumTrust 用**“稠密三元传输公钥盲化 + 乐观代数自检 + 争议零知识证明”**兼顾了零窃密与低时延：

1. **一次性稠密三元 `RLWE-2048` 传输盲盒（`tpk`, `tsk`）**：接收方在本地生成一对基于 2048 次多项式环 $\mathbb{Z}_Q[Y]/(Y^{2048}+1)$ 的稠密三元分布（$P(\pm 1)=7/64$，经典 `188.3 bits` / 量子 `170.9 bits` Core-SVP，量子 ISD `> 539 bits`）临时抗量子传输密钥对，只把公钥 `tpk` 写进链上请求（预付 `50 Gas`；未成交按每次已终局授权 10 Gas 扣费，新策略下最低扣 5 Gas）。
2. **主动安全不经意 `SampleG` + 乐观密态输出（正常路径 `0` STARK）**：每个 `qtn-signer` 核验链上授权与扰动池容量界（`slot_id < capacity`，可通过 `ReplenishVetKdPerturbationPool` 链上续池）后，运行主动安全**不经意 `SampleG`** 协议（`crates/qtn-core/src/mp12_mpc.rs`，`sample_g_draws = 1`, $\sigma_G = 150$，逐通道独立采样打开后折叠挑战，绝不暴露单槽 `SampleG` 抽样值或陷门相关性），并为每个槽位重新随机采样高次掩码多项式（确保即使公开传输密钥 `tpk_pub` 场景下各节点单份密文亦不额外泄露任何秘密比特），随后用 `tpk` 加密分片返回。正常乐观路径**不生成任何 STARK 证明**；仅当私有 `tpk` 交付结果在链上遭遇挑战（`ChallengeDeliveredVetKd`）时，才按需触发 **`112 列 × 4,096 行` 的 `VetKdExtractShareAir` STARK**（`crates/qtn-zk/src/vetkd_share.rs`，**`58` 次 FRI 查询**，无条件 Proven Johnson-Bound **`131.70 bits`** / 猜想口径 `134.12 bits`，流式证明信封 `<= 384 KiB`），对照见证联署认证的逐签名者 `output_digests` 精准追责罚没无效或偷换份额并将 `paid_gas` 原路退回 `received_gas`（超时关闭 `FinalizeVetKdChallenge` 遵循静默免罚原则，仅在附带代数错误证明 `VetKdInvalidDeliveryProof` 时退回费用）。
3. **同态聚合**：利用 Ring-LWE 密文在模 $Q$ 下的加法同态性质，法定人数节点的加密碎片直接相加聚合成一份紧凑的 `AggregatedEncryptedVetKdShare`（仅含 `8` 个打包 `u` 多项式 + `84` 个打包 `v` 多项式）。

公开信标与 UTC 时间锁的传输密钥由链标识、规范作用域和身份确定。节点最多缓存 64 组公开传输密钥，复用经过 NTT 变换的多项式。客户端随机生成的私有传输密钥不会进入此缓存。每次恢复身份密钥仍需完整代数校验。

### 3.4 客户端零信任代数自检与 `~34 µs` 无限离线解密

接收方拿到聚合密文并用本地私钥 `tsk` 解开盲盒得到 $\mathbf{sk}_{\mathsf{id}}$ 后，**完全不需要信任网关或聚合节点**，只需在本地花几微秒检查代数等式与欧氏/无穷范数安全界：

1. **代数精确吻合**：$[A_0 \mid B] \cdot \mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$
2. **校准短范数安全界**：$\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le 1{,}125{,}000$（$7.5\sigma$）及欧氏范数上限 $\|\mathbf{sk}_{\mathsf{id}}\|_2^2 \le 268{,}335{,}000{,}000{,}000$（`VETKD_MAX_SK_L2_SQ`）

通过检查的密钥可离线复用于同一 MPK、链和身份。每条密文仍须单独完成 FO 重加密检查和标签验证，解密失败率与参数假设见第 7 节。针对需要全网公开广播的场景（`BeaconRound` 共识强随机信标与 `TimeLockUnixSec` 公共 UTC 时间锁归档），`derive_public_transport_keypair(chain_id, scope, identity)` 从公开参数确定性导出 `(tpk_pub, tsk_pub)`，使所有 L1 节点可在不改动任何 L2 `qtn-signer` 密钥库或 `VetKdExtractShareAir` 电路的前提下链上一致解盲并校验同一份 `AggregatedEncryptedVetKdShare`，并通过 22-bit 偏移二进制 `PackedVetKdIdentityKeyV3` 将 42 个多项式无损压缩至 `29,568 B`。

---

## 4. `MPK` 永久不变的委员会换届（让跨年时间锁真正落地）

设想你今天加密了一份“三年后解锁”的时间锁档案。在这三年里，后台签名节点不知换届了多少轮。如果每次换届都会改变全网主公钥 `MPK`，那三年前加密的密文就永远打不开了！

QuantumTrust 从底层解决了这一寿命难题：

- 当委员会发生动态 `(t, n) \to (t', n')` 换届时（支持 `NodeId > 20`），成员通过 `ReshareDealAir` / `ReshareAccAir` 在模 $Q = 1{,}073{,}479{,}681$ 上对秘密陷门 $R$ 进行零膨胀重分享，**主公钥 `MPK = (rho_A, B)` 连 1 个比特都不会改变**。
- Protocol 21 按主钥终身累计至多 **1,048,576 次授权**（`threshold::MASTER_LIMIT`）。重分享与补池均不重置累计值。该策略本身不能证明多次采样的统计安全性。

---

用户发出一次提取请求，委员会内部要做多轮交互。配置 `mpc_peers` 后，签名者按已终局的名单建立认证 Mesh。驱动器只发启动命令、收取加密贡献并逐份发送给见证者。每个节点能看到同一份信封承诺表，只收到自己的私有密文。轮次按双字节大端数绑定到签名摘要、AEAD 和 PRG，耗尽时中止。验证者授权在审批、开始采样和派生时检查。同一决定的见证可复用仍新鲜且与密钥库检查点一致的派生授权，否则重新获取。9 人顺利完成这三个阶段需要 27 次授权检查，每次可能向多台验证者发出请求。

门限至少为 3 时，无论奇偶，签名者都可在空闲时为下一次提取共同生成与身份无关的秘密随机位、六位数值指示向量和乘法掩码。预计算用独立的临时链路密钥，先校验乘法记录，结果只在内存中保留一次。只有所有人确认相同摘要才会使用。如果订单在下次轮询前到达，驱动器会向原组查询一次，直接取用已经完成的结果。成员变更或工作进程重启会使这份预计算失效。工作进程在复用 Mesh 端口前会关闭未完成的会话。

在线阶段按公开的掩码值取数并行计算借位，在打开差值前执行七通道、32 路折叠的主动校验和综合症检查。每层先提交挑战种子再揭示。9 人预计算命中时需要 25 次在线交换，另有一次 Mesh 最终摘要确认。冷启动、换组或准备未完成时，采样器在线生成所需随机数。评估持续吞吐须计入准备成本、链头查询、磁盘、传输和终局时间。

同一公钥的 `rho_a`、`b_packed` 和 `mpk_digest` 保持不变。提取的 `threshold` 和 `num_parties` 随已证明的 epoch 更新，校验旧回执需保留对应 epoch 的参数。离线使用本地 `--mpk` 时，非默认链须显式提供 `--chain-id`。空 UTC 子身份归一为 `public`，其他后缀为 1 到 128 字节，字符集为 `[A-Za-z0-9._:/@+-]`。可用 `try_vetkd_ibe_encrypt_scoped` 和 `client_recover_scoped_identity_key_for_chain` 指定链。[补池操作](threshold-protocol-21.zh-CN.md#pool-replenish)使用独立的加密槽位记录，需等待新承诺终局。

## 5. 核心参数与性能速查表

| 指标 / 参数 | `qtn` 当前实现规格 | 说明 |
| :--- | :--- | :--- |
| **底层格密码构造** | Module-MP12 Gadget 陷门 + Dual-Regev FO-IBE | 多项式环 $R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$，$Q = 2^{30}-2^{18}+1 < p_{\text{KB}}$ |
| **矩阵维度与范数界** | $(k, m_0, m_1) = (6, 12, 30)$, $b=64, \ell=5$ | $\mathbf{sk}_{\mathsf{id}} = 42$ 个多项式（22-bit 紧凑打包纯格载荷 `29,568 B`）· $\sigma_G = 150, \sigma_{\text{pre}} = 150{,}000, \beta_{\text{sk}} = 1{,}125{,}000$（不经意 `SampleG`, `sample_g_draws = 1`） |
| **格密码安全强度（Core-SVP）** | MPK 与 FO-IBE `148.0b / 134.4b` · 稠密 `tpk` `188.3b / 170.9b` | 主公钥 `MPK`、离线 FO-IBE 密文与稠密三元 `RLWE-2048` 传输盲化强度 |
| **发送方本地离线加密** | **约 `30 µs`**（`ValidatedMpk`）/ 约 `131 µs`（冷启动） | 紧凑长度 `40,592 B + 明文长度`（棘轮会话后续每条仅 `80 B`）· `0 Gas` · `0 RPC` · `0` 客户端 STARK（仅指离线发送端；在线提取另含 MPC 与 L1 终局时延） |
| **争议提取证明（`VetKdExtractShareAir`）** | `112 列 × 4,096 行`（`KoalaBear` 5 次扩域，`58` 次 FRI 查询） | 乐观正常路径 `0` STARK；争议裁决按需触发（**Proven Johnson 界 `131.70 bits`** / 猜想口径 `134.12 bits`） |
| **提取费用与上限** | 预付 50 Gas，启用新策略后失败至少消耗 5 Gas | 每把主钥终身最多 1,048,576 次授权，本地解密不计入 |

### 9-of-13 单笔提取基准

下表为同一台 Apple Silicon 主机上 Release 构建交替运行三次的中位数。每轮同步交换注入一次延迟。计时包含不经意采样、九份签名贡献、一次见证聚合和客户端解密。基线使用原先的签名全包中转。新路径只转发目标密文。测试使用进程内通道，未模拟链上终局、验证者请求、磁盘、TCP 握手、带宽或 Mesh 末次确认。

| 模拟 RTT | 基线 155 轮 | 已准备 25 轮 | 在线加速 | 含本次预计算 |
| --- | ---: | ---: | ---: | ---: |
| 2 ms | 6.761 s | 207 ms | 32.7× | 4.768 s |
| 10 ms | 8.538 s | 468 ms | 18.2× | 4.926 s |

每份预计算只能用一次，表中的在线加速不能用于估算持续吞吐。独立的 3-of-5 单槽补池测试使用优化测试构建，重算因子耗时 56.66 秒，复用因子耗时 1.90 秒。可分别复测当前提取和补池。

```sh
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-core --release --lib sample_g_order_latency -- --ignored --test-threads=1 --nocapture
CARGO_BUILD_JOBS=2 RAYON_NUM_THREADS=2 cargo test -p qtn-mpc --lib cached_epoch_factor_refills -- --test-threads=1 --nocapture
```

---

## 6. 一分钟命令行动手实操

启动本地 `qtn-core` 开发节点后，你可以直接复制以下命令，亲手走完“拉取 `MPK` $\rightarrow$ 断网离线加密 $\rightarrow$ 盲化提取密钥 $\rightarrow$ 本地自检并离线解密”的完整闭环：

```bash
# 1. 在终端 1 启动本地单机开发节点（默认监听 127.0.0.1:18880）
cargo run --release -p qtn-core -- --serve --dev-single-host-direct-sign --dev --data-dir /tmp/qtn-dev

# 2. 在终端 2 创建后量子 ML-DSA-65 账户、领水并铸造 Gas
cargo run --release -p qtn-cli -- keygen --alg mldsa65 --out /tmp/alice.json
cargo run --release -p qtn-cli -- faucet --key /tmp/alice.json --liquid 50 --bond 20 --pq-lock
cargo run --release -p qtn-cli -- tx burn-gas --key /tmp/alice.json --gas 200 --cbor

# 3. 一次性保存全网主公钥 MPK，随后即可 100% 本地离线加密！
ALICE_ID=$(python3 -c 'import json; print(json.load(open("/tmp/alice.json"))["account_id"])')
curl -s http://127.0.0.1:18880/pki/vetkd/mpk -o /tmp/mpk.json

cargo run --release -p qtn-cli -- vetkd encrypt \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --message "来自后量子离线身份加密的机密消息！" \
  --out /tmp/cipher.json

# 4. 生成一次性 RLWE-2048 传输密钥对，盲化提取一次身份私钥并完成本地代数自检（50 Gas）
cargo run --release -p qtn-cli -- vetkd keygen-tpk --out-tpk /tmp/tpk.cbor --out-tsk /tmp/tsk.cbor
cargo run --release -p qtn-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-account "$ALICE_ID" \
  --suffix "vault/notes" \
  --tpk /tmp/tpk.cbor \
  --tsk /tmp/tsk.cbor \
  --out /tmp/sk_id.cbor

# 5. 无需联网，无限次纯离线极速解密（约 34 微秒/条）！
cargo run --release -p qtn-cli -- vetkd decrypt \
  --mpk /tmp/mpk.json \
  --sk-id /tmp/sk_id.cbor \
  --ct /tmp/cipher.json

# 6. 后量子公共 UTC 时间锁（离线指向 Unix 时间戳加密；到点归档后全网免 Gas 离线解密）
UNLOCK_UTC=$(($(date +%s) + 2))
cargo run --release -p qtn-cli -- vetkd timelock-encrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 \
  --unlock-utc "$UNLOCK_UTC" \
  --message "定时解禁的后量子安全公告！" \
  --envelope --out /tmp/timelock_ct.cbor
sleep 3
cargo run --release -p qtn-cli -- vetkd extract-key \
  --key /tmp/alice.json \
  --mpk /tmp/mpk.json \
  --scope-timelock-utc "$UNLOCK_UTC" \
  --public-tpk \
  --out /tmp/timelock_sk.cbor
cargo run --release -p qtn-cli -- vetkd timelock-decrypt \
  --mpk /tmp/mpk.json \
  --chain-id qtn-sovereign-devnet-5 --ct /tmp/timelock_ct.cbor
```

### 核心代码模块地图

| 代码路径 | 职责说明 |
| :--- | :--- |
| [`crates/qtn-core/src/pq_vetkd.rs`](../crates/qtn-core/src/pq_vetkd.rs) | Module-MP12 格陷门、`VetKdIdentityScope`、Dual-Regev FO-IBE 离线加解密、`RLWE-2048` 传输层盲化与客户端代数自检 |
| [`crates/qtn-core/src/mp12_mpc.rs`](../crates/qtn-core/src/mp12_mpc.rs) | 主动安全不经意 `SampleG`（`sample_g_draws = 1`）与 MAC 保护的密态综合征投影 |
| [`crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs`](../crates/qtn-mpc/src/vetkd_trapdoor_dkg.rs) | 基于 Schur 补的分布式格陷门生成、扰动池续池与 `MPK` 不变的动态 `t-of-n` 委员会重分享 |
| [`crates/qtn-core/src/vetkd_protocol.rs`](../crates/qtn-core/src/vetkd_protocol.rs) | 门限提取会话状态机、`VetKdSelfTestAttestation` 激活自检与密态份额聚合 |
| [`crates/qtn-zk/src/vetkd_share.rs`](../crates/qtn-zk/src/vetkd_share.rs) | `112 × 4,096` Plonky3 `KoalaBear` `VetKdExtractShareAir`（`58` 查询 Proven Johnson-Bound 争议证明电路） |

---

## 7. 当前原型边界与主网上线安全门禁

QuantumTrust 如实披露主网上线前置条件（项目当前处于测试网前活跃开发阶段，线上协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`）：

1. **单机联调模拟器与多机密钥库隔离边界**：`qtn-core --serve --dev-single-host-direct-sign --dev` 会从本地 `genesis_seed` 确定性派生测试密钥，仅供本地快速开发仿真；非仿真环境必须使用具备 `Argon2id` 加密密钥库（`--passphrase-file`）的独立多机 `qtn-signer` 节点及无发牌方分布式陷门 DKG（`qtn_mpc::vetkd_trapdoor_dkg`）。
2. **STARK 双口径可靠性说明**：换届重分享证明（`ReshareDealAir` / `ReshareAccAir`，`>= 129.1 bits`）与争议按需触发的 `VetKdExtractShareAir`（**`131.70 bits` 无条件 Proven Johnson-Bound** / `134.12 bits` 猜想口径）均统一升级为 `58` 次 FRI 查询（`log_blowup = 4`, `16-bit` PoW）。
3. **外部独立密码学审计与内存压测**：主动敌手模型下不经意 `SampleG` 多查询分布分析、全合法原像集合的解密失败率（`DFR`）形式化论证、`VetKdExtractShareAir` 约束完备性审计以及大批量离线 DKG/扰动池内存峰值实测，均须在主网上线前独立完成。
