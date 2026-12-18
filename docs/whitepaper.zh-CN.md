# QuantumTrust Network (QTN) 白皮书

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [L1 默克尔树区块 (MTB)](merkle-tree-blocks.zh-CN.md) · [可信时间与随机信标](trusted-time-and-randomness-beacon.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

**后量子门限公钥基础设施（Threshold PKI）与机密密钥派生主权公链**
*Trust a quorum, not a key vault. — 信任交给门限，而非单点密钥库。*

- **架构范围**：主权 PoS-BFT 共识、多节点门限架构（[RFC-001](multi-node-architecture-rfc.zh-CN.md)）、四支柱可验证存储引擎（[RFC-002](storage-architecture-rfc.zh-CN.md)）与 L1 默克尔树区块（[MTB 指南](merkle-tree-blocks.zh-CN.md)）
- **开源许可**：Apache-2.0（`github.com/quantumtrust-network/qtn`）
- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **签发机构主题（Subject DN）**：`O=QuantumTrust Authority`（`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`）

---

## 摘要（Abstract）

当代互联网的数字信任建立在两大脆弱前提之上：其一，基于椭圆曲线（ECDSA `P-256`）与大整数分解（RSA）的传统公钥密码学在容错量子计算机面前具备已知的多项式时间破解路径，且“先截获、后解密”（Harvest Now, Decrypt Later, HNDL）威胁已在当下发生；其二，尽管主流浏览器根计划与 IETF 标准工作组（如 IETF PLANTS 默克尔树证书、TLS 证书压缩与信任锚协商）正在积极推进握手层面的后量子体积优化，传统证书颁发机构（CA）与云端密钥托管服务（KMS）在信任根层面依然依赖单点硬件安全模块（HSM）密钥库与封闭运维控制平面——当海量证书被浓缩为默克尔树头时，单点私钥泄露、内部越权或违规签发所引发的全局性信任风险反而愈发集中。

**QuantumTrust Network（QTN）** 是一条经济自维持（Self-Sustaining）、开源（Apache-2.0）的后量子门限公钥基础设施与机密密钥派生专用主权公链。QTN 将根与中间 CA 私钥以及去中心化密钥管理服务（dKMS）主密钥彻底消除单点存在形态，拆分为独立节点委员会持有的格密码门限分片：通过 **`11-of-16` / `9-of-13` 门限 `ML-DSA-65`（FIPS 204）** 签发标准后量子证书与树头，通过 **`43-of-64` 后量子 Simplex BFT 终局平面（`2.0 s` 墙钟槽位）与 L1 默克尔树区块（`MTB`）** 锚定 **双轨高度-8 瓦片 IETF PLANTS 默克尔树证书（`ct_mmb_root`）及统一区块头历史树（`L1HeaderTiledLog`）**——0 签名 Landmark-Relative 内联包含证明与历史区块地标证明均恒控制在 **`< 1 KB`（微秒级纯哈希离线验真）**；并通过零知识可追责的 **Module-MP12 真正离线 `PQ-vetKD`** 委员会（发送方 `~30 µs` 0-STARK 纯离线加密、乐观单轮盲化密钥提取、争议按需触发 `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` 追责、接收方 `~34 µs` 无限次离线解密）向链上应用、跨网 AI 智能体与端到端加密系统交付可复用的后量子身份密钥。

在架构演进与合规策略上，QTN 首创**双根并行架构（Dual-Root Architecture）**：**Track B（主权原生信任根）** 率先面向跨网 AI 智能体（`PQ-ICCSA`）、零信任微服务（SPIFFE / `mTLS`）、端到端加密私密工作台（`dMsg 端密`）、物联网与 Web3 轻客户端提供离线自验证信任闭环；**Track A（公共 WebPKI 合规根）** 从创世区块起内置 CA/Browser Forum 基线要求与 Chrome 抗量子根计划（`CQRP`）的严苛约束，在非营利法人实体 **`QuantumTrust Authority`** 治理下平滑衔接主流浏览器根库审计。在经济学上，QTN 采用**均衡信任根（Equilibrium Root-of-Trust, E-RoT）服务质押型 PoS-BFT 与纯销毁铸造均衡（Pure-BME）模型**：原生资产 `QTN` 承担抗女巫质押担保与汇率底价治理，网络操作严格以单跳可转移、不可反向赎回的容量锚定燃料 **`Gas`** 计费；证书与身份紧急吊销在签发时预付（恒为 **`0 Gas` 且豁免限流**），每笔销毁的 `75%` 永久退出流通，`25%` 经 30 天指数移动平均（EMA）平滑回流至五池服务证明分配矩阵，从数学上根除了刷量套利与通胀失衡。

---

## 目录

1. [数字信任的双重危机](#1-数字信任的双重危机)
2. [设计哲学与五大第一性原理](#2-设计哲学与五大第一性原理)
3. [双根并行架构：Track B 主权原生根与 Track A 公共 WebPKI 根](#3-双根并行架构track-b-主权原生根与-track-a-公共-webpki-根)
4. [全栈后量子格密码原语](#4-全栈后量子格密码原语)
5. [默克尔树证书（MTC）、L1 默克尔树区块（MTB）与可重放状态机](#5-默克尔树证书mtcl1-默克尔树区块mtb与可重放状态机)
6. [统一 16 字节 `AccountId` 与不可逆后量子锁（`pq_lock`）](#6-统一-16-字节-accountid-与不可逆后量子锁pq_lock)
7. [去中心化域名验证（dACME / MPIC）与主权身份注册表（`PQ-ICCSA`）](#7-去中心化域名验证dacme--mpic与主权身份注册表pq-iccsa)
8. [E-RoT PoS-BFT 纯 BME 代币经济学](#8-e-rot-pos-bft-纯-bme-代币经济学)
9. [多主体治理矩阵与链下法律映射](#9-多主体治理矩阵与链下法律映射)
10. [威胁模型与原型诚实性边界](#10-威胁模型与原型诚实性边界)
11. [四阶段门控主网路线图](#11-四阶段门控主网路线图)
12. [结语与规范性参考文献](#12-结语与规范性参考文献)

---

## 1. 数字信任的双重危机

### 1.1 后量子迁移倒计时与行业向默克尔树证明的收敛

全球公钥基础设施正在经历互联网诞生以来最剧烈的底层密码学断代：

1. **传统非对称算法失效与 HNDL 现实威胁**：Shor 算法可在多项式时间内求解椭圆曲线离散对数（ECDLP）与大整数分解问题。对于长期机密数据（如端到端加密通信归档、企业私密知识库、主权身份凭证），攻击者无需等待容错量子计算机问世，即可在当下截获密文并在未来解密。
2. **浏览器根计划的硬性时间表**：Chrome 正式定稿 **仅接受默克尔树证书（MTC-only）的 Chrome 抗量子根计划（`CQRP`）**，明确不再将传统后量子 X.509 根纳入根库；同时，Chrome 根计划规定自 **`2027-03-15`** 起强制执行证书生命周期自动化（ACME/ARI 等）及纯 `id-kp-serverAuth` 叶证书隔离。与此同时，CA/Browser Forum 已敲定公网 TLS 终端证书最大有效期阶梯式压缩时间表：**`200 天 → 100 天（2027 年 3 月） → 47 天（2029 年 3 月）`**。高频自动化续期与亚千字节级后量子证书已成为刚性基础设施需求。
3. **行业传输层瘦身背后的“树头权力中心化”盲区**：标准后量子格签名（如 NIST FIPS 204 `ML-DSA-65`，单个公钥 `1,952 B`、签名 `3,309 B`）远大于传统 `64 B` 椭圆曲线签名。为避免握手体积膨胀，整个行业与 IETF（如 PLANTS 工作组、RFC 8879 证书压缩与信任锚标识协商）已明确向**无逐叶签名的默克尔树证书（MTC）**演进——用几百字节的哈希包含路径替代逐张终端证书签名。然而，传输格式的优化并未解决信任根的治理难题：**当百万张证书的合法性全部凝聚于同一个周期性地标树头（Landmark Tree Head）时，签发树头的权力反而比传统 PKI 更加高度集中**。

### 1.2 单点密钥库信任模型的结构性脆弱

无论传统 CA 采用后量子 X.509 还是升级至默克尔树证书，只要其底层信任拓扑依然停留在**单点密钥库托管（Single-Vault Key Custody）**，三大结构性缺陷就无法消除：

- **单点失守即全局伪造**：无论是离线根密钥库、在线签发中继 CA（Issuing CA）还是 MTC 树头签名机的 HSM 密钥库，在逻辑上仍存在单一机构控制平面可调用的完整签名权限。一旦发生内部越权、供应链入侵或校验逻辑绕过，攻击者即可签发覆盖任意域名的合法凭证或污染子树。
- **事后发现而非事前阻断**：现有的证书透明度（Certificate Transparency, CT）与外部镜像机制本质上是“CA 先独立出签、外部日志后审计报警”的被动防线，无法在错误签发发生前通过密码学共识阻止签名生成。
- **中心化密钥管理服务（KMS）的托管悖论**：现代跨网 AI 智能体、零信任工作负载与端到端加密协作平台亟需按身份动态派生机密密钥，但传统云端 KMS 迫使开发者完全信任单一云厂商不会窥探或单方面冻结租户密钥；而纯本地设备存储又难以兼顾跨设备恢复与可编程权限委派。

QTN 的核心命题正是将行业前沿的 **IETF PLANTS 亚千字节默克尔树体系** 与 **可验证的格密码门限法定人数（Quorum）及确定性状态机** 深度融合：**没有任何单一机器、单一运营商或单一司法管辖区完整持有根签名密钥或主派生密钥；每一张证书的入树、每一次吊销与每一次机密密钥派生，都是全网可逐块确定性重放的共识状态转换。**

---

## 2. 设计哲学与五大第一性原理

QTN 的协议架构与代码实现严格遵循以下五大第一性原理：

1. **门限优先于密钥库（Quorum Over Key Vault）**：无论是签发标准证书与树头的 `11-of-16` Root CA 与 `9-of-13` Issuing CA，驱动区块终局的 `43-of-64` BFT 验证者集合，还是执行机密派生的 `9-of-13` `PQ-vetKD` 委员会，目标架构均要求完整私钥在全生命周期内从不拼合于任何单点密钥库。
2. **全链路纯整数确定性（Zero-Float Bit-Exact Determinism）**：从格密码多项式环数论变换（NTT）、瓦片化默克尔树证书与区块证明核验、代币指数衰减排放，到 30 天 EMA 销毁回流与双层汇率控制器，共识内核**零浮点数运算**，全部采用带溢出检查的定长整数算术与 RFC 8949 规范化整数键 CBOR 编码，杜绝跨平台舍入分叉。
3. **紧急吊销永不因欠费或限流受阻（Revocation Never Blocks on Balance）**：安全基础设施绝不能在私钥泄露时要求受害者“先买币充值才能吊销受损证书”。QTN 在证书与身份注册签发费中隐式预付全生命周期吊销成本，使 `RevokeCert`、`/acme/revoke-cert` 与 `/pki/iccsa/revoke` 恒享 **`0 Gas` 费率**；其中网关吊销端点（`/acme/revoke-cert` 与 `/pki/iccsa/revoke`）会立即写入 `SystemOp::RevokeCertRecord`，**同时豁免出块限速与 `MAX_PENDING_SYSTEM_OPS` 队列上限**（经 `POST /chain/tx` 直接提交的链上 `RevokeCert` 交易仍共用单机出块限速）。
4. **单向后量子安全棘轮（One-Way Post-Quantum Security Ratchet）**：系统兼容传统 `ES256`（NIST P-256）密钥与标准 ACME 客户端以降低接入摩擦，同时提供账户级不可逆开关 `pq_lock`——一旦封入区块，链内核与 ACME 网关在协议层同步永久拒绝一切经典椭圆曲线签名，彻底关闭降级攻击面。
5. **容量锚定、服务证明、拒绝金融空转（Capacity-Anchored Proof-of-Service）**：协议燃料 `Gas` 严格锚定真实状态存储与门限密码轮次成本；质押 `QTN` 仅服务于共识安全担保与按劳激励分配，不产出任何每日免费 `Gas` 额度，不引入外部法币价格预言机，亦绝不开放 `veToken` 锁仓贿选。

---

## 3. 双根并行架构：Track B 主权原生根与 Track A 公共 WebPKI 根

公共浏览器根证书库（Chrome / Apple / Mozilla / Microsoft）的准入审计通常耗时 2–5 年，且要求严格的法定责任主体与年度 WebTrust / ETSI 现场审计；而机器间通信、AI 智能体与端到端加密系统在当下就迫切需要抗量子、免单点密钥库的信任基础设施。为打破冷启动死锁，QTN 在**同一套可重放 PoS-BFT 账本内核之上并行运行两条严格隔离的信任根轨道**。

```mermaid
flowchart TB
    subgraph Kernel["QTN 确定性共识与门限密码内核"]
        BFT["43-of-64 Simplex ML-DSA-65 BFT & 地标 STARK (2.0s 墙钟槽位)"]
        SMT["双轨 IETF PLANTS 高度-8 瓦片透明日志 (ct_mmb_root)"]
        TDSA["门限 ML-DSA-65 委员会 (Root 11-of-16 / ICA 9-of-13)"]
        VETKD["可追责 9-of-13 Module-MP12 离线 PQ-vetKD 委员会"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> VETKD
    end

    subgraph TrackB["Track B：主权原生信任根 (PEN 56555.2 · Day-1 即刻投产)"]
        ICCSA["PQ-ICCSA 跨网智能体凭证"]
        DMSG["端到端加密工作台 (dMsg 端密) & mTLS 服务网格"]
        IOT["物联网设备群 & < 1 KB 零签名地标轻客户端"]
    end

    subgraph TrackA["Track A：公共 WebPKI 合规根 (PEN 56555.1 · QuantumTrust Authority)"]
        MTC["CQRP 对齐默克尔树证书 (< 1 KB 内联证明)"]
        X509["门限 ML-DSA-65 标准 X.509 兼容证书 (<= 100d)"]
        CRL["动态 RFC 9773 ARI + Root/ICA 双层 CRL + 独立镜像共签"]
    end

    SMT --> TrackB
    VETKD --> TrackB
    SMT --> MTC
    TDSA --> MTC
    TDSA --> X509
    TDSA --> CRL
```

### 3.1 Track B：主权原生信任根（Sovereign Native Trust Root）

Track B（`<56555>.2`）直接以 QTN 认证验证者集合（或 WOTS 地标信任锚）与 `43-of-64` BFT 区块终局作为信任锚点，无需等待浏览器根库审批即可在首日投入工程应用：

- **全离线亚千字节验证**：依赖方通过钉住受信任验证者集摘要或滚动 MTC / L1 地标锚点，即可在完全离线（零 OCSP 外联延迟、零访问轨迹泄露）状态下微秒级校验 `< 1 KB` 的 IETF PLANTS 默克尔树证书证明、后量子可信时间戳（PQ TSA）、随机信标与轻客户端状态证明。
- **核心应用场景**：
  - **跨网 AI 智能体身份与授权（`PQ-ICCSA`）**：为自主智能体绑定统一 `AccountId`、经核验的 DNS 域名主权与最小权限身份 URI。
  - **端到端加密私密工作台（`dMsg 端密`）与机密协作**：结合 MTC 身份锚定与 `PQ-vetKD` 按身份盲化派生会话与加密保险库恢复密钥，彻底消除单点解密托管服务器。
  - **多云零信任服务网格（SPIFFE / `mTLS`）与边缘物联网**：以拜占庭容错门限 CA 替代易成为内网单点突破口的传统自建密钥库。

### 3.2 Track A：公共 WebPKI 合规根（Public WebPKI Compliance Root）

Track A（`<56555>.1`）由独立非营利法人实体 **`QuantumTrust Authority`**（`O=QuantumTrust Authority`）承接 CCADB 与浏览器根库法律审计责任，**从第 0 个区块起在共识代码中硬编码执行 WebPKI 基线规范**：

| 合规维度 | WebPKI / CQRP 规范要求 | QTN 共识内核强制执行机制 |
| :--- | :--- | :--- |
| **扩展密钥用法（EKU）严格隔离** | 严禁将服务器 TLS 认证与邮件保护混用于同一终端证书 | `EndEntityTlsServer` 仅含纯 `id-kp-serverAuth`；`EndEntitySmime` 仅含纯 `id-kp-emailProtection`，状态机拒绝一切混合 EKU |
| **证书含首尾最长有效期** | 2027-03 起上限 `100 天`（含首尾秒），2029-03 起 `47 天` | 闭区间公式 `notAfter = notBefore + days * 86,400 - 1`，硬上限 `<= 100 天`（默认 `90 天 = 3,888,000` 个 2s 槽位；`shortlived` 短期配置精确为 `7 天 = 604,800 s`） |
| **序列号抗碰撞随机熵** | CA/B Forum BR §7.1 要求至少 $64\text{-bit}$ CSPRNG 正熵 | X.509 采用 16 字节正整数 **126-bit** CSPRNG 序列号（网关签发取自 OS CSPRNG，链上交易由 `block_entropy` 与交易序号确定性派生），PLANTS MTC 采用确定性 `(log_number << 48) \| index` |
| **8 小时新鲜 CAA 授权复核** | 签发前 8 小时内必须验证 DNS CAA 记录 | 挑战前预检并在 ACME `finalize` 时强制复核 `CAA_MAX_AGE_SECS = 8 h` 窗口内的 `0 issue "quantumtrust.network"` 授权 |
| **双层 CRL 与单调递增编号** | 必须维护终端 CRL 与根签名的中间 CA CRL | 自动维护 `/pki/crl.pem`（终端 CRL）与 `/pki/root-crl.pem`（Root 门限签名的 ICA CRL），7 天 `nextUpdate`，每次吊销或满 3.5 天自动重签且 `cRLNumber` 严格递增；订户吊销原因码白名单化为 `{0, 1, 3, 4, 5, 9}` |
| **RFC 9773 动态续期指引（ARI）** | 支持 CA 主动推送紧急替换窗口 | `/acme/renewal-info/{certID}` 常态返回有效期 `2/3` 处的建议续期窗（`Retry-After: 21600`）；一旦吊销，立即切换至 `[now, now + 1h]` |
| **独立第三方镜像共签与硬件过渡** | `CQRP` 要求独立第三方透明日志共签与认证 HSM 托管 | 已完整实现 IETF PLANTS（`draft-ietf-plants-merkle-tree-certs`）RFC 9925 无签名 MTC CA 信任锚（`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`）、`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone 与 0 签名 Landmark-Relative MTC、`CA + >= 2` 独立 Mirror Cosigner 法定人数，以及高度 8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 分发；主网推进认证 **FIPS 140-3 Level 3 HSM** 硬件共签与 WebTrust/CCADB 审计 |

---

## 4. 全栈后量子格密码原语

QTN 在核心信任平面彻底淘汰对大整数分解、椭圆曲线离散对数及双线性配对（Pairing）的依赖，全面构建于**模格学习带错问题（Module-LWE, MLWE）**、**模格短整数解问题（Module-SIS, MSIS）**与**抗量子哈希零知识证明（Plonky3 `KoalaBear` STARK）**之上。

| 密码子系统 | 门限配置与模数环参数 | 底层困难假设与内部安全估算（待外部审计） | 核心协议职责 |
| :--- | :--- | :--- | :--- |
| **门限 `ML-DSA-65` 证书签名** | Root `11-of-16` ( $f = 5$ ) / ICA `9-of-13` ( $f = 4$ ) <br> $q = 8,380,417$ (23-bit NTT), $(K, L) = (6, 5)$, $N = 1,280$ | 标准 FIPS 204 输出（公钥 `1,952 B`，签名 `3,309 B`）；分片具备 `~182-bit` 经典 / `~165-bit` 量子 MLWE 强度 | 经硬件加速 $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ 可归责位切片 MPC 签发与所有 FIPS 204 / RFC 9881 验证器逐比特兼容的 X.509 证书链与双层 CRL |
| **Simplex BFT 终局与 WOTS-C 地标 STARK** | `43-of-64` ( $f = 21$ ) 可归因 `ML-DSA-65` 投票 <br> `KoalaBear` $p = 2^{31} - 2^{24} + 1$ 5 次扩域 + 58 查询 FRI | FIPS 204 L3 区块头投票 + 双层非对称 `FinalityAggregateAir` **`>= 131.8-bit` 无条件 Proven Johnson-Bound**（单机模拟器兼容层保留 $Q_C = 2^{52} - 4095$ 快速格签名） | 面向定长 `~460 B` `SimplexHeader` 的 `2.0 s` 墙钟槽位终局（突发 `250 ms`）及每 30 槽 `< 1 KB` 零签名地标历史锚定 |
| **Module-MP12 真正离线 `PQ-vetKD`** | 动态 `t-of-n`（`9-of-13` / `11-of-16`） <br> $Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\mathrm{sk} = 42$ | `148.0-bit` 经典 / `134.4-bit` 量子 Core-SVP 陷门与 FO-IBE；稠密三元 `188.3b / 170.9b` $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE 传输盲化；争议按需触发 `131.70b` Proven Johnson-Bound `VetKdExtractShareAir` | 发送方 `~30 µs` 0-STARK 纯离线加密 + 接收方乐观 0-STARK 单轮盲化提取可复用身份密钥（`~34 µs` 无限次离线解密），支持 `AccountPrivate`、`VerifiedDomain`、`TimeLock`、`TimeLockUnixSec` 与零偏置 `StrongBeacon` |
| **传输编码与账户认证** | `cbor2`（RFC 8949）+ `cose2`（RFC 9052 / 9053 / 9964） | `ML-DSA-65`（`COSE -49`, `kty: AKP`）后量子；`ES256`（`COSE -7`, `33 B` 压缩 SEC1）过渡期兼容 | 规范化整数键序列化、开户私钥持有证明（PoP）、链上签名交易与 `X25519 + ML-KEM-768 + ML-DSA-65` 混合后量子 P2P 鉴权 |

### 4.1 门限 `ML-DSA-65`（零修改兼容 NIST FIPS 204）

在多项式环 $R_q = \mathbb{Z}_q[X] / (X^{256} + 1)$ （其中模数 $q = 8,380,417$ ）上，分布式 `ML-DSA-65` 必须在执行拒绝采样（校验 $z = y + c \cdot s_1$ 无穷范数与低位进位提示 Hint）时保证中止轮次不泄露私钥分片相关性。QTN 设计了六重硬化机制：

1. **独立均匀源模 9 求和分片（ $f + 1$ 方协同）**：由至少 $f + 1$ 个参与方（`9-of-13` 为 5 个，`11-of-16` 为 6 个）采样均匀 $\mathcal{U}[-4, 4]$ 多项式并模 9 求和，精确恢复标准 FIPS 204 秘密分布。
2. **份额承诺。** 每个工作进程通过带盐的 Poseidon2 承诺将私有开口绑定到委员会和槽位。离线仪式验证升阶结果和证明后才将预签名包入库。
3. **严格截断仅导出高位**（ $w_1 = \mathsf{HighBits}(Ay)$ ）：16 槽预处理包在恶意安全位切片 MPC 内完成无偏 20-bit Nonce 组装（整包命中率 `~97%`），预处理边界绝不输出原始未截断向量 $w$ 或低位残差 $w_0$ ，被拒候选槽绝不公开 $z$ ，彻底封堵格基舍入侧信道。
4. **归责。** 签名投递头绑定已授权消息，正常投递不附带 STARK。争议证据可以是经签名的 `SignAndShareAir` 证明、指定收件人的密文重演或绑定同一执行锁的广播双签。拒绝槽响应保持私密。超时及未经佐证的告警不罚没。
5. **预写日志。** 每个持份者在释放份额前同步 128 字节定长日志帧。恢复时废弃中断的预约，检查点记录日志长度。针对本地存储整体回滚仍需单独的运维保护。
6. **独立验签放行门禁与 `ExcludeSilent` 存活选人**：聚合出的签名必须先通过独立的 FIPS 204 实现（`fips204` crate）按委员会公钥验签通过后方能对外发布，阻断故障注入；遇到沉默或不可达副本时自动隔离并切换全新预签名包重试，绝不将已消耗的包复用于不同签名人集合。

### 4.2 `43-of-64` Simplex 后量子 BFT 终局与双层非对称地标 STARK

为兼顾可归因双签罚没、高吞吐出块与亚千字节离线历史验证，多节点共识层（`crates/qtn-node`）采用 **Commonware `simplex` 可归因 `ML-DSA-65` 区块头投票 + 每 30 槽双层非对称 WOTS-C 地标 STARK 聚合**（同时在单机开发模拟器中保留 52 位 NTT 素数 $Q_C = 2^{52} - 4095$ 、噪声淹没界 `2^40` 的两轮快速格基终局兼容层）：

- **定长 `~460 B` `SimplexHeader` 投票与物理墙钟槽解耦**：验证者仅对定长区块头摘要投票（以 2 字节排序验证者下标替代 `1,952 B` 内联公钥），支持有待办任务时 `250 ms` 突发快块、稳态 `2.0 s` 物理墙钟槽位（每年 `15,768,000` 个槽位），同槽突发块零额外基础增发。
- **双层非对称 58 查询 `FinalityAggregateAir` 地标证明**：每个验证者在纪元启动时仅在本地派生自身 `2,048` 个地标槽位的 WOTS-C 公钥（`< 15 ms`）；每跨越 30 个墙钟槽位，后台异步将 $2f + 1$ 份验证者背书聚合为单份 **`>= 131.8-bit` 无条件 Proven Johnson-Bound** 的 Plonky3 `KoalaBear` STARK，使此后一切历史区块、随机信标与时间戳均可通过 `< 1 KB` 零签名路径离线验真。

### 4.3 Module-MP12 真正离线门限机密密钥派生（`PQ-vetKD`，FO IND-CCA2）

[多主钥正确性研究](research/pq-vetkd/paper.zh-CN.md) 在当前参数下排除了 17 位量化方案。精确 30 位套件的条件解码界针对诚实加密，不能推出完整构造的主动安全性。现有共识只接入可选的 K₀ 额度策略。

QTN 基于 **Module-MP12 格陷门**（参数 $k = 6, m_0 = 12, b = 64, \ell = 5, m_1 = 30, \mathrm{sk} = 42$ ，多项式环 $R_Q = \mathbb{Z}_Q[X] / (X^{256} + 1)$ ，模数 $Q = 2^{30} - 2^{18} + 1 = 1,073,479,681$ ，具备 `148.0-bit` 经典 / `134.4-bit` 量子 Core-SVP 强度）构建真正离线的门限身份密钥提取与加解密：

1. **发送方纯离线加密（`~30 µs`，`0` STARK、`0` Gas、`0` RPC）**：发送方直接面向静态主公钥 $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ 与链 ID 绑定的目标授权域（`AccountPrivate`、`VerifiedDomain`、`TimeLock`、`TimeLockUnixSec`）执行 Fujisaki-Okamoto IND-CCA2 确定性重加密变换，无需按密文生成任何零知识证明或上链交互。
2. **乐观单轮盲化可复用密钥提取（争议按需触发 58 查询 Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir`）**：获授权接收方仅需提取 **1 次**可复用身份私钥 $\mathbf{sk} _ {\mathsf{id}}$ 。各参与副本运行主动安全不经意 `SampleG`（`sample_g_draws = 1` ，参数 $\sigma _ G = 150$ 、 $\sigma _ {\mathrm{pre}} = 150,000$ 、 $\beta _ {\mathrm{sk}} = 1,125,000$ ，零公开 `SampleG` 种子）与稠密三元 $\mathbb{Z}_Q[Y] / (Y^{2048} + 1)$ Ring-LWE 传输盲化，在物理 `fsync` `128 B` WAL 墓碑后释放盲化分片（乐观正常路径 `0` STARK，争议裁决按需触发 `58` 查询 `131.70-bit` Proven Johnson-Bound / `134.12-bit` 猜想口径 `VetKdExtractShareAir`）。 “单轮”指接收方只需一轮请求和回执。签名者内部使用多轮认证 Mesh 交互，先持久化真实槽号，再读取一次性材料。返回贡献前，密钥库同步写入争议所需的原始路径和摘要。
3. **代数自检、无限次离线解密（`~34 µs`）与跨届 MPK 不变**：接收方解盲后在本地核验 $[A_0 \mid B] \mathbf{sk} _ {\mathsf{id}} \equiv \mathbf{u} _ {\mathsf{id}} \pmod Q$ 及 $\lVert \mathbf{sk} _ {\mathsf{id}} \rVert _ {\infty} \le \beta _ {\mathrm{sk}}$ ，即可完全离线解密任意历史与未来密文；在动态委员会换届重分享后，主公钥 $\mathsf{MPK} = (\rho_A, B)$ 逐比特保持不变。

---

## 5. 默克尔树证书（MTC）、L1 默克尔树区块（MTB）与可重放状态机

### 5.1 恒定 `< 1 KB` 的稠密 IETF PLANTS 缩放定律

在 QTN 的 IETF PLANTS（`draft-ietf-plants-merkle-tree-certs`）默克尔树证书架构下，终端日常握手无需重复传输多级 CA 后量子签名，而是将规范 `MTCLogEntry` 追加写入物理分区的双轨高度 8（`8,192 B` 不可变瓦片）`C2SP tlog-tiles` 树（`Track A 56555.1` `log_number 1..=32768`，`Track B 56555.2` `log_number 32769..=65535`）并承诺至每个终局区块的 `ct_mmb_root`。基于 QTN PEN `56555` + C2SP 日志前缀 OID `1.3.6.1.4.1.64829.2.2`（`SEQUENCE OF IA5String`）+ `0x06` `ML-DSA-44` `c2sp.org/signed-note` Profile，协议同时交付两种互补证书形态——供冷连接自包含校验的 **Standalone 共签 MTC**（含 `CA + >= 2` 外部独立 Mirror Cosigners）与供预同步地标客户端 `< 2 µs` 极速验签的 **0 签名 Landmark-Relative MTC**：

| 单地标窗口证书规模 $W$ | 包含路径兄弟节点数 | 0 签名 Landmark-Relative `mtcProof` | Standalone 共签 MTC（`CA + 2 Mirrors`） | 相对单枚 `ML-DSA-65` 签名（`3,309 B`） |
| :--- | :---: | :---: | :--- | :--- |
| `256`（`1` 枚高度-8 瓦片） | `8` | **`~300 B`**（`0` 签名） | `~10.3 KB`（自包含三方共签 + 路径） | **仅为单枚签名的 `9.1%`** |
| `65,536`（`256` 枚瓦片） | `16` | **`~556 B`**（`0` 签名） | `~10.6 KB` | **仅为单枚签名的 `16.8%`** |
| `1,048,576`（百万窗口） | `20` | **`~684 B`**（`0` 签名） | `~10.7 KB` | **仅为单枚签名的 `20.7%`** |
| `16,777,216`（`16.7M` 窗口） | `24` | **`~812 B`（严格 `< 1 KB`）** | `~10.8 KB` | **仅为单枚签名的 `24.5%`** |

即便在千万级单地标窗口下，0 签名 Landmark-Relative `id-alg-mtcProof`（`1.3.6.1.5.5.7.6.67`）依然严格不足 `1 KB`，仅为单枚 `ML-DSA-65` 裸签名体积的四分之一以下，可轻松装入单个标准以太网 MTU 与 TCP 初始拥塞窗口；带时钟锚定的 12 步强制验证器（`verify_mtc_certificate`）在全离线状态下同时核验信任锚绑定、序列号区间隔离、地标有效性与 CA 签名的 `RevokedSerialRange` $O(\log R)$ 二分吊销排除。

地标相对证书依赖客户端已验证的检查点。发布者按轨道固定 CA 和镜像公钥，验证每个签名对日志标识、前缀长度、根与见证时间的承诺。A 轨要求 CA 和至少两家独立镜像机构，B 轨要求 CA 和至少一家独立见证机构。同一机构的轮换密钥只计一次。

### 5.2 L1 默克尔树区块（`MTB`）、外科手术式分离见证与确定性重放

QTN 将 IETF PLANTS 的瓦片化默克尔树与地标思想进一步下沉至 L1 账本底座（详见 [L1 默克尔树区块指南](merkle-tree-blocks.zh-CN.md) 与 [RFC-002](storage-architecture-rfc.zh-CN.md)），严守**“账本是唯一事实来源、严禁块外静默改账”**的工程铁律。每个终局区块头 `SimplexHeader` 提交完整密码学承诺：

- **`state_root`**：统一 17 命名空间活跃状态根（`QtnStateDb::root()`，单根同时支持 `KeyValueProof` 与 `ExclusionProof`，覆盖 `GLOBAL`、`ACCT`、`DELEG`、`RVOTE`、`CERT`、`IDENT`、`DACME`、`SIGNER`、`COMM`、`SLASH`、`REWARD`、`SYSCALL`、`RECEIPT`、`SYSOP`、`THIST`、`BBUF` 与 `BEACON`）；
- **`parent_header_log_root` 与 `ct_mmb_root`**：全链路统一的高度-8 RFC 9162 区块头历史瓦片树根（`L1HeaderTiledLog`，使子孙块终局证书与每 30 槽 `L1LandmarkRecord` 地标天然背书全部祖先历史，导出 `< 1 KB` 0 签名 `"simplex-landmark"` 离线证明与 `/chain/tlog/tile/*` 静态 CDN 瓦片）及双轨 IETF PLANTS 证书透明日志根；
- **外科手术式后量子分离见证与四棵块内 RFC 9162 子树（`tx_subtree_root`、`system_ops_subtree_root`、`receipts_subtree_root`、`witness_subtree_root`）**：将 `3,309 B` 一次性鉴权大签名剥离至 `DetachedWitnessBundle`（实时验块全量核验，地标覆盖满 24 小时后可从 `PrunableAuthArchive` 安全裁剪，归档体积缩减 `92%–96%`），配合锁外 `ChainAuthSnapshot` 多核并行预验签、单遍三态回滚点 `MapSavepoint`、`CH_MEMPOOL_BATCH` 主备静默去重微批与 `~1.35 KB` `CompactProposal`，支撑单块最高 **`1,024` 笔后量子交易**；
- **[Simplex 门限协议](threshold-protocol-21.zh-CN.md) 与 17 类强类型系统操作（`SystemOp`）**：对付款人、截止高度、执行锁、主密钥用量和历史证据作承诺（每次 vetKD 终局授权消耗预付 50 Gas 中的 10 Gas，失败或过期自动向付款人退回余额；签名创世网络中各密钥槽经链上委员会自测验证通过后激活），并完整记录 `FaucetCredit`、`RegisterAccount`、`SeedSponsorAccount`、`MintGasByBurn`、`UpsertCertRecord`、`AppendMtcLogEntry`、`RevokeCertRecord`、`SetCertOwner`、`BindIdentity`、`SupersedeIdentity`、`RotateCredential`、`SlashValidator`、`SubmitBeaconSeed`、`AnchorTimestampDigest`、`ArchivePublicTimelockKey`、`Threshold` 与 `EnqueueGatewayOrder`；
- **区块账务根、BFT 可信时钟与双层后量子随机信标**：按 2 秒物理墙钟槽位计算的排放（同槽突发快块排放为 `0`）、`30 天 EMA` 回流额、五池分账明细、保险池超额自动销毁额、全网流通总量、累计永久销毁量、未消耗 `Gas` 总存量、当前铸造汇率与保留底价，以及由提案者无状态种子 `RANDAO` 揭示值与零偏置 `PQ-vetKD` `StrongBeacon` 混合导出的 `block_entropy`（`FastBeacon`）。

通过 `replay_block` 与无见证 `replay_canonical_block`，任何审计节点即使在 24 小时前的一次性签名见证被裁剪后，依然能从父状态起逐块确定性重放并 100% 逐比特复现每一个历史状态根；零 `commonware-*` 依赖的 `qtn-cli` 可直接离线核验账户、证书、随机信标与后量子时间戳证明。

---

## 6. 统一 16 字节 `AccountId` 与不可逆后量子锁（`pq_lock`）

### 6.1 三态严格双射编码与低 32-bit 系统保留区

QTN 在 L1 链账本、Passkey 交易、ACME v2 网关（`kid`）、`PQ-ICCSA` 与 `PQ-vetKD` 之间共享**唯一的 16 字节（128-bit）`AccountId`**：

- **零歧义三态双射**：大端字节数组 `[u8; 16]`（CBOR 编码为 `17 B` 的 `bstr(16)`）、无符号整数 `u128` 与 **22 字符无填充 Base64URL 字符串**构成严格 $1 : 1$ 双射。由于 $22 \times 6 = 132$ bits 多出 4 个尾部比特，协议强制第 22 个字符必须属于 `{A, Q, g, w}`（正则 `^[A-Za-z0-9_-]{21}[AQgw]$`），彻底封死同一账户对应多个字符串的编码延展性漏洞。
- **系统保留命名空间（`0 ..= u32::MAX`）**：高 96 bits 全零的低位区间在 Base64URL 下统一以 `AAAAAAAAAAAAAAAA`（16 个 `'A'`）开头，永久保留给无私钥系统账户且禁止任何外部交易冒充或注册，包括：`ZERO = 0`、`SIGNER_POOL = 1`（`40%` 签名池）、`ARCHIVE_POOL = 2`（`15%` 归档镜像池）、`INSURANCE_POOL = 3`（`3%` 误签保险池）、`TREASURY_POOL = 4`（`7%` 合规国库池）、`GATEWAY_PROPOSER = 5`、`VALIDATOR_POOL = 6`（`35%` 验证者池）、内置模块 `SYS_QTN = 0x0100`..`SYS_GOVERNANCE = 0x0105`，以及主网严禁启用的测试保留段 `TESTNET_RESERVED_START = 0x8000_0000`。

### 6.2 尾部 `nonce` 单次置换 15 倍靓号加速与零私钥外包算号

普通用户账户（严格 `> u32::MAX`）由规范化初始公钥与 128-bit `nonce` 确定性导出：

$$
\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"QTN-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]
$$

将 `nonce` 置于哈希原像**末尾**带来了针对后量子大公钥的关键性能优化：

- `ML-DSA-65` 公钥长 `1,952 B`（连同 `23 B` 域前缀共 `1,975 B`）。SHA3-256 海绵吸收速率（Rate）为 `136 B`。
- 前 `14` 个完整 `136 B` 分块（`1,904 B`）仅取决于静态公钥，剩余尾部 `71 B` 加上 `16 B` `nonce` 合计仅 **`87 B < 136 B`**（同样地，`ES256` 为 `72 B`、`ML-DSA-44` 为 `127 B`、`ML-DSA-87` 为 `47 B`，全部严格小于 `136 B`）。
- 算号器只需预吸收一次公钥并克隆 `~224 B` 海绵状态，每次尝试新 `nonce` **仅需执行 1 次 `Keccak-f[1600]` 置换（相较首部 `nonce` 的 15 次置换实现精确 `15×` 提速）**；且因输入仅含公钥，机构可将前缀搜索安全外包给不可信 GPU 集群而**零私钥泄露风险**。
- 新账户上链（`RegisterAccount`）强制校验由初始私钥签署的域分离 `COSE_Sign1` 持有证明（PoP），彻底阻断内存池抢注与参数篡改。

### 6.3 多密钥平滑轮换与不可逆 `pq_lock` 后量子棘轮

每个 `AccountState` 最多可绑定 16 把认证公钥（支持 `COSE -7` `ES256` 与 `COSE -49` `ML-DSA-65`），且 ACME v2 网关直接读取链上 `AccountState` 的 `credentials` 与 `pq_lock` 字段（零双写脑裂）。

当账户通过链上 `RotateOrAddPasskey` 或 ACME `POST /acme/key-change`（携带 `"pqLock": true`）开启 **`pq_lock = true`** 后：
1. 该状态位单向封死、**永久不可逆**；
2. 链内核与 ACME 网关在所有状态变更路径上**立即永久拒绝 `COSE -7`（`ES256`）经典签名**；
3. 内置**防自锁守卫（`LOCKOUT_GUARD`）**：任何试图移除账户最后一把凭证，或在 `pq_lock = true` 下移除最后一把 `ML-DSA-65` 后量子凭证的操作，均会被状态机原子拒绝。

---

## 7. 去中心化域名验证（dACME / MPIC）与主权身份注册表（`PQ-ICCSA`）

### 7.1 标准 RFC 8555 ACME v2 与多视角核验（MPIC）

QTN 原生暴露完整的 **RFC 8555（ACME v2）** 与 **RFC 9773（ARI）** 网关（共 15 条 ACME 路由），现有主流 ACME 客户端（如 Certbot、Caddy、Traefik、Lego 及 Kubernetes `cert-manager`）无需修改协议流即可直接申请后量子证书：

- **六种精细化证书 Profile**：Track A 提供纯 `serverAuth` 的 `tls-server`（90 天）、`shortlived`（7 天短期 + 动态 ARI）与 IETF PLANTS `mtc`（`mtc-track-a`，7 天）；Track B 提供纯 `clientAuth` 的 `tls-client`、支持 SPIFFE / URI SAN 的双向认证 `mtls` 与主权原生 `mtc-track-b`。
- **多节点并发挑战与 MPIC 演进**：网关先执行带 CNAME 链追踪的 RFC 8659 `CAA` 授权核验与私网 IP SSRF 阻断，再由 dACME 证明者并发校验 `HTTP-01` 或纯 Rust RFC 1035 `DNS-01`（支持 `*.example.com` 通配符域名）。每个目标 DNS SAN 都须各自取得不同证明者的 BFT 法定数见证（`dacme_quorum()` 为 $n - \lfloor (n - 1) / 3 \rfloor$ ，开发网为 13 个证明者中的 9 个；不足则返回 `DACME_QUORUM_REQUIRED`），该法定数独立于 `9-of-13` ICA 签名委员会，签名组也不从证明者中选取。开发网上由副本守护进程兼任证明者；主网将改由跨自治系统（Multi-ASN）分布的 L1 验证者执行多视角交叉核验（MPIC）。

### 7.2 链上主权身份注册表与 `PQ-ICCSA` 跨网智能体凭证

面向跨组织协作的自主 AI 智能体与微服务网格，QTN 在链内核维护统一的**身份注册表（`IdentityRegistry`）**，按四类命名空间实施确定性授权与单块原子取代（旧记录自动以 `superseded (4)` 原因吊销，令过期离线证明即时失效）：

| 身份 URI 形态 | 链上所有权与核验规则 |
| :--- | :--- |
| **`scheme://<dns-name>/...` 与 `did:web:<dns-name>`** | 调用账户必须持有该 `<dns-name>` 的新鲜有效 dACME 域名控制权授权证明；域名易主后凭新 DNS 证明可合法接管 |
| **`qtn://<AccountId>/...`** | 账户专属命名空间，仅该 `AccountId` 本人可注册、轮换与吊销 |
| **`urn:<nid>:<nss>` 与非 Web `did:<method>:<id>`** | 先到先得，注册后仅归属原所有者；即使主动吊销凭证仍保留命名所有权，防止恶意抢注顶替 |
| **`dns:...`** | 系统内核保留供 ACME 域名验证绑定使用，禁止外部无验证抢注 |

依赖方无需在线回调任何中心化 OAuth / IAM 服务器，仅凭智能体出示的 `< 1 KB` 默克尔包含证明与 `ML-DSA-65` 签名即可在微秒级完成离线零信任鉴权；配合 `PQ-vetKD`，两个跨网智能体或 `dMsg 端密` 工作空间可直接建立无托管的后量子端到端加密通道。

---

## 8. E-RoT PoS-BFT 纯 BME 代币经济学

代币通胀只是早期冷启动补贴，绝非可持续收入。QTN 彻底移除工作量证明（PoW）的无效电力抽血，构建了**均衡信任根（Equilibrium Root-of-Trust, E-RoT）服务质押型 PoS-BFT 与纯销毁铸造均衡（Pure-BME）经济引擎**。

### 8.1 自维持偿付不等式与抗腐败边界

长期经济自维持要求全网来自机器高频身份（`PQ-ICCSA` / `mTLS`）、链上后量子机密派生（`PQ-vetKD`）与外部 CA 独立透明镜像共签的真实付费销毁流，持续覆盖验证者、认证 HSM 运维、高防带宽与年度合规审计成本。同时，作恶者攻破 `43-of-64` BFT 终局需控制 $\ge 1/3$ 活跃质押权重，攻破 `11-of-16` / `9-of-13` 门限委员会需同时腐败跨司法辖区独立运营商并承受最长 **28 天解绑冻结期**内的确定性追溯罚没。

### 8.2 创世分配（`100,000,000 QTN`）与 30 天步进平滑指数衰减

主网参考创世总供应量为 **`100,000,000 QTN`**（定长整数精度 `1 QTN = 1,000,000 uQTN`）：

| 创世分配类别 | 份额 | 数量（`QTN`） | 协议常量与锁仓归属规则 |
| :--- | :---: | :---: | :--- |
| **生态系统、开发者资助与镜像冷启动** | `35%` | `35,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 3,500` |
| **非营利信任根基金会（`QuantumTrust Authority`）** | `20%` | `20,000,000` | `GENESIS_ALLOC_FOUNDATION_BPS = 2,000`（专项支持 Track A WebTrust/ETSI/CCADB 合规治理） |
| **核心研发贡献者** | `18%` | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1,800`（**1 年完全锁仓 Cliff + 4 年线性释放**） |
| **早期基础设施伙伴与战略支持者** | `15%` | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1,500`（**1 年完全锁仓 Cliff + 3 年线性释放**） |
| **初始市场流动性** | `7%` | `7,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 700` |
| **误签保险池首日创世种子（`INSURANCE_POOL`）** | `5%` | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500`（创世即锁入 `AccountId = 3`，首日达 `5%` 赔付上限） |

基础槽位排放废除剧烈冲击安全预算的“减半悬崖”，采用**纯整数 30 天步进指数衰减公式**（`2 s` 墙钟槽位，每年 `15,768,000` 槽位，步长 `EMISSION_DECAY_STEP_BLOCKS = 1,296,000` 槽位，乘数 `977,469,294 / 10^9`，半衰期 $T _ {1/2} \approx 2.5\text{ 年}$ ）：

$$
R_{\mathrm{base}}(h) = R_{\mathrm{tail}} + \left\lfloor (R_{\mathrm{init}} - R_{\mathrm{tail}}) \cdot \left(\frac{977,469,294}{10^9}\right)^{\lfloor h / 1,296,000 \rfloor} \right\rfloor
$$

排放从初始 $R _ {\mathrm{init}} = 1.50\text{ QTN/slot}$ 平滑收敛至永续安全保底尾部 $R _ {\mathrm{tail}} = 0.25\text{ QTN/slot}$ （折合 **`3,942,000 QTN/年`**），按实际经过的墙钟槽位数计发（单块最多追补 `1,800` 槽位 = 1 小时）。

- **零销毁基准供应轨迹**：即使假设全网零销毁，年末总供应量在 Y1 为 `121.35M`（`21.35%`）、Y5 为 `173.64M`（`5.91%`）、Y10 为 `206.83M`（`2.67%`）、Y20 为 `250.46M`（名义年化通胀收敛至 **`1.64%`** 并持续趋近于零）。
- **动态“销毁 vs 低尾部”净通缩翻转**：不设人为硬顶（避免远期安全预算枯竭），当稳态年销毁量超过 **`5,256,000 QTN/年`**（即 $3,942,000 / 0.75$ ）时，全网进入**绝对净通缩**；例如在年销毁 `50,000,000 QTN` 的规模化需求下，扣除 `3.942M` 尾部排放与 `12.50M`（`25%`）回流激励后，年净供应量变化为 **`-33,558,000 QTN/年`**。

### 8.3 对称单跳 `Gas` 账本、法币解耦与 `0-Gas` 预付吊销表

QTN 在链上彻底解耦法币/稳定币逻辑且**不设任何特权链上 Sponsor 角色**，所有账户对称持有两个无符号整数燃料桶：

1. **`minted_gas`（单跳可转，纯销毁铸造）**：调用 `BurnQtnForGas` 将 `QTN` **100% 永久销毁**（严禁反向兑回 `QTN`）后铸入目标账户的 `minted_gas`。当发送方 `total_gas() == 0` 且持有充足 `QTN` 时，`BurnQtnForGas` 自动内联多铸并消耗 `1 Gas` 交易费，彻底杜绝“有币无气”软锁死。
2. **`received_gas`（零跳仅消费，优先扣减）**：`minted_gas` 可通过 `TransferGas` **精确单跳转移一次**进入接收方的 `received_gas`（用于账户迁移或向链下 Web2 法币代付商退单回收），`received_gas` **永远优先于 `minted_gas` 消耗且严禁再次转出**，从协议层根除 `Gas` 二级投机市场。

单区块容量上限为 `MAX_BLOCK_GAS = 10,000 Gas`，各项操作按物理资源与门限签名开销固定计价：

| 操作类别 | 固定成本（`Gas`） | 创世基准折算（`@ 0.01 QTN/Gas`） | 协议定价与安全设计说明 |
| :--- | :---: | :---: | :--- |
| **轻量状态交易**（转账、`BurnQtnForGas`、`TransferGas`、汇率投票、质押/委托/领奖、Passkey 轮换与链上 `pq_lock`、开户、设守护人、可信时间戳锚定） | **`1`** | `0.01 QTN` | 单次 `COSE_Sign1` 验签与状态叶更新（注：ACME 网关 `keyChange` 作为日志化 `SystemOp` 不扣减交易 `Gas`） |
| **7 天短期 MTC 证书注册**（`shortlived: true`） | **`2`** | `0.02 QTN` | 鼓励 Chrome `CQRP` 7 天短期自动化高频续期 |
| **标准 90 天 MTC 证书 / `PQ-ICCSA` 注册与轮换** | **`5`** | `0.05 QTN` | 高度-8 瓦片透明日志与活跃注册表写入（最长 100 天状态驻留） |
| **证书 / ACME / `PQ-ICCSA` 紧急吊销（`RevokeCert`）** | **`0`（免费）** | **`0.00 QTN`（网关豁免限流）** | **签发时已完成预付；网关 `/acme/revoke-cert` 与 `/pki/iccsa/revoke` 永不因余额为 `0` 或限流受阻** |
| **`SubmitBeaconSeed` 签名补交** | **`50`** | `0.50 QTN` | 包含格密文与验证成本，提议者系统操作免费 |
| **`PQ-vetKD` 门限机密密钥派生** | **`50`** | `0.50 QTN` | `9-of-13` 稠密三元 Ring-LWE 盲化 Module-MP12 身份密钥提取 + 争议按需触发 `VetKdExtractShareAir` 追责 |
| **`9-of-13` 门限 `ML-DSA-65` X.509 短期证书（7 天）** | **`80`** | `0.80 QTN` | 交互式拒绝采样门限签名 + 双层 CRL 维护（较 90 天享 `33%` 折扣） |
| **`9-of-13` 门限 `ML-DSA-65` X.509 标准证书（90 天）** | **`120`** | `1.20 QTN` | 多节点 dACME 见证 + `9-of-13` `ML-DSA-65` 签名 + 90 天 CRL 状态追踪（经济引导向 MTC 迁移） |

### 8.4 `75%` 永久净销毁、`25%` 30 天 EMA 回流与防刷量数学保证

用户铸造 `Gas` 销毁的每一枚 `QTN` 中，**`75%` 永久退出流通**，仅 **`25%`**（ $\alpha = 0.25$ ，`BURN_RECYCLE_BPS = 2,500`）在每个 24 小时纪元（`EPOCH_BLOCKS = 43,200` 槽位）收盘时滚入 30 天整数指数移动平均追踪器（ $\mathrm{EMA} _ t = \lfloor (29 \cdot \mathrm{EMA} _ {t-1} + B _ {\mathrm{epoch}}) / 30 \rfloor$ ，且严格排除保险池溢出销毁额），并在后续区块中按经过槽位平滑释放至五大服务池。

由于验证者不收取任何单块直接小费，即便某一垄断卡特尔控制全网 $\sigma \in (0, 1]$ 的全部五池权重并自刷销毁 $B$ 枚 `QTN`，其跨越无限周期可回收的毛上限亦不超过 $\sigma \cdot \alpha \cdot B \le 0.25 B$ ，净损益恒满足 $\Delta = (\sigma \cdot \alpha - 1) B \le -0.75 B < 0$ 。因此任何刷量套利在数学上必定净亏至少 `75%`。

### 8.5 五池服务证明分配（`35 / 40 / 15 / 7 / 3`）、分层解绑与罚没闭环

每块排放总额（`R_base + burn_recycled`）按刚性比例注入五个无私钥系统保留池（拒绝一切 `veToken` 贿选）：

| 系统保留池（`AccountId`） | 分配比例 | 解绑冷却期与上限护栏 | 服务证明职责、收益提取与溢出处理 |
| :--- | :---: | :--- | :--- |
| **`SIGNER_POOL` (`1`)**<br>L2 门限与 HSM 签名池 | **`40%`** | **28 天超长解绑期**（`1,209,600` 槽位），参考最低保证金 `100 QTN` | 托管 Root/ICA 门限签名与 `PQ-vetKD` 分片，承担最高合规与审计追责风险；按 `is_l2_signer` 自质押比例计入可提取奖励（`ClaimStakingRewards`） |
| **`VALIDATOR_POOL` (`6`)**<br>L1 验证者与 dACME 池 | **`35%`** | **14 天解绑期**（`604,800` 槽位），单运营商 **`15%` 奖励软顶** *（当前原型仅预留常量）* | 驱动 `43-of-64` 后量子终局与多视角域名核验；按 `locked_bond + delegated` 比例累积可提取奖励，余数精确结转确保 `池余额 == 待领总额 + carry` |
| **`ARCHIVE_POOL` (`2`)**<br>MTC 归档与独立镜像共签池 | **`15%`** | 服务保证金准入与高可用考核 | 激励完整区块与高度-8 静态瓦片历史托管、双层 CRL/ARI 低延迟分发以及 `C2SP mtc-tlog` `CosignedSubtree` 独立第三方镜像共签 |
| **`TREASURY_POOL` (`4`)**<br>合规国库池 | **`7%`** | 协议代码硬编码上限 **`<= 10%`**（`TREASURY_POOL_MAX_BPS = 1,000`） | 专项覆盖 Track A 年度 WebTrust / ETSI 审计、认证 FIPS 140-3 Level 3 HSM 运维与形式化密码审计 |
| **`INSURANCE_POOL` (`3`)**<br>PKI 误签保险池 | **`3%`** | 动态上限为**当前总流通量的 `5%`**（`INSURANCE_POOL_CAP_BPS = 500`） | 承接创世 `5M QTN` 种子、`3%` 日常注入与 `50%` 罚没金；**一旦池余额超出总供应量 `5%`，溢出部分自动永久销毁（`insurance_overflow_burned_uqtn`）且不计入 EMA 回流** |

**反逃逸确定性罚没（Slashing）**：验证者或签名节点一旦发生双签、伪造域名核验或注入恶意门限分片，`slash_validator` 优先扣减 `locked_bond_uqtn` 并自动穿透扣减处于解绑冷却期内的 `unbonding_uqtn`（杜绝作恶后抢先解绑逃逸）：罚没金额 **`50%` 永久销毁 + `50%` 注入 `INSURANCE_POOL`**。

### 8.6 零预言机双层动态 `Gas` 汇率控制器（`GasRateState`）

为在不依赖外部法币预言机的前提下兼顾冷启动防跌穿与抗巨鲸囤气拥塞，内核实行全整数双层汇率控制：

1. **下层保底汇率 `r_reserve`（`reserve_rate_uqtn`）**：有效质押 `> 0` 的活跃验证者通过 `COSE_Sign1` 签署 `SetReserveGasRateVote` 交易提交报价（无需 SSH 登录或重启守护进程，创世 `0.01 QTN/Gas = 10,000 uQTN`，全局边界 `[100, 10,000,000] uQTN`）。每 24 小时纪元取**质押加权 50% 中位数**（可抵御 `< 1/3` 拜占庭极端报价操纵），单纪元限幅 **`±12.5%`**。
2. **上层存量—流量双压控制器（Stock-Flow Dual-Pressure）**：每 `1,800` 个墙钟槽位（1 小时，目标产能 $C _ {\mathrm{target}} = 10,000\text{ Gas/h}$ ，单窗铸造硬顶 $2 \times C _ {\mathrm{target}} = 20,000\text{ Gas}$ ），有效需求 $D _ {\mathrm{eff}}$ 同时计入当窗最大流量与超出 24 小时缓冲池（ $24 C _ {\mathrm{target}} = 240,000\text{ Gas}$ ）的未消费悬顶存量压力：

$$
P_{\mathrm{stock}} = \begin{cases} 0 & \text{若 } \mathsf{TotalGas} \le 24 C_{\mathrm{target}} \\ \max\left(1, \left\lfloor \dfrac{\mathsf{TotalGas} - 24 C_{\mathrm{target}}}{8} \right\rfloor\right) & \text{若 } \mathsf{TotalGas} > 24 C_{\mathrm{target}} \end{cases}, \qquad D_{\mathrm{eff}} = \max(G_{\mathrm{mint}}, G_{\mathrm{used}}) + P_{\mathrm{stock}}
$$

当 $D _ {\mathrm{eff}} > C _ {\mathrm{target}}$ 时，`mint_rate_uqtn` 按比例上调（每小时最高 **`+12.5%`**）；当 $D _ {\mathrm{eff}} < C _ {\mathrm{target}}$ 时，**仅在** $\mathsf{TotalGas} \le 24 C _ {\mathrm{target}}$ **（悬顶刹车未触发）的前提下**按比例下调（最高 **`-12.5%`**），且在任何时刻严格满足 `mint_rate_uqtn >= reserve_rate_uqtn`。哪怕攻击者以恰好等于 $C _ {\mathrm{target}}$ 的速率静默囤积而不消费，存量压力项也会持续推高铸造汇率直至 `10.0 QTN/Gas` 封顶。

---

## 9. 多主体治理矩阵与链下法律映射

连接去中心化 PoS-BFT 账本与受监管公共浏览器根库需要清晰的权责边界与法律契约映射（完整九大主体权责规范详见 [governance-and-roles.zh-CN.md](governance-and-roles.zh-CN.md)）：

1. **三权分立与零超级后门**：L1 出块终局与域名核验权（验证者集群）、L2 门限分片与认证 HSM 托管权（独立签名节点商）同 Track A 法定合规代表权（非营利基金会 `QuantumTrust Authority`）严格分离。基金会**不持有任何可单方重构根密钥或篡改账本的超级权限**，无权逆转任何账户的 `pq_lock`；节点运营商亦无法绕过共识硬编码的纯 EKU、`<= 100 天` 有效期与 8 小时新鲜 CAA 规则。
2. **主网前落地的四份核心法律契约**：
   - **《证书策略与认证业务声明》（RFC 3647 CP/CPS）**：将双轨隔离、有效期与 CRL/ARI 链上不变量映射为 CCADB 合规审计准绳；
   - **《ACME 订户协议》（Subscriber Agreement）**：主网将挂载于 `/acme/directory` `meta.termsOfService` *（当前原型尚未输出该字段）*，在开户时经 JWS 签名确立域名合法控制权与私钥泄露即时 `0-Gas` 吊销义务；
   - **《依赖方协议》（Relying Party Agreement）**：明确完整签名链、有效期与吊销核查前置义务，以及以链上 `INSURANCE_POOL` 为上限的误签索赔规范；
   - **《L2 硬件签名商托管与保密协议》（HSM Custody SLA）**：在链上 28 天解绑罚没之外，锁定认证 FIPS 140-3 Level 3 HSM 物理双人控制、现场审计配合与重大过失连带追偿责任。

---

## 10. 威胁模型与原型诚实性边界

门限订单的交付以链上终局回执为准。签发方负责提供预签名包和相应证据，提取委员会共同补充一次性材料。MTC 依赖方可[导出单证书验证材料](merkle-tree-certificates.zh-CN.md)，离线复核仍受撤销状态有效期约束。

公共信任基础设施容不得模糊包装。以下明确列出协议架构防御机制以及当前开发原型尚未实现的主网前置安全门槛。

### 10.1 核心威胁防御矩阵

| 威胁向量 | QTN 协议防御机制 |
| :--- | :--- |
| **容错量子计算机攻击（Shor / Grover）** | 证书、共识投票与交易采用 FIPS 204 `ML-DSA-65`（RFC 9881 / RFC 9964），地标终局与争议追责采用 58 查询 Proven Johnson-Bound `KoalaBear` STARK，Module-MP12 `PQ-vetKD` 采用高维模格 MLWE/MSIS（内部量子 Core-SVP 估算 `~130–165 bits`），默克尔树与账户派生统一采用 `SHA-256` / `SHA3-256` |
| **经典密钥过渡期降级攻击** | 账户级不可逆 `pq_lock` 棘轮 + `LOCKOUT_GUARD` 防自锁校验，一旦开启在链内核与 ACME 网关同步永久阻断 `COSE -7`（`ES256`） |
| **宿主机崩溃重启引发门限 Nonce 重用** | 对冲随机源（Hedged Nonces）+ 释放份额前强制 `fsync` 落盘单调 WAL 墓碑（`qtn-signer` 采用 `128 B` `fixed::Journal` 定长帧，单机模拟器采用 `wal/replica-*.wal`）+ 被拒槽位即时 `zeroize` |
| **内存池开户抢注与编码延展性攻击** | 严格第 22 字符 `{A, Q, g, w}` 校验、`33 B` 压缩 SEC1 规范化公钥、禁止向未注册地址转账，以及强制 `COSE_Sign1` 开户持有证明（PoP） |
| **自买自卖刷量骗取通胀回流或静默囤积 `Gas`** | `75%` 永久净销毁使任意质押占比下刷量必亏至少 `75%`；`24×` 悬顶存量压力与下行刹车彻底瓦解低价静默囤气 |

### 10.2 三级成熟度分层与主网前置门槛（未经外部审计严禁直接用于生产）

当前代码库明确区分**三级部署与信任边界**：*（1）* 单机 ACME 联调模拟器（`qtn-core --serve --dev-single-host-direct-sign --dev`，未显式传入 `--dev` 时严格失败关闭，其开发密钥由 `genesis_seed` 确定性派生，运行于独立隔离密钥库 `vaults/{root,ica,mirrors}/` 与外部独立 HTTP `MtcMirrorCosignerDaemon`）；*（2）* 多进程分布式 BFT 与门限节点栈（基于 Commonware `simplex` + `X25519 + ML-KEM-768 + ML-DSA-65` 后量子混合传输、L1 默克尔树区块 `MTB` 与四支柱 `QtnStorageEngine` 的 `qtn-validator`、RFC 9106 `Argon2id` `qtn-signer --passphrase-file`、`qtn-gateway`，以及统一主动安全 $\mathrm{GF}(2^4) \subset \mathrm{GF}(2^{128})$ 位切片 MPC + 58 查询 Proven Johnson-Bound `SignDisputeAir` / `ReshareDealAir` / `ReshareAccAir` / `FinalityAggregateAir`、Module-MP12 真正离线 FO-IBE + 乐观 `PQ-vetKD` 与双轨高度-8 瓦片 IETF PLANTS MTC 日志——注：开发期内部协议/存储/密钥库格式号在公开测试网创世时将统一重置为 `1`）；*（3）* 上线主网前必须跨越的四道认证门控：

1. **外部独立第三方密码学审计**：对统一诚实多数恶意安全位切片 MPC 引擎（`bitsliced_mpc` / `qtn-mpc`）、分布式私有 `SampleG` `pq_vetkd` 及 `KoalaBear` 5 次扩域 Plonky3 AIR 约束取得正式独立第三方审计签字。
2. **运维方授权 `SystemOp` → 全量去中心化用户/验证者签名交易**：单机 ACME 模拟器侧生成的 `SystemOp` 由网关运维方授权封入区块（水龙头与欢迎赠送默认关闭，仅 `--dev` 开启）；主网须在全部入口消除运维方特权操作并配套多运营商归档镜像。
3. **单解析器域名校验 → 跨自治系统（Multi-ASN）MPIC 交叉核验**：当前 `HTTP-01`、`DNS-01` 与 `CAA` 经单一网络视角发起查询；主网须由 L1 验证者满足 CA/B Forum 跨 ASN 多视角交叉核验（MPIC）并支持 `TLS-ALPN-01`。
4. **Track A 认证 HSM、浏览器互通联调与合规审计**：当前 Track A 运行于纯软件原型（`fips_140_3_l3_hsm_attested = false`）；正式申请浏览器入根前须切换至认证 **FIPS 140-3 Level 3 HSM**、完成浏览器 MTC 互通验收与独立 WebTrust / ETSI / CCADB 年度审计，并补齐浏览器原生 WebAuthn 断言验签与守护人时间锁多签恢复交易。

---

## 11. 四阶段门控主网路线图

QTN 拒绝以营销日历倒推安全发布，严格按**可公开复核的安全与合规准出门控（Exit Gates）**推进：

| 演进阶段 | 核心工程范围 | 准出安全门控（Mandatory Exit Gate） |
| :--- | :--- | :--- |
| **Phase 0：全栈核心子系统、L1 默克尔树区块（`MTB`）与多节点 BFT 原型**<br>*（仓库当前已落地）* | 开源 `qtn-zk`（`KoalaBear` 5 次扩域 + 58 查询 Proven Johnson-Bound STARK）、`qtn-core`、`qtn-mpc`、`qtn-node`（Commonware `simplex` BFT、L1 `MTB` 分离见证与 `1,024` 笔/块紧凑提案、高度-8 RFC 9162 `L1HeaderTiledLog`、`< 1 KB` 零签名地标证明、有界单调时钟 + `RANDAO`、混合后量子 P2P、四支柱 `QtnStorageEngine`）与零依赖 `qtn-cli`；统一 16B `AccountId`；Module-MP12 离线 FO-IBE `PQ-vetKD`、零偏置 `StrongBeacon`、公共 UTC 时间锁与后量子 TSA；双轨 IETF PLANTS 高度-8 瓦片 MTC；动态 ARI、双层 CRL 与纯整数 E-RoT 经济内核 | 可复现格密码/STARK 安全核算脚本、门限轻量验收、OpenSSL 4.1+ 独立 X.509v3/CRL 核验、16 阶段实机 ACME E2E 与拜占庭 + `storage::faulty` 混沌测试全绿通过 |
| **Phase 1：密码加固、应用状态层与公开多机测试网**<br>*（公开测试网创世时版本号统一重置为 `1`）* | 单一诚实多数恶意安全位切片 MPC 引擎收敛、可验证应用状态与声明式策略原语（原生 WebAuthn 断言与时间锁恢复）、跨分布式 L1 验证者的多 ASN MPIC 域名校验网络及首轮独立第三方密码学审计 | 跨云独立验证者与门限签名集群经广域网混沌故障注入持续零分叉运行，全部严重/高危密码审计发现项闭环修复 |
| **Phase 2：Track B 主权主网上线**<br>*（Track B Sovereign Mainnet）* | QTN 主网创世启动（`100M QTN` + `5M INSURANCE_POOL` 首日种子）；Track B 正式投产服务 `PQ-ICCSA` AI 智能体、`dMsg 端密` 加密工作台、离线 `PQ-vetKD` 与多云零信任 `mTLS`；发布多语言轻客户端 SDK | 无发牌方创世仪式公开可复核存证发布，链上双层汇率控制器、L2 节点准入与五池奖励结算稳定运行 |
| **Phase 3：Track A HSM 硬件仪式与公共根库准入**<br>*（Public WebPKI & `CQRP` Inclusion）* | `QuantumTrust Authority` 在经认证的跨司法辖区 FIPS 140-3 Level 3 HSM 集群上执行见证仪式，完成浏览器 MTC 互通验收与 WebTrust / ETSI 年度审计，向 Chrome `CQRP`、Mozilla 与 Apple 提交根库申请 | 取得无保留意见 WebTrust / ETSI 审计报告，正式进入主流公共浏览器抗量子信任锚列表 |

---

## 12. 结语与规范性参考文献

当量子计算瓦解经典公钥密码的数学地基、自主 AI 智能体将机器间高频身份互信推向百亿级规模时，互联网既需要顺应 IETF PLANTS 趋势向亚千字节默克尔树证明演进，更需要在信任根层面彻底告别单点密钥库托管架构。

**QuantumTrust Network** 给出了从底层数学到顶层治理自洽的开源答案：以**格密码门限委员会**终结单点密钥库托管风险，以 **`< 1 KB` 双轨 IETF PLANTS 默克尔树证书与 L1 默克尔树区块（`MTB`）** 兼顾抗量子安全与微秒级极速离线验真，以**乐观零知识可追责的离线 `PQ-vetKD`** 为每个账户与跨网智能体赋予无托管机密密钥派生能力，并以**纯整数确定性、`0-Gas` 预付紧急吊销、纯销毁铸造均衡的 E-RoT 经济模型**让全球公共信任基础设施实现长期内生自维持。

**信任交给门限，而非单点密钥库。**

### 规范性标准与学术参考文献

1. **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (`ML-DSA`)*, National Institute of Standards and Technology, August 2024.
2. **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (`ML-KEM`)*, National Institute of Standards and Technology, August 2024.
3. **NIST FIPS 202** — *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*, August 2015.
4. **IETF PLANTS / Chrome Root Program（`CRP` 与 `CQRP`）** — *Merkle Tree Certificates (MTC) for TLS*（`draft-ietf-plants-merkle-tree-certs`）、[Chrome 抗量子根计划政策](https://googlechrome.github.io/chromerootprogram/cqrp/policy/) 与 [Chrome 根计划政策](https://googlechrome.github.io/chromerootprogram/crp/policy/)（`2027-03-15` 自动化与纯 `serverAuth` 节点）。
5. **CA/Browser Forum** — *Baseline Requirements for the Issuance and Management of Publicly-Trusted TLS Server Certificates* (`100-day` / `47-day` validity schedule, §3.2.2.8 8h `CAA`, & Multi-Perspective Issuance Corroboration).
6. **RFC 9881** — *Internet X.509 Public Key Infrastructure — Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (`ML-DSA`)*.
7. **RFC 9964** — *`ML-DSA` for JOSE and COSE (`COSE -49`, `kty: AKP`)*.
8. **RFC 8555 & RFC 9773** — *Automatic Certificate Management Environment (ACME)* & *ACME Renewal Information (ARI) Extension*.
9. **RFC 8659** — *DNS Certification Authority Authorization (CAA) Resource Record*.
10. **RFC 8949 & RFC 9052 / 9053** — *Concise Binary Object Representation (CBOR)* & *CBOR Object Signing and Encryption (COSE)*.
11. **RFC 3647** — *Internet X.509 Public Key Infrastructure Certificate Policy and Certification Practices Framework*.
12. **Micciancio, D., & Peikert, C. (MP12) / Amber (`BCHK+`)** — *Trapdoors for Lattices: Simpler, Tighter, Faster, Smaller* (EUROCRYPT 2012) & Lattice Threshold Identity-Based Key Derivation (`IACR ePrint 2026/021`).
