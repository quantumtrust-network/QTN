# QuantumTrust Network (QTN) 白皮书

**[English](whitepaper.md) | [简体中文](whitepaper.zh-CN.md)** · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

**后量子门限公钥基础设施（Threshold PKI）与机密密钥派生主权公链**
*Trust a quorum, not a key vault. — 信任交给门限，而非单点密钥库。*

- **架构范围**：主权 PoS-BFT 共识、多节点门限架构（[RFC-001](multi-node-architecture-rfc.zh-CN.md)）与四支柱可验证存储引擎（[RFC-002](storage-architecture-rfc.zh-CN.md)）
- **开源许可**：Apache-2.0（`github.com/quantumtrust-network/qtn`）
- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **签发机构主题（Subject DN）**：`O=QuantumTrust Authority`（`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`）

---

## 摘要（Abstract）

当代互联网的数字信任建立在两大脆弱前提之上：其一，基于椭圆曲线（ECDSA `P-256`）与大整数分解（RSA）的传统公钥密码学在容错量子计算机面前具备已知的多项式时间破解路径，且“先截获、后解密”（Harvest Now, Decrypt Later, HNDL）威胁已在当下发生；其二，传统证书颁发机构（CA）与云端密钥托管服务依赖单点硬件安全模块（HSM）密钥库与封闭运维控制平面，历史上多次因单点私钥泄露或违规签发引发全局性信任危机，而将传统 X.509 证书链简单替换为后量子签名又会使每次 TLS 握手膨胀至 `15–25 KB`，严重冲击网络传输性能。

**QuantumTrust Network（QTN）** 是一条经济自维持（Self-Sustaining）、开源（Apache-2.0）的后量子门限公钥基础设施与机密密钥派生专用主权公链。QTN 将根与中间 CA 私钥以及去中心化密钥管理服务（dKMS）主密钥彻底消除单点存在形态，拆分为独立节点委员会持有的格密码门限分片：通过 **`11-of-16` / `9-of-13` 门限 `ML-DSA-65`（FIPS 204）** 签发标准后量子证书与树头，通过 **`43-of-64` 后量子 BFT 终局平面（`2.0 s` 墙钟槽位）** 锚定 **双轨高度-8 瓦片 IETF PLANTS 默克尔树证书（`ct_mmb_root`）**——0 签名 Landmark-Relative 内联包含证明恒控制在 **`< 1 KB`（`~300–812 B`，验签耗时 `< 2 µs`）**；并通过零知识绑定的 **Module-MP12 真正离线 `PQ-vetKD`** 委员会（发送方 `~30 µs` 0-STARK 纯离线加密、单轮 `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` 盲化密钥提取、接收方 `~34 µs` 无限次离线解密）向链上应用、跨网 AI 智能体与端到端加密系统交付可复用的后量子身份密钥。

在架构演进与合规策略上，QTN 首创**双根并行架构（Dual-Root Architecture）**：**Track B（主权原生信任根）** 率先面向跨网 AI 智能体（`PQ-ICCSA`）、零信任微服务（SPIFFE / `mTLS`）、端到端加密私密工作台（`dMsg 端密`）、物联网与 Web3 轻客户端提供离线自验证信任闭环；**Track A（公共 WebPKI 合规根）** 从创世区块起内置 CA/Browser Forum 基线要求与 Chrome 抗量子根计划（`CQRP`）的严苛约束，在非营利法人实体 **`QuantumTrust Authority`** 治理下平滑衔接主流浏览器根库审计。在经济学上，QTN 采用**均衡信任根（Equilibrium Root-of-Trust, E-RoT）服务质押型 PoS-BFT 与纯销毁铸造均衡（Pure-BME）模型**：原生资产 `QTN` 承担抗女巫质押担保与汇率底价治理，网络操作严格以单跳可转移、不可反向赎回的容量锚定燃料 **`Gas`** 计费；证书与身份紧急吊销在签发时预付（恒为 **`0 Gas` 且豁免限流**），每笔销毁的 `75%` 永久退出流通，`25%` 经 30 天指数移动平均（EMA）平滑回流至五池服务证明分配矩阵，从数学上根除了刷量套利与通胀失衡。

---

## 目录

1. [数字信任的双重危机](#1-数字信任的双重危机)
2. [设计哲学与五大第一性原理](#2-设计哲学与五大第一性原理)
3. [双根并行架构：Track B 主权原生根与 Track A 公共 WebPKI 根](#3-双根并行架构track-b-主权原生根与-track-a-公共-webpki-根)
4. [全栈后量子格密码原语](#4-全栈后量子格密码原语)
5. [默克尔树证书（MTC）与可重放状态机](#5-默克尔树证书mtc与可重放状态机)
6. [统一 16 字节 `AccountId` 与不可逆后量子锁（`pq_lock`）](#6-统一-16-字节-accountid-与不可逆后量子锁pq_lock)
7. [去中心化域名验证（dACME / MPIC）与主权身份注册表（`PQ-ICCSA`）](#7-去中心化域名验证dacme--mpic与主权身份注册表pq-iccsa)
8. [E-RoT PoS-BFT 纯 BME 代币经济学](#8-e-rot-pos-bft-纯-bme-代币经济学)
9. [多主体治理矩阵与链下法律映射](#9-多主体治理矩阵与链下法律映射)
10. [威胁模型与原型诚实性边界](#10-威胁模型与原型诚实性边界)
11. [四阶段门控主网路线图](#11-四阶段门控主网路线图)
12. [结语与规范性参考文献](#12-结语与规范性参考文献)

---

## 1. 数字信任的双重危机

### 1.1 后量子迁移倒计时与 WebPKI 结构性断层

全球公钥基础设施正在经历互联网诞生以来最剧烈的底层密码学断代：

1. **传统非对称算法失效与 HNDL 现实威胁**：Shor 算法可在多项式时间内求解椭圆曲线离散对数（ECDLP）与大整数分解问题。对于长期机密数据（如端到端加密通信归档、企业私密知识库、主权身份凭证），攻击者无需等待容错量子计算机问世，即可在当下截获密文并在未来解密。
2. **浏览器根计划的硬性时间表**：Chrome 正式定稿 **仅接受默克尔树证书（MTC-only）的 Chrome 抗量子根计划（`CQRP`）**，明确不再将传统后量子 X.509 根纳入根库；同时，Chrome 根计划规定自 **`2027-03-15`** 起强制执行证书生命周期自动化（ACME/ARI 等）及纯 `id-kp-serverAuth` 叶证书隔离。与此同时，CA/Browser Forum 已敲定公网 TLS 终端证书最大有效期阶梯式压缩时间表：**`200 天 → 100 天（2027 年 3 月） → 47 天（2029 年 3 月）`**。高频自动化续期与亚千字节级后量子证书已成为刚性基础设施需求。
3. **后量子 X.509 握手体积膨胀**：标准后量子数字签名（如 NIST FIPS 204 `ML-DSA-65`，公钥 `1,952 B`、签名 `3,309 B`）是传统 `P-256` 签名（`64 B`）的 50 倍以上。若沿用传统“终端证书 + 中间 CA + 交叉签名 + SCT 证书透明度时间戳”的 X.509 链式结构，单次 TLS 握手仅证书载荷就会膨胀至 **`15–25 KB`**，突破 TCP 初始拥塞窗口（IW10），引发跨洲际高丢包链路与受限物联网设备的显著连接延迟。

### 1.2 单点密钥库信任模型的结构性脆弱

即便传统 CA 完成了后量子算法替换，其底层信任拓扑依然停留在**单点密钥库托管（Single-Vault Key Custody）**：

- **单点失守即全局伪造**：无论是离线根密钥库还是在线签发中继 CA（Issuing CA）的 HSM 密钥库，在逻辑上仍存在单一机构控制的完整签名权限。一旦发生内部越权、供应链入侵或校验逻辑绕过，攻击者即可针对任意域名签发合法伪造证书。
- **事后发现而非事前阻断**：现有的证书透明度（Certificate Transparency, CT）日志本质上是“先签发、后记账、靠外部监控报警”的事后审计系统，无法在错误签发发生前通过密码学共识阻止签名生成。
- **中心化密钥管理服务（KMS）的托管悖论**：现代跨网 AI 智能体、零信任工作负载与端到端加密协作平台亟需按身份动态派生机密密钥，但传统云端 KMS 迫使开发者完全信任单一云厂商不会窥探或单方面冻结租户密钥；而纯本地设备存储又难以兼顾跨设备恢复与可编程权限委派。

QTN 的核心命题正是用**可验证的格密码门限法定人数（Quorum）与确定性状态机**取代不可验证的单点密钥库：**没有任何单一机器、单一运营商或单一司法管辖区完整持有根签名密钥或主派生密钥；每一张证书的签发、每一次吊销与每一次机密密钥派生，都是全网可逐块确定性重放的共识状态转换。**

---

## 2. 设计哲学与五大第一性原理

QTN 的协议架构与代码实现严格遵循以下五大第一性原理：

1. **门限优先于密钥库（Quorum Over Key Vault）**：无论是签发标准证书与树头的 `11-of-16` Root CA 与 `9-of-13` Issuing CA，驱动区块终局的 `43-of-64` BFT 验证者集合，还是执行机密派生的 `9-of-13` `PQ-vetKD` 委员会，目标架构均要求完整私钥在全生命周期内从不拼合于任何单点密钥库。
2. **全链路纯整数确定性（Zero-Float Bit-Exact Determinism）**：从格密码多项式环数论变换（NTT）、瓦片化默克尔树证书证明核验、代币指数衰减排放，到 30 天 EMA 销毁回流与双层汇率控制器，共识内核**零浮点数运算**，全部采用带溢出检查的定长整数算术与 RFC 8949 规范化整数键 CBOR 编码，杜绝跨平台舍入分叉。
3. **紧急吊销永不因欠费或限流受阻（Revocation Never Blocks on Balance）**：安全基础设施绝不能在私钥泄露时要求受害者“先买币充值才能吊销受损证书”。QTN 在证书与身份注册签发费中隐式预付全生命周期吊销成本，使 `RevokeCert`、`/acme/revoke-cert` 与 `/pki/iccsa/revoke` 恒享 **`0 Gas` 费率**；其中网关吊销端点（`/acme/revoke-cert` 与 `/pki/iccsa/revoke`）会立即写入 `SystemOp::RevokeCertRecord`，**同时豁免出块限速与 `MAX_PENDING_SYSTEM_OPS` 队列上限**（经 `POST /chain/tx` 直接提交的链上 `RevokeCert` 交易仍共用单机出块限速）。
4. **单向后量子安全棘轮（One-Way Post-Quantum Security Ratchet）**：系统兼容传统 `ES256`（NIST P-256）密钥与标准 ACME 客户端以降低接入摩擦，同时提供账户级不可逆开关 `pq_lock`——一旦封入区块，链内核与 ACME 网关在协议层同步永久拒绝一切经典椭圆曲线签名，彻底关闭降级攻击面。
5. **容量锚定、服务证明、拒绝金融空转（Capacity-Anchored Proof-of-Service）**：协议燃料 `Gas` 严格锚定真实状态存储与门限密码轮次成本；质押 `QTN` 仅服务于共识安全担保与按劳激励分配，不产出任何每日免费 `Gas` 额度，不引入外部法币价格预言机，亦绝不开放 `veToken` 锁仓贿选。

---

## 3. 双根并行架构：Track B 主权原生根与 Track A 公共 WebPKI 根

公共浏览器根证书库（Chrome / Apple / Mozilla / Microsoft）的准入审计通常耗时 2–5 年，且要求严格的法定责任主体与年度 WebTrust / ETSI 现场审计；而机器间通信、AI 智能体与端到端加密系统在当下就迫切需要抗量子、免单点密钥库的信任基础设施。为打破冷启动死锁，QTN 在**同一套可重放 PoS-BFT 账本内核之上并行运行两条严格隔离的信任根轨道**。

```mermaid
flowchart TB
    subgraph Kernel["QTN 确定性共识与门限密码内核"]
        BFT["43-of-64 快速格基 BFT 终局平面 (2.0s 墙钟槽位)"]
        SMT["双轨 IETF PLANTS 高度-8 瓦片透明日志 (ct_mmb_root)"]
        TDSA["门限 ML-DSA-65 委员会 (Root 11-of-16 / ICA 9-of-13)"]
        VETKD["ZK 绑定 9-of-13 PQ-vetKD 机密密钥派生委员会"]
        BFT --> SMT
        BFT --> TDSA
        BFT --> VETKD
    end

    subgraph TrackB["Track B：主权原生信任根 (Day-1 即刻投产)"]
        ICCSA["PQ-ICCSA 跨网智能体凭证"]
        DMSG["端到端加密工作台 (dMsg 端密) & mTLS 服务网格"]
        IOT["物联网设备群 & Web3 离线轻客户端"]
    end

    subgraph TrackA["Track A：公共 WebPKI 合规根 (QuantumTrust Authority)"]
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

Track B 直接以 QTN 创世共识公钥摘要与 `43-of-64` 格基 BFT 区块终局作为信任锚点，无需等待浏览器根库审批即可在首日投入工程应用：

- **全离线亚千字节验证**：依赖方通过钉住受信任共识公钥摘要（`--consensus-pk-digest`）或滚动 MTC 信任锚，即可在完全离线（零 OCSP 外联延迟、零访问轨迹泄露）状态下校验 `< 1 KB` 的 IETF PLANTS 默克尔树证书证明与轻客户端状态证明。
- **核心应用场景**：
  - **跨网 AI 智能体身份与授权（`PQ-ICCSA`）**：为自主智能体绑定统一 `AccountId`、经核验的 DNS 域名主权与最小权限身份 URI。
  - **端到端加密私密工作台（`dMsg 端密`）与机密协作**：结合 MTC 身份锚定与 `PQ-vetKD` 按身份盲化派生会话与加密保险库恢复密钥，彻底消除单点解密托管服务器。
  - **多云零信任服务网格（SPIFFE / `mTLS`）与边缘物联网**：以拜占庭容错门限 CA 替代易成为内网单点突破口的传统自建密钥库。

### 3.2 Track A：公共 WebPKI 合规根（Public WebPKI Compliance Root）

Track A 由独立非营利法人实体 **`QuantumTrust Authority`**（`O=QuantumTrust Authority`）承接 CCADB 与浏览器根库法律审计责任，**从第 0 个区块起在共识代码中硬编码执行 WebPKI 基线规范**：

| 合规维度 | WebPKI / CQRP 规范要求 | QTN 共识内核强制执行机制 |
| :--- | :--- | :--- |
| **扩展密钥用法（EKU）严格隔离** | 严禁将服务器 TLS 认证与邮件保护混用于同一终端证书 | `EndEntityTlsServer` 仅含纯 `id-kp-serverAuth`；`EndEntitySmime` 仅含纯 `id-kp-emailProtection`，状态机拒绝一切混合 EKU |
| **证书含首尾最长有效期** | 2027-03 起上限 `100 天`（含首尾秒），2029-03 起 `47 天` | 闭区间公式 `notAfter = notBefore + days * 86,400 - 1`，硬上限 `<= 100 天`（默认 `90 天 = 3,888,000` 个 2s 块；`shortlived` 短期配置精确为 `7 天 = 604,800 s`） |
| **序列号抗碰撞随机熵** | CA/B Forum BR §7.1 要求至少 64-bit CSPRNG 正熵 | X.509 采用 16 字节正整数 **126-bit** CSPRNG 序列号（网关签发取自 OS CSPRNG，链上交易由 `block_entropy` 与 `tx_index` 确定性派生），PLANTS MTC 采用确定性 `(log_number << 48) \| index` |
| **8 小时新鲜 CAA 授权复核** | 签发前 8 小时内必须验证 DNS CAA 记录 | 挑战前预检并在 ACME `finalize` 时强制复核 `CAA_MAX_AGE_SECS = 8 h` 窗口内的 `0 issue "quantumtrust.network"` 授权 |
| **双层 CRL 与单调递增编号** | 必须维护终端 CRL 与根签名的中间 CA CRL | 自动维护 `/pki/crl.pem`（终端 CRL）与 `/pki/root-crl.pem`（Root 门限签名的 ICA CRL），7 天 `nextUpdate`，每次吊销或满 3.5 天自动重签且 `cRLNumber` 严格递增；订户吊销原因码白名单化为 `{0, 1, 3, 4, 5, 9}` |
| **RFC 9773 动态续期指引（ARI）** | 支持 CA 主动推送紧急替换窗口 | `/acme/renewal-info/{certID}` 常态返回有效期 `2/3` 处的建议续期窗（`Retry-After: 21600`）；一旦吊销，立即切换至 `[now, now + 1h]` |
| **独立第三方镜像共签与硬件过渡** | `CQRP` 要求独立第三方透明日志共签与认证 HSM 托管 | 已完整实现 IETF PLANTS（`draft-ietf-plants-merkle-tree-certs`）RFC 9925 无签名 MTC CA 信任锚（`id-pe-mtcCertificationAuthority-SHA256 = 1.3.6.1.5.5.7.1.38`）、`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67` Standalone 与 0 签名 Landmark-Relative MTC、`CA + >= 2` 独立 Mirror Cosigner 法定人数，以及高度 8（`8,192 B` 不可变瓦片）`C2SP mtc-tlog` 分发；主网推进认证 **FIPS 140-3 Level 3 HSM** 硬件共签与 WebTrust/CCADB 审计 |

---

## 4. 全栈后量子格密码原语

QTN 在核心信任平面彻底淘汰对大整数分解、椭圆曲线离散对数及双线性配对（Pairing）的依赖，全面构建于**模格学习带错问题（Module-LWE, MLWE）**与**模格短整数解问题（Module-SIS, MSIS）**之上。

| 密码子系统 | 门限配置与模数环参数 | 底层困难假设与内部 Core-SVP 估算（待外部审计） | 核心协议职责 |
| :--- | :--- | :--- | :--- |
| **门限 `ML-DSA-65` 证书签名** | Root `11-of-16` ($f=5$) / ICA `9-of-13` ($f=4$)<br>$q = 8{,}380{,}417$ (23-bit NTT), $(K,L)=(6,5)$, $N=1{,}280$ | 标准 FIPS 204 输出（公钥 `1,952 B`，签名 `3,309 B`）；分片具备 `~182-bit` 经典 / `~165-bit` 量子 MLWE 强度 | 经硬件加速可归责 MPC 签发与所有 FIPS 204 / RFC 9881 验证器逐比特兼容的 X.509 证书链与双层 CRL |
| **两轮快速格基 BFT 终局平面** | `43-of-64` ($f=21$, $f+1=22$)<br>$Q_C = 2^{52} - 4095$ (52-bit NTT), $(K_C,L_C)=(10,10)$, $N=2{,}560$ | `FLOOD_BOUND = 2^40` 噪声淹没；`~146.6b` 经典 / `~133.0b` 量子 MLWE；`~144.0b` 经典 / `~130.6b` 量子 MSIS | `2.0 s` 区块状态根终局确认（Purpose 1）与 `PQ-ICCSA` 共识认证（Purpose 2） |
| **Module-MP12 真正离线 `PQ-vetKD`** | 动态 `t-of-n`（`9-of-13` / `11-of-16`）<br>$Q = 2^{30} - 2^{18} + 1$, $(k, m_0, m_1) = (6, 12, 30)$, $\text{sk} = 42$ | `148.0b` 经典 / `134.4b` 量子 Core-SVP 陷门与 FO-IBE；稠密三元 `188.3b / 170.9b` `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE 传输盲化；争议按需触发 `133.30b` `KoalaBear` `VetKdExtractShareAir` | `ValidatedMpk` 发送方 `~30 µs` 0-STARK 纯离线加密 + 接收方乐观 0-STARK 单轮盲化提取可复用身份密钥（`~34 µs` 无限次离线解密），支持 `AccountPrivate`、`VerifiedDomain` 与 `TimeLock` 三类授权域 |
| **传输编码与账户认证** | `cbor2`（RFC 8949）+ `cose2`（RFC 9052 / 9053 / 9964） | `ML-DSA-65`（`COSE -49`, `kty: AKP`）后量子；`ES256`（`COSE -7`, `33 B` 压缩 SEC1）过渡期兼容 | 规范化整数键序列化、开户私钥持有证明（PoP）、链上签名交易与 P2P 鉴权 |

### 4.1 门限 `ML-DSA-65`（零修改兼容 NIST FIPS 204）

在多项式环 $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$（$q = 8{,}380{,}417$）上，分布式 `ML-DSA-65` 必须在执行拒绝采样（校验 $z = y + c \cdot s_1$ 无穷范数与低位进位提示 Hint）时保证中止轮次不泄露私钥分片相关性。QTN 设计了六重硬化机制：

1. **$f+1$ 独立均匀源模 9 求和分片**：由至少 $f+1$ 个参与方（`9-of-13` 为 5 个，`11-of-16` 为 6 个）采样均匀 $\mathcal{U}[-4, 4]$ 多项式并模 9 求和，精确恢复标准 FIPS 204 秘密分布。
2. **满秩 $6 \times 6$ Pedersen 承诺盲化**：预处理盲化矩阵满足可证明可逆满秩条件（$\ker(B^\top) = \{0\}$），消除左核代数消元泄露。
3. **严格截断仅导出高位 $w_1 = \mathsf{HighBits}(Ay)$**：预处理边界绝不输出原始未截断向量 $w$ 或低位残差 $w_0$，封堵格基舍入侧信道。
4. **对冲随机源（Hedged Nonces）、即时清零（`zeroize`）与单槽追责**：任一被拒绝采样的候选槽位在内存中即刻 `zeroize` 擦除；若检测到拜占庭恶意分片，仅需开启争议单槽的一次性掩码即可定位作恶节点，绝不暴露长期 PRF 种子。
5. **每副本独立 `fsync` 预写式墓碑日志（`wal/replica-*.wal`）**：副本在释放任何部分签名分片前必须将单调递增的 `bundle_id` 墓碑物理 `fsync` 落盘，彻底阻断进程崩溃或快照回滚引发的随机数重用（Nonce Reuse）。
6. **独立验签放行与存活副本选人**：聚合出的签名必须先通过独立的 FIPS 204 实现（`fips204` crate）按委员会公钥验签，才能对外发布；运算、Hint 或编码出错（包括故障注入）产生的签名会被扣下，不会流出。签名人从持有该预签名包且当前可达的副本中选取；某一轮遇到不可达副本时，换一个新的预签名包、换上存活副本重试，绝不把用过的包发给另一组签名人。

### 4.2 `43-of-64` 两轮快速格基 BFT 终局平面

由于 FIPS 204 紧致参数在 64 节点并发签名下存在多轮拒绝重试开销，QTN 共识快速平面运行在 52 位 NTT 友好素数 $Q_C = 2^{52} - 4095$（$(K_C, L_C) = (10, 10)$，$N = 2{,}560$）上，采用**噪声淹没（Noise Flooding, `FLOOD_BOUND = 2^40`）两轮无拒绝格签名**：

- 至少 $f+1 = 22$ 个诚实掩码之和在统计上淹没秘密项 $c \cdot s_i$，以固定 **2 轮通信**完成确定性签名，稳定支撑 **`2.0 s` 墙钟出块槽位（每年 `15,768,000` 个槽位）**。
- 所有快速平面掩码与挑战严格绑定域分离六元组 `(purpose, height, view_round, signer_set, state_root, round1_commit_digest)`，确保区块终局签名（Purpose 1）与 SMT 根 / `PQ-ICCSA` 认证签名（Purpose 2）绝不共用掩码。

### 4.3 Module-MP12 真正离线门限机密密钥派生（`PQ-vetKD`，FO IND-CCA2）

QTN 基于 **Module-MP12 格陷门**（`k = 6, m_0 = 12, b = 64, ell = 5, m_1 = 30, sk = 42`，$R_Q = \mathbb{Z}_Q[X]/(X^{256}+1)$，$Q = 2^{30} - 2^{18} + 1 = 1{,}073{,}479{,}681$，`148.0-bit` 经典 / `134.4-bit` 量子 Core-SVP）构建真正离线的门限身份密钥提取与加解密：

1. **发送方纯离线加密（`~30 µs`，`0` STARK、`0` Gas、`0` RPC）**：发送方直接面向静态主公钥 $\mathsf{MPK} = (\rho_A, B = G - A_0 R \bmod Q)$ 与目标授权域（`AccountPrivate`、`VerifiedDomain`、`TimeLock`）执行 Fujisaki-Okamoto IND-CCA2 确定性重加密变换，无需按密文生成任何零知识证明或上链交互。
2. **乐观单轮盲化可复用密钥提取（争议按需触发 58 查询 Proven Johnson-Bound `112 × 4,096` `KoalaBear` `VetKdExtractShareAir`）**：获授权接收方仅需提取 **1 次**可复用身份私钥 $\mathbf{sk}_{\mathsf{id}}$。各参与副本运行主动安全不经意 `SampleG`（`mp12_mpc.rs`，`sample_g_draws = 1`, $\sigma_G = 150, \sigma_{\text{pre}} = 150{,}000, \beta_{\text{sk}} = 1{,}125{,}000$，零公开 `SampleG` 种子）与稠密三元 `Z_Q[Y]/(Y^{2048}+1)` Ring-LWE 传输盲化，在物理 `fsync` `128 B` WAL 墓碑后释放盲化分片（乐观正常路径 `0` STARK，争议裁决按需触发 `58` 查询 `131.70-bit` Proven Johnson-Bound / `134.12-bit` 猜想口径 `VetKdExtractShareAir`）。
3. **代数自检、无限次离线解密（`~34 µs`）与跨届 MPK 不变**：接收方解盲后在本地核验 $[A_0 \mid B]\,\mathbf{sk}_{\mathsf{id}} \equiv \mathbf{u}_{\mathsf{id}} \pmod Q$ 及 $\|\mathbf{sk}_{\mathsf{id}}\|_\infty \le \beta_{\text{sk}}$，即可完全离线解密任意历史与未来密文；在 `t-of-n -> t'-of-n'` 动态重分享后，$\mathsf{MPK} = (\rho_A, B)$ 逐比特保持不变。

---

## 5. 默克尔树证书（MTC）与可重放状态机

### 5.1 恒定 `< 1 KB` 的稠密 IETF PLANTS 缩放定律

在 QTN 的 IETF PLANTS（`draft-ietf-plants-merkle-tree-certs`）默克尔树证书架构下，终端握手不再携带冗长的多级 `3,309 B` `ML-DSA-65` CA 签名链，而是将规范 `MTCLogEntry` 追加写入物理分区的双轨高度 8（`8,192 B` 不可变瓦片）`C2SP tlog-tiles` 树（`Track A 56555.1` `log_number 1..=32768`，`Track B 56555.2` `log_number 32769..=65535`）并承诺至每个终局区块的 `ct_mmb_root`，基于 QTN PEN `56555` + C2SP 日志前缀 OID `1.3.6.1.4.1.64829.2.2`（`SEQUENCE OF IA5String`）+ `0x06` `ML-DSA-44` `c2sp.org/signed-note` Profile 同时支持 Standalone MTC（`ML-DSA-44` `CA + >= 2` 外部独立 Mirror Cosigners，绑定公钥 `key_id` 与镜像独立见证时间戳）与 `< 2 µs` 验签的 `< 1 KB` 0 签名 Landmark-Relative MTC：

| 单地标窗口内证书规模 ($W$) | 包含路径兄弟节点数 | 0 签名 Landmark-Relative `mtcProof` | 传统后量子 X.509 证书链体积 | 握手证明体积缩减比 |
| :--- | :---: | :---: | :--- | :--- |
| `256`（`1` 枚高度-8 瓦片） | `8` | **`~300 B`**（`0` 签名） | `~15,000 – 25,000 B` | **~98% 缩减** |
| `65,536`（`256` 枚瓦片） | `16` | **`~556 B`**（`0` 签名） | `~15,000 – 25,000 B` | **~96% 缩减** |
| `1,048,576`（百万窗口） | `20` | **`~684 B`**（`0` 签名） | `~15,000 – 25,000 B` | **~95% 缩减** |
| `16,777,216`（`16.7M` 窗口） | `24` | **`~812 B`（严格 `< 1 KB`）** | `~15,000 – 25,000 B` | **>94% 缩减** |

即便在千万级单地标窗口下，0 签名 Landmark-Relative `id-alg-mtcProof`（`1.3.6.1.5.5.7.6.67`）依然严格不足 `1 KB`，可装入单个标准以太网帧与 TCP 初始拥塞窗口；带时钟锚定的 12 步强制验证器（`verify_mtc_certificate`）在全离线状态下同时核验信任锚绑定、序列号区间隔离、地标有效性与 CA 签名的 `RevokedSerialRange` 吊销排除。

### 5.2 三根区块状态承诺、`SystemOp` 日志与确定性重放

QTN 严守**“账本是唯一事实来源、严禁块外静默改账”**的工程铁律。每个终局区块头（[RFC-002](storage-architecture-rfc.zh-CN.md)）提交统一状态根承诺，完整覆盖：

- **`state_root`**：统一 17 命名空间活跃状态根（`QtnStateDb::root()`，单根同时支持 `KeyValueProof` 与 `ExclusionProof`，覆盖 `GLOBAL`、`ACCT`、`DELEG`、`RVOTE`、`CERT`、`IDENT`、`DACME`、`SIGNER`、`COMM`、`SLASH`、`REWARD`、`SYSCALL`、`RECEIPT`、`SYSOP`、`THIST`、`BBUF` 与 `BEACON`）；
- **`block_mmb_root` 与 `ct_mmb_root`**：右深折叠（`BackwardFold`）历史区块头 MMB 根与双轨 IETF PLANTS 高度-8 瓦片透明日志承诺根（`MtcDualTrackTiledStore` / `MtcDualTrackFrontier`）；
- [Simplex 门限协议](threshold-protocol-21.zh-CN.md)对付款人、截止高度、执行锁、主密钥用量和历史证据作承诺。每次 vetKD 终局授权消耗预付 50 Gas 中的 10 Gas；失败或过期时向付款人退回余额。签名创世网络中各密钥槽初始处于未激活态，仅在链上委员会自测验证通过后激活。
- **`tx_merkle_root`、`pending_syscalls_root` 与 `receipts_root`**：用户 `COSE_Sign1` 签名交易（或网关费用结算单）、异步门限调用队列及完成/失败退款回执根；
- **`system_ops_root`**：精确记录全部 **17 类强类型系统操作（`SystemOp`）**——包括水龙头注资（`FaucetCredit`）、ACME 开户（`RegisterAccount`）、EAB 赞助商初始化（`SeedSponsorAccount`）、欢迎燃料销毁铸造（`MintGasByBurn`）、证书注册表写入（`UpsertCertRecord`）、高度-8 瓦片 MTC 日志追加（`AppendMtcLogEntry`）、吊销（`RevokeCertRecord`）、证书归属登记（`SetCertOwner`）、身份绑定与取代（`BindIdentity` / `SupersedeIdentity`）、ACME `keyChange` 密钥轮换（`RotateCredential`）、验证者罚没（`SlashValidator`）、随机信标种子提交（`SubmitBeaconSeed`）、后量子时间戳锚定（`AnchorTimestampDigest`）、公共 UTC 时间锁归档（`ArchivePublicTimelockKey`）以及 Simplex 门限命令与订单（`Threshold` / `EnqueueGatewayOrder`）；
- **区块账务根、BFT 可信时钟与双层后量子随机信标**：按 2 秒物理墙钟槽位计算的排放（同槽突发快块排放为 `0`）、`30 天 EMA` 回流额、五池分账明细、保险池超额自动销毁额、全网流通总量、累计永久销毁量、未消耗 `Gas` 总存量、当前铸造汇率与保留底价，以及由提案者无状态种子 `RANDAO` 揭示值与零偏置 `PQ-vetKD` `StrongBeacon` 混合导出的 `block_entropy`（`FastBeacon`）。

通过 `QuantumTrustChain::replay_block`，任何审计节点均可从父状态起逐块确定性重放全部系统操作与交易并复现完全一致的状态根；轻客户端则可通过 `GET /chain/account/{id}/proof` 与 `qtn-cli verify account-proof` 离线校验任意账户余额与状态。

---

## 6. 统一 16 字节 `AccountId` 与不可逆后量子锁（`pq_lock`）

### 6.1 三态严格双射编码与低 32-bit 系统保留区

QTN 在 L1 链账本、Passkey 交易、ACME v2 网关（`kid`）、`PQ-ICCSA` 与 `PQ-vetKD` 之间共享**唯一的 16 字节（128-bit）`AccountId`**：

- **零歧义三态双射**：大端字节数组 `[u8; 16]`（CBOR 编码为 `17 B` 的 `bstr(16)`）、无符号整数 `u128` 与 **22 字符无填充 Base64URL 字符串**构成严格 $1:1$ 双射。由于 $22 \times 6 = 132$ bits 多出 4 个尾部比特，协议强制第 22 个字符必须属于 `{A, Q, g, w}`（正则 `^[A-Za-z0-9_-]{21}[AQgw]$`），彻底封死同一账户对应多个字符串的编码延展性漏洞。
- **系统保留命名空间（`0 ..= u32::MAX`）**：高 96 bits 全零的低位区间在 Base64URL 下统一以 `AAAAAAAAAAAAAAAA`（16 个 `'A'`）开头，永久保留给无私钥系统账户且禁止任何外部交易冒充或注册，包括：`ZERO = 0`、`SIGNER_POOL = 1`（`40%` 签名池）、`ARCHIVE_POOL = 2`（`15%` 归档镜像池）、`INSURANCE_POOL = 3`（`3%` 误签保险池）、`TREASURY_POOL = 4`（`7%` 合规国库池）、`GATEWAY_PROPOSER = 5`、`VALIDATOR_POOL = 6`（`35%` 验证者池）、内置模块 `SYS_QTN = 0x0100`..`SYS_GOVERNANCE = 0x0105`，以及主网严禁启用的测试保留段 `TESTNET_RESERVED_START = 0x8000_0000`。

### 6.2 尾部 `nonce` 单次置换 15 倍靓号加速与零私钥外包算号

普通用户账户（严格 `> u32::MAX`）由规范化初始公钥与 128-bit `nonce` 确定性导出：

$$\mathsf{AccountId} = \mathsf{SHA3\text{-}256}\big(\texttt{"QTN-ACCOUNT-ID|"} \parallel \mathsf{i32be}(\mathsf{alg}) \parallel \mathsf{u32be}(|\mathsf{pk}|) \parallel \mathsf{pk} \parallel \mathsf{u128be}(\mathsf{nonce})\big)[0..16]$$

将 `nonce` 置于哈希原像**末尾**带来了针对后量子大公钥的关键性能优化：

- `ML-DSA-65` 公钥长 `1,952 B`（连同 `23 B` 域前缀共 `1,975 B`）。SHA3-256 海绵吸收速率（Rate）为 `136 B`。
- 前 `14` 个完整 `136 B` 分块（`1,904 B`）仅取决于静态公钥，剩余尾部 `71 B` 加上 `16 B` `nonce` 合计仅 **`87 B < 136 B`**（同样地，`ES256` 为 `72 B`、`ML-DSA-44` 为 `127 B`、`ML-DSA-87` 为 `47 B`，全部严格小于 `136 B`）。
- 算号器只需预吸收一次公钥并克隆 `~224 B` 海绵状态，每次尝试新 `nonce` **仅需执行 1 次 `Keccak-f[1600]` 置换（相较首部 `nonce` 的 15 次置换实现精确 `15×` 提速）**；且因输入仅含公钥，机构可将前缀搜索安全外包给不可信 GPU 集群而**零私钥泄露风险**。
- 新账户上链（`RegisterAccount`）强制校验由初始私钥签署的 `COSE_Sign1` 持有证明（PoP，域标签 `QTN-ACCOUNT-POP-V5|`），彻底阻断内存池抢注与参数篡改。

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
- **多节点并发挑战与 MPIC 演进**：网关先执行带 CNAME 链追踪的 RFC 8659 `CAA` 授权核验与私网 IP SSRF 阻断，再由 dACME 证明者并发校验 `HTTP-01` 或纯 Rust RFC 1035 `DNS-01`（支持 `*.example.com` 通配符域名）。每个目标 DNS SAN 都须各自取得不同证明者的 BFT 法定数见证（`dacme_quorum()` = `n − ⌊(n − 1)/3⌋`，devnet 为 13 个证明者中的 9 个；不足则返回 `DACME_QUORUM_REQUIRED`），该法定数独立于 `9-of-13` ICA 签名委员会，签名组也不从证明者中选取。devnet 上由副本守护进程兼任证明者，同一主机、同一解析器；主网将改由 L1 验证者以跨自治系统（Multi-ASN）的多视角交叉核验（MPIC）出具证明。

### 7.2 链上主权身份注册表与 `PQ-ICCSA` 跨网智能体凭证

面向跨组织协作的自主 AI 智能体与微服务网格，QTN 在链内核维护统一的**身份注册表（`IdentityRegistry`）**，按四类命名空间实施确定性授权与单块原子取代（旧记录自动以 `superseded (4)` 原因吊销，令过期离线证明即时失效）：

| 身份 URI 形态 | 链上所有权与核验规则 |
| :--- | :--- |
| **`scheme://<dns-name>/...` 与 `did:web:<dns-name>`** | 调用账户必须持有该 `<dns-name>` 的新鲜有效 dACME 域名控制权授权证明；域名易主后凭新 DNS 证明可合法接管 |
| **`qtn://<AccountId>/...`** | 账户专属命名空间，仅该 `AccountId` 本人可注册、轮换与吊销 |
| **`urn:<nid>:<nss>` 与非 Web `did:<method>:<id>`** | 先到先得，注册后仅归属原所有者；即使主动吊销凭证仍保留命名所有权，防止恶意抢注顶替 |
| **`dns:...`** | 系统内核保留供 ACME 域名验证内部绑定使用，禁止外部手工抢注 |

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

基础槽位排放废除剧烈冲击安全预算的“减半悬崖”，采用**纯整数 30 天步进指数衰减公式**（`2 s` 墙钟槽位，每年 `15,768,000` 槽位，步长 `EMISSION_DECAY_STEP_BLOCKS = 1,296,000` 槽位，乘数 `977,469,294 / 10^9`，半衰期 $T_{1/2} \approx 2.5\text{ 年}$）：

$$R_{\text{base}}(h) = R_{\text{tail}} + \left\lfloor (R_{\text{init}} - R_{\text{tail}}) \cdot \left(\frac{977{,}469{,}294}{10^9}\right)^{\lfloor h / 1{,}296{,}000 \rfloor} \right\rfloor$$

排放从初始 $R_{\text{init}} = 1.50\text{ QTN/slot}$ 平滑收敛至永续安全保底尾部 $R_{\text{tail}} = 0.25\text{ QTN/slot}$（折合 **`3,942,000 QTN/年`**），按实际经过的墙钟槽位数计发（单块最多追补 `1,800` 槽位 = 1 小时）。

- **零销毁基准供应轨迹**：即使假设全网零销毁，年末总供应量在 Y1 为 `121.35M`（`21.35%`）、Y5 为 `173.64M`（`5.91%`）、Y10 为 `206.83M`（`2.67%`）、Y20 为 `250.46M`（名义年化通胀收敛至 **`1.64%`** 并持续趋近于零）。
- **动态“销毁 vs 低尾部”净通缩翻转**：不设人为硬顶（避免远期安全预算枯竭），当稳态年销毁量超过 **`5,256,000 QTN/年`**（$3{,}942{,}000 / 0.75$）时，全网进入**绝对净通缩**；例如在年销毁 `50,000,000 QTN` 的规模化需求下，扣除 `3.942M` 尾部排放与 `12.50M`（`25%`）回流激励后，年净供应量变化为 **`-33,558,000 QTN/年`**。

### 8.3 对称单跳 `Gas` 账本、法币解耦与 `0-Gas` 预付吊销表

QTN 在链上彻底解耦法币/稳定币逻辑且**不设任何特权链上 Sponsor 角色**，所有账户对称持有两个无符号整数燃料桶：

1. **`minted_gas`（单跳可转，纯销毁铸造）**：调用 `BurnQtnForGas` 将 `QTN` **100% 永久销毁**（严禁反向兑回 `QTN`）后铸入目标账户的 `minted_gas`。当发送方 `total_gas() == 0` 且持有充足 `QTN` 时，`BurnQtnForGas` 自动内联多铸并消耗 `1 Gas` 交易费，彻底杜绝“有币无气”软锁死。
2. **`received_gas`（零跳仅消费，优先扣减）**：`minted_gas` 可通过 `TransferGas` **精确单跳转移一次**进入接收方的 `received_gas`（用于账户迁移或向链下 Web2 法币代付商退单回收），`received_gas` **永远优先于 `minted_gas` 消耗且严禁再次转出**，从协议层根除 `Gas` 二级投机市场。

单区块容量上限为 `MAX_BLOCK_GAS = 10,000 Gas`，各项操作按物理资源与门限签名开销固定计价：

| 操作类别 | 固定成本（`Gas`） | 创世基准折算（`@ 0.01 QTN/Gas`） | 协议定价与安全设计说明 |
| :--- | :---: | :---: | :--- |
| **轻量状态交易**（转账、`BurnQtnForGas`、`TransferGas`、汇率投票、质押/委托/领奖、Passkey 轮换与链上 `pq_lock`、开户、设守护人） | **`1`** | `0.01 QTN` | 单次 `COSE_Sign1` 验签与 `AccountState` 状态叶更新（注：ACME 网关 `keyChange` 作为日志化 `SystemOp` 不扣减交易 `Gas`） |
| **7 天短期 MTC 证书注册**（`shortlived: true`） | **`2`** | `0.02 QTN` | 鼓励 Chrome `CQRP` 7 天短期自动化高频续期 |
| **标准 90 天 MTC 证书 / `PQ-ICCSA` 注册与轮换** | **`5`** | `0.05 QTN` | 高度-8 瓦片透明日志与活跃注册表写入（最长 100 天状态驻留） |
| **证书 / ACME / `PQ-ICCSA` 紧急吊销（`RevokeCert`）** | **`0`（免费）** | **`0.00 QTN`（网关豁免限流）** | **签发时已完成预付；网关 `/acme/revoke-cert` 与 `/pki/iccsa/revoke` 永不因余额为 `0` 或限流受阻** |
| **`PQ-vetKD` 门限机密密钥派生** | **`50`** | `0.50 QTN` | `9-of-13` 稠密三元 Ring-LWE 盲化 Module-MP12 身份密钥提取 + 争议按需触发 `VetKdExtractShareAir` 追责 |
| **`9-of-13` 门限 `ML-DSA-65` X.509 短期证书（7 天）** | **`80`** | `0.80 QTN` | 交互式拒绝采样门限签名 + 双层 CRL 维护（较 90 天享 `33%` 折扣） |
| **`9-of-13` 门限 `ML-DSA-65` X.509 标准证书（90 天）** | **`120`** | `1.20 QTN` | 多节点 dACME 见证 + `9-of-13` `ML-DSA-65` 签名 + 90 天 CRL 状态追踪（经济引导向 MTC 迁移） |

### 8.4 `75%` 永久净销毁、`25%` 30 天 EMA 回流与防刷量数学保证

用户铸造 `Gas` 销毁的每一枚 `QTN` 中，**`75%` 永久退出流通**，仅 **`25%`（$\alpha = 0.25$，`BURN_RECYCLE_BPS = 2,500`）** 在每个 24 小时纪元（`EPOCH_BLOCKS = 43,200` 块）收盘时滚入 30 天整数指数移动平均追踪器（$\text{EMA}_t = \lfloor (29 \cdot \text{EMA}_{t-1} + B_{\text{epoch}}) / 30 \rfloor$，且严格排除保险池溢出销毁额），并在后续区块中按经过槽位平滑释放至五大服务池。

由于验证者不收取任何单块直接小费，即便某一垄断卡特尔控制全网 $\sigma \in (0, 1]$ 的全部五池权重并自刷销毁 $B$ 枚 `QTN`，其跨越无限周期可回收的毛上限亦不超过 $\sigma \cdot \alpha \cdot B \le 0.25 B$，净损益恒满足 $\Delta = (\sigma \cdot \alpha - 1) B \le -0.75 B < 0$。因此任何刷量套利在数学上必定净亏至少 `75%`。

### 8.5 五池服务证明分配（`35 / 40 / 15 / 7 / 3`）、分层解绑与罚没闭环

每块排放总额（`R_base + burn_recycled`）按刚性比例注入五个无私钥系统保留池（拒绝一切 `veToken` 贿选）：

| 系统保留池（`AccountId`） | 分配比例 | 解绑冷却期与上限护栏 | 服务证明职责、收益提取与溢出处理 |
| :--- | :---: | :--- | :--- |
| **`SIGNER_POOL` (`1`)**<br>L2 门限与 HSM 签名池 | **`40%`** | **28 天超长解绑期**（`1,209,600` 块），参考最低保证金 `100 QTN` | 托管 Root/ICA 门限签名与 `PQ-vetKD` 分片，承担最高合规与审计追责风险；按 `is_l2_signer` 自质押比例计入可提取奖励（`ClaimStakingRewards`） |
| **`VALIDATOR_POOL` (`6`)**<br>L1 验证者与 dACME 池 | **`35%`** | **14 天解绑期**（`604,800` 块），单运营商 **`15%` 奖励软顶** *（当前原型仅预留常量）* | 驱动 `43-of-64` 快速格基终局与多视角域名核验；按 `locked_bond + delegated` 比例累积可提取奖励，余数精确结转确保 `池余额 == 待领总额 + carry` |
| **`ARCHIVE_POOL` (`2`)**<br>MTC 归档与独立镜像共签池 | **`15%`** | 服务保证金准入与高可用考核 | 激励完整区块与瓦片历史托管、双层 CRL/ARI 低延迟分发以及 `C2SP mtc-tlog` `CosignedSubtree` 独立第三方镜像共签 |
| **`TREASURY_POOL` (`4`)**<br>合规国库池 | **`7%`** | 协议代码硬编码上限 **`<= 10%`**（`TREASURY_POOL_MAX_BPS = 1,000`） | 专项覆盖 Track A 年度 WebTrust / ETSI 审计、认证 FIPS 140-3 Level 3 HSM 运维与形式化密码审计 |
| **`INSURANCE_POOL` (`3`)**<br>PKI 误签保险池 | **`3%`** | 动态上限为**当前总流通量的 `5%`**（`INSURANCE_POOL_CAP_BPS = 500`） | 承接创世 `5M QTN` 种子、`3%` 日常注入与 `50%` 罚没金；**一旦池余额超出总供应量 `5%`，溢出部分自动永久销毁（`insurance_overflow_burned_uqtn`）且不计入 EMA 回流** |

**反逃逸确定性罚没（Slashing）**：验证者或签名节点一旦发生双签、伪造域名核验或注入恶意门限分片，`slash_validator` 优先扣减 `locked_bond_uqtn` 并自动穿透扣减处于解绑冷却期内的 `unbonding_uqtn`（杜绝作恶后抢先解绑逃逸）：罚没金额 **`50%` 永久销毁 + `50%` 注入 `INSURANCE_POOL`**。

### 8.6 零预言机双层动态 `Gas` 汇率控制器（`GasRateState`）

为在不依赖外部法币预言机的前提下兼顾冷启动防跌穿与抗巨鲸囤气拥塞，内核实行全整数双层汇率控制：

1. **下层保底汇率 `r_reserve`（`reserve_rate_uqtn`）**：有效质押 `> 0` 的活跃验证者通过 `COSE_Sign1` 签署 `SetReserveGasRateVote` 交易提交报价（无需 SSH 登录或重启守护进程，创世 `0.01 QTN/Gas = 10,000 uQTN`，全局边界 `[100, 10,000,000] uQTN`）。每 24 小时纪元取**质押加权 50% 中位数**（可抵御 `< 1/3` 拜占庭极端报价操纵），单纪元限幅 **`±12.5%`**。
2. **上层存量—流量双压控制器（Stock-Flow Dual-Pressure）**：每 `1,800` 块（约 1 小时，目标产能 $C_{\text{target}} = 10{,}000\text{ Gas/h}$，单窗铸造硬顶 $2\times = 20{,}000\text{ Gas}$），有效需求 $D_{\text{eff}}$ 同时计入当窗最大流量与超出 24 小时缓冲池（$24 C_{\text{target}} = 240{,}000\text{ Gas}$）的未消费悬顶存量压力：

$$P_{\text{stock}} = \begin{cases} 0 & \text{若 } \mathsf{TotalGas} \le 24 C_{\text{target}} \\ \max\!\left(1,\; \left\lfloor \dfrac{\mathsf{TotalGas} - 24 C_{\text{target}}}{8} \right\rfloor\right) & \text{若 } \mathsf{TotalGas} > 24 C_{\text{target}} \end{cases}, \qquad D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$$

   当 $D_{\text{eff}} > C_{\text{target}}$ 时，`mint_rate_uqtn` 按比例上调（每小时最高 **`+12.5%`**）；当 $D_{\text{eff}} < C_{\text{target}}$ 时，**仅在 $\mathsf{TotalGas} \le 24 C_{\text{target}}$（悬顶刹车未触发）的前提下**按比例下调（最高 **`-12.5%`**），且在任何时刻严格满足 `mint_rate_uqtn >= reserve_rate_uqtn`。哪怕攻击者以恰好等于 $C_{\text{target}}$ 的速率静默囤积而不消费，存量压力项也会持续推高铸造汇率直至 `10.0 QTN/Gas` 封顶。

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
| **容错量子计算机攻击（Shor / Grover）** | 证书与交易采用 FIPS 204 `ML-DSA-65`（RFC 9881 / RFC 9964），终局与 Module-MP12 `PQ-vetKD` 采用高维模格 MLWE/MSIS（内部量子 Core-SVP 估算 `~130–165 bits`），默克尔树与账户派生统一采用 `SHA-256` / `SHA3-256` |
| **经典密钥过渡期降级攻击** | 账户级不可逆 `pq_lock` 棘轮 + `LOCKOUT_GUARD` 防自锁校验，一旦开启在链内核与 ACME 网关同步永久阻断 `COSE -7`（`ES256`） |
| **宿主机崩溃重启引发门限 Nonce 重用** | 对冲随机源（Hedged Nonces）+ 释放份额前强制 `fsync` 落盘单调 WAL 墓碑（`qtn-signer` 采用 `128 B` `fixed::Journal` 定长帧，单机模拟器采用 `wal/replica-*.wal`）+ 被拒槽位即时 `zeroize` |
| **内存池开户抢注与编码延展性攻击** | 严格第 22 字符 `{A, Q, g, w}` 校验、`33 B` 压缩 SEC1 规范化公钥、禁止向未注册地址转账，以及强制 `COSE_Sign1` 开户持有证明（PoP） |
| **自买自卖刷量骗取通胀回流或静默囤积 `Gas`** | `75%` 永久净销毁使任意质押占比下刷量必亏 $\ge 75\%$；`24×` 悬顶存量压力与下行刹车彻底瓦解低价静默囤气 |

### 10.2 三级成熟度分层与主网前置门槛（未经外部审计严禁直接用于生产）

当前代码库明确区分**三级部署与信任边界**：*（1）* 单机 ACME 联调模拟器（`qtn-core --serve --dev-single-host-direct-sign --dev`，未显式传入 `--dev` 时严格失败关闭，其开发密钥由 `genesis_seed` 确定性派生，运行于独立隔离金库 `vaults/{root,ica,mirrors}/` 与外部独立 HTTP `MtcMirrorCosignerDaemon`）；*（2）* 多进程分布式 BFT 与门限节点栈（基于 Commonware `simplex` + `X25519 + ML-KEM-768 + ML-DSA-65` 后量子混合传输与四支柱 `QtnStorageEngine` 的 `qtn-validator`、RFC 9106 `Argon2id` `qtn-signer --passphrase-file`、`qtn-gateway`，以及统一主动安全 `GF(2^4) \subset GF(2^128)` 位切片 MPC + 58-query Proven Johnson-Bound `ZkSignDisputeProofV4` / `ReshareDeal/AccAir`、Module-MP12 真正离线 FO-IBE + 乐观 `PQ-vetKD` 与双轨高度-8 瓦片 IETF PLANTS MTC 日志——注：开发期内部协议/存储/金库格式号在公开测试网创世时将统一重置为 `1`）；*（3）* 上线主网前必须跨越的四道认证门控：

1. **外部独立第三方密码学审计**：对统一诚实多数恶意安全位切片 MPC 引擎（`bitsliced_mpc` / `qtn-mpc`）、分布式私有 `SampleG` `pq_vetkd` 及 `KoalaBear` 5 次扩域 Plonky3 AIR 约束取得正式独立第三方审计签字。
2. **运维方授权 `SystemOp` → 全量去中心化用户/验证者签名交易**：单机 ACME 模拟器侧生成的 `SystemOp` 由网关运维方授权封入区块（水龙头与欢迎赠送默认关闭，仅 `--dev` 开启）；主网须在全部入口消除运维方特权操作并配套多运营商 `BlockArchive` 归档镜像。
3. **单解析器域名校验 → 跨自治系统（Multi-ASN）MPIC 交叉核验**：当前 `HTTP-01`、`DNS-01` 与 `CAA` 经单一网络视角发起查询；主网须由 L1 验证者满足 CA/B Forum 跨 ASN 多视角交叉核验（MPIC）并支持 `TLS-ALPN-01`。
4. **Track A 认证 HSM、浏览器互通联调与合规审计**：当前 Track A 运行于纯软件原型（`fips_140_3_l3_hsm_attested = false`）；正式申请浏览器入根前须切换至认证 **FIPS 140-3 Level 3 HSM**、完成浏览器 MTC 互通验收与独立 WebTrust / ETSI / CCADB 年度审计，并补齐浏览器原生 WebAuthn 断言验签与守护人时间锁多签恢复交易。

---

## 11. 四阶段门控主网路线图

QTN 拒绝以营销日历倒推安全发布，严格按**可公开复核的安全与合规准出门控（Exit Gates）**推进：

| 演进阶段 | 核心工程范围 | 准出安全门控（Mandatory Exit Gate） |
| :--- | :--- | :--- |
| **Phase 0：全栈核心子系统与多节点 BFT 原型底座**<br>*（仓库当前已落地）* | 开源 `qtn-zk`（`KoalaBear` 5 次扩域 + SIMD LogUp STARK）、`qtn-core`、`qtn-mpc`、`qtn-node`（Commonware `simplex` BFT、有界单调时钟 + `RANDAO`、混合后量子 P2P、四支柱 `QtnStorageEngine`）与零依赖 `qtn-cli`；49 条网关路由 + 7 条 Simplex 门限路由；统一 16B `AccountId`；Module-MP12 离线 FO-IBE `PQ-vetKD`、零偏置 `StrongBeacon`、公共 UTC 时间锁与后量子 TSA；双轨 IETF PLANTS 高度-8 瓦片 MTC；动态 ARI、双层 CRL 与纯整数 E-RoT 经济内核 | 可复现格密码/STARK 安全核算脚本、门限轻量验收、OpenSSL 4.1+ 独立 X.509v3/CRL 核验、16 阶段实机 ACME E2E 与拜占庭 + `storage::faulty` 混沌测试全绿通过 |
| **Phase 1：密码加固与公开多机测试网**<br>*（公开测试网创世时版本号统一重置为 `1`）* | 单一诚实多数恶意安全位切片 MPC 引擎收敛、私有 `SampleG` 与稠密 `tpk` `PQ-vetKD` + 乐观 STARK、共识与瓦片日志增量 $O(\Delta)$ 内存/组提交 I/O 优化、跨分布式 L1 验证者的多 ASN MPIC 域名校验网络及首轮独立第三方密码学审计 | 跨云独立验证者与门限签名集群经广域网混沌故障注入持续零分叉运行，全部严重/高危密码审计发现项闭环修复 |
| **Phase 2：Track B 主权主网上线**<br>*（Track B Sovereign Mainnet）* | QTN 主网创世启动（`100M QTN` + `5M INSURANCE_POOL` 首日种子）；Track B 正式投产服务 `PQ-ICCSA` AI 智能体、`dMsg 端密` 加密工作台、离线 `PQ-vetKD` 与多云零信任 `mTLS`；发布多语言轻客户端 SDK | 无发牌方创世仪式公开可复核存证发布，链上双层汇率控制器、L2 节点准入与五池奖励结算稳定运行 |
| **Phase 3：Track A HSM 硬件仪式与公共根库准入**<br>*（Public WebPKI & `CQRP` Inclusion）* | `QuantumTrust Authority` 在经认证的跨司法辖区 FIPS 140-3 Level 3 HSM 集群上执行见证仪式，完成浏览器 MTC 互通验收与 WebTrust / ETSI 年度审计，向 Chrome `CQRP`、Mozilla 与 Apple 提交根库申请 | 取得无保留意见 WebTrust / ETSI 审计报告，正式进入主流公共浏览器抗量子信任锚列表 |

---

## 12. 结语与规范性参考文献

当量子计算瓦解经典公钥密码的数学地基、自主 AI 智能体将机器间高频身份互信推向百亿级规模时，互联网需要的不是给旧时代的单点密钥库换上一把体积膨胀十余倍的后量子锁。

**QuantumTrust Network** 给出了从底层数学到顶层治理自洽的开源答案：以**格密码门限委员会**终结单点密钥库托管风险，以 **`< 1 KB` 默克尔树包含证明**破解后量子握手膨胀困局，以**副本端零知识校验的 `PQ-vetKD`** 为每个账户与跨网智能体赋予无托管机密密钥派生能力，并以**纯整数确定性、`0-Gas` 预付紧急吊销、纯销毁铸造均衡的 E-RoT 经济模型**让全球公共信任基础设施实现长期内生自维持。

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
