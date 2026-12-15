# QuantumTrust Network (QTN) · 生态参与主体、治理边界与权责规范

**[English](governance-and-roles.md) | [简体中文](governance-and-roles.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [协议与密码学蓝图](blueprint.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **状态**：活跃开发基线（与 `qtn` 仓库当前代码实现一致；公开测试网启动时内部协议与存储版本号将统一重置为 `1`）
> **适用范围**：`QuantumTrust Network` 主网上线后的多主体治理架构、链上密码学/经济学权责边界，以及对接公共浏览器根证书库（CCADB / Chrome CQRP / Mozilla / Apple）所需的链下法律契约映射。
> **合规声明**：本文档为协议架构与治理机制设计规范，旨在对齐密码学状态机与行业标准（RFC 3647 / CA/B Forum BR / WebTrust / ETSI），不构成针对特定司法辖区的执业法律意见；主网正式法律文本须由基金会执业律师审定。

---

## 1. 核心架构背景：双层契约体系与双轨信任根

QuantumTrust Network（`QTN`）上线主网后的主体关系之所以比普通 L1 公链或传统商业 CA 更复杂，根源在于它同时横跨**两套执行逻辑完全不同的治理与责任体系**：

1. **链上密码学与经济约束体系（Code-Enforced Regime）**：由确定性整数共识（PoS-BFT）、门限格密码（`11-of-16` / `9-of-13` / `43-of-64`）、可罚没质押（Slashing）、纯销毁铸造一跳燃料（Pure-BME `Gas`）以及链上误签保险池（`INSURANCE_POOL`）自动刚性执行，无需人工裁量。
2. **链下公共 WebPKI 法律与合规审计体系（Law & Audit-Enforced Regime）**：公共浏览器根证书库（CCADB / Chrome CQRP）**只承认具备明确法律责任主体的签发机构（`O=QuantumTrust Authority`）**、遵循 RFC 3647 编写的《证书策略与认证业务声明》（CP/CPS）、经认证的 `FIPS 140-3 Level 3 HSM` 硬件托管以及年度 WebTrust / ETSI 独立审计报告，不与匿名验证者集合直接建立信赖关系。

围绕 **Track A（公共 WebPKI 合规根）** 与 **Track B（原生主权根，优先上线服务机器间零信任与机密密钥派生）**，生态由 **9 类核心参与主体**构成闭环：

```mermaid
flowchart TB
  subgraph OffChain["链下法律、审计与法币商业层"]
    Roots["浏览器根库与审计机构 (CCADB / WebTrust / ETSI)"]
    Auth["非营利信任根基金会 (QuantumTrust Authority)"]
    Sponsor["无许可 Web2 商业代付商 (EAB Sponsors)"]
  end

  subgraph OnChain["链上 PoS-BFT 共识与门限服务层"]
    L1["L1 验证与多视角 dACME 节点 (35% 激励池)"]
    L2["L2 门限与 FIPS HSM 签名节点 (40% 激励池)"]
    Arc["MTC 归档与独立镜像共签方 (15% 激励池)"]
    Del["QTN 持有人与委托质押者 (Delegators)"]
  end

  subgraph Demand["需求消费与信任依赖层"]
    Sub["证书订户与应用调用方 (域名方 / AI Agent / dMsg 端密)"]
    RP["依赖方 (公共浏览器 / 离线轻客户端服务)"]
  end

  Roots <-->|"CP/CPS 合规审计与根库准入"| Auth
  Auth <-->|"HSM 托管 SLA 与合规拨款 (7% 国库池)"| L2
  Del -->|"委托质押 QTN (14d 解绑 · 共担罚没风险)"| L1
  Sub -->|"法币采购或自购 QTN 销毁铸造 Gas"| Sponsor
  Sponsor -->|"BurnQtnForGas / EAB 代付 (零链上特权)"| OnChain
  OnChain -->|"ACME v2 签发证书 / PQ-vetKD 派生 / 0 Gas 吊销"| Sub
  Sub -->|"出示证书与 <1 KB 默克尔证明"| RP
  Arc -->|"历史透明树证明与独立镜像共签"| RP
```

---

## 2. 九大核心参与主体全景权责总表

| 参与主体 | 生态角色定位 | 核心收益 / 权利来源 | 核心资产或责任抵押 | 违约 / 失职后果 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 信任根基金会** (`QuantumTrust Authority`) | Track A 法定 CA 主体与开源协议守护者 | 创世 `20%` 治理储备 + `7%` 合规国库池（硬顶 `10%`） | 法定主体信誉、CCADB 根席位、CP/CPS 法律承诺 | 根证书被浏览器停信、承担合规与审计法律责任 |
| **2. L2 门限 / HSM 签名商** | 根/签发 CA 门限签名与 `PQ-vetKD` 份额节点 | 五池最高权重 **`40%`**（`SIGNER_POOL`） | 自质押 `QTN`（**28 天**解押期）+ 认证 HSM 硬件 | 链上 `50%` 销毁 / `50%` 入保险池罚没；Track A 链下连带追偿 |
| **3. L1 验证与 dACME 节点商** | 区块终局出块与多 ASN 域名控制权核验 | 五池 **`35%`**（`VALIDATOR_POOL`）+ 底价汇率投票权 | 自质押与受托 `QTN`（**14 天**解押期，单商 `15%` 软顶） | 双签或伪造域名核验触发质押罚没 |
| **4. MTC 归档与镜像共签方** | 透明树全量归档与 CQRP 独立第三方共签 | 五池 **`15%`** + 外部 CA 共签服务收入 | 质押保证金与高可用存储带宽 SLA | 扣减服务激励、移出受信任镜像见证集 |
| **5. Web2 商业代付商** (`EAB Sponsors`) | 链下法币收单与企业级免持币接入渠道 | 链下法币服务差价与增值运维费（链上零特权） | 自购 `QTN` 库存、链下 KYC / 反欺诈与退单资金池 | 自行承担链下坏账；退回的 `received_gas` 不可二次转卖 |
| **6. `QTN` 委托质押者** (`Delegators` / `Guardians`) | 网络经济安全资本供给方与可选守护人 | 按比例分得 L1 验证池奖励（无免费 `Gas`、无贿选权） | 锁定委托的 `QTN`（**14 天**解绑冷却） | 主网与所选验证者按比例共担罚没 *（当前原型仅扣减验证者自质押）* |
| **7. 证书订户与应用调用方** (`Subscribers`) | 域名所有者、AI Agent 网络、加密应用 | 无许可签发、`pq_lock` 防降级、永久 **`0 Gas` 紧急吊销** | 预铸 `Gas` 成本、《订户协议》域名真实性与护钥义务 | 虚假申请、私钥泄露或违规用证将被强制吊销 |
| **8. 依赖方与根库监管方** (`Relying Parties`) | 校验端（浏览器、服务网格、轻客户端） | 离线验签、CRL/MTC 查验、在保险规则内申请误签赔付 | 遵守《依赖方协议》的证书链、有效期与吊销核验义务 | 忽略已发布的 CRL 或过期高度导致的损失自行承担 |
| **9. 核心研发与安全审计方** | 协议实现、形式化证明与 WebTrust 审计 | 创世团队 `18%`（1+4 年解锁）/ 生态基金 `35%` / 审计费 | 多年期代币锁仓（Cliff + 线性释放）与职业审计资质 | 代码缺陷致生态受损；审计失职吊销执业背书 |

---

## 3. 各参与主体的具体权利与刚性义务深度界定

### 3.1 非营利信任根基金会（`QuantumTrust Authority`）

基金会是连接“去中心化 PoS-BFT 账本”与“浏览器根证书库监管”的法定桥梁，必须在组织章程上保持非营利属性、财务透明与密码学中立。

- **权利清单**：
  1. **法定根主体代表权**：作为 `O=QuantumTrust Authority`（`CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`）的唯一法律注册实体，向 Chrome（CQRP）、Mozilla、Apple 与 CCADB 提交根库准入与年度合规续期文件。
  2. **合规国库预算统筹权**：按协议规则管理创世 `20%`（`20,000,000 QTN`）非营利基金会储备及持续排放的 **`7%` 合规国库池（`TREASURY_POOL`，协议硬顶 `TREASURY_POOL_MAX_BPS = 10%`）**，专项覆盖 WebTrust / ETSI 年度审计、FIPS 140-3 Level 3 HSM 认证采购、外部密码学形式化审计与安全赏金。
  3. **CP/CPS 制定与 Track A 紧急熔断权**：制定并维护符合 RFC 3647 的《证书策略与认证业务声明》（CP/CPS）；签约并准入 Track A 硬件共签法人节点；当中间签发 CA 出现重大合规风险时，按 CP/CPS 触发由根签名的中间 CA 吊销列表（`/pki/root-crl.pem`）。
- **义务清单**：
  1. **零单点后门与不越权义务**：严禁在区块外静默篡改账本状态（所有网关与治理操作必须以可重放区块内的签名交易或类型化 `SystemOp` 呈现）；无权解锁或降级已启用 `pq_lock` 的账户；严禁以任何形式留存可单方重构门限根私钥的备份份额。
  2. **双轨业务物理隔离义务**：确保实验性原语（如单密钥查询上限 `2^20` 的 `PQ-vetKD`）与无需浏览器批准的 Track B 业务，同 Track A 公共 WebPKI 根（严格限定纯 `id-kp-serverAuth` EKU、有效期 `<= 100 天`）保持密钥与合规边界彻底隔离。
  3. **公开披露与 Bugzilla / CCADB 响应义务**：在 CA/B Forum 规定时限内响应安全质询、如实提交事后根因分析报告（Incident Report），并公开国库池链上拨付账目。

### 3.2 L2 门限密码学与 FIPS HSM 签名节点商（`40%` `SIGNER_POOL`）

各签发方负责预签名包、订单证据和 CRL 调度。vetKD 持份者分别持久化新增材料并确认同一承诺表，再由交易提交方签名提交。待提案终局后各持份者核对并启用新容量。详见[补池步骤](threshold-protocol-21.zh-CN.md#pool-replenish)。

L2 签名商直接托管根（`11-of-16`）、签发 CA（`9-of-13`）门限 `ML-DSA-65` 份额以及 `PQ-vetKD`（`9-of-13`）机密派生份额，承担全网最高的安全基线责任，因此享有五池中最高的 **`40%`** 分配权重。

[Simplex 门限协议](threshold-protocol-21.zh-CN.md) 规定每个密钥槽同时最多有一次待决换届，轮换序号单调递增。激活时复核资格。超时允许中止，处罚需有可独立验证并能归属事发届的证据。 持份者在锁定前联署确切的 MPC 名单。签名可验证且与历史输入绑定的错误份额证明或矛盾承诺可归责。沉默本身不受处罚。冻结名单中的成员联署自测授权。换届激活交易核销已终局的自测回执后，新届才能承接业务。逐人检查实际投票者和贡献者的质押。批次锁定不延长证据窗口。

- **权利清单**：
  1. **最高权重服务收益权**：按 `is_l2_signer = true` 账户的有效自质押比例，实时累积并提取 `SIGNER_POOL`（占基础排放 + 30 天 EMA 回流总额的 `40%`）质押奖励（`ClaimStakingRewards`）。
  2. **故障闭锁（Fail-Closed）合规拒签权**：当待签请求缺少链上终局区块背书、同根 `QtnStateDb` 状态证明、EKU 隔离或 `<= 100 天` 有效期红线、8 小时内新鲜 CAA 证据，或 `PQ-vetKD` 请求缺少合法 `VetKdIdentityScope` 授权时，节点必须且有权拒绝释放部分份额。
- **义务清单**：
  1. **28 天超长解押锁定期**：执行 **`28 天`（`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS = 1,209,600` 块）** 解押冷却期（为 L1 节点的 2 倍，且不可被普通委托解押交易缩短），确保任何滞后暴露的违规签发或审计异常在取证期内仍可全额追溯罚没。
  2. **认证 HSM 托管与物理防篡改义务**：Track A 主网共签节点必须在经认证的 **FIPS 140-3 Level 3 HSM** 硬件安全模块内生成与运行签名密钥，满足双人控制（Dual Control）与机房审计要求。
  3. **WAL 墓碑强制落盘与内存清零义务**：每次释放格密码预签名槽位或 `PQ-vetKD` 提取份额前，必须将单调递增的 WAL 墓碑（`qtn-signer` 采用 `128 B` `fixed::Journal` 定长帧，单机模拟器采用 `wal/replica-*.wal`）执行 **`fsync` 物理落盘**，杜绝崩溃重启导致随机数或扰动槽重用；被拒绝采样的中间槽位与临时掩码必须在内存中即时清零（`zeroize`）。
  4. **在线率与分布式刷新义务**：维持预签名与流式扰动池库存水位充足，在 `PQ-vetKD` 提取争议时按需提供 `112 × 4,096` `KoalaBear` `VetKdExtractShareAir` STARK 良构证明，并按协议周期参与无发牌方交互式 MPC 份额刷新。

### 3.3 L1 PoS 验证者与多视角 dACME 校验节点商（`35%` `VALIDATOR_POOL`）

L1 验证者驱动 `43-of-64` 后量子 BFT 终局平面（`2.0 秒`墙钟槽位，多机 `qtn-validator` 运行带可归因 `ML-DSA-65` 投票的 Commonware `simplex` 共识），并承担全球多网络视角域名控制权交叉核验（MPIC）。

> **原型现状**：多主机 `qtn-validator` 守护进程已基于 Commonware `simplex` 独立运行，并按 `PublicGenesis` 中独立钉住的见证密钥核验 dACME 证据；在单机 `qtn-core` 模拟器中，暂由 13 个本机环回副本守护进程经单一解析器兼任 dACME 证明者（不从 `VALIDATOR_POOL` 额外领酬）。每个 DNS 名称均须凑齐不同证明者的独立 BFT 法定数（`dacme_quorum()` = `n − ⌊(n − 1)/3⌋`，即 13 个中的 9 个），且 ICA 签名组绝不从证明者集合中抽取。将实时域名核验分散至跨自治系统（Multi-ASN MPIC）仍是主网上线前置门槛。

- **权利清单**：
  1. **出块终局与验证池收益权**：按 `locked_bond + delegated` 比例分得 `VALIDATOR_POOL`（`35%`）奖励，并可按公开费率向委托质押者收取节点运维佣金。
  2. **保底 `Gas` 汇率中位数定价权**：通过 Passkey 签署链上交易 `SetReserveGasRateVote { reserve_rate_uqtn }`，参与全网质押加权 **50% 中位数**保底铸造汇率（`r_reserve`）动态投票（每 24 小时 epoch 更新一次，单次限幅 `±12.5%`），防止市场波动击穿节点基础运维成本。
- **义务清单**：
  1. **多视角域名核验（MPIC）与防 SSRF 义务**：必须从真实独立自治系统（ASN）发起 `HTTP-01`、`DNS-01`（含通配符与 CNAME 链解析）以及 `finalize` 前 **8 小时内（`CAA_MAX_AGE_SECS`）** 的 `RFC 8659 CAA` 强制复核；公网模式下严格阻断私网/回环 IP（防 SSRF），严禁共谋伪造域名核验结果。
  2. **真实随机熵与确定性算术义务**：出块节点必须注入高强度 **126-bit CSPRNG `block_entropy`**（接近 CA/B Forum 64-bit 下限的两倍）以生成不可预测序列号；严禁运行包含浮点运算或非确定性篡改的分叉客户端。
  3. **`0 Gas` 紧急吊销无条件放行义务**：对订户或根发起的证书吊销操作（`RevokeCert`）必须豁免出块限速并优先打包，严禁延迟、丢弃或勒索额外费用。
  4. **反中心化约束**：受单运维商 `15%`（`OPERATOR_REWARD_CAP_BPS = 1_500`）奖励权重参考软上限约束 *（当前原型已预留常量，主网启用分发截断）*，且协议拒绝一切 `veToken` 锁仓贿选机制。

### 3.4 MTC-CT 归档节点与独立镜像共签方（`15%` 归档镜像池）

- **权利清单**：享有五池中 **`15%`** 的归档与镜像共签激励；在向外部第三方 CA 提供去中心化后量子透明日志见证与独立共签（Cosigning-as-a-Service）时获取商业服务收益。
- **义务清单**：独立拉取 `C2SP mtc-tlog` 瓦片与条目包，校验 RFC 9162 / IETF PLANTS（`draft-ietf-plants-merkle-tree-certs`）追加一致性证明及 Track A/B X.509 策略合规性（确认无树分叉 Split-View 后再签署 `"subtree/v1\n\0"` `CosignedSubtree` 独立第三方 `ML-DSA-65` 镜像共签，满足 Chrome CQRP 独立镜像规范）；长期高可用托管完整区块历史、静态 `8,192 B` 瓦片与双层 CRL 分发端点。

### 3.5 无许可 Web2 商业代付商（`EAB Sponsors`）

协议层严格坚持**“法币/USDC 与链上共识彻底解耦、所有 `AccountId` 零特权平等”**的设计，使任何 Web2 服务商无需许可即可充当法币商业桥梁。

- **权利清单**：
  1. **无许可商业展业与自由定价权**：云厂商、CDN、域名商或企业安全服务商无需向基金会申请链上特权角色，即可在链下以法币、信用卡或企业账期自主定价销售后量子证书与机密派生服务。
  2. **双模式无缝代付权**：既可在市场购入 `QTN` 后调用 `BurnQtnForGas` 直接将 `minted_gas` 铸入客户账户（付款瞬间即锁定汇率风险），也可通过标准 `RFC 8555 §7.3.4 EAB (HS256)` 外部账户绑定为客户的零持币 ACME 客户端实时扣费。
  3. **协商退单燃料回收权**：当发生客户退单或套餐变更时，有权接收客户通过单跳 `TransferGas` 退回的未消耗 `minted_gas`（落入 Sponsor 自身的 `received_gas`，并在后续 EAB 网关代付中**优先于 `minted_gas` 消耗**，避免资金沉没）。
- **义务清单**：
  1. **链下合规、税务与坏账自担义务**：独立承担法币收单的 KYC / AML 反洗钱审查、企业开票、消费者退款及信用卡拒付（Chargeback）风险；链上账本绝不回滚已执行的 `QTN` 销毁。
  2. **遵守单跳不可转卖规则**：退回至 `received_gas` 的燃料属于 `0 跳` 仅消费余额，不可再次转让或挂单撮合，杜绝变相二级金融市场炒作。
  3. **密钥零触碰义务**：Sponsor 仅代付 `Gas` 燃料，不得以代付为由索取、生成或留存客户域名的叶证书私钥。

### 3.6 普通 `QTN` 持有人、委托质押者（`Delegators`）与守护人（`Guardians`）

- **权利清单**：自由持有、转移或销毁 `QTN` 自铸 `minted_gas`（零 `Gas` 余额但持有 `QTN` 的账户在调用 `BurnQtnForGas` 时享有内联自动多铸 `1 Gas` 手续费的防锁死保护）；通过 `DelegateStake` 将 `QTN` 委托给 L1 验证者按比例获取质押收益；被指定为 `SetGuardianRecovery` 守护账户时，可在约定条件下协助原账户完成凭证恢复。
- **义务清单**：
  1. **审慎择优与罚没共担义务**：委托质押须承受 **14 天**解绑冷却期；主网阶段若被委托的 L1 验证者因双签或作恶遭到 Slashing 罚没，委托人的质押份额按相同比例承担损失 *（当前原型中 `slash_validator` 仅扣减验证者自身的 `locked_bond_uqtn` 与 `unbonding_uqtn`）*。
  2. **无免费额度搭便车特权**：质押 `QTN` 仅服务于网络安全与激励分配，**不产生任何每日免费 `Gas` 配额**，一切链上操作与证书签发均须公平消耗预铸 `Gas`。
  3. **守护权限诚实履职义务**：作为 Guardian 仅在账户控制人真实丢失设备且满足恢复规则时协助操作，不得违背委托意图行事。

### 3.7 证书订户与机密原语调用方（`Subscribers & Protocol Users`）

包括公网 HTTPS 站点管理员、AI Agent 协作网络（`PQ-ICCSA`）、SPIFFE/mTLS 多云微服务、端到端加密私密工作台（如 `dMsg 端密`）及 IoT 车队/设备商。

- **权利清单**：
  1. **开放标准无许可接入权**：直接使用现有标准 RFC 8555 ACME v2 客户端或 `COSE_Sign1` Passkey（`ES256` / `ML-DSA-65`）申请 7 天短期 MTC（`2 Gas`）、90 天 MTC/`PQ-ICCSA`（`5 Gas`）、门限 X.509 证书（`80 / 120 Gas`）及 `PQ-vetKD` 密钥派生（`50 Gas`）。
  2. **单向后量子安全升级权（`pq_lock`）**：支持以经典 `ES256` 平滑起步，经 ACME `keyChange` 轮换至 `ML-DSA-65` 后自主开启不可逆棘轮 `pq_lock = true`，从协议底层永久封死经典签名降级路径。
  3. **无条件 `0 Gas` 紧急吊销权**：吊销成本在签发时已完成预付（`GAS_COST_REVOCATION = 0`），哪怕账户余额归零或链上处于高负载限流期，订户依然享有即时吊销受损证书的绝对权利，并触发动态 `RFC 9773 ARI` 续期窗口即时前移。
  4. **未用燃料单跳转移权**：可将自铸未消耗的 `minted_gas` 单跳 `TransferGas` 迁移至本人新轮换账户，或在协商退单时退回给 Sponsor。
- **义务清单（由 ACME `termsOfServiceAgreed`《订户协议》确立法律约束）**：
  1. **真实控制权与合规申报义务**：仅能对本人合法拥有或获正式授权的域名及身份 URI（`scheme://<dns>`、`did:web:`、`qtn://<AccountId>/`）申请证书；严禁提交虚假信息或尝试绕过 `CAA` 授权限制。
  2. **私钥安全保管与强制即时吊销义务**：叶证书私钥必须在订户自身安全边界内生成与保管；**一旦发现私钥泄露、主机失陷或域名控制权终止，订户负有立即调用 `0 Gas` 吊销接口的强制义务**（仅限使用合规订户吊销原因码 `{0, 1, 3, 4, 5, 9}`）。
  3. **开启 `pq_lock` 前的备灾义务**：`pq_lock` 一旦封入区块即永久不可逆，且协议内置防锁死保护（禁止撤销最后一把可用后量子凭证），订户在锁定前应妥善备份后量子凭证或配置多凭证/守护恢复策略。
  4. **禁止违规滥用**：严禁将纯 `id-kp-serverAuth` 叶证书用于签发子证书、恶意代码分发、钓鱼欺诈或未经授权的 TLS 流量劫持拦截。

### 3.8 依赖方（`Relying Parties`）与浏览器根库监管方

包括公共浏览器（Chrome、Firefox、Safari）以及在 Track B 中集成离线轻客户端校验器的 AI Agent、微服务网关与客户端软件。

- **权利清单**：
  1. **全离线/在线透明核验权**：免费获取根/签发 CA 证书链、双轨 IETF PLANTS MTC 树头与 `8,192 B` 不可变 `C2SP tlog-tiles` 瓦片、不足 `1 KB` 的 0 签名 Landmark-Relative MTC 证明（`~300–812 B`，验签 `< 2 µs`）及 Standalone 协签证书、自验证 `QtnStateDb` 轻客户端证明（`GET /chain/account/{id}/proof`、`GET /rpc/cert/{smt_key_hex}/proof`）以及双层 CRL（`/pki/crl.pem` 与 `/pki/root-crl.pem`）。
  2. **误签保险索赔权**：若因节点恶意共谋或违规签发（Mis-issuance）导致依赖方在已尽完整核验义务的前提下仍遭受直接可证实损失，有权依据 CP/CPS 与《依赖方协议》在 **`INSURANCE_POOL`（上限为总流通量的 `5%`）** 额度内申请核定赔付。
- **义务清单（《依赖方协议》免责前置条件）**：
  1. **完整密码学验签与有效期核查义务**：信任任何连接或载荷前，必须校验 `43-of-64` 终局签名或完整 X.509/MTC 签名链、核对 `notBefore` / `notAfter`（拒绝有效期 `> 100 天` 或 `finalized_block_height > expires_at_height` 的过期凭证），并严格检查 EKU 用途匹配。
  2. **吊销状态核查与信任锚钉住义务**：必须按规范检查最新 CRL / 动态 ARI 状态；Track B 轻客户端首次接入生产环境时，必须显式钉住受信任共识公钥摘要（`--consensus-pk-digest`），不得在生产资产场景盲目依赖未核验的首次使用信任（TOFU）。

### 3.9 核心研发团队、开源贡献者与独立审计机构

- **权利清单**：在 Apache-2.0 开源许可下贡献核心协议、多语言 SDK 与客户端工具，申请创世 `35%` 生态与开发者资助池激励；核心贡献者（创世 `18%`）与早期基础设施支持者（创世 `15%`）按既定锁仓计划合法解锁代币；第三方密码学与合规审计师按合同独立获取来自 `TREASURY_POOL` 的审计报酬。
- **义务清单**：
  - 核心贡献者与早期支持者严格遵守 **1 年锁定期（Cliff）+ 3 至 4 年线性释放**机制；
  - 严守确定性整数共识纪律与原型诚实披露原则，在未完成无发牌方 MPC DKG、多主机 BFT 与硬件 HSM 审计前，绝不向公众作出虚假生产级安全承诺；
  - 独立审计机构（WebTrust / ETSI 及密码学审计团队）须保持利益冲突隔离，客观出具包含缺陷与边界的公开审计意见。

---

## 4. 跨主体利益制衡与风险兜底的三大闭环机制

1. **反自买自卖刷量闭环（`75%` 永久净销毁 vs `25%` 30 天公摊）**：
   - 当订户或 Sponsor 销毁 `QTN` 铸造 `Gas` 时，**`75%` 永久退出总流通量**，仅 `25%` 经 30 天指数移动平均（EMA）平滑回流至全网五池（`35 / 40 / 15 / 7 / 3`），且验证者不直接收取单笔交易手续费。任何节点商企图通过自交易刷 `Gas` 套取奖励，每笔必定净亏损 `75%` 以上的 `QTN`。
   - 同时，上层存量-流量双压控制器（Stock-Flow Controller）监控全网未消费 `Gas` 存量：一旦囤积超过 `24 ×` 小时目标产能（`240,000 Gas`），存量压力项自动抬升铸造汇率，彻底瓦解低价静默囤积攻击。
2. **作恶罚没与保险池自动注资闭环（Slashing → `INSURANCE_POOL`）**：
   - L1 或 L2 节点一旦被密码学证据坐实双签、违规跳过域名核验或释放恶意门限份额，其质押 `QTN` 触发链上罚没：**`50%` 直接永久销毁**（防止攻击者左手作恶、右手伪装受害者从保险池套回资金），另外 **`50%` 注入 `INSURANCE_POOL`**。
   - `INSURANCE_POOL` 创世即预置 `5%`（`5,000,000 QTN`）种子储备，日常持续接收五池排放的 `3%` 与罚没金的 `50%`；一旦池余额超过总流通量的 `5%` 动态上限，溢出部分（`insurance_overflow_burned_uqtn`）自动永久销毁且**不计入 EMA 回流**，兼顾充足赔付能力与防通胀闭环。
3. **主网上线前必须落地的四份链下标准法律文本**：
   为使链上密码学规则在司法与浏览器根库审计层面具备完整可执行力，`QuantumTrust Authority` 在主网启动前须配套发布四份法律文件：

| 法律 / 合规文本 | 签约或约束对象 | 与链上协议参数的绑定点 |
| :--- | :--- | :--- |
| **1.《证书策略与认证业务声明》(CP / CPS)** | 基金会、CCADB 浏览器根库、审计师、全体节点与用户 | 按 RFC 3647 完整映射双轨根边界、纯 `serverAuth` EKU、`<= 100 天` 有效期、8h `CAA`、双层 CRL 与事件响应 SLA |
| **2.《ACME 订户协议》(Subscriber Agreement)** | 基金会 ↔ 证书订户（含经由 EAB Sponsor 接入的客户） | 主网将挂载于 `GET /acme/directory` 的 `meta.termsOfService` URL *（当前原型尚未输出该字段）*，开户时由订户 JWS 签名确认域名真实性与 `0 Gas` 即时吊销义务 |
| **3.《依赖方协议》(Relying Party Agreement)** | 基金会 ↔ 浏览器、应用服务端、轻客户端依赖方 | 随根证书与 `/pki/*` 端点发布，确立验签、CRL/MTC 有效期核查前置义务及以 `INSURANCE_POOL` 为上限的有限责任条款 |
| **4.《L2 硬件签名商托管与保密协议》(HSM Custody SLA)** | 基金会 ↔ Track A L2 法人签名商 | 在链上 28 天解押锁定期与质押罚没之外，锁定 FIPS 140-3 L3 HSM 物理环境审计配合义务与链下重大过失追偿责任 |

---

## 5. 仓库源码与规范核对索引

- **[G0]** [whitepaper.zh-CN.md](whitepaper.zh-CN.md)：总体设计思想、五大第一性原理、双根并行架构与四阶段主网安全门控。
- **[G1]** [blueprint.zh-CN.md](blueprint.zh-CN.md)：§1 双根并行架构与 WebPKI 合规红线、§2.1 法币/Sponsor 解耦、§2.2 创世分配（`35/20/18/15/7/5`）与五池分配（`35/40/15/7/3`）及分层质押罚没、§2.3 单跳 `Gas` 与双层汇率控制器。
- **[G2]** [crates/qtn-core/src/chain_kernel.rs](../crates/qtn-core/src/chain_kernel.rs)：`MAINNET_GENESIS_SUPPLY_UQTN`、`UNBOND_COOLDOWN_BLOCKS`（14 天）、`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS`（28 天）、`INSURANCE_POOL_CAP_BPS`（5%）、`TREASURY_POOL_MAX_BPS`（10%）、`GAS_COST_REVOCATION = 0`、`pq_lock` 与 `SetReserveGasRateVote` 状态机实现。
- **[G3]** [user-guide.zh-CN.md](user-guide.zh-CN.md)：`BurnQtnForGas`、`TransferGas` 一跳转让规则、`--sponsor-eab` 零持币代付流程与 ACME v2 全生命周期操作。
- **[G4]** [account-id-design.zh-CN.md](account-id-design.zh-CN.md)：系统保留账户隔离、`PasskeyCredential` 防锁死护栏与 `SetGuardianRecovery` 守护恢复权限边界。
