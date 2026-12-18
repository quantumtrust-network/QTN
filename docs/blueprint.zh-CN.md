# QuantumTrust Network 协议、密码学与经济模型规范

**[English](blueprint.md) | [简体中文](blueprint.zh-CN.md)** · [白皮书](whitepaper.zh-CN.md) · [门限 ML-DSA-65](threshold-mldsa65.zh-CN.md) · [PQ-vetKD](pq-vetkd.zh-CN.md) · [MTC 证书](merkle-tree-certificates.zh-CN.md) · [治理与权责规范](governance-and-roles.zh-CN.md) · [用户与开发者指南](user-guide.zh-CN.md) · [AccountId 规范](account-id-design.zh-CN.md) · [API 参考](api-reference.md)

> **成熟度声明**：`qtn` 当前处于活跃开发阶段的**多主机测试网就绪原型**（包含 `qtn-node` Commonware BFT + 统一主动安全 `GF(2^4) \subset GF(2^128)` `qtn-mpc` + `qtn-zk` Plonky3 `KoalaBear` STARK 多进程栈，以及单机 `qtn-core --serve --dev-single-host-direct-sign --dev` 联调模拟器；线协议、存储 Schema 与签名密钥库等内部版本号将在公开测试网启动时统一重置为 `1`），并非已完成外部审计的生产主网软件。本文明确区分 *（1）当前已实现的多进程测试网能力*、*（2）单机联调模拟器边界* 与 *（3）外部第三方密码学审计、FIPS 140-3 Level 3 HSM 及 CCADB 主网上线前置条件*。

- **官方域名与 DNS `CAA` 标识**：`quantumtrust.network`（`0 issue "quantumtrust.network"`）
- **官方代码仓库**：`https://github.com/quantumtrust-network/qtn`
- **根证书与签发机构标识**：`O=QuantumTrust Authority, CN=QuantumTrust Root G1` / `CN=QuantumTrust Issuing CA G1`
- **核心标准**：NIST **FIPS 204**（`ML-DSA-65`）、IETF **RFC 9881**（X.509 ML-DSA）、IETF **RFC 9964**（JOSE/COSE ML-DSA，`COSE -49`、`kty: AKP`）、IETF **RFC 9052 / 9053**（`COSE_Sign1` / `COSE_Key`）、IETF **RFC 8949**（CBOR）、IETF **RFC 8555**（ACME v2）、IETF **RFC 9773**（ARI）
- **原生资产**：主权结算代币 **`QTN`** + **纯 BME 签名能力锚定单跳 `Gas`**（`minted_gas` + `received_gas`，单向销毁 `QTN` 铸造、不可赎回、所有账户完全平等）

---

## 1. 定位与双根并行架构

QuantumTrust Network 定位为一条**去中心化、经济自持续的后量子 PKI 主权公链（Sovereign App-Chain）**，而非中心化 CA 或依赖捐赠的工具软件。鉴于公共浏览器根证书库（CCADB / Chrome / Mozilla）的准入审核通常耗时 2–5 年且对法人与硬件有刚性要求，协议在同一条 PoS-BFT 公链上拆分出**双轨并行根架构**：

| 维度 | Track A：公共 WebPKI 合规根（CQRP / CCADB） | Track B：原生主权根（优先上线创收） |
| :--- | :--- | :--- |
| **目标依赖方** | 公共浏览器（Chrome 抗量子根库 CQRS、Mozilla、Safari） | AI Agent 网络（`PQ-ICCSA`）、多云零信任 mTLS、加密通信（`dMsg`）、IoT、Web3 RPC 与跨链桥 |
| **落地节奏** | 需完成年度 WebTrust / ETSI 与 CCADB 公审 | **立即可用**：通过轻客户端 SDK / Sidecar 离线验证 `43-of-64` BFT 终局与 MTC 证明 |
| **私钥托管方式** | 非营利基金会 `QuantumTrust Authority` + **现成 FIPS 140-3 Level 3 HSM 执行 `t-of-n` 独立标准 `ML-DSA-65` 共同签名（共签）**（不受限于定制门限 HSM 固件认证） | 去中心化 `9-of-13` / `11-of-16` 门限 `ML-DSA-65` + 高额 `QTN` 质押罚没担保 |
| **证书格式** | IETF PLANTS **追加型稠密默克尔树证书**（7 天短期证书 + ACME ARI + 独立第三方镜像共签）+ RFC 9881 X.509 回退 | 紧凑默克尔包含证明 + 纯 `serverAuth` / 纯 `emailProtection` 隔离的 RFC 9881 X.509v3 |

### 1.1 WebPKI 合规对齐（Chrome 2027 CQRP 与 CA/B BR）

针对 Chrome 仅接受默克尔树证书的 [Chrome 抗量子根计划政策（`CQRP`）](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)（`2026-12-04`）、Chrome 根计划政策于 **`2027-03-15`** 生效的自动化与纯 `serverAuth` 要求，以及 CA/Browser Forum 证书最长有效期缩减路线（`200 天 → 2027 年 3 月 100 天 → 2029 年 3 月 47 天`），`qtn-core` 强制执行：
- **严格 EKU 隔离**：将 `CertProfile::EndEntityTlsServer`（纯 `id-kp-serverAuth`）与 `CertProfile::EndEntitySmime`（纯 `id-kp-emailProtection`）彻底分离，禁止混装叶证书 EKU。
- **不可伪造的 `<= 100 天` 有效期红线**：X.509 叶证书默认 **90 天**（`3,888,000` 个 2 秒块；CQRP 短期配置为 7 天），IETF PLANTS MTC 配置（`mtc` / `mtc-track-b`）强制执行承诺于 `MTCLogEntry` 内的 7 天短期边界，并由带时钟锚定的 12 步 PLANTS 验证器（`verify_mtc_certificate`）严格核验。
- **CA/B BR §7.1 序列号熵值**：16 字节正整数序列号，含 **126 bit** CSPRNG 输出（下限 64 bit）。网关签发的证书直接使用网关 CSPRNG；链上交易申请的证书由出块者 CSPRNG 种子派生序列号（`SHA3-256("QTN-TX-SERIAL-V7|" || block_entropy || tx_index)`），出块前不可预测，重放区块时可复现。
- **含首尾的有效期计算**：`notAfter = notBefore + 天数 × 86,400 − 1 秒`（RFC 5280 / BR §1.6.1 同时计入首尾两端），因此 7 天 profile 恰为 604,800 秒（符合 BR 短期证书定义），90 天叶证书也严格低于 100 天上限。
- **吊销基础设施**：叶证书 CDP 指向签发 CA 的 CRL（`/pki/crl.pem`）；ICA 证书的 CDP 指向**根 CA 签发的 CRL**（`/pki/root-crl.pem`），中间 CA 本身因此可被吊销。两份 CRL 在每次吊销时以及 7 天 `nextUpdate` 过半之前自动重签，`cRLNumber` 单调递增。订户吊销原因限定为 `{0, 1, 3, 4, 5, 9}`，`unspecified (0)` 时省略 `reasonCode` 扩展。
- **CAA（RFC 8659）**：在挑战验证前通过配置的解析器检查（处理 CNAME/别名链、`issue` / `issuewild`、critical 标志），签发时要求检查结果不超过 8 小时（BR §3.2.2.8）。当前原型阶段为单一视点。
- **独立第三方镜像共签与 C2SP Profile（`draft-ietf-plants-merkle-tree-certs`）**：`MtcCheckpoint` 与 Standalone MTC 在 `"subtree/v1\n\0"` 域上强制要求 `CA Cosigner` + `>= 2` 独立外部 `0x06` `ML-DSA-44` Mirror Cosigner 协签（Track A 镜像法定人数不足时严格失败关闭，并绑定 C2SP 公钥哈希 `key_id` 与镜像自身独立见证时间戳），同步提供 `< 2 µs` 验签、$O(\log R)$ 二分吊销查询的 0 签名 Landmark-Relative MTC，以及基于 QTN PEN `56555` + C2SP 日志前缀 OID `1.3.6.1.4.1.64829.2.2`（`SEQUENCE OF IA5String`）的高度 8（`8,192 B` 不可变瓦片）`C2SP tlog-tiles` 与 `c2sp.org/signed-note` 检查点。
- **稠密 IETF PLANTS MTC 证明体积缩放（`id-alg-mtcProof = 1.3.6.1.5.5.7.6.67`）**：取代已退役的 256 层稀疏树 `CompressedSmtProof`，追加型高度 8 瓦片树按 `32 B × ⌈log₂(landmark_span)⌉` 对数缩放：

| 单地标窗口内证书规模（`W`） | 包含路径兄弟节点数 | 0 签名 Landmark-Relative `mtcProof` 体积 | Standalone MTC（`CA + 2 Mirrors`） |
| :---: | :---: | :---: | :---: |
| `256`（`1` 枚高度-8 瓦片） | `8` | **`~300 B`**（`0` 枚 `ML-DSA-65` 签名） | `~10.3 KB`（`3 × 3,309 B` 协签 + 路径） |
| `65,536`（`256` 枚瓦片） | `16` | **`~556 B`**（`0` 枚 `ML-DSA-65` 签名） | `~10.6 KB` |
| `1,048,576`（百万窗口） | `20` | **`~684 B`**（`0` 枚 `ML-DSA-65` 签名） | `~10.7 KB` |
| `16,777,216`（`16.7M` 窗口） | `24` | **`~812 B`（严格 `< 1 KB`）** | `~10.8 KB` |

---

## 2. E-RoT（均衡信任根）PoS-BFT 经济模型（`QTN` + 纯 BME `Gas`）

### 2.1 经济自持续核心条件

代币通胀属于**冷启动补贴，而非真实收入**。公链实现长期经济自持续必须满足：

$$\text{外部真实付费流入（法币 / USDC} \rightarrow \text{QTN 买入并永久销毁铸造 Gas）} > \text{全网验证者 / HSM / 带宽 / 审计运维成本}$$

普通公共 DV TLS 证书已被 Let's Encrypt 商品化为零价格基础设施。QuantumTrust 的外部现金流由**三层高附加值需求 + 无缝 Web2 支付入口**构成：

1. **高频机器身份与抗单点审查 PKI**：AI Agent 凭证（`PQ-ICCSA`）、多云零信任 mTLS、代码签名、S/MIME、IoT 与 Web3 基础设施。
2. **链上通用后量子机密原语（`sys::pq_vetkd`）**：无助记词 Passkey 加密保险库恢复、时间锁/抗 MEV 加密内存池、暗标拍卖、机密 AI 权重与数据交易市场——这是中心化 CA/KMS **因存在单点解密风险而无法替代**的高毛利核心业务。
3. **CQRP 独立镜像与共同签名市场（Cosigning-as-a-Service）**：为外部 CA 提供去中心化后量子 MTC 透明日志见证与共签并按吞吐收费。
4. **法币 / USDC 与链上协议彻底解耦**：链上协议**不感知法币/USDC，也不设任何特权赞助代付方（`Sponsor`）角色**。外部需求通过两条平行路径流入：
   - **自助路径（Crypto 原生）**：用户在交易所/DEX 用 USDC 等买入 `QTN` → 链上调用 `BurnQtnForGas` 销毁 `QTN` 铸造 `minted_gas`；
   - **商业代付路径（Web2 Sponsor）**：任意第三方均可作为无许可 Sponsor 在链下收取法币/信用卡/发票，自行在市场买入 `QTN` 并调用 `BurnQtnForGas` 直铸 `Gas` 给客户账户（付款瞬间即锁定 `QTN` 价格与汇率），或以标准 EAB（`HS256`）方式代付网关请求。若发生协商退单，用户可通过单跳 `TransferGas` 将未用 `minted_gas` 退回给 Sponsor（落入 `sponsor.received_gas`，供 Sponsor 自身交易或 EAB 网关订单消耗），退款与风控条款完全在链下完成。

### 2.2 创世分配、平滑指数发行与五池 Proof-of-Service 结算

在早期混合 PoW 设计中，PoW 挖矿曾将 **40%** 的区块奖励分给既不托管 HSM、不做多视角 dACME 校验、也不归档 MTC 树的矿工，形成纯结构性抛压。QuantumTrust 实施完整的 **E-RoT（Equilibrium Root-of-Trust）服务质押型 PoS-BFT 模型**，取消直接手续费分成，彻底消除验证者通过虚假自交易刷量或人为制造拥堵获利的动机：

- **主网参考创世供应量**（`MAINNET_GENESIS_SUPPLY_UQTN = 100,000,000 QTN`；Devnet `QuantumTrustChain::new()` 仍从 `0` 起步便于单元测试）：

| 分配项 | 占比 | 数量（`QTN`） | 常量与归属说明 |
| :--- | :---: | :---: | :--- |
| 生态、开发者资助与镜像冷启动 | **35%** | `35,000,000` | `GENESIS_ALLOC_ECOSYSTEM_BPS = 3_500` |
| 非营利信任根基金会（`QuantumTrust Authority`） | **20%** | `20,000,000` | `GENESIS_ALLOC_FOUNDATION_BPS = 2_000`（Track A WebTrust/ETSI/CCADB 合规治理） |
| 核心贡献者 | **18%** | `18,000,000` | `GENESIS_ALLOC_TEAM_BPS = 1_800`（1 年锁定期 cliff + 4 年线性释放） |
| 早期基础设施与战略支持者 | **15%** | `15,000,000` | `GENESIS_ALLOC_SUPPORTERS_BPS = 1_500`（1 年锁定期 cliff + 3 年线性释放） |
| 初始流动性 | **7%** | `7,000,000` | `GENESIS_ALLOC_LIQUIDITY_BPS = 700` |
| `INSURANCE_POOL` 创世种子 | **5%** | `5,000,000` | `GENESIS_ALLOC_INSURANCE_SEED_BPS = 500`（首日即满 5% 上限保护） |

- **平滑指数发行（无断崖式减半、不设固定硬顶，动态“销毁 vs 低尾部”均衡）**：
  - 废除每 2 年减半的断崖式发行机制，改用确定性纯整数 30 天步进指数衰减（`2s/块`、`15,768,000` 块/年、`EMISSION_DECAY_STEP_BLOCKS = 1,296,000` 块、`EMISSION_DECAY_STEP_MUL = 977_469_294 / 10^9`，半衰期 $T_{1/2} \approx 2.5$ 年）：
    $$R_{\text{base}}(h) = R_{\text{tail}} + \left\lfloor (R_{\text{init}} - R_{\text{tail}}) \cdot \left(\frac{977{,}469{,}294}{10^9}\right)^{\lfloor h / 1{,}296{,}000 \rfloor} \right\rfloor$$
  - 初始 `R_init = 1.50 QTN/块`（`1_500_000 uQTN`），永续尾部 `R_tail = 0.25 QTN/块`（`250_000 uQTN`，合 **`3.942M QTN/年`**）。
  - 零销毁基准下的精确逐块供应量参考曲线（`S₀ = 100M QTN`）：

| 年份 | 当年基础发行 | 年末总供应量（零销毁） | 年化通胀率 |
| :---: | :---: | :---: | :---: |
| Y1 | `+21.35M` | `121.35M` | `21.35%` |
| Y2 | `+17.14M` | `138.49M` | `14.12%` |
| Y3 | `+13.94M` | `152.43M` | `10.07%` |
| Y4 | `+11.52M` | `163.95M` | `7.56%` |
| Y5 | `+9.69M` | `173.64M` | `5.91%` |
| Y6 | `+8.30M` | `181.93M` | `4.78%` |
| Y8 | `+6.44M` | `195.61M` | `3.41%` |
| Y10 | `+5.38M` | `206.83M` | `2.67%` |
| Y15 | `+4.30M` | `229.91M` | `1.91%` |
| Y20 | `+4.03M` | `250.46M` | `1.64%` |

  - 不设固定硬顶（避免未来安全预算归零）；总供应量长期由**“需求销毁 vs 低尾部发行”**动态约束。例如在高需求情景下年销毁 `50M QTN` 时（配合下文 `α = 25%` 回收 `12.50M` + 尾部 `3.942M` = 节点总预算 `16.442M`），全网净供应变化为 **`-33.558M QTN/年`**（强净通缩）。

- **需求弹性销毁回收（30 天 EMA，`α = 25%`）**：
  - `EmissionEmaState` 在每个 24 小时 epoch（`EPOCH_BLOCKS = 43,200` 块）滚动更新 30 日整数指数移动平均：$\text{EMA}_t = \lfloor (29 \cdot \text{EMA}_{t-1} + B_{\text{epoch}}) / 30 \rfloor$，其中 $B_{\text{epoch}}$ **仅统计 `gas_mint_burned_uqtn`**（不含保险池溢出自动销毁）。
  - 每块额外释放 `burn_recycled_uqtn = floor(ema_daily_burned_uqtn × 2_500 / (10_000 × 43_200))`（`BURN_RECYCLE_BPS = 2_500`）。由于 **75% 永久净销毁**且回收跨 30 天平滑分配给全网五池，验证者自交易销毁必然产生净亏损，严格防范刷量套利。

- **双守恒方程**：
  - `gas_mint_burned_uqtn = gas_minted × gas_mint_rate_uqtn` **100% 永久销毁**，无 `Gas → QTN` 反向赎回；
  - `burned_uqtn = gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`；
  - `QTN` 守恒：`Supply(h) = Supply(h - 1) + R_base(h) + burn_recycled_uqtn(h) - burned_uqtn(h)`（另加 50% 罚没销毁）；
  - `Gas` 守恒：`TotalGas(h) = TotalGas(h - 1) + gas_minted(h) - gas_consumed(h) = Σ (a.minted_gas + a.received_gas)`。

- **五池 Proof-of-Service 分配（`35 / 40 / 15 / 7 / 3`）**（分配基数 = `R_base(h) + burn_recycled_uqtn(h)`）：
  - **35% — L1 PoS 验证与多视角 dACME 节点池**（出块终局 + 全球多 ASN HTTP-01/DNS-01/CAA 校验）；
  - **40% — L2 门限 / HSM 签名池**（根/签发 CA 签名 + `PQ-vetKD` 份额派生）；
  - **15% — MTC-CT 归档与独立镜像共签池**（历史证明可用性与第三方共签）；
  - **7% — 合规与审计国库池（`TREASURY_POOL`）**（协议硬顶常量 `TREASURY_POOL_MAX_BPS = 1_000` 即 `10%`，专项覆盖 Track A WebTrust/ETSI 审计与 HSM 运维）；
  - **3% — PKI 误签保险池（`INSURANCE_POOL`）**（动态上限 `INSURANCE_POOL_CAP_BPS = 500` 即总供应量的 **`5%`**；达到上限后的**超额部分自动永久销毁**为 `insurance_overflow_burned_uqtn`，不计入 EMA 回收）。

- **按槽位排放与奖励分发**：
  - 区块高度即 **2 秒墙钟槽位**（`height = max(prev + 1, slot(now))`；突发出块最多领先墙钟 300 个槽位，否则返回 `BLOCK_RATE_LIMITED`）。每个区块按**实际经过的槽位数**支付 `R_base` 与销毁回收（单块最多 1,800 槽 = 1 小时），排放与时间挂钩而非与请求数挂钩，所有以区块计的参数（epoch、Gas 窗口、解押冷却、MTC 过期高度）因此恢复墙钟含义。
  - 35% 份额计入 `VALIDATOR_POOL`，按每个质押者的 `locked_bond + delegated` 比例分配；40% 份额计入 `SIGNER_POOL`，按 `is_l2_signer` 账户的自质押比例分配。取整余数结转到下一块，始终满足 `池余额 == Σ 待领取 + 结转`；质押者通过 **`ClaimStakingRewards`**（`qtn-cli tx claim-rewards`）提取。
  - 原型限制：分配为逐块即时计算（每块 `O(账户数)`，大规模网络需改为惰性奖励指数累加器）；L2 签名者已可通过链上 `RegisterL2Signer`（最低保证金 `MIN_L2_SIGNER_BOND_UQTN = 100 QTN`、28 天解押冷却）完成注册，硬件 HSM 远程证明与三池自动化支出逻辑属于主网待办；dACME 证明者不单独获得奖励。

- **风险对称分层质押（拒绝 veToken 贿选）**：
  - 自质押（`locked_bond_uqtn`）与委托质押（`delegated_uqtn`）仅用于共识安全、五池奖励分配与罚没担保，**不赠送免费 `Gas`**。
  - **L1 验证 / 委托解押冷却期**：**14 天**（`UNBOND_COOLDOWN_BLOCKS = 604,800` 块）；
  - **L2 门限-HSM 签名者解押冷却期**：`AccountState.is_l2_signer = true`（参考最低自质押 `MIN_L2_SIGNER_BOND_UQTN = 100 QTN`）执行 **28 天**冷却期（`L2_SIGNER_UNBOND_COOLDOWN_BLOCKS = 1,209,600` 块），覆盖 CA 误签发现与审计取证窗口；后续委托解押取 `max()`，绝不缩短已生效的 28 天锁定；
  - **去中心化软上限**：`OPERATOR_REWARD_CAP_BPS = 1_500`（单运维商 `15%` 奖励权重参考上限）；明确**拒绝 veToken 锁仓贿选**，防止公共信任根治理被短期流动性捕获；
  - **Slashing 罚没**：对双签、违规签发或恶意门限份额，**50% 永久销毁、50% 注入 `INSURANCE_POOL`**。

### 2.3 双层零预言机纯 BME `Gas` 定价与单跳转让

> **口径界定**：QuantumTrust 的 **`Gas`** 不是以太坊中需要用户竞价 `gasPrice` 的算力计数，也不是锚定美元的“稳定币”，而是**账户内预充值的不可赎回服务燃料余额**。`1 Gas` 严格锚定 **1 单位标准轻量状态/签名处理能力**，从而摆脱外部法币预言机与稳定币金融监管包袱。

- **彻底取消免费周期额度**：所有链上交易与网关服务统一消耗预铸 `Gas`，天然满足严格抗女巫（拆 100 个号消耗完全相同的 `Gas`）。
- **单向不可逆 + 账号平等的单跳转让（`minted_gas` + `received_gas`）**：
  - 仅允许通过 `BurnQtnForGas { recipient, gas_amount, max_burn_uqtn }` 单向销毁 `QTN` 铸入 `recipient.minted_gas`，**永久禁止 `Gas → QTN` 反向兑换**（杜绝算法稳定币死亡螺旋）。
  - 每个账户维护两个对称字段，**所有 `AccountId` 权利 100% 一致（无特权角色）**：
    - **`minted_gas`**（可转 1 次）：由 `BurnQtnForGas` 直接铸入（自铸或他人代铸），可消费，也可通过 `TransferGas { to, amount }` **转出 1 次**；
    - **`received_gas`**（0 跳、仅可消费）：通过 `TransferGas` 收到的 `Gas` 一律落在此处，**不可再次转让**（天然阻断 AMM / DEX / CEX 多跳二级市场炒作），但支持用户**协商退单回退给 Sponsor** 或**迁移到自己的新账户**。
  - **消费优先级**：所有交易与网关扣费**优先消耗 `received_gas`**，不足再扣 `minted_gas`。
  - **零余额防锁死引导**：当 `sender.total_gas() == 0` 时，执行 `BurnQtnForGas` 会自动在交易内联多铸并消耗 `1 Gas` 作为本笔交易费（计入 `max_burn_uqtn` 校验），持有 `QTN` 的账户永不会被软锁死。
- **安全导向的签名能力计费矩阵**（单块上限 `MAX_BLOCK_GAS = 10,000 Gas`；鼓励 7 天短期证书、**吊销永久免费**）：

| 操作类型 | `Gas` 消耗 | 说明 |
| :--- | :---: | :--- |
| 轻量状态（转账、`TransferGas`、`SetReserveGasRateVote`、Passkey 轮换/撤销、开户、质押/委托/解押、`BurnQtnForGas`） | **`1`** | 含 `0 Gas` 账户执行 `BurnQtnForGas` 时的内联 `1 Gas` 自动铸造 |
| MTC 7 天短期证书入树（`RegisterMtcCert { shortlived: true }`） | **`2`** | 鼓励 Chrome CQRP 短周期自动化轮换 |
| MTC 90 天 / `PQ-ICCSA` 入树与轮换（`RegisterMtcCert { shortlived: false }`） | **`5`** | 紧凑 Merkle 透明日志写入 |
| **证书 / ACME / `PQ-ICCSA` 吊销（`RevokeCert`）** | **`0`** | **签发时已预付，即使 `0 Gas` 账户也永不阻断紧急吊销！** |
| `sys::pq_vetkd_derive`（`DeriveVetKdIdentityKey` / `CallAppVaultDerive` / `CallTimelockDerive`） | **`50`** | `9-of-13` `KoalaBear` STARK 绑定 Module-MP12 可复用身份密钥提取 |
| `DeriveVetKdByKey` | **50** | 启用 K₀ 预留策略后可用。失败时每次授权扣 10 Gas，最低扣 5 Gas。 |
| `9-of-13` 门限 X.509 7 天短期证书（`shortlived: true`） | **`80`** | `shortlived` ACME profile / 链上短期签发（较 90 天优惠 `33%`） |
| `9-of-13` 门限 X.509 90 天（`shortlived: false`） | **`120`** | 含多视角 dACME 校验 + `9-of-13` `ML-DSA-65` 门限签名 + 预付吊销 |

- **双层零预言机动态汇率控制器（`GasRateState`）**（纯整数确定性运算，无浮点、无外部法币预言机）：
  1. **下层保底汇率 `r_reserve`（`reserve_rate_uqtn`，防 35 小时冷启动跌穿）**：
     - 创世默认 `10,000 uQTN/Gas`（`0.01 QTN/Gas`），硬边界 `[100, 10_000_000] uQTN`。
     - 验证者（`effective_stake = locked_bond + delegated_in > 0`）通过 **Passkey 签名的链上交易 `SetReserveGasRateVote { reserve_rate_uqtn }`** 随时表达成本底价预期；全网按 **BFT 质押加权 50% 中位数**聚合（抗 `< 1/3` 拜占庭极端报高/报低攻击），每 24h epoch（`43,200` 块）更新一次且单次限幅 **`±12.5%`**。
     - **运维流程**：验证者查询 `GET /chain/status` / `GET /chain/reserve-votes` 并提交 `SetReserveGasRateVote`（命令行：`qtn-cli tx set-reserve-rate --rate <QTN>`），无需 SSH 或重启进程。*尚不支持*：平台 Passkey（通过 WebAuthn 的 Face ID / Touch ID）。WebAuthn 认证器签名的是 `authenticatorData || SHA-256(clientDataJSON)`，而非本链使用的 `COSE_Sign1` 交易载荷；WebAuthn 断言校验路径属于后续工作。
  2. **上层存量-流量双压动态调节（Stock-Flow Dual-Pressure，防贴近阈值静默囤积）**：
     - 每 `GAS_RATE_WINDOW_BLOCKS = 1,800` 块（≈ 1 小时）结算一次；创世目标产能 `DEFAULT_TARGET_GAS_PER_WINDOW = 10,000 Gas/h`（单窗口铸造硬上限 `2×` = `20,000 Gas`）。
     - 引入**未消耗存量压力项**（存量缓冲阈值 `overhang buffer`：$B = 24 \times C_{\text{target}}$）：
       $$P_{\text{stock}} = \begin{cases} 0 & \text{if } \text{TotalGas} \le 24 \cdot C_{\text{target}} \\ \max\left(1, \left\lfloor \dfrac{\text{TotalGas} - 24 \cdot C_{\text{target}}}{8} \right\rfloor\right) & \text{if } \text{TotalGas} > 24 \cdot C_{\text{target}} \end{cases}$$
       $$D_{\text{eff}} = \max(G_{\text{mint}}, G_{\text{used}}) + P_{\text{stock}}$$
     - **$D_{\text{eff}} > C_{\text{target}}$**：汇率上调（单窗口上限 **`+12.5%`**）；即便攻击者恰好以 `G_mint == C_target` 且零消费的方式连续静默囤积 7 天，存量压力仍会将汇率迅速推至上限 `10.0 QTN/Gas`（成本放大 >30,000×）。
     - **$D_{\text{eff}} < C_{\text{target}}$**：**仅当** $\text{TotalGas} \le 24 \cdot C_{\text{target}}$ 时下调（单窗口上限 **`-12.5%`**），且**严格不得跌破 `reserve_rate_uqtn`**。
  3. **状态根承诺**：`block_state_root`（`QTN-BLOCK-STATE-ROOT-V8|`，见 §4.1）强制承诺 `total_gas_supply`、`gas_mint_rate_uqtn`、`reserve_rate_uqtn` 以及统一权威状态根 `state_root`（`QtnStateDb::root()`）与 `block_mmb_root`、`ct_mmb_root`；`verify_finalized_block()` 同时校验 `gas_mint_burned_uqtn == gas_minted × gas_mint_rate_uqtn`、`burned_uqtn == gas_mint_burned_uqtn + insurance_overflow_burned_uqtn`、`gas_mint_rate_uqtn >= reserve_rate_uqtn` 与五池严格守恒。

---

## 3. 密码学参数与安全强度估算

下表采用标准 core-SVP BKZ primal uSVP / SIS 口径（经典 `0.292b`，量子 `0.265b`）：

| 子系统 | 环与模数 | 维数 `N` | 密钥 / 噪声分布 | Dealer 数 | 经典 / 量子安全估算 | 实现状态与边界说明 |
| :--- | :--- | :---: | :--- | :---: | :--- | :--- |
| **门限 `ML-DSA-65`**（`dkg`/`stash`/`signer` + `crates/qtn-mpc`） | `q = 8,380,417`（23-bit NTT） | `K=6, L=5`（`1280`） | 精确 `U[-4, 4]`（`σ = 2.58`） | `f + 1`（`5` 或 `6`） | **182.2b / 165.4b** MLWE（FIPS 204 L3） | `crates/qtn-mpc` 同时包含逐线带 MAC 的 `active` 参考工作进程引擎（`signer_worker.rs`）与硬件加速 128 路位切片 `GF(2^128)` + 1-RTT 后量子 AEAD 16 槽引擎（单槽 `~19.6%` / 16 槽包 `~97%` 命中率、`ExcludeSilent` 自动隔离重试；主网审计前将收敛为单一诚实多数恶意安全位切片引擎）。 |
| **快速 BFT 平面**（`fast_plane.rs`，仅单机 Devnet） | `Q_C = 2^52 - 4095`（52-bit NTT） | `K=L=10`（`2560`） | 精确 `U[-4, 4]`，噪声淹没界 `2^40` | `f + 1 = 22` | **~146.6b / ~133.0b** MLWE · **~144.0b / ~130.6b** MSIS | 仅保留用于单机 Devnet 兼容；多机 `crates/qtn-node` 已由 Commonware `simplex` + 面向 `~460 B` `SimplexHeader` 的独立可归因 FIPS 204 `ML-DSA-65` 投票 + 58-query Proven Johnson-Bound（`131.85b`）双层非对称 `43-of-64` Plonky3 `KoalaBear` `FinalityAggregateAir` 地标 STARK 取代。 |
| **Module-MP12 离线 `PQ-vetKD`**（`pq_vetkd.rs` + `mp12_mpc.rs` + `qtn-zk`） | `Q = 2^30 - 2^18 + 1`（30-bit NTT） | `k=6, m_0=12, m_1=30`（`sk=42` 多项式） | 陷门与 IBE `U[-2, 2]`，主动安全不经意 `SampleG`（`sample_g_draws = 1`, `σ_G = 150`, `σ_pre = 150,000`, `β_sk = 1,125,000`），稠密三元 `tpk` `P(±1)=7/64` | 动态 `t-of-n`（`NodeId > 20`） | **148.0b / 134.4b** MPK 与 FO-IBE · **188.3b / 170.9b** 稠密 `RLWE-2048` `tpk` · **131.70b** Proven Johnson（`58` Q）/ **134.12b** 猜想争议 STARK | **真正离线 FO-IBE + 乐观提取（争议按需触发 `58` 查询 `112 × 4,096` `VetKdExtractShareAir`）。** 发送方本地离线加密约 `30 µs`（`ValidatedMpk`、0 STARK、0 RPC）；接收方一次乐观提取 `sk_id`（正常路径 0 STARK，本地执行 `[A_0 | B] sk_id ≡ u_id (mod Q)` 与范数界自检）后即可无限次离线解密（约 `34 µs`）；`MPK = (rho_A, B)` 跨届重分享逐比特不变。 |
| **Passkey 认证（`cose2`）** | `COSE -7`（`ES256` P-256）+ `COSE -49`（`ML-DSA-65`，**RFC 9964**） | — | OS CSPRNG | — | 真实 NIST P-256（经典）+ FIPS 204 L3（后量子） | `pq_lock` 开启后永久禁止 `COSE -7` 执行**一切**状态修改交易。ML-DSA 签名使用上下文 `webauthn-cose-49-mldsa65-rfc9964`（与通用 COSE ML-DSA 验证器的互通性待确认）；暂不接受 WebAuthn 断言（§2.3）。 |

### 3.1 已实现的信任模型

依赖上文门限相关结论之前，请先阅读：

- **门限执行。** `qtn-core --serve --dev-single-host-direct-sign --dev` 运行开发模拟器（必须显式附带 `--dev`）。Simplex 处理有类型的订单、尝试和回执。[Simplex 门限协议说明](threshold-protocol-21.zh-CN.md) 列明独立 MPC 参考模块与守护进程各自支持的功能。 每个调用者最多有一笔在途 vetKD 派生。选定成员通过认证 Mesh 交换掩码数据。槽号在每届内独立计数，主密钥使用序号跨届累计。每次终局授权消耗预付 50 Gas 中的 10 Gas。取消的预登记不进入 CRL。已签发证书的撤销按快照高度纳入清单。持份者独立核验 `/rpc/threshold/proofs/{slot}/{call_id}` 的同根证明。未激活的密钥仅允许专门授权的自测。签名者在挑战时限内切换无法提供完整同根证明的数据源。
- **可复现安全估算与外部审计。** 全部 Core-SVP MLWE 估算、`PQ-vetKD` 噪声淹没余量与 Plonky3 STARK 安全性均已通过 `python3 -B scripts/verify_lattice_security.py` 可复现核验（支持 `--emit-sage` 导出上游 `malb/lattice-estimator` 脚本）。外部独立第三方密码学审计与 FIPS 140-3 Level 3 HSM / CCADB 合规仍是主网上线前置门槛。

---

## 4. 传输编码与认证格式：`cbor2` + `cose2`

- **P2P 副本 TCP RPC（`crates/qtn-core/src/p2p_node.rs`）**：采用紧凑 **RFC 8949 二进制 CBOR** 帧（`cbor2::to_vec`），并封装为 **RFC 9052 / RFC 9964 `COSE_Sign1`**（`alg = -49` `ML-DSA-65`，`external_aad = "QTN-P2P-COSE-V3|" || rpc_nonce`），拒绝未鉴权与重放请求。
- **Passkey 凭证与交易（`crates/qtn-core/src/chain_kernel.rs`）**：凭证支持标准 **`COSE_Key`** 规范 CBOR 导入导出（`-7` 为 `kty = 2 / EC2 / P-256`；`-49` 为 `kty = 7 / AKP`，RFC 9964）。每笔交易签名均为经校验的 **`COSE_Sign1`**，覆盖完整带长度前缀的交易摘要及 `external_aad = (chain_id, sender, nonce)`。
- **IETF PLANTS MTC 检查点与静态瓦片（`crates/qtn-core/src/mtc_plants/` 与 `crates/qtn-node/src/mtc_tiled_store.rs`）**：支持确定性 RFC 8949 规范 CBOR `MtcCheckpoint`、`C2SP mtc-tlog` `checkpoint`/`landmarks` 与 `8,192 B` 不可变高度-8 瓦片。

### 4.1 区块、轻客户端与确定性重放（`RFC-002`）

- **状态根**（`QTN-BLOCK-STATE-ROOT-V8|`）：链 ID、高度、出块时间、父哈希、统一状态根 `state_root`（覆盖 17 个 `QTN-STATE-V8|<NS>|` 命名空间的 `QtnStateDb::root()`）、`block_mmb_root`、`ct_mmb_root`（双轨 IETF PLANTS 高度-8 瓦片透明日志）、交易 / 待执行系统调用 / 回执根、总供应量、累计销毁、Gas 总量、铸造与保留汇率、退还 Gas、排放槽位数（`wall_slot_emission_slots`，`0..=1,800`）、系统操作根、出块随机熵 `block_entropy`（`FastBeacon`）与单块账务根（`QTN-BLOCK-ACCOUNTING-V8|`，同时承诺 `pos_seal.randao_reveal` 与 `next_randao_commit`）。轻客户端还会检查高度严格递增、时间戳单调、`emission_slots <= 1,800`（1 小时上限，同槽突发快块为 `0`）、退还量等于 `SyscallFailed` / `Expired` 回执之和，以及交易 / 系统操作根与区块体一致。
- **统一状态树与 `QtnStateDb`（[RFC-002](storage-architecture-rfc.zh-CN.md)）**：退役旧版 `merkle.rs` `accounts_root`，收敛为 17 个域分离命名空间（`GLOBAL`、`ACCT`、`DELEG`、`RVOTE`、`CERT`、`IDENT`、`DACME`、`SIGNER`、`COMM`、`SLASH`、`REWARD`、`SYSCALL`、`RECEIPT`、`SYSOP`、`THIST`、`BBUF`、`BEACON`，键格式 `Sha256("QTN-STATE-V8|<NS>|" || canonical_id)`，运行于 `partitioned::p64k`），单根同时支持当前值包含证明（`KeyValueProof` / `Inclusion`）与不存在性证明（`ExclusionProof`）。
- **轻客户端**：`GET /chain/account/{id}/proof`（及多机验证节点 `GET /rpc/account/{id}/proof`、`GET /rpc/cert/{smt_key_hex}/proof`、`GET /rpc/randomness/*`）返回账户/证书/随机信标状态、包含或不存在证明、最新区块头字段及其终局签名；`qtn-cli verify account-proof --consensus-pk-digest <hex>`（以及 `qtn-cli beacon verify` / `verify timestamp-token`）依次校验叶子 → `state_root` → `QTN-BLOCK-STATE-ROOT-V8|` → 签名。
- **不再有块外状态变更**：非直接用户签名的网关与 Simplex 门限动作——全部 **17 类强类型 `SystemOp`**（`FaucetCredit`、`RegisterAccount`、`SeedSponsorAccount`、`MintGasByBurn`、`UpsertCertRecord`、`AppendMtcLogEntry`、`RevokeCertRecord`、`SetCertOwner`、`BindIdentity`、`SupersedeIdentity`、`RotateCredential`、`SlashValidator`、`SubmitBeaconSeed`、`AnchorTimestampDigest`、`ArchivePublicTimelockKey`、`Threshold` 与 `EnqueueGatewayOrder`）——先记入日志再封装入区块（`system_ops_root`）；网关手续费与其操作在同一区块中原子结算。
- 已认证 L1 验证者通过 `SubmitBeaconSeed` 签名交易补交种子需支付 `50 Gas`，提议者系统操作免费。任意账户对同一摘要重复提交经认证的 TSA 请求均可免费获取原始锚点。
- **重放**：区块携带完整交易、系统操作、网关手续费与出块熵；`QuantumTrustChain::replay_block` 以记录的高度、时间戳、熵与系统调用回执从父状态重新执行区块，并要求结果与记录完全一致。限制：重放方需要相同的创世配置（CA 身份、证明者公钥）；完整区块体只保留最近 128 个（摘要保留 65,536 个），尚无区块体导出/归档格式；系统操作由运营方授权，而非用户签名。

---

## 5. 原型边界与主网演进路线图

本地 worker 输入使用规范 CBOR。`IssuerJob` 的 5 个整数键和 `CancelVetKd` 的订单、决策字段见[接口定义](api-reference.md#63-local-holder-interface)。签名转录的可选键 8 记录换届门限，QSSU 交付头的 20 位元数据分配给版本低 4 位和接收方 16 位。

| 模块 | 当前多机测试网与模拟器现状 | 主网上线前置条件 |
| :--- | :--- | :--- |
| **BFT 共识引擎** | 多机 `qtn-validator` 基于 Commonware `simplex` + 可归因 FIPS 204 `ML-DSA-65` 投票（另有单机模拟器 `FastConsensusPlane`） | 跨地域广域网激励测试网压测 + 外部独立共识审计 |
| **DKG 与门限签名** | `crates/qtn-mpc` Profile P2 无发牌方 DKG、硬件 `GF(2^128)` SPDZ MAC、无偏 20-bit FIPS 204 16 槽 Nonce（整包 `~97%` 命中率）与独立隔离副本密钥库（被拒槽 `z` 零泄露） | 全量分布式离线预处理压测与外部独立第三方密码学审计 |
| **传输层机密性** | `qtn-node` 采用 `X25519 + FIPS 203 ML-KEM-768 + ML-DSA-65` 后量子混合传输，`qtn-mpc` 采用 `1-RTT` 双向后量子 AEAD 流 | 外部协议安全复核与硬件密钥库集成 |
| **持久化与防重放墓碑** | 四支柱 `QtnStorageEngine`（`p64k` QMDB + `ColdCanonicalArchive` / 24h `PrunableAuthArchive` / `LandmarkAnchorStore` + 高度-8 RFC 9162 `L1HeaderTiledLog` + `MtcTiledLogStore`）与 `128 B` `fixed::Journal` WAL（公开测试网启动时存储与密钥库版本号统一重置为 `1`） | 硬件 HSM 单调计数器与物理断电故障全量验收 |
| **MTC 树结构** | `draft-ietf-plants-merkle-tree-certs` 高度-8（`8,192 B` 瓦片）`C2SP mtc-tlog` 双轨追加型日志（`Track A log 1..=32768`、`Track B log 32769..=65535`）+ Standalone 与 0 签名 Landmark-Relative X.509 MTC | 浏览器互通联调与 CCADB / Chrome CQRP 根库合规审计 |
| **dACME 域名核验** | 默认公网 DNS `HTTP-01`（私网 SSRF 屏蔽；回环模式仅限 `--dev`）+ 加固的 `dns-01`（泛域名、TC→TCP、CNAME）+ 经单一解析器的 RFC 8659 `CAA`；副本守护进程兼任证明者，每个名称各自达到独立法定数（13 个中的 9 个），与 ICA 签名者分离 | 由分布在独立 ASN 的 L1 验证者出具证明：多视点 DNS / HTTP / CAA 交叉核验与 `TLS-ALPN-01` |
| **区块重放与归档** | 基于内存中保留的完整区块（`qtn-core` 最近 128 个；`qtn-node` 支持持久化 `zstd` `BlockArchive`）的 `replay_block` | 多运营商归档镜像与外部审计工具链 |
| **网关系统操作** | 由运营方授权、写入区块的 `SystemOp`（水龙头 / 欢迎赠送仅限 devnet 且默认关闭） | 所有状态变更均为用户或验证者签名的交易；不再由运营方铸造 QTN |
| **L2 签名者层级** | 链上 `RegisterL2Signer` 与 Plonky3 `KoalaBear` ZK-VSR 重分享（`qtn-node` / `qtn-zk`） | 认证 HSM 硬件证明与主网准入治理 |
| **WebAuthn Passkey** | 对交易摘要的原始 `COSE_Sign1`（CLI / SDK 密钥） | 支持平台 Passkey 的 WebAuthn 断言校验（`authenticatorData` + `clientDataJSON`） |
| **可复用密钥离线 IBE** | Module-MP12 真正离线 FO-IBE（`ValidatedMpk` 约 `30 µs` 加密 / `34 µs` 解密）+ 私有分布式 `SampleG` + 稠密三元 `RLWE-2048` `tpk` + 乐观 0-STARK 提取（争议按需触发 `112 × 4,096` `VetKdExtractShareAir`）+ Schur 补陷门 DKG/重分享 | 外部独立第三方密码学审计签字与可编程访问策略 |
| **HSM 托管与审计** | 纯软件原型（`fips_140_3_l3_hsm_attested = false`） | PKCS#11 / FIPS 140-3 Level 3 HSM 集成 + 独立第三方密码学与 WebTrust / ETSI 审计 |
